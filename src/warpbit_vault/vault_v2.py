"""WarpBit VaultKey v2.1 — Hardened Cryptographic Key Hierarchy, Authenticated Bundle Manifest & AEAD Envelope.

Security architecture (v2.1 hardened):
  1. True 256-bit Master Key Derivation with Strict Anti-DoS KDF & Parser Bounds:
     - Password/passphrase (Unicode NFKC normalized) -> scrypt(N, r, p) + 128-bit random salt -> 32-byte K_master.
     - Enforces strict anti-DoS bounds on untrusted manifest files (<= 4 MiB, strict JSON typing, N in [2^14, 2^20]
       power-of-2, r in [1, 16], p in [1, 4], memory <= 512 MiB) BEFORE invoking scrypt.
     - Or direct 32-byte hardware/gateway session key (`VaultKeyV2.from_raw_key`) for dynamic in-memory key delivery.
  2. Length-Prefixed Canonical RFC-5869 HKDF-SHA256 Domain Separation:
     - All HKDF info strings use 4-byte big-endian length-prefixed framing (eliminating delimiter collisions)
       and bind a random per-export 128-bit `bundle_id` (eliminating cross-version rollback).
     - Dedicated subkeys for commitment MAC, whole-bundle manifest MAC, per-file AEAD keys, and obfuscation masks.
  3. Chunked ChaCha20-Poly1305 AEAD File Envelope (`.wbv2`) + Whole-Bundle Manifest MAC:
     - Encrypts complete serialized safetensors payloads in 4 MiB authenticated frames with unique 96-bit
       nonces and canonical AAD bound to `(header, model_id, bundle_id, file_tag, chunk_idx, is_final)`.
     - `seal_manifest()` / `verify_bundle_manifest()` authenticates `config.json`, `warpbit_v6_meta.json`,
       and the exact `(sha256, size)` inventory of every `.wbv2` file via HMAC-SHA256.
  4. Honest Security Boundary for Per-Matrix Keyed Rotation (`derive_randh128_masks`):
     - Per-matrix 128-bit Rademacher sign masks passed BY VALUE into CUDA kernels provide lightweight domain
       isolation / obfuscation and multi-tenant H4 thread safety.
     - IMPORTANT: Keyed sign-flip Hadamard rotation is NOT standalone cryptographic encryption. Real confidentiality
       and integrity rely exclusively on `vault_v2_aead` (256-bit ChaCha20-Poly1305 + authenticated manifest).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import threading
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import torch
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from safetensors.torch import load as safetensors_load
from safetensors.torch import save as safetensors_save

VAULT_V2_MAGIC = b"WBV2AEAD"  # 8 bytes
VAULT_V2_VERSION = 2
DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB authenticated frames
MAX_CHUNK_BYTES = 64 * 1024 * 1024     # 64 MiB hard cap against header memory amplification
MAX_MANIFEST_BYTES = 4 * 1024 * 1024   # 4 MiB hard cap against oversized manifest DoS
DEFAULT_SCRYPT_N = 1 << 15             # 32,768 (~32 MiB RAM, ~40-60 ms unlock)
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1

# Anti-DoS bounds enforced on untrusted disk manifests BEFORE calling scrypt
MIN_SCRYPT_N = 1 << 14
MAX_SCRYPT_N = 1 << 20
MIN_SCRYPT_R = 1
MAX_SCRYPT_R = 16
MIN_SCRYPT_P = 1
MAX_SCRYPT_P = 4
MAX_SCRYPT_MEM_BYTES = 512 * 1024 * 1024  # 512 MiB hard ceiling

# Process-global guard for legacy 256S __constant__ codebook slot
_GLOBAL_256S_LOCK = threading.Lock()
_GLOBAL_256S_ACTIVE_KEYS: tuple[int, int, int, int] | None = None
_GLOBAL_256S_ACTIVE_MODEL: str | None = None


class VaultError(RuntimeError):
    """Base error for WarpBit VaultKey v2 operations."""


class VaultAuthError(VaultError):
    """Raised when passphrase or session key fails HMAC commitment verification."""


class VaultTamperError(VaultError):
    """Raised when AEAD Poly1305, manifest MAC, KDF bounds, parser checks, or downgrade checks fail."""


def _canonical_info(*parts: str | bytes) -> bytes:
    """Length-prefixed canonical framing: prevents delimiter ambiguity (e.g. '|' in model_id)."""
    buf = bytearray()
    for part in parts:
        b = part.encode("utf-8") if isinstance(part, str) else bytes(part)
        buf.extend(struct.pack(">I", len(b)))
        buf.extend(b)
    return bytes(buf)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _validate_scrypt_params(kdf_n: Any, kdf_r: Any, kdf_p: Any) -> None:
    """Reject out-of-range, bool, non-integer, or DoS scrypt parameters before allocating memory."""
    if not (_is_strict_int(kdf_n) and _is_strict_int(kdf_r) and _is_strict_int(kdf_p)):
        raise VaultTamperError("Manifest scrypt parameters must be strict integers (booleans rejected)")
    if kdf_n < MIN_SCRYPT_N or kdf_n > MAX_SCRYPT_N or (kdf_n & (kdf_n - 1)) != 0:
        raise VaultTamperError(
            f"Rejected unsafe scrypt N={kdf_n} (must be power of 2 in [{MIN_SCRYPT_N}, {MAX_SCRYPT_N}])"
        )
    if kdf_r < MIN_SCRYPT_R or kdf_r > MAX_SCRYPT_R:
        raise VaultTamperError(f"Rejected unsafe scrypt r={kdf_r} (allowed [{MIN_SCRYPT_R}, {MAX_SCRYPT_R}])")
    if kdf_p < MIN_SCRYPT_P or kdf_p > MAX_SCRYPT_P:
        raise VaultTamperError(f"Rejected unsafe scrypt p={kdf_p} (allowed [{MIN_SCRYPT_P}, {MAX_SCRYPT_P}])")
    est_mem = 128 * kdf_r * kdf_n * kdf_p
    if est_mem > MAX_SCRYPT_MEM_BYTES:
        raise VaultTamperError(
            f"Rejected scrypt memory DoS: N={kdf_n}, r={kdf_r}, p={kdf_p} requires ~{est_mem // (1024*1024)} MiB "
            f"(ceiling {MAX_SCRYPT_MEM_BYTES // (1024*1024)} MiB)"
        )


def _read_manifest_dict(mp: Path) -> dict[str, Any]:
    """Read and parse vault_v2_manifest.json with strict size and JSON-object type checks."""
    if not mp.is_file():
        raise VaultTamperError(f"Missing VaultKey v2 manifest (possible downgrade attack): {mp}")
    try:
        sz = mp.stat().st_size
    except OSError as exc:
        raise VaultTamperError(f"Unable to stat manifest {mp}: {exc}") from exc
    if sz <= 0 or sz > MAX_MANIFEST_BYTES:
        raise VaultTamperError(f"Manifest size out of bounds: {sz} bytes (ceiling {MAX_MANIFEST_BYTES})")
    try:
        raw = mp.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise VaultTamperError(f"Malformed vault_v2_manifest.json: {exc}") from exc
    if not isinstance(obj, dict):
        raise VaultTamperError("Malformed vault_v2_manifest.json: top-level JSON must be an object")
    return obj


def _parse_hex_fixed(obj: dict[str, Any], key: str, expected_bytes: int) -> bytes:
    val = obj.get(key)
    if not isinstance(val, str) or len(val) != expected_bytes * 2:
        raise VaultTamperError(f"Invalid or missing {key!r} (expected {expected_bytes * 2}-char hex string)")
    try:
        out = bytes.fromhex(val)
    except ValueError as exc:
        raise VaultTamperError(f"Malformed hex in {key!r}: {exc}") from exc
    if len(out) != expected_bytes:
        raise VaultTamperError(f"Unexpected decoded length for {key!r}")
    return out


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            blk = f.read(1024 * 1024)
            if not blk:
                break
            h.update(blk)
            size += len(blk)
    return h.hexdigest(), size


def register_global_256s_codebook_keys(
    keys: tuple[int, int, int, int],
    model_id: str,
    *,
    force_reset: bool = False,
) -> None:
    """Guard process-global 256S __constant__ codebook keys against silent multi-model corruption."""
    global _GLOBAL_256S_ACTIVE_KEYS, _GLOBAL_256S_ACTIVE_MODEL
    with _GLOBAL_256S_LOCK:
        if force_reset:
            _GLOBAL_256S_ACTIVE_KEYS = keys
            _GLOBAL_256S_ACTIVE_MODEL = model_id
            return
        if _GLOBAL_256S_ACTIVE_KEYS is not None and keys != _GLOBAL_256S_ACTIVE_KEYS:
            raise VaultError(
                f"256S global __constant__ codebook conflict: process already loaded model "
                f"{_GLOBAL_256S_ACTIVE_MODEL!r} with a different 256S codebook keyset; loading {model_id!r} "
                f"in the same process would silently corrupt the first model's outputs. Use separate processes "
                f"or H4 mode (which uses key-by-value kernels)."
            )
        _GLOBAL_256S_ACTIVE_KEYS = keys
        _GLOBAL_256S_ACTIVE_MODEL = model_id


def reset_global_256s_codebook_guard() -> None:
    """Clear the process-global 256S codebook conflict tracker."""
    global _GLOBAL_256S_ACTIVE_KEYS, _GLOBAL_256S_ACTIVE_MODEL
    with _GLOBAL_256S_LOCK:
        _GLOBAL_256S_ACTIVE_KEYS = None
        _GLOBAL_256S_ACTIVE_MODEL = None


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 (stdlib-only, zero external dependencies)."""
    if length <= 0 or length > 255 * 32:
        raise ValueError(f"Invalid HKDF output length: {length}")
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def _xor_nonce_counter(base_nonce: bytes, chunk_idx: int) -> bytes:
    """Derive unique 96-bit nonce per chunk by XORing chunk_idx into the low 8 bytes."""
    if len(base_nonce) != 12:
        raise ValueError("base_nonce must be 12 bytes")
    hi = base_nonce[:4]
    lo = int.from_bytes(base_nonce[4:], "little") ^ (chunk_idx & 0xFFFFFFFFFFFFFFFF)
    return hi + lo.to_bytes(8, "little")


@dataclass(frozen=True)
class VaultKeyV2:
    """In-memory 256-bit cryptographic key handle (NEVER serialize `master_key` to disk)."""

    master_key: bytes  # 32 bytes (256-bit)
    salt: bytes        # 16 bytes (128-bit)
    model_id: str
    kdf_n: int = DEFAULT_SCRYPT_N
    kdf_r: int = DEFAULT_SCRYPT_R
    kdf_p: int = DEFAULT_SCRYPT_P
    mode: str = "vault_v2_aead"
    bundle_id: bytes = field(default_factory=lambda: os.urandom(16))  # 16 bytes per-export rollback binding

    def __post_init__(self) -> None:
        if len(self.master_key) != 32:
            raise ValueError("master_key must be exactly 32 bytes (256-bit)")
        if len(self.salt) != 16:
            raise ValueError("salt must be exactly 16 bytes (128-bit)")
        if len(self.bundle_id) != 16:
            raise ValueError("bundle_id must be exactly 16 bytes (128-bit)")
        if not isinstance(self.model_id, str) or not self.model_id:
            raise ValueError("model_id must be a non-empty string")
        if self.mode not in ("public", "vault_v2_aead", "vault_v2_ctf"):
            raise ValueError(f"Unsupported VaultKeyV2 mode: {self.mode}")

    def __repr__(self) -> str:
        return (
            f"VaultKeyV2(model_id={self.model_id!r}, mode={self.mode!r}, "
            f"bundle_id={self.bundle_id.hex()[:8]}..., salt={self.salt.hex()[:8]}..., "
            f"commitment={self.key_commitment()[:12]}...)"
        )

    @classmethod
    def from_passphrase(
        cls,
        passphrase: str,
        model_id: str,
        salt: bytes | None = None,
        mode: str = "vault_v2_aead",
        kdf_n: int = DEFAULT_SCRYPT_N,
        kdf_r: int = DEFAULT_SCRYPT_R,
        kdf_p: int = DEFAULT_SCRYPT_P,
        bundle_id: bytes | None = None,
    ) -> VaultKeyV2:
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("passphrase must be a non-empty string")
        _validate_scrypt_params(kdf_n, kdf_r, kdf_p)
        norm_pw = unicodedata.normalize("NFKC", passphrase)
        s = os.urandom(16) if salt is None else bytes(salt)
        bid = os.urandom(16) if bundle_id is None else bytes(bundle_id)
        maxmem = min(MAX_SCRYPT_MEM_BYTES + 16 * 1024 * 1024, max(64 * 1024 * 1024, 256 * kdf_r * kdf_n))
        mk = hashlib.scrypt(
            norm_pw.encode("utf-8"),
            salt=s,
            n=kdf_n,
            r=kdf_r,
            p=kdf_p,
            maxmem=maxmem,
            dklen=32,
        )
        return cls(
            master_key=mk,
            salt=s,
            model_id=model_id,
            kdf_n=kdf_n,
            kdf_r=kdf_r,
            kdf_p=kdf_p,
            mode=mode,
            bundle_id=bid,
        )

    @classmethod
    def from_raw_key(
        cls,
        raw_key_32b: bytes,
        model_id: str,
        salt: bytes | None = None,
        mode: str = "vault_v2_aead",
        bundle_id: bytes | None = None,
    ) -> VaultKeyV2:
        """Create directly from a 256-bit session key delivered in memory."""
        raw_b = bytes(raw_key_32b)
        if len(raw_b) != 32:
            raise ValueError("raw_key_32b must be exactly 32 bytes (256-bit)")
        s = os.urandom(16) if salt is None else bytes(salt)
        bid = os.urandom(16) if bundle_id is None else bytes(bundle_id)
        mk = hkdf_sha256(raw_b, s, _canonical_info("warpbit-v2", "session", model_id), 32)
        return cls(master_key=mk, salt=s, model_id=model_id, kdf_n=0, kdf_r=0, kdf_p=0, mode=mode, bundle_id=bid)

    # -------------------------------------------------------------------------
    # Dedicated Subkeys (Zero Raw Master-Key Reuse Across Primitives)
    # -------------------------------------------------------------------------
    def _derive_commit_key(self) -> bytes:
        return hkdf_sha256(
            self.master_key,
            self.salt,
            _canonical_info("warpbit-v2", "commit-key", self.model_id, self.bundle_id),
            32,
        )

    def _derive_manifest_mac_key(self) -> bytes:
        return hkdf_sha256(
            self.master_key,
            self.salt,
            _canonical_info("warpbit-v2", "manifest-mac-key", self.model_id, self.bundle_id),
            32,
        )

    def key_commitment(self) -> str:
        """Non-reversible HMAC commitment (using dedicated commit subkey) for fast credential check."""
        return hmac.new(
            self._derive_commit_key(),
            _canonical_info("warpbit-vault-v2-commit", self.model_id, self.mode, self.bundle_id),
            hashlib.sha256,
        ).hexdigest()

    def _compute_manifest_mac(self, manifest_body: dict[str, Any]) -> str:
        """Authenticate complete manifest body (including KDF params, bundle_id, and file SHA-256 inventory)."""
        body_no_mac = {k: v for k, v in manifest_body.items() if k != "bundle_mac_hmac_sha256"}
        canon = json.dumps(body_no_mac, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hmac.new(self._derive_manifest_mac_key(), canon, hashlib.sha256).hexdigest()

    def to_public_manifest(self, files_inventory: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
        """Safe-to-write manifest containing ZERO secret key material, authenticated with HMAC-SHA256."""
        m: dict[str, Any] = {
            "schema": "warpbit_vault_v2_manifest",
            "version": VAULT_V2_VERSION,
            "mode": self.mode,
            "security_note": (
                "AEAD ChaCha20-Poly1305 provides static confidentiality and integrity."
                if self.mode == "vault_v2_aead"
                else "NON_CRYPTO_OBFUSCATION_DEMO: keyed sign rotation alone is NOT standalone encryption."
            ),
            "model_id": self.model_id,
            "bundle_id_hex": self.bundle_id.hex(),
            "salt_hex": self.salt.hex(),
            "kdf": {
                "alg": "scrypt" if self.kdf_n > 0 else "raw_session_hkdf",
                "n": self.kdf_n,
                "r": self.kdf_r,
                "p": self.kdf_p,
            },
            "key_commitment_hmac_sha256": self.key_commitment(),
            "aead": "ChaCha20-Poly1305" if self.mode == "vault_v2_aead" else "none",
            "chunk_bytes": DEFAULT_CHUNK_BYTES,
            "files": files_inventory if files_inventory is not None else {},
        }
        m["bundle_mac_hmac_sha256"] = self._compute_manifest_mac(m)
        return m

    @staticmethod
    def _collect_bundle_files(ckpt_dir: Path) -> dict[str, dict[str, Any]]:
        """Hash config.json, optional warpbit_v6_meta.json, and all .wbv2 files under ckpt_dir."""
        inv: dict[str, dict[str, Any]] = {}
        for static_name in ("config.json", "warpbit_v6_meta.json"):
            sp = ckpt_dir / static_name
            if sp.is_file():
                digest, sz = _sha256_file(sp)
                inv[static_name] = {"sha256": digest, "size": sz}
        for wb in sorted(ckpt_dir.rglob("*.wbv2")):
            rel = wb.relative_to(ckpt_dir).as_posix()
            digest, sz = _sha256_file(wb)
            inv[rel] = {"sha256": digest, "size": sz}
        return inv

    def save_manifest(self, ckpt_dir: str | Path, *, seal_files: bool = True) -> Path:
        """Write authenticated `vault_v2_manifest.json`. Call AFTER exporting config/meta/.wbv2 files."""
        d = Path(ckpt_dir)
        d.mkdir(parents=True, exist_ok=True)
        inv = self._collect_bundle_files(d) if seal_files else {}
        p = d / "vault_v2_manifest.json"
        p.write_text(json.dumps(self.to_public_manifest(files_inventory=inv), indent=2), encoding="utf-8")
        return p

    def seal_manifest(self, ckpt_dir: str | Path) -> Path:
        """Seal and authenticate all config, meta, and `.wbv2` files in `ckpt_dir` into `vault_v2_manifest.json`."""
        return self.save_manifest(ckpt_dir, seal_files=True)

    def verify_bundle_manifest(
        self,
        ckpt_dir: str | Path,
        *,
        expected_commitment: str | None = None,
        verify_files: bool = True,
    ) -> dict[str, Any]:
        """Verify manifest HMAC, optional pinned commitment, and exact SHA-256 of config/meta/.wbv2 files."""
        d = Path(ckpt_dir).resolve()
        m = _read_manifest_dict(d / "vault_v2_manifest.json")

        if expected_commitment is not None and not hmac.compare_digest(
            self.key_commitment(), str(expected_commitment)
        ):
            raise VaultTamperError("Manifest commitment does not match caller-pinned expected_commitment")

        stored_mac = m.get("bundle_mac_hmac_sha256")
        if not isinstance(stored_mac, str) or len(stored_mac) != 64:
            raise VaultTamperError("Manifest missing bundle_mac_hmac_sha256 (unauthenticated manifest rejected)")
        calc_mac = self._compute_manifest_mac(m)
        if not hmac.compare_digest(calc_mac, stored_mac):
            raise VaultTamperError("Manifest HMAC verification failed (tampered manifest metadata or file inventory)")

        if verify_files:
            inv = m.get("files")
            if not isinstance(inv, dict):
                raise VaultTamperError("Manifest missing files inventory")
            if inv:
                for rel, meta in inv.items():
                    if not isinstance(rel, str) or not isinstance(meta, dict):
                        raise VaultTamperError("Malformed files inventory entry")
                    fp = (d / rel).resolve()
                    try:
                        fp.relative_to(d)
                    except ValueError as exc:
                        raise VaultTamperError(f"Path traversal rejected in manifest: {rel!r}") from exc
                    if not fp.is_file():
                        raise VaultTamperError(f"Missing sealed bundle file: {rel!r}")
                    digest, sz = _sha256_file(fp)
                    exp_sz = meta.get("size")
                    exp_sha = meta.get("sha256")
                    if not _is_strict_int(exp_sz) or not isinstance(exp_sha, str):
                        raise VaultTamperError(f"Malformed metadata for sealed file {rel!r}")
                    if sz != exp_sz or not hmac.compare_digest(digest, exp_sha):
                        raise VaultTamperError(
                            f"Bundle integrity violation on {rel!r} (tampered config/meta or rolled-back .wbv2)"
                        )
                present_wbv2 = {p.relative_to(d).as_posix() for p in d.rglob("*.wbv2")}
                sealed_wbv2 = {k for k in inv if k.endswith(".wbv2")}
                if present_wbv2 != sealed_wbv2:
                    raise VaultTamperError(
                        f"Bundle .wbv2 file set mismatch: present={sorted(present_wbv2)} vs sealed={sorted(sealed_wbv2)}"
                    )
        return m

    @classmethod
    def unlock_from_manifest(
        cls,
        ckpt_dir: str | Path,
        passphrase: str | None = None,
        raw_key_32b: bytes | None = None,
        *,
        expected_commitment: str | None = None,
        verify_files: bool = True,
        require_aead: bool = False,
    ) -> VaultKeyV2:
        d = Path(ckpt_dir)
        m = _read_manifest_dict(d / "vault_v2_manifest.json")

        ver = m.get("version")
        if m.get("schema") != "warpbit_vault_v2_manifest" or not _is_strict_int(ver) or ver != VAULT_V2_VERSION:
            raise VaultTamperError("Invalid VaultKey v2 manifest schema or version")
        salt = _parse_hex_fixed(m, "salt_hex", 16)
        bundle_id = _parse_hex_fixed(m, "bundle_id_hex", 16)

        model_id = m.get("model_id")
        mode = m.get("mode")
        if not isinstance(model_id, str) or not model_id or mode not in ("public", "vault_v2_aead", "vault_v2_ctf"):
            raise VaultTamperError(f"Invalid manifest model_id={model_id!r} or mode={mode!r}")
        if require_aead and mode != "vault_v2_aead":
            raise VaultTamperError(f"AEAD required, but manifest declares mode={mode!r}")

        kdf = m.get("kdf")
        if not isinstance(kdf, dict):
            raise VaultTamperError("Malformed manifest: 'kdf' must be a JSON object")
        alg = kdf.get("alg")
        if alg == "raw_session_hkdf":
            if raw_key_32b is None:
                raise VaultAuthError("Manifest requires `raw_key_32b` (raw_session_hkdf), not passphrase.")
            if not isinstance(raw_key_32b, (bytes, bytearray)) or len(raw_key_32b) != 32:
                raise VaultAuthError("`raw_key_32b` must be exactly 32 bytes.")
            vk = cls.from_raw_key(bytes(raw_key_32b), model_id=model_id, salt=salt, mode=mode, bundle_id=bundle_id)
        elif alg == "scrypt":
            if not isinstance(passphrase, str) or not passphrase:
                raise VaultAuthError("Manifest requires non-empty `passphrase` (scrypt) to unlock VaultKey v2.")
            kdf_n = kdf.get("n", DEFAULT_SCRYPT_N)
            kdf_r = kdf.get("r", DEFAULT_SCRYPT_R)
            kdf_p = kdf.get("p", DEFAULT_SCRYPT_P)
            _validate_scrypt_params(kdf_n, kdf_r, kdf_p)
            vk = cls.from_passphrase(
                passphrase,
                model_id=model_id,
                salt=salt,
                mode=mode,
                kdf_n=kdf_n,
                kdf_r=kdf_r,
                kdf_p=kdf_p,
                bundle_id=bundle_id,
            )
        else:
            raise VaultTamperError(f"Unsupported or tampered manifest KDF algorithm: {alg!r}")

        expected = m.get("key_commitment_hmac_sha256")
        if not isinstance(expected, str) or len(expected) != 64:
            raise VaultTamperError("Malformed manifest: invalid key_commitment_hmac_sha256")
        if not hmac.compare_digest(vk.key_commitment(), expected):
            raise VaultAuthError(f"VaultKey v2 authentication failed for model_id={model_id!r} (wrong key/passphrase).")

        vk.verify_bundle_manifest(d, expected_commitment=expected_commitment, verify_files=verify_files)
        return vk

    # -------------------------------------------------------------------------
    # Per-Matrix Subkey Derivation (Obfuscation & Multi-Tenant H4 Isolation)
    # NOTE: Keyed sign rotation is NOT standalone encryption; AEAD provides security.
    # -------------------------------------------------------------------------
    def derive_matrix_subkey(self, matrix_id: str) -> bytes:
        return hkdf_sha256(
            self.master_key,
            self.salt,
            _canonical_info("warpbit-v2", "mat", self.model_id, self.bundle_id, matrix_id),
            32,
        )

    def derive_randh128_masks(self, matrix_id: str) -> tuple[int, int, int, int]:
        """Derive a unique 128-bit Rademacher sign mask (4 x uint32) for Rand-Sign H_128 obfuscation."""
        sub = hkdf_sha256(
            self.derive_matrix_subkey(matrix_id),
            self.salt,
            _canonical_info("warpbit-v2", "randh128-sign-mask"),
            16,
        )
        m0, m1, m2, m3 = struct.unpack("<4I", sub)
        return int(m0), int(m1), int(m2), int(m3)

    def derive_randh128_sign_tensor(
        self,
        matrix_id: str,
        device: torch.device | str = "cpu",
        dtype: torch.dtype = torch.float32,
    ) -> torch.Tensor:
        """Exact +/-1 [128] tensor matching CUDA `keyed_rand_sign128(idx, m0, m1, m2, m3)`."""
        masks = self.derive_randh128_masks(matrix_id)
        signs = [-1.0 if ((masks[i >> 5] >> (i & 31)) & 1) else 1.0 for i in range(128)]
        return torch.tensor(signs, device=device, dtype=dtype)

    def derive_codebook_keys_v2(self, matrix_id: str) -> tuple[int, int, int, int]:
        """Derive 4 x uint32 subkeys for 256S codebook mixing (odd k0, k2)."""
        sub = hkdf_sha256(
            self.derive_matrix_subkey(matrix_id),
            self.salt,
            _canonical_info("warpbit-v2", "256s-codebook-v2"),
            16,
        )
        k0, k1, k2, k3 = struct.unpack("<4I", sub)
        return int(k0 | 1), int(k1), int(k2 | 1), int(k3)

    # -------------------------------------------------------------------------
    # Chunked ChaCha20-Poly1305 AEAD File Envelope (`.wbv2`)
    # -------------------------------------------------------------------------
    def _derive_file_key(self, file_tag: str) -> bytes:
        return hkdf_sha256(
            self.master_key,
            self.salt,
            _canonical_info("warpbit-v2", "file", self.model_id, self.bundle_id, file_tag),
            32,
        )

    def encrypt_bytes(self, plaintext: bytes, file_tag: str, chunk_bytes: int = DEFAULT_CHUNK_BYTES) -> bytes:
        """Encrypt arbitrary bytes into a self-describing authenticated `.wbv2` envelope."""
        if not _is_strict_int(chunk_bytes) or chunk_bytes <= 0 or chunk_bytes > MAX_CHUNK_BYTES:
            raise ValueError(f"chunk_bytes must be an integer in [1, {MAX_CHUNK_BYTES}]")
        aead = ChaCha20Poly1305(self._derive_file_key(file_tag))
        base_nonce = os.urandom(12)
        total_len = len(plaintext)
        n_chunks = max(1, (total_len + chunk_bytes - 1) // chunk_bytes)
        header = struct.pack("<8sB3x12sQQI", VAULT_V2_MAGIC, VAULT_V2_VERSION, base_nonce, total_len, n_chunks, chunk_bytes)
        out = bytearray(header)
        for ci in range(n_chunks):
            chunk = plaintext[ci * chunk_bytes : (ci + 1) * chunk_bytes]
            is_final = 1 if (ci == n_chunks - 1) else 0
            nonce = _xor_nonce_counter(base_nonce, ci)
            aad = header + _canonical_info("warpbit-v2-aad", self.model_id, self.bundle_id, file_tag, str(ci), str(is_final))
            ct = aead.encrypt(nonce, chunk, aad)
            out.extend(struct.pack("<I", len(ct)))
            out.extend(ct)
        return bytes(out)

    def decrypt_bytes(self, ciphertext: bytes, file_tag: str) -> bytes:
        """Authenticate and decrypt a `.wbv2` envelope completely in RAM (no temp files on disk)."""
        if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
            raise VaultTamperError("Ciphertext must be bytes-like")
        ct_bytes = bytes(ciphertext)
        hdr_sz = struct.calcsize("<8sB3x12sQQI")
        if len(ct_bytes) < hdr_sz:
            raise VaultTamperError("Truncated .wbv2 header")
        header = ct_bytes[:hdr_sz]
        magic, ver, base_nonce, total_len, n_chunks, chunk_bytes = struct.unpack("<8sB3x12sQQI", header)
        if magic != VAULT_V2_MAGIC or ver != VAULT_V2_VERSION:
            raise VaultTamperError("Invalid .wbv2 magic/version")
        if chunk_bytes <= 0 or chunk_bytes > MAX_CHUNK_BYTES:
            raise VaultTamperError(f"Invalid .wbv2 chunk_bytes={chunk_bytes}")
        max_possible_chunks = (len(ct_bytes) - hdr_sz) // 20
        if n_chunks < 1 or n_chunks > max_possible_chunks:
            raise VaultTamperError(f"Invalid .wbv2 n_chunks={n_chunks} for ciphertext size {len(ct_bytes)}")
        expected_chunks = max(1, (total_len + chunk_bytes - 1) // chunk_bytes)
        if n_chunks != expected_chunks:
            raise VaultTamperError(f"Header mismatch: n_chunks={n_chunks} vs expected {expected_chunks}")

        aead = ChaCha20Poly1305(self._derive_file_key(file_tag))
        pos = hdr_sz
        out = bytearray()
        for ci in range(n_chunks):
            if pos + 4 > len(ct_bytes):
                raise VaultTamperError(f"Truncated chunk length at chunk {ci}")
            (ct_len,) = struct.unpack("<I", ct_bytes[pos : pos + 4])
            pos += 4
            if ct_len < 16 or ct_len > chunk_bytes + 16 or pos + ct_len > len(ct_bytes):
                raise VaultTamperError(f"Invalid or truncated chunk payload at chunk {ci}")
            ct = ct_bytes[pos : pos + ct_len]
            pos += ct_len
            is_final = 1 if (ci == n_chunks - 1) else 0
            nonce = _xor_nonce_counter(base_nonce, ci)
            aad = header + _canonical_info("warpbit-v2-aad", self.model_id, self.bundle_id, file_tag, str(ci), str(is_final))
            try:
                pt = aead.decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise VaultTamperError(
                    f"AEAD Poly1305 authentication failed on {file_tag!r} chunk {ci} "
                    f"(tampered, rolled-back, or wrong key/file_tag)"
                ) from exc
            out.extend(pt)
        if pos != len(ct_bytes) or len(out) != total_len:
            raise VaultTamperError("Trailing bytes or length mismatch in .wbv2 envelope")
        return bytes(out)

    def save_encrypted_tensors(self, tensors: dict[str, torch.Tensor], out_path: str | Path, file_tag: str) -> Path:
        """Serialize tensors via safetensors in RAM and write authenticated `.wbv2` ciphertext to disk."""
        cpu_tensors = {k: v.detach().cpu().contiguous() for k, v in tensors.items()}
        raw_st = safetensors_save(cpu_tensors)
        enc = self.encrypt_bytes(raw_st, file_tag=file_tag)
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(enc)
        return p

    def load_encrypted_tensors(self, in_path: str | Path, file_tag: str) -> dict[str, torch.Tensor]:
        """Decrypt `.wbv2` file purely in RAM (zero plaintext on disk) and return CPU tensor dict."""
        enc = Path(in_path).read_bytes()
        raw_st = self.decrypt_bytes(enc, file_tag=file_tag)
        return safetensors_load(raw_st)
