"""WarpBit VaultKey v3.0 — Hardened STREAM+CTX AEAD Envelope + Optional DEK/KEK Multi-Recipient Key Wrapping.

Dual-Mode Architecture (100% backward-compatible with v2.2 single-line workflow):
  * Mode A — Single-Line Direct Mode (manifest version=2, default for personal / single-customer offline delivery):
      `from_passphrase()` / `from_raw_key()` -> `save_encrypted_tensors()` -> `seal_manifest()`.
      Unchanged API and zero extra ceremony.
  * Mode B — DEK/KEK Two-Layer Envelope Mode (manifest version=3, optional for org multi-role / instant rotation):
      1. One random 256-bit DEK (`VaultKeyV3.create_envelope(...)`) encrypts multi-GB `.wbv2` weights ONCE.
      2. Each authorized role/device/credential wraps the DEK into a tiny recipient slot inside `vault_v2_manifest.json`
         using `ChaCha20-Poly1305 + CTX (CMT-4)` keyed by its own KEK (`scrypt` passphrase OR 256-bit gateway/hardware key).
      3. Enables <1 ms key rotation / password change / device revocation / mixed passphrase+KMS unlock WITHOUT
         re-encrypting multi-GB `.wbv2` weight files.

  * HONEST SECURITY BOUNDARY FOR MULTI-RECIPIENT DEK/KEK (v3.0):
      - Intended for: instant password/key rotation, same-organization multi-device/multi-role authorization,
        disaster-recovery backup keys, and mixed passphrase + gateway/KMS session-key unlock on a shared artifact.
      - NOT intended for: isolating mutually untrusted offline competitors sharing the same `.wbv2` files (any
        authorized recipient who unwraps the DEK could leak the DEK offline). Mutually untrusted offline commercial
        customers MUST still receive independently encrypted per-customer DEKs (single-line or distinct envelopes).

Core Cryptographic Primitives (inherited & enforced across both v2.2 single-line and v3.0 envelope modes):
  - Anti-DoS scrypt bounds (N in [2^14, 2^20], r in [1, 16], p in [1, 4], mem <= 512 MiB) + recipient count cap.
  - Strict duplicate-key-rejecting JSON manifest parser (eliminates Python vs C++/Rust parser differentials).
  - Length-prefixed RFC-5869 HKDF-SHA256 canonical domain separation + per-export 128-bit `bundle_id` anti-rollback.
  - STREAM (CRYPTO 2015) + CTX (ESORICS 2022, CMT-4) `.wbv2` v3 chunked AEAD with per-file random `file_salt`.
  - Fail-closed non-empty `files` inventory, `expected_bundle_mac` content pinning, and anti-TOCTOU static config read.
  - Keyed `Rand-Sign H_128` remains lightweight obfuscation/domain isolation ONLY; `vault_v2_ctf` locked by default.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import struct
import threading
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

import torch
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from safetensors.torch import load as safetensors_load
from safetensors.torch import save as safetensors_save

VAULT_V2_MAGIC = b"WBV2AEAD"            # 8 bytes
VAULT_V2_MANIFEST_VERSION = 2           # Single-line direct mode manifest
VAULT_V3_MANIFEST_VERSION = 3           # DEK/KEK multi-recipient envelope manifest
VAULT_V2_LEGACY_ENVELOPE_VERSION = 2    # Legacy v2.0/v2.1 envelope (rejected by default)
VAULT_V2_ENVELOPE_VERSION = 3           # STREAM + CTX `.wbv2` file envelope (used by both v2.2 & v3.0)
VAULT_V2_VERSION = VAULT_V2_MANIFEST_VERSION  # Alias preserved for legacy callers

DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024   # 4 MiB authenticated frames
MAX_CHUNK_BYTES = 64 * 1024 * 1024      # 64 MiB hard cap against header memory amplification
MAX_MANIFEST_BYTES = 4 * 1024 * 1024    # 4 MiB hard cap against oversized manifest DoS
POLY1305_TAG_BYTES = 16
CTX_TAG_BYTES = 32
V3_FRAME_OVERHEAD = POLY1305_TAG_BYTES + CTX_TAG_BYTES  # 48 bytes per chunk

_V3_HDR_FMT = "<8sB3x16sQQI"
_V3_HDR_SIZE = struct.calcsize(_V3_HDR_FMT)  # 48 bytes

DEFAULT_SCRYPT_N = 1 << 15              # 32,768 (~32 MiB RAM, ~40-60 ms unlock)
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
MAX_ENVELOPE_RECIPIENTS = 32              # Anti-DoS cap on total recipients in a v3.0 manifest
MAX_UNNAMED_SCRYPT_TRIALS = 4             # Anti-DoS cap when unlocking by passphrase without recipient_id

ENVELOPE_SCOPE_NOTE = (
    "DEK/KEK envelope supports instant password/key rotation, same-org multi-device/multi-role unlock, "
    "and mixed passphrase+gateway credentials without re-encrypting .wbv2 weights. "
    "NOT for isolating mutually untrusted offline competitors (use separate per-customer DEKs instead)."
)

# Process-global guard for legacy 256S __constant__ codebook slot
_GLOBAL_256S_LOCK = threading.Lock()
_GLOBAL_256S_ACTIVE_KEYS: tuple[int, int, int, int] | None = None
_GLOBAL_256S_ACTIVE_MODEL: str | None = None


class VaultError(RuntimeError):
    """Base error for WarpBit VaultKey v2/v3 operations."""


class VaultAuthError(VaultError):
    """Raised when passphrase, session key, or recipient unwrap fails authentication."""


class VaultTamperError(VaultError):
    """Raised when AEAD/CTX, manifest MAC, KDF bounds, parser checks, or downgrade checks fail."""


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


def _strict_no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON object keys to eliminate cross-language parser differentials (V21-5)."""
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise VaultTamperError(f"Duplicate JSON key rejected in manifest: {k!r}")
        out[k] = v
    return out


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
            f"Rejected scrypt memory DoS: N={kdf_n}, r={kdf_r}, p={kdf_p} requires ~{est_mem // (1024 * 1024)} MiB "
            f"(ceiling {MAX_SCRYPT_MEM_BYTES // (1024 * 1024)} MiB)"
        )


def _derive_scrypt_key(passphrase: str, salt: bytes, kdf_n: int, kdf_r: int, kdf_p: int) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("passphrase must be a non-empty string")
    _validate_scrypt_params(kdf_n, kdf_r, kdf_p)
    norm_pw = unicodedata.normalize("NFKC", passphrase)
    maxmem = min(MAX_SCRYPT_MEM_BYTES + 16 * 1024 * 1024, max(64 * 1024 * 1024, 256 * kdf_r * kdf_n))
    return hashlib.scrypt(
        norm_pw.encode("utf-8"),
        salt=salt,
        n=kdf_n,
        r=kdf_r,
        p=kdf_p,
        maxmem=maxmem,
        dklen=32,
    )


def _read_manifest_dict(mp: Path) -> dict[str, Any]:
    """Read and parse vault_v2_manifest.json with strict size, duplicate-key, and JSON-object checks."""
    if not mp.is_file():
        raise VaultTamperError(f"Missing VaultKey manifest (possible downgrade attack): {mp}")
    try:
        sz = mp.stat().st_size
    except OSError as exc:
        raise VaultTamperError(f"Unable to stat manifest {mp}: {exc}") from exc
    if sz <= 0 or sz > MAX_MANIFEST_BYTES:
        raise VaultTamperError(f"Manifest size out of bounds: {sz} bytes (ceiling {MAX_MANIFEST_BYTES})")
    try:
        raw = mp.read_bytes()
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_no_duplicate_keys)
    except VaultTamperError:
        raise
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


def _stream_nonce(chunk_idx: int, is_final: int) -> bytes:
    """STREAM (CRYPTO 2015) deterministic 96-bit nonce: 3B zero prefix || u64_le(chunk_idx) || u8(is_final)."""
    if chunk_idx < 0 or chunk_idx >= (1 << 64):
        raise ValueError(f"chunk_idx out of 64-bit range: {chunk_idx}")
    return struct.pack("<3sQB", b"\x00\x00\x00", chunk_idx, 1 if is_final else 0)


def _compute_ctx_tag(file_key: bytes, nonce: bytes, aad: bytes, poly_tag: bytes, *, domain: str = "warpbit-v22-ctx") -> bytes:
    """CTX (ESORICS 2022) collision-resistant key- and context-committing tag (CMT-4, 32 bytes)."""
    return hashlib.sha256(_canonical_info(domain, file_key, nonce, aad, poly_tag)).digest()


def _read_exact(stream: BinaryIO, n: int, label: str) -> bytes:
    buf = stream.read(n)
    if len(buf) != n:
        raise VaultTamperError(f"Truncated .wbv2 stream while reading {label} (wanted {n}, got {len(buf)})")
    return buf


def _wrap_aad(model_id: str, bundle_id: bytes, recipient_id: str, kdf_alg: str, rec_salt: bytes) -> bytes:
    """Canonical AAD binding a DEK recipient slot to exact (model_id, bundle_id, recipient_id, kdf_alg, rec_salt)."""
    return _canonical_info("warpbit-v3-dek-wrap", model_id, bundle_id, recipient_id, kdf_alg, rec_salt)


def _validate_recipients_list(recipients: Any) -> list[dict[str, Any]]:
    if not isinstance(recipients, list) or not recipients:
        raise VaultTamperError("v3.0 envelope manifest must contain a non-empty 'recipients' list")
    if len(recipients) > MAX_ENVELOPE_RECIPIENTS:
        raise VaultTamperError(
            f"Too many envelope recipients: {len(recipients)} > ceiling {MAX_ENVELOPE_RECIPIENTS}"
        )
    seen_ids: set[str] = set()
    validated: list[dict[str, Any]] = []
    for entry in recipients:
        if not isinstance(entry, dict):
            raise VaultTamperError("Malformed recipient entry: must be a JSON object")
        rid = entry.get("recipient_id")
        if not isinstance(rid, str) or not rid or len(rid) > 128:
            raise VaultTamperError(f"Invalid recipient_id: {rid!r}")
        if rid in seen_ids:
            raise VaultTamperError(f"Duplicate recipient_id rejected: {rid!r}")
        seen_ids.add(rid)
        kdf = entry.get("kdf")
        if not isinstance(kdf, dict):
            raise VaultTamperError(f"Recipient {rid!r} missing 'kdf' object")
        alg = kdf.get("alg")
        if alg == "scrypt":
            _validate_scrypt_params(kdf.get("n"), kdf.get("r"), kdf.get("p"))
        elif alg != "raw_session_hkdf":
            raise VaultTamperError(f"Unsupported recipient KDF algorithm {alg!r} on {rid!r}")
        _parse_hex_fixed(entry, "salt_hex", 16)
        _parse_hex_fixed(entry, "nonce_hex", 12)
        _parse_hex_fixed(entry, "wrapped_dek_hex", 32 + POLY1305_TAG_BYTES)
        _parse_hex_fixed(entry, "ctx_tag_hex", CTX_TAG_BYTES)
        validated.append(entry)
    return validated


@dataclass(frozen=True)
class VaultKeyV2:
    """In-memory 256-bit cryptographic key handle (NEVER serialize `master_key` to disk).

    In v2.2 single-line mode, `master_key` is derived directly from one passphrase or raw session key.
    In v3.0 envelope mode (`key_scheme="dek_kek_envelope_v3"`), `master_key` is a random 256-bit DEK
    wrapped independently for each authorized recipient's KEK in `vault_v2_manifest.json`.
    """

    master_key: bytes  # 32 bytes (256-bit master key or DEK)
    salt: bytes        # 16 bytes (128-bit manifest domain salt)
    model_id: str
    kdf_n: int = DEFAULT_SCRYPT_N
    kdf_r: int = DEFAULT_SCRYPT_R
    kdf_p: int = DEFAULT_SCRYPT_P
    mode: str = "vault_v2_aead"
    bundle_id: bytes = field(default_factory=lambda: os.urandom(16))  # 16 bytes per-export rollback binding
    allow_insecure_ctf: bool = False
    key_scheme: str = "direct_v2"  # "direct_v2" (single-line) | "dek_kek_envelope_v3" (two-layer envelope)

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
            raise ValueError(f"Unsupported VaultKey mode: {self.mode}")
        if self.key_scheme not in ("direct_v2", "dek_kek_envelope_v3"):
            raise ValueError(f"Unsupported key_scheme: {self.key_scheme}")
        if self.mode == "vault_v2_ctf" and not self.allow_insecure_ctf:
            raise VaultError(
                "Mode 'vault_v2_ctf' is NON-CRYPTOGRAPHIC obfuscation only (broken by ArrowRevelio/oracle attacks). "
                "Pass allow_insecure_ctf=True explicitly if creating a non-production CTF demo."
            )

    def __repr__(self) -> str:
        return (
            f"VaultKeyV2(model_id={self.model_id!r}, mode={self.mode!r}, scheme={self.key_scheme!r}, "
            f"bundle_id={self.bundle_id.hex()[:8]}..., salt={self.salt.hex()[:8]}..., "
            f"commitment={self.key_commitment()[:12]}...)"
        )

    # -------------------------------------------------------------------------
    # Constructors: Single-Line Direct (v2.2) & Two-Layer DEK/KEK Envelope (v3.0)
    # -------------------------------------------------------------------------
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
        *,
        allow_insecure_ctf: bool = False,
    ) -> VaultKeyV2:
        s = os.urandom(16) if salt is None else bytes(salt)
        bid = os.urandom(16) if bundle_id is None else bytes(bundle_id)
        mk = _derive_scrypt_key(passphrase, s, kdf_n, kdf_r, kdf_p)
        return cls(
            master_key=mk,
            salt=s,
            model_id=model_id,
            kdf_n=kdf_n,
            kdf_r=kdf_r,
            kdf_p=kdf_p,
            mode=mode,
            bundle_id=bid,
            allow_insecure_ctf=allow_insecure_ctf,
            key_scheme="direct_v2",
        )

    @classmethod
    def from_raw_key(
        cls,
        raw_key_32b: bytes,
        model_id: str,
        salt: bytes | None = None,
        mode: str = "vault_v2_aead",
        bundle_id: bytes | None = None,
        *,
        allow_insecure_ctf: bool = False,
    ) -> VaultKeyV2:
        """Create directly from a 256-bit session key delivered in memory (single-line mode)."""
        raw_b = bytes(raw_key_32b)
        if len(raw_b) != 32:
            raise ValueError("raw_key_32b must be exactly 32 bytes (256-bit)")
        s = os.urandom(16) if salt is None else bytes(salt)
        bid = os.urandom(16) if bundle_id is None else bytes(bundle_id)
        mk = hkdf_sha256(raw_b, s, _canonical_info("warpbit-v2", "session", model_id), 32)
        return cls(
            master_key=mk,
            salt=s,
            model_id=model_id,
            kdf_n=0,
            kdf_r=0,
            kdf_p=0,
            mode=mode,
            bundle_id=bid,
            allow_insecure_ctf=allow_insecure_ctf,
            key_scheme="direct_v2",
        )

    @classmethod
    def create_envelope(
        cls,
        model_id: str,
        *,
        mode: str = "vault_v2_aead",
        dek_32b: bytes | None = None,
        salt: bytes | None = None,
        bundle_id: bytes | None = None,
        allow_insecure_ctf: bool = False,
    ) -> VaultKeyV2:
        """Create a v3.0 DEK/KEK envelope handle backed by a fresh random 256-bit DEK.

        Use this for instant password/key rotation, same-org multi-role/multi-device unlock,
        and mixed passphrase + gateway/KMS session keys on one encrypted `.wbv2` bundle.
        Do NOT share one DEK across mutually untrusted offline competitors.
        """
        dek = os.urandom(32) if dek_32b is None else bytes(dek_32b)
        if len(dek) != 32:
            raise ValueError("dek_32b must be exactly 32 bytes (256-bit)")
        s = os.urandom(16) if salt is None else bytes(salt)
        bid = os.urandom(16) if bundle_id is None else bytes(bundle_id)
        return cls(
            master_key=dek,
            salt=s,
            model_id=model_id,
            kdf_n=0,
            kdf_r=0,
            kdf_p=0,
            mode=mode,
            bundle_id=bid,
            allow_insecure_ctf=allow_insecure_ctf,
            key_scheme="dek_kek_envelope_v3",
        )

    # -------------------------------------------------------------------------
    # v3.0 DEK / KEK Recipient Key Wrapping (ChaCha20-Poly1305 + CTX CMT-4)
    # -------------------------------------------------------------------------
    def _wrap_dek_with_kek(
        self,
        recipient_id: str,
        kek: bytes,
        rec_salt: bytes,
        kdf_meta: dict[str, Any],
        role: str,
    ) -> dict[str, Any]:
        if not isinstance(recipient_id, str) or not recipient_id or len(recipient_id) > 128:
            raise ValueError("recipient_id must be a non-empty string (<= 128 chars)")
        nonce = os.urandom(12)
        aad = _wrap_aad(self.model_id, self.bundle_id, recipient_id, str(kdf_meta["alg"]), rec_salt)
        ct_poly = ChaCha20Poly1305(kek).encrypt(nonce, self.master_key, aad)
        poly_tag = ct_poly[-POLY1305_TAG_BYTES:]
        ctx_tag = _compute_ctx_tag(kek, nonce, aad, poly_tag, domain="warpbit-v3-wrap-ctx")
        return {
            "recipient_id": recipient_id,
            "role": str(role),
            "kdf": kdf_meta,
            "salt_hex": rec_salt.hex(),
            "nonce_hex": nonce.hex(),
            "wrapped_dek_hex": ct_poly.hex(),
            "ctx_tag_hex": ctx_tag.hex(),
        }

    def wrap_dek_for_passphrase(
        self,
        recipient_id: str,
        passphrase: str,
        *,
        role: str = "operator",
        kdf_n: int = DEFAULT_SCRYPT_N,
        kdf_r: int = DEFAULT_SCRYPT_R,
        kdf_p: int = DEFAULT_SCRYPT_P,
    ) -> dict[str, Any]:
        """Wrap the 256-bit DEK for a passphrase-based KEK (scrypt + HKDF domain-separated)."""
        rec_salt = os.urandom(16)
        raw_kek = _derive_scrypt_key(passphrase, rec_salt, kdf_n, kdf_r, kdf_p)
        kek = hkdf_sha256(
            raw_kek,
            rec_salt,
            _canonical_info("warpbit-v3", "kek-passphrase", self.model_id, self.bundle_id, recipient_id),
            32,
        )
        return self._wrap_dek_with_kek(
            recipient_id=recipient_id,
            kek=kek,
            rec_salt=rec_salt,
            kdf_meta={"alg": "scrypt", "n": kdf_n, "r": kdf_r, "p": kdf_p},
            role=role,
        )

    def wrap_dek_for_raw_key(
        self,
        recipient_id: str,
        raw_key_32b: bytes,
        *,
        role: str = "service_gateway",
    ) -> dict[str, Any]:
        """Wrap the 256-bit DEK for a 32-byte hardware/KMS/gateway session KEK (<1 ms)."""
        raw_b = bytes(raw_key_32b)
        if len(raw_b) != 32:
            raise ValueError("raw_key_32b must be exactly 32 bytes (256-bit)")
        rec_salt = os.urandom(16)
        kek = hkdf_sha256(
            raw_b,
            rec_salt,
            _canonical_info("warpbit-v3", "kek-raw-session", self.model_id, self.bundle_id, recipient_id),
            32,
        )
        return self._wrap_dek_with_kek(
            recipient_id=recipient_id,
            kek=kek,
            rec_salt=rec_salt,
            kdf_meta={"alg": "raw_session_hkdf", "n": 0, "r": 0, "p": 0},
            role=role,
        )

    @staticmethod
    def _try_unwrap_recipient(
        entry: dict[str, Any],
        model_id: str,
        bundle_id: bytes,
        *,
        passphrase: str | None,
        raw_key_32b: bytes | None,
    ) -> bytes | None:
        rid = str(entry["recipient_id"])
        kdf = entry["kdf"]
        alg = str(kdf["alg"])
        rec_salt = _parse_hex_fixed(entry, "salt_hex", 16)
        nonce = _parse_hex_fixed(entry, "nonce_hex", 12)
        ct_poly = _parse_hex_fixed(entry, "wrapped_dek_hex", 32 + POLY1305_TAG_BYTES)
        stored_ctx = _parse_hex_fixed(entry, "ctx_tag_hex", CTX_TAG_BYTES)

        if alg == "scrypt":
            if not isinstance(passphrase, str) or not passphrase:
                return None
            raw_kek = _derive_scrypt_key(passphrase, rec_salt, kdf["n"], kdf["r"], kdf["p"])
            kek = hkdf_sha256(
                raw_kek,
                rec_salt,
                _canonical_info("warpbit-v3", "kek-passphrase", model_id, bundle_id, rid),
                32,
            )
        elif alg == "raw_session_hkdf":
            if not isinstance(raw_key_32b, (bytes, bytearray)) or len(raw_key_32b) != 32:
                return None
            kek = hkdf_sha256(
                bytes(raw_key_32b),
                rec_salt,
                _canonical_info("warpbit-v3", "kek-raw-session", model_id, bundle_id, rid),
                32,
            )
        else:
            raise VaultTamperError(f"Unsupported recipient KDF algorithm: {alg!r}")

        aad = _wrap_aad(model_id, bundle_id, rid, alg, rec_salt)
        poly_tag = ct_poly[-POLY1305_TAG_BYTES:]
        calc_ctx = _compute_ctx_tag(kek, nonce, aad, poly_tag, domain="warpbit-v3-wrap-ctx")
        if not hmac.compare_digest(calc_ctx, stored_ctx):
            return None
        try:
            dek = ChaCha20Poly1305(kek).decrypt(nonce, ct_poly, aad)
        except InvalidTag:
            return None
        return dek if len(dek) == 32 else None

    # -------------------------------------------------------------------------
    # Dedicated Subkeys (Zero Raw Master-Key/DEK Reuse Across Primitives)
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
        """Authenticate complete manifest body (including KDF/recipients, bundle_id, and file SHA-256 inventory)."""
        body_no_mac = {k: v for k, v in manifest_body.items() if k != "bundle_mac_hmac_sha256"}
        canon = json.dumps(body_no_mac, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hmac.new(self._derive_manifest_mac_key(), canon, hashlib.sha256).hexdigest()

    def to_public_manifest(
        self,
        files_inventory: dict[str, dict[str, Any]] | None = None,
        *,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
        recipients: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Safe-to-write manifest containing ZERO plaintext key material, authenticated with HMAC-SHA256."""
        is_v3_env = recipients is not None or self.key_scheme == "dek_kek_envelope_v3"
        if is_v3_env:
            valid_recs = _validate_recipients_list(recipients)
            m: dict[str, Any] = {
                "schema": "warpbit_vault_v2_manifest",
                "version": VAULT_V3_MANIFEST_VERSION,
                "key_scheme": "dek_kek_envelope_v3",
                "envelope_version": VAULT_V2_ENVELOPE_VERSION,
                "mode": self.mode,
                "security_note": (
                    "STREAM+CTX ChaCha20-Poly1305 with DEK/KEK key wrapping (CMT-4 on both data and DEK slots)."
                    if self.mode == "vault_v2_aead"
                    else "NON_CRYPTO_OBFUSCATION_DEMO: keyed sign rotation alone is NOT standalone encryption."
                ),
                "envelope_scope_note": ENVELOPE_SCOPE_NOTE,
                "model_id": self.model_id,
                "bundle_id_hex": self.bundle_id.hex(),
                "salt_hex": self.salt.hex(),
                "recipients": valid_recs,
                "key_commitment_hmac_sha256": self.key_commitment(),
                "aead": "ChaCha20-Poly1305-STREAM-CTX" if self.mode == "vault_v2_aead" else "none",
                "chunk_bytes": chunk_bytes,
                "files": files_inventory if files_inventory is not None else {},
            }
        else:
            m = {
                "schema": "warpbit_vault_v2_manifest",
                "version": VAULT_V2_MANIFEST_VERSION,
                "key_scheme": "direct_v2",
                "envelope_version": VAULT_V2_ENVELOPE_VERSION,
                "mode": self.mode,
                "security_note": (
                    "STREAM+CTX ChaCha20-Poly1305 provides static confidentiality, integrity, and CMT-4 key commitment."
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
                "aead": "ChaCha20-Poly1305-STREAM-CTX" if self.mode == "vault_v2_aead" else "none",
                "chunk_bytes": chunk_bytes,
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

    def save_manifest(
        self,
        ckpt_dir: str | Path,
        *,
        seal_files: bool = True,
        allow_empty_manifest: bool = False,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
        recipients: list[dict[str, Any]] | None = None,
    ) -> Path:
        """Write authenticated `vault_v2_manifest.json`. Call AFTER exporting config/meta/.wbv2 files."""
        d = Path(ckpt_dir)
        d.mkdir(parents=True, exist_ok=True)
        inv = self._collect_bundle_files(d) if seal_files else {}
        has_wbv2 = any(k.endswith(".wbv2") for k in inv)
        if self.mode == "vault_v2_aead" and not has_wbv2 and not allow_empty_manifest:
            raise VaultTamperError(
                "Refusing to write unsealed/empty manifest in vault_v2_aead mode (V21-1 fail-closed). "
                "Export all .wbv2 files before calling seal_manifest()."
            )
        p = d / "vault_v2_manifest.json"
        p.write_text(
            json.dumps(
                self.to_public_manifest(files_inventory=inv, chunk_bytes=chunk_bytes, recipients=recipients),
                indent=2,
            ),
            encoding="utf-8",
        )
        return p

    def seal_manifest(self, ckpt_dir: str | Path, *, chunk_bytes: int = DEFAULT_CHUNK_BYTES) -> Path:
        """Seal single-line v2.2 manifest authenticating config, meta, and all `.wbv2` files."""
        return self.save_manifest(ckpt_dir, seal_files=True, allow_empty_manifest=False, chunk_bytes=chunk_bytes)

    def seal_envelope_manifest(
        self,
        ckpt_dir: str | Path,
        recipients: list[dict[str, Any]],
        *,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> Path:
        """Seal v3.0 DEK/KEK envelope manifest authenticating recipients, config, meta, and all `.wbv2` files."""
        return self.save_manifest(
            ckpt_dir,
            seal_files=True,
            allow_empty_manifest=False,
            chunk_bytes=chunk_bytes,
            recipients=recipients,
        )

    def rotate_envelope_recipients(
        self,
        ckpt_dir: str | Path,
        *,
        add_recipients: list[dict[str, Any]] | None = None,
        revoke_recipient_ids: set[str] | list[str] | None = None,
        expected_bundle_mac: str | None = None,
    ) -> Path:
        """Instant (<1 ms for raw keys) password/recipient rotation or revocation with ZERO `.wbv2` re-encryption."""
        if self.key_scheme != "dek_kek_envelope_v3":
            raise VaultError("rotate_envelope_recipients() requires a v3.0 DEK/KEK envelope handle")
        d = Path(ckpt_dir)
        m, _ = self.verify_and_read_bundle(d, expected_bundle_mac=expected_bundle_mac, verify_files=True)
        if m.get("version") != VAULT_V3_MANIFEST_VERSION:
            raise VaultTamperError("Cannot rotate recipients on a non-v3.0 manifest")

        revoke_set = set(revoke_recipient_ids or ())
        current = _validate_recipients_list(m.get("recipients"))
        updated: list[dict[str, Any]] = [r for r in current if r["recipient_id"] not in revoke_set]
        if add_recipients:
            by_id = {r["recipient_id"]: idx for idx, r in enumerate(updated)}
            for new_r in add_recipients:
                rid = new_r.get("recipient_id")
                if rid in by_id:
                    updated[by_id[rid]] = new_r  # in-place password/key rotation for existing recipient_id
                else:
                    updated.append(new_r)
        valid_updated = _validate_recipients_list(updated)

        chunk_bytes = int(m.get("chunk_bytes", DEFAULT_CHUNK_BYTES))
        new_manifest = self.to_public_manifest(
            files_inventory=m["files"],
            chunk_bytes=chunk_bytes,
            recipients=valid_updated,
        )
        mp = d / "vault_v2_manifest.json"
        mp.write_text(json.dumps(new_manifest, indent=2), encoding="utf-8")
        return mp

    def verify_and_read_bundle(
        self,
        ckpt_dir: str | Path,
        *,
        expected_commitment: str | None = None,
        expected_bundle_mac: str | None = None,
        verify_files: bool = True,
    ) -> tuple[dict[str, Any], dict[str, bytes]]:
        """Verify manifest HMAC, pinned commitment/bundle_mac, and file hashes; return verified static JSON bytes (anti-TOCTOU)."""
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

        if expected_bundle_mac is not None and not hmac.compare_digest(stored_mac, str(expected_bundle_mac)):
            raise VaultTamperError("Manifest bundle_mac does not match caller-pinned expected_bundle_mac")

        verified_static: dict[str, bytes] = {}
        if verify_files:
            inv = m.get("files")
            if not isinstance(inv, dict):
                raise VaultTamperError("Manifest missing files inventory")
            if self.mode == "vault_v2_aead":
                sealed_wbv2_init = [k for k in inv if isinstance(k, str) and k.endswith(".wbv2")]
                if not inv or not sealed_wbv2_init:
                    raise VaultTamperError(
                        "Empty or unsealed files inventory rejected in vault_v2_aead mode (V21-1 fail-open blocked)"
                    )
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
                    exp_sz = meta.get("size")
                    exp_sha = meta.get("sha256")
                    if not _is_strict_int(exp_sz) or not isinstance(exp_sha, str):
                        raise VaultTamperError(f"Malformed metadata for sealed file {rel!r}")
                    if rel in ("config.json", "warpbit_v6_meta.json"):
                        raw_static = fp.read_bytes()
                        sz = len(raw_static)
                        digest = hashlib.sha256(raw_static).hexdigest()
                        verified_static[rel] = raw_static
                    else:
                        digest, sz = _sha256_file(fp)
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
        return m, verified_static

    def verify_bundle_manifest(
        self,
        ckpt_dir: str | Path,
        *,
        expected_commitment: str | None = None,
        expected_bundle_mac: str | None = None,
        verify_files: bool = True,
    ) -> dict[str, Any]:
        """Verify manifest HMAC, optional pinned commitment/bundle_mac, and exact SHA-256 of sealed files."""
        m, _ = self.verify_and_read_bundle(
            ckpt_dir,
            expected_commitment=expected_commitment,
            expected_bundle_mac=expected_bundle_mac,
            verify_files=verify_files,
        )
        return m

    @classmethod
    def unlock_from_manifest(
        cls,
        ckpt_dir: str | Path,
        passphrase: str | None = None,
        raw_key_32b: bytes | None = None,
        *,
        recipient_id: str | None = None,
        expected_commitment: str | None = None,
        expected_bundle_mac: str | None = None,
        verify_files: bool = True,
        require_aead: bool = False,
        allow_insecure_ctf: bool = False,
    ) -> VaultKeyV2:
        """Auto-detect and unlock either v2.2 single-line manifest or v3.0 DEK/KEK envelope manifest."""
        d = Path(ckpt_dir)
        m = _read_manifest_dict(d / "vault_v2_manifest.json")

        ver = m.get("version")
        if (
            m.get("schema") != "warpbit_vault_v2_manifest"
            or not _is_strict_int(ver)
            or ver not in (VAULT_V2_MANIFEST_VERSION, VAULT_V3_MANIFEST_VERSION)
        ):
            raise VaultTamperError(f"Invalid VaultKey manifest schema or version: {ver!r}")
        salt = _parse_hex_fixed(m, "salt_hex", 16)
        bundle_id = _parse_hex_fixed(m, "bundle_id_hex", 16)

        model_id = m.get("model_id")
        mode = m.get("mode")
        if not isinstance(model_id, str) or not model_id or mode not in ("public", "vault_v2_aead", "vault_v2_ctf"):
            raise VaultTamperError(f"Invalid manifest model_id={model_id!r} or mode={mode!r}")
        if require_aead and mode != "vault_v2_aead":
            raise VaultTamperError(f"AEAD required, but manifest declares mode={mode!r}")

        if ver == VAULT_V2_MANIFEST_VERSION:
            kdf = m.get("kdf")
            if not isinstance(kdf, dict):
                raise VaultTamperError("Malformed manifest: 'kdf' must be a JSON object")
            alg = kdf.get("alg")
            if alg == "raw_session_hkdf":
                if raw_key_32b is None:
                    raise VaultAuthError("Manifest requires `raw_key_32b` (raw_session_hkdf), not passphrase.")
                if not isinstance(raw_key_32b, (bytes, bytearray)) or len(raw_key_32b) != 32:
                    raise VaultAuthError("`raw_key_32b` must be exactly 32 bytes.")
                vk = cls.from_raw_key(
                    bytes(raw_key_32b),
                    model_id=model_id,
                    salt=salt,
                    mode=mode,
                    bundle_id=bundle_id,
                    allow_insecure_ctf=allow_insecure_ctf,
                )
            elif alg == "scrypt":
                if not isinstance(passphrase, str) or not passphrase:
                    raise VaultAuthError("Manifest requires non-empty `passphrase` (scrypt) to unlock VaultKey.")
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
                    allow_insecure_ctf=allow_insecure_ctf,
                )
            else:
                raise VaultTamperError(f"Unsupported or tampered manifest KDF algorithm: {alg!r}")
        else:
            # v3.0 DEK/KEK multi-recipient envelope unlock
            if passphrase is None and raw_key_32b is None:
                raise VaultAuthError("Must supply `passphrase` or `raw_key_32b` to unlock v3.0 envelope manifest.")
            if raw_key_32b is not None and (not isinstance(raw_key_32b, (bytes, bytearray)) or len(raw_key_32b) != 32):
                raise VaultAuthError("`raw_key_32b` must be exactly 32 bytes.")
            recipients = _validate_recipients_list(m.get("recipients"))
            if recipient_id is not None:
                candidates = [r for r in recipients if r["recipient_id"] == recipient_id]
                if not candidates:
                    raise VaultAuthError(f"Recipient {recipient_id!r} not found or revoked in manifest.")
            else:
                candidates = recipients

            unlocked_dek: bytes | None = None
            scrypt_trials = 0
            for entry in candidates:
                alg = entry["kdf"]["alg"]
                if alg == "scrypt":
                    if not passphrase:
                        continue
                    if recipient_id is None:
                        scrypt_trials += 1
                        if scrypt_trials > MAX_UNNAMED_SCRYPT_TRIALS:
                            raise VaultAuthError(
                                f"Exceeded {MAX_UNNAMED_SCRYPT_TRIALS} unnamed scrypt trials; pass explicit `recipient_id`."
                            )
                elif alg == "raw_session_hkdf" and raw_key_32b is None:
                    continue
                dek = cls._try_unwrap_recipient(
                    entry, model_id, bundle_id, passphrase=passphrase, raw_key_32b=raw_key_32b
                )
                if dek is not None:
                    unlocked_dek = dek
                    break
            if unlocked_dek is None:
                raise VaultAuthError(
                    f"VaultKey v3.0 envelope unwrap failed for model_id={model_id!r} (wrong/revoked credential)."
                )
            vk = cls.create_envelope(
                model_id=model_id,
                mode=mode,
                dek_32b=unlocked_dek,
                salt=salt,
                bundle_id=bundle_id,
                allow_insecure_ctf=allow_insecure_ctf,
            )

        expected = m.get("key_commitment_hmac_sha256")
        if not isinstance(expected, str) or len(expected) != 64:
            raise VaultTamperError("Malformed manifest: invalid key_commitment_hmac_sha256")
        if not hmac.compare_digest(vk.key_commitment(), expected):
            raise VaultAuthError(f"VaultKey authentication failed for model_id={model_id!r} (wrong key/passphrase).")

        vk.verify_bundle_manifest(
            d,
            expected_commitment=expected_commitment,
            expected_bundle_mac=expected_bundle_mac,
            verify_files=verify_files,
        )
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
    # STREAM + CTX Chunked ChaCha20-Poly1305 AEAD File Envelope (`.wbv2` v3)
    # -------------------------------------------------------------------------
    def _derive_file_key(self, file_tag: str, file_salt: bytes | None = None) -> bytes:
        if file_salt is None:
            return hkdf_sha256(
                self.master_key,
                self.salt,
                _canonical_info("warpbit-v2", "file", self.model_id, self.bundle_id, file_tag),
                32,
            )
        if len(file_salt) != 16:
            raise ValueError("file_salt must be exactly 16 bytes")
        return hkdf_sha256(
            self.master_key,
            self.salt + file_salt,
            _canonical_info("warpbit-v22", "stream-ctx-file", self.model_id, self.bundle_id, file_tag),
            32,
        )

    def encrypt_stream(
        self,
        plaintext: bytes | bytearray | memoryview,
        out_stream: BinaryIO,
        file_tag: str,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> int:
        """Stream-encrypt into STREAM+CTX `.wbv2` v3 envelope with per-file random `file_salt`."""
        if not _is_strict_int(chunk_bytes) or chunk_bytes <= 0 or chunk_bytes > MAX_CHUNK_BYTES:
            raise ValueError(f"chunk_bytes must be an integer in [1, {MAX_CHUNK_BYTES}]")
        mv = memoryview(plaintext)
        total_len = len(mv)
        n_chunks = max(1, (total_len + chunk_bytes - 1) // chunk_bytes)
        file_salt = os.urandom(16)
        file_key = self._derive_file_key(file_tag, file_salt=file_salt)
        aead = ChaCha20Poly1305(file_key)

        header = struct.pack(
            _V3_HDR_FMT,
            VAULT_V2_MAGIC,
            VAULT_V2_ENVELOPE_VERSION,
            file_salt,
            total_len,
            n_chunks,
            chunk_bytes,
        )
        out_stream.write(header)
        written = len(header)
        for ci in range(n_chunks):
            start = ci * chunk_bytes
            chunk = bytes(mv[start : start + chunk_bytes])
            is_final = 1 if (ci == n_chunks - 1) else 0
            nonce = _stream_nonce(ci, is_final)
            aad = header + _canonical_info(
                "warpbit-v22-aad", self.model_id, self.bundle_id, file_tag, str(ci), str(is_final)
            )
            ct_poly = aead.encrypt(nonce, chunk, aad)
            poly_tag = ct_poly[-POLY1305_TAG_BYTES:]
            ctx_tag = _compute_ctx_tag(file_key, nonce, aad, poly_tag)
            frame_len = len(ct_poly) + CTX_TAG_BYTES
            out_stream.write(struct.pack("<I", frame_len))
            out_stream.write(ct_poly)
            out_stream.write(ctx_tag)
            written += 4 + frame_len
        return written

    def encrypt_bytes(self, plaintext: bytes, file_tag: str, chunk_bytes: int = DEFAULT_CHUNK_BYTES) -> bytes:
        """Encrypt arbitrary bytes into a self-describing STREAM+CTX `.wbv2` v3 envelope."""
        buf = io.BytesIO()
        self.encrypt_stream(plaintext, buf, file_tag=file_tag, chunk_bytes=chunk_bytes)
        return buf.getvalue()

    def decrypt_stream(
        self,
        in_stream: BinaryIO,
        file_tag: str,
        *,
        total_stream_bytes: int | None = None,
        expected_chunk_bytes: int | None = None,
    ) -> bytes:
        """Authenticate and decrypt a STREAM+CTX `.wbv2` v3 stream directly into a pre-allocated buffer."""
        header = _read_exact(in_stream, _V3_HDR_SIZE, "header")
        magic, ver, file_salt, total_len, n_chunks, chunk_bytes = struct.unpack(_V3_HDR_FMT, header)
        if magic != VAULT_V2_MAGIC or ver != VAULT_V2_ENVELOPE_VERSION:
            raise VaultTamperError(
                f"Invalid or unsupported .wbv2 magic/version (got ver={ver}, required v{VAULT_V2_ENVELOPE_VERSION} STREAM+CTX)"
            )
        if chunk_bytes <= 0 or chunk_bytes > MAX_CHUNK_BYTES:
            raise VaultTamperError(f"Invalid .wbv2 chunk_bytes={chunk_bytes}")
        if expected_chunk_bytes is not None and chunk_bytes != expected_chunk_bytes:
            raise VaultTamperError(
                f"Header chunk_bytes={chunk_bytes} mismatches manifest chunk_bytes={expected_chunk_bytes}"
            )
        expected_chunks = max(1, (total_len + chunk_bytes - 1) // chunk_bytes)
        if n_chunks != expected_chunks:
            raise VaultTamperError(f"Header mismatch: n_chunks={n_chunks} vs expected {expected_chunks}")

        expected_total_stream = _V3_HDR_SIZE + total_len + n_chunks * (4 + V3_FRAME_OVERHEAD)
        if total_stream_bytes is not None and total_stream_bytes != expected_total_stream:
            raise VaultTamperError(
                f"Envelope byte-size mismatch: actual={total_stream_bytes} vs exact STREAM+CTX size={expected_total_stream}"
            )

        file_key = self._derive_file_key(file_tag, file_salt=file_salt)
        aead = ChaCha20Poly1305(file_key)
        out = bytearray(total_len)
        out_mv = memoryview(out)
        written = 0

        for ci in range(n_chunks):
            is_final = 1 if (ci == n_chunks - 1) else 0
            expected_pt_len = (total_len - ci * chunk_bytes) if is_final else chunk_bytes
            expected_frame_len = expected_pt_len + V3_FRAME_OVERHEAD

            (frame_len,) = struct.unpack("<I", _read_exact(in_stream, 4, f"chunk {ci} length"))
            if frame_len != expected_frame_len:
                raise VaultTamperError(
                    f"Exact chunk length violation at chunk {ci}: got {frame_len}, expected {expected_frame_len}"
                )
            frame = _read_exact(in_stream, frame_len, f"chunk {ci} payload")
            ct_poly = frame[:-CTX_TAG_BYTES]
            stored_ctx_tag = frame[-CTX_TAG_BYTES:]
            poly_tag = ct_poly[-POLY1305_TAG_BYTES:]

            nonce = _stream_nonce(ci, is_final)
            aad = header + _canonical_info(
                "warpbit-v22-aad", self.model_id, self.bundle_id, file_tag, str(ci), str(is_final)
            )
            calc_ctx_tag = _compute_ctx_tag(file_key, nonce, aad, poly_tag)
            if not hmac.compare_digest(calc_ctx_tag, stored_ctx_tag):
                raise VaultTamperError(
                    f"CTX key-commitment verification failed on {file_tag!r} chunk {ci} "
                    "(tampered, wrong key, or multi-key ambiguity)"
                )
            try:
                pt = aead.decrypt(nonce, ct_poly, aad)
            except InvalidTag as exc:
                raise VaultTamperError(
                    f"AEAD Poly1305 authentication failed on {file_tag!r} chunk {ci} "
                    "(tampered, rolled-back, or wrong key/file_tag)"
                ) from exc
            if len(pt) != expected_pt_len:
                raise VaultTamperError(f"Decrypted chunk {ci} length mismatch")
            out_mv[written : written + expected_pt_len] = pt
            written += expected_pt_len

        trailing = in_stream.read(1)
        if trailing or written != total_len:
            raise VaultTamperError("Trailing bytes or length mismatch in .wbv2 envelope")
        out_mv.release()
        return bytes(out)

    def decrypt_bytes(
        self,
        ciphertext: bytes | bytearray | memoryview,
        file_tag: str,
        *,
        expected_chunk_bytes: int | None = None,
    ) -> bytes:
        """Authenticate and decrypt a `.wbv2` envelope completely in RAM (no temp files on disk)."""
        if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
            raise VaultTamperError("Ciphertext must be bytes-like")
        raw = bytes(ciphertext)
        return self.decrypt_stream(
            io.BytesIO(raw),
            file_tag=file_tag,
            total_stream_bytes=len(raw),
            expected_chunk_bytes=expected_chunk_bytes,
        )

    def save_encrypted_tensors(
        self,
        tensors: dict[str, torch.Tensor],
        out_path: str | Path,
        file_tag: str,
        *,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> Path:
        """Serialize tensors via safetensors in RAM and stream-write authenticated `.wbv2` ciphertext to disk."""
        cpu_tensors = {k: v.detach().cpu().contiguous() for k, v in tensors.items()}
        raw_st = safetensors_save(cpu_tensors)
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("wb") as f:
            self.encrypt_stream(raw_st, f, file_tag=file_tag, chunk_bytes=chunk_bytes)
        return p

    def load_encrypted_tensors(
        self,
        in_path: str | Path,
        file_tag: str,
        *,
        expected_chunk_bytes: int | None = None,
    ) -> dict[str, torch.Tensor]:
        """Stream-decrypt `.wbv2` file purely in RAM (zero plaintext on disk) and return CPU tensor dict."""
        p = Path(in_path)
        file_sz = p.stat().st_size
        with p.open("rb") as f:
            raw_st = self.decrypt_stream(
                f,
                file_tag=file_tag,
                total_stream_bytes=file_sz,
                expected_chunk_bytes=expected_chunk_bytes,
            )
        return safetensors_load(raw_st)


# Clean v3.0 alias (100% compatible with existing VaultKeyV2 imports)
VaultKeyV3 = VaultKeyV2
