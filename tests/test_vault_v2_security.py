"""Comprehensive Zero-Assert (python -O safe) & pytest Security Test Suite for WarpBit VaultKey v2.1."""
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import time
import unicodedata
from pathlib import Path

import torch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from warpbit_vault.vault_v2 import (
    VaultAuthError,
    VaultError,
    VaultKeyV2,
    VaultTamperError,
    register_global_256s_codebook_keys,
    reset_global_256s_codebook_guard,
)

FAST_N = 1 << 14


def demand(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"[SECURITY TEST FAIL] {msg}")


def expect_raises(exc_type: type[BaseException], fn, label: str) -> None:
    try:
        fn()
    except exc_type:
        return
    except Exception as exc:
        raise RuntimeError(f"[SECURITY TEST FAIL] {label}: expected {exc_type.__name__}, got {type(exc).__name__}: {exc}") from exc
    raise RuntimeError(f"[SECURITY TEST FAIL] {label}: did NOT raise {exc_type.__name__}")


def test_aead_positive_controls_and_empty_payload() -> None:
    vk = VaultKeyV2.from_passphrase("aead-secret-2026", model_id="med-32b", kdf_n=FAST_N)
    # Multi-chunk roundtrip
    pt = os.urandom(10_000)
    ct = vk.encrypt_bytes(pt, "layers/layer_00", chunk_bytes=4096)
    demand(vk.decrypt_bytes(ct, "layers/layer_00") == pt, "AEAD multi-chunk roundtrip")
    # Empty plaintext edge case
    ct_empty = vk.encrypt_bytes(b"", "empty_tag", chunk_bytes=4096)
    demand(vk.decrypt_bytes(ct_empty, "empty_tag") == b"", "AEAD empty plaintext roundtrip")

    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct[:-5] + bytes([ct[-5] ^ 1]) + ct[-4:], "layers/layer_00"), "payload bit-flip")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct[:20] + bytes([ct[20] ^ 1]) + ct[21:], "layers/layer_00"), "header bit-flip")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct[: 40 + 2 * (4 + 4096 + 16)], "layers/layer_00"), "chunk truncation")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct + b"\x00" * 8, "layers/layer_00"), "trailing bytes")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct, "layers/layer_01"), "file_tag swap")

    # Forged huge n_chunks must fail in <50ms
    t0 = time.perf_counter()
    forged = struct.pack("<8sB3x12sQQI", b"WBV2AEAD", 2, b"\x00" * 12, 100, 1 << 50, 4096) + b"\x00" * 64
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(forged, "layers/layer_00"), "forged n_chunks")
    demand((time.perf_counter() - t0) < 0.05, "forged n_chunks took too long")


def test_h1_m1_m2_bundle_downgrade_rollback_and_config_mac() -> None:
    salt = os.urandom(16)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d1, d2, d_plain = root / "v1", root / "v2", root / "plain"
        for d in (d1, d2, d_plain):
            (d / "layers").mkdir(parents=True)

        vk1 = VaultKeyV2.from_passphrase("release-key", model_id="med-32b", salt=salt, kdf_n=FAST_N)
        vk2 = VaultKeyV2.from_passphrase("release-key", model_id="med-32b", salt=salt, kdf_n=FAST_N)
        demand(vk1.bundle_id != vk2.bundle_id, "Distinct exports must get unique bundle_id")

        cfg_ok = json.dumps({"num_hidden_layers": 2})
        meta_ok = json.dumps({"rotation": "rand_sign_h128_keyed_v2"})
        for d in (d1, d2, d_plain):
            (d / "config.json").write_text(cfg_ok, encoding="utf-8")
            (d / "warpbit_v6_meta.json").write_text(meta_ok, encoding="utf-8")

        p1 = vk1.save_encrypted_tensors({"w": torch.zeros(4, 4, dtype=torch.float16)}, d1 / "layers/layer_00.wbv2", "layers/layer_00")
        p2 = vk2.save_encrypted_tensors({"w": torch.ones(4, 4, dtype=torch.float16)}, d2 / "layers/layer_00.wbv2", "layers/layer_00")
        vk1.seal_manifest(d1)
        vk2.seal_manifest(d2)

        commit = vk2.key_commitment()
        u2 = VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key", expected_commitment=commit, require_aead=True)
        demand(u2.bundle_id == vk2.bundle_id, "Unlocked bundle_id mismatch")

        # H1: Missing manifest & mismatched pinned commitment
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d_plain, passphrase="release-key"), "H1 missing manifest")
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key", expected_commitment="0" * 64), "H1 pinned commitment")

        # M1: Cross-version rollback blocked at both AEAD and manifest MAC layers
        expect_raises(VaultTamperError, lambda: vk2.load_encrypted_tensors(p1, "layers/layer_00"), "M1 AEAD rollback")
        orig_p2 = p2.read_bytes()
        p2.write_bytes(p1.read_bytes())
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key"), "M1 manifest rollback")
        p2.write_bytes(orig_p2)

        # M2: Config tampering, meta tampering, and extra unsealed .wbv2 injection
        (d2 / "config.json").write_text(json.dumps({"num_hidden_layers": 1}), encoding="utf-8")
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key"), "M2 config tamper")
        (d2 / "config.json").write_text(cfg_ok, encoding="utf-8")
        (d2 / "warpbit_v6_meta.json").write_text(json.dumps({"rotation": "f2_chirp"}), encoding="utf-8")
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key"), "M2 meta tamper")
        (d2 / "warpbit_v6_meta.json").write_text(meta_ok, encoding="utf-8")
        extra = d2 / "layers" / "layer_99.wbv2"
        extra.write_bytes(b"rogue")
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key"), "M2 extra .wbv2 injection")
        extra.unlink()


def test_m4_and_p1_malformed_manifest_fuzz_and_kdf_dos() -> None:
    """Every malformed manifest must raise VaultError in <50ms (zero unhandled crashes, zero DoS)."""
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        mp = d / "vault_v2_manifest.json"
        malformed_payloads = [
            b"",
            b"not-json{",
            b"[]",
            b"123",
            b'"just a string"',
            json.dumps({"schema": "warpbit_vault_v2_manifest", "version": "bad-int"}).encode(),
            json.dumps({"schema": "warpbit_vault_v2_manifest", "version": True}).encode(),
            json.dumps({
                "schema": "warpbit_vault_v2_manifest",
                "version": 2,
                "mode": "vault_v2_aead",
                "model_id": "m",
                "salt_hex": "00" * 16,
                "bundle_id_hex": "11" * 16,
                "kdf": ["not-a-dict"],
            }).encode(),
            json.dumps({
                "schema": "warpbit_vault_v2_manifest",
                "version": 2,
                "mode": "vault_v2_aead",
                "model_id": "m",
                "salt_hex": "00" * 16,
                "bundle_id_hex": "11" * 16,
                "kdf": {"alg": "scrypt", "n": FAST_N, "r": True, "p": True},
            }).encode(),
            json.dumps({
                "schema": "warpbit_vault_v2_manifest",
                "version": 2,
                "mode": "vault_v2_aead",
                "model_id": "m",
                "salt_hex": "00" * 16,
                "bundle_id_hex": "11" * 16,
                "kdf": {"alg": "scrypt", "n": 1 << 30, "r": 8, "p": 1},
            }).encode(),
            json.dumps({
                "schema": "warpbit_vault_v2_manifest",
                "version": 2,
                "mode": "vault_v2_aead",
                "model_id": "m",
                "salt_hex": "00" * 16,
                "bundle_id_hex": "11" * 16,
                "kdf": {"alg": "scrypt", "n": FAST_N, "r": 8, "p": 32},
            }).encode(),
        ]
        for idx, raw in enumerate(malformed_payloads):
            mp.write_bytes(raw)
            t0 = time.perf_counter()
            expect_raises(VaultError, lambda: VaultKeyV2.unlock_from_manifest(d, passphrase="pw"), f"fuzz manifest #{idx}")
            demand((time.perf_counter() - t0) < 0.05, f"fuzz manifest #{idx} exceeded 50ms")


def test_l1_m3_nfkc_and_raw_session_key() -> None:
    salt = os.urandom(16)
    bid = os.urandom(16)
    a = VaultKeyV2.from_passphrase("shared-pass", model_id="tenantA|layer_0", salt=salt, kdf_n=FAST_N, bundle_id=bid)
    b = VaultKeyV2.from_passphrase("shared-pass", model_id="tenantA", salt=salt, kdf_n=FAST_N, bundle_id=bid)
    demand(a.derive_randh128_masks("mlp.down_proj") != b.derive_randh128_masks("layer_0|mlp.down_proj"), "L1 mask collision")
    demand(a._derive_file_key("x") != b._derive_file_key("layer_0|x"), "L1 file-key collision")

    pw_nfc = unicodedata.normalize("NFC", "caf\u00e9-2026")
    pw_nfd = unicodedata.normalize("NFD", "caf\u00e9-2026")
    demand(pw_nfc != pw_nfd, "NFC and NFD must differ")
    v1 = VaultKeyV2.from_passphrase(pw_nfc, model_id="m", salt=salt, kdf_n=FAST_N, bundle_id=bid)
    v2 = VaultKeyV2.from_passphrase(pw_nfd, model_id="m", salt=salt, kdf_n=FAST_N, bundle_id=bid)
    demand(v1.master_key == v2.master_key, "Unicode NFKC passphrase parity")

    # Raw session key rejects passphrase cleanly with VaultAuthError
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        rk = os.urandom(32)
        vs = VaultKeyV2.from_raw_key(rk, model_id="sess-node")
        vs.save_manifest(d)
        demand(VaultKeyV2.unlock_from_manifest(d, raw_key_32b=rk).master_key == vs.master_key, "raw key unlock")
        expect_raises(VaultAuthError, lambda: VaultKeyV2.unlock_from_manifest(d, passphrase="wrong-mode"), "raw key vs passphrase")

    # M3: 256S global codebook conflict guard
    reset_global_256s_codebook_guard()
    try:
        ka = a.derive_codebook_keys_v2("global_256s_v1compat")
        kb = b.derive_codebook_keys_v2("global_256s_v1compat")
        register_global_256s_codebook_keys(ka, "model-A")
        register_global_256s_codebook_keys(ka, "model-A-repeat")
        expect_raises(VaultError, lambda: register_global_256s_codebook_keys(kb, "model-B"), "M3 256S conflict")
    finally:
        reset_global_256s_codebook_guard()


def test_committed_challenges_hygiene() -> None:
    """Verify committed challenge bundles exist and leak zero secret strings or tensor names in Stage-2 .wbv2."""
    s1 = ROOT / "challenges" / "stage1_warmup_rotation_obfuscation"
    s2 = ROOT / "challenges" / "stage2_main_aead_vault"
    if not s1.is_dir() or not s2.is_dir():
        return
    demand((s1 / "base_weight_public.safetensors").is_file(), "Stage-1 base weight missing")
    demand((s1 / "finetuned_rotated_h4.safetensors").is_file(), "Stage-1 rotated weight missing")
    for rel in ("release_v1_0", "release_v1_1"):
        rdir = s2 / rel
        demand((rdir / "vault_v2_manifest.json").is_file(), f"{rel} manifest missing")
        for wb in rdir.rglob("*.wbv2"):
            raw = wb.read_bytes()
            for leaked in (b"FLAG{", b"challenge_flag", b"v08_wsal", b"v08_cidx", b"qkv_proj"):
                demand(leaked not in raw, f"Side-channel leak {leaked!r} found in {wb}")


if __name__ == "__main__":
    test_aead_positive_controls_and_empty_payload()
    test_h1_m1_m2_bundle_downgrade_rollback_and_config_mac()
    test_m4_and_p1_malformed_manifest_fuzz_and_kdf_dos()
    test_l1_m3_nfkc_and_raw_session_key()
    test_committed_challenges_hygiene()
    print("ALL WARPBIT VAULTKEY v2.1 SECURITY & FUZZ TESTS PASSED (python -O).")
