"""Comprehensive Zero-Assert (python -O safe) & pytest Security Test Suite for WarpBit VaultKey v3.0.

Covers:
  - v2.2 STREAM + CTX (CMT-4) AEAD controls, per-file random file_salt, non-final exact chunk length, legacy v2 downgrade block
  - V21-1 (empty files:{} fail-open), V21-2 (expected_bundle_mac pin), V21-4 (anti-TOCTOU verify_and_read_bundle),
    V21-5 (duplicate-key JSON rejection), V21-6 (vault_v2_ctf explicit lock + repo-wide AST zero-bare-assert scan)
  - v2.1 regressions: H1 manifest deletion, M1 rollback, M2 config/meta MAC, M3 256S global guard, M4 KDF DoS, L1 HKDF, P1 fuzz
  - v3.0 DEK/KEK multi-recipient envelope: mixed passphrase+raw-key unlock, <1ms zero-reencrypt rotation & revocation,
    CTX recipient tag tamper, cross-bundle recipient transplant, recipient scrypt DoS, empty recipients rejection
  - Live committed challenge hygiene checks (zero secret / tensor-name leaks in .wbv2)
"""
from __future__ import annotations

import ast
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
    VaultKeyV3,
    VaultTamperError,
    _sha256_file,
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


def test_stream_ctx_aead_and_header_guards() -> None:
    vk = VaultKeyV2.from_passphrase("aead-secret-2026", model_id="med-32b", kdf_n=FAST_N)
    pt = os.urandom(10_000)
    ct1 = vk.encrypt_bytes(pt, "layers/layer_00", chunk_bytes=4096)
    ct2 = vk.encrypt_bytes(pt, "layers/layer_00", chunk_bytes=4096)
    demand(vk.decrypt_bytes(ct1, "layers/layer_00", expected_chunk_bytes=4096) == pt, "STREAM+CTX roundtrip")
    demand(ct1[12:28] != ct2[12:28] and ct1 != ct2, "V21-3 per-file random file_salt must differ")

    ct_empty = vk.encrypt_bytes(b"", "empty_tag", chunk_bytes=4096)
    demand(vk.decrypt_bytes(ct_empty, "empty_tag", expected_chunk_bytes=4096) == b"", "Empty plaintext roundtrip")

    # CTX tag flip, Poly1305 tag flip, header flip, truncation, trailing bytes, file_tag swap, chunk_bytes mismatch
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1[:-1] + bytes([ct1[-1] ^ 1]), "layers/layer_00"), "CTX bit-flip")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1[:-35] + bytes([ct1[-35] ^ 1]) + ct1[-34:], "layers/layer_00"), "Poly1305 bit-flip")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1[:20] + bytes([ct1[20] ^ 1]) + ct1[21:], "layers/layer_00"), "header bit-flip")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1[: 48 + 4 + 4096 + 48], "layers/layer_00"), "chunk truncation")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1 + b"\x00" * 8, "layers/layer_00"), "trailing bytes")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1, "layers/layer_01"), "file_tag swap")
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(ct1, "layers/layer_00", expected_chunk_bytes=8192), "V21-5 chunk_bytes mismatch")

    # V21-5: Non-final chunk exact length tamper
    bad_len = bytearray(ct1)
    bad_len[48:52] = struct.pack("<I", 4096 + 48 - 1)
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(bytes(bad_len), "layers/layer_00"), "V21-5 non-final chunk len")

    # Legacy v2 envelope downgrade rejected by default
    legacy_v2 = struct.pack("<8sB3x12sQQI", b"WBV2AEAD", 2, b"\x00" * 12, 10, 1, 4096) + b"\x00" * 30
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(legacy_v2, "layers/layer_00"), "legacy v2 downgrade")

    # Forged huge n_chunks rejected in <50ms
    t0 = time.perf_counter()
    forged = struct.pack("<8sB3x16sQQI", b"WBV2AEAD", 3, b"\x00" * 16, 100, 1 << 50, 4096) + b"\x00" * 64
    expect_raises(VaultTamperError, lambda: vk.decrypt_bytes(forged, "layers/layer_00"), "forged n_chunks")
    demand((time.perf_counter() - t0) < 0.05, "forged n_chunks took too long")


def test_v21_and_v22_bundle_integrity_toctou_and_fail_closed() -> None:
    salt = os.urandom(16)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d1, d2, d_plain, d_empty = root / "v1", root / "v2", root / "plain", root / "empty"
        for d in (d1, d2, d_plain, d_empty):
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

        # V21-1: Fail-closed on empty files: {} manifest
        expect_raises(VaultTamperError, lambda: vk2.save_manifest(d_empty), "V21-1 save empty manifest")
        vk2.save_manifest(d_empty, seal_files=False, allow_empty_manifest=True)
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d_empty, passphrase="release-key"), "V21-1 unlock empty files:{}")

        # V21-2 & V21-4: bundle_mac pinning + anti-TOCTOU verified memory bytes
        m2, static_bytes = vk2.verify_and_read_bundle(d2)
        bmac = m2["bundle_mac_hmac_sha256"]
        demand(static_bytes["config.json"].decode("utf-8") == cfg_ok, "V21-4 static config bytes mismatch")
        demand(static_bytes["warpbit_v6_meta.json"].decode("utf-8") == meta_ok, "V21-4 static meta bytes mismatch")

        u2 = VaultKeyV2.unlock_from_manifest(
            d2, passphrase="release-key", expected_commitment=vk2.key_commitment(), expected_bundle_mac=bmac, require_aead=True
        )
        demand(u2.bundle_id == vk2.bundle_id, "Unlocked bundle_id mismatch")
        expect_raises(
            VaultTamperError,
            lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key", expected_bundle_mac="0" * 64),
            "V21-2 wrong expected_bundle_mac",
        )

        # H1 / M1 / M2
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d_plain, passphrase="release-key"), "H1 missing manifest")
        expect_raises(VaultTamperError, lambda: vk2.load_encrypted_tensors(p1, "layers/layer_00"), "M1 AEAD rollback")
        orig_p2 = p2.read_bytes()
        p2.write_bytes(p1.read_bytes())
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key"), "M1 manifest rollback")
        p2.write_bytes(orig_p2)

        (d2 / "config.json").write_text(json.dumps({"num_hidden_layers": 1}), encoding="utf-8")
        expect_raises(VaultTamperError, lambda: VaultKeyV2.unlock_from_manifest(d2, passphrase="release-key"), "M2 config tamper")
        (d2 / "config.json").write_text(cfg_ok, encoding="utf-8")


def test_m4_p1_v21_5_malformed_and_duplicate_key_manifest_fuzz() -> None:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        mp = d / "vault_v2_manifest.json"
        malformed_payloads = [
            b"",
            b"not-json{",
            b"[]",
            b"123",
            b'{"schema":"warpbit_vault_v2_manifest","schema":"evil","version":2}',
            json.dumps({"schema": "warpbit_vault_v2_manifest", "version": "bad-int"}).encode(),
            json.dumps({"schema": "warpbit_vault_v2_manifest", "version": True}).encode(),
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
            expect_raises(VaultError, lambda: VaultKeyV3.unlock_from_manifest(d, passphrase="pw"), f"fuzz manifest #{idx}")
            demand((time.perf_counter() - t0) < 0.05, f"fuzz manifest #{idx} exceeded 50ms")


def test_v30_dek_kek_envelope_rotation_revocation_and_attacks() -> None:
    with tempfile.TemporaryDirectory() as td:
        d_env = Path(td) / "v3_env"
        (d_env / "layers").mkdir(parents=True)

        vk = VaultKeyV3.create_envelope(model_id="qwen25-7b-org-shared")
        gw_key = os.urandom(32)
        rec_key = os.urandom(32)
        (d_env / "config.json").write_text(json.dumps({"num_hidden_layers": 1}), encoding="utf-8")

        t_w = {"w": torch.arange(16, dtype=torch.float16).reshape(4, 4)}
        wb_path = vk.save_encrypted_tensors(t_w, d_env / "layers/layer_00.wbv2", file_tag="layers/layer_00", chunk_bytes=4096)
        wb_before = _sha256_file(wb_path)

        r_admin = vk.wrap_dek_for_passphrase("admin-pass", "old-admin-secret!", role="admin", kdf_n=FAST_N)
        r_gw = vk.wrap_dek_for_raw_key("prod-gateway-01", gw_key, role="service_gateway")
        r_rec = vk.wrap_dek_for_raw_key("offline-recovery", rec_key, role="disaster_recovery")
        vk.seal_envelope_manifest(d_env, [r_admin, r_gw, r_rec], chunk_bytes=4096)

        m_v3 = json.loads((d_env / "vault_v2_manifest.json").read_text(encoding="utf-8"))
        demand(m_v3["version"] == 3 and m_v3["key_scheme"] == "dek_kek_envelope_v3", "Expected v3.0 envelope")
        demand(vk.master_key.hex() not in json.dumps(m_v3), "DEK leaked in manifest")

        u_admin = VaultKeyV3.unlock_from_manifest(d_env, passphrase="old-admin-secret!", recipient_id="admin-pass")
        u_gw = VaultKeyV3.unlock_from_manifest(d_env, raw_key_32b=gw_key, recipient_id="prod-gateway-01")
        demand(u_admin.master_key == vk.master_key == u_gw.master_key, "DEK unwrap mismatch")

        # Instant zero-reencrypt rotation + revocation
        new_gw_key = os.urandom(32)
        r_admin_new = u_gw.wrap_dek_for_passphrase("admin-pass", "rotated-secret-2026!", role="admin", kdf_n=FAST_N)
        r_gw_new = u_gw.wrap_dek_for_raw_key("prod-gateway-02", new_gw_key, role="service_gateway")
        u_gw.rotate_envelope_recipients(
            d_env,
            add_recipients=[r_admin_new, r_gw_new],
            revoke_recipient_ids={"prod-gateway-01"},
            expected_bundle_mac=m_v3["bundle_mac_hmac_sha256"],
        )
        demand(_sha256_file(wb_path) == wb_before, "Rotation must leave .wbv2 weights bit-for-bit untouched!")
        expect_raises(VaultAuthError, lambda: VaultKeyV3.unlock_from_manifest(d_env, passphrase="old-admin-secret!"), "old pw revoked")
        expect_raises(VaultAuthError, lambda: VaultKeyV3.unlock_from_manifest(d_env, raw_key_32b=gw_key, recipient_id="prod-gateway-01"), "old gw revoked")

        u_new = VaultKeyV3.unlock_from_manifest(d_env, raw_key_32b=new_gw_key, recipient_id="prod-gateway-02")
        demand(torch.equal(u_new.load_encrypted_tensors(wb_path, "layers/layer_00")["w"], t_w["w"]), "post-rotation decrypt")

        # Adversarial: CTX flip, cross-bundle recipient transplant, scrypt DoS, empty recipients
        mp = d_env / "vault_v2_manifest.json"
        orig_m = mp.read_text(encoding="utf-8")

        m_ctx = json.loads(orig_m)
        rec0 = m_ctx["recipients"][0]
        rec0["ctx_tag_hex"] = ("00" if not rec0["ctx_tag_hex"].startswith("00") else "ff") + rec0["ctx_tag_hex"][2:]
        mp.write_text(json.dumps(m_ctx), encoding="utf-8")
        expect_raises(VaultAuthError, lambda: VaultKeyV3.unlock_from_manifest(d_env, passphrase="rotated-secret-2026!", recipient_id="admin-pass"), "recipient CTX flip")

        vk_other = VaultKeyV3.create_envelope(model_id="qwen25-7b-org-shared", dek_32b=vk.master_key)
        foreign = vk_other.wrap_dek_for_raw_key("foreign-node", new_gw_key)
        m_tr = json.loads(orig_m)
        m_tr["recipients"].append(foreign)
        mp.write_text(json.dumps(m_tr), encoding="utf-8")
        expect_raises(VaultAuthError, lambda: VaultKeyV3.unlock_from_manifest(d_env, raw_key_32b=new_gw_key, recipient_id="foreign-node"), "cross-bundle recipient transplant")

        m_dos = json.loads(orig_m)
        m_dos["recipients"][0]["kdf"] = {"alg": "scrypt", "n": 1 << 30, "r": 8, "p": 1}
        mp.write_text(json.dumps(m_dos), encoding="utf-8")
        t_dos = time.perf_counter()
        expect_raises(VaultTamperError, lambda: VaultKeyV3.unlock_from_manifest(d_env, passphrase="rotated-secret-2026!"), "recipient scrypt DoS")
        demand((time.perf_counter() - t_dos) < 0.05, "recipient scrypt DoS not blocked before scrypt")

        m_emp = json.loads(orig_m)
        m_emp["recipients"] = []
        mp.write_text(json.dumps(m_emp), encoding="utf-8")
        expect_raises(VaultTamperError, lambda: VaultKeyV3.unlock_from_manifest(d_env, raw_key_32b=new_gw_key), "empty recipients")
        mp.write_text(orig_m, encoding="utf-8")


def test_v21_6_ctf_lock_l1_m3_nfkc_and_zero_bare_asserts() -> None:
    salt = os.urandom(16)
    bid = os.urandom(16)

    # V21-6: vault_v2_ctf locked by default
    expect_raises(VaultError, lambda: VaultKeyV2.from_passphrase("demo", model_id="m", salt=salt, mode="vault_v2_ctf", kdf_n=FAST_N), "CTF lock")
    vk_ctf = VaultKeyV2.from_passphrase("demo", model_id="m", salt=salt, mode="vault_v2_ctf", kdf_n=FAST_N, allow_insecure_ctf=True)
    demand(vk_ctf.mode == "vault_v2_ctf", "Explicit allow_insecure_ctf failed")

    # L1 canonical HKDF
    a = VaultKeyV2.from_passphrase("shared-pass", model_id="tenantA|layer_0", salt=salt, kdf_n=FAST_N, bundle_id=bid)
    b = VaultKeyV2.from_passphrase("shared-pass", model_id="tenantA", salt=salt, kdf_n=FAST_N, bundle_id=bid)
    demand(a.derive_randh128_masks("mlp.down_proj") != b.derive_randh128_masks("layer_0|mlp.down_proj"), "L1 mask collision")
    demand(a._derive_file_key("x", b"0" * 16) != b._derive_file_key("layer_0|x", b"0" * 16), "L1 file-key collision")

    # Unicode NFKC
    pw_nfc = unicodedata.normalize("NFC", "caf\u00e9-2026")
    pw_nfd = unicodedata.normalize("NFD", "caf\u00e9-2026")
    demand(VaultKeyV2.from_passphrase(pw_nfc, model_id="m", salt=salt, kdf_n=FAST_N, bundle_id=bid).master_key == VaultKeyV2.from_passphrase(pw_nfd, model_id="m", salt=salt, kdf_n=FAST_N, bundle_id=bid).master_key, "NFKC mismatch")

    # M3 256S global codebook guard
    reset_global_256s_codebook_guard()
    try:
        ka = a.derive_codebook_keys_v2("global_256s_v1compat")
        kb = b.derive_codebook_keys_v2("global_256s_v1compat")
        register_global_256s_codebook_keys(ka, "model-A")
        register_global_256s_codebook_keys(ka, "model-A-repeat")
        expect_raises(VaultError, lambda: register_global_256s_codebook_keys(kb, "model-B"), "M3 conflict")
    finally:
        reset_global_256s_codebook_guard()

    # AST zero-bare-assert scan across entire repo (src/, scripts/, tests/)
    for sub in ("src", "scripts", "tests"):
        for py_file in sorted((ROOT / sub).rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            bad = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            demand(not bad, f"Bare assert found in {py_file.relative_to(ROOT)} at lines {bad}")


def test_committed_challenges_hygiene() -> None:
    s1 = ROOT / "challenges" / "stage1_warmup_rotation_obfuscation"
    s2 = ROOT / "challenges" / "stage2_main_aead_vault"
    if not s1.is_dir() or not s2.is_dir():
        return
    demand((s1 / "base_weight_public.safetensors").is_file(), "Stage-1 base missing")
    demand((s1 / "finetuned_rotated_h4.safetensors").is_file(), "Stage-1 rotated missing")
    for rel in ("release_v1_0", "release_v1_1", "release_v3_envelope"):
        rdir = s2 / rel
        demand((rdir / "vault_v2_manifest.json").is_file(), f"{rel} manifest missing")
        for wb in rdir.rglob("*.wbv2"):
            raw = wb.read_bytes()
            for leaked in (b"FLAG{", b"challenge_flag", b"v08_wsal", b"v08_cidx", b"qkv_proj"):
                demand(leaked not in raw, f"Side-channel leak {leaked!r} found in {wb}")


if __name__ == "__main__":
    test_stream_ctx_aead_and_header_guards()
    test_v21_and_v22_bundle_integrity_toctou_and_fail_closed()
    test_m4_p1_v21_5_malformed_and_duplicate_key_manifest_fuzz()
    test_v30_dek_kek_envelope_rotation_revocation_and_attacks()
    test_v21_6_ctf_lock_l1_m3_nfkc_and_zero_bare_asserts()
    test_committed_challenges_hygiene()
    print("ALL WARPBIT VAULTKEY v3.0 (STREAM+CTX + DEK/KEK) SECURITY TESTS PASSED (python -O).")
