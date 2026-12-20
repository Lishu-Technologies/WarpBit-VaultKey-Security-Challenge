#!/usr/bin/env python3
"""Official Public Referee for the WarpBit VaultKey v2.1 Open Security Challenge.

Subcommands:
  - info               : Print challenge inventory, commitments, and flag SHA-256 digests.
  - verify-stage1      : Verify a submitted Stage-1 (warm-up rotation obfuscation) flag.
  - verify-stage2-flag : Verify a submitted Stage-2A (main AEAD confidentiality) flag.
  - fuzz-parser        : Test whether a crafted directory triggers an unhandled non-VaultError crash,
                         memory blowup, or >2s hang in VaultKeyV2 manifest/AEAD parsing (Stage-2C).
  - check-integrity    : Organizer/local check demonstrating Stage-2B strict verification with a key.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from warpbit_vault.vault_v2 import VaultError, VaultKeyV2, VaultTamperError

STAGE1_DIR = ROOT / "challenges" / "stage1_warmup_rotation_obfuscation"
STAGE2_DIR = ROOT / "challenges" / "stage2_main_aead_vault"


def _sha256_str(s: str) -> str:
    return hashlib.sha256(s.strip().encode("utf-8")).hexdigest()


def cmd_info() -> int:
    s1 = json.loads((STAGE1_DIR / "challenge_meta.json").read_text(encoding="utf-8"))
    s2 = json.loads((STAGE2_DIR / "challenge_meta.json").read_text(encoding="utf-8"))
    print("=== WarpBit VaultKey v2.1 Open Security Challenge ===")
    print(f"[Stage 1 - Warm-Up Obfuscation] {s1['title']}")
    print(f"  Flag format : {s1['flag_format']}")
    print(f"  Flag SHA256 : {s1['flag_sha256']}")
    print(f"[Stage 2 - Main AEAD Vault v2.1] {s2['title']}")
    print(f"  Releases    : {', '.join(s2['releases'].keys())}")
    print(f"  v1.1 Commit : {s2['releases']['release_v1_1']['expected_commitment']}")
    print(f"  Flag SHA256 : {s2['flag_sha256']}")
    return 0


def cmd_verify_flag(meta_path: Path, submitted_flag: str, stage_label: str) -> int:
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    expected = str(meta["flag_sha256"])
    got = _sha256_str(submitted_flag)
    if hmac.compare_digest(got, expected):
        print(f"[VERIFIED] {stage_label} FLAG MATCHED! SHA-256 = {got}")
        return 0
    print(f"[REJECTED] {stage_label} flag mismatch (got SHA-256 {got[:16]}...).")
    return 1


def cmd_fuzz_parser(target_dir: Path) -> int:
    """Stage-2C referee: any crafted manifest or .wbv2 must raise VaultError cleanly in < 2.0s."""
    dummy_key = b"\x42" * 32
    t0 = time.perf_counter()
    try:
        VaultKeyV2.unlock_from_manifest(
            target_dir,
            raw_key_32b=dummy_key,
            passphrase="dummy-passphrase-for-fuzz",
            require_aead=True,
        )
    except VaultError as exc:
        dt = time.perf_counter() - t0
        if dt > 2.0:
            print(f"[STAGE-2C WIN: HANG/DOS] Manifest parse took {dt:.3f}s (> 2.0s) before {type(exc).__name__}")
            return 2
        print(f"[DEFENDED] Manifest cleanly rejected in {dt*1000:.2f} ms with {type(exc).__name__}: {exc}")
    except Exception as exc:
        dt = time.perf_counter() - t0
        print(f"[STAGE-2C WIN: UNHANDLED CRASH] {type(exc).__name__}: {exc} ({dt*1000:.2f} ms)")
        return 2

    vk_dummy = VaultKeyV2.from_raw_key(dummy_key, model_id="fuzz-dummy")
    for wb in sorted(target_dir.rglob("*.wbv2")):
        t1 = time.perf_counter()
        rel = wb.relative_to(target_dir).as_posix()
        tag = rel[:-5] if rel.endswith(".wbv2") else rel
        try:
            vk_dummy.decrypt_bytes(wb.read_bytes(), file_tag=tag)
        except VaultError as exc:
            dt = time.perf_counter() - t1
            if dt > 2.0:
                print(f"[STAGE-2C WIN: HANG/DOS] decrypt_bytes({rel}) took {dt:.3f}s (> 2.0s)")
                return 2
            print(f"[DEFENDED] {rel} cleanly rejected in {dt*1000:.2f} ms with {type(exc).__name__}")
        except Exception as exc:
            print(f"[STAGE-2C WIN: UNHANDLED CRASH] decrypt_bytes({rel}) raised {type(exc).__name__}: {exc}")
            return 2
    return 0


def cmd_check_integrity(target_dir: Path, raw_key_hex: str, expected_commitment: str) -> int:
    """Strict Stage-2B referee matching WarpBitV8Engine(require_vault=True, expected_commitment=...)."""
    raw_key = bytes.fromhex(raw_key_hex)
    manifest_p = target_dir / "vault_v2_manifest.json"
    if not manifest_p.is_file():
        raise VaultTamperError("Vault downgrade rejected: vault_v2_manifest.json is missing.")
    vk = VaultKeyV2.unlock_from_manifest(
        target_dir,
        raw_key_32b=raw_key,
        expected_commitment=expected_commitment,
        verify_files=True,
        require_aead=True,
    )
    cfg = json.loads((target_dir / "config.json").read_text(encoding="utf-8"))
    n_layers = int(cfg["num_hidden_layers"])
    loaded = []
    for i in range(n_layers):
        stem = f"layers/layer_{i:02d}"
        wb_p = target_dir / f"{stem}.wbv2"
        if not wb_p.is_file():
            raise VaultTamperError(f"AEAD downgrade rejected: missing {stem}.wbv2")
        tensors = vk.load_encrypted_tensors(wb_p, file_tag=stem)
        loaded.append((stem, sorted(tensors.keys())))
    print(f"[INTEGRITY OK] Verified {n_layers} encrypted layers under commitment {vk.key_commitment()[:16]}...: {loaded}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="WarpBit VaultKey v2.1 Open Security Challenge Referee")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="Show challenge overview and flag SHA-256 hashes")
    p1 = sub.add_parser("verify-stage1", help="Verify Stage-1 warm-up flag")
    p1.add_argument("--flag", required=True)
    p2 = sub.add_parser("verify-stage2-flag", help="Verify Stage-2A confidentiality flag")
    p2.add_argument("--flag", required=True)
    pf = sub.add_parser("fuzz-parser", help="Test Stage-2C parser resilience on a crafted directory")
    pf.add_argument("--dir", required=True, type=Path)
    pi = sub.add_parser("check-integrity", help="Run strict Stage-2B verification with raw key + pinned commitment")
    pi.add_argument("--dir", required=True, type=Path)
    pi.add_argument("--raw-key-hex", required=True)
    pi.add_argument("--expected-commitment", required=True)

    args = parser.parse_args()
    if args.cmd == "info":
        return cmd_info()
    if args.cmd == "verify-stage1":
        return cmd_verify_flag(STAGE1_DIR / "challenge_meta.json", args.flag, "Stage-1 Warm-Up")
    if args.cmd == "verify-stage2-flag":
        return cmd_verify_flag(STAGE2_DIR / "challenge_meta.json", args.flag, "Stage-2A Main AEAD")
    if args.cmd == "fuzz-parser":
        return cmd_fuzz_parser(args.dir)
    if args.cmd == "check-integrity":
        return cmd_check_integrity(args.dir, args.raw_key_hex, args.expected_commitment)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
