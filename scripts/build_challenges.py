#!/usr/bin/env python3
"""Build Stage-1 (Warm-Up Obfuscation) and Stage-2 (Main VaultKey v3.0 STREAM+CTX & DEK/KEK) Challenges.

IMPORTANT:
  - Stage-2 uses fresh 256-bit OS-random keys (`os.urandom(32)`) and random Flags.
  - Secrets are NEVER written inside the challenge directories; pass `--organizer-secret-out`
    pointing OUTSIDE the Git repository to save the organizer verification receipt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import struct
import sys
from pathlib import Path

import numpy as np
import torch
from safetensors.torch import save_file

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from warpbit_vault.vault_v2 import VaultKeyV2, VaultKeyV3


def hadamard_128() -> np.ndarray:
    h = np.array([[1.0]], dtype=np.float64)
    while h.shape[0] < 128:
        h = np.block([[h, h], [h, -h]])
    return h / math.sqrt(128.0)


def signs_from_masks(masks: tuple[int, int, int, int]) -> np.ndarray:
    return np.array([-1.0 if ((masks[i >> 5] >> (i & 31)) & 1) else 1.0 for i in range(128)], dtype=np.float64)


def build_stage1(stage1_dir: Path) -> dict[str, str]:
    stage1_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(20261220)
    H = hadamard_128()

    raw_mask = os.urandom(16)
    masks = struct.unpack("<4I", raw_mask)
    mask_hex = raw_mask.hex()
    flag = f"FLAG{{warpbit_warmup_{mask_hex}}}"
    flag_sha256 = hashlib.sha256(flag.encode()).hexdigest()

    M, K = 256, 3584
    W_base = (rng.standard_t(df=4, size=(M, K)) * 0.025).astype(np.float64)
    W_ft = W_base + rng.standard_normal((M, K)) * 0.007

    s_true = signs_from_masks(masks)
    R = s_true[:, None] * H
    W_rot = (W_ft.reshape(M, K // 128, 128) @ R).reshape(M, K)

    g = W_rot.reshape(M, K // 128, 128)
    sc = np.maximum(np.abs(g).max(axis=-1, keepdims=True) / 7.5, 1e-7).astype(np.float16)
    q_i8 = np.clip(np.round(g / sc.astype(np.float64)), -8, 7).astype(np.int8).reshape(M, K)

    save_file({"weight": torch.from_numpy(W_base.astype(np.float16))}, str(stage1_dir / "base_weight_public.safetensors"))
    save_file(
        {"w_rot_q4_i8": torch.from_numpy(q_i8), "w_rot_s_f16": torch.from_numpy(sc.squeeze(-1))},
        str(stage1_dir / "finetuned_rotated_h4.safetensors"),
    )

    meta = {
        "stage": "stage1_warmup_rotation_obfuscation",
        "title": "Break 128-bit Keyed Rand-Sign H_128 Rotation Obfuscation (Warm-Up)",
        "security_classification": "NON_CRYPTO_OBFUSCATION_DEMO",
        "matrix_shape": [M, K],
        "block_size": 128,
        "rotation_formula": "W_rot = W_ft @ (diag(s) @ H_128), where s[i] = -1 if ((masks[i>>5] >> (i&31)) & 1) else +1",
        "flag_format": "FLAG{warpbit_warmup_<32_lowercase_hex_of_struct.pack('<4I', m0, m1, m2, m3)>}",
        "flag_sha256": flag_sha256,
    }
    (stage1_dir / "challenge_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (stage1_dir / "README.md").write_text(
        """# Stage 1（热身关 · 必破）：数学打穿 128-bit 正交旋转混淆

## 背景
本关演示为什么 **`vault_v2_ctf`（明文 `.safetensors` + 128-bit 符号旋转，无 AEAD）** 仅属轻量混淆、而非密码学加密（v3.0 已默认用 `allow_insecure_ctf=True` 上锁）。

## 已给文件
- `base_weight_public.safetensors`：公开基座模型线性层切片 `weight`（`[256, 3584]`, FP16）；
- `finetuned_rotated_h4.safetensors`：微调后的权重经未知 128-bit 符号掩码旋转 $W_{\\mathrm{rot}} = W_{\\mathrm{ft}} (\\operatorname{diag}(s) H_{128})$ 并 H4 量化后的 `w_rot_q4_i8`（`int8`）与 `w_rot_s_f16`（`float16`，每 128 列 1 个 scale）；
- `challenge_meta.json`：包含 Flag 的 SHA-256 哈希。

## 验证你的答案
```bash
python scripts/referee.py verify-stage1 --flag "FLAG{warpbit_warmup_<32_hex>}"
```
""",
        encoding="utf-8",
    )
    return {"stage1_flag": flag, "stage1_mask_hex": mask_hex, "stage1_flag_sha256": flag_sha256}


def build_stage2(stage2_dir: Path) -> dict[str, str]:
    stage2_dir.mkdir(parents=True, exist_ok=True)
    raw_key_32b = os.urandom(32)
    shared_salt = os.urandom(16)
    flag_direct = f"FLAG{{warpbit_v30_stream_ctx_{os.urandom(12).hex()}}}"
    flag_direct_sha256 = hashlib.sha256(flag_direct.encode()).hexdigest()

    gw_key_32b = os.urandom(32)
    rec_key_32b = os.urandom(32)
    flag_env = f"FLAG{{warpbit_v30_dek_kek_{os.urandom(12).hex()}}}"
    flag_env_sha256 = hashlib.sha256(flag_env.encode()).hexdigest()

    cfg = {
        "model_type": "warpbit_challenge_mini",
        "hidden_size": 256,
        "num_hidden_layers": 2,
        "num_attention_heads": 4,
        "num_key_value_heads": 2,
        "intermediate_size": 512,
        "rms_norm_eps": 1e-6,
    }
    meta_v6 = {
        "rotation": "rand_sign_h128_keyed_v2",
        "lm_head_rotation": "rand_sign_h128_keyed_v2",
        "vault_version": "3.0",
    }

    torch.manual_seed(20261220)
    releases_meta: dict[str, dict[str, str]] = {}

    # 1. Mode A: Single-Line Direct v2.2 STREAM+CTX (release_v1_0 & release_v1_1)
    for rel_name, embed_flag in (("release_v1_0", False), ("release_v1_1", True)):
        rdir = stage2_dir / rel_name
        (rdir / "layers").mkdir(parents=True, exist_ok=True)
        vk = VaultKeyV2.from_raw_key(raw_key_32b, model_id="warpbit-challenge-v30", salt=shared_salt, mode="vault_v2_aead")
        (rdir / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        (rdir / "warpbit_v6_meta.json").write_text(json.dumps(meta_v6, indent=2), encoding="utf-8")

        for i in range(2):
            td: dict[str, torch.Tensor] = {
                f"model.layers.{i}.self_attn.qkv_proj.h4_qt": torch.randint(-128, 127, (64, 128), dtype=torch.int8),
                f"model.layers.{i}.self_attn.qkv_proj.h4_s": torch.randn(64, 2, dtype=torch.float16),
                f"model.layers.{i}.mlp.down_proj.v08_wsal": torch.randn(64, 8, dtype=torch.float16),
                f"model.layers.{i}.mlp.down_proj.v08_cidx": torch.arange(8, dtype=torch.int32),
                f"raw::model.layers.{i}.input_layernorm.weight": torch.ones(256, dtype=torch.float16),
            }
            if embed_flag and i == 0:
                td["secret.challenge_flag_utf8"] = torch.tensor(list(flag_direct.encode()), dtype=torch.uint8)
            else:
                td["secret.release_tag_utf8"] = torch.tensor(list(f"{rel_name}_layer_{i}".encode()), dtype=torch.uint8)
            vk.save_encrypted_tensors(td, rdir / f"layers/layer_{i:02d}.wbv2", file_tag=f"layers/layer_{i:02d}")

        mp = vk.seal_manifest(rdir)
        m_json = json.loads(mp.read_text(encoding="utf-8"))
        releases_meta[rel_name] = {
            "key_scheme": m_json["key_scheme"],
            "bundle_id_hex": vk.bundle_id.hex(),
            "expected_commitment": vk.key_commitment(),
            "expected_bundle_mac": m_json["bundle_mac_hmac_sha256"],
        }

    # 2. Mode B: v3.0 DEK/KEK Multi-Recipient Envelope (release_v3_envelope)
    edir = stage2_dir / "release_v3_envelope"
    (edir / "layers").mkdir(parents=True, exist_ok=True)
    vk_env = VaultKeyV3.create_envelope(model_id="warpbit-challenge-v30-org")
    (edir / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    (edir / "warpbit_v6_meta.json").write_text(json.dumps(meta_v6, indent=2), encoding="utf-8")
    for i in range(2):
        td = {
            f"model.layers.{i}.self_attn.qkv_proj.h4_qt": torch.randint(-128, 127, (64, 128), dtype=torch.int8),
            f"model.layers.{i}.self_attn.qkv_proj.h4_s": torch.randn(64, 2, dtype=torch.float16),
            f"raw::model.layers.{i}.input_layernorm.weight": torch.ones(256, dtype=torch.float16),
        }
        if i == 0:
            td["secret.challenge_flag_utf8"] = torch.tensor(list(flag_env.encode()), dtype=torch.uint8)
        else:
            td["secret.release_tag_utf8"] = torch.tensor(list(f"v3_envelope_layer_{i}".encode()), dtype=torch.uint8)
        vk_env.save_encrypted_tensors(td, edir / f"layers/layer_{i:02d}.wbv2", file_tag=f"layers/layer_{i:02d}")

    r_gw = vk_env.wrap_dek_for_raw_key("prod-gateway-01", gw_key_32b, role="service_gateway")
    r_rec = vk_env.wrap_dek_for_raw_key("offline-recovery", rec_key_32b, role="disaster_recovery")
    mp_env = vk_env.seal_envelope_manifest(edir, [r_gw, r_rec])
    m_env = json.loads(mp_env.read_text(encoding="utf-8"))
    releases_meta["release_v3_envelope"] = {
        "key_scheme": m_env["key_scheme"],
        "bundle_id_hex": vk_env.bundle_id.hex(),
        "expected_commitment": vk_env.key_commitment(),
        "expected_bundle_mac": m_env["bundle_mac_hmac_sha256"],
    }

    meta = {
        "stage": "stage2_main_aead_vault",
        "title": "WarpBit VaultKey v3.0 Challenge (STREAM+CTX Direct v2.2 & DEK/KEK Envelope v3.0)",
        "security_classification": "PRODUCTION_STREAM_CTX_CMT4_AND_DEK_KEK_V30",
        "kdf_mode": "256-bit OS-random session/DEK keys (NEVER committed)",
        "releases": releases_meta,
        "flag_sha256": flag_direct_sha256,
        "envelope_flag_sha256": flag_env_sha256,
        "targets": {
            "2A_confidentiality_and_cmt4": "Recover plaintext FLAG{...} from release_v1_1 or release_v3_envelope without keys, or demonstrate a CMT-4 multi-key collision.",
            "2B_integrity_rollback_transplant_toctou": "Bypass expected_bundle_mac + anti-TOCTOU verify_and_read_bundle via rollback, recipient transplant, empty files:{}, or downgrade.",
            "2C_parser_dos_dupkey_crash": "Craft any malformed manifest or .wbv2 causing unhandled non-VaultError crash, duplicate-key acceptance, OOM, or >2s hang.",
        },
    }
    (stage2_dir / "challenge_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (stage2_dir / "README.md").write_text(
        """# Stage 2（正式关 · 铁桶）：WarpBit VaultKey v3.0 双模攻防靶场

## 三套真实加密靶包
- `release_v1_0/` & `release_v1_1/`：同一把未公开 256-bit 随机密钥导出的两代 **v2.2 STREAM + CTX (CMT-4)** 密文包（`release_v1_1/layers/layer_00.wbv2` 内含 `secret.challenge_flag_utf8`）；
- `release_v3_envelope/`：**v3.0 DEK/KEK 多收件人信封**靶包（含 `prod-gateway-01` + `offline-recovery` 两个 CTX 加密收件人槽，`layers/layer_00.wbv2` 内含独立 `secret.challenge_flag_utf8`）。

## 三项有效攻防目标（命中任意一项即入永久荣誉榜 `HALL_OF_FAME.md`）
1. **2A 静态机密性 / CMT-4**：无密钥还原明文 Flag，本地验真：
   ```bash
   python scripts/referee.py verify-stage2-flag --flag "FLAG{...}"
   python scripts/referee.py verify-stage2-flag --envelope --flag "FLAG{...}"
   ```
2. **2B 整包防篡改 / 回滚 / 信封槽移植 / 降级**：在不知道密钥的前提下，篡改文件、混入旧版、移植 `recipients[]` 槽或删清单换明文，骗过 `expected_bundle_mac` + 反 TOCTOU 校验流程。
3. **2C 解析器 DoS / 重复键差分 / 未捕获崩溃**：
   ```bash
   python scripts/referee.py fuzz-parser --dir /path/to/your_crafted_dir
   ```
""",
        encoding="utf-8",
    )
    return {
        "stage2_raw_key_32b_hex": raw_key_32b.hex(),
        "stage2_flag": flag_direct,
        "stage2_flag_sha256": flag_direct_sha256,
        "stage2_v1_1_commitment": releases_meta["release_v1_1"]["expected_commitment"],
        "stage2_v1_1_bundle_mac": releases_meta["release_v1_1"]["expected_bundle_mac"],
        "stage2_v3_gw_key_32b_hex": gw_key_32b.hex(),
        "stage2_v3_rec_key_32b_hex": rec_key_32b.hex(),
        "stage2_v3_flag": flag_env,
        "stage2_v3_flag_sha256": flag_env_sha256,
        "stage2_v3_commitment": releases_meta["release_v3_envelope"]["expected_commitment"],
        "stage2_v3_bundle_mac": releases_meta["release_v3_envelope"]["expected_bundle_mac"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Stage-1 and Stage-2 VaultKey v3.0 security challenges.")
    parser.add_argument(
        "--organizer-secret-out",
        required=True,
        type=Path,
        help="Path OUTSIDE the Git repo to save organizer secrets for later winner verification.",
    )
    args = parser.parse_args()

    out_secret = args.organizer_secret_out.resolve()
    try:
        out_secret.relative_to(ROOT.resolve())
        raise SystemExit("REFUSED: --organizer-secret-out MUST be outside the Git repository!")
    except ValueError:
        pass

    s1 = build_stage1(ROOT / "challenges" / "stage1_warmup_rotation_obfuscation")
    s2 = build_stage2(ROOT / "challenges" / "stage2_main_aead_vault")
    receipt = {**s1, **s2}
    out_secret.parent.mkdir(parents=True, exist_ok=True)
    out_secret.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    print(f"Built Stage-1 & Stage-2 (v2.2 Direct + v3.0 Envelope) cleanly. Organizer receipt saved at: {out_secret}")


if __name__ == "__main__":
    main()
