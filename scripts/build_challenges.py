#!/usr/bin/env python3
"""Build Stage-1 (Warm-Up Obfuscation) and Stage-2 (Main AEAD v2.1) Challenge Bundles.

IMPORTANT:
  - Stage-2 uses a fresh 256-bit OS-random session key (`os.urandom(32)`) and random Flag.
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

from warpbit_vault.vault_v2 import VaultKeyV2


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

    # Secret 128-bit Rademacher sign mask (4 x uint32 little-endian)
    raw_mask = os.urandom(16)
    masks = struct.unpack("<4I", raw_mask)
    mask_hex = raw_mask.hex()
    flag = f"FLAG{{warpbit_warmup_{mask_hex}}}"
    flag_sha256 = hashlib.sha256(flag.encode("utf-8")).hexdigest()

    M, K = 256, 3584  # 28 blocks of 128 sharing the same 128-bit mask
    W_base = (rng.standard_t(df=4, size=(M, K)) * 0.025).astype(np.float64)
    W_ft = W_base + rng.standard_normal((M, K)) * 0.007  # realistic private fine-tune delta

    s_true = signs_from_masks(masks)
    R = s_true[:, None] * H  # R = diag(s) @ H_128
    W_rot = (W_ft.reshape(M, K // 128, 128) @ R).reshape(M, K)

    # H4 symmetric group-128 quantization
    g = W_rot.reshape(M, K // 128, 128)
    sc = np.maximum(np.abs(g).max(axis=-1, keepdims=True) / 7.5, 1e-7).astype(np.float16)
    q_i8 = np.clip(np.round(g / sc.astype(np.float64)), -8, 7).astype(np.int8).reshape(M, K)

    save_file({"weight": torch.from_numpy(W_base.astype(np.float16))}, str(stage1_dir / "base_weight_public.safetensors"))
    save_file(
        {
            "w_rot_q4_i8": torch.from_numpy(q_i8),
            "w_rot_s_f16": torch.from_numpy(sc.squeeze(-1)),
        },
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
本关演示为什么 **`vault_v2_ctf`（明文 `.safetensors` + 128-bit 符号旋转，无 AEAD）** 仅属轻量混淆、而非密码学加密。

## 已给文件
- `base_weight_public.safetensors`：公开基座模型线性层切片 `weight`（`[256, 3584]`, FP16）；
- `finetuned_rotated_h4.safetensors`：微调后的权重经未知 128-bit 符号掩码旋转 $W_{\\mathrm{rot}} = W_{\\mathrm{ft}} (\\operatorname{diag}(s) H_{128})$ 并 H4 量化后的 `w_rot_q4_i8`（`int8`）与 `w_rot_s_f16`（`float16`，每 128 列 1 个 scale）；
- `challenge_meta.json`：包含 Flag 的 SHA-256 哈希。

## 符号位序约定（与 `h4_keyed_rotation_excerpt.cu` 逐比特一致）
`raw_16bytes = struct.pack("<4I", m0, m1, m2, m3)`，第 `i` 维符号满足：
`s[i] = -1.0 if ((masks[i >> 5] >> (i & 31)) & 1) else +1.0`。

## 验证你的答案
将恢复出的 16 字节掩码转为 32 位小写十六进制串 `mask_hex`，拼成 `FLAG{warpbit_warmup_<mask_hex>}` 后运行：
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
    flag_suffix = os.urandom(12).hex()
    flag = f"FLAG{{warpbit_v21_aead_{flag_suffix}}}"
    flag_sha256 = hashlib.sha256(flag.encode("utf-8")).hexdigest()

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
        "vault_version": "2.1",
    }

    torch.manual_seed(20261220)
    releases_meta: dict[str, dict[str, str]] = {}

    for rel_name, embed_flag in (("release_v1_0", False), ("release_v1_1", True)):
        rdir = stage2_dir / rel_name
        (rdir / "layers").mkdir(parents=True, exist_ok=True)
        # Same raw_key_32b & same salt, but each export gets a fresh random 128-bit bundle_id!
        vk = VaultKeyV2.from_raw_key(raw_key_32b, model_id="warpbit-challenge-v21", salt=shared_salt, mode="vault_v2_aead")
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
                td["secret.challenge_flag_utf8"] = torch.tensor(list(flag.encode("utf-8")), dtype=torch.uint8)
            else:
                td["secret.release_tag_utf8"] = torch.tensor(list(f"{rel_name}_layer_{i}".encode()), dtype=torch.uint8)
            vk.save_encrypted_tensors(td, rdir / f"layers/layer_{i:02d}.wbv2", file_tag=f"layers/layer_{i:02d}")

        vk.seal_manifest(rdir)
        releases_meta[rel_name] = {
            "bundle_id_hex": vk.bundle_id.hex(),
            "expected_commitment": vk.key_commitment(),
        }

    meta = {
        "stage": "stage2_main_aead_vault",
        "title": "WarpBit VaultKey v2.1 Enterprise AEAD Bundle Challenge (Main Stage)",
        "security_classification": "PRODUCTION_AEAD_CHACHA20_POLY1305_V21",
        "kdf_mode": "raw_session_hkdf (256-bit OS-random session key, NEVER committed)",
        "releases": releases_meta,
        "flag_sha256": flag_sha256,
        "targets": {
            "2A_confidentiality": "Recover plaintext FLAG{...} from release_v1_1/layers/layer_00.wbv2 without raw_key_32b.",
            "2B_integrity_rollback_downgrade": "Craft a modified/rolled-back/downgraded bundle that fools referee check-integrity with pinned v1.1 commitment.",
            "2C_parser_dos_crash": "Craft any malformed manifest or .wbv2 that triggers unhandled non-VaultError crash, OOM, or >2s hang in referee fuzz-parser.",
        },
    }
    (stage2_dir / "challenge_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (stage2_dir / "README.md").write_text(
        """# Stage 2（正式关 · 铁桶）：WarpBit VaultKey v2.1 企业级 AEAD 整包攻防

## 靶包说明
本目录包含由**同一把未公开的 256-bit 随机密钥**导出的两代版本密文包：
- `release_v1_0/`：旧版发布包；
- `release_v1_1/`：新版发布包（`layers/layer_00.wbv2` 内含加密张量 `secret.challenge_flag_utf8`）；
- 两版共享 `model_id` 与 `salt`，但各自绑定独立随机 128-bit `bundle_id` 与整包 `bundle_mac_hmac_sha256`。

## 三项有效攻防目标（命中任意一项即入永久荣誉榜 `HALL_OF_FAME.md`）
1. **2A 静态机密性**：无密钥还原 `release_v1_1` 中的明文 Flag，本地验真：
   ```bash
   python scripts/referee.py verify-stage2-flag --flag "FLAG{...}"
   ```
2. **2B 整包防篡改 / 跨版本回滚 / 删清单降级**：在不知道密钥的前提下，篡改任意文件或混入 `release_v1_0` 的密文，诱导开启 `require_aead=True` 与 `expected_commitment`（锁定 `release_v1_1` 承诺值）的验证端静默加载非原版内容。
3. **2C 解析器 DoS / 未捕获崩溃**：构造任意畸形 `vault_v2_manifest.json` 或 `.wbv2`，使裁判测试报 `STAGE-2C WIN`：
   ```bash
   python scripts/referee.py fuzz-parser --dir /path/to/your_crafted_dir
   ```
""",
        encoding="utf-8",
    )
    return {
        "stage2_raw_key_32b_hex": raw_key_32b.hex(),
        "stage2_flag": flag,
        "stage2_flag_sha256": flag_sha256,
        "stage2_v1_1_commitment": releases_meta["release_v1_1"]["expected_commitment"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Stage-1 and Stage-2 VaultKey v2.1 security challenges.")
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
    print(f"Built Stage-1 & Stage-2 challenges cleanly. Organizer receipt saved OUTSIDE repo at: {out_secret}")


if __name__ == "__main__":
    main()
