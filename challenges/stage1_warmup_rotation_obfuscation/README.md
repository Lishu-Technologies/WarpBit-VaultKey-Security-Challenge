# Stage 1（热身关 · 必破）：数学打穿 128-bit 正交旋转混淆

## 背景
本关演示为什么 **`vault_v2_ctf`（明文 `.safetensors` + 128-bit 符号旋转，无 AEAD）** 仅属轻量混淆、而非密码学加密。

## 已给文件
- `base_weight_public.safetensors`：公开基座模型线性层切片 `weight`（`[256, 3584]`, FP16）；
- `finetuned_rotated_h4.safetensors`：微调后的权重经未知 128-bit 符号掩码旋转 $W_{\mathrm{rot}} = W_{\mathrm{ft}} (\operatorname{diag}(s) H_{128})$ 并 H4 量化后的 `w_rot_q4_i8`（`int8`）与 `w_rot_s_f16`（`float16`，每 128 列 1 个 scale）；
- `challenge_meta.json`：包含 Flag 的 SHA-256 哈希。

## 符号位序约定（与 `h4_keyed_rotation_excerpt.cu` 逐比特一致）
`raw_16bytes = struct.pack("<4I", m0, m1, m2, m3)`，第 `i` 维符号满足：
`s[i] = -1.0 if ((masks[i >> 5] >> (i & 31)) & 1) else +1.0`。

## 验证你的答案
将恢复出的 16 字节掩码转为 32 位小写十六进制串 `mask_hex`，拼成 `FLAG{warpbit_warmup_<mask_hex>}` 后运行：
```bash
python scripts/referee.py verify-stage1 --flag "FLAG{warpbit_warmup_<32_hex>}"
```
