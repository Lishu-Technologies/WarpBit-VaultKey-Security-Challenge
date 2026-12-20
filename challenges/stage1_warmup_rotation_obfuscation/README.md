# Stage 1（热身关 · 必破）：数学打穿 128-bit 正交旋转混淆

## 背景
本关演示为什么 **`vault_v2_ctf`（明文 `.safetensors` + 128-bit 符号旋转，无 AEAD）** 仅属轻量混淆、而非密码学加密（v3.0 已默认用 `allow_insecure_ctf=True` 上锁）。

## 已给文件
- `base_weight_public.safetensors`：公开基座模型线性层切片 `weight`（`[256, 3584]`, FP16）；
- `finetuned_rotated_h4.safetensors`：微调后的权重经未知 128-bit 符号掩码旋转 $W_{\mathrm{rot}} = W_{\mathrm{ft}} (\operatorname{diag}(s) H_{128})$ 并 H4 量化后的 `w_rot_q4_i8`（`int8`）与 `w_rot_s_f16`（`float16`，每 128 列 1 个 scale）；
- `challenge_meta.json`：包含 Flag 的 SHA-256 哈希。

## 验证你的答案
```bash
python scripts/referee.py verify-stage1 --flag "FLAG{warpbit_warmup_<32_hex>}"
```
