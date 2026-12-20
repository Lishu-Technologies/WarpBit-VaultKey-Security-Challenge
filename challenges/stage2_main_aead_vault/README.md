# Stage 2（正式关 · 铁桶）：WarpBit VaultKey v3.0 双模攻防靶场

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
