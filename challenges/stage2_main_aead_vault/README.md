# Stage 2（正式关 · 铁桶）：WarpBit VaultKey v2.1 企业级 AEAD 整包攻防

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
