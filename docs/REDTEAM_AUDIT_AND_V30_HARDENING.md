# WarpBit VaultKey v2.0 → v2.1 → v2.2 → v3.0 红队密码学审计与加固全记录

- **审计日期**：2026-12-20（完成两轮白盒红队深审与 v3.0 双模架构升级）
- **参考密码学文献**：STREAM (*CRYPTO 2015*)、CTX (*ESORICS 2022*, CMT-4 key commitment)、RFC 5869 (HKDF)、RFC 8439 (ChaCha20-Poly1305)。

---

## 一、一轮红队基线自审（v2.0 → v2.1）

| 编号 | 级别 | v2.0 实测缺陷 | v2.1 代码加固方案 |
| :---: | :---: | :--- | :--- |
| **H1** | **高危** | 删除 `vault_v2_manifest.json` 换入明文 `.safetensors` 可静默降级 | 引擎与解锁入口支持 `require_vault` + 强制校验 manifest 存在 |
| **H2** | **高危（口径）** | 将 `Rand-Sign H_128` 128-bit 符号旋转宣称为“每矩阵旋转加密”（实测有基座 128/128 全破，有 I/O 预言机 128 次线性爬出） | 彻底剥离“旋转加密”表述，明确定性为轻量域隔离混淆，机密性 100% 由 AEAD 托底 |
| **M1** | **中危** | 跨版本 `.wbv2` 文件回滚无感知 | 每次导出随机 128-bit `bundle_id` 绑入密钥 HKDF 与分块 AAD |
| **M2** | **中危** | `config.json` / `warpbit_v6_meta.json` 未签名 | `seal_manifest()` 对静态配置与全部 `.wbv2` 的 `(sha256, size)` 签发 `bundle_mac_hmac_sha256` |
| **M3** | **中危** | 256S 全局 `__constant__` 密钥多模型竞态静默污染 | 新增 `register_global_256s_codebook_keys()` 冲突 fail-fast 护栏 |
| **M4** | **中危** | 磁盘 manifest 可任意调大 `scrypt` 参数触发 CPU/内存 DoS | 调用 `scrypt` 前强制校验严格整型、`N ∈ [2^14, 2^20]` 2 的幂、`r ∈ [1,16]`、`p ∈ [1,4]`、内存 ≤ `512 MiB` |
| **L1** | **低危** | HKDF `info` 使用 `|` 拼接存在规范化碰撞歧义 | 全部 HKDF `info` 与 AAD 切换为 4 字节大端长度前缀 `_canonical_info()` |

---

## 二、二轮前沿密码学深审（v2.1 → v2.2 · STREAM + CTX + V21-1..V21-6）

| 编号 | 级别 | v2.1 漏网隐患 | v2.2 加固实现 |
| :---: | :---: | :--- | :--- |
| **V21-1** | **高危** | `verify_bundle_manifest()` 内 `if inv:` 导致合法签名的空清单 `files: {}` 静默跳过全部文件哈希校验（Fail-Open） | `vault_v2_aead` 模式下写入与验证双端强制拒绝空清单或零 `.wbv2` 清单（Fail-Closed） |
| **V21-2** | **高危** | `expected_commitment` 仅钉扎密钥与 `bundle_id`，未钉扎具体模型文件集合 | 新增 `expected_bundle_mac` 参数直接钉扎整包内容与密钥 HMAC |
| **V21-3** | **中危** | 同 `file_tag` 复用固定 `file_key`；RFC-8439 Poly1305 不具备 CMT-4 密钥承诺性 | `.wbv2` 升至 v3（48B 头）：每文件嵌入 16B 随机 `file_salt` 派生一次性密钥 + STREAM 确定性 96-bit Nonce + 32B CTX 碰撞抗性标签（`SHA-256(K, N, AAD, T)`）；默认拒绝旧版 v2 降级 |
| **V21-4** | **中危** | `config.json` / `meta.json` 先验后读存在 TOCTOU 窗口；解密存在多重全文件拷贝 | 新增 `verify_and_read_bundle()` 返回已认证内存字节；新增 `encrypt_stream()` / `decrypt_stream()` 预分配 `memoryview` 就地写入 |
| **V21-5** | **中危** | JSON 重复键跨语言解析差分风险；未校验非末块定长与 manifest `chunk_bytes` 一致性 | `_strict_no_duplicate_keys` 拒绝重复 JSON 键；`decrypt_stream()` 强制非末块 `frame_len == chunk_bytes + 48` 并核验 `expected_chunk_bytes` |
| **V21-6** | **低危** | `vault_v2_ctf` 无显式危险门锁；单测含裸 `assert`（`python -O` 失效） | `vault_v2_ctf` 强制要求 `allow_insecure_ctf=True`；全仓库 `.py` 零裸 `assert` 并纳入 AST 扫描 |

---

## 三、v3.0 双模架构升级：可选 DEK / KEK 多收件人零重加密信封

在 100% 保持 v2.2 单线直派模式零改动兼容的前提下，新增 **v3.0 DEK/KEK 两层信封模式（`version: 3`, `key_scheme: "dek_kek_envelope_v3"`, `VaultKeyV3 = VaultKeyV2`）**：

1. **零重加密秒级轮换与吊销**：随机 256-bit DEK 仅加密一次多 GB 级 `.wbv2` 权重文件；`rotate_envelope_recipients()` 验完原包 `bundle_mac` 后原地增删 `recipients[]` 并重签整包 MAC，`.wbv2` 文件 0 字节改动。
2. **收件人槽位同样具备 CTX (CMT-4) 与防跨包移植**：每个 recipient 槽均经 `ChaCha20-Poly1305 + CTX` 包裹 DEK，AAD 绑定 `(model_id, bundle_id, recipient_id, kdf_alg, rec_salt)`，阻止跨包槽位移植与多密钥歧义。
3. **反 DoS 护栏**：限制单清单最多 `MAX_ENVELOPE_RECIPIENTS = 32` 个收件人、无 `recipient_id` 盲试 `scrypt` 最多 `MAX_UNNAMED_SCRYPT_TRIALS = 4` 次，且对所有槽位先检 KDF 内存上限再执行。
4. **诚实适用边界**：明文写入清单 `envelope_scope_note`——DEK/KEK 多收件人用于同组织多角色/多设备、口令+KMS 混合解锁与秒级改密，**严禁用于互不信任纯离线竞争对手共享同一份 `.wbv2`**。
