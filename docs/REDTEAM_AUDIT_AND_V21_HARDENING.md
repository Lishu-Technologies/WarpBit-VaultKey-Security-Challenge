# WarpBit VaultKey v2.0 → v2.1 内部红队密码学审计与加固全记录

- **审计日期**：2026-12-20
- **审计方式**：白盒源码审计 + 在未修改的 v2.0 `vault_v2.py` 副本上实跑 6 组攻击 PoC + 针对 v2.1 的解析器模糊测试回归。

---

## 一、v2.0 初审分层定级

| 安全层次 | v2.0 审计结论 | 评级 |
| :--- | :--- | :---: |
| **① 静态加密层**（scrypt/HKDF → ChaCha20-Poly1305 分块 `.wbv2`） | 原语选型与用法正确：随机 96-bit Nonce、AAD 绑定文件头/文件标签/块序号/末块标志；位翻转、截断、追加、跨文件调包全部拦住。 | **A-** |
| **② 密钥化旋转**（Rand-Sign `H_128` 128-bit 符号掩码） | **非独立加密，仅属轻量混淆**。数学上 `W_rot·Hᵀ = W·diag(s)`，无需密钥即可看到 `|W|`（实测相关系数 `0.9887`）；有公开基座模型时 `128/128` 位全量恢复；有 I/O 预言机时因余弦相似度与汉明距离线性相关，`128` 次查询即逐位爬出完整密钥。 | **F（作为加密层）** |
| **③ 引擎与清单集成** | 存在删 `manifest` 静默降级（H1）、跨版本回滚（M1）、未签名配置（M2）、256S 全局键冲突（M3）、manifest KDF DoS（M4）与 `|` 域隔离歧义（L1）。 | **C** |

---

## 二、v2.1 全部安全加固项总表

| 编号 | 级别 | v2.0 实测缺陷 | v2.1 代码加固方案 |
| :---: | :---: | :--- | :--- |
| **H1** | **高危** | 删除 `vault_v2_manifest.json` 并换入明文 `.safetensors`，引擎仅检查 `manifest_p.exists()` 导致静默加载伪造模型 | 引擎新增 `require_vault` 与 `expected_commitment`；只要传入任意凭据或开启强校验，缺失 manifest 立即抛 `VaultTamperError`；同步消除裸 `assert` |
| **H2** | **高危（口径）** | 将 `Rand-Sign H_128` 符号旋转宣称为“每矩阵旋转加密” | 全面修正代码注释与对外文档：明确其仅用于多租户 H4 域隔离与混淆，机密性 100% 由 `.wbv2` AEAD 托底，并将其做成 Stage 1 热身关公开演示其数学可破性 |
| **M1** | **中危** | 同口令/盐重导出无版本绑定，旧版 `.wbv2` 可无缝混入新版（跨版本回滚） | 每次导出生成随机 128-bit `bundle_id` 并绑入文件密钥 HKDF 与分块 AAD；`seal_manifest()` 签发整包 MAC |
| **M2** | **中危** | `config.json` 与 `warpbit_v6_meta.json` 未签名，可静默改层数或旋转模式 | `seal_manifest()` / `verify_bundle_manifest()` 对 `config.json`、`warpbit_v6_meta.json` 及全部 `.wbv2` 的 `(sha256, size)` 进行 `HMAC-SHA256` 整包认证，同时拒绝额外未签名 `.wbv2` 与路径遍历 |
| **M3** | **中危** | 256S 码本密钥写入进程全局 `__constant__`，同进程加载两加密 256S 模型静默污染 | 新增 `register_global_256s_codebook_keys()` 冲突护栏；纯 H4 模型不触碰 256S 槽，冲突 256S 模型 fail-fast 拒识 |
| **M4** | **中危** | 磁盘 manifest 可任意调大 `scrypt` 参数（实测 `p=32` 耗时 26×，`N=2^30` 触发 2048 GiB DoS） | `_validate_scrypt_params()` 在调用 `scrypt` 前强制校验严格整型（拒绝 `bool`）、`N ∈ [2^14, 2^20]` 为 2 的幂、`r ∈ [1, 16]`、`p ∈ [1, 4]`、内存上限 `512 MiB` |
| **L1** | **低危** | HKDF `info` 用 `|` 拼接导致不同 `(model_id, matrix_id)` 派生相同密钥 | 全部 HKDF `info` 与 AAD 改为 4 字节大端长度前缀编码 `_canonical_info()` |
| **P1** | **中危（上线前自查补堵）** | 畸形 JSON 根类型（如 `[]`/`123`）、非对象 `kdf`、非整型 `version`、超大 manifest 文件或伪造 `n_chunks=2^50` 可导致非 `VaultError` 崩溃或空循环 | `_read_manifest_dict()` 限制 manifest ≤ 4 MiB 并强校 JSON dict；全部类型转换与头部长度校验均收敛为 `VaultTamperError` |
| **其他** | **细节** | `master_key` 复用为 HMAC 密钥；口令未做 Unicode 规范化 | 分离 `_derive_commit_key()` / `_derive_manifest_mac_key()` 独立子密钥；口令统一 Unicode NFKC 归一化 |

---

## 三、长期演进路线（规划中）

- **DEK / KEK 两层信封**：面向多客户商用分发时，引入每包随机 256-bit DEK + 租户级 KEK 包装，支持免重加密换口令与独立吊销。
- **Argon2id 选项**：在具备原生 C 依赖的生产环境提供 `Argon2id (m >= 256 MiB, t >= 3)` 作为口令模式强 KDF 选项（当前企业首选仍为 `from_raw_key()` 注入 256-bit 随机硬件/网关会话密钥）。
