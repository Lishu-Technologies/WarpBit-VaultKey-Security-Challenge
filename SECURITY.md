# Security Policy & Vulnerability Disclosure（安全政策与有限攻防规则）

## 1. Supported Version

| Version | Status | Notes |
| :---: | :---: | :--- |
| **VaultKey v2.1 (`vault_v2_aead`)** | Supported | Hardened against H1/H2/M1–M4/L1 + strict manifest parser bounds |
| VaultKey v2.0 | Deprecated | Superseded by v2.1 (see `docs/REDTEAM_AUDIT_AND_V21_HARDENING.md`) |
| `vault_v2_ctf` mode | **Non-Crypto Demo Only** | Explicitly NOT for confidentiality or commercial IP protection |

---

## 2. Explicit Scope（有限攻防范围）

### In-Scope（有效漏洞与通关判定）
1. **Static Confidentiality Break (`IND-CPA`)**：在没有密钥的情况下，从 `vault_v2_aead` 导出的 `.wbv2` 密文与 `vault_v2_manifest.json` 中恢复明文权重、隐藏 Flag、异常列位置/数值或缩放因子分布。
2. **Integrity / Rollback / Downgrade Bypass (`INT-CTXT`)**：在没有密钥的情况下，修改磁盘上的 `.wbv2`、`config.json`、`warpbit_v6_meta.json`、`vault_v2_manifest.json`，或混入历史版本密文/删除清单换入明文，并使遵循规范调用 `VaultKeyV2.unlock_from_manifest(..., expected_commitment=..., require_aead=True)` 的验证端静默接受。
3. **Parser Crash / DoS / Path Traversal**：构造任意畸形 `vault_v2_manifest.json` 或 `.wbv2` 文件，导致 `unlock_from_manifest()` / `verify_bundle_manifest()` / `decrypt_bytes()`：
   - 抛出非 `VaultError`（`VaultAuthError` / `VaultTamperError`）的未捕获异常；
   - 触发超过合理内存上限（> 512 MiB）的 OOM 或单次调用超过 2 秒的 CPU 空转；
   - 访问检查点目录之外的任意系统文件。
4. **Key Derivation / Multi-Tenant Isolation Defect**：在 `hkdf_sha256`、`_canonical_info`、Nonce 构造或 `register_global_256s_codebook_keys()` 中发现实质碰撞、Nonce 重用或静默串扰路径。

### Out-of-Scope（明确免责边界）
1. **Runtime Memory / GPU VRAM Extraction**：拥有合法密钥且控制推理宿主机（Root / DMA / 调试器 / CUDA profiler）时从内存或显存提取明文权重。防此类攻击需硬件机密计算（TEE / H100 CC）或云端托管推理，超出纯软件静态加密范畴。
2. **`vault_v2_ctf` / Keyed Sign Rotation Alone**：`Stage 1` 热身关已公开声明为非加密混淆演示，其破解不计入正式关安全漏洞（欢迎分享解题脚本）。
3. **Weak User Passphrase Brute-Force**：使用低熵口令时的离线字典猜解（正式关靶包采用 256-bit `os.urandom(32)` 会话密钥）。
4. **Social Engineering / Third-Party Hosting**：对 GitHub/Gitee 托管平台或个人账号的非技术攻击。

---

## 3. Severity Rubric

- **Critical**：无密钥恢复 `vault_v2_aead` 密文权重/Flag，或无密钥伪造合法整包通过 `expected_commitment` + `verify_bundle_manifest`。
- **High**：跨版本回滚绕过、未签名配置注入绕过、路径遍历读写越界、静默降级加载明文。
- **Medium**：解析器未捕获异常崩溃、manifest/header 构造引发的内存放大或 CPU DoS、密钥域隔离边界缺陷。
- **Low / Informational**：防御纵深改进建议、文档口径不严谨处。

---

## 4. How to Report（如何提交报告）

- **GitHub**：优先通过本仓库 `Security -> Advisories -> Report a vulnerability` 私密通道提交；
- **Gitee / 公开提交**：对于非高危复现（或已通关热身关 / 正式关 2A），可提交 Issue 并附上可一键复现的最小 PoC 脚本与输出日志。
- **响应 SLA**：我们承诺在 **72 小时内** 复现并确认结果；确认有效的漏洞将在修复发布后永久写入 [HALL_OF_FAME.md](./HALL_OF_FAME.md)。
