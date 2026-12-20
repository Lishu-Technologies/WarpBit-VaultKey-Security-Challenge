# Security Policy & Vulnerability Disclosure（安全政策与有限攻防规则）

## 1. Supported Versions

| Version | Status | Notes |
| :---: | :---: | :--- |
| **VaultKey v3.0 (`vault_v2_aead`, direct v2.2 & DEK/KEK v3.0)** | Supported | STREAM + CTX (CMT-4) `.wbv2` v3, V21-1..V21-6 hardened, optional DEK/KEK envelope |
| VaultKey v2.0 / v2.1 | Deprecated | Superseded by v3.0 (legacy `.wbv2` v2 rejected by default) |
| `vault_v2_ctf` mode | **Non-Crypto Demo Only** | Locked behind `allow_insecure_ctf=True`; NOT for confidentiality or commercial IP protection |

---

## 2. Explicit Scope（有限攻防范围）

### In-Scope（有效漏洞与通关判定）
1. **Static Confidentiality & Key-Commitment Break (`IND-CPA` / `CMT-4`)**：在没有密钥的情况下，从 `.wbv2` v3（STREAM+CTX）或 `vault_v2_manifest.json` 中恢复明文权重、隐藏 Flag、异常列或缩放因子，或构造在两把不同密钥下均合法解密的 CMT-4 碰撞密文。
2. **Integrity / Rollback / Transplant / Downgrade / TOCTOU Bypass (`INT-CTXT`)**：在没有密钥的情况下，通过篡改文件、空 `files: {}` 注入、跨版本回滚、跨包移植 v3.0 `recipients[]` 槽位、删清单换明文或替换配置，使调用 `unlock_from_manifest(..., expected_bundle_mac=..., require_aead=True)` + `verify_and_read_bundle()` 的验证端静默接受。
3. **Parser Crash / Duplicate-Key Differential / DoS / Path Traversal**：构造任意畸形 `vault_v2_manifest.json`（含重复键、超大文件、超量 `recipients[]`、超限 `scrypt` 参数）或 `.wbv2` 文件，使解析或解密接口：
   - 抛出非 `VaultError`（`VaultAuthError` / `VaultTamperError`）未捕获异常；
   - 触发超过 512 MiB 内存放大或单次校验超过 2 秒的 CPU 空转；
   - 越界读取检查点目录之外的任意系统文件。
4. **Key Derivation / Nonce / Multi-Tenant Isolation Defect**：在 `hkdf_sha256`、`_canonical_info`、STREAM 确定性 Nonce、per-file `file_salt` 或 `register_global_256s_codebook_keys()` 中发现实质碰撞、Nonce 重用或静默串扰路径。

### Out-of-Scope（明确免责边界）
1. **Runtime Memory / GPU VRAM Extraction**：拥有合法密钥且控制推理宿主机（Root / DMA / 调试器 / CUDA profiler）时提取明文权重或 DEK（属硬件 TEE / 服务端托管边界）。
2. **Mutually Untrusted Offline Competitors Sharing One DEK/KEK Envelope**：v3.0 已在代码与清单 `envelope_scope_note` 中明确声明，多收件人 DEK/KEK 仅用于同信任域多角色/多设备、秒级轮换与 KMS 混合解锁；互不信任离线客户须分发独立 DEK。
3. **`vault_v2_ctf` / Keyed Sign Rotation Alone**：Stage 1 热身关为公开混淆演示，其破解不计入正式关漏洞。
4. **Weak Passphrase Brute-Force**：正式关靶包采用 256-bit `os.urandom(32)` 密钥。

---

## 3. How to Report（如何提交报告）

- **GitHub**：优先通过 `Security -> Advisories -> Report a vulnerability` 私密通道提交；
- **Gitee / 公开提交**：非高危复现或热身关/正式关 2A 解题可提交 Issue 并附最小复现脚本；
- **响应 SLA**：72 小时内复现确认，有效贡献永久写入 [HALL_OF_FAME.md](./HALL_OF_FAME.md)。
