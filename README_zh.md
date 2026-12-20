# WarpBit VaultKey v3.0 — 白盒开源加密核验仓与双关卡安全挑战赛

> **Open White-Box STREAM + CTX (CMT-4) AEAD Model Envelope · Optional DEK/KEK Multi-Recipient Rotation · Bounded Security Challenge**  
> **100% 开源白盒源码 · 两轮红队自审演进全纪录（v2.0 → v2.1 → v2.2 → v3.0） · 0 奖金纯技术荣誉榜（Hall of Fame）**

---

## 一、架构亮点与两轮红队演进

经过两轮独立白盒红队深审（结合 **STREAM** *CRYPTO 2015*、**CTX** *ESORICS 2022* 与跨解析器差分攻防），**WarpBit VaultKey v3.0** 现提供**双模共存、零冲突**的模型静态加密与整包认证基座：

1. **STREAM + CTX (CMT-4) 密钥承诺型分块 AEAD（`.wbv2` v3，48B 头部）**：
   - 每个文件嵌入 16B 随机 `file_salt` 派生一次性密钥，配合 STREAM 确定性 96-bit Nonce 与 **32B CTX 碰撞抗性承诺标签（`SHA-256(K, N, AAD, T)`）**，弥补标准 RFC-8439 Poly1305 不具备 CMT-4 密钥承诺性的缺陷；
   - 流式解密 `encrypt_stream()` / `decrypt_stream()` 预分配 `memoryview` 就地写入，强制校验非末块定长 `frame_len == chunk_bytes + 48` 与 manifest `chunk_bytes` 一致性，默认拒识旧版 v2 信封降级。
2. **Fail-Closed 整包认证 + 反 TOCTOU 内存读取**：
   - `seal_manifest()` / `verify_and_read_bundle()` 对 `config.json`、`warpbit_v6_meta.json` 与全部 `.wbv2` 的 `(sha256, size)` 签发 `bundle_mac_hmac_sha256`；
   - 强制拒绝空清单 `files: {}`（V21-1）、支持 `expected_bundle_mac` 精确内容+密钥钉扎（V21-2）、严格拒绝 JSON 重复键（V21-5），并通过 `verify_and_read_bundle()` 直接返回已验真的内存配置字节消除 TOCTOU 窗口（V21-4）。
3. **v3.0 双模架构（单线直派 × 可选 DEK/KEK 两层信封）**：

| 模式 | 清单版本 | 适用场景 | 核心机制与诚实边界 |
| :--- | :---: | :--- | :--- |
| **Mode A：单线直派（v2.2 默认）** | `version: 2` (`direct_v2`) | 个人使用、**互不信任的独立纯离线商业客户一客一密交付** | 口令/会话键直派 `master_key`，客户间物理隔离；改口令需重加密权重 |
| **Mode B：DEK/KEK 信封（v3.0 可选）** | `version: 3` (`dek_kek_envelope_v3`) | **免重加密 `<1 ms` 改密码/轮换/吊销**、同企业内部多角色/多设备授权、口令+KMS 混合解锁 | 随机 256-bit DEK 仅加密一次 `.wbv2`，`recipients[]` 用各自 KEK（`ChaCha20-Poly1305 + CTX`）包裹 DEK；**严禁用于互不信任纯离线竞争对手共享同一 `.wbv2`** |

---

## 二、诚实安全边界（In-Scope vs Out-of-Scope）

| ✅ 我们明确承诺（In-Scope） | ❌ 明确不在防御边界内（Non-Goals / Out-of-Scope） |
| :--- | :--- |
| **静态机密性与 CMT-4 密钥承诺（IND-CPA + CMT-4）**：`.wbv2` v3 隐藏全部权重、异常列、缩放因子、Norm/Bias 与张量名，零落盘明文、零多密钥解密歧义。 | **持合法密钥运行时的主机/显存转储**：解锁载入 GPU 显存后，宿主机 Root / DMA / 调试器攻击超出纯软件加密范畴（需 TEE / 服务端托管）。 |
| **整包防篡改、防回滚、防降级、反 TOCTOU（INT-CTXT）**：绑定 128-bit `bundle_id` 与 `expected_bundle_mac`；删 manifest 换明文、跨版本混用、空清单绕过、改配置均直接拒识。 | **128-bit `Rand-Sign H_128` 旋转本身（`vault_v2_ctf`）**：已锁在 `allow_insecure_ctf=True` 门锁之后，明确非独立加密、仅作混淆演示（本仓直接将其做成热身关）。 |
| **DEK/KEK 槽位防移植与解析器抗 DoS**：recipient 槽强制 CTX + AAD 绑定 `bundle_id` 防跨包移植；单清单最多 32 个槽、盲试 scrypt ≤ 4 次、scrypt 内存 ≤ 512 MiB、拒绝重复 JSON 键与非 `VaultError` 崩溃。 | **互不信任纯离线竞争对手共享 DEK/KEK 密文**：任何合法解封方皆可离线转交 DEK；商业隔离须使用独立 DEK。 |

---

## 三、双关卡公开挑战赛（热身关 + 正式关）

无需 GPU，仅需 Python 3.10+：

```bash
pip install -e ".[dev]"
```

### 关卡 1（热身关 · 必破）：数学打穿 128-bit 正交旋转混淆
- **目录**：`challenges/stage1_warmup_rotation_obfuscation/`
- **目标**：利用 $W_{\mathrm{rot}} = W_{\mathrm{ft}}(\operatorname{diag}(s) H_{128})$ 与公开基座切片 `base_weight_public.safetensors` 恢复全部 128 位符号掩码，拼出 `FLAG{warpbit_warmup_<32hex>}` 后本地验真：
  ```bash
  python scripts/referee.py verify-stage1 --flag "FLAG{warpbit_warmup_...}"
  ```

### 关卡 2（正式关 · 铁桶）：攻破 VaultKey v3.0（Direct v2.2 + DEK/KEK Envelope v3.0）
- **目录**：`challenges/stage2_main_aead_vault/`
- **包含三套真实加密靶包**：
  - `release_v1_0/` & `release_v1_1/`：同一未公开 256-bit 会话密钥导出的两代 **v2.2 STREAM+CTX** 密文包（`release_v1_1/layers/layer_00.wbv2` 内藏 `FLAG{...}`）；
  - `release_v3_envelope/`：**v3.0 DEK/KEK 多收件人信封**靶包（含 `prod-gateway-01` + `offline-recovery` 混合收件人槽与独立隐藏 Flag）。
- **三项有效挑战（命中任一项即入永久荣誉榜 [HALL_OF_FAME.md](./HALL_OF_FAME.md)）**：
  - **2A 静态机密性**：无密钥还原 `release_v1_1` 或 `release_v3_envelope` 中的明文 Flag（`python scripts/referee.py verify-stage2-flag --flag "..."` / `--envelope`）；
  - **2B 整包防篡改 / 跨版本回滚 / 信封槽移植 / 删清单降级**：在不知道密钥的前提下，诱导启用 `expected_bundle_mac` + `verify_and_read_bundle()` 的裁判静默加载被修改、回滚、移植或降级的内容；
  - **2C 解析器 DoS / 重复键差分 / 未捕获崩溃**：构造任意畸形 `vault_v2_manifest.json` 或 `.wbv2` 使 `python scripts/referee.py fuzz-parser --dir <your_dir>` 报 `STAGE-2C WIN`。

### 加分实机靶场（Bonus · 真实大模型密文：`Qwen2.5-1.5B-Instruct`，`0.864 GiB`，30 个 `.wbv2` 文件）
除了仓库自带的轻量靶包，我们还在魔搭与 HuggingFace 模型广场同步发布了一套 **真实可运行的 28 层全模型密文靶标**（`WarpBit H4 4.125 b/w` + 锥形去中心零拷贝词表 + **VaultKey v3.0 DEK/KEK STREAM+CTX**；授权解锁后 RTX 3060 实测 **`216.4 tok/s`**）：
- **魔搭模型广场（国内极速）**：[`jugan96/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge`](https://modelscope.cn/models/jugan96/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge) · **魔搭数据集公示**：[`jugan96/WarpBit-VaultKey-Security-Challenge`](https://modelscope.cn/datasets/jugan96/WarpBit-VaultKey-Security-Challenge)
- **HuggingFace 模型广场**：[`Jugan1996/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge`](https://huggingface.co/Jugan1996/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge) · **HF 数据集镜像**：[`Jugan1996/WarpBit-VaultKey-Security-Challenge`](https://huggingface.co/datasets/Jugan1996/WarpBit-VaultKey-Security-Challenge)
- **Bonus Flag SHA-256**（藏于 `layers/layer_00.wbv2::secret.bonus_challenge_flag_utf8`）：`9f2616105acee3c9a9d4473e43e473b9e78b6e7e7fe459367ce61b972516d9df`
- **整包 `bundle_mac_hmac_sha256` 钉扎值**：`251797ef9cdb98819afc9421ce80c851a406c3fb9e2a33e96b5d79d3b8c86dee`

---

## 四、一键运行全量红队安全与模糊测试

```bash
# 1. 零裸 assert（python -O 安全）全套 v2.1 + v2.2 (V21-1..6) + v3.0 (DEK/KEK) 测试
python -B -O tests/test_vault_v2_security.py

# 2. pytest 全套测试
pytest -q

# 3. 查看靶包元数据、bundle_mac 钉扎值与 Flag SHA-256
python scripts/referee.py info
```

---

## 五、仓库结构

```text
WarpBit-VaultKey-Security-Challenge/
├── README.md                                  # 项目总览与 v3.0 双关卡挑战指南
├── SECURITY.md                                # 漏洞披露政策与 v3.0 In-Scope/Out-of-Scope 边界
├── HALL_OF_FAME.md                            # 永久安全贡献者荣誉榜
├── LICENSE                                    # Apache-2.0
├── pyproject.toml                             # 依赖与 Ruff 规范配置
├── docs/
│   └── REDTEAM_AUDIT_AND_V30_HARDENING.md     # v2.0 -> v2.1 -> v2.2 -> v3.0 完整红队演进全记录
├── src/warpbit_vault/
│   ├── __init__.py
│   ├── vault_v2.py                            # VaultKey v3.0 核心源码（STREAM+CTX + DEK/KEK）
│   └── h4_keyed_rotation_excerpt.cu           # CUDA 按值旋转参考核（供白盒对照审计）
├── scripts/
│   ├── referee.py                             # 公开裁判脚本（验 Flag / 验反 TOCTOU 整包 / 解析器模糊测试）
│   └── build_challenges.py                    # 靶场构建脚本（正式关随机密钥绝不入库）
├── challenges/
│   ├── stage1_warmup_rotation_obfuscation/    # 热身关：128-bit 旋转混淆（必破）
│   └── stage2_main_aead_vault/                # 正式关：v2.2 双版本 + v3.0 DEK/KEK 信封靶包
└── tests/
    └── test_vault_v2_security.py              # 完整红队回归、AST 零裸 assert 扫描与解析器模糊测试
```
