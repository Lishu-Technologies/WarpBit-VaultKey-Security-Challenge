# WarpBit VaultKey v2.1 — 白盒开源加密核验仓与双关卡安全挑战赛

> **Open White-Box Cryptographic Model Envelope & Bounded Security Challenge**  
> **100% 开源白盒源码 · 公开自审红队修复记录 · 无奖金纯技术荣誉榜（Hall of Fame） · 双关卡靶场开箱即打**

---

## 一、我们为什么建这个仓库？

大模型的离线私有化交付（医疗、法务、金融、政企内网）长期存在两类糟糕现象：
1. **闭源黑盒宣称“军工级加密”**，拒绝公开协议与代码；
2. **拿轻量混淆（如正交旋转/置乱）冒充密码学加密**，经不起最基础的已知基座或线性代数攻击。

我们在内部红队自审中，亲手用 PoC 把自家 v2.0 的 `Rand-Sign H_128` 128-bit 符号旋转打穿了（有公开基座时 `128/128` 位全量恢复，有 I/O 预言机时 `128` 次查询线性爬出），并同步揪出了引擎删 manifest 静默降级（H1）、跨版本回滚（M1）、未签名配置（M2）、256S 全局键冲突（M3）、manifest KDF DoS（M4）与 HKDF 拼接歧义（L1）。

我们把这些坑全部修补升级为 **VaultKey v2.1**，现在把**完整核心代码、红队自审修复报告、一键验证脚本以及双关卡真实靶场**全部摊开在阳光下，欢迎全球安全研究员、密码学工程师与开源社区开发者白盒挑刺。

---

## 二、安全边界声明（我们承诺什么 & 绝不吹什么）

| ✅ 我们明确承诺（In-Scope） | ❌ 明确不在防御边界内（Non-Goals / Out-of-Scope） |
| :--- | :--- |
| **静态机密性（IND-CPA）**：`vault_v2_aead` 模式下，全部权重、异常列索引/值、缩放因子、Norm/Bias 与张量名均经 256-bit `ChaCha20-Poly1305` 4 MiB 分块加密（`.wbv2`），磁盘零明文、零临时落盘文件。 | **持合法密钥运行时的主机/显存转储**：合法解锁载入 GPU 显存后，拥有宿主机 Root / DMA / 调试器权限的攻击者可提取显存权重（需硬件 TEE/Confidential Computing 或服务端托管）。 |
| **整包防篡改、防回滚、防降级（INT-CTXT）**：每次导出绑定随机 128-bit `bundle_id`，`vault_v2_manifest.json` 用 `HMAC-SHA256` 认证 `config.json`、`warpbit_v6_meta.json` 及全部 `.wbv2` 哈希；启用 `require_vault=True` / 锁定 `expected_commitment` 时，删 manifest 换明文、旧版回滚、改配置均直接拒识。 | **128-bit 符号旋转本身（`vault_v2_ctf`）**：已公开证伪并定性为**非加密、仅混淆**（本仓直接将其做成热身关供大家体验）。 |
| **解析器抗畸形输入**：未认证的恶意 `.wbv2` 与 `manifest.json` 不得触发 scrypt 内存 DoS、超大 `n_chunks` 死循环、路径遍历或未捕获非 `VaultError` 崩溃。 | **弱口令字典爆破**：正式关靶包使用 256-bit 随机会话密钥（`from_raw_key`）；生产部署亦应使用随机硬件/网关密钥或高熵口令。 |

---

## 三、双关卡公开挑战赛（热身关 + 正式关）

零门槛本地复现，无需 GPU，仅需 Python 3.10+：

```bash
pip install -e ".[dev]"
```

### 关卡 1（热身关 · 必破）：亲手数学打穿 128-bit 正交旋转混淆
- **目录**：`challenges/stage1_warmup_rotation_obfuscation/`
- **背景**：为什么 128-bit `Rand-Sign H_128` 旋转**不是**加密？本关给你一份公开基座权重切片 `base_weight_public.safetensors` 和一份仅用未知 128-bit 符号掩码旋转并 H4 量化后的微调权重 `finetuned_rotated_h4.safetensors`（无 `.wbv2` AEAD 封装）。
- **目标**：利用 $R = \operatorname{diag}(s) H_{128}$ 的正交结构恢复出全部 128 位符号掩码（4 个 32 位小端无符号整数拼成 32 位小写十六进制串），拼出 `FLAG{warpbit_warmup_<32hex>}` 并用公开裁判验真：
  ```bash
  python scripts/referee.py verify-stage1 --flag "FLAG{warpbit_warmup_...}"
  ```
- **预计耗时**：5–15 分钟。成功后你将直观理解为什么任何“无 AEAD 的纯旋转权重加密”都站不住脚。

### 关卡 2（正式关 · 铁桶）：攻破 VaultKey v2.1 企业级 AEAD 整包
- **目录**：`challenges/stage2_main_aead_vault/`
- **靶包内容**：由同一把未公开的 256-bit 随机会话密钥导出的两个历史版本密文包 `release_v1_0/` 与 `release_v1_1/`（均包含 `config.json`、`warpbit_v6_meta.json`、`layers/layer_00.wbv2`、`layers/layer_01.wbv2`、`vault_v2_manifest.json`），其中 `release_v1_1/layers/layer_00.wbv2` 内藏有 `FLAG{...}`。
- **三项正式挑战（命中任一项即入永久荣誉榜 `HALL_OF_FAME.md`）**：
  - **2A 静态机密性**：在无密钥条件下，还原 `release_v1_1` 中的明文 Flag（用 `python scripts/referee.py verify-stage2-flag --flag "..."` 本地验真）；
  - **2B 整包完整性 / 跨版本回滚 / 删清单降级**：在不知道密钥的前提下，篡改任意磁盘文件或混用 `release_v1_0` 与 `release_v1_1`，构造出能骗过官方校验流程（`unlock_from_manifest(..., expected_commitment=..., require_aead=True)` + 解密全部层）的伪造目录；
  - **2C 解析器 DoS / 崩溃漏洞**：构造任意畸形 `vault_v2_manifest.json` 或 `.wbv2` 文件，使 `VaultKeyV2.unlock_from_manifest()` 或 `decrypt_bytes()` 抛出非 `VaultError` 异常、发生 OOM 或单次校验耗时超过 2 秒（可直接用 `python scripts/referee.py fuzz-parser --dir <your_dir>` 自测）。

---

## 四、一键运行完整红队安全自检

```bash
# 1. 运行零裸 assert 的 python -O 安全自检（不依赖 GPU）
python -B -O tests/test_vault_v2_security.py

# 2. 使用 pytest 运行完整测试集
pytest -q

# 3. 裁判脚本查看双关卡靶包状态
python scripts/referee.py info
```

---

## 五、仓库结构

```text
WarpBit-VaultKey-Security-Challenge/
├── README.md                                  # 项目总览与双关卡挑战指南
├── SECURITY.md                                # 漏洞披露政策、In-Scope/Out-of-Scope 边界与响应流程
├── HALL_OF_FAME.md                            # 永久安全贡献者荣誉榜
├── LICENSE                                    # Apache-2.0
├── pyproject.toml                             # 依赖与 Ruff 规范配置
├── docs/
│   └── REDTEAM_AUDIT_AND_V21_HARDENING.md     # v2.0 -> v2.1 红队自审发现与修复全记录
├── src/warpbit_vault/
│   ├── __init__.py
│   ├── vault_v2.py                            # VaultKey v2.1 核心密码学与整包认证源码
│   └── h4_keyed_rotation_excerpt.cu           # CUDA 按值旋转参考核（供白盒对照审计）
├── scripts/
│   ├── referee.py                             # 公开裁判脚本（验 Flag / 验解析器崩溃 / 验整包边界）
│   └── build_challenges.py                    # 靶场构建脚本（正式关随机密钥绝不入库）
├── challenges/
│   ├── stage1_warmup_rotation_obfuscation/    # 热身关：明文旋转混淆靶包（必破）
│   └── stage2_main_aead_vault/                # 正式关：v1.0 + v1.1 双版本 AEAD 加密靶包
└── tests/
    └── test_vault_v2_security.py              # 完整红队回归与解析器畸形模糊测试（python -O 安全）
```

---

## 六、荣誉激励与提交方式

本项目为**纯开源技术挑战（0 奖金模式）**。所有提交有效漏洞或成功通关关卡 2 的研究者将获得：
1. 永久署名写入本仓库 [HALL_OF_FAME.md](./HALL_OF_FAME.md) 与官方发布说明；
2. 对真实协议/实现漏洞协助分配 GitHub Security Advisory（GHSA）署名；
3. 免费获赠 WarpBit 全系列主流模型量化资产与离线企业引擎个人永久授权。

漏洞提交请遵循 [SECURITY.md](./SECURITY.md) 的负责任披露流程。
