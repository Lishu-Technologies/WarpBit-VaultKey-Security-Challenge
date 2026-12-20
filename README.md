# WarpBit VaultKey v3.0 — Open White-Box Cryptographic Archive & Two-Stage Security Challenge

> **Open White-Box STREAM + CTX (CMT-4) AEAD Model Envelope · Optional DEK/KEK Multi-Recipient Rotation · Bounded Security Challenge**  
> **100% Open White-Box Source · Full Two-Round Red-Team Evolution Log (v2.0 → v2.1 → v2.2 → v3.0) · Non-Monetary Technical Hall of Fame**  
> **[中文版 README (Chinese)](README_zh.md)** · **[Red-Team Audit & v3.0 Hardening Log](docs/REDTEAM_AUDIT_AND_V30_HARDENING.md)** · **[Security Policy](SECURITY.md)** · **[Hall of Fame](HALL_OF_FAME.md)**

---

## 1. Architecture Highlights & Two-Round Red-Team Evolution

Following two rounds of independent white-box red-team auditing (incorporating **STREAM** *CRYPTO 2015*, **CTX** *ESORICS 2022*, and cross-parser differential testing), **WarpBit VaultKey v3.0** provides a **dual-mode, zero-conflict** foundation for at-rest AI model encryption and whole-bundle authentication:

1. **STREAM + CTX (CMT-4) Key-Committing Chunked AEAD (`.wbv2` v3, 48-byte Header)**:
   - Each `.wbv2` file embeds a fresh 16-byte random `file_salt` to derive a unique per-file key, paired with STREAM deterministic 96-bit nonces and a **32-byte CTX collision-resistant commitment tag (`SHA-256(domain, K, N, AAD, T)`)** to close standard RFC-8439 Poly1305's lack of CMT-4 key commitment.
   - Streaming APIs (`encrypt_stream()` / `decrypt_stream()`) write in-place into pre-allocated `memoryview` buffers, enforce exact non-final chunk lengths (`frame_len == chunk_bytes + 48`) and manifest `chunk_bytes` consistency, and reject legacy v2 envelope downgrades by default.
2. **Fail-Closed Whole-Bundle Authentication & Anti-TOCTOU In-Memory Config Read**:
   - `seal_manifest()` / `verify_and_read_bundle()` compute `bundle_mac_hmac_sha256` covering `config.json`, `warpbit_v6_meta.json`, and the `(sha256, size)` of every `.wbv2` file.
   - Rejects empty `files: {}` manifests (V21-1 fail-open fix), supports exact `expected_bundle_mac` content+key pinning (V21-2), rejects duplicate JSON keys (V21-5), and returns already-authenticated in-memory config bytes directly from `verify_and_read_bundle()` to eliminate TOCTOU windows (V21-4).
3. **v3.0 Dual-Mode Architecture (Direct v2.2 × Optional DEK/KEK Envelope v3.0)**:

| Mode | Manifest Version | Intended Use Cases | Core Mechanism & Honest Boundary |
| :--- | :---: | :--- | :--- |
| **Mode A: Direct Single-Line (v2.2 default)** | `version: 2` (`direct_v2`) | Personal use; **mutually untrusted offline commercial customers (per-customer isolation)** | Passphrase / session key directly derives `master_key`; full physical isolation between customers; password change requires re-encryption |
| **Mode B: DEK/KEK Envelope (v3.0 optional)** | `version: 3` (`dek_kek_envelope_v3`) | **`<1 ms` password change / key rotation / revocation without re-encrypting multi-GB weights**; same-org multi-device/multi-role; mixed passphrase + KMS unlock | Random 256-bit DEK encrypts `.wbv2` once; `recipients[]` wrap DEK with per-recipient KEKs (`ChaCha20-Poly1305 + CTX`); **NEVER share one `.wbv2` DEK across mutually untrusted offline competitors** |

---

## 2. Honest Security Boundaries (In-Scope vs. Out-of-Scope)

| ✅ In-Scope (Explicit Commitments) | ❌ Out-of-Scope (Explicit Non-Goals) |
| :--- | :--- |
| **At-Rest Confidentiality & CMT-4 Key Commitment (IND-CPA + CMT-4)**: `.wbv2` v3 conceals all weights, outlier columns, scales, norms/biases, and tensor names with zero plaintext on disk and zero multi-key ambiguity. | **Runtime Host/VRAM Dumping by Authorized Key Holders**: Once unlocked into GPU memory, host Root / DMA / debugger extraction lies outside pure-software encryption (requires TEE / Confidential Computing or hosted inference). |
| **Whole-Bundle Anti-Tamper, Anti-Rollback, Anti-Downgrade & Anti-TOCTOU (INT-CTXT)**: Binds 128-bit `bundle_id` and `expected_bundle_mac`; manifest deletion, cross-version file swapping, empty-manifest bypass, and config edits are all rejected. | **Standalone 128-bit `Rand-Sign H_128` Rotation (`vault_v2_ctf`)**: Locked behind `allow_insecure_ctf=True`; explicitly NOT standalone encryption—lightweight domain obfuscation only (featured here as the Stage 1 warm-up). |
| **Anti-Transplant DEK/KEK Wrapping & Parser Anti-DoS**: Recipient slots bind `bundle_id` + CTX against cross-bundle transplant; enforces ≤ 32 recipients, ≤ 4 unnamed `scrypt` trials, `scrypt` mem ≤ 512 MiB, duplicate-JSON-key rejection, and zero uncaught non-`VaultError` crashes. | **Sharing One DEK/KEK Bundle Across Mutually Untrusted Offline Competitors**: Any authorized recipient who unwraps the DEK could leak it offline; commercial isolation requires separate per-customer DEKs. |

---

## 3. Two-Stage Public Security Challenge (Warm-Up + Main Vault)

No GPU required — only Python 3.10+:

```bash
pip install -e ".[dev]"
```

### Stage 1 (Warm-Up · Solvable by Design): Mathematically Break 128-Bit Orthogonal Rotation Obfuscation
- **Directory**: `challenges/stage1_warmup_rotation_obfuscation/`
- **Goal**: Exploit $W_{\mathrm{rot}} = W_{\mathrm{ft}}(\operatorname{diag}(s) H_{128})$ together with the public base-model slice `base_weight_public.safetensors` to recover all 128 sign-mask bits, assemble `FLAG{warpbit_warmup_<32hex>}`, and verify locally:
  ```bash
  python scripts/referee.py verify-stage1 --flag "FLAG{warpbit_warmup_...}"
  ```

### Stage 2 (Main Vault · Hardened): Break VaultKey v3.0 (Direct v2.2 + DEK/KEK Envelope v3.0)
- **Directory**: `challenges/stage2_main_aead_vault/`
- **Includes Three Real Encrypted Target Bundles**:
  - `release_v1_0/` & `release_v1_1/`: Two generations of **v2.2 STREAM+CTX** bundles exported under the same undisclosed 256-bit session key (`release_v1_1/layers/layer_00.wbv2` holds the hidden `FLAG{...}`).
  - `release_v3_envelope/`: A **v3.0 DEK/KEK multi-recipient envelope** bundle (`prod-gateway-01` + `offline-recovery` mixed recipient slots with an independent hidden Flag).
- **Three Valid Win Conditions (Any verified win earns a permanent spot in [HALL_OF_FAME.md](./HALL_OF_FAME.md))**:
  - **2A At-Rest Confidentiality**: Recover the plaintext Flag in `release_v1_1` or `release_v3_envelope` without the key (`python scripts/referee.py verify-stage2-flag --flag "..."` / `--envelope`).
  - **2B Whole-Bundle Forgery / Cross-Version Rollback / Slot Transplant / Manifest-Deletion Downgrade**: Without knowing the key, trick the referee (using `expected_bundle_mac` + `verify_and_read_bundle()`) into silently accepting modified, rolled-back, transplanted, or downgraded data.
  - **2C Parser DoS / Duplicate-Key Differential / Uncaught Crash**: Craft any malformed `vault_v2_manifest.json` or `.wbv2` file that causes `python scripts/referee.py fuzz-parser --dir <your_dir>` to report `STAGE-2C WIN`.

### Bonus Live Encrypted Model Target (`Qwen2.5-1.5B-Instruct`, `0.864 GiB`, 30 `.wbv2` Files)
Want to audit a **real, full-model 28-layer quantized LLM** (`WarpBit H4 4.125 b/w` + Cone-Decentered Zero-Copy Q4 Embeddings, verified at **`216.4 tok/s`** on RTX 3060 when unlocked) encrypted with **VaultKey v3.0 DEK/KEK STREAM+CTX**?
- **HuggingFace Model**: [`Jugan1996/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge`](https://huggingface.co/Jugan1996/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge) · **HF Dataset Mirror**: [`Jugan1996/WarpBit-VaultKey-Security-Challenge`](https://huggingface.co/datasets/Jugan1996/WarpBit-VaultKey-Security-Challenge)
- **ModelScope Model (China Mirror)**: [`jugan96/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge`](https://modelscope.cn/models/jugan96/Qwen2.5-1.5B-Instruct-WarpBit-VaultV3-Challenge) · **MS Dataset Mirror**: [`jugan96/WarpBit-VaultKey-Security-Challenge`](https://modelscope.cn/datasets/jugan96/WarpBit-VaultKey-Security-Challenge)
- **Bonus Flag SHA-256** (`layers/layer_00.wbv2::secret.bonus_challenge_flag_utf8`): `9f2616105acee3c9a9d4473e43e473b9e78b6e7e7fe459367ce61b972516d9df`
- **Pinned `bundle_mac_hmac_sha256`**: `251797ef9cdb98819afc9421ce80c851a406c3fb9e2a33e96b5d79d3b8c86dee`

---

## 4. One-Command Red-Team Regression & Fuzz Verification

```bash
# 1. Zero-bare-assert (python -O safe) full v2.1 + v2.2 (V21-1..6) + v3.0 (DEK/KEK) suite
python -B -O tests/test_vault_v2_security.py

# 2. Full pytest suite
pytest -q

# 3. Inspect target metadata, pinned bundle_mac values & Flag SHA-256 commitments
python scripts/referee.py info
```

---

## 5. Repository Layout

```text
WarpBit-VaultKey-Security-Challenge/
├── README.md                                  # English overview & v3.0 two-stage challenge guide
├── README_zh.md                               # Chinese overview (中文版总览)
├── SECURITY.md                                # Vulnerability disclosure policy & In-Scope/Out-of-Scope boundaries
├── HALL_OF_FAME.md                            # Permanent security contributor Hall of Fame
├── LICENSE                                    # Apache-2.0
├── pyproject.toml                             # Dependencies & Ruff lint rules
├── docs/
│   └── REDTEAM_AUDIT_AND_V30_HARDENING.md     # Complete v2.0 -> v2.1 -> v2.2 -> v3.0 red-team audit log
├── src/warpbit_vault/
│   ├── __init__.py
│   ├── vault_v2.py                            # VaultKey v3.0 core implementation (STREAM+CTX + DEK/KEK)
│   └── h4_keyed_rotation_excerpt.cu           # CUDA key-by-value rotation reference kernel
├── scripts/
│   ├── referee.py                             # Public referee (Flag check / anti-TOCTOU bundle check / parser fuzzer)
│   └── build_challenges.py                    # Reproducible target builder (main-stage random keys never committed)
├── challenges/
│   ├── stage1_warmup_rotation_obfuscation/    # Stage 1 Warm-Up: 128-bit rotation obfuscation (solvable)
│   └── stage2_main_aead_vault/                # Stage 2 Main: v2.2 dual-release + v3.0 DEK/KEK envelope targets
└── tests/
    └── test_vault_v2_security.py              # Full red-team regression, AST zero-bare-assert scan & parser fuzz tests
```
