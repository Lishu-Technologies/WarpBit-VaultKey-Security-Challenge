"""WarpBit VaultKey v2.1 public cryptographic module."""

from warpbit_vault.vault_v2 import (
    DEFAULT_CHUNK_BYTES,
    DEFAULT_SCRYPT_N,
    DEFAULT_SCRYPT_P,
    DEFAULT_SCRYPT_R,
    VAULT_V2_MAGIC,
    VAULT_V2_VERSION,
    VaultAuthError,
    VaultError,
    VaultKeyV2,
    VaultTamperError,
    hkdf_sha256,
    register_global_256s_codebook_keys,
    reset_global_256s_codebook_guard,
)

__all__ = [
    "DEFAULT_CHUNK_BYTES",
    "DEFAULT_SCRYPT_N",
    "DEFAULT_SCRYPT_P",
    "DEFAULT_SCRYPT_R",
    "VAULT_V2_MAGIC",
    "VAULT_V2_VERSION",
    "VaultAuthError",
    "VaultError",
    "VaultKeyV2",
    "VaultTamperError",
    "hkdf_sha256",
    "register_global_256s_codebook_keys",
    "reset_global_256s_codebook_guard",
]
