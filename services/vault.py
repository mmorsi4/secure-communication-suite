from typing import Optional
from block_cipher.aes_cipher import AESCipher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager


class SecureVault:
    """Encrypts and integrity-checks data stored on disk."""

    def __init__(
        self,
        vault_dir: str = ".vault",
        aes_cipher: Optional[AESCipher] = None,
        hasher: Optional[SHA256Hasher] = None,
        key_manager: Optional[KeyManager] = None,
    ) -> None:
        self.vault_dir = vault_dir
        self.aes_cipher = aes_cipher or AESCipher()
        self.hasher = hasher or SHA256Hasher()
        self.key_manager = key_manager or KeyManager()

    def store_file(self, source_path: str, item_name: str, key: bytes) -> None:
        """Encrypt a file and store it with an integrity digest."""
        # TODO: Read source_path, encrypt with aes_cipher, compute SHA-256 digest, and save to vault_dir.
        raise NotImplementedError("SecureVault.store_file is not implemented yet.")

    def retrieve_file(self, item_name: str, dest_path: str, key: bytes) -> None:
        """Decrypt a stored file and verify its integrity."""
        # TODO: Load encrypted item from vault_dir, decrypt, verify SHA-256 digest, and write to dest_path.
        raise NotImplementedError("SecureVault.retrieve_file is not implemented yet.")
