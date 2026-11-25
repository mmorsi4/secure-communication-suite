from interfaces import KeyStore


class EncryptedFileKeyStore(KeyStore):
    """Stores cryptographic keys encrypted on disk."""

    def __init__(self, storage_dir: str = ".keystore") -> None:
        self.storage_dir = storage_dir

    def save_key(self, key_id: str, key_data: bytes, passphrase: str) -> None:
        """Encrypt and save key_data under key_id."""
        # TODO: Derive encryption key from passphrase (PBKDF2 + salt), encrypt key_data, and write to disk.
        raise NotImplementedError("EncryptedFileKeyStore.save_key is not implemented yet.")

    def load_key(self, key_id: str, passphrase: str) -> bytes:
        """Load and decrypt key_data for key_id."""
        # TODO: Read encrypted key file, derive key from passphrase, decrypt, and return key_data.
        raise NotImplementedError("EncryptedFileKeyStore.load_key is not implemented yet.")

    def delete_key(self, key_id: str) -> None:
        """Delete the stored key for key_id."""
        # TODO: Remove the key file associated with key_id from self.storage_dir.
        raise NotImplementedError("EncryptedFileKeyStore.delete_key is not implemented yet.")
