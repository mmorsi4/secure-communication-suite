from interfaces import BlockCipher


class AESCipher(BlockCipher):
    """Symmetric authenticated encryption using AES (e.g., EAX or GCM mode)."""

    def __init__(self, key_size_bytes: int = 16) -> None:
        if key_size_bytes not in (16, 24, 32):
            raise ValueError("AES key size must be 16, 24, or 32 bytes")
        self.key_size_bytes = key_size_bytes

    def encrypt(self, plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
        """Encrypt plaintext with key and return (nonce, ciphertext, tag)."""
        # TODO: Implement AES-EAX (or AES-GCM) encryption returning (cipher.nonce, ciphertext, tag).
        raise NotImplementedError("AESCipher.encrypt is not implemented yet.")

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
        """Decrypt ciphertext and verify tag using key and nonce."""
        # TODO: Implement AES-EAX (or AES-GCM) decryption with decrypt_and_verify.
        raise NotImplementedError("AESCipher.decrypt is not implemented yet.")
