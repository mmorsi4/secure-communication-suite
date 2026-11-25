from interfaces import BlockCipher


class DESCipher(BlockCipher):
    """Symmetric encryption using DES (or 3DES)."""

    def __init__(self, key_size_bytes: int = 8) -> None:
        if key_size_bytes not in (8, 16, 24):
            raise ValueError("DES key size must be 8 bytes (DES) or 16/24 bytes (3DES)")
        self.key_size_bytes = key_size_bytes

    def encrypt(self, plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
        """Encrypt plaintext with key and return (nonce_or_iv, ciphertext, tag_or_empty)."""
        # TODO: Implement DES/3DES encryption (e.g., CBC/EAX with PKCS7 padding if needed).
        raise NotImplementedError("DESCipher.encrypt is not implemented yet.")

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
        """Decrypt ciphertext using key and nonce/IV."""
        # TODO: Implement DES/3DES decryption and unpadding/verification.
        raise NotImplementedError("DESCipher.decrypt is not implemented yet.")
