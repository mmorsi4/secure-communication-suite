from typing import Any, Optional
from interfaces import AsymmetricCipher, KeyStore
from .random_gen import SecureRandom


class KeyManager:
    """Coordinates key generation, key exchange wrapping, and secure storage."""

    def __init__(
        self,
        rng: Optional[SecureRandom] = None,
        key_store: Optional[KeyStore] = None,
        asymmetric_cipher: Optional[AsymmetricCipher] = None,
    ) -> None:
        self.rng = rng or SecureRandom()
        self.key_store = key_store
        self.asymmetric_cipher = asymmetric_cipher

    def generate_symmetric_key(self, bits: int = 256) -> bytes:
        """Generate a symmetric key (e.g., 128, 192, or 256 bits)."""
        # TODO: Validate bits (128/192/256) and return self.rng.random_bytes(bits // 8).
        raise NotImplementedError("KeyManager.generate_symmetric_key is not implemented yet.")

    def generate_keypair(self, bits: int = 2048) -> dict[str, Any]:
        """Generate an asymmetric keypair via the configured AsymmetricCipher."""
        # TODO: Delegate keypair generation to self.asymmetric_cipher.generate_keypair(bits).
        raise NotImplementedError("KeyManager.generate_keypair is not implemented yet.")

    def wrap_session_key(self, session_key: bytes, peer_public_key: tuple[int, int]) -> bytes:
        """Encrypt a symmetric session key using a peer's public key."""
        # TODO: Encode session_key as int, encrypt with peer_public_key, and serialize bytes.
        raise NotImplementedError("KeyManager.wrap_session_key is not implemented yet.")

    def unwrap_session_key(self, wrapped_key: bytes, private_key: tuple[int, int]) -> bytes:
        """Decrypt a symmetric session key using our private key."""
        # TODO: Deserialize wrapped_key, decrypt with private_key, and return session_key bytes.
        raise NotImplementedError("KeyManager.unwrap_session_key is not implemented yet.")
