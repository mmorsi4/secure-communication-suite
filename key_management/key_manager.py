import json
from typing import Any, Optional

from asymmetric.rsa_cipher import RSACipher
from hashing.sha256_hasher import SHA256Hasher
from interfaces import AsymmetricCipher, KeyStore
from .random_gen import SecureRandom

VALID_KEY_BITS = (128, 192, 256)


class KeyManager:
    """Handles symmetric/asymmetric key generation, key wrapping, and storage."""

    def __init__(
        self,
        rng: Optional[SecureRandom] = None,
        key_store: Optional[KeyStore] = None,
        asymmetric_cipher: Optional[AsymmetricCipher] = None,
        hasher: Optional[SHA256Hasher] = None,
    ) -> None:
        self.rng = rng or SecureRandom()
        self.key_store = key_store
        self.hasher = hasher or SHA256Hasher()
        self.asymmetric_cipher = asymmetric_cipher or RSACipher(rng=self.rng)

    def generate_symmetric_key(self, bits: int = 256) -> bytes:
        """Generate an AES key of 128, 192, or 256 bits."""
        if isinstance(bits, bool) or bits not in VALID_KEY_BITS:
            raise ValueError(f"Key size must be one of {VALID_KEY_BITS} bits")
        return self.rng.random_bytes(bits // 8)

    def generate_keypair(self, bits: int = 2048) -> dict[str, Any]:
        """Generate an asymmetric keypair using the configured cipher."""
        return self.asymmetric_cipher.generate_keypair(bits)

    def wrap_session_key(
        self, session_key: bytes, peer_public_key: tuple[int, int]
    ) -> bytes:
        """Wrap a symmetric session key with the peer's RSA public key."""
        if not isinstance(session_key, (bytes, bytearray)) or not (1 <= len(session_key) <= 255):
            raise ValueError("session_key must be 1..255 bytes")

        n, _ = peer_public_key
        k = (n.bit_length() + 7) // 8

        # frame with 0x01 + random salt + length so leading 0x00 bytes are preserved and ciphertext is randomized
        salt = self.rng.random_bytes(16)
        framed = b"\x01" + salt + bytes([len(session_key)]) + bytes(session_key)
        m_int = int.from_bytes(framed, "big")
        if m_int >= n:
            raise ValueError("RSA modulus is too small for this session key")

        c_int = self.asymmetric_cipher.encrypt(m_int, peer_public_key)
        return c_int.to_bytes(k, "big")

    def unwrap_session_key(
        self, wrapped_key: bytes, private_key: tuple[int, ...]
    ) -> bytes:
        """Unwrap a session key using our RSA private key."""
        n = private_key[0]
        k = (n.bit_length() + 7) // 8
        if len(wrapped_key) != k:
            raise ValueError("Failed to unwrap session key")

        c_int = int.from_bytes(wrapped_key, "big")
        if not (0 <= c_int < n):
            raise ValueError("Failed to unwrap session key")

        # RSACipher.generate_keypair returns (n, d, p, q), but decrypt expects (n, d)
        m_int = self.asymmetric_cipher.decrypt(c_int, private_key[:2])
        raw = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big")

        if len(raw) < 18 or raw[0] != 0x01 or len(raw[18:]) != raw[17]:
            raise ValueError("Failed to unwrap session key")
        return raw[18:]

    def store_key(self, key_id: str, key_data: bytes, passphrase: str) -> None:
        """Save key_data to the configured key store."""
        if self.key_store is None:
            raise RuntimeError("No KeyStore configured on this KeyManager.")
        self.key_store.save_key(key_id, key_data, passphrase)

    def load_key(self, key_id: str, passphrase: str) -> bytes:
        """Load and decrypt key_id from the configured key store."""
        if self.key_store is None:
            raise RuntimeError("No KeyStore configured on this KeyManager.")
        return self.key_store.load_key(key_id, passphrase)

    def delete_key(self, key_id: str) -> None:
        """Delete key_id from the configured key store."""
        if self.key_store is None:
            raise RuntimeError("No KeyStore configured on this KeyManager.")
        self.key_store.delete_key(key_id)

    def rotate_symmetric_key(
        self, key_id: str, passphrase: str, bits: int = 256
    ) -> bytes:
        """Generate a new symmetric key and replace the stored one under key_id."""
        new_key = self.generate_symmetric_key(bits=bits)
        self.store_key(key_id, new_key, passphrase)
        return new_key

    @staticmethod
    def serialize_keypair(keypair: dict[str, Any]) -> bytes:
        """Serialize an RSA keypair dict into JSON bytes."""
        payload = {
            "public_key": [hex(v) for v in keypair["public_key"]],
            "private_key": [hex(v) for v in keypair["private_key"]],
        }
        return json.dumps(payload, sort_keys=True).encode("utf-8")

    @staticmethod
    def deserialize_keypair(data: bytes) -> dict[str, Any]:
        """Deserialize JSON bytes back into an RSA keypair dict."""
        payload = json.loads(data.decode("utf-8"))
        return {
            "public_key": tuple(int(v, 16) for v in payload["public_key"]),
            "private_key": tuple(int(v, 16) for v in payload["private_key"]),
        }
