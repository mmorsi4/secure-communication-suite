import json
from typing import Any, Optional

from asymmetric.rsa_cipher import RSACipher
from hashing.sha256_hasher import SHA256Hasher, constant_time_equal
from interfaces import AsymmetricCipher, KeyStore
from .random_gen import SecureRandom

VALID_SYMMETRIC_KEY_BITS = (128, 192, 256)
OAEP_HASH_LEN = 32  # SHA-256 output size in bytes


def _mgf1_sha256(seed: bytes, mask_len: int, hasher: SHA256Hasher) -> bytes:
    """MGF1 mask generator backed by SHA-256."""
    if mask_len < 0:
        raise ValueError("mask_len must be non-negative")
    if mask_len == 0:
        return b""

    chunks: list[bytes] = []
    blocks = (mask_len + OAEP_HASH_LEN - 1) // OAEP_HASH_LEN
    for counter in range(blocks):
        chunks.append(hasher.digest(seed + counter.to_bytes(4, "big")))
    return b"".join(chunks)[:mask_len]


def oaep_encode(
    message: bytes,
    modulus_bytes: int,
    rng: SecureRandom,
    hasher: Optional[SHA256Hasher] = None,
    label: bytes = b"",
) -> bytes:
    """Pad a message with RSA-OAEP using SHA-256."""
    hasher = hasher or SHA256Hasher()
    max_msg_len = modulus_bytes - 2 * OAEP_HASH_LEN - 2
    if max_msg_len < 0 or len(message) > max_msg_len:
        raise ValueError(
            f"Message length ({len(message)} bytes) exceeds RSA-OAEP capacity "
            f"({max(max_msg_len, 0)} bytes) for {modulus_bytes * 8}-bit modulus."
        )

    l_hash = hasher.digest(label)
    ps = b"\x00" * (max_msg_len - len(message))
    db = l_hash + ps + b"\x01" + message

    seed = rng.random_bytes(OAEP_HASH_LEN)
    db_mask = _mgf1_sha256(seed, len(db), hasher)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))

    seed_mask = _mgf1_sha256(masked_db, OAEP_HASH_LEN, hasher)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))

    return b"\x00" + masked_seed + masked_db


def oaep_decode(
    encoded: bytes,
    modulus_bytes: int,
    hasher: Optional[SHA256Hasher] = None,
    label: bytes = b"",
) -> bytes:
    """Unpad an RSA-OAEP block and verify its padding and label hash."""
    hasher = hasher or SHA256Hasher()
    if len(encoded) != modulus_bytes or modulus_bytes < 2 * OAEP_HASH_LEN + 2:
        raise ValueError("Decryption error: invalid OAEP padding")

    l_hash = hasher.digest(label)
    y = encoded[0]
    masked_seed = encoded[1 : 1 + OAEP_HASH_LEN]
    masked_db = encoded[1 + OAEP_HASH_LEN :]

    seed_mask = _mgf1_sha256(masked_db, OAEP_HASH_LEN, hasher)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))

    db_mask = _mgf1_sha256(seed, len(masked_db), hasher)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask))

    l_hash_prime = db[:OAEP_HASH_LEN]
    rest = db[OAEP_HASH_LEN:]

    # check the whole padding block without breaking early on invalid bytes
    seen_one = 0
    msg_start = 0
    bad_pad = 0
    for idx, byte in enumerate(rest):
        if seen_one == 0:
            if byte == 0x01:
                seen_one = 1
                msg_start = idx + 1
            elif byte != 0x00:
                bad_pad = 1

    valid = (
        (y == 0)
        and constant_time_equal(l_hash, l_hash_prime)
        and (seen_one == 1)
        and (bad_pad == 0)
    )
    if not valid:
        raise ValueError("Decryption error: invalid OAEP padding")

    return rest[msg_start:]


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
        if isinstance(bits, bool) or bits not in VALID_SYMMETRIC_KEY_BITS:
            raise ValueError(
                f"Symmetric key size must be one of {VALID_SYMMETRIC_KEY_BITS} bits."
            )
        return self.rng.random_bytes(bits // 8)

    def generate_keypair(self, bits: int = 2048) -> dict[str, Any]:
        """Generate an asymmetric keypair using the configured cipher."""
        return self.asymmetric_cipher.generate_keypair(bits)

    def wrap_session_key(
        self, session_key: bytes, peer_public_key: tuple[int, int]
    ) -> bytes:
        """Encrypt a symmetric session key using RSA-OAEP and the peer's public key."""
        if not isinstance(session_key, (bytes, bytearray)) or len(session_key) == 0:
            raise ValueError("session_key must be non-empty bytes")
        if not isinstance(peer_public_key, tuple) or len(peer_public_key) != 2:
            raise ValueError("peer_public_key must be a (n, e) tuple")

        n, _ = peer_public_key
        k = (n.bit_length() + 7) // 8
        em = oaep_encode(bytes(session_key), k, self.rng, self.hasher)
        m_int = int.from_bytes(em, "big")
        c_int = self.asymmetric_cipher.encrypt(m_int, peer_public_key)
        return c_int.to_bytes(k, "big")

    def unwrap_session_key(
        self, wrapped_key: bytes, private_key: tuple[int, ...]
    ) -> bytes:
        """Decrypt an RSA-OAEP wrapped session key using the private key."""
        if not isinstance(private_key, tuple) or len(private_key) < 2:
            raise ValueError("private_key must be an (n, d, ...) tuple")
        if not isinstance(wrapped_key, (bytes, bytearray)):
            raise TypeError("wrapped_key must be bytes")

        n = private_key[0]
        k = (n.bit_length() + 7) // 8
        if len(wrapped_key) != k:
            raise ValueError("Decryption error: invalid wrapped key length")

        c_int = int.from_bytes(wrapped_key, "big")
        if not (0 <= c_int < n):
            raise ValueError("Decryption error: wrapped key out of modulus range")

        # RSACipher.generate_keypair returns (n, d, p, q), but decrypt expects (n, d)
        m_int = self.asymmetric_cipher.decrypt(c_int, private_key[:2])
        em = m_int.to_bytes(k, "big")
        return oaep_decode(em, k, self.hasher)

    def _require_key_store(self) -> KeyStore:
        if self.key_store is None:
            raise RuntimeError("No KeyStore configured on this KeyManager.")
        return self.key_store

    def store_key(self, key_id: str, key_data: bytes, passphrase: str) -> None:
        """Save key_data to the configured key store."""
        self._require_key_store().save_key(key_id, key_data, passphrase)

    def load_key(self, key_id: str, passphrase: str) -> bytes:
        """Load and decrypt key_id from the configured key store."""
        return self._require_key_store().load_key(key_id, passphrase)

    def delete_key(self, key_id: str) -> None:
        """Delete key_id from the configured key store."""
        self._require_key_store().delete_key(key_id)

    def rotate_symmetric_key(
        self, key_id: str, passphrase: str, bits: int = 256
    ) -> bytes:
        """Generate a new symmetric key and replace the stored one under key_id."""
        store = self._require_key_store()
        new_key = self.generate_symmetric_key(bits=bits)
        store.save_key(key_id, new_key, passphrase)
        return new_key

    @staticmethod
    def serialize_keypair(keypair: dict[str, Any]) -> bytes:
        """Serialize an RSA keypair dict into JSON bytes."""
        if "public_key" not in keypair or "private_key" not in keypair:
            raise ValueError("keypair must contain 'public_key' and 'private_key'")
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
