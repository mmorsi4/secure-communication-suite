import json
from pathlib import Path
import re
import secrets
from typing import Optional

from block_cipher.aes_cipher import AESCipher
from hashing.sha256_hasher import SHA256Hasher
from interfaces import KeyStore
from .random_gen import SecureRandom

KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
KDF_ALGORITHM = "hmac_sha256_salt"


class EncryptedFileKeyStore(KeyStore):
    """Educational key store using salted HMAC-SHA256 and AES-256-EAX.

    The one-shot HMAC is not suitable for deriving keys from real passphrases.
    """

    def __init__(
        self,
        storage_dir: str = ".keystore",
        rng: Optional[SecureRandom] = None,
    ) -> None:
        self.storage_dir = storage_dir
        self.rng = rng
        self.hasher = SHA256Hasher()
        self._cipher = AESCipher(key_size_bytes=32)

    def _key_path(self, key_id: str) -> Path:
        if not isinstance(key_id, str) or key_id in (".", "..") or not KEY_ID_PATTERN.match(key_id):
            raise ValueError("Invalid key_id")
        return Path(self.storage_dir) / f"{key_id}.key.json"

    def save_key(self, key_id: str, key_data: bytes, passphrase: str) -> None:
        """Encrypt and save key_data under key_id."""
        if not isinstance(key_data, (bytes, bytearray)):
            raise TypeError("key_data must be bytes")
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("passphrase must be a non-empty string")

        path = self._key_path(key_id)
        path.parent.mkdir(parents=True, exist_ok=True)

        salt = self.rng.random_bytes(16) if self.rng is not None else secrets.token_bytes(16)
        kek = self.hasher.hmac_sign(salt, passphrase.encode("utf-8"))
        nonce, ciphertext, tag = self._cipher.encrypt(bytes(key_data), kek)

        payload = {
            "kdf": KDF_ALGORITHM,
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def load_key(self, key_id: str, passphrase: str) -> bytes:
        """Load and decrypt key_data for key_id."""
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("passphrase must be a non-empty string")

        path = self._key_path(key_id)
        if not path.is_file():
            raise FileNotFoundError(f"Key not found: {key_id}")

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Corrupted key file") from exc
        if not isinstance(data, dict):
            raise ValueError("Corrupted key file")
        if data.get("kdf") != KDF_ALGORITHM:
            raise ValueError("Unsupported key derivation algorithm; legacy key files are incompatible")

        try:
            salt = bytes.fromhex(data["salt"])
            nonce = bytes.fromhex(data["nonce"])
            ciphertext = bytes.fromhex(data["ciphertext"])
            tag = bytes.fromhex(data["tag"])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Corrupted key file") from exc

        kek = self.hasher.hmac_sign(salt, passphrase.encode("utf-8"))
        return self._cipher.decrypt(nonce, ciphertext, tag, kek)

    def delete_key(self, key_id: str) -> None:
        """Delete the stored key file for key_id."""
        path = self._key_path(key_id)
        if not path.is_file():
            raise FileNotFoundError(f"Key not found: {key_id}")
        path.unlink()
