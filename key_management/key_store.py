import json
from pathlib import Path
import re
import secrets
from typing import Optional

from auth.kdf import pbkdf2_hmac_sha256
from block_cipher.aes_cipher import AESCipher
from interfaces import KeyStore
from .random_gen import SecureRandom

KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class EncryptedFileKeyStore(KeyStore):
    """Stores keys encrypted on disk using PBKDF2-HMAC-SHA256 and AES-256-EAX."""

    def __init__(
        self,
        storage_dir: str = ".keystore",
        iterations: int = 600_000,
        rng: Optional[SecureRandom] = None,
    ) -> None:
        if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
            raise ValueError("iterations must be at least 1")
        self.storage_dir = storage_dir
        self.iterations = iterations
        self.rng = rng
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
        kek = pbkdf2_hmac_sha256(
            passphrase.encode("utf-8"), salt, self.iterations, dklen=32, backend="hashlib"
        )
        nonce, ciphertext, tag = self._cipher.encrypt(bytes(key_data), kek)

        payload = {
            "iterations": self.iterations,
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
            iterations = int(data["iterations"])
            salt = bytes.fromhex(data["salt"])
            nonce = bytes.fromhex(data["nonce"])
            ciphertext = bytes.fromhex(data["ciphertext"])
            tag = bytes.fromhex(data["tag"])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Corrupted key file") from exc

        kek = pbkdf2_hmac_sha256(
            passphrase.encode("utf-8"), salt, iterations, dklen=32, backend="hashlib"
        )
        return self._cipher.decrypt(nonce, ciphertext, tag, kek)

    def delete_key(self, key_id: str) -> None:
        """Delete the stored key file for key_id."""
        path = self._key_path(key_id)
        if not path.is_file():
            raise FileNotFoundError(f"Key not found: {key_id}")
        path.unlink()
