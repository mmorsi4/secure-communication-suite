from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from typing import Optional

from auth.kdf import BACKENDS, pbkdf2_hmac_sha256
from block_cipher.aes_cipher import AESCipher
from interfaces import KeyStore
from .random_gen import SecureRandom

KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
KEY_FILE_SUFFIX = ".key.json"
ENVELOPE_VERSION = 1
KDF_NAME = "PBKDF2-HMAC-SHA256"
CIPHER_NAME = "AES-256-EAX"
DEFAULT_PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
KEK_BYTES = 32


class EncryptedFileKeyStore(KeyStore):
    """Stores keys encrypted on disk using PBKDF2-HMAC-SHA256 and AES-256-EAX."""

    def __init__(
        self,
        storage_dir: str = ".keystore",
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        kdf_backend: str = "hashlib",
        rng: Optional[SecureRandom] = None,
    ) -> None:
        if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
            raise ValueError("iterations must be an integer >= 1")
        if kdf_backend not in BACKENDS:
            raise ValueError(f"kdf_backend must be one of {BACKENDS}")

        self.storage_dir = storage_dir
        self.iterations = iterations
        self.kdf_backend = kdf_backend
        self.rng = rng
        self._cipher = AESCipher(key_size_bytes=KEK_BYTES)

    def _validate_key_id(self, key_id: str) -> str:
        if not isinstance(key_id, str) or key_id in (".", "..") or not KEY_ID_PATTERN.match(key_id):
            raise ValueError(
                "key_id must be 1..128 characters of [A-Za-z0-9._-] and not '.' or '..'"
            )
        return key_id

    def _key_path(self, key_id: str) -> Path:
        safe_id = self._validate_key_id(key_id)
        return Path(self.storage_dir) / f"{safe_id}{KEY_FILE_SUFFIX}"

    @staticmethod
    def _validate_passphrase(passphrase: str) -> bytes:
        if not isinstance(passphrase, str) or len(passphrase) == 0:
            raise ValueError("passphrase must be a non-empty string")
        return passphrase.encode("utf-8")

    def _random_salt(self) -> bytes:
        if self.rng is not None:
            return self.rng.random_bytes(SALT_BYTES)
        return secrets.token_bytes(SALT_BYTES)

    def save_key(self, key_id: str, key_data: bytes, passphrase: str) -> None:
        """Encrypt and save key_data under key_id."""
        if not isinstance(key_data, (bytes, bytearray)):
            raise TypeError("key_data must be bytes")
        passphrase_bytes = self._validate_passphrase(passphrase)
        target_path = self._key_path(key_id)

        target_path.parent.mkdir(parents=True, exist_ok=True)

        salt = self._random_salt()
        kek = pbkdf2_hmac_sha256(
            passphrase_bytes,
            salt,
            self.iterations,
            dklen=KEK_BYTES,
            backend=self.kdf_backend,
        )
        nonce, ciphertext, tag = self._cipher.encrypt(bytes(key_data), kek)

        envelope = {
            "version": ENVELOPE_VERSION,
            "key_id": key_id,
            "kdf": KDF_NAME,
            "iterations": self.iterations,
            "salt": salt.hex(),
            "cipher": CIPHER_NAME,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        # write to a temp file first so a crash doesn't leave a half-written key file
        tmp_path: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(target_path.parent),
                prefix=f".{key_id}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = tmp_file.name
                json.dump(envelope, tmp_file, indent=2, sort_keys=True)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_path, target_path)
        except Exception:
            if tmp_path and os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

    def load_key(self, key_id: str, passphrase: str) -> bytes:
        """Load and decrypt key_data for key_id."""
        passphrase_bytes = self._validate_passphrase(passphrase)
        target_path = self._key_path(key_id)
        if not target_path.is_file():
            raise FileNotFoundError(f"No stored key found for key_id={key_id!r}")

        try:
            envelope = json.loads(target_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Malformed key store file for {key_id!r}") from exc

        if not isinstance(envelope, dict):
            raise ValueError("Invalid key envelope format")
        if envelope.get("version") != ENVELOPE_VERSION:
            raise ValueError(f"Unsupported key envelope version: {envelope.get('version')!r}")
        if envelope.get("kdf") != KDF_NAME:
            raise ValueError(f"Unsupported KDF: {envelope.get('kdf')!r}")
        if envelope.get("cipher") != CIPHER_NAME:
            raise ValueError(f"Unsupported cipher: {envelope.get('cipher')!r}")

        iterations = envelope.get("iterations")
        if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
            raise ValueError("Invalid PBKDF2 iteration count in key envelope")

        try:
            salt = bytes.fromhex(envelope["salt"])
            nonce = bytes.fromhex(envelope["nonce"])
            ciphertext = bytes.fromhex(envelope["ciphertext"])
            tag = bytes.fromhex(envelope["tag"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Corrupted or missing hex fields in key envelope") from exc

        kek = pbkdf2_hmac_sha256(
            passphrase_bytes,
            salt,
            iterations,
            dklen=KEK_BYTES,
            backend=self.kdf_backend,
        )
        return self._cipher.decrypt(nonce, ciphertext, tag, kek)

    def delete_key(self, key_id: str) -> None:
        """Overwrite the key file with zeros and remove it."""
        target_path = self._key_path(key_id)
        if not target_path.is_file():
            raise FileNotFoundError(f"No stored key found for key_id={key_id!r}")

        size = target_path.stat().st_size
        if size > 0:
            with open(target_path, "r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
        target_path.unlink()

    def exists(self, key_id: str) -> bool:
        """Check whether a key file exists for key_id."""
        return self._key_path(key_id).is_file()

    def list_keys(self) -> list[str]:
        """Return sorted key IDs found in storage_dir."""
        base = Path(self.storage_dir)
        if not base.is_dir():
            return []
        keys = [
            entry.name[: -len(KEY_FILE_SUFFIX)]
            for entry in base.iterdir()
            if entry.is_file() and entry.name.endswith(KEY_FILE_SUFFIX)
        ]
        return sorted(keys)
