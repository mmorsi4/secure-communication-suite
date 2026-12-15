"""encrypted at-rest file vault using aes-eax and sha-256 integrity checks."""

import json
import os
import re
from pathlib import Path
from typing import Optional

from block_cipher.aes_cipher import AESCipher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager

VAULT_VERSION = 1
DIGEST_SIZE = 32
SAFE_ITEM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class SecureVault:
    """encrypts and integrity-checks data stored on disk."""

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
        self.key_manager = key_manager or KeyManager(hasher=self.hasher)

    def _vault_root(self) -> Path:
        root = Path(self.vault_dir)
        root.mkdir(parents=True, exist_ok=True)
        return root.resolve()

    def _item_path(self, item_name: str) -> Path:
        if not isinstance(item_name, str) or not SAFE_ITEM_NAME_RE.match(item_name):
            raise ValueError(
                "item_name must start with an alphanumeric character and contain only "
                "letters, digits, '.', '_' or '-'"
            )
        if ".." in item_name:
            raise ValueError("item_name must not contain '..'")
        root = self._vault_root()
        target = (root / f"{item_name}.vault").resolve()
        if target.parent != root:
            raise ValueError("invalid vault item path")
        return target

    def _cipher_for_key(self, key: bytes) -> AESCipher:
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("key must be bytes")
        if len(key) == self.aes_cipher.key_size_bytes:
            return self.aes_cipher
        if len(key) in (16, 24, 32):
            return AESCipher(key_size_bytes=len(key))
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    @staticmethod
    def _mac_input(item_name: str, nonce: bytes, tag: bytes, ciphertext: bytes) -> bytes:
        name_bytes = item_name.encode("utf-8")
        return (
            VAULT_VERSION.to_bytes(2, "big")
            + len(name_bytes).to_bytes(2, "big")
            + name_bytes
            + len(nonce).to_bytes(2, "big")
            + nonce
            + len(tag).to_bytes(2, "big")
            + tag
            + ciphertext
        )

    def generate_key(self, bits: int = 128) -> bytes:
        """generate a symmetric key for vault encryption via the key manager."""
        return self.key_manager.generate_symmetric_key(bits=bits)

    def store_bytes(self, data: bytes, item_name: str, key: bytes) -> None:
        """encrypt raw bytes and persist them with sha-256 integrity protection."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        plaintext = bytes(data)
        key_bytes = bytes(key)
        cipher = self._cipher_for_key(key_bytes)

        # embed the plaintext sha-256 inside the ciphertext so it is not leaked on disk.
        plaintext_digest = self.hasher.digest(plaintext)
        nonce, ciphertext, tag = cipher.encrypt(plaintext_digest + plaintext, key_bytes)
        mac = self.hasher.hmac_sign(
            self._mac_input(item_name, nonce, tag, ciphertext),
            key_bytes,
        )

        record = {
            "version": VAULT_VERSION,
            "item_name": item_name,
            "nonce": nonce.hex(),
            "tag": tag.hex(),
            "ciphertext": ciphertext.hex(),
            "hmac_sha256": mac.hex(),
        }
        target = self._item_path(item_name)
        tmp_path = target.with_suffix(".vault.tmp")
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=2, sort_keys=True)
        os.replace(tmp_path, target)

    def retrieve_bytes(self, item_name: str, key: bytes) -> bytes:
        """load, verify integrity, and decrypt an item from the vault."""
        key_bytes = bytes(key)
        cipher = self._cipher_for_key(key_bytes)
        target = self._item_path(item_name)
        if not target.exists():
            raise FileNotFoundError(f"vault item {item_name!r} does not exist")

        with open(target, "r", encoding="utf-8") as handle:
            record = json.load(handle)

        try:
            version = int(record["version"])
            stored_name = str(record["item_name"])
            nonce = bytes.fromhex(record["nonce"])
            tag = bytes.fromhex(record["tag"])
            ciphertext = bytes.fromhex(record["ciphertext"])
            mac = bytes.fromhex(record["hmac_sha256"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("malformed vault item") from exc

        if version != VAULT_VERSION or stored_name != item_name:
            raise ValueError("vault item metadata mismatch")

        if not self.hasher.hmac_verify(
            self._mac_input(item_name, nonce, tag, ciphertext),
            key_bytes,
            mac,
        ):
            raise ValueError("vault HMAC integrity check failed")

        decrypted = cipher.decrypt(nonce, ciphertext, tag, key_bytes)
        if len(decrypted) < DIGEST_SIZE:
            raise ValueError("decrypted vault payload is truncated")

        expected_digest = decrypted[:DIGEST_SIZE]
        plaintext = decrypted[DIGEST_SIZE:]
        if not self.hasher.verify(plaintext, expected_digest):
            raise ValueError("decrypted plaintext SHA-256 verification failed")
        return plaintext

    def store_file(self, source_path: str, item_name: str, key: bytes) -> None:
        """encrypt a file and store it with an integrity digest."""
        with open(source_path, "rb") as handle:
            data = handle.read()
        self.store_bytes(data, item_name, key)

    def retrieve_file(self, item_name: str, dest_path: str, key: bytes) -> None:
        """decrypt a stored file and verify its integrity."""
        plaintext = self.retrieve_bytes(item_name, key)
        dest_dir = os.path.dirname(os.path.abspath(dest_path))
        if dest_dir:
            os.makedirs(dest_dir, exist_ok=True)
        with open(dest_path, "wb") as handle:
            handle.write(plaintext)

    def item_exists(self, item_name: str) -> bool:
        """return true if ``item_name`` exists in the vault."""
        return self._item_path(item_name).exists()

    def list_items(self) -> list[str]:
        """return sorted item names stored in the vault."""
        root = self._vault_root()
        return sorted(p.stem for p in root.glob("*.vault") if p.is_file())

    def delete_item(self, item_name: str) -> None:
        """delete a stored vault item."""
        target = self._item_path(item_name)
        if not target.exists():
            raise FileNotFoundError(f"vault item {item_name!r} does not exist")
        target.unlink()
