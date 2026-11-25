from abc import ABC, abstractmethod
from typing import Any


class BlockCipher(ABC):
    @abstractmethod
    def encrypt(self, plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
        ...

    @abstractmethod
    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
        ...


class AsymmetricCipher(ABC):
    @abstractmethod
    def generate_keypair(self, bits: int = 2048) -> dict[str, Any]:
        ...

    @abstractmethod
    def encrypt(self, plaintext: Any, public_key: Any) -> Any:
        ...

    @abstractmethod
    def decrypt(self, ciphertext: Any, private_key: Any) -> Any:
        ...


class HashFunction(ABC):
    @abstractmethod
    def digest(self, data: bytes) -> bytes:
        ...

    @abstractmethod
    def hexdigest(self, data: bytes) -> str:
        ...

    @abstractmethod
    def verify(self, data: bytes, expected_digest: bytes) -> bool:
        ...


class KeyStore(ABC):
    @abstractmethod
    def save_key(self, key_id: str, key_data: bytes, passphrase: str) -> None:
        ...

    @abstractmethod
    def load_key(self, key_id: str, passphrase: str) -> bytes:
        ...

    @abstractmethod
    def delete_key(self, key_id: str) -> None:
        ...


class Authenticator(ABC):
    @abstractmethod
    def register(self, user_id: str, credential: Any) -> None:
        ...

    @abstractmethod
    def authenticate(self, user_id: str, credential: Any) -> bool:
        ...
