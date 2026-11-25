from typing import Optional
from asymmetric.rsa_cipher import RSACipher
from block_cipher.aes_cipher import AESCipher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager


class SecureProtocol:
    """Handles handshake, session-key exchange, and encrypted message framing."""

    def __init__(
        self,
        key_manager: Optional[KeyManager] = None,
        aes_cipher: Optional[AESCipher] = None,
        rsa_cipher: Optional[RSACipher] = None,
        hasher: Optional[SHA256Hasher] = None,
    ) -> None:
        self.key_manager = key_manager or KeyManager()
        self.aes_cipher = aes_cipher or AESCipher()
        self.rsa_cipher = rsa_cipher or RSACipher()
        self.hasher = hasher or SHA256Hasher()

    def initiate_handshake(self, peer_public_key: tuple[int, int]) -> bytes:
        """Create an initial handshake payload containing a wrapped AES session key."""
        # TODO: Generate session key via KeyManager and wrap it with peer_public_key.
        raise NotImplementedError("SecureProtocol.initiate_handshake is not implemented yet.")

    def accept_handshake(self, payload: bytes, private_key: tuple[int, int]) -> bytes:
        """Unwrap and return the shared AES session key from a handshake payload."""
        # TODO: Unwrap the AES session key from payload using private_key.
        raise NotImplementedError("SecureProtocol.accept_handshake is not implemented yet.")

    def pack_message(self, plaintext: bytes, session_key: bytes) -> bytes:
        """Encrypt and integrity-protect a message for network transmission."""
        # TODO: Encrypt plaintext with aes_cipher, attach digest/tag, and frame packet.
        raise NotImplementedError("SecureProtocol.pack_message is not implemented yet.")

    def unpack_message(self, packet: bytes, session_key: bytes) -> bytes:
        """Verify integrity and decrypt a received network packet."""
        # TODO: Parse framed packet, verify integrity, and decrypt with aes_cipher.
        raise NotImplementedError("SecureProtocol.unpack_message is not implemented yet.")
