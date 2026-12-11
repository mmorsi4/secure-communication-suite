"""Cryptographic wire protocol: RSA key exchange, AES-EAX encryption, and SHA-256 HMAC framing."""

import socket
import struct
from typing import Optional

from asymmetric.rsa_cipher import RSACipher
from block_cipher.aes_cipher import AESCipher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager

HANDSHAKE_MAGIC = b"HS01"
PACKET_MAGIC = b"PK01"
HMAC_SIZE = 32
MAX_FRAME_SIZE = 16 * 1024 * 1024  # 16 MiB cap against oversized frame allocations

# Inner encrypted-channel message types shared by SecureServer and SecureClient.
MSG_CONTROL = 0x01
MSG_DATA = 0x02
MSG_ERROR = 0x03


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly ``count`` bytes from ``sock`` or raise ``ConnectionError``."""
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise ConnectionError("connection closed before full frame was received")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, data: bytes) -> None:
    """Write a 4-byte big-endian length-prefixed frame to ``sock``."""
    if len(data) > MAX_FRAME_SIZE:
        raise ValueError(f"frame exceeds maximum size ({MAX_FRAME_SIZE} bytes)")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: socket.socket, max_size: int = MAX_FRAME_SIZE) -> bytes:
    """Read a 4-byte big-endian length-prefixed frame from ``sock``."""
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > max_size:
        raise ValueError(f"invalid frame length: {length}")
    return _recv_exact(sock, length)


class SecureProtocol:
    """Handles handshake, session-key exchange, and encrypted message framing."""

    def __init__(
        self,
        key_manager: Optional[KeyManager] = None,
        aes_cipher: Optional[AESCipher] = None,
        rsa_cipher: Optional[RSACipher] = None,
        hasher: Optional[SHA256Hasher] = None,
    ) -> None:
        self.aes_cipher = aes_cipher or AESCipher()
        self.hasher = hasher or SHA256Hasher()
        if key_manager is not None:
            self.key_manager = key_manager
            self.rsa_cipher = rsa_cipher or (
                key_manager.asymmetric_cipher
                if isinstance(key_manager.asymmetric_cipher, RSACipher)
                else RSACipher(rng=key_manager.rng)
            )
        else:
            self.rsa_cipher = rsa_cipher or RSACipher()
            self.key_manager = KeyManager(
                rng=self.rsa_cipher.rng,
                asymmetric_cipher=self.rsa_cipher,
                hasher=self.hasher,
            )
        self.last_session_key: Optional[bytes] = None

    def create_handshake(
        self,
        peer_public_key: tuple[int, int],
        session_key: Optional[bytes] = None,
    ) -> tuple[bytes, bytes]:
        """Generate (or use) an AES session key and wrap it for ``peer_public_key``.

        Returns ``(handshake_payload, session_key)``.
        """
        key_bits = self.aes_cipher.key_size_bytes * 8
        key = (
            bytes(session_key)
            if session_key is not None
            else self.key_manager.generate_symmetric_key(bits=key_bits)
        )
        if len(key) != self.aes_cipher.key_size_bytes:
            raise ValueError(
                f"session key must be {self.aes_cipher.key_size_bytes} bytes"
            )
        wrapped = self.key_manager.wrap_session_key(key, peer_public_key)
        payload = HANDSHAKE_MAGIC + struct.pack(">H", len(wrapped)) + wrapped
        return payload, key

    def initiate_handshake(self, peer_public_key: tuple[int, int]) -> bytes:
        """Create an initial handshake payload containing a wrapped AES session key."""
        payload, key = self.create_handshake(peer_public_key)
        self.last_session_key = key
        return payload

    def accept_handshake(self, payload: bytes, private_key: tuple[int, ...]) -> bytes:
        """Unwrap and return the shared AES session key from a handshake payload."""
        if not isinstance(payload, (bytes, bytearray)) or len(payload) < 6:
            raise ValueError("malformed handshake payload")
        if payload[:4] != HANDSHAKE_MAGIC:
            raise ValueError("unexpected handshake protocol version")
        (wrapped_len,) = struct.unpack(">H", payload[4:6])
        if len(payload) != 6 + wrapped_len:
            raise ValueError("handshake payload length mismatch")

        session_key = self.key_manager.unwrap_session_key(payload[6:], private_key)
        if len(session_key) != self.aes_cipher.key_size_bytes:
            raise ValueError(
                f"unwrapped session key must be {self.aes_cipher.key_size_bytes} bytes"
            )
        return session_key

    def pack_message(self, plaintext: bytes, session_key: bytes) -> bytes:
        """Encrypt and integrity-protect a message for network transmission."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes")
        if not isinstance(session_key, (bytes, bytearray)):
            raise TypeError("session_key must be bytes")

        key = bytes(session_key)
        nonce, ciphertext, tag = self.aes_cipher.encrypt(bytes(plaintext), key)
        body = (
            PACKET_MAGIC
            + struct.pack(">BB", len(nonce), len(tag))
            + nonce
            + tag
            + ciphertext
        )
        mac = self.hasher.hmac_sign(body, key)
        return body + mac

    def unpack_message(self, packet: bytes, session_key: bytes) -> bytes:
        """Verify integrity and decrypt a received network packet."""
        if not isinstance(packet, (bytes, bytearray)):
            raise TypeError("packet must be bytes")
        if not isinstance(session_key, (bytes, bytearray)):
            raise TypeError("session_key must be bytes")

        key = bytes(session_key)
        packet_bytes = bytes(packet)
        min_len = len(PACKET_MAGIC) + 2 + HMAC_SIZE
        if len(packet_bytes) < min_len:
            raise ValueError("packet is too short")
        if packet_bytes[:4] != PACKET_MAGIC:
            raise ValueError("unexpected packet version")

        body = packet_bytes[:-HMAC_SIZE]
        mac = packet_bytes[-HMAC_SIZE:]
        if not self.hasher.hmac_verify(body, key, mac):
            raise ValueError("packet HMAC integrity check failed")

        nonce_len, tag_len = struct.unpack(">BB", body[4:6])
        header_end = 6 + nonce_len + tag_len
        if len(body) < header_end:
            raise ValueError("malformed packet header lengths")

        nonce = body[6 : 6 + nonce_len]
        tag = body[6 + nonce_len : header_end]
        ciphertext = body[header_end:]
        return self.aes_cipher.decrypt(nonce, ciphertext, tag, key)

    @staticmethod
    def send_frame(sock: socket.socket, data: bytes) -> None:
        """Write a length-prefixed frame to ``sock``."""
        send_frame(sock, data)

    @staticmethod
    def recv_frame(sock: socket.socket, max_size: int = MAX_FRAME_SIZE) -> bytes:
        """Read a length-prefixed frame from ``sock``."""
        return recv_frame(sock, max_size=max_size)
