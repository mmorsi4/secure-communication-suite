"""cryptographic wire protocol: rsa key exchange, eax encryption, and hmac framing."""

import hmac
import socket
import struct
from typing import Optional

from asymmetric.rsa_cipher import RSACipher
from block_cipher.aes_cipher import AESCipher
from block_cipher.des_cipher import DESCipher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager

HANDSHAKE_MAGIC = b"HS01"
PACKET_MAGIC = b"PK01"
# the original packet identifier keeps default messages compatible.
PACKET_TYPES = {
    ("aes", "sha256"): PACKET_MAGIC,
    ("aes", "md5"): b"PK02",
    ("des", "sha256"): b"PK03",
    ("des", "md5"): b"PK04",
    ("3des", "sha256"): b"PK05",
    ("3des", "md5"): b"PK06",
}
PACKET_ALGORITHMS = {magic: pair for pair, magic in PACKET_TYPES.items()}
MAX_FRAME_SIZE = 16 * 1024 * 1024  # 16 mib cap against oversized frame allocations

# inner encrypted-channel message types shared by secureserver and secureclient.
MSG_CONTROL = 0x01
MSG_DATA = 0x02
MSG_ERROR = 0x03


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """read exactly ``count`` bytes from ``sock`` or raise a connection error."""
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise ConnectionError("connection closed before full frame was received")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, data: bytes) -> None:
    """write a 4-byte big-endian length-prefixed frame to ``sock``."""
    if len(data) > MAX_FRAME_SIZE:
        raise ValueError(f"frame exceeds maximum size ({MAX_FRAME_SIZE} bytes)")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: socket.socket, max_size: int = MAX_FRAME_SIZE) -> bytes:
    """read a 4-byte big-endian length-prefixed frame from ``sock``."""
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > max_size:
        raise ValueError(f"invalid frame length: {length}")
    return _recv_exact(sock, length)


class SecureProtocol:
    """handles handshake, session-key exchange, and encrypted message framing."""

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
        """generate (or use) an aes session key and wrap it for ``peer_public_key``.

        returns ``(handshake_payload, session_key)``.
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
        """create an initial handshake payload containing a wrapped aes session key."""
        payload, key = self.create_handshake(peer_public_key)
        self.last_session_key = key
        return payload

    def accept_handshake(self, payload: bytes, private_key: tuple[int, ...]) -> bytes:
        """unwrap and return the shared aes session key from a handshake payload."""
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

    def _message_cipher(self, cipher: str, key: bytes):
        if cipher == "aes":
            return self.aes_cipher, key
        if len(key) not in (16, 24, 32) and not (cipher == "des" and len(key) == 8):
            raise ValueError("invalid session key length for selected cipher")

        # derive distinct des keys without changing the shared handshake key.
        size = 8 if cipher == "des" else 24
        label = b"message-key:" + cipher.encode("ascii")
        return DESCipher(size), self.hasher.hmac_sign(label, key)[:size]

    def _message_mac(self, body: bytes, key: bytes, hash_algorithm: str) -> bytes:
        if hash_algorithm == "md5":
            return hmac.digest(key, body, "md5")
        return self.hasher.hmac_sign(body, key)

    def pack_message(
        self, plaintext: bytes, session_key: bytes, cipher: str = "aes", hash_algorithm: str = "sha256"
    ) -> bytes:
        """encrypt with aes, des or 3des and authenticate with hmac-sha256 or hmac-md5."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes")
        if not isinstance(session_key, (bytes, bytearray)):
            raise TypeError("session_key must be bytes")
        cipher = cipher.lower()
        hash_algorithm = hash_algorithm.lower()
        if hash_algorithm in ("sha", "sha-256"):
            hash_algorithm = "sha256"
        magic = PACKET_TYPES.get((cipher, hash_algorithm))
        if magic is None:
            raise ValueError("choose AES, DES or 3DES and SHA-256 or MD5")

        key = bytes(session_key)
        block_cipher, encryption_key = self._message_cipher(cipher, key)
        nonce, ciphertext, tag = block_cipher.encrypt(bytes(plaintext), encryption_key)
        body = magic + struct.pack(">BB", len(nonce), len(tag)) + nonce + tag + ciphertext
        return body + self._message_mac(body, key, hash_algorithm)

    def unpack_message(self, packet: bytes, session_key: bytes) -> bytes:
        """authenticate the packet including its algorithm identifier, then decrypt it."""
        if not isinstance(packet, (bytes, bytearray)):
            raise TypeError("packet must be bytes")
        if not isinstance(session_key, (bytes, bytearray)):
            raise TypeError("session_key must be bytes")

        key = bytes(session_key)
        packet = bytes(packet)
        algorithms = PACKET_ALGORITHMS.get(packet[:4])
        if algorithms is None:
            raise ValueError("unexpected packet version")
        cipher, hash_algorithm = algorithms
        mac_size = 16 if hash_algorithm == "md5" else 32
        if len(packet) < 6 + mac_size:
            raise ValueError("packet is too short")

        body, mac = packet[:-mac_size], packet[-mac_size:]
        if not hmac.compare_digest(self._message_mac(body, key, hash_algorithm), mac):
            raise ValueError("packet HMAC integrity check failed")

        nonce_len, tag_len = struct.unpack(">BB", body[4:6])
        header_end = 6 + nonce_len + tag_len
        size = 16 if cipher == "aes" else 8
        if nonce_len != size or tag_len != size or len(body) < header_end:
            raise ValueError("malformed packet header lengths")

        nonce = body[6 : 6 + nonce_len]
        tag = body[6 + nonce_len : header_end]
        ciphertext = body[header_end:]
        block_cipher, encryption_key = self._message_cipher(cipher, key)
        return block_cipher.decrypt(nonce, ciphertext, tag, encryption_key)

    @staticmethod
    def send_frame(sock: socket.socket, data: bytes) -> None:
        """write a length-prefixed frame to ``sock``."""
        send_frame(sock, data)

    @staticmethod
    def recv_frame(sock: socket.socket, max_size: int = MAX_FRAME_SIZE) -> bytes:
        """read a length-prefixed frame from ``sock``."""
        return recv_frame(sock, max_size=max_size)
