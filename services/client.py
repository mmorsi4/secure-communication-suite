"""authenticated, encrypted tcp client."""

import json
import socket
from typing import Optional

from auth.cert_auth import sign_challenge

from .protocol import (
    MSG_CONTROL,
    MSG_DATA,
    MSG_ERROR,
    SecureProtocol,
    recv_frame,
    send_frame,
)


class SecureClient:
    """tcp client that connects to the server, authenticates, and sends encrypted data."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        protocol: Optional[SecureProtocol] = None,
        *,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.port = port
        self.protocol = protocol or SecureProtocol()
        self.timeout = timeout

        self._socket: Optional[socket.socket] = None
        self._session_key: Optional[bytes] = None
        self.server_public_key: Optional[tuple[int, int]] = None
        self.session_token: Optional[str] = None

    def __enter__(self) -> "SecureClient":
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    @property
    def is_connected(self) -> bool:
        return self._socket is not None and self._session_key is not None

    def _require_connection(self) -> tuple[socket.socket, bytes]:
        if self._socket is None or self._session_key is None:
            raise ConnectionError("client is not connected; call connect() first")
        return self._socket, self._session_key

    def _send_encrypted(
        self, msg_type: int, payload: bytes, cipher: str = "aes", hash_algorithm: str = "sha256"
    ) -> None:
        sock, session_key = self._require_connection()
        packet = self.protocol.pack_message(bytes([msg_type]) + payload, session_key, cipher, hash_algorithm)
        send_frame(sock, packet)

    def _recv_encrypted(self) -> tuple[int, bytes]:
        sock, session_key = self._require_connection()
        packet = recv_frame(sock)
        inner = self.protocol.unpack_message(packet, session_key)
        if not inner:
            raise ValueError("empty encrypted frame received")
        return inner[0], inner[1:]

    def _control_request(self, body: dict) -> dict:
        self._send_encrypted(
            MSG_CONTROL,
            json.dumps(body, separators=(",", ":")).encode("utf-8"),
        )
        msg_type, raw = self._recv_encrypted()
        if msg_type == MSG_ERROR:
            err = json.loads(raw.decode("utf-8")).get("error", "server error")
            raise PermissionError(err)
        if msg_type != MSG_CONTROL:
            raise ValueError(f"expected control response, got message type {msg_type}")
        return json.loads(raw.decode("utf-8"))

    def connect(
        self,
        user_id: Optional[str] = None,
        password: Optional[str] = None,
        private_key: Optional[tuple[int, ...]] = None,
        token: Optional[str] = None,
    ) -> None:
        """connect to the server, perform the cryptographic handshake, and optionally authenticate."""
        if self._socket is not None:
            self.close()

        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._socket = sock
        try:
            hello = json.loads(recv_frame(sock).decode("utf-8"))
            if not isinstance(hello, dict) or hello.get("type") != "server_hello":
                raise ValueError("invalid server_hello message")
            key = hello.get("public_key")
            if not isinstance(key, list) or len(key) != 2 or not all(type(v) is int for v in key):
                raise ValueError("invalid server public key")
            n, e = key
            if n <= 0 or n.bit_length() > 8192 or not 1 < e < n:
                raise ValueError("invalid server public key")
            self.server_public_key = (n, e)

            hs_payload, session_key = self.protocol.create_handshake(self.server_public_key)
            send_frame(sock, hs_payload)
            self._session_key = session_key

            msg_type, raw = self._recv_encrypted()
            if msg_type != MSG_CONTROL:
                raise ValueError("expected handshake confirmation")
            ack = json.loads(raw.decode("utf-8"))
            if not isinstance(ack, dict) or not ack.get("ok") or ack.get("type") != "handshake_ok":
                raise ConnectionError("server rejected handshake")

            if token is not None:
                self.authenticate_token(token)
            elif user_id is not None and password is not None:
                self.authenticate_password(user_id, password)
            elif user_id is not None and private_key is not None:
                self.authenticate_certificate(user_id, private_key)
        except (Exception, KeyboardInterrupt):
            self.close()
            raise

    def authenticate_password(self, user_id: str, password: str) -> str:
        """authenticate over the encrypted channel using a password and store the session token."""
        resp = self._control_request(
            {"action": "auth_password", "user_id": user_id, "password": password}
        )
        if not resp.get("ok"):
            raise PermissionError(resp.get("error", "password authentication failed"))
        self.session_token = str(resp["token"])
        return self.session_token

    def authenticate_certificate(self, user_id: str, private_key: tuple[int, ...]) -> str:
        """authenticate over the encrypted channel using rsa certificate challenge-response."""
        begin_resp = self._control_request({"action": "auth_cert_begin", "user_id": user_id})
        if not begin_resp.get("ok") or "challenge" not in begin_resp:
            raise PermissionError(begin_resp.get("error", "failed to obtain login challenge"))

        challenge = bytes.fromhex(begin_resp["challenge"])
        signature = sign_challenge(
            user_id,
            challenge,
            private_key,
            rsa=self.protocol.rsa_cipher,
            hasher=self.protocol.hasher,
        )
        finish_resp = self._control_request(
            {
                "action": "auth_cert_finish",
                "user_id": user_id,
                "challenge": challenge.hex(),
                "signature": str(signature),
            }
        )
        if not finish_resp.get("ok"):
            raise PermissionError(finish_resp.get("error", "certificate authentication failed"))
        self.session_token = str(finish_resp["token"])
        return self.session_token

    def authenticate_token(self, token: str) -> str:
        """authenticate using an existing session token."""
        resp = self._control_request({"action": "auth_token", "token": token})
        if not resp.get("ok"):
            raise PermissionError(resp.get("error", "session token rejected"))
        self.session_token = token
        return token

    def logout(self) -> None:
        """invalidate the active server session for this connection."""
        resp = self._control_request({"action": "logout"})
        if not resp.get("ok"):
            raise RuntimeError(resp.get("error", "logout failed"))
        self.session_token = None

    def send_message(
        self, plaintext: bytes, cipher: str = "aes", hash_algorithm: str = "sha256"
    ) -> None:
        """encrypt and send a message over the established secure channel."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes")
        self._send_encrypted(MSG_DATA, bytes(plaintext), cipher, hash_algorithm)

    def receive_message(self) -> bytes:
        """receive, verify, and decrypt a message from the server."""
        msg_type, payload = self._recv_encrypted()
        if msg_type == MSG_ERROR:
            err = json.loads(payload.decode("utf-8")).get("error", "server error")
            raise PermissionError(err)
        if msg_type != MSG_DATA:
            raise ValueError(f"unexpected message type: {msg_type}")
        return payload

    def set_timeout(self, seconds: Optional[float]) -> None:
        """Allow an interactive chat to wait indefinitely after the timed login."""
        sock, _ = self._require_connection()
        sock.settimeout(seconds)

    def close(self) -> None:
        """close the connection."""
        sock = self._socket
        self._socket = None
        self._session_key = None
        self.session_token = None
        self.server_public_key = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
