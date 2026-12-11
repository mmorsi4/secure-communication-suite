"""Authenticated, encrypted TCP server built on ``SecureProtocol`` and ``AuthManager``."""

import json
import logging
import socket
import threading
from typing import Callable, Optional

from auth.auth_manager import AuthManager

from .protocol import (
    MSG_CONTROL,
    MSG_DATA,
    MSG_ERROR,
    SecureProtocol,
    recv_frame,
    send_frame,
)

logger = logging.getLogger(__name__)

MessageHandler = Callable[[str, bytes], Optional[bytes]]


class SecureServer:
    """TCP server that authenticates clients and exchanges encrypted messages."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        protocol: Optional[SecureProtocol] = None,
        auth_manager: Optional[AuthManager] = None,
        *,
        server_keypair: Optional[dict] = None,
        key_bits: int = 2048,
        require_auth: bool = True,
        message_handler: Optional[MessageHandler] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.protocol = protocol or SecureProtocol()
        self.auth_manager = auth_manager or AuthManager(
            rng=self.protocol.rsa_cipher.rng,
            hasher=self.protocol.hasher,
        )
        keypair = server_keypair or self.protocol.key_manager.generate_keypair(bits=key_bits)
        self.public_key: tuple[int, int] = tuple(keypair["public_key"])
        self._private_key: tuple[int, ...] = tuple(keypair["private_key"])
        self.require_auth = require_auth
        self.message_handler: MessageHandler = message_handler or (lambda _uid, data: data)

        self._socket: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._accept_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._client_sockets: set[socket.socket] = set()
        self._client_threads: list[threading.Thread] = []

    def __enter__(self) -> "SecureServer":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    @property
    def is_running(self) -> bool:
        return self._socket is not None and not self._stop_event.is_set()

    def start(self, blocking: bool = False) -> None:
        """Bind socket and listen for incoming secure client connections."""
        if self._socket is not None:
            return

        self._stop_event.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(64)
        srv.settimeout(0.2)
        self.port = srv.getsockname()[1]
        self._socket = srv

        if blocking:
            self._accept_loop()
        else:
            self._accept_thread = threading.Thread(
                target=self._accept_loop,
                name="SecureServer-Accept",
                daemon=True,
            )
            self._accept_thread.start()

    def stop(self) -> None:
        """Gracefully shut down the server."""
        self._stop_event.set()
        srv = self._socket
        self._socket = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

        with self._lock:
            sockets = list(self._client_sockets)
            threads = list(self._client_threads)

        for conn in sockets:
            self._close_socket(conn)

        if self._accept_thread is not None and self._accept_thread is not threading.current_thread():
            self._accept_thread.join(timeout=2.0)
        self._accept_thread = None

        current = threading.current_thread()
        for thread in threads:
            if thread is not current:
                thread.join(timeout=2.0)

        with self._lock:
            self._client_threads.clear()

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._socket is not None:
            try:
                conn, _addr = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._lock:
                self._client_sockets.add(conn)
                thread = threading.Thread(
                    target=self._handle_client,
                    args=(conn,),
                    daemon=True,
                )
                self._client_threads.append(thread)
                thread.start()

    @staticmethod
    def _close_socket(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def _send_encrypted(
        self,
        conn: socket.socket,
        session_key: bytes,
        msg_type: int,
        payload: bytes,
    ) -> None:
        packet = self.protocol.pack_message(bytes([msg_type]) + payload, session_key)
        send_frame(conn, packet)

    def _send_control(self, conn: socket.socket, session_key: bytes, body: dict) -> None:
        self._send_encrypted(
            conn,
            session_key,
            MSG_CONTROL,
            json.dumps(body, separators=(",", ":")).encode("utf-8"),
        )

    def _send_error(self, conn: socket.socket, session_key: bytes, message: str) -> None:
        self._send_encrypted(
            conn,
            session_key,
            MSG_ERROR,
            json.dumps({"error": message}, separators=(",", ":")).encode("utf-8"),
        )

    def _perform_handshake(self, conn: socket.socket) -> bytes:
        n, e = self.public_key
        hello = json.dumps(
            {"type": "server_hello", "public_key": [n, e]},
            separators=(",", ":"),
        ).encode("utf-8")
        send_frame(conn, hello)
        hs_payload = recv_frame(conn)
        session_key = self.protocol.accept_handshake(hs_payload, self._private_key)
        self._send_control(conn, session_key, {"ok": True, "type": "handshake_ok"})
        return session_key

    def _handle_control(
        self,
        req: dict,
        authenticated_user: Optional[str],
        session_token: Optional[str],
    ) -> tuple[dict, Optional[str], Optional[str]]:
        action = req.get("action")

        if action == "auth_password":
            user_id = req.get("user_id")
            password = req.get("password")
            if not isinstance(user_id, str) or not isinstance(password, str):
                return {"ok": False, "error": "invalid credentials"}, None, None
            token = self.auth_manager.login_with_password(user_id, password)
            if token is None:
                return {"ok": False, "error": "invalid credentials"}, None, None
            return {"ok": True, "token": token, "user_id": user_id}, user_id, token

        if action == "auth_cert_begin":
            user_id = req.get("user_id")
            if not isinstance(user_id, str) or not user_id.strip():
                return {"ok": False, "error": "invalid user_id"}, authenticated_user, session_token
            challenge = self.auth_manager.begin_certificate_login(user_id)
            return (
                {"ok": True, "challenge": challenge.hex()},
                authenticated_user,
                session_token,
            )

        if action == "auth_cert_finish":
            user_id = req.get("user_id")
            challenge_hex = req.get("challenge")
            signature_raw = req.get("signature")
            try:
                challenge = bytes.fromhex(str(challenge_hex))
                signature = int(signature_raw)
            except (TypeError, ValueError):
                return {"ok": False, "error": "malformed certificate proof"}, None, None
            if not isinstance(user_id, str):
                return {"ok": False, "error": "invalid user_id"}, None, None
            token = self.auth_manager.login_with_certificate(user_id, challenge, signature)
            if token is None:
                return {"ok": False, "error": "certificate authentication failed"}, None, None
            return {"ok": True, "token": token, "user_id": user_id}, user_id, token

        if action == "auth_token":
            token = req.get("token")
            user_id = self.auth_manager.validate_session(token) if isinstance(token, str) else None
            if user_id is None:
                return {"ok": False, "error": "invalid or expired session token"}, None, None
            return {"ok": True, "token": token, "user_id": user_id}, user_id, token

        if action == "logout":
            if session_token is not None:
                self.auth_manager.logout(session_token)
            return {"ok": True}, None, None

        return {"ok": False, "error": f"unknown action: {action!r}"}, authenticated_user, session_token

    def _handle_client(self, conn: socket.socket) -> None:
        authenticated_user: Optional[str] = None
        session_token: Optional[str] = None
        try:
            session_key = self._perform_handshake(conn)
            while not self._stop_event.is_set():
                packet = recv_frame(conn)
                inner = self.protocol.unpack_message(packet, session_key)
                if not inner:
                    raise ValueError("empty encrypted frame")

                msg_type, body = inner[0], inner[1:]
                if msg_type == MSG_CONTROL:
                    req = json.loads(body.decode("utf-8"))
                    reply, authenticated_user, session_token = self._handle_control(
                        req, authenticated_user, session_token
                    )
                    self._send_control(conn, session_key, reply)
                elif msg_type == MSG_DATA:
                    if self.require_auth:
                        active_user = (
                            self.auth_manager.validate_session(session_token)
                            if session_token is not None
                            else None
                        )
                        if active_user is None:
                            self._send_error(conn, session_key, "authentication required")
                            continue
                        authenticated_user = active_user

                    response = self.message_handler(authenticated_user or "anonymous", body)
                    if response is not None:
                        self._send_encrypted(conn, session_key, MSG_DATA, response)
                else:
                    raise ValueError(f"unsupported message type: {msg_type}")
        except (ConnectionError, OSError, ValueError, json.JSONDecodeError) as exc:
            logger.debug("client connection ended: %s", exc)
        finally:
            with self._lock:
                self._client_sockets.discard(conn)
            self._close_socket(conn)
