"""authenticated, encrypted tcp server."""

import json
import socket
import threading
from dataclasses import dataclass, field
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

MessageHandler = Callable[[str, bytes], Optional[bytes]]


@dataclass(repr=False)
class _Peer:
    """Serialize server-initiated messages with replies on the same TCP stream."""

    conn: socket.socket
    key: bytes
    user: Optional[str] = None
    token: Optional[str] = None
    write_lock: threading.Lock = field(default_factory=threading.Lock)


class SecureServer:
    """tcp server that authenticates clients and exchanges encrypted messages."""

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
        on_presence: Optional[Callable[[str, bool], None]] = None,
        single_client: bool = False,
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
        self.on_presence = on_presence
        self.single_client = single_client
        self._peers: dict[socket.socket, _Peer] = {}

        self._socket: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._accept_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._client_sockets: set[socket.socket] = set()
        self._client_threads: set[threading.Thread] = set()

    def __enter__(self) -> "SecureServer":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    @property
    def is_running(self) -> bool:
        return self._socket is not None and not self._stop_event.is_set()

    def start(self, blocking: bool = False) -> None:
        """bind socket and listen for incoming secure client connections."""
        if self._socket is not None:
            return

        self._stop_event.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.host, self.port))
            srv.listen(64)
        except OSError:
            srv.close()
            raise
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
        """gracefully shut down the server."""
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
        listener = self._socket
        while not self._stop_event.is_set() and listener is not None:
            try:
                conn, _addr = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._lock:
                if self._stop_event.is_set():
                    conn.close()
                    break
                self._client_sockets.add(conn)
                thread = threading.Thread(
                    target=self._handle_client,
                    args=(conn,),
                    daemon=True,
                )
                self._client_threads.add(thread)
                thread.start()

    def send_message(
        self, user_id: str, plaintext: bytes, cipher: str = "aes", hash_algorithm: str = "sha256"
    ) -> None:
        """Push a message to a single logged-in client without waiting for a request."""
        with self._lock:
            matches = [peer for peer in self._peers.values() if peer.user == user_id]
        if not matches:
            raise ConnectionError("Waiting for the client to sign in.")
        if len(matches) > 1:
            raise ConnectionError("Multiple clients signed in. Keep only one connection open.")
        peer = matches[0]
        with peer.write_lock:
            if self.auth_manager.validate_session(peer.token) != user_id:
                raise PermissionError("Client session ended. Ask the client to reconnect.")
            packet = self.protocol.pack_message(
                bytes([MSG_DATA]) + plaintext, peer.key, cipher, hash_algorithm
            )
            send_frame(peer.conn, packet)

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
        try:
            session_key = self._perform_handshake(conn)
            peer = _Peer(conn, session_key)
            while not self._stop_event.is_set():
                packet = recv_frame(conn)
                inner = self.protocol.unpack_message(packet, session_key)
                if not inner:
                    raise ValueError("empty encrypted frame")

                msg_type, body = inner[0], inner[1:]
                if msg_type == MSG_CONTROL:
                    req = json.loads(body.decode("utf-8"))
                    if not isinstance(req, dict):
                        raise ValueError("invalid control message")
                    previous = peer.user
                    with peer.write_lock:
                        reply, user, token = self._handle_control(req, peer.user, peer.token)
                        with self._lock:
                            if self.single_client and user and self._peers and conn not in self._peers:
                                if req.get("action") != "auth_token":
                                    self.auth_manager.logout(token)
                                reply = {"ok": False, "error": "A client is already connected."}
                                user, token = None, None
                            peer.user, peer.token = user, token
                            if user:
                                self._peers[conn] = peer
                            else:
                                self._peers.pop(conn, None)
                        self._send_control(conn, session_key, reply)
                    if self.on_presence and previous != user:
                        if previous:
                            self.on_presence(previous, False)
                        if user:
                            self.on_presence(user, True)
                elif msg_type == MSG_DATA:
                    if self.require_auth:
                        if self.auth_manager.validate_session(peer.token) is None:
                            with peer.write_lock:
                                self._send_error(conn, session_key, "authentication required")
                            continue

                    response = self.message_handler(peer.user or "anonymous", body)
                    if response is not None:
                        with peer.write_lock:
                            self._send_encrypted(conn, session_key, MSG_DATA, response)
                else:
                    raise ValueError(f"unsupported message type: {msg_type}")
        except (OSError, ValueError):
            return
        finally:
            with self._lock:
                self._client_sockets.discard(conn)
                peer = self._peers.pop(conn, None)
                self._client_threads.discard(threading.current_thread())
            self._close_socket(conn)
            if self.single_client and peer:
                self.auth_manager.logout(peer.token)
            if self.on_presence and peer:
                self.on_presence(peer.user, False)
