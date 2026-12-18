"""Two-way encrypted chat over real loopback sockets."""

import hashlib
import queue
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from auth.auth_manager import AuthManager
from chat import Chat, fingerprint, protocol
from services.client import SecureClient
from services.protocol import PACKET_TYPES, send_frame
from services.server import SecureServer


class TestChat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = protocol().key_manager.generate_keypair(1024)

    def setUp(self):
        self.messages = queue.Queue()
        self.events = queue.Queue()
        self.now = 0
        wire = protocol()
        self.server = SecureServer(
            port=0, protocol=wire, server_keypair=self.keys, single_client=True,
            auth_manager=AuthManager(rng=wire.key_manager.rng, clock=lambda: self.now),
            on_presence=lambda user, joined: self.events.put((user, joined)),
            message_handler=lambda user, data: self.messages.put((user, data)),
        )
        self.server.auth_manager.register_user("alice", "test-password")
        self.server.start()
        self.addCleanup(self.server.stop)

    def client(self):
        client = SecureClient(port=self.server.port, protocol=protocol(), timeout=3)
        client.connect()
        self.addCleanup(client.close)
        return client

    def test_encrypted_messages_both_ways(self):
        client = self.client()
        n, e = self.server.public_key
        expected = hashlib.sha256(f"{n}:{e}".encode()).digest()[:16].hex(" ", 2)
        self.assertEqual(fingerprint(client.server_public_key), expected)
        self.assertNotEqual(fingerprint((3233, 17)), expected)
        client.authenticate_password("alice", "test-password")
        with patch("services.server.send_frame", wraps=send_frame) as sent, \
             patch("services.client.send_frame", wraps=send_frame) as replies:
            for (cipher, digest), magic in PACKET_TYPES.items():
                with self.subTest(cipher=cipher, digest=digest):
                    self.server.send_message("alice", b"Server goes first", cipher, digest)
                    self.assertEqual(client.receive_message(), b"Server goes first")
                    client.send_message(b"Reply from the client", cipher, digest)
                    self.assertEqual(self.messages.get(timeout=3), ("alice", b"Reply from the client"))
                    for frame in (sent, replies):
                        packet = frame.call_args.args[1]
                        self.assertEqual(packet[:4], magic)
                        self.assertNotIn(b"Server goes first", packet)
                        self.assertNotIn(b"Reply from the client", packet)

    def test_simultaneous_messages_keep_their_order(self):
        client = self.client()
        client.authenticate_password("alice", "test-password")
        start = threading.Barrier(2, timeout=3)
        outgoing = [b"one", b"two", b"three"]
        incoming = [b"first", b"second", b"third"]

        def send_from_server():
            start.wait()
            for message in incoming:
                self.server.send_message("alice", message)

        with ThreadPoolExecutor(max_workers=1) as pool:
            sender = pool.submit(send_from_server)
            start.wait()
            for message in outgoing:
                client.send_message(message)
            sender.result(timeout=3)

        self.assertEqual([client.receive_message() for _ in incoming], incoming)
        self.assertEqual([self.messages.get(timeout=3) for _ in outgoing],
                         [("alice", message) for message in outgoing])

    def test_unexpected_server_disconnect_returns_client_to_menu(self):
        client = self.client()
        client.authenticate_password("alice", "test-password")
        chat = Chat("Client", "localhost", client.send_message)
        chat.interactive = True
        self.server.stop()
        # Chat.listen handles both EOF and timeouts. Require a real closure first.
        with self.assertRaises(ConnectionError):
            client.receive_message()
        chat.listen(client)
        self.assertEqual(chat.status, "Disconnected")
        self.assertIn("Press Enter", chat.lines[-1])
        self.assertFalse(chat.submit(""))

    def test_login_required_and_logout(self):
        client = self.client()
        with self.assertRaises(PermissionError):
            client.authenticate_password("alice", "wrong")
        with self.assertRaises(ConnectionError):
            self.server.send_message("alice", b"private")
        client.authenticate_password("alice", "test-password")
        client.logout()
        with self.assertRaises(ConnectionError):
            self.server.send_message("alice", b"private")

    def test_only_one_client_and_reconnect(self):
        first, second = self.client(), self.client()
        token = first.authenticate_password("alice", "test-password")
        self.assertEqual(self.events.get(timeout=3), ("alice", True))
        with self.assertRaises(PermissionError):
            second.authenticate_password("alice", "test-password")
        first.close()
        self.assertEqual(self.events.get(timeout=3), ("alice", False))
        self.assertIsNone(self.server.auth_manager.validate_session(token))
        second.authenticate_password("alice", "test-password")
        self.server.send_message("alice", b"welcome back")
        self.assertEqual(second.receive_message(), b"welcome back")

    def test_expired_session_cannot_receive(self):
        client = self.client()
        client.authenticate_password("alice", "test-password")
        self.now += self.server.auth_manager.session_ttl
        with self.assertRaises(PermissionError):
            self.server.send_message("alice", b"private")

    def test_commands_change_outgoing_algorithm_without_sending_commands(self):
        send = Mock()
        chat = Chat("Client", "localhost", send)
        chat.interactive = True
        chat.submit("/3des")
        chat.submit("/md5")
        chat.submit("مرحبا")
        self.assertFalse(chat.submit("/quit"))
        send.assert_called_once_with("مرحبا".encode(), "3des", "md5")
