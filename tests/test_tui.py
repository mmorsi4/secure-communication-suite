import hashlib
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tui import Suite


class TestTerminalMenu(unittest.TestCase):
    def menu(self, *answers):
        inputs = io.StringIO("\n".join([*answers, "0"]) + "\n")
        output = io.StringIO()
        with TemporaryDirectory() as folder, patch("sys.stdin", inputs), redirect_stdout(output):
            Suite(Path(folder)).run()
        self.assertEqual(inputs.read(), "", "Menu exited before reading all answers")
        return output.getvalue()

    @patch("tui.host_chat")
    def test_start_server_with_defaults(self, host):
        self.menu("1", "", "", "", "test-password", "test-password")
        host.assert_called_once_with("127.0.0.1", 9000, "alice", "test-password")

    @patch("tui.join_chat")
    def test_client_recovers_from_invalid_port_and_cancellation(self, join):
        output = self.menu("99", "2", "", "65536", "2", "/back",
                           "2", "localhost", "9010", "bob")
        self.assertIn("Choose 0 to", output)
        self.assertIn("port from 1 to 65535", output)
        join.assert_called_once()
        self.assertEqual(join.call_args.args[:3], ("localhost", 9010, "bob"))

    def test_session_key_round_trip_for_each_cipher(self):
        for number, name in enumerate(("AES-128", "AES-192", "AES-256", "DES", "3DES-2K", "3DES-3K"), 1):
            with self.subTest(cipher=name):
                output = self.menu("3", "1", str(number), "1", "hello",
                                   "3", "2", str(number), "1", "")
                self.assertIn(f"{name} nonce.tag.ciphertext", output)
                self.assertIn("Message  hello", output)

    def test_hash_selection_and_reuse_of_last_digest(self):
        for number, reference in [("1", hashlib.sha256), ("2", hashlib.md5)]:
            with self.subTest(choice=number):
                output = self.menu("5", "1", number, "hello",
                                   "5", "2", number, "hello", "",
                                   "5", "2", number, "edited", "")
                self.assertIn(reference(b"hello").hexdigest(), output)
                self.assertIn("  Match", output)
                self.assertIn("  Mismatch", output)
