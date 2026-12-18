"""unit and integration tests for services/ (protocol, vault, server, client)."""

import hmac
import json
import os
import secrets
import tempfile
import threading
import unittest

from asymmetric.rsa_cipher import RSACipher
from auth.auth_manager import AuthManager
from auth.cert_auth import CertificateAuthenticator
from auth.certificates import CertificateAuthority
from auth.password_auth import PasswordAuthenticator
from block_cipher.aes_cipher import AESCipher
from key_management.key_manager import KeyManager
from key_management.key_store import EncryptedFileKeyStore
from key_management.random_gen import SecureRandom
from services.client import SecureClient
from services.protocol import SecureProtocol
from services.server import SecureServer
from services.vault import SecureVault

# use the real hmac-drbg-backed securerandom seeded via os csprng so tests stay offline.
RNG = SecureRandom(entropy_source=secrets.token_bytes)
RSA = RSACipher(rng=RNG)
KEY_MANAGER = KeyManager(rng=RNG, asymmetric_cipher=RSA)
SERVER_KEYPAIR = KEY_MANAGER.generate_keypair(1024)
CA = CertificateAuthority("CSE461-Test-CA", keypair=RSA.generate_keypair(1024), rng=RNG)
ALICE_KEYS = RSA.generate_keypair(1024)
ALICE_CERT = CA.issue_certificate("alice", ALICE_KEYS["public_key"])


def make_auth_manager(use_ca: bool = False) -> AuthManager:
    pw = PasswordAuthenticator(rng=RNG)
    cert = (
        CertificateAuthenticator.trusting(CA, rng=RNG)
        if use_ca
        else CertificateAuthenticator(rsa_cipher=RSA, rng=RNG)
    )
    return AuthManager(password_auth=pw, cert_auth=cert, rng=RNG)


class TestSecureProtocol(unittest.TestCase):
    def test_handshake_stub_and_create_roundtrip(self):
        proto = SecureProtocol(key_manager=KEY_MANAGER)
        payload = proto.initiate_handshake(SERVER_KEYPAIR["public_key"])
        accepted = proto.accept_handshake(payload, SERVER_KEYPAIR["private_key"])
        self.assertEqual(accepted, proto.last_session_key)
        self.assertEqual(len(accepted), 16)

        payload2, created = proto.create_handshake(SERVER_KEYPAIR["public_key"])
        accepted2 = proto.accept_handshake(payload2, SERVER_KEYPAIR["private_key"])
        self.assertEqual(accepted2, created)

    def test_handshake_rejects_tampered_rsa_wrapped_key(self):
        proto = SecureProtocol(key_manager=KEY_MANAGER)
        payload = bytearray(proto.initiate_handshake(SERVER_KEYPAIR["public_key"]))
        payload[-1] ^= 0x01
        with self.assertRaises(ValueError):
            proto.accept_handshake(bytes(payload), SERVER_KEYPAIR["private_key"])

    def test_pack_unpack_and_fresh_nonces(self):
        for key_size in (16, 32):
            proto = SecureProtocol(key_manager=KEY_MANAGER, aes_cipher=AESCipher(key_size))
            _, session_key = proto.create_handshake(SERVER_KEYPAIR["public_key"])
            self.assertEqual(len(session_key), key_size)

            for msg in (b"", b"hello", b"Secure Suite " * 10, bytes(range(256))):
                pkt1 = proto.pack_message(msg, session_key)
                pkt2 = proto.pack_message(msg, session_key)
                self.assertNotEqual(pkt1, pkt2)  # fresh nonce each call
                self.assertEqual(proto.unpack_message(pkt1, session_key), msg)
                self.assertEqual(proto.unpack_message(pkt2, session_key), msg)

    def test_message_algorithm_choices(self):
        sender = SecureProtocol(key_manager=KEY_MANAGER)
        receiver = SecureProtocol(key_manager=KEY_MANAGER)
        key = secrets.token_bytes(16)
        default = sender.pack_message(b"default", key)
        self.assertEqual(default[:6], b"PK01\x10\x10")
        self.assertEqual(default[-32:], hmac.digest(key, default[:-32], "sha256"))
        for cipher in ("AES", "DES", "3DES"):
            for algorithm in ("SHA", "MD5"):
                with self.subTest(cipher=cipher, hash_algorithm=algorithm):
                    packet = sender.pack_message(b"message", key, cipher=cipher, hash_algorithm=algorithm)
                    size = 32 if algorithm == "SHA" else 16
                    digest = "sha256" if algorithm == "SHA" else "md5"
                    self.assertEqual(packet[-size:], hmac.digest(key, packet[:-size], digest))
                    self.assertEqual(packet[4], 16 if cipher == "AES" else 8)
                    self.assertEqual(receiver.unpack_message(packet, key), b"message")
                    other = b"PK03" if packet[:4] == b"PK01" else b"PK01"
                    with self.assertRaises(ValueError):
                        receiver.unpack_message(other + packet[4:], key)
                    with self.assertRaises(ValueError):
                        receiver.unpack_message(packet, secrets.token_bytes(16))

    def test_unsupported_algorithms(self):
        proto = SecureProtocol(key_manager=KEY_MANAGER)
        key = secrets.token_bytes(16)
        with self.assertRaises(ValueError):
            proto.pack_message(b"test", key, cipher="unknown")
        with self.assertRaises(ValueError):
            proto.pack_message(b"test", key, hash_algorithm="sha1")

    def test_tampering_and_wrong_key_rejected(self):
        proto = SecureProtocol(key_manager=KEY_MANAGER)
        _, key = proto.create_handshake(SERVER_KEYPAIR["public_key"])
        packet = proto.pack_message(b"confidential payload", key)

        # flip a byte in the ciphertext/body
        tampered_body = bytearray(packet)
        tampered_body[10] ^= 0xFF
        with self.assertRaises(ValueError):
            proto.unpack_message(bytes(tampered_body), key)

        # flip a byte in the trailing sha-256 hmac
        tampered_mac = bytearray(packet)
        tampered_mac[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            proto.unpack_message(bytes(tampered_mac), key)

        # wrong key
        wrong_key = KEY_MANAGER.generate_symmetric_key(128)
        with self.assertRaises(ValueError):
            proto.unpack_message(packet, wrong_key)


class TestSecureVault(unittest.TestCase):
    def test_store_and_retrieve_file_with_keystore_backed_key_manager(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EncryptedFileKeyStore(
                storage_dir=os.path.join(tmp, "keystore"),
                rng=RNG,
            )
            km = KeyManager(rng=RNG, key_store=store, asymmetric_cipher=RSA)
            vault = SecureVault(vault_dir=os.path.join(tmp, "vault"), key_manager=km)

            src = os.path.join(tmp, "secret.bin")
            dst = os.path.join(tmp, "out", "recovered.bin")
            payload = b"Top secret binary data:\x00\xff\x10" * 20
            with open(src, "wb") as handle:
                handle.write(payload)

            key = vault.generate_key(256)
            km.store_key("vault-master", key, "strong-passphrase")
            loaded_key = km.load_key("vault-master", "strong-passphrase")
            self.assertEqual(loaded_key, key)

            vault.store_file(src, "my_secret", loaded_key)
            self.assertTrue(vault.item_exists("my_secret"))
            self.assertEqual(vault.list_items(), ["my_secret"])

            # stored file must not leak plaintext or plaintext hash.
            vault_file = os.path.join(tmp, "vault", "my_secret.vault")
            with open(vault_file, "r", encoding="utf-8") as handle:
                raw_disk = handle.read()
            self.assertNotIn("Top secret", raw_disk)
            self.assertNotIn(payload.hex(), raw_disk.lower())
            self.assertNotIn(vault.hasher.hexdigest(payload), raw_disk.lower())

            vault.retrieve_file("my_secret", dst, loaded_key)
            with open(dst, "rb") as handle:
                self.assertEqual(handle.read(), payload)

            vault.delete_item("my_secret")
            self.assertFalse(vault.item_exists("my_secret"))

    def test_vault_tamper_wrong_key_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = SecureVault(vault_dir=tmp, key_manager=KEY_MANAGER)
            key = vault.generate_key(128)
            vault.store_bytes(b"important", "item1", key)

            with self.assertRaises(ValueError):
                vault.retrieve_bytes("item1", KEY_MANAGER.generate_symmetric_key(128))

            # tamper with ciphertext on disk
            path = os.path.join(tmp, "item1.vault")
            with open(path, "r", encoding="utf-8") as handle:
                record = json.load(handle)
            ct = bytearray.fromhex(record["ciphertext"])
            ct[0] ^= 0x01
            record["ciphertext"] = ct.hex()
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(record, handle)
            with self.assertRaises(ValueError):
                vault.retrieve_bytes("item1", key)

            # reject path traversal item names
            for bad_name in ("../evil", "dir/file", "dir\\file", ".hidden", ""):
                with self.assertRaises(ValueError):
                    vault.store_bytes(b"x", bad_name, key)


class TestSecureServerAndClient(unittest.TestCase):
    def _make_server(self, auth_manager=None, **kwargs) -> SecureServer:
        proto = SecureProtocol(key_manager=KEY_MANAGER)
        return SecureServer(
            host="127.0.0.1",
            port=0,
            protocol=proto,
            auth_manager=auth_manager or make_auth_manager(),
            server_keypair=SERVER_KEYPAIR,
            **kwargs,
        )

    def test_password_auth_and_encrypted_messaging(self):
        auth = make_auth_manager()
        auth.register_user("alice", "correct-horse-battery")

        def handler(user_id: str, msg: bytes) -> bytes:
            return f"{user_id}:".encode("utf-8") + msg.upper()

        with self._make_server(auth_manager=auth, message_handler=handler) as server:
            client_proto = SecureProtocol(key_manager=KEY_MANAGER)
            with SecureClient("127.0.0.1", server.port, client_proto) as client:
                token = client.authenticate_password("alice", "correct-horse-battery")
                self.assertEqual(auth.validate_session(token), "alice")

                client.send_message(b"hello secure world")
                self.assertEqual(client.receive_message(), b"alice:HELLO SECURE WORLD")

                client.send_message(b"alternate", cipher="3des", hash_algorithm="md5")
                self.assertEqual(client.receive_message(), b"alice:ALTERNATE")

                # logout revokes session and blocks further data messages
                client.logout()
                self.assertIsNone(auth.validate_session(token))
                client.send_message(b"after logout")
                with self.assertRaises(PermissionError):
                    client.receive_message()

    def test_unauthenticated_and_bad_credentials_rejected(self):
        auth = make_auth_manager()
        auth.register_user("alice", "valid-password-123")

        with self._make_server(auth_manager=auth) as server:
            client_proto = SecureProtocol(key_manager=KEY_MANAGER)
            with SecureClient("127.0.0.1", server.port, client_proto) as client:
                # sending data before authentication must be rejected
                client.send_message(b"unauthorized")
                with self.assertRaises(PermissionError):
                    client.receive_message()

                # wrong password must be rejected
                with self.assertRaises(PermissionError):
                    client.authenticate_password("alice", "wrong-password")

    def test_certificate_auth_and_token_reuse(self):
        auth = make_auth_manager(use_ca=True)
        auth.register_certificate("alice", ALICE_CERT)

        with self._make_server(auth_manager=auth) as server:
            client_proto = SecureProtocol(key_manager=KEY_MANAGER)
            with SecureClient("127.0.0.1", server.port, client_proto) as client:
                token = client.authenticate_certificate("alice", ALICE_KEYS["private_key"])
                client.send_message(b"cert payload")
                self.assertEqual(client.receive_message(), b"cert payload")

            # new client reconnects using the active session token
            client2 = SecureClient(
                "127.0.0.1", server.port, SecureProtocol(key_manager=KEY_MANAGER)
            )
            try:
                client2.connect(token=token)
                client2.send_message(b"token payload")
                self.assertEqual(client2.receive_message(), b"token payload")

                # revoking all sessions takes effect immediately on the open connection
                auth.logout_all("alice")
                client2.send_message(b"revoked payload")
                with self.assertRaises(PermissionError):
                    client2.receive_message()
            finally:
                client2.close()

    def test_concurrent_clients(self):
        auth = make_auth_manager()
        for idx in range(3):
            auth.register_user(f"user{idx}", f"passphrase-{idx}-ok")

        with self._make_server(auth_manager=auth) as server:
            results: dict[int, bytes] = {}
            errors: list[Exception] = []

            def worker(idx: int) -> None:
                try:
                    c = SecureClient(
                        "127.0.0.1", server.port, SecureProtocol(key_manager=KEY_MANAGER)
                    )
                    with c:
                        c.authenticate_password(f"user{idx}", f"passphrase-{idx}-ok")
                        msg = f"message-{idx}".encode("utf-8")
                        c.send_message(msg)
                        results[idx] = c.receive_message()
                except Exception as exc:  # pragma: no cover - surfaced in assertion
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(3)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)

            self.assertEqual(errors, [])
            self.assertEqual(results, {0: b"message-0", 1: b"message-1", 2: b"message-2"})


if __name__ == "__main__":
    unittest.main()
