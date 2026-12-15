"""unit tests for key_management."""

import json
import os
import secrets
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from key_management.key_manager import KeyManager
from key_management.key_store import EncryptedFileKeyStore
from key_management.random_gen import QCI_MAX_SAMPLES_PER_REQUEST, SecureRandom


class _FakeResponse:
    def __init__(self, status_code: int, json_data):
        self.status_code = status_code
        self._json_data = json_data

    def json(self):
        return self._json_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class TestSecureRandom(unittest.TestCase):
    def test_deterministic_with_same_seed(self):
        r1 = SecureRandom(seed=b"a" * 32)
        r2 = SecureRandom(seed=b"a" * 32)
        r3 = SecureRandom(seed=b"b" * 32)

        out1 = r1.random_bytes(48)
        self.assertEqual(out1, r2.random_bytes(48))
        self.assertNotEqual(out1, r3.random_bytes(48))
        self.assertNotEqual(out1, r1.random_bytes(48))

    def test_entropy_source_seeds_drbg_once(self):
        calls: list[int] = []

        def fake_entropy(n: int) -> bytes:
            calls.append(n)
            return b"\x55" * n

        rng = SecureRandom(entropy_source=fake_entropy)
        b1 = rng.random_bytes(16)
        b2 = rng.random_bytes(64)
        self.assertEqual(calls, [32])
        self.assertEqual(len(b1), 16)
        self.assertEqual(len(b2), 64)

    def test_integer_helpers_and_validation(self):
        rng = SecureRandom(seed=b"test-seed-" * 4)
        for _ in range(20):
            self.assertIn(rng.random_below(5), range(5))
            val = rng.random_int_range(-3, 3)
            self.assertTrue(-3 <= val <= 3)

        n = rng.random_n_bit_integer(64, exact_bit_length=True, odd=True)
        self.assertEqual(n.bit_length(), 64)
        self.assertEqual(n % 2, 1)

        with self.assertRaises(ValueError):
            rng.random_bytes(-1)
        with self.assertRaises(ValueError):
            rng.random_below(0)

    def test_qci_access_token_cache_401_refresh_and_chunking(self):
        auth_calls = 0
        qrng_calls = 0
        requested_sizes: list[int] = []

        def fake_post(url, json=None, headers=None, timeout=None):
            nonlocal auth_calls, qrng_calls
            if url.endswith("/auth/v1/access-tokens"):
                auth_calls += 1
                return _FakeResponse(
                    200,
                    {
                        "access_token": f"tok-{auth_calls}",
                    },
                )
            if url.endswith("/qrng/random_numbers"):
                qrng_calls += 1
                if qrng_calls == 2:
                    return _FakeResponse(401, {"error": "expired"})
                requested_sizes.append(json["n_samples"])
                return _FakeResponse(200, [(i + qrng_calls) % 256 for i in range(json["n_samples"])])
            raise AssertionError(f"Unexpected URL: {url}")

        with patch.dict(os.environ, {"QCI_API_TOKEN": "dummy-refresh"}, clear=True):
            rng = SecureRandom()
            with patch("key_management.random_gen.requests.post", side_effect=fake_post):
                b1 = rng.trng(4)
                b2 = rng.trng(QCI_MAX_SAMPLES_PER_REQUEST + 3)

        self.assertEqual(b1, bytes([1, 2, 3, 4]))
        self.assertEqual(len(b2), QCI_MAX_SAMPLES_PER_REQUEST + 3)
        self.assertEqual(auth_calls, 2)
        self.assertEqual(requested_sizes, [4, QCI_MAX_SAMPLES_PER_REQUEST, 3])

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                SecureRandom().trng(8)


class TestKeyManager(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rng = SecureRandom(seed=b"key-manager-seed-" * 2, entropy_source=secrets.token_bytes)
        cls.km = KeyManager(rng=cls.rng)
        cls.keypair = cls.km.generate_keypair(bits=512)

    def test_symmetric_key_sizes(self):
        for bits in (128, 192, 256):
            self.assertEqual(len(self.km.generate_symmetric_key(bits)), bits // 8)
        for bad in (64, 512, True):
            with self.assertRaises(ValueError):
                self.km.generate_symmetric_key(bad)

    def test_wrap_and_unwrap_preserves_leading_zeros(self):
        pub = self.keypair["public_key"]
        priv = self.keypair["private_key"]
        session_key = b"\x00\x00\x05" + self.km.generate_symmetric_key(256)[3:]

        w1 = self.km.wrap_session_key(session_key, pub)
        w2 = self.km.wrap_session_key(session_key, pub)
        self.assertNotEqual(w1, w2)
        self.assertEqual(self.km.unwrap_session_key(w1, priv), session_key)
        self.assertEqual(self.km.unwrap_session_key(w2, priv[:2]), session_key)

    def test_unwrap_rejects_tampering_and_wrong_key(self):
        pub = self.keypair["public_key"]
        priv = self.keypair["private_key"]
        wrapped = bytearray(self.km.wrap_session_key(self.km.generate_symmetric_key(128), pub))
        wrapped[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            self.km.unwrap_session_key(bytes(wrapped), priv)

        other = self.km.generate_keypair(bits=512)
        valid = self.km.wrap_session_key(b"\x11" * 16, pub)
        with self.assertRaises(ValueError):
            self.km.unwrap_session_key(valid, other["private_key"])

    def test_serialize_and_store_lifecycle(self):
        serialized = KeyManager.serialize_keypair(self.keypair)
        restored = KeyManager.deserialize_keypair(serialized)
        self.assertEqual(restored, self.keypair)

        with tempfile.TemporaryDirectory() as tmpdir:
            store = EncryptedFileKeyStore(storage_dir=tmpdir, rng=self.rng)
            km = KeyManager(rng=self.rng, key_store=store)
            k1 = km.generate_symmetric_key(256)
            km.store_key("s1", k1, "pw")
            self.assertEqual(km.load_key("s1", "pw"), k1)

            k2 = km.rotate_symmetric_key("s1", "pw", bits=256)
            self.assertNotEqual(k1, k2)
            self.assertEqual(km.load_key("s1", "pw"), k2)
            km.delete_key("s1")


class TestEncryptedFileKeyStore(unittest.TestCase):
    def test_save_load_delete_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = EncryptedFileKeyStore(storage_dir=tmpdir)
            secret = b"\x00\xab\xcd" + os.urandom(29)

            store.save_key("master", secret, "pass-123")
            self.assertEqual(store.load_key("master", "pass-123"), secret)

            key_file = Path(tmpdir) / "master.key.json"
            saved_data = json.loads(key_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_data["kdf"], "hmac_sha256_salt")
            self.assertNotIn(secret.hex(), json.dumps(saved_data))

            with self.assertRaises(ValueError):
                store.load_key("master", "wrong-pass")

            # tamper with stored ciphertext
            data = json.loads(key_file.read_text(encoding="utf-8"))
            ct = bytearray.fromhex(data["ciphertext"])
            ct[0] ^= 0xFF
            data["ciphertext"] = ct.hex()
            key_file.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                store.load_key("master", "pass-123")

            store.delete_key("master")
            with self.assertRaises(FileNotFoundError):
                store.load_key("master", "pass-123")

    def test_legacy_pbkdf2_key_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "legacy.key.json"
            path.write_text(
                json.dumps({
                    "iterations": 500,
                    "salt": "00" * 16,
                    "nonce": "00" * 16,
                    "ciphertext": "00",
                    "tag": "00" * 16,
                }),
                encoding="utf-8",
            )
            store = EncryptedFileKeyStore(storage_dir=tmpdir)
            with self.assertRaisesRegex(ValueError, "Unsupported key derivation"):
                store.load_key("legacy", "pass-123")

    def test_invalid_key_id_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = EncryptedFileKeyStore(storage_dir=tmpdir)
            for bad in ("../evil", "a/b", "..", ""):
                with self.assertRaises(ValueError):
                    store.save_key(bad, b"1234", "pw")


if __name__ == "__main__":
    unittest.main(verbosity=2)
