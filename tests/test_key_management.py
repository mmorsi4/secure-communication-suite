"""Unit tests for key_management."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from key_management.key_manager import KeyManager
from key_management.key_store import EncryptedFileKeyStore
from key_management.random_gen import (
    HMACDRBG,
    OUTSHIFT_API_URL,
    OUTSHIFT_MAX_BLOCKS_PER_REQUEST,
    QCI_MAX_SAMPLES_PER_REQUEST,
    SecureRandom,
)


class _FakeResponse:
    def __init__(self, status_code: int, json_data):
        self.status_code = status_code
        self._json_data = json_data

    def json(self):
        return self._json_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class TestHMACDRBG(unittest.TestCase):
    def test_deterministic_and_distinct_seeds(self):
        seed_a = b"\x11" * 32
        seed_b = b"\x22" * 32
        drbg1 = HMACDRBG(seed_a, nonce=b"n1", personalization_string=b"ctx")
        drbg2 = HMACDRBG(seed_a, nonce=b"n1", personalization_string=b"ctx")
        drbg3 = HMACDRBG(seed_b, nonce=b"n1", personalization_string=b"ctx")

        out1 = drbg1.generate(64)
        out2 = drbg2.generate(64)
        out3 = drbg3.generate(64)

        self.assertEqual(len(out1), 64)
        self.assertEqual(out1, out2)
        self.assertNotEqual(out1, out3)

    def test_backtracking_resistance_updates_kv(self):
        drbg = HMACDRBG(b"\xab" * 48)
        k_before, v_before = drbg.K, drbg.V
        out1 = drbg.generate(32)
        k_after, v_after = drbg.K, drbg.V
        out2 = drbg.generate(32)

        self.assertNotEqual((k_before, v_before), (k_after, v_after))
        self.assertNotEqual(out1, out2)
        self.assertEqual(drbg.reseed_counter, 3)

    def test_reseed_and_validation(self):
        with self.assertRaises(ValueError):
            HMACDRBG(b"short")

        drbg = HMACDRBG(b"\x01" * 32)
        drbg.generate(16)
        self.assertEqual(drbg.reseed_counter, 2)
        drbg.reseed(b"\x02" * 32, additional_input=b"extra")
        self.assertEqual(drbg.reseed_counter, 1)

        with self.assertRaises(ValueError):
            drbg.reseed(b"too-short")
        with self.assertRaises(ValueError):
            drbg.generate(-1)
        self.assertEqual(drbg.generate(0), b"")


class TestSecureRandom(unittest.TestCase):
    def test_auto_reseed_from_entropy_source(self):
        calls: list[int] = []

        def fake_entropy(n: int) -> bytes:
            calls.append(n)
            return bytes([(len(calls) * 17 + i) % 256 for i in range(n)])

        rng = SecureRandom(
            entropy_source=fake_entropy,
            reseed_interval=2,
            seed_bytes=32,
        )
        self.assertEqual(calls, [])

        rng.random_bytes(16)
        self.assertEqual(calls, [32])
        rng.random_bytes(16)
        self.assertEqual(calls, [32])
        rng.random_bytes(16)  # exceeds reseed_interval=2, triggers reseed
        self.assertEqual(calls, [32, 32])

    def test_integer_helpers_bounds_and_flags(self):
        rng = SecureRandom(seed=b"test-seed-" * 5)

        for _ in range(30):
            val = rng.random_below(13)
            self.assertGreaterEqual(val, 0)
            self.assertLess(val, 13)
            r = rng.random_int_range(-5, 5)
            self.assertGreaterEqual(r, -5)
            self.assertLessEqual(r, 5)

        self.assertEqual(rng.random_below(1), 0)
        n = rng.random_n_bit_integer(64, exact_bit_length=True, odd=True)
        self.assertEqual(n.bit_length(), 64)
        self.assertEqual(n % 2, 1)

        with self.assertRaises(ValueError):
            rng.random_below(0)
        with self.assertRaises(ValueError):
            rng.random_int_range(10, 5)
        with self.assertRaises(ValueError):
            rng.random_n_bit_integer(0)

    def test_qci_oauth_caching_401_refresh_and_parsing(self):
        auth_calls = 0
        qrng_calls = 0

        def fake_post(url, json=None, headers=None, timeout=None):
            nonlocal auth_calls, qrng_calls
            if url.endswith("/auth/v1/access-tokens"):
                auth_calls += 1
                return _FakeResponse(
                    200,
                    {
                        "access_token": f"tok-{auth_calls}",
                        "expires_at_rfc3339": "2099-01-01T00:00:00Z",
                        "token_type": "bearer",
                    },
                )
            if url.endswith("/qrng/random_numbers"):
                qrng_calls += 1
                if qrng_calls == 2:
                    return _FakeResponse(401, {"error": "expired"})
                count = json["n_samples"]
                return _FakeResponse(200, [(i + qrng_calls) % 256 for i in range(count)])
            raise AssertionError(f"Unexpected URL: {url}")

        rng = SecureRandom(api_key="dummy-refresh", api_url="https://api.qci-prod.com/")
        with patch("key_management.random_gen.requests.post", side_effect=fake_post):
            b1 = rng.trng(4)
            b2 = rng.trng(4)

        self.assertEqual(b1, bytes([1, 2, 3, 4]))
        self.assertEqual(b2, bytes([3, 4, 5, 6]))
        self.assertEqual(auth_calls, 2)  # initial + 401 refresh
        self.assertEqual(qrng_calls, 3)

    def test_qci_chunking_and_invalid_responses(self):
        requested_sizes: list[int] = []

        def fake_post(url, json=None, headers=None, timeout=None):
            if url.endswith("/auth/v1/access-tokens"):
                return _FakeResponse(200, {"access_token": "tok"})
            requested_sizes.append(json["n_samples"])
            return _FakeResponse(200, [0xAA] * json["n_samples"])

        rng = SecureRandom(api_key="dummy-refresh")
        with patch("key_management.random_gen.requests.post", side_effect=fake_post):
            result = rng.trng(QCI_MAX_SAMPLES_PER_REQUEST + 5)

        self.assertEqual(requested_sizes, [QCI_MAX_SAMPLES_PER_REQUEST, 5])
        self.assertEqual(len(result), QCI_MAX_SAMPLES_PER_REQUEST + 5)

        with self.assertRaises(RuntimeError):
            SecureRandom._parse_qrng_bytes([1, 2], expected_count=3)
        with self.assertRaises(RuntimeError):
            SecureRandom._parse_qrng_bytes([256, 0], expected_count=2)

    def test_missing_token_raises_when_trng_used(self):
        with patch.dict(os.environ, {}, clear=True):
            rng = SecureRandom(api_key=None)
            with self.assertRaises(RuntimeError):
                rng.trng(8)

    def test_outshift_autodetect_and_parsing(self):
        captured: list[tuple[str, dict, dict]] = []

        def fake_post(url, json=None, headers=None, timeout=None):
            captured.append((url, json, headers))
            n = json["number_of_blocks"]
            return _FakeResponse(
                200,
                {
                    "encoding": "raw",
                    "random_numbers": [
                        {"hexadecimal": format((i + 1) % 256, "x")} for i in range(n)
                    ],
                },
            )

        with patch.dict(os.environ, {"QRNG_OUTSHIFT_API_KEY": "outshift-key"}, clear=True):
            rng = SecureRandom()
            with patch("key_management.random_gen.requests.post", side_effect=fake_post):
                out = rng.trng(OUTSHIFT_MAX_BLOCKS_PER_REQUEST + 3)

        self.assertEqual(len(out), OUTSHIFT_MAX_BLOCKS_PER_REQUEST + 3)
        self.assertEqual(out[:4], bytes([1, 2, 3, 4]))
        self.assertEqual(captured[0][0], OUTSHIFT_API_URL)
        self.assertEqual(captured[0][1]["number_of_blocks"], OUTSHIFT_MAX_BLOCKS_PER_REQUEST)
        self.assertEqual(captured[1][1]["number_of_blocks"], 3)
        self.assertEqual(captured[0][2]["x-id-api-key"], "outshift-key")

    def test_explicit_provider_selection_and_validation(self):
        with self.assertRaises(ValueError):
            SecureRandom(provider="invalid")

        def fake_post(url, json=None, headers=None, timeout=None):
            if url.endswith("/auth/v1/access-tokens"):
                return _FakeResponse(200, {"access_token": "tok"})
            if "qci-prod.com" in url:
                return _FakeResponse(200, [0x11] * json["n_samples"])
            if "outshift.com" in url:
                return _FakeResponse(
                    200,
                    {"random_numbers": [{"hexadecimal": "22"}] * json["number_of_blocks"]},
                )
            raise AssertionError(f"Unexpected URL: {url}")

        env = {"QCI_API_TOKEN": "qci-tok", "QRNG_OUTSHIFT_API_KEY": "out-tok"}
        with patch.dict(os.environ, env, clear=True):
            rng_qci = SecureRandom(provider="qci")
            rng_out = SecureRandom(provider="outshift")
            with patch("key_management.random_gen.requests.post", side_effect=fake_post):
                self.assertEqual(rng_qci.trng(3), b"\x11\x11\x11")
                self.assertEqual(rng_out.trng(3), b"\x22\x22\x22")


class TestKeyManager(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rng = SecureRandom(seed=b"rsa-key-manager-test-seed-0000001")
        cls.km = KeyManager(rng=cls.rng)
        cls.keypair_1024 = cls.km.generate_keypair(bits=1024)

    def test_symmetric_key_generation_and_validation(self):
        for bits in (128, 192, 256):
            key = self.km.generate_symmetric_key(bits=bits)
            self.assertEqual(len(key), bits // 8)

        for bad in (64, 512, 0, -128, True):
            with self.assertRaises(ValueError):
                self.km.generate_symmetric_key(bits=bad)

    def test_generate_keypair_512_bit(self):
        kp = self.km.generate_keypair(bits=512)
        self.assertIn("public_key", kp)
        self.assertIn("private_key", kp)
        self.assertEqual(kp["public_key"][0].bit_length(), 512)

    def test_wrap_unwrap_roundtrip_and_leading_zeros(self):
        pub = self.keypair_1024["public_key"]
        priv_4tuple = self.keypair_1024["private_key"]
        priv_2tuple = priv_4tuple[:2]

        session_key = b"\x00\x00\x01" + self.km.generate_symmetric_key(256)[3:]
        wrapped_a = self.km.wrap_session_key(session_key, pub)
        wrapped_b = self.km.wrap_session_key(session_key, pub)

        self.assertEqual(len(wrapped_a), 128)
        self.assertNotEqual(wrapped_a, wrapped_b)
        self.assertEqual(self.km.unwrap_session_key(wrapped_a, priv_4tuple), session_key)
        self.assertEqual(self.km.unwrap_session_key(wrapped_b, priv_2tuple), session_key)

    def test_wrap_unwrap_error_cases(self):
        pub = self.keypair_1024["public_key"]
        priv = self.keypair_1024["private_key"]
        session_key = self.km.generate_symmetric_key(256)
        wrapped = bytearray(self.km.wrap_session_key(session_key, pub))

        wrapped[-1] ^= 0x01
        with self.assertRaises(ValueError):
            self.km.unwrap_session_key(bytes(wrapped), priv)

        other_kp = self.km.generate_keypair(bits=1024)
        valid_wrapped = self.km.wrap_session_key(session_key, pub)
        with self.assertRaises(ValueError):
            self.km.unwrap_session_key(valid_wrapped, other_kp["private_key"])

        # 512-bit RSA is too small for OAEP-SHA256 + 32-byte key
        small_kp = self.km.generate_keypair(bits=512)
        with self.assertRaises(ValueError):
            self.km.wrap_session_key(session_key, small_kp["public_key"])

    def test_serialize_and_store_lifecycle(self):
        serialized = KeyManager.serialize_keypair(self.keypair_1024)
        restored = KeyManager.deserialize_keypair(serialized)
        self.assertEqual(restored["public_key"], self.keypair_1024["public_key"])
        self.assertEqual(restored["private_key"], self.keypair_1024["private_key"])

        with tempfile.TemporaryDirectory() as tmpdir:
            store = EncryptedFileKeyStore(storage_dir=tmpdir, iterations=1_000)
            km = KeyManager(rng=self.rng, key_store=store)
            k1 = km.generate_symmetric_key(256)
            km.store_key("session-1", k1, "pass-123")
            self.assertEqual(km.load_key("session-1", "pass-123"), k1)

            k2 = km.rotate_symmetric_key("session-1", "pass-123", bits=256)
            self.assertNotEqual(k1, k2)
            self.assertEqual(km.load_key("session-1", "pass-123"), k2)

            km.delete_key("session-1")
            self.assertFalse(store.exists("session-1"))


class TestEncryptedFileKeyStore(unittest.TestCase):
    def test_save_load_delete_and_cross_backend(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store_hashlib = EncryptedFileKeyStore(
                storage_dir=tmpdir, iterations=500, kdf_backend="hashlib"
            )
            store_builtin = EncryptedFileKeyStore(
                storage_dir=tmpdir, iterations=500, kdf_backend="builtin"
            )
            secret_key = b"\x00\xde\xad\xbe\xef" * 6 + b"\x12\x34"

            store_hashlib.save_key("aes_master", secret_key, "correct-horse-battery")
            self.assertTrue(store_hashlib.exists("aes_master"))
            self.assertEqual(store_hashlib.list_keys(), ["aes_master"])

            self.assertEqual(
                store_builtin.load_key("aes_master", "correct-horse-battery"),
                secret_key,
            )

            key_file = Path(tmpdir) / "aes_master.key.json"
            raw_text = key_file.read_text(encoding="utf-8")
            self.assertNotIn(secret_key.hex(), raw_text)

            with self.assertRaises(ValueError):
                store_hashlib.load_key("aes_master", "wrong-passphrase")

            store_hashlib.delete_key("aes_master")
            self.assertFalse(store_hashlib.exists("aes_master"))
            self.assertEqual(store_hashlib.list_keys(), [])
            with self.assertRaises(FileNotFoundError):
                store_hashlib.load_key("aes_master", "correct-horse-battery")
            with self.assertRaises(FileNotFoundError):
                store_hashlib.delete_key("aes_master")

    def test_tampering_detection_for_all_envelope_fields(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = EncryptedFileKeyStore(storage_dir=tmpdir, iterations=200)
            store.save_key("k1", b"super-secret-32-byte-key-0000001", "pw")
            key_file = Path(tmpdir) / "k1.key.json"
            original = json.loads(key_file.read_text(encoding="utf-8"))

            for field in ("ciphertext", "tag", "nonce", "salt"):
                tampered = dict(original)
                raw = bytearray.fromhex(tampered[field])
                raw[0] ^= 0xFF
                tampered[field] = raw.hex()
                key_file.write_text(json.dumps(tampered), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Tampered {field} was accepted"):
                    store.load_key("k1", "pw")

    def test_path_traversal_and_invalid_inputs_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = EncryptedFileKeyStore(storage_dir=tmpdir, iterations=100)
            for bad_id in ("../evil", "..\\evil", "a/b", ".", "..", "", "bad name"):
                with self.assertRaises(ValueError):
                    store.save_key(bad_id, b"1234", "pw")
                with self.assertRaises(ValueError):
                    store.load_key(bad_id, "pw")
                with self.assertRaises(ValueError):
                    store.delete_key(bad_id)

            with self.assertRaises(ValueError):
                store.save_key("ok", b"1234", "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
