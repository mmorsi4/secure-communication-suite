import hashlib
import hmac
import unittest

from hashing.md5_hasher import MD5Hasher
from hashing.sha256_hasher import SHA256Hasher


class TestHashing(unittest.TestCase):
    def test_digests_match_hashlib(self):
        # At 56 bytes, padding needs an additional block.
        messages = [b"", b"abc", b"a" * 55, b"a" * 56, bytes(range(256))]
        for hasher, reference in [(SHA256Hasher(), hashlib.sha256), (MD5Hasher(), hashlib.md5)]:
            for message in messages:
                with self.subTest(algorithm=type(hasher).__name__, length=len(message)):
                    expected = reference(message)
                    self.assertEqual(hasher.digest(message), expected.digest())
                    self.assertEqual(hasher.hexdigest(message), expected.hexdigest())

    def test_verify_accepts_utf8_and_rejects_edits(self):
        message = "مرحبا"
        for hasher, reference in [(SHA256Hasher(), hashlib.sha256), (MD5Hasher(), hashlib.md5)]:
            with self.subTest(algorithm=type(hasher).__name__):
                digest = reference(message.encode()).digest()
                self.assertTrue(hasher.verify(message, digest))
                self.assertFalse(hasher.verify(message + "!", digest))

    def test_hmac_matches_standard_library(self):
        hasher = SHA256Hasher()
        for key in (b"shared secret", bytes(range(80))):
            with self.subTest(key_length=len(key)):
                tag = hmac.digest(key, b"hello", "sha256")
                self.assertEqual(hasher.hmac_sign(b"hello", key), tag)
                self.assertTrue(hasher.hmac_verify(b"hello", key, tag))
                self.assertFalse(hasher.hmac_verify(b"hello", b"wrong", tag))
