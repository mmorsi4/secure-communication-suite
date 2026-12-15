"""unit tests for random number generation and rsa."""

import math
import secrets
import unittest
from unittest.mock import patch

from asymmetric.rsa_cipher import DEFAULT_PUBLIC_EXPONENT, RSACipher
from key_management.random_gen import SecureRandom


class TestRandomAndPrimality(unittest.TestCase):
    def setUp(self) -> None:
        self.rng = SecureRandom(entropy_source=secrets.token_bytes)
        self.rsa = RSACipher(rng=self.rng)

    def test_random_n_bit_integer(self):
        for bits in (1, 2, 8, 64, 256, 512):
            val = self.rng.random_n_bit_integer(bits)
            self.assertGreaterEqual(val, 0)
            self.assertLess(val, 1 << bits)

            odd_exact = self.rng.random_n_bit_integer(bits, exact_bit_length=True, odd=True)
            self.assertEqual(odd_exact.bit_length(), bits)
            self.assertEqual(odd_exact % 2, 1)

        with self.assertRaises(ValueError):
            self.rng.random_n_bit_integer(0)

    def test_is_probable_prime_edge_cases(self):
        for n in (-10, 0, 1):
            self.assertFalse(self.rsa.is_probable_prime(n))

        for p in (2, 3, 5, 7, 11, 97, 101, 65537, (1 << 61) - 1, (1 << 89) - 1):
            self.assertTrue(self.rsa.is_probable_prime(p))

        for c in (4, 6, 9, 15, 21, 561, 1105, 1729, 2**61 + 1):
            self.assertFalse(self.rsa.is_probable_prime(c))

    def test_prime_and_witnesses_use_batched_trng(self):
        rng = SecureRandom()
        rsa = RSACipher(rng=rng)
        with patch.object(rng, "trng", side_effect=lambda n: bytes([101]) + bytes(n - 1)) as trng, \
             patch.object(rng, "random_bytes", side_effect=AssertionError("unexpected DRBG draw")):
            self.assertEqual(rsa.generate_prime(7), 101)
            self.assertTrue(rsa.is_probable_prime(101))
            trng.assert_called_once()

    def test_generate_prime(self):
        for bits in (16, 64, 256):
            p = self.rsa.generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertEqual(p % 2, 1)
            self.assertTrue(self.rsa.is_probable_prime(p))

        with self.assertRaises(ValueError):
            self.rsa.generate_prime(1)


class TestRSAKeyGeneration(unittest.TestCase):
    def setUp(self) -> None:
        self.rsa = RSACipher(rng=SecureRandom(entropy_source=secrets.token_bytes))

    def _verify_keypair(self, bits: int):
        key = self.rsa.generate_keypair(bits)
        self.assertEqual(set(key.keys()), {"public_key", "private_key"})

        n, e = key["public_key"]
        priv_n, d, p, q = key["private_key"]

        self.assertEqual(n, priv_n)
        self.assertEqual(n, p * q)
        self.assertEqual(n.bit_length(), bits)
        self.assertNotEqual(p, q)

        self.assertTrue(self.rsa.is_probable_prime(p, rounds=40))
        self.assertTrue(self.rsa.is_probable_prime(q, rounds=40))

        self.assertEqual(e, DEFAULT_PUBLIC_EXPONENT)
        phi_n = (p - 1) * (q - 1)
        self.assertLess(e, phi_n)
        self.assertEqual(math.gcd(e, phi_n), 1)
        self.assertEqual((e * d) % phi_n, 1)

        for m in (0, 1, 42, 123456789):
            c = self.rsa.encrypt(m, (n, e))
            self.assertEqual(self.rsa.decrypt(c, (n, d)), m)

        raw = b"RSA test message"
        m_int = int.from_bytes(raw, "big")
        self.assertLess(m_int, n)
        c_int = self.rsa.encrypt(m_int, (n, e))
        recovered_int = self.rsa.decrypt(c_int, (n, d))
        recovered = recovered_int.to_bytes((recovered_int.bit_length() + 7) // 8, "big")
        self.assertEqual(recovered, raw)

    def test_512_bit_key(self):
        self._verify_keypair(512)

    def test_1024_bit_key(self):
        self._verify_keypair(1024)

    def test_2048_bit_key(self):
        self._verify_keypair(2048)


if __name__ == "__main__":
    unittest.main(verbosity=2)
