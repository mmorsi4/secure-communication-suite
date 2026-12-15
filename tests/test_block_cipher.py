"""Unit tests for AESCipher, DESCipher and EncryptionWorker.

Known-answer vectors come from Stallings 8e (Ch 4 DES example, Ch 6 AES example)
and FIPS-197. Cross-checks decrypt our EAX output with PyCryptodome.
"""

import queue
import secrets
import unittest

from Crypto.Cipher import AES, DES, DES3

from block_cipher import aes_cipher, des_cipher
from block_cipher.aes_cipher import AESCipher
from block_cipher.des_cipher import DESCipher
from block_cipher.workers import EncryptionWorker

MESSAGES = (b"", b"hi", b"x" * 8, b"y" * 16, b"Secure Communication Suite " * 3)


class TestAESPrimitives(unittest.TestCase):
    def test_gf_multiplication(self):
        # Stallings Ch 5/6 example: {57} * {83} = {C1}
        self.assertEqual(aes_cipher.gf_mul(0x57, 0x83), 0xC1)
        self.assertEqual(aes_cipher.xtime(0x80), 0x1B)

    def test_sbox_values(self):
        self.assertEqual(aes_cipher.S_BOX[0x00], 0x63)
        self.assertEqual(aes_cipher.S_BOX[0x95], 0x2A)
        for x in range(256):
            self.assertEqual(aes_cipher.INV_S_BOX[aes_cipher.S_BOX[x]], x)

    def test_rcon(self):
        expected = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
        self.assertEqual(aes_cipher.RCON[:10], expected)

    def test_key_expansion_stallings(self):
        words = aes_cipher.key_expansion(bytes.fromhex("0f1571c947d9e8590cb7add6af7f6798"))
        self.assertEqual(len(words), 44)
        self.assertEqual(bytes(words[4]).hex(), "dc9037b0")  # w4 in the Ch 6 example
        self.assertEqual(bytes(words[40]).hex(), "b48ef352")  # w40 (Table 6.4)
        self.assertEqual(bytes(words[43]).hex(), "86261876")  # w43, last word (Table 6.4)

    def test_known_answer_stallings(self):
        key = bytes.fromhex("0f1571c947d9e8590cb7add6af7f6798")
        pt = bytes.fromhex("0123456789abcdeffedcba9876543210")
        ct = bytes.fromhex("ff0b844a0853bf7c6934ab4364148fb9")
        words = aes_cipher.key_expansion(key)
        self.assertEqual(aes_cipher.encrypt_block(pt, words), ct)
        self.assertEqual(aes_cipher.decrypt_block(ct, words), pt)

    def test_known_answer_fips197(self):
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        vectors = {
            16: "69c4e0d86a7b0430d8cdb78070b4c55a",
            24: "dda97ca4864cdfe06eaf70a0ec0d7191",
            32: "8ea2b7ca516745bfeafc49904b496089",
        }
        for size, expected in vectors.items():
            words = aes_cipher.key_expansion(bytes(range(size)))
            ct = aes_cipher.encrypt_block(pt, words)
            self.assertEqual(ct.hex(), expected)
            self.assertEqual(aes_cipher.decrypt_block(ct, words), pt)


class TestAESCipher(unittest.TestCase):
    def test_round_trip_and_pycryptodome_compatibility(self):
        for size in (16, 24, 32):
            cipher = AESCipher(size)
            for msg in MESSAGES:
                key = secrets.token_bytes(size)
                nonce, ct, tag = cipher.encrypt(msg, key)
                self.assertEqual(len(ct), len(msg))
                self.assertEqual(cipher.decrypt(nonce, ct, tag, key), msg)
                ref = AES.new(key, AES.MODE_EAX, nonce=nonce)
                self.assertEqual(ref.decrypt_and_verify(ct, tag), msg)

    def test_fresh_nonce_each_call(self):
        cipher, key = AESCipher(), secrets.token_bytes(16)
        n1, c1, _ = cipher.encrypt(b"same message", key)
        n2, c2, _ = cipher.encrypt(b"same message", key)
        self.assertNotEqual(n1, n2)
        self.assertNotEqual(c1, c2)

    def test_tampering_detected(self):
        cipher, key = AESCipher(), secrets.token_bytes(16)
        nonce, ct, tag = cipher.encrypt(b"transfer 100 EGP", key)
        flipped = bytes([ct[0] ^ 1]) + ct[1:]
        bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
        with self.assertRaises(ValueError):
            cipher.decrypt(nonce, flipped, tag, key)
        with self.assertRaises(ValueError):
            cipher.decrypt(nonce, ct, bad_tag, key)
        with self.assertRaises(ValueError):
            cipher.decrypt(nonce, ct, b"", key)
        with self.assertRaises(ValueError):
            cipher.decrypt(nonce, ct, tag, secrets.token_bytes(16))

    def test_invalid_key_sizes(self):
        with self.assertRaises(ValueError):
            AESCipher(15)
        with self.assertRaises(ValueError):
            AESCipher(16).encrypt(b"data", secrets.token_bytes(32))


class TestDESPrimitives(unittest.TestCase):
    def test_known_answer_stallings(self):
        key = bytes.fromhex("0f1571c947d9e859")
        pt = bytes.fromhex("02468aceeca86420")
        ct = bytes.fromhex("da02ce3a89ecac3b")
        subkeys = des_cipher.generate_subkeys(key)
        self.assertEqual(len(subkeys), 16)
        self.assertEqual(des_cipher.des_block(pt, subkeys), ct)
        self.assertEqual(des_cipher.des_block(ct, subkeys[::-1]), pt)

    def test_known_answer_classic(self):
        subkeys = des_cipher.generate_subkeys(bytes.fromhex("133457799bbcdff1"))
        ct = des_cipher.des_block(bytes.fromhex("0123456789abcdef"), subkeys)
        self.assertEqual(ct.hex(), "85e813540f0ab405")

    def test_ip_and_ip_inverse_cancel(self):
        value = int.from_bytes(secrets.token_bytes(8), "big")
        once = des_cipher.permute(value, des_cipher.IP, 64)
        self.assertEqual(des_cipher.permute(once, des_cipher.IP_INV, 64), value)

    def test_triple_des_with_equal_keys_is_des(self):
        key = bytes.fromhex("0f1571c947d9e859")
        block = bytes.fromhex("02468aceeca86420")
        triple = des_cipher.make_block_encryptor(key * 3)
        self.assertEqual(triple(block), bytes.fromhex("da02ce3a89ecac3b"))


class TestDESCipher(unittest.TestCase):
    def test_round_trip_and_pycryptodome_compatibility(self):
        for size in (8, 16, 24):
            cipher = DESCipher(size)
            for msg in MESSAGES:
                key = secrets.token_bytes(8) if size == 8 else DES3.adjust_key_parity(secrets.token_bytes(size))
                nonce, ct, tag = cipher.encrypt(msg, key)
                self.assertEqual(cipher.decrypt(nonce, ct, tag, key), msg)
                ref = DES.new(key, DES.MODE_EAX, nonce=nonce) if size == 8 else \
                    DES3.new(key, DES3.MODE_EAX, nonce=nonce)
                self.assertEqual(ref.decrypt_and_verify(ct, tag), msg)

    def test_tampering_detected(self):
        cipher, key = DESCipher(), secrets.token_bytes(8)
        nonce, ct, tag = cipher.encrypt(b"hello DES", key)
        with self.assertRaises(ValueError):
            cipher.decrypt(nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, key)

    def test_degenerate_triple_des_key_rejected(self):
        k = secrets.token_bytes(8)
        with self.assertRaises(ValueError):
            DESCipher(16).encrypt(b"data", k + k)

    def test_invalid_key_sizes(self):
        with self.assertRaises(ValueError):
            DESCipher(7)
        with self.assertRaises(ValueError):
            DESCipher(8).encrypt(b"data", secrets.token_bytes(16))


class TestEncryptionWorker(unittest.TestCase):
    def test_worker_accepts_cipher_and_matches_default_aes_to_key_size(self):
        key = secrets.token_bytes(24)
        cipher = AESCipher(key_size_bytes=len(key))
        worker = EncryptionWorker(queue.Queue(), queue.Queue(), key=key, cipher=cipher)
        self.assertIs(worker.cipher, cipher)

        default_cipher_worker = EncryptionWorker(queue.Queue(), queue.Queue(), key=key)
        self.assertEqual(default_cipher_worker.cipher.key_size_bytes, len(key))

    def test_worker_encrypts_each_message_with_fresh_nonce(self):
        inbox, outbox = queue.Queue(), queue.Queue()
        worker = EncryptionWorker(inbox, outbox)
        worker.start()
        messages = [b"hello", b"world", b"hello"]
        for msg in messages:
            inbox.put(msg)
        inbox.put(None)
        worker.join(timeout=10)
        results = [outbox.get_nowait() for _ in messages]
        for (nonce, ct, tag), msg in zip(results, messages):
            self.assertEqual(AESCipher().decrypt(nonce, ct, tag, worker.key), msg)
        self.assertNotEqual(results[0][0], results[2][0])
        self.assertNotEqual(results[0][1], results[2][1])


if __name__ == "__main__":
    unittest.main()
