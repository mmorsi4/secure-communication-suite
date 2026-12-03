"""DES (Data Encryption Standard) and Triple DES implemented from scratch.

Follows Stallings, *Cryptography and Network Security* 8e:
Tables use the textbook's 1-based bit numbering (bit 1 = left-most bit).

The block cipher is wrapped in EAX mode`.
"""

import hmac
import secrets

from interfaces import BlockCipher

BLOCK_SIZE = 8  # DES block = 64 bits = 8 bytes

# Initial Permutation IP (Table 4.2a)
IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

# Inverse Initial Permutation IP^-1 (Table 4.2b)
IP_INV = [40, 8, 48, 16, 56, 24, 64, 32,
          39, 7, 47, 15, 55, 23, 63, 31,
          38, 6, 46, 14, 54, 22, 62, 30,
          37, 5, 45, 13, 53, 21, 61, 29,
          36, 4, 44, 12, 52, 20, 60, 28,
          35, 3, 43, 11, 51, 19, 59, 27,
          34, 2, 42, 10, 50, 18, 58, 26,
          33, 1, 41, 9, 49, 17, 57, 25]

# Expansion permutation E: 32 -> 48 bits (Table 4.2c)
E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

# Permutation function P (Table 4.2d)
P = [16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9,
     19, 13, 30, 6, 22, 11, 4, 25]

# S-boxes S1..S8 (Table 4.3): row = outer bits (b1 b6), column = middle 4 bits
S_BOXES = [
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]

# Key schedule: Permuted Choice One, 64 -> 56 bits; parity bits 8,16,...,64 dropped (Table 4.4b)
PC1 = [57, 49, 41, 33, 25, 17, 9,
       1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27,
       19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15,
       7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29,
       21, 13, 5, 28, 20, 12, 4]

# Permuted Choice Two, 56 -> 48 bits (Table 4.4c)
PC2 = [14, 17, 11, 24, 1, 5,
       3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8,
       16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55,
       30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53,
       46, 42, 50, 36, 29, 32]

# Left circular shifts per round (Table 4.4d)
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


# ---------------------------------------------------------------------------
# Bit helpers (blocks handled as Python ints)
# ---------------------------------------------------------------------------
def permute(value: int, table: list[int], in_bits: int) -> int:
    """Output bit i = input bit table[i] (1-based, counted from the left)."""
    out = 0
    for position in table:
        out = (out << 1) | ((value >> (in_bits - position)) & 1)
    return out


def rotate_left_28(value: int, n: int) -> int:
    return ((value << n) | (value >> (28 - n))) & 0xFFFFFFF


# ---------------------------------------------------------------------------
# Key schedule 
# ---------------------------------------------------------------------------
def generate_subkeys(key: bytes) -> list[int]:
    """Return the 16 48-bit round subkeys K1..K16."""
    k56 = permute(int.from_bytes(key, "big"), PC1, 64)
    c, d = k56 >> 28, k56 & 0xFFFFFFF          # C0, D0 (28 bits each)
    subkeys = []
    for shift in SHIFTS:
        c, d = rotate_left_28(c, shift), rotate_left_28(d, shift)
        subkeys.append(permute((c << 28) | d, PC2, 56))
    return subkeys


# ---------------------------------------------------------------------------
# Round function F(R, K) 
# ---------------------------------------------------------------------------
def feistel_f(right: int, subkey: int) -> int:
    x = permute(right, E, 32) ^ subkey             # E: 32 -> 48 bits, XOR with K_i
    output = 0
    for i in range(8):                             # eight 6-bit groups -> S1..S8
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six >> 4) & 0b10) | (six & 1)      # outer bits b1 b6
        col = (six >> 1) & 0xF                     # middle bits b2..b5
        output = (output << 4) | S_BOXES[i][row][col]
    return permute(output, P, 32)                  # permutation P


def des_block(block: bytes, subkeys: list[int]) -> bytes:
    """One DES pass. Decryption = the same algorithm with subkeys in reverse order."""
    value = permute(int.from_bytes(block, "big"), IP, 64)
    left, right = value >> 32, value & 0xFFFFFFFF
    for k in subkeys:                              # 16 Feistel rounds
        left, right = right, left ^ feistel_f(right, k)   # L_i = R_(i-1); R_i = L_(i-1) XOR F
    preoutput = (right << 32) | left               # 32-bit swap after round 16
    return permute(preoutput, IP_INV, 64).to_bytes(BLOCK_SIZE, "big")


# ---------------------------------------------------------------------------
# DES / Triple DES 
# ---------------------------------------------------------------------------
def make_block_encryptor(key: bytes):
    """Return a function that encrypts one 8-byte block with DES (8-byte key)
    or 3DES (16-byte key: K1, K2, K3=K1; 24-byte key: K1, K2, K3)."""
    if len(key) == 8:
        sk = generate_subkeys(key)
        return lambda block: des_block(block, sk)
    k1, k2 = key[0:8], key[8:16]
    k3 = key[16:24] if len(key) == 24 else k1
    sk1, sk2, sk3 = generate_subkeys(k1), generate_subkeys(k2), generate_subkeys(k3)
    return lambda block: des_block(des_block(des_block(block, sk1), sk2[::-1]), sk3)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _double(block: bytes) -> bytes:
    """Multiply by x in GF(2^64) (CMAC subkey derivation, Rb = 0x1B)."""
    n = int.from_bytes(block, "big") << 1
    if n >> 64:
        n = (n ^ 0x1B) & ((1 << 64) - 1)
    return n.to_bytes(BLOCK_SIZE, "big")


def ctr_mode(data: bytes, initial_counter: bytes, encrypt_block) -> bytes:
    """CTR: C_j = P_j XOR E(K, counter_j); the same function encrypts and decrypts."""
    counter = int.from_bytes(initial_counter, "big")
    out = bytearray()
    for i in range(0, len(data), BLOCK_SIZE):
        out += _xor(data[i:i + BLOCK_SIZE], encrypt_block(counter.to_bytes(BLOCK_SIZE, "big")))
        counter = (counter + 1) % (1 << 64)
    return bytes(out)


def cmac(data: bytes, encrypt_block) -> bytes:
    """CMAC: CBC-MAC with the last block XORed with subkey K1 (full) or K2 (padded)."""
    k1 = _double(encrypt_block(bytes(BLOCK_SIZE)))
    k2 = _double(k1)
    if data and len(data) % BLOCK_SIZE == 0:
        last = _xor(data[-BLOCK_SIZE:], k1)
        data = data[:-BLOCK_SIZE]
    else:
        tail = data[len(data) - len(data) % BLOCK_SIZE:] if data else b""
        last = _xor(tail + b"\x80" + bytes(BLOCK_SIZE - len(tail) - 1), k2)
        data = data[:len(data) - len(tail)]
    x = bytes(BLOCK_SIZE)
    for i in range(0, len(data), BLOCK_SIZE):
        x = encrypt_block(_xor(x, data[i:i + BLOCK_SIZE]))
    return encrypt_block(_xor(x, last))


def omac(t: int, data: bytes, encrypt_block) -> bytes:
    """OMAC^t_K(M) = CMAC_K([t]_n || M): tweaks 0 (nonce), 1 (header), 2 (ciphertext)."""
    return cmac(t.to_bytes(BLOCK_SIZE, "big") + data, encrypt_block)


class DESCipher(BlockCipher):
    """Symmetric authenticated encryption using DES (8-byte key) or 3DES (16/24-byte key)
    in EAX mode."""

    def __init__(self, key_size_bytes: int = 8) -> None:
        if key_size_bytes not in (8, 16, 24):
            raise ValueError("DES key size must be 8 bytes (DES) or 16/24 bytes (3DES)")
        self.key_size_bytes = key_size_bytes

    def _encryptor(self, key: bytes):
        if len(key) != self.key_size_bytes:
            raise ValueError(f"Key must be {self.key_size_bytes} bytes for this DESCipher")
        if len(key) > 8 and (key[0:8] == key[8:16] or key[8:16] == key[16:24]):
            raise ValueError("Triple DES key degenerates to single DES (K1 == K2 or K2 == K3)")
        return make_block_encryptor(key)

    def encrypt(self, plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
        """Encrypt plaintext with key and return (nonce, ciphertext, tag).

        A fresh random 8-byte nonce is generated on every call (never reuse a nonce).
        """
        enc = self._encryptor(key)
        nonce = secrets.token_bytes(BLOCK_SIZE)
        n = omac(0, nonce, enc)
        h = omac(1, b"", enc)                         # no associated header data
        ciphertext = ctr_mode(plaintext, n, enc)
        tag = _xor(_xor(n, h), omac(2, ciphertext, enc))
        return nonce, ciphertext, tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
        """Verify the tag, then decrypt. Raises ValueError if the data was tampered with."""
        enc = self._encryptor(key)
        n = omac(0, nonce, enc)
        h = omac(1, b"", enc)
        expected_tag = _xor(_xor(n, h), omac(2, ciphertext, enc))
        if len(tag) == 0 or not hmac.compare_digest(expected_tag[:len(tag)], tag):
            raise ValueError("MAC check failed: ciphertext or tag was modified")
        return ctr_mode(ciphertext, n, enc)
