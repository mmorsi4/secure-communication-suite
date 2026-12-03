"""AES (Advanced Encryption Standard) implemented from scratch.

Follows Stallings, *Cryptography and Network Security* 8e:

The block cipher is wrapped in EAX mode.
"""

import hmac
import secrets

from interfaces import BlockCipher

BLOCK_SIZE = 16  # AES block = 128 bits = 16 bytes (4x4 byte state)


# ---------------------------------------------------------------------------
# GF(2^8) arithmetic 
# ---------------------------------------------------------------------------
def xtime(a: int) -> int:
    """Multiply by x ({02}) in GF(2^8): shift left, XOR 0x1B if bit 7 was set."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B  # reduce by m(x) = x^8 + x^4 + x^3 + x + 1
    return a


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) by repeated xtime (shift-and-add)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


def gf_inverse(a: int) -> int:
    """Multiplicative inverse in GF(2^8); {00} maps to {00} (as in the AES S-box)."""
    if a == 0:
        return 0
    # a^(2^8 - 2) = a^254 = a^-1, since the multiplicative group has order 255
    result, power, exp = 1, a, 254
    while exp:
        if exp & 1:
            result = gf_mul(result, power)
        power = gf_mul(power, power)
        exp >>= 1
    return result


# ---------------------------------------------------------------------------
# S-box construction 
#   1. Take the multiplicative inverse in GF(2^8)
#   2. Apply the affine transformation:
#      b'_i = b_i ^ b_(i+4) ^ b_(i+5) ^ b_(i+6) ^ b_(i+7) ^ c_i,  c = {63}
# ---------------------------------------------------------------------------
def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    for x in range(256):
        b = gf_inverse(x)
        s = 0
        for i in range(8):
            bit = ((b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8))
                   ^ (b >> ((i + 6) % 8)) ^ (b >> ((i + 7) % 8)) ^ (0x63 >> i)) & 1
            s |= bit << i
        sbox[x] = s
    inv_sbox = [0] * 256
    for x, s in enumerate(sbox):
        inv_sbox[s] = x
    return sbox, inv_sbox


S_BOX, INV_S_BOX = _build_sboxes()

# Round constants RC[j] = x^(j-1) in GF(2^8): 01 02 04 08 10 20 40 80 1B 36 ...
RCON = [0x01]
for _ in range(13):
    RCON.append(xtime(RCON[-1]))

ROUNDS = {16: 10, 24: 12, 32: 14}  # key length (bytes) -> number of rounds Nr


# ---------------------------------------------------------------------------
# The state is a 4x4 byte matrix filled COLUMN by column:
#   state[r][c] = block[r + 4c]
# ---------------------------------------------------------------------------
def bytes_to_state(block: bytes) -> list[list[int]]:
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def state_to_bytes(state: list[list[int]]) -> bytes:
    return bytes(state[r][c] for c in range(4) for r in range(4))


# ---------------------------------------------------------------------------
# Round transformations and their inverses  
# ---------------------------------------------------------------------------
def sub_bytes(state):
    return [[S_BOX[b] for b in row] for row in state]


def inv_sub_bytes(state):
    return [[INV_S_BOX[b] for b in row] for row in state]


def shift_rows(state):
    """Row r is rotated LEFT by r bytes."""
    return [row[r:] + row[:r] for r, row in enumerate(state)]


def inv_shift_rows(state):
    """Row r is rotated RIGHT by r bytes."""
    return [row[-r:] + row[:-r] if r else row[:] for r, row in enumerate(state)]


# MixColumns matrix and its inverse (each column is multiplied in GF(2^8))
MIX_MATRIX = [[0x02, 0x03, 0x01, 0x01],
              [0x01, 0x02, 0x03, 0x01],
              [0x01, 0x01, 0x02, 0x03],
              [0x03, 0x01, 0x01, 0x02]]

INV_MIX_MATRIX = [[0x0E, 0x0B, 0x0D, 0x09],
                  [0x09, 0x0E, 0x0B, 0x0D],
                  [0x0D, 0x09, 0x0E, 0x0B],
                  [0x0B, 0x0D, 0x09, 0x0E]]


def _mix(state, matrix):
    out = [[0] * 4 for _ in range(4)]
    for c in range(4):
        for r in range(4):
            value = 0
            for k in range(4):
                value ^= gf_mul(matrix[r][k], state[k][c])
            out[r][c] = value
    return out


def mix_columns(state):
    return _mix(state, MIX_MATRIX)


def inv_mix_columns(state):
    return _mix(state, INV_MIX_MATRIX)


def add_round_key(state, round_key_words):
    """XOR the state with 4 words of the expanded key (word c -> column c)."""
    return [[state[r][c] ^ round_key_words[c][r] for c in range(4)] for r in range(4)]


# ---------------------------------------------------------------------------
# Key expansion  
#   w[i] = w[i-Nk] XOR temp, where
#   temp = g(w[i-1])            if i mod Nk == 0   (g = SubWord(RotWord(.)) XOR Rcon)
#   temp = SubWord(w[i-1])      if Nk == 8 and i mod Nk == 4   (AES-256 only)
#   temp = w[i-1]               otherwise
# ---------------------------------------------------------------------------
def rot_word(word: list[int]) -> list[int]:
    return word[1:] + word[:1]


def sub_word(word: list[int]) -> list[int]:
    return [S_BOX[b] for b in word]


def key_expansion(key: bytes) -> list[list[int]]:
    nk = len(key) // 4           # key length in 32-bit words (4, 6 or 8)
    nr = ROUNDS[len(key)]        # number of rounds (10, 12 or 14)
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = words[i - 1][:]
        if i % nk == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[i // nk - 1]
        elif nk == 8 and i % nk == 4:
            temp = sub_word(temp)
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    return words


# ---------------------------------------------------------------------------
# Single-block encryption / decryption 
# ---------------------------------------------------------------------------
def encrypt_block(block: bytes, words: list[list[int]]) -> bytes:
    nr = len(words) // 4 - 1
    state = add_round_key(bytes_to_state(block), words[0:4])     # initial AddRoundKey
    for rnd in range(1, nr):                                      # rounds 1 .. Nr-1
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, words[4 * rnd:4 * rnd + 4])
    state = sub_bytes(state)                                      # final round: no MixColumns
    state = shift_rows(state)
    state = add_round_key(state, words[4 * nr:4 * nr + 4])
    return state_to_bytes(state)


def decrypt_block(block: bytes, words: list[list[int]]) -> bytes:
    """Inverse cipher: round keys in reverse order, inverse transformations."""
    nr = len(words) // 4 - 1
    state = add_round_key(bytes_to_state(block), words[4 * nr:4 * nr + 4])
    for rnd in range(nr - 1, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, words[4 * rnd:4 * rnd + 4])
        state = inv_mix_columns(state)
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, words[0:4])
    return state_to_bytes(state)


# ---------------------------------------------------------------------------
# Modes of operation: CTR + CMAC/OMAC  ->  EAX
# ---------------------------------------------------------------------------
def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _double(block: bytes) -> bytes:
    """Multiply by x in GF(2^128) (CMAC subkey derivation, Rb = 0x87)."""
    n = int.from_bytes(block, "big") << 1
    if n >> 128:
        n = (n ^ 0x87) & ((1 << 128) - 1)
    return n.to_bytes(BLOCK_SIZE, "big")


def ctr_mode(data: bytes, initial_counter: bytes, words) -> bytes:
    """CTR: C_j = P_j XOR E(K, counter_j); the same function encrypts and decrypts."""
    counter = int.from_bytes(initial_counter, "big")
    out = bytearray()
    for i in range(0, len(data), BLOCK_SIZE):
        keystream = encrypt_block(counter.to_bytes(BLOCK_SIZE, "big"), words)
        out += _xor(data[i:i + BLOCK_SIZE], keystream)  # last block may be partial
        counter = (counter + 1) % (1 << 128)
    return bytes(out)


def cmac(data: bytes, words) -> bytes:
    """CMAC: CBC-MAC with the last block XORed with subkey K1 (full) or K2 (padded)."""
    l_value = encrypt_block(bytes(BLOCK_SIZE), words)
    k1 = _double(l_value)
    k2 = _double(k1)
    if data and len(data) % BLOCK_SIZE == 0:
        last = _xor(data[-BLOCK_SIZE:], k1)
        data = data[:-BLOCK_SIZE]
    else:
        tail = data[len(data) - len(data) % BLOCK_SIZE:] if data else b""
        padded = tail + b"\x80" + bytes(BLOCK_SIZE - len(tail) - 1)
        last = _xor(padded, k2)
        data = data[:len(data) - len(tail)]
    x = bytes(BLOCK_SIZE)
    for i in range(0, len(data), BLOCK_SIZE):
        x = encrypt_block(_xor(x, data[i:i + BLOCK_SIZE]), words)
    return encrypt_block(_xor(x, last), words)


def omac(t: int, data: bytes, words) -> bytes:
    """OMAC^t_K(M) = CMAC_K([t]_n || M): tweaks 0 (nonce), 1 (header), 2 (ciphertext)."""
    return cmac(t.to_bytes(BLOCK_SIZE, "big") + data, words)


class AESCipher(BlockCipher):
    """Symmetric authenticated encryption using AES-128/192/256 in EAX mode."""

    def __init__(self, key_size_bytes: int = 16) -> None:
        if key_size_bytes not in (16, 24, 32):
            raise ValueError("AES key size must be 16, 24, or 32 bytes")
        self.key_size_bytes = key_size_bytes

    def _expand(self, key: bytes) -> list[list[int]]:
        if len(key) != self.key_size_bytes:
            raise ValueError(f"Key must be {self.key_size_bytes} bytes for this AESCipher")
        return key_expansion(key)

    def encrypt(self, plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
        """Encrypt plaintext with key and return (nonce, ciphertext, tag).

        A fresh random 16-byte nonce is generated on every call (never reuse a nonce).
        """
        words = self._expand(key)
        nonce = secrets.token_bytes(BLOCK_SIZE)
        n = omac(0, nonce, words)
        h = omac(1, b"", words)                       # no associated header data
        ciphertext = ctr_mode(plaintext, n, words)
        c = omac(2, ciphertext, words)
        tag = _xor(_xor(n, h), c)
        return nonce, ciphertext, tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
        """Verify the tag, then decrypt. Raises ValueError if the data was tampered with."""
        words = self._expand(key)
        n = omac(0, nonce, words)
        h = omac(1, b"", words)
        c = omac(2, ciphertext, words)
        expected_tag = _xor(_xor(n, h), c)
        if len(tag) == 0 or not hmac.compare_digest(expected_tag[:len(tag)], tag):
            raise ValueError("MAC check failed: ciphertext or tag was modified")
        return ctr_mode(ciphertext, n, words)
