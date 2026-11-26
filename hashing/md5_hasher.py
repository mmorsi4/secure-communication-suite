import math
import struct

from interfaces import HashFunction

# md5 constants

MASK = 0xFFFFFFFF

# initial hash values (little-endian a, b, c, d)
H_INITIAL = [
    0x67452301,
    0xEFCDAB89,
    0x98BADCFE,
    0x10325476,
]

# per-round left-rotation amounts
S = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)

# 64 predefined round constants: floor(2^32 * abs(sin(i + 1)))
K = [int(abs(math.sin(i + 1)) * (1 << 32)) & MASK for i in range(64)]


# helper functions

def ROTL(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK


def F(x: int, y: int, z: int) -> int:
    return (x & y) | (~x & z)


def G(x: int, y: int, z: int) -> int:
    return (x & z) | (y & ~z)


def H_FUNC(x: int, y: int, z: int) -> int:
    return x ^ y ^ z


def I_FUNC(x: int, y: int, z: int) -> int:
    return y ^ (x | ~z)


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare two byte strings in constant time with respect to their contents."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# process one 512-bit message block

def process_block(block: bytes, H: list[int]) -> list[int]:
    # divide the 512-bit block into 16 little-endian 32-bit words
    M = list(struct.unpack("<16I", block))

    a, b, c, d = H

    for t in range(64):
        if t < 16:
            f = F(b, c, d)
            g = t
        elif t < 32:
            f = G(b, c, d)
            g = (5 * t + 1) % 16
        elif t < 48:
            f = H_FUNC(b, c, d)
            g = (3 * t + 5) % 16
        else:
            f = I_FUNC(b, c, d)
            g = (7 * t) % 16

        temp = d
        d = c
        c = b
        b = (b + ROTL((a + f + K[t] + M[g]) & MASK, S[t])) & MASK
        a = temp

    values = [a, b, c, d]
    return [(H[i] + values[i]) & MASK for i in range(4)]


class MD5Hasher(HashFunction):
    """Computes and verifies MD5 digests (educational / legacy option per spec)."""

    def digest(self, data: bytes | str) -> bytes:
        """Return the raw MD5 digest of data."""
        if isinstance(data, str):
            message = data.encode("utf-8")
        else:
            message = bytes(data)

        H = H_INITIAL.copy()
        original_length = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF

        # padding: append 0x80, then 0x00 until length is 56 mod 64
        message += b"\x80"
        while len(message) % 64 != 56:
            message += b"\x00"

        # append original length as 64-bit little-endian integer
        message += original_length.to_bytes(8, "little")

        # process all 512-bit blocks
        for offset in range(0, len(message), 64):
            block = message[offset:offset + 64]
            H = process_block(block, H)

        # produce final 128-bit digest as raw little-endian bytes
        return b"".join(value.to_bytes(4, "little") for value in H)

    def hexdigest(self, data: bytes | str) -> str:
        """Return the hexadecimal MD5 digest of data."""
        return self.digest(data).hex()

    def verify(self, data: bytes | str, expected_digest: bytes) -> bool:
        """Verify data against expected_digest in constant time."""
        return constant_time_equal(self.digest(data), expected_digest)
