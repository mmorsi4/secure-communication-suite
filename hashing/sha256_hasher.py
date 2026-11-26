import struct

from interfaces import HashFunction

MASK = 0xFFFFFFFF

# Initial hash values
H_INITIAL = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]

# 64 predefined round constants
K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


# ============================================================
# HELPER FUNCTIONS
# ============================================================

# Circular right rotation
def ROTR(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK


# Small sigma 0
def sigma0(x: int) -> int:
    return ROTR(x, 7) ^ ROTR(x, 18) ^ (x >> 3)


# Small sigma 1
def sigma1(x: int) -> int:
    return ROTR(x, 17) ^ ROTR(x, 19) ^ (x >> 10)


# Capital sigma 0
def Sigma0(x: int) -> int:
    return ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22)


# Capital sigma 1
def Sigma1(x: int) -> int:
    return ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25)


# Choose function
def Ch(x: int, y: int, z: int) -> int:
    return (x & y) ^ (~x & z)


# Majority function
def Maj(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)


# ============================================================
# STEP 1: PREPARE MESSAGE SCHEDULE W
# ============================================================

def prepare_message_schedule(block: bytes) -> list[int]:
    # Divide the 512-bit block into 16 words of 32 bits
    W = list(struct.unpack(">16I", block))

    # Expand the schedule to 64 words
    for t in range(16, 64):
        Wt = (
            sigma1(W[t - 2]) +
            W[t - 7] +
            sigma0(W[t - 15]) +
            W[t - 16]
        ) & MASK
        W.append(Wt)

    return W


# ============================================================
# STEP 2, 3, 4: PROCESS ONE MESSAGE BLOCK
# ============================================================

def process_block(block: bytes, H: list[int]) -> list[int]:
    # STEP 1: Prepare message schedule
    W = prepare_message_schedule(block)

    # STEP 2: Initialize working variables
    a, b, c, d, e, f, g, h = H

    # STEP 3: Perform the 64 rounds
    for t in range(64):
        # Calculate T1
        T1 = (
            h +
            Sigma1(e) +
            Ch(e, f, g) +
            W[t] +
            K[t]
        ) & MASK

        # Calculate T2
        T2 = (
            Sigma0(a) +
            Maj(a, b, c)
        ) & MASK

        # Update working variables
        h = g
        g = f
        f = e
        e = (d + T1) & MASK

        d = c
        c = b
        b = a
        a = (T1 + T2) & MASK

    # STEP 4: Update intermediate hash values
    values = [a, b, c, d, e, f, g, h]
    H = [
        (H[i] + values[i]) & MASK
        for i in range(8)
    ]

    return H


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare two byte strings in constant time with respect to their contents."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


class SHA256Hasher(HashFunction):
    """Computes and verifies SHA-256 digests and HMACs."""

    def digest(self, data: bytes | str) -> bytes:
        """Return the raw SHA-256 digest of data."""
        if isinstance(data, str):
            message = data.encode("utf-8")
        else:
            message = bytes(data)

        # Initialize hash values
        H = H_INITIAL.copy()

        # Original message length in bits
        original_length = len(message) * 8

        # Padding: append one bit (represented by 0x80)
        message += b"\x80"

        # Pad until length is 56 modulo 64
        while len(message) % 64 != 56:
            message += b"\x00"

        # Append original message length as 64-bit integer
        message += original_length.to_bytes(8, "big")

        # Process all 512-bit blocks
        for offset in range(0, len(message), 64):
            block = message[offset:offset + 64]
            H = process_block(block, H)

        # Produce final 256-bit digest as raw bytes
        return b"".join(value.to_bytes(4, "big") for value in H)

    def hexdigest(self, data: bytes | str) -> str:
        """Return the hexadecimal SHA-256 digest of data."""
        return self.digest(data).hex()

    def verify(self, data: bytes | str, expected_digest: bytes) -> bool:
        """Verify data against expected_digest in constant time."""
        return constant_time_equal(self.digest(data), expected_digest)

    def hmac_sign(self, data: bytes | str, key: bytes) -> bytes:
        """Compute an HMAC-SHA256 tag for data using key (RFC 2104)."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        if len(key) > 64:
            key = self.digest(key)
        for _ in range(64 - len(key)):
            key += b"\x00"
        o_key_pad = bytes(b ^ 0x5C for b in key)
        i_key_pad = bytes(b ^ 0x36 for b in key)
        return self.digest(o_key_pad + self.digest(i_key_pad + data))

    def hmac_verify(self, data: bytes | str, key: bytes, expected_tag: bytes) -> bool:
        """Verify an HMAC-SHA256 tag in constant time."""
        return constant_time_equal(self.hmac_sign(data, key), expected_tag)
