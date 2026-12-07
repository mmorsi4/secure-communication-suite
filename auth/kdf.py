"""PBKDF2-HMAC-SHA256 (RFC 8018, section 5.2) built on the project's own SHA-256.

PBKDF2 turns a low-entropy password into a fixed-length key by running a
pseudo-random function (here HMAC-SHA256) `iterations` times per output block:

    T_i = U_1 xor U_2 xor ... xor U_c
    U_1 = HMAC(P, S || INT_32_BE(i))
    U_j = HMAC(P, U_{j-1})
    DK  = T_1 || T_2 || ... (truncated to dklen bytes)

The salt makes every user's hash unique (defeats rainbow tables) and the
iteration count makes each password guess expensive (slows brute force).

Two engines compute the *same* function and produce byte-identical output:

* ``"builtin"`` - from scratch on ``hashing.sha256_hasher`` (educational). The
  HMAC key pads are compressed once and reused, so every iteration costs only
  two SHA-256 compressions instead of four.
* ``"hashlib"`` - Python's C implementation. Because the iteration count *is*
  the security parameter, production password hashing uses this engine so it
  can afford the OWASP-recommended 600,000 iterations.
"""

import hashlib
import struct

from hashing.sha256_hasher import H_INITIAL, SHA256Hasher, process_block

BLOCK_SIZE = 64  # SHA-256 block size in bytes
DIGEST_SIZE = 32  # SHA-256 output size in bytes
BACKENDS = ("builtin", "hashlib")


def _sha256_continue(state: list[int], data: bytes, prefix_len: int) -> bytes:
    """Finish a SHA-256 computation whose first `prefix_len` bytes are already in `state`."""
    total_bits = (prefix_len + len(data)) * 8
    message = data + b"\x80"
    message += b"\x00" * ((56 - len(message)) % BLOCK_SIZE)
    message += struct.pack(">Q", total_bits)

    for offset in range(0, len(message), BLOCK_SIZE):
        state = process_block(message[offset:offset + BLOCK_SIZE], state)
    return struct.pack(">8I", *state)


class _HMACSHA256:
    """HMAC-SHA256 (RFC 2104) with the ipad/opad blocks pre-compressed for one key."""

    def __init__(self, key: bytes) -> None:
        if len(key) > BLOCK_SIZE:
            key = SHA256Hasher().digest(key)
        key = key.ljust(BLOCK_SIZE, b"\x00")
        self._inner = process_block(bytes(b ^ 0x36 for b in key), H_INITIAL.copy())
        self._outer = process_block(bytes(b ^ 0x5C for b in key), H_INITIAL.copy())

    def mac(self, data: bytes) -> bytes:
        inner_digest = _sha256_continue(self._inner, data, BLOCK_SIZE)
        return _sha256_continue(self._outer, inner_digest, BLOCK_SIZE)


def _pbkdf2_builtin(password: bytes, salt: bytes, iterations: int, dklen: int) -> bytes:
    prf = _HMACSHA256(password)
    blocks_needed = -(-dklen // DIGEST_SIZE)  # ceil(dklen / hLen)
    derived = b""

    for i in range(1, blocks_needed + 1):
        u = prf.mac(salt + struct.pack(">I", i))
        t = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf.mac(u)
            t ^= int.from_bytes(u, "big")
        derived += t.to_bytes(DIGEST_SIZE, "big")

    return derived[:dklen]


def pbkdf2_hmac_sha256(
    password: bytes,
    salt: bytes,
    iterations: int,
    dklen: int = DIGEST_SIZE,
    backend: str = "builtin",
) -> bytes:
    """Derive `dklen` bytes from `password` and `salt` with PBKDF2-HMAC-SHA256."""
    if not isinstance(password, (bytes, bytearray)) or not isinstance(salt, (bytes, bytearray)):
        raise TypeError("password and salt must be bytes")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if dklen < 1:
        raise ValueError("dklen must be at least 1")
    if dklen > (2**32 - 1) * DIGEST_SIZE:
        raise ValueError("derived key too long")

    if backend == "builtin":
        return _pbkdf2_builtin(bytes(password), bytes(salt), iterations, dklen)
    if backend == "hashlib":
        return hashlib.pbkdf2_hmac("sha256", bytes(password), bytes(salt), iterations, dklen)
    raise ValueError(f"unknown PBKDF2 backend {backend!r}; expected one of {BACKENDS}")
