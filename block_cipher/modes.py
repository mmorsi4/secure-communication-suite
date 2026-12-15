"""Modes of operation shared by AES and DES/3DES.

Each function takes `encrypt_block`, a function that encrypts ONE block with the
cipher's key, and `size`, the block size in bytes (AES: 16 bytes, DES/3DES: 8 bytes), so the same code
works for both ciphers.

  - CTR mode: confidentiality
  - CMAC/OMAC: integrity tag
  - EAX = CTR + OMAC: returns (nonce, ciphertext, tag)
"""

import hmac
import secrets
from typing import Callable

EncryptBlock = Callable[[bytes], bytes]

# CMAC constant R_b for each block size (from the GF(2^n) reduction polynomial)
_RB = {8: 0x1B, 16: 0x87}  # 64-bit blocks (DES) / 128-bit blocks (AES)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def double(block: bytes) -> bytes:
    """Multiply by x in GF(2^n), n = block size in bits (CMAC subkey derivation)."""
    n_bits = len(block) * 8
    value = int.from_bytes(block, "big") << 1
    if value >> n_bits:
        value = (value ^ _RB[len(block)]) & ((1 << n_bits) - 1)
    return value.to_bytes(len(block), "big")


def ctr_mode(data: bytes, initial_counter: bytes, encrypt_block: EncryptBlock) -> bytes:
    """CTR: C_j = P_j XOR E(K, counter_j); the same function encrypts and decrypts."""
    size = len(initial_counter)
    counter = int.from_bytes(initial_counter, "big")
    out = bytearray()
    for i in range(0, len(data), size):
        keystream = encrypt_block(counter.to_bytes(size, "big"))
        out += xor_bytes(data[i:i + size], keystream)  # last block may be partial
        counter = (counter + 1) % (1 << (8 * size))
    return bytes(out)


def cmac(data: bytes, encrypt_block: EncryptBlock, size: int) -> bytes:
    """CMAC: CBC-MAC (IV = 0) with the last block XORed with subkey K1 (full) or K2 (padded)."""
    k1 = double(encrypt_block(bytes(size)))
    k2 = double(k1)
    if data and len(data) % size == 0:
        last = xor_bytes(data[-size:], k1)
        data = data[:-size]
    else:
        tail = data[len(data) - len(data) % size:] if data else b""
        last = xor_bytes(tail + b"\x80" + bytes(size - len(tail) - 1), k2)
        data = data[:len(data) - len(tail)]
    x = bytes(size)
    for i in range(0, len(data), size):
        x = encrypt_block(xor_bytes(x, data[i:i + size]))   # CBC chaining
    return encrypt_block(xor_bytes(x, last))


def omac(t: int, data: bytes, encrypt_block: EncryptBlock, size: int) -> bytes:
    """OMAC^t_K(M) = CMAC_K([t]_n || M): tweaks 0 (nonce), 1 (header), 2 (ciphertext)."""
    return cmac(t.to_bytes(size, "big") + data, encrypt_block, size)


def eax_encrypt(plaintext: bytes, encrypt_block: EncryptBlock, size: int) -> tuple[bytes, bytes, bytes]:
    """EAX encryption with a fresh random nonce. Returns (nonce, ciphertext, tag)."""
    nonce = secrets.token_bytes(size)                 # never reuse a nonce with the same key
    n = omac(0, nonce, encrypt_block, size)
    h = omac(1, b"", encrypt_block, size)             # no associated header data
    ciphertext = ctr_mode(plaintext, n, encrypt_block)
    tag = xor_bytes(xor_bytes(n, h), omac(2, ciphertext, encrypt_block, size))
    return nonce, ciphertext, tag


def eax_decrypt(nonce: bytes, ciphertext: bytes, tag: bytes,
                encrypt_block: EncryptBlock, size: int) -> bytes:
    """Verify the tag, then decrypt. Raises ValueError if the data was tampered with."""
    n = omac(0, nonce, encrypt_block, size)
    h = omac(1, b"", encrypt_block, size)
    expected_tag = xor_bytes(xor_bytes(n, h), omac(2, ciphertext, encrypt_block, size))
    if len(tag) == 0 or not hmac.compare_digest(expected_tag[:len(tag)], tag):
        raise ValueError("MAC check failed: ciphertext or tag was modified")
    return ctr_mode(ciphertext, n, encrypt_block)
