"""modes of operation shared by aes and des/3des.

each function takes `encrypt_block`, a function that encrypts one block with the
cipher's key, and `size`, the block size in bytes (aes: 16 bytes, des/3des: 8 bytes), so the same code
works for both ciphers.

  - ctr mode: confidentiality
  - cmac/omac: integrity tag
  - eax = ctr + omac: returns (nonce, ciphertext, tag)
"""

import hmac
import secrets
from typing import Callable

EncryptBlock = Callable[[bytes], bytes]

# cmac constant r_b for each block size (from the gf(2^n) reduction polynomial)
_RB = {8: 0x1B, 16: 0x87}  # 64-bit blocks (des) / 128-bit blocks (aes)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def double(block: bytes) -> bytes:
    """multiply by x in gf(2^n), n = block size in bits (cmac subkey derivation)."""
    n_bits = len(block) * 8
    value = int.from_bytes(block, "big") << 1
    if value >> n_bits:
        value = (value ^ _RB[len(block)]) & ((1 << n_bits) - 1)
    return value.to_bytes(len(block), "big")


def ctr_mode(data: bytes, initial_counter: bytes, encrypt_block: EncryptBlock) -> bytes:
    """ctr: c_j = p_j xor e(k, counter_j); the same function encrypts and decrypts."""
    size = len(initial_counter)
    counter = int.from_bytes(initial_counter, "big")
    out = bytearray()
    for i in range(0, len(data), size):
        keystream = encrypt_block(counter.to_bytes(size, "big"))
        out += xor_bytes(data[i:i + size], keystream)  # last block may be partial
        counter = (counter + 1) % (1 << (8 * size))
    return bytes(out)


def cmac(data: bytes, encrypt_block: EncryptBlock, size: int) -> bytes:
    """cmac: cbc-mac (iv = 0) with the last block xored with subkey k1 (full) or k2 (padded)."""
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
        x = encrypt_block(xor_bytes(x, data[i:i + size]))   # cbc chaining
    return encrypt_block(xor_bytes(x, last))


def omac(t: int, data: bytes, encrypt_block: EncryptBlock, size: int) -> bytes:
    """omac^t_k(m) = cmac_k([t]_n || m): tweaks 0 (nonce), 1 (header), 2 (ciphertext)."""
    return cmac(t.to_bytes(size, "big") + data, encrypt_block, size)


def eax_encrypt(plaintext: bytes, encrypt_block: EncryptBlock, size: int) -> tuple[bytes, bytes, bytes]:
    """eax encryption with a fresh random nonce. returns (nonce, ciphertext, tag)."""
    nonce = secrets.token_bytes(size)                 # never reuse a nonce with the same key
    n = omac(0, nonce, encrypt_block, size)
    h = omac(1, b"", encrypt_block, size)             # no associated header data
    ciphertext = ctr_mode(plaintext, n, encrypt_block)
    tag = xor_bytes(xor_bytes(n, h), omac(2, ciphertext, encrypt_block, size))
    return nonce, ciphertext, tag


def eax_decrypt(nonce: bytes, ciphertext: bytes, tag: bytes,
                encrypt_block: EncryptBlock, size: int) -> bytes:
    """verify the tag, then decrypt. raises a value error if the data was tampered with."""
    n = omac(0, nonce, encrypt_block, size)
    h = omac(1, b"", encrypt_block, size)
    expected_tag = xor_bytes(xor_bytes(n, h), omac(2, ciphertext, encrypt_block, size))
    if len(tag) == 0 or not hmac.compare_digest(expected_tag[:len(tag)], tag):
        raise ValueError("MAC check failed: ciphertext or tag was modified")
    return ctr_mode(ciphertext, n, encrypt_block)
