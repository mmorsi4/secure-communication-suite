"""Hash-then-sign RSA signatures over byte messages (RSASSA-PKCS1-v1_5 with SHA-256).

``RSACipher.sign`` / ``RSACipher.verify`` work on integers. Signing a raw
message (or a bare digest) with textbook RSA is forgeable, because RSA is
multiplicative: sig(a) * sig(b) = sig(a * b). So every message is:

1. hashed with SHA-256 (``SHA256Hasher``), then
2. encoded with EMSA-PKCS1-v1_5 (RFC 8017, section 9.2):

       EM = 0x00 || 0x01 || 0xFF ... 0xFF || 0x00 || DigestInfo(SHA-256) || digest

3. converted to an integer and signed with ``RSACipher.sign``.

Verification recomputes EM and checks ``signature^e mod n == EM``.
"""

from typing import Optional

from asymmetric.rsa_cipher import RSACipher
from hashing.sha256_hasher import SHA256Hasher

# DER encoding of AlgorithmIdentifier(sha256) + OCTET STRING header (RFC 8017, section 9.2 note 1)
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
MIN_PADDING = 8


def _modulus_bytes(n: int) -> int:
    return (n.bit_length() + 7) // 8


def emsa_pkcs1_v15_encode(message: bytes, em_len: int, hasher: Optional[SHA256Hasher] = None) -> int:
    """Return the EMSA-PKCS1-v1_5 encoding of SHA-256(message) as an integer."""
    hasher = hasher or SHA256Hasher()
    t = SHA256_DIGEST_INFO_PREFIX + hasher.digest(message)
    padding_len = em_len - len(t) - 3
    if padding_len < MIN_PADDING:
        raise ValueError("RSA modulus too short for a SHA-256 PKCS#1 v1.5 signature (need >= 496 bits)")
    em = b"\x00\x01" + b"\xff" * padding_len + b"\x00" + t
    return int.from_bytes(em, "big")


def sign_bytes(
    message: bytes,
    private_key: tuple[int, ...],
    rsa: Optional[RSACipher] = None,
    hasher: Optional[SHA256Hasher] = None,
) -> int:
    """Sign `message` (hashed with SHA-256 first) with an RSA private key (n, d, ...)."""
    rsa = rsa or RSACipher(rng=_NoRandom())
    n = private_key[0]
    return rsa.sign(emsa_pkcs1_v15_encode(message, _modulus_bytes(n), hasher), private_key)


def verify_bytes(
    message: bytes,
    signature: int,
    public_key: tuple[int, int],
    rsa: Optional[RSACipher] = None,
    hasher: Optional[SHA256Hasher] = None,
) -> bool:
    """Verify an RSA signature over `message` produced by ``sign_bytes``."""
    if not isinstance(signature, int) or isinstance(signature, bool):
        return False
    rsa = rsa or RSACipher(rng=_NoRandom())
    n = public_key[0]
    try:
        expected = emsa_pkcs1_v15_encode(message, _modulus_bytes(n), hasher)
    except ValueError:
        return False
    return rsa.verify(expected, signature, public_key)


class _NoRandom:
    """Placeholder RNG: signing and verifying never need randomness."""

    def __getattr__(self, name):  # pragma: no cover - only hit by misuse
        raise RuntimeError("signature operations do not use randomness")
