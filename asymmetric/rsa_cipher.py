import math
from typing import Optional
from interfaces import AsymmetricCipher
from key_management.random_gen import SecureRandom

DEFAULT_PUBLIC_EXPONENT = 65537

SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37,
    41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)


class RSACipher(AsymmetricCipher):
    """RSA cryptosystem using an injected SecureRandom instance for prime generation."""

    def __init__(self, rng: Optional[SecureRandom] = None) -> None:
        self.rng = rng or SecureRandom()

    def is_probable_prime(self, n: int, rounds: int = 40) -> bool:
        """Test whether n is probably prime using the Miller-Rabin primality test."""
        if n < 2:
            return False
        if rounds < 1:
            raise ValueError("rounds must be at least 1")

        if n in SMALL_PRIMES:
            return True
        for p in SMALL_PRIMES:
            if n % p == 0:
                return False

        s = 0
        d = n - 1
        while d % 2 == 0:
            d //= 2
            s += 1

        for _ in range(rounds):
            a = self.rng.random_int_range(2, n - 2)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue

            for _ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False

        return True

    def generate_prime(self, bits: int) -> int:
        """Generate a probable prime with the requested bit length."""
        if bits < 2:
            raise ValueError("bits must be at least 2 to generate a prime")

        while True:
            candidate = self.rng.random_n_bit_integer(bits, exact_bit_length=True, odd=True)
            if self.is_probable_prime(candidate):
                return candidate

    def generate_keypair(self, bits: int = 2048) -> dict:
        """Generate an educational RSA keypair of the requested modulus bit length."""
        if bits < 18:
            raise ValueError("bits must be at least 18 for e = 65537")

        e = DEFAULT_PUBLIC_EXPONENT
        p_bits = bits // 2
        q_bits = bits - p_bits

        while True:
            p = self.generate_prime(p_bits)
            q = self.generate_prime(q_bits)
            if p == q:
                continue

            n = p * q
            if n.bit_length() != bits:
                continue

            phi_n = (p - 1) * (q - 1)
            if e >= phi_n or math.gcd(e, phi_n) != 1:
                continue

            d = pow(e, -1, phi_n)
            return {
                "public_key": (n, e),
                "private_key": (n, d, p, q),
            }

    def encrypt(self, plaintext: int, public_key: tuple[int, int]) -> int:
        """Encrypt an integer message using textbook modular exponentiation (educational)."""
        n, e = public_key
        if not (0 <= plaintext < n):
            raise ValueError("plaintext integer must satisfy 0 <= plaintext < n")
        return pow(plaintext, e, n)

    def decrypt(self, ciphertext: int, private_key: tuple[int, int]) -> int:
        """Decrypt an integer ciphertext using textbook modular exponentiation (educational)."""
        n, d = private_key
        if not (0 <= ciphertext < n):
            raise ValueError("ciphertext integer must satisfy 0 <= ciphertext < n")
        return pow(ciphertext, d, n)

    def sign(self, message_digest: int, private_key: tuple[int, ...]) -> int:
        """Sign an integer digest with the private key using textbook RSA."""
        n, d = private_key[:2]
        if not (0 <= message_digest < n):
            raise ValueError("message_digest must satisfy 0 <= message_digest < n")
        return pow(message_digest, d, n)

    def verify(self, message_digest: int, signature: int, public_key: tuple[int, int]) -> bool:
        """Verify an RSA signature with the public key using textbook RSA."""
        n, e = public_key
        if not (0 <= message_digest < n) or not (0 <= signature < n):
            return False
        return pow(signature, e, n) == message_digest
