import os
import requests
from dotenv import load_dotenv

load_dotenv()

QRNG_API_URL = "https://api.qrng.outshift.com/api/v1/random_numbers"

# TODO: turn all functions to use CSPRNG instead of TRNG (TRNG at the base of it)

class SecureRandom:
    """Provides random bytes and integers sourced from the Outshift QRNG API."""

    def __init__(self, api_key: str | None = None, api_url: str = QRNG_API_URL) -> None:
        self._api_key = api_key or os.environ.get("QRNG_OUTSHIFT_API_KEY")
        if not self._api_key:
            raise RuntimeError("QRNG_OUTSHIFT_API_KEY is not set.")
        self._api_url = api_url

    def trng(self, num_bytes: int) -> bytes:
        """Fetch `num_bytes` quantum random bytes from the Outshift QRNG API."""
        response = requests.post(
            self._api_url,
            json={
                "encoding": "raw",
                "format": "hexadecimal",
                "bits_per_block": 8,
                "number_of_blocks": num_bytes,
            },
            headers={"x-id-api-key": self._api_key},
            timeout=15,
        )

        response.raise_for_status()
        data = response.json()

        return bytes.fromhex(
            "".join(item["hexadecimal"].zfill(2) for item in data["random_numbers"])
        )

    def random_bytes(self, length: int) -> bytes:
        """Return `length` quantum-random bytes."""
        if length < 0:
            raise ValueError("length must be non-negative")
        return b"" if length == 0 else self.trng(length)

    def random_below(self, upper_bound: int) -> int:
        """Return an unbiased random integer in [0, upper_bound)."""
        if upper_bound <= 0:
            raise ValueError("upper_bound must be positive")
        if upper_bound == 1:
            return 0

        bits = upper_bound.bit_length()

        # use rejection sampling instead of modulo to reduce number
        # modulo causes a non-uniform distribution (modulo bias)
        while True:
            candidate = self.random_n_bit_integer(bits)
            if candidate < upper_bound:
                return candidate

    def random_int_range(self, min_val: int, max_val: int) -> int:
        """Return a random integer in [min_val, max_val] inclusive."""
        if min_val > max_val:
            raise ValueError("min_val must be <= max_val")
        return self.random_below(max_val - min_val + 1) + min_val

    def random_n_bit_integer(
        self, bits: int, exact_bit_length: bool = False, odd: bool = False
    ) -> int:
        """Return a quantum-random integer up to `bits` bits."""
        if bits < 1:
            raise ValueError("bits must be at least 1")

        raw = self.random_bytes((bits + 7) // 8)
        candidate = int.from_bytes(raw, "big") & ((1 << bits) - 1)

        if exact_bit_length:
            candidate |= 1 << (bits - 1)
        if odd:
            candidate |= 1
        return candidate
