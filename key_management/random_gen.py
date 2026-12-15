import hashlib
import os
from typing import Any, Callable, Optional

from dotenv import load_dotenv
import requests

load_dotenv()

QCI_API_URL = "https://api.qci-prod.com"
QCI_MAX_SAMPLES_PER_REQUEST = 1_000_000


class SecureRandom:
    """generates random bytes and integers from a sha-256 counter drbg seeded by qci qrng."""

    def __init__(
        self,
        seed: Optional[bytes] = None,
        entropy_source: Optional[Callable[[int], bytes]] = None,
    ) -> None:
        self._entropy_source = entropy_source
        self._seed = bytes(seed) if seed is not None else None
        self._counter = 0
        self._access_token: Optional[str] = None

    def _acquire_access_token(self) -> str:
        if self._access_token is not None:
            return self._access_token

        api_key = os.environ.get("QCI_API_TOKEN")
        if not api_key:
            raise RuntimeError("QCI_API_TOKEN is not set.")

        response = requests.post(
            f"{QCI_API_URL}/auth/v1/access-tokens",
            json={"refresh_token": api_key},
            timeout=15,
        )
        response.raise_for_status()
        payload = response.json()
        access_token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise RuntimeError("QCI auth response did not include a valid access_token.")

        self._access_token = access_token
        return access_token

    @staticmethod
    def _parse_qrng_bytes(data: Any, expected_count: int) -> bytes:
        samples = data.get("random_numbers") if isinstance(data, dict) else data
        if not isinstance(samples, list) or len(samples) != expected_count:
            raise RuntimeError(
                f"Expected {expected_count} random byte samples from QCI QRNG API."
            )

        out = bytearray(expected_count)
        for idx, value in enumerate(samples):
            if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 255):
                raise RuntimeError("QCI QRNG API returned an out-of-range byte sample.")
            out[idx] = value
        return bytes(out)

    def _fetch_qci_chunk(self, num_bytes: int) -> bytes:
        token = self._acquire_access_token()
        url = f"{QCI_API_URL}/qrng/random_numbers"
        body = {
            "distribution": "uniform_discrete",
            "output_type": "decimal",
            "n_samples": num_bytes,
            "n_bits": 8,
        }
        headers = {
            "accept": "application/json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        response = requests.post(url, headers=headers, json=body, timeout=15)
        if response.status_code == 401:
            self._access_token = None
            headers["Authorization"] = f"Bearer {self._acquire_access_token()}"
            response = requests.post(url, headers=headers, json=body, timeout=15)

        response.raise_for_status()
        return self._parse_qrng_bytes(response.json(), num_bytes)

    def trng(self, num_bytes: int) -> bytes:
        """fetch raw bytes from the injected entropy source or the qci qrng api."""
        if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
            raise TypeError("num_bytes must be an integer")
        if num_bytes < 0:
            raise ValueError("num_bytes must be non-negative")
        if num_bytes == 0:
            return b""

        if self._entropy_source is not None:
            data = self._entropy_source(num_bytes)
            if len(data) != num_bytes:
                raise ValueError("entropy source returned an unexpected number of bytes")
            return data

        chunks: list[bytes] = []
        remaining = num_bytes
        while remaining > 0:
            batch = min(remaining, QCI_MAX_SAMPLES_PER_REQUEST)
            chunks.append(self._fetch_qci_chunk(batch))
            remaining -= batch
        return b"".join(chunks)

    def random_bytes(self, length: int) -> bytes:
        """return random bytes expanded locally from a 32-byte seed."""
        if isinstance(length, bool) or not isinstance(length, int):
            raise TypeError("length must be an integer")
        if length < 0:
            raise ValueError("length must be non-negative")
        if length == 0:
            return b""

        if self._seed is None:
            self._seed = bytes(self.trng(32))
        out = bytearray()
        while len(out) < length:
            out.extend(hashlib.sha256(self._seed + self._counter.to_bytes(8, "big")).digest())
            self._counter += 1
        return bytes(out[:length])

    def random_below(self, upper_bound: int) -> int:
        """return an unbiased random integer in [0, upper_bound)."""
        if upper_bound <= 0:
            raise ValueError("upper_bound must be positive")
        if upper_bound == 1:
            return 0

        bits = upper_bound.bit_length()
        # use rejection sampling to avoid modulo bias
        while True:
            candidate = self.random_n_bit_integer(bits)
            if candidate < upper_bound:
                return candidate

    def random_int_range(self, min_val: int, max_val: int) -> int:
        """return a random integer in [min_val, max_val] inclusive."""
        if min_val > max_val:
            raise ValueError("min_val must be <= max_val")
        return self.random_below(max_val - min_val + 1) + min_val

    def random_n_bit_integer(
        self, bits: int, exact_bit_length: bool = False, odd: bool = False
    ) -> int:
        """return a random integer with the requested bit length."""
        if bits < 1:
            raise ValueError("bits must be at least 1")

        raw = self.random_bytes((bits + 7) // 8)
        candidate = int.from_bytes(raw, "big") & ((1 << bits) - 1)

        if exact_bit_length:
            candidate |= 1 << (bits - 1)
        if odd:
            candidate |= 1
        return candidate
