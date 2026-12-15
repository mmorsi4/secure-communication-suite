from datetime import datetime, timedelta, timezone
import os
from typing import Any, Callable, Optional

from dotenv import load_dotenv
import requests

from hashing.sha256_hasher import SHA256Hasher

load_dotenv()

QCI_API_URL = "https://api.qci-prod.com"
QCI_MAX_SAMPLES_PER_REQUEST = 1_000_000
TOKEN_REFRESH_MARGIN = timedelta(seconds=60)


class SecureRandom:
    """Generates random bytes and integers from a SHA-256 counter DRBG seeded by QCI QRNG."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        api_url: Optional[str] = None,
        *,
        seed: Optional[bytes] = None,
        entropy_source: Optional[Callable[[int], bytes]] = None,
    ) -> None:
        self._explicit_api_key = api_key
        self._explicit_api_url = api_url
        self._entropy_source = entropy_source
        self._hasher = SHA256Hasher()
        self._seed = bytes(seed) if seed is not None else None
        self._counter = 0
        self._access_token: Optional[str] = None
        self._token_expires_at: Optional[datetime] = None

    def _qci_base_url(self) -> str:
        explicit_url = getattr(self, "_explicit_api_url", None)
        base = explicit_url or os.environ.get("QCI_API_URL") or QCI_API_URL
        return base.rstrip("/")

    def _acquire_access_token(self, force_refresh: bool = False) -> str:
        now = datetime.now(timezone.utc)
        if (
            not force_refresh
            and self._access_token is not None
            and (
                self._token_expires_at is None
                or now + TOKEN_REFRESH_MARGIN < self._token_expires_at
            )
        ):
            return self._access_token

        api_key = getattr(self, "_explicit_api_key", None) or os.environ.get("QCI_API_TOKEN")
        if not api_key:
            raise RuntimeError("QCI_API_TOKEN is not set.")

        response = requests.post(
            f"{self._qci_base_url()}/auth/v1/access-tokens",
            json={"refresh_token": api_key},
            timeout=15,
        )
        response.raise_for_status()
        payload = response.json()
        access_token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise RuntimeError("QCI auth response did not include a valid access_token.")

        expires_at: Optional[datetime] = None
        raw_expiry = payload.get("expires_at_rfc3339")
        if isinstance(raw_expiry, str) and raw_expiry:
            parsed = datetime.fromisoformat(raw_expiry)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            expires_at = parsed

        self._access_token = access_token
        self._token_expires_at = expires_at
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
        url = f"{self._qci_base_url()}/qrng/random_numbers"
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
            token = self._acquire_access_token(force_refresh=True)
            headers["Authorization"] = f"Bearer {token}"
            response = requests.post(url, headers=headers, json=body, timeout=15)

        response.raise_for_status()
        return self._parse_qrng_bytes(response.json(), num_bytes)

    def trng(self, num_bytes: int) -> bytes:
        """Fetch true quantum random bytes from the QCI QRNG API."""
        if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
            raise TypeError("num_bytes must be an integer")
        if num_bytes < 0:
            raise ValueError("num_bytes must be non-negative")
        if num_bytes == 0:
            return b""

        chunks: list[bytes] = []
        remaining = num_bytes
        while remaining > 0:
            batch = min(remaining, QCI_MAX_SAMPLES_PER_REQUEST)
            chunks.append(self._fetch_qci_chunk(batch))
            remaining -= batch
        return b"".join(chunks)

    def random_bytes(self, length: int) -> bytes:
        """Return random bytes expanded locally from a 32-byte seed."""
        if isinstance(length, bool) or not isinstance(length, int):
            raise TypeError("length must be an integer")
        if length < 0:
            raise ValueError("length must be non-negative")
        if length == 0:
            return b""

        seed = getattr(self, "_seed", None)
        if seed is None:
            entropy_source = getattr(self, "_entropy_source", None)
            seed = entropy_source(32) if entropy_source is not None else self.trng(32)
            self._seed = seed

        hasher = getattr(self, "_hasher", None)
        if hasher is None:
            hasher = SHA256Hasher()
            self._hasher = hasher

        counter = getattr(self, "_counter", 0)
        out = bytearray()
        while len(out) < length:
            out.extend(hasher.digest(seed + counter.to_bytes(8, "big")))
            counter += 1
        self._counter = counter
        return bytes(out[:length])

    def random_below(self, upper_bound: int) -> int:
        """Return an unbiased random integer in [0, upper_bound)."""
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
        """Return a random integer in [min_val, max_val] inclusive."""
        if min_val > max_val:
            raise ValueError("min_val must be <= max_val")
        return self.random_below(max_val - min_val + 1) + min_val

    def random_n_bit_integer(
        self, bits: int, exact_bit_length: bool = False, odd: bool = False
    ) -> int:
        """Return a random integer with the requested bit length."""
        if bits < 1:
            raise ValueError("bits must be at least 1")

        raw = self.random_bytes((bits + 7) // 8)
        candidate = int.from_bytes(raw, "big") & ((1 << bits) - 1)

        if exact_bit_length:
            candidate |= 1 << (bits - 1)
        if odd:
            candidate |= 1
        return candidate
