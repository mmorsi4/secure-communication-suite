from datetime import datetime, timedelta, timezone
import os
import threading
from typing import Any, Callable, Optional

from dotenv import load_dotenv
import requests

from hashing.sha256_hasher import SHA256Hasher

load_dotenv()

QCI_API_URL = "https://api.qci-prod.com"
QCI_MAX_SAMPLES_PER_REQUEST = 1_000_000
OUTSHIFT_API_URL = "https://api.qrng.outshift.com/api/v1/random_numbers"
QRNG_API_URL = OUTSHIFT_API_URL
OUTSHIFT_MAX_BLOCKS_PER_REQUEST = 1_000
TOKEN_REFRESH_MARGIN = timedelta(seconds=60)
VALID_PROVIDERS = ("qci", "outshift")


class HMACDRBG:
    """HMAC-DRBG using SHA-256."""

    OUTLEN = 32
    MIN_ENTROPY_BYTES = 32

    def __init__(
        self,
        entropy_input: bytes,
        nonce: bytes = b"",
        personalization_string: bytes = b"",
        hasher: Optional[SHA256Hasher] = None,
    ) -> None:
        if not isinstance(entropy_input, (bytes, bytearray)):
            raise TypeError("entropy_input must be bytes")
        if len(entropy_input) < self.MIN_ENTROPY_BYTES:
            raise ValueError(
                f"entropy_input must be at least {self.MIN_ENTROPY_BYTES} bytes"
            )

        self._hasher = hasher or SHA256Hasher()
        self.K = b"\x00" * self.OUTLEN
        self.V = b"\x01" * self.OUTLEN

        seed_material = bytes(entropy_input) + bytes(nonce) + bytes(personalization_string)
        self._update(seed_material)
        self.reseed_counter = 1

    def _hmac(self, key: bytes, data: bytes) -> bytes:
        return self._hasher.hmac_sign(data, key)

    def _update(self, provided_data: Optional[bytes] = None) -> None:
        data = b"" if provided_data is None else bytes(provided_data)
        self.K = self._hmac(self.K, self.V + b"\x00" + data)
        self.V = self._hmac(self.K, self.V)
        if provided_data:
            self.K = self._hmac(self.K, self.V + b"\x01" + data)
            self.V = self._hmac(self.K, self.V)

    def reseed(self, entropy_input: bytes, additional_input: bytes = b"") -> None:
        """Mix fresh entropy into the DRBG state and reset the counter."""
        if not isinstance(entropy_input, (bytes, bytearray)):
            raise TypeError("entropy_input must be bytes")
        if len(entropy_input) < self.MIN_ENTROPY_BYTES:
            raise ValueError(
                f"entropy_input must be at least {self.MIN_ENTROPY_BYTES} bytes"
            )
        seed_material = bytes(entropy_input) + bytes(additional_input)
        self._update(seed_material)
        self.reseed_counter = 1

    def generate(self, num_bytes: int, additional_input: bytes = b"") -> bytes:
        """Generate pseudorandom bytes and rotate the internal state."""
        if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
            raise TypeError("num_bytes must be an integer")
        if num_bytes < 0:
            raise ValueError("num_bytes must be non-negative")
        if num_bytes == 0:
            return b""

        extra = bytes(additional_input) if additional_input else None
        if extra is not None:
            self._update(extra)

        output = bytearray()
        while len(output) < num_bytes:
            self.V = self._hmac(self.K, self.V)
            output.extend(self.V)

        self._update(extra)
        self.reseed_counter += 1
        return bytes(output[:num_bytes])


class SecureRandom:
    """Generates random bytes and integers from an HMAC-DRBG seeded by QRNG (QCI or Outshift)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        api_url: Optional[str] = None,
        *,
        provider: Optional[str] = None,
        seed: Optional[bytes] = None,
        entropy_source: Optional[Callable[[int], bytes]] = None,
        reseed_interval: int = 10_000,
        seed_bytes: int = 48,
        hasher: Optional[SHA256Hasher] = None,
    ) -> None:
        if provider is not None and provider not in VALID_PROVIDERS:
            raise ValueError(f"provider must be one of {VALID_PROVIDERS} or None")
        if isinstance(reseed_interval, bool) or not isinstance(reseed_interval, int) or reseed_interval < 1:
            raise ValueError("reseed_interval must be an integer >= 1")
        if isinstance(seed_bytes, bool) or not isinstance(seed_bytes, int) or seed_bytes < HMACDRBG.MIN_ENTROPY_BYTES:
            raise ValueError(f"seed_bytes must be an integer >= {HMACDRBG.MIN_ENTROPY_BYTES}")

        self._explicit_api_key = api_key
        self._explicit_api_url = api_url
        self._provider = provider
        self._api_key = api_key or os.environ.get("QCI_API_TOKEN")
        resolved_url = api_url or os.environ.get("QCI_API_URL") or QCI_API_URL
        self._api_url = resolved_url.rstrip("/")

        self._hasher = hasher or SHA256Hasher()
        self._entropy_source = entropy_source
        self._reseed_interval = reseed_interval
        self._seed_bytes = seed_bytes
        self._fixed_seed_only = seed is not None and entropy_source is None

        self._access_token: Optional[str] = None
        self._token_expires_at: Optional[datetime] = None
        self._lock = threading.Lock()
        self._drbg: Optional[HMACDRBG] = (
            HMACDRBG(seed, hasher=self._hasher) if seed is not None else None
        )

    def _resolve_provider(self) -> str:
        provider = getattr(self, "_provider", None)
        if provider is not None:
            return provider

        explicit_url = getattr(self, "_explicit_api_url", None)
        if explicit_url:
            if "outshift.com" in explicit_url:
                return "outshift"
            if "qci-prod.com" in explicit_url:
                return "qci"

        if getattr(self, "_explicit_api_key", None):
            return "qci"
        if os.environ.get("QCI_API_TOKEN"):
            return "qci"
        if os.environ.get("QRNG_OUTSHIFT_API_KEY"):
            return "outshift"
        raise RuntimeError("Neither QCI_API_TOKEN nor QRNG_OUTSHIFT_API_KEY is set.")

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
        if isinstance(data, dict):
            samples = data.get("random_numbers")
        else:
            samples = data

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

    def _fetch_outshift_chunk(self, num_bytes: int) -> bytes:
        api_key = getattr(self, "_explicit_api_key", None) or os.environ.get(
            "QRNG_OUTSHIFT_API_KEY"
        )
        if not api_key:
            raise RuntimeError("QRNG_OUTSHIFT_API_KEY is not set.")

        url = getattr(self, "_explicit_api_url", None) or OUTSHIFT_API_URL
        response = requests.post(
            url,
            json={
                "encoding": "raw",
                "format": "hexadecimal",
                "bits_per_block": 8,
                "number_of_blocks": num_bytes,
            },
            headers={"x-id-api-key": api_key},
            timeout=15,
        )
        response.raise_for_status()
        data = response.json()

        items = data.get("random_numbers") if isinstance(data, dict) else None
        if not isinstance(items, list) or len(items) != num_bytes:
            raise RuntimeError(
                f"Expected {num_bytes} random byte blocks from Outshift QRNG API."
            )

        hex_parts: list[str] = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("hexadecimal"), str):
                raise RuntimeError("Outshift QRNG API returned an invalid block entry.")
            hex_parts.append(item["hexadecimal"].zfill(2))

        raw = bytes.fromhex("".join(hex_parts))
        if len(raw) != num_bytes:
            raise RuntimeError("Outshift QRNG API returned unexpected byte count.")
        return raw

    def trng(self, num_bytes: int) -> bytes:
        """Fetch true quantum random bytes from the configured QRNG provider."""
        if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
            raise TypeError("num_bytes must be an integer")
        if num_bytes < 0:
            raise ValueError("num_bytes must be non-negative")
        if num_bytes == 0:
            return b""

        provider = self._resolve_provider()
        if provider == "outshift":
            fetch_chunk = self._fetch_outshift_chunk
            max_batch = OUTSHIFT_MAX_BLOCKS_PER_REQUEST
        else:
            fetch_chunk = self._fetch_qci_chunk
            max_batch = QCI_MAX_SAMPLES_PER_REQUEST

        chunks: list[bytes] = []
        remaining = num_bytes
        while remaining > 0:
            batch = min(remaining, max_batch)
            chunks.append(fetch_chunk(batch))
            remaining -= batch
        return b"".join(chunks)

    def _get_lock(self) -> threading.Lock:
        lock = getattr(self, "_lock", None)
        if lock is None:
            lock = self.__dict__.setdefault("_lock", threading.Lock())
        return lock

    def _get_entropy(self, num_bytes: int) -> bytes:
        entropy_source = getattr(self, "_entropy_source", None)
        if entropy_source is not None:
            return entropy_source(num_bytes)
        return self.trng(num_bytes)

    def _ensure_drbg_locked(self) -> HMACDRBG:
        drbg = getattr(self, "_drbg", None)
        hasher = getattr(self, "_hasher", None)
        seed_bytes = getattr(self, "_seed_bytes", 48)
        reseed_interval = getattr(self, "_reseed_interval", 10_000)
        fixed_seed_only = getattr(self, "_fixed_seed_only", False)

        if drbg is None:
            entropy = self._get_entropy(seed_bytes)
            drbg = HMACDRBG(entropy, hasher=hasher)
            self._drbg = drbg
        elif not fixed_seed_only and drbg.reseed_counter > reseed_interval:
            entropy = self._get_entropy(seed_bytes)
            drbg.reseed(entropy)
        return drbg

    def reseed(self, entropy: Optional[bytes] = None, additional_input: bytes = b"") -> None:
        """Reseed the DRBG with new entropy or fresh QRNG bytes."""
        with self._get_lock():
            seed_bytes = getattr(self, "_seed_bytes", 48)
            hasher = getattr(self, "_hasher", None)
            fresh = entropy if entropy is not None else self._get_entropy(seed_bytes)
            drbg = getattr(self, "_drbg", None)
            if drbg is None:
                self._drbg = HMACDRBG(
                    fresh,
                    personalization_string=additional_input,
                    hasher=hasher,
                )
            else:
                drbg.reseed(fresh, additional_input)

    def random_bytes(self, length: int) -> bytes:
        """Return random bytes from the seeded DRBG."""
        if isinstance(length, bool) or not isinstance(length, int):
            raise TypeError("length must be an integer")
        if length < 0:
            raise ValueError("length must be non-negative")
        if length == 0:
            return b""

        with self._get_lock():
            drbg = self._ensure_drbg_locked()
            return drbg.generate(length)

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
