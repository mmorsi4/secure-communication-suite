"""Password-based authentication with salted PBKDF2-HMAC-SHA256 hashes.

What is stored per user is never the password, only an encoded record

    pbkdf2_sha256$<iterations>$<salt hex>$<hash hex>

so a stolen user table does not reveal passwords. Each user gets a fresh
16-byte random salt from ``SecureRandom``, so identical passwords hash
differently and precomputed (rainbow) tables are useless.

Defences against online attacks:

* constant-time comparison of hashes (``hmac.compare_digest``);
* a dummy PBKDF2 run for unknown users, so response time does not reveal
  which user_ids exist;
* account lockout after ``max_failed_attempts`` consecutive failures;
* a password policy (minimum length, not containing the user_id).

Records written with fewer iterations than the current setting are re-hashed
transparently on the next successful login.
"""

import hmac
import json
import logging
import threading
import time
import unicodedata
from dataclasses import dataclass
from typing import Callable, Optional

from auth.exceptions import UnknownUserError, UserExistsError, WeakPasswordError
from auth.kdf import BACKENDS, pbkdf2_hmac_sha256
from interfaces import Authenticator
from key_management.random_gen import SecureRandom

logger = logging.getLogger(__name__)

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000  # OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
SALT_SIZE = 16
HASH_SIZE = 32


@dataclass(frozen=True)
class PasswordPolicy:
    """Minimal NIST SP 800-63B style policy: favour length over composition rules."""

    min_length: int = 8
    max_length: int = 256  # bounds the KDF input to avoid denial of service
    forbid_user_id: bool = True

    def check(self, user_id: str, password: str) -> None:
        if len(password) < self.min_length:
            raise WeakPasswordError(f"password must be at least {self.min_length} characters")
        if len(password) > self.max_length:
            raise WeakPasswordError(f"password must be at most {self.max_length} characters")
        if not password.strip():
            raise WeakPasswordError("password must not be blank")
        if self.forbid_user_id and user_id.casefold() in password.casefold():
            raise WeakPasswordError("password must not contain the user id")


@dataclass(frozen=True)
class PasswordRecord:
    """A stored, salted password hash and the parameters used to compute it."""

    iterations: int
    salt: bytes
    password_hash: bytes

    def encode(self) -> str:
        return f"{ALGORITHM}${self.iterations}${self.salt.hex()}${self.password_hash.hex()}"

    @classmethod
    def decode(cls, encoded: str) -> "PasswordRecord":
        try:
            algorithm, iterations, salt_hex, hash_hex = encoded.split("$")
            record = cls(int(iterations), bytes.fromhex(salt_hex), bytes.fromhex(hash_hex))
        except ValueError as exc:
            raise ValueError("malformed password record") from exc
        if algorithm != ALGORITHM or record.iterations < 1:
            raise ValueError(f"unsupported password record algorithm {algorithm!r}")
        return record


@dataclass
class _FailureState:
    count: int = 0
    locked_until: float = 0.0


def _normalize_password(password: str) -> bytes:
    """NFKC-normalise so visually identical Unicode passwords hash identically."""
    if not isinstance(password, str):
        raise TypeError("password must be a str")
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def _check_user_id(user_id: str) -> None:
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id must be a non-empty string")


class PasswordAuthenticator(Authenticator):
    """Authenticates users using salted password hashes (PBKDF2-HMAC-SHA256)."""

    def __init__(
        self,
        rng: Optional[SecureRandom] = None,
        iterations: int = DEFAULT_ITERATIONS,
        backend: str = "hashlib",
        policy: Optional[PasswordPolicy] = None,
        max_failed_attempts: int = 5,
        lockout_seconds: float = 300.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if iterations < 1:
            raise ValueError("iterations must be at least 1")
        if backend not in BACKENDS:
            raise ValueError(f"backend must be one of {BACKENDS}")
        self.rng = rng or SecureRandom()
        self.iterations = iterations
        self.backend = backend
        self.policy = policy or PasswordPolicy()
        self.max_failed_attempts = max_failed_attempts
        self.lockout_seconds = lockout_seconds
        self._clock = clock
        self._users: dict[str, PasswordRecord] = {}
        self._failures: dict[str, _FailureState] = {}
        self._lock = threading.RLock()
        # Fixed salt for the dummy hash computed when a user_id is unknown.
        self._dummy_salt = b"\x00" * SALT_SIZE

    # -- hashing -------------------------------------------------------------

    def _derive(self, password: str, salt: bytes, iterations: int) -> bytes:
        return pbkdf2_hmac_sha256(
            _normalize_password(password), salt, iterations, HASH_SIZE, self.backend
        )

    def _new_record(self, password: str) -> PasswordRecord:
        salt = self.rng.random_bytes(SALT_SIZE)
        return PasswordRecord(self.iterations, salt, self._derive(password, salt, self.iterations))

    # -- Authenticator interface ---------------------------------------------

    def register(self, user_id: str, password: str) -> None:
        """Hash password with a fresh salt and store it for user_id."""
        _check_user_id(user_id)
        _normalize_password(password)  # type check before the policy
        self.policy.check(user_id, password)
        with self._lock:
            if user_id in self._users:
                raise UserExistsError(f"user {user_id!r} is already registered")
        record = self._new_record(password)
        with self._lock:
            if user_id in self._users:
                raise UserExistsError(f"user {user_id!r} is already registered")
            self._users[user_id] = record
        logger.info("registered password for user %r", user_id)

    def authenticate(self, user_id: str, password: str) -> bool:
        """Verify password against the stored salted hash for user_id."""
        if not isinstance(user_id, str) or not isinstance(password, str):
            return False

        with self._lock:
            record = self._users.get(user_id)
            if record is not None and self.is_locked(user_id):
                logger.warning("rejected login for locked account %r", user_id)
                return False

        if record is None:
            # Same work as a real check so timing does not reveal valid user_ids.
            self._derive(password, self._dummy_salt, self.iterations)
            logger.info("failed login for unknown user")
            return False

        candidate = self._derive(password, record.salt, record.iterations)
        ok = hmac.compare_digest(candidate, record.password_hash)

        with self._lock:
            if not ok:
                self._record_failure(user_id)
                logger.info("failed password login for user %r", user_id)
                return False
            self._failures.pop(user_id, None)

        if record.iterations < self.iterations:
            upgraded = self._new_record(password)
            with self._lock:
                if self._users.get(user_id) == record:
                    self._users[user_id] = upgraded
            logger.info("upgraded password hash parameters for user %r", user_id)
        return True

    # -- account management --------------------------------------------------

    def change_password(self, user_id: str, old_password: str, new_password: str) -> bool:
        """Replace the password after proving knowledge of the old one."""
        if not self.authenticate(user_id, old_password):
            return False
        self.policy.check(user_id, new_password)
        record = self._new_record(new_password)
        with self._lock:
            self._users[user_id] = record
        logger.info("changed password for user %r", user_id)
        return True

    def reset_password(self, user_id: str, new_password: str) -> None:
        """Administrative reset: set a new password without the old one and unlock the account."""
        _check_user_id(user_id)
        self.policy.check(user_id, new_password)
        with self._lock:
            if user_id not in self._users:
                raise UnknownUserError(f"user {user_id!r} is not registered")
        record = self._new_record(new_password)
        with self._lock:
            self._users[user_id] = record
            self._failures.pop(user_id, None)
        logger.info("administrative password reset for user %r", user_id)

    def remove_user(self, user_id: str) -> None:
        with self._lock:
            if self._users.pop(user_id, None) is None:
                raise UnknownUserError(f"user {user_id!r} is not registered")
            self._failures.pop(user_id, None)

    def is_registered(self, user_id: str) -> bool:
        with self._lock:
            return user_id in self._users

    # -- brute-force protection ----------------------------------------------

    def _record_failure(self, user_id: str) -> None:
        state = self._failures.setdefault(user_id, _FailureState())
        state.count += 1
        if self.max_failed_attempts and state.count >= self.max_failed_attempts:
            state.locked_until = self._clock() + self.lockout_seconds
            state.count = 0
            logger.warning("locked account %r after repeated failures", user_id)

    def is_locked(self, user_id: str) -> bool:
        with self._lock:
            state = self._failures.get(user_id)
            return state is not None and self._clock() < state.locked_until

    def unlock(self, user_id: str) -> None:
        with self._lock:
            self._failures.pop(user_id, None)

    # -- persistence (hashes only, never passwords) ---------------------------

    def export_records(self) -> dict[str, str]:
        with self._lock:
            return {user_id: record.encode() for user_id, record in self._users.items()}

    def import_records(self, records: dict[str, str]) -> None:
        decoded = {user_id: PasswordRecord.decode(value) for user_id, value in records.items()}
        with self._lock:
            self._users.update(decoded)

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.export_records(), handle, indent=2, sort_keys=True)

    def load(self, path: str) -> None:
        with open(path, "r", encoding="utf-8") as handle:
            self.import_records(json.load(handle))
