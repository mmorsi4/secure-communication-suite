from typing import Optional

from interfaces import Authenticator
from key_management.random_gen import SecureRandom


class PasswordAuthenticator(Authenticator):
    """Authenticates users using salted password hashes (e.g., PBKDF2-HMAC-SHA256)."""

    def __init__(self, rng: Optional[SecureRandom] = None) -> None:
        self.rng = rng or SecureRandom()
        self._users: dict[str, tuple[bytes, bytes]] = {}

    def register(self, user_id: str, password: str) -> None:
        """Hash password with a fresh salt and store for user_id."""
        # TODO: Generate salt with self.rng.random_bytes, derive hash via PBKDF2-HMAC-SHA256, and store.
        raise NotImplementedError("PasswordAuthenticator.register is not implemented yet.")

    def authenticate(self, user_id: str, password: str) -> bool:
        """Verify password against the stored salted hash for user_id."""
        # TODO: Recompute salted hash and compare in constant time with hmac.compare_digest.
        raise NotImplementedError("PasswordAuthenticator.authenticate is not implemented yet.")
