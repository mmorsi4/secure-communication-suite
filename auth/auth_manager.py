"""Front door of the authentication module: logins, session tokens and logout.

A successful login (password or certificate challenge-response) yields a
random 256-bit bearer token drawn from ``SecureRandom``. The server only keeps
SHA-256(token), so a leaked session table cannot be replayed as live tokens.
Sessions expire after ``session_ttl`` seconds, can be revoked individually
(``logout``) or all at once (``logout_all``), and are revoked automatically
when the user's password changes.
"""

import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from auth.cert_auth import CertificateAuthenticator, Credential
from auth.password_auth import PasswordAuthenticator
from hashing.sha256_hasher import SHA256Hasher
from key_management.random_gen import SecureRandom

logger = logging.getLogger(__name__)

TOKEN_SIZE = 32  # bytes -> 64 hex characters


@dataclass(frozen=True)
class Session:
    user_id: str
    method: str  # "password" or "certificate"
    created_at: float
    expires_at: float


class AuthManager:
    """Coordinates user authentication and active session tokens."""

    def __init__(
        self,
        password_auth: Optional[PasswordAuthenticator] = None,
        cert_auth: Optional[CertificateAuthenticator] = None,
        rng: Optional[SecureRandom] = None,
        hasher: Optional[SHA256Hasher] = None,
        session_ttl: float = 900.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if session_ttl <= 0:
            raise ValueError("session_ttl must be positive")
        self.rng = rng or (password_auth.rng if password_auth else None) or SecureRandom()
        self.password_auth = password_auth or PasswordAuthenticator(rng=self.rng, clock=clock)
        self.cert_auth = cert_auth or CertificateAuthenticator(rng=self.rng, clock=clock)
        self.hasher = hasher or SHA256Hasher()
        self.session_ttl = session_ttl
        self._clock = clock
        self._sessions: dict[str, Session] = {}  # SHA-256(token) hex -> Session
        self._lock = threading.RLock()

    # -- registration --------------------------------------------------------

    def register_user(self, user_id: str, password: str) -> None:
        self.password_auth.register(user_id, password)

    def register_certificate(self, user_id: str, credential: Credential, replace: bool = False) -> None:
        self.cert_auth.register(user_id, credential, replace=replace)

    # -- sessions --------------------------------------------------------------

    def _token_key(self, token: str) -> str:
        return self.hasher.hexdigest(token.encode("utf-8"))

    def _issue_token(self, user_id: str, method: str) -> str:
        token = self.rng.random_bytes(TOKEN_SIZE).hex()
        now = self._clock()
        session = Session(user_id, method, now, now + self.session_ttl)
        with self._lock:
            self._purge_expired(now)
            self._sessions[self._token_key(token)] = session
        logger.info("issued %s session for user %r", method, user_id)
        return token

    def _purge_expired(self, now: float) -> None:
        expired = [k for k, s in self._sessions.items() if s.expires_at <= now]
        for k in expired:
            del self._sessions[k]

    # -- logins ----------------------------------------------------------------

    def login_with_password(self, user_id: str, password: str) -> Optional[str]:
        """Authenticate with password and return a session token if valid."""
        if not self.password_auth.authenticate(user_id, password):
            return None
        return self._issue_token(user_id, "password")

    def begin_certificate_login(self, user_id: str) -> bytes:
        """Step 1 of certificate login: issue a challenge bound to user_id."""
        return self.cert_auth.create_challenge(user_id)

    def login_with_certificate(self, user_id: str, challenge: bytes, signature: int) -> Optional[str]:
        """Step 2 of certificate login: verify the signed challenge and return a session token."""
        if not self.cert_auth.authenticate(user_id, (challenge, signature)):
            return None
        return self._issue_token(user_id, "certificate")

    # -- session management --------------------------------------------------

    def validate_session(self, token: str) -> Optional[str]:
        """Return user_id associated with token, or None if invalid/expired."""
        if not isinstance(token, str) or not token:
            return None
        key = self._token_key(token)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                return None
            if self._clock() >= session.expires_at:
                del self._sessions[key]
                return None
            return session.user_id

    def get_session(self, token: str) -> Optional[Session]:
        user_id = self.validate_session(token)
        if user_id is None:
            return None
        with self._lock:
            return self._sessions.get(self._token_key(token))

    def logout(self, token: str) -> None:
        """Invalidate an active session token."""
        if not isinstance(token, str):
            return
        with self._lock:
            session = self._sessions.pop(self._token_key(token), None)
        if session is not None:
            logger.info("logged out session for user %r", session.user_id)

    def logout_all(self, user_id: str) -> int:
        """Invalidate every session of user_id; return how many were removed."""
        with self._lock:
            keys = [k for k, s in self._sessions.items() if s.user_id == user_id]
            for k in keys:
                del self._sessions[k]
        return len(keys)

    def active_sessions(self, user_id: str) -> int:
        with self._lock:
            self._purge_expired(self._clock())
            return sum(1 for s in self._sessions.values() if s.user_id == user_id)

    def change_password(self, user_id: str, old_password: str, new_password: str) -> bool:
        """Change the password and revoke every existing session of the user."""
        if not self.password_auth.change_password(user_id, old_password, new_password):
            return False
        self.logout_all(user_id)
        return True
