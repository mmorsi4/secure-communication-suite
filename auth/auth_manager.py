from typing import Optional

from .cert_auth import CertificateAuthenticator
from .password_auth import PasswordAuthenticator


class AuthManager:
    """Coordinates user authentication and active session tokens."""

    def __init__(
        self,
        password_auth: Optional[PasswordAuthenticator] = None,
        cert_auth: Optional[CertificateAuthenticator] = None,
    ) -> None:
        self.password_auth = password_auth or PasswordAuthenticator()
        self.cert_auth = cert_auth or CertificateAuthenticator()
        self._sessions: dict[str, str] = {}

    def login_with_password(self, user_id: str, password: str) -> Optional[str]:
        """Authenticate with password and return a session token if valid."""
        # TODO: Verify credentials via self.password_auth and issue a random session token.
        raise NotImplementedError("AuthManager.login_with_password is not implemented yet.")

    def validate_session(self, token: str) -> Optional[str]:
        """Return user_id associated with token, or None if invalid/expired."""
        # TODO: Look up token in self._sessions and check expiration.
        raise NotImplementedError("AuthManager.validate_session is not implemented yet.")

    def logout(self, token: str) -> None:
        """Invalidate an active session token."""
        # TODO: Remove token from self._sessions.
        raise NotImplementedError("AuthManager.logout is not implemented yet.")
