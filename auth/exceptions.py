"""Exceptions raised by the authentication module."""


class AuthError(Exception):
    """Base class for every authentication-module error."""


class UserExistsError(AuthError):
    """Raised when registering a user_id that is already registered."""


class UnknownUserError(AuthError):
    """Raised when an operation targets a user_id that is not registered."""


class WeakPasswordError(AuthError, ValueError):
    """Raised when a password does not satisfy the password policy."""


class CertificateError(AuthError):
    """Raised when a certificate is malformed, expired, revoked or wrongly signed."""
