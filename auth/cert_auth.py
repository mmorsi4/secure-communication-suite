"""Certificate-based authentication using RSA challenge-response.

Registration: a user presents a ``Certificate`` issued by the trusted CA (or,
when no CA is configured, a raw RSA public key that is pinned on first use).
The certificate's CA signature, issuer, validity period, revocation status and
subject (must equal the user_id) are all checked before it is accepted.

Login (proof of possession of the private key, which never leaves the client):

1. server: ``challenge = create_challenge(user_id)``  -> 32 random bytes
2. client: ``signature = sign_challenge(user_id, challenge, private_key)``
3. server: ``authenticate(user_id, (challenge, signature))``

The signed message is ``CONTEXT || len(user_id) || user_id || challenge``,
hashed with SHA-256 and PKCS#1 v1.5 encoded before RSA signing. Challenges are
single-use and expire after ``challenge_ttl`` seconds, so a captured response
cannot be replayed, and binding the user_id stops a response for one account
from being used for another.
"""

import logging
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional, Union

from asymmetric.rsa_cipher import RSACipher
from auth.certificates import Certificate, validate_public_key, verify_certificate
from auth.exceptions import CertificateError, UnknownUserError, UserExistsError
from auth.signatures import sign_bytes, verify_bytes
from hashing.sha256_hasher import SHA256Hasher
from interfaces import Authenticator
from key_management.random_gen import SecureRandom

logger = logging.getLogger(__name__)

CHALLENGE_SIZE = 32
CHALLENGE_CONTEXT = b"CSE461-SecureSuite-ChallengeResponse-v1"

Credential = Union[Certificate, tuple[int, int]]


def challenge_message(user_id: str, challenge: bytes) -> bytes:
    """Build the exact byte string a client signs to answer a challenge."""
    uid = user_id.encode("utf-8")
    return CHALLENGE_CONTEXT + struct.pack(">H", len(uid)) + uid + challenge


def sign_challenge(
    user_id: str,
    challenge: bytes,
    private_key: tuple[int, ...],
    rsa: Optional[RSACipher] = None,
    hasher: Optional[SHA256Hasher] = None,
) -> int:
    """Client side: prove possession of the private key by signing the challenge."""
    return sign_bytes(challenge_message(user_id, challenge), private_key, rsa, hasher)


@dataclass(frozen=True)
class _PendingChallenge:
    user_id: Optional[str]
    expires_at: float


class CertificateAuthenticator(Authenticator):
    """Authenticates peers using certificates/public keys and challenge-response signatures."""

    def __init__(
        self,
        rsa_cipher: Optional[RSACipher] = None,
        hasher: Optional[SHA256Hasher] = None,
        rng: Optional[SecureRandom] = None,
        ca_public_key: Optional[tuple[int, int]] = None,
        ca_name: Optional[str] = None,
        challenge_ttl: float = 60.0,
        max_pending_challenges: int = 10_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.rng = rng or (rsa_cipher.rng if rsa_cipher else SecureRandom())
        self.rsa_cipher = rsa_cipher or RSACipher(rng=self.rng)
        self.hasher = hasher or SHA256Hasher()
        self.ca_public_key = tuple(ca_public_key) if ca_public_key else None
        self.ca_name = ca_name
        self.challenge_ttl = challenge_ttl
        self.max_pending_challenges = max_pending_challenges
        self._clock = clock
        self._public_keys: dict[str, tuple[int, int]] = {}
        self._certificates: dict[str, Certificate] = {}
        self._revoked_serials: set[int] = set()
        self._pending: dict[bytes, _PendingChallenge] = {}
        self._lock = threading.RLock()

    @classmethod
    def trusting(cls, ca, **kwargs) -> "CertificateAuthenticator":
        """Build an authenticator that trusts the given ``CertificateAuthority``."""
        kwargs.setdefault("rsa_cipher", ca.rsa)
        kwargs.setdefault("hasher", ca.hasher)
        auth = cls(ca_public_key=ca.public_key, ca_name=ca.name, **kwargs)
        auth.update_revocation_list(ca.revoked_serials)
        return auth

    # -- registration ----------------------------------------------------------

    def register(self, user_id: str, public_key: Credential, replace: bool = False) -> None:
        """Register a peer's CA-signed certificate (or raw public key when no CA is configured)."""
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id must be a non-empty string")

        if isinstance(public_key, Certificate):
            cert = public_key
            if self.ca_public_key is None:
                raise CertificateError("no trusted CA configured; cannot validate certificates")
            if cert.is_ca:
                raise CertificateError("a CA certificate cannot be used for user authentication")
            if cert.subject != user_id:
                raise CertificateError(f"certificate subject {cert.subject!r} does not match {user_id!r}")
            with self._lock:
                revoked = set(self._revoked_serials)
            verify_certificate(
                cert, self.ca_public_key, expected_issuer=self.ca_name, now=self._clock(),
                revoked_serials=revoked, rsa=self.rsa_cipher, hasher=self.hasher,
            )
            key = cert.public_key
        else:
            if self.ca_public_key is not None:
                raise CertificateError("a trusted CA is configured; register with a CA-issued certificate")
            validate_public_key(public_key)
            cert = None
            key = tuple(public_key)

        with self._lock:
            if user_id in self._public_keys and not replace:
                raise UserExistsError(f"user {user_id!r} is already registered")
            self._public_keys[user_id] = key
            if cert is not None:
                self._certificates[user_id] = cert
            else:
                self._certificates.pop(user_id, None)
        logger.info("registered %s for user %r", "certificate" if cert else "public key", user_id)

    def unregister(self, user_id: str) -> None:
        with self._lock:
            if self._public_keys.pop(user_id, None) is None:
                raise UnknownUserError(f"user {user_id!r} is not registered")
            self._certificates.pop(user_id, None)

    def is_registered(self, user_id: str) -> bool:
        with self._lock:
            return user_id in self._public_keys

    def get_certificate(self, user_id: str) -> Optional[Certificate]:
        with self._lock:
            return self._certificates.get(user_id)

    def get_public_key(self, user_id: str) -> Optional[tuple[int, int]]:
        with self._lock:
            return self._public_keys.get(user_id)

    # -- revocation ------------------------------------------------------------

    def revoke_certificate(self, serial: int) -> None:
        with self._lock:
            self._revoked_serials.add(int(serial))

    def update_revocation_list(self, serials) -> None:
        with self._lock:
            self._revoked_serials.update(int(s) for s in serials)

    # -- challenge-response ------------------------------------------------------

    def _purge_expired(self, now: float) -> None:
        expired = [c for c, p in self._pending.items() if p.expires_at < now]
        for c in expired:
            del self._pending[c]

    def create_challenge(self, user_id: Optional[str] = None) -> bytes:
        """Generate a random single-use challenge nonce, optionally bound to user_id."""
        challenge = self.rng.random_bytes(CHALLENGE_SIZE)
        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            if len(self._pending) >= self.max_pending_challenges:
                raise RuntimeError("too many outstanding challenges")
            self._pending[challenge] = _PendingChallenge(user_id, now + self.challenge_ttl)
        return challenge

    def sign_challenge(self, user_id: str, challenge: bytes, private_key: tuple[int, ...]) -> int:
        """Client-side helper using this authenticator's RSA and hash instances."""
        return sign_challenge(user_id, challenge, private_key, self.rsa_cipher, self.hasher)

    def authenticate(self, user_id: str, challenge_and_signature: tuple[bytes, int]) -> bool:
        """Verify the peer's signature over the challenge using their registered public key."""
        try:
            challenge, signature = challenge_and_signature
        except (TypeError, ValueError):
            return False
        if not isinstance(user_id, str) or not isinstance(challenge, (bytes, bytearray)):
            return False
        challenge = bytes(challenge)

        with self._lock:
            now = self._clock()
            # Single use: the challenge is consumed whatever the outcome.
            pending = self._pending.pop(challenge, None)
            public_key = self._public_keys.get(user_id)
            cert = self._certificates.get(user_id)
            revoked = cert is not None and cert.serial in self._revoked_serials

        if pending is None or pending.expires_at < now:
            logger.info("rejected unknown, reused or expired challenge for %r", user_id)
            return False
        if pending.user_id is not None and pending.user_id != user_id:
            logger.info("challenge issued for %r was answered for %r", pending.user_id, user_id)
            return False
        if public_key is None:
            logger.info("certificate login for unknown user")
            return False
        if cert is not None and (revoked or not cert.is_valid_at(now)):
            logger.warning("certificate for %r is expired or revoked", user_id)
            return False

        ok = verify_bytes(
            challenge_message(user_id, challenge), signature, public_key, self.rsa_cipher, self.hasher
        )
        logger.info("%s certificate login for user %r", "successful" if ok else "failed", user_id)
        return ok
