"""A minimal X.509-like public-key infrastructure built on the project's RSA and SHA-256.

A ``Certificate`` binds a subject name (user_id) to an RSA public key for a
validity period. A ``CertificateAuthority`` (CA) vouches for that binding by
signing the certificate's canonical "to-be-signed" bytes with its private key
(SHA-256 + PKCS#1 v1.5, see ``auth.signatures``). Anyone holding the CA's
public key can then check that a presented certificate is:

* signed by the trusted CA (integrity and authenticity of the binding),
* issued by the expected CA name,
* inside its validity window (not_before <= now <= not_after),
* not revoked (serial number not on the CA's revocation list).
"""

import json
import time
from dataclasses import dataclass, replace
from typing import Callable, Iterable, Optional

from asymmetric.rsa_cipher import RSACipher
from auth.exceptions import CertificateError
from auth.signatures import sign_bytes, verify_bytes
from hashing.sha256_hasher import SHA256Hasher
from key_management.random_gen import SecureRandom

MIN_RSA_BITS = 512
DEFAULT_VALIDITY_SECONDS = 365 * 24 * 3600


@dataclass(frozen=True)
class Certificate:
    """A signed binding between a subject name and an RSA public key (n, e)."""

    serial: int
    subject: str
    issuer: str
    public_key: tuple[int, int]
    not_before: int
    not_after: int
    is_ca: bool = False
    signature: int = 0

    def tbs_bytes(self) -> bytes:
        """Canonical "to-be-signed" encoding: every field except the signature."""
        n, e = self.public_key
        body = {
            "version": 1,
            "serial": self.serial,
            "subject": self.subject,
            "issuer": self.issuer,
            "public_key": {"n": format(n, "x"), "e": e},
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_ca": self.is_ca,
            "signature_algorithm": "sha256WithRSAEncryption",
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def fingerprint(self, hasher: Optional[SHA256Hasher] = None) -> str:
        """SHA-256 fingerprint of the full certificate (contents + signature)."""
        hasher = hasher or SHA256Hasher()
        sig = self.signature.to_bytes(max(1, (self.signature.bit_length() + 7) // 8), "big")
        return hasher.hexdigest(self.tbs_bytes() + sig)

    def is_valid_at(self, timestamp: float) -> bool:
        return self.not_before <= timestamp <= self.not_after

    def to_dict(self) -> dict:
        n, e = self.public_key
        return {
            "serial": self.serial,
            "subject": self.subject,
            "issuer": self.issuer,
            "public_key": {"n": format(n, "x"), "e": e},
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_ca": self.is_ca,
            "signature": format(self.signature, "x"),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Certificate":
        try:
            return cls(
                serial=int(data["serial"]),
                subject=str(data["subject"]),
                issuer=str(data["issuer"]),
                public_key=(int(data["public_key"]["n"], 16), int(data["public_key"]["e"])),
                not_before=int(data["not_before"]),
                not_after=int(data["not_after"]),
                is_ca=bool(data.get("is_ca", False)),
                signature=int(data["signature"], 16),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise CertificateError("malformed certificate") from exc

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Certificate":
        try:
            return cls.from_dict(json.loads(text))
        except json.JSONDecodeError as exc:
            raise CertificateError("malformed certificate") from exc


def validate_public_key(public_key: tuple[int, int], min_bits: int = MIN_RSA_BITS) -> None:
    """Reject public keys that are malformed or too small to carry a SHA-256 signature."""
    try:
        n, e = public_key
    except (TypeError, ValueError) as exc:
        raise CertificateError("public key must be a (n, e) tuple") from exc
    if not isinstance(n, int) or not isinstance(e, int):
        raise CertificateError("public key components must be integers")
    if n.bit_length() < min_bits:
        raise CertificateError(f"RSA modulus must be at least {min_bits} bits")
    if n % 2 == 0 or e < 3 or e % 2 == 0 or e >= n:
        raise CertificateError("invalid RSA public key")


def verify_certificate(
    cert: Certificate,
    issuer_public_key: tuple[int, int],
    *,
    expected_issuer: Optional[str] = None,
    now: Optional[float] = None,
    revoked_serials: Iterable[int] = (),
    rsa: Optional[RSACipher] = None,
    hasher: Optional[SHA256Hasher] = None,
) -> None:
    """Raise ``CertificateError`` explaining why `cert` is not acceptable; return None if it is."""
    validate_public_key(cert.public_key)
    if expected_issuer is not None and cert.issuer != expected_issuer:
        raise CertificateError(f"certificate issued by {cert.issuer!r}, expected {expected_issuer!r}")
    if not verify_bytes(cert.tbs_bytes(), cert.signature, issuer_public_key, rsa, hasher):
        raise CertificateError("certificate signature is invalid")
    now = time.time() if now is None else now
    if now < cert.not_before:
        raise CertificateError("certificate is not yet valid")
    if now > cert.not_after:
        raise CertificateError("certificate has expired")
    if cert.serial in set(revoked_serials):
        raise CertificateError("certificate has been revoked")


class CertificateAuthority:
    """Issues, verifies and revokes certificates with its own RSA keypair."""

    def __init__(
        self,
        name: str,
        keypair: Optional[dict] = None,
        rsa_cipher: Optional[RSACipher] = None,
        rng: Optional[SecureRandom] = None,
        hasher: Optional[SHA256Hasher] = None,
        key_bits: int = 2048,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not name:
            raise ValueError("CA name must not be empty")
        self.name = name
        self.rng = rng or (rsa_cipher.rng if rsa_cipher else SecureRandom())
        self.rsa = rsa_cipher or RSACipher(rng=self.rng)
        self.hasher = hasher or SHA256Hasher()
        self._clock = clock
        keypair = keypair or self.rsa.generate_keypair(key_bits)
        self.public_key: tuple[int, int] = tuple(keypair["public_key"])
        self._private_key: tuple[int, ...] = tuple(keypair["private_key"])
        self._revoked: set[int] = set()
        validate_public_key(self.public_key)
        # Self-signed root certificate: the trust anchor distributed to verifiers.
        self.certificate = self._sign(
            subject=name, public_key=self.public_key,
            validity_seconds=10 * DEFAULT_VALIDITY_SECONDS, is_ca=True,
        )

    def _new_serial(self) -> int:
        return int.from_bytes(self.rng.random_bytes(8), "big") | 1  # non-zero 64-bit serial

    def _sign(self, subject: str, public_key: tuple[int, int], validity_seconds: int, is_ca: bool) -> Certificate:
        now = int(self._clock())
        unsigned = Certificate(
            serial=self._new_serial(),
            subject=subject,
            issuer=self.name,
            public_key=tuple(public_key),
            not_before=now,
            not_after=now + int(validity_seconds),
            is_ca=is_ca,
        )
        signature = sign_bytes(unsigned.tbs_bytes(), self._private_key, self.rsa, self.hasher)
        return replace(unsigned, signature=signature)

    def issue_certificate(
        self,
        subject: str,
        public_key: tuple[int, int],
        validity_seconds: int = DEFAULT_VALIDITY_SECONDS,
    ) -> Certificate:
        """Sign a certificate binding `subject` to `public_key`."""
        if not isinstance(subject, str) or not subject.strip():
            raise ValueError("subject must be a non-empty string")
        if validity_seconds <= 0:
            raise ValueError("validity_seconds must be positive")
        validate_public_key(public_key)
        return self._sign(subject, public_key, validity_seconds, is_ca=False)

    def verify_certificate(self, cert: Certificate, now: Optional[float] = None) -> bool:
        try:
            verify_certificate(
                cert, self.public_key, expected_issuer=self.name,
                now=self._clock() if now is None else now,
                revoked_serials=self._revoked, rsa=self.rsa, hasher=self.hasher,
            )
        except CertificateError:
            return False
        return True

    def revoke(self, cert_or_serial) -> None:
        serial = cert_or_serial.serial if isinstance(cert_or_serial, Certificate) else int(cert_or_serial)
        self._revoked.add(serial)

    @property
    def revoked_serials(self) -> frozenset[int]:
        """Certificate revocation list (CRL) to publish to verifiers."""
        return frozenset(self._revoked)
