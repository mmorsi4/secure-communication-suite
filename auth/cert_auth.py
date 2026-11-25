from typing import Optional

from asymmetric.rsa_cipher import RSACipher
from interfaces import Authenticator


class CertificateAuthenticator(Authenticator):
    """Authenticates peers using public keys and challenge-response signatures."""

    def __init__(self, rsa_cipher: Optional[RSACipher] = None) -> None:
        self.rsa_cipher = rsa_cipher or RSACipher()
        self._public_keys: dict[str, tuple[int, int]] = {}

    def register(self, user_id: str, public_key: tuple[int, int]) -> None:
        """Register a peer's public key."""
        # TODO: Store the peer's public key in self._public_keys.
        raise NotImplementedError("CertificateAuthenticator.register is not implemented yet.")

    def create_challenge(self) -> bytes:
        """Generate a random challenge nonce for peer verification."""
        # TODO: Generate a random nonce using SecureRandom.
        raise NotImplementedError("CertificateAuthenticator.create_challenge is not implemented yet.")

    def authenticate(self, user_id: str, challenge_and_signature: tuple[bytes, int]) -> bool:
        """Verify the peer's signature over the challenge using their registered public key."""
        # TODO: Hash the challenge and verify the signature using self.rsa_cipher.verify.
        raise NotImplementedError("CertificateAuthenticator.authenticate is not implemented yet.")
