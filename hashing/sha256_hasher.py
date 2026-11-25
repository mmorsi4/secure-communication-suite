from interfaces import HashFunction


class SHA256Hasher(HashFunction):
    """Computes and verifies SHA-256 digests and HMACs."""

    def digest(self, data: bytes) -> bytes:
        """Return the raw SHA-256 digest of data."""
        # TODO: Compute and return hashlib.sha256(data).digest().
        raise NotImplementedError("SHA256Hasher.digest is not implemented yet.")

    def hexdigest(self, data: bytes) -> str:
        """Return the hexadecimal SHA-256 digest of data."""
        # TODO: Compute and return hashlib.sha256(data).hexdigest().
        raise NotImplementedError("SHA256Hasher.hexdigest is not implemented yet.")

    def verify(self, data: bytes, expected_digest: bytes) -> bool:
        """Verify data against expected_digest in constant time."""
        # TODO: Compare self.digest(data) and expected_digest using hmac.compare_digest.
        raise NotImplementedError("SHA256Hasher.verify is not implemented yet.")

    def hmac_sign(self, data: bytes, key: bytes) -> bytes:
        """Compute an HMAC-SHA256 tag for data using key."""
        # TODO: Compute and return hmac.new(key, data, hashlib.sha256).digest().
        raise NotImplementedError("SHA256Hasher.hmac_sign is not implemented yet.")

    def hmac_verify(self, data: bytes, key: bytes, expected_tag: bytes) -> bool:
        """Verify an HMAC-SHA256 tag in constant time."""
        # TODO: Verify HMAC-SHA256 tag using hmac.compare_digest.
        raise NotImplementedError("SHA256Hasher.hmac_verify is not implemented yet.")
