from interfaces import HashFunction


class MD5Hasher(HashFunction):
    """Computes and verifies MD5 digests (educational / legacy option per spec)."""

    def digest(self, data: bytes) -> bytes:
        """Return the raw MD5 digest of data."""
        # TODO: Compute and return hashlib.md5(data).digest().
        raise NotImplementedError("MD5Hasher.digest is not implemented yet.")

    def hexdigest(self, data: bytes) -> str:
        """Return the hexadecimal MD5 digest of data."""
        # TODO: Compute and return hashlib.md5(data).hexdigest().
        raise NotImplementedError("MD5Hasher.hexdigest is not implemented yet.")

    def verify(self, data: bytes, expected_digest: bytes) -> bool:
        """Verify data against expected_digest in constant time."""
        # TODO: Compare self.digest(data) and expected_digest using hmac.compare_digest.
        raise NotImplementedError("MD5Hasher.verify is not implemented yet.")
