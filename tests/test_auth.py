"""unit and integration tests for the authentication module (auth/).

runs offline: the test generator replaces the qrng-backed ``trng()`` with the os
csprng so the daily qrng quota is not consumed.
"""

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import unittest

from asymmetric.rsa_cipher import RSACipher
from auth.auth_manager import AuthManager
from auth.cert_auth import CertificateAuthenticator, challenge_message, sign_challenge
from auth.certificates import Certificate, CertificateAuthority, verify_certificate
from auth.password_auth import PasswordAuthenticator, PasswordPolicy, PasswordRecord
from hashing.sha256_hasher import SHA256Hasher
from key_management.random_gen import SecureRandom

class OfflineRandom(SecureRandom):
    """random generator with trng() mocked by the os csprng (no network, no api key)."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def trng(self, num_bytes: int) -> bytes:
        self.calls += 1
        return secrets.token_bytes(num_bytes)


class FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


RNG = OfflineRandom()
RSA = RSACipher(rng=RNG)
_KEYS = [RSA.generate_keypair(512) for _ in range(3)]
ALICE_KEYS, BOB_KEYS, MALLORY_KEYS = _KEYS


def make_password_auth(**kwargs) -> PasswordAuthenticator:
    return PasswordAuthenticator(rng=RNG, **kwargs)


# ---------------------------------------------------------------------------
# salted hmac-sha256
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# password-based authentication
# ---------------------------------------------------------------------------


class TestPasswordAuthenticator(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.auth = make_password_auth(clock=self.clock, max_failed_attempts=3, lockout_seconds=60)
        self.auth.register("alice", "correct horse battery")

    def test_correct_password(self):
        self.assertTrue(self.auth.authenticate("alice", "correct horse battery"))

    def test_wrong_password_and_unknown_user(self):
        self.assertFalse(self.auth.authenticate("alice", "correct horse batterY"))
        self.assertFalse(self.auth.authenticate("nobody", "correct horse battery"))
        self.assertFalse(self.auth.authenticate("alice", None))
        self.assertFalse(self.auth.authenticate(None, "correct horse battery"))

    def test_duplicate_registration_rejected(self):
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.auth.register("alice", "another good password")

    def test_password_policy(self):
        for bad in ("short", "        ", "my-name-is-bob!", "x" * 300):
            with self.subTest(password=bad), self.assertRaisesRegex(ValueError, "password must"):
                self.auth.register("bob", bad)
        with self.assertRaises(ValueError):
            self.auth.register("", "valid password 1")
        with self.assertRaises(TypeError):
            self.auth.register("bob", b"bytes password")
        relaxed = make_password_auth(policy=PasswordPolicy(min_length=4))
        relaxed.register("bob", "abcd")
        self.assertTrue(relaxed.authenticate("bob", "abcd"))

    def test_salted_hashes_are_unique_and_hide_password(self):
        self.auth.register("bob", "correct horse battery")
        records = self.auth.export_records()
        a, b = PasswordRecord.decode(records["alice"]), PasswordRecord.decode(records["bob"])
        self.assertEqual(len(a.salt), 16)
        self.assertNotEqual(a.salt, b.salt)
        self.assertNotEqual(a.password_hash, b.password_hash)
        self.assertNotIn("correct horse battery", json.dumps(records))
        self.assertTrue(records["alice"].startswith("hmac_sha256_salt$"))

    def test_record_matches_independent_hmac(self):
        record = PasswordRecord.decode(self.auth.export_records()["alice"])
        expected = hmac.new(b"correct horse battery", record.salt, "sha256").digest()
        self.assertEqual(record.password_hash, expected)

    def test_lockout_after_repeated_failures(self):
        for _ in range(3):
            self.assertFalse(self.auth.authenticate("alice", "wrong password!"))
        self.assertTrue(self.auth.is_locked("alice"))
        # even the right password is refused while locked.
        self.assertFalse(self.auth.authenticate("alice", "correct horse battery"))
        self.clock.advance(61)
        self.assertFalse(self.auth.is_locked("alice"))
        self.assertTrue(self.auth.authenticate("alice", "correct horse battery"))

    def test_success_resets_failure_counter(self):
        for _ in range(2):
            self.auth.authenticate("alice", "wrong password!")
        self.assertTrue(self.auth.authenticate("alice", "correct horse battery"))
        for _ in range(2):
            self.auth.authenticate("alice", "wrong password!")
        self.assertFalse(self.auth.is_locked("alice"))

    def test_unlock(self):
        for _ in range(3):
            self.auth.authenticate("alice", "wrong password!")
        self.auth.unlock("alice")
        self.assertTrue(self.auth.authenticate("alice", "correct horse battery"))

    def test_change_and_reset_password(self):
        self.assertFalse(self.auth.change_password("alice", "wrong password!", "brand new secret"))
        self.assertTrue(self.auth.change_password("alice", "correct horse battery", "brand new secret"))
        self.assertFalse(self.auth.authenticate("alice", "correct horse battery"))
        self.assertTrue(self.auth.authenticate("alice", "brand new secret"))
        self.auth.reset_password("alice", "admin chosen secret")
        self.assertTrue(self.auth.authenticate("alice", "admin chosen secret"))
        with self.assertRaisesRegex(KeyError, "not registered"):
            self.auth.reset_password("nobody", "admin chosen secret")

    def test_remove_user(self):
        self.auth.remove_user("alice")
        self.assertFalse(self.auth.is_registered("alice"))
        self.assertFalse(self.auth.authenticate("alice", "correct horse battery"))
        with self.assertRaisesRegex(KeyError, "not registered"):
            self.auth.remove_user("alice")

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "users.json")
            self.auth.save(path)
            restored = make_password_auth()
            restored.load(path)
        self.assertTrue(restored.authenticate("alice", "correct horse battery"))
        self.assertFalse(restored.authenticate("alice", "wrong password!"))

    def test_malformed_record(self):
        for bad in (
            "",
            "md5$00$00",
            "pbkdf2_sha256$1$00$00",
            "hmac_sha256_salt$00$00",
        ):
            with self.subTest(record=bad), self.assertRaises(ValueError):
                PasswordRecord.decode(bad)

    def test_unicode_normalization(self):
        self.auth.register("carol", "café au lait!")  # precomposed e-acute
        self.assertTrue(self.auth.authenticate("carol", "café au lait!"))  # e + combining accent

    def test_salt_comes_from_secure_random(self):
        rng = OfflineRandom()
        auth = PasswordAuthenticator(rng=rng)
        auth.register("erin", "random salt please")
        self.assertEqual(rng.calls, 1)


# ---------------------------------------------------------------------------
# certificates / ca
# ---------------------------------------------------------------------------


class TestCertificateAuthority(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.clock = FakeClock()
        cls.ca = CertificateAuthority("CSE461 Root CA", rsa_cipher=RSA, key_bits=1024, clock=cls.clock)

    def test_root_certificate_is_self_signed(self):
        root = self.ca.certificate
        self.assertTrue(root.is_ca)
        self.assertEqual(root.subject, root.issuer)
        verify_certificate(root, root.public_key, now=self.clock())

    def test_issue_and_verify(self):
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"], validity_seconds=3600)
        self.assertEqual(cert.subject, "alice")
        self.assertEqual(cert.issuer, "CSE461 Root CA")
        self.assertFalse(cert.is_ca)
        verify_certificate(cert, self.ca.public_key, expected_issuer=self.ca.name, now=self.clock())

    def test_tampering_breaks_signature(self):
        from dataclasses import replace

        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"])
        for forged in (
            replace(cert, subject="mallory"),
            replace(cert, public_key=MALLORY_KEYS["public_key"]),
            replace(cert, not_after=cert.not_after + 10**9),
            replace(cert, is_ca=True),
        ):
            with self.subTest(forged=forged), self.assertRaises(ValueError):
                verify_certificate(forged, self.ca.public_key, now=self.clock())

    def test_invalid_signature_types(self):
        from dataclasses import replace

        for signature in (True, "invalid"):
            with self.subTest(signature=signature), self.assertRaises(ValueError):
                verify_certificate(replace(self.ca.certificate, signature=signature), self.ca.public_key, now=self.clock())

    def test_validity_window(self):
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"], validity_seconds=100)
        with self.assertRaisesRegex(ValueError, "not yet valid"):
            verify_certificate(cert, self.ca.public_key, now=cert.not_before - 1)
        verify_certificate(cert, self.ca.public_key, now=cert.not_before)
        verify_certificate(cert, self.ca.public_key, now=cert.not_after)
        with self.assertRaisesRegex(ValueError, "expired"):
            verify_certificate(cert, self.ca.public_key, now=cert.not_after + 1)

    def test_revocation(self):
        cert = self.ca.issue_certificate("bob", BOB_KEYS["public_key"])
        self.ca.revoke(cert)
        self.assertIn(cert.serial, self.ca.revoked_serials)
        with self.assertRaisesRegex(ValueError, "revoked"):
            verify_certificate(cert, self.ca.public_key, now=self.clock(), revoked_serials=self.ca.revoked_serials)

    def test_rogue_ca_and_wrong_issuer(self):
        rogue = CertificateAuthority("CSE461 Root CA", keypair=MALLORY_KEYS, rsa_cipher=RSA, clock=self.clock)
        forged = rogue.issue_certificate("alice", MALLORY_KEYS["public_key"])
        with self.assertRaisesRegex(ValueError, "signature"):
            verify_certificate(forged, self.ca.public_key, expected_issuer=self.ca.name, now=self.clock())
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"])
        with self.assertRaises(ValueError):
            verify_certificate(cert, self.ca.public_key, expected_issuer="Other CA", now=self.clock())

    def test_serialization_roundtrip(self):
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"])
        restored = Certificate.from_json(cert.to_json())
        self.assertEqual(restored, cert)
        self.assertEqual(restored.fingerprint(), cert.fingerprint())
        verify_certificate(restored, self.ca.public_key, now=self.clock())
        with self.assertRaises(ValueError):
            Certificate.from_json('{"serial": 1}')
        with self.assertRaises(ValueError):
            Certificate.from_json("not json")

    def test_rejects_weak_keys(self):
        with self.assertRaises(ValueError):
            self.ca.issue_certificate("tiny", (3233, 17))
        with self.assertRaises(ValueError):
            self.ca.issue_certificate("", ALICE_KEYS["public_key"])


# ---------------------------------------------------------------------------
# certificate-based (challenge-response) authentication
# ---------------------------------------------------------------------------


class TestCertificateAuthenticatorRawKeys(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.auth = CertificateAuthenticator(rsa_cipher=RSA, clock=self.clock, challenge_ttl=30)
        self.auth.register("alice", ALICE_KEYS["public_key"])

    def respond(self, user_id: str, keys: dict, challenge: bytes) -> tuple[bytes, int]:
        return challenge, sign_challenge(user_id, challenge, keys["private_key"], RSA)

    def test_successful_challenge_response(self):
        challenge = self.auth.create_challenge("alice")
        self.assertEqual(len(challenge), 32)
        self.assertTrue(self.auth.authenticate("alice", self.respond("alice", ALICE_KEYS, challenge)))

    def test_challenge_signs_sha256_digest_directly(self):
        challenge = self.auth.create_challenge("alice")
        digest = SHA256Hasher().digest(challenge_message("alice", challenge))
        expected = RSA.sign(int.from_bytes(digest, "big"), ALICE_KEYS["private_key"])
        self.assertEqual(sign_challenge("alice", challenge, ALICE_KEYS["private_key"]), expected)
        self.assertTrue(self.auth.authenticate("alice", (challenge, expected)))

    def test_modulus_too_small(self):
        with self.assertRaises(ValueError):
            sign_challenge("alice", bytes(32), (3233, 2753))

    def test_invalid_signature_consumes_challenge(self):
        for signature in (True, "invalid"):
            with self.subTest(signature=signature):
                challenge = self.auth.create_challenge("alice")
                self.assertFalse(self.auth.authenticate("alice", (challenge, signature)))
                self.assertFalse(self.auth.authenticate("alice", self.respond("alice", ALICE_KEYS, challenge)))

    def test_unbound_challenge(self):
        challenge = self.auth.create_challenge()
        self.assertTrue(self.auth.authenticate("alice", self.respond("alice", ALICE_KEYS, challenge)))

    def test_challenges_are_unique(self):
        self.assertNotEqual(self.auth.create_challenge(), self.auth.create_challenge())

    def test_replay_is_rejected(self):
        response = self.respond("alice", ALICE_KEYS, self.auth.create_challenge("alice"))
        self.assertTrue(self.auth.authenticate("alice", response))
        self.assertFalse(self.auth.authenticate("alice", response))

    def test_expired_challenge(self):
        challenge = self.auth.create_challenge("alice")
        self.clock.advance(31)
        self.assertFalse(self.auth.authenticate("alice", self.respond("alice", ALICE_KEYS, challenge)))

    def test_challenge_not_issued_by_server(self):
        forged = secrets.token_bytes(32)
        self.assertFalse(self.auth.authenticate("alice", self.respond("alice", ALICE_KEYS, forged)))

    def test_wrong_private_key(self):
        challenge = self.auth.create_challenge("alice")
        self.assertFalse(self.auth.authenticate("alice", self.respond("alice", MALLORY_KEYS, challenge)))

    def test_failed_attempt_consumes_challenge(self):
        challenge = self.auth.create_challenge("alice")
        self.assertFalse(self.auth.authenticate("alice", self.respond("alice", MALLORY_KEYS, challenge)))
        self.assertFalse(self.auth.authenticate("alice", self.respond("alice", ALICE_KEYS, challenge)))

    def test_response_bound_to_user(self):
        self.auth.register("bob", BOB_KEYS["public_key"])
        # a challenge issued to alice cannot be spent by bob ...
        challenge = self.auth.create_challenge("alice")
        self.assertFalse(self.auth.authenticate("bob", self.respond("bob", BOB_KEYS, challenge)))
        # ... and alice's signature cannot be presented as bob's.
        challenge = self.auth.create_challenge()
        self.assertFalse(self.auth.authenticate("bob", self.respond("alice", ALICE_KEYS, challenge)))

    def test_signature_covers_context_and_user(self):
        challenge = bytes(range(32))
        # The protocol encodes the username length as two big-endian bytes.
        expected = b"CSE461-SecureSuite-ChallengeResponse-v1\x00\x05alice" + challenge
        self.assertEqual(challenge_message("alice", challenge), expected)
        self.assertNotEqual(challenge_message("alicf", challenge), expected)

        signature = sign_challenge("alice", challenge, ALICE_KEYS["private_key"], RSA)
        digest = int.from_bytes(hashlib.sha256(expected).digest(), "big")
        self.assertTrue(RSA.verify(digest, signature, ALICE_KEYS["public_key"]))

    def test_unknown_user_and_bad_input(self):
        challenge = self.auth.create_challenge()
        self.assertFalse(self.auth.authenticate("nobody", self.respond("nobody", BOB_KEYS, challenge)))
        self.assertFalse(self.auth.authenticate("alice", None))
        self.assertFalse(self.auth.authenticate("alice", (b"x",)))
        self.assertFalse(self.auth.authenticate("alice", ("str", 5)))

    def test_registration_rules(self):
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.auth.register("alice", BOB_KEYS["public_key"])
        self.auth.register("alice", BOB_KEYS["public_key"], replace=True)
        self.assertEqual(self.auth.get_public_key("alice"), BOB_KEYS["public_key"])
        with self.assertRaises(ValueError):
            self.auth.register("tiny", (3233, 17))
        cert_without_ca = Certificate(1, "x", "y", ALICE_KEYS["public_key"], 0, 1)
        with self.assertRaises(ValueError):
            self.auth.register("x", cert_without_ca)
        self.auth.unregister("alice")
        self.assertFalse(self.auth.is_registered("alice"))

    def test_pending_challenge_limit(self):
        auth = CertificateAuthenticator(rsa_cipher=RSA, clock=self.clock, max_pending_challenges=2)
        auth.create_challenge()
        auth.create_challenge()
        with self.assertRaises(RuntimeError):
            auth.create_challenge()
        self.clock.advance(auth.challenge_ttl + 1)
        auth.create_challenge()  # expired ones are purged


class TestCertificateAuthenticatorWithCA(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ca_clock = FakeClock()
        cls.ca = CertificateAuthority("CSE461 Root CA", rsa_cipher=RSA, key_bits=1024, clock=cls.ca_clock)

    def setUp(self) -> None:
        self.clock = FakeClock(self.ca_clock.now)
        self.auth = CertificateAuthenticator.trusting(self.ca, clock=self.clock)
        self.alice_cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"], validity_seconds=3600)
        self.auth.register("alice", self.alice_cert)

    def login(self, user_id: str, keys: dict) -> bool:
        challenge = self.auth.create_challenge(user_id)
        return self.auth.authenticate(user_id, (challenge, self.auth.sign_challenge(user_id, challenge, keys["private_key"])))

    def test_login_with_certificate(self):
        self.assertTrue(self.login("alice", ALICE_KEYS))
        self.assertEqual(self.auth.get_certificate("alice"), self.alice_cert)
        self.assertFalse(self.login("alice", MALLORY_KEYS))

    def test_raw_key_refused_when_ca_configured(self):
        with self.assertRaises(ValueError):
            self.auth.register("bob", BOB_KEYS["public_key"])

    def test_subject_must_match(self):
        with self.assertRaises(ValueError):
            self.auth.register("mallory", self.alice_cert)

    def test_ca_certificate_cannot_log_in(self):
        with self.assertRaises(ValueError):
            self.auth.register("CSE461 Root CA", self.ca.certificate)

    def test_rogue_ca_certificate_rejected(self):
        rogue = CertificateAuthority("CSE461 Root CA", keypair=MALLORY_KEYS, rsa_cipher=RSA, clock=self.ca_clock)
        with self.assertRaises(ValueError):
            self.auth.register("bob", rogue.issue_certificate("bob", MALLORY_KEYS["public_key"]))

    def test_expired_certificate(self):
        self.clock.advance(3601)
        self.assertFalse(self.login("alice", ALICE_KEYS))
        with self.assertRaises(ValueError):
            self.auth.register("alice", self.alice_cert, replace=True)

    def test_revoked_certificate(self):
        bob_cert = self.ca.issue_certificate("bob", BOB_KEYS["public_key"])
        self.auth.register("bob", bob_cert)
        self.assertTrue(self.login("bob", BOB_KEYS))
        self.auth.revoke_certificate(bob_cert.serial)
        self.assertFalse(self.login("bob", BOB_KEYS))
        with self.assertRaises(ValueError):
            self.auth.register("bob", bob_cert, replace=True)

    def test_certificate_renewal(self):
        renewed = self.ca.issue_certificate("alice", BOB_KEYS["public_key"])
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.auth.register("alice", renewed)
        self.auth.register("alice", renewed, replace=True)
        self.assertTrue(self.login("alice", BOB_KEYS))
        self.assertFalse(self.login("alice", ALICE_KEYS))


# ---------------------------------------------------------------------------
# authmanager (sessions)
# ---------------------------------------------------------------------------


class TestAuthManager(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.manager = AuthManager(
            password_auth=make_password_auth(clock=self.clock),
            cert_auth=CertificateAuthenticator(rsa_cipher=RSA, clock=self.clock),
            rng=RNG,
            session_ttl=600,
            clock=self.clock,
        )
        self.manager.register_user("alice", "correct horse battery")
        self.manager.register_certificate("alice", ALICE_KEYS["public_key"])

    def test_password_login_validate_logout(self):
        token = self.manager.login_with_password("alice", "correct horse battery")
        self.assertIsInstance(token, str)
        self.assertEqual(len(token), 64)
        self.assertEqual(self.manager.validate_session(token), "alice")
        self.assertEqual(self.manager.get_session(token).method, "password")
        self.manager.logout(token)
        self.assertIsNone(self.manager.validate_session(token))
        self.manager.logout(token)  # idempotent

    def test_bad_password_gives_no_token(self):
        self.assertIsNone(self.manager.login_with_password("alice", "wrong password!"))
        self.assertIsNone(self.manager.login_with_password("nobody", "correct horse battery"))

    def test_invalid_tokens(self):
        for token in ("", "deadbeef", "0" * 64, None, 123):
            self.assertIsNone(self.manager.validate_session(token))

    def test_session_expiry(self):
        token = self.manager.login_with_password("alice", "correct horse battery")
        self.clock.advance(599)
        self.assertEqual(self.manager.validate_session(token), "alice")
        self.clock.advance(1)
        self.assertIsNone(self.manager.validate_session(token))

    def test_tokens_unique_and_stored_hashed(self):
        t1 = self.manager.login_with_password("alice", "correct horse battery")
        t2 = self.manager.login_with_password("alice", "correct horse battery")
        self.assertNotEqual(t1, t2)
        self.assertEqual(self.manager.active_sessions("alice"), 2)
        for stored_key in self.manager._sessions:
            self.assertNotIn(stored_key, (t1, t2))
        self.assertIn(SHA256Hasher().hexdigest(t1.encode()), self.manager._sessions)

    def test_logout_all(self):
        tokens = [self.manager.login_with_password("alice", "correct horse battery") for _ in range(3)]
        self.assertEqual(self.manager.logout_all("alice"), 3)
        for token in tokens:
            self.assertIsNone(self.manager.validate_session(token))

    def test_change_password_revokes_sessions(self):
        token = self.manager.login_with_password("alice", "correct horse battery")
        self.assertFalse(self.manager.change_password("alice", "wrong password!", "a new long secret"))
        self.assertEqual(self.manager.validate_session(token), "alice")
        self.assertTrue(self.manager.change_password("alice", "correct horse battery", "a new long secret"))
        self.assertIsNone(self.manager.validate_session(token))
        self.assertIsNotNone(self.manager.login_with_password("alice", "a new long secret"))

    def test_certificate_login(self):
        challenge = self.manager.begin_certificate_login("alice")
        signature = sign_challenge("alice", challenge, ALICE_KEYS["private_key"], RSA)
        token = self.manager.login_with_certificate("alice", challenge, signature)
        self.assertEqual(self.manager.validate_session(token), "alice")
        self.assertEqual(self.manager.get_session(token).method, "certificate")
        self.assertIsNone(self.manager.login_with_certificate("alice", challenge, signature))  # replay

    def test_full_pki_flow(self):
        ca = CertificateAuthority("Suite CA", rsa_cipher=RSA, keypair=BOB_KEYS, clock=self.clock)
        manager = AuthManager(
            password_auth=make_password_auth(clock=self.clock),
            cert_auth=CertificateAuthenticator.trusting(ca, clock=self.clock),
            rng=RNG,
            clock=self.clock,
        )
        manager.register_certificate("alice", ca.issue_certificate("alice", ALICE_KEYS["public_key"]))
        challenge = manager.begin_certificate_login("alice")
        signature = sign_challenge("alice", challenge, ALICE_KEYS["private_key"], RSA)
        self.assertIsNotNone(manager.login_with_certificate("alice", challenge, signature))


if __name__ == "__main__":
    unittest.main(verbosity=2)
