"""Unit and integration tests for the authentication module (auth/).

Runs offline: ``OfflineRandom`` replaces the QRNG-backed ``trng()`` with the OS
CSPRNG so the daily QRNG quota is not consumed.
"""

import hashlib
import json
import logging
import os
import secrets
import tempfile
import unittest

from asymmetric.rsa_cipher import RSACipher
from auth import kdf
from auth.auth_manager import AuthManager
from auth.cert_auth import CertificateAuthenticator, challenge_message, sign_challenge
from auth.certificates import Certificate, CertificateAuthority, verify_certificate
from auth.exceptions import CertificateError, UnknownUserError, UserExistsError, WeakPasswordError
from auth.password_auth import PasswordAuthenticator, PasswordPolicy, PasswordRecord
from auth.signatures import emsa_pkcs1_v15_encode, sign_bytes, verify_bytes
from hashing.sha256_hasher import SHA256Hasher
from key_management.random_gen import SecureRandom

FAST_ITERATIONS = 1_000


def setUpModule() -> None:
    logging.disable(logging.CRITICAL)  # expected lockout/revocation warnings are noise here


def tearDownModule() -> None:
    logging.disable(logging.NOTSET)


class OfflineRandom(SecureRandom):
    """SecureRandom with trng() mocked by the OS CSPRNG (no network, no API key)."""

    def __init__(self) -> None:  # skip the API-key check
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
    kwargs.setdefault("iterations", FAST_ITERATIONS)
    return PasswordAuthenticator(rng=RNG, **kwargs)


# ---------------------------------------------------------------------------
# PBKDF2
# ---------------------------------------------------------------------------


class TestPBKDF2(unittest.TestCase):
    CASES = [
        (b"password", b"salt", 1, 32),
        (b"password", b"salt", 2, 32),
        (b"passwd", b"salt", 1, 64),  # RFC 7914 section 11 parameters
        (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 50, 40),
        (b"k" * 100, b"long-key-is-hashed-first", 3, 20),
        (b"", b"empty-password", 2, 32),
        (b"pass\x00word", b"sa\x00lt", 10, 16),
    ]

    def test_builtin_matches_hashlib(self):
        for password, salt, iterations, dklen in self.CASES:
            with self.subTest(password=password, iterations=iterations, dklen=dklen):
                expected = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen)
                self.assertEqual(kdf.pbkdf2_hmac_sha256(password, salt, iterations, dklen, "builtin"), expected)
                self.assertEqual(kdf.pbkdf2_hmac_sha256(password, salt, iterations, dklen, "hashlib"), expected)

    def test_rfc7914_vector(self):
        expected = bytes.fromhex(
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        )
        self.assertEqual(kdf.pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64, "builtin"), expected)

    def test_precomputed_hmac_matches_project_hmac(self):
        hasher = SHA256Hasher()
        for key in (b"", b"key", b"x" * 64, b"y" * 65):
            for data in (b"", b"abc", b"z" * 200):
                self.assertEqual(kdf._HMACSHA256(key).mac(data), hasher.hmac_sign(data, key))

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            kdf.pbkdf2_hmac_sha256(b"p", b"s", 0)
        with self.assertRaises(ValueError):
            kdf.pbkdf2_hmac_sha256(b"p", b"s", 1, 0)
        with self.assertRaises(ValueError):
            kdf.pbkdf2_hmac_sha256(b"p", b"s", 1, backend="nope")
        with self.assertRaises(TypeError):
            kdf.pbkdf2_hmac_sha256("p", b"s", 1)


# ---------------------------------------------------------------------------
# Password-based authentication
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
        with self.assertRaises(UserExistsError):
            self.auth.register("alice", "another good password")

    def test_password_policy(self):
        for bad in ("short", "        ", "my-name-is-bob!", "x" * 300):
            with self.subTest(password=bad), self.assertRaises(WeakPasswordError):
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
        self.assertTrue(records["alice"].startswith(f"pbkdf2_sha256${FAST_ITERATIONS}$"))

    def test_record_matches_independent_pbkdf2(self):
        record = PasswordRecord.decode(self.auth.export_records()["alice"])
        expected = hashlib.pbkdf2_hmac("sha256", b"correct horse battery", record.salt, record.iterations, 32)
        self.assertEqual(record.password_hash, expected)

    def test_lockout_after_repeated_failures(self):
        for _ in range(3):
            self.assertFalse(self.auth.authenticate("alice", "wrong password!"))
        self.assertTrue(self.auth.is_locked("alice"))
        # Even the right password is refused while locked.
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
        with self.assertRaises(UnknownUserError):
            self.auth.reset_password("nobody", "admin chosen secret")

    def test_remove_user(self):
        self.auth.remove_user("alice")
        self.assertFalse(self.auth.is_registered("alice"))
        self.assertFalse(self.auth.authenticate("alice", "correct horse battery"))
        with self.assertRaises(UnknownUserError):
            self.auth.remove_user("alice")

    def test_rehash_on_login_when_iterations_increase(self):
        stronger = make_password_auth(iterations=FAST_ITERATIONS * 2)
        stronger.import_records(self.auth.export_records())
        self.assertTrue(stronger.authenticate("alice", "correct horse battery"))
        upgraded = PasswordRecord.decode(stronger.export_records()["alice"])
        self.assertEqual(upgraded.iterations, FAST_ITERATIONS * 2)
        self.assertTrue(stronger.authenticate("alice", "correct horse battery"))

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "users.json")
            self.auth.save(path)
            restored = make_password_auth()
            restored.load(path)
        self.assertTrue(restored.authenticate("alice", "correct horse battery"))
        self.assertFalse(restored.authenticate("alice", "wrong password!"))

    def test_malformed_record(self):
        for bad in ("", "md5$1$00$00", "pbkdf2_sha256$x$00$00", "pbkdf2_sha256$0$00$00"):
            with self.subTest(record=bad), self.assertRaises(ValueError):
                PasswordRecord.decode(bad)

    def test_unicode_normalization(self):
        self.auth.register("carol", "café au lait!")  # precomposed e-acute
        self.assertTrue(self.auth.authenticate("carol", "café au lait!"))  # e + combining accent

    def test_builtin_backend_end_to_end(self):
        auth = make_password_auth(iterations=50, backend="builtin")
        auth.register("dave", "from scratch sha")
        self.assertTrue(auth.authenticate("dave", "from scratch sha"))
        self.assertFalse(auth.authenticate("dave", "from scratch shA"))
        # Records are interchangeable between engines.
        other = make_password_auth(iterations=50, backend="hashlib")
        other.import_records(auth.export_records())
        self.assertTrue(other.authenticate("dave", "from scratch sha"))

    def test_salt_comes_from_secure_random(self):
        rng = OfflineRandom()
        auth = PasswordAuthenticator(rng=rng, iterations=FAST_ITERATIONS)
        auth.register("erin", "random salt please")
        self.assertEqual(rng.calls, 1)


# ---------------------------------------------------------------------------
# RSA signatures
# ---------------------------------------------------------------------------


class TestSignatures(unittest.TestCase):
    def test_sign_and_verify(self):
        msg = b"integrity and authenticity"
        sig = sign_bytes(msg, ALICE_KEYS["private_key"], RSA)
        self.assertTrue(verify_bytes(msg, sig, ALICE_KEYS["public_key"], RSA))
        self.assertFalse(verify_bytes(msg + b"!", sig, ALICE_KEYS["public_key"], RSA))
        self.assertFalse(verify_bytes(msg, sig, BOB_KEYS["public_key"], RSA))
        self.assertFalse(verify_bytes(msg, sig + 1, ALICE_KEYS["public_key"], RSA))
        self.assertFalse(verify_bytes(msg, "not an int", ALICE_KEYS["public_key"], RSA))

    def test_encoding_structure(self):
        n = ALICE_KEYS["public_key"][0]
        k = (n.bit_length() + 7) // 8
        em = emsa_pkcs1_v15_encode(b"abc", k).to_bytes(k, "big")
        self.assertTrue(em.startswith(b"\x00\x01\xff"))
        self.assertTrue(em.endswith(SHA256Hasher().digest(b"abc")))
        self.assertLess(int.from_bytes(em, "big"), n)

    def test_modulus_too_small(self):
        with self.assertRaises(ValueError):
            emsa_pkcs1_v15_encode(b"abc", 40)


# ---------------------------------------------------------------------------
# Certificates / CA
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
        self.assertTrue(self.ca.verify_certificate(cert))

    def test_tampering_breaks_signature(self):
        from dataclasses import replace

        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"])
        for forged in (
            replace(cert, subject="mallory"),
            replace(cert, public_key=MALLORY_KEYS["public_key"]),
            replace(cert, not_after=cert.not_after + 10**9),
            replace(cert, is_ca=True),
        ):
            with self.subTest(forged=forged), self.assertRaises(CertificateError):
                verify_certificate(forged, self.ca.public_key, now=self.clock())

    def test_validity_window(self):
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"], validity_seconds=100)
        self.assertFalse(self.ca.verify_certificate(cert, now=cert.not_before - 1))
        self.assertTrue(self.ca.verify_certificate(cert, now=cert.not_after))
        self.assertFalse(self.ca.verify_certificate(cert, now=cert.not_after + 1))

    def test_revocation(self):
        cert = self.ca.issue_certificate("bob", BOB_KEYS["public_key"])
        self.ca.revoke(cert)
        self.assertIn(cert.serial, self.ca.revoked_serials)
        self.assertFalse(self.ca.verify_certificate(cert))

    def test_rogue_ca_and_wrong_issuer(self):
        rogue = CertificateAuthority("CSE461 Root CA", keypair=MALLORY_KEYS, rsa_cipher=RSA, clock=self.clock)
        forged = rogue.issue_certificate("alice", MALLORY_KEYS["public_key"])
        self.assertFalse(self.ca.verify_certificate(forged))
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"])
        with self.assertRaises(CertificateError):
            verify_certificate(cert, self.ca.public_key, expected_issuer="Other CA", now=self.clock())

    def test_serialization_roundtrip(self):
        cert = self.ca.issue_certificate("alice", ALICE_KEYS["public_key"])
        restored = Certificate.from_json(cert.to_json())
        self.assertEqual(restored, cert)
        self.assertEqual(restored.fingerprint(), cert.fingerprint())
        self.assertTrue(self.ca.verify_certificate(restored))
        with self.assertRaises(CertificateError):
            Certificate.from_json('{"serial": 1}')
        with self.assertRaises(CertificateError):
            Certificate.from_json("not json")

    def test_rejects_weak_keys(self):
        with self.assertRaises(CertificateError):
            self.ca.issue_certificate("tiny", (3233, 17))
        with self.assertRaises(ValueError):
            self.ca.issue_certificate("", ALICE_KEYS["public_key"])


# ---------------------------------------------------------------------------
# Certificate-based (challenge-response) authentication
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
        # A challenge issued to alice cannot be spent by bob ...
        challenge = self.auth.create_challenge("alice")
        self.assertFalse(self.auth.authenticate("bob", self.respond("bob", BOB_KEYS, challenge)))
        # ... and alice's signature cannot be presented as bob's.
        challenge = self.auth.create_challenge()
        self.assertFalse(self.auth.authenticate("bob", self.respond("alice", ALICE_KEYS, challenge)))

    def test_signature_covers_context_and_user(self):
        msg = challenge_message("alice", b"\x01" * 32)
        self.assertIn(b"alice", msg)
        self.assertNotEqual(msg, challenge_message("alicf", b"\x01" * 32))

    def test_unknown_user_and_bad_input(self):
        challenge = self.auth.create_challenge()
        self.assertFalse(self.auth.authenticate("nobody", self.respond("nobody", BOB_KEYS, challenge)))
        self.assertFalse(self.auth.authenticate("alice", None))
        self.assertFalse(self.auth.authenticate("alice", (b"x",)))
        self.assertFalse(self.auth.authenticate("alice", ("str", 5)))

    def test_registration_rules(self):
        with self.assertRaises(UserExistsError):
            self.auth.register("alice", BOB_KEYS["public_key"])
        self.auth.register("alice", BOB_KEYS["public_key"], replace=True)
        self.assertEqual(self.auth.get_public_key("alice"), BOB_KEYS["public_key"])
        with self.assertRaises(CertificateError):
            self.auth.register("tiny", (3233, 17))
        cert_without_ca = Certificate(1, "x", "y", ALICE_KEYS["public_key"], 0, 1)
        with self.assertRaises(CertificateError):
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
        with self.assertRaises(CertificateError):
            self.auth.register("bob", BOB_KEYS["public_key"])

    def test_subject_must_match(self):
        with self.assertRaises(CertificateError):
            self.auth.register("mallory", self.alice_cert)

    def test_ca_certificate_cannot_log_in(self):
        with self.assertRaises(CertificateError):
            self.auth.register("CSE461 Root CA", self.ca.certificate)

    def test_rogue_ca_certificate_rejected(self):
        rogue = CertificateAuthority("CSE461 Root CA", keypair=MALLORY_KEYS, rsa_cipher=RSA, clock=self.ca_clock)
        with self.assertRaises(CertificateError):
            self.auth.register("bob", rogue.issue_certificate("bob", MALLORY_KEYS["public_key"]))

    def test_expired_certificate(self):
        self.clock.advance(3601)
        self.assertFalse(self.login("alice", ALICE_KEYS))
        with self.assertRaises(CertificateError):
            self.auth.register("alice", self.alice_cert, replace=True)

    def test_revoked_certificate(self):
        bob_cert = self.ca.issue_certificate("bob", BOB_KEYS["public_key"])
        self.auth.register("bob", bob_cert)
        self.assertTrue(self.login("bob", BOB_KEYS))
        self.auth.revoke_certificate(bob_cert.serial)
        self.assertFalse(self.login("bob", BOB_KEYS))
        with self.assertRaises(CertificateError):
            self.auth.register("bob", bob_cert, replace=True)

    def test_certificate_renewal(self):
        renewed = self.ca.issue_certificate("alice", BOB_KEYS["public_key"])
        with self.assertRaises(UserExistsError):
            self.auth.register("alice", renewed)
        self.auth.register("alice", renewed, replace=True)
        self.assertTrue(self.login("alice", BOB_KEYS))
        self.assertFalse(self.login("alice", ALICE_KEYS))


# ---------------------------------------------------------------------------
# AuthManager (sessions)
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
