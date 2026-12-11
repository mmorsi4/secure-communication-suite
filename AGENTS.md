# AGENTS.md — Secure Communication Suite (CSE461)

## Project Conventions
- **Root Layout:** Modules live directly at the repository root (`asymmetric/`, `auth/`, `block_cipher/`, `hashing/`, `key_management/`, `services/`, `tests/`).
- **No `__init__.py` or `__pycache__`:** Uses Python 3 implicit namespace packages. Run Python with `-B` (e.g., `python -B -m unittest discover -s tests -v`) to avoid generating `__pycache__`.
- **OOP Interfaces:** Shared abstract base classes live in `interfaces.py` (`BlockCipher`, `AsymmetricCipher`, `HashFunction`, `KeyStore`, `Authenticator`).
- **Cryptographic Reminders:**
  - **Always hash before RSA `sign` / `verify`:** Never sign raw unhashed messages. `RSACipher.sign` and `RSACipher.verify` hash `bytes` with **SHA-256** (most common hash for RSA signatures) before modular exponentiation. Once `SHA256Hasher` is implemented, inject `RSACipher(hasher=SHA256Hasher())`.
  - **Never reuse AES-EAX nonces:** Each message encrypted by `AESCipher` / `EncryptionWorker` must use a fresh `AES.new(key, AES.MODE_EAX)` instance and transmit `(nonce, ciphertext, tag)`.

---

## Project TODOs

### 1. Key Management & Randomness (`key_management/`)
- [x] `SecureRandom.trng()` backed by QCI uQRNG and Outshift QRNG APIs (`key_management/random_gen.py`).
- [x] **Create a PRNG / DRBG seeded by `SecureRandom.trng()`:** `HMACDRBG` (NIST SP 800-90A SHA-256) seeded from quantum entropy via `trng()` with automatic reseeding (`key_management/random_gen.py`).
- [x] Implement `KeyManager` (`key_management/key_manager.py`): `generate_symmetric_key`, `generate_keypair`, RSA-OAEP `wrap_session_key`, `unwrap_session_key`, plus storage/rotation/serialization helpers.
- [x] Implement `EncryptedFileKeyStore` (`key_management/key_store.py`): `save_key`, `load_key`, `delete_key` (protected at rest with PBKDF2-HMAC-SHA256 + AES-256-EAX).

### 2. Hashing (`hashing/`)
- [x] Implement `SHA256Hasher` (`hashing/sha256_hasher.py`): `digest`, `hexdigest`, `verify`, `hmac_sign`, `hmac_verify`.
- [x] Implement `MD5Hasher` (`hashing/md5_hasher.py`): `digest`, `hexdigest`, `verify`.
- [ ] Wire `SHA256Hasher` into `RSACipher(hasher=SHA256Hasher())` for RSA `sign` / `verify`.

### 3. Block Ciphers (`block_cipher/`)
- [x] Implement `AESCipher` (`block_cipher/aes_cipher.py`): AES-128/192/256 from scratch (Stallings Ch 5–6) in EAX mode (CTR + CMAC); `encrypt` → `(nonce, ciphertext, tag)`, `decrypt` verifies the tag first.
- [x] Implement `DESCipher` (`block_cipher/des_cipher.py`): DES / 3DES-EDE from scratch (Stallings Ch 4, 7) in EAX mode; same `(nonce, ciphertext, tag)` interface.
- [x] Update `EncryptionWorker` (`block_cipher/workers.py`) to use a fresh nonce per message (via `AESCipher.encrypt`) and output `(nonce, ciphertext, tag)`.

### 4. Asymmetric Cryptography (`asymmetric/`)
- [x] `RSACipher` key generation, Miller–Rabin primality testing, `encrypt`, `decrypt`, and SHA-256-hashed `sign` / `verify` (`asymmetric/rsa_cipher.py`).
- [ ] Implement `ECCCipher` (`asymmetric/ecc_cipher.py`): `generate_keypair`, `encrypt`, `decrypt`, `sign`, `verify`.

### 5. Authentication (`auth/`)
- [x] Implement `PasswordAuthenticator` (`auth/password_auth.py`): salted `PBKDF2-HMAC-SHA256` registration and constant-time verification, password policy, account lockout, rehash-on-login, JSON persistence of hashes.
- [x] PBKDF2-HMAC-SHA256 from scratch on `SHA256Hasher` (`auth/kdf.py`); `backend="builtin"` (from scratch) and `"hashlib"` (C, default so 600k iterations stay fast) give identical output. Reuse it for `EncryptedFileKeyStore`.
- [x] RSA hash-then-sign helpers (`auth/signatures.py`): SHA-256 + EMSA-PKCS1-v1_5 encoding before `RSACipher.sign` / `verify`. Use `sign_bytes` / `verify_bytes` for any byte message (handshakes, etc.).
- [x] Mini PKI (`auth/certificates.py`): `Certificate`, `CertificateAuthority` (self-signed root, issue, verify, revoke/CRL).
- [x] Implement `CertificateAuthenticator` (`auth/cert_auth.py`): CA-validated certificate (or pinned raw key) registration; single-use, expiring, user-bound challenge–response.
- [x] Implement `AuthManager` (`auth/auth_manager.py`): `login_with_password`, `begin_certificate_login` / `login_with_certificate`, `validate_session`, `logout`, `logout_all`, `change_password`; tokens stored as SHA-256 hashes with TTL.
- Tests: `python -B -m unittest discover -s tests -p "test_auth.py" -v` (offline; `python -m unittest tests.test_auth` can collide with a site-packages `tests` package).

### 6. Internet Services Security (`services/`) & Testing (`tests/`)
- [ ] Implement `SecureProtocol` (`services/protocol.py`): handshake, RSA key exchange, encrypted/authenticated packet framing.
- [ ] Implement `SecureServer` (`services/server.py`) and `SecureClient` (`services/client.py`) for data in transit.
- [ ] Implement `SecureVault` (`services/vault.py`) for data at rest.
- [ ] Add unit & integration tests in `tests/` (mocking `trng()` in offline tests so the QRNG quota is preserved).
