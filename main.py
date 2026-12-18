"""demonstrate key management, hashing, encryption, authentication and secure services."""

import json
import os
import queue
import secrets
import tempfile

from asymmetric.rsa_cipher import RSACipher
from auth.auth_manager import AuthManager
from auth.cert_auth import CertificateAuthenticator
from auth.certificates import CertificateAuthority, verify_certificate
from auth.password_auth import PasswordAuthenticator
from block_cipher.aes_cipher import AESCipher
from block_cipher.des_cipher import DESCipher
from block_cipher.workers import EncryptionWorker
from hashing.md5_hasher import MD5Hasher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager
from key_management.key_store import EncryptedFileKeyStore
from key_management.random_gen import SecureRandom
from services.client import SecureClient
from services.protocol import SecureProtocol
from services.server import SecureServer
from services.vault import SecureVault


def _build_rng() -> tuple[SecureRandom, str]:
    """use qci entropy when configured, otherwise use os entropy."""
    if os.environ.get("QCI_API_TOKEN"):
        return SecureRandom(), "QCI QRNG (direct for RSA, SHA-256 DRBG for other draws)"
    return (
        SecureRandom(entropy_source=secrets.token_bytes),
        "OS entropy (set QCI_API_TOKEN for QRNG)",
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        print("=== 1. Key Management & Randomness ===")
        rng, rng_mode = _build_rng()
        print(f"RNG mode: {rng_mode}")

        rsa = RSACipher(rng=rng)
        sha256 = SHA256Hasher()
        md5 = MD5Hasher()

        keystore_dir = os.path.join(workspace, "keystore")
        keystore = EncryptedFileKeyStore(
            storage_dir=keystore_dir,
            rng=rng,
        )
        key_manager = KeyManager(
            rng=rng,
            key_store=keystore,
            asymmetric_cipher=rsa,
            hasher=sha256,
        )

        # generate, serialize, encrypt-at-rest, and reload the server rsa keypair.
        raw_server_kp = key_manager.generate_keypair(bits=1024)
        key_manager.store_key(
            "server-rsa",
            key_manager.serialize_keypair(raw_server_kp),
            "server-master-passphrase",
        )
        server_kp = key_manager.deserialize_keypair(
            key_manager.load_key("server-rsa", "server-master-passphrase")
        )
        print(
            f"Server RSA keypair generated ({server_kp['public_key'][0].bit_length()}-bit), "
            "persisted in EncryptedFileKeyStore, and reloaded."
        )

        # generate & rotate a 256-bit aes vault key in encryptedfilekeystore.
        initial_vault_key = key_manager.generate_symmetric_key(bits=256)
        key_manager.store_key("vault-aes", initial_vault_key, "vault-passphrase")
        vault_key = key_manager.rotate_symmetric_key("vault-aes", "vault-passphrase", bits=256)
        assert vault_key != initial_vault_key
        print("256-bit AES vault key generated, stored, and rotated via KeyManager.")

        print("\n=== 2. Hashing & Block Ciphers ===")
        sample = b"Integrity & symmetric encryption check"
        print(f"SHA-256: {sha256.hexdigest(sample)[:32]}... (verified={sha256.verify(sample, sha256.digest(sample))})")
        print(f"MD5:     {md5.hexdigest(sample)} (verified={md5.verify(sample, md5.digest(sample))})")

        des = DESCipher(key_size_bytes=16)  # 2-key 3des-ede in eax mode
        des_key = key_manager.generate_symmetric_key(bits=128)
        d_nonce, d_ct, d_tag = des.encrypt(sample, des_key)
        assert des.decrypt(d_nonce, d_ct, d_tag, des_key) == sample
        print("3DES-EAX encrypt/decrypt round-trip succeeded.")

        pt_queue: queue.Queue = queue.Queue()
        ct_queue: queue.Queue = queue.Queue()
        worker_key = key_manager.generate_symmetric_key(bits=256)
        worker = EncryptionWorker(pt_queue, ct_queue, key=worker_key)
        worker.start()
        pt_queue.put(b"queued message 1")
        pt_queue.put(b"queued message 2")
        pt_queue.put(None)
        worker.join()
        aes_256 = AESCipher(key_size_bytes=32)
        encrypted_items = [ct_queue.get(), ct_queue.get()]
        assert encrypted_items[0][0] != encrypted_items[1][0]  # fresh nonce per message
        assert aes_256.decrypt(*encrypted_items[0], worker_key) == b"queued message 1"
        print("EncryptionWorker encrypted queued messages with AES-256-EAX and unique nonces.")

        print("\n=== 3. PKI & Authentication Setup ===")
        ca = CertificateAuthority("CSE461-Demo-CA", keypair=rsa.generate_keypair(1024), rng=rng)
        bob_keys = rsa.generate_keypair(1024)
        bob_cert = ca.issue_certificate("bob", bob_keys["public_key"])
        verify_certificate(
            bob_cert, ca.public_key, expected_issuer=ca.name, revoked_serials=ca.revoked_serials,
        )

        pw_auth = PasswordAuthenticator(rng=rng)
        cert_auth = CertificateAuthenticator.trusting(ca, rng=rng)
        auth_manager = AuthManager(password_auth=pw_auth, cert_auth=cert_auth, rng=rng, hasher=sha256)
        auth_manager.register_user("alice", "correct-horse-battery-2026")
        auth_manager.register_certificate("bob", bob_cert)
        print("Registered 'alice' (salted HMAC-SHA256) and 'bob' (CA-signed RSA certificate).")

        print("\n=== 4. Internet Services: Data in Transit (SecureServer & SecureClient) ===")

        def make_protocol() -> SecureProtocol:
            return SecureProtocol(
                key_manager=key_manager,
                aes_cipher=AESCipher(key_size_bytes=32),
                rsa_cipher=rsa,
                hasher=sha256,
            )

        def server_handler(user_id: str, data: bytes) -> bytes:
            return f"[{user_id} -> server ACK] {data.decode('utf-8')}".encode("utf-8")

        with SecureServer(
            host="127.0.0.1",
            port=0,
            protocol=make_protocol(),
            auth_manager=auth_manager,
            server_keypair=server_kp,
            message_handler=server_handler,
        ) as server:
            print(f"SecureServer listening on {server.host}:{server.port} (RSA key exchange + AES-256-EAX + HMAC-SHA256).")

            # scenario a: password login, encrypted messaging, and logout enforcement
            with SecureClient(server.host, server.port, protocol=make_protocol()) as alice_client:
                alice_client.authenticate_password("alice", "correct-horse-battery-2026")
                print("Alice logged in via password.")

                alice_client.send_message(b"Hello Bob, this channel is E2E encrypted!")
                print(f"Server reply to Alice: {alice_client.receive_message().decode('utf-8')}")

                alice_client.logout()
                alice_client.send_message(b"Should be rejected after logout")
                try:
                    alice_client.receive_message()
                except PermissionError as exc:
                    print(f"Post-logout message blocked as expected: {exc}")

            # scenario b: certificate challenge-response login + session token reuse
            with SecureClient(server.host, server.port, protocol=make_protocol()) as bob_client:
                bob_token = bob_client.authenticate_certificate("bob", bob_keys["private_key"])
                print("Bob logged in via certificate challenge-response.")

                bob_client.send_message(b"Certificate-authenticated payload")
                print(f"Server reply to Bob:   {bob_client.receive_message().decode('utf-8')}")

            with SecureClient(server.host, server.port, protocol=make_protocol()) as bob_reconnect:
                bob_reconnect.authenticate_token(bob_token)
                bob_reconnect.send_message(b"Reconnected using active session token")
                print(f"Token reuse reply:     {bob_reconnect.receive_message().decode('utf-8')}")

            # scenario c: unauthenticated client blocked
            with SecureClient(server.host, server.port, protocol=make_protocol()) as anon_client:
                anon_client.send_message(b"Unauthenticated probe")
                try:
                    anon_client.receive_message()
                except PermissionError as exc:
                    print(f"Unauthenticated message blocked as expected: {exc}")

        print("\n=== 5. Internet Services: Data at Rest (SecureVault) ===")
        vault_dir = os.path.join(workspace, "vault")
        vault = SecureVault(
            vault_dir=vault_dir,
            aes_cipher=AESCipher(key_size_bytes=32),
            hasher=sha256,
            key_manager=key_manager,
        )
        plain_path = os.path.join(workspace, "confidential.txt")
        restored_path = os.path.join(workspace, "restored.txt")
        secret_text = b"Confidential project launch notes - CSE461 Secure Suite."
        with open(plain_path, "wb") as handle:
            handle.write(secret_text)

        stored_vault_key = key_manager.load_key("vault-aes", "vault-passphrase")
        vault.store_file(plain_path, "launch_notes", stored_vault_key)
        vault.retrieve_file("launch_notes", restored_path, stored_vault_key)
        with open(restored_path, "rb") as handle:
            assert handle.read() == secret_text
        print("SecureVault stored, integrity-checked, and decrypted 'launch_notes'.")

        # tamper with ciphertext on disk and confirm integrity check fails.
        vault_file = os.path.join(vault_dir, "launch_notes.vault")
        with open(vault_file, "r", encoding="utf-8") as handle:
            record = json.load(handle)
        ct = bytearray.fromhex(record["ciphertext"])
        ct[0] ^= 0xFF
        record["ciphertext"] = ct.hex()
        with open(vault_file, "w", encoding="utf-8") as handle:
            json.dump(record, handle)
        try:
            vault.retrieve_file("launch_notes", restored_path, stored_vault_key)
        except ValueError as exc:
            print(f"Vault tampering detected as expected: {exc}")

        print("\nAll Secure Communication Suite scenarios completed successfully.")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Secure Communication Suite")
    parser.add_argument("--demo", action="store_true", help="run the automated demonstration")
    if parser.parse_args().demo:
        main()
    else:
        from tui import run

        run()
