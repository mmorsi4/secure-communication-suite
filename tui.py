"""Interactive launcher and local cryptography tools."""

import os
import re
import secrets
import sys
from getpass import getpass
from pathlib import Path

from auth.auth_manager import AuthManager
from auth.cert_auth import CertificateAuthenticator, sign_challenge
from auth.certificates import CertificateAuthority
from block_cipher.aes_cipher import AESCipher
from block_cipher.des_cipher import DESCipher
from chat import host_chat, join_chat, printable
from hashing.md5_hasher import MD5Hasher
from hashing.sha256_hasher import SHA256Hasher
from key_management.key_manager import KeyManager
from key_management.key_store import EncryptedFileKeyStore
from key_management.random_gen import SecureRandom
from services.protocol import SecureProtocol
from services.vault import SecureVault

AES = {"AES-128": 16, "AES-192": 24, "AES-256": 32}
CIPHERS = {**AES, "DES": 8, "3DES-2K": 16, "3DES-3K": 24}
RSA = {"RSA-1024": 1024, "RSA-2048": 2048}


class Back(Exception):
    pass


def ask(label, default=None, *, secret=False):
    prompt = f"  {label}" + (f" [{default}]" if default else "") + " > "
    while True:
        value = getpass(prompt) if secret and sys.stdin.isatty() else input(prompt)
        if value == "/back":
            raise Back
        if value or default is not None:
            return value or default
        print("  Enter a value or /back.")


def choose(title, options, *, home=False):
    choices = {str(i): item for i, item in enumerate(options, 1)}
    if not choices:
        raise ValueError("No matching items.")
    print(f"\n  {title}")
    for number, label in choices.items():
        print(f"    {number}   {printable(label)}")
    print("    0   " + ("Quit" if home else "Main menu"))
    while True:
        selection = ask("Choice").strip()
        if selection == "0":
            raise Back
        if selection in choices:
            return choices[selection]
        print(f"  Choose 0 to {len(choices)}.")


def name(label, default=None):
    value = ask(label, default).strip()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", value):
        raise ValueError("Use letters, digits, underscores or hyphens. Start with a letter or digit.")
    return value


def password(label):
    value = ask(label, secret=True)
    if value != ask("Confirm", secret=True):
        raise ValueError("Passwords do not match.")
    return value


def chat_setup(hosting):
    print("\n  Use the defaults for two terminals on this computer.")
    host = ask("Bind address" if hosting else "Server address", "127.0.0.1").strip()
    port = int(ask("Port", "9000"))
    if not host or not 1 <= port <= 65535:
        raise ValueError("Provide a host and a port from 1 to 65535.")
    user = name("Client username", "alice")
    if hosting:
        secret = password("Create a chat password (8+ characters, exclude username)")
        host_chat(host, port, user, secret)
    else:
        join_chat(host, port, user, lambda: ask("Chat password", secret=True))


class Suite:
    def __init__(self, root):
        self.key_dir = root / "keys"
        self.rng = SecureRandom(entropy_source=secrets.token_bytes)
        store = EncryptedFileKeyStore(str(self.key_dir), rng=self.rng)
        self.keys = KeyManager(rng=self.rng, key_store=store)
        self.vault = SecureVault(str(root / "vault"), key_manager=self.keys)
        self.temporary = {}
        self.last = {}
        self.auth = AuthManager(rng=self.rng)
        self.ca = None
        self.token = None

    def run(self):
        actions = {
            "Start server        Host an encrypted chat": lambda: chat_setup(True),
            "Connect as client   Join an existing server": lambda: chat_setup(False),
            "Block ciphers       AES / DES / 3DES": self.symmetric,
            "RSA                 Key exchange / signatures": self.rsa,
            "Hash and verify     SHA-256 / MD5 / HMAC": self.hashing,
            "Keys                Generate / inspect / list": self.key_menu,
            "Authentication      Local password / certificate demo": self.authentication,
            "Vault               Text and files": self.files,
        }
        while True:
            if sys.stdout.isatty() and os.getenv("TERM") != "dumb":
                print("\033[2J\033[H", end="")
            print("\n  SECURE COMMUNICATION SUITE      CSE461")
            print("  " + "-" * 54)
            print("  Educational use only. Use sample data. /back cancels setup.")
            try:
                action = choose("Main menu", actions, home=True)
            except Back:
                return
            try:
                actions[action]()
            except (Back, KeyboardInterrupt):
                continue
            except (ValueError, OSError, RuntimeError) as exc:
                print(f"  Error  {printable(str(exc))}")
            if sys.stdin.isatty():
                input("\n  Press Enter for the main menu ")

    def generate(self, kind):
        if kind in RSA:
            print("  Creating RSA keys ...", flush=True)
            return self.keys.generate_keypair(RSA[kind])
        return self.rng.random_bytes(CIPHERS[kind])

    def saved(self, kinds):
        ids = (path.name.removesuffix(".key.json") for path in self.key_dir.glob("*.key.json"))
        return sorted(key for key in ids if key.partition(".")[0] in kinds)

    def save(self, kind):
        label = kind + "." + name("New key name")
        if os.path.lexists(self.key_dir / f"{label}.key.json"):
            raise ValueError("Key already exists.")
        secret = password("Key passphrase")
        key = self.generate(kind)
        data = self.keys.serialize_keypair(key) if kind in RSA else key
        self.keys.store_key(label, data, secret)
        print(f"  Saved encrypted key  {label}")
        return key

    def unlock(self, kinds):
        label = choose("Saved keys", self.saved(kinds))
        data = self.keys.load_key(label, ask("Passphrase", secret=True))
        kind = label.partition(".")[0]
        if kind in RSA:
            return self.keys.deserialize_keypair(data)
        if len(data) != CIPHERS[kind]:
            raise ValueError("Unexpected key length.")
        return data

    def key(self, kind):
        options = ["Session key", "Unlock saved key", "Create saved key"]
        if kind in CIPHERS:
            options.append("Enter hex key")
        source = choose(f"{kind} / Session keys expire on exit", options)
        if source == "Unlock saved key":
            return self.unlock([kind])
        if source == "Create saved key":
            return self.save(kind)
        if source == "Enter hex key":
            data = bytes.fromhex(ask(f"{CIPHERS[kind] * 2} hex digits", secret=True))
            if len(data) != CIPHERS[kind]:
                raise ValueError("Unexpected key length.")
            return data
        if kind not in self.temporary:
            self.temporary[kind] = self.generate(kind)
        return self.temporary[kind]

    def key_menu(self):
        action = choose("Keys", ["Generate and save", "Inspect fingerprint", "List", "Random bytes"])
        kinds = {**CIPHERS, **RSA}
        if action == "Generate and save":
            self.save(choose("Algorithm", kinds))
        elif action == "Inspect fingerprint":
            key = self.unlock(kinds)
            data = str(key["public_key"]).encode() if isinstance(key, dict) else key
            print("  SHA-256 ", SHA256Hasher().hexdigest(data))
        elif action == "List":
            print("  " + ("  ".join(map(printable, self.saved(kinds))) or "No saved keys."))
        else:
            choice = choose("Entropy", ["Local", "QCI (requires token)"])
            size = int(choose("Bytes", ["16", "24", "32"]))
            print((self.rng if choice == "Local" else SecureRandom()).trng(size).hex())

    def show(self, label, result):
        self.last[label] = result
        print(f"  {label}\n  {result}")

    def recall(self, label):
        if label in self.last:
            return ask(f"{label} (Enter for last)", "") or self.last[label]
        return ask(label)

    def symmetric(self):
        action = choose("Block cipher", ["Encrypt", "Decrypt"])
        kind = choose("Algorithm / DES and 3DES are legacy", CIPHERS)
        key = self.key(kind)
        cipher = AESCipher(len(key)) if kind in AES else DESCipher(len(key))
        label = f"{kind} nonce.tag.ciphertext (hex)"
        if action == "Encrypt":
            nonce, data, tag = cipher.encrypt(ask("Message").encode(), key)
            self.show(label, ".".join(part.hex() for part in (nonce, tag, data)))
        else:
            nonce, tag, data = map(bytes.fromhex, self.recall(label).split("."))
            size = 16 if kind in AES else 8
            if len(nonce) != size or len(tag) != size:
                raise ValueError("Invalid nonce or tag.")
            print("  Message ", printable(cipher.decrypt(nonce, data, tag, key).decode()))

    def rsa(self):
        action = choose("RSA", ["Encrypt with AES", "Decrypt with AES", "Sign", "Verify"])
        kind = choose("Key size", RSA)
        pair = self.key(kind)
        rsa = self.keys.asymmetric_cipher
        if action in ("Sign", "Verify"):
            digest = int.from_bytes(SHA256Hasher().digest(ask("Message").encode()), "big")
            label = f"{kind} signature (hex)"
            if action == "Sign":
                self.show(label, format(rsa.sign(digest, pair["private_key"]), "x"))
            else:
                valid = rsa.verify(digest, int(self.recall(label), 16), pair["public_key"])
                print("  Valid signature" if valid else "  Invalid signature")
            return
        aes = choose("Session cipher", AES)
        wire = SecureProtocol(key_manager=self.keys, aes_cipher=AESCipher(AES[aes]))
        label = f"{kind} wrapped key.packet (hex)"
        if action == "Encrypt with AES":
            handshake, key = wire.create_handshake(pair["public_key"])
            packet = wire.pack_message(ask("Message").encode(), key)
            self.show(label, handshake.hex() + "." + packet.hex())
        else:
            handshake, packet = map(bytes.fromhex, self.recall(label).split("."))
            key = wire.accept_handshake(handshake, pair["private_key"])
            print("  Message ", printable(wire.unpack_message(packet, key).decode()))

    def hashing(self):
        action = choose("Digest", ["Compute", "Verify"])
        kind = choose("Algorithm", ["SHA-256", "MD5 (legacy)", "HMAC-SHA256"])
        data = ask("Message", "").encode()
        if kind == "HMAC-SHA256":
            digest = SHA256Hasher().hmac_sign(data, ask("Secret", secret=True).encode())
        else:
            digest = (SHA256Hasher() if kind == "SHA-256" else MD5Hasher()).digest(data)
        label = f"{kind} digest (hex)"
        if action == "Compute":
            self.show(label, digest.hex())
        else:
            valid = secrets.compare_digest(digest, bytes.fromhex(self.recall(label)))
            print("  Match" if valid else "  Mismatch")

    def authentication(self):
        current = self.auth.validate_session(self.token) or "signed out"
        action = choose(f"Local demo / {current}", [
            "Register password", "Password login", "Issue certificate", "Certificate login", "Logout"
        ])
        if action == "Logout":
            if self.token:
                self.auth.logout(self.token)
                self.token = None
            return
        user = name("Username")
        if action == "Register password":
            self.auth.register_user(user, password("Password (8+ characters, exclude username)"))
            print("  Registered for this session.")
            return
        if action == "Password login":
            token = self.auth.login_with_password(user, ask("Password", secret=True))
        else:
            pair = self.key(choose("Signing key", RSA))
            if action == "Issue certificate":
                if self.ca is None:
                    self.ca = CertificateAuthority("CSE461", key_bits=1024, rng=self.rng)
                    self.auth.cert_auth = CertificateAuthenticator.trusting(self.ca, rng=self.rng)
                cert = self.ca.issue_certificate(user, pair["public_key"])
                self.auth.register_certificate(user, cert)
                print("  Certificate issued ", cert.fingerprint())
                return
            challenge = self.auth.begin_certificate_login(user)
            signature = sign_challenge(user, challenge, pair["private_key"])
            token = self.auth.login_with_certificate(user, challenge, signature)
        if not token:
            raise ValueError("Login failed.")
        if self.token:
            self.auth.logout(self.token)
        self.token = token
        print(f"  Signed in as {user}.")

    def files(self):
        action = choose("Vault", ["Store text", "Store file", "Read text", "Restore file", "List"])
        if action == "List":
            print("  " + ("  ".join(map(printable, self.vault.list_items())) or "Vault is empty."))
        elif action in ("Store text", "Store file"):
            item = name("New item name")
            if self.vault.item_exists(item):
                raise ValueError("Item already exists.")
            data = ask("Text").encode() if action == "Store text" else Path(ask("File")).expanduser().read_bytes()
            method = choose("Vault key", ["Create", "Unlock"])
            key = self.save(choose("Algorithm", AES)) if method == "Create" else self.unlock(AES)
            self.vault.store_bytes(data, item, key)
            print(f"  Stored {item}.")
        else:
            item = choose("Vault item", self.vault.list_items())
            data = self.vault.retrieve_bytes(item, self.unlock(AES))
            if action == "Read text":
                print("  Text ", printable(data.decode()))
            else:
                with Path(ask("New output file")).expanduser().open("xb") as target:
                    target.write(data)
                print("  File restored.")


def run():
    try:
        Suite(Path(__file__).resolve().parent / ".suite").run()
    except (EOFError, KeyboardInterrupt):
        print("\n  Closed.")


if __name__ == "__main__":
    run()
