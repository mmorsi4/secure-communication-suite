"""Two-terminal chat using the suite's authenticated TCP services."""

import hashlib
import secrets
import sys
import threading
from collections import deque
from contextlib import closing

from prompt_toolkit.application import Application
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import HSplit, Layout, Window
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import TextArea

from auth.auth_manager import AuthManager
from block_cipher.aes_cipher import AESCipher
from key_management.key_manager import KeyManager
from key_management.random_gen import SecureRandom
from services.client import SecureClient
from services.protocol import SecureProtocol
from services.server import SecureServer


def protocol():
    rng = SecureRandom(entropy_source=secrets.token_bytes)
    return SecureProtocol(key_manager=KeyManager(rng=rng), aes_cipher=AESCipher(32))


def fingerprint(public_key):
    n, e = public_key
    digest = hashlib.sha256(f"{n}:{e}".encode()).hexdigest()[:32]
    return " ".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def printable(text):
    return "".join(c if c.isprintable() else " " for c in text)


class Chat:
    """Keep the input buffer independent of network updates."""

    def __init__(self, role, address, send):
        self.role = role
        self.address = address
        self.send = send
        self.cipher = "aes"
        self.digest = "sha256"
        self.status = "Waiting for login" if role == "Server" else "Connected"
        self.lines = deque(maxlen=200)
        self.lock = threading.Lock()
        self.app = None
        self.closed = threading.Event()
        self.interactive = sys.stdin.isatty() and sys.stdout.isatty()

    def post(self, sender, message):
        line = f"  {printable(sender)}  |  {printable(message)}"
        with self.lock:
            self.lines.append(line)
        if self.app:
            self.app.invalidate()
        elif not self.interactive:
            print(line, flush=True)

    def presence(self, user, joined):
        self.status = "Connected" if joined else "Waiting for login"
        self.post("Chat", f"{user} {'joined' if joined else 'disconnected'}")

    def incoming(self, sender, payload):
        self.post(sender, payload.decode("utf-8", errors="replace"))

    def listen(self, client):
        try:
            while not self.closed.is_set():
                self.incoming("Server", client.receive_message())
        except (ValueError, OSError) as exc:
            if not self.closed.is_set():
                self.status = "Disconnected"
                self.post("Chat", f"{exc}. Press Enter to return to the menu.")

    def submit(self, text):
        command = text.strip().lower()
        if command == "/quit" or self.status == "Disconnected":
            return False
        if not command:
            return True
        if command in ("/aes", "/des", "/3des"):
            self.cipher = command[1:]
        elif command in ("/sha256", "/md5"):
            self.digest = command[1:]
        elif command.startswith("/"):
            self.post("Chat", "Commands: /aes /des /3des /sha256 /md5 /quit")
            return True
        else:
            try:
                self.send(text.encode(), self.cipher, self.digest)
                self.post("You", text)
            except (OSError, ValueError) as exc:
                self.post("Chat", str(exc))
            return True
        self.post("Chat", f"Outgoing messages use {self.algorithms}")
        return True

    @property
    def algorithms(self):
        cipher = "AES-256" if self.cipher == "aes" else self.cipher.upper()
        digest = "SHA-256" if self.digest == "sha256" else "MD5"
        return f"{cipher} + HMAC-{digest}"

    def run(self):
        self.post("Chat", "Use /quit to leave. DES, 3DES and MD5 are legacy options.")
        if not self.interactive:
            while self.submit(input("You > ")):
                pass
            return

        keys = KeyBindings()

        @keys.add("c-c")
        @keys.add("c-d")
        def leave(event):
            event.app.exit()

        def accept(buffer):
            if not self.submit(buffer.text):
                self.app.exit()
            return False

        editor = TextArea(height=1, multiline=False, prompt="  You > ", accept_handler=accept)
        history = TextArea(read_only=True, wrap_lines=True, focusable=False, scrollbar=True)

        def refresh(app):
            with self.lock:
                content = "\n".join(self.lines)
            if history.text != content:
                history.text = content
                history.buffer.cursor_position = len(content)

        def bar(text, style):
            return Window(FormattedTextControl(text), height=1, style=style)

        layout = HSplit([
            bar(lambda: f"  SECURE CHAT    {self.role}    {self.address}    {self.status}", "class:title"),
            bar(lambda: f"  Sending with {self.algorithms}", "class:info"),
            history,
            bar("  Cipher  /aes /des /3des     HMAC  /sha256 /md5     Exit  /quit", "class:info"),
            editor,
        ])
        self.app = Application(
            layout=Layout(layout, focused_element=editor), key_bindings=keys,
            full_screen=True, before_render=refresh,
            style=Style.from_dict({"title": "bg:#007878 #ffffff bold", "info": "bg:#233447 #b5e4f3"}),
        )
        self.app.run()


def host_chat(host, port, username, password):
    wire = protocol()
    auth = AuthManager(rng=wire.key_manager.rng)
    auth.register_user(username, password)
    print("  Creating the server RSA key ...", flush=True)
    server = SecureServer(host, port, protocol=wire, auth_manager=auth, single_client=True)
    chat = Chat("Server", "", lambda *args: server.send_message(username, *args))
    server.message_handler = chat.incoming
    server.on_presence = chat.presence
    with server:
        chat.address = f"{server.host}:{server.port}"
        chat.post("Chat", f"Listening on {chat.address} for {username}")
        chat.post("Chat", f"Server fingerprint  {fingerprint(server.public_key)}")
        chat.post("Chat", "Open a second terminal and choose Connect as client.")
        chat.run()


def join_chat(host, port, username, read_password):
    with closing(SecureClient(host, port, protocol=protocol())) as client:
        client.connect()
        print(f"  Server fingerprint  {fingerprint(client.server_public_key)}")
        print("  Compare with the server before entering the password. Use /back if different.")
        client.authenticate_password(username, read_password())
        client.set_timeout(None)
        chat = Chat("Client", f"{host}:{port}", client.send_message)
        chat.post("Chat", f"Signed in as {username}")
        reader = threading.Thread(target=chat.listen, args=(client,), daemon=True)
        reader.start()
        try:
            chat.run()
        finally:
            chat.closed.set()
            client.close()
            reader.join(timeout=2)
