# Secure Communication Suite

This CSE461 project includes a two-terminal encrypted chat and local cryptography exercises. Use sample data and a disposable password. The project implements its own educational cryptography.

## Setup

In the project directory, run these commands once on a fresh checkout.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

## Chat in two terminals

In **both terminals**, run the same command from this directory. It works in Fish and Bash without activation.

```sh
.venv/bin/python main.py
```

1. **Server** — Choose **1**. For local use, press Enter for the default address, port and username. Set a chat password of at least eight characters that excludes the username. Wait for the listening address and fingerprint.
2. **Client** — Choose **2**. Enter the same address, port and username. Compare the fingerprint on both screens before entering the chat password. If they differ, type `/back`.
3. **Either terminal** — Type a message and press Enter. Both people can send without waiting for a reply. Use `/quit` to leave. If the client leaves, the server stays open for a new login. If the server leaves, press Enter on the disconnected client to return to the menu.

The default address is `127.0.0.1` and the default port is `9000`. For two computers on a trusted LAN, enter the server computer's local IPv4 address on both sides. The server accepts one signed-in client at a time. The account lasts until the server stops. Sessions expire after 15 minutes. Leave and reconnect to sign in again.

Chat starts with AES-256-EAX and HMAC-SHA-256, using the project's RSA key exchange. Each side can change its outgoing settings independently by sending a command on its own line. The receiver reads the algorithm identifiers from the authenticated packet.

| Command | Effect |
| --- | --- |
| `/aes`, `/des`, `/3des` | Choose an outgoing cipher |
| `/sha256`, `/md5` | Choose the HMAC digest |
| `/quit` | Close this chat |

DES, 3DES and MD5 are for legacy demonstrations. The chat keeps recent messages in memory. The local authentication exercise in option 7 is separate from chat login.

## Other features

Options 3–8 cover block ciphers, RSA, hashing, key management, authentication and the vault. Saved keys and vault items live under `.suite/`. Session keys and local demo accounts expire when you exit. The chat uses OS randomness and needs no QCI token.

Run the original demonstration or the full test suite with the following commands.

```sh
.venv/bin/python main.py --demo
.venv/bin/python -m unittest discover -s tests
```
