import queue
import threading
from typing import Optional

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


class EncryptionWorker(threading.Thread):
    """Worker thread that encrypts plaintext messages from a queue using AES-EAX."""

    def __init__(
        self,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
        key: Optional[bytes] = None,
    ) -> None:
        super().__init__()
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key or get_random_bytes(16)  # AES key must be 16, 24, or 32 bytes long
        self.cipher = AES.new(self.key, AES.MODE_EAX)

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            ciphertext, tag = self.cipher.encrypt_and_digest(plaintext)
            self.ciphertext_queue.put((ciphertext, tag))
