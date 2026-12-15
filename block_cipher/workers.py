import queue
import secrets
import threading
from typing import Optional

from block_cipher.aes_cipher import AESCipher
from interfaces import BlockCipher


class EncryptionWorker(threading.Thread):
    """Worker thread that encrypts plaintext messages from a queue using AES-EAX.

    Each message gets a fresh random nonce (AESCipher.encrypt creates a new one per
    call), and the worker outputs (nonce, ciphertext, tag) so the receiver can decrypt.
    Put None on the plaintext queue to stop the worker.
    """

    def __init__(
        self,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
        key: Optional[bytes] = None,
        cipher: Optional[BlockCipher] = None,
    ) -> None:
        super().__init__()
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key if key is not None else secrets.token_bytes(16)
        self.cipher = (
            cipher if cipher is not None else AESCipher(key_size_bytes=len(self.key))
        )

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            nonce, ciphertext, tag = self.cipher.encrypt(plaintext, self.key)
            self.ciphertext_queue.put((nonce, ciphertext, tag))
