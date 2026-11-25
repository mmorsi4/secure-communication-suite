from typing import Optional

from .protocol import SecureProtocol


class SecureClient:
    """TCP client that connects to SecureServer, authenticates, and sends encrypted data."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        protocol: Optional[SecureProtocol] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.protocol = protocol or SecureProtocol()

    def connect(self) -> None:
        """Connect to the server and perform the cryptographic handshake."""
        # TODO: Open TCP socket to (self.host, self.port) and run SecureProtocol handshake.
        raise NotImplementedError("SecureClient.connect is not implemented yet.")

    def send_message(self, plaintext: bytes) -> None:
        """Encrypt and send a message over the established secure channel."""
        # TODO: Pack plaintext with self.protocol.pack_message and send over socket.
        raise NotImplementedError("SecureClient.send_message is not implemented yet.")

    def receive_message(self) -> bytes:
        """Receive, verify, and decrypt a message from the server."""
        # TODO: Read packet from socket and unpack with self.protocol.unpack_message.
        raise NotImplementedError("SecureClient.receive_message is not implemented yet.")

    def close(self) -> None:
        """Close the connection."""
        # TODO: Close the underlying TCP socket cleanly.
        raise NotImplementedError("SecureClient.close is not implemented yet.")
