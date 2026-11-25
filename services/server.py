from typing import Optional
from auth.auth_manager import AuthManager
from .protocol import SecureProtocol


class SecureServer:
    """TCP server that authenticates clients and exchanges encrypted messages."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        protocol: Optional[SecureProtocol] = None,
        auth_manager: Optional[AuthManager] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.protocol = protocol or SecureProtocol()
        self.auth_manager = auth_manager or AuthManager()

    def start(self) -> None:
        """Bind socket and listen for incoming secure client connections."""
        # TODO: Create listening TCP socket, accept clients, authenticate, and handle encrypted messages.
        raise NotImplementedError("SecureServer.start is not implemented yet.")

    def stop(self) -> None:
        """Gracefully shut down the server."""
        # TODO: Close listening socket and clean up active client threads/connections.
        raise NotImplementedError("SecureServer.stop is not implemented yet.")
