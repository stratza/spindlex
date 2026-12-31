"""
Async SSH Client Implementation

Provides asynchronous SSH client functionality for high-concurrency applications.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import socket
from typing import Any, Callable

from ..crypto.pkey import PKey as _PKey
from ..exceptions import AuthenticationException, BadHostKeyException, SSHException
from ..hostkeys.policy import MissingHostKeyPolicy, RejectPolicy
from ..hostkeys.storage import HostKeyStorage, host_token
from ..transport.async_transport import AsyncTransport
from ..transport.transport import _validate_timeout
from .async_sftp_client import AsyncSFTPClient


class _KeyLoadError(AuthenticationException):
    """No key from ``key_filename`` could be loaded (not a server rejection)."""


class AsyncSSHClient:
    """
    Async SSH client for establishing SSH connections and executing commands.

    Provides asynchronous versions of all SSH client operations for use
    in async/await applications and high-concurrency scenarios.
    """

    def __init__(self) -> None:
        """Initialize async SSH client."""
        self._transport: AsyncTransport | None = None
        self._hostname: str | None = None
        self._port: int = 22
        self._username: str | None = None
        self._host_key_policy: MissingHostKeyPolicy = RejectPolicy()
        self._host_key_storage = HostKeyStorage()
        self._logger = logging.getLogger(__name__)
        self._connected = False

    async def connect(
        self,
        hostname: str,
        port: int = 22,
        username: str | None = None,
        password: str | None = None,
        pkey: _PKey | None = None,
        key_filename: str | list[str] | None = None,
        key_password: str | None = None,
        timeout: float | None = None,
        compress: bool = False,
        sock: Any | None = None,
        gss_auth: bool = False,
        gss_kex: bool = False,
        gss_deleg_creds: bool = True,
        gss_host: str | None = None,
        rekey_bytes_limit: int | None = None,
        rekey_time_limit: int | None = None,
        keyboard_interactive_handler: Callable[
            [str, str, list[tuple[str, bool]]], list[str]
        ]
        | None = None,
    ) -> None:
        """
        Connect to SSH server asynchronously with retry logic for transient errors.

        Args:
            hostname: Server hostname or IP address
            port: Server port (default: 22)
            username: Username for authentication
            password: Password for authentication
            pkey: Private key for authentication
            key_filename: Path to private key file(s)
            key_password: Password for encrypted private key file(s)
            timeout: Connection timeout in seconds (positive), or None for no
                connect timeout. Raises ConfigurationException if zero or negative.
            compress: Enable compression
            sock: Optional existing socket or channel to use
            rekey_bytes_limit: Number of bytes before rekeying (default: 1GB)
            rekey_time_limit: Seconds before rekeying (default: 1 hour)
            gss_auth: Use GSSAPI authentication
            gss_kex: Use GSSAPI key exchange
            gss_deleg_creds: Delegate GSSAPI credentials
            gss_host: GSSAPI hostname override
            keyboard_interactive_handler: Callback for keyboard-interactive
                auth challenges.  Receives (title, instructions, prompts) where
                prompts is a list of (text, echo) tuples; must return a list of
                answer strings.  When provided, keyboard-interactive is tried
                after publickey/password if those methods fail or are absent.

        Raises:
            SSHException: If connection fails
            AuthenticationException: If authentication fails
        """
        if self._connected:
            raise SSHException("Already connected")

        if compress:
            from ..exceptions import ConfigurationException

            raise ConfigurationException("Compression is not yet supported")

        # Validate port
        if not (0 < port <= 65535):
            raise SSHException(f"Invalid port number: {port}")
        _validate_timeout(timeout)

        max_retries = 3

        try:
            for attempt in range(max_retries):
                try:
                    if sock is None:
                        # Create socket connection
                        current_sock, reader, writer = await self._create_connection(
                            hostname, port, timeout
                        )
                    else:
                        # Channel objects (from direct-tcpip ProxyJump) do not
                        # expose the asyncio stream interface.  Use SSHClient
                        # (the sync client) for bastion-host connections.
                        from ..transport.channel import Channel

                        if isinstance(sock, Channel):
                            raise SSHException(
                                "AsyncSSHClient does not support Channel objects as "
                                "the sock= argument. Use SSHClient (the synchronous "
                                "client) for ProxyJump / bastion-host connections."
                            )
                        current_sock = sock
                        if hasattr(current_sock, "makefile"):
                            reader, writer = await asyncio.open_connection(
                                sock=current_sock
                            )
                        else:
                            reader, writer = None, None

                    # Create async transport
                    self._transport = AsyncTransport(
                        current_sock,
                        rekey_bytes_limit=rekey_bytes_limit,
                        rekey_time_limit=rekey_time_limit,
                    )

                    # Use connect_existing helper to set reader/writer safely
                    if reader and writer:
                        await self._transport.connect_existing(reader, writer)

                    # Start client transport. ``timeout`` also bounds the
                    # protocol handshake: a peer that accepts the TCP
                    # connection but never answers must not hang connect().
                    if timeout:
                        try:
                            await asyncio.wait_for(
                                self._transport.start_client(timeout),
                                timeout=timeout,
                            )
                        except asyncio.TimeoutError as e:
                            # Not retried: the peer is up but not speaking SSH.
                            raise SSHException(
                                f"Timed out waiting for SSH handshake with "
                                f"{hostname}:{port}"
                            ) from e
                    else:
                        await self._transport.start_client(timeout)

                    # Store connection info before host key verification so hostname is available
                    self._hostname = hostname
                    self._port = port
                    self._username = username
                    self._connected = True

                    # Verify host key
                    self._verify_host_key()

                    # Perform authentication if credentials provided
                    if username:
                        await self._authenticate(
                            username,
                            password=password,
                            pkey=pkey,
                            key_filename=key_filename,
                            key_password=key_password,
                            gss_auth=gss_auth,
                            gss_host=gss_host,
                            gss_deleg_creds=gss_deleg_creds,
                            keyboard_interactive_handler=keyboard_interactive_handler,
                        )

                    return  # Success

                except (
                    SSHException,
                    ConnectionResetError,
                    ConnectionRefusedError,
                    OSError,
                ) as e:
                    # Cleanup failed attempt
                    self._connected = False
                    if self._transport:
                        await self._transport.close()
                        self._transport = None

                    # Only retry on transient connection-level errors.
                    # Avoid retrying on auth failure or host key mismatch.
                    is_transient = isinstance(
                        e, (ConnectionResetError, ConnectionRefusedError, socket.error)
                    ) or (
                        isinstance(e, SSHException)
                        and any(
                            kw in str(e)
                            for kw in (
                                "Connection reset",
                                "Connection failed",
                                "Client start failed",
                                "Connection closed",
                            )
                        )
                    )

                    if not is_transient or attempt == max_retries - 1:
                        if isinstance(
                            e,
                            (
                                SSHException,
                                AuthenticationException,
                                BadHostKeyException,
                            ),
                        ):
                            raise
                        raise SSHException(f"Connection failed: {e}") from e

                    # Exponential backoff with jitter: 0.2s, 0.4s, 0.8s...
                    import random

                    wait = (0.2 * (2**attempt)) + (random.random() * 0.1)  # noqa: S311 # nosec  # fmt: skip
                    self._logger.debug(
                        f"Connection attempt {attempt + 1} failed: {e}. Retrying in {wait:.2f}s..."
                    )
                    await asyncio.sleep(wait)
        except Exception as e:
            self._connected = False
            if self._transport:
                await self._transport.close()
                self._transport = None

            if isinstance(e, asyncio.TimeoutError):
                raise SSHException(f"Connection timeout to {hostname}:{port}") from e
            if isinstance(
                e, (SSHException, AuthenticationException, BadHostKeyException)
            ):
                raise
            raise SSHException(f"Connection failed: {e}") from e

    def _verify_host_key(self) -> None:
        """
        Verify server host key according to policy.

        Raises:
            BadHostKeyException: If host key verification fails
        """
        if not self._transport:
            raise SSHException("No transport available")

        hostname = self._hostname or "unknown"
        # Match OpenSSH's [host]:port and hashed host conventions (see sync client).
        lookup_host = host_token(hostname, self._port)
        server_key = None

        try:
            # Get actual server host key from transport
            server_key = self._transport.get_server_host_key()

            if server_key is None:
                raise SSHException("No server host key received")

            # A key marked @revoked is refused outright, whatever the policy.
            if self._host_key_storage.is_revoked(hostname, self._port, server_key):
                raise BadHostKeyException(hostname, server_key)

            # Check all stored keys for this host (port-aware, hashed-aware).
            known_keys = self._host_key_storage.lookup(hostname, self._port)

            if not known_keys:
                # No known key - apply missing host key policy
                self._logger.debug(f"No known host key for {lookup_host}")

                try:
                    self._host_key_policy.missing_host_key(
                        self, lookup_host, server_key
                    )
                except BadHostKeyException:
                    # Policy rejected the key
                    raise
                except Exception as e:
                    raise SSHException(f"Host key policy error: {e}") from e
            else:
                # We have known keys - check if any match the server key
                self._logger.debug(f"Found known host key(s) for {hostname}")

                server_key_bytes = server_key.get_public_key_bytes()

                # RSA keys may be stored under any of three algorithm names
                # (ssh-rsa, rsa-sha2-256, rsa-sha2-512) that all share the same
                # underlying public key material. Broaden the filter so a key
                # stored as ssh-rsa is still recognised when the server presents
                # rsa-sha2-256, and vice versa.
                _RSA_ALGORITHMS = {"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"}
                if server_key.algorithm_name in _RSA_ALGORITHMS:
                    known_keys_of_type = [
                        k for k in known_keys if k.algorithm_name in _RSA_ALGORITHMS
                    ]
                else:
                    known_keys_of_type = [
                        k
                        for k in known_keys
                        if k.algorithm_name == server_key.algorithm_name
                    ]

                if known_keys_of_type:
                    if not any(
                        hmac.compare_digest(k.get_public_key_bytes(), server_key_bytes)
                        for k in known_keys_of_type
                    ):
                        raise BadHostKeyException(
                            hostname, server_key, known_keys_of_type[0]
                        )
                else:
                    # We have keys for this host, but not of this type.
                    # Standard behavior is to treat it as a new (missing) host key.
                    self._logger.debug(
                        f"No known {server_key.algorithm_name} host key for "
                        f"{lookup_host}"
                    )
                    try:
                        self._host_key_policy.missing_host_key(
                            self, lookup_host, server_key
                        )
                    except BadHostKeyException:
                        raise
                    except Exception as e:
                        raise SSHException(f"Host key policy error: {e}") from e

        except BadHostKeyException:
            raise
        except SSHException:
            raise
        except Exception as e:
            self._logger.error(f"Host key verification error: {e}")
            raise BadHostKeyException(hostname, server_key)

    async def _create_connection(
        self, hostname: str, port: int, timeout: float | None
    ) -> tuple[socket.socket, asyncio.StreamReader, asyncio.StreamWriter]:
        """
        Create socket connection to SSH server.

        Args:
            hostname: Server hostname
            port: Server port
            timeout: Connection timeout

        Returns:
            Tuple of (socket, reader, writer)
        """
        try:
            # Use asyncio to create connection
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, port), timeout=timeout
            )

            # Get the underlying socket and tune it for throughput.
            sock = writer.get_extra_info("socket")
            if sock is not None:
                # Disable Nagle's algorithm so small control packets are sent
                # immediately rather than coalesced (critical for handshake RTT).
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                # Larger kernel socket buffers reduce stalls on high-throughput transfers.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)  # 1 MB
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)  # 1 MB

            return sock, reader, writer

        except asyncio.TimeoutError as e:
            raise SSHException(f"Connection timeout to {hostname}:{port}") from e
        except Exception as e:
            raise SSHException(f"Failed to connect to {hostname}:{port}: {e}") from e

    async def exec_command(
        self, command: str, bufsize: int = -1, timeout: float | None = None
    ) -> tuple[Any, Any, Any]:
        """
        Execute command on remote server asynchronously.

        Args:
            command: Command to execute
            bufsize: Buffer size for streams
            timeout: Command timeout in seconds

        Returns:
            Tuple of (stdin, stdout, stderr) streams

        Raises:
            SSHException: If command execution fails
        """
        if not self._connected or not self._transport:
            raise SSHException("Not connected")

        try:
            # Open channel
            channel = await self._transport.open_channel("session")

            # Execute command
            await channel.exec_command(command)

            # Return channel file objects
            return (
                channel.makefile("wb", bufsize),
                channel.makefile("rb", bufsize),
                channel.makefile_stderr("rb", bufsize),
            )

        except Exception as e:
            if isinstance(e, SSHException):
                raise
            raise SSHException(f"Command execution failed: {e}") from e

    async def invoke_shell(self) -> Any:
        """
        Start interactive shell asynchronously.

        Returns:
            Channel for shell interaction

        Raises:
            SSHException: If shell invocation fails
        """
        if not self._connected or not self._transport:
            raise SSHException("Not connected")

        try:
            # Open channel
            channel = await self._transport.open_channel("session")

            # Invoke shell
            await channel.invoke_shell()

            return channel

        except Exception as e:
            if isinstance(e, SSHException):
                raise
            raise SSHException(f"Shell invocation failed: {e}") from e

    async def open_sftp(self) -> AsyncSFTPClient:
        """
        Open SFTP client asynchronously.

        Returns:
            Async SFTP client instance

        Raises:
            SSHException: If SFTP open fails
        """
        if not self._connected or not self._transport:
            raise SSHException("Not connected")

        try:
            # Open SFTP subsystem channel
            channel = await self._transport.open_channel("session")
            await channel.invoke_subsystem("sftp")

            # Create async SFTP client
            sftp_client = AsyncSFTPClient(channel)
            await sftp_client._initialize()

            return sftp_client

        except Exception as e:
            if isinstance(e, SSHException):
                raise
            raise SSHException(f"SFTP open failed: {e}") from e

    async def auth_password(self, username: str, password: str) -> None:
        """
        Authenticate using password asynchronously.

        Args:
            username: Username for authentication
            password: Password for authentication

        Raises:
            AuthenticationException: If authentication fails
        """
        if not self._transport:
            raise SSHException("No transport available")

        if not await self._transport.auth_password(username, password):
            raise AuthenticationException("Password authentication failed")

    async def auth_publickey(
        self,
        username: str,
        pkey: Any | None = None,
        key_filename: str | list[str] | None = None,
        password: str | None = None,
    ) -> None:
        """
        Authenticate using public key asynchronously.

        Args:
            username: Username for authentication
            pkey: Private key instance
            key_filename: Path to private key file(s)
            password: Optional password for encrypted private keys

        Raises:
            AuthenticationException: If authentication fails
        """
        if not self._transport:
            raise SSHException("No transport available")

        # Load key(s) from file if provided
        if key_filename:
            from ..crypto.pkey import PKey

            filenames = (
                [key_filename] if isinstance(key_filename, str) else key_filename
            )
            load_errors: list[str] = []
            last_load_error: Exception | None = None
            for filename in filenames:
                try:
                    # Run in thread as it does I/O
                    pkey = await asyncio.to_thread(
                        PKey.from_private_key_file, filename, password
                    )
                except Exception as e:
                    load_errors.append(f"{filename}: {e}")
                    last_load_error = e
                    self._logger.warning(f"Could not load private key {filename}: {e}")
                    continue
                try:
                    if await self._transport.auth_publickey(username, pkey):
                        return
                except Exception as e:
                    self._logger.debug(
                        f"Failed to authenticate with key {filename}: {e}"
                    )

            if not pkey:
                raise _KeyLoadError(
                    f"could not load private key {'; '.join(load_errors)}"
                ) from last_load_error

        if pkey is None:
            raise AuthenticationException("No private key provided")

        if not await self._transport.auth_publickey(username, pkey):
            raise AuthenticationException("Public key authentication failed")

    async def auth_keyboard_interactive(
        self,
        username: str,
        handler: Callable[[str, str, list[tuple[str, bool]]], Any] | None = None,
    ) -> None:
        """Authenticate using keyboard-interactive method asynchronously."""
        if not self._transport:
            raise SSHException("No transport available")

        # Use console_handler by default
        from ..auth.keyboard_interactive import console_handler

        handler = handler or console_handler

        if not await self._transport.auth_keyboard_interactive(username, handler):
            raise AuthenticationException("Keyboard-interactive authentication failed")

    async def auth_gssapi(
        self,
        username: str,
        gss_host: str | None = None,
        gss_deleg_creds: bool = False,
    ) -> None:
        """Authenticate using GSSAPI (Kerberos) asynchronously."""
        if not self._transport:
            raise SSHException("No transport available")

        if not await self._transport.auth_gssapi(username, gss_host, gss_deleg_creds):
            raise AuthenticationException("GSSAPI authentication failed")

    async def _authenticate(
        self,
        username: str,
        password: str | None = None,
        pkey: _PKey | None = None,
        key_filename: str | list[str] | None = None,
        key_password: str | None = None,
        gss_auth: bool = False,
        gss_host: str | None = None,
        gss_deleg_creds: bool = False,
        keyboard_interactive_handler: Callable[
            [str, str, list[tuple[str, bool]]], list[str]
        ]
        | None = None,
    ) -> None:
        """Internal helper to guide authentication flow."""
        if not self._transport:
            raise SSHException("No transport available")

        authenticated = False
        # Why key_filename could not be used, reported if every method fails.
        key_load_error: _KeyLoadError | None = None

        # Try GSSAPI if requested
        if gss_auth and not authenticated:
            try:
                # Kerberos needs the host name, not the peer IP address.
                await self.auth_gssapi(
                    username, gss_host or self._hostname, gss_deleg_creds
                )
                authenticated = True
            except Exception as e:
                self._logger.debug(f"GSSAPI authentication failed: {e}")

        # Try Public Key
        if (pkey or key_filename) and not authenticated:
            try:
                await self.auth_publickey(
                    username,
                    pkey=pkey,
                    key_filename=key_filename,
                    password=key_password if key_password is not None else password,
                )
                authenticated = True
            except _KeyLoadError as e:
                key_load_error = e
            except Exception as e:
                self._logger.debug(f"Public key authentication failed: {e}")

        # Try Password
        if password and not authenticated:
            try:
                await self.auth_password(username, password)
                authenticated = True
            except Exception as e:
                self._logger.debug(f"Password authentication failed: {e}")

        # Try keyboard-interactive if a handler was provided and nothing else worked
        if keyboard_interactive_handler and not authenticated:
            try:
                self._logger.debug(
                    f"Attempting keyboard-interactive authentication for {username}"
                )
                await self.auth_keyboard_interactive(
                    username, keyboard_interactive_handler
                )
                authenticated = True
            except Exception as e:
                self._logger.debug(f"Keyboard-interactive authentication failed: {e}")

        if not authenticated:
            message = f"Authentication failed for user {username}"
            if key_load_error is not None:
                raise AuthenticationException(
                    f"{message} ({key_load_error})"
                ) from key_load_error.__cause__
            raise AuthenticationException(message)

    async def create_local_port_forward(
        self,
        local_port: int,
        remote_host: str,
        remote_port: int,
        local_host: str = "127.0.0.1",
    ) -> str:
        """
        Create local port forwarding tunnel asynchronously.

        Args:
            local_port: Local port to listen on
            remote_host: Remote host to connect to
            remote_port: Remote port to connect to
            local_host: Local interface to bind to

        Returns:
            Tunnel ID for management
        """
        if not self._connected or not self._transport:
            raise SSHException("Not connected")

        manager = self._transport.get_port_forwarding_manager()
        return await manager.create_local_tunnel(
            local_port, remote_host, remote_port, local_host
        )

    async def create_remote_port_forward(
        self,
        remote_port: int,
        local_host: str,
        local_port: int,
        remote_host: str = "",
    ) -> str:
        """
        Create remote port forwarding tunnel asynchronously.

        Args:
            remote_port: Remote port to listen on
            local_host: Local host to connect to
            local_port: Local port to connect to
            remote_host: Remote interface to bind to

        Returns:
            Tunnel ID for management
        """
        if not self._connected or not self._transport:
            raise SSHException("Not connected")

        manager = self._transport.get_port_forwarding_manager()
        return await manager.create_remote_tunnel(
            remote_port, local_host, local_port, remote_host
        )

    async def close_port_forward(self, tunnel_id: str) -> None:
        """
        Close port forwarding tunnel asynchronously.

        Args:
            tunnel_id: Tunnel identifier
        """
        if self._transport:
            manager = self._transport.get_port_forwarding_manager()
            await manager.close_tunnel(tunnel_id)

    def get_port_forwards(self) -> dict[str, Any]:
        """
        Get all active port forwarding tunnels.

        Returns:
            Dictionary mapping tunnel IDs to tunnel objects
        """
        if self._transport:
            manager = self._transport.get_port_forwarding_manager()
            return manager.get_all_tunnels()
        return {}

    def set_missing_host_key_policy(self, policy: MissingHostKeyPolicy) -> None:
        """
        Set policy for handling unknown host keys.

        Args:
            policy: Host key policy instance
        """
        self._host_key_policy = policy

    def set_host_key_storage(self, storage: HostKeyStorage) -> None:
        """
        Set host key storage instance.

        Args:
            storage: Host key storage to use
        """
        self._host_key_storage = storage

    async def load_host_keys(self, filename: str) -> None:
        """
        Load host keys from a file.

        Args:
            filename: Path to known_hosts file
        """
        if not self._host_key_storage:
            self._host_key_storage = HostKeyStorage(filename)
        else:
            await asyncio.to_thread(self._host_key_storage.load, filename)

    async def load_system_host_keys(self) -> None:
        """
        Load host keys from system default locations.
        """
        # Common locations
        import os

        paths = [
            os.path.expanduser("~/.ssh/known_hosts"),
            os.path.expanduser("~/.ssh/known_hosts2"),
            "/etc/ssh/ssh_known_hosts",
            "/etc/ssh/ssh_known_hosts2",
        ]
        for path in paths:
            if await asyncio.to_thread(os.path.exists, path):
                await self.load_host_keys(path)

    async def save_host_keys(self, filename: str) -> None:
        """
        Save host keys to a file.

        Args:
            filename: Path to save known_hosts
        """
        if not self._host_key_storage or self._host_key_storage._filename != filename:
            old_storage = self._host_key_storage
            self._host_key_storage = HostKeyStorage(filename)
            if old_storage:
                self._host_key_storage._keys = old_storage._keys

        # save() is sync, run in thread
        await asyncio.to_thread(self._host_key_storage.save)

    def get_host_key_storage(self) -> HostKeyStorage:
        """
        Get host key storage instance.

        Returns:
            Current host key storage
        """
        return self._host_key_storage

    def get_host_keys(self) -> HostKeyStorage:
        """
        Alias for get_host_key_storage().

        Returns:
            Current host key storage
        """
        return self.get_host_key_storage()

    async def close(self) -> None:
        """Close SSH connection and cleanup resources."""
        if self._transport:
            # Stop port forwards first: their listening sockets would otherwise
            # stay bound after the connection is gone.
            manager = self._transport._port_forwarding_manager
            if manager is not None:
                try:
                    await manager.close_all_tunnels()
                except Exception as e:
                    self._logger.warning(f"Error closing port forwarding tunnels: {e}")
            await self._transport.close()
            self._transport = None

        self._connected = False
        self._hostname = None
        self._port = 22
        self._username = None

    async def __aenter__(self) -> AsyncSSHClient:
        """Async context manager entry."""
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Async context manager exit."""
        await self.close()

    @property
    def connected(self) -> bool:
        """Check if client is connected (and the connection is still up)."""
        return (
            self._connected and self._transport is not None and self._transport.active
        )

    @property
    def hostname(self) -> str | None:
        """Get connected hostname."""
        return self._hostname

    @property
    def port(self) -> int:
        """Get connected port."""
        return self._port

    @property
    def username(self) -> str | None:
        """Get authenticated username."""
        return self._username
