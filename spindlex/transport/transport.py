"""
SSH Transport Layer Implementation

Core SSH transport functionality including protocol handshake, key exchange,
authentication, and secure packet transmission.
"""

import hmac
import logging
import os
import socket
import statistics
import struct
import threading
import time
from collections import deque
from time import perf_counter
from typing import TYPE_CHECKING, Any, Optional, Union

if TYPE_CHECKING:
    from .forwarding import PortForwardingManager

from ..crypto.backend import default_crypto_backend
from ..exceptions import (
    AuthenticationException,
    ConfigurationException,
    ProtocolException,
    SSHException,
    TransportException,
)
from ..protocol.constants import (
    AUTH_FAILED,
    AUTH_KEYBOARD_INTERACTIVE,
    AUTH_PARTIAL,
    AUTH_PASSWORD,
    AUTH_PUBLICKEY,
    AUTH_SUCCESSFUL,
    CHANNEL_DIRECT_TCPIP,
    CHANNEL_FORWARDED_TCPIP,
    CHANNEL_SESSION,
    COMPRESS_NONE,
    DEFAULT_AUTH_TIMEOUT,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_MAX_PACKET_SIZE,
    DEFAULT_WINDOW_SIZE,
    KEX_COOKIE_SIZE,
    MAX_AUTH_ATTEMPTS,
    MAX_CHANNELS,
    MAX_PACKET_SIZE,
    MAX_QUEUE_SIZE,
    MAX_VERSION_LINE_LENGTH,
    MIN_PACKET_SIZE,
    MIN_PADDING_SIZE,
    MSG_CHANNEL_CLOSE,
    MSG_CHANNEL_DATA,
    MSG_CHANNEL_EOF,
    MSG_CHANNEL_EXTENDED_DATA,
    MSG_CHANNEL_FAILURE,
    MSG_CHANNEL_OPEN,
    MSG_CHANNEL_OPEN_CONFIRMATION,
    MSG_CHANNEL_OPEN_FAILURE,
    MSG_CHANNEL_REQUEST,
    MSG_CHANNEL_SUCCESS,
    MSG_CHANNEL_WINDOW_ADJUST,
    MSG_DEBUG,
    MSG_DISCONNECT,
    MSG_EXT_INFO,
    MSG_GLOBAL_REQUEST,
    MSG_IGNORE,
    MSG_KEXDH_INIT,
    MSG_KEXDH_REPLY,
    MSG_KEXINIT,
    MSG_NEWKEYS,
    MSG_REQUEST_FAILURE,
    MSG_REQUEST_SUCCESS,
    MSG_SERVICE_ACCEPT,
    MSG_SERVICE_REQUEST,
    MSG_UNIMPLEMENTED,
    MSG_USERAUTH_BANNER,
    MSG_USERAUTH_FAILURE,
    MSG_USERAUTH_INFO_RESPONSE,
    MSG_USERAUTH_PK_OK,
    MSG_USERAUTH_REQUEST,
    MSG_USERAUTH_SUCCESS,
    PACKET_LENGTH_SIZE,
    PADDING_LENGTH_SIZE,
    REKEY_SEQUENCE_THRESHOLD,
    SERVICE_CONNECTION,
    SERVICE_USERAUTH,
    SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
    SSH_DISCONNECT_PROTOCOL_ERROR,
    SSH_DISCONNECT_SERVICE_NOT_AVAILABLE,
    SSH_EXTENDED_DATA_STDERR,
    SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
    SSH_OPEN_CONNECT_FAILED,
    SSH_OPEN_RESOURCE_SHORTAGE,
    SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
    SSH_STRING_ENCODING,
    create_version_string,
    is_supported_version,
    parse_version_string,
)
from ..protocol.messages import (
    ChannelCloseMessage,
    ChannelDataMessage,
    ChannelOpenConfirmationMessage,
    ChannelOpenFailureMessage,
    ChannelOpenMessage,
    DisconnectMessage,
    KexInitMessage,
    Message,
    ServiceAcceptMessage,
    ServiceRequestMessage,
    UserAuthBannerMessage,
    UserAuthFailureMessage,
    UserAuthInfoRequestMessage,
    UserAuthInfoResponseMessage,
    UserAuthRequestMessage,
    UserAuthSuccessMessage,
)
from ..protocol.utils import (
    extract_message_from_packet,
    read_boolean,
    read_string,
    read_uint32,
    write_boolean,
    write_byte,
    write_string,
    write_uint32,
)
from .channel import Channel
from .kex import KeyExchange

_CIPHER_BLOCK_SIZES = {
    "chacha20-poly1305@openssh.com": 8,
    "aes128-ctr": 16,
    "aes192-ctr": 16,
    "aes256-ctr": 16,
}

_AEAD_CIPHERS: frozenset[str] = frozenset(["chacha20-poly1305@openssh.com"])

# Public-key signature algorithms the server verifies (server-sig-algs).
_SERVER_SIG_ALGS = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
)

# How long to keep waiting for the rest of a packet that has started arriving
# when the socket times out (see Transport._recv_bytes).
_MID_PACKET_TIMEOUT = 60.0


def _validate_timeout(timeout: Optional[float]) -> None:
    """Reject a connection or handshake timeout that cannot work.

    A socket timeout of 0 means "do not wait", so a handshake with it fails
    before the peer can answer; a negative timeout is invalid. ``None`` keeps
    the default.
    """
    if timeout is not None and timeout <= 0:
        raise ConfigurationException(
            f"timeout must be a positive number of seconds or None, got {timeout!r}"
        )


class PacketProfiler:
    """
    Optional per-stage packet timing. Activated by setting SPINDLEX_PROFILE=1.

    Records build / encrypt / socket-write latencies for every packet sent
    through _send_message, then reports median and P95 via summary().
    """

    __slots__ = ("build", "encrypt", "write")

    def __init__(self) -> None:
        self.build: list[float] = []
        self.encrypt: list[float] = []
        self.write: list[float] = []

    def record(self, build_s: float, encrypt_s: float, write_s: float) -> None:
        self.build.append(build_s)
        self.encrypt.append(encrypt_s)
        self.write.append(write_s)

    def reset(self) -> None:
        self.build.clear()
        self.encrypt.clear()
        self.write.clear()

    def summary(self, pct: int = 95) -> str:
        n = len(self.build)
        if n == 0:
            return "PacketProfiler: no samples"

        def _stats(samples: list[float]) -> tuple[float, float]:
            s = sorted(samples)
            med = statistics.median(s)
            idx = max(0, int(len(s) * pct / 100) - 1)
            return med * 1e6, s[idx] * 1e6

        b_med, b_p = _stats(self.build)
        e_med, e_p = _stats(self.encrypt)
        w_med, w_p = _stats(self.write)
        total_med = b_med + e_med + w_med
        total_p = b_p + e_p + w_p
        return (
            f"PacketProfiler ({n} packets) - median / P{pct} in µs:\n"
            f"  build:   {b_med:7.1f} / {b_p:7.1f}\n"
            f"  encrypt: {e_med:7.1f} / {e_p:7.1f}\n"
            f"  write:   {w_med:7.1f} / {w_p:7.1f}\n"
            f"  total:   {total_med:7.1f} / {total_p:7.1f}"
        )


class HandledMessage:
    """Sentinel for messages handled internally by the transport."""

    msg_type = 0
    _data = b""


class Transport:
    """
    SSH transport layer implementation.

    Manages SSH protocol handshake, key exchange, authentication,
    and secure packet transmission according to RFC 4251-4254.
    """

    def __init__(
        self,
        sock: socket.socket,
        rekey_bytes_limit: Optional[int] = None,
        rekey_time_limit: Optional[float] = None,
    ) -> None:
        """
        Initialize transport with socket connection.

        Args:
            sock: Connected socket for SSH communication
            rekey_bytes_limit: Number of bytes before rekeying (default: 1GB)
            rekey_time_limit: Seconds before rekeying (default: 1 hour)
        """
        self._socket = sock
        self._active = False
        self._server_mode = False
        self._channels: dict[int, Channel] = {}
        self._next_channel_id = 0

        # Connection state
        self._authenticated = False
        self._session_id: Optional[bytes] = None
        self._server_version: Optional[str] = None
        self._client_version: Optional[str] = None
        self._remote_version: Optional[str] = None

        # Crypto state
        self._crypto_backend = default_crypto_backend
        self._encryption_key_c2s: Optional[bytes] = None
        self._encryption_key_s2c: Optional[bytes] = None
        self._mac_key_c2s: Optional[bytes] = None
        self._mac_key_s2c: Optional[bytes] = None
        self._iv_c2s: Optional[bytes] = None
        self._iv_s2c: Optional[bytes] = None
        self._cipher_c2s: Optional[str] = None
        self._cipher_s2c: Optional[str] = None
        self._mac_c2s: Optional[str] = None
        self._mac_s2c: Optional[str] = None

        # Active crypto state (updated only on NEWKEYS)
        self._mac_key_in_active: Optional[bytes] = None
        self._mac_key_out_active: Optional[bytes] = None
        self._mac_in_active: Optional[str] = None
        self._mac_out_active: Optional[str] = None

        # Rekeying policy (configurable)
        self._rekey_bytes_limit = rekey_bytes_limit or (
            1024 * 1024 * 1024
        )  # 1GB default
        self._rekey_time_limit = rekey_time_limit or 3600  # 1 hour default

        # Cipher instances
        self._encryptor_instance: Optional[Any] = None
        self._decryptor_instance: Optional[Any] = None
        self._chacha20_key_out: Optional[bytes] = None
        self._chacha20_key_in: Optional[bytes] = None

        self._sequence_number_in = 0
        self._sequence_number_out = 0
        self._packet_buffer = bytearray()
        # Lock ordering contract - to prevent ABBA deadlock, always acquire in this order:
        #   1. _read_lock  (socket-level serialisation; held while reading a packet)
        #   2. _lock       (state-level serialisation; held while mutating transport state)
        # Never acquire _read_lock while already holding _lock.
        self._lock = threading.RLock()
        self._read_lock = threading.RLock()
        self._kex_condition = threading.Condition(self._lock)
        self._server_host_key_blob: Optional[bytes] = None
        # Server side: EXT_INFO is only allowed after the first NEWKEYS.
        self._ext_info_sent = False
        # Exact bytes of the peer's last KEXINIT payload, captured on the wire.
        # The exchange hash must use these verbatim; a re-serialised copy of the
        # parsed message can differ (dropped empty tokens, zeroed reserved
        # field) and break signature verification.
        self._peer_kexinit_raw: Optional[bytes] = None

        self._kex_in_progress = False
        self._kex = KeyExchange(self)
        self._bytes_since_rekey = 0
        self._last_rekey_time = time.monotonic()

        # Timeouts
        self._connect_timeout: float = float(DEFAULT_CONNECT_TIMEOUT)
        self._auth_timeout: float = float(DEFAULT_AUTH_TIMEOUT)

        # Authentication state
        self._userauth_service_requested = False
        # Server-side brute-force guard: count failed auth attempts and cut the
        # connection off once MAX_AUTH_ATTEMPTS is reached (like OpenSSH's
        # MaxAuthTries).
        self._auth_failures = 0
        self._max_auth_attempts = MAX_AUTH_ATTEMPTS
        # Server side: the banner is sent once, before the first auth reply.
        self._banner_sent = False
        # Server side: SERVICE_ACCEPT for ssh-userauth has been sent.
        self._userauth_service_accepted = False
        # Server side: username of a keyboard-interactive exchange waiting for
        # the client's INFO_RESPONSE.
        self._kbd_interactive_user: Optional[str] = None
        # Username the peer authenticated as (server side), or None.
        self._auth_username: Optional[str] = None

        # Server interface for authentication callbacks
        self._server_interface: Optional[Any] = None

        # Port forwarding
        self._port_forwarding_manager: Optional[PortForwardingManager] = None

        # Message dispatching
        self._message_queue: deque[Message] = deque()
        self._timeout: Optional[float] = 10.0

        self._logger = logging.getLogger(__name__)
        self._strict_kex = False
        self._stop_event = threading.Event()
        self._kex_thread: Optional[threading.Thread] = None
        self._server_key: Optional[Any] = None

        self._buffer_size = 32768
        env_buffer_size = os.environ.get("SPINDLEX_BUFFER_SIZE")
        if env_buffer_size:
            try:
                self._buffer_size = max(4096, int(env_buffer_size))
            except (ValueError, TypeError):
                pass

        self._profiler: Optional[PacketProfiler] = (
            PacketProfiler() if os.environ.get("SPINDLEX_PROFILE") == "1" else None
        )

        # Set when a packet could not be completed; the byte stream cannot be
        # resynchronised after that.
        self._stream_desynchronised = False

    def get_timeout(self) -> Optional[float]:
        """
        Get transport timeout.

        Returns:
            Current timeout in seconds, or None if no timeout
        """
        return self._socket.gettimeout()

    def set_timeout(self, timeout: Optional[float]) -> None:
        """Set default timeout for transport operations."""
        self._timeout = timeout
        if self._socket:
            self._socket.settimeout(timeout)

    def set_rekey_policy(
        self, bytes_limit: Optional[int] = None, time_limit: Optional[float] = None
    ) -> None:
        """
        Configure rekeying thresholds.

        Args:
            bytes_limit: Number of bytes before rekeying (default: 1GB)
            time_limit: Seconds before rekeying (default: 1 hour)
        """
        if bytes_limit is not None:
            self._rekey_bytes_limit = bytes_limit
        if time_limit is not None:
            self._rekey_time_limit = time_limit

    def start_client(self, timeout: Optional[float] = None) -> None:
        """
        Start SSH client transport.

        Args:
            timeout: Handshake timeout in seconds (positive), or None for the
                default

        Raises:
            ConfigurationException: If timeout is zero or negative
            TransportException: If client start fails
        """
        _validate_timeout(timeout)
        if timeout is not None:
            self._connect_timeout = timeout

        try:
            with self._read_lock:
                with self._lock:
                    if self._active:
                        raise TransportException("Transport already active")

                    self._server_mode = False
                    self._client_version = create_version_string()

                    # Set socket timeout for handshake
                    old_timeout = self._socket.gettimeout()
                    self._socket.settimeout(self._connect_timeout)

                    try:
                        # Perform SSH handshake
                        self._logger.debug("Starting handshake...")
                        self._do_handshake()
                        self._logger.debug("Handshake complete.")

                    finally:
                        # Restore original socket timeout
                        try:
                            if self._socket and self._socket.fileno() != -1:
                                self._socket.settimeout(old_timeout)
                        except (OSError, AttributeError):
                            pass

                # Start key exchange (WITHOUT holding _lock)
                self._logger.debug("Starting KEX...")
                self._start_kex()
                self._logger.debug("KEX complete.")

                with self._lock:
                    self._active = True

        except (OSError, struct.error, SSHException) as e:
            self.close()
            if isinstance(e, SSHException):
                raise
            raise TransportException(f"Client start failed: {e}") from e

    def start_server(self, server_key: Any, timeout: Optional[float] = None) -> None:
        """
        Start SSH server transport.

        Args:
            server_key: Server's private key
            timeout: Handshake timeout in seconds (positive), or None for the
                default

        Raises:
            ConfigurationException: If timeout is zero or negative
            TransportException: If server start fails
        """
        _validate_timeout(timeout)
        if timeout is not None:
            self._connect_timeout = timeout

        try:
            with self._read_lock:
                with self._lock:
                    if self._active:
                        raise TransportException("Transport already active")

                    self._server_mode = True
                    self._server_key = server_key
                    self._server_version = create_version_string()

                    # Set socket timeout for handshake
                    old_timeout = self._socket.gettimeout()
                    self._socket.settimeout(self._connect_timeout)

                    try:
                        # Perform SSH handshake
                        self._logger.debug("Starting handshake...")
                        self._do_handshake()
                        self._logger.debug("Handshake complete.")

                    finally:
                        # Restore original socket timeout
                        try:
                            if self._socket and self._socket.fileno() != -1:
                                self._socket.settimeout(old_timeout)
                        except (OSError, AttributeError):
                            pass

                # Start key exchange (WITHOUT holding _lock)
                self._logger.debug("Starting KEX...")
                self._start_kex()
                self._logger.debug("KEX complete.")

                with self._lock:
                    self._active = True

        except (OSError, struct.error, SSHException) as e:
            self.close()
            if isinstance(e, SSHException):
                raise
            raise TransportException(f"Server start failed: {e}") from e

    def auth_password(self, username: str, password: str) -> bool:
        """
        Authenticate using password.

        Args:
            username: Username for authentication
            password: Password for authentication

        Returns:
            True if authentication successful

        Raises:
            AuthenticationException: If authentication fails
        """
        if not self._active:
            raise AuthenticationException("Transport not active")

        if self._authenticated:
            return True

        # Request ssh-userauth service if not already done
        if not self._userauth_service_requested:
            self._request_userauth_service()

        from ..auth.password import PasswordAuth

        auth = PasswordAuth(self)
        msg = auth.authenticate(username, password)
        return self._handle_auth_response_message(msg)

    def auth_publickey(self, username: str, key: Any) -> bool:
        """
        Authenticate using public key.

        Args:
            username: Username for authentication
            key: Private key for authentication

        Returns:
            True if authentication successful

        Raises:
            AuthenticationException: If authentication fails
        """
        if not self._active:
            raise AuthenticationException("Transport not active")

        if self._authenticated:
            return True

        # Request ssh-userauth service if not already done
        if not self._userauth_service_requested:
            self._request_userauth_service()

        from ..auth.publickey import PublicKeyAuth

        auth = PublicKeyAuth(self)
        msg = auth.authenticate(username, key)
        return self._handle_auth_response_message(msg)

    def auth_keyboard_interactive(self, username: str, handler: Any) -> bool:
        """
        Authenticate using keyboard-interactive method.

        Args:
            username: Username for authentication
            handler: Callback function to handle prompts

        Returns:
            True if authentication successful

        Raises:
            AuthenticationException: If authentication fails
        """
        if not self._active:
            raise AuthenticationException("Transport not active")

        if self._authenticated:
            return True

        try:
            # Request ssh-userauth service if not already done
            if not self._userauth_service_requested:
                self._request_userauth_service()

            from ..auth.keyboard_interactive import KeyboardInteractiveAuth

            # Send initial keyboard-interactive request
            auth_request = UserAuthRequestMessage(
                username=username,
                service=SERVICE_CONNECTION,
                method=AUTH_KEYBOARD_INTERACTIVE,
                method_data=self._build_keyboard_interactive_data(),
            )

            self._send_message(auth_request)

            # Perform interactive authentication
            ki_auth = KeyboardInteractiveAuth(self)
            result = ki_auth.authenticate(username, handler)

            if result:
                self._authenticated = True

            return result

        except (OSError, struct.error, SSHException) as e:
            if isinstance(e, AuthenticationException):
                raise
            raise AuthenticationException(
                f"Keyboard-interactive authentication failed: {e}"
            )

    def _build_keyboard_interactive_data(self) -> bytes:
        """Build keyboard-interactive authentication method data."""
        data = bytearray()
        data.extend(write_string(""))  # language tag
        data.extend(write_string(""))  # submethods
        return bytes(data)

    def auth_gssapi(
        self,
        username: str,
        gss_host: Optional[str] = None,
        gss_deleg_creds: bool = False,
    ) -> bool:
        """
        Authenticate using GSSAPI method.

        Args:
            username: Username for authentication
            gss_host: GSSAPI hostname (optional)
            gss_deleg_creds: Whether to delegate credentials

        Returns:
            True if authentication successful

        Raises:
            AuthenticationException: If authentication fails
        """
        if not self._active:
            raise AuthenticationException("Transport not active")

        if self._authenticated:
            return True

        try:
            from ..auth.gssapi import GSSAPIAuth

            # Create GSSAPI authenticator
            gssapi_auth = GSSAPIAuth(self)

            # Perform GSSAPI authentication
            result = gssapi_auth.authenticate(username, gss_host, gss_deleg_creds)

            # Clean up GSSAPI resources
            gssapi_auth.cleanup()

            return result

        except ImportError:
            raise AuthenticationException("GSSAPI authentication not available")
        except (OSError, struct.error, SSHException) as e:
            if isinstance(e, AuthenticationException):
                raise
            raise AuthenticationException(f"GSSAPI authentication failed: {e}") from e

    def _request_userauth_service(self) -> None:
        """Request ssh-userauth service."""
        if self._userauth_service_requested:
            return

        service_request = ServiceRequestMessage(SERVICE_USERAUTH)
        self._send_message(service_request)

        # Wait for service accept
        msg = self._expect_message(MSG_SERVICE_ACCEPT)
        if not isinstance(msg, ServiceAcceptMessage):
            raise AuthenticationException(
                f"Expected SERVICE_ACCEPT, got {type(msg).__name__}"
            )

        if msg.service_name != SERVICE_USERAUTH:
            raise AuthenticationException(f"Service not accepted: {msg.service_name}")

        self._userauth_service_requested = True

    def _handle_auth_response_message(self, msg: Message) -> bool:
        """
        Handle a specific authentication response message.

        Args:
            msg: MSG_USERAUTH_SUCCESS or MSG_USERAUTH_FAILURE

        Returns:
            True if success

        Raises:
            AuthenticationException: If failure or unexpected message
        """
        if isinstance(msg, UserAuthSuccessMessage):
            self._authenticated = True
            return True
        elif isinstance(msg, UserAuthFailureMessage):
            # Check if partial success
            if msg.partial_success:
                raise AuthenticationException(
                    f"Partial success - additional methods required: {', '.join(msg.authentications)}",
                    allowed_methods=list(msg.authentications),
                )
            else:
                return False
        elif msg.msg_type == MSG_USERAUTH_SUCCESS:
            self._authenticated = True
            return True
        elif msg.msg_type == MSG_USERAUTH_FAILURE:
            # Re-unpack as UserAuthFailureMessage to check partial_success
            auth_msg: UserAuthFailureMessage
            if not isinstance(msg, UserAuthFailureMessage):
                auth_msg = UserAuthFailureMessage.unpack(msg.pack())  # type: ignore[assignment]
            else:
                auth_msg = msg

            if auth_msg.partial_success:
                raise AuthenticationException(
                    f"Partial success - additional methods required: {', '.join(auth_msg.authentications)}"
                )
            return False
        else:
            raise AuthenticationException(
                f"Unexpected authentication response: {type(msg).__name__} (type {msg.msg_type})"
            )

    def _handle_auth_response(self) -> bool:
        """Receive and handle authentication response message."""
        msg = self._expect_message(MSG_USERAUTH_SUCCESS, MSG_USERAUTH_FAILURE)
        return self._handle_auth_response_message(msg)

    def open_channel(
        self, kind: str, dest_addr: Optional[tuple[str, int]] = None
    ) -> Channel:
        """
        Open new SSH channel.

        Args:
            kind: Channel type (session, direct-tcpip, etc.)
            dest_addr: Destination address for forwarding channels

        Returns:
            New Channel instance

        Raises:
            TransportException: If channel creation fails
        """
        if not self._active:
            raise TransportException("Transport not active")

        if not self._authenticated:
            raise TransportException("Transport not authenticated")

        with self._lock:
            # Check channel limit
            if len(self._channels) >= MAX_CHANNELS:
                raise TransportException("Maximum number of channels reached")

            channel_id = self._allocate_channel_id()

            # Create channel instance
            channel = Channel(self, channel_id)

            # Register channel BEFORE sending open request to avoid race
            self._channels[channel_id] = channel

        try:
            # Build channel open message
            type_specific_data = b""
            if kind == CHANNEL_DIRECT_TCPIP and dest_addr:
                type_specific_data = self._build_direct_tcpip_data(dest_addr)

            open_msg = ChannelOpenMessage(
                channel_type=kind,
                sender_channel=channel_id,
                initial_window_size=DEFAULT_WINDOW_SIZE,
                maximum_packet_size=DEFAULT_MAX_PACKET_SIZE,
                type_specific_data=type_specific_data,
            )

            # Send channel open request
            self._send_message(open_msg)

            # Wait for response (CRITICAL: release lock before calling _expect_message)
            response = self._expect_message(
                MSG_CHANNEL_OPEN_CONFIRMATION,
                MSG_CHANNEL_OPEN_FAILURE,
                channel_id=channel_id,
            )

            if isinstance(response, ChannelOpenConfirmationMessage):
                # Channel opened successfully
                with self._lock:
                    channel._remote_channel_id = response.sender_channel
                    channel._remote_window_size = response.initial_window_size
                    channel._remote_max_packet_size = response.maximum_packet_size
                    channel._local_window_size = DEFAULT_WINDOW_SIZE
                    channel._local_max_packet_size = DEFAULT_MAX_PACKET_SIZE

                return channel

            elif isinstance(response, ChannelOpenFailureMessage):
                # Channel open failed - remove from channels
                with self._lock:
                    if channel_id in self._channels:
                        del self._channels[channel_id]
                raise TransportException(
                    f"Channel open failed: {response.description} (code: {response.reason_code})"
                )

            else:
                # Unexpected response - remove from channels
                with self._lock:
                    if channel_id in self._channels:
                        del self._channels[channel_id]
                raise TransportException(
                    f"Unexpected response to channel open: {type(response).__name__}"
                )

        except (OSError, struct.error, SSHException) as e:
            # Cleanup on error
            with self._lock:
                if channel_id in self._channels:
                    del self._channels[channel_id]
            if isinstance(e, SSHException):
                raise
            raise TransportException(f"Failed to open channel: {e}") from e

    def _allocate_channel_id(self) -> int:
        """Return a free local channel number (call with ``self._lock`` held
        and fewer than MAX_CHANNELS channels open).

        A number stays reserved until both sides have closed the channel, so
        a new channel never takes over one that is still live.
        """
        channel_id = self._next_channel_id
        while channel_id in self._channels:
            channel_id = (channel_id + 1) % MAX_CHANNELS
        self._next_channel_id = (channel_id + 1) % MAX_CHANNELS
        return channel_id

    def _build_direct_tcpip_data(self, dest_addr: tuple[str, int]) -> bytes:
        """Build type-specific data for direct-tcpip channel."""
        try:
            sockname = self._socket.getsockname()
            originator_ip = sockname[0]
            originator_port = sockname[1]
        except OSError:
            originator_ip = "127.0.0.1"
            originator_port = 0
        data = bytearray()
        data.extend(write_string(dest_addr[0]))  # destination host
        data.extend(write_uint32(dest_addr[1]))  # destination port
        data.extend(write_string(originator_ip))  # originator IP
        data.extend(write_uint32(originator_port))  # originator port (RFC 4254 §7.2)
        return bytes(data)

    def _close_channel(self, channel_id: int) -> None:
        """
        Send SSH_MSG_CHANNEL_CLOSE for a channel (once) and release its number.

        The local channel number is only released once both sides have sent
        CLOSE (RFC 4254 s5.3); until the peer's CLOSE arrives the entry stays
        registered so a late CLOSE cannot hit a new channel that reused the id.

        Args:
            channel_id: Channel ID to close
        """
        with self._lock:
            channel = self._channels.get(channel_id)
            if channel is None:
                return

            if getattr(channel, "_handling_request", False):
                # Sent once the reply to the request being handled is out.
                channel._close_deferred = True
                return

            if not channel._close_sent and channel._remote_channel_id is not None:
                channel._close_sent = True
                if self._active:
                    try:
                        close_msg = ChannelCloseMessage(channel._remote_channel_id)
                        self._send_message(close_msg)
                    except (OSError, TransportException):
                        pass  # Ignore errors during close

            if channel._close_received or channel._remote_channel_id is None:
                del self._channels[channel_id]
                if self._server_mode and self._server_interface is not None:
                    try:
                        self._server_interface.on_channel_closed(channel)
                    except Exception as e:  # application callback
                        self._logger.warning(f"on_channel_closed failed: {e}")

    def _handle_channel_message(self, msg: Message) -> None:
        """
        Handle channel-related messages.

        Args:
            msg: Channel message to handle
        """
        # Handle messages that don't have a recipient_channel field first
        if msg.msg_type == MSG_CHANNEL_OPEN:
            self._handle_channel_open(msg)
            return

        if msg.msg_type == MSG_GLOBAL_REQUEST:
            self._handle_global_request(msg)
            return

        # Other channel messages (91-100) have recipient_channel as first uint32
        recipient_channel = None
        if len(msg._data) >= 4:
            recipient_channel, _ = read_uint32(msg._data, 0)

        if recipient_channel is not None:
            channel = None
            with self._lock:
                channel = self._channels.get(recipient_channel)

            if channel:
                try:
                    if msg.msg_type == MSG_CHANNEL_DATA:
                        self._handle_channel_data(msg)
                    elif msg.msg_type == MSG_CHANNEL_EXTENDED_DATA:
                        self._handle_channel_extended_data(msg)
                    elif msg.msg_type == MSG_CHANNEL_EOF:
                        self._handle_channel_eof(msg)
                    elif msg.msg_type == MSG_CHANNEL_CLOSE:
                        self._handle_channel_close(msg)
                    elif msg.msg_type == MSG_CHANNEL_WINDOW_ADJUST:
                        self._handle_channel_window_adjust(msg)
                    elif msg.msg_type == MSG_CHANNEL_SUCCESS:
                        self._handle_channel_success(msg)
                    elif msg.msg_type == MSG_CHANNEL_FAILURE:
                        self._handle_channel_failure(msg)
                    elif msg.msg_type == MSG_CHANNEL_REQUEST:
                        self._handle_channel_request(msg)
                    else:
                        self._logger.debug(
                            f"Unhandled channel message type {msg.msg_type} for channel {recipient_channel}"
                        )
                except Exception as e:
                    self._logger.error(
                        f"Error handling channel message {msg.msg_type}: {e}"
                    )
            else:
                self._logger.debug(
                    f"Message type {msg.msg_type} for unknown channel {recipient_channel}"
                )

    def _handle_channel_open(self, msg: Message) -> None:
        """
        Handle incoming channel open request.

        Args:
            msg: Channel open message
        """
        # Parse the remote sender_channel up-front so we always have a valid
        # id to reference in a failure response, even if later fields are
        # malformed. If even this fails we cannot reply safely - the peer
        # will time out, which is the expected behaviour for a garbage frame.
        sender_channel: Optional[int] = None
        try:
            if not isinstance(msg, ChannelOpenMessage):
                msg = ChannelOpenMessage.unpack(msg.pack())

            channel_type = msg.channel_type  # type: ignore[attr-defined]
            sender_channel = msg.sender_channel  # type: ignore[attr-defined]
            initial_window_size = msg.initial_window_size  # type: ignore[attr-defined]
            maximum_packet_size = msg.maximum_packet_size  # type: ignore[attr-defined]
            type_specific_data = msg.type_specific_data  # type: ignore[attr-defined]

            assert sender_channel is not None
            if channel_type == CHANNEL_SESSION:
                self._handle_session_open(
                    sender_channel, initial_window_size, maximum_packet_size
                )
            elif channel_type == CHANNEL_FORWARDED_TCPIP:
                self._handle_forwarded_tcpip_open(
                    sender_channel,
                    initial_window_size,
                    maximum_packet_size,
                    type_specific_data,
                )
            else:
                # Unknown channel type - send failure
                failure_msg = ChannelOpenFailureMessage(
                    recipient_channel=sender_channel,
                    reason_code=SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
                    description=f"Unknown channel type: {channel_type}",
                    language="",
                )
                self._send_message(failure_msg)

        except (
            OSError,
            struct.error,
            ValueError,
            UnicodeDecodeError,
            SSHException,
        ) as e:
            # Do not leak internal exception details to the remote peer.
            self._logger.error("Channel open failed: %s", e)
            if sender_channel is None:
                # No valid sender id parsed - can't send a targeted failure.
                return
            try:
                failure_msg = ChannelOpenFailureMessage(
                    recipient_channel=sender_channel,
                    reason_code=SSH_OPEN_CONNECT_FAILED,
                    description="Channel open failed",
                    language="",
                )
                self._send_message(failure_msg)
            except (TransportException, OSError) as send_err:
                self._logger.debug(
                    "Could not send channel open failure response: %s", send_err
                )

    def _handle_session_open(
        self, sender_channel: int, initial_window_size: int, maximum_packet_size: int
    ) -> None:
        """Handle session channel open request."""
        # 1. Check with server interface
        if self._server_interface:
            result = self._server_interface.check_channel_request(
                CHANNEL_SESSION, sender_channel
            )
            if result != 0:
                failure_msg = ChannelOpenFailureMessage(
                    sender_channel, result, "Administratively prohibited", ""
                )
                self._send_message(failure_msg)
                return

        # 2. Create channel
        with self._lock:
            if len(self._channels) >= MAX_CHANNELS:
                failure_msg = ChannelOpenFailureMessage(
                    sender_channel,
                    SSH_OPEN_RESOURCE_SHORTAGE,
                    "Too many open channels",
                    "",
                )
                self._send_message(failure_msg)
                return

            channel_id = self._allocate_channel_id()

            channel = Channel(self, channel_id)
            channel._remote_channel_id = sender_channel
            channel._remote_window_size = initial_window_size
            channel._remote_max_packet_size = maximum_packet_size
            channel._local_window_size = DEFAULT_WINDOW_SIZE
            # The advertised maximum packet size bounds the *data* in a single
            # CHANNEL_DATA message. It must leave room for the message and
            # packet headers within MAX_PACKET_SIZE, or a peer sending full-size
            # data packets gets its packets rejected.
            channel._local_max_packet_size = DEFAULT_MAX_PACKET_SIZE
            self._channels[channel_id] = channel

        # 3. Send confirmation
        confirm_msg = ChannelOpenConfirmationMessage(
            recipient_channel=sender_channel,
            sender_channel=channel_id,
            initial_window_size=channel._local_window_size,
            maximum_packet_size=channel._local_max_packet_size,
        )
        self._send_message(confirm_msg)

        # 4. Notify server interface
        if self._server_interface:
            self._server_interface.on_channel_opened(channel)

    def _handle_forwarded_tcpip_open(
        self,
        sender_channel: int,
        initial_window_size: int,
        maximum_packet_size: int,
        type_specific_data: bytes,
    ) -> None:
        """
        Handle forwarded-tcpip channel open.

        Args:
            sender_channel: Remote channel ID
            initial_window_size: Initial window size
            maximum_packet_size: Maximum packet size
            type_specific_data: Channel type specific data
        """
        try:
            # Parse forwarded-tcpip data
            offset = 0
            connected_address_bytes, offset = read_string(type_specific_data, offset)
            connected_port, offset = read_uint32(type_specific_data, offset)
            originator_address_bytes, offset = read_string(type_specific_data, offset)
            originator_port, offset = read_uint32(type_specific_data, offset)

            connected_address = connected_address_bytes.decode(SSH_STRING_ENCODING)
            originator_address = originator_address_bytes.decode(SSH_STRING_ENCODING)

            # Only accept connections for a remote forward we requested.
            manager = self._port_forwarding_manager
            if manager is None or not manager.has_remote_forward(
                (connected_address, connected_port)
            ):
                self._send_message(
                    ChannelOpenFailureMessage(
                        sender_channel,
                        SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        "No such remote forward",
                        "",
                    )
                )
                return

            # Create local channel
            with self._lock:
                if len(self._channels) >= MAX_CHANNELS:
                    failure_msg = ChannelOpenFailureMessage(
                        sender_channel,
                        SSH_OPEN_RESOURCE_SHORTAGE,
                        "Too many open channels",
                        "",
                    )
                    self._send_message(failure_msg)
                    return

                channel_id = self._allocate_channel_id()

                channel = Channel(self, channel_id)
                channel._remote_channel_id = sender_channel
                channel._remote_window_size = initial_window_size
                channel._remote_max_packet_size = maximum_packet_size
                channel._local_window_size = DEFAULT_WINDOW_SIZE
                channel._local_max_packet_size = DEFAULT_MAX_PACKET_SIZE

                self._channels[channel_id] = channel

            # Send confirmation
            confirm_msg = ChannelOpenConfirmationMessage(
                recipient_channel=sender_channel,
                sender_channel=channel_id,
                initial_window_size=DEFAULT_WINDOW_SIZE,
                maximum_packet_size=DEFAULT_MAX_PACKET_SIZE,
                type_specific_data=b"",
            )
            self._send_message(confirm_msg)

            # Handle the forwarded connection on its own thread. This runs on
            # whichever thread is reading the transport, with the transport
            # locks held; the handler connects out and relays data until the
            # connection ends, and the relay itself needs this thread to keep
            # reading, so running it inline deadlocks.
            if manager is not None:
                origin_addr = (originator_address, originator_port)
                dest_addr = (connected_address, connected_port)
                threading.Thread(
                    target=manager.handle_forwarded_connection,
                    args=(channel, origin_addr, dest_addr),
                    name=f"ForwardedTCPIP-{channel_id}",
                    daemon=True,
                ).start()

        except (
            OSError,
            struct.error,
            ValueError,
            UnicodeDecodeError,
            SSHException,
        ) as e:
            # Send failure response (without internal error details)
            self._logger.debug("Forwarded-tcpip open failed: %s", e)
            failure_msg = ChannelOpenFailureMessage(
                recipient_channel=sender_channel,
                reason_code=SSH_OPEN_CONNECT_FAILED,
                description="Forwarded connection failed",
                language="",
            )
            self._send_message(failure_msg)

    def _handle_channel_data(self, msg: Message) -> None:
        """Handle channel data message."""
        if isinstance(msg, ChannelDataMessage):
            channel = None
            with self._lock:
                channel = self._channels.get(msg.recipient_channel)

            if channel:
                channel._handle_data(msg.data)
            else:
                self._logger.debug(f"Data for UNKNOWN channel {msg.recipient_channel}")

    def _handle_channel_extended_data(self, msg: Message) -> None:
        """Handle channel extended data message."""
        # Parse extended data message
        data = msg._data
        offset = 0
        recipient_channel, offset = read_uint32(data, offset)
        data_type, offset = read_uint32(data, offset)
        message_data, offset = read_string(data, offset)

        channel = None
        with self._lock:
            channel = self._channels.get(recipient_channel)

        if channel:
            channel._handle_extended_data(data_type, message_data)

    def _handle_channel_eof(self, msg: Message) -> None:
        """Handle channel EOF message."""
        recipient_channel, _ = read_uint32(msg._data, 0)

        channel = None
        with self._lock:
            channel = self._channels.get(recipient_channel)

        if channel:
            channel._handle_eof()

    def _handle_channel_close(self, msg: Message) -> None:
        """Handle channel close message: reply with our CLOSE if we have not
        sent one yet, then release the channel number."""
        if isinstance(msg, ChannelCloseMessage):
            channel = None
            with self._lock:
                channel = self._channels.get(msg.recipient_channel)

            if channel:
                channel._handle_close()
                self._close_channel(msg.recipient_channel)

    def _handle_channel_window_adjust(self, msg: Message) -> None:
        """Handle channel window adjust message."""
        data = msg._data
        offset = 0
        recipient_channel, offset = read_uint32(data, offset)
        bytes_to_add, offset = read_uint32(data, offset)

        channel = None
        with self._lock:
            channel = self._channels.get(recipient_channel)

        if channel:
            channel._handle_window_adjust(bytes_to_add)

    def _handle_channel_success(self, msg: Message) -> None:
        """Handle channel success message."""
        recipient_channel, _ = read_uint32(msg._data, 0)

        channel = None
        with self._lock:
            channel = self._channels.get(recipient_channel)

        if channel:
            channel._handle_request_success()

    def _handle_channel_failure(self, msg: Message) -> None:
        """Handle channel failure message."""
        recipient_channel, _ = read_uint32(msg._data, 0)

        channel = None
        with self._lock:
            channel = self._channels.get(recipient_channel)

        if channel:
            channel._handle_request_failure()

    def _handle_channel_request(self, msg: Message) -> None:
        """Handle channel request message."""
        # Parse channel request message
        data = msg._data
        offset = 0
        recipient_channel, offset = read_uint32(data, offset)
        request_type_bytes, offset = read_string(data, offset)
        want_reply, offset = read_boolean(data, offset)

        request_type = request_type_bytes.decode(SSH_STRING_ENCODING)
        request_data = bytes(data[offset:]) if offset < len(data) else b""

        channel = None
        with self._lock:
            channel = self._channels.get(recipient_channel)

        if channel:
            # Handle channel request. A server callback may finish its work and
            # close the channel before returning (e.g. exec: send output, exit
            # status, EOF, close). The reply to the request must still precede
            # our CLOSE, so a close issued during the callback is deferred.
            channel._handling_request = True
            try:
                success = channel._handle_request(request_type, request_data)
            finally:
                channel._handling_request = False

            # Send reply if requested
            if want_reply:
                if success:
                    reply_msg = Message(MSG_CHANNEL_SUCCESS)
                else:
                    reply_msg = Message(MSG_CHANNEL_FAILURE)

                if channel._remote_channel_id is not None:
                    reply_msg.add_uint32(channel._remote_channel_id)
                    self._send_message(reply_msg)

            if channel._close_deferred:
                channel._close_deferred = False
                self._close_channel(channel.channel_id)

    def _handle_exit_signal_request(self, channel: Channel, data: bytes) -> None:
        """Handle exit signal request data."""
        try:
            offset = 0
            signal_name_bytes, offset = read_string(data, offset)
            core_dumped, offset = read_boolean(data, offset)
            error_message_bytes, offset = read_string(data, offset)
            language_tag_bytes, offset = read_string(data, offset)

            signal_name = signal_name_bytes.decode(SSH_STRING_ENCODING)
            error_message = error_message_bytes.decode(
                SSH_STRING_ENCODING, errors="replace"
            )
            language_tag = language_tag_bytes.decode(
                SSH_STRING_ENCODING, errors="replace"
            )

            channel._handle_exit_signal(
                signal_name, core_dumped, error_message, language_tag
            )
        except (struct.error, ValueError, UnicodeDecodeError, IndexError):
            # Ignore malformed exit signal data
            pass

    def _send_channel_data(self, channel_id: int, data: bytes) -> None:
        """
        Send data through channel.

        Args:
            channel_id: Local channel ID
            data: Data to send
        """
        with self._lock:
            if channel_id not in self._channels:
                raise TransportException(f"Channel {channel_id} not found")

            channel = self._channels[channel_id]

            # Defensive check only - the channel layer owns _remote_window_size
            # and is the single decrement point (mirrors the async path in
            # AsyncChannel.send). Transport must not decrement here, otherwise
            # the window would be debited twice per send.
            if len(data) > channel._remote_window_size:
                raise TransportException("Remote window size exceeded")

            if len(data) > channel._remote_max_packet_size:
                raise TransportException("Remote max packet size exceeded")

            if channel._remote_channel_id is not None:
                data_msg = ChannelDataMessage(channel._remote_channel_id, data)
                self._send_message(data_msg)

    def _send_channel_extended_data(
        self, channel_id: int, data: bytes, data_type: int = SSH_EXTENDED_DATA_STDERR
    ) -> None:
        """Send SSH_MSG_CHANNEL_EXTENDED_DATA (stderr by default)."""
        with self._lock:
            channel = self._channels.get(channel_id)
            if channel is None:
                raise TransportException(f"Channel {channel_id} not found")
            if len(data) > channel._remote_window_size:
                raise TransportException("Remote window size exceeded")
            if len(data) > channel._remote_max_packet_size:
                raise TransportException("Remote max packet size exceeded")
            if channel._remote_channel_id is not None:
                msg = Message(MSG_CHANNEL_EXTENDED_DATA)
                msg.add_uint32(channel._remote_channel_id)
                msg.add_uint32(data_type)
                msg.add_string(data)
                self._send_message(msg)

    def _send_channel_window_adjust(self, channel_id: int, bytes_to_add: int) -> None:
        """
        Send channel window adjust message.

        Args:
            channel_id: Local channel ID
            bytes_to_add: Number of bytes to add to window
        """
        with self._lock:
            if channel_id not in self._channels:
                return

            channel = self._channels[channel_id]

            # Build window adjust message
            if channel._remote_channel_id is not None:
                msg = Message(MSG_CHANNEL_WINDOW_ADJUST)
                msg.add_uint32(channel._remote_channel_id)
                msg.add_uint32(bytes_to_add)

                self._send_message(msg)

            # Update local window size (transport -> channel lock order)
            with channel._lock:
                channel._local_window_size += bytes_to_add

    def _send_channel_request(
        self, channel_id: int, request_type: str, want_reply: bool, data: bytes
    ) -> None:
        """
        Send channel request message.

        Args:
            channel_id: Local channel ID
            request_type: Type of request
            want_reply: Whether reply is wanted
            data: Request-specific data
        """
        with self._lock:
            if channel_id not in self._channels:
                raise TransportException(f"Channel {channel_id} not found")

            channel = self._channels[channel_id]

            # Build channel request message
            if channel._remote_channel_id is not None:
                msg = Message(MSG_CHANNEL_REQUEST)
                msg.add_uint32(channel._remote_channel_id)
                msg.add_string(request_type)
                msg.add_boolean(want_reply)
                if data:
                    msg._data.extend(data)

                self._send_message(msg)

    def _send_channel_eof(self, channel_id: int) -> None:
        """
        Send channel EOF message.

        Args:
            channel_id: Local channel ID
        """
        with self._lock:
            if channel_id not in self._channels:
                return

            channel = self._channels[channel_id]

            # Build EOF message
            if channel._remote_channel_id is not None:
                msg = Message(MSG_CHANNEL_EOF)
                msg.add_uint32(channel._remote_channel_id)

                self._send_message(msg)

    def _send_global_request_with_reply(
        self, request_name: str, data: bytes = b""
    ) -> Optional[Message]:
        """Send a global request that wants a reply.

        Returns:
            The REQUEST_SUCCESS message (its payload carries request-specific
            reply data, e.g. the allocated port for ``tcpip-forward`` with
            port 0), or None if the peer answered REQUEST_FAILURE.
        """
        if not self._active:
            raise TransportException("Transport not active")
        try:
            msg = Message(MSG_GLOBAL_REQUEST)
            msg.add_string(request_name)
            msg.add_boolean(True)
            if data:
                msg._data.extend(data)
            self._send_message(msg)
            response = self._expect_message(MSG_REQUEST_SUCCESS, MSG_REQUEST_FAILURE)
            return response if response.msg_type == MSG_REQUEST_SUCCESS else None
        except (OSError, struct.error) as e:
            raise TransportException(f"Failed to send global request: {e}") from e

    def _send_global_request(
        self, request_name: str, want_reply: bool, data: bytes = b""
    ) -> bool:
        """
        Send global request message.

        Args:
            request_name: Name of the global request
            want_reply: Whether to wait for reply
            data: Request-specific data

        Returns:
            True if request succeeded (when want_reply=True)

        Raises:
            TransportException: If request fails
        """
        if not self._active:
            raise TransportException("Transport not active")

        try:
            # Build global request message
            msg = Message(MSG_GLOBAL_REQUEST)
            msg.add_string(request_name)
            msg.add_boolean(want_reply)
            if data:
                msg._data.extend(data)

            # Send request
            self._send_message(msg)

            if want_reply:
                # Wait for response
                response = self._expect_message(
                    MSG_REQUEST_SUCCESS, MSG_REQUEST_FAILURE
                )

                if response.msg_type == MSG_REQUEST_SUCCESS:
                    return True
                elif response.msg_type == MSG_REQUEST_FAILURE:
                    return False
                else:
                    raise TransportException(
                        f"Unexpected response to global request: {type(response).__name__}"
                    )

            return True  # No reply requested

        except (OSError, struct.error, SSHException) as e:
            if isinstance(e, SSHException):
                raise
            raise TransportException(f"Failed to send global request: {e}") from e

    def _handle_global_request(self, msg: Message) -> None:
        """
        Handle incoming global request.

        Args:
            msg: Global request message
        """
        want_reply = False
        try:
            # Parse global request message
            data = msg._data
            offset = 0

            request_name_bytes, offset = read_string(data, offset)
            want_reply, offset = read_boolean(data, offset)
            request_data = bytes(data[offset:]) if offset < len(data) else b""

            request_name = request_name_bytes.decode(SSH_STRING_ENCODING)

            # Handle specific request types
            success = False

            if request_name == "tcpip-forward":
                success = self._handle_tcpip_forward_request(request_data)
            elif request_name == "cancel-tcpip-forward":
                success = self._handle_cancel_tcpip_forward_request(request_data)
            elif self._server_mode and self._server_interface:
                success = bool(
                    self._server_interface.check_global_request(
                        request_name, request_data
                    )
                )
            else:
                # Unknown request type
                success = False

            # Send reply if requested
            if want_reply:
                if success:
                    reply_msg = Message(MSG_REQUEST_SUCCESS)
                else:
                    reply_msg = Message(MSG_REQUEST_FAILURE)

                self._send_message(reply_msg)

        except (OSError, struct.error, ValueError, UnicodeDecodeError, SSHException):
            # Send failure reply if requested
            if want_reply:
                try:
                    reply_msg = Message(MSG_REQUEST_FAILURE)
                    self._send_message(reply_msg)
                except (OSError, TransportException):
                    pass

    def _handle_tcpip_forward_request(self, data: bytes) -> bool:
        """
        Handle tcpip-forward global request.

        Args:
            data: Request data

        Returns:
            True if request should be accepted
        """
        try:
            offset = 0
            bind_address_bytes, offset = read_string(data, offset)
            bind_port, offset = read_uint32(data, offset)

            bind_address = bind_address_bytes.decode(SSH_STRING_ENCODING)

            # Delegate to server interface for validation
            if self._server_mode and self._server_interface:
                return bool(
                    self._server_interface.check_port_forward_request(
                        bind_address, bind_port
                    )
                )

            # Default to reject if no server interface
            return False

        except (struct.error, ValueError, UnicodeDecodeError, IndexError):
            return False

    def _handle_cancel_tcpip_forward_request(self, data: bytes) -> bool:
        """
        Handle cancel-tcpip-forward global request.

        Args:
            data: Request data

        Returns:
            True if request should be accepted
        """
        try:
            offset = 0
            bind_address_bytes, offset = read_string(data, offset)
            bind_port, offset = read_uint32(data, offset)

            bind_address = bind_address_bytes.decode(SSH_STRING_ENCODING)

            # Delegate to server interface for validation
            if self._server_mode and self._server_interface:
                return bool(
                    self._server_interface.check_port_forward_cancel_request(
                        bind_address, bind_port
                    )
                )

            # Default to reject if no server interface
            return False

        except (struct.error, ValueError, UnicodeDecodeError, IndexError):
            return False

    def __enter__(self) -> "Transport":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _disconnect(self, reason_code: int, description: str = "") -> None:
        """Send SSH_MSG_DISCONNECT (best effort) then close the transport."""
        try:
            self._send_message(DisconnectMessage(reason_code, description))
        except (OSError, SSHException, struct.error):
            pass
        self.close()

    def close(self) -> None:
        """Close transport and cleanup resources."""
        kex_thread: Optional[threading.Thread] = None
        # Snapshot the channel list under the transport lock, then release it
        # before calling Channel.close(). Channel.close() takes the channel
        # lock and then re-enters _close_channel which takes the transport
        # lock - holding the transport lock here while calling channel.close()
        # would invert the order taken by any concurrent caller of
        # Channel.close() and deadlock the two threads.
        with self._lock:
            self._active = False
            self._stop_event.set()
            # Wake any sender blocked waiting for a key exchange to finish.
            self._kex_condition.notify_all()
            kex_thread = self._kex_thread
            channels_snapshot = list(self._channels.values())
            sock = self._socket

        for channel in channels_snapshot:
            try:
                channel.close()
            except (OSError, SSHException):
                pass

        with self._lock:
            self._channels.clear()

        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        # Join kex thread outside lock to avoid deadlock.
        # Socket closure above ensures the thread unblocks promptly.
        if (
            kex_thread is not None
            and kex_thread.is_alive()
            and kex_thread != threading.current_thread()
        ):
            kex_thread.join(timeout=5.0)

    def _do_handshake(self) -> None:
        """
        Perform SSH protocol handshake and version negotiation.

        Raises:
            TransportException: If handshake fails
            ProtocolException: If protocol error occurs
        """
        try:
            # RFC 4253, Section 4.2: Both sides MUST send an identification string.
            # It is recommended to send it before receiving the peer's string to avoid deadlock.
            self._send_version()
            self._recv_version()

        except (OSError, struct.error, SSHException) as e:
            if isinstance(e, SSHException):
                raise
            raise TransportException(f"Error during version exchange: {e}") from e

    def _send_version(self) -> None:
        """Send SSH version string."""
        version_string = create_version_string()
        if self._server_mode:
            self._server_version = version_string
        else:
            self._client_version = version_string

        version_line = version_string + "\r\n"
        self._socket.sendall(version_line.encode(SSH_STRING_ENCODING))

    def _recv_version(self) -> None:
        """Receive and validate SSH version string."""
        version_line = b""
        _MAX_BANNER_LINES = 20

        # RFC 4253: The server MAY send other lines of data before
        # sending the version string. ... The identification string
        # MUST start with 'SSH-'.
        banner_lines = 0
        while True:
            if banner_lines > _MAX_BANNER_LINES:
                raise ProtocolException(
                    "Too many banner lines before SSH version string"
                )
            banner_lines += 1

            # _recv_bytes is internally buffered (32 KB reads), so this per-byte
            # loop reads from memory on all but the first iteration.
            current_line = b""
            while True:
                char = self._recv_bytes(1)
                if not char:
                    raise TransportException("Connection closed during banner read")

                current_line += char
                if char == b"\n":
                    # Remove trailing CRLF or LF
                    if current_line.endswith(b"\r\n"):
                        current_line = current_line[:-2]
                    else:
                        current_line = current_line[:-1]
                    break

                if len(current_line) > MAX_VERSION_LINE_LENGTH:
                    raise ProtocolException("Version line too long")

            if current_line.startswith(b"SSH-"):
                version_line = current_line
                break

            self._logger.debug(f"Ignoring non-SSH line: {repr(current_line)}")

        try:
            version_string = version_line.decode(SSH_STRING_ENCODING)
        except UnicodeDecodeError:
            raise ProtocolException("Invalid version string encoding")

        self._remote_version = version_string.strip()
        self._logger.debug(f"Remote version: {self._remote_version}")

        # Parse and validate version
        try:
            protocol_version, software_version = parse_version_string(version_string)
        except ValueError as e:
            raise ProtocolException(f"Invalid version string: {e}") from e

        if not is_supported_version(protocol_version):
            raise ProtocolException(f"Unsupported protocol version: {protocol_version}")

        if self._server_mode:
            self._client_version = version_string
        else:
            self._server_version = version_string

    def _start_kex(self) -> None:
        """
        Start key exchange process in the background.
        Includes a 30-second watchdog to prevent hanging on stalled connections.
        """
        with self._lock:
            self._kex_in_progress = True
            self._kex_thread = threading.current_thread()
            self._kex_condition.notify_all()

        timeout = 30.0

        # Set a temporary timeout for key exchange. An asyncio transport owns
        # its socket (only a zero timeout is allowed on it), so leave it alone.
        is_async = getattr(self, "_is_async", False)
        old_timeout: Optional[float] = None
        if not is_async:
            old_timeout = self._socket.gettimeout()
            self._socket.settimeout(timeout)

        try:
            # Send KEXINIT message with our supported algorithms
            self._send_kexinit()

            # Receive server's KEXINIT message
            self._recv_kexinit()

            # Now perform key exchange using KeyExchange class
            self._logger.debug("Starting DH exchange phase...")
            self._kex.start_kex()
            self._logger.debug("Rekeying handshake complete.")

            # RFC 8308: a server may send EXT_INFO only as the next packet after
            # its first NEWKEYS. server-sig-algs tells clients which public-key
            # signature algorithms we accept; without it OpenSSH (8.8+) will
            # not use RSA keys at all ("no mutual signature algorithm").
            if self._server_mode and not self._ext_info_sent:
                self._ext_info_sent = True
                peer = getattr(self, "_peer_kexinit", None)
                if peer is not None and "ext-info-c" in peer.kex_algorithms:
                    self._send_ext_info()

        except (OSError, struct.error, SSHException) as e:
            # _kex_in_progress / _active are reset under the lock in finally
            with self._lock:
                self._active = False
                self._kex_condition.notify_all()
            # _start_kex runs in a worker thread. On AsyncTransport close() is a
            # coroutine that cannot be awaited here, so shut the socket down
            # directly instead of calling the (async) close() and leaking it.
            try:
                if self._socket is not None:
                    try:
                        self._socket.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    if not is_async:
                        self._socket.close()
            except (OSError, SSHException, AttributeError):
                pass
            if isinstance(e, SSHException):
                raise
            raise TransportException(f"Rekeying failed or timed out: {e}") from e
        finally:
            # Clear flags and reset byte counter atomically under the lock so
            # _check_rekey / _send_packet observers see a consistent snapshot.
            with self._lock:
                self._kex_in_progress = False
                self._kex_thread = None
                self._bytes_since_rekey = 0
                self._last_rekey_time = time.monotonic()
                self._kex_condition.notify_all()

            if not is_async:
                try:
                    if self._socket and self._socket.fileno() != -1:
                        self._socket.settimeout(old_timeout)
                except (OSError, AttributeError):
                    pass

    def _send_ext_info(self) -> None:
        """Send SSH_MSG_EXT_INFO with server-sig-algs (RFC 8308)."""
        msg = Message(MSG_EXT_INFO)
        msg.add_uint32(1)
        msg.add_string("server-sig-algs")
        msg.add_string(",".join(_SERVER_SIG_ALGS))
        self._send_message(msg)

    def _send_kexinit(self) -> None:
        """Send KEXINIT message with supported algorithms."""
        cookie = self._crypto_backend.generate_random(KEX_COOKIE_SIZE)

        # Use algorithms from CipherSuite to ensure consistency
        cipher_suite = self._kex._cipher_suite

        # Strict KEX (Terrapin defense)
        kex_algorithms = list(cipher_suite.KEX_ALGORITHMS)
        if self._server_mode:
            # Server sends kex-strict-s
            kex_algorithms = [
                a for a in kex_algorithms if a != "kex-strict-c-v00@openssh.com"
            ]
            if "kex-strict-s-v00@openssh.com" not in kex_algorithms:
                kex_algorithms.append("kex-strict-s-v00@openssh.com")
            # Servers don't send ext-info-c
            kex_algorithms = [a for a in kex_algorithms if a != "ext-info-c"]
        else:
            # Client: append client-side signaling tokens, strip server-only token
            for token in cipher_suite.KEX_SIGNAL_TOKENS:
                if token not in kex_algorithms:
                    kex_algorithms.append(token)
            kex_algorithms = [
                a for a in kex_algorithms if a != "kex-strict-s-v00@openssh.com"
            ]

        # Advertise only host-key algorithms we can actually use. As a server
        # this is restricted to the configured key's type so we never offer a
        # type we cannot sign with (RFC 4253 and interop with OpenSSH clients).
        host_key_algorithms = self._kex._our_host_key_algorithms()

        kexinit_msg = KexInitMessage(
            cookie=cookie,
            kex_algorithms=kex_algorithms,
            server_host_key_algorithms=host_key_algorithms,
            encryption_algorithms_client_to_server=cipher_suite.ENCRYPTION_ALGORITHMS,
            encryption_algorithms_server_to_client=cipher_suite.ENCRYPTION_ALGORITHMS,
            mac_algorithms_client_to_server=cipher_suite.MAC_ALGORITHMS,
            mac_algorithms_server_to_client=cipher_suite.MAC_ALGORITHMS,
            compression_algorithms_client_to_server=[COMPRESS_NONE],
            compression_algorithms_server_to_client=[COMPRESS_NONE],
        )

        self._client_kexinit_blob = kexinit_msg.pack()
        self._send_message(kexinit_msg)

    def _recv_kexinit(self) -> None:
        """Receive and process KEXINIT message."""
        msg = self._expect_message(MSG_KEXINIT)

        if not isinstance(msg, KexInitMessage):
            raise ProtocolException(f"Expected KEXINIT, got {type(msg).__name__}")

        # Store peer's KEXINIT for algorithm negotiation
        self._peer_kexinit = msg
        self._logger.debug(f"Peer KEX algorithms: {msg.kex_algorithms}")

        # Check for the strict-KEX marker from the peer. Only the marker that
        # belongs to the peer's role counts: a client must see the server's
        # token and vice versa, so a reflected own-role token cannot be used to
        # spoof strict mode.
        expected_marker = (
            "kex-strict-c-v00@openssh.com"
            if self._server_mode
            else "kex-strict-s-v00@openssh.com"
        )
        self._peer_strict_kex_version = None
        if expected_marker in msg.kex_algorithms:
            self._peer_strict_kex_version = "v00"
            self._strict_kex = True
            self._logger.debug("Strict KEX mode enabled (Terrapin defense)")

    def _check_rekey(self) -> None:
        """Check if rekeying is needed and start it if so."""
        if not self._active:
            return

        with self._lock:
            if self._kex_in_progress:
                return

            # Check byte limit, time limit, or sequence number (rekey every 2^31 packets)
            if (
                self._bytes_since_rekey >= self._rekey_bytes_limit
                or (time.monotonic() - self._last_rekey_time) >= self._rekey_time_limit
                or self._sequence_number_out >= REKEY_SEQUENCE_THRESHOLD
                or self._sequence_number_in >= REKEY_SEQUENCE_THRESHOLD
            ):
                self._logger.debug(
                    f"Triggering rekeying: bytes={self._bytes_since_rekey}, limit={self._rekey_bytes_limit}"
                )
                # Trigger rekeying in a separate thread to avoid blocking current I/O
                # _kex_thread is set inside _start_kex() under self._lock (single owner)
                self._kex_in_progress = True
                kex_thread = threading.Thread(
                    target=self._start_kex, name="RekeyingThread", daemon=True
                )
                kex_thread.start()

    def _send_message(self, message: Message) -> None:
        """
        Send SSH message.

        Args:
            message: Message to send

        Raises:
            TransportException: If send fails
        """
        try:
            payload = message.pack()

            with self._lock:
                if self._profiler is not None:
                    t0 = perf_counter()
                    packet = self._build_packet(payload)
                    t1 = perf_counter()
                    if self._encryptor_instance or getattr(
                        self, "_cipher_out_active", None
                    ):
                        packet = self._encrypt_packet(packet)
                    t2 = perf_counter()
                    self._socket.sendall(packet)
                    t3 = perf_counter()
                    self._profiler.record(t1 - t0, t2 - t1, t3 - t2)
                else:
                    packet = self._build_packet(payload)

                    # Encrypt if we have an active cipher
                    if self._encryptor_instance or getattr(
                        self, "_cipher_out_active", None
                    ):
                        packet = self._encrypt_packet(packet)

                    self._socket.sendall(packet)

                # Track bytes sent for rekeying
                if message.msg_type not in [
                    MSG_KEXINIT,
                    MSG_NEWKEYS,
                ] and not (MSG_KEXDH_INIT <= message.msg_type <= MSG_KEXDH_REPLY):
                    self._bytes_since_rekey += len(packet)
                    self._check_rekey()

                # If this was a NEWKEYS message, activate encryption AFTER sending it
                if message.msg_type == MSG_NEWKEYS:
                    self._activate_outbound_encryption()

                self._sequence_number_out = (self._sequence_number_out + 1) & 0xFFFFFFFF

                # Strict-KEX (Terrapin defense, RFC): after sending NEWKEYS,
                # reset outbound sequence to 0 so the next packet uses nonce 0.
                if message.msg_type == MSG_NEWKEYS and self._strict_kex:
                    self._sequence_number_out = 0
                    self._logger.debug("Sequence number (out) reset for strict KEX")

        except (OSError, struct.error, TransportException) as e:
            if isinstance(e, TransportException):
                raise
            raise TransportException(f"Failed to send message: {e}") from e

    def _dispatch_packet(
        self, packet: bytes, single_pump: bool = False
    ) -> Optional[Message]:
        """
        Parse a raw SSH packet and dispatch it.

        Returns the message for the caller to consume, HandledMessage() if the
        packet was handled internally and single_pump=True, or None if it was
        handled internally and the caller should loop for the next packet.
        """
        payload = extract_message_from_packet(packet)

        with self._lock:
            msg = Message.unpack(payload)

            # Capture the peer KEXINIT exactly as received for the exchange hash.
            if msg.msg_type == MSG_KEXINIT:
                self._peer_kexinit_raw = bytes(payload)

            # Track bytes received for rekeying (unless it's KEX)
            if msg.msg_type not in [
                MSG_KEXINIT,
                MSG_NEWKEYS,
            ] and not (MSG_KEXDH_INIT <= msg.msg_type <= MSG_KEXDH_REPLY):
                self._bytes_since_rekey += len(packet)
                self._check_rekey()

            # ALWAYS increment sequence number for EVERY packet received
            self._sequence_number_in = (self._sequence_number_in + 1) & 0xFFFFFFFF

            # Before the first NEWKEYS has been received nothing is encrypted
            # or authenticated, so only key-exchange messages may be acted on
            # (RFC 4253 s7.1). Strict KEX (Terrapin defence) additionally
            # forbids IGNORE/DEBUG/UNIMPLEMENTED there: their presence is
            # exactly the packet injection the countermeasure prevents.
            if getattr(self, "_cipher_in_active", None) is None:
                allowed_before_keys = (
                    MSG_KEXINIT <= msg.msg_type <= 49
                    or msg.msg_type == MSG_DISCONNECT
                    or (
                        not self._strict_kex
                        and msg.msg_type in (MSG_IGNORE, MSG_DEBUG, MSG_UNIMPLEMENTED)
                    )
                )
                if not allowed_before_keys:
                    self._logger.warning(
                        "Unexpected message %d before key exchange completed",
                        msg.msg_type,
                    )
                    raise ProtocolException(
                        "Unexpected message before key exchange completed"
                    )

            if msg.msg_type in [MSG_IGNORE, MSG_DEBUG, MSG_EXT_INFO]:
                return HandledMessage() if single_pump else None  # type: ignore[return-value]

            if msg.msg_type == MSG_DISCONNECT:
                try:
                    d_msg = DisconnectMessage.unpack(payload)
                    reason = getattr(d_msg, "description", "Unknown")
                    code = getattr(d_msg, "reason_code", 0)
                except (struct.error, ValueError, UnicodeDecodeError, IndexError):
                    raise TransportException("Disconnected by peer")
                raise TransportException(f"Disconnected: {reason} (code: {code})")

            if msg.msg_type == MSG_NEWKEYS:
                self._activate_inbound_encryption()

            if msg.msg_type == MSG_KEXINIT and not self._kex_in_progress:
                # Peer initiated rekeying - set flag, queue message, start KEX thread.
                self._kex_in_progress = True
                self._message_queue.append(msg)
                self._kex_thread = threading.Thread(target=self._start_kex, daemon=True)
                self._kex_thread.start()
                return HandledMessage() if single_pump else None  # type: ignore[return-value]

            if (
                msg.msg_type == MSG_GLOBAL_REQUEST  # 80
                or msg.msg_type == MSG_CHANNEL_OPEN  # 90
                or (msg.msg_type >= 93 and msg.msg_type <= 100)
            ):
                # RFC 4252 s6: the connection protocol (global requests and
                # channels) must not be reachable until authentication has
                # succeeded. A server that skipped this check would run a
                # client's channel/exec requests with no login at all.
                if self._server_mode and not self._authenticated:
                    self._logger.warning(
                        "Connection-protocol message %d received before "
                        "authentication; disconnecting",
                        msg.msg_type,
                    )
                    self._disconnect(
                        SSH_DISCONNECT_PROTOCOL_ERROR,
                        "Authentication required before connection protocol",
                    )
                    return HandledMessage() if single_pump else None  # type: ignore[return-value]
                self._handle_channel_message(msg)
                return HandledMessage() if single_pump else None  # type: ignore[return-value]

            # Server-side specific messages
            if self._server_mode:
                if msg.msg_type == MSG_SERVICE_REQUEST:
                    self._handle_service_request(msg)
                    return HandledMessage() if single_pump else None  # type: ignore[return-value]
                if msg.msg_type == MSG_USERAUTH_REQUEST:
                    self._handle_userauth_request(msg)
                    return HandledMessage() if single_pump else None  # type: ignore[return-value]
                if (
                    msg.msg_type == MSG_USERAUTH_INFO_RESPONSE
                    and self._kbd_interactive_user is not None
                ):
                    self._handle_userauth_info_response(msg)
                    return HandledMessage() if single_pump else None  # type: ignore[return-value]

            return msg

    def _read_message(
        self, single_pump: bool = False, enqueue: bool = False
    ) -> Optional[Message]:
        """
        Read next message from socket and dispatch if needed.
        Does NOT check the message queue.

        With ``enqueue=True`` a message that is not handled internally is put on
        the message queue *while the read lock is still held*, so the thread
        that takes the read lock next always finds it there before reading
        further. This matters during key exchange: the kex thread must see a
        queued KEX reply before it can read the NEWKEYS that follows it.
        """
        try:
            while True:
                # If rekeying is in progress, only the rekeying thread is allowed to read from the socket.
                # Other threads must wait and check the queue (handled in _wait_for_message).
                if (
                    self._kex_in_progress
                    and not getattr(self, "_is_async", False)
                    and threading.current_thread() != self._kex_thread
                ):
                    return None

                # Hold _read_lock while reading a complete packet to prevent
                # multiple threads from interleaving partial reads.
                with self._read_lock:
                    packet = self._recv_packet()
                    if not packet:
                        if not self._active:
                            return None
                        raise TransportException("Empty packet received")

                    msg = self._dispatch_packet(packet, single_pump)
                    if msg is not None:
                        # msg_type 0 is the HandledMessage sentinel.
                        if enqueue and msg.msg_type != 0:
                            self._enqueue_message(msg)
                            return HandledMessage()  # type: ignore[return-value]
                        return msg
                    # None means handled internally - loop to read the next packet.

        except UnicodeDecodeError as e:
            raise ProtocolException(f"Invalid text field in message: {e}") from e
        except (OSError, struct.error, SSHException, ProtocolException) as e:
            if isinstance(e, (SSHException, ProtocolException)):
                raise
            raise TransportException(f"Failed to receive message: {e}") from e

    @staticmethod
    def _is_awaitable_type(msg_type: int) -> bool:
        """Whether some caller can be waiting for this message type.

        Only these are worth queuing; anything else (UNIMPLEMENTED, banners,
        unknown types) would just sit in the queue until it overflows.
        """
        return (
            msg_type == MSG_SERVICE_ACCEPT
            or (MSG_KEXINIT <= msg_type <= 79 and msg_type != MSG_USERAUTH_BANNER)
            or msg_type in (MSG_REQUEST_SUCCESS, MSG_REQUEST_FAILURE)
            or msg_type in (MSG_CHANNEL_OPEN_CONFIRMATION, MSG_CHANNEL_OPEN_FAILURE)
        )

    def _enqueue_message(self, msg: Message) -> None:
        """Queue a message for a thread waiting in _expect_message/_recv_message."""
        if not self._is_awaitable_type(msg.msg_type):
            self._logger.debug("Dropping unsolicited message type %d", msg.msg_type)
            return
        with self._lock:
            if len(self._message_queue) >= MAX_QUEUE_SIZE:
                raise TransportException("Message queue size limit exceeded")
            self._message_queue.append(msg)
            # _kex_condition doubles as the "transport state changed" signal.
            self._kex_condition.notify_all()

    def _pump(self) -> Optional[Union[Message, type[HandledMessage]]]:
        """
        Read and dispatch one packet on behalf of whichever thread needs it.

        Messages that are not handled internally are queued for the thread
        waiting for them in _expect_message/_recv_message; they are never
        handed back to the caller (the callers of _pump - channel waits and the
        server connection loop - have no use for them, and dropping them lost
        replies other threads were waiting for).

        Returns:
            HandledMessage after a packet was processed, or None if nothing was
            read (another thread is driving a key exchange).
        """
        with self._lock:
            # While another thread drives a key exchange, this thread must not
            # read the socket. Wait on the kex condition instead of returning
            # instantly, so callers like the server connection loop don't
            # busy-spin at 100% CPU.
            if self._kex_in_progress and threading.current_thread() != self._kex_thread:
                self._kex_condition.wait(timeout=0.1)
                return None

        return self._read_message(single_pump=True, enqueue=True)

    def _take_queued_message(
        self, allowed_types: Optional[tuple[int, ...]], channel_id: Optional[int]
    ) -> Optional[Message]:
        """Remove and return the first queued message matching the filter.

        Must be called with ``self._lock`` held.
        """
        for i, queued in enumerate(self._message_queue):
            if self._message_matches(queued, allowed_types, channel_id):
                del self._message_queue[i]
                return queued
        return None

    @staticmethod
    def _message_matches(
        msg: Message,
        allowed_types: Optional[tuple[int, ...]],
        channel_id: Optional[int],
    ) -> bool:
        if allowed_types is not None and msg.msg_type not in allowed_types:
            return False
        if channel_id is not None:
            msg_channel_id = getattr(msg, "recipient_channel", None)
            if msg_channel_id is None and len(msg._data) >= 4:
                # Fallback for messages not fully parsed or without attribute
                msg_channel_id, _ = read_uint32(msg._data, 0)
            if msg_channel_id != channel_id:
                return False
        return True

    def _wait_for_message(
        self, allowed_types: Optional[tuple[int, ...]], channel_id: Optional[int]
    ) -> Message:
        """Return the next matching message, reading the socket when no other
        thread is.

        If another thread holds the read lock (for example a channel blocked in
        recv() or the server connection loop), that thread queues whatever it
        reads, so this one keeps re-checking the queue instead of blocking on
        the socket behind it.
        """
        while True:
            with self._lock:
                queued = self._take_queued_message(allowed_types, channel_id)
                if queued is not None:
                    return queued
                if self._stop_event.is_set():
                    raise TransportException("Transport is stopping")
                if (
                    self._kex_in_progress
                    and threading.current_thread() != self._kex_thread
                ):
                    self._kex_condition.wait(timeout=0.1)
                    continue

            if not self._read_lock.acquire(timeout=0.05):
                continue
            try:
                # Re-check: the previous reader may have queued our message
                # just before releasing the read lock.
                with self._lock:
                    queued = self._take_queued_message(allowed_types, channel_id)
                if queued is not None:
                    return queued

                try:
                    read_msg = self._read_message()
                except TransportException:
                    if not self._active:
                        raise TransportException("Transport closed")
                    raise

                if read_msg is None:
                    continue
                if self._message_matches(read_msg, allowed_types, channel_id):
                    return read_msg
                # Not what we wanted: queue it for others while still holding
                # the read lock.
                self._enqueue_message(read_msg)
            finally:
                self._read_lock.release()

    def _recv_message(self) -> Message:
        """
        Receive the next SSH message not handled internally, checking the queue first.
        """
        return self._wait_for_message(None, None)

    def _expect_message(
        self, *allowed_types: int, channel_id: Optional[int] = None
    ) -> Message:
        """
        Receive next message and ensure it's one of the allowed types.
        Messages of other types are queued for later processing.
        """
        return self._wait_for_message(tuple(allowed_types), channel_id)

    def get_server_host_key(self) -> Optional[Any]:
        """
        Get server's public host key.

        Returns:
            PKey object or None if not available
        """
        if not self._server_host_key_blob:
            return None

        from ..crypto.pkey import PKey

        try:
            return PKey.from_string(self._server_host_key_blob)
        except (ValueError, struct.error, SSHException):
            return None

    def _activate_outbound_encryption(self) -> None:
        """Activate outbound encryption using negotiated parameters."""
        if self._server_mode:
            cipher_name = self._cipher_s2c
            key = self._encryption_key_s2c
            iv = self._iv_s2c
            mac_name = self._mac_s2c
            mac_key = self._mac_key_s2c
        else:
            cipher_name = self._cipher_c2s
            key = self._encryption_key_c2s
            iv = self._iv_c2s
            mac_name = self._mac_c2s
            mac_key = self._mac_key_c2s

        if not cipher_name or not key:
            return

        if iv is None:
            raise TransportException("Encryption parameters not fully negotiated")

        self._cipher_out_active = cipher_name
        self._encryption_key_out_active = key
        self._iv_out_active = iv

        self._logger.info(f"Activating outbound encryption: {cipher_name}")

        if cipher_name == "chacha20-poly1305@openssh.com":
            self._chacha20_key_out = key
            self._encryptor_instance = None
            self._mac_out_active = None
            self._mac_key_out_active = None
            return

        encryptor = self._crypto_backend.create_cipher(cipher_name, key, iv)
        self._logger.debug(
            f"Activating {cipher_name}: key_len={len(key)}, iv_len={len(iv)}"
        )
        # AES-CTR needs separate encryptor instance for state
        self._encryptor_instance = encryptor.encryptor()

        self._mac_out_active = mac_name
        self._mac_key_out_active = mac_key

        # NOTE: strict-KEX outbound sequence reset happens in _send_message
        # AFTER the unconditional ``seq_out += 1`` that follows this call,
        # so the next packet after NEWKEYS goes out with sequence 0 as
        # required by the kex-strict-*@openssh.com extension. Resetting
        # here would be overwritten by the +1 and produce seq=1.

    def _activate_inbound_encryption(self) -> None:
        """Activate inbound encryption using negotiated parameters."""
        if self._server_mode:
            cipher_name = self._cipher_c2s
            key = self._encryption_key_c2s
            iv = self._iv_c2s
            mac_name = self._mac_c2s
            mac_key = self._mac_key_c2s
        else:
            cipher_name = self._cipher_s2c
            key = self._encryption_key_s2c
            iv = self._iv_s2c
            mac_name = self._mac_s2c
            mac_key = self._mac_key_s2c

        if not cipher_name or not key:
            return

        if iv is None:
            raise TransportException("Encryption parameters not fully negotiated")

        self._cipher_in_active = cipher_name
        self._encryption_key_in_active = key
        self._iv_in_active = iv

        self._logger.info(f"Activating inbound encryption: {cipher_name}")

        if cipher_name == "chacha20-poly1305@openssh.com":
            self._chacha20_key_in = key
            self._decryptor_instance = None
            self._mac_in_active = None
            self._mac_key_in_active = None
        else:
            decryptor = self._crypto_backend.create_cipher(cipher_name, key, iv)
            # AES-CTR needs separate decryptor instance for state
            self._decryptor_instance = decryptor.decryptor()

            self._mac_in_active = mac_name
            self._mac_key_in_active = mac_key

        # Strict-KEX (Terrapin defense): after receiving NEWKEYS, reset inbound
        # sequence to 0 so the next received packet is verified with nonce 0.
        if self._strict_kex:
            self._sequence_number_in = 0
            self._logger.debug("Sequence number (in) reset for strict KEX")

    def _encrypt_packet(self, packet: bytes) -> bytes:
        """Encrypt SSH packet and add MAC if needed."""
        if getattr(self, "_cipher_out_active", None) == "chacha20-poly1305@openssh.com":
            if self._chacha20_key_out is None:
                raise TransportException("ChaCha20 outbound key not initialised")
            return self._crypto_backend.chacha20_poly1305_encrypt(
                self._chacha20_key_out,
                self._sequence_number_out,
                packet[:PACKET_LENGTH_SIZE],
                packet[PACKET_LENGTH_SIZE:],
            )

        if self._encryptor_instance:
            # AES-CTR or similar
            encrypted = self._encryptor_instance.update(packet)

            # Add MAC
            if self._mac_out_active and self._mac_key_out_active:
                mac_data = (
                    struct.pack(">I", self._sequence_number_out & 0xFFFFFFFF) + packet
                )
                mac = self._crypto_backend.compute_mac(
                    self._mac_out_active, self._mac_key_out_active, mac_data
                )
                return bytes(encrypted + mac)
            return bytes(encrypted)

        return packet

    def _build_packet(self, payload: bytes) -> bytes:
        """
        Build SSH packet from payload.

        Args:
            payload: Message payload

        Returns:
            Complete SSH packet
        """
        cipher_name = getattr(self, "_cipher_out_active", None) or getattr(
            self, "_cipher_c2s", None
        )

        if cipher_name:
            if cipher_name not in _CIPHER_BLOCK_SIZES:
                raise TransportException(f"Unknown cipher: {cipher_name}")
            block_size = _CIPHER_BLOCK_SIZES[cipher_name]
        else:
            block_size = 8

        # For AEAD ciphers (e.g. chacha20-poly1305) the 4-byte length field is
        # encrypted separately, so only the body (packet_length bytes) must be a
        # multiple of block_size.  For unencrypted packets and CTR/stream ciphers
        # the entire packet (4-byte prefix + body) is one unit, so the prefix is
        # included in the alignment.  Use _cipher_out_active (the currently
        # active encryption cipher) not the negotiated _cipher_c2s, because
        # NEWKEYS is sent before encryption is activated and must use standard
        # alignment even though _cipher_c2s may already be set to chacha20.
        active_cipher = getattr(self, "_cipher_out_active", None)
        length_overhead = 0 if active_cipher in _AEAD_CIPHERS else PACKET_LENGTH_SIZE
        padding_length = block_size - (
            (len(payload) + PADDING_LENGTH_SIZE + length_overhead) % block_size
        )

        if padding_length < MIN_PADDING_SIZE:
            padding_length += block_size

        # Generate random padding
        padding = self._crypto_backend.generate_random(padding_length)

        # Build packet into a pre-allocated bytearray to avoid repeated copies
        packet_length = PADDING_LENGTH_SIZE + len(payload) + padding_length
        packet = bytearray(
            PACKET_LENGTH_SIZE + PADDING_LENGTH_SIZE + len(payload) + padding_length
        )
        struct.pack_into(">IB", packet, 0, packet_length, padding_length)
        payload_start = PACKET_LENGTH_SIZE + PADDING_LENGTH_SIZE
        packet[payload_start : payload_start + len(payload)] = payload
        packet[payload_start + len(payload) :] = padding

        return bytes(packet)

    def _recv_packet(self) -> bytes:
        """
        Receive complete SSH packet.

        Returns:
            Complete SSH packet

        Raises:
            TransportException: If receive fails
        """
        if self._stream_desynchronised:
            raise TransportException(
                "Transport stream desynchronised by an earlier mid-packet timeout"
            )

        if getattr(self, "_cipher_in_active", None) == "chacha20-poly1305@openssh.com":
            enc_length = self._recv_bytes(PACKET_LENGTH_SIZE)
            if len(enc_length) < PACKET_LENGTH_SIZE:
                if not self._active:
                    return b""
                raise TransportException("Short read while receiving packet length")
            if self._chacha20_key_in is None:
                raise TransportException("ChaCha20 inbound key not initialised")
            plain_length = self._crypto_backend.chacha20_poly1305_decrypt_length(
                self._chacha20_key_in, self._sequence_number_in, enc_length
            )
            packet_length = struct.unpack(">I", plain_length)[0]
            # For AEAD ciphers the minimum valid body is one block (8 bytes):
            # padding_len(1) + payload(>=1) + padding(>=4), aligned to 8.
            if packet_length < 8 or packet_length > MAX_PACKET_SIZE:
                raise ProtocolException(f"Invalid packet length: {packet_length}")
            enc_body = self._recv_bytes(packet_length, mid_packet=True)
            tag = self._recv_bytes(16, mid_packet=True)
            plain_body = self._crypto_backend.chacha20_poly1305_decrypt_body(
                self._chacha20_key_in,
                self._sequence_number_in,
                enc_length,
                enc_body,
                tag,
            )
            return bytes(plain_length + plain_body)

        if self._decryptor_instance:
            # AES-CTR: length is encrypted
            encrypted_length = self._recv_bytes(PACKET_LENGTH_SIZE)
            if len(encrypted_length) < PACKET_LENGTH_SIZE:
                if not self._active:
                    return b""
                raise TransportException("Short read while receiving packet length")

            length_data = self._decryptor_instance.update(encrypted_length)
            packet_length = struct.unpack(">I", length_data)[0]

            # Validate length
            if (
                packet_length < MIN_PACKET_SIZE - PACKET_LENGTH_SIZE
                or packet_length > MAX_PACKET_SIZE
            ):
                raise ProtocolException(f"Invalid packet length: {packet_length}")

            # Read rest of packet (encrypted)
            encrypted_payload = self._recv_bytes(packet_length, mid_packet=True)
            packet_payload = self._decryptor_instance.update(encrypted_payload)

            # Verify MAC
            if self._mac_in_active and self._mac_key_in_active:
                # Get mac length from CipherSuite
                mac_info = self._kex._cipher_suite.get_mac_info(self._mac_in_active)
                mac_len = mac_info["digest_len"]

                received_mac = self._recv_bytes(mac_len, mid_packet=True)
                mac_data = (
                    struct.pack(">I", self._sequence_number_in & 0xFFFFFFFF)
                    + length_data
                    + packet_payload
                )
                expected_mac = self._crypto_backend.compute_mac(
                    self._mac_in_active, self._mac_key_in_active, mac_data
                )

                if not hmac.compare_digest(received_mac, expected_mac):
                    raise TransportException("MAC verification failed")

            return bytes(length_data + packet_payload)

        # Unencrypted
        # Read packet length
        length_data = self._recv_bytes(PACKET_LENGTH_SIZE)
        packet_length = struct.unpack(">I", length_data)[0]

        # Validate packet length
        if packet_length < MIN_PACKET_SIZE - PACKET_LENGTH_SIZE:
            raise ProtocolException(f"Invalid packet length: {packet_length}")

        if packet_length > MAX_PACKET_SIZE - PACKET_LENGTH_SIZE:
            raise ProtocolException(f"Packet too large: {packet_length}")

        # Read rest of packet
        packet_data = self._recv_bytes(packet_length, mid_packet=True)

        # Verify MAC if present (even if unencrypted)
        if self._mac_in_active and self._mac_key_in_active:
            mac_info = self._kex._cipher_suite.get_mac_info(self._mac_in_active)
            mac_len = mac_info["digest_len"]
            received_mac = self._recv_bytes(mac_len, mid_packet=True)

            mac_data = (
                struct.pack(">I", self._sequence_number_in & 0xFFFFFFFF)
                + length_data
                + packet_data
            )
            expected_mac = self._crypto_backend.compute_mac(
                self._mac_in_active, self._mac_key_in_active, mac_data
            )

            if not hmac.compare_digest(received_mac, expected_mac):
                raise TransportException("MAC verification failed")

        # Return complete packet
        return bytes(length_data + packet_data)

    def _recv_bytes(self, length: int, mid_packet: bool = False) -> bytes:
        """
        Receive exact number of bytes from socket using internal buffering.

        Args:
            length: Number of bytes to receive
            mid_packet: True once part of the current packet has already been
                consumed (and, for CTR ciphers, decrypted). A socket timeout
                then must not abandon the packet - the next read would start
                in the middle of it and the stream could never be parsed
                again - so keep waiting, up to _MID_PACKET_TIMEOUT.

        Returns:
            Received bytes

        Raises:
            TransportException: If receive fails
        """
        mid_packet_deadline: Optional[float] = None
        # Locking model:
        # * ``self._lock`` guards ``self._packet_buffer`` and is held only for
        #   short, non-blocking buffer slices.
        # * ``self._read_lock`` serializes the actual blocking ``socket.recv``
        #   call so two threads cannot race the kernel for the same socket.
        # Fast path: if the buffer already has enough bytes, consume under
        # ``self._lock`` only - no need to acquire ``_read_lock`` at all.
        # Slow path: acquire ``_read_lock``, re-check the buffer (another
        # thread may have filled it while we waited), then block in recv().
        # Buffer consumption in the slow path therefore happens under both
        # ``_read_lock`` and ``self._lock``.
        while True:
            with self._lock:
                if len(self._packet_buffer) >= length:
                    data = bytes(self._packet_buffer[:length])
                    del self._packet_buffer[:length]
                    return data

            with self._read_lock:
                # Re-check buffer after acquiring _read_lock: another reader
                # may have refilled it while we waited.
                with self._lock:
                    if len(self._packet_buffer) >= length:
                        data = bytes(self._packet_buffer[:length])
                        del self._packet_buffer[:length]
                        return data
                    short_by = length - len(self._packet_buffer)

                # Read at least _buffer_size to leverage buffering. The blocking
                # ``recv`` happens with ``_read_lock`` held but ``self._lock``
                # released, so other threads can both send messages and serve
                # themselves from the existing buffer.
                try:
                    to_read = max(self._buffer_size, short_by)
                    chunk = self._socket.recv(to_read)
                except socket.timeout:
                    if not mid_packet:
                        raise TransportException("Timeout receiving data")
                    if mid_packet_deadline is None:
                        mid_packet_deadline = time.monotonic() + _MID_PACKET_TIMEOUT
                    if (
                        time.monotonic() < mid_packet_deadline
                        and not self._stop_event.is_set()
                    ):
                        continue
                    self._stream_desynchronised = True
                    raise TransportException(
                        "Timeout in the middle of a packet; connection unusable"
                    )
                except OSError as e:
                    if not self._active:
                        return b""
                    raise TransportException(f"Socket error: {e}") from e

                if not chunk:
                    if not self._active or self._stop_event.is_set():
                        return b""
                    self._logger.debug("Socket closed while receiving")
                    raise TransportException("Connection closed unexpectedly")

                with self._lock:
                    self._packet_buffer += chunk

    @property
    def active(self) -> bool:
        """Check if transport is active."""
        return self._active

    @property
    def server_mode(self) -> bool:
        """Check if transport is in server mode."""
        return self._server_mode

    @property
    def authenticated(self) -> bool:
        """Check if transport is authenticated."""
        return self._authenticated

    @property
    def session_id(self) -> Optional[bytes]:
        """Get session ID."""
        return self._session_id

    def set_server_interface(self, server_interface: Any) -> None:
        """
        Set server interface for authentication callbacks.

        Args:
            server_interface: Server interface implementing authentication methods
        """
        self._server_interface = server_interface

    def get_server_interface(self) -> Optional[Any]:
        """
        Get server interface.

        Returns:
            Server interface or None if not set
        """
        return self._server_interface

    def _handle_service_request(self, msg: Message) -> None:
        """Handle service request message (server mode)."""
        try:
            service_name_bytes, _ = read_string(msg._data, 0)
            service_name = service_name_bytes.decode(SSH_STRING_ENCODING)

            if service_name == SERVICE_USERAUTH:
                accept_msg = ServiceAcceptMessage(SERVICE_USERAUTH)
                self._send_message(accept_msg)
                self._userauth_service_accepted = True
            else:
                # RFC 4253 s10: refuse with a disconnect rather than leaving the
                # client waiting for a SERVICE_ACCEPT that never comes.
                self._logger.warning(f"Rejecting unsupported service: {service_name}")
                self._disconnect(
                    SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, "Service not available"
                )
        except (
            OSError,
            struct.error,
            ValueError,
            UnicodeDecodeError,
            SSHException,
        ) as e:
            self._logger.error(f"Error handling service request: {e}")

    def _handle_userauth_request(self, msg: Message) -> None:
        """Handle user authentication request message (server mode)."""
        if not self._server_interface:
            self._send_userauth_failure("")
            return

        # RFC 4252 s5.1: once authentication has succeeded, further requests
        # must be silently ignored (do not re-run the application callbacks).
        if self._authenticated:
            self._logger.debug("Ignoring userauth request after success")
            return

        # Authentication is only offered over the encrypted channel, after the
        # client asked for the ssh-userauth service (RFC 4252 s4).
        if self._session_id is None or not self._userauth_service_accepted:
            self._logger.warning(
                "Userauth request before service request; disconnecting"
            )
            self._disconnect(
                SSH_DISCONNECT_PROTOCOL_ERROR, "Authentication requires ssh-userauth"
            )
            return

        username = ""
        try:
            # Unpack request
            auth_req = UserAuthRequestMessage._unpack_data(bytes(msg._data))
            username = auth_req.username
            method = auth_req.method

            # The only service a userauth request may target is ssh-connection.
            service = getattr(auth_req, "service", "ssh-connection")
            if service != "ssh-connection":
                self._logger.warning("Rejecting userauth for service %r", service)
                self._send_userauth_failure(username)
                return

            result = AUTH_FAILED
            if method == "none":
                # Probing for the allowed methods (every OpenSSH client starts
                # with this). Not an authentication attempt; never counted.
                self._send_userauth_failure(username)
                return
            if method == AUTH_PASSWORD:
                offset = 0
                # Read boolean (False) before password
                change_requested, offset = read_boolean(auth_req.method_data, offset)
                password_bytes, offset = read_string(auth_req.method_data, offset)
                password = password_bytes.decode(SSH_STRING_ENCODING)
                result = self._server_interface.check_auth_password(username, password)
            elif method == AUTH_KEYBOARD_INTERACTIVE:
                offset = 0
                _language, offset = read_string(auth_req.method_data, offset)
                submethods_bytes, offset = read_string(auth_req.method_data, offset)
                submethods = submethods_bytes.decode(SSH_STRING_ENCODING)
                query = self._server_interface.get_keyboard_interactive_prompts(
                    username, submethods
                )
                if query is not None:
                    name, instruction, prompts = query
                    self._send_banner_once()
                    self._kbd_interactive_user = username
                    self._send_message(
                        UserAuthInfoRequestMessage(name, instruction, "", list(prompts))
                    )
                    return
                result = self._server_interface.check_auth_keyboard_interactive(
                    username, submethods
                )
            elif method == AUTH_PUBLICKEY:
                offset = 0
                has_signature, offset = read_boolean(auth_req.method_data, offset)
                algo_name_bytes, offset = read_string(auth_req.method_data, offset)
                algo_name = algo_name_bytes.decode(SSH_STRING_ENCODING)
                key_blob, offset = read_string(auth_req.method_data, offset)

                from ..crypto.pkey import PKey

                try:
                    key = PKey.from_string(key_blob)
                except (ValueError, struct.error, SSHException):
                    # Invalid key blob
                    self._send_banner_once()
                    self._send_message(UserAuthFailureMessage(["publickey"], False))
                    return

                # Bind the advertised algorithm name to the actual key type so a
                # client cannot claim one algorithm while presenting a key (or,
                # below, a signature) of another. RSA keys legitimately appear
                # under three algorithm names that share key material.
                _RSA = {"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"}
                key_algo = key.algorithm_name
                algo_ok = algo_name == key_algo or (
                    algo_name in _RSA and key_algo in _RSA
                )
                if not algo_ok:
                    self._logger.warning(
                        "Public key algorithm %r does not match key type %r",
                        algo_name,
                        key_algo,
                    )
                    self._auth_failures += 1
                    self._send_userauth_failure(username)
                    return

                if not has_signature:
                    # Client is just querying if the key is acceptable.
                    # check_auth_publickey returns an AUTH_* code, and
                    # AUTH_SUCCESSFUL is 0 - compare, don't test truthiness.
                    if (
                        self._server_interface.check_auth_publickey(username, key)
                        == AUTH_SUCCESSFUL
                    ):
                        # Send PK_OK to indicate key is acceptable
                        self._send_banner_once()
                        pk_ok = Message(MSG_USERAUTH_PK_OK)
                        pk_ok._data.extend(write_string(algo_name))
                        pk_ok._data.extend(write_string(key_blob))
                        self._send_message(pk_ok)
                        return
                    else:
                        result = AUTH_FAILED
                else:
                    # Full authentication request with signature
                    signature, offset = read_string(auth_req.method_data, offset)

                    # Build data that was signed:
                    # string session_id, byte MSG_USERAUTH_REQUEST, string username,
                    # string service, string "publickey", boolean TRUE,
                    # string algo_name, string key_blob
                    assert self._session_id is not None  # checked above
                    signed_data = write_string(self._session_id)
                    signed_data += write_byte(MSG_USERAUTH_REQUEST)
                    signed_data += write_string(username)
                    signed_data += write_string(auth_req.service)
                    signed_data += write_string(AUTH_PUBLICKEY)
                    signed_data += write_boolean(True)
                    signed_data += write_string(algo_name)
                    signed_data += write_string(key_blob)

                    if key.verify(signature, signed_data):
                        result = self._server_interface.check_auth_publickey(
                            username, key
                        )
                    else:
                        self._logger.warning(
                            f"Public key signature verification failed for user {username}"
                        )
                        result = AUTH_FAILED

            self._finish_userauth(username, method, result)

        except (
            OSError,
            struct.error,
            ValueError,
            UnicodeDecodeError,
            SSHException,
        ) as e:
            self._logger.error(f"Error handling userauth request: {e}")
            self._send_userauth_failure(username)

    def _handle_userauth_info_response(self, msg: Message) -> None:
        """Handle the client's answers to a keyboard-interactive INFO_REQUEST
        (server mode)."""
        username = self._kbd_interactive_user or ""
        self._kbd_interactive_user = None
        if self._authenticated or not self._server_interface:
            return
        try:
            info = UserAuthInfoResponseMessage._unpack_data(bytes(msg._data))
            result = self._server_interface.check_auth_keyboard_interactive_response(
                username, list(info.responses)
            )
            self._finish_userauth(username, AUTH_KEYBOARD_INTERACTIVE, result)
        except (OSError, struct.error, ValueError, SSHException) as e:
            self._logger.error(f"Error handling keyboard-interactive response: {e}")
            self._send_userauth_failure(username)

    def _send_banner_once(self) -> None:
        """Send the server's USERAUTH_BANNER before its first auth reply."""
        if self._banner_sent or not self._server_interface:
            return
        self._banner_sent = True
        banner = self._server_interface.get_banner()
        if banner:
            self._send_message(UserAuthBannerMessage(banner))

    def _send_userauth_failure(self, username: str, partial: bool = False) -> None:
        self._send_banner_once()
        allowed: list[str] = ["password", "publickey"]
        if self._server_interface:
            allowed = self._server_interface.get_allowed_auths(username)
        self._send_message(UserAuthFailureMessage(allowed, partial))

    def _finish_userauth(self, username: str, method: str, result: Any) -> None:
        """Answer an authentication attempt with SUCCESS or FAILURE."""
        assert self._server_interface is not None
        if result == AUTH_SUCCESSFUL:
            self._send_banner_once()
            self._authenticated = True
            self._auth_username = username
            self._server_interface.on_authentication_successful(username, method)
            self._send_message(UserAuthSuccessMessage())
            return

        if result == AUTH_PARTIAL:
            # This method succeeded but more are required (RFC 4252 s5.1).
            self._send_userauth_failure(username, partial=True)
            return

        self._auth_failures += 1
        self._server_interface.on_authentication_failed(username, method)
        self._send_userauth_failure(username)
        if self._auth_failures >= self._max_auth_attempts:
            self._logger.warning(
                "Too many authentication failures (%d); disconnecting",
                self._auth_failures,
            )
            self._disconnect(
                SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
                "Too many authentication failures",
            )

    def get_port_forwarding_manager(self) -> "PortForwardingManager":
        """
        Get port forwarding manager.

        Returns:
            Port forwarding manager instance
        """
        if self._port_forwarding_manager is None:
            from .forwarding import PortForwardingManager

            self._port_forwarding_manager = PortForwardingManager(self)

        return self._port_forwarding_manager
