"""The host side of a Nitro Sandbox's control channel.

Firecracker connects a guest's vsock device to a Unix socket on the parent
instance. To reach a port the guest listens on, the host connects to that
socket and writes ``CONNECT <port>\\n``; Firecracker answers ``OK <port>\\n``,
with the port it assigned to the host end, and from then on the connection
carries the guest stream. The guest agent (``guest_agent.py``) serves one
request per connection.
"""

import socket
import struct
import time
from typing import Any, Callable, Dict, Optional, Tuple

from ray.experimental.sandbox._internal.nitro_sandboxes import guest_agent

# The longest handshake reply Firecracker sends: "OK <u32 port>\n".
_MAX_HANDSHAKE_BYTES = 32

# How long a single connection attempt may take, handshake included.
_CONNECT_TIMEOUT_SECONDS = 5.0

# The largest reply header the host reads. The agent's replies are a few
# hundred bytes; the payload, such as a command's output, follows separately.
_MAX_REPLY_HEADER_BYTES = 64 << 10

# struct ucred, which SO_PEERCRED returns: pid, uid, gid.
_UCRED = struct.Struct("3i")

# The longest error text from the guest that goes into an exception.
_MAX_ERROR_CHARS = 4096

# Extra time a request gets past the command's own timeout: the agent kills a
# timed-out command and drains its output for up to five seconds before it
# replies.
_REPLY_GRACE_SECONDS = 15.0


class AgentError(Exception):
    """The guest agent refused or failed a request."""


class AgentUnavailable(ConnectionError):
    """The guest agent can't be reached: not booted yet, or gone."""


def _read_line(sock: socket.socket) -> bytes:
    # Byte by byte, so nothing of the guest stream after the line is read.
    line = bytearray()
    while not line.endswith(b"\n"):
        if len(line) >= _MAX_HANDSHAKE_BYTES:
            raise AgentUnavailable(f"unexpected vsock handshake reply {bytes(line)!r}")
        byte = sock.recv(1)
        if not byte:
            raise AgentUnavailable("the vsock device closed the connection")
        line += byte
    return bytes(line)


def connect(
    uds_path: str,
    port: int = guest_agent.AGENT_VSOCK_PORT,
    handshake: bool = True,
    peer_pid: Optional[int] = None,
) -> socket.socket:
    """Open a stream to ``port`` in the guest.

    Args:
        uds_path: The Unix socket of the guest's vsock device.
        port: The guest port.
        handshake: Whether to speak Firecracker's ``CONNECT`` handshake. A
            guest agent run directly on a Unix socket, as the tests run it,
            has none.
        peer_pid: The process that must serve ``uds_path``, the sandbox's
            Firecracker, or None not to check. The socket's directory
            belongs to Firecracker's uid, so a path alone could lead to
            another socket, such as another sandbox's.

    Returns:
        The connected socket, in blocking mode with a connect timeout set.

    Raises:
        AgentUnavailable: If the socket or the guest port can't be reached.
    """
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(_CONNECT_TIMEOUT_SECONDS)
        sock.connect(uds_path)
        if peer_pid is not None:
            pid, _, _ = _UCRED.unpack(
                sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
            )
            if pid != peer_pid:
                raise AgentUnavailable(
                    f"{uds_path} is served by process {pid}, not by the "
                    f"sandbox's Firecracker, process {peer_pid}"
                )
        if handshake:
            sock.sendall(f"CONNECT {int(port)}\n".encode("ascii"))
            reply = _read_line(sock)
            if not reply.startswith(b"OK "):
                raise AgentUnavailable(
                    f"vsock CONNECT to port {port} failed: {reply!r}"
                )
    except AgentUnavailable:
        sock.close()
        raise
    except OSError as err:
        sock.close()
        raise AgentUnavailable(f"can't connect to {uds_path}: {err}") from err
    return sock


class AgentClient:
    """Sends requests to one sandbox's guest agent."""

    def __init__(
        self,
        uds_path: str,
        port: int = guest_agent.AGENT_VSOCK_PORT,
        handshake: bool = True,
        max_payload_bytes: Optional[int] = None,
        peer_pid: Optional[int] = None,
    ):
        """Make a client.

        Args:
            uds_path: The Unix socket of the guest's vsock device.
            port: The port the agent listens on.
            handshake: See :func:`connect`.
            max_payload_bytes: The largest reply payload to accept, such as a
                command's output, or None for no limit. The guest is not
                trusted, so a payload over the limit fails the request
                rather than filling the host's memory.
            peer_pid: See :func:`connect`.
        """
        self.uds_path = uds_path
        self.port = port
        self.handshake = handshake
        self.max_payload_bytes = max_payload_bytes
        self.peer_pid = peer_pid

    def request(
        self,
        message: Dict[str, Any],
        payload: bytes = b"",
        timeout: Optional[float] = None,
        max_payload_bytes: Optional[int] = None,
    ) -> Tuple[Dict[str, Any], bytes]:
        """Send one request and return the agent's reply and payload.

        Args:
            message: The request, with its ``op``.
            payload: Bytes that follow the request, such as file content.
            timeout: How long to wait for the reply, or None to wait for as
                long as the request takes.
            max_payload_bytes: The largest reply payload to accept for this
                request, such as 0 for a request whose reply has none. It
                lowers the client's limit and never raises it. None keeps the
                client's limit.

        Returns:
            The reply message, without ``ok``, and its payload.

        Raises:
            AgentUnavailable: If the agent can't be reached or the connection
                breaks.
            AgentError: If the agent reports that the request failed.
            TimeoutError: If no reply came within ``timeout``.
        """
        sock = connect(
            self.uds_path, self.port, handshake=self.handshake, peer_pid=self.peer_pid
        )
        deadline = None if timeout is None else time.monotonic() + timeout
        try:
            sock.settimeout(timeout)
            try:
                guest_agent.send_message(sock, message, payload)
                reply, _ = guest_agent.recv_message(
                    sock,
                    read_payload=False,
                    deadline=deadline,
                    max_message_bytes=_MAX_REPLY_HEADER_BYTES,
                )
                size = reply.get("size") or 0
                limits = [
                    x
                    for x in (self.max_payload_bytes, max_payload_bytes)
                    if x is not None
                ]
                limit = min(limits) if limits else None
                if limit is not None and size > limit:
                    raise AgentError(
                        f"the sandbox replied with {size} bytes, more than the "
                        f"{limit} this host accepts"
                    )
                reply_payload = (
                    guest_agent.recv_exact(sock, size, deadline) if size else b""
                )
            except socket.timeout as err:
                raise TimeoutError(
                    f"the sandbox didn't answer {message.get('op')!r} within "
                    f"{timeout} seconds"
                ) from err
            except (OSError, guest_agent.ProtocolError) as err:
                raise AgentUnavailable(
                    f"lost the connection to the sandbox: {err}"
                ) from err
        finally:
            sock.close()
        if not reply.get("ok"):
            error = str(reply.get("error") or "the request failed")
            raise AgentError(error[:_MAX_ERROR_CHARS])
        reply.pop("ok", None)
        reply.pop("size", None)
        return reply, reply_payload

    def wait_until_ready(
        self, deadline: float, alive: Optional[Callable[[], bool]] = None
    ) -> int:
        """Ping the agent until it answers, and return its protocol version.

        Args:
            deadline: The ``time.monotonic()`` by which it must answer.
            alive: A callable that returns False once the guest is gone, to
                stop waiting early.

        Returns:
            The agent's protocol version.

        Raises:
            AgentUnavailable: If it didn't answer by the deadline, or the
                guest stopped.
        """
        delay = 0.01
        last_error: Optional[Exception] = None
        while True:
            if alive is not None and not alive():
                raise AgentUnavailable("the sandbox stopped while booting")
            try:
                reply, _ = self.request(
                    {"op": "ping"},
                    timeout=_CONNECT_TIMEOUT_SECONDS,
                    max_payload_bytes=0,
                )
                version = reply.get("version") or 0
            except (AgentUnavailable, TimeoutError) as err:
                last_error = err
            else:
                if isinstance(version, int) and not isinstance(version, bool):
                    return version
                raise AgentUnavailable(
                    f"the sandbox's agent sent a bad protocol version: {version!r:.64}"
                )
            if time.monotonic() + delay > deadline:
                raise AgentUnavailable(
                    f"the sandbox's agent didn't answer in time: {last_error}"
                )
            time.sleep(delay)
            delay = min(delay * 2, 0.2)


def reply_timeout(command_timeout: Optional[float]) -> Optional[float]:
    """How long to wait for the reply to a command with ``command_timeout``."""
    if command_timeout is None:
        return None
    return float(command_timeout) + _REPLY_GRACE_SECONDS
