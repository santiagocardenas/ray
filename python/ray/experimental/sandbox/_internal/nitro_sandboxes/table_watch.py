"""Checks the node's nftables table as soon as something changes it.

The shared table, ``inet ray_nitro_sandboxes``, holds the containment of the
network="public" sandboxes in the node's network namespace, and the rules
that keep sandboxes in namespaces of their own apart. Something on the node
can change it at any time, such as a firewall service that reloads the
ruleset. A create or an allowlist change checks the table first; this checks
it as soon as a change to it is committed, so that the backend fails closed
then, not at the next create.

A daemon thread listens for nftables' change notifications on a netlink
socket. Each committed transaction ends with a new generation message, so
the thread checks once per transaction that changed the table, and also
every ``RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS`` and whenever the
socket dropped messages. Between changes it waits in recv(2), which costs
nothing. Without the subscription, which takes CAP_NET_ADMIN, it checks
every few seconds instead.

One process per node watches: each that runs public sandboxes starts a
thread, and the thread waits for an exclusive flock on a file in the
backend's state directory before it subscribes. When the process holding it
ends, the kernel releases the lock, and another takes over.
"""

import errno
import fcntl
import logging
import os
import socket
import struct
import threading
import time
from typing import Callable, List, Optional, Tuple

logger = logging.getLogger(__name__)

# From <linux/netlink.h>, <linux/netfilter/nfnetlink.h>,
# <linux/netfilter/nf_tables.h>, and <linux/netfilter.h>.
NETLINK_NETFILTER = 12
SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1
NFNLGRP_NFTABLES = 7
NFNL_SUBSYS_NFTABLES = 10
NFT_MSG_NEWGEN = 15
NFPROTO_INET = 1
# NFTA_TABLE_NAME, and the NFTA_*_TABLE attribute of every other nftables
# object: chains, rules, sets, set elements, objects, flowtables.
_TABLE_ATTRIBUTE = 1
_NLA_TYPE_MASK = 0x3FFF  # Leaves out NLA_F_NESTED and NLA_F_NET_BYTEORDER.
_NLMSG = struct.Struct("=IHHII")  # struct nlmsghdr
_NFGENMSG = struct.Struct("=BBH")  # struct nfgenmsg
_NLA = struct.Struct("=HH")  # struct nlattr

INTERVAL_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS"
DEFAULT_INTERVAL_SECONDS = 60.0
# How often a thread without the subscription checks, and how long one waits
# after an unexpected error before it starts over.
POLL_SECONDS = 5.0
RETRY_SECONDS = 5.0


def interval_from_env() -> float:
    """The seconds between checks when nothing changes the table.

    Returns:
        ``RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS``, or the default.

    Raises:
        ValueError: If it isn't a positive number.
    """
    value = os.environ.get(INTERVAL_ENV, "").strip()
    if not value:
        return DEFAULT_INTERVAL_SECONDS
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not 0 < seconds < float("inf"):
        raise ValueError(f"{INTERVAL_ENV}={value!r} must be a positive number")
    return seconds


def _align(length: int) -> int:
    return (length + 3) & ~3


def parse(data: bytes, table: str) -> Tuple[bool, bool]:
    """What a datagram of nftables notifications says.

    Args:
        data: The datagram, one or more netlink messages.
        table: The name of the inet table to look for.

    Returns:
        Whether a message changes the inet table ``table``, and whether one
        ends a committed transaction (a new generation).
    """
    name = table.encode()
    changed = committed = False
    offset = 0
    while offset + _NLMSG.size <= len(data):
        length, kind, _, _, _ = _NLMSG.unpack_from(data, offset)
        if length < _NLMSG.size or offset + length > len(data):
            break  # Truncated or malformed: nothing after it is reliable.
        end = offset + length
        if kind >> 8 == NFNL_SUBSYS_NFTABLES:
            if kind & 0xFF == NFT_MSG_NEWGEN:
                committed = True
            elif offset + _NLMSG.size + _NFGENMSG.size <= end:
                family, _, _ = _NFGENMSG.unpack_from(data, offset + _NLMSG.size)
                if family == NFPROTO_INET and _names(
                    data, offset + _NLMSG.size + _NFGENMSG.size, end, name
                ):
                    changed = True
        offset += _align(length)
    return changed, committed


def _names(data: bytes, offset: int, end: int, name: bytes) -> bool:
    """Whether the attributes in ``data[offset:end]`` name the table ``name``."""
    while offset + _NLA.size <= end:
        length, kind = _NLA.unpack_from(data, offset)
        if length < _NLA.size or offset + length > end:
            return False
        if kind & _NLA_TYPE_MASK == _TABLE_ATTRIBUTE:
            return data[offset + _NLA.size : offset + length].rstrip(b"\0") == name
        offset += _align(length)
    return False


def subscribe() -> Tuple[Optional[socket.socket], str]:
    """A netlink socket that gets nftables' change notifications.

    Returns:
        The socket, or None and the reason the kernel refused it.
    """
    sock = socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, NETLINK_NETFILTER
    )
    try:
        sock.bind((0, 0))
        sock.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, NFNLGRP_NFTABLES)
    except OSError as err:
        sock.close()
        return None, os.strerror(err.errno) if err.errno else str(err)
    return sock, ""


# The open lock files and sockets of this process's watches: a child that
# fork(2) made gets copies, which would keep the lock after this process
# ends, so the child closes them.
_watches: List["TableWatch"] = []
_watches_lock = threading.Lock()


def _forget_in_child() -> None:
    for watch in _watches:
        watch._close_in_child()
    _watches.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_in_child)


class TableWatch:
    """A thread that calls ``check`` after each change to the table.

    Args:
        table: The name of the inet table to watch.
        check: Checks the table and fails closed if it changed; it logs what
            it finds. An exception from it is logged.
        lock_path: The file whose exclusive flock picks the one process per
            node that watches.
        interval: Seconds between checks when nothing changes the table.
        subscriber: Makes the socket, as ``subscribe``, for tests.
    """

    def __init__(
        self,
        table: str,
        check: Callable[[], None],
        lock_path: str,
        interval: float = DEFAULT_INTERVAL_SECONDS,
        subscriber: Callable[[], Tuple[Optional[socket.socket], str]] = subscribe,
    ) -> None:
        self._table = table
        self._callback = check
        self._lock_path = lock_path
        self._interval = interval
        self._subscriber = subscriber
        self._lock_fd: Optional[int] = None
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self.watching = threading.Event()  # Set once this process watches.

    def start(self) -> None:
        """Start the thread, once."""
        with _watches_lock:
            if self._thread is not None:
                return
            _watches.append(self)
            self._thread = threading.Thread(
                target=self._run, name="nitro-sandboxes-table-watch", daemon=True
            )
            self._thread.start()

    def alive(self) -> bool:
        """Whether the thread runs, which it doesn't in a fork(2)ed child."""
        return self._thread is not None and self._thread.is_alive()

    def _run(self) -> None:
        while True:
            try:
                self.hold_lock()
                self.watch()
            except Exception:
                logger.exception(
                    "The watch of the nftables table inet %s failed; it starts "
                    "again in %s s",
                    self._table,
                    RETRY_SECONDS,
                )
                self._close_socket()
                time.sleep(RETRY_SECONDS)

    def hold_lock(self) -> None:
        """Wait until this process is the one that watches for the node."""
        if self._lock_fd is not None:
            return
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            raise
        self._lock_fd = fd

    def watch(self, stop: Optional[threading.Event] = None) -> None:
        """Check the table after each change, until ``stop`` is set.

        Args:
            stop: Ends the watch when set, for tests; None watches for good.
        """
        # A test's watch wakes each second to see whether to stop; for good,
        # it sleeps in recv(2) until a notification comes or a check is due.
        wake = 1.0 if stop is not None else None
        stop = stop or threading.Event()
        sock, reason = self._subscriber()
        self._sock = sock
        self.watching.set()
        self._check()  # What changed before the watch began.
        if sock is None:
            logger.warning(
                "Can't subscribe to nftables' change notifications (%s), so the "
                "nftables table inet %s is checked every %s s",
                reason,
                self._table,
                POLL_SECONDS,
            )
            while not stop.wait(POLL_SECONDS):
                self._check()
            return
        changed = False
        due = time.monotonic() + self._interval
        while not stop.is_set():
            remaining = due - time.monotonic()
            if remaining <= 0:
                self._check()
                changed = False
                due = time.monotonic() + self._interval
                continue
            sock.settimeout(remaining if wake is None else min(remaining, wake))
            try:
                data = sock.recv(1 << 16)
            except socket.timeout:
                continue
            except OSError as err:
                if err.errno != errno.ENOBUFS:
                    raise
                # The kernel dropped notifications: one of them may have been
                # about the table.
                self._check()
                changed = False
                due = time.monotonic() + self._interval
                continue
            ours, committed = parse(data, self._table)
            changed = changed or ours
            if changed and committed:
                self._check()
                changed = False
                due = time.monotonic() + self._interval

    def _check(self) -> None:
        try:
            self._callback()
        except Exception:
            logger.exception(
                "The check of the nftables table inet %s failed", self._table
            )

    def _close_socket(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    def _close_in_child(self) -> None:
        self._thread = None
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None
        self._close_socket()
