"""The agent that runs inside a Nitro Sandbox guest.

This file is copied into the guest's initial RAM disk and runs there as the
guest's first process, so it imports only the Python standard library, never
Ray, and keeps to Python 3.9. The host-side backend imports it too, for the
wire protocol (``send_message``, ``recv_message``, and the constants).

Layout of the guest:

* The initial RAM disk holds the interpreter, the modules this file imports,
  and this file. It is the root of the agent, which nothing in the sandbox
  sees unless it leaves the chroot below.
* ``/dev/vda`` is the image's EROFS root filesystem, read-only; ``/dev/vdb``
  is an ext4 scratch disk that holds the sandbox's writes. The agent mounts an
  overlay of the two at ``ROOT``, and every command and file operation runs
  chrooted there, so the sandbox sees the image as its root filesystem.

The agent listens on a vsock port, which Firecracker connects to a Unix socket
on the parent instance. Each request is one connection: a message from the
host, an optional payload, and one reply message with an optional payload. A
message is a 4-byte big-endian length and that many bytes of UTF-8 JSON. A
message whose ``size`` field is set is followed by ``size`` bytes of payload.

Requests (``op``):

* ``ping``: replies with the protocol version.
* ``init``: configures the guest once, after boot: network, resolvers,
  ``/etc/hosts``, hostname, the working directory, and the capability set
  that commands run with.
* ``exec``: runs a command to completion and replies with its exit status,
  then its stdout and stderr as the payload.
* ``read_file`` and ``write_file``: transfer one file.

Commands and file operations run in a launcher: this file, started again with
``--launch``, which takes its instructions on a pipe whose descriptor
follows ``--launch``, then enters the exec's cgroup, chroots, sets the user
and capabilities, and executes the command. A fresh single-threaded process
does that, so the threaded server never forks Python code.
"""

import ctypes
import errno
import json
import os
import resource
import select
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import IO, Any, Dict, List, Optional, Tuple

# Bumped when a message changes in a way the other side must know about. The
# host refuses a guest image with another version, and rebuilds its default
# image when this file changes.
PROTOCOL_VERSION = 1

# The vsock port the agent listens on inside the guest.
AGENT_VSOCK_PORT = 52000

# The overlay root filesystem that commands see as ``/``.
ROOT = "/run/ray/rootfs"
_LOWER = "/run/ray/lower"
_SCRATCH = "/run/ray/scratch"
_ROOTFS_DEVICE = "/dev/vda"
_SCRATCH_DEVICE = "/dev/vdb"
_NIC = "eth0"

# Per-exec cgroups live under this directory of the guest's cgroup2 mount.
_CGROUP_PARENT = "/sys/fs/cgroup/ray"

# The largest message a peer accepts. Payloads are separate and unbounded.
MAX_MESSAGE_BYTES = 16 << 20

# How long the agent waits for its block devices after boot.
_DEVICE_WAIT_SECONDS = 30.0

# What gVisor's ``runsc spec`` gives a container, which Ray's gVisor backend
# keeps unless the sandbox's config says otherwise: commands get the same
# defaults on either backend.
DEFAULT_CAPABILITIES = ("CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE")
DEFAULT_NOFILE = 1024
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Linux capability numbers, from include/uapi/linux/capability.h.
CAPABILITIES = {
    "CAP_CHOWN": 0,
    "CAP_DAC_OVERRIDE": 1,
    "CAP_DAC_READ_SEARCH": 2,
    "CAP_FOWNER": 3,
    "CAP_FSETID": 4,
    "CAP_KILL": 5,
    "CAP_SETGID": 6,
    "CAP_SETUID": 7,
    "CAP_SETPCAP": 8,
    "CAP_LINUX_IMMUTABLE": 9,
    "CAP_NET_BIND_SERVICE": 10,
    "CAP_NET_BROADCAST": 11,
    "CAP_NET_ADMIN": 12,
    "CAP_NET_RAW": 13,
    "CAP_IPC_LOCK": 14,
    "CAP_IPC_OWNER": 15,
    "CAP_SYS_MODULE": 16,
    "CAP_SYS_RAWIO": 17,
    "CAP_SYS_CHROOT": 18,
    "CAP_SYS_PTRACE": 19,
    "CAP_SYS_PACCT": 20,
    "CAP_SYS_ADMIN": 21,
    "CAP_SYS_BOOT": 22,
    "CAP_SYS_NICE": 23,
    "CAP_SYS_RESOURCE": 24,
    "CAP_SYS_TIME": 25,
    "CAP_SYS_TTY_CONFIG": 26,
    "CAP_MKNOD": 27,
    "CAP_LEASE": 28,
    "CAP_AUDIT_WRITE": 29,
    "CAP_AUDIT_CONTROL": 30,
    "CAP_SETFCAP": 31,
    "CAP_MAC_OVERRIDE": 32,
    "CAP_MAC_ADMIN": 33,
    "CAP_SYSLOG": 34,
    "CAP_WAKE_ALARM": 35,
    "CAP_BLOCK_SUSPEND": 36,
    "CAP_AUDIT_READ": 37,
    "CAP_PERFMON": 38,
    "CAP_BPF": 39,
    "CAP_CHECKPOINT_RESTORE": 40,
}

_PR_CAPBSET_DROP = 24
# capget(2) and capset(2): version 3 takes two 32-bit words for each set.
_LINUX_CAPABILITY_VERSION_3 = 0x20080522


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


# Exit statuses a shell gives a command it can't run.
_EXIT_CANNOT_EXECUTE = 126
_EXIT_NOT_FOUND = 127


class ProtocolError(Exception):
    """A peer sent something that isn't a valid message."""


# ---------------------------------------------------------------------------
# Wire protocol, shared with the host.
# ---------------------------------------------------------------------------


def recv_exact(
    sock: socket.socket, size: int, deadline: Optional[float] = None
) -> bytes:
    """Read exactly ``size`` bytes.

    Args:
        sock: The connected socket.
        size: How many bytes to read.
        deadline: The ``time.monotonic()`` by which all of them must arrive,
            or None. A peer that sends a byte at a time can't stretch the
            wait past it, as it could a timeout that each ``recv`` restarts.

    Returns:
        The bytes.

    Raises:
        socket.timeout: If the deadline passes first.
        ProtocolError: If the peer closes the connection first.
    """
    chunks = []
    while size > 0:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("timed out")
            sock.settimeout(left)
        chunk = sock.recv(min(size, 1 << 20))
        if not chunk:
            raise ProtocolError("connection closed mid-message")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def send_message(
    sock: socket.socket, message: Dict[str, Any], payload: bytes = b""
) -> None:
    """Send ``message`` and, if given, ``payload`` (sets ``message["size"]``)."""
    if payload:
        message = dict(message, size=len(payload))
    data = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_MESSAGE_BYTES:
        raise ProtocolError(f"message of {len(data)} bytes is too large")
    sock.sendall(struct.pack(">I", len(data)) + data)
    if payload:
        sock.sendall(payload)


def recv_message(
    sock: socket.socket,
    read_payload: bool = True,
    deadline: Optional[float] = None,
    max_message_bytes: int = MAX_MESSAGE_BYTES,
) -> Tuple[Dict[str, Any], bytes]:
    """Receive a message and its payload (unless ``read_payload`` is False).

    Args:
        sock: The connected socket.
        read_payload: Whether to read the payload that follows the message.
        deadline: See :func:`recv_exact`.
        max_message_bytes: The largest message to accept, payload excluded.

    Returns:
        The message and its payload, empty if not read.
    """
    (length,) = struct.unpack(">I", recv_exact(sock, 4, deadline))
    if length > max_message_bytes:
        raise ProtocolError(f"message of {length} bytes is too large")
    try:
        message = json.loads(recv_exact(sock, length, deadline).decode("utf-8"))
    except (ValueError, RecursionError) as err:  # Nesting too deep is invalid too.
        raise ProtocolError(f"message is not JSON: {err}") from None
    if not isinstance(message, dict):
        raise ProtocolError("message is not a JSON object")
    size = message.get("size") or 0
    if not isinstance(size, int) or size < 0:
        raise ProtocolError(f"invalid payload size {size!r}")
    payload = recv_exact(sock, size, deadline) if read_payload and size else b""
    return message, payload


# ---------------------------------------------------------------------------
# The launcher: one fresh process per command or file operation.
# ---------------------------------------------------------------------------


def _lookup_db_entry(text: str, name: str) -> Optional[List[str]]:
    """The ``name`` entry of a passwd(5) or group(5) file, split on ':'."""
    for line in text.splitlines():
        fields = line.split(":")
        if fields and fields[0] == name:
            return fields
    return None


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _numeric_id(text: str) -> bool:
    """Whether ``text`` is a uid or gid: ASCII digits, below 2**32 - 1."""
    # The length check comes first: int() refuses very long digit strings.
    return (
        len(text) <= 10 and text.isascii() and text.isdigit() and int(text) < 0xFFFFFFFF
    )


def resolve_user(user: Optional[str]) -> Tuple[int, int, List[int], Optional[str]]:
    """Resolve ``user`` against ``/etc/passwd`` and ``/etc/group`` as seen now.

    The launcher calls this after it chroots, so it reads the sandbox's own
    account files, including users added since the sandbox started.

    Args:
        user: None (root, or the agent's own user when it isn't root),
            ``uid``, ``uid:gid``, or ``name[:group]``.

    Returns:
        The uid, gid, supplementary gids, and home directory (None if the
        user has no passwd entry).

    Raises:
        LookupError: When a named user or group is unknown.
    """
    if not user:
        # Root in a guest. A development agent that isn't root runs commands
        # as its own user.
        user = "0" if os.geteuid() == 0 else f"{os.getuid()}:{os.getgid()}"
    name, _, group = str(user).partition(":")
    passwd = _read_text("/etc/passwd")
    entry = None
    if _numeric_id(name):
        uid = int(name)
        for line in passwd.splitlines():
            fields = line.split(":")
            if len(fields) > 3 and fields[2] == name:
                entry = fields
                break
    else:
        entry = _lookup_db_entry(passwd, name)
        if entry is None or len(entry) < 4 or not _numeric_id(entry[2]):
            raise LookupError(
                f"user {name!r} not found in the sandbox's /etc/passwd; "
                "pass a numeric uid instead"
            )
        uid = int(entry[2])
    home = entry[5] if entry is not None and len(entry) > 5 else None
    groups_text = _read_text("/etc/group")
    if group:
        if _numeric_id(group):
            gid = int(group)
        else:
            group_entry = _lookup_db_entry(groups_text, group)
            if (
                group_entry is None
                or len(group_entry) < 3
                or not _numeric_id(group_entry[2])
            ):
                raise LookupError(
                    f"group {group!r} not found in the sandbox's /etc/group; "
                    "pass a numeric gid instead"
                )
            gid = int(group_entry[2])
    elif entry is not None and _numeric_id(entry[3]):
        gid = int(entry[3])
    else:
        # A uid with no passwd entry runs in group 0, as runsc exec does.
        gid = 0
    supplementary: List[int] = []
    # A user with a passwd entry, named or by uid, gets the groups that list
    # its name, as container engines do.
    member = entry[0] if entry is not None else None
    if member:
        for line in groups_text.splitlines():
            fields = line.split(":")
            if len(fields) > 3 and _numeric_id(fields[2]):
                if member in fields[3].split(",") and int(fields[2]) != gid:
                    supplementary.append(int(fields[2]))
    return uid, gid, supplementary, home


def _capability_numbers(names: List[str]) -> set:
    numbers = set()
    for cap in names:
        number = CAPABILITIES.get(str(cap).upper())
        if number is None:
            raise ValueError(f"unknown capability {cap!r}")
        numbers.add(number)
    return numbers


def _limit_process_capabilities(keep: List[str]) -> None:
    """Reduce this process's own capability sets to ``keep``.

    Sets the permitted and effective sets to ``keep``, less any capability
    the process doesn't hold, and empties the inheritable set, which also
    empties the ambient set. The bounding set only takes effect at the next
    execve, so without this a file call, which opens its path in the
    launcher itself, would keep all of root's capabilities, and could follow
    ``/proc/1/root`` out of the sandbox root.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    mask = 0
    for number in _capability_numbers(keep):
        mask |= 1 << number
    header = _CapHeader(_LINUX_CAPABILITY_VERSION_3, 0)
    data = (_CapData * 2)()
    if libc.capget(ctypes.byref(header), data) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"capget: {os.strerror(err)}")
    for word in range(2):
        held = data[word].permitted
        data[word].permitted = data[word].effective = (mask >> (32 * word)) & held
        data[word].inheritable = 0
    if libc.capset(ctypes.byref(header), data) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"capset: {os.strerror(err)}")


def _drop_bounding_capabilities(keep: List[str]) -> None:
    """Drop every capability outside ``keep`` from the bounding set.

    A root process that then executes a program gets exactly the bounding set
    as its permitted and effective sets, and a non-root process gets none, so
    this is the whole of the OCI process capabilities for these commands.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    wanted = _capability_numbers(keep)
    try:
        with open("/proc/sys/kernel/cap_last_cap", encoding="ascii") as f:
            last = int(f.read())
    except (OSError, ValueError):
        last = max(CAPABILITIES.values())
    for number in range(last + 1):
        if number in wanted:
            continue
        if libc.prctl(_PR_CAPBSET_DROP, number, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            if err != errno.EINVAL:  # A capability this kernel doesn't know.
                raise OSError(err, f"PR_CAPBSET_DROP {number}: {os.strerror(err)}")


def _launch(spec: Dict[str, Any]) -> None:
    """Enter the exec's cgroup and the sandbox root, then run ``spec``.

    Runs in the launcher process. Does not return when it executes a
    command; for a file operation, exits when the transfer is done.
    """
    cgroup = spec.get("cgroup")
    if cgroup:
        with open(os.path.join(cgroup, "cgroup.procs"), "w", encoding="ascii") as f:
            f.write("0")
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as f:
            f.write("0")
    except OSError:
        pass
    for sig in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, signal.SIG_DFL)
    capabilities = spec.get("capabilities")
    if capabilities is not None and os.geteuid() == 0:
        _drop_bounding_capabilities(capabilities)
    root = spec.get("root") or "/"
    if root != "/":
        os.chroot(root)
    os.chdir("/")
    try:
        uid, gid, groups, home = resolve_user(spec.get("user"))
    except LookupError as err:
        _fail(_EXIT_CANNOT_EXECUTE, str(err))
    nofile = spec.get("nofile")
    if nofile:
        resource.setrlimit(resource.RLIMIT_NOFILE, (int(nofile), int(nofile)))
    if os.geteuid() == 0:
        try:
            os.setgroups(groups)
            os.setgid(gid)
            os.setuid(uid)
        except (OSError, OverflowError) as err:
            _fail(_EXIT_CANNOT_EXECUTE, f"cannot run as {spec.get('user')!r}: {err}")
        if capabilities is not None:
            # From here on the launcher has a command's privileges, so a
            # file call, and the change to the working directory, can't use
            # root's other capabilities to leave the sandbox root.
            _limit_process_capabilities(capabilities)
    elif (uid, gid) != (os.getuid(), os.getgid()):
        _fail(_EXIT_CANNOT_EXECUTE, "the agent can't switch users unless it is root")
    cwd = spec.get("cwd") or "/"
    try:
        os.chdir(cwd)
    except OSError as err:
        # A file call with an absolute path doesn't need it, so it still
        # works after sandbox code removed the working directory.
        if spec.get("op", "exec") == "exec" or not os.path.isabs(
            spec.get("path") or ""
        ):
            _fail(_EXIT_CANNOT_EXECUTE, f"cannot change directory to {cwd!r}: {err}")

    op = spec.get("op", "exec")
    if op == "exec":
        env = dict(spec.get("env") or {})
        env.setdefault("PATH", DEFAULT_PATH)
        env.setdefault("HOME", home or "/")
        argv = list(spec["argv"])
        try:
            os.execvpe(argv[0], argv, env)
        except FileNotFoundError:
            _fail(_EXIT_NOT_FOUND, f"{argv[0]}: command not found")
        except OSError as err:
            _fail(_EXIT_CANNOT_EXECUTE, f"{argv[0]}: {err.strerror}")
    elif op == "read_file":
        max_bytes = spec.get("max_bytes")
        _copy_fd(
            _open_for_read(spec["path"]),
            sys.stdout.fileno(),
            spec["path"],
            "read",
            # One byte past the limit shows the host that the file is larger.
            None if max_bytes is None else max_bytes + 1,
        )
        os._exit(0)
    elif op == "write_file":
        _copy_fd(
            sys.stdin.fileno(),
            _open_for_write(spec["path"], spec.get("append")),
            spec["path"],
            "write",
        )
        os._exit(0)
    _fail(_EXIT_CANNOT_EXECUTE, f"unknown launch operation {op!r}")


def _byte_limit(message: Dict[str, Any], key: str) -> Optional[int]:
    """The byte limit ``message[key]``: a nonnegative int, or None for none."""
    value = message.get(key)
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError(f"{key} must be a nonnegative integer or null")
    return value


def _regular_file(fd: int, path: str, verb: str) -> int:
    """Return ``fd`` in blocking mode if it is a regular file, else fail.

    The guest isn't trusted: a FIFO or a device at the path would block the
    transfer or never end it. The fd was opened with ``O_NONBLOCK``, so that
    opening a FIFO doesn't wait for its other end, and with ``O_NOCTTY``, so
    that a terminal doesn't become the agent's. Some regular files in
    ``/proc`` can block too; the request's timeout bounds those.
    """
    mode = os.fstat(fd).st_mode
    if not stat.S_ISREG(mode):
        os.close(fd)
        kind = "Is a directory" if stat.S_ISDIR(mode) else "Not a regular file"
        _fail(1, f"cannot {verb} {path!r}: {kind}")
    os.set_blocking(fd, True)
    return fd


def _open_for_read(path: str) -> int:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as err:
        _fail(1, f"cannot read {path!r}: {err.strerror}")
    return _regular_file(fd, path, "read")


def _open_for_write(path: str, append: bool) -> int:
    # Truncated only once it's known to be a regular file.
    flags = os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    if append:
        flags |= os.O_APPEND
    try:
        try:
            fd = os.open(path, flags, 0o644)
        except FileNotFoundError:
            # As the gVisor backend's fallback does: create missing parents.
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            fd = os.open(path, flags, 0o644)
    except OSError as err:
        # ENXIO: a FIFO with no reader, which isn't a regular file either.
        _fail(1, f"cannot write {path!r}: {err.strerror}")
    fd = _regular_file(fd, path, "write")
    if not append:
        os.ftruncate(fd, 0)
    return fd


def _copy_fd(
    source: int, destination: int, path: str, verb: str, limit: Optional[int] = None
) -> None:
    """Copy ``source`` to ``destination``: all of it, or its first ``limit`` bytes."""
    left = limit
    try:
        while left is None or left > 0:
            chunk = os.read(source, 1 << 20 if left is None else min(left, 1 << 20))
            if not chunk:
                return
            if left is not None:
                left -= len(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(destination, view)
                view = view[written:]
    except OSError as err:
        _fail(1, f"cannot {verb} {path!r}: {err.strerror}")


def _fail(status: int, message: str) -> None:
    try:
        os.write(2, message.encode("utf-8", "replace") + b"\n")
    finally:
        os._exit(status)


# ---------------------------------------------------------------------------
# The server.
# ---------------------------------------------------------------------------


class Agent:
    """Serves the host's requests for one sandbox."""

    def __init__(self, root: str, cgroup_parent: Optional[str], guest: bool):
        """Make an agent.

        Args:
            root: The directory commands see as ``/``.
            cgroup_parent: The cgroup2 directory to create per-exec cgroups
                in, or None to kill a timed-out command's process group only.
            guest: Whether this runs as a sandbox guest, where ``init``
                configures the network and hostname.
        """
        self.root = root
        self.cgroup_parent = cgroup_parent
        self.guest = guest
        self.capabilities: List[str] = list(DEFAULT_CAPABILITIES)
        self.workdir = "/"
        self._init_lock = threading.Lock()
        self._initialized = False
        self._exec_ids = iter(range(1, 1 << 62))
        self._exec_ids_lock = threading.Lock()
        self._busy_cgroups: List[str] = []
        self._busy_cgroups_lock = threading.Lock()

    # -- dispatch ----------------------------------------------------------

    def handle(self, sock: socket.socket) -> None:
        message, payload = recv_message(sock)
        op = message.get("op")
        handler = getattr(self, f"_op_{op}", None) if isinstance(op, str) else None
        try:
            if handler is None:
                raise ValueError(f"unknown operation {op!r}")
            reply, reply_payload = handler(message, payload)
        except Exception as err:  # Reported to the host, which raises it.
            if not isinstance(err, (OSError, LookupError, ValueError, RuntimeError)):
                # Not traceback.print_exc(): formatting a traceback imports
                # modules, such as ast, that the guest image doesn't carry.
                print(
                    f"ray-sandbox-agent: {op!r} failed: {type(err).__name__}: {err}",
                    file=sys.stderr,
                    flush=True,
                )
            reply, reply_payload = {"ok": False, "error": str(err)}, b""
        send_message(sock, reply, reply_payload)

    def _op_ping(
        self, message: Dict[str, Any], payload: bytes
    ) -> Tuple[Dict[str, Any], bytes]:
        return {"ok": True, "version": PROTOCOL_VERSION}, b""

    def _op_init(
        self, message: Dict[str, Any], payload: bytes
    ) -> Tuple[Dict[str, Any], bytes]:
        with self._init_lock:
            if self._initialized:
                raise RuntimeError("the sandbox was already initialized")
            # Fail closed: without a list, commands get the default set.
            caps = message.get("capabilities")
            caps = (
                list(DEFAULT_CAPABILITIES)
                if caps is None
                else [str(cap).upper() for cap in caps]
            )
            unknown = [cap for cap in caps if cap not in CAPABILITIES]
            if unknown:
                raise ValueError(f"unknown capabilities {unknown}")
            if self.guest:
                hostname = message.get("hostname")
                if hostname:
                    socket.sethostname(hostname)
                network = message.get("network")
                if network:
                    _configure_network(network)
            resolvers = message.get("resolvers")
            if (
                not self.guest
                and os.path.realpath(self.root) == "/"
                and (resolvers is not None or message.get("hosts") is not None)
            ):
                raise ValueError("outside a guest, init won't write the host's /etc")
            etc = _inside_root(self.root, "/etc")
            os.makedirs(etc, exist_ok=True)
            if resolvers is not None:
                _replace_file(
                    os.path.join(etc, "resolv.conf"),
                    "".join(f"nameserver {ip}\n" for ip in resolvers),
                )
            hosts = message.get("hosts")
            if hosts is not None:
                _replace_file(os.path.join(etc, "hosts"), hosts)
            workdir = message.get("workdir") or "/"
            # A workdir the image lacks is created, as on gVisor.
            os.makedirs(_inside_root(self.root, workdir), exist_ok=True)
            self.workdir = workdir
            self.capabilities = caps
            self._initialized = True
        return {"ok": True}, b""

    def _op_exec(
        self, message: Dict[str, Any], payload: bytes
    ) -> Tuple[Dict[str, Any], bytes]:
        argv = message.get("argv")
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(a, str) for a in argv)
        ):
            raise ValueError("exec needs argv, a non-empty list of strings")
        timeout = message.get("timeout")
        max_output_bytes = _byte_limit(message, "max_output_bytes")
        spec = {
            "op": "exec",
            "argv": argv,
            "env": message.get("env") or {},
            "cwd": message.get("cwd") or self.workdir,
            "user": message.get("user"),
        }
        start = time.monotonic()
        status, stdout, stderr, timed_out = self._run(
            spec,
            stdin=b"",
            timeout=None if timeout is None else float(timeout),
            combine_output=bool(message.get("combine_output")),
            max_output_bytes=max_output_bytes,
        )
        reply = {
            "ok": True,
            "exit_code": status,
            "timed_out": timed_out,
            "duration": time.monotonic() - start,
            "stdout_size": len(stdout),
            "stderr_size": len(stderr),
        }
        return reply, stdout + stderr

    def _op_read_file(
        self, message: Dict[str, Any], payload: bytes
    ) -> Tuple[Dict[str, Any], bytes]:
        max_bytes = _byte_limit(message, "max_bytes")
        spec = {
            "op": "read_file",
            "path": message["path"],
            "cwd": self.workdir,
            "max_bytes": max_bytes,
        }
        content = self._transfer(
            spec,
            b"",
            message.get("timeout"),
            max_output_bytes=max_bytes,
        )
        return {"ok": True}, content

    def _op_write_file(
        self, message: Dict[str, Any], payload: bytes
    ) -> Tuple[Dict[str, Any], bytes]:
        spec = {
            "op": "write_file",
            "path": message["path"],
            "append": bool(message.get("append")),
            "cwd": self.workdir,
        }
        self._transfer(spec, payload, message.get("timeout"))
        return {"ok": True}, b""

    def _transfer(
        self,
        spec: Dict[str, Any],
        stdin: bytes,
        timeout: Any,
        max_output_bytes: Optional[int] = None,
    ) -> bytes:
        """Run a file operation within ``timeout`` seconds, or None for none.

        Keeps at most ``max_output_bytes``, plus one, of what it reads.
        """
        timeout = None if timeout is None else float(timeout)
        status, stdout, stderr, timed_out = self._run(
            spec, stdin, timeout, max_output_bytes=max_output_bytes
        )
        if timed_out:
            raise TimeoutError(
                f"{spec['op']} of {spec['path']!r} didn't finish within "
                f"{timeout} seconds"
            )
        if status != 0:
            raise OSError(stderr.decode("utf-8", "replace").strip())
        return stdout

    # -- running the launcher ------------------------------------------------

    def _new_cgroup(self) -> Optional[str]:
        if self.cgroup_parent is None:
            return None
        self._collect_cgroups()
        with self._exec_ids_lock:
            exec_id = next(self._exec_ids)
        path = os.path.join(self.cgroup_parent, f"exec-{exec_id}")
        os.mkdir(path)
        return path

    def _release_cgroup(self, path: Optional[str]) -> None:
        """Remove an exec's cgroup, or keep it until its processes exit.

        A command may leave processes behind, such as
        ``nohup x >/dev/null 2>&1 &``. They keep running, as on gVisor, and
        their cgroup goes once they all exit. One that keeps the command's
        output open, as ``nohup x &`` does, holds the exec until it exits or
        the exec's timeout kills it.
        """
        if path is None:
            return
        try:
            os.rmdir(path)
        except OSError:
            with self._busy_cgroups_lock:
                self._busy_cgroups.append(path)

    def _collect_cgroups(self) -> None:
        with self._busy_cgroups_lock:
            busy, self._busy_cgroups = self._busy_cgroups, []
        for path in busy:
            self._release_cgroup(path)

    def _run(
        self,
        spec: Dict[str, Any],
        stdin: bytes,
        timeout: Optional[float] = None,
        combine_output: bool = False,
        max_output_bytes: Optional[int] = None,
    ) -> Tuple[int, bytes, bytes, bool]:
        """Run the launcher for ``spec`` and collect what it writes.

        Args:
            spec: The command for the launcher: its argv, user, env, and cwd.
            stdin: What to write to the command's standard input.
            timeout: Seconds after which to kill the command, or None.
            combine_output: Send stderr to stdout, in the order written.
            max_output_bytes: Keep at most this many bytes, plus one to show
                that there were more, of stdout and of stderr. The rest is
                read and dropped. None keeps all of it.

        Returns:
            The exit status, stdout, stderr (empty with ``combine_output``),
            and whether the command timed out and was killed.
        """
        cgroup = self._new_cgroup()
        spec = dict(
            spec,
            root=self.root,
            cgroup=cgroup,
            capabilities=self.capabilities,
            nofile=DEFAULT_NOFILE,
        )
        deadline = None if timeout is None else time.monotonic() + timeout
        keep = None if max_output_bytes is None else max_output_bytes + 1
        control_read, control_write = os.pipe()
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", os.path.abspath(__file__)]
                + ["--launch", str(control_read)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if combine_output else subprocess.PIPE,
                pass_fds=(control_read,),
                start_new_session=True,
                cwd="/",
            )
        except BaseException:
            os.close(control_write)
            self._release_cgroup(cgroup)
            raise
        finally:
            os.close(control_read)
        try:
            try:
                sent = _write_before(
                    control_write, json.dumps(spec).encode("utf-8"), deadline
                )
            finally:
                os.close(control_write)
            if sent:
                stdout, stderr, timed_out = _communicate(proc, stdin, timeout, keep)
            else:
                stdout, stderr, timed_out = b"", b"", True
            if not timed_out:
                # A command can close its output and keep running, so the
                # deadline also covers the wait for it to exit.
                left = None if deadline is None else deadline - time.monotonic()
                try:
                    proc.wait(None if left is None else max(0.0, left))
                except subprocess.TimeoutExpired:
                    timed_out = True
            if timed_out:
                _kill_exec(proc, cgroup)
                # A process that escaped the kill can hold the pipes open.
                more_out, more_err, _ = _communicate(proc, b"", 5.0, keep)
                stdout = (stdout + more_out)[:keep]
                stderr = (stderr + more_err)[:keep]
                _close_pipes(proc)
            status = proc.wait()
        except BaseException:
            _kill_exec(proc, cgroup)
            _close_pipes(proc)
            proc.wait()
            raise
        finally:
            self._release_cgroup(cgroup)
        if status < 0:  # Killed by a signal, reported as a shell would.
            status = 128 - status
        return status, stdout, stderr or b"", timed_out


def _communicate(
    proc: subprocess.Popen,
    stdin: bytes,
    timeout: Optional[float],
    max_bytes: Optional[int] = None,
) -> Tuple[bytes, bytes, bool]:
    """Write ``stdin``, then read stdout and stderr until both close.

    Args:
        proc: The process, started with pipes for all three streams.
        stdin: What to write to its standard input before closing it.
        timeout: Seconds to wait for both pipes to close, or None.
        max_bytes: Keep at most this many bytes of each output, and read and
            drop the rest, so that the command never blocks on a full pipe.
            None keeps all of it.

    Returns:
        stdout, stderr, and True if ``timeout`` passed first.
    """
    deadline = None if timeout is None else time.monotonic() + timeout
    buffers = {}
    kept = {}
    readers = []
    for name in ("stdout", "stderr"):
        pipe = getattr(proc, name)
        if pipe is not None and not pipe.closed:
            buffers[pipe.fileno()] = []
            kept[pipe.fileno()] = 0
            readers.append(pipe.fileno())
    writer = proc.stdin.fileno() if proc.stdin and not proc.stdin.closed else None
    view = memoryview(stdin)
    if writer is not None and not view:
        proc.stdin.close()
        writer = None
    if writer is not None:
        # A full pipe would block a write past the deadline.
        os.set_blocking(writer, False)
    while readers or writer is not None:
        wait = None if deadline is None else max(0.0, deadline - time.monotonic())
        if wait == 0.0:
            return _joined(proc, buffers) + (True,)
        readable, writable, _ = select.select(
            readers, [writer] if writer is not None else [], [], wait
        )
        for fd in readable:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                readers.remove(fd)
                continue
            if max_bytes is not None:
                chunk = chunk[: max_bytes - kept[fd]]
            if chunk:
                buffers[fd].append(chunk)
                kept[fd] += len(chunk)
        if writable:
            try:
                written = os.write(writer, view[: 1 << 20])
                view = view[written:]
            except BlockingIOError:
                pass
            except BrokenPipeError:
                view = view[:0]
            if not view:
                proc.stdin.close()
                writer = None
    return _joined(proc, buffers) + (False,)


def _write_before(fd: int, data: bytes, deadline: Optional[float]) -> bool:
    """Write ``data`` to the pipe ``fd`` unless ``deadline`` passes first.

    Args:
        fd: The pipe's write end. This makes it non-blocking.
        data: What to write.
        deadline: A ``time.monotonic()`` time, or None for none.

    Returns:
        False if the deadline passed before every byte was written.
    """
    os.set_blocking(fd, False)
    view = memoryview(data)
    while view:
        wait = None if deadline is None else max(0.0, deadline - time.monotonic())
        if wait == 0.0:
            return False
        _, writable, _ = select.select([], [fd], [], wait)
        if writable:
            try:
                view = view[os.write(fd, view) :]
            except BlockingIOError:
                pass
    return True


def _joined(
    proc: subprocess.Popen, buffers: Dict[int, List[bytes]]
) -> Tuple[bytes, bytes]:
    def take(pipe: Optional[IO[bytes]]) -> bytes:
        if pipe is None or pipe.closed:
            return b""
        return b"".join(buffers.pop(pipe.fileno(), []))

    return take(proc.stdout), take(proc.stderr)


def _close_pipes(proc: subprocess.Popen) -> None:
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None and not pipe.closed:
            pipe.close()


def _kill_exec(proc: subprocess.Popen, cgroup: Optional[str]) -> None:
    """Kill a command and every process it started.

    The launcher's session gets SIGKILL first, because the launcher joins
    the cgroup only once it runs, so a timeout that fires earlier finds the
    cgroup empty. The exec's cgroup then holds every process left,
    including children that left the session with ``setsid``, so
    ``cgroup.kill`` reaches every one in a single write.
    """
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    if cgroup is not None:
        try:
            with open(os.path.join(cgroup, "cgroup.kill"), "w", encoding="ascii") as f:
                f.write("1")
        except OSError:
            pass


_MAX_SYMLINKS = 40  # Linux's limit before ELOOP.


def _inside_root(root: str, path: str) -> str:
    """``path`` under ``root``, with the image's symlinks followed in ``root``.

    The agent writes these paths itself, outside the chroot, so it follows
    each symlink as the chroot would: an absolute target starts again at
    ``root``, and ``..`` stops there. Otherwise an image whose ``/etc`` is an
    absolute symlink would redirect the writes into the agent's own
    filesystem. The agent calls this before any command runs, so nothing in
    the sandbox changes the links meanwhile.

    Args:
        root: The sandbox's root directory.
        path: An absolute path inside the sandbox.

    Returns:
        The path on the agent's side, under ``root``.

    Raises:
        ValueError: If the path crosses more than 40 symlinks.
    """
    if root == "/":
        return path
    todo = [p for p in path.split("/") if p not in ("", ".")]
    done = []
    links = 0
    while todo:
        part = todo.pop(0)
        if part == "..":
            if done:
                done.pop()
            continue
        candidate = os.path.join(root, *done, part)
        if not os.path.islink(candidate):
            done.append(part)
            continue
        links += 1
        if links > _MAX_SYMLINKS:
            raise ValueError(f"{path!r} crosses too many symlinks")
        target = os.readlink(candidate)
        if target.startswith("/"):
            done = []
        todo = [p for p in target.split("/") if p not in ("", ".")] + todo
    return os.path.join(root, *done)


def _replace_file(path: str, content: str) -> None:
    """Write ``path`` as a regular file, replacing what else is there.

    The image isn't trusted: a symlink would redirect the write, and a
    named pipe or a device would block it or take it.
    """
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None and not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
        os.unlink(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, 0o644)


def _run_tool(*argv: str) -> None:
    result = subprocess.run(
        argv, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"{' '.join(argv)} failed ({result.returncode}): {result.stderr.strip()}"
        )


def _configure_network(network: Dict[str, Any]) -> None:
    """Give the guest's NIC its address and the parent's TAP as its gateway."""
    deadline = time.monotonic() + _DEVICE_WAIT_SECONDS
    while not os.path.exists(f"/sys/class/net/{_NIC}"):
        if time.monotonic() > deadline:
            raise RuntimeError(f"the sandbox has no {_NIC} network interface")
        time.sleep(0.01)
    address = f"{network['address']}/{int(network['prefix'])}"
    _run_tool("ip", "addr", "add", address, "dev", _NIC)
    if network.get("mtu"):
        _run_tool("ip", "link", "set", _NIC, "mtu", str(int(network["mtu"])))
    _run_tool("ip", "link", "set", _NIC, "up")
    _run_tool("ip", "route", "add", "default", "via", network["gateway"])


# ---------------------------------------------------------------------------
# Boot: mounts, the reaper, and the listening socket.
# ---------------------------------------------------------------------------


def _wait_for(path: str) -> None:
    deadline = time.monotonic() + _DEVICE_WAIT_SECONDS
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise RuntimeError(f"{path} did not appear")
        time.sleep(0.01)


def _mount(*args: str) -> None:
    _run_tool("mount", *args)


def mount_root() -> None:
    """Mount the overlay of the image and the scratch disk at ``ROOT``."""
    for directory in (_LOWER, _SCRATCH, ROOT):
        os.makedirs(directory, exist_ok=True)
    _wait_for(_ROOTFS_DEVICE)
    _wait_for(_SCRATCH_DEVICE)
    _mount("-t", "erofs", "-o", "ro", _ROOTFS_DEVICE, _LOWER)
    _mount("-t", "ext4", "-o", "noatime", _SCRATCH_DEVICE, _SCRATCH)
    upper = os.path.join(_SCRATCH, "upper")
    work = os.path.join(_SCRATCH, "work")
    os.makedirs(upper, exist_ok=True)
    os.makedirs(work, exist_ok=True)
    # The image root's own owner and mode, which the scratch disk's root
    # directory doesn't have.
    lower = os.stat(_LOWER)
    os.chown(upper, lower.st_uid, lower.st_gid)
    os.chmod(upper, lower.st_mode & 0o7777)
    _mount(
        "-t",
        "overlay",
        "-o",
        f"lowerdir={_LOWER},upperdir={upper},workdir={work}",
        "overlay",
        ROOT,
    )
    for target, mode in (("proc", 0o555), ("sys", 0o555), ("dev", 0o755)):
        os.makedirs(os.path.join(ROOT, target), mode=mode, exist_ok=True)
    _mount("-t", "proc", "-o", "nosuid,nodev,noexec", "proc", f"{ROOT}/proc")
    # Commands, root included, can't change the guest kernel's sysctls or
    # send it SysRq requests. runc also makes /proc/bus, /proc/fs, and
    # /proc/irq read-only and masks more of /proc; a sandbox is a VM of its
    # own, so those reach only its own kernel.
    _mount("--bind", f"{ROOT}/proc/sys", f"{ROOT}/proc/sys")
    _mount("-o", "remount,bind,ro,nosuid,nodev,noexec", f"{ROOT}/proc/sys")
    _mount("--bind", "/dev/null", f"{ROOT}/proc/sysrq-trigger")
    _mount("-t", "sysfs", "-o", "ro,nosuid,nodev,noexec", "sysfs", f"{ROOT}/sys")
    make_dev(f"{ROOT}/dev")
    os.makedirs(f"{ROOT}/dev/pts", exist_ok=True)
    _mount(
        "-t",
        "devpts",
        "-o",
        "newinstance,ptmxmode=0666,mode=0620,nosuid,noexec",
        "devpts",
        f"{ROOT}/dev/pts",
    )
    os.makedirs(f"{ROOT}/dev/shm", exist_ok=True)
    _mount("-t", "tmpfs", "-o", "nosuid,nodev,mode=1777", "shm", f"{ROOT}/dev/shm")


# The devices of a sandbox's /dev, as container runtimes give a container:
# not the guest's own, which hold the raw disks under the sandbox's root.
_DEVICES = (
    ("null", 1, 3),
    ("zero", 1, 5),
    ("full", 1, 7),
    ("random", 1, 8),
    ("urandom", 1, 9),
    ("tty", 5, 0),
)
_DEV_LINKS = (
    ("ptmx", "pts/ptmx"),
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
)


def make_dev(path: str) -> None:
    """Mount a small /dev at ``path``, with only the devices in ``_DEVICES``."""
    _mount("-t", "tmpfs", "-o", "nosuid,noexec,mode=0755,size=64k", "dev", path)
    for name, major, minor in _DEVICES:
        node = os.path.join(path, name)
        os.mknod(node, 0o666 | stat.S_IFCHR, os.makedev(major, minor))
        os.chmod(node, 0o666)  # Whatever the umask made of it.
    for name, target in _DEV_LINKS:
        os.symlink(target, os.path.join(path, name))


def _vsock_server(agent: Agent, port: int) -> socketserver.BaseServer:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            # Firecracker sends the host's connections from CID 2; anything
            # else, such as a process in the guest over vsock loopback, is
            # refused.
            if self.client_address[0] != socket.VMADDR_CID_HOST:
                # On the console, which debug mode shows.
                print(
                    "ray-sandbox-agent: refused a vsock connection from CID "
                    f"{self.client_address[0]}",
                    file=sys.stderr,
                    flush=True,
                )
                return
            try:
                agent.handle(self.request)
            except (ProtocolError, OSError):
                pass  # The host closed the connection, or sent garbage.

    class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
        address_family = socket.AF_VSOCK
        daemon_threads = True
        allow_reuse_address = False
        request_queue_size = 128

    return Server((socket.VMADDR_CID_ANY, port), Handler)


def _unix_server(agent: Agent, path: str) -> socketserver.BaseServer:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            try:
                agent.handle(self.request)
            except (ProtocolError, OSError):
                pass

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    return Server(path, Handler)


def _reap_until_exit(child: int) -> None:
    """As the guest's PID 1, reap every process until ``child`` exits.

    Orphans of the sandbox's commands are reparented to PID 1. When the
    server exits, so does PID 1, and the guest, with it the sandbox, stops.
    """
    while True:
        try:
            pid, _ = os.waitpid(-1, 0)
        except ChildProcessError:
            return
        except InterruptedError:
            continue
        if pid == child:
            return


def _serve(listen: str, root: str, cgroup_parent: Optional[str], guest: bool) -> None:
    agent = Agent(root=root, cgroup_parent=cgroup_parent, guest=guest)
    kind, _, where = listen.partition(":")
    if kind == "vsock":
        server = _vsock_server(agent, int(where))
    elif kind == "unix":
        server = _unix_server(agent, where)
    else:
        raise SystemExit(f"--listen must be vsock:PORT or unix:PATH, not {listen!r}")
    server.serve_forever()


def main(argv: List[str]) -> int:
    if len(argv) >= 2 and argv[0] == "--launch":
        with os.fdopen(int(argv[1]), "rb") as control:
            spec = json.loads(control.read().decode("utf-8"))
        _launch(spec)
        return 0
    if argv and argv[0] == "--print-module-files":
        # The guest image builder copies exactly the modules this lists,
        # plus the encodings package, which the codecs import on first use.
        for encoding in ("utf-8", "ascii", "latin-1"):
            "".encode(encoding)
        for module in list(sys.modules.values()):
            path = getattr(module, "__file__", None)
            if path:
                print(os.path.abspath(path))
        return 0
    if argv and argv[0] == "--pid1":
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as f:
            f.write("-1000")
        mount_root()
        os.makedirs(_CGROUP_PARENT, exist_ok=True)
        # Fork before any thread exists: the server can then use
        # subprocess, whose children this process doesn't reap.
        child = os.fork()
        if child == 0:
            try:
                _serve(f"vsock:{AGENT_VSOCK_PORT}", ROOT, _CGROUP_PARENT, True)
            except BaseException as err:
                print(f"Ray's guest agent stopped: {err!r}", file=sys.stderr)
                sys.stderr.flush()
            finally:
                os._exit(1)
        _reap_until_exit(child)
        os.sync()
        return 1
    # Development and tests: serve on a Unix socket, with no chroot unless
    # --root names one, and no cgroups.
    listen = argv[0] if argv else f"vsock:{AGENT_VSOCK_PORT}"
    root = argv[1] if len(argv) > 1 else "/"
    _serve(listen, root, None, False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
