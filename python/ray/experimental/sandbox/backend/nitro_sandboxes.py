"""AWS Nitro Sandboxes backend: each sandbox is a VM beside the Ray node.

A Nitro Sandbox is a lightweight virtual machine that runs beside an Amazon EC2
instance, its parent, on vCPUs and memory the parent contributes, with the
AWS Nitro System enforcing the boundary around it. Firecracker 1.18 or later
launches it through the parent's Nitro Enclaves driver, ``/dev/nitro_enclaves``.
This backend runs on the parent: the Ray node.

Each sandbox boots a guest image (see ``_internal/nitro_sandboxes/guest_image.py``): by
default the node's own kernel, and an initrd with the node's Python
interpreter and Ray's guest agent (``_internal/nitro_sandboxes/guest_agent.py``). It
gets two block devices: the image's cached EROFS root filesystem, read-only,
and an ext4 scratch disk of ``disk`` bytes (``RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK``
when ``disk`` is zero) that holds its writes and is deleted with it. The agent
overlays the two and runs every command chrooted into the overlay, so the
sandbox sees the image's root filesystem. The backend talks to the agent over
vsock.

``cpu`` and ``memory`` size the VM: ``ceil(cpu)`` vCPUs and ``memory`` rounded
up to 2 MiB, at least 256 MiB. A VM can't use more than its size, so a sandbox
created without ``cpu`` or ``memory`` gets what Ray reserved for the actor or
task that creates it (its ``CPU`` and ``memory`` resources), and without a
reservation, the node's default. The Nitro System enforces both; no cgroup on
the node is involved. Sandboxes share the node's vCPUs (CPU overcommit) unless
``RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT=0``.

``network="public"`` gives a sandbox a TAP on the node and IPv4 egress
through it, filtered on the node (see ``_internal/nitro_sandboxes/network.py``).

No sandbox's Firecracker runs as root: root runs Firecracker itself only
with ``--version``, once the binary passed its checks, and with the jailer,
root runs the jailer, which builds Firecracker's chroot and drops to the
sandbox's uid before it execs Firecracker. Each sandbox's Firecracker runs
as a uid and gid of its own, from
``RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE``, in a directory of its own that
holds hard links to the files it opens: the guest image, the image's root
filesystem, and its scratch disk. With
``RAY_SANDBOX_NITRO_SANDBOXES_JAILER``, Firecracker's jailer starts it in a
chroot of that directory, with a device node of ``/dev/nitro_enclaves`` of
its own; the jailer needs CAP_SYS_ADMIN. Without it, the backend drops
Firecracker's privileges itself (``_internal/nitro_sandboxes/launcher.py``),
and Firecracker opens ``/dev/nitro_enclaves`` through the device's group.
Either way, Firecracker's files, process count, and core dumps are limited,
and where the node's cgroup v2 tree is writable, its memory and pids are
too. These limits bound Firecracker's own process, its device emulation;
the Nitro System bounds the sandbox's vCPUs and memory.

What the platform doesn't do, the backend refuses rather than ignores:
checkpoint and restore, pause and resume, GPUs, host ``mounts``,
``network="host"`` and ``network="sandbox"``, and OCI spec transforms.
``commit()`` isn't supported either.

Settings, read from the environment of the process that runs the backend:

* ``RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER``: the Firecracker binary
  (default: ``firecracker`` in ``/usr/local/sbin:/usr/local/bin:/usr/sbin:
  /usr/bin:/sbin:/bin``, not the worker's PATH).
* ``RAY_SANDBOX_NITRO_SANDBOXES_JAILER``: the jailer of the same
  Firecracker release, to start Firecracker through (default: none).
* ``RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE``: ``FIRST-LAST``, the uids and
  gids that sandboxes' Firecracker processes run as, one each, which
  nothing else on the node may use (default ``1879048192-1879049215``).
* ``RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_MEMORY`` (default ``256Mi``),
  ``RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_PIDS`` (default 64) and
  ``RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_FILES`` (default 1024): the
  memory, threads, and open files of each Firecracker process. Memory
  needs a writable cgroup v2 tree; ``0`` leaves it unlimited.
* ``RAY_SANDBOX_NITRO_SANDBOXES_DISK_BANDWIDTH`` and
  ``RAY_SANDBOX_NITRO_SANDBOXES_DISK_IOPS``: bytes and operations per
  second for each of a sandbox's two disks, and
  ``RAY_SANDBOX_NITRO_SANDBOXES_NETWORK_BANDWIDTH``: bytes per second in
  each direction of its network interface (default: unlimited).
* ``RAY_SANDBOX_NITRO_SANDBOXES_KERNEL`` and
  ``RAY_SANDBOX_NITRO_SANDBOXES_INITRD``: a prebuilt guest image, such as
  one ``python -m
  ray.experimental.sandbox._internal.nitro_sandboxes.guest_image DIR``
  built. The kernel may be an EIF, without an initrd. Default: built on
  the node on first use and cached.
* ``RAY_SANDBOX_NITRO_SANDBOXES_MODE``: ``confidential`` (default), where
  the parent can't read or change a sandbox's memory, or ``direct``, where
  it can and devices run without per-device buffers.
* ``RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT``: ``1`` (default) or ``0``.
* ``RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_VCPUS`` (default 1),
  ``RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY`` (default ``512Mi``) and
  ``RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK`` (default ``10Gi``): the size
  of a sandbox created without ``cpu``, ``memory`` or ``disk``, and for
  ``cpu`` and ``memory``, without a Ray reservation either.
* ``RAY_SANDBOX_NITRO_SANDBOXES_SUBNET`` and
  ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``: see
  ``_internal/nitro_sandboxes/network.py``.
* ``RAY_SANDBOX_NITRO_SANDBOXES_DEBUG``: ``1`` boots sandboxes in debug
  mode, which writes the guest console to the sandbox's
  ``firecracker.log``. Never in production: a debug-mode sandbox records
  no image measurements.
"""

import concurrent.futures
import contextlib
import fcntl
import glob
import ipaddress
import itertools
import json
import logging
import math
import os
import queue
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from typing import IO, Any, Dict, Iterator, List, Optional, Set, Tuple, Union

import ray
from ray.experimental.sandbox._internal.nitro_sandboxes import (
    guest_agent,
    guest_image,
    network as nitro_network,
    table_watch,
    trust,
)
from ray.experimental.sandbox._internal.nitro_sandboxes.vsock import (
    AgentClient,
    AgentError,
    AgentUnavailable,
    reply_timeout,
)
from ray.experimental.sandbox.backend.base import (
    BaseSandboxBackend,
    ExecResult,
    SandboxStatus,
)
from ray.experimental.sandbox.config import (
    DEFAULT_PUBLIC_ALLOWLIST,
    SandboxConfig,
    default_public_dns,
    normalize_cidr_allowlist,
    parse_memory_bytes,
)
from ray.experimental.sandbox.exceptions import (
    SandboxCreationError,
    SandboxError,
    SandboxExecError,
    SandboxNotFoundError,
    SandboxTimeoutError,
)
from ray.experimental.sandbox.image_manager import BaseImageManager

logger = logging.getLogger(__name__)

# The backend's own state: a directory per sandbox, the node lock, and the
# guest images. Not under Ray's temp directory, which Ray makes writable by
# every user, so that another user could swap the tree under it.
_STATE_DIR = "/var/lib/ray/sandbox/nitro-sandboxes"
_GUEST_IMAGES_DIR = os.path.join(_STATE_DIR, "guest-images")
# The backend's own image cache, under _STATE_DIR for the same reason; not
# gVisor's, which is under Ray's temp directory.
_IMAGES_DIR_NAME = "images"
# Each sandbox's Firecracker works in <_STATE_DIR>/jail/<binary>/<id>/root,
# the jailer's layout: its chroot, or without the jailer, its working
# directory. Only that directory belongs to the sandbox's uid.
_JAIL_DIR_NAME = "jail"
_CGROUP_ROOT = "/sys/fs/cgroup"
_CGROUP_PARENT = "ray-nitro-sandboxes"
_PROC_MISC = "/proc/misc"
_LAUNCHER = os.path.join(
    os.path.dirname(os.path.abspath(guest_agent.__file__)), "launcher.py"
)
_SANDBOX_NAME = re.compile(r"ray-sandbox-([0-9a-f]{12})")

# Each sandbox directory holds a file that its owner keeps open and locked
# while the sandbox lives, as gVisor's bundles do: the kernel drops the lock
# when the owner exits, so a backend in any process finds what dead owners
# left. It also records what reclaiming the sandbox takes.
_OWNER_FILE = ".owner"
# What a network="public" sandbox's rules render from, for the table's check.
_NETWORK_RECORD_FILE = ".network"
# Written once a sandbox's guest answers, so after the driver allocated its
# memory, CPUs, and slot. Until then, creates count what it will take.
_BOOTED_FILE = "booted"
# The pid and start time of a sandbox's Firecracker, or of the jailer that
# becomes it, for killing it and for telling whether it runs.
_PID_FILE = "firecracker.pid"
_RECLAIM_INTERVAL_SECONDS = 60.0
# A sandbox directory with no owner file this long after its creation was
# left by a create whose process died before it wrote one, and holds nothing.
_ORPHAN_DIR_SECONDS = 600.0
_reclaim_lock = threading.Lock()
_last_reclaim = float("-inf")
# Held while a create checks the node's limits and picks a network lease, so
# that concurrent creates see each other.
_NODE_LOCK_FILE = "node.lock"
# Held by the one process per node whose thread watches the shared nftables
# table; the watch is this process's, started by its first public sandbox.
_TABLE_WATCH_LOCK_FILE = "table-watch.lock"
_table_watch: Optional[table_watch.TableWatch] = None
_table_watch_lock = threading.Lock()
# When this process's watch last checked the tables in sandboxes' namespaces.
_namespaces_checked = 0.0

_DEVICE = "/dev/nitro_enclaves"
_CPU_SYSFS = "/sys/devices/system/cpu"
_SYSFS = "/sys/class/misc/nitro_enclaves"
_NUMA_SYSFS = "/sys/devices/system/node"
_MIN_FIRECRACKER = (1, 18, 0)

# Limits of the platform, from the Amazon EC2 User Guide, "Isolate workloads
# with AWS Nitro Sandboxes", Considerations and limitations (read 2026-12-08):
# https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html
_MIN_MEMORY_MIB = 256
_MEMORY_ALIGN_MIB = 2
_POOL_OVERHEAD_MIB = 2
_CONFIDENTIAL_DEVICE_MIB = 16
_SANDBOXES_PER_VCPU = 5
_MAX_SANDBOXES = 896
_OVERCOMMIT_FACTOR = 5

_MODES = ("confidential", "direct")

# Stops the launch process's interrupt signals, so a driver's Ctrl-C doesn't
# stop its sandboxes; the raylet still kills them with an owning worker's
# process group. Ignored signals stay ignored across exec.
_IGNORE_INTERRUPTS = "trap '' INT QUIT; "

_GUEST_CID = 3
_FIRECRACKER_LOG = "firecracker.log"
_CONFIG_FILE = "firecracker.json"
_VSOCK_FILE = "vsock.sock"
_SCRATCH_FILE = "scratch.ext4"
# The other files in a sandbox's Firecracker directory.
_KERNEL_FILE = "kernel"
_INITRD_FILE = "initrd"
_ROOTFS_FILE = "rootfs.erofs"
# A Unix socket's path holds at most this many bytes.
_UNIX_PATH_MAX = 107
# Firecracker's uids and gids: in systemd's map of uid ranges, the start of
# 1879048192-2147352575, which it lists as unused
# (https://systemd.io/UIDS-GIDS/), and as many as a node can have sandboxes.
_DEFAULT_UID_RANGE = "1879048192-1879049215"
# The jailer of Firecracker 1.18.0 misses a misc device whose minor number
# is under 100: /proc/misc pads it with a space (Firecracker issue #6490,
# fixed in 1.19.0).
_JAILER_MISC_BUG = (1, 18, 0)
# The largest output or file a sandbox may send back in one reply.
_MAX_REPLY_BYTES = 4 << 30
# How long reading or writing a file in a sandbox may take.
_FILE_TIMEOUT_SECONDS = 300.0
# How long a create waits for the node's booting sandboxes before it gives
# up on a node that looks full: until a sandbox boots, the check counts it
# from its owner record and, once the driver has allocated it, from the
# driver's counters too.
_CAPACITY_WAIT_SECONDS = 30.0

_HOSTS = "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise SandboxCreationError(f"{name}={value!r} must be 1 or 0")


class _NodeStillBooting(SandboxCreationError):
    """The node looks full while sandboxes on it are still booting."""


@dataclass(frozen=True)
class NitroSettings:
    """The backend's settings; see the module docstring."""

    firecracker: Optional[str]
    kernel: Optional[str]
    initrd: Optional[str]
    mode: str
    cpu_overcommit: bool
    default_vcpus: int
    default_memory: int
    default_disk: int
    debug: bool
    jailer: Optional[str] = None
    uid_first: int = int(_DEFAULT_UID_RANGE.split("-")[0])
    uid_last: int = int(_DEFAULT_UID_RANGE.split("-")[1])
    firecracker_memory: int = 256 << 20
    firecracker_pids: int = 64
    firecracker_files: int = 1024
    disk_bandwidth: int = 0
    disk_iops: int = 0
    network_bandwidth: int = 0

    @classmethod
    def from_env(cls) -> "NitroSettings":
        env = os.environ
        mode = (
            env.get("RAY_SANDBOX_NITRO_SANDBOXES_MODE", "").strip().lower()
            or "confidential"
        )
        if mode not in _MODES:
            raise SandboxCreationError(
                f"RAY_SANDBOX_NITRO_SANDBOXES_MODE={mode!r} must be one of {_MODES}"
            )
        kernel = env.get("RAY_SANDBOX_NITRO_SANDBOXES_KERNEL", "").strip() or None
        initrd = env.get("RAY_SANDBOX_NITRO_SANDBOXES_INITRD", "").strip() or None
        if initrd and not kernel:
            raise SandboxCreationError(
                "RAY_SANDBOX_NITRO_SANDBOXES_INITRD needs "
                "RAY_SANDBOX_NITRO_SANDBOXES_KERNEL too"
            )
        sizes: Dict[str, int] = {}
        for name, default, parse in (
            ("VCPUS", "1", int),
            ("MEMORY", "512Mi", parse_memory_bytes),
            ("DISK", "10Gi", parse_memory_bytes),
        ):
            var = f"RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_{name}"
            value = env.get(var, "").strip() or default
            try:
                size = parse(value)
            except ValueError:
                size = None
            if not size or size <= 0:
                raise SandboxCreationError(
                    f"{var}={value!r} must be a positive "
                    + ("integer" if parse is int else "size, such as 512Mi")
                )
            sizes[name] = size
        vcpus, memory, disk = sizes["VCPUS"], sizes["MEMORY"], sizes["DISK"]
        uid_first, uid_last = _uid_range(
            env.get("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", "").strip()
            or _DEFAULT_UID_RANGE
        )
        limits: Dict[str, int] = {}
        for name, default, parse, minimum in (
            ("FIRECRACKER_MEMORY", "256Mi", parse_memory_bytes, 0),
            ("FIRECRACKER_PIDS", "64", int, 1),
            ("FIRECRACKER_FILES", "1024", int, 1),
            ("DISK_BANDWIDTH", "0", parse_memory_bytes, 0),
            ("DISK_IOPS", "0", int, 0),
            ("NETWORK_BANDWIDTH", "0", parse_memory_bytes, 0),
        ):
            var = f"RAY_SANDBOX_NITRO_SANDBOXES_{name}"
            value = env.get(var, "").strip() or default
            try:
                limit = parse(value)
            except ValueError:
                limit = None
            if limit is None or limit < minimum:
                raise SandboxCreationError(
                    f"{var}={value!r} must be "
                    + (
                        f"an integer of at least {minimum}"
                        if parse is int
                        else "a size, such as 100Mi"
                    )
                )
            limits[name] = int(limit)
        return cls(
            firecracker=env.get("RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER", "").strip()
            or shutil.which("firecracker", path=trust.SYSTEM_PATH),
            kernel=kernel,
            initrd=initrd,
            mode=mode,
            cpu_overcommit=_env_flag(
                "RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", True
            ),
            default_vcpus=vcpus,
            default_memory=memory,
            default_disk=disk,
            debug=_env_flag("RAY_SANDBOX_NITRO_SANDBOXES_DEBUG", False),
            jailer=env.get("RAY_SANDBOX_NITRO_SANDBOXES_JAILER", "").strip() or None,
            uid_first=uid_first,
            uid_last=uid_last,
            firecracker_memory=limits["FIRECRACKER_MEMORY"],
            firecracker_pids=limits["FIRECRACKER_PIDS"],
            firecracker_files=limits["FIRECRACKER_FILES"],
            disk_bandwidth=limits["DISK_BANDWIDTH"],
            disk_iops=limits["DISK_IOPS"],
            network_bandwidth=limits["NETWORK_BANDWIDTH"],
        )


def _free_uid(first: int, last: int, taken: Set[Any]) -> Optional[int]:
    """Return a uid of ``first`` to ``last`` that isn't in ``taken``, or None.

    The search starts at a random uid of the range and wraps around, so that
    Ray nodes that don't see each other's sandboxes, such as the worker Pods
    of a RayCluster on one Kubernetes node, spread their uids over the range.
    They can still pick the same uid. It uses ``secrets``, which a seed that
    a task sets in ``random`` doesn't change.
    """
    count = last - first + 1
    start = first + secrets.randbelow(count)
    for u in itertools.chain(range(start, last + 1), range(first, start)):
        if u not in taken:
            return u
    return None


def _uid_range(value: str) -> Tuple[int, int]:
    """Parse ``RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE``'s ``FIRST-LAST``."""
    first, sep, last = value.partition("-")
    try:
        low, high = int(first), int(last)
    except ValueError:
        low = high = -1
    # Above 2**31 - 1, some tools read uids as negative.
    if not sep or not 0 < low <= high < 2**31 - 1:
        raise SandboxCreationError(
            f"RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE={value!r} must be FIRST-LAST, "
            "two uids between 1 and 2147483646, such as "
            f"{_DEFAULT_UID_RANGE}"
        )
    return low, high


@dataclass(frozen=True)
class SandboxSize:
    """What a sandbox takes from the parent."""

    vcpus: int
    memory_mib: int
    disk_bytes: int

    def pool_mib(self, confidential: bool, devices: int) -> int:
        """The memory pool a sandbox with ``devices`` devices uses."""
        extra = _CONFIDENTIAL_DEVICE_MIB * devices if confidential else 0
        return self.memory_mib + _POOL_OVERHEAD_MIB + extra


def _smt_active() -> bool:
    try:
        with open(os.path.join(_CPU_SYSFS, "smt", "active"), encoding="ascii") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def _parent_vcpus() -> int:
    """The parent instance's vCPUs.

    Counts the present CPUs, not the online ones that ``os.cpu_count()``
    counts: the Nitro Enclaves driver takes the CPUs of its CPU pool offline.
    """
    try:
        with open(os.path.join(_CPU_SYSFS, "present"), encoding="ascii") as f:
            count = _cpulist_count(f.read())
    except (OSError, ValueError):
        count = 0
    return count or os.cpu_count() or 1


def ray_reservation() -> Tuple[float, int]:
    """The CPU and memory bytes Ray reserved for the calling actor or task.

    Zero for a resource Ray didn't reserve, and outside a Ray worker.
    """
    try:
        if not ray.is_initialized():
            return 0.0, 0
        assigned = ray.get_runtime_context().get_assigned_resources()
    except Exception:  # A driver has no assigned resources.
        return 0.0, 0
    return float(assigned.get("CPU") or 0), int(assigned.get("memory") or 0)


def sandbox_size(
    config: SandboxConfig,
    settings: NitroSettings,
    reserved: Tuple[float, int] = (0.0, 0),
) -> SandboxSize:
    """The VM size for ``config``: whole vCPUs, memory in 2 MiB steps.

    Without CPU overcommit, a sandbox takes whole cores, so on a parent with
    two threads per core an odd vCPU count is rounded up: the launch fails
    otherwise.

    Args:
        config: The sandbox's configuration.
        settings: The node's backend settings, for the defaults.
        reserved: The CPU and memory bytes Ray reserved for the sandbox's
            creator, which size a sandbox whose ``config`` gives none.

    Returns:
        The vCPUs, memory, and scratch disk size to launch with.

    Raises:
        SandboxCreationError: If the memory is under the platform's minimum.
    """
    reserved_cpu, reserved_memory = reserved
    cpu = config.cpu if config.cpu > 0 else reserved_cpu
    vcpus = max(1, math.ceil(cpu)) if cpu > 0 else settings.default_vcpus
    if not settings.cpu_overcommit and vcpus % 2 and _smt_active():
        logger.warning(
            "A Nitro Sandbox without CPU overcommit takes whole cores: giving "
            "it %d vCPUs, not %d",
            vcpus + 1,
            vcpus,
        )
        vcpus += 1
    memory = parse_memory_bytes(config.memory)
    source = "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY"
    if not memory and reserved_memory > 0:
        memory, source = reserved_memory, "the creator's Ray memory reservation"
    memory = memory or settings.default_memory
    mib = -(-memory // (1 << 20))
    mib = -(-mib // _MEMORY_ALIGN_MIB) * _MEMORY_ALIGN_MIB
    if mib < _MIN_MEMORY_MIB:
        given = repr(config.memory) if config.memory else f"{mib} MiB from {source}"
        raise SandboxCreationError(
            f"A Nitro Sandbox needs at least {_MIN_MEMORY_MIB} MiB of memory, "
            f"got {given}. Pass memory= to give it more"
        )
    disk = parse_memory_bytes(config.disk) or settings.default_disk
    # Block devices take whole sectors; a MiB keeps the filesystem aligned.
    disk = -(-disk // (1 << 20)) * (1 << 20)
    return SandboxSize(vcpus=vcpus, memory_mib=mib, disk_bytes=disk)


def firecracker_version(binary: str) -> Tuple[int, int, int]:
    """The version that ``binary --version`` reports.

    The one way root runs Firecracker itself: with ``--version`` and no
    guest input, after ``binary`` passed the trusted-file checks. The jailer
    runs as root this way too, and at each launch, before it drops to the
    sandbox's uid.

    Args:
        binary: The Firecracker binary.

    Returns:
        The major, minor, and patch version.

    Raises:
        SandboxCreationError: If it doesn't run or report one.
    """
    try:
        out = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            env=_firecracker_env(),
        ).stdout
    except (OSError, subprocess.TimeoutExpired) as err:
        raise SandboxCreationError(f"Can't run {binary}: {err}") from err
    match = re.search(r"v?(\d+)\.(\d+)\.(\d+)", out or "")
    if not match:
        raise SandboxCreationError(f"{binary} reported no version: {out!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def _read_int(path: str) -> Optional[int]:
    try:
        with open(path, encoding="ascii") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _process_start_time(pid: int) -> Optional[int]:
    """A running process's start time in clock ticks since boot, to tell
    reused pids, or None once it has exited, zombies included."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            # The command name, field 2, can hold spaces and parentheses.
            fields = f.read().rpartition(")")[2].split()
        if fields[0] in ("Z", "X"):
            return None
        return int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def _cpulist_count(cpulist: str) -> int:
    """The number of CPUs in a sysfs cpulist such as ``0-3,8``."""
    count = 0
    for part in cpulist.strip().split(","):
        if not part:
            continue
        first, _, last = part.partition("-")
        count += int(last or first) - int(first) + 1
    return count


def numa_nodes() -> Dict[int, int]:
    """The parent's NUMA nodes and the vCPUs each has, or {} if unknown."""
    nodes: Dict[int, int] = {}
    for path in glob.glob(os.path.join(_NUMA_SYSFS, "node[0-9]*")):
        try:
            node = int(os.path.basename(path)[len("node") :])
            with open(os.path.join(path, "cpulist"), encoding="ascii") as f:
                vcpus = _cpulist_count(f.read())
        except (OSError, ValueError):
            continue
        if vcpus:
            nodes[node] = vcpus
    return dict(sorted(nodes.items()))


def firecracker_config(
    *,
    kernel: str,
    initrd: Optional[str],
    size: SandboxSize,
    rootfs: str,
    scratch: str,
    vsock: str,
    lease: Optional[nitro_network.Lease],
    settings: NitroSettings,
    numa_node: Optional[int] = None,
) -> Dict[str, Any]:
    """The Firecracker configuration file of a sandbox.

    Neither drive is the root device: the guest boots from the initrd, whose
    agent mounts them, so Firecracker adds no ``root=`` to the command line.
    With ``numa_node``, all of the sandbox's vCPUs and memory go on that node
    of the parent; without it, Firecracker puts them on node 0. The paths
    are as Firecracker opens them: relative to its directory, the chroot
    with the jailer. The settings' disk and network rates become token
    buckets that refill every second (``RateLimiter`` in Firecracker's API).
    """
    config: Dict[str, Any] = {
        "boot-source": {
            "kernel_image_path": kernel,
            # A sandbox has no PS/2 controller to probe.
            "boot_args": "panic=1 initcall_blacklist=i8042_init quiet",
        },
        "machine-config": {"vcpu_count": size.vcpus, "mem_size_mib": size.memory_mib},
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": rootfs,
                "is_root_device": False,
                "is_read_only": True,
            },
            {
                "drive_id": "scratch",
                "path_on_host": scratch,
                "is_root_device": False,
                "is_read_only": False,
            },
        ],
        "vsock": {"guest_cid": _GUEST_CID, "uds_path": vsock},
        "enclave": {"cpu_overcommit": settings.cpu_overcommit},
    }
    disk_limiter = _rate_limiter(settings.disk_bandwidth, settings.disk_iops)
    if disk_limiter:
        for drive in config["drives"]:
            drive["rate_limiter"] = disk_limiter
    if initrd:
        config["boot-source"]["initrd_path"] = initrd
    if lease is not None:
        octets = [int(o) for o in lease.address.split(".")]
        config["network-interfaces"] = [
            {
                "iface_id": "eth0",
                # Locally administered, and unique per lease.
                "guest_mac": "06:00:" + ":".join(f"{o:02x}" for o in octets),
                "host_dev_name": lease.tap,
            }
        ]
        net_limiter = _rate_limiter(settings.network_bandwidth, 0)
        if net_limiter:
            config["network-interfaces"][0]["rx_rate_limiter"] = net_limiter
            config["network-interfaces"][0]["tx_rate_limiter"] = dict(net_limiter)
    if settings.mode == "direct":
        config["enclave"]["direct_mode"] = True
    if settings.debug:
        config["enclave"]["debug_mode"] = True
        # The console is what debug mode is for.
        config["boot-source"]["boot_args"] = config["boot-source"]["boot_args"].replace(
            " quiet", ""
        )
    if numa_node is not None:
        config["enclave"]["numa_nodes"] = [
            {
                "parent_numa": numa_node,
                "vcpu_count": size.vcpus,
                "mem_size_mib": size.memory_mib,
            }
        ]
    return config


def _rate_limiter(bytes_per_second: int, ops_per_second: int) -> Dict[str, Any]:
    """A Firecracker ``RateLimiter`` with a one-second bucket per rate set."""
    limiter: Dict[str, Any] = {}
    if bytes_per_second:
        limiter["bandwidth"] = {"size": bytes_per_second, "refill_time": 1000}
    if ops_per_second:
        limiter["ops"] = {"size": ops_per_second, "refill_time": 1000}
    return limiter


def device_count(network: bool) -> int:
    """The virtual devices of a sandbox: two drives, vsock, and its NIC."""
    return 3 + (1 if network else 0)


def check_config(config: SandboxConfig) -> None:
    """Refuse options a Nitro Sandbox can't honor.

    Args:
        config: The sandbox's configuration.

    Raises:
        SandboxCreationError: Naming the first unsupported option.
    """
    if config.gpu_ids:
        raise SandboxCreationError(
            "Nitro Sandboxes don't support GPUs: GPU passthrough into a Nitro "
            "Sandbox is unavailable"
        )
    if config.mounts:
        raise SandboxCreationError(
            "The nitro-sandboxes backend doesn't support mounts: a Nitro "
            "Sandbox reaches the parent's files only through block devices"
        )
    if config.network not in ("none", "public"):
        raise SandboxCreationError(
            "The nitro-sandboxes backend supports network='none' and "
            f"network='public', not network={config.network!r}"
        )
    unknown = [
        cap
        for cap in config.capabilities or ()
        if str(cap).upper() not in guest_agent.CAPABILITIES
    ]
    if unknown:
        raise SandboxCreationError(f"Unknown Linux capabilities: {unknown}")
    if config._oci_spec_transform_fn is not None:
        raise SandboxCreationError(
            "The nitro-sandboxes backend doesn't run an OCI runtime, so it "
            "can't apply _oci_spec_transform_fn"
        )
    if config.network == "public":
        for server in config.dns or ():
            try:
                address = ipaddress.ip_address(str(server))
            except ValueError:
                raise SandboxCreationError(
                    f"dns entry {server!r} isn't an IP address"
                ) from None
            if address.version != 4:
                raise SandboxCreationError(
                    f"dns entry {server!r} is IPv6; Nitro Sandboxes get IPv4 only"
                )
            if address.is_loopback or address.is_unspecified:
                raise SandboxCreationError(
                    f"dns entry {server!r} is a loopback or unspecified address, "
                    "which a Nitro Sandbox can't reach"
                )


def merged_env(image_env: List[str], env: Optional[Dict[str, str]]) -> Dict[str, str]:
    """The image's environment with ``env`` over it, as gVisor builds it."""
    merged: Dict[str, str] = {}
    for entry in image_env:
        key, sep, value = entry.partition("=")
        if sep:
            merged[key] = value
    merged.update(env or {})
    return merged


# Firecracker binaries whose version this process has checked.
_checked_firecrackers: Dict[str, Tuple[int, int, int]] = {}


def check_platform(settings: NitroSettings) -> Tuple[str, Optional[str]]:
    """Raise unless this node can launch Nitro Sandboxes with ``settings``.

    Args:
        settings: The node's backend settings.

    Returns:
        The real paths of the Firecracker binary and of the jailer, or None
        without one, each checked as ``trust.check_trusted_file`` checks.

    Raises:
        SandboxCreationError: Naming what's missing.
    """
    if not os.path.exists(_DEVICE):
        raise SandboxCreationError(
            f"{_DEVICE} not found: the nitro-sandboxes backend runs on an EC2 "
            "instance launched with Nitro Enclaves enabled, whose kernel's "
            "nitro_enclaves driver supports Nitro Sandboxes (Amazon Linux 2023 "
            "kernel6.18 from 6.18.51-120.162)"
        )
    if not os.access(_DEVICE, os.R_OK | os.W_OK):
        raise SandboxCreationError(
            "The nitro-sandboxes backend needs read and write access to "
            f"{_DEVICE}: run Ray as root on the node"
        )
    if (
        settings.jailer is None
        and _firecracker_ids(settings, settings.uid_first) is not None
    ):
        _device_group()
    binary = settings.firecracker
    if not binary or not os.path.isfile(binary):
        raise SandboxCreationError(
            "Firecracker not found: install Firecracker "
            f"{'.'.join(map(str, _MIN_FIRECRACKER))} or later on the node, in "
            f"{trust.SYSTEM_PATH} or at RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER"
        )
    binary = _check_trusted_file(binary, "the Firecracker binary")
    version = _checked_firecrackers.get(binary)
    if version is None:
        version = firecracker_version(binary)
        if version < _MIN_FIRECRACKER:
            raise SandboxCreationError(
                f"{binary} is Firecracker {'.'.join(map(str, version))}; Nitro "
                f"Sandboxes need {'.'.join(map(str, _MIN_FIRECRACKER))} or later"
            )
        _checked_firecrackers[binary] = version
    jailer = None
    if settings.jailer is not None:
        jailer = _find(settings.jailer, "the jailer").path
        jailer_version = _checked_firecrackers.get(jailer)
        if jailer_version is None:
            jailer_version = firecracker_version(jailer)
            _checked_firecrackers[jailer] = jailer_version
        if jailer_version != version:
            raise SandboxCreationError(
                f"The jailer {jailer} is version "
                f"{'.'.join(map(str, jailer_version))} and Firecracker {binary} "
                f"is {'.'.join(map(str, version))}: install both from the same "
                "Firecracker release"
            )
        minor = _misc_minor("nitro_enclaves")
        if jailer_version == _JAILER_MISC_BUG and minor is not None and minor < 100:
            raise SandboxCreationError(
                f"The jailer of Firecracker 1.18.0 doesn't create {_DEVICE} in "
                f"its chroot when the device's minor number is below 100, and "
                f"this node's is {minor} (Firecracker issue #6490). Use Firecracker "
                "1.19.0 or later, which fixes it, with its jailer, or unset "
                "RAY_SANDBOX_NITRO_SANDBOXES_JAILER"
            )
    _find("mkfs.ext4", "mkfs.ext4 from e2fsprogs")
    for name, path in (
        ("RAY_SANDBOX_NITRO_SANDBOXES_KERNEL", settings.kernel),
        ("RAY_SANDBOX_NITRO_SANDBOXES_INITRD", settings.initrd),
    ):
        if path and not os.path.isfile(path):
            raise SandboxCreationError(
                f"{name} names the Nitro Sandbox guest image file {path}, "
                "which isn't there"
            )
    return binary, jailer


def _find(program: str, what: str) -> trust.Program:
    """A program root runs, found on the system path."""
    try:
        return trust.trusted_program(program, what)
    except trust.UntrustedFile as err:
        raise SandboxCreationError(
            f"The nitro-sandboxes backend can't use {what}: {err}"
        ) from None


def _misc_minor(name: str) -> Optional[int]:
    """The minor number of misc device ``name``, from /proc/misc."""
    try:
        with open(_PROC_MISC, encoding="ascii") as f:
            for line in f:
                fields = line.split()
                if len(fields) == 2 and fields[1] == name:
                    return int(fields[0])
    except (OSError, ValueError):
        pass
    return None


def _make_scratch_disk(path: str, size_bytes: int) -> None:
    """Create a sparse ext4 image of ``size_bytes``, discarded with the sandbox.

    No journal: the disk never outlives a crash of its sandbox.
    """
    mkfs = _find("mkfs.ext4", "mkfs.ext4 from e2fsprogs")
    with open(path, "xb") as f:
        f.truncate(size_bytes)
    proc = subprocess.run(
        [
            mkfs.name,
            "-q",
            "-F",
            "-m",
            "0",
            "-O",
            "^has_journal",
            "-E",
            "lazy_itable_init=1,nodiscard",
            path,
        ],
        executable=mkfs.path,
        capture_output=True,
        text=True,
        timeout=120,
        env={"PATH": trust.SYSTEM_PATH},
    )
    if proc.returncode != 0:
        raise SandboxCreationError(
            f"mkfs.ext4 failed for the sandbox's scratch disk: {proc.stderr.strip()}"
        )


def _log_tail(root_dir: str, lines: int = 20) -> str:
    try:
        with open(os.path.join(root_dir, _FIRECRACKER_LOG), "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 16384))
            text = f.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.strip().splitlines()[-lines:])


def _make_private_dir(path: str) -> None:
    """Create ``path`` for this user alone, or check that it is.

    Root writes sandboxes' disks and configurations under it, so a directory
    that another local user made first, or can write to, is refused.
    """
    os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.lstat(path)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        raise SandboxCreationError(
            f"{path} must be a directory that only user {os.geteuid()} owns and "
            "can write to; remove it, and Ray creates it again"
        )
    # Another user who can rename an ancestor could swap the whole tree.
    parent = os.path.dirname(os.path.abspath(path))
    while True:
        info = os.stat(parent)
        if info.st_uid not in (0, os.geteuid()) or (
            info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
        ):
            raise SandboxCreationError(
                f"{parent}, above {path}, must belong to root or user "
                f"{os.geteuid()}, and only they may write to it unless its "
                "sticky bit is set"
            )
        if parent == os.path.dirname(parent):
            break
        parent = os.path.dirname(parent)


def _check_trusted_file(path: str, what: str = "the guest image") -> str:
    """Refuse a file that a user other than root or this one could change.

    The backend runs and boots files as root: Firecracker and its jailer, the
    kernel and initrd that ``RAY_SANDBOX_NITRO_SANDBOXES_KERNEL`` and
    ``RAY_SANDBOX_NITRO_SANDBOXES_INITRD`` name, and each image's root
    filesystem. A file that another user can rewrite, or replace through its
    directory, would let that user choose what root runs or what sandboxes
    boot.

    Args:
        path: The file, as a setting or the image manager names it.
        what: What it is, for the error.

    Returns:
        The file's real path, the one to use.
    """
    try:
        return trust.check_trusted_file(path, what)
    except trust.UntrustedFile as err:
        raise SandboxCreationError(str(err)) from None


class _Starter:
    """The one thread of this process that starts sandboxes' launchers.

    Without the jailer, the launcher has the kernel kill Firecracker when
    the thread that started the launcher ends (``PR_SET_PDEATHSIG`` follows
    a thread, not a process), so a caller's thread, which may end while its
    sandbox should live, such as a ``ThreadPoolExecutor``'s, can't start it.
    This thread lives as long as the process.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._requests: "queue.SimpleQueue" = queue.SimpleQueue()

    def popen(self, *args: Any, **kwargs: Any) -> subprocess.Popen:
        """``subprocess.Popen(*args, **kwargs)``, on this thread."""
        result: concurrent.futures.Future = concurrent.futures.Future()
        with self._lock:
            # A process forked from this one has the object but not the thread.
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._serve, name="ray-nitro-sandboxes-starter", daemon=True
                )
                self._thread.start()
        self._requests.put((result, args, kwargs))
        return result.result()

    def _serve(self) -> None:
        while True:
            result, args, kwargs = self._requests.get()
            try:
                result.set_result(subprocess.Popen(*args, **kwargs))
            except BaseException as err:
                result.set_exception(err)


_starter = _Starter()


# Whether this process has looked for files that root runs or loads and that
# another user could change; see _warn_about_untrusted_inputs.
_inputs_checked = False
_inputs_lock = threading.Lock()


def _standard_library() -> List[str]:
    """Where the launcher's interpreter looks modules up.

    The launcher runs as ``python -I -S``, so it searches only the entries
    of ``sys.path`` that the interpreter computes for itself, all of which
    are under its base installation. Site packages, which it skips, and any
    entry a program added are left out.
    """
    bases = {
        os.path.realpath(sys.base_prefix),
        os.path.realpath(sys.base_exec_prefix),
    }
    entries = []
    for entry in sys.path:
        if not entry or not os.path.isabs(entry) or entry in entries:
            continue
        real = os.path.realpath(entry)
        if set(real.split(os.sep)) & {"site-packages", "dist-packages"}:
            continue
        if any(real == base or real.startswith(base + os.sep) for base in bases):
            entries.append(entry)
    return entries


def _interpreters() -> List[str]:
    """The interpreter that runs the launcher, as ``_launch`` names it, and
    the base interpreter that the guest image copies, if it's another file."""
    interpreters = [os.path.abspath(sys.executable)]
    base = getattr(sys, "_base_executable", None)
    if base and os.path.realpath(base) != os.path.realpath(interpreters[0]):
        interpreters.append(os.path.abspath(base))
    return interpreters


def _untrusted_inputs(
    interpreters: Optional[List[str]] = None,
    standard_library: Optional[List[str]] = None,
    package: Optional[str] = None,
    path: Optional[str] = None,
) -> List[str]:
    """A warning for each file or directory, among those that root runs or
    loads without the checks of ``_check_trusted_file``, that another user
    could change.

    Those are the interpreter that runs the launcher, the standard library
    it imports, Ray's sandbox package, which holds the launcher and the
    guest agent, and the directories on the Ray worker's ``PATH``, where the
    image layer that every backend shares finds ``mkfs.erofs`` and Docker's
    credential helpers. Each argument defaults to this process's own.
    """
    if interpreters is None:
        interpreters = _interpreters()
    if standard_library is None:
        standard_library = _standard_library()
    if package is None:
        package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if path is None:
        path = os.environ.get("PATH", os.defpath)
    warnings = []
    fix = (
        "A user who can change it runs code as root at the next sandbox "
        "launch: make {}, and the directories above it, changeable only by root."
    )
    for interpreter in interpreters:
        directory = os.path.dirname(interpreter)
        # The interpreter reads pyvenv.cfg, if there is one, from its own
        # directory or the one above, and so one that another user can add
        # files to could choose the standard library.
        configs = [
            os.path.join(where, "pyvenv.cfg")
            for where in (directory, os.path.dirname(directory))
        ]
        found = (
            trust.lookup_directory_finding(directory)
            or trust.lookup_directory_finding(os.path.dirname(directory))
            or trust.file_finding(interpreter)
            or next(
                filter(
                    None, (trust.file_finding(c) for c in configs if os.path.exists(c))
                ),
                None,
            )
        )
        if found:
            warnings.append(
                f"Nitro Sandboxes: the backend runs as root and starts each "
                f"sandbox through the Python interpreter {interpreter}, but "
                f"{found.describe()}. " + fix.format("the interpreter")
            )
    walked: List[str] = []
    for entry in standard_library:
        real = os.path.realpath(entry)
        if any(real == top or real.startswith(top + os.sep) for top in walked):
            continue  # lib-dynload, which is usually in the directory above.
        if os.path.isdir(entry):
            walked.append(real)
            # The files that the import system loads. With -S, it loads none
            # from the site packages, which are often in this directory.
            found = trust.tree_finding(
                entry,
                suffixes=(".py", ".pyc", ".so"),
                skip=("site-packages", "dist-packages"),
            )
        elif os.path.exists(entry):
            found = trust.file_finding(entry)
        else:
            found = trust.lookup_directory_finding(entry)
        if found:
            warnings.append(
                f"Nitro Sandboxes: the sandbox launcher, which runs as root, "
                f"imports the standard library from {entry}, but "
                f"{found.describe()}. " + fix.format("the standard library")
            )
    found = trust.tree_finding(package)
    if found:
        warnings.append(
            f"Nitro Sandboxes: the backend runs as root and runs the launcher "
            f"and builds the guest image from Ray's sandbox package in "
            f"{package}, but {found.describe()}. " + fix.format("Ray's package")
        )
    seen = set()
    for entry in path.split(os.pathsep):
        if entry in seen:
            continue
        seen.add(entry)
        found = trust.lookup_directory_finding(entry)
        if not found:
            continue
        if found.missing:
            what = found.describe()
        elif not os.path.isabs(entry):
            what = f"its entry {entry!r} {found.problem}"
        elif found.path == os.path.realpath(entry):
            what = f"its entry {entry} {found.problem}"
        else:
            what = f"{found.path}, above its entry {entry}, {found.problem}"
        warnings.append(
            "Nitro Sandboxes: the image layer that every sandbox backend shares "
            "runs programs that it finds on the Ray worker's PATH as root, such "
            f"as mkfs.erofs and docker-credential-<name>, but {what}. Keep every "
            "directory on that PATH, and the programs in it, changeable only by "
            "root."
        )
    return warnings


def _warn_about_untrusted_inputs() -> None:
    """Log ``_untrusted_inputs``'s warnings, once per process.

    Only a warning: the backend starts and runs as it would without the
    check, whatever it finds, and an error in the check is logged at debug
    level.
    """
    global _inputs_checked
    with _inputs_lock:
        if _inputs_checked:
            return
        _inputs_checked = True
    try:
        warnings = _untrusted_inputs()
    except Exception as err:
        logger.debug("Couldn't check the files that root runs: %r", err)
        return
    for warning in warnings:
        logger.warning(warning)


def _firecracker_env() -> Dict[str, str]:
    """The whole environment of Firecracker and its jailer."""
    return {"PATH": trust.SYSTEM_PATH}


def _device_group() -> int:
    """The group through which an unprivileged Firecracker opens the device.

    Returns:
        The device's group ID.

    Raises:
        SandboxCreationError: If the device's group is root's, which would
            make Firecracker a member of it, or can't read and write it.
    """
    info = os.stat(_DEVICE)
    if info.st_gid == 0 or info.st_mode & 0o060 != 0o060:
        raise SandboxCreationError(
            f"Firecracker runs as an unprivileged user, which opens "
            f"{_DEVICE} through the device's group, but the device has "
            f"group {info.st_gid} and mode {stat.S_IMODE(info.st_mode):o}. "
            "Give it a group of its own with read and write access, such "
            "as with a udev rule, or set RAY_SANDBOX_NITRO_SANDBOXES_JAILER "
            "to start Firecracker through its jailer"
        )
    return info.st_gid


def _firecracker_ids(settings: NitroSettings, uid: int) -> Optional[Tuple[int, int]]:
    """The uid and gid that a sandbox's Firecracker runs as.

    Args:
        settings: The backend's settings.
        uid: The sandbox's uid, from ``RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE``,
            which is also its gid.

    Returns:
        The uid and gid, or None for a backend that isn't root and runs no
        jailer: its Firecracker keeps the backend's own user.
    """
    if os.geteuid() != 0 and settings.jailer is None:
        return None
    return uid, uid


def _uids_running(first: int, last: int) -> set:
    """The uids from ``first`` to ``last`` that some process runs as.

    Reads each process's real, effective, saved, and filesystem uids from
    ``/proc/<pid>/status``, which every user can read, even for a process
    of another user, unless ``/proc`` is mounted with ``hidepid``. It sees
    only the processes of the PID namespace that its ``/proc`` was mounted
    in.
    """
    running = set()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/status", encoding="ascii", errors="replace") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        running.update(
                            uid
                            for uid in map(int, line.split()[1:])
                            if first <= uid <= last
                        )
                        break
        except (OSError, ValueError):
            continue  # Exited, or not ours to read.
    return running


def _cgroups_writable() -> bool:
    """Whether the backend can give each Firecracker a cgroup v2 of its own.

    That takes the memory and pids controllers below the tree's root, which
    this enables. In a container, the root is the container's own cgroup,
    which holds the container's processes, so the kernel refuses them there,
    and Firecracker gets its rlimits only.
    """
    try:
        with open(
            os.path.join(_CGROUP_ROOT, "cgroup.controllers"), encoding="ascii"
        ) as f:
            if not {"memory", "pids"} <= set(f.read().split()):
                return False
        _write_cgroup_file(
            os.path.join(_CGROUP_ROOT, "cgroup.subtree_control"), "+memory +pids"
        )
    except OSError:
        return False
    return True


def _write_cgroup_file(path: str, value: str) -> None:
    with open(path, "w", encoding="ascii") as f:
        f.write(value)


def _make_cgroup(path: str, settings: NitroSettings) -> None:
    """Create a Firecracker's cgroup at ``path``, as the jailer does."""
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    for directory in (_CGROUP_ROOT, parent):
        _write_cgroup_file(
            os.path.join(directory, "cgroup.subtree_control"), "+memory +pids"
        )
    os.mkdir(path)
    if settings.firecracker_memory:
        _write_cgroup_file(
            os.path.join(path, "memory.max"), str(settings.firecracker_memory)
        )
    _write_cgroup_file(os.path.join(path, "pids.max"), str(settings.firecracker_pids))


def _remove_cgroup(path: Optional[str]) -> None:
    """Remove a Firecracker's cgroup, killing whatever it still holds.

    Only a directory named for a sandbox in Ray's own cgroup is removed.
    """
    if not path or os.path.dirname(path) != os.path.join(_CGROUP_ROOT, _CGROUP_PARENT):
        return
    if not _SANDBOX_NAME.fullmatch(os.path.basename(path)) or not os.path.isdir(path):
        return
    deadline = time.monotonic() + 5
    while True:
        try:
            os.rmdir(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            if time.monotonic() > deadline:
                raise
        try:
            _write_cgroup_file(os.path.join(path, "cgroup.kill"), "1")
        except OSError:
            pass
        time.sleep(0.05)


def _remove_vm_dir(vm_dir: Optional[str]) -> None:
    """Remove a sandbox's Firecracker directory, ``jail/<binary>/<id>/root``.

    Only a directory of that shape under the state directory is removed.
    """
    if not vm_dir or os.path.basename(vm_dir) != "root":
        return
    sandbox_dir = os.path.dirname(vm_dir)
    jail = os.path.dirname(os.path.dirname(sandbox_dir))
    if jail == os.path.join(_STATE_DIR, _JAIL_DIR_NAME) and _SANDBOX_NAME.fullmatch(
        os.path.basename(sandbox_dir)
    ):
        shutil.rmtree(sandbox_dir, ignore_errors=True)


def _place(source: str, target: str, readable_by_others: bool) -> None:
    """Put ``source`` at ``target`` in a sandbox's Firecracker directory.

    A hard link, so Firecracker opens the very file that was checked; a copy
    where the two are on different filesystems, or where Firecracker runs as
    another user who couldn't read the original.
    """
    if not readable_by_others or os.stat(source).st_mode & 0o004:
        try:
            os.link(source, target)
            return
        except OSError:
            pass
    shutil.copyfile(source, target)
    os.chmod(target, 0o644)


def _recorded_firecracker(root_dir: str) -> Optional[Tuple[int, int]]:
    """The pid and start time in a sandbox's pid file, or None without one."""
    try:
        with open(os.path.join(root_dir, _PID_FILE), encoding="ascii") as f:
            pid_text, _, start_text = f.read().strip().partition(" ")
        return int(pid_text), int(start_text)
    except (OSError, ValueError):
        return None


def _kill_firecracker(pid: int, start_time: Optional[int]) -> bool:
    """SIGKILL a sandbox's Firecracker if it still runs, and wait for it.

    Args:
        pid: The process ID that the sandbox's pid file records.
        start_time: The process's start time, from the same file, so that a
            reused pid isn't killed.

    Returns:
        Whether it's gone, so that its slot and pool memory are free.
    """
    if start_time is None or _process_start_time(pid) != start_time:
        return True  # Gone, or the pid is another process now.
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    deadline = time.monotonic() + 10
    while _process_start_time(pid) == start_time:
        if time.monotonic() > deadline:
            logger.warning("Firecracker process %d didn't exit after SIGKILL", pid)
            return False
        time.sleep(0.02)
    return True


class NitroSandboxBackend(BaseSandboxBackend):
    """Runs each sandbox as an AWS Nitro Sandbox beside the Ray node.

    See the module docstring for how, and for the settings.
    """

    def __init__(self, image_manager: Optional[BaseImageManager] = None):
        # The backend's own cache: root boots each image's root filesystem,
        # so it can't come from the shared cache under Ray's temp directory,
        # which other users can write.
        self._images_dir: Optional[str] = None
        if image_manager is None:
            from ray.experimental.sandbox.image_manager import ImageManager

            self._images_dir = os.path.join(_STATE_DIR, _IMAGES_DIR_NAME)
            image_manager = ImageManager(images_dir=self._images_dir)
        super().__init__(image_manager=image_manager)
        self._sandboxes: Dict[str, Dict[str, Any]] = {}
        _warn_about_untrusted_inputs()

    # -- creation ------------------------------------------------------------

    def check_resources(
        self, cpu: float = 0.0, memory: Union[str, int, float] = 0
    ) -> None:
        """Reject a size no Nitro Sandbox on this node can have, before any pull.

        The Nitro System enforces ``cpu`` and ``memory``, so no cgroup is
        needed; this checks the platform and the minimum size instead.
        """
        settings = NitroSettings.from_env()
        check_platform(settings)
        size = sandbox_size(
            SandboxConfig(image="resource-preflight", cpu=cpu, memory=memory),
            settings,
            ray_reservation(),
        )
        parent_vcpus = _parent_vcpus()
        if size.vcpus > parent_vcpus:
            raise SandboxCreationError(
                f"A Nitro Sandbox can have at most as many vCPUs as its parent "
                f"instance ({parent_vcpus}), not {size.vcpus}"
            )

    def create_sandbox(self, config: SandboxConfig) -> str:
        """Boot a Nitro Sandbox for ``config`` and return its ID."""
        settings = NitroSettings.from_env()
        check_config(config)
        firecracker, jailer = check_platform(settings)
        size = sandbox_size(config, settings, ray_reservation())
        pool_mib = size.pool_mib(
            settings.mode == "confidential", device_count(config.network == "public")
        )
        resolvers: Optional[List[str]] = None
        subnet = None
        link_subnet = None
        max_connections = None
        table_check_seconds = None
        if config.network == "public":
            try:
                nitro_network.check_host()
                subnet = nitro_network.subnet_from_env()
                if nitro_network.use_netns():
                    link_subnet = nitro_network.link_subnet_from_env(subnet)
                table_check_seconds = table_watch.interval_from_env()
                max_connections = nitro_network.max_connections_from_env()
                resolvers = (
                    list(config.dns) if config.dns else list(default_public_dns())
                )
            except (nitro_network.NetworkError, ValueError) as err:
                raise SandboxCreationError(str(err)) from None
        _make_private_dir(_STATE_DIR)
        if self._images_dir is not None:
            _make_private_dir(self._images_dir)
        self._maybe_reclaim()
        try:
            image = self._guest_image(settings)
        except guest_image.GuestImageError as err:
            raise SandboxCreationError(f"No Nitro Sandbox guest image: {err}") from err

        suffix = uuid.uuid4().hex[:12]
        sandbox_id = f"ray-sandbox-{suffix}"
        root_dir = os.path.join(_STATE_DIR, sandbox_id)
        vm_dir = os.path.join(
            _STATE_DIR,
            _JAIL_DIR_NAME,
            os.path.basename(firecracker),
            sandbox_id,
            "root",
        )
        if len(os.path.join(vm_dir, _VSOCK_FILE)) > _UNIX_PATH_MAX:
            raise SandboxCreationError(
                f"The sandbox's vsock socket, {os.path.join(vm_dir, _VSOCK_FILE)}, "
                f"is longer than a Unix socket's {_UNIX_PATH_MAX} bytes: give the "
                "Firecracker binary a shorter name"
            )
        state: Dict[str, Any] = {
            "root_dir": root_dir,
            "config": config,
            "max_connections": max_connections,
            # Set for a sandbox that gets a network namespace of its own.
            "link_subnet": link_subnet,
            "table_check_seconds": table_check_seconds,
            "firecracker": firecracker,
            "jailer": jailer,
            "vm_dir": vm_dir,
            "cgroup": (
                os.path.join(_CGROUP_ROOT, _CGROUP_PARENT, sandbox_id)
                if _cgroups_writable()
                else None
            ),
        }
        state["started"] = time.monotonic()
        try:
            deadline = state["started"] + max(
                0.0, min(_CAPACITY_WAIT_SECONDS, config.timeout_seconds)
            )
            while True:
                try:
                    lease = self._reserve(
                        root_dir,
                        config,
                        settings,
                        size,
                        pool_mib,
                        subnet,
                        suffix,
                        state,
                    )
                    break
                except _NodeStillBooting:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.25)
            self._boot(
                sandbox_id, config, settings, size, image, lease, resolvers, state
            )
        except BaseException as err:
            try:
                self._teardown(sandbox_id, state)
            except Exception:
                logger.exception("Failed to clean up Nitro Sandbox %s", sandbox_id)
            if isinstance(err, SandboxError) or not isinstance(err, Exception):
                raise
            raise SandboxCreationError(
                f"Failed to create Nitro Sandbox: {err}"
            ) from err
        return sandbox_id

    def _reserve(
        self,
        root_dir: str,
        config: SandboxConfig,
        settings: NitroSettings,
        size: SandboxSize,
        pool_mib: int,
        subnet: Optional[ipaddress.IPv4Network],
        suffix: str,
        state: Dict[str, Any],
    ) -> Optional[nitro_network.Lease]:
        """Check the node's capacity and write the owner record, under the lock.

        Args:
            root_dir: The sandbox's directory.
            config: The sandbox's configuration.
            settings: The backend's settings.
            size: The sandbox's size.
            pool_mib: What the sandbox takes from the memory pool.
            subnet: The network to lease an address from, or None.
            suffix: The random part of the sandbox's ID.
            state: What the create has made, for its teardown; this adds the
                NUMA node, the lease, and the owner file.

        Returns:
            The sandbox's network lease, or None without a network.

        Raises:
            _NodeStillBooting: If the node looks full while sandboxes on it
                are still booting, which the check may count twice.
            SandboxCreationError: If the node is full.
        """
        with self._node_lock():
            self._check_table()
            try:
                try:
                    numa_node = self._check_node_capacity(size, settings, pool_mib)
                except SandboxCreationError:
                    # Sandboxes whose owner died may be what fills the node:
                    # reclaim them now, not within a minute, and check again,
                    # also when a background reclaim got to them first.
                    self.reclaim_unowned()
                    numa_node = self._check_node_capacity(size, settings, pool_mib)
            except SandboxCreationError as err:
                booting = sum(1 for r in self._node_sandboxes() if not r["booted"])
                if booting:
                    try:
                        self._check_node_capacity(
                            size, settings, pool_mib, count_booting=False
                        )
                    except SandboxCreationError:
                        raise err from None  # Full whatever they take.
                    raise _NodeStillBooting(
                        f"{err}. {booting} Nitro Sandboxes on this node were still "
                        "booting: they hold what they will take, and until they "
                        "run the check may count it twice. Try again"
                    ) from None
                raise
            state["numa_node"] = numa_node
            # The uid itself, which workers with different ranges compare
            # alike; and none that a process still runs as, such as one a
            # Firecracker without a cgroup left behind.
            taken = {r.get("uid") for r in self._node_sandboxes()}
            taken |= _uids_running(settings.uid_first, settings.uid_last)
            uid = _free_uid(settings.uid_first, settings.uid_last, taken)
            if uid is None:
                raise SandboxCreationError(
                    "Every uid of RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE "
                    f"({settings.uid_first}-{settings.uid_last}) belongs to a "
                    "sandbox on this node or to a running process: give it a "
                    "larger range"
                )
            state["uid"] = uid
            lease = None
            if subnet is not None:
                used = [o.get("net_index") for o in self._node_sandboxes()]
                index = nitro_network.choose_index(
                    subnet, [i for i in used if type(i) is int]
                )
                lease = nitro_network.lease(subnet, index, suffix)
            os.mkdir(root_dir, 0o700)
            state["owner_file"] = self._own(
                root_dir,
                config,
                size,
                lease,
                numa_node,
                pool_mib=pool_mib,
                pool_vcpus=0 if settings.cpu_overcommit else size.vcpus,
                extra={
                    "uid": uid,
                    "vm_dir": state["vm_dir"],
                    "cgroup": state["cgroup"],
                    **(
                        {"netns": True}
                        if lease is not None and state.get("link_subnet") is not None
                        else {}
                    ),
                },
            )
            # Only now that an owner record holds it, so that a create that
            # failed before can't remove rules of another that took the index.
            state["lease"] = lease
        return lease

    @classmethod
    def _public_sandboxes_running(cls) -> Tuple[int, int]:
        """How many network="public" sandboxes whose Firecracker runs.

        Returns:
            Those in the node's network namespace, and those in network
            namespaces of their own.
        """
        shared = namespaced = 0
        for record in cls._node_sandboxes():
            if type(record.get("net_index")) is int and record["running"]:
                if record.get("netns") is True:
                    namespaced += 1
                else:
                    shared += 1
        return shared, namespaced

    def _check_table(self) -> None:
        """Refuse a create while public sandboxes run without the shared table.

        Counts the network="public" sandboxes whose Firecracker runs, apart
        from those in network namespaces of their own: each installed its
        rules, and the table if it was missing, before it started. One still
        booting installs them later, and a sandbox whose Firecracker is gone,
        as after a reboot, which also clears the ruleset, sends nothing. Call
        it under the node lock.

        Raises:
            SandboxCreationError: Naming the risk, if such sandboxes run and
                the table or one of its base chains is gone.
        """

        try:
            try:
                self._check_node_table()
            except nitro_network.NetworkError:
                # Sandboxes whose owner died may be the ones it counts:
                # reclaim them, which stops their VMs, and check again, also
                # when a background reclaim got to them first. A background
                # reclaim takes no node lock, so one that is still stopping a
                # VM holds that sandbox: it's counted, the create is refused,
                # and a retry goes ahead.
                self.reclaim_unowned()
                self._check_node_table()
        except nitro_network.NetworkError as err:
            raise SandboxCreationError(self._fail_closed(err)) from None

    @classmethod
    def _expected_rules(
        cls,
    ) -> Tuple[
        List[nitro_network.Installed],
        List[Tuple[str, nitro_network.Installed]],
        List[Tuple[int, int]],
        List[str],
    ]:
        """What the running network="public" sandboxes' records say Ray installed.

        Returns:
            The sandboxes in the node's network namespace; those in
            namespaces of their own, with each namespace's path; the uid
            ranges that the node's ``output`` chain must drop; and the TAPs
            of sandboxes in the node's namespace whose record can't be read,
            whose rules can't be checked.
        """
        shared: List[nitro_network.Installed] = []
        namespaced: List[Tuple[str, nitro_network.Installed]] = []
        uid_ranges: List[Tuple[int, int]] = []
        unrecorded: List[str] = []
        for record in cls._node_sandboxes():
            if type(record.get("net_index")) is not int or not record["running"]:
                continue
            lease = cls._lease_from(record)
            if lease is None:
                continue
            installed = nitro_network.read_record(
                os.path.join(record["root_dir"], _NETWORK_RECORD_FILE), lease
            )
            if installed is None:
                if record.get("netns") is not True:
                    unrecorded.append(lease.tap)
                continue
            if installed.uids:
                uid_ranges.append(installed.uids)
            if record.get("netns") is True:
                namespaced.append((nitro_network.netns_path(lease), installed))
            else:
                shared.append(installed)
        return shared, namespaced, uid_ranges, unrecorded

    def _check_node_table(self) -> None:
        """``check_table``, then ``check_rules`` on the node's table.

        Raises:
            NetworkError: As either raises it.
        """
        shared, namespaced = self._public_sandboxes_running()
        nitro_network.check_table(shared, namespaced)
        if not shared + namespaced:
            return
        installed, _, uid_ranges, unrecorded = self._expected_rules()
        nitro_network.check_rules(
            installed,
            uid_ranges,
            sandboxes=f"{shared + namespaced} network='public' Nitro Sandboxes "
            "run on this node",
            unrecorded=unrecorded,
        )

    def _rewrite_rules(self) -> Tuple[bool, int]:
        """Put the rules Ray installed back in the node's table, if they changed.

        Returns:
            Whether the table needed it, and how many sandboxes lost their
            network because their record can't be read.

        Raises:
            NetworkError: If nft refuses the rewrite.
        """
        installed, _, uid_ranges, unrecorded = self._expected_rules()
        try:
            nitro_network.check_rules(installed, uid_ranges, unrecorded=unrecorded)
        except nitro_network.RulesChangedError as err:
            nitro_network.restore_rules(installed, err.diff)
            return True, len(err.diff.unrecorded)
        return False, 0

    def _fail_closed(self, err: Exception, retry: bool = True) -> str:
        """Put the table back after ``check_table`` or ``check_rules`` failed.

        Adds the base chains back, then rewrites the rules that the running
        sandboxes' records say Ray installed, so a sandbox whose rules went
        with the table or changed gets them back. The base chains drop the
        traffic of every TAP without an entry in the table's map, so a
        sandbox whose rules can't be put back loses its network rather than
        its filtering. A sandbox in a network namespace of its own keeps its
        rules there. Returns the error to raise, which says what the backend
        did and what to do: with ``retry`` False, as for the table's watch,
        it doesn't say to try the call again.
        """
        settings = NitroSettings.from_env()
        again = ". Try the call again" if retry else ""
        if isinstance(err, nitro_network.RulesChangedError):
            try:
                _, cut_off = self._rewrite_rules()
            except nitro_network.NetworkError as rewrite_err:
                message = (
                    f"{err}. The backend couldn't rewrite the table with the rules "
                    f"it installed ({rewrite_err}). Delete the network='public' "
                    "sandboxes. Once none runs, the next create with "
                    "network='public' sets the table up again"
                )
            else:
                message = (
                    f"{err}. The backend rewrote the table with the rules it "
                    "installed for each sandbox"
                )
                if cut_off:
                    message += (
                        f", and cut off the network of the {cut_off} whose network "
                        "record it couldn't read. Delete those sandboxes"
                    )
                message += again
            logger.error("%s", message)
            return message
        try:
            nitro_network.restore_base_chains(
                (settings.uid_first, settings.uid_last),
                getattr(err, "unhooked", ()),
            )
        except nitro_network.NetworkError as restore_err:
            message = (
                f"{err}. The backend couldn't add the table's base chains back "
                f"({restore_err}), so the table stays as described. Delete the "
                "network='public' sandboxes. Once none runs, the next create "
                "with network='public' sets the table up again"
            )
            logger.error("%s", message)
            return message
        try:
            rewritten, cut_off = self._rewrite_rules()
            rewrite_err = None
        except nitro_network.NetworkError as e:
            rewritten, cut_off, rewrite_err = False, 0, e
        namespaced = getattr(err, "namespaced", 0)
        if getattr(err, "table_gone", True) and not getattr(err, "shared", 1):
            outcome = (
                "and the sandboxes in network namespaces of their own kept "
                "their rules, so their traffic leaves the node again"
            ) + again
        elif getattr(err, "table_gone", True) and rewritten and not cut_off:
            outcome = (
                "and the rules it installed for each sandbox, so each has its "
                "filtered network again"
            )
            if namespaced:
                outcome += ". Those in network namespaces of their own kept their rules"
            outcome += again
        elif getattr(err, "table_gone", True):
            outcome = (
                "which cuts off the network of every sandbox whose own rules "
                "went with the table"
            )
            if rewrite_err is not None:
                outcome += f", and couldn't put those rules back ({rewrite_err})"
            elif cut_off:
                outcome += (
                    f", and put back the rules of every one but the {cut_off} "
                    "whose network record it couldn't read"
                )
            outcome += ". Delete those sandboxes"
            if namespaced:
                outcome += (
                    ". Those in network namespaces of their own kept their "
                    "rules, and their traffic leaves the node again"
                )
        else:
            what = (
                "its base chains or its set of sandbox uids had changed"
                if getattr(err, "changed", False)
                else "base chains were missing"
            )
            if rewritten:
                # The sandboxes' own rules had changed as well.
                outcome = (
                    "and rewrote the rules it installed for each sandbox, "
                    "because they had changed too"
                )
                if cut_off:
                    outcome += (
                        f", and cut off the network of the {cut_off} whose "
                        "network record it couldn't read. Delete those sandboxes"
                    )
            else:
                outcome = f"and only {what}, so each sandbox keeps the rules it had"
            if rewrite_err is not None:
                outcome += f". Checking the sandboxes' rules failed ({rewrite_err})"
            outcome += again
        message = f"{err}. The backend added the table's base chains back, {outcome}"
        logger.error("%s", message)
        return message

    def _boot(
        self,
        sandbox_id: str,
        config: SandboxConfig,
        settings: NitroSettings,
        size: SandboxSize,
        image: guest_image.GuestImage,
        lease: Optional[nitro_network.Lease],
        resolvers: Optional[List[str]],
        state: Dict[str, Any],
    ) -> None:
        """Start a sandbox whose directory and owner file exist, and register it.

        Records what it makes in ``state``, for ``_teardown`` to undo.
        """
        root_dir = state["root_dir"]
        start = state.get("started") or time.monotonic()
        # The instance id pins the image in the cache while the sandbox
        # lives: its EROFS image is the sandbox's first drive.
        # Recorded first: a pull that fails after pinning leaves no pin
        # behind, and releasing one that was never taken does nothing.
        state["image_pinned"] = True
        self._image_manager.pull_image(
            config.image, timeout_seconds=config.timeout_seconds, instance_id=sandbox_id
        )
        # Checked as the kernel is: the real path, for the hard link below.
        rootfs = _check_trusted_file(
            self._image_manager.get_rootfs_image(config.image),
            "the image's root filesystem",
        )
        workdir = config.workdir or self._image_manager.get_workdir(config.image) or "/"
        env = merged_env(self._image_manager.get_envs(config.image), config.env)

        ids = _firecracker_ids(settings, state["uid"])
        vm_dir = self._make_vm_dir(state["vm_dir"])
        for source, name in (
            (image.kernel, _KERNEL_FILE),
            (image.initrd, _INITRD_FILE),
            (rootfs, _ROOTFS_FILE),
        ):
            if source:
                _place(source, os.path.join(vm_dir, name), ids is not None)
        scratch = os.path.join(vm_dir, _SCRATCH_FILE)
        _make_scratch_disk(scratch, size.disk_bytes)
        if ids is not None:
            fd = os.open(scratch, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fchown(fd, *ids)
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)

        allowlist = None
        if lease is not None:
            allowlist = list(
                config.cidr_allowlist
                if config.cidr_allowlist is not None
                else DEFAULT_PUBLIC_ALLOWLIST
            )
            try:
                if state.get("link_subnet") is not None:
                    state["netns"] = nitro_network.install_netns(
                        lease,
                        allowlist,
                        resolvers or [],
                        state["max_connections"],
                        owner=ids,
                        uid_range=(settings.uid_first, settings.uid_last),
                        link_subnet=state["link_subnet"],
                        record=os.path.join(state["root_dir"], _NETWORK_RECORD_FILE),
                    )
                else:
                    nitro_network.install(
                        lease,
                        allowlist,
                        resolvers or [],
                        state["max_connections"],
                        owner=ids,
                        uid_range=(settings.uid_first, settings.uid_last),
                        record=os.path.join(state["root_dir"], _NETWORK_RECORD_FILE),
                    )
            except nitro_network.NetworkError as err:
                raise SandboxCreationError(
                    f"Failed to set up the sandbox's network: {err}"
                ) from err
            self._watch_table(state["table_check_seconds"])

        # Firecracker opens every file relative to its directory, the
        # chroot with the jailer; the host reaches the vsock socket there.
        vsock = os.path.join(vm_dir, _VSOCK_FILE)
        fc_config = firecracker_config(
            kernel=_KERNEL_FILE,
            initrd=_INITRD_FILE if image.initrd else None,
            size=size,
            rootfs=_ROOTFS_FILE,
            scratch=_SCRATCH_FILE,
            vsock=_VSOCK_FILE,
            lease=lease,
            settings=settings,
            numa_node=state.get("numa_node"),
        )
        config_path = os.path.join(root_dir, _CONFIG_FILE)
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(fc_config, f, indent=2)
        os.chmod(config_path, 0o644)
        os.link(config_path, os.path.join(vm_dir, _CONFIG_FILE))
        if ids is not None and settings.jailer is None:
            # Last, so that no other uid can change the directory while root
            # fills it. The jailer gives its chroot to the uid itself.
            os.chown(vm_dir, *ids)

        proc = self._launch(sandbox_id, root_dir, settings, config, size, state, ids)
        state["proc"] = proc

        # Only Firecracker's own socket: its directory is Firecracker's uid's.
        client = AgentClient(
            vsock, max_payload_bytes=_MAX_REPLY_BYTES, peer_pid=proc.pid
        )
        deadline = start + config.timeout_seconds
        try:
            version = client.wait_until_ready(
                deadline, alive=lambda: proc.poll() is None
            )
        except AgentUnavailable as err:
            raise SandboxCreationError(
                self._boot_failure(proc, root_dir, str(err), state.get("numa_node"))
            ) from None
        if version != guest_agent.PROTOCOL_VERSION:
            raise SandboxCreationError(
                f"The guest image's agent speaks protocol {version}, this Ray "
                f"{guest_agent.PROTOCOL_VERSION}: rebuild the guest image"
            )
        # The guest runs, so the driver holds what it takes from the node.
        open(os.path.join(root_dir, _BOOTED_FILE), "x").close()
        init: Dict[str, Any] = {
            "op": "init",
            "hostname": sandbox_id,
            "hosts": _HOSTS,
            "workdir": workdir,
            # gVisor's default set unless the config names one, as on gVisor.
            "capabilities": list(
                guest_agent.DEFAULT_CAPABILITIES
                if config.capabilities is None
                else config.capabilities
            ),
        }
        if lease is not None:
            init["network"] = {
                "address": lease.address,
                "prefix": lease.prefix,
                "gateway": lease.gateway,
            }
            init["resolvers"] = resolvers
        try:
            client.request(
                init,
                timeout=max(1.0, deadline - time.monotonic()) + 10,
                max_payload_bytes=0,
            )
        except (AgentError, AgentUnavailable, TimeoutError) as err:
            raise SandboxCreationError(
                self._boot_failure(
                    proc,
                    root_dir,
                    f"the guest didn't initialize: {err}",
                    state.get("numa_node"),
                )
            ) from None

        self._sandboxes[sandbox_id] = {
            **state,
            "client": client,
            "cwd": workdir,
            "env": env,
            "size": size,
            "egress_allowlist": allowlist,
            "resolvers": resolvers,
            "egress_lock": threading.Lock(),
        }
        logger.info(
            "Booted Nitro Sandbox %s (%d vCPUs, %d MiB) in %.2fs",
            sandbox_id,
            size.vcpus,
            size.memory_mib,
            time.monotonic() - start,
        )

    @staticmethod
    def _make_vm_dir(vm_dir: str) -> str:
        """Create a sandbox's Firecracker directory, private to root.

        The boot fills it and then gives it to the sandbox's uid. Its
        ancestors stay root's alone, so Firecracker reaches only what its
        directory holds; without the jailer, it works in it by relative
        paths.
        """
        sandbox_dir = os.path.dirname(vm_dir)
        _make_private_dir(os.path.dirname(sandbox_dir))
        os.mkdir(sandbox_dir, 0o700)
        os.mkdir(vm_dir, 0o700)
        return vm_dir

    def _launch(
        self,
        sandbox_id: str,
        root_dir: str,
        settings: NitroSettings,
        config: SandboxConfig,
        size: SandboxSize,
        state: Dict[str, Any],
        ids: Optional[Tuple[int, int]],
    ) -> subprocess.Popen:
        """Start Firecracker for a sandbox, never as root, and record its pid.

        The launcher (``_internal/nitro_sandboxes/launcher.py``) becomes the
        jailer or Firecracker, in this process's group, so Firecracker can't
        outlive a Ray worker that owns it: the raylet kills a worker's
        process group when the worker exits, and the Nitro Enclaves driver
        frees the sandbox when Firecracker's device file closes. Without the
        jailer, the kernel also kills Firecracker when this process ends,
        however it ends, such as after the raylet: the launcher asks for
        that, and ``_starter`` starts it. The jailer changes its uid before
        it starts Firecracker, which clears that request, so with the jailer
        only the raylet and ``_reclaim_if_unowned`` end a dead owner's
        sandbox.

        Firecracker's limits: its open files; its file size, which bounds its
        log at the size of the sandbox's disk, the largest file it writes; no
        core dumps, which could hold the guest's memory; and, with a uid of
        its own, its threads. With a writable cgroup v2 tree, its cgroup
        also caps its memory and its threads.
        """
        vm_dir = state["vm_dir"]
        cgroup = state.get("cgroup")
        fc_args = ["--no-api", "--config-file", _CONFIG_FILE]
        if not settings.debug:
            # Outside debug mode, only what may explain a failure; debug
            # mode's guest console doesn't go through the logger.
            fc_args += ["--level", "Warning"]
        rlimits: Dict[str, int] = {"core": 0}
        if ids is not None:
            # Per uid, and each sandbox has its own.
            rlimits["nproc"] = settings.firecracker_pids
        spec: Dict[str, Any] = {"cwd": vm_dir, "env": _firecracker_env()}
        if state["jailer"] is not None:
            assert ids is not None
            argv = [
                state["jailer"],
                "--id",
                sandbox_id,
                "--exec-file",
                state["firecracker"],
                "--uid",
                str(ids[0]),
                "--gid",
                str(ids[1]),
                "--chroot-base-dir",
                os.path.join(_STATE_DIR, _JAIL_DIR_NAME),
            ]
            if state.get("netns"):
                # The sandbox's network namespace, which holds its TAP.
                argv += ["--netns", state["netns"]]
            if cgroup is not None:
                # Without a cgroup, no --cgroup-version: given version 2 and
                # no --cgroup, the jailer joins <root>/<exec name> if that
                # exists. Its default, version 1, does nothing.
                argv += ["--cgroup-version", "2", "--parent-cgroup", _CGROUP_PARENT]
                if settings.firecracker_memory:
                    argv += ["--cgroup", f"memory.max={settings.firecracker_memory}"]
                argv += ["--cgroup", f"pids.max={settings.firecracker_pids}"]
            argv += [
                "--resource-limit",
                f"fsize={size.disk_bytes}",
                "--resource-limit",
                f"no-file={settings.firecracker_files}",
                "--",
                *fc_args,
            ]
            spec.update(path=state["jailer"], argv=argv, rlimits=rlimits)
        else:
            if cgroup is not None:
                _make_cgroup(cgroup, settings)
                spec["cgroup"] = cgroup
            rlimits.update(fsize=size.disk_bytes, nofile=settings.firecracker_files)
            spec.update(
                path=state["firecracker"],
                argv=[state["firecracker"], *fc_args, "--id", sandbox_id],
                rlimits=rlimits,
            )
            if state.get("netns"):
                spec["netns"] = state["netns"]
            if ids is not None:
                spec.update(
                    uid=ids[0],
                    gid=ids[1],
                    # The device's group, which lets it open /dev/nitro_enclaves,
                    # checked again in case it changed since check_platform.
                    groups=[_device_group()],
                )
            # Firecracker ends with this process, however it ends.
            spec.update(parent_death_signal=int(signal.SIGKILL), parent_pid=os.getpid())
        log = open(os.path.join(root_dir, _FIRECRACKER_LOG), "wb")
        try:
            proc = _starter.popen(
                [sys.executable, "-I", "-S", _LAUNCHER, json.dumps(spec)],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                cwd=root_dir,
                env={},
                close_fds=True,
            )
        finally:
            log.close()
        try:
            start_time = _process_start_time(proc.pid)
            if start_time is None and proc.poll() is None:
                raise SandboxCreationError(
                    f"Can't read the start time of Firecracker's process {proc.pid}"
                )
            # One that exited already needs no record: the boot reports it.
            if start_time is not None:
                with open(
                    os.path.join(root_dir, _PID_FILE), "w", encoding="ascii"
                ) as f:
                    f.write(f"{proc.pid} {start_time}\n")
        except BaseException:
            # The caller never gets the process to stop.
            proc.kill()
            proc.wait()
            raise
        if config.oom_score_adj is not None:
            try:
                with open(
                    f"/proc/{proc.pid}/oom_score_adj", "w", encoding="ascii"
                ) as f:
                    f.write(str(config.oom_score_adj))
            except OSError as err:
                logger.warning(
                    "Couldn't set oom_score_adj of sandbox %s: %s", sandbox_id, err
                )
        return proc

    @staticmethod
    def _boot_failure(
        proc: subprocess.Popen,
        root_dir: str,
        reason: str,
        numa_node: Optional[int] = None,
    ) -> str:
        status = proc.poll()
        message = f"The Nitro Sandbox didn't boot: {reason}"
        if status is not None:
            message += f" (Firecracker exited with status {status})"
        if numa_node is not None:
            # The backend counts slots for the whole instance only.
            message += (
                f". If NUMA node {numa_node} had no slot left, add slots "
                f"with {_SYSFS}/pcie_slots"
            )
        tail = _log_tail(root_dir)
        if tail:
            message += f". Firecracker's log ends:\n{tail}"
        return message

    def _guest_image(self, settings: NitroSettings) -> guest_image.GuestImage:
        if settings.kernel:
            # The real paths that were checked, so a symlink can't be
            # repointed between the check and the boot.
            return guest_image.GuestImage(
                kernel=_check_trusted_file(settings.kernel),
                initrd=(
                    _check_trusted_file(settings.initrd)
                    if settings.initrd
                    else settings.initrd
                ),
            )
        return guest_image.default_guest_image(_GUEST_IMAGES_DIR)

    # -- the shared table's watch ---------------------------------------------

    def _watch_table(self, interval: Optional[float]) -> None:
        """Start this process's watch of the shared table, once.

        Args:
            interval: Seconds between checks when nothing changes the table,
                or None for ``table_watch.interval_from_env``.
        """
        global _table_watch
        with _table_watch_lock:
            if _table_watch is not None and _table_watch.alive():
                return
            _table_watch = table_watch.TableWatch(
                nitro_network.TABLE,
                self._check_watched_table,
                os.path.join(_STATE_DIR, _TABLE_WATCH_LOCK_FILE),
                interval or table_watch.interval_from_env(),
            )
            _table_watch.start()

    def _check_watched_table(self) -> None:
        """The watch's check, which fails closed as a create's does.

        Under the node lock, so that it doesn't restore the table while a
        create checks it. Every ``RAY_SANDBOX_NITRO_SANDBOXES_TABLE_CHECK_SECONDS``,
        it also checks the table in each running sandbox's network namespace,
        which nftables' notifications on the node don't cover.
        """
        global _namespaces_checked
        with self._node_lock():
            try:
                self._check_node_table()
            except nitro_network.NetworkError as err:
                self._fail_closed(err, retry=False)
            now = time.monotonic()
            if now - _namespaces_checked < table_watch.interval_from_env():
                return
            _namespaces_checked = now
            _, namespaced, _, _ = self._expected_rules()
            for path, installed in namespaced:
                self._check_namespace(path, installed)

    @staticmethod
    def _check_namespace(path: str, installed: nitro_network.Installed) -> None:
        """Check one sandbox's namespace table, and rewrite it if it changed."""
        uid_ranges = [installed.netns_uids] if installed.netns_uids else []
        try:
            nitro_network.check_rules(
                [installed],
                uid_ranges,
                netns=path,
                sandboxes=f"its sandbox runs on {installed.lease.tap}",
            )
        except nitro_network.RulesChangedError as err:
            try:
                nitro_network.restore_rules([installed], err.diff, netns=path)
            except nitro_network.NetworkError as rewrite_err:
                logger.error(
                    "%s. The backend couldn't rewrite it with the rules it "
                    "installed (%s). Delete the sandbox on %s",
                    err,
                    rewrite_err,
                    installed.lease.tap,
                )
            else:
                logger.error(
                    "%s. The backend rewrote it with the rules it installed",
                    err,
                )
        except nitro_network.NetworkError as err:
            if os.path.exists(path):
                logger.warning(
                    "Couldn't check the nftables table of the sandbox on %s: %s",
                    installed.lease.tap,
                    err,
                )

    # -- the node's sandboxes ------------------------------------------------

    @staticmethod
    @contextlib.contextmanager
    def _node_lock() -> Iterator[None]:
        with open(os.path.join(_STATE_DIR, _NODE_LOCK_FILE), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @staticmethod
    def _sandbox_dirs() -> List[Tuple[str, str]]:
        found = []
        for root_dir in glob.glob(os.path.join(_STATE_DIR, "ray-sandbox-*")):
            sandbox_id = os.path.basename(root_dir)
            if _SANDBOX_NAME.fullmatch(sandbox_id):
                found.append((root_dir, sandbox_id))
        return found

    @classmethod
    def _node_sandboxes(cls) -> List[Dict[str, Any]]:
        """The owner records of the Nitro Sandboxes Ray holds on this node.

        A sandbox counts while its owner lives, and after that until a
        reclaim deletes it: its network lease and its slot are still taken.
        Each record's ``booted`` says whether its guest has answered, and
        ``running`` whether the Firecracker its pid file records still runs.
        """
        records = []
        for root_dir, _ in cls._sandbox_dirs():
            try:
                with open(os.path.join(root_dir, _OWNER_FILE), encoding="utf-8") as f:
                    record = json.load(f)
            except (OSError, ValueError):
                continue  # Being created or deleted.
            if isinstance(record, dict):
                record["root_dir"] = root_dir
                record["booted"] = os.path.exists(os.path.join(root_dir, _BOOTED_FILE))
                recorded = _recorded_firecracker(root_dir)
                record["running"] = (
                    recorded is not None
                    and _process_start_time(recorded[0]) == recorded[1]
                )
                records.append(record)
        return records

    @staticmethod
    def _booting(
        records: List[Dict[str, Any]], key: str, node: Optional[int] = None
    ) -> int:
        """What sandboxes still booting will take from the driver's ``key``.

        The driver's free counters don't show it yet. Counts the sandboxes
        on NUMA node ``node``, or on every node.
        """
        return sum(
            int(record.get(key) or 0)
            for record in records
            if not record["booted"]
            and (node is None or record.get("numa_node", 0) == node)
        )

    def _check_node_capacity(
        self,
        size: SandboxSize,
        settings: NitroSettings,
        pool_mib: int,
        count_booting: bool = True,
    ) -> Optional[int]:
        """Refuse a sandbox that the node's limits or free resources can't fit.

        Runs under the node lock, so concurrent creates on the node count
        each other: the driver's free slots, pool memory, and pool vCPUs,
        less what sandboxes still booting will take. The platform limits are
        the EC2 User Guide's. On a parent with more than one NUMA node, which
        keeps a memory pool, a CPU pool, and slots for each node, the sandbox
        goes on one node: the one with the fewest of Ray's sandboxes among
        those it fits on.

        Args:
            size: The sandbox's size.
            settings: The node's backend settings.
            pool_mib: The memory pool the sandbox takes, with its overhead.
            count_booting: Whether to take what booting sandboxes will use
                from the driver's free resources. The driver may count some
                of it already, so False tells whether that is what refuses.

        Returns:
            The NUMA node to launch on, or None on a parent with one node.

        Raises:
            SandboxCreationError: Naming the limit or the resource that the
                sandbox would exceed, and what to change.
        """
        parent_vcpus = _parent_vcpus()
        records = self._node_sandboxes()
        if not count_booting:
            records = [dict(record, booted=True) for record in records]
        count = len(records) + 1
        limit = min(_MAX_SANDBOXES, _SANDBOXES_PER_VCPU * parent_vcpus)
        if count > limit:
            raise SandboxCreationError(
                f"This node holds {count - 1} Nitro Sandboxes, its limit: at most "
                f"{_SANDBOXES_PER_VCPU} per parent vCPU and {_MAX_SANDBOXES} in all. "
                "Delete sandboxes on it, or create this one on another node"
            )
        if size.vcpus > parent_vcpus:
            raise SandboxCreationError(
                f"A Nitro Sandbox can have at most as many vCPUs as its parent "
                f"instance ({parent_vcpus}), not {size.vcpus}"
            )
        if settings.cpu_overcommit:
            used = sum(int(r.get("vcpus") or 0) for r in records)
            budget = _OVERCOMMIT_FACTOR * parent_vcpus
            if used + size.vcpus > budget:
                raise SandboxCreationError(
                    f"The node's Nitro Sandboxes would have {used + size.vcpus} "
                    f"vCPUs, over the CPU overcommit limit of {budget} "
                    f"({_OVERCOMMIT_FACTOR} times the parent's {parent_vcpus}). "
                    "Delete sandboxes on it, or ask for fewer vCPUs with `cpu`"
                )
        slots = _read_int(os.path.join(_SYSFS, "pcie_slots"))
        in_use = _read_int(os.path.join(_SYSFS, "pcie_slots_in_use"))
        if in_use is not None:
            in_use += sum(1 for record in records if not record["booted"])
        if slots == 0:
            raise SandboxCreationError(
                "This node has no Nitro Sandbox slots, because it reserved no "
                "Nitro Enclaves memory pool at boot. Add nitro_enclaves.mempool="
                "<size> to the kernel command line and reboot"
            )
        if slots is not None and in_use is not None and max(in_use, count - 1) >= slots:
            total = _read_int(os.path.join(_SYSFS, "pcie_slots_total"))
            if total is not None and slots >= total:
                remedy = f"That's the most this instance supports ({total})"
            else:
                remedy = (
                    f"Add slots, 8 at a time, by writing a larger number to "
                    f"{_SYSFS}/pcie_slots"
                    + (f", up to {total}" if total is not None else "")
                    + "; each 8 take 128 MiB of the memory pool until the "
                    "instance reboots"
                )
            raise SandboxCreationError(
                f"All {slots} Nitro Sandbox slots of this node are in use. {remedy}"
            )
        nodes = numa_nodes()
        if len(nodes) > 1:
            return self._choose_numa_node(size, settings, pool_mib, nodes, records)
        if not settings.cpu_overcommit:
            self._check_cpu_pool(
                os.path.join(_SYSFS, "cpu_pool", "free"),
                size,
                self._booting(records, "pool_vcpus"),
            )
        free_bytes = _read_int(os.path.join(_SYSFS, "mem_pool", "free"))
        if free_bytes is not None:
            free_bytes -= self._booting(records, "pool_mib") << 20
        if free_bytes is not None and free_bytes < pool_mib << 20:
            raise SandboxCreationError(
                f"The node's Nitro Enclaves memory pool has {max(0, free_bytes) >> 20}"
                f" MiB free, less than the {pool_mib} MiB the sandbox needs. "
                "Reserve a larger pool with the nitro_enclaves.mempool= kernel "
                "parameter"
            )
        return None

    @staticmethod
    def _check_cpu_pool(
        path: str, size: SandboxSize, booting: int = 0, where: str = ""
    ) -> None:
        free = _read_int(path)
        if free is not None:
            free = max(0, free - booting)
        if free is not None and free < size.vcpus:
            raise SandboxCreationError(
                f"The node's Nitro Enclaves CPU pool{where} has {free} free "
                f"vCPUs, fewer than the {size.vcpus} the sandbox needs without "
                "CPU overcommit. Set RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT=1 "
                "to share the parent's vCPUs instead"
            )

    @staticmethod
    def _per_node(pool: str, nodes: Dict[int, int]) -> Dict[int, Optional[int]]:
        """A pool's ``free`` value for each NUMA node, or {} if none reports one.

        A node without a value has none of the pool when others report one.
        """
        free = {
            node: _read_int(os.path.join(_SYSFS, pool, f"node{node}", "free"))
            for node in nodes
        }
        if all(value is None for value in free.values()):
            return {}
        return {node: value or 0 for node, value in free.items()}

    @classmethod
    def _choose_numa_node(
        cls,
        size: SandboxSize,
        settings: NitroSettings,
        needed_mib: int,
        nodes: Dict[int, int],
        records: List[Dict[str, Any]],
    ) -> int:
        """The NUMA node to place a sandbox on, from those it fits on."""
        on_node: Dict[int, int] = {node: 0 for node in nodes}
        for record in records:
            node = record.get("numa_node", 0)
            if node in on_node:
                on_node[node] += 1
        free_memory = {
            node: free - (cls._booting(records, "pool_mib", node) << 20)
            for node, free in cls._per_node("mem_pool", nodes).items()
        }
        if not free_memory:
            # The driver reports no pool per node: check the instance's.
            free_bytes = _read_int(os.path.join(_SYSFS, "mem_pool", "free"))
            if free_bytes is not None:
                free_bytes -= cls._booting(records, "pool_mib") << 20
            if free_bytes is not None and free_bytes < needed_mib << 20:
                raise SandboxCreationError(
                    f"The node's Nitro Enclaves memory pool has "
                    f"{max(0, free_bytes) >> 20} MiB free, less than the "
                    f"{needed_mib} MiB the sandbox needs. Reserve a larger pool "
                    "with the nitro_enclaves.mempool= kernel parameter"
                )
        free_cpus = {
            node: free - cls._booting(records, "pool_vcpus", node)
            for node, free in (
                {} if settings.cpu_overcommit else cls._per_node("cpu_pool", nodes)
            ).items()
        }
        if not settings.cpu_overcommit and not free_cpus:
            cls._check_cpu_pool(
                os.path.join(_SYSFS, "cpu_pool", "free"),
                size,
                cls._booting(records, "pool_vcpus"),
            )
        fits: List[Tuple[int, int, int]] = []
        reasons = []
        for node, node_vcpus in nodes.items():
            if settings.cpu_overcommit and size.vcpus > node_vcpus:
                reasons.append(f"node {node} has {node_vcpus} vCPUs")
                continue
            if free_cpus and free_cpus[node] < size.vcpus:
                reasons.append(f"node {node} has {free_cpus[node]} free pool vCPUs")
                continue
            free_bytes = free_memory.get(node)
            if free_bytes is not None and free_bytes < needed_mib << 20:
                reasons.append(
                    f"node {node} has {max(0, free_bytes) >> 20} MiB of pool free"
                )
                continue
            fits.append((on_node[node], -(free_bytes or 0), node))
        if not fits:
            raise SandboxCreationError(
                f"No NUMA node of this instance fits a Nitro Sandbox with "
                f"{size.vcpus} vCPUs and {needed_mib} MiB of memory pool: "
                + "; ".join(reasons)
                + ". A sandbox runs on one node: reserve pool memory on each "
                "node with nitro_enclaves.mempool=<size>@<node>, or make the "
                "sandbox smaller"
            )
        return min(fits)[2]

    @staticmethod
    def _own(
        root_dir: str,
        config: SandboxConfig,
        size: SandboxSize,
        lease: Optional[nitro_network.Lease],
        numa_node: Optional[int] = None,
        pool_mib: int = 0,
        pool_vcpus: int = 0,
        extra: Optional[Dict[str, Any]] = None,
    ) -> IO[str]:
        """Lock a new sandbox's owner file for this backend and return it open.

        Locked before it takes its name, so that no reclaim takes a sandbox
        being created. Records what the sandbox takes from the node, for
        concurrent creates to count while it boots, and ``extra``: its uid
        index, and the Firecracker directory and cgroup that a reclaim
        removes.
        """
        path = os.path.join(root_dir, _OWNER_FILE)
        owner_file = open(f"{path}.tmp", "x", encoding="utf-8")
        try:
            fcntl.flock(owner_file, fcntl.LOCK_EX)
            record: Dict[str, Any] = {
                "pid": os.getpid(),
                "image": config.image,
                "vcpus": size.vcpus,
                "pool_mib": pool_mib,
                "pool_vcpus": pool_vcpus,
            }
            if numa_node is not None:
                record["numa_node"] = numa_node
            record.update(extra or {})
            if lease is not None:
                record.update(
                    net_index=lease.index,
                    tap=lease.tap,
                    gateway=lease.gateway,
                    address=lease.address,
                )
            json.dump(record, owner_file)
            owner_file.flush()
            os.rename(f"{path}.tmp", path)
        except BaseException:
            owner_file.close()
            raise
        return owner_file

    @staticmethod
    def _lease_from(record: Dict[str, Any]) -> Optional[nitro_network.Lease]:
        try:
            return nitro_network.Lease(
                index=int(record["net_index"]),
                tap=nitro_network.tap_name(
                    str(record["tap"])[len(nitro_network.TAP_PREFIX) :]
                ),
                gateway=str(record["gateway"]),
                address=str(record["address"]),
            )
        except (KeyError, TypeError, ValueError):
            return None

    def _teardown(self, sandbox_id: str, state: Dict[str, Any]) -> None:
        """Delete whatever of a sandbox ``state`` records, in reverse order."""
        root_dir = state["root_dir"]
        proc: Optional[subprocess.Popen] = state.get("proc")
        firecracker_left = False
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                # It still holds a slot and pool memory: keep its pid file
                # and owner record, so that a reclaim kills it later.
                firecracker_left = True
                logger.warning(
                    "Firecracker of sandbox %s didn't exit; a later reclaim retries",
                    sandbox_id,
                )
        try:
            network_left = False
            lease = state.get("lease")
            if lease is not None:
                try:
                    nitro_network.remove(lease)
                except Exception:
                    # The owner record keeps the lease for a reclaim to retry.
                    network_left = True
                    logger.exception(
                        "Failed to remove the network of sandbox %s", sandbox_id
                    )
            if not firecracker_left:
                try:
                    _remove_cgroup(state.get("cgroup"))
                except OSError:
                    logger.exception(
                        "Failed to remove the cgroup of sandbox %s", sandbox_id
                    )
                _remove_vm_dir(state.get("vm_dir"))
            if os.path.isdir(root_dir) and not firecracker_left:
                for entry in os.listdir(root_dir):
                    if entry != _OWNER_FILE:
                        path = os.path.join(root_dir, entry)
                        if os.path.isdir(path) and not os.path.islink(path):
                            shutil.rmtree(path, ignore_errors=True)
                        else:
                            try:
                                os.unlink(path)
                            except OSError:
                                pass
            if state.get("image_pinned") and not firecracker_left:
                self._image_manager.release_image(state["config"].image, sandbox_id)
            if not network_left and not firecracker_left:
                shutil.rmtree(root_dir, ignore_errors=True)
        finally:
            # Last, so that no other backend reclaims the sandbox meanwhile,
            # and always, so that one can reclaim what an error here left.
            if state.get("owner_file") is not None:
                state["owner_file"].close()

    def _maybe_reclaim(self) -> None:
        """Reclaim, in the background and at most once a minute per process,
        what sandboxes whose owner died left on the node."""
        global _last_reclaim
        with _reclaim_lock:
            now = time.monotonic()
            if now - _last_reclaim < _RECLAIM_INTERVAL_SECONDS:
                return
            _last_reclaim = now
        threading.Thread(
            target=self._reclaim_in_background,
            name="nitro-sandboxes-reclaim",
            daemon=True,
        ).start()

    def _reclaim_in_background(self) -> None:
        try:
            self.reclaim_unowned()
        except Exception:
            logger.exception("Failed to reclaim Nitro Sandboxes whose owner is gone")

    def reclaim_unowned(self) -> List[str]:
        """Delete the Nitro Sandboxes on this node whose owner process died.

        Returns:
            The IDs of the sandboxes deleted.
        """
        reclaimed = []
        for root_dir, sandbox_id in self._sandbox_dirs():
            try:
                if self._reclaim_if_unowned(root_dir, sandbox_id):
                    reclaimed.append(sandbox_id)
            except Exception:
                logger.exception("Failed to reclaim Nitro Sandbox %s", sandbox_id)
        if reclaimed:
            logger.info("Reclaimed Nitro Sandboxes whose owner is gone: %s", reclaimed)
        self._remove_stray_namespaces()
        return reclaimed

    @classmethod
    def _remove_stray_namespaces(cls) -> None:
        """Delete the network namespaces and veths of sandboxes that are gone.

        A sandbox's namespace and veth are named for its ID, and its
        directory holds the records of both: a create makes the directory
        first, and a delete or reclaim removes them before it. Those whose
        directory is gone, as when someone removed it, are left over. Listed
        before the directories, so that a create's are never among them.
        """
        try:
            found = nitro_network.namespace_suffixes()
            if not found:
                return
            known = set()
            for _, sandbox_id in cls._sandbox_dirs():
                match = _SANDBOX_NAME.fullmatch(sandbox_id)
                if match:
                    known.add(match.group(1))
            for suffix in sorted(found - known):
                try:
                    nitro_network.remove_namespace(suffix)
                except nitro_network.NetworkError:
                    logger.exception(
                        "Failed to remove the network namespace and veth of "
                        "Nitro Sandbox ray-sandbox-%s, whose directory is gone",
                        suffix,
                    )
                else:
                    logger.info(
                        "Removed the network namespace and veth of Nitro Sandbox "
                        "ray-sandbox-%s, whose directory is gone",
                        suffix,
                    )
        except Exception:
            logger.exception("Failed to look for stray Nitro Sandbox namespaces")

    def _reclaim_if_unowned(self, root_dir: str, sandbox_id: str) -> bool:
        try:
            owner_file = open(os.path.join(root_dir, _OWNER_FILE), encoding="utf-8")
        except FileNotFoundError:
            try:
                age = time.time() - os.lstat(root_dir).st_mtime
            except OSError:
                return False
            if age < _ORPHAN_DIR_SECONDS:
                return False  # Being created.
            shutil.rmtree(root_dir, ignore_errors=True)
            return True
        except OSError:
            return False
        with owner_file:
            try:
                fcntl.flock(owner_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return False  # Its owner lives.
            if os.fstat(owner_file.fileno()).st_nlink == 0:
                return False  # Deleted since it was opened.
            try:
                record = json.load(owner_file)
            except ValueError:
                record = None
            if not isinstance(record, dict):
                record = {}
            recorded = _recorded_firecracker(root_dir)
            gone = recorded is None or _kill_firecracker(*recorded)
            if not gone:
                # The VM still holds its slot, its address, and its image:
                # keep its record, so that the next reclaim tries again.
                return False
            _remove_cgroup(record.get("cgroup"))
            _remove_vm_dir(record.get("vm_dir"))
            lease = self._lease_from(record)
            if lease is not None:
                nitro_network.remove(lease)
            if isinstance(record.get("image"), str):
                self._image_manager.release_image(record["image"], sandbox_id)
            # The owner file goes last, so a pass cut short leaves the rest
            # to a later one.
            for entry in os.listdir(root_dir):
                if entry != _OWNER_FILE:
                    path = os.path.join(root_dir, entry)
                    try:
                        os.unlink(path)
                    except IsADirectoryError:
                        shutil.rmtree(path, ignore_errors=True)
                    except OSError:
                        pass
            shutil.rmtree(root_dir, ignore_errors=True)
        return True

    # -- operations on a sandbox ------------------------------------------------

    def _get(self, sandbox_id: str) -> Dict[str, Any]:
        meta = self._sandboxes.get(sandbox_id)
        if meta is None:
            raise SandboxNotFoundError(f"Sandbox ID '{sandbox_id}' not found.")
        reason = self.get_termination_reason(sandbox_id)
        if reason is not None:
            raise SandboxError(reason)
        return meta

    def delete_sandbox(self, sandbox_id: str) -> None:
        """Stop the sandbox's VM and delete everything it had on the node."""
        meta = self._sandboxes.pop(sandbox_id, None)
        if meta is not None:
            self._teardown(sandbox_id, meta)

    def exec_command(
        self,
        sandbox_id: str,
        command: Union[str, List[str]],
        timeout: Optional[float] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        shell: Optional[str] = None,
        user: Optional[str] = None,
        combine_output: bool = False,
    ) -> ExecResult:
        """Run a command in the sandbox through its guest agent."""
        meta = self._get(sandbox_id)
        config: SandboxConfig = meta["config"]
        if isinstance(command, list):
            argv = list(command)
        else:
            argv = [shell or config.shell, "-c", command]
        exec_env = dict(meta["env"])
        exec_env.update(env or {})
        message = {
            "op": "exec",
            "argv": argv,
            "env": exec_env,
            "cwd": cwd or meta["cwd"],
            "user": user,
            "timeout": timeout,
            "combine_output": combine_output,
        }
        start = time.monotonic()
        try:
            reply, output = meta["client"].request(
                message,
                timeout=reply_timeout(timeout),
                max_payload_bytes=_MAX_REPLY_BYTES,
            )
        except AgentError as err:
            raise SandboxExecError(f"Nitro Sandbox exec failed: {err}") from err
        except (AgentUnavailable, TimeoutError) as err:
            self._raise_if_stopped(sandbox_id)
            raise SandboxExecError(f"Nitro Sandbox exec failed: {err}") from err
        if reply.get("timed_out"):
            raise SandboxTimeoutError(
                f"Nitro Sandbox exec command timed out after {timeout} seconds."
            )
        # The guest isn't trusted: check what it reports before using it.
        stdout_size = reply.get("stdout_size") or 0
        exit_code = reply.get("exit_code", -1)
        duration = reply.get("duration") or time.monotonic() - start
        if (
            type(stdout_size) is not int
            or not 0 <= stdout_size <= len(output)
            or type(exit_code) is not int
            or not isinstance(duration, (int, float))
        ):
            raise SandboxExecError(
                f"Nitro Sandbox {sandbox_id} sent a malformed exec reply"
            )
        stdout, stderr = output[:stdout_size], output[stdout_size:]
        return ExecResult(
            exit_code=exit_code,
            stdout="" if combine_output else stdout.decode("utf-8", errors="replace"),
            stderr="" if combine_output else stderr.decode("utf-8", errors="replace"),
            duration_seconds=float(duration),
            output=stdout if combine_output else None,
        )

    def write_file(
        self,
        sandbox_id: str,
        path: str,
        content: Union[str, bytes],
        append: bool = False,
    ) -> None:
        """Write a file in the sandbox, creating missing parent directories.

        An existing file keeps its mode and owner, and a symbolic link is
        followed, as on gVisor. The path must name a regular file or
        nothing: the sandbox isn't trusted, so a FIFO or a device there is
        refused rather than left to block the call.
        """
        meta = self._get(sandbox_id)
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        try:
            meta["client"].request(
                {
                    "op": "write_file",
                    "path": path,
                    "append": append,
                    "timeout": _FILE_TIMEOUT_SECONDS,
                },
                data,
                timeout=reply_timeout(_FILE_TIMEOUT_SECONDS),
                max_payload_bytes=0,
            )
        except (AgentError, AgentUnavailable, TimeoutError) as err:
            self._raise_if_stopped(sandbox_id)
            raise SandboxError(f"Failed to write file '{path}': {err}") from err

    def read_file(self, sandbox_id: str, path: str) -> bytes:
        """Read a regular file in the sandbox; FIFOs and devices are refused."""
        meta = self._get(sandbox_id)
        try:
            _, content = meta["client"].request(
                {"op": "read_file", "path": path, "timeout": _FILE_TIMEOUT_SECONDS},
                timeout=reply_timeout(_FILE_TIMEOUT_SECONDS),
                max_payload_bytes=_MAX_REPLY_BYTES,
            )
        except (AgentError, AgentUnavailable, TimeoutError) as err:
            self._raise_if_stopped(sandbox_id)
            raise SandboxError(
                f"File not found or read error '{path}' inside sandbox "
                f"'{sandbox_id}': {err}"
            ) from err
        return content

    def _raise_if_stopped(self, sandbox_id: str) -> None:
        reason = self.get_termination_reason(sandbox_id)
        if reason is not None:
            raise SandboxError(reason)

    def get_status(self, sandbox_id: str) -> SandboxStatus:
        """RUNNING while the sandbox's VM runs; TERMINATED otherwise."""
        meta = self._sandboxes.get(sandbox_id)
        if meta is None or meta["proc"].poll() is not None:
            return SandboxStatus.TERMINATED
        return SandboxStatus.RUNNING

    def get_termination_reason(self, sandbox_id: str) -> Optional[str]:
        """Why a tracked sandbox's VM stopped, or None while it runs."""
        meta = self._sandboxes.get(sandbox_id)
        if meta is None:
            return None
        status = meta["proc"].poll()
        if status is None:
            return None
        reason = f"The Nitro Sandbox stopped: Firecracker exited with status {status}"
        tail = _log_tail(meta["root_dir"], lines=5)
        return f"{reason}. Its log ends:\n{tail}" if tail else reason

    def get_config(self, sandbox_id: str) -> SandboxConfig:
        """Return the configuration of a tracked sandbox."""
        meta = self._sandboxes.get(sandbox_id)
        if meta is None:
            raise SandboxNotFoundError(f"Sandbox ID '{sandbox_id}' not found.")
        return meta["config"]

    def set_egress_allowlist(self, sandbox_id: str, cidrs: List[str]) -> None:
        """Replace the egress allowlist of a running network="public" sandbox.

        One nftables transaction on the parent replaces the sandbox's rules,
        with the denylist read again. Flows the new list no longer permits
        stall from their next packet on.

        Args:
            sandbox_id: Unique string identifier of the sandbox.
            cidrs: The new allowlist, as ``SandboxConfig.cidr_allowlist``.

        Raises:
            SandboxNotFoundError: If the sandbox is unknown.
            SandboxError: If the sandbox isn't network="public", or the rules
                couldn't be installed.
            ValueError: If an entry is not an IP address or network.
        """
        meta = self._get(sandbox_id)
        if meta.get("egress_allowlist") is None:
            raise SandboxError(
                f"Sandbox '{sandbox_id}' has no egress allowlist: only "
                "network='public' sandboxes have one."
            )
        normalized = normalize_cidr_allowlist(cidrs)
        # Under the node lock, so that no check reads the sandbox's record
        # while its rules and the record change.
        with meta["egress_lock"], self._node_lock():
            try:
                # This sandbox runs, so the check always applies.
                shared, namespaced = self._public_sandboxes_running()
                if not shared + namespaced:
                    if meta.get("netns"):
                        namespaced = 1
                    else:
                        shared = 1
                nitro_network.check_table(shared, namespaced)
                installed, _, uid_ranges, unrecorded = self._expected_rules()
                nitro_network.check_rules(
                    installed,
                    uid_ranges,
                    sandboxes=f"{shared + namespaced} network='public' Nitro "
                    "Sandboxes run on this node",
                    unrecorded=unrecorded,
                )
            except nitro_network.NetworkError as err:
                message = self._fail_closed(err)
                raise SandboxError(
                    f"Failed to update the egress allowlist of sandbox "
                    f"'{sandbox_id}': {message}"
                ) from err
            record = os.path.join(meta["root_dir"], _NETWORK_RECORD_FILE)
            if meta.get("netns"):
                ours = nitro_network.read_record(record, meta["lease"])
                if ours is not None:
                    self._check_namespace(nitro_network.netns_path(meta["lease"]), ours)
            try:
                nitro_network.update(
                    meta["lease"],
                    normalized,
                    meta["resolvers"] or [],
                    meta["max_connections"],
                    netns=bool(meta.get("netns")),
                    record=record,
                )
            except nitro_network.NetworkError as err:
                raise SandboxError(
                    f"Failed to update the egress allowlist of sandbox "
                    f"'{sandbox_id}': {err}"
                ) from err
            meta["egress_allowlist"] = normalized

    # -- what the platform doesn't support ---------------------------------------

    def checkpoint_sandbox(
        self, sandbox_id: str, *args: Any, **kwargs: Any
    ) -> Dict[str, Any]:
        raise NotImplementedError("Nitro Sandboxes don't support snapshot and restore")

    def restore_sandbox(self, checkpoint_path: str, *args: Any, **kwargs: Any) -> str:
        raise NotImplementedError("Nitro Sandboxes don't support snapshot and restore")

    def pause_sandbox(
        self, sandbox_id: str, timeout_seconds: Optional[float] = None
    ) -> None:
        raise NotImplementedError("Nitro Sandboxes don't support pause and resume")

    def resume_sandbox(
        self, sandbox_id: str, timeout_seconds: Optional[float] = None
    ) -> None:
        raise NotImplementedError("Nitro Sandboxes don't support pause and resume")
