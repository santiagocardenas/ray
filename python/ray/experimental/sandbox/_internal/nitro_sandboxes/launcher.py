"""Starts a Nitro Sandbox's Firecracker, or the jailer that starts it.

The backend runs this file as root with its own interpreter, ``python -I -S
launcher.py SPEC``, so it imports only the standard library. ``SPEC`` is a
JSON object; this applies it in order and then replaces itself with the
program, so the program keeps this process's pid and process group:

1. Closes every file but the standard streams, and ignores SIGINT and
   SIGQUIT, so that a driver's Ctrl-C doesn't stop the sandbox. Ignored
   signals stay ignored across exec. SIGPIPE and SIGXFSZ, which Python
   ignores, get their defaults back. Firecracker installs its own handler
   for SIGXFSZ, which shuts the VM down, so a sandbox whose Firecracker
   reaches the ``fsize`` limit stops.
2. ``cgroup``: joins that cgroup v2 directory, which the backend made; and
   ``netns``: joins the network namespace at that path, which the backend
   made and which holds the sandbox's TAP device.
3. ``rlimits``: sets each named limit, soft and hard.
4. ``cwd``: changes to that directory, while still root.
5. Sets no_new_privs, so that nothing the program runs gains privileges.
6. Refuses io_uring to the program and everything it starts: a seccomp
   filter returns EPERM for ``io_uring_setup``, ``io_uring_enter``, and
   ``io_uring_register``, and for every x32 call on x86_64, and kills the
   process on a call through another architecture's ABI, such as i386's.
   Firecracker's own filters stack on it. Through
   io_uring, a process can open sockets that Firecracker's filters
   otherwise refuse, and Firecracker needs io_uring only for drives with
   its ``Async`` engine, which the backend doesn't configure.
7. ``gid``, ``groups``, ``uid``: drops to them, which drops every
   capability.
8. ``parent_death_signal``: has the kernel send that signal to the program
   when the thread that started this process ends, and exits if the
   process that started it, ``parent_pid``, has already ended, for which
   the kernel sends none. It comes after step 7, because a change of uid
   clears it; an ``execve`` keeps it. The jailer changes its uid before it
   starts Firecracker, so the backend asks for it only without the jailer.
9. Execs ``path`` with ``argv`` and exactly the environment ``env``.

If a step fails, it writes one line to stderr, which is the sandbox's log,
and exits with status 126.
"""

import ctypes
import json
import os
import resource
import signal
import sys

_PR_SET_PDEATHSIG = 1
_PR_SET_NO_NEW_PRIVS = 38
_CLONE_NEWNET = 0x40000000  # <linux/sched.h>

# The seccomp filter of step 6. The constants come from the kernel's UAPI
# headers: <linux/prctl.h>, <linux/seccomp.h>, <linux/audit.h>,
# <linux/filter.h>, <linux/bpf_common.h>, <asm/unistd_64.h>, and, for
# aarch64, <asm-generic/unistd.h>.
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# io_uring_setup, io_uring_enter, and io_uring_register, on both machines.
_IO_URING_CALLS = (425, 426, 427)
_X32_SYSCALL_BIT = 0x40000000
_RET_KILL_PROCESS = 0x80000000
_RET_ERRNO_EPERM = 0x00050000 | 1  # SECCOMP_RET_ERRNO | EPERM
_RET_ALLOW = 0x7FFF0000
_LD_W_ABS = 0x20  # BPF_LD | BPF_W | BPF_ABS
_JEQ_K = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
_JGE_K = 0x35  # BPF_JMP | BPF_JGE | BPF_K
_RET_K = 0x06  # BPF_RET | BPF_K
_OFFSET_NR = 0  # struct seccomp_data: int nr
_OFFSET_ARCH = 4  # struct seccomp_data: __u32 arch
_RLIMITS = {
    "core": resource.RLIMIT_CORE,
    "fsize": resource.RLIMIT_FSIZE,
    "nofile": resource.RLIMIT_NOFILE,
    "nproc": resource.RLIMIT_NPROC,
}


def _no_new_privs() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"prctl(PR_SET_NO_NEW_PRIVS): {os.strerror(errno)}")


def _join_netns(path: str) -> None:
    """Step 2: join the network namespace at ``path``."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        if hasattr(os, "setns"):  # Python 3.12 and later.
            os.setns(fd, os.CLONE_NEWNET)
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.setns(fd, _CLONE_NEWNET) != 0:
                errno = ctypes.get_errno()
                raise OSError(errno, f"setns({path}): {os.strerror(errno)}")
    finally:
        os.close(fd)


def _set_parent_death_signal(signum: int, parent: int) -> None:
    """Step 8: the kernel sends ``signum`` to this process, and to the
    program it becomes, when the thread that started it ends."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_PDEATHSIG, ctypes.c_ulong(signum), 0, 0, 0) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"prctl(PR_SET_PDEATHSIG): {os.strerror(errno)}")
    # A parent that ended before the call gets this process re-parented,
    # and no signal comes for it.
    if os.getppid() != parent:
        raise OSError(f"the process that started the sandbox, {parent}, has ended")


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


def _io_uring_filter(machine: str) -> list:
    """Step 6's filter for ``machine``, as ``(code, jt, jf, k)`` instructions.

    Raises ``ValueError`` for a machine other than x86_64 and aarch64.
    """
    if machine not in _AUDIT_ARCH:
        raise ValueError(
            f"the io_uring filter supports x86_64 and aarch64, not {machine}"
        )
    prog = [
        (_LD_W_ABS, 0, 0, _OFFSET_ARCH),
        # The filter compares the native ABI's numbers only, so a call
        # through another ABI, such as i386's through int 0x80, kills the
        # process.
        (_JEQ_K, 1, 0, _AUDIT_ARCH[machine]),
        (_RET_K, 0, 0, _RET_KILL_PROCESS),
        (_LD_W_ABS, 0, 0, _OFFSET_NR),
    ]
    if machine == "x86_64":
        # x32 numbers carry this bit, and nothing that the launcher starts
        # uses x32, so every x32 call gets EPERM.
        prog += [(_JGE_K, 0, 1, _X32_SYSCALL_BIT), (_RET_K, 0, 0, _RET_ERRNO_EPERM)]
    count = len(_IO_URING_CALLS)
    for i, nr in enumerate(_IO_URING_CALLS):
        # A match jumps past the remaining checks and the ALLOW, to the EPERM.
        prog.append((_JEQ_K, count - i, 0, nr))
    prog += [(_RET_K, 0, 0, _RET_ALLOW), (_RET_K, 0, 0, _RET_ERRNO_EPERM)]
    return prog


def _refuse_io_uring() -> None:
    """Install step 6's filter, which this process's children inherit.

    The kernel answers each system call with the most restrictive answer of
    the filters that apply, so Firecracker's own filters still refuse what
    they refuse. Needs no_new_privs first.
    """
    prog = _io_uring_filter(os.uname().machine)
    insns = (_SockFilter * len(prog))(*(_SockFilter(*insn) for insn in prog))
    fprog = _SockFprog(len(prog), insns)
    libc = ctypes.CDLL(None, use_errno=True)
    if (
        libc.prctl(
            ctypes.c_int(_PR_SET_SECCOMP),
            ctypes.c_ulong(_SECCOMP_MODE_FILTER),
            ctypes.byref(fprog),
            ctypes.c_ulong(0),
            ctypes.c_ulong(0),
        )
        != 0
    ):
        errno = ctypes.get_errno()
        raise OSError(errno, f"prctl(PR_SET_SECCOMP): {os.strerror(errno)}")


def _close_inherited_files() -> None:
    """Close every file descriptor above 2.

    This lists ``/proc/self/fd``, as ``subprocess`` does for ``close_fds``,
    instead of closing every number up to the open-file limit: that limit can
    be 2**30, and an interpreter built without close_range(2) would make one
    system call per number.
    """
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd > 2:
            try:
                os.close(fd)
            except OSError:  # The directory listing's own descriptor.
                pass


def run(spec: dict) -> None:
    """Apply ``spec`` and exec its program; returns only by raising."""
    # Before the limits change: no file of the backend's reaches the program.
    _close_inherited_files()
    for sig in (signal.SIGINT, signal.SIGQUIT):
        signal.signal(sig, signal.SIG_IGN)
    # Python ignores these; the program gets the defaults.
    for sig in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(sig, signal.SIG_DFL)
    cgroup = spec.get("cgroup")
    if cgroup:
        with open(os.path.join(cgroup, "cgroup.procs"), "w", encoding="ascii") as f:
            f.write(str(os.getpid()))
    netns = spec.get("netns")
    if netns:
        _join_netns(netns)
    for name, value in (spec.get("rlimits") or {}).items():
        resource.setrlimit(_RLIMITS[name], (int(value), int(value)))
    os.chdir(spec["cwd"])
    _no_new_privs()
    _refuse_io_uring()
    gid = spec.get("gid")
    if gid is not None:
        os.setgroups([int(g) for g in spec.get("groups") or ()])
        os.setresgid(int(gid), int(gid), int(gid))
    uid = spec.get("uid")
    if uid is not None:
        os.setresuid(int(uid), int(uid), int(uid))
    signum = spec.get("parent_death_signal")
    if signum is not None:
        _set_parent_death_signal(int(signum), int(spec["parent_pid"]))
    os.execve(spec["path"], list(spec["argv"]), dict(spec["env"]))


def main(argv: list) -> int:
    try:
        run(json.loads(argv[1]))
    except Exception as err:  # Reported in the sandbox's log.
        print(f"ray-nitro-sandboxes launcher: {err}", file=sys.stderr, flush=True)
    return 126


if __name__ == "__main__":
    sys.exit(main(sys.argv))
