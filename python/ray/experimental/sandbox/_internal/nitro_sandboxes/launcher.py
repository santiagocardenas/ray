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
2. ``cgroup``: joins that cgroup v2 directory, which the backend made.
3. ``rlimits``: sets each named limit, soft and hard.
4. ``cwd``: changes to that directory, while still root.
5. Sets no_new_privs, so that nothing the program runs gains privileges.
6. ``gid``, ``groups``, ``uid``: drops to them, which drops every
   capability.
7. Execs ``path`` with ``argv`` and exactly the environment ``env``.

If a step fails, it writes one line to stderr, which is the sandbox's log,
and exits with status 126.
"""

import ctypes
import json
import os
import resource
import signal
import sys

_PR_SET_NO_NEW_PRIVS = 38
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
    for name, value in (spec.get("rlimits") or {}).items():
        resource.setrlimit(_RLIMITS[name], (int(value), int(value)))
    os.chdir(spec["cwd"])
    _no_new_privs()
    gid = spec.get("gid")
    if gid is not None:
        os.setgroups([int(g) for g in spec.get("groups") or ()])
        os.setresgid(int(gid), int(gid), int(gid))
    uid = spec.get("uid")
    if uid is not None:
        os.setresuid(int(uid), int(uid), int(uid))
    os.execve(spec["path"], list(spec["argv"]), dict(spec["env"]))


def main(argv: list) -> int:
    try:
        run(json.loads(argv[1]))
    except Exception as err:  # Reported in the sandbox's log.
        print(f"ray-nitro-sandboxes launcher: {err}", file=sys.stderr, flush=True)
    return 126


if __name__ == "__main__":
    sys.exit(main(sys.argv))
