"""Tests of the Nitro Sandbox guest agent, its vsock client, the parent's
network rules, and the guest image builder. None needs a Nitro parent: the
agent runs as a local process on a Unix socket, without a chroot."""

import contextlib
import errno
import fcntl
import io
import ipaddress
import json
import os
import pwd
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

import pytest

from ray.experimental.sandbox._internal.nitro_sandboxes import (
    guest_agent,
    guest_image,
    network as nitro_network,
    trust,
)
from ray.experimental.sandbox._internal.nitro_sandboxes.vsock import (
    AgentClient,
    AgentError,
    AgentUnavailable,
    connect,
)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    """Keep the developer's backend settings out of the tests."""
    for name in list(os.environ):
        if name.startswith("RAY_SANDBOX_NITRO_SANDBOXES_") or name in (
            "RAY_SANDBOX_EGRESS_DENY",
            "RAY_SANDBOX_DEFAULT_DNS",
        ):
            monkeypatch.delenv(name)


def _has_passwd_entry(uid: int) -> bool:
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


@pytest.fixture
def sockdir():
    """A short directory for Unix sockets, which take at most 108 bytes.

    pytest's tmp_path can be longer than that, such as under Bazel.
    """
    path = tempfile.mkdtemp(prefix="rng-", dir="/tmp")
    yield path
    shutil.rmtree(path, ignore_errors=True)


@contextlib.contextmanager
def _serve_agent(workdir, sockdir, capabilities=None):
    """A guest agent serving on a Unix socket, initialized, and a client."""
    path = os.path.join(sockdir, "agent.sock")
    proc = subprocess.Popen(
        [sys.executable, "-I", guest_agent.__file__, f"unix:{path}"]
    )
    client = AgentClient(path, handshake=False)
    try:
        client.wait_until_ready(time.monotonic() + 30)
        client.request(
            {"op": "init", "workdir": str(workdir), "capabilities": capabilities}
        )
        yield client
    finally:
        proc.kill()
        proc.wait()


@pytest.fixture
def agent(tmp_path, sockdir):
    """A guest agent serving on a Unix socket, and a client for it."""
    with _serve_agent(tmp_path, sockdir) as client:
        yield client, tmp_path


def _exec(client, argv, **kwargs):
    reply, output = client.request({"op": "exec", "argv": argv, **kwargs}, timeout=60)
    size = reply["stdout_size"]
    return reply, output[:size], output[size:]


def test_ping_reports_the_protocol_version(agent):
    client, _ = agent
    reply, _ = client.request({"op": "ping"})
    assert reply["version"] == guest_agent.PROTOCOL_VERSION


def test_exec_returns_output_status_and_runs_in_the_workdir(agent):
    client, workdir = agent
    reply, out, err = _exec(
        client,
        ["/bin/sh", "-c", 'echo "$GREETING"; pwd; echo oops >&2; exit 3'],
        env={"GREETING": "hello"},
    )
    assert reply["exit_code"] == 3
    assert not reply["timed_out"]
    assert out.decode().splitlines() == ["hello", str(workdir)]
    assert err == b"oops\n"


def test_exec_gets_a_default_path_and_home(agent):
    client, _ = agent
    _, out, _ = _exec(client, ["sh", "-c", 'echo "$PATH"; echo "$HOME"'])
    path, home = out.decode().splitlines()
    assert path == guest_agent.DEFAULT_PATH
    assert home


def test_exec_combines_output_in_write_order(agent):
    client, _ = agent
    reply, output = client.request(
        {
            "op": "exec",
            "argv": ["/bin/sh", "-c", "echo a; echo b >&2; echo c"],
            "combine_output": True,
        }
    )
    assert output == b"a\nb\nc\n"
    assert reply["stderr_size"] == 0


def test_exec_of_a_missing_command_exits_127(agent):
    client, _ = agent
    reply, _, err = _exec(client, ["no-such-command-anywhere"])
    assert reply["exit_code"] == 127
    assert b"command not found" in err


def test_exec_timeout_kills_the_command_and_its_children(agent, tmp_path):
    client, _ = agent
    marker = tmp_path / "survived"
    start = time.monotonic()
    reply, out, _ = _exec(
        client,
        [
            "/bin/sh",
            "-c",
            f"(sleep 3; touch {marker}) & echo started; sleep 30",
        ],
        timeout=1,
    )
    assert reply["timed_out"]
    assert out == b"started\n"
    assert time.monotonic() - start < 10
    time.sleep(3.5)
    assert not marker.exists()


def test_exec_timeout_holds_after_the_command_closes_its_output(agent):
    """A command that closes stdout and stderr and keeps running still
    times out: the deadline covers the wait for it to exit, not only the
    reads."""
    client, _ = agent
    start = time.monotonic()
    reply, out, err = _exec(
        client,
        ["/bin/sh", "-c", "echo started; exec >/dev/null 2>&1; sleep 30"],
        timeout=1,
    )
    assert reply["timed_out"]
    assert out == b"started\n"
    assert time.monotonic() - start < 10


def test_a_timeout_holds_when_the_command_stops_reading_its_input():
    """More input than a pipe holds, to a command that never reads it, still
    times out: the agent never blocks on the write."""
    proc = subprocess.Popen(
        ["sleep", "30"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        start = time.monotonic()
        _, _, timed_out = guest_agent._communicate(proc, b"x" * (1 << 20), 1.0)
        assert timed_out
        assert time.monotonic() - start < 5
    finally:
        proc.kill()
        guest_agent._close_pipes(proc)
        proc.wait()


def test_file_calls_with_absolute_paths_work_without_the_workdir(tmp_path, sockdir):
    workdir = tmp_path / "workdir"
    with _serve_agent(workdir, sockdir) as client:
        workdir.rmdir()  # As sandbox code can.
        target = tmp_path / "f.txt"
        client.request({"op": "write_file", "path": str(target)}, b"data")
        assert target.read_bytes() == b"data"
        with pytest.raises(AgentError, match="cannot change directory"):
            client.request({"op": "write_file", "path": "relative.txt"}, b"x")


def test_init_writes_replace_a_named_pipe(tmp_path):
    fifo = tmp_path / "hosts"
    os.mkfifo(fifo)
    guest_agent._replace_file(str(fifo), "127.0.0.1 localhost\n")
    assert fifo.read_text() == "127.0.0.1 localhost\n"
    assert stat.S_ISREG(os.lstat(fifo).st_mode)


def test_write_and_read_files(agent):
    client, workdir = agent
    data = bytes(range(256)) * 1000
    client.request({"op": "write_file", "path": "a/b/c.bin"}, data)
    assert (workdir / "a" / "b" / "c.bin").read_bytes() == data
    client.request({"op": "write_file", "path": "a/b/c.bin", "append": True}, b"tail")
    _, content = client.request({"op": "read_file", "path": "a/b/c.bin"})
    assert content == data + b"tail"
    client.request({"op": "write_file", "path": "empty"}, b"")
    assert (workdir / "empty").read_bytes() == b""


def test_write_keeps_an_existing_files_mode(agent):
    client, workdir = agent
    target = workdir / "script.sh"
    target.write_text("old")
    target.chmod(0o750)
    client.request({"op": "write_file", "path": "script.sh"}, b"new")
    assert target.read_text() == "new"
    assert target.stat().st_mode & 0o777 == 0o750


def test_read_of_a_missing_file_fails(agent):
    client, _ = agent
    with pytest.raises(AgentError):
        client.request({"op": "read_file", "path": "/no/such/file"})


def test_file_calls_refuse_fifos_and_devices_without_blocking(agent):
    # Code in the sandbox could leave a FIFO where the host reads or writes.
    client, workdir = agent
    os.mkfifo(workdir / "pipe")
    start = time.monotonic()
    with pytest.raises(AgentError, match="Not a regular file"):
        client.request({"op": "read_file", "path": "pipe"}, timeout=30)
    # No reader: opening for writing fails at once instead of waiting.
    with pytest.raises(AgentError, match="cannot write"):
        client.request({"op": "write_file", "path": "pipe"}, b"x", timeout=30)
    reader = os.open(workdir / "pipe", os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(AgentError, match="Not a regular file"):
            client.request({"op": "write_file", "path": "pipe"}, b"x", timeout=30)
        assert os.read(reader, 10) == b""
    finally:
        os.close(reader)
    with pytest.raises(AgentError, match="Not a regular file"):
        client.request({"op": "read_file", "path": "/dev/zero"}, timeout=30)
    with pytest.raises(AgentError, match="Is a directory"):
        client.request({"op": "read_file", "path": "."}, timeout=30)
    assert time.monotonic() - start < 20


def test_write_truncates_only_a_regular_file(agent):
    client, workdir = agent
    (workdir / "data").write_bytes(b"0123456789")
    client.request({"op": "write_file", "path": "data"}, b"ab")
    assert (workdir / "data").read_bytes() == b"ab"


def _serve_raw(sockdir, reply):
    """A Unix socket server that answers one request with ``reply``, a
    generator of byte strings and delays."""
    path = os.path.join(sockdir, "raw.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def run():
        conn, _ = server.accept()
        with conn:
            try:
                guest_agent.recv_message(conn)
                for part in reply:
                    if isinstance(part, bytes):
                        conn.sendall(part)
                    else:
                        time.sleep(part)
            except OSError:
                pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return path, server


def test_request_timeout_is_a_deadline(sockdir):
    # A guest that trickles its reply can't stretch the wait past the timeout.
    def trickle():
        yield struct.pack(">I", 1000)
        for _ in range(100):
            yield b" "
            yield 0.2

    path, server = _serve_raw(sockdir, trickle())
    try:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            AgentClient(path, handshake=False).request({"op": "ping"}, timeout=1)
        assert time.monotonic() - start < 5
    finally:
        server.close()


@pytest.mark.parametrize(
    "header",
    # Nesting under the 64 KiB header cap, and a header over it.
    [b"[" * 50000, b'{"ok": true, "pad": "' + b"x" * (128 << 10) + b'"}'],
    ids=["nested", "large"],
)
def test_malformed_replies_are_refused(sockdir, header):
    path, server = _serve_raw(sockdir, iter([struct.pack(">I", len(header)), header]))
    try:
        with pytest.raises(AgentUnavailable):
            AgentClient(path, handshake=False).request({"op": "ping"}, timeout=10)
    finally:
        server.close()


def test_unknown_operations_and_a_second_init_fail(agent):
    client, workdir = agent
    with pytest.raises(AgentError, match="unknown operation"):
        client.request({"op": "format_disk"})
    with pytest.raises(AgentError, match="already initialized"):
        client.request({"op": "init", "workdir": str(workdir)})
    with pytest.raises(AgentError, match="argv"):
        client.request({"op": "exec", "argv": []})


def test_reply_payload_limit(agent):
    client, _ = agent
    limited = AgentClient(client.uds_path, handshake=False, max_payload_bytes=10)
    with pytest.raises(AgentError, match="more than the 10"):
        limited.request(
            {"op": "exec", "argv": ["/bin/sh", "-c", "head -c 100 /dev/zero"]}
        )
    # A limit for one request lowers the client's, and never raises it.
    message = {"op": "exec", "argv": ["/bin/sh", "-c", "head -c 5 /dev/zero"]}
    with pytest.raises(AgentError, match="more than the 0"):
        limited.request(message, max_payload_bytes=0)
    assert limited.request(message)[1] == b"\0" * 5  # Within the client's limit.
    assert limited.request(message, max_payload_bytes=1000)[1] == b"\0" * 5
    with pytest.raises(AgentError, match="more than the 10"):
        limited.request(
            {"op": "exec", "argv": ["/bin/sh", "-c", "head -c 100 /dev/zero"]},
            max_payload_bytes=1000,
        )


def test_the_agent_keeps_each_output_to_its_limit(agent):
    client, _ = agent
    # Far more than a pipe holds: the agent reads and drops the rest.
    big = "head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2"
    reply, out, err = _exec(client, ["/bin/sh", "-c", big], max_output_bytes=10)
    assert (reply["exit_code"], out, err) == (0, b"\0" * 11, b"\0" * 11)
    reply, out, err = _exec(
        client, ["/bin/sh", "-c", big], max_output_bytes=10, combine_output=True
    )
    assert (reply["exit_code"], out, err) == (0, b"\0" * 11, b"")
    reply, out, err = _exec(
        client, ["/bin/sh", "-c", "echo ab; echo c >&2"], max_output_bytes=3
    )
    assert (out, err) == (b"ab\n", b"c\n")
    # A command that's killed at its timeout keeps to the limit too.
    reply, out, _ = _exec(
        client,
        ["/bin/sh", "-c", "head -c 3000000 /dev/zero; sleep 30"],
        max_output_bytes=10,
        timeout=1,
    )
    assert reply["timed_out"] and out == b"\0" * 11


def test_a_read_stops_one_byte_past_its_limit(agent):
    client, workdir = agent
    (workdir / "f").write_bytes(b"x" * 100)
    for max_bytes, expected in ((None, 100), (100, 100), (10, 11), (0, 1)):
        _, content = client.request(
            {"op": "read_file", "path": "f", "max_bytes": max_bytes}
        )
        assert content == b"x" * expected


@pytest.mark.parametrize("value", [-1, "1", True, 1.5])
def test_byte_limits_must_be_nonnegative_integers(agent, value):
    client, _ = agent
    with pytest.raises(AgentError, match="nonnegative integer"):
        client.request({"op": "exec", "argv": ["true"], "max_output_bytes": value})
    with pytest.raises(AgentError, match="nonnegative integer"):
        client.request({"op": "read_file", "path": "f", "max_bytes": value})


def test_init_without_capabilities_keeps_the_default(tmp_path):
    for caps in ({}, {"capabilities": None}):
        agent = guest_agent.Agent(root=str(tmp_path), cgroup_parent=None, guest=False)
        agent._op_init({"op": "init", "workdir": "/", **caps}, b"")
        assert agent.capabilities == list(guest_agent.DEFAULT_CAPABILITIES)


def test_init_refuses_unknown_capabilities(tmp_path):
    agent = guest_agent.Agent(root=str(tmp_path), cgroup_parent=None, guest=False)
    message = {"op": "init", "workdir": "/", "capabilities": ["cap_kill", "CAP_NOPE"]}
    with pytest.raises(ValueError, match="CAP_NOPE"):
        agent._op_init(message, b"")
    # Nothing was set up, so a corrected init still works.
    agent._op_init({"op": "init", "workdir": "/", "capabilities": ["cap_kill"]}, b"")
    assert agent.capabilities == ["CAP_KILL"]


def _capability_mask(names):
    return sum(1 << guest_agent.CAPABILITIES[name] for name in names)


def _capabilities(output):
    return {
        key: int(value, 16)
        for key, value in (line.split(":\t") for line in output.splitlines())
    }


@pytest.mark.skipif(os.geteuid() != 0, reason="the agent drops capabilities as root")
def test_commands_get_only_the_default_capabilities(agent):
    client, _ = agent
    _, out, _ = _exec(
        client, ["sh", "-c", "grep -E '^Cap(Inh|Eff|Bnd|Amb):' /proc/self/status"]
    )
    expected = _capability_mask(guest_agent.DEFAULT_CAPABILITIES)
    # The launcher empties the inheritable set, and with it the ambient set.
    assert _capabilities(out.decode()) == {
        "CapInh": 0,
        "CapEff": expected,
        "CapBnd": expected,
        "CapAmb": 0,
    }


@pytest.mark.skipif(os.geteuid() != 0, reason="the agent drops capabilities as root")
@pytest.mark.parametrize("names", [["CAP_CHOWN"], []])
def test_commands_get_exactly_the_configured_capabilities(names, sockdir):
    status = ["sh", "-c", "grep -E '^Cap(Inh|Eff|Bnd|Amb):' /proc/self/status"]
    # uid 1234 can't enter tmp_path, which pytest creates with mode 0700.
    with _serve_agent("/", sockdir, capabilities=names) as client:
        _, as_root, _ = _exec(client, status)
        _, as_user, _ = _exec(client, status, user="1234")
    expected = _capability_mask(names)
    assert _capabilities(as_root.decode()) == {
        "CapInh": 0,
        "CapEff": expected,
        "CapBnd": expected,
        "CapAmb": 0,
    }
    # Another user keeps the bounding set but has no effective capabilities.
    assert _capabilities(as_user.decode()) == {
        "CapInh": 0,
        "CapEff": 0,
        "CapBnd": expected,
        "CapAmb": 0,
    }


def _skip_unless_pid1_root_is_reachable(path):
    # /proc/1/root leads to PID 1's root directory. Following it passes the
    # kernel's ptrace access check only with CAP_SYS_PTRACE or with every
    # capability PID 1 holds, which root here has.
    try:
        os.stat(f"/proc/1/root{path}")
    except OSError:
        # Denied, or PID 1's root doesn't hold this path (a chroot or Bazel's
        # sandbox), so the check would prove nothing here.
        pytest.skip("this process can't reach the path through PID 1's root")


@pytest.mark.skipif(os.geteuid() != 0, reason="only root holds PID 1's capabilities")
def test_file_calls_have_only_a_commands_capabilities(agent):
    # A file call opens its path in the launcher, which never executes a
    # program, so the bounding set alone would leave it with all of root's
    # capabilities, and /proc/1/root would lead it out of the sandbox root.
    client, workdir = agent
    _skip_unless_pid1_root_is_reachable(workdir)
    target = workdir / "outside"
    with pytest.raises(AgentError, match="cannot write"):
        client.request({"op": "write_file", "path": f"/proc/1/root{target}"}, b"x")
    assert not target.exists()
    target.write_bytes(b"data")
    with pytest.raises(AgentError, match="cannot read"):
        client.request({"op": "read_file", "path": f"/proc/1/root{target}"})
    _, content = client.request({"op": "read_file", "path": str(target)})
    assert content == b"data"


@pytest.mark.skipif(os.geteuid() != 0, reason="only root holds PID 1's capabilities")
def test_the_working_directory_is_entered_with_a_commands_capabilities(agent):
    client, workdir = agent
    _skip_unless_pid1_root_is_reachable(workdir)
    reply, out, err = _exec(client, ["pwd"], cwd=f"/proc/1/root{workdir}")
    assert reply["exit_code"] == guest_agent._EXIT_CANNOT_EXECUTE
    assert out == b""
    assert b"cannot change directory" in err


def test_a_uid_with_a_passwd_entry_gets_its_groups(monkeypatch):
    files = {
        "/etc/passwd": "root:x:0:0::/root:/bin/sh\nray:x:1000:1000::/home/ray:/bin/sh\n",
        "/etc/group": "ray:x:1000:\ndocker:x:998:ray,other\nvideo:x:44:other\n",
    }
    monkeypatch.setattr(guest_agent, "_read_text", files.__getitem__)
    assert guest_agent.resolve_user("1000") == (1000, 1000, [998], "/home/ray")
    assert guest_agent.resolve_user("ray") == (1000, 1000, [998], "/home/ray")
    assert guest_agent.resolve_user("2000")[:3] == (2000, 0, [])


@pytest.mark.parametrize(
    "user",
    [
        "\u0661\u0662\u0663",
        "4294967295",
        "99999999999999999999",
        pytest.param("9" * 5000, id="5000-digits"),
        "bad",
        "1:bad",
    ],
)
def test_users_that_are_neither_ids_nor_names_are_unknown(user, monkeypatch):
    files = {
        "/etc/passwd": "root:x:0:0::/root:/bin/sh\nbad:x:x:0::/:/bin/sh\n",
        "/etc/group": "root:x:0:\nbad:x:y:\n",
    }
    monkeypatch.setattr(guest_agent, "_read_text", files.__getitem__)
    with pytest.raises(LookupError):
        guest_agent.resolve_user(user)


def test_init_replaces_an_image_symlink_instead_of_following_it(tmp_path):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    outside = tmp_path / "outside.conf"
    outside.write_text("keep\n")
    (root / "etc" / "resolv.conf").symlink_to(outside)
    agent = guest_agent.Agent(root=str(root), cgroup_parent=None, guest=False)
    agent._op_init({"resolvers": ["192.0.2.53"], "workdir": "/"}, b"")
    assert outside.read_text() == "keep\n"
    resolv = root / "etc" / "resolv.conf"
    assert not resolv.is_symlink()
    assert resolv.read_text() == "nameserver 192.0.2.53\n"


def test_a_timeout_kills_through_the_exec_cgroup(tmp_path):
    # One write to cgroup.kill reaches every process in the cgroup. Here the
    # "cgroup" is a plain directory, as it is for a launcher that hasn't
    # joined its cgroup yet, so the launcher's session is killed as well.
    cgroup = tmp_path / "exec-1"
    cgroup.mkdir()
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        guest_agent._kill_exec(proc, str(cgroup))
        assert (cgroup / "cgroup.kill").read_text() == "1"
        assert proc.wait(timeout=10) == -9
    finally:
        proc.kill()
        proc.wait()
    # Without one, the command's process group is killed.
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    guest_agent._kill_exec(proc, None)
    assert proc.wait(timeout=10) == -9


def test_a_busy_exec_cgroup_is_kept_until_its_processes_exit(tmp_path):
    agent = guest_agent.Agent(root="/", cgroup_parent=str(tmp_path), guest=False)
    busy = agent._new_cgroup()
    (tmp_path / os.path.basename(busy) / "cgroup.procs").write_text("123\n")
    agent._release_cgroup(busy)
    assert os.path.isdir(busy) and agent._busy_cgroups == [busy]
    os.unlink(os.path.join(busy, "cgroup.procs"))  # Its processes exited.
    agent._new_cgroup()  # Collects first.
    assert not os.path.exists(busy) and agent._busy_cgroups == []


def test_agent_writes_stay_inside_the_root(tmp_path):
    root = tmp_path / "root"
    (root / "usr").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    inside = guest_agent._inside_root
    assert inside(str(root), "/usr/etc") == str(root / "usr/etc")
    # An absolute target resolves inside the root, as in the chroot.
    (root / "etc").symlink_to(outside)
    assert inside(str(root), "/etc") == str(root) + str(outside)
    (root / "var").mkdir()
    (root / "var" / "run").symlink_to("/run")
    assert inside(str(root), "/var/run/app") == str(root / "run/app")
    # ".." stops at the root.
    (root / "work").symlink_to("../../outside")
    assert inside(str(root), "/work/dir") == str(root / "outside/dir")
    (root / "loop").symlink_to("/loop")
    with pytest.raises(ValueError, match="too many symlinks"):
        inside(str(root), "/loop")


def test_resolve_user():
    uid, gid, _, home = guest_agent.resolve_user(None)
    assert (uid, gid) == ((0, 0) if os.geteuid() == 0 else (os.getuid(), os.getgid()))
    # A uid with no passwd entry gets gid 0.
    uid = next(u for u in range(54321, 64000) if not _has_passwd_entry(u))
    assert guest_agent.resolve_user(str(uid))[:2] == (uid, 0)
    assert guest_agent.resolve_user(f"{uid}:99")[:2] == (uid, 99)
    with pytest.raises(LookupError):
        guest_agent.resolve_user("no-such-user-here")


def _fake_vsock_device(path, backend_path, reply=None):
    """A Unix socket that speaks Firecracker's host-side vsock handshake."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(8)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            line = b""
            while not line.endswith(b"\n"):
                line += conn.recv(1)
            port = line.split()[1].decode()
            if reply is not None:
                conn.sendall(reply)
                conn.close()
                continue
            conn.sendall(f"OK {port}\n".encode())
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.connect(backend_path)

            def pump(a, b):
                while True:
                    data = a.recv(65536)
                    if not data:
                        b.shutdown(socket.SHUT_WR)
                        return
                    b.sendall(data)

            threading.Thread(target=pump, args=(conn, upstream), daemon=True).start()
            threading.Thread(target=pump, args=(upstream, conn), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return server


def test_vsock_handshake(agent, sockdir):
    client, _ = agent
    device = os.path.join(sockdir, "v.sock")
    server = _fake_vsock_device(device, client.uds_path)
    try:
        reply, _ = AgentClient(device).request({"op": "ping"})
        assert reply["version"] == guest_agent.PROTOCOL_VERSION
    finally:
        server.close()


def test_vsock_handshake_refused(sockdir):
    device = os.path.join(sockdir, "v.sock")
    server = _fake_vsock_device(device, None, reply=b"NO\n")
    try:
        with pytest.raises(AgentUnavailable, match="CONNECT"):
            connect(device)
    finally:
        server.close()
    with pytest.raises(AgentUnavailable):
        connect(os.path.join(sockdir, "missing.sock"))


def test_vsock_connects_only_to_the_sandbox_s_firecracker(sockdir):
    # This process listens on the socket, as Firecracker listens on its own.
    device = os.path.join(sockdir, "v.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(device)
    server.listen(8)
    try:
        connect(device, handshake=False, peer_pid=os.getpid()).close()
        with pytest.raises(AgentUnavailable, match="not by the sandbox's Firecracker"):
            connect(device, handshake=False, peer_pid=os.getpid() + 1)
    finally:
        server.close()


def test_wait_until_ready_stops_when_the_guest_does(sockdir):
    client = AgentClient(os.path.join(sockdir, "never.sock"))
    with pytest.raises(AgentUnavailable, match="stopped"):
        client.wait_until_ready(time.monotonic() + 30, alive=lambda: False)
    with pytest.raises(AgentUnavailable, match="in time"):
        client.wait_until_ready(time.monotonic() + 0.1)


@pytest.mark.parametrize("version", ["2", 1.5, True, [1]])
def test_wait_until_ready_refuses_a_bad_protocol_version(version, monkeypatch):
    # The guest isn't trusted, so a version that isn't an integer is refused.
    client = AgentClient("/nonexistent.sock")
    reply = {"ok": True, "version": version}
    monkeypatch.setattr(client, "request", lambda *a, **k: (reply, b""))
    with pytest.raises(AgentUnavailable, match="bad protocol version"):
        client.wait_until_ready(time.monotonic() + 5)


# -- parent-side network ------------------------------------------------------


def _lease():
    return nitro_network.lease(
        ipaddress.ip_network(nitro_network.DEFAULT_SUBNET), 1, "0123456789ab"
    )


def test_apply_reports_an_nft_that_hangs(monkeypatch):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs.get("timeout"))

    monkeypatch.setattr(nitro_network.subprocess, "run", hang)
    monkeypatch.setattr(
        nitro_network,
        "_program",
        lambda name: trust.Program(f"/usr/sbin/{name}", f"/usr/sbin/{name}"),
    )
    with pytest.raises(nitro_network.NetworkError, match="nft failed"):
        nitro_network.apply("add table inet probe\n")


def _fake_nft(tmp_path, monkeypatch, stdout="", stderr="", status=0):
    """An nft that prints what it's told and records its arguments."""
    script = tmp_path / "nft"
    (tmp_path / "out").write_text(stdout)
    (tmp_path / "err").write_text(stderr)
    script.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > {tmp_path}/args\n'
        f"cat {tmp_path}/out; cat {tmp_path}/err >&2; exit {status}\n"
    )
    script.chmod(0o755)
    monkeypatch.setattr(
        nitro_network, "_program", lambda name: trust.Program("nft", str(script))
    )
    return tmp_path / "args"


# The text listing, as an nft without JSON support prints it.
_TABLE_TEXT = """table inet ray_nitro_sandboxes {
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
	chain input {
		type filter hook input priority filter; policy accept;
	}
	chain output {
		type filter hook output priority filter; policy accept;
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
	}
}
"""


def _listing(gone=(), rules=None, unhooked=(), uids=({"range": [100, 199]},)):
    """``nft -j list table``'s listing of the table as Ray makes it, but for
    the base chains ``gone`` or ``unhooked``, the rule counts in ``rules``,
    and the uid set's elements, or None for no set."""
    table = nitro_network.TABLE
    counts = dict(nitro_network._base_rule_counts(), **(rules or {}))
    objects = [
        {"metainfo": {"version": "1.0.4", "json_schema_version": 1}},
        {"table": {"family": "inet", "name": table, "handle": 1}},
    ]
    if uids is not None:
        uid_set = {"family": "inet", "name": "firecracker_uids", "table": table}
        if uids:
            uid_set["elem"] = list(uids)
        objects.append({"set": uid_set})
    for chain in nitro_network._BASE_CHAINS:
        if chain in gone:
            continue
        entry = {"family": "inet", "table": table, "name": chain}
        if chain not in unhooked:
            entry.update(type="filter", hook=chain, prio=0, policy="accept")
        objects.append({"chain": entry})
        rule = {"family": "inet", "table": table, "chain": chain, "expr": []}
        objects += [{"rule": rule}] * counts[chain]
    return json.dumps({"nftables": objects})


_TABLE = _listing()


def _nft_without_json(tmp_path, monkeypatch, text):
    script = tmp_path / "nft"
    (tmp_path / "text").write_text(text)
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = -j ]; then echo "JSON support not compiled-in" >&2; exit 1; fi\n'
        f"cat {tmp_path}/text\n"
    )
    script.chmod(0o755)
    monkeypatch.setattr(
        nitro_network, "_program", lambda name: trust.Program("nft", str(script))
    )
    monkeypatch.setattr(nitro_network, "_json_warned", False)


def test_the_node_s_table_keeps_the_veths_apart_and_masquerades():
    t = f"inet {nitro_network.TABLE}"
    lines = nitro_network._base_ruleset()
    forward = [
        line.split(" forward ", 1)[1]
        for line in lines
        if line.startswith(f"add rule {t} forward ")
    ]
    assert forward == [
        'iifname "rsn*" drop',
        'oifname "rsn*" drop',
        'iifname "rsv*" oifname "rsv*" drop',
        'oifname "rsv*" ct state established,related accept',
        'oifname "rsv*" drop',
    ]
    assert f'add rule {t} input iifname "rsn*" drop' in lines
    assert f'add rule {t} input iifname "rsv*" drop' in lines
    assert f"add rule {t} output meta skuid @firecracker_uids drop" in lines
    assert f'add rule {t} postrouting iifname "rsv*" oifname != "rsv*" masquerade' in (
        lines
    )
    # Nothing of any one sandbox.
    assert not [line for line in lines if "sandbox_" in line or "@sandboxes" in line]


def test_the_base_chains_hold_these_many_rules():
    # What the content check expects; a change to _base_ruleset changes it.
    assert nitro_network._base_rule_counts() == {
        "forward": 5,
        "input": 2,
        "output": 1,
        "postrouting": 1,
    }


def _uids_element(first=100, last=199):
    return f"add element inet {nitro_network.TABLE} firecracker_uids {{ {first}-{last} }}\n"


def test_restore_node_table_writes_the_table_and_the_uids(
    tmp_path, monkeypatch, caplog
):
    args = _fake_nft(tmp_path, monkeypatch, stdout=_TABLE)
    applied = []
    monkeypatch.setattr(nitro_network, "apply", applied.append)
    with caplog.at_level("WARNING", logger=nitro_network.__name__):
        nitro_network.restore_node_table((100, 199), running=3)
    assert args.read_text().split() == [
        "-j",
        "list",
        "table",
        "inet",
        nitro_network.TABLE,
    ]
    # One transaction, with the uids.
    assert applied == [
        "\n".join(nitro_network._base_ruleset()) + "\n" + _uids_element()
    ]
    assert not caplog.records
    applied.clear()
    nitro_network.restore_node_table(None, running=3)
    assert applied == ["\n".join(nitro_network._base_ruleset()) + "\n"]


@pytest.mark.parametrize(
    "listing, stderr, status, change",
    [
        (_listing(rules={"forward": 0}), "", 0, "base chain forward has 0 of its 5 rules"),
        (_listing(rules={"input": 3}), "", 0, "base chain input has 3 rules, not the 2"),
        (_listing(uids=None), "", 0, "the set firecracker_uids is gone"),
        (_listing(uids=()), "", 0, "the set firecracker_uids is empty"),
        (_listing(unhooked=["forward"]), "", 0, "chain forward is no longer on the forward hook"),
        ("", "Error: No such file or directory", 1, "the table is gone"),
    ],
    ids=["flush-forward", "extra-rule", "uids-gone", "uids-flushed", "unhooked", "gone"],
)  # fmt: skip
def test_restore_node_table_logs_what_had_changed(
    tmp_path, monkeypatch, caplog, listing, stderr, status, change
):
    _fake_nft(tmp_path, monkeypatch, stdout=listing, stderr=stderr, status=status)
    applied = []
    monkeypatch.setattr(nitro_network, "apply", applied.append)
    with caplog.at_level("WARNING", logger=nitro_network.__name__):
        nitro_network.restore_node_table((100, 199), running=2)
    [record] = caplog.records
    message = record.getMessage()
    assert message.startswith(
        f"The nftables table inet {nitro_network.TABLE} on this node changed while 2 "
        "network='public' Nitro Sandboxes ran ("
    )
    assert change in message
    assert "Ray wrote it again" in message
    [ruleset] = applied
    assert ruleset.endswith(
        "\n".join(nitro_network._base_ruleset()) + "\n" + _uids_element()
    )
    caplog.clear()
    # A node's first sandbox finds no table: nothing to report.
    with caplog.at_level("WARNING", logger=nitro_network.__name__):
        nitro_network.restore_node_table((100, 199), running=0)
    assert not caplog.records


def test_restore_node_table_makes_unhooked_base_chains_again(monkeypatch):
    applied = []
    monkeypatch.setattr(nitro_network, "apply", applied.append)
    monkeypatch.setattr(
        nitro_network, "_node_table_changes", lambda: (["unhooked"], ["forward"])
    )
    nitro_network.restore_node_table()
    [ruleset] = applied
    t = f"inet {nitro_network.TABLE}"
    assert ruleset.splitlines()[:3] == [
        f"flush chain {t} forward",
        f"delete chain {t} forward",
        f"add table {t}",
    ]
    monkeypatch.setattr(
        nitro_network,
        "_node_table_changes",
        lambda: (["unhooked"], ["sandbox_x; flush ruleset"]),
    )
    with pytest.raises(ValueError):
        nitro_network.restore_node_table()


def test_a_uid_range_the_set_refuses_doesn_t_fail_a_restore(monkeypatch, caplog):
    applied = []

    def apply(ruleset):
        if "add element" in ruleset:
            raise nitro_network.NetworkError(
                "nft refused the ruleset: Error: interval overlaps"
            )
        applied.append(ruleset)

    monkeypatch.setattr(nitro_network, "apply", apply)
    monkeypatch.setattr(nitro_network, "_node_table_changes", lambda: ([], []))
    with caplog.at_level("WARNING"):
        nitro_network.restore_node_table((100, 199))
    # The table on its own, then the uids, which nft refused again.
    assert applied == ["\n".join(nitro_network._base_ruleset()) + "\n"]
    assert "doesn't drop the packets of uids 100-199" in caplog.text


def test_restore_node_table_refuses_a_listing_that_isn_t_json(tmp_path, monkeypatch):
    _fake_nft(tmp_path, monkeypatch, stdout=_TABLE_TEXT)
    with pytest.raises(nitro_network.NetworkError, match="printed no JSON"):
        nitro_network.restore_node_table()


def test_restore_node_table_reports_an_nft_that_fails_otherwise(tmp_path, monkeypatch):
    _fake_nft(tmp_path, monkeypatch, stderr="Error: Operation not permitted", status=1)
    with pytest.raises(nitro_network.NetworkError, match="Operation not permitted"):
        nitro_network.restore_node_table()


def test_without_json_restore_node_table_checks_only_the_base_chains(
    tmp_path, monkeypatch, caplog
):
    _nft_without_json(tmp_path, monkeypatch, _TABLE_TEXT)
    monkeypatch.setattr(nitro_network, "apply", lambda ruleset: None)
    with caplog.at_level("WARNING", logger=nitro_network.__name__):
        nitro_network.restore_node_table(running=1)
        nitro_network.restore_node_table(running=1)
    [record] = caplog.records
    assert "checks only that the base chains" in record.getMessage()
    caplog.clear()
    _nft_without_json(
        tmp_path, monkeypatch, _TABLE_TEXT.replace("chain input {", "chain inputs {")
    )
    with caplog.at_level("WARNING", logger=nitro_network.__name__):
        nitro_network.restore_node_table(running=1)
    assert "base chain input is gone" in caplog.text


def test_node_addresses_take_the_local_table_the_veths_and_the_sandboxes(monkeypatch):
    local = [
        {"type": "local", "dst": "127.0.0.0/8", "dev": "lo"},
        {"type": "local", "dst": "127.0.0.1", "dev": "lo"},
        {"type": "broadcast", "dst": "127.255.255.255", "dev": "lo"},
        {"type": "local", "dst": "10.0.1.23", "dev": "ens5"},
        {"type": "broadcast", "dst": "10.0.1.255", "dev": "ens5"},
        {"type": "local", "dst": "198.18.0.5", "dev": "rsv0123456789ab"},
        {"type": "unicast", "dst": "10.9.0.0/16", "dev": "ens5"},
        {"type": "local", "dst": "not an address"},
    ]
    calls = []
    monkeypatch.setattr(
        nitro_network, "_ip_json", lambda *args: calls.append(args) or local
    )
    assert nitro_network.node_addresses(
        ipaddress.ip_network("198.19.0.0/16"), ipaddress.ip_network("198.18.0.0/16")
    ) == ["10.0.1.23/32", "10.0.1.255/32", "127.0.0.0/8", "198.18.0.0/15"]
    assert calls == [("-4", "route", "show", "table", "local")]


def test_root_runs_programs_from_the_system_path_whatever_path_says(
    tmp_path, monkeypatch
):
    planted = tmp_path / "nft"
    planted.write_text("#!/bin/sh\nexit 0\n")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    try:
        program = nitro_network._program("nft")
    except nitro_network.NetworkError as err:
        assert "isn't in /usr/local/sbin" in str(err)
    else:
        assert not program.path.startswith(str(tmp_path))
        assert os.path.dirname(program.name) in trust.SYSTEM_PATH.split(":")


def test_trust_refuses_a_file_others_could_change(tmp_path):
    tmp_path.chmod(0o755)
    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o775)
    with pytest.raises(trust.UntrustedFile, match="only its owner may write"):
        trust.check_trusted_file(str(tool), "the tool")
    tool.chmod(0o755)
    assert trust.check_trusted_file(str(tool), "the tool") == str(tool)
    tmp_path.chmod(0o777)
    try:
        with pytest.raises(trust.UntrustedFile, match="sticky bit"):
            trust.check_trusted_file(str(tool), "the tool")
        # A shared directory with the sticky bit, such as /tmp, is fine.
        tmp_path.chmod(0o1777)
        trust.check_trusted_file(str(tool), "the tool")
    finally:
        tmp_path.chmod(0o755)
    with pytest.raises(trust.UntrustedFile, match="Can't read the tool"):
        trust.check_trusted_file(str(tmp_path / "missing"), "the tool")


def test_a_program_runs_by_its_checked_file_under_the_name_it_was_found_by(
    tmp_path,
):
    # Multi-call programs, such as kmod as modinfo, choose by argv[0].
    tmp_path.chmod(0o755)
    real = os.path.realpath(shutil.which("cat"))
    link = tmp_path / "modinfo"
    link.symlink_to(real)
    program = trust.trusted_program(str(link), "the tool")
    assert program == trust.Program(str(link), real)
    run = subprocess.run(
        [program.name, "/proc/self/cmdline"],
        executable=program.path,
        capture_output=True,
    )
    assert run.stdout.split(b"\0")[0] == str(link).encode()
    with pytest.raises(trust.UntrustedFile, match="isn't in"):
        trust.trusted_program("no-such-program-anywhere", "the tool")


def test_check_host_needs_the_tools_and_forwarding(monkeypatch):
    import shutil as shutil_module

    monkeypatch.setattr(shutil_module, "which", lambda tool, path=None: None)
    with pytest.raises(nitro_network.NetworkError, match="ip and nft"):
        nitro_network.check_host()
    monkeypatch.setattr(
        shutil_module, "which", lambda tool, path=None: f"/usr/sbin/{tool}"
    )
    monkeypatch.setattr(
        nitro_network,
        "_program",
        lambda name: trust.Program(f"/usr/sbin/{name}", f"/usr/sbin/{name}"),
    )
    real_open = open

    def forwarding_off(path, *args, **kwargs):
        if path == "/proc/sys/net/ipv4/ip_forward":
            return io.StringIO("0\n")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", forwarding_off)
    with pytest.raises(nitro_network.NetworkError, match="IPv4 forwarding"):
        nitro_network.check_host()


@pytest.mark.parametrize(
    "fields",
    [
        {"gateway": "198.19.0.1; flush ruleset"},
        {"address": "198.19.0.02"},
        {"tap": "eth0"},
        {"tap": "rsn\u00e9\u00e9"},
        {"index": -1},
    ],
)
def test_leases_from_owner_files_are_validated(fields):
    good = dict(
        index=0, tap="rsn0123456789ab", gateway="198.19.0.1", address="198.19.0.2"
    )
    nitro_network.Lease(**good)
    with pytest.raises(ValueError):
        nitro_network.Lease(**dict(good, **fields))


def _ip_failing(monkeypatch, stderr=None, raise_=None):
    def run(argv, **kwargs):
        if raise_ is not None:
            raise raise_
        return subprocess.CompletedProcess(argv, 1, "", stderr)

    monkeypatch.setattr(nitro_network.subprocess, "run", run)
    # Whether or not the node has ip.
    monkeypatch.setattr(
        nitro_network, "_program", lambda name: trust.Program(name, f"/usr/sbin/{name}")
    )


def test_ip_errors_are_network_errors(monkeypatch):
    _ip_failing(monkeypatch, raise_=subprocess.TimeoutExpired(["ip"], 10))
    with pytest.raises(nitro_network.NetworkError, match="ip link set"):
        nitro_network._ip("link", "set", "dev", "rsn0", "up")
    _ip_failing(monkeypatch, raise_=FileNotFoundError(2, "No such file", "ip"))
    with pytest.raises(nitro_network.NetworkError, match="ip link set"):
        nitro_network._ip("link", "set", "dev", "rsn0", "up")


def test_leases():
    subnet = ipaddress.ip_network("198.19.0.0/29")
    first = nitro_network.lease(subnet, 0, "0123456789ab")
    second = nitro_network.lease(subnet, 1, "0123456789ab")
    assert (first.gateway, first.address) == ("198.19.0.1", "198.19.0.2")
    assert (second.gateway, second.address) == ("198.19.0.5", "198.19.0.6")
    assert first.tap == "rsn0123456789ab" and len(first.tap) <= 15
    assert nitro_network.choose_index(subnet, [0]) == 1
    with pytest.raises(nitro_network.NetworkError, match="in use"):
        nitro_network.choose_index(subnet, [0, 1])
    with pytest.raises(nitro_network.NetworkError):
        nitro_network.lease(subnet, 2, "0123456789ab")


@pytest.mark.parametrize(
    "value", ["10.0.0.0/31", "fd00::/64", "not-a-net", "10.0.0.1/24"]
)
def test_bad_subnet(monkeypatch, value):
    monkeypatch.setenv(nitro_network.SUBNET_ENV, value)
    with pytest.raises(nitro_network.NetworkError):
        nitro_network.subnet_from_env()


def test_max_connections(monkeypatch):
    assert nitro_network.max_connections_from_env() == 4096
    monkeypatch.setenv(nitro_network.MAX_CONNECTIONS_ENV, "100")
    assert nitro_network.max_connections_from_env() == 100
    monkeypatch.setenv(nitro_network.MAX_CONNECTIONS_ENV, "0")
    with pytest.raises(nitro_network.NetworkError):
        nitro_network.max_connections_from_env()


_NODE = ("10.0.1.23/32", "127.0.0.0/8", "198.18.0.0/15")


def _render(
    lease=None, cidrs=(), resolvers=("1.1.1.1",), denied=(), node=_NODE, new=True
):
    return nitro_network.render_sandbox_ruleset(
        lease or _lease(),
        list(cidrs),
        list(resolvers),
        list(denied),
        list(node),
        10,
        new=new,
    )


def _rules(text, chain):
    prefix = f"add rule inet {nitro_network.TABLE} {chain} "
    return [
        line[len(prefix) :] for line in text.splitlines() if line.startswith(prefix)
    ]


def test_ruleset_order():
    lease = _lease()
    text = nitro_network.render_sandbox_ruleset(
        lease,
        ["internet:443", "10.1.2.0/24", "2001:db8::/32"],
        ["8.8.8.8"],
        ["169.254.0.0/16", "127.0.0.1/32", "127.0.0.0/8", "fe80::/10"],
        list(_NODE),
        100,
        new=True,
    )
    rules = _rules(text, lease.chain)
    assert rules[0] == "meta nfproto != ipv4 drop"
    assert rules[1] == f"ip saddr != {lease.address} drop"
    assert rules[2] == "ip daddr 169.254.169.254 reject"
    # Ahead of the resolvers and the allowlist.
    assert rules[3] == "ip daddr @node drop"
    assert rules[4] == f"ct state new ct mark set {lease.mark:#010x}"
    assert rules[5] == (
        f"ct state new add @{lease.connections} {{ ip saddr ct count over 100 }} drop"
    )
    assert rules[6:8] == [
        "ip daddr 8.8.8.8 udp dport 53 accept",
        "ip daddr 8.8.8.8 tcp dport 53 accept",
    ]
    # Collapsed, so that nft accepts the set; IPv6 entries are left out.
    assert rules[8] == "ip daddr { 127.0.0.0/8, 169.254.0.0/16 } drop"
    assert rules[9].startswith("ip daddr != 0.0.0.0/8 ")
    assert "ip daddr != 198.18.0.0/15" in rules[9]
    assert rules[9].endswith("tcp dport 443 accept")
    assert rules[10].endswith("udp dport 443 accept")
    assert rules[11] == "ip daddr 10.1.2.0/24 accept"
    assert rules[12] == "drop"
    assert len(rules) == 13


def test_the_owned_table_checks_the_tap_before_routing_and_lets_only_replies_in():
    lease = _lease()
    text = _render(lease)
    mark, tap = f"{lease.mark:#010x}", f'"{lease.tap}"'
    t = f"inet {nitro_network.TABLE}"
    assert (
        f"add chain {t} prerouting {{ type filter hook prerouting priority -300; "
        "policy accept; }" in text
    )
    assert _rules(text, "prerouting") == [
        f"iifname {tap} meta nfproto != ipv4 drop",
        f"iifname {tap} ip saddr != {lease.address} drop",
        f"iifname {tap} meta mark set {mark}",
    ]
    assert _rules(text, "forward") == [
        f"oifname {tap} ct mark {mark} ct state established,related "
        f"meta mark set {mark} accept",
        f"oifname {tap} drop",
        f"iifname {tap} jump {lease.chain}",
        "drop",
    ]
    assert _rules(text, "input") == [f"iifname {tap} drop"]
    assert _rules(text, "postrouting") == [
        f"ip saddr {lease.address} oifname != {tap} masquerade"
    ]


@pytest.mark.parametrize("new", [True, False])
def test_every_owned_transaction_says_the_table_is_owned(new):
    text = _render(new=new)
    lines = text.splitlines()
    # nft sends a table without flags as a request to clear them, which the
    # kernel refuses on an owned table.
    assert lines[0] == f"add table inet {nitro_network.TABLE} {{ flags owner; }}"
    assert [line for line in lines if line.startswith("add table")] == [lines[0]]
    # No uid: nft looks one up as a user name first.
    assert "skuid" not in text and "firecracker_uids" not in text
    assert (
        "add set inet {} {} ".format(nitro_network.TABLE, _lease().connections) in text
    ) is new


def test_the_node_set_is_refreshed_and_collapsed():
    t = f"inet {nitro_network.TABLE}"
    text = _render(
        node=["127.0.0.1/32", "127.0.0.0/8", "198.18.0.4/30", "198.18.0.0/16"]
    )
    lines = text.splitlines()
    assert f"add set {t} node {{ type ipv4_addr; flags interval; }}" in lines
    flush = lines.index(f"flush set {t} node")
    assert lines[flush + 1] == f"add element {t} node {{ 127.0.0.0/8, 198.18.0.0/16 }}"
    assert not [line for line in _render(node=[]).splitlines() if "add element" in line]


def test_marks_differ_between_sandboxes_on_one_slot():
    # A sandbox that takes over a /30 must not match the replies of the one
    # that held it before.
    subnet = ipaddress.ip_network(nitro_network.DEFAULT_SUBNET)
    first = nitro_network.lease(subnet, 0, "0123456789ab")
    second = nitro_network.lease(subnet, 0, "ba9876543210")
    assert first.address == second.address
    assert first.mark != second.mark
    assert 0 < first.mark < 2**32
    assert first.mark == nitro_network.lease(subnet, 3, "0123456789ab").mark


def test_ipv6_resolver_is_refused():
    with pytest.raises(ValueError, match="IPv4"):
        _render(resolvers=["2001:4860::8888"])


def test_the_backstop_drops_what_the_owned_table_didn_t_mark():
    lease = _lease()
    text = nitro_network.render_backstop(lease, (100, 199))
    b = f"inet {nitro_network.BACKSTOP_TABLE}"
    mark = f"{lease.mark:#010x}"
    lines = text.splitlines()
    assert lines[0] == f"add table {b}"
    assert (
        f"add chain {b} prerouting {{ type filter hook prerouting priority -250; "
        "policy accept; }" in lines
    )
    for hook in ("forward", "input", "output"):
        assert (
            f"add chain {b} {hook} {{ type filter hook {hook} priority 10; "
            "policy accept; }" in lines
        )
    rules = [line for line in lines if line.startswith("add rule")]
    assert rules == [
        f'add rule {b} prerouting iifname "rsn*" meta mark != {mark} drop',
        f"add rule {b} forward meta mark != {mark} drop",
        f'add rule {b} input iifname "rsn*" drop',
        f"add rule {b} output meta skuid 100-199 drop",
    ]
    assert "skuid" not in nitro_network.render_backstop(lease, None)
    # No owner and no state, so anything may write it again.
    assert "flags" not in text and "add set" not in text


def _nft_can_check() -> bool:
    """Whether ``nft -c`` works in a new network namespace here: root,
    unshare, nft, and nf_tables to talk to."""
    if os.geteuid() != 0 or not (shutil.which("nft") and shutil.which("unshare")):
        return False
    probe = subprocess.run(
        ["unshare", "--net", "nft", "-c", "add table inet ray_nitro_sandboxes_probe"],
        capture_output=True,
        timeout=30,
    )
    return probe.returncode == 0


@pytest.mark.skipif(
    not _nft_can_check(),
    reason="checking a ruleset takes root, unshare, nft, and nf_tables",
)
@pytest.mark.parametrize("which", ["owned", "update", "backstop", "node"])
def test_nft_accepts_the_rendered_transactions(which):
    lease = _lease()
    text = {
        "owned": lambda: nitro_network.render_sandbox_ruleset(
            lease,
            ["internet:443", "10.1.2.0/24"],
            ["8.8.8.8"],
            ["169.254.0.0/16", "127.0.0.0/8"],
            ["10.0.1.23/32", "127.0.0.1/32", "127.0.0.0/8", "198.18.0.0/16"],
            100,
            new=True,
        ),
        "update": lambda: _render(lease, new=False),
        "backstop": lambda: nitro_network.render_backstop(lease, (100, 199)),
        "node": lambda: "\n".join(nitro_network._base_ruleset())
        + "\n"
        + _uids_element(),
    }[which]()
    if which == "update":
        # An update replaces rules of a table that exists.
        text = _render(lease, new=True) + text
    # -c checks the transaction against the kernel without committing it, in
    # a namespace of its own as the backend writes a sandbox's tables: the
    # node's table has the same name, and an owner flag can't be added to a
    # table that exists.
    result = subprocess.run(
        ["unshare", "--net", "nft", "-c", "-f", "-"],
        input=text,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


# -- a network namespace for each sandbox -------------------------------------


@pytest.mark.parametrize("fails", [None, "add", "sysctls"])
def test_the_probe_makes_a_namespace_and_deletes_it(monkeypatch, fails):
    name = f"ray-nsb-probe-{os.getpid()}"
    calls = []

    def ip(*args):
        calls.append(args)
        if fails == "add" and args[1] == "add":
            raise nitro_network.NetworkError(
                f"ip netns add {name} failed: Failed to create a new network "
                "namespace: Operation not permitted"
            )
        return ""

    def in_netns(path, func):
        calls.append(("in", path, func.__name__))
        if fails == "sysctls":
            raise nitro_network.NetworkError(
                f"in the network namespace {path}: [Errno 30] Read-only file system"
            )

    monkeypatch.setattr(nitro_network, "_ip", ip)
    monkeypatch.setattr(nitro_network, "_in_netns", in_netns)
    available, reason = nitro_network._probe_netns()
    assert available is (fails is None)
    assert {"add": "Operation not permitted", "sysctls": "Read-only", None: ""}[
        fails
    ] in reason
    if fails == "add":
        assert calls == [("netns", "add", name)]
    else:
        assert calls == [
            ("netns", "add", name),
            ("in", f"/run/netns/{name}", "_netns_sysctls"),
            ("netns", "delete", name),
        ]
    # Its name isn't a sandbox's, so no sweep takes it for a stray.
    assert not nitro_network._SUFFIX.fullmatch(name[len("ray-nsb-") :])


def _thread_netns():
    return os.readlink("/proc/thread-self/ns/net")


def test_the_probe_leaves_the_caller_s_namespace_alone():
    before = _thread_netns()
    available, reason = nitro_network._probe_netns()
    assert _thread_netns() == before
    if os.geteuid() != 0:
        assert not available and reason


def test_a_function_on_its_own_thread_returns_and_raises():
    assert nitro_network._on_own_thread(lambda: 42) == 42
    with pytest.raises(KeyError):
        nitro_network._on_own_thread(lambda: {}["missing"])


def test_joining_a_namespace_that_is_gone_is_a_network_error(tmp_path):
    with pytest.raises(nitro_network.NetworkError, match="in the network namespace"):
        nitro_network._in_netns(str(tmp_path / "gone"), lambda: None)


def test_namespace_and_veth_names_fit_the_kernel_s_limit():
    lease = _lease()
    assert nitro_network.netns_name(lease) == "ray-nsb-0123456789ab"
    assert nitro_network.netns_path(lease) == "/run/netns/ray-nsb-0123456789ab"
    assert nitro_network.veth_name(lease) == "rsv0123456789ab"
    assert nitro_network.peer_name(lease) == "rsl0123456789ab"
    assert len(nitro_network.veth_name(lease)) == 15


def test_link_addresses_take_the_lease_s_slash_30():
    link = ipaddress.ip_network(nitro_network.DEFAULT_LINK_SUBNET)
    assert nitro_network.link_addresses(_lease(), link) == ("198.18.0.5", "198.18.0.6")
    with pytest.raises(nitro_network.NetworkError, match="no /30 number 1"):
        nitro_network.link_addresses(_lease(), ipaddress.ip_network("198.18.0.0/30"))


_IP_ADDR = """[
 {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
 {"ifname": "ens5", "addr_info": [{"local": "10.0.1.23", "prefixlen": 24}]},
 {"ifname": "rsv0123456789ab", "addr_info": [{"local": "198.18.0.5", "prefixlen": 30}]},
 {"ifname": "rsn0123456789ab", "addr_info": [{"local": "198.19.0.5", "prefixlen": 30}]}
]"""
_IP_ROUTE = """[
 {"dst": "default", "gateway": "10.0.1.1", "dev": "ens5"},
 {"dst": "10.0.1.0/24", "dev": "ens5"},
 {"dst": "172.17.0.0/16", "dev": "docker0"},
 {"dst": "198.18.0.4/30", "dev": "rsv0123456789ab"}
]"""


def _node_with_networks(monkeypatch):
    def ip(*args):
        assert args[:2] == ("-j", "-4")
        return _IP_ADDR if args[2] == "addr" else _IP_ROUTE

    monkeypatch.setattr(nitro_network, "_ip", ip)


def test_the_node_s_networks_leave_out_the_sandboxes_own(monkeypatch):
    _node_with_networks(monkeypatch)
    assert [(str(net), dev) for net, dev in nitro_network._node_networks()] == [
        ("127.0.0.0/8", "lo"),
        ("10.0.1.0/24", "ens5"),
        ("10.0.1.0/24", "ens5"),
        ("172.17.0.0/16", "docker0"),
    ]


@pytest.mark.parametrize(
    "value, error",
    [
        ("", None),
        ("198.18.0.0/15", "overlaps RAY_SANDBOX_NITRO_SANDBOXES_SUBNET"),
        ("198.18.0.0/24", "at least as large as"),
        ("fd00::/48", "must be an IPv4 network"),
        ("198.18.0.1/16", "is not a network"),
        ("10.0.0.0/8", "overlaps 10.0.1.0/24, on ens5"),
        ("172.17.0.0/16", "overlaps 172.17.0.0/16, on docker0"),
    ],
)
def test_the_link_subnet_is_checked_against_the_node(monkeypatch, value, error):
    _node_with_networks(monkeypatch)
    monkeypatch.setenv(nitro_network.LINK_SUBNET_ENV, value)
    subnet = ipaddress.ip_network(nitro_network.DEFAULT_SUBNET)
    if error is None:
        assert str(nitro_network.link_subnet_from_env(subnet)) == "198.18.0.0/16"
    else:
        with pytest.raises(nitro_network.NetworkError, match=error):
            nitro_network.link_subnet_from_env(subnet)


class _FakeOwner:
    """An NftOwner that records what it runs."""

    def __init__(self, netns, steps, refuse=False):
        self.netns, self.steps, self.refuse = netns, steps, refuse

    def run(self, commands):
        self.steps.append(("run", self.netns, commands))
        if self.refuse:
            raise nitro_network.NetworkError("nft refused the ruleset: Error: busy")

    def close(self):
        self.steps.append(("close", self.netns))


def _namespaced_install(monkeypatch, fail_on=None, refuse=False):
    """install_netns with ip, nft, the owner, and the namespace's thread recorded."""
    steps = []

    def ip(*args):
        steps.append(("ip", *args))
        if fail_on is not None and args[: len(fail_on)] == fail_on:
            raise nitro_network.NetworkError(f"ip {' '.join(args)} failed: exists")
        return ""

    monkeypatch.setattr(nitro_network, "_ip", ip)
    monkeypatch.setattr(
        nitro_network,
        "_in_netns",
        lambda path, func: steps.append(("in", path, func.__name__)),
    )
    monkeypatch.setattr(
        nitro_network,
        "apply",
        lambda ruleset, netns=None: steps.append(("nft", netns, ruleset)),
    )
    monkeypatch.setattr(
        nitro_network,
        "restore_node_table",
        lambda uid_range=None, running=0: steps.append(("node", uid_range, running)),
    )
    monkeypatch.setattr(
        nitro_network, "node_addresses", lambda subnet, link: list(_NODE)
    )
    monkeypatch.setattr(nitro_network, "namespace_suffixes", lambda: {"aaaaaaaaaaaa"})

    class Owner(_FakeOwner):
        @classmethod
        def open(cls, netns):
            steps.append(("open", netns))
            return cls(netns, steps, refuse)

    monkeypatch.setattr(nitro_network, "NftOwner", Owner)
    monkeypatch.setattr(
        nitro_network, "remove", lambda lease: steps.append(("remove", lease))
    )
    return steps


def test_a_namespaced_install_puts_the_tap_and_owned_rules_in_the_namespace(
    monkeypatch,
):
    steps = _namespaced_install(monkeypatch)
    lease = _lease()
    path, owner = nitro_network.install_netns(
        lease,
        ["internet:443"],
        ["1.1.1.1"],
        max_connections=10,
        tap_owner=(1000, 1000),
        uid_range=(100, 199),
        link_subnet=ipaddress.ip_network("198.18.0.0/16"),
    )
    ns, tap = "ray-nsb-0123456789ab", lease.tap
    assert path == f"/run/netns/{ns}" and owner.netns == path
    assert steps[:-4] == [
        ("ip", "netns", "add", ns),
        ("in", path, "_netns_sysctls"),
        ("ip", "-n", ns, "tuntap", "add", "dev", tap, "mode", "tap",
         "user", "1000", "group", "1000"),
        ("ip", "-n", ns, "addr", "add", f"{lease.gateway}/30", "dev", tap),
        ("ip", "-n", ns, "link", "set", "dev", tap, "up"),
        ("ip", "link", "add", "rsv0123456789ab", "type", "veth",
         "peer", "name", "rsl0123456789ab", "netns", ns),
        ("ip", "addr", "add", "198.18.0.5/30", "dev", "rsv0123456789ab"),
        ("ip", "link", "set", "dev", "rsv0123456789ab", "up"),
        ("ip", "-n", ns, "addr", "add", "198.18.0.6/30", "dev", "rsl0123456789ab"),
        ("ip", "-n", ns, "link", "set", "dev", "rsl0123456789ab", "up"),
        ("ip", "-n", ns, "route", "add", "default", "via", "198.18.0.5"),
    ]  # fmt: skip
    # The node's table, counting the other sandbox; then the backstop, which
    # nft writes; then the owned table, through the owner.
    assert steps[-4:] == [
        ("node", (100, 199), 1),
        ("nft", path, nitro_network.render_backstop(lease, (100, 199))),
        ("open", path),
        (
            "run",
            path,
            nitro_network.render_sandbox_ruleset(
                lease, ["internet:443"], ["1.1.1.1"],
                list(nitro_network.egress_guard.always_denied()), list(_NODE), 10, new=True,
            ),
        ),
    ]  # fmt: skip


def test_a_namespaced_install_that_fails_leaves_nothing(monkeypatch):
    steps = _namespaced_install(
        monkeypatch, fail_on=("-n", "ray-nsb-0123456789ab", "route")
    )
    lease = _lease()
    with pytest.raises(nitro_network.NetworkError, match="exists"):
        nitro_network.install_netns(
            lease,
            [],
            ["1.1.1.1"],
            max_connections=10,
            link_subnet=ipaddress.ip_network("198.18.0.0/16"),
        )
    assert steps[-1] == ("remove", lease)
    assert not [step for step in steps if step[0] in ("nft", "open", "node")]


def test_an_install_whose_owned_rules_are_refused_closes_the_owner(monkeypatch):
    steps = _namespaced_install(monkeypatch, refuse=True)
    lease = _lease()
    with pytest.raises(nitro_network.NetworkError, match="busy"):
        nitro_network.install_netns(
            lease,
            [],
            ["1.1.1.1"],
            10,
            link_subnet=ipaddress.ip_network("198.18.0.0/16"),
        )
    path = nitro_network.netns_path(lease)
    # Closed before the namespace goes: its socket holds the namespace.
    assert steps[-2:] == [("close", path), ("remove", lease)]


def test_an_install_whose_rules_don_t_render_makes_nothing(monkeypatch):
    steps = _namespaced_install(monkeypatch)
    with pytest.raises(nitro_network.NetworkError, match="IPv4"):
        nitro_network.install_netns(
            _lease(),
            [],
            ["2001:4860::8888"],
            10,
            link_subnet=ipaddress.ip_network("198.18.0.0/16"),
        )
    assert steps == []


def _netns_dirs(tmp_path, monkeypatch, namespaces=(), links=()):
    netns, net = tmp_path / "netns", tmp_path / "net"
    netns.mkdir()
    net.mkdir()
    for name in namespaces:
        (netns / name).touch()
    for name in links:
        (net / name).mkdir()
    monkeypatch.setattr(nitro_network, "NETNS_DIR", str(netns))
    monkeypatch.setattr(nitro_network, "_NET_CLASS_DIR", str(net))


def test_an_update_writes_the_node_s_table_the_backstop_then_the_owned_rules(
    tmp_path, monkeypatch
):
    lease = _lease()
    _netns_dirs(tmp_path, monkeypatch, namespaces=["ray-nsb-0123456789ab"])
    path = str(tmp_path / "netns" / "ray-nsb-0123456789ab")
    steps = []
    monkeypatch.setattr(
        nitro_network,
        "apply",
        lambda ruleset, netns=None: steps.append(("nft", netns, ruleset)),
    )
    monkeypatch.setattr(
        nitro_network,
        "restore_node_table",
        lambda uid_range=None, running=0: steps.append(("node", uid_range, running)),
    )
    monkeypatch.setattr(
        nitro_network, "node_addresses", lambda subnet, link: list(_NODE)
    )
    owner = _FakeOwner(path, steps)
    nitro_network.update(
        lease,
        ["internet:80"],
        ["1.1.1.1"],
        owner,
        10,
        uid_range=(100, 199),
        link_subnet=ipaddress.ip_network("198.18.0.0/16"),
    )
    assert [step[:2] for step in steps] == [
        ("node", (100, 199)),
        ("nft", path),
        ("run", path),
    ]
    assert steps[0][2] == 1  # This sandbox's namespace.
    assert steps[1][2] == nitro_network.render_backstop(lease, (100, 199))
    assert "tcp dport 80 accept" in steps[2][2]
    assert f"add set inet {nitro_network.TABLE} {lease.connections}" not in steps[2][2]
    os.unlink(path)
    steps.clear()
    with pytest.raises(
        nitro_network.NetworkError, match="network namespace .* is gone"
    ):
        nitro_network.update(
            lease,
            ["internet"],
            ["1.1.1.1"],
            owner,
            10,
            link_subnet=ipaddress.ip_network("198.18.0.0/16"),
        )
    assert steps == []


def test_remove_takes_the_namespace_with_the_sandbox_s_tap_and_rules(
    tmp_path, monkeypatch
):
    lease = _lease()
    _netns_dirs(tmp_path, monkeypatch, namespaces=["ray-nsb-0123456789ab"])
    calls = []
    monkeypatch.setattr(nitro_network, "_ip", lambda *args: calls.append(args))

    def no_nft(ruleset):
        raise AssertionError("the node's table holds nothing of the sandbox")

    monkeypatch.setattr(nitro_network, "apply", no_nft)
    nitro_network.remove(lease)
    assert calls == [
        ("link", "delete", "dev", "rsv0123456789ab"),
        ("netns", "delete", "ray-nsb-0123456789ab"),
    ]


def test_remove_deletes_the_veth_of_a_namespace_whose_name_went_first(
    tmp_path, monkeypatch
):
    lease = _lease()
    _netns_dirs(tmp_path, monkeypatch, links=["rsv0123456789ab"])
    deleted = []
    monkeypatch.setattr(nitro_network, "delete_link", deleted.append)
    monkeypatch.setattr(
        nitro_network, "_ip", lambda *args: pytest.fail(f"ip {args} ran")
    )
    nitro_network.remove(lease)
    assert deleted == ["rsv0123456789ab"]


@pytest.mark.parametrize("probes", [[False, True], [True]])
def test_require_netns_says_why_and_tries_again_after_a_failure(monkeypatch, probes):
    results = list(probes)
    probed = []

    def probe():
        probed.append(True)
        ok = results.pop(0)
        return (True, "") if ok else (False, "Operation not permitted")

    monkeypatch.setattr(nitro_network, "_netns_probe", None)
    monkeypatch.setattr(nitro_network, "_probe_netns", probe)
    if not probes[0]:
        with pytest.raises(
            nitro_network.NetworkError,
            match="can't create one \\(Operation not permitted\\)",
        ):
            nitro_network.require_netns()
    nitro_network.require_netns()
    # Once it worked, it isn't tried again.
    nitro_network.require_netns()
    assert len(probed) == len(probes)


def test_remove_namespace_tries_both_and_reports_failures(tmp_path, monkeypatch):
    _netns_dirs(tmp_path, monkeypatch, namespaces=["ray-nsb-0123456789ab"])
    calls = []

    def ip(*args):
        calls.append(args[0])
        raise nitro_network.NetworkError(f"ip {' '.join(args)} failed: busy")

    monkeypatch.setattr(nitro_network, "_ip", ip)
    with pytest.raises(nitro_network.NetworkError, match="busy; ip netns delete"):
        nitro_network.remove_namespace("0123456789ab")
    assert calls == ["link", "netns"]
    with pytest.raises(ValueError):
        nitro_network.remove_namespace("../etc")


def test_namespace_suffixes_name_the_namespaces_and_veths(tmp_path, monkeypatch):
    _netns_dirs(
        tmp_path,
        monkeypatch,
        namespaces=["ray-nsb-0123456789ab", "ray-nsb-bad.name", "other"],
        links=["rsvaaaaaaaaaaaa", "rsn0123456789ab", "ens5", "lo"],
    )
    assert nitro_network.namespace_suffixes() == {"0123456789ab", "aaaaaaaaaaaa"}


def test_namespace_suffixes_without_a_netns_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(nitro_network, "NETNS_DIR", str(tmp_path / "none"))
    monkeypatch.setattr(nitro_network, "_NET_CLASS_DIR", str(tmp_path / "none"))
    assert nitro_network.namespace_suffixes() == set()


def test_libnftables_comes_from_a_system_directory_and_must_be_trusted(
    tmp_path, monkeypatch
):
    library = tmp_path / "lib" / nitro_network._LIBNFTABLES
    monkeypatch.setattr(nitro_network, "_libnftables", None)
    monkeypatch.setattr(nitro_network, "_LIBNFTABLES_DIRS", (str(library.parent),))
    with pytest.raises(nitro_network.NetworkError, match="needs libnftables.so.1"):
        nitro_network._load_libnftables()
    library.parent.mkdir()
    library.write_bytes(b"")
    library.chmod(0o666)
    with pytest.raises(nitro_network.NetworkError, match="only its owner may write"):
        nitro_network._load_libnftables()
    library.chmod(0o644)
    library.parent.chmod(0o777)
    try:
        with pytest.raises(nitro_network.NetworkError, match="must belong to root"):
            nitro_network._load_libnftables()
    finally:
        library.parent.chmod(0o755)
    assert nitro_network._libnftables is None


class _FakeLibnftables:
    def __init__(self):
        self.freed = []

    def nft_ctx_free(self, ctx):
        self.freed.append(ctx)


def test_an_owner_frees_its_context_once_and_then_refuses_to_run(monkeypatch):
    lib = _FakeLibnftables()
    monkeypatch.setattr(nitro_network, "_load_libnftables", lambda: lib)
    monkeypatch.setattr(nitro_network, "_in_netns", lambda path, func: func())
    owner = nitro_network.NftOwner("/run/netns/ray-nsb-0123456789ab", 1234, 99)
    assert not owner.closed
    owner.close()
    owner.close()
    assert lib.freed == [1234] and owner.closed
    with pytest.raises(nitro_network.NetworkError, match="is closed"):
        owner.run("add table inet probe\n")


def test_a_forked_child_closes_its_copy_of_an_owner_s_socket(monkeypatch):
    left, right = socket.socketpair()
    owner = nitro_network.NftOwner(
        "/run/netns/ray-nsb-0123456789ab", 1234, left.fileno()
    )
    nitro_network._owners.add(owner)
    try:
        pid = os.fork()
        if pid == 0:  # The child: its copy must be closed, the owner unusable.
            try:
                os.fstat(left.fileno())
                code = 1
            except OSError as err:
                code = 0 if err.errno == errno.EBADF and owner.closed else 2
            os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        # The parent's stays open.
        os.fstat(left.fileno())
        assert not owner.closed
    finally:
        nitro_network._owners.discard(owner)
        left.close()
        right.close()


def _libnftables_path():
    for directory in nitro_network._LIBNFTABLES_DIRS:
        path = os.path.join(directory, nitro_network._LIBNFTABLES)
        if os.path.exists(path):
            return path
    return None


def _can_make_namespaces():
    from shutil import which

    return (
        os.geteuid() == 0
        and which("ip", path=trust.SYSTEM_PATH) is not None
        and _nft_can_check()
        and nitro_network._probe_netns()[0]
    )


def _can_own_tables():
    return _can_make_namespaces() and _libnftables_path() is not None


def _run(*argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


@contextlib.contextmanager
def _test_namespace():
    """A network namespace that no sweep takes for a sandbox's."""
    name = f"ray-nsb-test-{os.getpid()}"
    assert _run("ip", "netns", "add", name).returncode == 0
    try:
        yield name, os.path.join(nitro_network.NETNS_DIR, name)
    finally:
        _run("ip", "netns", "delete", name)


@pytest.mark.skipif(
    not _can_own_tables(),
    reason="owned tables take root, network namespaces, nft, and libnftables",
)
def test_an_owner_on_a_real_kernel():
    t = nitro_network.TABLE
    with _test_namespace() as (name, path):

        def listing():
            return _run("ip", "netns", "exec", name, "nft", "list", "table", "inet", t)

        owner = nitro_network.NftOwner.open(path)
        try:
            owner.run(f"add table inet {t} {{ flags owner; }}\nadd chain inet {t} c\n")
            assert "flags owner" in listing().stdout
            # Another process can't change the table, and its flush skips it.
            other = _run(
                "ip", "netns", "exec", name, "nft", "add", "chain", "inet", t, "d"
            )
            assert other.returncode != 0
            assert "Operation not permitted" in other.stderr
            assert (
                _run("ip", "netns", "exec", name, "nft", "flush", "ruleset").returncode
                == 0
            )
            assert listing().returncode == 0
            # The owner itself must say the table is owned in every transaction.
            with pytest.raises(nitro_network.NetworkError, match="refused"):
                owner.run(f"add table inet {t}\nadd chain inet {t} e\n")
            fd = owner._fd
            assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
            ours = os.readlink(f"/proc/self/fd/{fd}")
            # Not passed on, even to a child that keeps descriptors.
            child = subprocess.Popen(["sleep", "30"], close_fds=False)
            try:
                theirs = {
                    os.readlink(f"/proc/{child.pid}/fd/{entry}")
                    for entry in os.listdir(f"/proc/{child.pid}/fd")
                }
            finally:
                child.kill()
                child.wait()
            assert ours not in theirs
        finally:
            owner.close()
        # The kernel deleted the table with the socket.
        assert listing().returncode != 0


@pytest.mark.skipif(
    not _can_own_tables(),
    reason="owned tables take root, network namespaces, nft, and libnftables",
)
def test_an_owner_refuses_a_descriptor_that_select_can_t_take():
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 1100:
        pytest.skip(f"RLIMIT_NOFILE's hard limit is {hard}")
    resource.setrlimit(
        resource.RLIMIT_NOFILE,
        (4096 if hard == resource.RLIM_INFINITY else min(hard, 4096), hard),
    )
    held = []
    try:
        with _test_namespace() as (_, path):
            # Every descriptor below 1024 in use, so the owner's socket gets
            # a larger one.
            while not held or held[-1] < nitro_network._FD_SETSIZE - 1:
                held.append(os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC))
            with pytest.raises(nitro_network.NetworkError, match="select"):
                nitro_network.NftOwner.open(path)
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@pytest.mark.skipif(
    not _can_own_tables(),
    reason="owned tables take root, network namespaces, nft, and libnftables",
)
def test_a_sandbox_s_rules_on_a_real_kernel():
    """On a real kernel, the sandbox's rules are its owner's, in its namespace.

    The test's node is a network namespace of its own, so the flush reaches
    nothing else.
    """
    lease = nitro_network.lease(
        ipaddress.ip_network("198.19.200.0/22"), 3, "f0e1d2c3b4a5"
    )
    veth = nitro_network.veth_name(lease)
    t, b = nitro_network.TABLE, nitro_network.BACKSTOP_TABLE
    link = ipaddress.ip_network("198.18.200.0/22")

    def listing(table, path=None):
        def nft():
            return _run("nft", "list", "table", "inet", table)

        return nitro_network._in_netns(path, nft) if path else nft()

    def node():
        if hasattr(os, "unshare"):  # Python 3.12 and later.
            os.unshare(os.CLONE_NEWNET)
        else:
            nitro_network._libc_call("unshare", 0x40000000)
        # As on a node, whose loopback is up, so its local routing table exists.
        assert _run("ip", "link", "set", "lo", "up").returncode == 0
        path, owner = nitro_network.install_netns(
            lease,
            ["internet:443"],
            ["1.1.1.1"],
            max_connections=10,
            uid_range=(100, 199),
            link_subnet=link,
            subnet=ipaddress.ip_network("198.19.200.0/22"),
        )
        try:
            assert os.path.exists(path)
            assert _run("ip", "link", "show", "dev", veth).returncode == 0
            owned = listing(t, path).stdout
            assert "flags owner" in owned and f"chain {lease.chain} " in owned
            assert "@node" in owned and "198.18.200.0/22" in owned
            assert "meta skuid 100-199 drop" in listing(b, path).stdout
            assert '"rsv*"' in listing(t).stdout
            assert lease.chain not in listing(t).stdout
            # A flush of the node's ruleset leaves the namespace's tables.
            assert _run("nft", "flush", "ruleset").returncode == 0
            assert listing(t).returncode != 0
            assert f"chain {lease.chain} " in listing(t, path).stdout
            # One in the namespace leaves the owned table, not the backstop.
            flush = nitro_network._in_netns(
                path, lambda: _run("nft", "flush", "ruleset")
            )
            assert flush.returncode == 0
            assert f"chain {lease.chain} " in listing(t, path).stdout
            assert listing(b, path).returncode != 0
            # An update puts both back, with the node's table.
            nitro_network.update(
                lease,
                ["internet:80"],
                ["1.1.1.1"],
                owner,
                10,
                uid_range=(100, 199),
                link_subnet=link,
                subnet=ipaddress.ip_network("198.19.200.0/22"),
            )
            assert "tcp dport 80 accept" in listing(t, path).stdout
            assert listing(b, path).returncode == 0
            assert '"rsv*"' in listing(t).stdout
            owner.close()
            # The owned table goes with its owner; the backstop stays.
            assert listing(t, path).returncode != 0
            assert listing(b, path).returncode == 0
        finally:
            owner.close()
            nitro_network.remove(lease)
        assert not os.path.exists(path)
        assert _run("ip", "link", "show", "dev", veth).returncode != 0

    nitro_network._on_own_thread(node)


# -- guest image -------------------------------------------------------------


def test_a_build_tool_that_hangs_fails_the_build(tmp_path, monkeypatch):
    modinfo = tmp_path / "modinfo"
    modinfo.write_text("#!/bin/sh\nexec sleep 30\n")
    modinfo.chmod(0o755)
    monkeypatch.setattr(guest_image, "_SYSTEM_PATH", str(tmp_path))
    monkeypatch.setattr(guest_image, "_TOOL_TIMEOUT_SECONDS", 0.5)
    with pytest.raises(
        guest_image.GuestImageError, match="modinfo didn't finish in 0.5 seconds"
    ):
        guest_image._probe_drivers("6.18.0", ["virtio_blk"])


def test_module_files_cover_what_the_agent_imports():
    files = guest_image._module_files(sys.executable)
    names = {os.path.basename(f) for f in files}
    for module in ("socketserver.py", "subprocess.py", "json", "selectors.py"):
        assert module in names or any(f"/{module}/" in f for f in files)
    assert any("/encodings/" in f and f.endswith("utf_8.py") for f in files)
    assert os.path.realpath(guest_agent.__file__) not in map(os.path.realpath, files)


# Serves one request of each kind with the agent in this process, run as the
# guest runs it (-I -S -B), then prints every module file it has loaded. The
# script imports nothing the agent doesn't.
_SERVE_EVERY_REQUEST = """
import os, socket, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import guest_agent as ga
agent = ga.Agent(root="/", cgroup_parent=None, guest=False)
def ask(message, payload=b"", ok=True):
    host, guest = socket.socketpair()
    with host, guest:
        ga.send_message(host, message, payload)
        agent.handle(guest)
        reply, _ = ga.recv_message(host)
    assert reply.get("ok", True) is ok, (message, reply)
work = sys.argv[2]
# init writes /etc/resolv.conf and /etc/hosts under the root: a scratch one
# here, so that a run as root leaves the host's alone.
agent.root = os.path.join(work, "root")
ask({"op": "init", "workdir": "/", "resolvers": ["192.0.2.53"], "hosts": ""})
agent.root = "/"
agent.workdir = work
ask({"op": "ping"})
ask({"op": "exec", "argv": ["/bin/sh", "-c", "echo out; echo err >&2; exit 3"], "timeout": 30})
ask({"op": "exec", "argv": ["/bin/sh", "-c", "echo both"], "combine_output": True})
ask({"op": "exec", "argv": ["/bin/sleep", "5"], "timeout": 0.2})
ask({"op": "exec", "argv": ["no-such-command"]})
# A malformed request, so that the agent's path for unexpected errors runs too.
ask({"op": "exec", "argv": ["true"], "timeout": []}, ok=False)
ask({"op": "write_file", "path": "f.bin", "timeout": 30}, b"data")
ask({"op": "write_file", "path": "f.bin", "append": True}, b"more")
ask({"op": "read_file", "path": "f.bin", "timeout": 30})
ask({"op": "read_file", "path": "/no/such/file"}, ok=False)
ask({"op": "format_disk"}, ok=False)
for module in list(sys.modules.values()):
    path = getattr(module, "__file__", None)
    if path:
        print(os.path.realpath(path))
"""


def test_the_image_holds_every_module_the_agent_loads_while_serving(tmp_path):
    # The guest has only the modules --print-module-files lists, so a module
    # imported on first use by some request would fail only in the guest.
    agent = os.path.realpath(guest_agent.__file__)
    staged = set(map(os.path.realpath, guest_image._module_files(sys.executable)))
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            _SERVE_EVERY_REQUEST,
            agent,
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    loaded = {line for line in result.stdout.splitlines() if line} - {agent}
    assert loaded <= staged, sorted(loaded - staged)
    # The launcher, a separate run of the agent, loads the same modules.
    assert any(path.endswith("/subprocess.py") for path in loaded)


def test_stage_lays_out_init_agent_and_bytecode(tmp_path):
    staging = str(tmp_path / "root")
    modules = guest_image._module_files(sys.executable)
    guest_image._stage(staging, sys.executable, modules, ["virtio_blk", "erofs"])
    init = (tmp_path / "root" / "init").read_text()
    assert init.startswith("#!/bin/bash")
    assert "for module in virtio_blk erofs; do" in init
    assert f"exec {sys.executable} -I -S -B /ray/guest_agent.py --pid1" in init
    assert os.access(tmp_path / "root" / "init", os.X_OK)
    agent = tmp_path / "root" / "ray" / "guest_agent.py"
    assert agent.read_bytes() == open(guest_agent.__file__, "rb").read()
    socketserver = next(m for m in modules if m.endswith("/socketserver.py"))
    staged = tmp_path / "root" / socketserver.lstrip("/")
    assert staged.is_file()
    assert list((staged.parent / "__pycache__").glob("socketserver.*.pyc"))


def test_build_needs_dracut(tmp_path, monkeypatch):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"MZ")
    # Only the system's directories count, not PATH.
    monkeypatch.setattr(guest_image, "_SYSTEM_PATH", str(tmp_path / "empty"))
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    (tmp_path / "dracut").write_text("#!/bin/sh\n")
    (tmp_path / "dracut").chmod(0o755)
    with pytest.raises(guest_image.GuestImageError, match="dracut"):
        guest_image.build_guest_image(
            str(tmp_path / "out"), kernel_release="6.18.0", kernel=str(kernel)
        )


@pytest.fixture
def fake_build_node(tmp_path, monkeypatch):
    """A node whose kernel, tools, and drivers are fakes, and whose dracut
    records its command line and writes a stand-in initrd. The interpreter,
    the module list, and the staging are real."""
    release = "6.18.0-test"
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"MZ kernel")
    (tmp_path / "modules" / release).mkdir(parents=True)
    monkeypatch.setattr(guest_image, "_MODULES_DIR", str(tmp_path / "modules"))
    # The fake tools aren't there to check.
    monkeypatch.setattr(
        guest_image.trust, "check_trusted_file", lambda path, what: path
    )
    monkeypatch.setattr(guest_image, "_PACKAGE_DATABASES", ())
    monkeypatch.setattr(guest_image, "_kernel_release", lambda: release)
    monkeypatch.setattr(guest_image, "default_kernel", lambda r=None: str(kernel))
    monkeypatch.setattr(
        guest_image.shutil, "which", lambda tool, path=None: f"/usr/bin/{tool}"
    )
    monkeypatch.setattr(
        guest_image,
        "_probe_drivers",
        lambda release, names: {name: "builtin" for name in names},
    )
    commands = []
    real_run = guest_image._run

    def run(command, timeout=guest_image._TOOL_TIMEOUT_SECONDS, executable=None):
        if os.path.basename(command[0]) != "dracut":
            return real_run(command, timeout, executable)
        assert executable == command[0]
        commands.append(list(command))
        with open(command[-1], "wb") as f:
            f.write(b"070701 initrd")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(guest_image, "_run", run)
    return release, kernel, commands


def test_the_default_image_is_built_once_with_dracut_settings_of_its_own(
    tmp_path, monkeypatch, fake_build_node
):
    release, kernel, commands = fake_build_node
    cache = tmp_path / "cache"
    directory = cache / guest_image.image_key(str(kernel), release)
    (directory / "ray-nitro-sandboxes-guest-killed").mkdir(
        parents=True
    )  # A killed build.

    image = guest_image.default_guest_image(str(cache))

    (argv,) = commands
    tmp = argv[argv.index("--tmpdir") + 1]
    # dracut's tree and configuration are in the build's own directory, so the
    # node's /etc/dracut.conf doesn't apply and a killed build leaves nothing.
    assert os.path.dirname(argv[argv.index("--conf") + 1]) == tmp
    assert os.path.dirname(argv[argv.index("--confdir") + 1]) == tmp
    for flag in ("--no-hostonly", "--reproducible", "--no-early-microcode"):
        assert flag in argv
    assert argv[argv.index("--kver") + 1] == release
    assert argv[argv.index("--include") + 2] == "/"
    installed = argv[argv.index("--install") + 1].split()
    assert installed[0] == os.path.realpath(guest_image._base_interpreter())
    assert {"/usr/bin/mount", "/usr/bin/modprobe", "/usr/bin/ip"} <= set(installed)
    assert "--add-drivers" not in argv  # Every driver is built in.
    assert not os.path.exists(tmp)
    assert sorted(os.listdir(directory)) == ["complete", "initrd.img", "vmlinuz"]
    assert guest_image._is_complete(str(directory))
    assert open(image.kernel, "rb").read() == b"MZ kernel"

    def no_tools(*args, **kwargs):
        raise AssertionError("ran a tool for a cached image")

    monkeypatch.setattr(guest_image, "_run", no_tools)
    assert guest_image.default_guest_image(str(cache)) == image


def test_a_build_s_files_ignore_the_umask(tmp_path, fake_build_node):
    old = os.umask(0o002)
    try:
        image = guest_image.build_guest_image(str(tmp_path / "out"))
    finally:
        os.umask(old)
    # The backend refuses an image that others can write.
    assert stat.S_IMODE(os.stat(tmp_path / "out").st_mode) == 0o755
    for path in (image.kernel, image.initrd):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o644


def test_a_build_refuses_paths_dracut_would_split(
    tmp_path, monkeypatch, fake_build_node
):
    release, kernel, commands = fake_build_node
    monkeypatch.setattr(
        guest_image.shutil,
        "which",
        lambda tool, path=None: (
            "/opt/my tools/ip" if tool == "ip" else f"/usr/bin/{tool}"
        ),
    )
    with pytest.raises(guest_image.GuestImageError, match="/opt/my tools/ip"):
        guest_image.build_guest_image(
            str(tmp_path / "out"), kernel_release=release, kernel=str(kernel)
        )
    assert commands == []


def test_a_build_needs_the_kernel_s_modules(tmp_path, fake_build_node):
    _, kernel, commands = fake_build_node
    with pytest.raises(guest_image.GuestImageError, match="aren't installed"):
        guest_image.build_guest_image(
            str(tmp_path / "out"), kernel_release="6.18.99", kernel=str(kernel)
        )
    assert commands == []


def test_a_tool_that_can_t_start_fails_the_build(tmp_path):
    with pytest.raises(guest_image.GuestImageError, match="can't run"):
        guest_image._run([str(tmp_path / "no-such-tool")])


def test_image_key_follows_the_kernel(tmp_path):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"one")
    first = guest_image.image_key(str(kernel), "6.18.0")
    assert guest_image.image_key(str(kernel), "6.18.0") == first
    assert guest_image.image_key(str(kernel), "6.18.1") != first
    kernel.write_bytes(b"other")
    os.utime(kernel, ns=(1, 1))
    assert guest_image.image_key(str(kernel), "6.18.0") != first


def test_image_key_follows_the_node_s_packages(tmp_path, monkeypatch):
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"one")
    database = tmp_path / "rpmdb.sqlite"
    database.write_bytes(b"1")
    monkeypatch.setattr(guest_image, "_PACKAGE_DATABASES", (str(database),))
    first = guest_image.image_key(str(kernel), "6.18.0")
    database.write_bytes(b"22")  # A package update.
    assert guest_image.image_key(str(kernel), "6.18.0") != first


def test_a_cached_image_counts_only_once_complete(tmp_path):
    (tmp_path / "vmlinuz").write_bytes(b"MZ")
    (tmp_path / "initrd.img").write_bytes(b"\x07\x07\x07")
    assert not guest_image._is_complete(str(tmp_path))
    guest_image._write_marker(str(tmp_path))
    assert guest_image._is_complete(str(tmp_path))
    (tmp_path / "initrd.img").write_bytes(b"\x07")  # Truncated.
    assert not guest_image._is_complete(str(tmp_path))


def test_a_tool_that_hangs_is_stopped_with_its_children(tmp_path):
    marker = tmp_path / "child-alive"
    script = f"(sleep 3; touch {marker}) & sleep 30"
    start = time.monotonic()
    with pytest.raises(guest_image.GuestImageError, match="didn't finish"):
        guest_image._run(["/bin/sh", "-c", script], timeout=0.5)
    assert time.monotonic() - start < 10
    time.sleep(4)
    assert not marker.exists()


if __name__ == "__main__":
    sys.exit(pytest.main(["-sv", __file__]))
