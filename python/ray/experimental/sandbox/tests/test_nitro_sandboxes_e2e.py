"""End-to-end tests of the Nitro Sandboxes backend on a real parent instance.

They run only with TEST_SANDBOX=1 and TEST_SANDBOX_NITRO_SANDBOXES=1, as root, on an EC2
instance that can run Nitro Sandboxes (see doc/source/core/sandboxes-nitro-sandboxes.md):
Firecracker 1.18+, a memory pool of at least 4 GiB, and for the network tests,
IPv4 forwarding and outbound internet access.
"""

import json
import os
import re
import socket
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from ray.experimental.sandbox._internal.nitro_sandboxes import (
    guest_agent,
    network as nitro_network,
    table_watch,
)
from ray.experimental.sandbox.backend import nitro_sandboxes
from ray.experimental.sandbox.backend.base import SandboxStatus
from ray.experimental.sandbox.config import DOCKER_DEFAULT_CAPABILITIES, SandboxConfig
from ray.experimental.sandbox.exceptions import (
    SandboxError,
    SandboxTimeoutError,
)
from ray.experimental.sandbox.runtime import SandboxRuntime

_DEFAULT_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim"
IMAGE = os.environ.get("TEST_SANDBOX_NITRO_SANDBOXES_IMAGE", _DEFAULT_IMAGE)
# A public file of at least 16 MiB, for the network rate limiter.
DOWNLOAD = os.environ.get(
    "TEST_SANDBOX_NITRO_SANDBOXES_DOWNLOAD_URL",
    "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip",
)

pytestmark = pytest.mark.skipif(
    os.environ.get("TEST_SANDBOX_NITRO_SANDBOXES") != "1"
    or not os.path.exists("/dev/nitro_enclaves"),
    reason="needs a Nitro Sandboxes parent instance and TEST_SANDBOX_NITRO_SANDBOXES=1",
)


def _slots_in_use():
    with open("/sys/class/misc/nitro_enclaves/pcie_slots_in_use") as f:
        return int(f.read())


@pytest.fixture(scope="module")
def backend():
    backend = nitro_sandboxes.NitroSandboxBackend()
    yield backend
    for sandbox_id in list(backend._sandboxes):
        backend.delete_sandbox(sandbox_id)


@pytest.fixture
def sandbox(backend):
    created = []

    def create(**kwargs):
        kwargs.setdefault("timeout_seconds", 120)
        sandbox_id = backend.create_sandbox(SandboxConfig(image=IMAGE, **kwargs))
        created.append(sandbox_id)
        return sandbox_id

    yield create
    for sandbox_id in created:
        backend.delete_sandbox(sandbox_id)


def _run(backend, sandbox_id, command, **kwargs):
    result = backend.exec_command(sandbox_id, command, **kwargs)
    assert result.exit_code == 0, (result.stdout, result.stderr)
    return result.stdout


def test_boots_a_vm_of_the_requested_size_on_the_image(backend, sandbox):
    before = _slots_in_use()
    sandbox_id = sandbox(cpu=2, memory="1Gi")
    assert _slots_in_use() == before + 1
    assert backend.get_status(sandbox_id) == SandboxStatus.RUNNING
    assert _run(backend, sandbox_id, "nproc").strip() == "2"
    mem_kib = int(
        _run(backend, sandbox_id, "awk '/MemTotal/ {print $2}' /proc/meminfo")
    )
    assert 700 * 1024 < mem_kib <= 1024 * 1024
    # PID 1 is Ray's guest agent: the sandbox runs its own kernel.
    assert "guest_agent.py" in _run(
        backend, sandbox_id, "tr '\\0' ' ' < /proc/1/cmdline"
    )
    if IMAGE == _DEFAULT_IMAGE:
        # The image's root, not the initrd's (built on the parent's distro).
        assert "Debian" in _run(backend, sandbox_id, "cat /etc/os-release")
    assert _run(backend, sandbox_id, "python3 -c 'print(6 * 7)'") == "42\n"
    assert _run(backend, sandbox_id, "id -u") == "0\n"
    # Root in the sandbox has gVisor's default capabilities, no more.
    status = _run(backend, sandbox_id, "grep -E '^Cap(Eff|Bnd):' /proc/self/status")
    caps = {
        k: int(v, 16) for k, v in (line.split(":\t") for line in status.splitlines())
    }
    expected = sum(
        1 << guest_agent.CAPABILITIES[c] for c in guest_agent.DEFAULT_CAPABILITIES
    )
    assert caps == {"CapEff": expected, "CapBnd": expected}


def test_files_and_writes_are_private(backend, sandbox):
    first, second = sandbox(), sandbox()
    backend.write_file(first, "/tmp/data/a.txt", b"one")
    _run(backend, first, "echo two >> /tmp/data/a.txt; touch /usr/local/lib/marker")
    assert backend.read_file(first, "/tmp/data/a.txt") == b"onetwo\n"
    with pytest.raises(SandboxError):
        backend.read_file(second, "/tmp/data/a.txt")
    assert backend.exec_command(second, "test -e /usr/local/lib/marker").exit_code == 1


def test_users_and_capabilities(backend, sandbox):
    caps = [c for c in DOCKER_DEFAULT_CAPABILITIES if c != "CAP_DAC_OVERRIDE"]
    sandbox_id = sandbox(capabilities=caps)
    _run(backend, sandbox_id, "useradd -m alice")
    assert _run(backend, sandbox_id, "id -un", user="alice") == "alice\n"
    assert _run(backend, sandbox_id, "echo $HOME", user="alice") == "/home/alice\n"
    # Without CAP_DAC_OVERRIDE, root can't read a file it may not.
    _run(
        backend,
        sandbox_id,
        "touch /tmp/secret && chmod 600 /tmp/secret && chown alice /tmp/secret",
    )
    assert backend.exec_command(sandbox_id, "cat /tmp/secret").exit_code != 0


def test_timeout_and_disk_cap(backend, sandbox):
    sandbox_id = sandbox(disk="256Mi")
    start = time.monotonic()
    with pytest.raises(SandboxTimeoutError):
        backend.exec_command(sandbox_id, "sleep 60 & sleep 60", timeout=2)
    assert time.monotonic() - start < 20
    # A child that left the command's session dies with it too: the exec's
    # cgroup holds it.
    with pytest.raises(SandboxTimeoutError):
        backend.exec_command(
            sandbox_id, "setsid sh -c 'sleep 4; touch /escaped' & sleep 60", timeout=2
        )
    time.sleep(5)
    assert _run(backend, sandbox_id, "test -e /escaped && echo ran || echo killed") == (
        "killed\n"
    )
    result = backend.exec_command(sandbox_id, "dd if=/dev/zero of=/big bs=1M count=512")
    assert result.exit_code != 0 and "No space left" in result.stderr
    assert _run(backend, sandbox_id, "echo alive") == "alive\n"


def test_no_network_by_default(backend, sandbox):
    sandbox_id = sandbox()
    assert _run(backend, sandbox_id, "ls /sys/class/net").split() == ["lo"]


PROBE = textwrap.dedent(
    """
    import socket, sys, urllib.request
    try:
        urllib.request.urlopen(sys.argv[1], timeout=5).read(); print("ok")
    except Exception as err:
        print("blocked", type(err).__name__)
    """
)


def _forwarding() -> bool:
    try:
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


# A TCP connect: an HTTP request to an address that drops it, or to a listener
# that never answers, would time out either way.
CONNECT = textwrap.dedent(
    """
    import socket, sys
    try:
        socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)
        print("ok")
    except OSError as err:
        print("blocked", type(err).__name__)
    """
)


@pytest.mark.skipif(
    not _forwarding(), reason="network='public' needs IPv4 forwarding on the parent"
)
def test_public_network_and_egress_allowlist(backend, sandbox, monkeypatch):
    sandbox_id = sandbox(network="public")

    def probe(url):
        return _run(backend, sandbox_id, ["python3", "-c", PROBE, url])

    def connect(host, port):
        return _run(backend, sandbox_id, ["python3", "-c", CONNECT, host, str(port)])

    assert probe("https://checkip.amazonaws.com") == "ok\n"
    start = time.monotonic()
    assert probe("http://169.254.169.254/latest/meta-data/").startswith("blocked")
    assert time.monotonic() - start < 4  # Rejected, not dropped.
    # The denylist, read again on each update, wins over the allowlist.
    address = socket.gethostbyname("checkip.amazonaws.com")
    backend.set_egress_allowlist(sandbox_id, [f"{address}/32"])
    assert connect(address, 443) == "ok\n"
    monkeypatch.setenv("RAY_SANDBOX_EGRESS_DENY", f"{address}/32")
    backend.set_egress_allowlist(sandbox_id, [f"{address}/32"])
    assert connect(address, 443).startswith("blocked")
    monkeypatch.delenv("RAY_SANDBOX_EGRESS_DENY")
    # The parent's own services are out of reach, whatever the allowlist says.
    gateway = backend._sandboxes[sandbox_id]["lease"].gateway
    with socket.create_server(("0.0.0.0", 0)) as listener:
        port = listener.getsockname()[1]
        backend.set_egress_allowlist(sandbox_id, [f"{gateway}/32"])
        assert connect(gateway, port).startswith("blocked")
    backend.set_egress_allowlist(sandbox_id, [])
    assert probe("https://checkip.amazonaws.com").startswith("blocked")
    # DNS stays open.
    assert (
        _run(
            backend,
            sandbox_id,
            [
                "python3",
                "-c",
                "import socket; print(bool(socket.gethostbyname('aws.amazon.com')))",
            ],
        )
        == "True\n"
    )


@pytest.mark.parametrize("gone", ["table", "output"])
def test_a_changed_table_fails_closed(backend, sandbox, gone, caplog):
    sandbox_id = sandbox(network="public")
    namespaced = bool(backend._sandboxes[sandbox_id].get("netns"))
    probe = ["python3", "-c", PROBE, "https://checkip.amazonaws.com"]
    assert _run(backend, sandbox_id, probe) == "ok\n"
    table = f"inet {nitro_network.TABLE}"
    # In one transaction, so that the table's watch sees one change. A base
    # chain goes only once it's empty.
    change = (
        f"delete table {table}\n"
        if gone == "table"
        else f"flush chain {table} output\ndelete chain {table} output\n"
    )
    caplog.clear()
    subprocess.run(["nft", "-f", "-"], input=change, text=True, check=True)
    # The table's watch fails closed once nft commits the change: it adds the
    # base chains back and logs the risk. Without its subscription to nftables'
    # change notifications, it checks every few seconds.
    deadline = time.monotonic() + 3 * table_watch.POLL_SECONDS
    while True:
        logged = [
            record.getMessage()
            for record in caplog.records
            if "added the table's base chains back" in record.getMessage()
        ]
        if logged or time.monotonic() > deadline:
            break
        time.sleep(0.1)
    assert len(logged) == 1, logged
    # The watch answers no call, so it doesn't ask for a retry.
    assert "Try the call again" not in logged[0]
    if gone == "output":
        assert "so each sandbox keeps the rules it had" in logged[0]
    elif namespaced:
        assert "kept their rules, so their traffic leaves the node again" in logged[0]
    else:
        # Its rules went with the table, and come back from its record.
        assert "the rules it installed for each sandbox, so each has its " in (
            logged[0]
        )
    backend._check_node_table()
    # Each way, the sandbox has its own rules again, and they still decide.
    assert _run(backend, sandbox_id, probe) == "ok\n"
    backend.set_egress_allowlist(sandbox_id, [])
    assert _run(backend, sandbox_id, probe).startswith("blocked")
    backend.delete_sandbox(sandbox_id)
    sandbox_id = sandbox(network="public")
    assert _run(backend, sandbox_id, probe) == "ok\n"


def test_a_restored_ruleset_doesn_t_widen_an_allowlist(backend, sandbox, caplog):
    """A firewall service that restores a ruleset saved before an allowlist
    change: the table's rules then differ from the record, and the watch
    rewrites them."""
    sandbox_id = sandbox(network="public")
    namespaced = bool(backend._sandboxes[sandbox_id].get("netns"))
    probe = ["python3", "-c", PROBE, "https://checkip.amazonaws.com"]
    assert _run(backend, sandbox_id, probe) == "ok\n"
    saved = subprocess.run(
        ["nft", "list", "ruleset"], capture_output=True, text=True, check=True
    ).stdout
    backend.set_egress_allowlist(sandbox_id, [])
    assert _run(backend, sandbox_id, probe).startswith("blocked")
    caplog.clear()
    # One transaction, as a firewall service's reload makes it.
    subprocess.run(
        ["nft", "-f", "-"], input="flush ruleset\n" + saved, text=True, check=True
    )
    if not namespaced:
        # The saved ruleset holds the sandbox's old rules.
        deadline = time.monotonic() + 3 * table_watch.POLL_SECONDS
        while True:
            logged = [
                record.getMessage()
                for record in caplog.records
                if "rewrote the table with the rules it installed"
                in record.getMessage()
            ]
            if logged or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        assert len(logged) == 1, logged
        assert "differs from the rules that Ray installed" in logged[0]
    # In a namespace of its own, the node's ruleset never held its rules.
    assert _run(backend, sandbox_id, probe).startswith("blocked")
    backend.delete_sandbox(sandbox_id)


def _connects_as(uid, address, port):
    """Whether a process of ``uid`` on the node opens a TCP connection."""
    # The address goes as bytes: for a str, getaddrinfo imports the idna
    # codec on first use, which fails once the uid can't read the
    # interpreter's library, as under a home directory at mode 750.
    code = (
        "import os, socket, sys\n"
        f"os.setgroups([]); os.setgid({uid}); os.setuid({uid})\n"
        "try:\n"
        f"    socket.create_connection(({address.encode()!r}, {port}), timeout=5).close()\n"
        "except OSError as err:\n"
        "    sys.exit(f'refused: {err}')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True
    )
    if result.returncode == 0:
        return True
    if result.stderr.startswith("refused: "):
        return False
    # Anything else, such as a failed setuid, says nothing about the network.
    raise AssertionError(f"The probe as uid {uid} failed: {result.stderr.strip()}")


def test_the_sandboxes_uids_send_nothing_from_the_node(backend, sandbox):
    settings = nitro_sandboxes.NitroSettings.from_env()
    sandbox(network="public")
    imds = ("169.254.169.254", 80)
    # A uid outside the range is the control: where it can't reach the
    # instance metadata service either, the check below says nothing.
    if not _connects_as(65534, *imds):
        pytest.skip("No process on this node reaches the instance metadata service")
    assert not _connects_as(settings.uid_first, *imds)
    assert not _connects_as(settings.uid_last, *imds)


def test_concurrent_public_creates_on_a_node_without_the_table(backend, sandbox):
    # As on a node that just booted: no table, and no network="public"
    # sandbox. Each create may be the one that installs the table, and the
    # second checks for it while the first still boots.
    assert not any(meta.get("lease") for meta in backend._sandboxes.values())
    subprocess.run(
        ["nft", "delete", "table", "inet", nitro_network.TABLE], capture_output=True
    )
    created, errors = [], []

    def create():
        try:
            created.append(sandbox(network="public"))
        except Exception as err:
            errors.append(err)

    threads = [threading.Thread(target=create) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors, errors
    assert len(created) == 2
    for sandbox_id in created:
        assert (
            _run(
                backend,
                sandbox_id,
                ["python3", "-c", PROBE, "https://checkip.amazonaws.com"],
            )
            == "ok\n"
        )
        assert _run(
            backend,
            sandbox_id,
            ["python3", "-c", PROBE, "http://169.254.169.254/latest/meta-data/"],
        ).startswith("blocked")


READ = """
import sys, urllib.request
left = int(sys.argv[2])
with urllib.request.urlopen(sys.argv[1], timeout=60) as r:
    while left > 0:
        chunk = r.read(min(left, 1 << 16))
        if not chunk:
            break
        left -= len(chunk)
print("short" if left > 0 else "ok")
"""


def test_rate_limiters_slow_the_disks_and_the_network(backend, sandbox, monkeypatch):
    mib = 1 << 20
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_DISK_BANDWIDTH", "8Mi")
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_NETWORK_BANDWIDTH", "2Mi")
    sandbox_id = sandbox(network="public")
    path = os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    with open(path) as f:
        config = json.load(f)
    limiter = {"bandwidth": {"size": 8 * mib, "refill_time": 1000}}
    assert [d["rate_limiter"] for d in config["drives"]] == [limiter, limiter]
    # Each bucket starts full, so the first second's worth goes at once.
    start = time.monotonic()
    _run(
        backend,
        sandbox_id,
        "dd if=/dev/zero of=/root/f bs=1M count=40 conv=fsync status=none",
    )
    assert time.monotonic() - start > 0.8 * (40 - 8) / 8
    start = time.monotonic()
    assert (
        _run(backend, sandbox_id, ["python3", "-c", READ, DOWNLOAD, str(10 * mib)])
        == "ok\n"
    )
    assert time.monotonic() - start > 0.8 * (10 - 2) / 2


def _firecracker_pid(sandbox_id):
    path = os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.pid")
    with open(path) as f:
        return int(f.read().split()[0])


def _status(pid):
    with open(f"/proc/{pid}/status") as f:
        return dict(line.rstrip("\n").split(":\t", 1) for line in f if ":\t" in line)


_CAP_SYS_PTRACE = 19


def _has_cap(cap):
    return bool(int(_status("self")["CapEff"], 16) >> cap & 1)


def _limits(pid):
    with open(f"/proc/{pid}/limits") as f:
        return {
            m.group(1).strip(): m.group(2)
            for m in (re.match(r"(.{25})\s*(\S+)", line) for line in f.readlines()[1:])
            if m
        }


def test_firecracker_runs_unprivileged_and_limited(backend, sandbox):
    settings = nitro_sandboxes.NitroSettings.from_env()
    sandbox_id = sandbox(disk="1Gi", network="public")
    meta = backend._sandboxes[sandbox_id]
    pid = _firecracker_pid(sandbox_id)
    status = _status(pid)
    uid = meta["uid"]
    assert settings.uid_first <= uid <= settings.uid_last
    assert status["Uid"].split() == [str(uid)] * 4
    assert status["Gid"].split() == [str(uid)] * 4
    assert status["CapEff"] == status["CapPrm"] == "0000000000000000"
    assert status["NoNewPrivs"] == "1"
    assert status["Seccomp"] == "2"
    # The filters of this process, the launcher's io_uring filter, and the
    # one that Firecracker installs on its main thread.
    own = int(_status("self").get("Seccomp_filters", "0"))
    assert int(status["Seccomp_filters"]) == own + 2
    limits = _limits(pid)
    assert limits["Max file size"] == str(1 << 30)
    assert limits["Max open files"] == str(settings.firecracker_files)
    assert limits["Max core file size"] == "0"
    assert limits["Max processes"] == str(settings.firecracker_pids)
    vm_dir = meta["vm_dir"]
    assert os.stat(vm_dir).st_uid == uid
    assert os.stat(os.path.join(vm_dir, "scratch.ext4")).st_uid == uid
    owner = f"/sys/class/net/{meta['lease'].tap}/owner"
    if meta.get("netns"):
        # The TAP is in the sandbox's network namespace, whose sysfs
        # ip netns exec mounts. It takes the namespace's name, not its path.
        owner = subprocess.run(
            ["ip", "netns", "exec", os.path.basename(meta["netns"]), "cat", owner],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    else:
        with open(owner) as f:
            owner = f.read()
    assert owner.strip() == str(uid)
    cgroup = meta["cgroup"]
    if cgroup is not None:
        with open(f"/proc/{pid}/cgroup") as f:
            assert (
                f.read().strip() == f"0::/{nitro_sandboxes._CGROUP_PARENT}/{sandbox_id}"
            )
        with open(os.path.join(cgroup, "pids.max")) as f:
            assert f.read().strip() == str(settings.firecracker_pids)
        with open(os.path.join(cgroup, "memory.max")) as f:
            assert f.read().strip() == str(settings.firecracker_memory)
    # The sandbox works, and its files go away with it.
    assert _run(backend, sandbox_id, "echo ok") == "ok\n"
    backend.delete_sandbox(sandbox_id)
    assert not os.path.exists(os.path.dirname(vm_dir))
    if cgroup is not None:
        assert not os.path.exists(cgroup)


def test_firecracker_runs_in_its_directory(backend, sandbox):
    # Root reads another user's root, cwd, exe, and namespaces only with
    # CAP_SYS_PTRACE, which a container, such as a Kubernetes Pod's, may not
    # have.
    if not _has_cap(_CAP_SYS_PTRACE):
        pytest.skip("Reading another user's /proc/<pid>/root needs CAP_SYS_PTRACE")
    settings = nitro_sandboxes.NitroSettings.from_env()
    sandbox_id = sandbox()
    vm_dir = backend._sandboxes[sandbox_id]["vm_dir"]
    pid = _firecracker_pid(sandbox_id)
    if settings.jailer:
        # The jailer pivots into vm_dir in a mount namespace of its own, so
        # Firecracker's root is vm_dir, which it names "/".
        assert os.path.samestat(os.stat(f"/proc/{pid}/root"), os.stat(vm_dir))
        assert os.readlink(f"/proc/{pid}/ns/mnt") != os.readlink("/proc/self/ns/mnt")
        assert os.readlink(f"/proc/{pid}/exe") == "/firecracker"
    else:
        assert os.readlink(f"/proc/{pid}/cwd") == vm_dir
        assert os.readlink(f"/proc/{pid}/root") == "/"


def test_dev_holds_only_the_usual_devices(backend, sandbox):
    sandbox_id = sandbox()
    names = _run(backend, sandbox_id, "ls /dev").split()
    assert "vda" not in names and "vdb" not in names
    assert {"null", "zero", "full", "random", "urandom", "tty", "pts", "shm"} <= set(
        names
    )
    assert (
        _run(backend, sandbox_id, "head -c 3 /dev/zero | wc -c; echo x > /dev/null")
        == "3\n"
    )


@pytest.mark.parametrize("ends", ["delete", "ttl"])
def test_a_command_without_timeout_ends_with_the_sandbox(backend, ends):
    runtime = SandboxRuntime(backend=backend)
    sandbox_id = runtime.create(
        image=IMAGE,
        timeout_seconds=120,
        ttl_seconds=5 if ends == "ttl" else None,
    )
    raised = []

    def run():
        try:
            runtime.exec(sandbox_id, "sleep infinity")
        except Exception as err:
            raised.append(err)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    time.sleep(2)
    assert thread.is_alive()
    start = time.monotonic()
    if ends == "delete":
        runtime.delete(sandbox_id)
    thread.join(30)
    assert not thread.is_alive(), "exec still waits after the sandbox ended"
    if ends == "delete":
        assert time.monotonic() - start < 10
    assert raised and isinstance(raised[0], SandboxError)


def test_delete_frees_the_slot(backend):
    before = _slots_in_use()
    sandbox_id = backend.create_sandbox(SandboxConfig(image=IMAGE, timeout_seconds=120))
    assert _slots_in_use() == before + 1
    backend.delete_sandbox(sandbox_id)
    assert _slots_in_use() == before
    assert not os.path.exists(os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id))


def test_reclaim_after_the_owner_dies(backend):
    before = _slots_in_use()
    # A process that creates a sandbox and dies without deleting it, in a
    # session of its own, so Firecracker outlives it as it would a crashed
    # owner that wasn't a Ray worker.
    script = textwrap.dedent(
        f"""
        import os
        from ray.experimental.sandbox.backend import nitro_sandboxes
        from ray.experimental.sandbox.config import SandboxConfig
        b = nitro_sandboxes.NitroSandboxBackend()
        print(b.create_sandbox(SandboxConfig(image={IMAGE!r}, timeout_seconds=120)), flush=True)
        os._exit(0)
        """
    )
    sandbox_id = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
        start_new_session=True,
    ).stdout.strip()
    assert _slots_in_use() == before + 1
    assert sandbox_id in backend.reclaim_unowned()
    deadline = time.monotonic() + 10
    while _slots_in_use() != before and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _slots_in_use() == before
    assert not os.path.exists(os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id))


if __name__ == "__main__":
    sys.exit(pytest.main(["-sv", __file__]))
