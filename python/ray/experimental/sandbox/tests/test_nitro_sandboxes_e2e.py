"""End-to-end tests of the Nitro Sandboxes backend on a real parent instance.

They run only with TEST_SANDBOX=1 and TEST_SANDBOX_NITRO_SANDBOXES=1, as root, on an EC2
instance that can run Nitro Sandboxes (see doc/source/core/sandboxes-nitro-sandboxes.md):
Firecracker 1.18+, a memory pool of at least 4 GiB, and for the network tests,
IPv4 forwarding and outbound internet access.
"""

import json
import os
import re
import select
import signal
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
)
from ray.experimental.sandbox.backend import nitro_sandboxes
from ray.experimental.sandbox.backend.base import SandboxStatus
from ray.experimental.sandbox.config import DOCKER_DEFAULT_CAPABILITIES, SandboxConfig
from ray.experimental.sandbox.exceptions import (
    SandboxError,
    SandboxFileTooLargeError,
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


def test_output_and_reads_keep_to_their_limits(backend, sandbox):
    sandbox_id = sandbox()
    big = "head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2"
    result = backend.exec_command(sandbox_id, big, max_output_bytes=10)
    assert (result.exit_code, result.stdout, result.stderr) == (0, "\0" * 11, "\0" * 11)
    _run(backend, sandbox_id, "head -c 100 /dev/zero > /tmp/f")
    assert backend.read_file(sandbox_id, "/tmp/f", max_bytes=100) == b"\0" * 100
    with pytest.raises(SandboxFileTooLargeError):
        backend.read_file(sandbox_id, "/tmp/f", max_bytes=99)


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


_needs_forwarding = pytest.mark.skipif(
    not _forwarding(), reason="network='public' needs IPv4 forwarding on the parent"
)


def _node_address():
    """The node's own address on its default route."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        # A UDP connect sends nothing: it only picks the route.
        udp.connect(("192.0.2.1", 9))
        return udp.getsockname()[0]


def _nft_in(netns, *args, check=False):
    """nft in a sandbox's namespace, from this process."""
    return subprocess.run(
        ["ip", "netns", "exec", netns, "nft", *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _connect(backend, sandbox_id, address, port):
    return _run(backend, sandbox_id, ["python3", "-c", CONNECT, address, str(port)])


@_needs_forwarding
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
    # The parent's own services are out of reach, whatever the allowlist says:
    # its address, and the sandbox's gateway, in the sandbox's namespace.
    node = _node_address()
    gateway = backend._sandboxes[sandbox_id]["lease"].gateway
    with socket.create_server(("0.0.0.0", 0)) as listener:
        port = listener.getsockname()[1]
        backend.set_egress_allowlist(sandbox_id, [f"{node}/32", f"{gateway}/32"])
        assert connect(node, port).startswith("blocked")
        # Dropped: a refusal would mean the packet reached the namespace.
        assert connect(gateway, port) == "blocked TimeoutError\n"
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


@_needs_forwarding
def test_a_sandbox_s_rules_belong_to_the_process_that_created_it(backend, sandbox):
    sandbox_id = sandbox(network="public")
    netns = nitro_network.netns_name(backend._sandboxes[sandbox_id]["lease"])
    tables = _nft_in(netns, "list", "tables", check=True).stdout
    assert f"table inet {nitro_network.TABLE}\n" in tables
    assert f"table inet {nitro_network.BACKSTOP_TABLE}\n" in tables
    # Another process, root included, can't change the owned table.
    changed = _nft_in(netns, "add", "chain", "inet", nitro_network.TABLE, "extra")
    assert changed.returncode != 0
    assert "Operation not permitted" in changed.stderr
    # Nor can a backend in another process change the sandbox's allowlist.
    script = textwrap.dedent(
        f"""
        from ray.experimental.sandbox.backend import nitro_sandboxes
        try:
            nitro_sandboxes.NitroSandboxBackend().set_egress_allowlist(
                {sandbox_id!r}, []
            )
        except Exception as err:
            print(type(err).__name__)
        """
    )
    other = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    assert other.stdout == "SandboxNotFoundError\n"
    # This process can.
    probe = ["python3", "-c", PROBE, "https://checkip.amazonaws.com"]
    assert _run(backend, sandbox_id, probe) == "ok\n"
    backend.set_egress_allowlist(sandbox_id, [])
    assert _run(backend, sandbox_id, probe).startswith("blocked")


@_needs_forwarding
def test_a_flushed_ruleset_in_the_namespace_leaves_the_owned_rules(backend, sandbox):
    allowed = socket.gethostbyname("checkip.amazonaws.com")
    denied = socket.gethostbyname("aws.amazon.com")
    assert allowed != denied
    sandbox_id = sandbox(network="public", cidr_allowlist=[f"{allowed}/32"])
    netns = nitro_network.netns_name(backend._sandboxes[sandbox_id]["lease"])
    node = _node_address()
    with socket.create_server(("0.0.0.0", 0)) as listener:
        port = listener.getsockname()[1]
        # The node's listener answers the node.
        socket.create_connection((node, port), 5).close()
        # As a process that joins the namespace could: the flush skips the
        # owned table and takes the backstop.
        _nft_in(netns, "flush", "ruleset", check=True)
        tables = _nft_in(netns, "list", "tables", check=True).stdout
        assert tables == f"table inet {nitro_network.TABLE}\n"
        assert _connect(backend, sandbox_id, allowed, 443) == "ok\n"
        assert _connect(backend, sandbox_id, denied, 443).startswith("blocked")
        assert _connect(backend, sandbox_id, node, port).startswith("blocked")
    # The next allowlist change writes the backstop again.
    backend.set_egress_allowlist(sandbox_id, [f"{allowed}/32"])
    tables = _nft_in(netns, "list", "tables", check=True).stdout
    assert f"table inet {nitro_network.BACKSTOP_TABLE}\n" in tables


@_needs_forwarding
def test_a_flushed_node_ruleset_cuts_egress_until_the_next_create(
    backend, sandbox, caplog
):
    # An address the node gets before the sandboxes start, in TEST-NET-1.
    extra = "192.0.2.77"
    subprocess.run(["ip", "address", "add", f"{extra}/32", "dev", "lo"], check=True)
    try:
        first = sandbox(network="public")
        second = sandbox(network="public")
        other = backend._sandboxes[second]
        other_link, _ = nitro_network.link_addresses(
            other["lease"], other["link_subnet"]
        )
        node = _node_address()
        probe = ["python3", "-c", PROBE, "https://checkip.amazonaws.com"]
        with socket.create_server(("0.0.0.0", 0)) as listener:
            port = listener.getsockname()[1]
            # Every one answers the node.
            for address in (node, extra, other_link):
                socket.create_connection((address, port), 5).close()
            backend.set_egress_allowlist(
                first,
                [
                    "internet",
                    f"{node}/32",
                    f"{extra}/32",
                    f"{other_link}/32",
                    f"{other['lease'].address}/32",
                ],
            )
            assert _run(backend, first, probe) == "ok\n"
            subprocess.run(["nft", "flush", "ruleset"], check=True)
            # The sandbox's own rules still keep it from the node and the
            # other sandbox, whatever its allowlist says.
            for address in (node, extra, other_link):
                assert _connect(backend, first, address, port).startswith("blocked")
            # Dropped: a refusal would mean the packet reached the guest.
            assert (
                _connect(backend, first, other["lease"].address, port)
                == "blocked TimeoutError\n"
            )
            # Without the node's table, nothing it sends leaves the node.
            assert _run(backend, first, probe).startswith("blocked")
        caplog.clear()
        # The next create writes the node's table again, and says what changed.
        sandbox(network="public")
        logged = [
            record.getMessage()
            for record in caplog.records
            if "changed while" in record.getMessage()
        ]
        assert len(logged) == 1, logged
        assert "Ray wrote it again" in logged[0]
        assert _run(backend, first, probe) == "ok\n"
    finally:
        subprocess.run(["ip", "address", "del", f"{extra}/32", "dev", "lo"])


@_needs_forwarding
def test_a_public_sandbox_s_rules_go_with_its_owner(backend):
    # A process that creates a sandbox, forks a child that outlives it, and is
    # killed, in a session of its own, so that Firecracker under the jailer
    # outlives it too.
    script = textwrap.dedent(
        f"""
        import os, time
        from ray.experimental.sandbox.backend import nitro_sandboxes
        from ray.experimental.sandbox.config import SandboxConfig
        b = nitro_sandboxes.NitroSandboxBackend()
        config = SandboxConfig(image={IMAGE!r}, network="public", timeout_seconds=120)
        sandbox_id = b.create_sandbox(config)
        r, w = os.pipe()
        child = os.fork()
        if child == 0:
            # The at-fork handlers ran before this line.
            os.write(w, b"x")
            time.sleep(600)
            os._exit(0)
        os.read(r, 1)
        print(sandbox_id, child, flush=True)
        time.sleep(600)
        """
    )
    owner = subprocess.Popen(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    child = None
    try:
        ready, _, _ = select.select([owner.stdout], [], [], 300)
        assert ready, "The sandbox wasn't created in time"
        sandbox_id, child = owner.stdout.readline().split()
        child = int(child)
        root = os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id)
        with open(os.path.join(root, nitro_sandboxes._OWNER_FILE)) as f:
            suffix = json.load(f)["tap"][len(nitro_network.TAP_PREFIX) :]
        netns = nitro_network.NETNS_PREFIX + suffix
        owned = ("list", "table", "inet", nitro_network.TABLE)
        assert _nft_in(netns, *owned).returncode == 0
        owner.kill()
        owner.wait()
        # The kernel deletes the owned table when the owner's socket closes,
        # though the forked child still runs: it closed its copies of the
        # socket and of the owner file at the fork. The backstop drops what
        # the TAP sends until a reclaim, which needn't wait for the child.
        deadline = time.monotonic() + 10
        while _nft_in(netns, *owned).returncode == 0:
            assert time.monotonic() < deadline, "The owned table outlived its owner"
            time.sleep(0.1)
        os.kill(child, 0)
        backstop = ("list", "table", "inet", nitro_network.BACKSTOP_TABLE)
        assert _nft_in(netns, *backstop).returncode == 0
        assert sandbox_id in backend.reclaim_unowned()
        os.kill(child, 0)
        assert netns not in os.listdir(nitro_network.NETNS_DIR)
        assert not os.path.exists(
            os.path.join("/sys/class/net", nitro_network.VETH_PREFIX + suffix)
        )
    finally:
        if owner.poll() is None:
            owner.kill()
            owner.wait()
        if child is not None:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass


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
    # sandbox. Each create writes the node's table, the second while the
    # first still boots.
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
