"""Tests of the Nitro Sandboxes backend that need no Nitro parent.

A fake Firecracker stands in for the VM: it reads the configuration the
backend writes, answers Firecracker's vsock handshake on the configured Unix
socket, and serves Ray's real guest agent behind it, without a chroot. So the
backend's create, exec, file, status, teardown, and reclaim paths run as they
do on a parent, short of the VM itself.
"""

import dataclasses
import fcntl
import glob
import json
import os
import resource
import shutil
import signal
import stat as stat_module
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types

import pytest

from ray.experimental.sandbox._internal.nitro_sandboxes import (
    guest_agent,
    network as nitro_network,
    trust,
)
from ray.experimental.sandbox.backend import nitro_sandboxes
from ray.experimental.sandbox.backend.base import SandboxStatus
from ray.experimental.sandbox.backend.registry import resolve_backend_factory
from ray.experimental.sandbox.config import SandboxConfig
from ray.experimental.sandbox.exceptions import (
    SandboxCreationError,
    SandboxError,
    SandboxExecError,
    SandboxNotFoundError,
    SandboxTimeoutError,
)
from ray.experimental.sandbox.runtime import SandboxRuntime

# The real table check, which the node fixture replaces.
_CHECK_TABLE = nitro_network.check_table

_FAKE_FIRECRACKER = """
import json, os, socketserver, sys, time
sys.path.insert(0, {agent_dir!r})
import guest_agent

args = sys.argv[1:]
if "--version" in args:
    print("Firecracker v" + os.environ.get("FAKE_FC_VERSION", "1.18.0"))
    sys.exit(0)
with open(args[args.index("--config-file") + 1]) as f:
    config = json.load(f)
print("fake firecracker", " ".join(args), flush=True)
# Some of the rules the real one checks for Nitro Sandboxes.
machine = config["machine-config"]
placement = (config.get("enclave") or {{}}).get("numa_nodes") or []
problems = []
if "drives" not in config:
    problems.append("no drives")
if machine["mem_size_mib"] % 2 or "smt" in machine:
    problems.append("machine-config")
if placement and (
    sum(n["vcpu_count"] for n in placement) != machine["vcpu_count"]
    or sum(n["mem_size_mib"] for n in placement) != machine["mem_size_mib"]
    or [n["parent_numa"] for n in placement]
    != sorted({{n["parent_numa"] for n in placement}})
):
    problems.append("numa_nodes")
if problems:
    print("Error: invalid configuration:", problems, flush=True)
    sys.exit(1)
mode = os.environ.get("FAKE_FC_MODE", "ok")
# In "late" mode the guest listens half a second after the socket exists.
listening = time.monotonic() + (0.5 if mode == "late" else 0)
if mode == "fail":
    print("Error: CreateEnclave: no free slot", flush=True)
    sys.exit(1)
if mode == "hang":
    time.sleep(3600)


class FakeGuestAgent(guest_agent.Agent):
    # A real guest chroots into the image; this one runs commands on the
    # host's root, and writes the files init writes under FAKE_FC_ROOT.
    def _op_init(self, message, payload):
        self.root = os.environ["FAKE_FC_ROOT"]
        sent = os.path.join(self.root, "init-" + message["hostname"] + ".json")
        with open(sent, "w") as f:
            json.dump(message, f)
        try:
            return super()._op_init(message, payload)
        finally:
            self.root = "/"

    def _op_ping(self, message, payload):
        reply, data = super()._op_ping(message, payload)
        reply["version"] = int(os.environ.get("FAKE_FC_PROTOCOL", reply["version"]))
        return reply, data


agent = FakeGuestAgent(root="/", cgroup_parent=None, guest=False)


class Device(socketserver.BaseRequestHandler):
    def handle(self):
        if time.monotonic() < listening:
            return  # Firecracker closes the connection: nothing listens yet.
        line = b""
        while not line.endswith(b"\\n"):
            byte = self.request.recv(1)
            if not byte:
                return
            line += byte
        self.request.sendall(b"OK " + line.split()[1] + b"\\n")
        agent.handle(self.request)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


Server(config["vsock"]["uds_path"], Device).serve_forever()
"""


class FakeImageManager:
    """The ImageManager calls the backend makes, with pins recorded."""

    def __init__(self, root):
        self.root = root
        self.pins = set()
        os.makedirs(root, exist_ok=True)
        self.rootfs = os.path.join(root, "rootfs.erofs")
        with open(self.rootfs, "wb") as f:
            f.write(b"\0" * 4096)

    def pull_image(self, image, timeout_seconds=120.0, instance_id=None):
        if instance_id:
            self.pins.add((image, instance_id))
        return self.root

    def release_image(self, image, instance_id):
        self.pins.discard((image, instance_id))

    def get_rootfs_image(self, image):
        return self.rootfs

    def get_workdir(self, image):
        return None

    def get_envs(self, image):
        return ["FROM_IMAGE=1", "B=image"]


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    """Keep the developer's backend settings out of the tests."""
    for name in list(os.environ):
        if name.startswith("RAY_SANDBOX_NITRO_SANDBOXES_") or name in (
            "RAY_SANDBOX_EGRESS_DENY",
            "RAY_SANDBOX_DEFAULT_DNS",
        ):
            monkeypatch.delenv(name)


@pytest.fixture
def node(tmp_path, monkeypatch):
    """A fake Nitro parent: device, driver files, Firecracker, guest image."""
    device = tmp_path / "nitro_enclaves"
    device.write_bytes(b"")
    sysfs = tmp_path / "sysfs"
    (sysfs / "mem_pool").mkdir(parents=True)
    (sysfs / "cpu_pool").mkdir()
    (sysfs / "pcie_slots").write_text("4\n")
    (sysfs / "pcie_slots_in_use").write_text("0\n")
    (sysfs / "mem_pool" / "free").write_text(str(8 << 30))
    (sysfs / "cpu_pool" / "free").write_text("2\n")
    # The backend looks mkfs.ext4 up in PATH, which can lack the sbin
    # directories for a regular user.
    monkeypatch.setenv("PATH", f"{os.environ.get('PATH', '')}:/usr/sbin:/sbin")
    if not shutil.which("mkfs.ext4"):
        pytest.skip("the backend makes scratch disks with mkfs.ext4 (e2fsprogs)")
    fake = tmp_path / "fake_firecracker.py"
    fake.write_text(
        _FAKE_FIRECRACKER.format(agent_dir=os.path.dirname(guest_agent.__file__))
    )
    firecracker = tmp_path / "firecracker"
    firecracker.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
    firecracker.chmod(0o755)
    (tmp_path / "numa" / "node0").mkdir(parents=True)
    (tmp_path / "numa" / "node0" / "cpulist").write_text("0-3\n")
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"MZ")
    initrd = tmp_path / "initrd.img"
    initrd.write_bytes(b"\x07\x07")
    # The backend refuses a guest image that others can write, whatever the
    # umask made of these.
    kernel.chmod(0o644)
    initrd.chmod(0o644)
    monkeypatch.setattr(nitro_sandboxes, "_DEVICE", str(device))
    monkeypatch.setattr(nitro_sandboxes, "_SYSFS", str(sysfs))
    monkeypatch.setattr(nitro_sandboxes, "_NUMA_SYSFS", str(tmp_path / "numa"))
    # Short, for the vsock socket path: Unix sockets take at most 108 bytes.
    sandboxes = tempfile.mkdtemp(prefix="rn-", dir="/tmp")
    monkeypatch.setattr(nitro_sandboxes, "_STATE_DIR", sandboxes)
    monkeypatch.setattr(nitro_sandboxes, "_checked_firecrackers", {})
    # No background reclaim: tests run it explicitly.
    monkeypatch.setattr(nitro_sandboxes, "_last_reclaim", float("inf"))
    # Outside a Ray worker, as if Ray reserved nothing for the creator.
    monkeypatch.setattr(nitro_sandboxes, "ray_reservation", lambda: (0.0, 0))
    # A parent of 8 vCPUs with one thread per core, whatever runs the tests.
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 8)
    monkeypatch.setattr(nitro_sandboxes, "_smt_active", lambda: False)
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER", str(firecracker))
    # Firecracker gets a fixed environment; the fake's settings go through.
    monkeypatch.setattr(
        nitro_sandboxes,
        "_firecracker_env",
        lambda: {
            "PATH": nitro_sandboxes.trust.SYSTEM_PATH,
            **{k: v for k, v in os.environ.items() if k.startswith("FAKE_FC_")},
        },
    )
    # The fake runs as the tests' user, root included: it serves the real
    # agent on the host's root. test_firecracker_never_runs_as_root drops.
    monkeypatch.setattr(nitro_sandboxes, "_firecracker_ids", lambda s, i: None)
    # No cgroups, and no nftables table to check, unless a test makes them.
    monkeypatch.setattr(nitro_sandboxes, "_CGROUP_ROOT", str(tmp_path / "no-cgroup"))
    monkeypatch.setattr(nitro_network, "check_table", lambda sandboxes: None)
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_KERNEL", str(kernel))
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_INITRD", str(initrd))
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK", "64Mi")
    guest_root = tmp_path / "guest-root"
    guest_root.mkdir()
    monkeypatch.setenv("FAKE_FC_ROOT", str(guest_root))
    images = FakeImageManager(str(tmp_path / "image"))
    backend = nitro_sandboxes.NitroSandboxBackend(image_manager=images)
    yield backend, images, tmp_path
    for sandbox_id in list(backend._sandboxes):
        backend.delete_sandbox(sandbox_id)
    while _live_owners:
        _live_owners.pop().close()
    # Fake VMs that a failed test left, such as one it took from the backend.
    for pid_file in glob.glob(os.path.join(sandboxes, "*", "firecracker.pid")):
        try:
            with open(pid_file) as f:
                pid, _, start = f.read().strip().partition(" ")
            nitro_sandboxes._kill_firecracker(int(pid), int(start))
        except (OSError, ValueError):
            pass
    shutil.rmtree(sandboxes, ignore_errors=True)


def _left_in_state_dir():
    """What sandboxes left: their directories, and their Firecracker ones."""
    state = nitro_sandboxes._STATE_DIR
    left = [
        n
        for n in os.listdir(state)
        if n not in (nitro_sandboxes._NODE_LOCK_FILE, nitro_sandboxes._JAIL_DIR_NAME)
    ]
    return left + glob.glob(
        os.path.join(state, nitro_sandboxes._JAIL_DIR_NAME, "*", "*")
    )


def _config(tmp_path, **kwargs):
    workdir = tmp_path / "work"
    workdir.mkdir(exist_ok=True)
    kwargs.setdefault("workdir", str(workdir))
    return SandboxConfig(image="example:1", timeout_seconds=30, **kwargs)


def _sent_init(tmp_path, sandbox_id):
    return json.loads((tmp_path / "guest-root" / f"init-{sandbox_id}.json").read_text())


def _numa_placement(sandbox_id):
    path = os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    with open(path) as f:
        return json.load(f)["enclave"].get("numa_nodes")


def test_init_sends_gvisors_default_capabilities_unless_configured(node):
    backend, _, tmp_path = node
    default = backend.create_sandbox(_config(tmp_path))
    custom = backend.create_sandbox(_config(tmp_path, capabilities=["CAP_CHOWN"]))
    assert _sent_init(tmp_path, default)["capabilities"] == list(
        guest_agent.DEFAULT_CAPABILITIES
    )
    assert _sent_init(tmp_path, custom)["capabilities"] == ["CAP_CHOWN"]


def _two_numa_nodes(tmp_path, free0, free1):
    for node, free in ((0, free0), (1, free1)):
        cpus = tmp_path / "numa" / f"node{node}"
        cpus.mkdir(parents=True, exist_ok=True)
        (cpus / "cpulist").write_text(f"{2 * node}-{2 * node + 1}\n")
        pool = tmp_path / "sysfs" / "mem_pool" / f"node{node}"
        pool.mkdir(parents=True, exist_ok=True)
        (pool / "free").write_text(str(free))


def test_one_numa_node_leaves_placement_to_firecracker(node):
    backend, _, tmp_path = node
    assert nitro_sandboxes.numa_nodes() == {0: 4}
    assert _numa_placement(backend.create_sandbox(_config(tmp_path))) is None


def test_a_sandbox_goes_on_a_numa_node_whose_pool_fits_it(node):
    backend, _, tmp_path = node
    _two_numa_nodes(tmp_path, 100 << 20, 4 << 30)
    sandbox_id = backend.create_sandbox(_config(tmp_path, cpu=2, memory="512Mi"))
    assert _numa_placement(sandbox_id) == [
        {"parent_numa": 1, "vcpu_count": 2, "mem_size_mib": 512}
    ]


def test_sandboxes_spread_across_numa_nodes(node):
    backend, _, tmp_path = node
    _two_numa_nodes(tmp_path, 4 << 30, 4 << 30)
    first = backend.create_sandbox(_config(tmp_path))
    second = backend.create_sandbox(_config(tmp_path))
    assert [_numa_placement(s)[0]["parent_numa"] for s in (first, second)] == [0, 1]


def test_without_overcommit_a_sandbox_goes_on_a_numa_node_with_free_cores(
    node, monkeypatch
):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", "0")
    _two_numa_nodes(tmp_path, 4 << 30, 4 << 30)
    for numa, free in ((0, 0), (1, 2)):
        pool = tmp_path / "sysfs" / "cpu_pool" / f"node{numa}"
        pool.mkdir(parents=True)
        (pool / "free").write_text(f"{free}\n")
    sandbox_id = backend.create_sandbox(_config(tmp_path, cpu=2))
    assert _numa_placement(sandbox_id)[0]["parent_numa"] == 1


def test_a_numa_node_without_a_pool_gets_no_sandbox(node):
    backend, _, tmp_path = node
    _two_numa_nodes(tmp_path, 4 << 30, 4 << 30)
    (tmp_path / "sysfs" / "mem_pool" / "node0" / "free").unlink()
    first = backend.create_sandbox(_config(tmp_path))
    second = backend.create_sandbox(_config(tmp_path))
    assert [_numa_placement(s)[0]["parent_numa"] for s in (first, second)] == [1, 1]


def test_without_per_node_pools_the_instance_pool_is_checked(node):
    backend, _, tmp_path = node
    _two_numa_nodes(tmp_path, 4 << 30, 4 << 30)
    for numa in (0, 1):
        (tmp_path / "sysfs" / "mem_pool" / f"node{numa}" / "free").unlink()
    first = backend.create_sandbox(_config(tmp_path))
    assert _numa_placement(first)[0]["parent_numa"] == 0
    (tmp_path / "sysfs" / "mem_pool" / "free").write_text(str(100 << 20))
    with pytest.raises(SandboxCreationError, match="memory pool has 100 MiB free"):
        backend.create_sandbox(_config(tmp_path))


def test_a_sandbox_no_numa_node_fits_is_refused(node):
    backend, _, tmp_path = node
    _two_numa_nodes(tmp_path, 100 << 20, 100 << 20)
    with pytest.raises(SandboxCreationError, match="No NUMA node") as err:
        backend.create_sandbox(_config(tmp_path, cpu=3))
    assert "node 0 has 2 vCPUs; node 1 has 2 vCPUs" in str(err.value)
    with pytest.raises(SandboxCreationError, match="No NUMA node") as err:
        backend.create_sandbox(_config(tmp_path))
    assert "node 0 has 100 MiB of pool free; node 1 has 100 MiB" in str(err.value)
    assert "nitro_enclaves.mempool=<size>@<node>" in str(err.value)


def test_create_exec_files_and_delete(node):
    backend, images, tmp_path = node
    config = _config(tmp_path, cpu=1.5, memory="300Mi", env={"B": "2"})
    sandbox_id = backend.create_sandbox(config)
    root_dir = os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id)
    assert images.pins == {("example:1", sandbox_id)}
    assert backend.get_status(sandbox_id) == SandboxStatus.RUNNING
    assert backend.get_termination_reason(sandbox_id) is None
    assert backend.get_config(sandbox_id) is config

    with open(os.path.join(root_dir, "firecracker.json")) as f:
        fc = json.load(f)
    assert fc["machine-config"] == {"vcpu_count": 2, "mem_size_mib": 300}
    assert fc["enclave"] == {"cpu_overcommit": True}
    assert "network-interfaces" not in fc
    rootfs, scratch = fc["drives"]
    # Hard links in Firecracker's directory, which it opens by relative paths.
    vm_dir = backend._sandboxes[sandbox_id]["vm_dir"]
    assert rootfs["path_on_host"] == "rootfs.erofs" and rootfs["is_read_only"]
    assert os.path.samefile(os.path.join(vm_dir, "rootfs.erofs"), images.rootfs)
    assert not rootfs["is_root_device"] and not scratch["is_root_device"]
    assert os.path.getsize(os.path.join(vm_dir, scratch["path_on_host"])) == 64 << 20
    assert fc["vsock"]["uds_path"] == "vsock.sock"
    assert backend._sandboxes[sandbox_id]["client"].uds_path == os.path.join(
        vm_dir, "vsock.sock"
    )
    with open(os.path.join(vm_dir, scratch["path_on_host"]), "rb") as f:
        f.seek(1080)
        assert struct.unpack("<H", f.read(2))[0] == 0xEF53  # ext4 magic

    etc = tmp_path / "guest-root" / "etc"
    assert (etc / "hosts").read_text() == nitro_sandboxes._HOSTS
    assert not (etc / "resolv.conf").exists()  # network="none"

    result = backend.exec_command(sandbox_id, 'echo "$FROM_IMAGE $B"; pwd; echo e >&2')
    assert result.exit_code == 0
    assert result.stdout.splitlines() == ["1 2", config.workdir]
    assert result.stderr == "e\n"
    result = backend.exec_command(
        sandbox_id, ["sh", "-c", "echo $X; exit 4"], env={"X": "y"}, cwd="/"
    )
    assert (result.exit_code, result.stdout) == (4, "y\n")
    combined = backend.exec_command(
        sandbox_id, "echo a; echo b >&2", combine_output=True
    )
    assert combined.output == b"a\nb\n" and combined.stdout == ""

    backend.write_file(sandbox_id, "notes/a.txt", "hello")
    backend.write_file(sandbox_id, "notes/a.txt", b" world", append=True)
    assert backend.read_file(sandbox_id, "notes/a.txt") == b"hello world"
    with pytest.raises(SandboxError, match="read error"):
        backend.read_file(sandbox_id, "/no/such/file")

    backend.delete_sandbox(sandbox_id)
    assert not os.path.exists(root_dir)
    assert images.pins == set()
    assert backend.get_status(sandbox_id) == SandboxStatus.TERMINATED
    with pytest.raises(SandboxNotFoundError):
        backend.exec_command(sandbox_id, "true")
    backend.delete_sandbox(sandbox_id)  # A second delete is a no-op.


def test_exec_timeout(node):
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    start = time.monotonic()
    with pytest.raises(SandboxTimeoutError):
        backend.exec_command(sandbox_id, "sleep 30", timeout=1)
    assert time.monotonic() - start < 15
    assert backend.exec_command(sandbox_id, "echo still here").stdout == "still here\n"


def test_a_stopped_sandbox_reports_why(node):
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    proc = backend._sandboxes[sandbox_id]["proc"]
    proc.kill()
    proc.wait()
    assert backend.get_status(sandbox_id) == SandboxStatus.TERMINATED
    reason = backend.get_termination_reason(sandbox_id)
    assert "Firecracker exited with status" in reason and "fake firecracker" in reason
    with pytest.raises(SandboxError, match="Firecracker exited"):
        backend.exec_command(sandbox_id, "true")


def test_boot_failure_reports_the_log_and_cleans_up(node, monkeypatch):
    backend, images, tmp_path = node
    monkeypatch.setenv("FAKE_FC_MODE", "fail")
    with pytest.raises(SandboxCreationError, match="no free slot"):
        backend.create_sandbox(_config(tmp_path))
    assert _left_in_state_dir() == []
    assert images.pins == set()


def test_a_guest_with_another_protocol_is_refused(node, monkeypatch):
    backend, images, tmp_path = node
    monkeypatch.setenv("FAKE_FC_PROTOCOL", str(guest_agent.PROTOCOL_VERSION + 1))
    with pytest.raises(SandboxCreationError, match="rebuild the guest image"):
        backend.create_sandbox(_config(tmp_path))
    assert _left_in_state_dir() == []
    assert images.pins == set()


def test_a_failed_boot_removes_the_sandboxs_network(node, monkeypatch):
    backend, images, tmp_path = node
    calls = []
    monkeypatch.setattr(nitro_network, "check_host", lambda: None)
    monkeypatch.setattr(
        nitro_network,
        "install",
        lambda lease, cidrs, dns, limit, owner=None: calls.append(("install", lease)),
    )
    monkeypatch.setattr(
        nitro_network, "remove", lambda lease: calls.append(("remove", lease))
    )
    monkeypatch.setenv("FAKE_FC_MODE", "fail")
    with pytest.raises(SandboxCreationError, match="no free slot"):
        backend.create_sandbox(_config(tmp_path, network="public"))
    assert [call[0] for call in calls] == ["install", "remove"]
    assert calls[0][1] == calls[1][1]
    assert _left_in_state_dir() == []
    assert images.pins == set()


def test_boot_timeout(node, monkeypatch):
    backend, images, tmp_path = node
    monkeypatch.setenv("FAKE_FC_MODE", "hang")
    config = SandboxConfig(image="example:1", timeout_seconds=1)
    start = time.monotonic()
    with pytest.raises(SandboxCreationError, match="didn't answer in time"):
        backend.create_sandbox(config)
    assert time.monotonic() - start < 15
    assert images.pins == set()


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"gpu_ids": ["0"]}, "GPU"),
        ({"mounts": {"/data": "/tmp"}}, "mounts"),
        ({"network": "host"}, "network='host'"),
        ({"network": "sandbox", "rootless": False}, "network='sandbox'"),
        ({"network": "public", "dns": ["2001:4860:4860::8888"]}, "IPv4"),
        ({"_oci_spec_transform_fn": lambda spec: spec}, "_oci_spec_transform_fn"),
        ({"memory": "128Mi"}, "at least 256 MiB"),
        ({"capabilities": ["CAP_KILL", "CAP_NOPE"]}, r"capabilities: \['CAP_NOPE'\]"),
        ({"network": "public", "dns": ["127.0.0.53"]}, "loopback"),
        ({"network": "public", "dns": ["dns.example"]}, "isn't an IP address"),
    ],
)
def test_unsupported_options_fail_before_anything_starts(node, kwargs, match):
    backend, images, _ = node
    with pytest.raises(SandboxCreationError, match=match):
        backend.create_sandbox(SandboxConfig(image="example:1", **kwargs))
    assert images.pins == set()


def test_operations_the_platform_lacks(node):
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    for call in (
        lambda: backend.pause_sandbox(sandbox_id),
        lambda: backend.resume_sandbox(sandbox_id),
        lambda: backend.checkpoint_sandbox(sandbox_id),
        lambda: backend.restore_sandbox("/tmp/checkpoint"),
    ):
        with pytest.raises(NotImplementedError, match="Nitro Sandboxes don't support"):
            call()
    with pytest.raises(NotImplementedError, match="commit"):
        SandboxRuntime(backend=backend).commit(sandbox_id, "registry.example/x:1")
    with pytest.raises(SandboxError, match="only network='public'"):
        backend.set_egress_allowlist(sandbox_id, ["10.0.0.0/8"])


def test_oom_score_adj_applies_to_firecracker(node):
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path, oom_score_adj=500))
    pid = backend._sandboxes[sandbox_id]["proc"].pid
    with open(f"/proc/{pid}/oom_score_adj") as f:
        assert f.read().strip() == "500"


def test_public_network(node, monkeypatch):
    backend, _, tmp_path = node
    calls = []
    monkeypatch.setattr(nitro_network, "check_host", lambda: None)
    monkeypatch.setattr(
        nitro_network,
        "install",
        lambda lease, cidrs, dns, limit, owner=None: calls.append(
            ("install", lease, cidrs, dns)
        ),
    )
    monkeypatch.setattr(
        nitro_network,
        "update",
        lambda lease, cidrs, dns, limit: calls.append(("update", lease, cidrs, dns)),
    )
    monkeypatch.setattr(
        nitro_network, "remove", lambda lease: calls.append(("remove", lease))
    )
    first = backend.create_sandbox(_config(tmp_path, network="public", dns=["9.9.9.9"]))
    # The guest is told its own address, with the parent's as its gateway.
    assert _sent_init(tmp_path, first)["network"] == {
        "address": "198.19.0.2",
        "prefix": 30,
        "gateway": "198.19.0.1",
    }
    # The fake guests share one root, so check before the next one boots.
    resolv = tmp_path / "guest-root" / "etc" / "resolv.conf"
    assert resolv.read_text() == "nameserver 9.9.9.9\n"
    second = backend.create_sandbox(
        _config(tmp_path, network="public", cidr_allowlist=["10.1.0.0/16"])
    )
    (_, lease1, cidrs1, dns1), (_, lease2, cidrs2, _) = calls
    assert (lease1.index, lease2.index) == (0, 1)
    assert (lease1.address, lease2.address) == ("198.19.0.2", "198.19.0.6")
    assert cidrs1 == ["internet"] and dns1 == ["9.9.9.9"]
    assert cidrs2 == ["10.1.0.0/16"]
    with open(os.path.join(nitro_sandboxes._STATE_DIR, first, "firecracker.json")) as f:
        (nic,) = json.load(f)["network-interfaces"]
    assert nic == {
        "iface_id": "eth0",
        "guest_mac": "06:00:c6:13:00:02",
        "host_dev_name": lease1.tap,
    }

    backend.set_egress_allowlist(first, ["10.0.1.5/24", "internet:443"])
    assert calls[-1] == ("update", lease1, ["10.0.1.0/24", "internet:443"], ["9.9.9.9"])
    backend.delete_sandbox(first)
    assert calls[-1] == ("remove", lease1)
    # The freed /30 goes to the next sandbox.
    third = backend.create_sandbox(_config(tmp_path, network="public"))
    assert calls[-1][1].index == 0
    backend.delete_sandbox(second)
    backend.delete_sandbox(third)


def test_a_failed_allowlist_update_keeps_the_old_list(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_network, "check_host", lambda: None)
    monkeypatch.setattr(nitro_network, "install", lambda *args, **kwargs: None)
    monkeypatch.setattr(nitro_network, "remove", lambda lease: None)

    def refuse(*args):
        raise nitro_network.NetworkError("nft refused the ruleset")

    monkeypatch.setattr(nitro_network, "update", refuse)
    sandbox_id = backend.create_sandbox(
        _config(tmp_path, network="public", cidr_allowlist=["10.1.0.0/16"])
    )
    with pytest.raises(SandboxError, match="nft refused"):
        backend.set_egress_allowlist(sandbox_id, ["10.2.0.0/16"])
    assert backend._sandboxes[sandbox_id]["egress_allowlist"] == ["10.1.0.0/16"]
    backend.delete_sandbox(sandbox_id)


def test_a_guest_that_stops_answering_fails_its_calls(node):
    # The VM still runs, so the errors are the calls' own, not a stopped VM's.
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    meta = backend._sandboxes[sandbox_id]

    def silent(*args, **kwargs):
        raise TimeoutError("the guest didn't answer in time")

    real_request, meta["client"].request = meta["client"].request, silent
    try:
        with pytest.raises(SandboxExecError, match="didn't answer"):
            backend.exec_command(sandbox_id, "true")
        with pytest.raises(SandboxError, match="didn't answer"):
            backend.read_file(sandbox_id, "/etc/hostname")
        with pytest.raises(SandboxError, match="didn't answer"):
            backend.write_file(sandbox_id, "/tmp/f", b"x")
        assert backend.get_status(sandbox_id) == SandboxStatus.RUNNING
    finally:
        meta["client"].request = real_request
    backend.delete_sandbox(sandbox_id)


def test_public_network_needs_a_routing_parent(node, monkeypatch):
    backend, images, _ = node

    def no_forwarding():
        raise nitro_network.NetworkError("needs IPv4 forwarding")

    monkeypatch.setattr(nitro_network, "check_host", no_forwarding)
    with pytest.raises(SandboxCreationError, match="IPv4 forwarding"):
        backend.create_sandbox(SandboxConfig(image="example:1", network="public"))
    assert images.pins == set()


# The owner files of fake sandboxes whose owner lives, closed after each test.
_live_owners = []


def _fake_owner(name, live=True, booted=True, **record):
    """A sandbox another backend holds: its owner lives unless ``live`` is
    False, and its guest has booted unless ``booted`` is False."""
    root = os.path.join(nitro_sandboxes._STATE_DIR, f"ray-sandbox-{name}")
    os.makedirs(root)
    with open(os.path.join(root, nitro_sandboxes._OWNER_FILE), "w") as f:
        json.dump(record, f)
    if booted:
        open(os.path.join(root, nitro_sandboxes._BOOTED_FILE), "x").close()
    if live:
        owner = open(os.path.join(root, nitro_sandboxes._OWNER_FILE))
        fcntl.flock(owner, fcntl.LOCK_EX)
        _live_owners.append(owner)
    return root


def _write_sysfs(name, value):
    with open(os.path.join(nitro_sandboxes._SYSFS, name), "w") as f:
        f.write(f"{value}\n")


def test_the_cpu_overcommit_budget_is_five_times_the_parents_vcpus(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 2)
    _fake_owner("000000000001", vcpus=9)
    with pytest.raises(SandboxCreationError, match="CPU overcommit limit of 10"):
        backend.create_sandbox(_config(tmp_path, cpu=2))
    # One more vCPU fits the budget exactly.
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path, cpu=1)))


def test_a_sandbox_has_at_most_the_parents_vcpus(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 2)
    with pytest.raises(SandboxCreationError, match="at most as many vCPUs"):
        backend.create_sandbox(_config(tmp_path, cpu=4))


def test_a_sandbox_needs_a_free_slot(node):
    backend, _, tmp_path = node
    _write_sysfs("pcie_slots_in_use", 4)
    with pytest.raises(SandboxCreationError, match="slots"):
        backend.create_sandbox(_config(tmp_path))
    _write_sysfs("pcie_slots_in_use", 3)
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))


def test_a_sandbox_needs_its_memory_and_overhead_from_the_pool(node, monkeypatch):
    backend, _, tmp_path = node
    # 512 MiB, 2 MiB, and in confidential mode 16 MiB for each of 3 devices.
    _write_sysfs("mem_pool/free", 561 << 20)
    with pytest.raises(SandboxCreationError, match="562 MiB"):
        backend.create_sandbox(_config(tmp_path))
    _write_sysfs("mem_pool/free", 562 << 20)
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))
    # Direct mode takes no memory for devices.
    _write_sysfs("mem_pool/free", 514 << 20)
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_MODE", "direct")
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))


def test_a_parent_runs_at_most_five_sandboxes_per_vcpu(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 2)
    _write_sysfs("pcie_slots", 12)
    for i in range(1, 10):
        _fake_owner(f"{i:012x}", vcpus=0)
    # The tenth of 10 fits.
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))
    _fake_owner(f"{10:012x}", vcpus=0)
    with pytest.raises(SandboxCreationError, match="its limit"):
        backend.create_sandbox(_config(tmp_path))


def test_a_booting_sandbox_counts_against_the_pool_and_slots(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_CAPACITY_WAIT_SECONDS", 0.5)
    # The driver's counters don't show yet what a booting sandbox takes.
    booting = _fake_owner("000000000001", booted=False, pool_mib=600, pool_vcpus=0)
    _write_sysfs("mem_pool/free", (562 + 600 - 1) << 20)
    with pytest.raises(SandboxCreationError, match="561 MiB free.*still booting"):
        backend.create_sandbox(_config(tmp_path))
    _write_sysfs("pcie_slots_in_use", 3)
    _write_sysfs("mem_pool/free", 8 << 30)
    with pytest.raises(SandboxCreationError, match="slots.*still booting"):
        backend.create_sandbox(_config(tmp_path))
    # Once it has booted, the driver's counters do.
    open(os.path.join(booting, nitro_sandboxes._BOOTED_FILE), "x").close()
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    assert os.path.exists(
        os.path.join(
            nitro_sandboxes._STATE_DIR, sandbox_id, nitro_sandboxes._BOOTED_FILE
        )
    )


def test_a_create_on_a_full_node_waits_for_its_booting_sandboxes(node):
    # The check counts a booting sandbox from its record and, once the driver
    # allocated it, from the driver's counters: a create waits until it runs.
    backend, _, tmp_path = node
    booting = _fake_owner("000000000001", booted=False, pool_mib=0, pool_vcpus=0)
    _write_sysfs("pcie_slots_in_use", 3)

    def boot():
        time.sleep(1)
        open(os.path.join(booting, nitro_sandboxes._BOOTED_FILE), "x").close()

    thread = threading.Thread(target=boot)
    start = time.monotonic()
    thread.start()
    try:
        backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))
        assert time.monotonic() - start >= 1
    finally:
        thread.join()


def test_a_node_full_whatever_booting_sandboxes_take_fails_at_once(node, monkeypatch):
    # Only the driver's counters can count a booting sandbox twice; a limit
    # that the node's own records exceed doesn't wait for anything.
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 2)
    _fake_owner("000000000001", booted=False, vcpus=9, pool_mib=0, pool_vcpus=0)
    start = time.monotonic()
    with pytest.raises(SandboxCreationError, match="CPU overcommit limit") as err:
        backend.create_sandbox(_config(tmp_path, cpu=2))
    assert "still booting" not in str(err.value)
    assert time.monotonic() - start < nitro_sandboxes._CAPACITY_WAIT_SECONDS / 2


def test_the_wait_for_booting_sandboxes_is_part_of_the_create_timeout(node):
    backend, _, tmp_path = node
    _fake_owner("000000000001", booted=False, pool_mib=0, pool_vcpus=0)
    _write_sysfs("pcie_slots_in_use", 3)
    start = time.monotonic()
    with pytest.raises(SandboxCreationError, match="still booting"):
        backend.create_sandbox(
            SandboxConfig(image="example:1", timeout_seconds=1, workdir=str(tmp_path))
        )
    assert time.monotonic() - start < nitro_sandboxes._CAPACITY_WAIT_SECONDS / 2


def test_a_node_without_a_memory_pool_names_the_pool(node):
    backend, _, tmp_path = node
    _write_sysfs("pcie_slots", 0)
    with pytest.raises(SandboxCreationError, match="nitro_enclaves.mempool="):
        backend.create_sandbox(_config(tmp_path))


def test_slots_at_the_instances_maximum_are_not_raised(node):
    backend, _, tmp_path = node
    _write_sysfs("pcie_slots_in_use", 4)
    _write_sysfs("pcie_slots_total", 12)
    with pytest.raises(SandboxCreationError, match="up to 12"):
        backend.create_sandbox(_config(tmp_path))
    _write_sysfs("pcie_slots", 12)
    _write_sysfs("pcie_slots_in_use", 12)
    with pytest.raises(SandboxCreationError, match="the most this instance supports"):
        backend.create_sandbox(_config(tmp_path))


def test_a_booting_sandbox_counts_against_the_cpu_pool(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", "0")
    monkeypatch.setattr(nitro_sandboxes, "_CAPACITY_WAIT_SECONDS", 0.5)
    _fake_owner("000000000001", booted=False, pool_mib=0, pool_vcpus=2)
    _write_sysfs("cpu_pool/free", 3)
    with pytest.raises(SandboxCreationError, match="CPU pool has 1 free"):
        backend.create_sandbox(_config(tmp_path, cpu=2))


def test_a_full_node_reclaims_what_dead_owners_left(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 2)
    dead = _fake_owner("000000000001", live=False, vcpus=9)
    live = _fake_owner("000000000002", vcpus=1)
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path, cpu=2)))
    assert not os.path.exists(dead)
    assert os.path.exists(live)


def test_a_launch_that_fails_after_firecracker_starts_stops_it(node, monkeypatch):
    backend, _, tmp_path = node
    started = []
    popen = subprocess.Popen

    def record(*args, **kwargs):
        proc = popen(*args, **kwargs)
        started.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", record)
    monkeypatch.setattr(nitro_sandboxes, "_process_start_time", lambda pid: None)
    with pytest.raises(SandboxCreationError, match="start time"):
        backend.create_sandbox(_config(tmp_path))
    assert started and all(proc.poll() is not None for proc in started)


def test_parent_vcpus_counts_present_cpus(monkeypatch, tmp_path):
    # The Nitro Enclaves driver takes its CPU pool's CPUs offline.
    (tmp_path / "present").write_text("0-15\n")
    monkeypatch.setattr(nitro_sandboxes, "_CPU_SYSFS", str(tmp_path))
    monkeypatch.setattr(os, "cpu_count", lambda: 12)
    assert nitro_sandboxes._parent_vcpus() == 16
    (tmp_path / "present").unlink()
    assert nitro_sandboxes._parent_vcpus() == 12


def test_ray_reservation(monkeypatch):
    import ray

    monkeypatch.setattr(ray, "is_initialized", lambda: False)
    assert nitro_sandboxes.ray_reservation() == (0.0, 0)
    monkeypatch.setattr(ray, "is_initialized", lambda: True)
    context = types.SimpleNamespace(
        get_assigned_resources=lambda: {"CPU": 2.0, "memory": 1 << 30}
    )
    monkeypatch.setattr(ray, "get_runtime_context", lambda: context)
    assert nitro_sandboxes.ray_reservation() == (2.0, 1 << 30)

    def driver():
        raise AssertionError("only available when the process is a worker")

    context.get_assigned_resources = driver
    assert nitro_sandboxes.ray_reservation() == (0.0, 0)


def test_a_sandbox_without_a_size_gets_its_creators_reservation(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "ray_reservation", lambda: (2.0, 1 << 30))
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    with open(
        os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    ) as f:
        assert json.load(f)["machine-config"] == {"vcpu_count": 2, "mem_size_mib": 1024}
    # A size the config gives wins.
    sandbox_id = backend.create_sandbox(_config(tmp_path, cpu=1, memory="256Mi"))
    with open(
        os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    ) as f:
        assert json.load(f)["machine-config"] == {"vcpu_count": 1, "mem_size_mib": 256}


def test_dedicated_cores_need_the_cpu_pool(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", "0")
    with pytest.raises(SandboxCreationError, match="CPU pool has 2 free"):
        backend.create_sandbox(_config(tmp_path, cpu=4))
    sandbox_id = backend.create_sandbox(_config(tmp_path, cpu=2))
    with open(
        os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    ) as f:
        assert json.load(f)["enclave"] == {"cpu_overcommit": False}


def test_reclaim_after_the_owner_dies(node):
    backend, images, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    meta = backend._sandboxes.pop(sandbox_id)
    assert backend.reclaim_unowned() == []  # Its owner's lock is held.
    meta["owner_file"].close()  # What the owner's death does.
    start = time.monotonic()
    assert backend.reclaim_unowned() == [sandbox_id]
    # This process is Firecracker's parent: reclaim must not wait out its
    # 10 seconds for a zombie.
    assert time.monotonic() - start < 8
    meta["proc"].wait(timeout=10)  # Reclaim stopped the VM.
    assert not os.path.exists(meta["root_dir"])
    assert images.pins == set()


def test_reclaim_keeps_a_sandbox_whose_firecracker_won_t_exit(node, monkeypatch):
    # Its VM still holds a slot, its address, and its image, so its record
    # stays for the next reclaim.
    backend, images, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    meta = backend._sandboxes.pop(sandbox_id)
    meta["owner_file"].close()
    kill = nitro_sandboxes._kill_firecracker
    monkeypatch.setattr(nitro_sandboxes, "_kill_firecracker", lambda pid, start: False)
    assert backend.reclaim_unowned() == []
    for name in (nitro_sandboxes._OWNER_FILE, "firecracker.pid"):
        assert os.path.exists(os.path.join(meta["root_dir"], name))
    assert images.pins == {("example:1", sandbox_id)}
    monkeypatch.setattr(nitro_sandboxes, "_kill_firecracker", kill)
    assert backend.reclaim_unowned() == [sandbox_id]
    meta["proc"].wait(timeout=10)
    assert not os.path.exists(meta["root_dir"])
    assert images.pins == set()


def test_a_failed_network_removal_leaves_the_sandbox_for_a_reclaim(node, monkeypatch):
    backend, images, tmp_path = node
    removed = []
    monkeypatch.setattr(nitro_network, "check_host", lambda: None)
    monkeypatch.setattr(nitro_network, "install", lambda *args, **kwargs: None)

    def remove(lease):
        if not removed:
            removed.append(None)
            raise OSError("ip timed out")
        removed.append(lease)

    monkeypatch.setattr(nitro_network, "remove", remove)
    sandbox_id = backend.create_sandbox(_config(tmp_path, network="public"))
    root_dir = backend._sandboxes[sandbox_id]["root_dir"]
    backend.delete_sandbox(sandbox_id)
    # The record of the lease stays, unlocked, and the rest is gone.
    assert sorted(os.listdir(root_dir)) == [nitro_sandboxes._OWNER_FILE]
    assert images.pins == set()
    assert backend.reclaim_unowned() == [sandbox_id]
    assert removed[-1].index == 0
    assert not os.path.exists(root_dir)


def test_concurrent_creates_respect_the_overcommit_budget(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(nitro_sandboxes, "_parent_vcpus", lambda: 2)
    _fake_owner("000000000001", vcpus=8)
    results = []

    def create():
        try:
            results.append(backend.create_sandbox(_config(tmp_path, cpu=2)))
        except SandboxCreationError as err:
            results.append(err)

    threads = [threading.Thread(target=create) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    created = [r for r in results if isinstance(r, str)]
    refused = [r for r in results if isinstance(r, SandboxCreationError)]
    assert len(created) == 1 and len(refused) == 1
    assert "CPU overcommit limit of 10" in str(refused[0])


def test_concurrent_creates_take_distinct_leases(node, monkeypatch):
    backend, _, tmp_path = node
    _write_sysfs("pcie_slots", 12)
    leases = []
    monkeypatch.setattr(nitro_network, "check_host", lambda: None)
    monkeypatch.setattr(
        nitro_network, "install", lambda lease, *args, **kwargs: leases.append(lease)
    )
    monkeypatch.setattr(nitro_network, "remove", lambda lease: None)
    threads = [
        threading.Thread(
            target=backend.create_sandbox,
            args=(_config(tmp_path, network="public"),),
        )
        for _ in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(backend._sandboxes) == 4
    assert sorted(lease.index for lease in leases) == [0, 1, 2, 3]
    assert len({lease.address for lease in leases}) == 4


_TABLE = """table inet ray_nitro_sandboxes {
	chain forward {
	}
	chain input {
	}
	chain postrouting {
	}
}
"""


def _node_without_the_table(tmp_path, monkeypatch):
    """The real table check, as on a node that just booted: nft finds the
    table only once an install wrote ``table``, which this returns."""
    table = tmp_path / "table"
    nft = tmp_path / "nft"
    nft.write_text(
        "#!/bin/sh\n"
        f"if [ -e {table} ]; then cat {table}; exit 0; fi\n"
        "echo 'Error: No such file or directory' >&2; exit 1\n"
    )
    nft.chmod(0o755)
    monkeypatch.setattr(nitro_network, "check_table", _CHECK_TABLE)
    monkeypatch.setattr(
        nitro_network, "_program", lambda name: trust.Program("nft", str(nft))
    )
    monkeypatch.setattr(nitro_network, "check_host", lambda: None)
    monkeypatch.setattr(nitro_network, "remove", lambda lease: None)
    return table


def test_a_public_create_goes_ahead_while_another_boots_without_its_rules(
    node, monkeypatch
):
    backend, _, tmp_path = node
    table = _node_without_the_table(tmp_path, monkeypatch)
    installing, release = threading.Event(), threading.Event()

    def install(lease, *args, **kwargs):
        if lease.index == 0:
            # The first create holds here, booting, its rules not yet made.
            installing.set()
            assert release.wait(60)
        table.write_text(_TABLE)

    monkeypatch.setattr(nitro_network, "install", install)
    errors = []

    def create():
        try:
            backend.create_sandbox(_config(tmp_path, network="public"))
        except Exception as err:
            errors.append(err)

    first = threading.Thread(target=create)
    first.start()
    try:
        assert installing.wait(60)
        backend.create_sandbox(_config(tmp_path, network="public"))
    finally:
        release.set()
        first.join()
    assert not errors
    assert len(backend._sandboxes) == 2
    # Once they run, a create without the table is refused.
    table.unlink()
    with pytest.raises(SandboxCreationError, match="gone while 2 network='public'"):
        backend.create_sandbox(_config(tmp_path))


def test_a_reboot_s_leftovers_don_t_stop_a_public_create(node, monkeypatch):
    backend, _, tmp_path = node
    table = _node_without_the_table(tmp_path, monkeypatch)
    monkeypatch.setattr(
        nitro_network, "install", lambda *args, **kwargs: table.write_text(_TABLE)
    )
    # A reboot cleared the ruleset and stopped every VM. A public sandbox's
    # directory stays, its owner gone, and its pid is another process's now.
    root = _fake_owner("a1b2c3d4e5f6", live=False, net_index=0)
    with open(os.path.join(root, nitro_sandboxes._PID_FILE), "w") as f:
        f.write(f"{os.getpid()} 1\n")
    backend.create_sandbox(_config(tmp_path, network="public"))


def test_a_public_create_stops_the_vm_of_a_dead_owner_before_it_checks_again(
    node, monkeypatch
):
    backend, _, tmp_path = node
    table = _node_without_the_table(tmp_path, monkeypatch)
    monkeypatch.setattr(
        nitro_network, "install", lambda *args, **kwargs: table.write_text(_TABLE)
    )
    # Its owner died, and its VM still runs, without the table.
    vm = subprocess.Popen(["sleep", "120"])
    try:
        root = _fake_owner("a1b2c3d4e5f6", live=False, net_index=0)
        with open(os.path.join(root, nitro_sandboxes._PID_FILE), "w") as f:
            f.write(f"{vm.pid} {nitro_sandboxes._process_start_time(vm.pid)}\n")
        backend.create_sandbox(_config(tmp_path, network="public"))
        assert vm.wait(timeout=10) == -signal.SIGKILL
        assert not os.path.exists(root)
    finally:
        vm.kill()
        vm.wait()


def test_a_public_create_checks_again_after_another_reclaim_stopped_the_vm(
    node, monkeypatch
):
    backend, _, tmp_path = node
    table = _node_without_the_table(tmp_path, monkeypatch)
    monkeypatch.setattr(
        nitro_network, "install", lambda *args, **kwargs: table.write_text(_TABLE)
    )
    vm = subprocess.Popen(["sleep", "120"])
    try:
        root = _fake_owner("a1b2c3d4e5f6", live=False, net_index=0)
        with open(os.path.join(root, nitro_sandboxes._PID_FILE), "w") as f:
            f.write(f"{vm.pid} {nitro_sandboxes._process_start_time(vm.pid)}\n")
        reclaim = backend.reclaim_unowned

        def reclaimed_by_another():
            # A background reclaim stops the VM first, so this one finds
            # nothing left to reclaim.
            reclaim()
            return []

        monkeypatch.setattr(backend, "reclaim_unowned", reclaimed_by_another)
        backend.create_sandbox(_config(tmp_path, network="public"))
        assert vm.wait(timeout=10) == -signal.SIGKILL
    finally:
        vm.kill()
        vm.wait()


def test_an_allowlist_change_is_refused_while_the_table_is_gone(node, monkeypatch):
    backend, _, tmp_path = node
    table = _node_without_the_table(tmp_path, monkeypatch)
    monkeypatch.setattr(
        nitro_network, "install", lambda *args, **kwargs: table.write_text(_TABLE)
    )
    updates = []
    monkeypatch.setattr(nitro_network, "update", lambda *args: updates.append(args))
    sandbox_id = backend.create_sandbox(
        _config(tmp_path, network="public", cidr_allowlist=["10.1.0.0/16"])
    )
    table.unlink()
    with pytest.raises(SandboxError, match="gone while 1 network='public'"):
        backend.set_egress_allowlist(sandbox_id, ["10.2.0.0/16"])
    assert not updates
    assert backend._sandboxes[sandbox_id]["egress_allowlist"] == ["10.1.0.0/16"]
    backend.delete_sandbox(sandbox_id)


def test_an_interrupted_create_cleans_up(node, monkeypatch):
    backend, images, tmp_path = node

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(backend, "_launch", interrupted)
    with pytest.raises(KeyboardInterrupt):
        backend.create_sandbox(_config(tmp_path))
    assert images.pins == set()
    assert [
        n for n in os.listdir(nitro_sandboxes._STATE_DIR) if n.startswith("ray-")
    ] == []


def test_a_malformed_exec_reply_is_refused(node):
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    client = backend._sandboxes[sandbox_id]["client"]
    for reply in (
        {"stdout_size": 99, "exit_code": 0},
        {"stdout_size": "1", "exit_code": 0},
        {"stdout_size": 0, "exit_code": "0"},
    ):
        client.request = lambda message, reply=reply, **kwargs: (reply, b"x")
        with pytest.raises(SandboxExecError, match="malformed exec reply"):
            backend.exec_command(sandbox_id, "true")


@pytest.mark.parametrize("mode", [0o777, 0o770])
def test_a_sandbox_directory_others_can_write_is_refused(node, mode):
    backend, _, tmp_path = node
    os.chmod(nitro_sandboxes._STATE_DIR, mode)
    with pytest.raises(SandboxCreationError, match="only user"):
        backend.create_sandbox(_config(tmp_path))


def test_a_sandbox_directory_that_is_a_symlink_is_refused(node, monkeypatch):
    backend, _, tmp_path = node
    link = tmp_path / "link"
    link.symlink_to(nitro_sandboxes._STATE_DIR)
    monkeypatch.setattr(nitro_sandboxes, "_STATE_DIR", str(link))
    with pytest.raises(SandboxCreationError, match="only user"):
        backend.create_sandbox(_config(tmp_path))


def test_dedicated_cores_on_smt_write_an_even_vcpu_count(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", "0")
    monkeypatch.setattr(nitro_sandboxes, "_smt_active", lambda: True)
    _write_sysfs("cpu_pool/free", 4)
    sandbox_id = backend.create_sandbox(_config(tmp_path, cpu=3))
    with open(
        os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    ) as f:
        assert json.load(f)["machine-config"]["vcpu_count"] == 4


def test_boot_waits_while_the_guest_is_not_listening(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("FAKE_FC_MODE", "late")
    start = time.monotonic()
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    # The guest listened only after half a second, so the boot retried.
    assert time.monotonic() - start >= 0.5
    assert backend.exec_command(sandbox_id, "echo up").stdout == "up\n"


def test_reclaim_leaves_a_sandbox_whose_owner_process_lives(node):
    backend, images, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    meta = backend._sandboxes.pop(sandbox_id)
    meta["owner_file"].close()
    # Another process takes the owner's lock, as a Ray worker does.
    owner = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import fcntl, sys, time\n"
            "f = open(sys.argv[1])\n"
            "fcntl.flock(f, fcntl.LOCK_EX)\n"
            "print('locked', flush=True)\n"
            "time.sleep(600)\n",
            os.path.join(meta["root_dir"], nitro_sandboxes._OWNER_FILE),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert owner.stdout.readline() == "locked\n"
        assert backend.reclaim_unowned() == []
        assert meta["proc"].poll() is None
    finally:
        owner.kill()
        owner.wait()
    assert backend.reclaim_unowned() == [sandbox_id]
    meta["proc"].wait(timeout=10)
    assert images.pins == set()


def test_platform_checks(node, monkeypatch, tmp_path):
    backend, _, _ = node
    monkeypatch.setattr(nitro_sandboxes, "_DEVICE", str(tmp_path / "missing"))
    with pytest.raises(SandboxCreationError, match="Nitro Enclaves enabled"):
        backend.check_resources(cpu=1, memory="1Gi")


def test_old_firecracker_is_refused(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("FAKE_FC_VERSION", "1.17.2")
    with pytest.raises(
        SandboxCreationError, match="1.17.2; Nitro Sandboxes need 1.18.0"
    ):
        backend.create_sandbox(_config(tmp_path))


def test_missing_firecracker(node, monkeypatch, tmp_path):
    backend, _, _ = node
    monkeypatch.setenv(
        "RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER", str(tmp_path / "nope")
    )
    with pytest.raises(SandboxCreationError, match="Firecracker not found"):
        backend.check_resources()


@pytest.mark.parametrize(
    "cpu, memory, expected",
    [
        (0, 0, (1, 512)),
        (0.5, "257Mi", (1, 258)),
        (1, "256Mi", (1, 256)),
        (1, "255Mi", (1, 256)),
        (2, "1Gi", (2, 1024)),
        (2.01, 1000 * 1000 * 1000, (3, 954)),
    ],
)
def test_sandbox_size(cpu, memory, expected, monkeypatch):
    settings = nitro_sandboxes.NitroSettings.from_env()
    # Without a reservation, as outside a Ray worker.
    size = nitro_sandboxes.sandbox_size(
        SandboxConfig(image="x", cpu=cpu, memory=memory), settings
    )
    assert (size.vcpus, size.memory_mib) == expected
    assert size.disk_bytes == 10 << 30
    assert size.pool_mib(confidential=True, devices=4) == expected[1] + 2 + 64
    assert size.pool_mib(confidential=False, devices=4) == expected[1] + 2


@pytest.mark.parametrize(
    "cpu, memory, reserved, expected",
    [
        (0, 0, (2.0, 1 << 30), (2, 1024)),
        (0, 0, (0.5, 0), (1, 512)),
        (0, "300Mi", (4.0, 8 << 30), (4, 300)),
        (1, 0, (4.0, 300 << 20), (1, 300)),
        (1, "256Mi", (4.0, 8 << 30), (1, 256)),
    ],
)
def test_a_sandbox_without_a_size_takes_the_reservation(
    cpu, memory, reserved, expected
):
    settings = nitro_sandboxes.NitroSettings.from_env()
    config = SandboxConfig(image="x", cpu=cpu, memory=memory)
    size = nitro_sandboxes.sandbox_size(config, settings, reserved)
    assert (size.vcpus, size.memory_mib) == expected


@pytest.mark.parametrize(
    "memory, env, given",
    [
        ("200Mi", "", "got '200Mi'"),
        (0, "128Mi", "got 128 MiB from RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY"),
        (0, "", "got 128 MiB from the creator's Ray memory reservation"),
    ],
)
def test_sandbox_size_refuses_too_little_memory(memory, env, given, monkeypatch):
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY", env)
    settings = nitro_sandboxes.NitroSettings.from_env()
    reserved = (0.0, 0 if env else 128 << 20)
    with pytest.raises(SandboxCreationError, match=f"at least 256 MiB.*{given}"):
        nitro_sandboxes.sandbox_size(
            SandboxConfig(image="x", memory=memory), settings, reserved
        )


def test_a_scratch_disk_takes_whole_mebibytes():
    settings = nitro_sandboxes.NitroSettings.from_env()
    size = nitro_sandboxes.sandbox_size(SandboxConfig(image="x", disk=1000), settings)
    assert size.disk_bytes == 1 << 20


def test_dedicated_cores_take_whole_cores(monkeypatch):
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", "0")
    settings = nitro_sandboxes.NitroSettings.from_env()
    config = SandboxConfig(image="x", cpu=3)
    monkeypatch.setattr(nitro_sandboxes, "_smt_active", lambda: True)
    assert nitro_sandboxes.sandbox_size(config, settings).vcpus == 4
    monkeypatch.setattr(nitro_sandboxes, "_smt_active", lambda: False)
    assert nitro_sandboxes.sandbox_size(config, settings).vcpus == 3


@pytest.mark.parametrize(
    "name, value, match",
    [
        ("RAY_SANDBOX_NITRO_SANDBOXES_MODE", "secret", "must be one of"),
        ("RAY_SANDBOX_NITRO_SANDBOXES_CPU_OVERCOMMIT", "maybe", "must be 1 or 0"),
        (
            "RAY_SANDBOX_NITRO_SANDBOXES_INITRD",
            "/boot/initrd",
            "needs RAY_SANDBOX_NITRO_SANDBOXES_KERNEL",
        ),
        (
            "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_VCPUS",
            "0",
            "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_VCPUS='0' must be a positive integer",
        ),
        (
            "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY",
            "lots",
            "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_MEMORY='lots' must be a positive size",
        ),
        (
            "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK",
            "-1Gi",
            "RAY_SANDBOX_NITRO_SANDBOXES_DEFAULT_DISK='-1Gi' must be a positive size",
        ),
    ],
)
def test_settings_errors(monkeypatch, name, value, match):
    monkeypatch.delenv("RAY_SANDBOX_NITRO_SANDBOXES_KERNEL", raising=False)
    monkeypatch.setenv(name, value)
    with pytest.raises(SandboxCreationError, match=match):
        nitro_sandboxes.NitroSettings.from_env()


def test_firecracker_config_options():
    settings = nitro_sandboxes.NitroSettings(
        firecracker="fc",
        kernel="image.eif",
        initrd=None,
        mode="direct",
        cpu_overcommit=True,
        default_vcpus=1,
        default_memory=512 << 20,
        default_disk=1 << 30,
        debug=True,
    )
    config = nitro_sandboxes.firecracker_config(
        kernel="image.eif",
        initrd=None,
        size=nitro_sandboxes.SandboxSize(vcpus=1, memory_mib=256, disk_bytes=1 << 30),
        rootfs="rootfs.erofs",
        scratch="scratch.ext4",
        vsock="v.sock",
        lease=None,
        settings=settings,
    )
    assert "initrd_path" not in config["boot-source"]
    assert config["enclave"] == {
        "cpu_overcommit": True,
        "direct_mode": True,
        "debug_mode": True,
    }
    assert config["vsock"] == {"guest_cid": 3, "uds_path": "v.sock"}
    # Debug mode shows the guest console, so the kernel isn't quiet.
    assert "quiet" not in config["boot-source"]["boot_args"]
    config = nitro_sandboxes.firecracker_config(
        kernel="image.eif",
        initrd=None,
        size=nitro_sandboxes.SandboxSize(vcpus=1, memory_mib=256, disk_bytes=1 << 30),
        rootfs="rootfs.erofs",
        scratch="scratch.ext4",
        vsock="v.sock",
        lease=None,
        settings=dataclasses.replace(settings, debug=False),
    )
    assert config["boot-source"]["boot_args"].endswith(" quiet")


def test_a_directory_left_without_an_owner_file_is_reclaimed(node):
    backend, _, _ = node
    orphan = os.path.join(nitro_sandboxes._STATE_DIR, "ray-sandbox-0000000000aa")
    os.mkdir(orphan)
    assert backend.reclaim_unowned() == []  # Maybe being created.
    old = time.time() - nitro_sandboxes._ORPHAN_DIR_SECONDS - 1
    os.utime(orphan, (old, old))
    assert backend.reclaim_unowned() == ["ray-sandbox-0000000000aa"]
    assert not os.path.exists(orphan)


def test_the_private_directory_needs_safe_ancestors(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)  # Writable by all, without the sticky bit.
    with pytest.raises(SandboxCreationError, match="sticky bit"):
        nitro_sandboxes._make_private_dir(str(shared / "nitro-sandboxes"))
    shared.chmod(0o1777)
    nitro_sandboxes._make_private_dir(str(shared / "nitro-sandboxes"))


def test_the_backend_keeps_its_state_outside_ray_s_temp_directory():
    # Ray makes its temp directory writable by every user, without the
    # sticky bit, so the private directory's check would refuse anything in it.
    assert os.path.commonpath([nitro_sandboxes._STATE_DIR, "/tmp/ray"]) != "/tmp/ray"


def test_the_guest_image_that_was_checked_is_the_one_booted(node, monkeypatch):
    backend, _, tmp_path = node
    link = tmp_path / "current-kernel"
    link.symlink_to(tmp_path / "vmlinuz")
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_KERNEL", str(link))
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    with open(
        os.path.join(nitro_sandboxes._STATE_DIR, sandbox_id, "firecracker.json")
    ) as f:
        boot = json.load(f)["boot-source"]
    assert boot["kernel_image_path"] == "kernel"
    vm_dir = backend._sandboxes[sandbox_id]["vm_dir"]
    # The link's target when it was checked, not whatever the link names now.
    os.unlink(link)
    link.symlink_to(tmp_path / "initrd.img")
    assert os.path.samefile(os.path.join(vm_dir, "kernel"), tmp_path / "vmlinuz")


def test_a_guest_image_others_can_change_is_refused(node):
    # The backend boots it as root, so only root or its own user may own it.
    backend, _, tmp_path = node
    initrd = tmp_path / "initrd.img"
    initrd.chmod(0o666)
    with pytest.raises(SandboxCreationError, match="only its owner may write"):
        backend.create_sandbox(_config(tmp_path))
    initrd.chmod(0o644)
    tmp_path.chmod(0o777)
    try:
        with pytest.raises(SandboxCreationError, match="sticky bit"):
            backend.create_sandbox(_config(tmp_path))
    finally:
        tmp_path.chmod(0o755)
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))


def _launcher(spec, **kwargs):
    """Run the launcher on ``spec`` as the backend does."""
    return subprocess.run(
        [sys.executable, "-I", "-S", nitro_sandboxes._LAUNCHER, json.dumps(spec)],
        capture_output=True,
        text=True,
        env={},
        timeout=60,
        **kwargs,
    )


def test_the_launcher_applies_its_spec_before_the_program_runs(tmp_path):
    # What the program sees, from inside it.
    report = (
        "cat /proc/self/status; echo; cat /proc/self/limits; echo;"
        " tr '\\0' ' ' < /proc/$$/environ; echo; echo; ls /proc/self/fd; echo; pwd"
    )
    # A stand-in for the cgroup directory the backend makes: the launcher
    # writes its pid, which exec gives to the program, to cgroup.procs.
    cgroup = tmp_path / "cgroup"
    cgroup.mkdir()
    (cgroup / "cgroup.procs").write_text("")
    spec = {
        "path": "/bin/sh",
        "argv": ["sh", "-c", report],
        "env": {"PATH": "/usr/bin:/bin", "ONLY": "this"},
        "cwd": str(tmp_path),
        "cgroup": str(cgroup),
        "rlimits": {"core": 0, "fsize": 1 << 20, "nofile": 64},
    }
    # Two inherited files, one far above the program's open-file limit.
    high = min(resource.getrlimit(resource.RLIMIT_NOFILE)[0] - 1, 4095)
    with open(tmp_path / "inherited", "w") as extra:
        os.set_inheritable(extra.fileno(), True)
        os.dup2(extra.fileno(), high, inheritable=True)
        try:
            result = _launcher(spec, close_fds=False)
        finally:
            os.close(high)
    assert result.returncode == 0, result.stderr
    status, limits, env, fds, cwd = result.stdout.split("\n\n")
    fields = dict(line.split(":\t", 1) for line in status.splitlines() if ":\t" in line)
    # The status is cat's, whose parent is the program.
    assert (cgroup / "cgroup.procs").read_text() == fields["PPid"]
    assert fields["NoNewPrivs"] == "1"
    ignored = int(fields["SigIgn"], 16)
    for sig in (signal.SIGINT, signal.SIGQUIT):
        assert ignored & (1 << (sig - 1))
    # Python ignores these, and the program gets their defaults.
    for sig in (signal.SIGPIPE, signal.SIGXFSZ):
        assert not ignored & (1 << (sig - 1))
    assert "Max file size             1048576              1048576" in limits
    assert "Max open files            64                   64" in limits
    assert "Max core file size        0                    0" in limits
    # What the program was started with, before the shell adds its own.
    assert sorted(env.split()) == ["ONLY=this", "PATH=/usr/bin:/bin"]
    # The standard streams, and the directory ls reads.
    assert len(fds.split()) == 4
    assert cwd.strip() == str(tmp_path)


def test_a_launcher_that_can_t_apply_its_spec_says_why(tmp_path):
    result = _launcher(
        {
            "path": "/bin/true",
            "argv": ["true"],
            "env": {},
            "cwd": str(tmp_path / "missing"),
        }
    )
    assert result.returncode == 126
    assert result.stderr.startswith("ray-nitro-sandboxes launcher: ")
    assert "missing" in result.stderr


@pytest.mark.skipif(os.geteuid() != 0, reason="dropping to another uid takes root")
def test_the_launcher_drops_to_its_uid_and_groups(tmp_path):
    tmp_path.chmod(0o755)
    result = _launcher(
        {
            "path": "/bin/sh",
            "argv": [
                "sh",
                "-c",
                "grep -E '^(Uid|Gid|Groups|CapEff|CapPrm):' /proc/self/status",
            ],
            "env": {},
            "cwd": str(tmp_path),
            "uid": 1879048200,
            "gid": 1879048200,
            "groups": [1879048300],
            "rlimits": {"nproc": 8},
        }
    )
    assert result.returncode == 0, result.stderr
    fields = dict(line.split(":\t", 1) for line in result.stdout.splitlines())
    assert fields["Uid"].split() == ["1879048200"] * 4
    assert fields["Gid"].split() == ["1879048200"] * 4
    assert fields["Groups"].split() == ["1879048300"]
    assert fields["CapEff"] == fields["CapPrm"] == "0000000000000000"


def test_firecracker_never_runs_as_root(monkeypatch):
    settings = nitro_sandboxes.NitroSettings.from_env()
    first = settings.uid_first
    monkeypatch.setattr(nitro_sandboxes.os, "geteuid", lambda: 0)
    assert nitro_sandboxes._firecracker_ids(settings, first + 3) == (first + 3,) * 2
    jailed = dataclasses.replace(settings, jailer="/usr/local/bin/jailer")
    assert nitro_sandboxes._firecracker_ids(jailed, first) == (first, first)
    # A backend that isn't root starts Firecracker as itself, which isn't root.
    monkeypatch.setattr(nitro_sandboxes.os, "geteuid", lambda: 1000)
    assert nitro_sandboxes._firecracker_ids(settings, first + 3) is None
    assert nitro_sandboxes._firecracker_ids(jailed, first + 1) == (first + 1,) * 2


@pytest.mark.parametrize(
    "value, expected",
    [
        ("", (1879048192, 1879049215)),
        (" 2000000000-2000000009 ", (2000000000, 2000000009)),
        ("5-5", (5, 5)),
    ],
)
def test_the_uid_range(monkeypatch, value, expected):
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", value)
    settings = nitro_sandboxes.NitroSettings.from_env()
    assert (settings.uid_first, settings.uid_last) == expected


@pytest.mark.parametrize("value", ["0-10", "10-5", "5", "a-b", "1-2147483647", "-5-10"])
def test_a_bad_uid_range_is_refused(monkeypatch, value):
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", value)
    with pytest.raises(SandboxCreationError, match="must be FIRST-LAST"):
        nitro_sandboxes.NitroSettings.from_env()


@pytest.mark.parametrize(
    "name, value, match",
    [
        ("FIRECRACKER_MEMORY", "lots", "FIRECRACKER_MEMORY='lots'"),
        ("FIRECRACKER_PIDS", "0", "FIRECRACKER_PIDS='0'"),
        ("FIRECRACKER_FILES", "-1", "FIRECRACKER_FILES='-1'"),
        ("DISK_IOPS", "1.5", "DISK_IOPS='1.5'"),
        ("NETWORK_BANDWIDTH", "fast", "NETWORK_BANDWIDTH='fast'"),
    ],
)
def test_bad_limits_are_refused(monkeypatch, name, value, match):
    monkeypatch.setenv(f"RAY_SANDBOX_NITRO_SANDBOXES_{name}", value)
    with pytest.raises(SandboxCreationError, match=match):
        nitro_sandboxes.NitroSettings.from_env()


def test_each_sandbox_gets_a_uid_of_its_own_until_the_range_runs_out(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", "2000000000-2000000001")
    first = backend.create_sandbox(_config(tmp_path))
    second = backend.create_sandbox(_config(tmp_path))
    uids = {backend._sandboxes[s]["uid"] for s in (first, second)}
    assert uids == {2000000000, 2000000001}
    with pytest.raises(SandboxCreationError, match="give it a larger range"):
        backend.create_sandbox(_config(tmp_path))
    # A deleted sandbox's uid goes to the next one.
    uid = backend._sandboxes[first]["uid"]
    backend.delete_sandbox(first)
    assert backend._sandboxes[backend.create_sandbox(_config(tmp_path))]["uid"] == uid


def test_workers_with_different_uid_ranges_never_share_a_uid(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", "2000000001-2000000002")
    first = backend.create_sandbox(_config(tmp_path))
    assert backend._sandboxes[first]["uid"] == 2000000001
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", "2000000000-2000000001")
    second = backend.create_sandbox(_config(tmp_path))
    assert backend._sandboxes[second]["uid"] == 2000000000
    with pytest.raises(SandboxCreationError, match="give it a larger range"):
        backend.create_sandbox(_config(tmp_path))


def test_a_uid_that_a_process_runs_as_isn_t_handed_out(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE", "2000000000-2000000001")
    # Such as a process a Firecracker without a cgroup left behind.
    monkeypatch.setattr(
        nitro_sandboxes, "_uids_running", lambda first, last: {2000000000}
    )
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    assert backend._sandboxes[sandbox_id]["uid"] == 2000000001


def test_uids_running_reads_every_process():
    uid = os.getuid()
    assert nitro_sandboxes._uids_running(uid, uid) == {uid}
    assert nitro_sandboxes._uids_running(2000000000, 2000000001) == set()


_FAKE_JAILER = """#!/bin/sh
# Records its arguments, then runs Firecracker's in its own directory, as the
# real jailer does in the chroot it pivots into.
if [ "$1" = --version ]; then echo "Jailer v${{FAKE_FC_JAILER_VERSION:-1.18.0}}"; exit 0; fi
printf '%s\\n' "$@" > {record}
while [ "$1" != -- ]; do
  case "$1" in --id) id=$2 ;; --exec-file) exec_file=$2 ;; esac
  shift
done
shift
exec "$exec_file" --id "$id" "$@"
"""


@pytest.fixture
def jailer(node, monkeypatch):
    backend, _, tmp_path = node
    record = tmp_path / "jailer-args"
    path = tmp_path / "jailer"
    path.write_text(_FAKE_JAILER.format(record=record))
    path.chmod(0o755)
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_JAILER", str(path))
    # The tests' own user, which chown accepts without root.
    monkeypatch.setattr(
        nitro_sandboxes, "_firecracker_ids", lambda s, i: (os.getuid(), os.getgid())
    )
    monkeypatch.setattr(nitro_sandboxes, "_PROC_MISC", str(tmp_path / "misc"))
    (tmp_path / "misc").write_text(" 58 memory_bandwidth\n258 nitro_enclaves\n")
    # RLIMIT_NPROC counts every thread of the tests' user, not of one sandbox's.
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_PIDS", "1000000")
    return backend, tmp_path, record


def test_the_jailer_starts_firecracker_with_its_limits(jailer, monkeypatch):
    backend, tmp_path, record = jailer
    monkeypatch.setattr(nitro_sandboxes, "_cgroups_writable", lambda: True)
    monkeypatch.setenv("RAY_SANDBOX_NITRO_SANDBOXES_FIRECRACKER_MEMORY", "128Mi")
    sandbox_id = backend.create_sandbox(_config(tmp_path, disk="64Mi"))
    meta = backend._sandboxes[sandbox_id]
    args = record.read_text().splitlines()
    separator = args.index("--")
    jailer_args = dict(zip(args[:separator:2], args[1:separator:2]))
    assert jailer_args == {
        "--id": sandbox_id,
        "--exec-file": os.path.realpath(tmp_path / "firecracker"),
        "--uid": str(os.getuid()),
        "--gid": str(os.getgid()),
        "--chroot-base-dir": os.path.join(nitro_sandboxes._STATE_DIR, "jail"),
        "--cgroup-version": "2",
        "--parent-cgroup": "ray-nitro-sandboxes",
        # Pairs repeat a key; the last of each is kept.
        "--cgroup": "pids.max=1000000",
        "--resource-limit": "no-file=1024",
    }
    assert "memory.max=134217728" in args and f"fsize={64 << 20}" in args
    assert args[separator + 1 :] == [
        "--no-api",
        "--config-file",
        "firecracker.json",
        "--level",
        "Warning",
    ]
    # Its directory is the jail's root, which Firecracker's paths are relative to.
    assert meta["vm_dir"] == os.path.join(
        nitro_sandboxes._STATE_DIR, "jail", "firecracker", sandbox_id, "root"
    )
    assert _run_ok(backend, sandbox_id, "echo ok") == "ok\n"
    backend.delete_sandbox(sandbox_id)
    assert not os.path.exists(os.path.dirname(meta["vm_dir"]))


def test_without_a_cgroup_the_jailer_gets_no_cgroup_version(jailer):
    # Given version 2 and no --cgroup, the jailer would join the cgroup
    # named for Firecracker's binary, if one exists.
    backend, tmp_path, record = jailer
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))
    args = record.read_text().splitlines()
    assert "--cgroup-version" not in args and "--parent-cgroup" not in args
    assert "--cgroup" not in args


def _run_ok(backend, sandbox_id, command):
    result = backend.exec_command(sandbox_id, command)
    assert result.exit_code == 0, result.stderr
    return result.stdout


def test_the_jailer_must_match_firecracker(jailer, monkeypatch):
    backend, tmp_path, _ = jailer
    monkeypatch.setenv("FAKE_FC_JAILER_VERSION", "1.18.1")
    with pytest.raises(SandboxCreationError, match="install both from the same"):
        backend.create_sandbox(_config(tmp_path))


def test_the_jailer_of_1_18_0_needs_a_device_minor_of_100_or_more(jailer):
    # Its /proc/misc parser misses a minor that the kernel pads with a space.
    backend, tmp_path, _ = jailer
    (tmp_path / "misc").write_text(" 99 nitro_enclaves\n")
    with pytest.raises(SandboxCreationError, match="issue #6490"):
        backend.create_sandbox(_config(tmp_path))


def test_the_device_minor_comes_from_proc_misc(tmp_path, monkeypatch):
    misc = tmp_path / "misc"
    misc.write_text("  1 psaux\n 58 nitro_enclaves\n183 hw_random\n")
    monkeypatch.setattr(nitro_sandboxes, "_PROC_MISC", str(misc))
    assert nitro_sandboxes._misc_minor("nitro_enclaves") == 58
    assert nitro_sandboxes._misc_minor("hw_random") == 183
    assert nitro_sandboxes._misc_minor("nope") is None
    misc.unlink()
    assert nitro_sandboxes._misc_minor("nitro_enclaves") is None


def test_without_the_jailer_the_device_needs_a_group_of_its_own(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(
        nitro_sandboxes, "_firecracker_ids", lambda s, i: (os.getuid(), os.getgid())
    )
    device = tmp_path / "nitro_enclaves"
    device.chmod(0o600)
    with pytest.raises(SandboxCreationError, match="a group of its own"):
        backend.check_resources()
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if os.fspath(path) == str(device):
            # Group 993, read and write: as a udev rule leaves it.
            values = list(info)
            values[stat_module.ST_GID] = 993
            values[stat_module.ST_MODE] = stat_module.S_IFCHR | 0o660
            return os.stat_result(values)
        return info

    monkeypatch.setattr(nitro_sandboxes.os, "stat", stat)
    backend.check_resources()


def test_a_device_group_that_became_root_s_is_refused_at_launch(node, monkeypatch):
    backend, _, tmp_path = node
    monkeypatch.setattr(
        nitro_sandboxes, "_firecracker_ids", lambda s, i: (os.getuid(), os.getgid())
    )
    device = str(tmp_path / "nitro_enclaves")
    group = {"gid": 993}
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if os.fspath(path) == device:
            values = list(info)
            values[stat_module.ST_GID] = group["gid"]
            values[stat_module.ST_MODE] = stat_module.S_IFCHR | 0o660
            return os.stat_result(values)
        return info

    real_mkfs = nitro_sandboxes._make_scratch_disk

    def mkfs(*args, **kwargs):
        # After the platform check and before the launch, root's group.
        group["gid"] = 0
        return real_mkfs(*args, **kwargs)

    monkeypatch.setattr(nitro_sandboxes.os, "stat", stat)
    monkeypatch.setattr(nitro_sandboxes, "_make_scratch_disk", mkfs)
    with pytest.raises(SandboxCreationError, match="has group 0 and mode 660"):
        backend.create_sandbox(_config(tmp_path))
    assert not backend._sandboxes


def test_rate_limiters_go_on_both_disks_and_both_directions():
    settings = dataclasses.replace(
        nitro_sandboxes.NitroSettings.from_env(),
        kernel="vmlinuz",
        disk_bandwidth=8 << 20,
        disk_iops=500,
        network_bandwidth=1 << 20,
    )
    lease = nitro_network.Lease(
        index=0, tap="rsn0", address="10.200.0.2", gateway="10.200.0.1", prefix=30
    )
    config = nitro_sandboxes.firecracker_config(
        kernel="kernel",
        initrd="initrd",
        size=nitro_sandboxes.SandboxSize(vcpus=1, memory_mib=512, disk_bytes=1 << 30),
        rootfs="rootfs.erofs",
        scratch="scratch.ext4",
        vsock="vsock.sock",
        lease=lease,
        settings=settings,
    )
    disk = {
        "bandwidth": {"size": 8 << 20, "refill_time": 1000},
        "ops": {"size": 500, "refill_time": 1000},
    }
    assert [d["rate_limiter"] for d in config["drives"]] == [disk, disk]
    net = {"bandwidth": {"size": 1 << 20, "refill_time": 1000}}
    nic = config["network-interfaces"][0]
    assert nic["rx_rate_limiter"] == nic["tx_rate_limiter"] == net
    # Unset, there are none.
    config = nitro_sandboxes.firecracker_config(
        kernel="kernel",
        initrd="initrd",
        size=nitro_sandboxes.SandboxSize(vcpus=1, memory_mib=512, disk_bytes=1 << 30),
        rootfs="rootfs.erofs",
        scratch="scratch.ext4",
        vsock="vsock.sock",
        lease=lease,
        settings=nitro_sandboxes.NitroSettings.from_env(),
    )
    assert not any("rate_limiter" in d for d in config["drives"])
    assert "rx_rate_limiter" not in config["network-interfaces"][0]


def test_each_request_caps_its_reply(node):
    backend, _, tmp_path = node
    sandbox_id = backend.create_sandbox(_config(tmp_path))
    client = backend._sandboxes[sandbox_id]["client"]
    real_request = client.request
    limits = []

    def spy(message, *args, **kwargs):
        limits.append((message["op"], kwargs.get("max_payload_bytes")))
        return real_request(message, *args, **kwargs)

    client.request = spy
    backend.exec_command(sandbox_id, "true")
    backend.write_file(sandbox_id, "/tmp/f", b"x")
    backend.read_file(sandbox_id, "/tmp/f")
    reply = nitro_sandboxes._MAX_REPLY_BYTES
    assert limits == [("exec", reply), ("write_file", 0), ("read_file", reply)]


def test_the_image_cache_is_the_backend_s_own(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setattr(nitro_sandboxes, "_STATE_DIR", str(state))
    backend = nitro_sandboxes.NitroSandboxBackend()
    assert backend._images_dir == str(state / "images")
    assert os.path.realpath(backend._image_manager.images_dir) == str(state / "images")


def test_a_root_filesystem_others_can_change_is_refused(node):
    backend, images, tmp_path = node
    os.chmod(images.rootfs, 0o666)
    with pytest.raises(SandboxCreationError, match="root filesystem"):
        backend.create_sandbox(_config(tmp_path))
    os.chmod(images.rootfs, 0o644)
    backend.delete_sandbox(backend.create_sandbox(_config(tmp_path)))


def test_cgroups_need_the_memory_and_pids_controllers_below_the_root(
    tmp_path, monkeypatch
):
    root = tmp_path / "cgroup"
    root.mkdir()
    monkeypatch.setattr(nitro_sandboxes, "_CGROUP_ROOT", str(root))
    assert not nitro_sandboxes._cgroups_writable()  # No cgroup v2 tree.
    (root / "cgroup.controllers").write_text("cpu io memory\n")
    assert not nitro_sandboxes._cgroups_writable()
    (root / "cgroup.controllers").write_text("cpu io memory pids\n")
    # In a container, the kernel refuses them in the container's own cgroup.
    (root / "cgroup.subtree_control").mkdir()
    assert not nitro_sandboxes._cgroups_writable()
    (root / "cgroup.subtree_control").rmdir()
    (root / "cgroup.subtree_control").write_text("")
    assert nitro_sandboxes._cgroups_writable()
    assert (root / "cgroup.subtree_control").read_text() == "+memory +pids"


def test_the_registry_builds_the_backend(tmp_path):
    factory = resolve_backend_factory("nitro-sandboxes")
    backend = factory(image_manager=FakeImageManager(str(tmp_path)))
    assert isinstance(backend, nitro_sandboxes.NitroSandboxBackend)
    assert resolve_backend_factory("NITRO-SANDBOXES") is factory


if __name__ == "__main__":
    sys.exit(pytest.main(["-sv", __file__]))
