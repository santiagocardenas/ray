"""Networking for network="public" Nitro Sandboxes on the parent instance.

Each such sandbox gets a TAP device on the parent and a /30 of
``RAY_SANDBOX_NITRO_SANDBOXES_SUBNET``: the parent's end of the TAP is the guest's
gateway, and the parent routes and masquerades the guest's traffic. The guest
gets IPv4 only.

All filtering runs on the parent, outside the sandbox, in one nftables table
that every Ray process on the node shares, ``inet ray_nitro_sandboxes``:

* The ``forward`` chain drops traffic between sandboxes, lets replies reach
  a sandbox only on connections it opened, which carry its conntrack mark
  (the ``replies`` set pairs each TAP with its sandbox's mark), and sends
  each sandbox's own traffic to its chain through the ``sandboxes`` verdict
  map. A TAP that isn't
  in the map, such as one whose sandbox is being torn down, is dropped.
* A sandbox's chain checks each packet, in this order: IPv4 from the
  sandbox's own address only; never the instance metadata service, which
  it rejects; the sandbox's mark on each new connection; at most
  ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS`` tracked connections; DNS to the
  sandbox's resolvers; then the denylist (``egress_guard.always_denied``)
  and the allowlist, as on gVisor. Packets are matched one by one, so flows
  that a new allowlist no longer permits stall from their next outbound
  packet on; replies already on their way still arrive.
* The ``input`` chain drops everything a sandbox sends to the parent itself.
* The ``postrouting`` chain masquerades sandbox addresses (the ``addresses``
  set) behind the parent's.

The table sets the whole 32-bit conntrack mark of every connection a sandbox
opens, so other rulesets on the node must leave those marks alone. A sandbox
that gets the /30 of an earlier one receives none of the earlier one's
replies; a connection of its own whose addresses and ports match one the
earlier sandbox left in conntrack stalls until conntrack forgets that entry.

The table's base chains are rewritten in the same transaction that adds a
sandbox, so a node whose table predates this Ray picks up its rules.
"""

import hashlib
import ipaddress
import os
import subprocess
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from ray.experimental.sandbox._internal import egress_guard
from ray.experimental.sandbox._internal.nitro_sandboxes import trust
from ray.experimental.sandbox.config import (
    INTERNET,
    INTERNET_EXCLUDED_IPV4,
    normalize_cidr_allowlist,
    parse_cidr_allowlist_entry,
)

TABLE = "ray_nitro_sandboxes"
TAP_PREFIX = "rsn"
SUBNET_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_SUBNET"
# Part of RFC 2544's benchmarking range, which holds no public addresses. A
# VPC can still use it, so RAY_SANDBOX_NITRO_SANDBOXES_SUBNET overrides it. The default
# allowlist (``internet``) leaves it out, so no sandbox reaches another's
# address or the parent's through the allowlist either.
DEFAULT_SUBNET = "198.19.0.0/16"
MAX_CONNECTIONS_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS"
DEFAULT_MAX_CONNECTIONS = 4096

# The instance metadata service, which the guest would otherwise reach with
# the parent's IAM credentials. The denylist holds it too; this rule runs
# ahead of DNS, so not even a resolver entry opens it.
_IMDS = "169.254.169.254"

_NFT_TIMEOUT_SECONDS = 10


class NetworkError(Exception):
    """The parent can't set up or change a sandbox's network."""


@dataclass(frozen=True)
class Lease:
    """A sandbox's TAP and addresses.

    Attributes:
        index: The /30's position in the subnet.
        tap: The TAP device's name.
        gateway: The parent's address on the TAP.
        address: The guest's address.
        prefix: The prefix length of both.
        chain: The sandbox's nftables chain.
    """

    index: int
    tap: str
    gateway: str
    address: str
    prefix: int = 30

    def __post_init__(self) -> None:
        # Leases are read back from owner files, and their fields go into
        # nft commands.
        if type(self.index) is not int or self.index < 0:
            raise ValueError(f"invalid lease index {self.index!r}")
        if not self.tap.startswith(TAP_PREFIX):
            raise ValueError(f"invalid TAP name {self.tap!r}")
        tap_name(self.tap[len(TAP_PREFIX) :])
        for value in (self.gateway, self.address):
            if str(ipaddress.IPv4Address(value)) != value:
                raise ValueError(f"invalid lease address {value!r}")

    @property
    def chain(self) -> str:
        return f"sandbox_{self.tap[len(TAP_PREFIX):]}"

    @property
    def connections(self) -> str:
        """The set that counts the sandbox's tracked connections.

        One per sandbox: an element keeps the limit it was added with, so a
        shared set would apply a stale limit to an address used again.
        """
        return f"connections_{self.tap[len(TAP_PREFIX):]}"

    @property
    def mark(self) -> int:
        """The conntrack mark of the sandbox's connections.

        Replies reach the sandbox's TAP only on connections with this mark,
        so a sandbox that takes over a /30 gets no replies on connections of
        the sandbox that held it before, which conntrack keeps until they
        time out. Derived from the TAP's name, which holds 48 random bits of
        the sandbox ID, and never 0, the mark of unmarked connections.
        """
        digest = hashlib.blake2b(self.tap.encode(), digest_size=4).digest()
        return int.from_bytes(digest, "big") or 1


def subnet_from_env() -> ipaddress.IPv4Network:
    """The subnet that sandbox /30s come from.

    Returns:
        ``RAY_SANDBOX_NITRO_SANDBOXES_SUBNET``, or the default subnet.

    Raises:
        NetworkError: If ``RAY_SANDBOX_NITRO_SANDBOXES_SUBNET`` isn't an IPv4 network
            with room for a /30.
    """
    value = os.environ.get(SUBNET_ENV, "").strip() or DEFAULT_SUBNET
    try:
        subnet = ipaddress.ip_network(value, strict=True)
    except ValueError as err:
        raise NetworkError(f"{SUBNET_ENV}={value!r} is not a network: {err}") from None
    if subnet.version != 4 or subnet.prefixlen > 30:
        raise NetworkError(
            f"{SUBNET_ENV}={value!r} must be an IPv4 network of /30 or larger"
        )
    return subnet


def max_connections_from_env() -> int:
    """The connection limit per sandbox, from the environment."""
    value = os.environ.get(MAX_CONNECTIONS_ENV, "").strip()
    if not value:
        return DEFAULT_MAX_CONNECTIONS
    try:
        limit = int(value)
    except ValueError:
        limit = 0
    if limit <= 0:
        raise NetworkError(
            f"{MAX_CONNECTIONS_ENV}={value!r} must be a positive integer"
        )
    return limit


def tap_name(sandbox_suffix: str) -> str:
    """The TAP name for a sandbox: within the kernel's 15 characters."""
    name = f"{TAP_PREFIX}{sandbox_suffix}"
    if len(name) > 15 or not (name.isascii() and name.isalnum()):
        raise ValueError(f"invalid TAP name {name!r}")
    return name


def lease(subnet: ipaddress.IPv4Network, index: int, sandbox_suffix: str) -> Lease:
    """The lease of the ``index``-th /30 of ``subnet``."""
    blocks = subnet.num_addresses // 4
    if not 0 <= index < blocks:
        raise NetworkError(f"{subnet} has no /30 number {index}")
    base = int(subnet.network_address) + 4 * index
    return Lease(
        index=index,
        tap=tap_name(sandbox_suffix),
        gateway=str(ipaddress.IPv4Address(base + 1)),
        address=str(ipaddress.IPv4Address(base + 2)),
    )


def choose_index(subnet: ipaddress.IPv4Network, used: Iterable[int]) -> int:
    """The lowest /30 of ``subnet`` that ``used`` doesn't hold."""
    taken = set(used)
    for index in range(subnet.num_addresses // 4):
        if index not in taken:
            return index
    raise NetworkError(
        f"every /30 of {subnet} is in use; set {SUBNET_ENV} to a larger network"
    )


def _base_ruleset() -> List[str]:
    t = f"inet {TABLE}"
    tap = f'"{TAP_PREFIX}*"'
    return [
        f"add table {t}",
        f"add set {t} addresses {{ type ipv4_addr; }}",
        f"add map {t} sandboxes {{ type ifname : verdict; }}",
        f"add set {t} replies {{ type ifname . mark; }}",
        f"add chain {t} forward {{ type filter hook forward priority 0; policy accept; }}",
        f"add chain {t} input {{ type filter hook input priority 0; policy accept; }}",
        f"add chain {t} postrouting "
        "{ type nat hook postrouting priority 100; policy accept; }",
        f"flush chain {t} forward",
        f"add rule {t} forward iifname {tap} oifname {tap} drop",
        f"add rule {t} forward oifname . ct mark @replies "
        "ct state established,related accept",
        f"add rule {t} forward oifname {tap} drop",
        f"add rule {t} forward iifname vmap @sandboxes",
        f"add rule {t} forward iifname {tap} drop",
        f"flush chain {t} input",
        f"add rule {t} input iifname {tap} drop",
        f"flush chain {t} postrouting",
        f"add rule {t} postrouting ip saddr @addresses oifname != {tap} masquerade",
    ]


def _allow_rules(cidrs: Sequence[str]) -> List[str]:
    rules = []
    for entry in normalize_cidr_allowlist(cidrs):
        destination, ports = parse_cidr_allowlist_entry(entry)
        if destination == INTERNET:
            match = " ".join(f"ip daddr != {net}" for net in INTERNET_EXCLUDED_IPV4)
        elif ipaddress.ip_network(destination).version == 6:
            continue  # The guest has no IPv6.
        else:
            match = f"ip daddr {destination}"
        if ports is None:
            rules.append(f"{match} accept")
        else:
            rules.extend(
                f"{match} {proto} dport {ports} accept" for proto in ("tcp", "udp")
            )
    return rules


def render_sandbox_ruleset(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    denied: Sequence[str],
    max_connections: int,
    new: bool,
) -> str:
    """The nftables transaction that installs or replaces a sandbox's rules.

    Args:
        sandbox: The sandbox's lease.
        cidrs: Its egress allowlist, in the forms ``cidr_allowlist`` takes.
        resolvers: The resolvers its resolv.conf lists, IPv4.
        denied: Destinations no allowlist entry opens.
        max_connections: Its limit of tracked connections.
        new: Whether the sandbox is new, so the transaction also brings the
            shared table up to date and adds the sandbox to its map and set.

    Returns:
        Text for ``nft -f``.

    Raises:
        ValueError: If an allowlist entry or a resolver is invalid.
    """
    t = f"inet {TABLE}"
    chain = f"{t} {sandbox.chain}"
    lines = _base_ruleset() if new else []
    if new:
        lines.append(
            f"add set {t} {sandbox.connections} "
            "{ type ipv4_addr; size 1; flags dynamic; }"
        )
    lines += [f"add chain {chain}", f"flush chain {chain}"]
    limit = int(max_connections)
    rules = [
        "meta nfproto != ipv4 drop",
        f"ip saddr != {sandbox.address} drop",
        # Rejected, not dropped, so a client in the sandbox fails at once
        # instead of waiting out its timeouts, as the EC2 User Guide does.
        f"ip daddr {_IMDS} reject",
        f"ct state new ct mark set {sandbox.mark:#010x}",
        f"ct state new add @{sandbox.connections} {{ ip saddr ct count over {limit} }} drop",
    ]
    for server in resolvers:
        address = ipaddress.ip_address(str(server).strip())
        if address.version != 4:
            raise ValueError(
                f"dns entry {server!r} is IPv6; Nitro Sandboxes get IPv4 only"
            )
        rules.extend(
            f"ip daddr {address} {proto} dport 53 accept" for proto in ("udp", "tcp")
        )
    v4_denied, _ = egress_guard.collapse(denied)
    if v4_denied:
        rules.append(f"ip daddr {{ {', '.join(v4_denied)} }} drop")
    rules.extend(_allow_rules(cidrs))
    rules.append("drop")
    lines += [f"add rule {chain} {rule}" for rule in rules]
    if new:
        lines += [
            f'add element {t} sandboxes {{ "{sandbox.tap}" : jump {sandbox.chain} }}',
            f"add element {t} addresses {{ {sandbox.address} }}",
            f'add element {t} replies {{ "{sandbox.tap}" . {sandbox.mark:#010x} }}',
        ]
    return "\n".join(lines) + "\n"


def render_removal(sandbox: Lease) -> List[str]:
    """The nftables commands that remove a sandbox, one transaction each.

    Each runs on its own, so that a partly installed sandbox is still
    removed: a command whose object is missing fails without undoing the
    others. The map entry goes first; the forward chain drops a TAP without
    one.
    """
    t = f"inet {TABLE}"
    return [
        f'delete element {t} sandboxes {{ "{sandbox.tap}" }}',
        f'delete element {t} replies {{ "{sandbox.tap}" . {sandbox.mark:#010x} }}',
        f"delete element {t} addresses {{ {sandbox.address} }}",
        f"delete chain {t} {sandbox.chain}",
        f"delete set {t} {sandbox.connections}",
    ]


def apply(ruleset: str) -> None:
    """Run ``ruleset`` as one ``nft`` transaction.

    Args:
        ruleset: nft commands, one per line.

    Raises:
        NetworkError: If nft refuses it or doesn't finish.
    """
    try:
        nft = _program("nft")
        proc = subprocess.run(
            [nft.name, "-f", "-"],
            executable=nft.path,
            input=ruleset,
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT_SECONDS,
            env=_TOOL_ENV,
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        raise NetworkError(f"nft failed: {err}") from err
    if proc.returncode != 0:
        raise NetworkError(f"nft refused the ruleset: {proc.stderr.strip()}")


# The environment of the nft and ip that root runs: a fixed PATH, and the C
# locale, by whose error text remove() tells "already gone".
_TOOL_ENV = {"PATH": trust.SYSTEM_PATH, "LC_ALL": "C"}


def _program(name: str) -> trust.Program:
    """``name`` on the system path, which only root can change.

    Args:
        name: The program, such as "nft".

    Returns:
        The program, to run with ``executable=`` set to its checked path.

    Raises:
        NetworkError: If it's missing, or another user could change it.
    """
    try:
        return trust.trusted_program(name, f"the {name} program")
    except trust.UntrustedFile as err:
        raise NetworkError(str(err)) from None


def _ip(*args: str) -> None:
    try:
        ip = _program("ip")
        proc = subprocess.run(
            [ip.name, *args],
            executable=ip.path,
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT_SECONDS,
            env=_TOOL_ENV,
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        raise NetworkError(f"ip {' '.join(args)} failed: {err}") from err
    if proc.returncode != 0:
        raise NetworkError(f"ip {' '.join(args)} failed: {proc.stderr.strip()}")


def check_table(sandboxes: int) -> None:
    """Raise if the shared table, or one of its base chains, is gone.

    The table holds every network="public" sandbox's containment: without
    it, the node still forwards their traffic, unfiltered, and nothing
    drops what they send to the node itself.

    Args:
        sandboxes: How many network="public" sandboxes run on the node; the
            check runs only if any do.

    Raises:
        NetworkError: Naming the risk, if the table or a base chain is
            missing while such sandboxes run.
    """
    if sandboxes <= 0:
        return
    try:
        nft = _program("nft")
        proc = subprocess.run(
            [nft.name, "list", "table", "inet", TABLE],
            executable=nft.path,
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT_SECONDS,
            env=_TOOL_ENV,
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        raise NetworkError(f"nft failed: {err}") from err
    if proc.returncode == 0:
        missing = [
            chain
            for chain in ("forward", "input", "postrouting")
            if f"chain {chain} {{" not in proc.stdout
        ]
        if not missing:
            return
        what = (
            f"base chains {', '.join(missing)} of the nftables table inet {TABLE} are"
        )
    elif "No such file or directory" in proc.stderr:
        what = f"nftables table inet {TABLE} is"
    else:
        raise NetworkError(f"nft list table failed: {proc.stderr.strip()}")
    raise NetworkError(
        f"The {what} gone while {sandboxes} network='public' Nitro Sandboxes "
        "run on this node, so their traffic leaves the node unfiltered "
        "and can reach the node's own ports. Something removed it, such as "
        "'nft flush ruleset' or a firewall service that reloads the ruleset. "
        "Delete those sandboxes; the next create with network='public' "
        "restores the table"
    )


def check_host() -> None:
    """Raise unless the parent can route sandbox traffic.

    Raises:
        NetworkError: If ``ip`` or ``nft`` is missing, or IPv4 forwarding is
            off. Ray doesn't turn it on: it changes how the whole instance
            routes.
    """
    from shutil import which

    missing = [
        tool for tool in ("ip", "nft") if not which(tool, path=trust.SYSTEM_PATH)
    ]
    if missing:
        raise NetworkError(
            f"network='public' needs {' and '.join(missing)} on the parent "
            f"instance, in {trust.SYSTEM_PATH}; install iproute and nftables"
        )
    for tool in ("ip", "nft"):
        _program(tool)
    try:
        with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as f:
            forwarding = f.read().strip()
    except OSError:
        forwarding = ""
    if forwarding != "1":
        raise NetworkError(
            "network='public' routes sandbox traffic through the parent "
            "instance, which needs IPv4 forwarding: run "
            "'sysctl -w net.ipv4.ip_forward=1' (and persist it in "
            "/etc/sysctl.d) on the node"
        )


def create_tap(sandbox: Lease, owner: Optional[Tuple[int, int]] = None) -> None:
    """Create and bring up the sandbox's TAP, with the gateway address.

    Args:
        sandbox: The sandbox's lease.
        owner: The uid and gid that the sandbox's Firecracker runs as, which
            can then attach to the TAP without CAP_NET_ADMIN, or None.
    """
    owned = [] if owner is None else ["user", str(owner[0]), "group", str(owner[1])]
    _ip("tuntap", "add", "dev", sandbox.tap, "mode", "tap", *owned)
    try:
        # The guest has no IPv6, and the parent shouldn't offer it any.
        try:
            with open(
                f"/proc/sys/net/ipv6/conf/{sandbox.tap}/disable_ipv6",
                "w",
                encoding="ascii",
            ) as f:
                f.write("1")
        except OSError:
            pass  # IPv6 is off on the parent.
        _ip("addr", "add", f"{sandbox.gateway}/{sandbox.prefix}", "dev", sandbox.tap)
        _ip("link", "set", "dev", sandbox.tap, "up")
    except Exception:
        try:
            delete_tap(sandbox.tap)
        except NetworkError:
            pass  # The error that matters is the one being raised.
        raise


def delete_tap(tap: str) -> None:
    """Delete a TAP, if it exists.

    Args:
        tap: The TAP device's name.

    Raises:
        NetworkError: If the TAP exists and ip didn't delete it, so that the
            caller keeps the lease, and the next sandbox doesn't get the /30
            whose gateway address the TAP still has.
    """
    try:
        _ip("link", "delete", "dev", tap)
    except NetworkError as err:
        if "Cannot find device" not in str(err):
            raise


def install(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int] = None,
    owner: Optional[Tuple[int, int]] = None,
) -> None:
    """Create the sandbox's TAP and install its rules.

    Args:
        sandbox: The sandbox's lease.
        cidrs: The egress allowlist, as ``SandboxConfig.cidr_allowlist``.
        resolvers: The IPv4 DNS servers the sandbox may query.
        max_connections: The connections it may track, or None for
            ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``.
        owner: The uid and gid that own the TAP, as ``create_tap`` takes.

    Raises:
        NetworkError: If either fails; nothing is left behind then.
    """
    try:
        ruleset = render_sandbox_ruleset(
            sandbox,
            cidrs,
            resolvers,
            egress_guard.always_denied(),
            max_connections or max_connections_from_env(),
            new=True,
        )
    except (ValueError, OSError) as err:
        raise NetworkError(str(err)) from err
    create_tap(sandbox, owner)
    try:
        apply(ruleset)
    except Exception:
        try:
            remove(sandbox)
        except NetworkError:
            pass  # The error that matters is the one being raised.
        raise


def update(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int] = None,
) -> None:
    """Replace a running sandbox's rules in one transaction.

    The denylist is read again, so an update also applies changes to
    ``RAY_SANDBOX_EGRESS_DENY``. ``max_connections`` must be the limit the
    sandbox was installed with: its connection set keeps that limit, so the
    rule states it, and a different value wouldn't take effect.
    """
    try:
        ruleset = render_sandbox_ruleset(
            sandbox,
            cidrs,
            resolvers,
            egress_guard.always_denied(),
            max_connections or max_connections_from_env(),
            new=False,
        )
    except (ValueError, OSError) as err:
        raise NetworkError(str(err)) from err
    apply(ruleset)


def remove(sandbox: Lease) -> None:
    """Remove a sandbox's rules and TAP, whatever of them exists.

    Args:
        sandbox: The sandbox's lease.

    Raises:
        NetworkError: If nft or ip fails other than on an object that's
            already gone, after every step was tried, so that the caller
            can keep the lease for a later attempt.
    """
    failures = []
    for command in render_removal(sandbox):
        try:
            apply(command + "\n")
        except NetworkError as err:
            if "No such file or directory" not in str(err):
                failures.append(str(err))
    try:
        delete_tap(sandbox.tap)
    except NetworkError as err:
        failures.append(str(err))
    if failures:
        raise NetworkError("; ".join(failures))
