"""Networking for network="public" Nitro Sandboxes on the parent instance.

Each such sandbox gets a network namespace of its own, ``ray-nsb-<id>``,
with a TAP device and a /30 of ``RAY_SANDBOX_NITRO_SANDBOXES_SUBNET``: the
namespace's end of the TAP is the guest's gateway. A veth pair, ``rsv<id>``
on the node and ``rsl<id>`` in the namespace, with the /30 of
``RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET`` at the lease's index, joins the
namespace to the node, which routes and masquerades what the namespace
sends out. The guest gets IPv4 only. A process that can't create a network
namespace, such as a container's without CAP_SYS_ADMIN, can't create these
sandboxes.

All filtering runs outside the sandbox. In the sandbox's namespace, the
process that created the sandbox owns the table ``inet ray_nitro_sandboxes``
(nftables' ``flags owner``, from Linux 5.12): only its netlink socket can
change or delete the table, and the kernel deletes the table when that
socket closes, as when the process ends. The table holds:

* A ``prerouting`` chain, which drops what the TAP sends from any address
  but the guest's before the namespace routes it, and marks the rest.
* The ``forward`` chain, which lets replies reach the TAP only on
  connections the sandbox opened, which carry its conntrack mark, and sends
  what the TAP sends to the sandbox's chain.
* The sandbox's chain, which checks each packet, in this order: IPv4 from
  the sandbox's own address only; never the instance metadata service,
  which it rejects; never the node's own addresses, the veth /30s, or the
  sandboxes' subnet (the ``node`` set); the sandbox's mark on each new
  connection; at most ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``
  tracked connections; DNS to the sandbox's resolvers; then the denylist
  (``egress_guard.always_denied``) and the allowlist, as on gVisor. Packets
  are matched one by one, so flows that a new allowlist no longer permits
  stall from their next outbound packet on; replies already on their way
  still arrive.
* The ``input`` chain, which drops everything the TAP sends to the
  namespace itself, and the ``postrouting`` chain, which masquerades the
  guest's address behind the namespace's end of the veth.

A second table there, ``inet ray_nitro_sandboxes_backstop``, has no owner
and no state. It drops every packet from the TAP and every forwarded packet
that the owned table didn't mark, everything the TAP sends to the namespace
itself, and every IP packet that a process of a sandbox uid sends. While the
owned table is gone, as after the process that owned it ended, the sandbox
has no network.

On the node, the table ``inet ray_nitro_sandboxes``, which every Ray process
there shares, keeps the veths apart, lets only replies reach them, drops
what they send to the node itself and what processes of the sandbox uids
send from it, and masquerades what the veths send out of the node. Each
create and each allowlist change puts it back if it changed. While it is
gone, as after a flush of the node's ruleset, each sandbox keeps the rules
in its namespace, and its packets leave the node without the masquerade,
which the instance's source/destination check drops.

The tables set the whole 32-bit conntrack mark of every connection a
sandbox opens, so other rulesets on the node must leave those marks alone.
"""

import ctypes
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import stat
import subprocess
import threading
import weakref
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ray.experimental.sandbox._internal import egress_guard
from ray.experimental.sandbox._internal.nitro_sandboxes import trust
from ray.experimental.sandbox.config import (
    INTERNET,
    INTERNET_EXCLUDED_IPV4,
    normalize_cidr_allowlist,
    parse_cidr_allowlist_entry,
)

logger = logging.getLogger(__name__)

TABLE = "ray_nitro_sandboxes"
# The table in each sandbox's namespace that drops its traffic while the
# owned table is gone.
BACKSTOP_TABLE = f"{TABLE}_backstop"
TAP_PREFIX = "rsn"
SUBNET_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_SUBNET"
# Part of RFC 2544's benchmarking range, which holds no public addresses. A
# VPC can still use it, so RAY_SANDBOX_NITRO_SANDBOXES_SUBNET overrides it. The default
# allowlist (``internet``) leaves it out, so no sandbox reaches another's
# address or the parent's through the allowlist either.
DEFAULT_SUBNET = "198.19.0.0/16"
MAX_CONNECTIONS_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS"
DEFAULT_MAX_CONNECTIONS = 4096

LINK_SUBNET_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET"
# The rest of RFC 2544's range, which the default allowlist leaves out too.
DEFAULT_LINK_SUBNET = "198.18.0.0/16"
NETNS_PREFIX = "ray-nsb-"
VETH_PREFIX = "rsv"  # The veth's end on the node.
PEER_PREFIX = "rsl"  # Its end in the sandbox's namespace.
NETNS_DIR = "/run/netns"
_NET_CLASS_DIR = "/sys/class/net"
_CLONE_NEWNET = 0x40000000  # <linux/sched.h>

# The instance metadata service, which the guest would otherwise reach with
# the parent's IAM credentials. The denylist holds it too; this rule runs
# ahead of DNS, so not even a resolver entry opens it.
_IMDS = "169.254.169.254"

# The owned table's prerouting chain runs first, and the backstop's after
# it, so that a TAP packet reaches the namespace's routing only with the
# mark that the owned table sets. Both run before connection tracking
# (-200). The kernel's forwarding path answers a packet whose TTL runs out,
# or that exceeds the next hop's MTU, with an ICMP error before the forward
# hook, so the source check can't wait for the forward chain.
_PREROUTING_PRIORITY = -300
_BACKSTOP_PREROUTING_PRIORITY = -250
# After the owned table's filter chains, at priority 0: an accept there
# doesn't end the hook.
_BACKSTOP_PRIORITY = 10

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
    """The node's table: the veths kept apart, and the masquerade."""
    t = f"inet {TABLE}"
    tap = f'"{TAP_PREFIX}*"'
    veth = f'"{VETH_PREFIX}*"'
    return [
        f"add table {t}",
        f"add set {t} firecracker_uids {{ type uid; flags interval; }}",
        f"add chain {t} forward {{ type filter hook forward priority 0; policy accept; }}",
        f"add chain {t} input {{ type filter hook input priority 0; policy accept; }}",
        f"add chain {t} output {{ type filter hook output priority 0; policy accept; }}",
        f"add chain {t} postrouting "
        "{ type nat hook postrouting priority 100; policy accept; }",
        f"flush chain {t} forward",
        # A TAP lives in its sandbox's namespace; one in the node's gets
        # nothing through it.
        f"add rule {t} forward iifname {tap} drop",
        f"add rule {t} forward oifname {tap} drop",
        # The veths: kept apart, and given only replies. The table in each
        # sandbox's namespace filters what its veth sends.
        f"add rule {t} forward iifname {veth} oifname {veth} drop",
        f"add rule {t} forward oifname {veth} ct state established,related accept",
        f"add rule {t} forward oifname {veth} drop",
        f"flush chain {t} input",
        f"add rule {t} input iifname {tap} drop",
        f"add rule {t} input iifname {veth} drop",
        f"flush chain {t} output",
        f"add rule {t} output meta skuid @firecracker_uids drop",
        f"flush chain {t} postrouting",
        f"add rule {t} postrouting iifname {veth} oifname != {veth} masquerade",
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
    node: Sequence[str],
    max_connections: int,
    new: bool,
) -> str:
    """The transaction that installs or replaces the owned table of a sandbox.

    For ``NftOwner.run``, in the sandbox's namespace. It starts with the
    table and its owner flag, as every transaction on an owned table must:
    nft sends a table without flags as a request to clear them, which the
    kernel refuses on an owned table.

    Args:
        sandbox: The sandbox's lease.
        cidrs: Its egress allowlist, in the forms ``cidr_allowlist`` takes.
        resolvers: The resolvers its resolv.conf lists, IPv4.
        denied: Destinations no allowlist entry opens.
        node: Destinations ahead of everything else that the sandbox never
            reaches, as ``node_addresses`` returns them.
        max_connections: Its limit of tracked connections.
        new: Whether the sandbox is new, so the transaction also adds the
            set that counts its connections.

    Returns:
        Text for ``NftOwner.run``.

    Raises:
        ValueError: If an allowlist entry, a resolver, or a ``node`` entry is
            invalid.
    """
    t = f"inet {TABLE}"
    tap = f'"{sandbox.tap}"'
    mark = f"{sandbox.mark:#010x}"
    chain = f"{t} {sandbox.chain}"
    lines = [
        f"add table {t} {{ flags owner; }}",
        f"add set {t} node {{ type ipv4_addr; flags interval; }}",
        f"add chain {t} prerouting {{ type filter hook prerouting priority "
        f"{_PREROUTING_PRIORITY}; policy accept; }}",
        f"add chain {t} forward {{ type filter hook forward priority 0; policy accept; }}",
        f"add chain {t} input {{ type filter hook input priority 0; policy accept; }}",
        f"add chain {t} postrouting "
        "{ type nat hook postrouting priority 100; policy accept; }",
    ]
    if new:
        lines.append(
            f"add set {t} {sandbox.connections} "
            "{ type ipv4_addr; size 1; flags dynamic; }"
        )
    lines += [f"add chain {chain}", f"flush set {t} node"]
    # nftables refuses interval elements that overlap, such as a node
    # address in the link subnet.
    v4_node, _ = egress_guard.collapse(node)
    if v4_node:
        lines.append(f"add element {t} node {{ {', '.join(v4_node)} }}")
    lines += [
        f"flush chain {t} prerouting",
        f"add rule {t} prerouting iifname {tap} meta nfproto != ipv4 drop",
        f"add rule {t} prerouting iifname {tap} ip saddr != {sandbox.address} drop",
        f"add rule {t} prerouting iifname {tap} meta mark set {mark}",
        f"flush chain {t} forward",
        f"add rule {t} forward oifname {tap} ct mark {mark} "
        f"ct state established,related meta mark set {mark} accept",
        f"add rule {t} forward oifname {tap} drop",
        f"add rule {t} forward iifname {tap} jump {sandbox.chain}",
        f"add rule {t} forward drop",
        f"flush chain {t} input",
        f"add rule {t} input iifname {tap} drop",
        f"flush chain {t} postrouting",
        f"add rule {t} postrouting ip saddr {sandbox.address} oifname != {tap} "
        "masquerade",
        f"flush chain {chain}",
    ]
    limit = int(max_connections)
    rules = [
        "meta nfproto != ipv4 drop",
        f"ip saddr != {sandbox.address} drop",
        # Rejected, not dropped, so a client in the sandbox fails at once
        # instead of waiting out its timeouts, as the EC2 User Guide does.
        f"ip daddr {_IMDS} reject",
        # Ahead of the resolvers and the allowlist, so that neither opens
        # the node, the veths, or another sandbox.
        "ip daddr @node drop",
        f"ct state new ct mark set {mark}",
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
    return "\n".join(lines) + "\n"


def render_backstop(sandbox: Lease, uid_range: Optional[Tuple[int, int]]) -> str:
    """The transaction that writes the backstop table in a sandbox's namespace.

    The table drops what the owned table didn't pass: every packet from the
    TAP, and every forwarded packet, without the sandbox's mark, which only
    the owned table sets; everything the TAP sends to the namespace itself;
    and every IP packet that a process of a sandbox uid sends. It has no
    owner, so ``nft`` writes it; the uid range goes in a rule here rather than
    in the owned table, because nft looks a uid up as a user name first.

    Args:
        sandbox: The sandbox's lease.
        uid_range: The first and last uid of the sandboxes' Firecracker
            processes, inclusive, or None.

    Returns:
        Text for ``apply`` in the sandbox's namespace.
    """
    b = f"inet {BACKSTOP_TABLE}"
    mark = f"{sandbox.mark:#010x}"
    taps = f'"{TAP_PREFIX}*"'
    lines = [
        f"add table {b}",
        f"add chain {b} prerouting {{ type filter hook prerouting priority "
        f"{_BACKSTOP_PREROUTING_PRIORITY}; policy accept; }}",
        f"add chain {b} forward {{ type filter hook forward priority "
        f"{_BACKSTOP_PRIORITY}; policy accept; }}",
        f"add chain {b} input {{ type filter hook input priority "
        f"{_BACKSTOP_PRIORITY}; policy accept; }}",
        f"add chain {b} output {{ type filter hook output priority "
        f"{_BACKSTOP_PRIORITY}; policy accept; }}",
        f"flush chain {b} prerouting",
        f"add rule {b} prerouting iifname {taps} meta mark != {mark} drop",
        f"flush chain {b} forward",
        f"add rule {b} forward meta mark != {mark} drop",
        f"flush chain {b} input",
        f"add rule {b} input iifname {taps} drop",
        f"flush chain {b} output",
    ]
    if uid_range is not None:
        first, last = (int(uid) for uid in uid_range)
        lines.append(f"add rule {b} output meta skuid {first}-{last} drop")
    return "\n".join(lines) + "\n"


def apply(ruleset: str, netns: Optional[str] = None) -> None:
    """Run ``ruleset`` as one ``nft`` transaction.

    Args:
        ruleset: nft commands, one per line.
        netns: The path of the network namespace to run it in, or None for
            this process's.

    Raises:
        NetworkError: If nft refuses it or doesn't finish.
    """
    if netns is not None:
        _in_netns(netns, lambda: apply(ruleset))
        return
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


def _ip(*args: str) -> str:
    """Run ip with ``args`` and return what it printed."""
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
    return proc.stdout


def _ip_json(*args: str) -> List[Dict[str, Any]]:
    """Run ``ip -j`` with ``args`` and return its JSON list."""
    out = _ip("-j", *args).strip()
    try:
        entries = json.loads(out) if out else []
    except ValueError as err:
        raise NetworkError(f"ip -j {' '.join(args)} printed no JSON: {err}") from None
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


_BASE_CHAINS = ("forward", "input", "output", "postrouting")
_json_warned = False


def _base_rule_counts() -> Dict[str, int]:
    """How many rules ``_base_ruleset`` puts in each base chain."""
    prefix = f"add rule inet {TABLE} "
    counts = dict.fromkeys(_BASE_CHAINS, 0)
    for line in _base_ruleset():
        if line.startswith(prefix):
            counts[line[len(prefix) :].split(" ", 1)[0]] += 1
    return counts


def _list_table(as_json: bool) -> subprocess.CompletedProcess:
    try:
        nft = _program("nft")
        return subprocess.run(
            [nft.name, *(["-j"] if as_json else []), "list", "table", "inet", TABLE],
            executable=nft.path,
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT_SECONDS,
            env=_TOOL_ENV,
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        raise NetworkError(f"nft failed: {err}") from err


def _table_changes(
    listing: Dict[str, Any],
) -> Tuple[List[str], List[Tuple[str, str]], List[str]]:
    """What differs from what Ray puts in the table, in ``nft -j``'s listing.

    Args:
        listing: The parsed output of ``nft -j list table inet TABLE``.

    Returns:
        The base chains that are gone; each change, as the base chain whose
        risk it brings and what changed; and the base chains that are now
        regular chains.
    """
    objects = [o for o in listing.get("nftables") or [] if isinstance(o, dict)]

    def found(kind: str) -> List[Dict[str, Any]]:
        return [
            o[kind]
            for o in objects
            if isinstance(o.get(kind), dict) and o[kind].get("table") == TABLE
        ]

    chains = {c.get("name"): c for c in found("chain")}
    rules: Dict[str, int] = {}
    for rule in found("rule"):
        rules[rule.get("chain")] = rules.get(rule.get("chain"), 0) + 1
    sets = {s.get("name"): s for s in found("set")}
    missing, changes, unhooked = [], [], []
    for chain, expected in _base_rule_counts().items():
        if chain not in chains:
            missing.append(chain)
            changes.append((chain, f"base chain {chain} is gone"))
        elif chains[chain].get("hook") != chain:
            unhooked.append(chain)
            changes.append((chain, f"chain {chain} is no longer on the {chain} hook"))
        elif rules.get(chain, 0) < expected:
            changes.append(
                (
                    chain,
                    f"base chain {chain} has {rules.get(chain, 0)} of its "
                    f"{expected} rules",
                )
            )
        elif rules[chain] > expected:
            changes.append(
                (
                    chain,
                    f"base chain {chain} has {rules[chain]} rules, not the "
                    f"{expected} that Ray adds",
                )
            )
    uids = sets.get("firecracker_uids")
    if uids is None:
        changes.append(("output", "the set firecracker_uids is gone"))
    elif not uids.get("elem"):
        changes.append(("output", "the set firecracker_uids is empty"))
    return missing, changes, unhooked


def _node_table_changes() -> Tuple[List[str], List[str]]:
    """How the node's table differs from what Ray writes.

    Returns:
        What differs, empty if nothing does; and the base chains that are
        now regular chains, which ``restore_node_table`` must make again.

    Raises:
        NetworkError: If nft fails other than on a missing table.
    """
    global _json_warned
    proc = _list_table(as_json=True)
    if proc.returncode != 0 and "JSON" in proc.stderr:
        if not _json_warned:
            _json_warned = True
            logger.warning(
                "This node's nft has no JSON support (%s), so Ray checks only "
                "that the base chains of the nftables table inet %s are there, "
                "not that they keep their rules",
                proc.stderr.strip(),
                TABLE,
            )
        proc = _list_table(as_json=False)
        if proc.returncode == 0:
            return [
                f"base chain {chain} is gone"
                for chain in _BASE_CHAINS
                if f"chain {chain} {{" not in proc.stdout
            ], []
    if proc.returncode != 0:
        if "No such file or directory" in proc.stderr:
            return ["the table is gone"], []
        raise NetworkError(f"nft list table failed: {proc.stderr.strip()}")
    try:
        listing = json.loads(proc.stdout)
    except ValueError as err:
        raise NetworkError(f"nft -j list table printed no JSON: {err}") from None
    _, changes, unhooked = _table_changes(listing if isinstance(listing, dict) else {})
    return [change for _, change in changes], unhooked


def restore_node_table(
    uid_range: Optional[Tuple[int, int]] = None, running: int = 0
) -> None:
    """Write the node's table as Ray writes it, and log what had changed.

    The tables in the sandboxes' namespaces don't depend on it to keep a
    sandbox from the node or from other sandboxes; without it, their traffic
    leaves the node without the masquerade, so it gets no replies.

    Args:
        uid_range: The sandbox uids for the ``output`` chain's set, as
            ``guard_uids`` takes, or None. A range that nft refuses is
            logged.
        running: How many sandboxes in network namespaces run on the node:
            with none, a missing table is a node's first sandbox, not a
            change worth logging.

    Raises:
        NetworkError: If nft refuses the table.
    """
    # TODO(santiagocardenas): Restore the node's table as soon as something
    # removes or changes it, such as `nft flush ruleset` on the node, by
    # watching nftables' change notifications. Until then, sandboxes keep
    # their own filters but have no egress until the next create or
    # allowlist change on this node, which call this.
    changes, unhooked = _node_table_changes()
    if changes and running > 0:
        logger.warning(
            "The nftables table inet %s on this node changed while %d "
            "network='public' Nitro Sandboxes ran (%s), as after 'nft flush "
            "ruleset' or a firewall service that reloads the ruleset. Ray "
            "wrote it again. The sandboxes kept the rules in their network "
            "namespaces; while the table or its postrouting chain was gone, "
            "their connections out of the node failed",
            TABLE,
            running,
            "; ".join(changes),
        )
    remade = []
    for chain in unhooked:
        if chain not in _BASE_CHAINS:
            raise ValueError(f"{chain!r} is not a base chain of the table")
        # nft can't put an existing chain on a hook: make it again.
        remade += [
            f"flush chain inet {TABLE} {chain}",
            f"delete chain inet {TABLE} {chain}",
        ]
    ruleset = "\n".join([*remade, *_base_ruleset()]) + "\n"
    if uid_range is None:
        apply(ruleset)
        return
    first, last = (int(uid) for uid in uid_range)
    try:
        apply(
            ruleset
            + f"add element inet {TABLE} firecracker_uids {{ {first}-{last} }}\n"
        )
    except NetworkError:
        apply(ruleset)
        _guard_uids_or_warn(uid_range)


def node_addresses(
    subnet: ipaddress.IPv4Network, link_subnet: ipaddress.IPv4Network
) -> List[str]:
    """What a sandbox never reaches, whatever its allowlist says.

    Every address the node's kernel delivers locally, from the ``local`` and
    ``broadcast`` entries of its local routing table, 127.0.0.0/8 among
    them; the veth /30s; and the sandboxes' subnet. A snapshot: an address
    the node gains later is in it from the sandbox's next allowlist change.

    Args:
        subnet: The sandboxes' subnet.
        link_subnet: The subnet of the veth /30s.

    Returns:
        IPv4 networks, merged so that none overlaps another.

    Raises:
        NetworkError: If ip fails.
    """
    found = [str(subnet), str(link_subnet)]
    for route in _ip_json("-4", "route", "show", "table", "local"):
        if route.get("type") not in ("local", "broadcast"):
            continue
        try:
            found.append(str(ipaddress.ip_network(str(route.get("dst")), strict=False)))
        except ValueError:
            continue
    v4, _ = egress_guard.collapse(found)
    return v4


def guard_uids(uid_range: Tuple[int, int], netns: Optional[str] = None) -> None:
    """Add a range of sandbox uids to the ``output`` chain's set.

    A separate transaction from a sandbox's install, because nft can refuse an
    interval that overlaps one the set holds without being the same, as nft
    1.0.2 and 1.0.4 do. A Ray worker with another
    ``RAY_SANDBOX_NITRO_SANDBOXES_UID_RANGE`` may have added such an interval.
    The same range again is accepted.

    Args:
        uid_range: The first and last uid, inclusive.
        netns: The path of the network namespace whose table gets them, or
            None for this process's.

    Raises:
        NetworkError: If nft refuses it.
    """
    first, last = (int(uid) for uid in uid_range)
    element = f"add element inet {TABLE} firecracker_uids {{ {first}-{last} }}\n"
    if netns is None:
        apply(element)
    else:
        apply(element, netns)


def _guard_uids_or_warn(
    uid_range: Tuple[int, int], netns: Optional[str] = None
) -> bool:
    """``guard_uids``, logging a range that nft refuses instead of raising.

    Args:
        uid_range: The first and last uid, inclusive.
        netns: The path of the network namespace whose table gets them, or
            None for this process's.

    Returns:
        Whether the set took the range.
    """
    try:
        guard_uids(uid_range, netns)
        return True
    except NetworkError as err:
        # The seccomp filters of Firecracker and of Ray's launcher are the
        # layers that keep it from opening inet sockets; this set is one
        # more, so a range it can't take doesn't stop the sandbox.
        logger.warning(
            "The output chain of the nftables table inet %s doesn't drop "
            "the packets of uids %s-%s: %s",
            TABLE,
            uid_range[0],
            uid_range[1],
            err,
        )
        return False


@dataclass(frozen=True)
class Installed:
    """What a sandbox's owned table is rendered from.

    Attributes:
        lease: The sandbox's lease.
        cidrs: Its egress allowlist, normalized.
        resolvers: The resolvers its rules let it query.
        denied: The destinations no allowlist entry opens.
        node: The destinations it never reaches, as ``node_addresses``
            returns them.
        max_connections: Its limit of tracked connections.
    """

    lease: Lease
    cidrs: Tuple[str, ...]
    resolvers: Tuple[str, ...]
    denied: Tuple[str, ...]
    node: Tuple[str, ...]
    max_connections: int

    def ruleset(self, new: bool) -> str:
        """The transaction that installs (``new``) or replaces its rules."""
        return render_sandbox_ruleset(
            self.lease,
            self.cidrs,
            self.resolvers,
            self.denied,
            self.node,
            self.max_connections,
            new=new,
        )


def _installed(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int],
    node: Sequence[str],
) -> Installed:
    """What a sandbox's rules render from, checked by rendering them once."""
    installed = Installed(
        lease=sandbox,
        cidrs=tuple(str(c) for c in cidrs),
        resolvers=tuple(str(r) for r in resolvers),
        denied=tuple(str(d) for d in egress_guard.always_denied()),
        node=tuple(str(n) for n in node),
        max_connections=int(max_connections or max_connections_from_env()),
    )
    try:
        installed.ruleset(new=True)
    except (ValueError, OSError) as err:
        raise NetworkError(str(err)) from err
    return installed


def update(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    owner: "NftOwner",
    max_connections: Optional[int] = None,
    uid_range: Optional[Tuple[int, int]] = None,
    link_subnet: Optional[ipaddress.IPv4Network] = None,
    subnet: Optional[ipaddress.IPv4Network] = None,
) -> None:
    """Replace a running sandbox's rules in one transaction.

    The denylist and the node's addresses are read again, so an update also
    applies changes to ``RAY_SANDBOX_EGRESS_DENY`` and addresses the node
    gained. The node's table and the namespace's backstop are written again
    first. ``max_connections`` must be the limit the sandbox was installed
    with: its connection set keeps that limit, so the rule states it, and a
    different value wouldn't take effect.

    Args:
        sandbox: The sandbox's lease.
        cidrs: The new egress allowlist, as ``SandboxConfig.cidr_allowlist``.
        resolvers: The IPv4 DNS servers the sandbox may query.
        owner: The context that owns the sandbox's table, from
            ``install_netns``.
        max_connections: The limit the sandbox was installed with, or None
            for ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``.
        uid_range: The uids of the sandboxes' Firecracker processes, as
            ``install_netns`` takes them, or None.
        link_subnet: The subnet of the veth /30s, or None for
            ``link_subnet_from_env``.
        subnet: The sandboxes' subnet, or None for ``subnet_from_env``.

    Raises:
        NetworkError: If the sandbox's namespace is gone, or nft or the owner
            refuses the rules; the sandbox keeps its rules then.
    """
    if subnet is None:
        subnet = subnet_from_env()
    if link_subnet is None:
        link_subnet = link_subnet_from_env(subnet)
    installed = _installed(
        sandbox,
        cidrs,
        resolvers,
        max_connections,
        node_addresses(subnet, link_subnet),
    )
    path = netns_path(sandbox)
    if not os.path.exists(path):
        raise NetworkError(
            f"The network namespace of the sandbox on {sandbox.tap}, {path}, is "
            "gone, so its rules can't change. Delete the sandbox and create "
            "another"
        )
    restore_node_table(uid_range, len(namespace_suffixes()))
    apply(render_backstop(sandbox, uid_range), path)
    owner.run(installed.ruleset(new=False))


def remove(sandbox: Lease) -> None:
    """Remove a sandbox's veth and network namespace, whatever of them exists.

    Call it once the sandbox's Firecracker is gone and its owner closed: a
    namespace that a process or a socket still holds outlives its name. Its
    TAP and its tables go with the namespace.

    Args:
        sandbox: The sandbox's lease.

    Raises:
        NetworkError: If ip fails other than on a veth that's already gone,
            so that the caller can keep the lease for a later attempt.
    """
    remove_namespace(_suffix(sandbox))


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


def delete_link(name: str) -> None:
    """Delete a network device of this namespace, such as a veth, if it exists.

    Args:
        name: The device's name.

    Raises:
        NetworkError: If it exists and ip didn't delete it.
    """
    try:
        _ip("link", "delete", "dev", name)
    except NetworkError as err:
        if "Cannot find device" not in str(err):
            raise


# -- A network namespace for each sandbox ---------------------------------------

# The part of a sandbox ID that names its TAP, veth, and namespace, as
# tap_name takes it.
_SUFFIX = re.compile(r"[0-9A-Za-z]{1,12}")
_netns_probe_lock = threading.Lock()
_netns_probe: Optional[Tuple[bool, str]] = None


def require_netns() -> None:
    """Raise unless this process can create a sandbox's network namespace.

    A success is remembered for the process; a failure is checked again at
    the next call.

    Raises:
        NetworkError: Saying why, if it can't.
    """
    global _netns_probe
    with _netns_probe_lock:
        if _netns_probe is None or not _netns_probe[0]:
            _netns_probe = _probe_netns()
        available, reason = _netns_probe
    if not available:
        raise NetworkError(
            "network='public' gives each Nitro Sandbox a network namespace of "
            f"its own, and this process can't create one ({reason}). That takes "
            "CAP_SYS_ADMIN and, in a container, a seccomp profile that allows "
            "unshare(2), mount(2), and setns(2), and a writable /proc/sys"
        )


def _probe_netns() -> Tuple[bool, str]:
    """Whether this process can make a sandbox's namespace, and if not, why.

    Makes one and deletes it, as ``install_netns`` would: ``ip netns add``
    takes CAP_SYS_ADMIN, for unshare(2) and mount(2), and a seccomp profile
    that allows them; joining it takes setns(2); and its sysctls take a
    writable /proc/sys, which container runtimes mount read-only.
    """
    name = f"{NETNS_PREFIX}probe-{os.getpid()}"
    try:
        _ip("netns", "add", name)
    except NetworkError as err:
        return False, str(err)
    try:
        _in_netns(os.path.join(NETNS_DIR, name), _netns_sysctls)
    except NetworkError as err:
        return False, str(err)
    finally:
        try:
            _ip("netns", "delete", name)
        except NetworkError as err:
            logger.warning("Failed to delete network namespace %s: %s", name, err)
    return True, ""


def _on_own_thread(func: Callable[[], Any]) -> Any:
    """Run ``func`` on a new thread, whose namespaces end with it.

    Returns what ``func`` returns, and raises what it raises.
    """
    result: Dict[str, Any] = {}

    def run() -> None:
        try:
            result["value"] = func()
        except BaseException as err:  # Raised again in the caller's thread.
            result["error"] = err

    thread = threading.Thread(target=run, name="nitro-sandboxes-netns")
    thread.start()
    thread.join()
    if "error" in result:
        raise result["error"]
    return result.get("value")


def _libc_call(name: str, *args: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if getattr(libc, name)(*(ctypes.c_int(arg) for arg in args)) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"{name}: {os.strerror(errno)}")


def _setns_net(fd: int) -> None:
    if hasattr(os, "setns"):  # Python 3.12 and later.
        os.setns(fd, os.CLONE_NEWNET)
    else:
        _libc_call("setns", fd, _CLONE_NEWNET)


def _suffix(sandbox: Lease) -> str:
    return sandbox.tap[len(TAP_PREFIX) :]


def netns_name(sandbox: Lease) -> str:
    """The name of the sandbox's network namespace, under /run/netns."""
    return NETNS_PREFIX + _suffix(sandbox)


def netns_path(sandbox: Lease) -> str:
    """The path of the sandbox's network namespace, for setns(2)."""
    return os.path.join(NETNS_DIR, netns_name(sandbox))


def veth_name(sandbox: Lease) -> str:
    """The name of the node's end of the sandbox's veth pair."""
    return VETH_PREFIX + _suffix(sandbox)


def peer_name(sandbox: Lease) -> str:
    """The name of the veth pair's end in the sandbox's namespace."""
    return PEER_PREFIX + _suffix(sandbox)


def link_subnet_from_env(subnet: ipaddress.IPv4Network) -> ipaddress.IPv4Network:
    """The subnet that the sandboxes' veth /30s come from.

    Args:
        subnet: The sandboxes' own subnet, ``subnet_from_env()``: each veth
            takes the /30 at its sandbox's index there.

    Returns:
        ``RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET``, or the default.

    Raises:
        NetworkError: If it isn't an IPv4 network at least as large as
            ``subnet``, or overlaps ``subnet`` or a network on the node's
            devices or in its main routing table.
    """
    value = os.environ.get(LINK_SUBNET_ENV, "").strip() or DEFAULT_LINK_SUBNET
    try:
        link = ipaddress.ip_network(value, strict=True)
    except ValueError as err:
        raise NetworkError(
            f"{LINK_SUBNET_ENV}={value!r} is not a network: {err}"
        ) from None
    if link.version != 4 or link.num_addresses < max(4, subnet.num_addresses):
        raise NetworkError(
            f"{LINK_SUBNET_ENV}={value!r} must be an IPv4 network at least as "
            f"large as {SUBNET_ENV}, {subnet}: each sandbox's veth takes the /30 "
            "at the index of its sandbox's"
        )
    if link.overlaps(subnet):
        raise NetworkError(
            f"{LINK_SUBNET_ENV}={value!r} overlaps {SUBNET_ENV}, {subnet}: give "
            "them networks of their own"
        )
    for network, device in _node_networks():
        if link.overlaps(network):
            raise NetworkError(
                f"{LINK_SUBNET_ENV}={value!r} overlaps {network}, on {device}, a "
                "network this node uses: choose one that neither the node nor "
                "its VPC uses"
            )
    return link


def _node_networks() -> List[Tuple[ipaddress.IPv4Network, str]]:
    """The IPv4 networks of this namespace's devices and main routing table.

    Leaves out the default route and the sandboxes' own TAPs and veths.
    """
    found = []
    for entry in _ip_json("-4", "addr", "show"):
        device = str(entry.get("ifname", ""))
        if device.startswith((TAP_PREFIX, VETH_PREFIX)):
            continue
        for info in entry.get("addr_info") or []:
            try:
                interface = ipaddress.ip_interface(
                    f"{info['local']}/{info['prefixlen']}"
                )
            except (KeyError, TypeError, ValueError):
                continue
            found.append((interface.network, device))
    for route in _ip_json("-4", "route", "show", "table", "main"):
        device = str(route.get("dev", ""))
        destination = route.get("dst")
        if device.startswith((TAP_PREFIX, VETH_PREFIX)) or destination in (
            None,
            "default",
        ):
            continue
        try:
            found.append((ipaddress.ip_network(str(destination), strict=False), device))
        except ValueError:
            continue
    return found


def link_addresses(
    sandbox: Lease, link_subnet: ipaddress.IPv4Network
) -> Tuple[str, str]:
    """The node's and the namespace's addresses on the sandbox's veth.

    They are the first two of the /30 of ``link_subnet`` at the lease's index.
    """
    if not 0 <= sandbox.index < link_subnet.num_addresses // 4:
        raise NetworkError(
            f"{LINK_SUBNET_ENV} {link_subnet} has no /30 number {sandbox.index}"
        )
    base = int(link_subnet.network_address) + 4 * sandbox.index
    return str(ipaddress.IPv4Address(base + 1)), str(ipaddress.IPv4Address(base + 2))


def _in_netns(path: str, func: Callable[[], Any]) -> Any:
    """Run ``func`` on a thread that joined the network namespace at ``path``.

    setns(2) moves only the calling thread, and the programs it starts, such
    as nft; the thread ends with ``func``.

    Args:
        path: The namespace's path, such as one under /run/netns.
        func: What to run there.

    Returns:
        What ``func`` returns.

    Raises:
        NetworkError: If ``func`` raises it or another error, or the thread
            can't join the namespace.
    """

    def run() -> Any:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            _setns_net(fd)
        finally:
            os.close(fd)
        return func()

    try:
        return _on_own_thread(run)
    except NetworkError:
        raise
    except Exception as err:
        raise NetworkError(f"in the network namespace {path}: {err}") from err


def _netns_sysctls() -> None:
    """Sysctls of the calling thread's namespace.

    IPv4 forwarding on, IPv6 off, and strict reverse-path filtering, which
    drops a packet whose source the namespace wouldn't route back through
    the device it came in on, such as one from the TAP with another
    sandbox's address. ``default`` covers the TAP, which is made later.
    """
    for name, value in (
        ("net/ipv4/ip_forward", "1"),
        ("net/ipv4/conf/all/rp_filter", "1"),
        ("net/ipv4/conf/default/rp_filter", "1"),
        ("net/ipv6/conf/all/disable_ipv6", "1"),
        ("net/ipv6/conf/default/disable_ipv6", "1"),
    ):
        try:
            with open(f"/proc/sys/{name}", "w", encoding="ascii") as f:
                f.write(value)
        except FileNotFoundError:
            if "ipv6" not in name:
                raise  # IPv6 is off in the kernel otherwise.


def install_netns(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int] = None,
    tap_owner: Optional[Tuple[int, int]] = None,
    uid_range: Optional[Tuple[int, int]] = None,
    link_subnet: Optional[ipaddress.IPv4Network] = None,
    subnet: Optional[ipaddress.IPv4Network] = None,
) -> Tuple[str, "NftOwner"]:
    """Create the sandbox's network namespace, TAP, veth pair, and rules.

    Creates the namespace, with the sysctls of ``_netns_sysctls``, its TAP
    there, and the veth pair that joins it to the node; writes the node's
    table; then writes the namespace's backstop and, through a new owner,
    the sandbox's owned table. Between the two the sandbox has no network.

    Args:
        sandbox: The sandbox's lease.
        cidrs: The egress allowlist, as ``SandboxConfig.cidr_allowlist``.
        resolvers: The IPv4 DNS servers the sandbox may query.
        max_connections: The connections it may track, or None for
            ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``.
        tap_owner: The uid and gid that the sandbox's Firecracker runs as,
            which can then attach to the TAP without CAP_NET_ADMIN, or None.
        uid_range: The uids of the sandboxes' Firecracker processes, whose
            packets the backstop and the node's ``output`` chain drop, or
            None. A range that the node's set can't take is logged.
        link_subnet: The subnet of the veth /30s, or None for
            ``link_subnet_from_env``.
        subnet: The sandboxes' subnet, or None for ``subnet_from_env``.

    Returns:
        The namespace's path, for the jailer's ``--netns`` or the launcher,
        and the owner of the sandbox's table, which the caller keeps open
        while the sandbox runs and closes before ``remove``.

    Raises:
        NetworkError: If a step fails; nothing is left behind then.
    """
    if subnet is None:
        subnet = subnet_from_env()
    if link_subnet is None:
        link_subnet = link_subnet_from_env(subnet)
    installed = _installed(
        sandbox,
        cidrs,
        resolvers,
        max_connections,
        node_addresses(subnet, link_subnet),
    )
    local, peer = link_addresses(sandbox, link_subnet)
    name, path = netns_name(sandbox), netns_path(sandbox)
    node_end, ns_end = veth_name(sandbox), peer_name(sandbox)
    owned = (
        []
        if tap_owner is None
        else ["user", str(tap_owner[0]), "group", str(tap_owner[1])]
    )
    running = len(namespace_suffixes() - {_suffix(sandbox)})
    owner: Optional[NftOwner] = None
    _ip("netns", "add", name)
    try:
        _in_netns(path, _netns_sysctls)
        _ip("-n", name, "tuntap", "add", "dev", sandbox.tap, "mode", "tap", *owned)
        _ip(
            "-n",
            name,
            "addr",
            "add",
            f"{sandbox.gateway}/{sandbox.prefix}",
            "dev",
            sandbox.tap,
        )
        _ip("-n", name, "link", "set", "dev", sandbox.tap, "up")
        _ip(
            "link",
            "add",
            node_end,
            "type",
            "veth",
            "peer",
            "name",
            ns_end,
            "netns",
            name,
        )
        try:
            with open(
                f"/proc/sys/net/ipv6/conf/{node_end}/disable_ipv6",
                "w",
                encoding="ascii",
            ) as f:
                f.write("1")
        except OSError:
            pass  # IPv6 is off on the parent.
        _ip("addr", "add", f"{local}/30", "dev", node_end)
        _ip("link", "set", "dev", node_end, "up")
        _ip("-n", name, "addr", "add", f"{peer}/30", "dev", ns_end)
        _ip("-n", name, "link", "set", "dev", ns_end, "up")
        _ip("-n", name, "route", "add", "default", "via", local)
        restore_node_table(uid_range, running)
        apply(render_backstop(sandbox, uid_range), path)
        owner = NftOwner.open(path)
        owner.run(installed.ruleset(new=True))
    except Exception:
        if owner is not None:
            owner.close()
        try:
            remove(sandbox)
        except NetworkError:
            pass  # The error that matters is the one being raised.
        raise
    return path, owner


# -- The owner of a sandbox's table -----------------------------------------------

# Where libnftables is loaded from: system directories only, never a path
# from the environment.
_LIBNFTABLES = "libnftables.so.1"
_LIBNFTABLES_DIRS = (
    "/usr/lib64",
    "/lib64",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/usr/lib",
)
_NFT_CTX_DEFAULT = 0
_NETLINK_NETFILTER = 12  # <linux/netlink.h>
_SO_PROTOCOL = getattr(socket, "SO_PROTOCOL", 38)
_SO_DOMAIN = getattr(socket, "SO_DOMAIN", 39)
_SIOCGSKNS = 0x894C  # <linux/sockios.h>
# libnftables waits for the kernel's answers with select(2), which can't
# take a descriptor this large.
_FD_SETSIZE = 1024

# One lock around every libnftables call in the process: nft_ctx_new sets up
# process-wide state the first time it runs.
_nft_lock = threading.Lock()
_libnftables: Optional[ctypes.CDLL] = None
_owners: "weakref.WeakSet[NftOwner]" = weakref.WeakSet()


def _load_libnftables() -> ctypes.CDLL:
    """libnftables, loaded once, after the trusted-file check. Under ``_nft_lock``.

    Its own dependencies load as the process's other libraries do.
    """
    global _libnftables
    if _libnftables is not None:
        return _libnftables
    for directory in _LIBNFTABLES_DIRS:
        path = os.path.join(directory, _LIBNFTABLES)
        if os.path.exists(path):
            break
    else:
        raise NetworkError(
            f"network='public' needs {_LIBNFTABLES} on the parent instance, in "
            f"{' or '.join(_LIBNFTABLES_DIRS)}; install nftables"
        )
    try:
        real = trust.check_trusted_file(path, "libnftables")
    except trust.UntrustedFile as err:
        raise NetworkError(str(err)) from None
    try:
        lib = ctypes.CDLL(real)
    except OSError as err:
        raise NetworkError(f"Can't load {real}: {err}") from err
    lib.nft_ctx_new.restype = ctypes.c_void_p
    lib.nft_ctx_new.argtypes = [ctypes.c_uint32]
    lib.nft_ctx_free.restype = None
    lib.nft_ctx_free.argtypes = [ctypes.c_void_p]
    for name in ("nft_ctx_buffer_output", "nft_ctx_buffer_error"):
        getattr(lib, name).restype = ctypes.c_int
        getattr(lib, name).argtypes = [ctypes.c_void_p]
    lib.nft_ctx_get_error_buffer.restype = ctypes.c_char_p
    lib.nft_ctx_get_error_buffer.argtypes = [ctypes.c_void_p]
    lib.nft_run_cmd_from_buffer.restype = ctypes.c_int
    lib.nft_run_cmd_from_buffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    _libnftables = lib
    return lib


def _netns_id(path: str) -> Tuple[int, int]:
    info = os.stat(path)
    return info.st_dev, info.st_ino


def _netfilter_sockets(netns: Tuple[int, int]) -> List[int]:
    """This process's netfilter sockets opened in the namespace ``netns``.

    Args:
        netns: The namespace's device and inode, as ``_netns_id`` gives them.

    Returns:
        Their descriptors.
    """
    found = []
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        try:
            if not stat.S_ISSOCK(os.fstat(fd).st_mode):
                continue
            # A duplicate, which reads the same socket and closes on its own.
            with socket.fromfd(fd, socket.AF_NETLINK, socket.SOCK_RAW) as dup:
                if (
                    dup.getsockopt(socket.SOL_SOCKET, _SO_DOMAIN) != socket.AF_NETLINK
                    or dup.getsockopt(socket.SOL_SOCKET, _SO_PROTOCOL)
                    != _NETLINK_NETFILTER
                ):
                    continue
            ns_fd = fcntl.ioctl(fd, _SIOCGSKNS)
        except OSError:
            continue  # Closed meanwhile, or not a socket that answers.
        try:
            if _netns_id(f"/proc/self/fd/{ns_fd}") == netns:
                found.append(fd)
        finally:
            os.close(ns_fd)
    return found


class NftOwner:
    """The libnftables context that owns a sandbox's table in its namespace.

    Its netlink socket, which ``nft_ctx_new`` opens in the namespace it runs
    in, is the only one that can change or delete the table, and the kernel
    deletes the table when the socket closes, as when this process ends. The
    socket is close-on-exec, and a forked child closes its copy, so that no
    other process keeps the table, and the namespace, after this one ends.

    Use ``open``, not the constructor.
    """

    def __init__(self, netns: str, ctx: int, fd: int) -> None:
        self.netns = netns
        self._ctx: Optional[int] = ctx
        self._fd: Optional[int] = fd

    @classmethod
    def open(cls, netns: str) -> "NftOwner":
        """Open a context in the network namespace at ``netns``.

        Args:
            netns: The namespace's path, such as one under /run/netns.

        Returns:
            The owner, with no table yet: its first ``run`` creates it.

        Raises:
            NetworkError: If libnftables is missing or untrusted, the
                context can't be made, or its socket can't be told apart.
        """

        def run() -> "NftOwner":
            with _nft_lock:
                lib = _load_libnftables()
                # libnftables ends the process when it can't open its socket
                # (__netlink_init_error in src/netlink.c), so try first.
                try:
                    socket.socket(
                        socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER
                    ).close()
                except OSError as err:
                    raise NetworkError(
                        f"Can't open a netfilter socket in {netns}: {err}"
                    ) from err
                ctx = lib.nft_ctx_new(_NFT_CTX_DEFAULT)
                if not ctx:
                    raise NetworkError(f"libnftables made no context in {netns}")
                try:
                    found = _netfilter_sockets(_netns_id(netns))
                    if len(found) != 1:
                        raise NetworkError(
                            f"Expected the one netfilter socket of a new libnftables "
                            f"context in {netns}, found {len(found)}"
                        )
                    fd = found[0]
                    if fd >= _FD_SETSIZE:
                        raise NetworkError(
                            f"The libnftables socket got descriptor {fd}, which its "
                            f"select(2) can't take (FD_SETSIZE {_FD_SETSIZE}); this "
                            "process holds too many open files"
                        )
                    flags = fcntl.fcntl(fd, fcntl.F_GETFD)
                    fcntl.fcntl(fd, fcntl.F_SETFD, flags | fcntl.FD_CLOEXEC)
                    # Kept in memory, not printed to the worker's stdout or
                    # stderr.
                    if lib.nft_ctx_buffer_output(ctx) or lib.nft_ctx_buffer_error(ctx):
                        raise NetworkError("libnftables can't buffer its output")
                except BaseException:
                    lib.nft_ctx_free(ctx)
                    raise
                owner = cls(netns, ctx, fd)
                _owners.add(owner)
                return owner

        return _in_netns(netns, run)

    def run(self, commands: str) -> None:
        """Run ``commands`` as one transaction through the owner's socket.

        Args:
            commands: nft commands, one per line, such as
                ``render_sandbox_ruleset`` returns.

        Raises:
            NetworkError: If the owner is closed, or nft refuses them.
        """

        def call() -> None:
            with _nft_lock:
                if self._ctx is None:
                    raise NetworkError(
                        f"The owner of the rules in {self.netns} is closed"
                    )
                lib = _load_libnftables()
                if lib.nft_run_cmd_from_buffer(self._ctx, commands.encode()) != 0:
                    error = lib.nft_ctx_get_error_buffer(self._ctx) or b""
                    raise NetworkError(
                        "nft refused the ruleset: "
                        f"{error.decode(errors='replace').strip()}"
                    )

        _in_netns(self.netns, call)

    def close(self) -> None:
        """Free the context, which closes its socket and deletes the table."""
        with _nft_lock:
            ctx, self._ctx, self._fd = self._ctx, None, None
            if ctx is not None:
                _load_libnftables().nft_ctx_free(ctx)
        _owners.discard(self)

    @property
    def closed(self) -> bool:
        """Whether ``close`` ran, or a fork left this copy without its socket."""
        return self._ctx is None


def _close_owners_in_child() -> None:
    """In a forked child, close the copies of the owners' sockets.

    The child doesn't free the contexts: another thread of the parent may
    have been using one when it forked. A lock that thread held stays held
    in the child, so the child gets a new one.
    """
    global _nft_lock
    _nft_lock = threading.Lock()
    for owner in list(_owners):
        fd, owner._fd, owner._ctx = owner._fd, None, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    _owners.clear()


os.register_at_fork(after_in_child=_close_owners_in_child)


def namespace_suffixes() -> Set[str]:
    """The sandbox ID parts that namespaces and node veths are named for."""
    found = set()
    for directory, prefix in ((NETNS_DIR, NETNS_PREFIX), (_NET_CLASS_DIR, VETH_PREFIX)):
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            if name.startswith(prefix) and _SUFFIX.fullmatch(name[len(prefix) :]):
                found.add(name[len(prefix) :])
    return found


def remove_namespace(suffix: str) -> None:
    """Delete the veth pair and network namespace named for ``suffix``.

    Whatever of them exists. The TAP and table in the namespace go with it
    once no process holds it.

    Args:
        suffix: The part of the sandbox ID that names them.

    Raises:
        NetworkError: If ip fails other than on a veth that's already gone,
            after both were tried.
    """
    if not _SUFFIX.fullmatch(suffix):
        raise ValueError(f"invalid sandbox ID part {suffix!r}")
    failures = []
    try:
        delete_link(VETH_PREFIX + suffix)
    except NetworkError as err:
        failures.append(str(err))
    if os.path.exists(os.path.join(NETNS_DIR, NETNS_PREFIX + suffix)):
        try:
            _ip("netns", "delete", NETNS_PREFIX + suffix)
        except NetworkError as err:
            failures.append(str(err))
    if failures:
        raise NetworkError("; ".join(failures))
