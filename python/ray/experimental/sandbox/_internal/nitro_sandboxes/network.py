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
* The ``output`` chain drops every IP packet that a process of a uid in the
  ``firecracker_uids`` set sends from the parent itself. Those are the
  sandboxes' Firecracker processes, which open no inet socket: their
  seccomp filters allow only Unix sockets.
* The ``postrouting`` chain masquerades sandbox addresses (the ``addresses``
  set) behind the parent's.

The table sets the whole 32-bit conntrack mark of every connection a sandbox
opens, so other rulesets on the node must leave those marks alone. A sandbox
that gets the /30 of an earlier one receives none of the earlier one's
replies; a connection of its own whose addresses and ports match one the
earlier sandbox left in conntrack stalls until conntrack forgets that entry.

The table's base chains are rewritten in the same transaction that adds a
sandbox, so a node whose table predates this Ray picks up its rules.

Where the node allows it, each sandbox gets a network namespace of its own,
``ray-nsb-<id>`` (``RAY_SANDBOX_NITRO_SANDBOXES_NETNS``: ``auto``, the
default, when the process can create one; ``1`` to require one; ``0`` for
none). Its TAP, its Firecracker, and a table of the same name and layout
that holds only its own rules live there, so a flush of the node's ruleset
or a firewall service that reloads it doesn't reach them. A veth pair,
``rsv<id>`` on the node and ``rsl<id>`` in the namespace, with the /30 of
``RAY_SANDBOX_NITRO_SANDBOXES_LINK_SUBNET`` at the lease's index, joins the
namespace to the node. The node's table keeps the veths apart, lets only
replies reach them, drops what they send to the node itself, and masquerades
what they send out of it. A process that can't create a network namespace,
such as a container's without CAP_SYS_ADMIN, puts every sandbox's rules in
the node's table, as above.
"""

import ctypes
import dataclasses
import hashlib
import ipaddress
import json
import logging
import os
import re
import subprocess
import threading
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
TAP_PREFIX = "rsn"
SUBNET_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_SUBNET"
# Part of RFC 2544's benchmarking range, which holds no public addresses. A
# VPC can still use it, so RAY_SANDBOX_NITRO_SANDBOXES_SUBNET overrides it. The default
# allowlist (``internet``) leaves it out, so no sandbox reaches another's
# address or the parent's through the allowlist either.
DEFAULT_SUBNET = "198.19.0.0/16"
MAX_CONNECTIONS_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS"
DEFAULT_MAX_CONNECTIONS = 4096

# A network namespace for each sandbox: "auto", the default, when this
# process can create one; "1" to require one; "0" for the node's.
NETNS_ENV = "RAY_SANDBOX_NITRO_SANDBOXES_NETNS"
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
    veth = f'"{VETH_PREFIX}*"'
    return [
        f"add table {t}",
        f"add set {t} addresses {{ type ipv4_addr; }}",
        f"add map {t} sandboxes {{ type ifname : verdict; }}",
        f"add set {t} replies {{ type ifname . mark; }}",
        f"add set {t} firecracker_uids {{ type uid; flags interval; }}",
        f"add chain {t} forward {{ type filter hook forward priority 0; policy accept; }}",
        f"add chain {t} input {{ type filter hook input priority 0; policy accept; }}",
        f"add chain {t} output {{ type filter hook output priority 0; policy accept; }}",
        f"add chain {t} postrouting "
        "{ type nat hook postrouting priority 100; policy accept; }",
        f"flush chain {t} forward",
        f"add rule {t} forward iifname {tap} oifname {tap} drop",
        f"add rule {t} forward oifname . ct mark @replies "
        "ct state established,related accept",
        f"add rule {t} forward oifname {tap} drop",
        # The veths of sandboxes in namespaces of their own, whose tables
        # there filter what they send: they're kept apart, and get only
        # replies, ahead of the map, so no allowlist of a sandbox in the
        # node's namespace opens one.
        f"add rule {t} forward iifname {veth} oifname {veth} drop",
        f"add rule {t} forward oifname {veth} ct state established,related accept",
        f"add rule {t} forward oifname {veth} drop",
        f"add rule {t} forward iifname vmap @sandboxes",
        f"add rule {t} forward iifname {tap} drop",
        f"add rule {t} forward iifname {veth} accept",
        f"flush chain {t} input",
        f"add rule {t} input iifname {tap} drop",
        f"add rule {t} input iifname {veth} drop",
        f"flush chain {t} output",
        f"add rule {t} output meta skuid @firecracker_uids drop",
        f"flush chain {t} postrouting",
        f"add rule {t} postrouting ip saddr @addresses oifname != {tap} masquerade",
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


class MissingTableError(NetworkError):
    """``check_table``'s error: the shared table, or part of it, is gone.

    Args:
        message: What is missing and what that means for the sandboxes.
        table_gone: True if the whole table is gone, with the rules of the
            sandboxes in the node's network namespace; False if only base
            chains, their rules, or the set of sandbox uids are.
        shared: How many sandboxes run in the node's network namespace.
        namespaced: How many run in network namespaces of their own, which
            keep their rules.
        changed: True if a base chain lost or gained rules or its hook, or
            the set of sandbox uids is empty, rather than only base chains
            being gone.
        unhooked: The base chains that are now regular chains, which
            ``restore_base_chains`` must make again.
    """

    def __init__(
        self,
        message: str,
        table_gone: bool,
        shared: int = 0,
        namespaced: int = 0,
        changed: bool = False,
        unhooked: Sequence[str] = (),
    ) -> None:
        super().__init__(message)
        self.table_gone = table_gone
        self.shared = shared
        self.namespaced = namespaced
        self.changed = changed
        self.unhooked = tuple(unhooked)


# What check_table says each missing base chain means for the sandboxes.
_MISSING_CHAIN_RISK = {
    "forward": "their traffic leaves the node unfiltered",
    "input": "they can reach the node's own ports",
    "output": (
        "what processes with a sandbox uid send from the node itself leaves it "
        "unfiltered"
    ),
    "postrouting": "the node doesn't masquerade their traffic",
}

# The same, for sandboxes in network namespaces of their own.
_MISSING_CHAIN_RISK_NAMESPACED = {
    "forward": "the node no longer keeps their namespaces apart",
    "input": "they can reach the node's own ports that their allowlists open",
    "output": _MISSING_CHAIN_RISK["output"],
    "postrouting": (
        "the node doesn't masquerade their traffic, so their connections out "
        "of it fail"
    ),
}


def _and(risks: List[str]) -> str:
    if len(risks) > 2:
        risks = [", ".join(risks[:-1]) + ",", risks[-1]]
    return " and ".join(risks)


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


def check_table(sandboxes: int, namespaced: int = 0) -> None:
    """Raise if the shared table, or part of it, is gone.

    The table holds the containment of every network="public" sandbox in
    the node's network namespace: without it, the node still forwards their
    traffic, unfiltered, and nothing drops what they send to the node
    itself. A sandbox in a network namespace of its own keeps its rules
    there; the node's table keeps those namespaces apart, keeps them off
    the node's own ports, and masquerades their traffic.

    Checks that each base chain is there, on its hook, with as many rules as
    Ray puts in it, as ``nft flush chain`` and rule deletions change, and
    that the set of sandbox uids isn't empty. With an nft that has no JSON
    support, it checks only that the base chains are there, and warns once.

    Args:
        sandboxes: How many network="public" sandboxes in the node's
            network namespace run on the node.
        namespaced: How many run in network namespaces of their own. The
            check runs only if any sandbox does.

    Raises:
        MissingTableError: Naming the risk, if the table or a part of it is
            missing while such sandboxes run.
        NetworkError: If nft fails for another reason.
    """
    global _json_warned
    if sandboxes <= 0 and namespaced <= 0:
        return
    sandboxes, namespaced = max(0, sandboxes), max(0, namespaced)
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
        as_json = False
    else:
        as_json = True
    changes: List[Tuple[str, str]] = []
    unhooked: List[str] = []
    if proc.returncode == 0:
        if as_json:
            try:
                listing = json.loads(proc.stdout)
            except ValueError as err:
                raise NetworkError(
                    f"nft -j list table printed no JSON: {err}"
                ) from None
            missing, changes, unhooked = _table_changes(
                listing if isinstance(listing, dict) else {}
            )
            if len(missing) == len(changes):
                changes = []  # Only chains are gone: say so as below.
        else:
            missing = [
                chain
                for chain in _BASE_CHAINS
                if f"chain {chain} {{" not in proc.stdout
            ]
        if not missing and not changes:
            return
        table_gone = False
        if changes:
            what = (
                f"nftables table inet {TABLE} changed "
                f"({'; '.join(change for _, change in changes)})"
            )
            them, done = "it", "changed"
            cause = (
                "such as 'nft flush chain', 'nft flush set', or a tool that "
                "edits the table"
            )
            missing = [c for c in _BASE_CHAINS if c in {c for c, _ in changes}]
        else:
            chains = ", ".join(missing)
            them = "them" if len(missing) > 1 else "it"
            what = (
                f"base chains {chains} of the nftables table inet {TABLE} are gone"
                if len(missing) > 1
                else f"base chain {chains} of the nftables table inet {TABLE} is gone"
            )
            done = "removed"
            cause = "such as 'nft delete chain' or a tool that edits the table"
    elif "No such file or directory" in proc.stderr:
        what = f"nftables table inet {TABLE} is gone"
        them, done = "it", "removed"
        missing = list(_BASE_CHAINS)
        cause = (
            "such as 'nft flush ruleset' or a firewall service that reloads the "
            "ruleset"
        )
        table_gone = True
    else:
        raise NetworkError(f"nft list table failed: {proc.stderr.strip()}")
    # Without the table, the rules of a sandbox in the node's namespace went
    # with it, which matters more than the masquerade.
    shared_risks = _and(
        [
            _MISSING_CHAIN_RISK[chain]
            for chain in missing
            if not (table_gone and chain == "postrouting")
        ]
    )
    namespaced_risks = _and(
        [
            _MISSING_CHAIN_RISK_NAMESPACED[chain]
            for chain in missing
            if not (table_gone and chain == "output")
        ]
    )
    if not namespaced:
        what_now = f"run on this node, so {shared_risks}"
    elif not sandboxes:
        what_now = (
            "run on this node, each in a network namespace of its own. Each "
            f"namespace keeps its sandbox's rules, but {namespaced_risks}"
        )
    else:
        what_now = (
            f"run on this node. For the {sandboxes} in the node's network "
            f"namespace, {shared_risks}. The {namespaced} in network namespaces "
            f"of their own keep their rules, but {namespaced_risks}"
        )
    raise MissingTableError(
        f"The {what} while {sandboxes + namespaced} network='public' Nitro "
        f"Sandboxes {what_now}. Something {done} {them}, {cause}",
        table_gone,
        sandboxes,
        namespaced,
        changed=bool(changes),
        unhooked=unhooked,
    )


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


def restore_base_chains(
    uid_range: Optional[Tuple[int, int]] = None, unhooked: Sequence[str] = ()
) -> None:
    """Add the shared table's sets, map, and base chains back.

    The base chains drop the traffic of every TAP that has no entry in the
    ``sandboxes`` map, so sandboxes whose rules went with the table lose their
    network rather than their filtering.

    The uids go in the same transaction, so that the table's watch never
    sees it without them; if nft refuses them there, as an interval that
    overlaps another, the base chains go back on their own first.

    Args:
        uid_range: The sandbox uids to add to the ``output`` chain's set, as
            ``guard_uids`` takes, or None. A range that nft refuses is logged
            and leaves the base chains in place.
        unhooked: Base chains that are now regular chains, as
            ``MissingTableError.unhooked`` names them: they're deleted and
            made again in the same transaction, since nft can't put an
            existing chain on a hook.

    Raises:
        NetworkError: If nft refuses the base chains.
    """
    remade = []
    for chain in unhooked:
        if chain not in _BASE_CHAINS:
            raise ValueError(f"{chain!r} is not a base chain of the table")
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


# -- The rules Ray installed, and a check of the table against them ---------

# A sandbox's network record, in its directory: what its rules were rendered
# from, so that a check can render them again and compare.
RECORD_VERSION = 1


@dataclass(frozen=True)
class Installed:
    """The rules that Ray installed for a sandbox, as its record keeps them.

    Attributes:
        lease: The sandbox's lease.
        cidrs: Its egress allowlist, normalized.
        resolvers: The resolvers its rules let it query.
        denied: The destinations no allowlist entry opens, as they were when
            the rules were installed or last changed.
        max_connections: Its limit of tracked connections.
        uids: The uid range that the node's ``output`` chain drops, if it
            took it.
        netns_uids: The same for the table in the sandbox's namespace.
    """

    lease: Lease
    cidrs: Tuple[str, ...]
    resolvers: Tuple[str, ...]
    denied: Tuple[str, ...]
    max_connections: int
    uids: Optional[Tuple[int, int]] = None
    netns_uids: Optional[Tuple[int, int]] = None

    def ruleset(self, new: bool) -> str:
        """The transaction that installs (``new``) or replaces its rules."""
        return render_sandbox_ruleset(
            self.lease,
            self.cidrs,
            self.resolvers,
            self.denied,
            self.max_connections,
            new=new,
        )


def write_record(path: str, installed: Installed) -> None:
    """Write a sandbox's network record, replacing any that was there.

    Readable and writable by root only, and replaced in one rename, so that a
    check never reads half of one.
    """
    record = {
        "version": RECORD_VERSION,
        "tap": installed.lease.tap,
        "cidrs": list(installed.cidrs),
        "resolvers": list(installed.resolvers),
        "denied": list(installed.denied),
        "max_connections": int(installed.max_connections),
        "uids": list(installed.uids) if installed.uids else None,
        "netns_uids": list(installed.netns_uids) if installed.netns_uids else None,
    }
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(record, f)
    os.rename(tmp, path)


def read_record(path: str, lease: Lease) -> Optional[Installed]:
    """A sandbox's network record, or None if it's missing or not valid."""
    try:
        with open(path, encoding="utf-8") as f:
            record = json.load(f)
        if not isinstance(record, dict) or record.get("version") != RECORD_VERSION:
            return None
        if record.get("tap") != lease.tap:
            return None

        def strings(key: str) -> Tuple[str, ...]:
            value = record.get(key)
            if not isinstance(value, list) or not all(
                isinstance(v, str) for v in value
            ):
                raise ValueError(key)
            return tuple(value)

        def uid_range(key: str) -> Optional[Tuple[int, int]]:
            value = record.get(key)
            if value is None:
                return None
            if (
                not isinstance(value, list)
                or len(value) != 2
                or not all(type(v) is int for v in value)
            ):
                raise ValueError(key)
            return (value[0], value[1])

        max_connections = record.get("max_connections")
        if type(max_connections) is not int or max_connections <= 0:
            return None
        installed = Installed(
            lease=lease,
            cidrs=strings("cidrs"),
            resolvers=strings("resolvers"),
            denied=strings("denied"),
            max_connections=max_connections,
            uids=uid_range("uids"),
            netns_uids=uid_range("netns_uids"),
        )
        installed.ruleset(new=True)  # Refuses entries that don't render.
        return installed
    except (OSError, ValueError, TypeError):
        return None


class RulesChangedError(NetworkError):
    """``check_rules``'s error: the table differs from the rules Ray installed.

    Args:
        message: What differs and what that means for the sandboxes.
        diff: What ``restore_rules`` needs to rewrite the table.
    """

    def __init__(self, message: str, diff: "RulesDiff") -> None:
        super().__init__(message)
        self.diff = diff


@dataclass
class RulesDiff:
    """What differs between a table and the rules Ray installed in it.

    Attributes:
        changes: Each difference, as the error names it.
        remade: Base chains whose type, hook, priority, or policy changed,
            which nft can't change in place.
        live_map_keys: The TAPs that the ``sandboxes`` map has entries for.
        stray_map_keys: Entries of the map that aren't Ray's: a TAP whose
            entry doesn't jump to that TAP's own chain.
        stray_replies: Elements of the ``replies`` set that aren't Ray's,
            as nft accepts them in a ``delete element``.
        live_connection_sets: The sandboxes' connection sets that exist, by
            name, with whether each still has Ray's definition.
        missing_addresses: Sandbox addresses the ``addresses`` set lacks.
        missing_replies: The TAPs whose element the ``replies`` set lacks.
        missing_uids: Uid ranges the ``firecracker_uids`` set doesn't cover.
        unrecorded: The TAPs of running sandboxes whose record can't be read,
            whose map entries ``restore_rules`` deletes, cutting them off.
    """

    changes: List[str]
    remade: List[str]
    live_map_keys: Set[str]
    stray_map_keys: List[str]
    stray_replies: List[str]
    live_connection_sets: Dict[str, bool]
    missing_addresses: List[str]
    missing_replies: List[str]
    missing_uids: List[Tuple[int, int]]
    unrecorded: List[str] = dataclasses.field(default_factory=list)


_TABLE_NAME = re.compile(rf"\binet {TABLE}\b")
_HOOK_SPEC = re.compile(r" \{ type \w+ hook \w+ priority -?\d+; policy \w+; \}")
_CHAIN_SPEC = re.compile(
    r"^add chain inet \S+ (\w+) \{ type (\w+) hook (\w+) priority (-?\d+); "
    r"policy (\w+); \}$"
)


def _base_chain_specs() -> Dict[str, Dict[str, Any]]:
    """Each base chain's type, hook, priority, and policy, as Ray adds it."""
    specs = {}
    for line in _base_ruleset():
        match = _CHAIN_SPEC.match(line)
        if match:
            name, kind, hook, prio, policy = match.groups()
            specs[name] = {
                "type": kind,
                "hook": hook,
                "prio": int(prio),
                "policy": policy,
            }
    return specs


def _reference_table() -> str:
    return f"ray_nsb_ref_{os.getpid()}"


def _as_reference(lines: Iterable[str], ref: str) -> List[str]:
    """Ray's commands for the table, for a table ``ref`` without hooks.

    Its chains filter nothing, but nft lists their rules as it lists the
    real table's, so the two compare whatever nft's version.
    """
    return [_HOOK_SPEC.sub("", _TABLE_NAME.sub(f"inet {ref}", line)) for line in lines]


def _sandbox_lines(installed: Installed) -> List[str]:
    """A sandbox's commands in its install, without the base ruleset."""
    return installed.ruleset(new=True).splitlines()[len(_base_ruleset()) :]


def _tap_mark(tap: str) -> int:
    digest = hashlib.blake2b(tap.encode(), digest_size=4).digest()
    return int.from_bytes(digest, "big") or 1


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def _listed(listing: Dict[str, Any], table: str) -> Dict[str, Dict[str, Any]]:
    """The chains, their rules, the sets, and the maps of ``table``."""
    found: Dict[str, Dict[str, Any]] = {"chain": {}, "rule": {}, "set": {}, "map": {}}
    for item in listing.get("nftables") or []:
        if not isinstance(item, dict):
            continue
        for kind in found:
            obj = item.get(kind)
            if isinstance(obj, dict) and obj.get("table") == table:
                if kind == "rule":
                    found["rule"].setdefault(obj.get("chain"), []).append(
                        _canonical(obj.get("expr"))
                    )
                else:
                    found[kind][obj.get("name")] = obj
    return found


def _definition(obj: Dict[str, Any]) -> str:
    """A set's or map's definition, without its elements and handle."""
    return _canonical(
        {
            k: v
            for k, v in obj.items()
            if k not in ("elem", "handle", "table", "name", "family")
        }
    )


def _elements(obj: Optional[Dict[str, Any]]) -> List[Any]:
    if not obj:
        return []
    elem = obj.get("elem")
    return elem if isinstance(elem, list) else []


def _key(value: Any) -> Any:
    """An element's key, without the wrapper nft adds for its options."""
    if isinstance(value, dict) and isinstance(value.get("elem"), dict):
        return value["elem"].get("val")
    return value


def _uid_ranges(obj: Optional[Dict[str, Any]]) -> List[Tuple[int, int]]:
    ranges = []
    for value in _elements(obj):
        value = _key(value)
        if type(value) is int:
            ranges.append((value, value))
        elif (
            isinstance(value, dict)
            and isinstance(value.get("range"), list)
            and len(value["range"]) == 2
            and all(type(v) is int for v in value["range"])
        ):
            ranges.append((value["range"][0], value["range"][1]))
    return ranges


def _covered(uid_range: Tuple[int, int], ranges: List[Tuple[int, int]]) -> bool:
    first, last = uid_range
    for start, end in sorted(ranges):
        if start <= first <= end:
            first = end + 1
            if first > last:
                return True
    return False


def _compare(
    live: Dict[str, Dict[str, Any]],
    ref: Dict[str, Dict[str, Any]],
    installed: Sequence[Installed],
    uid_ranges: Sequence[Tuple[int, int]],
    unrecorded: Sequence[str] = (),
) -> RulesDiff:
    """What differs between the live table and the reference."""
    changes: List[str] = []
    remade: List[str] = []
    for chain, spec in _base_chain_specs().items():
        obj = live["chain"].get(chain)
        if obj is None:
            changes.append(f"base chain {chain} is gone")
            continue
        found = {k: obj.get(k) for k in spec}
        if found != spec:
            remade.append(chain)
            changes.append(
                f"base chain {chain} is {found['type']} on the {found['hook']} "
                f"hook at priority {found['prio']} with policy {found['policy']}, "
                f"not Ray's {spec['type']} at priority {spec['prio']} with policy "
                f"{spec['policy']}"
            )
        elif live["rule"].get(chain, []) != ref["rule"].get(chain, []):
            changes.append(f"base chain {chain} doesn't hold the rules that Ray adds")
    for kind, name in (
        ("set", "addresses"),
        ("set", "replies"),
        ("set", "firecracker_uids"),
        ("map", "sandboxes"),
    ):
        found, expected = live[kind].get(name), ref[kind].get(name)
        if found is None and expected is not None:
            changes.append(f"the {kind} {name} is gone")
        elif found is not None and expected is not None:
            if _definition(found) != _definition(expected):
                changes.append(f"the {kind} {name} isn't the one that Ray adds")

    live_map: Dict[str, str] = {}
    stray_map: List[str] = []
    for item in _elements(live["map"].get("sandboxes")):
        key = _key(item[0]) if isinstance(item, list) and len(item) == 2 else None
        if not isinstance(key, str):
            changes.append("the map sandboxes has an entry that Ray didn't add")
            continue
        live_map[key] = _canonical(item[1])
        expected = {"jump": {"target": f"sandbox_{key[len(TAP_PREFIX):]}"}}
        if not key.startswith(TAP_PREFIX) or item[1] != expected:
            stray_map.append(key)
            changes.append(f"the map entry of {key} doesn't jump to its own chain")
    stray_replies: List[str] = []
    live_replies = set()
    for item in _elements(live["set"].get("replies")):
        item = _key(item)
        concat = item.get("concat") if isinstance(item, dict) else None
        if (
            isinstance(concat, list)
            and len(concat) == 2
            and isinstance(concat[0], str)
            and type(concat[1]) is int
            and concat[0].startswith(TAP_PREFIX)
            and concat[1] == _tap_mark(concat[0])
        ):
            live_replies.add(concat[0])
            continue
        if (
            isinstance(concat, list)
            and len(concat) == 2
            and isinstance(concat[0], str)
            and type(concat[1]) is int
        ):
            stray_replies.append(f'"{concat[0]}" . {concat[1]:#010x}')
        changes.append("the set replies has an element that Ray didn't add")
    live_addresses = {
        _key(v)
        for v in _elements(live["set"].get("addresses"))
        if isinstance(_key(v), str)
    }

    connection_sets: Dict[str, bool] = {}
    missing_addresses: List[str] = []
    missing_replies: List[str] = []
    for sandbox in installed:
        lease = sandbox.lease
        name = lease.connections
        if name in live["set"]:
            same = _definition(live["set"][name]) == _definition(
                ref["set"].get(name, {})
            )
            connection_sets[name] = same
            if not same:
                changes.append(
                    f"the connection set of the sandbox on {lease.tap} changed"
                )
        else:
            changes.append(f"the connection set of the sandbox on {lease.tap} is gone")
        if lease.chain not in live["chain"]:
            changes.append(f"the chain of the sandbox on {lease.tap} is gone")
        elif live["rule"].get(lease.chain, []) != ref["rule"].get(lease.chain, []):
            changes.append(
                f"the chain of the sandbox on {lease.tap} doesn't hold the rules "
                "that Ray installed"
            )
        if lease.tap not in live_map:
            changes.append(f"the map has no entry for the sandbox on {lease.tap}")
        if lease.tap not in live_replies:
            missing_replies.append(lease.tap)
            changes.append(f"the set replies has no element for {lease.tap}")
        if lease.address not in live_addresses:
            missing_addresses.append(lease.address)
            changes.append(f"the set addresses lacks {lease.address}")
    cut_off = []
    for tap in unrecorded:
        if tap in live_map and tap not in stray_map:
            stray_map.append(tap)
            cut_off.append(tap)
            changes.append(
                f"the rules of the sandbox on {tap} can't be checked: its network "
                "record is missing"
            )
    live_ranges = _uid_ranges(live["set"].get("firecracker_uids"))
    missing_uids = [
        r for r in dict.fromkeys(uid_ranges) if not _covered(r, live_ranges)
    ]
    for first, last in missing_uids:
        changes.append(f"the set firecracker_uids doesn't cover uids {first}-{last}")
    return RulesDiff(
        changes=changes,
        remade=remade,
        live_map_keys=set(live_map),
        stray_map_keys=stray_map,
        stray_replies=stray_replies,
        live_connection_sets=connection_sets,
        missing_addresses=missing_addresses,
        missing_replies=missing_replies,
        missing_uids=missing_uids,
        unrecorded=cut_off,
    )


def _list_json(table: str) -> Dict[str, Any]:
    nft = _program("nft")
    proc = subprocess.run(
        [nft.name, "-j", "list", "table", "inet", table],
        executable=nft.path,
        capture_output=True,
        text=True,
        timeout=_NFT_TIMEOUT_SECONDS,
        env=_TOOL_ENV,
    )
    if proc.returncode != 0:
        if "No such file or directory" in proc.stderr:
            return {}
        raise NetworkError(f"nft list table failed: {proc.stderr.strip()}")
    try:
        listing = json.loads(proc.stdout)
    except ValueError as err:
        raise NetworkError(f"nft -j list table printed no JSON: {err}") from None
    return listing if isinstance(listing, dict) else {}


def _listings(installed: Sequence[Installed]) -> Tuple[Dict, Dict]:
    """The live table's listing and that of a reference with Ray's rules."""
    ref = _reference_table()
    lines = [f"add table inet {ref}", f"delete table inet {ref}"]
    lines += _as_reference(_base_ruleset(), ref)
    for sandbox in installed:
        lines += _as_reference(_sandbox_lines(sandbox), ref)
    apply("\n".join(lines) + "\n")
    try:
        return _list_json(TABLE), _list_json(ref)
    finally:
        try:
            apply(f"delete table inet {ref}\n")
        except NetworkError:
            logger.warning("Couldn't delete the nftables table inet %s", ref)


def check_rules(
    installed: Sequence[Installed],
    uid_ranges: Sequence[Tuple[int, int]] = (),
    netns: Optional[str] = None,
    sandboxes: str = "",
    unrecorded: Sequence[str] = (),
) -> None:
    """Raise if the table differs from the rules Ray installed in it.

    Builds the table that Ray's rules make, in a table of its own without
    hooks, and compares both as nft lists them: each base chain's type,
    hook, priority, policy, and rules; each sandbox's chain, connection set,
    map entry, and elements in the ``addresses`` and ``replies`` sets; that
    every entry of the map jumps to its own TAP's chain and every element of
    ``replies`` carries its TAP's mark; and that the uid set covers
    ``uid_ranges``. Entries that Ray adds for sandboxes still starting pass
    as Ray's.

    With an nft that has no JSON support, it does nothing; ``check_table``
    warns about that.

    Args:
        installed: The running sandboxes whose rules are in this table.
        uid_ranges: The uid ranges that the ``output`` chain must drop.
        netns: The path of the network namespace whose table to check, or
            None for this process's.
        sandboxes: How the error names the sandboxes this table holds, such
            as "2 network='public' Nitro Sandboxes run on this node".
        unrecorded: The TAPs of running sandboxes in this table whose record
            can't be read: an entry for one in the map is a difference, which
            ``restore_rules`` removes, so that unchecked rules don't stay.

    Raises:
        RulesChangedError: Saying what differs, with what ``restore_rules``
            needs.
        NetworkError: If nft fails.
    """
    if netns is not None:
        _in_netns(
            netns,
            lambda: _check_rules(installed, uid_ranges, sandboxes, unrecorded, True),
        )
    else:
        _check_rules(installed, uid_ranges, sandboxes, unrecorded, False)


def _check_rules(
    installed: Sequence[Installed],
    uid_ranges: Sequence[Tuple[int, int]],
    sandboxes: str,
    unrecorded: Sequence[str],
    in_netns: bool,
) -> None:
    """``check_rules`` in this thread's network namespace."""
    try:
        live_listing, ref_listing = _listings(installed)
    except NetworkError as err:
        if "JSON" in str(err) and "support" in str(err):
            return
        raise
    if not live_listing:
        diff = _compare(
            _listed({}, TABLE),
            _listed(ref_listing, _reference_table()),
            installed,
            uid_ranges,
        )
        diff.changes = ["the table is gone"]
    else:
        diff = _compare(
            _listed(live_listing, TABLE),
            _listed(ref_listing, _reference_table()),
            installed,
            uid_ranges,
            unrecorded,
        )
    if not diff.changes:
        return
    where = (
        f"The nftables table inet {TABLE} in a sandbox's network namespace"
        if in_netns
        else f"The nftables table inet {TABLE}"
    )
    shown = "; ".join(diff.changes[:6])
    if len(diff.changes) > 6:
        shown += f"; and {len(diff.changes) - 6} more"
    raise RulesChangedError(
        f"{where} differs from the rules that Ray installed ({shown})"
        + (f" while {sandboxes}" if sandboxes else "")
        + ". Something changed it, such as a tool that edits the table or a "
        "firewall service that restored a saved ruleset",
        diff,
    )


def restore_rules(
    installed: Sequence[Installed],
    diff: RulesDiff,
    netns: Optional[str] = None,
) -> None:
    """Rewrite the table with the rules Ray installed, in one transaction.

    Puts the base chains back as Ray adds them, and each sandbox's chain,
    connection set, map entry, and set elements back as its record says;
    deletes the map entries and ``replies`` elements that aren't Ray's; then
    adds the uid ranges that the set doesn't cover, each on its own, as
    ``guard_uids`` does, logging one that nft refuses.

    Args:
        installed: The running sandboxes whose rules are in this table.
        diff: What ``check_rules`` found.
        netns: The path of the network namespace whose table to rewrite, or
            None for this process's.

    Raises:
        NetworkError: If nft refuses the rewrite, as when the table changed
            again meanwhile; the next check tries again.
    """
    if netns is not None:
        _in_netns(netns, lambda: restore_rules(installed, diff))
        return
    t = f"inet {TABLE}"
    lines: List[str] = []
    for chain in diff.remade:
        if chain not in _BASE_CHAINS:
            raise ValueError(f"{chain!r} is not a base chain of the table")
        lines += [f"flush chain {t} {chain}", f"delete chain {t} {chain}"]
    lines += _base_ruleset()
    for key in diff.stray_map_keys:
        lines.append(f'delete element {t} sandboxes {{ "{key}" }}')
    for element in diff.stray_replies:
        lines.append(f"delete element {t} replies {{ {element} }}")
    for sandbox in installed:
        lease = sandbox.lease
        sandbox_lines = sandbox.ruleset(new=False).splitlines()
        if diff.live_connection_sets.get(lease.connections) is False:
            lines += [
                f"add chain {t} {lease.chain}",
                f"flush chain {t} {lease.chain}",
                f"delete set {t} {lease.connections}",
            ]
        lines.append(
            f"add set {t} {lease.connections} "
            "{ type ipv4_addr; size 1; flags dynamic; }"
        )
        lines += sandbox_lines
        if lease.tap in diff.live_map_keys and lease.tap not in diff.stray_map_keys:
            lines.append(f'delete element {t} sandboxes {{ "{lease.tap}" }}')
        lines.append(
            f'add element {t} sandboxes {{ "{lease.tap}" : jump {lease.chain} }}'
        )
        if lease.address in diff.missing_addresses:
            lines.append(f"add element {t} addresses {{ {lease.address} }}")
        if lease.tap in diff.missing_replies:
            lines.append(
                f'add element {t} replies {{ "{lease.tap}" . {lease.mark:#010x} }}'
            )
    apply("\n".join(lines) + "\n")
    for uid_range in diff.missing_uids:
        _guard_uids_or_warn(uid_range)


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
    delete_link(tap)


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


def _installed(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int],
) -> Installed:
    """What a sandbox's rules render from, checked by rendering them once."""
    installed = Installed(
        lease=sandbox,
        cidrs=tuple(str(c) for c in cidrs),
        resolvers=tuple(str(r) for r in resolvers),
        denied=tuple(str(d) for d in egress_guard.always_denied()),
        max_connections=int(max_connections or max_connections_from_env()),
    )
    try:
        installed.ruleset(new=True)
    except (ValueError, OSError) as err:
        raise NetworkError(str(err)) from err
    return installed


def install(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int] = None,
    owner: Optional[Tuple[int, int]] = None,
    uid_range: Optional[Tuple[int, int]] = None,
    record: Optional[str] = None,
) -> None:
    """Create the sandbox's TAP and install its rules.

    Args:
        sandbox: The sandbox's lease.
        cidrs: The egress allowlist, as ``SandboxConfig.cidr_allowlist``.
        resolvers: The IPv4 DNS servers the sandbox may query.
        max_connections: The connections it may track, or None for
            ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``.
        owner: The uid and gid that own the TAP, as ``create_tap`` takes.
        uid_range: The uids of the sandboxes' Firecracker processes, whose
            packets from the parent itself the ``output`` chain drops, or
            None. A range that the set can't take is logged, and the
            sandbox still starts.
        record: The path of the sandbox's network record, which this
            writes before it installs the rules, for ``check_rules``.

    Raises:
        NetworkError: If either fails; nothing is left behind then.
    """
    installed = _installed(sandbox, cidrs, resolvers, max_connections)
    create_tap(sandbox, owner)
    try:
        if record is not None:
            write_record(record, installed)
        apply(installed.ruleset(new=True))
    except Exception:
        try:
            remove(sandbox)
        except NetworkError:
            pass  # The error that matters is the one being raised.
        raise
    if uid_range is not None and _guard_uids_or_warn(uid_range) and record:
        write_record(record, dataclasses.replace(installed, uids=tuple(uid_range)))


def update(
    sandbox: Lease,
    cidrs: Sequence[str],
    resolvers: Sequence[str],
    max_connections: Optional[int] = None,
    netns: bool = False,
    record: Optional[str] = None,
) -> None:
    """Replace a running sandbox's rules in one transaction.

    The denylist is read again, so an update also applies changes to
    ``RAY_SANDBOX_EGRESS_DENY``. ``max_connections`` must be the limit the
    sandbox was installed with: its connection set keeps that limit, so the
    rule states it, and a different value wouldn't take effect. If nft
    refuses the rules, ``NetworkError`` says so, and when the sandbox's
    connection set is gone, as when its rules went with the shared table, it
    says that the sandbox has no network. ``netns`` says whether the sandbox
    has a network namespace of its own, whose table the update replaces.
    ``record`` is the path of its network record, which this replaces before
    the rules, and puts back if nft refuses them; call it under the node
    lock, so that no check reads the record between the two.
    """
    installed = _installed(sandbox, cidrs, resolvers, max_connections)
    ruleset = installed.ruleset(new=False)
    path = netns_path(sandbox) if netns else None
    if path is not None and not os.path.exists(path):
        raise NetworkError(
            f"The network namespace of the sandbox on {sandbox.tap}, {path}, is "
            "gone, so its rules can't change. Delete the sandbox and create "
            "another"
        )
    previous = read_record(record, sandbox) if record is not None else None
    if record is not None:
        write_record(
            record,
            dataclasses.replace(
                installed,
                uids=previous.uids if previous else None,
                netns_uids=previous.netns_uids if previous else None,
            ),
        )
    try:
        if path is None:
            apply(ruleset)
        else:
            apply(ruleset, path)
    except NetworkError as err:
        if record is not None:
            if previous is not None:
                write_record(record, previous)
            else:
                try:
                    os.remove(record)
                except OSError:
                    pass
        if "No such file or directory" in str(err) and (
            f"@{sandbox.connections}" in str(err)
        ):
            where = " in its network namespace" if path else ""
            raise NetworkError(
                f"The rules of the sandbox on {sandbox.tap} are gone from the "
                f"nftables table inet {TABLE}{where}, as when the table went "
                "missing, so the sandbox has no network. Delete it and create "
                "another"
            ) from err
        raise


def remove(sandbox: Lease) -> None:
    """Remove a sandbox's rules, TAP, and network namespace, whatever exists.

    Call it once the sandbox's Firecracker is gone: a namespace that a
    process still holds outlives its name.

    Args:
        sandbox: The sandbox's lease.

    Raises:
        NetworkError: If nft or ip fails other than on an object that's
            already gone, after every step was tried, so that the caller
            can keep the lease for a later attempt.
    """
    if os.path.exists(netns_path(sandbox)):
        # Its TAP and its rules are in the namespace, and go with it.
        remove_namespace(_suffix(sandbox))
        return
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
    if os.path.exists(os.path.join(_NET_CLASS_DIR, veth_name(sandbox))):
        # The veth of a namespace whose name went first.
        try:
            delete_link(veth_name(sandbox))
        except NetworkError as err:
            failures.append(str(err))
    if failures:
        raise NetworkError("; ".join(failures))


# -- A network namespace for each sandbox ---------------------------------------

# The part of a sandbox ID that names its TAP, veth, and namespace, as
# tap_name takes it.
_SUFFIX = re.compile(r"[0-9A-Za-z]{1,12}")
_netns_probe_lock = threading.Lock()
_netns_probe: Optional[Tuple[bool, str]] = None


def netns_mode() -> str:
    """The setting for a network namespace for each sandbox.

    Returns:
        ``RAY_SANDBOX_NITRO_SANDBOXES_NETNS``: ``auto`` (also when unset),
        ``1``, or ``0``.

    Raises:
        NetworkError: If it's set to anything else.
    """
    value = os.environ.get(NETNS_ENV, "").strip()
    mode = value.lower() or "auto"
    if mode not in ("auto", "1", "0"):
        raise NetworkError(f"{NETNS_ENV}={value!r} must be auto, 1, or 0")
    return mode


def use_netns() -> bool:
    """Whether a new network="public" sandbox gets a network namespace.

    With ``auto``, it does if this process can create one, which is checked
    once per process.

    Returns:
        True for a namespace of its own, False for the node's.

    Raises:
        NetworkError: If ``RAY_SANDBOX_NITRO_SANDBOXES_NETNS`` is invalid, or
            ``1`` and this process can't create a network namespace.
    """
    mode = netns_mode()
    if mode == "0":
        return False
    available, reason = _netns_available()
    if available:
        return True
    if mode == "1":
        raise NetworkError(
            f"{NETNS_ENV}=1, but this process can't create a network namespace "
            f"({reason}). That takes CAP_SYS_ADMIN and, in a container, a "
            "seccomp profile that allows unshare(2), mount(2), and setns(2), "
            "and a writable /proc/sys"
        )
    return False


def _netns_available() -> Tuple[bool, str]:
    global _netns_probe
    with _netns_probe_lock:
        if _netns_probe is None:
            _netns_probe = _probe_netns()
            if not _netns_probe[0]:
                logger.info(
                    "The network='public' Nitro Sandboxes that this process "
                    "creates share the node's network namespace and its "
                    "nftables table inet %s: this process can't create a "
                    "network namespace (%s)",
                    TABLE,
                    _netns_probe[1],
                )
        return _netns_probe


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
    """IPv4 forwarding on and IPv6 off, in the calling thread's namespace."""
    for name, value in (
        ("net/ipv4/ip_forward", "1"),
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
    owner: Optional[Tuple[int, int]] = None,
    uid_range: Optional[Tuple[int, int]] = None,
    link_subnet: Optional[ipaddress.IPv4Network] = None,
    record: Optional[str] = None,
) -> str:
    """``install``, with the TAP and the rules in a network namespace.

    Creates the sandbox's namespace, with IPv4 forwarding on and IPv6 off,
    its TAP there, and the veth pair that joins it to the node; brings the
    node's base chains up to date; and installs the sandbox's rules in a
    table of the namespace's own.

    Args:
        sandbox: The sandbox's lease.
        cidrs: The egress allowlist, as ``SandboxConfig.cidr_allowlist``.
        resolvers: The IPv4 DNS servers the sandbox may query.
        max_connections: The connections it may track, or None for
            ``RAY_SANDBOX_NITRO_SANDBOXES_MAX_CONNECTIONS``.
        owner: The uid and gid that own the TAP, as ``create_tap`` takes.
        uid_range: The uids of the sandboxes' Firecracker processes, whose
            packets the ``output`` chains drop, in the namespace and on the
            node, or None. A range that a set can't take is logged.
        link_subnet: The subnet of the veth /30s, or None for
            ``link_subnet_from_env``.
        record: The path of the sandbox's network record, which this
            writes before it installs the rules, for ``check_rules``.

    Returns:
        The namespace's path, for the jailer's ``--netns`` or the launcher.

    Raises:
        NetworkError: If a step fails; nothing is left behind then.
    """
    installed = _installed(sandbox, cidrs, resolvers, max_connections)
    if link_subnet is None:
        link_subnet = link_subnet_from_env(subnet_from_env())
    local, peer = link_addresses(sandbox, link_subnet)
    name, path = netns_name(sandbox), netns_path(sandbox)
    node_end, ns_end = veth_name(sandbox), peer_name(sandbox)
    owned = [] if owner is None else ["user", str(owner[0]), "group", str(owner[1])]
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
        apply("\n".join(_base_ruleset()) + "\n")
        if record is not None:
            write_record(record, installed)
        apply(installed.ruleset(new=True), path)
    except Exception:
        try:
            remove(sandbox)
        except NetworkError:
            pass  # The error that matters is the one being raised.
        raise
    if uid_range is not None:
        in_netns = _guard_uids_or_warn(uid_range, path)
        on_node = _guard_uids_or_warn(uid_range)
        if record is not None and (in_netns or on_node):
            write_record(
                record,
                dataclasses.replace(
                    installed,
                    uids=tuple(uid_range) if on_node else None,
                    netns_uids=tuple(uid_range) if in_netns else None,
                ),
            )
    return path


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
