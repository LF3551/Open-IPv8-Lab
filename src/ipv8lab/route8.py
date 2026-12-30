# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Route8 per draft-thain-support8-00 Part III.

Route8 maps a Route Number to a forwarding target, then forwards by IPv4
longest prefix inside the target.  The Route Number is matched exactly;
1115169-192.0.2.0/24, 64500-192.0.2.0/24 and 0-192.0.2.0/24 are three routes.

Implemented here:

- dispatch in the order of Section 4.2;
- the three forwarding modes (4.3): native (master table), Provider Edge (an
  RN bound to a VRF through an interface; RD and RT ``<RN>:65535``, type 2) and
  per-RN tables, automatic for scoped (222) and Route Connect (201) RNs;
- VRF names (4.4): ``ipv8-<RN>`` as typed, ``ipv8-xxxx-xxxx`` as the device;
- RN resolution through DNS (4.5): an 8D route at distance 230 for the DNS
  TTL, equal ZS targets as equal-cost next hops, a hold queue, failure marking;
- wildcard Route Numbers for private, scoped and RINE RNs (4.9);
- the asn-ibgp-path large community (4.10);
- transit source-RN preservation and the per-link trust list (4.11);
- duplicate <RN>-<LA> across sites (4.12);
- the route display (4.13) and the even/odd default gateways (4.15).
"""

from __future__ import annotations

import ipaddress
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import locator
from ipv8lab.errors import IPv8LabError
from ipv8lab.locator import RouteSpace

# --- Administrative distances and codes (4.13) ---------------------------------------------

DISTANCE = {
    "connected": 0,
    "static": 1,
    "ebgp8": 20,
    "ospf8": 110,
    "isis8": 115,
    "ibgp8": 200,
    "dns": 230,
}
CODE = {
    "connected": "C",
    "static": "S",
    "ebgp8": "B8",
    "ibgp8": "B8",
    "ospf8": "O8",
    "isis8": "I8",
    "dns": "8D",
}

HOLD_PACKETS_PER_RN = 3
HOLD_SECONDS = 3.0
HOLD_MAX_RNS = 1024
FAILED_SECONDS = 60.0
RETRY_SECONDS = 5.0
RD_ASSIGNED_NUMBER = 65535
ASN_IBGP_PATH_GA = 4_288_888_888  # private ASN standing in for the Global Administrator
ASN_IBGP_PATH_FUNCTION = 8


class Route8Error(ValueError):
    """A configuration Route8 refuses."""


# --- VRF names and route distinguishers (4.3, 4.4) ------------------------------------------


def vrf_name(rn: int) -> str:
    """The name an operator types: ``ipv8-<RN>`` with the RN in its locator form."""
    return f"ipv8-{locator.render_rn(rn)}"


def vrf_device_name(rn: int) -> str:
    """The platform device name: ``ipv8-xxxx-xxxx`` (14 characters)."""
    locator.leading_octet(rn)  # validates the RN
    digits = f"{rn:08x}"
    return f"ipv8-{digits[:4]}-{digits[4:]}"


_DEVICE = re.compile(r"^ipv8-([0-9a-f]{4})-([0-9a-f]{4})$")


def parse_vrf_name(name: str) -> int | None:
    """The RN of a VRF named after one (either written form, or the device form); None otherwise."""
    m = _DEVICE.match(name)
    if m:
        return int(m.group(1) + m.group(2), 16)
    if not name.startswith("ipv8-"):
        return None
    try:
        return locator.parse_rn(name[5:])
    except IPv8LabError:
        return None


def route_distinguisher(rn: int) -> str:
    return f"{rn}:{RD_ASSIGNED_NUMBER}"


def route_distinguisher_bytes(rn: int) -> bytes:
    """RD type 2 (4-octet AS : 2-octet number) [RFC 4364], so the RN is recoverable."""
    return struct.pack("!HIH", 2, rn, RD_ASSIGNED_NUMBER)


def rn_from_route_distinguisher(rd: bytes) -> int:
    rd_type, rn, number = struct.unpack("!HIH", rd)
    if rd_type != 2 or number != RD_ASSIGNED_NUMBER:
        raise Route8Error("Not an IPv8 route distinguisher (type 2, <RN>:65535)")
    return int(rn)


def asn_ibgp_path(rn: int) -> tuple[int, int, int]:
    """The BGP Large Community naming a Route Number: <GA>:8:<RN> [RFC 8092]."""
    return ASN_IBGP_PATH_GA, ASN_IBGP_PATH_FUNCTION, rn


def asn_ibgp_path_bytes(rn: int) -> bytes:
    return struct.pack("!III", *asn_ibgp_path(rn))


# --- Wildcard Route Numbers (4.9) ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RNPattern:
    """An exact RN, or a private, scoped or RINE RN wildcarded octet by octet (``127.10.*.*``)."""

    octets: tuple[int | None, int | None, int | None, int | None]

    @classmethod
    def parse(cls, text: str | int) -> RNPattern:
        if isinstance(text, int):
            return cls.exact(text)
        if "*" not in text:
            return cls.exact(locator.parse_rn(text))
        parts = text.split(".")
        if len(parts) != 4:
            raise Route8Error(f"A wildcard RN has four octets: {text!r}")
        octets: list[int | None] = []
        for part in parts:
            if part == "*":
                octets.append(None)
            elif part.isdigit() and int(part) <= 255:
                octets.append(int(part))
            else:
                raise Route8Error(f"Bad RN octet {part!r} in {text!r}")
        if octets[0] not in (127, 222, 200):
            raise Route8Error(
                "Only private (127), scoped (222) and RINE (200) RNs may be wildcarded; "
                "a public or Route Connect RN carries an AS number, which has no structure"
            )
        return cls((octets[0], octets[1], octets[2], octets[3]))

    @classmethod
    def exact(cls, rn: int) -> RNPattern:
        return cls(((rn >> 24) & 0xFF, (rn >> 16) & 0xFF, (rn >> 8) & 0xFF, rn & 0xFF))

    @property
    def is_wildcard(self) -> bool:
        return None in self.octets

    @property
    def fixed(self) -> int:
        """How specific the pattern is: the number of fixed octets."""
        return sum(o is not None for o in self.octets)

    def matches(self, rn: int) -> bool:
        return all(o is None or o == (rn >> s) & 0xFF for o, s in zip(self.octets, (24, 16, 8, 0)))

    @property
    def rn(self) -> int:
        if self.is_wildcard:
            raise Route8Error("A wildcard has no single RN")
        value = 0
        for octet in self.octets:
            value = (value << 8) | int(octet or 0)
        return value

    def __str__(self) -> str:
        if not self.is_wildcard:
            return locator.render_rn(self.rn)
        return ".".join("*" if o is None else str(o) for o in self.octets)


# --- Routes ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NextHop:
    """An IPv8 next hop <RN>-<LA>, or an IPv4 address reached by 8-over-4."""

    rn: int | None
    la: int
    over4: bool = False
    label: str = ""  # e.g. "even" / "odd"

    def __str__(self) -> str:
        text = (
            str(ipaddress.IPv4Address(self.la))
            if self.rn is None
            else locator.render_locator(self.rn, self.la)
        )
        return f"{text} {self.label}".rstrip()


@dataclass(frozen=True, slots=True)
class Route:
    pattern: RNPattern
    prefix: ipaddress.IPv4Network
    protocol: str
    next_hops: tuple[NextHop, ...] = ()
    interface: str = ""
    metric: int = 0
    expires_s: float | None = None  # 8D routes live for the DNS TTL

    @property
    def distance(self) -> int:
        return DISTANCE[self.protocol]

    @property
    def code(self) -> str:
        return CODE[self.protocol]


class Action(str, Enum):
    DROP = "drop"
    IPV4_MAIN = "ipv4-main"
    TARGET = "target"
    ROUTE = "route"


@dataclass(frozen=True, slots=True)
class Decision:
    action: Action
    step: int
    reason: str
    route: Route | None = None
    target: str = ""


# --- The Route Number map ----------------------------------------------------------------------


def _space(rn: int) -> RouteSpace:
    return locator.route_space(rn)


def _own_table_space(rn: int) -> bool:
    return _space(rn) in (RouteSpace.SCOPED, RouteSpace.ROUTE_CONNECT)


Resolver = Callable[[int], tuple[list[NextHop], float] | None]
"""DNS for RN resolution: next hops from ZS (or anycast) and the TTL, or None for no answer."""


@dataclass
class Route8:
    """One device's Route Number map, master table and per-RN tables."""

    resolver: Resolver | None = None
    strict: bool = False
    resolve_private_and_scoped: bool = False
    bindings: dict[int, str] = field(
        default_factory=dict
    )  # RN -> VRF (Provider Edge) or per-RN table name
    _binding_interfaces: dict[int, set[str]] = field(default_factory=dict)
    master: list[Route] = field(default_factory=list)
    tables: dict[int, list[Route]] = field(
        default_factory=dict
    )  # per-RN tables (222, 201, or by choice)
    scoped_wildcards: list[Route] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    counters: dict[str, int] = field(
        default_factory=lambda: {
            "reserved_rn_drops": 0,
            "no_route_drops": 0,
            "scope_violations": 0,
            "source_rn_trust_drops": 0,
            "duplicate_address_conflicts": 0,
        }
    )
    trust_lists: dict[str, frozenset[int]] = field(default_factory=dict)
    _failed_until: dict[int, float] = field(default_factory=dict)
    _last_attempt: dict[int, float] = field(default_factory=dict)
    _held: dict[int, list[tuple[float, bytes]]] = field(default_factory=dict)
    _ibgp_hosts: dict[tuple[int, int], set[NextHop]] = field(default_factory=dict)
    alarms: list[str] = field(default_factory=list)

    # -- configuration --------------------------------------------------------------------

    def bind(self, rn: int, target: str, interface: str) -> None:
        """Bind an RN to a target through an interface; one RN, one target (4.2, 4.3)."""
        if locator.is_system_rn(rn):
            raise Route8Error("System-space RNs are never configured")
        current = self.bindings.get(rn)
        if current is not None and current != target:
            raise Route8Error(
                f"RN {locator.render_rn(rn)} is already bound to {current}; one RN has one target"
            )
        self.bindings[rn] = target
        self._binding_interfaces.setdefault(rn, set()).add(interface)

    def unbind(self, rn: int, interface: str) -> None:
        """The binding goes only when no interface still carries the RN."""
        interfaces = self._binding_interfaces.get(rn, set())
        interfaces.discard(interface)
        if not interfaces:
            self.bindings.pop(rn, None)
            self._binding_interfaces.pop(rn, None)

    def per_rn_table(self, rn: int) -> None:
        """Give a public or private RN a per-RN table by choice (scoped and Route Connect have one anyway)."""
        if _space(rn) is RouteSpace.PRIVATE:
            raise Route8Error("Private RNs share the master table; they have no table of their own")
        self.tables.setdefault(rn, [])
        if not _own_table_space(rn):
            self.warnings.append(
                f"RN {locator.render_rn(rn)} has a per-RN table but keeps its normal propagation unless fenced"
            )

    def add(self, route: Route, *, from_rn: int | None = None) -> bool:
        """Install a route. Returns False (and counts) when it is refused.

        *from_rn* is the RN of the table the route would join from (a leak): a route
        may join two tables of the same space, never tables of different spaces.
        """
        pattern = route.pattern
        if pattern.is_wildcard:
            space = _space(int(pattern.octets[0] or 0) << 24)  # the first octet is always fixed
        else:
            if locator.is_system_rn(pattern.rn):
                self.counters["scope_violations"] += 1
                return False
            space = _space(pattern.rn)
        if from_rn is not None and _space(from_rn) is not space:
            self.counters["scope_violations"] += 1
            return False
        if route.protocol == "ibgp8" and route.prefix.prefixlen == 32 and not pattern.is_wildcard:
            if not self._check_site_duplicate(route):
                return False
        if pattern.is_wildcard:
            if space is RouteSpace.SCOPED:
                self.scoped_wildcards.append(route)
            else:
                self.master.append(route)
            return True
        rn = pattern.rn
        if _own_table_space(rn) or rn in self.tables:
            self.tables.setdefault(rn, []).append(route)
        else:
            self.master.append(route)
        return True

    def remove(self, route: Route) -> None:
        for table in (self.master, self.scoped_wildcards, *self.tables.values()):
            if route in table:
                table.remove(route)
        for rn in [rn for rn, t in self.tables.items() if not t and _own_table_space(rn)]:
            del self.tables[rn]  # freed with its last route

    def _check_site_duplicate(self, route: Route) -> bool:
        key = (route.pattern.rn, int(route.prefix.network_address))
        hops = self._ibgp_hosts.setdefault(key, set())
        hops.update(route.next_hops)
        if len(hops) > 1:
            # Install neither and raise the alarm, rather than letting best path pick one.
            self.counters["duplicate_address_conflicts"] += 1
            self.alarms.append(f"Duplicate address {locator.render_locator(*key)} across sites")
            self.master = [r for r in self.master if not self._is_site_host(r, key)]
            if key[0] in self.tables:
                self.tables[key[0]] = [
                    r for r in self.tables[key[0]] if not self._is_site_host(r, key)
                ]
            return False
        return True

    @staticmethod
    def _is_site_host(route: Route, key: tuple[int, int]) -> bool:
        return (
            route.protocol == "ibgp8"
            and not route.pattern.is_wildcard
            and route.prefix.prefixlen == 32
            and (route.pattern.rn, int(route.prefix.network_address)) == key
        )

    # -- lookup ------------------------------------------------------------------------------

    def _candidates(self, rn: int) -> list[Route]:
        if _space(rn) is RouteSpace.SCOPED:
            return self.tables.get(rn, []) + [
                r for r in self.scoped_wildcards if r.pattern.matches(rn)
            ]
        if rn in self.tables:
            return self.tables[rn]
        return [r for r in self.master if r.pattern.matches(rn)]

    def lookup(self, rn: int, la: int, now_s: float = 0.0) -> Route | None:
        """The RN's routes: exact RN before patterns, the longest pattern, the longest LA prefix,
        then the lowest administrative distance. A pattern's 0.0.0.0/0 is an ordinary route
        (``127.10.*.*-0.0.0.0/0`` is a building's uplink)."""
        address = ipaddress.IPv4Address(la)
        best: Route | None = None
        best_key: tuple[int, int, int, int] | None = None
        for route in self._candidates(rn):
            if route.expires_s is not None and now_s >= route.expires_s:
                continue
            if address not in route.prefix:
                continue
            key = (
                int(not route.pattern.is_wildcard),
                route.pattern.fixed,
                route.prefix.prefixlen,
                -route.distance,
            )
            if best_key is None or key > best_key:
                best, best_key = route, key
        return best

    def master_default(self) -> Route | None:
        """The gateway of last resort: 0-0.0.0.0/0 in the master table."""
        best = None
        for route in self.master:
            if (
                not route.pattern.is_wildcard
                and route.pattern.rn == 0
                and route.prefix.prefixlen == 0
            ):
                if best is None or route.distance < best.distance:
                    best = route
        return best

    def default_for(self, rn: int) -> Route | None:
        """Step 5: a scoped or Route Connect RN only has its own table's default (already a
        route of the RN, step 3); any other RN takes the master's default. None when strict."""
        if self.strict or _own_table_space(rn):
            return None
        return self.master_default()

    # -- dispatch (4.2) ------------------------------------------------------------------------

    def dispatch(self, src_rn: int, dst_rn: int, dst_la: int, now_s: float = 0.0) -> Decision:
        if locator.drop_on_receipt(src_rn, dst_rn):
            self.counters["reserved_rn_drops"] += 1
            return Decision(Action.DROP, 0, "source or destination RN in 224.x or 255.x")
        if dst_rn == 0:
            return Decision(
                Action.IPV4_MAIN, 1, "RN 0: shim removed, plain IPv4 through the main FIB"
            )
        if dst_rn in self.bindings:
            return Decision(Action.TARGET, 2, "RN bound here", target=self.bindings[dst_rn])
        route = self.lookup(dst_rn, dst_la, now_s)
        if route is not None:
            return Decision(Action.ROUTE, 3, "RN route, longest match on the LA", route=route)
        self._resolve(dst_rn, now_s)
        route = self.lookup(dst_rn, dst_la, now_s)
        if route is not None:
            return Decision(Action.ROUTE, 4, "route learned through DNS (8D)", route=route)
        default = self.default_for(dst_rn)
        if default is not None:
            return Decision(Action.ROUTE, 5, "default route of the RN's space", route=default)
        self.counters["no_route_drops"] += 1
        return Decision(Action.DROP, 5, "no route" + (" (strict)" if self.strict else ""))

    # -- RN resolution (4.5) -------------------------------------------------------------------

    def _dns_allowed(self, rn: int) -> bool:
        if _space(rn) in (RouteSpace.PRIVATE, RouteSpace.SCOPED):
            return self.resolve_private_and_scoped
        return True

    def _resolve(self, rn: int, now_s: float) -> None:
        """Ask DNS for an RN with no route: an answer installs an 8D route; no answer marks it failed."""
        if self.resolver is None or not self._dns_allowed(rn):
            return
        if now_s < self._failed_until.get(rn, float("-inf")):
            if now_s - self._last_attempt.get(rn, float("-inf")) < RETRY_SECONDS:
                return
        self._last_attempt[rn] = now_s
        answer = self.resolver(rn)
        if answer is None:
            self._failed_until[rn] = now_s + FAILED_SECONDS
            return
        next_hops, ttl = answer
        if not next_hops:
            self._failed_until[rn] = now_s + FAILED_SECONDS
            return
        self._failed_until.pop(rn, None)
        hops = tuple(NextHop(h.rn, h.la, over4=True, label=h.label) for h in next_hops)
        self.add(
            Route(
                RNPattern.exact(rn),
                ipaddress.IPv4Network("0.0.0.0/0"),
                "dns",
                hops,
                expires_s=now_s + ttl,
            )
        )

    def prime(self, rn: int, now_s: float) -> None:
        """Install the 8D route for *rn* when the Zone Server answers the DNS query (Section 4.5, SHOULD).

        The first packet then finds the route instead of waiting for RN resolution.
        """
        if self.lookup(rn, 0, now_s) is None:
            self._resolve(rn, now_s)

    def hold(self, rn: int, packet: bytes, now_s: float) -> bool:
        """Hold a packet while its RN is resolved: 3 per RN, 3 s, 1024 RNs at once."""
        queue = self._held.get(rn)
        if queue is None:
            if len(self._held) >= HOLD_MAX_RNS:
                return False
            queue = self._held[rn] = []
        queue[:] = [(t, p) for t, p in queue if now_s - t < HOLD_SECONDS]
        if len(queue) >= HOLD_PACKETS_PER_RN:
            return False
        queue.append((now_s, packet))
        return True

    def release(self, rn: int, now_s: float) -> list[bytes]:
        return [p for t, p in self._held.pop(rn, []) if now_s - t < HOLD_SECONDS]

    # -- transit (4.11) ------------------------------------------------------------------------

    def accept_source(self, interface: str, src_rn: int) -> bool:
        """The per-link source-RN trust list: with one configured, other source RNs are dropped."""
        trusted = self.trust_lists.get(interface)
        if trusted is not None and src_rn not in trusted:
            self.counters["source_rn_trust_drops"] += 1
            return False
        return True

    # -- display (4.13) -------------------------------------------------------------------------

    def display(self, now_s: float = 0.0) -> list[str]:
        routes = (
            list(self.master) + [r for t in self.tables.values() for r in t] + self.scoped_wildcards
        )
        lines = []
        for r in routes:
            if r.expires_s is not None and now_s >= r.expires_s:
                continue
            where = f"{r.pattern}" if r.protocol == "dns" else f"{r.pattern}-{r.prefix}"
            if r.protocol == "connected":
                lines.append(f"{r.code:<4} {where} connected, {r.interface}")
                continue
            hops = list(r.next_hops)
            first = f"{r.code:<4} {where} [{r.distance}/{r.metric}]"
            for i, hop in enumerate(hops):
                note = ""
                if hop.over4:
                    note = " (8-over-4, from DNS)" if r.protocol == "dns" else " (8-over-4)"
                prefix = first if i == 0 else " " * len(first)
                lines.append(f"{prefix} via {hop}{note}")
        return lines


# --- Even/odd default gateways (4.15) ------------------------------------------------------------


def gateway_pair(subnet: ipaddress.IPv4Network) -> tuple[int, int]:
    """The Zone Server pair of a segment: (even, odd), the two highest usable host addresses.

    In a /24 that is .254 and .253 (zoneserver-00 Section 4.1). A /31 or /32 cannot hold both
    and is served by one Zone Server.
    """
    if subnet.prefixlen > 30:
        raise Route8Error(
            f"{subnet} is too small for a Zone Server pair; one Zone Server serves it"
        )
    broadcast = int(subnet.broadcast_address)
    return broadcast - 1, broadcast - 2


def gateways_for(la: int, subnet: ipaddress.IPv4Network) -> tuple[int, int]:
    """(active, failover): even Local Addresses use the even gateway first, odd ones the odd one."""
    even, odd = gateway_pair(subnet)
    return (even, odd) if la % 2 == 0 else (odd, even)
