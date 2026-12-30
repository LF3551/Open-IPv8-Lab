# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""DNS8 per draft-thain-support8-00 Part V (and draft-thain-ipv8-04 Section 8.2).

DNS8 is DNS with two more record types and one more behaviour:

- the A8 record (6.2): RDATA is the Route Number then the Local Address, 8
  octets.  To an IPv8 client, a name with A records and no A8 record is in
  Route Number 0;
- the ZS record (6.3): a preference and a Zone Server name, with MX-style
  semantics, under ``<RN>.asn.arpa`` (or ``<RN>.asn.openipv8.org`` until that
  is delegated), with the anycast name ``anycast.<RN>.asn.arpa`` listed first;
- handles for IPv4-only clients (6.5): a name in another Route Number is
  answered with a sticky address from 198.18.0.0/15, first lookup included;
- availability (6.6): an A8 address with no successes for five minutes is
  withdrawn from answers until successes resume.

Existing DNS servers carry the new types in the generic notation of RFC 3597.
"""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Callable
from dataclasses import dataclass, field

from ipv8lab import locator
from ipv8lab.errors import IPv8LabError

DEFAULT_A8_TTL = 1800  # 30 minutes (Section 6.6)
HANDLE_RANGE = ipaddress.IPv4Network("198.18.0.0/15")  # RFC 2544
HANDLES_PER_INTERFACE = HANDLE_RANGE.num_addresses  # 131,072
WITHDRAW_AFTER_S = 300
ARPA = "asn.arpa"
OPENIPV8 = "asn.openipv8.org"


class DNS8Error(IPv8LabError):
    """A DNS8 lookup that must not be answered, or a malformed record."""


# --- Names and records (6.2, 6.3) ---------------------------------------------------------


def rn_zone(rn: int, *, hierarchy: str = ARPA) -> str:
    """``<RN>.asn.arpa.`` (or the openipv8.org hierarchy), with the RN rendered as in a locator."""
    if hierarchy not in (ARPA, OPENIPV8):
        raise ValueError(f"Unknown hierarchy {hierarchy!r}")
    return f"{locator.render_rn(rn)}.{hierarchy}."


def anycast_name(rn: int, *, hierarchy: str = ARPA) -> str:
    return f"anycast.{rn_zone(rn, hierarchy=hierarchy)}"


def a8_rdata(rn: int, la: int) -> bytes:
    """A8 RDATA: Route Number then Local Address, network byte order (RDLENGTH 8)."""
    locator.render_locator(rn, la)  # validates both halves
    return struct.pack("!II", rn, la)


def parse_a8_rdata(rdata: bytes) -> tuple[int, int]:
    if len(rdata) != 8:
        raise DNS8Error(f"A8 RDATA is 8 octets, got {len(rdata)}")
    rn, la = struct.unpack("!II", rdata)
    return rn, la


def encode_name(name: str) -> bytes:
    """A domain name in uncompressed wire format."""
    labels = (
        [label for label in name.rstrip(".").split(".") if label] if name not in ("", ".") else []
    )
    out = b""
    for label in labels:
        raw = label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise DNS8Error(f"Bad label {label!r}")
        out += bytes([len(raw)]) + raw
    if len(out) + 1 > 255:
        raise DNS8Error("Domain name longer than 255 octets")
    return out + b"\x00"


def decode_name(data: bytes, offset: int = 0) -> tuple[str, int]:
    labels: list[str] = []
    while True:
        if offset >= len(data):
            raise DNS8Error("Truncated domain name")
        length = data[offset]
        if length & 0xC0:
            raise DNS8Error("Compression pointers are not allowed in ZS RDATA")
        offset += 1
        if length == 0:
            return ".".join(labels) + ".", offset
        labels.append(data[offset : offset + length].decode("ascii"))
        offset += length


@dataclass(frozen=True, slots=True, order=True)
class ZSRecord:
    """One ZS record: a preference and a target name (MX-style)."""

    preference: int
    target: str

    def rdata(self) -> bytes:
        if not 0 <= self.preference <= 0xFFFF:
            raise DNS8Error(f"Preference must fit 16 bits: {self.preference}")
        return struct.pack("!H", self.preference) + encode_name(self.target)

    @classmethod
    def from_rdata(cls, rdata: bytes) -> ZSRecord:
        if len(rdata) < 3:
            raise DNS8Error("ZS RDATA too short")
        target, end = decode_name(rdata, 2)
        if end != len(rdata):
            raise DNS8Error("Trailing octets after the ZS target")
        return cls(struct.unpack("!H", rdata[:2])[0], target)


def generic_rdata(rdata: bytes) -> str:
    """RFC 3597 presentation of RDATA for a type the server does not know: ``\\# <len> <hex>``."""
    return f"\\# {len(rdata)} {rdata.hex()}" if rdata else "\\# 0"


def zone_lines(
    rn: int, records: list[ZSRecord], *, ttl: int = 3600, zs_type: str = "ZS"
) -> list[str]:
    """Zone file lines for a Route Number's ZS records, lowest preference first."""
    zone = rn_zone(rn)
    return [f"{zone} {ttl} IN {zs_type} {r.preference} {r.target}" for r in sorted(records)]


def recommended_zs(
    rn: int, zone_servers: list[str], *, anycast_pref: int = 10, server_pref: int = 20
) -> list[ZSRecord]:
    """The layout of Section 6.3: the RN's anycast name first, then its individual Zone Servers."""
    return [ZSRecord(anycast_pref, anycast_name(rn))] + [
        ZSRecord(server_pref, s) for s in zone_servers
    ]


def select_targets(
    records: list[ZSRecord], unreachable: set[str] | frozenset[str] = frozenset()
) -> list[str]:
    """Targets to use: the lowest preference that still has a reachable target; equal ones share."""
    for preference in sorted({r.preference for r in records}):
        targets = [
            r.target for r in records if r.preference == preference and r.target not in unreachable
        ]
        if targets:
            return targets
    return []


def ipv8_view(a_records: list[int], a8_records: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """What an IPv8 client uses: the A8 records, or else the A records in Route Number 0."""
    return list(a8_records) if a8_records else [(0, a) for a in a_records]


# --- Handles for IPv4-only clients (6.5) ----------------------------------------------------


@dataclass
class _Binding:
    client: str
    rn: int
    la: int
    handle: int
    last_used_s: float
    hold_until_s: float | None = None
    created_s: float = 0.0
    used: bool = False  # a packet was sent to the handle


@dataclass
class HandlePool:
    """One Zone Server interface's handle pool and its bindings."""

    interface: str
    binding_idle_s: float = 300.0
    size: int = HANDLES_PER_INTERFACE
    max_per_client: int | None = None
    """zoneserver-00 Section 15 (SHOULD): cap the bindings one client may hold."""
    in_use: Callable[[], frozenset[int]] = field(default=lambda: frozenset())
    """Handles XLATE8 entries still use; set by the translator holding them."""
    _by_key: dict[tuple[str, int, int], _Binding] = field(default_factory=dict)
    _by_handle: dict[int, _Binding] = field(default_factory=dict)
    _next: int = 0

    def __post_init__(self) -> None:
        if not 0 < self.size <= HANDLES_PER_INTERFACE:
            raise ValueError(f"Pool size must be 1-{HANDLES_PER_INTERFACE}")

    @property
    def bound(self) -> int:
        return len(self._by_handle)

    def answer(
        self,
        client: str,
        client_rn: int,
        name_rn: int,
        la: int,
        now_s: float,
        *,
        agreed_scoped: frozenset[int] = frozenset(),
        self_lookup: bool = False,
        client_address: int | None = None,
        ttl_s: float | None = None,
    ) -> int:
        """The IPv4 address DNS8 returns to an IPv4-only *client* for a name at (name_rn, la).

        *client* is the client as the Zone Server sees it (behind a legacy NAT,
        that is the NAT's address). A lookup of the client's own registered name
        returns *client_address*, the address the client knows itself by.

        With *ttl_s* (the TTL of the underlying A8 record, returned with the handle) the
        binding lives at least until that TTL expires and then while XLATE8 uses it
        (zoneserver-00 Section 5.4); without it, until it has been idle ``binding_idle_s``.
        """
        if self_lookup:
            if client_address is None:
                raise ValueError("A self lookup needs the client's own address")
            return client_address
        if name_rn == client_rn or name_rn == 0:
            return la  # own Route Number or the Internet: the real address, no state
        if (
            locator.route_space(name_rn) is locator.RouteSpace.SCOPED
            and name_rn not in agreed_scoped
        ):
            raise DNS8Error(
                f"No answer for a name in scoped RN {locator.render_rn(name_rn)}: no agreed session"
            )
        self.expire(now_s)
        key = (client, name_rn, la)
        binding = self._by_key.get(key)
        if binding is None:
            held = sum(1 for b in self._by_handle.values() if b.client == client)
            if self.max_per_client is not None and held >= self.max_per_client:
                raise DNS8Error(
                    f"Client {client} on {self.interface} holds {held} handles, the cap: no new binding"
                )
            binding = _Binding(client, name_rn, la, self._allocate(), now_s, created_s=now_s)
            self._by_key[key] = binding
            self._by_handle[binding.handle] = binding
        binding.last_used_s = now_s
        if ttl_s is not None:
            binding.hold_until_s = max(binding.hold_until_s or now_s, now_s + ttl_s)
        return binding.handle

    def _allocate(self) -> int:
        base = int(HANDLE_RANGE.network_address)
        for _ in range(self.size):
            candidate = base + self._next
            self._next = (self._next + 1) % self.size
            if candidate not in self._by_handle:
                return candidate
        raise DNS8Error(f"Handle pool of {self.interface} exhausted")

    def translate(self, client: str, handle: int, now_s: float) -> tuple[int, int] | None:
        """XLATE8 4-to-8: the <RN>-<LA> a client's packet to *handle* is for, keyed on the client."""
        binding = self._by_handle.get(handle)
        if binding is None or binding.client != client:
            return None
        binding.last_used_s = now_s
        binding.used = True
        return binding.rn, binding.la

    def unused_clients(
        self, now_s: float, *, after_s: float = 60.0, at_least: int = 3
    ) -> list[str]:
        """Clients answered *at_least* handles over *after_s* ago that never used one.

        support8 Section 8 (SHOULD): a client that uses 198.18.0.0/15 for its own purposes
        conflicts with handles; it shows by its failure to use them.
        """
        by_client: dict[str, list[_Binding]] = {}
        for b in self._by_handle.values():
            by_client.setdefault(b.client, []).append(b)
        return sorted(
            c
            for c, bs in by_client.items()
            if not any(b.used for b in bs)
            and sum(1 for b in bs if now_s - b.created_s >= after_s) >= at_least
        )

    def binding(self, client: str, handle: int) -> tuple[int, int] | None:
        """The <RN>-<LA> bound to *handle* for *client*, without touching it."""
        b = self._by_handle.get(handle)
        return (b.rn, b.la) if b is not None and b.client == client else None

    def expire(self, now_s: float) -> int:
        """Return expired handles to the pool.

        A binding answered with a TTL expires when the TTL has passed and no XLATE8 entry
        uses its handle (``in_use``); any other binding when it has not been used for
        ``binding_idle_s``.
        """
        in_use = self.in_use()
        stale = [
            b
            for b in self._by_handle.values()
            if (
                now_s >= b.hold_until_s and b.handle not in in_use
                if b.hold_until_s is not None
                else now_s - b.last_used_s >= self.binding_idle_s
            )
        ]
        for b in stale:
            del self._by_handle[b.handle]
            del self._by_key[(b.client, b.rn, b.la)]
        return len(stale)


def is_handle(address: int) -> bool:
    return ipaddress.IPv4Address(address) in HANDLE_RANGE


# --- Availability (6.6) ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AvailabilityEvent:
    address: str
    state: str  # "withdrawn" or "restored"
    at_s: float


@dataclass
class AvailabilityTracker:
    """Withdraws an A8 address after five continuous minutes without a success."""

    _last_success: dict[tuple[int, int], float] = field(default_factory=dict)
    _withdrawn: set[tuple[int, int]] = field(default_factory=set)
    events: list[AvailabilityEvent] = field(default_factory=list)

    def track(self, address: tuple[int, int], now_s: float) -> None:
        self._last_success.setdefault(address, now_s)

    def report(self, address: tuple[int, int], successes: int, now_s: float) -> None:
        """A client's pre-aggregated update (normally every 60 s)."""
        self._last_success.setdefault(address, now_s)
        if successes > 0:
            self._last_success[address] = now_s
            if address in self._withdrawn:
                self._withdrawn.discard(address)
                self.events.append(
                    AvailabilityEvent(locator.render_locator(*address), "restored", now_s)
                )
        self._check(address, now_s)

    def _check(self, address: tuple[int, int], now_s: float) -> None:
        if (
            address not in self._withdrawn
            and now_s - self._last_success[address] >= WITHDRAW_AFTER_S
        ):
            self._withdrawn.add(address)
            self.events.append(
                AvailabilityEvent(locator.render_locator(*address), "withdrawn", now_s)
            )

    def answers(self, addresses: list[tuple[int, int]], now_s: float) -> list[tuple[int, int]]:
        """The A8 addresses to put in an answer now."""
        for a in addresses:
            if a in self._last_success:
                self._check(a, now_s)
        return [a for a in addresses if a not in self._withdrawn]
