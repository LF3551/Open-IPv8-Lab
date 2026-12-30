# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""The Zone Server's DNS8 server per draft-thain-zoneserver-00 Section 7 (and 13).

- Roles (7.1): resolver for the hosts of its segments, authoritative server for
  the names it registers at lease time, publisher of its Route Number's ZS and
  anycast records under <RN>.asn.arpa or <RN>.asn.openipv8.org.
- Answers by client type (7.2): an IPv8 client gets A8 records and no state; an
  IPv4-only client gets the answers of Section 5.4 (the real address in its own
  RN or RN 0, a handle otherwise). A lookup of the client's own registered name
  returns its own address as it knows it. A name in a scoped RN is not resolved
  without an agreed session, and no handle is minted for it.
- Strict mode (7.3): an authorisation set of (client, destination) pairs, each
  valid for the answer's TTL and then while an XLATE8 or connection-tracking entry
  uses it; a packet to anything else is dropped and logged.
- Publication (7.4): ZS records, the anycast record and the hosts' A8 records; an
  unsigned zone is published with a warning (DNSSEC is a SHOULD).
- Availability (7.5): the counters are aggregated here (``dns8.AvailabilityTracker``).
- Telemetry (13): handle pool use per interface, an alarm above 90%.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field

from ipv8lab import dns8, locator
from ipv8lab.xlate8 import XLATE8

REGISTRATION_TTL_S = 300
_OPERATOR_ONLY = (locator.RouteSpace.PRIVATE, locator.RouteSpace.SCOPED)
POOL_ALARM = 0.9

Client = tuple[str, int]  # (interface, Local Address as seen)
Address = tuple[int, int]  # (RN, LA); RN 0 for a bare IPv4 destination


@dataclass(frozen=True, slots=True)
class Answer:
    addresses: tuple[Address, ...]  # A8 for IPv8 clients; (0, IPv4) for IPv4-only clients
    ttl: int
    authoritative: bool


@dataclass
class DNS8Server:
    rn: int
    xlate: XLATE8
    zone_servers: list[str] = field(default_factory=list)
    anycast_address: int | None = None
    hierarchy: str = dns8.ARPA
    signed: bool = False
    agreed_scoped: frozenset[int] = frozenset()
    upstream: Callable[
        [str], tuple[list[Address], int] | tuple[list[Address], int, bool] | None
    ] = lambda name: None
    """Answers from upstream: (addresses, TTL) or (addresses, TTL, DNSSEC-validated)."""
    upstream_is_operator: bool = True
    """The upstream is the operator's own DNS; private and scoped RNs are never taken from elsewhere."""
    signed_zones: frozenset[str] = frozenset()
    """Zones known to be signed: an unvalidated answer under them is refused (support8 6.3)."""
    require_dnssec: bool = False
    """Refuse every answer that is not DNSSEC-validated (support8 Section 8, zoneserver 15)."""
    prime: Callable[[int, float], None] | None = None
    """Route8.prime: install the 8D route when the answer goes out (support8 4.5)."""
    handle_cap: int | None = None
    """Bindings one client may hold on an interface (zoneserver 15)."""
    conntrack_in_use: Callable[[], set[tuple[Client, Address]]] = lambda: set()
    availability: dns8.AvailabilityTracker = field(default_factory=dns8.AvailabilityTracker)
    events: list[str] = field(default_factory=list)
    _ipv8_clients: set[Client] = field(default_factory=set)
    _registrations: dict[str, tuple[Address, Client]] = field(default_factory=dict)
    _authorised: dict[tuple[Client, Address], float] = field(default_factory=dict)

    # -- registration and client type ---------------------------------------------------------------

    def register(self, name: str, address: Address, client: Client) -> None:
        """At lease time: the host's A8 record, and the client as the Zone Server saw it."""
        self._registrations[name.lower().rstrip(".")] = (address, client)

    def mark_ipv8(self, client: Client) -> None:
        """The client requested option 222 in its lease, or used ARP8."""
        self._ipv8_clients.add(client)

    def is_ipv8(self, client: Client) -> bool:
        return client in self._ipv8_clients

    # -- resolution (7.2) -----------------------------------------------------------------------------

    def resolve(self, client: Client, name: str, now_s: float) -> Answer:
        key = name.lower().rstrip(".")
        registered = self._registrations.get(key)
        if registered is not None:
            (rn, la), source = registered
            if source == client:  # the client's own name: its own address as it knows it
                own = (rn, la) if self.is_ipv8(client) else (0, la)
                return self._record(client, Answer((own,), REGISTRATION_TTL_S, True), now_s)
            addresses, ttl, authoritative = [(rn, la)], REGISTRATION_TTL_S, True
        else:
            found = self.upstream(key)
            if found is None:
                raise dns8.DNS8Error(f"No such name {name}")
            addresses, ttl, authoritative = list(found[0]), found[1], False
            validated = bool(found[2]) if len(found) > 2 else False
            if not validated and (self.require_dnssec or self._under_signed_zone(key)):
                self.events.append(f"Refused an unvalidated answer for {name} (signed zone)")
                raise dns8.DNS8Error(
                    f"Unsigned answer for {name}, where the zone is known to be signed"
                )
            if not self.upstream_is_operator:
                kept = [a for a in addresses if locator.route_space(a[0]) not in _OPERATOR_ONLY]
                if len(kept) != len(addresses):
                    self.events.append(
                        f"Dropped private or scoped RNs for {name}: not from the operator's DNS"
                    )
                addresses = kept
        addresses = self.availability.answers(addresses, now_s)
        reachable = [a for a in addresses if not self._scoped_unagreed(a[0])]
        if not reachable:
            raise dns8.DNS8Error(
                f"No answer for {name}: no reachable address (no handle is minted)"
            )
        if self.is_ipv8(client):
            answer = Answer(tuple(reachable), ttl, authoritative)  # A8 records, no state
        else:
            interface, la = client
            pool = self.xlate.pool(interface)
            pool.max_per_client = self.handle_cap
            try:
                out = tuple(
                    (0, self.xlate.dns_answer(interface, la, a, ttl, now_s)) for a in reachable
                )
            except dns8.DNS8Error as exc:
                self.events.append(str(exc))
                raise
            answer = Answer(out, ttl, authoritative)
        if self.prime is not None:
            for rn in {a[0] for a in reachable if a[0] not in (0, self.rn)}:
                self.prime(rn, now_s)
        return self._record(client, answer, now_s)

    def _under_signed_zone(self, name: str) -> bool:
        return any(
            name == z or name.endswith("." + z)
            for z in (z.lower().rstrip(".") for z in self.signed_zones)
        )

    def handle_misuse(self, now_s: float, *, after_s: float = 60.0, at_least: int = 3) -> list[str]:
        """support8 Section 8: log clients that are given handles and never use them."""
        found = []
        for name, pool in self.xlate.pools.items():
            for client in pool.unused_clients(now_s, after_s=after_s, at_least=at_least):
                found.append(f"{name} {client}")
                self.events.append(
                    f"{client} on {name} never used its handles: it may use 198.18.0.0/15 itself"
                )
        return found

    def _scoped_unagreed(self, rn: int) -> bool:
        return locator.route_space(rn) is locator.RouteSpace.SCOPED and rn not in self.agreed_scoped

    def _record(self, client: Client, answer: Answer, now_s: float) -> Answer:
        for address in answer.addresses:
            key = (client, address)
            self._authorised[key] = max(self._authorised.get(key, now_s), now_s + answer.ttl)
        return answer

    # -- strict mode (7.3) --------------------------------------------------------------------------------

    def authorised(self, client: Client, destination: Address, now_s: float) -> bool:
        """Whether a DNS8 answer to *client* produced *destination*, and still covers it."""
        key = (client, destination)
        if key not in self._authorised:
            return False
        if now_s < self._authorised[key]:
            return True
        self.xlate.expire(now_s)  # an expired entry no longer holds anything
        interface, _ = client
        if destination[0] == 0 and destination[1] in self.xlate.table.handles_in_use(interface):
            return True  # an XLATE8 entry still uses the handle
        _, la = client
        for e in self.xlate.table.entries:
            if (
                e.interface == interface
                and e.inside.la == la
                and (e.remote.rn, e.remote.la) == destination
            ):
                return True  # an 8-to-8 or 8-to-4 entry of this client to it
        return key in self.conntrack_in_use()

    def check_strict(self, client: Client, destination: Address, now_s: float) -> bool:
        """A packet from a strict interface: forwarded only if authorised, else dropped and logged."""
        if self.authorised(client, destination, now_s):
            return True
        self.events.append(
            f"Strict: {client[0]} {ipaddress.IPv4Address(client[1])} -> "
            f"{locator.render_locator(*destination)} dropped, no DNS8 answer produced it"
        )
        return False

    def expire(self, now_s: float) -> int:
        stale = [
            k
            for k, until in self._authorised.items()
            if now_s >= until and not self.authorised(k[0], k[1], now_s)
        ]
        for k in stale:
            del self._authorised[k]
        return len(stale)

    # -- publication (7.4) -------------------------------------------------------------------------------

    def publication(self, *, ttl: int = 3600) -> list[str]:
        """The zone: ZS records (anycast first), the anycast record, the hosts' A8 records."""
        if not self.signed:
            self.events.append(
                f"Zone {dns8.rn_zone(self.rn, hierarchy=self.hierarchy)} published unsigned: "
                "a forged ZS or anycast record redirects the Route Number's ingress"
            )
        zone = dns8.rn_zone(self.rn, hierarchy=self.hierarchy)
        anycast = dns8.anycast_name(self.rn, hierarchy=self.hierarchy)
        records = [dns8.ZSRecord(10, anycast)] if self.anycast_address is not None else []
        records += [dns8.ZSRecord(20, target) for target in self.zone_servers]
        lines = [f"{zone} {ttl} IN ZS {r.preference} {r.target}" for r in sorted(records)]
        if self.anycast_address is not None:
            lines.append(f"{anycast} {ttl} IN A {ipaddress.IPv4Address(self.anycast_address)}")
        for name, ((rn, la), _) in sorted(self._registrations.items()):
            lines.append(f"{name}. {REGISTRATION_TTL_S} IN A8 {locator.render_locator(rn, la)}")
        return lines

    # -- telemetry (13) ----------------------------------------------------------------------------------

    def pool_use(self) -> dict[str, float]:
        """Handle pool use per interface; above 90% raises an alarm."""
        use = {name: pool.bound / pool.size for name, pool in self.xlate.pools.items()}
        for name, fraction in use.items():
            if fraction > POOL_ALARM:
                self.events.append(f"ALARM handle pool of {name} at {fraction:.0%}")
        return use
