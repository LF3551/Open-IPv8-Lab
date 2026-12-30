# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Admission on the Zone Server per draft-thain-zoneserver-00 Sections 6, 8.3, 8.4 and 9.

- DHCP8 (6): options 222 (the RN), 223 (the interface mode), acl8-zone, 3 Router
  (the pair, active first), 42 NTP and 6 DNS (the pair); DHCPINFORM for static
  hosts; /32 leases with only the gateways as classless static routes on strict
  interfaces; an address probed before it is offered, a declined one set aside;
  the host registered in DNS8 at lease time as the Zone Server saw it.
- Admission (8.3): a host that has not authenticated gets a 60-second /32 holding
  lease in the holding Route Number 127.255.r.r and reaches only the Zone Server.
  A valid token binds it to the first RN of ``ipv8:rn``, applies ``ipv8:mode`` (the
  interface's mode only when the token has none), loads the auto-ACL and moves the
  switch port to ``ipv8:vlan`` before the renewal. A lease never outlives its token.
  Tokenless devices stay held or are placed by MAC Authentication Bypass, never
  promoted by self-assertion.
- Revocation (8.4): the binding and auto-ACL go at once, the next DHCP8 exchange
  returns the host to the holding RN, a NetLog8 event is raised; with a pair, the
  revocation is acknowledged only when both members hold it.
- Interface modes (9): what each mode does on the Zone Server.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import locator, oauth8, shim
from ipv8lab.errors import IPv8LabError
from ipv8lab.zspair import Kind, ZSPair

HOLDING_SPACE = ipaddress.IPv4Network("127.255.0.0/16")
HOLDING_LEASE_S = 60.0
DEFAULT_LEASE_S = 86400.0
OPTION_RN = 222
OPTION_MODE = 223
OPTION_ROUTER = 3
OPTION_DNS = 6
OPTION_NTP = 42
OPTION_INTERFACE_MTU = 26
SERVER_MESSAGES = frozenset({"OFFER", "ACK", "NAK"})
OPTION_CLASSLESS_ROUTES = 121
OPTION_ACL8_ZONE = "acl8-zone"
WALLED_GARDEN = frozenset({"authentication", "dhcp8", "dns8"})
"""All a host in the holding Route Number reaches, at the Zone Server (8.3 step 1)."""


class AdmissionError(IPv8LabError):
    """A configuration or a request the Zone Server refuses."""


class Mode(str, Enum):
    NORMAL = "normal"
    STRICT = "strict"
    PNP = "pnp"
    GUEST = "guest"


@dataclass(frozen=True, slots=True)
class ModeBehaviour:
    """Section 9: what a Zone Server does on an interface in each mode."""

    peer_traffic: str  # "segment" (switched or bridged) or "via-zone-server"
    arp_answers: str  # "all" or "gateways"
    lldp: bool
    multicast_discovery: bool
    dns_authorisation: bool
    walled_garden: bool


BEHAVIOUR = {
    Mode.NORMAL: ModeBehaviour("segment", "all", True, False, False, False),
    Mode.STRICT: ModeBehaviour("via-zone-server", "gateways", False, False, True, False),
    Mode.PNP: ModeBehaviour("segment", "all", True, True, False, False),
    Mode.GUEST: ModeBehaviour("via-zone-server", "gateways", False, False, False, True),
}


@dataclass(frozen=True, slots=True)
class Lease:
    mac: str
    rn: int
    la: int
    prefixlen: int
    expires_s: float
    options: dict[object, object]
    holding: bool = False


@dataclass
class _Host:
    mac: str
    grant: oauth8.Grant | None = None
    lease: Lease | None = None
    client_as_seen: str = ""


@dataclass
class SegmentServer:
    """The pair's DHCP8 server and admission point for one segment interface."""

    interface: str
    subnet: ipaddress.IPv4Network
    primary_rn: int
    pair: ZSPair
    issuer: oauth8.Issuer
    audience: str
    holding_rn: int = locator.parse_rn("127.255.0.1")
    mode: Mode = Mode.NORMAL
    served_rns: frozenset[int] = frozenset()
    acl8_zone: str | None = None
    controls_switch: bool = False
    over4_path_mtu: int | None = None
    """Set when the Zone Server carries most of this segment's traffic 8-over-4: the path MTU."""
    bridges: bool = False
    """The Zone Server bridges (is the switch of) this segment."""
    dhcp_snooping: bool = True
    mab: dict[str, tuple[int, bool]] = field(default_factory=dict)
    """MAC -> (Route Number, plug-and-play) chosen by operator policy for tokenless devices."""
    probe: Callable[[int, int], bool] = lambda rn, la: False
    """RFC 5227 probe: True when (rn, la) is already in use on the segment."""
    member: str = "even"
    events: list[str] = field(default_factory=list)
    hosts: dict[str, _Host] = field(default_factory=dict)
    port_vlan: dict[str, int] = field(default_factory=dict)
    declined: set[tuple[int, int]] = field(default_factory=set)
    registrations: dict[str, tuple[int, int, str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if ipaddress.IPv4Address(self.holding_rn) not in HOLDING_SPACE:
            raise AdmissionError("The holding Route Number is in 127.255.0.0/16")
        self.served_rns = self.served_rns | {self.primary_rn}
        if self.holding_rn in self.served_rns:
            raise AdmissionError("The holding Route Number is not a served Route Number")
        if self.over4_path_mtu is not None:
            shim.max_inner_packet(
                self.over4_path_mtu, over4=True
            )  # refuses a path too small for IPv8

    def config_warnings(self) -> list[str]:
        if self.bridges and not self.dhcp_snooping:
            return [
                f"{self.interface}: the Zone Server bridges this segment; DHCP snooping SHOULD be on (Section 6)"
            ]
        return []

    def snoop(self, port: str, message: str, *, own_port: str = "zone-server") -> bool:
        """DHCP snooping: whether a DHCP message from *port* may pass the bridge.

        Only the Zone Server answers as the segment's DHCP server; server messages from any
        other port are dropped, so no other device can arbitrate the segment's Primary RN.
        """
        if not (self.bridges and self.dhcp_snooping) or message.upper() not in SERVER_MESSAGES:
            return True
        if port == own_port:
            return True
        self.events.append(
            f"DHCP snooping dropped a {message.upper()} from {port} on {self.interface}"
        )
        return False

    # -- options (Table 5) ------------------------------------------------------------------------

    def _gateways(self) -> list[int]:
        return [m.gateway for m in self.pair.members.values()]

    def _options(
        self, rn: int, la: int, mode: Mode, *, strict_routes: bool
    ) -> dict[object, object]:
        router = self.pair.router_option(la)
        options: dict[object, object] = {
            OPTION_RN: locator.render_rn(rn),
            OPTION_MODE: mode.value,
            OPTION_ROUTER: router,
            OPTION_DNS: self._gateways(),
            OPTION_NTP: self._gateways(),
        }
        if self.acl8_zone:
            options[OPTION_ACL8_ZONE] = self.acl8_zone
        if self.over4_path_mtu is not None:
            # support8 Section 3.5: a reduced MTU, so hosts send what fits once shim and outer header are added.
            options[OPTION_INTERFACE_MTU] = shim.max_inner_packet(self.over4_path_mtu, over4=True)
        if strict_routes:
            # RFC 3442: only the gateways, on-link, and the default through the active one.
            routes: list[tuple[str, int]] = [(f"{ipaddress.IPv4Address(g)}/32", 0) for g in router]
            routes.append(("0.0.0.0/0", router[0]))
            options[OPTION_CLASSLESS_ROUTES] = routes
        return options

    # -- the DHCP exchange ---------------------------------------------------------------------------

    def _host(self, mac: str) -> _Host:
        return self.hosts.setdefault(mac, _Host(mac))

    def _mode_for(self, host: _Host) -> Mode:
        if host.grant is not None and host.grant.mode is not None:
            return Mode(host.grant.mode)
        return self.mode

    def request(
        self, mac: str, now_s: float, *, client_as_seen: str = "", name: str | None = None
    ) -> Lease:
        """DISCOVER/REQUEST or a renewal: the lease the host gets now."""
        host = self._host(mac)
        host.client_as_seen = client_as_seen or mac
        if host.grant is not None and now_s >= host.grant.exp:
            self.events.append(
                f"Token {host.grant.jti} of {mac} expired unrefreshed: back to holding"
            )
            host.grant = None
        if host.grant is not None:
            rn = host.grant.rn
            mode = self._mode_for(host)
            lifetime = min(DEFAULT_LEASE_S, host.grant.exp - now_s)  # never outlives the token
        elif mac in self.mab:
            rn, pnp = self.mab[mac]
            mode = Mode.PNP if pnp else self.mode
            lifetime = DEFAULT_LEASE_S
        else:
            return self._holding(host, now_s)
        la = self._address(host, rn)
        strict = mode is Mode.STRICT
        lease = Lease(
            mac,
            rn,
            la,
            32 if strict else self.subnet.prefixlen,
            now_s + lifetime,
            self._options(rn, la, mode, strict_routes=strict),
        )
        self._commit(Kind.LEASE, mac, (rn, la))
        host.lease = lease
        if name:
            self.registrations[name] = (rn, la, host.client_as_seen)
            self._commit(Kind.REGISTRATION, name, (rn, la, host.client_as_seen))
        return lease

    def _holding(self, host: _Host, now_s: float) -> Lease:
        la = self._address(host, self.holding_rn)
        options = self._options(self.holding_rn, la, Mode.GUEST, strict_routes=True)
        lease = Lease(
            host.mac, self.holding_rn, la, 32, now_s + HOLDING_LEASE_S, options, holding=True
        )
        host.lease = lease
        return lease

    def _address(self, host: _Host, rn: int) -> int:
        if host.lease is not None and host.lease.rn == rn:
            return host.lease.la
        taken = {
            (h.lease.rn, h.lease.la)
            for h in self.hosts.values()
            if h.lease is not None and h is not host
        }
        reserved = set(self._gateways())
        for candidate in self.subnet.hosts():
            la = int(candidate)
            if la in reserved or (rn, la) in taken or (rn, la) in self.declined:
                continue
            if self.probe(rn, la):  # RFC 5227: in use, not offered
                self.declined.add((rn, la))
                continue
            return la
        raise AdmissionError(f"No free address in {self.subnet} for {locator.render_rn(rn)}")

    def reachable(self, mac: str, service: str) -> bool:
        """Whether a host reaches a Zone Server service; held hosts only the walled garden."""
        host = self.hosts.get(mac)
        if host is None or host.lease is None or host.lease.holding:
            return service in WALLED_GARDEN
        return True

    def decline(self, mac: str) -> None:
        """The client observed a conflict and declines its address."""
        host = self._host(mac)
        if host.lease is not None:
            self.declined.add((host.lease.rn, host.lease.la))
            self.events.append(
                f"{mac} declined {locator.render_locator(host.lease.rn, host.lease.la)}"
            )
            host.lease = None

    def inform(self, mac: str, la: int) -> dict[object, object]:
        """DHCPINFORM from a static host: options 222 and 223 as for every client."""
        host = self._host(mac)
        if host.grant is not None:
            rn, mode = host.grant.rn, self._mode_for(host)
        elif mac in self.mab:
            rn, mode = self.mab[mac][0], Mode.PNP if self.mab[mac][1] else self.mode
        else:
            rn, mode = self.holding_rn, Mode.GUEST
        return self._options(rn, la, mode, strict_routes=False)

    # -- admission (8.3) and revocation (8.4) -----------------------------------------------------------

    def authenticate(
        self, mac: str, token: str, now_s: float, *, device: str | None = None
    ) -> oauth8.Grant:
        revoked = frozenset(
            k for k, v in self.pair.members[self.member].state[Kind.REVOCATION].items() if v
        )
        grant = oauth8.validate(
            token,
            self.issuer,
            audience=self.audience,
            now=now_s,
            served_rns=self.served_rns,
            device=device,
            revoked=revoked,
        )
        host = self._host(mac)
        host.grant = grant
        self._commit(Kind.SESSION, grant.jti, (mac, grant.rn, grant.exp))
        if grant.vlan is not None and self.controls_switch:
            self.port_vlan[mac] = grant.vlan  # before the renewal
        self.events.append(f"{mac} admitted to {locator.render_rn(grant.rn)} as {grant.sub}")
        return grant

    def auto_acl_claims(self, mac: str) -> dict[str, object]:
        host = self.hosts.get(mac)
        return dict(host.grant.claims) if host is not None and host.grant is not None else {}

    def revoke(self, jti: str) -> bool:
        """Revoke by jti; returns whether both pair members hold the revocation."""
        outcome = self.pair.revoke(self.member, jti)
        for host in self.hosts.values():
            if host.grant is not None and host.grant.jti == jti:
                host.grant = None  # binding and auto-ACL go at once
                self.events.append(
                    f"{host.mac} revoked: back to holding at the next DHCP8 exchange"
                )
        return outcome.acknowledged

    def _commit(self, kind: Kind, key: str, value: object) -> None:
        outcome = self.pair.commit(self.member, kind, key, value)
        if not outcome.ok:
            raise AdmissionError(f"Cannot record {kind.value}: {outcome.reason}")
