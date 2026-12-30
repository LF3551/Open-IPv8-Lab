# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Zone Server configuration per draft-thain-zoneserver-00 Sections 3.3, 3.4, 10.2 and 12.

- One configuration surface (12.1): the grammar of the Section 12.1 example is
  parsed (hostname, interfaces with description, ip address, ip outside, vrf
  forwarding, interface-mode, dhcp8, dns-lookup, shutdown; ip remote zoneserver).
- Legs (3.3): an interface is the anycast leg, the native leg or the management
  port when it says ``leg anycast|native|management``; the draft's example says so
  in its description ("anycast leg", "native leg"), which this lab also accepts.
- Services (3.4): ACL8, XLATE8 and DNS8 are on unless ``no service <name>``; the
  anycast leg MUST NOT come up without all three.
- Validation at commit (12.2): reject two Primary Route Numbers on one segment,
  one Route Number bound to two forwarding targets, the anycast leg up without
  the minimum service set, and a VLAN interface in the management table. The
  configuration is committed to both members of the pair. A conflict found at run
  time raises an alarm and never stops forwarding.
- Self-protection (10.2): traffic to the Zone Server itself. On the anycast leg
  only 8-over-4 for the served Route Numbers, published services, and the routing
  and tunnel sessions configured on that leg; management only on the management
  port and management tunnels; on segments the services hosts need (DHCP8, DNS8,
  authentication, NTP); everything else denied and logged. The rules protecting
  the management port cannot be changed through the management interface.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from ipv8lab import locator, route8
from ipv8lab.errors import IPv8LabError
from ipv8lab.shim import PROTO_IPV8_IN_IPV4, PROTO_TCP, PROTO_UDP
from ipv8lab.zspair import Kind, ZSPair

MANAGEMENT_VRF = "Mgmt-vrf"
MINIMUM_SERVICES = frozenset({"acl8", "xlate8", "dns8"})
SERVICES = MINIMUM_SERVICES | {"dhcp8", "oauth8", "netlog8", "ntp", "lldp", "igmp-querier"}
INTERFACE_MODES = ("normal", "strict", "pnp", "guest")
BGP_PORT = 179
WIREGUARD_PORT = 51820
MANAGEMENT_PORTS = frozenset({22, 161, 443, 830})
SEGMENT_SERVICES = {
    (PROTO_UDP, 67),
    (PROTO_UDP, 53),
    (PROTO_TCP, 53),
    (PROTO_TCP, 443),
    (PROTO_UDP, 123),
}


class ConfigError(IPv8LabError):
    """A configuration the Zone Server rejects."""


@dataclass
class Interface:
    name: str
    description: str = ""
    addresses: list[tuple[int, ipaddress.IPv4Interface]] = field(
        default_factory=list
    )  # (RN, address)
    outside: bool = False
    vrf: str | None = None
    mode: str = "normal"
    leg: str | None = None
    dhcp8_pool: bool = False
    acl8_zone: str | None = None
    dns_strict: bool = False
    shutdown: bool = False
    management_tunnel: bool = False

    @property
    def is_vlan(self) -> bool:
        return self.name.lower().startswith("vlan")

    @property
    def is_tunnel(self) -> bool:
        return self.name.lower().startswith("tunnel")

    @property
    def in_management_table(self) -> bool:
        return self.vrf == MANAGEMENT_VRF

    @property
    def is_segment(self) -> bool:
        return self.leg is None and not self.is_tunnel and not self.in_management_table


@dataclass(frozen=True, slots=True)
class Remote:
    address: int
    tunnel: str
    encrypt: bool


@dataclass
class Config:
    hostname: str = ""
    interfaces: dict[str, Interface] = field(default_factory=dict)
    disabled: set[str] = field(default_factory=set)
    remotes: list[Remote] = field(default_factory=list)
    bindings: list[tuple[int, str]] = field(default_factory=list)  # ipv8 bind <RN> vrf <name>
    bgp_neighbors: list[tuple[str, int]] = field(default_factory=list)  # (interface, address)
    published: set[tuple[int, int]] = field(default_factory=set)  # (protocol, port)
    text: str = ""

    @property
    def services(self) -> frozenset[str]:
        return frozenset(SERVICES - self.disabled)

    def legs(self, leg: str) -> list[Interface]:
        return [i for i in self.interfaces.values() if i.leg == leg]


def _address(text: str) -> tuple[int, ipaddress.IPv4Interface]:
    if "-" in text:
        rn_text, _, la_text = text.partition("-")
        try:
            rn = locator.parse_rn(rn_text)
        except IPv8LabError as exc:
            raise ConfigError(f"Bad Route Number in {text!r}") from exc
    else:
        rn, la_text = 0, text
    try:
        return rn, ipaddress.IPv4Interface(la_text)
    except ValueError as exc:
        raise ConfigError(f"Bad address {text!r}") from exc


def parse(text: str) -> Config:
    """Parse the configuration grammar of Section 12.1."""
    config = Config(text=text)
    current: Interface | None = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("!")[0].rstrip()
        if not line.strip():
            if raw.strip().startswith("!"):
                current = None
            continue
        words = line.split()
        indented = raw[:1] in (" ", "\t")
        try:
            if indented and current is not None:
                _interface_line(current, words)
            else:
                current = _global_line(config, words)
        except ConfigError as exc:
            raise ConfigError(f"line {number}: {exc}") from exc
    return config


def _global_line(config: Config, words: list[str]) -> Interface | None:
    head = words[0]
    if head == "hostname" and len(words) == 2:
        config.hostname = words[1]
        return None
    if head == "interface" and len(words) >= 2:
        name = "".join(words[1:]) if words[1].lower() == "tunnel" else words[1]
        name = name[0].upper() + name[1:]
        return config.interfaces.setdefault(name, Interface(name))
    if words[:2] == ["no", "service"] and len(words) == 3:
        if words[2] not in SERVICES:
            raise ConfigError(f"Unknown service {words[2]!r}")
        config.disabled.add(words[2])
        return None
    if head == "service" and len(words) == 2:
        if words[1] not in SERVICES:
            raise ConfigError(f"Unknown service {words[1]!r}")
        config.disabled.discard(words[1])
        return None
    if (
        words[:4] == ["ip", "remote", "zoneserver", "ipv4"]
        and len(words) >= 7
        and words[5] == "tunnel"
    ):
        try:
            address = int(ipaddress.IPv4Address(words[4]))
        except ValueError as exc:
            raise ConfigError(f"Bad address {words[4]!r}") from exc
        config.remotes.append(Remote(address, f"Tunnel{words[6]}", "encrypt" in words[7:]))
        return None
    if words[:2] == ["ipv8", "bind"] and len(words) == 5 and words[3] == "vrf":
        try:
            config.bindings.append((locator.parse_rn(words[2]), words[4]))
        except IPv8LabError as exc:
            raise ConfigError(f"Bad Route Number {words[2]!r}") from exc
        return None
    if words[:2] == ["bgp", "neighbor"] and len(words) == 5 and words[3] == "interface":
        try:
            config.bgp_neighbors.append((words[4], int(ipaddress.IPv4Address(words[2]))))
        except ValueError as exc:
            raise ConfigError(f"Bad address {words[2]!r}") from exc
        return None
    if words[:2] == ["publish", "service"] and len(words) == 4 and words[2] in ("tcp", "udp"):
        if not words[3].isdigit() or not 0 < int(words[3]) <= 65535:
            raise ConfigError(f"Bad port {words[3]!r}")
        config.published.add((PROTO_TCP if words[2] == "tcp" else PROTO_UDP, int(words[3])))
        return None
    raise ConfigError(f"Unknown statement {' '.join(words)!r}")


def _interface_line(i: Interface, words: list[str]) -> None:
    head = words[0]
    if head == "description":
        i.description = " ".join(words[1:])
        for leg in ("anycast", "native"):
            if i.description.lower() == f"{leg} leg" and i.leg is None:
                i.leg = leg
    elif head == "leg" and len(words) == 2 and words[1] in ("anycast", "native", "management"):
        i.leg = words[1]
    elif words[:2] == ["ip", "address"] and len(words) == 3:
        i.addresses.append(_address(words[2]))
    elif words == ["ip", "outside"]:
        i.outside = True
    elif words[:2] == ["vrf", "forwarding"] and len(words) == 3:
        i.vrf = words[2]
    elif head == "interface-mode" and len(words) == 2:
        if words[1] not in INTERFACE_MODES:
            raise ConfigError(f"Unknown interface mode {words[1]!r}")
        i.mode = words[1]
    elif words == ["dhcp8", "pool"]:
        i.dhcp8_pool = True
    elif words[:3] == ["dhcp8", "option", "acl8-zone"] and len(words) == 4:
        i.acl8_zone = words[3]
    elif (
        words[:2] == ["dns-lookup", "mode"] and len(words) >= 3 and words[2] in ("normal", "strict")
    ):
        i.dns_strict = words[2] == "strict"
    elif words == ["shutdown"]:
        i.shutdown = True
    elif words == ["tunnel", "management"]:
        i.management_tunnel = True
    else:
        raise ConfigError(f"Unknown interface statement {' '.join(words)!r}")


# --- 12.2 validation at commit ---------------------------------------------------------------------


def problems(config: Config) -> list[str]:
    """Why the configuration MUST be rejected; empty when it may be committed."""
    out = []
    targets: dict[int, set[str]] = {}
    for rn, vrf in config.bindings:
        targets.setdefault(rn, set()).add(vrf)
    for i in config.interfaces.values():
        primaries = {rn for rn, _ in i.addresses}
        if i.is_segment and len(primaries) > 1:
            rendered = ", ".join(sorted(locator.render_rn(r) for r in primaries))
            out.append(f"{i.name}: two Primary Route Numbers on one segment ({rendered})")
        if i.vrf is not None and i.vrf != MANAGEMENT_VRF:
            bound = route8.parse_vrf_name(i.vrf)
            if bound is not None:
                targets.setdefault(bound, set()).add(i.vrf)
        if i.is_vlan and i.in_management_table:
            out.append(f"{i.name}: a VLAN interface in the management table")
        if i.management_tunnel and not i.in_management_table:
            out.append(f"{i.name}: a management tunnel is in the management table")
    for rn, vrfs in sorted(targets.items()):
        if len(vrfs) > 1:
            out.append(
                f"Route Number {locator.render_rn(rn)} bound to two forwarding targets ({', '.join(sorted(vrfs))})"
            )
    missing = MINIMUM_SERVICES - config.services
    if missing and any(not i.shutdown for i in config.legs("anycast")):
        out.append(f"The anycast leg is up without {', '.join(sorted(missing))}")
    return out


def warnings(config: Config) -> list[str]:
    out = []
    for i in config.legs("management"):
        if not i.in_management_table:
            out.append(
                f"{i.name}: the management port belongs in the management table ({MANAGEMENT_VRF})"
            )
    missing = [leg for leg in ("anycast", "native", "management") if not config.legs(leg)]
    if missing:
        out.append(
            f"No {', '.join(missing)}: the two legs and the management port are the operational minimum"
        )
    return out


def commit(text: str, pair: ZSPair, member: str = "even") -> Config:
    """Validate the configuration as a whole, then commit it to both members."""
    config = parse(text)
    found = problems(config)
    if found:
        raise ConfigError("; ".join(found))
    outcome = pair.commit(member, Kind.CONFIG, "running-config", text)
    if not outcome.ok:
        raise ConfigError(f"Not committed: {outcome.reason}")
    pair.events.append(
        f"Configuration committed{'' if outcome.replicated else ', queued for the peer'}"
    )
    return config


def runtime_conflict(pair: ZSPair, message: str) -> None:
    """A conflict found at run time: a NetLog8 SEC-ALERT, and forwarding goes on (-04 Section 10.4)."""
    pair.events.append(f"SEC-ALERT {message}")


# --- 10.2 protecting the Zone Server itself -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ToZoneServer:
    """A packet addressed to the Zone Server itself."""

    interface: str
    protocol: int
    src: int  # outer IPv4 source
    dst_port: int | None = None
    inner_dst_rn: int | None = None  # for 8-over-4


def _is_management(p: ToZoneServer) -> bool:
    if p.protocol == PROTO_TCP:
        return p.dst_port in MANAGEMENT_PORTS
    return p.protocol == PROTO_UDP and p.dst_port == 161


@dataclass
class SelfProtection:
    config: Config
    served_rns: frozenset[int]
    log: list[str] = field(default_factory=list)

    def permits(self, p: ToZoneServer) -> bool:
        i = self.config.interfaces.get(p.interface)
        if i is None:
            return self._deny(p, "unknown interface")
        management = _is_management(p)
        if i.leg == "management" or i.management_tunnel:
            return (
                True
                if management
                else self._deny(p, "only management on the management port and tunnels")
            )
        if i.leg == "anycast":
            if (p.protocol, p.dst_port) in self.config.published:
                return True
            if p.protocol == PROTO_IPV8_IN_IPV4:
                if p.inner_dst_rn in self.served_rns:
                    return True
                return self._deny(p, "8-over-4 for a Route Number not served here")
            if (
                p.protocol == PROTO_TCP
                and p.dst_port == BGP_PORT
                and (i.name, p.src) in self.config.bgp_neighbors
            ):
                return True
            if (
                p.protocol == PROTO_UDP
                and p.dst_port == WIREGUARD_PORT
                and any(r.address == p.src for r in self.config.remotes)
            ):
                return True
        elif i.is_segment and (p.protocol, p.dst_port) in SEGMENT_SERVICES:
            return True  # DHCP8, DNS8, the authentication endpoint, NTP
        if management:
            return self._deny(p, "management only on the management port and tunnels")
        return self._deny(p, "default deny")

    def _deny(self, p: ToZoneServer, why: str) -> bool:
        self.log.append(
            f"DENY {p.interface} proto {p.protocol} from {ipaddress.IPv4Address(p.src)} port {p.dst_port}: {why}"
        )
        return False

    def change_management_rules(self, *, via_management_interface: bool) -> None:
        if via_management_interface:
            raise ConfigError(
                "Rules protecting the management port cannot be changed through the management interface"
            )
