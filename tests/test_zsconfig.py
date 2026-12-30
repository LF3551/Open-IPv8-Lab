# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.zsconfig (zoneserver-00 Sections 3.3, 3.4, 10.2, 12)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import zsconfig
from ipv8lab.shim import PROTO_ICMP, PROTO_IPV8_IN_IPV4, PROTO_TCP, PROTO_UDP
from ipv8lab.zsconfig import (
    ConfigError,
    SelfProtection,
    ToZoneServer,
    commit,
    parse,
    problems,
    warnings,
)
from ipv8lab.zspair import Kind, SyncChannel, ZSPair

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


# The example of Section 12.1, verbatim.
EXAMPLE = """hostname zs-even
!
interface GigabitEthernet1/1
 description anycast leg
 ip address 192.0.2.2/30
 ip outside
!
interface GigabitEthernet1/2
 description native leg
 vrf forwarding ipv8-64500
 ip address 64500-10.0.255.1/30
!
interface Vlan10
 ip address 64500-10.10.10.254/24
 interface-mode normal
 dhcp8 pool
 dhcp8 option acl8-zone office
!
interface Vlan20
 ip address 64500-10.10.20.254/24
 interface-mode strict
 dns-lookup mode strict
!
interface tunnel 11
 ip address 64500-10.255.0.1/30
ip remote zoneserver ipv4 203.0.113.9 tunnel 11 encrypt
"""

MGMT = """!
interface GigabitEthernet0/0
 leg management
 vrf forwarding Mgmt-vrf
 ip address 198.51.100.2/24
"""


def pair() -> ZSPair:
    return ZSPair(ipaddress.IPv4Network("10.10.10.0/24"), 64500, SyncChannel(True, True))


# --- 12.1 parsing ----------------------------------------------------------------------------------


class TestParse:
    def test_the_example(self):
        c = parse(EXAMPLE)
        assert c.hostname == "zs-even"
        assert list(c.interfaces) == [
            "GigabitEthernet1/1",
            "GigabitEthernet1/2",
            "Vlan10",
            "Vlan20",
            "Tunnel11",
        ]
        any_, native, v10, v20, tun = c.interfaces.values()
        assert (
            any_.leg == "anycast"
            and any_.outside
            and any_.addresses == [(0, ipaddress.IPv4Interface("192.0.2.2/30"))]
        )
        assert (
            native.leg == "native"
            and native.vrf == "ipv8-64500"
            and native.addresses[0][0] == 64500
        )
        assert (
            v10.mode == "normal" and v10.dhcp8_pool and v10.acl8_zone == "office" and v10.is_segment
        )
        assert v20.mode == "strict" and v20.dns_strict
        assert tun.is_tunnel and not tun.is_segment
        assert c.remotes == [zsconfig.Remote(ip("203.0.113.9"), "Tunnel11", True)]
        assert c.services == zsconfig.SERVICES and problems(c) == []

    def test_the_example_lacks_only_the_management_port(self):
        assert warnings(parse(EXAMPLE)) == [
            "No management: the two legs and the management port are the operational minimum"
        ]
        assert warnings(parse(EXAMPLE + MGMT)) == []

    def test_management_port_outside_the_management_table(self):
        c = parse(EXAMPLE + "interface Gi0/0\n leg management\n")
        assert "belongs in the management table" in warnings(c)[0]

    def test_explicit_legs_and_other_statements(self):
        c = parse(
            "interface Gi9\n leg native\n description uplink\n shutdown\n"
            "interface tunnel 5\n vrf forwarding Mgmt-vrf\n tunnel management\n"
            "no service dhcp8\nservice dhcp8\nno service lldp\n"
            "ipv8 bind 64500 vrf ipv8-64500\n"
            "bgp neighbor 192.0.2.1 interface Gi9\npublish service tcp 443\n"
            "ip remote zoneserver ipv4 203.0.113.10 tunnel 6\n"
        )
        gi = c.interfaces["Gi9"]
        assert gi.leg == "native" and gi.shutdown and gi.description == "uplink"
        assert (
            c.interfaces["Tunnel5"].management_tunnel
            and c.interfaces["Tunnel5"].in_management_table
        )
        assert c.disabled == {"lldp"} and c.bindings == [(64500, "ipv8-64500")]
        assert c.bgp_neighbors == [("Gi9", ip("192.0.2.1"))] and c.published == {(PROTO_TCP, 443)}
        assert not c.remotes[0].encrypt

    def test_description_does_not_override_an_explicit_leg(self):
        c = parse("interface Gi1\n leg management\n description anycast leg\n")
        assert c.interfaces["Gi1"].leg == "management"

    def test_comment_ends_the_block(self):
        assert parse("interface Gi1\n ip outside\n!\n").interfaces["Gi1"].outside
        with pytest.raises(ConfigError, match="line 4: Unknown statement 'ip outside'"):
            parse("interface Gi1\n ip outside\n!\n ip outside\n")  # no longer in Gi1

    @pytest.mark.parametrize(
        ("text", "match"),
        [
            ("router bgp 64500", "Unknown statement"),
            ("interface Gi1\n ip helper 1.2.3.4", "Unknown interface statement"),
            ("interface Gi1\n interface-mode turbo", "interface mode"),
            ("interface Gi1\n ip address 64500-10.0.0.300/24", "Bad address"),
            ("interface Gi1\n ip address 1.2.3-10.0.0.1/24", "Bad Route Number"),
            ("no service telnet", "Unknown service"),
            ("service telnet", "Unknown service"),
            ("ip remote zoneserver ipv4 203.0.113.300 tunnel 1", "Bad address"),
            ("ipv8 bind 1.2.3 vrf x", "Bad Route Number"),
            ("bgp neighbor 1.2.3 interface Gi1", "Bad address"),
            ("publish service tcp 0", "Bad port"),
            ("publish service tcp http", "Bad port"),
        ],
    )
    def test_errors_name_the_line(self, text, match):
        with pytest.raises(ConfigError, match=match):
            parse(text)
        with pytest.raises(ConfigError, match=r"line \d"):
            parse(text)


# --- 12.2 validation --------------------------------------------------------------------------------


class TestValidation:
    def test_two_primary_rns_on_one_segment(self):
        c = parse(
            "interface Vlan30\n ip address 64500-10.1.0.1/24\n ip address 64501-10.2.0.1/24\n"
        )
        assert problems(c) == ["Vlan30: two Primary Route Numbers on one segment (64500, 64501)"]
        legs = parse(
            "interface Gi1\n leg native\n ip address 64500-10.1.0.1/30\n ip address 64501-10.2.0.1/30\n"
        )
        assert problems(legs) == []  # not a segment

    def test_one_rn_two_targets(self):
        c = parse(
            "interface Gi1\n vrf forwarding ipv8-64500\ninterface Gi2\n vrf forwarding ipv8-0.0.251.244\n"
            "interface Gi3\n vrf forwarding ipv8-64501\n"
        )
        assert problems(c) == [
            "Route Number 64500 bound to two forwarding targets (ipv8-0.0.251.244, ipv8-64500)"
        ]
        bound = parse("ipv8 bind 64500 vrf customer-a\ninterface Gi1\n vrf forwarding ipv8-64500\n")
        assert "bound to two forwarding targets" in problems(bound)[0]
        assert problems(parse("interface Gi1\n vrf forwarding customer-a\n")) == []

    def test_anycast_leg_needs_the_minimum_service_set(self):
        c = parse(EXAMPLE + "no service xlate8\nno service dns8\n")
        assert problems(c) == ["The anycast leg is up without dns8, xlate8"]
        assert (
            problems(
                parse(
                    EXAMPLE.replace(" ip outside\n", " ip outside\n shutdown\n")
                    + "no service acl8\n"
                )
            )
            == []
        )
        assert problems(parse(EXAMPLE + "no service dhcp8\n")) == []

    def test_vlan_in_the_management_table(self):
        c = parse("interface Vlan99\n vrf forwarding Mgmt-vrf\n")
        assert problems(c) == ["Vlan99: a VLAN interface in the management table"]

    def test_management_tunnel_in_the_management_table(self):
        c = parse("interface tunnel 7\n tunnel management\n")
        assert problems(c) == ["Tunnel7: a management tunnel is in the management table"]

    def test_commit_to_both_members(self):
        p = pair()
        c = commit(EXAMPLE + MGMT, p)
        assert c.hostname == "zs-even"
        assert p.members["odd"].state[Kind.CONFIG]["running-config"] == EXAMPLE + MGMT
        assert p.events[-1] == "Configuration committed"

    def test_commit_rejects_as_a_whole(self):
        p = pair()
        with pytest.raises(ConfigError, match="two Primary"):
            commit(
                "interface Vlan30\n ip address 64500-10.1.0.1/24\n ip address 64501-10.2.0.1/24\n",
                p,
            )
        assert p.members["even"].state[Kind.CONFIG] == {}

    def test_commit_with_the_peer_down_is_queued(self):
        p = pair()
        p.fail("odd")
        commit(EXAMPLE, p)
        assert p.events[-1] == "Configuration committed, queued for the peer"
        p.recover("odd")
        p.synchronise("odd")
        assert p.members["odd"].state[Kind.CONFIG]["running-config"] == EXAMPLE

    def test_commit_on_a_member_that_is_down(self):
        p = pair()
        p.fail("even")
        with pytest.raises(ConfigError, match="Not committed"):
            commit(EXAMPLE, p)

    def test_runtime_conflict_is_an_alarm(self):
        p = pair()
        zsconfig.runtime_conflict(p, "duplicate RN binding learned")
        assert p.events == ["SEC-ALERT duplicate RN binding learned"]  # and nothing stops forwarding


# --- 10.2 self-protection -------------------------------------------------------------------------------


def guard() -> SelfProtection:
    c = parse(
        EXAMPLE
        + MGMT
        + "interface tunnel 9\n vrf forwarding Mgmt-vrf\n tunnel management\n"
        + "bgp neighbor 192.0.2.1 interface GigabitEthernet1/1\npublish service tcp 443\n"
    )
    return SelfProtection(c, frozenset({64500}))


ANY_LEG = "GigabitEthernet1/1"
STRANGER = ip("203.0.113.66")


class TestSelfProtection:
    def test_anycast_leg(self):
        g = guard()
        assert g.permits(ToZoneServer(ANY_LEG, PROTO_IPV8_IN_IPV4, STRANGER, inner_dst_rn=64500))
        assert not g.permits(
            ToZoneServer(ANY_LEG, PROTO_IPV8_IN_IPV4, STRANGER, inner_dst_rn=64501)
        )
        assert g.permits(ToZoneServer(ANY_LEG, PROTO_TCP, STRANGER, 443))  # published
        assert g.permits(ToZoneServer(ANY_LEG, PROTO_TCP, ip("192.0.2.1"), 179))
        assert not g.permits(ToZoneServer(ANY_LEG, PROTO_TCP, STRANGER, 179))
        assert g.permits(ToZoneServer(ANY_LEG, PROTO_UDP, ip("203.0.113.9"), 51820))
        assert not g.permits(ToZoneServer(ANY_LEG, PROTO_UDP, STRANGER, 51820))
        assert not g.permits(ToZoneServer(ANY_LEG, PROTO_ICMP, STRANGER))
        assert not g.permits(ToZoneServer(ANY_LEG, PROTO_UDP, STRANGER, 179))
        assert len(g.log) == 5 and all(line.startswith("DENY") for line in g.log)
        assert "not served here" in g.log[0] and g.log[-1].endswith("default deny")

    def test_bgp_neighbor_only_on_its_own_leg(self):
        g = guard()
        assert not g.permits(ToZoneServer("GigabitEthernet1/2", PROTO_TCP, ip("192.0.2.1"), 179))

    @pytest.mark.parametrize(
        ("protocol", "port"),
        [(PROTO_TCP, 22), (PROTO_TCP, 830), (PROTO_UDP, 161), (PROTO_TCP, 161)],
    )
    def test_management_only_on_the_management_port_and_tunnels(self, protocol, port):
        g = guard()
        assert g.permits(ToZoneServer("GigabitEthernet0/0", protocol, STRANGER, port))
        assert g.permits(ToZoneServer("Tunnel9", protocol, STRANGER, port))
        assert not g.permits(ToZoneServer(ANY_LEG, protocol, STRANGER, port))
        assert not g.permits(ToZoneServer("Vlan10", protocol, STRANGER, port))
        assert all("management only" in line for line in g.log)

    def test_management_port_carries_nothing_else(self):
        g = guard()
        assert not g.permits(ToZoneServer("GigabitEthernet0/0", PROTO_UDP, STRANGER, 53))
        assert not g.permits(ToZoneServer("GigabitEthernet0/0", PROTO_TCP, STRANGER, 80))
        assert "only management" in g.log[0]

    @pytest.mark.parametrize(("protocol", "port"), sorted(zsconfig.SEGMENT_SERVICES))
    def test_segments_reach_what_hosts_need(self, protocol, port):
        assert guard().permits(ToZoneServer("Vlan10", protocol, ip("10.10.10.20"), port))

    def test_segment_default_deny(self):
        g = guard()
        assert not g.permits(ToZoneServer("Vlan10", PROTO_TCP, ip("10.10.10.20"), 8080))
        assert not g.permits(
            ToZoneServer("Tunnel11", PROTO_UDP, ip("10.10.10.20"), 53)
        )  # not a segment
        assert not g.permits(ToZoneServer("Gi7", PROTO_UDP, STRANGER, 53))
        assert g.log[-1].endswith("unknown interface")

    def test_management_rules_not_changeable_through_management(self):
        g = guard()
        with pytest.raises(ConfigError, match="management interface"):
            g.change_management_rules(via_management_interface=True)
        g.change_management_rules(via_management_interface=False)
