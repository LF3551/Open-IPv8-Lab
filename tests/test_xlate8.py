# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.xlate8 (draft-thain-zoneserver-00 Section 5)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import xlate8
from ipv8lab.route_space_protection import Session, SessionKind
from ipv8lab.xlate8 import (
    ICMP,
    TCP,
    UDP,
    XLATE8,
    Egress,
    Endpoint,
    Mode,
    Packet,
    Segment,
    StateTable,
    XLATE8Error,
)

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


A_RN, B_RN = 64500, 64501
PRIV_A, PRIV_B = ip("127.1.1.1"), ip("127.9.9.9")
SCOPED = ip("222.1.1.1")
A_PUBLIC = ip("192.0.2.10")
B_PUBLIC = ip("198.51.100.20")
WAN_ADDR = ip("203.0.113.1")
HOST = ip("10.0.0.5")
SEGMENTS = [
    Segment("vlan10", ipaddress.IPv4Network("10.0.0.0/24"), PRIV_A),
    Segment("vlan20", ipaddress.IPv4Network("10.0.1.0/24"), A_RN),
    Segment("vlan30", ipaddress.IPv4Network("10.0.2.0/24"), SCOPED),
]
EBGP = Egress("ebgp", session=Session("isp", SessionKind.EBGP8))
WAN = Egress("wan0", outside_address=WAN_ADDR)


def zone(**kw) -> XLATE8:
    kw.setdefault("segments", SEGMENTS)
    return XLATE8(A_RN, [A_PUBLIC], **kw)


def ep(rn: int, la: str | int, port: int) -> Endpoint:
    return Endpoint(rn, ip(la) if isinstance(la, str) else la, port)


def bare(src_la: int, src_port: int, dst_la: int, dst_port: int, protocol: int = TCP) -> Packet:
    return Packet(
        Endpoint(0, src_la, src_port), Endpoint(0, dst_la, dst_port), protocol, shim=False
    )


# --- Configuration ---------------------------------------------------------------------------------


class TestConfiguration:
    @pytest.mark.parametrize(
        ("kw", "match"),
        [
            ({"member": "both"}, "even or odd"),
            ({"timeouts": {UDP: 60.0, TCP: 7440.0, ICMP: 60.0}}, "17 below 120"),
            ({"timeouts": {UDP: 300.0, TCP: 3600.0, ICMP: 60.0}}, "6 below 7440"),
            ({"timeouts": {UDP: 300.0, TCP: 7440.0, ICMP: 30.0}}, "1 below 60"),
        ],
    )
    def test_refused(self, kw, match):
        with pytest.raises(XLATE8Error, match=match):
            zone(**kw)

    def test_own_rn_public_and_addresses_present(self):
        with pytest.raises(XLATE8Error, match="public"):
            XLATE8(PRIV_A, [A_PUBLIC])
        with pytest.raises(XLATE8Error, match="own Local Address"):
            XLATE8(A_RN, [])

    def test_minimum_timeouts_accepted(self):
        assert zone(timeouts={UDP: 120.0, TCP: 7440.0, ICMP: 60.0}).timeouts[UDP] == 120.0

    def test_default_timers(self):
        assert xlate8.DEFAULT_TIMEOUTS == {UDP: 300.0, TCP: 7440.0, ICMP: 60.0}
        assert xlate8.TCP_TRANSITORY_S == 240.0

    def test_segment_rn(self):
        z = zone()
        assert (
            z.segment_rn("vlan10", HOST) == PRIV_A
            and z.segment_rn("vlan20", ip("10.0.1.9")) == A_RN
        )
        with pytest.raises(XLATE8Error, match="No segment"):
            z.segment_rn("vlan10", ip("10.0.1.9"))  # the subnet is on another interface

    def test_publish_validation(self):
        z = zone()
        with pytest.raises(XLATE8Error, match="public addresses"):
            z.publish(TCP, ep(A_RN, "192.0.2.99", 443), ep(PRIV_A, "10.0.0.7", 443))
        with pytest.raises(XLATE8Error, match="public addresses"):
            z.publish(TCP, ep(B_RN, A_PUBLIC, 443), ep(PRIV_A, "10.0.0.7", 443))
        with pytest.raises(XLATE8Error, match="private"):
            z.publish(TCP, ep(A_RN, A_PUBLIC, 443), ep(SCOPED, "10.0.0.7", 443))

    def test_endpoint_text(self):
        assert str(ep(A_RN, "192.0.2.10", 443)) == "64500-192.0.2.10:443"
        assert Mode.EIGHT_OVER_FOUR.value == "8-over-IPv4"


# --- Native (5.3) ------------------------------------------------------------------------------------


class TestNative:
    def test_public_to_public_creates_no_state(self):
        z = zone()
        r = z.outbound(
            "vlan20", Packet(ep(A_RN, "10.0.1.9", 5000), ep(B_RN, B_PUBLIC, 443), TCP), EBGP, 0
        )
        assert r.forwarded and r.entry is None and "native" in r.reason and z.table.entries == []
        assert r.packet.src == ep(A_RN, "10.0.1.9", 5000)

    def test_private_on_an_agreed_session_is_not_translated(self):
        z = zone()
        agreed = Egress(
            "ibgp", session=Session("site-b", SessionKind.IBGP8, agreed_rns=frozenset({PRIV_A}))
        )
        r = z.outbound(
            "vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(PRIV_A, "10.9.0.1", 22), TCP), agreed, 0
        )
        assert r.entry is None and r.packet.src.rn == PRIV_A


# --- 4-to-8 (5.4) -------------------------------------------------------------------------------------


class TestFourToEight:
    def test_handle_flow_and_reply(self):
        z = zone()
        client = ip("10.0.1.7")
        handle = z.dns_answer("vlan20", client, (B_RN, B_PUBLIC), 300, 0)
        assert ipaddress.IPv4Address(handle) in ipaddress.IPv4Network("198.18.0.0/15")
        r = z.outbound("vlan20", bare(client, 40000, handle, 443), EBGP, 1)
        assert r.packet == Packet(
            ep(A_RN, client, 40000), ep(B_RN, B_PUBLIC, 443), TCP
        )  # no port translated
        assert r.entry.modes == (Mode.FOUR_TO_EIGHT,) and r.entry.handle == handle
        assert r.entry.inside_view == Endpoint(0, handle, 443) and r.entry.parity == "odd"
        back = z.inbound(Packet(ep(B_RN, B_PUBLIC, 443), ep(A_RN, client, 40000), TCP), 2)
        assert back.packet == bare(handle, 443, client, 40000)  # handle as source, shim removed

    def test_no_binding_is_dropped_with_an_event(self):
        z = zone()
        r = z.outbound("vlan20", bare(ip("10.0.1.7"), 40000, ip("198.18.0.9"), 443), EBGP, 0)
        assert not r.forwarded and "No handle binding" in r.reason and z.events == [r.reason]

    def test_binding_is_per_client_and_per_interface(self):
        z = zone()
        handle = z.dns_answer("vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 300, 0)
        assert not z.outbound("vlan20", bare(ip("10.0.1.8"), 1, handle, 443), EBGP, 1).forwarded
        assert not z.outbound("vlan10", bare(HOST, 1, handle, 443), EBGP, 1).forwarded

    def test_sticky_handles(self):
        z = zone()
        first = z.dns_answer("vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 300, 0)
        assert z.dns_answer("vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 300, 5) == first
        assert z.dns_answer("vlan20", ip("10.0.1.8"), (B_RN, B_PUBLIC), 300, 5) != first

    def test_own_rn_and_internet_get_real_addresses(self):
        z = zone()
        assert z.dns_answer("vlan20", ip("10.0.1.7"), (A_RN, ip("10.0.1.99")), 300, 0) == ip(
            "10.0.1.99"
        )
        assert z.dns_answer("vlan20", ip("10.0.1.7"), (0, ip("8.8.8.8")), 300, 0) == ip("8.8.8.8")

    def test_bare_ipv4_to_a_real_address_is_not_xlate8s(self):
        r = zone().outbound("vlan20", bare(ip("10.0.1.7"), 1, ip("10.0.1.99"), 22), EBGP, 0)
        assert not r.forwarded and "non-handle" in r.reason

    def test_binding_lives_for_the_ttl_then_while_used(self):
        z = zone()
        client = ip("10.0.1.7")
        handle = z.dns_answer("vlan20", client, (B_RN, B_PUBLIC), 60, 0)
        z.outbound("vlan20", bare(client, 40000, handle, 443, UDP), EBGP, 50)
        z.expire(200)  # the TTL passed, the UDP entry (300 s) still uses the handle
        assert z.pools["vlan20"].binding(str(ipaddress.IPv4Address(client)), handle) == (
            B_RN,
            B_PUBLIC,
        )
        z.dns_answer(
            "vlan20", ip("10.0.1.8"), (B_RN, ip("198.51.100.21")), 60, 200
        )  # another answer
        assert z.pools["vlan20"].binding(str(ipaddress.IPv4Address(client)), handle) == (
            B_RN,
            B_PUBLIC,
        )
        z.expire(351)  # the entry expired, then the binding
        assert z.pools["vlan20"].binding(str(ipaddress.IPv4Address(client)), handle) is None

    def test_a_flow_holds_only_its_own_interfaces_handle(self):
        z = zone()
        mine = z.dns_answer("vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 60, 0)
        other = z.dns_answer("vlan10", HOST, (B_RN, B_PUBLIC), 60, 0)
        assert mine == other  # each interface has the whole pool
        z.outbound("vlan20", bare(ip("10.0.1.7"), 40000, mine, 443, UDP), EBGP, 10)
        z.expire(61)
        assert z.pools["vlan20"].bound == 1 and z.pools["vlan10"].bound == 0

    def test_a_shorter_later_ttl_does_not_cut_an_earlier_answer(self):
        z = zone()
        z.dns_answer("vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 600, 0)
        z.dns_answer(
            "vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 60, 10
        )  # the client may cache the first
        z.expire(599)
        assert z.pools["vlan20"].bound == 1

    def test_binding_unused_still_lives_for_its_ttl(self):
        z = zone()
        handle = z.dns_answer("vlan20", ip("10.0.1.7"), (B_RN, B_PUBLIC), 600, 0)
        z.expire(599)
        assert z.pools["vlan20"].bound == 1
        z.expire(600)
        assert z.pools["vlan20"].bound == 0 and handle

    def test_composed_with_8_to_8(self):
        z = zone()
        handle = z.dns_answer("vlan10", HOST, (B_RN, B_PUBLIC), 300, 0)
        r = z.outbound("vlan10", bare(HOST, 40000, handle, 443), EBGP, 1)
        assert r.entry.modes == (Mode.FOUR_TO_EIGHT, Mode.EIGHT_TO_EIGHT)
        assert r.packet.src == ep(A_RN, A_PUBLIC, 40000) and r.entry.inside == ep(
            PRIV_A, HOST, 40000
        )


# --- 8-to-4 (5.5) --------------------------------------------------------------------------------------


class TestEightToFour:
    def test_nat_at_an_outside_interface_and_shim_restored(self):
        z = zone()
        r = z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(0, "8.8.8.8", 53)), WAN, 0)
        assert r.packet == bare(WAN_ADDR, 5000, ip("8.8.8.8"), 53, UDP)
        assert r.entry.modes == (Mode.EIGHT_TO_FOUR,) and r.entry.inside.rn == PRIV_A
        back = z.inbound(bare(ip("8.8.8.8"), 53, WAN_ADDR, 5000, UDP), 1)
        assert back.packet == Packet(ep(0, "8.8.8.8", 53), ep(PRIV_A, HOST, 5000), UDP)

    def test_endpoint_independent_mapping_and_filtering(self):
        z = zone()
        first = z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(0, "8.8.8.8", 53)), WAN, 0)
        second = z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(0, "1.1.1.1", 53)), WAN, 0)
        assert first.packet.src == second.packet.src  # one inside endpoint, one outside endpoint
        stranger = z.inbound(bare(ip("9.9.9.9"), 53, WAN_ADDR, 5000, UDP), 1)
        assert stranger.packet == Packet(ep(0, "9.9.9.9", 53), ep(PRIV_A, HOST, 5000), UDP)

    def test_each_outside_interface_uses_its_own_address(self):
        z = zone()
        wan2 = Egress("wan1", outside_address=ip("198.51.100.99"))
        first = z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(0, "8.8.8.8", 53)), WAN, 0)
        second = z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(0, "1.1.1.1", 53)), wan2, 0)
        assert first.packet.src.la == WAN_ADDR and second.packet.src.la == ip("198.51.100.99")

    def test_port_collision_takes_another_port(self):
        z = zone()
        a = z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(0, "8.8.8.8", 53)), WAN, 0)
        b = z.outbound("vlan10", Packet(ep(PRIV_A, "10.0.0.6", 5000), ep(0, "8.8.8.8", 53)), WAN, 0)
        assert a.packet.src.port == 5000 and b.packet.src.port == 1024
        back = z.inbound(bare(ip("8.8.8.8"), 53, WAN_ADDR, 1024, UDP), 1)
        assert back.packet.dst == ep(PRIV_A, "10.0.0.6", 5000)

    def test_low_source_port_is_mapped_into_range(self):
        r = zone().outbound("vlan10", Packet(ep(PRIV_A, HOST, 53), ep(0, "8.8.8.8", 53)), WAN, 0)
        assert r.packet.src.port == 1024

    def test_without_an_outside_interface_the_shim_is_just_removed(self):
        z = zone()
        r = z.outbound(
            "vlan20", Packet(ep(A_RN, "10.0.1.9", 5000), ep(0, "192.0.2.80", 80), TCP), EBGP, 0
        )
        assert r.packet == bare(ip("10.0.1.9"), 5000, ip("192.0.2.80"), 80)
        back = z.inbound(bare(ip("192.0.2.80"), 80, ip("10.0.1.9"), 5000), 1)
        assert back.packet.dst == ep(A_RN, "10.0.1.9", 5000) and back.packet.shim

    def test_layered_nat_zones(self):
        inner = zone()
        outer = XLATE8(64510, [ip("198.51.100.1")])
        hop = inner.outbound(
            "vlan10",
            Packet(ep(PRIV_A, HOST, 5000), ep(0, "8.8.8.8", 53)),
            Egress("dmz", outside_address=ip("100.64.0.1")),
            0,
        )
        assert hop.packet.src.la == ip("100.64.0.1")
        out = outer.outbound(
            "dmz",
            Packet(ep(0, "100.64.0.1", 5000), ep(0, "8.8.8.8", 53)),
            Egress("inet", outside_address=ip("198.51.100.1")),
            0,
        )
        assert out.packet.src == Endpoint(0, ip("198.51.100.1"), 5000)
        assert (
            len(inner.table.entries) == len(outer.table.entries) == 1
        )  # each boundary its own entries


# --- 8-to-8 (5.6, 5.7) -----------------------------------------------------------------------------------


class TestEightToEight:
    def test_private_source_leaving_the_site(self):
        z = zone()
        r = z.outbound(
            "vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(B_RN, B_PUBLIC, 443), TCP), EBGP, 0
        )
        assert r.packet.src == ep(A_RN, A_PUBLIC, 5000) and r.entry.modes == (Mode.EIGHT_TO_EIGHT,)
        back = z.inbound(Packet(ep(B_RN, B_PUBLIC, 443), ep(A_RN, A_PUBLIC, 5000), TCP), 1)
        assert back.packet == Packet(ep(B_RN, B_PUBLIC, 443), ep(PRIV_A, HOST, 5000), TCP)

    def test_filtering_is_endpoint_dependent_for_8_to_8(self):
        z = zone()
        z.outbound("vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(B_RN, B_PUBLIC, 443), TCP), EBGP, 0)
        assert not z.inbound(
            Packet(ep(B_RN, "198.51.100.66", 443), ep(A_RN, A_PUBLIC, 5000), TCP), 1
        ).forwarded

    def test_scoped_to_the_internet_only_through_nat(self):
        z = zone()
        src = ep(SCOPED, "10.0.2.4", 7000)
        r = z.outbound(
            "vlan30",
            Packet(src, ep(B_RN, B_PUBLIC, 443), TCP),
            Egress("wan1", outside_address=A_PUBLIC),
            0,
        )
        assert r.packet.src == ep(A_RN, A_PUBLIC, 7000)
        refused = zone().outbound("vlan30", Packet(src, ep(B_RN, B_PUBLIC, 443), TCP), EBGP, 0)
        assert not refused.forwarded and "only through NAT" in refused.reason

    def test_scoped_within_scoped_space_is_native(self):
        r = zone().outbound(
            "vlan30",
            Packet(ep(SCOPED, "10.0.2.4", 7000), ep(ip("222.1.1.2"), "10.5.5.5", 443), TCP),
            EBGP,
            0,
        )
        assert r.entry is None and r.forwarded

    def test_untranslated_inside_source_never_leaves_an_outside_interface(self):
        z = zone()
        agreed = Egress(
            "wan0",
            outside_address=WAN_ADDR,
            session=Session("x", SessionKind.EBGP8, agreed_rns=frozenset({PRIV_A})),
        )
        r = z.outbound(
            "vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(B_RN, B_PUBLIC, 443), TCP), agreed, 0
        )
        assert not r.forwarded and "Untranslated" in r.reason and "private" in r.reason

    def test_second_own_address_when_the_first_is_full(self, monkeypatch):
        monkeypatch.setattr(xlate8, "PORTS", range(1024, 1026))
        z = XLATE8(A_RN, [A_PUBLIC, ip("192.0.2.11")], SEGMENTS)
        outs = [
            z.outbound(
                "vlan10",
                Packet(ep(PRIV_A, f"10.0.0.{n}", 1024), ep(B_RN, B_PUBLIC, 443), TCP),
                EBGP,
                0,
            ).packet.src
            for n in (1, 2, 3)
        ]
        assert outs == [
            ep(A_RN, A_PUBLIC, 1024),
            ep(A_RN, A_PUBLIC, 1025),
            ep(A_RN, "192.0.2.11", 1024),
        ]
        with pytest.raises(XLATE8Error, match="No free"):
            for n in range(4, 8):
                z.outbound(
                    "vlan10",
                    Packet(ep(PRIV_A, f"10.0.0.{n}", 1024), ep(B_RN, B_PUBLIC, 443), TCP),
                    EBGP,
                    0,
                )

    def test_inter_organisation_connection(self):
        """Section 5.7: two XLATE8s, neither organisation learns the other's private space."""
        a = zone()
        b = XLATE8(B_RN, [B_PUBLIC])
        service = ep(PRIV_B, "10.0.0.7", 443)
        b.publish(TCP, ep(B_RN, B_PUBLIC, 443), service)
        out = a.outbound(
            "vlan10", Packet(ep(PRIV_A, HOST, 40000), ep(B_RN, B_PUBLIC, 443), TCP), EBGP, 0
        )
        assert out.packet == Packet(ep(A_RN, A_PUBLIC, 40000), ep(B_RN, B_PUBLIC, 443), TCP)
        inside_b = b.inbound(out.packet, 0)
        assert inside_b.packet == Packet(ep(A_RN, A_PUBLIC, 40000), service, TCP)
        assert inside_b.entry.modes == (Mode.EIGHT_TO_EIGHT,)
        reply = b.outbound("published", Packet(service, ep(A_RN, A_PUBLIC, 40000), TCP), EBGP, 1)
        assert reply.packet == Packet(ep(B_RN, B_PUBLIC, 443), ep(A_RN, A_PUBLIC, 40000), TCP)
        home = a.inbound(reply.packet, 1)
        assert home.packet == Packet(ep(B_RN, B_PUBLIC, 443), ep(PRIV_A, HOST, 40000), TCP)

    def test_unpublished_inbound_is_dropped(self):
        z = zone()
        r = z.inbound(Packet(ep(B_RN, B_PUBLIC, 1), ep(A_RN, A_PUBLIC, 443), TCP), 0)
        assert not r.forwarded and "No XLATE8 entry" in r.reason
        z.publish(UDP, ep(A_RN, A_PUBLIC, 443), ep(PRIV_A, HOST, 443))
        assert not z.inbound(
            Packet(ep(B_RN, B_PUBLIC, 1), ep(A_RN, A_PUBLIC, 443), TCP), 0
        ).forwarded


# --- 8-over-IPv4 (5.8) -----------------------------------------------------------------------------------


def test_8_over_4_acceptance():
    z = zone()
    agreed = Session("s", SessionKind.IBGP8, agreed_rns=frozenset({PRIV_A}))
    assert z.accept_8over4(B_RN, None)
    assert z.accept_8over4(PRIV_A, agreed)
    assert not z.accept_8over4(PRIV_A, None)  # even our own private RN
    assert not z.accept_8over4(SCOPED, agreed)
    assert z.table.entries == [] and len(z.events) == 2


# --- Timers (5.2) ----------------------------------------------------------------------------------------


class TestTimers:
    def flow(self, z, protocol, now=0.0):
        return z.outbound(
            "vlan10", Packet(ep(PRIV_A, HOST, 5000), ep(B_RN, B_PUBLIC, 443), protocol), EBGP, now
        )

    @pytest.mark.parametrize(("protocol", "life"), [(UDP, 300), (ICMP, 60), (TCP, 240)])
    def test_idle_timers(self, protocol, life):
        z = zone()
        self.flow(z, protocol)
        assert z.expire(life - 1) == 0 and z.expire(life) == 1

    def test_established_tcp(self):
        z = zone()
        self.flow(z, TCP)
        z.inbound(Packet(ep(B_RN, B_PUBLIC, 443), ep(A_RN, A_PUBLIC, 5000), TCP), 10)
        assert z.expire(7449) == 0 and z.expire(7450) == 1

    def test_use_refreshes(self):
        z = zone()
        self.flow(z, UDP)
        self.flow(z, UDP, 200)
        assert z.expire(400) == 0 and len(z.table.entries) == 1

    def test_unknown_protocol_uses_the_udp_timer(self):
        z = zone()
        self.flow(z, 47)
        assert z.expire(299) == 0 and z.expire(300) == 1


# --- The pair (4.3, 5.9) ----------------------------------------------------------------------------------


def test_both_members_translate_identically():
    shared = StateTable()
    even = zone(table=shared)
    odd = zone(member="odd", table=shared)
    out = even.outbound(
        "vlan10", Packet(ep(PRIV_A, "10.0.0.4", 5000), ep(B_RN, B_PUBLIC, 443), TCP), EBGP, 0
    )
    assert out.entry.parity == "even"
    reply = Packet(ep(B_RN, B_PUBLIC, 443), out.packet.src, TCP)
    assert (
        odd.inbound(reply, 1).packet
        == even.inbound(reply, 1).packet
        == Packet(ep(B_RN, B_PUBLIC, 443), ep(PRIV_A, "10.0.0.4", 5000), TCP)
    )
