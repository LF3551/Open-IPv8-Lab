# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.zsdns8 (zoneserver-00 Sections 7 and 13)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import dns8, xlate8
from ipv8lab.route_space_protection import Session, SessionKind
from ipv8lab.xlate8 import XLATE8, Egress, Endpoint, Packet, Segment
from ipv8lab.zsdns8 import DNS8Server

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


RN = 64500
OTHER = 64501
SCOPED = ip("222.1.1.1")
SEGMENT = Segment("Vlan10", ipaddress.IPv4Network("10.10.10.0/24"), RN)
V4 = ("Vlan10", ip("10.10.10.20"))
V8 = ("Vlan10", ip("10.10.10.21"))
WEB = (OTHER, ip("198.51.100.20"))
UPSTREAM = {
    "web.example": ([WEB], 120),
    "google.example": ([(0, ip("8.8.8.8"))], 60),
    "printer.local": ([(RN, ip("10.10.10.50"))], 60),
    "scoped.example": ([(SCOPED, ip("10.0.0.1"))], 60),
    "mixed.example": ([(SCOPED, ip("10.0.0.1")), WEB], 60),
}


def server(**kw) -> DNS8Server:
    x = XLATE8(RN, [ip("192.0.2.10")], [SEGMENT])
    kw.setdefault("upstream", lambda name: UPSTREAM.get(name))
    s = DNS8Server(RN, x, **kw)
    s.mark_ipv8(V8)
    return s


# --- 7.2 answers by client type ----------------------------------------------------------------------


class TestAnswers:
    def test_ipv8_client_gets_a8_and_no_state(self):
        s = server()
        a = s.resolve(V8, "web.example", 0)
        assert a.addresses == (WEB,) and a.ttl == 120 and not a.authoritative
        assert s.xlate.pools["Vlan10"].bound == 0

    def test_ipv4_only_client_gets_a_handle(self):
        s = server()
        a = s.resolve(V4, "web.example", 0)
        ((rn, handle),) = a.addresses
        assert rn == 0 and dns8.is_handle(handle) and s.xlate.pools["Vlan10"].bound == 1
        assert s.resolve(V4, "web.example", 5).addresses == a.addresses  # sticky

    def test_ipv4_only_client_gets_real_addresses_for_its_rn_and_the_internet(self):
        s = server()
        assert s.resolve(V4, "google.example", 0).addresses == ((0, ip("8.8.8.8")),)
        assert s.resolve(V4, "printer.local", 0).addresses == ((0, ip("10.10.10.50")),)
        assert s.xlate.pools["Vlan10"].bound == 0

    def test_own_name_returns_own_address(self):
        s = server()
        s.register("alice.example.", (RN, ip("10.10.10.20")), V4)
        s.register("bob.example", (RN, ip("10.10.10.21")), V8)
        assert s.resolve(V4, "Alice.Example", 0).addresses == ((0, ip("10.10.10.20")),)
        assert s.resolve(V8, "bob.example", 0).addresses == ((RN, ip("10.10.10.21")),)
        other = s.resolve(V8, "alice.example", 0)
        assert (
            other.addresses == ((RN, ip("10.10.10.20")),)
            and other.authoritative
            and other.ttl == 300
        )

    def test_own_name_in_another_rn_is_not_a_handle(self):
        s = server()
        s.register("alice.example", (OTHER, ip("10.10.10.20")), V4)
        assert s.resolve(V4, "alice.example", 0).addresses == ((0, ip("10.10.10.20")),)
        assert s.xlate.pools["Vlan10"].bound == 0

    def test_scoped_without_an_agreed_session(self):
        s = server()
        with pytest.raises(dns8.DNS8Error, match="no handle is minted"):
            s.resolve(V4, "scoped.example", 0)
        assert s.xlate.pools["Vlan10"].bound == 0
        assert s.resolve(V8, "mixed.example", 0).addresses == (WEB,)  # the reachable part only
        agreed = server(agreed_scoped=frozenset({SCOPED}))
        assert agreed.resolve(V8, "scoped.example", 0).addresses == ((SCOPED, ip("10.0.0.1")),)

    def test_unknown_name(self):
        with pytest.raises(dns8.DNS8Error, match="No such name"):
            server().resolve(V8, "nowhere.example", 0)

    def test_withdrawn_addresses_are_not_answered(self):
        s = server()
        s.availability.track(WEB, 0)
        with pytest.raises(dns8.DNS8Error):
            s.resolve(V8, "web.example", 300)  # five minutes without a success


# --- 7.3 strict mode -----------------------------------------------------------------------------------


class TestStrict:
    def test_only_answered_destinations(self):
        s = server()
        s.resolve(V8, "web.example", 0)
        assert s.check_strict(V8, WEB, 10)
        assert not s.check_strict(V8, (OTHER, ip("198.51.100.21")), 10)
        assert not s.check_strict(V4, WEB, 10)  # answered to another client
        assert len(s.events) == 2 and "dropped" in s.events[0]

    def test_ttl_then_while_in_use(self):
        in_use = set()
        s = server(conntrack_in_use=lambda: in_use)
        s.resolve(V8, "web.example", 0)
        assert s.authorised(V8, WEB, 119) and not s.authorised(V8, WEB, 120)
        in_use.add((V8, WEB))
        assert s.authorised(V8, WEB, 500)
        in_use.clear()
        assert s.expire(500) == 1 and not s.authorised(V8, WEB, 500)

    def test_a_later_shorter_answer_does_not_cut_an_earlier_one(self):
        s = server()
        s.resolve(V8, "web.example", 0)
        UPSTREAM["web.example"] = ([WEB], 10)
        try:
            s.resolve(V8, "web.example", 50)
        finally:
            UPSTREAM["web.example"] = ([WEB], 120)
        assert s.authorised(V8, WEB, 100)

    def test_handle_held_by_an_xlate8_entry(self):
        s = server()
        ((_, handle),) = s.resolve(V4, "web.example", 0).addresses
        s.xlate.outbound(
            "Vlan10",
            Packet(Endpoint(0, V4[1], 40000), Endpoint(0, handle, 443), xlate8.UDP, shim=False),
            Egress("ebgp", session=Session("isp", SessionKind.EBGP8)),
            100,
        )
        assert s.authorised(V4, (0, handle), 200)  # past the TTL, the entry uses it
        assert not s.authorised(V4, (0, handle), 500)  # the entry expired at 400

    def test_8_to_4_entry_keeps_the_destination(self):
        s = server()
        s.resolve(V8, "google.example", 0)
        s.xlate.outbound(
            "Vlan10",
            Packet(Endpoint(RN, V8[1], 5000), Endpoint(0, ip("8.8.8.8"), 53), xlate8.UDP),
            Egress("wan0", outside_address=ip("203.0.113.1")),
            30,
        )
        assert s.authorised(V8, (0, ip("8.8.8.8")), 100)

    def test_an_entry_holds_only_its_own_clients_authorisation(self):
        s = server()
        other_host = ("Vlan10", ip("10.10.10.22"))
        same_la_elsewhere = ("Vlan20", V8[1])
        for client in (V8, other_host, same_la_elsewhere):
            s.mark_ipv8(client)
            s.resolve(client, "google.example", 0)
        s.xlate.outbound(
            "Vlan10",
            Packet(Endpoint(RN, V8[1], 5000), Endpoint(0, ip("8.8.8.8"), 53), xlate8.UDP),
            Egress("wan0", outside_address=ip("203.0.113.1")),
            30,
        )
        assert s.authorised(V8, (0, ip("8.8.8.8")), 100)  # past the TTL, its entry holds it
        assert not s.authorised(other_host, (0, ip("8.8.8.8")), 100)
        assert not s.authorised(same_la_elsewhere, (0, ip("8.8.8.8")), 100)


# --- 7.4 publication ------------------------------------------------------------------------------------


class TestPublication:
    def test_zone(self):
        s = server(
            zone_servers=["zs-lon.example.net.", "zs-nyc.example.net."],
            anycast_address=ip("192.0.2.1"),
            signed=True,
        )
        s.register("alice.example", (RN, ip("10.10.10.20")), V4)
        assert s.publication() == [
            "64500.asn.arpa. 3600 IN ZS 10 anycast.64500.asn.arpa.",
            "64500.asn.arpa. 3600 IN ZS 20 zs-lon.example.net.",
            "64500.asn.arpa. 3600 IN ZS 20 zs-nyc.example.net.",
            "anycast.64500.asn.arpa. 3600 IN A 192.0.2.1",
            "alice.example. 300 IN A8 64500-10.10.10.20",
        ]
        assert s.events == []

    def test_openipv8_hierarchy_without_anycast(self):
        s = server(zone_servers=["zs.example.net."], hierarchy=dns8.OPENIPV8, signed=True)
        assert s.publication(ttl=60) == ["64500.asn.openipv8.org. 60 IN ZS 20 zs.example.net."]

    def test_unsigned_zone_warns(self):
        s = server()
        assert s.publication() == []
        assert "published unsigned" in s.events[0]


# --- 13 telemetry -------------------------------------------------------------------------------------------


def test_pool_alarm_above_90_percent():
    x = XLATE8(RN, [ip("192.0.2.10")], [SEGMENT])
    x.pools["Vlan10"] = dns8.HandlePool(
        "Vlan10", size=10, in_use=lambda: x.table.handles_in_use("Vlan10")
    )
    s = DNS8Server(RN, x, upstream=lambda name: ([(OTHER, ip(name))], 60))
    for n in range(9):
        s.resolve(V4, f"198.51.100.{n}", 0)
    assert s.pool_use() == {"Vlan10": 0.9} and s.events == []
    s.resolve(V4, "198.51.100.9", 0)
    assert s.pool_use() == {"Vlan10": 1.0} and s.events == ["ALARM handle pool of Vlan10 at 100%"]


# --- SHOULDs: DNSSEC, the operator's DNS, priming Route8, handle caps and misuse ---------------


class TestDNSSEC:
    def test_unsigned_answer_for_a_signed_zone_is_refused(self):
        s = server(signed_zones=frozenset({"example."}))
        with pytest.raises(dns8.DNS8Error, match="known to be signed"):
            s.resolve(V8, "web.example", 0)
        assert "Refused an unvalidated answer" in s.events[-1]

    def test_validated_answers_pass(self):
        s = server(signed_zones=frozenset({"example"}), upstream=lambda n: ([WEB], 60, True))
        assert s.resolve(V8, "web.example", 0).addresses == (WEB,)

    def test_other_zones_are_not_affected(self):
        assert server(signed_zones=frozenset({"ample"})).resolve(
            V8, "web.example", 0
        )  # a label boundary
        s = server(signed_zones=frozenset({"other.net"}))
        assert s.resolve(V8, "web.example", 0).addresses == (WEB,)
        assert server(signed_zones=frozenset({"example"})).resolve(V8, "printer.local", 0)

    def test_require_dnssec(self):
        s = server(require_dnssec=True)
        with pytest.raises(dns8.DNS8Error):
            s.resolve(V8, "printer.local", 0)
        s.register("alice.example", (RN, ip("10.10.10.20")), V4)
        assert s.resolve(V8, "alice.example", 0)  # authoritative data is ours


class TestOperatorDNS:
    def test_private_and_scoped_only_from_the_operators_dns(self):
        s = server(upstream_is_operator=False, agreed_scoped=frozenset({SCOPED}))
        assert s.resolve(V8, "mixed.example", 0).addresses == (WEB,)
        assert "not from the operator's DNS" in s.events[-1]
        with pytest.raises(dns8.DNS8Error):
            s.resolve(V8, "scoped.example", 0)
        trusted = server(agreed_scoped=frozenset({SCOPED}))
        assert trusted.resolve(V8, "scoped.example", 0).addresses == ((SCOPED, ip("10.0.0.1")),)


class TestPrime:
    def test_route_installed_when_the_answer_goes_out(self):
        primed = []
        s = server(prime=lambda rn, now: primed.append((rn, now)))
        s.resolve(V8, "web.example", 5)
        s.resolve(V8, "google.example", 6)  # RN 0: plain IPv4, nothing to prime
        s.resolve(V8, "printer.local", 7)  # our own RN
        assert primed == [(OTHER, 5)]

    def test_with_route8(self):
        from ipv8lab.route8 import NextHop, Route8

        asked = []
        r8 = Route8(
            resolver=lambda rn: asked.append(rn) or ([NextHop(None, ip("198.51.100.7"))], 300)
        )
        s = server(prime=r8.prime)
        s.resolve(V4, "web.example", 0)
        assert asked == [OTHER] and r8.lookup(OTHER, ip("198.51.100.20"), 1).protocol == "dns"
        s.resolve(V4, "web.example", 2)
        assert asked == [OTHER]  # the route is there: no second resolution


class TestHandles:
    def test_cap_per_client_is_logged(self):
        s = server(handle_cap=2, upstream=lambda name: ([(OTHER, ip(name))], 60))
        s.resolve(V4, "198.51.100.1", 0)
        s.resolve(V4, "198.51.100.2", 0)
        with pytest.raises(dns8.DNS8Error, match="the cap"):
            s.resolve(V4, "198.51.100.3", 0)
        assert "the cap" in s.events[-1]
        s.resolve(("Vlan10", ip("10.10.10.30")), "198.51.100.3", 0)  # per client

    def test_clients_that_never_use_their_handles(self):
        s = server(upstream=lambda name: ([(OTHER, ip(name))], 600))
        for n in range(3):
            s.resolve(V4, f"198.51.100.{n}", 0)
            s.resolve(("Vlan10", ip("10.10.10.30")), f"198.51.100.{n}", 0)
        (_, used), *_ = s.resolve(("Vlan10", ip("10.10.10.30")), "198.51.100.0", 0).addresses
        s.xlate.outbound(
            "Vlan10",
            Packet(
                Endpoint(0, ip("10.10.10.30"), 1), Endpoint(0, used, 443), xlate8.TCP, shim=False
            ),
            Egress("ebgp", session=Session("isp", SessionKind.EBGP8)),
            1,
        )
        assert s.handle_misuse(59) == []  # not a minute yet
        assert s.handle_misuse(60) == ["Vlan10 10.10.10.20"]
        assert "may use 198.18.0.0/15 itself" in s.events[-1]
        assert s.handle_misuse(60, at_least=4) == []
