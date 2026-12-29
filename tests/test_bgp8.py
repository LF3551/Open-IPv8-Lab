# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.bgp8 (routing-protocols-00 Part I)."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.contrib import bgp as scapy_bgp

from ipv8lab import bgp8, locator
from ipv8lab.bgp8 import (
    ROA,
    Auth,
    BGP8Error,
    Form,
    Peer,
    Prefix8,
    Speaker,
    Validity,
)
from ipv8lab.route_space_protection import Session, SessionKind

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


def net(text: str) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(text)


RN = 1115169
P = Prefix8(RN, net("10.10.8.0/24"))
PRIVATE = locator.parse_rn("127.1.1.1")
SCOPED = locator.parse_rn("222.1.1.1")
RC = locator.parse_rn("201.0.251.244")
RINE = locator.parse_rn("200.1.1.1")
IBGP = Peer(Session("rr1", SessionKind.IBGP8))
EBGP = Peer(Session("isp", SessionKind.EBGP8))


# --- Native NLRI8 (3.2.2) --------------------------------------------------------------------------------


class TestNLRI8:
    def test_encoding(self):
        assert bgp8.nlri8_encode(P) == bytes([56]) + bytes.fromhex("001104210a0a08")
        assert bgp8.nlri8_encode(Prefix8(RN, net("0.0.0.0/0"))) == bytes([32]) + bytes.fromhex(
            "00110421"
        )
        assert bgp8.nlri8_encode(Prefix8(RN, net("10.10.8.7/32"))) == bytes([64]) + bytes.fromhex(
            "001104210a0a0807"
        )

    def test_round_trip(self):
        many = [
            P,
            Prefix8(64500, net("192.0.2.0/25")),
            Prefix8(0, net("0.0.0.0/0")),
            Prefix8(RN, net("10.1.2.3/32")),
        ]
        assert bgp8.nlri8_decode(b"".join(bgp8.nlri8_encode(p) for p in many)) == many

    @pytest.mark.parametrize(
        ("data", "match"),
        [
            (bytes([31]) + bytes(4), "below 32"),
            (bytes([65]) + bytes(9), "above 64"),
            (bytes([56]) + bytes(3), "Truncated"),
            (bytes([56]) + bytes.fromhex("001104210a0a09"), None),  # .9 fits a /24's third octet
            (bytes([36]) + bytes.fromhex("0011042101"), "beyond"),  # 1.0.0.0 is not a /4
        ],
    )
    def test_malformed(self, data, match):
        if match is None:
            assert bgp8.nlri8_decode(data)[0].la == net("10.10.9.0/24")
            return
        with pytest.raises(BGP8Error, match=match):
            bgp8.nlri8_decode(data)

    def test_mp_reach_nlri(self):
        attr = bgp8.mp_reach_nlri8(ip("192.0.2.1"), [P])
        assert bgp8.parse_mp_reach_nlri8(attr) == (ip("192.0.2.1"), [P])
        parsed = scapy_bgp.BGPPathAttr(attr)  # independent check of the attribute header
        assert parsed.type_code == 14 and parsed.attr_len == len(attr) - 3
        assert (
            parsed.attribute.afi == 8888
            and parsed.attribute.safi == 1
            and parsed.attribute.nh_addr_len == 4
        )

    def test_extended_length(self):
        many = [Prefix8(RN, net(f"10.{i}.0.0/16")) for i in range(60)]
        attr = bgp8.mp_reach_nlri8(1, many)
        assert attr[0] & 0x10 and bgp8.parse_mp_reach_nlri8(attr)[1] == many

    @pytest.mark.parametrize(
        ("attr", "match"),
        [
            (b"\x80\x0e", "Truncated"),
            (b"\x80\x0e\x05\x00", "Truncated"),
            (bytes([0x80, 15, 0]), "not MP_REACH"),
            (bytes([0x80, 14, 5]) + bytes.fromhex("00010104c0"), "not IPv8"),
            (bytes([0x80, 14, 9]) + bytes.fromhex("22b80110") + bytes(5), "4-octet"),
        ],
    )
    def test_bad_attributes(self, attr, match):
        with pytest.raises(BGP8Error, match=match):
            bgp8.parse_mp_reach_nlri8(attr)


# --- VPNv4 (3.2.1) --------------------------------------------------------------------------------------


class TestVPNv4:
    def test_layout(self):
        raw = bgp8.vpnv4_encode(P, 16)
        # length 24+64+24 bits, label 16 with bottom of stack, RD type 2 <RN>:65535, 10.10.8
        assert raw.hex() == "70" + "000101" + "000200110421ffff" + "0a0a08"
        assert bgp8.vpnv4_decode(raw) == (P, 16)

    def test_round_trip_and_host_routes(self):
        for p in (
            Prefix8(64500, net("192.0.2.128/25")),
            Prefix8(RN, net("10.0.0.1/32")),
            Prefix8(RN, net("0.0.0.0/0")),
        ):
            assert bgp8.vpnv4_decode(bgp8.vpnv4_encode(p, 2**20 - 1)) == (p, 2**20 - 1)

    def test_route_target(self):
        assert bgp8.route_target(RN).hex() == "020200110421ffff"

    def test_errors(self):
        with pytest.raises(BGP8Error, match="20 bits"):
            bgp8.vpnv4_encode(P, 2**20)
        with pytest.raises(BGP8Error, match="out of range"):
            bgp8.vpnv4_decode(bytes([87]) + bytes(11))
        with pytest.raises(BGP8Error, match="out of range"):
            bgp8.vpnv4_decode(bytes([121]) + bytes(16))
        with pytest.raises(BGP8Error, match="Truncated"):
            bgp8.vpnv4_decode(bgp8.vpnv4_encode(P, 16)[:-1])


# --- Community-encoded form (3.2.3) ---------------------------------------------------------------------


class TestCommunity:
    def test_attribute_checked_by_scapy(self):
        attr = bgp8.large_community_attribute(RN)
        parsed = scapy_bgp.BGPPathAttr(attr)
        segment = parsed.attribute.segments[0]
        assert (
            segment.global_administrator,
            segment.local_data_part1,
            segment.local_data_part2,
        ) == (4288888888, 8, RN)
        assert parsed.type_flags == 0xC0  # optional, transitive

    def test_rn_from_communities(self):
        other = (65000).to_bytes(4, "big") + (1).to_bytes(4, "big") + (2).to_bytes(4, "big")
        not_eight = (
            (4288888888).to_bytes(4, "big") + (9).to_bytes(4, "big") + (5).to_bytes(4, "big")
        )
        assert (
            bgp8.rn_from_large_communities(
                other + not_eight + bgp8.large_community_attribute(RN)[3:]
            )
            == RN
        )
        assert bgp8.rn_from_large_communities(other) is None
        with pytest.raises(BGP8Error, match="12 octets"):
            bgp8.rn_from_large_communities(bytes(13))


# --- Sessions and forms (3.2.5, 3.8) --------------------------------------------------------------------


class TestSessions:
    def test_format_selection(self):
        assert bgp8.select_form(Peer(IBGP.session, negotiated_ipv8_afi=True)) is Form.NATIVE
        assert bgp8.select_form(IBGP) is Form.VPNV4
        assert (
            bgp8.select_form(Peer(IBGP.session, carries_vpnv4=False, community_form=True))
            is Form.COMMUNITY
        )
        assert (
            bgp8.select_form(Peer(IBGP.session, carries_vpnv4=False)) is None
        )  # off until configured

    def test_security(self):
        assert bgp8.session_problems(IBGP) == [] and bgp8.session_warnings(IBGP) == []
        md5 = Peer(IBGP.session, auth=Auth.TCP_MD5)
        assert bgp8.session_problems(md5) == [] and "legacy" in bgp8.session_warnings(md5)[0]
        assert "TCP-AO" in bgp8.session_problems(Peer(IBGP.session, auth=Auth.NONE))[0]


# --- Receive (3.2.3, 3.2.4, 3.2.6, 3.5, 3.6) ---------------------------------------------------------------


class TestReceive:
    def test_plain_bgp4_is_rn_0(self):
        s = Speaker(64500)
        r = s.receive(EBGP, net("8.8.8.0/24"), 1, 15169)
        assert (
            r.prefix == Prefix8(0, net("8.8.8.0/24"))
            and net("8.8.8.0/24") in s.ipv4_table
            and not s.route8_table
        )

    def test_community_form_never_into_the_ipv4_table(self):
        s = Speaker(64500)
        r = s.receive(IBGP, net("10.10.8.0/24"), 1, 64500, community_rn=RN)
        assert r.prefix == P and P in s.route8_table and not s.ipv4_table

    def test_community_on_ebgp_is_not_used_to_route(self):
        s = Speaker(64500)
        r = s.receive(EBGP, net("10.10.8.0/24"), 1, 64501, community_rn=RN)
        assert r is not None and not r.use_for_routing and not s.route8_table and not s.ipv4_table
        assert "not used to route" in s.log[0]
        bilateral = Peer(EBGP.session, keep_community_on_ebgp=True)
        assert s.receive(bilateral, net("10.10.8.0/24"), 1, 64501, community_rn=RN).use_for_routing

    def test_route_spaces(self):
        s = Speaker(64500)
        assert s.receive(EBGP, Prefix8(PRIVATE, net("10.0.0.0/8")), 1, 64501) is None
        assert s.receive(IBGP, Prefix8(PRIVATE, net("10.0.0.0/8")), 1, 64500) is not None
        assert s.receive(IBGP, Prefix8(SCOPED, net("10.0.0.0/8")), 1, 64500) is None
        agreed = Peer(Session("b2b", SessionKind.EBGP8, agreed_rns=frozenset({SCOPED, RC})))
        assert s.receive(agreed, Prefix8(SCOPED, net("10.0.0.0/8")), 1, 64501) is not None
        assert s.receive(EBGP, Prefix8(RINE, net("10.0.0.0/8")), 1, 64501) is None
        assert (
            s.receive(EBGP, Prefix8(locator.parse_rn("224.0.0.1"), net("10.0.0.0/8")), 1, 64501)
            is None
        )
        assert s.receive(EBGP, Prefix8(RC, net("10.0.0.0/8")), 1, 64501) is None
        assert s.receive(agreed, Prefix8(RC, net("10.0.0.0/8")), 1, 64501) is not None
        assert len([line for line in s.log if line.startswith("Rejected")]) == 5

    def test_rov_marks_by_default(self):
        roas = [ROA(Prefix8(RN, net("10.10.0.0/16")), 24, 64500)]
        s = Speaker(64500, roas=roas)
        assert s.receive(EBGP, P, 1, 64500).validity is Validity.VALID
        assert s.receive(EBGP, P, 1, 64666).validity is Validity.INVALID  # still used
        assert P in s.route8_table
        assert (
            s.receive(EBGP, Prefix8(RN, net("10.20.0.0/24")), 1, 1).validity is Validity.NOT_FOUND
        )

    def test_strict_rov_drops_invalid_only(self):
        roas = [ROA(Prefix8(RN, net("10.10.0.0/16")), 24, 64500)]
        s = Speaker(64500, roas=roas, strict_rov=True)
        assert s.receive(EBGP, P, 1, 64666) is None and "RPKI invalid" in s.log[0]
        assert (
            s.receive(EBGP, Prefix8(RN, net("10.20.0.0/24")), 1, 1) is not None
        )  # not-found passes

    def test_rine_peers_always_reject_mismatches(self):
        rine = Peer(Session("rine-ix", SessionKind.EBGP8, rine_peer=True))
        s = Speaker(64500, roas=[ROA(Prefix8(RINE, net("10.0.0.0/8")), 8, 64501)])
        assert s.receive(rine, Prefix8(RINE, net("10.0.0.0/8")), 1, 64666) is None
        assert s.receive(rine, Prefix8(RINE, net("10.0.0.0/8")), 1, 64501) is not None


class TestOriginValidation:
    def test_rfc6811(self):
        roas = [
            ROA(Prefix8(RN, net("10.10.0.0/16")), 20, 64500),
            ROA(Prefix8(RN, net("10.10.0.0/16")), 24, 64501),
        ]
        assert bgp8.validate_origin(Prefix8(RN, net("10.10.0.0/20")), 64500, roas) is Validity.VALID
        assert (
            bgp8.validate_origin(Prefix8(RN, net("10.10.8.0/24")), 64500, roas) is Validity.INVALID
        )  # too long
        assert bgp8.validate_origin(Prefix8(RN, net("10.10.8.0/24")), 64501, roas) is Validity.VALID
        assert (
            bgp8.validate_origin(Prefix8(64500, net("10.10.8.0/24")), 64501, roas)
            is Validity.NOT_FOUND
        )  # RN whole
        assert (
            bgp8.validate_origin(Prefix8(RN, net("10.0.0.0/8")), 64500, roas) is Validity.NOT_FOUND
        )  # not covered

    def test_as0_roa_never_validates(self):
        assert bgp8.validate_origin(P, 0, [ROA(P, 24, 0)]) is Validity.INVALID

    def test_anycast_announcement(self):
        assert bgp8.anycast_announcement_ok(net("192.0.2.0/24"), 24)
        assert bgp8.anycast_announcement_ok(net("192.0.0.0/22"), 24)
        assert not bgp8.anycast_announcement_ok(net("192.0.2.0/25"), 25)
        assert not bgp8.anycast_announcement_ok(
            net("192.0.2.0/24"), 32
        )  # a more specific would validate


# --- Advertise (3.2, 3.3, 3.5) -----------------------------------------------------------------------------


def route(prefix: Prefix8) -> bgp8.Route:
    return bgp8.Route(prefix, ip("192.0.2.1"), 64500)


class TestAdvertise:
    def test_forms(self):
        s = Speaker(64500)
        form, data = s.advertise(route(P), Peer(IBGP.session, negotiated_ipv8_afi=True))
        assert form is Form.NATIVE and bgp8.parse_mp_reach_nlri8(data) == (ip("192.0.2.1"), [P])
        form, data = s.advertise(route(P), IBGP)
        assert form is Form.VPNV4 and bgp8.vpnv4_decode(data)[0] == P
        community = Peer(IBGP.session, carries_vpnv4=False, community_form=True)
        form, data = s.advertise(route(P), community)
        assert form is Form.COMMUNITY and data[:4] == bytes([24, 10, 10, 8])
        assert bgp8.rn_from_large_communities(data[4 + 3 :]) == RN
        assert s.advertise(route(P), Peer(IBGP.session, carries_vpnv4=False)) is None

    def test_community_stripped_on_ebgp_by_default(self):
        s = Speaker(64500)
        ebgp = Peer(EBGP.session, carries_vpnv4=False, community_form=True)
        assert s.advertise(route(P), ebgp) == (Form.COMMUNITY, bytes([24, 10, 10, 8]))
        keep = Peer(
            EBGP.session, carries_vpnv4=False, community_form=True, keep_community_on_ebgp=True
        )
        assert len(s.advertise(route(P), keep)[1]) == 4 + 15

    def test_community_form_carries_public_rns_only(self):
        s = Speaker(64500)
        community = Peer(IBGP.session, carries_vpnv4=False, community_form=True)
        assert s.advertise(route(Prefix8(PRIVATE, net("10.0.0.0/8"))), community) is None
        assert s.advertise(route(Prefix8(PRIVATE, net("10.0.0.0/8"))), IBGP) is not None

    def test_private_never_inter_as(self):
        s = Speaker(64500)
        assert s.advertise(route(Prefix8(PRIVATE, net("10.0.0.0/8"))), EBGP) is None
        assert (
            s.advertise(route(Prefix8(PRIVATE, net("10.0.0.0/8"))), EBGP, learned_on=IBGP.session)
            is None
        )

    def test_scoped_never_readvertised_elsewhere(self):
        s = Speaker(64500)
        agreed = Session("b2b", SessionKind.EBGP8, agreed_rns=frozenset({SCOPED}))
        r = route(Prefix8(SCOPED, net("10.0.0.0/8")))
        assert s.advertise(r, IBGP, learned_on=agreed) is None
        assert s.advertise(r, Peer(agreed), learned_on=agreed) is not None

    def test_community_overlaps(self):
        s = Speaker(64500)
        routes = [
            route(Prefix8(RN, net("10.0.0.0/8"))),
            route(Prefix8(64500, net("10.0.0.0/8"))),
            route(P),
        ]
        assert s.community_overlaps(IBGP, routes) == ["10.0.0.0/8 in RNs 1115169 and 64500"]
        assert s.community_overlaps(Peer(IBGP.session, add_path=True), routes) == []


# --- 8-over-4 per hop (3.7.3) --------------------------------------------------------------------------


def test_per_hop_8over4():
    """The example of Section 3.7.3: R1 reaches 1100-20.30.40.50 through anycast 192.0.2.1."""
    outer = bgp8.per_hop_8over4(
        ip("198.51.100.1"), 1100, own_as_next_hop=None, anycast=ip("192.0.2.1")
    )
    assert (outer.source, outer.destination, outer.protocol) == (
        ip("198.51.100.1"),
        ip("192.0.2.1"),
        253,
    )
    inside = bgp8.per_hop_8over4(
        ip("198.51.100.1"), 1100, own_as_next_hop=ip("10.0.0.9"), anycast=ip("192.0.2.1")
    )
    assert inside.destination == ip("10.0.0.9")
    with pytest.raises(BGP8Error, match="No anycast"):
        bgp8.per_hop_8over4(1, 1100, own_as_next_hop=None, anycast=None)


def test_prefix_text():
    assert str(P) == "1115169-10.10.8.0/24"
