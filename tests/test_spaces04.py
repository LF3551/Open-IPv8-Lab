# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Address usage, validation, security and multicast under draft-thain-ipv8-04."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from ipv8lab import draft
from ipv8lab.addr_usage import (
    ADDRESS_USAGE_TABLE,
    ADDRESS_USAGE_TABLE_04,
    ExternalRouting,
    classify_address,
    usage_summary,
    usage_table,
)
from ipv8lab.address import IPv8Address
from ipv8lab.cli.main import app
from ipv8lab.multicast import (
    MulticastType,
    analyze_multicast,
    classify_multicast,
    is_deprecated_protocol,
    multicast_group_name,
)
from ipv8lab.packet import IPv8Packet
from ipv8lab.security import IngressFilter, check_bgp8_prefix_length
from ipv8lab.validation import RoutingScope, check_asn_reservation, check_egress, validate_prefix

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly

runner = CliRunner()


def A(text: str) -> IPv8Address:
    return IPv8Address.parse(text)


@pytest.fixture
def d04():
    with draft.use("04"):
        yield


# --- addr_usage ---------------------------------------------------------------------

USAGE_04 = [
    ("0-8.8.8.8", "0-n.n.n.n", ExternalRouting.IPV4_ONLY),
    ("64500-10.0.0.1", "<RIR ASN>-n.n.n.n", ExternalRouting.GLOBAL),
    ("16777215-10.0.0.1", "<RIR ASN>-n.n.n.n", ExternalRouting.GLOBAL),
    ("127.1.2.3-10.0.0.1", "127.r.r.r-n.n.n.n", ExternalRouting.NEVER),
    (
        "127.127.0.0-10.0.0.1",
        "127.r.r.r-n.n.n.n",
        ExternalRouting.NEVER,
    ),  # -02 interop prefix is gone
    ("200.5.3.7-10.0.0.1", "200.r.r.r-n.n.n.n", ExternalRouting.PEERING),
    ("201.0.0.1-10.0.0.1", "201.r.r.r-n.n.n.n", ExternalRouting.PRIVATE),
    ("222.0.0.1-10.0.0.1", "222.r.r.r-n.n.n.n", ExternalRouting.PRIVATE),
    ("223.0.0.1-1.1.1.1", "223.r.r.r-n.n.n.n", ExternalRouting.GLOBAL),
    ("1.0.0.0-1.1.1.1", "<reserved pool>-n.n.n.n", ExternalRouting.GLOBAL),
    ("100.0.0.1-1.1.1.1", "<reserved pool>-n.n.n.n", ExternalRouting.GLOBAL),  # -02 RINE block
    ("225.0.0.1-1.1.1.1", "<reserved pool>-n.n.n.n", ExternalRouting.GLOBAL),
    ("224.0.0.1-1.1.1.1", "224.r.r.r-n.n.n.n", ExternalRouting.NEVER),
    ("255.255.255.255-0.0.0.0", "255.255.255.255-n.n.n.n", ExternalRouting.NEVER),
    ("255.255.0.1-1.1.1.1", "255.r.r.r-n.n.n.n", ExternalRouting.NEVER),
    ("64500-255.255.255.255", "<RN>-255.255.255.255", ExternalRouting.NEVER),
    ("0-255.255.255.255", "<RN>-255.255.255.255", ExternalRouting.NEVER),
]


class TestUsage04:
    @pytest.mark.parametrize(("text", "pattern", "routing"), USAGE_04)
    def test_classify(self, d04, text, pattern, routing):
        entry = classify_address(A(text))
        assert (entry.prefix_pattern, entry.external_routing) == (pattern, routing)

    def test_every_row_is_reachable(self, d04):
        reached = {classify_address(A(t)).prefix_pattern for t, _, _ in USAGE_04}
        assert reached == {e.prefix_pattern for e in ADDRESS_USAGE_TABLE_04}

    def test_table_follows_the_revision(self):
        assert usage_table() is ADDRESS_USAGE_TABLE
        with draft.use("04"):
            assert usage_table() is ADDRESS_USAGE_TABLE_04

    def test_summary_prints_the_locator(self, d04):
        assert usage_summary(A("64500.10.0.0.1"))["address"] == "64500-10.0.0.1"

    def test_02_unchanged(self):
        assert classify_address(A("100.0.0.1.10.0.0.1")).prefix_pattern == "100.x.x.x.n.n.n.n"
        assert usage_summary(A("64500.10.0.0.1"))["address"] == "0.0.251.244.10.0.0.1"

    def test_cli(self):
        table = runner.invoke(app, ["--draft", "04", "usage", "table", "--json"])
        assert len(json.loads(table.output)) == len(ADDRESS_USAGE_TABLE_04)
        result = runner.invoke(
            app, ["--draft", "04", "usage", "classify", "200.5.3.7-10.0.0.1", "--json"]
        )
        assert json.loads(result.output)["external_routing"] == "peering"
        assert len(json.loads(runner.invoke(app, ["usage", "table", "--json"]).output)) == len(
            ADDRESS_USAGE_TABLE
        )


# --- validation ---------------------------------------------------------------------

SCOPES_04 = [
    ("0-8.8.8.8", RoutingScope.GLOBAL, True),
    ("64500-10.0.0.1", RoutingScope.GLOBAL, True),
    ("110.0.0.1-1.1.1.1", RoutingScope.GLOBAL, True),
    ("127.1.1.1-10.0.0.1", RoutingScope.INTERNAL, False),
    ("200.5.3.7-1.1.1.1", RoutingScope.PEERING, False),
    ("201.0.0.1-1.1.1.1", RoutingScope.PRIVATE, False),
    ("222.0.0.1-1.1.1.1", RoutingScope.PRIVATE, False),
    ("224.0.0.1-1.1.1.1", RoutingScope.NOT_ROUTABLE, False),
    ("255.255.255.255-1.1.1.1", RoutingScope.NOT_ROUTABLE, False),
    ("64500-255.255.255.255", RoutingScope.LOCAL_ONLY, False),
    ("64500-224.0.0.5", RoutingScope.LOCAL_ONLY, False),
    ("64500-239.255.255.255", RoutingScope.LOCAL_ONLY, False),
    ("64500-240.0.0.1", RoutingScope.GLOBAL, True),
]


class TestValidation04:
    @pytest.mark.parametrize(("text", "scope", "routable"), SCOPES_04)
    def test_scope(self, d04, text, scope, routable):
        v = validate_prefix(A(text))
        assert (v.scope, v.routable_externally) == (scope, routable)

    def test_egress(self, d04):
        assert check_egress(A("64500-203.0.113.1"), A("0-8.8.8.8")) == []
        both = check_egress(A("127.1.1.1-10.0.0.1"), A("0-10.0.0.1"))
        assert len(both) == 2 and all("Section 10.3" in v for v in both)
        assert "Source 127.1.1.1-10.0.0.1 is in the private route space" in both[0]
        assert "Destination 0-10.0.0.1 is an RFC 1918 address in RN 0" in both[1]
        system = check_egress(A("224.0.0.1-1.1.1.1"), A("64500-1.1.1.1"))
        assert system == [
            "Source 224.0.0.1-1.1.1.1: system route space, never routed (Section 4.2)"
        ]
        broadcast = check_egress(A("64500-1.1.1.1"), A("64501-255.255.255.255"))
        assert broadcast == [
            "Destination 64501-255.255.255.255: broadcast MUST NOT be forwarded across any RN boundary (6.4)"
        ]
        assert check_egress(A("64500-10.0.0.1"), A("0-8.8.8.8")) == []  # RFC 1918 LA in a public RN

    @pytest.mark.parametrize(
        ("rn", "expected"),
        [
            (0, "IPv4-Compatible Form"),
            (64500, None),
            (0x00FF_FFFF, None),
            (0x0100_0000, "allocation policy is not defined"),
            (110 << 24, "ARIN sub-RN pool"),
            (127 << 24, "Private internal block"),
            (200 << 24, "RINE peering block"),
            (201 << 24, "Route Connect block"),
            (222 << 24, "Scoped Route Numbers block"),
            (223 << 24, "Experimental block"),
            (224 << 24, "system route space"),
            (0xFFFF_FFFF, "system route space"),
            (65534, None),  # -02 private peering ASN: an ordinary RIR-pool RN under -04
            (65533, None),
        ],
    )
    def test_rn_reservation(self, d04, rn, expected):
        message = check_asn_reservation(rn)
        if expected is None:
            assert message is None
        else:
            assert expected in message

    def test_02_unchanged(self):
        assert validate_prefix(A("100.0.0.1.10.0.0.1")).scope is RoutingScope.PEERING
        assert check_asn_reservation(65534) is not None
        assert any(
            "100.x.x.x" in v for v in check_egress(A("100.0.0.1.10.0.0.1"), A("64500.1.1.1.1"))
        )
        assert any(
            "interior link" in v for v in check_egress(A("64500.1.1.1.1"), A("64500.222.1.1.1"))
        )


# --- security -----------------------------------------------------------------------


def packet(src: str, dst: str) -> IPv8Packet:
    return IPv8Packet(src=A(src), dst=A(dst), payload=b"x")


class TestSecurity04:
    def test_clean_public_traffic(self, d04):
        assert (
            IngressFilter(peer_asn=64501).check(packet("64999-198.51.100.1", "64500-10.0.0.1"))
            == []
        )

    def test_no_per_packet_source_check(self, d04):
        """-04 fights RN spoofing with RPKI origin validation of advertisements (10.2), not per packet."""
        assert IngressFilter(peer_asn=64501).check(packet("64999-1.1.1.1", "64500-1.1.1.1")) == []

    @pytest.mark.parametrize(
        ("src", "dst"),
        [("224.0.0.1-1.1.1.1", "64500-1.1.1.1"), ("64500-1.1.1.1", "255.0.0.1-1.1.1.1")],
    )
    def test_system_rn_dropped_on_any_interface(self, d04, src, dst):
        for external in (True, False):
            (violation,) = IngressFilter(peer_asn=1, is_external=external).check(packet(src, dst))
            assert violation.section == "10.3" and "MUST be dropped" in violation.message

    @pytest.mark.parametrize("rn", ["127.1.1.1", "222.0.0.1"])
    def test_private_and_scoped_not_from_outside(self, d04, rn):
        src_v = IngressFilter(peer_asn=1).check(packet(f"{rn}-1.1.1.1", "64500-1.1.1.1"))
        dst_v = IngressFilter(peer_asn=1).check(packet("64500-1.1.1.1", f"{rn}-1.1.1.1"))
        assert [v.section for v in src_v] == ["4.2"] and "source" in src_v[0].message
        assert [v.section for v in dst_v] == ["4.2"] and "destination" in dst_v[0].message
        assert (
            IngressFilter(peer_asn=1, is_external=False).check(
                packet(f"{rn}-1.1.1.1", f"{rn}-1.1.1.2")
            )
            == []
        )

    def test_broadcast_and_multicast_at_the_boundary(self, d04):
        (b,) = IngressFilter(peer_asn=1).check(packet("64500-1.1.1.1", "64500-255.255.255.255"))
        (m,) = IngressFilter(peer_asn=1).check(packet("64500-1.1.1.1", "64500-224.0.0.5"))
        assert (b.section, m.section) == ("6.4", "10.6")
        inside = IngressFilter(peer_asn=1, is_external=False)
        assert inside.check(packet("64500-1.1.1.1", "64500-224.0.0.5")) == []

    def test_rine_packets_are_not_flagged(self, d04):
        assert (
            IngressFilter(peer_asn=1).check(packet("200.5.3.7-1.1.1.1", "100.0.0.1-1.1.1.1")) == []
        )

    def test_no_minimum_prefix_rule(self, d04):
        assert check_bgp8_prefix_length("0.0.251.240/24") is None

    def test_02_unchanged(self):
        sections = {
            v.section
            for v in IngressFilter(peer_asn=64501).check(
                packet("64999.1.1.1.1", "100.0.0.1.1.1.1.1")
            )
        }
        assert {"18.1", "18.3"} <= sections
        assert check_bgp8_prefix_length("0.0.251.240/24") is not None


# --- multicast ----------------------------------------------------------------------


class TestMulticast04:
    @pytest.mark.parametrize(
        ("text", "kind"),
        [
            ("255.255.0.1-224.0.0.5", MulticastType.SYSTEM_RN),
            ("255.255.255.255-0.0.0.0", MulticastType.SYSTEM_RN),
            ("224.0.0.1-224.0.0.5", MulticastType.SYSTEM_RN),
            ("64500-224.0.0.5", MulticastType.INTRA_ASN),
            ("0-239.1.2.3", MulticastType.INTRA_ASN),
            ("64500-10.0.0.1", MulticastType.NOT_MULTICAST),
        ],
    )
    def test_classify(self, d04, text, kind):
        assert classify_multicast(A(text)) is kind

    def test_group_names_follow_iana(self, d04):
        assert multicast_group_name(A("64500-224.0.0.1")) == "All Systems on this Subnet"
        assert multicast_group_name(A("64500-224.0.0.5")) == "OSPFIGP All Routers"
        assert (
            multicast_group_name(A("64500-224.0.0.10")) is None
        )  # -02 called it IBGP8 peer discovery
        assert multicast_group_name(A("64500-10.0.0.1")) is None

    def test_nothing_is_routable_beyond_the_as(self, d04):
        for text in ("255.255.0.1-224.0.0.5", "64500-224.0.0.5", "64500-10.0.0.1"):
            info = analyze_multicast(A(text))
            assert not info.routable_beyond_as and not info.deprecated
        assert not is_deprecated_protocol(A("255.255.0.3-224.0.0.1"))

    def test_02_unchanged(self):
        assert classify_multicast(A("255.255.0.1.224.0.0.5")) is MulticastType.OSPF8
        assert multicast_group_name(A("0.0.0.0.224.0.0.10")) == "IBGP8 peer discovery"
        assert is_deprecated_protocol(A("255.255.0.3.224.0.0.1"))


class TestIntegrationIngress04:
    def scenario(self):
        from ipv8lab.integration import EndToEndScenario

        s = EndToEndScenario(clock=lambda: 1_000_000.0)
        s.setup_zone()
        return s

    def test_other_public_rn_passes(self, d04):
        """-04 has no per-packet source RN check (Section 10.2 uses RPKI on advertisements)."""
        assert self.scenario().check_ingress(A("99999-10.0.0.1"), A("64496-192.0.2.100")).success

    def test_private_source_from_outside_is_stopped(self, d04):
        r = self.scenario().check_ingress(A("127.1.1.1-10.0.0.1"), A("64496-192.0.2.100"))
        assert not r.success and "route spaces do not blend" in r.detail
