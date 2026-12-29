# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.locator: draft-thain-ipv8-04 locators, RN blocks and route spaces."""

import ipaddress
import random

import pytest

from ipv8lab.address import IPv8Address
from ipv8lab.errors import InvalidAddressError
from ipv8lab.locator import (
    BROADCAST_RN,
    MAX_RN,
    RN_BLOCKS,
    LocatorPrefix,
    RouteSpace,
    drop_on_receipt,
    is_locator,
    is_system_rn,
    leading_octet,
    parse_la,
    parse_locator,
    parse_locator_prefix,
    parse_rn,
    render_la,
    render_locator,
    render_rn,
    rn_block,
    route_space,
)

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly


def rn(dotted: str) -> int:
    return int(ipaddress.IPv4Address(dotted))


def la(dotted: str) -> int:
    return int(ipaddress.IPv4Address(dotted))


# --- Section 3.1: the examples given in the draft ----------------------------------


class TestDraftExamples:
    @pytest.mark.parametrize(
        ("route_number", "local", "expected"),
        [
            (64501, "192.0.2.1", "64501-192.0.2.1"),
            (64502, "10.20.30.40", "64502-10.20.30.40"),
            (64500, "192.0.2.1", "64500-192.0.2.1"),
            (rn("127.10.60.10"), "10.0.0.1", "127.10.60.10-10.0.0.1"),
            (rn("222.0.0.1"), "10.1.1.1", "222.0.0.1-10.1.1.1"),
            (rn("200.5.3.7"), "203.0.113.20", "200.5.3.7-203.0.113.20"),
            (1115169, "10.1.1.10", "1115169-10.1.1.10"),  # Section 7.4
            (0, "203.0.113.7", "0-203.0.113.7"),  # IPv4-Compatible Form, Section 5.3
        ],
    )
    def test_render_and_parse(self, route_number, local, expected):
        assert render_locator(route_number, la(local)) == expected
        assert parse_locator(expected) == (route_number, la(local))

    def test_route_connect_convention_for_as_64500(self):
        # Section 5.4: "AS 64500 is 201.0.251.244"
        route_connect = (201 << 24) | 64500
        assert render_rn(route_connect) == "201.0.251.244"
        assert route_space(route_connect) is RouteSpace.ROUTE_CONNECT


# --- Section 3.1 and 3.5: RN rendering --------------------------------------------


class TestRenderRN:
    def test_leading_zero_octet_is_decimal(self):
        assert render_rn(0) == "0"
        assert render_rn(1) == "1"
        assert render_rn(0x00FF_FFFF) == "16777215"

    def test_non_zero_leading_octet_is_dotted(self):
        assert render_rn(0x0100_0000) == "1.0.0.0"
        assert render_rn(MAX_RN) == "255.255.255.255"

    def test_asn_simplification_off_renders_dotted(self):
        assert render_rn(64500, asn_simplification=False) == "0.0.251.244"
        assert render_rn(0, asn_simplification=False) == "0.0.0.0"
        assert render_rn(rn("127.1.2.3"), asn_simplification=False) == "127.1.2.3"

    def test_asn_simplification_does_not_change_the_value(self):
        for value in (0, 64500, 0x00FF_FFFF, 0x0100_0000, MAX_RN):
            for simplify in (True, False):
                assert parse_rn(render_rn(value, asn_simplification=simplify)) == value

    @pytest.mark.parametrize("bad", [-1, MAX_RN + 1, 2**40, True, 1.5, "64500", None])
    def test_out_of_range_or_wrong_type(self, bad):
        with pytest.raises(InvalidAddressError):
            render_rn(bad)


class TestRenderLA:
    def test_always_dotted_quad(self):
        assert render_la(0) == "0.0.0.0"
        assert render_la(la("10.0.0.1")) == "10.0.0.1"
        assert render_la(MAX_RN) == "255.255.255.255"

    @pytest.mark.parametrize("bad", [-1, MAX_RN + 1, True, "10.0.0.1"])
    def test_rejects_invalid(self, bad):
        with pytest.raises(InvalidAddressError):
            render_la(bad)


# --- Section 3: parsing ---------------------------------------------------------------


class TestParse:
    def test_rn_decimal_and_dotted_are_the_same_value(self):
        assert parse_rn("64500") == parse_rn("0.0.251.244") == 64500

    def test_decimal_rn_with_non_zero_leading_octet_is_accepted(self):
        assert parse_rn(str(rn("127.10.60.10"))) == rn("127.10.60.10")

    def test_surrounding_whitespace_is_ignored(self):
        assert parse_locator("  64500-192.0.2.1\n") == (64500, la("192.0.2.1"))

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "-192.0.2.1",
            "64500-",
            "64500",
            "64500--192.0.2.1",
            "64500-192.0.2.1-1",
            "+64500-192.0.2.1",
            "0x10-192.0.2.1",
            "64 500-192.0.2.1",
            "4294967296-192.0.2.1",
            "065-192.0.2.1",
            "1.2.3-192.0.2.1",
            "1.2.3.256-192.0.2.1",
            "01.2.3.4-192.0.2.1",
            "64500-192.0.2",
            "64500-192.0.2.1.5",
            "64500-192.0.2.256",
            "64500-192.0.02.1",
            "64500-a.b.c.d",
            "٦٤٥٠٠-192.0.2.1",  # non-ASCII digits
        ],
    )
    def test_rejects_malformed_locators(self, bad):
        with pytest.raises(InvalidAddressError):
            parse_locator(bad)

    def test_parse_la_requires_four_octets(self):
        assert parse_la("10.0.0.1") == la("10.0.0.1")
        with pytest.raises(InvalidAddressError):
            parse_la("10.1")

    def test_is_locator(self):
        assert is_locator("64500-10.0.0.1")
        assert not is_locator("64500.10.0.0.1")
        assert not is_locator("0.0.251.244.10.0.0.1")

    def test_round_trip_random(self):
        rng = random.Random(8)
        for _ in range(2000):
            value_rn = rng.randint(0, MAX_RN)
            value_la = rng.randint(0, MAX_RN)
            for simplify in (True, False):
                text = render_locator(value_rn, value_la, asn_simplification=simplify)
                assert parse_locator(text) == (value_rn, value_la)


# --- Sections 3.3 and 5.2: prefixes -----------------------------------------------------


class TestPrefix:
    def test_draft_examples(self):
        p = parse_locator_prefix("64500-10.0.0.0/8")
        assert p == LocatorPrefix(rn=64500, network=ipaddress.IPv4Network("10.0.0.0/8"))
        assert p.prefix_len == 8
        assert str(p) == "64500-10.0.0.0/8"
        q = parse_locator_prefix("127.10.60.10-10.20.30.0/24")
        assert q.rn == rn("127.10.60.10")
        assert str(q) == "127.10.60.10-10.20.30.0/24"

    def test_all_lengths_0_to_32(self):
        for length in range(33):
            network = ipaddress.IPv4Network(("10.0.0.0", length), strict=False)
            parsed = parse_locator_prefix(f"64500-{network}")
            assert parsed.prefix_len == length

    @pytest.mark.parametrize("length", [33, 40, 64, 100])
    def test_longer_than_32_is_rejected(self, length):
        with pytest.raises(InvalidAddressError, match="not subnettable"):
            parse_locator_prefix(f"64500-10.0.0.0/{length}")

    @pytest.mark.parametrize(
        "bad",
        [
            "64500-10.0.0.0",
            "64500-10.0.0.0/",
            "64500-10.0.0.0/-1",
            "64500-10.0.0.0/8/8",
            "64500-10.0.0.1/8",
            "64500-10.0.0.0/x",
        ],
    )
    def test_malformed_prefixes(self, bad):
        with pytest.raises(InvalidAddressError):
            parse_locator_prefix(bad)

    def test_rn_is_matched_exactly(self):
        p = parse_locator_prefix("64500-10.0.0.0/8")
        assert p.contains(64500, la("10.255.0.1"))
        assert not p.contains(64500, la("11.0.0.1"))
        assert not p.contains(64501, la("10.0.0.1"))  # neighbouring RN is a different domain

    def test_render_without_simplification(self):
        assert (
            parse_locator_prefix("64500-10.0.0.0/8").render(asn_simplification=False)
            == "0.0.251.244-10.0.0.0/8"
        )


# --- Section 5.4: Table 1 --------------------------------------------------------------------


class TestRNBlocks:
    def test_table_covers_every_leading_octet_exactly_once(self):
        for octet in range(256):
            matches = [b for b in RN_BLOCKS if b.contains(octet)]
            assert len(matches) == 1, octet

    def test_table_is_ordered_and_contiguous(self):
        expected_first = 0
        for block in RN_BLOCKS:
            assert block.first_octet == expected_first
            assert block.last_octet >= block.first_octet
            expected_first = block.last_octet + 1
        assert expected_first == 256

    @pytest.mark.parametrize(
        ("octet", "designation", "status"),
        [
            (0, "RIR-allocated conventional ASN pool", "Active"),
            (1, "Super-scalar allocation", "Reserved, policy TBD"),
            (32, "Super-scalar allocation", "Reserved, policy TBD"),
            (33, "IANA-reserved", "TBD"),
            (109, "IANA-reserved", "TBD"),
            (110, "ARIN sub-RN pool", "Reserved, policy TBD"),
            (111, "ARIN sub-RN pool", "Reserved, policy TBD"),
            (112, "RIPE sub-RN pool", "Reserved, policy TBD"),
            (114, "APNIC sub-RN pool", "Reserved, policy TBD"),
            (116, "LACNIC sub-RN pool", "Reserved, policy TBD"),
            (119, "AFRINIC sub-RN pool", "Reserved, policy TBD"),
            (120, "IANA-reserved", "TBD"),
            (126, "IANA-reserved", "TBD"),
            (127, "Private internal", "Active"),
            (128, "Cellular carrier", "Reserved, policy TBD"),
            (130, "Cellular carrier", "Reserved, policy TBD"),
            (131, "IANA-reserved", "TBD"),
            (199, "IANA-reserved", "TBD"),
            (200, "RINE peering", "Active"),
            (201, "Route Connect", "Active"),
            (202, "IANA-reserved", "TBD"),
            (221, "IANA-reserved", "TBD"),
            (222, "Scoped Route Numbers", "Active"),
            (223, "Experimental", "Active"),
            (224, "Internal Route Number masking", "Active"),
            (225, "Future use", "Reserved, policy TBD"),
            (239, "Future use", "Reserved, policy TBD"),
            (240, "IANA-reserved", "TBD"),
            (254, "IANA-reserved", "TBD"),
            (255, "System use", "Active"),
        ],
    )
    def test_boundaries(self, octet, designation, status):
        for value in (octet << 24, (octet << 24) | 0x00FF_FFFF):
            block = rn_block(value)
            assert (block.designation, block.status) == (designation, status)

    def test_rine_moved_to_200(self):
        assert rn_block(rn("200.5.3.7")).designation == "RINE peering"
        assert rn_block(rn("100.5.3.7")).designation == "IANA-reserved"

    def test_leading_octet(self):
        assert leading_octet(rn("222.1.2.3")) == 222
        with pytest.raises(InvalidAddressError):
            leading_octet(-1)


# --- Section 4.2: route spaces -------------------------------------------------------------------


class TestRouteSpaces:
    @pytest.mark.parametrize(
        ("octet", "space"),
        [
            (127, RouteSpace.PRIVATE),
            (201, RouteSpace.ROUTE_CONNECT),
            (222, RouteSpace.SCOPED),
            (224, RouteSpace.SYSTEM),
            (255, RouteSpace.SYSTEM),
        ],
    )
    def test_special_spaces(self, octet, space):
        assert route_space(octet << 24) is space
        assert route_space((octet << 24) | 0x00FF_FFFF) is space

    def test_everything_else_is_public(self):
        special = {127, 201, 222, 224, 255}
        for octet in range(256):
            if octet not in special:
                assert route_space(octet << 24) is RouteSpace.PUBLIC, octet

    def test_rn_zero_and_rine_are_public(self):
        assert route_space(0) is RouteSpace.PUBLIC
        assert route_space(rn("200.1.1.1")) is RouteSpace.PUBLIC

    def test_system_space_and_drop_rule(self):
        assert is_system_rn(BROADCAST_RN)
        assert is_system_rn(rn("224.0.0.1"))
        assert not is_system_rn(rn("223.0.0.1"))
        assert not is_system_rn(rn("225.0.0.1"))
        assert drop_on_receipt(rn("224.1.1.1"), 64500)
        assert drop_on_receipt(64500, BROADCAST_RN)
        assert not drop_on_receipt(64500, 0)
        assert not drop_on_receipt(rn("127.0.0.1"), rn("222.0.0.1"))


# --- IPv8Address integration ----------------------------------------------------------------------


class TestIPv8AddressLocator:
    def test_parse_locator_gives_same_address_as_old_notations(self):
        new = IPv8Address.parse("64496-192.0.2.1")
        assert new == IPv8Address.parse("64496.192.0.2.1")
        assert new == IPv8Address.parse("0.0.251.240.192.0.2.1")

    def test_dotted_rn_locator(self):
        addr = IPv8Address.parse("127.10.60.10-10.0.0.1")
        assert addr.routing_prefix == (127, 10, 60, 10)
        assert addr.host_part == (10, 0, 0, 1)

    def test_properties(self):
        addr = IPv8Address.parse("64496.192.0.2.1")
        assert addr.route_number == 64496
        assert addr.local_address == "192.0.2.1"
        assert addr.locator == "64496-192.0.2.1"
        assert addr.to_locator(asn_simplification=False) == "0.0.251.240-192.0.2.1"
        assert addr.route_space is RouteSpace.PUBLIC
        assert addr.rn_block.designation == "RIR-allocated conventional ASN pool"

    def test_scoped_and_private(self):
        assert IPv8Address.parse("222.0.0.1-10.1.1.1").route_space is RouteSpace.SCOPED
        assert IPv8Address.parse("127.10.60.10-10.0.0.1").route_space is RouteSpace.PRIVATE

    def test_old_string_form_is_unchanged(self):
        addr = IPv8Address.parse("64496-192.0.2.1")
        assert str(addr) == "0.0.251.240.192.0.2.1"

    def test_locator_round_trip_through_address(self):
        rng = random.Random(4)
        for _ in range(500):
            value = rng.getrandbits(64)
            addr = IPv8Address.from_int(value)
            assert IPv8Address.parse(addr.locator) == addr
            assert IPv8Address.parse(addr.to_locator(asn_simplification=False)) == addr

    def test_malformed_locator_raises(self):
        with pytest.raises(InvalidAddressError):
            IPv8Address.parse("64496-192.0.2")
