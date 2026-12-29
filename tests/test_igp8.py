# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.igp8 (routing-protocols-00 Section 3.4)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import igp8
from ipv8lab.errors import IPv8LabError
from ipv8lab.igp8 import Entry, Flags, IGP8Error

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


RN = 1115169
R1, R2 = bytes([1, 1, 1, 1]), bytes([2, 2, 2, 2])
S1 = bytes.fromhex("000000000001")


def entry(
    prefix="10.10.8.0/24", flags=Flags.VALID, metric=10, originator=R1, loopback="10.0.0.1", rn=RN
) -> Entry:
    return Entry(rn, ipaddress.IPv4Network(prefix), flags, metric, originator, ip(loopback))


class TestOSPF8:
    def test_entry_layout(self):
        raw = igp8.ospf8_encode([entry()])
        assert len(raw) == 20
        assert raw.hex() == "001104210a0a08001801000a010101010a000001"
        assert igp8.ospf8_decode(raw) == [entry()]

    def test_several_entries(self):
        many = [
            entry(),
            entry("10.0.0.7/32", Flags.VALID | Flags.EXTERNAL | Flags.EXTERNAL_TYPE_2, 20, R2),
        ]
        assert igp8.ospf8_decode(igp8.ospf8_encode(many)) == many

    def test_opaque_lsa_id(self):
        assert igp8.opaque_lsa_id(5) == (248 << 24) | 5
        with pytest.raises(IGP8Error):
            igp8.opaque_lsa_id(2**24)

    @pytest.mark.parametrize(
        ("raw", "match"),
        [
            (bytes(19), "20 octets"),
            (bytes.fromhex("001104210a0a08002101000a010101010a000001"), "above 32"),
            (bytes.fromhex("001104210a0a08011801000a010101010a000001"), "beyond"),
        ],
    )
    def test_malformed(self, raw, match):
        with pytest.raises(IGP8Error, match=match):
            igp8.ospf8_decode(raw)

    def test_router_id_length(self):
        with pytest.raises(IGP8Error, match="4 octets"):
            igp8.ospf8_encode([entry(originator=S1)])

    def test_metric_and_rn_checked(self):
        with pytest.raises(IGP8Error, match="16 bits"):
            entry(metric=70000)
        with pytest.raises(IPv8LabError):
            entry(rn=2**32)


class TestISIS8:
    def test_entry_layout(self):
        e = entry(originator=S1)
        tlv = igp8.isis8_tlvs([e])
        assert tlv[:2] == bytes([248, 22]) and len(tlv) == 24
        assert tlv[2:].hex() == "001104210a0a08001801000a0000000000010a000001"
        assert igp8.isis8_decode(tlv) == [e]

    def test_split_at_255_octets_and_other_tlvs_skipped(self):
        many = [entry(f"10.0.{i}.0/24", originator=S1) for i in range(12)]
        tlvs = igp8.isis8_tlvs(many)
        assert (
            tlvs[1] == 242 and tlvs[2 + 242] == 248 and tlvs[2 + 242 + 1] == 22
        )  # 11 entries, then 1
        other = bytes([135, 3, 1, 2, 3])  # an extended IP reachability TLV, not ours
        assert igp8.isis8_decode(other + tlvs) == many

    @pytest.mark.parametrize(
        ("raw", "match"),
        [
            (bytes([248]), "Truncated"),
            (bytes([248, 5, 0]), "Truncated"),
            (bytes([248, 21]) + bytes(21), "22 octets"),
        ],
    )
    def test_malformed(self, raw, match):
        with pytest.raises(IGP8Error, match=match):
            igp8.isis8_decode(raw)

    def test_encoding_checks(self):
        with pytest.raises(IGP8Error, match="6 octets"):
            igp8.isis8_tlvs([entry(originator=R1)])
        with pytest.raises(IGP8Error, match="valid and external"):
            igp8.isis8_tlvs(
                [entry(flags=Flags.VALID | Flags.EXTERNAL | Flags.EXTERNAL_TYPE_2, originator=S1)]
            )


class TestInstall:
    def test_route_codes_and_costs(self):
        internal = entry(metric=10)
        type1 = entry("10.1.0.0/16", Flags.VALID | Flags.EXTERNAL, 10)
        type2 = entry("10.2.0.0/16", Flags.VALID | Flags.EXTERNAL | Flags.EXTERNAL_TYPE_2, 10)
        got = {
            r.prefix: (r.code, r.cost, r.next_hop)
            for r in igp8.install([internal, type1, type2], {R1: 50})
        }
        assert got == {
            "1115169-10.10.8.0/24": ("O8", 50, ip("10.0.0.1")),
            "1115169-10.1.0.0/16": ("O8-1", 60, ip("10.0.0.1")),
            "1115169-10.2.0.0/16": ("O8-2", 10, ip("10.0.0.1")),
        }

    def test_internal_beats_type_1_beats_type_2(self):
        prefix = "10.9.0.0/16"
        type2 = entry(
            prefix, Flags.VALID | Flags.EXTERNAL | Flags.EXTERNAL_TYPE_2, 1, R1, "10.0.0.1"
        )
        type1 = entry(prefix, Flags.VALID | Flags.EXTERNAL, 1, R2, "10.0.0.2")
        internal = entry(prefix, Flags.VALID, 1, R2, "10.0.0.2")
        assert igp8.install([type2, type1], {R1: 1, R2: 500})[0].code == "O8-1"
        assert igp8.install([type2, type1, internal], {R1: 1, R2: 500})[0].code == "O8"

    def test_lowest_cost_within_a_code(self):
        a = entry(originator=R1, loopback="10.0.0.1")
        b = entry(originator=R2, loopback="10.0.0.2")
        assert igp8.install([a, b], {R1: 30, R2: 20})[0].next_hop == ip("10.0.0.2")
        assert igp8.install([b, a], {R1: 20, R2: 30})[0].next_hop == ip("10.0.0.1")

    def test_unupgraded_routers_install_nothing(self):
        assert igp8.install([entry()], {R1: 1}, upgraded=False) == []

    def test_invalid_and_unreachable_skipped(self):
        assert igp8.install([entry(flags=Flags(0))], {R1: 1}) == []
        assert igp8.install([entry()], {R2: 1}) == []

    def test_isis_shows_i8_with_ospf8_meanings(self):
        internal = entry(originator=S1, metric=10)
        external = entry("10.1.0.0/16", Flags.VALID | Flags.EXTERNAL, 10, S1)
        got = {
            r.prefix: (r.code, r.cost)
            for r in igp8.install([internal, external], {S1: 5}, isis=True)
        }
        assert got == {"1115169-10.10.8.0/24": ("I8", 5), "1115169-10.1.0.0/16": ("I8", 15)}

    def test_origination(self):
        assert igp8.may_originate(entry(originator=R1), R1, enters_here=True)
        assert not igp8.may_originate(
            entry(originator=R2), R1, enters_here=True
        )  # never re-originated
        assert not igp8.may_originate(entry(originator=R1), R1, enters_here=False)
