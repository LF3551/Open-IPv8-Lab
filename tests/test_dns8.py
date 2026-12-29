# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.dns8 (draft-thain-support8-00 Part V)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import dns8
from ipv8lab.dns8 import DNS8Error, HandlePool, ZSRecord

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


RN = 1115169
OTHER = 64500
SCOPED = ip("222.0.0.1")
PRIVATE = ip("127.1.1.1")


class TestRecords:
    def test_a8_rdata(self):
        rdata = dns8.a8_rdata(RN, ip("10.1.1.10"))
        assert rdata == bytes.fromhex("001104210a01010a") and len(rdata) == 8
        assert dns8.parse_a8_rdata(rdata) == (RN, ip("10.1.1.10"))
        with pytest.raises(DNS8Error):
            dns8.parse_a8_rdata(rdata[:7])
        with pytest.raises(Exception):
            dns8.a8_rdata(-1, 0)

    def test_a8_matches_the_existing_record_class(self):
        from ipv8lab.address import IPv8Address
        from ipv8lab.dns_a8 import A8Record

        record = A8Record("www.example.", IPv8Address.parse("1115169-10.1.1.10"))
        assert record.to_wire() == dns8.a8_rdata(RN, ip("10.1.1.10"))

    def test_names(self):
        assert dns8.rn_zone(RN) == "1115169.asn.arpa."
        assert dns8.rn_zone(RN, hierarchy=dns8.OPENIPV8) == "1115169.asn.openipv8.org."
        assert dns8.anycast_name(RN) == "anycast.1115169.asn.arpa."
        assert dns8.rn_zone(PRIVATE, hierarchy=dns8.OPENIPV8) == "127.1.1.1.asn.openipv8.org."
        with pytest.raises(ValueError):
            dns8.rn_zone(RN, hierarchy="example.com")

    def test_zs_round_trip_and_mx_layout(self):
        record = ZSRecord(20, "zs-lon.example.net.")
        assert ZSRecord.from_rdata(record.rdata()) == record
        dns_rdata = pytest.importorskip("dns.rdata")
        import dns.rdataclass
        import dns.rdatatype

        mx = dns_rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, "20 zs-lon.example.net.")
        assert record.rdata() == mx.to_digestable()

    @pytest.mark.parametrize(
        "rdata",
        [b"\x00\x0a", b"\x00\x0a\x03abc", b"\x00\x0a\xc0\x0c", b"\x00\x0a\x00\x00"],
    )
    def test_zs_rejects(self, rdata):
        with pytest.raises(DNS8Error):
            ZSRecord.from_rdata(rdata)

    def test_zs_rejects_compression_pointers(self):
        with pytest.raises(DNS8Error, match="Compression"):
            ZSRecord.from_rdata(b"\x00\x0a\xc0\x0c")

    def test_zs_encoding_limits(self):
        with pytest.raises(DNS8Error):
            ZSRecord(70000, "a.").rdata()
        with pytest.raises(DNS8Error):
            ZSRecord(1, "x" * 64 + ".").rdata()
        with pytest.raises(DNS8Error):
            ZSRecord(1, ".".join(["a" * 60] * 5) + ".").rdata()
        assert ZSRecord(1, ".").rdata() == b"\x00\x01\x00"

    def test_rfc3597_generic_notation(self):
        rdata = dns8.a8_rdata(RN, ip("10.1.1.10"))
        assert dns8.generic_rdata(rdata) == "\\# 8 001104210a01010a"
        assert dns8.generic_rdata(b"") == "\\# 0"
        dns_rdata = pytest.importorskip("dns.rdata")
        import dns.rdataclass

        parsed = dns_rdata.from_text(dns.rdataclass.IN, 65280, dns8.generic_rdata(rdata))
        assert parsed.data == rdata  # an unmodified DNS library carries it

    def test_recommended_zone_matches_section_6_3(self):
        records = dns8.recommended_zs(
            RN, ["zs-lon.example.net.", "zs-nyc.example.net.", "zs-sin.example.net."]
        )
        assert dns8.zone_lines(RN, records) == [
            "1115169.asn.arpa. 3600 IN ZS 10 anycast.1115169.asn.arpa.",
            "1115169.asn.arpa. 3600 IN ZS 20 zs-lon.example.net.",
            "1115169.asn.arpa. 3600 IN ZS 20 zs-nyc.example.net.",
            "1115169.asn.arpa. 3600 IN ZS 20 zs-sin.example.net.",
        ]


class TestTargetSelection:
    records = dns8.recommended_zs(RN, ["zs-lon.example.net.", "zs-nyc.example.net."])

    def test_lowest_preference_first(self):
        assert dns8.select_targets(self.records) == ["anycast.1115169.asn.arpa."]

    def test_failover_to_the_next_preference_shares_the_load(self):
        assert dns8.select_targets(self.records, {"anycast.1115169.asn.arpa."}) == [
            "zs-lon.example.net.",
            "zs-nyc.example.net.",
        ]
        assert dns8.select_targets(
            self.records, {"anycast.1115169.asn.arpa.", "zs-lon.example.net."}
        ) == ["zs-nyc.example.net."]

    def test_nothing_reachable(self):
        assert dns8.select_targets(self.records, {r.target for r in self.records}) == []
        assert dns8.select_targets([]) == []


def test_ipv8_view_of_a_and_a8():
    assert dns8.ipv8_view([ip("192.0.2.1")], []) == [(0, ip("192.0.2.1"))]
    assert dns8.ipv8_view([ip("192.0.2.1")], [(RN, ip("10.1.1.1"))]) == [(RN, ip("10.1.1.1"))]


class TestHandles:
    def pool(self, **kw) -> HandlePool:
        return HandlePool("eth1", **kw)

    def test_own_rn_and_internet_get_real_addresses_without_state(self):
        p = self.pool()
        assert p.answer("10.1.1.10", RN, RN, ip("10.9.9.9"), 0) == ip("10.9.9.9")
        assert p.answer("10.1.1.10", RN, 0, ip("8.8.8.8"), 0) == ip("8.8.8.8")
        assert p.in_use == 0

    def test_other_rn_gets_a_handle_on_the_first_lookup(self):
        p = self.pool()
        handle = p.answer("10.1.1.10", RN, OTHER, ip("10.0.0.5"), 0)
        assert dns8.is_handle(handle) and handle != ip("10.0.0.5")
        assert p.translate("10.1.1.10", handle, 1) == (OTHER, ip("10.0.0.5"))

    def test_sticky_per_client_and_target(self):
        p = self.pool()
        h1 = p.answer("10.1.1.10", RN, OTHER, ip("10.0.0.5"), 0)
        assert p.answer("10.1.1.10", RN, OTHER, ip("10.0.0.5"), 10) == h1
        h2 = p.answer("10.1.1.10", RN, OTHER, ip("10.0.0.6"), 10)
        h3 = p.answer("10.1.1.11", RN, OTHER, ip("10.0.0.5"), 10)
        assert len({h1, h2, h3}) == 3  # one client never has two bindings on one handle

    def test_keyed_on_the_client_not_the_bare_address(self):
        p = self.pool()
        handle = p.answer("10.1.1.10", RN, OTHER, ip("10.0.0.5"), 0)
        assert p.translate("10.1.1.99", handle, 1) is None
        assert p.translate("10.1.1.10", int(dns8.HANDLE_RANGE.network_address) + 999, 1) is None

    def test_binding_expires_with_its_last_use(self):
        p = self.pool(binding_idle_s=300)
        handle = p.answer("c", RN, OTHER, 5, 0)
        assert p.translate("c", handle, 200) == (OTHER, 5)  # use keeps it alive
        assert p.expire(499) == 0
        assert p.expire(500) == 1 and p.in_use == 0
        assert p.translate("c", handle, 501) is None

    def test_pool_exhaustion_and_reuse(self):
        p = self.pool(size=2)
        p.answer("c", RN, OTHER, 1, 0)
        p.answer("c", RN, OTHER, 2, 0)
        with pytest.raises(DNS8Error, match="exhausted"):
            p.answer("c", RN, OTHER, 3, 0)
        assert dns8.is_handle(p.answer("c", RN, OTHER, 3, 400))  # the first two expired

    def test_pool_size_bounds(self):
        assert dns8.HANDLES_PER_INTERFACE == 131_072
        with pytest.raises(ValueError):
            HandlePool("eth1", size=0)
        with pytest.raises(ValueError):
            HandlePool("eth1", size=131_073)

    def test_scoped_rn_needs_an_agreed_session(self):
        p = self.pool()
        with pytest.raises(DNS8Error, match="scoped"):
            p.answer("c", RN, SCOPED, 5, 0)
        assert p.in_use == 0  # no handle minted for an unreachable target
        assert dns8.is_handle(p.answer("c", RN, SCOPED, 5, 0, agreed_scoped=frozenset({SCOPED})))

    def test_private_rn_of_another_operator_gets_a_handle(self):
        assert dns8.is_handle(self.pool().answer("c", RN, PRIVATE, 5, 0))

    def test_self_lookup_returns_the_clients_own_address(self):
        p = self.pool()
        assert p.answer(
            "203.0.113.9",
            RN,
            RN,
            ip("10.1.1.10"),
            0,
            self_lookup=True,
            client_address=ip("192.168.1.5"),
        ) == ip("192.168.1.5")
        with pytest.raises(ValueError):
            p.answer("c", RN, RN, 1, 0, self_lookup=True)


class TestAvailability:
    def test_withdrawn_after_five_minutes_and_restored(self):
        t = dns8.AvailabilityTracker()
        address = (RN, ip("10.1.1.10"))
        t.report(address, 3, 0)
        for now in range(60, 300, 60):
            t.report(address, 0, now)
        assert t.answers([address], 299) == [address]
        t.report(address, 0, 300)
        assert t.answers([address], 300) == []
        t.report(address, 1, 360)
        assert t.answers([address], 360) == [address]
        assert [(e.state, e.at_s, e.address) for e in t.events] == [
            ("withdrawn", 300, "1115169-10.1.1.10"),
            ("restored", 360, "1115169-10.1.1.10"),
        ]

    def test_answers_checks_time_without_reports(self):
        t = dns8.AvailabilityTracker()
        address = (RN, 1)
        t.track(address, 0)
        assert t.answers([address, (RN, 2)], 299) == [address, (RN, 2)]
        assert t.answers([address, (RN, 2)], 300) == [(RN, 2)]

    def test_default_ttl(self):
        assert dns8.DEFAULT_A8_TTL == 30 * 60
