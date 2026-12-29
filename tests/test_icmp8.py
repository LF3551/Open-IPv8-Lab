# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.icmp8 (draft-thain-support8-00 Part II)."""

from __future__ import annotations

import struct

import pytest

from ipv8lab import icmp8, shim
from ipv8lab.address import IPv8Address
from ipv8lab.errors import InvalidPacketError

pytestmark = pytest.mark.draft02  # the module builds -04 packets whatever the revision


def A(text: str) -> IPv8Address:
    return IPv8Address.parse(text)


HOST = A("1115169-10.1.1.10")
SERVER = A("64500-192.0.2.8")
ROUTER = A("222.1.1.1-10.255.0.1")


def original(payload: bytes = b"0123456789abcdef", **kw) -> bytes:
    kw.setdefault("protocol", 17)
    return shim.build((1115169, 0x0A01010A), (64500, 0xC0000208), payload, **kw)


class TestEcho:
    def test_request_and_reply(self):
        req = icmp8.echo_request(HOST, SERVER, identifier=7, sequence=3, payload=b"ping")
        msg = icmp8.parse(req)
        assert (msg.type, msg.code, msg.identifier, msg.sequence, msg.body) == (8, 0, 7, 3, b"ping")
        assert msg.source == (1115169, 0x0A01010A) and msg.destination == (64500, 0xC0000208)
        reply = icmp8.parse(icmp8.echo_reply(req))
        assert (reply.type, reply.identifier, reply.sequence, reply.body) == (0, 7, 3, b"ping")
        assert reply.source == msg.destination and reply.destination == msg.source
        assert reply.source_text() == "64500-192.0.2.8"

    def test_ping_of_an_ipv4_address_is_bare_icmp(self):
        req = icmp8.echo_request(HOST, "192.0.2.1")
        assert req[0] >> 4 == 4  # no shim
        msg = icmp8.parse(req)
        assert msg.source[0] is None and msg.source_text() == "10.1.1.10"
        reply = icmp8.echo_reply(req)
        assert reply[0] >> 4 == 4 and icmp8.parse(reply).type == 0

    def test_target_as_locator_text(self):
        assert icmp8.parse(icmp8.echo_request(HOST, "64500-192.0.2.8")).destination[0] == 64500

    def test_reply_needs_a_request(self):
        with pytest.raises(InvalidPacketError):
            icmp8.echo_reply(icmp8.echo_reply(icmp8.echo_request(HOST, SERVER)))

    def test_scapy_agrees(self):
        inet = pytest.importorskip("scapy.layers.inet")
        req = icmp8.echo_request(HOST, SERVER, identifier=0x1234, sequence=9, payload=b"data")
        ip = inet.IP(req[12:])
        assert (
            ip.proto == 1
            and ip[inet.ICMP].type == 8
            and ip[inet.ICMP].id == 0x1234
            and ip[inet.ICMP].seq == 9
        )
        check = inet.ICMP(bytes(ip[inet.ICMP]))
        del check.chksum
        assert inet.ICMP(bytes(check)).chksum == ip[inet.ICMP].chksum


class TestErrors:
    def test_addressing_and_quote(self):
        orig = original()
        err = icmp8.time_exceeded(orig, ROUTER)
        packet = shim.receive(err)
        assert packet.shim.source_rn == ROUTER.route_number  # responder's RN
        assert packet.shim.destination_rn == 1115169  # original Source RN
        assert packet.header.source == 0x0AFF0001 and packet.header.destination == 0x0A01010A
        msg = icmp8.parse(err)
        assert (msg.type, msg.code) == (11, 0)
        assert msg.body == orig[12 : 12 + 20 + 8]  # original IPv4 header + 8 octets, no shim
        assert msg.body[0] >> 4 == 4
        assert msg.quoted_ipv4.destination == 0xC0000208

    def test_scapy_sees_the_quoted_ipv4_header(self):
        inet = pytest.importorskip("scapy.layers.inet")
        err = icmp8.time_exceeded(original(), ROUTER)
        ip = inet.IP(err[12:])
        assert ip[inet.ICMP].type == 11
        assert ip[inet.IPerror].src == "10.1.1.10" and ip[inet.IPerror].dst == "192.0.2.8"

    def test_router_must_hold_its_rn(self):
        with pytest.raises(ValueError, match="does not hold"):
            icmp8.time_exceeded(original(), ROUTER, held_rns=frozenset({64500}))
        assert icmp8.time_exceeded(original(), ROUTER, held_rns=frozenset({ROUTER.route_number}))

    def test_system_rn_never_a_source(self):
        with pytest.raises(ValueError, match="system"):
            icmp8.time_exceeded(original(), A("224.0.0.1-10.0.0.1"))

    def test_not_an_error_type(self):
        with pytest.raises(ValueError):
            icmp8.error(original(), ROUTER, icmp8.Type.ECHO_REQUEST)

    @pytest.mark.parametrize(
        ("packet", "why"),
        [
            (lambda: icmp8.time_exceeded(original(), ROUTER), "ICMP error"),
            (lambda: shim.build((1, 1), (2, 0xFFFFFFFF), b"x" * 8), "broadcast"),
            (lambda: shim.build((1, 1), (2, 0xE0000005), b"x" * 8), "multicast"),
            (
                lambda: (
                    shim.Shim(1, 2).pack()
                    + shim.build_ipv4(1, 2, b"x" * 8)[:6]
                    + b"\x00\x10"
                    + shim.build_ipv4(1, 2, b"x" * 8)[8:]
                ),
                "fragment",
            ),
            (lambda: shim.build((224 << 24, 1), (2, 2), b"x"), "dropped"),
        ],
    )
    def test_no_error_about(self, packet, why):
        raw = packet()
        allowed, reason = icmp8.error_allowed(raw)
        assert not allowed and why in reason
        with pytest.raises(ValueError, match="No ICMP error"):
            icmp8.time_exceeded(raw, ROUTER)

    def test_errors_about_echo_are_allowed(self):
        assert icmp8.error_allowed(icmp8.echo_request(HOST, SERVER))[0]


class TestRedirect:
    def test_within_one_rn(self):
        host = A("1115169-10.1.1.10")
        router = A("1115169-10.1.1.1")
        gateway = A("1115169-10.1.1.2")
        raw = icmp8.redirect(original(), router, gateway)
        msg = icmp8.parse(raw)
        assert msg.type == 5 and msg.gateway == 0x0A010102
        assert msg.source[0] == msg.destination[0] == 1115169
        assert icmp8.accept_redirect(raw, external_interface=False) == (True, None)
        assert host.route_number == msg.destination[0]

    def test_never_across_an_rn_boundary(self):
        with pytest.raises(ValueError, match="across a Route Number boundary"):
            icmp8.redirect(original(), A("64500-10.1.1.1"), A("1115169-10.1.1.2"))
        with pytest.raises(ValueError):
            icmp8.redirect(original(), A("1115169-10.1.1.1"), A("64500-10.1.1.2"))

    def test_dropped_on_external_interface_with_e3(self):
        raw = icmp8.redirect(original(), A("1115169-10.1.1.1"), A("1115169-10.1.1.2"))
        accepted, event = icmp8.accept_redirect(raw, external_interface=True)
        assert not accepted and event.severity == "E3" and "external" in event.message

    def test_received_across_rns_is_dropped(self):
        body = icmp8._icmp(5, 1, struct.pack("!I", 2), original()[12:40])
        raw = shim.build((64500, 1), (1115169, 2), body, protocol=1)
        accepted, event = icmp8.accept_redirect(raw, external_interface=False)
        assert not accepted and "boundary" in event.message

    def test_not_a_redirect(self):
        with pytest.raises(InvalidPacketError):
            icmp8.accept_redirect(icmp8.echo_request(HOST, SERVER), external_interface=False)


class TestPathMTU:
    def test_mtu_is_net_of_the_shim(self):
        orig = original(b"x" * 1600)
        msg = icmp8.parse(icmp8.fragmentation_needed(orig, ROUTER, 1500))
        assert (msg.type, msg.code, msg.next_hop_mtu) == (3, 4, 1488)
        assert (
            icmp8.parse(icmp8.fragmentation_needed(orig, ROUTER, 1500, over4=True)).next_hop_mtu
            == 1468
        )

    def test_only_for_df_packets(self):
        no_df = shim.prepend_shim(shim.build_ipv4(1, 2, b"x" * 100, dont_fragment=False), 1, 2)
        with pytest.raises(ValueError, match="DF"):
            icmp8.fragmentation_needed(no_df, ROUTER, 1500)

    def test_cache_applies_ignores_and_reports(self):
        cache = icmp8.PathMTUCache()
        orig = original(b"x" * 9000)
        assert cache.mtu_for(0xC0000208) == 8988
        assert cache.report(icmp8.fragmentation_needed(orig, ROUTER, 4000))
        assert cache.mtu_for(0xC0000208) == 3988 and cache.events == []
        assert not cache.report(icmp8.fragmentation_needed(orig, ROUTER, 5000))  # not a reduction
        assert cache.report(icmp8.fragmentation_needed(orig, ROUTER, 1500))
        assert [e.severity for e in cache.events] == ["E3"]  # repeated reductions from one source
        tiny = icmp8.error(orig, ROUTER, 3, 4, rest_of_header=struct.pack("!HH", 0, 500))
        assert not cache.report(tiny) and cache.mtu_for(0xC0000208) == 1488  # below 576: ignored

    def test_cache_rejects_other_messages(self):
        with pytest.raises(InvalidPacketError):
            icmp8.PathMTUCache().report(icmp8.time_exceeded(original(), ROUTER))


class TestParse:
    def test_rejects_non_icmp_and_bad_checksum(self):
        with pytest.raises(InvalidPacketError, match="Not ICMP"):
            icmp8.parse(original())
        bad = bytearray(icmp8.echo_request(HOST, SERVER))
        bad[-1] ^= 0xFF
        with pytest.raises(InvalidPacketError, match="checksum"):
            icmp8.parse(bytes(bad))
        with pytest.raises(InvalidPacketError, match="shorter"):
            icmp8.parse(shim.build((1, 1), (2, 2), b"\x08\x00", protocol=1))

    def test_quoted_header_needs_a_quote(self):
        with pytest.raises(InvalidPacketError, match="quote"):
            _ = icmp8.parse(icmp8.echo_request(HOST, SERVER, payload=b"short")).quoted_ipv4

    def test_icmp_helper(self):
        with pytest.raises(ValueError):
            icmp8._icmp(8, 0, b"\x00", b"")


class TestHopMarkers:
    @pytest.mark.parametrize(
        ("previous", "hop", "destination", "expected"),
        [
            (None, "1115169-10.10.8.254", False, []),
            ("1115169-10.10.8.254", "1115169-10.1.1.1", False, []),
            ("1115169-10.1.1.1", "222.1.1.1-10.255.0.1", False, ["RN change", "scoped link"]),
            ("222.1.1.1-10.255.0.1", "200.12.1.22-10.0.0.1", False, ["RN change", "RINE"]),
            ("200.12.1.22-10.0.0.1", "64500-192.0.2.8", True, ["RN change", "destination"]),
            ("1115169-10.1.1.1", "0-203.0.113.7", False, ["XLATE8"]),
            ("0-203.0.113.1", "64500-192.0.2.8", False, ["XLATE8"]),
        ],
    )
    def test_support8_example_path(self, previous, hop, destination, expected):
        prev = A(previous) if previous else None
        assert icmp8.hop_markers(prev, A(hop), destination=destination) == expected


class TestTraceroute8:
    def test_support8_example_path(self):
        from ipv8lab import draft
        from ipv8lab.traceroute8 import build_support8_topology, traceroute

        with draft.use("04"):
            topo, src, dst = build_support8_topology()
            result = traceroute(topo, src, dst)
            assert result.path_addresses() == [
                "1115169-10.10.8.254",
                "1115169-10.1.1.1",
                "222.1.1.1-10.255.0.1",
                "200.12.1.22-10.0.0.1",
                "64500-192.0.2.8",
            ]
            assert result.markers() == [
                [],
                [],
                ["RN change", "scoped link"],
                ["RN change", "RINE"],
                ["RN change", "destination"],
            ]
            hops = result.to_dict()["hops"]
            assert hops[3]["markers"] == ["RN change", "RINE"]
        assert "markers" not in result.to_dict()["hops"][0]  # -02 output unchanged
        assert result.path_addresses()[0] == "0.17.4.33.10.10.8.254"

    def test_cli(self):
        import json

        from typer.testing import CliRunner

        from ipv8lab.cli.main import app

        runner = CliRunner()
        text = runner.invoke(
            app, ["--draft", "04", "traceroute", "support8"], terminal_width=200
        ).stdout
        assert "[scoped link]" in text and "[RINE]" in text and "200.12.1.22-10.0.0.1" in text
        data = json.loads(
            runner.invoke(app, ["--draft", "04", "traceroute", "support8", "--json"]).stdout
        )
        assert data["hops"][-1]["markers"] == ["RN change", "destination"]
        plain = runner.invoke(app, ["traceroute", "support8"], terminal_width=200).stdout
        assert "[RINE]" not in plain


class TestLegacyICMPv8Code:
    def test_asn_unreachable_warns_under_04(self):
        import warnings

        from ipv8lab import draft, icmpv8
        from ipv8lab.deprecation import Draft04Warning

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            icmpv8.destination_unreachable(HOST, SERVER, icmpv8.UnreachableCode.ASN_UNREACHABLE)
        with draft.use("04"), pytest.warns(Draft04Warning, match="RFC 1122"):
            icmpv8.destination_unreachable(HOST, SERVER, icmpv8.UnreachableCode.ASN_UNREACHABLE)
        with draft.use("04"), warnings.catch_warnings():
            warnings.simplefilter("error")
            icmpv8.destination_unreachable(HOST, SERVER, icmpv8.UnreachableCode.HOST_UNREACHABLE)


def test_first_hop_is_compared_with_the_source():
    from ipv8lab import draft
    from ipv8lab.traceroute8 import build_linear_topology, traceroute

    with draft.use("04"):
        topo, src, dst = build_linear_topology(3)  # R0 (64496) → R1 (64497) → R2 (64498)
        assert traceroute(topo, src, dst).markers()[0] == ["RN change"]
