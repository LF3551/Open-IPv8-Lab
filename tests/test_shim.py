# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.shim: the draft-thain-ipv8-04 packet (Section 7)."""

import ipaddress
import random
import struct

import pytest

from ipv8lab.errors import InvalidPacketError
from ipv8lab.shim import (
    DEFAULT_IPV8_MTU,
    ETH_P_IP,
    ETH_P_IPV8,
    IPV8_TEST_VERSION,
    MAX_COST_FACTOR,
    NATIVE_OVERHEAD,
    OVER4_OVERHEAD,
    PROTO_IPV8_IN_IPV4,
    PROTO_UDP,
    SHIM_LEN,
    Frame,
    FrameKind,
    IPv8Packet,
    PacketDropped,
    Shim,
    build,
    build_from_locators,
    build_ipv4,
    classify_frame,
    decrement_ttl,
    forward,
    frame_for,
    internet_checksum,
    max_inner_packet,
    parse_ipv4,
    prepend_shim,
    receive,
    strip_shim,
    unwrap_8over4,
    wrap_8over4,
)

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


SRC = (1115169, ip("10.1.1.10"))
DST = (0, ip("203.0.113.7"))


# --- RFC 791 / RFC 1071 ----------------------------------------------------------


class TestIPv4:
    def test_checksum_known_vector(self):
        # Widely used example header (192.168.0.1 -> 192.168.0.199, UDP); its checksum is 0xb861.
        header = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
        assert internet_checksum(header) == 0xB861
        with_sum = header[:10] + b"\xb8\x61" + header[12:]
        assert internet_checksum(with_sum) == 0

    def test_checksum_odd_length_is_padded(self):
        assert internet_checksum(b"\x01") == internet_checksum(b"\x01\x00")

    def test_build_and_parse(self):
        packet = build_ipv4(
            ip("10.0.0.1"), ip("10.0.0.2"), b"hello", protocol=PROTO_UDP, ttl=7, identification=42
        )
        header = parse_ipv4(packet)
        assert (header.source, header.destination) == (ip("10.0.0.1"), ip("10.0.0.2"))
        assert header.total_length == 25 and header.ttl == 7 and header.identification == 42
        assert header.protocol == PROTO_UDP and header.dont_fragment and header.header_length == 20
        assert packet[20:] == b"hello"

    def test_build_without_dont_fragment(self):
        assert not parse_ipv4(build_ipv4(1, 2, dont_fragment=False)).dont_fragment

    @pytest.mark.parametrize(
        "kwargs",
        [{"protocol": 256}, {"ttl": -1}, {"ttl": 256}, {"identification": 70000}],
    )
    def test_build_rejects_out_of_range(self, kwargs):
        with pytest.raises(InvalidPacketError):
            build_ipv4(1, 2, **kwargs)

    def test_build_rejects_bad_addresses_and_huge_payload(self):
        with pytest.raises(InvalidPacketError):
            build_ipv4(-1, 2)
        with pytest.raises(InvalidPacketError):
            build_ipv4(1, 2**32)
        with pytest.raises(InvalidPacketError):
            build_ipv4(1, 2, b"x" * 65516)

    def test_parse_rejects_malformed(self):
        good = build_ipv4(1, 2, b"abc")
        with pytest.raises(InvalidPacketError, match="shorter"):
            parse_ipv4(good[:19])
        with pytest.raises(InvalidPacketError, match="not IPv4"):
            parse_ipv4(b"\x65" + good[1:])
        with pytest.raises(InvalidPacketError, match="IHL"):
            parse_ipv4(b"\x44" + good[1:])
        with pytest.raises(InvalidPacketError, match="truncated"):
            parse_ipv4(b"\x4f" + good[1:])
        with pytest.raises(InvalidPacketError, match="Total Length"):
            parse_ipv4(good[:-1])
        corrupted = bytearray(good)
        corrupted[8] ^= 0xFF
        with pytest.raises(InvalidPacketError, match="checksum"):
            parse_ipv4(bytes(corrupted))
        assert parse_ipv4(bytes(corrupted), verify_checksum=False).ttl == 64 ^ 0xFF

    def test_decrement_ttl_updates_checksum_like_ipv4(self):
        packet = build_ipv4(1, 2, b"data", ttl=64)
        hop = decrement_ttl(packet)
        assert parse_ipv4(hop).ttl == 63  # checksum verified inside parse_ipv4
        assert hop[20:] == b"data"
        with pytest.raises(PacketDropped):
            decrement_ttl(build_ipv4(1, 2, ttl=1))


# --- Section 7.1: the shim ---------------------------------------------------------


class TestShimLayout:
    def test_exact_bytes(self):
        raw = Shim(source_rn=0x0A0B0C0D, destination_rn=0x01020304).pack()
        assert len(raw) == SHIM_LEN == 12
        assert raw == bytes.fromhex("800000000a0b0c0d01020304")

    def test_version_cost_factor_and_reserved_bits(self):
        raw = Shim(1, 2, version=0xF, cost_factor=MAX_COST_FACTOR).pack()
        (first_word,) = struct.unpack("!I", raw[:4])
        assert first_word >> 28 == 0xF
        assert (first_word >> 24) & 0xF == 0  # Rsvd always sent as zero
        assert first_word & 0xFFFFFF == MAX_COST_FACTOR

    def test_first_four_bits_are_always_the_version(self):
        # Section 7.1: without the Version field RNs with first octet 64-79 or 96-111
        # would be read as IPv4 or IPv6 by devices looking only at the first nibble.
        for octet in list(range(64, 80)) + list(range(96, 112)) + [0, 127, 255]:
            raw = Shim(source_rn=octet << 24, destination_rn=octet << 24).pack()
            assert raw[0] >> 4 == IPV8_TEST_VERSION

    def test_round_trip_random(self):
        rng = random.Random(7)
        for _ in range(1000):
            shim = Shim(
                rng.getrandbits(32),
                rng.getrandbits(32),
                version=rng.randint(0, 15),
                cost_factor=rng.getrandbits(24),
            )
            assert Shim.unpack(shim.pack()) == shim

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"source_rn": -1, "destination_rn": 0},
            {"source_rn": 0, "destination_rn": 2**32},
            {"source_rn": 0, "destination_rn": 0, "version": 16},
            {"source_rn": 0, "destination_rn": 0, "cost_factor": MAX_COST_FACTOR + 1},
        ],
    )
    def test_rejects_out_of_range(self, kwargs):
        with pytest.raises(InvalidPacketError):
            Shim(**kwargs)

    def test_unpack_short(self):
        with pytest.raises(InvalidPacketError):
            Shim.unpack(b"\x80" * 11)


class TestPrependAndStrip:
    def test_prepend_does_not_touch_the_ipv4_packet(self):
        inner = build_ipv4(ip("10.1.1.10"), ip("203.0.113.7"), b"payload")
        packet = prepend_shim(inner, *(SRC[0], DST[0]))
        assert packet[SHIM_LEN:] == inner
        assert strip_shim(packet) == inner
        assert parse_ipv4(strip_shim(packet)).checksum == parse_ipv4(inner).checksum

    def test_cost_factor_is_sent_as_zero(self):
        packet = prepend_shim(build_ipv4(1, 2), 5, 6)
        assert Shim.unpack(packet).cost_factor == 0

    def test_prepend_requires_an_ipv4_packet(self):
        with pytest.raises(InvalidPacketError):
            prepend_shim(b"\x60" + b"\x00" * 39, 1, 2)

    def test_strip_short(self):
        with pytest.raises(InvalidPacketError):
            strip_shim(b"\x00" * 5)

    def test_addresses_come_from_shim_and_ipv4_header(self):
        packet = receive(build(SRC, DST, b"x"))
        assert packet.source == SRC
        assert packet.destination == DST
        assert packet.is_ipv4_compatible
        assert packet.to_bytes() == build(SRC, DST, b"x")

    def test_build_from_locators(self):
        packet = build_from_locators("1115169-10.1.1.10", "0-203.0.113.7", b"hi")
        assert packet == build(SRC, DST, b"hi")
        assert len(packet) == SHIM_LEN + 20 + 2


class TestReceive:
    def test_wrong_version_is_dropped(self):
        packet = bytearray(build(SRC, DST))
        packet[0] = (4 << 4) | (packet[0] & 0x0F)
        with pytest.raises(PacketDropped, match="Version"):
            receive(bytes(packet))

    def test_custom_version_value(self):
        packet = prepend_shim(build_ipv4(1, 2), 64500, 64501, version=9)
        with pytest.raises(PacketDropped):
            receive(packet)
        assert receive(packet, version=9).shim.version == 9

    def test_reserved_bits_and_cost_factor_are_ignored(self):
        packet = bytearray(build(SRC, DST))
        packet[0] |= 0x0F  # reserved bits set
        packet[1:4] = b"\xab\xcd\xef"  # some Cost Factor
        received = receive(bytes(packet))
        assert received.shim == Shim(SRC[0], DST[0])

    @pytest.mark.parametrize("bad_rn", [224 << 24, (224 << 24) | 5, 255 << 24, 0xFFFFFFFF])
    def test_system_route_numbers_are_dropped(self, bad_rn):
        with pytest.raises(PacketDropped, match="system"):
            receive(build((bad_rn, 1), DST))
        with pytest.raises(PacketDropped, match="system"):
            receive(build(SRC, (bad_rn, 1)))

    @pytest.mark.parametrize(
        "ok_rn", [0, 64500, 127 << 24, 200 << 24, 201 << 24, 222 << 24, 223 << 24, 225 << 24]
    )
    def test_other_route_numbers_are_accepted(self, ok_rn):
        assert receive(build((ok_rn, 1), (ok_rn, 2))).shim.source_rn == ok_rn

    def test_inner_must_be_valid_ipv4(self):
        with pytest.raises(InvalidPacketError):
            receive(Shim(1, 2).pack() + b"\x60" + b"\x00" * 39)
        with pytest.raises(InvalidPacketError):
            receive(Shim(1, 2).pack())

    def test_link_padding_after_the_packet_is_dropped(self):
        packet = build(SRC, DST, b"abc")
        assert receive(packet + b"\x00" * 10).ipv4 == strip_shim(packet)

    def test_fuzz_only_raises_packet_errors(self):
        rng = random.Random(1)
        valid = build(SRC, DST, b"0123456789")
        for _ in range(3000):
            data = bytearray(valid)
            for _ in range(rng.randint(1, 4)):
                data[rng.randrange(len(data))] = rng.getrandbits(8)
            data = bytes(data[: rng.randint(0, len(data))])
            try:
                receive(data)
            except InvalidPacketError:
                pass

    def test_forward_changes_only_ttl_and_checksum(self):
        packet = build(SRC, DST, b"data", ttl=10)
        hop = forward(packet)
        assert hop[:SHIM_LEN] == packet[:SHIM_LEN]
        assert receive(hop).header.ttl == 9
        assert hop[SHIM_LEN + 20 :] == b"data"


# --- Section 7.3: 8-over-4 ---------------------------------------------------------


class TestEightOverFour:
    def test_wrap_and_unwrap(self):
        packet = build(SRC, DST, b"inner")
        outer = wrap_8over4(packet, ip("198.51.100.1"), ip("198.51.100.2"))
        header = parse_ipv4(outer)
        assert header.protocol == PROTO_IPV8_IN_IPV4 == 253
        assert (header.source, header.destination) == (ip("198.51.100.1"), ip("198.51.100.2"))
        assert len(outer) - len(packet) == OVER4_OVERHEAD - SHIM_LEN == 20
        assert unwrap_8over4(outer) == packet
        assert receive(unwrap_8over4(outer)).source == SRC

    def test_unwrap_rejects_other_protocols(self):
        with pytest.raises(InvalidPacketError, match="253"):
            unwrap_8over4(build_ipv4(1, 2, b"x", protocol=PROTO_UDP))

    def test_wrap_requires_an_ipv8_packet(self):
        with pytest.raises(InvalidPacketError):
            wrap_8over4(build_ipv4(1, 2), 3, 4)


# --- Sections 7.2 and 7.4: frames and the wire rule ------------------------------------


class TestWireRule:
    def test_speaker_always_sends_the_shim(self):
        packet = build(SRC, DST)  # Destination RN 0, toward the Internet
        frame = frame_for(packet)
        assert frame == Frame(ETH_P_IPV8, packet)
        assert ETH_P_IPV8 == 0x88B5

    def test_bare_ipv4_only_to_a_proven_ipv4_only_neighbour(self):
        packet = build(SRC, DST, b"x")
        frame = frame_for(packet, neighbour_is_ipv4_only=True)
        assert frame.ethertype == ETH_P_IP
        assert frame.payload == strip_shim(packet)

    def test_classify_received_frames(self):
        packet = build(SRC, DST, b"x")
        kind, parsed = classify_frame(Frame(ETH_P_IPV8, packet))
        assert kind is FrameKind.IPV8 and isinstance(parsed, IPv8Packet)
        kind, parsed = classify_frame(Frame(ETH_P_IP, strip_shim(packet)))
        assert kind is FrameKind.IPV4 and parsed.destination == DST[1]
        with pytest.raises(InvalidPacketError):
            classify_frame(Frame(0x86DD, packet))


# --- Section 7.5: MTU -------------------------------------------------------------------


class TestMTU:
    def test_overheads(self):
        assert NATIVE_OVERHEAD == 12
        assert OVER4_OVERHEAD == 32
        assert DEFAULT_IPV8_MTU == 9000

    def test_inner_limits(self):
        assert max_inner_packet(1500) == 1488
        assert max_inner_packet(1500, over4=True) == 1468
        assert max_inner_packet(9000) == 8988

    def test_tiny_mtu(self):
        with pytest.raises(InvalidPacketError):
            max_inner_packet(32)
        with pytest.raises(InvalidPacketError):
            max_inner_packet(52, over4=True)
