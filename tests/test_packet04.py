# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""IPv8Packet, fragmentation, captures and NAT8 under draft-thain-ipv8-04."""

from __future__ import annotations

import random
import struct

import pytest

from ipv8lab import draft, shim
from ipv8lab.address import IPv8Address, address_key
from ipv8lab.capture import PacketCapture
from ipv8lab.errors import ChecksumMismatchError, InvalidPacketError
from ipv8lab.fragmentation import (
    FLAG_DF,
    FLAG_MF,
    FragmentationError,
    fragment,
    fragment_and_reassemble,
    min_mtu,
)
from ipv8lab.nat8 import NATGateway, NATMode
from ipv8lab.packet import HEADER_SIZE, HEADER_SIZE_04, IPv8Packet, header_size
from ipv8lab.pcap_export import DLT_USER0, LINKTYPE_ETHERNET, PcapReader, PcapWriter

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly


@pytest.fixture
def d04():
    with draft.use("04"):
        yield


def pkt(payload: bytes = b"hello", **kw) -> IPv8Packet:
    return IPv8Packet(
        src=IPv8Address.parse("64500-10.0.0.1"),
        dst=IPv8Address.parse("127.10.60.10-10.0.0.2"),
        payload=payload,
        **kw,
    )


class TestPacketCodec04:
    def test_wire_is_shim_plus_ipv4(self, d04):
        p = pkt(b"abc", ttl=9, protocol=17, tos=0x2E, identification=0x1234, flags=FLAG_DF)
        raw = p.to_bytes()
        assert len(raw) == HEADER_SIZE_04 + 3 == 35
        assert raw[:12] == shim.Shim(64500, (127 << 24) | (10 << 16) | (60 << 8) | 10).pack()
        inner = shim.parse_ipv4(raw[12:])  # verifies the IPv4 checksum
        assert (inner.ttl, inner.protocol, inner.identification, inner.dont_fragment) == (
            9,
            17,
            0x1234,
            True,
        )
        assert raw[13] == 0x2E and raw[-3:] == b"abc"
        assert p.checksum == inner.checksum

    def test_same_bytes_as_the_shim_module(self, d04):
        p = pkt(b"payload", ttl=64, protocol=17, flags=FLAG_DF, identification=7)
        expected = shim.build(
            (64500, 0x0A000001), (p.dst.route_number, 0x0A000002), b"payload", identification=7
        )
        assert p.to_bytes() == expected

    def test_round_trip_random(self, d04):
        rng = random.Random(5)
        for _ in range(500):
            p = IPv8Packet(
                src=IPv8Address.from_int(rng.getrandbits(64) & ~(0xFF << 56) | (64 << 56)),
                dst=IPv8Address.from_int(rng.getrandbits(64) & ~(0xFF << 56) | (65 << 56)),
                payload=bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 40))),
                tos=rng.getrandbits(8),
                identification=rng.getrandbits(16),
                flags=rng.getrandbits(3),
                fragment_offset=rng.getrandbits(13),
                ttl=rng.getrandbits(8),
                protocol=rng.getrandbits(8),
            )
            back = IPv8Packet.from_bytes(p.to_bytes())
            assert back == p

    def test_link_padding_is_not_payload(self, d04):
        raw = pkt(b"abc").to_bytes() + b"\x00" * 9  # e.g. Ethernet padding up to 60 octets
        assert IPv8Packet.from_bytes(raw).payload == b"abc"

    def test_defaults_and_sizes(self, d04):
        assert header_size() == 32 and pkt().ihl == 5
        assert HEADER_SIZE == 28 and HEADER_SIZE_04 == 32

    def test_02_is_unchanged(self):
        raw = pkt().to_bytes()
        assert len(raw) == 28 + 5 and raw[0] == 0x87 and header_size() == 28

    def test_checksum_mismatch(self, d04):
        raw = bytearray(pkt().to_bytes())
        raw[12 + 8] ^= 0xFF  # TTL
        with pytest.raises(ChecksumMismatchError):
            IPv8Packet.from_bytes(bytes(raw))
        assert IPv8Packet.from_bytes(bytes(raw), verify=False).ttl == 64 ^ 0xFF

    def test_wrong_version_is_dropped(self, d04):
        raw = bytearray(pkt().to_bytes())
        raw[0] = 0x40
        with pytest.raises(shim.PacketDropped):
            IPv8Packet.from_bytes(bytes(raw))

    def test_short_and_malformed(self, d04):
        with pytest.raises(InvalidPacketError, match="too short"):
            IPv8Packet.from_bytes(b"\x80" * 31)
        with pytest.raises(InvalidPacketError):
            IPv8Packet.from_bytes(shim.Shim(1, 2).pack() + b"\x60" + b"\x00" * 19)

    @pytest.mark.parametrize(
        "kw",
        [
            {"tos": 256},
            {"ttl": 256},
            {"protocol": -1},
            {"flags": 8},
            {"fragment_offset": 0x2000},
            {"identification": 70000},
        ],
    )
    def test_field_ranges(self, d04, kw):
        with pytest.raises(InvalidPacketError):
            pkt(**kw).to_bytes()

    def test_payload_too_long(self, d04):
        with pytest.raises(InvalidPacketError):
            pkt(b"x" * 65516).to_bytes()

    def test_02_bytes_do_not_parse_as_04(self):
        raw = pkt().to_bytes()
        with draft.use("04"), pytest.raises(InvalidPacketError):
            IPv8Packet.from_bytes(raw)


class TestFragmentation04:
    def test_min_mtu(self, d04):
        assert min_mtu() == 40
        with pytest.raises(FragmentationError):
            fragment(pkt(b"x" * 100), mtu=39)

    def test_every_fragment_fits_the_mtu(self, d04):
        original = pkt(bytes(range(256)) * 4, identification=99)
        for mtu in (40, 64, 100, 576, 1500):
            frags = fragment(original, mtu=mtu)
            assert all(len(f.to_bytes()) <= mtu for f in frags)
            assert all(f.flags & FLAG_MF for f in frags[:-1]) and not frags[-1].flags & FLAG_MF
            assert fragment_and_reassemble(original, mtu=mtu).payload == original.payload

    def test_scapy_reassembles_the_fragments(self, d04):
        """The fragments are ordinary IPv4 fragments: scapy's IPv4 defragmenter rebuilds the payload.

        scapy's defrag() needs the fragments in order (it cannot even reassemble its
        own fragments when shuffled); the out-of-order case is checked with Wireshark.
        """
        scapy_inet = pytest.importorskip("scapy.layers.inet")
        payload = bytes(range(256)) * 6
        frags = fragment(pkt(payload, identification=4242, protocol=17), mtu=200)
        assert len(frags) > 1
        nofrag, done, missing = scapy_inet.defrag([scapy_inet.IP(f.to_bytes()[12:]) for f in frags])
        assert (len(nofrag), len(done), len(missing)) == (0, 1, 0)
        whole = done[0]
        assert bytes(whole.payload) == payload
        assert whole.id == 4242 and whole.src == "10.0.0.1" and whole.dst == "10.0.0.2"

    @pytest.mark.wireshark
    def test_wireshark_reassembles_shuffled_fragments(self, tmp_path, d04):
        import shutil
        import subprocess

        from ipv8lab import pcap04

        tshark = shutil.which("tshark")
        if tshark is None:
            pytest.skip("tshark is not installed")
        payload = bytes(range(256)) * 6
        frags = fragment(pkt(payload, identification=777, protocol=253), mtu=200)
        frames = [pcap04.ethernet_frame(f.to_bytes()[12:], ethertype=0x0800) for f in frags]
        random.Random(3).shuffle(frames)
        path = tmp_path / "frags.pcap"
        pcap04.write_frames(path, frames)
        out = subprocess.run(
            [
                tshark,
                "-r",
                str(path),
                "-Y",
                "ip.reassembled.length",
                "-T",
                "fields",
                "-e",
                "ip.reassembled.length",
                "-e",
                "ip.fragment.count",
                "-e",
                "_ws.malformed",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        ).stdout.split()
        assert out == [str(len(payload)), str(len(frags))]


class TestCaptures04:
    def test_iv8cap_records_the_revision(self, tmp_path, d04):
        cap = PacketCapture()
        cap.capture(pkt(b"one"))
        path = tmp_path / "c.iv8cap"
        cap.save(path)
        assert "# Draft: 04" in path.read_text()
        with draft.use("02"):  # read back whatever the current revision is
            loaded = PacketCapture.load(path)
        assert loaded.packets[0].packet.payload == b"one"
        assert loaded.packets[0].packet.dst.route_number >> 24 == 127

    def test_iv8cap_02_files_are_unchanged(self, tmp_path):
        cap = PacketCapture()
        cap.capture(pkt(b"two"))
        path = tmp_path / "c.iv8cap"
        cap.save(path)
        assert "Draft" not in path.read_text()
        with draft.use("04"):
            assert PacketCapture.load(path).packets[0].packet.payload == b"two"

    def test_pcap_writer_and_reader(self, tmp_path, d04):
        writer = PcapWriter()
        writer.add_packet(pkt(b"a"))
        writer.add_packet(pkt(b"b"), timestamp_ns=1_000_000_000)
        path = tmp_path / "w.pcap"
        writer.save(path)
        data = path.read_bytes()
        assert struct.unpack("<I", data[20:24])[0] == LINKTYPE_ETHERNET
        assert data[24 + 16 + 12 : 24 + 16 + 14] == b"\x88\xb5"
        with draft.use("02"):
            reader = PcapReader.from_file(path)
        assert reader.link_type == LINKTYPE_ETHERNET
        assert [c.packet.payload for c in reader.packets] == [b"a", b"b"]

    def test_pcap_reader_handles_8over4_and_skips_others(self, tmp_path):
        from ipv8lab import pcap04

        with draft.use("04"):
            inner = pkt(b"z").to_bytes()
        frames = [
            pcap04.over4_frame(inner, 1, 2),
            pcap04.ethernet_frame(b"\x00", ethertype=0x86DD),
            b"short",
        ]
        path = tmp_path / "m.pcap"
        pcap04.write_frames(path, frames)
        reader = PcapReader.from_file(path)
        assert [c.packet.payload for c in reader.packets] == [b"z"]

    def test_02_pcap_still_uses_dlt_user0(self, tmp_path):
        writer = PcapWriter()
        writer.add_packet(pkt())
        assert struct.unpack("<I", writer.to_bytes()[20:24])[0] == DLT_USER0


class TestAddressKeys:
    def test_address_key_ignores_notation(self):
        key = address_key("64500-10.0.0.1")
        assert key == address_key("64500.10.0.0.1") == address_key("0.0.251.244.10.0.0.1")
        assert key == address_key(IPv8Address.parse("64500-10.0.0.1"))

    def test_nat_mappings_survive_a_change_of_notation(self, d04):
        """Regression: mappings were keyed by str(address), which changes with the revision."""
        gw = NATGateway(mode=NATMode.STATIC)
        gw.add_static_mapping("127.1.0.0.10.0.1.10", "64500.203.0.113.10")
        internal = IPv8Address.parse("127.1.0.0-10.0.1.10")
        assert gw.get_mapping("127.1.0.0.10.0.1.10") is not None
        assert gw.get_mapping("127.1.0.0-10.0.1.10") is not None
        assert gw.get_mapping(internal) is not None
        assert gw.release("127.1.0.0-10.0.1.10")
        assert gw.get_mapping(internal) is None
