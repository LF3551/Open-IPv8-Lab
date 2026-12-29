# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""8-over-4 in the tunnel module, the fuzzer under -04, and the -02-only features."""

from __future__ import annotations

import json
import warnings
from collections import Counter

import pytest
from typer.testing import CliRunner

from ipv8lab import deprecation, draft, fuzzer, shim, tunnel
from ipv8lab.address import IPv8Address
from ipv8lab.cli.main import app
from ipv8lab.errors import ChecksumMismatchError, IPv8LabError
from ipv8lab.packet import IPv8Packet

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly

runner = CliRunner()
SRC = tunnel.TunnelEndpoint("198.51.100.1")
DST = tunnel.TunnelEndpoint("198.51.100.2")


@pytest.fixture
def d04():
    with draft.use("04"):
        yield


def pkt(payload: bytes = b"data") -> IPv8Packet:
    return IPv8Packet(
        src=IPv8Address.parse("64500-10.0.0.1"),
        dst=IPv8Address.parse("64501-10.0.0.2"),
        payload=payload,
    )


# --- tunnel: 8-over-4 -----------------------------------------------------------------


class TestEightOverFourTunnel:
    def test_encapsulate_is_8over4(self, d04):
        raw = tunnel.encapsulate(pkt(), src_endpoint=SRC, dst_endpoint=DST, ttl=33)
        outer = shim.parse_ipv4(raw)
        assert outer.protocol == 253 and outer.ttl == 33
        assert raw[20:] == pkt().to_bytes()
        assert raw == shim.wrap_8over4(pkt().to_bytes(), 0xC6336401, 0xC6336402, ttl=33)
        assert not raw.startswith(b"8TO4")

    def test_round_trip_with_endpoints(self, d04):
        frame = tunnel.decapsulate(
            tunnel.encapsulate(pkt(b"hi"), src_endpoint=SRC, dst_endpoint=DST)
        )
        assert frame.packet.payload == b"hi" and frame.packet.dst.route_number == 64501
        assert frame.src_endpoint == tunnel.TunnelEndpoint("198.51.100.1", port=0)
        assert frame.dst_endpoint == tunnel.TunnelEndpoint("198.51.100.2", port=0)
        assert frame.encrypted is False

    def test_encryption_is_refused(self, d04):
        with pytest.raises(ValueError, match="WireGuard"):
            tunnel.encapsulate(pkt(), encrypted=True, src_endpoint=SRC, dst_endpoint=DST)

    def test_endpoints_are_required(self, d04):
        with pytest.raises(ValueError, match="outer IPv4"):
            tunnel.encapsulate(pkt())
        with pytest.raises(ValueError, match="Invalid outer IPv4"):
            tunnel.encapsulate(pkt(), src_endpoint=tunnel.TunnelEndpoint("nope"), dst_endpoint=DST)

    def test_decapsulate_rejects_non_8over4(self, d04):
        with pytest.raises(ValueError, match="Not an 8-over-4"):
            tunnel.decapsulate(shim.build_ipv4(1, 2, b"x", protocol=17))
        with pytest.raises(ValueError):
            tunnel.decapsulate(b"8TO4\x00\x00\x00\x00")

    def test_is_8to4_frame(self, d04):
        assert tunnel.is_8to4_frame(tunnel.encapsulate(pkt(), src_endpoint=SRC, dst_endpoint=DST))
        assert not tunnel.is_8to4_frame(shim.build_ipv4(1, 2))
        assert not tunnel.is_8to4_frame(b"8TO4")

    def test_02_is_unchanged(self):
        raw = tunnel.encapsulate(pkt(), encrypted=True)
        assert raw.startswith(b"8TO4")
        assert tunnel.decapsulate(raw).encrypted and tunnel.is_8to4_frame(raw)


# --- fuzzer under -04 ------------------------------------------------------------------


class TestFuzzer04:
    def test_valid_packet_is_a_shim_packet(self, d04):
        raw = fuzzer.build_valid_packet(
            src_asn=64500, dst_asn=64501, payload=b"abc", ttl=9, protocol=6, tos=4
        )
        p = IPv8Packet.from_bytes(raw)
        assert (p.src.route_number, p.dst.route_number, p.ttl, p.protocol, p.tos, p.payload) == (
            64500,
            64501,
            9,
            6,
            4,
            b"abc",
        )

    def test_mutations_hit_the_04_fields(self, d04):
        import random

        rng = random.Random(1)
        base = fuzzer.build_valid_packet(payload=b"x" * 16)
        seen = Counter()
        for _ in range(400):
            data, desc = fuzzer.mutate_field(base, rng)
            seen[desc.split(":", 1)[1].split("=")[0]] += 1
            if "(system)" in desc:
                with pytest.raises(shim.PacketDropped):
                    IPv8Packet.from_bytes(data, verify=False)
            if desc.endswith("rsvd/cost_factor!=0"):
                assert IPv8Packet.from_bytes(data).payload == b"x" * 16  # ignored on receipt
            if desc.startswith("field_mutate:version="):
                with pytest.raises(shim.PacketDropped):
                    IPv8Packet.from_bytes(data, verify=False)
        assert {"version", "ihl", "total_length", "flags", "rn", "rsvd/cost_factor!"} <= set(seen)
        data, _ = fuzzer.mutate_checksum(base, rng)
        with pytest.raises(ChecksumMismatchError):
            IPv8Packet.from_bytes(data)

    def test_boundary_targets_shim_and_ipv4_offsets(self, d04):
        assert [fuzzer._address_offset(i) for i in range(4)] == [4, 24, 8, 28]
        assert fuzzer._ip() == 12 and fuzzer._hdr() == 32

    def test_parser_never_crashes(self, d04):
        result = fuzzer.Fuzzer(seed=11).run(count=3000)
        assert result.crashes == 0
        for case in fuzzer.Fuzzer(seed=12).generate_cases(2000):
            try:
                IPv8Packet.from_bytes(case.raw_bytes)
            except IPv8LabError:
                pass

    def test_deterministic_for_a_seed(self, d04):
        a = [c.raw_bytes for c in fuzzer.Fuzzer(seed=5).generate_cases(200)]
        b = [c.raw_bytes for c in fuzzer.Fuzzer(seed=5).generate_cases(200)]
        assert a == b

    def test_02_offsets(self):
        assert [fuzzer._address_offset(i) for i in range(4)] == [12, 16, 20, 24]
        assert fuzzer._ip() == 0 and fuzzer._hdr() == 28
        assert fuzzer.build_valid_packet()[0] == 0x87


# --- -02-only features ---------------------------------------------------------------


class TestDeprecation:
    def test_notices(self):
        for key, change in deprecation.CHANGES.items():
            text = deprecation.notice(key)
            assert (
                text.startswith(change.feature)
                and change.status in text
                and text.endswith("This follows -02.")
            )

    def test_warning_only_under_04(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            deprecation.warn_if_04("whois8")  # nothing under -02
        with (
            draft.use("04"),
            pytest.warns(deprecation.Draft04Warning, match="WHOIS8 is deprecated"),
        ):
            deprecation.warn_if_04("whois8")

    @pytest.mark.parametrize(
        ("factory", "match"),
        [
            (lambda: __import__("ipv8lab.whois8", fromlist=["x"]).WHOIS8Resolver(), "WHOIS8"),
            (lambda: __import__("ipv8lab.whois8_proto", fromlist=["x"]).WHOIS8Server(), "WHOIS8"),
            (lambda: __import__("ipv8lab.pvrst", fromlist=["x"]).PVRSTBridge("b1"), "PVRST"),
            (lambda: __import__("ipv8lab.prefix_enforce", fromlist=["x"]).PrefixEnforcer(), "/16"),
            (
                lambda: __import__("ipv8lab.ratelimit", fromlist=["x"]).RateLimiter(),
                "NIC rate limits",
            ),
        ],
    )
    def test_constructors_warn_under_04(self, factory, match):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            factory()  # silent under -02
        with draft.use("04"), pytest.warns(deprecation.Draft04Warning, match=match):
            factory()

    def test_compliance_warns_under_04(self):
        from ipv8lab import compliance

        tier = list(compliance.Tier)[0]
        with draft.use("04"), pytest.warns(deprecation.Draft04Warning, match="compliance"):
            try:
                compliance.check_compliance(tier, set())
            except TypeError:
                pass

    @pytest.mark.parametrize(
        ("args", "match"),
        [
            (["whois8", "--help"], "WHOIS8"),
            (["prefixenf", "--help"], "/16"),
            (["interop", "--help"], "127.127.0.0/16"),
            (["ilink", "--help"], "interior link"),
            (["cgnat", "--help"], "CGNAT"),
        ],
    )
    def test_cli_notice_goes_to_stderr(self, args, match):
        group = args[0]
        sub = runner.invoke(app, [group, "--help"])
        assert sub.exit_code == 0
        commands = [
            line.split()[1]
            for line in sub.stdout.splitlines()
            if line.startswith("│ ")
            and len(line.split()) > 1
            and not line.split()[1].startswith("-")
        ]
        assert commands
        result = runner.invoke(app, ["--draft", "04", group, commands[0], "--help"])
        assert result.exit_code == 0
        assert match in result.stderr and "[draft-04]" in result.stderr
        assert "[draft-04]" not in result.stdout
        quiet = runner.invoke(app, [group, commands[0], "--help"])
        assert quiet.stderr == ""

    def test_cli_json_on_stdout_stays_valid(self):
        args = ["prefixenf", "check", "64496.0.0.0.0", "16", "--json"]
        result = runner.invoke(app, ["--draft", "04", *args])
        assert result.exit_code == 0
        assert json.loads(result.stdout)["prefix_length"] == 16
        notices = [line for line in result.stderr.splitlines() if line.startswith("[draft-04]")]
        assert len(notices) == 1 and "/16" in notices[0]  # CLI notice and Python warning shown once
        assert "Draft04Warning" not in result.stderr
        plain = runner.invoke(app, args)
        assert plain.exit_code == 0 and plain.stderr == ""

    def test_cli_printer_passes_other_warnings_through(self):
        seen = []
        original = warnings.showwarning
        try:
            warnings.showwarning = lambda *a, **k: seen.append(str(a[0]))
            deprecation.install_cli_warning_printer()
            warnings.showwarning("plain", UserWarning, "f.py", 1)
            assert seen == ["plain"]
        finally:
            warnings.showwarning = original
