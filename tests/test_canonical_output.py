# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""draft-thain-ipv8-04 Section 3: implementations MUST emit the canonical form on output.

A guard over the CLI: under -04 no command may print an address in a -02 notation.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ipv8lab import draft
from ipv8lab.cli.main import app
from ipv8lab.dump import canonical, canonical_text

pytestmark = pytest.mark.draft02  # each test picks its revision

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
OLD = re.compile(r"(?<![\w.-])((?:\d{1,3}\.){7}\d{1,3}|\d{1,10}(?:\.\d{1,3}){4})(?![\w.])")


class TestCanonicalText:
    def test_rewrites_under_04(self):
        with draft.use("04"):
            assert canonical_text("To: 64497.198.51.100.7") == "To: 64497-198.51.100.7"
            assert (
                canonical_text("0.0.251.240.10.0.0.1 → 127.2.0.0.10.0.1.254")
                == "64496-10.0.0.1 → 127.2.0.0-10.0.1.254"
            )
            assert canonical_text("  64497.0.0.0.0/8 — 2") == "  64497-0.0.0.0/8 — 2"
            assert (
                canonical_text("[green]✓[/green] 64496.10.0.0.1")
                == "[green]✓[/green] 64496-10.0.0.1"
            )

    def test_leaves_other_text_alone(self):
        with draft.use("04"):
            for text in (
                "10.0.0.1",
                "v1.2.3",
                "2026.12.30",
                "a64496.10.0.0.1",
                "64496.10.0.0.1.5",
            ):
                assert canonical_text(text) == text

    def test_nothing_changes_under_02(self):
        with draft.use("02"):
            assert canonical_text("To: 64497.198.51.100.7") == "To: 64497.198.51.100.7"

    def test_canonical(self):
        with draft.use("04"):
            assert canonical("64496.10.0.0.1/24") == "64496-10.0.0.1/24"
            assert canonical("not an address") == "not an address"


COMMANDS = [
    ["route", "simulate", "--config", str(EXAMPLES / "two_asn_demo.yaml")],
    ["route", "simulate", "--config", str(EXAMPLES / "three_asn_mesh.yaml")],
    [
        "route",
        "simulate",
        "--config",
        str(EXAMPLES / "two_asn_demo.yaml"),
        "--dst",
        "0.0.251.241.198.51.100.7",
    ],
    ["bgp8", "demo"],
    ["xlate8lb", "simulate"],
    ["interop", "demo"],
    ["rineprot", "check", "200.1.1.1-10.0.0.1"],
    ["multizone", "demo"],
    ["traceroute", "demo"],
    [
        "packet",
        "build",
        "--src",
        "64496.10.0.0.1",
        "--dst",
        "0.0.251.243.10.0.0.2",
        "--payload",
        "hi",
    ],
    ["addr", "parse", "64496.10.0.0.1"],
    ["xlate8", "demo"],
    ["nat8", "demo"],
    ["zone", "status"],
    ["cgnat", "init"],
    ["ilinkprot", "bgp8", "64496.222.0.0.1"],
    ["arp8", "discover", "64496.10.0.0.1"],
    ["ilink", "validate", "64496.222.0.0.1"],
    ["ilink", "summary", "64496", "--json"],
    ["route8", "demo"],
    ["acl8", "demo"],
    ["zs", "xlate8"],
    ["zs", "pair"],
    ["bgp8x", "suntzu-demo"],
    ["bgp8", "encode", "1115169-10.10.8.0/24"],
    ["spaceprot", "adv", "127.1.1.1"],
    ["traceroute", "support8"],
    ["pcap", "demo", "-o", "/dev/null"],
]


@pytest.mark.parametrize("args", COMMANDS, ids=lambda a: " ".join(a[:2]))
def test_cli_emits_the_canonical_form_under_04(args, monkeypatch):
    monkeypatch.setenv("IPV8LAB_DRAFT", "04")
    draft.set_current("04")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    shown = "\n".join(line for line in result.output.splitlines() if not line.startswith("Input"))
    found = OLD.findall(shown)  # the Input row echoes what was typed
    assert found == [], f"-02 notation in the output of {' '.join(args)}: {found[:3]}"


def test_addr_parse_shows_the_locator_for_02_input(monkeypatch):
    monkeypatch.setenv("IPV8LAB_DRAFT", "04")
    draft.set_current("04")
    out = CliRunner().invoke(app, ["addr", "parse", "64496.10.0.0.1"]).output
    assert re.search(r"^Locator\s+64496-10\.0\.0\.1", out, re.M)


def _help_pages():
    import typer.main

    root = typer.main.get_command(app)
    pages = [[]]
    for name, group in root.commands.items():
        pages.append([name])
        for sub in getattr(group, "commands", {}):
            pages.append([name, sub])
    return pages


@pytest.mark.parametrize("args", _help_pages(), ids=lambda a: " ".join(a) or "ipv8lab")
def test_help_uses_the_canonical_form(args, monkeypatch):
    """Defaults and examples in --help are output too."""
    monkeypatch.setenv("COLUMNS", "200")
    result = CliRunner().invoke(app, [*args, "--help"])
    assert result.exit_code == 0
    assert OLD.findall(result.output) == [], result.output


TERMS_02 = re.compile(
    r"ASN prefix|routing prefix|Tier 1|Tier 2|two-tier|host part|28-byte|28-octet|8to4", re.I
)
LEGACY_GROUPS = {
    "zone",
    "xlate8",
    "xlate8lb",
    "cf",
    "route",
    "rineprot",
    "ilinkprot",
    "vpc",
    "whois8",
    "prefixenf",
    "interop",
    "ilink",
    "cgnat",
    "arp8",
    "multizone",
    "mtls",
    "nat8",
}
LEGACY_BGP8 = {
    "init",
    "add-peer",
    "advertise",
    "withdraw",
    "select",
    "rib",
    "peers",
    "status",
    "demo",
}


@pytest.mark.parametrize("args", _help_pages(), ids=lambda a: " ".join(a) or "ipv8lab")
def test_help_of_04_commands_uses_04_terms(args, monkeypatch):
    """-02 vocabulary appears only where the help says the group is a draft-02 model."""
    if args and (
        args[0] in LEGACY_GROUPS or (args[0] == "bgp8" and args[1:2] and args[1] in LEGACY_BGP8)
    ):
        return
    monkeypatch.setenv("COLUMNS", "200")
    output = CliRunner().invoke(app, [*args, "--help"]).output
    lines = [
        line for line in output.splitlines() if TERMS_02.search(line) and "draft-02" not in line
    ]
    assert lines == [], lines
