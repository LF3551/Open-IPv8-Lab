# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Every command in the README and the docs runs, and shows draft-04 output.

The ``bash`` blocks of each page run in order in a fresh directory, with heredoc
files written as the page writes them. A command passes when it exits as the page
says (0, or ``# exits N``) and prints no -02 notation, unless it asks for
``--draft 02``. Lines that install software or start servers are skipped.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ipv8lab import draft
from ipv8lab.cli.main import app

ROOT = Path(__file__).resolve().parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), ROOT / "examples" / "README.md"]
OLD = re.compile(r"(?<![\w.-])((?:\d{1,3}\.){7}\d{1,3}|\d{1,10}(?:\.\d{1,3}){4})(?![\w.])")
SKIP = re.compile(
    r"^ipv8lab (dashboard|tui|udp run|docker (up|down|start|stop|run))\b"
    r"|^ipv8lab \S+ serve\b"
    r"|^ipv8lab bench\b"
)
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
BLOCK = re.compile(r"^```bash\n(.*?)^```", re.M | re.S)


def commands(page: Path) -> list[tuple[str, int, str | None]]:  # noqa: C901
    """(command, expected exit status, heredoc body) in page order; heredocs as ('cat > f', 0, body)."""
    out: list[tuple[str, int, str | None]] = []
    for block in BLOCK.findall(page.read_text()):
        lines = block.split("\n")
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            if line.startswith("cat > ") and "<<'EOF'" in line:
                end = lines.index("EOF", i)
                out.append((line, 0, "\n".join(lines[i + 1 : end]) + "\n"))
                i = end + 1
                continue
            if line.startswith("$ "):
                line = line[2:]
            if line.startswith("ipv8lab ") and not SKIP.search(line):
                found = re.search(r"# exits (\d+)", line)
                expected = int(found.group(1)) if found else 0
                command = line.split(" #")[0].split(" | ")[0].strip()
                if "-02 notation on input" in line:
                    command += " #02"
                out.append((command, expected, None))
            i += 1
    return out


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(ROOT)))
def test_documented_commands_run(page, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "examples").symlink_to(ROOT / "examples")
    monkeypatch.setenv("IPV8LAB_DRAFT", "04")
    monkeypatch.delenv("NO_COLOR", raising=False)
    from ipv8lab import deprecation
    from ipv8lab.cli import _state

    for group in _state.STATEFUL:  # every page starts with empty state
        module, _ = _state._module(group)
        for name, value in _state._DEFAULTS[group].items():
            setattr(module, name, value)
    monkeypatch.setattr(deprecation, "_printed", set())
    runner = CliRunner()
    failures = []
    for command, expected, body in commands(page):
        if body is not None:
            (tmp_path / command.split()[2]).write_text(body)
            continue
        allowed_02_input = command.endswith(" #02") or "--draft 02" in command
        command = command.removesuffix(" #02")
        args = shlex.split(command)[1:]
        if not allowed_02_input and OLD.search(command):
            failures.append(f"{command}: written in a -02 notation (use <RN>-<LA>, or --draft 02)")
        draft.set_current("04")
        result = runner.invoke(app, args)
        if result.exit_code != expected:
            failures.append(
                f"{command}: exit {result.exit_code} (expected {expected}): {result.output[-300:]}"
            )
            continue
        if "--draft" not in args:
            shown = "\n".join(
                line
                for line in result.output.splitlines()
                if not line.lstrip("│ ").startswith("Input")
            )
            old = OLD.findall(shown)
            if old:
                failures.append(f"{command}: -02 notation in the output: {old[:3]}")
            legacy = args[0] in LEGACY_GROUPS or (
                args[0] == "bgp8" and args[1:2] and args[1] in LEGACY_BGP8
            )
            terms = [
                line
                for line in shown.splitlines()
                if TERMS_02.search(line) and "draft-02" not in line
            ]
            if terms and not legacy:
                failures.append(f"{command}: -02 terms in the output: {terms[:2]}")
    assert not failures, "\n".join(failures)
