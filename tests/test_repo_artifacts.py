# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""The captures and dissectors in the repository root.

``demo.pcap`` and ``ipv8_dissector_04.lua`` are what ``ipv8lab pcap demo`` and ``ipv8lab pcap
dissector`` write under -04, the default; ``demo_02.pcap`` and ``ipv8_dissector_02.lua`` are the
same commands under ``--draft 02``. Tests marked ``wireshark`` open each pair with a real tshark.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ipv8lab.cli.main import app

pytestmark = pytest.mark.draft02  # each test names its revision

ROOT = Path(__file__).resolve().parent.parent
PAIRS = [
    ("04", "demo.pcap", "ipv8_dissector_04.lua"),
    ("02", "demo_02.pcap", "ipv8_dissector_02.lua"),
]
TSHARK = shutil.which("tshark")


def _generate(tmp_path: Path, revision: str, *args: str) -> bytes:
    out = tmp_path / f"out-{revision}"
    result = CliRunner().invoke(app, ["--draft", revision, "pcap", *args, "-o", str(out)])
    assert result.exit_code == 0, result.output
    return out.read_bytes()


@pytest.mark.parametrize(("revision", "capture", "dissector"), PAIRS)
def test_root_files_match_the_generators(tmp_path, revision, capture, dissector):
    assert (ROOT / capture).read_bytes() == _generate(tmp_path, revision, "demo")
    assert (ROOT / dissector).read_bytes() == _generate(tmp_path, revision, "dissector")


@pytest.mark.skipif(TSHARK is None, reason="tshark is not installed")
@pytest.mark.wireshark
@pytest.mark.parametrize(("revision", "capture", "dissector"), PAIRS)
def test_tshark_decodes_every_frame_of_each_pair(tmp_path, revision, capture, dissector):
    assert TSHARK is not None
    # Byte-for-byte copies: tshark on the CI runner may not read files under the checkout.
    for name in (capture, dissector):
        shutil.copyfile(ROOT / name, tmp_path / name)
    result = subprocess.run(
        [
            TSHARK,
            "-X",
            f"lua_script:{tmp_path / dissector}",
            "-r",
            str(tmp_path / capture),
            "-T",
            "fields",
            "-e",
            "frame.protocols",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    frames = result.stdout.split()
    assert len(frames) >= 4
    assert all("ipv8" in frame.split(":") for frame in frames), frames
