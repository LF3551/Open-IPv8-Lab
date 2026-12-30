#!/usr/bin/env python3
# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Render the README demo GIFs from real ``ipv8lab`` runs.

    python scripts/make_demo_gifs.py            # writes assets/demo-*.gif

Each scene types a command and shows its actual output, with Rich's colours, in a
dark terminal theme. Re-run it whenever the CLI output changes. Needs Pillow and the
Liberation Mono font (FreeMono is used for glyphs Liberation Mono lacks).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
FONT_DIR = Path("/usr/share/fonts/truetype")
REGULAR = FONT_DIR / "liberation/LiberationMono-Regular.ttf"
BOLD = FONT_DIR / "liberation/LiberationMono-Bold.ttf"
FALLBACK = FONT_DIR / "freefont/FreeMono.ttf"
FALLBACK_BOLD = FONT_DIR / "freefont/FreeMonoBold.ttf"

WIDTH, HEIGHT = 790, 806
PAD = 12
SIZE = 12
LINE = 16
COLUMNS = 104  # what the commands are told; the screen holds 106 columns at this size
ROWS = (HEIGHT - 2 * PAD) // LINE

BG = (40, 44, 52)
FG = (171, 178, 191)
PROMPT = (152, 195, 121)
PALETTE = {  # One Dark-like ANSI colours, normal then bright
    30: (92, 99, 112),
    31: (224, 108, 117),
    32: (152, 195, 121),
    33: (229, 192, 123),
    34: (97, 175, 239),
    35: (198, 120, 221),
    36: (86, 182, 194),
    37: (220, 223, 228),
    90: (127, 132, 142),
    91: (240, 128, 136),
    92: (166, 226, 132),
    93: (240, 210, 140),
    94: (120, 190, 250),
    95: (210, 140, 230),
    96: (120, 210, 220),
    97: (255, 255, 255),
}
SGR = re.compile(r"\x1b\[([0-9;]*)m")

Span = tuple[str, tuple[int, int, int], bool]  # text, colour, bold


def run(command: str, workdir: str) -> str:
    env = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "IPV8LAB_DRAFT")}
    env.update(FORCE_COLOR="1", COLUMNS=str(COLUMNS), TERM="xterm-256color")
    done = subprocess.run(
        command, shell=True, cwd=workdir, env=env, capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        sys.exit(f"{command!r} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def wrap(spans: list[Span], width: int = COLUMNS) -> list[list[Span]]:
    """Wrap one line of spans at *width* characters, at the last space where there is one."""
    chars = [(ch, colour, bold) for text, colour, bold in spans for ch in text]
    rows: list[list[Span]] = []
    while len(chars) > width:
        cut = width
        space = max((k for k in range(width) if chars[k][0] == " "), default=-1)
        if space > width // 2:
            cut = space + 1
        rows.append(_spans(chars[:cut]))
        chars = chars[cut:]
    rows.append(_spans(chars))
    return rows


def _spans(chars: list[tuple[str, tuple[int, int, int], bool]]) -> list[Span]:
    out: list[Span] = []
    for ch, colour, bold in chars:
        if out and out[-1][1:] == (colour, bold):
            out[-1] = (out[-1][0] + ch, colour, bold)
        else:
            out.append((ch, colour, bold))
    return out


def parse(line: str) -> list[Span]:
    """ANSI SGR text into coloured spans (foreground colours and bold only)."""
    spans: list[Span] = []
    colour, bold, pos = FG, False, 0
    for m in SGR.finditer(line):
        if m.start() > pos:
            spans.append((line[pos : m.start()], colour, bold))
        for code in [int(c) for c in m.group(1).split(";") if c] or [0]:
            if code == 0:
                colour, bold = FG, False
            elif code == 1:
                bold = True
            elif code == 22:
                bold = False
            elif code == 39:
                colour = FG
            elif code in PALETTE:
                colour = PALETTE[code]
        pos = m.end()
    if pos < len(line):
        spans.append((line[pos:], colour, bold))
    return spans


class Screen:
    def __init__(self) -> None:
        self.fonts = {
            False: ImageFont.truetype(str(REGULAR), SIZE),
            True: ImageFont.truetype(str(BOLD), SIZE),
        }
        self.fallback = {
            False: ImageFont.truetype(str(FALLBACK), SIZE),
            True: ImageFont.truetype(str(FALLBACK_BOLD), SIZE),
        }
        self.cell = self.fonts[False].getlength("M")
        notdef = self.fonts[False].getmask("\uffff").getbbox()
        self.missing = {
            ch for ch in "✓✗╭╮╰╯━┏┓┗┛" if self.fonts[False].getmask(ch).getbbox() == notdef
        }
        self.lines: list[list[Span]] = []

    def frame(self, cursor: bool = True) -> Image.Image:
        img = Image.new("RGB", (WIDTH, HEIGHT), BG)
        draw = ImageDraw.Draw(img)
        shown = self.lines[-ROWS:]
        for row, spans in enumerate(shown):
            x, y = PAD, PAD + row * LINE
            for text, colour, bold in spans:
                for ch in text:
                    font = self.fallback[bold] if ch in self.missing else self.fonts[bold]
                    draw.text((x, y), ch, font=font, fill=colour)
                    x += self.cell
        if cursor:
            row = min(len(self.lines), ROWS) - 1
            last = shown[-1] if shown else []
            x = PAD + sum(len(t) for t, _, _ in last) * self.cell
            draw.rectangle(
                [x, PAD + row * LINE + 2, x + self.cell - 1, PAD + row * LINE + LINE - 1], fill=FG
            )
        return img


def scene(commands: list[str], out: Path) -> None:
    screen = Screen()
    frames: list[Image.Image] = []
    durations: list[int] = []
    with tempfile.TemporaryDirectory() as workdir:
        for command in commands:
            start = len(screen.lines)
            for end in range(4, len(command) + 4, 4):
                del screen.lines[start:]
                screen.lines.extend(wrap([("$ ", PROMPT, True), (command[:end], FG, False)]))
                frames.append(screen.frame())
                durations.append(45)
            frames.append(screen.frame())
            durations.append(400)
            output = run(command, workdir).rstrip("\n")
            for line in output.split("\n"):
                screen.lines.extend(wrap(parse(line)))
            screen.lines.append([])
            frames.append(screen.frame(cursor=False))
            durations.append(2200)
    durations[-1] = 4000
    frames[0].save(
        out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True
    )
    print(f"{out.relative_to(ROOT)}: {len(frames)} frames, {out.stat().st_size // 1024} KiB")


def main() -> None:
    scene(
        [
            "ipv8lab addr parse 64496-192.0.2.1",
            'ipv8lab packet build --src 64496-10.0.0.1 --dst 64499-10.0.0.2 --payload "Hi IPv8" -o demo.bin',
            "ipv8lab packet dump demo.bin",
        ],
        ROOT / "assets/demo-overview.gif",
    )
    scene(
        [
            "ipv8lab traceroute support8",
            "ipv8lab spaceprot adv 127.1.1.1",
            "ipv8lab spaceprot adv 222.1.1.1 --agreed 222.1.1.1",
        ],
        ROOT / "assets/demo-traceroute.gif",
    )


if __name__ == "__main__":
    main()
