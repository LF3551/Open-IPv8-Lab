# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI commands for packet capture and replay."""

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from ipv8lab.capture import PacketCapture
from ipv8lab.dump import packet_summary

from ipv8lab.cli._output import canonical_print

app = typer.Typer(no_args_is_help=True)
console = Console()


@app.command("read")
def read_capture(
    file: str = typer.Argument(help="Path to a .iv8cap capture file."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Read and display packets from a capture file."""
    path = Path(file)
    if not path.exists():
        canonical_print(console, f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(1)

    cap = PacketCapture.load(path)

    if as_json:
        items = []
        for ts, pkt in cap.replay():
            info = packet_summary(pkt)
            info["timestamp_ns"] = ts
            items.append(info)
        canonical_print(console, json.dumps(items, indent=2))
        return

    canonical_print(console, f"[bold]Capture:[/bold] {file}")
    canonical_print(console, f"[bold]Packets:[/bold] {cap.count}")
    canonical_print(console, )

    for i, (ts, pkt) in enumerate(cap.replay(), 1):
        ts_ms = ts / 1_000_000
        table = Table(
            title=f"Packet #{i}  (t={ts_ms:.3f} ms)",
            show_header=False,
            box=None,
            pad_edge=False,
        )
        table.add_column(style="bold cyan", min_width=20)
        table.add_column()
        table.add_row("Source", str(pkt.src))
        table.add_row("Destination", str(pkt.dst))
        table.add_row("Protocol", str(pkt.protocol))
        table.add_row("Payload", pkt.payload.decode(errors="replace"))
        canonical_print(console, table)
        canonical_print(console, )


@app.command("info")
def capture_info(
    file: str = typer.Argument(help="Path to a .iv8cap capture file."),
) -> None:
    """Show summary info about a capture file."""
    path = Path(file)
    if not path.exists():
        canonical_print(console, f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(1)

    cap = PacketCapture.load(path)
    packets = cap.replay()

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("File", file)
    table.add_row("Packets", str(cap.count))
    if packets:
        duration_ms = (packets[-1][0] - packets[0][0]) / 1_000_000
        table.add_row("Duration", f"{duration_ms:.3f} ms")
    canonical_print(console, table)


@app.command("demo")
def capture_demo(
    output: str = typer.Option("trace.iv8cap", "-o", "--output", help="Where to write the capture."),
) -> None:
    """Write a small .iv8cap capture: a request and its reply between two Route Numbers."""
    from ipv8lab.address import IPv8Address
    from ipv8lab.packet import IPv8Packet

    a, b = IPv8Address.parse("64496-10.0.1.1"), IPv8Address.parse("64497-10.0.1.100")
    cap = PacketCapture()
    cap.start()
    for src, dst, payload in ((a, b, b"request"), (b, a, b"reply"), (a, b, b"ack")):
        cap.capture(IPv8Packet(src=src, dst=dst, payload=payload))
    cap.save(output)
    canonical_print(console, f"[green]Wrote {cap.count} packets to {output}[/green]")
