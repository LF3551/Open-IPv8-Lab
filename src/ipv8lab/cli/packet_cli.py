# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI commands for IPv8 Lab packet operations."""

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from ipv8lab import locator, shim
from ipv8lab.address import IPv8Address
from ipv8lab.draft import DRAFT_HELP, Draft, resolve
from ipv8lab.dump import hexdump, packet_summary
from ipv8lab.errors import IPv8LabError
from ipv8lab.packet import IPv8Packet

from ipv8lab.cli._output import canonical_print

app = typer.Typer(no_args_is_help=True)
console = Console()


@app.command("build")
def build_packet(
    src: str = typer.Option(..., help="Source IPv8 address."),
    dst: str = typer.Option(..., help="Destination IPv8 address."),
    payload: str = typer.Option("", help="Payload string."),
    output: Optional[str] = typer.Option(None, "-o", "--output", help="Write packet to file."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
    ttl: int = typer.Option(64, help="draft-04 only: TTL of the inner IPv4 packet."),
    protocol: int = typer.Option(shim.PROTO_UDP, help="draft-04 only: IPv4 Protocol of the inner packet."),
) -> None:
    """Build an IPv8 packet: the -02 Lab header, or with --draft 04 the shim and IPv4 packet."""
    try:
        src_addr = IPv8Address.parse(src)
        dst_addr = IPv8Address.parse(dst)
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    if resolve(draft) is Draft.D04:
        _build_04(src_addr, dst_addr, payload.encode(), output=output, as_json=as_json, ttl=ttl, protocol=protocol)
        return

    pkt = IPv8Packet(src=src_addr, dst=dst_addr, payload=payload.encode())
    raw = pkt.to_bytes()

    if as_json:
        info = packet_summary(pkt)
        info["total_size"] = len(raw)
        canonical_print(console, json.dumps(info, indent=2))
    else:
        table = Table(show_header=False, box=None, pad_edge=False)
        table.add_column(style="bold cyan", min_width=20)
        table.add_column()
        table.add_row("Source", str(src_addr))
        table.add_row("Destination", str(dst_addr))
        table.add_row("Payload length", f"{len(pkt.payload)} bytes")
        table.add_row("Total size", f"{len(raw)} bytes")
        table.add_row("Checksum", f"0x{pkt.checksum:08X}")
        canonical_print(console, table)

    if output:
        Path(output).write_bytes(raw)
        canonical_print(console, f"[green]Written to {output}[/green]")


def _split(addr: IPv8Address) -> tuple[int, int]:
    value = addr.to_int()
    return value >> 32, value & 0xFFFF_FFFF


def _packet_view_04(pkt: shim.IPv8Packet) -> dict:
    header = pkt.header
    payload = pkt.ipv4[header.header_length : header.total_length]
    return {
        "draft": "04",
        "version": pkt.shim.version,
        "source": locator.render_locator(*pkt.source),
        "destination": locator.render_locator(*pkt.destination),
        "ipv4_compatible": pkt.is_ipv4_compatible,
        "ttl": header.ttl,
        "protocol": header.protocol,
        "ipv4_checksum": f"0x{header.checksum:04X}",
        "payload_length": len(payload),
        "payload": payload.decode(errors="replace"),
        "total_size": shim.SHIM_LEN + len(pkt.ipv4),
        "shim_hex": pkt.shim.pack().hex(),
    }


def _print_view_04(view: dict) -> None:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("Format", "draft-04: 12-octet shim + IPv4 packet")
    table.add_row("Shim", view["shim_hex"])
    table.add_row("Version", str(view["version"]))
    table.add_row("Source", view["source"])
    table.add_row("Destination", view["destination"])
    if view["ipv4_compatible"]:
        table.add_row("Note", "Destination RN 0: IPv4-Compatible Form, delivered as plain IPv4")
    table.add_row("TTL", str(view["ttl"]))
    table.add_row("Protocol", str(view["protocol"]))
    table.add_row("IPv4 checksum", view["ipv4_checksum"])
    table.add_row("Payload length", f"{view['payload_length']} bytes")
    table.add_row("Total size", f"{view['total_size']} bytes")
    canonical_print(console, table)


def _build_04(
    src: IPv8Address, dst: IPv8Address, payload: bytes, *, output: Optional[str], as_json: bool, ttl: int, protocol: int
) -> None:
    try:
        raw = shim.build(_split(src), _split(dst), payload, ttl=ttl, protocol=protocol)
        view = _packet_view_04(shim.receive(raw))
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)
    if as_json:
        canonical_print(console, json.dumps(view, indent=2))
    else:
        _print_view_04(view)
    if output:
        Path(output).write_bytes(raw)
        canonical_print(console, f"[green]Written to {output}[/green]")


@app.command("parse")
def parse_packet(
    file: str = typer.Argument(help="Path to a binary packet file."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
) -> None:
    """Parse an IPv8 packet from a binary file (-02 Lab header, or the -04 shim with --draft 04)."""
    path = Path(file)
    if not path.exists():
        canonical_print(console, f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(1)

    raw = path.read_bytes()
    if resolve(draft) is Draft.D04:
        try:
            view = _packet_view_04(shim.receive(raw))
        except shim.PacketDropped as exc:
            canonical_print(console, f"[yellow]Dropped:[/yellow] {exc}")
            raise typer.Exit(2)
        except IPv8LabError as exc:
            canonical_print(console, f"[red]Error:[/red] {exc}")
            raise typer.Exit(1)
        if as_json:
            canonical_print(console, json.dumps(view, indent=2))
        else:
            _print_view_04(view)
        return

    try:
        pkt = IPv8Packet.from_bytes(raw)
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    if as_json:
        canonical_print(console, json.dumps(packet_summary(pkt), indent=2))
        return

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("Version", str(pkt.version))
    table.add_row("TTL", str(pkt.ttl))
    table.add_row("Protocol", str(pkt.protocol))
    table.add_row("Flags", str(pkt.flags))
    table.add_row("Source", str(pkt.src))
    table.add_row("Destination", str(pkt.dst))
    table.add_row("Payload length", f"{len(pkt.payload)} bytes")
    table.add_row("Checksum", f"0x{pkt.checksum:08X}")
    table.add_row("Payload", pkt.payload.decode(errors="replace"))
    canonical_print(console, table)


@app.command("dump")
def dump_packet(
    file: str = typer.Argument(help="Path to a binary packet file."),
) -> None:
    """Hex dump of a binary IPv8 Lab packet file."""
    path = Path(file)
    if not path.exists():
        canonical_print(console, f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(1)

    raw = path.read_bytes()
    canonical_print(console, f"[bold]File:[/bold] {file}  ({len(raw)} bytes)")
    canonical_print(console, )
    canonical_print(console, hexdump(raw))
