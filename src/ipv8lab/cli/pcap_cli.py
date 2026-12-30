# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI commands for PCAP export and Wireshark integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from ipv8lab import pcap04, shim
from ipv8lab.address import IPv8Address
from ipv8lab.draft import DRAFT_HELP, Draft, resolve
from ipv8lab.errors import IPv8LabError
from ipv8lab.packet import IPv8Packet
from ipv8lab.pcap_export import (
    PcapReader,
    PcapWriter,
    generate_lua_dissector,
    iv8cap_to_pcap,
)

from ipv8lab.cli._output import canonical_echo, canonical_print

app = typer.Typer(no_args_is_help=True)
console = Console()


@app.command("export")
def export_pcap(
    input_path: str = typer.Argument(help="Input .iv8cap file path."),
    output_path: str = typer.Argument(help="Output .pcap file path."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Convert an .iv8cap capture file to .pcap format."""
    inp = Path(input_path)
    if not inp.exists():
        canonical_print(console, f"[red]Error:[/red] File not found: {input_path}")
        raise typer.Exit(1)

    try:
        stats = iv8cap_to_pcap(inp, output_path)
    except (ValueError, OSError) as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    if as_json:
        canonical_echo(json.dumps({
            "input": input_path,
            "output": output_path,
            "packets": stats.packets,
            "bytes_total": stats.bytes_total,
            "file_size": stats.file_size,
        }, indent=2))
        return

    canonical_print(console, f"[green]✓[/green] Exported {stats.packets} packets to {output_path} ({stats.file_size} bytes)")


@app.command("inspect")
def inspect_pcap(
    path: str = typer.Argument(help="Path to .pcap file."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Inspect a .pcap file and show IPv8 packets."""
    p = Path(path)
    if not p.exists():
        canonical_print(console, f"[red]Error:[/red] File not found: {path}")
        raise typer.Exit(1)

    try:
        link_type, raw_records = pcap04.read_capture(p)
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)
    if link_type == pcap04.LINKTYPE_ETHERNET:
        _inspect_04(path, raw_records, as_json=as_json)
        return

    try:
        reader = PcapReader.from_file(p)
    except (ValueError, OSError) as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    if as_json:
        pkts = []
        for cap in reader.packets:
            pkts.append({
                "timestamp_ns": cap.timestamp_ns,
                "src": str(cap.packet.src),
                "dst": str(cap.packet.dst),
                "protocol": cap.packet.protocol,
                "ttl": cap.packet.ttl,
                "payload_size": len(cap.packet.payload),
            })
        canonical_echo(json.dumps({
            "file": path,
            "link_type": reader.link_type,
            "packets": pkts,
            "total": reader.packet_count,
        }, indent=2))
        return

    canonical_print(console, f"[bold]PCAP: {path}[/bold] (link_type={reader.link_type})")
    if not reader.packets:
        canonical_print(console, "[dim]No IPv8 packets found.[/dim]")
        return

    table = Table(box=None)
    table.add_column("#", style="bold")
    table.add_column("Time (ns)")
    table.add_column("Source", style="cyan")
    table.add_column("Destination", style="cyan")
    table.add_column("Proto")
    table.add_column("TTL")
    table.add_column("Payload")

    for i, cap in enumerate(reader.packets, 1):
        table.add_row(
            str(i), str(cap.timestamp_ns),
            str(cap.packet.src), str(cap.packet.dst),
            str(cap.packet.protocol), str(cap.packet.ttl),
            str(len(cap.packet.payload)) + "B",
        )
    canonical_print(console, table)


@app.command("write")
def write_pcap(
    output_path: str = typer.Argument(help="Output .pcap file path."),
    src: str = typer.Option("64496-10.0.1.1", "--src", help="Source IPv8 address."),
    dst: str = typer.Option("64497-10.0.1.1", "--dst", help="Destination IPv8 address."),
    payload: str = typer.Option("hello", "--payload", help="Packet payload."),
    count: int = typer.Option(1, "--count", "-n", help="Number of packets."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
    over4: bool = typer.Option(False, "--over4", help="draft-04 only: write 8-over-4 frames (IPv4 Protocol 253)."),
) -> None:
    """Write IPv8 packets directly to a .pcap file."""
    try:
        src_addr = IPv8Address.parse(src)
        dst_addr = IPv8Address.parse(dst)
    except (ValueError, TypeError, IPv8LabError) as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    if resolve(draft) is Draft.D04:
        _write_04(output_path, src_addr, dst_addr, payload.encode(), count=count, over4=over4, as_json=as_json)
        return

    writer = PcapWriter()
    for i in range(count):
        pkt = IPv8Packet(
            src=src_addr, dst=dst_addr,
            payload=payload.encode(),
            identification=i,
        )
        writer.add_packet(pkt, timestamp_ns=i * 1_000_000_000)

    stats = writer.save(output_path)

    if as_json:
        canonical_echo(json.dumps({
            "output": output_path,
            "packets": stats.packets,
            "bytes_total": stats.bytes_total,
            "file_size": stats.file_size,
        }, indent=2))
        return

    canonical_print(console, f"[green]✓[/green] Wrote {stats.packets} packets to {output_path} ({stats.file_size} bytes)")


def _inspect_04(path: str, raw_records: list[bytes], *, as_json: bool) -> None:
    decoded = [pcap04.decode_frame(r) for r in raw_records]
    if as_json:
        canonical_echo(
            json.dumps(
                {
                    "file": path,
                    "draft": "04",
                    "link_type": pcap04.LINKTYPE_ETHERNET,
                    "packets": [
                        {"index": i, "encapsulation": d.encapsulation, "source": d.source,
                         "destination": d.destination, "status": d.status}
                        for i, d in enumerate(decoded, 1)
                    ],
                },
                indent=2,
            )
        )
        return
    canonical_print(console, f"[bold]PCAP:[/bold] {path} (Ethernet, draft-04)")
    table = Table()
    for column in ("#", "Encapsulation", "Source", "Destination", "Status"):
        table.add_column(column)
    for i, d in enumerate(decoded, 1):
        table.add_row(str(i), d.encapsulation, d.source or "-", d.destination or "-", d.status)
    canonical_print(console, table)


def _split(addr: IPv8Address) -> tuple[int, int]:
    value = addr.to_int()
    return value >> 32, value & 0xFFFF_FFFF


def _write_04(
    output_path: str, src: IPv8Address, dst: IPv8Address, payload: bytes, *, count: int, over4: bool, as_json: bool
) -> None:
    try:
        frames = []
        for i in range(count):
            datagram = pcap04.udp_datagram(40000, 8008, payload)
            packet = shim.build(_split(src), _split(dst), datagram, identification=i & 0xFFFF)
            frames.append(
                pcap04.over4_frame(packet, 0xC6336401, 0xC6336402) if over4 else pcap04.native_frame(packet)
            )
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)
    stats = pcap04.write_frames(output_path, frames, interval_ns=1_000_000_000)
    info = {
        "output": output_path,
        "draft": "04",
        "link_type": "ethernet",
        "encapsulation": "8-over-4" if over4 else "native",
        "packets": stats.packets,
        "bytes_total": stats.bytes_total,
        "file_size": stats.file_size,
    }
    if as_json:
        canonical_echo(json.dumps(info, indent=2))
        return
    canonical_print(console, 
        f"[green]✓[/green] Wrote {stats.packets} draft-04 {info['encapsulation']} frames to {output_path} "
        f"({stats.file_size} bytes). Open with the --draft 04 dissector."
    )


@app.command("dissector")
def gen_dissector(
    output: str = typer.Option("", "--output", "-o", help="Output file path (default: stdout)."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
) -> None:
    """Generate a Wireshark Lua dissector (-02 header, or the -04 shim with --draft 04)."""
    lua = pcap04.generate_lua_dissector_04() if resolve(draft) is Draft.D04 else generate_lua_dissector()

    if output:
        Path(output).write_text(lua, encoding="utf-8")
        if as_json:
            canonical_echo(json.dumps({"output": output, "size": len(lua)}, indent=2))
        else:
            canonical_print(console, f"[green]✓[/green] Dissector written to {output}")
        return

    if as_json:
        canonical_echo(json.dumps({"dissector": lua}, indent=2))
    else:
        canonical_echo(lua)


@app.command("demo")
def run_demo(
    output: str = typer.Option("demo.pcap", "--output", "-o", help="Output .pcap file."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
) -> None:
    """Generate a demo .pcap with sample IPv8 packets."""
    if resolve(draft) is Draft.D04:
        stats, demo = pcap04.write_demo(output)
        if as_json:
            canonical_echo(
                json.dumps(
                    {
                        "output": output,
                        "draft": "04",
                        "packets": stats.packets,
                        "bytes_total": stats.bytes_total,
                        "file_size": stats.file_size,
                        "frames": [p.description for p in demo],
                    },
                    indent=2,
                )
            )
            return
        canonical_print(console, "[bold]PCAP Demo (draft-04)[/bold]")
        for i, p in enumerate(demo, 1):
            canonical_print(console, f"  #{i} {p.description}")
        canonical_print(console, f"\n[green]✓[/green] {stats.packets} packets → {output} ({stats.file_size} bytes)")
        canonical_print(console, "Open with: wireshark -X lua_script:ipv8_dissector_04.lua " + output)
        return

    writer = PcapWriter()

    packets_data = [
        ("64496.10.0.1.1", "64497.10.0.1.100", b"GET /index.html"),
        ("64497.10.0.1.100", "64496.10.0.1.1", b"HTTP/1.1 200 OK"),
        ("64496.10.0.1.1", "64498.10.0.2.50", b"DNS QUERY web.iv8"),
        ("64498.10.0.2.50", "64496.10.0.1.1", b"DNS REPLY 64499.10.0.1.42"),
        ("64496.10.0.1.1", "64499.10.0.1.42", b"CONNECT"),
        ("64499.10.0.1.42", "64496.10.0.1.1", b"ACK"),
    ]

    for i, (s, d, payload) in enumerate(packets_data):
        pkt = IPv8Packet(
            src=IPv8Address.parse(s),
            dst=IPv8Address.parse(d),
            payload=payload,
            identification=i + 1,
        )
        writer.add_packet(pkt, timestamp_ns=i * 500_000_000)

    stats = writer.save(output)

    if as_json:
        canonical_echo(json.dumps({
            "output": output,
            "packets": stats.packets,
            "bytes_total": stats.bytes_total,
            "file_size": stats.file_size,
        }, indent=2))
        return

    canonical_print(console, "[bold]PCAP Demo[/bold]")
    for i, (s, d, payload) in enumerate(packets_data, 1):
        canonical_print(console, f"  #{i} {s} → {d}: {payload.decode()}")
    canonical_print(console, f"\n[green]✓[/green] {stats.packets} packets → {output} ({stats.file_size} bytes)")
