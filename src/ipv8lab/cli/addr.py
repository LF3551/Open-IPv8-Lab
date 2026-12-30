# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI commands for IPv8 address operations."""

import json
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ipv8lab.address import IPv8Address, asn_to_prefix_str, prefix_str_to_asn
from ipv8lab.draft import DRAFT_HELP, Draft, address_view_04, input_format, resolve
from ipv8lab.dump import address_summary
from ipv8lab.errors import IPv8LabError

from ipv8lab.cli._output import canonical_print

app = typer.Typer(no_args_is_help=True)
console = Console()


@app.command("parse")
def parse_address(
    address: str = typer.Argument(help="IPv8 address to parse."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
    asn_simplification: bool = typer.Option(
        True,
        "--asn-simplification/--no-asn-simplification",
        help="draft-04 only: write RNs with a zero leading octet as decimal integers (Section 3.5).",
    ),
) -> None:
    """Parse an IPv8 address (any notation) and display its components."""
    try:
        addr = IPv8Address.parse(address)
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    if resolve(draft) is Draft.D04:
        _show_address_04(address, addr, as_json=as_json, asn_simplification=asn_simplification)
        return

    if as_json:
        canonical_print(console, json.dumps(address_summary(address), indent=2))
        return

    fmt = input_format(address)

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()

    table.add_row("Input", Text(address))  # as typed, never rewritten
    table.add_row("Format", fmt)
    table.add_row("ASN", str(addr.asn))
    table.add_row("Routing prefix", addr.prefix_str)
    table.add_row("Host part", addr.host_str)
    table.add_row("Full notation", addr.full_notation)

    if addr.is_ipv4_compatible():
        table.add_row("Type", "IPv4-compatible")
    elif addr.is_internal_zone():
        table.add_row("Type", "Internal zone")

    canonical_print(console, table)


def _show_address_04(text: str, addr: IPv8Address, *, as_json: bool, asn_simplification: bool) -> None:
    view = address_view_04(addr, asn_simplification=asn_simplification)
    if as_json:
        canonical_print(console, json.dumps({"input": text, "format": input_format(text), "draft": "04", **view}, indent=2))
        return
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("Input", Text(text))  # as typed, never rewritten
    table.add_row("Format", input_format(text))
    table.add_row("Locator", view["locator"])
    table.add_row("Route Number", view["route_number"])
    table.add_row("Local Address", view["local_address"])
    table.add_row("Route space", view["route_space"])
    table.add_row("RN block", f"{view['rn_block']} ({view['rn_block_status']})")
    if "note" in view:
        table.add_row("Note", view["note"])
    canonical_print(console, table)


@app.command("encode-asn")
def encode_asn(asn: int = typer.Argument(help="ASN value (0-4294967295).")) -> None:
    """Convert an ASN to its 4-octet routing prefix."""
    try:
        prefix = asn_to_prefix_str(asn)
    except IPv8LabError as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("ASN", str(asn))
    table.add_row("Routing prefix", prefix)
    canonical_print(console, table)


@app.command("decode-prefix")
def decode_prefix(
    prefix: str = typer.Argument(help="4-octet routing prefix (e.g. 0.0.251.240)."),
) -> None:
    """Convert a 4-octet routing prefix back to an ASN."""
    try:
        asn = prefix_str_to_asn(prefix)
    except (IPv8LabError, ValueError) as exc:
        canonical_print(console, f"[red]Error:[/red] {exc}")
        raise typer.Exit(1)

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("Routing prefix", prefix)
    table.add_row("ASN", str(asn))
    canonical_print(console, table)
