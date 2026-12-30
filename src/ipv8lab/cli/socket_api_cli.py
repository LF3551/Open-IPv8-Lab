# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for the socket API compatibility mock (AF_INET8 = 46, draft-04 Section 7.6)."""

from __future__ import annotations

import json

import typer

from ipv8lab.address import IPv8Address
from ipv8lab.socket_api import (
    AF_INET,
    AF_INET8,
    CompatLayer,
    SockaddrIn8,
    SocketType,
    create_socket,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.command()
def info(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show AF_INET8 and sockaddr_in8 definition."""
    fields = [
        {"name": "sin8_family", "type": "sa_family_t", "description": "AF_INET8"},
        {"name": "sin8_port", "type": "in_port_t", "description": "port number"},
        {"name": "sin8_asn", "type": "uint32_t", "description": "Route Number (upper 32 bits)"},
        {"name": "sin8_addr", "type": "struct in_addr", "description": "Local Address (IPv4)"},
    ]
    data: dict[str, object] = {
        "AF_INET": AF_INET,
        "AF_INET8": AF_INET8,
        "sockaddr_in8_fields": fields,
    }
    if as_json:
        canonical_echo(json.dumps(data))
    else:
        canonical_echo(f"AF_INET  = {AF_INET}")
        canonical_echo(f"AF_INET8 = {AF_INET8}")
        canonical_echo()
        canonical_echo("struct sockaddr_in8 {")
        for f in fields:
            canonical_echo(f"    {f['type']:<16} {f['name']:<16} /* {f['description']} */")
        canonical_echo("};")


@app.command()
def create(
    address: str = typer.Argument(..., help="IPv8 address (e.g. 64496-10.0.0.1)"),
    port: int = typer.Option(0, help="Port number"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Create a sockaddr_in8 from an IPv8 address."""
    addr = IPv8Address.parse(address)
    sa8 = SockaddrIn8.from_ipv8_address(addr, port=port)
    if as_json:
        canonical_echo(json.dumps(sa8.to_dict()))
    else:
        canonical_echo(f"sin8_family = {sa8.sin8_family} (AF_INET8)")
        canonical_echo(f"sin8_port   = {sa8.sin8_port}")
        canonical_echo(f"sin8_asn    = {sa8.sin8_asn}")
        canonical_echo(f"sin8_addr   = {sa8.sin8_addr}")


@app.command()
def upgrade(
    host: str = typer.Argument(..., help="IPv4 host address"),
    port: int = typer.Option(80, help="Port number"),
    asn: int = typer.Option(0, help="Default ASN for compat layer"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Upgrade a legacy (host, port) to sockaddr_in8 via compat layer."""
    compat = CompatLayer(default_asn=asn)
    sa8 = compat.upgrade_connect((host, port))
    if as_json:
        canonical_echo(json.dumps(sa8.to_dict()))
    else:
        canonical_echo(f"Legacy:   ({host}, {port})")
        canonical_echo(f"Upgraded: sin8_asn={sa8.sin8_asn} sin8_addr={sa8.sin8_addr} sin8_port={sa8.sin8_port}")


@app.command()
def simulate(
    src: str = typer.Argument(..., help="Source IPv8 address"),
    dst: str = typer.Argument(..., help="Destination IPv8 address"),
    port: int = typer.Option(443, help="Destination port"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Simulate a socket connect/send/close cycle."""
    src_addr = IPv8Address.parse(src)
    dst_addr = IPv8Address.parse(dst)

    sock = create_socket(family=AF_INET8, default_asn=src_addr.asn)

    sa_local = SockaddrIn8.from_ipv8_address(src_addr, port=0)
    sa_remote = SockaddrIn8.from_ipv8_address(dst_addr, port=port)

    sock.bind(sa_local)
    sock.connect(sa_remote)
    sock.send(b"GET / HTTP/1.1\r\n\r\n")
    sock.recv()
    sock.close()

    events = [
        {
            "action": e.action,
            "family": e.family,
            "address": e.address.to_dict() if isinstance(e.address, SockaddrIn8) else None,
        }
        for e in sock.events
    ]
    if as_json:
        canonical_echo(json.dumps(events))
    else:
        for e in sock.events:
            addr_s = ""
            if e.address and isinstance(e.address, SockaddrIn8):
                addr_s = f" → {e.address.sin8_asn}.{e.address.sin8_addr}:{e.address.sin8_port}"
            canonical_echo(f"  {e.action:<10}{addr_s}")


@app.command()
def status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show Socket API module status."""
    data = {
        "module": "socket_api",
        "spec": "draft-thain-ipv8-04 Section 7.6 (AF_INET8); struct layout: implementation guidance",
        "AF_INET8": AF_INET8,
        "sock_types": [t.name for t in SocketType],
    }
    if as_json:
        canonical_echo(json.dumps(data))
    else:
        canonical_echo(f"Module: {data['module']}")
        canonical_echo(f"Spec:   {data['spec']}")
        canonical_echo(f"AF_INET8 = {AF_INET8}")
