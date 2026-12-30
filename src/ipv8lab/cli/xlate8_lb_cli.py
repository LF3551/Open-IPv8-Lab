# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for XLATE8 Even/Odd Load Balancing per Section 15.1."""

from __future__ import annotations

import json

import typer

from ipv8lab import deprecation

from ipv8lab.xlate8_lb import (
    EvenOddLB,
    LBStrategy,
    make_a8_pair,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("xlate8lb")

_lb: EvenOddLB | None = None


def _get_lb() -> EvenOddLB:
    global _lb
    if _lb is None:
        pair = make_a8_pair(64496, "10.0.0")
        _lb = EvenOddLB(pair=pair)
    return _lb


@app.command()
def init(
    asn: int = typer.Option(64496, help="Destination host ASN"),
    host_base: str = typer.Option("10.0.0", help="First 3 octets of host address"),
    strategy: str = typer.Option("round_robin", help="LB strategy: passthrough|round_robin|even_only|odd_only"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Initialise the Even/Odd load balancer."""
    global _lb
    pair = make_a8_pair(asn, host_base)
    _lb = EvenOddLB(pair=pair, strategy=LBStrategy(strategy))
    d = _lb.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"LB initialised: even={str(pair.even)} odd={str(pair.odd)}")
        canonical_echo(f"Strategy: {strategy}")


@app.command()
def connect(
    client: str = typer.Option("192.168.1.1", help="Client IPv4 address"),
    port: int = typer.Option(0, help="Client port"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Simulate a single connection through the LB."""
    lb = _get_lb()
    conn = lb.select(client_addr=client, client_port=port)
    d = {
        "client": conn.client_addr,
        "client_port": conn.client_port,
        "selected": str(conn.selected),
        "parity": conn.parity.value,
        "seq": conn.seq,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"→ {str(conn.selected)} ({conn.parity.value}) seq={conn.seq}")


@app.command()
def simulate(
    client: str = typer.Option("192.168.1.1", help="Client IPv4 address"),
    count: int = typer.Option(10, help="Number of connections"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Simulate multiple connections and show distribution."""
    lb = _get_lb()
    lb.reset()
    conns = lb.distribute(client_addr=client, count=count)
    data = [
        {"seq": c.seq, "selected": str(c.selected), "parity": c.parity.value}
        for c in conns
    ]
    if as_json:
        canonical_echo(json.dumps({"connections": data, "stats": lb.stats}))
    else:
        for c in conns:
            canonical_echo(f"  [{c.seq}] → {str(c.selected)} ({c.parity.value})")
        s = lb.stats
        canonical_echo(f"Total: {s['total']}  Even: {s['even']}  Odd: {s['odd']}")


@app.command()
def stats(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show current LB statistics."""
    lb = _get_lb()
    d = lb.stats
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Total: {d['total']}  Even: {d['even']}  Odd: {d['odd']}")


@app.command()
def status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show LB module status."""
    lb = _get_lb()
    d = lb.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Strategy: {lb.strategy.value}")
        canonical_echo(f"Even:     {str(lb.pair.even)}")
        canonical_echo(f"Odd:      {str(lb.pair.odd)}")
        s = lb.stats
        canonical_echo(f"Conns:    {s['total']} (even={s['even']}, odd={s['odd']})")
