# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for CGNAT Behaviour simulation per Section 15."""

from __future__ import annotations

import json

import typer

from ipv8lab import deprecation
from ipv8lab.address import IPv8Address
from ipv8lab.cgnat import CGNATEngine, CGNATViolation

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("cgnat")

_engine: CGNATEngine | None = None


def _get_engine() -> CGNATEngine:
    global _engine
    if _engine is None:
        _engine = CGNATEngine()
    return _engine


@app.command()
def init(
    asn: int = typer.Option(0, help="Operator ASN (0 = no ASN)"),
    pool_start: str = typer.Option("198.51.100.1", help="NAT pool start"),
    pool_end: str = typer.Option("198.51.100.254", help="NAT pool end"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Initialise the CGNAT engine."""
    global _engine
    _engine = CGNATEngine(operator_asn=asn, pool_start=pool_start, pool_end=pool_end)
    d = _engine.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"CGNAT initialised: ASN={asn} pool={pool_start}-{pool_end}")


@app.command()
def translate(
    address: str = typer.Argument(..., help="IPv8 address to translate"),
    port: int = typer.Option(0, help="Source port"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Translate an address through the CGNAT."""
    engine = _get_engine()
    addr = IPv8Address.parse(address)
    result = engine.translate(addr, src_port=port)
    d = {
        "original": str(result.original),
        "translated": str(result.translated),
        "violation": result.violation.value,
        "prefix_preserved": result.original.prefix_str == result.translated.prefix_str,
        "note": result.note,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Original:   {d['original']}")
        canonical_echo(f"Translated: {d['translated']}")
        canonical_echo(f"r.r.r.r preserved: {d['prefix_preserved']}")
        if result.violation != CGNATViolation.NONE:
            canonical_echo(f"VIOLATION: {result.violation.value} — {result.note}")


@app.command()
def validate(
    original: str = typer.Argument(..., help="Original address"),
    translated: str = typer.Argument(..., help="Translated address"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Validate that a translation preserved r.r.r.r."""
    engine = _get_engine()
    orig = IPv8Address.parse(original)
    trans = IPv8Address.parse(translated)
    v = engine.validate_translation(orig, trans)
    d = {"original": str(orig), "translated": str(trans), "violation": v.value}
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        if v == CGNATViolation.NONE:
            canonical_echo("OK — r.r.r.r preserved")
        else:
            canonical_echo(f"VIOLATION: {v.value}")


@app.command()
def bindings(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show active NAT bindings."""
    engine = _get_engine()
    data = [
        {
            "inside": str(b.inside),
            "outside": str(b.outside),
            "port_inside": b.port_inside,
            "port_outside": b.port_outside,
        }
        for b in engine.bindings
    ]
    if as_json:
        canonical_echo(json.dumps(data))
    else:
        if not data:
            canonical_echo("No active bindings.")
        else:
            for b in data:
                canonical_echo(f"  {b['inside']}:{b['port_inside']} → {b['outside']}:{b['port_outside']}")


@app.command()
def flush(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Flush all NAT bindings."""
    engine = _get_engine()
    n = engine.flush()
    if as_json:
        canonical_echo(json.dumps({"flushed": n}))
    else:
        canonical_echo(f"Flushed {n} binding(s).")


@app.command()
def status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show CGNAT engine status."""
    engine = _get_engine()
    d = engine.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"ASN:      {d['operator_asn']}")
        canonical_echo(f"Prefix:   {d['prefix']}")
        canonical_echo(f"Pool:     {d['pool']}")
        canonical_echo(f"Bindings: {d['active_bindings']}")
