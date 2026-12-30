# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI commands for routing simulation."""

from pathlib import Path

import typer

from ipv8lab import deprecation
from rich.console import Console

from ipv8lab.errors import IPv8LabError
from ipv8lab.simulator import NetworkSimulator

from ipv8lab.cli._output import canonical_print

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("route")
console = Console()


@app.command("simulate")
def simulate(
    config: str = typer.Option(..., "--config", "-c", help="Path to YAML network config."),
    src: str = typer.Option(None, help="Source node name (default: first host node)."),
    dst: str = typer.Option(None, help="Destination address (default: second host address)."),
    payload: str = typer.Option("hello", help="Payload string."),
) -> None:
    """Run a routing simulation from a YAML config file."""
    path = Path(config)
    if not path.exists():
        canonical_print(console, f"[red]Error:[/red] Config not found: {config}")
        raise typer.Exit(1)

    try:
        sim = NetworkSimulator.load_config(path)
    except Exception as exc:
        canonical_print(console, f"[red]Error loading config:[/red] {exc}")
        raise typer.Exit(1)

    # Auto-detect src / dst if not provided
    host_nodes = [
        n for n in sim.nodes.values() if not n.name.startswith("router")
    ]
    if src is None:
        if not host_nodes:
            canonical_print(console, "[red]No host nodes found in config.[/red]")
            raise typer.Exit(1)
        src = host_nodes[0].name

    if dst is None:
        if len(host_nodes) < 2:
            canonical_print(console, "[red]Need at least 2 host nodes for auto-detect.[/red]")
            raise typer.Exit(1)
        dst = host_nodes[1].address.asn_notation

    canonical_print(console, f"[bold]Network:[/bold] {sim.name}")
    canonical_print(console, f"[bold]From:[/bold] {src} → [bold]To:[/bold] {dst}")
    canonical_print(console, f"[bold]Destination:[/bold] {dst}")
    canonical_print(console, f"[bold]Payload:[/bold] {payload}")
    canonical_print(console, )

    try:
        trace = sim.send(src, dst, payload)
    except (IPv8LabError, KeyError) as exc:
        canonical_print(console, f"[red]Simulation error:[/red] {exc}")
        raise typer.Exit(1)

    canonical_print(console, "[bold green]Trace:[/bold green]")
    delivered_to: str = ""
    delivered_payload: str = ""
    for line in trace:
        if line.startswith("delivered:"):
            parts = line.split(":", 2)
            delivered_to = parts[1] if len(parts) > 1 else ""
            delivered_payload = parts[2] if len(parts) > 2 else ""
            continue
        # Render hop line with alignment
        canonical_print(console, f"  {line}")

    canonical_print(console, )
    if delivered_to:
        canonical_print(console, f"Packet delivered to [bold]{delivered_to}[/bold].")
        canonical_print(console, f"Payload: {delivered_payload}")
    else:
        canonical_print(console, "[red]Packet was not delivered.[/red]")
