# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for pseudowires (draft-thain-support8-00 Section 4.6)."""

from __future__ import annotations

from pathlib import Path

import typer

from ipv8lab import pseudowire
from ipv8lab.pseudowire import PseudowireError

app = typer.Typer(no_args_is_help=True)


def _load(path: Path) -> pseudowire.L2VPN:
    try:
        return pseudowire.parse(path.read_text())
    except (OSError, PseudowireError) as exc:
        typer.echo(f"Error: {path}: {exc}", err=True)
        raise typer.Exit(1) from exc


@app.command("convert")
def cmd_convert(
    config: Path = typer.Argument(
        help="A configuration with xconnect lines or IOS-XE pseudowires."
    ),
) -> None:
    """Show the running configuration: classic xconnect lines converted to the IOS-XE form."""
    typer.echo(pseudowire.render(_load(config)), nl=False)


@app.command("check")
def cmd_check(
    here: Path = typer.Argument(help="This end's configuration."),
    there: Path = typer.Argument(help="The peer's configuration."),
    tunnel_up: bool = typer.Option(
        False, "--tunnel-up", help="The encrypted Zone Server tunnel to the peer is up."
    ),
    path_mtu: int = typer.Option(None, "--path-mtu", help="The largest packet the path carries."),
) -> None:
    """Whether each pseudowire comes up between two ends, and why not (VC ID, MTU, encryption, labels)."""
    a, b = _load(here), _load(there)
    peers = {pw.vc_id: pw for pw in b.pseudowires.values()}
    failed = False
    for pw in a.pseudowires.values():
        other = peers.get(pw.vc_id) or next(iter(b.pseudowires.values()), None)
        if other is None:
            typer.echo(f"{pw.name}: DOWN, the peer has no pseudowire")
            failed = True
            continue
        status = pseudowire.agree(pw, other, tunnel_up=tunnel_up, path_mtu=path_mtu)
        if status.up:
            typer.echo(f"{pw.name}: UP, VC {pw.vc_id}, MTU {status.mtu}")
        else:
            failed = True
            typer.echo(f"{pw.name}: DOWN")
            for reason in status.reasons:
                typer.echo(f"  {reason}")
        for warning in status.warnings:
            typer.echo(f"  warning: {warning}")
    if failed:
        raise typer.Exit(1)
