# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for the trust-state pattern (draft-thain-ipv8-04 Sections 4.9 and 10.7).

The installed trust state is kept between invocations (``ipv8lab state``).
"""

from __future__ import annotations

import json
from collections.abc import Hashable
import time
from pathlib import Path

import typer

from ipv8lab.truststate import TrustState, TrustStateError

app = typer.Typer(no_args_is_help=True)

_stores: dict[str, TrustState] | None = None


def _store(name: str) -> TrustState:
    global _stores
    if _stores is None:
        _stores = {}
    return _stores.setdefault(name, TrustState(name))


def _upstream(path: Path) -> dict[Hashable, object]:
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise typer.BadParameter(f"{path}: a JSON object of key -> value")
    return data


@app.command("verify")
def cmd_verify(
    name: str = typer.Argument(
        help="The trust state, e.g. rpki, rine-membership, sun-tzu-baselines."
    ),
    upstream: Path = typer.Argument(help="The upstream state, a JSON object."),
) -> None:
    """Show what an update would change. Nothing is installed."""
    diff = _store(name).verify(_upstream(upstream))
    typer.echo("No change." if diff.empty else "\n".join(diff.lines()))


@app.command("update")
def cmd_update(
    name: str = typer.Argument(help="The trust state."),
    upstream: Path = typer.Argument(help="The upstream state, a JSON object."),
    operator: str = typer.Option(
        ..., "--operator", help="Who installs it: updates are operator-initiated."
    ),
) -> None:
    """Install the upstream state as a new version."""
    store = _store(name)
    try:
        diff = store.update(_upstream(upstream), time.time(), operator=operator)
    except TrustStateError as exc:
        raise typer.BadParameter(str(exc)) from exc
    assert store.current is not None
    typer.echo(f"{name}: version {store.current.number} installed by {operator}")
    for line in diff.lines():
        typer.echo(f"  {line}")


@app.command("rollback")
def cmd_rollback(
    name: str = typer.Argument(help="The trust state."),
    version: int = typer.Argument(help="A retained previous version."),
    operator: str = typer.Option(..., "--operator", help="Who replays it."),
) -> None:
    """Replay a retained previous version."""
    store = _store(name)
    try:
        store.rollback(version, time.time(), operator=operator)
    except TrustStateError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from exc
    assert store.current is not None
    typer.echo(f"{name}: version {version} replayed as version {store.current.number}")


@app.command("status")
def cmd_status(name: str = typer.Argument(None, help="One trust state; all if omitted.")) -> None:
    """Installed versions, retained history, and the stale warning (7 days by default)."""
    stores = [_store(name)] if name else list((_stores or {}).values())
    if not stores:
        typer.echo("No trust state installed.")
        return
    now = time.time()
    for store in stores:
        current = store.current
        if current is None:
            typer.echo(f"{store.name}: no trust state installed")
            continue
        kept = ", ".join(str(v.number) for v in store.history) or "none"
        typer.echo(
            f"{store.name}: version {current.number}, {len(current.data)} entries; retained: {kept}"
        )
        warning = store.stale_warning(now)
        if warning:
            typer.echo(f"  warning: {warning}")
