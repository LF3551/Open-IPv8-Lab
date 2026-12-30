# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""State that survives between ``ipv8lab`` invocations.

Stateful command groups (``nat8 init`` then ``nat8 add-static``, ``whois8 register``
then ``whois8 lookup``) kept their state in module globals, so every invocation
started empty and a documented sequence could not work. Each group's state is now
loaded before the command and saved after it, in ``$IPV8LAB_STATE_DIR`` (default
``~/.ipv8lab/state``), one file per group. ``ipv8lab state reset`` clears it.

The files are Python pickles written by this user for this user: load nothing you
did not write.
"""

from __future__ import annotations

import importlib
import os
import pickle
from pathlib import Path

import typer

ENV_VAR = "IPV8LAB_STATE_DIR"

# command group -> (CLI module, the module globals that hold its state)
STATEFUL: dict[str, tuple[str, tuple[str, ...]]] = {
    "bgp8": ("ipv8lab.cli.bgp8_cli", ("_selector",)),
    "cf": ("ipv8lab.cli.cf_dashboard_cli", ("_state",)),
    "cgnat": ("ipv8lab.cli.cgnat_cli", ("_engine",)),
    "trust": ("ipv8lab.cli.trust_cli", ("_stores",)),
    "vpc": ("ipv8lab.cli.cloud_vpc_cli", ("_fabric",)),
    "docker": ("ipv8lab.cli.docker_cli", ("_testbed",)),
    "fuzz": ("ipv8lab.cli.fuzzer_cli", ("_fuzzer",)),
    "ilinkprot": ("ipv8lab.cli.ilink_protection_cli", ("_filter",)),
    "interop": ("ipv8lab.cli.interop_cli", ("_bridge",)),
    "mtls": ("ipv8lab.cli.mtls_cli", ("_ca", "_mtls_server", "_server_key")),
    "multizone": ("ipv8lab.cli.multizone_cli", ("_sim",)),
    "nat8": ("ipv8lab.cli.nat8_cli", ("_gw",)),
    "netflow8": ("ipv8lab.cli.netflow8_cli", ("_collector",)),
    "netlog8proto": ("ipv8lab.cli.netlog8_proto_cli", ("_client", "_collector", "_relay")),
    "prefixenf": ("ipv8lab.cli.prefix_enforce_cli", ("_enforcer",)),
    "qos": ("ipv8lab.cli.qos_cli", ("_shaper",)),
    "rineprot": ("ipv8lab.cli.rine_protection_cli", ("_filter",)),
    "whois8": ("ipv8lab.cli.whois8_proto_cli", ("_server", "_client")),
    "xlate8": ("ipv8lab.cli.xlate8_cli", ("_flow", "_counter")),
    "xlate8lb": ("ipv8lab.cli.xlate8_lb_cli", ("_lb",)),
    "zone": ("ipv8lab.cli.zone_cli", ("_primary", "_secondary", "_zone_prefix")),
}


_DEFAULTS: dict[str, dict[str, object]] = {}


def _module(group: str) -> tuple[object, tuple[str, ...]]:
    """The group's module, with the defaults of its state recorded before anything is loaded."""
    module_name, names = STATEFUL[group]
    module = importlib.import_module(module_name)
    _DEFAULTS.setdefault(group, {name: getattr(module, name) for name in names})
    return module, names


def state_dir() -> Path:
    return Path(os.environ.get(ENV_VAR) or Path.home() / ".ipv8lab" / "state")


def _path(group: str) -> Path:
    return state_dir() / f"{group}.pickle"


def load(group: str) -> None:
    """Restore a group's state into its module, if a saved state exists."""
    if group not in STATEFUL:
        return
    module, names = _module(group)
    path = _path(group)
    if not path.exists():
        return
    try:
        saved = pickle.loads(path.read_bytes())  # noqa: S301 - the user's own state file
    except Exception:  # noqa: BLE001 - a stale or foreign file must not break the command
        typer.echo(f"[state] could not read {path}; starting empty (ipv8lab state reset)", err=True)
        return
    for name in names:
        if name in saved:
            setattr(module, name, saved[name])


def save(group: str) -> None:
    """Write a group's state; an empty state removes the file."""
    if group not in STATEFUL:
        return
    module, names = _module(group)
    values = {name: getattr(module, name) for name in names}
    path = _path(group)
    if values == _DEFAULTS[group]:
        path.unlink(missing_ok=True)
        return
    try:
        data = pickle.dumps(values)
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"[state] could not save the {group} state: {exc}", err=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


app = typer.Typer(no_args_is_help=True)


@app.command("reset")
def reset(
    group: str = typer.Argument(None, help="One command group; all groups if omitted."),
) -> None:
    """Forget the saved state of one command group, or of all of them."""
    groups = [group] if group else sorted(STATEFUL)
    unknown = [g for g in groups if g not in STATEFUL]
    if unknown:
        typer.echo(
            f"No saved state for {', '.join(unknown)}; stateful groups: {', '.join(sorted(STATEFUL))}"
        )
        raise typer.Exit(1)
    for g in groups:
        _path(g).unlink(missing_ok=True)
        module, _ = _module(g)
        for name, value in _DEFAULTS[g].items():
            setattr(module, name, value)
    typer.echo(f"State reset: {', '.join(groups)}")


@app.command("show")
def show() -> None:
    """Where the state lives and which groups have some."""
    typer.echo(f"State directory: {state_dir()}")
    saved = sorted(g for g in STATEFUL if _path(g).exists())
    typer.echo(f"Saved: {', '.join(saved) if saved else 'none'}")
