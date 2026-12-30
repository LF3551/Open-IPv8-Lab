# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""State kept between ipv8lab invocations (ipv8lab.cli._state)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ipv8lab.cli import _state, nat8_cli, zone_cli
from ipv8lab.cli.main import app

runner = CliRunner()


def test_state_dir_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("IPV8LAB_STATE_DIR", str(tmp_path / "s"))
    assert _state.state_dir() == tmp_path / "s"
    monkeypatch.delenv("IPV8LAB_STATE_DIR")
    assert _state.state_dir() == Path.home() / ".ipv8lab" / "state"


def test_save_and_load_restore_module_state():
    runner.invoke(app, ["nat8", "init"])
    assert nat8_cli._gw is not None and (_state.state_dir() / "nat8.pickle").exists()
    nat8_cli._gw = None  # a new process starts empty
    _state.load("nat8")
    assert nat8_cli._gw is not None


def test_reset(tmp_path):
    runner.invoke(app, ["zone", "init", "--prefix", "127.1.0.0"])
    assert (_state.state_dir() / "zone.pickle").exists()
    result = runner.invoke(app, ["state", "reset", "zone"])
    assert result.exit_code == 0 and "zone" in result.output
    assert not (_state.state_dir() / "zone.pickle").exists()
    assert zone_cli._primary is None and zone_cli._zone_prefix == ""  # the defaults, not None
    assert runner.invoke(app, ["state", "reset"]).exit_code == 0
    bad = runner.invoke(app, ["state", "reset", "addr"])
    assert bad.exit_code == 1 and "stateful groups" in bad.output


def test_show():
    assert "Saved: none" in runner.invoke(app, ["state", "show"]).output
    runner.invoke(app, ["nat8", "init"])
    assert "Saved: nat8" in runner.invoke(app, ["state", "show"]).output


def test_empty_state_removes_the_file():
    runner.invoke(app, ["nat8", "init"])
    nat8_cli._gw = None
    _state.save("nat8")
    assert not (_state.state_dir() / "nat8.pickle").exists()


def test_unreadable_state_starts_empty():
    path = _state.state_dir() / "nat8.pickle"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"not a pickle")
    nat8_cli._gw = None
    result = runner.invoke(app, ["nat8", "status"])
    assert "could not read" in result.output and "not initialized" in result.output


def test_unpicklable_state_is_reported_not_raised(monkeypatch, capsys):
    monkeypatch.setattr(nat8_cli, "_gw", lambda: None)  # lambdas do not pickle
    _state.save("nat8")
    assert "could not save" in capsys.readouterr().err


def test_groups_without_state_are_left_alone():
    _state.load("addr")
    _state.save("addr")
    assert not _state.state_dir().exists()


@pytest.mark.parametrize("group", sorted(_state.STATEFUL))
def test_every_group_names_existing_module_globals(group):
    module, names = _state._module(group)
    for name in names:
        assert hasattr(module, name)


def test_a_documented_sequence_across_processes(tmp_path):
    """`nat8 init` then `nat8 add-static`, as two processes, the way the documentation shows it."""
    env = {
        **os.environ,
        "IPV8LAB_STATE_DIR": str(tmp_path / "state"),
        "PYTHONPATH": str(Path(__file__).parent.parent / "src"),
    }
    env.pop("NO_COLOR", None)

    def ipv8lab(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "ipv8lab", *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    assert ipv8lab("nat8", "init").returncode == 0
    second = ipv8lab("nat8", "add-static", "127.1.0.0-10.0.0.1", "64496-192.0.2.1")
    assert second.returncode == 0, second.stdout + second.stderr
    assert "1" in ipv8lab("nat8", "status", "--json").stdout


def test_entry_point_turns_lab_errors_into_one_line(monkeypatch, capsys):
    from ipv8lab.cli import main
    from ipv8lab.errors import InvalidAddressError

    def boom() -> None:
        raise InvalidAddressError("bad address 1.2.3")

    monkeypatch.setattr(main, "app", boom)
    with pytest.raises(SystemExit) as exit_info:
        main.run()
    assert exit_info.value.code == 1 and capsys.readouterr().err == "Error: bad address 1.2.3\n"


def test_entry_point_passes_through_on_success(monkeypatch):
    from ipv8lab.cli import main

    called = []
    monkeypatch.setattr(main, "app", lambda: called.append(1))
    main.run()
    assert called == [1]
