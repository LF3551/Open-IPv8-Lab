# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Shared test setup."""

from __future__ import annotations

import pytest

from ipv8lab import draft


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "draft02: the test starts on -02 even under --draft 04 and selects -04 itself where it needs it",
    )


def pytest_addoption(parser):
    parser.addoption(
        "--draft",
        default="04",
        choices=("02", "04"),
        help="Revision every test starts on (default 04, as the toolkit). Use 02 for the -02 behaviour.",
    )


@pytest.fixture(autouse=True)
def _start_every_test_on_one_revision(monkeypatch, request):
    """Every test starts on the same revision whatever the shell sets: -04 unless ``--draft 02``.

    Tests of -04 behaviour select it themselves. Without this, IPV8LAB_DRAFT in the
    environment would change what the tests see.
    """
    monkeypatch.delenv(draft.ENV_VAR, raising=False)
    monkeypatch.setenv("IPV8LAB_STATE_DIR", str(request.getfixturevalue("tmp_path") / "ipv8lab-state"))
    revision = draft.Draft(request.config.getoption("--draft"))
    if request.node.get_closest_marker("draft02"):
        revision = draft.Draft.D02  # the test picks its revisions itself
    monkeypatch.setenv(draft.ENV_VAR, revision.value)  # so CLI invocations start on it too
    previous = draft.set_current(revision)
    yield
    draft.set_current(previous)
