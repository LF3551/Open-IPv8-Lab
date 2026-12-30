# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Every ``python`` block in the README and the docs runs, in page order, as written."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ipv8lab import draft

ROOT = Path(__file__).resolve().parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
BLOCK = re.compile(r"^```python\n(.*?)^```", re.M | re.S)
WITH_PYTHON = [p for p in PAGES if BLOCK.search(p.read_text())]


@pytest.mark.parametrize("page", WITH_PYTHON, ids=lambda p: str(p.relative_to(ROOT)))
def test_documented_python_runs(page, monkeypatch):
    monkeypatch.delenv("IPV8LAB_DRAFT", raising=False)
    draft.set_current(draft.default_for_process())
    namespace: dict[str, object] = {"__name__": "docs"}
    for n, block in enumerate(BLOCK.findall(page.read_text()), 1):
        try:
            exec(compile(block, f"{page.name} block {n}", "exec"), namespace)  # noqa: S102 - our own docs
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"{page.name} block {n}: {type(exc).__name__}: {exc}\n{block}")
