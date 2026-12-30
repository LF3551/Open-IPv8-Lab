# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Output for commands whose -02 modules build address strings themselves.

draft-thain-ipv8-04 Section 3: implementations MUST emit the canonical form on
output. These helpers rewrite -02 addresses in text to the locator under -04 and
leave everything else, Rich markup included, as it is.
"""

from __future__ import annotations

from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from ipv8lab.dump import canonical_text


def canonical_print(console: Console, *objects: object, **kwargs: Any) -> None:
    for o in objects:
        if isinstance(o, Table):
            for column in o.columns:  # the cells of a table are text too
                column._cells = [canonical_text(c) if isinstance(c, str) else c for c in column._cells]
    console.print(*(canonical_text(o) if isinstance(o, str) else o for o in objects), **kwargs)


def canonical_echo(message: str = "", **kwargs: Any) -> None:
    typer.echo(canonical_text(message), **kwargs)
