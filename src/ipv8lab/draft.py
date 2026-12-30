# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Choosing the draft-thain-ipv8 revision the toolkit follows.

The toolkit was written for -02 and now follows -04 by default.  Revision -04
changes the wire format and the address notation, so commands that are affected
take ``--draft 02|04``; ``--draft 02`` (or ``IPV8LAB_DRAFT=02``) keeps the -02
behaviour.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from enum import Enum
from typing import Any

from ipv8lab import locator


class Draft(str, Enum):
    D02 = "02"
    D04 = "04"


DEFAULT_DRAFT = Draft.D04
DRAFT_HELP = "draft-thain-ipv8 revision to follow: 02 or 04. Default: ipv8lab --draft, IPV8LAB_DRAFT, else 04."
ENV_VAR = "IPV8LAB_DRAFT"


def _from_env() -> Draft:
    value = os.environ.get(ENV_VAR, "").strip()
    if not value:
        return DEFAULT_DRAFT
    try:
        return Draft(value.removeprefix("draft-").zfill(2))
    except ValueError:
        raise ValueError(f"{ENV_VAR} must be 02 or 04, got {value!r}") from None


_current: Draft = _from_env()


def current() -> Draft:
    """The revision that revision-dependent behaviour follows (``IPV8LAB_DRAFT`` or ``--draft``)."""
    return _current


def set_current(draft: Draft | str) -> Draft:
    """Select the revision for the rest of the process; returns the previous one."""
    global _current
    previous = _current
    _current = Draft(draft)
    return previous


@contextmanager
def use(draft: Draft | str) -> Iterator[Draft]:
    """Follow *draft* inside a ``with`` block."""
    previous = set_current(draft)
    try:
        yield _current
    finally:
        set_current(previous)


def is_04() -> bool:
    return _current is Draft.D04


def default_for_process() -> Draft:
    """The revision a fresh process starts with: ``IPV8LAB_DRAFT`` if set, else the default."""
    return _from_env()


def resolve(option: Draft | None) -> Draft:
    """A command's ``--draft``: the value given, or else the current revision."""
    return option if option is not None else _current


def input_format(text: str) -> str:
    """Name the notation an address was written in."""
    if locator.is_locator(text):
        return "Locator <RN>-<LA> (draft-04)"
    if len(text.strip().split(".")) == 5:
        return "ASN dot notation"
    return "Full 8-octet notation"


def address_view_04(addr: Any, *, asn_simplification: bool = True) -> dict[str, Any]:
    """The -04 view of an :class:`ipv8lab.address.IPv8Address`, for tables and JSON."""
    block = addr.rn_block
    rn = addr.route_number
    view: dict[str, Any] = {
        "locator": addr.to_locator(asn_simplification=asn_simplification),
        "route_number": locator.render_rn(rn, asn_simplification=asn_simplification),
        "route_number_value": rn,
        "local_address": addr.local_address,
        "route_space": addr.route_space.value,
        "rn_block": block.designation,
        "rn_block_status": block.status,
        "asn_simplification": asn_simplification,
    }
    if rn == 0:
        view["note"] = "IPv4-Compatible Form: the plain IPv4 address " + addr.local_address
    elif locator.is_system_rn(rn):
        view["note"] = (
            "System route space: never routed; a packet with this RN is dropped on receipt"
        )
    return view
