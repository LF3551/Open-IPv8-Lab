# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Choosing the draft-thain-ipv8 revision the toolkit follows.

The toolkit was written for -02.  Revision -04 changes the wire format and the
address notation, so commands that are affected take ``--draft 02|04``.  The
default stays ``02`` until the -04 core is complete; see the roadmap.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from ipv8lab import locator


class Draft(str, Enum):
    D02 = "02"
    D04 = "04"


DEFAULT_DRAFT = Draft.D02
DRAFT_HELP = "draft-thain-ipv8 revision to follow: 02 (default for now) or 04 (current revision)."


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
