# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Address Usage Model: -02 Section 4.11, or under -04 the route spaces and blocks.

-02 has a consolidated table (Section 4.11).  -04 replaces it with the route
spaces of Section 4.2 and the Route Number blocks of Section 5.4; under -04
(``ipv8lab --draft 04``) :func:`classify_address` and :func:`usage_table`
follow those.

Consolidated address space table mapping every r.r.r.r / n.n.n.n
combination to its usage category and external routing disposition.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ipv8lab import draft as _draft
from ipv8lab import locator as _locator
from ipv8lab.address import IPv8Address


# ---------------------------------------------------------------------------
# External routing disposition
# ---------------------------------------------------------------------------

class ExternalRouting(str, Enum):
    NEVER = "never"
    PRIVATE = "private"
    GLOBAL = "global"
    IPV4_ONLY = "ipv4-only"
    PEERING = "peering"  # -04: RINE, only from RINE peers


# ---------------------------------------------------------------------------
# Usage entry
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class UsageEntry:
    """One row of the Section 4.11 address usage table."""

    prefix_pattern: str
    usage: str
    external_routing: ExternalRouting
    note: str = ""


# ---------------------------------------------------------------------------
# The canonical table (Section 4.11)
# ---------------------------------------------------------------------------

ADDRESS_USAGE_TABLE: tuple[UsageEntry, ...] = (
    UsageEntry(
        prefix_pattern="127.x.x.x.n.n.n.n",
        usage="Internal devices (all zones)",
        external_routing=ExternalRouting.NEVER,
        note="Internal zone prefix — MUST NOT be routed externally",
    ),
    UsageEntry(
        prefix_pattern="127.127.0.0.n.n.n.n",
        usage="Inter-company interop DMZ",
        external_routing=ExternalRouting.PRIVATE,
        note="Shared XLATE8 DMZ between organisations",
    ),
    UsageEntry(
        prefix_pattern="100.x.x.x.n.n.n.n",
        usage="RINE peering links only",
        external_routing=ExternalRouting.NEVER,
        note="AS-to-AS peering at IXPs — MUST NOT be globally routed",
    ),
    UsageEntry(
        prefix_pattern="<asn>.222.x.x.x",
        usage="Interior router links",
        external_routing=ExternalRouting.NEVER,
        note="Router-to-router /31 links — RFC 1918 analogue",
    ),
    UsageEntry(
        prefix_pattern="0.0.255.254.n.n.n.n",
        usage="Private BGP8 peering",
        external_routing=ExternalRouting.PRIVATE,
        note="ASN 65534 — private inter-company BGP8 peering (RFC 6996)",
    ),
    UsageEntry(
        prefix_pattern="0.0.255.253.n.n.n.n",
        usage="Documentation and testing",
        external_routing=ExternalRouting.PRIVATE,
        note="ASN 65533 — reserved for documentation purposes",
    ),
    UsageEntry(
        prefix_pattern="<own-asn>.n.n.n.n",
        usage="Explicit public services only",
        external_routing=ExternalRouting.GLOBAL,
        note="Public ASN unicast — routed via eBGP8",
    ),
    UsageEntry(
        prefix_pattern="0.0.0.0.n.n.n.n",
        usage="IPv4 compatible (r.r.r.r = 0)",
        external_routing=ExternalRouting.IPV4_ONLY,
        note="Processed by standard IPv4 rules",
    ),
    UsageEntry(
        prefix_pattern="ff.ff.x.x.n.n.n.n",
        usage="Cross-ASN multicast",
        external_routing=ExternalRouting.GLOBAL,
        note="Cross-ASN multicast (ff.ff.00.00/16)",
    ),
    UsageEntry(
        prefix_pattern="ff.ff.ff.ff.n.n.n.n",
        usage="Broadcast",
        external_routing=ExternalRouting.NEVER,
        note="L2 broadcast — MUST NOT be routed",
    ),
)


# ---------------------------------------------------------------------------
# The -04 table (Sections 4.2, 5.4 and 6.4 of draft-thain-ipv8-04)
# ---------------------------------------------------------------------------

ADDRESS_USAGE_TABLE_04: tuple[UsageEntry, ...] = (
    UsageEntry(
        prefix_pattern="0-n.n.n.n",
        usage="IPv4-Compatible Form",
        external_routing=ExternalRouting.IPV4_ONLY,
        note="Plain IPv4: the main IPv4 table, local subnets and the default route (Section 5.3)",
    ),
    UsageEntry(
        prefix_pattern="<RIR ASN>-n.n.n.n",
        usage="Public RN from the RIR ASN pool (leading octet 0)",
        external_routing=ExternalRouting.GLOBAL,
        note="Public route space, carried by the global IPv8 routing system (Section 4.2)",
    ),
    UsageEntry(
        prefix_pattern="127.r.r.r-n.n.n.n",
        usage="Private route space",
        external_routing=ExternalRouting.NEVER,
        note="RFC 1918 one level up; kept in by the border, never advertised inter-AS (Section 10.3)",
    ),
    UsageEntry(
        prefix_pattern="200.r.r.r-n.n.n.n",
        usage="RINE peering",
        external_routing=ExternalRouting.PEERING,
        note="200.<region>.<ix>.<operator>; advertisements accepted only from RINE peers (Section 10.3)",
    ),
    UsageEntry(
        prefix_pattern="201.r.r.r-n.n.n.n",
        usage="Route Connect space",
        external_routing=ExternalRouting.PRIVATE,
        note="Peering and private CGNAT; on agreed sessions only, never on the public Internet (Section 5.4)",
    ),
    UsageEntry(
        prefix_pattern="222.r.r.r-n.n.n.n",
        usage="Scoped route space",
        external_routing=ExternalRouting.PRIVATE,
        note="Own table per RN; only where agreed, never re-advertised, never out of an outside interface",
    ),
    UsageEntry(
        prefix_pattern="223.r.r.r-n.n.n.n",
        usage="Experimental",
        external_routing=ExternalRouting.GLOBAL,
        note="Operates normally; for experimental deployments (Section 5.4)",
    ),
    UsageEntry(
        prefix_pattern="<reserved pool>-n.n.n.n",
        usage="Reserved or IANA-reserved RN block",
        external_routing=ExternalRouting.GLOBAL,
        note="Public route space; allocation policy not yet defined (Table 1)",
    ),
    UsageEntry(
        prefix_pattern="224.r.r.r-n.n.n.n",
        usage="Internal RN masking (system space)",
        external_routing=ExternalRouting.NEVER,
        note="Never configured; dropped on receipt (Section 5.4)",
    ),
    UsageEntry(
        prefix_pattern="255.255.255.255-n.n.n.n",
        usage="Broadcast RN (system space)",
        external_routing=ExternalRouting.NEVER,
        note="Only the target RN of an ARP8 request; never configured, routed or a source (Section 5.4)",
    ),
    UsageEntry(
        prefix_pattern="255.r.r.r-n.n.n.n",
        usage="System use",
        external_routing=ExternalRouting.NEVER,
        note="Assigned only by IETF Review; dropped on receipt (Section 5.4)",
    ),
    UsageEntry(
        prefix_pattern="<RN>-255.255.255.255",
        usage="Local subnet broadcast",
        external_routing=ExternalRouting.NEVER,
        note="Never forwarded across any RN boundary (Sections 6.4 and 10.6)",
    ),
)


def usage_table() -> tuple[UsageEntry, ...]:
    """The usage table of the current revision."""
    return ADDRESS_USAGE_TABLE_04 if _draft.is_04() else ADDRESS_USAGE_TABLE


def _classify_04(addr: IPv8Address) -> UsageEntry:
    t = ADDRESS_USAGE_TABLE_04
    rn = addr.route_number
    octet = rn >> 24
    if rn == _locator.BROADCAST_RN:
        return t[9]
    if octet == 255:
        return t[10]
    if octet == 224:
        return t[8]
    if addr.is_la_broadcast():
        return t[11]
    if rn == 0:
        return t[0]
    by_octet = {0: t[1], 127: t[2], 200: t[3], 201: t[4], 222: t[5], 223: t[6]}
    return by_octet.get(octet, t[7])


# ---------------------------------------------------------------------------
# Classify an address
# ---------------------------------------------------------------------------

def classify_address(addr: IPv8Address) -> UsageEntry:
    """Classify *addr* by the usage model of the current revision.

    Returns the most specific matching entry of :func:`usage_table`.
    """
    if _draft.is_04():
        return _classify_04(addr)
    # Order matters — most specific first

    if addr.is_broadcast():
        return ADDRESS_USAGE_TABLE[9]  # broadcast

    if addr.is_multicast():
        return ADDRESS_USAGE_TABLE[8]  # cross-ASN multicast

    if addr.is_interop_prefix():
        return ADDRESS_USAGE_TABLE[1]  # 127.127.0.0 interop DMZ

    if addr.is_internal_zone():
        return ADDRESS_USAGE_TABLE[0]  # 127.x.x.x internal

    if addr.is_rine_prefix():
        return ADDRESS_USAGE_TABLE[2]  # 100.x.x.x RINE

    if addr.is_interior_link():
        return ADDRESS_USAGE_TABLE[3]  # 222.x.x.x interior link

    if addr.is_private_peering_asn():
        return ADDRESS_USAGE_TABLE[4]  # ASN 65534

    if addr.is_documentation_asn():
        return ADDRESS_USAGE_TABLE[5]  # ASN 65533

    if addr.is_ipv4_compatible():
        return ADDRESS_USAGE_TABLE[7]  # 0.0.0.0 IPv4

    return ADDRESS_USAGE_TABLE[6]  # ASN unicast (global)


# ---------------------------------------------------------------------------
# Human-readable summary
# ---------------------------------------------------------------------------

def usage_summary(addr: IPv8Address) -> dict[str, str]:
    """Return a dict summary of the address usage classification."""
    entry = classify_address(addr)
    return {
        "address": str(addr),
        "pattern": entry.prefix_pattern,
        "usage": entry.usage,
        "external_routing": entry.external_routing.value,
        "note": entry.note,
    }
