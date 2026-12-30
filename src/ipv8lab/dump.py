# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Packet dump and hex-display utilities."""

from __future__ import annotations

import re

from ipv8lab import draft
from ipv8lab.address import IPv8Address
from ipv8lab.errors import IPv8LabError
from ipv8lab.packet import IPv8Packet

# A -02 address written out: eight dotted octets, or ASN dot notation (ASN.a.b.c.d); optional /len.
_ADDRESS_02 = re.compile(
    r"(?<![\w.-])((?:\d{1,3}\.){7}\d{1,3}|\d{1,10}(?:\.\d{1,3}){4})(/\d{1,2})?(?![\w.])"
)


def canonical(text: str) -> str:
    """One address (with an optional /len) as the current revision writes it; anything else unchanged."""
    address, slash, length = text.partition("/")
    try:
        rendered = str(IPv8Address.parse(address))
    except (IPv8LabError, ValueError):
        return text
    return f"{rendered}/{length}" if slash else rendered


def canonical_text(text: str) -> str:
    """Rewrite the -02 addresses in *text* to the locator under -04 (draft-04 Section 3: emit it)."""
    if not draft.is_04():
        return text
    return _ADDRESS_02.sub(lambda m: canonical(m.group(1) + (m.group(2) or "")), text)


def hexdump(data: bytes, width: int = 16) -> str:
    """Return a classic hex dump string of *data*."""
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08X}  {hex_part:<{width * 3 - 1}}  |{ascii_part}|")
    return "\n".join(lines)


def packet_summary(pkt: IPv8Packet) -> dict:
    """Return a dict summary of a packet (for JSON output)."""
    return {
        "version": pkt.version,
        "ttl": pkt.ttl,
        "protocol": pkt.protocol,
        "flags": pkt.flags,
        "src": str(pkt.src),
        "src_asn": pkt.src.asn,
        "dst": str(pkt.dst),
        "dst_asn": pkt.dst.asn,
        "payload_length": len(pkt.payload),
        "checksum": f"0x{pkt.checksum:08X}",
        "payload_text": pkt.payload.decode(errors="replace"),
    }


def address_summary(addr_str: str) -> dict:
    """Return a dict summary of a parsed address (for JSON output)."""
    from ipv8lab.address import IPv8Address

    addr = IPv8Address.parse(addr_str)
    from ipv8lab.draft import input_format

    fmt = input_format(addr_str)
    result = {
        "input": addr_str,
        "format": fmt,
        "asn": addr.asn,
        "routing_prefix": addr.prefix_str,
        "host_part": addr.host_str,
        "full_notation": addr.full_notation,
        "locator": addr.locator,
        "display": str(addr),  # what the current revision emits
    }
    if addr.is_ipv4_compatible():
        result["type"] = "IPv4-compatible"
    elif addr.is_internal_zone():
        result["type"] = "Internal zone"
    return result
