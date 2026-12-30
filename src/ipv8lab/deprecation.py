# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Features of draft-thain-ipv8-02 that draft-thain-ipv8-04 removed, deprecated or replaced.

They keep working as -02 features.  Under -04 (``ipv8lab --draft 04``) using
them raises a :class:`Draft04Warning` in Python, and their CLI commands print a
notice to stderr, so nobody mistakes -02 behaviour for -04.
"""

from __future__ import annotations

import sys
import warnings
from dataclasses import dataclass

from ipv8lab import draft as _draft


class Draft04Warning(UserWarning):
    """A -02 feature used while following -04."""


@dataclass(frozen=True, slots=True)
class Change:
    feature: str
    status: str  # "removed", "deprecated" or "replaced"
    reason: str
    instead: str = ""

    def notice(self) -> str:
        text = f"{self.feature} is {self.status} in draft-thain-ipv8-04: {self.reason}"
        if self.instead:
            text += f" Use instead: {self.instead}."
        return text + " This follows -02."


CHANGES: dict[str, Change] = {
    "whois8": Change(
        "WHOIS8",
        "deprecated",
        "-04 deprecates WHOIS8 in favour of RPKI and ASPA (-04 Appendix A.1).",
        "RPKI route origin validation (-04 Section 10.1)",
    ),
    "prefixenf": Change(
        "The /16 minimum prefix rule",
        "removed",
        "-04 has no minimum prefix rule; anycast ingress prefixes are /24 covered by a ROA (-04 Section 10.2).",
    ),
    "interop": Change(
        "The Inter-Company Interop Prefix 127.127.0.0/16 and ASNs 65534/65533",
        "removed",
        "-03 removed them; inter-company traffic uses the two-XLATE8 model of draft-thain-zoneserver.",
        "XLATE8 at the Zone Servers",
    ),
    "ilink": Change(
        "The interior link convention (222.0.0.0/8 in the Local Address)",
        "replaced",
        "222.r.r.r is now the scoped route space, a property of the Route Number (-04 Section 4.2).",
        "scoped Route Numbers: ipv8lab spaceprot",
    ),
    "cgnat": Change(
        "The -02 CGNAT model (Section 15)",
        "replaced",
        "-04 uses the Route Connect space 201.r.r.r for private CGNAT (-04 Sections 4.2 and 5.4).",
        "Route Connect Route Numbers",
    ),
    "arp8": Change(
        "The -02 ARP8 version selection (dual probe and IPv8-to-IPv4 downgrade)",
        "replaced",
        "-04 ARP8 resolves in three steps and never sends bare IPv4 across Route Numbers "
        "(draft-thain-support8-00 Part I).",
        "ipv8lab.arp8",
    ),
    "zone": Change(
        "The -02 Zone Server model (Section 1.3: OAuth8 cache with HS256 tokens, the -02 ACL8 engine)",
        "replaced",
        "draft-thain-zoneserver-00 specifies the Zone Server; it MUST NOT accept tokens signed with a "
        "symmetric key (Section 8.1).",
        "ipv8lab zs (pair, admission, EdDSA tokens, configuration)",
    ),
    "xlate8": Change(
        "The -02 XLATE8 north-south flow (Section 1.4)",
        "replaced",
        "zoneserver-00 Section 5 defines XLATE8: native, 4-to-8, 8-to-4, 8-to-8 and 8-over-IPv4.",
        "ipv8lab zs xlate8",
    ),
    "xlate8lb": Change(
        "The -02 XLATE8 even/odd load balancing (Section 15.1)",
        "replaced",
        "The even/odd pair is the Zone Server pair of zoneserver-00 Section 4.",
        "ipv8lab zs pair",
    ),
    "bgp8": Change(
        "The -02 BGP8 path selection with the -02 Cost Factor (Section 8.4)",
        "replaced",
        "routing-protocols-00 splits BGP8 (Part I) from BGP8x with CFv1 and Sun Tzu (Part II).",
        "ipv8lab bgp8 encode|rov (Part I), ipv8lab bgp8x (Part II)",
    ),
    "cf": Change(
        "The -02 Cost Factor dashboard (Section 1.6, normalised weights)",
        "replaced",
        "CFv1 is defined in routing-protocols-00 Section 4.2.",
        "ipv8lab bgp8x cf",
    ),
    "route": Change(
        "The -02 two-tier routing simulator (Sections 8.7, 8.8)",
        "replaced",
        "-04 has no two-tier routing: the Route Number selects the table (support8 Part III).",
        "ipv8lab route8",
    ),
    "rineprot": Change(
        "RINE prefix protection for 100.r.r.r (-02 Section 19.3)",
        "replaced",
        "RINE moved to 200.r.r.r; route-space rules cover it (-04 Section 10.3).",
        "ipv8lab spaceprot",
    ),
    "ilinkprot": Change(
        "Interior link protection for 222.0.0.0/8 (-02 Section 19.4)",
        "replaced",
        "222.r.r.r is the scoped route space (-04 Sections 4.2, 10.3).",
        "ipv8lab spaceprot",
    ),
    "vpc": Change(
        "The cloud provider VPC model (-02 Section 17)",
        "removed",
        "-04 has no cloud VPC section.",
    ),
    "pvrst": Change(
        "PVRST for Zone Server pairs (-02 Section 17.4)",
        "removed",
        "-04 has no device-compliance or spanning-tree section.",
    ),
    "compliance": Change(
        "Device compliance tiers (-02 Sections 17.1-17.3)",
        "removed",
        "-04 has no device-compliance section.",
    ),
    "ratelimit": Change(
        "NIC rate limits (-02 Section 17.5)",
        "removed",
        "-04 has no NIC rate-limit section.",
    ),
}


def notice(key: str) -> str:
    return CHANGES[key].notice()


def warn_if_04(key: str, *, stacklevel: int = 3) -> None:
    """Raise a Draft04Warning when a -02-only feature is used under -04."""
    if _draft.is_04():
        warnings.warn(notice(key), Draft04Warning, stacklevel=stacklevel)


_printed: set[str] = set()


def _print_once(text: str) -> None:
    if text not in _printed:
        _printed.add(text)
        print(f"[draft-04] {text}", file=sys.stderr)


def cli_notice_if_04(key: str) -> None:
    """Print the notice to stderr for a CLI command group used under -04."""
    if _draft.is_04():
        _print_once(notice(key))


def install_cli_warning_printer() -> None:
    """In the CLI, show Draft04Warning as the same one-line stderr notice, once per message."""
    _printed.clear()
    previous = warnings.showwarning

    def show(message, category, filename, lineno, file=None, line=None):  # type: ignore[no-untyped-def]
        if issubclass(category, Draft04Warning):
            _print_once(str(message))
        else:
            previous(message, category, filename, lineno, file, line)

    if getattr(warnings.showwarning, "__name__", "") != "show":
        warnings.showwarning = show
