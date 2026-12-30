# Open-IPv8-Lab

<p align="center">
  <img src="https://raw.githubusercontent.com/LF3551/Open-IPv8-Lab/main/assets/logo.png" alt="Open-IPv8-Lab" width="100%">
</p>

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/LF3551/Open-IPv8-Lab/blob/main/LICENSE)
[![SPDX](https://img.shields.io/badge/SPDX-Apache--2.0-brightgreen.svg)](https://spdx.org/licenses/Apache-2.0.html)
[![Tests](https://github.com/LF3551/Open-IPv8-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/LF3551/Open-IPv8-Lab/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/open-ipv8-lab.svg)](https://pypi.org/project/open-ipv8-lab/)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.20201237.svg)](https://doi.org/10.5281/zenodo.20201237)

Experimental userspace toolkit implementing [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) — the Internet Protocol Version 8 specification — and its companion drafts support8, zoneserver and routing-protocols.

!!! note "Educational project"
    Not an official IPv8 implementation, not production networking software.

!!! info "Spec revision"
    Since 0.20.0 the toolkit follows [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) (December 2026) by default; the maintainer of this project has co-authored the draft since -03. The -02 behaviour of earlier releases stays available with `ipv8lab --draft 02` or `IPV8LAB_DRAFT=02`. See [draft-04](draft-04.md).

Created and maintained by **Aleksei Aleinikov** ([@LF3551](https://github.com/LF3551)).

---

## Quick Start

```bash
pip install open-ipv8-lab

# Parse an IPv8 address: <Route Number>-<Local Address>
ipv8lab addr parse 64496-192.0.2.1

# Build a packet: the 12-octet shim in front of an IPv4 packet
ipv8lab packet build --src 64496-192.0.2.1 --dst 64497-198.51.100.7 --payload "hello"

# traceroute8 with the RN-change, scoped-link and RINE markers
ipv8lab traceroute support8

# The -02 behaviour of earlier releases
ipv8lab --draft 02 addr parse 64496.192.0.2.1
```

See [Examples](examples.md) for 10 step-by-step walkthroughs.

---

## Features at a Glance

- **draft-04** — the `<RN>-<LA>` locator, the 12-octet shim and 8-over-4, route spaces, ARP8, ICMPv8, Route8, ACL8, DNS8
- **Zone Server (zoneserver-00)** — XLATE8, the even/odd pair, DHCP8, OAuth8 with EdDSA tokens, configuration, WireGuard tunnels
- **Routing (routing-protocols-00)** — BGP8 (VPNv4, native NLRI8, community form), OSPF8, IS-IS8, BGP8x with Sun Tzu
- **From draft-02** (`--draft 02`) — 64-bit addressing, 28-byte header, fragmentation, two-tier routing, ICMPv8
- **Zone Server** — OAuth8, ACL8, DHCP8, multi-zone simulation, mTLS
- **Routing & Traffic** — BGP8, Cost Factor, XLATE8, NAT8, CGNAT, ARP8
- **Security** — RINE prefix protection, interior link protection, prefix enforcement
- **Companion Protocols** — WHOIS8, NetLog8, OSPF8, IS-IS8, WiFi8, SNMPv8
- **Tooling** — PCAP export, traceroute8, fuzzer, TUI dashboard, benchmarks

Browse the full [CLI Reference](cli-reference.md) for all 43 commands, and [draft-04](draft-04.md) for the module map.

---

## License

[Apache License 2.0](https://github.com/LF3551/Open-IPv8-Lab/blob/main/LICENSE) · SPDX: `Apache-2.0`
