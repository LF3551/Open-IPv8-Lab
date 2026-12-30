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

- **draft-04**: the `<RN>-<LA>` locator, the 12-octet shim and 8-over-4, route spaces, the trust-state pattern
- **support8-00**: ARP8, ICMPv8 and traceroute8, Route8, pseudowires, ACL8, DNS8
- **zoneserver-00**: XLATE8, the even/odd pair, DHCP8 admission with OAuth8 (EdDSA), the DNS8 server, configuration, WireGuard tunnels
- **routing-protocols-00**: BGP8 (VPNv4, native NLRI8, the community form), OSPF8, IS-IS8, BGP8x with the Cost Factor and Sun Tzu
- **Tooling**: Wireshark captures and dissector, a routing simulator, UDP transport, a fuzzer, a TUI and a web dashboard, a Docker testbed
- **draft-02** (`--draft 02`): the 28-octet header, two-tier routing, the -02 Zone Server, WHOIS8 and the other features -04 removed or replaced

Browse the full [CLI Reference](cli-reference.md) for all 43 commands, and [draft-04](draft-04.md) for the module map.

---

## License

[Apache License 2.0](https://github.com/LF3551/Open-IPv8-Lab/blob/main/LICENSE) · SPDX: `Apache-2.0`
