[← Home](index.md)

# Python API

Open-IPv8-Lab is a Python package. Every example on this page runs in the test suite
(`tests/test_docs_python.py`), so the results in the comments are what the code returns.

## Table of Contents

- [Choosing the revision](#choosing-the-revision)
- [Addresses](#addresses)
- [Packets](#packets)
- [Route8](#route8)
- [ACL8](#acl8)
- [XLATE8 and DNS8](#xlate8-and-dns8)
- [The Zone Server](#the-zone-server)
- [Pseudowires](#pseudowires)
- [BGP8, BGP8x](#bgp8-bgp8x)
- [Trust state](#trust-state)
- [Captures](#captures)
- [draft-02 modules](#draft-02-modules)

## Choosing the revision

```python
from ipv8lab import draft

assert draft.current().value == "04"          # the default
with draft.use("02"):                          # -02 inside the block
    assert draft.is_04() is False
assert draft.is_04()
```

## Addresses

```python
from ipv8lab import locator
from ipv8lab.address import IPv8Address

rn, la = locator.parse_locator("64496-192.0.2.1")
assert (rn, la) == (64496, 0xC0000201)
assert locator.render_locator(rn, la) == "64496-192.0.2.1"
assert locator.render_rn(locator.parse_rn("0.17.4.33")) == "1115169"   # asn-simplification
assert locator.route_space(locator.parse_rn("127.1.0.0")) is locator.RouteSpace.PRIVATE
assert locator.route_space(locator.parse_rn("222.1.1.1")) is locator.RouteSpace.SCOPED
assert locator.drop_on_receipt(locator.parse_rn("224.0.0.1"), 64500)  # the system space

prefix = locator.parse_locator_prefix("1115169-10.10.8.0/24")
assert str(prefix) == "1115169-10.10.8.0/24"

addr = IPv8Address.parse("64496.192.0.2.1")    # any notation on input
assert str(addr) == "64496-192.0.2.1"           # the locator on output
```

## Packets

```python
from ipv8lab import shim

packet = shim.build((64496, 0x0A000001), (64499, 0x0A000002), b"Hi IPv8")
assert len(packet) == 12 + 20 + 7               # the shim, the IPv4 header, the payload
received = shim.receive(packet)
assert received.source == (64496, 0x0A000001)
assert received.ipv4 == shim.strip_shim(packet)  # the IPv4 packet is unchanged

over4 = shim.wrap_8over4(packet, 0xC6336401, 0xC0000201)   # across an IPv4-only span
assert shim.parse_ipv4(over4).protocol == 253
assert shim.unwrap_8over4(over4) == packet
assert shim.max_inner_packet(1500, over4=True) == 1500 - 32
```

## Route8

```python
import ipaddress

from ipv8lab import route8
from ipv8lab.route8 import Action, NextHop, Route, Route8, RNPattern

r = Route8()
r.add(Route(RNPattern.exact(64500), ipaddress.IPv4Network("192.0.2.0/24"), "ebgp8",
            (NextHop(None, 0xCB007101, over4=True),)))
d = r.dispatch(1115169, 64500, 0xC0000209)
assert d.action is Action.ROUTE and d.step == 3
assert r.dispatch(1115169, 64501, 0xC0000209).action is Action.DROP    # the RN is matched whole
assert r.dispatch(1115169, 0, 0x08080808).action is Action.IPV4_MAIN   # RN 0: plain IPv4

assert route8.vrf_name(1115169) == "ipv8-1115169"
assert route8.vrf_device_name(1115169) == "ipv8-0011-0421"
assert route8.route_distinguisher(1115169) == "1115169:65535"
even, odd = route8.gateway_pair(ipaddress.IPv4Network("10.10.8.0/24"))
assert (str(ipaddress.IPv4Address(even)), str(ipaddress.IPv4Address(odd))) == ("10.10.8.254", "10.10.8.253")
```

## ACL8

```python
from ipv8lab.acl8 import ACL8, Action, Flow

web = (1115169, 0x0A010105)
acl = ACL8()
acl.load(["deny ip 64500-0.0.0.0/0 any"], device=web,
         claims={"ipv8:accept-ports": ["443"], "ipv8:program": "com.company.webserver"},
         authenticated=True)
assert acl.check(Flow((64500, 1), web, 6, 443)).layer == 1                       # the operator's rule
assert acl.check(Flow((64501, 1), web, 6, 443, "com.company.webserver")).layer == 2  # the declaration
assert acl.check(Flow((64501, 1), web, 6, 443, "evil.exe")).action is Action.DENY   # default deny
```

## XLATE8 and DNS8

```python
import ipaddress

from ipv8lab import dns8
from ipv8lab.route_space_protection import Session, SessionKind
from ipv8lab.xlate8 import TCP, XLATE8, Egress, Endpoint, Packet, Segment

private = 0x7F010101                                            # 127.1.1.1
zs = XLATE8(64500, [0xC000020A],
            [Segment("Vlan10", ipaddress.IPv4Network("10.0.0.0/24"), private)])
handle = zs.dns_answer("Vlan10", 0x0A000005, (64501, 0xC6336414), 300, 0)
assert dns8.is_handle(handle)                                   # from 198.18.0.0/15

out = zs.outbound("Vlan10",
                  Packet(Endpoint(0, 0x0A000005, 40000), Endpoint(0, handle, 443), TCP, shim=False),
                  Egress("isp", session=Session("isp", SessionKind.EBGP8)), 1)
assert [m.value for m in out.entry.modes] == ["4-to-8", "8-to-8"]
assert str(out.packet.src) == "64500-192.0.2.10:40000"

assert dns8.anycast_name(1115169) == "anycast.1115169.asn.arpa."
```

## The Zone Server

```python
import ipaddress
import os

from ipv8lab import oauth8, zsconfig
from ipv8lab.zspair import SyncChannel, ZSPair

pair = ZSPair(ipaddress.IPv4Network("10.10.10.0/24"), 64500, SyncChannel(authenticated=True, encrypted=True))
pair.fail("odd")
assert pair.owners("odd")[0].name == "even"                     # the survivor takes both parities

keys = oauth8.KeyStore("https://zs.example/oauth8", "k1", os.urandom(32))
token = keys.issue({"sub": "alice", "aud": "zs.example", "exp": 2_000_000_000, "iat": 0,
                    "jti": "t-1", "ipv8:rn": ["64500"]})
grant = oauth8.validate(token, keys.issuer, audience="zs.example", now=1, served_rns=frozenset({64500}))
assert grant.rn == 64500

cfg = zsconfig.parse("interface Vlan30\n ip address 64500-10.1.0.1/24\n ip address 64501-10.2.0.1/24\n")
assert zsconfig.problems(cfg) == ["Vlan30: two Primary Route Numbers on one segment (64500, 64501)"]
```

## Pseudowires

```python
from ipv8lab import pseudowire

here = pseudowire.parse("interface Vlan100\n xconnect 1115169-10.1.1.2 100 encapsulation ipv8\n")
there = pseudowire.parse("interface Vlan200\n xconnect 1115169-10.1.1.1 100 encapsulation ipv8\n")
a, b = here.pseudowires["pseudowire0100"], there.pseudowires["pseudowire0100"]
assert not pseudowire.agree(a, b).up                            # encrypted by default: needs the tunnel
assert pseudowire.agree(a, b, tunnel_up=True).up
```

## BGP8, BGP8x

```python
import ipaddress

from ipv8lab import bgp8, bgp8x

p = bgp8.Prefix8(1115169, ipaddress.IPv4Network("10.10.8.0/24"))
assert bgp8.vpnv4_decode(bgp8.vpnv4_encode(p, 16)) == (p, 16)
assert bgp8.nlri8_decode(bgp8.nlri8_encode(p)) == [p]
roas = [bgp8.ROA(bgp8.Prefix8(1115169, ipaddress.IPv4Network("10.10.0.0/16")), 24, 64500)]
assert bgp8.validate_origin(p, 64666, roas) is bgp8.Validity.INVALID

london_frankfurt = bgp8x.Measurements(8_000, 0.01, 95, 100, 180, 100, -50_000, 600)
assert bgp8x.cfv1(london_frankfurt) == 2_148_184_448
```

## Trust state

```python
from ipv8lab.truststate import TrustState

rpki = TrustState("rpki")
rpki.update({"arin": "ta-1"}, now_s=0, operator="alice")
diff = rpki.verify({"arin": "ta-1b"})                          # nothing installed
assert diff.lines() == ["~ arin: ta-1 -> ta-1b"]
assert rpki.stale_warning(8 * 86_400) is not None               # not refreshed for 8 days
```

## Captures

```python
import tempfile
from pathlib import Path

from ipv8lab import pcap04

with tempfile.TemporaryDirectory() as d:
    stats, packets = pcap04.write_demo(Path(d) / "demo.pcap")
    link_type, records = pcap04.read_capture(Path(d) / "demo.pcap")
assert link_type == 1 and len(records) == len(packets)          # Ethernet
assert records[0][12:14] == b"\x88\xb5"                         # EtherType 0x88B5
```

## draft-02 modules

The -02 modules stay importable for `--draft 02` work: `packet` (the 28-octet header under -02),
`route` and `vrf` (two-tier routing), `simulator`, `zoneserver`, `dhcp8`, `xlate8_flow`,
`xlate8_lb`, `bgp8_selection`, `cost_factor`, `icmpv8`, `tunnel` (8to4) and the others listed in
[Architecture](architecture.md#draft-02-models). Inside `draft.use("02")` they behave as in
release 0.13.0.
