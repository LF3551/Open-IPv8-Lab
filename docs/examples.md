[← Home](index.md)

# Examples

Step-by-step walkthroughs of draft-thain-ipv8-04 and its companion drafts. Every output on this page is real: `scripts/make_examples_md.py` runs the commands and writes it.

## Table of Contents

1. [Addresses: Route Number and Local Address](#1-addresses-route-number-and-local-address)
2. [Route spaces](#2-route-spaces)
3. [Packets: the 12-octet shim](#3-packets-the-12-octet-shim)
4. [Route8](#4-route8)
5. [ACL8](#5-acl8)
6. [The Zone Server](#6-the-zone-server)
7. [Pseudowires](#7-pseudowires)
8. [BGP8 and BGP8x](#8-bgp8-and-bgp8x)
9. [traceroute8 and Wireshark](#9-traceroute8-and-wireshark)
10. [Trust state](#10-trust-state)

## 1. Addresses: Route Number and Local Address

An IPv8 address is a Route Number (RN) and a Local Address (LA), written `<RN>-<LA>` (draft-thain-ipv8-04 Section 3). The -02 notations are still accepted on input.

```bash
ipv8lab addr parse 64496-192.0.2.1
```

```text
$ ipv8lab addr parse 64496-192.0.2.1
Input                 64496-192.0.2.1
Format                Locator <RN>-<LA> (draft-04)
Locator               64496-192.0.2.1
Route Number          64496
Local Address         192.0.2.1
Route space           public
RN block              RIR-allocated conventional ASN pool (Active)
```

A Route Number can be written as four octets; the RN block tells its route space:

```bash
ipv8lab addr parse 127.1.0.0-10.0.0.5
```

```text
$ ipv8lab addr parse 127.1.0.0-10.0.0.5
Input                 127.1.0.0-10.0.0.5
Format                Locator <RN>-<LA> (draft-04)
Locator               127.1.0.0-10.0.0.5
Route Number          127.1.0.0
Local Address         10.0.0.5
Route space           private
RN block              Private internal (Active)
```

Input in a -02 notation is read and shown as a locator:

```bash
ipv8lab addr parse 64496.192.0.2.1  # -02 notation on input
```

```text
$ ipv8lab addr parse 64496.192.0.2.1
Input                 64496.192.0.2.1
Format                ASN dot notation
Locator               64496-192.0.2.1
Route Number          64496
Local Address         192.0.2.1
Route space           public
RN block              RIR-allocated conventional ASN pool (Active)
```

JSON for scripts:

```bash
ipv8lab addr parse 222.1.1.1-10.1.1.1 --json
```

```text
$ ipv8lab addr parse 222.1.1.1-10.1.1.1 --json
{
  "input": "222.1.1.1-10.1.1.1",
  "format": "Locator <RN>-<LA> (draft-04)",
  "draft": "04",
  "locator": "222.1.1.1-10.1.1.1",
  "route_number": "222.1.1.1",
  "route_number_value": 3724607745,
  "local_address": "10.1.1.1",
  "route_space": "scoped",
  "rn_block": "Scoped Route Numbers",
  "rn_block_status": "Active",
  "asn_simplification": true
}
```

## 2. Route spaces

Public, private (127), scoped (222), Route Connect (201) and system (224, 255) Route Numbers never mix: a private RN never crosses an inter-AS session, a scoped one only where agreed (-04 Section 10.3).

```bash
ipv8lab spaceprot adv 127.1.1.1
```

```text
$ ipv8lab spaceprot adv 127.1.1.1
REJECT: RN 127.1.1.1 on peer-1
  Private RN 127.1.1.1 in an inter-AS advertisement MUST be rejected (Section 10.3)
  NetLog8 SEC-ALERT at session peer-1
```

```bash
ipv8lab spaceprot adv 222.1.1.1 --agreed 222.1.1.1
```

```text
$ ipv8lab spaceprot adv 222.1.1.1 --agreed 222.1.1.1
ACCEPT: RN 222.1.1.1 on peer-1
  Scoped RN 222.1.1.1 agreed on this session: install only into its bound table, never re-advertise (Section 10.3)
```

```bash
ipv8lab spaceprot adv 200.1.1.1 --kind ebgp8
```

```text
$ ipv8lab spaceprot adv 200.1.1.1 --kind ebgp8
REJECT: RN 200.1.1.1 on peer-1
  RINE RN 200.1.1.1 from a non-RINE peer MUST be rejected (Section 10.3)
  NetLog8 SEC-ALERT at session peer-1
```

## 3. Packets: the 12-octet shim

An IPv8 packet is a 12-octet shim (Version, Cost Factor, Source and Destination RN) in front of an unchanged IPv4 packet (-04 Section 7).

```bash
ipv8lab packet build --src 64496-10.0.0.1 --dst 64499-10.0.0.2 --payload "Hi IPv8" -o demo.bin
```

```text
$ ipv8lab packet build --src 64496-10.0.0.1 --dst 64499-10.0.0.2 --payload "Hi IPv8" -o demo.bin
Format                draft-04: 12-octet shim + IPv4 packet
Shim                  800000000000fbf00000fbf3
Version               8
Source                64496-10.0.0.1
Destination           64499-10.0.0.2
TTL                   64
Protocol              17
IPv4 checksum         0x26D0
Payload length        7 bytes
Total size            39 bytes
Written to demo.bin
```

```bash
ipv8lab packet dump demo.bin
```

```text
$ ipv8lab packet dump demo.bin
File: demo.bin  (39 bytes)

00000000  80 00 00 00 00 00 FB F0 00 00 FB F3 45 00 00 1B  |............E...|
00000010  00 00 40 00 40 11 26 D0 0A 00 00 01 0A 00 00 02  |..@.@.&.........|
00000020  48 69 20 49 50 76 38                             |Hi IPv8|
```

```bash
ipv8lab packet parse demo.bin
```

```text
$ ipv8lab packet parse demo.bin
Format                draft-04: 12-octet shim + IPv4 packet
Shim                  800000000000fbf00000fbf3
Version               8
Source                64496-10.0.0.1
Destination           64499-10.0.0.2
TTL                   64
Protocol              17
IPv4 checksum         0x26D0
Payload length        7 bytes
Total size            39 bytes
```

## 4. Route8

The Route Number selects the table; the Local Address is looked up by longest prefix inside it (support8-00 Part III).

```bash
ipv8lab route8 vrf 1115169
```

```text
$ ipv8lab route8 vrf 1115169
Route Number    1115169
VRF             ipv8-1115169
Device          ipv8-0011-0421
RD / RT         1115169:65535
RD (type 2)     000200110421ffff
asn-ibgp-path   4288888888:8:1115169
```

The even/odd Zone Server pair of a segment:

```bash
ipv8lab route8 gateways 10.10.8.0/24 --la 10.10.8.21
```

```text
$ ipv8lab route8 gateways 10.10.8.0/24 --la 10.10.8.21
Even gateway    10.10.8.254
Odd gateway     10.10.8.253
10.10.8.21: active 10.10.8.253, failover 10.10.8.254
```

Dispatch in the order of Section 4.2, and the route display of Section 4.13:

```bash
ipv8lab route8 demo
```

```text
$ ipv8lab route8 demo
Dispatch (Section 4.2):
  224.0.0.1-10.0.0.1       step 0: drop       source or destination RN in 224.x or 255.x
  0-8.8.8.8                step 1: ipv4-main  RN 0: shim removed, plain IPv4 through the main FIB
  1115172-10.20.0.1        step 2: target     RN bound here
  64500-192.0.2.9          step 3: route      RN route, longest match on the LA
  64501-10.0.0.1           step 4: route      route learned through DNS (8D)
  222.1.1.1-10.0.0.1       step 5: drop       no route

Route display (Section 4.13):
  C    1115169-10.10.8.0/24 connected, Gi1/1
  O8   1115169-10.10.9.0/24 [110/2] via 1115169-10.10.8.254
  B8   64500-192.0.2.0/24 [20/0] via 203.0.113.1 (8-over-4)
  S    0-0.0.0.0/0 [1/0] via 1115169-10.10.8.254 even
                         via 1115169-10.10.8.253 odd
  8D   64501 [230/0] via 198.51.100.7 (8-over-4, from DNS)
```

## 5. ACL8

Three layers: the operator's rules, the auto-ACL a device declares in its token, and default deny (support8-00 Part IV).

```bash
ipv8lab acl8 demo
```

```text
$ ipv8lab acl8 demo
access-list 10 deny ip 64500-0.0.0.0/0 any
access-list 10 deny ip 0-0.0.0.0/0 any
access-list 10 permit ip 222.*.*.*-0.0.0.0/0 127.10.10.*-0.0.0.0/0

from RN 64500                     DENY    layer 1: access-list 10 deny ip 64500-0.0.0.0/0 any
plain IPv4 (RN 0)                 DENY    layer 1: access-list 10 deny ip 0-0.0.0.0/0 any
scoped client to the datacentre   PERMIT  layer 1: access-list 10 permit ip 222.*.*.*-0.0.0.0/0 127.10.10.*-0.0.0.0/0
declared web service              PERMIT  layer 2: accept 443
another program on port 443       DENY    layer 3: default deny

POLICY: Layer 1 'access-list 10 deny ip 64500-0.0.0.0/0 any' overrides the declaration 'accept 443'
POLICY: Layer 1 'access-list 10 deny ip 0-0.0.0.0/0 any' overrides the declaration 'accept 443'
SEC-ALERT: Default deny 64501-0.0.0.5 -> 1115169-10.1.1.5
```

```bash
ipv8lab acl8 check --src 64500-10.0.0.1 --dst 1115169-10.1.1.5 --rule "deny ip 64500-0.0.0.0/0 any log" --port 443
```

```text
$ ipv8lab acl8 check --src 64500-10.0.0.1 --dst 1115169-10.1.1.5 --rule "deny ip 64500-0.0.0.0/0 any log" --port 443
DENY by Layer 1 (manual): deny ip 64500-0.0.0.0/0 any log
  E3: Denied 64500-10.0.0.1 -> 1115169-10.1.1.5: deny ip 64500-0.0.0.0/0 any log
```

## 6. The Zone Server

XLATE8, the even/odd pair, admission with EdDSA tokens and configuration checks (zoneserver-00).

XLATE8: an IPv4-only host in a private RN reaches another organisation's service (Section 5.7):

```bash
ipv8lab zs xlate8
```

```text
$ ipv8lab zs xlate8
IPv4-only host 10.0.0.5 in private RN 127.1.1.1 asks DNS8 for B's service:
  DNS8 answers the handle 198.18.0.0
  A's Zone Server (4-to-8 then 8-to-8): 64500-192.0.2.10:40000 -> 64501-198.51.100.20:443
  B's Zone Server (published service): -> 127.9.9.9-10.0.0.7:443
  The reply reaches the host as bare IPv4 from the handle: 198.18.0.0 -> 10.0.0.5

8-to-4: the same host's RN 127.1.1.1 packet to the IPv4 Internet (RN 0):
  leaves wan0 as 203.0.113.1:5000 -> 8.8.8.8:53 (shim removed, NAT)
```

The pair: failover and the return of the failed member (Section 4):

```bash
ipv8lab zs pair
```

```text
$ ipv8lab zs pair
Gateways: even 10.10.10.254, odd 10.10.10.253
Host 10.10.10.21 (odd): Router option 10.10.10.253, 10.10.10.254
odd fails: the even member sends 2 gratuitous announcements (ARP8 and ARP) for 10.10.10.253
  odd parity now forwarded by: even
odd returns: syncing, forwards nothing until synchronised
odd synchronised: odd parity forwarded by odd
  even takes parity odd
  odd synchronised, takes parity odd back
```

A token for a Route Number this interface serves, and one for a Route Number it does not:

```bash
ipv8lab zs token
ipv8lab zs token --rn 64501  # exits 1
```

```text
$ ipv8lab zs token
Token (EdDSA): eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6Imsx...
ADMITTED: alice bound to Route Number 64500

$ ipv8lab zs token --rn 64501
Token (EdDSA): eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6Imsx...
REFUSED: ipv8:rn names 64501, not served on this interface
```

A configuration checked as at commit (Section 12.2):

```bash
cat > zs.cfg <<'EOF'
hostname zs-even
interface GigabitEthernet1/1
 description anycast leg
 ip address 192.0.2.2/30
 ip outside
interface Vlan30
 ip address 64500-10.1.0.1/24
 ip address 64501-10.2.0.1/24
EOF
ipv8lab zs config-check zs.cfg  # exits 1
```

```text
$ ipv8lab zs config-check zs.cfg
REJECT: Vlan30: two Primary Route Numbers on one segment (64500, 64501)
warning: No native, management: the two legs and the management port are the operational minimum
Interfaces: 2; legs: anycast GigabitEthernet1/1; native -; management -
```

## 7. Pseudowires

Layer 2 cross-connects between Zone Servers, encrypted inside their WireGuard tunnel (support8-00 Section 4.6).

```bash
cat > here.cfg <<'EOF'
interface Vlan100
 xconnect 1115169-10.1.1.2 100 encapsulation ipv8
EOF
cat > there.cfg <<'EOF'
interface Vlan200
 xconnect 1115169-10.1.1.1 100 encapsulation ipv8
EOF
ipv8lab pseudowire convert here.cfg
```

```text
$ ipv8lab pseudowire convert here.cfg
! converted from: xconnect 1115169-10.1.1.2 100 encapsulation ipv8
interface pseudowire0100
 encapsulation ipv8
 ! the VC-ID must match
 neighbor 1115169-10.1.1.2 100
 mtu 9000
!
l2vpn xconnect context vc0100
 member Vlan100
 member pseudowire0100
!
```

Down without the encrypted tunnel, up with it:

```bash
ipv8lab pseudowire check here.cfg there.cfg  # exits 1
ipv8lab pseudowire check here.cfg there.cfg --tunnel-up
```

```text
$ ipv8lab pseudowire check here.cfg there.cfg
pseudowire0100: DOWN
  no encrypted tunnel to the peer (ip remote zoneserver ... encrypt)

$ ipv8lab pseudowire check here.cfg there.cfg --tunnel-up
pseudowire0100: UP, VC 100, MTU 9000
```

## 8. BGP8 and BGP8x

BGP8 carries IPv8 routes as VPNv4, native NLRI8 or the asn-ibgp-path community; BGP8x adds the Cost Factor and Sun Tzu (routing-protocols-00).

```bash
ipv8lab bgp8 encode 1115169-10.10.8.0/24
ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form native
ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form community
```

```text
$ ipv8lab bgp8 encode 1115169-10.10.8.0/24
1115169-10.10.8.0/24  VPNv4 NLRI, RD and RT 1115169:65535, label 16
70000101000200110421ffff0a0a08

$ ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form native
1115169-10.10.8.0/24  MP_REACH_NLRI, AFI 8888 / SAFI 1
800e1122b80104c00002010038001104210a0a08

$ ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form community
1115169-10.10.8.0/24  IPv4 NLRI + large community 4288888888:8:1115169
180a0a08c0200cffa340380000000800110421
```

Route origin validation:

```bash
ipv8lab bgp8 rov 1115169-10.10.8.0/24 64666 --roa 1115169-10.10.0.0/16,24,64500
```

```text
$ ipv8lab bgp8 rov 1115169-10.10.8.0/24 64666 --roa 1115169-10.10.0.0/16,24,64500
1115169-10.10.8.0/24 from AS64666: invalid
```

CFv1 for the London-Frankfurt example of Section 4.2.4:

```bash
ipv8lab bgp8x cf --rtt-us 8000 --loss 0.01 --cwnd 95 --days 180 --gbps 100 --economic -50000 --km 600
```

```text
$ ipv8lab bgp8x cf --rtt-us 8000 --loss 0.01 --cwnd 95 --days 180 --gbps 100 --economic -50000 --km 600
Rtt         +800,000
Loss        +1,000
Congestion  +250,000
Stability   -300,000
Capacity    -200,000
Economic    -50,000
Geographic  +199,800
CF          2,148,184,448
```

Sun Tzu verifies the CF a neighbour advertises:

```bash
ipv8lab bgp8x suntzu-demo
```

```text
$ ipv8lab bgp8x suntzu-demo
honest   advertised 2,156,758,942  accepted 2,156,758,942  PROBATIONARY
honest   advertised 2,156,758,942  accepted 2,156,758,942  PROBATIONARY
honest   advertised 2,156,758,942  accepted 2,156,758,942  PROBATIONARY
honest   advertised 2,156,758,942  accepted 2,156,758,942  PROBATIONARY
honest   advertised 2,156,758,942  accepted 2,156,758,942  VERIFIED
gaming   advertised 1,556,758,942  accepted 2,156,758,942  PENALIZED
gaming   advertised 1,856,758,942  accepted 2,156,758,942  PENALIZED
gaming   advertised 1,856,758,942  accepted      rejected  BLOCKED
route-space violation   -> BLOCKED

CF-TRUST-CHANGE None -> PROBATIONARY (timeout, severity 6)
CF-TRUST-CHANGE PROBATIONARY -> VERIFIED (score_drop, severity 4)
CF-TRUST-CHANGE VERIFIED -> PENALIZED (anomaly, severity 2)
CF-TRUST-CHANGE PENALIZED -> BLOCKED (anomaly, severity 2)

Global trust-mode: enforce
Neighbor          ASN     Mode      State          Score
203.0.113.1       13335   inherit   BLOCKED        93%
```

## 9. traceroute8 and Wireshark

traceroute8 marks Route Number changes, RINE and scoped links (support8-00 Section 3.6); captures use EtherType 0x88B5 and the generated Lua dissector.

```bash
ipv8lab traceroute support8
```

```text
$ ipv8lab traceroute support8
traceroute8 to 64500-192.0.2.8 from 1115169-10.10.8.10, 5 hops max
   1  1115169-10.10.8.254                9.42 ms  zone-server  TIME_EXCEEDED
   2  1115169-10.1.1.1                   9.32 ms  edge        TIME_EXCEEDED
   3  222.1.1.1-10.255.0.1               7.42 ms  scoped      TIME_EXCEEDED [RN change] [scoped
link]
   4  200.12.1.22-10.0.0.1              12.70 ms  rine        TIME_EXCEEDED [RN change] [RINE]
   5  64500-192.0.2.8                   12.93 ms  destination  reached [RN change] [destination]

✓ Destination reached in 5 hops
```

```bash
ipv8lab pcap demo -o demo.pcap
ipv8lab pcap dissector -o ipv8_dissector_04.lua
```

```text
$ ipv8lab pcap demo -o demo.pcap
PCAP Demo (draft-04)
  #1 Public RN to public RN: 64496-10.0.1.1 -> 64497-10.0.1.100
  #2 Reply: 64497-10.0.1.100 -> 64496-10.0.1.1
  #3 Private RN 127.x: 127.10.60.10-10.0.0.1 -> 127.10.60.10-10.0.0.2
  #4 Scoped RN 222.x: 222.0.0.1-10.1.1.1 -> 222.0.0.1-10.1.1.2
  #5 To the IPv4 Internet (RN 0): 1115169-10.1.1.10 -> 0-203.0.113.7
  #6 8-over-4 across an IPv4-only path: 64496-10.0.1.1 -> 64499-10.0.1.42

✓ 6 packets → demo.pcap (554 bytes)
Open with: wireshark -X lua_script:ipv8_dissector_04.lua demo.pcap

$ ipv8lab pcap dissector -o ipv8_dissector_04.lua
✓ Dissector written to ipv8_dissector_04.lua
```

## 10. Trust state

RPKI payloads, RINE membership and Sun Tzu baselines change only by operator command: verify shows the diff, update installs it, rollback replays a previous version (-04 Sections 4.9, 10.7).

```bash
cat > rpki-v1.json <<'EOF'
{"arin": "ta-1", "ripe": "ta-2"}
EOF
cat > rpki-v2.json <<'EOF'
{"arin": "ta-1b", "apnic": "ta-3"}
EOF
ipv8lab trust update rpki rpki-v1.json --operator alice
ipv8lab trust verify rpki rpki-v2.json
ipv8lab trust update rpki rpki-v2.json --operator alice
ipv8lab trust rollback rpki 1 --operator alice
ipv8lab trust status
```

```text
$ ipv8lab trust update rpki rpki-v1.json --operator alice
rpki: version 1 installed by alice
  + arin: ta-1
  + ripe: ta-2

$ ipv8lab trust verify rpki rpki-v2.json
+ apnic: ta-3
- ripe: ta-2
~ arin: ta-1 -> ta-1b

$ ipv8lab trust update rpki rpki-v2.json --operator alice
rpki: version 2 installed by alice
  + apnic: ta-3
  - ripe: ta-2
  ~ arin: ta-1 -> ta-1b

$ ipv8lab trust rollback rpki 1 --operator alice
rpki: version 1 replayed as version 3

$ ipv8lab trust status
rpki: version 3, 2 entries; retained: 1, 2
```

## The draft-02 behaviour

Everything above follows draft-thain-ipv8-04, the default. The -02 behaviour of earlier releases is one
option away, and the commands that only exist for -02 say so under -04:

```bash
ipv8lab --draft 02 addr parse 64496.192.0.2.1
ipv8lab --draft 02 route simulate --config examples/two_asn_demo.yaml
```

| -02 command group | Replaced in -04 by |
|---|---|
| `zone` | `zs` |
| `xlate8`, `xlate8lb` | `zs xlate8`, `zs pair` |
| `bgp8` path selection, `cf` | `bgp8 encode`, `bgp8 rov`, `bgp8x` |
| `route` (two-tier routing) | `route8` |
| `rineprot`, `ilinkprot` | `spaceprot` |
| `whois8`, `prefixenf`, `interop`, `ilink`, `cgnat`, `vpc` | removed or replaced; see [draft-04](draft-04.md) |

Stateful commands keep their state between invocations in `$IPV8LAB_STATE_DIR` (default
`~/.ipv8lab/state`): `ipv8lab state show`, `ipv8lab state reset`.
