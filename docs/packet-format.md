[← Home](index.md)

# IPv8 Packet Format

## draft-04: the shim (Section 7.1)

The default. A 12-octet shim in front of an unchanged IPv4 packet; the Local Addresses are the
IPv4 source and destination, so adding or removing the shim never touches the IPv4 header or its
checksum (`ipv8lab.shim`).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  Rsvd |                Cost Factor (CF)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Source Route Number                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Destination Route Number                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      IPv4 packet [RFC791]                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Value |
|-------|-------|
| Version | 8, for testing until IANA assigns one |
| Cost Factor | 24 bits, sent as zero until BGP8x specifies them |
| Route Numbers | 32 bits each, matched whole |
| EtherType | 0x88B5 (IEEE 802 Local Experimental) until one is assigned |
| 8-over-4 | the same packet inside an outer IPv4 header, protocol 253 |

## draft-02: the 28-octet header (Section 5.1)

With `ipv8lab --draft 02`. Per [draft-thain-ipv8-02](https://www.ietf.org/archive/id/draft-thain-ipv8-02.html) Section 5.1.

## Header format

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |Type of Service|         Total Length          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |         Header Checksum       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Source ASN Prefix (r.r.r.r)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Source Host Address (n.n.n.n)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Destination ASN Prefix (r.r.r.r)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Destination Host Address (n.n.n.n)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

## Header fields

| Field | Size | Description |
|-------|------|-------------|
| Version | 4 bits | IP version number: **8** |
| IHL | 4 bits | Internet Header Length (7 = 28 bytes) |
| Type of Service | 1 byte | TOS / DSCP |
| Total Length | 2 bytes | Header + payload |
| Identification | 2 bytes | Fragment identification |
| Flags | 3 bits | Fragmentation flags |
| Fragment Offset | 13 bits | Fragment offset |
| Time to Live | 1 byte | TTL hop count |
| Protocol | 1 byte | Upper-layer protocol |
| Header Checksum | 2 bytes | CRC32 truncated to 16 bits |
| Source ASN Prefix | 4 bytes | r.r.r.r of source |
| Source Host Address | 4 bytes | n.n.n.n of source |
| Dest ASN Prefix | 4 bytes | r.r.r.r of destination |
| Dest Host Address | 4 bytes | n.n.n.n of destination |

**Total header size: 28 bytes** (8 octets longer than IPv4)

**Wire format:** `!BBHHHBBHIIII`

## Checksum

CRC32 computed over header (with checksum field set to 0) + payload, truncated to 16 bits (`crc32 & 0xFFFF`).

## ICMPv8 (Section 9)

ICMPv8 extends ICMP for 64-bit addresses. Message types:

| Type | Name |
|------|------|
| 0 | Echo Reply |
| 3 | Destination Unreachable (incl. ASN_UNREACHABLE) |
| 5 | Redirect |
| 8 | Echo Request |
| 11 | Time Exceeded |
| 12 | Parameter Problem |

ICMPv8 uses one's complement checksum (RFC 1071). Header: `!BBHHH` (8 bytes).

## draft-thain-ipv8-04: the shim

Revision -04 withdraws the 28-octet header described above. An IPv8 packet is now a **12-octet
shim followed by a complete, unchanged IPv4 packet** (Section 7.1). `ipv8lab.shim` implements it;
the rest of the toolkit still uses the -02 header for now.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  Rsvd |                Cost Factor (CF)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Source Route Number                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Destination Route Number                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      IPv4 packet [RFC791]                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Size | Rule |
|---|---|---|
| Version | 4 bits | 8 until IANA assigns a value; a shim with any other Version is dropped |
| Rsvd | 4 bits | sent as zero, ignored on receipt |
| Cost Factor | 24 bits | sent as zero, ignored on receipt, until a later document specifies it |
| Source / Destination Route Number | 32 bits each | the upper halves of the two addresses |

- The Local Addresses are the source and destination of the IPv4 header. Prepending or stripping
  the shim never changes the IPv4 header or its checksum; a forwarder decrements the inner TTL and
  updates the checksum exactly as IPv4 does.
- A packet whose source or destination Route Number is in 224.r.r.r or 255.r.r.r is dropped.
- **Native frames** use EtherType `0x88B5` until one is assigned. **8-over-4** puts the IPv8 packet
  inside an outer IPv4 header with Protocol 253.
- **Wire rule:** an IPv8 speaker always sends the shim, also with Destination Route Number 0 (plain
  IPv4 toward the Internet). Bare IPv4 goes only to a neighbour that proved itself IPv4-only.
- **MTU:** the shim adds 12 octets, 8-over-4 adds 32. IPv8 interfaces default to 9000; on a 1500
  link the inner packet is at most 1488.

`IPv8Packet` follows the current revision. Under -04 its `to_bytes()` writes the shim and an IPv4
packet whose TOS, Identification, Flags, Fragment Offset, TTL and Protocol are the packet's fields,
and `from_bytes()` reads them back, so every module built on `IPv8Packet` (NAT8, XLATE8, QoS,
NetFlow8, capture, the simulator and others) produces -04 packets when run with `--draft 04`.
Fragmentation then produces ordinary IPv4 fragments; the header in front of the payload is 32
octets instead of 28.

```python
from ipv8lab import draft
from ipv8lab.address import IPv8Address
from ipv8lab.packet import IPv8Packet

with draft.use("04"):
    p = IPv8Packet(src=IPv8Address.parse("64500-10.0.0.1"),
                   dst=IPv8Address.parse("64501-10.0.0.2"), payload=b"hi", protocol=17)
    len(p.to_bytes())             # 34: 12 (shim) + 20 (IPv4 header) + 2
```

```python
from ipv8lab import shim

packet = shim.build_from_locators("1115169-10.1.1.10", "0-203.0.113.7", b"hello")
len(packet)                       # 37: 12 (shim) + 20 (IPv4 header) + 5
received = shim.receive(packet)
received.source                   # (1115169, 167837962)
received.is_ipv4_compatible       # True: Destination RN 0
outer = shim.wrap_8over4(packet, 0xC6336401, 0xC6336402)   # 8-over-4, Protocol 253
```

## ICMP under draft-04 (support8 Part II)

Under -04, ICMPv8 is ordinary ICMP inside the shim packet; there are no new types, codes or
header (`ipv8lab.icmp8`).

- **Errors** (Time Exceeded, Destination Unreachable) go from the responder's Route Number to the
  original packet's Source Route Number. The IPv4 header carries the responder's and the original
  source's Local Addresses, and the body quotes the original IPv4 header and its first 8 octets,
  not the shim. A router never uses a Route Number it does not hold.
- **Echo** is unchanged; `ping8` of a plain IPv4 address sends bare ICMP.
- **Redirect** is valid only within one segment: never across a Route Number boundary, and
  dropped with a NetLog8 E3 event when received on an external interface.
- **Path MTU**: Fragmentation Needed reports the MTU net of the shim (1488 on a 1500 link), 32
  octets less for 8-over-4. Reports below 576 are ignored; repeated reductions from one source
  raise an E3 event.

traceroute8 shows each hop as `<RN>-<LA>` with markers. `ipv8lab --draft 04 traceroute support8`
reproduces the example path of support8 Section 3.6:

```
   1  1115169-10.10.8.254   ...  zone-server
   2  1115169-10.1.1.1      ...  edge
   3  222.1.1.1-10.255.0.1  ...  scoped  [RN change] [scoped link]
   4  200.12.1.22-10.0.0.1  ...  rine    [RN change] [RINE]
   5  64500-192.0.2.8       ...  destination  [RN change] [destination]
```

