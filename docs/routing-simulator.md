[← Home](index.md)

# Routing

## Route8 (support8-00 Part III)

The Route Number selects the table; the Local Address is looked up by longest prefix inside it. A
Route Number is always matched whole: `1115169-192.0.2.0/24`, `64500-192.0.2.0/24` and
`0-192.0.2.0/24` are three different routes.

A received packet is dispatched in this order (Section 4.2):

| Step | Condition | Action |
|------|-----------|--------|
| 0 | source or destination RN in 224.x or 255.x | drop |
| 1 | destination RN 0 | remove the shim, route as plain IPv4 |
| 2 | the RN is bound here | its target: a Provider Edge VRF `ipv8-<RN>` (RD and RT `<RN>:65535`) or a per-RN table |
| 3 | routes for the RN | exact RN, then the longest wildcard pattern, then the longest LA prefix |
| 4 | no route | resolve the RN through DNS (ZS records, else anycast) and install an 8D route |
| 5 | still none | the default route of the RN's space, unless the DNS policy is strict; otherwise drop |

```bash
ipv8lab route8 demo
ipv8lab route8 vrf 1115169
ipv8lab route8 gateways 10.10.8.0/24 --la 10.10.8.21
```

Scoped (222) and Route Connect (201) Route Numbers get tables of their own; private (127) Route
Numbers live in the master table. Routes never join tables of different spaces.

## BGP8, OSPF8 and IS-IS8 (routing-protocols-00 Part I)

BGP8 is BGP-4 carrying IPv8 reachability in one of three forms, chosen per session: VPNv4 (the
default), native NLRI8 (AFI 8888) where both peers negotiate it, or IPv4 NLRI with the
asn-ibgp-path large community `4288888888:8:<RN>` where the fabric is plain BGP4.

```bash
ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form native
ipv8lab bgp8 rov 1115169-10.10.8.0/24 64500 --roa 1115169-10.10.0.0/16,24,64500
```

OSPF8 carries entries in an opaque LSA of type 248 and IS-IS8 in TLV 248; routers that do not know
them flood them unread (`ipv8lab.igp8`).

## BGP8x (routing-protocols-00 Part II)

BGP8x adds the Cost Factor, a measured end-to-end metric (CFv1: RTT, loss, congestion, stability,
capacity, economic policy, geographic distance), and Sun Tzu, which verifies the CF a neighbour
advertises against local measurement.

```bash
ipv8lab bgp8x cf --rtt-us 75000 --loss 0.02 --cwnd 90 --days 365 --gbps 400 --km 5500
ipv8lab bgp8x suntzu-demo
```

## The draft-02 routing simulator

`ipv8lab route simulate` runs the two-tier model of draft-thain-ipv8-02 Sections 8.7 and 8.8 over
YAML topologies, and prints a notice under -04:

| Tier | Scope | Lookup key | Purpose |
|------|-------|------------|---------|
| 1 | Global | r.r.r.r | Routes to the AS border router |
| 2 | Local | n.n.n.n | As the IPv4 routing table |

```bash
ipv8lab route simulate --config examples/two_asn_demo.yaml
ipv8lab route simulate --config examples/three_asn_mesh.yaml
```

The topology files name nodes by address (`64496-192.0.2.1`) and routers by number; the trace
shows each hop. The -02 BGP8 path selection with the -02 Cost Factor is `ipv8lab --draft 02 bgp8`.
