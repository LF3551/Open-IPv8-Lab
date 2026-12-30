[← Back to README](../README.md)

# Examples

Sample configs, scripts, and data for Open-IPv8-Lab.

## Files

| File | Description | Used by |
|------|-------------|---------|
| [`two_asn_demo.yaml`](two_asn_demo.yaml) | Two Route Numbers: 2 hosts, 2 routers | `ipv8lab route simulate --config` |
| [`three_asn_mesh.yaml`](three_asn_mesh.yaml) | Three Route Numbers in a triangle mesh | `ipv8lab route simulate --config` |
| [`address_examples.txt`](address_examples.txt) | Sample addresses: `<RN>-<LA>` locators first, then the -02 notations accepted on input | Reference |
| [`packet_demo.py`](packet_demo.py) | Build and parse an IPv8 packet using the Python API | `python examples/packet_demo.py` |
| [`routing_demo.py`](routing_demo.py) | Run a routing simulation programmatically (loads `two_asn_demo.yaml`) | `python examples/routing_demo.py` |
| [`udp_demo.py`](udp_demo.py) | Async UDP transport demo — nodes exchange packets over localhost sockets | `python examples/udp_demo.py` |

## YAML topology format

Network configs use the following structure:

```yaml
network:
  name: <topology-name>

nodes:
  - name: <host-name>
    address: <RN>-<LA>         # e.g. 64496-192.0.2.1 (the -02 notations are accepted too)
    type: host

routers:
  - name: <router-name>
    asn: <RN>                  # the router's Route Number

links:
  - from: <node-or-router>
    to: <node-or-router>

routes:
  - router: <router-name>
    destination_prefix: "<r.r.r.r>"   # a Route Number as four octets
    next_hop: <router-name>
    interface: <interface-name>
```

## Quick run

```bash
# Route simulation (the -02 two-tier model; Route8 is `ipv8lab route8 demo`)
ipv8lab route simulate --config examples/two_asn_demo.yaml

# Three Route Numbers in a mesh
ipv8lab route simulate --config examples/three_asn_mesh.yaml

# Python scripts
python examples/packet_demo.py
python examples/routing_demo.py
```
