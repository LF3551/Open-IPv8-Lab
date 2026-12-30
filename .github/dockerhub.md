# Open-IPv8-Lab

Experimental userspace toolkit implementing [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) and its companion drafts (support8, zoneserver, routing-protocols). The -02 behaviour of earlier releases stays available with `--draft 02`.

## Quick Start

```bash
docker run --rm lf3551/open-ipv8-lab addr parse 64496-192.0.2.1
docker run --rm lf3551/open-ipv8-lab packet build --src 64496-192.0.2.1 --dst 64497-198.51.100.7 --payload hello
docker run --rm lf3551/open-ipv8-lab traceroute support8
docker run --rm lf3551/open-ipv8-lab --draft 02 addr parse 64496.192.0.2.1
```

Also on [ghcr.io/lf3551/open-ipv8-lab](https://github.com/LF3551/Open-IPv8-Lab/pkgs/container/open-ipv8-lab) and [PyPI](https://pypi.org/project/open-ipv8-lab/).

- Source: https://github.com/LF3551/Open-IPv8-Lab
- Documentation: https://open-ipv8-lab.readthedocs.io
- License: Apache-2.0
