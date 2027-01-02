# qlinq

[![CI](https://github.com/sleepybishop/qlinq/actions/workflows/ci.yml/badge.svg)](https://github.com/sleepybishop/qlinq/actions/workflows/ci.yml)

*Resilient QUIC transport with flexible delivery policies, multipath and multicast.*

## Overview

`qlinq` ("clink") is a QUIC-based transport library and toolset built for
links that drop packets, change interfaces or span multiple networks.
Instead of forcing every flow through one reliability model, you declare how
each stream—and even each record—should trade off latency, reliability,
bandwidth and uplinks.

## Delivery policies

Configure defaults on an **endpoint**, override them per **stream**
(independently for send and receive), and refine timing or routing per
**record**:

- **Delivery mode** - Pick a baseline per stream: `reliable` (ordered,
  lossless), `datagram` (raw low-latency), `fixedrate` (proactive FEC for
  steady loss) or `rateless` (adaptive RaptorQ repair for bursty loss).
- **Repair policy** - Set a proactive FEC confidence target, cap parity
  overhead, toggle on-demand reactive repair and bound object age so expired
  data retires instead of stalling fresh frames.
- **Route and uplink policy** - Assign uplink priorities and bandwidth caps,
  restrict streams or records to specific uplinks, or plug in a custom
  scheduler.
- **Group policy** - Control Flexicast multicast per stream (`allow` or
  `unicast-only`), set pacing rate bounds and evict slow receivers so one
  degraded link does not hold back a group.
- **Deadlines and ordering** - Override lifetimes per record (with playout
  deadlines exposed to receivers), choose ordered or unordered FEC delivery
  and fan out independently so a blocked subscriber never stalls others.

A single connection can mix policies freely across named streams:

| Stream | Mode | Policy |
| --- | --- | --- |
| `control/cmd` | `reliable` | Ordered, lossless across all uplinks |
| `video/main` | `fixedrate` | Proactive FEC, 150 ms deadline, Wi-Fi preferred |
| `telemetry/gps` | `datagram` | Lowest latency, no repair, drop if late |
| `logs/sync` | `rateless` | Adaptive RaptorQ repair, capped parity, Wi-Fi only |

## Topologies

Start with a **1:1 connection** between two endpoints. Add uplinks (Ethernet,
Wi-Fi, cellular, satcom) with live interface discovery for **multipath**
aggregation and failover, enable **Flexicast** to send shared datagrams once
to a multicast group with MCBBR congestion control and unicast fallback, or
run a **bridge** between `qlinq-2` and `moq-lite-07` relays (including timed
Vultitap media exports).

```text
               +-- Wi-Fi ----+
App / TUN ----+               +----> Peer (or Flexicast group)
               +-- Cellular -+
```

Connections verify peer certificates by default using mutual TLS (system or
private CAs), support application auth tokens and offer optional hybrid
post-quantum key exchange.

## What's included

- **`libqlinq.a`** (`qlinq.h`) - Embeddable C/C++ transport library for
  endpoints, named streams, delivery policies and owned events (plus
  unicast-only `libqlinq_unicast.a`).
- **`qlinq-app`** - CLI tool to send, receive and bridge streams across
  unicast, multipath, FEC, Flexicast and MoQ Lite (`qlinq-app --help`).
- **`qlinq-tun`** - Single-binary Linux multipath IPv4 tunnel with built-in
  pairing, saved profiles, diagnostics, optional GSO/GRO offloads and
  Prometheus metrics.

## Quick start

Build the libraries and tools (pass `CODEC_TARGET=portable` for binaries
intended for other CPUs):

```bash
git submodule update --init --recursive
make
```

Send and receive a 512-byte rateless-protected payload locally (generate the
self-signed test certificates first with `make gencerts`):

```bash
make gencerts

./qlinq-app --listen 8888 --bind 127.0.0.1 \
  --cert t/assets/server.crt --key t/assets/server.key \
  --auth-token test --insecure-no-verify --input payload.bin \
  --message-size 512 --count 1 --wait-subscribers 1 --one-shot

./qlinq-app --peer 127.0.0.1:8888 --auth-token test \
  --insecure-no-verify --output received.bin --receive-count 1
```

For production, omit `--insecure-no-verify` and supply `--ca` (or use the
system trust store) alongside `QLINQ_AUTH_TOKEN` or `--auth-token`.

Run the test suite with `make check` and format C sources with `make indent`.

## Getting started

- **[Native application API](docs/application-api.md)** - Embed `libqlinq.a`
  via `qlinq.h` for contexts, endpoints, streams and delivery policies.
- **[Linux TUN quickstart](docs/tun-tool.md)** - Install `qlinq-tun`, pair
  two Linux machines, manage profiles (`up`/`status`/`diag`/`down`) and
  export Prometheus metrics.
- **[Transport architecture](docs/transport-architecture.md)** - Internal
  modules, multipath scheduling, FEC recovery and Flexicast design.
- **[Wire protocol](docs/wire-protocol.md)** - `qlinq-2` ALPN, control
  framing, HELLO negotiation and recovery checkpoints.
