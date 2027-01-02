# Linux TUN tool

The supported pilot connects two Linux machines, with one reachable IPv4 UDP
listener. It carries ordinary IP applications through an encrypted, authenticated
QUIC transport with optional FEC. Each endpoint can select up to four uplinks.
There is no registration server or hosted control plane.

## Install

Runtime requirements: OpenSSL libraries, iproute2, Linux TUN, and an unprivileged
`qlinq` service account. `qlinq-tun` is a single native executable; neither Python
nor the OpenSSL CLI is required on the target. Identity generation and validation
use the linked OpenSSL library. Source builds need a C compiler and OpenSSL
development headers. Python 3 is used only by development tests and packaging;
the test certificate fixtures also use the OpenSSL CLI.

```sh
make -j4
sudo make install-tun
sudo systemd-sysusers /usr/local/lib/sysusers.d/qlinq.conf
sudo systemctl daemon-reload
```

`make package-tun` produces a Linux tar archive containing the single executable,
service template, sysusers definition and this guide. It is built for the build
host's architecture and library ABI with portable codec targeting. Test this
unsigned pilot artifact on the target distribution before deployment.
The install target supports `DESTDIR` and `PREFIX` for packaging.

To install the archive on a matching target, extract its `usr/local` tree at
the filesystem root, then run the `systemd-sysusers` and `daemon-reload` commands
above. Existing JSON profiles and pairing bundles from the earlier Python
launcher are compatible; no conversion or re-pairing is needed. The obsolete
`qlinq-tun-engine` file from an earlier installation is no longer used or shipped.

Without systemd, create a dedicated non-login `qlinq` account using the host's
account tools and use `up`/`down` or a foreground `run` under your supervisor.

## Pair two machines

On the listener, substitute its publicly reachable IP and actual interface:

```sh
sudo qlinq-tun init office --listen 203.0.113.10:8888 --uplink eth0
```

This generates a private identity and
`/etc/qlinq/tunnels/office/invite.json`. Transfer that invitation to the client
over an authenticated channel such as SSH. It contains a pairing secret; do not
publish it. The private identity key never leaves the machine. Allow UDP port
8888 in the listener's firewall (and port forwarding if it is behind NAT).

On the client, after transferring the invitation:

```sh
sudo qlinq-tun init office --invite ./invite.json --uplink eth0 --uplink wwan0
```

The client generates its own private key and a public identity bundle at
`/etc/qlinq/tunnels/office/peer.json`. Transfer that bundle back over the same
trusted channel, then on the listener:

```sh
sudo qlinq-tun pair office ./peer.json
```

Compare the printed SHA-256 fingerprints over your trusted channel. Pairing
trusts exactly the supplied self-signed identity as a trust anchor; invitations
are not an online enrollment service. A listener accepts one paired client.
Certificates expire after 365 days. For this pilot, re-pair using a new tunnel
profile to rotate or revoke credentials; automated renewal is not implemented.

On both machines:

```sh
sudo qlinq-tun diag office
sudo qlinq-tun up office
sudo qlinq-tun status office
```

On the client:

```sh
ping 10.88.0.1
```

The default listener/client tunnel addresses are `10.88.0.1` and `10.88.0.2`.
Choose another pair during listener initialization using `--local-ip` and
`--peer-ip`. Each is configured as an explicit point-to-point endpoint. Use
`--interface` to choose the device name; otherwise a stable name is derived from
the profile name. Existing interfaces are never commandeered.

`up` means the local process started; `status` must say `connected` to confirm
authentication. A local `diag` success alone does not prove the remote peer is
reachable. `--mock` is a developer-only loopback mode, explicitly marked in
`status --json`. Pass `--config-dir DIR` to store profiles outside
`/etc/qlinq/tunnels`.

## Configuration and routes

The complete profile lives in `/etc/qlinq/tunnels/office/config.json`, mode 600
inside a mode 700 directory. Stop the tunnel before editing it, run `diag`,
then start again. Unknown keys are rejected. Both peers must use the same
delivery mode and compatible MTUs. Names, secrets and track IDs are generated
by the pairing workflow rather than entered independently.

Important fields:

| Field | Meaning |
| --- | --- |
| `uplinks` | Exact Linux interface names; one IPv4 address per available interface at startup |
| `mode` | `fixedrate` (default), `rateless`, `datagram`, or `reliable` |
| `mtu` | Inner IP MTU, 1280–2000, default 1400; configure the same value on both peers |
| `routes` | Explicit remote IPv4 subnets, e.g. `["192.168.50.0/24"]` |
| `queue_ms` | Maximum age of packets in the helper's userspace queues, default 100 ms |
| `media_detection` | Enable automatic delivery profiles for outgoing inner packets, default `false` |
| `run_as` | Unprivileged transport user, default `qlinq` (also settable via `init --run-as USER`) |
| `tls_group_policy` | TLS key-exchange policy: `classical` (default), `prefer-hybrid`, or `require-hybrid` (also settable via `init --tls-group-policy`) |
| `scheduler` | Transport scheduler profile, default `"default"` |

The queue limit is **not an end-to-end delivery deadline**. FEC assembly,
transport queues, the network and the application have separate timing behavior.
Measure application latency before choosing a real-time deployment profile.
Reliable mode can add head-of-line delay to inner TCP; benchmark the default FEC
datagram mode first for general packet tunneling.

`--route SUBNET` can also be supplied at initialization. The helper adds routes
without replacing existing ones. They disappear when the non-persistent TUN
closes, including on worker failure. Default routes and routes containing known
tunnel/transport endpoints are rejected. Existing route conflicts fail startup.
For routed LANs you must separately arrange IP forwarding, firewall rules and
return routes on the gateways; qlinq does not change those global settings.

Each selected uplink must already be able to reach the remote endpoint through
the host's routing policy. Selecting interfaces does not configure modem dialing,
DHCP, carrier gateways, NAT or source-policy routing. An absent uplink is reported
as a warning when another selected uplink is available. Interface changes are
forwarded to the transport's path discovery/reconnect machinery. Check the
`active` path state and increasing per-path wire counters to verify actual use.

### Route inner packets by class

Add classes and rules to the sending tunnel's profile to select uplinks before
encapsulation. For a profile with `eth0` and `wwan0` in its `uplinks` list,
merge these fields into its existing `config.json` object.

```json
{
  "default_class": "general",
  "fragment_class": "drop",
  "classes": [
    {"name": "wired", "allowed_uplinks": ["eth0"], "priority": 2},
    {"name": "general"}
  ],
  "rules": [
    {"pref": 100, "dscp": 46, "class": "wired"},
    {"pref": 200, "proto": "tcp", "dport": 22, "class": "wired"}
  ]
}
```

The lowest matching `pref` wins. Each preference must be unique. Selectors
can match IP family, source or destination CIDR (`src`, `dst`), protocol,
TCP/UDP port or inclusive port range (`sport`, `dport`), and DSCP.
Use `"action": "drop"` to discard matching packets. Unmatched packets follow
`default_class`. First and later fragments both follow `fragment_class`,
which defaults to `drop`. A profile supports up to 16 classes and 64 rules.

Omitting `allowed_uplinks` permits every configured uplink. An empty list
permits none. The peer only needs the usual matching track and delivery mode.
Datagram, fixed-rate and rateless modes carry the class on each record.
Reliable mode uses one stream, so every rule that forwards traffic, including
the default and fragment actions, must select the same class. Drop rules can
still vary by flow. Run `qlinq-tun diag office` after editing the profile.

When the transport applies backpressure, the worker can hold one packet per
class until `queue_ms` expires. A newer packet in that class is dropped while
the slot is occupied. Other classes can continue sending.

`status office --json` reports the active uplink mask and per-class counts for
admission, transport sends and drops. The send count measures inner packets
accepted by the transport. Per-path counters measure outer traffic, including
QUIC control packets.

### Detect media in tunnel traffic

Set `"media_detection": true` in the sender's profile or pass
`--media-detect` to `qlinq-tun` (`init`, `up`, `run`, or direct mode). Each end
can enable detection independently.
The sender tracks packet sizes and arrival times in the existing bounded flow
cache. It uses DSCP and evidence from unfragmented UDP flows to choose a
delivery profile. An explicit forwarding rule keeps its configured priority.
Default-class traffic keeps its configured uplinks even when detection changes
its delivery profile. Drop rules and fragment handling take precedence.

| Detected traffic | Delivery budget | FEC grouping |
| --- | --- | --- |
| Voice | 40 ms | Close the block after each packet |
| Interactive | 30 ms | Close the block after each packet |
| Video | 100 ms | Group video packets together |
| Bulk, including TCP | Inherit the track policy | Group bulk packets together |

UDP marked EF or CS5 gets the voice profile immediately. CS4 and AF41–AF43
select video. For unmarked UDP, the sender looks for repeated small packets
at voice cadence, frame-sized bursts, or small sporadic packets. Consistent
RTP headers with a recognized payload type can corroborate voice or video.
The sender raises priority within a video burst once it exceeds three times
the recent average frame size.

The budget starts when the TUN worker reads the packet. Time spent waiting to
send consumes that budget. Reliable mode enforces the budget in the local
queue and preserves ordered delivery once the transport accepts the packet.
In FEC modes, distinct media classes and distinct route policies use separate
blocks on the same tunnel track. The peer receives ordinary inner IP packets
on wire v2.

## Service and diagnostics

For an automatically restarted boot service, stop a manually started instance
before enabling systemd:

```sh
sudo qlinq-tun down office
sudo systemctl enable --now qlinq-tun@office
sudo qlinq-tun status office --json
```

Use `systemctl stop qlinq-tun@office` to stop a systemd-managed instance. Manual
`up` runs independently of your terminal but does not restart a crashed worker;
systemd supplies that supervision. `run office` remains in the foreground for
other service managers. The native root supervisor owns the local control socket
and forks the packet worker from the same executable; the worker drops privileges
before processing peer traffic. A listener on a privileged port retains
`CAP_NET_BIND_SERVICE` so it can reopen the port when an uplink returns.
The supervisor requests worker shutdown over a dedicated pipe.

```sh
sudo qlinq-tun diag office --json
sudo qlinq-tun diagnose office > office-diagnostics.json
sudo qlinq-tun down office
```

`diagnose` prints an allowlisted JSON report with configuration and current
statistics. It excludes secrets, certificate contents, private keys and logs.
It does include interface names, addresses and routes; review before sharing.
Runtime logs are in the profile's `run/` directory and rotate at 1 MiB, retaining
two backups. The control socket is private to the profile owner. A stale status
snapshot is reported explicitly. On Linux, a worker exits if its supervisor dies;
the next startup can reclaim the stale control socket under an exclusive lock.

## Prometheus metrics

Export a profile's current statistics in the Prometheus text format:

```sh
sudo qlinq-tun metrics office
```

For Node Exporter's textfile collector, create a directory readable by its
service account, enable `--collector.textfile.directory` on Node Exporter, and
write an absolute `.prom` path in that directory:

```sh
sudo install -d -m 755 /var/lib/node_exporter/textfile_collector
sudo qlinq-tun metrics office \
  --output /var/lib/node_exporter/textfile_collector/qlinq-office.prom
```

Add `--interval 5` to refresh the file every five seconds in the foreground.
The interval accepts whole seconds from 1 through 3600 and requires `--output`.
Run this command under your service manager, or invoke the one-shot command
from a timer. Use a distinct output file for each tunnel and run only one writer
per file. The existing `qlinq-tun@` service manages the tunnel itself; metrics
collection runs separately so it can report stopped tunnels. The exporter needs
the profile owner's access to the private control socket (normally root).
Node Exporter only needs read access to the exported file and its directory.

Each update atomically replaces the file with mode 644, so readers cannot see
partial updates. Temporary files do not match `*.prom`. The output contains only
allowlisted health/statistics fields, tunnel names and uplink interface/address
labels. It includes no pairing secrets or identity contents. A failed read,
invalid status or failed write exits nonzero and retains the previous file.
SIGINT/SIGTERM stops periodic collection successfully and also retains the file.
No HTTP server or additional runtime dependency is added to qlinq; Prometheus
scrapes Node Exporter's HTTP endpoint.

Every sample has a `tunnel` label. Per-path samples also have `interface` and
`address` labels, rather than unstable path slot numbers. Scheduler info adds a
`scheduler` label, and per-class PBR metrics add a `class` label. Interface
labels use `lo` for IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), and
mapped IPv4 loopback addresses. Other paths retain the device name known to the
transport, so identical IPv6 link-local addresses on different uplinks remain
distinct. When the device is unknown, addresses resolve against the local
interface list; unassigned, invalid or ambiguous addresses, or lookup failures,
use the literal label `fallback`. JSON status uses the same names. This lookup
does not change which interfaces the transport discovers or uses.

The exported metrics are:

| Metric | Meaning |
| --- | --- |
| **Health and state** | |
| `qlinq_tun_running` | A supervisor answered the local control socket |
| `qlinq_tun_connected` | A fresh snapshot reports an authenticated connection with an active path |
| `qlinq_tun_snapshot_fresh` | A worker snapshot exists and is at most three seconds old |
| `qlinq_tun_snapshot_age_seconds` | Cached snapshot age; absent when stopped |
| `qlinq_tun_metrics_export_time_seconds` | Unix time of the last successful export |
| `qlinq_tun_state{state="..."}` | Last reported state, with sample value 1 |
| `qlinq_tun_scheduler_info{scheduler="..."}` | Configured scheduler profile, with sample value 1 |
| **Traffic and FEC** | |
| `qlinq_tun_tx_packets_total`, `qlinq_tun_tx_bytes_total` | Inner packets/bytes accepted for transport sending |
| `qlinq_tun_rx_packets_total`, `qlinq_tun_rx_bytes_total` | Valid inner packets/bytes received before TUN writes |
| `qlinq_tun_dropped_packets_total` | Combined transmit/receive TUN worker drops |
| `qlinq_tun_fec_completed_objects_total` | Completed datagram objects, including those requiring no FEC decoding |
| `qlinq_tun_fec_decoded_objects_total` | Completed objects that required FEC decoding |
| `qlinq_tun_fec_lost_objects_total` | Datagram objects counted lost by the assembler |
| `qlinq_tun_fec_pending_objects`, `qlinq_tun_fec_oldest_pending_age_seconds` | Partial objects awaiting completion and maximum age since first symbol |
| `qlinq_tun_fec_assembly_seconds_total`, `qlinq_tun_fec_assembly_max_seconds` | Total and max first-symbol-to-completion time for completed objects |
| `qlinq_tun_reconnect_attempts_total` | Worker reconnect attempts |
| **Queues, repair and recovery** | |
| `qlinq_tun_transport_queued_bytes` | Current datagram egress queue occupancy |
| `qlinq_tun_publish_backpressure_total` | Publication attempts rejected with backpressure |
| `qlinq_tun_datagram_admission_waits_total`, `qlinq_tun_datagram_admission_wait_max_seconds` | Positive finite admission delay evaluations and largest requested delay |
| `qlinq_tun_stream_egress_bytes`, `qlinq_tun_stream_egress_blocked_total` | Reliable/control stream egress occupancy and blocked attempts |
| `qlinq_tun_repair_requests_{sent,deferred,received}_total` | Outbound queued, deferred, and incoming repair requests |
| `qlinq_tun_repair_{queue_failures,cache_misses,build_failures}_total` | Repair response queue failures, source cache misses, and build failures |
| `qlinq_tun_recovery_cache_backpressure_total` | Publish attempts blocked by source recovery cache admission |
| `qlinq_tun_recovery_checkpoints_pending`, `qlinq_tun_recovery_oldest_checkpoint_age_seconds` | Connection/track states awaiting checkpoint ACK progress and max stall age |
| `qlinq_tun_udp_would_block_total`, `qlinq_tun_udp_send_errors_total` | Socket egress capacity blocks and send errors |
| **Topology and PBR drops** | |
| `qlinq_tun_topology_generation`, `qlinq_tun_route_policy_generation` | Current transport uplink topology and tunnel route-policy generations |
| `qlinq_tun_configured_uplink_mask`, `qlinq_tun_active_uplink_mask` | Bitmasks of configured uplinks and uplinks with an open local path |
| `qlinq_tun_policy_{malformed,fragment,rule,queue_age,no_allowed_path}_dropped_packets_total` | Outbound PBR drops by reason |
| **Per-path (`interface`, `address`)** | |
| `qlinq_tun_path_active`, `qlinq_tun_path_egress_confined` | Whether the physical path is active/validated and confined to its device |
| `qlinq_tun_path_incarnation` | Monotonic incarnation token of the physical path |
| `qlinq_tun_path_tx_bytes_total`, `qlinq_tun_path_rx_bytes_total` | Physical socket wire byte counters |
| `qlinq_tun_path_congestion_window_bytes`, `qlinq_tun_path_bytes_in_flight` | Congestion window and unacknowledged bytes on the current QUIC path |
| `qlinq_tun_path_packets_lost` | Current QUIC path connection loss count, exposed as a gauge |
| `qlinq_tun_path_rtt_seconds` | RTT for active paths with a nonzero measurement |
| **Per-class (`class`)** | |
| `qlinq_tun_class_admitted_packets_total` | Packets classified into this routing class |
| `qlinq_tun_class_tx_packets_total`, `qlinq_tun_class_tx_bytes_total` | Inner packets/bytes sent in this routing class |
| `qlinq_tun_class_deferred_packets_total` | Packets retained while publication was blocked |
| `qlinq_tun_class_dropped_packets_total` | Total packets dropped in this routing class |
| `qlinq_tun_class_{no_allowed_path,queue_full,queue_age}_dropped_packets_total` | Per-class drops due to no active allowed uplink, full slot, or queue age |
| `qlinq_tun_class_allowed_uplink_mask` | Bitmask of configured uplinks allowed for this routing class |

Worker counters reset when the worker restarts. Wire byte counters reset when
physical sockets are replaced. QUIC path loss counts reset on reconnect, which
is why they are gauges. Use `rate()` on byte/packet counters for throughput;
accepted sends are not remote delivery confirmations. Path labels disappear
when their paths are removed. The last counters/path values remain available
while a worker snapshot is stale, alongside `snapshot_fresh=0` and
`connected=0`. Stopped tunnels emit health/state/export-time samples and omit
traffic/path values rather than inventing zero counters.

Monitor freshness of both the worker and the exporter. For example:

```promql
qlinq_tun_connected == 0
time() - qlinq_tun_metrics_export_time_seconds > 30
rate(qlinq_tun_tx_bytes_total[5m]) * 8
```

Choose the exporter age threshold to exceed its refresh interval and your scrape
interval. If the exporter is killed, its retained file can otherwise appear
healthy indefinitely. Node Exporter's `node_textfile_mtime_seconds` also exposes
file age; monitoring `qlinq_tun_snapshot_fresh` alone does not detect a stopped
exporter. Remove the `.prom` file when permanently removing a tunnel/exporter.

## Verification and pilot boundaries

```sh
make check                    # existing suite plus management acceptance
make check-tun-tool           # focused loopback management tests
sudo make check-tun-offloads  # namespace kernel TUN TX GSO / RX GRO tests
sudo make check-tun-real      # isolated real TUN/network namespace acceptance
```

The real test covers authenticated endpoints, ICMP including full-MTU packets,
TCP file integrity, UDP record boundaries, a routed subnet, endpoint restart,
hot-added multipath, traffic during a primary-path blackhole, path removal,
total uplink loss/return and cleanup. It creates its network state inside namespaces,
not on the host's physical interfaces.

In the development namespace test, total uplink loss recovered in approximately
22 seconds after the link returned. A remaining working path avoids that total
outage case. Faster recovery after *all* sockets disappear remains a follow-up;
do not promise subsecond recovery from complete disconnection. `degraded` status
means the authenticated session currently has no validated physical path.

Before an external pilot, run a sustained test on the actual target hardware and
carrier mix, publish throughput/CPU/latency/FEC-overhead results, and test service
startup after boot. The repository tests are not a substitute for that field
validation.

This release does not yet provide a browser dashboard, fleet management, NAT
hole punching, DNS endpoint resolution, default-route VPN, IPv6 tunnel address
setup, multi-peer routing, automatic credential renewal, or a configurable
tunnel-wide packet expiry deadline for ordinary (non-media-detected) packets.
Optional `--tx-gso` and `--rx-gro` `IFF_VNET_HDR` offloads are supported on
managed `up`/`run` commands as well as the preserved direct `--peer` /
`--listen` transport flag interface.
