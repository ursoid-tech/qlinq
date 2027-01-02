# Transport architecture

The public library API is in `qlinq.h`, which provides owned events, named
streams, and endpoint management; see [Native application API](application-api.md).
`transport.h` is an internal engine interface used by `qlinq.c`,
`qlinq_bridge.c`, and engine unit tests (with endpoint configuration nested
under `transport_config_t.ep`). The Quicly implementation is split into
internal modules for connection lifecycle, publication, receive recovery, path
scheduling, and bounded storage.

| Module | Responsibility |
| --- | --- |
| `qlinq.c` | Application contexts, endpoints, named streams and owned event queues |
| `qlinq_bridge.c` | Stream bridging/relaying between upstream and downstream endpoints (`qlinq-2` and `moq-lite-07`) |
| `qlinq_reorder.c` | Receiver-side ordered delivery buffer and merged loss-range tracking for subscribed FEC DATA streams |
| `qlinq_fc_stub.c` | Null Flexicast ops stub linked into `ENGINE_OBJS` and unicast-only `libqlinq_unicast.a` |
| `transport_quicly.c` | Protocol engine, logical local paths, connection lifecycle, and turn orchestration |
| `transport_quicly_api.c` | Control/query, subscription, authentication, shutdown, credential reload, and stats APIs |
| `transport_quicly_dgram.c` | Assembler indexing/pooling/window sizing, staged datagram queue, importance/EDF arbitration, and RACK inflight ring |
| `transport_quicly_sched.c` | Quicly stream/path schedulers, active/standby path selection, hysteresis promotion, SBD, and path measurements |
| `transport_poll_host.c` | Default socket host, UDP receive/GRO, interface watching and readiness integration |
| `ifmon.c` | Cross-platform network interface enumeration and change watcher used by `transport_poll_host.c` |
| `transport_drive.c` | Explicit host input, platform clock, and engine turn boundary |
| `transport_internal.h` | Private shared transport and connection state |
| `transport_fp.h` | Internal Q46.17 fixed-point arithmetic helpers |
| `cli_parse.c` | Shared bounded numeric and endpoint parsing for CLI tools |
| `transport_config.c` | Default resolution and validation of resource limits |
| `transport_protocol.c` | `transport_protocol_ops_t` dispatch, HELLO negotiation, control/reliable stream dispatch, and NACK/RACK repair dispatch |
| `transport_protocol_rx.c` | Datagram receive, telemetry handling, FEC decoding, early systematic delivery, sub-block reassembly, and `BLOCK_FRONTIER` receive |
| `transport_rx_history.c` | Receiver deduplication horizon, partial early-delivery bitmaps, and remembered block-frontier metadata |
| `moq_lite_wire.c` | MoQ Lite (`moq-lite-07`) varint and wire message codec |
| `transport_moq_lite.c` | MoQ Lite (`moq-lite-07`) protocol operations, session/track/group streams, datagrams, and announcements |
| `transport_publish.c` | Reliable/datagram publication and FEC generation |
| `transport_publish_plan.c` | Native path collection, deadline/horizon planning, parity credit accounting, and block pinning |
| `transport_publish_checkpoint.c` | Rolling checkpoint emission, ACK tracking, retired/expired windows, and FEC track state |
| `transport_publish_group.c` | Grouped DATA record packing/coalescing, open-block systematic emission, idle frontier flushing, and group flush retries |
| `transport_recovery.c` | Receive gaps, checkpoint acknowledgements, recovery requests, and assembler expiration |
| `transport_repair_policy.c` | Endpoint and per-track FEC repair policy configuration and evaluation |
| `transport_policy_scheduler.c` | Unified multipath and proactive FEC allocation scheduler |
| `transport_scheduler.c` | Public scheduler path snapshots and proposal validation |
| `transport_tracks.c` | Small delivery-class validation and profile derivation |
| `transport_wire.c` | Versioned, bounded byte-level encoding and decoding |
| `transport_stream.c` | Bounded retained stream frames and QUIC acknowledgement accounting |
| `transport_subscriptions.c` | Track/subscription-ID lookup, monotonic allocation, and stream binding |
| `transport_memory.c` | Packet arena, fixed-size datagram slab pool, and pooled FEC assembler allocation ownership |
| `transport_fec_state.c` | Reusable FEC contexts and sent-object repair cache |
| `fec.c` | Codec selection and Reed-Solomon/RaptorQ encode/decode operations |
| `transport_paths.c` | QUIC-path mapping, EWMA smoothing, and physical-path selection |
| `transport_probe.c` | Idle path probing and multipath liveness tracking |
| `transport_repair.c` | Bounded NACK symbol reconstruction |
| `transport_flexicast.c` | Flexicast group state, key rotation, and replicated-unicast fallback |
| `transport_group_cc.c` | MCBBR multicast congestion controller for Flexicast |
| `transport_group_policy.c` | Flexicast group-delivery policy validation, inheritance, and resolution |
| `transport_flexicast_dispatch.c` | Flexicast control frames and packet dispatch |
| `transport_flexicast_host.c` | Multicast socket binding, group membership, and send/receive integration |
| `transport_tls.c` | Crypto backend selection (OpenSSL/Fusion), cached CID encryptor, PEM identity/trust loading, SPKI pinning, and verifier initialization |
| `transport_tls_groups.c` | Classical and hybrid PQ TLS key-exchange group policy selection |
| `transport_tls_state.c` | Post-handshake TLS group inspection and policy enforcement |
| `transport_egress.c` | Owned, bounded queues for packets awaiting host acceptance |
| `transport_udp.c` | Portable UDP batch system calls and Linux GSO acceleration |

The protocol and publication engines operate on private state but do not own the
socket event loop. `transport_poll_host.c` supplies native input and effects;
`transport_quicly.c` coordinates protocol lifecycle and dispatches per-protocol
hooks via `transport_protocol_ops_t` (supporting both `QLINQ_PROTOCOL_V2` and
`QLINQ_PROTOCOL_MOQ_LITE_07`), while each module owns its invariants. The
public header continues to expose opaque handles.

Each event-loop turn runs in order: begin-turn (socket egress flush, client
reconnect attempt, and grouped publication timer flush), interface changes,
received packets, and end-turn (conditional grouped publication retry after
cache releases, Flexicast tick, path measurements, deferred unsubscribe
retries, receive recovery, and connection servicing). Receive recovery
transitions and expiration deadlines live together; protocol parsing validates
wire records before applying those transitions. The control-stream
parser dispatches one complete frame at a time and consumes it only after its
handler succeeds. Protocol-error closes share accounting; authentication and
resource-limit failures retain their separate classifications. Publication routes
a record into grouping or object delivery once. A group flush calls object
delivery directly and retains its bytes and identity across partial retries.
Recipients are evaluated on every retry, including new subscriptions, while
peers that already accepted the group are skipped.

Engine local-path records own addresses, interface identity, egress queues, and
path-open retries. The polling host owns the matching native descriptors, GRO
state and receive-backlog flags. Each connection keeps separate path measurements,
telemetry, and admission budgets indexed by the local-path slot. QUIC path IDs
are resolved separately. Removing an interface compacts both views together;
monotonic path incarnation IDs reject deferred input for retired paths.

Configured interface names have stable uplink IDs in declaration order. When
only concrete bind addresses are configured, their original positions supply
the IDs. A missing uplink keeps its slot in the configured mask. The active
mask identifies uplinks with installed sockets. Path diagnostics report the
uplink ID, the socket incarnation and whether the host confines egress.
Reopening a socket on the same interface gives it a new incarnation.

The Linux polling host resolves the interface for a concrete source before
binding the socket to the device. When device binding lacks permission, a
concrete source and per-datagram packet info can enforce the output interface.
For a restricted path, a stale socket incarnation or conflicting interface
causes the send to fail. The IPv4 and IPv6 dual-uplink test exercises this
path with an ordinary default route that prefers a different interface.

Several remote QUIC paths may share one local socket. The send loop snapshots
their socket ownership once per connection service pass, then scores every
owned QUIC path using live congestion and health information. Physical-path
history is applied only to the QUIC path that produced it. Path-bound datagrams
are serviced across all eligible QUIC paths, so a listener's feedback cannot
remain queued behind a different path sharing its socket. Reliable multipath
batches remain bounded even when all remote paths share one local socket.
Configured and discovered sockets use the same setup and teardown routines.
Transport creation has one failure cleanup path, including partially initialized
connections, sockets, and caches.

## Timing and connection control

`qlinq_endpoint_config_t.receive_object_timeout_ms` sets the inactivity timeout for
partial FEC objects; zero preserves the 2000 ms default. Expiration releases
assembler memory and reports `TRANSPORT_EVENT_OBJECT_LOST`, including while
outbound NACKs are rate limited. Poll deadlines include assembler expiration
and deferred aggregate-budget retries. Decoded slices retained for incomplete
video frames count toward `max_receive_memory_bytes` and expire at their
playout deadline or this inactivity timeout. Completed blocks waiting for a
delivery allocation remain unacknowledged and retry during service.

`initial_rtt_ms` sets Quicly's initial RTT estimate, and
`handshake_timeout_rtt_multiplier` sets its handshake timeout in RTT multiples.
Zero preserves each Quicly default. Neither changes the configured QUIC idle
timeout.

Qlinq enables multipath suspicion after two probe timeouts when a healthy
alternative exists. Suspect paths are excluded from new application placement;
Quicly retains retransmission ownership and recovery probes and requires fresh
acknowledgment progress before normal reuse. Congestion control and pacing can be selected explicitly through the transport
and application configuration. Zero-valued options retain the pinned Quicly
defaults, except that selecting `QLINQ_CC_BBR` or nonzero jumpstart packets
enables pacing automatically when `pacing` is left at default.

`transport_close_conn_with_error` accepts zero or a tagged
`QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE` value and an optional reason.
It preserves an existing close reason, ignores unknown connections and invalid
error types, and counts a resource-limit close once. `transport_close_conn`
continues to request an ordinary application close.

Server packet routing uses a bounded 256-slot connection cache keyed by the
stable master CID. Hits still pass Quicly's destination check; collisions and
unknown CIDs fall back to the full scan. Entries are invalidated before their
connections are freed. Path scheduling reuses path-stat snapshots and resolves
the common datagram symbol size once per update. IPv6 link matching includes
the scope ID.

## Ownership rules

- `transport_memory` initializes and destroys arenas and frame assemblers.
- `transport_subscriptions` is the only code that allocates monotonic
  subscription IDs or changes subscription entries. Send and receive directions
  have independent ID namespaces and subscription limits, so unsubscribing from
  incoming data does not stop publication to a peer. Removed IDs are never
  reused and are recorded in a bounded retired ring so delayed control frames
  or late reliable streams are discarded cleanly. Gap and checkpoint state is
  allocated only for active subscriptions and released on removal or disconnect.
  Rateless DATA recovery starts at subscription time so it covers unicast
  records admitted while a Flexicast offer is pending.
- `transport_fec_state` owns cached FEC instances and copies of rateless DATA
  objects. Cache slots derive from the configured byte and object limits, up
  to 4,096 objects, matching the receiver's 128 recovery windows of 32 objects.
  An unresolved recovery prefix therefore backpressures publication before
  the sender can exceed the receiver's checkpoint history.
- `transport_stream` emits complete frames in one Quicly egress operation.
  Retained allocations include frame payloads, ownership headers, and vector
  capacity. Partial ACKs keep the entire frame charged until QUIC releases it;
  unused vector capacity is compacted as frames drain. A vector cursor avoids
  rescanning queued output for each packet. Receive
  consumption returns QUIC credit immediately and defers physical compaction
  until the consumed prefix reaches the remaining span. Larger reliable
  windows increase receive memory: used storage can approach twice a stream
  window, with rounded allocation capacity retained until the stream closes.
- `transport_egress` copies any QUIC packets not accepted immediately by the
  kernel. Quicly is not asked for another batch unless every possible output
  socket has room for one complete batch.
- Each connection owns one bounded queue of unsent datagrams. Publication,
  repair and telemetry copy their payloads into this queue with the selected
  native path. Quicly pulls payloads as it builds packets. Committing a packet
  releases its entries. Abandoning a packet makes the same entries available
  for retry. Entries waiting for a pull or a commit occupy a path queue slot.
- On a given path, urgent repairs precede keyframes and audio, followed by
  standard records and disposable deltas. Within a class, finite records with
  earlier deadlines take precedence. Waiting lower classes get a turn after four
  urgent repairs or eight other high-priority sends. Higher classes may reclaim
  queue slots occupied by evictable media. ACKed repairs and repairs whose
  subscription has been removed or replaced are discarded before emission.
- A unicast publisher can attach an allowed-uplink mask and a scheduler tag to
  a stream or record. FEC groups and cached repairs keep the policy chosen at
  admission. Reliable byte ranges keep their stream's policy through ACK or
  retransmission. An enabled empty mask permits no payload.
- Each connection schedules up to `max_active_paths` native paths (four by
  default). Selection starts from the work's allowed uplinks. If the global
  active set contains no permitted path, a healthy permitted standby can carry
  the work. A standby normally needs two consecutive samples showing a 20%
  improvement to displace an active path. A suspect active path can be replaced
  immediately. Standby probes use paired jitter of up to 20%.
- Shared-bottleneck detection uses correlated delay and congestion signals.
  Repeated detections extend the cooldown for that path pair. Independent
  pairs retain their own history. The built-in FEC scheduler pins small blocks
  (at most four source symbols), interactive tracks, and checkpointed DATA
  tracks to the viable path with the earliest estimated finish. Larger blocks
  on other tracks can stripe across
  viable paths according to goodput and the remaining deadline.
- Applications install `qlinq_scheduler_ops_t` on the endpoint to select
  datagram allocations or reliable work. The transport checks proposals against
  the current paths, per-path capacity and the socket queue shared by sibling
  paths. Version 2 of the callback API reports one-way delay, standby and
  shared-bottleneck cooldown per path. Datagram callbacks also receive the
  source block size, importance class and remaining budget in microseconds
  (zero means unlimited). A deferred reliable stream can be woken with
  `qlinq_endpoint_wake_scheduler()` on the owner thread.
- A custom initial FEC planner sees a grouped block at closure, when the full
  source and parity counts are known. The built-in planner sends sealed
  systematic rows before closure, including when a custom hook handles only
  repairs. Scoped reliable sends use single-packet batches to preserve the
  stream's policy through an asynchronous socket retry.
- A staged datagram carries its route and socket incarnation alongside its
  bytes. On Quicly commit, its metadata follows the corresponding encrypted
  packet into retained egress. The host checks the binding again on retry.
- `transport_wire` owns versioned frame encoding/decoding and grouped-record
  decoding.
- Path measurements and scheduler state belong to a connection; one client's
  RTT, loss, or telemetry must never determine another client's schedule.
  Each available path uses its own congestion-window/RTT rate proxy, expressed
  in full-sized FEC symbol equivalents per second. Missing window/RTT samples
  use 100 symbols/s and missing RTT uses 50 ms one-way latency; another path's
  estimate is never substituted. Rate, RTT/2 plus relative one-way delay, and
  cumulative loss are smoothed every 25 ms. The rate is a sending-rate proxy,
  not a measured link capacity.
  QUIC path ranking also uses half of unacknowledged flight as a load-pressure
  estimate, following the same symmetric RTT/2 assumption. This is a heuristic:
  asymmetric ACK routes and bursts need not split flight equally. Quicly still
  enforces the full congestion window.
  At publication, uninitialized paths are sampled immediately and unsent queue
  inputs are refreshed even between ticks. They include the datagrams queued
  ahead of the incoming importance class plus
  `ceil(socket_egress_bytes / full_symbol_size)`. The socket backlog is
  shared across peers and is included once for each candidate path's completion
  estimate. On multipath or multi-socket connections, publication also includes
  outstanding bytes in flight. Kernel and network queues are excluded. With multiple eligible native paths, each path's
  admission budget normally permits 50 ms of work (8–64 symbols). One complete
  allocation may exceed that allowance after prior debt drains, within the
  64-frame path queue. With one eligible path, publication uses its available
  queue slots and Quicly controls packet emission through congestion control
  and pacing. Rateless DATA preflight counts only systematic source symbols,
  not speculative parity.
  Queue occupancy is not smoothed, so small queues and completed drains take
  effect immediately. Small single-symbol objects do not change the units of
  the stored rate estimate.
  Debug log events from component `scheduler` include connection and physical
  path identity, object identity, symbol size, raw and used bandwidth/latency/
  loss/queue inputs, and planned data/total symbol allocation. `source` identifies
  `cwnd_rtt`, a cold-start `default`, or a test `override`; `mode` distinguishes
  weighted multipath/FEC policy scheduling, non-FEC earliest-completion
  placement, and single-symbol FEC round-robin placement. These events
  describe scheduling decisions, including plans subsequently backpressured.
- Incoming FEC assemblers share a 64 MiB transport-wide memory budget and retain
  recently released symbol arrays in a bounded pool to avoid per-object heap
  churn. Connection-level reassembly metadata (assemblers, lookup buckets,
  active bitmask, and multi-subblock frame dedup) is lazily allocated on the
  first validated data datagram or `BLOCK_FRONTIER` frame for a live
  subscription and stays allocated until disconnect. Idle, send-only,
  reliable-only, and telemetry-only connections do not allocate this state.
  Allocation failure drops the datagram and records a resource-limit error
  without advancing object recovery or completion state, allowing later symbols
  or repairs to retry. Per-subscription completed-object duplicate history
  (`dedup`) and subscription `generation` live in
  `transport_subscription_state_t`, allocated when a subscription is added and
  freed on unsubscribe. Each connection starts with a small receive window,
  with an eight-object floor when the configured cap permits it, and grows
  according to observed receive rate and RTT up to its configured cap (1,024
  objects by default). Growing symbol buffers must fit both the old buffers and
  their replacements within that budget until copying completes.
  Rejected growth preserves partial data; reusing existing capacity requires
  no additional allocation allowance.
- NACK handling sends at most 64 requested symbols per repair and accepts at
  least 16 repair requests per connection per second (default floor) and 256
  incoming repair requests per second across all peers
  (`max_aggregate_repair_requests_per_second`). Outbound requests also share
  `max_aggregate_nack_requests_per_second` across all peers (default floor 16,
  maximum 65535). When left at zero (default), these per-peer and aggregate
  token buckets auto-scale with packet rate (`total_pps / 2`) up to 2,048 req/s
  per-peer and 4,096 req/s aggregate; an explicit nonzero configuration fixes
  the cap. An exact NACK is coalesced while its reliable frame remains
  retained, including partial ACKs and later ACKed ranges behind a missing
  prefix. Once released, a lost repair response can trigger another request.
  Queue pressure defers NACKs without spending rate tokens or consuming
  essential-control reserves. Each token bucket permits a one-second burst,
  then refills continuously. Recovery rotates its starting peer after an
  admitted or coalesced request, and pauses request scans until the aggregate
  budget refills. Assembler expiration continues during that pause. These
  limits are local policy, not wire negotiation.
- Event payload pointers are borrowed and valid only during the callback.
- The creating thread owns a transport. Callbacks run synchronously on that
  thread and may call non-driving APIs; recursive ticks, callback destruction,
  and cross-thread operations are rejected.
- HELLO negotiation completes before `TRANSPORT_EVENT_CONNECTED`, so capability
  and effective-limit snapshots are valid inside the connected callback.

`transport_publish_ex` distinguishes delivery, buffering, no recipients,
partial delivery, backpressure, invalid input, and internal failure. The legacy
boolean wrapper returns false for partial delivery and all failures.
Reliable publication reports backpressure when retained storage is full.
`max_stream_egress_bytes` defaults to 2 MiB per stream and
`max_total_stream_egress_bytes` to 16 MiB per transport. The endpoint vector
limit is 8,192 slots or one slot per 2 KiB of configured total stream egress
capacity, whichever is larger. Each stream's frame limit is one frame per
64 bytes of configured stream capacity, up to the endpoint vector limit.
Application data and retryable NACKs leave 64 KiB and 16 frames available on a
control stream, plus 2 MiB and 256 vector slots across the transport, for
essential control. Exhausting essential-control capacity closes the connection
with a resource-limit error. Configuration must accommodate one maximum-sized
reliable object plus control space.

`max_stream_unsent_bytes` optionally limits the queue of a reliable data
stream. Once its unsent wire bytes reach the threshold, publication returns
`QLINQ_SEND_WOULD_BLOCK` until QUIC sends enough bytes to bring it below the
threshold. Admission checks the backlog before each complete frame, so one
frame may cross the threshold. Control streams are exempt. Zero disables this
limit by default.

New datagram admission yields while the connection's control stream has unsent
control bytes or control bytes pending retransmission. Already queued datagrams
also yield to sendable control, so checkpoints and their acknowledgments can
progress under continuous publishing. Admission resumes when control bytes have been emitted. For mixed application
traffic, each connection carries a byte deficit across service calls. A datagram write
consumes credit, packet abandonment returns it, and emitted STREAM bytes
replenish it. When flow control prevents STREAM progress, the datagram lane
can use the available packet budget.

Datagram publication checks the smallest negotiated FEC object limit among
eligible receivers before accepting a record. On a unicast path, grouped DATA
can send systematic rows while the coding block is still open. A service turn
seals the current row, so a short record can reach its receiver before the
group flush timer expires. Records submitted together may share a row.
Larger records span MTU-sized rows and deliver when all fragments are available.
Receivers restore the implicit zero tail before decoding parity and suppress
repeat delivery when the rest of a block arrives. The endpoint counter
`early_records_delivered` counts records emitted before block completion.
An open RS group holds at most 48 source rows. A single larger DATA record
uses the closed-block path and can occupy up to 64 rows. Native Flexicast
also waits for the group to close before sending the shared codeword.

The sender announces the final source-symbol count in a closing row or a
reliable block frontier. Indexed group state lets the receiver finish an older
group after a newer one starts. Ordered streams hold later records behind
missing rows. Retirement and checkpoint acknowledgments advance the recovery
window for the group named on the wire.

A datagram record can inherit the stream repair policy, request a finite
lifetime in microseconds, or disable expiry with `QLINQ_DEADLINE_NONE`.
A finite lifetime starts when the publisher accepts the record. The sender
uses the same cutoff for systematic rows, parity, and reactive repair. It
stamps the remaining time at transmission and checks it again when retrying
a blocked socket on the selected uplink. Reliable streams reject explicit
finite deadlines.

The receiver deducts an estimate of forward delay from the transmitted
budget, then uses its local monotonic clock for playout. Conservative OWD
deduction also accounts for clock drift. A record that expires during
recovery, ordered buffering, or a wait in the application event queue yields
`QLINQ_EVENT_RECORD_EXPIRED` with its stream, group, and sequence. A receiver
only requests a repair when its remaining time can accommodate the feedback
round trip and decode margin.

A fixed-FEC track with an explicit initial parity percentage from 1 through
99 and no explicit minimum can carry unused parity credit into the next
block. Each unicast subscription keeps its own balance. A native Flexicast
flow keeps one balance for its shared transmission. The sender credits the
actual source row lengths and charges the parity width used on that path.
Both include the corresponding [FEC header](wire-protocol.md) and the
transport's 36-byte estimate for QUIC overhead. An open source and its
trimmed repair can have different header sizes. MTU admission still reserves
53 bytes so the worst-case FEC header fits on any eligible path. A configured
total-extra limit still caps parity per block, so a small block can earn credit
even when its limit allows zero parity rows.

For example, ten one-row blocks at 10% can fund one parity row when the
source and parity datagrams have equal sizes. A peer requiring full-width
parity can take more blocks to fund the same row. Indexed repairs use the
original recipient's codeword geometry and its negotiated parity width.

The fixed-FEC sender targets at most 48 source rows per sub-block when it
partitions a large frame. It can choose a smaller block to leave queue slots
for parity. With a 64-slot path, an 80-row frame can fill part of the queue,
yield, and continue on the next publish call from its saved sub-block index.
The receiver delivers the reassembled application frame once.

Finite rateless publishers call `transport_finish_track` after their final
application record. Publication assigns internal FEC object IDs, emits a
rolling checkpoint every 32 objects, and sends a reliable completion
watermark. Receivers keep at most 128 missing-window bitmaps. Missing-object
requests are pipelined within the per-tick, token, and control-queue budgets.
Cumulative ACKs release source repair-cache entries. Publication reports
backpressure when protected source entries exhaust the cache's entry or byte
budget. The source cache also has a configurable
`max_recovery_cache_bytes` payload budget, defaulting to 16 MiB, and admits new
objects only when both byte and entry limits can be met without evicting
protected objects. Configuration must hold a maximum FEC object and one
32-object recovery window at the grouped publication size. Completed cumulative
checkpoints and repeated final watermarks retire obsolete receiver gaps and
partial objects through the acknowledged object ID, preserving other groups,
tracks, and later objects.

`transport_get_stats` reports protocol errors, handshake and reconnect counts,
publication outcomes, FEC and repair pressure, thread-contract violations, UDP
would-block/errors, and current/peak egress occupancy.
`transport_get_conn_stats` adds stable connection IDs, negotiated limits,
authentication state, total active subscriptions across both directions, and
receive counters. Stream statistics include retained bytes, frames, vector
capacity, their peaks, blocked writes, and control failures. Cache statistics
include current and peak payload bytes and entry counts; repair counters
separate coalesced requests from deferred requests.
Checkpoint, completion, ACK, cache-release, cache-backpressure, pending-window,
and oldest-unacknowledged-age counters expose bounded recovery behavior.
Endpoint statistics distinguish bytes admitted for reliable records, FEC source
symbols, parity, repairs and framing from UDP bytes handed to the socket.
Publication counters identify path budget, datagram queue, congestion window,
sent cache, stream buffer and pending control as sources of backpressure.
The QUIC counters count entries into congestion-limited and application-limited
states on each connection's primary path.

Component-level tests cover these ownership and lookup boundaries. End-to-end
tests cover connection establishment, authentication, reliable streams,
datagrams, FEC/NACK recovery, IPv4/IPv6 mutual TLS, reconnect after peer
restart, live interface removal, and multipath behavior.

`make check-transit-smoke` runs a routed multipath smoke test via
`./examples/multipath_transit_demo` in an isolated Linux network namespace
(set `QLINQ_SKIP_PRIVILEGED=1` to skip when unprivileged). The public-API
transit benchmark (`examples/transit_benchmark.c`) and qualification runner
(`examples/multipath_reliable_qualification`) exercise the three recovery-capable
delivery modes (`QLINQ_DELIVERY_FIXEDRATE`, `QLINQ_DELIVERY_RATELESS`, and
`QLINQ_DELIVERY_RELIABLE`) and record kernel
queue occupancy, UDP send shares, goodput, delivery, and completion latency.
The transit benchmark timestamps records at scheduled production. Use
`--workload audio` for 20 ms ticks or `--workload video` for 60 fps bursts.
`--mode auto` alternates records between a reliable stream and a datagram lane.
`--producer-queue` bounds each lane's backlog in records. Sender summaries
account for every scheduled record as admitted or expired before admission.
Run the report-validator tests with `make check-transit-reports` (or
`python3 examples/test_multipath_transit_demo.py`).

For side-by-side paced-record comparisons against native Linux MPTCP/TLS 1.3,
see `examples/mtcp/` (`cd examples/mtcp && ./build.sh`).

Default builds use `-O2` and track compiler, codec, and crypto flag changes
through `.build-config`.
