# Native application API

Include `qlinq.h` from `src/common` (and `qlinq_bridge.h` when using the bridge
API) and link `libqlinq.a` (or unicast-only `libqlinq_unicast.a`) with the same
system libraries as `qlinq-app`. The headers expose no Quicly or internal
transport types and are usable from C and C++. `qlinq.h` is the public library
API; `transport.h` is now internal to the engine (callers migrating from
`transport.h` should use `qlinq_context_create`, `qlinq_listen`/`qlinq_connect`,
and `qlinq_endpoint_config_t`).

## Contexts, endpoints and streams

Create a context with `qlinq_context_create`, then create listening endpoints
with `qlinq_listen` (or `qlinq_listen_with_admission` to inspect/admit peers
synchronously via `qlinq_admission_callback_t`) or connecting endpoints with
`qlinq_connect`. A listener has no remote addresses; a connecting endpoint has
at least one. Both require a port and one or more local bind addresses. A
listener accepts multiple peers; a connecting endpoint represents one peer,
optionally over multiple paths. Configure certificate verification and an
application shared secret through `qlinq_security_config_t`. Secrets are copied;
address and file-name strings need only remain valid during endpoint creation.
Use `qlinq_endpoint_config_t.socket_callback` to inspect or confine UDP sockets
between `socket()` and `bind()`.

For an in-memory identity, set `certificate_pem` to the leaf certificate followed
by its issuing intermediates and `private_key_pem` to its unencrypted key. Leave
the identity paths unset. Supply trust anchors through either `trust_store_pem`
or `trust_store_file`. Omitting both selects the system trust store. A PEM buffer
contains its exact byte count, excluding any C string terminator. The caller
may release these PEM buffers as soon as endpoint creation returns.

Set `tls_server_name` on a connecting endpoint to verify a DNS or IP identity
independently of the address it dials. The default is its first remote address.
Either peer can additionally set `peer_spki_sha256` to the 32-byte SHA-256 digest
of its expected peer's DER-encoded SubjectPublicKeyInfo. A pin requires ordinary
certificate verification to succeed, including name verification on the client.
Both `tls_server_name` and `peer_spki_sha256` are copied during endpoint creation.

`path_interface_names` / `path_interface_count` restrict discovered paths to
selected interfaces. To pin an explicit bind address to an interface, set
`bind_interface_names[i]` alongside `bind_addresses[i]`. The transport
requires that interface both at startup and when it restores the address.

Set `multihome` to discover existing interfaces at startup. The optional
`interface_callback` filters discovered interface/address pairs on the context's
owner thread, including later interface changes. It replaces the default
virtual/loopback exclusion; an explicit interface-name allowlist still applies.
Return `true` to admit a candidate or `false` to ignore it. Callback strings are
borrowed until the callback returns, and the callback must not call QLINQ through
the delivering context. Explicit bind addresses bypass discovery filters both
at startup and when restored after an interface goes down and comes back up;
other addresses on that interface remain subject to the filters.

`qlinq_publish` and `qlinq_subscribe` return named stream handles. Each stream
selects content type and datagram, reliable, fixedrate or rateless delivery
(plus optional `ordered_delivery` for FEC DATA streams and `single_publisher`
failover on subscribe streams). Subscriptions created before authentication
activate when peers become ready, and reactivate after a configured client
reconnect (`reconnect_enabled`, `reconnect_initial_delay_ms`,
`reconnect_max_delay_ms`). Send and receive streams with the same name are
independent. Stream names are nonempty and at most 63 bytes.
`qlinq_stream_finish` flushes grouped records and emits end-of-track checkpoint
metadata for finite transfers; `qlinq_endpoint_flush` flushes buffered grouped
records and pending recovery checkpoints across the endpoint.
`qlinq_stream_close` stops use of the handle and unsubscribes receive streams.

### Wire protocol selection (`qlinq-2` and `moq-lite-07`)

`qlinq_endpoint_config_t.protocol` selects the wire protocol:
`QLINQ_PROTOCOL_V2` (zero default, ALPN `qlinq-2`) or
`QLINQ_PROTOCOL_MOQ_LITE_07` (ALPN `moq-lite-07`). Connecting MoQ Lite
endpoints can set `moq_session_path` (leading `/`, UTF-8, `< 256` bytes) for
the client `SETUP` Path parameter. On `QLINQ_PROTOCOL_MOQ_LITE_07` endpoints:

- Only `QLINQ_DELIVERY_DATAGRAM` and `QLINQ_DELIVERY_RELIABLE` are allowed.
- Stream names must split as `<broadcast>/<track>`, and uniqueness is keyed by
  `(direction, delivery, name)` rather than `(direction, content_type, name)`.
- Nonzero `repair_policy`, `group_policy`, `repair_mode != QLINQ_REPAIR_AUTO`,
  and `scheduler_ops->plan_datagram` on datagram publishers are rejected.
- Timed tracks use `qlinq_stream_config_t.moq_timescale` on publishers and
  `qlinq_record_t.moq_timestamp` / `moq_timescale` on records.

### Repair, deadline, route and scheduler policies

FEC streams accept an endpoint `repair_policy` and a per-stream override
(`qlinq_endpoint_{get,set}_repair_policy`, `qlinq_stream_{get,set}_repair_policy`,
and `qlinq_repair_policy_{init,validate,resolve}` in `repair_policy.h`).
Presence bits select the fields to override (`proactive_confidence`,
`max_object_age_ms`, `reactive_repair`, `max_extra_percent`,
`min_initial_parity_symbols`, `max_initial_extra_percent`,
`owd_deduction_mode`, and `rack_repair`); omitted fields retain the delivery
mode's behavior. Fixed-rate streams send proactive FEC by default, and rateless
streams use reactive repair. Object-age and total-repair limits apply only when
their presence bits are set. Setting a stream policy to a zero presence mask
restores endpoint inheritance. Send and receive policies remain independent
even when their stream names match, and closing a stream releases its override.
`qlinq_stream_get_repair_policy` returns both the configured override and the
effective delivery profile; the effective `present` mask identifies explicit
constraints. Without `QLINQ_REPAIR_MAX_EXTRA`, reactive repair has no policy
total cap, even though the initial FEC scheduler still has a planning bound.

Individual datagram records can override expiry via `qlinq_record_t.deadline_mode`
(`QLINQ_DEADLINE_INHERIT`, `QLINQ_DEADLINE_FINITE`, `QLINQ_DEADLINE_NONE`) and
`deadline_budget_us` (helper macro `QLINQ_DEADLINE_MS`), and control FEC
grouping with `fec_bucket_class` and `flush_fec_block`. Received records carry
`has_playout_deadline` and `playout_expires_ns` when a playout deadline applies;
records that expire before delivery emit `QLINQ_EVENT_RECORD_EXPIRED`. Rateless
DATA streams report an object as lost (`QLINQ_EVENT_RECORD_LOST`) when a repair
policy retires it; the peers then release its checkpoint obligation without
reporting delivery. Object age includes time spent waiting in a DATA group.
Expired buffered groups are retired so later records can proceed once
retirement is admitted.

Unicast routing policies (`qlinq_route_policy_t` in `repair_policy.h`) restrict
eligible uplinks via `allowed_uplinks` and attach an optional scheduler `tag`.
Configure defaults on `qlinq_endpoint_config_t.route_policy`, override per
stream (`qlinq_stream_config_t.route_policy`,
`qlinq_{endpoint,stream}_{get,set}_route_policy`), or attach per record
(`qlinq_record_t.route_policy`). Per-uplink priority and egress bandwidth caps
are configured through `qlinq_endpoint_config_t.uplink_policies[QLINQ_MAX_PATHS]`.
For custom multipath/FEC or reliable work placement, install
`qlinq_endpoint_config_t.scheduler_ops` (versioned via
`QLINQ_SCHEDULER_OPS_VERSION` in `qlinq_scheduler.h`), bound active paths with
`max_active_paths`, and wake deferred reliable streams with
`qlinq_endpoint_wake_scheduler`.

Drive progress with `qlinq_service(context, timeout_ms)` and drain events with
`qlinq_next_event`. Zero timeout polls; -1 waits for network or timer activity.
Pending events return immediately. Internal deadlines also service FEC group
flushes and periodic recovery/path measurements. `QLINQ_EVENT_PEER_READY` means
application authentication completed; other event types cover peer rejection
and disconnect, subscriber join/leave, stream writability, record delivery,
loss, expiry, keyframe requests, and errors (`qlinq_event_type_t` in `qlinq.h`).
Subscriber join/leave events and `QLINQ_EVENT_STREAM_WRITABLE` let publishers
discover recipients and resume sending. The writable event describes a
transition to writable, not a promise that every future record will fit;
always check `qlinq_stream_send`'s result.

`qlinq_service_fd(context, timeout_ms, fd, events, &revents)` and
`qlinq_service_fds(context, timeout_ms, fds, nfds)` additionally poll borrowed
application descriptors using `poll(2)` event bits. They report readiness
without consuming bytes and follow the same event/deadline semantics. Pass
`fd=-1` (or `nfds=0`) to omit application descriptors. This lets a TUN or event
loop wake the transport without periodic busy polling. Use
`qlinq_endpoint_pump_tx` to flush pending socket writes,
`qlinq_endpoint_get_datagram_symbol_size` to query the active FEC symbol size,
and `qlinq_monotonic_ms` for matching monotonic timestamps.

```c
qlinq_stream_config_t stream_config = {
    .content_type = QLINQ_CONTENT_DATA,
    .delivery = QLINQ_DELIVERY_RELIABLE,
    .name = "telemetry"
};
qlinq_stream_t *publisher = qlinq_publish(endpoint, &stream_config);
/* Check publisher for NULL and service authentication/subscription events. */
qlinq_record_t record = {
    .sequence = 42, .data = "sample", .size = 6
};
qlinq_send_result_t result = qlinq_stream_send(publisher, &record);
/* WOULD_BLOCK is retryable; SENT/BUFFERED/PARTIAL must not be blindly resent. */

qlinq_status_t status = qlinq_service(context, 10);
/* Handle negative status even when the event queue is full. */
qlinq_event_t event;
while (qlinq_next_event(context, &event)) {
    if (event.type == QLINQ_EVENT_RECORD) {
        /* Consume event.record.data and event.record.size. */
    }
    qlinq_event_release(&event);
}
```

### Reliable delivery to one subscriber

Use `qlinq_stream_send_peer(publisher, peer_id, &record)` to send a reliable
record to a single current subscriber, for example an initial snapshot for a
late joiner. Take the peer ID from the publisher endpoint's
`QLINQ_EVENT_SUBSCRIBER_JOINED` event. Either side of a connection can publish.
Use the call on the context owner thread, outside callbacks. On
`QLINQ_PROTOCOL_MOQ_LITE_07` endpoints, `qlinq_stream_send_peer` returns
`QLINQ_SEND_INVALID`.

After HELLO on `qlinq-2`, `qlinq_endpoint_get_peer` reports the negotiated
`max_reliable_record_bytes` and `max_subscriptions_per_peer` in
`qlinq_peer_info_t`. Both are zero before `protocol_ready`. Each is the
smaller of the two endpoints' advertised limits (on `moq-lite-07`, there is no
HELLO limit negotiation, so the local endpoint's configured limits apply). The
subscription ceiling applies separately in each direction. Applications must
count their own active subscriptions when budgeting additional tracks. Rebuild
callers against the updated peer info structure.

| Send result | Meaning for the selected peer |
| --- | --- |
| `QLINQ_SEND_SENT` | The record was queued locally. Delivery to the remote application remains asynchronous. |
| `QLINQ_SEND_WOULD_BLOCK` | The stream or shared endpoint budget is full. Retry later if the record is still needed. |
| `QLINQ_SEND_NO_SUBSCRIBERS` | The peer is absent, closing or lacks a matching active subscription. |
| `QLINQ_SEND_INVALID` | Invalid arguments, peer ID zero, non-reliable delivery, incompatible policy or oversized record. |
| `QLINQ_SEND_FAILED` | The transport failed to open or write the reliable stream. |

This call never broadcasts or returns `PARTIAL`. Use `qlinq_stream_send_independent`
for fan-out that can skip blocked subscribers. Its `PARTIAL` result does not
identify the skipped peers. For per-peer retries, target each recipient from
the first attempt. Keep pending work scoped to the endpoint, connection and
track. Discard it on unsubscribe or disconnect.

`QLINQ_EVENT_STREAM_WRITABLE` and `qlinq_stream_is_writable` still reflect
all subscribers. Schedule bounded per-peer retry deadlines and pass the time
until the next deadline to `qlinq_service` or its fd variants. This lets a
recovering recipient progress even if a different subscriber remains blocked.

### Endpoint statistics

`qlinq_endpoint_get_stats`, `qlinq_endpoint_get_peer`, and
`qlinq_stream_get_stats` expose connection state, recovery/queue counters,
subscriber counts and stream readiness. `qlinq_context_last_status` reports
operation errors, including failures that could not be queued as events.

`qlinq_endpoint_get_stats` copies a snapshot into a caller-owned
`qlinq_endpoint_stats_t` without resetting counters. Read it on the context's
creating thread before closing the endpoint; a synchronized copy can then be
consumed by an application's metrics exporter. The library requires no metrics
backend or serialization. Rebuild callers when updating the public stats
structure.

The endpoint snapshot includes:

- Repair requests by indexed/rateless mode, whole-object requests, coalescing,
  deferral, per-peer/aggregate throttling, source-cache misses, generation
  failures, queue failures and rateless parity exhaustion.
- Recovery checkpoint and ACK totals, cache releases/backpressure, pending
  connection/track states and their maximum age without ACK progress.
- UDP send pressure/errors, dropped queued packets, socket queue peaks, and
  publication outcomes, including buffering, partial acceptance and backpressure.
- Receive assembler and codec memory (`assembler_memory_bytes`,
  `codec_memory_bytes`, bounded by `limits.max_receive_memory_bytes` and
  `limits.max_codec_memory_bytes`), resource-limit errors, malformed datagrams,
  received datagrams/stream frames and FEC-assisted completions.

Counters accumulate for the endpoint's lifetime. Occupancy, pending counts and
ages are gauges; peak fields are high-water marks. `egress_peak_packets` and
`egress_peak_bytes` are the maximum individual socket queue peaks, rather than
simultaneous totals across sockets. Field comments in `qlinq.h` define the
individual units and scopes. In particular:

- `repair_symbols_sent` and `repair_rateless_symbols_sent` count symbols admitted
  to the QUIC datagram queue. They do not confirm UDP transmission or delivery.
  `repair_queue_failures` counts requests whose response could not be fully
  queued, including partial responses. `repair_build_failures` includes invalid
  symbol selections and failure after attempting systematic fallback.
- Received indexed/rateless request counts exclude requests rejected by the
  per-peer limiter or without a known subscription, so their sum need not equal
  `repair_requests_received`. `repair_rateless_exhausted` counts attempts that
  exhaust fresh parity IDs; systematic source-symbol fallback may still succeed.
  Coalesced/deferred counts describe request attempts, not unique lost objects.
- `recovery_checkpoints_pending` counts connection/track states awaiting ACK
  progress, not individual checkpoint frames. Partial ACK progress resets the
  pending state's age, so `recovery_oldest_checkpoint_age_ms` is a stall
  indicator rather than a repair-latency measurement. Cache releases also include
  objects released when subscribers leave.
- `fec_objects_recovered` retains its existing meaning: all completed datagram
  objects, including those assembled entirely from original data symbols.
  `fec_objects_decoded` is the subset that required successful FEC decoding.
- `publish_*` fields count calls reaching transport publication. Public API
  prevalidation failures, such as a null record or closed stream, are excluded;
  later group flushes do not count as additional publications.
  `publish_delivered` means accepted for sending to eligible recipients, not
  remote application delivery.

`qlinq_endpoint_get_path` exposes `interface_name`, `local_address`,
`local_port`, `uplink_id`, `egress_confined`, `incarnation`, lifecycle state
(`QLINQ_PATH_DISCOVERED` through `QLINQ_PATH_FAILED`), wire byte counters,
packet-sent/ACK/loss counters, `bytes_acked`, RTT in milliseconds, congestion
window, bytes in flight, and one-way/EWMA delay estimates for each path. Slots
can move when interfaces disappear; use `incarnation` (stable for a socket's
lifetime, including after slot compaction) together with `interface_name` and
`local_address` as identity. Wire byte counters belong to the physical socket;
on listeners, connection fields describe the first connected peer. Congestion
window and in-flight values count QUIC packet bytes; timing fields use
milliseconds.

`congestion_control` selects the default, Reno, Pico, Cubic or BBR controller;
`pacing` selects the default, disabled or enabled policy (`QLINQ_CC_BBR`
enables pacing automatically and rejects `QLINQ_PACING_DISABLED`; setting
nonzero `default_jumpstart_packets` or `max_jumpstart_packets` also enables
pacing unless `QLINQ_PACING_DISABLED` is explicit). Zero-initialized
configuration retains the transport defaults (Reno with pacing disabled).
`security.tls_group_policy` selects classical (`QLINQ_TLS_GROUP_CLASSICAL`),
hybrid-preferred (`QLINQ_TLS_GROUP_PREFER_HYBRID`), or hybrid-required
(`QLINQ_TLS_GROUP_REQUIRE_HYBRID`) TLS key agreement (helpers
`qlinq_tls_group_policy_name` / `qlinq_tls_group_policy_parse`), and
`group_delivery` (`qlinq_group_delivery_config_t`) configures optional
Flexicast multicast or replicated-unicast group delivery. Publishers pace group
traffic with MCBBR using receiver feedback; tracks on the same publisher share
pacing cohort state, while independent publishers each use their own receiver
reports.

Set `group_policy` on `qlinq_endpoint_config_t` or `qlinq_stream_config_t`
(helpers `qlinq_group_policy_{init,validate,resolve}` in `group_policy.h`).
Each `present` bit selects a field to override. Stream settings take precedence
over endpoint settings, followed by the legacy rates and feedback timeout in
`group_delivery`, then the library defaults. A live call to
`qlinq_endpoint_set_group_policy` or `qlinq_stream_set_group_policy` replaces
that layer. Clearing a bit restores inheritance. For fields that accept zero,
setting the bit and supplying zero overrides the inherited value.
`qlinq_endpoint_get_group_policy` returns the configured policy, and
`qlinq_stream_get_group_policy` can also return the effective policy. Stream
bounds apply before the library clamps an inherited legacy startup rate to
default bounds. Explicitly conflicting rates are rejected. Only the endpoint
can set `QLINQ_GROUP_AGGREGATE_RATE`; publish streams reject
`QLINQ_GROUP_RECEIVER_JOIN_WAIT`; subscribe streams accept only
`QLINQ_GROUP_MODE` and `QLINQ_GROUP_RECEIVER_JOIN_WAIT`; and reliable streams
and `QLINQ_PROTOCOL_MOQ_LITE_07` endpoints reject any nonzero
`group_policy.present`.

Switching a publisher to `QLINQ_GROUP_MODE_UNICAST_ONLY` routes new sends to
unicast immediately. A new unicast packet can arrive before older packets in
the group pacing queue. Once the queue empties, the publisher waits for
outstanding group packets to settle before withdrawing. This wait ends one
feedback window after the last group transmission, using the larger of the
feedback timeout and the advertised ACK delay. Datagram delivery remains
best effort.

A subscriber waits for the stream binding before joining the multicast group.
Switching to unicast releases that stream's membership reference. Other
streams sharing the membership can keep using it. After a throttled JOIN or
remote eviction, the subscriber waits for a new offer or an explicit switch
from unicast back to `QLINQ_GROUP_MODE_ALLOW` before retrying; an unsupported
cipher suite retires the flow instead. If the configured
interface disappears, membership waits for the interface to return. Extending
`receiver_join_wait_ms` measures the new wait from the original attempt.

Startup rate changes apply until a flow begins sending. Live rate bounds
clamp the current rate, and feedback timeout changes reschedule an outstanding
wait. The session settings `rekey_holdoff_ms`, `ready_timeout_ms`, and
`max_transitions_per_sec` apply to new flows.

Slow-member fallback requires fresh delivery samples spanning
`slow_member_sustain_ms`. The absolute floor applies even to a sole receiver.
The ratio compares each receiver's rate with the median rate of the other
measured receivers, including when the publisher replicates packets. Because
MCBBR adapts the shared sending rate down to the slowest receiver's bottleneck,
the ratio catches sustained relative delivery shortfalls (such as persistent
loss or when `minimum_rate_bytes_per_second` holds the group rate above a slow
receiver's capacity); use `slow_member_min_rate_bytes_per_second` to enforce a
delivery floor once the group rate has adapted. A
receiver must still measure below the threshold after the sustain period.
Delayed ACKs and idle time alone cannot trigger this fallback. A recovery
within a batch of ACKs restarts the interval. Missing feedback for outstanding
packets is handled separately by `missed_feedback_windows`. Endpoint statistics
report `group_fallbacks`, `group_feedback_fallbacks`, and
`group_slow_member_fallbacks`.

Congestion control and TLS group policy are fixed at endpoint creation and need not
match the peer. To use the explicit CUBIC and pacing configuration measured in
the [MPTCP comparison example](../examples/mtcp/README.md), set these fields on the
endpoint configuration before calling `qlinq_listen` or `qlinq_connect`:

```c
config.congestion_control = QLINQ_CC_CUBIC;
config.pacing = QLINQ_PACING_ENABLED;
/* Leave initial_cwnd_packets at zero to retain the 100-packet default. */
```

`initial_cwnd_packets` sets the initial congestion window independently for each
QUIC path. Zero preserves QLINQ's existing **100-packet default**; explicit
values from 1 through `QLINQ_MAX_INITIAL_CWND_PACKETS` (65,535) are accepted.
Quicly applies a two-packet minimum, so a request of 1 produces an effective
two-packet window. The bounded packet count keeps the initial byte-window
calculation within 32 bits. Values outside that range are rejected with
`QLINQ_STATUS_INVALID`; parse signed external input before assigning this
unsigned field. This setting is fixed at endpoint creation and may differ
between peers. It permits controlled configuration experiments; it does not
change the default controller, pacing or window.

Multipath endpoints stop assigning new traffic to a path after two ordinary
probe timeouts when another path has recent progress. QUIC retransmits retained
reliable data on the remaining eligible paths and probes for recovery.
The pinned QUIC implementation also uses `initial_cwnd_packets` as the temporary
flight cap for a recovering path. Reducing it therefore affects both startup
and recovery; evaluate outage behavior as well as initial transfer latency.

## Record compatibility and ownership

Send payloads are borrowed during `qlinq_stream_send`; callers may reuse the
buffer after it returns. Receive payloads and disconnect reasons are copied
into owned events. Pop each event once and release it exactly once with
`qlinq_event_release`. Do not release multiple copies of the same event.

The queue defaults to 1024 events and 64 MiB, including event metadata and
copied payload/string storage. Popping releases queue capacity; popped events
are separately owned by the application and remain valid until release, even
after context destruction. Endpoint and stream pointers in those events cease
to be valid when the context is destroyed. The application must bound its own
collection of retained, popped events.

Event overflow returns a resource-limit status. If a reliable or FEC record
cannot be retained, the affected connection closes with a resource-limit error;
plain datagram delivery can drop under pressure. A full queue may have no room
for an error event, so applications must inspect service status as well.

`qlinq_context_config_t.record_callback` is an experimental, opt-in receive
mode for single-threaded consumers that can process each record from inside
`qlinq_service`. When it is NULL, the owned queued-event behavior above is
unchanged. When non-NULL, `QLINQ_EVENT_RECORD` is delivered synchronously to
the callback and is absent from `qlinq_next_event`. Similarly, setting the
optional `qlinq_context_config_t.event_callback` delivers non-record events
(peer, control, writable, loss, expired, and error) synchronously on the owner
thread in causal order before any subsequent `record_callback` invocation
instead of queuing them for `qlinq_next_event`. When `event_callback` is NULL,
non-record events remain queued.

The callback event, record payload, and strings are borrowed and valid only
during that callback. Do not retain their pointers, call `qlinq_event_release`,
or call QLINQ through the delivering context while it runs. Copy data needed
after return. A true callback result accepts the record. A false result drops a
datagram record; reliable and FEC delivery closes the affected connection with
the existing resource-limit error. Existing queue users retain their owned
payloads until release, including after context destruction.

Endpoint statistics separately expose successful queued record events and
their copied payload bytes, accepted callbacks, and rejected callbacks. These
are cumulative receive-bridge counts, not transport/FEC copy counts.

FEC DATA publication uses the transport's existing grouped-record format.
The API splits recovered groups into individual payload events without adding
or interpreting a private record envelope. Consequently, received group and
sequence IDs for FEC DATA identify the transport's coding object, and several
records can share them; per-record application IDs must be carried in the
payload when needed. Other modes expose the transport's object metadata.
Existing payload bytes, including bytes resembling an envelope marker, remain
unchanged. Limits on FEC objects include the transport's grouped-record length
prefixes; no extra wrapper-header allowance is needed.

## Timing, lifecycle and threading

Endpoint timing configuration includes `idle_timeout_ms`,
`path_probe_interval_ms`, `receive_object_timeout_ms`, `initial_rtt_ms`, and
`handshake_timeout_rtt_multiplier`. `receive_object_timeout_ms` defaults to
2000 ms; zero for the other fields keeps the underlying default.

`qlinq_endpoint_shutdown` begins an orderly connection shutdown and stops
reconnect. Continue servicing until `qlinq_endpoint_is_drained`, subject to an
application deadline. `qlinq_endpoint_close` releases the transport immediately.
`qlinq_endpoint_disconnect_peer` closes a single peer connection normally, and
`qlinq_endpoint_disconnect_peer_with_error` closes it with an application error
code: `0` (`NO_ERROR`) or `QLINQ_APP_ERROR_MIN` (`0x40`) through `2^62 - 1`
(codes `0x01 .. 0x3f` are reserved for protocol errors). Connecting endpoints
can inspect the last close reason via `qlinq_endpoint_get_client_close`.
`qlinq_endpoint_reload_credentials` atomically replaces the identity for future
handshakes. Closing an endpoint closes its stream handles. Closed handles remain
allocated until `qlinq_context_destroy`, which releases endpoints, streams and
unpopped events.

All context, endpoint and stream operations use the creating thread. QLINQ does
not create worker threads or perform multi-core receive processing. Synchronous
owner-thread callbacks (`log_callback`, `record_callback`, `event_callback`,
`admission_callback`, `interface_callback`, `socket_callback`, and
`scheduler_ops` hooks) all execute on that creating thread. Cross-thread access
and re-entrant calls through the delivering context from any of these callbacks
are rejected. An independently owned, popped event can be transferred to
another thread for consumption and release.

This interface covers unicast, multipath, optional `group_delivery` Flexicast,
and `moq-lite-07` endpoints, plus finite-transfer completion via
`qlinq_stream_finish` and `qlinq_endpoint_flush`. It does not expose
listener-initiated mesh connections.

### Bridge and timed output (`qlinq_bridge.h`)

Include `qlinq_bridge.h` (linked in `libqlinq.a` and `libqlinq_unicast.a`) to
relay named streams between an upstream and a downstream endpoint, including
mixed `qlinq-2` and `moq-lite-07` legs. Drive bridges with `qlinq_bridge_open`,
`qlinq_bridge_service`, `qlinq_bridge_flush`,
`qlinq_bridge_reload_credentials`, `qlinq_bridge_shutdown`,
`qlinq_bridge_is_drained`, `qlinq_bridge_get_stats`, and `qlinq_bridge_close`.

Set `downstream.stream.moq_timescale` to the destination clock frequency.
On a native source, provide `qlinq_bridge_config_t.timing_callback` and
`timing_user_data`. The callback receives the unchanged input record on the
owner thread and fills in its MoQ frame timestamp and group start. For
reliable delivery, the group ID equals the first frame's timestamp. Subsequent
frames can share that group. Keep group starts increasing and timestamps
nondecreasing. Continue using the source timeline after reconnection.
`subscription_start` identifies the first callback after opening a new
upstream subscription or switching peers.

Return `QLINQ_STATUS_OK` to queue the record, `QLINQ_STATUS_AGAIN` to skip
it, and an error to stop the bridge. Payload and borrowed event storage expire
when the callback returns. The bridge retains the selected timing through
queueing and send retries. A timed Lite-to-Lite bridge without a callback
copies the incoming timing when the input and output scales match. A scale of
zero selects the default opaque bridge.

To publish several tracks through one connection, set
`qlinq_bridge_config_t.additional_tracks` to an array of
`qlinq_bridge_track_config_t` and provide its length in
`additional_track_count`. Each entry supplies an upstream stream, a downstream
stream, and its own optional timing callback and user data. The entries share
the primary track's endpoints and credentials. Each track has its own
forwarding queue and record counters. The configured subscriber threshold and
limits apply to each track individually. For A/V on MoQ Lite, give
the two downstream stream names the same broadcast path and distinct track
names. Use a separate timing state for each track and keep both on the
source clock.

Rebuild C clients against the updated headers and library. The timing fields
extend the public stream, record, and bridge configuration structures.
