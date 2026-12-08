# Media delivery & repair policy roadmap

Status: active design & experimentation plan on `media-delivery`.
Branch: `media-delivery` (wire-breaking changes permitted; no legacy fallback required).

Redesign `qlinq`'s datagram, FEC, and repair pipeline so real-time media and
packet-tunnel workloads maximize **on-time useful delivery per wire byte**
without fighting QUIC congestion control, starving reliable streams, stalling
intact packets behind lost siblings, or paying high parity floors on clean
links. Each phase gates on a reproducible benchmark and correctness suite
(keep, revise, or reject).

## Diagnosis & guiding principles

1. **One congestion controller (`quicly`), fair with `STREAM` frames**
   - `publish_reliable()` feeds `quicly` stream buffers directly, keeping BBR
     `cc_limited` so it probes bandwidth cleanly.
   - By contrast, datagram publication (`plan_datagrams()` in
     [transport_publish.c](../src/common/transport_publish.c) and
     `transport_path_probe_cap()` / `slot->budget` in
     [transport_paths.c](../src/common/transport_paths.c)) gates single-path
     datagrams behind a second token bucket. Small Wi-Fi RTT jitter (`>= 5 ms`)
     clamps admission, drains `quicly`'s datagram queue while `bytes_in_flight < cwnd`,
     and tricks `quicly` BBR into marking flights `app_limited = 1`.
   - Single-path congestion control and pacing belong solely to `quicly`;
     `qlinq`'s path-rate estimator should only weight **multipath splits**
     (`active_paths > 1`), while `quicly`'s datagram queue is bounded by
     remaining lifetime / age rather than pre-queue starvation or unbounded FIFO
     bloat.
   - Because `quicly`'s `do_send()` (`deps/quicly/lib/quicly.c`) currently emits
     queued `DATAGRAM` frames before `STREAM` frames, keeping the datagram queue
     fed requires bounding per-turn `DATAGRAM` vs. `STREAM` budget in Phase 1 so
     backlogged UDP datagrams cannot starve reliable streams or control frames.

2. **Stage-specific deadline budgets & policy-aware regime switching**
   - Pathflow-style binomial confidence tables over tiny grouped blocks (`K <= 4`)
     combined with `min_initial_parity_symbols = 1` force a 25–100% parity floor
     even at `< 0.01%` loss, while `rateless` bulk flows stall when `16 req/s`
     NACK throttling and 128-window `TRACK_CHECKPOINT` obligations backpressure
     admission.
   - Sender and receiver monotonic clocks must never be compared directly. The
     sender decrements local queue residence before wire emission and sends
     `remaining_budget_us` (`B_send`). Each stage applies its own remaining-leg
     check:
     - **Sender transmit gate (at wire emission):** Require
       `B_send > OWD_fwd + decode_margin`; otherwise drop before `quicly`.
     - **Sender initial proactive vs. reactive split (at publication):**
       Reactive recovery is viable only when **all three** hold:
       1. `profile.reactive_repair == true` and unicast feedback is active,
       2. `max_extra_percent` leaves positive repair budget, and
       3. `B_pub > OWD_fwd + loss_detect_delay + RTT_smooth + margin`
          (accounting for `QLINQ_FEC_NACK_DELAY_MS` in
          [transport_internal.h](../src/common/transport_internal.h), while
          shrinking NACK delay on out-of-order symbol gaps).
       When all three hold (**loose reactive-capable regime**), emit `0%`
       initial proactive parity unless `QLINQ_REPAIR_MIN_INITIAL` is explicitly
       set. When reactive repair is disabled (`!profile.reactive_repair`, e.g.,
       default `fixedrate` in [transport_tracks.c](../src/common/transport_tracks.c),
       or multicast/flexicast) or the deadline is **tight**
       (`B_pub <= OWD_fwd + loss_detect_delay + RTT_smooth + margin`), rely on
       proactive parity within `max_initial_extra_percent`.
     - **Receiver arrival playout gate:** Derive receiver playout deadline once
       on arrival from `B_rx = B_send - OWD_est`. Deliver any arrived or
       recovered record while `B_rx_remaining > 0` (never discard playable
       records that arrive with `0 < B_rx_remaining <= OWD_est`).
     - **Receiver NACK gate:** Request repair only while
       `B_rx_remaining > RTT_smooth + decode_margin`; retire expired assemblers
       immediately.
     - **Sender NACK-response gate:** Once a NACK arrives at the sender, forward
       transit and NACK return have already elapsed—send repair if
       `B_sender_remaining > OWD_fwd + queue_delay + decode_margin`.
     - **Unset deadline (`0` / eventual delivery):** Preserve reliable stream or
       unbounded reactive/proactive profile semantics.

3. **Zero-wait systematic delivery, eviction-safe dedup, & clean-IP block coding**
   - Currently `transport_protocol.c` completes an entire coding object before
     unpacking grouped records, and `group_record()` packs records across symbol
     boundaries while holding packets to learn `K`. One lost symbol stalls intact
     sibling packets.
   - Intact whole records must be delivered immediately below
     `TRANSPORT_EVENT_OBJECT_RECEIVED` so both `qlinq.c` callers and direct
     `transport.h` callers (such as `qvpn`) receive exact-once records without
     duplicate emissions across assembler eviction.
   - **IPR guardrail:** Do **not** use sliding-window, convolutional, RLNC, or
     TSNC schemes (including `nanorq`'s experimental TSNC recoding helpers;
     Steinwurf / MIT / Caltech patent surface). Stick strictly to
     **disjoint, non-overlapping block codes** (classic systematic Reed-Solomon
     via `nanors`, RaptorQ via `nanorq` for large blocks, and classic 1D/2D
     row-column XOR parity).

4. **Direct wire evolution**
   - `media-delivery` may evolve `qlinq_wire_fec_header_t` and control frames
     directly in [transport_wire.h](../src/common/transport_wire.h) without
     maintaining dual legacy wire paths.

Relevant entry points:

- [Receive and reactive repair](../src/common/transport_protocol.c),
  [record delivery](../src/common/qlinq.c), and
  [public record API](../src/common/qlinq.h).
- [Publication and grouping](../src/common/transport_publish.c),
  [internal limits](../src/common/transport_internal.h),
  [track profiles](../src/common/transport_tracks.c),
  [path estimation](../src/common/transport_paths.c),
  [QUIC integration](../src/common/transport_quicly.c),
  [recovery lifecycle](../src/common/transport_recovery.c),
  [repair policy](../src/common/repair_policy.h), and
  [policy scheduler](../src/common/transport_policy_scheduler.c).
- [Wire protocol](../src/common/transport_wire.h) and
  [FEC codec wrapper](../src/common/fec.h).

---

## 1. Establish the baseline, decouple single-path CC, & enforce `DATAGRAM` / `STREAM` fairness

- [ ] Fix [transit_benchmark.c](../examples/transit_benchmark.c) first so record
  IDs and production timestamps come strictly from the intended production
  schedule rather than freezing `offered` and stamping `now_ns()` only after a
  blocked record clears; then capture the unmodified transport baseline before
  changing transport behavior. Extend it and
  [report](../examples/transit_report.py) with continuous packet-tunnel, mixed
  concurrent `DATAGRAM` + `STREAM` (`auto`-style UDP + TCP), audio cadence, and
  frame-burst video workloads.
- [ ] Record offered, admitted, delivered-on-time, delivered-late, expired, and
  missing records; p50/p95/p99 latency from intended production time; longest
  wait per continuously backlogged lane; goodput; CPU; current/peak queue,
  assembler, and codec memory; QUIC `app_limited` / `cc_limited` transitions;
  and explicit publication block reasons (`path_budget`, `quic_datagram_queue`,
  `cwnd`, `sent_cache`, `stream_sendbuf`).
- [ ] Separate proactive source/parity symbols and bytes, reactive repair,
  framing, and actual wire bytes. Distinguish queue admission from wire
  transmission and count records delivered before full block completion.
- [ ] Remove single-path `slot->budget` / `transport_path_probe_cap()` admission
  gating in front of `quicly`'s datagram queue in
  [transport_publish.c](../src/common/transport_publish.c) while retaining
  path-rate estimation for multipath split weights (`active_paths > 1`).
- [ ] Enforce persistent cross-turn `DATAGRAM` vs. `STREAM` fairness in `quicly`
  (`do_send()` in `deps/quicly/lib/quicly.c` and
  [transport_quicly.c](../src/common/transport_quicly.c)) via Deficit
  Round-Robin / alternating credit so a full 64-slot datagram queue cannot
  monopolize single-packet pacer turns or starve `STREAM` and control frames.

Gate: capture the scheduled-production baseline on unmodified transport first,
then run identical backlogged-producer traces with the single-path admission
bucket enabled vs. bypassed (recording which check blocked publication). Use a
saturated, loss-free run to verify plain `datagram` goodput matches `reliable`
within framing overhead without BBR `app_limited` dips; on lossy runs, compare
on-time payload bytes per wire byte; on mixed `STREAM` + `DATAGRAM` runs, bound
the longest inter-service wait on each continuously backlogged lane, including
when pacing permits only one packet per turn.

## 2. Immediate systematic delivery, MTU fragmentation, & eviction-safe deduplication

- [ ] Replace arbitrary cross-symbol length-prefixed packing in
  [transport_publish.c](../src/common/transport_publish.c) with explicit symbol
  record framing:
  - **Records `<= symbol_size`:** Self-contained within one systematic datagram
    (optional whole-record coalescing for tiny records, never splitting a small
    record across two symbols).
  - **MTU-exceeding records (`> symbol_size`, e.g., `1,380 B` inner UDP over a
    `~1,348 B` datagram symbol path in explicit `fixedrate` / `rateless`):**
    Fragment cleanly across `ceil(len / symbol_size)` contiguous symbols of the
    same coding block (`frag_start` / `frag_cont` / `frag_end`) and reassemble
    into a single whole record before emission.
- [ ] Update `qlinq_wire_fec_header_t` and coded symbol layout in
  [transport_wire.h](../src/common/transport_wire.h) before implementation:
  - Immediate systematic emission without waiting to know final `total_symbols`
    or wire-padding shorter records.
  - **Loss-resilient block-close signaling (`M == 0` and `M >= 1`):** Carry an
    `EOB` flag on the final systematic symbol when known synchronously plus
    `final_k` on parity symbols and `prev_block_k` on block `g + 1`, *and*
    advance a reliable control-stream `BLOCK_FRONTIER(group_id, object_id,
    final_k)` watermark whenever a timer or idle transition closes a block
    (regardless of `M`), so losing the last source symbol and all parity packets
    before idle still recovers final `K`.
  - **FEC-protected record framing & RFC 5109 `length_recovery`:** Place the
    per-symbol framing descriptor (`content_len` + `WHOLE / FRAG_START /
    FRAG_CONT / FRAG_END` / multi-record flags) **inside the FEC-coded
    scratchpad row** rather than only in the uncoded outer header (`0 B` extra
    padding on systematic wire datagrams; protected prefix recovered on parity
    decode) so erased fragments recover both exact byte lengths and fragment
    boundaries without trailing-zero or start/end ambiguity. For sub-blocked
    frames, encode `(frame_id, subblock_index, subblock_count)` so reordered
    sub-blocks reassemble into a single complete frame delivery.
- [ ] Implement early systematic unpacking and deduplication inside
  [transport_protocol.c](../src/common/transport_protocol.c) **below**
  `TRANSPORT_EVENT_OBJECT_RECEIVED` so both [qlinq.c](../src/common/qlinq.c) and
  direct `transport.h` consumers (including `qvpn`'s TUN receive handler) emit
  each original record at most once.
- [ ] **Survive assembler eviction, ring wrap, and group rollover without
  duplicates:** Make assembler slot eviction terminal in
  [transport_protocol.c](../src/common/transport_protocol.c) via a bounded
  retired/completed ring **paired with a group-aware per-subscription horizon**
  (e.g., `G = 2` active group slots `[max_group_id - 1 .. max_group_id]`, each
  with its own `[max_object_id - window_size .. max_object_id]` window).
  Arrivals with `group_id < min_active_group_id` or `object_id` below the
  group's window are unconditionally dropped after ring wrap, while a new group
  restarting at `(group_id + 1, object_id = 0)` opens cleanly without dropping
  object `0` or cutting off in-flight tail packets of `group_id`.
- [ ] Define ordering rules per stream (`ordered_delivery == false` emits whole
  records immediately; `ordered_delivery == true` advances up to the next
  unresolved gap or block/deadline retirement).

Gate: under random loss, burst loss, lost-last-source + lost-all-parity idle
tails, lost first fragment of a `1,380 B` record on a `~1,348 B` symbol path in
`fixedrate` mode, reordered frame sub-blocks, forced assembler eviction, and
group rollover + retired-ring wrap (verifying a delayed repair from the old
group is dropped while `object_id = 0` of the new group delivers once), intact
records deliver without waiting for block completion and every original
packet/frame produces at most one application/TUN delivery.

## 3. Stage-specific remaining-lifetime deadlines & repair regime switch

- [ ] Keep `max_object_age_ms` in [repair_policy.h](../src/common/repair_policy.h)
  as the endpoint/stream default deadline, and add an optional per-record
  deadline override on publication (`moq_object_t` / `qlinq` publish APIs).
- [ ] Carry `remaining_budget_us` (plus explicit no-deadline sentinel) on the
  wire, subtracting sender queue/grouping residence before transmission and
  deriving receiver playout expiry once upon first arrival (`now_rx + B_send -
  OWD_deduction`).
  - **Asymmetric OWD accuracy bound:** Because unsynchronized endpoints start at
    `RTT_min / 2 + relative_owd` ([transport_paths.c](../src/common/transport_paths.c)),
    forward propagation asymmetry up to `RTT_min / 2` (e.g., `25 ms` forward /
    `5 ms` reverse) bounds static OWD uncertainty to `[relative_owd, RTT_min +
    relative_owd]`. Define explicit nominal (`RTT_min / 2 + relative_owd`) vs.
    strict/conservative (`RTT_min + relative_owd` or configured clock-error
    bound) receiver deduction semantics.
  - **Mixed-deadline coalescing:** When multiple tiny records share one
    systematic datagram, set outer `B_send = max(B_i)` so live records are not
    discarded early, and encode each sub-record's relative delta (`B_send - B_i`)
    in its FEC-protected sub-record header so each record retains its own
    individual expiry at playout.
- [ ] Implement the 5 stage-specific deadline checks across
  [transport_publish.c](../src/common/transport_publish.c),
  [transport_policy_scheduler.c](../src/common/transport_policy_scheduler.c),
  and [transport_protocol.c](../src/common/transport_protocol.c):
  1. Sender wire head-drop (`B_send <= OWD_fwd + margin`),
  2. Publication proactive/reactive regime split (`B_pub` vs. `OWD_fwd +
     loss_detect_delay + RTT + margin`, gated on `profile.reactive_repair` and
     remaining repair budget so `fixedrate` never silently drops to `0%`
     protection),
  3. Receiver playout acceptance (`B_rx_remaining > 0`),
  4. Receiver gap-triggered NACK gate (`B_rx_remaining > RTT + margin`, reducing
     the static `25 ms` NACK wait when symbol/block gaps open), and
  5. Sender NACK-response gate (`B_sender_remaining > OWD_fwd + queue_delay +
     margin`).
- [ ] Decouple finite-deadline datagram streams from `128`-window
  `TRACK_CHECKPOINT` admission stalls and scale reactive NACK rate limits with
  active BDP / `max_extra_percent` instead of a flat `16 req/s` ceiling.

Gate: verify playable arrival when `0 < B_rx_remaining < OWD_fwd` (e.g., `20 ms`
budget across `15 ms` OWD), quantify receiver deadline accuracy against
independently known asymmetric forward delay (e.g., `25 ms` forward / `5 ms`
reverse) and mixed-deadline coalesced records, verify zero futile NACKs when
`B_rx_remaining <= RTT`, confirm intact recovery on loose-deadline `fixedrate`
(`reactive_repair == false`) with 1 lost source symbol, and confirm zero
recovery-cache stalls under bulk loose-deadline load.

## 4. Disjoint block geometry, sub-blocking, & clean-IP FEC codecs

Evaluate strictly **disjoint, non-overlapping** block structures (avoiding
sliding-window / RLNC / TSNC IPR):

- [ ] **Deferred-close disjoint block RS (`nanors`):** Emit systematic symbols
  `0 .. K-1` immediately as records arrive (`0 ms` sender hold); close the
  disjoint block at `K_max` (e.g., `8..16`) or bounded timer `T_block` (`2–5 ms`,
  clamped to remaining deadline), zero-pad shorter rows only in local codec
  scratch buffers with the FEC-protected framing/length prefix, emit `M` parity
  datagrams, and advance `BLOCK_FRONTIER` on timer/idle close. Start block
  `g + 1` with zero overlap.
- [ ] **Sub-block partitioning & resumable drain for large frames:** Because
  `QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY` holds `64` datagrams
  ([transport_internal.h](../src/common/transport_internal.h)), partition large
  multi-MTU objects (e.g., 80-source-symbol video frames) into disjoint coding
  sub-blocks with `K_sub + M_sub <= 32..48` *and* support resumable per-sub-block
  or per-symbol enqueueing so frames larger than `64` symbols make forward
  progress on a single path without `QLINQ_SEND_WOULD_BLOCK` livelock.
- [ ] **Disjoint 1D / 2D block XOR (SMPTE 2022-1 / RFC 2733 style):** Evaluate
  pure GF(2) XOR parity over disjoint `1 x K` rows and `R x C` row-column
  matrices for low-CPU single-loss and burst-loss recovery.
- [ ] **Deferred follow-up — `nanorq` GF(2) XOR-only block profile:** Later,
  evaluate `nanorq_core_encoder_new_gf2()` (omitting GF(2^8) HDPC rows) on
  larger blocks (`K > 32`) against MDS `nanors` and RFC 6330 `nanorq`.
- [ ] **Sparse-traffic parity rounding control:** When `T_block` closes a block
  with tiny `K` (`1..3`), avoid rounding a small percentage budget (e.g., `10%`)
  into `1` full parity packet (`33–100%` overhead) unless required by
  `min_initial_parity_symbols`, keyframe importance, or bounded cross-block
  credit.

Gate: deliver an 80-source-symbol frame cleanly over a single 64-slot path
without livelock; achieve `5–12%` configurable proactive wire overhead under
sustained packet/media load with `0 ms` systematic coalescing delay, bounded
codec memory, and quantified recovery under random and burst loss.

## 5. Cross-track importance scheduling & deadline-aware multipath placement

- [ ] Schedule across tracks using generic importance and remaining-budget hints
  (control/config > urgent deadline-viable repair > keyframes/audio > disposable
  delta data), dropping obsolete repairs under queue pressure.
- [ ] **Workload-aware path pinning vs. goodput-weighted striping:** Restrict
  multipath redundancy and block splitting to paths whose estimated arrival
  (`OWD_fwd + queue / rate`) fits within the record's remaining deadline budget.
  Pin small blocks (`K <= 2..4` / single-MTU writes) and tight-deadline
  interactive tracks to the single path minimizing completion time to eliminate
  cross-path reorder skew, and reserve goodput-weighted multi-path striping for
  larger throughput/video blocks across disjoint deadline-viable paths.
- [ ] **Shared-bottleneck detection (SBD) & cooldown demotion:** Combine
  topological hints (shared local interface/gateway or remote prefix) with
  runtime correlation of relative forward OWD spikes (`rx_latest_rel_owd_us` /
  `latest_owd_fp`) and coincident loss or `cwnd`-reduction episodes (RFC 8382 /
  APEX style). When multiple paths share a physical bottleneck, keep only the
  best-performing path in the active scheduling set and demote sibling paths to
  standby/cooldown so independent congestion windows do not inflate standing
  queue delay or suffer correlated burst losses across one FEC block.
- [ ] **Bounded active path set with promotion hysteresis & timer jitter:**
  Maintain a bounded active set (`K` selected out of `N` candidates) with
  periodic background probing of `1` standby/cooled-down candidate, requiring a
  hysteresis margin (e.g., `~20%` score improvement over a measurement window)
  before displacing an active path while promoting a probed standby immediately
  on PTO/suspect failover. Add `±20%` jitter to probe intervals
  ([transport_probe.c](../src/common/transport_probe.c)) and bottleneck
  cooldowns to prevent synchronized probe and failover waves across peers.

Gate: under contention, shared-bottleneck dual-stack/multi-tunnel paths, and
asymmetric/degraded multipath links, cross-track scheduling, SBD demotion, and
hysteresis-guarded path placement improve on-time useful delivery and tail
latency within the same wire and memory budget without path flapping or starving
lower-priority live streams.

## External references and interpretation

- [Early systematic shard delivery](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/src/multichannel_audio.rs#L772-L842).
- [Deadline and recovery policies](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/src/schedule.rs#L631-L744)
  and [repair-effectiveness counters](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/src/telemetry.rs#L18-L47).
- [PCM/block geometry analysis](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/docs/pcm-low-latency-transport.md).
- [Audio benchmark caveats](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/examples/audio_recovery_baseline.rs#L257-L265)
  and [sustained video socket test](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/tests/video_loss_matrix.rs#L525-L665).
- RFC 5109 (`length_recovery` for variable-length packets) and SMPTE 2022-1 /
  RFC 2733 disjoint 1D/2D parity-check block codes.
- RFC 8382 (*Shared Bottleneck Detection for Coupled Congestion Control for RTP
  Media*) and [Q-PARTS / APEX](https://github.com/netsys-lab/qparts)
  (bounded active path-set selection, promotion hysteresis, shared-bottleneck
  cooldowns, and jittered probing).
