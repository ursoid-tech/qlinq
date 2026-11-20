# Media delivery exploration roadmap

Status: proposed experiments; no transport changes or performance results yet.
Branch: `media-delivery`, based on qlinq `46d6ec4b`.

Explore whether qlinq can deliver useful records sooner under loss while keeping
wire overhead, CPU cost, memory, and recovery work bounded. Start with grouped
TUN/DATA records, then evaluate audio and video workloads. Each phase should
produce a reproducible result and a keep, revise, or reject decision before its
behavior becomes a default.

## Starting point

The review of [wavey-ai/raptor-fec at b9c570d](https://github.com/wavey-ai/raptor-fec/tree/b9c570df53db568fb148880d5626f59c631abb19)
identified independently deliverable systematic shards, application deadlines,
and repair-effectiveness accounting as useful ideas. Its WebTransport wrappers
delegate actual transport execution to callers; its scheduling and recovery
policies are planning APIs.

Qlinq already has source-before-parity enqueueing, priority-sensitive proactive
FEC, publication and sender-repair completion estimates, object-age limits,
bounded recovery storage, and sustained latency benchmarks. Extend these rather
than introduce a second congestion controller or parallel recovery subsystem.

The clearest gap is receive delivery: `transport_protocol.c` completes a coding
object before `qlinq.c` unpacks its grouped records. One missing symbol can hold
intact packets from the same group. Current length-prefixed records can cross
symbol boundaries, and grouped record IDs identify the coding object.

Relevant entry points:

- [Receive and reactive repair](../src/common/transport_protocol.c),
  [record delivery](../src/common/qlinq.c), and
  [public record API](../src/common/qlinq.h).
- [Publication and grouping](../src/common/transport_publish.c),
  [recovery lifecycle](../src/common/transport_recovery.c), and
  [policy scheduler](../src/common/transport_policy_scheduler.c).
- [Application API](application-api.md), [wire protocol](wire-protocol.md), and
  [transport architecture](transport-architecture.md).

## 1. Establish the baseline and measure useful delivery

- [ ] Extend [transit_benchmark.c](../examples/transit_benchmark.c) and its
  [report](../examples/transit_report.py) with grouped packet and media workloads.
  Reuse [data_multipath_benchmark.c](../examples/data_multipath_benchmark.c) where
  scheduled publication and source lateness need separate accounting.
- [ ] Record offered, admitted, delivered-on-time, delivered-late, expired, and missing
  records; p50/p95/p99 latency from intended production time; goodput; CPU; and
  current/peak queue, assembler, and codec memory. Include sender backpressure
  in the offered-load accounting rather than silently reducing the workload.
- [ ] Separate proactive source/parity symbols and bytes, reactive repair,
  framing, and actual wire bytes. Distinguish queue admission from transmission.
  Count recovered source data and delivery before full block completion; label
  unused-repair estimates separately from directly observed outcomes.
- [ ] Preserve execution queues across continuous arrivals. Report loss and
  expiry alongside latency percentiles so dropping slow records cannot appear
  as an unqualified improvement. Use finer histogram bins for submillisecond
  effects where existing 1 ms bins obscure them.

Gate: publish a repeatable baseline with seeds, commands, build options, actual
dependency revisions, dirty-state disclosure, and resource limits. Compare
changes at equal offered load and measured wire budget, and also show the full
latency/overhead tradeoff. Simulation, loopback, and physical-host results must
remain distinguishable.

## 2. Deliver complete intact records before block completion

- [ ] Prototype an opt-in receive fast path for complete records whose bytes and
  framing are already available. Compare parsing available record prefixes with
  a negotiated layout that makes record boundaries independently recoverable.
  Quantify metadata, padding, copying, and decode costs before choosing a format.
- [ ] Define stable record identity, such as coding-object identity plus record
  ordinal, and bounded delivery tracking. Specify whether later complete records
  may pass earlier missing records for each delivery profile.
- [ ] Emit whole validated records only. Retain coding state needed to recover
  missing records, then suppress records already delivered when decode finishes.
  Do not release checkpoint or cache obligations merely because one record was
  delivered. Preserve callback/event-queue rejection and no-false-ACK behavior.
- [ ] Test loss before and inside record boundaries, records crossing symbols,
  source/repair reordering, duplicates, late parity, partial decode, expiry,
  unsubscribe/reconnect, malformed framing, and exhausted event/memory budgets.
  Verify delivery identity and lifetime through both callback and queued APIs.
- [ ] Negotiate incompatible framing or delivery semantics and document fallback
  to legacy peers before enabling the feature outside controlled experiments.

Gate: an intact record is observably delivered while another record in its block
is still missing; every delivered record is exact and emitted once within its
delivery scope. Recovery and retirement remain bounded. Demonstrate lower p99
latency under burst loss at equal wire cost, with measured clean-path costs.

## 3. Carry application deadlines through recovery

- [ ] Design an optional per-record deadline and define its clock domain and
  start point. Sender-local absolute monotonic time must not be compared directly
  with a receiver's clock. Specify remaining-lifetime or clock-mapping semantics
  and uncertainty before adding any deadline field to the wire.
- [ ] Preserve the deadline across backpressure and retries; define unset,
  already-expired, and overflow behavior and the resulting delivery/loss events.
- [ ] Account for application waiting, grouping, pacing, queueing, flight, and
  decode time. Choose explicit grouping rules for mixed deadlines so an expired
  record cannot accidentally retire unrelated live records.
- [ ] Extend existing publication and sender-repair estimates. At the receiver,
  suppress requests whose estimated completion plus safety margin misses the
  useful deadline. Preserve existing eventual-delivery behavior when no deadline
  policy is selected.
- [ ] Explore reliable object fetch only for workloads that need it and only
  when its completion estimate fits. Specify deduplication, cancellation, cache
  ownership, and completion accounting before combining fetch with FEC repair.
- [ ] Test queue buildup, RTT changes, clock uncertainty, deadline boundaries,
  and retirement racing with late source or repair arrival.

Gate: expired work is visible and promptly releases its obligations; deadline
mode avoids futile repair without changing ordinary reliable/rateless delivery.
Measure deadline success and repair traffic together.

## 4. Explore importance and path-aware scheduling

- [ ] Compare current per-object source-first enqueueing with a bounded scheduler
  across objects. Use generic importance/dependency hints for configuration,
  keyframe, audio, and disposable data rather than codec parsing in the core.
- [ ] Test whether urgent useful repair should pass less important fresh data,
  and whether obsolete repair should be dropped under queue pressure. Bound
  starvation and preserve control-stream progress and QUIC congestion budgets.
- [ ] Compare existing multipath allocation with explicit source/repair placement
  preferences under independent and correlated loss. Path diversity is useful
  only if the alternate path can deliver within the remaining budget; distinct
  interfaces do not establish independent bottlenecks.
- [ ] Verify actual transmission and delivery order, since QUIC pacing and
  separate path queues can change the order implied by scheduler allocations.

Gate: show a benefit under contention or path failure without hiding lost
goodput, starving other streams, or exceeding the same wire/resource budget.

## 5. Tune block geometry and qualify selected designs

- [ ] Sweep record size, group size/flush interval, symbol size, initial repair,
  and fixedrate versus rateless delivery. Include tiny packets, MTU boundaries,
  large video objects, and mixed traffic. Report integer repair rounding: one
  repair for one source is 100% packet overhead before headers.
- [ ] Evaluate small-block Reed-Solomon, RaptorQ, and any proposed duplication/XOR
  experiment by setup cost, exact recovery, and deadline success. Account for
  RaptorQ cases requiring additional symbols rather than assuming an MDS bound.
  Avoid collecting future records solely to make a larger coding block unless
  the measured latency/overhead tradeoff justifies it.
- [ ] Run no-loss, random loss, front/late bursts, beyond-repair loss, reordering,
  bandwidth saturation, asymmetric RTT, path outage, and recovery cases. Include
  sustained CPU pressure and rates that exceed decoder capacity to verify bounded
  backlog. Retain the existing recovery and publication-deadline regressions.
- [ ] Qualify selected designs on physical hosts with a documented clock-error
  bound. Include packet-rate and end-to-end costs; simulated arrival timestamps
  and isolated encode/decode timings cannot establish sustained deadline success.

Gate: keep experiments opt-in until correctness, compatibility, and resource
bounds hold and repeatable performance evidence supports a default change.
Record unsuccessful experiments and their limiting factors as well as wins.

## External references and interpretation

- [Early systematic shard delivery](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/src/multichannel_audio.rs#L772-L842).
- [Deadline and recovery policies](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/src/schedule.rs#L631-L744)
  and [repair-effectiveness counters](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/src/telemetry.rs#L18-L47).
- [PCM/block geometry analysis](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/docs/pcm-low-latency-transport.md).
- [Audio benchmark caveats](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/examples/audio_recovery_baseline.rs#L257-L265):
  its per-epoch execution model does not include sustained decoder backlog.
  Its [sustained video socket test](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/tests/video_loss_matrix.rs#L525-L665)
  establishes exact recovery, without measuring each frame's 33 ms FEC deadline.
- [Bidirectional nanorq tests](https://github.com/wavey-ai/raptor-fec/blob/b9c570df53db568fb148880d5626f59c631abb19/crates/raptorq-datagram-fec/tests/nanorq_interop.rs#L322-L411)
  provide a codec comparison point; they do not establish qlinq wire compatibility.
