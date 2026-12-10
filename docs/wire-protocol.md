# qlinq wire protocol

This document describes qlinq's private peer protocol. All multibyte integers
are unsigned and encoded in network byte order. The current protocol version is
4. A peer must reject an unsupported stream-frame version. Invalid datagrams
are discarded.

Version 4 uses a 58-byte FEC datagram header carrying symbol-framing flags,
explicit wire payload length (including shortened Reed-Solomon parity when
negotiated), previous-block `K`, remaining deadline budget in microseconds, and
scaled origin-to-send elapsed time. Earlier versions and the legacy unversioned
format are not supported.

## Stream frame envelope

Control messages and reliable track objects use one common envelope:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | Magic bytes `QL` (`0x51 0x4c`) |
| 2 | 1 | Protocol version (`4`) |
| 3 | 1 | Frame type |
| 4 | 4 | Payload length |
| 8 | variable | Frame payload |

The receiver buffers incomplete frames and rejects unknown frame types or
payloads above the configured limit. The reliable-object implementation ceiling
is approximately 1 MiB and may be configured lower; a track-object payload has
a 20-byte metadata header followed by application data.

| Type | Name | Payload |
| ---: | --- | --- |
| 1 | Subscribe | Track descriptor |
| 2 | Unsubscribe | Track descriptor |
| 3 | Unicast | Application bytes |
| 4 | Authentication request | Token bytes, at most 65,535 |
| 5 | Authentication response | One status byte: `0` or `1` |
| 6 | Keyframe request | Track descriptor |
| 7 | Reliable track object | Object metadata followed by object bytes |
| 8 | NACK | NACK descriptor |
| 9 | HELLO | Capability and resource-limit advertisement (20 bytes) |
| 10 | Flexicast bind | Alias, three reserved zero bytes, 64-bit flow ID, and 32-bit key epoch (16 bytes) |
| 11 | Track completion | Alias, group ID, and final FEC object ID (17 bytes) |
| 12 | Recovery checkpoint | Alias, flags, two reserved zero bytes, group ID, first and final FEC object IDs (28 bytes) |
| 13 | Recovery checkpoint ACK | Alias, group ID, and final FEC object ID (17 bytes) |
| 14 | Object retire | Alias, group ID, and retired FEC object ID (17 bytes) |
| 15 | Object retire ACK | Alias, group ID, and retired FEC object ID (17 bytes) |
| 16 | Block frontier | Alias, group ID, object ID, 16-bit final `K` / group-end flag, send timestamp, and 48-bit remaining budget (33 bytes) |
| 17–255 | Reserved | Rejected by this version |

`HELLO` is the first frame on the bidirectional control stream in each
direction. Application control frames and the public connected event are gated
until both peers have exchanged valid HELLO frames. Both peers must use
protocol version 4.

The HELLO payload is 20 bytes:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Role: client `0`, server `1` |
| 1 | 1 | Reserved zero byte |
| 2 | 2 | Maximum paths |
| 4 | 4 | Capability flags |
| 8 | 4 | Maximum reliable-object bytes |
| 12 | 4 | Maximum FEC-object bytes |
| 16 | 2 | Maximum subscriptions |
| 18 | 2 | Maximum UDP payload bytes |

Defined capabilities are reliable objects (`0x01`), datagrams (`0x02`),
Reed-Solomon FEC (`0x04`), rateless FEC (`0x08`), multipath (`0x10`),
application authentication (`0x20`), Flexicast datagrams (`0x40`), rolling
recovery checkpoints (`0x80`), degree-of-freedom rateless repair (`0x100`),
individual object retirement (`0x200`), open-block frontier notifications
(`0x400`), and shortened/trimmed parity symbols (`0x800`). Unknown capability
bits, duplicate HELLO frames, a peer with the wrong role, or an application
frame before HELLO are protocol errors. Each connection uses the lower
local/peer object, subscription, and UDP-payload limits.

A track descriptor contains alias, track type, flags, one-byte name length,
and up to 63 name bytes. A NACK descriptor contains alias, a flags byte,
64-bit group ID, 64-bit object ID, and a 16-bit count. The count is limited to
1,024. Flag `0x01` requests a whole object. Flag `0x02` selects rateless repair
and is valid only when the peer advertised `0x100` and the track uses rateless
FEC.

In indexed mode, the count is followed by that many 16-bit missing ESIs. A
whole-object request has a zero count. In rateless mode, the 20-byte descriptor
has no ESI list: the count is the number of additional degrees of freedom. A
rateless whole-object request has a zero count because the source derives the
initial deficit from the cached object's source-symbol count. Peers without
the rateless-repair capability continue using indexed NACKs.

The source emits fresh monotonic RaptorQ ESIs and commits only those admitted
to its bounded datagram queue. Once the 1,024-symbol ESI namespace is
exhausted, it cycles retained systematic symbols so recovery remains possible
without unbounded sender state. Per-peer and source-wide token buckets bound
repair request load.

Checkpoint-capable publishers send a reliable 28-byte recovery checkpoint
covering windows of up to 128 internal FEC objects (flag `0x01` marks a
late-join baseline checkpoint). The receiver retains at most eight outstanding
windows and requests absent objects on bounded timers. Once every object in a
window is resolved, it returns a reliable 17-byte cumulative checkpoint ACK.

`Object retire` (`14`) and `Object retire ACK` (`15`) carry a 17-byte payload
(alias, 64-bit group ID, 64-bit object ID) marking a single expired or
unrecoverable FEC object as terminal independently of delivered objects.

`Block frontier` (`16`) is a 33-byte control frame sent when an open-block
source sequence closes without a trailing systematic EOB datagram:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Track alias |
| 1 | 8 | Group ID |
| 9 | 8 | Object ID |
| 17 | 2 | Final `K` (`1..1024`) ORed with `0x8000` when closing the group |
| 19 | 8 | Send timestamp in nanoseconds |
| 27 | 6 | Remaining deadline budget in microseconds |

`transport_finish_track` flushes grouped data and sends a 17-byte track
completion marker (`11`). For checkpoint-capable peers it is the final
checkpoint and uses the same ACK. The source protects cached objects from
eviction until every subscribed capable peer has acknowledged or retired them;
a full 256-object protected cache applies publication backpressure instead of
discarding repair state.

Reliable-object metadata contains an alias, keyframe flag (`0` or `1`),
priority, one reserved zero byte, 64-bit group ID, and 64-bit object ID (20
bytes). Each unidirectional reliable track stream is bound to the alias in its
first object frame. A later frame with a different alias is a protocol error.

## Datagram envelope

Datagrams start with the same magic and version (`4`) followed by a datagram
type. Type 1 is an FEC symbol and type 2 is telemetry.

The FEC header is 58 bytes:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | Magic bytes `QL` |
| 2 | 1 | Protocol version (`4`) |
| 3 | 1 | Datagram type (`1`) |
| 4 | 1 | Track alias |
| 5 | 1 | FEC flags (`0x01` keyframe, `0x02` EOB, `0x04` open block, `0x08` symbol-framed, `0x10` parity) |
| 6 | 1 | Priority |
| 7 | 1 | Path ID |
| 8 | 8 | Group ID |
| 16 | 8 | Object ID |
| 24 | 2 | Symbol index |
| 26 | 2 | Total symbols (`0` while `0x04` open-block is set) |
| 28 | 2 | Data symbols `K` (`0` while `0x04` open-block is set) |
| 30 | 2 | Symbol size `S` |
| 32 | 4 | Original object size `N` |
| 36 | 8 | Send timestamp in nanoseconds |
| 44 | 2 | Wire payload size (`0` when unframed or full-size parity) |
| 46 | 2 | Previous block `K` (`0` if none) |
| 48 | 6 | Remaining deadline budget in microseconds |
| 54 | 4 | Scaled origin-to-send elapsed time |
| 58 | variable | One symbol payload |

### Deadline budget and origin elapsed fields

The 48-bit `remaining_budget_us` field uses four reserved values and range:
- `0x000000000000`: no per-packet finite budget (`NONE`).
- `1 .. 0xFFFFFFFFFFFD`: remaining finite playout budget at `send_time_ns` in microseconds.
- `0xFFFFFFFFFFFE`: explicit unlimited lifetime (`EXPLICIT_NONE`), overriding track default `max_object_age_ms`.
- `0xFFFFFFFFFFFF`: already expired (`EXPIRED`).

The 32-bit `origin_elapsed` field at offset 54 encodes `send_time_ns - origin_time_ns` using a 2-bit scale in bits `31..30` and a 30-bit magnitude:
- `00`: microseconds (`1 us` units).
- `01`: milliseconds (`1 ms` units).
- `10`: deciseconds (`100 ms` units).
- `11`: invalid (rejected on decode).

When packets wait in an egress or socket retry queue, the sender updates
`send_time_ns`, `remaining_budget_us`, and `origin_elapsed` from the immutable
`origin_time_ns` and `expires_at_ns` before transmission.

### Unframed vs. symbol-framed payloads

When `SYMBOL_FRAMED` (`0x08`) is clear, `wire_payload_size` must be `0` and only
flag `0x01` (keyframe) may be set. Valid geometry requires
`(K - 1) * S < N <= K * S`. A source symbol (`i < K`) carries
`min(S, N - i * S)` bytes; a repair symbol carries `S` bytes. Receivers restore
omitted source tails as zeros before FEC decoding.

When `SYMBOL_FRAMED` (`0x08`) is set:
- While `OPEN_BLOCK` (`0x04`) is set on systematic symbols emitted before block
  close, `K` and `total_symbols` are `0`, `PARITY` and `EOB` must be clear, and
  `wire_payload_size` (`9 .. S`) gives the exact transmitted byte count.
- Once closed (`0x04` clear), systematic symbols have `wire_payload_size` in
  `9 .. S` (`EOB` `0x02` is valid only on `i == K - 1`). Parity symbols
  (`i >= K`) carry `S` bytes when `wire_payload_size == 0`, or `wire_payload_size`
  (`9 .. S`) shortened parity bytes when both peers negotiated `0x800`
  (`TRIMMED_PARITY`). Receivers zero-pad shortened systematic and parity rows
  to `S` before erasure decoding.

Each symbol-framed systematic row begins with a 9-byte (or 19-byte sub-block)
inner header:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Kind (`1` whole, `2` frag start, `3` frag cont, `4` frag end, `5` multi-record) ORed with `0x10` when sub-blocked |
| 1 | 2 | Content length |
| 3 | 6 | Record budget delta from block `origin_time_ns` in microseconds |
| 9 | 8 | Sub-block frame ID (present only when `0x10` is set) |
| 17 | 1 | Sub-block index (present only when `0x10` is set) |
| 18 | 1 | Sub-block count (present only when `0x10` is set) |

In `MULTI_RECORD` (`5`) rows, the content consists of one or more coalesced
records, each prefixed by an 8-byte sub-record header: a 16-bit record length
followed by a 48-bit `budget_delta_us` relative to block `origin_time_ns`.

Ordinary QUIC packets retain their actual lengths in mixed-size UDP batches;
required Initial, validation and PMTU probe padding is preserved. Hosts group
compatible lengths for GSO and handle other lengths as separate datagrams.

### Telemetry datagram

The telemetry datagram (`type 2`) is 24 bytes: the four-byte envelope, path ID,
three reserved zero bytes, an eight-byte `send_time_ns`, and an eight-byte
`recv_time_ns`.
- Receiver-to-sender feedback sets `send_time_ns` to the echoed FEC datagram's
  send timestamp and `recv_time_ns` to the receiver's monotonic arrival time.
- Sender-to-receiver RTT echo (pong) sets `send_time_ns` to the receiver's
  `recv_time_ns` and `recv_time_ns` to `0`, allowing the receiver to measure
  true un-delayed wire RTT independently of QUIC ACK delays.

Connection closes use stable application error codes: `0x100` for malformed or
unsupported protocol input, `0x101` for authentication failures, and `0x102`
for peer-triggered resource-limit violations.

## Evolution rules

- Change the version for incompatible layouts or semantics.
- Add a new type for compatible new messages; older peers will reject
  unknown stream types and discard unknown datagram types.
- Reserved fields must be sent as zero and validated on receipt.
- Never serialize C structs directly. Use the bounded codec in
  `src/common/transport_wire.c` so padding, alignment, and host byte order do
  not affect the wire representation.
