# qlinq wire protocol

This document describes qlinq's private peer protocol. All multibyte integers
are unsigned and encoded in network byte order. The current protocol version is
2. A peer must reject an unsupported stream-frame version. Invalid datagrams
are discarded.

The systematic-delivery revision of version 2 uses a 58-byte FEC header.
Deploy both endpoints together. The required block-frontier capability in
HELLO distinguishes this layout from the earlier 44-byte version 2 layout.

## Stream frame envelope

Control messages and reliable track objects use one common envelope:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | Magic bytes `QL` (`0x51 0x4c`) |
| 2 | 1 | Protocol version (`2`) |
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
| 9 | HELLO | Capability and resource-limit advertisement |
| 10 | Flexicast bind | Alias, 64-bit flow ID, and 32-bit key epoch (16 bytes) |
| 11 | Track completion | Alias, group ID, and final FEC object ID |
| 12 | Recovery checkpoint | Alias, flags, group ID, first and final FEC object IDs |
| 13 | Recovery checkpoint ACK | Alias, group ID, and final FEC object ID |
| 14 | Object retire | Alias, group ID, and retired FEC object ID (17 bytes) |
| 15 | Object retire ACK | Alias, group ID, and retired FEC object ID (17 bytes) |
| 16 | Block frontier | Alias, group ID, object ID, final source-symbol count and group-end flag, followed by an eight-byte send timestamp and six-byte remaining budget (33 bytes) |
| 17–255 | Reserved | Rejected by this version |

`HELLO` is the first frame on the bidirectional control stream in each
direction. Application control frames and the public connected event are gated
until both peers have exchanged valid HELLO frames. Both peers must use
protocol version 2.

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
individual object retirement (`0x200`), block frontiers (`0x400`), and
trimmed Reed–Solomon parity (`0x800`).
Every peer must advertise reliable objects, datagrams, and block frontiers.
Unknown capability bits, duplicate HELLO frames, a peer with the wrong role,
or an application frame before HELLO are protocol errors. Each
connection uses the lower local/peer object, subscription, and UDP-payload
limits.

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

Rateless publishers use 28-byte recovery checkpoints to describe windows of
up to 32 internal FEC objects. Receivers track missing objects by group and
return a 17-byte cumulative checkpoint ACK when a window is resolved.

The block frontier identifies a block by alias (one byte), group ID (eight
bytes), and object ID (eight bytes). The low 15 bits of the following
two-byte field carry the final source-symbol count, from 1 through 1,024.
The high bit marks the end of the group. The final 14 bytes convey the send
time in nanoseconds and the remaining lifetime in microseconds. A frontier can close a block even
when the last source symbol is lost or arrived before the sender knew the
final count.

`transport_finish_track` flushes grouped data and sends a 17-byte track
completion marker. For checkpoint-capable peers it is the final checkpoint and
uses the same ACK. The source protects cached objects from eviction until every
subscribed capable peer has acknowledged them; a full 256-object protected
cache applies publication backpressure instead of discarding repair state.

Reliable-object metadata contains an alias, keyframe flag, priority, one
reserved zero byte, 64-bit group ID, and 64-bit object ID. Each unidirectional
reliable track stream is bound to the alias in its first
object frame. A later frame with a different alias is a protocol error.

## Datagram envelope

Datagrams start with the same magic and version followed by a datagram type.
Type 1 is an FEC symbol and type 2 is telemetry.

The FEC header occupies 58 bytes.

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | Magic bytes `QL` |
| 2 | 1 | Protocol version |
| 3 | 1 | Datagram type (`1`) |
| 4 | 1 | Track alias |
| 5 | 1 | Flags: keyframe `0x01`, end of block `0x02`, open block `0x04`, symbol-framed `0x08`, parity `0x10` |
| 6 | 1 | Priority |
| 7 | 1 | Path ID |
| 8 | 8 | Group ID |
| 16 | 8 | Object ID |
| 24 | 2 | Symbol index |
| 26 | 2 | Total symbols |
| 28 | 2 | Data symbols |
| 30 | 2 | Symbol size |
| 32 | 4 | Original object size |
| 36 | 8 | Send timestamp in nanoseconds |
| 44 | 2 | Wire payload size |
| 46 | 2 | Source-symbol count of the previous block (zero if absent) |
| 48 | 6 | Remaining lifetime in microseconds |
| 54 | 4 | Elapsed time since admission on the sender clock |
| 58 | variable | One symbol payload |

The 48-bit budget is a relative duration. Zero selects the track default,
`0xFFFFFFFFFFFE` explicitly disables expiry, and `0xFFFFFFFFFFFF` means
expired. The elapsed field uses its low 30 bits for the magnitude. High bits
`00` select microseconds, `01` milliseconds, and `10` units of 100 ms.
Receivers reject the reserved scale `11`.

Let `K` be data symbols, `S` symbol size, `N` original object size, and `i`
symbol index. Unframed symbols use a zero wire payload size field and require
`(K - 1) * S < N <= K * S`. A source
symbol (`i < K`) carries exactly `min(S, N - i * S)` bytes; a repair symbol
carries exactly `S` bytes. Receivers restore omitted source tails as zeros
before FEC decoding, including when reusing assembly buffers. Padded source
tails, truncated payloads, extra bytes and empty source symbols are invalid.
The same rule applies to retained systematic retransmissions. Encoder geometry,
repair equations and source-cache strides use the full symbol size.

A symbol-framed source row carries exactly the number of bytes in its wire
payload size field, from 9 through `S`. While the block is open, both symbol
counts are zero and the sender sets the open-block flag. A closing source row
may set end-of-block at index `K - 1`. Each source row protects its own
content length so recovered rows can be unpacked after a loss.

For symbol-framed Reed–Solomon blocks, a sender can trim each parity row to
the longest framed source row in the block, including that row's protected
header. Every source row is zero beyond that width, so every RS parity row
has the same zero tail. A shortened row sets the parity flag (`0x10`) and
puts the transmitted width in the existing wire payload size field. The
receiver zero-fills the tail to `S` before decoding. Trimming requires the
receiver's `0x800` capability. On a shared Flexicast flow every participating
receiver must support it. Full-width rows remain valid. Rateless parity
always uses the full symbol width.

| Row offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Kind (1 whole record, 2 fragment start, 3 continuation, 4 end, 5 packed records) and optional sub-block bit `0x10` |
| 1 | 2 | Content length |
| 3 | 6 | Record lifetime from the block origin in microseconds |
| 9 | 8 | Frame ID, only for sub-blocks |
| 17 | 1 | Sub-block index, only for sub-blocks |
| 18 | 1 | Sub-block count, only for sub-blocks |

Content starts at byte 9, or byte 19 for sub-blocks. Each record in a
packed row has a two-byte length and its own six-byte lifetime from the block
origin before its data. This lets the receiver skip a stale record and play
the next record in the same row.

Ordinary QUIC packets retain their actual lengths in mixed-size UDP batches;
required Initial, validation and PMTU probe padding is preserved. Hosts group
compatible lengths for GSO and handle other lengths as separate datagrams.

The telemetry datagram is exactly 24 bytes: the four-byte envelope, path ID,
three reserved zero bytes, an eight-byte send timestamp, and an eight-byte
receive timestamp.

Connection closes use stable application error codes: `0x100` for malformed or
unsupported protocol input, `0x101` for authentication failures, and `0x102`
for peer-triggered resource-limit violations.

## Evolution rules

- A coordinated layout change under the same version requires an unambiguous
  HELLO capability check before application data flows.
- Add a new type for compatible new messages; older peers will reject
  unknown stream types and discard unknown datagram types.
- Reserved fields must be sent as zero and validated on receipt.
- Never serialize C structs directly. Use the bounded codec in
  `src/common/transport_wire.c` so padding, alignment, and host byte order do
  not affect the wire representation.
