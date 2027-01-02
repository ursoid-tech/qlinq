# qlinq wire protocol

This document describes qlinq's native peer protocol (`qlinq-2`). All fixed
multibyte integers are unsigned and encoded in network byte order. Invalid
datagrams are discarded; malformed or unexpected control and reliable stream
data closes the connection with a protocol error.

## ALPN and handshake

Both clients and servers negotiate the strict TLS ALPN token `qlinq-2`.
Servers reject handshakes that omit or mismatch `qlinq-2` with TLS alert
`no_application_protocol`. Clients verify that the server negotiated `qlinq-2`
before sending or accepting any application data and close with a protocol
error otherwise.

## Variable-length integers

Variable-length integers (`varint`) use standard RFC 9000 canonical minimal
encoding (`0 .. 2^62 - 1`):

| Value range | Prefix | Size | Encoding |
| --- | --- | ---: | --- |
| `0 .. 63` | `00` | 1 byte | 6-bit value |
| `64 .. 16,383` | `01` | 2 bytes | 14-bit value |
| `16,384 .. 2^30 - 1` | `10` | 4 bytes | 30-bit value |
| `2^30 .. 2^62 - 1` | `11` | 8 bytes | 62-bit value |

Decoders reject non-minimal encodings. Object IDs and group IDs on the wire
are capped at `2^62 - 1` (`QLINQ_WIRE_MAX_VARINT`).

## Control stream framing

The bidirectional control stream carries length-prefixed frames without a
per-frame magic or version prefix:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Frame type |
| 1 | 1–4 | Canonical varint payload length (`< 2^30`) |
| next | variable | Frame payload |

The receiver buffers incomplete frames and rejects unknown frame types or
payloads above the configured limit.

| Type | Name | Payload |
| ---: | --- | --- |
| 1 | Subscribe | Track descriptor |
| 2 | Unsubscribe | Track descriptor |
| 4 | Authentication request | Token bytes, at most 65,535 |
| 5 | Authentication response | One status byte: `0` or `1` |
| 6 | Keyframe request | Track descriptor |
| 8 | NACK | NACK descriptor |
| 9 | HELLO | Extensible role and varint TLV parameter list |
| 10 | Flexicast bind | `varint sub_id`, `u64 flow_id`, `varint key_epoch`, `varint ack_path_id` |
| 11 | Track completion | `varint sub_id`, `varint group_id`, `varint final_object_id` |
| 12 | Recovery checkpoint | `varint sub_id`, `u8 flags`, `varint group_id`, `varint first_object_id`, `varint final_object_id` |
| 13 | Recovery checkpoint ACK | `varint sub_id`, `varint group_id`, `varint final_object_id` |
| 14 | Object retire | `varint sub_id`, `varint group_id`, `varint object_id` |
| 15 | Object retire ACK | `varint sub_id`, `varint group_id`, `varint object_id` |
| 16 | Block frontier | `varint sub_id`, `varint group_id`, `varint object_id`, `u16 final_k_and_flags`, `u64 send_time_ns`, `u48 remaining_budget_us` |
| 18 | Subscribe reject | `varint sub_id`, `u8 reason` (`0` unauthorized, `1` revoked) |
| 0, 3, 7, 17, 19–255 | Reserved | Rejected by `qlinq-2` |

After a Flexicast withdrawal, a publisher can re-offer the same flow ID with
a newer ANNOUNCE and a higher BIND `key_epoch`. If the withdrawal reaches the
receiver before the original BIND, the receiver treats the next BIND for that
ID as the cancelled one. A publisher that never sent the original BIND can
use a fresh flow ID for its replacement.

### HELLO

`HELLO` is the first frame on the bidirectional control stream in each
direction. Application control frames and the public connected event are gated
until both peers have exchanged valid `HELLO` frames.

The `HELLO` payload contains a 1-byte role (`0` client, `1` server), a
`varint param_count` (at most 64), and `param_count` `(varint key, varint
value)` pairs sorted in strictly ascending key order. Even keys are required
(unknown even keys are a protocol error); odd keys are optional (unknown odd
keys are ignored).

| Key | Requirement | Field |
| ---: | --- | --- |
| `0x01` | Optional | Optional feature bitmask (`0x01` Flexicast, `0x02` multipath, `0x04` authentication) |
| `0x02` | Required | Maximum paths (`1 .. 65,535`) |
| `0x04` | Required | Maximum reliable-object bytes (`1 .. 2^32 - 1`) |
| `0x06` | Required | Maximum FEC-object bytes (`1 .. 2^32 - 1`) |
| `0x08` | Required | Maximum subscriptions per direction (`1 .. 65,535`) |
| `0x0a` | Required | Maximum UDP datagram payload bytes (`1 .. 65,535`) |

Reliable objects, datagrams, Reed–Solomon FEC, rateless FEC, rolling recovery
checkpoints, degree-of-freedom rateless repair, object retirement, block
frontiers, trimmed Reed–Solomon parity, unified compact FEC headers, and
Flexicast ACK path IDs are all baseline in `qlinq-2` and do not need feature
bits. Duplicate `HELLO` frames, out-of-order or duplicate keys, a peer with
the wrong role, missing required keys, or any application frame before `HELLO`
are protocol errors. Each connection uses the lower local/peer object,
subscription, and UDP-payload limits.

### Subscription IDs and control payloads

Each direction assigns monotonic, never-reused subscription IDs (`sub_id`) in
`1 .. 2^30 - 1`. When a subscription is removed, the endpoint records its
`sub_id` in a 64-entry retired ring backed by per-category retired high-water
marks so in-flight control messages or late reliable streams referencing any
closed subscription are ignored cleanly even across heavy subscription churn,
while unsolicited IDs remain protocol errors. Because IDs are never reused, no
alias-fence handshake is needed.

A **track descriptor** encodes `varint sub_id`, `u8 track_type`, `u8 flags`,
`u8 name_len` (`0 .. 63`), and `name_len` name bytes. `SUBSCRIBE` and
`UNSUBSCRIBE` require `sub_id != 0`; `KEYFRAME_REQUEST` (type 6) permits
`sub_id = 0` when the sender has no local subscription for the track. Valid
`track_type` values are `0` (video), `1` (audio), `2` (input), `3` (text), `4`
(data), and `6` (telemetry); `5` and values above `6` are invalid. Track
`flags` bits are `0x01` (reliable), `0x02` (FEC enabled), and `0x04` (FEC
rateless); upper bits must be zero.

A **NACK descriptor** encodes `varint sub_id`, `u8 flags`, `varint group_id`,
`varint object_id`, and `varint count` (at most 1,024). Flag `0x01` requests
a whole object; flag `0x02` selects rateless degree-of-freedom repair (valid
only on rateless tracks). In indexed mode, `count` is followed by `count`
16-bit big-endian missing ESIs (a whole-object request has `count = 0`). In
rateless mode there is no ESI list; `count` gives additional degrees of
freedom (or `0` for a whole-object request).

The source emits fresh monotonic RaptorQ ESIs and commits only those admitted
to its bounded datagram queue. Once the 1,024-symbol ESI namespace is
exhausted, it cycles retained systematic symbols so recovery remains possible
without unbounded sender state. Per-peer and source-wide token buckets bound
repair request load.

Rateless publishers emit **recovery checkpoints** (`flags` bit `0x01` marks a
baseline window) describing windows of up to 32 internal FEC objects.
Receivers track missing objects by group and return a cumulative **recovery
checkpoint ACK** when a window is resolved.

The **block frontier** carries `varint sub_id`, `varint group_id`,
`varint object_id`, a 16-bit word whose low 15 bits carry `final_k`
(`1 .. 1,024`) and whose high bit (`0x8000`) marks `group_end`, followed by an
8-byte `send_time_ns` and 6-byte `remaining_budget_us`. A frontier can close
an open block even when the last source symbol is lost or arrived before the
sender knew the final count.

`transport_finish_track` flushes grouped data and sends a **track completion**
marker. For rateless tracks it acts as the final checkpoint and uses the same
ACK. The source protects cached objects from eviction until every subscribed
peer has acknowledged them; a full protected cache applies publication
backpressure. Its [slot count](../src/common/transport_fec_state.c) depends on
the configured byte budget and maximum object size, bounded by the recovery
history.

## Unidirectional reliable track streams

Reliable objects travel on unidirectional QUIC streams rather than the control
frame envelope. Each reliable stream begins with a one-time stream preface:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Stream type (`0x01` = reliable track stream) |
| 1 | 1–4 | Canonical `varint sub_id` (`1 .. 2^30 - 1`) |

Unknown stream types or `sub_id = 0` are protocol errors. If `sub_id` matches
an entry in the retired ring, the receiver discards the stream cleanly; an
unsolicited unknown `sub_id` is a protocol error.

Following the preface, the stream carries back-to-back reliable object
records:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Flags (`0x01` = keyframe; upper bits must be zero) |
| 1 | 1 | Priority (`0 .. 255`) |
| 2 | 1–8 | `varint group_id` |
| next | 1–8 | `varint object_id` |
| next | 1–4 | `varint payload_len` (`<= negotiated max_reliable_object_size`) |
| next | variable | Object payload bytes |

The reliable-object implementation ceiling is approximately 1 MiB and may be
configured lower.

## Datagram envelope

Datagrams start with a 1-byte datagram type (no magic or version prefix).
Type `1` carries FEC symbols using one unified compact header on both unicast
and shared Flexicast flows. Type `2` carries telemetry. Unknown types are
discarded.

### Unified FEC header (type 1)

The FEC header occupies **21 to 53 bytes**. Each datagram carries absolute
IDs, full 8-bit priority and path ID, and fixed-offset timing fields so the
sender can restamp timestamps and remaining lifetime in place without shifting
subsequent bytes. The design draws on the compact source identifiers in the
[MoQ FEC Core draft, section 5.6](https://datatracker.ietf.org/doc/html/draft-ramadan-moq-fec-core-01#section-5.6)
and the [MMT for MoQ draft, section 7.2](https://datatracker.ietf.org/doc/html/draft-ramadan-moq-mmt-02#section-7.2).

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Datagram type (`1`) |
| 1 | 1 | Flags: keyframe `0x01`, end of block `0x02`, open block `0x04`, symbol-framed `0x08`, parity `0x10`, group ID present `0x20`, time mode `0xc0` |
| 2 | 1 | Priority (`0 .. 255`) |
| 3 | 1 | Path ID (`0 .. 255`) |
| 4 | 8 | Send timestamp in nanoseconds |
| 12 | 4 | Elapsed time since admission and optional short budget |
| 16 | 0 or 6 | Long budget, only in time mode `0xc0` |
| next | 1–4 | `varint sub_id` (`0` for shared Flexicast flow, `1 .. 2^30 - 1` for unicast) |
| next | 1–8 | `varint object_id` |
| next | 0 or 1–8 | `varint group_id`, omitted exactly when zero |
| next | 3 | 24-bit symbol geometry word |
| next | 0, 6 or 8 | Extended geometry |
| next | variable | One symbol payload |

On shared Flexicast flows, the source sets `sub_id = 0`; each receiver
resolves its local `sub_id` from the outer QUIC Flexicast `flow_id` binding
established by `QLINQ_WIRE_FLEXICAST_BIND` without rewriting decrypted bytes.
Unicast datagrams with `sub_id = 0` are discarded.

| Time mode | Bytes 12–15 | Remaining lifetime |
| --- | --- | --- |
| `0x00` | Scaled 32-bit elapsed field | Track default |
| `0x40` | 2-byte elapsed µs followed by 2-byte remaining µs | `1 .. 65,534` µs, or `0xffff` for expired |
| `0x80` | Scaled 32-bit elapsed field | Explicitly unlimited (`0xFFFFFFFFFFFE`) |
| `0xc0` | Scaled 32-bit elapsed field | 6-byte big-endian µs at offset 16 (`1 .. 0xFFFFFFFFFFFD`, or `0xFFFFFFFFFFFF` for expired) |

The scaled 32-bit elapsed field uses its low 30 bits for magnitude and high 2
bits for scale: `00` microseconds, `01` milliseconds, `10` units of 100 ms;
receivers reject the reserved scale `11`. A short finite budget (`0x40`, values `1 .. 65,534`) requires
`elapsed_us + remaining_us < 65,535`; the expired sentinel (`0xffff`) allows
any `elapsed_us <= 65,535`. The sender preserves the selected time mode when
restamping deadlines in place.

In the 24-bit geometry word, bits 23–13 hold `symbol_size` (`1 .. 2,047`),
bits 12–2 hold an 11-bit value, and bit 0 selects extended geometry. Bit 1
carries `prev_block_k` (`0` or `1`) in the basic form and must be zero in the
extended form. All counts are limited to 1,024. Unframed symbols always have
`prev_block_k = 0`.

- **Basic open row.** The first row of an open block has `symbol_index = 0`
  and `data_symbols = total_symbols = 0`. The 11-bit value holds its
  transmitted row length (`wire_payload_size`).
- **Basic closed block.** The block has `data_symbols = 1`, `total_symbols <=
  32`, and `original_size = symbol_size` (`wire_payload_size = symbol_size` for
  symbol-framed blocks, or `0` for unframed blocks). The 11-bit value holds
  `((total_symbols - 1) << 5) | symbol_index` (top bit zero).
- **Extended geometry.** Used only when neither basic form fits (including
  `prev_block_k > 1`). The 11-bit value holds `wire_payload_size` (`0` for
  unframed symbols). A 4-byte word follows with two reserved zero bits, then
  10 bits each for `data_symbols - 1`, `total_symbols - 1`, and
  `symbol_index` (open rows encode both counts as zero). Symbol-framed rows
  append 2-byte `prev_block_k` (and derive `original_size = data_symbols *
  symbol_size`); unframed symbols append 4-byte `original_size`.

For closed symbol-framed blocks, the parity flag (`0x10`) is set iff
`symbol_index >= data_symbols`, and the end-of-block flag (`0x02`) is set iff
`symbol_index + 1 == data_symbols` (including retransmissions). Receivers
reject non-minimal varints, redundant extended geometry, and inconsistent
lengths or flags.

#### Audio examples

With `sub_id < 64`, `group_id = 0`, `object_id < 64`, and `prev_block_k <= 1`,
the following source datagrams use a **21-byte** header (excluding separate
control frames, parity, telemetry, and QUIC/UDP/IP overhead):

| Source | Total datagram |
| --- | ---: |
| 80-byte unframed AUDIO object with a 40 ms budget | 101 bytes |
| 120-byte voice packet plus 9-byte first open DATA row header, 40 ms budget | 150 bytes |

For `group_id = 0`, the header grows to 22 bytes at `object_id = 64` and 24
bytes at `object_id = 16,384`. A long budget adds 6 bytes; a non-zero
`group_id` adds its encoded varint length.

### FEC payload rules

Let `K` be data symbols, `S` symbol size, `N` original object size, and `i`
symbol index. Unframed symbols use `wire_payload_size = 0` and require
`(K - 1) * S < N <= K * S`. A source symbol (`i < K`) carries exactly
`min(S, N - i * S)` bytes; a repair symbol carries exactly `S` bytes.
Receivers restore omitted source tails as zeros before FEC decoding, including
when reusing assembly buffers. Padded source tails, truncated payloads, extra
bytes, and empty source symbols are invalid. The same rule applies to retained
systematic retransmissions. Encoder geometry, repair equations, and
source-cache strides use the full symbol size.

A symbol-framed source row carries exactly `wire_payload_size` bytes, from 9
through `S`. While the block is open, both symbol counts are zero and the
sender sets the open-block flag (`0x04`). A closing source row sets
end-of-block (`0x02`) at index `K - 1`. Each source row protects its own
content length so recovered rows can be unpacked after a loss.

For symbol-framed Reed–Solomon blocks, a sender can trim each parity row to
the longest framed source row in the block, including that row's protected
header. Every source row is zero beyond that width, so every RS parity row has
the same zero tail. A shortened row sets the parity flag (`0x10`) and puts the
transmitted width in `wire_payload_size`; the receiver zero-fills the tail to
`S` before decoding. Full-width rows remain valid. Rateless parity always uses
the full symbol width.

| Row offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Kind (`1` whole record, `2` fragment start, `3` continuation, `4` end, `5` packed records) and optional sub-block bit `0x10` |
| 1 | 2 | Content length |
| 3 | 6 | Record lifetime from the block origin in microseconds |
| 9 | 8 | Frame ID, only for sub-blocks |
| 17 | 1 | Sub-block index, only for sub-blocks |
| 18 | 1 | Sub-block count, only for sub-blocks |

Content starts at byte 9, or byte 19 for sub-blocks. Each record in a packed
row has a 2-byte length and its own 6-byte lifetime from the block origin
before its data, allowing the receiver to skip stale records within the same
row.

Ordinary QUIC packets retain their actual lengths in mixed-size UDP batches;
required Initial, validation, and PMTU probe padding is preserved. Hosts group
compatible lengths for GSO and handle other lengths as separate datagrams.

### Telemetry datagram (type 2)

The telemetry datagram is exactly **18 bytes**:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | Datagram type (`2`) |
| 1 | 1 | Path ID (`0 .. 255`) |
| 2 | 8 | Send timestamp in nanoseconds |
| 10 | 8 | Receive timestamp in nanoseconds (`0` on echoed pong) |

## Connection close error codes

QUIC `CONNECTION_CLOSE` application error codes are partitioned to align with
MoQ Lite:

- **`0x00`**: Normal close (`NO_ERROR`), available to applications.
- **`0x01 .. 0x3f`**: Reserved for `qlinq-2` protocol errors:
  - `0x02`: Authentication failure (`TRANSPORT_APP_ERROR_AUTHENTICATION`)
  - `0x03`: Malformed or unsupported protocol input (`TRANSPORT_APP_ERROR_PROTOCOL`)
  - `0x04`: Peer-triggered resource-limit violation (`TRANSPORT_APP_ERROR_RESOURCE_LIMIT`)
  - `0x31`: TLS policy violation (`TRANSPORT_APP_ERROR_TLS_POLICY`)
- **`0x40 .. 2^62 - 1`**: Opaque application error codes (`QLINQ_APP_ERROR_MIN` = `0x40`).

## Evolution rules

- Optional new `HELLO` parameters use odd keys so older `qlinq-2` peers skip
  them safely; mandatory parameters use even keys so older peers reject them.
- Breaking wire changes bump the ALPN token (e.g. `qlinq-3`) rather than
  adding per-frame magic or version bytes.
- Add a new frame type for new control messages; older peers reject unknown
  control frame types and discard unknown datagram types.
- Reserved bits must be sent as zero and validated on receipt.
- Never serialize C structs directly. Use the bounded codec in
  `src/common/transport_wire.c` so padding, alignment, and host byte order do
  not affect the wire representation.
