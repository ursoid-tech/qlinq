#ifndef QLINQ_TRANSPORT_STREAM_H
#define QLINQ_TRANSPORT_STREAM_H

#include "transport.h"
#include "transport_wire.h"

#include "quicly.h"
#include "quicly/streambuf.h"

#define TRANSPORT_WIRE_MAX_STREAM_PAYLOAD                                      \
  (TRANSPORT_MAX_RELIABLE_OBJECT_SIZE +                                        \
   QLINQ_WIRE_RELIABLE_RECORD_HEADER_MAX_SIZE)

/* Allocation budgets, including retained frame headers and vector capacity.
 * Application data and retryable repair requests leave room for authentication
 * and checkpoints. */
/* Stream frames are additionally bounded by retained bytes and send-vector
 * capacity. The frame count therefore derives from the configured byte budget
 * at admission time rather than imposing a fixed object-size-dependent cap. */
#define TRANSPORT_STREAM_MIN_FRAME_ACCOUNTING_BYTES 64U
#define TRANSPORT_STREAM_MAX_BYTES TRANSPORT_DEFAULT_STREAM_EGRESS_BYTES
#define TRANSPORT_STREAM_ENDPOINT_MAX_BYTES                                    \
  TRANSPORT_DEFAULT_TOTAL_STREAM_EGRESS_BYTES
#define TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS 8192U
#define TRANSPORT_STREAM_CONTROL_BYTE_RESERVE (64U * 1024U)
#define TRANSPORT_STREAM_CONTROL_FRAME_RESERVE 16U
#define TRANSPORT_STREAM_ENDPOINT_CONTROL_BYTE_RESERVE (2U * 1024U * 1024U)
#define TRANSPORT_STREAM_ENDPOINT_CONTROL_VECTOR_RESERVE 256U

typedef enum {
  TRANSPORT_STREAM_ROLE_UNCLASSIFIED = 0,
  TRANSPORT_STREAM_ROLE_CONTROL = 1,
  TRANSPORT_STREAM_ROLE_DATA = 2
} transport_stream_role_t;

typedef struct {
  quicly_streambuf_t streambuf;
  transport_t *owner;
  size_t retained_frame_bytes;
  size_t emit_index, emit_prefix; /* vector index and bytes before it */
  size_t ingress_prefix;          /* consumed bytes awaiting compaction */
  uint64_t control_end;           /* absolute end of last control frame */
  quicly_stream_t *tls_deferred_next;
  bool tls_deferred;
  size_t tls_deferred_extent;
  transport_stream_role_t role;
  quicly_stream_t *control_next;
  bool control_linked;
  void *proto_data;
  bool preface_sent;
  bool preface_received;
  uint64_t sub_id;
  uint64_t work_id;
  moq_track_id_t track_id;
  uint8_t priority;
  bool route_policy_set;
  qlinq_route_policy_t route_policy;
  size_t emitted_bytes;
} transport_stream_ctx_t;

void transport_stream_set_role(quicly_stream_t *stream,
                               transport_stream_role_t role);
bool transport_stream_is_control(const quicly_stream_t *stream);
bool transport_stream_is_data(const quicly_stream_t *stream);

/* yield new datagram admission while control bytes need sending */
bool transport_stream_control_pending(const quicly_stream_t *stream);
bool transport_conn_control_pending(const transport_conn_t *conn);
bool transport_conn_control_can_send(transport_conn_t *conn);

/* frame_len includes the qlinq frame header. Application data and retryable
 * requests preserve the essential-control reserve. This is advisory; writers
 * enforce bounds atomically on the transport owner thread. */
bool transport_stream_can_accept(quicly_stream_t *stream, size_t frame_len,
                                 bool preserve_control_reserve);
/* Preflight one frame per distinct stream, accumulating endpoint budget for
 * an owner-thread broadcast. Does not reserve or allocate actual storage. */
bool transport_stream_can_accept_batch(quicly_stream_t *stream,
                                       size_t frame_len, size_t *bytes,
                                       size_t *vectors);
bool transport_stream_can_accept_new_batch(quicly_conn_t *conn,
                                           size_t frame_len, size_t *bytes,
                                           size_t *vectors);

/* Match exact frames still owned by the reliable stream. QUIC handles their
 * retransmission; application retries can enqueue again after ACK release. */
bool transport_stream_has_retained_frame(quicly_stream_t *stream, uint8_t type,
                                         const void *payload,
                                         size_t payload_len);
void transport_stream_egress_shift(quicly_stream_t *stream, size_t delta);
void transport_stream_egress_emit(quicly_stream_t *stream, size_t off,
                                  void *dst, size_t *len, int *wrote_all);
ptls_iovec_t transport_stream_ingress_get(quicly_stream_t *stream);
int transport_stream_ingress_receive(quicly_stream_t *stream, size_t off,
                                     const void *src, size_t len);
void transport_stream_ingress_shift(quicly_stream_t *stream, size_t delta);
void transport_stream_destroy(quicly_stream_t *stream, quicly_error_t err);

/* protocol-neutral retained stream write enforcing stream/endpoint budgets */
bool transport_stream_write_retained(quicly_stream_t *stream,
                                     bool application_data, const void *part0,
                                     size_t len0, const void *part1,
                                     size_t len1, const void *part2,
                                     size_t len2);
bool transport_stream_write_parts(quicly_stream_t *stream, uint8_t type,
                                  const void *prefix, size_t prefix_len,
                                  const void *payload, size_t payload_len);
bool transport_stream_write_frame(quicly_stream_t *stream, uint8_t type,
                                  const void *payload, size_t payload_len);
bool transport_stream_write_track_frame(quicly_stream_t *stream, uint8_t type,
                                        uint64_t sub_id,
                                        const moq_track_id_t *track_id);
size_t transport_stream_object_frame_size(const quicly_stream_t *stream,
                                          uint64_t sub_id,
                                          const moq_object_t *object);
bool transport_stream_write_object_frame(quicly_stream_t *stream,
                                         uint64_t sub_id,
                                         const moq_object_t *object,
                                         size_t *framing_bytes_out);
bool transport_stream_write_track_end_frame(quicly_stream_t *stream,
                                            uint64_t sub_id, uint64_t group_id,
                                            uint64_t final_object_id);
bool transport_stream_write_track_checkpoint_frame(
    quicly_stream_t *stream, uint64_t sub_id, uint64_t group_id,
    uint64_t first_object_id, uint64_t final_object_id, bool baseline);
bool transport_stream_write_track_checkpoint_ack_frame(
    quicly_stream_t *stream, uint64_t sub_id, uint64_t group_id,
    uint64_t final_object_id);
bool transport_stream_write_block_frontier_frame(
    quicly_stream_t *stream, uint64_t sub_id, uint64_t group_id,
    uint64_t object_id, uint16_t final_k, bool group_end, uint64_t send_time_ns,
    uint64_t remaining_budget_us);

#endif
