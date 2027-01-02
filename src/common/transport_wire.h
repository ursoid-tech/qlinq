#ifndef QLINQ_TRANSPORT_WIRE_H
#define QLINQ_TRANSPORT_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define QLINQ_WIRE_VERSION 2U
#define QLINQ_WIRE_MAX_VARINT ((UINT64_C(1) << 62) - 1U)
#define QLINQ_WIRE_MAX_SUB_ID ((UINT64_C(1) << 30) - 1U)

#define QLINQ_WIRE_FRAME_HEADER_MAX_SIZE 5U
#define QLINQ_WIRE_STREAM_TYPE_RELIABLE 1U
#define QLINQ_WIRE_STREAM_PREFACE_MAX_SIZE 5U
#define QLINQ_WIRE_RELIABLE_RECORD_HEADER_MAX_SIZE 22U
#define QLINQ_WIRE_RELIABLE_FLAG_KEYFRAME 0x01U

#define QLINQ_WIRE_FEC_HEADER_BASE_SIZE 21U
#define QLINQ_WIRE_FEC_HEADER_SIZE 53U
#define QLINQ_WIRE_TELEMETRY_SIZE 18U
#define QLINQ_WIRE_HELLO_MAX_SIZE 64U
#define QLINQ_WIRE_MAX_TRACK_NAME 63U
#define QLINQ_WIRE_TRACK_MAX_SIZE (7U + QLINQ_WIRE_MAX_TRACK_NAME)
#define QLINQ_WIRE_FLEXICAST_BIND_MAX_SIZE 28U
#define QLINQ_WIRE_TRACK_END_MAX_SIZE 20U
#define QLINQ_WIRE_TRACK_CHECKPOINT_MAX_SIZE 29U
#define QLINQ_WIRE_TRACK_CHECKPOINT_ACK_MAX_SIZE 20U
#define QLINQ_WIRE_OBJECT_RETIRE_MAX_SIZE 20U
#define QLINQ_WIRE_BLOCK_FRONTIER_MAX_SIZE 36U
#define QLINQ_WIRE_SUBSCRIBE_REJECT_MAX_SIZE 5U
#define QLINQ_WIRE_NACK_HEADER_MAX_SIZE 23U

#define QLINQ_WIRE_SYMBOL_FRAME_SIZE 9U
#define QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE 19U
#define QLINQ_WIRE_SUBRECORD_HEADER_SIZE 8U
#define QLINQ_WIRE_BUDGET_NONE UINT64_C(0)
#define QLINQ_WIRE_BUDGET_MAX_FINITE UINT64_C(0xFFFFFFFFFFFD)
#define QLINQ_WIRE_BUDGET_EXPLICIT_NONE UINT64_C(0xFFFFFFFFFFFE)
#define QLINQ_WIRE_BUDGET_EXPIRED UINT64_C(0xFFFFFFFFFFFF)

static inline size_t qlinq_wire_varint_size(uint64_t value) {
  if (value < 64U)
    return 1U;
  if (value < 16384U)
    return 2U;
  if (value < (UINT64_C(1) << 30))
    return 4U;
  return 8U;
}

static inline size_t qlinq_wire_frame_header_size(size_t payload_len) {
  return 1U + qlinq_wire_varint_size((uint64_t)payload_len);
}

static inline uint64_t
qlinq_wire_budget_from_deadline(uint64_t ref_ns, uint64_t expires_at_ns,
                                bool explicit_unlimited) {
  if (expires_at_ns == 0)
    return explicit_unlimited ? QLINQ_WIRE_BUDGET_EXPLICIT_NONE
                              : QLINQ_WIRE_BUDGET_NONE;
  if (ref_ns >= expires_at_ns)
    return QLINQ_WIRE_BUDGET_EXPIRED;
  uint64_t rem_us = (expires_at_ns - ref_ns) / UINT64_C(1000);
  if (rem_us == 0)
    return 1U;
  return rem_us > QLINQ_WIRE_BUDGET_MAX_FINITE ? QLINQ_WIRE_BUDGET_MAX_FINITE
                                               : rem_us;
}

#define QLINQ_WIRE_MAX_NACK_SYMBOLS 1024U
#define QLINQ_WIRE_NACK_WHOLE_OBJECT 0x01U
#define QLINQ_WIRE_NACK_RATELESS 0x02U
#define QLINQ_WIRE_CHECKPOINT_BASELINE 0x01U

#define QLINQ_WIRE_FEC_FLAG_KEYFRAME 0x01U
#define QLINQ_WIRE_FEC_FLAG_EOB 0x02U
#define QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK 0x04U
#define QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED 0x08U
#define QLINQ_WIRE_FEC_FLAG_PARITY 0x10U
#define QLINQ_WIRE_FEC_FLAGS_KNOWN                                             \
  (QLINQ_WIRE_FEC_FLAG_KEYFRAME | QLINQ_WIRE_FEC_FLAG_EOB |                    \
   QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK | QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |        \
   QLINQ_WIRE_FEC_FLAG_PARITY)

#define QLINQ_WIRE_SYM_KIND_MASK 0x07U
#define QLINQ_WIRE_SYM_WHOLE 0x01U
#define QLINQ_WIRE_SYM_FRAG_START 0x02U
#define QLINQ_WIRE_SYM_FRAG_CONT 0x03U
#define QLINQ_WIRE_SYM_FRAG_END 0x04U
#define QLINQ_WIRE_SYM_MULTI_RECORD 0x05U
#define QLINQ_WIRE_SYM_FLAG_SUBBLOCK 0x10U

typedef enum {
  QLINQ_WIRE_OK = 0,
  QLINQ_WIRE_NEED_MORE,
  QLINQ_WIRE_INVALID,
  QLINQ_WIRE_UNSUPPORTED_VERSION,
  QLINQ_WIRE_TOO_LARGE
} qlinq_wire_result_t;

typedef enum {
  QLINQ_WIRE_SUBSCRIBE = 1,
  QLINQ_WIRE_UNSUBSCRIBE = 2,
  QLINQ_WIRE_AUTH_REQUEST = 4,
  QLINQ_WIRE_AUTH_RESPONSE = 5,
  QLINQ_WIRE_KEYFRAME_REQUEST = 6,
  QLINQ_WIRE_NACK = 8,
  QLINQ_WIRE_HELLO = 9,
  QLINQ_WIRE_FLEXICAST_BIND = 10,
  QLINQ_WIRE_TRACK_END = 11,
  QLINQ_WIRE_TRACK_CHECKPOINT = 12,
  QLINQ_WIRE_TRACK_CHECKPOINT_ACK = 13,
  QLINQ_WIRE_OBJECT_RETIRE = 14,
  QLINQ_WIRE_OBJECT_RETIRE_ACK = 15,
  QLINQ_WIRE_BLOCK_FRONTIER = 16,
  QLINQ_WIRE_SUBSCRIBE_REJECT = 18
} qlinq_wire_frame_type_t;

#define QLINQ_WIRE_REJECT_UNAUTHORIZED 0U
#define QLINQ_WIRE_REJECT_REVOKED 1U

#define QLINQ_WIRE_ROLE_CLIENT 0U
#define QLINQ_WIRE_ROLE_SERVER 1U

/* hello tlv keys: odd keys are optional, even keys are required */
#define QLINQ_WIRE_HELLO_PARAM_FEATURES 0x01U
#define QLINQ_WIRE_HELLO_PARAM_MAX_PATHS 0x02U
#define QLINQ_WIRE_HELLO_PARAM_MAX_RELIABLE_OBJECT_SIZE 0x04U
#define QLINQ_WIRE_HELLO_PARAM_MAX_FEC_OBJECT_SIZE 0x06U
#define QLINQ_WIRE_HELLO_PARAM_MAX_SUBSCRIPTIONS 0x08U
#define QLINQ_WIRE_HELLO_PARAM_MAX_DATAGRAM_SIZE 0x0aU

/* optional hello feature flags; all other features are baseline in qlinq-2 */
#define QLINQ_WIRE_CAP_FLEXICAST 0x00000001U
#define QLINQ_WIRE_CAP_MULTIPATH 0x00000002U
#define QLINQ_WIRE_CAP_AUTHENTICATION 0x00000004U
#define QLINQ_WIRE_CAP_SUBSCRIBE_REJECT 0x00000008U
#define QLINQ_WIRE_CAP_KNOWN                                                   \
  (QLINQ_WIRE_CAP_FLEXICAST | QLINQ_WIRE_CAP_MULTIPATH |                       \
   QLINQ_WIRE_CAP_AUTHENTICATION | QLINQ_WIRE_CAP_SUBSCRIBE_REJECT)

typedef enum {
  QLINQ_WIRE_DATAGRAM_FEC = 1,
  QLINQ_WIRE_DATAGRAM_TELEMETRY = 2
} qlinq_wire_datagram_type_t;

typedef struct {
  const uint8_t *data;
  size_t remaining;
} qlinq_wire_cursor_t;

typedef struct {
  uint8_t type;
  const uint8_t *payload;
  size_t payload_len;
  size_t consumed;
} qlinq_wire_frame_t;

typedef struct {
  uint64_t sub_id;
  uint8_t track_type;
  uint8_t flags;
  char name[QLINQ_WIRE_MAX_TRACK_NAME + 1U];
} qlinq_wire_track_t;

typedef struct {
  uint64_t sub_id;
  uint8_t flags;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t missing_count;
  const uint8_t *encoded_indices;
} qlinq_wire_nack_t;

typedef struct {
  bool is_keyframe;
  uint8_t priority;
  uint64_t group_id;
  uint64_t object_id;
} qlinq_wire_reliable_record_t;

typedef struct {
  uint64_t sub_id; /* 0 for shared flexicast flow, 1..QLINQ_WIRE_MAX_SUB_ID for
                      unicast */
  bool is_keyframe;
  uint8_t flags;
  uint8_t priority;
  uint8_t path_id;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t symbol_index;
  uint16_t total_symbols;
  uint16_t data_symbols;
  uint16_t symbol_size;
  uint32_t original_size;
  uint64_t send_time_ns;
  uint64_t origin_time_ns;
  uint16_t wire_payload_size;
  uint16_t prev_block_k;
  uint64_t remaining_budget_us;
  bool long_budget; /* reserve 6-byte budget slot for in-place restamping */
} qlinq_wire_fec_header_t;

/* reserve the deadline width for the whole lifetime so queued retries keep a
 * fixed header length */
static inline void qlinq_wire_set_fec_deadline(qlinq_wire_fec_header_t *h,
                                               uint64_t origin_ns,
                                               uint64_t expires_ns,
                                               bool explicit_unlimited,
                                               uint64_t send_ns) {
  h->send_time_ns = send_ns;
  h->origin_time_ns = origin_ns;
  h->remaining_budget_us =
      qlinq_wire_budget_from_deadline(send_ns, expires_ns, explicit_unlimited);
  uint64_t start_ns = origin_ns ? origin_ns : send_ns;
  h->long_budget = expires_ns > start_ns &&
                   expires_ns - start_ns > (UINT16_MAX - 1U) * UINT64_C(1000);
}

typedef struct {
  uint8_t kind;
  bool subblock;
  uint16_t content_len;
  /* budget from block origin_time_ns in us (QLINQ_WIRE_BUDGET_* sentinels) */
  uint64_t budget_delta_us;
  uint64_t frame_id;
  uint8_t subblock_index;
  uint8_t subblock_count;
} qlinq_wire_symbol_frame_t;

static inline size_t qlinq_wire_symbol_frame_header_size(bool subblock) {
  return subblock ? QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE
                  : QLINQ_WIRE_SYMBOL_FRAME_SIZE;
}

qlinq_wire_result_t
qlinq_wire_encode_symbol_frame(uint8_t *dst, size_t capacity,
                               const qlinq_wire_symbol_frame_t *frame,
                               size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_symbol_frame(const uint8_t *src, size_t len,
                               qlinq_wire_symbol_frame_t *frame,
                               const uint8_t **content, size_t *header_len);

/* wire payload bytes for a symbol, or 0 for invalid geometry */
size_t qlinq_wire_fec_payload_size(const qlinq_wire_fec_header_t *header);
/* returns the encoded width of the unified fec header, or 0 for invalid */
size_t qlinq_wire_fec_header_size(const qlinq_wire_fec_header_t *header);

typedef struct {
  uint8_t path_id;
  uint64_t send_time_ns;
  uint64_t recv_time_ns;
} qlinq_wire_telemetry_t;

typedef struct {
  uint8_t role;
  uint16_t max_paths;
  uint32_t capabilities;
  uint32_t max_reliable_object_size;
  uint32_t max_fec_object_size;
  uint16_t max_subscriptions;
  uint16_t max_datagram_size;
} qlinq_wire_hello_t;

typedef struct {
  uint64_t sub_id;
  uint64_t flow_id;
  uint32_t key_epoch;
  uint32_t ack_path_id;
} qlinq_wire_flexicast_bind_t;

typedef struct {
  uint64_t sub_id;
  uint64_t group_id;
  uint64_t final_object_id;
} qlinq_wire_track_end_t;

typedef struct {
  uint64_t sub_id;
  uint8_t flags;
  uint64_t group_id;
  uint64_t first_object_id;
  uint64_t final_object_id;
} qlinq_wire_track_checkpoint_t;

typedef struct {
  uint64_t sub_id;
  uint64_t group_id;
  uint64_t final_object_id;
} qlinq_wire_track_checkpoint_ack_t;

typedef struct {
  uint64_t sub_id;
  uint64_t group_id;
  uint64_t object_id;
} qlinq_wire_object_retire_t;

#define QLINQ_WIRE_FRONTIER_GROUP_END 0x8000U

typedef struct {
  uint64_t sub_id;
  uint8_t reason;
} qlinq_wire_subscribe_reject_t;

typedef struct {
  uint64_t sub_id;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t final_k;
  bool group_end;
  uint64_t send_time_ns;
  uint64_t remaining_budget_us;
} qlinq_wire_block_frontier_t;

/* borrow the next length-prefixed DATA record, including empty records */
bool qlinq_wire_next_record(qlinq_wire_cursor_t *cursor, const uint8_t **data,
                            size_t *size);
void qlinq_wire_write_subrecord_header(uint8_t *dst, uint16_t record_len,
                                       uint64_t budget_delta_us);
bool qlinq_wire_next_subrecord(qlinq_wire_cursor_t *cursor,
                               const uint8_t **data, size_t *size,
                               uint64_t *budget_delta_us);

bool qlinq_wire_frame_type_is_known(uint8_t type);

qlinq_wire_result_t
qlinq_wire_encode_frame_header(uint8_t *dst, size_t capacity, uint8_t type,
                               size_t payload_len, size_t max_payload_len,
                               size_t *written);
qlinq_wire_result_t qlinq_wire_encode_frame(uint8_t *dst, size_t capacity,
                                            uint8_t type, const void *payload,
                                            size_t payload_len,
                                            size_t max_payload_len,
                                            size_t *written);
qlinq_wire_result_t qlinq_wire_decode_frame(const uint8_t *src, size_t len,
                                            size_t max_payload_len,
                                            qlinq_wire_frame_t *frame);

/* unidirectional reliable track stream preface and record codecs */
qlinq_wire_result_t qlinq_wire_encode_stream_preface(uint8_t *dst,
                                                     size_t capacity,
                                                     uint8_t stream_type,
                                                     uint64_t sub_id,
                                                     size_t *written);
qlinq_wire_result_t qlinq_wire_decode_stream_preface(const uint8_t *src,
                                                     size_t len,
                                                     uint8_t *stream_type,
                                                     uint64_t *sub_id,
                                                     size_t *consumed);
size_t qlinq_wire_reliable_record_header_size(
    const qlinq_wire_reliable_record_t *record, size_t payload_len);
qlinq_wire_result_t qlinq_wire_encode_reliable_record_header(
    uint8_t *dst, size_t capacity, const qlinq_wire_reliable_record_t *record,
    size_t payload_len, size_t max_payload_len, size_t *written);
qlinq_wire_result_t qlinq_wire_decode_reliable_record(
    const uint8_t *src, size_t len, size_t max_payload_len,
    qlinq_wire_reliable_record_t *record, const uint8_t **payload,
    size_t *payload_len, size_t *consumed);

qlinq_wire_result_t qlinq_wire_encode_track(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_track_t *track,
                                            size_t *written);
qlinq_wire_result_t qlinq_wire_decode_track(const uint8_t *src, size_t len,
                                            qlinq_wire_track_t *track);

qlinq_wire_result_t
qlinq_wire_encode_nack(uint8_t *dst, size_t capacity, uint64_t sub_id,
                       uint8_t flags, uint64_t group_id, uint64_t object_id,
                       const uint16_t *missing, uint16_t missing_count,
                       size_t *written);
qlinq_wire_result_t qlinq_wire_decode_nack(const uint8_t *src, size_t len,
                                           qlinq_wire_nack_t *nack);
bool qlinq_wire_nack_index(const qlinq_wire_nack_t *nack, size_t index,
                           uint16_t *symbol_index);

qlinq_wire_result_t
qlinq_wire_encode_fec_header(uint8_t *dst, size_t capacity,
                             const qlinq_wire_fec_header_t *header);
/* apply the same EOB, parity and length defaults when estimating a row */
qlinq_wire_fec_header_t
qlinq_wire_fec_symbol_header(qlinq_wire_fec_header_t header);
/* write one symbol and return the full datagram length, or zero on error */
size_t qlinq_wire_write_fec_symbol_ex(uint8_t *dst, size_t capacity,
                                      qlinq_wire_fec_header_t header,
                                      const uint8_t *symbol, size_t *width);
static inline size_t qlinq_wire_write_fec_symbol(uint8_t *dst, size_t capacity,
                                                 qlinq_wire_fec_header_t header,
                                                 const uint8_t *symbol) {
  return qlinq_wire_write_fec_symbol_ex(dst, capacity, header, symbol, NULL);
}
qlinq_wire_result_t
qlinq_wire_decode_fec_header(const uint8_t *src, size_t len,
                             qlinq_wire_fec_header_t *header);

qlinq_wire_result_t qlinq_wire_decode_datagram_type(const uint8_t *src,
                                                    size_t len, uint8_t *type);
qlinq_wire_result_t qlinq_wire_stamp_fec_deadline(uint8_t *packet, size_t len,
                                                  uint64_t origin_time_ns,
                                                  uint64_t expires_at_ns,
                                                  bool explicit_unlimited,
                                                  uint64_t send_time_ns);

qlinq_wire_result_t
qlinq_wire_encode_telemetry(uint8_t *dst, size_t capacity,
                            const qlinq_wire_telemetry_t *telemetry);
qlinq_wire_result_t
qlinq_wire_decode_telemetry(const uint8_t *src, size_t len,
                            qlinq_wire_telemetry_t *telemetry);

qlinq_wire_result_t qlinq_wire_encode_hello(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_hello_t *hello,
                                            size_t *written);
qlinq_wire_result_t qlinq_wire_decode_hello(const uint8_t *src, size_t len,
                                            qlinq_wire_hello_t *hello);

qlinq_wire_result_t
qlinq_wire_encode_flexicast_bind(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_flexicast_bind_t *bind,
                                 size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_flexicast_bind(const uint8_t *src, size_t len,
                                 qlinq_wire_flexicast_bind_t *bind);
qlinq_wire_result_t
qlinq_wire_encode_track_end(uint8_t *dst, size_t capacity,
                            const qlinq_wire_track_end_t *end, size_t *written);
qlinq_wire_result_t qlinq_wire_decode_track_end(const uint8_t *src, size_t len,
                                                qlinq_wire_track_end_t *end);
qlinq_wire_result_t qlinq_wire_encode_track_checkpoint(
    uint8_t *dst, size_t capacity,
    const qlinq_wire_track_checkpoint_t *checkpoint, size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint(const uint8_t *src, size_t len,
                                   qlinq_wire_track_checkpoint_t *checkpoint);
qlinq_wire_result_t qlinq_wire_encode_track_checkpoint_ack(
    uint8_t *dst, size_t capacity, const qlinq_wire_track_checkpoint_ack_t *ack,
    size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint_ack(const uint8_t *src, size_t len,
                                       qlinq_wire_track_checkpoint_ack_t *ack);
qlinq_wire_result_t
qlinq_wire_encode_object_retire(uint8_t *dst, size_t capacity,
                                const qlinq_wire_object_retire_t *retire,
                                size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_object_retire(const uint8_t *src, size_t len,
                                qlinq_wire_object_retire_t *retire);
qlinq_wire_result_t
qlinq_wire_encode_block_frontier(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_block_frontier_t *frontier,
                                 size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_block_frontier(const uint8_t *src, size_t len,
                                 qlinq_wire_block_frontier_t *frontier);
qlinq_wire_result_t
qlinq_wire_encode_subscribe_reject(uint8_t *dst, size_t capacity,
                                   const qlinq_wire_subscribe_reject_t *reject,
                                   size_t *written);
qlinq_wire_result_t
qlinq_wire_decode_subscribe_reject(const uint8_t *src, size_t len,
                                   qlinq_wire_subscribe_reject_t *reject);

#endif
