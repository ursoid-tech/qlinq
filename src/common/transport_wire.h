#ifndef QLINQ_TRANSPORT_WIRE_H
#define QLINQ_TRANSPORT_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define QLINQ_WIRE_VERSION 2U
#define QLINQ_WIRE_FRAME_HEADER_SIZE 8U
#define QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE 20U
#define QLINQ_WIRE_FEC_HEADER_SIZE 58U
#define QLINQ_WIRE_FEC_COMPACT_BASE_SIZE 23U
#define QLINQ_WIRE_TELEMETRY_SIZE 24U
#define QLINQ_WIRE_HELLO_SIZE 20U
#define QLINQ_WIRE_FLEXICAST_BIND_SIZE 20U
#define QLINQ_WIRE_TRACK_END_SIZE 17U
#define QLINQ_WIRE_TRACK_CHECKPOINT_SIZE 28U
#define QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE 17U
#define QLINQ_WIRE_OBJECT_RETIRE_SIZE 17U
#define QLINQ_WIRE_BLOCK_FRONTIER_SIZE 33U
#define QLINQ_WIRE_SYMBOL_FRAME_SIZE 9U
#define QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE 19U
#define QLINQ_WIRE_SUBRECORD_HEADER_SIZE 8U
#define QLINQ_WIRE_BUDGET_NONE UINT64_C(0)
#define QLINQ_WIRE_BUDGET_MAX_FINITE UINT64_C(0xFFFFFFFFFFFD)
#define QLINQ_WIRE_BUDGET_EXPLICIT_NONE UINT64_C(0xFFFFFFFFFFFE)
#define QLINQ_WIRE_BUDGET_EXPIRED UINT64_C(0xFFFFFFFFFFFF)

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
#define QLINQ_WIRE_MAX_TRACK_NAME 63U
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
  QLINQ_WIRE_UNICAST = 3,
  QLINQ_WIRE_AUTH_REQUEST = 4,
  QLINQ_WIRE_AUTH_RESPONSE = 5,
  QLINQ_WIRE_KEYFRAME_REQUEST = 6,
  QLINQ_WIRE_TRACK_OBJECT = 7,
  QLINQ_WIRE_NACK = 8,
  QLINQ_WIRE_HELLO = 9,
  QLINQ_WIRE_FLEXICAST_BIND = 10,
  QLINQ_WIRE_TRACK_END = 11,
  QLINQ_WIRE_TRACK_CHECKPOINT = 12,
  QLINQ_WIRE_TRACK_CHECKPOINT_ACK = 13,
  QLINQ_WIRE_OBJECT_RETIRE = 14,
  QLINQ_WIRE_OBJECT_RETIRE_ACK = 15,
  QLINQ_WIRE_BLOCK_FRONTIER = 16,
  QLINQ_WIRE_RELIABLE_ALIAS_FENCE = 17
} qlinq_wire_frame_type_t;

#define QLINQ_WIRE_ROLE_CLIENT 0U
#define QLINQ_WIRE_ROLE_SERVER 1U

#define QLINQ_WIRE_CAP_RELIABLE 0x00000001U
#define QLINQ_WIRE_CAP_DATAGRAM 0x00000002U
#define QLINQ_WIRE_CAP_FEC_REED_SOLOMON 0x00000004U
#define QLINQ_WIRE_CAP_FEC_RATELESS 0x00000008U
#define QLINQ_WIRE_CAP_MULTIPATH 0x00000010U
#define QLINQ_WIRE_CAP_AUTHENTICATION 0x00000020U
#define QLINQ_WIRE_CAP_FLEXICAST_DATAGRAM 0x00000040U
#define QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS 0x00000080U
#define QLINQ_WIRE_CAP_RATELESS_REPAIR 0x00000100U
#define QLINQ_WIRE_CAP_RECOVERY_RETIREMENT 0x00000200U
#define QLINQ_WIRE_CAP_BLOCK_FRONTIER 0x00000400U
#define QLINQ_WIRE_CAP_TRIMMED_PARITY 0x00000800U
#define QLINQ_WIRE_CAP_COMPACT_FEC 0x00001000U
#define QLINQ_WIRE_CAP_FLEXICAST_ACK_PATH 0x00002000U
#define QLINQ_WIRE_CAP_FLEXICAST_REQUIRED                                      \
  (QLINQ_WIRE_CAP_FLEXICAST_DATAGRAM | QLINQ_WIRE_CAP_FLEXICAST_ACK_PATH)
#define QLINQ_WIRE_CAP_KNOWN                                                   \
  (QLINQ_WIRE_CAP_RELIABLE | QLINQ_WIRE_CAP_DATAGRAM |                         \
   QLINQ_WIRE_CAP_FEC_REED_SOLOMON | QLINQ_WIRE_CAP_FEC_RATELESS |             \
   QLINQ_WIRE_CAP_MULTIPATH | QLINQ_WIRE_CAP_AUTHENTICATION |                  \
   QLINQ_WIRE_CAP_FLEXICAST_DATAGRAM | QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS |   \
   QLINQ_WIRE_CAP_RATELESS_REPAIR | QLINQ_WIRE_CAP_RECOVERY_RETIREMENT |       \
   QLINQ_WIRE_CAP_BLOCK_FRONTIER | QLINQ_WIRE_CAP_TRIMMED_PARITY |             \
   QLINQ_WIRE_CAP_COMPACT_FEC | QLINQ_WIRE_CAP_FLEXICAST_ACK_PATH)

typedef enum {
  QLINQ_WIRE_DATAGRAM_FEC = 1,
  QLINQ_WIRE_DATAGRAM_TELEMETRY = 2,
  QLINQ_WIRE_DATAGRAM_FEC_COMPACT = 3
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
  uint8_t alias;
  uint8_t track_type;
  uint8_t flags;
  char name[QLINQ_WIRE_MAX_TRACK_NAME + 1U];
} qlinq_wire_track_t;

typedef struct {
  uint8_t alias;
  uint8_t flags;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t missing_count;
  const uint8_t *encoded_indices;
} qlinq_wire_nack_t;

typedef struct {
  uint8_t alias;
  bool is_keyframe;
  uint8_t priority;
  uint64_t group_id;
  uint64_t object_id;
} qlinq_wire_track_object_t;

typedef struct {
  uint8_t alias;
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
  /* Request compact encoding when representable. On decode, actual format. */
  bool compact;
  bool long_budget; /* Keep space for an in-place deadline update. */
} qlinq_wire_fec_header_t;

/* Reserve the deadline width for the whole lifetime. Rounding age and
 * remaining time separately can otherwise change it on a queued retry. */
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
/* Returns the encoded width, including fallback to the full v2 header. */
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
  uint8_t alias;
  uint64_t flow_id;
  uint32_t key_epoch;
  uint32_t ack_path_id;
} qlinq_wire_flexicast_bind_t;

typedef struct {
  uint8_t alias;
  uint64_t group_id;
  uint64_t final_object_id;
} qlinq_wire_track_end_t;

typedef struct {
  uint8_t alias;
  uint8_t flags;
  uint64_t group_id;
  uint64_t first_object_id;
  uint64_t final_object_id;
} qlinq_wire_track_checkpoint_t;

typedef struct {
  uint8_t alias;
  uint64_t group_id;
  uint64_t final_object_id;
} qlinq_wire_track_checkpoint_ack_t;

/* A failed object is terminal independently of successful delivery. RETIRE
 * flows from publisher to receiver; RETIRE_ACK also permits a receiver to
 * announce its own deadline or disabled-repair decision. */
typedef struct {
  uint8_t alias;
  uint64_t group_id;
  uint64_t object_id;
} qlinq_wire_object_retire_t;

qlinq_wire_result_t
qlinq_wire_encode_object_retire(uint8_t *dst, size_t capacity,
                                const qlinq_wire_object_retire_t *retire);
qlinq_wire_result_t
qlinq_wire_decode_object_retire(const uint8_t *src, size_t len,
                                qlinq_wire_object_retire_t *retire);

#define QLINQ_WIRE_FRONTIER_GROUP_END 0x8000U

typedef struct {
  uint8_t alias;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t final_k;
  bool group_end;
  uint64_t send_time_ns;
  uint64_t remaining_budget_us;
} qlinq_wire_block_frontier_t;

qlinq_wire_result_t
qlinq_wire_encode_block_frontier(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_block_frontier_t *frontier);
qlinq_wire_result_t
qlinq_wire_decode_block_frontier(const uint8_t *src, size_t len,
                                 qlinq_wire_block_frontier_t *frontier);

/* Borrow the next length-prefixed DATA record, including empty records.
 * On exhaustion or truncation, return false without advancing the cursor.
 * Callers decide whether empty records and incomplete tails are acceptable. */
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
                               size_t payload_len, size_t max_payload_len);
qlinq_wire_result_t qlinq_wire_encode_frame(uint8_t *dst, size_t capacity,
                                            uint8_t type, const void *payload,
                                            size_t payload_len,
                                            size_t max_payload_len,
                                            size_t *written);
qlinq_wire_result_t qlinq_wire_decode_frame(const uint8_t *src, size_t len,
                                            size_t max_payload_len,
                                            qlinq_wire_frame_t *frame);

qlinq_wire_result_t qlinq_wire_encode_track(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_track_t *track,
                                            size_t *written);
qlinq_wire_result_t qlinq_wire_decode_track(const uint8_t *src, size_t len,
                                            qlinq_wire_track_t *track);

qlinq_wire_result_t
qlinq_wire_encode_nack(uint8_t *dst, size_t capacity, uint8_t alias,
                       uint8_t flags, uint64_t group_id, uint64_t object_id,
                       const uint16_t *missing, uint16_t missing_count,
                       size_t *written);
qlinq_wire_result_t qlinq_wire_decode_nack(const uint8_t *src, size_t len,
                                           qlinq_wire_nack_t *nack);
bool qlinq_wire_nack_index(const qlinq_wire_nack_t *nack, size_t index,
                           uint16_t *symbol_index);

qlinq_wire_result_t
qlinq_wire_encode_track_object(uint8_t *dst, size_t capacity,
                               const qlinq_wire_track_object_t *object);
qlinq_wire_result_t
qlinq_wire_decode_track_object(const uint8_t *src, size_t len,
                               qlinq_wire_track_object_t *object,
                               const uint8_t **payload, size_t *payload_len);

qlinq_wire_result_t
qlinq_wire_encode_fec_header(uint8_t *dst, size_t capacity,
                             const qlinq_wire_fec_header_t *header);
/* Apply the same EOB, parity and length defaults when estimating a row. */
qlinq_wire_fec_header_t
qlinq_wire_fec_symbol_header(qlinq_wire_fec_header_t header);
/* Write one symbol and return the full datagram length, or zero on error.
 * Callers supply the framed row length (zero for full-width parity) and
 * whether the block is open. Closed geometry determines EOB and parity. */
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
                                            const qlinq_wire_hello_t *hello);
qlinq_wire_result_t qlinq_wire_decode_hello(const uint8_t *src, size_t len,
                                            qlinq_wire_hello_t *hello);

qlinq_wire_result_t
qlinq_wire_encode_flexicast_bind(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_flexicast_bind_t *bind);
qlinq_wire_result_t
qlinq_wire_decode_flexicast_bind(const uint8_t *src, size_t len,
                                 qlinq_wire_flexicast_bind_t *bind);
qlinq_wire_result_t
qlinq_wire_encode_track_end(uint8_t *dst, size_t capacity,
                            const qlinq_wire_track_end_t *end);
qlinq_wire_result_t qlinq_wire_decode_track_end(const uint8_t *src, size_t len,
                                                qlinq_wire_track_end_t *end);
qlinq_wire_result_t qlinq_wire_encode_track_checkpoint(
    uint8_t *dst, size_t capacity,
    const qlinq_wire_track_checkpoint_t *checkpoint);
qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint(const uint8_t *src, size_t len,
                                   qlinq_wire_track_checkpoint_t *checkpoint);
qlinq_wire_result_t qlinq_wire_encode_track_checkpoint_ack(
    uint8_t *dst, size_t capacity,
    const qlinq_wire_track_checkpoint_ack_t *ack);
qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint_ack(const uint8_t *src, size_t len,
                                       qlinq_wire_track_checkpoint_ack_t *ack);

#endif
