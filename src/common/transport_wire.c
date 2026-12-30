#include "transport_wire.h"

#include <limits.h>
#include <string.h>

#define QLINQ_WIRE_MAGIC_0 0x51U
#define QLINQ_WIRE_MAGIC_1 0x4cU

static void write_u16(uint8_t *dst, uint16_t value) {
  dst[0] = (uint8_t)(value >> 8);
  dst[1] = (uint8_t)value;
}

static void write_u32(uint8_t *dst, uint32_t value) {
  dst[0] = (uint8_t)(value >> 24);
  dst[1] = (uint8_t)(value >> 16);
  dst[2] = (uint8_t)(value >> 8);
  dst[3] = (uint8_t)value;
}

static void write_u64(uint8_t *dst, uint64_t value) {
  for (size_t i = 0; i < 8; i++)
    dst[i] = (uint8_t)(value >> (56U - i * 8U));
}

static uint16_t read_u16(const uint8_t *src) {
  return (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
}

static uint32_t read_u32(const uint8_t *src) {
  return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
         ((uint32_t)src[2] << 8) | src[3];
}

static uint64_t read_u64(const uint8_t *src) {
  uint64_t value = 0;
  for (size_t i = 0; i < 8; i++)
    value = (value << 8) | src[i];
  return value;
}

static uint64_t clamp_wire_budget_u48(uint64_t value) {
  if (value == UINT64_MAX || value == QLINQ_WIRE_BUDGET_EXPIRED)
    return QLINQ_WIRE_BUDGET_EXPIRED;
  if (value == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
    return QLINQ_WIRE_BUDGET_EXPLICIT_NONE;
  if (value > QLINQ_WIRE_BUDGET_MAX_FINITE)
    return QLINQ_WIRE_BUDGET_MAX_FINITE;
  return value;
}

static void write_budget_u48(uint8_t *dst, uint64_t value) {
  uint64_t v = clamp_wire_budget_u48(value);
  for (size_t i = 0; i < 6; i++)
    dst[i] = (uint8_t)(v >> (40U - i * 8U));
}

static uint64_t read_budget_u48(const uint8_t *src) {
  uint64_t value = 0;
  for (size_t i = 0; i < 6; i++)
    value = (value << 8) | src[i];
  return value;
}

static uint32_t encode_origin_elapsed_u32(uint64_t elapsed_ns) {
  uint64_t us = elapsed_ns / UINT64_C(1000);
  if (us <= UINT64_C(0x3FFFFFFF))
    return (uint32_t)us;
  uint64_t ms = elapsed_ns / UINT64_C(1000000);
  if (ms <= UINT64_C(0x3FFFFFFF))
    return UINT32_C(0x40000000) | (uint32_t)ms;
  uint64_t cs10 = elapsed_ns / UINT64_C(100000000);
  if (cs10 > UINT64_C(0x3FFFFFFF))
    cs10 = UINT64_C(0x3FFFFFFF);
  return UINT32_C(0x80000000) | (uint32_t)cs10;
}

static bool decode_origin_elapsed_u32(uint32_t raw, uint64_t *out_ns) {
  uint32_t scale = raw >> 30U;
  uint64_t mag = raw & UINT32_C(0x3FFFFFFF);
  if (scale == 0U) {
    *out_ns = mag * UINT64_C(1000);
    return true;
  }
  if (scale == 1U) {
    *out_ns = mag * UINT64_C(1000000);
    return true;
  }
  if (scale == 2U) {
    *out_ns = mag * UINT64_C(100000000);
    return true;
  }
  return false;
}

static qlinq_wire_result_t check_envelope(const uint8_t *src, size_t len,
                                          uint8_t kind) {
  if (!src)
    return QLINQ_WIRE_INVALID;
  if (len < 4)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_MAGIC_0 || src[1] != QLINQ_WIRE_MAGIC_1 ||
      src[3] != kind)
    return QLINQ_WIRE_INVALID;
  if (src[2] != QLINQ_WIRE_VERSION)
    return QLINQ_WIRE_UNSUPPORTED_VERSION;
  return QLINQ_WIRE_OK;
}

static bool next_record(qlinq_wire_cursor_t *cursor, const uint8_t **data,
                        size_t *size, size_t header_size,
                        uint64_t *budget_delta_us) {
  if (!cursor || !cursor->data || !data || !size ||
      cursor->remaining < header_size)
    return false;
  size_t length = read_u16(cursor->data);
  if (length > cursor->remaining - header_size)
    return false;
  if (budget_delta_us)
    *budget_delta_us = read_budget_u48(cursor->data + 2U);
  *data = cursor->data + header_size;
  *size = length;
  cursor->data += header_size + length;
  cursor->remaining -= header_size + length;
  return true;
}

bool qlinq_wire_next_record(qlinq_wire_cursor_t *cursor, const uint8_t **data,
                            size_t *size) {
  return next_record(cursor, data, size, 2U, NULL);
}

void qlinq_wire_write_subrecord_header(uint8_t *dst, uint16_t record_len,
                                       uint64_t budget_delta_us) {
  write_u16(dst, record_len);
  write_budget_u48(dst + 2U, budget_delta_us);
}

bool qlinq_wire_next_subrecord(qlinq_wire_cursor_t *cursor,
                               const uint8_t **data, size_t *size,
                               uint64_t *budget_delta_us) {
  return next_record(cursor, data, size, QLINQ_WIRE_SUBRECORD_HEADER_SIZE,
                     budget_delta_us);
}

bool qlinq_wire_frame_type_is_known(uint8_t type) {
  return type >= QLINQ_WIRE_SUBSCRIBE &&
         type <= QLINQ_WIRE_RELIABLE_ALIAS_FENCE;
}

qlinq_wire_result_t
qlinq_wire_encode_frame_header(uint8_t *dst, size_t capacity, uint8_t type,
                               size_t payload_len, size_t max_payload_len) {
  if (!dst || !qlinq_wire_frame_type_is_known(type))
    return QLINQ_WIRE_INVALID;
  if (payload_len > max_payload_len || payload_len > UINT32_MAX)
    return QLINQ_WIRE_TOO_LARGE;
  if (capacity < QLINQ_WIRE_FRAME_HEADER_SIZE)
    return QLINQ_WIRE_TOO_LARGE;

  dst[0] = QLINQ_WIRE_MAGIC_0;
  dst[1] = QLINQ_WIRE_MAGIC_1;
  dst[2] = QLINQ_WIRE_VERSION;
  dst[3] = type;
  write_u32(dst + 4, (uint32_t)payload_len);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_frame(uint8_t *dst, size_t capacity,
                                            uint8_t type, const void *payload,
                                            size_t payload_len,
                                            size_t max_payload_len,
                                            size_t *written) {
  if (!written || (payload_len > 0 && !payload))
    return QLINQ_WIRE_INVALID;
  if (payload_len > SIZE_MAX - QLINQ_WIRE_FRAME_HEADER_SIZE ||
      capacity < QLINQ_WIRE_FRAME_HEADER_SIZE + payload_len)
    return QLINQ_WIRE_TOO_LARGE;

  qlinq_wire_result_t result = qlinq_wire_encode_frame_header(
      dst, capacity, type, payload_len, max_payload_len);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (payload_len > 0)
    memcpy(dst + QLINQ_WIRE_FRAME_HEADER_SIZE, payload, payload_len);
  *written = QLINQ_WIRE_FRAME_HEADER_SIZE + payload_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_datagram_type(const uint8_t *src,
                                                    size_t len, uint8_t *type) {
  if (!src || !type)
    return QLINQ_WIRE_INVALID;
  if (len < 4)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_MAGIC_0 || src[1] != QLINQ_WIRE_MAGIC_1)
    return QLINQ_WIRE_INVALID;
  if (src[2] != QLINQ_WIRE_VERSION)
    return QLINQ_WIRE_UNSUPPORTED_VERSION;
  if (src[3] != QLINQ_WIRE_DATAGRAM_FEC &&
      src[3] != QLINQ_WIRE_DATAGRAM_FEC_COMPACT &&
      src[3] != QLINQ_WIRE_DATAGRAM_TELEMETRY)
    return QLINQ_WIRE_INVALID;
  *type = src[3];
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_frame(const uint8_t *src, size_t len,
                                            size_t max_payload_len,
                                            qlinq_wire_frame_t *frame) {
  if (!src || !frame)
    return QLINQ_WIRE_INVALID;
  if (len < QLINQ_WIRE_FRAME_HEADER_SIZE)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_MAGIC_0 || src[1] != QLINQ_WIRE_MAGIC_1)
    return QLINQ_WIRE_INVALID;
  if (src[2] != QLINQ_WIRE_VERSION)
    return QLINQ_WIRE_UNSUPPORTED_VERSION;
  if (!qlinq_wire_frame_type_is_known(src[3]))
    return QLINQ_WIRE_INVALID;

  size_t payload_len = read_u32(src + 4);
  if (payload_len > max_payload_len)
    return QLINQ_WIRE_TOO_LARGE;
  if (payload_len > SIZE_MAX - QLINQ_WIRE_FRAME_HEADER_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  size_t frame_len = QLINQ_WIRE_FRAME_HEADER_SIZE + payload_len;
  if (len < frame_len)
    return QLINQ_WIRE_NEED_MORE;

  frame->type = src[3];
  frame->payload = src + QLINQ_WIRE_FRAME_HEADER_SIZE;
  frame->payload_len = payload_len;
  frame->consumed = frame_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_track(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_track_t *track,
                                            size_t *written) {
  if (!dst || !track || !written)
    return QLINQ_WIRE_INVALID;
  size_t name_len = strnlen(track->name, sizeof(track->name));
  if (name_len > QLINQ_WIRE_MAX_TRACK_NAME || capacity < 4U + name_len)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = track->alias;
  dst[1] = track->track_type;
  dst[2] = track->flags;
  dst[3] = (uint8_t)name_len;
  if (name_len > 0)
    memcpy(dst + 4, track->name, name_len);
  *written = 4U + name_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_track(const uint8_t *src, size_t len,
                                            qlinq_wire_track_t *track) {
  if (!src || !track)
    return QLINQ_WIRE_INVALID;
  if (len < 4)
    return QLINQ_WIRE_INVALID;
  size_t name_len = src[3];
  if (name_len > QLINQ_WIRE_MAX_TRACK_NAME || len != 4U + name_len)
    return QLINQ_WIRE_INVALID;
  memset(track, 0, sizeof(*track));
  track->alias = src[0];
  track->track_type = src[1];
  track->flags = src[2];
  if (name_len > 0)
    memcpy(track->name, src + 4, name_len);
  track->name[name_len] = '\0';
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_nack(uint8_t *dst, size_t capacity, uint8_t alias,
                       uint8_t flags, uint64_t group_id, uint64_t object_id,
                       const uint16_t *missing, uint16_t missing_count,
                       size_t *written) {
  bool whole_object = (flags & QLINQ_WIRE_NACK_WHOLE_OBJECT) != 0;
  bool rateless = (flags & QLINQ_WIRE_NACK_RATELESS) != 0;
  if (!dst || !written ||
      (flags & ~(QLINQ_WIRE_NACK_WHOLE_OBJECT | QLINQ_WIRE_NACK_RATELESS)) !=
          0 ||
      (rateless ? (!whole_object && missing_count == 0) || missing != NULL
                : (whole_object ? missing_count != 0
                                : (missing_count == 0 || !missing))))
    return QLINQ_WIRE_INVALID;
  if (missing_count > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return QLINQ_WIRE_TOO_LARGE;
  size_t needed = 20U + (rateless ? 0U : (size_t)missing_count * 2U);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = alias;
  dst[1] = flags;
  write_u64(dst + 2, group_id);
  write_u64(dst + 10, object_id);
  write_u16(dst + 18, missing_count);
  if (!rateless)
    for (size_t i = 0; i < missing_count; i++)
      write_u16(dst + 20 + i * 2, missing[i]);
  *written = needed;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_nack(const uint8_t *src, size_t len,
                                           qlinq_wire_nack_t *nack) {
  if (!src || !nack || len < 20 ||
      (src[1] & ~(QLINQ_WIRE_NACK_WHOLE_OBJECT | QLINQ_WIRE_NACK_RATELESS)) !=
          0)
    return QLINQ_WIRE_INVALID;
  uint16_t count = read_u16(src + 18);
  if (count > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return QLINQ_WIRE_TOO_LARGE;
  bool whole_object = (src[1] & QLINQ_WIRE_NACK_WHOLE_OBJECT) != 0;
  bool rateless = (src[1] & QLINQ_WIRE_NACK_RATELESS) != 0;
  if (rateless ? (!whole_object && count == 0)
               : (whole_object ? count != 0 : count == 0))
    return QLINQ_WIRE_INVALID;
  if (len != 20U + (rateless ? 0U : (size_t)count * 2U))
    return QLINQ_WIRE_INVALID;
  nack->alias = src[0];
  nack->flags = src[1];
  nack->group_id = read_u64(src + 2);
  nack->object_id = read_u64(src + 10);
  nack->missing_count = count;
  nack->encoded_indices = rateless ? NULL : src + 20;
  return QLINQ_WIRE_OK;
}

bool qlinq_wire_nack_index(const qlinq_wire_nack_t *nack, size_t index,
                           uint16_t *symbol_index) {
  if (!nack || !symbol_index || index >= nack->missing_count ||
      !nack->encoded_indices)
    return false;
  *symbol_index = read_u16(nack->encoded_indices + index * 2U);
  return true;
}

qlinq_wire_result_t
qlinq_wire_encode_track_object(uint8_t *dst, size_t capacity,
                               const qlinq_wire_track_object_t *object) {
  if (!dst || !object)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = object->alias;
  dst[1] = object->is_keyframe ? 1U : 0U;
  dst[2] = object->priority;
  dst[3] = 0;
  write_u64(dst + 4, object->group_id);
  write_u64(dst + 12, object->object_id);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_track_object(const uint8_t *src, size_t len,
                               qlinq_wire_track_object_t *object,
                               const uint8_t **payload, size_t *payload_len) {
  if (!src || !object || !payload || !payload_len)
    return QLINQ_WIRE_INVALID;
  if (len < QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE)
    return QLINQ_WIRE_INVALID;
  if (src[1] > 1 || src[3] != 0)
    return QLINQ_WIRE_INVALID;
  object->alias = src[0];
  object->is_keyframe = src[1] != 0;
  object->priority = src[2];
  object->group_id = read_u64(src + 4);
  object->object_id = read_u64(src + 12);
  *payload = src + QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE;
  *payload_len = len - QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE;
  return QLINQ_WIRE_OK;
}

size_t qlinq_wire_fec_payload_size(const qlinq_wire_fec_header_t *header) {
  if (!header || header->symbol_size == 0)
    return 0;
  if ((header->flags & ~QLINQ_WIRE_FEC_FLAGS_KNOWN) != 0)
    return 0;
  if ((header->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0) {
    if (header->symbol_size < QLINQ_WIRE_SYMBOL_FRAME_SIZE)
      return 0;
    bool open_block = (header->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
    bool eob = (header->flags & QLINQ_WIRE_FEC_FLAG_EOB) != 0;
    bool parity_flag = (header->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0;
    if (open_block) {
      if (eob || parity_flag || header->data_symbols != 0 ||
          header->total_symbols != 0 ||
          header->wire_payload_size < QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
          header->wire_payload_size > header->symbol_size)
        return 0;
      return header->wire_payload_size;
    }
    if (header->data_symbols == 0 ||
        header->data_symbols > header->total_symbols ||
        header->symbol_index >= header->total_symbols)
      return 0;
    if (eob &&
        (parity_flag || header->symbol_index + 1U != header->data_symbols))
      return 0;
    if (header->symbol_index >= header->data_symbols) {
      if (header->wire_payload_size == 0 ||
          header->wire_payload_size == header->symbol_size)
        return header->symbol_size;
      if (!parity_flag ||
          header->wire_payload_size < QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
          header->wire_payload_size > header->symbol_size)
        return 0;
      return header->wire_payload_size;
    }
    if (parity_flag ||
        header->wire_payload_size < QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
        header->wire_payload_size > header->symbol_size)
      return 0;
    return header->wire_payload_size;
  }
  if ((header->flags & ~QLINQ_WIRE_FEC_FLAG_KEYFRAME) != 0 ||
      header->wire_payload_size != 0 || header->data_symbols == 0 ||
      header->data_symbols > header->total_symbols ||
      header->symbol_index >= header->total_symbols ||
      header->original_size <=
          (uint32_t)(header->data_symbols - 1U) * header->symbol_size ||
      header->original_size >
          (uint32_t)header->data_symbols * header->symbol_size)
    return 0;
  if (header->symbol_index < header->data_symbols) {
    size_t remaining = header->original_size -
                       (uint32_t)header->symbol_index * header->symbol_size;
    if (remaining < header->symbol_size)
      return remaining;
  }
  return header->symbol_size;
}

qlinq_wire_result_t
qlinq_wire_encode_symbol_frame(uint8_t *dst, size_t capacity,
                               const qlinq_wire_symbol_frame_t *frame,
                               size_t *written) {
  if (!dst || !frame || !written)
    return QLINQ_WIRE_INVALID;
  if (frame->kind < QLINQ_WIRE_SYM_WHOLE ||
      frame->kind > QLINQ_WIRE_SYM_MULTI_RECORD)
    return QLINQ_WIRE_INVALID;
  if (frame->subblock && (frame->subblock_count == 0U ||
                          frame->subblock_index >= frame->subblock_count))
    return QLINQ_WIRE_INVALID;
  size_t hdr_len = qlinq_wire_symbol_frame_header_size(frame->subblock);
  if (capacity < hdr_len)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = (uint8_t)(frame->kind |
                     (frame->subblock ? QLINQ_WIRE_SYM_FLAG_SUBBLOCK : 0U));
  write_u16(dst + 1, frame->content_len);
  write_budget_u48(dst + 3, frame->budget_delta_us);
  if (frame->subblock) {
    write_u64(dst + 9, frame->frame_id);
    dst[17] = frame->subblock_index;
    dst[18] = frame->subblock_count;
  }
  *written = hdr_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_symbol_frame(const uint8_t *src, size_t len,
                               qlinq_wire_symbol_frame_t *frame,
                               const uint8_t **content, size_t *header_len) {
  if (!src || !frame || len < QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return QLINQ_WIRE_INVALID;
  uint8_t raw_flags = src[0];
  if ((raw_flags &
       ~(QLINQ_WIRE_SYM_KIND_MASK | QLINQ_WIRE_SYM_FLAG_SUBBLOCK)) != 0)
    return QLINQ_WIRE_INVALID;
  uint8_t kind = raw_flags & QLINQ_WIRE_SYM_KIND_MASK;
  if (kind < QLINQ_WIRE_SYM_WHOLE || kind > QLINQ_WIRE_SYM_MULTI_RECORD)
    return QLINQ_WIRE_INVALID;
  bool subblock = (raw_flags & QLINQ_WIRE_SYM_FLAG_SUBBLOCK) != 0;
  size_t hdr_len = qlinq_wire_symbol_frame_header_size(subblock);
  if (len < hdr_len)
    return QLINQ_WIRE_INVALID;
  uint16_t content_len = read_u16(src + 1);
  if (content_len > len - hdr_len)
    return QLINQ_WIRE_INVALID;
  memset(frame, 0, sizeof(*frame));
  frame->kind = kind;
  frame->subblock = subblock;
  frame->content_len = content_len;
  frame->budget_delta_us = read_budget_u48(src + 3);
  if (subblock) {
    frame->frame_id = read_u64(src + 9);
    frame->subblock_index = src[17];
    frame->subblock_count = src[18];
    if (frame->subblock_count == 0U ||
        frame->subblock_index >= frame->subblock_count)
      return QLINQ_WIRE_INVALID;
  }
  if (content)
    *content = src + hdr_len;
  if (header_len)
    *header_len = hdr_len;
  return QLINQ_WIRE_OK;
}

/* Compact FEC keeps the original clock precision. A short deadline and
 * elapsed time share four bytes if the entire lifetime fits in 16 bits. */
#define COMPACT_GROUP 0x20U
#define COMPACT_SHORT 0x40U
#define COMPACT_UNLIMITED 0x80U
#define COMPACT_LONG 0xc0U
#define COMPACT_TIME_MASK 0xc0U
#define COMPACT_GEOMETRY 19U

/* Canonical QUIC integers through 30 bits. Wider IDs use the full header. */
static size_t compact_id_size(uint64_t id) {
  return id < 64 ? 1 : id < 16384 ? 2 : 4;
}

static size_t write_compact_id(uint8_t *p, uint64_t id) {
  size_t n = compact_id_size(id);
  if (n == 1)
    p[0] = (uint8_t)id;
  else if (n == 2)
    write_u16(p, (uint16_t)(id | 0x4000U));
  else
    write_u32(p, (uint32_t)(id | 0x80000000U));
  return n;
}

static qlinq_wire_result_t read_compact_id(const uint8_t *src, size_t len,
                                           size_t *pos, uint64_t *out) {
  if (*pos >= len)
    return QLINQ_WIRE_NEED_MORE;
  const uint8_t *p = src + *pos;
  size_t n = 1U << (p[0] >> 6);
  if (n > 4)
    return QLINQ_WIRE_INVALID;
  if (len - *pos < n)
    return QLINQ_WIRE_NEED_MORE;
  *out = n == 1   ? p[0]
         : n == 2 ? read_u16(p) & 0x3fffU
                  : read_u32(p) & 0x3fffffffU;
  *pos += n;
  return n == compact_id_size(*out) ? QLINQ_WIRE_OK : QLINQ_WIRE_INVALID;
}

static bool short_budget_fits(uint64_t elapsed_us, uint64_t budget_us) {
  return elapsed_us <= UINT16_MAX && budget_us != 0 &&
         (budget_us == QLINQ_WIRE_BUDGET_EXPIRED ||
          budget_us < UINT16_MAX - elapsed_us);
}

static uint8_t compact_time(const qlinq_wire_fec_header_t *h) {
  if (!h->remaining_budget_us)
    return 0;
  if (h->remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
    return COMPACT_UNLIMITED;
  uint64_t elapsed = h->origin_time_ns && h->send_time_ns > h->origin_time_ns
                         ? (h->send_time_ns - h->origin_time_ns) / 1000U
                         : 0;
  if (!h->long_budget && short_budget_fits(elapsed, h->remaining_budget_us))
    return COMPACT_SHORT;
  return COMPACT_LONG;
}

/* The first open row and full-width singleton blocks carry no extra
 * geometry. A repair is self-describing even if the source never arrived. */
static bool compact_extended(const qlinq_wire_fec_header_t *h) {
  if (h->prev_block_k > 1)
    return true;
  if (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK)
    return h->symbol_index != 0;
  return h->data_symbols != 1 || h->total_symbols > 32 ||
         h->original_size != h->symbol_size ||
         (h->wire_payload_size && h->wire_payload_size != h->symbol_size);
}

static bool compact_geometry(const qlinq_wire_fec_header_t *h) {
  if (h->priority > 15 || h->path_id > 15 || h->object_id >= (1U << 30) ||
      h->group_id >= (1U << 30) || h->symbol_size > 2047 ||
      h->total_symbols > 1024 || h->symbol_index >= 1024 ||
      h->prev_block_k > 1024 || !qlinq_wire_fec_payload_size(h))
    return false;
  if (!(h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED))
    return h->prev_block_k == 0;
  if (h->original_size != (uint32_t)h->symbol_size * h->data_symbols)
    return false;
  if (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK)
    return true;
  bool parity = h->symbol_index >= h->data_symbols;
  bool eob = h->symbol_index + 1U == h->data_symbols;
  return h->wire_payload_size != 0 &&
         !!(h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) == parity &&
         !!(h->flags & QLINQ_WIRE_FEC_FLAG_EOB) == eob;
}

size_t qlinq_wire_fec_header_size(const qlinq_wire_fec_header_t *h) {
  if (!h || !h->compact || !compact_geometry(h))
    return QLINQ_WIRE_FEC_HEADER_SIZE;
  size_t size = COMPACT_GEOMETRY + 3U + compact_id_size(h->object_id);
  if (h->group_id)
    size += compact_id_size(h->group_id);
  if (compact_time(h) == COMPACT_LONG)
    size += 6;
  if (compact_extended(h))
    size += (h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) ? 6 : 8;
  return size;
}

static qlinq_wire_result_t stamp_compact(uint8_t *p, uint64_t send_ns,
                                         uint64_t elapsed_ns, uint64_t budget) {
  uint8_t mode = p[5] & COMPACT_TIME_MASK;
  uint32_t elapsed = encode_origin_elapsed_u32(elapsed_ns);
  if (mode == COMPACT_SHORT) {
    if (!short_budget_fits(elapsed, budget))
      return QLINQ_WIRE_INVALID;
    write_u16(p + 15, (uint16_t)elapsed);
    write_u16(p + 17, (uint16_t)budget);
  } else {
    if (mode == COMPACT_LONG) {
      if (!budget || budget == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
        return QLINQ_WIRE_INVALID;
      write_budget_u48(p + COMPACT_GEOMETRY, budget);
    } else if (budget != (mode == COMPACT_UNLIMITED
                              ? QLINQ_WIRE_BUDGET_EXPLICIT_NONE
                              : 0))
      return QLINQ_WIRE_INVALID;
    write_u32(p + 15, elapsed);
  }
  write_u64(p + 7, send_ns);
  return QLINQ_WIRE_OK;
}

static void encode_compact_fields(uint8_t *dst,
                                  const qlinq_wire_fec_header_t *h) {
  uint8_t time = compact_time(h);
  dst[3] = QLINQ_WIRE_DATAGRAM_FEC_COMPACT;
  dst[5] |= time | (h->group_id ? COMPACT_GROUP : 0);
  dst[6] = (uint8_t)((h->priority << 4) | h->path_id);
  size_t pos = COMPACT_GEOMETRY + (time == COMPACT_LONG ? 6 : 0);
  pos += write_compact_id(dst + pos, h->object_id);
  if (h->group_id)
    pos += write_compact_id(dst + pos, h->group_id);
  bool ext = compact_extended(h);
  bool open = (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
  uint32_t field =
      (ext || open) ? h->wire_payload_size
                    : ((uint32_t)(h->total_symbols - 1) << 5) | h->symbol_index;
  uint32_t word = ((uint32_t)h->symbol_size << 13) | (field << 2) |
                  (ext ? 1U : (uint32_t)h->prev_block_k << 1);
  dst[pos++] = (uint8_t)(word >> 16);
  write_u16(dst + pos, (uint16_t)word);
  pos += 2;
  if (ext) {
    uint32_t counts = open ? 0U
                           : ((uint32_t)(h->data_symbols - 1) << 20) |
                                 ((uint32_t)(h->total_symbols - 1) << 10);
    write_u32(dst + pos, counts | h->symbol_index);
    if (h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED)
      write_u16(dst + pos + 4, h->prev_block_k);
    else
      write_u32(dst + pos + 4, h->original_size);
  }
}

static qlinq_wire_result_t decode_compact(const uint8_t *src, size_t len,
                                          qlinq_wire_fec_header_t *h) {
  if (len < QLINQ_WIRE_FEC_COMPACT_BASE_SIZE)
    return QLINQ_WIRE_NEED_MORE;
  *h = (qlinq_wire_fec_header_t){
      .compact = true,
      .alias = src[4],
      .flags = src[5] & QLINQ_WIRE_FEC_FLAGS_KNOWN,
      .is_keyframe = (src[5] & QLINQ_WIRE_FEC_FLAG_KEYFRAME) != 0,
      .priority = src[6] >> 4,
      .path_id = src[6] & 15U,
      .send_time_ns = read_u64(src + 7)};
  size_t pos = COMPACT_GEOMETRY;
  uint8_t mode = src[5] & COMPACT_TIME_MASK;
  uint64_t elapsed_ns;
  if (mode == COMPACT_SHORT) {
    uint16_t elapsed_us = read_u16(src + 15);
    elapsed_ns = (uint64_t)elapsed_us * 1000U;
    uint16_t budget = read_u16(src + 17);
    h->remaining_budget_us =
        budget == UINT16_MAX ? QLINQ_WIRE_BUDGET_EXPIRED : budget;
    if (!short_budget_fits(elapsed_us, h->remaining_budget_us))
      return QLINQ_WIRE_INVALID;
  } else {
    if (!decode_origin_elapsed_u32(read_u32(src + 15), &elapsed_ns))
      return QLINQ_WIRE_INVALID;
    if (mode == COMPACT_LONG) {
      if (len - pos < 6)
        return QLINQ_WIRE_NEED_MORE;
      h->long_budget = true;
      h->remaining_budget_us = read_budget_u48(src + pos);
      if (!h->remaining_budget_us ||
          h->remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
        return QLINQ_WIRE_INVALID;
      pos += 6;
    } else if (mode == COMPACT_UNLIMITED) {
      h->remaining_budget_us = QLINQ_WIRE_BUDGET_EXPLICIT_NONE;
    }
  }
  if (elapsed_ns > h->send_time_ns)
    return QLINQ_WIRE_INVALID;
  h->origin_time_ns = h->send_time_ns - elapsed_ns;
  qlinq_wire_result_t result = read_compact_id(src, len, &pos, &h->object_id);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (src[5] & COMPACT_GROUP) {
    result = read_compact_id(src, len, &pos, &h->group_id);
    if (result != QLINQ_WIRE_OK)
      return result;
    if (!h->group_id)
      return QLINQ_WIRE_INVALID;
  }
  if (len - pos < 3)
    return QLINQ_WIRE_NEED_MORE;
  uint32_t word = ((uint32_t)src[pos] << 16) | read_u16(src + pos + 1);
  pos += 3;
  h->symbol_size = word >> 13;
  uint16_t field = (word >> 2) & 0x7ffU;
  bool framed = (h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0;
  bool open = (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
  if (word & 1U) {
    size_t extra = framed ? 6 : 8;
    if (len - pos < extra)
      return QLINQ_WIRE_NEED_MORE;
    uint32_t counts = read_u32(src + pos);
    if ((word & 2U) || (counts >> 30) || (open && (counts >> 10)))
      return QLINQ_WIRE_INVALID;
    h->wire_payload_size = field;
    h->symbol_index = counts & 0x3ffU;
    if (!open) {
      h->total_symbols = ((counts >> 10) & 0x3ffU) + 1U;
      h->data_symbols = (counts >> 20) + 1U;
    }
    if (framed) {
      h->prev_block_k = read_u16(src + pos + 4);
      h->original_size = (uint32_t)h->symbol_size * h->data_symbols;
    } else {
      h->original_size = read_u32(src + pos + 4);
    }
  } else {
    h->prev_block_k = (word >> 1) & 1U;
    if (open) {
      h->wire_payload_size = field;
    } else {
      if (field >= 1024)
        return QLINQ_WIRE_INVALID;
      h->data_symbols = 1;
      h->total_symbols = (field >> 5) + 1U;
      h->symbol_index = field & 31U;
      h->original_size = h->symbol_size;
      h->wire_payload_size = framed ? h->symbol_size : 0;
    }
  }
  /* Require canonical geometry. This also guarantees the payload offset
   * is identical on decode, accounting and in-place restamping. */
  if (!compact_geometry(h) || compact_extended(h) != (word & 1U))
    return QLINQ_WIRE_INVALID;
  return QLINQ_WIRE_OK;
}

static qlinq_wire_result_t check_fec_packet(const uint8_t *src, size_t len) {
  qlinq_wire_result_t result =
      check_envelope(src, len, QLINQ_WIRE_DATAGRAM_FEC);
  return result != QLINQ_WIRE_OK            ? result
         : len < QLINQ_WIRE_FEC_HEADER_SIZE ? QLINQ_WIRE_NEED_MORE
                                            : QLINQ_WIRE_OK;
}

static qlinq_wire_result_t write_fec_stamp(uint8_t *packet, uint64_t origin_ns,
                                           uint64_t send_time_ns,
                                           uint64_t write_budget) {
  uint64_t elapsed_ns = (origin_ns != 0 && send_time_ns > origin_ns)
                            ? send_time_ns - origin_ns
                            : 0U;
  if (packet[3] == QLINQ_WIRE_DATAGRAM_FEC_COMPACT)
    return stamp_compact(packet, send_time_ns, elapsed_ns, write_budget);
  write_u64(packet + 36, send_time_ns);
  write_budget_u48(packet + 48, write_budget);
  write_u32(packet + 54, encode_origin_elapsed_u32(elapsed_ns));
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_fec_header(uint8_t *dst, size_t capacity,
                             const qlinq_wire_fec_header_t *header) {
  if (!dst || !header || (header->flags & ~QLINQ_WIRE_FEC_FLAGS_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;
  size_t width = qlinq_wire_fec_header_size(header);
  if (capacity < width)
    return QLINQ_WIRE_TOO_LARGE;
  uint64_t origin_ns = header->origin_time_ns != 0 ? header->origin_time_ns
                                                   : header->send_time_ns;
  if (header->send_time_ns != 0 && origin_ns > header->send_time_ns)
    return QLINQ_WIRE_INVALID;
  dst[0] = QLINQ_WIRE_MAGIC_0;
  dst[1] = QLINQ_WIRE_MAGIC_1;
  dst[2] = QLINQ_WIRE_VERSION;
  dst[3] = QLINQ_WIRE_DATAGRAM_FEC;
  dst[4] = header->alias;
  dst[5] = header->flags;
  if (header->is_keyframe)
    dst[5] |= QLINQ_WIRE_FEC_FLAG_KEYFRAME;
  if (width != QLINQ_WIRE_FEC_HEADER_SIZE) {
    encode_compact_fields(dst, header);
    return write_fec_stamp(dst, origin_ns, header->send_time_ns,
                           header->remaining_budget_us);
  }
  dst[6] = header->priority;
  dst[7] = header->path_id;
  write_u64(dst + 8, header->group_id);
  write_u64(dst + 16, header->object_id);
  write_u16(dst + 24, header->symbol_index);
  write_u16(dst + 26, header->total_symbols);
  write_u16(dst + 28, header->data_symbols);
  write_u16(dst + 30, header->symbol_size);
  write_u32(dst + 32, header->original_size);
  write_u16(dst + 44, header->wire_payload_size);
  write_u16(dst + 46, header->prev_block_k);
  return write_fec_stamp(dst, origin_ns, header->send_time_ns,
                         header->remaining_budget_us);
}

qlinq_wire_fec_header_t
qlinq_wire_fec_symbol_header(qlinq_wire_fec_header_t header) {
  if ((header.flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) &&
      !(header.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK)) {
    if (header.symbol_index >= header.data_symbols) {
      header.flags |= QLINQ_WIRE_FEC_FLAG_PARITY;
      if (header.wire_payload_size == 0)
        header.wire_payload_size = header.symbol_size;
    } else if (header.symbol_index + 1U == header.data_symbols) {
      header.flags |= QLINQ_WIRE_FEC_FLAG_EOB;
    }
  }
  return header;
}

size_t qlinq_wire_write_fec_symbol_ex(uint8_t *dst, size_t capacity,
                                      qlinq_wire_fec_header_t header,
                                      const uint8_t *symbol,
                                      size_t *header_size) {
  header = qlinq_wire_fec_symbol_header(header);
  size_t payload_size = qlinq_wire_fec_payload_size(&header);
  size_t width = qlinq_wire_fec_header_size(&header);
  size_t packet_size = width + payload_size;
  if (!symbol || !payload_size || packet_size > capacity ||
      qlinq_wire_encode_fec_header(dst, capacity, &header) != QLINQ_WIRE_OK)
    return 0;
  memcpy(dst + width, symbol, payload_size);
  if (header_size)
    *header_size = width;
  return packet_size;
}

qlinq_wire_result_t
qlinq_wire_decode_fec_header(const uint8_t *src, size_t len,
                             qlinq_wire_fec_header_t *header) {
  if (!header)
    return QLINQ_WIRE_INVALID;
  if (src && len >= 4 && src[3] == QLINQ_WIRE_DATAGRAM_FEC_COMPACT) {
    qlinq_wire_result_t check = check_envelope(src, len, src[3]);
    return check == QLINQ_WIRE_OK ? decode_compact(src, len, header) : check;
  }
  qlinq_wire_result_t result = check_fec_packet(src, len);
  if (result != QLINQ_WIRE_OK)
    return result;
  if ((src[5] & ~QLINQ_WIRE_FEC_FLAGS_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;
  uint64_t send_time_ns = read_u64(src + 36);
  uint64_t elapsed_ns = 0;
  if (!decode_origin_elapsed_u32(read_u32(src + 54), &elapsed_ns))
    return QLINQ_WIRE_INVALID;
  if (send_time_ns != 0 && elapsed_ns > send_time_ns)
    return QLINQ_WIRE_INVALID;
  uint64_t origin_time_ns = send_time_ns != 0 ? send_time_ns - elapsed_ns : 0U;
  header->alias = src[4];
  header->flags = src[5];
  header->is_keyframe = (src[5] & QLINQ_WIRE_FEC_FLAG_KEYFRAME) != 0;
  header->compact = false;
  header->long_budget = false;
  header->priority = src[6];
  header->path_id = src[7];
  header->group_id = read_u64(src + 8);
  header->object_id = read_u64(src + 16);
  header->symbol_index = read_u16(src + 24);
  header->total_symbols = read_u16(src + 26);
  header->data_symbols = read_u16(src + 28);
  header->symbol_size = read_u16(src + 30);
  header->original_size = read_u32(src + 32);
  header->send_time_ns = send_time_ns;
  header->wire_payload_size = read_u16(src + 44);
  header->prev_block_k = read_u16(src + 46);
  header->remaining_budget_us = read_budget_u48(src + 48);
  header->origin_time_ns = origin_time_ns;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_stamp_fec_deadline(uint8_t *packet, size_t len,
                                                  uint64_t origin_time_ns,
                                                  uint64_t expires_at_ns,
                                                  bool explicit_unlimited,
                                                  uint64_t send_time_ns) {
  qlinq_wire_fec_header_t h;
  qlinq_wire_result_t result =
      packet && len >= 4 && packet[3] == QLINQ_WIRE_DATAGRAM_FEC_COMPACT
          ? qlinq_wire_decode_fec_header(packet, len, &h)
          : check_fec_packet(packet, len);
  if (result != QLINQ_WIRE_OK)
    return result;
  uint64_t eff_origin_ns =
      (origin_time_ns != 0 && origin_time_ns <= send_time_ns) ? origin_time_ns
                                                              : send_time_ns;
  uint64_t write_budget = qlinq_wire_budget_from_deadline(
      send_time_ns, expires_at_ns, explicit_unlimited);
  return write_fec_stamp(packet, eff_origin_ns, send_time_ns, write_budget);
}

qlinq_wire_result_t
qlinq_wire_encode_telemetry(uint8_t *dst, size_t capacity,
                            const qlinq_wire_telemetry_t *telemetry) {
  if (!dst || !telemetry)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_TELEMETRY_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = QLINQ_WIRE_MAGIC_0;
  dst[1] = QLINQ_WIRE_MAGIC_1;
  dst[2] = QLINQ_WIRE_VERSION;
  dst[3] = QLINQ_WIRE_DATAGRAM_TELEMETRY;
  dst[4] = telemetry->path_id;
  dst[5] = 0;
  dst[6] = 0;
  dst[7] = 0;
  write_u64(dst + 8, telemetry->send_time_ns);
  write_u64(dst + 16, telemetry->recv_time_ns);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_telemetry(const uint8_t *src, size_t len,
                            qlinq_wire_telemetry_t *telemetry) {
  if (!telemetry)
    return QLINQ_WIRE_INVALID;
  qlinq_wire_result_t result =
      check_envelope(src, len, QLINQ_WIRE_DATAGRAM_TELEMETRY);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (len != QLINQ_WIRE_TELEMETRY_SIZE)
    return QLINQ_WIRE_INVALID;
  if (src[5] != 0 || src[6] != 0 || src[7] != 0)
    return QLINQ_WIRE_INVALID;
  telemetry->path_id = src[4];
  telemetry->send_time_ns = read_u64(src + 8);
  telemetry->recv_time_ns = read_u64(src + 16);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_hello(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_hello_t *hello) {
  if (!dst || !hello || capacity < QLINQ_WIRE_HELLO_SIZE ||
      hello->role > QLINQ_WIRE_ROLE_SERVER || hello->max_paths == 0 ||
      hello->max_subscriptions == 0 || hello->max_datagram_size == 0 ||
      hello->max_reliable_object_size == 0 || hello->max_fec_object_size == 0 ||
      (hello->capabilities & ~QLINQ_WIRE_CAP_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;

  dst[0] = hello->role;
  dst[1] = 0;
  write_u16(dst + 2, hello->max_paths);
  write_u32(dst + 4, hello->capabilities);
  write_u32(dst + 8, hello->max_reliable_object_size);
  write_u32(dst + 12, hello->max_fec_object_size);
  write_u16(dst + 16, hello->max_subscriptions);
  write_u16(dst + 18, hello->max_datagram_size);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_hello(const uint8_t *src, size_t len,
                                            qlinq_wire_hello_t *hello) {
  if (!src || !hello || len != QLINQ_WIRE_HELLO_SIZE || src[1] != 0)
    return QLINQ_WIRE_INVALID;
  memset(hello, 0, sizeof(*hello));
  hello->role = src[0];
  hello->max_paths = read_u16(src + 2);
  hello->capabilities = read_u32(src + 4);
  hello->max_reliable_object_size = read_u32(src + 8);
  hello->max_fec_object_size = read_u32(src + 12);
  hello->max_subscriptions = read_u16(src + 16);
  hello->max_datagram_size = read_u16(src + 18);
  if (hello->role > QLINQ_WIRE_ROLE_SERVER || hello->max_paths == 0 ||
      hello->max_subscriptions == 0 || hello->max_datagram_size == 0 ||
      hello->max_reliable_object_size == 0 || hello->max_fec_object_size == 0 ||
      (hello->capabilities & ~QLINQ_WIRE_CAP_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_flexicast_bind(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_flexicast_bind_t *bind) {
  if (!dst || !bind)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_FLEXICAST_BIND_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  if (bind->flow_id == 0 || bind->key_epoch == 0 || bind->ack_path_id == 0)
    return QLINQ_WIRE_INVALID;
  dst[0] = bind->alias;
  dst[1] = 0;
  dst[2] = 0;
  dst[3] = 0;
  write_u64(dst + 4, bind->flow_id);
  write_u32(dst + 12, bind->key_epoch);
  write_u32(dst + 16, bind->ack_path_id);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_flexicast_bind(const uint8_t *src, size_t len,
                                 qlinq_wire_flexicast_bind_t *bind) {
  if (!src || !bind || len != QLINQ_WIRE_FLEXICAST_BIND_SIZE || src[1] != 0 ||
      src[2] != 0 || src[3] != 0)
    return QLINQ_WIRE_INVALID;
  bind->alias = src[0];
  bind->flow_id = read_u64(src + 4);
  bind->key_epoch = read_u32(src + 12);
  bind->ack_path_id = read_u32(src + 16);
  return bind->flow_id != 0 && bind->key_epoch != 0 && bind->ack_path_id != 0
             ? QLINQ_WIRE_OK
             : QLINQ_WIRE_INVALID;
}

static qlinq_wire_result_t encode_u8_u64_u64(uint8_t *dst, size_t capacity,
                                             uint8_t alias, uint64_t a,
                                             uint64_t b) {
  if (!dst)
    return QLINQ_WIRE_INVALID;
  if (capacity < 17U)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = alias;
  write_u64(dst + 1, a);
  write_u64(dst + 9, b);
  return QLINQ_WIRE_OK;
}

static qlinq_wire_result_t decode_u8_u64_u64(const uint8_t *src, size_t len,
                                             uint8_t *alias, uint64_t *a,
                                             uint64_t *b) {
  if (!src || len != 17U)
    return QLINQ_WIRE_INVALID;
  *alias = src[0];
  *a = read_u64(src + 1);
  *b = read_u64(src + 9);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_track_end(uint8_t *dst, size_t capacity,
                            const qlinq_wire_track_end_t *end) {
  if (!end)
    return QLINQ_WIRE_INVALID;
  return encode_u8_u64_u64(dst, capacity, end->alias, end->group_id,
                           end->final_object_id);
}

qlinq_wire_result_t qlinq_wire_decode_track_end(const uint8_t *src, size_t len,
                                                qlinq_wire_track_end_t *end) {
  if (!end)
    return QLINQ_WIRE_INVALID;
  return decode_u8_u64_u64(src, len, &end->alias, &end->group_id,
                           &end->final_object_id);
}

qlinq_wire_result_t qlinq_wire_encode_track_checkpoint(
    uint8_t *dst, size_t capacity,
    const qlinq_wire_track_checkpoint_t *checkpoint) {
  if (!dst || !checkpoint ||
      (checkpoint->flags & ~QLINQ_WIRE_CHECKPOINT_BASELINE) != 0 ||
      checkpoint->first_object_id > checkpoint->final_object_id)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_TRACK_CHECKPOINT_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = checkpoint->alias;
  dst[1] = checkpoint->flags;
  dst[2] = 0;
  dst[3] = 0;
  write_u64(dst + 4, checkpoint->group_id);
  write_u64(dst + 12, checkpoint->first_object_id);
  write_u64(dst + 20, checkpoint->final_object_id);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint(const uint8_t *src, size_t len,
                                   qlinq_wire_track_checkpoint_t *checkpoint) {
  if (!src || !checkpoint || len != QLINQ_WIRE_TRACK_CHECKPOINT_SIZE)
    return QLINQ_WIRE_INVALID;
  checkpoint->alias = src[0];
  checkpoint->flags = src[1];
  checkpoint->group_id = read_u64(src + 4);
  checkpoint->first_object_id = read_u64(src + 12);
  checkpoint->final_object_id = read_u64(src + 20);
  return src[2] == 0 && src[3] == 0 &&
                 (checkpoint->flags & ~QLINQ_WIRE_CHECKPOINT_BASELINE) == 0 &&
                 checkpoint->first_object_id <= checkpoint->final_object_id
             ? QLINQ_WIRE_OK
             : QLINQ_WIRE_INVALID;
}

qlinq_wire_result_t qlinq_wire_encode_track_checkpoint_ack(
    uint8_t *dst, size_t capacity,
    const qlinq_wire_track_checkpoint_ack_t *ack) {
  if (!ack)
    return QLINQ_WIRE_INVALID;
  return encode_u8_u64_u64(dst, capacity, ack->alias, ack->group_id,
                           ack->final_object_id);
}

qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint_ack(const uint8_t *src, size_t len,
                                       qlinq_wire_track_checkpoint_ack_t *ack) {
  if (!ack)
    return QLINQ_WIRE_INVALID;
  return decode_u8_u64_u64(src, len, &ack->alias, &ack->group_id,
                           &ack->final_object_id);
}

qlinq_wire_result_t
qlinq_wire_encode_object_retire(uint8_t *dst, size_t capacity,
                                const qlinq_wire_object_retire_t *retire) {
  if (!retire)
    return QLINQ_WIRE_INVALID;
  return encode_u8_u64_u64(dst, capacity, retire->alias, retire->group_id,
                           retire->object_id);
}

qlinq_wire_result_t
qlinq_wire_decode_object_retire(const uint8_t *src, size_t len,
                                qlinq_wire_object_retire_t *retire) {
  if (!retire)
    return QLINQ_WIRE_INVALID;
  return decode_u8_u64_u64(src, len, &retire->alias, &retire->group_id,
                           &retire->object_id);
}

qlinq_wire_result_t
qlinq_wire_encode_block_frontier(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_block_frontier_t *frontier) {
  if (!dst || !frontier || frontier->final_k == 0 ||
      frontier->final_k > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_BLOCK_FRONTIER_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  uint16_t raw_k = frontier->final_k;
  if (frontier->group_end)
    raw_k |= QLINQ_WIRE_FRONTIER_GROUP_END;
  dst[0] = frontier->alias;
  write_u64(dst + 1, frontier->group_id);
  write_u64(dst + 9, frontier->object_id);
  write_u16(dst + 17, raw_k);
  write_u64(dst + 19, frontier->send_time_ns);
  write_budget_u48(dst + 27, frontier->remaining_budget_us);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_block_frontier(const uint8_t *src, size_t len,
                                 qlinq_wire_block_frontier_t *frontier) {
  if (!src || !frontier || len != QLINQ_WIRE_BLOCK_FRONTIER_SIZE)
    return QLINQ_WIRE_INVALID;
  uint16_t raw_k = read_u16(src + 17);
  bool group_end = (raw_k & QLINQ_WIRE_FRONTIER_GROUP_END) != 0;
  uint16_t final_k = (uint16_t)(raw_k & ~QLINQ_WIRE_FRONTIER_GROUP_END);
  if (final_k == 0 || final_k > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return QLINQ_WIRE_INVALID;
  frontier->alias = src[0];
  frontier->group_id = read_u64(src + 1);
  frontier->object_id = read_u64(src + 9);
  frontier->final_k = final_k;
  frontier->group_end = group_end;
  frontier->send_time_ns = read_u64(src + 19);
  frontier->remaining_budget_us = read_budget_u48(src + 27);
  return QLINQ_WIRE_OK;
}
