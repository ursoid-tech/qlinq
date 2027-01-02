#include "transport_wire.h"

#include <limits.h>
#include <string.h>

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

/* canonical RFC 9000 QUIC varints (1, 2, 4, or 8 bytes; max 2^62 - 1) */
static size_t write_varint(uint8_t *dst, uint64_t value) {
  size_t n = qlinq_wire_varint_size(value);
  if (n == 1U) {
    dst[0] = (uint8_t)value;
  } else if (n == 2U) {
    write_u16(dst, (uint16_t)(value | 0x4000U));
  } else if (n == 4U) {
    write_u32(dst, (uint32_t)(value | 0x80000000U));
  } else {
    write_u64(dst, value | (UINT64_C(3) << 62U));
  }
  return n;
}

static qlinq_wire_result_t read_varint(const uint8_t *src, size_t len,
                                       size_t *pos, uint64_t *out) {
  if (*pos >= len)
    return QLINQ_WIRE_NEED_MORE;
  const uint8_t *p = src + *pos;
  uint8_t tag = p[0] >> 6U;
  size_t n = (size_t)1U << tag;
  if (len - *pos < n)
    return QLINQ_WIRE_NEED_MORE;
  uint64_t val;
  if (n == 1U) {
    val = p[0];
  } else if (n == 2U) {
    val = read_u16(p) & 0x3fffU;
  } else if (n == 4U) {
    val = read_u32(p) & 0x3fffffffU;
  } else {
    val = read_u64(p) & QLINQ_WIRE_MAX_VARINT;
  }
  if (n != qlinq_wire_varint_size(val))
    return QLINQ_WIRE_INVALID;
  *out = val;
  *pos += n;
  return QLINQ_WIRE_OK;
}

static qlinq_wire_result_t read_sub_id(const uint8_t *src, size_t len,
                                       size_t *pos, uint64_t *out,
                                       bool allow_zero) {
  qlinq_wire_result_t result = read_varint(src, len, pos, out);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (*out > QLINQ_WIRE_MAX_SUB_ID || (!allow_zero && *out == 0))
    return QLINQ_WIRE_INVALID;
  return QLINQ_WIRE_OK;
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
  return type == QLINQ_WIRE_SUBSCRIBE || type == QLINQ_WIRE_UNSUBSCRIBE ||
         (type >= QLINQ_WIRE_AUTH_REQUEST &&
          type <= QLINQ_WIRE_KEYFRAME_REQUEST) ||
         (type >= QLINQ_WIRE_NACK && type <= QLINQ_WIRE_BLOCK_FRONTIER) ||
         type == QLINQ_WIRE_SUBSCRIBE_REJECT;
}

qlinq_wire_result_t
qlinq_wire_encode_frame_header(uint8_t *dst, size_t capacity, uint8_t type,
                               size_t payload_len, size_t max_payload_len,
                               size_t *written) {
  if (!dst || !written || !qlinq_wire_frame_type_is_known(type))
    return QLINQ_WIRE_INVALID;
  if (payload_len > max_payload_len || payload_len >= (1U << 30))
    return QLINQ_WIRE_TOO_LARGE;
  size_t hdr_len = qlinq_wire_frame_header_size(payload_len);
  if (capacity < hdr_len)
    return QLINQ_WIRE_TOO_LARGE;

  dst[0] = type;
  write_varint(dst + 1U, (uint64_t)payload_len);
  *written = hdr_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_frame(uint8_t *dst, size_t capacity,
                                            uint8_t type, const void *payload,
                                            size_t payload_len,
                                            size_t max_payload_len,
                                            size_t *written) {
  if (!written || (payload_len > 0 && !payload))
    return QLINQ_WIRE_INVALID;
  size_t hdr_len = 0;
  qlinq_wire_result_t result = qlinq_wire_encode_frame_header(
      dst, capacity, type, payload_len, max_payload_len, &hdr_len);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (payload_len > SIZE_MAX - hdr_len || capacity < hdr_len + payload_len)
    return QLINQ_WIRE_TOO_LARGE;
  if (payload_len > 0)
    memcpy(dst + hdr_len, payload, payload_len);
  *written = hdr_len + payload_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_frame(const uint8_t *src, size_t len,
                                            size_t max_payload_len,
                                            qlinq_wire_frame_t *frame) {
  if (!src || !frame)
    return QLINQ_WIRE_INVALID;
  if (len < 2U)
    return QLINQ_WIRE_NEED_MORE;
  uint8_t type = src[0];
  if (!qlinq_wire_frame_type_is_known(type))
    return QLINQ_WIRE_INVALID;
  size_t pos = 1U;
  uint64_t raw_len = 0;
  qlinq_wire_result_t result = read_varint(src, len, &pos, &raw_len);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (raw_len > max_payload_len || raw_len >= (UINT64_C(1) << 30))
    return QLINQ_WIRE_TOO_LARGE;
  size_t payload_len = (size_t)raw_len;
  if (payload_len > SIZE_MAX - pos)
    return QLINQ_WIRE_TOO_LARGE;
  size_t frame_len = pos + payload_len;
  if (len < frame_len)
    return QLINQ_WIRE_NEED_MORE;

  frame->type = type;
  frame->payload = src + pos;
  frame->payload_len = payload_len;
  frame->consumed = frame_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_stream_preface(uint8_t *dst,
                                                     size_t capacity,
                                                     uint8_t stream_type,
                                                     uint64_t sub_id,
                                                     size_t *written) {
  if (!dst || !written || stream_type != QLINQ_WIRE_STREAM_TYPE_RELIABLE ||
      sub_id == 0 || sub_id > QLINQ_WIRE_MAX_SUB_ID)
    return QLINQ_WIRE_INVALID;
  size_t needed = 1U + qlinq_wire_varint_size(sub_id);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = stream_type;
  write_varint(dst + 1U, sub_id);
  *written = needed;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_stream_preface(const uint8_t *src,
                                                     size_t len,
                                                     uint8_t *stream_type,
                                                     uint64_t *sub_id,
                                                     size_t *consumed) {
  if (!src || !stream_type || !sub_id || !consumed)
    return QLINQ_WIRE_INVALID;
  if (len < 2U)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_STREAM_TYPE_RELIABLE)
    return QLINQ_WIRE_INVALID;
  size_t pos = 1U;
  qlinq_wire_result_t result = read_sub_id(src, len, &pos, sub_id, false);
  if (result != QLINQ_WIRE_OK)
    return result;
  *stream_type = src[0];
  *consumed = pos;
  return QLINQ_WIRE_OK;
}

size_t qlinq_wire_reliable_record_header_size(
    const qlinq_wire_reliable_record_t *record, size_t payload_len) {
  if (!record || record->group_id > QLINQ_WIRE_MAX_VARINT ||
      record->object_id > QLINQ_WIRE_MAX_VARINT)
    return 0;
  return 2U + qlinq_wire_varint_size(record->group_id) +
         qlinq_wire_varint_size(record->object_id) +
         qlinq_wire_varint_size((uint64_t)payload_len);
}

qlinq_wire_result_t qlinq_wire_encode_reliable_record_header(
    uint8_t *dst, size_t capacity, const qlinq_wire_reliable_record_t *record,
    size_t payload_len, size_t max_payload_len, size_t *written) {
  if (!dst || !record || !written || record->group_id > QLINQ_WIRE_MAX_VARINT ||
      record->object_id > QLINQ_WIRE_MAX_VARINT)
    return QLINQ_WIRE_INVALID;
  if (payload_len > max_payload_len || payload_len >= (1U << 30))
    return QLINQ_WIRE_TOO_LARGE;
  size_t needed = qlinq_wire_reliable_record_header_size(record, payload_len);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = record->is_keyframe ? QLINQ_WIRE_RELIABLE_FLAG_KEYFRAME : 0U;
  dst[1] = record->priority;
  size_t pos = 2U;
  pos += write_varint(dst + pos, record->group_id);
  pos += write_varint(dst + pos, record->object_id);
  pos += write_varint(dst + pos, (uint64_t)payload_len);
  *written = pos;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_reliable_record(
    const uint8_t *src, size_t len, size_t max_payload_len,
    qlinq_wire_reliable_record_t *record, const uint8_t **payload,
    size_t *payload_len, size_t *consumed) {
  if (!src || !record || !payload || !payload_len || !consumed)
    return QLINQ_WIRE_INVALID;
  if (len < 5U)
    return QLINQ_WIRE_NEED_MORE;
  if ((src[0] & ~QLINQ_WIRE_RELIABLE_FLAG_KEYFRAME) != 0)
    return QLINQ_WIRE_INVALID;
  size_t pos = 2U;
  uint64_t group_id = 0, object_id = 0, raw_len = 0;
  qlinq_wire_result_t result = read_varint(src, len, &pos, &group_id);
  if (result != QLINQ_WIRE_OK)
    return result;
  result = read_varint(src, len, &pos, &object_id);
  if (result != QLINQ_WIRE_OK)
    return result;
  result = read_varint(src, len, &pos, &raw_len);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (raw_len > max_payload_len || raw_len >= (UINT64_C(1) << 30))
    return QLINQ_WIRE_TOO_LARGE;
  size_t body_len = (size_t)raw_len;
  if (body_len > SIZE_MAX - pos)
    return QLINQ_WIRE_TOO_LARGE;
  if (len < pos + body_len)
    return QLINQ_WIRE_NEED_MORE;
  record->is_keyframe = (src[0] & QLINQ_WIRE_RELIABLE_FLAG_KEYFRAME) != 0;
  record->priority = src[1];
  record->group_id = group_id;
  record->object_id = object_id;
  *payload = src + pos;
  *payload_len = body_len;
  *consumed = pos + body_len;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_datagram_type(const uint8_t *src,
                                                    size_t len, uint8_t *type) {
  if (!src || !type)
    return QLINQ_WIRE_INVALID;
  if (len < 1U)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_DATAGRAM_FEC &&
      src[0] != QLINQ_WIRE_DATAGRAM_TELEMETRY)
    return QLINQ_WIRE_INVALID;
  *type = src[0];
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_track(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_track_t *track,
                                            size_t *written) {
  if (!dst || !track || !written || track->sub_id > QLINQ_WIRE_MAX_SUB_ID)
    return QLINQ_WIRE_INVALID;
  size_t name_len = strnlen(track->name, sizeof(track->name));
  if (name_len > QLINQ_WIRE_MAX_TRACK_NAME)
    return QLINQ_WIRE_TOO_LARGE;
  size_t id_len = qlinq_wire_varint_size(track->sub_id);
  size_t needed = id_len + 3U + name_len;
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, track->sub_id);
  dst[pos++] = track->track_type;
  dst[pos++] = track->flags;
  dst[pos++] = (uint8_t)name_len;
  if (name_len > 0)
    memcpy(dst + pos, track->name, name_len);
  *written = needed;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_track(const uint8_t *src, size_t len,
                                            qlinq_wire_track_t *track) {
  if (!src || !track || len < 4U)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  uint64_t sub_id = 0;
  qlinq_wire_result_t result = read_sub_id(src, len, &pos, &sub_id, true);
  if (result != QLINQ_WIRE_OK || len - pos < 3U)
    return QLINQ_WIRE_INVALID;
  uint8_t track_type = src[pos++];
  uint8_t flags = src[pos++];
  size_t name_len = src[pos++];
  if (name_len > QLINQ_WIRE_MAX_TRACK_NAME || len - pos != name_len)
    return QLINQ_WIRE_INVALID;
  memset(track, 0, sizeof(*track));
  track->sub_id = sub_id;
  track->track_type = track_type;
  track->flags = flags;
  if (name_len > 0)
    memcpy(track->name, src + pos, name_len);
  track->name[name_len] = '\0';
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_nack(uint8_t *dst, size_t capacity, uint64_t sub_id,
                       uint8_t flags, uint64_t group_id, uint64_t object_id,
                       const uint16_t *missing, uint16_t missing_count,
                       size_t *written) {
  bool whole_object = (flags & QLINQ_WIRE_NACK_WHOLE_OBJECT) != 0;
  bool rateless = (flags & QLINQ_WIRE_NACK_RATELESS) != 0;
  if (!dst || !written || sub_id == 0 || sub_id > QLINQ_WIRE_MAX_SUB_ID ||
      group_id > QLINQ_WIRE_MAX_VARINT || object_id > QLINQ_WIRE_MAX_VARINT ||
      (flags & ~(QLINQ_WIRE_NACK_WHOLE_OBJECT | QLINQ_WIRE_NACK_RATELESS)) !=
          0 ||
      (rateless ? (!whole_object && missing_count == 0) || missing != NULL
                : (whole_object ? missing_count != 0
                                : (missing_count == 0 || !missing))))
    return QLINQ_WIRE_INVALID;
  if (missing_count > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return QLINQ_WIRE_TOO_LARGE;
  size_t needed = qlinq_wire_varint_size(sub_id) + 1U +
                  qlinq_wire_varint_size(group_id) +
                  qlinq_wire_varint_size(object_id) +
                  qlinq_wire_varint_size(missing_count) +
                  (rateless ? 0U : (size_t)missing_count * 2U);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, sub_id);
  dst[pos++] = flags;
  pos += write_varint(dst + pos, group_id);
  pos += write_varint(dst + pos, object_id);
  pos += write_varint(dst + pos, missing_count);
  if (!rateless) {
    for (size_t i = 0; i < missing_count; i++)
      write_u16(dst + pos + i * 2U, missing[i]);
    pos += (size_t)missing_count * 2U;
  }
  *written = pos;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_nack(const uint8_t *src, size_t len,
                                           qlinq_wire_nack_t *nack) {
  if (!src || !nack || len < 5U)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  uint64_t sub_id = 0, group_id = 0, object_id = 0, raw_count = 0;
  if (read_sub_id(src, len, &pos, &sub_id, false) != QLINQ_WIRE_OK ||
      pos >= len)
    return QLINQ_WIRE_INVALID;
  uint8_t flags = src[pos++];
  if ((flags & ~(QLINQ_WIRE_NACK_WHOLE_OBJECT | QLINQ_WIRE_NACK_RATELESS)) != 0)
    return QLINQ_WIRE_INVALID;
  if (read_varint(src, len, &pos, &group_id) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &object_id) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &raw_count) != QLINQ_WIRE_OK)
    return QLINQ_WIRE_INVALID;
  if (raw_count > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return QLINQ_WIRE_TOO_LARGE;
  uint16_t count = (uint16_t)raw_count;
  bool whole_object = (flags & QLINQ_WIRE_NACK_WHOLE_OBJECT) != 0;
  bool rateless = (flags & QLINQ_WIRE_NACK_RATELESS) != 0;
  if (rateless ? (!whole_object && count == 0)
               : (whole_object ? count != 0 : count == 0))
    return QLINQ_WIRE_INVALID;
  if (len - pos != (rateless ? 0U : (size_t)count * 2U))
    return QLINQ_WIRE_INVALID;
  nack->sub_id = sub_id;
  nack->flags = flags;
  nack->group_id = group_id;
  nack->object_id = object_id;
  nack->missing_count = count;
  nack->encoded_indices = rateless ? NULL : src + pos;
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

/* unified compact fec datagram header:
 * 0: type (0x01)
 * 1: flags (low 5 fec flags | group_present 0x20 | time_mode 0xc0)
 * 2: priority (0..255)
 * 3: path_id (0..255)
 * 4..11: send_time_ns (u64)
 * 12..15: elapsed (u32) or short elapsed+budget (u16+u16)
 * 16..21: optional long_budget (u48, only when time_mode == 0xc0)
 * next: varint sub_id (0 for flexicast, 1..2^30-1 for unicast)
 * next: varint object_id (full u64)
 * next: optional varint group_id (omitted when 0; full u64)
 * next: 24-bit geometry word + optional 6/8-byte extended geometry */
#define FEC_FLAG_GROUP 0x20U
#define FEC_TIME_SHORT 0x40U
#define FEC_TIME_UNLIMITED 0x80U
#define FEC_TIME_LONG 0xc0U
#define FEC_TIME_MASK 0xc0U
#define FEC_FIXED_PREFIX 16U

static bool short_budget_fits(uint64_t elapsed_us, uint64_t budget_us) {
  return elapsed_us <= UINT16_MAX && budget_us != 0 &&
         (budget_us == QLINQ_WIRE_BUDGET_EXPIRED ||
          budget_us < UINT16_MAX - elapsed_us);
}

static uint8_t fec_time_mode(const qlinq_wire_fec_header_t *h) {
  if (!h->remaining_budget_us)
    return 0;
  if (h->remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
    return FEC_TIME_UNLIMITED;
  uint64_t elapsed = h->origin_time_ns && h->send_time_ns > h->origin_time_ns
                         ? (h->send_time_ns - h->origin_time_ns) / 1000U
                         : 0;
  if (!h->long_budget && short_budget_fits(elapsed, h->remaining_budget_us))
    return FEC_TIME_SHORT;
  return FEC_TIME_LONG;
}

static bool fec_extended(const qlinq_wire_fec_header_t *h) {
  if (h->prev_block_k > 1U)
    return true;
  if (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK)
    return h->symbol_index != 0;
  uint32_t orig =
      ((h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) && h->original_size == 0)
          ? (uint32_t)h->symbol_size * h->data_symbols
          : h->original_size;
  return h->data_symbols != 1U || h->total_symbols > 32U ||
         orig != h->symbol_size ||
         (h->wire_payload_size && h->wire_payload_size != h->symbol_size);
}

static bool fec_geometry_valid(const qlinq_wire_fec_header_t *h) {
  if (!h || h->sub_id > QLINQ_WIRE_MAX_SUB_ID ||
      h->group_id > QLINQ_WIRE_MAX_VARINT ||
      h->object_id > QLINQ_WIRE_MAX_VARINT || h->symbol_size > 2047U ||
      h->total_symbols > 1024U || h->symbol_index >= 1024U ||
      h->prev_block_k > 1024U || !qlinq_wire_fec_payload_size(h))
    return false;
  if (!(h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED))
    return h->prev_block_k == 0;
  if (h->original_size != 0 &&
      h->original_size != (uint32_t)h->symbol_size * h->data_symbols)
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
  if (!fec_geometry_valid(h))
    return 0;
  size_t size = FEC_FIXED_PREFIX + 3U + qlinq_wire_varint_size(h->sub_id) +
                qlinq_wire_varint_size(h->object_id);
  if (h->group_id)
    size += qlinq_wire_varint_size(h->group_id);
  if (fec_time_mode(h) == FEC_TIME_LONG)
    size += 6U;
  if (fec_extended(h))
    size += (h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) ? 6U : 8U;
  return size;
}

static qlinq_wire_result_t stamp_fec(uint8_t *p, uint64_t send_ns,
                                     uint64_t elapsed_ns, uint64_t budget) {
  uint8_t mode = p[1] & FEC_TIME_MASK;
  uint32_t elapsed = encode_origin_elapsed_u32(elapsed_ns);
  if (mode == FEC_TIME_SHORT) {
    if (!short_budget_fits(elapsed, budget))
      return QLINQ_WIRE_INVALID;
    write_u16(p + 12U, (uint16_t)elapsed);
    write_u16(p + 14U, (uint16_t)budget);
  } else {
    if (mode == FEC_TIME_LONG) {
      if (!budget || budget == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
        return QLINQ_WIRE_INVALID;
      write_budget_u48(p + FEC_FIXED_PREFIX, budget);
    } else if (budget != (mode == FEC_TIME_UNLIMITED
                              ? QLINQ_WIRE_BUDGET_EXPLICIT_NONE
                              : 0)) {
      return QLINQ_WIRE_INVALID;
    }
    write_u32(p + 12U, elapsed);
  }
  write_u64(p + 4U, send_ns);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_fec_header(uint8_t *dst, size_t capacity,
                             const qlinq_wire_fec_header_t *header) {
  if (!dst || !header || (header->flags & ~QLINQ_WIRE_FEC_FLAGS_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;
  qlinq_wire_fec_header_t norm = *header;
  if (norm.is_keyframe)
    norm.flags |= QLINQ_WIRE_FEC_FLAG_KEYFRAME;
  size_t width = qlinq_wire_fec_header_size(&norm);
  if (width == 0)
    return QLINQ_WIRE_INVALID;
  if (capacity < width)
    return QLINQ_WIRE_TOO_LARGE;
  uint64_t origin_ns =
      norm.origin_time_ns != 0 ? norm.origin_time_ns : norm.send_time_ns;
  if (norm.send_time_ns != 0 && origin_ns > norm.send_time_ns)
    return QLINQ_WIRE_INVALID;

  uint8_t time_mode = fec_time_mode(&norm);
  dst[0] = QLINQ_WIRE_DATAGRAM_FEC;
  dst[1] =
      (uint8_t)(norm.flags | time_mode | (norm.group_id ? FEC_FLAG_GROUP : 0U));
  dst[2] = norm.priority;
  dst[3] = norm.path_id;
  size_t pos = FEC_FIXED_PREFIX + (time_mode == FEC_TIME_LONG ? 6U : 0U);
  pos += write_varint(dst + pos, norm.sub_id);
  pos += write_varint(dst + pos, norm.object_id);
  if (norm.group_id)
    pos += write_varint(dst + pos, norm.group_id);
  bool ext = fec_extended(&norm);
  bool open = (norm.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
  uint32_t field = (ext || open) ? norm.wire_payload_size
                                 : ((uint32_t)(norm.total_symbols - 1U) << 5U) |
                                       norm.symbol_index;
  uint32_t word = ((uint32_t)norm.symbol_size << 13U) | (field << 2U) |
                  (ext ? 1U : (uint32_t)norm.prev_block_k << 1U);
  dst[pos++] = (uint8_t)(word >> 16U);
  write_u16(dst + pos, (uint16_t)word);
  pos += 2U;
  if (ext) {
    uint32_t counts = open ? 0U
                           : ((uint32_t)(norm.data_symbols - 1U) << 20U) |
                                 ((uint32_t)(norm.total_symbols - 1U) << 10U);
    write_u32(dst + pos, counts | norm.symbol_index);
    if (norm.flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED)
      write_u16(dst + pos + 4U, norm.prev_block_k);
    else
      write_u32(dst + pos + 4U, norm.original_size);
  }
  uint64_t elapsed_ns = (origin_ns != 0 && norm.send_time_ns > origin_ns)
                            ? norm.send_time_ns - origin_ns
                            : 0U;
  return stamp_fec(dst, norm.send_time_ns, elapsed_ns,
                   norm.remaining_budget_us);
}

qlinq_wire_fec_header_t
qlinq_wire_fec_symbol_header(qlinq_wire_fec_header_t header) {
  if ((header.flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) &&
      !(header.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK)) {
    if (header.original_size == 0)
      header.original_size = (uint32_t)header.symbol_size * header.data_symbols;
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
  if (!symbol || !payload_size || !width || width > capacity ||
      payload_size > capacity - width ||
      qlinq_wire_encode_fec_header(dst, capacity, &header) != QLINQ_WIRE_OK)
    return 0;
  memcpy(dst + width, symbol, payload_size);
  if (header_size)
    *header_size = width;
  return width + payload_size;
}

qlinq_wire_result_t qlinq_wire_decode_fec_header(const uint8_t *src, size_t len,
                                                 qlinq_wire_fec_header_t *h) {
  if (!src || !h)
    return QLINQ_WIRE_INVALID;
  if (len < 1U)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_DATAGRAM_FEC)
    return QLINQ_WIRE_INVALID;
  if (len < QLINQ_WIRE_FEC_HEADER_BASE_SIZE)
    return QLINQ_WIRE_NEED_MORE;
  *h = (qlinq_wire_fec_header_t){
      .flags = src[1] & QLINQ_WIRE_FEC_FLAGS_KNOWN,
      .is_keyframe = (src[1] & QLINQ_WIRE_FEC_FLAG_KEYFRAME) != 0,
      .priority = src[2],
      .path_id = src[3],
      .send_time_ns = read_u64(src + 4U)};
  size_t pos = FEC_FIXED_PREFIX;
  uint8_t mode = src[1] & FEC_TIME_MASK;
  uint64_t elapsed_ns = 0;
  if (mode == FEC_TIME_SHORT) {
    uint16_t elapsed_us = read_u16(src + 12U);
    elapsed_ns = (uint64_t)elapsed_us * 1000U;
    uint16_t budget = read_u16(src + 14U);
    h->remaining_budget_us =
        budget == UINT16_MAX ? QLINQ_WIRE_BUDGET_EXPIRED : budget;
    if (!short_budget_fits(elapsed_us, h->remaining_budget_us))
      return QLINQ_WIRE_INVALID;
  } else {
    if (!decode_origin_elapsed_u32(read_u32(src + 12U), &elapsed_ns))
      return QLINQ_WIRE_INVALID;
    if (mode == FEC_TIME_LONG) {
      if (len - pos < 6U)
        return QLINQ_WIRE_NEED_MORE;
      h->long_budget = true;
      h->remaining_budget_us = read_budget_u48(src + pos);
      if (!h->remaining_budget_us ||
          h->remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE)
        return QLINQ_WIRE_INVALID;
      pos += 6U;
    } else if (mode == FEC_TIME_UNLIMITED) {
      h->remaining_budget_us = QLINQ_WIRE_BUDGET_EXPLICIT_NONE;
    }
  }
  if (elapsed_ns > h->send_time_ns)
    return QLINQ_WIRE_INVALID;
  h->origin_time_ns = h->send_time_ns - elapsed_ns;

  qlinq_wire_result_t result = read_sub_id(src, len, &pos, &h->sub_id, true);
  if (result != QLINQ_WIRE_OK)
    return result;
  result = read_varint(src, len, &pos, &h->object_id);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (src[1] & FEC_FLAG_GROUP) {
    result = read_varint(src, len, &pos, &h->group_id);
    if (result != QLINQ_WIRE_OK)
      return result;
    if (!h->group_id)
      return QLINQ_WIRE_INVALID;
  }
  if (len - pos < 3U)
    return QLINQ_WIRE_NEED_MORE;
  uint32_t word = ((uint32_t)src[pos] << 16U) | read_u16(src + pos + 1U);
  pos += 3U;
  h->symbol_size = (uint16_t)(word >> 13U);
  uint16_t field = (uint16_t)((word >> 2U) & 0x7ffU);
  bool framed = (h->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0;
  bool open = (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
  if (word & 1U) {
    size_t extra = framed ? 6U : 8U;
    if (len - pos < extra)
      return QLINQ_WIRE_NEED_MORE;
    uint32_t counts = read_u32(src + pos);
    if ((word & 2U) || (counts >> 30U) || (open && (counts >> 10U)))
      return QLINQ_WIRE_INVALID;
    h->wire_payload_size = field;
    h->symbol_index = (uint16_t)(counts & 0x3ffU);
    if (!open) {
      h->total_symbols = (uint16_t)(((counts >> 10U) & 0x3ffU) + 1U);
      h->data_symbols = (uint16_t)((counts >> 20U) + 1U);
    }
    if (framed) {
      h->prev_block_k = read_u16(src + pos + 4U);
      h->original_size = (uint32_t)h->symbol_size * h->data_symbols;
    } else {
      h->original_size = read_u32(src + pos + 4U);
    }
  } else {
    h->prev_block_k = (uint16_t)((word >> 1U) & 1U);
    if (open) {
      h->wire_payload_size = field;
    } else {
      if (field >= 1024U)
        return QLINQ_WIRE_INVALID;
      h->data_symbols = 1U;
      h->total_symbols = (uint16_t)((field >> 5U) + 1U);
      h->symbol_index = (uint16_t)(field & 31U);
      h->original_size = h->symbol_size;
      h->wire_payload_size = framed ? h->symbol_size : 0U;
    }
  }
  if (!fec_geometry_valid(h) || fec_extended(h) != ((word & 1U) != 0))
    return QLINQ_WIRE_INVALID;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_stamp_fec_deadline(uint8_t *packet, size_t len,
                                                  uint64_t origin_time_ns,
                                                  uint64_t expires_at_ns,
                                                  bool explicit_unlimited,
                                                  uint64_t send_time_ns) {
  qlinq_wire_fec_header_t h;
  qlinq_wire_result_t result = qlinq_wire_decode_fec_header(packet, len, &h);
  if (result != QLINQ_WIRE_OK)
    return result;
  uint64_t eff_origin_ns =
      (origin_time_ns != 0 && origin_time_ns <= send_time_ns) ? origin_time_ns
                                                              : send_time_ns;
  uint64_t write_budget = qlinq_wire_budget_from_deadline(
      send_time_ns, expires_at_ns, explicit_unlimited);
  uint64_t elapsed_ns = (eff_origin_ns != 0 && send_time_ns > eff_origin_ns)
                            ? send_time_ns - eff_origin_ns
                            : 0U;
  return stamp_fec(packet, send_time_ns, elapsed_ns, write_budget);
}

qlinq_wire_result_t
qlinq_wire_encode_telemetry(uint8_t *dst, size_t capacity,
                            const qlinq_wire_telemetry_t *telemetry) {
  if (!dst || !telemetry)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_TELEMETRY_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = QLINQ_WIRE_DATAGRAM_TELEMETRY;
  dst[1] = telemetry->path_id;
  write_u64(dst + 2U, telemetry->send_time_ns);
  write_u64(dst + 10U, telemetry->recv_time_ns);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_telemetry(const uint8_t *src, size_t len,
                            qlinq_wire_telemetry_t *telemetry) {
  if (!src || !telemetry)
    return QLINQ_WIRE_INVALID;
  if (len < 1U)
    return QLINQ_WIRE_NEED_MORE;
  if (src[0] != QLINQ_WIRE_DATAGRAM_TELEMETRY)
    return QLINQ_WIRE_INVALID;
  if (len != QLINQ_WIRE_TELEMETRY_SIZE)
    return QLINQ_WIRE_INVALID;
  telemetry->path_id = src[1];
  telemetry->send_time_ns = read_u64(src + 2U);
  telemetry->recv_time_ns = read_u64(src + 10U);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_hello(uint8_t *dst, size_t capacity,
                                            const qlinq_wire_hello_t *hello,
                                            size_t *written) {
  if (!dst || !hello || !written || hello->role > QLINQ_WIRE_ROLE_SERVER ||
      hello->max_paths == 0 || hello->max_subscriptions == 0 ||
      hello->max_datagram_size == 0 || hello->max_reliable_object_size == 0 ||
      hello->max_fec_object_size == 0 ||
      (hello->capabilities & ~QLINQ_WIRE_CAP_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;

  const struct {
    uint64_t key;
    uint64_t val;
    bool present;
  } params[] = {
      {QLINQ_WIRE_HELLO_PARAM_FEATURES, hello->capabilities,
       hello->capabilities != 0},
      {QLINQ_WIRE_HELLO_PARAM_MAX_PATHS, hello->max_paths, true},
      {QLINQ_WIRE_HELLO_PARAM_MAX_RELIABLE_OBJECT_SIZE,
       hello->max_reliable_object_size, true},
      {QLINQ_WIRE_HELLO_PARAM_MAX_FEC_OBJECT_SIZE, hello->max_fec_object_size,
       true},
      {QLINQ_WIRE_HELLO_PARAM_MAX_SUBSCRIPTIONS, hello->max_subscriptions,
       true},
      {QLINQ_WIRE_HELLO_PARAM_MAX_DATAGRAM_SIZE, hello->max_datagram_size,
       true},
  };
  size_t count = 0;
  size_t needed = 1U;
  for (size_t i = 0; i < sizeof(params) / sizeof(params[0]); i++) {
    if (!params[i].present)
      continue;
    count++;
    needed += qlinq_wire_varint_size(params[i].key) +
              qlinq_wire_varint_size(params[i].val);
  }
  needed += qlinq_wire_varint_size(count);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;

  size_t pos = 0;
  dst[pos++] = hello->role;
  pos += write_varint(dst + pos, count);
  for (size_t i = 0; i < sizeof(params) / sizeof(params[0]); i++) {
    if (!params[i].present)
      continue;
    pos += write_varint(dst + pos, params[i].key);
    pos += write_varint(dst + pos, params[i].val);
  }
  *written = pos;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_hello(const uint8_t *src, size_t len,
                                            qlinq_wire_hello_t *hello) {
  if (!src || !hello || len < 2U)
    return QLINQ_WIRE_INVALID;
  uint8_t role = src[0];
  if (role > QLINQ_WIRE_ROLE_SERVER)
    return QLINQ_WIRE_INVALID;
  size_t pos = 1U;
  uint64_t count = 0;
  if (read_varint(src, len, &pos, &count) != QLINQ_WIRE_OK || count > 64U)
    return QLINQ_WIRE_INVALID;

  memset(hello, 0, sizeof(*hello));
  hello->role = role;
  uint64_t prev_key = 0;
  bool have_prev = false;
  uint32_t required_seen = 0;
  for (uint64_t i = 0; i < count; i++) {
    uint64_t key = 0, val = 0;
    if (read_varint(src, len, &pos, &key) != QLINQ_WIRE_OK ||
        read_varint(src, len, &pos, &val) != QLINQ_WIRE_OK)
      return QLINQ_WIRE_INVALID;
    if (key == 0 || (have_prev && key <= prev_key))
      return QLINQ_WIRE_INVALID;
    prev_key = key;
    have_prev = true;
    switch (key) {
    case QLINQ_WIRE_HELLO_PARAM_FEATURES:
      hello->capabilities = (uint32_t)(val & QLINQ_WIRE_CAP_KNOWN);
      break;
    case QLINQ_WIRE_HELLO_PARAM_MAX_PATHS:
      if (val == 0 || val > UINT16_MAX)
        return QLINQ_WIRE_INVALID;
      hello->max_paths = (uint16_t)val;
      required_seen |= 1U << 0;
      break;
    case QLINQ_WIRE_HELLO_PARAM_MAX_RELIABLE_OBJECT_SIZE:
      if (val == 0 || val > UINT32_MAX)
        return QLINQ_WIRE_INVALID;
      hello->max_reliable_object_size = (uint32_t)val;
      required_seen |= 1U << 1;
      break;
    case QLINQ_WIRE_HELLO_PARAM_MAX_FEC_OBJECT_SIZE:
      if (val == 0 || val > UINT32_MAX)
        return QLINQ_WIRE_INVALID;
      hello->max_fec_object_size = (uint32_t)val;
      required_seen |= 1U << 2;
      break;
    case QLINQ_WIRE_HELLO_PARAM_MAX_SUBSCRIPTIONS:
      if (val == 0 || val > UINT16_MAX)
        return QLINQ_WIRE_INVALID;
      hello->max_subscriptions = (uint16_t)val;
      required_seen |= 1U << 3;
      break;
    case QLINQ_WIRE_HELLO_PARAM_MAX_DATAGRAM_SIZE:
      if (val == 0 || val > UINT16_MAX)
        return QLINQ_WIRE_INVALID;
      hello->max_datagram_size = (uint16_t)val;
      required_seen |= 1U << 4;
      break;
    default:
      /* even keys are required; odd keys are optional and skipped */
      if ((key & 1U) == 0)
        return QLINQ_WIRE_INVALID;
      break;
    }
  }
  if (pos != len || required_seen != 0x1fU)
    return QLINQ_WIRE_INVALID;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_flexicast_bind(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_flexicast_bind_t *bind,
                                 size_t *written) {
  if (!dst || !bind || !written || bind->sub_id == 0 ||
      bind->sub_id > QLINQ_WIRE_MAX_SUB_ID || bind->flow_id == 0 ||
      bind->key_epoch == 0 || bind->ack_path_id == 0)
    return QLINQ_WIRE_INVALID;
  size_t needed = qlinq_wire_varint_size(bind->sub_id) + 8U +
                  qlinq_wire_varint_size(bind->key_epoch) +
                  qlinq_wire_varint_size(bind->ack_path_id);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, bind->sub_id);
  write_u64(dst + pos, bind->flow_id);
  pos += 8U;
  pos += write_varint(dst + pos, bind->key_epoch);
  pos += write_varint(dst + pos, bind->ack_path_id);
  *written = pos;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_flexicast_bind(const uint8_t *src, size_t len,
                                 qlinq_wire_flexicast_bind_t *bind) {
  if (!src || !bind)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  uint64_t sub_id = 0, epoch = 0, ack_path = 0;
  if (read_sub_id(src, len, &pos, &sub_id, false) != QLINQ_WIRE_OK ||
      len - pos < 8U)
    return QLINQ_WIRE_INVALID;
  uint64_t flow_id = read_u64(src + pos);
  pos += 8U;
  if (read_varint(src, len, &pos, &epoch) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &ack_path) != QLINQ_WIRE_OK || pos != len)
    return QLINQ_WIRE_INVALID;
  if (flow_id == 0 || epoch == 0 || epoch > UINT32_MAX || ack_path == 0 ||
      ack_path > UINT32_MAX)
    return QLINQ_WIRE_INVALID;
  bind->sub_id = sub_id;
  bind->flow_id = flow_id;
  bind->key_epoch = (uint32_t)epoch;
  bind->ack_path_id = (uint32_t)ack_path;
  return QLINQ_WIRE_OK;
}

static qlinq_wire_result_t encode_sub_u64_u64(uint8_t *dst, size_t capacity,
                                              uint64_t sub_id, uint64_t a,
                                              uint64_t b, size_t *written) {
  if (!dst || !written || sub_id == 0 || sub_id > QLINQ_WIRE_MAX_SUB_ID ||
      a > QLINQ_WIRE_MAX_VARINT || b > QLINQ_WIRE_MAX_VARINT)
    return QLINQ_WIRE_INVALID;
  size_t needed = qlinq_wire_varint_size(sub_id) + qlinq_wire_varint_size(a) +
                  qlinq_wire_varint_size(b);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, sub_id);
  pos += write_varint(dst + pos, a);
  pos += write_varint(dst + pos, b);
  *written = pos;
  return QLINQ_WIRE_OK;
}

static qlinq_wire_result_t decode_sub_u64_u64(const uint8_t *src, size_t len,
                                              uint64_t *sub_id, uint64_t *a,
                                              uint64_t *b) {
  if (!src || !sub_id || !a || !b)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  if (read_sub_id(src, len, &pos, sub_id, false) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, a) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, b) != QLINQ_WIRE_OK || pos != len)
    return QLINQ_WIRE_INVALID;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_track_end(uint8_t *dst, size_t capacity,
                            const qlinq_wire_track_end_t *end,
                            size_t *written) {
  if (!end)
    return QLINQ_WIRE_INVALID;
  return encode_sub_u64_u64(dst, capacity, end->sub_id, end->group_id,
                            end->final_object_id, written);
}

qlinq_wire_result_t qlinq_wire_decode_track_end(const uint8_t *src, size_t len,
                                                qlinq_wire_track_end_t *end) {
  if (!end)
    return QLINQ_WIRE_INVALID;
  return decode_sub_u64_u64(src, len, &end->sub_id, &end->group_id,
                            &end->final_object_id);
}

qlinq_wire_result_t qlinq_wire_encode_track_checkpoint(
    uint8_t *dst, size_t capacity,
    const qlinq_wire_track_checkpoint_t *checkpoint, size_t *written) {
  if (!dst || !checkpoint || !written || checkpoint->sub_id == 0 ||
      checkpoint->sub_id > QLINQ_WIRE_MAX_SUB_ID ||
      checkpoint->group_id > QLINQ_WIRE_MAX_VARINT ||
      checkpoint->final_object_id > QLINQ_WIRE_MAX_VARINT ||
      (checkpoint->flags & ~QLINQ_WIRE_CHECKPOINT_BASELINE) != 0 ||
      checkpoint->first_object_id > checkpoint->final_object_id)
    return QLINQ_WIRE_INVALID;
  size_t needed = qlinq_wire_varint_size(checkpoint->sub_id) + 1U +
                  qlinq_wire_varint_size(checkpoint->group_id) +
                  qlinq_wire_varint_size(checkpoint->first_object_id) +
                  qlinq_wire_varint_size(checkpoint->final_object_id);
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, checkpoint->sub_id);
  dst[pos++] = checkpoint->flags;
  pos += write_varint(dst + pos, checkpoint->group_id);
  pos += write_varint(dst + pos, checkpoint->first_object_id);
  pos += write_varint(dst + pos, checkpoint->final_object_id);
  *written = pos;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint(const uint8_t *src, size_t len,
                                   qlinq_wire_track_checkpoint_t *checkpoint) {
  if (!src || !checkpoint)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  uint64_t sub_id = 0, group_id = 0, first_id = 0, final_id = 0;
  if (read_sub_id(src, len, &pos, &sub_id, false) != QLINQ_WIRE_OK ||
      pos >= len)
    return QLINQ_WIRE_INVALID;
  uint8_t flags = src[pos++];
  if ((flags & ~QLINQ_WIRE_CHECKPOINT_BASELINE) != 0)
    return QLINQ_WIRE_INVALID;
  if (read_varint(src, len, &pos, &group_id) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &first_id) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &final_id) != QLINQ_WIRE_OK || pos != len ||
      first_id > final_id)
    return QLINQ_WIRE_INVALID;
  checkpoint->sub_id = sub_id;
  checkpoint->flags = flags;
  checkpoint->group_id = group_id;
  checkpoint->first_object_id = first_id;
  checkpoint->final_object_id = final_id;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_encode_track_checkpoint_ack(
    uint8_t *dst, size_t capacity, const qlinq_wire_track_checkpoint_ack_t *ack,
    size_t *written) {
  if (!ack)
    return QLINQ_WIRE_INVALID;
  return encode_sub_u64_u64(dst, capacity, ack->sub_id, ack->group_id,
                            ack->final_object_id, written);
}

qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint_ack(const uint8_t *src, size_t len,
                                       qlinq_wire_track_checkpoint_ack_t *ack) {
  if (!ack)
    return QLINQ_WIRE_INVALID;
  return decode_sub_u64_u64(src, len, &ack->sub_id, &ack->group_id,
                            &ack->final_object_id);
}

qlinq_wire_result_t
qlinq_wire_encode_object_retire(uint8_t *dst, size_t capacity,
                                const qlinq_wire_object_retire_t *retire,
                                size_t *written) {
  if (!retire)
    return QLINQ_WIRE_INVALID;
  return encode_sub_u64_u64(dst, capacity, retire->sub_id, retire->group_id,
                            retire->object_id, written);
}

qlinq_wire_result_t
qlinq_wire_decode_object_retire(const uint8_t *src, size_t len,
                                qlinq_wire_object_retire_t *retire) {
  if (!retire)
    return QLINQ_WIRE_INVALID;
  return decode_sub_u64_u64(src, len, &retire->sub_id, &retire->group_id,
                            &retire->object_id);
}

qlinq_wire_result_t
qlinq_wire_encode_block_frontier(uint8_t *dst, size_t capacity,
                                 const qlinq_wire_block_frontier_t *frontier,
                                 size_t *written) {
  if (!dst || !frontier || !written || frontier->sub_id == 0 ||
      frontier->sub_id > QLINQ_WIRE_MAX_SUB_ID ||
      frontier->group_id > QLINQ_WIRE_MAX_VARINT ||
      frontier->object_id > QLINQ_WIRE_MAX_VARINT || frontier->final_k == 0 ||
      frontier->final_k > 1024U)
    return QLINQ_WIRE_INVALID;
  size_t needed = qlinq_wire_varint_size(frontier->sub_id) +
                  qlinq_wire_varint_size(frontier->group_id) +
                  qlinq_wire_varint_size(frontier->object_id) + 16U;
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, frontier->sub_id);
  pos += write_varint(dst + pos, frontier->group_id);
  pos += write_varint(dst + pos, frontier->object_id);
  uint16_t raw = frontier->final_k |
                 (frontier->group_end ? QLINQ_WIRE_FRONTIER_GROUP_END : 0U);
  write_u16(dst + pos, raw);
  write_u64(dst + pos + 2U, frontier->send_time_ns);
  write_budget_u48(dst + pos + 10U, frontier->remaining_budget_us);
  *written = pos + 16U;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_block_frontier(const uint8_t *src, size_t len,
                                 qlinq_wire_block_frontier_t *frontier) {
  if (!src || !frontier)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  uint64_t sub_id = 0, group_id = 0, object_id = 0;
  if (read_sub_id(src, len, &pos, &sub_id, false) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &group_id) != QLINQ_WIRE_OK ||
      read_varint(src, len, &pos, &object_id) != QLINQ_WIRE_OK ||
      len - pos != 16U)
    return QLINQ_WIRE_INVALID;
  uint16_t raw = read_u16(src + pos);
  uint16_t final_k = raw & (uint16_t)~QLINQ_WIRE_FRONTIER_GROUP_END;
  if (final_k == 0 || final_k > 1024U)
    return QLINQ_WIRE_INVALID;
  frontier->sub_id = sub_id;
  frontier->group_id = group_id;
  frontier->object_id = object_id;
  frontier->final_k = final_k;
  frontier->group_end = (raw & QLINQ_WIRE_FRONTIER_GROUP_END) != 0;
  frontier->send_time_ns = read_u64(src + pos + 2U);
  frontier->remaining_budget_us = read_budget_u48(src + pos + 10U);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_subscribe_reject(uint8_t *dst, size_t capacity,
                                   const qlinq_wire_subscribe_reject_t *reject,
                                   size_t *written) {
  if (!dst || !reject || !written || reject->sub_id == 0 ||
      reject->sub_id > QLINQ_WIRE_MAX_SUB_ID ||
      reject->reason > QLINQ_WIRE_REJECT_REVOKED)
    return QLINQ_WIRE_INVALID;
  size_t needed = qlinq_wire_varint_size(reject->sub_id) + 1U;
  if (capacity < needed)
    return QLINQ_WIRE_TOO_LARGE;
  size_t pos = write_varint(dst, reject->sub_id);
  dst[pos] = reject->reason;
  *written = pos + 1U;
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_subscribe_reject(const uint8_t *src, size_t len,
                                   qlinq_wire_subscribe_reject_t *reject) {
  if (!src || !reject)
    return QLINQ_WIRE_INVALID;
  size_t pos = 0;
  uint64_t sub_id = 0;
  if (read_sub_id(src, len, &pos, &sub_id, false) != QLINQ_WIRE_OK ||
      len - pos != 1U || src[pos] > QLINQ_WIRE_REJECT_REVOKED)
    return QLINQ_WIRE_INVALID;
  reject->sub_id = sub_id;
  reject->reason = src[pos];
  return QLINQ_WIRE_OK;
}
