#include "transport_wire.h"

#include <limits.h>
#include <string.h>

#define QLINQ_WIRE_MAGIC_0 0x51U
#define QLINQ_WIRE_MAGIC_1 0x4cU

static const uint8_t reserved_zero[14] = {0};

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
                        size_t *size, size_t header_size) {
  if (!cursor || !cursor->data || !data || !size ||
      cursor->remaining < header_size)
    return false;
  size_t length = read_u16(cursor->data);
  if (length > cursor->remaining - header_size ||
      memcmp(cursor->data + 2, reserved_zero, header_size - 2U) != 0)
    return false;
  *data = cursor->data + header_size;
  *size = length;
  cursor->data += header_size + length;
  cursor->remaining -= header_size + length;
  return true;
}

bool qlinq_wire_next_record(qlinq_wire_cursor_t *cursor, const uint8_t **data,
                            size_t *size) {
  return next_record(cursor, data, size, 2U);
}

void qlinq_wire_write_subrecord_header(uint8_t *dst, uint16_t record_len) {
  write_u16(dst, record_len);
  memset(dst + 2, 0, 6);
}

bool qlinq_wire_next_subrecord(qlinq_wire_cursor_t *cursor,
                               const uint8_t **data, size_t *size) {
  return next_record(cursor, data, size, QLINQ_WIRE_SUBRECORD_HEADER_SIZE);
}

bool qlinq_wire_frame_type_is_known(uint8_t type) {
  return type >= QLINQ_WIRE_SUBSCRIBE && type <= QLINQ_WIRE_BLOCK_FRONTIER;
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
  memset(dst + 3, 0, 6);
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
  if (len < hdr_len || memcmp(src + 3, reserved_zero, 6) != 0)
    return QLINQ_WIRE_INVALID;
  uint16_t content_len = read_u16(src + 1);
  if (content_len > len - hdr_len)
    return QLINQ_WIRE_INVALID;
  memset(frame, 0, sizeof(*frame));
  frame->kind = kind;
  frame->subblock = subblock;
  frame->content_len = content_len;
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

qlinq_wire_result_t
qlinq_wire_encode_fec_header(uint8_t *dst, size_t capacity,
                             const qlinq_wire_fec_header_t *header) {
  if (!dst || !header || (header->flags & ~QLINQ_WIRE_FEC_FLAGS_KNOWN) != 0)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_FEC_HEADER_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = QLINQ_WIRE_MAGIC_0;
  dst[1] = QLINQ_WIRE_MAGIC_1;
  dst[2] = QLINQ_WIRE_VERSION;
  dst[3] = QLINQ_WIRE_DATAGRAM_FEC;
  dst[4] = header->alias;
  dst[5] = header->flags;
  if (header->is_keyframe)
    dst[5] |= QLINQ_WIRE_FEC_FLAG_KEYFRAME;
  dst[6] = header->priority;
  dst[7] = header->path_id;
  write_u64(dst + 8, header->group_id);
  write_u64(dst + 16, header->object_id);
  write_u16(dst + 24, header->symbol_index);
  write_u16(dst + 26, header->total_symbols);
  write_u16(dst + 28, header->data_symbols);
  write_u16(dst + 30, header->symbol_size);
  write_u32(dst + 32, header->original_size);
  write_u64(dst + 36, header->send_time_ns);
  write_u16(dst + 44, header->wire_payload_size);
  write_u16(dst + 46, header->prev_block_k);
  memset(dst + 48, 0, 10); /* reserved remaining budget and origin elapsed */
  return QLINQ_WIRE_OK;
}

size_t qlinq_wire_write_fec_symbol(uint8_t *dst, size_t capacity,
                                   qlinq_wire_fec_header_t header,
                                   const uint8_t *symbol) {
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
  size_t payload_size = qlinq_wire_fec_payload_size(&header);
  size_t packet_size = QLINQ_WIRE_FEC_HEADER_SIZE + payload_size;
  if (!symbol || !payload_size || packet_size > capacity ||
      qlinq_wire_encode_fec_header(dst, capacity, &header) != QLINQ_WIRE_OK)
    return 0;
  memcpy(dst + QLINQ_WIRE_FEC_HEADER_SIZE, symbol, payload_size);
  return packet_size;
}

qlinq_wire_result_t
qlinq_wire_decode_fec_header(const uint8_t *src, size_t len,
                             qlinq_wire_fec_header_t *header) {
  if (!header)
    return QLINQ_WIRE_INVALID;
  qlinq_wire_result_t result =
      check_envelope(src, len, QLINQ_WIRE_DATAGRAM_FEC);
  if (result != QLINQ_WIRE_OK)
    return result;
  if (len < QLINQ_WIRE_FEC_HEADER_SIZE)
    return QLINQ_WIRE_NEED_MORE;
  if ((src[5] & ~QLINQ_WIRE_FEC_FLAGS_KNOWN) != 0 ||
      memcmp(src + 48, reserved_zero, 10) != 0)
    return QLINQ_WIRE_INVALID;
  header->alias = src[4];
  header->flags = src[5];
  header->is_keyframe = (src[5] & QLINQ_WIRE_FEC_FLAG_KEYFRAME) != 0;
  header->priority = src[6];
  header->path_id = src[7];
  header->group_id = read_u64(src + 8);
  header->object_id = read_u64(src + 16);
  header->symbol_index = read_u16(src + 24);
  header->total_symbols = read_u16(src + 26);
  header->data_symbols = read_u16(src + 28);
  header->symbol_size = read_u16(src + 30);
  header->original_size = read_u32(src + 32);
  header->send_time_ns = read_u64(src + 36);
  header->wire_payload_size = read_u16(src + 44);
  header->prev_block_k = read_u16(src + 46);
  return QLINQ_WIRE_OK;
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
  if (bind->flow_id == 0 || bind->key_epoch == 0)
    return QLINQ_WIRE_INVALID;
  dst[0] = bind->alias;
  dst[1] = 0;
  dst[2] = 0;
  dst[3] = 0;
  write_u64(dst + 4, bind->flow_id);
  write_u32(dst + 12, bind->key_epoch);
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
  return bind->flow_id != 0 && bind->key_epoch != 0 ? QLINQ_WIRE_OK
                                                    : QLINQ_WIRE_INVALID;
}

qlinq_wire_result_t
qlinq_wire_encode_track_end(uint8_t *dst, size_t capacity,
                            const qlinq_wire_track_end_t *end) {
  if (!dst || !end)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_TRACK_END_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = end->alias;
  write_u64(dst + 1, end->group_id);
  write_u64(dst + 9, end->final_object_id);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t qlinq_wire_decode_track_end(const uint8_t *src, size_t len,
                                                qlinq_wire_track_end_t *end) {
  if (!src || !end || len != QLINQ_WIRE_TRACK_END_SIZE)
    return QLINQ_WIRE_INVALID;
  end->alias = src[0];
  end->group_id = read_u64(src + 1);
  end->final_object_id = read_u64(src + 9);
  return QLINQ_WIRE_OK;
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
  if (!dst || !ack)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = ack->alias;
  write_u64(dst + 1, ack->group_id);
  write_u64(dst + 9, ack->final_object_id);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_track_checkpoint_ack(const uint8_t *src, size_t len,
                                       qlinq_wire_track_checkpoint_ack_t *ack) {
  if (!src || !ack || len != QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE)
    return QLINQ_WIRE_INVALID;
  ack->alias = src[0];
  ack->group_id = read_u64(src + 1);
  ack->final_object_id = read_u64(src + 9);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_encode_object_retire(uint8_t *dst, size_t capacity,
                                const qlinq_wire_object_retire_t *retire) {
  if (!dst || !retire)
    return QLINQ_WIRE_INVALID;
  if (capacity < QLINQ_WIRE_OBJECT_RETIRE_SIZE)
    return QLINQ_WIRE_TOO_LARGE;
  dst[0] = retire->alias;
  write_u64(dst + 1, retire->group_id);
  write_u64(dst + 9, retire->object_id);
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_object_retire(const uint8_t *src, size_t len,
                                qlinq_wire_object_retire_t *retire) {
  if (!src || !retire || len != QLINQ_WIRE_OBJECT_RETIRE_SIZE)
    return QLINQ_WIRE_INVALID;
  retire->alias = src[0];
  retire->group_id = read_u64(src + 1);
  retire->object_id = read_u64(src + 9);
  return QLINQ_WIRE_OK;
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
  memset(dst + 19, 0, 14); /* reserved timestamp and remaining budget */
  return QLINQ_WIRE_OK;
}

qlinq_wire_result_t
qlinq_wire_decode_block_frontier(const uint8_t *src, size_t len,
                                 qlinq_wire_block_frontier_t *frontier) {
  if (!src || !frontier || len != QLINQ_WIRE_BLOCK_FRONTIER_SIZE ||
      memcmp(src + 19, reserved_zero, 14) != 0)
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
  return QLINQ_WIRE_OK;
}
