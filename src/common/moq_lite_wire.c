#include "moq_lite_wire.h"

#include <string.h>

typedef struct {
  const uint8_t *buf;
  size_t len;
  size_t pos;
} reader_t;

typedef struct {
  uint8_t *buf;
  size_t cap;
  size_t pos;
  bool counting;
} writer_t;

size_t moq_lite_varint_size(uint64_t value) {
  if (value < (UINT64_C(1) << 7))
    return 1U;
  if (value < (UINT64_C(1) << 14))
    return 2U;
  if (value < (UINT64_C(1) << 21))
    return 3U;
  if (value < (UINT64_C(1) << 28))
    return 4U;
  if (value < (UINT64_C(1) << 35))
    return 5U;
  if (value < (UINT64_C(1) << 42))
    return 6U;
  if (value < (UINT64_C(1) << 49))
    return 7U;
  if (value < (UINT64_C(1) << 56))
    return 8U;
  return 9U;
}

moq_lite_result_t moq_lite_encode_varint(uint8_t *buf, size_t cap,
                                         uint64_t value, size_t *written_out) {
  size_t need = moq_lite_varint_size(value);
  if (written_out)
    *written_out = 0;
  if (!buf || cap < need)
    return MOQ_LITE_BUFFER_TOO_SMALL;
  if (need == 1U) {
    buf[0] = (uint8_t)value;
  } else if (need == 9U) {
    buf[0] = 0xFFU;
    for (size_t i = 0; i < 8U; i++)
      buf[1U + i] = (uint8_t)(value >> (56U - i * 8U));
  } else {
    uint8_t prefix = (uint8_t)(0xFFU << (9U - need));
    size_t tail = need - 1U;
    buf[0] = (uint8_t)(prefix | (uint8_t)(value >> (tail * 8U)));
    for (size_t i = 0; i < tail; i++)
      buf[1U + i] = (uint8_t)(value >> ((tail - 1U - i) * 8U));
  }
  if (written_out)
    *written_out = need;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_decode_varint(const uint8_t *buf, size_t len,
                                         uint64_t *value_out,
                                         size_t *consumed_out) {
  if (value_out)
    *value_out = 0;
  if (consumed_out)
    *consumed_out = 0;
  if (!buf || len == 0)
    return MOQ_LITE_NEED_MORE;
  uint8_t b0 = buf[0];
  size_t leading = 0;
  while (leading < 8U && ((b0 & (uint8_t)(0x80U >> leading)) != 0))
    leading++;
  size_t need = leading + 1U;
  if (len < need)
    return MOQ_LITE_NEED_MORE;
  uint64_t val = 0;
  if (leading < 7U) {
    uint8_t mask = (uint8_t)((1U << (7U - leading)) - 1U);
    val = (uint64_t)(b0 & mask);
  }
  for (size_t i = 1U; i < need; i++)
    val = (val << 8) | (uint64_t)buf[i];
  if (value_out)
    *value_out = val;
  if (consumed_out)
    *consumed_out = need;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_opt_size(moq_lite_opt_u64_t opt, size_t *size_out) {
  if (!size_out)
    return MOQ_LITE_INVALID;
  if (!opt.present) {
    *size_out = 1U;
    return MOQ_LITE_OK;
  }
  if (opt.value == UINT64_MAX)
    return MOQ_LITE_INVALID;
  *size_out = moq_lite_varint_size(opt.value + 1U);
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_opt(uint8_t *buf, size_t cap,
                                      moq_lite_opt_u64_t opt,
                                      size_t *written_out) {
  if (!opt.present)
    return moq_lite_encode_varint(buf, cap, 0U, written_out);
  if (opt.value == UINT64_MAX)
    return MOQ_LITE_INVALID;
  return moq_lite_encode_varint(buf, cap, opt.value + 1U, written_out);
}

moq_lite_result_t moq_lite_decode_opt(const uint8_t *buf, size_t len,
                                      moq_lite_opt_u64_t *opt_out,
                                      size_t *consumed_out) {
  uint64_t raw = 0;
  moq_lite_result_t r = moq_lite_decode_varint(buf, len, &raw, consumed_out);
  if (r != MOQ_LITE_OK)
    return r;
  if (opt_out) {
    if (raw == 0) {
      opt_out->present = false;
      opt_out->value = 0;
    } else {
      opt_out->present = true;
      opt_out->value = raw - 1U;
    }
  }
  return MOQ_LITE_OK;
}

/* RFC 3629 strict UTF-8 validation */
bool moq_lite_utf8_valid(const uint8_t *data, size_t len) {
  if (len == 0)
    return true;
  if (!data)
    return false;
  size_t i = 0;
  while (i < len) {
    uint8_t c = data[i];
    if (c < 0x80U) {
      i++;
    } else if ((c & 0xE0U) == 0xC0U) {
      if (i + 1U >= len || c < 0xC2U)
        return false;
      if ((data[i + 1U] & 0xC0U) != 0x80U)
        return false;
      i += 2U;
    } else if ((c & 0xF0U) == 0xE0U) {
      if (i + 2U >= len)
        return false;
      uint8_t c1 = data[i + 1U];
      uint8_t c2 = data[i + 2U];
      if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U)
        return false;
      if ((c == 0xE0U && c1 < 0xA0U) || (c == 0xEDU && c1 >= 0xA0U))
        return false;
      i += 3U;
    } else if ((c & 0xF8U) == 0xF0U) {
      if (i + 3U >= len || c > 0xF4U)
        return false;
      uint8_t c1 = data[i + 1U];
      uint8_t c2 = data[i + 2U];
      uint8_t c3 = data[i + 3U];
      if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U ||
          (c3 & 0xC0U) != 0x80U)
        return false;
      if ((c == 0xF0U && c1 < 0x90U) || (c == 0xF4U && c1 > 0x8FU))
        return false;
      i += 4U;
    } else {
      return false;
    }
  }
  return true;
}

bool moq_lite_path_valid(const uint8_t *data, size_t len,
                         size_t *segments_out) {
  if (segments_out)
    *segments_out = 0;
  if (len == 0)
    return true;
  if (!data || len > MOQ_LITE_MAX_PATH_BYTES || !moq_lite_utf8_valid(data, len))
    return false;
  size_t segments = 1U;
  size_t seg_len = 0;
  for (size_t i = 0; i < len; i++) {
    uint8_t c = data[i];
    if (c == '\\') {
      if (i + 1U >= len || (data[i + 1U] != '\\' && data[i + 1U] != '/'))
        return false;
      i++;
      seg_len += 2U;
    } else if (c == '/') {
      if (seg_len == 0)
        return false;
      segments++;
      if (segments > MOQ_LITE_MAX_PATH_SEGMENTS)
        return false;
      seg_len = 0;
    } else {
      seg_len++;
    }
  }
  if (seg_len == 0)
    return false;
  if (segments_out)
    *segments_out = segments;
  return true;
}

bool moq_lite_path_has_prefix(const uint8_t *path, size_t path_len,
                              const uint8_t *prefix, size_t prefix_len) {
  if (prefix_len == 0)
    return true;
  if (path_len < prefix_len || !path || !prefix)
    return false;
  if (memcmp(path, prefix, prefix_len) != 0)
    return false;
  return path_len == prefix_len || path[prefix_len] == '/';
}

bool moq_lite_split_stream_name(const char *stream_name,
                                moq_lite_bytes_t *broadcast_out,
                                moq_lite_bytes_t *track_out) {
  if (!stream_name || stream_name[0] == '\0')
    return false;
  size_t len = strlen(stream_name);
  const uint8_t *bytes = (const uint8_t *)stream_name;
  if (!moq_lite_utf8_valid(bytes, len))
    return false;
  /* locate last unescaped '/' */
  size_t split = SIZE_MAX;
  for (size_t i = 0; i < len; i++) {
    if (bytes[i] == '\\') {
      if (i + 1U >= len)
        return false;
      i++;
    } else if (bytes[i] == '/') {
      split = i;
    }
  }
  moq_lite_bytes_t bcast = {bytes, 0};
  moq_lite_bytes_t track = {bytes, len};
  if (split != SIZE_MAX) {
    if (split == 0 || split + 1U >= len)
      return false;
    bcast = (moq_lite_bytes_t){bytes, split};
    track = (moq_lite_bytes_t){bytes + split + 1U, len - split - 1U};
  }
  if (!moq_lite_path_valid(bcast.data, bcast.len, NULL))
    return false;
  if (broadcast_out)
    *broadcast_out = bcast;
  if (track_out)
    *track_out = track;
  return true;
}

bool moq_lite_join_stream_name(moq_lite_bytes_t broadcast,
                               moq_lite_bytes_t track, char *out,
                               size_t out_cap) {
  if (!out || out_cap == 0 || track.len == 0 || !track.data)
    return false;
  if (!moq_lite_path_valid(broadcast.data, broadcast.len, NULL) ||
      !moq_lite_utf8_valid(track.data, track.len))
    return false;
  /* track name must not contain unescaped '/' or NUL so split/join stays
   * bijective */
  for (size_t i = 0; i < track.len; i++) {
    if (track.data[i] == '\0' || track.data[i] == '/')
      return false;
    if (track.data[i] == '\\') {
      if (i + 1U >= track.len ||
          (track.data[i + 1U] != '\\' && track.data[i + 1U] != '/'))
        return false;
      i++;
    }
  }
  size_t need = (broadcast.len > 0 ? broadcast.len + 1U : 0U) + track.len;
  if (need >= out_cap)
    return false;
  size_t pos = 0;
  if (broadcast.len > 0) {
    memcpy(out, broadcast.data, broadcast.len);
    pos += broadcast.len;
    out[pos++] = '/';
  }
  memcpy(out + pos, track.data, track.len);
  out[pos + track.len] = '\0';
  return true;
}

/* internal reader / writer helpers */

static moq_lite_result_t rd_u8(reader_t *rd, uint8_t *out) {
  if (rd->pos >= rd->len)
    return MOQ_LITE_INVALID;
  *out = rd->buf[rd->pos++];
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_varint(reader_t *rd, uint64_t *out) {
  size_t n = 0;
  moq_lite_result_t r =
      moq_lite_decode_varint(rd->buf + rd->pos, rd->len - rd->pos, out, &n);
  if (r == MOQ_LITE_NEED_MORE)
    return MOQ_LITE_INVALID;
  if (r != MOQ_LITE_OK)
    return r;
  rd->pos += n;
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_opt(reader_t *rd, moq_lite_opt_u64_t *out) {
  size_t n = 0;
  moq_lite_result_t r =
      moq_lite_decode_opt(rd->buf + rd->pos, rd->len - rd->pos, out, &n);
  if (r == MOQ_LITE_NEED_MORE)
    return MOQ_LITE_INVALID;
  if (r != MOQ_LITE_OK)
    return r;
  rd->pos += n;
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_bytes(reader_t *rd, moq_lite_bytes_t *out) {
  uint64_t n = 0;
  moq_lite_result_t r = rd_varint(rd, &n);
  if (r != MOQ_LITE_OK)
    return r;
  if (n > rd->len - rd->pos)
    return MOQ_LITE_INVALID;
  out->data = rd->buf + rd->pos;
  out->len = (size_t)n;
  rd->pos += (size_t)n;
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_string(reader_t *rd, moq_lite_bytes_t *out) {
  moq_lite_result_t r = rd_bytes(rd, out);
  if (r != MOQ_LITE_OK)
    return r;
  if (!moq_lite_utf8_valid(out->data, out->len))
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

static moq_lite_result_t wr_u8(writer_t *wr, uint8_t v) {
  if (!wr->counting) {
    if (wr->pos >= wr->cap)
      return MOQ_LITE_BUFFER_TOO_SMALL;
    wr->buf[wr->pos] = v;
  }
  wr->pos++;
  return MOQ_LITE_OK;
}

static moq_lite_result_t wr_varint(writer_t *wr, uint64_t v) {
  size_t need = moq_lite_varint_size(v);
  if (!wr->counting) {
    if (need > wr->cap - wr->pos)
      return MOQ_LITE_BUFFER_TOO_SMALL;
    size_t n = 0;
    moq_lite_result_t r =
        moq_lite_encode_varint(wr->buf + wr->pos, wr->cap - wr->pos, v, &n);
    if (r != MOQ_LITE_OK)
      return r;
  }
  wr->pos += need;
  return MOQ_LITE_OK;
}

static moq_lite_result_t wr_opt(writer_t *wr, moq_lite_opt_u64_t opt) {
  if (!opt.present)
    return wr_varint(wr, 0U);
  if (opt.value == UINT64_MAX)
    return MOQ_LITE_INVALID;
  return wr_varint(wr, opt.value + 1U);
}

static moq_lite_result_t wr_raw(writer_t *wr, const uint8_t *data, size_t len) {
  if (len > 0 && !data)
    return MOQ_LITE_INVALID;
  if (!wr->counting) {
    if (len > wr->cap - wr->pos)
      return MOQ_LITE_BUFFER_TOO_SMALL;
    if (len > 0)
      memcpy(wr->buf + wr->pos, data, len);
  }
  wr->pos += len;
  return MOQ_LITE_OK;
}

static moq_lite_result_t wr_bytes(writer_t *wr, moq_lite_bytes_t b) {
  if (b.len > 0 && !b.data)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_varint(wr, (uint64_t)b.len);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_raw(wr, b.data, b.len);
}

static moq_lite_result_t wr_string(writer_t *wr, moq_lite_bytes_t s) {
  if (!moq_lite_utf8_valid(s.data, s.len))
    return MOQ_LITE_INVALID;
  return wr_bytes(wr, s);
}

/* two-pass bounded message framing helper (<= 65535 bytes) */
typedef moq_lite_result_t (*body_writer_fn)(writer_t *wr, const void *ctx);

static moq_lite_result_t encode_envelope(uint8_t *buf, size_t cap,
                                         bool has_type, uint64_t type,
                                         body_writer_fn fn, const void *ctx,
                                         size_t *written_out) {
  if (written_out)
    *written_out = 0;
  writer_t measure = {.counting = true};
  moq_lite_result_t r = fn(&measure, ctx);
  if (r != MOQ_LITE_OK)
    return r;
  if (measure.pos > MOQ_LITE_MAX_MESSAGE_BYTES)
    return MOQ_LITE_TOO_LARGE;
  writer_t wr = {.buf = buf, .cap = cap, .pos = 0, .counting = false};
  if (has_type) {
    r = wr_varint(&wr, type);
    if (r != MOQ_LITE_OK)
      return r;
  }
  r = wr_varint(&wr, (uint64_t)measure.pos);
  if (r != MOQ_LITE_OK)
    return r;
  r = fn(&wr, ctx);
  if (r != MOQ_LITE_OK)
    return r;
  if (written_out)
    *written_out = wr.pos;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_peek_message(const uint8_t *buf, size_t len,
                                        moq_lite_bytes_t *body_out,
                                        size_t *total_consumed_out) {
  if (body_out)
    *body_out = (moq_lite_bytes_t){NULL, 0};
  if (total_consumed_out)
    *total_consumed_out = 0;
  uint64_t body_len = 0;
  size_t len_bytes = 0;
  moq_lite_result_t r = moq_lite_decode_varint(buf, len, &body_len, &len_bytes);
  if (r != MOQ_LITE_OK)
    return r;
  if (body_len > MOQ_LITE_MAX_MESSAGE_BYTES)
    return MOQ_LITE_TOO_LARGE;
  if (body_len > len - len_bytes)
    return MOQ_LITE_NEED_MORE;
  if (body_out) {
    body_out->data = buf + len_bytes;
    body_out->len = (size_t)body_len;
  }
  if (total_consumed_out)
    *total_consumed_out = len_bytes + (size_t)body_len;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_peek_typed_message(const uint8_t *buf, size_t len,
                                              uint64_t *type_out,
                                              moq_lite_bytes_t *body_out,
                                              size_t *total_consumed_out) {
  if (type_out)
    *type_out = 0;
  if (body_out)
    *body_out = (moq_lite_bytes_t){NULL, 0};
  if (total_consumed_out)
    *total_consumed_out = 0;
  uint64_t msg_type = 0;
  size_t type_bytes = 0;
  moq_lite_result_t r =
      moq_lite_decode_varint(buf, len, &msg_type, &type_bytes);
  if (r != MOQ_LITE_OK)
    return r;
  moq_lite_bytes_t body = {0};
  size_t msg_bytes = 0;
  r = moq_lite_peek_message(buf + type_bytes, len - type_bytes, &body,
                            &msg_bytes);
  if (r != MOQ_LITE_OK)
    return r;
  if (type_out)
    *type_out = msg_type;
  if (body_out)
    *body_out = body;
  if (total_consumed_out)
    *total_consumed_out = type_bytes + msg_bytes;
  return MOQ_LITE_OK;
}

/* common target header (section 8.6.1) */

static moq_lite_result_t wr_node(writer_t *wr, moq_lite_node_t node) {
  moq_lite_result_t r = wr_varint(wr, node.relay);
  if (r != MOQ_LITE_OK)
    return r;
  if (node.relay != 0) {
    if (node.marked > 1U)
      return MOQ_LITE_INVALID;
    return wr_u8(wr, node.marked);
  }
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_node(reader_t *rd, moq_lite_node_t *node) {
  node->relay = 0;
  node->marked = 0;
  moq_lite_result_t r = rd_varint(rd, &node->relay);
  if (r != MOQ_LITE_OK)
    return r;
  if (node->relay != 0) {
    r = rd_u8(rd, &node->marked);
    if (r != MOQ_LITE_OK || node->marked > 1U)
      return MOQ_LITE_INVALID;
  }
  return MOQ_LITE_OK;
}

static moq_lite_result_t wr_target(writer_t *wr, const moq_lite_target_t *t) {
  if (!moq_lite_path_valid(t->broadcast_path.data, t->broadcast_path.len, NULL))
    return MOQ_LITE_INVALID;
  if (t->minted > 1U || t->identity.len > MOQ_LITE_MAX_IDENTITY_BYTES ||
      !moq_lite_utf8_valid(t->identity.data, t->identity.len))
    return MOQ_LITE_INVALID;
  if (t->identity.len == 0 && t->minted != 0)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_bytes(wr, t->broadcast_path);
  if (r != MOQ_LITE_OK)
    return r;
  r = wr_bytes(wr, t->identity);
  if (r != MOQ_LITE_OK)
    return r;
  r = wr_u8(wr, t->minted);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_node(wr, t->node);
}

static moq_lite_result_t rd_target(reader_t *rd, moq_lite_target_t *t) {
  memset(t, 0, sizeof(*t));
  moq_lite_result_t r = rd_string(rd, &t->broadcast_path);
  if (r != MOQ_LITE_OK ||
      !moq_lite_path_valid(t->broadcast_path.data, t->broadcast_path.len, NULL))
    return MOQ_LITE_INVALID;
  r = rd_bytes(rd, &t->identity);
  if (r != MOQ_LITE_OK || t->identity.len > MOQ_LITE_MAX_IDENTITY_BYTES ||
      !moq_lite_utf8_valid(t->identity.data, t->identity.len))
    return MOQ_LITE_INVALID;
  r = rd_u8(rd, &t->minted);
  if (r != MOQ_LITE_OK || t->minted > 1U)
    return MOQ_LITE_INVALID;
  if (t->identity.len == 0 && t->minted != 0)
    return MOQ_LITE_INVALID;
  return rd_node(rd, &t->node);
}

/* SETUP (section 8.4.1) */

static moq_lite_result_t wr_setup_param_u64(writer_t *wr, uint64_t id,
                                            uint64_t val) {
  moq_lite_result_t r = wr_varint(wr, id);
  if (r != MOQ_LITE_OK)
    return r;
  r = wr_varint(wr, moq_lite_varint_size(val));
  if (r != MOQ_LITE_OK)
    return r;
  return wr_varint(wr, val);
}

static moq_lite_result_t wr_setup_param_bytes(writer_t *wr, uint64_t id,
                                              moq_lite_bytes_t val) {
  moq_lite_result_t r = wr_varint(wr, id);
  if (r != MOQ_LITE_OK)
    return r;
  r = wr_varint(wr, (uint64_t)val.len);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_raw(wr, val.data, val.len);
}

static moq_lite_result_t write_setup_body(writer_t *wr, const void *ctx) {
  const moq_lite_setup_t *m = ctx;
  uint64_t count = 0;
  if (m->has_probe)
    count++;
  if (m->has_path)
    count++;
  if (m->has_role)
    count++;
  if (m->has_cost) {
    if (m->cost == 0)
      return MOQ_LITE_INVALID;
    count++;
  }
  if (m->has_node_id) {
    if (m->node_id.relay == 0 || m->node_id.marked != 0)
      return MOQ_LITE_INVALID;
    count++;
  }
  if (m->has_implementation) {
    if (!moq_lite_utf8_valid(m->implementation.data, m->implementation.len))
      return MOQ_LITE_INVALID;
    count++;
  }
  if (m->has_token) {
    if (m->token.len == 0)
      return MOQ_LITE_INVALID;
    count++;
  }
  moq_lite_result_t r = wr_varint(wr, count);
  if (r != MOQ_LITE_OK)
    return r;
  if (m->has_probe && (r = wr_setup_param_u64(wr, MOQ_LITE_SETUP_PARAM_PROBE,
                                              m->probe)) != MOQ_LITE_OK)
    return r;
  if (m->has_path) {
    if (!moq_lite_utf8_valid(m->path.data, m->path.len))
      return MOQ_LITE_INVALID;
    if ((r = wr_setup_param_bytes(wr, MOQ_LITE_SETUP_PARAM_PATH, m->path)) !=
        MOQ_LITE_OK)
      return r;
  }
  if (m->has_role && (r = wr_setup_param_u64(wr, MOQ_LITE_SETUP_PARAM_ROLE,
                                             m->role)) != MOQ_LITE_OK)
    return r;
  if (m->has_cost && (r = wr_setup_param_u64(wr, MOQ_LITE_SETUP_PARAM_COST,
                                             m->cost)) != MOQ_LITE_OK)
    return r;
  if (m->has_node_id) {
    size_t vlen = moq_lite_varint_size(m->node_id.relay) + 1U;
    if ((r = wr_varint(wr, MOQ_LITE_SETUP_PARAM_NODE_ID)) != MOQ_LITE_OK ||
        (r = wr_varint(wr, vlen)) != MOQ_LITE_OK ||
        (r = wr_varint(wr, m->node_id.relay)) != MOQ_LITE_OK ||
        (r = wr_u8(wr, 0U)) != MOQ_LITE_OK)
      return r;
  }
  if (m->has_implementation &&
      (r = wr_setup_param_bytes(wr, MOQ_LITE_SETUP_PARAM_IMPLEMENTATION,
                                m->implementation)) != MOQ_LITE_OK)
    return r;
  if (m->has_token && (r = wr_setup_param_bytes(wr, MOQ_LITE_SETUP_PARAM_TOKEN,
                                                m->token)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_setup(uint8_t *buf, size_t cap,
                                        const moq_lite_setup_t *msg,
                                        size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_setup_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_setup(const uint8_t *buf, size_t len,
                                        bool peer_is_client,
                                        moq_lite_setup_t *msg_out,
                                        size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  uint64_t param_count = 0;
  if (rd_varint(&rd, &param_count) != MOQ_LITE_OK)
    return MOQ_LITE_INVALID;
  /* duplicate check: track up to 64 seen parameter IDs (max possible in 65535 B
   * is bounded, known IDs checked directly via bitmask plus unknown array) */
  uint64_t seen_unknown[64];
  size_t seen_unknown_count = 0;
  for (uint64_t i = 0; i < param_count; i++) {
    uint64_t id = 0;
    moq_lite_bytes_t pval = {0};
    if (rd_varint(&rd, &id) != MOQ_LITE_OK ||
        rd_bytes(&rd, &pval) != MOQ_LITE_OK)
      return MOQ_LITE_INVALID;
    reader_t prd = {pval.data, pval.len, 0};
    switch (id) {
    case MOQ_LITE_SETUP_PARAM_PROBE:
      if (msg_out->has_probe ||
          rd_varint(&prd, &msg_out->probe) != MOQ_LITE_OK || prd.pos != prd.len)
        return MOQ_LITE_INVALID;
      msg_out->has_probe = true;
      break;
    case MOQ_LITE_SETUP_PARAM_PATH:
      if (!peer_is_client || msg_out->has_path ||
          !moq_lite_utf8_valid(pval.data, pval.len))
        return MOQ_LITE_INVALID;
      if (pval.len > 0 && pval.data[0] != '/' && pval.data[0] != '?')
        return MOQ_LITE_INVALID;
      msg_out->path = pval;
      msg_out->has_path = true;
      break;
    case MOQ_LITE_SETUP_PARAM_ROLE:
      if (!peer_is_client || msg_out->has_role ||
          rd_varint(&prd, &msg_out->role) != MOQ_LITE_OK || prd.pos != prd.len)
        return MOQ_LITE_INVALID;
      msg_out->has_role = true;
      break;
    case MOQ_LITE_SETUP_PARAM_COST:
      if (msg_out->has_cost || rd_varint(&prd, &msg_out->cost) != MOQ_LITE_OK ||
          prd.pos != prd.len || msg_out->cost == 0)
        return MOQ_LITE_INVALID;
      msg_out->has_cost = true;
      break;
    case MOQ_LITE_SETUP_PARAM_NODE_ID:
      if (msg_out->has_node_id ||
          rd_varint(&prd, &msg_out->node_id.relay) != MOQ_LITE_OK ||
          rd_u8(&prd, &msg_out->node_id.marked) != MOQ_LITE_OK ||
          prd.pos != prd.len || msg_out->node_id.relay == 0 ||
          msg_out->node_id.marked != 0)
        return MOQ_LITE_INVALID;
      msg_out->has_node_id = true;
      break;
    case MOQ_LITE_SETUP_PARAM_IMPLEMENTATION:
      if (msg_out->has_implementation ||
          !moq_lite_utf8_valid(pval.data, pval.len))
        return MOQ_LITE_INVALID;
      msg_out->implementation = pval;
      msg_out->has_implementation = true;
      break;
    case MOQ_LITE_SETUP_PARAM_TOKEN:
      if (!peer_is_client || msg_out->has_token || pval.len == 0)
        return MOQ_LITE_INVALID;
      msg_out->token = pval;
      msg_out->has_token = true;
      break;
    default:
      for (size_t k = 0; k < seen_unknown_count; k++) {
        if (seen_unknown[k] == id)
          return MOQ_LITE_INVALID;
      }
      if (seen_unknown_count >= 64U)
        return MOQ_LITE_INVALID;
      seen_unknown[seen_unknown_count++] = id;
      break;
    }
  }
  if (rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

/* AUTH / AUTH_OK / AUTH_ERROR (section 8.7.3) */

static moq_lite_result_t write_auth_body(writer_t *wr, const void *ctx) {
  const moq_lite_auth_t *m = ctx;
  if (m->token.len > MOQ_LITE_MAX_AUTH_TOKEN_BYTES)
    return MOQ_LITE_TOO_LARGE;
  return wr_bytes(wr, m->token);
}

moq_lite_result_t moq_lite_encode_auth(uint8_t *buf, size_t cap,
                                       const moq_lite_auth_t *msg,
                                       size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_auth_body, msg, written_out);
}

moq_lite_result_t moq_lite_decode_auth(const uint8_t *buf, size_t len,
                                       moq_lite_auth_t *msg_out,
                                       size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_bytes(&rd, &msg_out->token) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_auth_ok_body(writer_t *wr, const void *ctx) {
  const moq_lite_auth_ok_t *m = ctx;
  if (m->publish_count > MOQ_LITE_MAX_DECODE_PREFIXES ||
      m->subscribe_count > MOQ_LITE_MAX_DECODE_PREFIXES ||
      m->expires_ms > MOQ_LITE_MAX_EXPIRES)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_varint(wr, m->publish_count);
  if (r != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->publish_count; i++) {
    if (!moq_lite_path_valid(m->publish_prefixes[i].data,
                             m->publish_prefixes[i].len, NULL))
      return MOQ_LITE_INVALID;
    if ((r = wr_bytes(wr, m->publish_prefixes[i])) != MOQ_LITE_OK)
      return r;
  }
  if ((r = wr_varint(wr, m->subscribe_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->subscribe_count; i++) {
    if (!moq_lite_path_valid(m->subscribe_prefixes[i].data,
                             m->subscribe_prefixes[i].len, NULL))
      return MOQ_LITE_INVALID;
    if ((r = wr_bytes(wr, m->subscribe_prefixes[i])) != MOQ_LITE_OK)
      return r;
  }
  return wr_varint(wr, m->expires_ms);
}

moq_lite_result_t moq_lite_encode_auth_ok(uint8_t *buf, size_t cap,
                                          const moq_lite_auth_ok_t *msg,
                                          size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_AUTH_OK, write_auth_ok_body,
                         msg, written_out);
}

moq_lite_result_t moq_lite_decode_auth_ok_body(const uint8_t *body,
                                               size_t body_len,
                                               moq_lite_auth_ok_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  uint64_t pcount = 0, scount = 0;
  if (rd_varint(&rd, &pcount) != MOQ_LITE_OK ||
      pcount > MOQ_LITE_MAX_DECODE_PREFIXES)
    return MOQ_LITE_INVALID;
  msg_out->publish_count = (size_t)pcount;
  for (size_t i = 0; i < msg_out->publish_count; i++) {
    if (rd_string(&rd, &msg_out->publish_prefixes[i]) != MOQ_LITE_OK ||
        !moq_lite_path_valid(msg_out->publish_prefixes[i].data,
                             msg_out->publish_prefixes[i].len, NULL))
      return MOQ_LITE_INVALID;
  }
  if (rd_varint(&rd, &scount) != MOQ_LITE_OK ||
      scount > MOQ_LITE_MAX_DECODE_PREFIXES)
    return MOQ_LITE_INVALID;
  msg_out->subscribe_count = (size_t)scount;
  for (size_t i = 0; i < msg_out->subscribe_count; i++) {
    if (rd_string(&rd, &msg_out->subscribe_prefixes[i]) != MOQ_LITE_OK ||
        !moq_lite_path_valid(msg_out->subscribe_prefixes[i].data,
                             msg_out->subscribe_prefixes[i].len, NULL))
      return MOQ_LITE_INVALID;
  }
  if (rd_varint(&rd, &msg_out->expires_ms) != MOQ_LITE_OK ||
      msg_out->expires_ms > MOQ_LITE_MAX_EXPIRES || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_auth_error_body(writer_t *wr, const void *ctx) {
  const moq_lite_auth_error_t *m = ctx;
  if (m->reason.len > MOQ_LITE_MAX_REASON_BYTES)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_varint(wr, m->error_code);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_string(wr, m->reason);
}

moq_lite_result_t moq_lite_encode_auth_error(uint8_t *buf, size_t cap,
                                             const moq_lite_auth_error_t *msg,
                                             size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_AUTH_ERROR,
                         write_auth_error_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_auth_error_body(const uint8_t *body, size_t body_len,
                                moq_lite_auth_error_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  uint64_t code = 0;
  if (rd_varint(&rd, &code) != MOQ_LITE_OK || code > UINT32_MAX)
    return MOQ_LITE_INVALID;
  if (rd_string(&rd, &msg_out->reason) != MOQ_LITE_OK ||
      msg_out->reason.len > MOQ_LITE_MAX_REASON_BYTES || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  msg_out->error_code = (uint32_t)code;
  return MOQ_LITE_OK;
}

/* GOAWAY / PROBE (section 8.7.1-8.7.2) */

static moq_lite_result_t write_goaway_body(writer_t *wr, const void *ctx) {
  const moq_lite_goaway_t *m = ctx;
  if (m->new_session_uri.len > MOQ_LITE_MAX_URI_BYTES)
    return MOQ_LITE_INVALID;
  return wr_string(wr, m->new_session_uri);
}

moq_lite_result_t moq_lite_encode_goaway(uint8_t *buf, size_t cap,
                                         const moq_lite_goaway_t *msg,
                                         size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_goaway_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_goaway(const uint8_t *buf, size_t len,
                                         bool peer_is_client,
                                         moq_lite_goaway_t *msg_out,
                                         size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_string(&rd, &msg_out->new_session_uri) != MOQ_LITE_OK ||
      rd.pos != rd.len ||
      msg_out->new_session_uri.len > MOQ_LITE_MAX_URI_BYTES ||
      (peer_is_client && msg_out->new_session_uri.len != 0))
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_probe_body(writer_t *wr, const void *ctx) {
  const moq_lite_probe_t *m = ctx;
  moq_lite_result_t r = wr_varint(wr, m->bitrate);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_varint(wr, m->rtt_ms);
}

moq_lite_result_t moq_lite_encode_probe(uint8_t *buf, size_t cap,
                                        const moq_lite_probe_t *msg,
                                        size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_probe_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_probe(const uint8_t *buf, size_t len,
                                        moq_lite_probe_t *msg_out,
                                        size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_varint(&rd, &msg_out->bitrate) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->rtt_ms) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

/* TRACK / TRACK_INFO / TRACKS (section 8.6.2-8.6.4) */

static moq_lite_result_t write_track_req_body(writer_t *wr, const void *ctx) {
  const moq_lite_track_req_t *m = ctx;
  moq_lite_result_t r = wr_target(wr, &m->target);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_string(wr, m->track_name);
}

moq_lite_result_t moq_lite_encode_track_req(uint8_t *buf, size_t cap,
                                            const moq_lite_track_req_t *msg,
                                            size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_track_req_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_track_req(const uint8_t *buf, size_t len,
                                            moq_lite_track_req_t *msg_out,
                                            size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_target(&rd, &msg_out->target) != MOQ_LITE_OK ||
      rd_string(&rd, &msg_out->track_name) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_track_info_body(writer_t *wr, const void *ctx) {
  const moq_lite_track_info_t *m = ctx;
  if (m->timescale > MOQ_LITE_MAX_TIMESCALE ||
      (m->compression != MOQ_LITE_COMPRESSION_NONE &&
       m->compression != MOQ_LITE_COMPRESSION_DEFLATE))
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_u8(wr, m->publisher_priority)) != MOQ_LITE_OK ||
      (r = wr_opt(wr, m->publisher_max_age)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->timescale)) != MOQ_LITE_OK ||
      (r = wr_opt(wr, m->refresh)) != MOQ_LITE_OK ||
      (r = wr_opt(wr, m->refresh_interval)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->compression)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_track_info(uint8_t *buf, size_t cap,
                                             const moq_lite_track_info_t *msg,
                                             size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_track_info_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_track_info(const uint8_t *buf, size_t len,
                                             moq_lite_track_info_t *msg_out,
                                             size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_u8(&rd, &msg_out->publisher_priority) != MOQ_LITE_OK ||
      rd_opt(&rd, &msg_out->publisher_max_age) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->timescale) != MOQ_LITE_OK ||
      rd_opt(&rd, &msg_out->refresh) != MOQ_LITE_OK ||
      rd_opt(&rd, &msg_out->refresh_interval) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->compression) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (msg_out->timescale > MOQ_LITE_MAX_TIMESCALE ||
      (msg_out->compression != MOQ_LITE_COMPRESSION_NONE &&
       msg_out->compression != MOQ_LITE_COMPRESSION_DEFLATE))
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_tracks_req_body(writer_t *wr, const void *ctx) {
  return wr_target(wr, (const moq_lite_target_t *)ctx);
}

moq_lite_result_t moq_lite_encode_tracks_req(uint8_t *buf, size_t cap,
                                             const moq_lite_target_t *target,
                                             size_t *written_out) {
  if (!target)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_tracks_req_body, target,
                         written_out);
}

moq_lite_result_t moq_lite_decode_tracks_req(const uint8_t *buf, size_t len,
                                             moq_lite_target_t *target_out,
                                             size_t *consumed_out) {
  if (!target_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_target(&rd, target_out) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

typedef struct {
  uint64_t kind;
  moq_lite_bytes_t track_name;
  const moq_lite_track_info_t *group_info;
  const moq_lite_datagrams_info_t *dgram_info;
} tracks_add_ctx_t;

static moq_lite_result_t write_datagrams_info_body(writer_t *wr,
                                                   const void *ctx);

static moq_lite_result_t write_tracks_add_body(writer_t *wr, const void *ctx) {
  const tracks_add_ctx_t *m = ctx;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->kind)) != MOQ_LITE_OK ||
      (r = wr_string(wr, m->track_name)) != MOQ_LITE_OK)
    return r;
  uint8_t info_buf[64];
  size_t info_len = 0;
  if (m->kind == MOQ_LITE_TRACK_KIND_GROUP) {
    if (!m->group_info)
      return MOQ_LITE_INVALID;
    r = moq_lite_encode_track_info(info_buf, sizeof(info_buf), m->group_info,
                                   &info_len);
  } else if (m->kind == MOQ_LITE_TRACK_KIND_DATAGRAM) {
    if (!m->dgram_info)
      return MOQ_LITE_INVALID;
    r = moq_lite_encode_datagrams_info(info_buf, sizeof(info_buf),
                                       m->dgram_info, &info_len);
  } else {
    return MOQ_LITE_INVALID;
  }
  if (r != MOQ_LITE_OK)
    return r;
  return wr_raw(wr, info_buf, info_len);
}

moq_lite_result_t moq_lite_encode_tracks_add(
    uint8_t *buf, size_t cap, uint64_t kind, moq_lite_bytes_t track_name,
    const moq_lite_track_info_t *group_info,
    const moq_lite_datagrams_info_t *dgram_info, size_t *written_out) {
  tracks_add_ctx_t ctx = {kind, track_name, group_info, dgram_info};
  return encode_envelope(buf, cap, true, MOQ_LITE_TRACKS_ADD,
                         write_tracks_add_body, &ctx, written_out);
}

static moq_lite_result_t write_tracks_remove_body(writer_t *wr,
                                                  const void *ctx) {
  const tracks_add_ctx_t *m = ctx;
  if (m->kind != MOQ_LITE_TRACK_KIND_GROUP &&
      m->kind != MOQ_LITE_TRACK_KIND_DATAGRAM)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_varint(wr, m->kind);
  return r == MOQ_LITE_OK ? wr_string(wr, m->track_name) : r;
}

moq_lite_result_t moq_lite_encode_tracks_remove(uint8_t *buf, size_t cap,
                                                bool finished, uint64_t kind,
                                                moq_lite_bytes_t track_name,
                                                size_t *written_out) {
  tracks_add_ctx_t ctx = {.kind = kind, .track_name = track_name};
  return encode_envelope(buf, cap, true,
                         finished ? MOQ_LITE_TRACKS_FINISH
                                  : MOQ_LITE_TRACKS_REMOVE,
                         write_tracks_remove_body, &ctx, written_out);
}

typedef struct {
  bool has_prefix_id;
  uint64_t prefix_id;
} synced_ctx_t;

static moq_lite_result_t write_synced_body(writer_t *wr, const void *ctx) {
  const synced_ctx_t *m = ctx;
  if (m->has_prefix_id)
    return wr_varint(wr, m->prefix_id);
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_synced(uint8_t *buf, size_t cap,
                                         bool has_prefix_id, uint64_t prefix_id,
                                         size_t *written_out) {
  synced_ctx_t ctx = {has_prefix_id, prefix_id};
  return encode_envelope(buf, cap, true, MOQ_LITE_ANNOUNCE_SYNCED,
                         write_synced_body, &ctx, written_out);
}

/* SUBSCRIBE / SUBSCRIBE_UPDATE / SUBSCRIBE_* (section 8.6.5-8.6.9) */

static moq_lite_result_t wr_anchor(writer_t *wr, const moq_lite_anchor_t *a,
                                   bool is_end) {
  moq_lite_result_t r = wr_varint(wr, a->type);
  if (r != MOQ_LITE_OK)
    return r;
  switch (a->type) {
  case MOQ_LITE_ANCHOR_NONE:
    return MOQ_LITE_OK;
  case MOQ_LITE_ANCHOR_TIME:
    return wr_varint(wr, a->timestamp);
  case MOQ_LITE_ANCHOR_POSITION:
    if ((r = wr_varint(wr, a->timestamp)) != MOQ_LITE_OK)
      return r;
    return wr_varint(wr, a->frame);
  case MOQ_LITE_ANCHOR_LIVE:
    if (is_end)
      return MOQ_LITE_INVALID;
    if ((r = wr_opt(wr, a->min_age)) != MOQ_LITE_OK)
      return r;
    return wr_opt(wr, a->max_age);
  case MOQ_LITE_ANCHOR_JOINED:
    if (is_end)
      return MOQ_LITE_INVALID;
    if ((r = wr_varint(wr, a->timestamp)) != MOQ_LITE_OK ||
        (r = wr_varint(wr, a->frame)) != MOQ_LITE_OK)
      return r;
    return wr_opt(wr, a->max_age);
  default:
    return MOQ_LITE_INVALID;
  }
}

static moq_lite_result_t rd_anchor(reader_t *rd, moq_lite_anchor_t *a,
                                   bool is_end) {
  memset(a, 0, sizeof(*a));
  moq_lite_result_t r = rd_varint(rd, &a->type);
  if (r != MOQ_LITE_OK)
    return r;
  switch (a->type) {
  case MOQ_LITE_ANCHOR_NONE:
    return MOQ_LITE_OK;
  case MOQ_LITE_ANCHOR_TIME:
    return rd_varint(rd, &a->timestamp);
  case MOQ_LITE_ANCHOR_POSITION:
    if ((r = rd_varint(rd, &a->timestamp)) != MOQ_LITE_OK)
      return r;
    return rd_varint(rd, &a->frame);
  case MOQ_LITE_ANCHOR_LIVE:
    if (is_end)
      return MOQ_LITE_INVALID;
    if ((r = rd_opt(rd, &a->min_age)) != MOQ_LITE_OK)
      return r;
    return rd_opt(rd, &a->max_age);
  case MOQ_LITE_ANCHOR_JOINED:
    if (is_end)
      return MOQ_LITE_INVALID;
    if ((r = rd_varint(rd, &a->timestamp)) != MOQ_LITE_OK ||
        (r = rd_varint(rd, &a->frame)) != MOQ_LITE_OK)
      return r;
    return rd_opt(rd, &a->max_age);
  default:
    return MOQ_LITE_INVALID;
  }
}

static moq_lite_result_t wr_range(writer_t *wr, const moq_lite_range_t *rg) {
  if (rg->group_order > MOQ_LITE_GROUP_ORDER_ASCENDING)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_u8(wr, rg->subscriber_priority)) != MOQ_LITE_OK ||
      (r = wr_u8(wr, rg->group_order)) != MOQ_LITE_OK ||
      (r = wr_anchor(wr, &rg->start, false)) != MOQ_LITE_OK ||
      (r = wr_anchor(wr, &rg->end, true)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_range(reader_t *rd, moq_lite_range_t *rg) {
  memset(rg, 0, sizeof(*rg));
  moq_lite_result_t r;
  if ((r = rd_u8(rd, &rg->subscriber_priority)) != MOQ_LITE_OK ||
      (r = rd_u8(rd, &rg->group_order)) != MOQ_LITE_OK ||
      rg->group_order > MOQ_LITE_GROUP_ORDER_ASCENDING ||
      (r = rd_anchor(rd, &rg->start, false)) != MOQ_LITE_OK ||
      (r = rd_anchor(rd, &rg->end, true)) != MOQ_LITE_OK)
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_subscribe_body(writer_t *wr, const void *ctx) {
  const moq_lite_subscribe_t *m = ctx;
  if (m->range_count == 0 || m->range_count > MOQ_LITE_MAX_DECODE_RANGES ||
      m->meta > 1U)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->subscribe_id)) != MOQ_LITE_OK ||
      (r = wr_target(wr, &m->target)) != MOQ_LITE_OK ||
      (r = wr_string(wr, m->track_name)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->range_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->range_count; i++) {
    if ((r = wr_range(wr, &m->ranges[i])) != MOQ_LITE_OK)
      return r;
  }
  return wr_u8(wr, m->meta);
}

moq_lite_result_t moq_lite_encode_subscribe(uint8_t *buf, size_t cap,
                                            const moq_lite_subscribe_t *msg,
                                            size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_subscribe_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_subscribe(const uint8_t *buf, size_t len,
                                            moq_lite_subscribe_t *msg_out,
                                            size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  uint64_t rcount = 0;
  if (rd_varint(&rd, &msg_out->subscribe_id) != MOQ_LITE_OK ||
      rd_target(&rd, &msg_out->target) != MOQ_LITE_OK ||
      rd_string(&rd, &msg_out->track_name) != MOQ_LITE_OK ||
      rd_varint(&rd, &rcount) != MOQ_LITE_OK || rcount == 0 ||
      rcount > MOQ_LITE_MAX_DECODE_RANGES)
    return MOQ_LITE_INVALID;
  msg_out->range_count = (size_t)rcount;
  for (size_t i = 0; i < msg_out->range_count; i++) {
    if (rd_range(&rd, &msg_out->ranges[i]) != MOQ_LITE_OK)
      return MOQ_LITE_INVALID;
  }
  if (rd_u8(&rd, &msg_out->meta) != MOQ_LITE_OK || msg_out->meta > 1U ||
      rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_subscribe_update_body(writer_t *wr,
                                                     const void *ctx) {
  const moq_lite_subscribe_update_t *m = ctx;
  if (m->remove_count > MOQ_LITE_MAX_DECODE_RANGES ||
      m->range_count > MOQ_LITE_MAX_DECODE_RANGES ||
      m->retune_count > MOQ_LITE_MAX_DECODE_RANGES)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_varint(wr, m->remove_count);
  if (r != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->remove_count; i++) {
    if ((r = wr_varint(wr, m->remove_ids[i])) != MOQ_LITE_OK)
      return r;
  }
  if ((r = wr_varint(wr, m->range_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->range_count; i++) {
    if ((r = wr_range(wr, &m->ranges[i])) != MOQ_LITE_OK)
      return r;
  }
  if ((r = wr_varint(wr, m->retune_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->retune_count; i++) {
    if (m->retunes[i].group_order > MOQ_LITE_GROUP_ORDER_ASCENDING)
      return MOQ_LITE_INVALID;
    if ((r = wr_varint(wr, m->retunes[i].range_id)) != MOQ_LITE_OK ||
        (r = wr_u8(wr, m->retunes[i].subscriber_priority)) != MOQ_LITE_OK ||
        (r = wr_u8(wr, m->retunes[i].group_order)) != MOQ_LITE_OK ||
        (r = wr_opt(wr, m->retunes[i].max_age)) != MOQ_LITE_OK)
      return r;
  }
  return wr_opt(wr, m->wanted_start);
}

moq_lite_result_t
moq_lite_encode_subscribe_update(uint8_t *buf, size_t cap,
                                 const moq_lite_subscribe_update_t *msg,
                                 size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_subscribe_update_body, msg,
                         written_out);
}

moq_lite_result_t
moq_lite_decode_subscribe_update(const uint8_t *buf, size_t len,
                                 moq_lite_subscribe_update_t *msg_out,
                                 size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  uint64_t rem = 0, add = 0, ret = 0;
  if (rd_varint(&rd, &rem) != MOQ_LITE_OK || rem > MOQ_LITE_MAX_DECODE_RANGES)
    return MOQ_LITE_INVALID;
  msg_out->remove_count = (size_t)rem;
  for (size_t i = 0; i < msg_out->remove_count; i++) {
    if (rd_varint(&rd, &msg_out->remove_ids[i]) != MOQ_LITE_OK)
      return MOQ_LITE_INVALID;
  }
  if (rd_varint(&rd, &add) != MOQ_LITE_OK || add > MOQ_LITE_MAX_DECODE_RANGES)
    return MOQ_LITE_INVALID;
  msg_out->range_count = (size_t)add;
  for (size_t i = 0; i < msg_out->range_count; i++) {
    if (rd_range(&rd, &msg_out->ranges[i]) != MOQ_LITE_OK)
      return MOQ_LITE_INVALID;
  }
  if (rd_varint(&rd, &ret) != MOQ_LITE_OK || ret > MOQ_LITE_MAX_DECODE_RANGES)
    return MOQ_LITE_INVALID;
  msg_out->retune_count = (size_t)ret;
  for (size_t i = 0; i < msg_out->retune_count; i++) {
    if (rd_varint(&rd, &msg_out->retunes[i].range_id) != MOQ_LITE_OK ||
        rd_u8(&rd, &msg_out->retunes[i].subscriber_priority) != MOQ_LITE_OK ||
        rd_u8(&rd, &msg_out->retunes[i].group_order) != MOQ_LITE_OK ||
        msg_out->retunes[i].group_order > MOQ_LITE_GROUP_ORDER_ASCENDING ||
        rd_opt(&rd, &msg_out->retunes[i].max_age) != MOQ_LITE_OK)
      return MOQ_LITE_INVALID;
  }
  if (rd_opt(&rd, &msg_out->wanted_start) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_subscribe_start_body(writer_t *wr,
                                                    const void *ctx) {
  const moq_lite_subscribe_start_t *m = ctx;
  if (m->largest_type > MOQ_LITE_LARGEST_VALUE)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->range_id)) != MOQ_LITE_OK ||
      (r = wr_opt(wr, m->range_start)) != MOQ_LITE_OK ||
      (r = wr_u8(wr, m->largest_type)) != MOQ_LITE_OK)
    return r;
  if (m->largest_type == MOQ_LITE_LARGEST_VALUE) {
    if (m->largest_ended > 1U)
      return MOQ_LITE_INVALID;
    if ((r = wr_varint(wr, m->largest_group)) != MOQ_LITE_OK ||
        (r = wr_varint(wr, m->largest_frame)) != MOQ_LITE_OK ||
        (r = wr_u8(wr, m->largest_ended)) != MOQ_LITE_OK)
      return r;
  }
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_subscribe_start(uint8_t *buf, size_t cap,
                                const moq_lite_subscribe_start_t *msg,
                                size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_SUBSCRIBE_START,
                         write_subscribe_start_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_subscribe_start_body(const uint8_t *body, size_t body_len,
                                     moq_lite_subscribe_start_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  if (rd_varint(&rd, &msg_out->range_id) != MOQ_LITE_OK ||
      rd_opt(&rd, &msg_out->range_start) != MOQ_LITE_OK ||
      rd_u8(&rd, &msg_out->largest_type) != MOQ_LITE_OK ||
      msg_out->largest_type > MOQ_LITE_LARGEST_VALUE)
    return MOQ_LITE_INVALID;
  if (msg_out->largest_type == MOQ_LITE_LARGEST_VALUE) {
    if (rd_varint(&rd, &msg_out->largest_group) != MOQ_LITE_OK ||
        rd_varint(&rd, &msg_out->largest_frame) != MOQ_LITE_OK ||
        rd_u8(&rd, &msg_out->largest_ended) != MOQ_LITE_OK ||
        msg_out->largest_ended > 1U)
      return MOQ_LITE_INVALID;
  }
  return rd.pos == rd.len ? MOQ_LITE_OK : MOQ_LITE_INVALID;
}

static moq_lite_result_t write_subscribe_end_body(writer_t *wr,
                                                  const void *ctx) {
  const moq_lite_subscribe_end_t *m = ctx;
  return wr_varint(wr, m->group_end);
}

moq_lite_result_t
moq_lite_encode_subscribe_end(uint8_t *buf, size_t cap,
                              const moq_lite_subscribe_end_t *msg,
                              size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_SUBSCRIBE_END,
                         write_subscribe_end_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_subscribe_end_body(const uint8_t *body, size_t body_len,
                                   moq_lite_subscribe_end_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  reader_t rd = {body, body_len, 0};
  if (rd_varint(&rd, &msg_out->group_end) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

typedef struct {
  uint64_t type;
  const moq_lite_subscribe_span_t *msg;
} span_ctx_t;

static moq_lite_result_t write_subscribe_span_body(writer_t *wr,
                                                   const void *ctx) {
  const span_ctx_t *s = ctx;
  const moq_lite_subscribe_span_t *m = s->msg;
  if (m->group_end <= m->group_start)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->group_start)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->group_end)) != MOQ_LITE_OK)
    return r;
  if (s->type == MOQ_LITE_SUBSCRIBE_OLD)
    return wr_varint(wr, m->max_age_ms);
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_subscribe_span(uint8_t *buf, size_t cap, uint64_t type,
                               const moq_lite_subscribe_span_t *msg,
                               size_t *written_out) {
  if (!msg ||
      (type != MOQ_LITE_SUBSCRIBE_DROP && type != MOQ_LITE_SUBSCRIBE_SKIP &&
       type != MOQ_LITE_SUBSCRIBE_OLD))
    return MOQ_LITE_INVALID;
  span_ctx_t ctx = {type, msg};
  return encode_envelope(buf, cap, true, type, write_subscribe_span_body, &ctx,
                         written_out);
}

moq_lite_result_t
moq_lite_decode_subscribe_span_body(uint64_t type, const uint8_t *body,
                                    size_t body_len,
                                    moq_lite_subscribe_span_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body) ||
      (type != MOQ_LITE_SUBSCRIBE_DROP && type != MOQ_LITE_SUBSCRIBE_SKIP &&
       type != MOQ_LITE_SUBSCRIBE_OLD))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  if (rd_varint(&rd, &msg_out->group_start) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->group_end) != MOQ_LITE_OK ||
      msg_out->group_end <= msg_out->group_start)
    return MOQ_LITE_INVALID;
  if (type == MOQ_LITE_SUBSCRIBE_OLD &&
      rd_varint(&rd, &msg_out->max_age_ms) != MOQ_LITE_OK)
    return MOQ_LITE_INVALID;
  return rd.pos == rd.len ? MOQ_LITE_OK : MOQ_LITE_INVALID;
}

/* DATAGRAMS / DATAGRAMS_UPDATE / DATAGRAMS_INFO (section 8.6.10) */

static moq_lite_result_t write_datagrams_req_body(writer_t *wr,
                                                  const void *ctx) {
  const moq_lite_datagrams_req_t *m = ctx;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->subscribe_id)) != MOQ_LITE_OK ||
      (r = wr_target(wr, &m->target)) != MOQ_LITE_OK ||
      (r = wr_string(wr, m->track_name)) != MOQ_LITE_OK ||
      (r = wr_u8(wr, m->subscriber_priority)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_datagrams_req(uint8_t *buf, size_t cap,
                              const moq_lite_datagrams_req_t *msg,
                              size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_datagrams_req_body, msg,
                         written_out);
}

moq_lite_result_t
moq_lite_decode_datagrams_req(const uint8_t *buf, size_t len,
                              moq_lite_datagrams_req_t *msg_out,
                              size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_varint(&rd, &msg_out->subscribe_id) != MOQ_LITE_OK ||
      rd_target(&rd, &msg_out->target) != MOQ_LITE_OK ||
      rd_string(&rd, &msg_out->track_name) != MOQ_LITE_OK ||
      rd_u8(&rd, &msg_out->subscriber_priority) != MOQ_LITE_OK ||
      rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_datagrams_update_body(writer_t *wr,
                                                     const void *ctx) {
  return wr_u8(wr, *(const uint8_t *)ctx);
}

moq_lite_result_t moq_lite_encode_datagrams_update(uint8_t *buf, size_t cap,
                                                   uint8_t subscriber_priority,
                                                   size_t *written_out) {
  return encode_envelope(buf, cap, false, 0, write_datagrams_update_body,
                         &subscriber_priority, written_out);
}

moq_lite_result_t
moq_lite_decode_datagrams_update(const uint8_t *buf, size_t len,
                                 uint8_t *subscriber_priority_out,
                                 size_t *consumed_out) {
  if (!subscriber_priority_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  if (body.len != 1U)
    return MOQ_LITE_INVALID;
  *subscriber_priority_out = body.data[0];
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_datagrams_info_body(writer_t *wr,
                                                   const void *ctx) {
  const moq_lite_datagrams_info_t *m = ctx;
  if (m->timescale > MOQ_LITE_MAX_TIMESCALE)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_u8(wr, m->publisher_priority);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_varint(wr, m->timescale);
}

moq_lite_result_t
moq_lite_encode_datagrams_info(uint8_t *buf, size_t cap,
                               const moq_lite_datagrams_info_t *msg,
                               size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_datagrams_info_body, msg,
                         written_out);
}

moq_lite_result_t
moq_lite_decode_datagrams_info(const uint8_t *buf, size_t len,
                               moq_lite_datagrams_info_t *msg_out,
                               size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_u8(&rd, &msg_out->publisher_priority) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->timescale) != MOQ_LITE_OK ||
      msg_out->timescale > MOQ_LITE_MAX_TIMESCALE || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

/* ANNOUNCE stream messages (section 8.5) */

static moq_lite_result_t write_announce_request_body(writer_t *wr,
                                                     const void *ctx) {
  const moq_lite_announce_request_t *m = ctx;
  if (m->more > 1U || m->remove_count > MOQ_LITE_MAX_DECODE_PREFIXES ||
      m->add_count > MOQ_LITE_MAX_DECODE_PREFIXES)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_u8(wr, m->more)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->remove_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->remove_count; i++) {
    if ((r = wr_varint(wr, m->remove_ids[i])) != MOQ_LITE_OK)
      return r;
  }
  if ((r = wr_varint(wr, m->add_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < m->add_count; i++) {
    if (m->adds[i].hidden > 1U ||
        !moq_lite_path_valid(m->adds[i].prefix.data, m->adds[i].prefix.len,
                             NULL))
      return MOQ_LITE_INVALID;
    if ((r = wr_bytes(wr, m->adds[i].prefix)) != MOQ_LITE_OK ||
        (r = wr_u8(wr, m->adds[i].hidden)) != MOQ_LITE_OK)
      return r;
  }
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_announce_request(uint8_t *buf, size_t cap,
                                 const moq_lite_announce_request_t *msg,
                                 size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_ANNOUNCE_REQUEST,
                         write_announce_request_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_announce_request_body(const uint8_t *body, size_t body_len,
                                      moq_lite_announce_request_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  uint64_t rcount = 0, acount = 0;
  if (rd_u8(&rd, &msg_out->more) != MOQ_LITE_OK || msg_out->more > 1U ||
      rd_varint(&rd, &rcount) != MOQ_LITE_OK ||
      rcount > MOQ_LITE_MAX_DECODE_PREFIXES)
    return MOQ_LITE_INVALID;
  msg_out->remove_count = (size_t)rcount;
  for (size_t i = 0; i < msg_out->remove_count; i++) {
    if (rd_varint(&rd, &msg_out->remove_ids[i]) != MOQ_LITE_OK)
      return MOQ_LITE_INVALID;
  }
  if (rd_varint(&rd, &acount) != MOQ_LITE_OK ||
      acount > MOQ_LITE_MAX_DECODE_PREFIXES)
    return MOQ_LITE_INVALID;
  msg_out->add_count = (size_t)acount;
  for (size_t i = 0; i < msg_out->add_count; i++) {
    if (rd_string(&rd, &msg_out->adds[i].prefix) != MOQ_LITE_OK ||
        !moq_lite_path_valid(msg_out->adds[i].prefix.data,
                             msg_out->adds[i].prefix.len, NULL) ||
        rd_u8(&rd, &msg_out->adds[i].hidden) != MOQ_LITE_OK ||
        msg_out->adds[i].hidden > 1U)
      return MOQ_LITE_INVALID;
  }
  return rd.pos == rd.len ? MOQ_LITE_OK : MOQ_LITE_INVALID;
}

static moq_lite_result_t write_empty_body(writer_t *wr, const void *ctx) {
  (void)wr;
  (void)ctx;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_announce_ok(uint8_t *buf, size_t cap,
                                              size_t *written_out) {
  return encode_envelope(buf, cap, true, MOQ_LITE_ANNOUNCE_OK, write_empty_body,
                         NULL, written_out);
}

static moq_lite_result_t wr_claim(writer_t *wr, const moq_lite_claim_t *c) {
  if ((c->flags & ~0x7U) != 0 || c->chain_count > 31U)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, c->cost)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, c->above)) != MOQ_LITE_OK ||
      (r = wr_u8(wr, c->flags)) != MOQ_LITE_OK ||
      (r = wr_u8(wr, c->priority)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, c->chain_count)) != MOQ_LITE_OK)
    return r;
  for (size_t i = 0; i < c->chain_count; i++) {
    if (c->chain[i] == 0)
      return MOQ_LITE_INVALID;
    if ((r = wr_varint(wr, c->chain[i])) != MOQ_LITE_OK)
      return r;
  }
  return MOQ_LITE_OK;
}

static moq_lite_result_t rd_claim(reader_t *rd, moq_lite_claim_t *c) {
  memset(c, 0, sizeof(*c));
  uint64_t cc = 0;
  if (rd_varint(rd, &c->cost) != MOQ_LITE_OK ||
      rd_varint(rd, &c->above) != MOQ_LITE_OK ||
      rd_u8(rd, &c->flags) != MOQ_LITE_OK || (c->flags & ~0x7U) != 0 ||
      rd_u8(rd, &c->priority) != MOQ_LITE_OK ||
      rd_varint(rd, &cc) != MOQ_LITE_OK || cc > 31U)
    return MOQ_LITE_INVALID;
  c->chain_count = (size_t)cc;
  for (size_t i = 0; i < c->chain_count; i++) {
    if (rd_varint(rd, &c->chain[i]) != MOQ_LITE_OK || c->chain[i] == 0)
      return MOQ_LITE_INVALID;
  }
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_announce_start_body(writer_t *wr,
                                                   const void *ctx) {
  const moq_lite_announce_start_t *m = ctx;
  if (m->identity.len == 0 || m->identity.len > MOQ_LITE_MAX_IDENTITY_BYTES ||
      !moq_lite_utf8_valid(m->identity.data, m->identity.len) ||
      m->minted > 1U || (m->path_base == 0 && m->path_keep > 0) ||
      !moq_lite_path_valid(m->suffix.data, m->suffix.len, NULL))
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->path_base)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->path_keep)) != MOQ_LITE_OK ||
      (r = wr_bytes(wr, m->suffix)) != MOQ_LITE_OK ||
      (r = wr_bytes(wr, m->identity)) != MOQ_LITE_OK ||
      (r = wr_u8(wr, m->minted)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->epoch)) != MOQ_LITE_OK ||
      (r = wr_claim(wr, &m->claim)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_announce_start(uint8_t *buf, size_t cap,
                               const moq_lite_announce_start_t *msg,
                               size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_ANNOUNCE_START,
                         write_announce_start_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_announce_start_body(const uint8_t *body, size_t body_len,
                                    moq_lite_announce_start_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  size_t segs = 0;
  if (rd_varint(&rd, &msg_out->path_base) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->path_keep) != MOQ_LITE_OK ||
      (msg_out->path_base == 0 && msg_out->path_keep > 0) ||
      rd_string(&rd, &msg_out->suffix) != MOQ_LITE_OK ||
      !moq_lite_path_valid(msg_out->suffix.data, msg_out->suffix.len, &segs) ||
      rd_bytes(&rd, &msg_out->identity) != MOQ_LITE_OK ||
      msg_out->identity.len == 0 ||
      msg_out->identity.len > MOQ_LITE_MAX_IDENTITY_BYTES ||
      !moq_lite_utf8_valid(msg_out->identity.data, msg_out->identity.len) ||
      rd_u8(&rd, &msg_out->minted) != MOQ_LITE_OK || msg_out->minted > 1U ||
      rd_varint(&rd, &msg_out->epoch) != MOQ_LITE_OK ||
      rd_claim(&rd, &msg_out->claim) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (msg_out->path_base == 0 && msg_out->claim.above > segs)
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_announce_end_body(writer_t *wr,
                                                 const void *ctx) {
  const moq_lite_announce_end_t *m = ctx;
  if (m->lost > 1U)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r = wr_varint(wr, m->announce_id);
  if (r != MOQ_LITE_OK)
    return r;
  return wr_u8(wr, m->lost);
}

moq_lite_result_t
moq_lite_encode_announce_end(uint8_t *buf, size_t cap,
                             const moq_lite_announce_end_t *msg,
                             size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_ANNOUNCE_END,
                         write_announce_end_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_announce_end_body(const uint8_t *body, size_t body_len,
                                  moq_lite_announce_end_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  reader_t rd = {body, body_len, 0};
  if (rd_varint(&rd, &msg_out->announce_id) != MOQ_LITE_OK ||
      rd_u8(&rd, &msg_out->lost) != MOQ_LITE_OK || msg_out->lost > 1U ||
      rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

static moq_lite_result_t write_announce_update_body(writer_t *wr,
                                                    const void *ctx) {
  const moq_lite_announce_update_t *m = ctx;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->announce_id)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->epoch)) != MOQ_LITE_OK ||
      (r = wr_claim(wr, &m->claim)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_announce_update(uint8_t *buf, size_t cap,
                                const moq_lite_announce_update_t *msg,
                                size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, true, MOQ_LITE_ANNOUNCE_UPDATE,
                         write_announce_update_body, msg, written_out);
}

moq_lite_result_t
moq_lite_decode_announce_update_body(const uint8_t *body, size_t body_len,
                                     moq_lite_announce_update_t *msg_out) {
  if (!msg_out || (body_len > 0 && !body))
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  reader_t rd = {body, body_len, 0};
  if (rd_varint(&rd, &msg_out->announce_id) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->epoch) != MOQ_LITE_OK ||
      rd_claim(&rd, &msg_out->claim) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  return MOQ_LITE_OK;
}

/* GROUP / FRAME / GROUP_END (section 8.8) */

static moq_lite_result_t write_group_body(writer_t *wr, const void *ctx) {
  const moq_lite_group_t *m = ctx;
  if (m->group_start == MOQ_LITE_RESERVED_GROUP_START)
    return MOQ_LITE_INVALID;
  moq_lite_result_t r;
  if ((r = wr_varint(wr, m->subscribe_id)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->group_start)) != MOQ_LITE_OK ||
      (r = wr_varint(wr, m->frame_start)) != MOQ_LITE_OK)
    return r;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_group(uint8_t *buf, size_t cap,
                                        const moq_lite_group_t *msg,
                                        size_t *written_out) {
  if (!msg)
    return MOQ_LITE_INVALID;
  return encode_envelope(buf, cap, false, 0, write_group_body, msg,
                         written_out);
}

moq_lite_result_t moq_lite_decode_group(const uint8_t *buf, size_t len,
                                        moq_lite_group_t *msg_out,
                                        size_t *consumed_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  moq_lite_bytes_t body = {0};
  size_t total = 0;
  moq_lite_result_t r = moq_lite_peek_message(buf, len, &body, &total);
  if (r != MOQ_LITE_OK)
    return r;
  reader_t rd = {body.data, body.len, 0};
  if (rd_varint(&rd, &msg_out->subscribe_id) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->group_start) != MOQ_LITE_OK ||
      msg_out->group_start == MOQ_LITE_RESERVED_GROUP_START ||
      rd_varint(&rd, &msg_out->frame_start) != MOQ_LITE_OK || rd.pos != rd.len)
    return MOQ_LITE_INVALID;
  if (consumed_out)
    *consumed_out = total;
  return MOQ_LITE_OK;
}

moq_lite_result_t
moq_lite_encode_frame_header(uint8_t *buf, size_t cap, uint64_t payload_len,
                             bool has_timestamp_delta, uint64_t timestamp_delta,
                             bool has_inflated_size, uint64_t inflated_size,
                             size_t *written_out) {
  if (written_out)
    *written_out = 0;
  if (payload_len == UINT64_MAX)
    return MOQ_LITE_INVALID;
  writer_t wr = {.buf = buf, .cap = cap, .pos = 0, .counting = false};
  moq_lite_result_t r = wr_varint(&wr, payload_len + 1U);
  if (r != MOQ_LITE_OK)
    return r;
  if (has_timestamp_delta &&
      (r = wr_varint(&wr, timestamp_delta)) != MOQ_LITE_OK)
    return r;
  if (has_inflated_size && (r = wr_varint(&wr, inflated_size)) != MOQ_LITE_OK)
    return r;
  if (written_out)
    *written_out = wr.pos;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_encode_group_end(uint8_t *buf, size_t cap,
                                            uint64_t end_delta,
                                            size_t *written_out) {
  if (written_out)
    *written_out = 0;
  writer_t wr = {.buf = buf, .cap = cap, .pos = 0, .counting = false};
  moq_lite_result_t r = wr_varint(&wr, 0U);
  if (r != MOQ_LITE_OK)
    return r;
  if ((r = wr_varint(&wr, end_delta)) != MOQ_LITE_OK)
    return r;
  if (written_out)
    *written_out = wr.pos;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_decode_frame_header(
    const uint8_t *buf, size_t len, bool is_frame0, bool has_timescale,
    bool compressed, bool metadata_only, moq_lite_frame_header_t *hdr_out) {
  if (!hdr_out)
    return MOQ_LITE_INVALID;
  memset(hdr_out, 0, sizeof(*hdr_out));
  size_t pos = 0, n = 0;
  uint64_t raw_len = 0;
  moq_lite_result_t r = moq_lite_decode_varint(buf, len, &raw_len, &n);
  if (r != MOQ_LITE_OK)
    return r;
  pos += n;
  if (raw_len == 0) {
    uint64_t end_delta = 0;
    r = moq_lite_decode_varint(buf + pos, len - pos, &end_delta, &n);
    if (r != MOQ_LITE_OK)
      return r;
    pos += n;
    hdr_out->is_group_end = true;
    hdr_out->end_delta = end_delta;
    hdr_out->header_len = pos;
    return MOQ_LITE_OK;
  }
  hdr_out->payload_len = raw_len - 1U;
  if (has_timescale && !is_frame0) {
    r = moq_lite_decode_varint(buf + pos, len - pos, &hdr_out->timestamp_delta,
                               &n);
    if (r != MOQ_LITE_OK)
      return r;
    pos += n;
    hdr_out->has_timestamp_delta = true;
  }
  if (compressed && !metadata_only) {
    r = moq_lite_decode_varint(buf + pos, len - pos, &hdr_out->inflated_size,
                               &n);
    if (r != MOQ_LITE_OK)
      return r;
    pos += n;
    hdr_out->has_inflated_size = true;
  }
  hdr_out->header_len = pos;
  return MOQ_LITE_OK;
}

/* Track Datagram (section 5.3) */

size_t moq_lite_datagram_header_size(uint64_t subscribe_id,
                                     uint64_t timestamp) {
  return moq_lite_varint_size(MOQ_LITE_DGRAM_TYPE_TRACK) +
         moq_lite_varint_size(subscribe_id) + moq_lite_varint_size(timestamp);
}

size_t moq_lite_datagram_max_payload(size_t quic_datagram_limit,
                                     uint64_t subscribe_id,
                                     uint64_t timestamp) {
  size_t limit = quic_datagram_limit < MOQ_LITE_MAX_DATAGRAM_BYTES
                     ? quic_datagram_limit
                     : MOQ_LITE_MAX_DATAGRAM_BYTES;
  size_t hdr = moq_lite_datagram_header_size(subscribe_id, timestamp);
  return limit > hdr ? limit - hdr : 0U;
}

moq_lite_result_t moq_lite_encode_datagram(uint8_t *buf, size_t cap,
                                           size_t body_limit,
                                           const moq_lite_datagram_t *msg,
                                           size_t *written_out) {
  if (written_out)
    *written_out = 0;
  if (!msg || msg->type != MOQ_LITE_DGRAM_TYPE_TRACK ||
      (msg->payload.len > 0 && !msg->payload.data))
    return MOQ_LITE_INVALID;
  size_t effective_limit = body_limit < MOQ_LITE_MAX_DATAGRAM_BYTES
                               ? body_limit
                               : MOQ_LITE_MAX_DATAGRAM_BYTES;
  size_t hdr = moq_lite_datagram_header_size(msg->subscribe_id, msg->timestamp);
  if (msg->payload.len > effective_limit ||
      hdr > effective_limit - msg->payload.len)
    return MOQ_LITE_TOO_LARGE;
  size_t total = hdr + msg->payload.len;
  if (!buf || cap < total)
    return MOQ_LITE_BUFFER_TOO_SMALL;
  writer_t wr = {.buf = buf, .cap = cap, .pos = 0, .counting = false};
  moq_lite_result_t r;
  if ((r = wr_varint(&wr, msg->type)) != MOQ_LITE_OK ||
      (r = wr_varint(&wr, msg->subscribe_id)) != MOQ_LITE_OK ||
      (r = wr_varint(&wr, msg->timestamp)) != MOQ_LITE_OK ||
      (r = wr_raw(&wr, msg->payload.data, msg->payload.len)) != MOQ_LITE_OK)
    return r;
  if (written_out)
    *written_out = wr.pos;
  return MOQ_LITE_OK;
}

moq_lite_result_t moq_lite_decode_datagram(const uint8_t *buf, size_t len,
                                           moq_lite_datagram_t *msg_out) {
  if (!msg_out)
    return MOQ_LITE_INVALID;
  memset(msg_out, 0, sizeof(*msg_out));
  if (!buf || len == 0)
    return MOQ_LITE_INVALID;
  if (len > MOQ_LITE_MAX_DATAGRAM_BYTES)
    return MOQ_LITE_TOO_LARGE;
  reader_t rd = {buf, len, 0};
  if (rd_varint(&rd, &msg_out->type) != MOQ_LITE_OK)
    return MOQ_LITE_INVALID;
  if (msg_out->type != MOQ_LITE_DGRAM_TYPE_TRACK)
    return MOQ_LITE_OK; /* caller ignores unknown datagram types */
  if (rd_varint(&rd, &msg_out->subscribe_id) != MOQ_LITE_OK ||
      rd_varint(&rd, &msg_out->timestamp) != MOQ_LITE_OK)
    return MOQ_LITE_INVALID;
  msg_out->payload.data = rd.buf + rd.pos;
  msg_out->payload.len = rd.len - rd.pos;
  return MOQ_LITE_OK;
}
