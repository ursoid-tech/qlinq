#include "transport_stream.h"

#include "transport_internal.h"
#include "transport_tls.h"
#include "transport_wire.h"

#include "quicly/streambuf.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  transport_stream_ctx_t *ctx;
  uint8_t bytes[];
} retained_frame_t;

static void unlink_control_stream(transport_conn_t *conn,
                                  quicly_stream_t *stream) {
  if (!conn || !stream || !stream->data)
    return;
  transport_stream_ctx_t *ctx = stream->data;
  if (!ctx->control_linked)
    return;
  quicly_stream_t **cursor = &conn->control_streams;
  while (*cursor) {
    if (*cursor == stream) {
      *cursor = ctx->control_next;
      break;
    }
    transport_stream_ctx_t *cur_ctx = (*cursor)->data;
    if (!cur_ctx)
      break;
    cursor = &cur_ctx->control_next;
  }
  ctx->control_next = NULL;
  ctx->control_linked = false;
}

void transport_stream_set_role(quicly_stream_t *stream,
                               transport_stream_role_t role) {
  if (!stream || !stream->data)
    return;
  transport_stream_ctx_t *ctx = stream->data;
  transport_conn_t *conn = stream->conn ? *quicly_get_data(stream->conn) : NULL;
  ctx->role = role;
  if (role == TRANSPORT_STREAM_ROLE_CONTROL) {
    if (conn && !ctx->control_linked) {
      ctx->control_next = conn->control_streams;
      conn->control_streams = stream;
      ctx->control_linked = true;
    }
  } else {
    unlink_control_stream(conn, stream);
  }
}

bool transport_stream_is_control(const quicly_stream_t *stream) {
  if (!stream || !stream->data)
    return false;
  const transport_stream_ctx_t *ctx = stream->data;
  return ctx->role == TRANSPORT_STREAM_ROLE_CONTROL;
}

bool transport_stream_is_data(const quicly_stream_t *stream) {
  if (!stream || !stream->data)
    return false;
  const transport_stream_ctx_t *ctx = stream->data;
  return ctx->role == TRANSPORT_STREAM_ROLE_DATA;
}

bool transport_stream_control_pending(const quicly_stream_t *stream) {
  if (!stream || !stream->data)
    return false;
  const transport_stream_ctx_t *ctx = stream->data;
  return stream->sendstate.pending.num_ranges != 0 &&
         stream->sendstate.pending.ranges[0].start < ctx->control_end;
}

bool transport_conn_control_pending(const transport_conn_t *conn) {
  if (!conn)
    return false;
  for (const quicly_stream_t *s = conn->control_streams; s;) {
    if (transport_stream_control_pending(s))
      return true;
    const transport_stream_ctx_t *ctx = s->data;
    s = ctx ? ctx->control_next : NULL;
  }
  return conn->stream && transport_stream_control_pending(conn->stream);
}

bool transport_conn_control_can_send(transport_conn_t *conn) {
  if (!conn || !conn->quic)
    return false;
  int conn_unblocked = !quicly_is_blocked(conn->quic);
  for (quicly_stream_t *s = conn->control_streams; s;) {
    if (transport_stream_control_pending(s) &&
        quicly_stream_can_send(s, conn_unblocked))
      return true;
    transport_stream_ctx_t *ctx = s->data;
    s = ctx ? ctx->control_next : NULL;
  }
  return conn->stream && transport_stream_control_pending(conn->stream) &&
         quicly_stream_can_send(conn->stream, conn_unblocked);
}

static transport_t *stream_owner(quicly_stream_t *stream) {
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  return conn ? conn->transport : NULL;
}

static size_t vector_growth(const quicly_sendbuf_t *sb) {
  return sb->vecs.size < sb->vecs.capacity ? 0
         : sb->vecs.capacity               ? sb->vecs.capacity
                                           : 4;
}

static bool stream_can_accept_reserved(quicly_stream_t *stream,
                                       size_t frame_len,
                                       bool preserve_control_reserve,
                                       size_t *reserved_bytes,
                                       size_t *reserved_vectors) {
  if (!stream || !stream->conn || !stream->data)
    return false;
  transport_t *t = stream_owner(stream);
  if (!t)
    return false;
  size_t max_frame =
      (t->protocol_ops && t->protocol_ops->max_stream_frame_bytes)
          ? t->protocol_ops->max_stream_frame_bytes(t)
          : (TRANSPORT_WIRE_MAX_STREAM_PAYLOAD +
             QLINQ_WIRE_FRAME_HEADER_MAX_SIZE +
             QLINQ_WIRE_STREAM_PREFACE_MAX_SIZE);
  if (!quicly_sendstate_is_open(&stream->sendstate) ||
      quicly_get_state(stream->conn) >= QUICLY_STATE_CLOSING ||
      frame_len > max_frame)
    return false;
  transport_stream_ctx_t *ctx = stream->data;
  quicly_sendbuf_t *sb = &ctx->streambuf.egress;
  size_t stream_limit = t->limits.max_stream_egress_bytes;
  size_t endpoint_limit = t->limits.max_total_stream_egress_bytes;
  size_t vector_limit = TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS;
  size_t scaled_vectors = endpoint_limit / 2048U;
  if (scaled_vectors > vector_limit)
    vector_limit = scaled_vectors;
  /* bound tiny control frames without making large-object throughput depend on
   * a fixed frame count */
  size_t frame_limit =
      stream_limit / TRANSPORT_STREAM_MIN_FRAME_ACCOUNTING_BYTES;
  if (frame_limit > vector_limit)
    frame_limit = vector_limit;
  if (preserve_control_reserve) {
    if (endpoint_limit <= TRANSPORT_STREAM_ENDPOINT_CONTROL_BYTE_RESERVE ||
        vector_limit <= TRANSPORT_STREAM_ENDPOINT_CONTROL_VECTOR_RESERVE)
      return false;
    endpoint_limit -= TRANSPORT_STREAM_ENDPOINT_CONTROL_BYTE_RESERVE;
    vector_limit -= TRANSPORT_STREAM_ENDPOINT_CONTROL_VECTOR_RESERVE;
    if (transport_stream_is_control(stream)) {
      if (stream_limit <= TRANSPORT_STREAM_CONTROL_BYTE_RESERVE ||
          frame_limit <= TRANSPORT_STREAM_CONTROL_FRAME_RESERVE)
        return false;
      stream_limit -= TRANSPORT_STREAM_CONTROL_BYTE_RESERVE;
      frame_limit -= TRANSPORT_STREAM_CONTROL_FRAME_RESERVE;
    }
  }
  if (frame_limit == 0)
    return false;
  size_t frame_bytes = sizeof(retained_frame_t) + frame_len;
  /* check the backlog before adding the next whole frame */
  if (transport_stream_is_data(stream) && t->limits.max_stream_unsent_bytes &&
      sb->bytes_written > stream->sendstate.size_inflight &&
      sb->bytes_written - stream->sendstate.size_inflight >=
          t->limits.max_stream_unsent_bytes)
    return false;
  size_t stream_bytes = ctx->retained_frame_bytes +
                        sb->vecs.capacity * sizeof(quicly_sendbuf_vec_t);
  if (sb->vecs.size >= frame_limit || stream_bytes > stream_limit ||
      frame_bytes > stream_limit - stream_bytes ||
      t->stats.ep.stream_egress_bytes > endpoint_limit ||
      *reserved_bytes > endpoint_limit - t->stats.ep.stream_egress_bytes ||
      frame_bytes >
          endpoint_limit - t->stats.ep.stream_egress_bytes - *reserved_bytes ||
      t->stats.ep.stream_egress_vector_capacity > vector_limit ||
      *reserved_vectors >
          vector_limit - t->stats.ep.stream_egress_vector_capacity)
    return false;
  size_t growth = vector_growth(sb);
  size_t available = vector_limit - t->stats.ep.stream_egress_vector_capacity -
                     *reserved_vectors;
  size_t stream_slots = (stream_limit - stream_bytes - frame_bytes) /
                        sizeof(quicly_sendbuf_vec_t);
  size_t endpoint_slots = (endpoint_limit - t->stats.ep.stream_egress_bytes -
                           *reserved_bytes - frame_bytes) /
                          sizeof(quicly_sendbuf_vec_t);
  if (growth > available)
    growth = available;
  if (growth > stream_slots)
    growth = stream_slots;
  if (growth > endpoint_slots)
    growth = endpoint_slots;
  if (sb->vecs.size == sb->vecs.capacity && growth == 0)
    return false;
  *reserved_bytes += frame_bytes + growth * sizeof(quicly_sendbuf_vec_t);
  *reserved_vectors += growth;
  return true;
}

bool transport_stream_can_accept(quicly_stream_t *stream, size_t frame_len,
                                 bool preserve_control_reserve) {
  size_t bytes = 0, vectors = 0;
  return stream_can_accept_reserved(stream, frame_len, preserve_control_reserve,
                                    &bytes, &vectors);
}

bool transport_stream_can_accept_batch(quicly_stream_t *stream,
                                       size_t frame_len, size_t *bytes,
                                       size_t *vectors) {
  return stream_can_accept_reserved(stream, frame_len, true, bytes, vectors);
}

bool transport_stream_can_accept_new_batch(quicly_conn_t *conn,
                                           size_t frame_len, size_t *bytes,
                                           size_t *vectors) {
  transport_stream_ctx_t ctx = {.role = TRANSPORT_STREAM_ROLE_DATA};
  quicly_stream_t stream = {.conn = conn, .data = &ctx};
  quicly_sendstate_init(&stream.sendstate);
  bool ok =
      stream_can_accept_reserved(&stream, frame_len, true, bytes, vectors);
  quicly_sendstate_dispose(&stream.sendstate);
  return ok;
}

static quicly_error_t flatten_frame(quicly_sendbuf_vec_t *vec, void *dst,
                                    size_t off, size_t len) {
  retained_frame_t *frame = vec->cbdata;
  memcpy(dst, frame->bytes + off, len);
  return 0;
}

static void discard_frame(quicly_sendbuf_vec_t *vec) {
  retained_frame_t *frame = vec->cbdata;
  size_t bytes = sizeof(*frame) + vec->len;
  transport_stream_ctx_t *ctx = frame->ctx;
  assert(ctx->retained_frame_bytes >= bytes &&
         ctx->owner->stats.ep.stream_egress_bytes >= bytes);
  ctx->retained_frame_bytes -= bytes;
  ctx->owner->stats.ep.stream_egress_bytes -= bytes;
  assert(ctx->owner->stats.ep.stream_egress_frames != 0);
  ctx->owner->stats.ep.stream_egress_frames--;
  free(frame);
}

static const quicly_streambuf_sendvec_callbacks_t retained_callbacks = {
    flatten_frame, discard_frame};

bool transport_stream_has_retained_frame(quicly_stream_t *stream, uint8_t type,
                                         const void *payload,
                                         size_t payload_len) {
  if (!stream || !stream->conn || !stream->data ||
      !quicly_sendstate_is_open(&stream->sendstate) ||
      quicly_get_state(stream->conn) >= QUICLY_STATE_CLOSING ||
      (payload_len != 0 && !payload) ||
      payload_len > TRANSPORT_WIRE_MAX_STREAM_PAYLOAD)
    return false;
  uint8_t header[QLINQ_WIRE_FRAME_HEADER_MAX_SIZE];
  size_t hdr_len = 0;
  if (qlinq_wire_encode_frame_header(header, sizeof(header), type, payload_len,
                                     TRANSPORT_WIRE_MAX_STREAM_PAYLOAD,
                                     &hdr_len) != QLINQ_WIRE_OK)
    return false;
  transport_stream_ctx_t *ctx = stream->data;
  const quicly_sendbuf_t *sb = &ctx->streambuf.egress;
  for (size_t i = sb->vecs.size; i != 0; i--) {
    const quicly_sendbuf_vec_t *vec = &sb->vecs.entries[i - 1];
    if (vec->cb != &retained_callbacks || vec->len != hdr_len + payload_len)
      continue;
    const retained_frame_t *frame = vec->cbdata;
    if (memcmp(frame->bytes, header, hdr_len) == 0 &&
        (payload_len == 0 ||
         memcmp(frame->bytes + hdr_len, payload, payload_len) == 0))
      return true;
  }
  return false;
}

static void release_vector_capacity(transport_stream_ctx_t *ctx, size_t count) {
  if (!count)
    return;
  assert(ctx->owner &&
         ctx->owner->stats.ep.stream_egress_vector_capacity >= count);
  ctx->owner->stats.ep.stream_egress_vector_capacity -= count;
  size_t bytes = count * sizeof(quicly_sendbuf_vec_t);
  assert(ctx->owner->stats.ep.stream_egress_bytes >= bytes);
  ctx->owner->stats.ep.stream_egress_bytes -= bytes;
}

void transport_stream_egress_shift(quicly_stream_t *stream, size_t delta) {
  transport_stream_ctx_t *ctx = stream->data;
  quicly_sendbuf_t *sb = &ctx->streambuf.egress;
  size_t capacity = sb->vecs.capacity, size = sb->vecs.size;
  size_t first_offset = sb->off_in_first_vec;
  quicly_streambuf_egress_shift(stream, delta);
  size_t removed = size - sb->vecs.size;
  if (ctx->emit_index < removed) {
    ctx->emit_index = ctx->emit_prefix = 0;
  } else {
    ctx->emit_index -= removed;
    ctx->emit_prefix -= first_offset + delta - sb->off_in_first_vec;
  }
  if (sb->vecs.capacity > 4 && sb->vecs.size <= sb->vecs.capacity / 4) {
    size_t compact = 4;
    while (compact < sb->vecs.size)
      compact *= 2;
    quicly_sendbuf_vec_t *entries =
        realloc(sb->vecs.entries, compact * sizeof(*entries));
    if (entries) {
      sb->vecs.entries = entries;
      sb->vecs.capacity = compact;
    }
  }
  release_vector_capacity(ctx, capacity - sb->vecs.capacity);
}

void transport_stream_egress_emit(quicly_stream_t *stream, size_t off,
                                  void *dst, size_t *len, int *wrote_all) {
  transport_stream_ctx_t *ctx = stream->data;
  quicly_sendbuf_t *sb = &ctx->streambuf.egress;
  if (*len == 0) {
    quicly_sendbuf_emit(stream, sb, off, dst, len, wrote_all);
    return;
  }
  size_t position = off + sb->off_in_first_vec;
  size_t index = 0, prefix = 0;
  if (position >= ctx->emit_prefix) {
    index = ctx->emit_index;
    prefix = ctx->emit_prefix;
  }
  while (index < sb->vecs.size &&
         position - prefix >= sb->vecs.entries[index].len) {
    prefix += sb->vecs.entries[index++].len;
  }
  if (prefix >= ctx->emit_prefix) {
    ctx->emit_index = index;
    ctx->emit_prefix = prefix;
  }
  quicly_sendbuf_t suffix = *sb;
  if (index != 0)
    suffix.vecs.entries += index;
  suffix.vecs.size -= index;
  suffix.vecs.capacity -= index;
  suffix.off_in_first_vec = 0;
  quicly_sendbuf_emit(stream, &suffix, position - prefix, dst, len, wrote_all);
  ctx->emitted_bytes += *len;
}

ptls_iovec_t transport_stream_ingress_get(quicly_stream_t *stream) {
  transport_stream_ctx_t *ctx = stream->data;
  ptls_buffer_t remaining = ctx->streambuf.ingress;
  if (ctx->ingress_prefix != 0)
    remaining.base += ctx->ingress_prefix;
  remaining.off -= ctx->ingress_prefix;
  return quicly_recvbuf_get(stream, &remaining);
}

int transport_stream_ingress_receive(quicly_stream_t *stream, size_t off,
                                     const void *src, size_t len) {
  transport_stream_ctx_t *ctx = stream->data;
  ptls_buffer_t *buffer = &ctx->streambuf.ingress;
  if (len == 0)
    return 0;
  if (off > SIZE_MAX - ctx->ingress_prefix ||
      len > SIZE_MAX - ctx->ingress_prefix - off) {
    transport_t *t = stream_owner(stream);
    if (t)
      t->stats.ep.resource_limit_errors++;
    quicly_close(stream->conn, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                 "stream receive offset overflow");
    return -1;
  }
  size_t remaining = buffer->off - ctx->ingress_prefix;
  if (off + ctx->ingress_prefix + len > buffer->capacity &&
      ctx->ingress_prefix != 0 && ctx->ingress_prefix >= remaining) {
    memmove(buffer->base, buffer->base + ctx->ingress_prefix, remaining);
    buffer->off = remaining;
    ctx->ingress_prefix = 0;
  }
  return quicly_recvbuf_receive(stream, buffer, off + ctx->ingress_prefix, src,
                                len);
}

void transport_stream_ingress_shift(quicly_stream_t *stream, size_t delta) {
  transport_stream_ctx_t *ctx = stream->data;
  ptls_buffer_t *buffer = &ctx->streambuf.ingress;
  assert(delta <= buffer->off - ctx->ingress_prefix);
  ctx->ingress_prefix += delta;
  size_t remaining = buffer->off - ctx->ingress_prefix;
  if (remaining == 0) {
    buffer->off = 0;
    ctx->ingress_prefix = 0;
  }
  quicly_stream_sync_recvbuf(stream, delta);
}

void transport_stream_destroy(quicly_stream_t *stream, quicly_error_t err) {
  transport_stream_ctx_t *ctx = stream->data;
  if (stream->conn)
    unlink_control_stream(*quicly_get_data(stream->conn), stream);
  release_vector_capacity(ctx, ctx->streambuf.egress.vecs.capacity);
  quicly_streambuf_destroy(stream, err);
}

static bool write_failed(quicly_stream_t *stream, bool application_data) {
  if (!application_data) {
    transport_conn_t *conn = *quicly_get_data(stream->conn);
    if (conn && quicly_get_state(stream->conn) < QUICLY_STATE_CLOSING) {
      conn->transport->stats.ep.stream_control_failures++;
      conn->transport->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "reliable control queue exhausted");
    }
  }
  return false;
}

static bool write_retained_bytes(quicly_stream_t *stream, bool application_data,
                                 const void *hdr, size_t hdr_len,
                                 const void *prefix, size_t prefix_len,
                                 const void *payload, size_t payload_len) {
  size_t frame_len = hdr_len + prefix_len + payload_len;
  size_t reserved_bytes = 0, planned_growth = 0;
  if (!stream_can_accept_reserved(stream, frame_len, application_data,
                                  &reserved_bytes, &planned_growth)) {
    transport_t *t = stream_owner(stream);
    if (t)
      t->stats.ep.stream_egress_blocked++;
    return write_failed(stream, application_data);
  }
  transport_stream_ctx_t *ctx = stream->data;
  ctx->owner = stream_owner(stream);
  retained_frame_t *retained = malloc(sizeof(*retained) + frame_len);
  if (!retained)
    return write_failed(stream, application_data);
  retained->ctx = ctx;
  uint8_t *frame = retained->bytes;
  if (hdr_len > 0)
    memcpy(frame, hdr, hdr_len);
  if (prefix_len > 0)
    memcpy(frame + hdr_len, prefix, prefix_len);
  if (payload_len > 0)
    memcpy(frame + hdr_len + prefix_len, payload, payload_len);

  quicly_sendbuf_vec_t vec = {&retained_callbacks, frame_len, retained};
  quicly_sendbuf_t *sb = &ctx->streambuf.egress;
  size_t old_size = sb->vecs.size, old_capacity = sb->vecs.capacity;
  if (planned_growth != vector_growth(sb)) {
    size_t capacity = old_capacity + planned_growth;
    quicly_sendbuf_vec_t *entries =
        realloc(sb->vecs.entries, capacity * sizeof(*entries));
    if (!entries) {
      free(retained);
      return write_failed(stream, application_data);
    }
    sb->vecs.entries = entries;
    sb->vecs.capacity = capacity;
  }
  int ret = quicly_streambuf_egress_write_vec(stream, &vec);
  transport_stats_t *stats = &ctx->owner->stats;
  size_t growth = sb->vecs.capacity - old_capacity;
  stats->ep.stream_egress_vector_capacity += growth;
  stats->ep.stream_egress_bytes += growth * sizeof(quicly_sendbuf_vec_t);
  bool appended = sb->vecs.size != old_size;
  if (appended) {
    if (!application_data)
      ctx->control_end = sb->bytes_written;
    size_t bytes = sizeof(*retained) + frame_len;
    ctx->retained_frame_bytes += bytes;
    stats->ep.stream_egress_bytes += bytes;
    stats->ep.stream_egress_frames++;
  } else {
    free(retained);
  }
  if (stats->ep.stream_egress_bytes > stats->ep.stream_egress_peak_bytes)
    stats->ep.stream_egress_peak_bytes = stats->ep.stream_egress_bytes;
  if (stats->ep.stream_egress_frames > stats->ep.stream_egress_peak_frames)
    stats->ep.stream_egress_peak_frames = stats->ep.stream_egress_frames;
  if (stats->ep.stream_egress_vector_capacity >
      stats->ep.stream_egress_peak_vectors)
    stats->ep.stream_egress_peak_vectors =
        stats->ep.stream_egress_vector_capacity;
  return ret == 0 ? true : write_failed(stream, application_data && !appended);
}

bool transport_stream_write_retained(quicly_stream_t *stream,
                                     bool application_data, const void *part0,
                                     size_t len0, const void *part1,
                                     size_t len1, const void *part2,
                                     size_t len2) {
  if (!stream || !stream->conn || !stream->data || (len0 > 0 && !part0) ||
      (len1 > 0 && !part1) || (len2 > 0 && !part2) || len0 > SIZE_MAX - len1 ||
      len0 + len1 > SIZE_MAX - len2)
    return false;
  if (!transport_tls_application_allowed(*quicly_get_data(stream->conn)))
    return false;
  return write_retained_bytes(stream, application_data, part0, len0, part1,
                              len1, part2, len2);
}

bool transport_stream_write_parts(quicly_stream_t *stream, uint8_t type,
                                  const void *prefix, size_t prefix_len,
                                  const void *payload, size_t payload_len) {
  if (!stream || !stream->conn || !stream->data ||
      prefix_len > SIZE_MAX - payload_len || (prefix_len > 0 && !prefix) ||
      (payload_len > 0 && !payload))
    return false;
  size_t wire_payload_len = prefix_len + payload_len;
  uint8_t header[QLINQ_WIRE_FRAME_HEADER_MAX_SIZE];
  size_t hdr_len = 0;
  if (qlinq_wire_encode_frame_header(
          header, sizeof(header), type, wire_payload_len,
          TRANSPORT_WIRE_MAX_STREAM_PAYLOAD, &hdr_len) != QLINQ_WIRE_OK)
    return false;
  return transport_stream_write_retained(stream, false, header, hdr_len, prefix,
                                         prefix_len, payload, payload_len);
}

bool transport_stream_write_frame(quicly_stream_t *stream, uint8_t type,
                                  const void *payload, size_t payload_len) {
  return transport_stream_write_parts(stream, type, payload, payload_len, NULL,
                                      0);
}

bool transport_stream_write_track_frame(quicly_stream_t *stream, uint8_t type,
                                        uint64_t sub_id,
                                        const moq_track_id_t *track_id) {
  if (!track_id)
    return false;
  size_t name_len = strnlen(track_id->name, sizeof(track_id->name));
  if (name_len > QLINQ_WIRE_MAX_TRACK_NAME)
    return false;

  qlinq_wire_track_t wire_track = {.sub_id = sub_id,
                                   .track_type = (uint8_t)track_id->type,
                                   .flags = track_id->flags};
  memcpy(wire_track.name, track_id->name, name_len);
  wire_track.name[name_len] = '\0';
  uint8_t payload[QLINQ_WIRE_TRACK_MAX_SIZE];
  size_t encoded_len = 0;
  if (qlinq_wire_encode_track(payload, sizeof(payload), &wire_track,
                              &encoded_len) != QLINQ_WIRE_OK)
    return false;
  return transport_stream_write_frame(stream, type, payload, encoded_len);
}

size_t transport_stream_object_frame_size(const quicly_stream_t *stream,
                                          uint64_t sub_id,
                                          const moq_object_t *object) {
  if (!object)
    return 0;
  qlinq_wire_reliable_record_t rec = {.is_keyframe = object->is_keyframe,
                                      .priority = object->priority,
                                      .group_id = object->group_id,
                                      .object_id = object->object_id};
  size_t preface = 0;
  const transport_stream_ctx_t *ctx = stream ? stream->data : NULL;
  if (!ctx || !ctx->preface_sent)
    preface = 1U + qlinq_wire_varint_size(sub_id);
  size_t rec_hdr = qlinq_wire_reliable_record_header_size(&rec, object->size);
  if (!rec_hdr)
    return 0;
  return preface + rec_hdr + object->size;
}

bool transport_stream_write_object_frame(quicly_stream_t *stream,
                                         uint64_t sub_id,
                                         const moq_object_t *object,
                                         size_t *framing_bytes_out) {
  if (!stream || !stream->conn || !stream->data || !object ||
      (object->size > 0 && !object->data) ||
      object->size > TRANSPORT_MAX_RELIABLE_OBJECT_SIZE)
    return false;
  if (!transport_tls_application_allowed(*quicly_get_data(stream->conn)))
    return false;
  transport_stream_ctx_t *ctx = stream->data;
  uint8_t preface[QLINQ_WIRE_STREAM_PREFACE_MAX_SIZE];
  size_t preface_len = 0;
  if (!ctx->preface_sent) {
    if (qlinq_wire_encode_stream_preface(preface, sizeof(preface),
                                         QLINQ_WIRE_STREAM_TYPE_RELIABLE,
                                         sub_id, &preface_len) != QLINQ_WIRE_OK)
      return false;
  } else if (ctx->sub_id != sub_id) {
    return false;
  }
  qlinq_wire_reliable_record_t rec = {.is_keyframe = object->is_keyframe,
                                      .priority = object->priority,
                                      .group_id = object->group_id,
                                      .object_id = object->object_id};
  uint8_t rec_hdr[QLINQ_WIRE_RELIABLE_RECORD_HEADER_MAX_SIZE];
  size_t rec_hdr_len = 0;
  if (qlinq_wire_encode_reliable_record_header(
          rec_hdr, sizeof(rec_hdr), &rec, object->size,
          TRANSPORT_MAX_RELIABLE_OBJECT_SIZE, &rec_hdr_len) != QLINQ_WIRE_OK)
    return false;
  if (!transport_stream_write_retained(stream, true, preface, preface_len,
                                       rec_hdr, rec_hdr_len, object->data,
                                       object->size))
    return false;
  if (!ctx->preface_sent) {
    ctx->preface_sent = true;
    ctx->sub_id = sub_id;
  }
  if (framing_bytes_out)
    *framing_bytes_out = preface_len + rec_hdr_len;
  return true;
}

bool transport_stream_write_track_end_frame(quicly_stream_t *stream,
                                            uint64_t sub_id, uint64_t group_id,
                                            uint64_t final_object_id) {
  uint8_t payload[QLINQ_WIRE_TRACK_END_MAX_SIZE];
  size_t written = 0;
  qlinq_wire_track_end_t end = {.sub_id = sub_id,
                                .group_id = group_id,
                                .final_object_id = final_object_id};
  if (qlinq_wire_encode_track_end(payload, sizeof(payload), &end, &written) !=
      QLINQ_WIRE_OK)
    return false;
  return transport_stream_write_frame(stream, QLINQ_WIRE_TRACK_END, payload,
                                      written);
}

bool transport_stream_write_track_checkpoint_frame(
    quicly_stream_t *stream, uint64_t sub_id, uint64_t group_id,
    uint64_t first_object_id, uint64_t final_object_id, bool baseline) {
  uint8_t payload[QLINQ_WIRE_TRACK_CHECKPOINT_MAX_SIZE];
  size_t written = 0;
  qlinq_wire_track_checkpoint_t checkpoint = {
      .sub_id = sub_id,
      .flags = baseline ? QLINQ_WIRE_CHECKPOINT_BASELINE : 0,
      .group_id = group_id,
      .first_object_id = first_object_id,
      .final_object_id = final_object_id};
  if (qlinq_wire_encode_track_checkpoint(payload, sizeof(payload), &checkpoint,
                                         &written) != QLINQ_WIRE_OK)
    return false;
  return transport_stream_write_frame(stream, QLINQ_WIRE_TRACK_CHECKPOINT,
                                      payload, written);
}

bool transport_stream_write_track_checkpoint_ack_frame(
    quicly_stream_t *stream, uint64_t sub_id, uint64_t group_id,
    uint64_t final_object_id) {
  uint8_t payload[QLINQ_WIRE_TRACK_CHECKPOINT_ACK_MAX_SIZE];
  size_t written = 0;
  qlinq_wire_track_checkpoint_ack_t ack = {.sub_id = sub_id,
                                           .group_id = group_id,
                                           .final_object_id = final_object_id};
  if (qlinq_wire_encode_track_checkpoint_ack(payload, sizeof(payload), &ack,
                                             &written) != QLINQ_WIRE_OK)
    return false;
  return transport_stream_write_frame(stream, QLINQ_WIRE_TRACK_CHECKPOINT_ACK,
                                      payload, written);
}

bool transport_stream_write_block_frontier_frame(
    quicly_stream_t *stream, uint64_t sub_id, uint64_t group_id,
    uint64_t object_id, uint16_t final_k, bool group_end, uint64_t send_time_ns,
    uint64_t remaining_budget_us) {
  uint8_t payload[QLINQ_WIRE_BLOCK_FRONTIER_MAX_SIZE];
  size_t written = 0;
  qlinq_wire_block_frontier_t frontier = {.sub_id = sub_id,
                                          .group_id = group_id,
                                          .object_id = object_id,
                                          .final_k = final_k,
                                          .group_end = group_end,
                                          .send_time_ns = send_time_ns,
                                          .remaining_budget_us =
                                              remaining_budget_us};
  if (qlinq_wire_encode_block_frontier(payload, sizeof(payload), &frontier,
                                       &written) != QLINQ_WIRE_OK)
    return false;
  return transport_stream_write_frame(stream, QLINQ_WIRE_BLOCK_FRONTIER,
                                      payload, written);
}
