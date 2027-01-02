#include "transport_moq_lite.h"

#include "moq_lite_wire.h"
#include "transport_internal.h"
#include "transport_quicly_internal.h"
#include "transport_stream.h"
#include "transport_tls.h"

#include <quicly/ranges.h>
#include <stdlib.h>
#include <string.h>

#define MOQ_LITE_RETIRED_PEER_IDS 256U
#define MOQ_LITE_MAX_PREFIXES 32U
#define MOQ_LITE_MAX_PEER_ANNOUNCES 1024U
#define MOQ_LITE_MAX_PENDING_GROUPS 256U
#define MOQ_LITE_MAX_PENDING_BYTES (4U * 1024U * 1024U)
/* Each sorted range set grows on demand, to at most 512 KiB per set. */
#define MOQ_LITE_SPAN_CAPACITY (512U * 1024U / sizeof(quicly_range_t))
#define MOQ_LITE_SHUTDOWN_TIMEOUT_MS 2000

typedef struct moq_lite_pub_sub moq_lite_pub_sub_t;
typedef struct moq_lite_rx_sub moq_lite_rx_sub_t;
typedef struct moq_lite_stream moq_lite_stream_t;

typedef struct {
  bool active;
  uint64_t id;
  moq_lite_anchor_t start;
  moq_lite_anchor_t end;
} moq_lite_pub_range_t;

struct moq_lite_pub_sub {
  moq_lite_pub_sub_t *next;
  uint64_t sub_id;
  moq_track_id_t track_id;
  bool is_datagram;
  uint8_t meta;
  uint8_t subscriber_priority;
  quicly_stream_t *ctrl_stream;
  quicly_stream_t *group_stream;
  bool has_active_group;
  uint64_t active_group_start;
  /* Absolute timestamp of the last frame written to this particular stream.
   * For scale-less tracks it stays equal to active_group_start. */
  uint64_t active_last_timestamp;
  bool has_opened_group;
  uint64_t max_opened_group;
  uint64_t next_group_start;
  bool abandoned_group_valid;
  uint64_t abandoned_group;
  uint64_t frames_in_group;
  uint64_t dgram_fin_seq[TRANSPORT_MAX_QUIC_PATHS];
  bool started;
  bool ended;
  bool fin_pending;
  bool peer_fin;
  size_t live_ranges;
  uint64_t next_range_id;
  moq_lite_pub_range_t ranges[MOQ_LITE_MAX_DECODE_RANGES];
};

struct moq_lite_rx_sub {
  moq_lite_rx_sub_t *next;
  uint64_t sub_id;
  moq_track_id_t track_id;
  bool is_datagram;
  quicly_stream_t *ctrl_stream;
  quicly_stream_t *track_stream;
  quicly_stream_t *group_streams;
  bool info_received;
  uint64_t timescale;
  uint64_t compression;
  bool has_start;
  bool has_end_group;
  bool end_emitted;
  uint64_t settled_through;
  bool settlement_overflow;
  size_t pending_count;
  quicly_ranges_t settled;
  quicly_ranges_t dropped;
  moq_lite_stream_t *pending_groups;
  size_t pending_bytes;
  uint64_t end_group;
};

struct moq_lite_stream {
  moq_lite_stream_t *next_pending;
  uint8_t *saved;
  size_t saved_len;
  size_t saved_offset;
  bool detached;
  bool is_uni;
  bool is_local;
  bool type_parsed;
  uint64_t stream_type;
  bool first_msg_parsed;
  bool tracks_live;
  bool waiting_info;
  union {
    char tracks_broadcast[64]; /* TRACKS listing */
    char pending_track[64]; /* TRACK or DATAGRAMS demand before publication */
  };
  bool group_end_seen;
  uint64_t group_end_pos;
  bool group_ended;
  uint64_t sub_id;
  uint64_t group_start;
  uint64_t frame_start;
  uint64_t frame_index;
  uint64_t last_timestamp;
  bool has_frame0;
  bool announce_in_edit;
  bool in_rx_list;
  quicly_stream_t *next_group_stream;
};

typedef struct {
  bool active;
  uint64_t prefix_id;
  bool pending_synced;
  char prefix[MOQ_LITE_MAX_PATH_BYTES + 1U];
  size_t prefix_len;
  uint8_t hidden;
} moq_lite_peer_prefix_t;

typedef struct {
  bool active;
  uint64_t announce_id;
  char broadcast[64];
  char identity[33];
} moq_lite_local_announce_t;

typedef struct {
  bool active;
  bool removing;
  bool pending_add;
  uint64_t prefix_id;
  char *prefix;
  size_t prefix_len;
} moq_lite_local_watch_t;

typedef struct {
  bool active;
  bool overflowed;
  bool unavailable;
  bool emitted_active;
  bool minted;
  uint64_t announce_id;
  char *broadcast_path;
  size_t path_len;
  size_t segments;
  char *identity;
  size_t identity_len;
  uint64_t epoch;
  uint64_t cost;
  uint8_t priority;
} moq_lite_peer_announce_t;

typedef struct {
  bool is_client;
  bool setup_sent;
  bool setup_received;
  bool goaway_sent;
  bool goaway_received;
  bool auth_sent;
  bool auth_received;
  bool auth_rejected;
  int64_t auth_reject_deadline_ms;
  size_t outgoing_groups;
  bool shutdown_pending;
  int64_t shutdown_deadline_ms;
  char shutdown_reason[64];
  quicly_stream_t *goaway_stream;
  quicly_stream_t *auth_stream;
  quicly_stream_t *peer_announce_stream;
  quicly_stream_t *local_announce_stream;
  uint64_t next_local_sub_id;
  uint64_t retired_peer_ids[MOQ_LITE_RETIRED_PEER_IDS];
  size_t retired_peer_id_count;
  size_t retired_peer_id_next;
  uint64_t evicted_peer_id_max;
  bool peer_announce_in_edit;
  uint64_t peer_next_prefix_id;
  moq_lite_peer_prefix_t peer_prefixes[MOQ_LITE_MAX_PREFIXES];
  uint64_t local_next_announce_id;
  moq_lite_local_announce_t *local_announces;
  size_t local_announce_count;
  size_t local_announce_cap;
  uint64_t local_next_watch_prefix_id;
  bool watch_edit_in_flight;
  moq_lite_local_watch_t local_watches[MOQ_LITE_MAX_PREFIXES];
  uint64_t peer_next_announce_id;
  moq_lite_peer_announce_t *peer_announces;
  size_t peer_announce_count;
  size_t peer_announce_cap;
  uint64_t path_dgram_queued_total[TRANSPORT_MAX_QUIC_PATHS];
  uint8_t *peer_setup_token;
  size_t peer_setup_token_len;
  uint64_t identity_epoch;
  char identity[33];
  moq_lite_pub_sub_t *pub_subs;
  size_t pub_sub_count;
  moq_lite_rx_sub_t *rx_subs;
  size_t rx_sub_count;
} moq_lite_conn_t;

static void lite_close_session(transport_conn_t *conn, uint64_t code,
                               const char *reason) {
  if (!conn || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return;
  if (code == MOQ_LITE_SESSION_PROTOCOL_VIOLATION && conn->transport)
    conn->transport->stats.ep.protocol_errors++;
  (void)quicly_close(conn->quic, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(code),
                     reason ? reason : "moq-lite error");
}

static void lite_reset_stream(quicly_stream_t *stream, uint64_t code) {
  if (!stream || !stream->conn)
    return;
  quicly_error_t err = QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(code);
  if (quicly_stream_has_send_side(quicly_is_client(stream->conn),
                                  stream->stream_id) &&
      quicly_sendstate_is_open(&stream->sendstate))
    quicly_reset_stream(stream, err);
  if (quicly_stream_has_receive_side(quicly_is_client(stream->conn),
                                     stream->stream_id) &&
      !quicly_recvstate_transfer_complete(&stream->recvstate))
    quicly_request_stop(stream, err);
}

static void lite_fin_stream(quicly_stream_t *stream) {
  if (!stream || !stream->conn)
    return;
  if (quicly_stream_has_send_side(quicly_is_client(stream->conn),
                                  stream->stream_id) &&
      quicly_sendstate_is_open(&stream->sendstate))
    (void)quicly_streambuf_egress_shutdown(stream);
}

static moq_lite_stream_t *lite_stream_state(quicly_stream_t *stream) {
  if (!stream || !stream->data)
    return NULL;
  transport_stream_ctx_t *ctx = stream->data;
  return (moq_lite_stream_t *)ctx->proto_data;
}

static moq_lite_pub_sub_t *find_pub_sub_by_id(moq_lite_conn_t *lite,
                                              uint64_t sub_id) {
  for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
    if (ps->sub_id == sub_id)
      return ps;
  }
  return NULL;
}

static moq_lite_rx_sub_t *find_rx_sub_by_id(moq_lite_conn_t *lite,
                                            uint64_t sub_id) {
  for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->sub_id == sub_id)
      return rs;
  }
  return NULL;
}

static moq_lite_rx_sub_t *find_rx_sub_by_track(moq_lite_conn_t *lite,
                                               const moq_track_id_t *track) {
  bool is_dgram =
      transport_track_delivery(track->flags) == QLINQ_DELIVERY_DATAGRAM;
  for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->is_datagram == is_dgram &&
        strcmp(rs->track_id.name, track->name) == 0)
      return rs;
  }
  return NULL;
}

static bool peer_sub_id_used(const moq_lite_conn_t *lite, uint64_t sub_id) {
  for (const moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
    if (ps->sub_id == sub_id)
      return true;
  }
  if (lite->evicted_peer_id_max != 0 && sub_id <= lite->evicted_peer_id_max)
    return true;
  for (size_t i = 0; i < lite->retired_peer_id_count; i++) {
    if (lite->retired_peer_ids[i] == sub_id)
      return true;
  }
  return false;
}

static void record_retired_peer_sub_id(moq_lite_conn_t *lite, uint64_t sub_id) {
  if (lite->retired_peer_id_count < MOQ_LITE_RETIRED_PEER_IDS) {
    lite->retired_peer_ids[lite->retired_peer_id_count++] = sub_id;
  } else {
    uint64_t evicted = lite->retired_peer_ids[lite->retired_peer_id_next];
    if (evicted > lite->evicted_peer_id_max)
      lite->evicted_peer_id_max = evicted;
    lite->retired_peer_ids[lite->retired_peer_id_next] = sub_id;
    lite->retired_peer_id_next =
        (lite->retired_peer_id_next + 1U) % MOQ_LITE_RETIRED_PEER_IDS;
  }
}

static bool write_typed_stream_open(quicly_stream_t *stream, uint64_t stype,
                                    const uint8_t *msg, size_t msg_len,
                                    bool app_data) {
  uint8_t tbuf[MOQ_LITE_MAX_VARINT_LEN];
  size_t tlen = 0;
  if (moq_lite_encode_varint(tbuf, sizeof(tbuf), stype, &tlen) != MOQ_LITE_OK)
    return false;
  return transport_stream_write_retained(stream, app_data, tbuf, tlen, msg,
                                         msg_len, NULL, 0);
}

static bool send_setup_stream(transport_t *t, transport_conn_t *conn,
                              moq_lite_conn_t *lite) {
  if (lite->setup_sent || !transport_tls_application_allowed(conn))
    return true;
  quicly_stream_t *s = NULL;
  if (quicly_open_stream(conn->quic, &s, 1) != 0 || !s)
    return false;
  transport_stream_set_role(s, TRANSPORT_STREAM_ROLE_CONTROL);
  moq_lite_stream_t *st = lite_stream_state(s);
  if (st) {
    st->is_local = true;
    st->type_parsed = true;
    st->stream_type = MOQ_LITE_STREAM_UNI_SETUP;
  }
  static const char impl[] = "qlinq/0.1";
  moq_lite_setup_t setup = {
      .has_probe = true,
      .probe = 0,
      .has_implementation = true,
      .implementation = {(const uint8_t *)impl, sizeof(impl) - 1U},
  };
  if (lite->is_client && t && t->moq_session_path[0]) {
    setup.has_path = true;
    setup.path.data = (const uint8_t *)t->moq_session_path;
    setup.path.len = strlen(t->moq_session_path);
  }
  uint8_t buf[384];
  size_t len = 0;
  if (moq_lite_encode_setup(buf, sizeof(buf), &setup, &len) != MOQ_LITE_OK) {
    lite_reset_stream(s, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return false;
  }
  if (!write_typed_stream_open(s, MOQ_LITE_STREAM_UNI_SETUP, buf, len, false))
    return false;
  lite_fin_stream(s);
  lite->setup_sent = true;
  return true;
}

static void remove_pub_sub(transport_t *t, transport_conn_t *conn,
                           moq_lite_conn_t *lite, moq_lite_pub_sub_t *target,
                           bool emit_unsub) {
  moq_lite_pub_sub_t **cur = &lite->pub_subs;
  while (*cur) {
    if (*cur == target) {
      *cur = target->next;
      if (lite->pub_sub_count > 0)
        lite->pub_sub_count--;
      break;
    }
    cur = &(*cur)->next;
  }
  record_retired_peer_sub_id(lite, target->sub_id);
  if (target->group_stream) {
    lite_reset_stream(target->group_stream, MOQ_LITE_STREAM_CANCELLED);
    target->group_stream = NULL;
  }
  if (emit_unsub && t) {
    transport_event_t ev = {.type = TRANSPORT_EVENT_UNSUBSCRIBE,
                            .conn = conn,
                            .track_id = target->track_id};
    transport_emit_event(t, &ev);
  }
  free(target);
}

static void handle_group_rx(transport_t *t, transport_conn_t *conn,
                            moq_lite_conn_t *lite, quicly_stream_t *stream,
                            moq_lite_stream_t *st);

static void lite_unlink_group_stream(moq_lite_rx_sub_t *rs,
                                     quicly_stream_t *stream) {
  if (!rs || !stream)
    return;
  quicly_stream_t **cur = &rs->group_streams;
  while (*cur) {
    moq_lite_stream_t *gst = lite_stream_state(*cur);
    if (*cur == stream) {
      *cur = gst ? gst->next_group_stream : NULL;
      if (gst) {
        gst->next_group_stream = NULL;
        gst->in_rx_list = false;
      }
      return;
    }
    cur = gst ? &gst->next_group_stream : NULL;
    if (!cur)
      return;
  }
}

/* Cached subscriptions can deliver many disjoint SKIP spans on the control
 * stream before the corresponding independent GROUP streams finish. */
static void lite_add_span(moq_lite_rx_sub_t *rs, quicly_ranges_t *spans,
                          uint64_t start, uint64_t end) {
  if (!rs->settlement_overflow && (quicly_ranges_add(spans, start, end) != 0 ||
                                   spans->num_ranges >= MOQ_LITE_SPAN_CAPACITY))
    rs->settlement_overflow = true;
}

static void lite_settle(moq_lite_rx_sub_t *rs, uint64_t start, uint64_t end) {
  if (end <= start || end <= rs->settled_through)
    return;
  if (start > rs->settled_through) {
    lite_add_span(rs, &rs->settled, start, end);
    return;
  }

  size_t count = 0;
  while (count < rs->settled.num_ranges &&
         rs->settled.ranges[count].start <= end) {
    if (rs->settled.ranges[count].end > end)
      end = rs->settled.ranges[count].end;
    ++count;
  }
  if (count)
    quicly_ranges_drop_by_range_indices(&rs->settled, 0, count);
  rs->settled_through = end;
  /* Subtracting a prefix never splits a range or allocates memory. */
  (void)quicly_ranges_subtract(&rs->dropped, 0, end);
}

static void lite_rx_record_dropped(moq_lite_rx_sub_t *rs, uint64_t start,
                                   uint64_t end) {
  if (!rs || end <= start || end <= rs->settled_through)
    return;
  if (start < rs->settled_through)
    start = rs->settled_through;
  lite_add_span(rs, &rs->dropped, start, end);
}

static bool lite_rx_is_dropped(const moq_lite_rx_sub_t *rs,
                               uint64_t group_start) {
  if (!rs)
    return false;
  if (rs->end_emitted || group_start < rs->settled_through)
    return true;

  size_t lo = 0, hi = rs->dropped.num_ranges;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    quicly_range_t span = rs->dropped.ranges[mid];
    if (group_start < span.start)
      hi = mid;
    else if (group_start >= span.end)
      lo = mid + 1;
    else
      return true;
  }
  return false;
}

static void lite_group_error(transport_conn_t *conn, quicly_stream_t *stream,
                             uint64_t code) {
  if (stream)
    lite_reset_stream(stream, code);
  else
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "invalid deferred GROUP");
}

static void lite_reject_group_stream(transport_t *t, transport_conn_t *conn,
                                     moq_lite_rx_sub_t *rs,
                                     quicly_stream_t *stream,
                                     moq_lite_stream_t *st, uint64_t code) {
  if (st && !st->group_ended) {
    st->group_ended = true;
    if (!st->detached && stream) {
      ptls_iovec_t rem = transport_stream_ingress_get(stream);
      if (rem.len > 0)
        transport_stream_ingress_shift(stream, rem.len);
    }
    if (rs && st->first_msg_parsed) {
      lite_settle(rs, st->group_start,
                  st->group_start < UINT64_MAX ? st->group_start + 1U
                                               : UINT64_MAX);
      transport_event_t ev = {
          .type = TRANSPORT_EVENT_OBJECT_LOST,
          .conn = conn,
          .track_id = rs->track_id,
          .loss_terminal = true,
          .object = {.track_id = rs->track_id,
                     .group_id = st->group_start,
                     .object_id = st->frame_index},
      };
      transport_emit_event(t, &ev);
    }
  }
  if (stream)
    lite_reset_stream(stream, code);
}
static ptls_iovec_t lite_group_input(quicly_stream_t *stream,
                                     moq_lite_stream_t *st) {
  return st->detached ? ptls_iovec_init(st->saved + st->saved_offset,
                                        st->saved_len - st->saved_offset)
                      : transport_stream_ingress_get(stream);
}
static void lite_group_shift(quicly_stream_t *stream, moq_lite_stream_t *st,
                             size_t n) {
  if (!st->detached)
    transport_stream_ingress_shift(stream, n);
  else
    st->saved_offset += n;
}

static void lite_drain_pending_groups(transport_t *t, transport_conn_t *conn,
                                      moq_lite_conn_t *lite,
                                      moq_lite_rx_sub_t *rs) {
  if (!rs)
    return;
  while (rs->pending_groups) {
    moq_lite_stream_t *pending = rs->pending_groups;
    rs->pending_groups = pending->next_pending;
    size_t bytes = pending->saved_len;
    --rs->pending_count;
    handle_group_rx(t, conn, lite, NULL, pending);
    rs->pending_bytes -= bytes;
    free(pending->saved);
    free(pending);
    if (quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      return;
  }
  quicly_stream_t *gs = rs->group_streams;
  while (gs) {
    moq_lite_stream_t *gst = lite_stream_state(gs);
    quicly_stream_t *next = gst ? gst->next_group_stream : NULL;
    if (gst && gst->first_msg_parsed && !gst->group_ended)
      handle_group_rx(t, conn, lite, gs, gst);
    if (quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      return;
    gs = next;
  }
}

static bool lite_target_allowed(const moq_lite_conn_t *lite,
                                const moq_lite_target_t *target) {
  if (!lite || !target)
    return false;
  if (target->node.relay != 0 && target->identity.len == 0)
    return false;
  if (target->identity.len != 0) {
    if (target->identity.len != 32U)
      return false;
    const char *expected = lite->identity;
    for (size_t a = 0; a < lite->local_announce_count; a++) {
      if (lite->local_announces[a].active &&
          strlen(lite->local_announces[a].broadcast) ==
              target->broadcast_path.len &&
          (target->broadcast_path.len == 0 ||
           memcmp(lite->local_announces[a].broadcast,
                  target->broadcast_path.data,
                  target->broadcast_path.len) == 0)) {
        expected = lite->local_announces[a].identity;
        break;
      }
    }
    if (memcmp(target->identity.data, expected, 32U) != 0)
      return false;
  }
  return true;
}

static bool lite_anchor_supported(const moq_lite_anchor_t *a) {
  if (!a)
    return false;
  return a->type == MOQ_LITE_ANCHOR_NONE || a->type == MOQ_LITE_ANCHOR_TIME ||
         a->type == MOQ_LITE_ANCHOR_POSITION || a->type == MOQ_LITE_ANCHOR_LIVE;
}

static bool lite_range_matches(const moq_lite_pub_range_t *r, uint64_t group_id,
                               uint64_t frame_idx) {
  if (!r || !r->active)
    return false;
  /* empty range check per section 8.6.5 */
  if (r->start.type == MOQ_LITE_ANCHOR_TIME &&
      r->end.type == MOQ_LITE_ANCHOR_TIME &&
      r->start.timestamp > r->end.timestamp)
    return false;
  if (r->start.type == MOQ_LITE_ANCHOR_TIME &&
      r->end.type == MOQ_LITE_ANCHOR_POSITION &&
      (r->start.timestamp > r->end.timestamp ||
       (r->start.timestamp == r->end.timestamp && r->end.frame == 0)))
    return false;
  if (r->start.type == MOQ_LITE_ANCHOR_POSITION &&
      r->end.type == MOQ_LITE_ANCHOR_TIME &&
      r->start.timestamp > r->end.timestamp)
    return false;
  if (r->start.type == MOQ_LITE_ANCHOR_POSITION &&
      r->end.type == MOQ_LITE_ANCHOR_POSITION &&
      (r->start.timestamp > r->end.timestamp ||
       (r->start.timestamp == r->end.timestamp &&
        r->start.frame >= r->end.frame)))
    return false;

  if (r->start.type == MOQ_LITE_ANCHOR_TIME) {
    if (group_id < r->start.timestamp)
      return false;
  } else if (r->start.type == MOQ_LITE_ANCHOR_POSITION) {
    if (group_id < r->start.timestamp ||
        (group_id == r->start.timestamp && frame_idx < r->start.frame))
      return false;
  }

  if (r->end.type == MOQ_LITE_ANCHOR_TIME) {
    if (group_id > r->end.timestamp)
      return false;
  } else if (r->end.type == MOQ_LITE_ANCHOR_POSITION) {
    if (group_id > r->end.timestamp ||
        (group_id == r->end.timestamp && frame_idx >= r->end.frame))
      return false;
  }
  return true;
}

static bool lite_sub_matches_position(const moq_lite_pub_sub_t *ps,
                                      uint64_t group_id, uint64_t frame_idx) {
  if (!ps)
    return false;
  for (size_t i = 0; i < MOQ_LITE_MAX_DECODE_RANGES; i++) {
    if (lite_range_matches(&ps->ranges[i], group_id, frame_idx))
      return true;
  }
  return false;
}

static bool lite_range_past_end(const moq_lite_pub_range_t *r,
                                uint64_t group_id, uint64_t frame_idx) {
  if (!r || !r->active)
    return true;
  if (r->end.type == MOQ_LITE_ANCHOR_TIME)
    return group_id > r->end.timestamp;
  if (r->end.type == MOQ_LITE_ANCHOR_POSITION)
    return group_id > r->end.timestamp ||
           (group_id == r->end.timestamp && frame_idx >= r->end.frame);
  return false;
}

static bool lite_sub_all_ranges_past(const moq_lite_pub_sub_t *ps,
                                     uint64_t group_id, uint64_t frame_idx,
                                     uint64_t *max_end_out) {
  if (!ps || ps->live_ranges == 0)
    return false;
  uint64_t max_end = 0;
  bool any = false;
  for (size_t i = 0; i < MOQ_LITE_MAX_DECODE_RANGES; i++) {
    const moq_lite_pub_range_t *r = &ps->ranges[i];
    if (!r->active)
      continue;
    any = true;
    if (!lite_range_past_end(r, group_id, frame_idx))
      return false;
    uint64_t end_g = 0;
    if (r->end.type == MOQ_LITE_ANCHOR_TIME)
      end_g =
          r->end.timestamp < UINT64_MAX ? r->end.timestamp + 1U : UINT64_MAX;
    else if (r->end.type == MOQ_LITE_ANCHOR_POSITION)
      end_g = (r->end.frame > 0 && r->end.timestamp < UINT64_MAX)
                  ? r->end.timestamp + 1U
                  : r->end.timestamp;
    if (end_g > max_end)
      max_end = end_g;
  }
  if (max_end_out)
    *max_end_out = max_end;
  return any;
}

static uint64_t lite_sub_min_range_start(const moq_lite_pub_sub_t *ps);
static bool close_active_group(moq_lite_pub_sub_t *ps, uint64_t end);

static void lite_maybe_complete_bounded_sub(transport_t *t,
                                            moq_lite_pub_sub_t *ps,
                                            uint64_t cur_group,
                                            uint64_t cur_frame) {
  if (!ps || ps->is_datagram || ps->ended)
    return;
  if (ps->has_active_group && ps->group_stream) {
    if (ps->active_group_start == cur_group &&
        !lite_sub_matches_position(ps, cur_group, cur_frame)) {
      lite_fin_stream(ps->group_stream);
      ps->group_stream = NULL;
      ps->has_active_group = false;
    } else if (ps->active_group_start < cur_group) {
      uint64_t close_end = cur_group;
      if (ps->abandoned_group_valid &&
          ps->abandoned_group > ps->active_group_start &&
          ps->abandoned_group < close_end)
        close_end = ps->abandoned_group;
      if (close_active_group(ps, close_end) && close_end > ps->next_group_start)
        ps->next_group_start = close_end;
    }
  }
  uint64_t max_end = 0;
  if (!lite_sub_all_ranges_past(ps, cur_group, cur_frame, &max_end))
    return;
  uint64_t gap_start = ps->next_group_start;
  uint64_t sub_floor = lite_sub_min_range_start(ps);
  if (gap_start < sub_floor)
    gap_start = sub_floor;
  if (ps->ctrl_stream && max_end > gap_start) {
    bool had_published = ps->abandoned_group_valid &&
                         ps->abandoned_group >= gap_start &&
                         ps->abandoned_group < max_end;
    if (!had_published && t) {
      for (size_t k = 0; k < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; k++) {
        if (t->lite_track_pos[k].active &&
            strcmp(t->lite_track_pos[k].name, ps->track_id.name) == 0 &&
            t->lite_track_pos[k].group_id >= gap_start) {
          had_published = true;
          break;
        }
      }
    }
    moq_lite_subscribe_span_t span = {.group_start = gap_start,
                                      .group_end = max_end};
    uint8_t buf[32];
    size_t len = 0;
    uint64_t span_type =
        had_published ? MOQ_LITE_SUBSCRIBE_DROP : MOQ_LITE_SUBSCRIBE_SKIP;
    if (moq_lite_encode_subscribe_span(buf, sizeof(buf), span_type, &span,
                                       &len) == MOQ_LITE_OK &&
        transport_stream_write_retained(ps->ctrl_stream, false, buf, len, NULL,
                                        0, NULL, 0))
      ps->next_group_start = max_end;
  }
  if (ps->peer_fin && !ps->has_active_group) {
    if (ps->ctrl_stream)
      lite_fin_stream(ps->ctrl_stream);
    ps->ended = true;
  }
}

static uint64_t lite_sub_min_range_start(const moq_lite_pub_sub_t *ps) {
  if (!ps)
    return 0;
  bool have = false;
  uint64_t min_start = 0;
  for (size_t i = 0; i < MOQ_LITE_MAX_DECODE_RANGES; i++) {
    if (!ps->ranges[i].active)
      continue;
    uint64_t s = 0;
    if (ps->ranges[i].start.type == MOQ_LITE_ANCHOR_TIME ||
        ps->ranges[i].start.type == MOQ_LITE_ANCHOR_POSITION)
      s = ps->ranges[i].start.timestamp;
    if (!have || s < min_start) {
      have = true;
      min_start = s;
    }
  }
  return have ? min_start : 0;
}

static bool lite_sub_has_pending_datagrams(const transport_conn_t *conn,
                                           const moq_lite_conn_t *lite,
                                           const moq_lite_pub_sub_t *ps) {
  if (!conn || !conn->quic || !lite || !ps)
    return false;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    uint64_t target = ps->dgram_fin_seq[path];
    if (target == 0)
      continue;
    uint64_t in_queue =
        (uint64_t)conn->dgram_stage_path_counts[path] +
        (uint64_t)quicly_get_num_datagram_frames_path(conn->quic, path);
    uint64_t total = lite->path_dgram_queued_total[path];
    uint64_t drained = total > in_queue ? total - in_queue : 0U;
    if (drained < target)
      return true;
  }
  return false;
}

static void lite_abandon_active_group(moq_lite_pub_sub_t *ps,
                                      bool reset_stream) {
  if (!ps)
    return;
  if (reset_stream && ps->group_stream)
    lite_reset_stream(ps->group_stream, MOQ_LITE_STREAM_EVICTED);
  if (ps->has_active_group) {
    uint64_t g = ps->active_group_start;
    if (!ps->abandoned_group_valid || g < ps->abandoned_group) {
      ps->abandoned_group_valid = true;
      ps->abandoned_group = g;
    }
    if (ps->next_group_start > g)
      ps->next_group_start = g;
  }
  ps->group_stream = NULL;
  ps->has_active_group = false;
}

static bool lite_path_allowed(const transport_t *t, transport_conn_t *conn,
                              size_t path, const qlinq_route_policy_t *policy) {
  (void)t;
  if (!conn || !conn->quic || path >= TRANSPORT_MAX_QUIC_PATHS ||
      !quicly_is_path_available(conn->quic, path))
    return false;
  const transport_local_path_t *sock = tq_native_path_socket(conn, path);
  if (!sock)
    return false;
  if (policy && policy->enabled &&
      !qlinq_route_policy_allows_uplink(policy, sock->uplink_id,
                                        sock->egress_confined))
    return false;
  return true;
}

static bool lite_conn_has_allowed_path(const transport_t *t,
                                       transport_conn_t *conn,
                                       const qlinq_route_policy_t *policy) {
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    if (lite_path_allowed(t, conn, path, policy))
      return true;
  }
  return false;
}

static void remove_rx_sub(moq_lite_conn_t *lite, moq_lite_rx_sub_t *target) {
  if (target) {
    while (target->group_streams)
      lite_unlink_group_stream(target, target->group_streams);
  }
  moq_lite_rx_sub_t **cur = &lite->rx_subs;
  while (*cur) {
    if (*cur == target) {
      *cur = target->next;
      if (lite->rx_sub_count > 0)
        lite->rx_sub_count--;
      break;
    }
    cur = &(*cur)->next;
  }
  while (target->pending_groups) {
    moq_lite_stream_t *pending = target->pending_groups;
    target->pending_groups = pending->next_pending;
    free(pending->saved);
    free(pending);
  }
  quicly_ranges_clear(&target->settled);
  quicly_ranges_clear(&target->dropped);
  free(target);
}

static void lite_cancel_rx_sub(moq_lite_conn_t *lite, moq_lite_rx_sub_t *rs) {
  quicly_stream_t *ctrl = rs->ctrl_stream, *track = rs->track_stream;
  remove_rx_sub(lite, rs);
  lite_reset_stream(ctrl, MOQ_LITE_STREAM_CANCELLED);
  lite_reset_stream(track, MOQ_LITE_STREAM_CANCELLED);
}

static bool lite_fail_rx(transport_t *t, transport_conn_t *conn,
                         moq_lite_conn_t *lite, quicly_stream_t *stream) {
  for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->ctrl_stream != stream)
      continue;
    transport_event_t ev = {.type = TRANSPORT_EVENT_SUBSCRIBE_FAILED,
                            .conn = conn,
                            .track_id = rs->track_id};
    lite_cancel_rx_sub(lite, rs);
    transport_emit_event(t, &ev);
    return true;
  }
  return false;
}

static void generate_identity_hex(transport_t *t, uint64_t epoch,
                                  char out[33]) {
  static const char hex[] = "0123456789abcdef";
  uint8_t raw[16] = {0};
  if (t && t->tls_ctx.random_bytes) {
    t->tls_ctx.random_bytes(raw, sizeof(raw));
  } else {
    for (size_t i = 0; i < sizeof(raw); i++)
      raw[i] = (uint8_t)((i * 17U + 1U) ^ (epoch >> ((i % 8U) * 8U)));
  }
  for (size_t i = 0; i < sizeof(raw); i++) {
    out[i * 2U] = hex[raw[i] >> 4];
    out[i * 2U + 1U] = hex[raw[i] & 0x0FU];
  }
  out[32] = '\0';
}

static void rotate_identity_hex(transport_t *t, moq_lite_conn_t *lite) {
  if (!lite)
    return;
  char next[33];
  lite->identity_epoch++;
  generate_identity_hex(t, lite->identity_epoch, next);
  if (memcmp(next, lite->identity, 32U) == 0)
    next[0] = (next[0] == '0') ? '1' : '0';
  memcpy(lite->identity, next, sizeof(lite->identity));
}

/* protocol lifecycle hooks */

static bool lite_on_connection_open(transport_t *t, transport_conn_t *conn,
                                    bool is_client) {
  moq_lite_conn_t *lite = calloc(1, sizeof(*lite));
  if (!lite)
    return false;
  lite->is_client = is_client;
  lite->next_local_sub_id = 1U;
  generate_identity_hex(t, lite->identity_epoch, lite->identity);
  conn->proto_state = lite;
  return true;
}

static bool lite_finish_subscription(transport_t *t, transport_conn_t *conn,
                                     moq_lite_pub_sub_t *ps);

static int64_t lite_connection_deadline(const transport_conn_t *conn) {
  const moq_lite_conn_t *lite = conn->proto_state;
  if (!lite)
    return INT64_MAX;
  for (const moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
    if (ps->fin_pending && !lite_sub_has_pending_datagrams(conn, lite, ps))
      return 0;
  }
  int64_t due = lite->shutdown_pending ? lite->shutdown_deadline_ms : INT64_MAX;
  if (lite->auth_rejected && lite->auth_reject_deadline_ms < due)
    due = lite->auth_reject_deadline_ms;
  return due;
}

/* GOAWAY can be acknowledged before any GROUP bytes. Keep servicing the
 * session until the outstanding groups and subscription ends are drained. */
static bool lite_shutdown_drained(transport_t *t, transport_conn_t *conn,
                                  moq_lite_conn_t *lite) {
  bool drained = true;
  for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
    if (!lite_finish_subscription(t, conn, ps) || ps->fin_pending ||
        (ps->ctrl_stream &&
         !quicly_sendstate_transfer_complete(&ps->ctrl_stream->sendstate)))
      drained = false;
  }
  return drained && !lite->outgoing_groups &&
         (!lite->goaway_stream ||
          quicly_sendstate_transfer_complete(&lite->goaway_stream->sendstate));
}

static bool lite_rx_settled_through(const moq_lite_rx_sub_t *rs,
                                    uint64_t group_id) {
  if (rs->is_datagram)
    return true;
  if ((group_id > 0 && !rs->has_start) || rs->settled_through < group_id ||
      rs->pending_groups)
    return false;
  for (quicly_stream_t *gs = rs->group_streams; gs;) {
    moq_lite_stream_t *gst = lite_stream_state(gs);
    if (gst && gst->first_msg_parsed && !gst->group_ended &&
        gst->group_start < group_id)
      return false;
    gs = gst ? gst->next_group_stream : NULL;
  }
  return true;
}

static void lite_on_connection_service(transport_t *t, transport_conn_t *conn) {
  moq_lite_conn_t *lite = conn->proto_state;
  if (!lite || !conn->quic_ready || !transport_tls_application_allowed(conn))
    return;
  if (!lite->setup_sent)
    (void)send_setup_stream(t, conn, lite);
  /* Lite starts AUTH on the connected event, before protocol_ready. */
  if (!conn->connected_emitted) {
    conn->negotiated_limits = t->limits;
    transport_protocol_emit_connected(conn);
  }
  /* emit deferred SUBSCRIBE_END once in-flight groups below end_group settle */
  for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->settlement_overflow) {
      lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                         "GROUP span storage exhausted");
      return;
    }
    if (!rs->has_end_group || rs->end_emitted)
      continue;
    if (lite_rx_settled_through(rs, rs->end_group)) {
      rs->end_emitted = true;
      if (rs->ctrl_stream)
        lite_fin_stream(rs->ctrl_stream);
      if (rs->track_stream)
        lite_fin_stream(rs->track_stream);
      transport_event_t ev = {
          .type = TRANSPORT_EVENT_TRACK_END,
          .conn = conn,
          .track_id = rs->track_id,
          .object = {.track_id = rs->track_id, .group_id = rs->end_group},
      };
      transport_emit_event(t, &ev);
    }
  }
  for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
    if (ps->fin_pending && !lite_sub_has_pending_datagrams(conn, lite, ps)) {
      if (ps->ctrl_stream)
        lite_fin_stream(ps->ctrl_stream);
      ps->fin_pending = false;
    }
  }
  if (lite->auth_rejected) {
    bool auth_flushed =
        !lite->auth_stream ||
        quicly_sendstate_transfer_complete(&lite->auth_stream->sendstate);
    if (auth_flushed || transport_now_ms(t) >= lite->auth_reject_deadline_ms)
      lite_close_session(conn, MOQ_LITE_SESSION_UNAUTHORIZED, "unauthorized");
  }
  if (lite->shutdown_pending) {
    if (lite_shutdown_drained(t, conn, lite) ||
        transport_now_ms(t) >= lite->shutdown_deadline_ms) {
      lite->shutdown_pending = false;
      (void)quicly_close(conn->quic, 0,
                         lite->shutdown_reason[0] ? lite->shutdown_reason
                                                  : "application shutdown");
    }
  }
}

static void lite_on_connection_close(transport_t *t, transport_conn_t *conn) {
  (void)t;
  moq_lite_conn_t *lite = conn->proto_state;
  if (!lite)
    return;
  while (lite->pub_subs) {
    moq_lite_pub_sub_t *ps = lite->pub_subs;
    lite->pub_subs = ps->next;
    free(ps);
  }
  while (lite->rx_subs) {
    moq_lite_rx_sub_t *rs = lite->rx_subs;
    remove_rx_sub(lite, rs);
  }
  free(lite->local_announces);
  for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
    free(lite->local_watches[i].prefix);
    lite->local_watches[i].prefix = NULL;
    lite->local_watches[i].active = false;
  }
  for (size_t i = 0; i < lite->peer_announce_count; i++) {
    free(lite->peer_announces[i].broadcast_path);
    free(lite->peer_announces[i].identity);
  }
  free(lite->peer_announces);
  free(lite->peer_setup_token);
  free(lite);
  conn->proto_state = NULL;
}

static bool ensure_local_announce_stream(transport_conn_t *conn,
                                         moq_lite_conn_t *lite);
static void sync_local_watch_prefixes(transport_t *t, transport_conn_t *conn,
                                      moq_lite_conn_t *lite);

static quicly_error_t lite_on_stream_open(transport_t *t,
                                          transport_conn_t *conn,
                                          quicly_stream_t *stream) {
  (void)t;
  (void)conn;
  moq_lite_stream_t *st = calloc(1, sizeof(*st));
  if (!st)
    return PTLS_ERROR_NO_MEMORY;
  st->is_uni = quicly_stream_is_unidirectional(stream->stream_id);
  st->is_local = (quicly_stream_is_client_initiated(stream->stream_id) ==
                  quicly_is_client(stream->conn));
  ((transport_stream_ctx_t *)stream->data)->proto_data = st;
  transport_stream_set_role(stream, TRANSPORT_STREAM_ROLE_UNCLASSIFIED);
  return 0;
}

static void lite_on_stream_destroy(transport_t *t, transport_conn_t *conn,
                                   quicly_stream_t *stream,
                                   quicly_error_t err) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (lite) {
    moq_lite_stream_t *st = lite_stream_state(stream);
    if (st && st->is_local && st->is_uni && st->type_parsed &&
        st->stream_type == MOQ_LITE_STREAM_UNI_GROUP)
      --lite->outgoing_groups;
    if (lite->auth_stream == stream)
      lite->auth_stream = NULL;
    if (lite->goaway_stream == stream)
      lite->goaway_stream = NULL;
    if (lite->peer_announce_stream == stream)
      lite->peer_announce_stream = NULL;
    if (lite->local_announce_stream == stream)
      lite->local_announce_stream = NULL;
    for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
      if (rs->track_stream == stream && !rs->info_received &&
          QUICLY_ERROR_GET_ERROR_CODE(err) == MOQ_LITE_STREAM_NOT_SUPPORTED) {
        rs->info_received = true;
        lite_drain_pending_groups(t, conn, lite, rs);
      }
    }
    for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps;) {
      moq_lite_pub_sub_t *next = ps->next;
      if (ps->group_stream == stream)
        lite_abandon_active_group(ps, false);
      if (ps->ctrl_stream == stream) {
        ps->ctrl_stream = NULL;
        remove_pub_sub(t, conn, lite, ps, false);
      }
      ps = next;
    }
    for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
      if (rs->ctrl_stream == stream)
        rs->ctrl_stream = NULL;
      if (rs->track_stream == stream)
        rs->track_stream = NULL;
      moq_lite_stream_t *gst = lite_stream_state(stream);
      if (gst && gst->in_rx_list && gst->sub_id == rs->sub_id &&
          !gst->group_ended && !rs->info_received) {
        ptls_iovec_t in = transport_stream_ingress_get(stream);
        if (rs->pending_count < MOQ_LITE_MAX_PENDING_GROUPS &&
            in.len <= MOQ_LITE_MAX_PENDING_BYTES - rs->pending_bytes) {
          moq_lite_stream_t *saved = malloc(sizeof(*saved));
          uint8_t *bytes = malloc(in.len ? in.len : 1);
          if (saved && bytes) {
            *saved = *gst;
            if (in.len)
              memcpy(bytes, in.base, in.len);
            saved->saved = bytes;
            saved->saved_len = in.len;
            saved->detached = true;
            saved->next_pending = rs->pending_groups;
            rs->pending_groups = saved;
            rs->pending_bytes += in.len;
            ++rs->pending_count;
          } else {
            free(saved);
            free(bytes);
            lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                               "pending GROUP allocation");
          }
        } else
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "pending GROUP limit");
      }
      lite_unlink_group_stream(rs, stream);
    }
  }
  if (stream->data) {
    transport_stream_ctx_t *ctx = stream->data;
    free(ctx->proto_data);
    ctx->proto_data = NULL;
  }
}

static void lite_on_stream_stop_sending(transport_t *t, transport_conn_t *conn,
                                        quicly_stream_t *stream,
                                        quicly_error_t err) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  moq_lite_stream_t *st = lite_stream_state(stream);
  if (!lite || !st)
    return;
  if (st->is_uni && st->type_parsed &&
      st->stream_type == MOQ_LITE_STREAM_UNI_ANNOUNCE &&
      lite->local_announce_stream == stream) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "announce stream stopped");
    return;
  }
  for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->track_stream == stream && !rs->info_received &&
        QUICLY_ERROR_GET_ERROR_CODE(err) == MOQ_LITE_STREAM_NOT_SUPPORTED) {
      rs->info_received = true;
      lite_drain_pending_groups(t, conn, lite, rs);
      return;
    }
  }
  if (lite_fail_rx(t, conn, lite, stream))
    return;
  if (st->in_rx_list && st->first_msg_parsed) {
    moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
    if (rs)
      lite_settle(rs, st->group_start, st->group_start + 1);
    st->group_ended = true;
  }
  for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps;) {
    moq_lite_pub_sub_t *next = ps->next;
    if (ps->ctrl_stream == stream) {
      ps->ctrl_stream = NULL;
      remove_pub_sub(t, conn, lite, ps, true);
    } else if (ps->group_stream == stream) {
      lite_abandon_active_group(ps, false);
    }
    ps = next;
  }
}

static void revoke_peer_auth(transport_t *t, transport_conn_t *conn,
                             moq_lite_conn_t *lite) {
  if (!lite || lite->is_client)
    return;
  conn->authenticated = false;
  conn->protocol_ready = false;
  while (lite->pub_subs) {
    moq_lite_pub_sub_t *ps = lite->pub_subs;
    if (ps->ctrl_stream)
      lite_reset_stream(ps->ctrl_stream, MOQ_LITE_STREAM_UNAUTHORIZED);
    remove_pub_sub(t, conn, lite, ps, true);
  }
}

static void lite_on_stream_reset(transport_t *t, transport_conn_t *conn,
                                 quicly_stream_t *stream, quicly_error_t err) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  moq_lite_stream_t *st = lite_stream_state(stream);
  if (!lite || !st)
    return;
  transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
                "stream reset id=%llu type=0x%llx err=0x%llx",
                (unsigned long long)stream->stream_id,
                (unsigned long long)st->stream_type,
                (unsigned long long)QUICLY_ERROR_GET_ERROR_CODE(err));
  if (st->is_uni && st->type_parsed &&
      (st->stream_type == MOQ_LITE_STREAM_UNI_SETUP ||
       st->stream_type == MOQ_LITE_STREAM_UNI_ANNOUNCE)) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "control stream reset");
    return;
  }
  if (!st->is_uni && st->type_parsed &&
      st->stream_type == MOQ_LITE_STREAM_BIDI_AUTH &&
      lite->auth_stream == stream) {
    if (lite->is_client && !conn->authenticated) {
      /* section 5.1.6: pre-reply reset means peer does not use in-band AUTH */
      conn->authenticated = true;
      conn->protocol_ready = true;
      conn->negotiated_limits = t->limits;
      sync_local_watch_prefixes(t, conn, lite);
      transport_event_t ev = {.type = TRANSPORT_EVENT_AUTH_COMPLETE,
                              .conn = conn,
                              .auth = {.success = true}};
      transport_emit_event(t, &ev);
      return;
    }
    /* grant withdrawal by peer resets uncovered subscriptions */
    revoke_peer_auth(t, conn, lite);
    return;
  }
  for (moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->track_stream == stream && !rs->info_received &&
        QUICLY_ERROR_GET_ERROR_CODE(err) == MOQ_LITE_STREAM_NOT_SUPPORTED) {
      rs->info_received = true;
      lite_drain_pending_groups(t, conn, lite, rs);
      return;
    }
  }
  if (lite_fail_rx(t, conn, lite, stream))
    return;
  if (st->in_rx_list && st->first_msg_parsed) {
    moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
    if (rs)
      lite_settle(rs, st->group_start, st->group_start + 1);
    st->group_ended = true;
  }
  for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps;) {
    moq_lite_pub_sub_t *next = ps->next;
    if (ps->ctrl_stream == stream) {
      lite_reset_stream(stream, MOQ_LITE_STREAM_CANCELLED);
      ps->ctrl_stream = NULL;
      remove_pub_sub(t, conn, lite, ps, true);
    }
    ps = next;
  }
}

/* stream receive handlers */

static void handle_setup_rx(transport_conn_t *conn, moq_lite_conn_t *lite,
                            quicly_stream_t *stream, moq_lite_stream_t *st) {
  ptls_iovec_t in = transport_stream_ingress_get(stream);
  if (st->first_msg_parsed) {
    if (in.len > 0)
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "trailing bytes after SETUP");
    return;
  }
  moq_lite_setup_t setup = {0};
  size_t consumed = 0;
  moq_lite_result_t r = moq_lite_decode_setup(in.base, in.len, !lite->is_client,
                                              &setup, &consumed);
  if (r == MOQ_LITE_NEED_MORE) {
    if (quicly_recvstate_transfer_complete(&stream->recvstate))
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "truncated SETUP");
    return;
  }
  if (r != MOQ_LITE_OK) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "invalid SETUP");
    return;
  }
  transport_stream_ingress_shift(stream, consumed);
  st->first_msg_parsed = true;
  if (setup.has_token && setup.token.len > 0 &&
      setup.token.len <= MOQ_LITE_MAX_AUTH_TOKEN_BYTES) {
    free(lite->peer_setup_token);
    lite->peer_setup_token = malloc(setup.token.len);
    if (lite->peer_setup_token) {
      memcpy(lite->peer_setup_token, setup.token.data, setup.token.len);
      lite->peer_setup_token_len = setup.token.len;
    }
  }
  if (transport_stream_ingress_get(stream).len > 0)
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "trailing bytes after SETUP");
}

static void handle_auth_rx(transport_t *t, transport_conn_t *conn,
                           moq_lite_conn_t *lite, quicly_stream_t *stream,
                           moq_lite_stream_t *st) {
  ptls_iovec_t in = transport_stream_ingress_get(stream);
  if (!st->is_local) {
    /* server receiving client AUTH */
    if (st->first_msg_parsed) {
      if (in.len > 0) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "second AUTH message");
        return;
      }
      if (quicly_recvstate_transfer_complete(&stream->recvstate) &&
          lite->auth_stream == stream) {
        /* section 5.1.6: opener closing its side withdraws the grant */
        revoke_peer_auth(t, conn, lite);
        lite_fin_stream(stream);
      }
      return;
    }
    moq_lite_auth_t auth = {0};
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_decode_auth(in.base, in.len, &auth, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (quicly_recvstate_transfer_complete(&stream->recvstate))
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "truncated AUTH");
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "invalid AUTH");
      return;
    }
    st->first_msg_parsed = true;
    if (lite->auth_rejected) {
      transport_stream_ingress_shift(stream, consumed);
      lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
      return;
    }
    if (lite->auth_stream && lite->auth_stream != stream) {
      /* single active AUTH grant per connection; reject extra stream cleanly */
      transport_stream_ingress_shift(stream, consumed);
      static const char msg_txt[] = "concurrent auth stream unsupported";
      moq_lite_auth_error_t aerr = {
          .error_code = MOQ_LITE_SESSION_NOT_SUPPORTED,
          .reason = {(const uint8_t *)msg_txt, sizeof(msg_txt) - 1U},
      };
      uint8_t ebuf[64];
      size_t elen = 0;
      if (moq_lite_encode_auth_error(ebuf, sizeof(ebuf), &aerr, &elen) ==
          MOQ_LITE_OK) {
        (void)transport_stream_write_retained(stream, false, ebuf, elen, NULL,
                                              0, NULL, 0);
        lite_fin_stream(stream);
      } else {
        lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
      }
      return;
    }
    lite->auth_received = true;
    lite->auth_stream = stream;
    const uint8_t *tok = auth.token.data;
    size_t tok_len = auth.token.len;
    if (tok_len == 0 && lite->peer_setup_token &&
        lite->peer_setup_token_len > 0) {
      tok = lite->peer_setup_token;
      tok_len = lite->peer_setup_token_len;
    }
    /* copy token before shifting ingress buffer so callback sees stable view */
    uint8_t *copy = NULL;
    if (tok_len > 0) {
      copy = malloc(tok_len);
      if (!copy) {
        lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                           "auth allocation failed");
        return;
      }
      memcpy(copy, tok, tok_len);
    }
    transport_stream_ingress_shift(stream, consumed);
    /* ensure CONNECTED registers the peer before admission runs */
    if (!conn->quic_ready && quicly_connection_is_ready(conn->quic))
      conn->quic_ready = true;
    if (!conn->connected_emitted) {
      conn->negotiated_limits = t->limits;
      transport_protocol_emit_connected(conn);
    }
    transport_event_t ev = {
        .type = TRANSPORT_EVENT_AUTH,
        .conn = conn,
        .auth = {.token = copy, .token_len = tok_len, .success = false},
    };
    transport_emit_event(t, &ev);
    free(copy);
    if (transport_stream_ingress_get(stream).len > 0) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "second AUTH message");
      return;
    }
    if (quicly_recvstate_transfer_complete(&stream->recvstate) &&
        lite->auth_stream == stream && !lite->auth_rejected) {
      revoke_peer_auth(t, conn, lite);
      lite_fin_stream(stream);
    }
    return;
  }

  /* client receiving AUTH_OK / AUTH_ERROR */
  for (;;) {
    in = transport_stream_ingress_get(stream);
    if (in.len == 0)
      return;
    uint64_t mtype = 0;
    moq_lite_bytes_t body = {0};
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_peek_typed_message(in.base, in.len, &mtype, &body, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (quicly_recvstate_transfer_complete(&stream->recvstate))
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "truncated AUTH response");
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "invalid AUTH response");
      return;
    }
    if (mtype == MOQ_LITE_AUTH_OK) {
      moq_lite_auth_ok_t ok = {0};
      if (moq_lite_decode_auth_ok_body(body.data, body.len, &ok) !=
          MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid AUTH_OK");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      bool newly_authed = !conn->authenticated;
      conn->authenticated = true;
      conn->protocol_ready = true;
      conn->negotiated_limits = t->limits;
      if (newly_authed) {
        sync_local_watch_prefixes(t, conn, lite);
        transport_event_t ev = {.type = TRANSPORT_EVENT_AUTH_COMPLETE,
                                .conn = conn,
                                .auth = {.success = true}};
        transport_emit_event(t, &ev);
      }
    } else if (mtype == MOQ_LITE_AUTH_ERROR) {
      moq_lite_auth_error_t err = {0};
      if (moq_lite_decode_auth_error_body(body.data, body.len, &err) !=
          MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid AUTH_ERROR");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      if (err.error_code == MOQ_LITE_SESSION_NOT_SUPPORTED &&
          !conn->authenticated) {
        /* section 5.1.6: in-band auth unsupported; rely on session path/TLS */
        conn->authenticated = true;
        conn->protocol_ready = true;
        conn->negotiated_limits = t->limits;
        sync_local_watch_prefixes(t, conn, lite);
        transport_event_t ev = {.type = TRANSPORT_EVENT_AUTH_COMPLETE,
                                .conn = conn,
                                .auth = {.success = true}};
        transport_emit_event(t, &ev);
        return;
      }
      conn->authenticated = false;
      conn->protocol_ready = false;
      transport_event_t ev = {.type = TRANSPORT_EVENT_AUTH_COMPLETE,
                              .conn = conn,
                              .auth = {.success = false}};
      transport_emit_event(t, &ev);
      lite_close_session(
          conn, err.error_code ? err.error_code : MOQ_LITE_SESSION_UNAUTHORIZED,
          "auth rejected");
      return;
    } else {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "unknown AUTH message type");
      return;
    }
  }
}

static void handle_goaway_rx(transport_conn_t *conn, moq_lite_conn_t *lite,
                             quicly_stream_t *stream, moq_lite_stream_t *st) {
  ptls_iovec_t in = transport_stream_ingress_get(stream);
  if (st->first_msg_parsed) {
    if (in.len > 0)
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "second GOAWAY");
    return;
  }
  moq_lite_goaway_t ga = {0};
  size_t consumed = 0;
  moq_lite_result_t r =
      moq_lite_decode_goaway(in.base, in.len, !lite->is_client, &ga, &consumed);
  if (r == MOQ_LITE_NEED_MORE) {
    if (in.len > 0 && quicly_recvstate_transfer_complete(&stream->recvstate))
      lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return;
  }
  if (r != MOQ_LITE_OK) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "invalid GOAWAY");
    return;
  }
  transport_stream_ingress_shift(stream, consumed);
  st->first_msg_parsed = true;
  lite->goaway_received = true;
  lite_fin_stream(stream);
  if (transport_stream_ingress_get(stream).len > 0)
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "second GOAWAY");
}

static bool ensure_local_announce_stream(transport_conn_t *conn,
                                         moq_lite_conn_t *lite) {
  if (lite->local_announce_stream &&
      quicly_sendstate_is_open(&lite->local_announce_stream->sendstate))
    return true;
  quicly_stream_t *s = NULL;
  if (quicly_open_stream(conn->quic, &s, 1) != 0 || !s)
    return false;
  transport_stream_set_role(s, TRANSPORT_STREAM_ROLE_CONTROL);
  moq_lite_stream_t *st = lite_stream_state(s);
  if (st) {
    st->is_local = true;
    st->type_parsed = true;
    st->stream_type = MOQ_LITE_STREAM_UNI_ANNOUNCE;
  }
  uint8_t tbuf[MOQ_LITE_MAX_VARINT_LEN];
  size_t tlen = 0;
  if (moq_lite_encode_varint(tbuf, sizeof(tbuf), MOQ_LITE_STREAM_UNI_ANNOUNCE,
                             &tlen) != MOQ_LITE_OK ||
      !transport_stream_write_retained(s, false, tbuf, tlen, NULL, 0, NULL, 0))
    return false;
  lite->local_announce_stream = s;
  return true;
}

static bool broadcast_matches_peer_prefixes(const moq_lite_conn_t *lite,
                                            const uint8_t *bcast, size_t len) {
  for (size_t k = 0; k < MOQ_LITE_MAX_PREFIXES; k++) {
    if (lite->peer_prefixes[k].active &&
        moq_lite_path_has_prefix(bcast, len,
                                 (const uint8_t *)lite->peer_prefixes[k].prefix,
                                 lite->peer_prefixes[k].prefix_len))
      return true;
  }
  return false;
}

static void sync_local_announces(transport_t *t, transport_conn_t *conn,
                                 moq_lite_conn_t *lite) {
  if (!t || !conn || !lite || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
      !transport_tls_application_allowed(conn))
    return;

  if (lite->peer_announce_in_edit)
    return;

  /* withdraw announced broadcasts that no longer have a matching track or
   * peer prefix */
  for (size_t a = 0; a < lite->local_announce_count; a++) {
    if (!lite->local_announces[a].active)
      continue;
    size_t blen = strlen(lite->local_announces[a].broadcast);
    bool keep = broadcast_matches_peer_prefixes(
        lite, (const uint8_t *)lite->local_announces[a].broadcast, blen);
    if (keep) {
      keep = false;
      for (size_t i = 0; i < t->pub_track_count; i++) {
        moq_lite_bytes_t b = {0}, tr = {0};
        if (moq_lite_split_stream_name(t->pub_tracks[i].name, &b, &tr) &&
            b.len == blen &&
            (blen == 0 ||
             memcmp(b.data, lite->local_announces[a].broadcast, blen) == 0)) {
          keep = true;
          break;
        }
      }
    }
    if (!keep) {
      if (ensure_local_announce_stream(conn, lite)) {
        moq_lite_announce_end_t end = {
            .announce_id = lite->local_announces[a].announce_id, .lost = 0};
        uint8_t ebuf[32];
        size_t elen = 0;
        if (moq_lite_encode_announce_end(ebuf, sizeof(ebuf), &end, &elen) ==
            MOQ_LITE_OK)
          (void)transport_stream_write_retained(
              lite->local_announce_stream, false, ebuf, elen, NULL, 0, NULL, 0);
      }
      lite->local_announces[a].active = false;
    }
  }

  /* advertise every unique matching published broadcast */
  for (size_t i = 0; i < t->pub_track_count; i++) {
    moq_lite_bytes_t b = {0}, tr = {0};
    if (!moq_lite_split_stream_name(t->pub_tracks[i].name, &b, &tr) ||
        b.len >= sizeof(lite->local_announces[0].broadcast))
      continue;
    if (!broadcast_matches_peer_prefixes(lite, b.data, b.len))
      continue;
    bool already = false;
    size_t slot = lite->local_announce_count;
    for (size_t a = 0; a < lite->local_announce_count; a++) {
      if (lite->local_announces[a].active) {
        if (strlen(lite->local_announces[a].broadcast) == b.len &&
            (b.len == 0 ||
             memcmp(lite->local_announces[a].broadcast, b.data, b.len) == 0)) {
          already = true;
          break;
        }
      } else if (slot == lite->local_announce_count) {
        slot = a;
      }
    }
    if (already)
      continue;
    if (slot == lite->local_announce_count) {
      if (lite->local_announce_count == lite->local_announce_cap) {
        size_t new_cap =
            lite->local_announce_cap ? lite->local_announce_cap * 2U : 32U;
        moq_lite_local_announce_t *grown =
            realloc(lite->local_announces, new_cap * sizeof(*grown));
        if (!grown)
          return;
        memset(grown + lite->local_announce_cap, 0,
               (new_cap - lite->local_announce_cap) * sizeof(*grown));
        lite->local_announces = grown;
        lite->local_announce_cap = new_cap;
      }
    }
    if (!ensure_local_announce_stream(conn, lite))
      return;
    moq_lite_announce_start_t start = {
        .path_base = 0,
        .path_keep = 0,
        .suffix = b,
        .identity = {(const uint8_t *)lite->identity, 32U},
        .minted = 0,
        .epoch = 1,
        .claim = {.cost = 0,
                  .above = 0,
                  .flags = 0,
                  .priority = 128,
                  .chain_count = 0},
    };
    uint8_t sbuf[256];
    size_t slen = 0;
    if (moq_lite_encode_announce_start(sbuf, sizeof(sbuf), &start, &slen) ==
            MOQ_LITE_OK &&
        transport_stream_write_retained(lite->local_announce_stream, false,
                                        sbuf, slen, NULL, 0, NULL, 0)) {
      if (slot == lite->local_announce_count)
        lite->local_announce_count++;
      lite->local_announces[slot].active = true;
      lite->local_announces[slot].announce_id = lite->local_next_announce_id++;
      if (b.len > 0)
        memcpy(lite->local_announces[slot].broadcast, b.data, b.len);
      lite->local_announces[slot].broadcast[b.len] = '\0';
      memcpy(lite->local_announces[slot].identity, lite->identity,
             sizeof(lite->local_announces[slot].identity));
    }
  }
}

static bool path_matches_retained_watches(const moq_lite_conn_t *lite,
                                          const uint8_t *path, size_t len) {
  for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
    if (lite->local_watches[i].active && !lite->local_watches[i].removing &&
        !lite->local_watches[i].pending_add &&
        moq_lite_path_has_prefix(path, len,
                                 (const uint8_t *)lite->local_watches[i].prefix,
                                 lite->local_watches[i].prefix_len))
      return true;
  }
  return false;
}

static bool has_any_retained_watch(const moq_lite_conn_t *lite) {
  for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
    if (lite->local_watches[i].active && !lite->local_watches[i].removing &&
        !lite->local_watches[i].pending_add)
      return true;
  }
  return false;
}

static bool has_any_effective_watch(const moq_lite_conn_t *lite) {
  for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
    if (lite->local_watches[i].active && !lite->local_watches[i].pending_add)
      return true;
  }
  return false;
}

static bool path_matches_effective_watches(const moq_lite_conn_t *lite,
                                           const uint8_t *path, size_t len) {
  /* section 6.1: effective watch set as of the last ANNOUNCE_OK includes
   * removing prefixes (until acknowledged) and excludes pending additions */
  for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
    if (lite->local_watches[i].active && !lite->local_watches[i].pending_add &&
        moq_lite_path_has_prefix(path, len,
                                 (const uint8_t *)lite->local_watches[i].prefix,
                                 lite->local_watches[i].prefix_len))
      return true;
  }
  return false;
}

static void emit_peer_announce_event(transport_t *t, transport_conn_t *conn,
                                     const moq_lite_peer_announce_t *pa,
                                     bool active, bool updated, bool lost) {
  if (!t || !conn || !pa)
    return;
  transport_event_t ev = {
      .type = TRANSPORT_EVENT_ANNOUNCE,
      .conn = conn,
      .announce = {.active = active,
                   .updated = updated,
                   .lost = lost,
                   .minted = pa->minted,
                   .announce_id = pa->announce_id,
                   .epoch = pa->epoch,
                   .cost = pa->cost,
                   .priority = pa->priority,
                   .broadcast_path = pa->broadcast_path,
                   .broadcast_path_len = pa->path_len,
                   .identity = pa->identity,
                   .identity_len = pa->identity_len},
  };
  transport_emit_event(t, &ev);
}

static void sync_local_watch_prefixes(transport_t *t, transport_conn_t *conn,
                                      moq_lite_conn_t *lite) {
  /* section 6.1: only one ANNOUNCE_REQUEST edit may be in flight until
   * ANNOUNCE_OK acknowledges it */
  if (!t || !conn || !lite || !conn->authenticated || !conn->protocol_ready ||
      t->shutting_down || lite->watch_edit_in_flight)
    return;

  /* collect removals first */
  uint64_t remove_ids[MOQ_LITE_MAX_PREFIXES];
  size_t remove_slots[MOQ_LITE_MAX_PREFIXES];
  size_t remove_count = 0;
  for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
    if (!lite->local_watches[i].active || lite->local_watches[i].removing)
      continue;
    bool still_wanted = false;
    for (size_t j = 0; j < MOQ_LITE_MAX_PREFIXES; j++) {
      if (t->lite_watch_prefixes[j].active &&
          t->lite_watch_prefixes[j].prefix_len ==
              lite->local_watches[i].prefix_len &&
          (t->lite_watch_prefixes[j].prefix_len == 0 ||
           memcmp(t->lite_watch_prefixes[j].prefix,
                  lite->local_watches[i].prefix,
                  lite->local_watches[i].prefix_len) == 0)) {
        still_wanted = true;
        break;
      }
    }
    if (!still_wanted) {
      remove_ids[remove_count] = lite->local_watches[i].prefix_id;
      remove_slots[remove_count] = i;
      remove_count++;
    }
  }

  /* collect additions */
  size_t add_indices[MOQ_LITE_MAX_PREFIXES];
  size_t add_count = 0;
  for (size_t j = 0; j < MOQ_LITE_MAX_PREFIXES; j++) {
    if (!t->lite_watch_prefixes[j].active)
      continue;
    bool already = false;
    for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
      if (lite->local_watches[i].active && !lite->local_watches[i].removing &&
          lite->local_watches[i].prefix_len ==
              t->lite_watch_prefixes[j].prefix_len &&
          (lite->local_watches[i].prefix_len == 0 ||
           memcmp(lite->local_watches[i].prefix,
                  t->lite_watch_prefixes[j].prefix,
                  lite->local_watches[i].prefix_len) == 0)) {
        already = true;
        break;
      }
    }
    if (!already)
      add_indices[add_count++] = j;
  }

  if (remove_count == 0 && add_count == 0)
    return;
  if (!ensure_local_announce_stream(conn, lite))
    return;

  if (remove_count > 0) {
    moq_lite_announce_request_t req = {.more = add_count > 0 ? 1U : 0U,
                                       .remove_count = remove_count};
    for (size_t i = 0; i < remove_count; i++)
      req.remove_ids[i] = remove_ids[i];
    uint8_t rbuf[512];
    size_t rlen = 0;
    if (moq_lite_encode_announce_request(rbuf, sizeof(rbuf), &req, &rlen) !=
            MOQ_LITE_OK ||
        !transport_stream_write_retained(lite->local_announce_stream, false,
                                         rbuf, rlen, NULL, 0, NULL, 0))
      return;
    /* retain wire watch and peer claim state until ANNOUNCE_OK commits the
     * removal, so in-flight compressed STARTs and literal STARTs stay valid */
    for (size_t i = 0; i < remove_count; i++)
      lite->local_watches[remove_slots[i]].removing = true;
    if (add_count == 0) {
      lite->watch_edit_in_flight = true;
      return;
    }
  }

  for (size_t a = 0; a < add_count; a++) {
    size_t slot = MOQ_LITE_MAX_PREFIXES;
    for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
      if (!lite->local_watches[i].active) {
        slot = i;
        break;
      }
    }
    if (slot == MOQ_LITE_MAX_PREFIXES) {
      /* if removing slots occupy all entries, complete the removal edit first
       * and add on the ANNOUNCE_OK follow-up */
      if (remove_count > 0) {
        moq_lite_announce_request_t fin = {.more = 0};
        uint8_t fbuf[16];
        size_t flen = 0;
        if (moq_lite_encode_announce_request(fbuf, sizeof(fbuf), &fin, &flen) ==
                MOQ_LITE_OK &&
            transport_stream_write_retained(lite->local_announce_stream, false,
                                            fbuf, flen, NULL, 0, NULL, 0))
          lite->watch_edit_in_flight = true;
      }
      return;
    }
    size_t src_idx = add_indices[a];
    const char *pfx = t->lite_watch_prefixes[src_idx].prefix;
    size_t pfx_len = t->lite_watch_prefixes[src_idx].prefix_len;
    bool is_last = (a + 1U == add_count);
    moq_lite_announce_request_t req = {
        .more = is_last ? 0U : 1U,
        .add_count = 1,
        .adds = {{.prefix = {(const uint8_t *)pfx, pfx_len}, .hidden = 0}},
    };
    uint8_t *abuf = malloc(pfx_len + 64U);
    if (!abuf)
      return;
    size_t alen = 0;
    bool ok =
        moq_lite_encode_announce_request(abuf, pfx_len + 64U, &req, &alen) ==
            MOQ_LITE_OK &&
        transport_stream_write_retained(lite->local_announce_stream, false,
                                        abuf, alen, NULL, 0, NULL, 0);
    free(abuf);
    if (!ok)
      return;
    char *copy = malloc(pfx_len + 1U);
    if (!copy)
      return;
    if (pfx_len > 0)
      memcpy(copy, pfx, pfx_len);
    copy[pfx_len] = '\0';
    lite->local_watches[slot].active = true;
    lite->local_watches[slot].removing = false;
    lite->local_watches[slot].pending_add = true;
    lite->local_watches[slot].prefix_id = lite->local_next_watch_prefix_id++;
    lite->local_watches[slot].prefix = copy;
    lite->local_watches[slot].prefix_len = pfx_len;
    if (is_last)
      lite->watch_edit_in_flight = true;
  }
}

typedef enum {
  ANNOUNCE_PATH_OK = 0,
  ANNOUNCE_PATH_OVERFLOW = 1,
  ANNOUNCE_PATH_PROTOCOL_ERROR = 2,
  ANNOUNCE_PATH_OOM = 3
} announce_path_result_t;

static announce_path_result_t
build_announce_path(const moq_lite_conn_t *lite,
                    const moq_lite_announce_start_t *start, char **path_out,
                    size_t *len_out, size_t *segs_out) {
  const char *base_str = "";
  size_t base_keep_len = 0;
  size_t suffix_segs = 0;
  if (!moq_lite_path_valid(start->suffix.data, start->suffix.len, &suffix_segs))
    return ANNOUNCE_PATH_PROTOCOL_ERROR;
  if (start->path_base > 0) {
    /* section 6.2: Path Base is a relative offset backward from next ID */
    if (start->path_base > lite->peer_next_announce_id)
      return ANNOUNCE_PATH_PROTOCOL_ERROR;
    uint64_t base_id = lite->peer_next_announce_id - start->path_base;
    const moq_lite_peer_announce_t *base = NULL;
    for (size_t i = 0; i < lite->peer_announce_count; i++) {
      if (lite->peer_announces[i].active &&
          lite->peer_announces[i].announce_id == base_id) {
        base = &lite->peer_announces[i];
        break;
      }
    }
    if (!base)
      return ANNOUNCE_PATH_PROTOCOL_ERROR;
    /* section 6.2: on a non-routing session, referencing a live overflowed
     * claim drops the derived claim, retains its ID, and skips Path Keep */
    if (base->overflowed) {
      *path_out = NULL;
      *len_out = 0;
      *segs_out = 0;
      return ANNOUNCE_PATH_OVERFLOW;
    }
    if (start->path_keep > base->segments)
      return ANNOUNCE_PATH_PROTOCOL_ERROR;
    base_str = base->broadcast_path;
    if (start->path_keep > 0) {
      size_t kept = 0;
      size_t pos = 0;
      while (pos < base->path_len) {
        if (base_str[pos] == '\\' && pos + 1U < base->path_len) {
          pos += 2U;
          continue;
        }
        if (base_str[pos] == '/') {
          kept++;
          if (kept == start->path_keep)
            break;
        }
        pos++;
      }
      base_keep_len = pos;
    }
  }
  size_t total_segs = (size_t)start->path_keep + suffix_segs;
  if (start->claim.above > total_segs)
    return ANNOUNCE_PATH_PROTOCOL_ERROR;
  bool need_sep = base_keep_len > 0 && start->suffix.len > 0;
  size_t total_len = base_keep_len + (need_sep ? 1U : 0U) + start->suffix.len;
  /* sections 6.1-6.2: valid compressed path exceeding size or segment limits
   * drops the claim on a non-routing endpoint while retaining its ID */
  if (total_len > MOQ_LITE_MAX_PATH_BYTES ||
      total_segs > MOQ_LITE_MAX_PATH_SEGMENTS) {
    *path_out = NULL;
    *len_out = 0;
    *segs_out = total_segs;
    return ANNOUNCE_PATH_OVERFLOW;
  }
  char *full = malloc(total_len + 1U);
  if (!full)
    return ANNOUNCE_PATH_OOM;
  size_t off = 0;
  if (base_keep_len > 0) {
    memcpy(full, base_str, base_keep_len);
    off += base_keep_len;
  }
  if (need_sep)
    full[off++] = '/';
  if (start->suffix.len > 0) {
    memcpy(full + off, start->suffix.data, start->suffix.len);
    off += start->suffix.len;
  }
  full[off] = '\0';
  size_t segs = 0;
  if (!moq_lite_path_valid((const uint8_t *)full, off, &segs) ||
      start->claim.above > segs) {
    free(full);
    return ANNOUNCE_PATH_PROTOCOL_ERROR;
  }
  *path_out = full;
  *len_out = off;
  *segs_out = segs;
  return ANNOUNCE_PATH_OK;
}

static void handle_announce_rx(transport_t *t, transport_conn_t *conn,
                               moq_lite_conn_t *lite, quicly_stream_t *stream,
                               moq_lite_stream_t *st) {
  for (;;) {
    ptls_iovec_t in = transport_stream_ingress_get(stream);
    if (in.len == 0)
      return;
    uint64_t mtype = 0;
    moq_lite_bytes_t body = {0};
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_peek_typed_message(in.base, in.len, &mtype, &body, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (quicly_recvstate_transfer_complete(&stream->recvstate))
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "truncated ANNOUNCE message");
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "invalid ANNOUNCE message");
      return;
    }
    switch (mtype) {
    case MOQ_LITE_ANNOUNCE_REQUEST: {
      moq_lite_announce_request_t req = {0};
      if (moq_lite_decode_announce_request_body(body.data, body.len, &req) !=
          MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid ANNOUNCE_REQUEST");
        return;
      }
      lite->peer_announce_in_edit = true;
      for (size_t i = 0; i < req.remove_count; i++) {
        bool found = false;
        for (size_t k = 0; k < MOQ_LITE_MAX_PREFIXES; k++) {
          if (lite->peer_prefixes[k].active &&
              lite->peer_prefixes[k].prefix_id == req.remove_ids[i]) {
            lite->peer_prefixes[k].active = false;
            found = true;
            break;
          }
        }
        if (!found) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "unknown prefix ID in ANNOUNCE_REQUEST");
          return;
        }
      }
      /* Prefix removal retires claims silently, even if this edit adds a
       * replacement prefix covering the same broadcast. */
      for (size_t a = 0; a < lite->local_announce_count; a++) {
        moq_lite_local_announce_t *claim = &lite->local_announces[a];
        if (claim->active && !broadcast_matches_peer_prefixes(
                                 lite, (const uint8_t *)claim->broadcast,
                                 strlen(claim->broadcast)))
          claim->active = false;
      }
      for (size_t i = 0; i < req.add_count; i++) {
        size_t slot = MOQ_LITE_MAX_PREFIXES;
        for (size_t k = 0; k < MOQ_LITE_MAX_PREFIXES; k++) {
          if (lite->peer_prefixes[k].active) {
            if (moq_lite_path_has_prefix(
                    req.adds[i].prefix.data, req.adds[i].prefix.len,
                    (const uint8_t *)lite->peer_prefixes[k].prefix,
                    lite->peer_prefixes[k].prefix_len) ||
                moq_lite_path_has_prefix(
                    (const uint8_t *)lite->peer_prefixes[k].prefix,
                    lite->peer_prefixes[k].prefix_len, req.adds[i].prefix.data,
                    req.adds[i].prefix.len)) {
              lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                                 "overlapping ANNOUNCE_REQUEST prefix");
              return;
            }
          } else if (slot == MOQ_LITE_MAX_PREFIXES) {
            slot = k;
          }
        }
        if (slot == MOQ_LITE_MAX_PREFIXES) {
          lite_close_session(conn, MOQ_LITE_SESSION_TOO_MANY_REQUESTS,
                             "prefix set full");
          return;
        }
        uint64_t pid = lite->peer_next_prefix_id++;
        moq_lite_peer_prefix_t *p = &lite->peer_prefixes[slot];
        p->active = true;
        p->prefix_id = pid;
        p->prefix_len = req.adds[i].prefix.len;
        if (p->prefix_len > 0)
          memcpy(p->prefix, req.adds[i].prefix.data, p->prefix_len);
        p->prefix[p->prefix_len] = '\0';
        p->hidden = req.adds[i].hidden;
        p->pending_synced = true;
      }
      transport_stream_ingress_shift(stream, consumed);
      st->announce_in_edit = (req.more != 0);
      lite->peer_announce_in_edit = st->announce_in_edit;
      if (!req.more && ensure_local_announce_stream(conn, lite)) {
        uint8_t ok_buf[16];
        size_t ok_len = 0;
        if (moq_lite_encode_announce_ok(ok_buf, sizeof(ok_buf), &ok_len) ==
            MOQ_LITE_OK)
          (void)transport_stream_write_retained(lite->local_announce_stream,
                                                false, ok_buf, ok_len, NULL, 0,
                                                NULL, 0);
        sync_local_announces(t, conn, lite);
        for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
          moq_lite_peer_prefix_t *prefix = &lite->peer_prefixes[i];
          if (!prefix->active || !prefix->pending_synced)
            continue;
          uint8_t sbuf[24];
          size_t slen = 0;
          if (moq_lite_encode_synced(sbuf, sizeof(sbuf), true,
                                     prefix->prefix_id, &slen) == MOQ_LITE_OK &&
              transport_stream_write_retained(lite->local_announce_stream,
                                              false, sbuf, slen, NULL, 0, NULL,
                                              0))
            prefix->pending_synced = false;
        }
      }
      break;
    }
    case MOQ_LITE_ANNOUNCE_OK: {
      if (st->announce_in_edit || body.len != 0) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid ANNOUNCE_OK");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      bool had_removal = false;
      for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
        if (lite->local_watches[i].active && lite->local_watches[i].removing) {
          free(lite->local_watches[i].prefix);
          lite->local_watches[i].prefix = NULL;
          lite->local_watches[i].prefix_len = 0;
          lite->local_watches[i].active = false;
          lite->local_watches[i].removing = false;
          had_removal = true;
        }
      }
      if (had_removal) {
        bool any_watch = has_any_retained_watch(lite);
        for (size_t i = 0; i < lite->peer_announce_count; i++) {
          moq_lite_peer_announce_t *pa = &lite->peer_announces[i];
          if (!pa->active)
            continue;
          bool retire = pa->overflowed
                            ? !any_watch
                            : !path_matches_retained_watches(
                                  lite, (const uint8_t *)pa->broadcast_path,
                                  pa->path_len);
          if (!retire)
            continue;
          bool emit_end = pa->emitted_active && !pa->overflowed;
          pa->active = false;
          pa->overflowed = false;
          pa->unavailable = false;
          pa->emitted_active = false;
          if (emit_end)
            emit_peer_announce_event(t, conn, pa, false, false, false);
          free(pa->broadcast_path);
          free(pa->identity);
          pa->broadcast_path = NULL;
          pa->identity = NULL;
        }
      }
      for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++)
        lite->local_watches[i].pending_add = false;
      lite->watch_edit_in_flight = false;
      sync_local_watch_prefixes(t, conn, lite);
      break;
    }
    case MOQ_LITE_ANNOUNCE_SYNCED: {
      if (st->announce_in_edit) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "SYNCED during edit");
        return;
      }
      uint64_t pid = 0;
      size_t n = 0;
      if (moq_lite_decode_varint(body.data, body.len, &pid, &n) !=
              MOQ_LITE_OK ||
          n != body.len) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid SYNCED");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      break;
    }
    case MOQ_LITE_ANNOUNCE_START: {
      moq_lite_announce_start_t start = {0};
      if (st->announce_in_edit ||
          moq_lite_decode_announce_start_body(body.data, body.len, &start) !=
              MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid ANNOUNCE_START");
        return;
      }
      char *full_path = NULL;
      size_t full_len = 0;
      size_t full_segs = 0;
      announce_path_result_t pr =
          build_announce_path(lite, &start, &full_path, &full_len, &full_segs);
      if (pr == ANNOUNCE_PATH_PROTOCOL_ERROR) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid ANNOUNCE_START path");
        return;
      }
      if (pr == ANNOUNCE_PATH_OOM) {
        lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                           "out of memory");
        return;
      }
      bool overflowed = (pr == ANNOUNCE_PATH_OVERFLOW);
      /* section 6.1: enforce the receiver's effective watch prefixes as of the
       * last ANNOUNCE_OK before admitting any resolved claim */
      if (!has_any_effective_watch(lite) ||
          (!overflowed && !path_matches_effective_watches(
                              lite, (const uint8_t *)full_path, full_len))) {
        free(full_path);
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "unmatched ANNOUNCE_START path");
        return;
      }
      size_t active_count = 0;
      size_t slot = lite->peer_announce_count;
      for (size_t i = 0; i < lite->peer_announce_count; i++) {
        if (lite->peer_announces[i].active)
          active_count++;
        else if (slot == lite->peer_announce_count)
          slot = i;
      }
      if (active_count >= MOQ_LITE_MAX_PEER_ANNOUNCES) {
        free(full_path);
        lite_close_session(conn, MOQ_LITE_SESSION_TOO_MANY_REQUESTS,
                           "peer announce table full");
        return;
      }
      if (slot == lite->peer_announce_count &&
          lite->peer_announce_count == lite->peer_announce_cap) {
        size_t new_cap =
            lite->peer_announce_cap ? lite->peer_announce_cap * 2U : 16U;
        if (new_cap > MOQ_LITE_MAX_PEER_ANNOUNCES)
          new_cap = MOQ_LITE_MAX_PEER_ANNOUNCES;
        moq_lite_peer_announce_t *grown =
            realloc(lite->peer_announces, new_cap * sizeof(*grown));
        if (!grown) {
          free(full_path);
          lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                             "out of memory");
          return;
        }
        memset(grown + lite->peer_announce_cap, 0,
               (new_cap - lite->peer_announce_cap) * sizeof(*grown));
        lite->peer_announces = grown;
        lite->peer_announce_cap = new_cap;
      }
      char *ident_copy = NULL;
      if (!overflowed) {
        ident_copy = malloc(start.identity.len + 1U);
        if (!ident_copy) {
          free(full_path);
          lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                             "out of memory");
          return;
        }
        memcpy(ident_copy, start.identity.data, start.identity.len);
        ident_copy[start.identity.len] = '\0';
      }
      if (slot == lite->peer_announce_count)
        lite->peer_announce_count++;
      moq_lite_peer_announce_t *pa = &lite->peer_announces[slot];
      bool unavailable =
          (start.claim.flags & MOQ_LITE_CLAIM_FLAG_UNAVAILABLE) != 0;
      pa->active = true;
      pa->overflowed = overflowed;
      pa->unavailable = unavailable;
      pa->emitted_active = !overflowed && !unavailable;
      pa->minted = start.minted != 0;
      pa->announce_id = lite->peer_next_announce_id++;
      pa->broadcast_path = full_path;
      pa->path_len = full_len;
      pa->segments = full_segs;
      pa->identity = ident_copy;
      pa->identity_len = overflowed ? 0 : start.identity.len;
      pa->epoch = start.epoch;
      pa->cost = start.claim.cost;
      pa->priority = start.claim.priority;
      transport_stream_ingress_shift(stream, consumed);
      if (pa->emitted_active)
        emit_peer_announce_event(t, conn, pa, true, false, false);
      break;
    }
    case MOQ_LITE_ANNOUNCE_END: {
      moq_lite_announce_end_t end = {0};
      if (st->announce_in_edit ||
          moq_lite_decode_announce_end_body(body.data, body.len, &end) !=
              MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid ANNOUNCE_END");
        return;
      }
      moq_lite_peer_announce_t *pa = NULL;
      for (size_t i = 0; i < lite->peer_announce_count; i++) {
        if (lite->peer_announces[i].active &&
            lite->peer_announces[i].announce_id == end.announce_id) {
          pa = &lite->peer_announces[i];
          break;
        }
      }
      if (!pa) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "unknown announce ID in ANNOUNCE_END");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      bool emit_end = pa->emitted_active && !pa->overflowed;
      pa->active = false;
      pa->overflowed = false;
      pa->unavailable = false;
      pa->emitted_active = false;
      if (emit_end)
        emit_peer_announce_event(t, conn, pa, false, false, end.lost != 0);
      free(pa->broadcast_path);
      free(pa->identity);
      pa->broadcast_path = NULL;
      pa->identity = NULL;
      break;
    }
    case MOQ_LITE_ANNOUNCE_UPDATE: {
      moq_lite_announce_update_t upd = {0};
      if (st->announce_in_edit ||
          moq_lite_decode_announce_update_body(body.data, body.len, &upd) !=
              MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid ANNOUNCE_UPDATE");
        return;
      }
      moq_lite_peer_announce_t *pa = NULL;
      for (size_t i = 0; i < lite->peer_announce_count; i++) {
        if (lite->peer_announces[i].active &&
            lite->peer_announces[i].announce_id == upd.announce_id) {
          pa = &lite->peer_announces[i];
          break;
        }
      }
      if (!pa || (!pa->overflowed && upd.claim.above > pa->segments)) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid announce ID in ANNOUNCE_UPDATE");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      if (pa->overflowed)
        break;
      pa->epoch = upd.epoch;
      pa->cost = upd.claim.cost;
      pa->priority = upd.claim.priority;
      bool now_unavail =
          (upd.claim.flags & MOQ_LITE_CLAIM_FLAG_UNAVAILABLE) != 0;
      pa->unavailable = now_unavail;
      if (!now_unavail && !pa->emitted_active) {
        pa->emitted_active = true;
        emit_peer_announce_event(t, conn, pa, true, false, false);
      } else if (!now_unavail && pa->emitted_active) {
        emit_peer_announce_event(t, conn, pa, true, true, false);
      } else if (now_unavail && pa->emitted_active) {
        pa->emitted_active = false;
        emit_peer_announce_event(t, conn, pa, false, false, true);
      }
      break;
    }
    case MOQ_LITE_ANNOUNCE_ROUTE:
    case MOQ_LITE_ANNOUNCE_ROUTE_END:
    case MOQ_LITE_ANNOUNCE_DEAD:
    case MOQ_LITE_ANNOUNCE_DRAIN:
    case MOQ_LITE_ANNOUNCE_FLOOR:
    default:
      /* routing messages forbidden on non-routing endpoint sessions */
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "unexpected ANNOUNCE message type");
      return;
    }
  }
}

static const moq_track_id_t *
lite_published_track(const transport_t *t, const char *name, bool datagram) {
  for (size_t i = 0; i < t->pub_track_count; ++i) {
    const moq_track_id_t *track = &t->pub_tracks[i];
    if ((transport_track_delivery(track->flags) == QLINQ_DELIVERY_DATAGRAM) ==
            datagram &&
        strcmp(name, track->name) == 0)
      return track;
  }
  return NULL;
}

/* Track properties are immutable. A demand can arrive before the application
 * creates its publisher; reply once its actual timescale is known. */
static void lite_reply_info(quicly_stream_t *stream, bool datagram,
                            uint64_t timescale) {
  uint8_t buf[32];
  size_t len = 0;
  moq_lite_result_t result;
  if (datagram) {
    moq_lite_datagrams_info_t info = {.publisher_priority = 128,
                                      .timescale = timescale};
    result = moq_lite_encode_datagrams_info(buf, sizeof(buf), &info, &len);
  } else {
    moq_lite_track_info_t info = {.publisher_priority = 128,
                                  .timescale = timescale,
                                  .compression = MOQ_LITE_COMPRESSION_NONE};
    result = moq_lite_encode_track_info(buf, sizeof(buf), &info, &len);
  }
  if (result != MOQ_LITE_OK || !transport_stream_write_retained(
                                   stream, false, buf, len, NULL, 0, NULL, 0)) {
    lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
  } else if (!datagram) {
    lite_fin_stream(stream);
  }
}

static void lite_request_info(transport_t *t, quicly_stream_t *stream,
                              moq_lite_stream_t *st, const char *name,
                              bool datagram) {
  const moq_track_id_t *track = lite_published_track(t, name, datagram);
  if (track) {
    lite_reply_info(stream, datagram, track->moq_timescale);
    return;
  }
  snprintf(st->pending_track, sizeof(st->pending_track), "%s", name);
  st->waiting_info = true;
  t->lite_pending_track_info = true;
}

static void lite_resolve_pending_info(transport_t *t,
                                      const moq_track_id_t *track) {
  if (!t->lite_pending_track_info)
    return;
  bool datagram =
      transport_track_delivery(track->flags) == QLINQ_DELIVERY_DATAGRAM;
  t->lite_pending_track_info = false;
  size_t count = transport_connection_count(t);
  for (size_t c = 0; c < count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    for (quicly_stream_t *stream = conn ? conn->control_streams : NULL; stream;
         stream = ((transport_stream_ctx_t *)stream->data)->control_next) {
      moq_lite_stream_t *st = lite_stream_state(stream);
      if (!st || !st->waiting_info ||
          !quicly_sendstate_is_open(&stream->sendstate))
        continue;
      if ((st->stream_type == MOQ_LITE_STREAM_BIDI_DATAGRAMS) != datagram ||
          strcmp(st->pending_track, track->name) != 0) {
        t->lite_pending_track_info = true;
        continue;
      }
      st->waiting_info = false;
      lite_reply_info(stream, datagram, track->moq_timescale);
    }
  }
}

static void handle_track_rx(transport_t *t, transport_conn_t *conn,
                            moq_lite_conn_t *lite, quicly_stream_t *stream,
                            moq_lite_stream_t *st) {
  ptls_iovec_t in = transport_stream_ingress_get(stream);
  if (!st->is_local) {
    if (st->first_msg_parsed) {
      if (in.len > 0)
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "second TRACK message");
      return;
    }
    moq_lite_track_req_t req = {0};
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_decode_track_req(in.base, in.len, &req, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (in.len > 0 && quicly_recvstate_transfer_complete(&stream->recvstate))
        lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "invalid TRACK");
      return;
    }
    st->first_msg_parsed = true;
    if (!conn->authenticated) {
      lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
      return;
    }
    if (!lite_target_allowed(lite, &req.target)) {
      lite_reset_stream(stream, MOQ_LITE_STREAM_UNROUTABLE);
      return;
    }
    char full_name[64];
    if (!moq_lite_join_stream_name(req.target.broadcast_path, req.track_name,
                                   full_name, sizeof(full_name))) {
      lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_FOUND);
      return;
    }
    transport_stream_ingress_shift(stream, consumed);
    lite_request_info(t, stream, st, full_name, false);
    return;
  }

  /* subscriber receiving TRACK_INFO */
  if (st->first_msg_parsed) {
    if (in.len > 0)
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "trailing bytes after TRACK_INFO");
    return;
  }
  moq_lite_track_info_t info = {0};
  size_t consumed = 0;
  moq_lite_result_t r =
      moq_lite_decode_track_info(in.base, in.len, &info, &consumed);
  if (r == MOQ_LITE_NEED_MORE) {
    if (in.len > 0 && quicly_recvstate_transfer_complete(&stream->recvstate))
      lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return;
  }
  if (r != MOQ_LITE_OK) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "invalid TRACK_INFO");
    return;
  }
  transport_stream_ingress_shift(stream, consumed);
  st->first_msg_parsed = true;
  transport_log(
      t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
      "track info sub_id=%llu prio=%u timescale=%llu comp=%llu",
      (unsigned long long)st->sub_id, (unsigned)info.publisher_priority,
      (unsigned long long)info.timescale, (unsigned long long)info.compression);
  moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
  if (rs) {
    rs->info_received = true;
    rs->timescale = info.timescale;
    rs->track_id.moq_timescale = info.timescale;
    rs->compression = info.compression;
    if (info.compression != MOQ_LITE_COMPRESSION_NONE) {
      if (rs->ctrl_stream)
        lite_reset_stream(rs->ctrl_stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
    } else {
      lite_drain_pending_groups(t, conn, lite, rs);
    }
  }
}

static void handle_tracks_rx(transport_t *t, transport_conn_t *conn,
                             moq_lite_conn_t *lite, quicly_stream_t *stream,
                             moq_lite_stream_t *st) {
  if (st->is_local) {
    for (;;) {
      ptls_iovec_t in = transport_stream_ingress_get(stream);
      if (in.len == 0)
        return;
      uint64_t mtype = 0;
      moq_lite_bytes_t body = {0};
      size_t consumed = 0;
      moq_lite_result_t r = moq_lite_peek_typed_message(in.base, in.len, &mtype,
                                                        &body, &consumed);
      if (r == MOQ_LITE_NEED_MORE) {
        if (quicly_recvstate_transfer_complete(&stream->recvstate))
          lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
        return;
      }
      if (r != MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid TRACKS response");
        return;
      }
      if (mtype == MOQ_LITE_TRACKS_ADD || mtype == MOQ_LITE_TRACKS_REMOVE ||
          mtype == MOQ_LITE_TRACKS_FINISH) {
        uint64_t kind = 0, nlen = 0;
        size_t c1 = 0, c2 = 0;
        if (moq_lite_decode_varint(body.data, body.len, &kind, &c1) !=
                MOQ_LITE_OK ||
            moq_lite_decode_varint(body.data + c1, body.len - c1, &nlen, &c2) !=
                MOQ_LITE_OK ||
            nlen > body.len - c1 - c2 || kind > MOQ_LITE_TRACK_KIND_DATAGRAM ||
            !moq_lite_utf8_valid(body.data + c1 + c2, (size_t)nlen) ||
            (mtype != MOQ_LITE_TRACKS_ADD && nlen != body.len - c1 - c2)) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "invalid TRACKS entry");
          return;
        }
        transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
                      "tracks msg=0x%llx kind=%llu name=%.*s",
                      (unsigned long long)mtype, (unsigned long long)kind,
                      (int)nlen, (const char *)(body.data + c1 + c2));
      } else if (mtype == MOQ_LITE_TRACKS_SYNCED) {
        if (body.len != 0) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "invalid TRACKS SYNCED");
          return;
        }
        transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
                      "tracks synced");
      } else {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "unknown TRACKS response type");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
    }
  }
  ptls_iovec_t in = transport_stream_ingress_get(stream);
  if (st->first_msg_parsed) {
    if (in.len > 0)
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "second TRACKS message");
    return;
  }
  moq_lite_target_t target = {0};
  size_t consumed = 0;
  moq_lite_result_t r =
      moq_lite_decode_tracks_req(in.base, in.len, &target, &consumed);
  if (r == MOQ_LITE_NEED_MORE) {
    if (in.len > 0 && quicly_recvstate_transfer_complete(&stream->recvstate))
      lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return;
  }
  if (r != MOQ_LITE_OK) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "invalid TRACKS");
    return;
  }
  transport_stream_ingress_shift(stream, consumed);
  st->first_msg_parsed = true;
  if (!conn->authenticated) {
    lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
    return;
  }
  if (!lite_target_allowed(lite, &target)) {
    lite_reset_stream(stream, MOQ_LITE_STREAM_UNROUTABLE);
    return;
  }
  if (target.broadcast_path.len >= sizeof(st->tracks_broadcast)) {
    lite_fin_stream(stream);
    return;
  }
  memcpy(st->tracks_broadcast, target.broadcast_path.data,
         target.broadcast_path.len);
  st->tracks_broadcast[target.broadcast_path.len] = '\0';
  size_t listed = 0;
  for (size_t i = 0; i < t->pub_track_count; i++) {
    moq_lite_bytes_t b = {0}, tr = {0};
    if (!moq_lite_split_stream_name(t->pub_tracks[i].name, &b, &tr))
      continue;
    if (b.len != target.broadcast_path.len ||
        (b.len > 0 && memcmp(b.data, target.broadcast_path.data, b.len) != 0))
      continue;
    listed++;
    bool is_dgram = transport_track_delivery(t->pub_tracks[i].flags) ==
                    QLINQ_DELIVERY_DATAGRAM;
    moq_lite_track_info_t ginfo = {.publisher_priority = 128,
                                   .timescale = t->pub_tracks[i].moq_timescale,
                                   .compression = MOQ_LITE_COMPRESSION_NONE};
    moq_lite_datagrams_info_t dinfo = {
        .publisher_priority = 128, .timescale = t->pub_tracks[i].moq_timescale};
    uint8_t abuf[160];
    size_t alen = 0;
    if (moq_lite_encode_tracks_add(
            abuf, sizeof(abuf),
            is_dgram ? MOQ_LITE_TRACK_KIND_DATAGRAM : MOQ_LITE_TRACK_KIND_GROUP,
            tr, is_dgram ? NULL : &ginfo, is_dgram ? &dinfo : NULL,
            &alen) == MOQ_LITE_OK)
      (void)transport_stream_write_retained(stream, false, abuf, alen, NULL, 0,
                                            NULL, 0);
  }
  if (listed == 0) {
    lite_fin_stream(stream);
    return;
  }
  st->tracks_live = true;
  uint8_t sbuf[16];
  size_t slen = 0;
  if (moq_lite_encode_synced(sbuf, sizeof(sbuf), false, 0, &slen) ==
      MOQ_LITE_OK) {
    (void)transport_stream_write_retained(stream, false, sbuf, slen, NULL, 0,
                                          NULL, 0);
  }
}

static void handle_subscribe_rx(transport_t *t, transport_conn_t *conn,
                                moq_lite_conn_t *lite, quicly_stream_t *stream,
                                moq_lite_stream_t *st) {
  if (!st->is_local) {
    /* publisher receiving SUBSCRIBE + optional SUBSCRIBE_UPDATEs */
    for (;;) {
      ptls_iovec_t in = transport_stream_ingress_get(stream);
      if (in.len == 0) {
        if (quicly_recvstate_transfer_complete(&stream->recvstate)) {
          moq_lite_pub_sub_t *ps = find_pub_sub_by_id(lite, st->sub_id);
          if (ps) {
            ps->peer_fin = true;
            if (ps->ended) {
              lite_fin_stream(stream);
            } else {
              for (size_t k = 0; k < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; k++) {
                if (t->lite_track_pos[k].active &&
                    strcmp(t->lite_track_pos[k].name, ps->track_id.name) == 0) {
                  lite_maybe_complete_bounded_sub(
                      t, ps, t->lite_track_pos[k].group_id,
                      t->lite_track_pos[k].next_frame_index);
                  break;
                }
              }
            }
          }
        }
        return;
      }
      if (!st->first_msg_parsed) {
        moq_lite_subscribe_t sub = {0};
        size_t consumed = 0;
        moq_lite_result_t r =
            moq_lite_decode_subscribe(in.base, in.len, &sub, &consumed);
        if (r == MOQ_LITE_NEED_MORE) {
          if (quicly_recvstate_transfer_complete(&stream->recvstate))
            lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
          return;
        }
        if (r != MOQ_LITE_OK) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "invalid SUBSCRIBE");
          return;
        }
        if (peer_sub_id_used(lite, sub.subscribe_id)) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "duplicate Subscribe ID");
          return;
        }
        if (!conn->authenticated) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
          return;
        }
        if (t->shutting_down) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_GOING_AWAY);
          return;
        }
        if (lite->pub_sub_count >= t->limits.max_subscriptions_per_peer) {
          lite_close_session(conn, MOQ_LITE_SESSION_TOO_MANY_REQUESTS,
                             "subscription limit exceeded");
          return;
        }
        if (!lite_target_allowed(lite, &sub.target)) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_UNROUTABLE);
          return;
        }
        for (size_t i = 0; i < sub.range_count; i++) {
          if (!lite_anchor_supported(&sub.ranges[i].start) ||
              !lite_anchor_supported(&sub.ranges[i].end)) {
            transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", conn->id, SIZE_MAX,
                          "unsupported sub range anchors: start=%llu end=%llu",
                          (unsigned long long)sub.ranges[i].start.type,
                          (unsigned long long)sub.ranges[i].end.type);
            transport_stream_ingress_shift(stream, consumed);
            lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
            return;
          }
        }
        char full_name[64];
        if (!moq_lite_join_stream_name(sub.target.broadcast_path,
                                       sub.track_name, full_name,
                                       sizeof(full_name))) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_FOUND);
          return;
        }
        const moq_track_id_t *pub = lite_published_track(t, full_name, false);
        moq_track_id_t candidate = {
            .type = pub ? pub->type : MOQ_TRACK_DATA,
            .flags = MOQ_TRACK_FLAG_RELIABLE,
        };
        snprintf(candidate.name, sizeof(candidate.name), "%s", full_name);
        if (!transport_authorize_track_subscription(t, conn, &candidate)) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
          return;
        }
        moq_lite_pub_sub_t *ps = calloc(1, sizeof(*ps));
        if (!ps) {
          lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                             "out of memory");
          return;
        }
        ps->sub_id = sub.subscribe_id;
        ps->track_id.type = candidate.type;
        ps->track_id.flags = MOQ_TRACK_FLAG_RELIABLE;
        snprintf(ps->track_id.name, sizeof(ps->track_id.name), "%s", full_name);
        ps->is_datagram = false;
        ps->meta = sub.meta;
        ps->subscriber_priority = sub.ranges[0].subscriber_priority;
        ps->ctrl_stream = stream;
        ps->live_ranges = sub.range_count;
        ps->next_range_id = sub.range_count;
        for (size_t i = 0; i < sub.range_count; i++) {
          ps->ranges[i].active = true;
          ps->ranges[i].id = i;
          ps->ranges[i].start = sub.ranges[i].start;
          ps->ranges[i].end = sub.ranges[i].end;
        }
        ps->next = lite->pub_subs;
        lite->pub_subs = ps;
        lite->pub_sub_count++;
        st->first_msg_parsed = true;
        st->sub_id = sub.subscribe_id;
        transport_stream_ingress_shift(stream, consumed);

        /* resolve live range_start so late joins do not claim existing history
         * never existed */
        uint64_t live_group_start = 0;
        bool track_has_pos = false;
        uint64_t track_group = 0, track_frame = 0;
        for (size_t k = 0; k < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; k++) {
          if (t->lite_track_pos[k].active &&
              strcmp(t->lite_track_pos[k].name, ps->track_id.name) == 0) {
            track_has_pos = true;
            track_group = t->lite_track_pos[k].group_id;
            track_frame = t->lite_track_pos[k].next_frame_index;
            live_group_start = track_frame > 0
                                   ? t->lite_track_pos[k].last_timestamp + 1U
                                   : track_group;
            break;
          }
        }
        uint64_t sub_start = live_group_start;
        /* answer each initial range with SUBSCRIBE_START */
        for (size_t i = 0; i < sub.range_count; i++) {
          uint64_t rstart = live_group_start;
          if (sub.ranges[i].start.type == MOQ_LITE_ANCHOR_TIME) {
            if (sub.ranges[i].start.timestamp > rstart)
              rstart = sub.ranges[i].start.timestamp;
          } else if (sub.ranges[i].start.type == MOQ_LITE_ANCHOR_POSITION) {
            if (track_has_pos && sub.ranges[i].start.timestamp == track_group &&
                sub.ranges[i].start.frame >= track_frame) {
              rstart = track_group;
              if (track_group < sub_start)
                sub_start = track_group;
            } else if (sub.ranges[i].start.timestamp > rstart) {
              rstart = sub.ranges[i].start.timestamp;
            }
          }
          moq_lite_subscribe_start_t start = {
              .range_id = i,
              .range_start = {true, rstart},
              .largest_type = track_has_pos ? MOQ_LITE_LARGEST_VALUE
                                            : MOQ_LITE_LARGEST_EMPTY,
              .largest_group = track_group,
              .largest_frame = track_frame > 0 ? track_frame - 1U : 0U,
              .largest_ended = 0,
          };
          uint8_t sbuf[40];
          size_t slen = 0;
          if (moq_lite_encode_subscribe_start(sbuf, sizeof(sbuf), &start,
                                              &slen) == MOQ_LITE_OK)
            (void)transport_stream_write_retained(stream, false, sbuf, slen,
                                                  NULL, 0, NULL, 0);
        }
        /* keep publication progress separate from requested future ranges,
         * while allowing resolved mid-group position slices */
        ps->next_group_start = sub_start;
        ps->started = true;
        transport_event_t ev = {.type = TRANSPORT_EVENT_SUBSCRIBE,
                                .conn = conn,
                                .track_id = ps->track_id};
        transport_emit_event(t, &ev);
      } else {
        moq_lite_subscribe_update_t upd = {0};
        size_t consumed = 0;
        moq_lite_result_t r =
            moq_lite_decode_subscribe_update(in.base, in.len, &upd, &consumed);
        if (r == MOQ_LITE_NEED_MORE) {
          if (quicly_recvstate_transfer_complete(&stream->recvstate))
            lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
          return;
        }
        if (r != MOQ_LITE_OK) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "invalid SUBSCRIBE_UPDATE");
          return;
        }
        moq_lite_pub_sub_t *ps = find_pub_sub_by_id(lite, st->sub_id);
        if (!ps || upd.remove_count > ps->live_ranges ||
            (ps->live_ranges - upd.remove_count + upd.range_count) == 0 ||
            (ps->live_ranges - upd.remove_count + upd.range_count) >
                MOQ_LITE_MAX_DECODE_RANGES) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "SUBSCRIBE_UPDATE leaves invalid range count");
          return;
        }
        for (size_t i = 0; i < upd.range_count; i++) {
          if (!lite_anchor_supported(&upd.ranges[i].start) ||
              !lite_anchor_supported(&upd.ranges[i].end)) {
            transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", conn->id, SIZE_MAX,
                          "unsupported upd range anchors: start=%llu end=%llu",
                          (unsigned long long)upd.ranges[i].start.type,
                          (unsigned long long)upd.ranges[i].end.type);
            transport_stream_ingress_shift(stream, consumed);
            lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
            return;
          }
        }
        for (size_t i = 0; i < upd.remove_count; i++) {
          bool removed = false;
          for (size_t k = 0; k < MOQ_LITE_MAX_DECODE_RANGES; k++) {
            if (ps->ranges[k].active && ps->ranges[k].id == upd.remove_ids[i]) {
              ps->ranges[k].active = false;
              removed = true;
              break;
            }
          }
          if (!removed) {
            lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                               "SUBSCRIBE_UPDATE removes unknown range ID");
            return;
          }
        }
        ps->live_ranges = ps->live_ranges - upd.remove_count + upd.range_count;
        transport_stream_ingress_shift(stream, consumed);
        uint64_t live_group_start = ps->next_group_start;
        bool track_has_pos = false;
        uint64_t track_group = 0, track_frame = 0;
        for (size_t k = 0; k < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; k++) {
          if (t->lite_track_pos[k].active &&
              strcmp(t->lite_track_pos[k].name, ps->track_id.name) == 0) {
            track_has_pos = true;
            track_group = t->lite_track_pos[k].group_id;
            track_frame = t->lite_track_pos[k].next_frame_index;
            uint64_t pos_start = track_frame > 0
                                     ? t->lite_track_pos[k].last_timestamp + 1U
                                     : track_group;
            if (pos_start > live_group_start)
              live_group_start = pos_start;
            break;
          }
        }
        for (size_t i = 0; i < upd.range_count; i++) {
          uint64_t rid = ps->next_range_id++;
          for (size_t k = 0; k < MOQ_LITE_MAX_DECODE_RANGES; k++) {
            if (!ps->ranges[k].active) {
              ps->ranges[k].active = true;
              ps->ranges[k].id = rid;
              ps->ranges[k].start = upd.ranges[i].start;
              ps->ranges[k].end = upd.ranges[i].end;
              break;
            }
          }
          uint64_t rstart = live_group_start;
          if (upd.ranges[i].start.type == MOQ_LITE_ANCHOR_TIME) {
            if (upd.ranges[i].start.timestamp > rstart)
              rstart = upd.ranges[i].start.timestamp;
          } else if (upd.ranges[i].start.type == MOQ_LITE_ANCHOR_POSITION) {
            if (track_has_pos && upd.ranges[i].start.timestamp == track_group &&
                upd.ranges[i].start.frame >= track_frame)
              rstart = track_group;
            else if (upd.ranges[i].start.timestamp > rstart)
              rstart = upd.ranges[i].start.timestamp;
          }
          moq_lite_subscribe_start_t start = {
              .range_id = rid,
              .range_start = {true, rstart},
              .largest_type = track_has_pos ? MOQ_LITE_LARGEST_VALUE
                                            : MOQ_LITE_LARGEST_EMPTY,
              .largest_group = track_group,
              .largest_frame = track_frame > 0 ? track_frame - 1U : 0U,
              .largest_ended = 0,
          };
          uint8_t sbuf[40];
          size_t slen = 0;
          if (moq_lite_encode_subscribe_start(sbuf, sizeof(sbuf), &start,
                                              &slen) == MOQ_LITE_OK)
            (void)transport_stream_write_retained(stream, false, sbuf, slen,
                                                  NULL, 0, NULL, 0);
        }
      }
    }
  }

  /* subscriber receiving SUBSCRIBE_START / END / DROP / SKIP / OLD */
  for (;;) {
    ptls_iovec_t in = transport_stream_ingress_get(stream);
    if (in.len == 0)
      return;
    uint64_t mtype = 0;
    moq_lite_bytes_t body = {0};
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_peek_typed_message(in.base, in.len, &mtype, &body, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (quicly_recvstate_transfer_complete(&stream->recvstate))
        lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "invalid SUBSCRIBE response");
      return;
    }
    moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
    if (mtype == MOQ_LITE_SUBSCRIBE_START) {
      moq_lite_subscribe_start_t start = {0};
      if (moq_lite_decode_subscribe_start_body(body.data, body.len, &start) !=
          MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid SUBSCRIBE_START");
        return;
      }
      if (rs) {
        rs->has_start = true;
        if (start.range_start.present)
          lite_settle(rs, 0, start.range_start.value);
        if (rs->track_stream)
          lite_fin_stream(rs->track_stream);
      }
      transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
                    "subscribe start sub_id=%llu range=%llu largest_type=%u",
                    (unsigned long long)st->sub_id,
                    (unsigned long long)start.range_id,
                    (unsigned)start.largest_type);
      transport_stream_ingress_shift(stream, consumed);
    } else if (mtype == MOQ_LITE_SUBSCRIBE_END) {
      moq_lite_subscribe_end_t end = {0};
      if (moq_lite_decode_subscribe_end_body(body.data, body.len, &end) !=
          MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid SUBSCRIBE_END");
        return;
      }
      transport_stream_ingress_shift(stream, consumed);
      if (rs) {
        rs->has_end_group = true;
        rs->end_group = end.group_end;
      }
    } else if (mtype == MOQ_LITE_SUBSCRIBE_DROP ||
               mtype == MOQ_LITE_SUBSCRIBE_SKIP ||
               mtype == MOQ_LITE_SUBSCRIBE_OLD) {
      moq_lite_subscribe_span_t span = {0};
      if (moq_lite_decode_subscribe_span_body(mtype, body.data, body.len,
                                              &span) != MOQ_LITE_OK) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "invalid SUBSCRIBE span");
        return;
      }
      if (rs) {
        lite_settle(rs, span.group_start, span.group_end);
        lite_rx_record_dropped(rs, span.group_start, span.group_end);
        moq_lite_stream_t **pcur = &rs->pending_groups;
        while (*pcur) {
          moq_lite_stream_t *p = *pcur;
          if (p->first_msg_parsed && p->group_start >= span.group_start &&
              p->group_start < span.group_end) {
            *pcur = p->next_pending;
            rs->pending_bytes -= p->saved_len;
            rs->pending_count--;
            free(p->saved);
            free(p);
          } else {
            pcur = &p->next_pending;
          }
        }
        for (quicly_stream_t *gs = rs->group_streams; gs;) {
          moq_lite_stream_t *gst = lite_stream_state(gs);
          quicly_stream_t *next = gst ? gst->next_group_stream : NULL;
          if (gst && gst->first_msg_parsed && !gst->group_ended &&
              gst->group_start >= span.group_start &&
              gst->group_start < span.group_end) {
            gst->group_ended = true;
            ptls_iovec_t rem = transport_stream_ingress_get(gs);
            if (rem.len > 0)
              transport_stream_ingress_shift(gs, rem.len);
            lite_reset_stream(gs, MOQ_LITE_STREAM_CANCELLED);
          }
          gs = next;
        }
      }
      transport_stream_ingress_shift(stream, consumed);
    } else {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "unknown SUBSCRIBE response type");
      return;
    }
  }
}

static void handle_datagrams_rx(transport_t *t, transport_conn_t *conn,
                                moq_lite_conn_t *lite, quicly_stream_t *stream,
                                moq_lite_stream_t *st) {
  if (!st->is_local) {
    /* publisher receiving DATAGRAMS + optional DATAGRAMS_UPDATE */
    for (;;) {
      ptls_iovec_t in = transport_stream_ingress_get(stream);
      if (in.len == 0) {
        if (quicly_recvstate_transfer_complete(&stream->recvstate)) {
          moq_lite_pub_sub_t *ps = find_pub_sub_by_id(lite, st->sub_id);
          if (ps) {
            ps->peer_fin = true;
            if (ps->ended) {
              lite_fin_stream(stream);
            } else {
              for (size_t k = 0; k < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; k++) {
                if (t->lite_track_pos[k].active &&
                    strcmp(t->lite_track_pos[k].name, ps->track_id.name) == 0) {
                  lite_maybe_complete_bounded_sub(
                      t, ps, t->lite_track_pos[k].group_id,
                      t->lite_track_pos[k].next_frame_index);
                  break;
                }
              }
            }
          }
        }
        return;
      }
      if (!st->first_msg_parsed) {
        moq_lite_datagrams_req_t req = {0};
        size_t consumed = 0;
        moq_lite_result_t r =
            moq_lite_decode_datagrams_req(in.base, in.len, &req, &consumed);
        if (r == MOQ_LITE_NEED_MORE) {
          if (quicly_recvstate_transfer_complete(&stream->recvstate))
            lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
          return;
        }
        if (r != MOQ_LITE_OK) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "invalid DATAGRAMS");
          return;
        }
        if (peer_sub_id_used(lite, req.subscribe_id)) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "duplicate Subscribe ID");
          return;
        }
        if (!conn->authenticated) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
          return;
        }
        if (t->shutting_down) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_GOING_AWAY);
          return;
        }
        if (lite->pub_sub_count >= t->limits.max_subscriptions_per_peer) {
          lite_close_session(conn, MOQ_LITE_SESSION_TOO_MANY_REQUESTS,
                             "subscription limit exceeded");
          return;
        }
        if (!lite_target_allowed(lite, &req.target)) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_UNROUTABLE);
          return;
        }
        char full_name[64];
        if (!moq_lite_join_stream_name(req.target.broadcast_path,
                                       req.track_name, full_name,
                                       sizeof(full_name))) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_FOUND);
          return;
        }
        const moq_track_id_t *pub = lite_published_track(t, full_name, true);
        moq_track_id_t candidate = {
            .type = pub ? pub->type : MOQ_TRACK_DATA,
            .flags = 0,
        };
        snprintf(candidate.name, sizeof(candidate.name), "%s", full_name);
        if (!transport_authorize_track_subscription(t, conn, &candidate)) {
          transport_stream_ingress_shift(stream, consumed);
          lite_reset_stream(stream, MOQ_LITE_STREAM_UNAUTHORIZED);
          return;
        }
        moq_lite_pub_sub_t *ps = calloc(1, sizeof(*ps));
        if (!ps) {
          lite_close_session(conn, MOQ_LITE_SESSION_INTERNAL_ERROR,
                             "out of memory");
          return;
        }
        ps->sub_id = req.subscribe_id;
        ps->track_id.type = candidate.type;
        ps->track_id.flags = 0; /* QLINQ_DELIVERY_DATAGRAM */
        snprintf(ps->track_id.name, sizeof(ps->track_id.name), "%s", full_name);
        ps->is_datagram = true;
        ps->subscriber_priority = req.subscriber_priority;
        ps->ctrl_stream = stream;
        ps->next = lite->pub_subs;
        lite->pub_subs = ps;
        lite->pub_sub_count++;
        st->first_msg_parsed = true;
        st->sub_id = req.subscribe_id;
        transport_stream_ingress_shift(stream, consumed);

        lite_request_info(t, stream, st, full_name, true);
        ps->started = true;
        transport_event_t ev = {.type = TRANSPORT_EVENT_SUBSCRIBE,
                                .conn = conn,
                                .track_id = ps->track_id};
        transport_emit_event(t, &ev);
      } else {
        uint8_t prio = 0;
        size_t consumed = 0;
        moq_lite_result_t r =
            moq_lite_decode_datagrams_update(in.base, in.len, &prio, &consumed);
        if (r == MOQ_LITE_NEED_MORE) {
          if (quicly_recvstate_transfer_complete(&stream->recvstate))
            lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
          return;
        }
        if (r != MOQ_LITE_OK) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "invalid DATAGRAMS_UPDATE");
          return;
        }
        moq_lite_pub_sub_t *ps = find_pub_sub_by_id(lite, st->sub_id);
        if (ps)
          ps->subscriber_priority = prio;
        transport_stream_ingress_shift(stream, consumed);
      }
    }
  }

  /* subscriber receiving DATAGRAMS_INFO */
  ptls_iovec_t in = transport_stream_ingress_get(stream);
  if (st->first_msg_parsed) {
    if (in.len > 0) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "trailing bytes after DATAGRAMS_INFO");
      return;
    }
    if (quicly_recvstate_transfer_complete(&stream->recvstate)) {
      lite_fin_stream(stream);
      moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
      if (rs && !rs->end_emitted) {
        rs->end_emitted = true;
        transport_event_t ev = {.type = TRANSPORT_EVENT_TRACK_END,
                                .conn = conn,
                                .track_id = rs->track_id,
                                .object = {.track_id = rs->track_id}};
        transport_emit_event(t, &ev);
      }
    }
    return;
  }
  moq_lite_datagrams_info_t info = {0};
  size_t consumed = 0;
  moq_lite_result_t r =
      moq_lite_decode_datagrams_info(in.base, in.len, &info, &consumed);
  if (r == MOQ_LITE_NEED_MORE) {
    if (in.len > 0 && quicly_recvstate_transfer_complete(&stream->recvstate))
      lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return;
  }
  if (r != MOQ_LITE_OK) {
    lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                       "invalid DATAGRAMS_INFO");
    return;
  }
  transport_stream_ingress_shift(stream, consumed);
  st->first_msg_parsed = true;
  moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
  if (rs) {
    rs->info_received = true;
    rs->timescale = info.timescale;
    rs->track_id.moq_timescale = info.timescale;
  }
  if (transport_stream_ingress_get(stream).len == 0 &&
      quicly_recvstate_transfer_complete(&stream->recvstate)) {
    lite_fin_stream(stream);
    if (rs && !rs->end_emitted) {
      rs->end_emitted = true;
      transport_event_t ev = {.type = TRANSPORT_EVENT_TRACK_END,
                              .conn = conn,
                              .track_id = rs->track_id,
                              .object = {.track_id = rs->track_id}};
      transport_emit_event(t, &ev);
    }
  }
}

static void handle_group_rx(transport_t *t, transport_conn_t *conn,
                            moq_lite_conn_t *lite, quicly_stream_t *stream,
                            moq_lite_stream_t *st) {
  if (!st->first_msg_parsed) {
    ptls_iovec_t in = lite_group_input(stream, st);
    moq_lite_group_t grp = {0};
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_decode_group(in.base, in.len, &grp, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (in.len > 0 && (st->detached || quicly_recvstate_transfer_complete(
                                             &stream->recvstate)))
        lite_group_error(conn, stream, MOQ_LITE_STREAM_MALFORMED_TRACK);
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_group_error(conn, stream, MOQ_LITE_STREAM_MALFORMED_TRACK);
      return;
    }
    moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, grp.subscribe_id);
    if (!rs || rs->is_datagram) {
      lite_group_error(conn, stream, MOQ_LITE_STREAM_CANCELLED);
      return;
    }
    if (rs->has_end_group && grp.group_start >= rs->end_group) {
      /* section 8.2 / 8.6.8: GROUP at or past SUBSCRIBE_END closes session */
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "GROUP past SUBSCRIBE_END");
      return;
    }
    if (lite_rx_is_dropped(rs, grp.group_start)) {
      lite_group_shift(stream, st, consumed);
      st->group_ended = true;
      if (!st->detached && stream) {
        ptls_iovec_t rem = transport_stream_ingress_get(stream);
        if (rem.len > 0)
          transport_stream_ingress_shift(stream, rem.len);
      }
      if (stream)
        lite_reset_stream(stream, MOQ_LITE_STREAM_CANCELLED);
      return;
    }
    lite_group_shift(stream, st, consumed);
    st->first_msg_parsed = true;
    transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
                  "group rx sub_id=%llu group_start=%llu frame_start=%llu",
                  (unsigned long long)grp.subscribe_id,
                  (unsigned long long)grp.group_start,
                  (unsigned long long)grp.frame_start);
    st->sub_id = grp.subscribe_id;
    st->group_start = grp.group_start;
    st->frame_start = grp.frame_start;
    st->frame_index = grp.frame_start;
    st->last_timestamp = grp.group_start;
    st->has_frame0 = false;
  }

  moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, st->sub_id);
  if (!rs) {
    lite_group_error(conn, stream, MOQ_LITE_STREAM_CANCELLED);
    return;
  }
  if (!st->detached && !st->in_rx_list) {
    st->next_group_stream = rs->group_streams;
    rs->group_streams = stream;
    st->in_rx_list = true;
  }
  /* hold group frames buffered until TRACK_INFO supplies timescale and
   * compression so timed frames are never decoded as scale-less */
  if (!rs->info_received) {
    size_t bytes = rs->pending_bytes, count = rs->pending_count;
    for (quicly_stream_t *gs = rs->group_streams; gs;) {
      moq_lite_stream_t *gst = lite_stream_state(gs);
      size_t len = transport_stream_ingress_get(gs).len;
      if (++count > MOQ_LITE_MAX_PENDING_GROUPS ||
          len > MOQ_LITE_MAX_PENDING_BYTES - bytes) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "pending GROUP limit");
        return;
      }
      bytes += len;
      gs = gst ? gst->next_group_stream : NULL;
    }
    return;
  }

  for (;;) {
    ptls_iovec_t in = lite_group_input(stream, st);
    if (st->group_ended) {
      if (in.len > 0)
        lite_group_error(conn, stream, MOQ_LITE_STREAM_MALFORMED_TRACK);
      return;
    }
    if (lite_rx_is_dropped(rs, st->group_start)) {
      st->group_ended = true;
      if (!st->detached && stream) {
        if (in.len > 0)
          transport_stream_ingress_shift(stream, in.len);
      }
      if (stream)
        lite_reset_stream(stream, MOQ_LITE_STREAM_CANCELLED);
      return;
    }
    if (st->group_end_seen) {
      if (in.len > 0) {
        lite_reject_group_stream(t, conn, rs, stream, st,
                                 MOQ_LITE_STREAM_MALFORMED_TRACK);
        return;
      }
      if (st->detached ||
          quicly_recvstate_transfer_complete(&stream->recvstate)) {
        st->group_ended = true;
        lite_settle(rs, st->group_start, st->group_end_pos);
      }
      return;
    }
    if (in.len == 0) {
      if (st->detached ||
          quicly_recvstate_transfer_complete(&stream->recvstate)) {
        st->group_ended = true;
        lite_settle(rs, st->group_start, st->group_start + 1);
      }
      return;
    }

    bool is_frame0 = (st->frame_start == 0 && !st->has_frame0);
    bool has_ts = (rs->timescale != 0);
    bool compressed = (rs->compression != MOQ_LITE_COMPRESSION_NONE);
    moq_lite_frame_header_t fhdr = {0};
    moq_lite_result_t r = moq_lite_decode_frame_header(
        in.base, in.len, is_frame0, has_ts, compressed, false, &fhdr);
    if (r == MOQ_LITE_NEED_MORE) {
      if (in.len > 0 && (st->detached || quicly_recvstate_transfer_complete(
                                             &stream->recvstate)))
        lite_reject_group_stream(t, conn, rs, stream, st,
                                 MOQ_LITE_STREAM_MALFORMED_TRACK);
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_reject_group_stream(t, conn, rs, stream, st,
                               MOQ_LITE_STREAM_MALFORMED_TRACK);
      return;
    }
    if (fhdr.is_group_end) {
      if (st->frame_start == 0 && !st->has_frame0) {
        /* section 5.2.3: group from frame 0 must carry frame 0 before end */
        lite_reject_group_stream(t, conn, rs, stream, st,
                                 MOQ_LITE_STREAM_MALFORMED_TRACK);
        return;
      }
      /* section 8.8.3: end delta is relative to the last stream frame's
       * timestamp; wait for FIN and cover at least group_start itself */
      uint64_t end_base = st->last_timestamp;
      if (fhdr.end_delta > UINT64_MAX - end_base) {
        lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                           "group end overflow");
        return;
      }
      uint64_t end_pos = end_base + fhdr.end_delta;
      if (end_pos <= st->group_start)
        end_pos =
            st->group_start < UINT64_MAX ? st->group_start + 1U : UINT64_MAX;
      lite_group_shift(stream, st, fhdr.header_len);
      st->group_end_seen = true;
      st->group_end_pos = end_pos;
      continue;
    }
    if (compressed) {
      lite_reject_group_stream(t, conn, rs, stream, st,
                               MOQ_LITE_STREAM_NOT_SUPPORTED);
      return;
    }
    if (fhdr.payload_len > t->limits.max_reliable_record_bytes) {
      lite_reject_group_stream(t, conn, rs, stream, st,
                               MOQ_LITE_STREAM_FRAME_TOO_LARGE);
      return;
    }
    if (in.len - fhdr.header_len < (size_t)fhdr.payload_len) {
      if ((st->detached ||
           quicly_recvstate_transfer_complete(&stream->recvstate)))
        lite_reject_group_stream(t, conn, rs, stream, st,
                                 MOQ_LITE_STREAM_WRONG_SIZE);
      return;
    }

    uint64_t ts = st->last_timestamp;
    if (fhdr.has_timestamp_delta) {
      if (fhdr.timestamp_delta > MOQ_LITE_MAX_TIMESTAMP ||
          ts > MOQ_LITE_MAX_TIMESTAMP - fhdr.timestamp_delta) {
        lite_reject_group_stream(t, conn, rs, stream, st,
                                 MOQ_LITE_STREAM_TIMESTAMP_MISMATCH);
        return;
      }
      ts += fhdr.timestamp_delta;
    }
    st->last_timestamp = ts;
    uint64_t cur_index = st->frame_index++;
    bool keyframe = (cur_index == 0);
    st->has_frame0 = true;

    const uint8_t *payload = in.base + fhdr.header_len;
    size_t payload_len = (size_t)fhdr.payload_len;
    size_t total = fhdr.header_len + payload_len;
    uint8_t *copy = NULL;
    if (payload_len > 0) {
      copy = malloc(payload_len);
      if (!copy) {
        lite_group_error(conn, stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
        return;
      }
      memcpy(copy, payload, payload_len);
    }
    lite_group_shift(stream, st, total);
    transport_event_t ev = {
        .type = TRANSPORT_EVENT_OBJECT,
        .conn = conn,
        .track_id = rs->track_id,
        .object =
            {
                .track_id = rs->track_id,
                .group_id = st->group_start,
                .object_id = cur_index,
                .moq_timestamp = rs->timescale ? ts : 0,
                .data = copy,
                .size = payload_len,
                .is_keyframe = keyframe,
                .priority = 1,
            },
    };
    transport_emit_event(t, &ev);
    free(copy);
    if (quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      return;
  }
}

static void lite_on_stream_receive(transport_t *t, transport_conn_t *conn,
                                   quicly_stream_t *stream) {
  if (!transport_tls_application_allowed(conn))
    return;
  moq_lite_conn_t *lite = conn->proto_state;
  moq_lite_stream_t *st = lite_stream_state(stream);
  if (!lite || !st)
    return;

  if (!st->type_parsed) {
    ptls_iovec_t in = transport_stream_ingress_get(stream);
    if (in.len == 0)
      return;
    uint64_t stype = 0;
    size_t consumed = 0;
    moq_lite_result_t r =
        moq_lite_decode_varint(in.base, in.len, &stype, &consumed);
    if (r == MOQ_LITE_NEED_MORE) {
      if (quicly_recvstate_transfer_complete(&stream->recvstate))
        lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
      return;
    }
    if (r != MOQ_LITE_OK) {
      lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                         "invalid STREAM_TYPE");
      return;
    }
    transport_stream_ingress_shift(stream, consumed);
    st->type_parsed = true;
    st->stream_type = stype;
    transport_log(t, QLINQ_LOG_DEBUG, "moq-lite", 0, SIZE_MAX,
                  "rx stream id=%llu uni=%d type=0x%llx",
                  (unsigned long long)stream->stream_id, (int)st->is_uni,
                  (unsigned long long)stype);

    if (st->is_uni) {
      if (stype == MOQ_LITE_STREAM_UNI_SETUP) {
        if (lite->setup_received) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "duplicate SETUP stream");
          return;
        }
        lite->setup_received = true;
        transport_stream_set_role(stream, TRANSPORT_STREAM_ROLE_CONTROL);
      } else if (stype == MOQ_LITE_STREAM_UNI_ANNOUNCE) {
        if (lite->peer_announce_stream) {
          lite_close_session(conn, MOQ_LITE_SESSION_PROTOCOL_VIOLATION,
                             "duplicate ANNOUNCE stream");
          return;
        }
        lite->peer_announce_stream = stream;
        transport_stream_set_role(stream, TRANSPORT_STREAM_ROLE_CONTROL);
      } else if (stype == MOQ_LITE_STREAM_UNI_GROUP) {
        transport_stream_set_role(stream, TRANSPORT_STREAM_ROLE_DATA);
      } else {
        /* section 8.3: unknown stream type resets only that stream */
        lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
        return;
      }
    } else {
      if (stype == MOQ_LITE_STREAM_BIDI_SUBSCRIBE ||
          stype == MOQ_LITE_STREAM_BIDI_TRACK ||
          stype == MOQ_LITE_STREAM_BIDI_TRACKS ||
          stype == MOQ_LITE_STREAM_BIDI_DATAGRAMS ||
          stype == MOQ_LITE_STREAM_BIDI_AUTH ||
          stype == MOQ_LITE_STREAM_BIDI_GOAWAY) {
        transport_stream_set_role(stream, TRANSPORT_STREAM_ROLE_CONTROL);
      } else if (stype == MOQ_LITE_STREAM_BIDI_PROBE) {
        /* we advertise Probe = 0 (None) */
        lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
        return;
      } else {
        lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
        return;
      }
    }
  }

  if (st->is_uni) {
    if (st->stream_type == MOQ_LITE_STREAM_UNI_SETUP)
      handle_setup_rx(conn, lite, stream, st);
    else if (st->stream_type == MOQ_LITE_STREAM_UNI_ANNOUNCE)
      handle_announce_rx(t, conn, lite, stream, st);
    else if (st->stream_type == MOQ_LITE_STREAM_UNI_GROUP)
      handle_group_rx(t, conn, lite, stream, st);
    return;
  }

  switch (st->stream_type) {
  case MOQ_LITE_STREAM_BIDI_AUTH:
    handle_auth_rx(t, conn, lite, stream, st);
    break;
  case MOQ_LITE_STREAM_BIDI_GOAWAY:
    handle_goaway_rx(conn, lite, stream, st);
    break;
  case MOQ_LITE_STREAM_BIDI_TRACK:
    handle_track_rx(t, conn, lite, stream, st);
    break;
  case MOQ_LITE_STREAM_BIDI_TRACKS:
    handle_tracks_rx(t, conn, lite, stream, st);
    break;
  case MOQ_LITE_STREAM_BIDI_SUBSCRIBE:
    handle_subscribe_rx(t, conn, lite, stream, st);
    break;
  case MOQ_LITE_STREAM_BIDI_DATAGRAMS:
    handle_datagrams_rx(t, conn, lite, stream, st);
    break;
  default:
    lite_reset_stream(stream, MOQ_LITE_STREAM_NOT_SUPPORTED);
    break;
  }
}

static void lite_on_datagram(transport_t *t, transport_conn_t *conn,
                             ptls_iovec_t payload) {
  if (!transport_tls_application_allowed(conn))
    return;
  moq_lite_conn_t *lite = conn->proto_state;
  if (!lite)
    return;
  /* section 5.3: >1200 B, unknown type, unknown ID, or pre-INFO drop silently
   */
  moq_lite_datagram_t dg = {0};
  if (moq_lite_decode_datagram(payload.base, payload.len, &dg) != MOQ_LITE_OK ||
      dg.type != MOQ_LITE_DGRAM_TYPE_TRACK)
    return;
  moq_lite_rx_sub_t *rs = find_rx_sub_by_id(lite, dg.subscribe_id);
  if (!rs || !rs->is_datagram || !rs->info_received || rs->end_emitted)
    return;
  transport_event_t ev = {
      .type = TRANSPORT_EVENT_OBJECT,
      .conn = conn,
      .track_id = rs->track_id,
      .object =
          {
              .track_id = rs->track_id,
              .group_id = 0,
              .object_id = dg.timestamp,
              .moq_timestamp = rs->timescale ? dg.timestamp : 0,
              .data = dg.payload.data,
              .size = dg.payload.len,
              .is_keyframe = false,
              .priority = 1,
          },
  };
  transport_emit_event(t, &ev);
}

/* outbound protocol hooks */

static bool lite_send_auth(transport_t *t, transport_conn_t *conn,
                           const uint8_t *token, size_t token_len) {
  (void)t;
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (!lite || !transport_tls_application_allowed(conn))
    return false;
  if (token_len > MOQ_LITE_MAX_AUTH_TOKEN_BYTES || (token_len > 0 && !token))
    return false;
  if (!lite->setup_sent && !send_setup_stream(t, conn, lite))
    return false;

  quicly_stream_t *s = NULL;
  if (quicly_open_stream(conn->quic, &s, 0) != 0 || !s)
    return false;
  transport_stream_set_role(s, TRANSPORT_STREAM_ROLE_CONTROL);
  moq_lite_stream_t *st = lite_stream_state(s);
  if (st) {
    st->is_local = true;
    st->type_parsed = true;
    st->stream_type = MOQ_LITE_STREAM_BIDI_AUTH;
  }
  size_t cap = token_len + 16U;
  uint8_t *buf = malloc(cap);
  if (!buf) {
    lite_reset_stream(s, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return false;
  }
  moq_lite_auth_t msg = {.token = {token, token_len}};
  size_t len = 0;
  bool ok =
      moq_lite_encode_auth(buf, cap, &msg, &len) == MOQ_LITE_OK &&
      write_typed_stream_open(s, MOQ_LITE_STREAM_BIDI_AUTH, buf, len, false);
  free(buf);
  if (!ok) {
    lite_reset_stream(s, MOQ_LITE_STREAM_INTERNAL_ERROR);
    return false;
  }
  lite->auth_sent = true;
  lite->auth_stream = s;
  return true;
}

static bool lite_respond_auth(transport_t *t, transport_conn_t *conn,
                              bool success) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (!lite || !lite->auth_stream || !transport_tls_application_allowed(conn))
    return false;
  if (!lite->setup_sent && !send_setup_stream(t, conn, lite))
    return false;

  uint8_t buf[64];
  size_t len = 0;
  if (success) {
    moq_lite_auth_ok_t ok = {
        .publish_count = 1,
        .publish_prefixes = {{(const uint8_t *)"", 0}},
        .subscribe_count = 1,
        .subscribe_prefixes = {{(const uint8_t *)"", 0}},
        .expires_ms = 0,
    };
    if (moq_lite_encode_auth_ok(buf, sizeof(buf), &ok, &len) != MOQ_LITE_OK)
      return false;
    if (!transport_stream_write_retained(lite->auth_stream, false, buf, len,
                                         NULL, 0, NULL, 0))
      return false;
    conn->authenticated = true;
    conn->protocol_ready = true;
    conn->negotiated_limits = t->limits;
    sync_local_watch_prefixes(t, conn, lite);
    return true;
  }

  static const char reason[] = "unauthorized";
  moq_lite_auth_error_t err = {
      .error_code = MOQ_LITE_SESSION_UNAUTHORIZED,
      .reason = {(const uint8_t *)reason, sizeof(reason) - 1U},
  };
  if (moq_lite_encode_auth_error(buf, sizeof(buf), &err, &len) != MOQ_LITE_OK)
    return false;
  (void)transport_stream_write_retained(lite->auth_stream, false, buf, len,
                                        NULL, 0, NULL, 0);
  lite_fin_stream(lite->auth_stream);
  lite->auth_rejected = true;
  lite->auth_reject_deadline_ms = transport_now_ms(t) + 1000;
  return true;
}

static bool lite_subscribe(transport_t *t, transport_conn_t *conn,
                           const moq_track_id_t *track_id) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (t->shutting_down || !lite || !conn->authenticated ||
      !conn->protocol_ready || !transport_tls_application_allowed(conn))
    return false;
  qlinq_delivery_t delivery = transport_track_delivery(track_id->flags);
  if (delivery != QLINQ_DELIVERY_RELIABLE &&
      delivery != QLINQ_DELIVERY_DATAGRAM)
    return false;
  if (find_rx_sub_by_track(lite, track_id) != NULL)
    return true;
  if (lite->rx_sub_count >= t->limits.max_subscriptions_per_peer)
    return false;

  moq_lite_bytes_t bcast = {0}, track = {0};
  if (!moq_lite_split_stream_name(track_id->name, &bcast, &track))
    return false;

  uint64_t sub_id = lite->next_local_sub_id++;
  moq_lite_rx_sub_t *rs = calloc(1, sizeof(*rs));
  if (!rs)
    return false;
  rs->sub_id = sub_id;
  rs->track_id = *track_id;
  rs->is_datagram = (delivery == QLINQ_DELIVERY_DATAGRAM);

  quicly_stream_t *ctrl = NULL;
  if (quicly_open_stream(conn->quic, &ctrl, 0) != 0 || !ctrl) {
    free(rs);
    return false;
  }
  transport_stream_set_role(ctrl, TRANSPORT_STREAM_ROLE_CONTROL);
  moq_lite_stream_t *cst = lite_stream_state(ctrl);
  if (cst) {
    cst->is_local = true;
    cst->type_parsed = true;
    cst->sub_id = sub_id;
    cst->stream_type = rs->is_datagram ? MOQ_LITE_STREAM_BIDI_DATAGRAMS
                                       : MOQ_LITE_STREAM_BIDI_SUBSCRIBE;
  }

  uint8_t buf[512];
  size_t len = 0;
  bool sent = false;
  moq_lite_target_t target = {
      .broadcast_path = bcast, .identity = {NULL, 0}, .minted = 0};
  if (rs->is_datagram) {
    moq_lite_datagrams_req_t req = {
        .subscribe_id = sub_id,
        .target = target,
        .track_name = track,
        .subscriber_priority = 128,
    };
    if (moq_lite_encode_datagrams_req(buf, sizeof(buf), &req, &len) ==
        MOQ_LITE_OK)
      sent = write_typed_stream_open(ctrl, MOQ_LITE_STREAM_BIDI_DATAGRAMS, buf,
                                     len, false);
  } else {
    moq_lite_subscribe_t req = {
        .subscribe_id = sub_id,
        .target = target,
        .track_name = track,
        .range_count = 1,
        .ranges = {{.subscriber_priority = 128,
                    .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                    .start = {.type = MOQ_LITE_ANCHOR_NONE},
                    .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
        .meta = 0,
    };
    if (moq_lite_encode_subscribe(buf, sizeof(buf), &req, &len) == MOQ_LITE_OK)
      sent = write_typed_stream_open(ctrl, MOQ_LITE_STREAM_BIDI_SUBSCRIBE, buf,
                                     len, false);
  }
  if (!sent) {
    lite_reset_stream(ctrl, MOQ_LITE_STREAM_INTERNAL_ERROR);
    free(rs);
    return false;
  }

  /* open concurrent TRACK stream for group tracks per section 5.1.2 */
  if (!rs->is_datagram) {
    quicly_stream_t *ts = NULL;
    if (quicly_open_stream(conn->quic, &ts, 0) == 0 && ts) {
      transport_stream_set_role(ts, TRANSPORT_STREAM_ROLE_CONTROL);
      moq_lite_stream_t *tst = lite_stream_state(ts);
      if (tst) {
        tst->is_local = true;
        tst->type_parsed = true;
        tst->sub_id = sub_id;
        tst->stream_type = MOQ_LITE_STREAM_BIDI_TRACK;
      }
      moq_lite_track_req_t treq = {.target = target, .track_name = track};
      size_t tlen = 0;
      if (moq_lite_encode_track_req(buf, sizeof(buf), &treq, &tlen) ==
              MOQ_LITE_OK &&
          write_typed_stream_open(ts, MOQ_LITE_STREAM_BIDI_TRACK, buf, tlen,
                                  false)) {
        rs->track_stream = ts;
      } else {
        lite_reset_stream(ts, MOQ_LITE_STREAM_INTERNAL_ERROR);
      }
    }
  }

  if (!rs->is_datagram && !rs->track_stream) {
    lite_reset_stream(ctrl, MOQ_LITE_STREAM_CANCELLED);
    free(rs);
    return false;
  }
  quicly_ranges_init(&rs->settled);
  quicly_ranges_init(&rs->dropped);
  rs->ctrl_stream = ctrl;
  rs->next = lite->rx_subs;
  lite->rx_subs = rs;
  lite->rx_sub_count++;
  return true;
}

static bool lite_unsubscribe(transport_t *t, transport_conn_t *conn,
                             const moq_track_id_t *track_id) {
  (void)t;
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (!lite)
    return false;
  moq_lite_rx_sub_t *rs = find_rx_sub_by_track(lite, track_id);
  if (!rs)
    return false;
  lite_cancel_rx_sub(lite, rs);
  return true;
}

static bool close_active_group(moq_lite_pub_sub_t *ps, uint64_t end) {
  if (!ps->has_active_group || !ps->group_stream) {
    ps->has_active_group = false;
    ps->group_stream = NULL;
    return true;
  }
  uint8_t ebuf[24];
  size_t elen = 0;
  if (end < ps->active_last_timestamp ||
      moq_lite_encode_group_end(ebuf, sizeof(ebuf),
                                end - ps->active_last_timestamp,
                                &elen) != MOQ_LITE_OK)
    return false;
  if (!transport_stream_write_retained(ps->group_stream, true, ebuf, elen, NULL,
                                       0, NULL, 0))
    return false;
  lite_fin_stream(ps->group_stream);
  ps->group_stream = NULL;
  ps->has_active_group = false;
  return true;
}

static void lite_apply_stream_policy(transport_t *t, quicly_stream_t *stream,
                                     const moq_object_t *obj) {
  if (!stream || !stream->data || !obj)
    return;
  transport_stream_ctx_t *ctx = stream->data;
  if ((ctx->route_policy_set &&
       !qlinq_route_policy_equal(&ctx->route_policy, &obj->route_policy)) ||
      ctx->work_id == 0)
    ctx->work_id = transport_next_work_id(t);
  ctx->track_id = obj->track_id;
  ctx->priority = obj->priority;
  ctx->route_policy = obj->route_policy;
  ctx->route_policy_set = true;
}

static size_t lite_find_or_create_track_pos(transport_t *t, const char *name) {
  size_t empty = TRANSPORT_HARD_MAX_SUBSCRIPTIONS;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    if (t->lite_track_pos[i].active) {
      if (strcmp(t->lite_track_pos[i].name, name) == 0)
        return i;
    } else if (empty == TRANSPORT_HARD_MAX_SUBSCRIPTIONS) {
      empty = i;
    }
  }
  if (empty < TRANSPORT_HARD_MAX_SUBSCRIPTIONS) {
    snprintf(t->lite_track_pos[empty].name,
             sizeof(t->lite_track_pos[empty].name), "%s", name);
  }
  return empty;
}

static qlinq_send_result_t lite_publish(transport_t *t, const moq_object_t *obj,
                                        bool independent) {
  bool timed = obj->track_id.moq_timescale != 0;
  if (t->shutting_down || obj->target_peer_id != 0 ||
      obj->deadline_mode == QLINQ_DEADLINE_FINITE ||
      (timed && obj->moq_timestamp > MOQ_LITE_MAX_TIMESTAMP))
    return QLINQ_SEND_INVALID;
  qlinq_delivery_t delivery = transport_track_delivery(obj->track_id.flags);
  if (delivery != QLINQ_DELIVERY_RELIABLE &&
      delivery != QLINQ_DELIVERY_DATAGRAM)
    return QLINQ_SEND_INVALID;
  /* Low-level transport publishers can send without qlinq_publish(). */
  if (t->lite_pending_track_info &&
      !lite_published_track(t, obj->track_id.name,
                            delivery == QLINQ_DELIVERY_DATAGRAM))
    lite_resolve_pending_info(t, &obj->track_id);
  if (delivery == QLINQ_DELIVERY_RELIABLE) {
    if (obj->size > t->limits.max_reliable_record_bytes ||
        obj->group_id == MOQ_LITE_RESERVED_GROUP_START)
      return QLINQ_SEND_INVALID;
  } else {
    /* hard 1,200-byte Track Datagram body ceiling (min 3-byte header) */
    if ((t->has_scheduler_ops && t->scheduler_ops.plan_datagram) ||
        obj->size > MOQ_LITE_MAX_DATAGRAM_BYTES - 3U)
      return QLINQ_SEND_INVALID;
  }

  bool is_dgram = (delivery == QLINQ_DELIVERY_DATAGRAM);
  size_t conn_count = transport_connection_count(t);
  size_t eligible = 0, sent = 0, blocked = 0, invalid = 0;

  if (is_dgram) {
    for (size_t c = 0; c < conn_count; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (!conn || !conn->quic || !conn->authenticated ||
          !conn->protocol_ready ||
          quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
        continue;
      moq_lite_conn_t *lite = conn->proto_state;
      if (!lite)
        continue;
      for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
        if (!ps->is_datagram || ps->ended ||
            strcmp(ps->track_id.name, obj->track_id.name) != 0)
          continue;
        eligible++;

        uint8_t dgram_buf[MOQ_LITE_MAX_DATAGRAM_BYTES];
        moq_lite_datagram_t dg = {
            .type = MOQ_LITE_DGRAM_TYPE_TRACK,
            .subscribe_id = ps->sub_id,
            .timestamp = timed ? obj->moq_timestamp : obj->object_id,
            .payload = {obj->data, obj->size},
        };
        size_t dgram_len = 0;
        moq_lite_result_t r = moq_lite_encode_datagram(
            dgram_buf, sizeof(dgram_buf), MOQ_LITE_MAX_DATAGRAM_BYTES, &dg,
            &dgram_len);
        if (r != MOQ_LITE_OK) {
          invalid++;
          continue;
        }

        bool any_allowed_path = false;
        size_t max_allowed_mtu = 0;
        size_t best_path = SIZE_MAX;
        size_t best_limit = 0;
        size_t best_queued = SIZE_MAX;
        for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
          if (!lite_path_allowed(t, conn, path, &obj->route_policy))
            continue;
          any_allowed_path = true;
          size_t mtu = quicly_get_datagram_frame_mtu(conn->quic, path);
          if (mtu > MOQ_LITE_MAX_DATAGRAM_BYTES)
            mtu = MOQ_LITE_MAX_DATAGRAM_BYTES;
          if (mtu > max_allowed_mtu)
            max_allowed_mtu = mtu;
          size_t limit = transport_datagram_payload_limit_for_class(
              conn, path, TRANSPORT_DGRAM_STANDARD, NULL);
          if (limit > MOQ_LITE_MAX_DATAGRAM_BYTES)
            limit = MOQ_LITE_MAX_DATAGRAM_BYTES;
          if (limit < dgram_len)
            continue;
          size_t queued = quicly_get_num_datagram_frames_path(conn->quic, path);
          if (queued < best_queued) {
            best_path = path;
            best_limit = limit;
            best_queued = queued;
          }
        }
        if (!any_allowed_path) {
          blocked++;
          continue;
        }
        if (max_allowed_mtu > 0 && dgram_len > max_allowed_mtu) {
          invalid++;
          continue;
        }
        if (best_path == SIZE_MAX) {
          blocked++;
          continue;
        }
        transport_deadline_meta_t meta = {
            .importance_class = TRANSPORT_DGRAM_STANDARD,
            .evictable = true,
        };
        if (transport_queue_datagram_on_quic_path_deadline(
                conn, best_path, best_limit,
                ptls_iovec_init(dgram_buf, dgram_len),
                transport_next_work_id(t), QLINQ_SCHEDULER_REASON_INITIAL,
                &obj->route_policy, meta)) {
          lite->path_dgram_queued_total[best_path]++;
          ps->dgram_fin_seq[best_path] =
              lite->path_dgram_queued_total[best_path];
          sent++;
        } else {
          blocked++;
        }
      }
    }
    if (eligible == 0)
      return QLINQ_SEND_NO_SUBSCRIBERS;
    if (invalid > 0 && sent == 0 && blocked == 0)
      return QLINQ_SEND_INVALID;
    if (sent == eligible)
      return QLINQ_SEND_SENT;
    if (sent > 0)
      return QLINQ_SEND_PARTIAL;
    return blocked > 0 ? QLINQ_SEND_WOULD_BLOCK : QLINQ_SEND_FAILED;
  }

  /* reliable Group Track publication with publication-level frame indices,
   * range/meta filtering, route-policy checks, and two-pass all-recipient
   * preflight when !independent */
  size_t pos_idx = lite_find_or_create_track_pos(t, obj->track_id.name);
  bool have_pos = (pos_idx < TRANSPORT_HARD_MAX_SUBSCRIPTIONS);
  if (have_pos && t->lite_track_pos[pos_idx].active &&
      obj->group_id < t->lite_track_pos[pos_idx].group_id)
    return QLINQ_SEND_INVALID;
  uint64_t pub_frame_index =
      (have_pos && t->lite_track_pos[pos_idx].active &&
       t->lite_track_pos[pos_idx].group_id == obj->group_id)
          ? t->lite_track_pos[pos_idx].next_frame_index
          : 0U;

  uint64_t timestamp = timed ? obj->moq_timestamp : obj->group_id;
  if (timed) {
    bool previous = have_pos && t->lite_track_pos[pos_idx].active;
    if (!have_pos || timestamp < obj->group_id ||
        (pub_frame_index == 0 && timestamp != obj->group_id) ||
        (previous &&
         (pub_frame_index == 0
              ? timestamp <= t->lite_track_pos[pos_idx].last_timestamp
              : timestamp < t->lite_track_pos[pos_idx].last_timestamp)))
      return QLINQ_SEND_INVALID;
  }

  typedef struct {
    transport_conn_t *conn;
    moq_lite_pub_sub_t *ps;
    bool open_new;
    uint64_t close_end;
    uint8_t fhdr[32];
    size_t fhdr_len;
    uint8_t ghdr[48];
    size_t ghdr_len;
    uint8_t skip[32];
    size_t skip_len;
  } lite_rel_target_t;

  lite_rel_target_t targets[TRANSPORT_HARD_MAX_CONNECTIONS * 4U];
  size_t target_cap = sizeof(targets) / sizeof(targets[0]);
  size_t target_count = 0;
  bool has_subscription = false;
  size_t reserved_bytes = 0;
  size_t reserved_vectors = 0;

  /* pass 1: preflight every matching subscriber before committing any write */
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic || !conn->authenticated || !conn->protocol_ready ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    moq_lite_conn_t *lite = conn->proto_state;
    if (!lite)
      continue;
    for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
      if (ps->is_datagram || ps->ended ||
          strcmp(ps->track_id.name, obj->track_id.name) != 0)
        continue;
      has_subscription = true;
      if (!lite_sub_matches_position(ps, obj->group_id, pub_frame_index)) {
        lite_maybe_complete_bounded_sub(t, ps, obj->group_id, pub_frame_index);
        continue;
      }
      if (ps->abandoned_group_valid && ps->abandoned_group == obj->group_id)
        continue;
      /* section 5.2.3: never open a second Group Stream for a group already
       * opened on this subscription, even for a disjoint slice range */
      if ((!ps->has_active_group || !ps->group_stream ||
           ps->active_group_start != obj->group_id) &&
          ps->has_opened_group && obj->group_id == ps->max_opened_group)
        continue;
      if (ps->has_active_group && ps->active_group_start == obj->group_id &&
          ps->frames_in_group != pub_frame_index) {
        /* section 5.2.3: never open a second Group Stream for the same Group
         * Start; abort this incomplete group and resume on the next group */
        lite_abandon_active_group(ps, true);
        continue;
      }
      /* a whole-group late join or missed frame 0 cannot provide the missing
       * prefix. explicit position ranges may start a slice at their requested
       * frame. */
      bool is_slice = false;
      if ((!ps->has_active_group || ps->active_group_start != obj->group_id) &&
          pub_frame_index != 0) {
        for (size_t r = 0; r < MOQ_LITE_MAX_DECODE_RANGES; r++)
          if (ps->ranges[r].active &&
              ps->ranges[r].start.type == MOQ_LITE_ANCHOR_POSITION &&
              ps->ranges[r].start.timestamp == obj->group_id &&
              ps->ranges[r].start.frame == pub_frame_index)
            is_slice = true;
        if (!is_slice) {
          if (!ps->abandoned_group_valid ||
              obj->group_id < ps->abandoned_group) {
            ps->abandoned_group_valid = true;
            ps->abandoned_group = obj->group_id;
          }
          continue;
        }
      }
      eligible++;

      if (!lite_conn_has_allowed_path(t, conn, &obj->route_policy)) {
        blocked++;
        if (!independent)
          return QLINQ_SEND_WOULD_BLOCK;
        continue;
      }

      size_t payload_bytes = ps->meta ? 0U : obj->size;
      bool open_new = !ps->has_active_group || !ps->group_stream ||
                      ps->active_group_start != obj->group_id ||
                      !quicly_sendstate_is_open(&ps->group_stream->sendstate);
      /* A positioned slice begins its own delta chain at Group Start. */
      uint64_t base = open_new ? obj->group_id : ps->active_last_timestamp;
      uint8_t fhdr[32];
      size_t fhdr_len = 0;
      if (moq_lite_encode_frame_header(
              fhdr, sizeof(fhdr), obj->size, timed && pub_frame_index != 0,
              timestamp - base, false, 0, &fhdr_len) != MOQ_LITE_OK)
        return QLINQ_SEND_INVALID;
      uint64_t close_end = 0;
      uint64_t gap_start = ps->next_group_start;
      uint8_t ghdr[48];
      size_t ghdr_len = 0;
      if (open_new) {
        if ((ps->has_active_group && obj->group_id < ps->active_group_start) ||
            (ps->has_opened_group && obj->group_id <= ps->max_opened_group) ||
            (!ps->has_active_group && !is_slice && ps->next_group_start != 0 &&
             obj->group_id < ps->next_group_start)) {
          invalid++;
          if (!independent)
            return QLINQ_SEND_INVALID;
          continue;
        }
        size_t tlen = 0, glen = 0;
        moq_lite_group_t grp = {.subscribe_id = ps->sub_id,
                                .group_start = obj->group_id,
                                .frame_start = pub_frame_index};
        if (moq_lite_encode_varint(ghdr, sizeof(ghdr),
                                   MOQ_LITE_STREAM_UNI_GROUP,
                                   &tlen) != MOQ_LITE_OK ||
            moq_lite_encode_group(ghdr + tlen, sizeof(ghdr) - tlen, &grp,
                                  &glen) != MOQ_LITE_OK) {
          invalid++;
          if (!independent)
            return QLINQ_SEND_INVALID;
          continue;
        }
        ghdr_len = tlen + glen;
        size_t trial_bytes = reserved_bytes, trial_vectors = reserved_vectors;
        bool fits = true;
        if (ps->has_active_group && ps->group_stream &&
            ps->active_group_start != obj->group_id) {
          close_end = obj->group_id;
          if (ps->abandoned_group_valid &&
              ps->abandoned_group > ps->active_group_start &&
              ps->abandoned_group < close_end)
            close_end = ps->abandoned_group;
          else if (have_pos && t->lite_track_pos[pos_idx].active &&
                   t->lite_track_pos[pos_idx].group_id >
                       ps->active_group_start &&
                   t->lite_track_pos[pos_idx].group_id < close_end)
            close_end = t->lite_track_pos[pos_idx].group_id;
          uint64_t close_delta = close_end - ps->active_last_timestamp;
          gap_start = close_end;
          uint8_t end[24];
          size_t end_len = 0;
          fits = moq_lite_encode_group_end(end, sizeof(end), close_delta,
                                           &end_len) == MOQ_LITE_OK &&
                 transport_stream_can_accept_batch(
                     ps->group_stream, end_len, &trial_bytes, &trial_vectors);
        } else {
          uint64_t sub_floor = lite_sub_min_range_start(ps);
          if (gap_start < sub_floor)
            gap_start = sub_floor;
        }
        fits = fits && transport_stream_can_accept_new_batch(
                           conn->quic, ghdr_len + fhdr_len + payload_bytes,
                           &trial_bytes, &trial_vectors);
        if (!fits) {
          blocked++;
          if (!independent)
            return QLINQ_SEND_WOULD_BLOCK;
          continue;
        }
        reserved_bytes = trial_bytes;
        reserved_vectors = trial_vectors;
      } else {
        transport_stream_ctx_t *sctx = ps->group_stream->data;
        if (sctx && sctx->route_policy_set &&
            !qlinq_route_policy_equal(&sctx->route_policy,
                                      &obj->route_policy) &&
            (sctx->retained_frame_bytes || sctx->streambuf.egress.vecs.size)) {
          blocked++;
          if (!independent)
            return QLINQ_SEND_WOULD_BLOCK;
          continue;
        }
        size_t total_frame = fhdr_len + payload_bytes;
        if (!transport_stream_can_accept_batch(ps->group_stream, total_frame,
                                               &reserved_bytes,
                                               &reserved_vectors)) {
          blocked++;
          if (!independent)
            return QLINQ_SEND_WOULD_BLOCK;
          continue;
        }
      }

      uint8_t skip[32];
      size_t skip_len = 0;
      if (open_new && ps->ctrl_stream && obj->group_id > gap_start) {
        bool had_published =
            (ps->abandoned_group_valid && ps->abandoned_group >= gap_start &&
             ps->abandoned_group < obj->group_id) ||
            (have_pos && t->lite_track_pos[pos_idx].active &&
             t->lite_track_pos[pos_idx].group_id >= gap_start &&
             t->lite_track_pos[pos_idx].group_id < obj->group_id);
        uint64_t span_type =
            had_published ? MOQ_LITE_SUBSCRIBE_DROP : MOQ_LITE_SUBSCRIBE_SKIP;
        moq_lite_subscribe_span_t span = {.group_start = gap_start,
                                          .group_end = obj->group_id};
        if (moq_lite_encode_subscribe_span(skip, sizeof(skip), span_type, &span,
                                           &skip_len) != MOQ_LITE_OK ||
            !transport_stream_can_accept_batch(ps->ctrl_stream, skip_len,
                                               &reserved_bytes,
                                               &reserved_vectors)) {
          blocked++;
          if (!independent)
            return QLINQ_SEND_WOULD_BLOCK;
          continue;
        }
      }
      if (target_count < target_cap) {
        targets[target_count].skip_len = skip_len;
        memcpy(targets[target_count].skip, skip, skip_len);
        targets[target_count].conn = conn;
        targets[target_count].ps = ps;
        targets[target_count].open_new = open_new;
        targets[target_count].close_end = close_end;
        targets[target_count].fhdr_len = fhdr_len;
        memcpy(targets[target_count].fhdr, fhdr, fhdr_len);
        targets[target_count].ghdr_len = ghdr_len;
        if (ghdr_len > 0)
          memcpy(targets[target_count].ghdr, ghdr, ghdr_len);
        target_count++;
      } else {
        blocked++;
        if (!independent)
          return QLINQ_SEND_WOULD_BLOCK;
      }
    }
  }

  if (eligible == 0) {
    /* Advance through filtered positions, but leave a send with no
     * subscriptions retryable when the first subscriber arrives. */
    if (have_pos && has_subscription) {
      t->lite_track_pos[pos_idx].active = true;
      t->lite_track_pos[pos_idx].group_id = obj->group_id;
      t->lite_track_pos[pos_idx].next_frame_index = pub_frame_index + 1U;
      t->lite_track_pos[pos_idx].last_timestamp = timestamp;
    }
    return QLINQ_SEND_NO_SUBSCRIBERS;
  }

  /* pass 2: commit writes to all admitted subscribers */
  for (size_t i = 0; i < target_count; i++) {
    transport_conn_t *conn = targets[i].conn;
    moq_lite_pub_sub_t *ps = targets[i].ps;
    const uint8_t *pay_ptr = ps->meta ? NULL : obj->data;
    size_t pay_len = ps->meta ? 0U : obj->size;
    const uint8_t *fhdr = targets[i].fhdr;
    size_t fhdr_len = targets[i].fhdr_len;
    if (targets[i].open_new) {
      if (ps->has_active_group && ps->group_stream) {
        if (ps->active_group_start == obj->group_id) {
          lite_fin_stream(ps->group_stream);
          ps->group_stream = NULL;
          ps->has_active_group = false;
        } else if (!close_active_group(ps, targets[i].close_end)) {
          blocked++;
          continue;
        }
      }
      if (targets[i].skip_len) {
        if (!ps->ctrl_stream || !transport_stream_write_retained(
                                    ps->ctrl_stream, false, targets[i].skip,
                                    targets[i].skip_len, NULL, 0, NULL, 0)) {
          blocked++;
          continue;
        }
        if (obj->group_id > ps->next_group_start)
          ps->next_group_start = obj->group_id;
      }
      quicly_stream_t *gs = NULL;
      if (quicly_open_stream(conn->quic, &gs, 1) != 0 || !gs) {
        blocked++;
        continue;
      }
      transport_stream_set_role(gs, TRANSPORT_STREAM_ROLE_DATA);
      moq_lite_stream_t *gst = lite_stream_state(gs);
      if (gst) {
        gst->is_local = true;
        gst->type_parsed = true;
        gst->stream_type = MOQ_LITE_STREAM_UNI_GROUP;
        moq_lite_conn_t *lite = conn->proto_state;
        ++lite->outgoing_groups;
        gst->sub_id = ps->sub_id;
      }
      lite_apply_stream_policy(t, gs, obj);
      if (!transport_stream_write_retained(gs, true, targets[i].ghdr,
                                           targets[i].ghdr_len, fhdr, fhdr_len,
                                           pay_ptr, pay_len)) {
        lite_reset_stream(gs, MOQ_LITE_STREAM_CANCELLED);
        blocked++;
        continue;
      }
      ps->group_stream = gs;
      ps->has_active_group = true;
      ps->has_opened_group = true;
      if (obj->group_id > ps->max_opened_group)
        ps->max_opened_group = obj->group_id;
      ps->abandoned_group_valid = false;
      ps->active_group_start = obj->group_id;
      if (obj->group_id + 1U > ps->next_group_start)
        ps->next_group_start = obj->group_id + 1U;
      ps->frames_in_group = pub_frame_index + 1U;
      sent++;
    } else {
      lite_apply_stream_policy(t, ps->group_stream, obj);
      if (!transport_stream_write_retained(ps->group_stream, true, fhdr,
                                           fhdr_len, pay_ptr, pay_len, NULL,
                                           0)) {
        blocked++;
        continue;
      }
      ps->frames_in_group++;
      sent++;
    }
    ps->active_last_timestamp = timestamp;
  }

  if (sent > 0 && have_pos) {
    /* if an independent send advanced the group while another subscriber
     * missed this frame, abort or mark that group abandoned so we never emit
     * a partial group or duplicate Group Stream and always emit DROP */
    if (independent && blocked > 0) {
      for (size_t c = 0; c < conn_count; c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
        if (!lite)
          continue;
        for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
          if (ps->is_datagram || ps->ended ||
              strcmp(ps->track_id.name, obj->track_id.name) != 0)
            continue;
          if (ps->has_active_group && ps->active_group_start == obj->group_id &&
              ps->frames_in_group == pub_frame_index) {
            lite_abandon_active_group(ps, true);
          } else if ((!ps->has_active_group ||
                      ps->active_group_start != obj->group_id) &&
                     pub_frame_index == 0 &&
                     lite_sub_matches_position(ps, obj->group_id,
                                               pub_frame_index)) {
            if (!ps->abandoned_group_valid ||
                obj->group_id < ps->abandoned_group) {
              ps->abandoned_group_valid = true;
              ps->abandoned_group = obj->group_id;
            }
          }
        }
      }
    }
    t->lite_track_pos[pos_idx].active = true;
    t->lite_track_pos[pos_idx].group_id = obj->group_id;
    t->lite_track_pos[pos_idx].next_frame_index = pub_frame_index + 1U;
    t->lite_track_pos[pos_idx].last_timestamp = timestamp;
  }

  if (invalid > 0 && sent == 0 && blocked == 0)
    return QLINQ_SEND_INVALID;
  if (sent == eligible)
    return QLINQ_SEND_SENT;
  if (sent > 0)
    return QLINQ_SEND_PARTIAL;
  return blocked > 0 ? QLINQ_SEND_WOULD_BLOCK : QLINQ_SEND_FAILED;
}

static bool lite_finish_subscription(transport_t *t, transport_conn_t *conn,
                                     moq_lite_pub_sub_t *ps) {
  if (ps->ended)
    return true;
  if (ps->is_datagram) {
    moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
    if (ps->ctrl_stream) {
      if (lite_sub_has_pending_datagrams(conn, lite, ps))
        ps->fin_pending = true;
      else
        lite_fin_stream(ps->ctrl_stream);
    }
    ps->ended = true;
  } else {
    size_t pos = lite_find_or_create_track_pos(t, ps->track_id.name);
    bool has_pos = (pos < TRANSPORT_HARD_MAX_SUBSCRIPTIONS &&
                    t->lite_track_pos[pos].active);
    uint64_t published_end = ps->next_group_start;
    if (has_pos && t->lite_track_pos[pos].last_timestamp + 1U > published_end)
      published_end = t->lite_track_pos[pos].last_timestamp + 1U;
    if (ps->has_active_group && ps->active_last_timestamp + 1U > published_end)
      published_end = ps->active_last_timestamp + 1U;

    if (ps->has_active_group) {
      uint64_t close_end = published_end;
      if (ps->abandoned_group_valid &&
          ps->abandoned_group > ps->active_group_start &&
          ps->abandoned_group < close_end)
        close_end = ps->abandoned_group;
      else if (has_pos &&
               t->lite_track_pos[pos].group_id > ps->active_group_start &&
               t->lite_track_pos[pos].group_id < close_end)
        close_end = t->lite_track_pos[pos].group_id;
      if (!close_active_group(ps, close_end))
        return false;
      if (close_end > ps->next_group_start)
        ps->next_group_start = close_end;
    }

    uint64_t gap_start = ps->next_group_start;
    uint64_t sub_floor = lite_sub_min_range_start(ps);
    if (gap_start < sub_floor)
      gap_start = sub_floor;
    if (ps->ctrl_stream && published_end > gap_start) {
      moq_lite_subscribe_span_t span = {.group_start = gap_start,
                                        .group_end = published_end};
      uint8_t buf[32];
      size_t len = 0;
      bool had_published =
          (ps->abandoned_group_valid && ps->abandoned_group >= gap_start &&
           ps->abandoned_group < published_end) ||
          (has_pos && t->lite_track_pos[pos].group_id >= gap_start);
      uint64_t span_type =
          had_published ? MOQ_LITE_SUBSCRIBE_DROP : MOQ_LITE_SUBSCRIBE_SKIP;
      if (moq_lite_encode_subscribe_span(buf, sizeof(buf), span_type, &span,
                                         &len) != MOQ_LITE_OK ||
          !transport_stream_write_retained(ps->ctrl_stream, false, buf, len,
                                           NULL, 0, NULL, 0)) {
        return false;
      }
      ps->next_group_start = published_end;
    }
    ps->next_group_start = published_end;
    if (ps->ctrl_stream) {
      moq_lite_subscribe_end_t end = {.group_end = published_end};
      uint8_t ebuf[24];
      size_t elen = 0;
      if (moq_lite_encode_subscribe_end(ebuf, sizeof(ebuf), &end, &elen) !=
              MOQ_LITE_OK ||
          !transport_stream_write_retained(ps->ctrl_stream, false, ebuf, elen,
                                           NULL, 0, NULL, 0)) {
        return false;
      }
      if (ps->peer_fin)
        lite_fin_stream(ps->ctrl_stream);
    }
    ps->ended = true;
  }
  return true;
}

static void lite_notify_track_finished(transport_t *t,
                                       const moq_track_id_t *track_id);

static bool lite_finish_track(transport_t *t, const moq_track_id_t *track_id) {
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  bool all_ok = true;
  for (size_t c = 0; c < transport_connection_count(t); c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    moq_lite_conn_t *lite = conn->proto_state;
    if (!lite)
      continue;
    for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
      if (ps->is_datagram != is_dgram || ps->ended ||
          strcmp(ps->track_id.name, track_id->name) != 0)
        continue;
      if (!lite_finish_subscription(t, conn, ps))
        all_ok = false;
    }
  }
  if (all_ok)
    lite_notify_track_finished(t, track_id);
  return all_ok;
}

static bool lite_is_track_ready(transport_t *t,
                                const moq_track_id_t *track_id) {
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  if (t->shutting_down ||
      (is_dgram && t->has_scheduler_ops && t->scheduler_ops.plan_datagram))
    return false;
  transport_track_profile_t profile = transport_get_track_profile(t, track_id);
  size_t count = transport_connection_count(t);
  if (count == 0)
    return true;
  for (size_t c = 0; c < count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    if (!t->is_server && (!conn->authenticated || !conn->protocol_ready))
      return false;
    moq_lite_conn_t *lite = conn->proto_state;
    if (!lite)
      continue;
    for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
      if (ps->is_datagram != is_dgram || ps->ended ||
          strcmp(ps->track_id.name, track_id->name) != 0)
        continue;
      if (is_dgram) {
        if (transport_conn_control_pending(conn))
          return false;
        bool has_room = false;
        for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
          if (lite_path_allowed(t, conn, path, &profile.route_policy) &&
              transport_datagram_payload_limit_for_class(
                  conn, path, TRANSPORT_DGRAM_STANDARD, NULL) > 0) {
            has_room = true;
            break;
          }
        }
        if (!has_room)
          return false;
      } else {
        if (!lite_conn_has_allowed_path(t, conn, &profile.route_policy))
          return false;
        if (ps->group_stream &&
            !transport_stream_can_accept(ps->group_stream, 64U, true))
          return false;
      }
    }
  }
  return true;
}

static bool lite_is_track_settled(const transport_t *t,
                                  const transport_conn_t *conn,
                                  const moq_track_id_t *track_id,
                                  uint64_t group_id, uint64_t object_id) {
  (void)t;
  (void)object_id;
  const moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (!lite || !track_id)
    return true;
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  for (const moq_lite_rx_sub_t *rs = lite->rx_subs; rs; rs = rs->next) {
    if (rs->is_datagram != is_dgram ||
        strcmp(rs->track_id.name, track_id->name) != 0)
      continue;
    return lite_rx_settled_through(rs, group_id);
  }
  return true;
}

static size_t lite_count_track_subscribers(transport_t *t,
                                           transport_conn_t *conn,
                                           const moq_track_id_t *track_id) {
  (void)t;
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (!lite || !track_id)
    return 0;
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  size_t count = 0;
  for (const moq_lite_pub_sub_t *ps = lite->pub_subs; ps; ps = ps->next) {
    if (ps->is_datagram == is_dgram && !ps->ended &&
        strcmp(ps->track_id.name, track_id->name) == 0)
      count++;
  }
  return count;
}

static void lite_update_track_listing(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      bool active, bool finished) {
  if (!t || !track_id)
    return;
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  size_t found = TRANSPORT_HARD_MAX_SUBSCRIPTIONS;
  for (size_t i = 0; i < t->pub_track_count; i++) {
    bool entry_dgram = transport_track_delivery(t->pub_tracks[i].flags) ==
                       QLINQ_DELIVERY_DATAGRAM;
    if (entry_dgram == is_dgram &&
        strcmp(t->pub_tracks[i].name, track_id->name) == 0) {
      found = i;
      break;
    }
  }
  if (active == (found < t->pub_track_count))
    return; /* duplicate publish/remove, including remove after finish */
  if (active && t->pub_track_count == TRANSPORT_HARD_MAX_SUBSCRIPTIONS)
    return;
  if (active) {
    if (found == TRANSPORT_HARD_MAX_SUBSCRIPTIONS &&
        t->pub_track_count < TRANSPORT_HARD_MAX_SUBSCRIPTIONS)
      t->pub_tracks[t->pub_track_count++] = *track_id;
    lite_resolve_pending_info(t, track_id);
  } else if (found < t->pub_track_count) {
    if (!finished) {
      /* finish any active subscriptions before clearing track position so a
       * publisher-only close never leaves stale group/frame counters */
      size_t conn_count = transport_connection_count(t);
      for (size_t c = 0; c < conn_count; c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
        if (!conn || !lite)
          continue;
        for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps;) {
          moq_lite_pub_sub_t *next = ps->next;
          if (ps->is_datagram == is_dgram && !ps->ended &&
              strcmp(ps->track_id.name, track_id->name) == 0) {
            if (!lite_finish_subscription(t, conn, ps)) {
              if (ps->ctrl_stream)
                lite_reset_stream(ps->ctrl_stream, MOQ_LITE_STREAM_CANCELLED);
              ps->ctrl_stream = NULL;
              remove_pub_sub(t, conn, lite, ps, true);
            }
          }
          ps = next;
        }
      }
    }
    t->pub_tracks[found] = t->pub_tracks[--t->pub_track_count];
    if (!is_dgram) {
      for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
        if (t->lite_track_pos[i].active &&
            strcmp(t->lite_track_pos[i].name, track_id->name) == 0) {
          memset(&t->lite_track_pos[i], 0, sizeof(t->lite_track_pos[i]));
          break;
        }
      }
    }
  }
  moq_lite_bytes_t broadcast = {0}, name = {0};
  if (!moq_lite_split_stream_name(track_id->name, &broadcast, &name))
    return;
  bool broadcast_live = false;
  for (size_t i = 0; i < t->pub_track_count; i++) {
    moq_lite_bytes_t b = {0}, tr = {0};
    if (moq_lite_split_stream_name(t->pub_tracks[i].name, &b, &tr) &&
        b.len == broadcast.len && memcmp(b.data, broadcast.data, b.len) == 0)
      broadcast_live = true;
  }
  size_t count = transport_connection_count(t);
  for (size_t c = 0; c < count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
    for (quicly_stream_t *stream = conn ? conn->control_streams : NULL; stream;
         stream = ((transport_stream_ctx_t *)stream->data)->control_next) {
      moq_lite_stream_t *st = lite_stream_state(stream);
      if (!st || !st->tracks_live ||
          !quicly_sendstate_is_open(&stream->sendstate) ||
          strlen(st->tracks_broadcast) != broadcast.len ||
          memcmp(st->tracks_broadcast, broadcast.data, broadcast.len) != 0)
        continue;
      uint8_t buf[256];
      size_t len = 0;
      uint64_t kind =
          is_dgram ? MOQ_LITE_TRACK_KIND_DATAGRAM : MOQ_LITE_TRACK_KIND_GROUP;
      moq_lite_track_info_t gi = {.publisher_priority = 128,
                                  .timescale = track_id->moq_timescale};
      moq_lite_datagrams_info_t di = {.publisher_priority = 128,
                                      .timescale = track_id->moq_timescale};
      moq_lite_result_t r =
          active ? moq_lite_encode_tracks_add(buf, sizeof(buf), kind, name,
                                              is_dgram ? NULL : &gi,
                                              is_dgram ? &di : NULL, &len)
                 : moq_lite_encode_tracks_remove(buf, sizeof(buf), finished,
                                                 kind, name, &len);
      if (r != MOQ_LITE_OK || !transport_stream_write_retained(
                                  stream, false, buf, len, NULL, 0, NULL, 0)) {
        st->tracks_live = false;
        lite_reset_stream(stream, MOQ_LITE_STREAM_INTERNAL_ERROR);
      } else if (!broadcast_live) {
        st->tracks_live = false;
        lite_fin_stream(stream);
      }
    }
    if (conn && lite) {
      sync_local_announces(t, conn, lite);
      if (!active && !broadcast_live)
        rotate_identity_hex(t, lite);
    }
  }
}

static void lite_on_publish_track(transport_t *t,
                                  const moq_track_id_t *track_id, bool active) {
  lite_update_track_listing(t, track_id, active, false);
  if (!active || !t || !track_id)
    return;
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
    if (!conn || !lite)
      continue;
    for (moq_lite_pub_sub_t *ps = lite->pub_subs; ps;) {
      moq_lite_pub_sub_t *next = ps->next;
      if (ps->is_datagram == is_dgram &&
          strcmp(ps->track_id.name, track_id->name) == 0) {
        ps->track_id.type = track_id->type;
        if (!transport_authorize_track_subscription(t, conn, &ps->track_id)) {
          quicly_stream_t *ctrl = ps->ctrl_stream;
          quicly_stream_t *grp = ps->group_stream;
          ps->group_stream = NULL;
          ps->ctrl_stream = NULL;
          if (grp)
            lite_reset_stream(grp, MOQ_LITE_STREAM_UNAUTHORIZED);
          if (ctrl)
            lite_reset_stream(ctrl, MOQ_LITE_STREAM_UNAUTHORIZED);
          remove_pub_sub(t, conn, lite, ps, true);
        }
      }
      ps = next;
    }
  }
}

static void lite_notify_track_finished(transport_t *t,
                                       const moq_track_id_t *track_id) {
  lite_update_track_listing(t, track_id, false, true);
}

static bool lite_on_shutdown(transport_t *t, transport_conn_t *conn,
                             const char *reason) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (lite && lite->shutdown_pending)
    return true;
  if (!lite || lite->goaway_sent || !transport_tls_application_allowed(conn))
    return false;
  quicly_stream_t *s = NULL;
  if (quicly_open_stream(conn->quic, &s, 0) != 0 || !s)
    return false;
  transport_stream_set_role(s, TRANSPORT_STREAM_ROLE_CONTROL);
  moq_lite_stream_t *st = lite_stream_state(s);
  if (st) {
    st->is_local = true;
    st->type_parsed = true;
    st->stream_type = MOQ_LITE_STREAM_BIDI_GOAWAY;
  }
  moq_lite_goaway_t ga = {.new_session_uri = {NULL, 0}};
  uint8_t buf[16];
  size_t len = 0;
  if (moq_lite_encode_goaway(buf, sizeof(buf), &ga, &len) == MOQ_LITE_OK &&
      write_typed_stream_open(s, MOQ_LITE_STREAM_BIDI_GOAWAY, buf, len,
                              false)) {
    lite_fin_stream(s);
    lite->goaway_sent = true;
    lite->goaway_stream = s;
    lite->shutdown_pending = true;
    lite->shutdown_deadline_ms =
        transport_now_ms(t) + MOQ_LITE_SHUTDOWN_TIMEOUT_MS;
    snprintf(lite->shutdown_reason, sizeof(lite->shutdown_reason), "%s",
             reason && reason[0] ? reason : "application shutdown");
    return true;
  }
  lite_reset_stream(s, MOQ_LITE_STREAM_INTERNAL_ERROR);
  return false;
}

static uint64_t lite_max_streams_bidi(const transport_t *t) {
  (void)t;
  return TRANSPORT_HARD_MAX_SUBSCRIPTIONS + 16U;
}

static size_t lite_datagram_overhead(const transport_t *t,
                                     const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  /* worst-case header: Type (1) + Subscribe ID (9) + Timestamp (9) */
  return moq_lite_datagram_header_size(UINT64_MAX, UINT64_MAX);
}

static size_t lite_datagram_body_cap(const transport_t *t,
                                     const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  return MOQ_LITE_MAX_DATAGRAM_BYTES;
}

static size_t lite_max_stream_frame_bytes(const transport_t *t) {
  size_t rec = t ? t->limits.max_reliable_record_bytes
                 : TRANSPORT_MAX_RELIABLE_OBJECT_SIZE;
  size_t cap = rec + 64U;
  return cap > MOQ_LITE_MAX_MESSAGE_BYTES + 16U
             ? cap
             : MOQ_LITE_MAX_MESSAGE_BYTES + 16U;
}

static bool lite_revoke_subscriber(transport_t *t, transport_conn_t *conn,
                                   const moq_track_id_t *track_id) {
  moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
  if (!lite || !track_id)
    return false;
  bool is_dgram =
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_DATAGRAM;
  bool revoked = false;
  moq_lite_pub_sub_t *ps = lite->pub_subs;
  while (ps) {
    moq_lite_pub_sub_t *next = ps->next;
    if (ps->is_datagram == is_dgram &&
        strcmp(ps->track_id.name, track_id->name) == 0) {
      quicly_stream_t *ctrl = ps->ctrl_stream;
      quicly_stream_t *grp = ps->group_stream;
      ps->group_stream = NULL;
      ps->ctrl_stream = NULL;
      if (grp)
        lite_reset_stream(grp, MOQ_LITE_STREAM_UNAUTHORIZED);
      if (ctrl)
        lite_reset_stream(ctrl, MOQ_LITE_STREAM_UNAUTHORIZED);
      remove_pub_sub(t, conn, lite, ps, true);
      revoked = true;
    }
    ps = next;
  }
  return revoked;
}

static bool lite_watch_announces(transport_t *t, const char *prefix,
                                 bool watch) {
  if (!t || !prefix)
    return false;
  size_t len = strlen(prefix);
  if (len > MOQ_LITE_MAX_PATH_BYTES ||
      !moq_lite_path_valid((const uint8_t *)prefix, len, NULL))
    return false;

  if (watch) {
    size_t slot = MOQ_LITE_MAX_PREFIXES;
    for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
      if (t->lite_watch_prefixes[i].active) {
        /* exact duplicate is idempotent; overlapping distinct prefix is invalid
         */
        if (t->lite_watch_prefixes[i].prefix_len == len &&
            (len == 0 ||
             memcmp(t->lite_watch_prefixes[i].prefix, prefix, len) == 0))
          return true;
        if (moq_lite_path_has_prefix(
                (const uint8_t *)prefix, len,
                (const uint8_t *)t->lite_watch_prefixes[i].prefix,
                t->lite_watch_prefixes[i].prefix_len) ||
            moq_lite_path_has_prefix(
                (const uint8_t *)t->lite_watch_prefixes[i].prefix,
                t->lite_watch_prefixes[i].prefix_len, (const uint8_t *)prefix,
                len))
          return false;
      } else if (slot == MOQ_LITE_MAX_PREFIXES) {
        slot = i;
      }
    }
    if (slot == MOQ_LITE_MAX_PREFIXES)
      return false;
    /* section 6.1: bound the complete watch set to MOQ_LITE_MAX_MESSAGE_BYTES
     */
    size_t set_count = t->lite_watch_prefix_count + 1U;
    size_t encoded_bytes = 2U + moq_lite_varint_size(set_count) +
                           moq_lite_varint_size(len) + len + 1U;
    for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
      if (!t->lite_watch_prefixes[i].active)
        continue;
      size_t plen = t->lite_watch_prefixes[i].prefix_len;
      encoded_bytes += moq_lite_varint_size(plen) + plen + 1U;
    }
    if (encoded_bytes > MOQ_LITE_MAX_MESSAGE_BYTES)
      return false;
    char *copy = malloc(len + 1U);
    if (!copy)
      return false;
    if (len > 0)
      memcpy(copy, prefix, len);
    copy[len] = '\0';
    t->lite_watch_prefixes[slot].active = true;
    t->lite_watch_prefixes[slot].prefix = copy;
    t->lite_watch_prefixes[slot].prefix_len = len;
    t->lite_watch_prefix_count++;
  } else {
    bool found = false;
    for (size_t i = 0; i < MOQ_LITE_MAX_PREFIXES; i++) {
      if (t->lite_watch_prefixes[i].active &&
          t->lite_watch_prefixes[i].prefix_len == len &&
          (len == 0 ||
           memcmp(t->lite_watch_prefixes[i].prefix, prefix, len) == 0)) {
        free(t->lite_watch_prefixes[i].prefix);
        t->lite_watch_prefixes[i].prefix = NULL;
        t->lite_watch_prefixes[i].prefix_len = 0;
        t->lite_watch_prefixes[i].active = false;
        if (t->lite_watch_prefix_count > 0)
          t->lite_watch_prefix_count--;
        found = true;
        break;
      }
    }
    if (!found)
      return true;
  }

  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    moq_lite_conn_t *lite = conn ? conn->proto_state : NULL;
    if (lite)
      sync_local_watch_prefixes(t, conn, lite);
  }
  return true;
}

const transport_protocol_ops_t qlinq_protocol_moq_lite_07_ops = {
    .protocol = QLINQ_PROTOCOL_MOQ_LITE_07,
    .alpn = MOQ_LITE_ALPN,
    .alpn_len = MOQ_LITE_ALPN_LEN,
    .on_connection_open = lite_on_connection_open,
    .on_connection_service = lite_on_connection_service,
    .on_connection_close = lite_on_connection_close,
    .connection_deadline = lite_connection_deadline,
    .on_stream_open = lite_on_stream_open,
    .on_stream_receive = lite_on_stream_receive,
    .on_stream_stop_sending = lite_on_stream_stop_sending,
    .on_stream_reset = lite_on_stream_reset,
    .on_stream_destroy = lite_on_stream_destroy,
    .on_datagram = lite_on_datagram,
    .max_streams_bidi = lite_max_streams_bidi,
    .datagram_overhead = lite_datagram_overhead,
    .datagram_body_cap = lite_datagram_body_cap,
    .max_stream_frame_bytes = lite_max_stream_frame_bytes,
    .send_auth = lite_send_auth,
    .respond_auth = lite_respond_auth,
    .subscribe = lite_subscribe,
    .unsubscribe = lite_unsubscribe,
    .publish = lite_publish,
    .finish_track = lite_finish_track,
    .is_track_ready = lite_is_track_ready,
    .is_track_settled = lite_is_track_settled,
    .count_track_subscribers = lite_count_track_subscribers,
    .on_publish_track = lite_on_publish_track,
    .revoke_subscriber = lite_revoke_subscriber,
    .watch_announces = lite_watch_announces,
    .on_shutdown = lite_on_shutdown,
};
