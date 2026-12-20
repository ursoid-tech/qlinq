/* transport_quicly.c */

#include "fec.h"
#include "portable_sockets.h"
#include "transport.h"
#include "transport_egress.h"
#include "transport_fec_state.h"
#include "transport_internal.h"
#include "transport_memory.h"
#include "transport_paths.h"
#include "transport_recovery.h"
#include "transport_publish.h"
#include "transport_repair.h"
#include "transport_scheduler.h"
#include "transport_stream.h"
#include "transport_subscriptions.h"
#include "transport_tls.h"
#include "transport_tracks.h"
#include "transport_wire.h"
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "picotls.h"
#include "picotls/openssl.h"
#include "quicly.h"
#include "quicly/defaults.h"
#include "quicly/sendstate.h"
#include "quicly/streambuf.h"

#define QLINQ_STREAM_MULTIPATH_SEND_BATCH 32U
#define QLINQ_STREAM_MULTIPATH_GSO_SEGMENTS 6U
#define QLINQ_STREAM_GSO_SEGMENTS 32U
#define QLINQ_PATHFLOW_UPDATE_MS 25U
#define QLINQ_GROUP_FLUSH_RETRY_MS 1U

/* Exact identities share hash buckets; collisions never replace live objects.
 * Slot references are offset by one so calloc initializes empty indexes. */
size_t transport_receive_bucket(uint8_t alias, uint64_t group,
                                uint64_t object) {
  uint64_t key =
      object ^ (group * UINT64_C(0x9e3779b97f4a7c15)) ^ ((uint64_t)alias << 56);
  key ^= key >> 30;
  key *= UINT64_C(0xbf58476d1ce4e5b9);
  key ^= key >> 27;
  return (size_t)key & (QLINQ_ASSEMBLER_BUCKETS - 1U);
}

size_t transport_next_assembler(const transport_conn_t *conn, size_t first) {
  if (!conn->receive || conn->receive->assembler_count == 0 ||
      first >= TRANSPORT_HARD_MAX_ASSEMBLERS)
    return TRANSPORT_HARD_MAX_ASSEMBLERS;
  size_t word = first / 64U;
  uint64_t bits =
      conn->receive->active_assemblers[word] & (UINT64_MAX << (first % 64U));
  for (;;) {
    if (bits != 0)
      return word * 64U + (size_t)__builtin_ctzll(bits);
    if (++word == sizeof(conn->receive->active_assemblers) /
                      sizeof(conn->receive->active_assemblers[0]))
      return TRANSPORT_HARD_MAX_ASSEMBLERS;
    bits = conn->receive->active_assemblers[word];
  }
}

frame_assembler_t *transport_find_assembler(transport_conn_t *conn,
                                            uint8_t alias, uint64_t group_id,
                                            uint64_t object_id) {
  if (!conn->receive)
    return NULL;
  size_t bucket = transport_receive_bucket(alias, group_id, object_id);
  for (uint16_t ref = conn->receive->assembler_buckets[bucket]; ref != 0;) {
    frame_assembler_t *a = &conn->receive->assemblers[ref - 1U];
    if (a->track_id == alias && a->group_id == group_id &&
        a->object_id == object_id)
      return a;
    ref = a->hash_next;
  }
  return NULL;
}

void transport_unindex_assembler(frame_assembler_t *a) {
  transport_conn_t *conn = a->owner;
  if (!conn)
    return;
  size_t bucket =
      transport_receive_bucket(a->track_id, a->group_id, a->object_id);
  uint16_t ref = (uint16_t)(a - conn->receive->assemblers + 1U);
  uint16_t *link = &conn->receive->assembler_buckets[bucket];
  while (*link != ref && *link != 0)
    link = &conn->receive->assemblers[*link - 1U].hash_next;
  if (*link == ref) {
    *link = a->hash_next;
    conn->receive->assembler_count--;
    size_t slot = ref - 1U;
    conn->receive->active_assemblers[slot / 64U] &=
        ~(UINT64_C(1) << (slot % 64U));
  }
  a->owner = NULL;
  a->hash_next = 0;
}

void transport_index_assembler(transport_conn_t *conn, frame_assembler_t *a) {
  size_t bucket =
      transport_receive_bucket(a->track_id, a->group_id, a->object_id);
  a->owner = conn;
  a->hash_next = conn->receive->assembler_buckets[bucket];
  conn->receive->assembler_buckets[bucket] =
      (uint16_t)(a - conn->receive->assemblers + 1U);
  conn->receive->assembler_count++;
  size_t slot = (size_t)(a - conn->receive->assemblers);
  conn->receive->active_assemblers[slot / 64U] |= UINT64_C(1) << (slot % 64U);
}

/* A receiver observes payload arrival, not the sender's congestion window.
 * Estimate a receive BDP from that rate and its observed path RTTs.  Keep two
 * BDPs plus a small reorder floor, and retain the high-water mark for this
 * connection; reducing the pool while objects are live would induce evictions.
 */
size_t transport_assembler_window(transport_conn_t *conn,
                                  uint16_t total_symbols,
                                  uint16_t symbol_size) {
  if (!conn || !conn->transport || total_symbols == 0 || symbol_size == 0)
    return QLINQ_MIN_ASSEMBLER_WINDOW;
  transport_t *t = conn->transport;
  size_t cap = t->limits.max_active_receive_objects_per_peer;
  size_t minimum =
      cap < QLINQ_MIN_ASSEMBLER_WINDOW ? cap : QLINQ_MIN_ASSEMBLER_WINDOW;
  if (!conn->receive)
    return minimum;
  size_t object_bytes = (size_t)total_symbols * symbol_size;
  uint32_t rtt_ms = 25;
  if (conn->quic) {
    for (size_t i = 0; i < TRANSPORT_MAX_QUIC_PATHS; i++) {
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, i, &stats) == 0) {
        uint32_t path_rtt = transport_path_rtt_ms(&stats);
        if (path_rtt > rtt_ms)
          rtt_ms = path_rtt;
      }
    }
  }
  uint64_t bdp_bytes = conn->receive->assembler_rx_rate > UINT64_MAX / rtt_ms
                           ? UINT64_MAX
                           : conn->receive->assembler_rx_rate * rtt_ms / 1000U;
  uint64_t target = minimum;
  if (bdp_bytes != 0) {
    uint64_t double_bdp =
        bdp_bytes > UINT64_MAX / 2U ? UINT64_MAX : bdp_bytes * 2U;
    uint64_t extra =
        double_bdp / object_bytes + (double_bdp % object_bytes != 0);
    target = extra > cap - minimum ? cap : minimum + extra;
  }
  if (target > cap)
    target = cap;
  if (conn->receive->assembler_limit < target)
    conn->receive->assembler_limit = (size_t)target;
  if (conn->receive->assembler_limit < minimum)
    conn->receive->assembler_limit = minimum;
  return conn->receive->assembler_limit;
}

void transport_assembler_observe_receive(transport_conn_t *conn,
                                         size_t payload_bytes) {
  if (!conn || !conn->receive || payload_bytes == 0)
    return;
  uint64_t now_ms = (uint64_t)transport_now_ms(conn->transport);
  if (conn->receive->assembler_rx_window_started_ms == 0 ||
      now_ms < conn->receive->assembler_rx_window_started_ms) {
    conn->receive->assembler_rx_window_started_ms = now_ms;
    conn->receive->assembler_rx_window_bytes = payload_bytes;
    return;
  }
  if (payload_bytes > SIZE_MAX - conn->receive->assembler_rx_window_bytes)
    conn->receive->assembler_rx_window_bytes = SIZE_MAX;
  else
    conn->receive->assembler_rx_window_bytes += payload_bytes;
  uint64_t elapsed = now_ms - conn->receive->assembler_rx_window_started_ms;
  if (elapsed == 0)
    return;
  uint64_t rate =
      conn->receive->assembler_rx_window_bytes > UINT64_MAX / 1000U
          ? UINT64_MAX
          : conn->receive->assembler_rx_window_bytes * 1000U / elapsed;
  if (rate > conn->receive->assembler_rx_rate)
    conn->receive->assembler_rx_rate = rate;
  /* Bound the observation interval so a later sparse packet cannot dilute
   * the startup delivery measurement that sizes this connection's window. */
  if (elapsed >= 25U) {
    conn->receive->assembler_rx_window_started_ms = now_ms;
    conn->receive->assembler_rx_window_bytes = 0;
  }
}

void transport_release_assembler(transport_t *t, frame_assembler_t *assembler) {
  if (!t || !assembler)
    return;
  transport_unindex_assembler(assembler);
  size_t bytes = transport_assembler_capacity_bytes(assembler);
  if (assembler->pooled) {
    if (bytes <= t->assembler_pool_bytes)
      t->assembler_pool_bytes -= bytes;
    else
      t->assembler_pool_bytes = 0;
  } else {
    if (bytes <= t->assembler_memory_bytes)
      t->assembler_memory_bytes -= bytes;
    else
      t->assembler_memory_bytes = 0;
  }
  transport_assembler_release(assembler);
}

void transport_reset_assembler(transport_t *t, frame_assembler_t *assembler) {
  if (!t || !assembler)
    return;
  transport_unindex_assembler(assembler);
  size_t bytes = transport_assembler_capacity_bytes(assembler);
  if (!assembler->pooled && assembler->buffers) {
    if (bytes <= t->assembler_memory_bytes)
      t->assembler_memory_bytes -= bytes;
    else
      t->assembler_memory_bytes = 0;
    t->assembler_pool_bytes += bytes;
    assembler->pooled = true;
  }
  assembler->track_id = 0;
  assembler->group_id = 0;
  assembler->object_id = 0;
  assembler->total_symbols = 0;
  assembler->data_symbols = 0;
  assembler->symbol_size = 0;
  assembler->original_size = 0;
  assembler->received_count = 0;
  assembler->ir_slack = 0;
  assembler->priority = 0;
  assembler->is_keyframe = false;
  assembler->k_known = false;
  assembler->total_known = false;
  assembler->symbol_framed = false;
  assembler->nack_sent = false;
  assembler->gap_opened = false;
  assembler->has_playout_deadline = false;
  assembler->playout_unlimited = false;
  assembler->nack_deadline_suppressed = false;
  assembler->first_symbol_time_ms = 0;
  assembler->first_symbol_time_ns = 0;
  assembler->gap_opened_at_ms = 0;
  assembler->last_activity_time_ms = 0;
  assembler->last_nack_time_ms = 0;
  assembler->playout_expires_ns = 0;
  assembler->owd_deduct_us = 0;
  assembler->origin_elapsed_ns = 0;
}

static void reclaim_pooled_assemblers(transport_t *t,
                                      const frame_assembler_t *keep,
                                      size_t additional_bytes) {
  size_t limit = t->limits.max_receive_memory_bytes;
  if (t->assembler_pool_bytes == 0)
    return;
  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count && t->assembler_pool_bytes != 0; c++) {
    if (t->assembler_memory_bytes <= limit &&
        t->assembler_pool_bytes <= limit - t->assembler_memory_bytes &&
        additional_bytes <=
            limit - t->assembler_memory_bytes - t->assembler_pool_bytes)
      return;
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->receive)
      continue;
    for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++) {
      frame_assembler_t *slot = &conn->receive->assemblers[i];
      if (slot == keep || !slot->pooled)
        continue;
      transport_release_assembler(t, slot);
      if (t->assembler_memory_bytes <= limit &&
          t->assembler_pool_bytes <= limit - t->assembler_memory_bytes &&
          additional_bytes <=
              limit - t->assembler_memory_bytes - t->assembler_pool_bytes)
        return;
    }
  }
}

bool transport_grow_assembler(transport_t *t, frame_assembler_t *assembler,
                              uint16_t symbols, uint16_t symbol_size) {
  if (!t || !assembler)
    return false;
  bool needs_allocation = !assembler->buffers ||
                          assembler->capacity_symbols < symbols ||
                          assembler->capacity_symbol_size < symbol_size;
  if (assembler->pooled && needs_allocation)
    transport_release_assembler(t, assembler);

  size_t old_bytes = transport_assembler_capacity_bytes(assembler);
  if (assembler->pooled) {
    /* reactivate pooled slot capacity without touching the heap */
    if (old_bytes <= t->assembler_pool_bytes)
      t->assembler_pool_bytes -= old_bytes;
    else
      t->assembler_pool_bytes = 0;
    t->assembler_memory_bytes += old_bytes;
    if (t->assembler_memory_bytes > t->assembler_peak_memory_bytes)
      t->assembler_peak_memory_bytes = t->assembler_memory_bytes;
    assembler->pooled = false;
    return true;
  }

  size_t new_bytes = transport_assembler_required_bytes(symbols, symbol_size);
  if (assembler->capacity_symbols > symbols ||
      assembler->capacity_symbol_size > symbol_size) {
    uint16_t actual_symbols = assembler->capacity_symbols > symbols
                                  ? assembler->capacity_symbols
                                  : symbols;
    uint16_t actual_symbol_size = assembler->capacity_symbol_size > symbol_size
                                      ? assembler->capacity_symbol_size
                                      : symbol_size;
    new_bytes =
        transport_assembler_required_bytes(actual_symbols, actual_symbol_size);
  }
  size_t used_without_old = old_bytes <= t->assembler_memory_bytes
                                ? t->assembler_memory_bytes - old_bytes
                                : t->assembler_memory_bytes;
  /* reserve transient replacement bytes and reclaim idle pooled slots first */
  size_t additional_bytes = needs_allocation ? new_bytes : 0;
  size_t limit = t->limits.max_receive_memory_bytes;
  if (t->assembler_memory_bytes > limit ||
      t->assembler_pool_bytes > limit - t->assembler_memory_bytes ||
      additional_bytes >
          limit - t->assembler_memory_bytes - t->assembler_pool_bytes) {
    reclaim_pooled_assemblers(t, assembler, additional_bytes);
  }
  if (t->assembler_memory_bytes > limit ||
      t->assembler_pool_bytes > limit - t->assembler_memory_bytes ||
      additional_bytes >
          limit - t->assembler_memory_bytes - t->assembler_pool_bytes) {
    t->stats.ep.resource_limit_errors++;
    return false;
  }
  if (!transport_assembler_grow(assembler, symbols, symbol_size))
    return false;
  t->assembler_memory_bytes =
      used_without_old + transport_assembler_capacity_bytes(assembler);
  if (t->assembler_memory_bytes > t->assembler_peak_memory_bytes)
    t->assembler_peak_memory_bytes = t->assembler_memory_bytes;
  return true;
}

bool transport_owner_ok(transport_t *t) {
  if (!t)
    return false;
  if (pthread_equal(t->owner_thread, pthread_self()))
    return !t->log_callback_active && !t->interface_callback_active &&
           !t->host_callback_active && !t->scheduler_callback_active;
  atomic_fetch_add_explicit(&t->cross_thread_violations, 1,
                            memory_order_relaxed);
  return false;
}

void transport_emit_event(transport_t *t, const transport_event_t *event) {
  if (!t || !event)
    return;
  if (event->conn && event->type != TRANSPORT_EVENT_DISCONNECTED &&
      !transport_tls_application_allowed(event->conn))
    return;
  t->callback_depth++;
  t->stats.events_emitted++;
  t->callback(t->user_data, event);
  t->callback_depth--;
}

void transport_log(transport_t *t, qlinq_log_level_t level,
                   const char *component, uint32_t connection_id,
                   size_t path_index, const char *format, ...) {
  if (!t || !component || !format)
    return;
  char message[512];
  va_list args;
  va_start(args, format);
  (void)vsnprintf(message, sizeof(message), format, args);
  va_end(args);
  qlinq_log_event_t event = {.level = level,
                             .component = component,
                             .peer_id = connection_id,
                             .path_index = path_index,
                             .message = message};
  if (t->log_callback) {
    t->log_callback_active = true;
    t->log_callback(t->log_user_data, &event);
    t->log_callback_active = false;
  }
}

static void log_config_error(const transport_config_t *config,
                             const char *component, const char *format, ...) {
  if (!config || !config->log_callback || !component || !format)
    return;
  char message[512];
  va_list args;
  va_start(args, format);
  (void)vsnprintf(message, sizeof(message), format, args);
  va_end(args);
  qlinq_log_event_t event = {.level = QLINQ_LOG_ERROR,
                             .component = component,
                             .peer_id = 0,
                             .path_index = SIZE_MAX,
                             .message = message};
  config->log_callback(config->log_user_data, &event);
}

static bool transport_has_connection(const transport_t *t,
                                     const transport_conn_t *conn);

static void accumulate_egress_stats(transport_stats_t *stats,
                                    const transport_egress_t *egress,
                                    bool dropping_pending) {
  stats->udp_packets_sent += egress->packets_sent;
  stats->udp_bytes_sent += egress->bytes_sent;
  stats->ep.udp_would_block += egress->would_block;
  stats->ep.udp_send_errors += egress->send_errors;
  stats->egress_packets_queued += egress->packets_queued;
  stats->egress_bytes_queued += egress->bytes_queued;
  stats->ep.egress_packets_dropped +=
      egress->packets_dropped + (dropping_pending ? egress->count : 0U);
  if (egress->peak_count > stats->ep.egress_peak_packets)
    stats->ep.egress_peak_packets = egress->peak_count;
  if (egress->peak_bytes > stats->ep.egress_peak_bytes)
    stats->ep.egress_peak_bytes = egress->peak_bytes;
}

static bool stream_has_usable_path(const transport_conn_t *conn,
                                   const quicly_stream_t *stream);

static quicly_stream_t *pending_stream(quicly_linklist_t *node) {
  return (void *)((char *)node -
                  offsetof(quicly_stream_t,
                           _send_aux.pending_link.default_scheduler));
}

/* Charge DRR against independently runnable STREAM work. During a DATAGRAM
 * send, the path scheduler temporarily hides application streams from Quicly.
 * MAX_DATA can still allow STREAM retransmissions. */
static bool transport_conn_has_stream_work(const transport_conn_t *conn) {
  int blocked = quicly_is_blocked(conn->quic);
  if (!quicly_default_stream_scheduler.can_send(
          &quicly_default_stream_scheduler, conn->quic, blocked))
    return false;
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)conn->quic)->_default_scheduler;
  for (quicly_linklist_t *node = sched->active.next; node != &sched->active;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if ((!blocked || quicly_stream_can_send(stream, 0)) &&
        stream_has_usable_path(conn, stream))
      return true;
  }
  return false;
}

static bool transport_dgram_lane_can_send(transport_conn_t *conn) {
  if (!transport_conn_has_stream_work(conn))
    return true;
  if (transport_stream_control_pending(conn->stream) &&
      quicly_stream_can_send(conn->stream, !quicly_is_blocked(conn->quic)))
    return false;
  return conn->dgram_drr_deficit > 0;
}

/* charge at write so later peeks in this packet see it (payload + framing) */
static int64_t transport_dgram_lane_charge(transport_conn_t *conn, size_t len) {
  if (!transport_conn_has_stream_work(conn))
    return 0;
  conn->dgram_drr_deficit -= (int64_t)len;
  return (int64_t)len;
}

static void transport_dgram_lane_refund(transport_conn_t *conn, int64_t bytes) {
  conn->dgram_drr_deficit += bytes;
}

/* Resolve local ownership independently of peer wire IDs. Prefer an empty
 * queue, then the lower RTT; reselect for every repair symbol in a batch. */
size_t transport_datagram_payload_limit(transport_conn_t *conn,
                                        size_t path_index) {
  return transport_datagram_payload_limit_for_class(
      conn, path_index, TRANSPORT_DGRAM_DISPOSABLE_DELTA, NULL);
}

size_t transport_select_datagram_path_for_size(transport_conn_t *conn,
                                               size_t payload_size) {
  if (!conn || !conn->quic)
    return SIZE_MAX;
  size_t best = SIZE_MAX, best_queued = SIZE_MAX;
  float best_rtt = INFINITY;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    size_t limit = transport_datagram_payload_limit_for_class(
        conn, path, TRANSPORT_DGRAM_CRITICAL_CONTROL, NULL);
    quicly_path_stats_t stats;
    if (limit == 0 || payload_size > limit ||
        quicly_get_path_stats(conn->quic, path, &stats) != 0)
      continue;
    size_t queued = quicly_get_num_datagram_frames_path(conn->quic, path);
    float rtt = isfinite(stats.rtt.smoothed) && stats.rtt.smoothed >= 0.0f
                    ? stats.rtt.smoothed
                    : INFINITY;
    if (queued < best_queued || (queued == best_queued && rtt < best_rtt)) {
      best = path;
      best_queued = queued;
      best_rtt = rtt;
    }
  }
  return best;
}

uint8_t transport_classify_object_importance(const moq_track_id_t *track,
                                             bool keyframe, uint8_t priority,
                                             bool checkpoint_recovery,
                                             uint64_t expires_at_ns,
                                             bool *out_source_evictable) {
  uint8_t cls = TRANSPORT_DGRAM_STANDARD;
  if (keyframe || priority >= 2 || transport_track_is_interactive(track))
    cls = TRANSPORT_DGRAM_KEYFRAME_AUDIO;
  else if (priority == 0 && (!checkpoint_recovery || expires_at_ns))
    cls = TRANSPORT_DGRAM_DISPOSABLE_DELTA;
  if (out_source_evictable)
    *out_source_evictable =
        cls == TRANSPORT_DGRAM_DISPOSABLE_DELTA ||
        (cls == TRANSPORT_DGRAM_STANDARD && !checkpoint_recovery);
  return cls;
}

static transport_staged_dgram_t *staged_at(const transport_conn_t *conn,
                                           size_t offset) {
  return &conn->dgram_stage[(conn->dgram_stage_head + offset) %
                            QLINQ_DGRAM_STAGE_CAPACITY];
}

static size_t staged_token_offset(transport_conn_t *conn, size_t path,
                                  uint64_t token) {
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (d->token == token && d->quic_path == path)
      return i;
  }
  return SIZE_MAX;
}

/* FIFO commit advances head; non-head removal preserves order and tokens */
static void remove_staged_datagram(transport_conn_t *conn, size_t offset) {
  transport_staged_dgram_t *d = staged_at(conn, offset);
  if (--conn->dgram_stage_path_counts[d->quic_path] == 0) {
    conn->dgram_stage_imp_streak[d->quic_path] = 0;
    conn->dgram_stage_edf_streak[d->quic_path] = 0;
  }
  if (d->deadline.has_finite_record)
    conn->dgram_finite_count--;
  free(d->data);
  if (offset == 0) {
    conn->dgram_stage_head =
        (conn->dgram_stage_head + 1U) % QLINQ_DGRAM_STAGE_CAPACITY;
  } else {
    for (size_t i = offset; i + 1U < conn->dgram_stage_count; i++)
      *staged_at(conn, i) = *staged_at(conn, i + 1U);
  }
  conn->dgram_stage_count--;
}

/* Socket slots compact after interface removal. Validate the stored identity
 * against the socket that owns the native path at this service turn. */
static const transport_local_path_t *
native_path_socket_stats(const transport_conn_t *conn, size_t path,
                         quicly_path_stats_t *out_stats) {
  quicly_path_stats_t local_stats;
  quicly_path_stats_t *stats = out_stats ? out_stats : &local_stats;
  if (quicly_get_path_stats(conn->quic, path, stats) != 0)
    return NULL;
  size_t index = transport_socket_for_source(conn->transport, &stats->local.sa);
  return index != SIZE_MAX ? &conn->transport->sockets[index] : NULL;
}

static const transport_local_path_t *
native_path_socket(const transport_conn_t *conn, size_t path) {
  return native_path_socket_stats(conn, path, NULL);
}

static bool staged_route_valid(const transport_conn_t *conn,
                               const transport_queued_datagram_meta_t *m,
                               size_t path) {
  if (!m->active)
    return true;
  const transport_local_path_t *socket = native_path_socket(conn, path);
  return socket && m->socket_incarnation == socket->incarnation &&
         m->uplink_id == socket->uplink_id &&
         qlinq_route_policy_allows_uplink(&m->route_policy, socket->uplink_id,
                                          socket->egress_confined);
}

static void emit_scheduler_outcome(transport_t *t,
                                   qlinq_scheduler_outcome_kind_t kind,
                                   uint64_t work_id, uint32_t peer_id,
                                   uint8_t uplink_id, uint64_t tag,
                                   size_t symbols, size_t bytes) {
  if (!t || !t->has_scheduler_ops || work_id == 0)
    return;
  qlinq_scheduler_outcome_t outcome = {
      .kind = kind,
      .work_id = work_id,
      .peer_id = peer_id,
      .uplink_mask =
          uplink_id < TRANSPORT_MAX_PATHS ? (UINT32_C(1) << uplink_id) : 0U,
      .tag = tag,
      .symbols = symbols,
      .bytes = bytes};
  transport_scheduler_emit_outcome(t, &outcome);
}

static void cancel_staged_datagram(transport_conn_t *conn, size_t offset) {
  const transport_queued_datagram_meta_t *m = &staged_at(conn, offset)->meta;
  if (m->active)
    emit_scheduler_outcome(conn->transport, QLINQ_SCHEDULER_OUTCOME_CANCELED,
                           m->work_id, conn->id, m->uplink_id,
                           m->route_policy.tag, 1, m->bytes);
  remove_staged_datagram(conn, offset);
}

/* A nonzero cutoff is the last viable departure on this exact native path. */
static uint64_t departure_cutoff(uint64_t expires_ns, uint64_t owd_us) {
  if (!expires_ns)
    return 0;
  uint64_t remaining_us = expires_ns / UINT64_C(1000);
  if (owd_us >= remaining_us ||
      QLINQ_DEADLINE_DECODE_MARGIN_US >= remaining_us - owd_us)
    return 1;
  return expires_ns -
         (owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) * UINT64_C(1000);
}

static uint64_t staged_cutoff(transport_conn_t *conn, size_t path,
                              const transport_deadline_meta_t *deadline) {
  if (!deadline->expires_at_ns)
    return 0;
  quicly_path_stats_t stats;
  const transport_local_path_t *socket =
      native_path_socket_stats(conn, path, &stats);
  uint64_t owd_us = 0;
  if (socket)
    transport_conn_path_latency_us(conn->transport, conn,
                                   (size_t)(socket - conn->transport->sockets),
                                   path, &stats, &owd_us, NULL, NULL);
  return departure_cutoff(deadline->expires_at_ns, owd_us);
}

static bool obsolete_repair(const transport_conn_t *conn,
                            const transport_deadline_meta_t *deadline) {
  if (!deadline->is_repair)
    return false;
  const transport_subscription_state_t *sub = transport_subscriptions_get_state(
      &conn->send_subscriptions, deadline->repair_alias);
  if (!sub || (deadline->repair_sub_generation &&
               deadline->repair_sub_generation != sub->generation))
    return true;
  const transport_checkpoint_ack_state_t *ack = &sub->checkpoint_ack;
  return ack->acked_initialized &&
         (ack->acked_group_id > deadline->repair_group_id ||
          (ack->acked_group_id == deadline->repair_group_id &&
           ack->acked_object_id >= deadline->repair_object_id));
}

static void count_deadline_drop(transport_t *t, bool expired, bool repair) {
  if (expired)
    t->stats.ep.publish_expired_before_wire++;
  if (repair)
    t->stats.ep.obsolete_repairs_dropped++;
}

static bool staged_deadline_expired(transport_conn_t *conn,
                                    const transport_staged_dgram_t *d) {
  uint64_t cutoff = staged_cutoff(conn, d->quic_path, &d->deadline);
  bool expired = cutoff && transport_now_ns(conn->transport) >= cutoff;
  if (!expired && !obsolete_repair(conn, &d->deadline))
    return false;
  count_deadline_drop(conn->transport, expired, d->deadline.is_repair);
  return true;
}

void transport_flush_staged_datagrams(transport_t *t, transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return;
  for (size_t i = 0; i < conn->dgram_stage_count;) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (!d->in_flight_pkt &&
        (!quicly_is_path_available(conn->quic, d->quic_path) ||
         !staged_route_valid(conn, &d->meta, d->quic_path) ||
         staged_deadline_expired(conn, d))) {
      size_t path = d->quic_path;
      cancel_staged_datagram(conn, i);
      if (!conn->dgram_stage_path_counts[path])
        quicly_datagram_scheduler_notify(conn->quic, path);
    } else {
      i++;
    }
  }
}

/* Bound the number of overtakes while lower-priority work is waiting. */
#define QLINQ_MAX_URGENT_STREAK 4U
#define QLINQ_MAX_HIGH_STREAK 8U
#define QLINQ_MAX_EDF_STREAK 8U

static unsigned importance_guard(uint8_t cls) {
  return cls >= TRANSPORT_DGRAM_URGENT_REPAIR ? QLINQ_MAX_URGENT_STREAK
                                              : QLINQ_MAX_HIGH_STREAK;
}

/* The ring is in insertion order, including the unbounded FIFO. The first
 * lower-class entry gets the next turn once the importance guard is due. */
static size_t pick_staged(const transport_conn_t *conn, size_t path,
                          size_t max_len, uint8_t *next_imp,
                          uint8_t *next_edf) {
  size_t earliest = SIZE_MAX, fifo = SIZE_MAX, first = SIZE_MAX;
  size_t first_lower = SIZE_MAX;
  uint8_t highest = 0;
  for (size_t i = 0; i < conn->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (d->quic_path != path || d->in_flight_pkt || d->len > max_len)
      continue;
    uint8_t cls = d->deadline.importance_class;
    if (first == SIZE_MAX)
      first = i;
    if (cls > highest) {
      if (i != first)
        first_lower = first;
      highest = cls;
      fifo = earliest = SIZE_MAX;
    }
    if (cls < highest) {
      if (first_lower == SIZE_MAX)
        first_lower = i;
    } else if (!d->deadline.expires_at_ns) {
      if (fifo == SIZE_MAX)
        fifo = i;
    } else if (earliest == SIZE_MAX ||
               d->deadline.expires_at_ns <
                   staged_at(conn, earliest)->deadline.expires_at_ns) {
      earliest = i;
    }
  }
  uint8_t imp = conn->dgram_stage_imp_streak[path];
  uint8_t edf = conn->dgram_stage_edf_streak[path];
  *next_imp = *next_edf = 0;
  if (first_lower != SIZE_MAX) {
    if (imp >= importance_guard(highest)) {
      *next_edf = edf; /* No turn consumed within the highest class. */
      return first_lower;
    }
    *next_imp = imp + 1;
  }
  if (earliest == SIZE_MAX)
    return fifo;
  if (fifo != SIZE_MAX) {
    if (edf >= QLINQ_MAX_EDF_STREAK)
      return fifo;
    *next_edf = edf + 1;
  }
  return earliest;
}

static transport_staged_dgram_t *
next_staged_datagram(transport_conn_t *conn, size_t path, size_t max_len) {
  if (!conn || !max_len || path >= TRANSPORT_MAX_QUIC_PATHS ||
      conn->dgram_stage_path_counts[path] == 0 ||
      !transport_dgram_lane_can_send(conn))
    return NULL;
  size_t physical = conn->scheduler_sockets[path];
  if (physical < conn->transport->socket_count &&
      conn->transport->sockets[physical].egress.count != 0)
    return NULL;
  for (;;) {
    uint8_t imp, edf;
    size_t best = pick_staged(conn, path, max_len, &imp, &edf);
    if (best == SIZE_MAX)
      return NULL;
    transport_staged_dgram_t *d = staged_at(conn, best);
    if (staged_route_valid(conn, &d->meta, path) &&
        !staged_deadline_expired(conn, d)) {
      d->imp_streak = imp;
      d->edf_streak = edf;
      return d;
    }
    cancel_staged_datagram(conn, best);
  }
}

static int qlinq_dgram_can_send(quicly_datagram_scheduler_t *sched,
                                quicly_conn_t *quic, size_t path,
                                size_t max_len) {
  (void)sched;
  return next_staged_datagram(*quicly_get_data(quic), path, max_len) != NULL;
}

static int qlinq_dgram_peek(quicly_datagram_scheduler_t *sched,
                            quicly_conn_t *quic, size_t path, size_t max_len,
                            size_t *len, uint64_t *token, int *isolate) {
  (void)sched;
  const transport_staged_dgram_t *d =
      next_staged_datagram(*quicly_get_data(quic), path, max_len);
  if (!d)
    return 0;
  *len = d->len;
  *token = d->token;
  *isolate =
      d->meta.active || d->deadline.has_finite_record || d->deadline.is_repair;
  return 1;
}

static int qlinq_dgram_write(quicly_datagram_scheduler_t *sched,
                             quicly_conn_t *quic, size_t path, uint64_t token,
                             uint8_t *dst, size_t len) {
  (void)sched;
  transport_conn_t *conn = *quicly_get_data(quic);
  size_t offset = conn ? staged_token_offset(conn, path, token) : SIZE_MAX;
  if (offset == SIZE_MAX)
    return -1;
  transport_staged_dgram_t *d = staged_at(conn, offset);
  if (d->in_flight_pkt || d->len != len)
    return -1;
  if (!staged_route_valid(conn, &d->meta, path) ||
      staged_deadline_expired(conn, d)) {
    cancel_staged_datagram(conn, offset);
    return -1;
  }
  if (len != 0)
    memcpy(dst, d->data, len);
  if (d->is_fec &&
      qlinq_wire_stamp_fec_deadline(
          dst, len, d->deadline.origin_time_ns, d->deadline.expires_at_ns,
          d->deadline.explicit_unlimited,
          transport_now_ns(conn->transport)) != QLINQ_WIRE_OK) {
    cancel_staged_datagram(conn, offset);
    return -1;
  }
  /* Later peeks in the same packet must see this turn. Abandon unwinds in
   * reverse order, just as it refunds the bytes charged to the DRR lane. */
  uint8_t imp = conn->dgram_stage_imp_streak[path];
  uint8_t edf = conn->dgram_stage_edf_streak[path];
  conn->dgram_stage_imp_streak[path] = d->imp_streak;
  conn->dgram_stage_edf_streak[path] = d->edf_streak;
  d->imp_streak = imp;
  d->edf_streak = edf;
  d->in_flight_pkt = true;
  d->drr_charge = transport_dgram_lane_charge(conn, len);
  return 0;
}

static bool wire_is_parity(const qlinq_wire_fec_header_t *hdr) {
  return (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) ||
         (hdr->data_symbols && hdr->symbol_index >= hdr->data_symbols);
}

static void qlinq_dgram_commit(quicly_datagram_scheduler_t *sched,
                               quicly_conn_t *quic, size_t path,
                               const quicly_datagram_packetized_t *records,
                               size_t count) {
  (void)sched;
  transport_conn_t *conn = *quicly_get_data(quic);
  if (!conn)
    return;
  for (size_t i = 0; i < count; i++) {
    size_t offset = staged_token_offset(conn, path, records[i].token);
    if (offset == SIZE_MAX || !staged_at(conn, offset)->in_flight_pkt)
      continue;
    transport_staged_dgram_t *d = staged_at(conn, offset);
    if (d->is_fec && d->has_sub_generation && d->data) {
      qlinq_wire_fec_header_t hdr;
      if (qlinq_wire_decode_fec_header(d->data, d->len, &hdr) ==
          QLINQ_WIRE_OK) {
        /* retire any prior entry for this token and preserve live slots */
        size_t pick = SIZE_MAX;
        for (size_t k = 0; k < TRANSPORT_RACK_RING_CAP; k++) {
          size_t idx = (conn->rack_ring_cursor + k) % TRANSPORT_RACK_RING_CAP;
          if (conn->rack_ring[idx].active &&
              conn->rack_ring[idx].token == d->token)
            conn->rack_ring[idx].active = false;
          if (pick == SIZE_MAX && !conn->rack_ring[idx].active)
            pick = idx;
        }
        if (pick != SIZE_MAX) {
          conn->rack_ring_cursor = (pick + 1U) % TRANSPORT_RACK_RING_CAP;
          conn->rack_ring[pick] =
              (transport_rack_inflight_t){.active = true,
                                          .is_parity = wire_is_parity(&hdr),
                                          .alias = hdr.alias,
                                          .symbol_index = hdr.symbol_index,
                                          .token = d->token,
                                          .sub_generation = d->sub_generation,
                                          .group_id = hdr.group_id,
                                          .object_id = hdr.object_id};
        }
      }
    }
    const transport_queued_datagram_meta_t *m = &d->meta;
    if ((m->active || d->deadline.has_finite_record || d->deadline.is_repair) &&
        records[i].packet_index < conn->packet_meta_count) {
      transport_egress_meta_t *out =
          &conn->packet_meta[records[i].packet_index];
      *out = (transport_egress_meta_t){
          .has_app_payload = true,
          .work_id = m->work_id,
          .peer_id = conn->id,
          .socket_incarnation = m->socket_incarnation,
          .uplink_id = m->active ? m->uplink_id : UINT8_MAX,
          .route_policy = m->route_policy,
          .reason = m->reason,
          .bytes = (uint32_t)d->len,
          .symbols = 1,
          .quic_path = path};
      /* Only the exclusive short-header packet can be discarded and rebuilt. */
      if (!records[i].first_byte_at && !records[i].has_stream_frames &&
          !records[i].has_other_datagram_frames) {
        out->deadline = d->deadline;
        out->cutoff_ns = staged_cutoff(conn, path, &d->deadline);
        if (d->is_fec && d->deadline.has_finite_record) {
          out->fec_data = d->data;
          d->data = NULL;
          out->fec_size = d->len;
        }
      }
    }
    remove_staged_datagram(conn, offset);
  }
  if (path < TRANSPORT_MAX_QUIC_PATHS && !conn->dgram_stage_path_counts[path])
    quicly_datagram_scheduler_notify(quic, path);
}

static void qlinq_dgram_abandon(quicly_datagram_scheduler_t *sched,
                                quicly_conn_t *quic, size_t path,
                                const quicly_datagram_packetized_t *records,
                                size_t count) {
  (void)sched;
  transport_conn_t *conn = *quicly_get_data(quic);
  if (!conn)
    return;
  for (size_t i = count; i > 0; --i) {
    size_t offset = staged_token_offset(conn, path, records[i - 1].token);
    if (offset == SIZE_MAX)
      continue;
    transport_staged_dgram_t *d = staged_at(conn, offset);
    if (d->in_flight_pkt) {
      conn->dgram_stage_imp_streak[path] = d->imp_streak;
      conn->dgram_stage_edf_streak[path] = d->edf_streak;
      d->in_flight_pkt = false;
      transport_dgram_lane_refund(conn, d->drr_charge);
      d->drr_charge = 0;
      for (size_t k = 0; k < TRANSPORT_RACK_RING_CAP; k++) {
        if (conn->rack_ring[k].active && conn->rack_ring[k].token == d->token) {
          conn->rack_ring[k].active = false;
          break;
        }
      }
    }
  }
}

static size_t qlinq_dgram_count(quicly_datagram_scheduler_t *sched,
                                quicly_conn_t *quic, size_t path) {
  (void)sched;
  const transport_conn_t *conn = *quicly_get_data(quic);
  return conn && path < TRANSPORT_MAX_QUIC_PATHS
             ? conn->dgram_stage_path_counts[path]
             : 0;
}

static void qlinq_dgram_discard(quicly_datagram_scheduler_t *sched,
                                quicly_conn_t *quic, size_t path) {
  (void)sched;
  transport_conn_t *conn = *quicly_get_data(quic);
  if (!conn || (path != SIZE_MAX && (path >= TRANSPORT_MAX_QUIC_PATHS ||
                                     !conn->dgram_stage_path_counts[path])))
    return;
  for (size_t i = 0; i < conn->dgram_stage_count;) {
    transport_staged_dgram_t *d = staged_at(conn, i);
    if (path == SIZE_MAX || d->quic_path == path) {
      if (d->in_flight_pkt)
        transport_dgram_lane_refund(conn, d->drr_charge);
      cancel_staged_datagram(conn, i);
    } else {
      i++;
    }
  }
  if (path == SIZE_MAX) {
    free(conn->dgram_stage);
    conn->dgram_stage = NULL;
    conn->dgram_stage_head = 0;
    memset(conn->rack_ring, 0, sizeof(conn->rack_ring));
  }
}

static void qlinq_dgram_on_acked(quicly_datagram_scheduler_t *sched,
                                 quicly_conn_t *quic, size_t path,
                                 uint64_t token, quicly_sentmap_event_t event) {
  (void)sched;
  (void)path;
  transport_conn_t *conn = *quicly_get_data(quic);
  if (!conn)
    return;
  if (event == QUICLY_SENTMAP_EVENT_PTO)
    return; /* probe timeout: packet is not declared lost yet */
  for (size_t i = 0; i < TRANSPORT_RACK_RING_CAP; i++) {
    transport_rack_inflight_t *slot = &conn->rack_ring[i];
    if (!slot->active || slot->token != token)
      continue;
    transport_rack_inflight_t entry = *slot;
    slot->active = false;
    if (event == QUICLY_SENTMAP_EVENT_LOST)
      transport_protocol_on_rack_loss(conn, entry.alias, entry.sub_generation,
                                      entry.group_id, entry.object_id,
                                      entry.symbol_index, entry.is_parity);
    return;
  }
}

static quicly_datagram_scheduler_t qlinq_datagram_scheduler = {
    .can_send = qlinq_dgram_can_send,
    .peek = qlinq_dgram_peek,
    .write = qlinq_dgram_write,
    .commit = qlinq_dgram_commit,
    .abandon = qlinq_dgram_abandon,
    .count_path = qlinq_dgram_count,
    .discard_path = qlinq_dgram_discard,
    .on_acked = qlinq_dgram_on_acked};

/* The low-level queue API has only the wire header. Preserve primary symbols
 * with unknown recovery policy, but allow expendable parity to be reclaimed. */
static transport_deadline_meta_t wire_importance(ptls_iovec_t datagram) {
  transport_deadline_meta_t deadline = {.importance_class =
                                            TRANSPORT_DGRAM_CRITICAL_CONTROL};
  qlinq_wire_fec_header_t hdr;
  if (datagram.base && datagram.len >= QLINQ_WIRE_FEC_COMPACT_BASE_SIZE &&
      qlinq_wire_decode_fec_header(datagram.base, datagram.len, &hdr) ==
          QLINQ_WIRE_OK) {
    deadline.is_parity = wire_is_parity(&hdr);
    deadline.evictable = deadline.is_parity;
    deadline.importance_class = transport_classify_object_importance(
        NULL, hdr.is_keyframe, hdr.priority, false, 0, NULL);
    deadline.origin_time_ns = hdr.origin_time_ns;
  }
  return deadline;
}

bool transport_queue_datagram_on_quic_path_meta(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, uint64_t work_id, qlinq_scheduler_reason_t reason,
    const qlinq_route_policy_t *policy) {
  return transport_queue_datagram_on_quic_path_deadline(
      conn, path_index, payload_limit, datagram, work_id, reason, policy,
      wire_importance(datagram));
}

/* Applications cannot consume slots reserved by timed FEC awaiting socket
 * writability. A retry returns that same record to the native queue. */
static ptrdiff_t datagram_slots(const transport_conn_t *conn, size_t path,
                                bool retry) {
  size_t cap = quicly_get_max_datagram_frames_path(conn->quic, path);
  size_t queued = quicly_get_num_datagram_frames_path(conn->quic, path);
  ptrdiff_t native_slots =
      (ptrdiff_t)(cap > PTRDIFF_MAX ? PTRDIFF_MAX : cap) - (ptrdiff_t)queued;
  ptrdiff_t stage_slots = QLINQ_DGRAM_STAGE_CAPACITY - conn->dgram_stage_count;
  if (!retry) {
    const transport_t *t = conn->transport;
    for (size_t i = 0; i < t->socket_count; ++i) {
      const transport_egress_t *egress = &t->sockets[i].egress;
      for (size_t j = 0; j < egress->count; ++j) {
        const transport_egress_meta_t *m =
            &egress->packets[(egress->head + j) % egress->capacity].meta;
        if (m->fec_size && m->peer_id == conn->id) {
          --stage_slots;
          if (m->quic_path == path)
            --native_slots;
        }
      }
    }
  }
  return native_slots < stage_slots ? native_slots : stage_slots;
}

static size_t protected_lower(const transport_conn_t *conn, size_t path,
                              uint8_t incoming) {
  uint8_t streak = conn->dgram_stage_imp_streak[path];
  if (streak < QLINQ_MAX_URGENT_STREAK)
    return SIZE_MAX;
  size_t first = SIZE_MAX, lower = SIZE_MAX;
  uint8_t highest = incoming;
  for (size_t i = 0; i < conn->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (d->quic_path != path || d->in_flight_pkt)
      continue;
    if (d->deadline.importance_class > highest) {
      highest = d->deadline.importance_class;
      lower = first;
    } else if (d->deadline.importance_class < highest && lower == SIZE_MAX) {
      lower = i;
    }
    if (first == SIZE_MAX)
      first = i;
  }
  return streak >= importance_guard(highest) ? lower : SIZE_MAX;
}

static size_t eviction_candidates(const transport_conn_t *conn, size_t path,
                                  uint8_t incoming, size_t *victim) {
  size_t count = 0, best = SIZE_MAX;
  size_t protected = protected_lower(conn, path, incoming);
  for (size_t i = 0; i < conn->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (i == protected || d->quic_path != path || d->in_flight_pkt ||
        !d->is_fec || !d->deadline.evictable ||
        d->deadline.importance_class >= incoming)
      continue;
    ++count;
    if (victim) {
      const transport_deadline_meta_t *b =
          best == SIZE_MAX ? NULL : &staged_at(conn, best)->deadline;
      if (!b || d->deadline.importance_class < b->importance_class ||
          (d->deadline.importance_class == b->importance_class &&
           d->deadline.is_parity >= b->is_parity))
        best = i;
    }
  }
  if (victim)
    *victim = best;
  return count;
}

size_t transport_conn_queued_ahead_for_class(const transport_conn_t *conn,
                                             size_t path, uint8_t incoming) {
  if (!conn || !conn->quic || path >= TRANSPORT_MAX_QUIC_PATHS)
    return 0;
  size_t total = quicly_get_num_datagram_frames_path(conn->quic, path);
  if (!incoming || !total)
    return total;
  size_t staged = conn->dgram_stage_path_counts[path];
  size_t ahead = total >= staged ? total - staged : 0;
  size_t protected = protected_lower(conn, path, incoming);
  for (size_t i = 0; i < conn->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (d->quic_path == path && (d->in_flight_pkt || i == protected ||
                                 d->deadline.importance_class >= incoming))
      ++ahead;
  }
  return ahead < total ? ahead : total;
}

size_t transport_datagram_payload_limit_for_class(transport_conn_t *conn,
                                                  size_t path, uint8_t incoming,
                                                  size_t *out_available) {
  if (out_available)
    *out_available = 0;
  if (!conn || !conn->quic || path >= TRANSPORT_MAX_QUIC_PATHS ||
      !quicly_is_path_available(conn->quic, path))
    return 0;
  quicly_path_stats_t stats;
  if (quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
      transport_path_is_suspect(&stats) || !native_path_socket(conn, path))
    return 0;
  ptrdiff_t slots = datagram_slots(conn, path, false);
  if (slots <= 0) {
    transport_flush_staged_datagrams(conn->transport, conn);
    slots = datagram_slots(conn, path, false);
  }
  if (incoming && (slots <= 0 || out_available))
    slots += (ptrdiff_t)eviction_candidates(conn, path, incoming, NULL);
  if (slots <= 0)
    return 0;
  size_t mtu = quicly_get_datagram_frame_mtu(conn->quic, path);
  if (mtu && out_available)
    *out_available = (size_t)slots;
  return mtu;
}

static bool make_stage_room(transport_conn_t *conn, size_t path,
                            uint8_t incoming, bool retry) {
  ptrdiff_t slots = datagram_slots(conn, path, retry);
  if (slots > 0)
    return true;
  size_t victim;
  size_t n = 1 + (size_t)(-slots);
  if (!incoming || eviction_candidates(conn, path, incoming, &victim) < n)
    return false;
  for (;;) {
    cancel_staged_datagram(conn, victim);
    ++conn->transport->stats.ep.dgrams_preempted_by_importance;
    if (--n == 0)
      return true;
    eviction_candidates(conn, path, incoming, &victim);
  }
}

static bool stage_datagram(transport_conn_t *conn, size_t path_index,
                           size_t payload_limit, ptls_iovec_t datagram,
                           uint64_t work_id, qlinq_scheduler_reason_t reason,
                           const qlinq_route_policy_t *policy,
                           transport_deadline_meta_t deadline, bool retry) {
  if (!conn || !conn->quic || path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      (!datagram.base && datagram.len != 0) || payload_limit == 0 ||
      datagram.len > payload_limit || datagram.len > UINT16_MAX)
    return false;
  size_t live_limit = quicly_get_datagram_frame_mtu(conn->quic, path_index);
  if (live_limit == 0 || datagram.len > live_limit)
    return false;
  qlinq_wire_fec_header_t header;
  bool is_fec = datagram.len >= QLINQ_WIRE_FEC_COMPACT_BASE_SIZE &&
                qlinq_wire_decode_fec_header(datagram.base, datagram.len,
                                             &header) == QLINQ_WIRE_OK;
  if (is_fec) {
    if (!deadline.origin_time_ns)
      deadline.origin_time_ns = header.origin_time_ns;
    if (!deadline.expires_at_ns && !deadline.has_finite_record &&
        !deadline.explicit_unlimited) {
      uint64_t budget = header.remaining_budget_us;
      if (budget == QLINQ_WIRE_BUDGET_EXPLICIT_NONE) {
        deadline.explicit_unlimited = true;
      } else if (budget == QLINQ_WIRE_BUDGET_EXPIRED) {
        deadline.expires_at_ns = 1;
      } else if (budget && header.send_time_ns) {
        uint64_t duration_ns = budget * UINT64_C(1000); /* 48-bit wire value */
        deadline.expires_at_ns = header.send_time_ns <= UINT64_MAX - duration_ns
                                     ? header.send_time_ns + duration_ns
                                     : UINT64_MAX;
      }
    }
    /* A compact deadline can be restamped in place only if the optional
     * budget field keeps its original width. */
    bool has_budget =
        deadline.expires_at_ns != 0 || deadline.explicit_unlimited;
    if (header.compact && (header.remaining_budget_us != 0) != has_budget)
      return false;
  }
  if (!is_fec) {
    deadline.importance_class = TRANSPORT_DGRAM_CRITICAL_CONTROL;
    deadline.evictable = false;
  } else if (deadline.is_repair) {
    deadline.importance_class = TRANSPORT_DGRAM_URGENT_REPAIR;
    deadline.evictable = false;
  }
  deadline.has_finite_record |= deadline.expires_at_ns != 0;
  transport_queued_datagram_meta_t meta = {0};
  if (work_id != 0 || deadline.has_finite_record || deadline.is_repair ||
      (policy && (policy->enabled || policy->tag))) {
    const transport_local_path_t *socket = native_path_socket(conn, path_index);
    if (!socket ||
        (policy && policy->enabled &&
         !conn->transport->drive_host.supports_egress_confinement) ||
        (policy && !qlinq_route_policy_allows_uplink(policy, socket->uplink_id,
                                                     socket->egress_confined)))
      return false;
    meta = (transport_queued_datagram_meta_t){.active = true,
                                              .socket_incarnation =
                                                  socket->incarnation,
                                              .uplink_id = socket->uplink_id,
                                              .reason = reason,
                                              .work_id = work_id,
                                              .bytes = datagram.len};
    if (policy)
      meta.route_policy = *policy;
  }
  if (!conn->dgram_stage) {
    conn->dgram_stage =
        calloc(QLINQ_DGRAM_STAGE_CAPACITY, sizeof(*conn->dgram_stage));
    if (!conn->dgram_stage)
      return false;
  }
  uint8_t *copy = NULL;
  if (datagram.len != 0) {
    copy = malloc(datagram.len);
    if (!copy)
      return false;
    memcpy(copy, datagram.base, datagram.len);
  }
  if (!make_stage_room(conn, path_index, deadline.importance_class, retry)) {
    free(copy);
    return false;
  }
  if (++conn->next_dgram_token == 0)
    conn->next_dgram_token++;
  uint64_t sub_generation = 0;
  bool has_sub_generation = false;
  if (is_fec) {
    moq_track_id_t track;
    if (transport_subscriptions_find_by_alias(&conn->send_subscriptions,
                                              header.alias, &track) == 0) {
      transport_track_profile_t profile =
          transport_get_track_profile(conn->transport, &track);
      const transport_subscription_state_t *sub =
          transport_subscriptions_get_state(&conn->send_subscriptions,
                                            header.alias);
      if (sub && profile.reactive_repair && profile.policy.rack_repair &&
          (profile.fec_enabled || profile.fec_rateless)) {
        sub_generation = sub->generation;
        has_sub_generation = true;
      }
    }
  }
  *staged_at(conn, conn->dgram_stage_count) =
      (transport_staged_dgram_t){.token = conn->next_dgram_token,
                                 .sub_generation = sub_generation,
                                 .deadline = deadline,
                                 .is_fec = is_fec,
                                 .has_sub_generation = has_sub_generation,
                                 .data = copy,
                                 .meta = meta,
                                 .quic_path = path_index,
                                 .len = (uint16_t)datagram.len};
  conn->dgram_stage_count++;
  if (deadline.has_finite_record)
    conn->dgram_finite_count++;
  conn->dgram_stage_path_counts[path_index]++;
  quicly_datagram_scheduler_notify(conn->quic, path_index);
  return true;
}

bool transport_queue_datagram_on_quic_path_deadline(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, uint64_t work_id, qlinq_scheduler_reason_t reason,
    const qlinq_route_policy_t *policy, transport_deadline_meta_t deadline) {
  return stage_datagram(conn, path_index, payload_limit, datagram, work_id,
                        reason, policy, deadline, false);
}

bool transport_queue_datagram_on_quic_path(transport_conn_t *conn,
                                           size_t path_index,
                                           size_t payload_limit,
                                           ptls_iovec_t datagram) {
  return transport_queue_datagram_on_quic_path_meta(
      conn, path_index, payload_limit, datagram, 0,
      QLINQ_SCHEDULER_REASON_INITIAL, NULL);
}

bool transport_queue_datagram_meta(transport_conn_t *conn, size_t path_index,
                                   ptls_iovec_t datagram, uint64_t work_id,
                                   qlinq_scheduler_reason_t reason,
                                   const qlinq_route_policy_t *policy) {
  transport_deadline_meta_t deadline = wire_importance(datagram);
  size_t limit = transport_datagram_payload_limit_for_class(
      conn, path_index, deadline.importance_class, NULL);
  return transport_queue_datagram_on_quic_path_deadline(
      conn, path_index, limit, datagram, work_id, reason, policy, deadline);
}

bool transport_queue_datagram(transport_conn_t *conn, size_t path_index,
                              ptls_iovec_t datagram) {
  return transport_queue_datagram_meta(conn, path_index, datagram, 0,
                                       QLINQ_SCHEDULER_REASON_INITIAL, NULL);
}

typedef struct {
  bool callback_active;
  bool external_active;
} scheduler_callback_guard_t;

static scheduler_callback_guard_t enter_scheduler_callback(transport_t *t) {
  scheduler_callback_guard_t prev = {
      .callback_active = t->scheduler_callback_active,
      .external_active =
          t->scheduler_external_active ? *t->scheduler_external_active : false};
  t->scheduler_callback_active = true;
  if (t->scheduler_external_active)
    *t->scheduler_external_active = true;
  return prev;
}

static void leave_scheduler_callback(transport_t *t,
                                     scheduler_callback_guard_t prev) {
  if (t->scheduler_external_active)
    *t->scheduler_external_active = prev.external_active;
  t->scheduler_callback_active = prev.callback_active;
}

void transport_scheduler_emit_outcome(
    transport_t *t, const qlinq_scheduler_outcome_t *outcome) {
  if (!t || !outcome || !t->has_scheduler_ops || !t->scheduler_ops.on_outcome)
    return;
  scheduler_callback_guard_t prev = enter_scheduler_callback(t);
  t->scheduler_ops.on_outcome(t->scheduler_user_data, t->scheduler_endpoint,
                              outcome);
  leave_scheduler_callback(t, prev);
}

qlinq_scheduler_result_t transport_scheduler_invoke_plan_datagram(
    transport_t *t, const qlinq_scheduler_datagram_input_t *input,
    qlinq_scheduler_datagram_plan_t *plan) {
  if (!t || !input || !plan || !t->has_scheduler_ops ||
      !t->scheduler_ops.plan_datagram)
    return QLINQ_SCHEDULER_DEFER;
  t->stats.ep.scheduler_invocations++;
  scheduler_callback_guard_t prev = enter_scheduler_callback(t);
  qlinq_scheduler_result_t res = t->scheduler_ops.plan_datagram(
      t->scheduler_user_data, t->scheduler_endpoint, input, plan);
  leave_scheduler_callback(t, prev);
  return res;
}

qlinq_scheduler_result_t transport_scheduler_invoke_select_reliable(
    transport_t *t, const qlinq_scheduler_reliable_input_t *input,
    qlinq_scheduler_reliable_plan_t *plan) {
  if (!t || !input || !plan || !t->has_scheduler_ops ||
      !t->scheduler_ops.select_reliable)
    return QLINQ_SCHEDULER_DEFER;
  t->stats.ep.scheduler_invocations++;
  scheduler_callback_guard_t prev = enter_scheduler_callback(t);
  qlinq_scheduler_result_t res = t->scheduler_ops.select_reliable(
      t->scheduler_user_data, t->scheduler_endpoint, input, plan);
  leave_scheduler_callback(t, prev);
  return res;
}

bool transport_wake_scheduler(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
    conn->admission_retry_at_ns = 0;
    conn->scheduler_retry_at_ms = 0;
    conn->scheduler_retry_pending = false;
  }
  t->send_backlog = true;
  return true;
}

static void wake_deferred_schedulers_on_state_change(transport_t *t) {
  if (!t)
    return;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->scheduler_retry_pending &&
        conn->scheduler_retry_at_ms == INT64_MAX) {
      conn->scheduler_retry_pending = false;
      conn->scheduler_retry_at_ms = 0;
    }
  }
}

static void copy_interface_name(char destination[64], const char *name) {
  if (!destination || !name)
    return;
  snprintf(destination, 64, "%s", name);
}

static int qlinq_path_is_eligible(quicly_path_scheduler_t *scheduler,
                                  quicly_conn_t *quic, size_t path_index) {
  (void)scheduler;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  quicly_path_stats_t stats;
  if (!conn || !conn->transport ||
      quicly_get_path_stats(quic, path_index, &stats) != 0)
    return 0;
  transport_t *t = conn->transport;
  for (size_t i = 0; i < t->socket_count; i++)
    if (transport_path_matches_local(&stats, &t->sockets[i].local_addr))
      return 1;
  return 0;
}

static void abandon_removed_paths(transport_conn_t *conn) {
  /* closing a socket must retire its QUIC paths and notify peer */
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        qlinq_path_is_eligible(NULL, conn->quic, path))
      continue;
    if (quicly_get_num_datagram_frames_path(conn->quic, path) != 0)
      quicly_discard_datagram_frames(conn->quic, path);
    if (!stats.abandoned &&
        quicly_abandon_path(conn->quic, stats.path_id,
                            QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0 &&
        conn->transport) {
      conn->transport->topology_generation++;
      wake_deferred_schedulers_on_state_change(conn->transport);
    }
  }
}

/* drop frames that no longer fit after MTU drop; 0 MTU means unavailable */
static void discard_oversized_datagrams(transport_conn_t *conn, size_t path) {
  if (!conn->dgram_stage_path_counts[path])
    return;
  size_t mtu = quicly_get_datagram_frame_mtu(conn->quic, path);
  if (!mtu)
    return;
  for (size_t i = 0; i < conn->dgram_stage_count;) {
    const transport_staged_dgram_t *d = staged_at(conn, i);
    if (d->quic_path == path && !d->in_flight_pkt && d->len > mtu)
      cancel_staged_datagram(conn, i);
    else
      i++;
  }
  if (!conn->dgram_stage_path_counts[path])
    quicly_datagram_scheduler_notify(conn->quic, path);
}

static void refresh_scheduler_paths(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  conn->scheduler_paths = (transport_path_mask_t){0};
  transport_flush_staged_datagrams(t, conn);
  bool has_datagrams = quicly_has_datagram_frames(conn->quic) != 0;
  /* The pinned QUIC API has no path iterator. Snapshot slot ownership once
   * before a service pass; each send batch refreshes only these paths' live
   * congestion and health state. Multiple remote paths may share one socket. */
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0)
      continue;
    size_t matched = transport_socket_for_source(t, &stats.local.sa);
    /* discard stale datagrams on unowned, abandoned, or suspect paths */
    if (has_datagrams &&
        (matched == SIZE_MAX || stats.abandoned ||
         transport_path_is_suspect(&stats)) &&
        quicly_get_num_datagram_frames_path(conn->quic, path) != 0)
      quicly_discard_datagram_frames(conn->quic, path);
    if (matched != SIZE_MAX && quicly_is_path_available(conn->quic, path)) {
      discard_oversized_datagrams(conn, path);
      transport_path_mask_set(&conn->scheduler_paths, path);
      conn->scheduler_sockets[path] = (uint8_t)matched;
    }
  }
}

/* quicly counts staged frames even when DRR or backpressure blocks pull */
static bool path_has_sendable_datagrams(transport_conn_t *conn, size_t path) {
  size_t total = quicly_get_num_datagram_frames_path(conn->quic, path);
  if (!total)
    return false;
  if (total > conn->dgram_stage_path_counts[path])
    return true; /* queued via quicly native API */
  return next_staged_datagram(
             conn, path, quicly_get_datagram_frame_mtu(conn->quic, path)) !=
         NULL;
}

static bool transport_conn_has_sendable_datagrams(transport_conn_t *conn) {
  if (!conn->dgram_stage_count)
    return quicly_has_datagram_frames(conn->quic) != 0;
  for (size_t path = transport_path_mask_next(&conn->scheduler_paths, 0);
       path != SIZE_MAX;
       path = transport_path_mask_next(&conn->scheduler_paths, path + 1U)) {
    if (path_has_sendable_datagrams(conn, path))
      return true;
  }
  return false;
}

static bool is_reliable_app_stream(const transport_conn_t *conn,
                                   const quicly_stream_t *stream) {
  return conn && stream && stream->stream_id >= 0 && stream != conn->stream;
}

static bool stream_allowed_on_uplink(const transport_conn_t *conn,
                                     const quicly_stream_t *stream,
                                     uint8_t uplink_id, bool egress_confined) {
  if (!is_reliable_app_stream(conn, stream))
    return true;
  const transport_stream_ctx_t *ctx = stream->data;
  if (!ctx)
    return true;
  return qlinq_route_policy_allows_uplink(&ctx->route_policy, uplink_id,
                                          egress_confined);
}

static bool is_scoped_stream(const transport_conn_t *conn,
                             const quicly_stream_t *stream) {
  if (!is_reliable_app_stream(conn, stream) || !stream->data)
    return false;
  const transport_stream_ctx_t *ctx = stream->data;
  return conn->transport->has_scheduler_ops || ctx->route_policy.enabled ||
         ctx->route_policy.tag != 0;
}

static bool stream_can_emit_on_current_send(const transport_conn_t *conn,
                                            const quicly_stream_t *stream) {
  if (!is_reliable_app_stream(conn, stream))
    return true;
  if (conn->pending_send_meta.has_app_payload &&
      conn->current_send_selected_stream != stream)
    return false;
  /* Native path schedulers may send without a QLINQ path selection. Only an
   * unscoped application stream can emit without that ownership context. */
  if (!conn->current_send_in_progress)
    return stream->data && !is_scoped_stream(conn, stream);
  if (!conn->current_send_allow_app_streams)
    return false;
  if (conn->current_send_selected_stream &&
      stream != conn->current_send_selected_stream)
    return false;
  return stream_allowed_on_uplink(conn, stream, conn->current_send_uplink_id,
                                  conn->current_send_egress_confined);
}

static bool stream_has_usable_path(const transport_conn_t *conn,
                                   const quicly_stream_t *stream) {
  if (!conn || !conn->transport || !conn->quic)
    return false;
  if (!is_reliable_app_stream(conn, stream))
    return true;
  const transport_t *t = conn->transport;
  if (conn->scheduler_retry_pending) {
    int64_t now_ms = transport_now_ms((transport_t *)t);
    if (conn->scheduler_retry_at_ms == INT64_MAX ||
        now_ms < conn->scheduler_retry_at_ms)
      return false;
  }
  const transport_stream_ctx_t *ctx = stream->data;
  if (!ctx || !ctx->route_policy.enabled)
    return true;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, path) ||
        quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        transport_path_is_suspect(&stats))
      continue;
    for (size_t physical = 0; physical < t->socket_count; physical++) {
      if (transport_path_matches_local(&stats,
                                       &t->sockets[physical].local_addr) &&
          qlinq_route_policy_allows_uplink(
              &ctx->route_policy, t->sockets[physical].uplink_id,
              t->sockets[physical].egress_confined))
        return true;
    }
  }
  return false;
}

static bool has_scoped_stream_work(const transport_conn_t *conn) {
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)conn->quic)->_default_scheduler;
  quicly_linklist_t *lists[] = {&sched->active, &sched->blocked};
  for (size_t i = 0; i < 2; i++)
    for (quicly_linklist_t *node = lists[i]->next; node != lists[i];
         node = node->next)
      if (is_scoped_stream(conn, pending_stream(node)))
        return true;
  return false;
}

static int qlinq_stream_scheduler_can_send(quicly_stream_scheduler_t *self,
                                           quicly_conn_t *quic,
                                           int conn_is_saturated) {
  if (!quicly_default_stream_scheduler.can_send(self, quic, conn_is_saturated))
    return 0;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  if (!conn)
    return 1;
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)quic)->_default_scheduler;
  for (quicly_linklist_t *node = sched->active.next; node != &sched->active;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if (conn->current_send_in_progress) {
      if (stream_can_emit_on_current_send(conn, stream))
        return 1;
    } else {
      if (stream_has_usable_path(conn, stream))
        return 1;
    }
  }
  return 0;
}

static void link_stream_tail(struct st_quicly_default_scheduler_state_t *sched,
                             quicly_stream_t *stream, int conn_is_blocked) {
  if (!quicly_linklist_is_linked(
          &stream->_send_aux.pending_link.default_scheduler)) {
    quicly_linklist_t *slot = &sched->active;
    if (conn_is_blocked && !quicly_stream_can_send(stream, 0))
      slot = &sched->blocked;
    quicly_linklist_insert(slot->prev,
                           &stream->_send_aux.pending_link.default_scheduler);
  }
}

static quicly_error_t
qlinq_stream_scheduler_do_send(quicly_stream_scheduler_t *self,
                               quicly_conn_t *quic, quicly_send_context_t *s) {
  (void)self;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)quic)->_default_scheduler;
  int conn_is_blocked = quicly_is_blocked(quic);
  quicly_error_t ret = 0;

  if (!conn_is_blocked)
    quicly_linklist_insert_list(&sched->active, &sched->blocked);

  quicly_linklist_t *node = sched->active.next;
  while (quicly_can_send_data(quic, s) && node != &sched->active) {
    quicly_stream_t *stream = pending_stream(node);
    quicly_linklist_t *next_node = node->next;

    if (conn && !stream_can_emit_on_current_send(conn, stream)) {
      node = next_node;
      continue;
    }

    quicly_linklist_unlink(&stream->_send_aux.pending_link.default_scheduler);
    if (conn_is_blocked && !quicly_stream_can_send(stream, 0)) {
      quicly_linklist_insert(sched->blocked.prev,
                             &stream->_send_aux.pending_link.default_scheduler);
      node = next_node;
      continue;
    }

    if ((ret = quicly_send_stream(stream, s)) != 0) {
      if (ret == QUICLY_ERROR_SENDBUF_FULL) {
        assert(quicly_stream_can_send(stream, 1));
        link_stream_tail(sched, stream, conn_is_blocked);
      }
      break;
    }
    if (is_scoped_stream(conn, stream)) {
      const transport_stream_ctx_t *ctx = stream->data;
      size_t physical = conn->current_send_path < TRANSPORT_MAX_QUIC_PATHS
                            ? conn->scheduler_sockets[conn->current_send_path]
                            : SIZE_MAX;
      uint64_t incarnation =
          physical < conn->transport->socket_count
              ? conn->transport->sockets[physical].incarnation
              : 0;
      conn->current_send_selected_stream = stream;
      conn->pending_send_meta =
          (transport_egress_meta_t){.has_app_payload = true,
                                    .peer_id = conn->id,
                                    .work_id = ctx->work_id,
                                    .route_policy = ctx->route_policy,
                                    .uplink_id = conn->current_send_uplink_id,
                                    .socket_incarnation = incarnation};
    }
    conn_is_blocked = quicly_is_blocked(quic);
    if (quicly_stream_can_send(stream, 1))
      link_stream_tail(sched, stream, conn_is_blocked);

    node = sched->active.next;
  }
  return ret;
}

static void qlinq_stream_scheduler_update_state(quicly_stream_scheduler_t *self,
                                                quicly_stream_t *stream) {
  quicly_default_stream_scheduler.update_state(self, stream);
}

static quicly_stream_scheduler_t qlinq_stream_scheduler = {
    .can_send = qlinq_stream_scheduler_can_send,
    .do_send = qlinq_stream_scheduler_do_send,
    .update_state = qlinq_stream_scheduler_update_state};

static quicly_error_t send_on_path_scoped(transport_conn_t *conn,
                                          quicly_send_context_t *send_context,
                                          size_t path, bool allow_app_streams,
                                          quicly_stream_t *selected_stream,
                                          size_t *packets_sent) {
  transport_t *t = conn->transport;
  size_t physical = conn->scheduler_sockets[path];
  conn->current_send_in_progress = true;
  conn->current_send_path = path;
  conn->current_send_uplink_id =
      physical < t->socket_count ? t->sockets[physical].uplink_id : UINT8_MAX;
  conn->current_send_egress_confined =
      physical < t->socket_count && t->sockets[physical].egress_confined;
  conn->current_send_allow_app_streams = allow_app_streams;
  conn->current_send_selected_stream = selected_stream;

  conn->pending_send_meta =
      (transport_egress_meta_t){.peer_id = conn->id, .uplink_id = UINT8_MAX};
  quicly_error_t ret =
      quicly_send_on_path(conn->quic, send_context, path, packets_sent);
  if (ret != 0 || *packets_sent == 0)
    conn->pending_send_meta =
        (transport_egress_meta_t){.peer_id = conn->id, .uplink_id = UINT8_MAX};
  conn->current_send_in_progress = false;
  conn->current_send_path = SIZE_MAX;
  conn->current_send_uplink_id = UINT8_MAX;
  conn->current_send_egress_confined = false;
  conn->current_send_allow_app_streams = false;
  conn->current_send_selected_stream = NULL;
  return ret;
}

static bool send_staged_datagrams(transport_conn_t *conn,
                                  quicly_send_context_t *send_context,
                                  quicly_error_t *out_ret) {
  quicly_conn_t *quic = conn->quic;
  transport_t *t = conn->transport;
  if (!quicly_has_datagram_frames(quic))
    return false;
  size_t first = conn->feedback_path % TRANSPORT_MAX_QUIC_PATHS;
  for (size_t offset = 0; offset < TRANSPORT_MAX_QUIC_PATHS; offset++) {
    size_t path = (first + offset) % TRANSPORT_MAX_QUIC_PATHS;
    if (!transport_path_mask_test(&conn->scheduler_paths, path) ||
        !path_has_sendable_datagrams(conn, path) ||
        !quicly_is_path_available(quic, path))
      continue;
    size_t datagram_physical = conn->scheduler_sockets[path];
    if (datagram_physical < t->socket_count &&
        !transport_egress_can_accept(&t->sockets[datagram_physical].egress, 64U,
                                     64U * 1500U))
      continue;
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(quic, path, &stats) != 0)
      continue;
    if (stats.abandoned || transport_path_is_suspect(&stats)) {
      quicly_discard_datagram_frames(quic, path);
      continue;
    }
    size_t packets_sent = 0;
    quicly_error_t ret = send_on_path_scoped(conn, send_context, path, false,
                                             NULL, &packets_sent);
    if (ret != 0) {
      *out_ret = ret;
      return true;
    }
    if (packets_sent != 0) {
      conn->feedback_path = (path + 1U) % TRANSPORT_MAX_QUIC_PATHS;
      *out_ret = 0;
      return true;
    }
  }
  return false;
}

static bool schedule_reliable_with_plugin(
    transport_conn_t *conn, quicly_send_context_t *send_context,
    struct st_quicly_default_scheduler_state_t *sched, const size_t *quic_paths,
    const path_t *paths, size_t count, bool *allow_app_streams,
    bool *feedback_only, quicly_error_t *out_ret) {
  transport_t *t = conn->transport;
  quicly_conn_t *quic = conn->quic;
  int64_t now_ms = transport_now_ms(t);
  if (conn->scheduler_retry_pending &&
      conn->scheduler_retry_at_ms != INT64_MAX &&
      now_ms >= conn->scheduler_retry_at_ms) {
    conn->scheduler_retry_pending = false;
    conn->scheduler_retry_at_ms = 0;
  }
  if (conn->scheduler_retry_pending) {
    *allow_app_streams = false;
    *feedback_only = true;
    return false;
  }

  size_t rel_count =
      count < QLINQ_MAX_QUIC_PATHS ? count : QLINQ_MAX_QUIC_PATHS;
  qlinq_scheduler_path_t rel_paths[QLINQ_MAX_QUIC_PATHS];
  memset(rel_paths, 0, sizeof(rel_paths));
  for (size_t p = 0; p < rel_count; p++) {
    size_t qpath = quic_paths[p];
    size_t physical = conn->scheduler_sockets[qpath];
    if (physical >= t->socket_count)
      continue;
    rel_paths[p] =
        transport_scheduler_reliable_path(conn, physical, qpath, &paths[p]);
  }

  qlinq_scheduler_reliable_work_t rel_work[QLINQ_MAX_RELIABLE_WORK];
  quicly_stream_t *work_streams[QLINQ_MAX_RELIABLE_WORK];
  size_t work_count = 0;
  for (quicly_linklist_t *node = sched->active.next;
       node != &sched->active && work_count < QLINQ_MAX_RELIABLE_WORK;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if (!is_reliable_app_stream(conn, stream))
      continue;
    transport_stream_ctx_t *ctx = stream->data;
    if (!ctx)
      continue;
    transport_path_mask_t eligible = {0};
    for (size_t p = 0; p < rel_count; p++) {
      if (rel_paths[p].active && qlinq_route_policy_allows_uplink(
                                     &ctx->route_policy, rel_paths[p].uplink_id,
                                     rel_paths[p].egress_confined))
        transport_path_mask_set(&eligible, quic_paths[p]);
    }
    transport_path_mask_t selected =
        transport_sched_select_paths(t, conn, &eligible, (uint64_t)now_ms);
    uint32_t allowed_mask = 0;
    for (size_t p = 0; p < rel_count; p++) {
      if (transport_path_mask_test(&selected, quic_paths[p]))
        allowed_mask |= UINT32_C(1) << p;
    }
    /* skip ineligible streams so they cannot hide runnable streams */
    if (allowed_mask == 0 ||
        !quicly_stream_can_send(stream, !quicly_is_blocked(quic)))
      continue;
    if (ctx->work_id == 0)
      ctx->work_id = transport_next_work_id(t);
    uint64_t written = ctx->streambuf.egress.bytes_written;
    uint64_t sent = stream->sendstate.size_inflight;
    uint64_t acked = stream->sendstate.acked.ranges[0].end;
    rel_work[work_count] = (qlinq_scheduler_reliable_work_t){
        .work_id = ctx->work_id,
        .content_type = (qlinq_content_type_t)ctx->track_id.type,
        .priority = ctx->priority,
        .unsent_bytes = written > sent ? (size_t)(written - sent) : 0U,
        .inflight_bytes = sent > acked ? (size_t)(sent - acked) : 0U,
        .route_policy = ctx->route_policy,
        .allowed_path_mask = allowed_mask};
    snprintf(rel_work[work_count].stream_name,
             sizeof(rel_work[work_count].stream_name), "%s",
             ctx->track_id.name);
    work_streams[work_count] = stream;
    work_count++;
  }

  if (work_count == 0)
    return false;

  qlinq_scheduler_reliable_input_t rel_input = {.peer_id = conn->id,
                                                .topology_generation =
                                                    t->topology_generation,
                                                .work = rel_work,
                                                .work_count = work_count,
                                                .paths = rel_paths,
                                                .path_count = rel_count};
  qlinq_scheduler_reliable_plan_t rel_plan = {0};
  for (size_t w = 0; w < work_count; w++) {
    if (rel_work[w].allowed_path_mask != 0) {
      size_t p = (size_t)__builtin_ctz(rel_work[w].allowed_path_mask);
      rel_plan.work_id = rel_work[w].work_id;
      rel_plan.path_token = rel_paths[p].path_token;
      break;
    }
  }
  qlinq_scheduler_result_t res =
      transport_scheduler_invoke_select_reliable(t, &rel_input, &rel_plan);
  if (res == QLINQ_SCHEDULER_USE_DEFAULT) {
    *allow_app_streams = true;
    return false;
  }
  if (res == QLINQ_SCHEDULER_DEFER) {
    t->stats.ep.scheduler_defers++;
    conn->scheduler_retry_pending = true;
    conn->scheduler_retry_at_ms =
        rel_plan.retry_after_ms == 0
            ? INT64_MAX
            : ((uint64_t)rel_plan.retry_after_ms >
                       (uint64_t)(INT64_MAX - now_ms)
                   ? INT64_MAX
                   : now_ms + (int64_t)rel_plan.retry_after_ms);
    *allow_app_streams = false;
    *feedback_only = true;
    return false;
  }
  if (res == QLINQ_SCHEDULER_COMMIT &&
      transport_scheduler_validate_reliable_plan(&t->scheduler_ops, &rel_input,
                                                 &rel_plan)) {
    t->stats.ep.scheduler_commits++;
    quicly_stream_t *selected_stream = NULL;
    for (size_t w = 0; w < work_count; w++) {
      if (rel_work[w].work_id == rel_plan.work_id) {
        selected_stream = work_streams[w];
        break;
      }
    }
    size_t selected_p = 0;
    for (size_t p = 0; p < rel_count; p++) {
      if (rel_paths[p].path_token == rel_plan.path_token) {
        selected_p = p;
        break;
      }
    }
    transport_stream_ctx_t *sel_ctx =
        selected_stream ? selected_stream->data : NULL;
    size_t before_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
    size_t packets_sent = 0;
    *out_ret = send_on_path_scoped(conn, send_context, quic_paths[selected_p],
                                   true, selected_stream, &packets_sent);
    size_t after_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
    if (sel_ctx && after_bytes > before_bytes)
      emit_scheduler_outcome(
          t, QLINQ_SCHEDULER_OUTCOME_COMMITTED, rel_plan.work_id, conn->id,
          rel_paths[selected_p].uplink_id, sel_ctx->route_policy.tag,
          packets_sent, after_bytes - before_bytes);
    return true;
  }
  t->stats.ep.scheduler_validation_errors++;
  *allow_app_streams = false;
  *feedback_only = true;
  return false;
}

static quicly_error_t
qlinq_path_scheduler_send(quicly_path_scheduler_t *scheduler,
                          quicly_conn_t *quic,
                          quicly_send_context_t *send_context) {
  (void)scheduler;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  if (!conn || !conn->transport)
    return 0;
  transport_t *t = conn->transport;

  /* datagram publication already assigned a QUIC path; drain runnable paths */
  quicly_error_t staged_ret = 0;
  if (send_staged_datagrams(conn, send_context, &staged_ret))
    return staged_ret;

  size_t quic_paths[TRANSPORT_MAX_QUIC_PATHS];
  size_t throttled_paths[TRANSPORT_MAX_QUIC_PATHS];
  path_t paths[TRANSPORT_MAX_QUIC_PATHS];
  uint32_t path_prios[TRANSPORT_MAX_QUIC_PATHS];
  size_t count = 0;
  size_t throttled_count = 0;
  uint64_t now_ns = transport_now_ns(t);
  uint64_t rate_retry_ns = 0;
  bool has_datagrams = transport_conn_has_sendable_datagrams(conn);
  bool feedback_only = !quicly_has_pending_stream_data(quic) && !has_datagrams;
  if (!feedback_only)
    conn->rate_retry_at_ns = 0;
  size_t symbol_size = 0;
  if (!feedback_only) {
    symbol_size = transport_connection_datagram_symbol_size(conn);
    if (symbol_size == 0)
      symbol_size = 1200;
  }

  /* lone path must still send ACKs and PTO probes */
  bool multiple_paths =
      transport_path_mask_has_multiple(&conn->scheduler_paths);
  for (size_t path = transport_path_mask_next(&conn->scheduler_paths, 0);
       path != SIZE_MAX;
       path = transport_path_mask_next(&conn->scheduler_paths, path + 1U)) {
    size_t physical = conn->scheduler_sockets[path];
    if (physical < t->socket_count &&
        !transport_egress_can_accept(&t->sockets[physical].egress, 64U,
                                     64U * 1500U))
      continue;
    if (!quicly_is_path_available(quic, path))
      continue;
    quicly_path_stats_t stats;
    bool have_stats = quicly_get_path_stats(quic, path, &stats) == 0;
    if (multiple_paths && have_stats && transport_path_is_suspect(&stats))
      continue;
    /* Feedback uses round-robin selection, so congestion-derived scores do
     * not influence its ordering. Keep the same owned, available, healthy
     * candidates without calculating estimates. */
    if (feedback_only) {
      quic_paths[count] = path;
      path_prios[count++] = 0;
      continue;
    }
    if (!have_stats)
      continue;
    qlinq_uplink_policy_t up =
        physical < t->socket_count
            ? transport_socket_uplink_policy(t, &t->sockets[physical])
            : (qlinq_uplink_policy_t){0};
    if (up.max_bytes_per_second > 0 && physical < t->socket_count) {
      size_t wire_need = symbol_size + 64U;
      size_t rate_avail =
          transport_egress_rate_available(&t->sockets[physical].egress, now_ns);
      if (rate_avail < wire_need) {
        uint64_t retry_ns = transport_egress_wait_for_bytes_ns(
            &t->sockets[physical].egress, now_ns, wire_need);
        if (retry_ns && (!conn->admission_retry_at_ns ||
                         retry_ns < conn->admission_retry_at_ns))
          conn->admission_retry_at_ns = retry_ns;
        if (retry_ns && (!rate_retry_ns || retry_ns < rate_retry_ns))
          rate_retry_ns = retry_ns;
        throttled_paths[throttled_count++] = path;
        continue;
      }
    }
    const transport_conn_path_t *physical_path =
        transport_conn_slot_for_native(conn, physical, path);
    fp_t relative_owd =
        physical_path->owd_initialized && physical_path->telemetry_path == path
            ? physical_path->latest_owd_fp
            : 0;
    path_t sample = transport_path_estimate(
        &stats, quicly_get_num_datagram_frames_path(quic, path),
        t->sockets[physical].egress.bytes, symbol_size, relative_owd);
    bool measured = physical_path->measurement.initialized &&
                    physical_path->measurement.quic_path == path;
    sample.p = transport_path_recent_loss(measured ? &physical_path->measurement
                                                   : NULL);
    const path_state_t *state = &physical_path->state;
    if (state->initialized && (physical_path->state_overridden || measured)) {
      /* Delivery-rate EWMA is demand-limited when this path has been
       * underused. Keep the live cwnd / RTT rate for stream scheduling, while
       * retaining conservative history for latency, loss, and queued work. */
      if (state->l_ewma > sample.l)
        sample.l = state->l_ewma;
      if (state->p_ewma > sample.p)
        sample.p = state->p_ewma;
      if (state->q_ewma > sample.q)
        sample.q = state->q_ewma;
    }
    /* Estimate forward-flight pressure using the same symmetric RTT/2
     * assumption as latency; unacknowledged bytes also span the ACK return
     * trip. Quicly still enforces the full congestion window. */
    size_t in_flight = stats.bytes_in_flight / (2 * symbol_size) +
                       (stats.bytes_in_flight % (2 * symbol_size) != 0);
    sample.q = in_flight > FP_SAFE_WHOLE - sample.q ? FP_SAFE_WHOLE
                                                    : sample.q + in_flight;
    /* Quicly emits at most one path per send call.  A stream call can consume
     * a small packet batch, so account for that whole batch when comparing
     * completion times; otherwise each decision charges one packet then sends
     * several and flattens heterogeneous-link scheduling. */
    size_t batch = has_datagrams ? 1U : QLINQ_STREAM_MULTIPATH_SEND_BATCH;
    if (batch > 1U) {
      size_t additional = batch - 1U;
      sample.q = additional > FP_SAFE_WHOLE - sample.q ? FP_SAFE_WHOLE
                                                       : sample.q + additional;
    }
    if (up.max_bytes_per_second > 0) {
      size_t wire_sym = symbol_size + 64U;
      double cap_pps = (double)up.max_bytes_per_second / (double)wire_sym;
      if (cap_pps > (double)FP_SAFE_WHOLE)
        cap_pps = (double)FP_SAFE_WHOLE;
      fp_t fp_cap = FP_FROM_FLOAT((float)cap_pps);
      if (fp_cap < 1)
        fp_cap = 1;
      if (sample.b > fp_cap)
        sample.b = fp_cap;
    }
    quic_paths[count] = path;
    path_prios[count] = up.priority;
    paths[count++] = sample;
  }
  if (count == 0) {
    if (!feedback_only && rate_retry_ns > now_ns)
      conn->rate_retry_at_ns = rate_retry_ns;
    if (throttled_count == 0)
      return 0;
    /* keep QUIC ACKs and control frames eligible while app stream data waits
     * for rate-limit refill */
    for (size_t i = 0; i < throttled_count; i++) {
      quic_paths[i] = throttled_paths[i];
      path_prios[i] = 0;
    }
    count = throttled_count;
    feedback_only = true;
  }

  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)quic)->_default_scheduler;
  if (!quicly_is_blocked(quic))
    quicly_linklist_insert_list(&sched->active, &sched->blocked);

  bool has_control_stream = false;
  bool has_app_streams = false;
  quicly_stream_t *head_app_stream = NULL;
  for (quicly_linklist_t *node = sched->active.next; node != &sched->active;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if (!is_reliable_app_stream(conn, stream)) {
      has_control_stream = true;
    } else {
      has_app_streams = true;
      if (!head_app_stream &&
          quicly_stream_can_send(stream, !quicly_is_blocked(quic))) {
        for (size_t p = 0; p < count; p++) {
          size_t physical = conn->scheduler_sockets[quic_paths[p]];
          if (physical < t->socket_count &&
              stream_allowed_on_uplink(conn, stream,
                                       t->sockets[physical].uplink_id,
                                       t->sockets[physical].egress_confined)) {
            head_app_stream = stream;
            break;
          }
        }
      }
    }
  }

  bool allow_app_streams = !feedback_only;
  if (has_control_stream &&
      (conn->scheduler_retry_pending ||
       (t->has_scheduler_ops &&
        transport_scheduler_supports_track(&t->scheduler_ops,
                                           QLINQ_DELIVERY_RELIABLE)))) {
    allow_app_streams = false;
  } else if (!feedback_only && has_app_streams && !has_control_stream &&
             t->has_scheduler_ops &&
             transport_scheduler_supports_track(&t->scheduler_ops,
                                                QLINQ_DELIVERY_RELIABLE)) {
    quicly_error_t plugin_ret = 0;
    if (schedule_reliable_with_plugin(conn, send_context, sched, quic_paths,
                                      paths, count, &allow_app_streams,
                                      &feedback_only, &plugin_ret))
      return plugin_ret;
  }

  /* reliable streams recover with QUIC retransmission; select by expected cost
   */
  size_t feedback_start = conn->feedback_path % count;
  transport_path_mask_t head_disallowed_paths = {0};
  /* A mixed batch can carry control and the head application stream on a
   * route-permitted standby. The second pass leaves control free to use any
   * remaining path when the head stream cannot make progress. */
  if (!feedback_only && allow_app_streams && head_app_stream) {
    transport_path_mask_t eligible = {0};
    for (size_t p = 0; p < count; p++) {
      size_t physical = conn->scheduler_sockets[quic_paths[p]];
      if (physical < t->socket_count &&
          stream_allowed_on_uplink(conn, head_app_stream,
                                   t->sockets[physical].uplink_id,
                                   t->sockets[physical].egress_confined))
        transport_path_mask_set(&eligible, quic_paths[p]);
    }
    transport_path_mask_t selected = transport_sched_select_paths(
        t, conn, &eligible, (uint64_t)transport_now_ms(t));
    for (size_t p = 0; p < count; p++) {
      if (!transport_path_mask_test(&selected, quic_paths[p]))
        transport_path_mask_set(&head_disallowed_paths, p);
    }
  }

  transport_path_mask_t attempted_paths = head_disallowed_paths;
  quicly_stream_t *target_stream =
      !feedback_only && allow_app_streams ? head_app_stream : NULL;
  for (size_t pass = 0; pass < 2; pass++) {
    for (size_t attempt = 0; attempt < count; attempt++) {
      size_t index = SIZE_MAX;
      if (feedback_only) {
        index = (feedback_start + attempt) % count;
      } else {
        while (index == SIZE_MAX) {
          bool found_prio = false;
          uint32_t best_prio = 0;
          for (size_t p = 0; p < count; p++) {
            if (!transport_path_mask_test(&attempted_paths, p) &&
                (!found_prio || path_prios[p] < best_prio)) {
              best_prio = path_prios[p];
              found_prio = true;
            }
          }
          if (!found_prio)
            break;
          transport_path_mask_t tier_excluded = attempted_paths;
          for (size_t p = 0; p < count; p++) {
            if (path_prios[p] != best_prio)
              transport_path_mask_set(&tier_excluded, p);
          }
          index = transport_stream_select_path(paths, count, &tier_excluded);
          if (index == SIZE_MAX) {
            /* preferred tier is unusable; mark it attempted and try next tier
             */
            for (size_t p = 0; p < count; p++) {
              if (path_prios[p] == best_prio)
                transport_path_mask_set(&attempted_paths, p);
            }
          }
        }
      }
      if (index == SIZE_MAX)
        break;
      transport_path_mask_set(&attempted_paths,
                              index); /* do not retry an empty send path */
      transport_stream_ctx_t *sel_ctx =
          target_stream ? target_stream->data : NULL;
      size_t before_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
      size_t packets_sent = 0;
      bool send_app =
          allow_app_streams &&
          (target_stream || transport_sched_path_is_schedulable(
                                conn, quic_paths[index], transport_now_ms(t)));
      quicly_error_t ret =
          send_on_path_scoped(conn, send_context, quic_paths[index], send_app,
                              target_stream, &packets_sent);
      if (ret != 0)
        return ret;
      size_t after_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
      if (sel_ctx && after_bytes > before_bytes) {
        size_t physical = conn->scheduler_sockets[quic_paths[index]];
        uint8_t uplink_id = physical < t->socket_count
                                ? t->sockets[physical].uplink_id
                                : UINT8_MAX;
        emit_scheduler_outcome(t, QLINQ_SCHEDULER_OUTCOME_COMMITTED,
                               sel_ctx->work_id, conn->id, uplink_id,
                               sel_ctx->route_policy.tag, packets_sent,
                               after_bytes - before_bytes);
      }
      if (packets_sent != 0) {
        if (feedback_only)
          conn->feedback_path = (index + 1U) % count;
        return 0;
      }
    }
    if (feedback_only ||
        transport_path_mask_next(&head_disallowed_paths, 0) == SIZE_MAX)
      break;
    attempted_paths = (transport_path_mask_t){0};
    for (size_t i = 0; i < count; i++)
      if (!transport_path_mask_test(&head_disallowed_paths, i))
        transport_path_mask_set(&attempted_paths, i);
    target_stream = NULL;
  }
  if (!feedback_only && rate_retry_ns > now_ns)
    conn->rate_retry_at_ns = rate_retry_ns;
  return 0;
}

static quicly_path_scheduler_t qlinq_path_scheduler = {
    .do_send = qlinq_path_scheduler_send,
    .is_path_eligible = qlinq_path_is_eligible};

static void set_address_port(struct sockaddr_storage *address, uint16_t port) {
  if (address->ss_family == AF_INET)
    ((struct sockaddr_in *)address)->sin_port = htons(port);
  else
    ((struct sockaddr_in6 *)address)->sin6_port = htons(port);
}

static bool parse_address(const char *host, uint16_t port,
                          struct sockaddr_storage *address, socklen_t *length) {
  memset(address, 0, sizeof(*address));
  void *ip;
  if (strchr(host, ':')) {
    address->ss_family = AF_INET6;
    ip = &((struct sockaddr_in6 *)address)->sin6_addr;
    *length = sizeof(struct sockaddr_in6);
  } else {
    address->ss_family = AF_INET;
    ip = &((struct sockaddr_in *)address)->sin_addr;
    *length = sizeof(struct sockaddr_in);
  }
  set_address_port(address, port);
  return inet_pton(address->ss_family, host, ip) == 1;
}

static void close_local_path(transport_local_path_t *socket) {
  if (socket->owner && socket->drive_id) {
    transport_t *t = socket->owner;
    transport_drive_path_t path = transport_local_path_info(socket);
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
  }
  transport_egress_destroy(&socket->egress);
  *socket = (transport_local_path_t){
      .egress_id = -1, .uplink_id = UINT8_MAX, .remote_index = SIZE_MAX};
}

static ssize_t submit_to_host(void *context, int fd,
                              const struct sockaddr *destination,
                              socklen_t destination_len,
                              const struct sockaddr *source, uint32_t ifindex,
                              const struct iovec *datagrams, size_t count,
                              size_t gso, uint8_t ecn) {
  transport_t *t = context;
  for (size_t i = 0; i < t->socket_count; i++)
    if (t->sockets[i].egress_id == fd) {
      const transport_local_path_t *socket = &t->sockets[i];
      transport_drive_path_t path = transport_local_path_info(socket);
      if (!source || source->sa_family == AF_UNSPEC)
        source = (const struct sockaddr *)&path.local;
      if (ifindex == 0)
        ifindex = path.interface_index;
      if (path.restrict_egress &&
          (!path.egress_confined || ifindex == 0 ||
           (path.interface_index != 0 && ifindex != path.interface_index) ||
           transport_address_is_wildcard(source))) {
        errno = ENETUNREACH;
        return -1;
      }
      t->host_callback_active = true;
      ssize_t n = t->drive_host.send(t->drive_host.context, &path, source,
                                     destination, destination_len, ifindex, ecn,
                                     gso, datagrams, count);
      t->host_callback_active = false;
      return n;
    }
  errno = ENODEV;
  return -1;
}

static transport_conn_t *egress_connection(transport_t *t, uint32_t id) {
  for (size_t i = 0; i < transport_connection_count(t); i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->id == id)
      return conn;
  }
  return NULL;
}

static int restage_retained_fec(void *context,
                                const transport_egress_meta_t *meta) {
  transport_t *t = context;
  transport_conn_t *conn = egress_connection(t, meta->peer_id);
  if (!conn || !conn->quic)
    return -1;
  quicly_path_stats_t stats;
  const transport_local_path_t *socket =
      native_path_socket_stats(conn, meta->quic_path, &stats);
  if (!socket || socket->incarnation != meta->socket_incarnation ||
      !quicly_is_path_available(conn->quic, meta->quic_path) ||
      transport_path_is_suspect(&stats))
    return -1;
  if (t->drive_host.writable) {
    transport_drive_path_t path = transport_local_path_info(socket);
    t->host_callback_active = true;
    bool writable = t->drive_host.writable(t->drive_host.context, &path);
    t->host_callback_active = false;
    if (!writable)
      return 0;
  }
  if (meta->fec_data) {
    qlinq_wire_fec_header_t hdr;
    if (qlinq_wire_decode_fec_header(meta->fec_data, meta->fec_size, &hdr) ==
        QLINQ_WIRE_OK) {
      /* retire original EAGAIN-dropped token so loss is not double-counted */
      for (size_t k = 0; k < TRANSPORT_RACK_RING_CAP; k++) {
        transport_rack_inflight_t *slot = &conn->rack_ring[k];
        if (slot->active && slot->alias == hdr.alias &&
            slot->group_id == hdr.group_id &&
            slot->object_id == hdr.object_id &&
            slot->symbol_index == hdr.symbol_index) {
          slot->active = false;
          break;
        }
      }
    }
  }
  size_t limit = quicly_get_datagram_frame_mtu(conn->quic, meta->quic_path);
  return stage_datagram(conn, meta->quic_path, limit,
                        ptls_iovec_init(meta->fec_data, meta->fec_size),
                        meta->work_id, meta->reason, &meta->route_policy,
                        meta->deadline, true)
             ? 1
             : -1;
}

static bool validate_socket_egress_packet(void *context, int fd,
                                          const transport_egress_meta_t *meta) {
  if (!meta || !meta->has_app_payload)
    return true;
  transport_t *t = context;
  if (!t)
    return false;
  if (meta->cutoff_ns && transport_now_ns(t) >= meta->cutoff_ns)
    return false;
  if (meta->deadline.is_repair) {
    transport_conn_t *conn = egress_connection(t, meta->peer_id);
    if (!conn || obsolete_repair(conn, &meta->deadline))
      return false;
  }
  for (size_t i = 0; i < t->socket_count; i++) {
    const transport_local_path_t *socket = &t->sockets[i];
    if (socket->egress_id != fd)
      continue;
    if (meta->socket_incarnation != 0 &&
        socket->incarnation != meta->socket_incarnation)
      return false;
    if (meta->uplink_id != UINT8_MAX && socket->uplink_id != meta->uplink_id)
      return false;
    if (!qlinq_route_policy_allows_uplink(
            &meta->route_policy, socket->uplink_id, socket->egress_confined))
      return false;
    return true;
  }
  return false;
}

static void record_socket_egress_outcome(void *context, int fd,
                                         const transport_egress_meta_t *meta,
                                         size_t packets, size_t bytes,
                                         bool sent) {
  (void)fd;
  if (!meta || !meta->has_app_payload)
    return;
  transport_t *t = context;
  if (!sent) {
    bool expired = meta->cutoff_ns && transport_now_ns(t) >= meta->cutoff_ns;
    transport_conn_t *conn =
        meta->deadline.is_repair ? egress_connection(t, meta->peer_id) : NULL;
    bool obsolete = conn && obsolete_repair(conn, &meta->deadline);
    if (expired || obsolete)
      count_deadline_drop(t, expired, meta->deadline.is_repair);
  }
  emit_scheduler_outcome(context,
                         sent ? QLINQ_SCHEDULER_OUTCOME_SENT
                              : QLINQ_SCHEDULER_OUTCOME_CANCELED,
                         meta->work_id, meta->peer_id, meta->uplink_id,
                         meta->route_policy.tag, packets, bytes);
}

static size_t configured_address_index(const transport_t *t,
                                       const struct sockaddr_storage *address) {
  for (size_t i = 0; i < t->num_configured_bind_addrs; i++) {
    const struct sockaddr *configured =
        (const struct sockaddr *)&t->configured_bind_addrs[i];
    if (!transport_address_is_wildcard(configured) &&
        transport_address_equal(configured, (const struct sockaddr *)address))
      return i;
  }
  return SIZE_MAX;
}

uint8_t transport_resolve_uplink_id(const transport_t *t, const char *name) {
  if (!t || !name || !name[0])
    return UINT8_MAX;
  for (size_t i = 0; i < t->num_path_interface_names; i++) {
    if (strcmp(t->path_interface_names[i], name) == 0)
      return (uint8_t)i;
  }
  return UINT8_MAX;
}

uint32_t transport_configured_uplink_mask(const transport_t *t) {
  if (!t)
    return 0;
  if (t->num_path_interface_names > 0)
    return (uint32_t)((UINT64_C(1) << t->num_path_interface_names) - 1U);
  uint32_t mask = 0;
  for (size_t i = 0; i < t->num_configured_bind_addrs && i < 32U; i++) {
    if (!transport_address_is_wildcard(
            (const struct sockaddr *)&t->configured_bind_addrs[i]))
      mask |= UINT32_C(1) << i;
  }
  return mask;
}

uint32_t transport_active_uplink_mask(const transport_t *t) {
  if (!t)
    return 0;
  uint32_t mask = 0;
  for (size_t i = 0; i < t->socket_count; i++) {
    if (t->sockets[i].uplink_id < TRANSPORT_MAX_PATHS)
      mask |= UINT32_C(1) << t->sockets[i].uplink_id;
  }
  return mask;
}

/* install logical path after host open and egress allocation succeed */
static uint64_t egress_now_ns(void *context) {
  return transport_now_ns((const transport_t *)context);
}

static uint8_t resolve_socket_uplink_id(const transport_t *t,
                                        const char *interface_name,
                                        const struct sockaddr_storage *addr) {
  uint8_t uplink_id = transport_resolve_uplink_id(t, interface_name);
  if (uplink_id == UINT8_MAX && t->num_path_interface_names == 0) {
    size_t cfg_idx = configured_address_index(t, addr);
    if (cfg_idx < TRANSPORT_MAX_PATHS)
      uplink_id = (uint8_t)cfg_idx;
    else if (t->num_configured_bind_addrs == 1 &&
             transport_address_is_wildcard(
                 (const struct sockaddr *)&t->configured_bind_addrs[0]) &&
             transport_address_is_wildcard((const struct sockaddr *)addr))
      uplink_id = 0;
  }
  return uplink_id;
}

bool transport_drive_update_path_interface(
    transport_t *t, uint64_t path_id, const char *interface_name,
    const qlinq_uplink_policy_t *single_path_policy) {
  if (!transport_owner_ok(t) || !interface_name)
    return false;
  for (size_t i = 0; i < t->socket_count; i++) {
    transport_local_path_t *socket = &t->sockets[i];
    if (socket->drive_id != path_id)
      continue;
    copy_interface_name(socket->interface_name, interface_name);
    uint8_t uplink_id = resolve_socket_uplink_id(t, socket->interface_name,
                                                 &socket->local_addr);
    bool changed = (socket->uplink_id != uplink_id);
    if (changed) {
      socket->uplink_id = uplink_id;
      t->topology_generation++;
    }
    if (single_path_policy && t->num_path_interface_names == 0 &&
        uplink_id < TRANSPORT_MAX_PATHS) {
      if (t->uplink_policies[uplink_id].priority !=
              single_path_policy->priority ||
          t->uplink_policies[uplink_id].max_bytes_per_second !=
              single_path_policy->max_bytes_per_second) {
        t->uplink_policies[uplink_id] = *single_path_policy;
        transport_rate_bucket_set(&t->uplink_rate_buckets[uplink_id],
                                  single_path_policy->max_bytes_per_second, 0);
        changed = true;
      }
    }
    socket->egress.rate_bucket = uplink_id < TRANSPORT_MAX_PATHS
                                     ? &t->uplink_rate_buckets[uplink_id]
                                     : &socket->egress.local_rate_bucket;
    if (changed) {
      size_t conns = transport_connection_count(t);
      for (size_t c = 0; c < conns; c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        if (conn) {
          conn->admission_retry_at_ns = 0;
          conn->rate_retry_at_ns = 0;
          conn->scheduler_retry_pending = false;
          conn->scheduler_retry_at_ms = 0;
        }
      }
    }
    return true;
  }
  return false;
}

const char *transport_engine_open_path(transport_t *t,
                                       transport_local_path_t *socket) {
  const char *error = "host path creation failed";
  socket->owner = t;
  if (t->next_drive_id >= INT_MAX)
    return "path identity space exhausted";
  uint64_t identity = ++t->next_drive_id;
  uint8_t uplink_id =
      resolve_socket_uplink_id(t, socket->interface_name, &socket->local_addr);
  bool restrict_egress = socket->restrict_egress ||
                         (t->num_path_interface_names > 0 &&
                          t->drive_host.supports_egress_confinement &&
                          !transport_address_is_wildcard(
                              (const struct sockaddr *)&socket->local_addr));
  transport_drive_path_t path = {.id = identity,
                                 .local = socket->local_addr,
                                 .local_len = socket->local_addr_len,
                                 .interface_index = socket->interface_index,
                                 .uplink_id = uplink_id,
                                 .incarnation = identity,
                                 .restrict_egress = restrict_egress};
  copy_interface_name(path.interface_name, socket->interface_name);
  t->host_callback_active = true;
  sa_family_t family = path.local.ss_family;
  bool opened = t->drive_host.open(t->drive_host.context, &path);
  t->host_callback_active = false;
  if (!opened)
    return error;
  if (path.id != identity || path.incarnation != identity ||
      path.local.ss_family != family ||
      path.local_len != (family == AF_INET ? sizeof(struct sockaddr_in)
                                           : sizeof(struct sockaddr_in6)) ||
      !memchr(path.interface_name, 0, sizeof(path.interface_name))) {
    path.id = path.incarnation = identity;
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
    return "invalid host path metadata";
  }
  uplink_id = resolve_socket_uplink_id(t, path.interface_name, &path.local);
  if (restrict_egress &&
      (!t->drive_host.supports_egress_confinement || !path.egress_confined ||
       path.interface_index == 0 || !path.interface_name[0])) {
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
    return "restricted host path is not confined";
  }
  socket->drive_id = identity;
  socket->incarnation = identity;
  socket->uplink_id = uplink_id;
  socket->restrict_egress = restrict_egress;
  socket->egress_confined =
      path.egress_confined && t->drive_host.supports_egress_confinement;
  socket->egress_id =
      (int)path.id; /* opaque incarnation; never a real descriptor */
  socket->local_addr = path.local;
  socket->local_addr_len = path.local_len;
  socket->interface_index = path.interface_index;
  copy_interface_name(socket->interface_name, path.interface_name);
  if (!transport_egress_init(&socket->egress,
                             t->limits.max_egress_packets_per_socket,
                             t->limits.max_egress_bytes_per_socket)) {
    close_local_path(socket);
    return "failed to allocate path egress queue";
  }
  socket->egress.sender = submit_to_host;
  socket->egress.sender_context = t;
  socket->egress.validator = validate_socket_egress_packet;
  socket->egress.outcome = record_socket_egress_outcome;
  socket->egress.retry_fec = restage_retained_fec;
  socket->egress.now_ns = egress_now_ns;
  if (socket->uplink_id < TRANSPORT_MAX_PATHS)
    socket->egress.rate_bucket = &t->uplink_rate_buckets[socket->uplink_id];
  return NULL;
}

#define QLINQ_PATH_OPEN_RETRY_MS 100U

static bool path_endpoint_families_match(const transport_t *t,
                                         size_t local_index,
                                         size_t remote_index) {
  return local_index < t->socket_count && remote_index < t->num_remote_addrs &&
         t->sockets[local_index].local_addr.ss_family ==
             t->remote_addrs[remote_index].ss_family;
}

static bool path_interface_allowed(const transport_t *t, const char *name) {
  if (t->num_path_interface_names == 0)
    return true;
  for (size_t i = 0; i < t->num_path_interface_names; i++) {
    if (strcmp(t->path_interface_names[i], name) == 0)
      return true;
  }
  return false;
}

bool transport_is_configured_address(const transport_t *t,
                                     const struct sockaddr_storage *address) {
  return configured_address_index(t, address) != SIZE_MAX;
}

static void remove_connection_physical_slot(transport_t *t,
                                            size_t removed_index) {
  size_t count = transport_connection_count(t);
  for (size_t c = 0; c < count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn)
      continue;
    for (size_t i = removed_index; i + 1 < t->socket_count; i++)
      conn->paths[i] = conn->paths[i + 1];
    conn->paths[t->socket_count - 1U] = (transport_conn_path_t){0};
    conn->admission_retry_at_ns = 0;
  }
}

static size_t select_remote_for_added_local(const transport_t *t,
                                            size_t local_index) {
  if (t->num_remote_addrs == 0)
    return SIZE_MAX;
  if (t->num_remote_addrs == 1)
    return path_endpoint_families_match(t, local_index, 0) ? 0 : SIZE_MAX;

  for (size_t remote_index = 0; remote_index < t->num_remote_addrs;
       remote_index++) {
    if (remote_index < t->num_configured_bind_addrs &&
        !transport_address_is_wildcard(
            (const struct sockaddr *)&t->configured_bind_addrs[remote_index]))
      continue;
    if (!path_endpoint_families_match(t, local_index, remote_index))
      continue;
    bool assigned = false;
    for (size_t i = 0; i < t->socket_count; i++) {
      if (i != local_index && t->sockets[i].remote_index == remote_index) {
        assigned = true;
        break;
      }
    }
    if (!assigned)
      return remote_index;
  }
  return SIZE_MAX;
}

static void try_open_pending_paths(transport_t *t, transport_conn_t *conn,
                                   uint64_t now) {
  if (!t || !conn || t->is_server || !conn->quic_ready)
    return;
  if (!quicly_is_multipath(conn->quic)) {
    for (size_t i = 0; i < t->socket_count; i++)
      t->sockets[i].open_pending = false;
    return;
  }

  bool handshake_confirmed = false;
  for (size_t local_index = 0; local_index < t->socket_count; local_index++) {
    if (!t->sockets[local_index].open_pending ||
        now < t->sockets[local_index].open_retry_at_ms)
      continue;
    if (!handshake_confirmed) {
      /* Application keys can exist before the peer receives ClientFinished.
       * An early secondary probe can then be discarded without the primary
       * path's reordered-handshake buffering, charging setup loss to its CC.
       * Query only while a path is pending; established sends need no stats. */
      quicly_stats_t stats;
      if (quicly_get_stats(conn->quic, &stats) != 0 ||
          stats.handshake_confirmed_msec == UINT64_MAX)
        return;
      handshake_confirmed = true;
    }
    size_t remote_index = t->sockets[local_index].remote_index;
    if (!path_endpoint_families_match(t, local_index, remote_index)) {
      t->sockets[local_index].open_pending = false;
      continue;
    }

    struct sockaddr_storage local_address = t->sockets[local_index].local_addr;
    if (remote_index == t->sockets[0].remote_index &&
        transport_address_is_wildcard(
            (const struct sockaddr *)&local_address)) {
      for (size_t k = 0; k < TRANSPORT_MAX_PATHS; k++) {
        const struct sockaddr_storage *observed =
            &conn->local_ifindex_cache[k].addr;
        if (observed->ss_family != local_address.ss_family ||
            transport_address_is_wildcard((const struct sockaddr *)observed))
          continue;
        /* PATH_RESPONSE validation compares concrete endpoints. Packet info
         * from the established route supplies the IP, not this stripe's port.
         */
        uint16_t port =
            local_address.ss_family == AF_INET
                ? ((struct sockaddr_in *)&local_address)->sin_port
                : ((struct sockaddr_in6 *)&local_address)->sin6_port;
        local_address = *observed;
        set_address_port(&local_address, ntohs(port));
        break;
      }
    }
    struct sockaddr *local = (struct sockaddr *)&local_address;
    struct sockaddr *remote = (struct sockaddr *)&t->remote_addrs[remote_index];
    if (transport_path_find_by_addresses(conn->quic, local, remote) !=
        SIZE_MAX) {
      t->sockets[local_index].open_pending = false;
      continue;
    }

    quicly_error_t ret = quicly_open_path(conn->quic, remote, local);
    if (ret == 0) {
      t->sockets[local_index].open_pending = false;
      t->topology_generation++;
      wake_deferred_schedulers_on_state_change(t);
    } else if (ret == QUICLY_ERROR_PACKET_IGNORED) {
      /* The peer may not have supplied a path ID or CID yet. */
      t->sockets[local_index].open_retry_at_ms = now + QLINQ_PATH_OPEN_RETRY_MS;
    } else {
      transport_log(t, QLINQ_LOG_ERROR, "path", conn->id, local_index,
                    "unable to open QUIC path: %" PRId64, (int64_t)ret);
      t->sockets[local_index].open_pending = false;
    }
  }
}

static void destroy_connection_subscriptions(transport_conn_t *conn) {
  transport_subscriptions_destroy(&conn->send_subscriptions);
  transport_subscriptions_destroy(&conn->receive_subscriptions);
}

static bool init_connection_subscriptions(transport_conn_t *conn,
                                          size_t capacity) {
  if (transport_subscriptions_init(&conn->send_subscriptions, capacity) &&
      transport_subscriptions_init(&conn->receive_subscriptions, capacity))
    return true;
  destroy_connection_subscriptions(conn);
  return false;
}

static bool start_client_connection(transport_t *t) {
  if (!t || t->is_server || t->num_remote_addrs == 0 || t->socket_count == 0 ||
      t->client_conn)
    return false;

  /* interfaces can return in a different order after an outage */
  size_t remote_index = t->sockets[0].remote_index;
  if (!path_endpoint_families_match(t, 0, remote_index))
    return false;

  transport_conn_t *conn = calloc(1, sizeof(*conn));
  if (!conn)
    return false;
  conn->transport = t;
  conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
  conn->id = t->next_conn_id++;
  if (!init_connection_subscriptions(conn,
                                     t->limits.max_subscriptions_per_peer)) {
    free(conn);
    return false;
  }

  int ret =
      quicly_connect(&conn->quic, &t->quic_ctx, t->server_name,
                     (struct sockaddr *)&t->remote_addrs[remote_index],
                     (struct sockaddr *)&t->sockets[0].local_addr, &t->next_cid,
                     ptls_iovec_init(NULL, 0), NULL, NULL, NULL);
  if (ret != 0 || !conn->quic) {
    destroy_connection_subscriptions(conn);
    free(conn);
    return false;
  }
  /* Never reuse the client master CID. Reuse would let delayed packets from a
   * prior session authenticate against a replacement connection after a peer
   * restart. */
  t->next_cid.master_id++;
  *quicly_get_data(conn->quic) = conn;
  if (quicly_open_stream(conn->quic, &conn->stream, 0) != 0 || !conn->stream) {
    quicly_free(conn->quic);
    destroy_connection_subscriptions(conn);
    free(conn);
    return false;
  }

  t->client_conn = conn;
  t->topology_generation++;
  for (size_t i = 0; i < t->socket_count; i++) {
    t->sockets[i].open_pending = i != 0;
    t->sockets[i].open_retry_at_ms = 0;
  }
  return true;
}

static void schedule_client_reconnect(transport_t *t, int64_t now_ms) {
  if (!t || t->is_server || !t->reconnect_enabled || t->shutting_down)
    return;
  t->reconnect_at_ms = now_ms + t->reconnect_current_delay_ms;
  if (t->reconnect_current_delay_ms < t->reconnect_max_delay_ms) {
    uint64_t next = (uint64_t)t->reconnect_current_delay_ms * 2U;
    t->reconnect_current_delay_ms = next > t->reconnect_max_delay_ms
                                        ? t->reconnect_max_delay_ms
                                        : (uint32_t)next;
  }
}

transport_t *transport_drive_create(const transport_config_t *config) {
  if (!config)
    return NULL;
  const qlinq_endpoint_config_t *ep = &config->ep;
  const qlinq_security_config_t *sec = &ep->security;
  const qlinq_group_delivery_config_t *grp = &ep->group_delivery;
  if (!qlinq_tls_group_policy_name(sec->tls_group_policy)) {
    fprintf(stderr, "transport: invalid TLS group policy\n");
    return NULL;
  }
  if (ep->congestion_control == QLINQ_CC_BBR &&
      ep->pacing == QLINQ_PACING_DISABLED) {
    fprintf(stderr, "transport: BBR requires pacing\n");
    return NULL;
  }
  if (!config->drive_host || !config->callback ||
      (ep->route_policy.enabled &&
       !config->drive_host->supports_egress_confinement) ||
      !transport_endpoint_config_valid(ep, true) ||
      (ep->remote_address_count != 0 &&
       (ep->reconnect_initial_delay_ms != 0
            ? ep->reconnect_initial_delay_ms
            : TRANSPORT_DEFAULT_RECONNECT_INITIAL_DELAY_MS) >
           (ep->reconnect_max_delay_ms != 0
                ? ep->reconnect_max_delay_ms
                : TRANSPORT_DEFAULT_RECONNECT_MAX_DELAY_MS)) ||
      config->simulated_flexicast_feedback_loss_rate > 100 ||
      (!sec->verify_peer && !sec->allow_insecure_peer)) {
    if (config->callback && transport_endpoint_config_valid(ep, true) &&
        config->simulated_flexicast_feedback_loss_rate <= 100 &&
        !sec->verify_peer && !sec->allow_insecure_peer)
      log_config_error(config, "tls",
                       "peer verification requires verify_peer or explicit "
                       "allow_insecure_peer");
    return NULL;
  }
  if (!transport_tls_credentials_valid(ep)) {
    log_config_error(config, "tls",
                     "invalid TLS credential sources, peer pin or server name");
    return NULL;
  }

  qlinq_limits_t limits;
  char limits_error[160];
  if (!transport_limits_resolve(&ep->limits, &limits, limits_error,
                                sizeof(limits_error))) {
    log_config_error(config, "config", "invalid limits: %s", limits_error);
    return NULL;
  }

  transport_t *t = calloc(1, sizeof(transport_t));
  if (!t) {
    log_config_error(config, "memory", "failed to allocate transport state");
    return NULL;
  }

  t->callback = config->callback;
  t->user_data = config->user_data;
  t->log_callback = config->log_callback;
  t->log_user_data = config->log_user_data;
  t->interface_callback = config->interface_callback;
  t->interface_user_data = config->interface_user_data;
  t->interface_generation = 1U;

  for (size_t i = 0; i < TRANSPORT_MAX_PATHS; i++) {
    t->sockets[i].egress_id = -1;
    t->sockets[i].uplink_id = UINT8_MAX;
    t->sockets[i].remote_index = SIZE_MAX;
  }
  t->topology_generation = 1;
  for (size_t i = 0; i < 2; i++)
    t->flexicast_fds[i] = -1;
  t->owner_thread = pthread_self();
  if (config->drive_host) {
    if (!config->drive_host->open || !config->drive_host->close ||
        !config->drive_host->send ||
        config->drive_host->initial_time_ns < 1000000U) {
      free(t);
      return NULL;
    }
    t->drive_host = *config->drive_host;
    t->drive_now_ns = t->drive_host.initial_time_ns;
  }
  atomic_init(&t->cross_thread_violations, 0);
  t->limits = limits;
  t->auto_repair_request_limit =
      (ep->limits.max_repair_requests_per_second == 0);
  t->auto_aggregate_nack_limit =
      (ep->limits.max_aggregate_nack_requests_per_second == 0);
  t->auto_aggregate_repair_limit =
      (ep->limits.max_aggregate_repair_requests_per_second == 0);
  t->configured_repair_request_limit = limits.max_repair_requests_per_second;
  t->configured_aggregate_nack_limit =
      limits.max_aggregate_nack_requests_per_second;
  t->configured_aggregate_repair_limit =
      limits.max_aggregate_repair_requests_per_second;
  t->fec_cache.memory.limit = limits.max_codec_memory_bytes;
  size_t recovery_object_bytes =
      limits.max_fec_record_bytes < TRANSPORT_MAX_FEC_GROUP_SIZE
          ? limits.max_fec_record_bytes
          : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!transport_sent_cache_init(&t->sent_cache,
                                 limits.max_recovery_cache_bytes,
                                 recovery_object_bytes))
    goto Fail;

  t->flexicast_enabled = grp->enabled;
  t->repair_mode = ep->repair_mode;
  char repair_policy_error[160];
  if (!qlinq_repair_policy_resolve(&ep->repair_policy, NULL, &t->repair_policy,
                                   repair_policy_error,
                                   sizeof(repair_policy_error))) {
    transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                  "invalid repair policy: %s", repair_policy_error);
    goto Fail;
  }
  t->route_policy = ep->route_policy;
  memcpy(t->uplink_policies, ep->uplink_policies, sizeof(t->uplink_policies));
  for (size_t i = 0; i < TRANSPORT_MAX_PATHS; i++)
    transport_rate_bucket_set(&t->uplink_rate_buckets[i],
                              t->uplink_policies[i].max_bytes_per_second, 0);
  t->repair_policy_config = ep->repair_policy;
  if ((grp->minimum_rate_bytes_per_second != 0 &&
       grp->maximum_rate_bytes_per_second != 0 &&
       grp->minimum_rate_bytes_per_second >
           grp->maximum_rate_bytes_per_second) ||
      (grp->startup_rate_bytes_per_second != 0 &&
       grp->minimum_rate_bytes_per_second != 0 &&
       grp->startup_rate_bytes_per_second <
           grp->minimum_rate_bytes_per_second) ||
      (grp->startup_rate_bytes_per_second != 0 &&
       grp->maximum_rate_bytes_per_second != 0 &&
       grp->startup_rate_bytes_per_second >
           grp->maximum_rate_bytes_per_second)) {
    transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                  "invalid Flexicast congestion-control rates");
    goto Fail;
  }
  t->flexicast_cc_startup_rate = grp->startup_rate_bytes_per_second;
  t->flexicast_cc_minimum_rate = grp->minimum_rate_bytes_per_second;
  t->flexicast_cc_maximum_rate = grp->maximum_rate_bytes_per_second;
  t->flexicast_cc_aggregate_rate_limit = grp->aggregate_rate_bytes_per_second;
  t->flexicast_cc_feedback_timeout_ms = grp->feedback_timeout_ms;
  t->next_conn_id = 1;
  t->subblock_max_source_symbols = QLINQ_DEFAULT_SUBBLOCK_MAX_SYMBOLS;

  t->conns = calloc(t->limits.max_connections, sizeof(*t->conns));
  if (!t->conns)
    goto Fail;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled &&
      (!fc || !fc->registry_init(&t->flexicast, TRANSPORT_FLEXICAST_MAX_FLOWS,
                                 t->limits.max_connections)))
    goto Fail;
  size_t arena_capacity =
      t->limits.max_fec_record_bytes > (SIZE_MAX - 65536U) / 2U
          ? 16U * 1024U * 1024U
          : 2U * t->limits.max_fec_record_bytes + 65536U;
  if (arena_capacity < 128U * 1024U)
    arena_capacity = 128U * 1024U;
  if (arena_capacity > 16U * 1024U * 1024U)
    arena_capacity = 16U * 1024U * 1024U;
  if (!transport_arena_init(&t->arena, arena_capacity)) {
    transport_log(t, QLINQ_LOG_ERROR, "memory", 0, SIZE_MAX,
                  "failed to initialize packet arena");
    goto Fail;
  }

  t->is_server = (ep->remote_address_count == 0);
  t->bind_port = t->is_server ? ep->port : 0;
  t->reconnect_enabled = !t->is_server && ep->reconnect_enabled;
  t->reconnect_initial_delay_ms =
      ep->reconnect_initial_delay_ms != 0
          ? ep->reconnect_initial_delay_ms
          : TRANSPORT_DEFAULT_RECONNECT_INITIAL_DELAY_MS;
  t->reconnect_max_delay_ms = ep->reconnect_max_delay_ms != 0
                                  ? ep->reconnect_max_delay_ms
                                  : TRANSPORT_DEFAULT_RECONNECT_MAX_DELAY_MS;
  t->reconnect_current_delay_ms = t->reconnect_initial_delay_ms;
  t->fec_assembler_timeout_ms = ep->receive_object_timeout_ms != 0
                                    ? ep->receive_object_timeout_ms
                                    : QLINQ_FEC_ASSEMBLER_TIMEOUT_MS;
  t->simulated_loss_rate = ep->simulated_loss_rate;
  t->num_path_interface_names = ep->path_interface_count;
  for (size_t i = 0; i < t->num_path_interface_names; i++)
    copy_interface_name(t->path_interface_names[i],
                        ep->path_interface_names[i]);
  if (sec->allow_insecure_peer)
    transport_log(t, QLINQ_LOG_WARNING, "tls", 0, SIZE_MAX,
                  "peer certificate verification is disabled");
  if (ep->simulated_loss_rate != 0)
    transport_log(t, QLINQ_LOG_WARNING, "simulation", 0, SIZE_MAX,
                  "simulated packet loss is enabled");
  t->simulated_flexicast_feedback_loss_rate =
      config->simulated_flexicast_feedback_loss_rate;

  t->last_pathflow_update = transport_now_ms(t);

  /* setup cryptographic context */
  t->tls_ctx.random_bytes = ptls_openssl_random_bytes;
  t->tls_ctx.get_time = &ptls_get_time;
  if (!transport_tls_configure_groups(t, sec->tls_group_policy))
    goto Fail;
  if (!transport_tls_configure_crypto_backend(t))
    goto Fail;

  transport_protocol_setup(t);
  t->verifier_initialized = false;

  t->quic_ctx = quicly_spec_context;
  transport_drive_setup_clocks(t);
  /* Use Quicly's native adaptive requester and its supported receive delay. */
  t->quic_ctx.transport_params.min_ack_delay_usec =
      QUICLY_LOCAL_MAX_ACK_DELAY * 1000u;
  t->quic_ctx.ack_frequency = 128;
  unsigned cc = ep->experimental_cuback ? TRANSPORT_CC_CUBACK
                                        : (unsigned)ep->congestion_control;
  if (cc == QLINQ_CC_RENO)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_reno_init;
  else if (cc == QLINQ_CC_PICO)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_pico_init;
  else if (cc == QLINQ_CC_CUBIC)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_cubic_init;
  else if (cc == TRANSPORT_CC_CUBACK)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_cuback_init;
  else if (cc == QLINQ_CC_BBR)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
  if (ep->pacing != QLINQ_PACING_DEFAULT)
    t->quic_ctx.egress[0].pacing = ep->pacing == QLINQ_PACING_ENABLED;
  if (cc == QLINQ_CC_BBR) {
    /* Native BBR owns its pacing rate and supports classic ECN, not L4S. */
    if (t->quic_ctx.egress[0].ecn == QUICLY_ECN_MODE_L4S)
      goto Fail;
    t->quic_ctx.egress[0].pacing = 1;
  }
  if (ep->default_jumpstart_packets != 0 || ep->max_jumpstart_packets != 0) {
    t->quic_ctx.egress[0].default_jumpstart_packets =
        ep->default_jumpstart_packets;
    t->quic_ctx.egress[0].max_jumpstart_packets = ep->max_jumpstart_packets;
    /* jumpstart requires pacing and benefits from rapid start */
    if (ep->pacing != QLINQ_PACING_DISABLED)
      t->quic_ctx.egress[0].pacing = 1;
    t->quic_ctx.egress[0].cc.rapid_start = 1;
  }
  if (ep->initial_rtt_ms != 0)
    t->quic_ctx.egress[0].loss.default_initial_rtt = ep->initial_rtt_ms;
  if (ep->handshake_timeout_rtt_multiplier != 0)
    t->quic_ctx.handshake_timeout_rtt_multiplier =
        ep->handshake_timeout_rtt_multiplier;

  /* Setup CID encryptor to support active connection migration */
  char cid_key[16];
  t->tls_ctx.random_bytes(cid_key, sizeof(cid_key));
  t->quic_ctx.cid_encryptor = transport_tls_new_cid_encryptor(
      t, ptls_iovec_init(cid_key, sizeof(cid_key)));
  ptls_clear_memory(cid_key, sizeof(cid_key));
  if (!t->quic_ctx.cid_encryptor)
    goto Fail;

  t->quic_ctx.tls = &t->tls_ctx;
  quicly_amend_ptls_context(t->quic_ctx.tls);
  t->quic_ctx.stream_open = &t->stream_open;
  t->quic_ctx.receive_datagram_frame = &t->receive_datagram;
#if QUICLY_HAVE_FLEXICAST
  t->quic_ctx.receive_flexicast_frame = &t->receive_flexicast;
  t->quic_ctx.receive_flexicast_ack = &t->receive_flexicast_ack;
#endif

  /* Never select a validated QUIC path after its owning physical socket has
   * been removed. Datagram scheduling applies the same invariant. */
  t->quic_ctx.path_scheduler = &qlinq_path_scheduler;
  t->quic_ctx.datagram_scheduler = &qlinq_datagram_scheduler;
  t->path_probe_interval_ms = ep->path_probe_interval_ms;
  t->max_active_paths = ep->max_active_paths;
  t->quic_ctx.stream_scheduler = &qlinq_stream_scheduler;

  t->quic_ctx.egress[0].cc.initcwnd_packets =
      ep->initial_cwnd_packets != 0 ? ep->initial_cwnd_packets : 100;
  /* Start at QUIC's minimum and let native per-path probes grow or reduce
   * packet sizes. The configured ceiling applies to probes as well as data. */
  t->quic_ctx.egress[0].enable_pmtud = 1;
  t->quic_ctx.egress[0].max_udp_payload_size = t->limits.max_udp_payload_bytes;
  t->quic_ctx.initial_egress_max_udp_payload_size = 1200;
  t->quic_ctx.transport_params.max_udp_payload_size =
      t->limits.max_udp_payload_bytes;
  t->quic_ctx.transport_params.max_datagram_frame_size =
      t->limits.max_udp_payload_bytes;
  t->quic_ctx.max_datagram_frame_payloads = QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
  /* avoid padding variable-size datagrams solely for GSO */
  t->quic_ctx.allow_variable_datagram_sizes = 1;
  if (ep->idle_timeout_ms != 0)
    t->quic_ctx.transport_params.max_idle_timeout = ep->idle_timeout_ms;
  /* Reliable tracks are long-lived unidirectional streams. Advertising only
   * one maximum object as their flow-control window caps a 40 ms path near
   * 200 Mbps. The configured stream budget is already a bounded per-stream
   * receive commitment, so use it as the window while retaining the object
   * minimum for configurations with a smaller budget. */
  uint64_t reliable_stream_window = t->limits.max_stream_egress_bytes;
  uint64_t reliable_object_window =
      (uint64_t)t->limits.max_reliable_record_bytes +
      QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE;
  if (reliable_stream_window < reliable_object_window)
    reliable_stream_window = reliable_object_window;
  t->quic_ctx.transport_params.max_stream_data.uni = reliable_stream_window;
  if (t->quic_ctx.transport_params.max_stream_data.bidi_local <
      reliable_stream_window)
    t->quic_ctx.transport_params.max_stream_data.bidi_local =
        reliable_stream_window;
  if (t->quic_ctx.transport_params.max_stream_data.bidi_remote <
      reliable_stream_window)
    t->quic_ctx.transport_params.max_stream_data.bidi_remote =
        reliable_stream_window;
  if (t->quic_ctx.transport_params.max_data <
      t->limits.max_total_stream_egress_bytes)
    t->quic_ctx.transport_params.max_data =
        t->limits.max_total_stream_egress_bytes;
  t->quic_ctx.transport_params.max_streams_uni =
      TRANSPORT_HARD_MAX_SUBSCRIPTIONS;
  t->quic_ctx.transport_params.max_streams_bidi = 1;

  t->quic_ctx.transport_params.active_connection_id_limit =
      QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT;
  /* advertise MPQUIC only when secondary paths or flexicast are configured */
  bool multipath_capable =
      t->is_server || ep->multihome || ep->bind_address_count > 1 ||
      ep->remote_address_count > 1 || ep->path_interface_count > 0 ||
      config->interface_callback != NULL;
  t->quic_ctx.transport_params.enable_multipath =
      multipath_capable || t->flexicast_enabled;
  t->quic_ctx.transport_params.initial_max_path_id =
      multipath_capable ? TRANSPORT_INITIAL_MAX_PATH_ID : 0;
#if QUICLY_HAVE_FLEXICAST
  t->quic_ctx.transport_params.flexicast_support.ipv4 = t->flexicast_enabled;
  t->quic_ctx.transport_params.flexicast_support.ipv6 = t->flexicast_enabled;
#endif

  t->num_remote_addrs = ep->remote_address_count;
  for (size_t i = 0; i < ep->bind_address_count; i++) {
    transport_local_path_t *socket = &t->sockets[i];
    if (!parse_address(ep->bind_addresses[i], t->bind_port, &socket->local_addr,
                       &socket->local_addr_len)) {
      transport_log(t, QLINQ_LOG_ERROR, "config", 0, i,
                    "invalid IPv%d bind address: %s",
                    socket->local_addr.ss_family == AF_INET6 ? 6 : 4,
                    ep->bind_addresses[i]);
      goto Fail;
    }
    t->configured_bind_addrs[t->num_configured_bind_addrs++] =
        socket->local_addr;
    const char *error = transport_engine_open_path(t, socket);
    if (error) {
      transport_log(t, QLINQ_LOG_ERROR, "udp", 0, i, "%s for %s:%u: %s", error,
                    ep->bind_addresses[i], ep->port, strerror(errno));
      goto Fail;
    }
    t->socket_count++;
    t->interface_generation++;
  }

  if (fc) {
    if (!fc->configure(t, grp->group_address, grp->port,
                       grp->interface_address)) {
      transport_destroy(t);
      return NULL;
    }
  } else if (grp->group_address || grp->port != 0 || grp->interface_address) {
    transport_destroy(t);
    return NULL;
  }

  int identity_rc = 0;
  if (sec->certificate_pem.data)
    identity_rc = transport_tls_load_pem_identity(
        &t->tls_ctx, &t->sign_cert, sec->certificate_pem, sec->private_key_pem);
  else if (sec->certificate_file)
    identity_rc = transport_tls_load_certificate_and_key(
        &t->tls_ctx, &t->sign_cert, sec->certificate_file,
        sec->private_key_file);
  if (identity_rc != 0) {
    transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                  "failed to load TLS identity");
    goto Fail;
  }

  if (sec->verify_peer) {
    X509_STORE *store = NULL;
    if (sec->trust_store_pem.data) {
      store = transport_tls_load_pem_trust(sec->trust_store_pem);
      if (!store) {
        transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                      "failed to load in-memory TLS trust store");
        goto Fail;
      }
    } else if (sec->trust_store_file) {
      store = X509_STORE_new();
      if (!store ||
          X509_STORE_load_locations(store, sec->trust_store_file, NULL) != 1) {
        transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                      "failed to load CA certificates from %s",
                      sec->trust_store_file);
        if (store)
          X509_STORE_free(store);
        goto Fail;
      }
    }

    /* ptls_openssl_init_verify_certificate will take its own reference to store
     * (if provided), or load the system default certificates if store is NULL
     */
    if (ptls_openssl_init_verify_certificate(&t->verifier, store) != 0) {
      transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                    "failed to initialize certificate verifier");
      if (store) {
        X509_STORE_free(store);
      }
      goto Fail;
    }
    if (store) {
      X509_STORE_free(store); /* drop our local reference */
    }
    /* align X509_AUX trust check with picotls SSL client/server purpose */
    if (X509_STORE_set_trust(t->verifier.cert_store,
                             t->is_server ? X509_TRUST_SSL_CLIENT
                                          : X509_TRUST_SSL_SERVER) != 1) {
      ptls_openssl_dispose_verify_certificate(&t->verifier);
      goto Fail;
    }

    t->tls_ctx.verify_certificate = &t->verifier.super;
    t->verifier_initialized = true;
    transport_tls_set_peer_pin(t, sec->peer_spki_sha256);

    if (t->is_server) {
      t->tls_ctx.require_client_authentication = 1;
    }
  } else {
    transport_tls_init_insecure_verifier(&t->verifier);
    t->tls_ctx.verify_certificate = &t->verifier.super;
    t->verifier_initialized = false;
  }

  if (!t->is_server) {
    const char *name =
        sec->tls_server_name ? sec->tls_server_name : ep->remote_addresses[0];
    if (strlen(name) >= sizeof(t->server_name)) {
      transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                    "remote host name exceeds implementation limit");
      goto Fail;
    }
    strcpy(t->server_name, name);
    for (size_t i = 0; i < t->num_remote_addrs; i++) {
      socklen_t length;
      if (!parse_address(ep->remote_addresses[i], ep->port, &t->remote_addrs[i],
                         &length)) {
        transport_log(t, QLINQ_LOG_ERROR, "config", 0, i,
                      "invalid IPv%d remote address: %s",
                      t->remote_addrs[i].ss_family == AF_INET6 ? 6 : 4,
                      ep->remote_addresses[i]);
        goto Fail;
      }
    }

    if (t->num_remote_addrs > 1 && t->socket_count > t->num_remote_addrs) {
      transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                    "multiple remote hosts require at least one remote for "
                    "each configured bind host");
      goto Fail;
    }
    for (size_t i = 0; i < t->socket_count; i++) {
      size_t remote_index = t->num_remote_addrs == 1 ? 0 : i;
      if (!path_endpoint_families_match(t, i, remote_index)) {
        transport_log(t, QLINQ_LOG_ERROR, "config", 0, i,
                      "remote host %zu uses a different address family",
                      remote_index);
        goto Fail;
      }
      t->sockets[i].remote_index = remote_index;
    }

    if (!start_client_connection(t)) {
      transport_log(t, QLINQ_LOG_ERROR, "connection", 0, SIZE_MAX,
                    "failed to create initial client connection");
      goto Fail;
    }
  }

  if (ep->scheduler_ops) {
    t->has_scheduler_ops = true;
    t->scheduler_ops = *ep->scheduler_ops;
    snprintf(t->scheduler_name, sizeof(t->scheduler_name), "%s",
             ep->scheduler_ops->name);
    t->scheduler_ops.name = t->scheduler_name;
    t->scheduler_user_data = ep->scheduler_user_data;
    t->scheduler_endpoint = config->scheduler_endpoint;
    t->scheduler_external_active = config->scheduler_external_active;
  }

  return t;

Fail:
  transport_destroy(t);
  return NULL;
}

static void destroy_connection(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  quicly_free(conn->quic);
  if (conn->receive) {
    for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++)
      transport_release_assembler(t, &conn->receive->assemblers[i]);
    for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
      for (size_t j = 0; j < QLINQ_MAX_SUBBLOCKS_PER_FRAME; j++)
        free(conn->receive->subblock_frames[i].slices[j]);
    }
    free(conn->receive);
  }
  destroy_connection_subscriptions(conn);
  free(conn);
}

static void dispose_tls_identity(ptls_context_t *tls,
                                 ptls_openssl_sign_certificate_t *signer) {
  if (!tls || !signer)
    return;
  if (tls->sign_certificate)
    ptls_openssl_dispose_sign_certificate(signer);
  for (size_t i = 0; i < tls->certificates.count; i++)
    free(tls->certificates.list[i].base);
  free(tls->certificates.list);
  tls->certificates.list = NULL;
  tls->certificates.count = 0;
  tls->sign_certificate = NULL;
}

void transport_destroy(transport_t *t) {
  if (!t)
    return;
  if (!transport_owner_ok(t))
    return;
  if (t->callback_depth != 0 || t->turn_active) {
    t->stats.callback_destroy_rejections++;
    return;
  }

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc) {
    fc->dispose(t);
    for (size_t i = 0; i < 2; i++)
      if (t->flexicast_fds[i] >= 0)
        fc->close_socket(t, t->flexicast_fds[i]);
  }
  for (size_t i = 0; i < TRANSPORT_MAX_PATHS; i++)
    close_local_path(&t->sockets[i]);
  t->socket_count = 0;

  while (transport_connection_count(t) != 0) {
    transport_conn_t *conn;
    if (t->is_server) {
      conn = t->conns[--t->conn_count];
      t->conns[t->conn_count] = NULL;
    } else {
      conn = t->client_conn;
      t->client_conn = NULL;
    }
    /* retirement callbacks and maintenance scans can inspect the remaining
     * peers. remove the dying connection before any such scan or free. */
    transport_connection_cache_forget(t, conn);
    destroy_connection(conn);
  }

  transport_sent_cache_destroy(&t->sent_cache);
  transport_fec_cache_destroy(&t->fec_cache);

  transport_arena_destroy(&t->arena);

  if (t->quic_ctx.cid_encryptor != NULL) {
    transport_tls_free_cid_encryptor(t->quic_ctx.cid_encryptor);
  }

  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    free(t->pending_groups[b].data);
    free(t->pending_groups[b].raw_data);
  }
  free(t->delivery_buffer);

  if (t->verifier_initialized) {
    ptls_openssl_dispose_verify_certificate(&t->verifier);
  }

  dispose_tls_identity(&t->tls_ctx, &t->sign_cert);

  if (t->has_scheduler_ops && t->scheduler_ops.on_destroy) {
    scheduler_callback_guard_t prev = enter_scheduler_callback(t);
    t->scheduler_ops.on_destroy(t->scheduler_user_data, t->scheduler_endpoint);
    leave_scheduler_callback(t, prev);
  }

  free(t->conns);
  if (t->host_dispose)
    t->host_dispose(t->host_context);
  free(t);
}

static void add_interface(transport_t *t,
                          const transport_interface_event_t *msg) {
  size_t configured_index = configured_address_index(t, &msg->addr);
  bool configured = configured_index != SIZE_MAX;
  if ((!configured && !path_interface_allowed(t, msg->name)) ||
      t->socket_count >= TRANSPORT_MAX_PATHS)
    return;
  if (!configured && !t->interface_callback &&
      msg->addr.ss_family == AF_INET6 &&
      IN6_IS_ADDR_LINKLOCAL(
          &((const struct sockaddr_in6 *)&msg->addr)->sin6_addr))
    return;
  for (size_t i = 0; i < t->socket_count; i++)
    if (transport_address_equal(
            (const struct sockaddr *)&t->sockets[i].local_addr,
            (const struct sockaddr *)&msg->addr))
      return;

  char ip_str[64] = {0};
  const void *address =
      msg->addr.ss_family == AF_INET
          ? (const void *)&((const struct sockaddr_in *)&msg->addr)->sin_addr
          : (const void *)&((const struct sockaddr_in6 *)&msg->addr)->sin6_addr;
  inet_ntop(msg->addr.ss_family, address, ip_str, sizeof(ip_str));

  if (!configured && t->interface_callback) {
    qlinq_interface_info_t info = {.interface_index = msg->index,
                                   .interface_name = msg->name,
                                   .local_address = ip_str,
                                   .address_family = msg->addr.ss_family};
    t->interface_callback_active = true;
    bool allowed = t->interface_callback(t->interface_user_data, &info);
    t->interface_callback_active = false;
    if (!allowed)
      return;
  }

  size_t local_index = t->socket_count;
  transport_local_path_t *socket = &t->sockets[local_index];
  socket->local_addr = msg->addr;
  socket->local_addr_len = msg->addr_len;
  socket->interface_index = msg->index;
  copy_interface_name(socket->interface_name, msg->name);
  set_address_port(&socket->local_addr, t->bind_port);
  if (transport_engine_open_path(t, socket))
    return;
  t->socket_count++;
  t->interface_generation++;

  if (!t->is_server) {
    socket->remote_index =
        configured ? (t->num_remote_addrs == 1 ? 0 : configured_index)
                   : select_remote_for_added_local(t, local_index);
    if (socket->remote_index == SIZE_MAX) {
      close_local_path(socket);
      t->socket_count--;
      t->interface_generation++;
      return;
    }
    socket->open_pending = true;
  }
  t->topology_generation++;
  wake_deferred_schedulers_on_state_change(t);

  transport_log(t, QLINQ_LOG_INFO, "ifmon", 0, local_index,
                "opened socket for local IP %s", ip_str);
}

static void discard_connection(transport_conn_t *conn, quicly_error_t error,
                               const char *failure_reason);

static void remove_interface(transport_t *t,
                             const transport_interface_event_t *msg) {
  for (size_t i = 0; i < t->socket_count;) {
    bool match = msg->addr.ss_family == AF_UNSPEC
                     ? t->sockets[i].interface_index == msg->index
                     : transport_address_equal(
                           (const struct sockaddr *)&t->sockets[i].local_addr,
                           (const struct sockaddr *)&msg->addr);
    if (!match) {
      i++;
      continue;
    }
    accumulate_egress_stats(&t->stats, &t->sockets[i].egress, true);
    close_local_path(&t->sockets[i]);
    remove_connection_physical_slot(t, i);
    for (size_t j = i; j + 1 < t->socket_count; j++)
      t->sockets[j] = t->sockets[j + 1];
    t->sockets[--t->socket_count] = (transport_local_path_t){
        .egress_id = -1, .uplink_id = UINT8_MAX, .remote_index = SIZE_MAX};
    t->interface_generation++;
    t->topology_generation++;
    wake_deferred_schedulers_on_state_change(t);
    transport_log(t, QLINQ_LOG_INFO, "ifmon", 0, i,
                  "removed socket for local IP");
    /* A returning client socket gets a new ephemeral port. With no surviving
     * local endpoint, the old QUIC paths cannot carry a migration handshake.
     * Retire that connection and let the configured reconnect policy establish
     * a fresh session when an interface returns. */
    if (t->socket_count == 0 && t->client_conn && t->reconnect_enabled)
      discard_connection(t->client_conn, QUICLY_TRANSPORT_ERROR_NO_VIABLE_PATH,
                         "all local interfaces removed");
    if (msg->addr.ss_family != AF_UNSPEC)
      break;
  }
}

void transport_drive_interface_event(transport_t *t, bool added,
                                     const struct sockaddr_storage *address,
                                     uint32_t index, const char *name) {
  transport_interface_event_t msg = {
      .addr = *address, .index = index, .is_added = added};
  msg.addr_len = address->ss_family == AF_INET    ? sizeof(struct sockaddr_in)
                 : address->ss_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                  : 0;
  copy_interface_name(msg.name, name);
  uint8_t version = address->ss_family == AF_INET    ? 4U
                    : address->ss_family == AF_INET6 ? 6U
                                                     : 0U;
  const uint8_t *bytes =
      address->ss_family == AF_INET
          ? (const uint8_t *)&((const struct sockaddr_in *)address)->sin_addr
      : address->ss_family == AF_INET6
          ? (const uint8_t *)&((const struct sockaddr_in6 *)address)->sin6_addr
          : NULL;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc) {
    if (added)
      fc->interface_added(t, version, bytes, index);
    else
      fc->interface_removed(t, version, bytes, index);
  }
  if (added)
    add_interface(t, &msg);
  else
    remove_interface(t, &msg);
}

static transport_disconnect_t describe_disconnect(transport_conn_t *conn,
                                                  quicly_error_t error,
                                                  const char *reason) {
  uint64_t frame_type = UINT64_MAX;
  int remote = 0;
  if (error == QUICLY_ERROR_FREE_CONNECTION)
    error = quicly_get_close_reason(conn->quic, &frame_type, &reason, &remote);
  bool quic = QUICLY_ERROR_IS_QUIC(error);
  /* quicly stores local and peer QUIC CRYPTO_ERROR (0x100..0x1ff) as picotls
   * alert codes */
  bool tls_alert =
      (remote == 0 && error > 0 &&
       PTLS_ERROR_GET_CLASS(error) == PTLS_ERROR_CLASS_SELF_ALERT) ||
      (remote != 0 &&
       PTLS_ERROR_GET_CLASS(error) == PTLS_ERROR_CLASS_PEER_ALERT);
  uint64_t code = quic        ? QUICLY_ERROR_GET_ERROR_CODE(error)
                  : tls_alert ? 0x100U + (uint64_t)PTLS_ERROR_TO_ALERT(error)
                              : (uint64_t)error;
  return (transport_disconnect_t){
      .info = {.error_code = code,
               .raw_error = (int64_t)error,
               .application_error = QUICLY_ERROR_IS_QUIC_APPLICATION(error),
               .quic_error = quic || tls_alert,
               .offending_frame_type = frame_type,
               .remote = remote != 0,
               .outgoing = !conn->transport->is_server,
               .reason = reason ? reason : ""},
      .quic_error = quic || tls_alert};
}

bool transport_get_client_close(transport_t *t, transport_disconnect_t *info) {
  if (!transport_owner_ok(t) || !info || t->is_server || !t->client_conn ||
      !t->client_conn->quic ||
      quicly_get_state(t->client_conn->quic) < QUICLY_STATE_CLOSING)
    return false;
  *info =
      describe_disconnect(t->client_conn, QUICLY_ERROR_FREE_CONNECTION, NULL);
  return true;
}

/* discard connection without CONNECTION_CLOSE on fatal error */
static void discard_connection(transport_conn_t *conn, quicly_error_t error,
                               const char *failure_reason) {
  transport_t *t = conn->transport;
  transport_tls_note_failure(conn);
  size_t index = 0;
  if (t->is_server) {
    while (index < t->conn_count && t->conns[index] != conn)
      index++;
    assert(index < t->conn_count);
  }
  transport_event_t ev = {.type = TRANSPORT_EVENT_DISCONNECTED,
                          .conn = conn,
                          .disconnect =
                              describe_disconnect(conn, error, failure_reason)};
  const transport_disconnect_t *close = &ev.disconnect;
  transport_log(t, QLINQ_LOG_INFO, "connection", conn->id, SIZE_MAX,
                "closed origin=%s class=%s error=%" PRIu64 " raw=%" PRId64
                " reason=%s",
                close->info.remote ? "remote" : "local",
                close->info.application_error
                    ? "application"
                    : (close->quic_error ? "transport" : "internal"),
                close->info.error_code, close->info.raw_error,
                close->info.reason[0] ? close->info.reason : "none");
  transport_emit_event(t, &ev);
  t->stats.ep.connections_closed++;

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->remove_connection(t, conn);
  transport_publish_checkpoint_connection_removed(t, conn);
  transport_connection_cache_forget(t, conn);
  destroy_connection(conn);
  t->topology_generation++;

  if (t->is_server) {
    memmove(t->conns + index, t->conns + index + 1,
            sizeof(t->conns[0]) * (t->conn_count - index - 1));
    t->conns[--t->conn_count] = NULL;
  } else {
    t->client_conn = NULL;
    schedule_client_reconnect(t, transport_now_ms(t));
  }
}

static void observe_quic_cc_state(transport_conn_t *conn,
                                  const quicly_stats_t *stats) {
  bool cc_limited;
  if (stats->cc.type == &quicly_cc_type_bbr) {
    cc_limited =
        stats->cc.state.bbr.rst.app_limited == 0 && stats->cc.cwnd != 0;
  } else if (stats->cc.type == &quicly_cc_type_cubic) {
    cc_limited = stats->cc.state.pico.cubic.cc_limited != 0;
  } else {
    quicly_path_stats_t path;
    if (quicly_get_path_stats(conn->quic, 0, &path) != 0 || path.cwnd == 0)
      return;
    cc_limited = path.bytes_in_flight >= path.cwnd;
  }
  if (conn->cc_state_initialized && cc_limited == conn->was_cc_limited)
    return;
  conn->cc_state_initialized = true;
  conn->was_cc_limited = cc_limited;
  if (cc_limited)
    conn->transport->stats.ep.quic_cc_limited_entries++;
  else
    conn->transport->stats.ep.quic_app_limited_entries++;
}

static struct sockaddr *begin_active_rx(const transport_t *t,
                                        transport_conn_t *conn, size_t fd_idx,
                                        struct sockaddr *dest,
                                        const struct sockaddr *peer) {
  if (!t->is_server &&
      transport_address_is_wildcard(
          (const struct sockaddr *)&t->sockets[fd_idx].local_addr) &&
      transport_path_find_by_addresses(
          conn->quic, (const struct sockaddr *)&t->sockets[fd_idx].local_addr,
          peer) != SIZE_MAX)
    dest = (struct sockaddr *)&t->sockets[fd_idx].local_addr;
  conn->active_rx_valid = true;
  conn->active_rx_quic_path =
      transport_path_find_by_addresses(conn->quic, dest, peer);
  conn->active_rx_local = dest;
  conn->active_rx_remote = peer;
  return dest;
}

static void end_active_rx(transport_conn_t *conn) {
  conn->active_rx_valid = false;
  conn->active_rx_quic_path = SIZE_MAX;
  conn->active_rx_local = NULL;
  conn->active_rx_remote = NULL;
}

void transport_drive_dispatch(transport_t *t, size_t fd_idx, uint8_t *buf,
                              size_t len, struct sockaddr_storage *source,
                              const struct sockaddr_storage *destination,
                              uint32_t ifindex, uint8_t ecn) {
  t->sockets[fd_idx].bytes_received += len;

  struct sockaddr *psa = (struct sockaddr *)source;

  struct sockaddr_storage effective_dest = t->sockets[fd_idx].local_addr;
  if (transport_address_is_wildcard(
          (const struct sockaddr *)&t->sockets[fd_idx].local_addr) &&
      destination && destination->ss_family != AF_UNSPEC) {
    effective_dest = *destination;
    uint16_t port =
        t->sockets[fd_idx].local_addr.ss_family == AF_INET
            ? ((const struct sockaddr_in *)&t->sockets[fd_idx].local_addr)
                  ->sin_port
            : ((const struct sockaddr_in6 *)&t->sockets[fd_idx].local_addr)
                  ->sin6_port;
    if (effective_dest.ss_family == AF_INET)
      ((struct sockaddr_in *)&effective_dest)->sin_port = port;
    else if (effective_dest.ss_family == AF_INET6)
      ((struct sockaddr_in6 *)&effective_dest)->sin6_port = port;
  }

  transport_conn_t *flexicast_source = NULL;
  ptls_iovec_t flexicast_payload = ptls_iovec_init(NULL, 0);
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc && fc->receive_unicast_ecn(t, buf, len, psa, &flexicast_source,
                                    &flexicast_payload, ecn)) {
    if (flexicast_source && flexicast_payload.base &&
        !(flexicast_source->authenticated &&
          transport_simulated_loss(t, t->simulated_loss_rate))) {
      struct sockaddr *fc_dest = begin_active_rx(
          t, flexicast_source, fd_idx, (struct sockaddr *)&effective_dest, psa);
      (void)fc_dest;
      transport_protocol_receive_datagram(flexicast_source, flexicast_payload,
                                          false);
      end_active_rx(flexicast_source);
    }
    return;
  }

  quicly_decoded_packet_t decoded;
  size_t off = 0;
  while (off < len) {
    if (quicly_decode_packet(&t->quic_ctx, &decoded, buf, len, &off) ==
        SIZE_MAX)
      break;

    decoded.ecn = ecn;
    transport_conn_t *target = NULL;
    if (t->is_server) {
      /* Ordinary short-header traffic carries our stable master CID.
       * Avoid testing every earlier peer's reset tokens for each packet.
       * Initials, unknown CIDs and cache collisions retain the full path.
       */
      if (t->quic_ctx.cid_encryptor != NULL &&
          !QUICLY_PACKET_IS_LONG_HEADER(decoded.octets.base[0])) {
        transport_conn_t *hint =
            transport_connection_cache_find(t, &decoded.cid.dest.plaintext);
        if (hint && quicly_is_destination(hint->quic,
                                          (struct sockaddr *)&effective_dest,
                                          psa, &decoded))
          target = hint;
      }
      for (size_t i = 0; !target && i < t->conn_count; ++i) {
        if (quicly_is_destination(t->conns[i]->quic,
                                  (struct sockaddr *)&effective_dest, psa,
                                  &decoded)) {
          target = t->conns[i];
          transport_connection_cache_remember(t, target);
          break;
        }
      }
      if (!target && !t->shutting_down &&
          t->conn_count < t->limits.max_connections) {
        quicly_conn_t *new_quic = NULL;
        quicly_cid_plaintext_t connection_cid = t->next_cid;
        int accept_res = quicly_accept(
            &new_quic, &t->quic_ctx, (struct sockaddr *)&effective_dest, psa,
            &decoded, NULL, &connection_cid, NULL, NULL);
        if (accept_res == 0 && new_quic) {
          t->next_cid.master_id++;
          target = calloc(1, sizeof(transport_conn_t));
          if (!target) {
            quicly_free(new_quic);
            t->stats.ep.connections_rejected++;
            continue;
          }
          target->transport = t;
          target->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
          target->quic = new_quic;
          target->id = t->next_conn_id++;
          if (!init_connection_subscriptions(
                  target, t->limits.max_subscriptions_per_peer)) {
            quicly_free(new_quic);
            free(target);
            target = NULL;
            t->stats.ep.connections_rejected++;
            continue;
          }
          *quicly_get_data(new_quic) = target;
          t->conns[t->conn_count++] = target;
          t->topology_generation++;
          wake_deferred_schedulers_on_state_change(t);
          transport_connection_cache_remember(t, target);
          t->stats.ep.connections_accepted++;
        }
      } else if (!target && !t->shutting_down) {
        t->stats.ep.connections_rejected++;
      }
    } else {
      target = t->client_conn;
    }

    if (target && ifindex != 0) {
      for (size_t k = 0; k < TRANSPORT_MAX_PATHS; k++) {
        if (transport_address_equal(
                (const struct sockaddr *)&target->local_ifindex_cache[k].addr,
                (const struct sockaddr *)&effective_dest) ||
            target->local_ifindex_cache[k].addr.ss_family == AF_UNSPEC) {
          target->local_ifindex_cache[k].addr = effective_dest;
          target->local_ifindex_cache[k].ifindex = ifindex;
          break;
        }
      }
    }

    if (target && target->authenticated &&
        transport_simulated_loss(t, t->simulated_loss_rate))
      continue;

    if (target) {
      /* keep wildcard client tuple stable when path uses unbound source IP */
      struct sockaddr *receive_dest = begin_active_rx(
          t, target, fd_idx, (struct sockaddr *)&effective_dest, psa);
      quicly_error_t ret =
          quicly_receive(target->quic, receive_dest, psa, &decoded);
      end_active_rx(target);
      if (target->scheduler_retry_pending &&
          target->scheduler_retry_at_ms == INT64_MAX) {
        target->scheduler_retry_pending = false;
        target->scheduler_retry_at_ms = 0;
      }
      transport_tls_observe(target);
      if (ret != 0 && ret != QUICLY_ERROR_PACKET_IGNORED &&
          (ret != QUICLY_ERROR_STATE_EXHAUSTION ||
           quicly_close(target->quic, ret, "receive failure") != 0)) {
        discard_connection(target, ret, "receive failure");
        break;
      }
      quicly_stats_t stats;
      if (target->quic_ready && quicly_get_stats(target->quic, &stats) == 0)
        observe_quic_cc_state(target, &stats);
    }
  }
}

static uint64_t latest_path_rtt_us(const quicly_path_stats_t *stats) {
  if (!stats || !isfinite(stats->rtt.latest) || stats->rtt.latest <= 0.0f)
    return 0U;
  return (uint64_t)((double)stats->rtt.latest * 1000.0 + 0.5);
}

bool transport_sched_path_is_sbd_cooled(const transport_conn_t *conn,
                                        size_t quic_path, uint64_t now_ms) {
  if (!conn || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  const transport_sched_path_t *sp = &conn->sched_paths[quic_path];
  return sp->initialized && sp->sbd_cooldown_until_ms > now_ms;
}

bool transport_sched_path_is_schedulable(const transport_conn_t *conn,
                                         size_t quic_path, uint64_t now_ms) {
  if (!conn || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  if (transport_sched_path_is_sbd_cooled(conn, quic_path, now_ms))
    return false;
  if (!conn->active_set_initialized)
    return true;
  return transport_path_mask_test(&conn->active_path_mask, quic_path);
}

static const transport_conn_path_t *
sched_query_slot_const(const transport_conn_t *conn, size_t physical,
                       size_t native, size_t phys_owner) {
  if (!conn || native >= TRANSPORT_MAX_SEND_PATHS ||
      physical >= TRANSPORT_MAX_PATHS)
    return NULL;
  if (conn->native_paths[native].state_overridden)
    return &conn->native_paths[native];
  const transport_conn_path_t *primary = &conn->paths[physical];
  if (primary->state_overridden)
    return primary;
  size_t current = transport_conn_slot_owner(primary);
  if (native == phys_owner) {
    if (!conn->native_paths[phys_owner].state_overridden &&
        transport_conn_slot_owner(&conn->native_paths[phys_owner]) ==
            phys_owner)
      return &conn->native_paths[phys_owner];
    if (current == SIZE_MAX || current == phys_owner)
      return primary;
    return NULL;
  }
  if (current == native && !conn->native_paths[native].state_overridden &&
      transport_conn_slot_owner(&conn->native_paths[native]) == SIZE_MAX)
    return primary;
  return &conn->native_paths[native];
}

static bool sched_same_path(const transport_sched_path_t *sp,
                            const quicly_path_stats_t *stats) {
  return sp->initialized && sp->path_id == stats->path_id &&
         transport_endpoint_equal(&sp->local.sa, &stats->local.sa) &&
         transport_endpoint_equal(&sp->remote.sa, &stats->remote.sa);
}

/* Rank an idle standby and a loaded active path using the same unloaded
 * RTT/2 and loss estimate. Only the periodic/drive caller persists samples. */
static fp_t sched_path_cost(const transport_conn_t *conn, size_t p,
                            const quicly_path_stats_t *st,
                            const transport_conn_path_t *slot_p,
                            transport_sched_path_t *sp, uint64_t now_ns) {
  uint64_t lat_us = latest_path_rtt_us(st);
  if (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p &&
      slot_p->true_rtt_us > 0 && now_ns >= slot_p->true_rtt_at_ns &&
      now_ns - slot_p->true_rtt_at_ns <= QLINQ_TRUE_RTT_MAX_AGE_NS) {
    sp->probe_rtt_us = slot_p->true_rtt_us;
    sp->probe_rtt_at_ns = slot_p->true_rtt_at_ns;
    sp->prev_acked = st->acked;
  } else if (lat_us > 0 &&
             (sp->probe_rtt_us == 0 || st->acked > sp->prev_acked)) {
    uint64_t min_us = transport_path_min_rtt_us(st);
    fp_t cur_owd = transport_slot_relative_owd_fp(slot_p, p);
    /* On quiet paths quicly's latest RTT can retain the 25 ms ACK delay. */
    if (min_us > 0 && lat_us >= min_us + UINT64_C(24500) &&
        lat_us <= min_us + UINT64_C(25500) && cur_owd <= FP_FROM_FLOAT(0.002f))
      lat_us = min_us;
    sp->probe_rtt_us = transport_update_true_rtt_ewma(
        sp->probe_rtt_us, sp->probe_rtt_at_ns, lat_us, now_ns);
    sp->probe_rtt_at_ns = now_ns;
    sp->prev_acked = st->acked;
  }
  if (slot_p && slot_p->state_overridden && slot_p->state.initialized)
    return transport_path_intrinsic_cost(&slot_p->state);
  quicly_path_stats_t eff_st = *st;
  if (sp->probe_rtt_us > 0)
    eff_st.rtt.smoothed = (float)((double)sp->probe_rtt_us / 1000.0);
  path_t est = transport_path_estimate(&eff_st, 0U, 0U, 1200U, 0);
  if (slot_p && slot_p->measurement.initialized &&
      slot_p->measurement.quic_path == p && slot_p->measurement.loss_sampled)
    est.p = transport_path_recent_loss(&slot_p->measurement);
  path_state_t tmp = {0};
  transport_path_update_state(&tmp, &est, false);
  if (!transport_path_mask_test(&conn->standby_path_mask, p) && slot_p &&
      slot_p->state.initialized && slot_p->measurement.quic_path == p)
    tmp.p_ewma = slot_p->state.p_ewma;
  return transport_path_intrinsic_cost(&tmp);
}

static size_t
sched_pick_lowest_cost_path(const bool p_healthy[TRANSPORT_MAX_SEND_PATHS],
                            const bool p_cooled[TRANSPORT_MAX_SEND_PATHS],
                            const transport_path_mask_t *exclude,
                            const fp_t p_cost[TRANSPORT_MAX_SEND_PATHS]) {
  size_t best = SIZE_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p] || (p_cooled && p_cooled[p]) ||
        (exclude && transport_path_mask_test(exclude, p)))
      continue;
    if (best == SIZE_MAX || p_cost[p] < p_cost[best])
      best = p;
  }
  return best;
}

static void sched_sample_sbd_signals(
    transport_conn_t *conn, const quicly_path_stats_t p_stats[],
    transport_conn_path_t *const p_slot[], const bool p_healthy[],
    uint64_t now_ms, bool non_hot_flat[TRANSPORT_MAX_SEND_PATHS]) {
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p] || !p_slot[p] || p_slot[p]->state_overridden)
      continue;
    transport_sched_path_t *sp = &conn->sched_paths[p];
    uint64_t sent_delta =
        p_stats[p].sent >= sp->prev_sent ? p_stats[p].sent - sp->prev_sent : 0U;
    uint64_t acked_delta = p_stats[p].acked > sp->sbd_prev_acked
                               ? p_stats[p].acked - sp->sbd_prev_acked
                               : 0U;
    uint64_t lost_delta =
        p_stats[p].lost > sp->prev_lost ? p_stats[p].lost - sp->prev_lost : 0U;
    bool cwnd_drop =
        sp->prev_cwnd > 0 && p_stats[p].cwnd > 0 &&
        (uint64_t)p_stats[p].cwnd * 8U < (uint64_t)sp->prev_cwnd * 7U &&
        (lost_delta > 0 || p_stats[p].bytes_in_flight > 0);
    sp->prev_sent = p_stats[p].sent;
    sp->sbd_prev_acked = p_stats[p].acked;
    sp->prev_lost = p_stats[p].lost;
    sp->prev_cwnd = p_stats[p].cwnd;

    bool fresh_owd = false;
    uint64_t rel_owd_us = 0U;
    if (p_slot[p]->owd_initialized && p_slot[p]->telemetry_path == p &&
        p_slot[p]->owd_sample_seq != sp->sbd_prev_owd_seq) {
      fresh_owd = true;
      sp->sbd_prev_owd_seq = p_slot[p]->owd_sample_seq;
      rel_owd_us = fp_to_us(p_slot[p]->latest_owd_fp);
    }
    uint64_t min_us = transport_path_min_rtt_us(&p_stats[p]);
    uint64_t rtt_excess_us = 0U;
    if (acked_delta > 0) {
      uint64_t latest_us = latest_path_rtt_us(&p_stats[p]);
      if (min_us > 0 && latest_us > min_us + UINT64_C(26000))
        rtt_excess_us = latest_us - min_us - UINT64_C(25000);
      else if (!p_slot[p]->owd_initialized && p_stats[p].acked > 4U &&
               p_stats[p].bytes_in_flight > 0) {
        uint64_t srtt_us = transport_path_smoothed_rtt_us(&p_stats[p]);
        if (min_us > 0 && srtt_us > min_us + UINT64_C(8000))
          rtt_excess_us = srtt_us - min_us;
      }
    }
    uint64_t fwd_queue_us =
        rel_owd_us > rtt_excess_us ? rel_owd_us : rtt_excess_us;
    uint64_t spike_thresh_us = min_us / 3U;
    if (spike_thresh_us < UINT64_C(6000))
      spike_thresh_us = UINT64_C(6000);

    if ((fresh_owd || acked_delta > 0) && fwd_queue_us >= spike_thresh_us)
      sp->last_owd_spike_ms = now_ms;
    if (lost_delta > 0 || cwnd_drop)
      sp->last_cong_drop_ms = now_ms;
    if (sent_delta >= 2U && (fresh_owd || acked_delta >= 2U) &&
        fwd_queue_us < UINT64_C(2500) && lost_delta == 0 && !cwnd_drop)
      non_hot_flat[p] = true;
  }
}

static void sched_evaluate_sbd_pairs(
    transport_t *t, transport_conn_t *conn, const quicly_path_stats_t p_stats[],
    const size_t p_phys[], transport_conn_path_t *const p_slot[],
    const fp_t p_cost[], const bool p_healthy[], const bool non_hot_flat[],
    uint64_t now_ms) {
  for (size_t a = 0; a < TRANSPORT_MAX_SEND_PATHS; a++) {
    if (!p_healthy[a] || !p_slot[a] || p_slot[a]->state_overridden ||
        conn->sched_paths[a].sbd_cooldown_until_ms > now_ms ||
        (conn->active_set_initialized &&
         !transport_path_mask_test(&conn->active_path_mask, a)))
      continue;
    for (size_t b = a + 1U; b < TRANSPORT_MAX_SEND_PATHS; b++) {
      if (!p_healthy[b] || !p_slot[b] || p_slot[b]->state_overridden ||
          conn->sched_paths[b].sbd_cooldown_until_ms > now_ms ||
          (conn->active_set_initialized &&
           !transport_path_mask_test(&conn->active_path_mask, b)))
        continue;
      transport_sched_path_t *pa = &conn->sched_paths[a];
      transport_sched_path_t *pb = &conn->sched_paths[b];
      uint64_t srtt_a_ms = transport_path_smoothed_rtt_us(&p_stats[a]) / 1000U;
      uint64_t srtt_b_ms = transport_path_smoothed_rtt_us(&p_stats[b]) / 1000U;
      uint64_t corr_win_ms =
          2U * (srtt_a_ms > srtt_b_ms ? srtt_a_ms : srtt_b_ms);
      if (corr_win_ms < 80U)
        corr_win_ms = 80U;
      if (corr_win_ms > 250U)
        corr_win_ms = 250U;

      uint64_t ep_a = pa->last_owd_spike_ms > pa->last_cong_drop_ms
                          ? pa->last_owd_spike_ms
                          : pa->last_cong_drop_ms;
      uint64_t ep_b = pb->last_owd_spike_ms > pb->last_cong_drop_ms
                          ? pb->last_owd_spike_ms
                          : pb->last_cong_drop_ms;
      bool a_hot = ep_a > 0 && now_ms >= ep_a && now_ms - ep_a <= corr_win_ms;
      bool b_hot = ep_b > 0 && now_ms >= ep_b && now_ms - ep_b <= corr_win_ms;

      transport_sbd_pair_t *pair = transport_sbd_pair(conn, a, b);
      if (a_hot && b_hot && ep_a > pair->consumed_low_ms &&
          ep_b > pair->consumed_high_ms) {
        bool any_owd = (pa->last_owd_spike_ms > 0 &&
                        now_ms - pa->last_owd_spike_ms <= corr_win_ms) ||
                       (pb->last_owd_spike_ms > 0 &&
                        now_ms - pb->last_owd_spike_ms <= corr_win_ms);
        bool any_drop = (pa->last_cong_drop_ms > 0 &&
                         now_ms - pa->last_cong_drop_ms <= corr_win_ms) ||
                        (pb->last_cong_drop_ms > 0 &&
                         now_ms - pb->last_cong_drop_ms <= corr_win_ms);
        bool topo = transport_paths_share_topology_hint(
            &p_stats[a].local.sa, t->sockets[p_phys[a]].interface_index,
            t->sockets[p_phys[a]].interface_name, &p_stats[a].remote.sa,
            &p_stats[b].local.sa, t->sockets[p_phys[b]].interface_index,
            t->sockets[p_phys[b]].interface_name, &p_stats[b].remote.sa);
        uint8_t gain = topo ? 2U : 1U;
        if (any_owd && any_drop)
          gain++;
        uint8_t next_s = pair->score + gain;
        if (next_s > 12U)
          next_s = 12U;
        pair->score = next_s;
        pair->last_ms = now_ms;
        pair->consumed_low_ms = ep_a;
        pair->consumed_high_ms = ep_b;
      } else if ((a_hot != b_hot) &&
                 ((a_hot && ep_a > pair->consumed_low_ms && non_hot_flat[b]) ||
                  (b_hot && ep_b > pair->consumed_high_ms &&
                   non_hot_flat[a])) &&
                 pair->score > 0 && now_ms >= pair->last_ms + corr_win_ms) {
        pair->score--;
        pair->last_ms = now_ms;
        if (a_hot)
          pair->consumed_low_ms = ep_a;
        if (b_hot)
          pair->consumed_high_ms = ep_b;
        if (pair->score == 0)
          pair->demote_streak = 0;
      }

      if (pair->score >= QLINQ_SBD_SCORE_THRESHOLD) {
        bool a_wins =
            p_cost[a] < p_cost[b] ||
            (p_cost[a] == p_cost[b] && p_stats[a].cwnd >= p_stats[b].cwnd);
        size_t winner = a_wins ? a : b;
        size_t loser = a_wins ? b : a;
        transport_sched_path_t *pl = &conn->sched_paths[loser];
        uint32_t shift = pair->demote_streak < 2U ? pair->demote_streak : 2U;
        uint32_t base_cd = QLINQ_SBD_BASE_COOLDOWN_MS << shift;
        if (base_cd > QLINQ_SBD_MAX_COOLDOWN_MS)
          base_cd = QLINQ_SBD_MAX_COOLDOWN_MS;
        uint32_t cd_ms = base_cd;
        if (t->tls_ctx.random_bytes) {
          uint32_t r32 = 0;
          t->tls_ctx.random_bytes(&r32, sizeof(r32));
          cd_ms = transport_jitter_interval_ms(base_cd, r32, NULL, NULL);
        }
        pl->sbd_cooldown_until_ms = now_ms + cd_ms;
        pl->sbd_leader = (uint8_t)winner;
        if (pair->demote_streak < 4U)
          pair->demote_streak++;
        pa->last_owd_spike_ms = 0;
        pa->last_cong_drop_ms = 0;
        pb->last_owd_spike_ms = 0;
        pb->last_cong_drop_ms = 0;
        pair->consumed_low_ms = pair->consumed_high_ms = now_ms;
        pair->score = 2U;
        t->stats.ep.sbd_demotions++;
        if (loser == a)
          break;
      }
    }
  }
}

static void sched_apply_hysteresis_promotion(
    transport_t *t, transport_conn_t *conn, const bool p_healthy[],
    const bool p_cooled[], const fp_t p_cost[], uint64_t now_ms,
    bool periodic_sample, transport_path_mask_t *next_active) {
  size_t worst_act = SIZE_MAX;
  fp_t worst_c = -1;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!transport_path_mask_test(next_active, p))
      continue;
    if (worst_act == SIZE_MAX || p_cost[p] >= worst_c) {
      worst_act = p;
      worst_c = p_cost[p];
    }
  }
  size_t best_stby =
      sched_pick_lowest_cost_path(p_healthy, p_cooled, next_active, p_cost);
  fp_t best_sc =
      best_stby < TRANSPORT_MAX_SEND_PATHS ? p_cost[best_stby] : FP_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (p != best_stby)
      conn->sched_paths[p].hysteresis_win_streak = 0;
  }
  if (worst_act < TRANSPORT_MAX_SEND_PATHS &&
      best_stby < TRANSPORT_MAX_SEND_PATHS && worst_c > 0 && worst_c < FP_MAX &&
      best_sc > 0 && best_sc < FP_MAX) {
    transport_sched_path_t *ps = &conn->sched_paths[best_stby];
    if ((fp_wide_t)best_sc * 6 <= (fp_wide_t)worst_c * 5) {
      if (periodic_sample && ps->hysteresis_win_streak < UINT8_MAX)
        ps->hysteresis_win_streak++;
      if (ps->hysteresis_win_streak >= QLINQ_HYSTERESIS_WINDOW_STREAK) {
        transport_path_mask_clear(next_active, worst_act);
        transport_path_mask_set(next_active, best_stby);
        ps->hysteresis_win_streak = 0;
        conn->sched_paths[worst_act].hysteresis_win_streak = 0;
        t->stats.ep.active_path_promotions++;
      }
    } else if (best_sc < worst_c) {
      ps->hysteresis_win_streak = 0;
      if (periodic_sample &&
          (ps->hysteresis_last_suppressed_ms == 0 ||
           now_ms >= ps->hysteresis_last_suppressed_ms + 100U)) {
        ps->hysteresis_last_suppressed_ms = now_ms;
        t->stats.ep.hysteresis_suppressed_switches++;
      }
    } else {
      ps->hysteresis_win_streak = 0;
    }
  } else if (best_stby < TRANSPORT_MAX_SEND_PATHS) {
    conn->sched_paths[best_stby].hysteresis_win_streak = 0;
  }
}

transport_path_mask_t
transport_sched_select_paths(const transport_t *t, const transport_conn_t *conn,
                             const transport_path_mask_t *eligible,
                             uint64_t now_ms) {
  transport_path_mask_t selected = {0};
  if (!t || !conn || !conn->quic)
    return selected;
  size_t phys_owner[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    phys_owner[i] = SIZE_MAX;
  quicly_path_stats_t p_stats[TRANSPORT_MAX_SEND_PATHS];
  size_t p_phys[TRANSPORT_MAX_SEND_PATHS];
  bool p_healthy[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t healthy_count = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_phys[p] = SIZE_MAX;
    size_t phys;
    if (!transport_conn_resolve_quic_path(t, conn, p, true, &p_stats[p], &phys))
      continue;
    p_phys[p] = phys;
    if (phys_owner[phys] == SIZE_MAX)
      phys_owner[phys] = p;
    if (eligible && !transport_path_mask_test(eligible, p))
      continue;
    p_healthy[p] = true;
    healthy_count++;
  }
  bool p_cooled[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t non_cooled = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p])
      continue;
    const transport_sched_path_t *sp = &conn->sched_paths[p];
    bool same_inc = sched_same_path(sp, &p_stats[p]);
    if (!t->sbd_disabled && same_inc && sp->sbd_cooldown_until_ms > now_ms &&
        sp->sbd_leader < TRANSPORT_MAX_SEND_PATHS &&
        p_healthy[sp->sbd_leader] &&
        sched_same_path(&conn->sched_paths[sp->sbd_leader],
                        &p_stats[sp->sbd_leader])) {
      p_cooled[p] = true;
    } else {
      non_cooled++;
    }
  }
  if (non_cooled == 0 && healthy_count > 0)
    memset(p_cooled, 0, sizeof(p_cooled));
  size_t max_active =
      t->max_active_paths ? t->max_active_paths : QLINQ_MAX_PATHS;
  size_t count = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS && count < max_active; p++) {
    if (!p_healthy[p] || p_cooled[p])
      continue;
    if (healthy_count <= max_active ||
        (conn->active_set_initialized &&
         transport_path_mask_test(&conn->active_path_mask, p) &&
         sched_same_path(&conn->sched_paths[p], &p_stats[p]))) {
      transport_path_mask_set(&selected, p);
      count++;
    }
  }
  if (count == max_active || healthy_count <= max_active)
    return selected;

  fp_t costs[TRANSPORT_MAX_SEND_PATHS];
  uint64_t now_ns = transport_now_ns(t);
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p] || p_cooled[p] || transport_path_mask_test(&selected, p))
      continue;
    const transport_conn_path_t *slot =
        sched_query_slot_const(conn, p_phys[p], p, phys_owner[p_phys[p]]);
    transport_sched_path_t sample = {0};
    if (sched_same_path(&conn->sched_paths[p], &p_stats[p]))
      sample = conn->sched_paths[p];
    costs[p] = sched_path_cost(conn, p, &p_stats[p], slot, &sample, now_ns);
  }
  while (count < max_active) {
    size_t best =
        sched_pick_lowest_cost_path(p_healthy, p_cooled, &selected, costs);
    if (best == SIZE_MAX)
      break;
    transport_path_mask_set(&selected, best);
    count++;
  }
  return selected;
}

void transport_sched_refresh_paths(transport_t *t, transport_conn_t *conn,
                                   uint64_t now_ms, bool periodic_sample) {
  if (!t || !conn || !conn->quic)
    return;

  quicly_path_stats_t p_stats[TRANSPORT_MAX_SEND_PATHS];
  size_t p_phys[TRANSPORT_MAX_SEND_PATHS];
  transport_conn_path_t *p_slot[TRANSPORT_MAX_SEND_PATHS];
  fp_t p_cost[TRANSPORT_MAX_SEND_PATHS];
  bool p_healthy[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t healthy_count = 0;
  uint64_t now_ns = transport_now_ns(t);

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_phys[p] = SIZE_MAX;
    p_slot[p] = NULL;
    p_cost[p] = FP_MAX;
    if (quicly_get_path_stats(conn->quic, p, &p_stats[p]) != 0 ||
        p_stats[p].abandoned) {
      conn->sched_paths[p].initialized = false;
      continue;
    }
    size_t phys = transport_socket_for_source(t, &p_stats[p].local.sa);
    if (phys == SIZE_MAX || !quicly_is_path_available(conn->quic, p) ||
        transport_path_is_suspect(&p_stats[p]))
      continue;

    transport_conn_path_t *slot_p =
        transport_conn_slot_for_native(conn, phys, p);
    transport_sched_path_t *sp = &conn->sched_paths[p];
    if (!sched_same_path(sp, &p_stats[p])) {
      transport_path_mask_clear(&conn->active_path_mask, p);
      transport_path_mask_clear(&conn->standby_path_mask, p);
      uint64_t init_owd_seq =
          (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p)
              ? slot_p->owd_sample_seq
              : 0U;
      *sp = (transport_sched_path_t){.local = p_stats[p].local,
                                     .remote = p_stats[p].remote,
                                     .path_id = p_stats[p].path_id,
                                     .prev_cwnd = p_stats[p].cwnd,
                                     .prev_sent = p_stats[p].sent,
                                     .prev_acked = p_stats[p].acked,
                                     .sbd_prev_acked = p_stats[p].acked,
                                     .sbd_prev_owd_seq = init_owd_seq,
                                     .prev_lost = p_stats[p].lost,
                                     .initialized = true};
      for (size_t k = 0; k < TRANSPORT_MAX_SEND_PATHS; k++) {
        if (conn->sched_paths[k].sbd_leader == p)
          conn->sched_paths[k].sbd_cooldown_until_ms = 0;
        if (k != p)
          *transport_sbd_pair(conn, p, k) = (transport_sbd_pair_t){0};
      }
    }

    p_healthy[p] = true;
    p_phys[p] = phys;
    p_slot[p] = slot_p;
    healthy_count++;

    p_cost[p] = sched_path_cost(conn, p, &p_stats[p], slot_p, sp, now_ns);
  }

  /* immediately release SBD cooldowns whose leader became unhealthy */
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    transport_sched_path_t *sp = &conn->sched_paths[p];
    if (!sp->initialized || sp->sbd_cooldown_until_ms <= now_ms)
      continue;
    if (sp->sbd_leader >= TRANSPORT_MAX_SEND_PATHS ||
        !p_healthy[sp->sbd_leader]) {
      sp->sbd_cooldown_until_ms = 0;
    }
  }

  if (t->sbd_disabled) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->sched_paths[p].sbd_cooldown_until_ms = 0;
  }

  if (!t->sbd_disabled && periodic_sample && healthy_count >= 2U) {
    bool non_hot_flat[TRANSPORT_MAX_SEND_PATHS] = {0};
    sched_sample_sbd_signals(conn, p_stats, p_slot, p_healthy, now_ms,
                             non_hot_flat);
    sched_evaluate_sbd_pairs(t, conn, p_stats, p_phys, p_slot, p_cost,
                             p_healthy, non_hot_flat, now_ms);
  }

  bool p_cooled[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t non_cooled = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_cooled[p] = conn->sched_paths[p].sbd_cooldown_until_ms > now_ms;
    if (p_healthy[p] && !p_cooled[p])
      non_cooled++;
  }
  if (non_cooled == 0 && healthy_count > 0) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      conn->sched_paths[p].sbd_cooldown_until_ms = 0;
      p_cooled[p] = false;
    }
  }

  size_t max_k = t->max_active_paths != 0 ? (size_t)t->max_active_paths
                                          : (size_t)QLINQ_MAX_PATHS;
  if (max_k == 0)
    max_k = 1U;
  transport_path_mask_t prev_active = conn->active_path_mask;
  bool had_active = conn->active_set_initialized;
  bool lost_incumbent = false;
  transport_path_mask_t next_active = {0};
  size_t active_count = 0;

  if (had_active) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!transport_path_mask_test(&prev_active, p))
        continue;
      if (p_healthy[p] && !p_cooled[p] && active_count < max_k) {
        transport_path_mask_set(&next_active, p);
        active_count++;
      } else {
        lost_incumbent = true;
      }
    }
  }

  while (active_count < max_k) {
    size_t best =
        sched_pick_lowest_cost_path(p_healthy, p_cooled, &next_active, p_cost);
    if (best >= TRANSPORT_MAX_SEND_PATHS)
      break;
    transport_path_mask_set(&next_active, best);
    conn->sched_paths[best].hysteresis_win_streak = 0;
    active_count++;
    if (had_active && lost_incumbent &&
        !transport_path_mask_test(&prev_active, best))
      t->stats.ep.active_path_promotions++;
  }

  if (active_count == max_k) {
    sched_apply_hysteresis_promotion(t, conn, p_healthy, p_cooled, p_cost,
                                     now_ms, periodic_sample, &next_active);
  } else {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->sched_paths[p].hysteresis_win_streak = 0;
  }

  transport_path_mask_t next_standby = {0};
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (p_healthy[p] && !transport_path_mask_test(&next_active, p))
      transport_path_mask_set(&next_standby, p);
  }
  conn->active_path_mask = next_active;
  conn->standby_path_mask = next_standby;
  conn->active_set_initialized = !transport_path_mask_empty(&next_active);
}

/* attribute connection-wide ECN counters only to paths with clear ACK ownership
 * across distinct QUIC packet-number spaces */
void transport_conn_observe_ecn_sample(transport_t *t, transport_conn_t *conn,
                                       uint64_t ecn_tot, uint64_t ecn_ce,
                                       uint64_t now_ms) {
  if (!t || !conn || !conn->quic)
    return;
  uint64_t cur_acked[TRANSPORT_MAX_SEND_PATHS] = {0};
  uint64_t delta_acked[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t path_physical[TRANSPORT_MAX_SEND_PATHS];
  bool path_live[TRANSPORT_MAX_SEND_PATHS] = {false};
  size_t live_paths = 0;
  size_t prev_live_paths = 0;
  size_t only_live_path = SIZE_MAX;
  size_t ack_owners = 0;
  size_t only_ack_owner = SIZE_MAX;
  bool any_departed = false;

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    path_physical[p] = SIZE_MAX;
    if (conn->ecn_baseline_init && conn->ecn_prev_live[p])
      prev_live_paths++;
    quicly_path_stats_t stats;
    int st_rc = quicly_get_path_stats(conn->quic, p, &stats);
    if (st_rc != 0 || stats.abandoned) {
      if (conn->ecn_baseline_init &&
          (conn->ecn_prev_live[p] ||
           (st_rc == 0 && stats.acked > conn->ecn_prev_acked[p]))) {
        any_departed = true;
      }
      cur_acked[p] = st_rc == 0 ? stats.acked : 0U;
      continue;
    }
    path_live[p] = true;
    path_physical[p] = transport_socket_for_source(t, &stats.local.sa);
    cur_acked[p] = stats.acked;
    live_paths++;
    only_live_path = p;
    if (conn->ecn_baseline_init) {
      if (!conn->ecn_prev_live[p]) {
        if (cur_acked[p] > 0) {
          delta_acked[p] = cur_acked[p];
          ack_owners++;
          only_ack_owner = p;
        }
      } else if (cur_acked[p] > conn->ecn_prev_acked[p]) {
        delta_acked[p] = cur_acked[p] - conn->ecn_prev_acked[p];
        ack_owners++;
        only_ack_owner = p;
      } else if (cur_acked[p] < conn->ecn_prev_acked[p]) {
        /* path space recycled across an abandonment */
        any_departed = true;
      }
    }
  }

  if (!conn->ecn_baseline_init || ecn_tot < conn->last_ecn_total ||
      ecn_ce < conn->last_ecn_ce) {
    conn->ecn_baseline_init = true;
    conn->last_ecn_total = ecn_tot;
    conn->last_ecn_ce = ecn_ce;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      conn->ecn_prev_acked[p] = cur_acked[p];
      conn->ecn_prev_live[p] = path_live[p];
    }
    return;
  }

  uint64_t d_tot = ecn_tot - conn->last_ecn_total;
  uint64_t d_ce = ecn_ce - conn->last_ecn_ce;
  conn->last_ecn_total = ecn_tot;
  conn->last_ecn_ce = ecn_ce;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    conn->ecn_prev_acked[p] = cur_acked[p];
    conn->ecn_prev_live[p] = path_live[p];
  }

  bool updated[TRANSPORT_MAX_SEND_PATHS] = {false};
  if ((d_ce > 0 || d_tot > 0) && !any_departed) {
    if (ack_owners == 1 || (live_paths == 1 && prev_live_paths == 1 &&
                            only_live_path < TRANSPORT_MAX_SEND_PATHS)) {
      size_t target_p = ack_owners == 1 ? only_ack_owner : only_live_path;
      size_t physical = path_physical[target_p];
      if (physical < t->socket_count &&
          quicly_is_path_available(conn->quic, target_p)) {
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(conn, physical, target_p);
        if (slot && !slot->state_overridden && slot->measurement.initialized &&
            slot->measurement.quic_path == target_p) {
          transport_path_observe_ecn_delta(&slot->measurement, d_tot, d_ce,
                                           now_ms);
          updated[target_p] = true;
        }
      }
    } else if (d_ce == 0 && ack_owners > 1) {
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        size_t physical = path_physical[p];
        if (delta_acked[p] == 0 || physical >= t->socket_count ||
            !quicly_is_path_available(conn->quic, p))
          continue;
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(conn, physical, p);
        if (slot && !slot->state_overridden && slot->measurement.initialized &&
            slot->measurement.quic_path == p) {
          transport_path_observe_ecn_delta(&slot->measurement, delta_acked[p],
                                           0, now_ms);
          updated[p] = true;
        }
      }
    }
  }

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    size_t physical = path_physical[p];
    if (!path_live[p] || updated[p] || physical >= t->socket_count ||
        !quicly_is_path_available(conn->quic, p))
      continue;
    transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, physical, p);
    if (slot && !slot->state_overridden && slot->measurement.initialized &&
        slot->measurement.quic_path == p) {
      transport_path_decay_ecn(&slot->measurement, now_ms);
    }
  }
}

void transport_conn_observe_ecn(transport_t *t, transport_conn_t *conn,
                                uint64_t now_ms) {
  if (!t || !conn || !conn->quic)
    return;
  quicly_stats_t qstats;
  if (quicly_get_stats(conn->quic, &qstats) != 0)
    return;
  uint64_t ecn_ce = qstats.num_packets.acked_ecn_counts[2];
  uint64_t ecn_tot = qstats.num_packets.acked_ecn_counts[0] +
                     qstats.num_packets.acked_ecn_counts[1] + ecn_ce;
  transport_conn_observe_ecn_sample(t, conn, ecn_tot, ecn_ce, now_ms);
}

static void update_path_measurements(transport_t *t, uint64_t now) {
  if (now - t->last_pathflow_update >= QLINQ_PATHFLOW_UPDATE_MS) {
    t->last_pathflow_update = now;
    /* Peer limits are unchanged throughout this synchronous update. Resolve
     * their common symbol size once, instead of scanning the cohort again
     * for each connection. */
    size_t symbol_size = transport_get_datagram_symbol_size(t);
    if (symbol_size == 0)
      symbol_size =
          1200; /* measurement units while every native queue is full */

    size_t update_count = transport_connection_count(t);
    for (size_t c = 0; c < update_count; c++) {
      transport_conn_t *target = transport_connection_at(t, c);
      if (!target || !target->quic)
        continue;
      bool socket_has_slot[TRANSPORT_MAX_PATHS] = {0};
      for (size_t mapped = 0; mapped < TRANSPORT_MAX_SEND_PATHS; mapped++) {
        quicly_path_stats_t stats;
        size_t physical = SIZE_MAX;
        if (quicly_get_path_stats(target->quic, mapped, &stats) == 0 &&
            !stats.abandoned) {
          physical = transport_socket_for_source(t, &stats.local.sa);
        }
        if (physical == SIZE_MAX) {
          if (!target->native_paths[mapped].state_overridden) {
            memset(&target->native_paths[mapped], 0,
                   sizeof(target->native_paths[mapped]));
          }
          continue;
        }
        socket_has_slot[physical] = true;
        if (!target->native_paths[mapped].state_overridden &&
            target->native_paths[mapped].measurement.initialized &&
            (!transport_endpoint_equal(
                 &stats.local.sa,
                 &target->native_paths[mapped].measurement.baseline.local.sa) ||
             !transport_endpoint_equal(&stats.remote.sa,
                                       &target->native_paths[mapped]
                                            .measurement.baseline.remote.sa))) {
          memset(&target->native_paths[mapped], 0,
                 sizeof(target->native_paths[mapped]));
        }
        if (!quicly_is_path_available(target->quic, mapped) ||
            transport_path_is_suspect(&stats))
          continue;
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(target, physical, mapped);
        if (slot != &target->native_paths[mapped] &&
            !target->native_paths[mapped].state_overridden &&
            !target->paths[physical].state_overridden) {
          memset(&target->native_paths[mapped], 0,
                 sizeof(target->native_paths[mapped]));
        }
        if (slot->state_overridden)
          continue;
        size_t queued =
            quicly_get_num_datagram_frames_path(target->quic, mapped);
        if (transport_path_measure_on_path(&slot->measurement, target->quic,
                                           &stats, mapped, queued, now)) {
          memset(&slot->state, 0, sizeof(slot->state));
          memset(&slot->budget, 0, sizeof(slot->budget));
        }
        fp_t relative_owd =
            slot->owd_initialized && slot->telemetry_path == mapped
                ? slot->latest_owd_fp
                : 0;
        path_t sample = transport_path_estimate(
            &stats, queued, t->sockets[physical].egress.bytes, symbol_size,
            relative_owd);
        sample.p = transport_path_recent_loss(&slot->measurement);
        if (t->socket_count > 1 || quicly_is_multipath(target->quic)) {
          fp_t cap = transport_path_probe_cap(&slot->measurement, &stats,
                                              symbol_size, now);
          if (sample.b > cap)
            sample.b = cap;
        }
        transport_path_update_state(&slot->state, &sample, true);
      }
      transport_conn_observe_ecn(t, target, now);
      for (size_t i = 0; i < t->socket_count; i++) {
        if (target->paths[i].state_overridden)
          continue;
        size_t owner = transport_conn_slot_owner(&target->paths[i]);
        quicly_path_stats_t owner_stats;
        bool owner_live =
            socket_has_slot[i] && owner < TRANSPORT_MAX_SEND_PATHS &&
            quicly_get_path_stats(target->quic, owner, &owner_stats) == 0 &&
            !owner_stats.abandoned &&
            transport_socket_for_source(t, &owner_stats.local.sa) == i;
        if (!owner_live) {
          /* a newly available path must start from its own measurements */
          memset(&target->paths[i].state, 0, sizeof(target->paths[i].state));
          memset(&target->paths[i].measurement, 0,
                 sizeof(target->paths[i].measurement));
          memset(&target->paths[i].budget, 0, sizeof(target->paths[i].budget));
        }
      }
      transport_sched_refresh_paths(t, target, now, true);
    }
  }
}

static void service_connections(transport_t *t, uint64_t now) {
  size_t active_count = transport_connection_count(t);
  t->send_backlog = false;
  size_t quantum =
      active_count == 0
          ? 0
          : t->limits.max_packets_per_service / active_count +
                (t->limits.max_packets_per_service % active_count != 0);
  transport_publish_service_open_blocks(t);
  for (size_t i = 0; i < active_count; ++i) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;

    if (!conn->quic_ready && quicly_connection_is_ready(conn->quic)) {
      conn->quic_ready = true;
    }
    transport_tls_observe(conn);
    transport_protocol_resume_deferred(conn);
    if (conn->abandoned_interface_generation != t->interface_generation) {
      abandon_removed_paths(conn);
      conn->abandoned_interface_generation = t->interface_generation;
    }
    try_open_pending_paths(t, conn, now);
    if (conn->quic_ready)
      (void)transport_protocol_send_hello(conn);
    transport_protocol_maybe_emit_connected(conn);
    refresh_scheduler_paths(conn);
    transport_sched_refresh_paths(t, conn, now, false);
    transport_probe_tick(conn, (int64_t)now);

    /* Return to ACK reception and the application after a bounded send turn.
     * A fast path must not drain an entire stream window in this loop. */
    bool conn_alive = true;
    size_t remaining = quantum;
    while (remaining != 0) {
      bool egress_has_room = t->socket_count == 0;
      for (size_t p = 0; p < t->socket_count; p++) {
        if (transport_egress_can_accept(&t->sockets[p].egress, 64U,
                                        64U * 1500U)) {
          egress_has_room = true;
          break;
        }
      }
      if (!egress_has_room)
        break;

      quicly_address_t dest, src;
      struct iovec dgrams[64];
      size_t num_dgrams = 64;
      transport_egress_meta_t packet_meta[64] = {0};
      /* qlinq_path_scheduler_send chooses one path for each native batch.
       * Quicly may consume the whole output batch on that path, so bound
       * stream-only multipath batches to keep a single decision from steering
       * 64 packets. Datagram publication retains its 64-packet queue batch. */
      bool stream_only_multipath =
          transport_path_mask_has_multiple(&conn->scheduler_paths) &&
          !quicly_has_datagram_frames(conn->quic);
      if (stream_only_multipath)
        num_dgrams = QLINQ_STREAM_MULTIPATH_SEND_BATCH;
      /* account STREAM bytes after each short mixed batch */
      bool mixed =
          conn->dgram_stage_count && transport_conn_has_stream_work(conn);
      quicly_stats_t stats;
      uint64_t stream_bytes_before = 0;
      if (mixed) {
        if (num_dgrams > 2U)
          num_dgrams = 2U;
        mixed = quicly_get_stats(conn->quic, &stats) == 0;
        if (mixed)
          stream_bytes_before = stats.num_bytes.stream_data_sent;
      }
      /* A rejected native packet counts toward QUIC congestion control. Bound
       * speculative timed output to one packet before testing UDP acceptance.
       */
      if (conn->dgram_finite_count || has_scoped_stream_work(conn))
        num_dgrams = 1;
      if (num_dgrams > remaining)
        num_dgrams = remaining;
      /* Save this classification: quicly_send may drain queued DATAGRAMs.
       * Stream-only output uses smaller UDP aggregates independently of the
       * native batch size; retained egress must carry the same limit. */
      conn->pending_send_meta = (transport_egress_meta_t){
          .peer_id = conn->id, .uplink_id = UINT8_MAX};
      conn->packet_meta = packet_meta;
      conn->packet_meta_count = num_dgrams;
      quicly_error_t send_res =
          quicly_send(conn->quic, &dest, &src, dgrams, &num_dgrams,
                      t->send_buffer, sizeof(t->send_buffer));
      conn->packet_meta = NULL;
      conn->packet_meta_count = 0;
      if (send_res == 0) {
        if (conn->pending_send_meta.has_app_payload && num_dgrams) {
          assert(num_dgrams == 1 && !packet_meta[0].has_app_payload);
          packet_meta[0] = conn->pending_send_meta;
        }
        if (conn->quic_ready && quicly_get_stats(conn->quic, &stats) == 0) {
          observe_quic_cc_state(conn, &stats);
          if (mixed && num_dgrams != 0) {
            uint64_t stream_bytes =
                stats.num_bytes.stream_data_sent - stream_bytes_before;
            int64_t room =
                QLINQ_MIXED_DRR_MAX_DEFICIT_BYTES - conn->dgram_drr_deficit;
            conn->dgram_drr_deficit +=
                stream_bytes < (uint64_t)room ? (int64_t)stream_bytes : room;
          }
        }
        if (num_dgrams == 0)
          break;
        remaining -= num_dgrams;
        if (remaining == 0)
          t->send_backlog = true;

        size_t out_fd_index = SIZE_MAX;
        for (size_t k = 0; k < t->socket_count; k++) {
          if (transport_endpoint_equal(
                  (const struct sockaddr *)&t->sockets[k].local_addr,
                  &src.sa)) {
            out_fd_index = k;
            break;
          }
        }
        if (out_fd_index == SIZE_MAX) {
          /* A validated wildcard-bound path learns a concrete local IP.
           * Preserve its ephemeral port when choosing among striped sockets;
           * address-only wildcard fallback otherwise sends its replies through
           * the first socket and prevents the alternate path validating. */
          quicly_path_stats_t source_stats = {.local = src};
          for (size_t k = 0; k < t->socket_count; k++) {
            if (transport_path_matches_local(&source_stats,
                                             &t->sockets[k].local_addr)) {
              out_fd_index = k;
              break;
            }
          }
        }

        if (out_fd_index == SIZE_MAX) {
          t->stats.ep.udp_send_errors += num_dgrams;
          for (size_t k = 0; k < num_dgrams; k++)
            record_socket_egress_outcome(t, -1, &packet_meta[k], 1,
                                         dgrams[k].iov_len, false);
          transport_log(t, QLINQ_LOG_ERROR, "udp", conn->id, SIZE_MAX,
                        "no socket matches QUIC source address");
          for (size_t k = 0; k < num_dgrams; k++)
            free(packet_meta[k].fec_data);
          continue;
        }

        uint8_t gso_segments =
            stream_only_multipath
                ? QLINQ_STREAM_MULTIPATH_GSO_SEGMENTS
                : (quicly_is_multipath(conn->quic) ? 0
                                                   : QLINQ_STREAM_GSO_SEGMENTS);

        const struct sockaddr *egress_source = NULL;
        uint32_t egress_ifindex = 0;
        if (transport_address_is_wildcard(
                (const struct sockaddr *)&t->sockets[out_fd_index]
                    .local_addr)) {
          egress_source = (const struct sockaddr *)&src.sa;
          for (size_t idx = 0; idx < TRANSPORT_MAX_PATHS; idx++) {
            if (transport_address_equal(
                    (const struct sockaddr *)&conn->local_ifindex_cache[idx]
                        .addr,
                    &src.sa)) {
              egress_ifindex = conn->local_ifindex_cache[idx].ifindex;
              break;
            }
          }
          if (egress_ifindex == 0)
            egress_ifindex = t->sockets[out_fd_index].interface_index;
        } else if (t->sockets[out_fd_index].restrict_egress) {
          egress_source =
              (const struct sockaddr *)&t->sockets[out_fd_index].local_addr;
          egress_ifindex = t->sockets[out_fd_index].interface_index;
        }

        if (!transport_egress_submit_pktinfo_meta(
                &t->sockets[out_fd_index].egress,
                t->sockets[out_fd_index].egress_id, &dest.sa,
                quicly_get_socklen(&dest.sa), egress_source, egress_ifindex,
                dgrams, packet_meta, num_dgrams, gso_segments,
                quicly_send_get_ecn_bits(conn->quic)))
          transport_log(t, QLINQ_LOG_WARNING, "udp", conn->id, out_fd_index,
                        "egress queue exhausted");
        for (size_t k = 0; k < num_dgrams; k++)
          free(packet_meta[k].fec_data);
      } else {
        for (size_t k = 0; k < 64U; k++)
          free(packet_meta[k].fec_data);
        for (size_t k = 0; k < num_dgrams; k++)
          record_socket_egress_outcome(t, -1, &packet_meta[k], 1,
                                       dgrams[k].iov_len, false);
        if (send_res == QUICLY_ERROR_FREE_CONNECTION) {
          conn_alive = false;
          discard_connection(conn, send_res, NULL);
          if (t->is_server)
            i--;
          active_count = transport_connection_count(t);
          break;
        }
        if (send_res != QUICLY_ERROR_STATE_EXHAUSTION ||
            quicly_close(conn->quic, send_res, "send failure") != 0) {
          conn_alive = false;
          discard_connection(conn, send_res, "send failure");
          if (t->is_server)
            i--;
          active_count = transport_connection_count(t);
        }
        break;
      }
    }
    if (conn_alive && conn->quic)
      transport_sched_refresh_paths(t, conn, now, false);
  }
}

static int64_t group_bucket_flush_deadline(const transport_t *t,
                                           size_t bucket_index) {
  const transport_pending_group_t *group = &t->pending_groups[bucket_index];
  if (group->size == 0 ||
      group->started_at_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS)
    return INT64_MAX;
  int64_t deadline = (int64_t)group->started_at_ms + QLINQ_GROUP_FLUSH_MS;
  if (group->min_expires_ns) {
    uint64_t slowest_owd_us = 0;
    for (size_t i = 0; i < transport_connection_count(t); i++) {
      transport_conn_t *conn = transport_connection_at((transport_t *)t, i);
      if (!conn || !conn->quic ||
          !transport_publish_recipient_eligible(t, conn, &group->track_id))
        continue;
      for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++) {
        quicly_path_stats_t stats;
        if (!quicly_is_path_available(conn->quic, path) ||
            quicly_get_path_stats(conn->quic, path, &stats) ||
            transport_path_is_suspect(&stats))
          continue;
        const transport_local_path_t *socket = native_path_socket(conn, path);
        if (!socket || !qlinq_route_policy_allows_uplink(
                           &group->route_policy, socket->uplink_id,
                           socket->egress_confined))
          continue;
        uint64_t owd_us;
        transport_conn_path_latency_us(t, conn, (size_t)(socket - t->sockets),
                                       path, &stats, &owd_us, NULL, NULL);
        if (owd_us > slowest_owd_us)
          slowest_owd_us = owd_us;
      }
    }
    int64_t latest =
        (int64_t)(departure_cutoff(group->min_expires_ns, slowest_owd_us) /
                  UINT64_C(1000000));
    if (latest < (int64_t)group->started_at_ms)
      latest = (int64_t)group->started_at_ms;
    if (latest < deadline)
      deadline = latest;
  }
  /* a checkpoint ACK can make room before the retry timer; only actual cache
   * releases bypass backoff, not repeated readiness or timeout queries */
  if (group->flush_retry_cache_releases ==
          t->stats.ep.recovery_cache_releases &&
      group->flush_retry_at_ms > deadline)
    deadline = group->flush_retry_at_ms;
  return deadline;
}

static int64_t group_flush_deadline(const transport_t *t) {
  int64_t earliest = INT64_MAX;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    int64_t deadline = group_bucket_flush_deadline(t, b);
    if (deadline < earliest)
      earliest = deadline;
  }
  return earliest;
}

static void flush_group_on_timer(transport_t *t) {
  int64_t now = transport_now_ms(t);
  transport_publish_flush_idle_frontiers(t, now);
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    int64_t deadline = group_bucket_flush_deadline(t, b);
    if (deadline == INT64_MAX || now < deadline)
      continue;
    if (transport_publish_flush_group_bucket(t, b))
      continue;
    /* preserve the group's original age and frozen identity after failure;
     * explicit publish/flush/finish calls do not consult this timer deadline */
    int64_t retry_now = transport_now_ms(t);
    t->pending_groups[b].flush_retry_at_ms =
        retry_now > INT64_MAX - QLINQ_GROUP_FLUSH_RETRY_MS
            ? INT64_MAX
            : retry_now + QLINQ_GROUP_FLUSH_RETRY_MS;
    t->pending_groups[b].flush_retry_cache_releases =
        t->stats.ep.recovery_cache_releases;
  }
}

bool transport_engine_begin_turn(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  if (t->tick_active || t->turn_active || t->callback_depth) {
    t->stats.recursive_tick_rejections++;
    return false;
  }
  t->turn_active = t->tick_active = true;
  for (size_t i = 0; i < t->socket_count; i++) {
    transport_local_path_t *socket = &t->sockets[i];
    transport_egress_expire(&socket->egress, socket->egress_id,
                            transport_now_ns(t));
    (void)transport_egress_flush(&socket->egress, socket->egress_id);
  }

  int64_t now_nack_ms = transport_now_ms(t);
  if (!t->is_server && !t->client_conn && t->reconnect_enabled &&
      !t->shutting_down && now_nack_ms >= t->reconnect_at_ms) {
    t->stats.ep.reconnect_attempts++;
    t->reconnect_in_progress = true;
    if (!start_client_connection(t)) {
      t->stats.ep.reconnect_failed++;
      t->reconnect_in_progress = false;
      schedule_client_reconnect(t, now_nack_ms);
      transport_log(t, QLINQ_LOG_WARNING, "connection", 0, SIZE_MAX,
                    "reconnect attempt failed; retry scheduled");
    }
  }

  transport_recovery_tick(t, now_nack_ms);

  flush_group_on_timer(t);

  t->tick_active = false;
  return true;
}
void transport_engine_end_turn(transport_t *t) {
  if (!transport_owner_ok(t) || !t->turn_active || t->tick_active)
    return;
  t->tick_active = true;
  bool should_retry_group = false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size != 0 &&
        t->pending_groups[b].flush_retry_at_ms != 0 &&
        t->pending_groups[b].flush_retry_cache_releases !=
            t->stats.ep.recovery_cache_releases) {
      should_retry_group = true;
      break;
    }
  }
  if (should_retry_group)
    flush_group_on_timer(t);
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->tick(t);
  uint64_t now = transport_now_ms(t);
  update_path_measurements(t, now);
  service_connections(t, now);
  t->tick_active = false;
  t->turn_active = false;
}

static bool subscribe_connection(transport_conn_t *conn,
                                 const moq_track_id_t *track_id) {
  if (!transport_tls_application_allowed(conn) || !conn->protocol_ready ||
      !conn->authenticated || !conn->stream ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;

  size_t subscribe_len = QLINQ_WIRE_FRAME_HEADER_SIZE + 4U +
                         strnlen(track_id->name, QLINQ_WIRE_MAX_TRACK_NAME);
  if (!transport_stream_can_accept(conn->stream, subscribe_len, false))
    return false;

  const track_subscription_t *existing = transport_subscriptions_find_const(
      &conn->receive_subscriptions, track_id);
  if (existing && existing->track_id.flags != track_id->flags)
    return false;
  uint8_t alias = existing ? existing->alias : 0;
  if (!existing) {
    if (transport_subscriptions_count(&conn->receive_subscriptions) >=
        conn->negotiated_limits.max_subscriptions_per_peer)
      return false;
    if (track_id->name[0] == '\0' &&
        !conn->receive_subscriptions.retired_alias[(uint8_t)track_id->type] &&
        !conn->receive_subscriptions.states[(uint8_t)track_id->type]) {
      alias = (uint8_t)track_id->type;
    } else {
      int next_alias = transport_subscriptions_allocate_alias(
          &conn->receive_subscriptions, 8);
      if (next_alias < 0)
        return false;
      alias = (uint8_t)next_alias;
    }
    if (!transport_subscriptions_add(&conn->receive_subscriptions,
                                     track_id->type, track_id->flags,
                                     track_id->name, alias))
      return false;
  }

  if (!transport_stream_write_track_frame(conn->stream, QLINQ_WIRE_SUBSCRIBE,
                                          alias, track_id)) {
    if (!existing)
      transport_subscriptions_remove(&conn->receive_subscriptions,
                                     track_id->type, track_id->name);
    return false;
  }
  if (!existing && transport_object_gap(conn, alias))
    memset(transport_object_gap(conn, alias), 0,
           sizeof(*transport_object_gap(conn, alias)));
  return true;
}

bool transport_subscribe_conn(transport_t *t, transport_conn_t *conn,
                              moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id) ||
      !transport_has_connection(t, conn))
    return false;
  return subscribe_connection(conn, &track_id);
}

bool transport_subscribe(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;
  if (!t->is_server)
    return t->client_conn && subscribe_connection(t->client_conn, &track_id);

  bool found = false;
  bool succeeded = true;
  for (size_t i = 0; i < t->conn_count; i++) {
    transport_conn_t *conn = t->conns[i];
    if (!conn || !conn->protocol_ready || !conn->authenticated)
      continue;
    found = true;
    if (!subscribe_connection(conn, &track_id))
      succeeded = false;
  }
  return !found || succeeded;
}

static bool unsubscribe_connection(transport_t *t, transport_conn_t *conn,
                                   const moq_track_id_t *track_id) {
  if (!transport_tls_application_allowed(conn) || !conn->protocol_ready ||
      !conn->authenticated || !conn->stream ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;

  const track_subscription_t *subscription = transport_subscriptions_find_const(
      &conn->receive_subscriptions, track_id);
  if (!subscription)
    return false;
  moq_track_id_t subscribed_track = subscription->track_id;
  uint8_t alias = subscription->alias;
  size_t unsubscribe_len =
      QLINQ_WIRE_FRAME_HEADER_SIZE + 4U +
      strnlen(subscribed_track.name, QLINQ_WIRE_MAX_TRACK_NAME);
  if (!transport_stream_can_accept(conn->stream, unsubscribe_len, false) ||
      !transport_stream_write_track_frame(conn->stream, QLINQ_WIRE_UNSUBSCRIBE,
                                          alias, &subscribed_track))
    return false;

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->unsubscribe(t, conn, &subscribed_track);
  memset(transport_object_gap(conn, alias), 0,
         sizeof(*transport_object_gap(conn, alias)));
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1))
    if (conn->receive->assemblers[i].total_symbols &&
        conn->receive->assemblers[i].track_id == alias)
      transport_release_assembler(t, &conn->receive->assemblers[i]);
  if (conn->receive) {
    for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
      if (conn->receive->subblock_frames[i].active &&
          conn->receive->subblock_frames[i].alias == alias) {
        for (size_t j = 0; j < QLINQ_MAX_SUBBLOCKS_PER_FRAME; j++)
          free(conn->receive->subblock_frames[i].slices[j]);
        memset(&conn->receive->subblock_frames[i], 0,
               sizeof(conn->receive->subblock_frames[i]));
      }
    }
  }
  /* only subscriptions that can elicit peer control frames need alias
   * retirement; ordinary reliable and non-flexicast media aliases can be
   * reused immediately without exhausting the alias pool */
  transport_track_profile_t rx_profile =
      transport_get_receive_track_profile(t, &subscribed_track);
  bool needs_control_retire =
      rx_profile.checkpoint_recovery || rx_profile.grouped_records ||
      (t->flexicast_enabled && !t->is_server &&
       (conn->peer_capabilities & QLINQ_WIRE_CAP_FLEXICAST_DATAGRAM) != 0 &&
       (subscribed_track.flags & MOQ_TRACK_FLAG_RELIABLE) == 0);
  if (needs_control_retire)
    transport_subscriptions_retire(&conn->receive_subscriptions, alias);
  transport_subscriptions_remove(&conn->receive_subscriptions,
                                 subscribed_track.type, subscribed_track.name);
  return true;
}

bool transport_unsubscribe(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;

  if (!t->is_server)
    return t->client_conn &&
           unsubscribe_connection(t, t->client_conn, &track_id);

  bool found = false;
  bool succeeded = true;
  for (size_t i = 0; i < t->conn_count; i++) {
    transport_conn_t *conn = t->conns[i];
    if (!conn || !transport_subscriptions_contains(&conn->receive_subscriptions,
                                                   &track_id))
      continue;
    found = true;
    if (!unsubscribe_connection(t, conn, &track_id))
      succeeded = false;
  }
  return !found || succeeded;
}

static bool request_keyframe_conn(transport_conn_t *conn, uint8_t alias,
                                  const moq_track_id_t *track_id) {
  if (!conn || !transport_tls_application_allowed(conn) ||
      !conn->protocol_ready || !conn->authenticated || !conn->stream ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  size_t keyframe_len = QLINQ_WIRE_FRAME_HEADER_SIZE + 4U +
                        strnlen(track_id->name, QLINQ_WIRE_MAX_TRACK_NAME);
  if (!transport_stream_can_accept(conn->stream, keyframe_len, true))
    return false;
  return transport_stream_write_track_frame(
      conn->stream, QLINQ_WIRE_KEYFRAME_REQUEST, alias, track_id);
}

bool transport_request_keyframe(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;

  if (!t->is_server) {
    if (!t->client_conn)
      return false;
    const track_subscription_t *sub = transport_subscriptions_find_const(
        &t->client_conn->receive_subscriptions, &track_id);
    return request_keyframe_conn(t->client_conn, sub ? sub->alias : 0,
                                 &track_id);
  }

  bool sent = false;
  for (size_t i = 0; i < t->conn_count; i++) {
    transport_conn_t *conn = t->conns[i];
    if (!conn)
      continue;
    const track_subscription_t *sub = transport_subscriptions_find_const(
        &conn->receive_subscriptions, &track_id);
    if (!sub)
      continue;
    if (request_keyframe_conn(conn, sub->alias, &track_id))
      sent = true;
  }
  return sent;
}

bool transport_send_unicast(transport_t *t, transport_conn_t *conn,
                            const void *data, size_t size) {
  if (!transport_owner_ok(t) || size > t->limits.max_reliable_record_bytes ||
      (size > 0 && !data))
    return false;
  if (!transport_has_connection(t, conn) ||
      !transport_tls_application_allowed(conn) || !conn->protocol_ready ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;

  return transport_stream_write_frame(conn->stream, QLINQ_WIRE_UNICAST, data,
                                      size);
}

void transport_close_conn(transport_t *t, transport_conn_t *conn) {
  transport_close_conn_with_error(t, conn, 0, "application close");
}

void transport_close_conn_with_error(transport_t *t, transport_conn_t *conn,
                                     int64_t error, const char *reason) {
  if (!transport_owner_ok(t))
    return;
  if (error != 0 && !QUICLY_ERROR_IS_QUIC_APPLICATION(error))
    return;
  if (transport_has_connection(t, conn) && conn->quic &&
      quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
    if (error == TRANSPORT_APP_ERROR_RESOURCE_LIMIT)
      t->stats.ep.resource_limit_errors++;
    quicly_close(conn->quic, error, reason ? reason : "application close");
  }
}

void transport_shutdown(transport_t *t, const char *reason) {
  if (!transport_owner_ok(t))
    return;
  t->shutting_down = true;
  t->reconnect_in_progress = false;
  const char *phrase = reason && reason[0] ? reason : "application shutdown";
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->quic &&
        quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING)
      (void)quicly_close(conn->quic, 0, phrase);
  }
}

bool transport_is_drained(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  if (t->is_server ? t->conn_count != 0 : t->client_conn != NULL)
    return false;
  for (size_t i = 0; i < t->socket_count; i++) {
    if (t->sockets[i].egress.count != 0)
      return false;
  }
  return true;
}

bool transport_reload_credentials_pair(
    transport_t *first, const char *first_cert, const char *first_key,
    transport_t *second, const char *second_cert, const char *second_key) {
  if ((first_cert != NULL) != (first_key != NULL) ||
      (second_cert != NULL) != (second_key != NULL) ||
      (!first_cert && !second_cert))
    return false;
  if ((first_cert && !transport_owner_ok(first)) ||
      (second_cert && !transport_owner_ok(second)))
    return false;

  ptls_context_t first_candidate = {0};
  ptls_openssl_sign_certificate_t first_signer = {0};
  if (first_cert &&
      transport_tls_load_certificate_and_key(&first_candidate, &first_signer,
                                             first_cert, first_key) != 0) {
    dispose_tls_identity(&first_candidate, &first_signer);
    transport_log(first, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                  "credential reload failed; retaining current identity");
    return false;
  }

  ptls_context_t second_candidate = {0};
  ptls_openssl_sign_certificate_t second_signer = {0};
  if (second_cert &&
      transport_tls_load_certificate_and_key(&second_candidate, &second_signer,
                                             second_cert, second_key) != 0) {
    dispose_tls_identity(&second_candidate, &second_signer);
    if (first_cert)
      dispose_tls_identity(&first_candidate, &first_signer);
    transport_log(second, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                  "credential reload failed; retaining current identity");
    return false;
  }

  if (first_cert) {
    dispose_tls_identity(&first->tls_ctx, &first->sign_cert);
    first->sign_cert = first_signer;
    first->tls_ctx.certificates = first_candidate.certificates;
    first->tls_ctx.sign_certificate = &first->sign_cert.super;
    transport_log(first, QLINQ_LOG_INFO, "tls", 0, SIZE_MAX,
                  "credentials reloaded for future handshakes");
  }
  if (second_cert) {
    dispose_tls_identity(&second->tls_ctx, &second->sign_cert);
    second->sign_cert = second_signer;
    second->tls_ctx.certificates = second_candidate.certificates;
    second->tls_ctx.sign_certificate = &second->sign_cert.super;
    transport_log(second, QLINQ_LOG_INFO, "tls", 0, SIZE_MAX,
                  "credentials reloaded for future handshakes");
  }
  return true;
}

bool transport_reload_credentials(transport_t *t, const char *cert_file,
                                  const char *key_file) {
  return transport_reload_credentials_pair(t, cert_file, key_file, NULL, NULL,
                                           NULL);
}

bool transport_send_auth(transport_t *t, transport_conn_t *conn,
                         const uint8_t *token, size_t token_len) {
  if (!transport_owner_ok(t))
    return false;
  if (!transport_has_connection(t, conn) ||
      !transport_tls_application_allowed(conn) || !conn->protocol_ready ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  if (token_len > 65535 || (token_len > 0 && !token))
    return false;

  return transport_stream_write_frame(conn->stream, QLINQ_WIRE_AUTH_REQUEST,
                                      token, token_len);
}

bool transport_respond_auth(transport_t *t, transport_conn_t *conn,
                            bool success) {
  if (!transport_owner_ok(t))
    return false;
  if (!transport_has_connection(t, conn) ||
      !transport_tls_application_allowed(conn) || !conn->protocol_ready ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;

  uint8_t status = success ? 1 : 0;
  if (!transport_stream_write_frame(conn->stream, QLINQ_WIRE_AUTH_RESPONSE,
                                    &status, sizeof(status)))
    return false;

  if (success) {
    conn->authenticated = true;
  } else {
    quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                 "authentication failed");
  }
  return true;
}

static bool transport_has_connection(const transport_t *t,
                                     const transport_conn_t *conn) {
  if (!t || !conn)
    return false;
  if (!t->is_server)
    return t->client_conn == conn;
  for (size_t i = 0; i < t->conn_count; i++) {
    if (t->conns[i] == conn)
      return true;
  }
  return false;
}

bool transport_get_stats(transport_t *t, transport_stats_t *stats) {
  if (!transport_owner_ok(t) || !stats)
    return false;
  *stats = t->stats;
  stats->ep.codec_memory_bytes = t->fec_cache.memory.current;
  stats->codec_peak_memory_bytes = t->fec_cache.memory.peak;
  stats->ep.codec_peak_memory_bytes = stats->codec_peak_memory_bytes;
  stats->codec_memory_refusals = t->fec_cache.memory.refusals;
  stats->ep.recovery_cache_payload_bytes = t->sent_cache.payload_bytes;
  stats->ep.recovery_cache_peak_payload_bytes =
      t->sent_cache.peak_payload_bytes;
  stats->ep.recovery_cache_entries = t->sent_cache.count;
  stats->ep.recovery_cache_peak_entries = t->sent_cache.peak_count;
  stats->api_thread_violations +=
      atomic_load_explicit(&t->cross_thread_violations, memory_order_relaxed);
  stats->ep.active_connections = transport_connection_count(t);
  stats->ep.assembler_memory_bytes = t->assembler_memory_bytes;
  stats->ep.assembler_peak_memory_bytes = t->assembler_peak_memory_bytes;
  stats->ep.active_group_flows = 0;
  stats->ep.active_group_members = 0;
  stats->ep.fec_pending_objects = 0;
  stats->ep.fec_oldest_pending_age_ms = 0;
  int64_t now_ms = transport_now_ms(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    const transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
    for (size_t a = transport_next_assembler(conn, 0);
         a < t->limits.max_active_receive_objects_per_peer;
         a = transport_next_assembler(conn, a + 1U)) {
      const frame_assembler_t *assembler = &conn->receive->assemblers[a];
      if (!assembler->total_symbols)
        continue;
      stats->ep.fec_pending_objects++;
      uint64_t age = now_ms > assembler->first_symbol_time_ms
                         ? (uint64_t)(now_ms - assembler->first_symbol_time_ms)
                         : 0;
      if (age > stats->ep.fec_oldest_pending_age_ms)
        stats->ep.fec_oldest_pending_age_ms = age;
    }
    for (size_t slot = 0; slot < conn->send_subscriptions.capacity; slot++) {
      const track_subscription_t *sub = &conn->send_subscriptions.entries[slot];
      if (!sub->active)
        continue;
      uint8_t alias = sub->alias;
      const transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, alias);
      if (!ack || !ack->participating || !ack->sent_initialized ||
          (ack->acked_initialized &&
           ack->acked_group_id == ack->sent_group_id &&
           ack->acked_object_id >= ack->sent_object_id))
        continue;
      stats->ep.recovery_checkpoints_pending++;
      if (ack->oldest_unacked_sent_at_ms > 0 &&
          now_ms > ack->oldest_unacked_sent_at_ms &&
          (uint64_t)(now_ms - ack->oldest_unacked_sent_at_ms) >
              stats->ep.recovery_oldest_checkpoint_age_ms)
        stats->ep.recovery_oldest_checkpoint_age_ms =
            (uint64_t)(now_ms - ack->oldest_unacked_sent_at_ms);
    }
  }
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->collect_stats(t, stats);
  for (size_t i = 0; i < t->socket_count; i++) {
    const transport_egress_t *egress = &t->sockets[i].egress;
    accumulate_egress_stats(stats, egress, false);
    stats->ep.queued_packets += egress->count;
    stats->ep.queued_bytes += egress->bytes;
  }
  stats->ep.udp_packets_sent = stats->udp_packets_sent;
  stats->ep.udp_bytes_sent = stats->udp_bytes_sent;
  stats->ep.topology_generation = t->topology_generation;
  stats->ep.configured_uplink_mask = transport_configured_uplink_mask(t);
  stats->ep.active_uplink_mask = transport_active_uplink_mask(t);
  return true;
}

bool transport_get_conn_stats(transport_t *t, transport_conn_t *conn,
                              transport_conn_stats_t *stats) {
  if (!transport_owner_ok(t) || !stats || !transport_has_connection(t, conn))
    return false;
  memset(stats, 0, sizeof(*stats));
  stats->peer.peer_id = conn->id;
  stats->peer.outgoing = !t->is_server;
  stats->peer.closing =
      !conn->quic || quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING;
  stats->peer.quic_ready = conn->quic_ready;
  stats->multipath_negotiated = quicly_is_multipath(conn->quic) != 0;
  stats->peer.protocol_ready = conn->protocol_ready;
  stats->peer.authenticated = conn->authenticated;
  transport_tls_get_info(conn, &stats->peer.tls);
  stats->subscriptions =
      transport_subscriptions_count(&conn->receive_subscriptions) +
      transport_subscriptions_count(&conn->send_subscriptions);
  stats->peer_capabilities = conn->peer_capabilities;
  stats->negotiated_limits = conn->negotiated_limits;
  stats->stream_frames_received = conn->stream_frames_received;
  stats->datagrams_received = conn->datagrams_received;
  stats->malformed_datagrams = conn->malformed_datagrams;
  quicly_get_max_data(conn->quic, &stats->peer.quic_send_permitted,
                      &stats->peer.quic_stream_bytes_sent, NULL, NULL);
  for (size_t i = 0; i < conn->send_subscriptions.capacity; i++) {
    const track_subscription_t *sub = &conn->send_subscriptions.entries[i];
    quicly_stream_t *stream = sub->stream;
    if (!sub->active || !stream || !stream->data)
      continue;
    const transport_stream_ctx_t *ctx = stream->data;
    uint64_t written = ctx->streambuf.egress.bytes_written;
    uint64_t sent = stream->sendstate.size_inflight;
    uint64_t acked = stream->sendstate.acked.ranges[0].end;
    stats->peer.track_streams++;
    if (written > acked)
      stats->peer.track_retained_bytes += written - acked;
    if (written > sent) {
      stats->peer.track_unsent_bytes += written - sent;
      if (sent >= stream->_send_aux.max_stream_data)
        stats->peer.track_flow_limited_streams++;
    }
  }
  quicly_stats_t quic_stats;
  if (quicly_get_stats(conn->quic, &quic_stats) == 0) {
    stats->peer.quic_packets_sent = quic_stats.num_packets.sent;
    stats->peer.quic_packets_lost = quic_stats.num_packets.lost;
    stats->peer.quic_packets_lost_time_threshold =
        quic_stats.num_packets.lost_time_threshold;
    stats->peer.quic_packets_late_acked = quic_stats.num_packets.late_acked;
    stats->peer.quic_data_blocked_frames =
        quic_stats.num_frames_sent.data_blocked;
    stats->peer.quic_stream_data_blocked_frames =
        quic_stats.num_frames_sent.stream_data_blocked;
    snprintf(stats->peer.congestion_control,
             sizeof(stats->peer.congestion_control), "%s",
             quic_stats.cc.type->name);
    stats->peer.jumpstart_applicable = quic_stats.num_jumpstart_applicable;
    stats->peer.primary_jumpstart_cwnd = quic_stats.jumpstart.cwnd;
    stats->quic_paths_created = quic_stats.num_paths.created;
    stats->peer.paths_validated = quic_stats.num_paths.validated;
    stats->peer.paths_validation_failed =
        quic_stats.num_paths.validation_failed;
  }
  return true;
}

uint32_t transport_get_conn_id(transport_t *t, transport_conn_t *conn) {
  return transport_owner_ok(t) && transport_has_connection(t, conn) ? conn->id
                                                                    : 0;
}

qlinq_repair_mode_t
transport_get_effective_repair_mode(transport_t *t, transport_conn_t *conn,
                                    const moq_track_id_t *track_id) {
  if (!transport_owner_ok(t) || !transport_has_connection(t, conn) ||
      !transport_track_id_valid(track_id))
    return QLINQ_REPAIR_INDEXED;
  return t->repair_mode != QLINQ_REPAIR_INDEXED &&
                 (track_id->flags & MOQ_TRACK_FLAG_FEC_RATELESS) != 0 &&
                 (conn->peer_capabilities & QLINQ_WIRE_CAP_RATELESS_REPAIR) != 0
             ? QLINQ_REPAIR_RATELESS
             : QLINQ_REPAIR_INDEXED;
}

bool transport_get_path_stats(transport_t *t, size_t path_idx,
                              transport_path_stats_t *stats) {
  if (!transport_owner_ok(t) || !stats || path_idx >= t->socket_count)
    return false;

  memset(stats, 0, sizeof(*stats));
  stats->uplink_id = t->sockets[path_idx].uplink_id;
  stats->egress_confined = t->sockets[path_idx].egress_confined;
  stats->incarnation = t->sockets[path_idx].incarnation;
  copy_interface_name(stats->interface_name,
                      t->sockets[path_idx].interface_name);
  const void *address = NULL;
  if (t->sockets[path_idx].local_addr.ss_family == AF_INET)
    address = &((const struct sockaddr_in *)&t->sockets[path_idx].local_addr)
                   ->sin_addr;
  else if (t->sockets[path_idx].local_addr.ss_family == AF_INET6)
    address = &((const struct sockaddr_in6 *)&t->sockets[path_idx].local_addr)
                   ->sin6_addr;
  if (address)
    (void)inet_ntop(t->sockets[path_idx].local_addr.ss_family, address,
                    stats->local_address, sizeof(stats->local_address));
  if (!stats->interface_name[0])
    copy_interface_name(stats->interface_name, stats->local_address);
  stats->bytes_sent = t->sockets[path_idx].egress.bytes_sent;
  stats->bytes_received = t->sockets[path_idx].bytes_received;

  transport_conn_t *target =
      t->is_server ? (t->conn_count > 0 ? t->conns[0] : NULL) : t->client_conn;
  stats->state = t->shutting_down
                     ? QLINQ_PATH_DRAINING
                     : (target ? QLINQ_PATH_DISCOVERED
                               : (t->is_server ? QLINQ_PATH_DISCOVERED
                                               : QLINQ_PATH_FAILED));
  if (target && target->quic) {
    quicly_path_stats_t path_stats;
    size_t mapped_path_idx = transport_path_get_stats_by_local(
        target->quic, &t->sockets[path_idx].local_addr, &path_stats);
    if (quicly_get_state(target->quic) >= QUICLY_STATE_CLOSING) {
      stats->state = QLINQ_PATH_DRAINING;
    } else if (mapped_path_idx >= TRANSPORT_MAX_QUIC_PATHS) {
      stats->state = t->sockets[path_idx].open_pending ? QLINQ_PATH_OPENING
                                                       : QLINQ_PATH_DISCOVERED;
    } else if (!quicly_is_path_available(target->quic, mapped_path_idx)) {
      stats->state = QLINQ_PATH_VALIDATING;
    } else {
      stats->state = QLINQ_PATH_ACTIVE;
      stats->packets_sent = path_stats.sent;
      stats->packets_acked = path_stats.acked;
      stats->bytes_acked = path_stats.bytes_acked;
      stats->congestion_window_bytes = path_stats.cwnd;
      stats->bytes_in_flight = path_stats.bytes_in_flight > UINT32_MAX
                                   ? UINT32_MAX
                                   : (uint32_t)path_stats.bytes_in_flight;
      stats->packets_lost = path_stats.lost;
      stats->smoothed_rtt_ms = transport_path_rtt_ms(&path_stats);
    }
  }

  stats->relative_one_way_delay_ms =
      target
          ? (double)FP_TO_FLOAT(target->paths[path_idx].latest_owd_fp) * 1000.0
          : 0.0;
  stats->ewma_latency_ms =
      target
          ? (double)FP_TO_FLOAT(target->paths[path_idx].state.l_ewma) * 1000.0
          : 0.0;

  return true;
}

/* deterministic interface changes for integration tests */

bool transport_mock_path_state(transport_t *t, size_t path_idx,
                               uint32_t packets_per_second, double latency_ms,
                               double loss_rate) {
  if (!transport_owner_ok(t) || path_idx >= t->socket_count ||
      packets_per_second == 0 || latency_ms < 0.0 || loss_rate < 0.0 ||
      loss_rate > 1.0)
    return false;
  size_t active_count = transport_connection_count(t);
  if (active_count == 0)
    return false;
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
    path_state_t *state = &conn->paths[path_idx].state;
    state->initialized = 1;
    state->b_ewma = FP_FROM_INT(packets_per_second);
    state->l_ewma = FP_FROM_FLOAT((float)(latency_ms / 1000.0));
    state->p_ewma = FP_FROM_FLOAT((float)loss_rate);
    state->q_ewma = 0;
    conn->paths[path_idx].state_overridden = true;
    memset(&conn->paths[path_idx].budget, 0,
           sizeof(conn->paths[path_idx].budget));
    conn->admission_retry_at_ns = 0;
  }
  return true;
}

bool transport_mock_native_path_state(transport_t *t, transport_conn_t *conn,
                                      size_t quic_path,
                                      uint32_t packets_per_second,
                                      double latency_ms, double loss_rate) {
  if (!transport_owner_ok(t) || !transport_has_connection(t, conn) ||
      quic_path >= TRANSPORT_MAX_SEND_PATHS || packets_per_second == 0 ||
      !isfinite(latency_ms) || !isfinite(loss_rate) || latency_ms < 0.0 ||
      loss_rate < 0.0 || loss_rate > 1.0)
    return false;
  transport_conn_path_t *slot = &conn->native_paths[quic_path];
  slot->state.initialized = 1;
  slot->state.b_ewma = FP_FROM_INT(packets_per_second);
  slot->state.l_ewma = FP_FROM_FLOAT((float)(latency_ms / 1000.0));
  slot->state.p_ewma = FP_FROM_FLOAT((float)loss_rate);
  slot->state.q_ewma = 0;
  slot->state_overridden = true;
  memset(&slot->budget, 0, sizeof(slot->budget));
  conn->admission_retry_at_ns = 0;
  return true;
}

size_t transport_connection_datagram_symbol_size(transport_conn_t *conn) {
  size_t symbol_size = 0;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    size_t limit = transport_datagram_payload_limit(conn, path);
    if (limit <= QLINQ_WIRE_FEC_HEADER_SIZE)
      continue;
    size_t size = limit - QLINQ_WIRE_FEC_HEADER_SIZE;
    if (size > QLINQ_FEC_MAX_SYMBOL_SIZE)
      size = QLINQ_FEC_MAX_SYMBOL_SIZE;
    if (symbol_size == 0 || size < symbol_size)
      symbol_size = size;
  }
  return symbol_size;
}

size_t transport_get_datagram_symbol_size(const transport_t *t) {
  if (!t || !transport_owner_ok((transport_t *)t))
    return 0;
  size_t symbol_size = 0;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn || !conn->protocol_ready)
      continue;
    size_t size = transport_connection_datagram_symbol_size(conn);
    if (size != 0 && (symbol_size == 0 || size < symbol_size))
      symbol_size = size;
  }
  return symbol_size;
}

bool transport_is_track_ready(transport_t *t, const moq_track_id_t *track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id))
    return false;

  if (!transport_publish_recovery_ready(t, track_id))
    return false;

  bool any_socket_ready = t->socket_count == 0;
  for (size_t i = 0; i < t->socket_count; i++) {
    const transport_egress_t *egress = &t->sockets[i].egress;
    if (egress->count < egress->capacity * 3U / 4U &&
        egress->bytes < egress->max_bytes * 3U / 4U) {
      any_socket_ready = true;
      break;
    }
  }
  if (!any_socket_ready)
    return false;

  transport_track_profile_t profile = transport_get_track_profile(t, track_id);

  transport_publication_geometry_path_t geometry[TRANSPORT_MAX_SEND_PATHS];

  /* A partially published group keeps its encoding on retries and blocks new
   * grouped data tracks in the same policy bucket until its remaining
   * recipients accept it. */
  if (profile.grouped_records) {
    for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
      const transport_pending_group_t *group = &t->pending_groups[b];
      if (group->size == 0 || group->symbol_size == 0)
        continue;
      if (!transport_group_matches_bucket(group, &profile.route_policy, 0))
        continue;
      transport_track_profile_t group_profile =
          transport_get_track_profile(t, &group->track_id);
      uint8_t importance = transport_classify_object_importance(
          &group->track_id, group->is_keyframe, group->priority,
          group_profile.checkpoint_recovery,
          group->has_unlimited_record ? 0 : group->max_expires_ns, NULL);
      for (size_t c = 0; c < transport_connection_count(t); c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        if (!transport_publish_recipient_eligible(t, conn, &group->track_id) ||
            conn->fec_groups_delivered[b])
          continue;
        transport_path_mask_t paths = transport_publication_geometry_paths(
            conn, &group->route_policy, importance, false,
            QLINQ_WIRE_FEC_HEADER_SIZE + group->symbol_size, geometry);
        if (transport_path_mask_empty(&paths))
          return false;
      }
    }
  }
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (!profile.reliable && t->is_server && t->flexicast_enabled &&
      (!fc || !fc->track_ready(t, track_id)))
    return false;

  size_t active_count = transport_connection_count(t);
  if (active_count == 0)
    return true; /* no peers means data is dropped anyway, so it's "ready" */

  bool matched_subscription = false;
  bool mismatched_subscription = false;
  for (size_t c = 0; c < active_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;

    if (!t->is_server && (!conn->authenticated || !conn->protocol_ready))
      return false;
    const track_subscription_t *subscription =
        transport_subscriptions_find_const(&conn->send_subscriptions, track_id);
    if (subscription && subscription->track_id.flags != track_id->flags) {
      mismatched_subscription = true;
      continue;
    }
    if (!transport_publish_recipient_eligible(t, conn, track_id))
      continue;
    matched_subscription = true;

    if (profile.reliable) {
      quicly_stream_t *stream = subscription ? subscription->stream : NULL;
      if (stream) {
        const transport_stream_ctx_t *ctx = stream->data;
        if (ctx && ctx->route_policy_set &&
            !qlinq_route_policy_equal(&ctx->route_policy,
                                      &profile.route_policy) &&
            (ctx->retained_frame_bytes != 0 ||
             ctx->streambuf.egress.vecs.size != 0))
          return false;
        if (!transport_stream_can_accept(
                stream,
                QLINQ_WIRE_FRAME_HEADER_SIZE +
                    QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE,
                true))
          return false;
      }
    } else {
      if (transport_stream_control_pending(conn->stream))
        return false;
      uint8_t importance = transport_classify_object_importance(
          track_id, false, 0, profile.checkpoint_recovery, 0, NULL);
      transport_path_mask_t paths = transport_publication_geometry_paths(
          conn, &profile.route_policy, importance, false,
          QLINQ_WIRE_FEC_HEADER_SIZE + 1, geometry);
      if (conn->admission_retry_at_ns > transport_now_ns(t) &&
          transport_path_mask_has_multiple(&paths))
        return false;
      bool ready = false;
      for (size_t p = transport_path_mask_next(&paths, 0); p != SIZE_MAX;
           p = transport_path_mask_next(&paths, p + 1)) {
        const quicly_path_stats_t *stats = &geometry[p].stats;
        const transport_egress_t *egress =
            &t->sockets[geometry[p].physical].egress;
        size_t capacity = quicly_get_max_datagram_frames_path(conn->quic, p);
        if (egress->count < egress->capacity * 3U / 4U &&
            egress->bytes < egress->max_bytes * 3U / 4U &&
            transport_conn_queued_ahead_for_class(conn, p, importance) <
                capacity - capacity / 4 &&
            stats->cwnd != 0 && stats->bytes_in_flight / 2 < stats->cwnd) {
          ready = true;
          break;
        }
      }
      if (!ready)
        return false;
    }
  }

  return !(mismatched_subscription && !matched_subscription);
}

int64_t transport_get_first_timeout(transport_t *t) {
  if (!transport_owner_ok(t))
    return INT64_MAX;
  if (t->send_backlog)
    return 0;

  if (transport_drive_input_pending(t))
    return 0;

  int64_t first_timeout = t->aggregate_nack_retry_at_ms > 0
                              ? t->aggregate_nack_retry_at_ms
                              : INT64_MAX;
  size_t active_conns = transport_connection_count(t);
  bool needs_measurement_tick = false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    const transport_pending_group_t *group = &t->pending_groups[b];
    if (!group->size)
      continue;
    /* Seal a new row on the next service turn, even while its group is open. */
    if (!group->pending && !group->retiring &&
        group->sealed_symbols < group->symbol_count)
      return 0;
    needs_measurement_tick = true;
  }
  for (size_t f = 0; f < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; f++) {
    const transport_fec_track_state_t *track = &t->fec_tracks[f];
    if (!track->active || track->pending_frontier_count == 0)
      continue;
    if (transport_publish_frontier_ready(t, track))
      return 0;
    needs_measurement_tick = true;
  }
  uint64_t egress_now = transport_now_ns(t);
  int64_t egress_timer_now = transport_now_ms(t);
  for (size_t p = 0; p < t->socket_count; p++) {
    transport_egress_t *egress = &t->sockets[p].egress;
    if (!egress->count)
      continue;
    needs_measurement_tick = true;
    if (egress->earliest_cutoff_ns) {
      int64_t due =
          (int64_t)((egress->earliest_cutoff_ns - 1U) / UINT64_C(1000000) + 1U);
      if (due < first_timeout)
        first_timeout = due;
    }
    uint64_t next_rate_ns = transport_egress_next_send_ns(egress, egress_now);
    if (next_rate_ns > egress_now) {
      uint64_t delta = next_rate_ns - egress_now;
      uint64_t delay_ms = delta / 1000000U + (delta % 1000000U != 0);
      int64_t due = delay_ms > (uint64_t)(INT64_MAX - egress_timer_now)
                        ? INT64_MAX
                        : egress_timer_now + (int64_t)delay_ms;
      if (due < first_timeout)
        first_timeout = due;
    }
  }
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    if (!conn->quic_ready || conn->admission_retry_at_ns != 0 ||
        quicly_has_datagram_frames(conn->quic))
      needs_measurement_tick = true;
    for (size_t path = transport_path_mask_next(&conn->scheduler_paths, 0);
         !needs_measurement_tick && path != SIZE_MAX;
         path = transport_path_mask_next(&conn->scheduler_paths, path + 1U)) {
      size_t physical = conn->scheduler_sockets[path];
      const transport_conn_path_t *slot =
          physical < t->socket_count
              ? transport_conn_slot_for_native(conn, physical, path)
              : NULL;
      if (slot && !slot->state_overridden && !slot->state.initialized) {
        needs_measurement_tick = true;
        break;
      }
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, path, &stats) == 0 &&
          stats.bytes_in_flight != 0) {
        needs_measurement_tick = true;
        break;
      }
    }
    if (conn->admission_retry_at_ns) {
      uint64_t monotonic_now = transport_now_ns(t);
      int64_t timer_now = transport_now_ms(t);
      if (conn->admission_retry_at_ns <= monotonic_now) {
        conn->admission_retry_at_ns = 0;
        if (timer_now < first_timeout)
          first_timeout = timer_now;
      } else {
        uint64_t delta = conn->admission_retry_at_ns - monotonic_now;
        uint64_t delay_ms = delta / 1000000U + (delta % 1000000U != 0);
        int64_t retry_at = delay_ms > (uint64_t)(INT64_MAX - timer_now)
                               ? INT64_MAX
                               : timer_now + (int64_t)delay_ms;
        if (retry_at < first_timeout)
          first_timeout = retry_at;
      }
    }
    if (conn->scheduler_retry_pending &&
        conn->scheduler_retry_at_ms != INT64_MAX) {
      int64_t timer_now = transport_now_ms(t);
      if (conn->scheduler_retry_at_ms <= timer_now) {
        conn->scheduler_retry_pending = false;
        conn->scheduler_retry_at_ms = 0;
        if (timer_now < first_timeout)
          first_timeout = timer_now;
      } else if (conn->scheduler_retry_at_ms < first_timeout) {
        first_timeout = conn->scheduler_retry_at_ms;
      }
    }
    int64_t recovery_at = transport_recovery_deadline(conn);
    if (recovery_at < first_timeout)
      first_timeout = recovery_at;
    int64_t probe_at = transport_probe_deadline(conn, transport_now_ms(t));
    if (probe_at < first_timeout)
      first_timeout = probe_at;
  }

  if (active_conns != 0 && needs_measurement_tick &&
      t->last_pathflow_update <= INT64_MAX - QLINQ_PATHFLOW_UPDATE_MS &&
      (int64_t)t->last_pathflow_update + QLINQ_PATHFLOW_UPDATE_MS <
          first_timeout)
    first_timeout = (int64_t)t->last_pathflow_update + QLINQ_PATHFLOW_UPDATE_MS;
  int64_t group_at = group_flush_deadline(t);
  if (group_at < first_timeout)
    first_timeout = group_at;
  int64_t frontier_at = transport_publish_idle_frontier_deadline(t);
  if (frontier_at < first_timeout)
    first_timeout = frontier_at;

  if (!t->is_server && !t->client_conn && t->reconnect_enabled &&
      !t->shutting_down && t->reconnect_at_ms < first_timeout)
    first_timeout = t->reconnect_at_ms;
  if (!t->is_server && t->client_conn && t->client_conn->quic_ready) {
    for (size_t i = 0; i < t->socket_count; i++) {
      if (t->sockets[i].open_pending &&
          t->sockets[i].open_retry_at_ms <= (uint64_t)INT64_MAX &&
          (int64_t)t->sockets[i].open_retry_at_ms < first_timeout)
        first_timeout = (int64_t)t->sockets[i].open_retry_at_ms;
    }
  }

  for (size_t i = 0; i < active_conns; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->quic) {
      int64_t deadline = quicly_get_first_timeout(conn->quic);
      if (conn->rate_retry_at_ns > egress_now && deadline <= egress_timer_now) {
        uint64_t delta = conn->rate_retry_at_ns - egress_now;
        uint64_t delay_ms = delta / 1000000U + (delta % 1000000U != 0);
        int64_t floor_ms = delay_ms > (uint64_t)(INT64_MAX - egress_timer_now)
                               ? INT64_MAX
                               : egress_timer_now + (int64_t)delay_ms;
        if (deadline < floor_ms)
          deadline = floor_ms;
      }
      if (deadline < first_timeout)
        first_timeout = deadline;
    }
  }

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc) {
    int64_t flexicast_timeout = fc->get_first_timeout(t);
    if (flexicast_timeout < first_timeout)
      first_timeout = flexicast_timeout;
  }

  return first_timeout;
}

bool transport_get_track_stats(transport_t *t, const moq_track_id_t *track,
                               transport_track_stats_t *stats) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track) || !stats)
    return false;
  *stats = (transport_track_stats_t){0};
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->authenticated && conn->quic &&
        quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
      const track_subscription_t *sub =
          transport_subscriptions_find_const(&conn->send_subscriptions, track);
      if (sub && sub->track_id.flags == track->flags)
        stats->subscribers++;
    }
  }
  return true;
}

bool transport_set_repair_policy(transport_t *t,
                                 const qlinq_repair_policy_t *policy) {
  if (!transport_owner_ok(t) || !policy)
    return false;
  qlinq_effective_repair_policy_t resolved;
  if (!qlinq_repair_policy_resolve(policy, NULL, &resolved, NULL, 0))
    return false;
  qlinq_effective_repair_policy_t
      track_resolved[TRANSPORT_TRACK_DIRECTIONS]
                    [TRANSPORT_HARD_MAX_SUBSCRIPTIONS];
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      const transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->repair_active &&
          !qlinq_repair_policy_resolve(policy, &entry->config,
                                       &track_resolved[direction][i], NULL, 0))
        return false;
    }
  }
  t->repair_policy_config = *policy;
  t->repair_policy = resolved;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->repair_active)
        entry->effective = track_resolved[direction][i];
    }
  }
  return true;
}

static bool set_track_repair_policy(transport_t *t,
                                    const moq_track_id_t *track_id,
                                    const qlinq_repair_policy_t *policy,
                                    unsigned directions) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) || !policy)
    return false;
  transport_track_profile_t base_profile = transport_track_profile(track_id);
  if (policy->present != 0 &&
      (base_profile.reliable ||
       !(base_profile.fec_enabled || base_profile.fec_rateless)))
    return false;
  qlinq_effective_repair_policy_t effective;
  if (!qlinq_repair_policy_resolve(&t->repair_policy_config, policy, &effective,
                                   NULL, 0))
    return false;

  /* Reserve both slots before updating either direction for the public
   * transport API. A zero override removes state and inherits the endpoint. */
  transport_track_policy_t *slots[TRANSPORT_TRACK_DIRECTIONS] = {0};
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    if (!(directions & (1U << direction)))
      continue;
    transport_track_policy_t *available = NULL;
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active &&
          transport_track_id_equal(&entry->track_id, track_id)) {
        slots[direction] = entry;
        break;
      }
      if (!entry->active && !available)
        available = entry;
    }
    if (policy->present != 0 && !slots[direction]) {
      if (!available)
        return false;
      slots[direction] = available;
    }
  }
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    transport_track_policy_t *slot = slots[direction];
    if (!slot)
      continue;
    if (policy->present == 0) {
      slot->config = (qlinq_repair_policy_t){0};
      slot->effective = (qlinq_effective_repair_policy_t){0};
      slot->repair_active = false;
      if (!slot->route_active)
        memset(slot, 0, sizeof(*slot));
    } else {
      slot->track_id = *track_id;
      slot->config = *policy;
      slot->effective = effective;
      slot->repair_active = true;
      slot->active = true;
    }
  }
  return true;
}

bool transport_set_track_repair_policy(transport_t *t,
                                       const moq_track_id_t *track_id,
                                       const qlinq_repair_policy_t *policy) {
  return set_track_repair_policy(t, track_id, policy,
                                 (1U << TRANSPORT_TRACK_DIRECTIONS) - 1U);
}

bool transport_set_directional_track_repair_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_repair_policy_t *policy,
    transport_track_direction_t direction) {
  if ((unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  return set_track_repair_policy(t, track_id, policy, 1U << direction);
}

void transport_clear_directional_track_repair_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_track_policy_t *entry = &t->track_policies[direction][i];
    if (entry->active && transport_track_id_equal(&entry->track_id, track_id)) {
      entry->config = (qlinq_repair_policy_t){0};
      entry->effective = (qlinq_effective_repair_policy_t){0};
      entry->repair_active = false;
      if (!entry->route_active)
        memset(entry, 0, sizeof(*entry));
      return;
    }
  }
}

bool transport_set_route_policy(transport_t *t,
                                const qlinq_route_policy_t *policy) {
  if (!transport_owner_ok(t) || !policy || !qlinq_route_policy_valid(policy) ||
      (policy->enabled &&
       (t->flexicast_enabled || !t->drive_host.supports_egress_confinement)))
    return false;
  t->route_policy = *policy;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->route_active)
        qlinq_route_policy_resolve(&t->route_policy, &entry->route_config,
                                   &entry->route_effective);
    }
  }
  wake_deferred_schedulers_on_state_change(t);
  return true;
}

bool transport_get_route_policy(const transport_t *t,
                                qlinq_route_policy_t *policy) {
  if (!t || !transport_owner_ok((transport_t *)t) || !policy)
    return false;
  *policy = t->route_policy;
  return true;
}

static bool set_track_route_policy(transport_t *t,
                                   const moq_track_id_t *track_id,
                                   const qlinq_route_policy_t *policy,
                                   unsigned directions) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      !policy || !qlinq_route_policy_valid(policy) ||
      (policy->enabled &&
       (t->flexicast_enabled || !t->drive_host.supports_egress_confinement)))
    return false;
  bool has_override = policy->enabled || policy->tag != 0;
  qlinq_route_policy_t effective;
  qlinq_route_policy_resolve(&t->route_policy, policy, &effective);

  transport_track_policy_t *slots[TRANSPORT_TRACK_DIRECTIONS] = {0};
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    if (!(directions & (1U << direction)))
      continue;
    transport_track_policy_t *available = NULL;
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active &&
          transport_track_id_equal(&entry->track_id, track_id)) {
        slots[direction] = entry;
        break;
      }
      if (!entry->active && !available)
        available = entry;
    }
    if (has_override && !slots[direction]) {
      if (!available)
        return false;
      slots[direction] = available;
    }
  }
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    transport_track_policy_t *slot = slots[direction];
    if (!slot)
      continue;
    if (!has_override) {
      slot->route_config = (qlinq_route_policy_t){0};
      slot->route_effective = (qlinq_route_policy_t){0};
      slot->route_active = false;
      if (!slot->repair_active)
        memset(slot, 0, sizeof(*slot));
    } else {
      slot->track_id = *track_id;
      slot->route_config = *policy;
      slot->route_effective = effective;
      slot->route_active = true;
      slot->active = true;
    }
  }
  wake_deferred_schedulers_on_state_change(t);
  return true;
}

bool transport_set_track_route_policy(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      const qlinq_route_policy_t *policy) {
  return set_track_route_policy(t, track_id, policy,
                                (1U << TRANSPORT_TRACK_DIRECTIONS) - 1U);
}

bool transport_set_directional_track_route_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_route_policy_t *policy, transport_track_direction_t direction) {
  if ((unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  return set_track_route_policy(t, track_id, policy, 1U << direction);
}

void transport_clear_directional_track_route_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_track_policy_t *entry = &t->track_policies[direction][i];
    if (entry->active && transport_track_id_equal(&entry->track_id, track_id)) {
      entry->route_config = (qlinq_route_policy_t){0};
      entry->route_effective = (qlinq_route_policy_t){0};
      entry->route_active = false;
      if (!entry->repair_active)
        memset(entry, 0, sizeof(*entry));
      wake_deferred_schedulers_on_state_change(t);
      return;
    }
  }
}

static transport_track_profile_t
get_directional_track_profile(const transport_t *t,
                              const moq_track_id_t *track_id,
                              transport_track_direction_t direction) {
  if (!t || !track_id)
    return transport_track_profile(track_id);
  const qlinq_effective_repair_policy_t *repair = &t->repair_policy;
  qlinq_route_policy_t route = t->route_policy;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    const transport_track_policy_t *entry = &t->track_policies[direction][i];
    if (entry->active && transport_track_id_equal(&entry->track_id, track_id)) {
      if (entry->repair_active)
        repair = &entry->effective;
      if (entry->route_active)
        route = entry->route_effective;
      break;
    }
  }
  transport_track_profile_t profile =
      transport_track_profile_resolve(track_id, repair);
  profile.route_policy = route;
  return profile;
}

bool transport_get_directional_track_route_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_route_policy_t *effective, transport_track_direction_t direction) {
  if (!t || !transport_owner_ok((transport_t *)t) ||
      !transport_track_id_valid(track_id) || !effective ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  *effective =
      get_directional_track_profile(t, track_id, direction).route_policy;
  return true;
}

bool transport_get_track_route_policy(const transport_t *t,
                                      const moq_track_id_t *track_id,
                                      qlinq_route_policy_t *effective) {
  return transport_get_directional_track_route_policy(t, track_id, effective,
                                                      TRANSPORT_TRACK_SEND);
}

bool transport_get_directional_track_repair_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_repair_policy_t *effective,
    transport_track_direction_t direction) {
  if (!t || !transport_owner_ok((transport_t *)t) ||
      !transport_track_id_valid(track_id) || !effective ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  *effective = get_directional_track_profile(t, track_id, direction).policy;
  return true;
}

bool transport_get_track_repair_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_repair_policy_t *effective) {
  return transport_get_directional_track_repair_policy(t, track_id, effective,
                                                       TRANSPORT_TRACK_SEND);
}

transport_track_profile_t
transport_get_track_profile(const transport_t *t,
                            const moq_track_id_t *track_id) {
  return get_directional_track_profile(t, track_id, TRANSPORT_TRACK_SEND);
}

transport_track_profile_t
transport_get_receive_track_profile(const transport_t *t,
                                    const moq_track_id_t *track_id) {
  return get_directional_track_profile(t, track_id, TRANSPORT_TRACK_RECEIVE);
}
