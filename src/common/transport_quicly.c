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
           !t->host_callback_active;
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
  stats->ep.udp_packets_sent += egress->packets_sent;
  stats->ep.udp_bytes_sent += egress->bytes_sent;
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

static uint64_t staged_path_owd_us(const transport_t *t, transport_conn_t *conn,
                                   size_t quic_path,
                                   const quicly_path_stats_t *stats);
static void refresh_native_datagrams_path(transport_t *t,
                                          transport_conn_t *conn, size_t path,
                                          const quicly_path_stats_t *stats_hint,
                                          bool restamp_for_wire);

uint8_t transport_classify_object_importance(const moq_track_id_t *track_id,
                                             bool is_keyframe, uint8_t priority,
                                             bool checkpoint_recovery,
                                             uint64_t expires_at_ns,
                                             bool is_parity,
                                             bool *out_evictable) {
  bool interactive = track_id && (track_id->type == MOQ_TRACK_AUDIO ||
                                  track_id->type == MOQ_TRACK_INPUT ||
                                  track_id->type == MOQ_TRACK_TEXT ||
                                  track_id->type == MOQ_TRACK_TELEMETRY);
  uint8_t cls = TRANSPORT_DGRAM_STANDARD;
  if (is_keyframe || priority >= 2U || interactive) {
    cls = TRANSPORT_DGRAM_KEYFRAME_AUDIO;
  } else if (priority == 0U && (!checkpoint_recovery || expires_at_ns != 0U)) {
    cls = TRANSPORT_DGRAM_DISPOSABLE_DELTA;
  } else {
    cls = TRANSPORT_DGRAM_STANDARD;
  }
  if (out_evictable) {
    if (is_parity || cls == TRANSPORT_DGRAM_DISPOSABLE_DELTA)
      *out_evictable = true;
    else if (cls == TRANSPORT_DGRAM_STANDARD && !checkpoint_recovery)
      *out_evictable = true;
    else
      *out_evictable = false;
  }
  return cls;
}

static bool
deadline_entry_is_obsolete_repair(transport_t *t, const transport_conn_t *conn,
                                  const transport_deadline_meta_t *dl) {
  if (!t || !conn || !dl || !dl->is_repair)
    return false;
  moq_track_id_t track;
  if (transport_subscriptions_find_by_alias(&conn->send_subscriptions,
                                            dl->repair_alias, &track) != 0)
    return true;
  const transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->send_subscriptions,
                                        dl->repair_alias);
  if (!sub_state || (dl->repair_sub_generation != 0U &&
                     sub_state->generation != dl->repair_sub_generation))
    return true;
  const transport_checkpoint_ack_state_t *ack = &sub_state->checkpoint_ack;
  if (ack->acked_initialized &&
      (ack->acked_group_id > dl->repair_group_id ||
       (ack->acked_group_id == dl->repair_group_id &&
        ack->acked_object_id >= dl->repair_object_id)))
    return true;
  return false;
}

static size_t count_evictable_datagrams_path(const transport_conn_t *conn,
                                             size_t path_index,
                                             uint8_t incoming_class) {
  if (!conn || path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      incoming_class == TRANSPORT_DGRAM_DISPOSABLE_DELTA)
    return 0;
  size_t evictable = 0;
  if (conn->dgram_stage && conn->dgram_stage_path_counts[path_index] > 0) {
    for (size_t i = 0; i < conn->dgram_stage_count; i++) {
      const transport_staged_dgram_t *st =
          &conn->dgram_stage[(conn->dgram_stage_head + i) %
                             conn->dgram_stage_capacity];
      if (st->quic_path == path_index && st->deadline.evictable &&
          !st->fairness_protected &&
          st->deadline.importance_class < incoming_class)
        evictable++;
    }
  }
  if (conn->native_dgram_mirror) {
    const transport_native_dgram_ring_t *ring =
        &conn->native_dgram_mirror[path_index];
    bool all_tracked = true;
    size_t ring_evict = 0;
    for (size_t i = 0; i < ring->count; i++) {
      const transport_native_dgram_entry_t *e =
          &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
      if (e->untracked || !e->data) {
        all_tracked = false;
        break;
      }
      if (e->is_fec && e->deadline.evictable && !e->fairness_protected &&
          e->deadline.importance_class < incoming_class)
        ring_evict++;
    }
    if (all_tracked)
      evictable += ring_evict;
  }
  return evictable;
}

size_t transport_conn_queued_ahead_for_class(const transport_conn_t *conn,
                                             size_t path_index,
                                             uint8_t incoming_class) {
  if (!conn || !conn->quic || path_index >= TRANSPORT_MAX_QUIC_PATHS)
    return 0;
  size_t total_queued = transport_conn_num_datagrams_path(conn, path_index);
  if (incoming_class == TRANSPORT_DGRAM_DISPOSABLE_DELTA || total_queued == 0)
    return total_queued;
  size_t ahead = 0;
  if (conn->dgram_stage && conn->dgram_stage_path_counts[path_index] > 0) {
    bool saw_lower = false;
    for (size_t i = 0; i < conn->dgram_stage_count; i++) {
      const transport_staged_dgram_t *st =
          &conn->dgram_stage[(conn->dgram_stage_head + i) %
                             conn->dgram_stage_capacity];
      if (st->quic_path != path_index)
        continue;
      if (st->fairness_protected ||
          st->deadline.importance_class >= incoming_class)
        ahead++;
      else
        saw_lower = true;
    }
    if (saw_lower &&
        conn->dgram_stage_imp_streak >= QLINQ_IMPORTANCE_STARVATION_GUARD)
      ahead++;
  }
  size_t q_native = quicly_get_num_datagram_frames_path(conn->quic, path_index);
  if (q_native > 0) {
    if (!conn->native_dgram_mirror ||
        conn->native_dgram_mirror[path_index].count != q_native) {
      ahead += q_native;
    } else {
      const transport_native_dgram_ring_t *ring =
          &conn->native_dgram_mirror[path_index];
      bool all_tracked = true;
      for (size_t i = 0; i < ring->count; i++) {
        const transport_native_dgram_entry_t *e =
            &ring->entries[(ring->head + i) %
                           QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
        if (e->untracked || !e->data) {
          all_tracked = false;
          break;
        }
      }
      if (!all_tracked) {
        ahead += q_native;
      } else {
        size_t min_pos = 0U;
        if (conn->native_preempt_streak[path_index] >=
            QLINQ_IMPORTANCE_STARVATION_GUARD) {
          for (size_t i = 0; i < ring->count; i++) {
            const transport_native_dgram_entry_t *e =
                &ring->entries[(ring->head + i) %
                               QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            if (e->is_fec && !e->fairness_protected &&
                e->deadline.importance_class < incoming_class) {
              min_pos = i + 1U;
              break;
            }
          }
        }
        for (size_t i = ring->count; i > min_pos; i--) {
          const transport_native_dgram_entry_t *e =
              &ring->entries[(ring->head + i - 1U) %
                             QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
          if (e->fairness_protected) {
            min_pos = i;
            break;
          }
        }
        size_t native_ahead = min_pos;
        for (size_t i = min_pos; i < ring->count; i++) {
          const transport_native_dgram_entry_t *e =
              &ring->entries[(ring->head + i) %
                             QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
          if (!e->is_fec || e->deadline.importance_class >= incoming_class)
            native_ahead++;
        }
        ahead += native_ahead;
      }
    }
  }
  return ahead < total_queued ? ahead : total_queued;
}

/* Resolve local ownership independently of peer wire IDs. Prefer an empty
 * queue, then the lower RTT; reselect for every repair symbol in a batch. */
size_t transport_datagram_payload_limit_for_class(transport_conn_t *conn,
                                                  size_t path_index,
                                                  uint8_t incoming_class,
                                                  size_t *out_evictable) {
  if (out_evictable)
    *out_evictable = 0;
  if (!conn || !conn->quic || path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      !quicly_is_path_available(conn->quic, path_index))
    return 0;
  size_t max_frames =
      quicly_get_max_datagram_frames_path(conn->quic, path_index);
  if (max_frames == 0)
    return 0;
  if (transport_conn_num_datagrams_path(conn, path_index) >= max_frames &&
      conn->transport &&
      quicly_get_num_datagram_frames_path(conn->quic, path_index) != 0)
    refresh_native_datagrams_path(conn->transport, conn, path_index, NULL,
                                  false);
  size_t evictable =
      count_evictable_datagrams_path(conn, path_index, incoming_class);
  if (out_evictable)
    *out_evictable = evictable;
  size_t queued = transport_conn_num_datagrams_path(conn, path_index);
  if (queued >= max_frames && evictable == 0)
    return 0;
  quicly_path_stats_t stats;
  if (quicly_get_path_stats(conn->quic, path_index, &stats) != 0 ||
      transport_path_is_suspect(&stats))
    return 0;
  bool owned = false;
  for (size_t p = 0; p < conn->transport->socket_count; p++) {
    if (transport_path_matches_local(&stats,
                                     &conn->transport->sockets[p].local_addr)) {
      owned = true;
      break;
    }
  }
  if (!owned)
    return 0;
  size_t qlim = quicly_get_datagram_payload_limit(conn->quic, path_index);
  if (qlim > 0) {
    if (qlim <= UINT16_MAX)
      conn->cached_dgram_limit[path_index] = (uint16_t)qlim;
    return qlim;
  }
  if (evictable > 0 && conn->cached_dgram_limit[path_index] > 0)
    return conn->cached_dgram_limit[path_index];
  return 0;
}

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
  transport_t *t = conn->transport;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, path) ||
        quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        transport_path_is_suspect(&stats))
      continue;
    bool owned = false;
    for (size_t physical = 0; physical < t->socket_count; physical++)
      owned |= transport_path_matches_local(&stats,
                                            &t->sockets[physical].local_addr);
    if (!owned)
      continue;
    size_t evictable = 0;
    size_t limit = transport_datagram_payload_limit_for_class(
        conn, path, TRANSPORT_DGRAM_CRITICAL_CONTROL, &evictable);
    size_t queued = transport_conn_num_datagrams_path(conn, path);
    float rtt = isfinite(stats.rtt.smoothed) && stats.rtt.smoothed >= 0.0f
                    ? stats.rtt.smoothed
                    : INFINITY;
    if (limit != 0 && payload_size <= limit &&
        (queued < best_queued || (queued == best_queued && rtt < best_rtt))) {
      best = path;
      best_queued = queued;
      best_rtt = rtt;
    }
  }
  return best;
}

static transport_deadline_meta_t
infer_datagram_deadline_meta(ptls_iovec_t datagram, uint64_t expires_at_ns) {
  transport_deadline_meta_t dl = {.expires_at_ns = expires_at_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_CRITICAL_CONTROL,
                                  .has_finite_record = expires_at_ns != 0};
  if (datagram.base && datagram.len >= QLINQ_WIRE_FEC_HEADER_SIZE) {
    uint8_t dtype = 0;
    qlinq_wire_fec_header_t hdr;
    if (qlinq_wire_decode_datagram_type(datagram.base, datagram.len, &dtype) ==
            QLINQ_WIRE_OK &&
        dtype == QLINQ_WIRE_DATAGRAM_FEC &&
        qlinq_wire_decode_fec_header(datagram.base, datagram.len, &hdr) ==
            QLINQ_WIRE_OK) {
      dl.origin_time_ns = hdr.origin_time_ns;
      dl.explicit_unlimited =
          expires_at_ns == 0 &&
          hdr.remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE;
      dl.is_parity =
          (hdr.flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
          ((hdr.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0 &&
           hdr.data_symbols > 0 && hdr.symbol_index >= hdr.data_symbols);
      dl.importance_class =
          (hdr.is_keyframe || hdr.priority >= 2U)
              ? TRANSPORT_DGRAM_KEYFRAME_AUDIO
              : (hdr.priority == 1U ? TRANSPORT_DGRAM_STANDARD
                                    : TRANSPORT_DGRAM_DISPOSABLE_DELTA);
      dl.evictable = dl.is_parity;
    }
  }
  return dl;
}

static void clear_conn_batch_dgrams(transport_conn_t *conn) {
  if (!conn)
    return;
  for (size_t i = 0; i < conn->batch_dgram_count; i++) {
    free(conn->batch_dgram_plain[i]);
    conn->batch_dgram_plain[i] = NULL;
    conn->batch_dgram_plain_lens[i] = 0;
    conn->batch_dgram_paths[i] = 0;
    conn->batch_dgram_deadline[i] = (transport_deadline_meta_t){0};
    conn->batch_dgram_cutoffs_ns[i] = 0;
  }
  conn->batch_dgram_count = 0;
}

static void clear_native_mirror_path(transport_conn_t *conn, size_t path) {
  if (!conn || path >= TRANSPORT_MAX_QUIC_PATHS)
    return;
  if (conn->dgram_stage_path_counts[path] == 0)
    conn->native_preempt_streak[path] = 0;
  if (!conn->native_dgram_mirror)
    return;
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  for (size_t i = 0; i < ring->count; i++) {
    size_t s = (ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    free(ring->entries[s].data);
    ring->entries[s] = (transport_native_dgram_entry_t){0};
  }
  ring->head = 0;
  ring->count = 0;
}

static void sync_native_mirror_external_ex(
    transport_t *t, transport_conn_t *conn, size_t path,
    const quicly_path_stats_t *stats_hint, bool record_cutoffs) {
  if (!conn || !conn->quic || path >= TRANSPORT_MAX_QUIC_PATHS)
    return;
  size_t q_count = quicly_get_num_datagram_frames_path(conn->quic, path);
  if (q_count == 0 && (!record_cutoffs || !conn->native_dgram_mirror)) {
    clear_native_mirror_path(conn, path);
    return;
  }
  if (!conn->native_dgram_mirror) {
    conn->native_dgram_mirror =
        calloc(TRANSPORT_MAX_QUIC_PATHS, sizeof(*conn->native_dgram_mirror));
    if (!conn->native_dgram_mirror)
      return;
  }
  uint64_t owd_us = 0U;
  if (record_cutoffs && t) {
    quicly_path_stats_t local_stats;
    const quicly_path_stats_t *st = stats_hint;
    if (!st && quicly_get_path_stats(conn->quic, path, &local_stats) == 0)
      st = &local_stats;
    if (st)
      owd_us = staged_path_owd_us(t, conn, path, st);
  }
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  while (ring->count > q_count) {
    transport_native_dgram_entry_t e = ring->entries[ring->head];
    if (record_cutoffs &&
        conn->batch_dgram_count < sizeof(conn->batch_dgram_cutoffs_ns) /
                                      sizeof(conn->batch_dgram_cutoffs_ns[0])) {
      size_t bidx = conn->batch_dgram_count++;
      uint64_t cutoff = 0U;
      if (e.is_fec && !e.untracked && e.deadline.expires_at_ns != 0) {
        uint64_t margin_ns =
            (owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) * UINT64_C(1000);
        cutoff = e.deadline.expires_at_ns > margin_ns
                     ? e.deadline.expires_at_ns - margin_ns
                     : 1U;
      }
      conn->batch_dgram_cutoffs_ns[bidx] = cutoff;
      conn->batch_dgram_plain[bidx] = NULL;
      conn->batch_dgram_plain_lens[bidx] = 0;
      conn->batch_dgram_paths[bidx] = (uint8_t)path;
      conn->batch_dgram_deadline[bidx] = e.deadline;
      if (e.is_fec && !e.untracked && e.data != NULL &&
          (e.deadline.expires_at_ns != 0 || e.deadline.has_finite_record ||
           (t && t->fec_wire_emit_cb != NULL))) {
        conn->batch_dgram_plain[bidx] = e.data;
        conn->batch_dgram_plain_lens[bidx] = e.len;
        e.data = NULL;
      }
    }
    free(e.data);
    ring->entries[ring->head] = (transport_native_dgram_entry_t){0};
    ring->head = (ring->head + 1U) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    ring->count--;
  }
  if (q_count == 0) {
    ring->head = 0;
    if (conn->dgram_stage_path_counts[path] == 0)
      conn->native_preempt_streak[path] = 0;
    return;
  }
  while (ring->count < q_count &&
         ring->count < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY) {
    size_t s = (ring->head + ring->count) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    ring->entries[s] = (transport_native_dgram_entry_t){.untracked = true};
    ring->count++;
  }
}

static void sync_native_mirror_external(transport_conn_t *conn, size_t path) {
  sync_native_mirror_external_ex(conn ? conn->transport : NULL, conn, path,
                                 NULL, false);
}

static void refresh_native_datagrams_path(transport_t *t,
                                          transport_conn_t *conn, size_t path,
                                          const quicly_path_stats_t *stats_hint,
                                          bool restamp_for_wire) {
  if (!t || !conn || !conn->quic || path >= TRANSPORT_MAX_QUIC_PATHS)
    return;
  sync_native_mirror_external(conn, path);
  if (!conn->native_dgram_mirror)
    return;
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  if (ring->count == 0)
    return;

  bool has_fec = false;
  for (size_t i = 0; i < ring->count; i++) {
    const transport_native_dgram_entry_t *e =
        &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    if (e->untracked || !e->data)
      return;
    if (e->is_fec)
      has_fec = true;
  }
  if (!has_fec)
    return;

  quicly_path_stats_t local_stats;
  const quicly_path_stats_t *stats = stats_hint;
  if (!stats && quicly_get_path_stats(conn->quic, path, &local_stats) == 0)
    stats = &local_stats;
  uint64_t owd_us = stats ? staged_path_owd_us(t, conn, path, stats) : 0U;
  uint64_t now_ns = transport_now_ns(t);

  if (!restamp_for_wire) {
    bool any_expired = false;
    for (size_t i = 0; i < ring->count; i++) {
      const transport_native_dgram_entry_t *e =
          &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
      if (!e->is_fec)
        continue;
      if (deadline_entry_is_obsolete_repair(t, conn, &e->deadline)) {
        any_expired = true;
        break;
      }
      if (e->deadline.expires_at_ns != 0) {
        uint64_t rem_us =
            e->deadline.expires_at_ns > now_ns
                ? (e->deadline.expires_at_ns - now_ns) / UINT64_C(1000)
                : 0U;
        if (rem_us <= owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) {
          any_expired = true;
          break;
        }
      }
    }
    if (!any_expired)
      return;
  }

  transport_native_dgram_entry_t kept[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  ptls_iovec_t iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  size_t kept_count = 0;
  for (size_t i = 0; i < ring->count; i++) {
    size_t s = (ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    transport_native_dgram_entry_t e = ring->entries[s];
    ring->entries[s] = (transport_native_dgram_entry_t){0};
    if (e.is_fec) {
      if (deadline_entry_is_obsolete_repair(t, conn, &e.deadline)) {
        t->stats.ep.obsolete_repairs_dropped++;
        free(e.data);
        continue;
      }
      if (e.deadline.expires_at_ns != 0) {
        uint64_t rem_us =
            e.deadline.expires_at_ns > now_ns
                ? (e.deadline.expires_at_ns - now_ns) / UINT64_C(1000)
                : 0U;
        if (rem_us <= owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) {
          t->stats.ep.publish_expired_before_wire++;
          if (e.deadline.is_repair)
            t->stats.ep.obsolete_repairs_dropped++;
          free(e.data);
          continue;
        }
      }
      if (restamp_for_wire)
        (void)qlinq_wire_stamp_fec_deadline(
            e.data, e.len, e.deadline.origin_time_ns, e.deadline.expires_at_ns,
            e.deadline.explicit_unlimited, now_ns);
    }
    kept[kept_count] = e;
    iovs[kept_count] = ptls_iovec_init(e.data, e.len);
    kept_count++;
  }
  ring->head = 0;
  ring->count = kept_count;
  for (size_t i = 0; i < kept_count; i++)
    ring->entries[i] = kept[i];
  quicly_discard_datagram_frames(conn->quic, path);
  if (kept_count > 0)
    quicly_send_datagram_frames_path(conn->quic, path, iovs, kept_count);
}

static bool native_path_has_finite_fec(const transport_conn_t *conn,
                                       size_t path) {
  if (!conn || !conn->native_dgram_mirror || path >= TRANSPORT_MAX_QUIC_PATHS)
    return false;
  const transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  if (ring->count == 0)
    return false;
  bool has_finite = false;
  for (size_t i = 0; i < ring->count; i++) {
    const transport_native_dgram_entry_t *e =
        &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    if (e->untracked || !e->data)
      return false;
    if (e->is_fec &&
        (e->deadline.expires_at_ns != 0 || e->deadline.has_finite_record))
      has_finite = true;
  }
  return has_finite;
}

static bool conn_has_finite_native_fec(const transport_conn_t *conn) {
  if (!conn || !conn->native_dgram_mirror)
    return false;
  for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
    if (native_path_has_finite_fec(conn, p))
      return true;
  }
  return false;
}

static size_t detach_native_datagrams_from(
    transport_conn_t *conn, size_t path, size_t keep_prefix,
    transport_native_dgram_entry_t saved[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY]) {
  if (!conn || !conn->quic || !conn->native_dgram_mirror ||
      path >= TRANSPORT_MAX_QUIC_PATHS)
    return 0;
  sync_native_mirror_external(conn, path);
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  if (ring->count <= keep_prefix)
    return 0;
  for (size_t i = 0; i < ring->count; i++) {
    const transport_native_dgram_entry_t *e =
        &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    if (e->untracked || !e->data)
      return 0;
  }
  transport_native_dgram_entry_t kept[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  ptls_iovec_t kept_iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  size_t saved_count = 0;
  size_t total = ring->count;
  for (size_t i = 0; i < total; i++) {
    size_t s = (ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    transport_native_dgram_entry_t e = ring->entries[s];
    ring->entries[s] = (transport_native_dgram_entry_t){0};
    if (i < keep_prefix) {
      kept[i] = e;
      kept_iovs[i] = ptls_iovec_init(e.data, e.len);
    } else {
      saved[saved_count++] = e;
    }
  }
  ring->head = 0;
  ring->count = keep_prefix;
  for (size_t i = 0; i < keep_prefix; i++)
    ring->entries[i] = kept[i];
  quicly_discard_datagram_frames(conn->quic, path);
  if (keep_prefix > 0)
    quicly_send_datagram_frames_path(conn->quic, path, kept_iovs, keep_prefix);
  return saved_count;
}

static void reattach_native_datagrams(
    transport_conn_t *conn, size_t path,
    transport_native_dgram_entry_t saved[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY],
    size_t saved_count) {
  if (!conn || !conn->quic || !conn->native_dgram_mirror ||
      path >= TRANSPORT_MAX_QUIC_PATHS || saved_count == 0)
    return;
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  for (size_t i = 0; i < saved_count; i++) {
    ptls_iovec_t iov = ptls_iovec_init(saved[i].data, saved[i].len);
    size_t before = quicly_get_num_datagram_frames_path(conn->quic, path);
    quicly_send_datagram_frames_path(conn->quic, path, &iov, 1);
    size_t after = quicly_get_num_datagram_frames_path(conn->quic, path);
    if (after == before + 1U &&
        ring->count < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY) {
      size_t s =
          (ring->head + ring->count) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
      ring->entries[s] = saved[i];
      ring->count++;
    } else {
      free(saved[i].data);
    }
    saved[i] = (transport_native_dgram_entry_t){0};
  }
}

static bool
dgram_outranks_queued(const transport_deadline_meta_t *incoming,
                      bool incoming_is_fec,
                      const transport_native_dgram_entry_t *queued) {
  if (!queued || !queued->is_fec || queued->untracked || !queued->data ||
      queued->fairness_protected)
    return false;
  uint8_t in_cls = incoming_is_fec ? incoming->importance_class
                                   : TRANSPORT_DGRAM_CRITICAL_CONTROL;
  uint8_t q_cls = queued->deadline.importance_class;
  if (in_cls != q_cls)
    return in_cls > q_cls;
  if (in_cls >= TRANSPORT_DGRAM_KEYFRAME_AUDIO &&
      incoming->expires_at_ns != 0 &&
      (queued->deadline.expires_at_ns == 0 ||
       incoming->expires_at_ns + UINT64_C(2000000) <
           queued->deadline.expires_at_ns))
    return true;
  return false;
}

static bool detach_one_native_victim_for_class(
    transport_conn_t *conn, size_t path_index, uint8_t incoming_class,
    transport_native_dgram_entry_t *out_victim, size_t *out_pos) {
  if (!conn || !conn->quic || !conn->native_dgram_mirror ||
      path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      incoming_class == TRANSPORT_DGRAM_DISPOSABLE_DELTA)
    return false;
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path_index];
  if (ring->count == 0)
    return false;
  for (size_t i = 0; i < ring->count; i++) {
    const transport_native_dgram_entry_t *e =
        &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    if (e->untracked || !e->data)
      return false;
  }
  size_t best_idx = SIZE_MAX;
  uint8_t best_cls = incoming_class;
  bool best_parity = false;
  for (size_t i = 0; i < ring->count; i++) {
    const transport_native_dgram_entry_t *e =
        &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    if (!e->is_fec || !e->deadline.evictable || e->fairness_protected ||
        e->deadline.importance_class >= incoming_class)
      continue;
    if (best_idx == SIZE_MAX || e->deadline.importance_class < best_cls ||
        (e->deadline.importance_class == best_cls &&
         ((e->deadline.is_parity && !best_parity) ||
          e->deadline.is_parity == best_parity))) {
      best_idx = i;
      best_cls = e->deadline.importance_class;
      best_parity = e->deadline.is_parity;
    }
  }
  if (best_idx == SIZE_MAX)
    return false;
  transport_native_dgram_entry_t kept[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  ptls_iovec_t iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  size_t kept_count = 0;
  size_t total = ring->count;
  for (size_t i = 0; i < total; i++) {
    size_t s = (ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    transport_native_dgram_entry_t e = ring->entries[s];
    ring->entries[s] = (transport_native_dgram_entry_t){0};
    if (i == best_idx) {
      *out_victim = e;
      *out_pos = best_idx;
      continue;
    }
    kept[kept_count] = e;
    iovs[kept_count] = ptls_iovec_init(e.data, e.len);
    kept_count++;
  }
  ring->head = 0;
  ring->count = kept_count;
  for (size_t i = 0; i < kept_count; i++)
    ring->entries[i] = kept[i];
  quicly_discard_datagram_frames(conn->quic, path_index);
  if (kept_count > 0)
    quicly_send_datagram_frames_path(conn->quic, path_index, iovs, kept_count);
  return true;
}

static void restore_native_victim(transport_conn_t *conn, size_t path_index,
                                  transport_native_dgram_entry_t victim,
                                  size_t pos) {
  if (!conn || !conn->quic || !conn->native_dgram_mirror ||
      path_index >= TRANSPORT_MAX_QUIC_PATHS) {
    free(victim.data);
    return;
  }
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path_index];
  if (ring->count >= QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY) {
    free(victim.data);
    return;
  }
  if (pos > ring->count)
    pos = ring->count;
  transport_native_dgram_entry_t rebuilt[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  ptls_iovec_t iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  size_t old_count = ring->count;
  for (size_t i = 0; i < pos; i++)
    rebuilt[i] =
        ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  rebuilt[pos] = victim;
  for (size_t i = pos; i < old_count; i++)
    rebuilt[i + 1U] =
        ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  size_t total = old_count + 1U;
  for (size_t i = 0; i < total; i++) {
    ring->entries[i] = rebuilt[i];
    iovs[i] = ptls_iovec_init(rebuilt[i].data, rebuilt[i].len);
  }
  for (size_t i = total; i < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; i++)
    ring->entries[i] = (transport_native_dgram_entry_t){0};
  ring->head = 0;
  ring->count = total;
  quicly_discard_datagram_frames(conn->quic, path_index);
  quicly_send_datagram_frames_path(conn->quic, path_index, iovs, total);
}

static bool queue_datagram_on_quic_path_internal(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, transport_deadline_meta_t deadline, bool from_stage,
    bool fairness_protected) {
  if (!conn || !conn->quic || path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      payload_limit == 0 || datagram.len > payload_limit ||
      datagram.len > UINT16_MAX ||
      !quicly_is_path_available(conn->quic, path_index))
    return false;
  if (conn->transport)
    refresh_native_datagrams_path(conn->transport, conn, path_index, NULL,
                                  false);
  else
    sync_native_mirror_external(conn, path_index);
  size_t max_frames =
      quicly_get_max_datagram_frames_path(conn->quic, path_index);
  if (max_frames == 0)
    return false;
  uint8_t dtype = 0;
  bool is_fec = datagram.len >= QLINQ_WIRE_FEC_HEADER_SIZE &&
                qlinq_wire_decode_datagram_type(datagram.base, datagram.len,
                                                &dtype) == QLINQ_WIRE_OK &&
                dtype == QLINQ_WIRE_DATAGRAM_FEC;
  if (!is_fec)
    deadline.importance_class = TRANSPORT_DGRAM_CRITICAL_CONTROL;
  uint8_t eff_cls = deadline.importance_class;

  size_t before = quicly_get_num_datagram_frames_path(conn->quic, path_index);
  bool detached_victim = false;
  transport_native_dgram_entry_t victim = {0};
  size_t victim_pos = 0;
  if (before >= max_frames) {
    if (!detach_one_native_victim_for_class(conn, path_index, eff_cls, &victim,
                                            &victim_pos))
      return false;
    detached_victim = true;
  }
  size_t live_limit = quicly_get_datagram_payload_limit(conn->quic, path_index);
  if (live_limit > 0 && live_limit <= UINT16_MAX)
    conn->cached_dgram_limit[path_index] = (uint16_t)live_limit;
  if (live_limit == 0 || datagram.len > live_limit) {
    if (detached_victim)
      restore_native_victim(conn, path_index, victim, victim_pos);
    return false;
  }
  if (!detached_victim && !from_stage &&
      transport_conn_num_datagrams_path(conn, path_index) >= max_frames &&
      !transport_evict_datagrams_for_class(conn, path_index, eff_cls, 1U))
    return false;
  if (detached_victim) {
    free(victim.data);
    if (conn->transport)
      conn->transport->stats.ep.dgrams_preempted_by_importance++;
    if (!from_stage &&
        transport_conn_num_datagrams_path(conn, path_index) >= max_frames &&
        !transport_evict_datagrams_for_class(conn, path_index, eff_cls, 1U))
      return false;
  }
  before = quicly_get_num_datagram_frames_path(conn->quic, path_index);
  quicly_send_datagram_frames_path(conn->quic, path_index, &datagram, 1);
  size_t after = quicly_get_num_datagram_frames_path(conn->quic, path_index);
  if (after != before + 1U)
    return false;
  if (!conn->native_dgram_mirror) {
    conn->native_dgram_mirror =
        calloc(TRANSPORT_MAX_QUIC_PATHS, sizeof(*conn->native_dgram_mirror));
  }
  if (conn->native_dgram_mirror) {
    transport_native_dgram_ring_t *ring =
        &conn->native_dgram_mirror[path_index];
    if (ring->count < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY && datagram.len > 0) {
      uint8_t *copy = malloc(datagram.len);
      size_t old_count = ring->count;
      size_t s = (ring->head + old_count) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
      if (copy) {
        memcpy(copy, datagram.base, datagram.len);
        if (is_fec && deadline.origin_time_ns == 0) {
          qlinq_wire_fec_header_t hdr;
          if (qlinq_wire_decode_fec_header(datagram.base, datagram.len, &hdr) ==
              QLINQ_WIRE_OK)
            deadline.origin_time_ns = hdr.origin_time_ns;
        }
        if (deadline.expires_at_ns != 0)
          deadline.has_finite_record = true;
        transport_native_dgram_entry_t new_entry = {
            .data = copy,
            .len = (uint16_t)datagram.len,
            .deadline = deadline,
            .is_fec = is_fec,
            .untracked = false,
            .fairness_protected = fairness_protected};
        ring->entries[s] = new_entry;
        ring->count++;

        bool all_tracked = old_count > 0;
        for (size_t i = 0; i < old_count && all_tracked; i++) {
          const transport_native_dgram_entry_t *qe =
              &ring->entries[(ring->head + i) %
                             QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
          if (qe->untracked || !qe->data)
            all_tracked = false;
        }
        if (all_tracked) {
          size_t min_pos = 0U;
          if (conn->native_preempt_streak[path_index] >=
              QLINQ_IMPORTANCE_STARVATION_GUARD) {
            for (size_t i = 0; i < old_count; i++) {
              transport_native_dgram_entry_t *qe =
                  &ring->entries[(ring->head + i) %
                                 QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
              if (dgram_outranks_queued(&deadline, is_fec, qe)) {
                qe->fairness_protected = true;
                conn->native_preempt_streak[path_index] = 0;
                min_pos = i + 1U;
                break;
              }
            }
          }
          for (size_t i = old_count; i > min_pos; i--) {
            const transport_native_dgram_entry_t *qe =
                &ring->entries[(ring->head + i - 1U) %
                               QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            if (qe->fairness_protected) {
              min_pos = i;
              break;
            }
          }
          size_t insert_pos = old_count;
          for (size_t i = min_pos; i < old_count; i++) {
            const transport_native_dgram_entry_t *qe =
                &ring->entries[(ring->head + i) %
                               QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            if (dgram_outranks_queued(&deadline, is_fec, qe)) {
              insert_pos = i;
              break;
            }
          }
          if (insert_pos < old_count) {
            transport_native_dgram_entry_t
                reordered[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            ptls_iovec_t iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            size_t total = ring->count;
            for (size_t i = 0; i < insert_pos; i++) {
              reordered[i] = ring->entries[(ring->head + i) %
                                           QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            }
            reordered[insert_pos] = new_entry;
            for (size_t i = insert_pos; i < old_count; i++) {
              reordered[i + 1U] =
                  ring->entries[(ring->head + i) %
                                QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
            }
            for (size_t i = 0; i < total; i++) {
              ring->entries[i] = reordered[i];
              iovs[i] = ptls_iovec_init(reordered[i].data, reordered[i].len);
            }
            for (size_t i = total; i < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; i++)
              ring->entries[i] = (transport_native_dgram_entry_t){0};
            ring->head = 0;
            quicly_discard_datagram_frames(conn->quic, path_index);
            quicly_send_datagram_frames_path(conn->quic, path_index, iovs,
                                             total);
            if (conn->native_preempt_streak[path_index] < UINT8_MAX)
              conn->native_preempt_streak[path_index]++;
          }
        }
      } else {
        ring->entries[s] = (transport_native_dgram_entry_t){.untracked = true};
        ring->count++;
      }
    }
  }
  return true;
}

bool transport_queue_datagram_on_quic_path_meta(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, transport_deadline_meta_t deadline) {
  return queue_datagram_on_quic_path_internal(conn, path_index, payload_limit,
                                              datagram, deadline, false, false);
}

bool transport_queue_datagram_on_quic_path_ex(transport_conn_t *conn,
                                              size_t path_index,
                                              size_t payload_limit,
                                              ptls_iovec_t datagram,
                                              uint64_t expires_at_ns) {
  return transport_queue_datagram_on_quic_path_meta(
      conn, path_index, payload_limit, datagram,
      infer_datagram_deadline_meta(datagram, expires_at_ns));
}

bool transport_queue_datagram_on_quic_path(transport_conn_t *conn,
                                           size_t path_index,
                                           size_t payload_limit,
                                           ptls_iovec_t datagram) {
  return transport_queue_datagram_on_quic_path_ex(conn, path_index,
                                                  payload_limit, datagram, 0);
}

bool transport_stage_datagram_on_quic_path_meta(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, transport_deadline_meta_t deadline) {
  if (!conn || !conn->quic || path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      payload_limit == 0 || datagram.len == 0 || datagram.len > UINT16_MAX ||
      datagram.len > payload_limit ||
      !quicly_is_path_available(conn->quic, path_index))
    return false;
  size_t max_frames =
      quicly_get_max_datagram_frames_path(conn->quic, path_index);
  if (max_frames == 0)
    return false;
  if (quicly_get_num_datagram_frames_path(conn->quic, path_index) <
      max_frames) {
    size_t live_limit =
        quicly_get_datagram_payload_limit(conn->quic, path_index);
    if (live_limit == 0 || datagram.len > live_limit)
      return false;
    if (live_limit <= UINT16_MAX)
      conn->cached_dgram_limit[path_index] = (uint16_t)live_limit;
  } else {
    transport_native_dgram_entry_t victim = {0};
    size_t victim_pos = 0;
    if (detach_one_native_victim_for_class(conn, path_index,
                                           deadline.importance_class, &victim,
                                           &victim_pos)) {
      size_t live_limit =
          quicly_get_datagram_payload_limit(conn->quic, path_index);
      if (live_limit > 0 && live_limit <= UINT16_MAX)
        conn->cached_dgram_limit[path_index] = (uint16_t)live_limit;
      restore_native_victim(conn, path_index, victim, victim_pos);
      if (live_limit == 0 || datagram.len > live_limit)
        return false;
    }
  }
  if (!conn->dgram_stage) {
    size_t cap =
        TRANSPORT_MAX_SEND_PATHS * (size_t)QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    conn->dgram_stage = calloc(cap, sizeof(*conn->dgram_stage));
    if (!conn->dgram_stage)
      return false;
    conn->dgram_stage_capacity = cap;
  }
  if (transport_conn_num_datagrams_path(conn, path_index) >= max_frames &&
      !transport_evict_datagrams_for_class(conn, path_index,
                                           deadline.importance_class, 1U))
    return false;
  if (conn->dgram_stage_count >= conn->dgram_stage_capacity)
    return false;
  uint8_t *copy = malloc(datagram.len);
  if (!copy)
    return false;
  memcpy(copy, datagram.base, datagram.len);
  if (deadline.expires_at_ns != 0)
    deadline.has_finite_record = true;
  size_t slot = (conn->dgram_stage_head + conn->dgram_stage_count) %
                conn->dgram_stage_capacity;
  conn->dgram_stage[slot] =
      (transport_staged_dgram_t){.data = copy,
                                 .len = (uint16_t)datagram.len,
                                 .quic_path = (uint8_t)path_index,
                                 .deadline = deadline};
  conn->dgram_stage_count++;
  conn->dgram_stage_path_counts[path_index]++;
  return true;
}

bool transport_stage_datagram_on_quic_path(transport_conn_t *conn,
                                           size_t path_index,
                                           size_t payload_limit,
                                           ptls_iovec_t datagram,
                                           uint64_t expires_at_ns) {
  return transport_stage_datagram_on_quic_path_meta(
      conn, path_index, payload_limit, datagram,
      infer_datagram_deadline_meta(datagram, expires_at_ns));
}

void transport_discard_staged_datagrams_path(transport_conn_t *conn,
                                             size_t path_index) {
  clear_native_mirror_path(conn, path_index);
  if (!conn || !conn->dgram_stage || conn->dgram_stage_count == 0 ||
      path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      conn->dgram_stage_path_counts[path_index] == 0)
    return;
  size_t kept = 0;
  size_t count = conn->dgram_stage_count;
  size_t head = conn->dgram_stage_head;
  size_t cap = conn->dgram_stage_capacity;
  for (size_t i = 0; i < count; i++) {
    transport_staged_dgram_t entry = conn->dgram_stage[(head + i) % cap];
    if (entry.quic_path == path_index) {
      free(entry.data);
    } else {
      conn->dgram_stage[(head + kept) % cap] = entry;
      kept++;
    }
  }
  for (size_t i = kept; i < count; i++)
    conn->dgram_stage[(head + i) % cap] = (transport_staged_dgram_t){0};
  conn->dgram_stage_count = kept;
  conn->dgram_stage_path_counts[path_index] = 0;
  if (kept == 0)
    conn->dgram_stage_head = 0;
}

void transport_discard_all_staged_datagrams(transport_conn_t *conn) {
  if (!conn)
    return;
  clear_conn_batch_dgrams(conn);
  if (conn->native_dgram_mirror) {
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++)
      clear_native_mirror_path(conn, p);
    free(conn->native_dgram_mirror);
    conn->native_dgram_mirror = NULL;
  }
  if (conn->dgram_stage) {
    for (size_t i = 0; i < conn->dgram_stage_count; i++) {
      size_t slot = (conn->dgram_stage_head + i) % conn->dgram_stage_capacity;
      free(conn->dgram_stage[slot].data);
    }
    free(conn->dgram_stage);
    conn->dgram_stage = NULL;
  }
  conn->dgram_stage_head = 0;
  conn->dgram_stage_count = 0;
  conn->dgram_stage_capacity = 0;
  memset(conn->dgram_stage_path_counts, 0,
         sizeof(conn->dgram_stage_path_counts));
}

static uint64_t staged_path_owd_us(const transport_t *t, transport_conn_t *conn,
                                   size_t quic_path,
                                   const quicly_path_stats_t *stats) {
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  size_t physical = transport_path_socket_for_source(
      local_addrs, t->socket_count, &stats->local.sa);
  const transport_conn_path_t *slot =
      (physical < t->socket_count && quic_path < TRANSPORT_MAX_SEND_PATHS)
          ? transport_conn_slot_for_native(conn, physical, quic_path)
          : NULL;
  if (slot && slot->state_overridden) {
    return slot->state.l_ewma > 0 ? (uint64_t)(((fp_wide_t)slot->state.l_ewma *
                                                UINT64_C(1000000)) /
                                               FP_ONE)
                                  : 0U;
  }
  uint64_t srtt_us =
      (slot && slot->owd_initialized && slot->telemetry_path == quic_path)
          ? transport_effective_tx_true_rtt_us(slot->true_rtt_us,
                                               slot->true_rtt_at_ns,
                                               transport_now_ns(t), stats)
          : transport_path_smoothed_rtt_us(stats);
  uint64_t owd_us = srtt_us / 2U;
  if (slot && slot->owd_initialized && slot->telemetry_path == quic_path &&
      slot->latest_owd_fp > 0) {
    owd_us += (uint64_t)(((fp_wide_t)slot->latest_owd_fp * UINT64_C(1000000)) /
                         FP_ONE);
  }
  return owd_us;
}

static void remove_staged_datagram_at(transport_conn_t *conn, size_t offset) {
  size_t cap = conn->dgram_stage_capacity;
  size_t head = conn->dgram_stage_head;
  size_t slot = (head + offset) % cap;
  uint8_t path = conn->dgram_stage[slot].quic_path;
  free(conn->dgram_stage[slot].data);
  if (path < TRANSPORT_MAX_QUIC_PATHS &&
      conn->dgram_stage_path_counts[path] > 0)
    conn->dgram_stage_path_counts[path]--;
  if (offset == 0) {
    conn->dgram_stage[slot] = (transport_staged_dgram_t){0};
    conn->dgram_stage_head = (head + 1U) % cap;
    conn->dgram_stage_count--;
  } else {
    for (size_t i = offset; i + 1U < conn->dgram_stage_count; i++) {
      conn->dgram_stage[(head + i) % cap] =
          conn->dgram_stage[(head + i + 1U) % cap];
    }
    conn->dgram_stage[(head + conn->dgram_stage_count - 1U) % cap] =
        (transport_staged_dgram_t){0};
    conn->dgram_stage_count--;
  }
  if (conn->dgram_stage_count == 0)
    conn->dgram_stage_head = 0;
}

bool transport_evict_datagrams_for_class(transport_conn_t *conn,
                                         size_t path_index,
                                         uint8_t incoming_class,
                                         size_t needed_slots) {
  if (!conn || !conn->quic || path_index >= TRANSPORT_MAX_QUIC_PATHS ||
      needed_slots == 0)
    return false;
  transport_t *t = conn->transport;
  if (t)
    refresh_native_datagrams_path(t, conn, path_index, NULL, false);
  size_t max_frames =
      quicly_get_max_datagram_frames_path(conn->quic, path_index);
  if (max_frames == 0)
    return false;
  if (t && conn->dgram_stage && conn->dgram_stage_path_counts[path_index] > 0) {
    uint64_t now_ns = transport_now_ns(t);
    quicly_path_stats_t st;
    uint64_t owd_us = quicly_get_path_stats(conn->quic, path_index, &st) == 0
                          ? staged_path_owd_us(t, conn, path_index, &st)
                          : 0U;
    size_t idx = 0;
    while (idx < conn->dgram_stage_count) {
      size_t slot = (conn->dgram_stage_head + idx) % conn->dgram_stage_capacity;
      const transport_staged_dgram_t *entry = &conn->dgram_stage[slot];
      if (entry->quic_path == path_index) {
        if (deadline_entry_is_obsolete_repair(t, conn, &entry->deadline)) {
          t->stats.ep.obsolete_repairs_dropped++;
          remove_staged_datagram_at(conn, idx);
          continue;
        }
        if (entry->deadline.expires_at_ns != 0) {
          uint64_t rem_us =
              entry->deadline.expires_at_ns > now_ns
                  ? (entry->deadline.expires_at_ns - now_ns) / UINT64_C(1000)
                  : 0U;
          if (rem_us <= owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) {
            t->stats.ep.publish_expired_before_wire++;
            if (entry->deadline.is_repair)
              t->stats.ep.obsolete_repairs_dropped++;
            remove_staged_datagram_at(conn, idx);
            continue;
          }
        }
      }
      idx++;
    }
  }
  while (transport_conn_num_datagrams_path(conn, path_index) + needed_slots >
         max_frames) {
    if (incoming_class == TRANSPORT_DGRAM_DISPOSABLE_DELTA)
      return false;
    bool best_in_stage = false;
    size_t best_idx = SIZE_MAX;
    uint8_t best_cls = incoming_class;
    bool best_parity = false;
    if (conn->dgram_stage && conn->dgram_stage_path_counts[path_index] > 0) {
      for (size_t i = 0; i < conn->dgram_stage_count; i++) {
        const transport_staged_dgram_t *st =
            &conn->dgram_stage[(conn->dgram_stage_head + i) %
                               conn->dgram_stage_capacity];
        if (st->quic_path != path_index || !st->deadline.evictable ||
            st->fairness_protected ||
            st->deadline.importance_class >= incoming_class)
          continue;
        if (best_idx == SIZE_MAX || st->deadline.importance_class < best_cls ||
            (st->deadline.importance_class == best_cls &&
             ((st->deadline.is_parity && !best_parity) ||
              st->deadline.is_parity == best_parity))) {
          best_in_stage = true;
          best_idx = i;
          best_cls = st->deadline.importance_class;
          best_parity = st->deadline.is_parity;
        }
      }
    }
    if (conn->native_dgram_mirror) {
      transport_native_dgram_ring_t *ring =
          &conn->native_dgram_mirror[path_index];
      bool all_tracked = ring->count > 0;
      for (size_t i = 0; i < ring->count && all_tracked; i++) {
        const transport_native_dgram_entry_t *e =
            &ring->entries[(ring->head + i) %
                           QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
        if (e->untracked || !e->data)
          all_tracked = false;
      }
      if (all_tracked) {
        for (size_t i = 0; i < ring->count; i++) {
          const transport_native_dgram_entry_t *e =
              &ring->entries[(ring->head + i) %
                             QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
          if (!e->is_fec || !e->deadline.evictable || e->fairness_protected ||
              e->deadline.importance_class >= incoming_class)
            continue;
          if (best_idx == SIZE_MAX || e->deadline.importance_class < best_cls ||
              (e->deadline.importance_class == best_cls &&
               ((e->deadline.is_parity && !best_parity) ||
                (e->deadline.is_parity == best_parity && !best_in_stage)))) {
            best_in_stage = false;
            best_idx = i;
            best_cls = e->deadline.importance_class;
            best_parity = e->deadline.is_parity;
          }
        }
      }
    }
    if (best_idx == SIZE_MAX)
      return false;
    if (best_in_stage) {
      remove_staged_datagram_at(conn, best_idx);
    } else {
      transport_native_dgram_ring_t *ring =
          &conn->native_dgram_mirror[path_index];
      transport_native_dgram_entry_t kept[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
      ptls_iovec_t iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
      size_t kept_count = 0;
      size_t total = ring->count;
      for (size_t i = 0; i < total; i++) {
        size_t s = (ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
        transport_native_dgram_entry_t e = ring->entries[s];
        ring->entries[s] = (transport_native_dgram_entry_t){0};
        if (i == best_idx) {
          free(e.data);
          continue;
        }
        kept[kept_count] = e;
        iovs[kept_count] = ptls_iovec_init(e.data, e.len);
        kept_count++;
      }
      ring->head = 0;
      ring->count = kept_count;
      for (size_t i = 0; i < kept_count; i++)
        ring->entries[i] = kept[i];
      quicly_discard_datagram_frames(conn->quic, path_index);
      if (kept_count > 0)
        quicly_send_datagram_frames_path(conn->quic, path_index, iovs,
                                         kept_count);
    }
    if (t)
      t->stats.ep.dgrams_preempted_by_importance++;
  }
  return true;
}

static void
evacuate_native_fec_to_stage(transport_t *t, transport_conn_t *conn,
                             size_t path,
                             const quicly_path_stats_t *stats_hint) {
  if (!t || !conn || !conn->quic || path >= TRANSPORT_MAX_QUIC_PATHS)
    return;
  refresh_native_datagrams_path(t, conn, path, stats_hint, false);
  if (!conn->native_dgram_mirror)
    return;
  transport_native_dgram_ring_t *ring = &conn->native_dgram_mirror[path];
  if (ring->count == 0)
    return;
  bool has_fec = false;
  for (size_t i = 0; i < ring->count; i++) {
    const transport_native_dgram_entry_t *e =
        &ring->entries[(ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    if (e->untracked || !e->data)
      return;
    if (e->is_fec)
      has_fec = true;
  }
  if (!has_fec)
    return;
  if (!conn->dgram_stage) {
    size_t cap =
        TRANSPORT_MAX_SEND_PATHS * (size_t)QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    conn->dgram_stage = calloc(cap, sizeof(*conn->dgram_stage));
    if (!conn->dgram_stage)
      return;
    conn->dgram_stage_capacity = cap;
  }
  transport_native_dgram_entry_t kept[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  ptls_iovec_t iovs[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
  size_t kept_count = 0;
  for (size_t i = 0; i < ring->count; i++) {
    size_t s = (ring->head + i) % QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    transport_native_dgram_entry_t e = ring->entries[s];
    ring->entries[s] = (transport_native_dgram_entry_t){0};
    if (e.is_fec && conn->dgram_stage_count < conn->dgram_stage_capacity) {
      size_t st_slot = (conn->dgram_stage_head + conn->dgram_stage_count) %
                       conn->dgram_stage_capacity;
      conn->dgram_stage[st_slot] =
          (transport_staged_dgram_t){.data = e.data,
                                     .len = e.len,
                                     .quic_path = (uint8_t)path,
                                     .fairness_protected = e.fairness_protected,
                                     .deadline = e.deadline};
      conn->dgram_stage_count++;
      conn->dgram_stage_path_counts[path]++;
    } else {
      kept[kept_count] = e;
      iovs[kept_count] = ptls_iovec_init(e.data, e.len);
      kept_count++;
    }
  }
  ring->head = 0;
  ring->count = kept_count;
  for (size_t i = 0; i < kept_count; i++)
    ring->entries[i] = kept[i];
  quicly_discard_datagram_frames(conn->quic, path);
  if (kept_count > 0)
    quicly_send_datagram_frames_path(conn->quic, path, iovs, kept_count);
}

void transport_flush_staged_datagrams(transport_t *t, transport_conn_t *conn) {
  if (!t || !conn || !conn->quic || conn->dgram_stage_count == 0)
    return;
  bool stream_work = transport_conn_has_stream_work(conn);
  if (stream_work && !conn->dgram_drr_initialized) {
    conn->dgram_drr_initialized = true;
    conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
  }
  uint64_t now_ns = transport_now_ns(t);
  size_t idx = 0;
  while (idx < conn->dgram_stage_count) {
    size_t slot = (conn->dgram_stage_head + idx) % conn->dgram_stage_capacity;
    transport_staged_dgram_t *entry = &conn->dgram_stage[slot];
    size_t path = entry->quic_path;
    quicly_path_stats_t stats;
    bool path_usable = path < TRANSPORT_MAX_QUIC_PATHS &&
                       quicly_is_path_available(conn->quic, path) &&
                       quicly_get_path_stats(conn->quic, path, &stats) == 0 &&
                       !stats.abandoned && !transport_path_is_suspect(&stats);
    if (!path_usable) {
      remove_staged_datagram_at(conn, idx);
      continue;
    }
    if (deadline_entry_is_obsolete_repair(t, conn, &entry->deadline)) {
      t->stats.ep.obsolete_repairs_dropped++;
      remove_staged_datagram_at(conn, idx);
      continue;
    }
    if (entry->deadline.expires_at_ns != 0) {
      uint64_t owd_us = staged_path_owd_us(t, conn, path, &stats);
      uint64_t rem_us =
          entry->deadline.expires_at_ns > now_ns
              ? (entry->deadline.expires_at_ns - now_ns) / UINT64_C(1000)
              : 0U;
      if (rem_us <= owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) {
        /* gate 1 dequeue head-drop: avoid charging DRR deficit on stale data */
        t->stats.ep.publish_expired_before_wire++;
        if (entry->deadline.is_repair)
          t->stats.ep.obsolete_repairs_dropped++;
        remove_staged_datagram_at(conn, idx);
        continue;
      }
    }
    idx++;
  }

  transport_path_mask_t blocked_native = {0};
  while (conn->dgram_stage_count != 0) {
    if (stream_work && conn->dgram_drr_deficit <= 0)
      break;
    uint8_t highest_cls = 0U;
    uint8_t lowest_cls = UINT8_MAX;
    size_t first_eligible = SIZE_MAX;
    size_t first_protected = SIZE_MAX;
    for (size_t i = 0; i < conn->dgram_stage_count; i++) {
      size_t slot = (conn->dgram_stage_head + i) % conn->dgram_stage_capacity;
      const transport_staged_dgram_t *cand = &conn->dgram_stage[slot];
      if (cand->quic_path >= TRANSPORT_MAX_QUIC_PATHS ||
          transport_path_mask_test(&blocked_native, cand->quic_path))
        continue;
      size_t phys = conn->scheduler_sockets[cand->quic_path];
      if (phys < t->socket_count && t->sockets[phys].egress.count != 0)
        continue;
      if (first_eligible == SIZE_MAX)
        first_eligible = i;
      if (cand->fairness_protected && first_protected == SIZE_MAX)
        first_protected = i;
      uint8_t c_cls = cand->deadline.importance_class;
      if (c_cls > highest_cls)
        highest_cls = c_cls;
      if (c_cls < lowest_cls)
        lowest_cls = c_cls;
    }
    if (first_eligible == SIZE_MAX)
      break;
    size_t first_below_highest = SIZE_MAX;
    if (lowest_cls < highest_cls) {
      for (size_t i = 0; i < conn->dgram_stage_count; i++) {
        size_t slot = (conn->dgram_stage_head + i) % conn->dgram_stage_capacity;
        const transport_staged_dgram_t *cand = &conn->dgram_stage[slot];
        if (cand->quic_path >= TRANSPORT_MAX_QUIC_PATHS ||
            transport_path_mask_test(&blocked_native, cand->quic_path) ||
            cand->deadline.importance_class >= highest_cls)
          continue;
        size_t phys = conn->scheduler_sockets[cand->quic_path];
        if (phys < t->socket_count && t->sockets[phys].egress.count != 0)
          continue;
        first_below_highest = i;
        break;
      }
    }
    size_t pick = 0;
    bool guard_picked = false;
    if (first_protected != SIZE_MAX) {
      pick = first_protected;
      guard_picked = true;
    } else if (lowest_cls < highest_cls && first_below_highest != SIZE_MAX &&
               conn->dgram_stage_imp_streak >=
                   QLINQ_IMPORTANCE_STARVATION_GUARD) {
      pick = first_below_highest;
      conn->dgram_stage_imp_streak = 0;
      guard_picked = true;
    } else {
      size_t best_edf = SIZE_MAX;
      uint64_t best_exp = UINT64_MAX;
      size_t first_unbounded = SIZE_MAX;
      size_t first_target = SIZE_MAX;
      for (size_t i = 0; i < conn->dgram_stage_count; i++) {
        size_t slot = (conn->dgram_stage_head + i) % conn->dgram_stage_capacity;
        const transport_staged_dgram_t *cand = &conn->dgram_stage[slot];
        if (cand->quic_path >= TRANSPORT_MAX_QUIC_PATHS ||
            transport_path_mask_test(&blocked_native, cand->quic_path) ||
            cand->deadline.importance_class != highest_cls)
          continue;
        size_t phys = conn->scheduler_sockets[cand->quic_path];
        if (phys < t->socket_count && t->sockets[phys].egress.count != 0)
          continue;
        if (first_target == SIZE_MAX)
          first_target = i;
        if (cand->deadline.expires_at_ns != 0) {
          if (cand->deadline.expires_at_ns < best_exp) {
            best_exp = cand->deadline.expires_at_ns;
            best_edf = i;
          }
        } else if (first_unbounded == SIZE_MAX) {
          first_unbounded = i;
        }
      }
      if (best_edf != SIZE_MAX &&
          (first_unbounded == SIZE_MAX ||
           conn->dgram_stage_edf_streak < QLINQ_STAGE_EDF_STARVATION_GUARD)) {
        pick = best_edf;
        conn->dgram_stage_edf_streak++;
      } else {
        pick = first_unbounded != SIZE_MAX ? first_unbounded : first_target;
        conn->dgram_stage_edf_streak = 0;
      }
      if (lowest_cls < highest_cls && conn->dgram_stage_imp_streak < UINT8_MAX)
        conn->dgram_stage_imp_streak++;
      else if (lowest_cls >= highest_cls)
        conn->dgram_stage_imp_streak = 0;
    }

    size_t slot = (conn->dgram_stage_head + pick) % conn->dgram_stage_capacity;
    transport_staged_dgram_t *entry = &conn->dgram_stage[slot];
    size_t path = entry->quic_path;
    if (deadline_entry_is_obsolete_repair(t, conn, &entry->deadline)) {
      t->stats.ep.obsolete_repairs_dropped++;
      remove_staged_datagram_at(conn, pick);
      continue;
    }
    now_ns = transport_now_ns(t);
    if (entry->deadline.expires_at_ns != 0) {
      quicly_path_stats_t stats;
      uint64_t owd_us = quicly_get_path_stats(conn->quic, path, &stats) == 0
                            ? staged_path_owd_us(t, conn, path, &stats)
                            : 0U;
      uint64_t rem_us =
          entry->deadline.expires_at_ns > now_ns
              ? (entry->deadline.expires_at_ns - now_ns) / UINT64_C(1000)
              : 0U;
      if (rem_us <= owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US) {
        t->stats.ep.publish_expired_before_wire++;
        if (entry->deadline.is_repair)
          t->stats.ep.obsolete_repairs_dropped++;
        remove_staged_datagram_at(conn, pick);
        continue;
      }
    }
    size_t max_frames = quicly_get_max_datagram_frames_path(conn->quic, path);
    size_t q_native = quicly_get_num_datagram_frames_path(conn->quic, path);
    size_t native_limit = quicly_get_datagram_payload_limit(conn->quic, path);
    if (native_limit == 0) {
      if (max_frames > 0 && q_native >= max_frames &&
          conn->cached_dgram_limit[path] > 0)
        native_limit = conn->cached_dgram_limit[path];
      if (native_limit == 0) {
        transport_path_mask_set(&blocked_native, path);
        continue;
      }
    }
    if (entry->len > native_limit && q_native < max_frames) {
      /* path MTU dropped below this staged frame's fixed payload length */
      remove_staged_datagram_at(conn, pick);
      continue;
    }
    (void)qlinq_wire_stamp_fec_deadline(
        entry->data, entry->len, entry->deadline.origin_time_ns,
        entry->deadline.expires_at_ns, entry->deadline.explicit_unlimited,
        now_ns);
    ptls_iovec_t iov = ptls_iovec_init(entry->data, entry->len);
    bool queued_native = queue_datagram_on_quic_path_internal(
        conn, path, native_limit, iov, entry->deadline, true,
        guard_picked || entry->fairness_protected);
    if (!queued_native) {
      if (quicly_get_num_datagram_frames_path(conn->quic, path) < max_frames) {
        size_t post_lim = quicly_get_datagram_payload_limit(conn->quic, path);
        if (post_lim > 0 && entry->len > post_lim) {
          remove_staged_datagram_at(conn, pick);
          continue;
        }
      } else if (conn->cached_dgram_limit[path] > 0 &&
                 entry->len > conn->cached_dgram_limit[path]) {
        remove_staged_datagram_at(conn, pick);
        continue;
      }
      transport_path_mask_set(&blocked_native, path);
      continue;
    }
    uint16_t len = entry->len;
    remove_staged_datagram_at(conn, pick);
    int64_t next_def =
        conn->dgram_drr_deficit -
        (int64_t)((size_t)len + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES);
    if (!stream_work && next_def < -QLINQ_MIXED_DRR_QUANTUM_BYTES)
      next_def = -QLINQ_MIXED_DRR_QUANTUM_BYTES;
    conn->dgram_drr_deficit = next_def;
  }
  if (conn->dgram_stage_count == 0) {
    conn->dgram_stage_head = 0;
    conn->dgram_stage_edf_streak = 0;
    conn->dgram_stage_imp_streak = 0;
    if (!stream_work || conn->dgram_drr_deficit > 0)
      conn->dgram_drr_blocked = false;
  } else {
    conn->dgram_drr_blocked = true;
    t->send_backlog = true;
  }
}

bool transport_queue_datagram(transport_conn_t *conn, size_t path_index,
                              ptls_iovec_t datagram) {
  return transport_queue_datagram_on_quic_path(
      conn, path_index, transport_datagram_payload_limit(conn, path_index),
      datagram);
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
    transport_discard_staged_datagrams_path(conn, path);
    if (!stats.abandoned)
      (void)quicly_abandon_path(conn->quic, stats.path_id,
                                QUICLY_PATH_ABANDON_ERROR_APPLICATION);
  }
}

static void refresh_scheduler_paths(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  conn->scheduler_paths = (transport_path_mask_t){0};
  bool has_datagrams = transport_conn_has_datagrams(conn);
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  /* The pinned QUIC API has no path iterator. Snapshot slot ownership once
   * before a service pass; each send batch refreshes only these paths' live
   * congestion and health state. Multiple remote paths may share one socket. */
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0)
      continue;
    size_t matched = transport_path_socket_for_source(
        local_addrs, t->socket_count, &stats.local.sa);
    /* discard stale datagrams on unowned, abandoned, or suspect paths */
    if (has_datagrams && (matched == SIZE_MAX || stats.abandoned ||
                          transport_path_is_suspect(&stats))) {
      if (quicly_get_num_datagram_frames_path(conn->quic, path) != 0)
        quicly_discard_datagram_frames(conn->quic, path);
      transport_discard_staged_datagrams_path(conn, path);
    }
    if (matched != SIZE_MAX && quicly_is_path_available(conn->quic, path)) {
      transport_path_mask_set(&conn->scheduler_paths, path);
      conn->scheduler_sockets[path] = (uint8_t)matched;
    }
  }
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

  /* Datagram publication has already assigned a QUIC path. Several remote
   * paths can share one local socket. In particular, a listener's telemetry on
   * its second remote path must not remain runnable but permanently unsent. */
  if (quicly_has_datagram_frames(quic)) {
    size_t first = conn->feedback_path % TRANSPORT_MAX_QUIC_PATHS;
    for (size_t offset = 0; offset < TRANSPORT_MAX_QUIC_PATHS; offset++) {
      size_t path = (first + offset) % TRANSPORT_MAX_QUIC_PATHS;
      if (!transport_path_mask_test(&conn->scheduler_paths, path) ||
          quicly_get_num_datagram_frames_path(quic, path) == 0 ||
          !quicly_is_path_available(quic, path))
        continue;
      size_t datagram_physical = conn->scheduler_sockets[path];
      if (datagram_physical < t->socket_count &&
          !transport_egress_can_accept(&t->sockets[datagram_physical].egress,
                                       64U, 64U * 1500U))
        continue;
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(quic, path, &stats) != 0)
        continue;
      if (stats.abandoned || transport_path_is_suspect(&stats)) {
        quicly_discard_datagram_frames(quic, path);
        transport_discard_staged_datagrams_path(conn, path);
        continue;
      }
      if (datagram_physical < t->socket_count &&
          t->sockets[datagram_physical].egress.count != 0) {
        evacuate_native_fec_to_stage(t, conn, path, &stats);
        if (quicly_get_num_datagram_frames_path(quic, path) == 0)
          continue;
      }
      refresh_native_datagrams_path(t, conn, path, &stats, true);
      if (quicly_get_num_datagram_frames_path(quic, path) == 0)
        continue;
      transport_native_dgram_entry_t held[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
      size_t held_count = 0;
      uint8_t saved_streak = conn->native_preempt_streak[path];
      bool isolate_finite = native_path_has_finite_fec(conn, path);
      if (isolate_finite &&
          quicly_get_num_datagram_frames_path(quic, path) > 1U) {
        held_count = detach_native_datagrams_from(conn, path, 1U, held);
      }
      if (isolate_finite)
        conn->suppress_stream_in_dgram_pkt = true;
      size_t packets_sent = 0;
      quicly_error_t ret =
          quicly_send_on_path(quic, send_context, path, &packets_sent);
      conn->suppress_stream_in_dgram_pkt = false;
      sync_native_mirror_external_ex(t, conn, path, &stats, true);
      if (held_count > 0) {
        reattach_native_datagrams(conn, path, held, held_count);
        if (quicly_get_num_datagram_frames_path(quic, path) != 0)
          conn->native_preempt_streak[path] = saved_streak;
      }
      if (ret != 0)
        return ret;
      if (packets_sent != 0) {
        conn->feedback_path = (path + 1U) % TRANSPORT_MAX_QUIC_PATHS;
        return 0;
      }
    }
  }

  size_t quic_paths[TRANSPORT_MAX_QUIC_PATHS];
  path_t paths[TRANSPORT_MAX_QUIC_PATHS];
  size_t count = 0;
  bool has_datagrams = quicly_has_datagram_frames(quic);
  bool feedback_only = !quicly_has_pending_stream_data(quic) && !has_datagrams;
  size_t symbol_size = 0;
  if (!feedback_only) {
    symbol_size = transport_connection_datagram_symbol_size(conn);
    if (symbol_size == 0)
      symbol_size = 1200;
  }

  bool multi_scheduled =
      transport_path_mask_has_multiple(&conn->scheduler_paths);
  uint64_t sched_now_ms = !feedback_only ? (uint64_t)transport_now_ms(t) : 0U;
  bool enforce_active_set = false;
  if (!feedback_only && multi_scheduled && conn->active_set_initialized) {
    for (size_t p = transport_path_mask_next(&conn->scheduler_paths, 0);
         p != SIZE_MAX;
         p = transport_path_mask_next(&conn->scheduler_paths, p + 1U)) {
      if (transport_phase5_path_is_schedulable(conn, p, sched_now_ms)) {
        enforce_active_set = true;
        break;
      }
    }
  }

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
    if (multi_scheduled && have_stats && transport_path_is_suspect(&stats))
      continue;
    /* Feedback uses round-robin selection, so congestion-derived scores do
     * not influence its ordering. Keep the same owned, available, healthy
     * candidates without calculating estimates. */
    if (feedback_only) {
      quic_paths[count++] = path;
      continue;
    }
    if (!have_stats)
      continue;
    if (enforce_active_set &&
        !transport_phase5_path_is_schedulable(conn, path, sched_now_ms))
      continue;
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
    quic_paths[count] = path;
    paths[count++] = sample;
  }
  if (count == 0)
    return 0;

  /* Reliable streams recover with QUIC retransmission. A one-packet FEC
   * plan can reserve a fictitious parity packet even for tiny loss rates.
   * Use expected transmission cost for both the first choice and fallbacks;
   * Quicly still enforces congestion, pacing, and stream eligibility. */
  size_t feedback_start = conn->feedback_path % count;
  transport_path_mask_t attempted_paths = {0};
  for (size_t attempt = 0; attempt < count; attempt++) {
    size_t index =
        feedback_only
            ? (feedback_start + attempt) % count
            : transport_stream_select_path(paths, count, &attempted_paths);
    if (index == SIZE_MAX)
      break;
    /* do not retry an empty send path */
    transport_path_mask_set(&attempted_paths, index);
    size_t send_path = quic_paths[index];
    transport_native_dgram_entry_t held[QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY];
    size_t held_count = 0;
    uint8_t saved_streak = conn->native_preempt_streak[send_path];
    if (quicly_get_num_datagram_frames_path(quic, send_path) != 0) {
      size_t send_phys = conn->scheduler_sockets[send_path];
      if (send_phys < t->socket_count &&
          t->sockets[send_phys].egress.count != 0)
        evacuate_native_fec_to_stage(t, conn, send_path, NULL);
      if (quicly_get_num_datagram_frames_path(quic, send_path) != 0) {
        refresh_native_datagrams_path(t, conn, send_path, NULL, true);
        saved_streak = conn->native_preempt_streak[send_path];
        bool isolate_finite = native_path_has_finite_fec(conn, send_path);
        if (isolate_finite &&
            quicly_get_num_datagram_frames_path(quic, send_path) > 1U)
          held_count = detach_native_datagrams_from(conn, send_path, 1U, held);
        if (isolate_finite)
          conn->suppress_stream_in_dgram_pkt = true;
      }
    }
    size_t packets_sent = 0;
    quicly_error_t ret =
        quicly_send_on_path(quic, send_context, send_path, &packets_sent);
    conn->suppress_stream_in_dgram_pkt = false;
    if (conn->native_dgram_mirror)
      sync_native_mirror_external_ex(t, conn, send_path, NULL, true);
    if (held_count > 0) {
      reattach_native_datagrams(conn, send_path, held, held_count);
      if (quicly_get_num_datagram_frames_path(quic, send_path) != 0)
        conn->native_preempt_streak[send_path] = saved_streak;
    }
    if (ret != 0)
      return ret;
    if (packets_sent != 0) {
      if (feedback_only)
        conn->feedback_path = (index + 1U) % count;
      break;
    }
  }
  return 0;
}

static int qlinq_crypto_engine_setup_cipher(
    quicly_crypto_engine_t *engine, quicly_conn_t *qconn, size_t epoch,
    int is_enc, ptls_cipher_context_t **hp_ctx, ptls_aead_context_t **aead_ctx,
    ptls_aead_algorithm_t *aead, ptls_hash_algorithm_t *hash,
    const void *secret) {
  if (qconn && epoch == 3U && is_enc) {
    void **data = quicly_get_data(qconn);
    transport_conn_t *conn = data ? *(transport_conn_t **)data : NULL;
    if (conn)
      conn->cipher_gen++;
  }
  return quicly_default_crypto_engine.setup_cipher(
      engine, qconn, epoch, is_enc, hp_ctx, aead_ctx, aead, hash, secret);
}

static void qlinq_crypto_engine_encrypt_packet(
    quicly_crypto_engine_t *engine, quicly_conn_t *qconn,
    ptls_cipher_context_t *hp_ctx, ptls_aead_context_t *aead_ctx,
    ptls_iovec_t datagram, size_t first_byte_at, size_t payload_from,
    uint64_t packet_number, int coalesced) {
  if (qconn && datagram.len > payload_from && first_byte_at < datagram.len &&
      (datagram.base[first_byte_at] & 0x80U) == 0) {
    void **data = quicly_get_data(qconn);
    transport_conn_t *conn = data ? *(transport_conn_t **)data : NULL;
    if (conn && conn->transport) {
      transport_t *t = conn->transport;
      if (first_byte_at == 0 && !coalesced && t->capture_1rtt_conn == conn &&
          datagram.len <= sizeof(t->captured_1rtt_raw)) {
        memcpy(t->captured_1rtt_raw, datagram.base, datagram.len);
        t->captured_1rtt_len = (uint16_t)datagram.len;
        t->captured_1rtt_payload_from = (uint16_t)payload_from;
        t->captured_1rtt_pn = packet_number;
        t->captured_1rtt_hp = hp_ctx;
        t->captured_1rtt_aead = aead_ctx;
        t->captured_1rtt_cipher_gen = conn->cipher_gen;
        t->captured_1rtt_valid = true;
      }
      if (t->capture_batch_conn == conn && t->captured_batch &&
          datagram.len > payload_from + 16U &&
          datagram.len <= sizeof(t->captured_batch->pkts[0].raw) &&
          t->captured_batch->count < 64U) {
        size_t idx = t->captured_batch->count++;
        t->captured_batch->pkts[idx].base = datagram.base;
        t->captured_batch->pkts[idx].len = (uint16_t)datagram.len;
        t->captured_batch->pkts[idx].payload_from = (uint16_t)payload_from;
        memcpy(t->captured_batch->pkts[idx].raw, datagram.base, datagram.len);
      }
    }
  }
  quicly_default_crypto_engine.encrypt_packet(
      engine, qconn, hp_ctx, aead_ctx, datagram, first_byte_at, payload_from,
      packet_number, coalesced);
}

static quicly_crypto_engine_t qlinq_crypto_engine = {
    qlinq_crypto_engine_setup_cipher, qlinq_crypto_engine_encrypt_packet};

static int qlinq_stream_scheduler_can_send(quicly_stream_scheduler_t *sched,
                                           quicly_conn_t *quic,
                                           int conn_is_saturated) {
  (void)sched;
  return quicly_default_stream_scheduler.can_send(
      &quicly_default_stream_scheduler, quic, conn_is_saturated);
}

static quicly_error_t
qlinq_stream_scheduler_do_send(quicly_stream_scheduler_t *sched,
                               quicly_conn_t *quic,
                               quicly_send_context_t *send_context) {
  (void)sched;
  void **data = quicly_get_data(quic);
  transport_conn_t *conn = data ? *(transport_conn_t **)data : NULL;
  if (conn && conn->suppress_stream_in_dgram_pkt)
    return 0;
  return quicly_default_stream_scheduler.do_send(
      &quicly_default_stream_scheduler, quic, send_context);
}

static void
qlinq_stream_scheduler_update_state(quicly_stream_scheduler_t *sched,
                                    quicly_stream_t *stream) {
  (void)sched;
  quicly_default_stream_scheduler.update_state(&quicly_default_stream_scheduler,
                                               stream);
}

static quicly_stream_scheduler_t qlinq_stream_scheduler = {
    .can_send = qlinq_stream_scheduler_can_send,
    .do_send = qlinq_stream_scheduler_do_send,
    .update_state = qlinq_stream_scheduler_update_state};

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
  *socket = (transport_local_path_t){.egress_id = -1, .remote_index = SIZE_MAX};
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
      t->host_callback_active = true;
      ssize_t n = t->drive_host.send(t->drive_host.context, &path, source,
                                     destination, destination_len, ifindex, ecn,
                                     gso, datagrams, count);
      t->host_callback_active = false;
      return n;
    }
  return -1;
}

static uint64_t egress_clock_now_ns(void *ctx) {
  return transport_now_ns((const transport_t *)ctx);
}

static void egress_restamp_fec_packet(void *ctx,
                                      transport_egress_packet_t *packet,
                                      uint64_t now_ns) {
  transport_t *t = (transport_t *)ctx;
  if (!t || !packet || !packet->raw_1rtt || !packet->data ||
      now_ns <= packet->last_stamped_ns ||
      (size_t)packet->fec_offset + (size_t)packet->fec_len > packet->size)
    return;
  transport_conn_t *conn = NULL;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *cand = transport_connection_at(t, i);
    if (cand && cand->id == packet->conn_id) {
      conn = cand;
      break;
    }
  }
  quicly_path_stats_t pstats;
  if (!conn || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
      conn->cipher_gen != packet->cipher_gen ||
      !quicly_is_path_available(conn->quic, packet->quic_path) ||
      quicly_get_path_stats(conn->quic, packet->quic_path, &pstats) != 0 ||
      pstats.abandoned)
    return;
  if (packet->size > sizeof(t->captured_1rtt_raw))
    return;
  uint8_t plain[sizeof(t->captured_1rtt_raw)];
  memcpy(plain, packet->raw_1rtt, packet->size);
  if (qlinq_wire_stamp_fec_deadline(
          plain + packet->fec_offset, packet->fec_len,
          packet->deadline.origin_time_ns, packet->deadline.expires_at_ns,
          packet->deadline.explicit_unlimited, now_ns) != QLINQ_WIRE_OK)
    return;
  memcpy(packet->raw_1rtt, plain, packet->size);
  memcpy(packet->data, plain, packet->size);
  quicly_default_crypto_engine.encrypt_packet(
      &quicly_default_crypto_engine, conn->quic,
      (ptls_cipher_context_t *)packet->hp_ctx,
      (ptls_aead_context_t *)packet->aead_ctx,
      ptls_iovec_init(packet->data, packet->size), 0, packet->payload_from,
      packet->packet_number, 0);
  packet->last_stamped_ns = now_ns;
}

static void egress_emit_fec_packet(void *ctx, uint32_t conn_id,
                                   const uint8_t *fec_plain, size_t fec_len,
                                   size_t wire_bytes) {
  transport_t *t = (transport_t *)ctx;
  if (!t || !t->fec_wire_emit_cb || !fec_plain ||
      fec_len < QLINQ_WIRE_FEC_HEADER_SIZE)
    return;
  qlinq_wire_fec_header_t hdr;
  if (qlinq_wire_decode_fec_header(fec_plain, fec_len, &hdr) != QLINQ_WIRE_OK)
    return;
  t->fec_wire_emit_cb(t->fec_wire_emit_user_data, conn_id, &hdr, fec_plain,
                      fec_len, wire_bytes, transport_now_ns(t));
}

static bool append_fec_trace_item(transport_egress_fec_trace_t *tr,
                                  uint32_t conn_id, const uint8_t *plain,
                                  uint16_t flen, uint16_t wb) {
  if (!tr || !plain || flen == 0)
    return false;
  uint32_t need = tr->size + 4U + (uint32_t)flen;
  uint8_t *nb = realloc(tr->data, need);
  if (!nb)
    return false;
  memcpy(nb + tr->size, &flen, 2U);
  memcpy(nb + tr->size + 2U, &wb, 2U);
  memcpy(nb + tr->size + 4U, plain, flen);
  tr->data = nb;
  tr->size = need;
  tr->conn_id = conn_id;
  tr->count++;
  return true;
}

static void build_batch_fec_traces(const transport_t *t,
                                   const transport_conn_t *conn,
                                   const struct iovec *dgrams,
                                   size_t num_dgrams,
                                   transport_egress_fec_trace_t traces[64]) {
  if (!t || !conn || !dgrams || num_dgrams == 0 || num_dgrams > 64U ||
      conn->batch_dgram_count == 0)
    return;
  bool matched[64] = {0};
  const transport_captured_batch_t *cb = t->captured_batch;
  if (cb) {
    size_t c_hint = 0;
    for (size_t b = 0; b < num_dgrams; b++) {
      size_t c_found = SIZE_MAX;
      for (size_t step = 0; step < cb->count; step++) {
        size_t c = (c_hint + step) % cb->count;
        if (cb->pkts[c].base == dgrams[b].iov_base &&
            cb->pkts[c].len == dgrams[b].iov_len) {
          c_found = c;
          c_hint = (c + 1U) % (cb->count ? cb->count : 1U);
          break;
        }
      }
      if (c_found == SIZE_MAX)
        continue;
      const uint8_t *raw = cb->pkts[c_found].raw;
      size_t pfrom = cb->pkts[c_found].payload_from;
      size_t rlen = cb->pkts[c_found].len;
      if (rlen <= pfrom + 16U)
        continue;
      size_t tag_floor = rlen - 16U;
      size_t pkt_items[64];
      size_t pkt_item_count = 0;
      size_t pos = pfrom;
      while (pos < tag_floor && pkt_item_count < 64U) {
        size_t hit_d = SIZE_MAX;
        for (size_t d = 0; d < conn->batch_dgram_count; d++) {
          if (matched[d] || !conn->batch_dgram_plain[d])
            continue;
          size_t flen = conn->batch_dgram_plain_lens[d];
          if (flen > 0 && flen <= tag_floor - pos &&
              memcmp(raw + pos, conn->batch_dgram_plain[d], flen) == 0) {
            hit_d = d;
            break;
          }
        }
        if (hit_d != SIZE_MAX) {
          matched[hit_d] = true;
          pkt_items[pkt_item_count++] = hit_d;
          pos += conn->batch_dgram_plain_lens[hit_d];
        } else {
          pos++;
        }
      }
      if (pkt_item_count > 0) {
        size_t outer_tot = pfrom + 16U;
        for (size_t j = 0; j < pkt_item_count; j++) {
          size_t d = pkt_items[j];
          uint16_t flen = conn->batch_dgram_plain_lens[d];
          size_t dg_hdr = 1U + (flen < 64U ? 1U : 2U);
          size_t outer_j = (outer_tot + j) / pkt_item_count;
          size_t wb = outer_j + dg_hdr + flen;
          if (wb > dgrams[b].iov_len)
            wb = dgrams[b].iov_len;
          if (wb > UINT16_MAX)
            wb = UINT16_MAX;
          (void)append_fec_trace_item(&traces[b], conn->id,
                                      conn->batch_dgram_plain[d], flen,
                                      (uint16_t)wb);
        }
      }
    }
  } else {
    for (size_t d = 0; d < conn->batch_dgram_count; d++) {
      if (matched[d] || !conn->batch_dgram_plain[d])
        continue;
      size_t b = d < num_dgrams ? d : (num_dgrams - 1U);
      uint16_t flen = conn->batch_dgram_plain_lens[d];
      size_t dg_hdr = 1U + (flen < 64U ? 1U : 2U);
      size_t wb = 11U + 16U + dg_hdr + flen;
      if (wb > dgrams[b].iov_len)
        wb = dgrams[b].iov_len;
      if (wb > UINT16_MAX)
        wb = UINT16_MAX;
      (void)append_fec_trace_item(
          &traces[b], conn->id, conn->batch_dgram_plain[d], flen, (uint16_t)wb);
    }
  }
}

/* install logical path after host open and egress allocation succeed */
const char *transport_engine_open_path(transport_t *t,
                                       transport_local_path_t *socket) {
  const char *error = "host path creation failed";
  socket->owner = t;
  if (t->next_drive_id >= INT_MAX)
    return "path identity space exhausted";
  transport_drive_path_t path = {.id = ++t->next_drive_id,
                                 .local = socket->local_addr,
                                 .local_len = socket->local_addr_len,
                                 .interface_index = socket->interface_index};
  copy_interface_name(path.interface_name, socket->interface_name);
  t->host_callback_active = true;
  uint64_t identity = path.id;
  sa_family_t family = path.local.ss_family;
  bool opened = t->drive_host.open(t->drive_host.context, &path);
  t->host_callback_active = false;
  if (!opened)
    return error;
  if (path.id != identity || path.local.ss_family != family ||
      path.local_len != (family == AF_INET ? sizeof(struct sockaddr_in)
                                           : sizeof(struct sockaddr_in6)) ||
      !memchr(path.interface_name, 0, sizeof(path.interface_name))) {
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
    return "invalid host path metadata";
  }
  socket->drive_id = identity;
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
  socket->egress.now_ns_fn = egress_clock_now_ns;
  socket->egress.now_ns_context = t;
  socket->egress.restamp_fn = egress_restamp_fec_packet;
  socket->egress.fec_emit_fn = egress_emit_fec_packet;
  socket->egress.expired_counter = &t->stats.ep.publish_expired_before_wire;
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
    t->sockets[i].remote_index = SIZE_MAX;
  }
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
  t->quic_ctx.stream_scheduler = &qlinq_stream_scheduler;
  t->quic_ctx.path_scheduler = &qlinq_path_scheduler;
  t->quic_ctx.crypto_engine = &qlinq_crypto_engine;
  t->path_probe_interval_ms = ep->path_probe_interval_ms;
  t->max_active_paths = ep->max_active_paths;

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

  return t;

Fail:
  transport_destroy(t);
  return NULL;
}

static void destroy_connection(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  transport_discard_all_staged_datagrams(conn);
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

  if (t->pending_group.data) {
    free(t->pending_group.data);
  }
  free(t->pending_group.raw_data);
  free(t->delivery_buffer);
  free(t->captured_batch);

  if (t->verifier_initialized) {
    ptls_openssl_dispose_verify_certificate(&t->verifier);
  }

  dispose_tls_identity(&t->tls_ctx, &t->sign_cert);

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
    t->sockets[--t->socket_count] =
        (transport_local_path_t){.egress_id = -1, .remote_index = SIZE_MAX};
    t->interface_generation++;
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

  if (t->is_server) {
    memmove(t->conns + index, t->conns + index + 1,
            sizeof(t->conns[0]) * (t->conn_count - index - 1));
    t->conns[--t->conn_count] = NULL;
  } else {
    t->client_conn = NULL;
    schedule_client_reconnect(t, transport_now_ms(t));
  }
}

static void observe_quic_cc_state(transport_t *t, transport_conn_t *conn) {
  quicly_stats_t qs;
  if (!conn || !conn->quic || !conn->quic_ready ||
      quicly_get_stats(conn->quic, &qs) != 0)
    return;
  bool cc_lim = false;
  if (qs.cc.type == &quicly_cc_type_bbr) {
    cc_lim = qs.cc.state.bbr.rst.app_limited == 0 && qs.cc.cwnd != 0;
  } else if (qs.cc.type == &quicly_cc_type_cubic) {
    cc_lim = qs.cc.state.pico.cubic.cc_limited != 0;
  } else {
    quicly_path_stats_t ps;
    if (quicly_get_path_stats(conn->quic, 0, &ps) == 0 && ps.cwnd != 0)
      cc_lim = ps.bytes_in_flight >= ps.cwnd;
  }
  if (!conn->cc_state_initialized) {
    conn->cc_state_initialized = true;
    conn->was_cc_limited = cc_lim;
    if (cc_lim)
      t->stats.ep.quic_cc_limited_entries++;
    else
      t->stats.ep.quic_app_limited_entries++;
  } else if (cc_lim != conn->was_cc_limited) {
    conn->was_cc_limited = cc_lim;
    if (cc_lim)
      t->stats.ep.quic_cc_limited_entries++;
    else
      t->stats.ep.quic_app_limited_entries++;
  }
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
      struct sockaddr *fc_dest = (struct sockaddr *)&effective_dest;
      if (!t->is_server &&
          transport_address_is_wildcard(
              (const struct sockaddr *)&t->sockets[fd_idx].local_addr) &&
          transport_path_find_by_addresses(
              flexicast_source->quic,
              (const struct sockaddr *)&t->sockets[fd_idx].local_addr,
              psa) != SIZE_MAX)
        fc_dest = (struct sockaddr *)&t->sockets[fd_idx].local_addr;
      flexicast_source->active_rx_valid = true;
      flexicast_source->active_rx_quic_path = transport_path_find_by_addresses(
          flexicast_source->quic, fc_dest, psa);
      flexicast_source->active_rx_local = fc_dest;
      flexicast_source->active_rx_remote = psa;
      transport_protocol_receive_datagram(flexicast_source, flexicast_payload,
                                          false);
      flexicast_source->active_rx_valid = false;
      flexicast_source->active_rx_quic_path = SIZE_MAX;
      flexicast_source->active_rx_local = NULL;
      flexicast_source->active_rx_remote = NULL;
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
      struct sockaddr *receive_dest = (struct sockaddr *)&effective_dest;
      if (!t->is_server &&
          transport_address_is_wildcard(
              (const struct sockaddr *)&t->sockets[fd_idx].local_addr) &&
          transport_path_find_by_addresses(
              target->quic,
              (const struct sockaddr *)&t->sockets[fd_idx].local_addr,
              psa) != SIZE_MAX)
        receive_dest = (struct sockaddr *)&t->sockets[fd_idx].local_addr;
      target->active_rx_valid = true;
      target->active_rx_quic_path =
          transport_path_find_by_addresses(target->quic, receive_dest, psa);
      target->active_rx_local = receive_dest;
      target->active_rx_remote = psa;
      quicly_error_t ret =
          quicly_receive(target->quic, receive_dest, psa, &decoded);
      target->active_rx_valid = false;
      target->active_rx_quic_path = SIZE_MAX;
      target->active_rx_local = NULL;
      target->active_rx_remote = NULL;
      transport_tls_observe(target);
      if (ret != 0 && ret != QUICLY_ERROR_PACKET_IGNORED &&
          (ret != QUICLY_ERROR_STATE_EXHAUSTION ||
           quicly_close(target->quic, ret, "receive failure") != 0)) {
        discard_connection(target, ret, "receive failure");
        break;
      }
      observe_quic_cc_state(t, target);
    }
  }
}

static uint64_t latest_path_rtt_us(const quicly_path_stats_t *stats) {
  if (!stats || !isfinite(stats->rtt.latest) || stats->rtt.latest <= 0.0f)
    return 0U;
  return (uint64_t)((double)stats->rtt.latest * 1000.0 + 0.5);
}

bool transport_phase5_path_is_sbd_cooled(const transport_conn_t *conn,
                                         size_t quic_path, uint64_t now_ms) {
  if (!conn || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  const transport_phase5_path_t *p5 = &conn->phase5_paths[quic_path];
  return p5->initialized && p5->sbd_cooldown_until_ms > now_ms;
}

bool transport_phase5_path_is_schedulable(const transport_conn_t *conn,
                                          size_t quic_path, uint64_t now_ms) {
  if (!conn || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  if (transport_phase5_path_is_sbd_cooled(conn, quic_path, now_ms))
    return false;
  if (!conn->active_set_initialized)
    return true;
  return transport_path_mask_test(&conn->active_path_mask, quic_path);
}

static const transport_conn_path_t *
phase5_query_slot_const(const transport_conn_t *conn, size_t physical,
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
  if (phys_owner == SIZE_MAX) {
    if (current == native ||
        (current == SIZE_MAX &&
         transport_conn_slot_owner(&conn->native_paths[native]) != native))
      return primary;
    return &conn->native_paths[native];
  }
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

static fp_t phase5_query_intrinsic_cost(const transport_t *t,
                                        const transport_conn_t *conn, size_t p,
                                        const quicly_path_stats_t *st,
                                        const transport_conn_path_t *slot_p) {
  if (slot_p && slot_p->state_overridden && slot_p->state.initialized)
    return transport_path_intrinsic_cost(&slot_p->state);
  const transport_phase5_path_t *p5 = &conn->phase5_paths[p];
  bool same_inc = p5->initialized && p5->path_id == st->path_id &&
                  transport_endpoint_equal(&p5->local.sa, &st->local.sa) &&
                  transport_endpoint_equal(&p5->remote.sa, &st->remote.sa);
  uint64_t probe_rtt_us = same_inc ? p5->probe_rtt_us : 0U;
  uint64_t probe_at_ns = same_inc ? p5->probe_rtt_at_ns : 0U;
  uint64_t prev_acked = same_inc ? p5->prev_acked : st->acked;
  uint64_t now_ns = transport_now_ns(t);
  uint64_t lat_us = latest_path_rtt_us(st);
  if (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p &&
      slot_p->true_rtt_us > 0 && now_ns >= slot_p->true_rtt_at_ns &&
      now_ns - slot_p->true_rtt_at_ns <= QLINQ_TRUE_RTT_MAX_AGE_NS) {
    probe_rtt_us = slot_p->true_rtt_us;
  } else if (lat_us > 0 && (probe_rtt_us == 0 || st->acked > prev_acked)) {
    uint64_t min_us = transport_path_min_rtt_us(st);
    fp_t cur_owd =
        (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p)
            ? slot_p->latest_owd_fp
            : 0;
    if (min_us > 0 && lat_us >= min_us + UINT64_C(24500) &&
        lat_us <= min_us + UINT64_C(25500) && cur_owd <= FP_FROM_FLOAT(0.002f))
      lat_us = min_us;
    probe_rtt_us = transport_update_true_rtt_ewma(probe_rtt_us, probe_at_ns,
                                                  lat_us, now_ns);
  }
  quicly_path_stats_t eff_st = *st;
  if (probe_rtt_us > 0)
    eff_st.rtt.smoothed = (float)((double)probe_rtt_us / 1000.0);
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

bool transport_phase5_path_is_schedulable_query(const transport_t *t,
                                                const transport_conn_t *conn,
                                                size_t quic_path,
                                                uint64_t now_ms) {
  if (!t || !conn || !conn->quic || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  size_t phys_owner[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++) {
    local_addrs[i] = t->sockets[i].local_addr;
    phys_owner[i] = SIZE_MAX;
  }
  quicly_path_stats_t p_stats[TRANSPORT_MAX_SEND_PATHS];
  size_t p_phys[TRANSPORT_MAX_SEND_PATHS];
  bool p_healthy[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t healthy_count = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_phys[p] = SIZE_MAX;
    if (quicly_get_path_stats(conn->quic, p, &p_stats[p]) != 0 ||
        p_stats[p].abandoned || !quicly_is_path_available(conn->quic, p) ||
        transport_path_is_suspect(&p_stats[p]))
      continue;
    size_t phys = transport_path_socket_for_source(local_addrs, t->socket_count,
                                                   &p_stats[p].local.sa);
    if (phys >= t->socket_count)
      continue;
    p_phys[p] = phys;
    if (phys_owner[phys] == SIZE_MAX)
      phys_owner[phys] = p;
    p_healthy[p] = true;
    healthy_count++;
  }
  if (!p_healthy[quic_path])
    return false;
  bool p_cooled[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t non_cooled = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p])
      continue;
    const transport_phase5_path_t *p5 = &conn->phase5_paths[p];
    bool same_inc =
        p5->initialized && p5->path_id == p_stats[p].path_id &&
        transport_endpoint_equal(&p5->local.sa, &p_stats[p].local.sa) &&
        transport_endpoint_equal(&p5->remote.sa, &p_stats[p].remote.sa);
    if (!t->sbd_disabled && same_inc && p5->sbd_cooldown_until_ms > now_ms &&
        p5->sbd_leader < TRANSPORT_MAX_SEND_PATHS &&
        p_healthy[p5->sbd_leader]) {
      p_cooled[p] = true;
    } else {
      non_cooled++;
    }
  }
  if (non_cooled == 0 && healthy_count > 0)
    memset(p_cooled, 0, sizeof(p_cooled));
  if (p_cooled[quic_path])
    return false;
  size_t max_k = t->max_active_paths != 0 ? (size_t)t->max_active_paths
                                          : (size_t)QLINQ_MAX_PATHS;
  if (max_k == 0)
    max_k = 1U;
  if (!conn->active_set_initialized && non_cooled <= max_k)
    return true;
  size_t healthy_active = 0;
  if (conn->active_set_initialized) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!p_healthy[p] || p_cooled[p] ||
          !transport_path_mask_test(&conn->active_path_mask, p))
        continue;
      if (healthy_active < max_k) {
        if (p == quic_path)
          return true;
        healthy_active++;
      } else if (p == quic_path) {
        return false;
      }
    }
    if (healthy_active >= max_k)
      return false;
  }
  size_t need = max_k - healthy_active;
  const transport_conn_path_t *my_slot = phase5_query_slot_const(
      conn, p_phys[quic_path], quic_path, phys_owner[p_phys[quic_path]]);
  fp_t my_cost = phase5_query_intrinsic_cost(t, conn, quic_path,
                                             &p_stats[quic_path], my_slot);
  size_t better = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (p == quic_path || !p_healthy[p] || p_cooled[p] ||
        (conn->active_set_initialized &&
         transport_path_mask_test(&conn->active_path_mask, p)))
      continue;
    const transport_conn_path_t *slot_p =
        phase5_query_slot_const(conn, p_phys[p], p, phys_owner[p_phys[p]]);
    fp_t cost_p = phase5_query_intrinsic_cost(t, conn, p, &p_stats[p], slot_p);
    if (cost_p < my_cost || (cost_p == my_cost && p < quic_path))
      better++;
  }
  return better < need;
}

void transport_phase5_refresh_paths(transport_t *t, transport_conn_t *conn,
                                    uint64_t now_ms, bool periodic_sample) {
  if (!t || !conn || !conn->quic)
    return;
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;

  quicly_path_stats_t p_stats[TRANSPORT_MAX_SEND_PATHS];
  size_t p_phys[TRANSPORT_MAX_SEND_PATHS];
  transport_conn_path_t *p_slot[TRANSPORT_MAX_SEND_PATHS];
  fp_t p_cost[TRANSPORT_MAX_SEND_PATHS];
  bool p_healthy[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t healthy_count = 0;

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_phys[p] = SIZE_MAX;
    p_slot[p] = NULL;
    p_cost[p] = FP_MAX;
    if (quicly_get_path_stats(conn->quic, p, &p_stats[p]) != 0 ||
        p_stats[p].abandoned) {
      conn->phase5_paths[p].initialized = false;
      continue;
    }
    size_t phys = transport_path_socket_for_source(local_addrs, t->socket_count,
                                                   &p_stats[p].local.sa);
    if (phys == SIZE_MAX || !quicly_is_path_available(conn->quic, p) ||
        transport_path_is_suspect(&p_stats[p]))
      continue;

    transport_conn_path_t *slot_p =
        transport_conn_slot_for_native(conn, phys, p);
    transport_phase5_path_t *p5 = &conn->phase5_paths[p];
    if (!p5->initialized || p5->path_id != p_stats[p].path_id ||
        !transport_endpoint_equal(&p5->local.sa, &p_stats[p].local.sa) ||
        !transport_endpoint_equal(&p5->remote.sa, &p_stats[p].remote.sa)) {
      uint64_t init_owd_seq =
          (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p)
              ? slot_p->owd_sample_seq
              : 0U;
      *p5 = (transport_phase5_path_t){.local = p_stats[p].local,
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
        conn->sbd_pair_score[p][k] = 0;
        conn->sbd_pair_score[k][p] = 0;
        conn->sbd_pair_last_ms[p][k] = 0;
        conn->sbd_pair_last_ms[k][p] = 0;
        conn->sbd_pair_consumed_ms[p][k] = 0;
        conn->sbd_pair_consumed_ms[k][p] = 0;
      }
    }

    p_healthy[p] = true;
    p_phys[p] = phys;
    p_slot[p] = slot_p;
    healthy_count++;

    uint64_t now_ns = transport_now_ns(t);
    uint64_t lat_us = latest_path_rtt_us(&p_stats[p]);
    if (p_slot[p] && p_slot[p]->owd_initialized &&
        p_slot[p]->telemetry_path == p && p_slot[p]->true_rtt_us > 0 &&
        now_ns >= p_slot[p]->true_rtt_at_ns &&
        now_ns - p_slot[p]->true_rtt_at_ns <= QLINQ_TRUE_RTT_MAX_AGE_NS) {
      p5->probe_rtt_us = p_slot[p]->true_rtt_us;
      p5->probe_rtt_at_ns = p_slot[p]->true_rtt_at_ns;
      p5->prev_acked = p_stats[p].acked;
    } else if (lat_us > 0 &&
               (p5->probe_rtt_us == 0 || p_stats[p].acked > p5->prev_acked)) {
      uint64_t min_us = transport_path_min_rtt_us(&p_stats[p]);
      fp_t cur_owd = (p_slot[p] && p_slot[p]->owd_initialized &&
                      p_slot[p]->telemetry_path == p)
                         ? p_slot[p]->latest_owd_fp
                         : 0;
      /* strip quicly's strict->= max_ack_delay (25ms) residual at wire_rtt==min
       */
      if (min_us > 0 && lat_us >= min_us + UINT64_C(24500) &&
          lat_us <= min_us + UINT64_C(25500) &&
          cur_owd <= FP_FROM_FLOAT(0.002f))
        lat_us = min_us;
      p5->probe_rtt_us = transport_update_true_rtt_ewma(
          p5->probe_rtt_us, p5->probe_rtt_at_ns, lat_us, now_ns);
      p5->probe_rtt_at_ns = now_ns;
      p5->prev_acked = p_stats[p].acked;
    }

    if (p_slot[p] && p_slot[p]->state_overridden &&
        p_slot[p]->state.initialized) {
      p_cost[p] = transport_path_intrinsic_cost(&p_slot[p]->state);
    } else {
      quicly_path_stats_t eff_st = p_stats[p];
      if (p5->probe_rtt_us > 0) {
        eff_st.rtt.smoothed = (float)((double)p5->probe_rtt_us / 1000.0);
      }
      /* compare active and standby paths with the same single-trip RTT/2 + loss
       * metric so transient self-bursts do not double-count relative_owd */
      path_t est = transport_path_estimate(&eff_st, 0U, 0U, 1200U, 0);
      if (p_slot[p] && p_slot[p]->measurement.initialized &&
          p_slot[p]->measurement.quic_path == p &&
          p_slot[p]->measurement.loss_sampled)
        est.p = transport_path_recent_loss(&p_slot[p]->measurement);
      path_state_t tmp = {0};
      transport_path_update_state(&tmp, &est, false);
      if (!transport_path_mask_test(&conn->standby_path_mask, p) && p_slot[p] &&
          p_slot[p]->state.initialized &&
          p_slot[p]->measurement.quic_path == p) {
        tmp.p_ewma = p_slot[p]->state.p_ewma;
      }
      p_cost[p] = transport_path_intrinsic_cost(&tmp);
    }
  }

  /* immediately release SBD cooldowns whose leader became unhealthy */
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    transport_phase5_path_t *p5 = &conn->phase5_paths[p];
    if (!p5->initialized || p5->sbd_cooldown_until_ms <= now_ms)
      continue;
    if (p5->sbd_leader >= TRANSPORT_MAX_SEND_PATHS ||
        !p_healthy[p5->sbd_leader]) {
      p5->sbd_cooldown_until_ms = 0;
    }
  }

  if (t->sbd_disabled) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->phase5_paths[p].sbd_cooldown_until_ms = 0;
  }

  if (!t->sbd_disabled && periodic_sample && healthy_count >= 2U) {
    bool non_hot_flat[TRANSPORT_MAX_SEND_PATHS] = {0};
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!p_healthy[p] || !p_slot[p] || p_slot[p]->state_overridden)
        continue;
      transport_phase5_path_t *p5 = &conn->phase5_paths[p];
      uint64_t sent_delta = p_stats[p].sent >= p5->prev_sent
                                ? p_stats[p].sent - p5->prev_sent
                                : 0U;
      uint64_t acked_delta = p_stats[p].acked > p5->sbd_prev_acked
                                 ? p_stats[p].acked - p5->sbd_prev_acked
                                 : 0U;
      uint64_t lost_delta = p_stats[p].lost > p5->prev_lost
                                ? p_stats[p].lost - p5->prev_lost
                                : 0U;
      bool cwnd_drop =
          p5->prev_cwnd > 0 && p_stats[p].cwnd > 0 &&
          (uint64_t)p_stats[p].cwnd * 8U < (uint64_t)p5->prev_cwnd * 7U &&
          (lost_delta > 0 || p_stats[p].bytes_in_flight > 0);
      p5->prev_sent = p_stats[p].sent;
      p5->sbd_prev_acked = p_stats[p].acked;
      p5->prev_lost = p_stats[p].lost;
      p5->prev_cwnd = p_stats[p].cwnd;
      if (sent_delta > 0 || p_stats[p].bytes_in_flight > 0)
        p5->last_active_tx_ms = now_ms;

      bool fresh_owd = false;
      uint64_t rel_owd_us = 0U;
      if (p_slot[p]->owd_initialized && p_slot[p]->telemetry_path == p) {
        if (p_slot[p]->owd_sample_seq != p5->sbd_prev_owd_seq) {
          fresh_owd = true;
          p5->sbd_prev_owd_seq = p_slot[p]->owd_sample_seq;
          if (p_slot[p]->latest_owd_fp > 0) {
            rel_owd_us = (uint64_t)(((fp_wide_t)p_slot[p]->latest_owd_fp *
                                     UINT64_C(1000000)) /
                                    FP_ONE);
          }
        }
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
        p5->last_owd_spike_ms = now_ms;
      if (lost_delta > 0 || cwnd_drop)
        p5->last_cong_drop_ms = now_ms;
      if (sent_delta >= 2U && (fresh_owd || acked_delta >= 2U) &&
          fwd_queue_us < UINT64_C(2500) && lost_delta == 0 && !cwnd_drop)
        non_hot_flat[p] = true;
    }

    for (size_t a = 0; a < TRANSPORT_MAX_SEND_PATHS; a++) {
      if (!p_healthy[a] || !p_slot[a] || p_slot[a]->state_overridden ||
          conn->phase5_paths[a].sbd_cooldown_until_ms > now_ms ||
          (conn->active_set_initialized &&
           !transport_path_mask_test(&conn->active_path_mask, a)))
        continue;
      for (size_t b = a + 1U; b < TRANSPORT_MAX_SEND_PATHS; b++) {
        if (!p_healthy[b] || !p_slot[b] || p_slot[b]->state_overridden ||
            conn->phase5_paths[b].sbd_cooldown_until_ms > now_ms ||
            (conn->active_set_initialized &&
             !transport_path_mask_test(&conn->active_path_mask, b)))
          continue;
        transport_phase5_path_t *pa = &conn->phase5_paths[a];
        transport_phase5_path_t *pb = &conn->phase5_paths[b];
        uint64_t srtt_a_ms =
            transport_path_smoothed_rtt_us(&p_stats[a]) / 1000U;
        uint64_t srtt_b_ms =
            transport_path_smoothed_rtt_us(&p_stats[b]) / 1000U;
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

        if (a_hot && b_hot && ep_a > conn->sbd_pair_consumed_ms[a][b] &&
            ep_b > conn->sbd_pair_consumed_ms[b][a]) {
          bool any_owd = (pa->last_owd_spike_ms > 0 &&
                          now_ms - pa->last_owd_spike_ms <= corr_win_ms) ||
                         (pb->last_owd_spike_ms > 0 &&
                          now_ms - pb->last_owd_spike_ms <= corr_win_ms);
          bool any_drop = (pa->last_cong_drop_ms > 0 &&
                           now_ms - pa->last_cong_drop_ms <= corr_win_ms) ||
                          (pb->last_cong_drop_ms > 0 &&
                           now_ms - pb->last_cong_drop_ms <= corr_win_ms);
          bool both_drop = (pa->last_cong_drop_ms > 0 &&
                            now_ms - pa->last_cong_drop_ms <= corr_win_ms) &&
                           (pb->last_cong_drop_ms > 0 &&
                            now_ms - pb->last_cong_drop_ms <= corr_win_ms);
          if (any_owd || both_drop) {
            bool topo = transport_paths_share_topology_hint(
                &p_stats[a].local.sa, t->sockets[p_phys[a]].interface_index,
                t->sockets[p_phys[a]].interface_name, &p_stats[a].remote.sa,
                &p_stats[b].local.sa, t->sockets[p_phys[b]].interface_index,
                t->sockets[p_phys[b]].interface_name, &p_stats[b].remote.sa);
            uint8_t gain = topo ? 2U : 1U;
            if (any_owd && any_drop)
              gain++;
            uint8_t next_s = conn->sbd_pair_score[a][b] + gain;
            if (next_s > 12U)
              next_s = 12U;
            conn->sbd_pair_score[a][b] = conn->sbd_pair_score[b][a] = next_s;
            conn->sbd_pair_last_ms[a][b] = conn->sbd_pair_last_ms[b][a] =
                now_ms;
            conn->sbd_pair_consumed_ms[a][b] = ep_a;
            conn->sbd_pair_consumed_ms[b][a] = ep_b;
          }
        } else if ((a_hot != b_hot) &&
                   ((a_hot && ep_a > conn->sbd_pair_consumed_ms[a][b] &&
                     non_hot_flat[b]) ||
                    (b_hot && ep_b > conn->sbd_pair_consumed_ms[b][a] &&
                     non_hot_flat[a])) &&
                   conn->sbd_pair_score[a][b] > 0 &&
                   now_ms >= conn->sbd_pair_last_ms[a][b] + corr_win_ms) {
          conn->sbd_pair_score[a][b]--;
          conn->sbd_pair_score[b][a] = conn->sbd_pair_score[a][b];
          conn->sbd_pair_last_ms[a][b] = conn->sbd_pair_last_ms[b][a] = now_ms;
          if (a_hot)
            conn->sbd_pair_consumed_ms[a][b] = ep_a;
          if (b_hot)
            conn->sbd_pair_consumed_ms[b][a] = ep_b;
          if (conn->sbd_pair_score[a][b] == 0) {
            pa->sbd_demote_streak = 0;
            pb->sbd_demote_streak = 0;
          }
        }

        if (conn->sbd_pair_score[a][b] >= QLINQ_SBD_SCORE_THRESHOLD) {
          bool a_wins =
              p_cost[a] < p_cost[b] ||
              (p_cost[a] == p_cost[b] && p_stats[a].cwnd >= p_stats[b].cwnd);
          size_t winner = a_wins ? a : b;
          size_t loser = a_wins ? b : a;
          transport_phase5_path_t *pl = &conn->phase5_paths[loser];
          uint32_t shift =
              pl->sbd_demote_streak < 2U ? pl->sbd_demote_streak : 2U;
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
          if (pl->sbd_demote_streak < 4U)
            pl->sbd_demote_streak++;
          pa->last_owd_spike_ms = 0;
          pa->last_cong_drop_ms = 0;
          pb->last_owd_spike_ms = 0;
          pb->last_cong_drop_ms = 0;
          conn->sbd_pair_consumed_ms[a][b] = now_ms;
          conn->sbd_pair_consumed_ms[b][a] = now_ms;
          conn->sbd_pair_score[a][b] = conn->sbd_pair_score[b][a] = 2U;
          t->stats.ep.sbd_demotions++;
          if (loser == a)
            break;
        }
      }
    }
  }

  size_t non_cooled = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (p_healthy[p] && conn->phase5_paths[p].sbd_cooldown_until_ms <= now_ms)
      non_cooled++;
  }
  if (non_cooled == 0 && healthy_count > 0) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->phase5_paths[p].sbd_cooldown_until_ms = 0;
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
      if (p_healthy[p] &&
          conn->phase5_paths[p].sbd_cooldown_until_ms <= now_ms &&
          active_count < max_k) {
        transport_path_mask_set(&next_active, p);
        active_count++;
      } else {
        lost_incumbent = true;
      }
    }
  }

  while (active_count < max_k) {
    size_t best = SIZE_MAX;
    fp_t best_c = FP_MAX;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!p_healthy[p] ||
          conn->phase5_paths[p].sbd_cooldown_until_ms > now_ms ||
          transport_path_mask_test(&next_active, p))
        continue;
      if (best == SIZE_MAX || p_cost[p] < best_c) {
        best = p;
        best_c = p_cost[p];
      }
    }
    if (best >= TRANSPORT_MAX_SEND_PATHS)
      break;
    transport_path_mask_set(&next_active, best);
    conn->phase5_paths[best].hysteresis_win_streak = 0;
    active_count++;
    if (had_active && lost_incumbent &&
        !transport_path_mask_test(&prev_active, best))
      t->stats.ep.active_path_promotions++;
  }

  if (active_count == max_k) {
    size_t worst_act = SIZE_MAX;
    fp_t worst_c = -1;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!transport_path_mask_test(&next_active, p))
        continue;
      if (worst_act == SIZE_MAX || p_cost[p] >= worst_c) {
        worst_act = p;
        worst_c = p_cost[p];
      }
    }
    size_t best_stby = SIZE_MAX;
    fp_t best_sc = FP_MAX;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!p_healthy[p] ||
          conn->phase5_paths[p].sbd_cooldown_until_ms > now_ms ||
          transport_path_mask_test(&next_active, p))
        continue;
      if (best_stby == SIZE_MAX || p_cost[p] < best_sc) {
        best_stby = p;
        best_sc = p_cost[p];
      }
    }
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (p != best_stby)
        conn->phase5_paths[p].hysteresis_win_streak = 0;
    }
    if (worst_act < TRANSPORT_MAX_SEND_PATHS &&
        best_stby < TRANSPORT_MAX_SEND_PATHS && worst_c > 0 &&
        worst_c < FP_MAX && best_sc > 0 && best_sc < FP_MAX) {
      transport_phase5_path_t *ps = &conn->phase5_paths[best_stby];
      if ((fp_wide_t)best_sc * 6 <= (fp_wide_t)worst_c * 5) {
        if (periodic_sample && ps->hysteresis_win_streak < UINT8_MAX)
          ps->hysteresis_win_streak++;
        if (ps->hysteresis_win_streak >= QLINQ_HYSTERESIS_WINDOW_STREAK) {
          transport_path_mask_clear(&next_active, worst_act);
          transport_path_mask_set(&next_active, best_stby);
          ps->hysteresis_win_streak = 0;
          conn->phase5_paths[worst_act].hysteresis_win_streak = 0;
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
      conn->phase5_paths[best_stby].hysteresis_win_streak = 0;
    }
  } else {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->phase5_paths[p].hysteresis_win_streak = 0;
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

    struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
    for (size_t i = 0; i < t->socket_count; i++)
      local_addrs[i] = t->sockets[i].local_addr;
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
          physical = transport_path_socket_for_source(
              local_addrs, t->socket_count, &stats.local.sa);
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
        if (t->socket_count > 1U || quicly_is_multipath(target->quic) != 0) {
          fp_t cap = transport_path_probe_cap(&slot->measurement, &stats,
                                              symbol_size, now);
          if (sample.b > cap)
            sample.b = cap;
        }
        transport_path_update_state(&slot->state, &sample, true);
      }
      for (size_t i = 0; i < t->socket_count; i++) {
        if (target->paths[i].state_overridden)
          continue;
        size_t owner = transport_conn_slot_owner(&target->paths[i]);
        quicly_path_stats_t owner_stats;
        bool owner_live =
            socket_has_slot[i] && owner < TRANSPORT_MAX_SEND_PATHS &&
            quicly_get_path_stats(target->quic, owner, &owner_stats) == 0 &&
            !owner_stats.abandoned &&
            transport_path_socket_for_source(local_addrs, t->socket_count,
                                             &owner_stats.local.sa) == i;
        if (!owner_live) {
          /* a newly available path must start from its own measurements */
          memset(&target->paths[i].state, 0, sizeof(target->paths[i].state));
          memset(&target->paths[i].measurement, 0,
                 sizeof(target->paths[i].measurement));
          memset(&target->paths[i].budget, 0, sizeof(target->paths[i].budget));
        }
      }
      transport_phase5_refresh_paths(t, target, now, true);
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
    transport_phase5_refresh_paths(t, conn, now, false);
    transport_probe_tick(conn, (int64_t)now);

    /* Return to ACK reception and the application after a bounded send turn.
     * A fast path must not drain an entire stream window in this loop. */
    size_t remaining = quantum;
    bool conn_alive = true;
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
      if (conn->dgram_stage_count != 0)
        transport_flush_staged_datagrams(t, conn);
      /* qlinq_path_scheduler_send chooses one path for each native batch.
       * Quicly may consume the whole output batch on that path, so bound
       * stream-only multipath batches to keep a single decision from steering
       * 64 packets. Datagram publication retains its 64-packet queue batch. */
      bool has_queued_dgrams = quicly_has_datagram_frames(conn->quic) != 0;
      bool stream_pending = transport_conn_has_stream_work(conn);
      bool waiting_external_dgram =
          conn->dgram_drr_blocked && conn->dgram_stage_count == 0;
      bool stream_only_multipath =
          transport_path_mask_has_multiple(&conn->scheduler_paths) &&
          !has_queued_dgrams;
      if (stream_only_multipath)
        num_dgrams = QLINQ_STREAM_MULTIPATH_SEND_BATCH;
      if (stream_pending && has_queued_dgrams) {
        size_t qd = 0;
        for (size_t qp = 0; qp < TRANSPORT_MAX_SEND_PATHS; qp++)
          qd += quicly_get_num_datagram_frames_path(conn->quic, qp);
        if (qd == 0)
          qd = 1U;
        if (qd > 2U)
          qd = 2U;
        if (num_dgrams > qd)
          num_dgrams = qd;
      } else if (stream_pending && !has_queued_dgrams &&
                 conn->dgram_drr_blocked) {
        size_t needed = conn->dgram_drr_deficit <= 0
                            ? (size_t)(1 - conn->dgram_drr_deficit)
                            : 1U;
        size_t drr_batch =
            (needed + (size_t)QLINQ_MIXED_DRR_QUANTUM_BYTES - 1U) /
            (size_t)QLINQ_MIXED_DRR_QUANTUM_BYTES;
        if (drr_batch < 1U)
          drr_batch = 1U;
        if (drr_batch > 4U)
          drr_batch = 4U;
        if (num_dgrams > drr_batch)
          num_dgrams = drr_batch;
      }
      if (conn_has_finite_native_fec(conn) && num_dgrams > 1U)
        num_dgrams = 1U;
      if (num_dgrams > remaining)
        num_dgrams = remaining;
      uint64_t dgram_frames_before = 0, stream_frames_before = 0,
               stream_bytes_before = 0;
      bool track_drr = stream_pending || conn->dgram_drr_blocked;
      quicly_stats_t qsb;
      bool have_qsb = quicly_get_stats(conn->quic, &qsb) == 0;
      if (have_qsb) {
        dgram_frames_before = qsb.num_frames_sent.datagram;
        stream_frames_before = qsb.num_frames_sent.stream;
        stream_bytes_before = qsb.num_bytes.stream_data_sent;
      }
      clear_conn_batch_dgrams(conn);
      t->capture_1rtt_conn =
          (num_dgrams == 1U &&
           (conn_has_finite_native_fec(conn) || t->fec_wire_emit_cb != NULL))
              ? conn
              : NULL;
      t->captured_1rtt_valid = false;
      if (t->fec_wire_emit_cb != NULL) {
        if (!t->captured_batch)
          t->captured_batch = calloc(1, sizeof(*t->captured_batch));
        if (t->captured_batch) {
          t->captured_batch->count = 0;
          t->capture_batch_conn = conn;
        }
      }
      /* Save this classification: quicly_send may drain queued DATAGRAMs.
       * Stream-only output uses smaller UDP aggregates independently of the
       * native batch size; retained egress must carry the same limit. */
      quicly_error_t send_res =
          quicly_send(conn->quic, &dest, &src, dgrams, &num_dgrams,
                      t->send_buffer, sizeof(t->send_buffer));
      t->capture_1rtt_conn = NULL;
      t->capture_batch_conn = NULL;
      if (send_res != QUICLY_ERROR_FREE_CONNECTION)
        observe_quic_cc_state(t, conn);
      if (send_res == 0) {
        if (num_dgrams == 0)
          break;
        bool yield_to_waiting_dgram = false;
        uint64_t dg_sent = 0, st_sent = 0;
        quicly_stats_t qsa;
        bool have_qsa = have_qsb && quicly_get_stats(conn->quic, &qsa) == 0;
        if (have_qsa) {
          dg_sent = qsa.num_frames_sent.datagram - dgram_frames_before;
          st_sent = qsa.num_frames_sent.stream - stream_frames_before;
        }
        if (track_drr && have_qsa) {
          {
            if (st_sent > 0) {
              size_t batch_bytes = 0;
              for (size_t b = 0; b < num_dgrams; b++)
                batch_bytes += dgrams[b].iov_len;
              uint64_t raw_stream =
                  qsa.num_bytes.stream_data_sent >= stream_bytes_before
                      ? qsa.num_bytes.stream_data_sent - stream_bytes_before
                      : 0U;
              size_t stream_bytes =
                  (size_t)raw_stream + (size_t)st_sent * 4U +
                  (dg_sent == 0
                       ? num_dgrams * (size_t)QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES
                       : 0U);
              if (stream_bytes > batch_bytes)
                stream_bytes = batch_bytes;
              if (!conn->dgram_drr_initialized) {
                conn->dgram_drr_initialized = true;
                conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
              }
              int64_t next_def =
                  conn->dgram_drr_deficit + (int64_t)stream_bytes;
              conn->dgram_drr_deficit =
                  next_def > QLINQ_MIXED_DRR_MAX_DEFICIT_BYTES
                      ? QLINQ_MIXED_DRR_MAX_DEFICIT_BYTES
                      : next_def;
            }
            if (conn->dgram_stage_count != 0) {
              transport_flush_staged_datagrams(t, conn);
            } else {
              bool still_has_stream = transport_conn_has_stream_work(conn);
              if (!still_has_stream) {
                if (!transport_conn_has_datagrams(conn))
                  conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
                conn->dgram_drr_blocked = false;
                if (waiting_external_dgram)
                  yield_to_waiting_dgram = true;
              } else if (conn->dgram_drr_deficit > 0) {
                conn->dgram_drr_blocked = false;
                if (waiting_external_dgram)
                  yield_to_waiting_dgram = true;
              }
            }
          }
        }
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
          transport_log(t, QLINQ_LOG_ERROR, "udp", conn->id, SIZE_MAX,
                        "no socket matches QUIC source address");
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
        }

        uint64_t pkt_cutoffs[64] = {0};
        const uint64_t *cutoffs_arg = NULL;
        if (have_qsa && dg_sent > 0 && st_sent == 0 &&
            conn->batch_dgram_count == dg_sent) {
          if (dg_sent == num_dgrams) {
            for (size_t b = 0; b < num_dgrams; b++) {
              const uint8_t *hdr_b = (const uint8_t *)dgrams[b].iov_base;
              if (dgrams[b].iov_len > 0 && (hdr_b[0] & 0x80U) == 0) {
                pkt_cutoffs[b] = conn->batch_dgram_cutoffs_ns[b];
                if (pkt_cutoffs[b] != 0)
                  cutoffs_arg = pkt_cutoffs;
              }
            }
          } else if (num_dgrams == 1U) {
            uint64_t max_c = 0;
            bool all_finite = true;
            for (size_t b = 0; b < conn->batch_dgram_count; b++) {
              if (conn->batch_dgram_cutoffs_ns[b] == 0) {
                all_finite = false;
                break;
              }
              if (conn->batch_dgram_cutoffs_ns[b] > max_c)
                max_c = conn->batch_dgram_cutoffs_ns[b];
            }
            const uint8_t *hdr0 = (const uint8_t *)dgrams[0].iov_base;
            if (all_finite && max_c != 0 && dgrams[0].iov_len > 0 &&
                (hdr0[0] & 0x80U) == 0) {
              pkt_cutoffs[0] = max_c;
              cutoffs_arg = pkt_cutoffs;
            }
          }
        }
        transport_egress_fec_meta_t fec_meta = {0};
        const transport_egress_fec_meta_t *fec_meta_arg = NULL;
        if (have_qsa && num_dgrams == 1U && dg_sent == 1U && st_sent == 0U &&
            conn->batch_dgram_count == 1U && conn->batch_dgram_plain[0] &&
            t->captured_1rtt_valid &&
            t->captured_1rtt_len == dgrams[0].iov_len &&
            t->captured_1rtt_len >
                (size_t)t->captured_1rtt_payload_from + 16U +
                    (size_t)conn->batch_dgram_plain_lens[0]) {
          size_t tag_floor = (size_t)t->captured_1rtt_len - 16U;
          size_t flen = conn->batch_dgram_plain_lens[0];
          size_t max_start = tag_floor - flen;
          for (size_t pos = max_start + 1U;
               pos-- > (size_t)t->captured_1rtt_payload_from;) {
            if (memcmp(t->captured_1rtt_raw + pos, conn->batch_dgram_plain[0],
                       flen) == 0) {
              fec_meta = (transport_egress_fec_meta_t){
                  .raw_1rtt = t->captured_1rtt_raw,
                  .raw_len = t->captured_1rtt_len,
                  .payload_from = t->captured_1rtt_payload_from,
                  .fec_offset = (uint16_t)pos,
                  .fec_len = (uint16_t)flen,
                  .packet_number = t->captured_1rtt_pn,
                  .conn_id = conn->id,
                  .cipher_gen = t->captured_1rtt_cipher_gen,
                  .quic_path = conn->batch_dgram_paths[0],
                  .hp_ctx = t->captured_1rtt_hp,
                  .aead_ctx = t->captured_1rtt_aead,
                  .deadline = conn->batch_dgram_deadline[0],
                  .queued_at_ns = transport_now_ns(t)};
              fec_meta_arg = &fec_meta;
              break;
            }
          }
        }
        transport_egress_fec_trace_t pkt_traces[64] = {0};
        transport_egress_fec_trace_t *traces_arg = NULL;
        if (t->fec_wire_emit_cb != NULL && conn->batch_dgram_count > 0 &&
            num_dgrams <= 64U) {
          build_batch_fec_traces(t, conn, dgrams, num_dgrams, pkt_traces);
          traces_arg = pkt_traces;
        }
        bool submitted = transport_egress_submit_pktinfo_fec(
            &t->sockets[out_fd_index].egress,
            t->sockets[out_fd_index].egress_id, &dest.sa,
            quicly_get_socklen(&dest.sa), egress_source, egress_ifindex, dgrams,
            num_dgrams, gso_segments, quicly_send_get_ecn_bits(conn->quic),
            cutoffs_arg, fec_meta_arg, traces_arg);
        clear_conn_batch_dgrams(conn);
        if (!submitted)
          transport_log(t, QLINQ_LOG_WARNING, "udp", conn->id, out_fd_index,
                        "egress queue exhausted");
        if (yield_to_waiting_dgram) {
          /* yield send loop so waiting datagram lane can admit its quantum */
          if (transport_conn_has_stream_work(conn) ||
              transport_conn_has_datagrams(conn))
            t->send_backlog = true;
          break;
        }
      } else if (send_res == QUICLY_ERROR_FREE_CONNECTION) {
        clear_conn_batch_dgrams(conn);
        discard_connection(conn, send_res, NULL);
        conn_alive = false;
        if (t->is_server)
          i--;
        active_count = transport_connection_count(t);
        break;
      } else {
        clear_conn_batch_dgrams(conn);
        if (send_res != QUICLY_ERROR_STATE_EXHAUSTION ||
            quicly_close(conn->quic, send_res, "send failure") != 0) {
          discard_connection(conn, send_res, "send failure");
          conn_alive = false;
          if (t->is_server)
            i--;
          active_count = transport_connection_count(t);
        }
        break;
      }
    }
    if (conn_alive && conn->quic)
      transport_phase5_refresh_paths(t, conn, now, false);
  }
}

static int64_t pending_group_timer_deadline_ms(const transport_t *t) {
  const transport_pending_group_t *group = &t->pending_group;
  int64_t deadline = (int64_t)group->started_at_ms + QLINQ_GROUP_FLUSH_MS;
  if (group->min_expires_ns != 0) {
    uint64_t reserve_ns = QLINQ_DEADLINE_DECODE_MARGIN_US * UINT64_C(1000);
    uint64_t max_owd_ns = 0;
    struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
    for (size_t i = 0; i < t->socket_count; i++)
      local_addrs[i] = t->sockets[i].local_addr;
    size_t count = transport_connection_count(t);
    for (size_t c = 0; c < count; c++) {
      transport_conn_t *conn = transport_connection_at((transport_t *)t, c);
      if (!conn || !conn->quic ||
          !transport_publish_recipient_eligible(t, conn, &group->track_id))
        continue;
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        quicly_path_stats_t st;
        if (!quicly_is_path_available(conn->quic, p) ||
            quicly_get_path_stats(conn->quic, p, &st) != 0 ||
            transport_path_is_suspect(&st))
          continue;
        size_t phys = transport_path_socket_for_source(
            local_addrs, t->socket_count, &st.local.sa);
        const transport_conn_path_t *slot =
            phys < t->socket_count
                ? transport_conn_slot_for_native(conn, phys, p)
                : NULL;
        uint64_t owd_ns = 0;
        if (slot && slot->state_overridden) {
          owd_ns = slot->state.l_ewma > 0
                       ? (uint64_t)(((fp_wide_t)slot->state.l_ewma *
                                     UINT64_C(1000000000)) /
                                    FP_ONE)
                       : 0U;
        } else {
          uint64_t min_rtt_us = transport_path_min_rtt_us(&st);
          uint64_t srtt_us = transport_path_smoothed_rtt_us(&st);
          uint64_t ub_us = srtt_us > min_rtt_us ? srtt_us : min_rtt_us;
          if (slot && slot->owd_initialized && slot->telemetry_path == p) {
            uint64_t rel_us = slot->latest_owd_fp > 0
                                  ? (uint64_t)(((fp_wide_t)slot->latest_owd_fp *
                                                UINT64_C(1000000)) /
                                               FP_ONE)
                                  : 0U;
            ub_us = min_rtt_us > UINT64_MAX - rel_us ? UINT64_MAX
                                                     : min_rtt_us + rel_us;
          }
          owd_ns = ub_us > UINT64_MAX / UINT64_C(1000) ? UINT64_MAX
                                                       : ub_us * UINT64_C(1000);
        }
        if (owd_ns > max_owd_ns)
          max_owd_ns = owd_ns;
      }
    }
    reserve_ns = max_owd_ns > UINT64_MAX - reserve_ns ? UINT64_MAX
                                                      : reserve_ns + max_owd_ns;
    uint64_t dep_ns = group->min_expires_ns > reserve_ns
                          ? group->min_expires_ns - reserve_ns
                          : 0U;
    int64_t clamp_ms = (int64_t)(dep_ns / UINT64_C(1000000));
    if (clamp_ms < (int64_t)group->started_at_ms)
      clamp_ms = (int64_t)group->started_at_ms;
    if (clamp_ms < deadline)
      deadline = clamp_ms;
  }
  return deadline;
}

static int64_t group_flush_deadline(const transport_t *t) {
  int64_t idle_frontier = transport_publish_idle_frontier_deadline(t);
  const transport_pending_group_t *group = &t->pending_group;
  if (group->size == 0 ||
      group->started_at_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS)
    return idle_frontier;
  int64_t deadline = pending_group_timer_deadline_ms(t);
  /* a checkpoint ACK can make room before the retry timer; only actual cache
   * releases bypass backoff, not repeated readiness or timeout queries */
  if (group->flush_retry_cache_releases ==
          t->stats.ep.recovery_cache_releases &&
      group->flush_retry_at_ms > deadline)
    deadline = group->flush_retry_at_ms;
  return idle_frontier < deadline ? idle_frontier : deadline;
}

static void flush_group_on_timer(transport_t *t) {
  int64_t now = transport_now_ms(t);
  transport_publish_flush_idle_frontiers(t, now);
  const transport_pending_group_t *group = &t->pending_group;
  if (group->size == 0 ||
      group->started_at_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS)
    return;
  int64_t deadline = pending_group_timer_deadline_ms(t);
  if (group->flush_retry_cache_releases ==
          t->stats.ep.recovery_cache_releases &&
      group->flush_retry_at_ms > deadline)
    deadline = group->flush_retry_at_ms;
  if (now < deadline || transport_publish_flush_grouped(t))
    return;
  /* preserve the group's original age and frozen identity after failure;
   * explicit publish/flush/finish calls do not consult this timer deadline */
  now = transport_now_ms(t);
  t->pending_group.flush_retry_at_ms =
      now > INT64_MAX - QLINQ_GROUP_FLUSH_RETRY_MS
          ? INT64_MAX
          : now + QLINQ_GROUP_FLUSH_RETRY_MS;
  t->pending_group.flush_retry_cache_releases =
      t->stats.ep.recovery_cache_releases;
}

bool transport_engine_begin_turn(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  if (t->tick_active || t->turn_active || t->callback_depth) {
    t->stats.recursive_tick_rejections++;
    return false;
  }
  t->turn_active = t->tick_active = true;
  for (size_t i = 0; i < t->socket_count; i++)
    (void)transport_egress_flush(&t->sockets[i].egress,
                                 t->sockets[i].egress_id);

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
  if (t->pending_group.size != 0 && t->pending_group.flush_retry_at_ms != 0 &&
      t->pending_group.flush_retry_cache_releases !=
          t->stats.ep.recovery_cache_releases)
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
      rx_profile.checkpoint_recovery ||
      (rx_profile.grouped_records &&
       (conn->peer_capabilities & QLINQ_WIRE_CAP_BLOCK_FRONTIER) != 0) ||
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
  stats->ep.codec_peak_memory_bytes = t->fec_cache.memory.peak;
  stats->codec_peak_memory_bytes = t->fec_cache.memory.peak;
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
  stats->ep.udp_packets_sent = t->stats.udp_packets_sent;
  stats->ep.udp_bytes_sent = t->stats.udp_bytes_sent;
  stats->ep.active_group_flows = 0;
  stats->ep.active_group_members = 0;
  int64_t now_ms = transport_now_ms(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    const transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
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

size_t
transport_connection_datagram_symbol_size_for_class(transport_conn_t *conn,
                                                    uint8_t incoming_class) {
  if (!conn || !conn->transport)
    return 0;
  uint64_t now_ms = transport_now_ms(conn->transport);
  size_t symbol_size = 0;
  for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++) {
    if (!transport_phase5_path_is_schedulable_query(conn->transport, conn, path,
                                                    now_ms))
      continue;
    size_t limit = transport_datagram_payload_limit_for_class(
        conn, path, incoming_class, NULL);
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

size_t transport_connection_datagram_symbol_size(transport_conn_t *conn) {
  return transport_connection_datagram_symbol_size_for_class(
      conn, TRANSPORT_DGRAM_DISPOSABLE_DELTA);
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

  /* A partially published group keeps its encoding on retries and blocks new
   * grouped data tracks until its remaining recipients accept it. */
  uint64_t now_ms = transport_now_ms(t);
  const transport_pending_group_t *group = &t->pending_group;
  if (profile.grouped_records && group->size != 0 && group->symbol_size != 0) {
    transport_track_profile_t gprof =
        transport_get_track_profile(t, &group->track_id);
    uint64_t gexp_hint =
        (!group->has_unlimited_record && group->max_expires_ns != 0) ? 1U : 0U;
    uint8_t gcls = transport_classify_object_importance(
        &group->track_id, group->is_keyframe, group->priority,
        gprof.checkpoint_recovery, gexp_hint, false, NULL);
    size_t gwire = QLINQ_WIRE_FEC_HEADER_SIZE + group->symbol_size;
    for (size_t c = 0; c < transport_connection_count(t); c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (!transport_publish_recipient_eligible(t, conn, &group->track_id) ||
          conn->fec_group_delivered)
        continue;
      bool group_fit = false;
      for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++) {
        if (!transport_phase5_path_is_schedulable_query(t, conn, path, now_ms))
          continue;
        if (transport_datagram_payload_limit_for_class(conn, path, gcls,
                                                       NULL) >= gwire) {
          group_fit = true;
          break;
        }
      }
      if (!group_fit)
        return false;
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
      if (stream &&
          !transport_stream_can_accept(stream,
                                       QLINQ_WIRE_FRAME_HEADER_SIZE +
                                           QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE,
                                       true))
        return false;
    } else {
      if (transport_stream_control_pending(conn->stream))
        return false;
      if (transport_conn_has_stream_work(conn) &&
          ((conn->dgram_drr_initialized && conn->dgram_drr_deficit <= 0) ||
           conn->dgram_stage_count != 0))
        return false;
      if (conn->admission_retry_at_ns > transport_now_ns(t))
        return false;
      uint8_t trk_cls = transport_classify_object_importance(
          track_id, false, 0U, profile.checkpoint_recovery, 0U, false, NULL);
      bool ready = false;
      for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++) {
        if (!transport_phase5_path_is_schedulable_query(t, conn, path, now_ms))
          continue;
        quicly_path_stats_t stats;
        if (!quicly_is_path_available(conn->quic, path) ||
            quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
            transport_path_is_suspect(&stats))
          continue;
        bool owned = false;
        for (size_t physical = 0; physical < t->socket_count; physical++) {
          const transport_egress_t *egress = &t->sockets[physical].egress;
          if (egress->count < egress->capacity * 3U / 4U &&
              egress->bytes < egress->max_bytes * 3U / 4U &&
              transport_path_matches_local(&stats,
                                           &t->sockets[physical].local_addr))
            owned = true;
        }
        size_t capacity = quicly_get_max_datagram_frames_path(conn->quic, path);
        if (owned &&
            transport_datagram_payload_limit_for_class(
                conn, path, trk_cls, NULL) > QLINQ_WIRE_FEC_HEADER_SIZE &&
            transport_conn_queued_ahead_for_class(conn, path, trk_cls) <
                capacity - capacity / 4 &&
            stats.cwnd != 0 && stats.bytes_in_flight / 2 < stats.cwnd) {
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
  bool needs_measurement_tick = t->pending_group.size != 0;
  for (size_t f = 0; f < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; f++) {
    if (!t->fec_tracks[f].active ||
        t->fec_tracks[f].pending_frontier_count == 0)
      continue;
    needs_measurement_tick = true;
    for (size_t c = 0; c < active_conns; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (conn && conn->stream &&
          quicly_sendstate_is_open(&conn->stream->sendstate) &&
          transport_stream_can_accept(conn->stream,
                                      QLINQ_WIRE_FRAME_HEADER_SIZE +
                                          QLINQ_WIRE_BLOCK_FRONTIER_SIZE,
                                      false))
        return 0;
    }
  }
  for (size_t p = 0; !needs_measurement_tick && p < t->socket_count; p++) {
    if (t->sockets[p].egress.count != 0)
      needs_measurement_tick = true;
  }
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    if (!conn->quic_ready || conn->admission_retry_at_ns != 0 ||
        transport_conn_has_datagrams(conn))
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
      if (entry->active &&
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
      if (entry->active)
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
    if (!slots[direction])
      continue;
    if (policy->present == 0) {
      memset(slots[direction], 0, sizeof(*slots[direction]));
    } else {
      *slots[direction] = (transport_track_policy_t){.track_id = *track_id,
                                                     .config = *policy,
                                                     .effective = effective,
                                                     .active = true};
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
      memset(entry, 0, sizeof(*entry));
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
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    const transport_track_policy_t *entry = &t->track_policies[direction][i];
    if (entry->active && transport_track_id_equal(&entry->track_id, track_id))
      return transport_track_profile_resolve(track_id, &entry->effective);
  }
  return transport_track_profile_resolve(track_id, &t->repair_policy);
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
