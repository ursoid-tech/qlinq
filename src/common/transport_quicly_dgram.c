/* transport_quicly_dgram.c */

#include "transport_quicly_internal.h"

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
  uint64_t window_bytes = (uint64_t)conn->receive->assembler_rx_window_bytes;
  uint64_t rate = window_bytes > UINT64_MAX / 1000U
                      ? UINT64_MAX
                      : window_bytes * 1000U / elapsed;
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
  assembler->max_received_symbol = 0;
  assembler->ir_slack = 0;
  assembler->priority = 0;
  assembler->gap_opened_path = UINT8_MAX;
  assembler->is_keyframe = false;
  assembler->k_known = false;
  assembler->total_known = false;
  assembler->symbol_framed = false;
  assembler->nack_sent = false;
  assembler->prefix_nack_only = false;
  assembler->gap_opened = false;
  assembler->gap_forced = false;
  assembler->has_playout_deadline = false;
  assembler->playout_unlimited = false;
  assembler->nack_deadline_suppressed = false;
  assembler->first_symbol_time_ms = 0;
  assembler->first_symbol_time_ns = 0;
  assembler->gap_opened_at_ms = 0;
  assembler->gap_opened_at_ns = 0;
  assembler->gap_opened_send_ns = 0;
  assembler->last_activity_time_ms = 0;
  assembler->last_nack_time_ms = 0;
  assembler->last_nack_time_ns = 0;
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

static bool transport_dgram_lane_can_send(transport_conn_t *conn) {
  if (!tq_conn_has_stream_work(conn))
    return true;
  if (transport_stream_control_pending(conn->stream) &&
      quicly_stream_can_send(conn->stream, !quicly_is_blocked(conn->quic)))
    return false;
  return conn->dgram_drr_deficit > 0;
}

/* charge at write so later peeks in this packet see it (payload + framing) */
static int64_t transport_dgram_lane_charge(transport_conn_t *conn, size_t len) {
  if (!tq_conn_has_stream_work(conn))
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

static size_t staged_token_offset(transport_conn_t *conn, size_t path,
                                  uint64_t token) {
  if (conn->dgram_stage_count == 0)
    return SIZE_MAX;
  if (conn->dgram_stage_last_peek < conn->dgram_stage_count) {
    const transport_staged_dgram_t *hint =
        tq_staged_at(conn, conn->dgram_stage_last_peek);
    if (hint->token == token && hint->quic_path == path)
      return conn->dgram_stage_last_peek;
  }
  const transport_staged_dgram_t *head = tq_staged_at(conn, 0);
  if (head->token == token && head->quic_path == path)
    return 0;
  for (size_t i = 1; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
    if (d->token == token && d->quic_path == path)
      return i;
  }
  return SIZE_MAX;
}

/* FIFO commit advances head; non-head removal preserves order and tokens */
static void remove_staged_datagram(transport_conn_t *conn, size_t offset) {
  transport_staged_dgram_t *d = tq_staged_at(conn, offset);
  uint8_t cls = d->deadline.importance_class;
  if (cls < 5U && conn->dgram_stage_class_counts[d->quic_path][cls] > 0)
    conn->dgram_stage_class_counts[d->quic_path][cls]--;
  if (--conn->dgram_stage_path_counts[d->quic_path] == 0) {
    conn->dgram_stage_imp_streak[d->quic_path] = 0;
    conn->dgram_stage_edf_streak[d->quic_path] = 0;
  }
  if (d->deadline.has_finite_record)
    conn->dgram_finite_count--;
  transport_slab_pool_free(&conn->transport->dgram_pool, d->data);
  if (offset == 0) {
    conn->dgram_stage_head =
        (conn->dgram_stage_head + 1U) % QLINQ_DGRAM_STAGE_CAPACITY;
  } else {
    for (size_t i = offset; i + 1U < conn->dgram_stage_count; i++)
      *tq_staged_at(conn, i) = *tq_staged_at(conn, i + 1U);
  }
  conn->dgram_stage_count--;
  conn->dgram_stage_last_peek = 0;
}

/* Socket slots compact after interface removal. Validate the stored identity
 * against the socket that owns the native path at this service turn. */
const transport_local_path_t *
tq_native_path_socket_stats(const transport_conn_t *conn, size_t path,
                            quicly_path_stats_t *out_stats) {
  quicly_path_stats_t local_stats;
  quicly_path_stats_t *stats = out_stats ? out_stats : &local_stats;
  if (quicly_get_path_stats(conn->quic, path, stats) != 0)
    return NULL;
  size_t index = transport_socket_for_source(conn->transport, &stats->local.sa);
  return index != SIZE_MAX ? &conn->transport->sockets[index] : NULL;
}

const transport_local_path_t *
tq_native_path_socket(const transport_conn_t *conn, size_t path) {
  return tq_native_path_socket_stats(conn, path, NULL);
}

static bool staged_route_valid(const transport_conn_t *conn,
                               const transport_queued_datagram_meta_t *m,
                               size_t path) {
  if (!m->active)
    return true;
  const transport_local_path_t *socket = tq_native_path_socket(conn, path);
  return socket && m->socket_incarnation == socket->incarnation &&
         m->uplink_id == socket->uplink_id &&
         qlinq_route_policy_allows_uplink(&m->route_policy, socket->uplink_id,
                                          socket->egress_confined);
}

void tq_emit_scheduler_outcome(transport_t *t,
                               qlinq_scheduler_outcome_kind_t kind,
                               uint64_t work_id, uint32_t peer_id,
                               uint8_t uplink_id, uint64_t tag, size_t symbols,
                               size_t bytes) {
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

void tq_cancel_staged_datagram(transport_conn_t *conn, size_t offset) {
  const transport_queued_datagram_meta_t *m = &tq_staged_at(conn, offset)->meta;
  if (m->active)
    tq_emit_scheduler_outcome(conn->transport, QLINQ_SCHEDULER_OUTCOME_CANCELED,
                              m->work_id, conn->id, m->uplink_id,
                              m->route_policy.tag, 1, m->bytes);
  remove_staged_datagram(conn, offset);
}

/* A nonzero cutoff is the last viable departure on this exact native path. */
uint64_t tq_departure_cutoff(uint64_t expires_ns, uint64_t owd_us) {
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
      tq_native_path_socket_stats(conn, path, &stats);
  uint64_t owd_us = 0;
  if (socket)
    transport_conn_path_latency_us(conn->transport, conn,
                                   (size_t)(socket - conn->transport->sockets),
                                   path, &stats, &owd_us, NULL, NULL);
  return tq_departure_cutoff(deadline->expires_at_ns, owd_us);
}

bool tq_obsolete_repair(const transport_conn_t *conn,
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

void tq_count_deadline_drop(transport_t *t, bool expired, bool repair) {
  if (expired)
    t->stats.ep.publish_expired_before_wire++;
  if (repair)
    t->stats.ep.obsolete_repairs_dropped++;
}

static bool staged_deadline_expired(transport_conn_t *conn,
                                    const transport_staged_dgram_t *d) {
  uint64_t cutoff = staged_cutoff(conn, d->quic_path, &d->deadline);
  bool expired = cutoff && transport_now_ns(conn->transport) >= cutoff;
  if (!expired && !tq_obsolete_repair(conn, &d->deadline))
    return false;
  tq_count_deadline_drop(conn->transport, expired, d->deadline.is_repair);
  return true;
}

void transport_flush_staged_datagrams(transport_t *t, transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return;
  for (size_t i = 0; i < conn->dgram_stage_count;) {
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
    if (!d->in_flight_pkt &&
        (!quicly_is_path_available(conn->quic, d->quic_path) ||
         !staged_route_valid(conn, &d->meta, d->quic_path) ||
         staged_deadline_expired(conn, d))) {
      size_t path = d->quic_path;
      tq_cancel_staged_datagram(conn, i);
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
  uint16_t path_total = conn->dgram_stage_path_counts[path];
  for (size_t i = 0; i < conn->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
    if (d->quic_path != path || d->in_flight_pkt || d->len > max_len)
      continue;
    uint8_t cls = d->deadline.importance_class;
    /* fast path: no finite deadlines and all queued entries on path share cls
     */
    if (conn->dgram_finite_count == 0 && cls < 5U &&
        conn->dgram_stage_class_counts[path][cls] == path_total) {
      *next_imp = *next_edf = 0;
      return i;
    }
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
                   tq_staged_at(conn, earliest)->deadline.expires_at_ns) {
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

transport_staged_dgram_t *tq_next_staged_datagram(transport_conn_t *conn,
                                                  size_t path, size_t max_len) {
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
    transport_staged_dgram_t *d = tq_staged_at(conn, best);
    if (staged_route_valid(conn, &d->meta, path) &&
        !staged_deadline_expired(conn, d)) {
      d->imp_streak = imp;
      d->edf_streak = edf;
      conn->dgram_stage_last_peek = best;
      return d;
    }
    tq_cancel_staged_datagram(conn, best);
  }
}

static int qlinq_dgram_can_send(quicly_datagram_scheduler_t *sched,
                                quicly_conn_t *quic, size_t path,
                                size_t max_len) {
  (void)sched;
  return tq_next_staged_datagram(*quicly_get_data(quic), path, max_len) != NULL;
}

static int qlinq_dgram_peek(quicly_datagram_scheduler_t *sched,
                            quicly_conn_t *quic, size_t path, size_t max_len,
                            size_t *len, uint64_t *token, int *isolate) {
  (void)sched;
  const transport_staged_dgram_t *d =
      tq_next_staged_datagram(*quicly_get_data(quic), path, max_len);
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
  transport_staged_dgram_t *d = tq_staged_at(conn, offset);
  if (d->in_flight_pkt || d->len != len)
    return -1;
  if (!staged_route_valid(conn, &d->meta, path) ||
      staged_deadline_expired(conn, d)) {
    tq_cancel_staged_datagram(conn, offset);
    return -1;
  }
  if (len != 0)
    memcpy(dst, d->data, len);
  if (d->is_fec &&
      qlinq_wire_stamp_fec_deadline(
          dst, len, d->deadline.origin_time_ns, d->deadline.expires_at_ns,
          d->deadline.explicit_unlimited,
          transport_now_ns(conn->transport)) != QLINQ_WIRE_OK) {
    tq_cancel_staged_datagram(conn, offset);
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

void tq_rack_ring_erase_at(transport_conn_t *conn, size_t hole) {
  size_t mask = TRANSPORT_RACK_RING_CAP - 1U;
  if (!conn->rack_ring[hole].active)
    return;
  if ((conn->rack_ring[hole].token & mask) != hole)
    conn->rack_ring_displaced_count--;
  conn->rack_ring[hole].active = false;
  if (conn->rack_ring_active_count > 0)
    conn->rack_ring_active_count--;
  if (conn->rack_ring_displaced_count == 0)
    return;
  size_t cur = (hole + 1U) & mask;
  for (size_t k = 1; k < TRANSPORT_RACK_RING_CAP; k++) {
    transport_rack_inflight_t *slot = &conn->rack_ring[cur];
    if (!slot->active)
      break;
    size_t home = (size_t)(slot->token & mask);
    if (((hole - home) & mask) < ((cur - home) & mask)) {
      /* a shifted entry can return home, but cannot become displaced */
      if (hole == home)
        conn->rack_ring_displaced_count--;
      conn->rack_ring[hole] = *slot;
      slot->active = false;
      hole = cur;
      if (conn->rack_ring_displaced_count == 0)
        break;
    }
    cur = (cur + 1U) & mask;
  }
}

static void rack_ring_insert(transport_conn_t *conn,
                             const transport_rack_inflight_t *entry) {
  size_t mask = TRANSPORT_RACK_RING_CAP - 1U;
  size_t idx = (size_t)(entry->token & mask);
  for (size_t k = 0; k < TRANSPORT_RACK_RING_CAP; k++) {
    transport_rack_inflight_t *slot = &conn->rack_ring[idx];
    if (!slot->active) {
      *slot = *entry;
      conn->rack_ring_active_count++;
      if (idx != (entry->token & mask))
        conn->rack_ring_displaced_count++;
      return;
    }
    if (slot->token == entry->token) {
      *slot = *entry;
      return;
    }
    idx = (idx + 1U) & mask;
  }
}

static bool rack_ring_take(transport_conn_t *conn, uint64_t token,
                           transport_rack_inflight_t *out) {
  if (conn->rack_ring_active_count == 0)
    return false;
  size_t mask = TRANSPORT_RACK_RING_CAP - 1U;
  size_t idx = (size_t)(token & mask);
  for (size_t k = 0; k < TRANSPORT_RACK_RING_CAP; k++) {
    transport_rack_inflight_t *slot = &conn->rack_ring[idx];
    if (!slot->active)
      return false;
    if (slot->token == token) {
      if (out)
        *out = *slot;
      tq_rack_ring_erase_at(conn, idx);
      return true;
    }
    if (conn->rack_ring_displaced_count == 0)
      return false;
    idx = (idx + 1U) & mask;
  }
  return false;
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
    if (offset == SIZE_MAX || !tq_staged_at(conn, offset)->in_flight_pkt)
      continue;
    transport_staged_dgram_t *d = tq_staged_at(conn, offset);
    if (d->no_gso)
      conn->batch_disable_gso = true;
    if (d->is_fec && d->has_sub_generation && d->data) {
      qlinq_wire_fec_header_t hdr;
      if (qlinq_wire_decode_fec_header(d->data, d->len, &hdr) ==
          QLINQ_WIRE_OK) {
        transport_rack_inflight_t entry = {.active = true,
                                           .is_parity = wire_is_parity(&hdr),
                                           .alias = hdr.alias,
                                           .symbol_index = hdr.symbol_index,
                                           .token = d->token,
                                           .sub_generation = d->sub_generation,
                                           .group_id = hdr.group_id,
                                           .object_id = hdr.object_id};
        rack_ring_insert(conn, &entry);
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
    transport_staged_dgram_t *d = tq_staged_at(conn, offset);
    if (d->in_flight_pkt) {
      conn->dgram_stage_imp_streak[path] = d->imp_streak;
      conn->dgram_stage_edf_streak[path] = d->edf_streak;
      d->in_flight_pkt = false;
      transport_dgram_lane_refund(conn, d->drr_charge);
      d->drr_charge = 0;
      (void)rack_ring_take(conn, d->token, NULL);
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
    transport_staged_dgram_t *d = tq_staged_at(conn, i);
    if (path == SIZE_MAX || d->quic_path == path) {
      if (d->in_flight_pkt)
        transport_dgram_lane_refund(conn, d->drr_charge);
      tq_cancel_staged_datagram(conn, i);
    } else {
      i++;
    }
  }
  if (path == SIZE_MAX) {
    free(conn->dgram_stage);
    conn->dgram_stage = NULL;
    conn->dgram_stage_head = 0;
    memset(conn->rack_ring, 0, sizeof(conn->rack_ring));
    conn->rack_ring_active_count = 0;
    conn->rack_ring_displaced_count = 0;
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
  transport_rack_inflight_t entry;
  if (rack_ring_take(conn, token, &entry) && event == QUICLY_SENTMAP_EVENT_LOST)
    transport_protocol_on_rack_loss(conn, entry.alias, entry.sub_generation,
                                    entry.group_id, entry.object_id,
                                    entry.symbol_index, entry.is_parity);
}

quicly_datagram_scheduler_t tq_datagram_scheduler = {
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
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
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
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
    if (i == protected || d->quic_path != path || d->in_flight_pkt ||
        !d->is_fec || !d->deadline.evictable ||
        d->deadline.importance_class >= incoming)
      continue;
    ++count;
    if (victim) {
      const transport_deadline_meta_t *b =
          best == SIZE_MAX ? NULL : &tq_staged_at(conn, best)->deadline;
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
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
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
      transport_conn_path_is_suspect(conn, &stats) ||
      !tq_native_path_socket(conn, path))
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
    tq_cancel_staged_datagram(conn, victim);
    ++conn->transport->stats.ep.dgrams_preempted_by_importance;
    if (--n == 0)
      return true;
    eviction_candidates(conn, path, incoming, &victim);
  }
}

bool tq_stage_datagram(transport_conn_t *conn, size_t path_index,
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
    const transport_local_path_t *socket =
        tq_native_path_socket(conn, path_index);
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
    copy =
        transport_slab_pool_alloc(&conn->transport->dgram_pool, datagram.len);
    if (!copy)
      return false;
    memcpy(copy, datagram.base, datagram.len);
  }
  if (!make_stage_room(conn, path_index, deadline.importance_class, retry)) {
    transport_slab_pool_free(&conn->transport->dgram_pool, copy);
    return false;
  }
  if (++conn->next_dgram_token == 0)
    conn->next_dgram_token++;
  uint64_t sub_generation = 0;
  bool has_sub_generation = false;
  bool no_gso = false;
  if (is_fec) {
    no_gso = deadline.is_parity || deadline.is_repair;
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
      /* disable UDP_SEGMENT GSO for proactive fixedrate blocks and for
       * rateless blocks once loss is observed so one SKB drop cannot erase
       * multiple symbols of the same block */
      if (profile.fec_enabled && profile.proactive_fec) {
        no_gso = true;
      } else if (profile.fec_rateless && !no_gso &&
                 path_index < TRANSPORT_MAX_SEND_PATHS) {
        const transport_local_path_t *psock =
            tq_native_path_socket(conn, path_index);
        size_t physical =
            psock ? (size_t)(psock - conn->transport->sockets) : SIZE_MAX;
        const transport_conn_path_t *pslot =
            physical < conn->transport->socket_count
                ? transport_conn_slot_for_native(conn, physical, path_index)
                : NULL;
        if (pslot &&
            (pslot->state_overridden
                 ? pslot->state.p_ewma > 0
                 : (pslot->measurement.initialized &&
                    pslot->measurement.quic_path == path_index &&
                    transport_path_ewma_loss(&pslot->measurement) > 0)))
          no_gso = true;
      }
    }
  }
  *tq_staged_at(conn, conn->dgram_stage_count) =
      (transport_staged_dgram_t){.token = conn->next_dgram_token,
                                 .sub_generation = sub_generation,
                                 .deadline = deadline,
                                 .is_fec = is_fec,
                                 .has_sub_generation = has_sub_generation,
                                 .no_gso = no_gso,
                                 .data = copy,
                                 .meta = meta,
                                 .quic_path = path_index,
                                 .len = (uint16_t)datagram.len};
  conn->dgram_stage_count++;
  if (deadline.has_finite_record)
    conn->dgram_finite_count++;
  conn->dgram_stage_path_counts[path_index]++;
  if (deadline.importance_class < 5U)
    conn->dgram_stage_class_counts[path_index][deadline.importance_class]++;
  quicly_datagram_scheduler_notify(conn->quic, path_index);
  return true;
}

bool transport_queue_datagram_on_quic_path_deadline(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, uint64_t work_id, qlinq_scheduler_reason_t reason,
    const qlinq_route_policy_t *policy, transport_deadline_meta_t deadline) {
  return tq_stage_datagram(conn, path_index, payload_limit, datagram, work_id,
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
