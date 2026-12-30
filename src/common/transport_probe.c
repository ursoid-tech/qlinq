#include "transport_internal.h"

static int64_t next_probe_at(int64_t now, uint32_t interval) {
  return now > INT64_MAX - interval ? INT64_MAX : now + interval;
}

static uint32_t sample_probe_interval(transport_t *t,
                                      transport_probe_state_t *state,
                                      uint32_t base_ms) {
  if (!t || !t->tls_ctx.random_bytes || base_ms == 0)
    return base_ms;
  uint32_t rand_u32 = 0;
  t->tls_ctx.random_bytes(&rand_u32, sizeof(rand_u32));
  return transport_jitter_interval_ms(base_ms, rand_u32,
                                      &state->antithetic_pending,
                                      &state->antithetic_next_ms);
}

static bool path_probe_has_socket_room(transport_t *t,
                                       const quicly_path_stats_t *stats) {
  size_t owner = transport_socket_for_source(t, &stats->local.sa);
  if (owner != SIZE_MAX)
    return transport_egress_can_accept(&t->sockets[owner].egress, 64U,
                                       64U * 1500U);
  for (size_t i = 0; i < t->socket_count; i++) {
    if (!transport_egress_can_accept(&t->sockets[i].egress, 64U, 64U * 1500U))
      return false;
  }
  return true;
}

static bool same_probe_path(const transport_probe_state_t *state,
                            const quicly_path_stats_t *stats) {
  return state->active && state->path_id == stats->path_id &&
         transport_endpoint_equal(&state->local.sa, &stats->local.sa) &&
         transport_endpoint_equal(&state->remote.sa, &stats->remote.sa);
}

static bool probe_path_stats(const transport_conn_t *conn, size_t path,
                             quicly_path_stats_t *stats) {
  quicly_path_scheduler_t *scheduler = conn->transport->quic_ctx.path_scheduler;
  return quicly_get_path_stats(conn->quic, path, stats) == 0 &&
         stats->validated && !stats->probe_only && !stats->abandoned &&
         quicly_is_path_available(conn->quic, path) &&
         (!scheduler || !scheduler->is_path_eligible ||
          scheduler->is_path_eligible(scheduler, conn->quic, path));
}

static size_t select_standby_probe_path(transport_conn_t *conn, int64_t now,
                                        bool request, bool *out_due_failover) {
  if (out_due_failover)
    *out_due_failover = false;
  if (!conn || !conn->quic ||
      transport_path_mask_empty(&conn->standby_path_mask))
    return SIZE_MAX;
  transport_t *t = conn->transport;
  size_t start = (size_t)conn->standby_probe_cursor % TRANSPORT_MAX_SEND_PATHS;
  size_t busy_fallback = SIZE_MAX;
  bool seen_standby = false;
  bool due_skipped = false;
  for (size_t off = 0; off < TRANSPORT_MAX_SEND_PATHS; off++) {
    size_t cand = (start + off) % TRANSPORT_MAX_SEND_PATHS;
    if (!transport_path_mask_test(&conn->standby_path_mask, cand))
      continue;
    quicly_path_stats_t stats;
    transport_probe_state_t *state = &conn->path_probes[cand];
    if (!probe_path_stats(conn, cand, &stats)) {
      state->active = false;
      continue;
    }
    bool is_head = !seen_standby;
    seen_standby = true;
    bool same_inc = same_probe_path(state, &stats);
    if (same_inc && stats.bytes_acked != state->bytes_acked) {
      state->bytes_acked = stats.bytes_acked;
      state->next_at_ms = INT64_MAX;
      if (is_head) {
        conn->standby_probe_cursor =
            (uint8_t)((cand + 1U) % TRANSPORT_MAX_SEND_PATHS);
        seen_standby = false;
        if (busy_fallback == SIZE_MAX)
          busy_fallback = cand;
        continue;
      }
    }
    bool blocked_socket = !path_probe_has_socket_room(t, &stats);
    if (stats.bytes_in_flight != 0 || stats.pto_count > 0 || blocked_socket) {
      if (blocked_socket && same_inc && state->next_at_ms != INT64_MAX &&
          state->next_at_ms <= now)
        due_skipped = true;
      if (request || stats.bytes_in_flight != 0 || stats.pto_count > 0)
        state->next_at_ms = INT64_MAX;
      if (busy_fallback == SIZE_MAX)
        busy_fallback = cand;
      if (request && is_head) {
        conn->standby_probe_cursor =
            (uint8_t)((cand + 1U) % TRANSPORT_MAX_SEND_PATHS);
        seen_standby = false;
      }
      continue;
    }
    if (out_due_failover)
      *out_due_failover = due_skipped;
    return cand;
  }
  return busy_fallback;
}

bool transport_handshake_confirmed(transport_conn_t *conn) {
  if (!conn->handshake_confirmed) {
    quicly_stats_t stats;
    if (quicly_get_stats(conn->quic, &stats) != 0 ||
        stats.handshake_confirmed_msec == UINT64_MAX)
      return false;
    conn->handshake_confirmed = true;
  }
  return true;
}

static int64_t probe_paths(transport_conn_t *conn, int64_t now, bool request) {
  transport_t *t = conn->transport;
  uint32_t base_interval = t->path_probe_interval_ms;
  bool has_standby = !transport_path_mask_empty(&conn->standby_path_mask);
  if ((base_interval == 0 && !has_standby) || t->shutting_down ||
      !conn->quic_ready || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return INT64_MAX;

  /* Readiness can precede handshake confirmation. Do not leave requested
   * control traffic due before the native sender can emit its probe. */
  if (!transport_handshake_confirmed(conn))
    return INT64_MAX;

  uint32_t interval =
      base_interval != 0 ? base_interval : QLINQ_STANDBY_PROBE_INTERVAL_MS;
  bool standby_due_failover = false;
  size_t standby_target =
      select_standby_probe_path(conn, now, request, &standby_due_failover);
  int64_t deadline = INT64_MAX;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    transport_probe_state_t *state = &conn->path_probes[path];
    bool is_standby = path < TRANSPORT_MAX_SEND_PATHS &&
                      transport_path_mask_test(&conn->standby_path_mask, path);
    quicly_path_stats_t stats;
    if ((!is_standby && base_interval == 0) ||
        !probe_path_stats(conn, path, &stats)) {
      state->active = false;
      continue;
    }

    /* QUIC may reuse a native index or change its endpoints; start a fresh
     * interval and jitter pair for each incarnation */
    if (!same_probe_path(state, &stats))
      *state = (transport_probe_state_t){.local = stats.local,
                                         .remote = stats.remote,
                                         .bytes_acked = stats.bytes_acked,
                                         .path_id = stats.path_id,
                                         .next_at_ms = INT64_MAX,
                                         .active = true};
    if (is_standby && path != standby_target) {
      state->bytes_acked = stats.bytes_acked;
      state->next_at_ms = INT64_MAX;
      continue;
    }
    if (state->next_at_ms == INT64_MAX) {
      state->scheduled_interval_ms = sample_probe_interval(t, state, interval);
      state->next_at_ms =
          (is_standby && standby_due_failover)
              ? now
              : next_probe_at(now, state->scheduled_interval_ms);
    }

    /* Only ACK-eliciting packets consume native flight/ACKed bytes. Total
     * packet counters include ACK-only replies, which cannot prove liveness.
     * An outstanding flight or native PTO recovery owns its own timer.
     * A negative speculative count can survive a fully ACKed flight. */
    if (stats.bytes_in_flight != 0 || stats.pto_count > 0 ||
        stats.bytes_acked != state->bytes_acked) {
      if (stats.bytes_acked != state->bytes_acked ||
          state->scheduled_interval_ms == 0) {
        state->bytes_acked = stats.bytes_acked;
        state->scheduled_interval_ms =
            sample_probe_interval(t, state, interval);
      }
      state->next_at_ms = next_probe_at(now, state->scheduled_interval_ms);
      if (stats.bytes_in_flight != 0 || stats.pto_count > 0)
        continue;
    }

    if (request && state->next_at_ms <= now && now != INT64_MAX) {
      /* check only the owning local socket so a congested sibling uplink does
       * not suppress probes on healthy paths */
      bool room = path_probe_has_socket_room(t, &stats);
      if (room)
        (void)quicly_request_path_probe(conn->quic, path);
      if (is_standby)
        conn->standby_probe_cursor =
            (uint8_t)((path + 1U) % TRANSPORT_MAX_SEND_PATHS);
      state->scheduled_interval_ms = sample_probe_interval(t, state, interval);
      state->next_at_ms = next_probe_at(now, state->scheduled_interval_ms);
    }
    if (state->next_at_ms < deadline)
      deadline = state->next_at_ms;
  }
  return deadline;
}

void transport_probe_tick(transport_conn_t *conn, int64_t now_ms) {
  (void)probe_paths(conn, now_ms, true);
}

int64_t transport_probe_deadline(transport_conn_t *conn, int64_t now_ms) {
  return probe_paths(conn, now_ms, false);
}
