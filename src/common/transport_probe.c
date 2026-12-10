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
  size_t owner = SIZE_MAX;
  for (size_t i = 0; i < t->socket_count; i++) {
    if (transport_path_matches_local(stats, &t->sockets[i].local_addr)) {
      owner = i;
      break;
    }
  }
  if (owner != SIZE_MAX)
    return transport_egress_can_accept(&t->sockets[owner].egress, 64U,
                                       64U * 1500U);
  for (size_t i = 0; i < t->socket_count; i++) {
    if (!transport_egress_can_accept(&t->sockets[i].egress, 64U, 64U * 1500U))
      return false;
  }
  return true;
}

static size_t select_standby_probe_path(transport_conn_t *conn,
                                        uint32_t interval, int64_t now,
                                        bool request, bool *out_due_failover) {
  if (out_due_failover)
    *out_due_failover = false;
  if (!conn || !conn->quic ||
      transport_path_mask_empty(&conn->standby_path_mask))
    return SIZE_MAX;
  transport_t *t = conn->transport;
  quicly_path_scheduler_t *scheduler = t->quic_ctx.path_scheduler;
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
    if (quicly_get_path_stats(conn->quic, cand, &stats) != 0 ||
        !stats.validated || stats.probe_only || stats.abandoned ||
        !quicly_is_path_available(conn->quic, cand) ||
        (scheduler && scheduler->is_path_eligible &&
         !scheduler->is_path_eligible(scheduler, conn->quic, cand))) {
      state->active = false;
      continue;
    }
    bool is_head = !seen_standby;
    seen_standby = true;
    bool same_inc =
        state->active && state->path_id == stats.path_id &&
        transport_endpoint_equal(&state->local.sa, &stats.local.sa) &&
        transport_endpoint_equal(&state->remote.sa, &stats.remote.sa);
    if (same_inc && stats.bytes_acked != state->bytes_acked) {
      state->bytes_acked = stats.bytes_acked;
      state->scheduled_interval_ms = sample_probe_interval(t, state, interval);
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
  if (!conn->path_probe_handshake_confirmed) {
    quicly_stats_t stats;
    if (quicly_get_stats(conn->quic, &stats) != 0 ||
        stats.handshake_confirmed_msec == UINT64_MAX)
      return INT64_MAX;
    conn->path_probe_handshake_confirmed = true;
  }

  uint32_t stby_interval =
      base_interval != 0 ? base_interval : QLINQ_STANDBY_PROBE_INTERVAL_MS;
  bool standby_due_failover = false;
  size_t standby_target = select_standby_probe_path(
      conn, stby_interval, now, request, &standby_due_failover);
  int64_t deadline = INT64_MAX;
  quicly_path_scheduler_t *scheduler = t->quic_ctx.path_scheduler;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    transport_probe_state_t *state = &conn->path_probes[path];
    bool is_standby = path < TRANSPORT_MAX_SEND_PATHS &&
                      transport_path_mask_test(&conn->standby_path_mask, path);
    if (is_standby && path != standby_target) {
      quicly_path_stats_t s_stats;
      if (quicly_get_path_stats(conn->quic, path, &s_stats) == 0 &&
          s_stats.validated && !s_stats.probe_only && !s_stats.abandoned) {
        if (!state->active || state->path_id != s_stats.path_id ||
            !transport_endpoint_equal(&state->local.sa, &s_stats.local.sa) ||
            !transport_endpoint_equal(&state->remote.sa, &s_stats.remote.sa)) {
          *state = (transport_probe_state_t){
              .local = s_stats.local,
              .remote = s_stats.remote,
              .bytes_acked = s_stats.bytes_acked,
              .path_id = s_stats.path_id,
              .scheduled_interval_ms =
                  sample_probe_interval(t, state, stby_interval),
              .next_at_ms = INT64_MAX,
              .active = true};
        } else {
          state->bytes_acked = s_stats.bytes_acked;
          state->next_at_ms = INT64_MAX;
        }
      } else {
        state->active = false;
      }
      continue;
    }
    if (!is_standby && base_interval == 0) {
      state->active = false;
      continue;
    }
    uint32_t interval =
        base_interval != 0 ? base_interval : QLINQ_STANDBY_PROBE_INTERVAL_MS;
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        !stats.validated || stats.probe_only || stats.abandoned ||
        !quicly_is_path_available(conn->quic, path) ||
        (scheduler && scheduler->is_path_eligible &&
         !scheduler->is_path_eligible(scheduler, conn->quic, path))) {
      state->active = false;
      continue;
    }

    /* A native index may be reused, or its address candidate may migrate.
     * Each incarnation receives a full idle interval before its first probe. */
    if (!state->active || state->path_id != stats.path_id ||
        !transport_endpoint_equal(&state->local.sa, &stats.local.sa) ||
        !transport_endpoint_equal(&state->remote.sa, &stats.remote.sa) ||
        state->next_at_ms == INT64_MAX) {
      bool keep_pair = state->active && state->path_id == stats.path_id &&
                       state->next_at_ms == INT64_MAX;
      bool pend = keep_pair ? state->antithetic_pending : false;
      uint32_t pnext = keep_pair ? state->antithetic_next_ms : 0U;
      *state = (transport_probe_state_t){.local = stats.local,
                                         .remote = stats.remote,
                                         .bytes_acked = stats.bytes_acked,
                                         .path_id = stats.path_id,
                                         .antithetic_pending = pend,
                                         .antithetic_next_ms = pnext,
                                         .active = true};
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
