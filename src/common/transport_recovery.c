#include "transport_recovery.h"

#include "transport_internal.h"
#include "transport_stream.h"

#include "quicly/sendstate.h"

#include <limits.h>
#include <string.h>

#define RECOVERY_CONTROL_RETRY_MS 25

static void conn_min_srtt_and_var_us(const transport_conn_t *conn,
                                     uint64_t *out_srtt_us,
                                     uint64_t *out_rtt_var_us) {
  uint64_t best_srtt = 0;
  uint64_t best_var = 0;
  uint64_t now_ns =
      (conn && conn->transport) ? transport_now_ns(conn->transport) : 0U;
  if (conn && conn->quic) {
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
      quicly_path_stats_t stats;
      if (!quicly_is_path_available(conn->quic, p) ||
          quicly_get_path_stats(conn->quic, p, &stats) != 0 ||
          transport_path_is_suspect(&stats))
        continue;
      uint64_t srtt = transport_effective_rx_true_rtt_us(&conn->rx_telemetry[p],
                                                         now_ns, &stats);
      uint64_t rvar = transport_path_rtt_var_us(&stats);
      if (srtt > 0 && (best_srtt == 0 || srtt < best_srtt)) {
        best_srtt = srtt;
        best_var = rvar;
      }
    }
    if (best_srtt == 0) {
      for (size_t p = 0; p < TRANSPORT_MAX_PATHS; p++) {
        if (!conn->paths[p].state_overridden ||
            conn->paths[p].state.l_ewma <= 0)
          continue;
        uint64_t srtt = fp_to_us(conn->paths[p].state.l_ewma) * 2U;
        if (srtt > 0 && (best_srtt == 0 || srtt < best_srtt)) {
          best_srtt = srtt;
          best_var = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
        }
      }
    }
  }
  if (out_srtt_us)
    *out_srtt_us = best_srtt;
  if (out_rtt_var_us)
    *out_rtt_var_us = best_var;
}

/* forward-path arrival skew across healthy paths recently carrying this track
 */
static uint64_t
conn_multipath_rx_skew_us(const transport_conn_t *conn,
                          const transport_subscription_state_t *sub_state,
                          uint64_t *out_max_rvar_us) {
  if (out_max_rvar_us)
    *out_max_rvar_us = 0;
  if (!conn || !conn->quic || !sub_state)
    return 0;
  uint64_t now_ns =
      conn->transport ? transport_now_ns(conn->transport) : UINT64_C(0);
  int64_t base_deltas[TRANSPORT_MAX_QUIC_PATHS];
  int64_t latest_deltas[TRANSPORT_MAX_QUIC_PATHS];
  size_t delta_count = 0;
  bool all_have_delta = true;
  uint64_t min_owd_us = UINT64_MAX;
  uint64_t max_owd_us = 0;
  bool all_have_rtt = true;
  uint64_t max_rvar_us = 0;
  size_t active_rx_paths = 0;

  for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
    uint64_t last_rx_ns = sub_state->path_fec_rx_ns[p];
    if (last_rx_ns == 0U)
      continue;
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, p) ||
        quicly_get_path_stats(conn->quic, p, &stats) != 0 ||
        transport_path_is_suspect(&stats) || stats.abandoned ||
        stats.probe_only)
      continue;
    uint64_t srtt_us = transport_effective_rx_true_rtt_us(
        &conn->rx_telemetry[p], now_ns, &stats);
    uint64_t min_rtt_us = transport_path_min_rtt_us(&stats);
    uint64_t active_window_ns = srtt_us > UINT64_C(125000)
                                    ? srtt_us * UINT64_C(4000)
                                    : UINT64_C(500000000);
    if (now_ns > last_rx_ns && now_ns - last_rx_ns > active_window_ns)
      continue;
    uint64_t delta_at_ns = conn->rx_telemetry[p].latest_rx_delta_at_ns;
    bool has_delta =
        delta_at_ns != 0U &&
        !(now_ns > delta_at_ns && now_ns - delta_at_ns > active_window_ns);
    bool has_rtt = (srtt_us != 0U || min_rtt_us != 0U);
    if (!has_delta && !has_rtt)
      continue;
    if (has_delta) {
      int64_t delta_ns = conn->rx_telemetry[p].latest_rx_delta_ns;
      int64_t base_delta_ns = delta_ns;
      (void)transport_owd_min_filter_current(&conn->rx_telemetry[p].owd_filter,
                                             now_ns, &base_delta_ns);
      if (base_delta_ns > delta_ns)
        base_delta_ns = delta_ns;
      base_deltas[delta_count] = base_delta_ns;
      latest_deltas[delta_count] = delta_ns;
      delta_count++;
    } else {
      all_have_delta = false;
    }
    if (has_rtt) {
      uint64_t base_owd_us = (min_rtt_us > 0U ? min_rtt_us : srtt_us) / 2U +
                             conn->rx_telemetry[p].latest_rel_owd_us;
      uint64_t srtt_owd_us = srtt_us / 2U;
      uint64_t est_owd_us =
          base_owd_us > srtt_owd_us ? base_owd_us : srtt_owd_us;
      if (est_owd_us < min_owd_us)
        min_owd_us = est_owd_us;
      if (est_owd_us > max_owd_us)
        max_owd_us = est_owd_us;
    } else {
      all_have_rtt = false;
    }
    uint64_t rvar_us = transport_path_rtt_var_us(&stats);
    if (rvar_us > max_rvar_us)
      max_rvar_us = rvar_us;
    active_rx_paths++;
  }

  if (active_rx_paths >= 1U && out_max_rvar_us)
    *out_max_rvar_us = max_rvar_us;
  if (active_rx_paths < 2U)
    return 0;
  uint64_t skew_us = 0;
  if (all_have_delta && delta_count >= 2U) {
    /* compare baselines against baselines and latest against latest so shared
     * latency shifts across all paths cancel out instead of inflating skew */
    int64_t min_base = base_deltas[0], max_base = base_deltas[0];
    int64_t min_latest = latest_deltas[0], max_latest = latest_deltas[0];
    for (size_t i = 1; i < delta_count; i++) {
      if (base_deltas[i] < min_base)
        min_base = base_deltas[i];
      if (base_deltas[i] > max_base)
        max_base = base_deltas[i];
      if (latest_deltas[i] < min_latest)
        min_latest = latest_deltas[i];
      if (latest_deltas[i] > max_latest)
        max_latest = latest_deltas[i];
    }
    uint64_t base_skew_ns =
        max_base > min_base ? (uint64_t)max_base - (uint64_t)min_base : 0U;
    uint64_t cur_skew_ns = max_latest > min_latest
                               ? (uint64_t)max_latest - (uint64_t)min_latest
                               : 0U;
    uint64_t skew_ns = base_skew_ns > cur_skew_ns ? base_skew_ns : cur_skew_ns;
    if (skew_ns == 0U)
      return 0;
    skew_us = skew_ns / UINT64_C(1000);
  } else if (all_have_rtt) {
    if (max_owd_us <= min_owd_us)
      return 0;
    skew_us = max_owd_us - min_owd_us;
  } else {
    return 0;
  }
  return skew_us > QLINQ_FEC_MULTIPATH_SKEW_MAX_DELAY_US
             ? QLINQ_FEC_MULTIPATH_SKEW_MAX_DELAY_US
             : skew_us;
}

static int64_t
fast_gap_nack_delay_ms(const transport_conn_t *conn,
                       const transport_subscription_state_t *sub_state) {
  uint64_t srtt_us = 0, rvar_us = 0, mp_rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  uint64_t skew_us = conn_multipath_rx_skew_us(conn, sub_state, &mp_rvar_us);
  if (mp_rvar_us > rvar_us)
    rvar_us = mp_rvar_us;
  uint64_t fast_us = rvar_us != 0 ? rvar_us : QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
  if (fast_us < QLINQ_FEC_FAST_NACK_MIN_DELAY_US)
    fast_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
  if (fast_us > QLINQ_FEC_FAST_NACK_MAX_DELAY_US)
    fast_us = QLINQ_FEC_FAST_NACK_MAX_DELAY_US;
  fast_us += skew_us;
  return (int64_t)((fast_us + UINT64_C(999)) / UINT64_C(1000));
}

int64_t transport_recovery_fast_gap_delay_ms(const transport_conn_t *conn,
                                             uint8_t alias) {
  const transport_subscription_state_t *sub_state =
      conn ? transport_subscriptions_get_state(&conn->receive_subscriptions,
                                               alias)
           : NULL;
  return fast_gap_nack_delay_ms(conn, sub_state);
}

static int64_t retry_nack_delay_ms(const transport_conn_t *conn) {
  uint64_t srtt_us = 0, rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  int64_t srtt_ms = (int64_t)((srtt_us + UINT64_C(999)) / UINT64_C(1000));
  return srtt_ms > QLINQ_FEC_NACK_DELAY_MS ? srtt_ms : QLINQ_FEC_NACK_DELAY_MS;
}

static int64_t assembler_nack_ref_ms(const frame_assembler_t *assembler) {
  if (assembler->nack_sent)
    return assembler->last_nack_time_ms;
  if (assembler->gap_opened && assembler->gap_opened_at_ms != 0)
    return assembler->gap_opened_at_ms;
  if (assembler->last_activity_time_ms != 0)
    return assembler->last_activity_time_ms;
  return assembler->first_symbol_time_ms;
}

static int64_t assembler_nack_delay_ms(const transport_conn_t *conn,
                                       const frame_assembler_t *assembler) {
  if (assembler->nack_sent)
    return retry_nack_delay_ms(conn);
  const transport_subscription_state_t *sub_state =
      conn ? transport_subscriptions_get_state(&conn->receive_subscriptions,
                                               assembler->track_id)
           : NULL;
  int64_t fast_ms = fast_gap_nack_delay_ms(conn, sub_state);
  if (assembler->gap_opened)
    return fast_ms;
  return fast_ms > QLINQ_FEC_NACK_DELAY_MS ? fast_ms : QLINQ_FEC_NACK_DELAY_MS;
}

static int64_t
gap_slot_nack_delay_ms(const transport_conn_t *conn,
                       const transport_subscription_state_t *sub_state,
                       const transport_group_gap_slot_t *gslot) {
  if (gslot->detected_at_ms == gslot->first_missing_at_ms)
    return gslot->pending_datagram_gap ? fast_gap_nack_delay_ms(conn, sub_state)
                                       : QLINQ_FEC_NACK_DELAY_MS;
  return retry_nack_delay_ms(conn);
}

static int64_t assembler_default_max_age_ms(const transport_t *t) {
  int64_t idle_timeout = (int64_t)t->fec_assembler_timeout_ms;
  return idle_timeout > INT64_MAX / (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR
             ? INT64_MAX
             : idle_timeout * (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR;
}

static int64_t ns_to_ms_ceil_clamped(uint64_t ns) {
  uint64_t ms_u = ns > UINT64_MAX - UINT64_C(999999)
                      ? UINT64_MAX / UINT64_C(1000000)
                      : (ns + UINT64_C(999999)) / UINT64_C(1000000);
  return ms_u > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)ms_u;
}

bool transport_recovery_deadline_rem_us_viable(const transport_conn_t *conn,
                                               uint64_t rem_us) {
  uint64_t srtt_us = 0, rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  return rem_us > srtt_us + QLINQ_DEADLINE_DECODE_MARGIN_US;
}

static bool assembler_nack_viable(const transport_conn_t *conn,
                                  const transport_track_profile_t *profile,
                                  const frame_assembler_t *assembler,
                                  uint64_t now_ns) {
  if (!assembler || assembler->playout_unlimited)
    return true;
  uint64_t exp_ns = 0;
  if (assembler->has_playout_deadline) {
    exp_ns = assembler->playout_expires_ns;
  } else if (profile && profile->policy.enabled &&
             profile->policy.max_object_age_ms != 0) {
    uint64_t first_ms = assembler->first_symbol_time_ms > 0
                            ? (uint64_t)assembler->first_symbol_time_ms
                            : 0U;
    uint64_t start_ns = assembler->first_symbol_time_ns != 0
                            ? assembler->first_symbol_time_ns
                            : first_ms * UINT64_C(1000000);
    uint64_t age_ns =
        (uint64_t)profile->policy.max_object_age_ms * UINT64_C(1000000);
    exp_ns = start_ns > UINT64_MAX - age_ns ? UINT64_MAX : start_ns + age_ns;
  } else {
    return true;
  }
  if (now_ns >= exp_ns)
    return false;
  return transport_recovery_deadline_rem_us_viable(conn, (exp_ns - now_ns) /
                                                             UINT64_C(1000));
}

static bool whole_object_nack_viable(const transport_conn_t *conn,
                                     const transport_track_profile_t *profile,
                                     int64_t created_ms, int64_t now_ms) {
  if (!profile || !profile->policy.enabled ||
      profile->policy.max_object_age_ms == 0)
    return true;
  int64_t elapsed_ms = now_ms > created_ms ? now_ms - created_ms : 0;
  if ((uint64_t)elapsed_ms >= profile->policy.max_object_age_ms)
    return false;
  uint64_t rem_us = (profile->policy.max_object_age_ms - (uint64_t)elapsed_ms) *
                    UINT64_C(1000);
  return transport_recovery_deadline_rem_us_viable(conn, rem_us);
}

static inline void missing_set32_clear_bit(transport_missing_set32_t *set,
                                           uint64_t base, uint64_t limit,
                                           uint64_t object_id) {
  if (set->mask != 0 && object_id >= base && object_id <= limit &&
      object_id - base < 32U)
    set->mask &= ~(UINT32_C(1) << (uint32_t)(object_id - base));
}

static void missing_set32_set_bit_deadline(transport_missing_set32_t *set,
                                           uint32_t bit, bool unlimited,
                                           uint64_t expires_at_ns) {
  uint32_t m = UINT32_C(1) << bit;
  if ((set->has_deadline_mask & m) != 0)
    return;
  set->has_deadline_mask |= m;
  if (unlimited)
    set->unlimited_mask |= m;
  else
    set->unlimited_mask &= ~m;
  set->expires_at_ns[bit] = unlimited ? 0U : expires_at_ns;
}

static void missing_set32_note_deadline(transport_missing_set32_t *set,
                                        uint64_t base, uint64_t limit,
                                        uint64_t object_id, bool unlimited,
                                        uint64_t expires_at_ns) {
  if (object_id >= base && object_id <= limit && object_id - base < 32U)
    missing_set32_set_bit_deadline(set, (uint32_t)(object_id - base), unlimited,
                                   expires_at_ns);
}

static bool missing_set32_lookup_deadline(const transport_missing_set32_t *set,
                                          uint64_t base, uint64_t limit,
                                          uint64_t object_id,
                                          bool *out_unlimited,
                                          uint64_t *out_expires_ns) {
  if (object_id < base || object_id > limit || object_id - base >= 32U)
    return false;
  uint32_t bit = (uint32_t)(object_id - base);
  if ((set->has_deadline_mask & (UINT32_C(1) << bit)) == 0)
    return false;
  if (out_unlimited)
    *out_unlimited = (set->unlimited_mask & (UINT32_C(1) << bit)) != 0;
  if (out_expires_ns)
    *out_expires_ns = set->expires_at_ns[bit];
  return true;
}

static bool
lookup_missing_object_deadline(const transport_object_gap_state_t *gap,
                               const transport_dedup_horizon_t *dedup,
                               uint64_t group_id, uint64_t object_id,
                               bool *out_unlimited, uint64_t *out_expires_ns) {
  if (out_unlimited)
    *out_unlimited = false;
  if (out_expires_ns)
    *out_expires_ns = 0;
  if (gap) {
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w = &gap->recovery_windows[i];
      if (!w->active || w->group_id != group_id ||
          object_id < w->first_object_id || object_id > w->final_object_id)
        continue;
      if (missing_set32_lookup_deadline(&w->missing, w->first_object_id,
                                        w->final_object_id, object_id,
                                        out_unlimited, out_expires_ns))
        return true;
      break;
    }
    const transport_group_gap_slot_t *gslot =
        transport_gap_find_slot_const(gap, group_id);
    if (gslot && gslot->pending.mask != 0 &&
        missing_set32_lookup_deadline(&gslot->pending, gslot->pending_base,
                                      UINT64_MAX, object_id, out_unlimited,
                                      out_expires_ns))
      return true;
  }
  return dedup &&
         transport_dedup_lookup_frontier_deadline(
             dedup, group_id, object_id, out_unlimited, out_expires_ns);
}

static bool missing_object_nack_viable(const transport_conn_t *conn,
                                       const transport_object_gap_state_t *gap,
                                       const transport_dedup_horizon_t *dedup,
                                       const transport_track_profile_t *profile,
                                       uint64_t group_id, uint64_t object_id,
                                       int64_t created_ms, int64_t now_ms,
                                       uint64_t now_ns) {
  bool f_unlim = false;
  uint64_t f_exp_ns = 0;
  if (lookup_missing_object_deadline(gap, dedup, group_id, object_id, &f_unlim,
                                     &f_exp_ns)) {
    if (f_unlim)
      return true;
    if (now_ns >= f_exp_ns)
      return false;
    return transport_recovery_deadline_rem_us_viable(conn, (f_exp_ns - now_ns) /
                                                               UINT64_C(1000));
  }
  return whole_object_nack_viable(conn, profile, created_ms, now_ms);
}

static uint64_t conn_measured_pps(const transport_conn_t *c) {
  if (!c || !c->quic || quicly_get_state(c->quic) >= QUICLY_STATE_CLOSING)
    return 0;
  uint64_t rx_pps = 0;
  if (c->receive) {
    uint64_t rx_bps = c->receive->assembler_rx_rate;
    if (rx_bps == 0 && c->receive->assembler_rx_window_bytes >= 8192U)
      rx_bps = (uint64_t)c->receive->assembler_rx_window_bytes * UINT64_C(1000);
    rx_pps = rx_bps / UINT64_C(1000);
  }
  uint64_t tx_pps = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (c->native_paths[p].state.initialized &&
        c->native_paths[p].state.b_ewma > 0) {
      int64_t sym_rate = FP_TO_INT(c->native_paths[p].state.b_ewma);
      if (sym_rate > 0)
        tx_pps += (uint64_t)sym_rate;
      continue;
    }
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(c->quic, p) ||
        quicly_get_path_stats(c->quic, p, &stats) != 0 ||
        transport_path_is_suspect(&stats) || stats.sent < 32U)
      continue;
    uint64_t srtt_us = transport_path_smoothed_rtt_us(&stats);
    if (srtt_us == 0)
      srtt_us = UINT64_C(20000);
    uint64_t bdp_bps = ((uint64_t)stats.cwnd * UINT64_C(1000000)) / srtt_us;
    tx_pps += bdp_bps / UINT64_C(1200);
  }
  for (size_t p = 0; p < TRANSPORT_MAX_PATHS; p++) {
    if (c->paths[p].state_overridden && c->paths[p].state.initialized &&
        c->paths[p].state.b_ewma > 0) {
      int64_t sym_rate = FP_TO_INT(c->paths[p].state.b_ewma);
      if (sym_rate > 0)
        tx_pps += (uint64_t)sym_rate;
    }
  }
  return rx_pps > tx_pps ? rx_pps : tx_pps;
}

size_t transport_effective_repair_limit(const transport_t *t,
                                        const transport_conn_t *conn,
                                        uint8_t kind) {
  if (!t)
    return 0;
  size_t base = 0;
  bool auto_enabled = false;
  size_t max_cap = 4096U;
  if (kind == QLINQ_LIMITER_PEER_REPAIR) {
    base = t->limits.max_repair_requests_per_second;
    auto_enabled = t->auto_repair_request_limit &&
                   base == t->configured_repair_request_limit;
    max_cap = 2048U;
  } else if (kind == QLINQ_LIMITER_AGGREGATE_NACK) {
    base = t->limits.max_aggregate_nack_requests_per_second;
    auto_enabled = t->auto_aggregate_nack_limit &&
                   base == t->configured_aggregate_nack_limit;
  } else {
    base = t->limits.max_aggregate_repair_requests_per_second;
    auto_enabled = t->auto_aggregate_repair_limit &&
                   base == t->configured_aggregate_repair_limit;
  }
  if (!auto_enabled)
    return base;

  uint64_t total_pps = 0;
  if (conn) {
    total_pps = conn_measured_pps(conn);
  } else {
    size_t count = transport_connection_count((transport_t *)t);
    for (size_t i = 0; i < count; i++)
      total_pps +=
          conn_measured_pps(transport_connection_at((transport_t *)t, i));
  }
  if (total_pps == 0)
    return base;
  uint64_t scaled = total_pps / UINT64_C(2);
  if (scaled <= (uint64_t)base)
    return base;
  return scaled > (uint64_t)max_cap ? max_cap : (size_t)scaled;
}

static bool history_bitmap_contains(const transport_history_bitmap_t *h,
                                    uint64_t object_id) {
  if (!h || !h->initialized || object_id > h->largest)
    return false;
  uint64_t distance = h->largest - object_id;
  return distance < QLINQ_RECOVERY_HISTORY_OBJECTS &&
         (h->mask[distance / 64U] & (UINT64_C(1) << (distance % 64U))) != 0;
}

static bool gap_slot_is_terminal(const transport_group_gap_slot_t *slot,
                                 uint64_t object_id) {
  return slot && (history_bitmap_contains(&slot->delivered, object_id) ||
                  history_bitmap_contains(&slot->retired, object_id));
}

bool transport_recovery_was_delivered(const transport_object_gap_state_t *state,
                                      uint64_t object_id) {
  const transport_group_gap_slot_t *s = transport_gap_active_slot_const(state);
  return s && history_bitmap_contains(&s->delivered, object_id);
}

bool transport_recovery_was_retired(const transport_object_gap_state_t *state,
                                    uint64_t object_id) {
  const transport_group_gap_slot_t *s = transport_gap_active_slot_const(state);
  return s && history_bitmap_contains(&s->retired, object_id);
}

static transport_group_gap_slot_t *
sync_gap_group(transport_object_gap_state_t *state, uint64_t group_id) {
  if (!state)
    return NULL;
  transport_group_gap_slot_t *cur = transport_gap_active_slot(state);
  if (!transport_gap_slot_in_use(cur)) {
    cur->active = true;
    cur->group_id = group_id;
    return cur;
  }
  if (group_id == cur->group_id)
    return cur;

  uint8_t next_idx = (state->active_slot ^ 1U) & 1U;
  if (group_id < cur->group_id) {
    transport_group_gap_slot_t *prev = &state->groups[next_idx];
    if (transport_gap_slot_in_use(prev)) {
      if (group_id < prev->group_id)
        return NULL;
      if (group_id == prev->group_id)
        return prev;
    }
    memset(prev, 0, sizeof(*prev));
    prev->active = true;
    prev->group_id = group_id;
    return prev;
  }
  transport_group_gap_slot_t *next = &state->groups[next_idx];
  memset(next, 0, sizeof(*next));
  next->active = true;
  next->group_id = group_id;
  state->active_slot = next_idx;
  return next;
}

bool transport_recovery_is_terminal(const transport_object_gap_state_t *state,
                                    uint64_t group_id, uint64_t object_id) {
  if (!state)
    return false;
  bool in_missing_window = false;
  if (transport_gap_has_active_windows(state)) {
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *window = &state->recovery_windows[i];
      if (window->active && window->group_id == group_id &&
          object_id >= window->first_object_id &&
          object_id <= window->final_object_id) {
        uint32_t bit = (uint32_t)(object_id - window->first_object_id);
        if ((window->missing.mask & (UINT32_C(1) << bit)) == 0)
          return true;
        in_missing_window = true;
      }
    }
  }
  if (!in_missing_window && state->baseline_initialized &&
      (group_id < state->baseline_group_id ||
       (state->baseline_group_id == group_id &&
        object_id <= state->baseline_object_id)))
    return true;
  if (!in_missing_window) {
    bool found_gc = false;
    for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
      const transport_group_checkpoint_t *gc = &state->group_checkpoints[i];
      if (gc->active && gc->group_id == group_id) {
        found_gc = true;
        if (gc->acked_initialized && object_id <= gc->acked_object_id)
          return true;
        break;
      }
    }
    if (!found_gc && state->acked_initialized) {
      if (state->acked_group_id == group_id &&
          object_id <= state->acked_object_id)
        return true;
      if (group_id < state->acked_group_id &&
          (state->group_checkpoint_evicted || !state->checkpoint_initialized))
        return true;
    }
  }
  const transport_group_gap_slot_t *gslot =
      transport_gap_find_slot_const(state, group_id);
  return gslot && gap_slot_is_terminal(gslot, object_id);
}

static void
shift_terminal_bitmap(uint64_t mask[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U],
                      uint64_t distance) {
  uint64_t shifted[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U] = {0};
  if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS) {
    size_t word_shift = (size_t)(distance / 64U);
    unsigned bit_shift = (unsigned)(distance % 64U);
    for (size_t dst = QLINQ_RECOVERY_HISTORY_OBJECTS / 64U; dst-- > 0;) {
      if (dst < word_shift)
        continue;
      size_t src = dst - word_shift;
      shifted[dst] = mask[src] << bit_shift;
      if (bit_shift != 0 && src > 0)
        shifted[dst] |= mask[src - 1U] >> (64U - bit_shift);
    }
  }
  memcpy(mask, shifted, sizeof(shifted));
}

static void history_bitmap_mark(transport_history_bitmap_t *h,
                                uint64_t object_id) {
  if (!h->initialized) {
    h->initialized = true;
    h->largest = object_id;
    h->mask[0] = 1U;
    return;
  }
  if (object_id > h->largest) {
    shift_terminal_bitmap(h->mask, object_id - h->largest);
    h->mask[0] |= 1U;
    h->largest = object_id;
  } else {
    uint64_t distance = h->largest - object_id;
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS)
      h->mask[distance / 64U] |= UINT64_C(1) << (distance % 64U);
  }
}

static const transport_group_horizon_t *
find_group_horizon_const(const transport_dedup_horizon_t *horizon,
                         uint64_t group_id) {
  for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
    if (horizon->groups[i].active && horizon->groups[i].group_id == group_id)
      return &horizon->groups[i];
  }
  return NULL;
}

static transport_group_horizon_t *
get_or_open_group_horizon(transport_dedup_horizon_t *horizon,
                          uint64_t group_id) {
  if (!horizon)
    return NULL;
  if (group_id < horizon->min_active_group_id)
    return NULL;
  /* Group IDs can skip. Retain the two newest observed groups even when
   * a reliable frontier overtakes an earlier group's source datagrams. */
  size_t replace = 0;
  for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
    if (horizon->groups[i].active && horizon->groups[i].group_id == group_id)
      return &horizon->groups[i];
    if (!horizon->groups[i].active ||
        (horizon->groups[replace].active &&
         horizon->groups[i].group_id < horizon->groups[replace].group_id))
      replace = i;
  }
  const transport_group_horizon_t *other = &horizon->groups[replace ^ 1U];
  if (other->active)
    horizon->min_active_group_id =
        group_id < other->group_id ? group_id : other->group_id;
  horizon->initialized = true;
  memset(&horizon->groups[replace], 0, sizeof(horizon->groups[replace]));
  horizon->groups[replace].active = true;
  horizon->groups[replace].group_id = group_id;
  return &horizon->groups[replace];
}

bool transport_dedup_should_drop(const transport_dedup_horizon_t *horizon,
                                 uint64_t group_id, uint64_t object_id) {
  if (!horizon || !horizon->initialized)
    return false;
  if (group_id < horizon->min_active_group_id)
    return true;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (!gh)
    return false;
  if (!gh->object_initialized || object_id > gh->max_object_id)
    return false;
  uint64_t distance = gh->max_object_id - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return true;
  return (gh->terminal_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

void transport_dedup_observe(transport_dedup_horizon_t *horizon,
                             uint64_t group_id, uint64_t object_id) {
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (!gh)
    return;
  if (!gh->object_initialized) {
    gh->object_initialized = true;
    gh->max_object_id = object_id;
    return;
  }
  if (object_id > gh->max_object_id) {
    uint64_t advance = object_id - gh->max_object_id;
    shift_terminal_bitmap(gh->terminal_mask, advance);
    /* Object IDs in the live horizon occupy distinct slots. Clear only
     * slots recycled by this advance before updating the high watermark. */
    if (advance >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
      memset(gh->meta, 0, sizeof(gh->meta));
    } else {
      size_t start = (gh->max_object_id + 1U) % QLINQ_RECOVERY_HISTORY_OBJECTS;
      size_t first = QLINQ_RECOVERY_HISTORY_OBJECTS - start;
      if (first > advance)
        first = (size_t)advance;
      memset(gh->meta + start, 0, first * sizeof(*gh->meta));
      memset(gh->meta, 0, (advance - first) * sizeof(*gh->meta));
    }
    gh->max_object_id = object_id;
  }
}

void transport_dedup_mark_terminal(transport_dedup_horizon_t *horizon,
                                   uint64_t group_id, uint64_t object_id) {
  if (!horizon)
    return;
  transport_dedup_observe(horizon, group_id, object_id);
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (gh && gh->object_initialized && object_id <= gh->max_object_id) {
    uint64_t distance = gh->max_object_id - object_id;
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS) {
      gh->terminal_mask[distance / 64U] |= UINT64_C(1) << (distance % 64U);
      gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS] =
          (transport_horizon_frontier_t){0};
    }
  }
  if (horizon->partial_active_mask != 0) {
    for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
      if (horizon->partial[i].active &&
          horizon->partial[i].group_id == group_id &&
          horizon->partial[i].object_id == object_id) {
        memset(&horizon->partial[i], 0, sizeof(horizon->partial[i]));
        horizon->partial_active_mask &= ~(UINT64_C(1) << i);
      }
    }
  }
}

bool transport_dedup_save_partial(transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, uint64_t object_id,
                                  const bool *delivered_mask, uint16_t count,
                                  uint64_t *displaced_group_id,
                                  uint64_t *displaced_object_id) {
  if (displaced_group_id)
    *displaced_group_id = 0;
  if (displaced_object_id)
    *displaced_object_id = 0;
  if (!horizon || !delivered_mask || count == 0)
    return false;
  uint16_t max_bits = (uint16_t)(QLINQ_DEDUP_PARTIAL_WORDS * 64U);
  if (count > max_bits) {
    for (uint16_t i = max_bits; i < count; i++) {
      if (delivered_mask[i]) {
        transport_dedup_mark_terminal(horizon, group_id, object_id);
        if (displaced_group_id)
          *displaced_group_id = group_id;
        if (displaced_object_id)
          *displaced_object_id = object_id;
        return true;
      }
    }
  }
  uint64_t words[QLINQ_DEDUP_PARTIAL_WORDS] = {0};
  bool any = false;
  uint16_t limit = count < max_bits ? count : max_bits;
  for (uint16_t i = 0; i < limit; i++) {
    if (delivered_mask[i]) {
      words[i / 64U] |= UINT64_C(1) << (i % 64U);
      any = true;
    }
  }
  if (!any)
    return false;
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (horizon->partial[i].active &&
        horizon->partial[i].group_id == group_id &&
        horizon->partial[i].object_id == object_id) {
      for (size_t w = 0; w < QLINQ_DEDUP_PARTIAL_WORDS; w++)
        horizon->partial[i].delivered_mask[w] |= words[w];
      return false;
    }
  }
  for (size_t off = 0; off < QLINQ_DEDUP_PARTIAL_SLOTS; off++) {
    size_t idx = (horizon->partial_cursor + off) % QLINQ_DEDUP_PARTIAL_SLOTS;
    if (!horizon->partial[idx].active ||
        (horizon->initialized &&
         horizon->partial[idx].group_id < horizon->min_active_group_id)) {
      horizon->partial_cursor = (idx + 1U) % QLINQ_DEDUP_PARTIAL_SLOTS;
      horizon->partial[idx].active = true;
      horizon->partial_active_mask |= UINT64_C(1) << idx;
      horizon->partial[idx].group_id = group_id;
      horizon->partial[idx].object_id = object_id;
      memcpy(horizon->partial[idx].delivered_mask, words, sizeof(words));
      return false;
    }
  }
  size_t slot = horizon->partial_cursor % QLINQ_DEDUP_PARTIAL_SLOTS;
  uint64_t old_group = horizon->partial[slot].group_id;
  uint64_t old_object = horizon->partial[slot].object_id;
  memset(&horizon->partial[slot], 0, sizeof(horizon->partial[slot]));
  horizon->partial_active_mask &= ~(UINT64_C(1) << slot);
  /* promote displaced partial object to terminal so late repair never
   * re-emits records that were already delivered early */
  transport_dedup_mark_terminal(horizon, old_group, old_object);
  horizon->partial_cursor = (slot + 1U) % QLINQ_DEDUP_PARTIAL_SLOTS;
  horizon->partial[slot].active = true;
  horizon->partial_active_mask |= UINT64_C(1) << slot;
  horizon->partial[slot].group_id = group_id;
  horizon->partial[slot].object_id = object_id;
  memcpy(horizon->partial[slot].delivered_mask, words, sizeof(words));
  if (displaced_group_id)
    *displaced_group_id = old_group;
  if (displaced_object_id)
    *displaced_object_id = old_object;
  return true;
}

bool transport_dedup_load_partial(const transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, uint64_t object_id,
                                  bool *delivered_mask, uint16_t capacity) {
  if (!horizon || !delivered_mask || capacity == 0 ||
      horizon->partial_active_mask == 0)
    return false;
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (horizon->partial[i].active &&
        horizon->partial[i].group_id == group_id &&
        horizon->partial[i].object_id == object_id) {
      uint16_t max_bits = (uint16_t)(QLINQ_DEDUP_PARTIAL_WORDS * 64U);
      uint16_t limit = capacity < max_bits ? capacity : max_bits;
      for (uint16_t b = 0; b < limit; b++) {
        if ((horizon->partial[i].delivered_mask[b / 64U] &
             (UINT64_C(1) << (b % 64U))) != 0)
          delivered_mask[b] = true;
      }
      return true;
    }
  }
  return false;
}

uint16_t transport_dedup_partial_span(const transport_dedup_horizon_t *horizon,
                                      uint64_t group_id, uint64_t object_id) {
  if (!horizon || horizon->partial_active_mask == 0)
    return 0;
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (!horizon->partial[i].active ||
        horizon->partial[i].group_id != group_id ||
        horizon->partial[i].object_id != object_id)
      continue;
    for (size_t w = QLINQ_DEDUP_PARTIAL_WORDS; w-- > 0;) {
      uint64_t word = horizon->partial[i].delivered_mask[w];
      if (word == 0)
        continue;
      for (unsigned b = 64U; b-- > 0;) {
        if ((word & (UINT64_C(1) << b)) != 0)
          return (uint16_t)(w * 64U + b + 1U);
      }
    }
    return 0;
  }
  return 0;
}

void transport_dedup_note_control_group(transport_dedup_horizon_t *horizon,
                                        uint64_t group_id,
                                        uint64_t max_object_id,
                                        bool group_closed) {
  if (!horizon)
    return;
  transport_dedup_observe(horizon, group_id, max_object_id);
  if (!horizon->control_group_initialized ||
      group_id > horizon->max_control_group_id) {
    if (horizon->control_group_initialized) {
      for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
        transport_group_horizon_t *g = &horizon->groups[i];
        if (g->active && group_id > 1U && g->group_id < group_id - 1U &&
            !g->group_closed) {
          g->group_closed = true;
          g->final_object_id = g->object_initialized ? g->max_object_id : 0;
        }
      }
    }
    horizon->control_group_initialized = true;
    horizon->max_control_group_id = group_id;
  }
  if (group_closed) {
    transport_group_horizon_t *gh =
        get_or_open_group_horizon(horizon, group_id);
    if (gh) {
      if (!gh->group_closed || max_object_id > gh->final_object_id)
        gh->final_object_id = max_object_id;
      gh->group_closed = true;
    }
  } else if (horizon->control_group_initialized &&
             horizon->max_control_group_id > 1U &&
             group_id < horizon->max_control_group_id - 1U) {
    transport_group_horizon_t *gh =
        get_or_open_group_horizon(horizon, group_id);
    if (gh) {
      if (!gh->group_closed || max_object_id > gh->final_object_id)
        gh->final_object_id = max_object_id;
      gh->group_closed = true;
    }
  }
}

static void note_frontier_deadline(transport_horizon_frontier_t *meta,
                                   bool unlimited, uint64_t expires_at_ns) {
  if (!meta->has_deadline_info) {
    meta->has_deadline_info = true;
    meta->deadline_unlimited = unlimited;
    meta->expires_at_ns = unlimited ? 0U : expires_at_ns;
  }
}

bool transport_dedup_remember_frontier_ex(transport_dedup_horizon_t *horizon,
                                          uint64_t group_id, uint64_t object_id,
                                          uint16_t final_k, bool group_end,
                                          bool has_deadline_info,
                                          bool deadline_unlimited,
                                          uint64_t expires_at_ns) {
  (void)group_end;
  if (!horizon || final_k == 0 || final_k > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return false;
  transport_dedup_observe(horizon, group_id, object_id);
  if (transport_dedup_should_drop(horizon, group_id, object_id))
    return true;
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (gh) {
    transport_horizon_frontier_t *meta =
        &gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS];
    if (meta->final_k != 0 && meta->final_k != final_k)
      return false;
    meta->final_k = final_k;
    if (has_deadline_info)
      note_frontier_deadline(meta, deadline_unlimited, expires_at_ns);
  }
  return true;
}

bool transport_dedup_remember_frontier(transport_dedup_horizon_t *horizon,
                                       uint64_t group_id, uint64_t object_id,
                                       uint16_t final_k, bool group_end) {
  return transport_dedup_remember_frontier_ex(
      horizon, group_id, object_id, final_k, group_end, false, false, 0);
}

static const transport_horizon_frontier_t *
lookup_frontier(const transport_dedup_horizon_t *horizon, uint64_t group_id,
                uint64_t object_id) {
  if (!horizon || group_id < horizon->min_active_group_id)
    return NULL;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (!gh || !gh->object_initialized || object_id > gh->max_object_id ||
      gh->max_object_id - object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return NULL;
  return &gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS];
}

uint16_t
transport_dedup_lookup_frontier(const transport_dedup_horizon_t *horizon,
                                uint64_t group_id, uint64_t object_id) {
  const transport_horizon_frontier_t *meta =
      lookup_frontier(horizon, group_id, object_id);
  return meta ? meta->final_k : 0;
}

bool transport_dedup_lookup_frontier_deadline(
    const transport_dedup_horizon_t *horizon, uint64_t group_id,
    uint64_t object_id, bool *out_unlimited, uint64_t *out_expires_ns) {
  const transport_horizon_frontier_t *meta =
      lookup_frontier(horizon, group_id, object_id);
  if (out_unlimited)
    *out_unlimited = meta && meta->deadline_unlimited;
  if (out_expires_ns)
    *out_expires_ns = meta ? meta->expires_at_ns : 0U;
  return meta && meta->has_deadline_info;
}

bool transport_dedup_group_status(const transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, bool *has_max_object,
                                  uint64_t *max_object_id, bool *group_closed,
                                  uint64_t *final_object_id) {
  if (has_max_object)
    *has_max_object = false;
  if (max_object_id)
    *max_object_id = 0;
  if (group_closed)
    *group_closed = false;
  if (final_object_id)
    *final_object_id = 0;
  if (!horizon || !horizon->initialized)
    return false;
  if (group_id < horizon->min_active_group_id) {
    if (group_closed)
      *group_closed = true;
    return true;
  }
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  bool closed = (horizon->control_group_initialized &&
                 horizon->max_control_group_id > group_id) ||
                (gh && gh->group_closed);
  if (gh && gh->object_initialized) {
    if (has_max_object)
      *has_max_object = true;
    if (max_object_id)
      *max_object_id = gh->max_object_id;
  }
  if (closed) {
    if (group_closed)
      *group_closed = true;
    if (final_object_id) {
      *final_object_id =
          (gh && gh->group_closed)
              ? gh->final_object_id
              : ((gh && gh->object_initialized) ? gh->max_object_id : 0);
    }
  }
  return gh != NULL || closed;
}

static bool send_retirement(transport_conn_t *conn, uint8_t type, uint8_t alias,
                            uint64_t group_id, uint64_t object_id) {
  if (!conn || !conn->stream ||
      !(conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  qlinq_wire_object_retire_t retire = {alias, group_id, object_id};
  uint8_t payload[QLINQ_WIRE_OBJECT_RETIRE_SIZE];
  if (qlinq_wire_encode_object_retire(payload, sizeof(payload), &retire) !=
      QLINQ_WIRE_OK)
    return false;
  if (transport_stream_has_retained_frame(conn->stream, type, payload,
                                          sizeof(payload)))
    return true;
  return transport_stream_can_accept(
             conn->stream, QLINQ_WIRE_FRAME_HEADER_SIZE + sizeof(payload),
             false) &&
         transport_stream_write_frame(conn->stream, type, payload,
                                      sizeof(payload));
}

bool transport_recovery_send_retire(transport_conn_t *conn, uint8_t alias,
                                    uint64_t group_id, uint64_t object_id) {
  return send_retirement(conn, QLINQ_WIRE_OBJECT_RETIRE, alias, group_id,
                         object_id);
}

static transport_group_checkpoint_t *
find_group_checkpoint(transport_object_gap_state_t *state, uint64_t group_id);
static void record_group_checkpoint(transport_object_gap_state_t *state,
                                    uint64_t group_id,
                                    uint64_t final_object_id);

static void record_acked_watermark(transport_object_gap_state_t *state,
                                   uint64_t group_id,
                                   uint64_t final_object_id) {
  if (!state)
    return;
  transport_group_checkpoint_t *gc = find_group_checkpoint(state, group_id);
  if (!gc) {
    record_group_checkpoint(state, group_id, final_object_id);
    gc = find_group_checkpoint(state, group_id);
  }
  if (gc && (!gc->acked_initialized || final_object_id > gc->acked_object_id)) {
    gc->acked_initialized = true;
    gc->acked_object_id = final_object_id;
  }
  if (!state->acked_initialized || group_id > state->acked_group_id ||
      (group_id == state->acked_group_id &&
       final_object_id > state->acked_object_id)) {
    state->acked_initialized = true;
    state->acked_group_id = group_id;
    state->acked_object_id = final_object_id;
  }
}

static bool send_checkpoint_ack(transport_conn_t *conn, uint8_t alias,
                                uint64_t group_id, uint64_t final_object_id) {
  if (!conn ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0 ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  if (!transport_stream_write_track_checkpoint_ack_frame(
          conn->stream, alias, group_id, final_object_id))
    return false;
  conn->transport->stats.ep.recovery_checkpoint_acks_sent++;
  record_acked_watermark(transport_object_gap(conn, alias), group_id,
                         final_object_id);
  return true;
}

static bool send_or_defer_checkpoint_ack(transport_conn_t *conn, uint8_t alias,
                                         uint64_t group_id,
                                         uint64_t final_object_id) {
  if (!conn ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0 ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  if (!state)
    return false;
  if (!transport_stream_can_accept(conn->stream,
                                   QLINQ_WIRE_FRAME_HEADER_SIZE +
                                       QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
                                   false)) {
    if (!state->ack_pending || group_id > state->pending_ack_group_id ||
        (group_id == state->pending_ack_group_id &&
         final_object_id >= state->pending_ack_object_id)) {
      state->ack_pending = true;
      state->pending_ack_group_id = group_id;
      state->pending_ack_object_id = final_object_id;
    }
    record_acked_watermark(state, group_id, final_object_id);
    return true;
  }
  if (!send_checkpoint_ack(conn, alias, group_id, final_object_id))
    return false;
  if (state->ack_pending && state->pending_ack_group_id == group_id &&
      state->pending_ack_object_id <= final_object_id)
    state->ack_pending = false;
  return true;
}

static transport_recovery_window_t *
find_recovery_window(transport_object_gap_state_t *state, uint64_t group_id,
                     uint64_t first_object_id, uint64_t final_object_id) {
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id &&
        window->first_object_id == first_object_id &&
        window->final_object_id == final_object_id)
      return window;
  }
  return NULL;
}

static bool
gap_needs_frontier_refill(const transport_object_gap_state_t *state) {
  if (!state)
    return false;
  const transport_group_gap_slot_t *active =
      transport_gap_active_slot_const(state);
  if (active->pending.mask == 0)
    return true;
  const transport_group_gap_slot_t *other =
      &state->groups[(state->active_slot ^ 1U) & 1U];
  return transport_gap_slot_in_use(other) && other->pending.mask == 0;
}

static void retire_recovery_through(transport_conn_t *conn, uint8_t alias,
                                    uint64_t group_id,
                                    uint64_t final_object_id) {
  if (!conn || !conn->transport)
    return;
  transport_t *t = conn->transport;
  transport_object_gap_state_t *gap = transport_object_gap(conn, alias);
  transport_group_gap_slot_t *gslot = transport_gap_find_slot(gap, group_id);
  if (!gslot && gap &&
      !transport_gap_slot_in_use(transport_gap_active_slot(gap)) &&
      transport_gap_active_slot(gap)->group_id == group_id)
    gslot = transport_gap_active_slot(gap);
  if (gslot) {
    if (gslot->frontier_scan_next <= final_object_id &&
        final_object_id < UINT64_MAX)
      gslot->frontier_scan_next = final_object_id + 1U;
    if (gslot->pending.mask != 0 && gslot->pending_base <= final_object_id) {
      uint64_t distance = final_object_id - gslot->pending_base;
      uint32_t covered = distance >= 31U
                             ? UINT32_MAX
                             : (UINT32_C(1) << (uint32_t)(distance + 1U)) - 1U;
      gslot->pending.mask &= ~covered;
    }
  }
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1)) {
    frame_assembler_t *assembler = &conn->receive->assemblers[i];
    if (assembler->total_symbols > 0 && assembler->track_id == alias &&
        assembler->group_id == group_id &&
        assembler->object_id <= final_object_id) {
      transport_release_assembler(t, assembler);
    }
  }
}

static const transport_recovery_window_t *
find_earliest_recovery_window(const transport_object_gap_state_t *state) {
  const transport_recovery_window_t *first = NULL;
  if (!transport_gap_has_active_windows(state))
    return NULL;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    const transport_recovery_window_t *window = &state->recovery_windows[i];
    if (!window->active)
      continue;
    if (first && (window->group_id > first->group_id ||
                  (window->group_id == first->group_id &&
                   window->first_object_id >= first->first_object_id)))
      continue;
    first = window;
  }
  return first;
}

static const transport_recovery_window_t *
find_covering_recovery_window(const transport_object_gap_state_t *gap,
                              uint64_t group_id, uint64_t oid) {
  if (!transport_gap_has_active_windows(gap))
    return NULL;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    const transport_recovery_window_t *w = &gap->recovery_windows[i];
    if (w->active && w->group_id == group_id && oid >= w->first_object_id &&
        oid <= w->final_object_id)
      return w;
  }
  return NULL;
}

static bool acknowledge_completed_recovery_windows(transport_conn_t *conn,
                                                   uint8_t alias) {
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  while (true) {
    const transport_recovery_window_t *first =
        find_earliest_recovery_window(state);
    if (!first || first->missing.mask != 0)
      return true;
    uint64_t group_id = first->group_id;
    uint64_t final_object_id = first->final_object_id;
    /* One cumulative ACK covers the completed prefix. Stop at the first
     * incomplete window or different group; never acknowledge across a gap. */
    while (true) {
      transport_recovery_window_t *next = NULL;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        transport_recovery_window_t *window = &state->recovery_windows[i];
        if (!window->active || window->group_id != group_id ||
            window->first_object_id <= final_object_id ||
            (next && window->first_object_id >= next->first_object_id))
          continue;
        next = window;
      }
      if (!next || next->missing.mask != 0 || next->group_id != group_id)
        break;
      final_object_id = next->final_object_id;
    }
    if (!conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
      return false;
    /* Keep completed windows until their ACK can be retained. Temporary
     * control pressure must not close the connection or release source data.
     * transport_tick retries independently of the NACK token budget. */
    if (!transport_stream_can_accept(conn->stream,
                                     QLINQ_WIRE_FRAME_HEADER_SIZE +
                                         QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
                                     false))
      return true;
    if (!send_checkpoint_ack(conn, alias, group_id, final_object_id))
      return false;
    retire_recovery_through(conn, alias, group_id, final_object_id);
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      transport_recovery_window_t *window = &state->recovery_windows[i];
      if (window->active && window->group_id == group_id &&
          window->final_object_id <= final_object_id)
        transport_gap_window_clear(state, i);
    }
  }
}

bool transport_recovery_retire(transport_conn_t *conn, uint8_t alias,
                               uint64_t group_id, uint64_t object_id) {
  moq_track_id_t track;
  if (!conn || transport_subscriptions_find_by_alias(
                   &conn->receive_subscriptions, alias, &track) != 0)
    return false;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  transport_object_gap_state_t *state = &sub_state->object_gap;
  bool terminal = transport_recovery_is_terminal(state, group_id, object_id);
  if (!terminal) {
    /* admit the explicit failed outcome before the cumulative checkpoint ACK */
    if (!send_retirement(conn, QLINQ_WIRE_OBJECT_RETIRE_ACK, alias, group_id,
                         object_id))
      return false;
    sync_gap_group(state, group_id);
    transport_group_gap_slot_t *rslot =
        transport_gap_find_slot(state, group_id);
    if (rslot)
      history_bitmap_mark(&rslot->retired, object_id);
  }
  transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  /* reconcile stale missing state even for an already terminal object */
  transport_group_gap_slot_t *pslot = transport_gap_find_slot(state, group_id);
  if (pslot)
    missing_set32_clear_bit(&pslot->pending, pslot->pending_base, UINT64_MAX,
                            object_id);
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id)
      missing_set32_clear_bit(&window->missing, window->first_object_id,
                              window->final_object_id, object_id);
  }
  frame_assembler_t *assembler =
      transport_find_assembler(conn, alias, group_id, object_id);
  if (assembler)
    transport_release_assembler(conn->transport, assembler);
  if (gap_needs_frontier_refill(state))
    transport_recovery_refill_frontier_gaps(conn, alias,
                                            transport_now_ms(conn->transport));
  (void)acknowledge_completed_recovery_windows(conn, alias);
  if (terminal)
    return true;
  transport_event_t event = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                             .conn = conn,
                             .track_id = track,
                             .loss_terminal = true,
                             .object = {.track_id = track,
                                        .group_id = group_id,
                                        .object_id = object_id}};
  conn->transport->stats.ep.fec_objects_lost++;
  transport_emit_event(conn->transport, &event);
  return true;
}

void transport_recovery_note_object_deadline(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, bool unlimited, uint64_t expires_at_ns) {
  if (!sub_state)
    return;
  transport_dedup_observe(&sub_state->dedup, group_id, object_id);
  if (!transport_dedup_should_drop(&sub_state->dedup, group_id, object_id)) {
    transport_group_horizon_t *gh =
        get_or_open_group_horizon(&sub_state->dedup, group_id);
    if (gh) {
      note_frontier_deadline(
          &gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS], unlimited,
          expires_at_ns);
    }
  }
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  if (!transport_gap_has_active_windows(gap))
    return;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *w = &gap->recovery_windows[i];
    if (w->active && w->group_id == group_id)
      missing_set32_note_deadline(&w->missing, w->first_object_id,
                                  w->final_object_id, object_id, unlimited,
                                  expires_at_ns);
  }
  transport_group_gap_slot_t *gslot = transport_gap_find_slot(gap, group_id);
  if (gslot && gslot->pending.mask != 0)
    missing_set32_note_deadline(&gslot->pending, gslot->pending_base,
                                UINT64_MAX, object_id, unlimited,
                                expires_at_ns);
}

static void
sync_single_gap_slot_deadlines(const transport_dedup_horizon_t *dedup,
                               transport_group_gap_slot_t *gslot) {
  uint32_t unresolved = gslot->pending.mask & ~gslot->pending.has_deadline_mask;
  if (unresolved == 0)
    return;
  for (uint32_t bit = 0; bit < 32U; bit++) {
    if ((unresolved & (UINT32_C(1) << bit)) == 0)
      continue;
    bool unlim = false;
    uint64_t exp_ns = 0;
    if (transport_dedup_lookup_frontier_deadline(
            dedup, gslot->group_id, gslot->pending_base + bit, &unlim, &exp_ns))
      missing_set32_set_bit_deadline(&gslot->pending, bit, unlim, exp_ns);
  }
}

void transport_recovery_sync_gap_deadlines(
    transport_subscription_state_t *sub_state) {
  if (!sub_state)
    return;
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  for (size_t i = 0; i < QLINQ_GAP_GROUP_SLOTS; i++) {
    if (gap->groups[i].pending.mask != 0)
      sync_single_gap_slot_deadlines(&sub_state->dedup, &gap->groups[i]);
  }
}

void transport_recovery_flush_acks(transport_conn_t *conn) {
  if (!conn || !conn->authenticated || !conn->stream ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return;
  for (size_t i = 0; i < conn->receive_subscriptions.capacity; i++) {
    const track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
    if (!sub->active ||
        !transport_get_receive_track_profile(conn->transport, &sub->track_id)
             .checkpoint_recovery)
      continue;
    transport_object_gap_state_t *gap = transport_object_gap(conn, sub->alias);
    if (gap && gap->ack_pending &&
        transport_stream_can_accept(conn->stream,
                                    QLINQ_WIRE_FRAME_HEADER_SIZE +
                                        QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
                                    false)) {
      if (send_checkpoint_ack(conn, sub->alias, gap->pending_ack_group_id,
                              gap->pending_ack_object_id))
        gap->ack_pending = false;
    }
    (void)acknowledge_completed_recovery_windows(conn, sub->alias);
  }
}

static transport_group_checkpoint_t *
find_group_checkpoint(transport_object_gap_state_t *state, uint64_t group_id) {
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    if (state->group_checkpoints[i].active &&
        state->group_checkpoints[i].group_id == group_id)
      return &state->group_checkpoints[i];
  }
  return NULL;
}

static void record_group_checkpoint(transport_object_gap_state_t *state,
                                    uint64_t group_id,
                                    uint64_t final_object_id) {
  transport_group_checkpoint_t *existing =
      find_group_checkpoint(state, group_id);
  if (existing) {
    if (final_object_id > existing->last_object_id)
      existing->last_object_id = final_object_id;
    existing->seq = ++state->group_checkpoint_seq;
    return;
  }
  size_t slot = SIZE_MAX;
  size_t lru = 0;
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    if (!state->group_checkpoints[i].active) {
      slot = i;
      break;
    }
    if (state->group_checkpoints[i].seq < state->group_checkpoints[lru].seq)
      lru = i;
  }
  if (slot == SIZE_MAX) {
    slot = lru;
    state->group_checkpoint_evicted = true;
  }
  state->group_checkpoints[slot] =
      (transport_group_checkpoint_t){.active = true,
                                     .group_id = group_id,
                                     .last_object_id = final_object_id,
                                     .seq = ++state->group_checkpoint_seq};
}

static int64_t assembler_deadline_ms(const transport_t *t,
                                     const frame_assembler_t *assembler);
static bool assembler_retirement_due(const transport_track_profile_t *profile,
                                     const frame_assembler_t *assembler,
                                     bool playout_expired, int64_t now_ms);
static bool missing_object_retirement_due(
    const transport_object_gap_state_t *gap,
    const transport_dedup_horizon_t *dedup,
    const transport_track_profile_t *profile, uint64_t group_id,
    uint64_t object_id, int64_t first_ms, int64_t now_ms, uint64_t now_ns);
static bool recovery_subscription_current(transport_conn_t *conn, uint8_t alias,
                                          uint64_t generation);

static bool reclaim_expired_recovery_windows(transport_conn_t *conn,
                                             uint8_t alias, bool *out_alive) {
  if (out_alive)
    *out_alive = true;
  if (!conn || !conn->transport ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) == 0)
    return false;
  moq_track_id_t track_id;
  if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions, alias,
                                            &track_id) != 0)
    return false;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (!sub_state)
    return false;
  transport_track_profile_t profile =
      transport_get_receive_track_profile(conn->transport, &track_id);
  if (!profile.checkpoint_recovery)
    return false;
  uint64_t generation = sub_state->generation;
  int64_t now_ms = transport_now_ms(conn->transport);
  uint64_t now_ns = transport_now_ns(conn->transport);
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  bool retired_any = false;
  for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
    transport_recovery_window_t *w = &gap->recovery_windows[j];
    if (!w->active || w->missing.mask == 0)
      continue;
    for (unsigned bit = 0; bit < QLINQ_RECOVERY_WINDOW_OBJECTS; bit++) {
      if (!(w->missing.mask & (UINT32_C(1) << bit)))
        continue;
      uint64_t oid = w->first_object_id + bit;
      bool due = false;
      frame_assembler_t *a =
          transport_find_assembler(conn, alias, w->group_id, oid);
      if (a) {
        bool p_exp = a->has_playout_deadline && !a->playout_unlimited &&
                     now_ns >= a->playout_expires_ns;
        if ((p_exp || now_ms >= assembler_deadline_ms(conn->transport, a)) &&
            assembler_retirement_due(&profile, a, p_exp, now_ms))
          due = true;
      } else if (missing_object_retirement_due(
                     gap, &sub_state->dedup, &profile, w->group_id, oid,
                     w->created_at_ms, now_ms, now_ns)) {
        due = true;
      }
      if (!due)
        continue;
      if (!transport_recovery_retire(conn, alias, w->group_id, oid))
        return retired_any;
      retired_any = true;
      if (!recovery_subscription_current(conn, alias, generation)) {
        if (out_alive)
          *out_alive = false;
        return true;
      }
    }
  }
  return retired_any;
}

static bool receive_recovery_checkpoint(transport_conn_t *conn, uint8_t alias,
                                        uint64_t group_id,
                                        uint64_t first_object_id,
                                        uint64_t final_object_id,
                                        bool acknowledge) {
  if (!conn || first_object_id > final_object_id ||
      final_object_id - first_object_id >= QLINQ_RECOVERY_WINDOW_OBJECTS)
    return false;
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  if (find_recovery_window(state, group_id, first_object_id, final_object_id))
    return true;

  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  transport_group_checkpoint_t *gc = find_group_checkpoint(state, group_id);
  if (state->checkpoint_initialized) {
    if (gc) {
      if (final_object_id <= gc->last_object_id)
        return !acknowledge || send_or_defer_checkpoint_ack(
                                   conn, alias, group_id, final_object_id);
      if (gc->last_object_id == UINT64_MAX ||
          first_object_id != gc->last_object_id + 1U)
        return false;
    } else if (group_id == state->checkpoint_group_id) {
      if (final_object_id <= state->last_checkpoint_object_id)
        return !acknowledge || send_or_defer_checkpoint_ack(
                                   conn, alias, group_id, final_object_id);
      if (state->last_checkpoint_object_id == UINT64_MAX ||
          first_object_id != state->last_checkpoint_object_id + 1U)
        return false;
    } else if (group_id > state->checkpoint_group_id) {
      if (first_object_id != 0)
        return false;
    } else if (!state->group_checkpoint_evicted && first_object_id != 0) {
      return false;
    }
    if (sub_state && sub_state->dedup.initialized &&
        group_id < sub_state->dedup.min_active_group_id) {
      record_group_checkpoint(state, group_id, final_object_id);
      return !acknowledge || send_or_defer_checkpoint_ack(conn, alias, group_id,
                                                          final_object_id);
    }
  }

  if (acknowledge)
    (void)acknowledge_completed_recovery_windows(conn, alias);
  transport_recovery_window_t *window = NULL;
  bool extending = false;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *cand = &state->recovery_windows[i];
    if (cand->active && cand->group_id == group_id &&
        cand->final_object_id + 1U == first_object_id &&
        cand->first_object_id / QLINQ_RECOVERY_WINDOW_OBJECTS ==
            final_object_id / QLINQ_RECOVERY_WINDOW_OBJECTS &&
        final_object_id - cand->first_object_id <
            QLINQ_RECOVERY_WINDOW_OBJECTS) {
      window = cand;
      extending = true;
      break;
    }
  }
  if (!window) {
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      if (!state->recovery_windows[i].active) {
        window = &state->recovery_windows[i];
        break;
      }
    }
  }
  if (!window) {
    bool alive = true;
    (void)reclaim_expired_recovery_windows(conn, alias, &alive);
    if (!alive)
      return true;
    if (acknowledge)
      (void)acknowledge_completed_recovery_windows(conn, alias);
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      if (!state->recovery_windows[i].active) {
        window = &state->recovery_windows[i];
        break;
      }
    }
  }
  if (!window)
    return false;

  size_t window_slot = (size_t)(window - state->recovery_windows);
  uint32_t base_bit = 0;
  if (!extending) {
    transport_gap_window_clear(state, window_slot);
    window->group_id = group_id;
    window->first_object_id = first_object_id;
    window->created_at_ms = transport_now_ms(conn->transport);
  } else {
    base_bit = (uint32_t)(first_object_id - window->first_object_id);
  }
  window->final_object_id = final_object_id;
  uint32_t count = (uint32_t)(final_object_id - first_object_id + 1U);
  const transport_group_gap_slot_t *gslot =
      transport_gap_find_slot_const(state, group_id);
  for (uint32_t bit = 0; bit < count; bit++) {
    uint64_t oid = first_object_id + bit;
    uint32_t wbit = base_bit + bit;
    bool already_done = (gslot && gap_slot_is_terminal(gslot, oid)) ||
                        (sub_state && transport_dedup_should_drop(
                                          &sub_state->dedup, group_id, oid));
    if (!already_done) {
      window->missing.mask |= UINT32_C(1) << wbit;
      bool dl_unlim = false;
      uint64_t dl_exp_ns = 0;
      if (lookup_missing_object_deadline(state,
                                         sub_state ? &sub_state->dedup : NULL,
                                         group_id, oid, &dl_unlim, &dl_exp_ns))
        missing_set32_set_bit_deadline(&window->missing, wbit, dl_unlim,
                                       dl_exp_ns);
    }
  }

  record_group_checkpoint(state, group_id, final_object_id);
  if (!state->checkpoint_initialized ||
      group_id >= state->checkpoint_group_id) {
    state->checkpoint_initialized = true;
    state->checkpoint_group_id = group_id;
    state->last_checkpoint_object_id = final_object_id;
  }
  if (sub_state)
    transport_dedup_note_control_group(&sub_state->dedup, group_id,
                                       final_object_id, !acknowledge);
  transport_gap_window_set_active(state, window_slot);
  if (!acknowledge) {
    if (window->missing.mask == 0)
      transport_gap_window_clear(state, window_slot);
    return true;
  }
  return acknowledge_completed_recovery_windows(conn, alias);
}

void transport_recovery_delivered(transport_conn_t *conn, uint8_t alias,
                                  uint64_t group_id, uint64_t object_id) {
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (sub_state)
    transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  transport_group_gap_slot_t *gslot = sync_gap_group(state, group_id);
  if (gslot) {
    history_bitmap_mark(&gslot->delivered, object_id);
    missing_set32_clear_bit(&gslot->pending, gslot->pending_base, UINT64_MAX,
                            object_id);
  }
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id)
      missing_set32_clear_bit(&window->missing, window->first_object_id,
                              window->final_object_id, object_id);
  }
  if (gap_needs_frontier_refill(state) && conn && conn->transport)
    transport_recovery_refill_frontier_gaps(conn, alias,
                                            transport_now_ms(conn->transport));
  (void)acknowledge_completed_recovery_windows(conn, alias);
}

static bool queue_missing_objects(transport_group_gap_slot_t *slot,
                                  int64_t now_ms, uint64_t group_id,
                                  uint64_t first_missing,
                                  uint64_t missing_count, bool datagram_gap) {
  if (!slot || missing_count == 0)
    return true;
  if (missing_count > 32)
    return false;
  if (slot->pending.mask == 0) {
    slot->pending_base = first_missing;
    slot->pending = (transport_missing_set32_t){0};
    slot->pending_datagram_gap = datagram_gap;
    slot->detected_at_ms = now_ms;
    slot->first_missing_at_ms = now_ms;
    slot->group_id = group_id;
  } else if (datagram_gap) {
    slot->pending_datagram_gap = true;
  }
  if (first_missing < slot->pending_base ||
      first_missing - slot->pending_base >= 32)
    return false;
  uint32_t offset = (uint32_t)(first_missing - slot->pending_base);
  uint32_t available = 32 - offset;
  uint32_t count =
      missing_count < available ? (uint32_t)missing_count : available;
  uint32_t added = 0;
  for (uint32_t bit = 0; bit < count; bit++) {
    uint64_t object_id = first_missing + bit;
    if (!gap_slot_is_terminal(slot, object_id)) {
      uint32_t m = UINT32_C(1) << (offset + bit);
      if ((slot->pending.mask & m) == 0)
        added |= m;
      slot->pending.mask |= m;
    }
  }
  if (added != 0 && slot->detected_at_ms > now_ms)
    slot->detected_at_ms = now_ms;
  return count == missing_count;
}

static void observe_at_slot(transport_group_gap_slot_t *slot, int64_t now_ms,
                            uint64_t group_id, uint64_t object_id) {
  if (!slot->seen_initialized) {
    slot->seen_initialized = true;
    slot->last_seen = object_id;
  } else if (object_id > slot->last_seen) {
    if (object_id - slot->last_seen > 1) {
      uint64_t first_missing = slot->last_seen + 1;
      uint64_t missing_count = object_id - first_missing;
      (void)queue_missing_objects(slot, now_ms, group_id, first_missing,
                                  missing_count, true);
    }
    slot->last_seen = object_id;
  } else {
    missing_set32_clear_bit(&slot->pending, slot->pending_base, UINT64_MAX,
                            object_id);
  }
}

void transport_recovery_observe_at(transport_object_gap_state_t *gap,
                                   int64_t now_ms, uint64_t group_id,
                                   uint64_t object_id) {
  transport_group_gap_slot_t *slot = sync_gap_group(gap, group_id);
  if (slot)
    observe_at_slot(slot, now_ms, group_id, object_id);
}

static void observe_frontier_slot(const transport_object_gap_state_t *gap,
                                  transport_group_gap_slot_t *slot,
                                  int64_t now_ms, uint64_t group_id,
                                  uint64_t object_id,
                                  bool has_active_assembler) {
  if (find_covering_recovery_window(gap, group_id, object_id))
    return;
  if (!has_active_assembler) {
    if (!slot->frontier_seen_initialized ||
        object_id > slot->max_frontier_object_id) {
      slot->frontier_seen_initialized = true;
      slot->max_frontier_object_id = object_id;
    }
  } else if (object_id > 0) {
    uint64_t prev_oid = object_id - 1U;
    if (!slot->frontier_seen_initialized ||
        prev_oid > slot->max_frontier_object_id) {
      slot->frontier_seen_initialized = true;
      slot->max_frontier_object_id = prev_oid;
    }
  }
  if (slot->seen_initialized && object_id <= slot->last_seen) {
    if (!has_active_assembler && !gap_slot_is_terminal(slot, object_id) &&
        !queue_missing_objects(slot, now_ms, group_id, object_id, 1U, false) &&
        slot->frontier_unqueued_since_ms == 0)
      slot->frontier_unqueued_since_ms = now_ms;
    return;
  }
  uint64_t first_missing = slot->seen_initialized ? slot->last_seen + 1U : 0U;
  if (has_active_assembler && object_id == first_missing)
    return;
  uint64_t last_missing = has_active_assembler ? object_id - 1U : object_id;
  uint64_t distance = last_missing - first_missing;
  if ((distance >= QLINQ_RECOVERY_WINDOW_OBJECTS ||
       !queue_missing_objects(slot, now_ms, group_id, first_missing,
                              distance + 1U, object_id > first_missing)) &&
      slot->frontier_unqueued_since_ms == 0)
    slot->frontier_unqueued_since_ms = now_ms;
}

void transport_recovery_observe_frontier(transport_object_gap_state_t *gap,
                                         int64_t now_ms, uint64_t group_id,
                                         uint64_t object_id,
                                         bool has_active_assembler) {
  transport_group_gap_slot_t *slot = sync_gap_group(gap, group_id);
  if (slot)
    observe_frontier_slot(gap, slot, now_ms, group_id, object_id,
                          has_active_assembler);
}

void transport_recovery_defer_frontier_nack(
    transport_subscription_state_t *sub_state, int64_t now_ms,
    uint64_t group_id, uint64_t object_id, bool has_dl_info, bool unlimited,
    uint64_t expires_ns) {
  if (!sub_state)
    return;
  size_t pick = 0;
  bool found_free = false;
  for (size_t i = 0; i < QLINQ_RECOVERY_WINDOW_OBJECTS; i++) {
    transport_pending_frontier_nack_t *s =
        &sub_state->pending_frontier_nacks[i];
    if (s->active && s->group_id == group_id && s->object_id == object_id) {
      if (has_dl_info && !s->has_deadline_info) {
        s->has_deadline_info = true;
        s->deadline_unlimited = unlimited;
        s->expires_at_ns = unlimited ? 0U : expires_ns;
      }
      return;
    }
    if (!s->active) {
      if (!found_free) {
        pick = i;
        found_free = true;
      }
    } else if (!found_free &&
               s->detected_at_ms <
                   sub_state->pending_frontier_nacks[pick].detected_at_ms) {
      pick = i;
    }
  }
  transport_pending_frontier_nack_t *dst =
      &sub_state->pending_frontier_nacks[pick];
  dst->active = true;
  sub_state->pending_frontier_nack_mask |= UINT32_C(1) << pick;
  dst->has_deadline_info = has_dl_info;
  dst->deadline_unlimited = unlimited;
  dst->group_id = group_id;
  dst->object_id = object_id;
  dst->expires_at_ns = unlimited ? 0U : expires_ns;
  dst->detected_at_ms = now_ms;
}

void transport_recovery_cancel_frontier_nack(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  if (!sub_state || sub_state->pending_frontier_nack_mask == 0)
    return;
  for (size_t i = 0; i < QLINQ_RECOVERY_WINDOW_OBJECTS; i++) {
    transport_pending_frontier_nack_t *s =
        &sub_state->pending_frontier_nacks[i];
    if (s->active && s->group_id == group_id && s->object_id == object_id) {
      s->active = false;
      sub_state->pending_frontier_nack_mask &= ~(UINT32_C(1) << i);
      return;
    }
  }
}

static bool
pending_frontier_nack_viable(const transport_conn_t *conn,
                             const transport_track_profile_t *profile,
                             const transport_pending_frontier_nack_t *slot,
                             int64_t now_ms, uint64_t now_ns) {
  if (slot->has_deadline_info) {
    if (slot->deadline_unlimited)
      return true;
    if (now_ns >= slot->expires_at_ns)
      return false;
    return transport_recovery_deadline_rem_us_viable(
        conn, (slot->expires_at_ns - now_ns) / UINT64_C(1000));
  }
  return whole_object_nack_viable(conn, profile, slot->detected_at_ms, now_ms);
}

static void
refill_single_frontier_gap_slot(transport_conn_t *conn, uint8_t alias,
                                transport_subscription_state_t *sub_state,
                                transport_group_gap_slot_t *gslot,
                                int64_t now_ms) {
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  if (gslot->group_id < sub_state->dedup.min_active_group_id) {
    gslot->pending = (transport_missing_set32_t){0};
    gslot->frontier_seen_initialized = false;
    return;
  }
  if (gslot->pending.mask != 0 && gslot->frontier_seen_initialized &&
      gslot->max_frontier_object_id >= gslot->pending_base &&
      gslot->max_frontier_object_id - gslot->pending_base >= 32U) {
    for (uint32_t bit = 0; bit < 32U; bit++) {
      if ((gslot->pending.mask & (UINT32_C(1) << bit)) == 0)
        continue;
      uint64_t oid = gslot->pending_base + bit;
      if (find_covering_recovery_window(gap, gslot->group_id, oid))
        gslot->pending.mask &= ~(UINT32_C(1) << bit);
    }
  }
  if (gslot->pending.mask != 0 || !gslot->frontier_seen_initialized)
    return;
  uint64_t cur = gslot->frontier_scan_next;
  if (gap->baseline_initialized && gap->baseline_group_id == gslot->group_id &&
      cur <= gap->baseline_object_id && gap->baseline_object_id < UINT64_MAX)
    cur = gap->baseline_object_id + 1U;
  if (gap->acked_initialized && gap->acked_group_id == gslot->group_id &&
      cur <= gap->acked_object_id && gap->acked_object_id < UINT64_MAX)
    cur = gap->acked_object_id + 1U;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(&sub_state->dedup, gslot->group_id);
  if (gh && gh->object_initialized &&
      gh->max_object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
    uint64_t floor_oid =
        gh->max_object_id - QLINQ_RECOVERY_HISTORY_OBJECTS + 1U;
    if (cur < floor_oid)
      cur = floor_oid;
  }
  while (cur <= gslot->max_frontier_object_id) {
    const transport_recovery_window_t *covering_win =
        find_covering_recovery_window(gap, gslot->group_id, cur);
    if (covering_win) {
      if (covering_win->final_object_id == UINT64_MAX) {
        gslot->frontier_scan_next = UINT64_MAX;
        return;
      }
      cur = covering_win->final_object_id + 1U;
      continue;
    }
    if (gap_slot_is_terminal(gslot, cur) ||
        transport_dedup_should_drop(&sub_state->dedup, gslot->group_id, cur) ||
        transport_find_assembler(conn, alias, gslot->group_id, cur) != NULL) {
      if (cur == UINT64_MAX)
        return;
      cur++;
      continue;
    }
    gslot->frontier_scan_next = cur;
    int64_t origin_ms = gslot->frontier_unqueued_since_ms != 0
                            ? gslot->frontier_unqueued_since_ms
                            : now_ms;
    uint64_t max_end = gslot->max_frontier_object_id;
    if (max_end - cur >= 32U)
      max_end = cur + 31U;
    gslot->pending_base = cur;
    gslot->pending = (transport_missing_set32_t){0};
    gslot->pending_datagram_gap = (max_end > cur);
    gslot->detected_at_ms = origin_ms;
    gslot->first_missing_at_ms = origin_ms;
    for (uint64_t oid = cur; oid <= max_end; oid++) {
      if (!find_covering_recovery_window(gap, gslot->group_id, oid) &&
          !gap_slot_is_terminal(gslot, oid) &&
          !transport_dedup_should_drop(&sub_state->dedup, gslot->group_id,
                                       oid) &&
          transport_find_assembler(conn, alias, gslot->group_id, oid) == NULL) {
        gslot->pending.mask |= UINT32_C(1) << (uint32_t)(oid - cur);
      }
      if (oid == UINT64_MAX)
        break;
    }
    if (gslot->max_frontier_object_id <= max_end)
      gslot->frontier_unqueued_since_ms = 0;
    sync_single_gap_slot_deadlines(&sub_state->dedup, gslot);
    return;
  }
  gslot->frontier_scan_next = cur;
  gslot->frontier_unqueued_since_ms = 0;
}

void transport_recovery_refill_frontier_gaps(transport_conn_t *conn,
                                             uint8_t alias, int64_t now_ms) {
  if (!conn)
    return;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (!sub_state)
    return;
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  for (uint8_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
    uint8_t idx =
        pass == 0 ? ((gap->active_slot ^ 1U) & 1U) : (gap->active_slot & 1U);
    if (pass == 0 && !transport_gap_slot_in_use(&gap->groups[idx]))
      continue;
    refill_single_frontier_gap_slot(conn, alias, sub_state, &gap->groups[idx],
                                    now_ms);
  }
}

const char *
transport_recovery_checkpoint(transport_conn_t *conn,
                              const qlinq_wire_track_checkpoint_t *checkpoint) {
  if ((checkpoint->flags & QLINQ_WIRE_CHECKPOINT_BASELINE) != 0) {
    transport_object_gap_state_t *gap =
        transport_object_gap(conn, checkpoint->alias);
    if (checkpoint->first_object_id != checkpoint->final_object_id ||
        (gap->checkpoint_initialized &&
         (checkpoint->group_id < gap->checkpoint_group_id ||
          (checkpoint->group_id == gap->checkpoint_group_id &&
           checkpoint->final_object_id < gap->last_checkpoint_object_id))) ||
        !send_or_defer_checkpoint_ack(conn, checkpoint->alias,
                                      checkpoint->group_id,
                                      checkpoint->final_object_id))
      return "protocol error: invalid recovery baseline";
    gap->checkpoint_initialized = true;
    gap->checkpoint_group_id = checkpoint->group_id;
    gap->last_checkpoint_object_id = checkpoint->final_object_id;
    record_group_checkpoint(gap, checkpoint->group_id,
                            checkpoint->final_object_id);
    gap->baseline_initialized = true;
    gap->baseline_group_id = checkpoint->group_id;
    gap->baseline_object_id = checkpoint->final_object_id;
    transport_group_gap_slot_t *active = transport_gap_active_slot(gap);
    if (active->group_id == checkpoint->group_id &&
        active->frontier_scan_next <= checkpoint->final_object_id &&
        checkpoint->final_object_id < UINT64_MAX)
      active->frontier_scan_next = checkpoint->final_object_id + 1U;
    transport_group_gap_slot_t *prev =
        &gap->groups[(gap->active_slot ^ 1U) & 1U];
    if (transport_gap_slot_in_use(prev)) {
      if (checkpoint->group_id > prev->group_id) {
        memset(prev, 0, sizeof(*prev));
      } else if (prev->group_id == checkpoint->group_id &&
                 prev->frontier_scan_next <= checkpoint->final_object_id &&
                 checkpoint->final_object_id < UINT64_MAX) {
        prev->frontier_scan_next = checkpoint->final_object_id + 1U;
      }
    }
    transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
        &conn->receive_subscriptions, checkpoint->alias);
    if (sub_st)
      transport_dedup_note_control_group(&sub_st->dedup, checkpoint->group_id,
                                         checkpoint->final_object_id, false);
  } else if (!receive_recovery_checkpoint(conn, checkpoint->alias,
                                          checkpoint->group_id,
                                          checkpoint->first_object_id,
                                          checkpoint->final_object_id, true)) {
    return "protocol error: invalid recovery checkpoint window";
  }
  return NULL;
}

const char *transport_recovery_finish(transport_conn_t *conn,
                                      const qlinq_wire_track_end_t *end) {
  transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, end->alias);
  if (sub_st)
    transport_dedup_note_control_group(&sub_st->dedup, end->group_id,
                                       end->final_object_id, true);
  transport_object_gap_state_t *gap = transport_object_gap(conn, end->alias);
  bool acknowledge =
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) != 0;
  uint64_t first_object_id;
  if (acknowledge && gap->checkpoint_initialized) {
    if (end->group_id == gap->checkpoint_group_id &&
        end->final_object_id <= gap->last_checkpoint_object_id) {
      bool outstanding = false;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++)
        outstanding |= gap->recovery_windows[i].active;
      if (!outstanding) {
        if (!send_or_defer_checkpoint_ack(conn, end->alias, end->group_id,
                                          end->final_object_id))
          return "protocol error: completion ACK failed";
        retire_recovery_through(conn, end->alias, end->group_id,
                                end->final_object_id);
      }
      return NULL;
    }
    first_object_id = end->group_id > gap->checkpoint_group_id
                          ? 0
                          : gap->last_checkpoint_object_id + 1U;
  } else {
    first_object_id =
        end->final_object_id >= 31 ? end->final_object_id - 31 : 0;
  }
  if (!receive_recovery_checkpoint(conn, end->alias, end->group_id,
                                   first_object_id, end->final_object_id,
                                   acknowledge))
    return "protocol error: invalid track completion window";
  return NULL;
}

bool transport_recovery_send_nack(transport_conn_t *conn, uint8_t alias,
                                  uint64_t group_id, uint64_t object_id,
                                  const uint16_t *missing, uint16_t count,
                                  bool whole_object) {
  if (!conn || !conn->stream ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;

  if (count > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return false;
  moq_track_id_t track_id;
  if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions, alias,
                                            &track_id) != 0)
    return false;
  if (!transport_get_receive_track_profile(conn->transport, &track_id)
           .reactive_repair)
    return false;
  bool rateless_capable =
      transport_get_effective_repair_mode(conn->transport, conn, &track_id) ==
      QLINQ_REPAIR_RATELESS;
  bool rateless = rateless_capable && (whole_object || missing == NULL);
  if (rateless ? (!whole_object && (count == 0 || missing != NULL))
               : (!whole_object && (count == 0 || missing == NULL)))
    return false;
  uint8_t buf[20U + 2U * QLINQ_WIRE_MAX_NACK_SYMBOLS];

  size_t written = 0;
  bool sent = false;
  uint8_t flags = whole_object ? QLINQ_WIRE_NACK_WHOLE_OBJECT : 0;
  if (rateless)
    flags |= QLINQ_WIRE_NACK_RATELESS;
  if (qlinq_wire_encode_nack(buf, sizeof(buf), alias, flags, group_id,
                             object_id, missing, count,
                             &written) == QLINQ_WIRE_OK) {
    if (transport_stream_has_retained_frame(conn->stream, QLINQ_WIRE_NACK, buf,
                                            written)) {
      /* QUIC owns retransmission until this exact request is released. A
       * later application retry can recover a lost repair response. */
      conn->transport->stats.ep.repair_requests_coalesced++;
      sent = true;
    } else if (!transport_stream_can_accept(
                   conn->stream, QLINQ_WIRE_FRAME_HEADER_SIZE + written,
                   true)) {
      /* Recovery timers retain the missing objects and retry after pressure
       * clears. Preserve essential control capacity without spending tokens. */
      conn->transport->stats.ep.repair_requests_deferred++;
    } else {
      size_t peer_limit = transport_effective_repair_limit(
          conn->transport, conn, QLINQ_LIMITER_PEER_REPAIR);
      size_t agg_limit = transport_effective_repair_limit(
          conn->transport, NULL, QLINQ_LIMITER_AGGREGATE_NACK);
      int64_t now_lim_ms = transport_now_ms(conn->transport);
      if (transport_repair_limiter_wait_ms(&conn->nack_request_limiter,
                                           peer_limit, now_lim_ms) != 0 ||
          transport_repair_limiter_wait_ms(
              &conn->transport->aggregate_nack_limiter, agg_limit,
              now_lim_ms) != 0) {
        conn->transport->stats.ep.repair_requests_deferred++;
      } else if (transport_stream_write_frame(conn->stream, QLINQ_WIRE_NACK,
                                              buf, written)) {
        int64_t admitted_at_ms = transport_now_ms(conn->transport);
        (void)transport_repair_limiter_take(&conn->nack_request_limiter,
                                            peer_limit, admitted_at_ms);
        (void)transport_repair_limiter_take(
            &conn->transport->aggregate_nack_limiter, agg_limit,
            admitted_at_ms);
        conn->transport->stats.ep.repair_requests_sent++;
        if (rateless)
          conn->transport->stats.ep.repair_rateless_requests_sent++;
        else
          conn->transport->stats.ep.repair_indexed_requests_sent++;
        if (whole_object)
          conn->transport->stats.ep.repair_whole_object_requests_sent++;
        sent = true;
      }
    }
  }

  return sent;
}

/* bound both idle gaps between symbols and total incomplete lifetime */
static int64_t assembler_deadline_ms(const transport_t *t,
                                     const frame_assembler_t *assembler) {
  int64_t idle_timeout = (int64_t)t->fec_assembler_timeout_ms;
  int64_t max_age = assembler_default_max_age_ms(t);
  if (assembler->owner) {
    moq_track_id_t resolved_track;
    if (transport_subscriptions_find_by_alias(
            &assembler->owner->receive_subscriptions, assembler->track_id,
            &resolved_track) == 0) {
      transport_track_profile_t profile =
          transport_get_receive_track_profile(t, &resolved_track);
      if (!assembler->playout_unlimited && !assembler->has_playout_deadline &&
          profile.policy.enabled && profile.policy.max_object_age_ms != 0)
        max_age = (int64_t)profile.policy.max_object_age_ms;
    }
  }
  int64_t idle_expires =
      assembler->last_activity_time_ms > INT64_MAX - idle_timeout
          ? INT64_MAX
          : assembler->last_activity_time_ms + idle_timeout;
  int64_t age_expires = assembler->first_symbol_time_ms > INT64_MAX - max_age
                            ? INT64_MAX
                            : assembler->first_symbol_time_ms + max_age;
  int64_t deadline = idle_expires < age_expires ? idle_expires : age_expires;
  if (assembler->has_playout_deadline && !assembler->playout_unlimited) {
    int64_t playout_ms = ns_to_ms_ceil_clamped(assembler->playout_expires_ns);
    if (playout_ms < deadline)
      deadline = playout_ms;
  }
  return deadline;
}

static bool assembler_retirement_due(const transport_track_profile_t *profile,
                                     const frame_assembler_t *assembler,
                                     bool playout_expired, int64_t now_ms) {
  if (playout_expired)
    return true;
  if (!profile->reactive_repair &&
      now_ms - assembler->first_symbol_time_ms >= QLINQ_FEC_NACK_DELAY_MS)
    return true;
  if (assembler->playout_unlimited || assembler->has_playout_deadline)
    return false;
  return profile->policy.max_object_age_ms != 0 &&
         now_ms - assembler->first_symbol_time_ms >=
             (int64_t)profile->policy.max_object_age_ms;
}

static bool missing_object_retirement_due(
    const transport_object_gap_state_t *gap,
    const transport_dedup_horizon_t *dedup,
    const transport_track_profile_t *profile, uint64_t group_id,
    uint64_t object_id, int64_t first_ms, int64_t now_ms, uint64_t now_ns) {
  if (!profile->reactive_repair && now_ms - first_ms >= QLINQ_FEC_NACK_DELAY_MS)
    return true;
  bool f_unlim = false;
  uint64_t f_exp_ns = 0;
  if (lookup_missing_object_deadline(gap, dedup, group_id, object_id, &f_unlim,
                                     &f_exp_ns)) {
    return !f_unlim && now_ns >= f_exp_ns;
  }
  return profile->policy.max_object_age_ms != 0 &&
         now_ms - first_ms >= (int64_t)profile->policy.max_object_age_ms;
}

static int64_t
missing_object_retirement_ms(const transport_object_gap_state_t *gap,
                             const transport_dedup_horizon_t *dedup,
                             const transport_track_profile_t *profile,
                             uint64_t group_id, uint64_t object_id,
                             int64_t first_ms) {
  int64_t nonreactive_due = INT64_MAX;
  if (!profile->reactive_repair) {
    nonreactive_due = first_ms > INT64_MAX - QLINQ_FEC_NACK_DELAY_MS
                          ? INT64_MAX
                          : first_ms + QLINQ_FEC_NACK_DELAY_MS;
  }
  int64_t policy_due = INT64_MAX;
  bool f_unlim = false;
  uint64_t f_exp_ns = 0;
  if (lookup_missing_object_deadline(gap, dedup, group_id, object_id, &f_unlim,
                                     &f_exp_ns)) {
    if (!f_unlim)
      policy_due = ns_to_ms_ceil_clamped(f_exp_ns);
  } else if (profile->policy.max_object_age_ms != 0) {
    int64_t age = (int64_t)profile->policy.max_object_age_ms;
    policy_due = first_ms > INT64_MAX - age ? INT64_MAX : first_ms + age;
  }
  return nonreactive_due < policy_due ? nonreactive_due : policy_due;
}

static bool recovery_subscription_current(transport_conn_t *conn, uint8_t alias,
                                          uint64_t generation) {
  if (!conn || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return false;
  transport_subscription_state_t *state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  return state && state->generation == generation;
}

typedef struct {
  transport_missing_set32_t *set;
  const bool *active;
  const uint64_t *group_id;
  const uint64_t *base;
  const uint64_t *limit;
  const int64_t *origin_ms;
} missing_set32_target_t;

typedef enum {
  MISSING_RETIRE_OK = 0,
  MISSING_RETIRE_BACKPRESSURE,
  MISSING_RETIRE_SUB_GONE,
} missing_retire_result_t;

static missing_retire_result_t
missing_set32_retire_due(transport_conn_t *conn, uint8_t alias,
                         uint64_t generation,
                         const transport_object_gap_state_t *gap,
                         const transport_dedup_horizon_t *dedup,
                         const transport_track_profile_t *profile,
                         const missing_set32_target_t *target, int64_t now_ms,
                         uint64_t now_ns, size_t *budget) {
  unsigned bit = 0;
  while (bit < QLINQ_RECOVERY_WINDOW_OBJECTS && *budget) {
    if ((target->active && !*target->active) || target->set->mask == 0)
      return MISSING_RETIRE_OK;
    uint64_t group_id = *target->group_id;
    uint64_t base = *target->base;
    uint64_t limit = target->limit ? *target->limit : UINT64_MAX;
    int64_t first_ms = *target->origin_ms;
    if (!(target->set->mask & (UINT32_C(1) << bit)) ||
        bit > UINT64_MAX - base || base + bit > limit ||
        !missing_object_retirement_due(gap, dedup, profile, group_id,
                                       base + bit, first_ms, now_ms, now_ns)) {
      bit++;
      continue;
    }
    if (!transport_recovery_retire(conn, alias, group_id, base + bit))
      return MISSING_RETIRE_BACKPRESSURE;
    --*budget;
    if (!recovery_subscription_current(conn, alias, generation))
      return MISSING_RETIRE_SUB_GONE;
    /* restart scan when retirement refills or rolls the gap window */
    if (*target->group_id != group_id || *target->base != base) {
      bit = 0;
      continue;
    }
    bit++;
  }
  return MISSING_RETIRE_OK;
}

static bool missing_set32_any_viable(
    const transport_missing_set32_t *set, uint64_t base, uint64_t limit,
    bool skip_active_assembler, const transport_conn_t *conn, uint8_t alias,
    const transport_object_gap_state_t *gap,
    const transport_dedup_horizon_t *dedup,
    const transport_track_profile_t *profile, uint64_t group_id,
    int64_t origin_ms, int64_t now_ms, uint64_t now_ns) {
  for (uint32_t b = 0; b < QLINQ_RECOVERY_WINDOW_OBJECTS; b++) {
    if ((set->mask & (UINT32_C(1) << b)) == 0 || b > UINT64_MAX - base)
      continue;
    uint64_t oid = base + b;
    if (oid > limit)
      continue;
    if (skip_active_assembler &&
        transport_find_assembler((transport_conn_t *)conn, alias, group_id,
                                 oid))
      continue;
    if (missing_object_nack_viable(conn, gap, dedup, profile, group_id, oid,
                                   origin_ms, now_ms, now_ns))
      return true;
  }
  return false;
}

typedef enum {
  MISSING_NACK_OK = 0,
  MISSING_NACK_SUB_GONE,
  MISSING_NACK_AGG_EXHAUSTED,
} missing_nack_result_t;

static missing_nack_result_t missing_set32_send_nacks(
    transport_conn_t *conn, size_t conn_idx, size_t active_conns, uint8_t alias,
    uint64_t generation, transport_object_gap_state_t *gap,
    const transport_track_profile_t *profile,
    const missing_set32_target_t *target, bool skip_active_assembler,
    int64_t now_ms, uint64_t now_ns, size_t agg_nack_limit, size_t *budget,
    uint64_t *out_agg_wait, bool *out_completed_pass, int64_t *out_each_sent_ms,
    bool *out_sent_any, bool *out_window_changed) {
  transport_t *t = conn->transport;
  uint32_t first_bit = target->set->cursor % QLINQ_RECOVERY_WINDOW_OBJECTS;
  bool completed = true;
  bool sent_any = false;
  if (out_window_changed)
    *out_window_changed = false;
  for (uint32_t attempt = 0; attempt < QLINQ_RECOVERY_WINDOW_OBJECTS;
       attempt++) {
    if ((target->active && !*target->active) || target->set->mask == 0)
      break;
    uint64_t group_id = *target->group_id;
    uint64_t base = *target->base;
    uint64_t limit = target->limit ? *target->limit : UINT64_MAX;
    int64_t origin_ms = *target->origin_ms;
    uint32_t bit = (first_bit + attempt) % QLINQ_RECOVERY_WINDOW_OBJECTS;
    if ((target->set->mask & (UINT32_C(1) << bit)) == 0 ||
        bit > UINT64_MAX - base)
      continue;
    uint64_t oid = base + bit;
    if (oid > limit)
      continue;
    if (*budget == 0) {
      completed = false;
      break;
    }
    const transport_subscription_state_t *cur_sub =
        transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
    bool dedup_done =
        cur_sub && transport_dedup_should_drop(&cur_sub->dedup, group_id, oid);
    if (dedup_done || !profile->reactive_repair ||
        missing_object_retirement_due(gap, cur_sub ? &cur_sub->dedup : NULL,
                                      profile, group_id, oid, origin_ms, now_ms,
                                      now_ns)) {
      if (transport_recovery_retire(conn, alias, group_id, oid))
        (*budget)--;
      if (!recovery_subscription_current(conn, alias, generation))
        return MISSING_NACK_SUB_GONE;
      if ((target->active && !*target->active) || target->set->mask == 0)
        break;
      if (*target->group_id != group_id || *target->base != base) {
        if (out_window_changed)
          *out_window_changed = true;
        break;
      }
      continue;
    }
    if (!missing_object_nack_viable(conn, gap, cur_sub ? &cur_sub->dedup : NULL,
                                    profile, group_id, oid, origin_ms, now_ms,
                                    now_ns))
      continue;
    if (skip_active_assembler &&
        transport_find_assembler(conn, alias, group_id, oid))
      continue;
    uint64_t wait = transport_repair_limiter_wait_ms(&t->aggregate_nack_limiter,
                                                     agg_nack_limit, now_ms);
    if (wait != 0) {
      *out_agg_wait = wait;
      return MISSING_NACK_AGG_EXHAUSTED;
    }
    if (transport_recovery_send_nack(conn, alias, group_id, oid, NULL, 0,
                                     true)) {
      target->set->cursor =
          (uint8_t)((bit + 1U) % QLINQ_RECOVERY_WINDOW_OBJECTS);
      sent_any = true;
      if (out_each_sent_ms)
        *out_each_sent_ms = now_ms;
      (*budget)--;
      t->recovery_conn_cursor = (conn_idx + 1U) % active_conns;
    } else {
      completed = false;
      break;
    }
  }
  if (out_completed_pass)
    *out_completed_pass = completed;
  if (out_sent_any)
    *out_sent_any = sent_any;
  return MISSING_NACK_OK;
}

static void missing_set32_next_deadline(
    const transport_missing_set32_t *set, uint64_t base, uint64_t limit,
    const transport_object_gap_state_t *gap,
    const transport_dedup_horizon_t *dedup,
    const transport_track_profile_t *profile, uint64_t group_id,
    int64_t first_ms, int64_t *inout_expires) {
  if (set->mask == 0)
    return;
  for (uint32_t b = 0; b < QLINQ_RECOVERY_WINDOW_OBJECTS; b++) {
    if ((set->mask & (UINT32_C(1) << b)) == 0 || b > UINT64_MAX - base ||
        base + b > limit)
      continue;
    int64_t due = missing_object_retirement_ms(gap, dedup, profile, group_id,
                                               base + b, first_ms);
    if (due < *inout_expires)
      *inout_expires = due;
  }
}

static void retire_due_objects(transport_conn_t *conn, int64_t now_ms,
                               uint64_t now_ns, size_t *budget) {
  if (!(conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT))
    return;
  for (size_t i = 0; i < conn->receive_subscriptions.capacity && *budget; i++) {
    const track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
    if (!sub->active)
      continue;
    transport_track_profile_t profile =
        transport_get_receive_track_profile(conn->transport, &sub->track_id);
    if (!profile.checkpoint_recovery)
      continue;
    uint8_t alias = sub->alias;
    transport_subscription_state_t *state =
        transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
    uint64_t generation = state->generation;
    transport_object_gap_state_t *gap = &state->object_gap;
    uint8_t first_idx = (gap->active_slot ^ 1U) & 1U;
    bool sub_gone = false;
    for (uint8_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS && *budget; pass++) {
      uint8_t idx = pass == 0 ? first_idx : (first_idx ^ 1U);
      transport_group_gap_slot_t *gslot = &gap->groups[idx];
      missing_set32_target_t target = {.set = &gslot->pending,
                                       .group_id = &gslot->group_id,
                                       .base = &gslot->pending_base,
                                       .origin_ms =
                                           &gslot->first_missing_at_ms};
      missing_retire_result_t rc =
          missing_set32_retire_due(conn, alias, generation, gap, &state->dedup,
                                   &profile, &target, now_ms, now_ns, budget);
      if (rc == MISSING_RETIRE_BACKPRESSURE)
        return;
      if (rc == MISSING_RETIRE_SUB_GONE) {
        sub_gone = true;
        break;
      }
    }
    if (sub_gone)
      continue;
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS && *budget; j++) {
      transport_recovery_window_t *w = &gap->recovery_windows[j];
      if (!w->active)
        continue;
      missing_set32_target_t target = {.set = &w->missing,
                                       .active = &w->active,
                                       .group_id = &w->group_id,
                                       .base = &w->first_object_id,
                                       .limit = &w->final_object_id,
                                       .origin_ms = &w->created_at_ms};
      missing_retire_result_t rc =
          missing_set32_retire_due(conn, alias, generation, gap, &state->dedup,
                                   &profile, &target, now_ms, now_ns, budget);
      if (rc == MISSING_RETIRE_BACKPRESSURE)
        return;
      if (rc == MISSING_RETIRE_SUB_GONE)
        break;
    }
  }
}

void transport_retire_incomplete_assembler(transport_conn_t *conn,
                                           frame_assembler_t *asm_slot,
                                           bool allow_wire_retire,
                                           bool playout_expired, int64_t now_ms,
                                           bool release_buffers) {
  if (!conn || !conn->transport || !asm_slot)
    return;
  transport_t *t = conn->transport;
  uint8_t alias = asm_slot->track_id;
  uint64_t group_id = asm_slot->group_id;
  uint64_t object_id = asm_slot->object_id;
  uint16_t mask_len = asm_slot->capacity_symbols > asm_slot->total_symbols
                          ? asm_slot->capacity_symbols
                          : asm_slot->total_symbols;
  moq_track_id_t resolved_track;
  if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions, alias,
                                            &resolved_track) != 0) {
    if (release_buffers) {
      transport_release_assembler(t, asm_slot);
    } else {
      transport_unindex_assembler(asm_slot);
      asm_slot->total_symbols = 0;
    }
    return;
  }
  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, &resolved_track);
  if (allow_wire_retire && profile.checkpoint_recovery &&
      assembler_retirement_due(&profile, asm_slot, playout_expired, now_ms) &&
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) != 0) {
    (void)transport_recovery_retire(conn, alias, group_id, object_id);
    return;
  }
  /* assembler timeout or slot eviction is terminal for fixed-rate and
   * non-reactive tracks; reactive checkpoint tracks save partial delivery
   * bitmasks so whole-object repair cannot re-emit early records */
  bool terminal =
      !profile.checkpoint_recovery ||
      (!profile.reactive_repair &&
       (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) == 0);
  transport_subscription_state_t *sub_st =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  uint64_t gen = sub_st ? sub_st->generation : 0;
  uint64_t disp_group = 0, disp_object = 0;
  bool displaced = false;
  if (sub_st) {
    if (terminal) {
      transport_dedup_mark_terminal(&sub_st->dedup, group_id, object_id);
    } else {
      displaced = transport_dedup_save_partial(
          &sub_st->dedup, group_id, object_id, asm_slot->delivered_mask,
          mask_len, &disp_group, &disp_object);
    }
  }
  if (release_buffers) {
    transport_release_assembler(t, asm_slot);
  } else {
    transport_unindex_assembler(asm_slot);
    asm_slot->total_symbols = 0;
  }
  if (displaced) {
    if (profile.checkpoint_recovery) {
      (void)transport_recovery_retire(conn, alias, disp_group, disp_object);
      if (!recovery_subscription_current(conn, alias, gen))
        return;
    } else {
      frame_assembler_t *disp_asm =
          transport_find_assembler(conn, alias, disp_group, disp_object);
      if (disp_asm)
        transport_reset_assembler(t, disp_asm);
    }
  }
  transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                          .conn = conn,
                          .track_id = resolved_track,
                          .loss_terminal = terminal,
                          .object = {.track_id = resolved_track,
                                     .group_id = group_id,
                                     .object_id = object_id}};
  t->stats.ep.fec_objects_lost++;
  transport_emit_event(t, &ev);
}

static uint16_t assembler_target_symbols(const frame_assembler_t *assembler) {
  uint16_t effective_k =
      assembler->k_known ? assembler->data_symbols : assembler->total_symbols;
  if (assembler->ir_slack == 0U)
    return effective_k;
  return effective_k <= UINT16_MAX - assembler->ir_slack
             ? (uint16_t)(effective_k + assembler->ir_slack)
             : UINT16_MAX;
}

static uint16_t plan_rateless_assembler_nack(const transport_t *t,
                                             frame_assembler_t *asm_slot,
                                             uint16_t effective_k,
                                             const uint16_t **out_missing) {
  *out_missing = NULL;
  uint16_t target = assembler_target_symbols(asm_slot);
  if (asm_slot->received_count >= target)
    return 0U;

  uint16_t ir_slack = asm_slot->ir_slack > QLINQ_HARQ_IR_SLACK
                          ? asm_slot->ir_slack
                          : QLINQ_HARQ_IR_SLACK;
  if (!asm_slot->k_known) {
    uint16_t deficit = (uint16_t)(target - asm_slot->received_count);
    return deficit <= TRANSPORT_REPAIR_MAX_SYMBOLS - ir_slack
               ? (uint16_t)(deficit + ir_slack)
               : TRANSPORT_REPAIR_MAX_SYMBOLS;
  }

  uint16_t rx_sys = 0;
  uint16_t miss_sys = 0;
  for (uint16_t s = 0; s < effective_k; s++) {
    if (asm_slot->received_mask[s]) {
      rx_sys++;
    } else {
      if (miss_sys < QLINQ_HARQ_SACK_THRESHOLD)
        asm_slot->missing_indices[miss_sys] = s;
      miss_sys++;
    }
  }
  if (miss_sys == 0U)
    return 0U;

  uint16_t rx_repairs = asm_slot->received_count > rx_sys
                            ? (uint16_t)(asm_slot->received_count - rx_sys)
                            : 0U;
  uint16_t target_repairs = miss_sys <= UINT16_MAX - ir_slack
                                ? (uint16_t)(miss_sys + ir_slack)
                                : UINT16_MAX;
  uint16_t ir_deficit = target_repairs > rx_repairs
                            ? (uint16_t)(target_repairs - rx_repairs)
                            : 0U;
  if (ir_deficit == 0U)
    return 0U;

  /* harq SACK fast-path: retransmit small systematic drops directly when
   * no more expensive than IR (or with zero parity) to avoid FEC decode */
  if (t->repair_mode == QLINQ_REPAIR_AUTO &&
      miss_sys <= QLINQ_HARQ_SACK_THRESHOLD &&
      (rx_repairs == 0U || miss_sys <= ir_deficit)) {
    *out_missing = asm_slot->missing_indices;
    return miss_sys;
  }

  return ir_deficit > TRANSPORT_REPAIR_MAX_SYMBOLS
             ? TRANSPORT_REPAIR_MAX_SYMBOLS
             : ir_deficit;
}

void transport_recovery_tick(transport_t *t, int64_t now_nack_ms) {
  /* Expiration releases memory and reports loss even when the receiver-wide
   * NACK budget is exhausted. It must not be gated by request admission. */
  size_t active_conns = transport_connection_count(t);
  size_t retirement_budget = 32;
  uint64_t now_ns = transport_now_ns(t);
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    transport_recovery_flush_acks(conn);
    for (size_t s = 0; s < conn->receive_subscriptions.capacity; s++) {
      const track_subscription_t *sub = &conn->receive_subscriptions.entries[s];
      if (!sub->active)
        continue;
      if (transport_get_receive_track_profile(t, &sub->track_id)
              .checkpoint_recovery)
        transport_recovery_refill_frontier_gaps(conn, sub->alias, now_nack_ms);
    }
    retire_due_objects(conn, now_nack_ms, now_ns, &retirement_budget);
    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      frame_assembler_t *asm_slot = &conn->receive->assemblers[i];
      if (asm_slot->total_symbols == 0)
        continue;
      bool playout_expired = asm_slot->has_playout_deadline &&
                             !asm_slot->playout_unlimited &&
                             now_ns >= asm_slot->playout_expires_ns;
      if (playout_expired ||
          now_nack_ms >= assembler_deadline_ms(t, asm_slot)) {
        transport_retire_incomplete_assembler(
            conn, asm_slot, true, playout_expired, now_nack_ms, true);
      }
    }
  }

  /* Bound aggregate feedback and rotate the starting peer after admission.
   * Skip the more expensive alias/repair scans while no token is available. */
  size_t object_nack_budget = 32;
  size_t agg_nack_limit =
      transport_effective_repair_limit(t, NULL, QLINQ_LIMITER_AGGREGATE_NACK);
  uint64_t aggregate_wait = transport_repair_limiter_wait_ms(
      &t->aggregate_nack_limiter, agg_nack_limit, now_nack_ms);
  if (aggregate_wait != 0)
    goto aggregate_nack_exhausted;
  t->aggregate_nack_retry_at_ms = 0;
  size_t recovery_start =
      active_conns == 0 ? 0 : t->recovery_conn_cursor % active_conns;
  for (size_t offset = 0; offset < active_conns; offset++) {
    size_t c = (recovery_start + offset) % active_conns;
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;

    for (size_t slot = 0;
         slot < conn->receive_subscriptions.capacity && object_nack_budget > 0;
         slot++) {
      const track_subscription_t *sub =
          &conn->receive_subscriptions.entries[slot];
      /* object gaps and checkpoint windows exist only for rateless data */
      transport_track_profile_t profile =
          transport_get_receive_track_profile(t, &sub->track_id);
      if (!sub->active)
        continue;
      if (!profile.checkpoint_recovery) {
        if (!profile.reactive_repair)
          continue;
        transport_subscription_state_t *f_sub =
            transport_subscriptions_get_state(&conn->receive_subscriptions,
                                              sub->alias);
        if (!f_sub || f_sub->pending_frontier_nack_mask == 0)
          continue;
        int64_t f_delay = fast_gap_nack_delay_ms(conn, f_sub);
        for (size_t fi = 0;
             fi < QLINQ_RECOVERY_WINDOW_OBJECTS && object_nack_budget > 0;
             fi++) {
          transport_pending_frontier_nack_t *fs =
              &f_sub->pending_frontier_nacks[fi];
          if (!fs->active)
            continue;
          if (transport_dedup_should_drop(&f_sub->dedup, fs->group_id,
                                          fs->object_id) ||
              transport_find_assembler(conn, sub->alias, fs->group_id,
                                       fs->object_id) != NULL) {
            fs->active = false;
            f_sub->pending_frontier_nack_mask &= ~(UINT32_C(1) << fi);
            continue;
          }
          if (now_nack_ms - fs->detected_at_ms < f_delay)
            continue;
          if (!pending_frontier_nack_viable(conn, &profile, fs, now_nack_ms,
                                            now_ns)) {
            t->stats.ep.nacks_suppressed_by_deadline++;
            fs->active = false;
            f_sub->pending_frontier_nack_mask &= ~(UINT32_C(1) << fi);
            continue;
          }
          aggregate_wait = transport_repair_limiter_wait_ms(
              &t->aggregate_nack_limiter, agg_nack_limit, now_nack_ms);
          if (aggregate_wait != 0)
            goto aggregate_nack_exhausted;
          if (transport_recovery_send_nack(conn, sub->alias, fs->group_id,
                                           fs->object_id, NULL, 0, true)) {
            fs->active = false;
            f_sub->pending_frontier_nack_mask &= ~(UINT32_C(1) << fi);
            object_nack_budget--;
            t->recovery_conn_cursor = (c + 1U) % active_conns;
          }
        }
        continue;
      }
      uint8_t alias = sub->alias;
      const transport_subscription_state_t *gap_sub =
          transport_subscriptions_get_state(&conn->receive_subscriptions,
                                            alias);
      uint64_t generation = gap_sub->generation;
      transport_object_gap_state_t *gap = transport_object_gap(conn, alias);
      if (!gap)
        continue;
      uint8_t first_idx = (gap->active_slot ^ 1U) & 1U;
      for (uint8_t slot_pass = 0;
           slot_pass < QLINQ_GAP_GROUP_SLOTS && object_nack_budget > 0;
           slot_pass++) {
        uint8_t idx = slot_pass == 0 ? first_idx : (first_idx ^ 1U);
        transport_group_gap_slot_t *gslot = &gap->groups[idx];
      retry_gslot:
        if (object_nack_budget == 0 || gslot->pending.mask == 0)
          continue;
        int64_t gap_delay = gap_slot_nack_delay_ms(conn, gap_sub, gslot);
        if (now_nack_ms - gslot->detected_at_ms >= gap_delay) {
          int64_t default_max_age = assembler_default_max_age_ms(t);
          int64_t gap_max_age =
              profile.policy.enabled && profile.policy.max_object_age_ms != 0
                  ? (int64_t)profile.policy.max_object_age_ms
                  : default_max_age;
          const transport_subscription_state_t *g_sub =
              transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                alias);
          const transport_dedup_horizon_t *g_dedup =
              g_sub ? &g_sub->dedup : NULL;
          if ((conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) ==
              0) {
            for (uint32_t b = 0; b < 32; b++) {
              if ((gslot->pending.mask & (1U << b)) == 0)
                continue;
              bool f_unlim = false;
              uint64_t f_exp_ns = 0;
              bool expire_bit =
                  lookup_missing_object_deadline(gap, g_dedup, gslot->group_id,
                                                 gslot->pending_base + b,
                                                 &f_unlim, &f_exp_ns)
                      ? (f_unlim ? (now_nack_ms - gslot->first_missing_at_ms >=
                                    default_max_age)
                                 : (now_ns >= f_exp_ns))
                      : (now_nack_ms - gslot->first_missing_at_ms >=
                         gap_max_age);
              if (expire_bit)
                gslot->pending.mask &= ~(1U << b);
            }
            if (gslot->pending.mask == 0)
              gslot->pending.cursor = 0;
          }
          bool any_gap_viable =
              !profile.reactive_repair ||
              (gslot->pending.mask != 0 &&
               missing_set32_any_viable(
                   &gslot->pending, gslot->pending_base, UINT64_MAX, false,
                   conn, alias, gap, g_dedup, &profile, gslot->group_id,
                   gslot->first_missing_at_ms, now_nack_ms, now_ns));
          if (gslot->pending.mask != 0 && profile.reactive_repair &&
              !any_gap_viable) {
            if (gslot->detected_at_ms <= now_nack_ms) {
              t->stats.ep.nacks_suppressed_by_deadline++;
              gslot->detected_at_ms =
                  gslot->first_missing_at_ms > INT64_MAX - default_max_age
                      ? INT64_MAX
                      : gslot->first_missing_at_ms + default_max_age;
            }
          } else if (gslot->pending.mask != 0) {
            bool completed_pass = true, sent_any = false,
                 window_changed = false;
            missing_set32_target_t target = {.set = &gslot->pending,
                                             .group_id = &gslot->group_id,
                                             .base = &gslot->pending_base,
                                             .origin_ms =
                                                 &gslot->first_missing_at_ms};
            missing_nack_result_t res = missing_set32_send_nacks(
                conn, c, active_conns, alias, generation, gap, &profile,
                &target, false, now_nack_ms, now_ns, agg_nack_limit,
                &object_nack_budget, &aggregate_wait, &completed_pass, NULL,
                &sent_any, &window_changed);
            if (res == MISSING_NACK_AGG_EXHAUSTED)
              goto aggregate_nack_exhausted;
            if (res == MISSING_NACK_SUB_GONE)
              goto next_receive_subscription;
            if (window_changed)
              goto retry_gslot;
            if (completed_pass && sent_any)
              gslot->detected_at_ms = now_nack_ms > gslot->first_missing_at_ms
                                          ? now_nack_ms
                                          : gslot->first_missing_at_ms + 1;
          }
        }
      }

      for (size_t window_index = 0;
           window_index < QLINQ_RECOVERY_MAX_WINDOWS && object_nack_budget > 0;
           window_index++) {
        transport_recovery_window_t *window =
            &gap->recovery_windows[window_index];
      retry_window:
        if (object_nack_budget == 0)
          break;
        if (!window->active || !window->missing.mask)
          continue;
        int64_t retry_delay = window->last_request_ms == 0
                                  ? QLINQ_FEC_NACK_DELAY_MS
                                  : retry_nack_delay_ms(conn);
        int64_t reference_ms = window->last_request_ms == 0
                                   ? window->created_at_ms
                                   : window->last_request_ms;
        if (now_nack_ms - reference_ms < retry_delay)
          continue;
        const transport_subscription_state_t *w_sub =
            transport_subscriptions_get_state(&conn->receive_subscriptions,
                                              alias);
        bool any_win_viable =
            !profile.reactive_repair ||
            missing_set32_any_viable(
                &window->missing, window->first_object_id,
                window->final_object_id, true, conn, alias, gap,
                w_sub ? &w_sub->dedup : NULL, &profile, window->group_id,
                window->created_at_ms, now_nack_ms, now_ns);
        if (profile.reactive_repair && !any_win_viable) {
          if (window->last_request_ms == 0) {
            t->stats.ep.nacks_suppressed_by_deadline++;
            window->last_request_ms = now_nack_ms > 0 ? now_nack_ms : 1;
          }
          continue;
        }
        bool win_changed = false;
        missing_set32_target_t target = {.set = &window->missing,
                                         .active = &window->active,
                                         .group_id = &window->group_id,
                                         .base = &window->first_object_id,
                                         .limit = &window->final_object_id,
                                         .origin_ms = &window->created_at_ms};
        missing_nack_result_t res = missing_set32_send_nacks(
            conn, c, active_conns, alias, generation, gap, &profile, &target,
            true, now_nack_ms, now_ns, agg_nack_limit, &object_nack_budget,
            &aggregate_wait, NULL, &window->last_request_ms, NULL,
            &win_changed);
        if (res == MISSING_NACK_AGG_EXHAUSTED)
          goto aggregate_nack_exhausted;
        if (res == MISSING_NACK_SUB_GONE)
          goto next_receive_subscription;
        if (win_changed)
          goto retry_window;
      }
    next_receive_subscription:;
    }

    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      frame_assembler_t *asm_slot = &conn->receive->assemblers[i];
      if (asm_slot->total_symbols == 0)
        continue;

      int64_t asm_delay = assembler_nack_delay_ms(conn, asm_slot);
      int64_t asm_ref_ms = assembler_nack_ref_ms(asm_slot);
      if (now_nack_ms - asm_ref_ms >= asm_delay) {
        moq_track_id_t resolved_track;
        if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                                  asm_slot->track_id,
                                                  &resolved_track) != 0)
          continue;
        transport_track_profile_t profile =
            transport_get_receive_track_profile(t, &resolved_track);
        if (!profile.reactive_repair) {
          if (profile.checkpoint_recovery &&
              now_nack_ms - asm_slot->first_symbol_time_ms >=
                  QLINQ_FEC_NACK_DELAY_MS)
            (void)transport_recovery_retire(conn, asm_slot->track_id,
                                            asm_slot->group_id,
                                            asm_slot->object_id);
          continue; /* reactive repair disabled for this track */
        }
        qlinq_repair_mode_t repair_mode =
            transport_get_effective_repair_mode(t, conn, &resolved_track);
        uint16_t missing_count = 0;
        const uint16_t *missing = NULL;
        uint16_t effective_k = asm_slot->k_known ? asm_slot->data_symbols
                                                 : asm_slot->total_symbols;
        if (repair_mode == QLINQ_REPAIR_RATELESS) {
          missing_count =
              plan_rateless_assembler_nack(t, asm_slot, effective_k, &missing);
        } else {
          uint16_t scan_bound =
              asm_slot->total_known ? asm_slot->total_symbols : effective_k;
          for (uint16_t s = 0; s < scan_bound; s++) {
            if (!asm_slot->received_mask[s] &&
                missing_count < TRANSPORT_REPAIR_MAX_SYMBOLS) {
              asm_slot->missing_indices[missing_count++] = s;
            }
          }
          missing = asm_slot->missing_indices;
        }
        if (missing_count > 0) {
          if (!assembler_nack_viable(conn, &profile, asm_slot, now_ns)) {
            if (!asm_slot->nack_deadline_suppressed) {
              asm_slot->nack_deadline_suppressed = true;
              t->stats.ep.nacks_suppressed_by_deadline++;
            }
            continue;
          }
          aggregate_wait = transport_repair_limiter_wait_ms(
              &t->aggregate_nack_limiter, agg_nack_limit, now_nack_ms);
          if (aggregate_wait != 0)
            goto aggregate_nack_exhausted;
          if (transport_recovery_send_nack(
                  conn, asm_slot->track_id, asm_slot->group_id,
                  asm_slot->object_id, missing, missing_count, false)) {
            asm_slot->nack_sent = true;
            asm_slot->last_nack_time_ms = now_nack_ms;
            t->recovery_conn_cursor = (c + 1U) % active_conns;
          }
        }
      }
    }
  }

  return;

aggregate_nack_exhausted:
  t->aggregate_nack_retry_at_ms =
      aggregate_wait == UINT64_MAX ||
              aggregate_wait > (uint64_t)(INT64_MAX - now_nack_ms)
          ? INT64_MAX
          : now_nack_ms + (int64_t)aggregate_wait;
}

static int64_t add_clamped_ms(int64_t base, int64_t delta) {
  return base > INT64_MAX - delta ? INT64_MAX : base + delta;
}

static int64_t clamp_nack_due(const transport_conn_t *conn, int64_t now,
                              int64_t due, bool nack_stream_ready) {
  if (due > now)
    return due;
  const transport_t *t = conn->transport;
  transport_repair_limiter_t peer = conn->nack_request_limiter;
  transport_repair_limiter_t agg = t->aggregate_nack_limiter;
  size_t peer_limit =
      transport_effective_repair_limit(t, conn, QLINQ_LIMITER_PEER_REPAIR);
  size_t agg_limit =
      transport_effective_repair_limit(t, NULL, QLINQ_LIMITER_AGGREGATE_NACK);
  uint64_t peer_wait = transport_repair_limiter_wait_ms(&peer, peer_limit, now);
  uint64_t agg_wait = transport_repair_limiter_wait_ms(&agg, agg_limit, now);
  uint64_t wait = peer_wait > agg_wait ? peer_wait : agg_wait;
  if (wait != 0) {
    return wait == UINT64_MAX || wait > (uint64_t)(INT64_MAX - now)
               ? INT64_MAX
               : now + (int64_t)wait;
  }
  if (!nack_stream_ready)
    return add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
  return due;
}

int64_t transport_recovery_deadline(const transport_conn_t *conn) {
  const transport_t *t = conn->transport;
  int64_t first_timeout = INT64_MAX;
  int64_t now = transport_now_ms(t);
  uint64_t now_ns = transport_now_ns(t);
  bool retirement_ready = transport_stream_can_accept(
      conn->stream,
      QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_OBJECT_RETIRE_SIZE, false);
  bool ack_ready = transport_stream_can_accept(
      conn->stream,
      QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
      false);
  bool nack_stream_ready = transport_stream_can_accept(
      conn->stream, QLINQ_WIRE_FRAME_HEADER_SIZE + 20U, true);
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *assembler = &conn->receive->assemblers[i];
    if (assembler->total_symbols == 0)
      continue;
    int64_t expires = assembler_deadline_ms(t, assembler);
    bool playout_expired = assembler->has_playout_deadline &&
                           !assembler->playout_unlimited &&
                           now_ns >= assembler->playout_expires_ns;
    if (playout_expired && now < expires)
      expires = now;
    moq_track_id_t track;
    bool has_track =
        transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                              assembler->track_id, &track) == 0;
    transport_track_profile_t profile = {0};
    if (has_track)
      profile = transport_get_receive_track_profile(t, &track);
    if (expires <= now && !retirement_ready && has_track &&
        profile.checkpoint_recovery &&
        assembler_retirement_due(&profile, assembler, playout_expired, now)) {
      expires = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
    }
    if (expires < first_timeout)
      first_timeout = expires;
    uint16_t target_symbols = assembler_target_symbols(assembler);
    if (has_track && profile.reactive_repair &&
        assembler->received_count < target_symbols &&
        !assembler->nack_deadline_suppressed &&
        assembler_nack_viable(conn, &profile, assembler, now_ns)) {
      int64_t nack_due =
          add_clamped_ms(assembler_nack_ref_ms(assembler),
                         assembler_nack_delay_ms(conn, assembler));
      nack_due = clamp_nack_due(conn, now, nack_due, nack_stream_ready);
      if (nack_due < first_timeout)
        first_timeout = nack_due;
    }
  }
  bool has_retirement_cap =
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) != 0;
  for (size_t i = 0; i < conn->receive_subscriptions.capacity; i++) {
    const track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
    if (!sub->active)
      continue;
    transport_track_profile_t profile =
        transport_get_receive_track_profile(t, &sub->track_id);
    if (!profile.checkpoint_recovery) {
      if (!profile.reactive_repair)
        continue;
      const transport_subscription_state_t *f_sub =
          transport_subscriptions_get_state(
              (transport_subscription_table_t *)&conn->receive_subscriptions,
              sub->alias);
      if (!f_sub || f_sub->pending_frontier_nack_mask == 0)
        continue;
      int64_t f_delay = fast_gap_nack_delay_ms(conn, f_sub);
      for (size_t fi = 0; fi < QLINQ_RECOVERY_WINDOW_OBJECTS; fi++) {
        const transport_pending_frontier_nack_t *fs =
            &f_sub->pending_frontier_nacks[fi];
        if (!fs->active)
          continue;
        int64_t due = clamp_nack_due(
            conn, now, add_clamped_ms(fs->detected_at_ms, f_delay),
            nack_stream_ready);
        if (due < first_timeout)
          first_timeout = due;
      }
      continue;
    }
    const transport_object_gap_state_t *gap =
        transport_object_gap((transport_conn_t *)conn, sub->alias);
    if (!gap)
      continue;

    const transport_recovery_window_t *first_window =
        find_earliest_recovery_window(gap);
    if ((gap->ack_pending ||
         (first_window && first_window->missing.mask == 0)) &&
        !ack_ready) {
      int64_t ack_due = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
      if (ack_due < first_timeout)
        first_timeout = ack_due;
    } else if (gap->ack_pending ||
               (first_window && first_window->missing.mask == 0)) {
      if (now < first_timeout)
        first_timeout = now;
    }

    const transport_subscription_state_t *sub_state =
        transport_subscriptions_get_state(
            (transport_subscription_table_t *)&conn->receive_subscriptions,
            sub->alias);
    const transport_dedup_horizon_t *dedup =
        sub_state ? &sub_state->dedup : NULL;
    if (profile.reactive_repair) {
      for (uint8_t slot_pass = 0; slot_pass < QLINQ_GAP_GROUP_SLOTS;
           slot_pass++) {
        uint8_t idx = slot_pass == 0 ? ((gap->active_slot ^ 1U) & 1U)
                                     : (gap->active_slot & 1U);
        const transport_group_gap_slot_t *gslot = &gap->groups[idx];
        if (gslot->pending.mask != 0 &&
            missing_set32_any_viable(&gslot->pending, gslot->pending_base,
                                     UINT64_MAX, false, conn, sub->alias, gap,
                                     dedup, &profile, gslot->group_id,
                                     gslot->first_missing_at_ms, now, now_ns)) {
          int64_t gap_delay = gap_slot_nack_delay_ms(conn, sub_state, gslot);
          int64_t nack_due = add_clamped_ms(gslot->detected_at_ms, gap_delay);
          nack_due = clamp_nack_due(conn, now, nack_due, nack_stream_ready);
          if (nack_due < first_timeout)
            first_timeout = nack_due;
        }
      }
      if (transport_gap_has_active_windows(gap))
        for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
          const transport_recovery_window_t *window = &gap->recovery_windows[j];
          if (!window->active || window->missing.mask == 0 ||
              !missing_set32_any_viable(
                  &window->missing, window->first_object_id,
                  window->final_object_id, true, conn, sub->alias, gap, dedup,
                  &profile, window->group_id, window->created_at_ms, now,
                  now_ns))
            continue;
          int64_t win_due = window->last_request_ms == 0
                                ? add_clamped_ms(window->created_at_ms,
                                                 QLINQ_FEC_NACK_DELAY_MS)
                                : add_clamped_ms(window->last_request_ms,
                                                 retry_nack_delay_ms(conn));
          win_due = clamp_nack_due(conn, now, win_due, nack_stream_ready);
          if (win_due < first_timeout)
            first_timeout = win_due;
        }
    }

    if (!has_retirement_cap)
      continue;
    int64_t expires = INT64_MAX;
    for (uint8_t slot_pass = 0; slot_pass < QLINQ_GAP_GROUP_SLOTS;
         slot_pass++) {
      uint8_t idx = slot_pass == 0 ? ((gap->active_slot ^ 1U) & 1U)
                                   : (gap->active_slot & 1U);
      const transport_group_gap_slot_t *gslot = &gap->groups[idx];
      missing_set32_next_deadline(
          &gslot->pending, gslot->pending_base, UINT64_MAX, gap, dedup,
          &profile, gslot->group_id, gslot->first_missing_at_ms, &expires);
    }
    if (transport_gap_has_active_windows(gap))
      for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
        const transport_recovery_window_t *window = &gap->recovery_windows[j];
        if (window->active)
          missing_set32_next_deadline(&window->missing, window->first_object_id,
                                      window->final_object_id, gap, dedup,
                                      &profile, window->group_id,
                                      window->created_at_ms, &expires);
      }
    if (expires == INT64_MAX)
      continue;
    if (expires <= now && !retirement_ready)
      expires = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
    if (expires < first_timeout)
      first_timeout = expires;
  }
  return first_timeout;
}

bool transport_rx_history_is_terminal(
    const transport_subscription_state_t *sub_state, bool checkpoint_recovery,
    uint64_t group_id, uint64_t object_id) {
  if (!sub_state)
    return false;
  if (transport_dedup_should_drop(&sub_state->dedup, group_id, object_id))
    return true;
  if (checkpoint_recovery && transport_recovery_is_terminal(
                                 &sub_state->object_gap, group_id, object_id))
    return true;
  return false;
}

void transport_rx_history_observe(transport_subscription_state_t *sub_state,
                                  bool checkpoint_recovery, int64_t now_ms,
                                  uint64_t group_id, uint64_t object_id) {
  if (!sub_state)
    return;
  transport_dedup_observe(&sub_state->dedup, group_id, object_id);
  transport_recovery_cancel_frontier_nack(sub_state, group_id, object_id);
  if (checkpoint_recovery) {
    transport_recovery_observe_at(&sub_state->object_gap, now_ms, group_id,
                                  object_id);
    transport_recovery_sync_gap_deadlines(sub_state);
  }
}

bool transport_rx_history_note_frontier(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, uint16_t final_k, bool group_end, bool has_dl_info,
    bool unlimited, uint64_t expires_ns) {
  if (!sub_state)
    return false;
  if (!transport_dedup_remember_frontier_ex(&sub_state->dedup, group_id,
                                            object_id, final_k, group_end,
                                            has_dl_info, unlimited, expires_ns))
    return false;
  if (has_dl_info)
    transport_recovery_note_object_deadline(sub_state, group_id, object_id,
                                            unlimited, expires_ns);
  transport_dedup_note_control_group(&sub_state->dedup, group_id, object_id,
                                     group_end);
  return true;
}

void transport_rx_history_mark_terminal(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  if (!sub_state)
    return;
  transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
}

void transport_rx_history_complete(transport_conn_t *conn, uint8_t alias,
                                   bool checkpoint_recovery, uint64_t group_id,
                                   uint64_t object_id) {
  if (!conn)
    return;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (sub_state)
    transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  if (checkpoint_recovery)
    transport_recovery_delivered(conn, alias, group_id, object_id);
}

bool transport_rx_history_retire(transport_conn_t *conn, uint8_t alias,
                                 uint64_t group_id, uint64_t object_id,
                                 bool note_control_group) {
  if (!conn)
    return false;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (sub_state && note_control_group)
    transport_dedup_note_control_group(&sub_state->dedup, group_id, object_id,
                                       false);
  return transport_recovery_retire(conn, alias, group_id, object_id);
}

static const track_subscription_t *
rx_history_find_sub(const transport_conn_t *conn, const moq_track_id_t *track,
                    const transport_subscription_state_t **out_state) {
  if (out_state)
    *out_state = NULL;
  if (!conn || !track)
    return NULL;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return NULL;
  if (out_state)
    *out_state = transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                   sub->alias);
  return sub;
}

bool transport_rx_history_has_assembler(transport_conn_t *conn,
                                        const moq_track_id_t *track,
                                        uint64_t group_id, uint64_t object_id) {
  const track_subscription_t *sub = rx_history_find_sub(conn, track, NULL);
  if (!sub)
    return false;
  return transport_find_assembler(conn, sub->alias, group_id, object_id) !=
         NULL;
}

bool transport_rx_history_object_is_terminal(transport_conn_t *conn,
                                             const moq_track_id_t *track,
                                             uint64_t group_id,
                                             uint64_t object_id) {
  const transport_subscription_state_t *st = NULL;
  const track_subscription_t *sub = rx_history_find_sub(conn, track, &st);
  if (!sub || !st)
    return false;
  if (transport_find_assembler(conn, sub->alias, group_id, object_id) != NULL)
    return false;
  return transport_dedup_should_drop(&st->dedup, group_id, object_id);
}

bool transport_rx_history_earliest_group(const transport_t *t,
                                         const transport_conn_t *conn,
                                         const moq_track_id_t *track,
                                         uint64_t ceiling,
                                         uint64_t *out_group) {
  if (!conn || !track || ceiling == 0)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  uint64_t floor_gid = 0;
  bool found = false;
  uint64_t best = ceiling;

  if (st && st->object_gap.baseline_initialized) {
    floor_gid = st->object_gap.baseline_group_id;
    if (floor_gid < best) {
      best = floor_gid;
      found = true;
    }
  }
  if (t && conn->receive) {
    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      const frame_assembler_t *a = &conn->receive->assemblers[i];
      if (a->total_symbols != 0 && a->track_id == sub->alias &&
          a->group_id >= floor_gid && a->group_id < best) {
        best = a->group_id;
        found = true;
      }
    }
  }
  if (st) {
    for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
      const transport_group_horizon_t *g = &st->dedup.groups[i];
      if (g->active && g->group_id >= floor_gid && g->group_id < best) {
        best = g->group_id;
        found = true;
      }
    }
    if (transport_gap_has_active_windows(&st->object_gap)) {
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        const transport_recovery_window_t *w =
            &st->object_gap.recovery_windows[i];
        if (w->active && w->group_id >= floor_gid && w->group_id < best) {
          best = w->group_id;
          found = true;
        }
      }
    }
    for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
      const transport_group_checkpoint_t *gc =
          &st->object_gap.group_checkpoints[i];
      if (gc->active && gc->group_id >= floor_gid && gc->group_id < best) {
        best = gc->group_id;
        found = true;
      }
    }
    if (st->object_gap.checkpoint_initialized &&
        st->object_gap.checkpoint_group_id >= floor_gid &&
        st->object_gap.checkpoint_group_id < best) {
      best = st->object_gap.checkpoint_group_id;
      found = true;
    }
  }
  if (found && out_group)
    *out_group = best;
  return found;
}

bool transport_rx_history_earliest_object(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track,
                                          uint64_t group_id, uint64_t floor_id,
                                          uint64_t *out_object_id) {
  if (!t || !conn || !conn->receive || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  bool found = false;
  uint64_t best = 0;
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *a = &conn->receive->assemblers[i];
    if (a->total_symbols != 0 && a->track_id == sub->alias &&
        a->group_id == group_id && a->object_id >= floor_id &&
        (!found || a->object_id < best)) {
      best = a->object_id;
      found = true;
    }
  }
  if (found && out_object_id)
    *out_object_id = best;
  return found;
}

static bool
rx_history_group_has_pending(const transport_subscription_state_t *sub_state,
                             uint64_t group_id) {
  if (!sub_state)
    return false;
  if (transport_gap_group_has_pending(&sub_state->object_gap, group_id))
    return true;
  if (transport_gap_has_active_windows(&sub_state->object_gap)) {
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w =
          &sub_state->object_gap.recovery_windows[i];
      if (w->active && w->group_id == group_id && w->missing.mask != 0)
        return true;
    }
  }
  return false;
}

static bool rx_history_has_group_assembler(const transport_t *t,
                                           const transport_conn_t *conn,
                                           uint8_t alias, uint64_t group_id) {
  if (!t || !conn || !conn->receive)
    return false;
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *a = &conn->receive->assemblers[i];
    if (a->total_symbols != 0 && a->track_id == alias &&
        a->group_id == group_id)
      return true;
  }
  return false;
}

bool transport_rx_history_group_status(const transport_conn_t *conn,
                                       const moq_track_id_t *track,
                                       uint64_t group_id, bool *has_max_object,
                                       uint64_t *max_object_id,
                                       bool *group_closed,
                                       uint64_t *final_object_id) {
  const transport_subscription_state_t *st = NULL;
  if (!rx_history_find_sub(conn, track, &st) || !st)
    return false;
  return transport_dedup_group_status(&st->dedup, group_id, has_max_object,
                                      max_object_id, group_closed,
                                      final_object_id);
}

bool transport_rx_history_group_settled(const transport_t *t,
                                        const transport_conn_t *conn,
                                        const moq_track_id_t *track,
                                        uint64_t group_id,
                                        uint64_t next_object_id, bool exhausted,
                                        bool checkpoint_recovery) {
  if (!conn || !track)
    return true;
  const transport_subscription_state_t *st = NULL;
  const track_subscription_t *sub = rx_history_find_sub(conn, track, &st);
  if (!sub || !st)
    return true;
  if (rx_history_has_group_assembler(t, conn, sub->alias, group_id))
    return false;

  bool has_max_obj = false;
  uint64_t max_obj = 0;
  bool group_closed = false;
  uint64_t final_obj = 0;
  (void)transport_dedup_group_status(&st->dedup, group_id, &has_max_obj,
                                     &max_obj, &group_closed, &final_obj);
  if (!group_closed || !(exhausted || next_object_id > final_obj) ||
      (has_max_obj && !(exhausted || next_object_id > max_obj)))
    return false;

  if (checkpoint_recovery && rx_history_group_has_pending(st, group_id))
    return false;
  return true;
}

bool transport_rx_history_baseline(const transport_conn_t *conn,
                                   const moq_track_id_t *track,
                                   uint64_t *out_group_id,
                                   uint64_t *out_object_id) {
  const transport_subscription_state_t *st = NULL;
  if (!rx_history_find_sub(conn, track, &st) || !st ||
      !st->object_gap.baseline_initialized)
    return false;
  if (out_group_id)
    *out_group_id = st->object_gap.baseline_group_id;
  if (out_object_id)
    *out_object_id = st->object_gap.baseline_object_id;
  return true;
}

bool transport_rx_history_past_group(const transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     uint64_t target_group) {
  const transport_subscription_state_t *st = NULL;
  if (!rx_history_find_sub(conn, track, &st) || !st)
    return false;
  if (st->object_gap.baseline_initialized &&
      st->object_gap.baseline_group_id >= target_group)
    return true;
  if (st->dedup.control_group_initialized &&
      st->dedup.max_control_group_id >= target_group)
    return true;
  return false;
}

bool transport_rx_history_settled_through(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track,
                                          uint64_t group_id,
                                          uint64_t object_id) {
  if (!t || !conn || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  if (!st || transport_gap_has_pending(&st->object_gap))
    return false;
  if (transport_gap_has_active_windows(&st->object_gap)) {
    for (size_t w = 0; w < QLINQ_RECOVERY_MAX_WINDOWS; w++) {
      if (st->object_gap.recovery_windows[w].active &&
          st->object_gap.recovery_windows[w].missing.mask != 0)
        return false;
    }
  }
  if (conn->receive) {
    for (size_t a = transport_next_assembler(conn, 0);
         a < t->limits.max_active_receive_objects_per_peer;
         a = transport_next_assembler(conn, a + 1U)) {
      const frame_assembler_t *slot = &conn->receive->assemblers[a];
      if (slot->total_symbols != 0 && slot->track_id == sub->alias &&
          (slot->group_id < group_id ||
           (slot->group_id == group_id && slot->object_id <= object_id)))
        return false;
    }
  }
  return true;
}

bool transport_rx_history_remember_frontier(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, uint16_t final_k) {
  return sub_state &&
         transport_dedup_remember_frontier(&sub_state->dedup, group_id,
                                           object_id, final_k, false);
}

uint16_t transport_rx_history_lookup_frontier(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  return sub_state ? transport_dedup_lookup_frontier(&sub_state->dedup,
                                                     group_id, object_id)
                   : 0U;
}

bool transport_rx_history_lookup_frontier_deadline(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, bool *out_unlimited, uint64_t *out_expires_ns) {
  return sub_state && transport_dedup_lookup_frontier_deadline(
                          &sub_state->dedup, group_id, object_id, out_unlimited,
                          out_expires_ns);
}

uint16_t transport_rx_history_partial_span(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  return sub_state ? transport_dedup_partial_span(&sub_state->dedup, group_id,
                                                  object_id)
                   : 0U;
}

bool transport_rx_history_load_partial(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, bool *delivered_mask, uint16_t capacity) {
  return sub_state &&
         transport_dedup_load_partial(&sub_state->dedup, group_id, object_id,
                                      delivered_mask, capacity);
}
