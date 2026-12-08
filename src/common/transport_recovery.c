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
  if (conn && conn->quic) {
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
      quicly_path_stats_t stats;
      if (!quicly_is_path_available(conn->quic, p) ||
          quicly_get_path_stats(conn->quic, p, &stats) != 0 ||
          transport_path_is_suspect(&stats))
        continue;
      uint64_t srtt = transport_path_smoothed_rtt_us(&stats);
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
        uint64_t owd_us = (uint64_t)(((fp_wide_t)conn->paths[p].state.l_ewma *
                                      UINT64_C(1000000)) /
                                     FP_ONE);
        uint64_t srtt = owd_us * 2U;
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

static int64_t fast_gap_nack_delay_ms(const transport_conn_t *conn) {
  uint64_t srtt_us = 0, rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  uint64_t fast_us = rvar_us != 0 ? rvar_us : QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
  if (fast_us < QLINQ_FEC_FAST_NACK_MIN_DELAY_US)
    fast_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
  if (fast_us > QLINQ_FEC_FAST_NACK_MAX_DELAY_US)
    fast_us = QLINQ_FEC_FAST_NACK_MAX_DELAY_US;
  return (int64_t)((fast_us + UINT64_C(999)) / UINT64_C(1000));
}

static int64_t retry_nack_delay_ms(const transport_conn_t *conn) {
  uint64_t srtt_us = 0, rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  int64_t srtt_ms = (int64_t)((srtt_us + UINT64_C(999)) / UINT64_C(1000));
  return srtt_ms > QLINQ_FEC_NACK_DELAY_MS ? srtt_ms : QLINQ_FEC_NACK_DELAY_MS;
}

static int64_t assembler_nack_delay_ms(const transport_conn_t *conn,
                                       const frame_assembler_t *assembler) {
  if (assembler->nack_sent)
    return retry_nack_delay_ms(conn);
  if (assembler->gap_opened)
    return fast_gap_nack_delay_ms(conn);
  return QLINQ_FEC_NACK_DELAY_MS;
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
    uint64_t start_ns =
        assembler->first_symbol_time_ns != 0
            ? assembler->first_symbol_time_ns
            : (uint64_t)assembler->first_symbol_time_ms * UINT64_C(1000000);
    uint64_t age_ns =
        (uint64_t)profile->policy.max_object_age_ms * UINT64_C(1000000);
    exp_ns = start_ns > UINT64_MAX - age_ns ? UINT64_MAX : start_ns + age_ns;
  } else {
    return true;
  }
  if (now_ns >= exp_ns)
    return false;
  uint64_t srtt_us = 0, rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  uint64_t rem_us = (exp_ns - now_ns) / UINT64_C(1000);
  return rem_us > srtt_us + QLINQ_DEADLINE_DECODE_MARGIN_US;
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
  uint64_t srtt_us = 0, rvar_us = 0;
  conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
  uint64_t rem_us = (profile->policy.max_object_age_ms - (uint64_t)elapsed_ms) *
                    UINT64_C(1000);
  return rem_us > srtt_us + QLINQ_DEADLINE_DECODE_MARGIN_US;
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
      uint32_t bit = (uint32_t)(object_id - w->first_object_id);
      if ((w->has_deadline_mask & (UINT32_C(1) << bit)) != 0) {
        if (out_unlimited)
          *out_unlimited = (w->unlimited_mask & (UINT32_C(1) << bit)) != 0;
        if (out_expires_ns)
          *out_expires_ns = w->expires_at_ns[bit];
        return true;
      }
      break;
    }
    if (gap->pending_mask != 0 && gap->group_id == group_id &&
        object_id >= gap->pending_base && object_id - gap->pending_base < 32U) {
      uint32_t bit = (uint32_t)(object_id - gap->pending_base);
      if ((gap->pending_has_deadline_mask & (UINT32_C(1) << bit)) != 0) {
        if (out_unlimited)
          *out_unlimited =
              (gap->pending_unlimited_mask & (UINT32_C(1) << bit)) != 0;
        if (out_expires_ns)
          *out_expires_ns = gap->pending_expires_ns[bit];
        return true;
      }
    }
    if (gap->prev_active && gap->prev.pending_mask != 0 &&
        gap->prev.group_id == group_id && object_id >= gap->prev.pending_base &&
        object_id - gap->prev.pending_base < 32U) {
      uint32_t bit = (uint32_t)(object_id - gap->prev.pending_base);
      if ((gap->prev.pending_has_deadline_mask & (UINT32_C(1) << bit)) != 0) {
        if (out_unlimited)
          *out_unlimited =
              (gap->prev.pending_unlimited_mask & (UINT32_C(1) << bit)) != 0;
        if (out_expires_ns)
          *out_expires_ns = gap->prev.pending_expires_ns[bit];
        return true;
      }
    }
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
    uint64_t srtt_us = 0, rvar_us = 0;
    conn_min_srtt_and_var_us(conn, &srtt_us, &rvar_us);
    uint64_t rem_us = (f_exp_ns - now_ns) / UINT64_C(1000);
    return rem_us > srtt_us + QLINQ_DEADLINE_DECODE_MARGIN_US;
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

bool transport_recovery_was_delivered(const transport_object_gap_state_t *state,
                                      uint64_t object_id) {
  if (!state->delivered_initialized || object_id > state->largest_delivered)
    return false;
  uint64_t distance = state->largest_delivered - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return false;
  return (state->delivered_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

bool transport_recovery_was_retired(const transport_object_gap_state_t *state,
                                    uint64_t object_id) {
  if (!state->retired_initialized || object_id > state->largest_retired)
    return false;
  uint64_t distance = state->largest_retired - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return false;
  return (state->retired_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

static bool gap_slot_was_delivered(const transport_group_gap_slot_t *slot,
                                   uint64_t object_id) {
  if (!slot->delivered_initialized || object_id > slot->largest_delivered)
    return false;
  uint64_t distance = slot->largest_delivered - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return false;
  return (slot->delivered_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

static bool gap_slot_was_retired(const transport_group_gap_slot_t *slot,
                                 uint64_t object_id) {
  if (!slot->retired_initialized || object_id > slot->largest_retired)
    return false;
  uint64_t distance = slot->largest_retired - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return false;
  return (slot->retired_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

static void extract_group_gap_slot(const transport_object_gap_state_t *state,
                                   transport_group_gap_slot_t *slot) {
  slot->last_seen = state->last_seen;
  slot->seen_initialized = state->seen_initialized;
  slot->pending_base = state->pending_base;
  slot->pending_mask = state->pending_mask;
  slot->pending_has_deadline_mask = state->pending_has_deadline_mask;
  slot->pending_unlimited_mask = state->pending_unlimited_mask;
  memcpy(slot->pending_expires_ns, state->pending_expires_ns,
         sizeof(slot->pending_expires_ns));
  slot->pending_cursor = state->pending_cursor;
  slot->pending_datagram_gap = state->pending_datagram_gap;
  slot->frontier_seen_initialized = state->frontier_seen_initialized;
  slot->max_frontier_object_id = state->max_frontier_object_id;
  slot->frontier_scan_next = state->frontier_scan_next;
  slot->frontier_unqueued_since_ms = state->frontier_unqueued_since_ms;
  slot->group_id = state->group_id;
  slot->detected_at_ms = state->detected_at_ms;
  slot->first_missing_at_ms = state->first_missing_at_ms;
  slot->largest_delivered = state->largest_delivered;
  memcpy(slot->delivered_mask, state->delivered_mask,
         sizeof(slot->delivered_mask));
  slot->delivered_initialized = state->delivered_initialized;
  slot->largest_retired = state->largest_retired;
  memcpy(slot->retired_mask, state->retired_mask, sizeof(slot->retired_mask));
  slot->retired_initialized = state->retired_initialized;
}

static void install_group_gap_slot(transport_object_gap_state_t *state,
                                   const transport_group_gap_slot_t *slot) {
  state->last_seen = slot->last_seen;
  state->seen_initialized = slot->seen_initialized;
  state->pending_base = slot->pending_base;
  state->pending_mask = slot->pending_mask;
  state->pending_has_deadline_mask = slot->pending_has_deadline_mask;
  state->pending_unlimited_mask = slot->pending_unlimited_mask;
  memcpy(state->pending_expires_ns, slot->pending_expires_ns,
         sizeof(state->pending_expires_ns));
  state->pending_cursor = slot->pending_cursor;
  state->pending_datagram_gap = slot->pending_datagram_gap;
  state->frontier_seen_initialized = slot->frontier_seen_initialized;
  state->max_frontier_object_id = slot->max_frontier_object_id;
  state->frontier_scan_next = slot->frontier_scan_next;
  state->frontier_unqueued_since_ms = slot->frontier_unqueued_since_ms;
  state->group_id = slot->group_id;
  state->detected_at_ms = slot->detected_at_ms;
  state->first_missing_at_ms = slot->first_missing_at_ms;
  state->largest_delivered = slot->largest_delivered;
  memcpy(state->delivered_mask, slot->delivered_mask,
         sizeof(state->delivered_mask));
  state->delivered_initialized = slot->delivered_initialized;
  state->largest_retired = slot->largest_retired;
  memcpy(state->retired_mask, slot->retired_mask, sizeof(state->retired_mask));
  state->retired_initialized = slot->retired_initialized;
}

static void swap_current_and_prev_gap(transport_object_gap_state_t *state) {
  transport_group_gap_slot_t tmp;
  extract_group_gap_slot(state, &tmp);
  install_group_gap_slot(state, &state->prev);
  state->prev = tmp;
}

static void sync_gap_group(transport_object_gap_state_t *state,
                           uint64_t group_id) {
  if (!state)
    return;
  if (!state->seen_initialized && !state->delivered_initialized &&
      !state->retired_initialized && !state->frontier_seen_initialized &&
      state->pending_mask == 0) {
    state->group_id = group_id;
    return;
  }
  if (group_id <= state->group_id) {
    if (group_id < state->group_id && group_id + 1U == state->group_id &&
        !state->prev_active) {
      memset(&state->prev, 0, sizeof(state->prev));
      state->prev.group_id = group_id;
      state->prev_active = true;
    }
    return;
  }
  if (group_id == state->group_id + 1U) {
    extract_group_gap_slot(state, &state->prev);
    state->prev_active = true;
  } else {
    memset(&state->prev, 0, sizeof(state->prev));
    state->prev_active = false;
  }
  transport_group_gap_slot_t zero = {0};
  zero.group_id = group_id;
  install_group_gap_slot(state, &zero);
}

bool transport_recovery_is_terminal(const transport_object_gap_state_t *state,
                                    uint64_t group_id, uint64_t object_id) {
  if (!state)
    return false;
  bool in_missing_window = false;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    const transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id &&
        object_id >= window->first_object_id &&
        object_id <= window->final_object_id) {
      uint32_t bit = (uint32_t)(object_id - window->first_object_id);
      if ((window->missing_mask & (UINT32_C(1) << bit)) == 0)
        return true;
      in_missing_window = true;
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
  if ((state->seen_initialized || state->delivered_initialized ||
       state->retired_initialized || state->pending_mask != 0) &&
      state->group_id == group_id) {
    return transport_recovery_was_delivered(state, object_id) ||
           transport_recovery_was_retired(state, object_id);
  }
  if (state->prev_active && state->prev.group_id == group_id) {
    return gap_slot_was_delivered(&state->prev, object_id) ||
           gap_slot_was_retired(&state->prev, object_id);
  }
  return false;
}

static bool
object_is_recently_delivered(const transport_object_gap_state_t *state,
                             uint64_t object_id) {
  if (!state->delivered_initialized || object_id > state->largest_delivered)
    return false;
  uint64_t distance = state->largest_delivered - object_id;
  return distance < QLINQ_RECOVERY_HISTORY_OBJECTS &&
         (state->delivered_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

static bool
object_is_recently_terminal(const transport_object_gap_state_t *state,
                            uint64_t object_id) {
  return object_is_recently_delivered(state, object_id) ||
         (state->retired_initialized && object_id <= state->largest_retired &&
          state->largest_retired - object_id < QLINQ_RECOVERY_HISTORY_OBJECTS &&
          transport_recovery_was_retired(state, object_id));
}

static void mark_object_delivered(transport_object_gap_state_t *state,
                                  uint64_t object_id) {
  if (!state->delivered_initialized) {
    state->delivered_initialized = true;
    state->largest_delivered = object_id;
    state->delivered_mask[0] = 1;
    return;
  }
  if (object_id > state->largest_delivered) {
    uint64_t distance = object_id - state->largest_delivered;
    uint64_t shifted[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U] = {0};
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS) {
      size_t word_shift = (size_t)(distance / 64U);
      unsigned bit_shift = (unsigned)(distance % 64U);
      for (size_t dst = QLINQ_RECOVERY_HISTORY_OBJECTS / 64U; dst-- > 0;) {
        if (dst < word_shift)
          continue;
        size_t src = dst - word_shift;
        shifted[dst] = state->delivered_mask[src] << bit_shift;
        if (bit_shift != 0 && src > 0)
          shifted[dst] |= state->delivered_mask[src - 1U] >> (64U - bit_shift);
      }
    }
    memcpy(state->delivered_mask, shifted, sizeof(shifted));
    state->delivered_mask[0] |= 1;
    state->largest_delivered = object_id;
  } else {
    uint64_t distance = state->largest_delivered - object_id;
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS)
      state->delivered_mask[distance / 64U] |= UINT64_C(1) << (distance % 64U);
  }
}

static void mark_object_retired(transport_object_gap_state_t *state,
                                uint64_t object_id) {
  /* Use the same bounded history transition while keeping successful delivery
   * and abandonment distinct. Late symbols consult both histories. */
  transport_object_gap_state_t history = {
      .largest_delivered = state->largest_retired,
      .delivered_initialized = state->retired_initialized};
  memcpy(history.delivered_mask, state->retired_mask,
         sizeof(history.delivered_mask));
  mark_object_delivered(&history, object_id);
  state->largest_retired = history.largest_delivered;
  state->retired_initialized = history.delivered_initialized;
  memcpy(state->retired_mask, history.delivered_mask,
         sizeof(state->retired_mask));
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
  if (!horizon->initialized) {
    memset(horizon->groups, 0, sizeof(horizon->groups));
    horizon->initialized = true;
    horizon->max_group_id = group_id;
    horizon->min_active_group_id = group_id > 0 ? group_id - 1U : 0U;
    horizon->groups[0].active = true;
    horizon->groups[0].group_id = group_id;
    return &horizon->groups[0];
  }
  for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
    if (horizon->groups[i].active && horizon->groups[i].group_id == group_id)
      return &horizon->groups[i];
  }
  if (group_id < horizon->min_active_group_id)
    return NULL;

  if (group_id > horizon->max_group_id) {
    horizon->max_group_id = group_id;
    horizon->min_active_group_id = group_id > 0 ? group_id - 1U : 0U;
  }

  /* evict inactive slot or the oldest group below min_active_group_id */
  size_t replace = 0;
  for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
    if (!horizon->groups[i].active) {
      replace = i;
      break;
    }
    if (horizon->groups[i].group_id < horizon->groups[replace].group_id)
      replace = i;
  }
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
    shift_terminal_bitmap(gh->terminal_mask, object_id - gh->max_object_id);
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
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS)
      gh->terminal_mask[distance / 64U] |= UINT64_C(1) << (distance % 64U);
  }
  if (gh) {
    size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
    if (gh->meta[mslot].active && gh->meta[mslot].object_id == object_id)
      memset(&gh->meta[mslot], 0, sizeof(gh->meta[mslot]));
  }
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (horizon->partial[i].active &&
        horizon->partial[i].group_id == group_id &&
        horizon->partial[i].object_id == object_id)
      memset(&horizon->partial[i], 0, sizeof(horizon->partial[i]));
  }
  for (size_t i = 0; i < QLINQ_DEDUP_FRONTIER_SLOTS; i++) {
    if (horizon->frontiers[i].active &&
        horizon->frontiers[i].group_id == group_id &&
        horizon->frontiers[i].object_id == object_id)
      memset(&horizon->frontiers[i], 0, sizeof(horizon->frontiers[i]));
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
  /* promote displaced partial object to terminal so late repair never
   * re-emits records that were already delivered early */
  transport_dedup_mark_terminal(horizon, old_group, old_object);
  horizon->partial_cursor = (slot + 1U) % QLINQ_DEDUP_PARTIAL_SLOTS;
  horizon->partial[slot].active = true;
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
  if (!horizon || !delivered_mask || capacity == 0)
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
  if (!horizon)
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

bool transport_dedup_remember_frontier_ex(transport_dedup_horizon_t *horizon,
                                          uint64_t group_id, uint64_t object_id,
                                          uint16_t final_k, bool group_end,
                                          bool has_deadline_info,
                                          bool deadline_unlimited,
                                          uint64_t expires_at_ns) {
  (void)group_end;
  if (!horizon || final_k == 0 || final_k > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return false;
  const transport_group_horizon_t *existing_gh =
      find_group_horizon_const(horizon, group_id);
  if (existing_gh) {
    size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
    if (existing_gh->meta[mslot].active &&
        existing_gh->meta[mslot].object_id == object_id &&
        existing_gh->meta[mslot].final_k != 0 &&
        existing_gh->meta[mslot].final_k != final_k)
      return false;
  }
  for (size_t i = 0; i < QLINQ_DEDUP_FRONTIER_SLOTS; i++) {
    if (horizon->frontiers[i].active &&
        horizon->frontiers[i].group_id == group_id &&
        horizon->frontiers[i].object_id == object_id) {
      if (horizon->frontiers[i].final_k != final_k)
        return false;
      if (has_deadline_info && !horizon->frontiers[i].has_deadline_info) {
        horizon->frontiers[i].has_deadline_info = true;
        horizon->frontiers[i].deadline_unlimited = deadline_unlimited;
        horizon->frontiers[i].expires_at_ns = expires_at_ns;
      }
      transport_group_horizon_t *gh =
          get_or_open_group_horizon(horizon, group_id);
      if (gh && !transport_dedup_should_drop(horizon, group_id, object_id)) {
        size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
        if (!gh->meta[mslot].active || gh->meta[mslot].object_id != object_id) {
          gh->meta[mslot] = (transport_horizon_frontier_t){
              .object_id = object_id,
              .expires_at_ns = deadline_unlimited ? 0U : expires_at_ns,
              .final_k = final_k,
              .active = 1U,
              .has_deadline_info = has_deadline_info ? 1U : 0U,
              .deadline_unlimited = deadline_unlimited ? 1U : 0U};
        } else {
          gh->meta[mslot].final_k = final_k;
          if (has_deadline_info && !gh->meta[mslot].has_deadline_info) {
            gh->meta[mslot].has_deadline_info = 1U;
            gh->meta[mslot].deadline_unlimited = deadline_unlimited ? 1U : 0U;
            gh->meta[mslot].expires_at_ns =
                deadline_unlimited ? 0U : expires_at_ns;
          }
        }
      }
      return true;
    }
  }
  transport_dedup_observe(horizon, group_id, object_id);
  if (transport_dedup_should_drop(horizon, group_id, object_id))
    return true;
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (gh) {
    size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
    bool keep_prev_dl = !has_deadline_info && gh->meta[mslot].active &&
                        gh->meta[mslot].object_id == object_id &&
                        gh->meta[mslot].has_deadline_info != 0;
    bool eff_has_dl = has_deadline_info || keep_prev_dl;
    bool eff_unlim = keep_prev_dl ? (gh->meta[mslot].deadline_unlimited != 0)
                                  : deadline_unlimited;
    uint64_t eff_exp_ns = keep_prev_dl
                              ? gh->meta[mslot].expires_at_ns
                              : (deadline_unlimited ? 0U : expires_at_ns);
    gh->meta[mslot] = (transport_horizon_frontier_t){
        .object_id = object_id,
        .expires_at_ns = eff_exp_ns,
        .final_k = final_k,
        .active = 1U,
        .has_deadline_info = eff_has_dl ? 1U : 0U,
        .deadline_unlimited = eff_unlim ? 1U : 0U};
  }
  for (size_t off = 0; off < QLINQ_DEDUP_FRONTIER_SLOTS; off++) {
    size_t idx = (horizon->frontier_cursor + off) % QLINQ_DEDUP_FRONTIER_SLOTS;
    if (!horizon->frontiers[idx].active ||
        (horizon->initialized &&
         horizon->frontiers[idx].group_id < horizon->min_active_group_id) ||
        transport_dedup_should_drop(horizon, horizon->frontiers[idx].group_id,
                                    horizon->frontiers[idx].object_id)) {
      horizon->frontier_cursor = (idx + 1U) % QLINQ_DEDUP_FRONTIER_SLOTS;
      horizon->frontiers[idx] =
          (transport_known_frontier_t){.active = true,
                                       .group_id = group_id,
                                       .object_id = object_id,
                                       .final_k = final_k,
                                       .has_deadline_info = has_deadline_info,
                                       .deadline_unlimited = deadline_unlimited,
                                       .expires_at_ns = expires_at_ns};
      return true;
    }
  }
  size_t slot = horizon->frontier_cursor % QLINQ_DEDUP_FRONTIER_SLOTS;
  horizon->frontier_cursor = (slot + 1U) % QLINQ_DEDUP_FRONTIER_SLOTS;
  horizon->frontiers[slot] =
      (transport_known_frontier_t){.active = true,
                                   .group_id = group_id,
                                   .object_id = object_id,
                                   .final_k = final_k,
                                   .has_deadline_info = has_deadline_info,
                                   .deadline_unlimited = deadline_unlimited,
                                   .expires_at_ns = expires_at_ns};
  return true;
}

bool transport_dedup_remember_frontier(transport_dedup_horizon_t *horizon,
                                       uint64_t group_id, uint64_t object_id,
                                       uint16_t final_k, bool group_end) {
  return transport_dedup_remember_frontier_ex(
      horizon, group_id, object_id, final_k, group_end, false, false, 0);
}

uint16_t
transport_dedup_lookup_frontier(const transport_dedup_horizon_t *horizon,
                                uint64_t group_id, uint64_t object_id) {
  if (!horizon)
    return 0;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (gh) {
    size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
    if (gh->meta[mslot].active && gh->meta[mslot].object_id == object_id &&
        gh->meta[mslot].final_k != 0)
      return gh->meta[mslot].final_k;
  }
  for (size_t i = 0; i < QLINQ_DEDUP_FRONTIER_SLOTS; i++) {
    if (horizon->frontiers[i].active &&
        horizon->frontiers[i].group_id == group_id &&
        horizon->frontiers[i].object_id == object_id)
      return horizon->frontiers[i].final_k;
  }
  return 0;
}

bool transport_dedup_lookup_frontier_deadline(
    const transport_dedup_horizon_t *horizon, uint64_t group_id,
    uint64_t object_id, bool *out_unlimited, uint64_t *out_expires_ns) {
  if (out_unlimited)
    *out_unlimited = false;
  if (out_expires_ns)
    *out_expires_ns = 0;
  if (!horizon)
    return false;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (gh) {
    size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
    if (gh->meta[mslot].active && gh->meta[mslot].object_id == object_id &&
        gh->meta[mslot].has_deadline_info != 0) {
      if (out_unlimited)
        *out_unlimited = gh->meta[mslot].deadline_unlimited != 0;
      if (out_expires_ns)
        *out_expires_ns = gh->meta[mslot].expires_at_ns;
      return true;
    }
  }
  for (size_t i = 0; i < QLINQ_DEDUP_FRONTIER_SLOTS; i++) {
    if (horizon->frontiers[i].active &&
        horizon->frontiers[i].group_id == group_id &&
        horizon->frontiers[i].object_id == object_id &&
        horizon->frontiers[i].has_deadline_info) {
      if (out_unlimited)
        *out_unlimited = horizon->frontiers[i].deadline_unlimited;
      if (out_expires_ns)
        *out_expires_ns = horizon->frontiers[i].expires_at_ns;
      return true;
    }
  }
  return false;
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

static void retire_recovery_through(transport_conn_t *conn, uint8_t alias,
                                    uint64_t group_id,
                                    uint64_t final_object_id) {
  if (!conn || !conn->transport)
    return;
  transport_t *t = conn->transport;
  transport_object_gap_state_t *gap = transport_object_gap(conn, alias);
  bool swapped = gap && gap->prev_active && gap->prev.group_id == group_id;
  if (swapped)
    swap_current_and_prev_gap(gap);
  if (gap && gap->group_id == group_id &&
      gap->frontier_scan_next <= final_object_id &&
      final_object_id < UINT64_MAX)
    gap->frontier_scan_next = final_object_id + 1U;
  if (gap && gap->pending_mask != 0 && gap->group_id == group_id &&
      gap->pending_base <= final_object_id) {
    uint64_t distance = final_object_id - gap->pending_base;
    uint32_t covered = distance >= 31U
                           ? UINT32_MAX
                           : (UINT32_C(1) << (uint32_t)(distance + 1U)) - 1U;
    gap->pending_mask &= ~covered;
  }
  if (swapped)
    swap_current_and_prev_gap(gap);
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

static bool acknowledge_completed_recovery_windows(transport_conn_t *conn,
                                                   uint8_t alias) {
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  while (true) {
    transport_recovery_window_t *first = NULL;
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      transport_recovery_window_t *window = &state->recovery_windows[i];
      if (!window->active)
        continue;
      if (first && (window->group_id > first->group_id ||
                    (window->group_id == first->group_id &&
                     window->first_object_id >= first->first_object_id)))
        continue;
      first = window;
    }
    if (!first || first->missing_mask != 0)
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
      if (!next || next->missing_mask != 0 || next->group_id != group_id)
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
        memset(window, 0, sizeof(*window));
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
    if (state->group_id == group_id) {
      mark_object_retired(state, object_id);
    } else if (state->prev_active && state->prev.group_id == group_id) {
      swap_current_and_prev_gap(state);
      mark_object_retired(state, object_id);
      swap_current_and_prev_gap(state);
    }
  }
  transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  /* reconcile stale missing state even for an already terminal object */
  if (state->group_id == group_id && object_id >= state->pending_base &&
      object_id - state->pending_base < 32)
    state->pending_mask &= ~(UINT32_C(1) << (object_id - state->pending_base));
  else if (state->prev_active && state->prev.group_id == group_id &&
           object_id >= state->prev.pending_base &&
           object_id - state->prev.pending_base < 32)
    state->prev.pending_mask &=
        ~(UINT32_C(1) << (object_id - state->prev.pending_base));
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id &&
        object_id >= window->first_object_id &&
        object_id <= window->final_object_id)
      window->missing_mask &=
          ~(UINT32_C(1) << (object_id - window->first_object_id));
  }
  frame_assembler_t *assembler =
      transport_find_assembler(conn, alias, group_id, object_id);
  if (assembler)
    transport_release_assembler(conn->transport, assembler);
  if (state->pending_mask == 0 ||
      (state->prev_active && state->prev.pending_mask == 0))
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
  if (!transport_dedup_should_drop(&sub_state->dedup, group_id, object_id)) {
    transport_group_horizon_t *gh =
        get_or_open_group_horizon(&sub_state->dedup, group_id);
    if (gh) {
      size_t mslot = (size_t)(object_id % QLINQ_RECOVERY_HISTORY_OBJECTS);
      if (!gh->meta[mslot].active || gh->meta[mslot].object_id != object_id) {
        gh->meta[mslot] = (transport_horizon_frontier_t){
            .object_id = object_id,
            .expires_at_ns = unlimited ? 0U : expires_at_ns,
            .final_k = 0U,
            .active = 1U,
            .has_deadline_info = 1U,
            .deadline_unlimited = unlimited ? 1U : 0U};
      } else if (!gh->meta[mslot].has_deadline_info) {
        gh->meta[mslot].has_deadline_info = 1U;
        gh->meta[mslot].deadline_unlimited = unlimited ? 1U : 0U;
        gh->meta[mslot].expires_at_ns = unlimited ? 0U : expires_at_ns;
      }
    }
  }
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *w = &gap->recovery_windows[i];
    if (!w->active || w->group_id != group_id ||
        object_id < w->first_object_id || object_id > w->final_object_id)
      continue;
    uint32_t bit = (uint32_t)(object_id - w->first_object_id);
    uint32_t m = UINT32_C(1) << bit;
    if ((w->has_deadline_mask & m) == 0) {
      w->has_deadline_mask |= m;
      if (unlimited)
        w->unlimited_mask |= m;
      else
        w->unlimited_mask &= ~m;
      w->expires_at_ns[bit] = unlimited ? 0U : expires_at_ns;
    }
  }
  if (gap->pending_mask != 0 && gap->group_id == group_id &&
      object_id >= gap->pending_base && object_id - gap->pending_base < 32U) {
    uint32_t bit = (uint32_t)(object_id - gap->pending_base);
    uint32_t m = UINT32_C(1) << bit;
    if ((gap->pending_has_deadline_mask & m) == 0) {
      gap->pending_has_deadline_mask |= m;
      if (unlimited)
        gap->pending_unlimited_mask |= m;
      else
        gap->pending_unlimited_mask &= ~m;
      gap->pending_expires_ns[bit] = unlimited ? 0U : expires_at_ns;
    }
  } else if (gap->prev_active && gap->prev.pending_mask != 0 &&
             gap->prev.group_id == group_id &&
             object_id >= gap->prev.pending_base &&
             object_id - gap->prev.pending_base < 32U) {
    uint32_t bit = (uint32_t)(object_id - gap->prev.pending_base);
    uint32_t m = UINT32_C(1) << bit;
    if ((gap->prev.pending_has_deadline_mask & m) == 0) {
      gap->prev.pending_has_deadline_mask |= m;
      if (unlimited)
        gap->prev.pending_unlimited_mask |= m;
      else
        gap->prev.pending_unlimited_mask &= ~m;
      gap->prev.pending_expires_ns[bit] = unlimited ? 0U : expires_at_ns;
    }
  }
}

static void
sync_single_gap_slot_deadlines(transport_subscription_state_t *sub_state) {
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  uint32_t unresolved = gap->pending_mask & ~gap->pending_has_deadline_mask;
  if (unresolved == 0)
    return;
  for (uint32_t bit = 0; bit < 32U; bit++) {
    uint32_t m = UINT32_C(1) << bit;
    if ((unresolved & m) == 0)
      continue;
    bool unlim = false;
    uint64_t exp_ns = 0;
    if (transport_dedup_lookup_frontier_deadline(
            &sub_state->dedup, gap->group_id, gap->pending_base + bit, &unlim,
            &exp_ns)) {
      gap->pending_has_deadline_mask |= m;
      if (unlim)
        gap->pending_unlimited_mask |= m;
      else
        gap->pending_unlimited_mask &= ~m;
      gap->pending_expires_ns[bit] = unlim ? 0U : exp_ns;
    }
  }
}

void transport_recovery_sync_gap_deadlines(
    transport_subscription_state_t *sub_state) {
  if (!sub_state)
    return;
  sync_single_gap_slot_deadlines(sub_state);
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  if (gap->prev_active && gap->prev.pending_mask != 0) {
    swap_current_and_prev_gap(gap);
    sync_single_gap_slot_deadlines(sub_state);
    swap_current_and_prev_gap(gap);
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
    if (!w->active || w->missing_mask == 0)
      continue;
    for (unsigned bit = 0; bit < QLINQ_RECOVERY_WINDOW_OBJECTS; bit++) {
      if (!(w->missing_mask & (UINT32_C(1) << bit)))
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

  uint32_t base_bit = 0;
  if (!extending) {
    memset(window, 0, sizeof(*window));
    window->group_id = group_id;
    window->first_object_id = first_object_id;
    window->created_at_ms = transport_now_ms(conn->transport);
  } else {
    base_bit = (uint32_t)(first_object_id - window->first_object_id);
  }
  window->final_object_id = final_object_id;
  uint32_t count = (uint32_t)(final_object_id - first_object_id + 1U);
  bool same_group =
      (state->delivered_initialized || state->retired_initialized) &&
      state->group_id == group_id;
  bool prev_group =
      state->prev_active &&
      (state->prev.delivered_initialized || state->prev.retired_initialized) &&
      state->prev.group_id == group_id;
  for (uint32_t bit = 0; bit < count; bit++) {
    uint64_t oid = first_object_id + bit;
    uint32_t wbit = base_bit + bit;
    bool already_done =
        (same_group && object_is_recently_terminal(state, oid)) ||
        (prev_group && (gap_slot_was_delivered(&state->prev, oid) ||
                        gap_slot_was_retired(&state->prev, oid))) ||
        (sub_state &&
         transport_dedup_should_drop(&sub_state->dedup, group_id, oid));
    if (!already_done) {
      uint32_t m = UINT32_C(1) << wbit;
      window->missing_mask |= m;
      bool dl_unlim = false;
      uint64_t dl_exp_ns = 0;
      if (lookup_missing_object_deadline(
              state, sub_state ? &sub_state->dedup : NULL, group_id, oid,
              &dl_unlim, &dl_exp_ns)) {
        window->has_deadline_mask |= m;
        if (dl_unlim)
          window->unlimited_mask |= m;
        else
          window->unlimited_mask &= ~m;
        window->expires_at_ns[wbit] = dl_unlim ? 0U : dl_exp_ns;
      }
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
  window->active = true;
  if (!acknowledge) {
    if (window->missing_mask == 0)
      memset(window, 0, sizeof(*window));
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
  sync_gap_group(state, group_id);
  if (state->group_id == group_id) {
    mark_object_delivered(state, object_id);
    if (state->pending_mask != 0 && object_id >= state->pending_base &&
        object_id - state->pending_base < 32U)
      state->pending_mask &=
          ~(UINT32_C(1) << (object_id - state->pending_base));
  } else if (state->prev_active && state->prev.group_id == group_id) {
    swap_current_and_prev_gap(state);
    mark_object_delivered(state, object_id);
    if (state->pending_mask != 0 && object_id >= state->pending_base &&
        object_id - state->pending_base < 32U)
      state->pending_mask &=
          ~(UINT32_C(1) << (object_id - state->pending_base));
    swap_current_and_prev_gap(state);
  }
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (!window->active || window->group_id != group_id ||
        object_id < window->first_object_id ||
        object_id > window->final_object_id)
      continue;
    window->missing_mask &=
        ~(1U << (uint32_t)(object_id - window->first_object_id));
  }
  if ((state->pending_mask == 0 ||
       (state->prev_active && state->prev.pending_mask == 0)) &&
      conn && conn->transport)
    transport_recovery_refill_frontier_gaps(conn, alias,
                                            transport_now_ms(conn->transport));
  (void)acknowledge_completed_recovery_windows(conn, alias);
}

static bool queue_missing_objects(transport_object_gap_state_t *state,
                                  int64_t now_ms, uint64_t group_id,
                                  uint64_t first_missing,
                                  uint64_t missing_count, bool datagram_gap) {
  if (!state || missing_count == 0)
    return true;
  if (missing_count > 32)
    return false;
  if (state->pending_mask == 0) {
    state->pending_base = first_missing;
    state->pending_has_deadline_mask = 0;
    state->pending_unlimited_mask = 0;
    memset(state->pending_expires_ns, 0, sizeof(state->pending_expires_ns));
    state->pending_cursor = 0;
    state->pending_datagram_gap = datagram_gap;
    state->detected_at_ms = now_ms;
    state->first_missing_at_ms = now_ms;
    state->group_id = group_id;
  } else if (datagram_gap) {
    state->pending_datagram_gap = true;
  }
  if (first_missing < state->pending_base ||
      first_missing - state->pending_base >= 32)
    return false;
  uint32_t offset = (uint32_t)(first_missing - state->pending_base);
  uint32_t available = 32 - offset;
  uint32_t count =
      missing_count < available ? (uint32_t)missing_count : available;
  for (uint32_t bit = 0; bit < count; bit++) {
    uint64_t object_id = first_missing + bit;
    if (!transport_recovery_was_delivered(state, object_id) &&
        !transport_recovery_was_retired(state, object_id))
      state->pending_mask |= UINT32_C(1) << (offset + bit);
  }
  return count == missing_count;
}

static void observe_at_current_slot(transport_object_gap_state_t *gap,
                                    int64_t now_ms, uint64_t group_id,
                                    uint64_t object_id) {
  if (!gap->seen_initialized) {
    gap->seen_initialized = true;
    gap->last_seen = object_id;
  } else if (object_id > gap->last_seen) {
    if (object_id - gap->last_seen > 1) {
      uint64_t first_missing = gap->last_seen + 1;
      uint64_t missing_count = object_id - first_missing;
      (void)queue_missing_objects(gap, now_ms, group_id, first_missing,
                                  missing_count, true);
    }
    gap->last_seen = object_id;
  } else if (gap->pending_mask != 0 && object_id >= gap->pending_base &&
             object_id - gap->pending_base < 32) {
    gap->pending_mask &= ~(1U << (object_id - gap->pending_base));
  }
}

void transport_recovery_observe_at(transport_object_gap_state_t *gap,
                                   int64_t now_ms, uint64_t group_id,
                                   uint64_t object_id) {
  if (!gap)
    return;
  sync_gap_group(gap, group_id);
  if (gap->group_id == group_id) {
    observe_at_current_slot(gap, now_ms, group_id, object_id);
  } else if (gap->prev_active && gap->prev.group_id == group_id) {
    swap_current_and_prev_gap(gap);
    observe_at_current_slot(gap, now_ms, group_id, object_id);
    swap_current_and_prev_gap(gap);
  }
}

static void observe_frontier_current_slot(transport_object_gap_state_t *gap,
                                          int64_t now_ms, uint64_t group_id,
                                          uint64_t object_id,
                                          bool has_active_assembler) {
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    const transport_recovery_window_t *w = &gap->recovery_windows[i];
    if (w->active && w->group_id == group_id &&
        object_id >= w->first_object_id && object_id <= w->final_object_id)
      return;
  }
  if (!has_active_assembler) {
    if (!gap->frontier_seen_initialized ||
        object_id > gap->max_frontier_object_id) {
      gap->frontier_seen_initialized = true;
      gap->max_frontier_object_id = object_id;
    }
  } else if (object_id > 0) {
    uint64_t prev_oid = object_id - 1U;
    if (!gap->frontier_seen_initialized ||
        prev_oid > gap->max_frontier_object_id) {
      gap->frontier_seen_initialized = true;
      gap->max_frontier_object_id = prev_oid;
    }
  }
  uint64_t first_missing = gap->seen_initialized ? gap->last_seen + 1U : 0U;
  uint64_t end_excl = has_active_assembler ? object_id : (object_id + 1U);
  if (end_excl <= first_missing) {
    if (!has_active_assembler &&
        !transport_recovery_was_delivered(gap, object_id) &&
        !transport_recovery_was_retired(gap, object_id)) {
      if (!queue_missing_objects(gap, now_ms, group_id, object_id, 1U, false) &&
          gap->frontier_unqueued_since_ms == 0)
        gap->frontier_unqueued_since_ms = now_ms;
    }
    return;
  }
  uint64_t missing_count = end_excl - first_missing;
  if (missing_count > 0 && missing_count <= 32U) {
    if (!queue_missing_objects(gap, now_ms, group_id, first_missing,
                               missing_count, object_id > first_missing) &&
        gap->frontier_unqueued_since_ms == 0)
      gap->frontier_unqueued_since_ms = now_ms;
  } else if (missing_count > 32U && gap->frontier_unqueued_since_ms == 0) {
    gap->frontier_unqueued_since_ms = now_ms;
  }
}

void transport_recovery_observe_frontier(transport_object_gap_state_t *gap,
                                         int64_t now_ms, uint64_t group_id,
                                         uint64_t object_id,
                                         bool has_active_assembler) {
  if (!gap)
    return;
  sync_gap_group(gap, group_id);
  if (gap->group_id == group_id) {
    observe_frontier_current_slot(gap, now_ms, group_id, object_id,
                                  has_active_assembler);
  } else if (gap->prev_active && gap->prev.group_id == group_id) {
    swap_current_and_prev_gap(gap);
    observe_frontier_current_slot(gap, now_ms, group_id, object_id,
                                  has_active_assembler);
    swap_current_and_prev_gap(gap);
  }
}

static void
refill_single_frontier_gap_slot(transport_conn_t *conn, uint8_t alias,
                                transport_subscription_state_t *sub_state,
                                int64_t now_ms) {
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  if (gap->pending_mask != 0 && gap->frontier_seen_initialized &&
      gap->max_frontier_object_id >= gap->pending_base + 32U) {
    for (uint32_t bit = 0; bit < 32U; bit++) {
      if ((gap->pending_mask & (UINT32_C(1) << bit)) == 0)
        continue;
      uint64_t oid = gap->pending_base + bit;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        const transport_recovery_window_t *w = &gap->recovery_windows[i];
        if (w->active && w->group_id == gap->group_id &&
            oid >= w->first_object_id && oid <= w->final_object_id) {
          gap->pending_mask &= ~(UINT32_C(1) << bit);
          break;
        }
      }
    }
  }
  if (gap->pending_mask != 0 || !gap->frontier_seen_initialized)
    return;
  uint64_t cur = gap->frontier_scan_next;
  if (gap->baseline_initialized && gap->baseline_group_id == gap->group_id &&
      cur <= gap->baseline_object_id && gap->baseline_object_id < UINT64_MAX)
    cur = gap->baseline_object_id + 1U;
  if (gap->acked_initialized && gap->acked_group_id == gap->group_id &&
      cur <= gap->acked_object_id && gap->acked_object_id < UINT64_MAX)
    cur = gap->acked_object_id + 1U;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(&sub_state->dedup, gap->group_id);
  if (gh && gh->object_initialized &&
      gh->max_object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
    uint64_t floor_oid =
        gh->max_object_id - QLINQ_RECOVERY_HISTORY_OBJECTS + 1U;
    if (cur < floor_oid)
      cur = floor_oid;
  }
  while (cur <= gap->max_frontier_object_id) {
    const transport_recovery_window_t *covering_win = NULL;
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w = &gap->recovery_windows[i];
      if (w->active && w->group_id == gap->group_id &&
          cur >= w->first_object_id && cur <= w->final_object_id) {
        covering_win = w;
        break;
      }
    }
    if (covering_win) {
      if (covering_win->final_object_id == UINT64_MAX) {
        gap->frontier_scan_next = UINT64_MAX;
        return;
      }
      cur = covering_win->final_object_id + 1U;
      continue;
    }
    if (transport_recovery_was_delivered(gap, cur) ||
        transport_recovery_was_retired(gap, cur) ||
        transport_dedup_should_drop(&sub_state->dedup, gap->group_id, cur) ||
        transport_find_assembler(conn, alias, gap->group_id, cur) != NULL) {
      if (cur == UINT64_MAX)
        return;
      cur++;
      continue;
    }
    gap->frontier_scan_next = cur;
    int64_t origin_ms = gap->frontier_unqueued_since_ms != 0
                            ? gap->frontier_unqueued_since_ms
                            : now_ms;
    uint64_t max_end = gap->max_frontier_object_id;
    if (max_end - cur >= 32U)
      max_end = cur + 31U;
    gap->pending_base = cur;
    gap->pending_has_deadline_mask = 0;
    gap->pending_unlimited_mask = 0;
    memset(gap->pending_expires_ns, 0, sizeof(gap->pending_expires_ns));
    gap->pending_cursor = 0;
    gap->pending_datagram_gap = (max_end > cur);
    gap->detected_at_ms = origin_ms;
    gap->first_missing_at_ms = origin_ms;
    for (uint64_t oid = cur; oid <= max_end; oid++) {
      bool in_win = false;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        const transport_recovery_window_t *w = &gap->recovery_windows[i];
        if (w->active && w->group_id == gap->group_id &&
            oid >= w->first_object_id && oid <= w->final_object_id) {
          in_win = true;
          break;
        }
      }
      if (!in_win && !transport_recovery_was_delivered(gap, oid) &&
          !transport_recovery_was_retired(gap, oid) &&
          !transport_dedup_should_drop(&sub_state->dedup, gap->group_id, oid) &&
          transport_find_assembler(conn, alias, gap->group_id, oid) == NULL) {
        gap->pending_mask |= UINT32_C(1) << (uint32_t)(oid - cur);
      }
      if (oid == UINT64_MAX)
        break;
    }
    if (gap->max_frontier_object_id <= max_end)
      gap->frontier_unqueued_since_ms = 0;
    sync_single_gap_slot_deadlines(sub_state);
    return;
  }
  gap->frontier_scan_next = cur;
  gap->frontier_unqueued_since_ms = 0;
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
  if (gap->prev_active) {
    swap_current_and_prev_gap(gap);
    refill_single_frontier_gap_slot(conn, alias, sub_state, now_ms);
    swap_current_and_prev_gap(gap);
  }
  refill_single_frontier_gap_slot(conn, alias, sub_state, now_ms);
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
    if (gap->group_id == checkpoint->group_id &&
        gap->frontier_scan_next <= checkpoint->final_object_id &&
        checkpoint->final_object_id < UINT64_MAX)
      gap->frontier_scan_next = checkpoint->final_object_id + 1U;
    if (gap->prev_active) {
      if (checkpoint->group_id > gap->prev.group_id) {
        memset(&gap->prev, 0, sizeof(gap->prev));
        gap->prev_active = false;
      } else if (gap->prev.group_id == checkpoint->group_id &&
                 gap->prev.frontier_scan_next <= checkpoint->final_object_id &&
                 checkpoint->final_object_id < UINT64_MAX) {
        gap->prev.frontier_scan_next = checkpoint->final_object_id + 1U;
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
  bool rateless =
      transport_get_effective_repair_mode(conn->transport, conn, &track_id) ==
      QLINQ_REPAIR_RATELESS;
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
  int64_t max_age =
      idle_timeout > INT64_MAX / (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR
          ? INT64_MAX
          : idle_timeout * (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR;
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
    uint64_t playout_ms_u =
        assembler->playout_expires_ns > UINT64_MAX - UINT64_C(999999)
            ? UINT64_MAX / UINT64_C(1000000)
            : (assembler->playout_expires_ns + UINT64_C(999999)) /
                  UINT64_C(1000000);
    int64_t playout_ms =
        playout_ms_u > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)playout_ms_u;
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
    if (!f_unlim) {
      uint64_t ms_u = f_exp_ns > UINT64_MAX - UINT64_C(999999)
                          ? UINT64_MAX / UINT64_C(1000000)
                          : (f_exp_ns + UINT64_C(999999)) / UINT64_C(1000000);
      policy_due = ms_u > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)ms_u;
    }
  } else if (profile->policy.max_object_age_ms != 0) {
    int64_t age = (int64_t)profile->policy.max_object_age_ms;
    policy_due = first_ms > INT64_MAX - age ? INT64_MAX : first_ms + age;
  }
  return nonreactive_due < policy_due ? nonreactive_due : policy_due;
}

static bool recovery_subscription_current(transport_conn_t *conn, uint8_t alias,
                                          uint64_t generation) {
  transport_subscription_state_t *state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  return state && state->generation == generation;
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
    if (gap->prev_active && gap->prev.pending_mask != 0) {
      for (unsigned bit = 0; bit < 32 && *budget; bit++) {
        if (!(gap->prev.pending_mask & (UINT32_C(1) << bit)))
          continue;
        if (!missing_object_retirement_due(
                gap, &state->dedup, &profile, gap->prev.group_id,
                gap->prev.pending_base + bit, gap->prev.first_missing_at_ms,
                now_ms, now_ns))
          continue;
        if (!transport_recovery_retire(conn, alias, gap->prev.group_id,
                                       gap->prev.pending_base + bit))
          return;
        --*budget;
        if (!recovery_subscription_current(conn, alias, generation))
          return;
      }
    }
    if (gap->pending_mask != 0) {
      for (unsigned bit = 0; bit < 32 && *budget; bit++) {
        if (!(gap->pending_mask & (UINT32_C(1) << bit)))
          continue;
        if (!missing_object_retirement_due(
                gap, &state->dedup, &profile, gap->group_id,
                gap->pending_base + bit, gap->first_missing_at_ms, now_ms,
                now_ns))
          continue;
        if (!transport_recovery_retire(conn, alias, gap->group_id,
                                       gap->pending_base + bit))
          return;
        --*budget;
        if (!recovery_subscription_current(conn, alias, generation))
          return;
      }
    }
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS && *budget; j++) {
      transport_recovery_window_t *window = &gap->recovery_windows[j];
      if (!window->active || window->missing_mask == 0)
        continue;
      for (unsigned bit = 0; bit < QLINQ_RECOVERY_WINDOW_OBJECTS && *budget;
           bit++) {
        if (!(window->missing_mask & (UINT32_C(1) << bit)))
          continue;
        if (!missing_object_retirement_due(
                gap, &state->dedup, &profile, window->group_id,
                window->first_object_id + bit, window->created_at_ms, now_ms,
                now_ns))
          continue;
        if (!transport_recovery_retire(conn, alias, window->group_id,
                                       window->first_object_id + bit))
          return;
        --*budget;
        if (!recovery_subscription_current(conn, alias, generation))
          return;
      }
    }
  }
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
        uint8_t expired_alias = asm_slot->track_id;
        uint64_t expired_group = asm_slot->group_id;
        uint64_t expired_object = asm_slot->object_id;
        moq_track_id_t resolved_track;
        if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                                  expired_alias,
                                                  &resolved_track) == 0) {
          transport_track_profile_t profile =
              transport_get_receive_track_profile(t, &resolved_track);
          if (profile.checkpoint_recovery &&
              assembler_retirement_due(&profile, asm_slot, playout_expired,
                                       now_nack_ms) &&
              (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) !=
                  0) {
            (void)transport_recovery_retire(conn, expired_alias, expired_group,
                                            expired_object);
            continue;
          }
          bool terminal = !profile.checkpoint_recovery ||
                          (!profile.reactive_repair &&
                           (conn->peer_capabilities &
                            QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) == 0);
          transport_subscription_state_t *sub_st =
              transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                expired_alias);
          uint64_t disp_group = 0, disp_object = 0;
          bool displaced = false;
          if (sub_st) {
            if (terminal)
              transport_dedup_mark_terminal(&sub_st->dedup, expired_group,
                                            expired_object);
            else
              displaced = transport_dedup_save_partial(
                  &sub_st->dedup, expired_group, expired_object,
                  asm_slot->delivered_mask, asm_slot->total_symbols,
                  &disp_group, &disp_object);
          }
          transport_release_assembler(t, asm_slot);
          if (displaced && profile.checkpoint_recovery) {
            uint64_t gen = sub_st ? sub_st->generation : 0;
            (void)transport_recovery_retire(conn, expired_alias, disp_group,
                                            disp_object);
            if (!recovery_subscription_current(conn, expired_alias, gen))
              continue;
          }
          transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                                  .conn = conn,
                                  .track_id = resolved_track,
                                  .loss_terminal = terminal,
                                  .object = {.track_id = resolved_track,
                                             .group_id = expired_group,
                                             .object_id = expired_object}};
          t->stats.ep.fec_objects_lost++;
          transport_emit_event(t, &ev);
        } else {
          transport_release_assembler(t, asm_slot);
        }
        continue;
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
      if (!sub->active || !profile.checkpoint_recovery)
        continue;
      uint8_t alias = sub->alias;
      uint64_t generation =
          transport_subscriptions_get_state(&conn->receive_subscriptions, alias)
              ->generation;
      transport_object_gap_state_t *gap = transport_object_gap(conn, alias);
      if (!gap)
        continue;
      for (int slot_pass = 0; slot_pass < 2 && object_nack_budget > 0;
           slot_pass++) {
        bool use_prev = (slot_pass == 0);
        if (use_prev && !gap->prev_active)
          continue;
        uint64_t slot_gid = use_prev ? gap->prev.group_id : gap->group_id;
        uint64_t slot_pbase =
            use_prev ? gap->prev.pending_base : gap->pending_base;
        uint32_t *slot_pmask =
            use_prev ? &gap->prev.pending_mask : &gap->pending_mask;
        uint8_t *slot_pcursor =
            use_prev ? &gap->prev.pending_cursor : &gap->pending_cursor;
        bool slot_dgram_gap = use_prev ? gap->prev.pending_datagram_gap
                                       : gap->pending_datagram_gap;
        int64_t *slot_detected_ms =
            use_prev ? &gap->prev.detected_at_ms : &gap->detected_at_ms;
        int64_t slot_first_ms =
            use_prev ? gap->prev.first_missing_at_ms : gap->first_missing_at_ms;
        int64_t gap_delay = *slot_detected_ms == slot_first_ms
                                ? (slot_dgram_gap ? fast_gap_nack_delay_ms(conn)
                                                  : QLINQ_FEC_NACK_DELAY_MS)
                                : retry_nack_delay_ms(conn);
        if (*slot_pmask != 0 && now_nack_ms - *slot_detected_ms >= gap_delay) {
          int64_t idle_timeout = (int64_t)t->fec_assembler_timeout_ms;
          int64_t default_max_age =
              idle_timeout >
                      INT64_MAX / (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR
                  ? INT64_MAX
                  : idle_timeout * (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR;
          int64_t gap_max_age =
              profile.policy.enabled && profile.policy.max_object_age_ms != 0
                  ? (int64_t)profile.policy.max_object_age_ms
                  : default_max_age;
          if ((conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) ==
              0) {
            const transport_subscription_state_t *g_sub =
                transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                  alias);
            for (uint32_t b = 0; b < 32; b++) {
              if ((*slot_pmask & (1U << b)) == 0)
                continue;
              bool f_unlim = false;
              uint64_t f_exp_ns = 0;
              bool expire_bit = false;
              if (lookup_missing_object_deadline(
                      gap, g_sub ? &g_sub->dedup : NULL, slot_gid,
                      slot_pbase + b, &f_unlim, &f_exp_ns)) {
                expire_bit =
                    f_unlim ? (now_nack_ms - slot_first_ms >= default_max_age)
                            : (now_ns >= f_exp_ns);
              } else {
                expire_bit = now_nack_ms - slot_first_ms >= gap_max_age;
              }
              if (expire_bit)
                *slot_pmask &= ~(1U << b);
            }
            if (*slot_pmask == 0)
              *slot_pcursor = 0;
          }
          bool any_gap_viable = !profile.reactive_repair;
          if (*slot_pmask != 0 && profile.reactive_repair) {
            const transport_subscription_state_t *g_sub =
                transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                  alias);
            for (uint32_t b = 0; b < 32; b++) {
              if ((*slot_pmask & (1U << b)) != 0 &&
                  missing_object_nack_viable(
                      conn, gap, g_sub ? &g_sub->dedup : NULL, &profile,
                      slot_gid, slot_pbase + b, slot_first_ms, now_nack_ms,
                      now_ns)) {
                any_gap_viable = true;
                break;
              }
            }
          }
          if (*slot_pmask != 0 && profile.reactive_repair && !any_gap_viable) {
            if (*slot_detected_ms <= now_nack_ms) {
              t->stats.ep.nacks_suppressed_by_deadline++;
              *slot_detected_ms = slot_first_ms > INT64_MAX - default_max_age
                                      ? INT64_MAX
                                      : slot_first_ms + default_max_age;
            }
          } else if (*slot_pmask != 0) {
            uint32_t first_bit = *slot_pcursor % 32U;
            bool completed_pass = true;
            bool sent_any = false;
            for (uint32_t attempt = 0; attempt < 32; attempt++) {
              uint32_t bit = (first_bit + attempt) % 32U;
              if ((*slot_pmask & (1U << bit)) == 0)
                continue;
              if (object_nack_budget == 0) {
                completed_pass = false;
                break;
              }
              const transport_subscription_state_t *cur_sub =
                  transport_subscriptions_get_state(
                      &conn->receive_subscriptions, alias);
              bool dedup_done =
                  cur_sub && transport_dedup_should_drop(
                                 &cur_sub->dedup, slot_gid, slot_pbase + bit);
              if (dedup_done || !profile.reactive_repair ||
                  missing_object_retirement_due(
                      gap, cur_sub ? &cur_sub->dedup : NULL, &profile, slot_gid,
                      slot_pbase + bit, slot_first_ms, now_nack_ms, now_ns)) {
                if (transport_recovery_retire(conn, alias, slot_gid,
                                              slot_pbase + bit))
                  object_nack_budget--;
                if (!recovery_subscription_current(conn, alias, generation))
                  goto next_receive_subscription;
                continue;
              }
              if (!missing_object_nack_viable(
                      conn, gap, cur_sub ? &cur_sub->dedup : NULL, &profile,
                      slot_gid, slot_pbase + bit, slot_first_ms, now_nack_ms,
                      now_ns))
                continue;
              aggregate_wait = transport_repair_limiter_wait_ms(
                  &t->aggregate_nack_limiter, agg_nack_limit, now_nack_ms);
              if (aggregate_wait != 0)
                goto aggregate_nack_exhausted;
              if (transport_recovery_send_nack(conn, (uint8_t)alias, slot_gid,
                                               slot_pbase + bit, NULL, 0,
                                               true)) {
                *slot_pcursor = (uint8_t)((bit + 1U) % 32U);
                sent_any = true;
                object_nack_budget--;
                t->recovery_conn_cursor = (c + 1U) % active_conns;
              } else {
                completed_pass = false;
                break;
              }
            }
            if (completed_pass && sent_any)
              *slot_detected_ms =
                  now_nack_ms > slot_first_ms ? now_nack_ms : slot_first_ms + 1;
          }
        }
      }

      for (size_t window_index = 0;
           window_index < QLINQ_RECOVERY_MAX_WINDOWS && object_nack_budget > 0;
           window_index++) {
        transport_recovery_window_t *window =
            &gap->recovery_windows[window_index];
        int64_t retry_delay = window->last_request_ms == 0
                                  ? QLINQ_FEC_NACK_DELAY_MS
                                  : QLINQ_FEC_COMPLETION_RETRY_MS;
        int64_t reference_ms = window->last_request_ms == 0
                                   ? window->created_at_ms
                                   : window->last_request_ms;
        if (!window->active || window->missing_mask == 0 ||
            now_nack_ms - reference_ms < retry_delay)
          continue;
        bool any_win_viable = !profile.reactive_repair;
        if (profile.reactive_repair) {
          const transport_subscription_state_t *w_sub =
              transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                alias);
          for (uint32_t b = 0; b < QLINQ_RECOVERY_WINDOW_OBJECTS; b++) {
            if ((window->missing_mask & (1U << b)) != 0 &&
                window->first_object_id + b <= window->final_object_id &&
                missing_object_nack_viable(
                    conn, gap, w_sub ? &w_sub->dedup : NULL, &profile,
                    window->group_id, window->first_object_id + b,
                    window->created_at_ms, now_nack_ms, now_ns)) {
              any_win_viable = true;
              break;
            }
          }
        }
        if (profile.reactive_repair && !any_win_viable) {
          if (window->last_request_ms == 0) {
            t->stats.ep.nacks_suppressed_by_deadline++;
            window->last_request_ms = now_nack_ms > 0 ? now_nack_ms : 1;
          }
          continue;
        }
        /* Pipeline distinct missing objects within the existing tick, token
         * and control-queue budgets. One request per retry interval adds
         * 500 ms between requests for a burst of lost objects. Keep the start
         * fixed while the cursor advances after each admitted request. */
        uint32_t first_bit = window->cursor;
        for (uint32_t attempt = 0;
             attempt < QLINQ_RECOVERY_WINDOW_OBJECTS && object_nack_budget > 0;
             attempt++) {
          uint32_t bit = (first_bit + attempt) % QLINQ_RECOVERY_WINDOW_OBJECTS;
          if ((window->missing_mask & (1U << bit)) == 0)
            continue;
          uint64_t object_id = window->first_object_id + bit;
          if (object_id > window->final_object_id)
            continue;
          const transport_subscription_state_t *cur_sub =
              transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                alias);
          bool dedup_done =
              cur_sub && transport_dedup_should_drop(
                             &cur_sub->dedup, window->group_id, object_id);
          if (dedup_done || !profile.reactive_repair ||
              missing_object_retirement_due(
                  gap, cur_sub ? &cur_sub->dedup : NULL, &profile,
                  window->group_id, object_id, window->created_at_ms,
                  now_nack_ms, now_ns)) {
            if (transport_recovery_retire(conn, alias, window->group_id,
                                          object_id))
              object_nack_budget--;
            if (!recovery_subscription_current(conn, alias, generation))
              goto next_receive_subscription;
            continue;
          }
          if (!missing_object_nack_viable(
                  conn, gap, cur_sub ? &cur_sub->dedup : NULL, &profile,
                  window->group_id, object_id, window->created_at_ms,
                  now_nack_ms, now_ns))
            continue;
          if (transport_find_assembler(conn, alias, window->group_id,
                                       object_id))
            continue;
          aggregate_wait = transport_repair_limiter_wait_ms(
              &t->aggregate_nack_limiter, agg_nack_limit, now_nack_ms);
          if (aggregate_wait != 0)
            goto aggregate_nack_exhausted;
          if (transport_recovery_send_nack(conn, (uint8_t)alias,
                                           window->group_id, object_id, NULL, 0,
                                           true)) {
            window->cursor =
                (uint8_t)((bit + 1U) % QLINQ_RECOVERY_WINDOW_OBJECTS);
            window->last_request_ms = now_nack_ms;
            object_nack_budget--;
            t->recovery_conn_cursor = (c + 1U) % active_conns;
          } else {
            break;
          }
        }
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
      int64_t asm_ref_ms = asm_slot->nack_sent ? asm_slot->last_nack_time_ms
                                               : asm_slot->first_symbol_time_ms;
      if (now_nack_ms - asm_ref_ms >= asm_delay) {
        moq_track_id_t resolved_track;
        if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                                  asm_slot->track_id,
                                                  &resolved_track) != 0)
          continue;
        transport_track_profile_t profile =
            transport_get_receive_track_profile(t, &resolved_track);
        if (!profile.reactive_repair) {
          if (profile.checkpoint_recovery)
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
          if (asm_slot->received_count >= effective_k)
            missing_count = 0;
          else
            missing_count = (uint16_t)(effective_k - asm_slot->received_count);
          if (missing_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
            missing_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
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
    uint16_t effective_k =
        assembler->k_known ? assembler->data_symbols : assembler->total_symbols;
    if (has_track && profile.reactive_repair &&
        assembler->received_count < effective_k &&
        !assembler->nack_deadline_suppressed &&
        assembler_nack_viable(conn, &profile, assembler, now_ns)) {
      int64_t nack_due =
          add_clamped_ms(assembler->nack_sent ? assembler->last_nack_time_ms
                                              : assembler->first_symbol_time_ms,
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
    if (!profile.checkpoint_recovery)
      continue;
    const transport_object_gap_state_t *gap =
        transport_object_gap((transport_conn_t *)conn, sub->alias);
    if (!gap)
      continue;

    const transport_recovery_window_t *first_window = NULL;
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
      const transport_recovery_window_t *window = &gap->recovery_windows[j];
      if (!window->active ||
          (first_window &&
           window->first_object_id >= first_window->first_object_id))
        continue;
      first_window = window;
    }
    if ((gap->ack_pending ||
         (first_window && first_window->missing_mask == 0)) &&
        !ack_ready) {
      int64_t ack_due = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
      if (ack_due < first_timeout)
        first_timeout = ack_due;
    } else if (gap->ack_pending ||
               (first_window && first_window->missing_mask == 0)) {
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
      for (int slot_pass = 0; slot_pass < 2; slot_pass++) {
        bool use_prev = (slot_pass == 0);
        if (use_prev && !gap->prev_active)
          continue;
        uint32_t slot_pmask =
            use_prev ? gap->prev.pending_mask : gap->pending_mask;
        uint64_t slot_gid = use_prev ? gap->prev.group_id : gap->group_id;
        uint64_t slot_pbase =
            use_prev ? gap->prev.pending_base : gap->pending_base;
        bool slot_dgram_gap = use_prev ? gap->prev.pending_datagram_gap
                                       : gap->pending_datagram_gap;
        int64_t slot_detected_ms =
            use_prev ? gap->prev.detected_at_ms : gap->detected_at_ms;
        int64_t slot_first_ms =
            use_prev ? gap->prev.first_missing_at_ms : gap->first_missing_at_ms;
        bool gap_viable = false;
        for (uint32_t b = 0; slot_pmask != 0 && b < 32; b++) {
          if ((slot_pmask & (1U << b)) != 0 &&
              missing_object_nack_viable(conn, gap, dedup, &profile, slot_gid,
                                         slot_pbase + b, slot_first_ms, now,
                                         now_ns)) {
            gap_viable = true;
            break;
          }
        }
        if (gap_viable) {
          int64_t gap_delay =
              slot_detected_ms == slot_first_ms
                  ? (slot_dgram_gap ? fast_gap_nack_delay_ms(conn)
                                    : QLINQ_FEC_NACK_DELAY_MS)
                  : retry_nack_delay_ms(conn);
          int64_t nack_due = add_clamped_ms(slot_detected_ms, gap_delay);
          nack_due = clamp_nack_due(conn, now, nack_due, nack_stream_ready);
          if (nack_due < first_timeout)
            first_timeout = nack_due;
        }
      }
      for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
        const transport_recovery_window_t *window = &gap->recovery_windows[j];
        if (!window->active || window->missing_mask == 0)
          continue;
        bool needs_whole_nack = false;
        for (uint32_t bit = 0; bit < QLINQ_RECOVERY_WINDOW_OBJECTS; bit++) {
          if ((window->missing_mask & (1U << bit)) == 0)
            continue;
          uint64_t object_id = window->first_object_id + bit;
          if (object_id <= window->final_object_id &&
              !transport_find_assembler((transport_conn_t *)conn, sub->alias,
                                        window->group_id, object_id) &&
              missing_object_nack_viable(conn, gap, dedup, &profile,
                                         window->group_id, object_id,
                                         window->created_at_ms, now, now_ns)) {
            needs_whole_nack = true;
            break;
          }
        }
        if (!needs_whole_nack)
          continue;
        int64_t win_due =
            window->last_request_ms == 0
                ? add_clamped_ms(window->created_at_ms, QLINQ_FEC_NACK_DELAY_MS)
                : add_clamped_ms(window->last_request_ms,
                                 QLINQ_FEC_COMPLETION_RETRY_MS);
        win_due = clamp_nack_due(conn, now, win_due, nack_stream_ready);
        if (win_due < first_timeout)
          first_timeout = win_due;
      }
    }

    if (!has_retirement_cap)
      continue;
    int64_t expires = INT64_MAX;
    if (gap->prev_active && gap->prev.pending_mask != 0) {
      for (uint32_t b = 0; b < 32; b++) {
        if ((gap->prev.pending_mask & (1U << b)) == 0)
          continue;
        int64_t due = missing_object_retirement_ms(
            gap, dedup, &profile, gap->prev.group_id,
            gap->prev.pending_base + b, gap->prev.first_missing_at_ms);
        if (due < expires)
          expires = due;
      }
    }
    for (uint32_t b = 0; gap->pending_mask != 0 && b < 32; b++) {
      if ((gap->pending_mask & (1U << b)) == 0)
        continue;
      int64_t due = missing_object_retirement_ms(
          gap, dedup, &profile, gap->group_id, gap->pending_base + b,
          gap->first_missing_at_ms);
      if (due < expires)
        expires = due;
    }
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
      const transport_recovery_window_t *window = &gap->recovery_windows[j];
      if (!window->active || window->missing_mask == 0)
        continue;
      for (uint32_t b = 0; b < QLINQ_RECOVERY_WINDOW_OBJECTS; b++) {
        if ((window->missing_mask & (1U << b)) == 0 ||
            window->first_object_id + b > window->final_object_id)
          continue;
        int64_t due = missing_object_retirement_ms(
            gap, dedup, &profile, window->group_id, window->first_object_id + b,
            window->created_at_ms);
        if (due < expires)
          expires = due;
      }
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
