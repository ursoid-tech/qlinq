#include "transport_paths.h"

#include <math.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>

static path_t estimate_with_rtt(float rtt_ms, const quicly_path_stats_t *stats,
                                size_t queued_datagrams, size_t egress_bytes,
                                size_t symbol_size, fp_t relative_owd) {
  path_t sample = transport_path_default_sample();
  if (stats) {
    if (isfinite(rtt_ms) && rtt_ms > 0) {
      fp_t latency = FP_FROM_FLOAT(rtt_ms / 2000.0f);
      sample.l = latency > 0 ? latency : 1;
      if (stats->cwnd > 0 && symbol_size > 0) {
        /* preserve fractional symbols and sub-symbol rates */
        double rate =
            (double)stats->cwnd * 1000.0 / ((double)symbol_size * rtt_ms);
        sample.b = rate >= FP_SAFE_WHOLE
                       ? FP_FROM_INT(FP_SAFE_WHOLE)
                       : (rate * FP_ONE >= 1 ? (fp_t)(rate * FP_ONE) : 1);
      }
    }
    if (stats->sent > 0) {
      uint64_t lost = stats->lost < stats->sent ? stats->lost : stats->sent;
      sample.p = (fp_t)qlinq_mul_div_u64(lost, (uint64_t)FP_ONE, stats->sent);
    }
  }
  if (relative_owd > 0)
    sample.l = FP_ADD(sample.l, relative_owd);

  /* Quicly's frames are one FEC symbol each (small control frames count
   * conservatively as one). Egress contains serialized UDP payload bytes.
   * The two queues are disjoint; bytes in flight are deliberately excluded. */
  size_t egress_symbols =
      symbol_size == 0
          ? 0
          : egress_bytes / symbol_size + (egress_bytes % symbol_size != 0);
  sample.q =
      queued_datagrams > FP_SAFE_WHOLE ? FP_SAFE_WHOLE : queued_datagrams;
  sample.q += egress_symbols > FP_SAFE_WHOLE - sample.q
                  ? FP_SAFE_WHOLE - sample.q
                  : egress_symbols;
  return sample;
}

static uint64_t rtt_ms_to_us(float ms) {
  if (!isfinite(ms) || ms <= 0.0f)
    return 0;
  double us = (double)ms * 1000.0;
  return us >= (double)UINT64_MAX ? UINT64_MAX : (uint64_t)(us + 0.5);
}

static bool stats_has_rtt(const quicly_path_stats_t *stats) {
  return stats && isfinite(stats->rtt.latest) && stats->rtt.latest > 0.0f;
}

uint32_t transport_path_rtt_ms(const quicly_path_stats_t *stats) {
  if (!stats || !isfinite(stats->rtt.smoothed) || stats->rtt.smoothed <= 0.0f)
    return 0;
  if (stats->rtt.smoothed >= (float)UINT32_MAX)
    return UINT32_MAX;
  return (uint32_t)stats->rtt.smoothed;
}

uint64_t transport_path_min_rtt_us(const quicly_path_stats_t *stats) {
  if (!stats_has_rtt(stats))
    return 0;
  float ms = (isfinite(stats->rtt.minimum) && stats->rtt.minimum > 0.0f &&
              stats->rtt.minimum < 1.0e9f)
                 ? stats->rtt.minimum
                 : stats->rtt.smoothed;
  return rtt_ms_to_us(ms);
}

uint64_t transport_path_smoothed_rtt_us(const quicly_path_stats_t *stats) {
  return stats_has_rtt(stats) ? rtt_ms_to_us(stats->rtt.smoothed) : 0;
}

uint64_t transport_path_rtt_var_us(const quicly_path_stats_t *stats) {
  if (!stats_has_rtt(stats) || !isfinite(stats->rtt.variance) ||
      stats->rtt.variance < 0.0f)
    return 0;
  return rtt_ms_to_us(stats->rtt.variance);
}

uint64_t transport_path_rtt_inflation_ns(const quicly_path_stats_t *stats) {
  uint64_t min_us = transport_path_min_rtt_us(stats);
  if (min_us == 0 || !stats)
    return 0;
  uint64_t srtt_us = transport_path_smoothed_rtt_us(stats);
  uint64_t latest_us = rtt_ms_to_us(stats->rtt.latest);
  uint64_t cur_us = latest_us > 0 ? latest_us : srtt_us;
  if (cur_us <= min_us)
    return 0;
  uint64_t diff_us = cur_us - min_us;
  return diff_us > UINT64_MAX / UINT64_C(1000) ? UINT64_MAX
                                               : diff_us * UINT64_C(1000);
}

static void
owd_filter_update_slow_drift(transport_owd_min_filter_t *filter,
                             uint64_t sample_time_ns, uint64_t cur_epoch,
                             uint64_t done_epoch, int64_t done_delta,
                             uint64_t done_bucket_rtt_inf, size_t cur_slot) {
  uint64_t into_cur_ns = sample_time_ns - cur_epoch * QLINQ_OWD_MIN_BUCKET_NS;
  bool rtt_settled =
      into_cur_ns >= UINT64_C(350000000) || cur_epoch > done_epoch + 1U ||
      (filter->ref_valid && done_epoch >= filter->ref_epoch + 2U);
  if (!rtt_settled || (filter->ref_valid && done_epoch <= filter->ref_epoch))
    return;
  uint64_t raw_done_rtt_inf = done_bucket_rtt_inf < filter->rtt_inf_ns[cur_slot]
                                  ? done_bucket_rtt_inf
                                  : filter->rtt_inf_ns[cur_slot];
  uint64_t done_fwd_ub = raw_done_rtt_inf;
  if (filter->base_initialized) {
    uint64_t pos_diff = done_delta > filter->base_ns
                            ? (uint64_t)done_delta - (uint64_t)filter->base_ns
                            : 0U;
    uint64_t max_fwd = pos_diff > UINT64_MAX - filter->uncertainty_ns
                           ? UINT64_MAX
                           : pos_diff + filter->uncertainty_ns;
    if (max_fwd < done_fwd_ub)
      done_fwd_ub = max_fwd;
  }
  if (filter->ref_valid && filter->base_initialized &&
      done_delta < filter->ref_delta_ns) {
    uint64_t delta_drop = (uint64_t)filter->ref_delta_ns - (uint64_t)done_delta;
    uint64_t rtt_drop = filter->ref_rtt_inf_ns > done_fwd_ub
                            ? filter->ref_rtt_inf_ns - done_fwd_ub
                            : 0U;
    if (delta_drop > rtt_drop) {
      uint64_t slow_drift = delta_drop - rtt_drop;
      uint64_t span_ns =
          (done_epoch - filter->ref_epoch) * QLINQ_OWD_MIN_BUCKET_NS;
      uint64_t max_down = span_ns / QLINQ_OWD_DRIFT_SLEW_INV_PPM;
      uint64_t step_down = slow_drift < max_down ? slow_drift : max_down;
      filter->base_ns = (int64_t)((uint64_t)filter->base_ns - step_down);
      filter->uncertainty_ns = filter->uncertainty_ns > step_down
                                   ? filter->uncertainty_ns - step_down
                                   : 0U;
    }
  }
  if (!filter->ref_valid || done_fwd_ub <= filter->ref_rtt_inf_ns) {
    filter->ref_rtt_inf_ns = done_fwd_ub;
  } else if (done_delta > filter->ref_delta_ns) {
    uint64_t delta_rise = (uint64_t)done_delta - (uint64_t)filter->ref_delta_ns;
    uint64_t span_ns =
        (done_epoch - filter->ref_epoch) * QLINQ_OWD_MIN_BUCKET_NS;
    uint64_t max_drift = span_ns / QLINQ_OWD_DRIFT_SLEW_INV_PPM;
    uint64_t allowed_rise = delta_rise > UINT64_MAX - max_drift
                                ? UINT64_MAX
                                : delta_rise + max_drift;
    uint64_t cand = filter->ref_rtt_inf_ns > UINT64_MAX - allowed_rise
                        ? UINT64_MAX
                        : filter->ref_rtt_inf_ns + allowed_rise;
    filter->ref_rtt_inf_ns = cand < done_fwd_ub ? cand : done_fwd_ub;
  }
  filter->ref_delta_ns = done_delta;
  filter->ref_epoch = done_epoch;
  filter->ref_valid = true;
}

static void owd_filter_slew_base(transport_owd_min_filter_t *filter,
                                 int64_t delta_ns, int64_t recent_min_ns,
                                 uint64_t eff_rtt_inf_ns,
                                 uint64_t sample_time_ns) {
  if (!filter->base_initialized || delta_ns <= filter->base_ns) {
    filter->base_ns = delta_ns;
    filter->base_time_ns = sample_time_ns;
    filter->uncertainty_ns = 0;
    filter->uncertainty_time_ns = sample_time_ns;
    filter->base_initialized = true;
    return;
  }
  if (sample_time_ns > filter->base_time_ns) {
    uint64_t dt_ns = sample_time_ns - filter->base_time_ns;
    uint64_t max_slew_ns = dt_ns / QLINQ_OWD_DRIFT_SLEW_INV_PPM;
    if (max_slew_ns > 0) {
      uint64_t gap_ns =
          recent_min_ns > filter->base_ns
              ? (uint64_t)recent_min_ns - (uint64_t)filter->base_ns
              : 0U;
      uint64_t unexplained_ns =
          gap_ns > eff_rtt_inf_ns ? gap_ns - eff_rtt_inf_ns : 0U;
      if (unexplained_ns > 0) {
        uint64_t step_ns =
            unexplained_ns < max_slew_ns ? unexplained_ns : max_slew_ns;
        filter->base_ns = (int64_t)((uint64_t)filter->base_ns + step_ns);
      }
      filter->base_time_ns += max_slew_ns * QLINQ_OWD_DRIFT_SLEW_INV_PPM;
    }
  } else if (sample_time_ns < filter->base_time_ns) {
    filter->base_time_ns = sample_time_ns;
  }
}

static int64_t observe_owd_min_filter(transport_owd_min_filter_t *filter,
                                      int64_t delta_ns, uint64_t sample_time_ns,
                                      uint64_t rtt_inflation_ns,
                                      bool has_rtt_stats) {
  if (!filter)
    return delta_ns;
  if (filter->base_initialized) {
    if (sample_time_ns > filter->uncertainty_time_ns) {
      uint64_t u_dt = sample_time_ns - filter->uncertainty_time_ns;
      uint64_t u_add = u_dt / QLINQ_OWD_DRIFT_SLEW_INV_PPM;
      if (u_add > 0) {
        filter->uncertainty_ns =
            u_add >= QLINQ_OWD_MIN_WINDOW_NS - filter->uncertainty_ns
                ? QLINQ_OWD_MIN_WINDOW_NS
                : filter->uncertainty_ns + u_add;
        filter->uncertainty_time_ns += u_add * QLINQ_OWD_DRIFT_SLEW_INV_PPM;
      }
    } else if (sample_time_ns < filter->uncertainty_time_ns) {
      filter->uncertainty_time_ns = sample_time_ns;
    }
  }
  uint64_t cur_epoch = sample_time_ns / QLINQ_OWD_MIN_BUCKET_NS;
  for (size_t i = 0; i < QLINQ_OWD_MIN_BUCKETS; i++) {
    if (filter->valid[i] && cur_epoch < filter->epoch[i])
      filter->valid[i] = false;
  }
  /* snapshot most recent completed bucket before evicting >= 10 s history so
   * sparse sample intervals (>= 10 s apart) still finalize slow-drift anchors
   */
  bool have_done = false;
  uint64_t done_epoch = 0;
  int64_t done_delta = 0;
  uint64_t done_bucket_rtt_inf = 0;
  if (has_rtt_stats && cur_epoch > 0) {
    size_t best_done = SIZE_MAX;
    for (size_t i = 0; i < QLINQ_OWD_MIN_BUCKETS; i++) {
      if (!filter->valid[i] || filter->epoch[i] >= cur_epoch)
        continue;
      if (best_done == SIZE_MAX || filter->epoch[i] > filter->epoch[best_done])
        best_done = i;
    }
    if (best_done != SIZE_MAX) {
      have_done = true;
      done_epoch = filter->epoch[best_done];
      done_delta = filter->delta_ns[best_done];
      done_bucket_rtt_inf = filter->rtt_inf_ns[best_done];
    }
  }
  for (size_t i = 0; i < QLINQ_OWD_MIN_BUCKETS; i++) {
    if (filter->valid[i] &&
        cur_epoch - filter->epoch[i] >= QLINQ_OWD_MIN_BUCKETS)
      filter->valid[i] = false;
  }
  size_t slot = (size_t)(cur_epoch % QLINQ_OWD_MIN_BUCKETS);
  if (!filter->valid[slot] || filter->epoch[slot] != cur_epoch) {
    filter->delta_ns[slot] = delta_ns;
    filter->rtt_inf_ns[slot] = rtt_inflation_ns;
    filter->epoch[slot] = cur_epoch;
    filter->valid[slot] = true;
  } else {
    if (delta_ns < filter->delta_ns[slot])
      filter->delta_ns[slot] = delta_ns;
    if (rtt_inflation_ns < filter->rtt_inf_ns[slot])
      filter->rtt_inf_ns[slot] = rtt_inflation_ns;
  }
  if (have_done)
    owd_filter_update_slow_drift(filter, sample_time_ns, cur_epoch, done_epoch,
                                 done_delta, done_bucket_rtt_inf, slot);
  int64_t recent_min_ns = delta_ns;
  uint64_t eff_rtt_inf_ns = has_rtt_stats ? rtt_inflation_ns : 0U;
  for (size_t i = 0; i < QLINQ_OWD_MIN_BUCKETS; i++) {
    if (filter->valid[i]) {
      if (filter->delta_ns[i] < recent_min_ns)
        recent_min_ns = filter->delta_ns[i];
      if (has_rtt_stats && filter->rtt_inf_ns[i] < eff_rtt_inf_ns)
        eff_rtt_inf_ns = filter->rtt_inf_ns[i];
    }
  }
  owd_filter_slew_base(filter, delta_ns, recent_min_ns, eff_rtt_inf_ns,
                       sample_time_ns);
  return filter->base_ns;
}

int64_t transport_owd_min_filter_observe_ex(transport_owd_min_filter_t *filter,
                                            int64_t delta_ns,
                                            uint64_t sample_time_ns,
                                            uint64_t rtt_inflation_ns) {
  return observe_owd_min_filter(filter, delta_ns, sample_time_ns,
                                rtt_inflation_ns, true);
}

int64_t transport_owd_min_filter_observe(transport_owd_min_filter_t *filter,
                                         int64_t delta_ns,
                                         uint64_t sample_time_ns) {
  return observe_owd_min_filter(filter, delta_ns, sample_time_ns, 0U, false);
}

bool transport_owd_min_filter_current(const transport_owd_min_filter_t *filter,
                                      uint64_t now_ns, int64_t *out_min_ns) {
  (void)now_ns;
  if (!filter || !filter->base_initialized)
    return false;
  if (out_min_ns)
    *out_min_ns = filter->base_ns;
  return true;
}

uint64_t transport_rx_owd_deduct_us(int64_t *min_delta_ns, bool *initialized,
                                    uint64_t send_time_ns,
                                    uint64_t recv_time_ns, uint64_t rtt_min_us,
                                    uint8_t owd_deduction_mode,
                                    uint64_t *out_relative_owd_us) {
  uint64_t rel_us = 0;
  if (min_delta_ns && initialized && send_time_ns != 0 && recv_time_ns != 0) {
    int64_t delta_ns = (int64_t)(recv_time_ns - send_time_ns);
    if (!*initialized || delta_ns < *min_delta_ns) {
      *min_delta_ns = delta_ns;
      *initialized = true;
    }
    if (delta_ns > *min_delta_ns) {
      uint64_t diff_ns = (uint64_t)delta_ns - (uint64_t)(*min_delta_ns);
      rel_us = diff_ns / UINT64_C(1000);
    }
  }
  if (out_relative_owd_us)
    *out_relative_owd_us = rel_us;
  uint64_t base_us = (owd_deduction_mode != 0) ? rtt_min_us : (rtt_min_us / 2U);
  if (rel_us > UINT64_MAX - base_us)
    return UINT64_MAX;
  return base_us + rel_us;
}

uint64_t transport_rx_owd_filter_deduct_ex_us(
    transport_owd_min_filter_t *filter, uint64_t send_time_ns,
    uint64_t recv_time_ns, uint64_t rtt_min_us, uint64_t rtt_inflation_ns,
    uint8_t owd_deduction_mode, uint64_t *out_relative_owd_us) {
  uint64_t rel_us = 0;
  uint64_t deduct_rel_us = 0;
  if (filter && send_time_ns != 0 && recv_time_ns != 0) {
    int64_t delta_ns = (int64_t)(recv_time_ns - send_time_ns);
    int64_t base_ns = transport_owd_min_filter_observe_ex(
        filter, delta_ns, recv_time_ns, rtt_inflation_ns);
    uint64_t diff_ns =
        delta_ns > base_ns ? (uint64_t)delta_ns - (uint64_t)base_ns : 0U;
    if (diff_ns > QLINQ_OWD_MIN_WINDOW_NS) {
      memset(filter, 0, sizeof(*filter));
      (void)transport_owd_min_filter_observe_ex(filter, delta_ns, recv_time_ns,
                                                rtt_inflation_ns);
      diff_ns = 0;
    }
    rel_us = diff_ns / UINT64_C(1000);
    /* conservative mode allows zero uncompensated slow-drift slack: charge
     * bounded drift uncertainty up to measured RTT inflation */
    uint64_t cons_diff_ns = diff_ns;
    if (owd_deduction_mode != 0 && diff_ns < rtt_inflation_ns &&
        filter->uncertainty_ns > 0) {
      uint64_t sum = diff_ns > UINT64_MAX - filter->uncertainty_ns
                         ? UINT64_MAX
                         : diff_ns + filter->uncertainty_ns;
      cons_diff_ns = sum < rtt_inflation_ns ? sum : rtt_inflation_ns;
    }
    deduct_rel_us =
        (owd_deduction_mode != 0 ? cons_diff_ns : diff_ns) / UINT64_C(1000);
  }
  if (out_relative_owd_us)
    *out_relative_owd_us = rel_us;
  uint64_t base_us = (owd_deduction_mode != 0) ? rtt_min_us : (rtt_min_us / 2U);
  if (deduct_rel_us > UINT64_MAX - base_us)
    return UINT64_MAX;
  return base_us + deduct_rel_us;
}

path_t transport_path_estimate(const quicly_path_stats_t *stats,
                               size_t queued_datagrams, size_t egress_bytes,
                               size_t symbol_size, fp_t relative_owd) {
  return estimate_with_rtt(stats ? stats->rtt.smoothed : 0.0f, stats,
                           queued_datagrams, egress_bytes, symbol_size,
                           relative_owd);
}

void transport_path_update_state(path_state_t *state, const path_t *sample,
                                 bool periodic) {
  if (!state || !sample)
    return;
  if (!state->initialized) {
    state->b_ewma = sample->b;
    state->l_ewma = sample->l;
    state->p_ewma = sample->p;
    state->initialized = 1;
  } else if (periodic) {
    const fp_t alpha = FP_FROM_FLOAT(0.1f);
    const fp_t keep = FP_ONE - alpha;
    state->b_ewma =
        FP_ADD(FP_MUL(alpha, sample->b), FP_MUL(keep, state->b_ewma));
    state->l_ewma =
        FP_ADD(FP_MUL(alpha, sample->l), FP_MUL(keep, state->l_ewma));
    state->p_ewma =
        FP_ADD(FP_MUL(alpha, sample->p), FP_MUL(keep, state->p_ewma));
  }
  /* preserve current queue occupancy rather than smoothing it */
  state->q_ewma = sample->q > FP_SAFE_WHOLE ? FP_SAFE_WHOLE : sample->q;
}

size_t
transport_stream_select_path(const path_t *paths, size_t num_paths,
                             const transport_path_mask_t *excluded_paths) {
  if (!paths || num_paths > TRANSPORT_MAX_QUIC_PATHS)
    return SIZE_MAX;

  size_t selected = SIZE_MAX;
  fp_t earliest = FP_MAX;
  for (size_t i = 0; i < num_paths; i++) {
    if (excluded_paths && transport_path_mask_test(excluded_paths, i))
      continue;
    fp_t success = FP_ONE - paths[i].p;
    if (success <= 0)
      continue;
    fp_t usable_rate = FP_MUL(paths[i].b, success);
    if (usable_rate <= 0)
      continue;
    fp_t finish =
        FP_ADD(paths[i].l,
               FP_DIV(FP_ADD(FP_FROM_INT(paths[i].q), FP_ONE), usable_rate));
    if (selected == SIZE_MAX || finish < earliest) {
      selected = i;
      earliest = finish;
    }
  }
  return selected;
}

bool transport_address_equal(const struct sockaddr *a,
                             const struct sockaddr *b) {
  if (!a || !b || a->sa_family != b->sa_family)
    return false;
  if (a->sa_family == AF_INET)
    return ((const struct sockaddr_in *)a)->sin_addr.s_addr ==
           ((const struct sockaddr_in *)b)->sin_addr.s_addr;
  if (a->sa_family == AF_INET6) {
    const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
    const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
    return a6->sin6_scope_id == b6->sin6_scope_id &&
           memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(a6->sin6_addr)) == 0;
  }
  return false;
}

bool transport_endpoint_equal(const struct sockaddr *a,
                              const struct sockaddr *b) {
  if (!transport_address_equal(a, b))
    return false;
  if (a->sa_family == AF_INET)
    return ((const struct sockaddr_in *)a)->sin_port ==
           ((const struct sockaddr_in *)b)->sin_port;
  return ((const struct sockaddr_in6 *)a)->sin6_port ==
         ((const struct sockaddr_in6 *)b)->sin6_port;
}

bool transport_address_is_wildcard(const struct sockaddr *sa) {
  if (!sa)
    return false;
  if (sa->sa_family == AF_INET)
    return ((const struct sockaddr_in *)sa)->sin_addr.s_addr == INADDR_ANY;
  if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
    static const struct in6_addr any6 = IN6ADDR_ANY_INIT;
    return memcmp(&sin6->sin6_addr, &any6, sizeof(any6)) == 0;
  }
  return false;
}

static uint64_t cong_cadence_ms(uint32_t rtt_ms) {
  uint64_t step = rtt_ms ? rtt_ms : 20U;
  if (step < 10U)
    step = 10U;
  if (step > 100U)
    step = 100U;
  return step;
}

static void decay_ecn_if_stale(transport_path_measurement_t *m, uint64_t now_ms,
                               uint64_t step_ms) {
  if (!m || !m->initialized)
    return;
  if (m->ecn_cong_level <= 0.0 && m->ecn_alpha <= 0.0)
    return;
  if (now_ms < m->ecn_updated_ms + step_ms)
    return;
  uint64_t steps = (now_ms - m->ecn_updated_ms) / step_ms;
  if (steps > 64U)
    steps = 64U;
  for (uint64_t s = 0; s < steps; s++) {
    m->ecn_alpha *= (15.0 / 16.0);
    m->ecn_cong_level *= 0.75;
  }
  if (m->ecn_alpha < 1e-4)
    m->ecn_alpha = 0.0;
  if (m->ecn_cong_level < 1e-3)
    m->ecn_cong_level = 0.0;
  m->ecn_updated_ms = now_ms;
}

bool transport_path_measure(transport_path_measurement_t *m,
                            const quicly_path_stats_t *stats, size_t quic_path,
                            size_t queued_datagrams, uint64_t now_ms) {
  if (!m || !stats)
    return false;
  bool busy = queued_datagrams != 0 ||
              (stats->cwnd != 0 && stats->bytes_in_flight >= stats->cwnd / 2);
  bool reset =
      !m->initialized || m->quic_path != quic_path || now_ms < m->started_ms ||
      stats->acked < m->baseline.acked ||
      stats->bytes_acked < m->baseline.bytes_acked ||
      stats->sent < m->baseline.sent || stats->lost < m->baseline.lost ||
      !transport_endpoint_equal(&stats->local.sa, &m->baseline.local.sa) ||
      !transport_endpoint_equal(&stats->remote.sa, &m->baseline.remote.sa);
  uint32_t rtt_ms = transport_path_rtt_ms(stats);
  if (reset) {
    memset(m, 0, sizeof(*m));
    m->baseline = *stats;
    m->quic_path = quic_path;
    m->started_ms = now_ms;
    m->cong_updated_ms = now_ms;
    m->ecn_updated_ms = now_ms;
    m->minimum_rtt = rtt_ms;
    m->busy = busy;
    m->initialized = true;
    return true;
  }
  if (rtt_ms && (!m->minimum_rtt || rtt_ms < m->minimum_rtt))
    m->minimum_rtt = rtt_ms;
  m->busy = m->busy && busy;

  /* track sustained queue-delay congestion while path is busy */
  uint64_t cong_step_ms = cong_cadence_ms(rtt_ms);
  if (now_ms >= m->cong_updated_ms + cong_step_ms) {
    m->cong_updated_ms = now_ms;
    bool has_quic_min =
        isfinite(stats->rtt.latest) && stats->rtt.latest > 0.0f &&
        isfinite(stats->rtt.minimum) && stats->rtt.minimum > 0.0f &&
        stats->rtt.minimum < 1.0e9f;
    uint64_t min_us =
        has_quic_min
            ? transport_path_min_rtt_us(stats)
            : (m->minimum_rtt ? (uint64_t)m->minimum_rtt * UINT64_C(1000) : 0U);
    uint64_t srtt_us = transport_path_smoothed_rtt_us(stats);
    if (srtt_us == 0U && rtt_ms > 0U)
      srtt_us = (uint64_t)rtt_ms * UINT64_C(1000);
    uint64_t qdelay_us =
        (min_us > 0U && srtt_us > min_us) ? (srtt_us - min_us) : 0U;
    uint64_t target_us = min_us / 2U;
    if (target_us < UINT64_C(5000))
      target_us = UINT64_C(5000);
    if (target_us > UINT64_C(50000))
      target_us = UINT64_C(50000);
    if (busy && min_us > 0U && qdelay_us > target_us) {
      double sev = (double)(qdelay_us - target_us) / (double)srtt_us;
      if (sev < 0.05)
        sev = 0.05;
      if (sev > 0.85)
        sev = 0.85;
      m->delay_cong_level = 0.60 * m->delay_cong_level + 0.40 * sev;
      if (m->delay_cong_level > 1.0)
        m->delay_cong_level = 1.0;
    } else {
      m->delay_cong_level *= 0.75;
      if (m->delay_cong_level < 1e-3)
        m->delay_cong_level = 0.0;
    }
  }
  uint64_t window_ms = (uint64_t)rtt_ms * 2;
  if (window_ms < 100)
    window_ms = 100;
  if (window_ms > 1000)
    window_ms = 1000;
  uint64_t elapsed = now_ms - m->started_ms;
  if (elapsed < window_ms)
    return false;
  uint64_t sent = stats->sent - m->baseline.sent;
  uint64_t lost = stats->lost - m->baseline.lost;
  if (sent != 0) {
    if (lost > sent)
      lost = sent;
    m->recent_loss = (fp_t)qlinq_mul_div_u64(lost, (uint64_t)FP_ONE, sent);
    double sample = (double)lost / (double)sent;
    double next =
        !m->loss_sampled ? sample : (0.875 * m->loss_ewma + 0.125 * sample);
    if (lost == 0 && next < 2e-6)
      next = 0.0;
    m->loss_ewma = next;
    m->loss_sampled = true;
  }
  uint64_t delivered = stats->bytes_acked - m->baseline.bytes_acked;
  uint64_t observed = qlinq_mul_div_u64(delivered, UINT64_C(1000), elapsed);
  m->probe_rates[m->probe_cursor] = observed;
  m->probe_times[m->probe_cursor] = now_ms;
  m->probe_cursor = (m->probe_cursor + 1U) % 4U;
  m->baseline = *stats;
  m->started_ms = now_ms;
  m->busy = busy;
  return false;
}

bool transport_path_measure_on_path(transport_path_measurement_t *m,
                                    quicly_conn_t *quic,
                                    const quicly_path_stats_t *stats,
                                    size_t quic_path, size_t queued_datagrams,
                                    uint64_t now_ms) {
  if (!stats)
    return false;
  quicly_path_stats_t measured = *stats;
  if (!quic || !(isfinite(stats->rtt.latest) && stats->rtt.latest > 0.0f))
    measured.rtt.smoothed = 0.0f;
  return transport_path_measure(m, &measured, quic_path, queued_datagrams,
                                now_ms);
}

fp_t transport_path_recent_loss(const transport_path_measurement_t *m) {
  return m && m->loss_sampled ? m->recent_loss : FP_FROM_FLOAT(0.01f);
}

fp_t transport_path_ewma_loss(const transport_path_measurement_t *m) {
  if (!m || !m->loss_sampled)
    return 0;
  if (m->loss_ewma <= 0.0)
    return 0;
  double scaled = m->loss_ewma * (double)FP_ONE;
  if (scaled >= (double)FP_ONE)
    return FP_ONE;
  return (fp_t)scaled;
}

void transport_path_decay_ecn(transport_path_measurement_t *m,
                              uint64_t now_ms) {
  if (!m || !m->initialized)
    return;
  decay_ecn_if_stale(m, now_ms, cong_cadence_ms(m->minimum_rtt));
}

void transport_path_observe_ecn_delta(transport_path_measurement_t *m,
                                      uint64_t d_tot, uint64_t d_ce,
                                      uint64_t now_ms) {
  if (!m || !m->initialized)
    return;
  if (d_ce == 0 && d_tot == 0) {
    transport_path_decay_ecn(m, now_ms);
    return;
  }
  m->ecn_updated_ms = now_ms;
  if (d_ce > 0) {
    uint64_t denom = d_tot >= d_ce ? d_tot : d_ce;
    double ecn_frac = (double)d_ce / (double)denom;
    m->ecn_alpha = (15.0 / 16.0) * m->ecn_alpha + (1.0 / 16.0) * ecn_frac;
    double sev = ecn_frac > m->ecn_alpha ? ecn_frac : m->ecn_alpha;
    if (sev < 0.05)
      sev = 0.05;
    if (sev > 0.85)
      sev = 0.85;
    m->ecn_cong_level = 0.60 * m->ecn_cong_level + 0.40 * sev;
    if (m->ecn_cong_level > 1.0)
      m->ecn_cong_level = 1.0;
  } else {
    m->ecn_alpha *= (15.0 / 16.0);
    m->ecn_cong_level *= 0.75;
    if (m->ecn_alpha < 1e-4)
      m->ecn_alpha = 0.0;
    if (m->ecn_cong_level < 1e-3)
      m->ecn_cong_level = 0.0;
  }
}

void transport_path_observe_ecn(transport_path_measurement_t *m,
                                uint64_t acked_ecn_total, uint64_t acked_ecn_ce,
                                uint64_t now_ms) {
  if (!m || !m->initialized)
    return;
  if (!m->ecn_initialized || acked_ecn_total < m->baseline_ecn_total ||
      acked_ecn_ce < m->baseline_ecn_ce) {
    m->baseline_ecn_total = acked_ecn_total;
    m->baseline_ecn_ce = acked_ecn_ce;
    m->ecn_initialized = true;
    m->ecn_updated_ms = now_ms;
    m->ecn_alpha = 0.0;
    m->ecn_cong_level = 0.0;
    return;
  }
  uint64_t d_ce = acked_ecn_ce - m->baseline_ecn_ce;
  uint64_t d_tot = acked_ecn_total - m->baseline_ecn_total;
  if (d_ce == 0 && d_tot == 0) {
    transport_path_decay_ecn(m, now_ms);
    return;
  }
  m->baseline_ecn_ce = acked_ecn_ce;
  m->baseline_ecn_total = acked_ecn_total;
  transport_path_observe_ecn_delta(m, d_tot, d_ce, now_ms);
}

double transport_path_congestion_level(const transport_path_measurement_t *m) {
  if (!m || !m->initialized)
    return 0.0;
  return m->ecn_cong_level > m->delay_cong_level ? m->ecn_cong_level
                                                 : m->delay_cong_level;
}

fp_t transport_path_probe_cap(const transport_path_measurement_t *m,
                              const quicly_path_stats_t *stats,
                              size_t symbol_size, uint64_t now_ms) {
  fp_t ceiling = FP_FROM_INT(FP_SAFE_WHOLE);
  if (!m || !stats || !m->initialized || !symbol_size || now_ms < m->started_ms)
    return ceiling;
  uint32_t rtt_ms = transport_path_rtt_ms(stats);
  uint64_t lifetime = (uint64_t)rtt_ms * 8;
  if (lifetime < 500)
    lifetime = 500;
  uint64_t peak = 0;
  for (size_t i = 0; i < 4; i++)
    if (now_ms >= m->probe_times[i] && now_ms - m->probe_times[i] <= lifetime &&
        m->probe_rates[i] > peak)
      peak = m->probe_rates[i];
  if (peak == 0)
    return ceiling;
  uint64_t slack = m->minimum_rtt / 8;
  if (slack < 5)
    slack = 5;
  /* Delivery rate is demand-limited on an underused path.  It becomes a
   * capacity ceiling only when the same busy path shows a sustained RTT
   * increase; otherwise preserve the cwnd / RTT estimate so the scheduler can
   * continue probing independent links. */
  if (!m->busy || !m->minimum_rtt || (uint64_t)rtt_ms <= m->minimum_rtt + slack)
    return ceiling;
  uint64_t cap = qlinq_mul_div_u64(peak, (uint64_t)FP_ONE,
                                   (uint64_t)symbol_size + UINT64_C(80));
  return cap > (uint64_t)ceiling ? ceiling : (cap > 0 ? (fp_t)cap : 1);
}

fp_t transport_path_admission_rate(fp_t estimate, fp_t ceiling) {
  if (estimate <= 0 || ceiling <= 0)
    return 0;
  uint64_t probe = qlinq_mul_div_u64((uint64_t)estimate, 5U, 4U);
  return probe >= (uint64_t)ceiling ? ceiling : (fp_t)probe;
}

size_t transport_path_budget_burst(fp_t rate) {
  uint64_t r = (uint64_t)(rate > 0 ? rate : FP_ONE);
  uint64_t step = UINT64_C(20) * (uint64_t)FP_ONE;
  uint64_t symbols = r / step + (r % step != 0);
  size_t burst = symbols > SIZE_MAX ? SIZE_MAX : (size_t)symbols;
  if (burst < 8)
    burst = 8;
  if (burst > TRANSPORT_PATH_BURST_MAX)
    burst = TRANSPORT_PATH_BURST_MAX;
  return burst;
}

size_t transport_path_budget_update(transport_path_budget_t *budget, fp_t rate,
                                    uint64_t now_ns) {
  if (!budget)
    return SIZE_MAX;
  /* stale clock observations cannot mint credit or erase previous debt; carry
   * sub-fixed-point drainage across calls, even at very small time steps */
  if (now_ns >= budget->at_ns) {
    uint64_t rem = 0;
    uint64_t drained = qlinq_mul_add_divmod_u64(
        budget->rate > 0 ? (uint64_t)budget->rate : 0U, now_ns - budget->at_ns,
        budget->drain_remainder, UINT64_C(1000000000), &rem);
    budget->drain_remainder = rem;
    if (budget->debt <= 0 || drained >= (uint64_t)budget->debt) {
      budget->debt = 0;
      budget->drain_remainder = 0;
    } else {
      budget->debt -= (fp_t)drained;
    }
    budget->at_ns = now_ns;
    budget->rate = rate > 0 ? rate : 1;
  }
  if (budget->debt <= 0)
    return 0;
  uint64_t debt = (uint64_t)budget->debt;
  uint64_t whole = debt / (uint64_t)FP_ONE + (debt % (uint64_t)FP_ONE != 0);
  return whole > SIZE_MAX ? SIZE_MAX : (size_t)whole;
}

void transport_path_budget_charge(transport_path_budget_t *budget) {
  if (budget)
    budget->debt = fp_add(budget->debt, FP_ONE);
}

uint64_t transport_path_budget_wait(const transport_path_budget_t *budget,
                                    size_t burst, size_t symbols) {
  if (!budget || symbols > burst)
    return UINT64_MAX;
  uint64_t headroom = (uint64_t)(burst - symbols);
  if (headroom > FP_MAX_WHOLE)
    return 0;
  fp_t required = FP_FROM_INT(headroom);
  if (budget->debt <= required)
    return 0;
  if (budget->rate <= 0)
    return UINT64_MAX;
  uint64_t needed = (uint64_t)(budget->debt - required);
  return qlinq_mul_sub_div_ceil_u64(needed, UINT64_C(1000000000),
                                    budget->drain_remainder,
                                    (uint64_t)budget->rate);
}

bool transport_path_matches_local(const quicly_path_stats_t *stats,
                                  const struct sockaddr_storage *local) {
  if (!stats || !local || local->ss_family != stats->local.sa.sa_family)
    return false;
  uint16_t port = local->ss_family == AF_INET
                      ? ((const struct sockaddr_in *)local)->sin_port
                      : ((const struct sockaddr_in6 *)local)->sin6_port;
  uint16_t stats_port =
      stats->local.sa.sa_family == AF_INET
          ? ((const struct sockaddr_in *)&stats->local.sa)->sin_port
          : ((const struct sockaddr_in6 *)&stats->local.sa)->sin6_port;
  if (port != 0 && stats_port != 0 && port != stats_port)
    return false;
  if (transport_address_is_wildcard((const struct sockaddr *)local))
    return true;
  return transport_address_equal(&stats->local.sa,
                                 (const struct sockaddr *)local);
}

size_t transport_path_find_by_addresses(quicly_conn_t *quic,
                                        const struct sockaddr *local,
                                        const struct sockaddr *remote) {
  if (!quic || !local || !remote)
    return SIZE_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(quic, p, &stats) == 0 &&
        transport_endpoint_equal(&stats.local.sa, local) &&
        transport_endpoint_equal(&stats.remote.sa, remote))
      return p;
  }
  return SIZE_MAX;
}

size_t transport_path_find_by_local(quicly_conn_t *quic,
                                    const struct sockaddr_storage *local) {
  quicly_path_stats_t stats;
  return transport_path_get_stats_by_local(quic, local, &stats);
}

size_t transport_path_get_stats_by_local(quicly_conn_t *quic,
                                         const struct sockaddr_storage *local,
                                         quicly_path_stats_t *stats) {
  if (!quic || !local || !stats)
    return SIZE_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
    if (quicly_get_path_stats(quic, p, stats) == 0 &&
        transport_path_matches_local(stats, local))
      return p;
  }
  return SIZE_MAX;
}

size_t transport_path_select_physical(const path_t *paths, size_t num_paths,
                                      size_t packet_index) {
  if (!paths || num_paths == 0)
    return SIZE_MAX;
  for (size_t i = 0; i < num_paths; i++) {
    if (packet_index < paths[i].x)
      return i;
    packet_index -= paths[i].x;
  }
  return SIZE_MAX;
}

size_t
transport_path_get_eligible_by_local(quicly_conn_t *quic,
                                     const struct sockaddr_storage *local,
                                     quicly_path_stats_t *stats) {
  if (!quic || !local || !stats)
    return SIZE_MAX;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    if (quicly_get_path_stats(quic, path, stats) == 0 &&
        transport_path_matches_local(stats, local) &&
        quicly_is_path_available(quic, path) &&
        !transport_path_is_suspect(stats))
      return path;
  }
  return SIZE_MAX;
}

static uint16_t sockaddr_port(const struct sockaddr *sa) {
  if (!sa)
    return 0;
  if (sa->sa_family == AF_INET)
    return ((const struct sockaddr_in *)sa)->sin_port;
  if (sa->sa_family == AF_INET6)
    return ((const struct sockaddr_in6 *)sa)->sin6_port;
  return 0;
}

size_t transport_path_socket_for_source_strided(const void *local_addrs,
                                                size_t num_local_addrs,
                                                size_t local_stride,
                                                const struct sockaddr *source) {
  if (!local_addrs || !source ||
      (source->sa_family != AF_INET && source->sa_family != AF_INET6))
    return SIZE_MAX;
  uint16_t source_port = sockaddr_port(source);
  size_t wildcard = SIZE_MAX;
  for (size_t i = 0; i < num_local_addrs; i++) {
    const struct sockaddr *local =
        (const struct sockaddr *)((const uint8_t *)local_addrs +
                                  i * local_stride);
    if (local->sa_family != source->sa_family)
      continue;
    uint16_t local_port = sockaddr_port(local);
    if (local_port != 0 && source_port != 0 && local_port != source_port)
      continue;
    if (transport_address_equal(local, source))
      return i;
    if (wildcard == SIZE_MAX && transport_address_is_wildcard(local))
      wildcard = i;
  }
  return wildcard;
}

size_t
transport_path_socket_for_source(const struct sockaddr_storage *local_addrs,
                                 size_t num_local_addrs,
                                 const struct sockaddr *source) {
  return transport_path_socket_for_source_strided(local_addrs, num_local_addrs,
                                                  sizeof(*local_addrs), source);
}

size_t transport_path_select_peer_egress(
    quicly_conn_t *quic, const struct sockaddr_storage *local_addrs,
    size_t num_local_addrs, quicly_path_stats_t *selected_stats,
    size_t *selected_path) {
  if (!quic || !selected_stats || !selected_path)
    return SIZE_MAX;
  size_t selected_socket = SIZE_MAX;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(quic, path) ||
        quicly_get_path_stats(quic, path, &stats) != 0 || stats.abandoned ||
        transport_path_is_suspect(&stats))
      continue;
    size_t socket = transport_path_socket_for_source(
        local_addrs, num_local_addrs, &stats.local.sa);
    if (socket == SIZE_MAX)
      continue;
    if (selected_socket == SIZE_MAX || stats.validated) {
      selected_socket = socket;
      *selected_stats = stats;
      *selected_path = path;
      if (stats.validated)
        break;
    }
  }
  return selected_socket;
}

uint32_t transport_jitter_interval_ms(uint32_t base_ms, uint32_t rand_u32,
                                      bool *antithetic_pending,
                                      uint32_t *antithetic_next_ms) {
  if (base_ms == 0)
    return 0;
  uint64_t base64 = base_ms;
  uint64_t span = base64 / 5U;
  if (span == 0)
    return base_ms;
  if (antithetic_pending && antithetic_next_ms) {
    if (*antithetic_pending) {
      *antithetic_pending = false;
      return *antithetic_next_ms;
    }
    uint64_t delta = (uint64_t)(rand_u32 & UINT32_C(0x7fffffff)) % (span + 1U);
    bool add_first = (rand_u32 & UINT32_C(0x80000000)) != 0;
    uint64_t first64 = add_first ? (base64 + delta) : (base64 - delta);
    uint64_t second64 = add_first ? (base64 - delta) : (base64 + delta);
    if (first64 > UINT32_MAX)
      first64 = UINT32_MAX;
    if (second64 > UINT32_MAX)
      second64 = UINT32_MAX;
    if (first64 == 0)
      first64 = 1U;
    if (second64 == 0)
      second64 = 1U;
    *antithetic_pending = true;
    *antithetic_next_ms = (uint32_t)second64;
    return (uint32_t)first64;
  }
  uint64_t val64 = (base64 - span) + ((uint64_t)rand_u32 % (2U * span + 1U));
  if (val64 > UINT32_MAX)
    val64 = UINT32_MAX;
  if (val64 == 0)
    val64 = 1U;
  return (uint32_t)val64;
}

static bool sockaddr_share_subnet_prefix(const struct sockaddr *a,
                                         const struct sockaddr *b) {
  if (!a || !b || a->sa_family != b->sa_family ||
      transport_address_is_wildcard(a) || transport_address_is_wildcard(b) ||
      transport_address_equal(a, b))
    return false;
  if (a->sa_family == AF_INET) {
    uint32_t ip_a = ntohl(((const struct sockaddr_in *)a)->sin_addr.s_addr);
    uint32_t ip_b = ntohl(((const struct sockaddr_in *)b)->sin_addr.s_addr);
    return (ip_a & UINT32_C(0xffffff00)) == (ip_b & UINT32_C(0xffffff00));
  }
  if (a->sa_family == AF_INET6) {
    const struct sockaddr_in6 *v6_a = (const struct sockaddr_in6 *)a;
    const struct sockaddr_in6 *v6_b = (const struct sockaddr_in6 *)b;
    if (IN6_IS_ADDR_V4MAPPED(&v6_a->sin6_addr) ||
        IN6_IS_ADDR_V4MAPPED(&v6_b->sin6_addr)) {
      if (!IN6_IS_ADDR_V4MAPPED(&v6_a->sin6_addr) ||
          !IN6_IS_ADDR_V4MAPPED(&v6_b->sin6_addr))
        return false;
      return memcmp(v6_a->sin6_addr.s6_addr + 12U,
                    v6_b->sin6_addr.s6_addr + 12U, 3U) == 0;
    }
    if ((IN6_IS_ADDR_LINKLOCAL(&v6_a->sin6_addr) ||
         IN6_IS_ADDR_LINKLOCAL(&v6_b->sin6_addr)) &&
        v6_a->sin6_scope_id != v6_b->sin6_scope_id)
      return false;
    return memcmp(v6_a->sin6_addr.s6_addr, v6_b->sin6_addr.s6_addr, 6U) == 0;
  }
  return false;
}

bool transport_paths_share_topology_hint(
    const struct sockaddr *local_a, uint32_t ifindex_a, const char *ifname_a,
    const struct sockaddr *remote_a, const struct sockaddr *local_b,
    uint32_t ifindex_b, const char *ifname_b, const struct sockaddr *remote_b) {
  if (!local_a || !remote_a || !local_b || !remote_b)
    return false;
  if (transport_endpoint_equal(local_a, local_b) &&
      transport_endpoint_equal(remote_a, remote_b))
    return false;
  bool distinct_local = !transport_endpoint_equal(local_a, local_b);
  if (distinct_local && ifindex_a != 0 && ifindex_a == ifindex_b)
    return true;
  if (distinct_local && ifname_a && ifname_b && ifname_a[0] != '\0' &&
      strcmp(ifname_a, ifname_b) == 0)
    return true;
  if (sockaddr_share_subnet_prefix(local_a, local_b) ||
      sockaddr_share_subnet_prefix(remote_a, remote_b))
    return true;
  return false;
}

fp_t transport_path_intrinsic_cost(const path_state_t *state) {
  if (!state || !state->initialized || state->b_ewma <= 0 ||
      state->p_ewma >= FP_ONE)
    return FP_MAX;
  fp_t success = FP_ONE - state->p_ewma;
  if (success <= 0)
    return FP_MAX;
  fp_t tx_one = FP_DIV(FP_ONE, state->b_ewma);
  fp_t base_l = state->l_ewma > 0 ? state->l_ewma : 0;
  if (base_l >= FP_MAX - tx_one)
    return FP_MAX;
  return FP_DIV(FP_ADD(base_l, tx_one), success);
}
