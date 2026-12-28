#include "transport_policy_scheduler.h"
#include <math.h>
#include <string.h>

size_t transport_policy_estimate_parity(size_t sources, fp_t loss,
                                        unsigned confidence) {
  if (sources > QLINQ_REPAIR_MAX_SYMBOLS ||
      (confidence != 0 && (confidence < 50 || confidence > 99)))
    return SIZE_MAX;
  if (confidence == 0 || sources == 0 || loss <= 0)
    return 0;
  /* exact discrete negative-binomial parity for >= sources arrivals with
   * probability confidence/100; sums mass around mode to avoid underflow */
  double p = (double)loss / (double)FP_ONE;
  if (p > 0.90)
    p = 0.90;
  double q = 1.0 - p;
  const double target = ((double)(100U - confidence) / 100.0) * (1.0 - 1e-9);

  if ((double)sources * p <= target)
    return 0;
  double no_loss = 1.0;
  double power = q;
  for (size_t n = sources; n != 0; n >>= 1U) {
    if (n & 1U)
      no_loss *= power;
    power *= power;
  }
  if (1.0 - no_loss <= target)
    return 0;

  const double last = (double)sources - 1.0;
  uint64_t mode = (uint64_t)(last * p / q);
  double lower = 1.0;
  double upper = 0.0;
  double term = 1.0;
  for (uint64_t r = mode; r > 0U; r--) {
    double ratio = (double)r / (p * (last + (double)r));
    term *= ratio;
    lower += term;
    if (term <= 1e-13 * (1.0 - ratio))
      break;
  }
  term = 1.0;
  double remainder = 0.0;
  for (uint64_t r = mode + 1U;; r++) {
    double ratio = p * (last + (double)r) / (double)r;
    term *= ratio;
    upper += term;
    if (term <= 1e-13 * (1.0 - ratio)) {
      remainder = term * ratio / (1.0 - ratio);
      break;
    }
  }

  const double threshold = target * (lower + upper + remainder);
  double tail = upper + remainder;
  uint64_t losses = mode;
  term = 1.0;
  if (tail > threshold) {
    while (tail > threshold && term > 0.0) {
      losses++;
      term *= p * (last + (double)losses) / (double)losses;
      tail -= term;
    }
  } else {
    while (losses > 0U && tail + term <= threshold) {
      tail += term;
      term *= (double)losses / (p * (last + (double)losses));
      losses--;
    }
  }
  return (size_t)losses;
}

size_t transport_policy_clamp_proactive_parity(size_t raw_parity,
                                               size_t rank_slack,
                                               double cong_level) {
  if (raw_parity == 0U || !isfinite(cong_level) || !(cong_level > 0.05))
    return raw_parity;
  if (cong_level >= 0.45)
    return 0U;
  size_t margin = raw_parity > rank_slack ? rank_slack : 0U;
  size_t scalable = raw_parity - margin;
  double scale = 1.0 - ((cong_level - 0.05) / 0.40);
  size_t adj = (size_t)((double)scalable * scale);
  return adj > 0U ? adj + margin : 0U;
}

static fp_t finish(const transport_policy_path_t *path, size_t count) {
  if (count == 0)
    return 0;
  if (path->measurement.b <= 0 || path->measurement.p >= FP_ONE ||
      count > path->capacity)
    return FP_MAX;
  return FP_ADD(
      path->measurement.l,
      FP_DIV(FP_ADD(FP_FROM_INT(path->measurement.q), FP_FROM_INT(count)),
             path->measurement.b));
}

/* finish-time sequences are monotone. precompute only their feasible lengths;
 * no parity payload, heap allocation or per-symbol workspace is needed. */
static size_t feasible_count(const transport_policy_path_t *path, size_t limit,
                             fp_t horizon) {
  if (limit > path->capacity)
    limit = path->capacity;
  size_t low = 0, high = limit;
  while (low < high) {
    size_t middle = low + (high - low + 1U) / 2U;
    fp_t time = finish(path, middle);
    if (time != FP_MAX && time <= horizon)
      low = middle;
    else
      high = middle - 1U;
  }
  return low;
}

static bool evaluate(const qlinq_effective_repair_policy_t *policy,
                     const transport_policy_path_t *paths, size_t path_count,
                     size_t object_sources, size_t max_total_symbols,
                     fp_t horizon, size_t feasible_total, fp_t rate_sum,
                     fp_t minimum_latency, fp_t incumbent,
                     transport_policy_schedule_t *plan) {
  plan->requested_parity = 0;
  size_t sources = 0, placed = 0;
  for (size_t i = 0; i < path_count; i++) {
    fp_t source_finish = finish(&paths[i], plan->source[i]);
    if (plan->source[i] > paths[i].capacity || source_finish == FP_MAX ||
        source_finish > horizon)
      return false;
    size_t requested = transport_policy_estimate_parity(
        plan->source[i], paths[i].measurement.p, policy->proactive_confidence);
    if (requested == SIZE_MAX || requested > SIZE_MAX - plan->requested_parity)
      return false;
    plan->requested_parity += requested;
    sources += plan->source[i];
    placed += plan->parity[i];
  }
  if (!transport_repair_policy_plan(policy, object_sources,
                                    plan->requested_parity, max_total_symbols,
                                    &plan->protection))
    return false;
  size_t target = plan->protection.initial_parity;
  size_t room = feasible_total - sources;
  size_t attainable = target < room ? target : room;
  /* ignoring queue and all latency above the smallest path latency is a
   * lower bound even with fixed-point truncation. strictly worse candidates
   * cannot win, including the existing equal-time/higher-parity tie rule. */
  fp_t lower = FP_ADD(minimum_latency,
                      FP_DIV(FP_FROM_INT(sources + attainable), rate_sum));
  if (incumbent != FP_MAX && lower > incumbent)
    return false;
  /* source addition consumes the first old parity position on its path. the
   * caller removes that position; all remaining selections are still the
   * cheapest prefix of the new merged finish-time sequences. adjust only the
   * changed target, removing later path indices first on equal finish times. */
  while (placed > attainable) {
    size_t worst = SIZE_MAX;
    fp_t latest = -1;
    for (size_t i = 0; i < path_count; i++) {
      if (!plan->parity[i])
        continue;
      fp_t time = finish(&paths[i], plan->source[i] + plan->parity[i]);
      if (time >= latest) {
        latest = time;
        worst = i;
      }
    }
    if (worst == SIZE_MAX)
      return false;
    plan->parity[worst]--;
    placed--;
  }
  for (; placed < attainable; placed++) {
    size_t best = SIZE_MAX;
    fp_t earliest = FP_MAX;
    for (size_t i = 0; i < path_count; i++) {
      fp_t time = finish(&paths[i], plan->source[i] + plan->parity[i] + 1U);
      if (time <= horizon && time < earliest) {
        best = i;
        earliest = time;
      }
    }
    if (best == SIZE_MAX)
      break;
    plan->parity[best]++;
  }
  plan->protection.initial_parity = placed;
  if (placed < target) {
    bool queue_limited = true;
    for (size_t i = 0; i < path_count; i++)
      if (plan->source[i] + plan->parity[i] < paths[i].capacity &&
          paths[i].measurement.b > 0 && paths[i].measurement.p < FP_ONE)
        queue_limited = false;
    plan->protection.reasons |= queue_limited ? TRANSPORT_PROTECTION_QUEUE_LIMIT
                                              : TRANSPORT_PROTECTION_TIME_LIMIT;
    if (placed < policy->min_initial_parity_symbols)
      plan->protection.reasons |= TRANSPORT_PROTECTION_MINIMUM_UNMET;
  }
  plan->completion_seconds = 0;
  for (size_t i = 0; i < path_count; i++) {
    fp_t time = finish(&paths[i], plan->source[i] + plan->parity[i]);
    if (time > plan->completion_seconds)
      plan->completion_seconds = time;
  }
  return true;
}

bool transport_policy_schedule(const qlinq_effective_repair_policy_t *policy,
                               const transport_policy_path_t *paths,
                               size_t path_count, size_t source_symbols,
                               size_t max_total_symbols, fp_t horizon_seconds,
                               transport_policy_schedule_t *schedule) {
  if (!policy || !policy->enabled || !paths || !schedule || path_count == 0 ||
      path_count > TRANSPORT_POLICY_PATHS || source_symbols == 0 ||
      source_symbols > max_total_symbols ||
      max_total_symbols > QLINQ_REPAIR_MAX_SYMBOLS || horizon_seconds < 0)
    return false;
  for (size_t i = 0; i < path_count; i++)
    if (paths[i].measurement.q > FP_SAFE_WHOLE || paths[i].measurement.l < 0 ||
        paths[i].measurement.b < 0 ||
        paths[i].measurement.b > FP_FROM_INT(FP_SAFE_WHOLE) ||
        paths[i].measurement.l > FP_FROM_INT(FP_SAFE_WHOLE))
      return false;
  size_t feasible_total = 0;
  fp_t rate_sum = 0, minimum_latency = FP_MAX;
  for (size_t i = 0; i < path_count; i++) {
    size_t count =
        feasible_count(&paths[i], max_total_symbols, horizon_seconds);
    feasible_total += count;
    if (count) {
      rate_sum = FP_ADD(rate_sum, paths[i].measurement.b);
      if (paths[i].measurement.l < minimum_latency)
        minimum_latency = paths[i].measurement.l;
    }
  }
  if (feasible_total < source_symbols || rate_sum <= 0)
    return false;
  transport_policy_schedule_t current = {0};
  for (size_t symbol = 0; symbol < source_symbols; symbol++) {
    bool found = false;
    transport_policy_schedule_t best = {0};
    for (size_t i = 0; i < path_count; i++) {
      if (paths[i].measurement.b <= 0 || paths[i].measurement.p >= FP_ONE ||
          current.source[i] >= paths[i].capacity)
        continue;
      transport_policy_schedule_t candidate = current;
      candidate.source[i]++;
      if (candidate.parity[i])
        candidate.parity[i]--;
      if (!evaluate(policy, paths, path_count, source_symbols,
                    max_total_symbols, horizon_seconds, feasible_total,
                    rate_sum, minimum_latency,
                    found ? best.completion_seconds : FP_MAX, &candidate))
        continue;
      if (!found || candidate.completion_seconds < best.completion_seconds ||
          (candidate.completion_seconds == best.completion_seconds &&
           candidate.protection.initial_parity >
               best.protection.initial_parity)) {
        best = candidate;
        found = true;
      }
    }
    if (!found)
      return false;
    current = best;
  }
  *schedule = current;
  return true;
}

static uint64_t
estimate_block_arrival_us(const path_state_t *states, const size_t *capacities,
                          size_t num_paths, size_t data_symbols,
                          path_t out_paths[TRANSPORT_POLICY_PATHS]) {
  path_t defaults = transport_path_default_sample();
  fp_t active_rate_sum = 0;
  fp_t min_start_fp = FP_MAX;
  bool any_cap = false;
  if (capacities) {
    for (size_t i = 0; i < num_paths; i++) {
      if (capacities[i] > 0) {
        any_cap = true;
        break;
      }
    }
  }
  for (size_t i = 0; i < num_paths; i++) {
    path_t cur = {0};
    cur.b = states[i].b_ewma > 0 ? states[i].b_ewma : defaults.b;
    cur.l = states[i].initialized ? states[i].l_ewma : defaults.l;
    cur.p = states[i].initialized ? states[i].p_ewma : defaults.p;
    cur.q = states[i].q_ewma;
    if (out_paths)
      out_paths[i] = cur;
    bool active_slot =
        any_cap ? (capacities[i] > 0)
                : (states[i].initialized || num_paths == 1U || i == 0U);
    if (active_slot && cur.b > 0 && cur.p < FP_ONE) {
      fp_t start_fp = cur.l > 0 ? cur.l : 0;
      if (cur.q > 0)
        start_fp = FP_ADD(start_fp, FP_DIV(FP_FROM_INT(cur.q), cur.b));
      if (start_fp < min_start_fp)
        min_start_fp = start_fp;
      active_rate_sum = FP_ADD(active_rate_sum, cur.b);
    }
  }
  if (min_start_fp != FP_MAX && active_rate_sum > 0) {
    fp_t block_arr_fp = FP_ADD(
        min_start_fp, FP_DIV(FP_FROM_INT(data_symbols), active_rate_sum));
    if (block_arr_fp > 0)
      return qlinq_mul_div_u64((uint64_t)block_arr_fp, UINT64_C(1000000),
                               (uint64_t)FP_ONE);
  }
  return 0;
}

static bool
evaluate_gate2_reactive_viable(const transport_track_profile_t *profile,
                               uint64_t min_owd_us, size_t data_symbols,
                               size_t max_total_symbols,
                               const transport_regime_context_t *regime) {
  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  if (!use_fec || !regime || !regime->has_deadline ||
      regime->remaining_budget_us == 0)
    return false;
  bool has_repair_budget =
      data_symbols < max_total_symbols &&
      (!profile->policy.enabled ||
       (profile->policy.present & QLINQ_REPAIR_MAX_EXTRA) == 0 ||
       (data_symbols * (size_t)profile->policy.max_extra_percent) / 100U >= 1U);
  uint64_t rt_needed_us = min_owd_us;
  if (regime->loss_detect_delay_us <= UINT64_MAX - rt_needed_us)
    rt_needed_us += regime->loss_detect_delay_us;
  else
    rt_needed_us = UINT64_MAX;
  if (regime->rtt_smooth_us <= UINT64_MAX - rt_needed_us)
    rt_needed_us += regime->rtt_smooth_us;
  else
    rt_needed_us = UINT64_MAX;
  if (regime->decode_margin_us <= UINT64_MAX - rt_needed_us)
    rt_needed_us += regime->decode_margin_us;
  else
    rt_needed_us = UINT64_MAX;
  return profile->reactive_repair && regime->unicast_feedback_active &&
         has_repair_budget && regime->remaining_budget_us > rt_needed_us;
}

static bool
policy_has_explicit_initial_floor(const transport_track_profile_t *profile) {
  return profile->policy.enabled &&
         (profile->policy.present & QLINQ_REPAIR_MIN_INITIAL) != 0 &&
         profile->policy.min_initial_parity_symbols > 0;
}

bool transport_policy_proactive_suppressed(
    const transport_track_profile_t *profile, const path_state_t *states,
    const size_t *capacities, size_t num_paths, size_t data_symbols,
    size_t max_total_symbols, const transport_regime_context_t *regime) {
  if (!profile || !states || num_paths == 0 ||
      num_paths > TRANSPORT_POLICY_PATHS || data_symbols == 0 ||
      data_symbols > max_total_symbols ||
      max_total_symbols > QLINQ_REPAIR_MAX_SYMBOLS)
    return false;
  if (policy_has_explicit_initial_floor(profile))
    return false;
  uint64_t min_owd_us = estimate_block_arrival_us(states, capacities, num_paths,
                                                  data_symbols, NULL);
  return evaluate_gate2_reactive_viable(profile, min_owd_us, data_symbols,
                                        max_total_symbols, regime);
}

bool transport_policy_build_schedule_ex(
    const transport_track_profile_t *profile, const path_state_t *states,
    const size_t *capacities, size_t num_paths, size_t data_symbols,
    size_t max_total_symbols, uint8_t priority, fp_t horizon,
    const transport_regime_context_t *regime, size_t *round_robin,
    transport_schedule_t *schedule) {
  if (!profile || !states || !round_robin || !schedule || num_paths == 0 ||
      num_paths > TRANSPORT_POLICY_PATHS || data_symbols == 0 ||
      data_symbols > max_total_symbols ||
      max_total_symbols > QLINQ_REPAIR_MAX_SYMBOLS || horizon < 0)
    return false;
  memset(schedule, 0, sizeof(*schedule));

  uint64_t min_owd_us = estimate_block_arrival_us(
      states, capacities, num_paths, data_symbols, schedule->paths);

  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  bool effective_proactive = profile->proactive_fec;
  bool suppress_proactive = false;
  bool force_tight_proactive = false;

  /* gate 2: stage-specific proactive vs reactive repair regime switch */
  if (use_fec && regime && regime->has_deadline &&
      regime->remaining_budget_us > 0) {
    bool reactive_viable = evaluate_gate2_reactive_viable(
        profile, min_owd_us, data_symbols, max_total_symbols, regime);
    if (reactive_viable) {
      if (!policy_has_explicit_initial_floor(profile)) {
        suppress_proactive = true;
        effective_proactive = false;
      }
    } else if (!effective_proactive) {
      bool explicit_zero_conf =
          profile->policy.enabled &&
          (profile->policy.present & QLINQ_REPAIR_CONFIDENCE) != 0 &&
          profile->policy.proactive_confidence == 0;
      if (!explicit_zero_conf) {
        force_tight_proactive = true;
        effective_proactive = true;
      }
    }
  }

  if (use_fec && !profile->policy.enabled && !force_tight_proactive &&
      data_symbols == 1) {
    size_t start = *round_robin % num_paths;
    size_t chosen = SIZE_MAX;
    fp_t best = FP_MAX;
    for (size_t offset = 0; offset < num_paths; offset++) {
      size_t idx = (start + offset) % num_paths;
      size_t cap = capacities ? capacities[idx] : max_total_symbols;
      transport_policy_path_t single = {.measurement = schedule->paths[idx],
                                        .capacity = cap};
      fp_t done = finish(&single, 1);
      if (cap >= 1U && done != FP_MAX && done <= horizon &&
          (chosen == SIZE_MAX || done < best)) {
        chosen = idx;
        best = done;
      }
    }
    if (chosen == SIZE_MAX)
      return false;
    schedule->paths[chosen].m = 1;
    schedule->paths[chosen].x = 1;
    (*round_robin)++;
    return true;
  }

  transport_policy_path_t candidates[TRANSPORT_POLICY_PATHS] = {0};
  for (size_t i = 0; i < num_paths; i++) {
    fp_t b = schedule->paths[i].b;
    if (!effective_proactive) {
      fp_t success = FP_ONE - schedule->paths[i].p;
      b = success > 0 ? FP_MUL(b, success) : 0;
    }
    candidates[i] = (transport_policy_path_t){
        .measurement = {.b = b,
                        .l = schedule->paths[i].l,
                        .p = schedule->paths[i].p,
                        .q = schedule->paths[i].q},
        .capacity = capacities ? capacities[i] : max_total_symbols};
  }

  uint8_t default_conf = priority == 0 ? 85U : (priority == 2 ? 99U : 95U);
  qlinq_effective_repair_policy_t policy;
  if (profile->policy.enabled) {
    policy = profile->policy;
    if (!effective_proactive || suppress_proactive) {
      policy.proactive_confidence = 0U;
      policy.min_initial_parity_symbols = 0U;
      policy.max_extra_percent = 0U;
      policy.max_initial_extra_percent = 0U;
    } else {
      if (force_tight_proactive && policy.proactive_confidence == 0U)
        policy.proactive_confidence = default_conf;
      if ((profile->fec_enabled || force_tight_proactive) && data_symbols > 1 &&
          data_symbols < max_total_symbols &&
          (profile->policy.present & QLINQ_REPAIR_MIN_INITIAL) == 0 &&
          data_symbols * policy.max_initial_extra_percent >= 100U) {
        policy.min_initial_parity_symbols = 1U;
      }
    }
  } else {
    uint8_t confidence = !effective_proactive ? 0U : default_conf;
    policy = (qlinq_effective_repair_policy_t){
        .enabled = true,
        .proactive_confidence = confidence,
        .max_extra_percent =
            effective_proactive ? QLINQ_REPAIR_MAX_PERCENT : 0U,
        .min_initial_parity_symbols =
            (uint16_t)(effective_proactive && data_symbols > 1 ? 1U : 0U),
        .max_initial_extra_percent =
            effective_proactive ? QLINQ_REPAIR_MAX_PERCENT : 0U};
  }

  transport_policy_schedule_t planned;
  if (!transport_policy_schedule(&policy, candidates, num_paths, data_symbols,
                                 max_total_symbols, horizon, &planned))
    return false;

  schedule->parity_symbols = planned.protection.initial_parity;
  schedule->reasons = planned.protection.reasons;
  for (size_t i = 0; i < num_paths; i++) {
    schedule->paths[i].m = use_fec ? planned.source[i] : 0U;
    schedule->paths[i].x = planned.source[i] + planned.parity[i];
  }
  return true;
}

bool transport_policy_build_schedule(const transport_track_profile_t *profile,
                                     const path_state_t *states,
                                     const size_t *capacities, size_t num_paths,
                                     size_t data_symbols,
                                     size_t max_total_symbols, uint8_t priority,
                                     fp_t horizon, size_t *round_robin,
                                     transport_schedule_t *schedule) {
  return transport_policy_build_schedule_ex(
      profile, states, capacities, num_paths, data_symbols, max_total_symbols,
      priority, horizon, NULL, round_robin, schedule);
}
