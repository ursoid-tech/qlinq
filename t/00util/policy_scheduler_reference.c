/* frozen pre-optimization greedy oracle. deliberately retains full parity
 * reconstruction per source candidate for differential testing. */
#include "transport_policy_scheduler.h"
#include <string.h>

size_t transport_policy_estimate_parity(size_t sources, fp_t loss,
                                        unsigned confidence) {
  if (sources > QLINQ_REPAIR_MAX_SYMBOLS ||
      (confidence != 0 && (confidence < 50 || confidence > 99)))
    return SIZE_MAX;
  if (confidence == 0 || sources == 0 || loss <= 0)
    return 0;
  /* match transport_policy_scheduler.c exact discrete negative-binomial
   * estimator so greedy equivalence checks isolate scheduler mechanics */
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

static bool evaluate(const qlinq_effective_repair_policy_t *policy,
                     const transport_policy_path_t *paths, size_t path_count,
                     size_t object_sources, size_t max_total_symbols,
                     fp_t horizon, transport_policy_schedule_t *plan) {
  plan->requested_parity = 0;
  memset(plan->parity, 0, sizeof(plan->parity));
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
  }
  if (!transport_repair_policy_plan(policy, object_sources,
                                    plan->requested_parity, max_total_symbols,
                                    &plan->protection))
    return false;
  size_t target = plan->protection.initial_parity, placed = 0;
  for (; placed < target; placed++) {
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
      if (!evaluate(policy, paths, path_count, source_symbols,
                    max_total_symbols, horizon_seconds, &candidate))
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
