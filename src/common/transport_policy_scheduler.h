#ifndef QLINQ_TRANSPORT_POLICY_SCHEDULER_H
#define QLINQ_TRANSPORT_POLICY_SCHEDULER_H

#include "transport_paths.h"
#include "transport_repair_policy.h"
#include "transport_tracks.h"

/* scale candidate schedule slots with quicly's active path limit */
#define TRANSPORT_POLICY_PATHS                                                 \
  (TRANSPORT_MAX_SEND_PATHS > (size_t)TRANSPORT_MAX_PATHS                      \
       ? TRANSPORT_MAX_SEND_PATHS                                              \
       : (size_t)TRANSPORT_MAX_PATHS)

typedef struct {
  path_t paths[TRANSPORT_POLICY_PATHS];
  size_t parity_symbols;
  uint32_t reasons;
} transport_schedule_t;

typedef struct {
  path_t measurement;
  size_t capacity; /* additional symbols admissible on this path */
} transport_policy_path_t;

typedef struct {
  size_t source[TRANSPORT_POLICY_PATHS];
  size_t parity[TRANSPORT_POLICY_PATHS];
  size_t requested_parity;
  transport_protection_plan_t protection;
  fp_t completion_seconds;
} transport_policy_schedule_t;

/* exact discrete negative-binomial proactive parity for the requested
 * confidence (50..99%). zero confidence bypasses the calculation. returns
 * SIZE_MAX for invalid/out-of-range input. */
size_t transport_policy_estimate_parity(size_t sources, fp_t loss,
                                        unsigned confidence);

/* scale down proactive parity under ECN/queue-delay congestion while
 * preserving rank_slack on non-zero output; clamps to 0 at cong >= 0.45. */
size_t transport_policy_clamp_proactive_parity(size_t raw_parity,
                                               size_t rank_slack,
                                               double cong_level);

/* bounded greedy source placement. every candidate is evaluated with its actual
 * capped object-wide parity, queue capacity and completion horizon. a floor
 * that cannot be met is reported, without preventing useful source admission.
 * horizon_seconds == FP_MAX means no deadline. the caller subtracts current
 * encoding/decoding/feedback uncertainty from its local remaining lifetime.
 * outputs physical source and parity counts separately. */
bool transport_policy_schedule(const qlinq_effective_repair_policy_t *policy,
                               const transport_policy_path_t *paths,
                               size_t path_count, size_t source_symbols,
                               size_t max_total_symbols, fp_t horizon_seconds,
                               transport_policy_schedule_t *schedule);

/* build a unified multipath schedule from EWMA path states and track profile */
typedef struct {
  bool has_deadline;
  bool unicast_feedback_active;
  uint64_t remaining_budget_us;
  uint64_t rtt_smooth_us;
  uint64_t loss_detect_delay_us;
  uint64_t decode_margin_us;
} transport_regime_context_t;

bool transport_policy_proactive_suppressed(
    const transport_track_profile_t *profile, const path_state_t *states,
    const size_t *capacities, size_t num_paths, size_t data_symbols,
    size_t max_total_symbols, const transport_regime_context_t *regime);

bool transport_policy_build_schedule_ex(
    const transport_track_profile_t *profile, const path_state_t *states,
    const size_t *capacities, size_t num_paths, size_t data_symbols,
    size_t max_total_symbols, uint8_t priority, fp_t horizon,
    const transport_regime_context_t *regime, size_t *round_robin,
    transport_schedule_t *schedule);

bool transport_policy_build_schedule(const transport_track_profile_t *profile,
                                     const path_state_t *states,
                                     const size_t *capacities, size_t num_paths,
                                     size_t data_symbols,
                                     size_t max_total_symbols, uint8_t priority,
                                     fp_t horizon, size_t *round_robin,
                                     transport_schedule_t *schedule);

/* convert microsecond or millisecond deadline budget into fixed-point seconds
 */
static inline fp_t transport_policy_horizon_from_us(uint64_t remaining_us) {
  if (remaining_us == 0 ||
      remaining_us >= (uint64_t)FP_SAFE_WHOLE * UINT64_C(1000000))
    return FP_MAX;
  fp_t horizon = (fp_t)qlinq_mul_div_u64(remaining_us, (uint64_t)FP_ONE,
                                         UINT64_C(1000000));
  return horizon > 0 ? horizon : 1;
}

static inline fp_t
transport_policy_remaining_horizon_ns(uint64_t expires_at_ns, uint64_t now_ns,
                                      uint64_t deduct_margin_us) {
  if (expires_at_ns == 0)
    return FP_MAX;
  if (now_ns >= expires_at_ns)
    return -1;
  uint64_t rem_us = (expires_at_ns - now_ns) / UINT64_C(1000);
  if (rem_us <= deduct_margin_us)
    return 0;
  return transport_policy_horizon_from_us(rem_us - deduct_margin_us);
}

#endif
