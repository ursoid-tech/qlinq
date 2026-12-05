#ifndef QLINQ_TRANSPORT_POLICY_SCHEDULER_H
#define QLINQ_TRANSPORT_POLICY_SCHEDULER_H

#include "transport_paths.h"
#include "transport_repair_policy.h"
#include "transport_tracks.h"

/* scale candidate schedule slots with quicly's active path limit */
#define TRANSPORT_POLICY_PATHS                                                 \
  ((size_t)QUICLY_MAX_PATHS > (size_t)TRANSPORT_MAX_PATHS                      \
       ? (size_t)QUICLY_MAX_PATHS                                              \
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

/* pathflow's integer fixed-point approximation. zero confidence bypasses the
 * quantile calculation. returns SIZE_MAX for invalid/out-of-range input. */
size_t transport_policy_estimate_parity(size_t sources, fp_t loss,
                                        unsigned confidence);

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
bool transport_policy_build_schedule(const transport_track_profile_t *profile,
                                     const path_state_t *states,
                                     const size_t *capacities, size_t num_paths,
                                     size_t data_symbols,
                                     size_t max_total_symbols, uint8_t priority,
                                     fp_t horizon, size_t *round_robin,
                                     transport_schedule_t *schedule);

/* convert a millisecond deadline budget into fixed-point seconds */
static inline fp_t transport_policy_horizon_seconds(uint64_t remaining_ms) {
  if (remaining_ms == 0 || remaining_ms >= (uint64_t)FP_SAFE_WHOLE * 1000ULL)
    return FP_MAX;
  fp_t horizon = (fp_t)(((fp_wide_t)remaining_ms * FP_ONE) / 1000);
  return horizon > 0 ? horizon : 1;
}

static inline fp_t transport_policy_remaining_horizon(int64_t expires_at_ms,
                                                      int64_t now_ms) {
  if (expires_at_ms <= 0)
    return FP_MAX;
  if (now_ms >= expires_at_ms)
    return -1;
  return transport_policy_horizon_seconds((uint64_t)(expires_at_ms - now_ms));
}

#endif
