#include "group_policy.h"

#include <stdio.h>
#include <string.h>

void qlinq_group_policy_init(qlinq_group_policy_t *policy) {
  if (policy)
    memset(policy, 0, sizeof(*policy));
}

static bool invalid(char *error, size_t capacity, const char *reason) {
  if (error && capacity)
    snprintf(error, capacity, "%s", reason);
  return false;
}

static uint32_t sat_mul3_u32(uint32_t value) {
  return value > UINT32_MAX / 3U ? UINT32_MAX : value * 3U;
}

bool qlinq_group_policy_validate(const qlinq_group_policy_t *p, char *error,
                                 size_t cap) {
  if (!p)
    return true;
  if (p->present & ~QLINQ_GROUP_ALL_FIELDS)
    return invalid(error, cap, "unknown group policy presence bits");
  if ((p->present & QLINQ_GROUP_MODE) &&
      p->mode > QLINQ_GROUP_MODE_UNICAST_ONLY)
    return invalid(error, cap, "invalid group delivery mode");
  if ((p->present & QLINQ_GROUP_STARTUP_RATE) &&
      p->startup_rate_bytes_per_second == 0)
    return invalid(error, cap, "startup_rate_bytes_per_second must be nonzero");
  if ((p->present & QLINQ_GROUP_MIN_RATE) &&
      p->minimum_rate_bytes_per_second == 0)
    return invalid(error, cap, "minimum_rate_bytes_per_second must be nonzero");
  if ((p->present & QLINQ_GROUP_MAX_RATE) &&
      p->maximum_rate_bytes_per_second == 0)
    return invalid(error, cap, "maximum_rate_bytes_per_second must be nonzero");
  if ((p->present & QLINQ_GROUP_FEEDBACK_TIMEOUT) &&
      p->feedback_timeout_ms == 0)
    return invalid(error, cap, "feedback_timeout_ms must be nonzero");
  if ((p->present & QLINQ_GROUP_SLOW_MEMBER_RATIO) &&
      p->slow_member_ratio_percent >= 100U)
    return invalid(error, cap, "slow_member_ratio_percent must be 0..99");
  if ((p->present & QLINQ_GROUP_SLOW_MEMBER_SUSTAIN) &&
      p->slow_member_sustain_ms == 0)
    return invalid(error, cap, "slow_member_sustain_ms must be nonzero");

  if ((p->present & QLINQ_GROUP_MIN_RATE) &&
      (p->present & QLINQ_GROUP_MAX_RATE) &&
      p->minimum_rate_bytes_per_second > p->maximum_rate_bytes_per_second)
    return invalid(error, cap, "minimum rate exceeds maximum rate");
  if ((p->present & QLINQ_GROUP_STARTUP_RATE) &&
      (p->present & QLINQ_GROUP_MIN_RATE) &&
      p->startup_rate_bytes_per_second < p->minimum_rate_bytes_per_second)
    return invalid(error, cap, "startup rate below minimum rate");
  if ((p->present & QLINQ_GROUP_STARTUP_RATE) &&
      (p->present & QLINQ_GROUP_MAX_RATE) &&
      p->startup_rate_bytes_per_second > p->maximum_rate_bytes_per_second)
    return invalid(error, cap, "startup rate exceeds maximum rate");
  if ((p->present & QLINQ_GROUP_SLOW_MEMBER_MIN_RATE) &&
      (p->present & QLINQ_GROUP_MAX_RATE) &&
      p->slow_member_min_rate_bytes_per_second >
          p->maximum_rate_bytes_per_second)
    return invalid(error, cap, "slow member min rate exceeds maximum rate");
  return true;
}

static bool resolve_group_policy(bool allow_legacy,
                                 const qlinq_group_policy_t *endpoint,
                                 const qlinq_group_policy_t *stream,
                                 qlinq_effective_group_policy_t *effective,
                                 char *error, size_t capacity) {
  if (!effective)
    return invalid(error, capacity, "missing effective group policy output");
  if (!qlinq_group_policy_validate(endpoint, error, capacity) ||
      !qlinq_group_policy_validate(stream, error, capacity))
    return false;

  if (stream && (stream->present & QLINQ_GROUP_ENDPOINT_ONLY_FIELDS))
    return invalid(error, capacity,
                   "endpoint-only group policy field on stream");

  qlinq_group_policy_t merged = {
      .mode = QLINQ_GROUP_MODE_ALLOW,
      .startup_rate_bytes_per_second = QLINQ_GROUP_DEFAULT_STARTUP_RATE_BPS,
      .minimum_rate_bytes_per_second = QLINQ_GROUP_DEFAULT_MIN_RATE_BPS,
      .maximum_rate_bytes_per_second = QLINQ_GROUP_DEFAULT_MAX_RATE_BPS,
      .aggregate_rate_bytes_per_second = 0,
      .feedback_timeout_ms = QLINQ_GROUP_DEFAULT_FEEDBACK_TIMEOUT_MS,
      .missed_feedback_windows = QLINQ_GROUP_DEFAULT_MISSED_FEEDBACK_WINDOWS,
      .ready_timeout_ms = 0,
      .rekey_holdoff_ms = QLINQ_GROUP_DEFAULT_REKEY_HOLDOFF_MS,
      .max_transitions_per_sec = QLINQ_GROUP_DEFAULT_MAX_TRANSITIONS_PER_SEC,
      .receiver_join_wait_ms = QLINQ_GROUP_DEFAULT_RECEIVER_JOIN_WAIT_MS,
      .slow_member_min_rate_bytes_per_second = 0,
      .slow_member_ratio_percent = 0,
      .slow_member_sustain_ms = 0};

  bool legacy_startup = allow_legacy && endpoint &&
                        !(endpoint->present & QLINQ_GROUP_STARTUP_RATE) &&
                        endpoint->startup_rate_bytes_per_second != 0;
  if (legacy_startup)
    merged.startup_rate_bytes_per_second =
        endpoint->startup_rate_bytes_per_second;

  const qlinq_group_policy_t *layers[] = {endpoint, stream};
  for (size_t i = 0; i < 2; i++) {
    const qlinq_group_policy_t *p = layers[i];
    if (!p)
      continue;
#define OVERLAY(bit, field)                                                    \
  if (p->present & (bit))                                                      \
  merged.field = p->field
    OVERLAY(QLINQ_GROUP_MODE, mode);
    OVERLAY(QLINQ_GROUP_STARTUP_RATE, startup_rate_bytes_per_second);
    OVERLAY(QLINQ_GROUP_MIN_RATE, minimum_rate_bytes_per_second);
    OVERLAY(QLINQ_GROUP_MAX_RATE, maximum_rate_bytes_per_second);
    OVERLAY(QLINQ_GROUP_AGGREGATE_RATE, aggregate_rate_bytes_per_second);
    OVERLAY(QLINQ_GROUP_FEEDBACK_TIMEOUT, feedback_timeout_ms);
    OVERLAY(QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS, missed_feedback_windows);
    OVERLAY(QLINQ_GROUP_READY_TIMEOUT, ready_timeout_ms);
    OVERLAY(QLINQ_GROUP_REKEY_HOLDOFF, rekey_holdoff_ms);
    OVERLAY(QLINQ_GROUP_MAX_TRANSITIONS_PER_SEC, max_transitions_per_sec);
    OVERLAY(QLINQ_GROUP_RECEIVER_JOIN_WAIT, receiver_join_wait_ms);
    OVERLAY(QLINQ_GROUP_SLOW_MEMBER_MIN_RATE,
            slow_member_min_rate_bytes_per_second);
    OVERLAY(QLINQ_GROUP_SLOW_MEMBER_RATIO, slow_member_ratio_percent);
    OVERLAY(QLINQ_GROUP_SLOW_MEMBER_SUSTAIN, slow_member_sustain_ms);
#undef OVERLAY
    merged.present |= p->present;
  }

  /* clamp default startup rate when only min or max was explicitly narrowed */
  if (!(merged.present & QLINQ_GROUP_STARTUP_RATE)) {
    if ((!legacy_startup || !(merged.present & QLINQ_GROUP_MIN_RATE)) &&
        merged.startup_rate_bytes_per_second <
            merged.minimum_rate_bytes_per_second)
      merged.startup_rate_bytes_per_second =
          merged.minimum_rate_bytes_per_second;
    if ((!legacy_startup || !(merged.present & QLINQ_GROUP_MAX_RATE)) &&
        merged.startup_rate_bytes_per_second >
            merged.maximum_rate_bytes_per_second)
      merged.startup_rate_bytes_per_second =
          merged.maximum_rate_bytes_per_second;
  }
  if (merged.minimum_rate_bytes_per_second >
      merged.maximum_rate_bytes_per_second)
    return invalid(error, capacity, "minimum rate exceeds maximum rate");
  if (merged.startup_rate_bytes_per_second <
      merged.minimum_rate_bytes_per_second)
    return invalid(error, capacity, "startup rate below minimum rate");
  if (merged.startup_rate_bytes_per_second >
      merged.maximum_rate_bytes_per_second)
    return invalid(error, capacity, "startup rate exceeds maximum rate");
  if (merged.slow_member_min_rate_bytes_per_second >
      merged.maximum_rate_bytes_per_second)
    return invalid(error, capacity,
                   "slow member min rate exceeds maximum rate");

  if (!(merged.present & QLINQ_GROUP_READY_TIMEOUT))
    merged.ready_timeout_ms = sat_mul3_u32(merged.feedback_timeout_ms);
  if (!(merged.present & QLINQ_GROUP_SLOW_MEMBER_SUSTAIN))
    merged.slow_member_sustain_ms = sat_mul3_u32(merged.feedback_timeout_ms);

  qlinq_effective_group_policy_t result = {
      .enabled = merged.mode == QLINQ_GROUP_MODE_ALLOW,
      .present = merged.present,
      .mode = merged.mode,
      .startup_rate_bytes_per_second = merged.startup_rate_bytes_per_second,
      .minimum_rate_bytes_per_second = merged.minimum_rate_bytes_per_second,
      .maximum_rate_bytes_per_second = merged.maximum_rate_bytes_per_second,
      .aggregate_rate_bytes_per_second = merged.aggregate_rate_bytes_per_second,
      .feedback_timeout_ms = merged.feedback_timeout_ms,
      .missed_feedback_windows = merged.missed_feedback_windows,
      .ready_timeout_ms = merged.ready_timeout_ms,
      .rekey_holdoff_ms = merged.rekey_holdoff_ms,
      .max_transitions_per_sec = merged.max_transitions_per_sec,
      .receiver_join_wait_ms = merged.receiver_join_wait_ms,
      .slow_member_min_rate_bytes_per_second =
          merged.slow_member_min_rate_bytes_per_second,
      .slow_member_ratio_percent = merged.slow_member_ratio_percent,
      .slow_member_sustain_ms = merged.slow_member_sustain_ms};
  *effective = result;
  if (error && capacity)
    error[0] = '\0';
  return true;
}

bool qlinq_group_policy_resolve(const qlinq_group_policy_t *endpoint,
                                const qlinq_group_policy_t *stream,
                                qlinq_effective_group_policy_t *effective,
                                char *error, size_t capacity) {
  return resolve_group_policy(false, endpoint, stream, effective, error,
                              capacity);
}

/* internal merged policies retain raw legacy startup without its explicit bit
 */
bool transport_resolve_group_policy(const qlinq_group_policy_t *endpoint,
                                    const qlinq_group_policy_t *stream,
                                    qlinq_effective_group_policy_t *effective,
                                    char *error, size_t capacity) {
  return resolve_group_policy(true, endpoint, stream, effective, error,
                              capacity);
}
