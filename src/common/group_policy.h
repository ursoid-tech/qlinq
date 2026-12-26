#ifndef QLINQ_GROUP_POLICY_H
#define QLINQ_GROUP_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QLINQ_GROUP_MODE (1U << 0)
#define QLINQ_GROUP_STARTUP_RATE (1U << 1)
#define QLINQ_GROUP_MIN_RATE (1U << 2)
#define QLINQ_GROUP_MAX_RATE (1U << 3)
#define QLINQ_GROUP_AGGREGATE_RATE (1U << 4)
#define QLINQ_GROUP_FEEDBACK_TIMEOUT (1U << 5)
#define QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS (1U << 6)
#define QLINQ_GROUP_READY_TIMEOUT (1U << 7)
#define QLINQ_GROUP_REKEY_HOLDOFF (1U << 8)
#define QLINQ_GROUP_MAX_TRANSITIONS_PER_SEC (1U << 9)
#define QLINQ_GROUP_RECEIVER_JOIN_WAIT (1U << 10)
#define QLINQ_GROUP_SLOW_MEMBER_MIN_RATE (1U << 11)
#define QLINQ_GROUP_SLOW_MEMBER_RATIO (1U << 12)
#define QLINQ_GROUP_SLOW_MEMBER_SUSTAIN (1U << 13)
#define QLINQ_GROUP_ALL_FIELDS ((1U << 14) - 1U)

#define QLINQ_GROUP_ENDPOINT_ONLY_FIELDS QLINQ_GROUP_AGGREGATE_RATE
#define QLINQ_GROUP_PUBLISH_STREAM_FIELDS                                      \
  (QLINQ_GROUP_ALL_FIELDS &                                                    \
   ~(QLINQ_GROUP_AGGREGATE_RATE | QLINQ_GROUP_RECEIVER_JOIN_WAIT))
#define QLINQ_GROUP_SUBSCRIBE_STREAM_FIELDS                                    \
  (QLINQ_GROUP_MODE | QLINQ_GROUP_RECEIVER_JOIN_WAIT)

typedef enum {
  QLINQ_GROUP_MODE_ALLOW = 0,
  QLINQ_GROUP_MODE_UNICAST_ONLY = 1
} qlinq_group_mode_t;

#define QLINQ_GROUP_DEFAULT_STARTUP_RATE_BPS (UINT64_C(64) * 1024U)
#define QLINQ_GROUP_DEFAULT_MIN_RATE_BPS (UINT64_C(2) * 1024U)
#define QLINQ_GROUP_DEFAULT_MAX_RATE_BPS (UINT64_C(1024) * 1024U * 1024U)
#define QLINQ_GROUP_DEFAULT_FEEDBACK_TIMEOUT_MS 1000U
#define QLINQ_GROUP_DEFAULT_MISSED_FEEDBACK_WINDOWS 3U
#define QLINQ_GROUP_DEFAULT_REKEY_HOLDOFF_MS 250U
#define QLINQ_GROUP_DEFAULT_MAX_TRANSITIONS_PER_SEC 16U
#define QLINQ_GROUP_DEFAULT_RECEIVER_JOIN_WAIT_MS 5000U

/* presence is independent of values. zero present inherits enclosing
 * configuration or defaults. explicit zero disables optional eviction,
 * timeout, churn, aggregate cap, or join-wait limits. */
typedef struct {
  uint32_t present;
  uint8_t mode; /* qlinq_group_mode_t */
  uint64_t startup_rate_bytes_per_second;
  uint64_t minimum_rate_bytes_per_second;
  uint64_t maximum_rate_bytes_per_second;
  uint64_t aggregate_rate_bytes_per_second;
  uint32_t feedback_timeout_ms;
  uint32_t missed_feedback_windows;
  uint32_t ready_timeout_ms;
  uint32_t rekey_holdoff_ms;
  uint16_t max_transitions_per_sec;
  uint32_t receiver_join_wait_ms;
  uint64_t slow_member_min_rate_bytes_per_second;
  uint8_t slow_member_ratio_percent;
  uint32_t slow_member_sustain_ms;
} qlinq_group_policy_t;

typedef struct {
  bool enabled;
  uint32_t present;
  uint8_t mode;
  uint64_t startup_rate_bytes_per_second;
  uint64_t minimum_rate_bytes_per_second;
  uint64_t maximum_rate_bytes_per_second;
  uint64_t aggregate_rate_bytes_per_second;
  uint32_t feedback_timeout_ms;
  uint32_t missed_feedback_windows;
  uint32_t ready_timeout_ms;
  uint32_t rekey_holdoff_ms;
  uint16_t max_transitions_per_sec;
  uint32_t receiver_join_wait_ms;
  uint64_t slow_member_min_rate_bytes_per_second;
  uint8_t slow_member_ratio_percent;
  uint32_t slow_member_sustain_ms;
} qlinq_effective_group_policy_t;

void qlinq_group_policy_init(qlinq_group_policy_t *policy);
bool qlinq_group_policy_validate(const qlinq_group_policy_t *policy,
                                 char *error, size_t capacity);
bool qlinq_group_policy_resolve(const qlinq_group_policy_t *endpoint,
                                const qlinq_group_policy_t *stream,
                                qlinq_effective_group_policy_t *effective,
                                char *error, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
