#ifndef QLINQ_TRANSPORT_GROUP_CC_H
#define QLINQ_TRANSPORT_GROUP_CC_H

#include "quicly/flexicast_cc.h"
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint32_t active_senders;
  uint64_t aggregate_rate_limit_bytes_per_second;
  uint64_t median_sender_rate_bytes_per_second;
} transport_group_cc_hints_t;

typedef struct {
  int64_t growth_blocked_until;
  int member_present;
  uint64_t last_rtt_sample_epoch;
  uint64_t last_delivery_sample_epoch;
  uint32_t previous_rtt;
  uint32_t minimum_rtt;
  uint32_t baseline_delivery_ratio_ppm;
  uint32_t recent_delivery_ratio_ppm;
} transport_group_cc_trace_state_t;

extern quicly_flexicast_cc_type_t transport_group_cc_mcbbr;

quicly_flexicast_cc_t *
transport_group_cc_mcbbr_new(const quicly_flexicast_cc_config_t *config,
                             int64_t now);
void transport_group_cc_mcbbr_free(quicly_flexicast_cc_t *cc);
bool transport_group_cc_mcbbr_is(const quicly_flexicast_cc_t *cc);
uint64_t transport_group_cc_mcbbr_burst_bytes(const quicly_flexicast_cc_t *cc);
/* notify controller when physical submission creates or clears delivery debt */
void transport_group_cc_mcbbr_on_submitted(quicly_flexicast_cc_t *cc,
                                           int64_t now);
void transport_group_cc_mcbbr_on_packet_submitted(quicly_flexicast_cc_t *cc,
                                                  uint64_t packet_number,
                                                  uint64_t pacing_rate,
                                                  uint32_t physical_fanout,
                                                  int64_t now);
void transport_group_cc_mcbbr_on_delivery_clear(quicly_flexicast_cc_t *cc);
typedef struct {
  uint64_t bw_hi;
  uint64_t limiting_member_id;
  uint64_t delivery_version;
} transport_group_cc_cohort_info_t;

typedef struct {
  bool active;
  bool feedback_seen;
  uint64_t recent_delivery;
  int64_t delivery_at;
  int64_t delivery_since;
  uint64_t delivery_low, delivery_high;
  uint32_t freshness_ms;
} transport_group_cc_member_info_t;

void transport_group_cc_mcbbr_set_hints(quicly_flexicast_cc_t *cc,
                                        const transport_group_cc_hints_t *hints,
                                        int64_t now);
void transport_group_cc_mcbbr_update_config(
    quicly_flexicast_cc_t *cc, const quicly_flexicast_cc_config_t *config,
    int64_t now);
bool transport_group_cc_mcbbr_get_cohort_info(
    const quicly_flexicast_cc_t *cc, transport_group_cc_cohort_info_t *info);
bool transport_group_cc_mcbbr_get_member_info(
    const quicly_flexicast_cc_t *cc, uint64_t member_id,
    transport_group_cc_member_info_t *info);
/* start the next observation range at each peer's current rate */
void transport_group_cc_mcbbr_reset_delivery_ranges(quicly_flexicast_cc_t *cc);
bool transport_group_cc_mcbbr_get_trace_state(
    const quicly_flexicast_cc_t *cc, uint64_t member_id,
    transport_group_cc_trace_state_t *state);

#ifdef __cplusplus
}
#endif

#endif
