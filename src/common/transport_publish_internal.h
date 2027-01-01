#ifndef TRANSPORT_PUBLISH_INTERNAL_H
#define TRANSPORT_PUBLISH_INTERNAL_H

#include "transport_publish.h"
#include "transport_scheduler.h"

#include "fec.h"
#include "portable_sockets.h"
#include "transport_fec_state.h"
#include "transport_policy_scheduler.h"
#include "transport_recovery.h"
#include "transport_stream.h"
#include "transport_subscriptions.h"
#include "transport_tracks.h"
#include "transport_wire.h"

#include "quicly/sendstate.h"

#include <inttypes.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  bool symbol_framed;
  transport_deadline_meta_t deadline;
  const uint16_t *row_lens;
  size_t row_stride;
  uint64_t subblock_cohort_id;
  uint16_t prev_block_k;
} publication_frame_meta_t;

typedef struct {
  transport_parity_credit_t *account;
  uint64_t accrual, cost;
  size_t budget;
} publication_credit_t;

typedef struct {
  transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
  size_t path_count;
  transport_schedule_t schedule;
  size_t symbol_size, estimate_symbol_size, data_symbols, total_symbols;
  size_t skip_prefix;
  publication_credit_t credit;
  uint16_t trimmed_parity_size;
  bool multipath_budget, multipath_candidate, separate_row_allocations;
  uint64_t work_id;
  const transport_deadline_meta_t *deadline;
} publication_plan_t;

typedef struct {
  uint8_t **data, **parity;
} publication_symbols_t;

qlinq_send_result_t tp_publish_object(transport_t *t, const moq_object_t *obj,
                                      size_t fec_limit,
                                      transport_pending_group_t *group);
const track_subscription_t *
tp_matching_send_subscription(const transport_conn_t *conn,
                              const moq_track_id_t *track);
bool tp_recipient_eligible_for_meta(const transport_t *t,
                                    const transport_conn_t *conn,
                                    const moq_track_id_t *track,
                                    const publication_frame_meta_t *meta);
void tp_publish_log_no_recipients(transport_t *t, const moq_track_id_t *track);
bool tp_publication_valid(transport_t *t, const moq_object_t *obj);
size_t tp_publication_fec_limit(const transport_t *t,
                                const moq_track_id_t *track);
size_t tp_scope_publication_paths(transport_t *t, transport_conn_t *conn,
                                  const qlinq_route_policy_t *route,
                                  transport_publication_path_t *paths,
                                  size_t count);
size_t tp_keep_selected_paths(transport_publication_path_t *paths,
                              size_t count);
uint32_t tp_publication_path_priority(const transport_t *t,
                                      const transport_publication_path_t *p);
bool tp_sort_paths_by_priority(const transport_t *t,
                               transport_publication_path_t *paths,
                               size_t count);
void tp_shift_schedule_to_preferred(const transport_t *t,
                                    const transport_publication_path_t *paths,
                                    const size_t *capacities,
                                    size_t active_paths, fp_t horizon,
                                    transport_schedule_t *schedule);
fp_t tp_schedule_path_finish(const path_t *path, size_t symbols);
uint64_t
tp_resolve_pending_group_expiry_ns(const transport_pending_group_t *g,
                                   const transport_track_profile_t *profile);
transport_deadline_meta_t
tp_group_deadline(const transport_pending_group_t *group,
                  const transport_track_profile_t *profile);
void tp_classify_publication_source(transport_deadline_meta_t *deadline,
                                    const moq_object_t *obj,
                                    const transport_track_profile_t *profile);
uint64_t tp_compute_origin_budget_us(uint64_t origin_time_ns,
                                     uint64_t inner_expires_ns,
                                     bool explicit_unlimited);
void tp_note_full_datagram_queues(transport_conn_t *conn);
bool tp_conn_has_queue_full_send_path(const transport_t *t,
                                      const transport_conn_t *conn);
uint16_t tp_longest_row(const publication_frame_meta_t *meta, size_t first,
                        size_t end);
bool tp_publication_pin_eligible(const moq_track_id_t *track_id,
                                 const transport_track_profile_t *profile,
                                 size_t symbols, size_t incumbent);
size_t tp_filter_deadline_viable_paths(transport_conn_t *conn,
                                       transport_publication_path_t *paths,
                                       size_t path_count, fp_t horizon);
void tp_build_path_states_and_caps(transport_conn_t *conn,
                                   const transport_publication_path_t *paths,
                                   size_t path_count, fp_t horizon,
                                   uint64_t now_ns, bool multipath_budget,
                                   path_state_t states[TRANSPORT_POLICY_PATHS],
                                   size_t capacities[TRANSPORT_POLICY_PATHS],
                                   size_t max_caps[TRANSPORT_POLICY_PATHS]);
static inline uint32_t tp_schedule_fatal_reasons(fp_t horizon) {
  uint32_t fatal = TRANSPORT_PROTECTION_QUEUE_LIMIT;
  if (horizon == FP_MAX)
    fatal |= TRANSPORT_PROTECTION_MINIMUM_UNMET;
  return fatal;
}

bool tp_schedule_within_caps(const transport_schedule_t *sched,
                             const size_t *capacities, size_t path_count,
                             fp_t horizon, size_t expected_symbols);
bool tp_queue_fec_symbol(transport_t *t, transport_conn_t *conn,
                         const transport_publication_path_t *path,
                         const uint8_t *pkt_buf, size_t pkt_len,
                         uint64_t work_id, const qlinq_route_policy_t *route,
                         transport_deadline_meta_t deadline, bool is_source,
                         size_t payload_bytes, bool multipath_budget);

void tp_charge_publication_path_budget(transport_conn_t *conn, size_t physical,
                                       size_t quic_path, bool multipath_budget);
size_t tp_pin_open_schedule(transport_conn_t *conn,
                            const transport_publication_path_t *paths,
                            size_t path_count, transport_schedule_t *sched,
                            const size_t *capacities, size_t count,
                            size_t incumbent, fp_t horizon);
void tp_count_publication_symbol(transport_t *t, bool source,
                                 size_t payload_size, size_t header_size);
#if QUICLY_HAVE_FLEXICAST
bool tp_flexicast_flow_matches_meta(const transport_t *t,
                                    const transport_flexicast_flow_t *flow,
                                    const moq_track_id_t *track,
                                    const publication_frame_meta_t *meta);
#endif
#if QUICLY_HAVE_FLEXICAST
bool tp_collect_flexicast_cohort_state(
    const transport_t *t, const qlinq_fc_ops_t *fc,
    transport_flexicast_flow_t *flow, const moq_track_id_t *track_id,
    size_t symbol_size, fp_t horizon, bool include_live_queues,
    path_state_t *out_worst, fp_t *out_fastest_l);
#endif
#if QUICLY_HAVE_FLEXICAST
qlinq_send_result_t tp_publish_datagram_to_flexicast(
    transport_t *t, transport_flexicast_flow_t *flow, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t data_symbols, publication_symbols_t *cached,
    size_t *cached_total_symbols, uint16_t *sent_total_symbols,
    const publication_frame_meta_t *meta,
    const transport_pending_group_t *group, bool *deadline_rejected);
#endif
qlinq_send_result_t tp_publish_datagram_to_conn(
    transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t estimate_symbol_size, size_t data_symbols, uint16_t retained_total,
    publication_symbols_t *cached, size_t *cached_total_symbols,
    uint16_t *sent_total_symbols, const publication_frame_meta_t *meta,
    const transport_pending_group_t *group, uint64_t now_ns);
bool tp_fec_track_is_reclaimable(transport_t *t,
                                 const transport_fec_track_state_t *state);
transport_fec_track_state_t *
tp_find_fec_track_state(transport_t *t, const moq_track_id_t *track_id,
                        bool create);
bool tp_checkpoint_clip_window_for_member(
    const transport_checkpoint_ack_state_t *ack, uint64_t group_id,
    uint64_t first_object_id, uint64_t final_object_id,
    uint64_t *out_first_object_id);
void tp_checkpoint_mark_sent(transport_t *t,
                             transport_checkpoint_ack_state_t *state,
                             uint64_t group_id, uint64_t object_id);
bool tp_flush_checkpoint_baseline(transport_t *t, transport_conn_t *conn,
                                  uint64_t sub_id,
                                  transport_checkpoint_ack_state_t *ack);
void tp_reap_expired_sent_cache(transport_t *t, uint64_t now_ns);
bool tp_checkpoint_cache_is_protected(transport_t *t,
                                      const moq_track_id_t *track_id);
void tp_append_pending_window(transport_checkpoint_ack_state_t *ack,
                              uint64_t group_id, uint64_t start_object_id,
                              uint64_t end_object_id, uint64_t expires_at_ns);
uint64_t tp_track_uncheckpointed_objects(const transport_fec_track_state_t *ts);
bool tp_retire_head_finite_pending_window(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track_id,
    uint64_t sub_id, transport_checkpoint_ack_state_t *ack, uint64_t now_ns);
void tp_service_expired_pending_windows(transport_t *t, transport_conn_t *conn,
                                        const moq_track_id_t *track_id,
                                        uint64_t sub_id,
                                        transport_checkpoint_ack_state_t *ack,
                                        uint64_t now_ns);
bool tp_conn_control_stream_ready(const transport_conn_t *conn);
const track_subscription_t *
tp_conn_is_checkpoint_subscriber(const transport_conn_t *conn,
                                 const moq_track_id_t *track_id,
                                 bool require_capability);
void tp_note_group_window_expiry(transport_track_group_slot_t *slot,
                                 uint64_t expires_at_ns);
bool tp_drain_pending_frontiers(transport_t *t,
                                transport_fec_track_state_t *track);
bool tp_enqueue_block_frontier(transport_t *t,
                               transport_fec_track_state_t *track,
                               uint64_t group_id, uint64_t object_id,
                               uint16_t final_k, bool group_end,
                               bool open_block, uint64_t expires_at_ns,
                               bool explicit_unlimited);
uint64_t
tp_pending_group_bucket_object_id(const transport_t *t, size_t bucket_index,
                                  const transport_track_group_slot_t *slot);
uint64_t tp_first_pending_object_id(const transport_t *t,
                                    const moq_track_id_t *track,
                                    uint64_t group_id);
bool tp_track_has_uncheckpointed_closed_group(
    const transport_fec_track_state_t *ts);
bool tp_flush_recovery_checkpoint(transport_t *t,
                                  transport_fec_track_state_t *track);
bool tp_group_checkpoint_ready(transport_t *t,
                               transport_fec_track_state_t *track,
                               uint64_t object_id);
bool tp_track_is_group_closed(const transport_fec_track_state_t *ts,
                              uint64_t group_id);
transport_track_group_slot_t *
tp_select_fec_track_group_slot(transport_fec_track_state_t *track,
                               uint64_t group_id);
bool tp_track_group_within_lifetime(transport_t *t,
                                    const moq_track_id_t *track_id,
                                    uint64_t group_id);
bool tp_sync_fec_track_group(transport_t *t, transport_fec_track_state_t *track,
                             const transport_pending_group_t *group);
bool tp_pending_group_expired(transport_t *t, size_t bucket_index);
void tp_enqueue_deferred_retire(transport_fec_track_state_t *track,
                                uint64_t group_id, uint64_t object_id);
bool tp_drain_deferred_retires(transport_t *t,
                               transport_fec_track_state_t *track);
bool tp_checkpoint_blocks_retirement(transport_t *t,
                                     const transport_fec_track_state_t *track);
bool tp_retire_pending_group(transport_t *t, transport_fec_track_state_t *track,
                             uint64_t object_id);
bool tp_track_has_listening_flexicast(const transport_t *t,
                                      const moq_track_id_t *track_id);
void tp_populate_sent_cache_deadline(sent_object_cache_t *ce,
                                     const transport_deadline_meta_t *dl);
bool tp_publication_needs_group(transport_t *t, const moq_object_t *obj);
bool tp_record_fits_fec_limit(size_t rec_size, size_t fec_limit);
qlinq_send_result_t tp_group_record(transport_t *t, const moq_object_t *obj,
                                    size_t fec_limit);
qlinq_send_result_t tp_publish_object_ex(transport_t *t,
                                         const moq_object_t *obj,
                                         size_t fec_limit,
                                         const publication_frame_meta_t *meta,
                                         transport_pending_group_t *group);

#endif /* TRANSPORT_PUBLISH_INTERNAL_H */
