#ifndef QLINQ_TRANSPORT_RECOVERY_H
#define QLINQ_TRANSPORT_RECOVERY_H

#include "transport.h"
#include "transport_recovery_state.h"
#include "transport_wire.h"

#define QLINQ_HARQ_SACK_THRESHOLD 2U
#define QLINQ_HARQ_IR_SLACK 1U

/* Callers resolve the receive subscription before applying these transitions.
 */
bool transport_recovery_was_delivered(const transport_object_gap_state_t *state,
                                      uint64_t object_id);
bool transport_recovery_was_retired(const transport_object_gap_state_t *state,
                                    uint64_t object_id);
bool transport_recovery_is_terminal(const transport_object_gap_state_t *state,
                                    uint64_t group_id, uint64_t object_id);
bool transport_recovery_send_retire(transport_conn_t *conn, uint8_t alias,
                                    uint64_t group_id, uint64_t object_id);
bool transport_recovery_retire(transport_conn_t *conn, uint8_t alias,
                               uint64_t group_id, uint64_t object_id);
void transport_recovery_note_object_deadline(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, bool unlimited, uint64_t expires_at_ns);
void transport_recovery_sync_gap_deadlines(
    transport_subscription_state_t *sub_state);
void transport_recovery_observe_at(transport_object_gap_state_t *gap,
                                   int64_t now_ms, uint64_t group_id,
                                   uint64_t object_id);
void transport_recovery_observe_frontier(transport_object_gap_state_t *gap,
                                         int64_t now_ms, uint64_t group_id,
                                         uint64_t object_id,
                                         bool has_active_assembler);
void transport_recovery_refill_frontier_gaps(transport_conn_t *conn,
                                             uint8_t alias, int64_t now_ms);
void transport_recovery_delivered(transport_conn_t *conn, uint8_t alias,
                                  uint64_t group_id, uint64_t object_id);
bool transport_dedup_should_drop(const transport_dedup_horizon_t *horizon,
                                 uint64_t group_id, uint64_t object_id);
void transport_dedup_observe(transport_dedup_horizon_t *horizon,
                             uint64_t group_id, uint64_t object_id);
void transport_dedup_mark_terminal(transport_dedup_horizon_t *horizon,
                                   uint64_t group_id, uint64_t object_id);
bool transport_dedup_save_partial(transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, uint64_t object_id,
                                  const bool *delivered_mask, uint16_t count,
                                  uint64_t *displaced_group_id,
                                  uint64_t *displaced_object_id);
bool transport_dedup_load_partial(const transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, uint64_t object_id,
                                  bool *delivered_mask, uint16_t capacity);
uint16_t transport_dedup_partial_span(const transport_dedup_horizon_t *horizon,
                                      uint64_t group_id, uint64_t object_id);
bool transport_dedup_remember_frontier(transport_dedup_horizon_t *horizon,
                                       uint64_t group_id, uint64_t object_id,
                                       uint16_t final_k, bool group_end);
bool transport_dedup_remember_frontier_ex(transport_dedup_horizon_t *horizon,
                                          uint64_t group_id, uint64_t object_id,
                                          uint16_t final_k, bool group_end,
                                          bool has_deadline_info,
                                          bool deadline_unlimited,
                                          uint64_t expires_at_ns);
uint16_t
transport_dedup_lookup_frontier(const transport_dedup_horizon_t *horizon,
                                uint64_t group_id, uint64_t object_id);
bool transport_dedup_lookup_frontier_deadline(
    const transport_dedup_horizon_t *horizon, uint64_t group_id,
    uint64_t object_id, bool *out_unlimited, uint64_t *out_expires_ns);
void transport_dedup_note_control_group(transport_dedup_horizon_t *horizon,
                                        uint64_t group_id,
                                        uint64_t max_object_id,
                                        bool group_closed);
bool transport_dedup_group_status(const transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, bool *has_max_object,
                                  uint64_t *max_object_id, bool *group_closed,
                                  uint64_t *final_object_id);
/* NULL means success; failures retain their protocol close reason. */
const char *
transport_recovery_checkpoint(transport_conn_t *conn,
                              const qlinq_wire_track_checkpoint_t *checkpoint);
const char *transport_recovery_finish(transport_conn_t *conn,
                                      const qlinq_wire_track_end_t *end);
void transport_recovery_flush_acks(transport_conn_t *conn);
bool transport_recovery_send_nack(transport_conn_t *conn, uint8_t alias,
                                  uint64_t group_id, uint64_t object_id,
                                  const uint16_t *missing, uint16_t count,
                                  bool whole_object);
void transport_recovery_defer_frontier_nack(
    transport_subscription_state_t *sub_state, int64_t now_ms,
    uint64_t group_id, uint64_t object_id, bool has_dl_info, bool unlimited,
    uint64_t expires_ns);
void transport_recovery_cancel_frontier_nack(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id);
void transport_recovery_tick(transport_t *t, int64_t now_ms);
int64_t transport_recovery_deadline(const transport_conn_t *conn);
int64_t transport_recovery_fast_gap_delay_ms(const transport_conn_t *conn,
                                             uint8_t alias);
bool transport_recovery_deadline_rem_us_viable(const transport_conn_t *conn,
                                               uint64_t rem_us);

#endif
