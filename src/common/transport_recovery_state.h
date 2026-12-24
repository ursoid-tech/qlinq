#ifndef QLINQ_TRANSPORT_RECOVERY_STATE_H
#define QLINQ_TRANSPORT_RECOVERY_STATE_H
#include "transport.h"
#include "transport_paths.h"
#include <string.h>

#define QLINQ_RECOVERY_WINDOW_OBJECTS TRANSPORT_RECOVERY_WINDOW_OBJECTS
/* A rateless sender can publish many 32-object windows during one repair RTT.
 * Retain a bounded 4096-object history, matching the sender cache slot
 * bound for every configured object size and byte budget. */
#define QLINQ_RECOVERY_MAX_WINDOWS TRANSPORT_RECOVERY_MAX_WINDOWS
#define QLINQ_RECOVERY_HISTORY_OBJECTS                                         \
  (QLINQ_RECOVERY_WINDOW_OBJECTS * QLINQ_RECOVERY_MAX_WINDOWS)

typedef struct {
  uint64_t expires_at_ns[QLINQ_RECOVERY_WINDOW_OBJECTS];
  uint32_t mask;
  uint32_t has_deadline_mask;
  uint32_t unlimited_mask;
  uint8_t cursor;
} transport_missing_set32_t;

typedef struct {
  uint64_t largest;
  uint64_t mask[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U];
  bool initialized;
} transport_history_bitmap_t;

typedef struct {
  bool active;
  uint64_t group_id;
  uint64_t first_object_id;
  uint64_t final_object_id;
  transport_missing_set32_t missing;
  int64_t created_at_ms;
  int64_t last_request_ms;
} transport_recovery_window_t;

#define QLINQ_CHECKPOINT_GROUP_HISTORY 2U
#define QLINQ_GAP_GROUP_SLOTS 2U

typedef struct {
  bool active;
  uint64_t group_id;
  uint64_t last_object_id;
  bool acked_initialized;
  uint64_t acked_object_id;
  uint64_t seq;
} transport_group_checkpoint_t;

typedef struct {
  bool active;
  uint64_t last_seen;
  bool seen_initialized;
  uint64_t pending_base;
  transport_missing_set32_t pending;
  bool pending_datagram_gap;
  bool frontier_seen_initialized;
  uint64_t max_frontier_object_id;
  uint64_t frontier_scan_next;
  int64_t frontier_unqueued_since_ms;
  uint64_t group_id;
  int64_t detected_at_ms;
  int64_t first_missing_at_ms;
  transport_history_bitmap_t delivered;
  transport_history_bitmap_t retired;
} transport_group_gap_slot_t;

typedef struct {
  transport_group_gap_slot_t groups[QLINQ_GAP_GROUP_SLOTS];
  uint8_t active_slot;
  bool checkpoint_initialized;
  uint64_t checkpoint_group_id;
  uint64_t last_checkpoint_object_id;
  transport_group_checkpoint_t
      group_checkpoints[QLINQ_CHECKPOINT_GROUP_HISTORY];
  uint64_t group_checkpoint_seq;
  bool group_checkpoint_evicted;
  bool baseline_initialized;
  uint64_t baseline_group_id;
  uint64_t baseline_object_id;
  bool acked_initialized;
  uint64_t acked_group_id;
  uint64_t acked_object_id;
  bool ack_pending;
  uint64_t pending_ack_group_id;
  uint64_t pending_ack_object_id;
  transport_recovery_window_t recovery_windows[QLINQ_RECOVERY_MAX_WINDOWS];
  uint64_t active_window_mask[2];
} transport_object_gap_state_t;

static inline bool
transport_gap_has_active_windows(const transport_object_gap_state_t *state) {
  return state &&
         ((state->active_window_mask[0] | state->active_window_mask[1]) != 0 ||
          state->recovery_windows[0].active);
}

static inline void
transport_gap_window_set_active(transport_object_gap_state_t *state,
                                size_t index) {
  state->recovery_windows[index].active = true;
  state->active_window_mask[index >> 6] |= UINT64_C(1) << (index & 63U);
}

static inline void
transport_gap_window_clear(transport_object_gap_state_t *state, size_t index) {
  memset(&state->recovery_windows[index], 0,
         sizeof(state->recovery_windows[index]));
  state->active_window_mask[index >> 6] &= ~(UINT64_C(1) << (index & 63U));
}

static inline bool
transport_gap_slot_in_use(const transport_group_gap_slot_t *slot) {
  return slot && (slot->active || slot->seen_initialized ||
                  slot->delivered.initialized || slot->retired.initialized ||
                  slot->frontier_seen_initialized || slot->pending.mask != 0);
}

static inline transport_group_gap_slot_t *
transport_gap_active_slot(transport_object_gap_state_t *state) {
  return state ? &state->groups[state->active_slot & 1U] : NULL;
}

static inline const transport_group_gap_slot_t *
transport_gap_active_slot_const(const transport_object_gap_state_t *state) {
  return state ? &state->groups[state->active_slot & 1U] : NULL;
}

static inline transport_group_gap_slot_t *
transport_gap_find_slot(transport_object_gap_state_t *state,
                        uint64_t group_id) {
  if (!state)
    return NULL;
  for (uint8_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
    transport_group_gap_slot_t *s =
        &state->groups[(state->active_slot + pass) & 1U];
    if (transport_gap_slot_in_use(s) && s->group_id == group_id)
      return s;
  }
  return NULL;
}

static inline const transport_group_gap_slot_t *
transport_gap_find_slot_const(const transport_object_gap_state_t *state,
                              uint64_t group_id) {
  if (!state)
    return NULL;
  for (uint8_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
    const transport_group_gap_slot_t *s =
        &state->groups[(state->active_slot + pass) & 1U];
    if (transport_gap_slot_in_use(s) && s->group_id == group_id)
      return s;
  }
  return NULL;
}

static inline bool
transport_gap_has_pending(const transport_object_gap_state_t *state) {
  return state && (state->groups[0].pending.mask != 0 ||
                   state->groups[1].pending.mask != 0);
}

static inline bool
transport_gap_group_has_pending(const transport_object_gap_state_t *state,
                                uint64_t group_id) {
  const transport_group_gap_slot_t *s =
      transport_gap_find_slot_const(state, group_id);
  return s && s->pending.mask != 0;
}

typedef struct {
  bool initialized;
  uint64_t group_id;
  uint64_t object_id;
} transport_group_sent_watermark_t;

typedef struct {
  uint64_t group_id;
  uint64_t start_object_id;
  uint64_t end_object_id;
  uint64_t expires_at_ns;
  uint64_t retire_next_object_id;
  bool retired;
} transport_pending_window_t;

typedef struct {
  bool participating;
  bool baseline_pending;
  bool join_initialized;
  uint64_t join_group_id;
  uint64_t join_object_id;
  bool sent_initialized;
  uint64_t sent_group_id;
  uint64_t sent_object_id;
  transport_group_sent_watermark_t sent_groups[QLINQ_CHECKPOINT_GROUP_HISTORY];
  int64_t oldest_unacked_sent_at_ms;
  bool acked_initialized;
  uint64_t acked_group_id;
  uint64_t acked_object_id;
  bool retired_initialized;
  uint64_t retired_group_id;
  uint64_t retired_object_id;
  transport_pending_window_t pending_windows[QLINQ_RECOVERY_MAX_WINDOWS];
  size_t pending_window_head, pending_window_count;
  bool frontier_sent_initialized;
  bool frontier_group_end_sent;
  uint64_t frontier_group_id;
  uint64_t frontier_object_id;
} transport_checkpoint_ack_state_t;

#define QLINQ_DEDUP_GROUP_SLOTS 2U
#define QLINQ_DEDUP_PARTIAL_SLOTS 64U
typedef struct {
  uint64_t expires_at_ns;
  uint16_t final_k;
  bool has_deadline_info;
  bool deadline_unlimited;
} transport_horizon_frontier_t;

#define QLINQ_DEDUP_PARTIAL_WORDS 4U

typedef struct {
  bool active;
  uint64_t group_id;
  bool object_initialized;
  uint64_t max_object_id;
  bool group_closed;
  uint64_t final_object_id;
  uint64_t terminal_mask[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U];
  transport_horizon_frontier_t meta[QLINQ_RECOVERY_HISTORY_OBJECTS];
} transport_group_horizon_t;

typedef struct {
  bool active;
  uint64_t group_id;
  uint64_t object_id;
  uint64_t delivered_mask[QLINQ_DEDUP_PARTIAL_WORDS];
} transport_partial_delivery_t;

typedef struct {
  bool initialized;
  uint64_t min_active_group_id;
  uint64_t max_control_group_id;
  bool control_group_initialized;
  transport_group_horizon_t groups[QLINQ_DEDUP_GROUP_SLOTS];
  transport_partial_delivery_t partial[QLINQ_DEDUP_PARTIAL_SLOTS];
  uint64_t partial_active_mask;
  size_t partial_cursor;
} transport_dedup_horizon_t;

/* Stored in hundredths of a wire byte so small blocks retain fractional parity.
 */
typedef struct {
  uint64_t balance;
  uint64_t last_gid, last_oid;
  uint8_t last_granted, last_charged;
  bool valid;
} transport_parity_credit_t;

typedef struct {
  bool active;
  bool has_deadline_info;
  bool deadline_unlimited;
  uint64_t group_id;
  uint64_t object_id;
  uint64_t expires_at_ns;
  int64_t detected_at_ms;
} transport_pending_frontier_nack_t;

typedef struct {
  uint64_t generation;
  transport_object_gap_state_t object_gap;
  transport_checkpoint_ack_state_t checkpoint_ack;
  transport_dedup_horizon_t dedup;
  transport_parity_credit_t parity_credit;
  transport_pending_frontier_nack_t
      pending_frontier_nacks[QLINQ_RECOVERY_WINDOW_OBJECTS];
  uint64_t path_fec_rx_ns[TRANSPORT_MAX_QUIC_PATHS];
  uint32_t pending_frontier_nack_mask;
} transport_subscription_state_t;

static inline void transport_shift_terminal_bitmap(
    uint64_t mask[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U], uint64_t distance) {
  uint64_t shifted[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U] = {0};
  if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS) {
    size_t word_shift = (size_t)(distance / 64U);
    unsigned bit_shift = (unsigned)(distance % 64U);
    for (size_t dst = QLINQ_RECOVERY_HISTORY_OBJECTS / 64U; dst-- > 0;) {
      if (dst < word_shift)
        continue;
      size_t src = dst - word_shift;
      shifted[dst] = mask[src] << bit_shift;
      if (bit_shift != 0 && src > 0)
        shifted[dst] |= mask[src - 1U] >> (64U - bit_shift);
    }
  }
  memcpy(mask, shifted, sizeof(shifted));
}

#endif
