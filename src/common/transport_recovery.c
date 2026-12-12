#include "transport_recovery.h"

#include "transport_internal.h"
#include "transport_stream.h"

#include "quicly/sendstate.h"

#include <limits.h>
#include <string.h>

#define RECOVERY_CONTROL_RETRY_MS 25

static bool gap_slot_was_delivered(const transport_group_gap_slot_t *slot,
                                   uint64_t object_id) {
  if (!slot || !slot->delivered_initialized ||
      object_id > slot->largest_delivered)
    return false;
  uint64_t distance = slot->largest_delivered - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return false;
  return (slot->delivered_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

static bool gap_slot_was_retired(const transport_group_gap_slot_t *slot,
                                 uint64_t object_id) {
  if (!slot || !slot->retired_initialized || object_id > slot->largest_retired)
    return false;
  uint64_t distance = slot->largest_retired - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return false;
  return (slot->retired_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

static bool gap_slot_is_terminal(const transport_group_gap_slot_t *slot,
                                 uint64_t object_id) {
  return gap_slot_was_delivered(slot, object_id) ||
         gap_slot_was_retired(slot, object_id);
}

bool transport_recovery_was_delivered(const transport_object_gap_state_t *state,
                                      uint64_t object_id) {
  return gap_slot_was_delivered(transport_gap_active_slot_const(state),
                                object_id);
}

bool transport_recovery_was_retired(const transport_object_gap_state_t *state,
                                    uint64_t object_id) {
  return gap_slot_was_retired(transport_gap_active_slot_const(state),
                              object_id);
}

static transport_group_gap_slot_t *
sync_gap_group(transport_object_gap_state_t *state, uint64_t group_id) {
  if (!state)
    return NULL;
  transport_group_gap_slot_t *cur = transport_gap_active_slot(state);
  if (!transport_gap_slot_in_use(cur)) {
    cur->active = true;
    cur->group_id = group_id;
    return cur;
  }
  if (group_id == cur->group_id)
    return cur;

  uint8_t next_idx = (state->active_slot ^ 1U) & 1U;
  if (group_id < cur->group_id) {
    transport_group_gap_slot_t *prev = &state->groups[next_idx];
    if (transport_gap_slot_in_use(prev)) {
      if (group_id < prev->group_id)
        return NULL;
      if (group_id == prev->group_id)
        return prev;
    }
    memset(prev, 0, sizeof(*prev));
    prev->active = true;
    prev->group_id = group_id;
    return prev;
  }
  transport_group_gap_slot_t *next = &state->groups[next_idx];
  memset(next, 0, sizeof(*next));
  next->active = true;
  next->group_id = group_id;
  state->active_slot = next_idx;
  return next;
}

bool transport_recovery_is_terminal(const transport_object_gap_state_t *state,
                                    uint64_t group_id, uint64_t object_id) {
  if (!state)
    return false;
  bool in_missing_window = false;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    const transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id &&
        object_id >= window->first_object_id &&
        object_id <= window->final_object_id) {
      uint32_t bit = (uint32_t)(object_id - window->first_object_id);
      if ((window->missing_mask & (UINT32_C(1) << bit)) == 0)
        return true;
      in_missing_window = true;
    }
  }
  if (!in_missing_window && state->baseline_initialized &&
      (group_id < state->baseline_group_id ||
       (state->baseline_group_id == group_id &&
        object_id <= state->baseline_object_id)))
    return true;
  if (!in_missing_window) {
    bool found_gc = false;
    for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
      const transport_group_checkpoint_t *gc = &state->group_checkpoints[i];
      if (gc->active && gc->group_id == group_id) {
        found_gc = true;
        if (gc->acked_initialized && object_id <= gc->acked_object_id)
          return true;
        break;
      }
    }
    if (!found_gc && state->acked_initialized) {
      if (state->acked_group_id == group_id &&
          object_id <= state->acked_object_id)
        return true;
      if (group_id < state->acked_group_id &&
          (state->group_checkpoint_evicted || !state->checkpoint_initialized))
        return true;
    }
  }
  const transport_group_gap_slot_t *gslot =
      transport_gap_find_slot_const(state, group_id);
  return gslot && gap_slot_is_terminal(gslot, object_id);
}

static void
shift_terminal_bitmap(uint64_t mask[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U],
                      uint64_t distance) {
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

static void
mark_history_bitmap(bool *initialized, uint64_t *largest,
                    uint64_t mask[QLINQ_RECOVERY_HISTORY_OBJECTS / 64U],
                    uint64_t object_id) {
  if (!*initialized) {
    *initialized = true;
    *largest = object_id;
    mask[0] = 1U;
    return;
  }
  if (object_id > *largest) {
    shift_terminal_bitmap(mask, object_id - *largest);
    mask[0] |= 1U;
    *largest = object_id;
  } else {
    uint64_t distance = *largest - object_id;
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS)
      mask[distance / 64U] |= UINT64_C(1) << (distance % 64U);
  }
}

static void mark_slot_delivered(transport_group_gap_slot_t *slot,
                                uint64_t object_id) {
  mark_history_bitmap(&slot->delivered_initialized, &slot->largest_delivered,
                      slot->delivered_mask, object_id);
}

static void mark_slot_retired(transport_group_gap_slot_t *slot,
                              uint64_t object_id) {
  /* Use the same bounded history transition while keeping successful delivery
   * and abandonment distinct. Late symbols consult both histories. */
  mark_history_bitmap(&slot->retired_initialized, &slot->largest_retired,
                      slot->retired_mask, object_id);
}

static const transport_group_horizon_t *
find_group_horizon_const(const transport_dedup_horizon_t *horizon,
                         uint64_t group_id) {
  for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
    if (horizon->groups[i].active && horizon->groups[i].group_id == group_id)
      return &horizon->groups[i];
  }
  return NULL;
}

static transport_group_horizon_t *
get_or_open_group_horizon(transport_dedup_horizon_t *horizon,
                          uint64_t group_id) {
  if (!horizon)
    return NULL;
  if (group_id < horizon->min_active_group_id)
    return NULL;
  /* Group IDs can skip. Retain the two newest observed groups even when
   * a reliable frontier overtakes an earlier group's source datagrams. */
  size_t replace = 0;
  for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
    if (horizon->groups[i].active && horizon->groups[i].group_id == group_id)
      return &horizon->groups[i];
    if (!horizon->groups[i].active ||
        (horizon->groups[replace].active &&
         horizon->groups[i].group_id < horizon->groups[replace].group_id))
      replace = i;
  }
  const transport_group_horizon_t *other = &horizon->groups[replace ^ 1U];
  if (other->active)
    horizon->min_active_group_id =
        group_id < other->group_id ? group_id : other->group_id;
  horizon->initialized = true;
  memset(&horizon->groups[replace], 0, sizeof(horizon->groups[replace]));
  horizon->groups[replace].active = true;
  horizon->groups[replace].group_id = group_id;
  return &horizon->groups[replace];
}

bool transport_dedup_should_drop(const transport_dedup_horizon_t *horizon,
                                 uint64_t group_id, uint64_t object_id) {
  if (!horizon || !horizon->initialized)
    return false;
  if (group_id < horizon->min_active_group_id)
    return true;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (!gh)
    return false;
  if (!gh->object_initialized || object_id > gh->max_object_id)
    return false;
  uint64_t distance = gh->max_object_id - object_id;
  if (distance >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return true;
  return (gh->terminal_mask[distance / 64U] &
          (UINT64_C(1) << (distance % 64U))) != 0;
}

void transport_dedup_observe(transport_dedup_horizon_t *horizon,
                             uint64_t group_id, uint64_t object_id) {
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (!gh)
    return;
  if (!gh->object_initialized) {
    gh->object_initialized = true;
    gh->max_object_id = object_id;
    return;
  }
  if (object_id > gh->max_object_id) {
    uint64_t advance = object_id - gh->max_object_id;
    shift_terminal_bitmap(gh->terminal_mask, advance);
    /* Object IDs in the live horizon occupy distinct slots. Clear only
     * slots recycled by this advance before updating the high watermark. */
    if (advance >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
      memset(gh->final_k, 0, sizeof(gh->final_k));
    } else {
      size_t start = (gh->max_object_id + 1U) % QLINQ_RECOVERY_HISTORY_OBJECTS;
      size_t first = QLINQ_RECOVERY_HISTORY_OBJECTS - start;
      if (first > advance)
        first = (size_t)advance;
      memset(gh->final_k + start, 0, first * sizeof(*gh->final_k));
      memset(gh->final_k, 0, (advance - first) * sizeof(*gh->final_k));
    }
    gh->max_object_id = object_id;
  }
}

void transport_dedup_mark_terminal(transport_dedup_horizon_t *horizon,
                                   uint64_t group_id, uint64_t object_id) {
  if (!horizon)
    return;
  transport_dedup_observe(horizon, group_id, object_id);
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (gh && gh->object_initialized && object_id <= gh->max_object_id) {
    uint64_t distance = gh->max_object_id - object_id;
    if (distance < QLINQ_RECOVERY_HISTORY_OBJECTS) {
      gh->terminal_mask[distance / 64U] |= UINT64_C(1) << (distance % 64U);
      gh->final_k[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS] = 0;
    }
  }
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (horizon->partial[i].active &&
        horizon->partial[i].group_id == group_id &&
        horizon->partial[i].object_id == object_id)
      memset(&horizon->partial[i], 0, sizeof(horizon->partial[i]));
  }
}

bool transport_dedup_save_partial(transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, uint64_t object_id,
                                  const bool *delivered_mask, uint16_t count,
                                  uint64_t *displaced_group_id,
                                  uint64_t *displaced_object_id) {
  if (displaced_group_id)
    *displaced_group_id = 0;
  if (displaced_object_id)
    *displaced_object_id = 0;
  if (!horizon || !delivered_mask || count == 0)
    return false;
  uint16_t max_bits = (uint16_t)(QLINQ_DEDUP_PARTIAL_WORDS * 64U);
  if (count > max_bits) {
    for (uint16_t i = max_bits; i < count; i++) {
      if (delivered_mask[i]) {
        transport_dedup_mark_terminal(horizon, group_id, object_id);
        if (displaced_group_id)
          *displaced_group_id = group_id;
        if (displaced_object_id)
          *displaced_object_id = object_id;
        return true;
      }
    }
  }
  uint64_t words[QLINQ_DEDUP_PARTIAL_WORDS] = {0};
  bool any = false;
  uint16_t limit = count < max_bits ? count : max_bits;
  for (uint16_t i = 0; i < limit; i++) {
    if (delivered_mask[i]) {
      words[i / 64U] |= UINT64_C(1) << (i % 64U);
      any = true;
    }
  }
  if (!any)
    return false;
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (horizon->partial[i].active &&
        horizon->partial[i].group_id == group_id &&
        horizon->partial[i].object_id == object_id) {
      for (size_t w = 0; w < QLINQ_DEDUP_PARTIAL_WORDS; w++)
        horizon->partial[i].delivered_mask[w] |= words[w];
      return false;
    }
  }
  for (size_t off = 0; off < QLINQ_DEDUP_PARTIAL_SLOTS; off++) {
    size_t idx = (horizon->partial_cursor + off) % QLINQ_DEDUP_PARTIAL_SLOTS;
    if (!horizon->partial[idx].active ||
        (horizon->initialized &&
         horizon->partial[idx].group_id < horizon->min_active_group_id)) {
      horizon->partial_cursor = (idx + 1U) % QLINQ_DEDUP_PARTIAL_SLOTS;
      horizon->partial[idx].active = true;
      horizon->partial[idx].group_id = group_id;
      horizon->partial[idx].object_id = object_id;
      memcpy(horizon->partial[idx].delivered_mask, words, sizeof(words));
      return false;
    }
  }
  size_t slot = horizon->partial_cursor % QLINQ_DEDUP_PARTIAL_SLOTS;
  uint64_t old_group = horizon->partial[slot].group_id;
  uint64_t old_object = horizon->partial[slot].object_id;
  memset(&horizon->partial[slot], 0, sizeof(horizon->partial[slot]));
  /* promote displaced partial object to terminal so late repair never
   * re-emits records that were already delivered early */
  transport_dedup_mark_terminal(horizon, old_group, old_object);
  horizon->partial_cursor = (slot + 1U) % QLINQ_DEDUP_PARTIAL_SLOTS;
  horizon->partial[slot].active = true;
  horizon->partial[slot].group_id = group_id;
  horizon->partial[slot].object_id = object_id;
  memcpy(horizon->partial[slot].delivered_mask, words, sizeof(words));
  if (displaced_group_id)
    *displaced_group_id = old_group;
  if (displaced_object_id)
    *displaced_object_id = old_object;
  return true;
}

bool transport_dedup_load_partial(const transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, uint64_t object_id,
                                  bool *delivered_mask, uint16_t capacity) {
  if (!horizon || !delivered_mask || capacity == 0)
    return false;
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (horizon->partial[i].active &&
        horizon->partial[i].group_id == group_id &&
        horizon->partial[i].object_id == object_id) {
      uint16_t max_bits = (uint16_t)(QLINQ_DEDUP_PARTIAL_WORDS * 64U);
      uint16_t limit = capacity < max_bits ? capacity : max_bits;
      for (uint16_t b = 0; b < limit; b++) {
        if ((horizon->partial[i].delivered_mask[b / 64U] &
             (UINT64_C(1) << (b % 64U))) != 0)
          delivered_mask[b] = true;
      }
      return true;
    }
  }
  return false;
}

uint16_t transport_dedup_partial_span(const transport_dedup_horizon_t *horizon,
                                      uint64_t group_id, uint64_t object_id) {
  if (!horizon)
    return 0;
  for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
    if (!horizon->partial[i].active ||
        horizon->partial[i].group_id != group_id ||
        horizon->partial[i].object_id != object_id)
      continue;
    for (size_t w = QLINQ_DEDUP_PARTIAL_WORDS; w-- > 0;) {
      uint64_t word = horizon->partial[i].delivered_mask[w];
      if (word == 0)
        continue;
      for (unsigned b = 64U; b-- > 0;) {
        if ((word & (UINT64_C(1) << b)) != 0)
          return (uint16_t)(w * 64U + b + 1U);
      }
    }
    return 0;
  }
  return 0;
}

void transport_dedup_note_control_group(transport_dedup_horizon_t *horizon,
                                        uint64_t group_id,
                                        uint64_t max_object_id,
                                        bool group_closed) {
  if (!horizon)
    return;
  transport_dedup_observe(horizon, group_id, max_object_id);
  if (!horizon->control_group_initialized ||
      group_id > horizon->max_control_group_id) {
    if (horizon->control_group_initialized) {
      for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
        transport_group_horizon_t *g = &horizon->groups[i];
        if (g->active && group_id > 1U && g->group_id < group_id - 1U &&
            !g->group_closed) {
          g->group_closed = true;
          g->final_object_id = g->object_initialized ? g->max_object_id : 0;
        }
      }
    }
    horizon->control_group_initialized = true;
    horizon->max_control_group_id = group_id;
  }
  if (group_closed) {
    transport_group_horizon_t *gh =
        get_or_open_group_horizon(horizon, group_id);
    if (gh) {
      if (!gh->group_closed || max_object_id > gh->final_object_id)
        gh->final_object_id = max_object_id;
      gh->group_closed = true;
    }
  } else if (horizon->control_group_initialized &&
             horizon->max_control_group_id > 1U &&
             group_id < horizon->max_control_group_id - 1U) {
    transport_group_horizon_t *gh =
        get_or_open_group_horizon(horizon, group_id);
    if (gh) {
      if (!gh->group_closed || max_object_id > gh->final_object_id)
        gh->final_object_id = max_object_id;
      gh->group_closed = true;
    }
  }
}

bool transport_dedup_remember_frontier(transport_dedup_horizon_t *horizon,
                                       uint64_t group_id, uint64_t object_id,
                                       uint16_t final_k, bool group_end) {
  (void)group_end;
  if (!horizon || final_k == 0 || final_k > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return false;
  transport_dedup_observe(horizon, group_id, object_id);
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (!gh || transport_dedup_should_drop(horizon, group_id, object_id))
    return true;
  uint16_t *stored = &gh->final_k[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS];
  if (*stored != 0)
    return *stored == final_k;
  *stored = final_k;
  return true;
}

uint16_t
transport_dedup_lookup_frontier(const transport_dedup_horizon_t *horizon,
                                uint64_t group_id, uint64_t object_id) {
  if (!horizon || group_id < horizon->min_active_group_id)
    return 0;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (!gh || !gh->object_initialized || object_id > gh->max_object_id ||
      gh->max_object_id - object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return 0;
  return gh->final_k[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS];
}

bool transport_dedup_group_status(const transport_dedup_horizon_t *horizon,
                                  uint64_t group_id, bool *has_max_object,
                                  uint64_t *max_object_id, bool *group_closed,
                                  uint64_t *final_object_id) {
  if (has_max_object)
    *has_max_object = false;
  if (max_object_id)
    *max_object_id = 0;
  if (group_closed)
    *group_closed = false;
  if (final_object_id)
    *final_object_id = 0;
  if (!horizon || !horizon->initialized)
    return false;
  if (group_id < horizon->min_active_group_id) {
    if (group_closed)
      *group_closed = true;
    return true;
  }
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  bool closed = (horizon->control_group_initialized &&
                 horizon->max_control_group_id > group_id) ||
                (gh && gh->group_closed);
  if (gh && gh->object_initialized) {
    if (has_max_object)
      *has_max_object = true;
    if (max_object_id)
      *max_object_id = gh->max_object_id;
  }
  if (closed) {
    if (group_closed)
      *group_closed = true;
    if (final_object_id) {
      *final_object_id =
          (gh && gh->group_closed)
              ? gh->final_object_id
              : ((gh && gh->object_initialized) ? gh->max_object_id : 0);
    }
  }
  return gh != NULL || closed;
}

static bool send_retirement(transport_conn_t *conn, uint8_t type, uint8_t alias,
                            uint64_t group_id, uint64_t object_id) {
  if (!conn || !conn->stream ||
      !(conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  qlinq_wire_object_retire_t retire = {alias, group_id, object_id};
  uint8_t payload[QLINQ_WIRE_OBJECT_RETIRE_SIZE];
  if (qlinq_wire_encode_object_retire(payload, sizeof(payload), &retire) !=
      QLINQ_WIRE_OK)
    return false;
  if (transport_stream_has_retained_frame(conn->stream, type, payload,
                                          sizeof(payload)))
    return true;
  return transport_stream_can_accept(
             conn->stream, QLINQ_WIRE_FRAME_HEADER_SIZE + sizeof(payload),
             false) &&
         transport_stream_write_frame(conn->stream, type, payload,
                                      sizeof(payload));
}

bool transport_recovery_send_retire(transport_conn_t *conn, uint8_t alias,
                                    uint64_t group_id, uint64_t object_id) {
  return send_retirement(conn, QLINQ_WIRE_OBJECT_RETIRE, alias, group_id,
                         object_id);
}

static transport_group_checkpoint_t *
find_group_checkpoint(transport_object_gap_state_t *state, uint64_t group_id);
static void record_group_checkpoint(transport_object_gap_state_t *state,
                                    uint64_t group_id,
                                    uint64_t final_object_id);

static void record_acked_watermark(transport_object_gap_state_t *state,
                                   uint64_t group_id,
                                   uint64_t final_object_id) {
  if (!state)
    return;
  transport_group_checkpoint_t *gc = find_group_checkpoint(state, group_id);
  if (!gc) {
    record_group_checkpoint(state, group_id, final_object_id);
    gc = find_group_checkpoint(state, group_id);
  }
  if (gc && (!gc->acked_initialized || final_object_id > gc->acked_object_id)) {
    gc->acked_initialized = true;
    gc->acked_object_id = final_object_id;
  }
  if (!state->acked_initialized || group_id > state->acked_group_id ||
      (group_id == state->acked_group_id &&
       final_object_id > state->acked_object_id)) {
    state->acked_initialized = true;
    state->acked_group_id = group_id;
    state->acked_object_id = final_object_id;
  }
}

static bool send_checkpoint_ack(transport_conn_t *conn, uint8_t alias,
                                uint64_t group_id, uint64_t final_object_id) {
  if (!conn ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0 ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  if (!transport_stream_write_track_checkpoint_ack_frame(
          conn->stream, alias, group_id, final_object_id))
    return false;
  conn->transport->stats.ep.recovery_checkpoint_acks_sent++;
  record_acked_watermark(transport_object_gap(conn, alias), group_id,
                         final_object_id);
  return true;
}

static bool send_or_defer_checkpoint_ack(transport_conn_t *conn, uint8_t alias,
                                         uint64_t group_id,
                                         uint64_t final_object_id) {
  if (!conn ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0 ||
      !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  if (!state)
    return false;
  if (!transport_stream_can_accept(conn->stream,
                                   QLINQ_WIRE_FRAME_HEADER_SIZE +
                                       QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
                                   false)) {
    if (!state->ack_pending || group_id > state->pending_ack_group_id ||
        (group_id == state->pending_ack_group_id &&
         final_object_id >= state->pending_ack_object_id)) {
      state->ack_pending = true;
      state->pending_ack_group_id = group_id;
      state->pending_ack_object_id = final_object_id;
    }
    record_acked_watermark(state, group_id, final_object_id);
    return true;
  }
  if (!send_checkpoint_ack(conn, alias, group_id, final_object_id))
    return false;
  if (state->ack_pending && state->pending_ack_group_id == group_id &&
      state->pending_ack_object_id <= final_object_id)
    state->ack_pending = false;
  return true;
}

static transport_recovery_window_t *
find_recovery_window(transport_object_gap_state_t *state, uint64_t group_id,
                     uint64_t first_object_id, uint64_t final_object_id) {
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id &&
        window->first_object_id == first_object_id &&
        window->final_object_id == final_object_id)
      return window;
  }
  return NULL;
}

static bool
gap_needs_frontier_refill(const transport_object_gap_state_t *state) {
  if (!state)
    return false;
  const transport_group_gap_slot_t *active =
      transport_gap_active_slot_const(state);
  if (active->pending_mask == 0)
    return true;
  const transport_group_gap_slot_t *other =
      &state->groups[(state->active_slot ^ 1U) & 1U];
  return transport_gap_slot_in_use(other) && other->pending_mask == 0;
}

static void retire_recovery_through(transport_conn_t *conn, uint8_t alias,
                                    uint64_t group_id,
                                    uint64_t final_object_id) {
  if (!conn || !conn->transport)
    return;
  transport_t *t = conn->transport;
  transport_object_gap_state_t *gap = transport_object_gap(conn, alias);
  transport_group_gap_slot_t *gslot = transport_gap_find_slot(gap, group_id);
  if (!gslot && gap &&
      !transport_gap_slot_in_use(transport_gap_active_slot(gap)) &&
      transport_gap_active_slot(gap)->group_id == group_id)
    gslot = transport_gap_active_slot(gap);
  if (gslot) {
    if (gslot->frontier_scan_next <= final_object_id &&
        final_object_id < UINT64_MAX)
      gslot->frontier_scan_next = final_object_id + 1U;
    if (gslot->pending_mask != 0 && gslot->pending_base <= final_object_id) {
      uint64_t distance = final_object_id - gslot->pending_base;
      uint32_t covered = distance >= 31U
                             ? UINT32_MAX
                             : (UINT32_C(1) << (uint32_t)(distance + 1U)) - 1U;
      gslot->pending_mask &= ~covered;
    }
  }
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1)) {
    frame_assembler_t *assembler = &conn->receive->assemblers[i];
    if (assembler->total_symbols > 0 && assembler->track_id == alias &&
        assembler->group_id == group_id &&
        assembler->object_id <= final_object_id) {
      transport_release_assembler(t, assembler);
    }
  }
}

static bool acknowledge_completed_recovery_windows(transport_conn_t *conn,
                                                   uint8_t alias) {
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  while (true) {
    transport_recovery_window_t *first = NULL;
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      transport_recovery_window_t *window = &state->recovery_windows[i];
      if (!window->active)
        continue;
      if (first && (window->group_id > first->group_id ||
                    (window->group_id == first->group_id &&
                     window->first_object_id >= first->first_object_id)))
        continue;
      first = window;
    }
    if (!first || first->missing_mask != 0)
      return true;
    uint64_t group_id = first->group_id;
    uint64_t final_object_id = first->final_object_id;
    /* One cumulative ACK covers the completed prefix. Stop at the first
     * incomplete window or different group; never acknowledge across a gap. */
    while (true) {
      transport_recovery_window_t *next = NULL;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        transport_recovery_window_t *window = &state->recovery_windows[i];
        if (!window->active || window->group_id != group_id ||
            window->first_object_id <= final_object_id ||
            (next && window->first_object_id >= next->first_object_id))
          continue;
        next = window;
      }
      if (!next || next->missing_mask != 0 || next->group_id != group_id)
        break;
      final_object_id = next->final_object_id;
    }
    if (!conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate))
      return false;
    /* Keep completed windows until their ACK can be retained. Temporary
     * control pressure must not close the connection or release source data.
     * transport_tick retries independently of the NACK token budget. */
    if (!transport_stream_can_accept(conn->stream,
                                     QLINQ_WIRE_FRAME_HEADER_SIZE +
                                         QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
                                     false))
      return true;
    if (!send_checkpoint_ack(conn, alias, group_id, final_object_id))
      return false;
    retire_recovery_through(conn, alias, group_id, final_object_id);
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      transport_recovery_window_t *window = &state->recovery_windows[i];
      if (window->active && window->group_id == group_id &&
          window->final_object_id <= final_object_id)
        memset(window, 0, sizeof(*window));
    }
  }
}

bool transport_recovery_retire(transport_conn_t *conn, uint8_t alias,
                               uint64_t group_id, uint64_t object_id) {
  moq_track_id_t track;
  if (!conn || transport_subscriptions_find_by_alias(
                   &conn->receive_subscriptions, alias, &track) != 0)
    return false;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  transport_object_gap_state_t *state = &sub_state->object_gap;
  bool terminal = transport_recovery_is_terminal(state, group_id, object_id);
  if (!terminal) {
    /* admit the explicit failed outcome before the cumulative checkpoint ACK */
    if (!send_retirement(conn, QLINQ_WIRE_OBJECT_RETIRE_ACK, alias, group_id,
                         object_id))
      return false;
    sync_gap_group(state, group_id);
    transport_group_gap_slot_t *rslot =
        transport_gap_find_slot(state, group_id);
    if (rslot)
      mark_slot_retired(rslot, object_id);
  }
  transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  /* reconcile stale missing state even for an already terminal object */
  transport_group_gap_slot_t *pslot = transport_gap_find_slot(state, group_id);
  if (pslot && pslot->pending_mask != 0 && object_id >= pslot->pending_base &&
      object_id - pslot->pending_base < 32U)
    pslot->pending_mask &= ~(UINT32_C(1) << (object_id - pslot->pending_base));
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (window->active && window->group_id == group_id &&
        object_id >= window->first_object_id &&
        object_id <= window->final_object_id)
      window->missing_mask &=
          ~(UINT32_C(1) << (object_id - window->first_object_id));
  }
  frame_assembler_t *assembler =
      transport_find_assembler(conn, alias, group_id, object_id);
  if (assembler)
    transport_release_assembler(conn->transport, assembler);
  if (gap_needs_frontier_refill(state))
    transport_recovery_refill_frontier_gaps(conn, alias,
                                            transport_now_ms(conn->transport));
  (void)acknowledge_completed_recovery_windows(conn, alias);
  if (terminal)
    return true;
  transport_event_t event = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                             .conn = conn,
                             .track_id = track,
                             .loss_terminal = true,
                             .object = {.track_id = track,
                                        .group_id = group_id,
                                        .object_id = object_id}};
  conn->transport->stats.ep.fec_objects_lost++;
  transport_emit_event(conn->transport, &event);
  return true;
}

void transport_recovery_flush_acks(transport_conn_t *conn) {
  if (!conn || !conn->authenticated || !conn->stream ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return;
  for (size_t i = 0; i < conn->receive_subscriptions.capacity; i++) {
    const track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
    if (!sub->active ||
        !transport_get_receive_track_profile(conn->transport, &sub->track_id)
             .checkpoint_recovery)
      continue;
    transport_object_gap_state_t *gap = transport_object_gap(conn, sub->alias);
    if (gap && gap->ack_pending &&
        transport_stream_can_accept(conn->stream,
                                    QLINQ_WIRE_FRAME_HEADER_SIZE +
                                        QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
                                    false)) {
      if (send_checkpoint_ack(conn, sub->alias, gap->pending_ack_group_id,
                              gap->pending_ack_object_id))
        gap->ack_pending = false;
    }
    (void)acknowledge_completed_recovery_windows(conn, sub->alias);
  }
}

static transport_group_checkpoint_t *
find_group_checkpoint(transport_object_gap_state_t *state, uint64_t group_id) {
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    if (state->group_checkpoints[i].active &&
        state->group_checkpoints[i].group_id == group_id)
      return &state->group_checkpoints[i];
  }
  return NULL;
}

static void record_group_checkpoint(transport_object_gap_state_t *state,
                                    uint64_t group_id,
                                    uint64_t final_object_id) {
  transport_group_checkpoint_t *existing =
      find_group_checkpoint(state, group_id);
  if (existing) {
    if (final_object_id > existing->last_object_id)
      existing->last_object_id = final_object_id;
    existing->seq = ++state->group_checkpoint_seq;
    return;
  }
  size_t slot = SIZE_MAX;
  size_t lru = 0;
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    if (!state->group_checkpoints[i].active) {
      slot = i;
      break;
    }
    if (state->group_checkpoints[i].seq < state->group_checkpoints[lru].seq)
      lru = i;
  }
  if (slot == SIZE_MAX) {
    slot = lru;
    state->group_checkpoint_evicted = true;
  }
  state->group_checkpoints[slot] =
      (transport_group_checkpoint_t){.active = true,
                                     .group_id = group_id,
                                     .last_object_id = final_object_id,
                                     .seq = ++state->group_checkpoint_seq};
}

static bool receive_recovery_checkpoint(transport_conn_t *conn, uint8_t alias,
                                        uint64_t group_id,
                                        uint64_t first_object_id,
                                        uint64_t final_object_id,
                                        bool acknowledge) {
  if (!conn || first_object_id > final_object_id ||
      final_object_id - first_object_id >= QLINQ_RECOVERY_WINDOW_OBJECTS)
    return false;
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  if (find_recovery_window(state, group_id, first_object_id, final_object_id))
    return true;

  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  transport_group_checkpoint_t *gc = find_group_checkpoint(state, group_id);
  if (state->checkpoint_initialized) {
    if (gc) {
      if (final_object_id <= gc->last_object_id)
        return !acknowledge || send_or_defer_checkpoint_ack(
                                   conn, alias, group_id, final_object_id);
      if (gc->last_object_id == UINT64_MAX ||
          first_object_id != gc->last_object_id + 1U)
        return false;
    } else if (group_id == state->checkpoint_group_id) {
      if (final_object_id <= state->last_checkpoint_object_id)
        return !acknowledge || send_or_defer_checkpoint_ack(
                                   conn, alias, group_id, final_object_id);
      if (state->last_checkpoint_object_id == UINT64_MAX ||
          first_object_id != state->last_checkpoint_object_id + 1U)
        return false;
    } else if (group_id > state->checkpoint_group_id) {
      if (first_object_id != 0)
        return false;
    } else if (!state->group_checkpoint_evicted && first_object_id != 0) {
      return false;
    }
    if (sub_state && sub_state->dedup.initialized &&
        group_id < sub_state->dedup.min_active_group_id) {
      record_group_checkpoint(state, group_id, final_object_id);
      return !acknowledge || send_or_defer_checkpoint_ack(conn, alias, group_id,
                                                          final_object_id);
    }
  }

  if (acknowledge)
    (void)acknowledge_completed_recovery_windows(conn, alias);
  transport_recovery_window_t *window = NULL;
  bool extending = false;
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *cand = &state->recovery_windows[i];
    if (cand->active && cand->group_id == group_id &&
        cand->final_object_id + 1U == first_object_id &&
        cand->first_object_id / QLINQ_RECOVERY_WINDOW_OBJECTS ==
            final_object_id / QLINQ_RECOVERY_WINDOW_OBJECTS &&
        final_object_id - cand->first_object_id <
            QLINQ_RECOVERY_WINDOW_OBJECTS) {
      window = cand;
      extending = true;
      break;
    }
  }
  if (!window) {
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      if (!state->recovery_windows[i].active) {
        window = &state->recovery_windows[i];
        break;
      }
    }
  }
  if (!window)
    return false;

  uint32_t base_bit = 0;
  if (!extending) {
    memset(window, 0, sizeof(*window));
    window->group_id = group_id;
    window->first_object_id = first_object_id;
    window->created_at_ms = transport_now_ms(conn->transport);
  } else {
    base_bit = (uint32_t)(first_object_id - window->first_object_id);
  }
  window->final_object_id = final_object_id;
  uint32_t count = (uint32_t)(final_object_id - first_object_id + 1U);
  const transport_group_gap_slot_t *gslot =
      transport_gap_find_slot_const(state, group_id);
  for (uint32_t bit = 0; bit < count; bit++) {
    uint64_t oid = first_object_id + bit;
    uint32_t wbit = base_bit + bit;
    bool already_done = (gslot && gap_slot_is_terminal(gslot, oid)) ||
                        (sub_state && transport_dedup_should_drop(
                                          &sub_state->dedup, group_id, oid));
    if (!already_done)
      window->missing_mask |= UINT32_C(1) << wbit;
  }

  record_group_checkpoint(state, group_id, final_object_id);
  if (!state->checkpoint_initialized ||
      group_id >= state->checkpoint_group_id) {
    state->checkpoint_initialized = true;
    state->checkpoint_group_id = group_id;
    state->last_checkpoint_object_id = final_object_id;
  }
  if (sub_state)
    transport_dedup_note_control_group(&sub_state->dedup, group_id,
                                       final_object_id, !acknowledge);
  window->active = true;
  if (!acknowledge) {
    if (window->missing_mask == 0)
      memset(window, 0, sizeof(*window));
    return true;
  }
  return acknowledge_completed_recovery_windows(conn, alias);
}

void transport_recovery_delivered(transport_conn_t *conn, uint8_t alias,
                                  uint64_t group_id, uint64_t object_id) {
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (sub_state)
    transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  transport_object_gap_state_t *state = transport_object_gap(conn, alias);
  transport_group_gap_slot_t *gslot = sync_gap_group(state, group_id);
  if (gslot) {
    mark_slot_delivered(gslot, object_id);
    if (gslot->pending_mask != 0 && object_id >= gslot->pending_base &&
        object_id - gslot->pending_base < 32U)
      gslot->pending_mask &=
          ~(UINT32_C(1) << (object_id - gslot->pending_base));
  }
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    transport_recovery_window_t *window = &state->recovery_windows[i];
    if (!window->active || window->group_id != group_id ||
        object_id < window->first_object_id ||
        object_id > window->final_object_id)
      continue;
    window->missing_mask &=
        ~(1U << (uint32_t)(object_id - window->first_object_id));
  }
  if (gap_needs_frontier_refill(state) && conn && conn->transport)
    transport_recovery_refill_frontier_gaps(conn, alias,
                                            transport_now_ms(conn->transport));
  (void)acknowledge_completed_recovery_windows(conn, alias);
}

static bool queue_missing_objects(transport_group_gap_slot_t *slot,
                                  int64_t now_ms, uint64_t group_id,
                                  uint64_t first_missing,
                                  uint64_t missing_count) {
  if (!slot || missing_count == 0)
    return true;
  if (missing_count > 32)
    return false;
  if (slot->pending_mask == 0) {
    slot->pending_base = first_missing;

    slot->pending_cursor = 0;
    slot->detected_at_ms = now_ms;
    slot->first_missing_at_ms = now_ms;
    slot->group_id = group_id;
  }
  if (first_missing < slot->pending_base ||
      first_missing - slot->pending_base >= 32)
    return false;
  uint32_t offset = (uint32_t)(first_missing - slot->pending_base);
  uint32_t available = 32 - offset;
  uint32_t count =
      missing_count < available ? (uint32_t)missing_count : available;
  for (uint32_t bit = 0; bit < count; bit++) {
    uint64_t object_id = first_missing + bit;
    if (!gap_slot_is_terminal(slot, object_id))
      slot->pending_mask |= UINT32_C(1) << (offset + bit);
  }
  return count == missing_count;
}

static void observe_at_slot(transport_group_gap_slot_t *slot, int64_t now_ms,
                            uint64_t group_id, uint64_t object_id) {
  if (!slot->seen_initialized) {
    slot->seen_initialized = true;
    slot->last_seen = object_id;
  } else if (object_id > slot->last_seen) {
    if (object_id - slot->last_seen > 1) {
      uint64_t first_missing = slot->last_seen + 1;
      uint64_t missing_count = object_id - first_missing;
      (void)queue_missing_objects(slot, now_ms, group_id, first_missing,
                                  missing_count);
    }
    slot->last_seen = object_id;
  } else if (slot->pending_mask != 0 && object_id >= slot->pending_base &&
             object_id - slot->pending_base < 32) {
    slot->pending_mask &= ~(1U << (object_id - slot->pending_base));
  }
}

void transport_recovery_observe_at(transport_object_gap_state_t *gap,
                                   int64_t now_ms, uint64_t group_id,
                                   uint64_t object_id) {
  transport_group_gap_slot_t *slot = sync_gap_group(gap, group_id);
  if (slot)
    observe_at_slot(slot, now_ms, group_id, object_id);
}

static void observe_frontier_slot(const transport_object_gap_state_t *gap,
                                  transport_group_gap_slot_t *slot,
                                  int64_t now_ms, uint64_t group_id,
                                  uint64_t object_id,
                                  bool has_active_assembler) {
  for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
    const transport_recovery_window_t *w = &gap->recovery_windows[i];
    if (w->active && w->group_id == group_id &&
        object_id >= w->first_object_id && object_id <= w->final_object_id)
      return;
  }
  if (!has_active_assembler) {
    if (!slot->frontier_seen_initialized ||
        object_id > slot->max_frontier_object_id) {
      slot->frontier_seen_initialized = true;
      slot->max_frontier_object_id = object_id;
    }
  } else if (object_id > 0) {
    uint64_t prev_oid = object_id - 1U;
    if (!slot->frontier_seen_initialized ||
        prev_oid > slot->max_frontier_object_id) {
      slot->frontier_seen_initialized = true;
      slot->max_frontier_object_id = prev_oid;
    }
  }
  uint64_t first_missing = slot->seen_initialized ? slot->last_seen + 1U : 0U;
  uint64_t end_excl = has_active_assembler ? object_id : (object_id + 1U);
  if (end_excl <= first_missing) {
    if (!has_active_assembler && !gap_slot_is_terminal(slot, object_id)) {
      if (!queue_missing_objects(slot, now_ms, group_id, object_id, 1U) &&
          slot->frontier_unqueued_since_ms == 0)
        slot->frontier_unqueued_since_ms = now_ms;
    }
    return;
  }
  uint64_t missing_count = end_excl - first_missing;
  if (missing_count > 0 && missing_count <= 32U) {
    if (!queue_missing_objects(slot, now_ms, group_id, first_missing,
                               missing_count) &&
        slot->frontier_unqueued_since_ms == 0)
      slot->frontier_unqueued_since_ms = now_ms;
  } else if (missing_count > 32U && slot->frontier_unqueued_since_ms == 0) {
    slot->frontier_unqueued_since_ms = now_ms;
  }
}

void transport_recovery_observe_frontier(transport_object_gap_state_t *gap,
                                         int64_t now_ms, uint64_t group_id,
                                         uint64_t object_id,
                                         bool has_active_assembler) {
  transport_group_gap_slot_t *slot = sync_gap_group(gap, group_id);
  if (slot)
    observe_frontier_slot(gap, slot, now_ms, group_id, object_id,
                          has_active_assembler);
}

static void
refill_single_frontier_gap_slot(transport_conn_t *conn, uint8_t alias,
                                transport_subscription_state_t *sub_state,
                                transport_group_gap_slot_t *gslot,
                                int64_t now_ms) {
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  if (gslot->group_id < sub_state->dedup.min_active_group_id) {
    gslot->pending_mask = 0;
    gslot->frontier_seen_initialized = false;
    return;
  }
  if (gslot->pending_mask != 0 && gslot->frontier_seen_initialized &&
      gslot->max_frontier_object_id >= gslot->pending_base &&
      gslot->max_frontier_object_id - gslot->pending_base >= 32U) {
    for (uint32_t bit = 0; bit < 32U; bit++) {
      if ((gslot->pending_mask & (UINT32_C(1) << bit)) == 0)
        continue;
      uint64_t oid = gslot->pending_base + bit;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        const transport_recovery_window_t *w = &gap->recovery_windows[i];
        if (w->active && w->group_id == gslot->group_id &&
            oid >= w->first_object_id && oid <= w->final_object_id) {
          gslot->pending_mask &= ~(UINT32_C(1) << bit);
          break;
        }
      }
    }
  }
  if (gslot->pending_mask != 0 || !gslot->frontier_seen_initialized)
    return;
  uint64_t cur = gslot->frontier_scan_next;
  if (gap->baseline_initialized && gap->baseline_group_id == gslot->group_id &&
      cur <= gap->baseline_object_id && gap->baseline_object_id < UINT64_MAX)
    cur = gap->baseline_object_id + 1U;
  if (gap->acked_initialized && gap->acked_group_id == gslot->group_id &&
      cur <= gap->acked_object_id && gap->acked_object_id < UINT64_MAX)
    cur = gap->acked_object_id + 1U;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(&sub_state->dedup, gslot->group_id);
  if (gh && gh->object_initialized &&
      gh->max_object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
    uint64_t floor_oid =
        gh->max_object_id - QLINQ_RECOVERY_HISTORY_OBJECTS + 1U;
    if (cur < floor_oid)
      cur = floor_oid;
  }
  while (cur <= gslot->max_frontier_object_id) {
    const transport_recovery_window_t *covering_win = NULL;
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w = &gap->recovery_windows[i];
      if (w->active && w->group_id == gslot->group_id &&
          cur >= w->first_object_id && cur <= w->final_object_id) {
        covering_win = w;
        break;
      }
    }
    if (covering_win) {
      if (covering_win->final_object_id == UINT64_MAX) {
        gslot->frontier_scan_next = UINT64_MAX;
        return;
      }
      cur = covering_win->final_object_id + 1U;
      continue;
    }
    if (gap_slot_is_terminal(gslot, cur) ||
        transport_dedup_should_drop(&sub_state->dedup, gslot->group_id, cur) ||
        transport_find_assembler(conn, alias, gslot->group_id, cur) != NULL) {
      if (cur == UINT64_MAX)
        return;
      cur++;
      continue;
    }
    gslot->frontier_scan_next = cur;
    int64_t origin_ms = gslot->frontier_unqueued_since_ms != 0
                            ? gslot->frontier_unqueued_since_ms
                            : now_ms;
    uint64_t max_end = gslot->max_frontier_object_id;
    if (max_end - cur >= 32U)
      max_end = cur + 31U;
    gslot->pending_base = cur;

    gslot->pending_cursor = 0;
    gslot->detected_at_ms = origin_ms;
    gslot->first_missing_at_ms = origin_ms;
    for (uint64_t oid = cur; oid <= max_end; oid++) {
      bool in_win = false;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        const transport_recovery_window_t *w = &gap->recovery_windows[i];
        if (w->active && w->group_id == gslot->group_id &&
            oid >= w->first_object_id && oid <= w->final_object_id) {
          in_win = true;
          break;
        }
      }
      if (!in_win && !gap_slot_is_terminal(gslot, oid) &&
          !transport_dedup_should_drop(&sub_state->dedup, gslot->group_id,
                                       oid) &&
          transport_find_assembler(conn, alias, gslot->group_id, oid) == NULL) {
        gslot->pending_mask |= UINT32_C(1) << (uint32_t)(oid - cur);
      }
      if (oid == UINT64_MAX)
        break;
    }
    if (gslot->max_frontier_object_id <= max_end)
      gslot->frontier_unqueued_since_ms = 0;

    return;
  }
  gslot->frontier_scan_next = cur;
  gslot->frontier_unqueued_since_ms = 0;
}

void transport_recovery_refill_frontier_gaps(transport_conn_t *conn,
                                             uint8_t alias, int64_t now_ms) {
  if (!conn)
    return;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  if (!sub_state)
    return;
  transport_object_gap_state_t *gap = &sub_state->object_gap;
  for (uint8_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
    uint8_t idx = (gap->active_slot ^ 1U ^ pass) & 1U;
    if (pass == 0 && !transport_gap_slot_in_use(&gap->groups[idx]))
      continue;
    refill_single_frontier_gap_slot(conn, alias, sub_state, &gap->groups[idx],
                                    now_ms);
  }
}

const char *
transport_recovery_checkpoint(transport_conn_t *conn,
                              const qlinq_wire_track_checkpoint_t *checkpoint) {
  if ((checkpoint->flags & QLINQ_WIRE_CHECKPOINT_BASELINE) != 0) {
    transport_object_gap_state_t *gap =
        transport_object_gap(conn, checkpoint->alias);
    if (checkpoint->first_object_id != checkpoint->final_object_id ||
        (gap->checkpoint_initialized &&
         (checkpoint->group_id < gap->checkpoint_group_id ||
          (checkpoint->group_id == gap->checkpoint_group_id &&
           checkpoint->final_object_id < gap->last_checkpoint_object_id))) ||
        !send_or_defer_checkpoint_ack(conn, checkpoint->alias,
                                      checkpoint->group_id,
                                      checkpoint->final_object_id))
      return "protocol error: invalid recovery baseline";
    gap->checkpoint_initialized = true;
    gap->checkpoint_group_id = checkpoint->group_id;
    gap->last_checkpoint_object_id = checkpoint->final_object_id;
    record_group_checkpoint(gap, checkpoint->group_id,
                            checkpoint->final_object_id);
    gap->baseline_initialized = true;
    gap->baseline_group_id = checkpoint->group_id;
    gap->baseline_object_id = checkpoint->final_object_id;
    transport_group_gap_slot_t *active = transport_gap_active_slot(gap);
    if (active->group_id == checkpoint->group_id &&
        active->frontier_scan_next <= checkpoint->final_object_id &&
        checkpoint->final_object_id < UINT64_MAX)
      active->frontier_scan_next = checkpoint->final_object_id + 1U;
    transport_group_gap_slot_t *prev =
        &gap->groups[(gap->active_slot ^ 1U) & 1U];
    if (transport_gap_slot_in_use(prev)) {
      if (checkpoint->group_id > prev->group_id) {
        memset(prev, 0, sizeof(*prev));
      } else if (prev->group_id == checkpoint->group_id &&
                 prev->frontier_scan_next <= checkpoint->final_object_id &&
                 checkpoint->final_object_id < UINT64_MAX) {
        prev->frontier_scan_next = checkpoint->final_object_id + 1U;
      }
    }
    transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
        &conn->receive_subscriptions, checkpoint->alias);
    if (sub_st)
      transport_dedup_note_control_group(&sub_st->dedup, checkpoint->group_id,
                                         checkpoint->final_object_id, false);
  } else if (!receive_recovery_checkpoint(conn, checkpoint->alias,
                                          checkpoint->group_id,
                                          checkpoint->first_object_id,
                                          checkpoint->final_object_id, true)) {
    return "protocol error: invalid recovery checkpoint window";
  }
  return NULL;
}

const char *transport_recovery_finish(transport_conn_t *conn,
                                      const qlinq_wire_track_end_t *end) {
  transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, end->alias);
  if (sub_st)
    transport_dedup_note_control_group(&sub_st->dedup, end->group_id,
                                       end->final_object_id, true);
  transport_object_gap_state_t *gap = transport_object_gap(conn, end->alias);
  bool acknowledge =
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) != 0;
  uint64_t first_object_id;
  if (acknowledge && gap->checkpoint_initialized) {
    if (end->group_id == gap->checkpoint_group_id &&
        end->final_object_id <= gap->last_checkpoint_object_id) {
      bool outstanding = false;
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++)
        outstanding |= gap->recovery_windows[i].active;
      if (!outstanding) {
        if (!send_or_defer_checkpoint_ack(conn, end->alias, end->group_id,
                                          end->final_object_id))
          return "protocol error: completion ACK failed";
        retire_recovery_through(conn, end->alias, end->group_id,
                                end->final_object_id);
      }
      return NULL;
    }
    first_object_id = end->group_id > gap->checkpoint_group_id
                          ? 0
                          : gap->last_checkpoint_object_id + 1U;
  } else {
    first_object_id =
        end->final_object_id >= 31 ? end->final_object_id - 31 : 0;
  }
  if (!receive_recovery_checkpoint(conn, end->alias, end->group_id,
                                   first_object_id, end->final_object_id,
                                   acknowledge))
    return "protocol error: invalid track completion window";
  return NULL;
}

bool transport_recovery_send_nack(transport_conn_t *conn, uint8_t alias,
                                  uint64_t group_id, uint64_t object_id,
                                  const uint16_t *missing, uint16_t count,
                                  bool whole_object) {
  if (!conn || !conn->stream ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return false;

  if (count > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return false;
  moq_track_id_t track_id;
  if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions, alias,
                                            &track_id) != 0)
    return false;
  if (!transport_get_receive_track_profile(conn->transport, &track_id)
           .reactive_repair)
    return false;
  bool rateless =
      transport_get_effective_repair_mode(conn->transport, conn, &track_id) ==
      QLINQ_REPAIR_RATELESS;
  if (rateless ? (!whole_object && (count == 0 || missing != NULL))
               : (!whole_object && (count == 0 || missing == NULL)))
    return false;
  uint8_t buf[20U + 2U * QLINQ_WIRE_MAX_NACK_SYMBOLS];

  size_t written = 0;
  bool sent = false;
  uint8_t flags = whole_object ? QLINQ_WIRE_NACK_WHOLE_OBJECT : 0;
  if (rateless)
    flags |= QLINQ_WIRE_NACK_RATELESS;
  if (qlinq_wire_encode_nack(buf, sizeof(buf), alias, flags, group_id,
                             object_id, missing, count,
                             &written) == QLINQ_WIRE_OK) {
    if (transport_stream_has_retained_frame(conn->stream, QLINQ_WIRE_NACK, buf,
                                            written)) {
      /* QUIC owns retransmission until this exact request is released. A
       * later application retry can recover a lost repair response. */
      conn->transport->stats.ep.repair_requests_coalesced++;
      sent = true;
    } else if (!transport_stream_can_accept(
                   conn->stream, QLINQ_WIRE_FRAME_HEADER_SIZE + written,
                   true)) {
      /* Recovery timers retain the missing objects and retry after pressure
       * clears. Preserve essential control capacity without spending tokens. */
      conn->transport->stats.ep.repair_requests_deferred++;
    } else if (transport_repair_limiter_wait_ms(
                   &conn->nack_request_limiter,
                   conn->transport->limits.max_repair_requests_per_second,
                   transport_now_ms(conn->transport)) != 0 ||
               transport_repair_limiter_wait_ms(
                   &conn->transport->aggregate_nack_limiter,
                   conn->transport->limits
                       .max_aggregate_nack_requests_per_second,
                   transport_now_ms(conn->transport)) != 0) {
      conn->transport->stats.ep.repair_requests_deferred++;
    } else if (transport_stream_write_frame(conn->stream, QLINQ_WIRE_NACK, buf,
                                            written)) {
      int64_t admitted_at_ms = transport_now_ms(conn->transport);
      (void)transport_repair_limiter_take(
          &conn->nack_request_limiter,
          conn->transport->limits.max_repair_requests_per_second,
          admitted_at_ms);
      (void)transport_repair_limiter_take(
          &conn->transport->aggregate_nack_limiter,
          conn->transport->limits.max_aggregate_nack_requests_per_second,
          admitted_at_ms);
      conn->transport->stats.ep.repair_requests_sent++;
      if (rateless)
        conn->transport->stats.ep.repair_rateless_requests_sent++;
      else
        conn->transport->stats.ep.repair_indexed_requests_sent++;
      if (whole_object)
        conn->transport->stats.ep.repair_whole_object_requests_sent++;
      sent = true;
    }
  }

  return sent;
}

/* bound both idle gaps between symbols and total incomplete lifetime */
static int64_t assembler_deadline_ms(const transport_t *t,
                                     const frame_assembler_t *assembler) {
  int64_t idle_timeout = (int64_t)t->fec_assembler_timeout_ms;
  int64_t max_age =
      idle_timeout > INT64_MAX / (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR
          ? INT64_MAX
          : idle_timeout * (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR;
  if (assembler->owner) {
    moq_track_id_t resolved_track;
    if (transport_subscriptions_find_by_alias(
            &assembler->owner->receive_subscriptions, assembler->track_id,
            &resolved_track) == 0) {
      transport_track_profile_t profile =
          transport_get_receive_track_profile(t, &resolved_track);
      if (profile.policy.enabled && profile.policy.max_object_age_ms != 0)
        max_age = (int64_t)profile.policy.max_object_age_ms;
    }
  }
  int64_t idle_expires =
      assembler->last_activity_time_ms > INT64_MAX - idle_timeout
          ? INT64_MAX
          : assembler->last_activity_time_ms + idle_timeout;
  int64_t age_expires = assembler->first_symbol_time_ms > INT64_MAX - max_age
                            ? INT64_MAX
                            : assembler->first_symbol_time_ms + max_age;
  return idle_expires < age_expires ? idle_expires : age_expires;
}

static bool retirement_due(const transport_track_profile_t *profile,
                           int64_t first_ms, int64_t now_ms) {
  return (!profile->reactive_repair &&
          now_ms - first_ms >= QLINQ_FEC_NACK_DELAY_MS) ||
         (profile->policy.max_object_age_ms != 0 &&
          now_ms - first_ms >= profile->policy.max_object_age_ms);
}

static bool recovery_subscription_current(transport_conn_t *conn, uint8_t alias,
                                          uint64_t generation) {
  transport_subscription_state_t *state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  return state && state->generation == generation;
}

static void retire_due_objects(transport_conn_t *conn, int64_t now_ms,
                               size_t *budget) {
  if (!(conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT))
    return;
  for (size_t i = 0; i < conn->receive_subscriptions.capacity && *budget; i++) {
    const track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
    if (!sub->active)
      continue;
    transport_track_profile_t profile =
        transport_get_receive_track_profile(conn->transport, &sub->track_id);
    if (!profile.checkpoint_recovery)
      continue;
    uint8_t alias = sub->alias;
    transport_subscription_state_t *state =
        transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
    uint64_t generation = state->generation;
    transport_object_gap_state_t *gap = &state->object_gap;
    for (size_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
      transport_group_gap_slot_t *gslot =
          &gap->groups[(gap->active_slot ^ 1U ^ pass) & 1U];
      while (*budget && gslot->pending_mask &&
             retirement_due(&profile, gslot->first_missing_at_ms, now_ms)) {
        /* A terminal notification can refill this slot with another gap.
         * Re-evaluate the current base and age after each retirement. */
        unsigned bit = (unsigned)__builtin_ctz(gslot->pending_mask);
        if (!transport_recovery_retire(conn, alias, gslot->group_id,
                                       gslot->pending_base + bit))
          return;
        --*budget;
        if (!recovery_subscription_current(conn, alias, generation))
          return;
      }
    }
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS && *budget; j++) {
      transport_recovery_window_t *window = &gap->recovery_windows[j];
      while (*budget && window->active && window->missing_mask &&
             retirement_due(&profile, window->created_at_ms, now_ms)) {
        unsigned bit = (unsigned)__builtin_ctz(window->missing_mask);
        if (!transport_recovery_retire(conn, alias, window->group_id,
                                       window->first_object_id + bit))
          return;
        --*budget;
        if (!recovery_subscription_current(conn, alias, generation))
          return;
      }
    }
  }
}

void transport_recovery_tick(transport_t *t, int64_t now_nack_ms) {
  /* Expiration releases memory and reports loss even when the receiver-wide
   * NACK budget is exhausted. It must not be gated by request admission. */
  size_t active_conns = transport_connection_count(t);
  size_t retirement_budget = 32;
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    transport_recovery_flush_acks(conn);
    retire_due_objects(conn, now_nack_ms, &retirement_budget);
    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      frame_assembler_t *asm_slot = &conn->receive->assemblers[i];
      if (asm_slot->total_symbols == 0)
        continue;
      if (now_nack_ms >= assembler_deadline_ms(t, asm_slot)) {
        uint8_t expired_alias = asm_slot->track_id;
        uint64_t expired_group = asm_slot->group_id;
        uint64_t expired_object = asm_slot->object_id;
        moq_track_id_t resolved_track;
        if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                                  expired_alias,
                                                  &resolved_track) == 0) {
          transport_track_profile_t profile =
              transport_get_receive_track_profile(t, &resolved_track);
          if (profile.checkpoint_recovery &&
              retirement_due(&profile, asm_slot->first_symbol_time_ms,
                             now_nack_ms) &&
              (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) !=
                  0) {
            (void)transport_recovery_retire(conn, expired_alias, expired_group,
                                            expired_object);
            continue;
          }
          bool terminal = !profile.checkpoint_recovery ||
                          (!profile.reactive_repair &&
                           (conn->peer_capabilities &
                            QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) == 0);
          transport_subscription_state_t *sub_st =
              transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                expired_alias);
          uint64_t disp_group = 0, disp_object = 0;
          bool displaced = false;
          if (sub_st) {
            if (terminal)
              transport_dedup_mark_terminal(&sub_st->dedup, expired_group,
                                            expired_object);
            else
              displaced = transport_dedup_save_partial(
                  &sub_st->dedup, expired_group, expired_object,
                  asm_slot->delivered_mask, asm_slot->total_symbols,
                  &disp_group, &disp_object);
          }
          transport_release_assembler(t, asm_slot);
          if (displaced && profile.checkpoint_recovery) {
            uint64_t gen = sub_st ? sub_st->generation : 0;
            (void)transport_recovery_retire(conn, expired_alias, disp_group,
                                            disp_object);
            if (!recovery_subscription_current(conn, expired_alias, gen))
              continue;
          }
          transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                                  .conn = conn,
                                  .track_id = resolved_track,
                                  .loss_terminal = terminal,
                                  .object = {.track_id = resolved_track,
                                             .group_id = expired_group,
                                             .object_id = expired_object}};
          t->stats.ep.fec_objects_lost++;
          transport_emit_event(t, &ev);
        } else {
          transport_release_assembler(t, asm_slot);
        }
        continue;
      }
    }
  }

  /* Bound aggregate feedback and rotate the starting peer after admission.
   * Skip the more expensive alias/repair scans while no token is available. */
  size_t object_nack_budget = 32;
  uint64_t aggregate_wait = transport_repair_limiter_wait_ms(
      &t->aggregate_nack_limiter,
      t->limits.max_aggregate_nack_requests_per_second, now_nack_ms);
  if (aggregate_wait != 0)
    goto aggregate_nack_exhausted;
  t->aggregate_nack_retry_at_ms = 0;
  size_t recovery_start =
      active_conns == 0 ? 0 : t->recovery_conn_cursor % active_conns;
  for (size_t offset = 0; offset < active_conns; offset++) {
    size_t c = (recovery_start + offset) % active_conns;
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;

    for (size_t slot = 0;
         slot < conn->receive_subscriptions.capacity && object_nack_budget > 0;
         slot++) {
      const track_subscription_t *sub =
          &conn->receive_subscriptions.entries[slot];
      /* object gaps and checkpoint windows exist only for rateless data */
      transport_track_profile_t profile =
          transport_get_receive_track_profile(t, &sub->track_id);
      if (!sub->active || !profile.checkpoint_recovery)
        continue;
      uint8_t alias = sub->alias;
      uint64_t generation =
          transport_subscriptions_get_state(&conn->receive_subscriptions, alias)
              ->generation;
      transport_object_gap_state_t *gap = transport_object_gap(conn, alias);
      if (!gap)
        continue;
      for (size_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
        transport_group_gap_slot_t *gslot =
            &gap->groups[(gap->active_slot ^ 1U ^ pass) & 1U];
        if (gslot->pending_mask != 0 &&
            now_nack_ms - gslot->detected_at_ms >= QLINQ_FEC_NACK_DELAY_MS) {
          int64_t idle_timeout = (int64_t)t->fec_assembler_timeout_ms;
          int64_t default_max_age =
              idle_timeout >
                      INT64_MAX / (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR
                  ? INT64_MAX
                  : idle_timeout * (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR;
          int64_t gap_max_age =
              profile.policy.enabled && profile.policy.max_object_age_ms != 0
                  ? (int64_t)profile.policy.max_object_age_ms
                  : default_max_age;
          if ((conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) ==
                  0 &&
              now_nack_ms - gslot->first_missing_at_ms >= gap_max_age) {
            /* expire stale uncheckpointed gap bits when peer lacks retirement
             */
            gslot->pending_mask = 0;
            gslot->pending_cursor = 0;
          }
          uint32_t first_bit = gslot->pending_cursor % 32U;
          bool completed_pass = true;
          bool sent_any = false;
          for (uint32_t attempt = 0; attempt < 32; attempt++) {
            uint32_t bit = (first_bit + attempt) % 32U;
            if ((gslot->pending_mask & (1U << bit)) == 0)
              continue;
            if (object_nack_budget == 0) {
              completed_pass = false;
              break;
            }
            const transport_subscription_state_t *cur_sub =
                transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                  alias);
            bool dedup_done = cur_sub && transport_dedup_should_drop(
                                             &cur_sub->dedup, gslot->group_id,
                                             gslot->pending_base + bit);
            if (dedup_done || !profile.reactive_repair ||
                (profile.policy.max_object_age_ms != 0 &&
                 now_nack_ms - gslot->first_missing_at_ms >=
                     profile.policy.max_object_age_ms)) {
              uint64_t base = gslot->pending_base;
              uint64_t group = gslot->group_id;
              if (transport_recovery_retire(conn, alias, gslot->group_id,
                                            gslot->pending_base + bit))
                object_nack_budget--;
              if (!recovery_subscription_current(conn, alias, generation))
                goto next_receive_subscription;
              if (gslot->group_id != group || gslot->pending_base != base) {
                completed_pass = false;
                break;
              }
              continue;
            }
            aggregate_wait = transport_repair_limiter_wait_ms(
                &t->aggregate_nack_limiter,
                t->limits.max_aggregate_nack_requests_per_second, now_nack_ms);
            if (aggregate_wait != 0)
              goto aggregate_nack_exhausted;
            if (transport_recovery_send_nack(
                    conn, (uint8_t)alias, gslot->group_id,
                    gslot->pending_base + bit, NULL, 0, true)) {
              gslot->pending_cursor = (uint8_t)((bit + 1U) % 32U);
              sent_any = true;
              object_nack_budget--;
              t->recovery_conn_cursor = (c + 1U) % active_conns;
            } else {
              completed_pass = false;
              break;
            }
          }
          if (completed_pass && sent_any)
            gslot->detected_at_ms = now_nack_ms;
        }
      }
      for (size_t window_index = 0;
           window_index < QLINQ_RECOVERY_MAX_WINDOWS && object_nack_budget > 0;
           window_index++) {
        transport_recovery_window_t *window =
            &gap->recovery_windows[window_index];
        int64_t retry_delay = window->last_request_ms == 0
                                  ? QLINQ_FEC_NACK_DELAY_MS
                                  : QLINQ_FEC_COMPLETION_RETRY_MS;
        int64_t reference_ms = window->last_request_ms == 0
                                   ? window->created_at_ms
                                   : window->last_request_ms;
        if (!window->active || window->missing_mask == 0 ||
            now_nack_ms - reference_ms < retry_delay)
          continue;
        /* Pipeline distinct missing objects within the existing tick, token
         * and control-queue budgets. One request per retry interval adds
         * 500 ms between requests for a burst of lost objects. Keep the start
         * fixed while the cursor advances after each admitted request. */
        uint32_t first_bit = window->cursor;
        for (uint32_t attempt = 0;
             attempt < QLINQ_RECOVERY_WINDOW_OBJECTS && object_nack_budget > 0;
             attempt++) {
          uint32_t bit = (first_bit + attempt) % QLINQ_RECOVERY_WINDOW_OBJECTS;
          if ((window->missing_mask & (1U << bit)) == 0)
            continue;
          uint64_t object_id = window->first_object_id + bit;
          if (object_id > window->final_object_id)
            continue;
          const transport_subscription_state_t *cur_sub =
              transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                alias);
          bool dedup_done =
              cur_sub && transport_dedup_should_drop(
                             &cur_sub->dedup, window->group_id, object_id);
          if (dedup_done || !profile.reactive_repair ||
              (profile.policy.max_object_age_ms != 0 &&
               now_nack_ms - window->created_at_ms >=
                   profile.policy.max_object_age_ms)) {
            uint64_t group = window->group_id;
            uint64_t base = window->first_object_id;
            if (transport_recovery_retire(conn, alias, window->group_id,
                                          object_id))
              object_nack_budget--;
            if (!recovery_subscription_current(conn, alias, generation))
              goto next_receive_subscription;
            if (!window->active || window->group_id != group ||
                window->first_object_id != base)
              break;
            continue;
          }
          if (transport_find_assembler(conn, alias, window->group_id,
                                       object_id))
            continue;
          aggregate_wait = transport_repair_limiter_wait_ms(
              &t->aggregate_nack_limiter,
              t->limits.max_aggregate_nack_requests_per_second, now_nack_ms);
          if (aggregate_wait != 0)
            goto aggregate_nack_exhausted;
          if (transport_recovery_send_nack(conn, (uint8_t)alias,
                                           window->group_id, object_id, NULL, 0,
                                           true)) {
            window->cursor =
                (uint8_t)((bit + 1U) % QLINQ_RECOVERY_WINDOW_OBJECTS);
            window->last_request_ms = now_nack_ms;
            object_nack_budget--;
            t->recovery_conn_cursor = (c + 1U) % active_conns;
          } else {
            break;
          }
        }
      }
    next_receive_subscription:;
    }

    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      frame_assembler_t *asm_slot = &conn->receive->assemblers[i];
      if (asm_slot->total_symbols == 0)
        continue;

      if (now_nack_ms - asm_slot->first_symbol_time_ms >=
              QLINQ_FEC_NACK_DELAY_MS &&
          (!asm_slot->nack_sent || now_nack_ms - asm_slot->last_nack_time_ms >=
                                       QLINQ_FEC_NACK_DELAY_MS)) {
        moq_track_id_t resolved_track;
        if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                                  asm_slot->track_id,
                                                  &resolved_track) != 0)
          continue;
        transport_track_profile_t profile =
            transport_get_receive_track_profile(t, &resolved_track);
        if (!profile.reactive_repair) {
          if (profile.checkpoint_recovery)
            (void)transport_recovery_retire(conn, asm_slot->track_id,
                                            asm_slot->group_id,
                                            asm_slot->object_id);
          continue; /* reactive repair disabled for this track */
        }
        qlinq_repair_mode_t repair_mode =
            transport_get_effective_repair_mode(t, conn, &resolved_track);
        uint16_t missing_count = 0;
        const uint16_t *missing = NULL;
        uint16_t effective_k = asm_slot->k_known ? asm_slot->data_symbols
                                                 : asm_slot->total_symbols;
        if (repair_mode == QLINQ_REPAIR_RATELESS) {
          if (asm_slot->received_count >= effective_k)
            missing_count = 0;
          else
            missing_count = (uint16_t)(effective_k - asm_slot->received_count);
          if (missing_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
            missing_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
        } else {
          uint16_t scan_bound =
              asm_slot->total_known ? asm_slot->total_symbols : effective_k;
          for (uint16_t s = 0; s < scan_bound; s++) {
            if (!asm_slot->received_mask[s] &&
                missing_count < TRANSPORT_REPAIR_MAX_SYMBOLS) {
              asm_slot->missing_indices[missing_count++] = s;
            }
          }
          missing = asm_slot->missing_indices;
        }
        if (missing_count > 0) {
          aggregate_wait = transport_repair_limiter_wait_ms(
              &t->aggregate_nack_limiter,
              t->limits.max_aggregate_nack_requests_per_second, now_nack_ms);
          if (aggregate_wait != 0)
            goto aggregate_nack_exhausted;
          if (transport_recovery_send_nack(
                  conn, asm_slot->track_id, asm_slot->group_id,
                  asm_slot->object_id, missing, missing_count, false)) {
            asm_slot->nack_sent = true;
            asm_slot->last_nack_time_ms = now_nack_ms;
            t->recovery_conn_cursor = (c + 1U) % active_conns;
          }
        }
      }
    }
  }

  return;

aggregate_nack_exhausted:
  t->aggregate_nack_retry_at_ms =
      aggregate_wait == UINT64_MAX ||
              aggregate_wait > (uint64_t)(INT64_MAX - now_nack_ms)
          ? INT64_MAX
          : now_nack_ms + (int64_t)aggregate_wait;
}

static int64_t add_clamped_ms(int64_t base, int64_t delta) {
  return base > INT64_MAX - delta ? INT64_MAX : base + delta;
}

static int64_t clamp_nack_due(const transport_conn_t *conn, int64_t now,
                              int64_t due, bool nack_stream_ready) {
  if (due > now)
    return due;
  const transport_t *t = conn->transport;
  transport_repair_limiter_t peer = conn->nack_request_limiter;
  transport_repair_limiter_t agg = t->aggregate_nack_limiter;
  uint64_t peer_wait = transport_repair_limiter_wait_ms(
      &peer, t->limits.max_repair_requests_per_second, now);
  uint64_t agg_wait = transport_repair_limiter_wait_ms(
      &agg, t->limits.max_aggregate_nack_requests_per_second, now);
  uint64_t wait = peer_wait > agg_wait ? peer_wait : agg_wait;
  if (wait != 0) {
    return wait == UINT64_MAX || wait > (uint64_t)(INT64_MAX - now)
               ? INT64_MAX
               : now + (int64_t)wait;
  }
  if (!nack_stream_ready)
    return add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
  return due;
}

int64_t transport_recovery_deadline(const transport_conn_t *conn) {
  const transport_t *t = conn->transport;
  int64_t first_timeout = INT64_MAX;
  int64_t now = transport_now_ms(t);
  bool retirement_ready = transport_stream_can_accept(
      conn->stream,
      QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_OBJECT_RETIRE_SIZE, false);
  bool ack_ready = transport_stream_can_accept(
      conn->stream,
      QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
      false);
  bool nack_stream_ready = transport_stream_can_accept(
      conn->stream, QLINQ_WIRE_FRAME_HEADER_SIZE + 20U, true);
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *assembler = &conn->receive->assemblers[i];
    if (assembler->total_symbols == 0)
      continue;
    int64_t expires = assembler_deadline_ms(t, assembler);
    moq_track_id_t track;
    bool has_track =
        transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                              assembler->track_id, &track) == 0;
    transport_track_profile_t profile = {0};
    if (has_track)
      profile = transport_get_receive_track_profile(t, &track);
    if (expires <= now && !retirement_ready && has_track &&
        profile.checkpoint_recovery &&
        retirement_due(&profile, assembler->first_symbol_time_ms, now)) {
      expires = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
    }
    if (expires < first_timeout)
      first_timeout = expires;
    uint16_t effective_k =
        assembler->k_known ? assembler->data_symbols : assembler->total_symbols;
    if (has_track && profile.reactive_repair &&
        assembler->received_count < effective_k) {
      int64_t nack_due =
          add_clamped_ms(assembler->nack_sent ? assembler->last_nack_time_ms
                                              : assembler->first_symbol_time_ms,
                         QLINQ_FEC_NACK_DELAY_MS);
      nack_due = clamp_nack_due(conn, now, nack_due, nack_stream_ready);
      if (nack_due < first_timeout)
        first_timeout = nack_due;
    }
  }
  bool has_retirement_cap =
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) != 0;
  for (size_t i = 0; i < conn->receive_subscriptions.capacity; i++) {
    const track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
    if (!sub->active)
      continue;
    transport_track_profile_t profile =
        transport_get_receive_track_profile(t, &sub->track_id);
    if (!profile.checkpoint_recovery)
      continue;
    const transport_object_gap_state_t *gap =
        transport_object_gap((transport_conn_t *)conn, sub->alias);
    if (!gap)
      continue;

    const transport_recovery_window_t *first_window = NULL;
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
      const transport_recovery_window_t *window = &gap->recovery_windows[j];
      if (!window->active ||
          (first_window &&
           (window->group_id > first_window->group_id ||
            (window->group_id == first_window->group_id &&
             window->first_object_id >= first_window->first_object_id))))
        continue;
      first_window = window;
    }
    if ((gap->ack_pending ||
         (first_window && first_window->missing_mask == 0)) &&
        !ack_ready) {
      int64_t ack_due = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
      if (ack_due < first_timeout)
        first_timeout = ack_due;
    } else if (gap->ack_pending ||
               (first_window && first_window->missing_mask == 0)) {
      if (now < first_timeout)
        first_timeout = now;
    }

    if (profile.reactive_repair) {
      for (size_t pass = 0; pass < QLINQ_GAP_GROUP_SLOTS; pass++) {
        const transport_group_gap_slot_t *gslot =
            &gap->groups[(gap->active_slot ^ 1U ^ pass) & 1U];
        if (gslot->pending_mask != 0) {
          int64_t nack_due =
              add_clamped_ms(gslot->detected_at_ms, QLINQ_FEC_NACK_DELAY_MS);
          nack_due = clamp_nack_due(conn, now, nack_due, nack_stream_ready);
          if (nack_due < first_timeout)
            first_timeout = nack_due;
        }
      }
      for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
        const transport_recovery_window_t *window = &gap->recovery_windows[j];
        if (!window->active || window->missing_mask == 0)
          continue;
        bool needs_whole_nack = false;
        for (uint32_t bit = 0; bit < QLINQ_RECOVERY_WINDOW_OBJECTS; bit++) {
          if ((window->missing_mask & (1U << bit)) == 0)
            continue;
          uint64_t object_id = window->first_object_id + bit;
          if (object_id <= window->final_object_id &&
              !transport_find_assembler((transport_conn_t *)conn, sub->alias,
                                        window->group_id, object_id)) {
            needs_whole_nack = true;
            break;
          }
        }
        if (!needs_whole_nack)
          continue;
        int64_t win_due =
            window->last_request_ms == 0
                ? add_clamped_ms(window->created_at_ms, QLINQ_FEC_NACK_DELAY_MS)
                : add_clamped_ms(window->last_request_ms,
                                 QLINQ_FEC_COMPLETION_RETRY_MS);
        win_due = clamp_nack_due(conn, now, win_due, nack_stream_ready);
        if (win_due < first_timeout)
          first_timeout = win_due;
      }
    }

    if (!has_retirement_cap)
      continue;
    int64_t delay =
        profile.reactive_repair ? INT64_MAX : QLINQ_FEC_NACK_DELAY_MS;
    if (profile.policy.max_object_age_ms &&
        profile.policy.max_object_age_ms < (uint64_t)delay)
      delay = profile.policy.max_object_age_ms;
    if (delay == INT64_MAX)
      continue;
    int64_t first = INT64_MAX;
    for (size_t j = 0; j < QLINQ_GAP_GROUP_SLOTS; j++) {
      const transport_group_gap_slot_t *gslot = &gap->groups[j];
      if (gslot->pending_mask && gslot->first_missing_at_ms < first)
        first = gslot->first_missing_at_ms;
    }
    for (size_t j = 0; j < QLINQ_RECOVERY_MAX_WINDOWS; j++) {
      const transport_recovery_window_t *window = &gap->recovery_windows[j];
      if (window->active && window->missing_mask &&
          window->created_at_ms < first)
        first = window->created_at_ms;
    }
    if (first > INT64_MAX - delay)
      continue;
    int64_t expires = first + delay;
    if (expires <= now && !retirement_ready)
      expires = add_clamped_ms(now, RECOVERY_CONTROL_RETRY_MS);
    if (expires < first_timeout)
      first_timeout = expires;
  }
  return first_timeout;
}
