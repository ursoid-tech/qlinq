#include "transport_recovery.h"

#include "transport_internal.h"

#include <string.h>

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
    transport_shift_terminal_bitmap(gh->terminal_mask, advance);
    /* Object IDs in the live horizon occupy distinct slots. Clear only
     * slots recycled by this advance before updating the high watermark. */
    if (advance >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
      memset(gh->meta, 0, sizeof(gh->meta));
    } else {
      size_t start = (gh->max_object_id + 1U) % QLINQ_RECOVERY_HISTORY_OBJECTS;
      size_t first = QLINQ_RECOVERY_HISTORY_OBJECTS - start;
      if (first > advance)
        first = (size_t)advance;
      memset(gh->meta + start, 0, first * sizeof(*gh->meta));
      memset(gh->meta, 0, (advance - first) * sizeof(*gh->meta));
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
      gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS] =
          (transport_horizon_frontier_t){0};
    }
  }
  if (horizon->partial_active_mask != 0) {
    for (size_t i = 0; i < QLINQ_DEDUP_PARTIAL_SLOTS; i++) {
      if (horizon->partial[i].active &&
          horizon->partial[i].group_id == group_id &&
          horizon->partial[i].object_id == object_id) {
        memset(&horizon->partial[i], 0, sizeof(horizon->partial[i]));
        horizon->partial_active_mask &= ~(UINT64_C(1) << i);
      }
    }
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
      horizon->partial_active_mask |= UINT64_C(1) << idx;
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
  horizon->partial_active_mask &= ~(UINT64_C(1) << slot);
  /* promote displaced partial object to terminal so late repair never
   * re-emits records that were already delivered early */
  transport_dedup_mark_terminal(horizon, old_group, old_object);
  horizon->partial_cursor = (slot + 1U) % QLINQ_DEDUP_PARTIAL_SLOTS;
  horizon->partial[slot].active = true;
  horizon->partial_active_mask |= UINT64_C(1) << slot;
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
  if (!horizon || !delivered_mask || capacity == 0 ||
      horizon->partial_active_mask == 0)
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
  if (!horizon || horizon->partial_active_mask == 0)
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

static void note_frontier_deadline(transport_horizon_frontier_t *meta,
                                   bool unlimited, uint64_t expires_at_ns) {
  if (!meta->has_deadline_info) {
    meta->has_deadline_info = true;
    meta->deadline_unlimited = unlimited;
    meta->expires_at_ns = unlimited ? 0U : expires_at_ns;
  }
}

bool transport_dedup_remember_frontier_ex(transport_dedup_horizon_t *horizon,
                                          uint64_t group_id, uint64_t object_id,
                                          uint16_t final_k, bool group_end,
                                          bool has_deadline_info,
                                          bool deadline_unlimited,
                                          uint64_t expires_at_ns) {
  (void)group_end;
  if (!horizon || final_k == 0 || final_k > QLINQ_WIRE_MAX_NACK_SYMBOLS)
    return false;
  transport_dedup_observe(horizon, group_id, object_id);
  if (transport_dedup_should_drop(horizon, group_id, object_id))
    return true;
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (gh) {
    transport_horizon_frontier_t *meta =
        &gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS];
    if (meta->final_k != 0 && meta->final_k != final_k)
      return false;
    meta->final_k = final_k;
    if (has_deadline_info)
      note_frontier_deadline(meta, deadline_unlimited, expires_at_ns);
  }
  return true;
}

bool transport_dedup_remember_frontier(transport_dedup_horizon_t *horizon,
                                       uint64_t group_id, uint64_t object_id,
                                       uint16_t final_k, bool group_end) {
  return transport_dedup_remember_frontier_ex(
      horizon, group_id, object_id, final_k, group_end, false, false, 0);
}

static const transport_horizon_frontier_t *
lookup_frontier(const transport_dedup_horizon_t *horizon, uint64_t group_id,
                uint64_t object_id) {
  if (!horizon || group_id < horizon->min_active_group_id)
    return NULL;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (!gh || !gh->object_initialized || object_id > gh->max_object_id ||
      gh->max_object_id - object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return NULL;
  return &gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS];
}

uint16_t
transport_dedup_lookup_frontier(const transport_dedup_horizon_t *horizon,
                                uint64_t group_id, uint64_t object_id) {
  const transport_horizon_frontier_t *meta =
      lookup_frontier(horizon, group_id, object_id);
  return meta ? meta->final_k : 0;
}

bool transport_dedup_lookup_frontier_deadline(
    const transport_dedup_horizon_t *horizon, uint64_t group_id,
    uint64_t object_id, bool *out_unlimited, uint64_t *out_expires_ns) {
  const transport_horizon_frontier_t *meta =
      lookup_frontier(horizon, group_id, object_id);
  if (out_unlimited)
    *out_unlimited = meta && meta->deadline_unlimited;
  if (out_expires_ns)
    *out_expires_ns = meta ? meta->expires_at_ns : 0U;
  return meta && meta->has_deadline_info;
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

void transport_dedup_note_deadline(transport_dedup_horizon_t *horizon,
                                   uint64_t group_id, uint64_t object_id,
                                   bool unlimited, uint64_t expires_at_ns) {
  if (!horizon)
    return;
  transport_dedup_observe(horizon, group_id, object_id);
  if (transport_dedup_should_drop(horizon, group_id, object_id))
    return;
  transport_group_horizon_t *gh = get_or_open_group_horizon(horizon, group_id);
  if (gh)
    note_frontier_deadline(
        &gh->meta[object_id % QLINQ_RECOVERY_HISTORY_OBJECTS], unlimited,
        expires_at_ns);
}

uint64_t transport_dedup_group_floor(const transport_dedup_horizon_t *horizon,
                                     uint64_t group_id) {
  if (!horizon)
    return 0;
  const transport_group_horizon_t *gh =
      find_group_horizon_const(horizon, group_id);
  if (gh && gh->object_initialized &&
      gh->max_object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS)
    return gh->max_object_id - QLINQ_RECOVERY_HISTORY_OBJECTS + 1U;
  return 0;
}

bool transport_rx_history_is_terminal(
    const transport_subscription_state_t *sub_state, bool checkpoint_recovery,
    uint64_t group_id, uint64_t object_id) {
  if (!sub_state)
    return false;
  if (transport_dedup_should_drop(&sub_state->dedup, group_id, object_id))
    return true;
  if (checkpoint_recovery && transport_recovery_is_terminal(
                                 &sub_state->object_gap, group_id, object_id))
    return true;
  return false;
}

void transport_rx_history_observe(transport_subscription_state_t *sub_state,
                                  bool checkpoint_recovery, int64_t now_ms,
                                  uint64_t group_id, uint64_t object_id) {
  if (!sub_state)
    return;
  transport_dedup_observe(&sub_state->dedup, group_id, object_id);
  transport_recovery_cancel_frontier_nack(sub_state, group_id, object_id);
  if (checkpoint_recovery) {
    transport_recovery_observe_at(&sub_state->object_gap, now_ms, group_id,
                                  object_id);
    transport_recovery_sync_gap_deadlines(sub_state);
  }
}

bool transport_rx_history_note_frontier(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, uint16_t final_k, bool group_end, bool has_dl_info,
    bool unlimited, uint64_t expires_ns) {
  if (!sub_state)
    return false;
  if (!transport_dedup_remember_frontier_ex(&sub_state->dedup, group_id,
                                            object_id, final_k, group_end,
                                            has_dl_info, unlimited, expires_ns))
    return false;
  if (has_dl_info)
    transport_recovery_note_object_deadline(sub_state, group_id, object_id,
                                            unlimited, expires_ns);
  transport_dedup_note_control_group(&sub_state->dedup, group_id, object_id,
                                     group_end);
  return true;
}

void transport_rx_history_mark_terminal(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  if (!sub_state)
    return;
  transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
}

void transport_rx_history_complete(transport_conn_t *conn, uint64_t sub_id,
                                   bool checkpoint_recovery, uint64_t group_id,
                                   uint64_t object_id) {
  if (!conn)
    return;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, sub_id);
  if (sub_state)
    transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  if (checkpoint_recovery)
    transport_recovery_delivered(conn, sub_id, group_id, object_id);
}

bool transport_rx_history_retire(transport_conn_t *conn, uint64_t sub_id,
                                 uint64_t group_id, uint64_t object_id,
                                 bool note_control_group) {
  if (!conn)
    return false;
  transport_subscription_state_t *sub_state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, sub_id);
  if (sub_state && note_control_group)
    transport_dedup_note_control_group(&sub_state->dedup, group_id, object_id,
                                       false);
  return transport_recovery_retire(conn, sub_id, group_id, object_id);
}

static const track_subscription_t *
rx_history_find_sub(const transport_conn_t *conn, const moq_track_id_t *track,
                    const transport_subscription_state_t **out_state) {
  if (out_state)
    *out_state = NULL;
  if (!conn || !track)
    return NULL;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return NULL;
  if (out_state)
    *out_state = transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                   sub->sub_id);
  return sub;
}

bool transport_rx_history_has_assembler(transport_conn_t *conn,
                                        const moq_track_id_t *track,
                                        uint64_t group_id, uint64_t object_id) {
  const track_subscription_t *sub = rx_history_find_sub(conn, track, NULL);
  if (!sub)
    return false;
  return transport_find_assembler(conn, sub->sub_id, group_id, object_id) !=
         NULL;
}

bool transport_rx_history_object_is_terminal(transport_conn_t *conn,
                                             const moq_track_id_t *track,
                                             uint64_t group_id,
                                             uint64_t object_id) {
  const transport_subscription_state_t *st = NULL;
  const track_subscription_t *sub = rx_history_find_sub(conn, track, &st);
  if (!sub || !st)
    return false;
  if (transport_find_assembler(conn, sub->sub_id, group_id, object_id) != NULL)
    return false;
  return transport_dedup_should_drop(&st->dedup, group_id, object_id);
}

static void note_earliest_group(uint64_t gid, uint64_t floor_gid,
                                uint64_t *best, bool *found) {
  if (gid >= floor_gid && gid < *best) {
    *best = gid;
    *found = true;
  }
}

bool transport_rx_history_earliest_group(const transport_t *t,
                                         const transport_conn_t *conn,
                                         const moq_track_id_t *track,
                                         uint64_t ceiling,
                                         uint64_t *out_group) {
  if (!conn || !track || ceiling == 0)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->sub_id);
  uint64_t floor_gid = 0;
  bool found = false;
  uint64_t best = ceiling;

  if (st && st->object_gap.baseline_initialized) {
    floor_gid = st->object_gap.baseline_group_id;
    note_earliest_group(floor_gid, floor_gid, &best, &found);
  }
  if (t && conn->receive) {
    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      const frame_assembler_t *a = &conn->receive->assemblers[i];
      if (a->total_symbols != 0 && a->track_id == sub->sub_id)
        note_earliest_group(a->group_id, floor_gid, &best, &found);
    }
  }
  if (st) {
    for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
      const transport_group_horizon_t *g = &st->dedup.groups[i];
      if (g->active)
        note_earliest_group(g->group_id, floor_gid, &best, &found);
    }
    if (transport_gap_has_active_windows(&st->object_gap)) {
      for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
        const transport_recovery_window_t *w =
            &st->object_gap.recovery_windows[i];
        if (w->active)
          note_earliest_group(w->group_id, floor_gid, &best, &found);
      }
    }
    for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
      const transport_group_checkpoint_t *gc =
          &st->object_gap.group_checkpoints[i];
      if (gc->active)
        note_earliest_group(gc->group_id, floor_gid, &best, &found);
    }
    if (st->object_gap.checkpoint_initialized)
      note_earliest_group(st->object_gap.checkpoint_group_id, floor_gid, &best,
                          &found);
  }
  if (found && out_group)
    *out_group = best;
  return found;
}

bool transport_rx_history_earliest_object(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track,
                                          uint64_t group_id, uint64_t floor_id,
                                          uint64_t *out_object_id) {
  if (!t || !conn || !conn->receive || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  bool found = false;
  uint64_t best = 0;
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *a = &conn->receive->assemblers[i];
    if (a->total_symbols != 0 && a->track_id == sub->sub_id &&
        a->group_id == group_id && a->object_id >= floor_id &&
        (!found || a->object_id < best)) {
      best = a->object_id;
      found = true;
    }
  }
  if (found && out_object_id)
    *out_object_id = best;
  return found;
}

static bool
rx_history_group_has_pending(const transport_subscription_state_t *sub_state,
                             uint64_t group_id) {
  if (!sub_state)
    return false;
  if (transport_gap_group_has_pending(&sub_state->object_gap, group_id))
    return true;
  if (transport_gap_has_active_windows(&sub_state->object_gap)) {
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w =
          &sub_state->object_gap.recovery_windows[i];
      if (w->active && w->group_id == group_id && w->missing.mask != 0)
        return true;
    }
  }
  return false;
}

static bool rx_history_has_group_assembler(const transport_t *t,
                                           const transport_conn_t *conn,
                                           uint64_t sub_id, uint64_t group_id) {
  if (!t || !conn || !conn->receive)
    return false;
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *a = &conn->receive->assemblers[i];
    if (a->total_symbols != 0 && a->track_id == sub_id &&
        a->group_id == group_id)
      return true;
  }
  return false;
}

bool transport_rx_history_group_status(const transport_conn_t *conn,
                                       const moq_track_id_t *track,
                                       uint64_t group_id, bool *has_max_object,
                                       uint64_t *max_object_id,
                                       bool *group_closed,
                                       uint64_t *final_object_id) {
  const transport_subscription_state_t *st = NULL;
  if (!rx_history_find_sub(conn, track, &st) || !st)
    return false;
  return transport_dedup_group_status(&st->dedup, group_id, has_max_object,
                                      max_object_id, group_closed,
                                      final_object_id);
}

bool transport_rx_history_group_settled(const transport_t *t,
                                        const transport_conn_t *conn,
                                        const moq_track_id_t *track,
                                        uint64_t group_id,
                                        uint64_t next_object_id, bool exhausted,
                                        bool checkpoint_recovery) {
  if (!conn || !track)
    return true;
  const transport_subscription_state_t *st = NULL;
  const track_subscription_t *sub = rx_history_find_sub(conn, track, &st);
  if (!sub || !st)
    return true;
  if (rx_history_has_group_assembler(t, conn, sub->sub_id, group_id))
    return false;

  bool has_max_obj = false;
  uint64_t max_obj = 0;
  bool group_closed = false;
  uint64_t final_obj = 0;
  (void)transport_dedup_group_status(&st->dedup, group_id, &has_max_obj,
                                     &max_obj, &group_closed, &final_obj);
  if (!group_closed || !(exhausted || next_object_id > final_obj) ||
      (has_max_obj && !(exhausted || next_object_id > max_obj)))
    return false;

  if (checkpoint_recovery && rx_history_group_has_pending(st, group_id))
    return false;
  return true;
}

bool transport_rx_history_baseline(const transport_conn_t *conn,
                                   const moq_track_id_t *track,
                                   uint64_t *out_group_id,
                                   uint64_t *out_object_id) {
  const transport_subscription_state_t *st = NULL;
  if (!rx_history_find_sub(conn, track, &st) || !st ||
      !st->object_gap.baseline_initialized)
    return false;
  if (out_group_id)
    *out_group_id = st->object_gap.baseline_group_id;
  if (out_object_id)
    *out_object_id = st->object_gap.baseline_object_id;
  return true;
}

bool transport_rx_history_past_group(const transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     uint64_t target_group) {
  const transport_subscription_state_t *st = NULL;
  if (!rx_history_find_sub(conn, track, &st) || !st)
    return false;
  if (st->object_gap.baseline_initialized &&
      st->object_gap.baseline_group_id >= target_group)
    return true;
  if (st->dedup.control_group_initialized &&
      st->dedup.max_control_group_id >= target_group)
    return true;
  return false;
}

static bool mask32_has_bit_at_or_before(uint32_t mask, uint64_t base,
                                        uint64_t limit) {
  if (mask == 0 || base > limit)
    return false;
  uint64_t diff = limit - base;
  if (diff >= 31U)
    return true;
  uint32_t keep = (UINT32_C(1) << (diff + 1U)) - 1U;
  return (mask & keep) != 0;
}

static bool missing_set_blocks_settlement(uint32_t mask, uint64_t set_group_id,
                                          uint64_t base_object_id,
                                          uint64_t group_id,
                                          uint64_t object_id) {
  return mask != 0 &&
         (set_group_id < group_id ||
          (set_group_id == group_id &&
           mask32_has_bit_at_or_before(mask, base_object_id, object_id)));
}

static bool rx_history_settled_range(const transport_t *t,
                                     const transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     uint64_t group_id, uint64_t object_id,
                                     bool bounded, uint64_t after) {
  if (!t || !conn || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return bounded;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->sub_id);
  if (!st)
    return bounded;
  for (size_t i = 0; i < QLINQ_GAP_GROUP_SLOTS; i++) {
    const transport_group_gap_slot_t *g = &st->object_gap.groups[i];
    if ((!bounded || g->group_id > after) &&
        missing_set_blocks_settlement(g->pending.mask, g->group_id,
                                      g->pending_base, group_id, object_id))
      return false;
  }
  if (transport_gap_has_active_windows(&st->object_gap)) {
    for (size_t w = 0; w < QLINQ_RECOVERY_MAX_WINDOWS; w++) {
      const transport_recovery_window_t *win =
          &st->object_gap.recovery_windows[w];
      if (win->active && (!bounded || win->group_id > after) &&
          missing_set_blocks_settlement(win->missing.mask, win->group_id,
                                        win->first_object_id, group_id,
                                        object_id))
        return false;
    }
  }
  if (st->pending_frontier_nack_mask != 0) {
    for (size_t i = 0; i < QLINQ_RECOVERY_WINDOW_OBJECTS; i++) {
      const transport_pending_frontier_nack_t *fs =
          &st->pending_frontier_nacks[i];
      if (fs->active && (!bounded || fs->group_id > after) &&
          (fs->group_id < group_id ||
           (fs->group_id == group_id && fs->object_id <= object_id)))
        return false;
    }
  }
  if (conn->receive) {
    for (size_t a = transport_next_assembler(conn, 0);
         a < t->limits.max_active_receive_objects_per_peer;
         a = transport_next_assembler(conn, a + 1U)) {
      const frame_assembler_t *slot = &conn->receive->assemblers[a];
      if (slot->total_symbols != 0 && slot->track_id == sub->sub_id &&
          (!bounded || slot->group_id > after) &&
          (slot->group_id < group_id ||
           (slot->group_id == group_id && slot->object_id <= object_id)))
        return false;
    }
  }
  return true;
}

/* Only observed work blocks a jump; absent group IDs are legal. */
bool transport_rx_history_pending_between(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track,
                                          uint64_t after, uint64_t before) {
  if (before <= after || before - after <= 1 || !t || !conn || !track)
    return false;
  return !rx_history_settled_range(t, conn, track, before - 1, UINT64_MAX, true,
                                   after);
}

bool transport_rx_history_settled_through(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track,
                                          uint64_t group_id,
                                          uint64_t object_id) {
  return rx_history_settled_range(t, conn, track, group_id, object_id, false,
                                  0);
}

bool transport_rx_history_remember_frontier(
    transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, uint16_t final_k) {
  return sub_state &&
         transport_dedup_remember_frontier(&sub_state->dedup, group_id,
                                           object_id, final_k, false);
}

uint16_t transport_rx_history_lookup_frontier(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  return sub_state ? transport_dedup_lookup_frontier(&sub_state->dedup,
                                                     group_id, object_id)
                   : 0U;
}

bool transport_rx_history_lookup_frontier_deadline(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, bool *out_unlimited, uint64_t *out_expires_ns) {
  return sub_state && transport_dedup_lookup_frontier_deadline(
                          &sub_state->dedup, group_id, object_id, out_unlimited,
                          out_expires_ns);
}

uint16_t transport_rx_history_partial_span(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id) {
  return sub_state ? transport_dedup_partial_span(&sub_state->dedup, group_id,
                                                  object_id)
                   : 0U;
}

bool transport_rx_history_load_partial(
    const transport_subscription_state_t *sub_state, uint64_t group_id,
    uint64_t object_id, bool *delivered_mask, uint16_t capacity) {
  return sub_state &&
         transport_dedup_load_partial(&sub_state->dedup, group_id, object_id,
                                      delivered_mask, capacity);
}
