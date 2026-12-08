#include "qlinq_reorder.h"
#include "transport_recovery.h"
#include "transport_subscriptions.h"
#include <stdlib.h>
#include <string.h>

static bool has_assembler(transport_conn_t *conn, const moq_track_id_t *track,
                          uint64_t group_id, uint64_t object_id) {
  if (!conn || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  return transport_find_assembler(conn, sub->alias, group_id, object_id) !=
         NULL;
}

static bool has_group_assembler(const transport_t *t, transport_conn_t *conn,
                                const moq_track_id_t *track,
                                uint64_t group_id) {
  if (!t || !conn || !conn->receive || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1U)) {
    const frame_assembler_t *a = &conn->receive->assemblers[i];
    if (a->total_symbols != 0 && a->track_id == sub->alias &&
        a->group_id == group_id)
      return true;
  }
  return false;
}

static bool object_is_terminal(transport_conn_t *conn,
                               const moq_track_id_t *track, uint64_t group_id,
                               uint64_t object_id) {
  if (!conn || !track)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  if (transport_find_assembler(conn, sub->alias, group_id, object_id) != NULL)
    return false;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  return st && transport_dedup_should_drop(&st->dedup, group_id, object_id);
}

static int64_t fixedrate_gap_timeout_ms(const transport_t *t,
                                        const moq_track_id_t *track) {
  if (!t || !track)
    return 1;
  int64_t timeout = (int64_t)t->fec_assembler_timeout_ms;
  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, track);
  if (profile.policy.enabled && profile.policy.max_object_age_ms != 0 &&
      profile.policy.max_object_age_ms < (uint64_t)timeout)
    timeout = (int64_t)profile.policy.max_object_age_ms;
  return timeout > 0 ? timeout : 1;
}

static void release_group_slot(qlinq_reorder_t *r, qlinq_reorder_group_t *g,
                               qlinq_reorder_slot_t *slot) {
  if (!slot->active)
    return;
  qlinq_reorder_record_t *node = slot->records;
  while (node) {
    qlinq_reorder_record_t *next = node->next;
    free(node);
    node = next;
  }
  if (slot->record_count > 0) {
    r->bytes -= slot->bytes;
    g->active_count--;
  }
  memset(slot, 0, sizeof(*slot));
}

static void clear_group_slot(qlinq_reorder_t *r, qlinq_reorder_group_t *g) {
  if (g->slots) {
    for (size_t i = 0; i < r->capacity; i++) {
      if (g->slots[i].active)
        release_group_slot(r, g, &g->slots[i]);
    }
  }
  g->active_count = 0;
  g->group_id = 0;
  g->next_object_id = 0;
  g->startup_at_ms = 0;
  g->staged_at_ms = 0;
  g->initialized = false;
  g->startup = false;
}

static bool ensure_group_slots(const qlinq_reorder_t *r,
                               qlinq_reorder_group_t *g) {
  if (g->slots)
    return true;
  g->slots = calloc(r->capacity, sizeof(*g->slots));
  return g->slots != NULL;
}

static bool slot_has_ready_record(const qlinq_reorder_slot_t *slot) {
  return slot->active && !slot->retired && slot->records != NULL &&
         slot->records->symbol_index == slot->next_symbol;
}

static bool slot_has_complete_symbol(const qlinq_reorder_slot_t *slot,
                                     uint16_t sym_idx) {
  for (const qlinq_reorder_record_t *rec = slot->records; rec;
       rec = rec->next) {
    if (rec->symbol_index == sym_idx && rec->symbol_span > 0)
      return true;
    if (rec->symbol_index > sym_idx)
      break;
  }
  return false;
}

static qlinq_reorder_record_t *pop_group_record(qlinq_reorder_t *r,
                                                qlinq_reorder_group_t *g,
                                                qlinq_reorder_slot_t *slot) {
  qlinq_reorder_record_t *rec = slot->records;
  if (!rec)
    return NULL;
  slot->records = rec->next;
  slot->record_count--;
  slot->bytes -= rec->charge;
  r->bytes -= rec->charge;
  if (slot->record_count == 0)
    g->active_count--;
  return rec;
}

static const qlinq_reorder_slot_t *
earliest_pending_slot(const qlinq_reorder_t *r,
                      const qlinq_reorder_group_t *g) {
  const qlinq_reorder_slot_t *best = NULL;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *slot = &g->slots[i];
    if (!slot->active || slot->record_count == 0 ||
        slot->object_id < g->next_object_id)
      continue;
    if (!best || slot->object_id < best->object_id)
      best = slot;
  }
  return best;
}

static uint64_t
earliest_observed_id(const qlinq_reorder_t *r, const qlinq_reorder_group_t *g,
                     const transport_t *t, transport_conn_t *conn,
                     const moq_track_id_t *track, bool include_assemblers) {
  uint64_t best = UINT64_MAX;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *slot = &g->slots[i];
    if (slot->active && slot->object_id >= g->next_object_id &&
        slot->object_id < best)
      best = slot->object_id;
  }
  if (include_assemblers && t && conn && conn->receive && track) {
    const track_subscription_t *sub =
        transport_subscriptions_find_const(&conn->receive_subscriptions, track);
    if (sub) {
      for (size_t i = transport_next_assembler(conn, 0);
           i < t->limits.max_active_receive_objects_per_peer;
           i = transport_next_assembler(conn, i + 1U)) {
        const frame_assembler_t *a = &conn->receive->assemblers[i];
        if (a->total_symbols != 0 && a->track_id == sub->alias &&
            a->group_id == g->group_id && a->object_id >= g->next_object_id &&
            a->object_id < best)
          best = a->object_id;
      }
    }
  }
  return best;
}

static bool earliest_transport_group(const transport_t *t,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     uint64_t ceiling, uint64_t *out_group) {
  if (!conn || !track || ceiling == 0)
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  uint64_t floor_gid = 0;
  bool found = false;
  uint64_t best = ceiling;

  if (st && st->object_gap.baseline_initialized) {
    floor_gid = st->object_gap.baseline_group_id;
    if (floor_gid < best) {
      best = floor_gid;
      found = true;
    }
  }
  if (t && conn->receive) {
    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      const frame_assembler_t *a = &conn->receive->assemblers[i];
      if (a->total_symbols != 0 && a->track_id == sub->alias &&
          a->group_id >= floor_gid && a->group_id < best) {
        best = a->group_id;
        found = true;
      }
    }
  }
  if (st) {
    for (size_t i = 0; i < QLINQ_DEDUP_GROUP_SLOTS; i++) {
      const transport_group_horizon_t *g = &st->dedup.groups[i];
      if (g->active && g->group_id >= floor_gid && g->group_id < best) {
        best = g->group_id;
        found = true;
      }
    }
    for (size_t i = 0; i < QLINQ_DEDUP_FRONTIER_SLOTS; i++) {
      const transport_known_frontier_t *f = &st->dedup.frontiers[i];
      if (f->active && f->group_id >= floor_gid && f->group_id < best) {
        best = f->group_id;
        found = true;
      }
    }
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w =
          &st->object_gap.recovery_windows[i];
      if (w->active && w->group_id >= floor_gid && w->group_id < best) {
        best = w->group_id;
        found = true;
      }
    }
    for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
      const transport_group_checkpoint_t *gc =
          &st->object_gap.group_checkpoints[i];
      if (gc->active && gc->group_id >= floor_gid && gc->group_id < best) {
        best = gc->group_id;
        found = true;
      }
    }
    if (st->object_gap.checkpoint_initialized &&
        st->object_gap.checkpoint_group_id >= floor_gid &&
        st->object_gap.checkpoint_group_id < best) {
      best = st->object_gap.checkpoint_group_id;
      found = true;
    }
  }
  if (found && out_group)
    *out_group = best;
  return found;
}

static bool control_confirmed_no_earlier(const transport_t *t,
                                         transport_conn_t *conn,
                                         const moq_track_id_t *track,
                                         uint64_t target_group) {
  if (!conn || !track)
    return false;
  uint64_t early = 0;
  if (earliest_transport_group(t, conn, track, target_group, &early))
    return false;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return false;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  if (!st)
    return false;
  if (st->object_gap.baseline_initialized &&
      st->object_gap.baseline_group_id >= target_group)
    return true;
  if (st->dedup.control_group_initialized &&
      st->dedup.max_control_group_id >= target_group)
    return true;
  return false;
}

static void reconcile_speculative_head(qlinq_reorder_t *r, const transport_t *t,
                                       transport_conn_t *conn,
                                       const moq_track_id_t *track) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (!head || !head->initialized || !r->speculative_head)
    return;
  const qlinq_reorder_group_t *staged = qlinq_reorder_staged_const(r);
  uint64_t ceiling = staged->initialized ? staged->group_id : UINT64_MAX;
  uint64_t early_gid = 0;
  if (earliest_transport_group(t, conn, track, ceiling, &early_gid)) {
    head->group_id = early_gid;
    head->next_object_id = 0;
    head->startup = false;
    r->speculative_head = false;
    r->awaiting_baseline = false;
    const track_subscription_t *sub =
        conn ? transport_subscriptions_find_const(&conn->receive_subscriptions,
                                                  track)
             : NULL;
    const transport_subscription_state_t *st =
        sub ? transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                sub->alias)
            : NULL;
    if (st && st->object_gap.baseline_initialized &&
        st->object_gap.baseline_group_id == early_gid &&
        st->object_gap.baseline_object_id != UINT64_MAX)
      head->next_object_id = st->object_gap.baseline_object_id + 1U;
  }
}

static bool head_group_settled(const qlinq_reorder_t *r, const transport_t *t,
                               transport_conn_t *conn,
                               const moq_track_id_t *track) {
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  const qlinq_reorder_group_t *staged = qlinq_reorder_staged_const(r);
  if (!head->initialized)
    return true;
  if (r->speculative_head) {
    if (!staged->initialized)
      return false;
    return control_confirmed_no_earlier(t, conn, track, staged->group_id);
  }
  if (r->awaiting_baseline || head->startup || head->active_count != 0)
    return false;
  const qlinq_reorder_slot_t *hslot =
      &head->slots[head->next_object_id % r->capacity];
  if (hslot->active && hslot->object_id == head->next_object_id &&
      !hslot->retired)
    return false;
  if (!conn || !track)
    return true;
  if (has_group_assembler(t, conn, track, head->group_id))
    return false;

  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return true;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  if (!st)
    return true;

  bool has_max_obj = false;
  uint64_t max_obj = 0;
  bool group_closed = false;
  uint64_t final_obj = 0;
  (void)transport_dedup_group_status(&st->dedup, head->group_id, &has_max_obj,
                                     &max_obj, &group_closed, &final_obj);
  if (has_max_obj && head->next_object_id <= max_obj)
    return false;
  if (group_closed && head->next_object_id <= final_obj)
    return false;

  if (r->checkpoint_recovery) {
    if (transport_gap_group_has_pending(&st->object_gap, head->group_id))
      return false;
    for (size_t i = 0; i < QLINQ_RECOVERY_MAX_WINDOWS; i++) {
      const transport_recovery_window_t *w =
          &st->object_gap.recovery_windows[i];
      if (w->active && w->group_id == head->group_id && w->missing_mask != 0)
        return false;
    }
    if (!group_closed) {
      if ((conn->peer_capabilities & QLINQ_WIRE_CAP_BLOCK_FRONTIER) == 0 &&
          st->object_gap.checkpoint_initialized &&
          (st->object_gap.checkpoint_group_id > head->group_id ||
           (st->object_gap.checkpoint_group_id == head->group_id &&
            head->next_object_id > st->object_gap.last_checkpoint_object_id)))
        return true;
      return false;
    }
    return true;
  }

  if ((conn->peer_capabilities & QLINQ_WIRE_CAP_BLOCK_FRONTIER) != 0 &&
      !group_closed)
    return false;
  return true;
}

static void promote_staged_group(qlinq_reorder_t *r) {
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (!staged->initialized)
    return;
  clear_group_slot(r, qlinq_reorder_head(r));
  staged->staged_at_ms = 0;
  r->head_slot = (r->head_slot ^ 1U) & 1U;
  r->awaiting_baseline = false;
  r->speculative_head = false;
  r->head_emitted = false;
  r->past_first_group = true;
}

static bool demote_head_to_staged(qlinq_reorder_t *r, int64_t now_ms) {
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (staged->initialized || !ensure_group_slots(r, staged))
    return false;
  clear_group_slot(r, staged);
  qlinq_reorder_head(r)->staged_at_ms = now_ms;
  r->head_slot = (r->head_slot ^ 1U) & 1U;
  r->awaiting_baseline = false;
  r->speculative_head = false;
  r->head_emitted = false;
  return true;
}

static bool emit_or_expire_record(qlinq_reorder_t *r, uint64_t group_id,
                                  uint64_t object_id, const uint8_t *data,
                                  size_t size, bool keyframe, uint8_t priority,
                                  bool has_playout_deadline,
                                  uint64_t playout_expires_ns,
                                  bool expired_placeholder) {
  if (expired_placeholder)
    return true;
  if (has_playout_deadline && r->last_transport &&
      transport_now_ns(r->last_transport) >= playout_expires_ns) {
    ((transport_t *)r->last_transport)->stats.ep.records_expired_at_playout++;
    return true;
  }
  return r->emit(r->emit_ctx, group_id, object_id, data, size, keyframe,
                 priority);
}

static bool drain_head_only(qlinq_reorder_t *r, transport_conn_t *conn,
                            const moq_track_id_t *track) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (r->awaiting_baseline || head->startup)
    return true;
  while (head->initialized) {
    size_t idx = (size_t)(head->next_object_id % r->capacity);
    qlinq_reorder_slot_t *entry = &head->slots[idx];
    if (!entry->active || entry->object_id != head->next_object_id)
      break;

    if (entry->retired) {
      uint64_t object_id = entry->object_id;
      while (entry->records) {
        qlinq_reorder_record_t *rec = pop_group_record(r, head, entry);
        bool placeholder = rec->expired_placeholder;
        bool ok = emit_or_expire_record(r, head->group_id, object_id, rec->data,
                                        rec->size, rec->keyframe, rec->priority,
                                        rec->has_playout_deadline,
                                        rec->playout_expires_ns, placeholder);
        free(rec);
        if (!ok)
          return false;
        if (!placeholder)
          r->head_emitted = true;
      }
      release_group_slot(r, head, entry);
      head->next_object_id++;
      continue;
    }

    while (entry->records &&
           entry->records->symbol_index == entry->next_symbol) {
      qlinq_reorder_record_t *rec = pop_group_record(r, head, entry);
      uint64_t object_id = entry->object_id;
      bool placeholder = rec->expired_placeholder;
      entry->next_symbol = (uint16_t)(entry->next_symbol + rec->symbol_span);
      bool done = entry->records == NULL &&
                  ((entry->data_symbols > 0 &&
                    entry->next_symbol >= entry->data_symbols) ||
                   object_is_terminal(conn, track, head->group_id, object_id));
      if (done) {
        release_group_slot(r, head, entry);
        head->next_object_id++;
      }
      bool ok = emit_or_expire_record(r, head->group_id, object_id, rec->data,
                                      rec->size, rec->keyframe, rec->priority,
                                      rec->has_playout_deadline,
                                      rec->playout_expires_ns, placeholder);
      free(rec);
      if (!ok)
        return false;
      if (!placeholder)
        r->head_emitted = true;
      if (done)
        break;
    }

    if (!entry->active || entry->object_id != head->next_object_id)
      continue;

    if (entry->records == NULL &&
        ((entry->data_symbols > 0 &&
          entry->next_symbol >= entry->data_symbols) ||
         object_is_terminal(conn, track, head->group_id, entry->object_id))) {
      release_group_slot(r, head, entry);
      head->next_object_id++;
      continue;
    }

    break;
  }
  return true;
}

static bool drain_reorder(qlinq_reorder_t *r, const transport_t *t,
                          transport_conn_t *conn, const moq_track_id_t *track) {
  reconcile_speculative_head(r, t, conn, track);
  if (!drain_head_only(r, conn, track))
    return false;
  if (qlinq_reorder_staged_const(r)->initialized &&
      head_group_settled(r, t, conn, track)) {
    promote_staged_group(r);
    if (!drain_head_only(r, conn, track))
      return false;
  }
  return true;
}

static void reset_head_flags(qlinq_reorder_t *r, bool past_first_group) {
  r->awaiting_baseline = false;
  r->speculative_head = false;
  r->head_emitted = false;
  r->past_first_group = past_first_group;
}

static bool flush_head_group(qlinq_reorder_t *r, transport_conn_t *conn,
                             const moq_track_id_t *track) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (!head || !head->slots || !head->initialized)
    return true;
  if (r->speculative_head) {
    clear_group_slot(r, head);
    reset_head_flags(r, true);
    return true;
  }
  if (head->startup || r->awaiting_baseline) {
    uint64_t first_id = earliest_observed_id(r, head, NULL, NULL, NULL, false);
    head->startup = false;
    r->awaiting_baseline = false;
    if (first_id != UINT64_MAX)
      head->next_object_id = first_id;
  }
  while (head->active_count != 0) {
    if (!drain_head_only(r, NULL, NULL))
      return false;
    if (head->active_count == 0)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r, head);
    if (!next)
      break;
    if (next->object_id == head->next_object_id) {
      size_t hidx = (size_t)(head->next_object_id % r->capacity);
      qlinq_reorder_slot_t *hslot = &head->slots[hidx];
      if (!hslot->retired && r->objects_lost)
        (*r->objects_lost)++;
      hslot->retired = true;
      continue;
    }
    while (head->next_object_id < next->object_id) {
      size_t idx = (size_t)(head->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &head->slots[idx];
      if (slot->active && slot->object_id == head->next_object_id) {
        if (!slot->retired && r->objects_lost)
          (*r->objects_lost)++;
        slot->retired = true;
        if (!drain_head_only(r, NULL, NULL))
          return false;
        continue;
      }
      if (r->objects_lost)
        (*r->objects_lost)++;
      head->next_object_id++;
    }
  }

  /* account for unreceived tail objects known from the group frontier */
  if (conn && track && r->objects_lost) {
    const track_subscription_t *sub =
        transport_subscriptions_find_const(&conn->receive_subscriptions, track);
    const transport_subscription_state_t *st =
        sub ? transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                sub->alias)
            : NULL;
    bool has_max = false, closed = false;
    uint64_t max_oid = 0, final_oid = 0;
    if (st && transport_dedup_group_status(&st->dedup, head->group_id, &has_max,
                                           &max_oid, &closed, &final_oid)) {
      uint64_t bound = closed ? final_oid : (has_max ? max_oid : 0);
      if ((closed || has_max) && bound >= head->next_object_id) {
        while (head->next_object_id <= bound) {
          size_t idx = (size_t)(head->next_object_id % r->capacity);
          qlinq_reorder_slot_t *s = &head->slots[idx];
          bool already_counted =
              s->active && s->object_id == head->next_object_id && s->retired;
          if (!already_counted)
            (*r->objects_lost)++;
          if (s->active && s->object_id == head->next_object_id)
            release_group_slot(r, head, s);
          head->next_object_id++;
        }
      }
    }
  }

  clear_group_slot(r, head);
  reset_head_flags(r, true);
  return true;
}

static uint64_t compute_fixedrate_floor(const qlinq_reorder_t *r,
                                        const transport_t *t,
                                        const moq_track_id_t *track,
                                        transport_conn_t *conn,
                                        uint64_t group_id, uint64_t object_id) {
  uint64_t span = r->capacity / 2U;
  uint64_t floor_id = object_id > span ? object_id - span : 0;
  const track_subscription_t *sub =
      conn ? transport_subscriptions_find_const(&conn->receive_subscriptions,
                                                track)
           : NULL;
  if (sub && t && conn->receive) {
    for (size_t i = transport_next_assembler(conn, 0);
         i < t->limits.max_active_receive_objects_per_peer;
         i = transport_next_assembler(conn, i + 1U)) {
      const frame_assembler_t *a = &conn->receive->assemblers[i];
      if (a->total_symbols != 0 && a->track_id == sub->alias &&
          a->group_id == group_id && a->object_id < floor_id &&
          object_id - a->object_id < r->capacity)
        floor_id = a->object_id;
    }
  }
  return floor_id;
}

static void init_fixedrate_group(qlinq_reorder_t *r, qlinq_reorder_group_t *g,
                                 const transport_t *t,
                                 const moq_track_id_t *track,
                                 transport_conn_t *conn, uint64_t group_id,
                                 uint64_t object_id, int64_t now_ms) {
  g->initialized = true;
  g->group_id = group_id;
  if (object_id == 0) {
    g->next_object_id = 0;
    g->startup = false;
    g->startup_at_ms = 0;
    return;
  }
  g->next_object_id =
      compute_fixedrate_floor(r, t, track, conn, group_id, object_id);
  g->startup = true;
  g->startup_at_ms = now_ms;
}

static void init_head_group(qlinq_reorder_t *r, const transport_t *t,
                            const moq_track_id_t *track, transport_conn_t *conn,
                            uint64_t group_id, uint64_t object_id,
                            int64_t now_ms, bool first_group) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (r->allow_fixedrate_heuristics) {
    r->awaiting_baseline = false;
    init_fixedrate_group(r, head, t, track, conn, group_id, object_id, now_ms);
    return;
  }
  head->initialized = true;
  head->group_id = group_id;
  head->startup = false;
  head->startup_at_ms = 0;
  if (first_group && r->checkpoint_recovery && object_id >= r->capacity) {
    /* hold high-numbered arrivals until in-flight baseline frame lands */
    head->next_object_id = object_id - QLINQ_RECOVERY_WINDOW_OBJECTS;
    r->awaiting_baseline = true;
  } else {
    head->next_object_id = 0;
    r->awaiting_baseline = false;
  }
}

static bool open_staged_group(qlinq_reorder_t *r, const transport_t *t,
                              const moq_track_id_t *track,
                              transport_conn_t *conn, uint64_t group_id,
                              uint64_t object_id, int64_t now_ms) {
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (!ensure_group_slots(r, staged))
    return false;
  clear_group_slot(r, staged);
  staged->staged_at_ms = now_ms;
  if (r->allow_fixedrate_heuristics) {
    init_fixedrate_group(r, staged, t, track, conn, group_id, object_id,
                         now_ms);
  } else {
    staged->initialized = true;
    staged->group_id = group_id;
    staged->next_object_id = 0;
    staged->startup = false;
    staged->startup_at_ms = 0;
  }
  return true;
}

static bool group_has_duplicate_symbol(const qlinq_reorder_t *r,
                                       const qlinq_reorder_group_t *g,
                                       const transport_event_t *ev) {
  if (ev->object.object_id < g->next_object_id ||
      ev->object.object_id - g->next_object_id >= r->capacity)
    return false;
  const qlinq_reorder_slot_t *dup =
      &g->slots[ev->object.object_id % r->capacity];
  if (!dup->active || dup->object_id != ev->object.object_id)
    return false;
  if (dup->retired)
    return true;
  if (!ev->block_symbol_framed)
    return dup->next_symbol > 0 || dup->records != NULL;
  return ev->block_symbol_index < dup->next_symbol ||
         slot_has_complete_symbol(dup, ev->block_symbol_index);
}

static qlinq_reorder_result_t buffer_group_record(qlinq_reorder_t *r,
                                                  qlinq_reorder_group_t *g,
                                                  const transport_event_t *ev,
                                                  int64_t now_ms) {
  if (g->startup && ev->object.object_id == 0) {
    g->startup = false;
    g->next_object_id = 0;
  }
  if (ev->object.object_id < g->next_object_id)
    return QLINQ_REORDER_OK;

  bool is_expired = ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED;
  bool symbol_framed = ev->block_symbol_framed;
  uint16_t sym_idx = symbol_framed ? ev->block_symbol_index : 0U;
  uint16_t sym_span = symbol_framed ? ev->block_symbol_span : 1U;
  uint16_t data_syms = symbol_framed ? ev->block_data_symbols : 1U;
  size_t obj_size = is_expired ? 0U : ev->object.size;
  size_t charge = obj_size <= SIZE_MAX - 2U ? obj_size + 2U : SIZE_MAX;

  uint64_t distance = ev->object.object_id - g->next_object_id;
  if (distance >= r->capacity)
    return QLINQ_REORDER_LIMIT;

  size_t idx = (size_t)(ev->object.object_id % r->capacity);
  qlinq_reorder_slot_t *entry = &g->slots[idx];
  if (entry->active && entry->object_id < g->next_object_id)
    release_group_slot(r, g, entry);
  if (entry->active && entry->object_id != ev->object.object_id)
    return QLINQ_REORDER_LIMIT;
  if (group_has_duplicate_symbol(r, g, ev))
    return QLINQ_REORDER_OK;

  if (charge > r->max_bytes - r->bytes ||
      obj_size > SIZE_MAX - sizeof(qlinq_reorder_record_t))
    return QLINQ_REORDER_LIMIT;

  qlinq_reorder_record_t *rec =
      malloc(sizeof(qlinq_reorder_record_t) + obj_size);
  if (!rec)
    return QLINQ_REORDER_NO_MEMORY;
  rec->next = NULL;
  rec->size = obj_size;
  rec->charge = charge;
  rec->symbol_index = sym_idx;
  rec->symbol_span = sym_span;
  rec->keyframe = ev->object.is_keyframe;
  rec->has_playout_deadline = ev->has_playout_deadline;
  rec->expired_placeholder = is_expired;
  rec->priority = ev->object.priority;
  rec->playout_expires_ns = ev->playout_expires_ns;
  if (obj_size != 0)
    memcpy(rec->data, ev->object.data, obj_size);

  if (!entry->active) {
    entry->object_id = ev->object.object_id;
    entry->received_at_ms = now_ms;
    entry->next_symbol = 0;
    entry->data_symbols = 0;
    entry->active = true;
    entry->retired = false;
    entry->symbol_framed = symbol_framed;
  }
  if (data_syms > 0)
    entry->data_symbols = data_syms;

  qlinq_reorder_record_t **cur = &entry->records;
  while (*cur && (*cur)->symbol_index <= sym_idx)
    cur = &(*cur)->next;
  rec->next = *cur;
  *cur = rec;

  if (entry->record_count == 0)
    g->active_count++;
  entry->record_count++;
  entry->bytes += charge;
  r->bytes += charge;
  return QLINQ_REORDER_OK;
}

static bool advance_fixedrate_bounded(qlinq_reorder_t *r, const transport_t *t,
                                      transport_conn_t *conn,
                                      const moq_track_id_t *track,
                                      int64_t now_ms, bool force_step,
                                      uint64_t max_object_id) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (!head->slots || !r->allow_fixedrate_heuristics || !head->initialized)
    return true;
  if (!drain_reorder(r, t, conn, track))
    return false;
  head = qlinq_reorder_head(r);
  if (r->speculative_head || (!head->startup && head->active_count == 0))
    return true;

  int64_t timeout = force_step ? 0 : fixedrate_gap_timeout_ms(t, track);
  if (head->startup) {
    if (!force_step && now_ms - head->startup_at_ms < timeout)
      return true;
    uint64_t prev_next = head->next_object_id;
    uint64_t first_id =
        earliest_observed_id(r, head, t, conn, track, !force_step);
    if (first_id > max_object_id)
      first_id = max_object_id;
    head->startup = false;
    if (first_id > head->next_object_id)
      head->next_object_id = first_id;
    if (!drain_reorder(r, t, conn, track))
      return false;
    head = qlinq_reorder_head(r);
    if (force_step && (head->next_object_id > prev_next ||
                       head->next_object_id >= max_object_id))
      return true;
  }

  while (head->active_count != 0 && head->next_object_id < max_object_id) {
    if (!drain_reorder(r, t, conn, track))
      return false;
    head = qlinq_reorder_head(r);
    if (head->active_count == 0 || head->next_object_id >= max_object_id)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r, head);
    if (!next)
      break;
    if (!force_step && now_ms - next->received_at_ms < timeout)
      break;

    if (next->object_id == head->next_object_id) {
      /* intra-block symbol gap inside head slot */
      if (!force_step &&
          has_assembler(conn, track, head->group_id, head->next_object_id))
        break;
      size_t hidx = (size_t)(head->next_object_id % r->capacity);
      qlinq_reorder_slot_t *hslot = &head->slots[hidx];
      if (!hslot->retired && r->objects_lost)
        (*r->objects_lost)++;
      hslot->retired = true;
      if (!drain_reorder(r, t, conn, track))
        return false;
      head = qlinq_reorder_head(r);
      if (force_step)
        break;
      continue;
    }

    uint64_t limit_id =
        next->object_id < max_object_id ? next->object_id : max_object_id;
    bool progressed = false;
    while (head->next_object_id < limit_id) {
      size_t idx = (size_t)(head->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &head->slots[idx];
      if (slot->active && slot->object_id == head->next_object_id) {
        if (!force_step &&
            has_assembler(conn, track, head->group_id, head->next_object_id))
          break;
        if (!slot->retired && r->objects_lost)
          (*r->objects_lost)++;
        slot->retired = true;
        if (!drain_reorder(r, t, conn, track))
          return false;
        head = qlinq_reorder_head(r);
        progressed = true;
        if (force_step)
          break;
        continue;
      }
      if (!force_step &&
          has_assembler(conn, track, head->group_id, head->next_object_id))
        break;
      if (r->objects_lost)
        (*r->objects_lost)++;
      head->next_object_id++;
      progressed = true;
      if (force_step)
        break;
    }
    if (!progressed)
      break;
    if (!drain_reorder(r, t, conn, track))
      return false;
    head = qlinq_reorder_head(r);
    if (force_step)
      break;
  }
  return true;
}

bool qlinq_reorder_init(qlinq_reorder_t *r, size_t capacity, size_t max_bytes,
                        bool checkpoint_recovery,
                        bool allow_fixedrate_heuristics,
                        bool flush_on_group_change, qlinq_reorder_emit_fn emit,
                        void *emit_ctx, uint64_t *objects_lost) {
  if (!r || capacity == 0 || !emit)
    return false;
  memset(r, 0, sizeof(*r));
  r->groups[0].slots = calloc(capacity, sizeof(*r->groups[0].slots));
  if (!r->groups[0].slots)
    return false;
  r->capacity = capacity;
  r->max_bytes = max_bytes;
  r->checkpoint_recovery = checkpoint_recovery;
  r->allow_fixedrate_heuristics = allow_fixedrate_heuristics;
  r->flush_on_group_change = flush_on_group_change;
  r->emit = emit;
  r->emit_ctx = emit_ctx;
  r->objects_lost = objects_lost;
  return true;
}

void qlinq_reorder_reset(qlinq_reorder_t *r) {
  if (!r)
    return;
  for (size_t i = 0; i < QLINQ_REORDER_GROUP_SLOTS; i++)
    clear_group_slot(r, &r->groups[i]);
  r->head_slot = 0;
  r->bytes = 0;
  reset_head_flags(r, false);
}

void qlinq_reorder_destroy(qlinq_reorder_t *r) {
  if (!r)
    return;
  qlinq_reorder_reset(r);
  for (size_t i = 0; i < QLINQ_REORDER_GROUP_SLOTS; i++) {
    free(r->groups[i].slots);
    r->groups[i].slots = NULL;
  }
  r->capacity = 0;
}

bool qlinq_reorder_has_pending(const qlinq_reorder_t *r) {
  return r &&
         (r->groups[0].active_count != 0 || r->groups[1].active_count != 0);
}

size_t qlinq_reorder_pending_records(const qlinq_reorder_t *r) {
  if (!r)
    return 0;
  size_t total = 0;
  for (size_t g = 0; g < QLINQ_REORDER_GROUP_SLOTS; g++) {
    if (!r->groups[g].slots || !r->groups[g].initialized)
      continue;
    for (size_t i = 0; i < r->capacity; i++) {
      if (r->groups[g].slots[i].active)
        total += r->groups[g].slots[i].record_count;
    }
  }
  return total;
}

bool qlinq_reorder_sync_baseline(qlinq_reorder_t *r, transport_conn_t *conn,
                                 const moq_track_id_t *track) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (!head || !head->slots || !conn || !track)
    return true;
  const transport_t *t = conn->transport;
  if (t)
    r->last_transport = t;
  if (!r->checkpoint_recovery)
    return head->initialized ? drain_reorder(r, t, conn, track) : true;

  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return true;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  reconcile_speculative_head(r, t, conn, track);
  head = qlinq_reorder_head(r);
  if (!st || !st->object_gap.baseline_initialized ||
      st->object_gap.baseline_object_id == UINT64_MAX)
    return head->initialized ? drain_reorder(r, t, conn, track) : true;

  uint64_t start_id = st->object_gap.baseline_object_id + 1U;
  uint64_t group_id = st->object_gap.baseline_group_id;
  if (!head->initialized) {
    head->initialized = true;
    head->group_id = group_id;
    head->next_object_id = start_id;
    r->awaiting_baseline = false;
    r->speculative_head = false;
    r->head_emitted = false;
    return true;
  }

  if (head->group_id < group_id) {
    clear_group_slot(r, head);
    reset_head_flags(r, true);
    qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
    if (staged->initialized && staged->group_id < group_id)
      clear_group_slot(r, staged);
    if (staged->initialized && staged->group_id == group_id) {
      promote_staged_group(r);
    } else {
      head->initialized = true;
      head->group_id = group_id;
      head->next_object_id = start_id;
    }
    head = qlinq_reorder_head(r);
  }

  if (head->group_id == group_id &&
      (head->next_object_id < start_id || r->awaiting_baseline ||
       r->speculative_head)) {
    for (size_t i = 0; i < r->capacity; i++) {
      if (head->slots[i].active && head->slots[i].object_id < start_id)
        release_group_slot(r, head, &head->slots[i]);
    }
    if (head->next_object_id < start_id)
      head->next_object_id = start_id;
    r->awaiting_baseline = false;
    r->speculative_head = false;
  }
  return drain_reorder(r, t, conn, track);
}

int64_t qlinq_reorder_deadline_ms(const qlinq_reorder_t *r,
                                  const transport_t *t, transport_conn_t *conn,
                                  const moq_track_id_t *track) {
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  const qlinq_reorder_group_t *staged = qlinq_reorder_staged_const(r);
  if (!head || !head->slots || !head->initialized || !t || !track)
    return INT64_MAX;
  if (staged->initialized && head_group_settled(r, t, conn, track))
    return 0;
  if (!r->allow_fixedrate_heuristics)
    return INT64_MAX;

  int64_t timeout = fixedrate_gap_timeout_ms(t, track);
  int64_t staged_dl = INT64_MAX;
  if (staged->initialized) {
    staged_dl = staged->staged_at_ms > INT64_MAX - timeout
                    ? INT64_MAX
                    : staged->staged_at_ms + timeout;
  }

  if (!head->startup && head->active_count == 0)
    return staged_dl;

  if (head->startup) {
    int64_t start_dl = head->startup_at_ms > INT64_MAX - timeout
                           ? INT64_MAX
                           : head->startup_at_ms + timeout;
    return start_dl < staged_dl ? start_dl : staged_dl;
  }
  size_t head_idx = (size_t)(head->next_object_id % r->capacity);
  const qlinq_reorder_slot_t *hslot = &head->slots[head_idx];
  if (hslot->active && hslot->object_id == head->next_object_id &&
      (hslot->retired || slot_has_ready_record(hslot) ||
       (hslot->record_count == 0 &&
        ((hslot->data_symbols > 0 &&
          hslot->next_symbol >= hslot->data_symbols) ||
         object_is_terminal(conn, track, head->group_id, hslot->object_id)))))
    return 0;
  if (has_assembler(conn, track, head->group_id, head->next_object_id))
    return staged_dl;
  const qlinq_reorder_slot_t *next = earliest_pending_slot(r, head);
  if (!next)
    return staged_dl;
  int64_t head_dl = next->received_at_ms > INT64_MAX - timeout
                        ? INT64_MAX
                        : next->received_at_ms + timeout;
  return head_dl < staged_dl ? head_dl : staged_dl;
}

bool qlinq_reorder_advance_fixedrate(qlinq_reorder_t *r, const transport_t *t,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     int64_t now_ms, bool force_step) {
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  if (!head || !head->slots || !head->initialized)
    return true;
  if (t)
    r->last_transport = t;
  if (!drain_reorder(r, t, conn, track))
    return false;
  if (!advance_fixedrate_bounded(r, t, conn, track, now_ms, force_step,
                                 UINT64_MAX))
    return false;
  const qlinq_reorder_group_t *staged = qlinq_reorder_staged_const(r);
  if (staged->initialized) {
    if (head_group_settled(r, t, conn, track)) {
      promote_staged_group(r);
      if (!drain_head_only(r, conn, track))
        return false;
      return advance_fixedrate_bounded(r, t, conn, track, now_ms, force_step,
                                       UINT64_MAX);
    }
    if (r->allow_fixedrate_heuristics) {
      int64_t timeout = fixedrate_gap_timeout_ms(t, track);
      if (force_step || now_ms - staged->staged_at_ms >= timeout) {
        if (!flush_head_group(r, conn, track))
          return false;
        promote_staged_group(r);
        if (!drain_head_only(r, conn, track))
          return false;
        return advance_fixedrate_bounded(r, t, conn, track, now_ms, force_step,
                                         UINT64_MAX);
      }
    }
  }
  return true;
}

bool qlinq_reorder_flush(qlinq_reorder_t *r) {
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  if (!head || !head->slots || !head->initialized)
    return true;
  if (!flush_head_group(r, NULL, NULL))
    return false;
  if (qlinq_reorder_staged_const(r)->initialized) {
    promote_staged_group(r);
    if (!flush_head_group(r, NULL, NULL))
      return false;
  }
  qlinq_reorder_reset(r);
  return true;
}

static bool leave_head_group(qlinq_reorder_t *r, transport_conn_t *conn,
                             const moq_track_id_t *track) {
  if (r->flush_on_group_change)
    return flush_head_group(r, conn, track);
  clear_group_slot(r, qlinq_reorder_head(r));
  reset_head_flags(r, true);
  return true;
}

static void init_first_group(qlinq_reorder_t *r, const transport_t *t,
                             const moq_track_id_t *track,
                             transport_conn_t *conn, uint64_t group_id,
                             uint64_t object_id, int64_t now_ms) {
  r->speculative_head = false;
  r->head_emitted = false;
  if (r->past_first_group || group_id == 0) {
    init_head_group(r, t, track, conn, group_id, object_id, now_ms,
                    !r->past_first_group);
    return;
  }
  uint64_t early_gid = 0;
  if (earliest_transport_group(t, conn, track, group_id, &early_gid)) {
    init_head_group(r, t, track, conn, early_gid, 0, now_ms, true);
    return;
  }
  if (control_confirmed_no_earlier(t, conn, track, group_id)) {
    init_head_group(r, t, track, conn, group_id, object_id, now_ms, true);
    return;
  }
  bool has_control_signal =
      conn &&
      (conn->peer_capabilities & (QLINQ_WIRE_CAP_BLOCK_FRONTIER |
                                  QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS)) != 0;
  if (r->allow_fixedrate_heuristics || has_control_signal) {
    /* hold group > 0 in staged until control or timer settles whether an
     * earlier initial group is still in flight */
    qlinq_reorder_group_t *head = qlinq_reorder_head(r);
    head->initialized = true;
    head->group_id = 0;
    head->next_object_id = 0;
    head->startup = r->allow_fixedrate_heuristics;
    head->startup_at_ms = r->allow_fixedrate_heuristics ? now_ms : 0;
    r->speculative_head = true;
    r->awaiting_baseline = r->checkpoint_recovery;
    return;
  }
  init_head_group(r, t, track, conn, group_id, object_id, now_ms, true);
}

static bool try_emit_head_direct(qlinq_reorder_t *r, const transport_t *t,
                                 transport_conn_t *conn,
                                 const moq_track_id_t *track,
                                 const transport_event_t *ev, int64_t now_ms,
                                 qlinq_reorder_result_t *out_res) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (r->awaiting_baseline || head->startup ||
      ev->object.object_id != head->next_object_id)
    return false;
  size_t hidx = (size_t)(ev->object.object_id % r->capacity);
  qlinq_reorder_slot_t *entry = &head->slots[hidx];
  if (entry->active && entry->object_id < head->next_object_id)
    release_group_slot(r, head, entry);
  if ((entry->active && entry->object_id != ev->object.object_id) ||
      entry->retired)
    return false;

  bool is_expired = ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED;
  bool symbol_framed = ev->block_symbol_framed;
  uint16_t sym_idx = symbol_framed ? ev->block_symbol_index : 0U;
  uint16_t sym_span = symbol_framed ? ev->block_symbol_span : 1U;
  uint16_t data_syms = symbol_framed ? ev->block_data_symbols : 1U;
  uint16_t expected_sym = entry->active ? entry->next_symbol : 0U;
  if (sym_idx != expected_sym)
    return false;

  if (!entry->active) {
    entry->active = true;
    entry->retired = false;
    entry->object_id = ev->object.object_id;
    entry->received_at_ms = now_ms;
    entry->next_symbol = 0;
    entry->data_symbols = 0;
    entry->symbol_framed = symbol_framed;
  }
  if (data_syms > 0)
    entry->data_symbols = data_syms;
  entry->next_symbol = (uint16_t)(entry->next_symbol + sym_span);
  if (entry->records == NULL &&
      ((entry->data_symbols > 0 && entry->next_symbol >= entry->data_symbols) ||
       object_is_terminal(conn, track, head->group_id, entry->object_id))) {
    release_group_slot(r, head, entry);
    head->next_object_id++;
  }
  size_t obj_size = is_expired ? 0U : ev->object.size;
  if (!emit_or_expire_record(r, ev->object.group_id, ev->object.object_id,
                             ev->object.data, obj_size, ev->object.is_keyframe,
                             ev->object.priority, ev->has_playout_deadline,
                             ev->playout_expires_ns, is_expired)) {
    *out_res = QLINQ_REORDER_EMIT_FAILED;
    return true;
  }
  if (!is_expired)
    r->head_emitted = true;
  *out_res = drain_reorder(r, t, conn, track) ? QLINQ_REORDER_OK
                                              : QLINQ_REORDER_EMIT_FAILED;
  return true;
}

qlinq_reorder_result_t qlinq_reorder_receive(qlinq_reorder_t *r,
                                             const transport_t *t,
                                             transport_conn_t *conn,
                                             const moq_track_id_t *track,
                                             const transport_event_t *ev) {
  if (t)
    r->last_transport = t;
  if (!qlinq_reorder_sync_baseline(r, conn, track))
    return QLINQ_REORDER_EMIT_FAILED;

  transport_conn_t *use_conn = conn ? conn : ev->conn;
  int64_t now_ms = transport_now_ms(t);
  if (!qlinq_reorder_head(r)->initialized)
    init_first_group(r, t, track, use_conn, ev->object.group_id,
                     ev->object.object_id, now_ms);

  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (ev->object.group_id < head->group_id) {
    if (!r->past_first_group && !r->head_emitted) {
      if (r->speculative_head) {
        init_head_group(r, t, track, use_conn, ev->object.group_id,
                        ev->object.object_id, now_ms, true);
        r->speculative_head = false;
      } else if (!staged->initialized && demote_head_to_staged(r, now_ms)) {
        init_head_group(r, t, track, use_conn, ev->object.group_id,
                        ev->object.object_id, now_ms, true);
      } else {
        return QLINQ_REORDER_OK;
      }
    } else {
      return QLINQ_REORDER_OK;
    }
  } else if (ev->object.group_id > head->group_id) {
    if (!staged->initialized && head_group_settled(r, t, conn, track)) {
      if (!leave_head_group(r, conn, track))
        return QLINQ_REORDER_EMIT_FAILED;
      init_head_group(r, t, track, use_conn, ev->object.group_id,
                      ev->object.object_id, now_ms, false);
    } else if (!staged->initialized) {
      if (!open_staged_group(r, t, track, use_conn, ev->object.group_id,
                             ev->object.object_id, now_ms))
        return QLINQ_REORDER_NO_MEMORY;
      return buffer_group_record(r, qlinq_reorder_staged(r), ev, now_ms);
    } else if (ev->object.group_id == staged->group_id) {
      qlinq_reorder_result_t sr = buffer_group_record(r, staged, ev, now_ms);
      if (sr == QLINQ_REORDER_LIMIT && r->allow_fixedrate_heuristics) {
        if (!leave_head_group(r, conn, track))
          return QLINQ_REORDER_EMIT_FAILED;
        promote_staged_group(r);
        if (!drain_head_only(r, conn, track))
          return QLINQ_REORDER_EMIT_FAILED;
        /* fall through to insert ev into the promoted head group */
      } else {
        return sr;
      }
    } else if (ev->object.group_id > staged->group_id) {
      /* third group arrived: drain oldest group so 2-group window slides */
      if (!leave_head_group(r, conn, track))
        return QLINQ_REORDER_EMIT_FAILED;
      promote_staged_group(r);
      if (!drain_head_only(r, conn, track))
        return QLINQ_REORDER_EMIT_FAILED;
      if (head_group_settled(r, t, conn, track)) {
        if (!leave_head_group(r, conn, track))
          return QLINQ_REORDER_EMIT_FAILED;
        init_head_group(r, t, track, use_conn, ev->object.group_id,
                        ev->object.object_id, now_ms, false);
      } else {
        if (!open_staged_group(r, t, track, use_conn, ev->object.group_id,
                               ev->object.object_id, now_ms))
          return QLINQ_REORDER_NO_MEMORY;
        return buffer_group_record(r, qlinq_reorder_staged(r), ev, now_ms);
      }
    } else {
      /* intermediate group between head and staged */
      if (r->speculative_head) {
        /* keep speculative head until settled or replaced by actual group 0;
         * only slide if control already ruled out groups < ev->object.group_id
         */
        if (control_confirmed_no_earlier(t, conn, track, ev->object.group_id)) {
          if (!leave_head_group(r, conn, track))
            return QLINQ_REORDER_EMIT_FAILED;
          init_head_group(r, t, track, use_conn, ev->object.group_id,
                          ev->object.object_id, now_ms, false);
        } else {
          r->speculative_head = false;
          r->awaiting_baseline = false;
          init_head_group(r, t, track, use_conn, ev->object.group_id,
                          ev->object.object_id, now_ms, true);
        }
      } else {
        if (!leave_head_group(r, conn, track))
          return QLINQ_REORDER_EMIT_FAILED;
        init_head_group(r, t, track, use_conn, ev->object.group_id,
                        ev->object.object_id, now_ms, false);
      }
    }
  } else if (r->speculative_head) {
    r->speculative_head = false;
    r->awaiting_baseline = false;
    init_head_group(r, t, track, use_conn, ev->object.group_id,
                    ev->object.object_id, now_ms, true);
  }

  head = qlinq_reorder_head(r);
  if (ev->object.object_id < head->next_object_id)
    return QLINQ_REORDER_OK;
  if (head->startup && ev->object.object_id == 0) {
    head->startup = false;
    head->next_object_id = 0;
  }
  if (group_has_duplicate_symbol(r, head, ev))
    return QLINQ_REORDER_OK;

  /* immediate zero-copy head-of-line emission when in-order */
  qlinq_reorder_result_t direct_res = QLINQ_REORDER_OK;
  if (try_emit_head_direct(r, t, conn, track, ev, now_ms, &direct_res))
    return direct_res;

  bool is_expired = ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED;
  size_t obj_size = is_expired ? 0U : ev->object.size;
  size_t charge = obj_size <= SIZE_MAX - 2U ? obj_size + 2U : SIZE_MAX;

  /* bound pressure eviction at incoming object_id so it never steps past it */
  while (r->allow_fixedrate_heuristics && head->active_count != 0 &&
         (head->startup || head->next_object_id < ev->object.object_id) &&
         (ev->object.object_id - head->next_object_id >= r->capacity ||
          charge > r->max_bytes - r->bytes)) {
    uint64_t prev_next = head->next_object_id;
    bool prev_startup = head->startup;
    if (!advance_fixedrate_bounded(r, t, conn, track, now_ms, true,
                                   ev->object.object_id))
      return QLINQ_REORDER_EMIT_FAILED;
    head = qlinq_reorder_head(r);
    if (head->next_object_id == prev_next && head->startup == prev_startup)
      break;
  }

  if (ev->object.group_id != head->group_id ||
      ev->object.object_id < head->next_object_id)
    return QLINQ_REORDER_OK;

  if (r->allow_fixedrate_heuristics && head->active_count == 0 &&
      ev->object.object_id - head->next_object_id >= r->capacity) {
    /* slide an empty reorder window forward across a long fixed-rate outage */
    uint64_t min_keep = ev->object.object_id - (r->capacity - 1U);
    uint64_t already_retired = 0;
    for (size_t i = 0; i < r->capacity; i++) {
      qlinq_reorder_slot_t *s = &head->slots[i];
      if (s->active && s->object_id < min_keep) {
        if (s->retired && s->object_id >= head->next_object_id)
          already_retired++;
        release_group_slot(r, head, s);
      }
    }
    if (r->objects_lost && !head->startup && min_keep > head->next_object_id) {
      uint64_t skipped = min_keep - head->next_object_id;
      if (skipped > already_retired)
        *r->objects_lost += skipped - already_retired;
    }
    head->next_object_id = min_keep;
  }

  /* re-check immediate emission if pressure eviction advanced next_object_id */
  if (try_emit_head_direct(r, t, conn, track, ev, now_ms, &direct_res))
    return direct_res;

  qlinq_reorder_result_t res = buffer_group_record(r, head, ev, now_ms);
  if (res != QLINQ_REORDER_OK)
    return res;

  return drain_reorder(r, t, conn, track) ? QLINQ_REORDER_OK
                                          : QLINQ_REORDER_EMIT_FAILED;
}

static void retire_group_object(qlinq_reorder_t *r, qlinq_reorder_group_t *g,
                                uint64_t object_id, int64_t now_ms) {
  if (object_id < g->next_object_id)
    return;
  if (g->startup && object_id == 0) {
    g->startup = false;
    g->next_object_id = 0;
  }
  if (object_id - g->next_object_id >= r->capacity)
    return;
  size_t idx = (size_t)(object_id % r->capacity);
  qlinq_reorder_slot_t *entry = &g->slots[idx];
  if (entry->active && entry->object_id < g->next_object_id)
    release_group_slot(r, g, entry);
  if (!entry->active) {
    entry->object_id = object_id;
    entry->received_at_ms = now_ms;
    entry->active = true;
    entry->retired = true;
  } else if (entry->object_id == object_id) {
    entry->retired = true;
  }
}

bool qlinq_reorder_object_lost(qlinq_reorder_t *r, const transport_t *t,
                               transport_conn_t *conn,
                               const moq_track_id_t *track,
                               const transport_event_t *ev) {
  if (t)
    r->last_transport = t;
  if (!qlinq_reorder_sync_baseline(r, conn, track))
    return false;

  transport_conn_t *use_conn = conn ? conn : ev->conn;
  int64_t now_ms = transport_now_ms(t);
  if (!qlinq_reorder_head(r)->initialized)
    init_first_group(r, t, track, use_conn, ev->object.group_id,
                     ev->object.object_id, now_ms);

  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (ev->object.group_id < head->group_id) {
    if (!r->past_first_group && !r->head_emitted) {
      if (r->speculative_head) {
        init_head_group(r, t, track, use_conn, ev->object.group_id,
                        ev->object.object_id, now_ms, true);
        r->speculative_head = false;
      } else if (!staged->initialized && demote_head_to_staged(r, now_ms)) {
        init_head_group(r, t, track, use_conn, ev->object.group_id,
                        ev->object.object_id, now_ms, true);
      } else {
        return true;
      }
    } else {
      return true;
    }
  } else if (ev->object.group_id > head->group_id) {
    if (!staged->initialized && head_group_settled(r, t, conn, track)) {
      if (!leave_head_group(r, conn, track))
        return false;
      init_head_group(r, t, track, use_conn, ev->object.group_id,
                      ev->object.object_id, now_ms, false);
    } else {
      if (!staged->initialized) {
        if (!open_staged_group(r, t, track, use_conn, ev->object.group_id,
                               ev->object.object_id, now_ms))
          return false;
      } else if (ev->object.group_id > staged->group_id) {
        if (!leave_head_group(r, conn, track))
          return false;
        promote_staged_group(r);
        if (!drain_head_only(r, conn, track))
          return false;
        if (!open_staged_group(r, t, track, use_conn, ev->object.group_id,
                               ev->object.object_id, now_ms))
          return false;
      }
      staged = qlinq_reorder_staged(r);
      if (ev->object.group_id == staged->group_id)
        retire_group_object(r, staged, ev->object.object_id, now_ms);
      return drain_reorder(r, t, conn, track);
    }
  } else if (r->speculative_head) {
    r->speculative_head = false;
    r->awaiting_baseline = false;
    init_head_group(r, t, track, use_conn, ev->object.group_id,
                    ev->object.object_id, now_ms, true);
  }

  head = qlinq_reorder_head(r);
  if (ev->object.group_id == head->group_id)
    retire_group_object(r, head, ev->object.object_id, now_ms);
  return drain_reorder(r, t, conn, track);
}
