#include "qlinq_reorder.h"
#include "transport_recovery.h"
#include <stdlib.h>
#include <string.h>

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

/* Disjoint ranges are sorted by (group, object). Find the first one whose
 * end is at or beyond the requested position. */
static size_t loss_lower_bound(const qlinq_reorder_t *r, uint64_t group_id,
                               uint64_t object_id) {
  size_t lo = 0, hi = r->loss_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const qlinq_reorder_loss_range_t *a = &r->losses[mid];
    if (a->group_id < group_id ||
        (a->group_id == group_id && a->last < object_id))
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}

static bool loss_recorded(const qlinq_reorder_t *r, uint64_t group_id,
                          uint64_t object_id) {
  size_t i = loss_lower_bound(r, group_id, object_id);
  return i < r->loss_count && r->losses[i].group_id == group_id &&
         r->losses[i].first <= object_id;
}

/* A terminal notification and a gap can describe the same loss, in either
 * order and even when its group had no reorder slot. Merge adjacent ranges. */
static void count_losses(qlinq_reorder_t *r, uint64_t group_id, uint64_t first,
                         uint64_t last) {
  qlinq_reorder_loss_range_t *ranges = r->losses;
  size_t lo = loss_lower_bound(r, group_id, first ? first - 1 : 0);

  /* Bulk skips end before their stop ID. UINT64_MAX itself is charged
   * separately so the length of a single request always fits. */
  uint64_t missing = last - first + 1;
  size_t end = lo;
  while (end < r->loss_count && ranges[end].group_id == group_id &&
         (last == UINT64_MAX || ranges[end].first <= last + 1)) {
    const qlinq_reorder_loss_range_t *a = &ranges[end++];
    uint64_t from = a->first > first ? a->first : first;
    uint64_t to = a->last < last ? a->last : last;
    if (from <= to)
      missing -= to - from + 1;
    if (a->first < first)
      first = a->first;
    if (a->last > last)
      last = a->last;
  }
  if (!missing)
    return;
  qlinq_reorder_count_loss(r->objects_lost, missing);

  if (lo == end && r->loss_count == r->capacity) {
    /* A new range displaces the oldest one in the bounded history. */
    if (lo == 0)
      return;
    memmove(ranges, ranges + 1, (lo - 1) * sizeof(*ranges));
    lo--;
  } else {
    memmove(ranges + lo + 1, ranges + end,
            (r->loss_count - end) * sizeof(*ranges));
    r->loss_count = r->loss_count - (end - lo) + 1;
  }
  ranges[lo] = (qlinq_reorder_loss_range_t){group_id, first, last};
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

/* No buffered records fall before stop. Slots can still mark a partial or
 * already-retired object whose records have been drained. */
static void skip_empty_before(qlinq_reorder_t *r, qlinq_reorder_group_t *g,
                              uint64_t stop) {
  if (!g->startup && g->next_object_id < stop)
    count_losses(r, g->group_id, g->next_object_id, stop - 1);
  for (size_t i = 0; i < r->capacity; i++) {
    qlinq_reorder_slot_t *slot = &g->slots[i];
    if (slot->active && slot->object_id < stop)
      release_group_slot(r, g, slot);
  }
  g->next_object_id = stop;
}

static void advance_object(qlinq_reorder_group_t *g) {
  if (g->next_object_id == UINT64_MAX)
    g->exhausted = true;
  else
    g->next_object_id++;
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
  g->exhausted = false;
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

static bool earliest_observed_id(const qlinq_reorder_t *r,
                                 const qlinq_reorder_group_t *g,
                                 const transport_t *t, transport_conn_t *conn,
                                 const moq_track_id_t *track,
                                 bool include_assemblers, uint64_t *best) {
  bool found = false;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *slot = &g->slots[i];
    if (slot->active && slot->object_id >= g->next_object_id &&
        (!found || slot->object_id < *best)) {
      *best = slot->object_id;
      found = true;
    }
  }
  if (include_assemblers) {
    uint64_t asm_best = 0;
    if (transport_rx_history_earliest_object(t, conn, track, g->group_id,
                                             g->next_object_id, &asm_best) &&
        (!found || asm_best < *best)) {
      *best = asm_best;
      found = true;
    }
  }
  return found;
}

static bool control_confirmed_no_earlier(const transport_t *t,
                                         transport_conn_t *conn,
                                         const moq_track_id_t *track,
                                         uint64_t target_group) {
  if (!conn || !track)
    return false;
  uint64_t early = 0;
  if (transport_rx_history_earliest_group(t, conn, track, target_group, &early))
    return false;
  return transport_rx_history_past_group(conn, track, target_group);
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
  if (transport_rx_history_earliest_group(t, conn, track, ceiling,
                                          &early_gid)) {
    head->group_id = early_gid;
    head->next_object_id = 0;
    head->startup = false;
    r->speculative_head = false;
    r->awaiting_baseline = false;
    uint64_t base_gid = 0, base_oid = 0;
    if (transport_rx_history_baseline(conn, track, &base_gid, &base_oid) &&
        base_gid == early_gid && base_oid != UINT64_MAX)
      head->next_object_id = base_oid + 1U;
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
  if (staged->initialized &&
      transport_rx_history_pending_between(t, conn, track, head->group_id,
                                           staged->group_id))
    return false;
  return transport_rx_history_group_settled(
      t, conn, track, head->group_id, head->next_object_id, head->exhausted,
      r->checkpoint_recovery);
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

static size_t event_object_size(const transport_event_t *ev) {
  return ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED ? 0 : ev->object.size;
}

static bool emit_or_expire_record(qlinq_reorder_t *r, uint64_t group_id,
                                  uint64_t object_id, const uint8_t *data,
                                  size_t size, bool keyframe, uint8_t priority,
                                  bool has_playout_deadline,
                                  uint64_t playout_expires_ns,
                                  bool expired_placeholder) {
  if (expired_placeholder) {
    if (r->expired)
      r->expired(r->emit_ctx, group_id, object_id);
    return true;
  }
  if (has_playout_deadline && r->last_transport &&
      transport_now_ns(r->last_transport) >= playout_expires_ns) {
    r->last_transport->stats.ep.records_expired_at_playout++;
    if (r->expired)
      r->expired(r->emit_ctx, group_id, object_id);
    return true;
  }
  bool previous_has_deadline = r->emitting_has_playout_deadline;
  uint64_t previous_expiry = r->emitting_expires_ns;
  r->emitting_has_playout_deadline = has_playout_deadline;
  r->emitting_expires_ns = has_playout_deadline ? playout_expires_ns : 0;
  bool ok =
      r->emit(r->emit_ctx, group_id, object_id, data, size, keyframe, priority);
  r->emitting_has_playout_deadline = previous_has_deadline;
  r->emitting_expires_ns = previous_expiry;
  return ok;
}

static bool drain_head_only(qlinq_reorder_t *r, transport_conn_t *conn,
                            const moq_track_id_t *track) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (r->awaiting_baseline || head->startup)
    return true;
  while (head->initialized) {
    size_t idx = (size_t)(head->next_object_id % r->capacity);
    qlinq_reorder_slot_t *entry = &head->slots[idx];
    if (!entry->active || entry->object_id != head->next_object_id) {
      /* A marker received between the two buffered groups had no slot.
       * Honor it when that group opens, even without a gap timer. */
      if (head->exhausted ||
          !loss_recorded(r, head->group_id, head->next_object_id))
        break;
      advance_object(head);
      continue;
    }

    if (entry->retired) {
      uint64_t object_id = entry->object_id;
      while (entry->records) {
        qlinq_reorder_record_t *rec = pop_group_record(r, head, entry);
        bool ok = emit_or_expire_record(
            r, head->group_id, object_id, rec->data, rec->size, rec->keyframe,
            rec->priority, rec->has_playout_deadline, rec->playout_expires_ns,
            rec->expired_placeholder);
        free(rec);
        if (!ok)
          return false;
        r->head_emitted = true;
      }
      release_group_slot(r, head, entry);
      advance_object(head);
      continue;
    }

    while (entry->records &&
           entry->records->symbol_index == entry->next_symbol) {
      qlinq_reorder_record_t *rec = pop_group_record(r, head, entry);
      uint64_t object_id = entry->object_id;
      entry->next_symbol = (uint16_t)(entry->next_symbol + rec->symbol_span);
      bool done = entry->records == NULL &&
                  ((entry->data_symbols > 0 &&
                    entry->next_symbol >= entry->data_symbols) ||
                   transport_rx_history_object_is_terminal(
                       conn, track, head->group_id, object_id));
      if (done) {
        release_group_slot(r, head, entry);
        advance_object(head);
      }
      bool ok = emit_or_expire_record(
          r, head->group_id, object_id, rec->data, rec->size, rec->keyframe,
          rec->priority, rec->has_playout_deadline, rec->playout_expires_ns,
          rec->expired_placeholder);
      free(rec);
      if (!ok)
        return false;
      r->head_emitted = true;
      if (done)
        break;
    }

    if (!entry->active || entry->object_id != head->next_object_id)
      continue;

    if (entry->records == NULL &&
        ((entry->data_symbols > 0 &&
          entry->next_symbol >= entry->data_symbols) ||
         transport_rx_history_object_is_terminal(conn, track, head->group_id,
                                                 entry->object_id))) {
      release_group_slot(r, head, entry);
      advance_object(head);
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
    uint64_t first_id;
    if (earliest_observed_id(r, head, NULL, NULL, NULL, false, &first_id))
      head->next_object_id = first_id;
    head->startup = false;
    r->awaiting_baseline = false;
  }
  if (!drain_head_only(r, conn, track))
    return false;
  while (head->active_count != 0) {
    if (!drain_head_only(r, conn, track))
      return false;
    if (head->active_count == 0)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r, head);
    if (!next)
      break;
    if (next->object_id == head->next_object_id) {
      size_t hidx = (size_t)(head->next_object_id % r->capacity);
      qlinq_reorder_slot_t *hslot = &head->slots[hidx];
      if (!hslot->retired)
        count_losses(r, head->group_id, head->next_object_id,
                     head->next_object_id);
      hslot->retired = true;
      continue;
    }
    skip_empty_before(r, head, next->object_id);
  }

  /* account for unreceived tail objects known from the group frontier */
  if (conn && track && r->objects_lost &&
      (!r->has_end_bound || head->group_id <= r->end_group_id)) {
    bool has_max = false, closed = false;
    uint64_t max_oid = 0, final_oid = 0;
    if (transport_rx_history_group_status(conn, track, head->group_id, &has_max,
                                          &max_oid, &closed, &final_oid)) {
      uint64_t bound = closed ? final_oid : (has_max ? max_oid : 0);
      if (r->has_end_bound && head->group_id == r->end_group_id &&
          bound > r->end_object_id)
        bound = r->end_object_id;
      if ((closed || has_max) && !qlinq_reorder_group_past(head, bound)) {
        skip_empty_before(r, head, bound);
        const qlinq_reorder_slot_t *last = &head->slots[bound % r->capacity];
        if (!(last->active && last->object_id == bound && last->retired))
          count_losses(r, head->group_id, bound, bound);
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
  uint64_t min_floor =
      object_id >= r->capacity ? object_id - r->capacity + 1U : 0;
  uint64_t asm_earliest = 0;
  if (transport_rx_history_earliest_object(t, conn, track, group_id, min_floor,
                                           &asm_earliest) &&
      asm_earliest < floor_id)
    floor_id = asm_earliest;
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
  if (qlinq_reorder_group_past(g, ev->object.object_id) ||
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
  if (qlinq_reorder_group_past(g, ev->object.object_id))
    return QLINQ_REORDER_OK;
  bool symbol_framed = ev->block_symbol_framed;
  uint16_t sym_idx = symbol_framed ? ev->block_symbol_index : 0U;
  uint16_t sym_span = symbol_framed ? ev->block_symbol_span : 1U;
  uint16_t data_syms = symbol_framed ? ev->block_data_symbols : 1U;
  size_t obj_size = event_object_size(ev);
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
  rec->priority = ev->object.priority;
  rec->expired_placeholder = ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED;
  rec->has_playout_deadline = ev->has_playout_deadline;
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
    uint64_t first_id = max_object_id;
    (void)earliest_observed_id(r, head, t, conn, track, !force_step, &first_id);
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

    uint64_t limit_id = next->object_id == head->next_object_id
                            ? head->next_object_id + 1U
                            : (next->object_id < max_object_id ? next->object_id
                                                               : max_object_id);
    uint64_t group_id = head->group_id;
    bool progressed = false;
    while (head->group_id == group_id && head->next_object_id < limit_id) {
      if (!force_step && transport_rx_history_has_assembler(
                             conn, track, head->group_id, head->next_object_id))
        break;
      size_t idx = (size_t)(head->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &head->slots[idx];
      if (slot->active && slot->object_id == head->next_object_id) {
        /* retire an active head slot blocked on an intra-block symbol gap */
        if (!slot->retired)
          count_losses(r, head->group_id, head->next_object_id,
                       head->next_object_id);
        slot->retired = true;
        if (!drain_reorder(r, t, conn, track))
          return false;
        head = qlinq_reorder_head(r);
      } else {
        count_losses(r, head->group_id, head->next_object_id,
                     head->next_object_id);
        advance_object(head);
      }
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
  /* Reopening a group needs its terminal markers even without statistics. */
  r->losses = calloc(capacity, sizeof(*r->losses));
  if (!r->losses) {
    free(r->groups[0].slots);
    r->groups[0].slots = NULL;
    return false;
  }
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
  r->loss_count = 0;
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
  free(r->losses);
  r->losses = NULL;
  r->capacity = 0;
}

bool qlinq_reorder_has_pending(const qlinq_reorder_t *r) {
  return r &&
         (r->groups[0].active_count != 0 || r->groups[1].active_count != 0);
}

bool qlinq_reorder_has_pending_through(const qlinq_reorder_t *r,
                                       uint64_t group_id, uint64_t object_id) {
  if (!r)
    return false;
  for (size_t g = 0; g < QLINQ_REORDER_GROUP_SLOTS; g++) {
    const qlinq_reorder_group_t *grp = &r->groups[g];
    if (!grp->slots || !grp->initialized || grp->active_count == 0)
      continue;
    if (grp->group_id < group_id)
      return true;
    if (grp->group_id > group_id)
      continue;
    for (size_t i = 0; i < r->capacity; i++) {
      const qlinq_reorder_slot_t *s = &grp->slots[i];
      if (s->active && s->record_count > 0 && s->object_id <= object_id)
        return true;
    }
  }
  return false;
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

size_t qlinq_reorder_pending_data_records(const qlinq_reorder_t *r) {
  if (!r)
    return 0;
  size_t total = 0;
  for (size_t g = 0; g < QLINQ_REORDER_GROUP_SLOTS; g++) {
    if (!r->groups[g].slots || !r->groups[g].initialized)
      continue;
    for (size_t i = 0; i < r->capacity; i++) {
      const qlinq_reorder_slot_t *s = &r->groups[g].slots[i];
      if (!s->active)
        continue;
      for (const qlinq_reorder_record_t *rec = s->records; rec; rec = rec->next)
        if (!rec->expired_placeholder)
          total++;
    }
  }
  return total;
}

bool qlinq_reorder_sync_baseline(qlinq_reorder_t *r, transport_conn_t *conn,
                                 const moq_track_id_t *track) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (!head || !head->slots || !conn || !track)
    return true;
  transport_t *t = conn->transport;
  if (t)
    r->last_transport = t;
  if (!r->checkpoint_recovery)
    return head->initialized ? drain_reorder(r, t, conn, track) : true;

  reconcile_speculative_head(r, t, conn, track);
  head = qlinq_reorder_head(r);
  uint64_t group_id = 0, base_oid = 0;
  if (!transport_rx_history_baseline(conn, track, &group_id, &base_oid) ||
      base_oid == UINT64_MAX)
    return head->initialized ? drain_reorder(r, t, conn, track) : true;

  uint64_t start_id = base_oid + 1U;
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
         transport_rx_history_object_is_terminal(conn, track, head->group_id,
                                                 hslot->object_id)))))
    return 0;
  if (transport_rx_history_has_assembler(conn, track, head->group_id,
                                         head->next_object_id))
    return staged_dl;
  const qlinq_reorder_slot_t *next = earliest_pending_slot(r, head);
  if (!next)
    return staged_dl;
  int64_t head_dl = next->received_at_ms > INT64_MAX - timeout
                        ? INT64_MAX
                        : next->received_at_ms + timeout;
  return head_dl < staged_dl ? head_dl : staged_dl;
}

bool qlinq_reorder_advance_fixedrate(qlinq_reorder_t *r, transport_t *t,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     int64_t now_ms, bool force_step) {
  if (r && t)
    r->last_transport = t;
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  if (!head || !head->slots || !head->initialized)
    return true;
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

static bool group_slot_ready_for_settle(const qlinq_reorder_t *r,
                                        transport_conn_t *conn,
                                        const moq_track_id_t *track,
                                        const qlinq_reorder_group_t *g,
                                        uint64_t object_id) {
  const qlinq_reorder_slot_t *s = &g->slots[object_id % r->capacity];
  if (!s->active || s->object_id != object_id)
    return loss_recorded(r, g->group_id, object_id);
  if (s->retired)
    return true;
  if (!s->symbol_framed)
    return s->records != NULL || s->next_symbol > 0;
  uint32_t next_sym = s->next_symbol;
  for (const qlinq_reorder_record_t *rec = s->records; rec; rec = rec->next) {
    if (rec->symbol_index < next_sym)
      continue;
    if (rec->symbol_index > next_sym)
      return false;
    next_sym += rec->symbol_span;
  }
  if (s->data_symbols > 0)
    return next_sym >= s->data_symbols;
  return next_sym > 0 && transport_rx_history_object_is_terminal(
                             conn, track, g->group_id, object_id);
}

static uint64_t group_settle_start_id(const qlinq_reorder_t *r,
                                      const qlinq_reorder_group_t *g,
                                      bool is_head) {
  uint64_t start = g->next_object_id;
  if (g->startup || (is_head && r->awaiting_baseline)) {
    uint64_t first_id;
    if (earliest_observed_id(r, g, NULL, NULL, NULL, false, &first_id))
      start = first_id;
  }
  return start;
}

static bool group_contiguous_through(const qlinq_reorder_t *r,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     const qlinq_reorder_group_t *g,
                                     bool is_head, uint64_t end_object_id) {
  if (!g || !g->initialized)
    return false;
  if (qlinq_reorder_group_past(g, end_object_id))
    return true;
  if (!g->slots || !r->capacity)
    return false;
  uint64_t start = group_settle_start_id(r, g, is_head);
  if (start > end_object_id || end_object_id - start >= r->capacity)
    return false;
  for (uint64_t oid = start;; oid++) {
    if (!group_slot_ready_for_settle(r, conn, track, g, oid))
      return false;
    if (oid == end_object_id)
      return true;
  }
}

static bool group_has_no_internal_gaps(const qlinq_reorder_t *r,
                                       transport_conn_t *conn,
                                       const moq_track_id_t *track,
                                       const qlinq_reorder_group_t *g,
                                       bool is_head) {
  if (!g || !g->initialized || g->active_count == 0)
    return true;
  if (!g->slots || !r->capacity)
    return false;
  uint64_t max_oid = 0;
  bool found = false;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *s = &g->slots[i];
    if (!s->active)
      continue;
    if (!found || s->object_id > max_oid) {
      max_oid = s->object_id;
      found = true;
    }
  }
  return !found ||
         group_contiguous_through(r, conn, track, g, is_head, max_oid);
}

bool qlinq_reorder_can_settle_flush(const qlinq_reorder_t *r,
                                    transport_conn_t *conn,
                                    const moq_track_id_t *track,
                                    uint64_t group_id, uint64_t object_id) {
  if (!r)
    return true;
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  if (!head || !head->initialized)
    return true;
  if (r->speculative_head)
    return false;
  if (head->group_id > group_id)
    return true;
  if (head->group_id == group_id)
    return group_contiguous_through(r, conn, track, head, true, object_id);
  const qlinq_reorder_group_t *staged = qlinq_reorder_staged_const(r);
  if (!group_has_no_internal_gaps(r, conn, track, head, true))
    return false;
  if (!staged || !staged->initialized || staged->group_id < group_id)
    return false;
  if (staged->group_id > group_id)
    return true;
  return group_contiguous_through(r, conn, track, staged, false, object_id);
}

bool qlinq_reorder_flush(qlinq_reorder_t *r, transport_conn_t *conn,
                         const moq_track_id_t *track) {
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  if (!head || !head->slots || !head->initialized)
    return true;
  if (!flush_head_group(r, conn, track))
    return false;
  if (qlinq_reorder_staged_const(r)->initialized) {
    promote_staged_group(r);
    if (!flush_head_group(r, conn, track))
      return false;
  }
  qlinq_reorder_reset(r);
  return true;
}

void qlinq_reorder_truncate_after(qlinq_reorder_t *r, uint64_t group_id,
                                  uint64_t object_id) {
  if (!r)
    return;
  r->has_end_bound = true;
  r->end_group_id = group_id;
  r->end_object_id = object_id;
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (staged->initialized) {
    if (staged->group_id > group_id) {
      clear_group_slot(r, staged);
    } else if (staged->group_id == group_id && staged->slots) {
      for (size_t i = 0; i < r->capacity; i++) {
        if (staged->slots[i].active && staged->slots[i].object_id > object_id)
          release_group_slot(r, staged, &staged->slots[i]);
      }
    }
  }
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (head->initialized) {
    if (head->group_id > group_id) {
      clear_group_slot(r, head);
      reset_head_flags(r, true);
    } else if (head->group_id == group_id && head->slots) {
      for (size_t i = 0; i < r->capacity; i++) {
        if (head->slots[i].active && head->slots[i].object_id > object_id)
          release_group_slot(r, head, &head->slots[i]);
      }
    }
  }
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
  if (transport_rx_history_earliest_group(t, conn, track, group_id,
                                          &early_gid)) {
    init_head_group(r, t, track, conn, early_gid, 0, now_ms, true);
    return;
  }
  if (control_confirmed_no_earlier(t, conn, track, group_id)) {
    init_head_group(r, t, track, conn, group_id, object_id, now_ms, true);
    return;
  }
  if (r->allow_fixedrate_heuristics || (conn && conn->hello_received)) {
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
       transport_rx_history_object_is_terminal(conn, track, head->group_id,
                                               entry->object_id))) {
    release_group_slot(r, head, entry);
    advance_object(head);
  }
  size_t obj_size = event_object_size(ev);
  if (!emit_or_expire_record(r, ev->object.group_id, ev->object.object_id,
                             ev->object.data, obj_size, ev->object.is_keyframe,
                             ev->object.priority, ev->has_playout_deadline,
                             ev->playout_expires_ns,
                             ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED)) {
    *out_res = QLINQ_REORDER_EMIT_FAILED;
    return true;
  }
  r->head_emitted = true;
  *out_res = drain_reorder(r, t, conn, track) ? QLINQ_REORDER_OK
                                              : QLINQ_REORDER_EMIT_FAILED;
  return true;
}

static bool slide_staged_to_head(qlinq_reorder_t *r, transport_conn_t *conn,
                                 const moq_track_id_t *track) {
  if (!leave_head_group(r, conn, track))
    return false;
  promote_staged_group(r);
  return drain_head_only(r, conn, track);
}

typedef struct {
  qlinq_reorder_group_t *group;
  int64_t now_ms;
  bool existing_staged;
} reorder_target_t;

static qlinq_reorder_result_t
resolve_event_group(qlinq_reorder_t *r, transport_t *t, transport_conn_t *conn,
                    const moq_track_id_t *track, const transport_event_t *ev,
                    bool is_loss, reorder_target_t *target) {
  if (t)
    r->last_transport = t;
  if (!qlinq_reorder_sync_baseline(r, conn, track))
    return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;

  transport_conn_t *use_conn = conn ? conn : ev->conn;
  int64_t now_ms = transport_now_ms(t);
  *target = (reorder_target_t){.now_ms = now_ms};
  uint64_t group_id = ev->object.group_id, object_id = ev->object.object_id;
  if (!qlinq_reorder_head(r)->initialized)
    init_first_group(r, t, track, use_conn, group_id, object_id, now_ms);

  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  qlinq_reorder_group_t *staged = qlinq_reorder_staged(r);
  if (group_id < head->group_id) {
    if (r->past_first_group || r->head_emitted)
      return QLINQ_REORDER_OK;
    if (!r->speculative_head && !demote_head_to_staged(r, now_ms))
      return QLINQ_REORDER_OK;
    init_head_group(r, t, track, use_conn, group_id, object_id, now_ms, true);
    r->speculative_head = false;
  } else if (group_id > head->group_id) {
    bool newer_than_staged = staged->initialized && group_id > staged->group_id;
    if (newer_than_staged) {
      if (!slide_staged_to_head(r, conn, track))
        return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;
      staged = qlinq_reorder_staged(r);
    }

    if (staged->initialized && group_id == staged->group_id) {
      target->group = staged;
      target->existing_staged = true;
      return QLINQ_REORDER_OK;
    } else if (!staged->initialized &&
               ((newer_than_staged && is_loss) ||
                !head_group_settled(r, t, conn, track) ||
                transport_rx_history_pending_between(
                    t, conn, track, head->group_id, group_id))) {
      if (!open_staged_group(r, t, track, use_conn, group_id, object_id,
                             now_ms))
        return QLINQ_REORDER_NO_MEMORY;
      target->group = qlinq_reorder_staged(r);
      return QLINQ_REORDER_OK;
    } else if (staged->initialized && is_loss) {
      /* an intermediate loss alone cannot displace either observed group */
      return drain_reorder(r, t, conn, track) ? QLINQ_REORDER_OK
                                              : QLINQ_REORDER_EMIT_FAILED;
    } else if (staged->initialized && r->speculative_head &&
               !control_confirmed_no_earlier(t, conn, track, group_id)) {
      r->speculative_head = false;
      init_head_group(r, t, track, use_conn, group_id, object_id, now_ms, true);
    } else {
      if (!leave_head_group(r, conn, track))
        return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;
      init_head_group(r, t, track, use_conn, group_id, object_id, now_ms,
                      false);
    }
  } else if (r->speculative_head) {
    r->speculative_head = false;
    init_head_group(r, t, track, use_conn, group_id, object_id, now_ms, true);
  }

  target->group = qlinq_reorder_head(r);
  return QLINQ_REORDER_OK;
}

/* Data and terminal loss markers share the same window. Drain earlier
 * buffered records before sliding over an outage, stopping at the new ID. */
static bool make_head_room(qlinq_reorder_t *r, transport_t *t,
                           transport_conn_t *conn, const moq_track_id_t *track,
                           const transport_event_t *ev, int64_t now_ms,
                           size_t charge) {
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  uint64_t group_id = ev->object.group_id;
  uint64_t object_id = ev->object.object_id;
  while (r->allow_fixedrate_heuristics && head->group_id == group_id &&
         head->active_count != 0 &&
         !qlinq_reorder_group_past(head, object_id) &&
         (head->startup || head->next_object_id < object_id) &&
         (object_id - head->next_object_id >= r->capacity ||
          charge > r->max_bytes - r->bytes)) {
    uint64_t prev_next = head->next_object_id;
    bool prev_startup = head->startup;
    if (!advance_fixedrate_bounded(r, t, conn, track, now_ms, true, object_id))
      return false;
    head = qlinq_reorder_head(r);
    if (head->next_object_id == prev_next && head->startup == prev_startup)
      break;
  }

  if (group_id != head->group_id || qlinq_reorder_group_past(head, object_id))
    return true;

  if (r->allow_fixedrate_heuristics && head->active_count == 0 &&
      object_id - head->next_object_id >= r->capacity) {
    /* slide an empty reorder window forward across a long fixed-rate outage */
    uint64_t min_keep = object_id - (r->capacity - 1U);
    skip_empty_before(r, head, min_keep);
  }

  return true;
}

qlinq_reorder_result_t qlinq_reorder_receive(qlinq_reorder_t *r, transport_t *t,
                                             transport_conn_t *conn,
                                             const moq_track_id_t *track,
                                             const transport_event_t *ev) {
  reorder_target_t target;
  qlinq_reorder_result_t result =
      resolve_event_group(r, t, conn, track, ev, false, &target);
  if (result != QLINQ_REORDER_OK || !target.group)
    return result;
  if (target.group == qlinq_reorder_staged(r)) {
    result = buffer_group_record(r, target.group, ev, target.now_ms);
    if (!target.existing_staged || result != QLINQ_REORDER_LIMIT ||
        !r->allow_fixedrate_heuristics)
      return result;
    if (!slide_staged_to_head(r, conn, track))
      return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;
  }

  int64_t now_ms = target.now_ms;
  qlinq_reorder_group_t *head = qlinq_reorder_head(r);
  if (qlinq_reorder_group_past(head, ev->object.object_id))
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
  size_t obj_size = event_object_size(ev);
  size_t charge = obj_size <= SIZE_MAX - 2U ? obj_size + 2U : SIZE_MAX;

  if (!make_head_room(r, t, conn, track, ev, now_ms, charge))
    return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;
  head = qlinq_reorder_head(r);
  if (ev->object.group_id != head->group_id ||
      qlinq_reorder_group_past(head, ev->object.object_id))
    return QLINQ_REORDER_OK;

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
  if (qlinq_reorder_group_past(g, object_id))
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

qlinq_reorder_result_t qlinq_reorder_object_lost(qlinq_reorder_t *r,
                                                 transport_t *t,
                                                 transport_conn_t *conn,
                                                 const moq_track_id_t *track,
                                                 const transport_event_t *ev) {
  /* Sync can drain a partially delivered object past the cursor, and a loss
   * between buffered groups has no target slot. Count before either happens. */
  uint64_t group_id = ev->object.group_id, object_id = ev->object.object_id;
  count_losses(r, group_id, object_id, object_id);

  reorder_target_t target;
  qlinq_reorder_result_t res =
      resolve_event_group(r, t, conn, track, ev, true, &target);
  if (res != QLINQ_REORDER_OK || !target.group)
    return res;
  if (r->allow_fixedrate_heuristics &&
      !qlinq_reorder_group_past(target.group, object_id) &&
      object_id - target.group->next_object_id >= r->capacity) {
    if (target.group == qlinq_reorder_staged(r) &&
        !slide_staged_to_head(r, conn, track))
      return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;
    if (!make_head_room(r, t, conn, track, ev, target.now_ms, 0))
      return QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED;
    target.group = qlinq_reorder_head(r);
  }
  if (target.group->group_id == group_id)
    retire_group_object(r, target.group, object_id, target.now_ms);
  return drain_reorder(r, t, conn, track) ? QLINQ_REORDER_OK
                                          : QLINQ_REORDER_EMIT_FAILED;
}
