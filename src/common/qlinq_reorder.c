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
  int64_t timeout = (int64_t)t->fec_assembler_timeout_ms;
  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, track);
  if (profile.policy.enabled && profile.policy.max_object_age_ms != 0 &&
      profile.policy.max_object_age_ms < (uint64_t)timeout)
    timeout = (int64_t)profile.policy.max_object_age_ms;
  return timeout > 0 ? timeout : 1;
}

static void release_slot(qlinq_reorder_t *r, qlinq_reorder_slot_t *slot) {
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
    r->active_count--;
  }
  memset(slot, 0, sizeof(*slot));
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

static qlinq_reorder_record_t *pop_slot_record(qlinq_reorder_t *r,
                                               qlinq_reorder_slot_t *slot) {
  qlinq_reorder_record_t *rec = slot->records;
  if (!rec)
    return NULL;
  slot->records = rec->next;
  slot->record_count--;
  slot->bytes -= rec->charge;
  r->bytes -= rec->charge;
  if (slot->record_count == 0)
    r->active_count--;
  return rec;
}

static const qlinq_reorder_slot_t *
earliest_pending_slot(const qlinq_reorder_t *r) {
  const qlinq_reorder_slot_t *best = NULL;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *slot = &r->slots[i];
    if (!slot->active || slot->record_count == 0 ||
        slot->object_id < r->next_object_id)
      continue;
    if (!best || slot->object_id < best->object_id)
      best = slot;
  }
  return best;
}

static uint64_t earliest_observed_id(const qlinq_reorder_t *r,
                                     const transport_t *t,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     bool include_assemblers) {
  uint64_t best = UINT64_MAX;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *slot = &r->slots[i];
    if (slot->active && slot->object_id >= r->next_object_id &&
        slot->object_id < best)
      best = slot->object_id;
  }
  if (include_assemblers && t && conn && track) {
    const track_subscription_t *sub =
        transport_subscriptions_find_const(&conn->receive_subscriptions, track);
    if (sub) {
      for (size_t i = transport_next_assembler(conn, 0);
           i < t->limits.max_active_receive_objects_per_peer;
           i = transport_next_assembler(conn, i + 1U)) {
        const frame_assembler_t *a = &conn->receive->assemblers[i];
        if (a->total_symbols != 0 && a->track_id == sub->alias &&
            a->group_id == r->group_id && a->object_id >= r->next_object_id &&
            a->object_id < best)
          best = a->object_id;
      }
    }
  }
  return best;
}

static bool drain_reorder(qlinq_reorder_t *r, transport_conn_t *conn,
                          const moq_track_id_t *track) {
  if (r->awaiting_baseline || r->startup)
    return true;
  while (r->initialized) {
    size_t idx = (size_t)(r->next_object_id % r->capacity);
    qlinq_reorder_slot_t *entry = &r->slots[idx];
    if (!entry->active || entry->object_id != r->next_object_id)
      break;

    if (entry->retired) {
      uint64_t object_id = entry->object_id;
      while (entry->records) {
        qlinq_reorder_record_t *rec = pop_slot_record(r, entry);
        bool ok = r->emit(r->emit_ctx, r->group_id, object_id, rec->data,
                          rec->size, rec->keyframe, rec->priority);
        free(rec);
        if (!ok)
          return false;
      }
      release_slot(r, entry);
      r->next_object_id++;
      continue;
    }

    while (entry->records &&
           entry->records->symbol_index == entry->next_symbol) {
      qlinq_reorder_record_t *rec = pop_slot_record(r, entry);
      uint64_t object_id = entry->object_id;
      entry->next_symbol = (uint16_t)(entry->next_symbol + rec->symbol_span);
      bool done = entry->records == NULL &&
                  ((entry->data_symbols > 0 &&
                    entry->next_symbol >= entry->data_symbols) ||
                   object_is_terminal(conn, track, r->group_id, object_id));
      if (done) {
        release_slot(r, entry);
        r->next_object_id++;
      }
      bool ok = r->emit(r->emit_ctx, r->group_id, object_id, rec->data,
                        rec->size, rec->keyframe, rec->priority);
      free(rec);
      if (!ok)
        return false;
      if (done)
        break;
    }

    if (!entry->active || entry->object_id != r->next_object_id)
      continue;

    if (entry->records == NULL &&
        ((entry->data_symbols > 0 &&
          entry->next_symbol >= entry->data_symbols) ||
         object_is_terminal(conn, track, r->group_id, entry->object_id))) {
      release_slot(r, entry);
      r->next_object_id++;
      continue;
    }

    break;
  }
  return true;
}

static void init_fixedrate_group(qlinq_reorder_t *r, const transport_t *t,
                                 const moq_track_id_t *track,
                                 transport_conn_t *conn, uint64_t group_id,
                                 uint64_t object_id, int64_t now_ms) {
  r->initialized = true;
  r->awaiting_baseline = false;
  r->group_id = group_id;
  if (object_id == 0) {
    r->next_object_id = 0;
    r->startup = false;
    r->startup_at_ms = 0;
    return;
  }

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
  r->next_object_id = floor_id;
  r->startup = true;
  r->startup_at_ms = now_ms;
}

static void init_group(qlinq_reorder_t *r, const transport_t *t,
                       const moq_track_id_t *track, transport_conn_t *conn,
                       uint64_t group_id, uint64_t object_id, int64_t now_ms,
                       bool first_group) {
  if (r->allow_fixedrate_heuristics) {
    init_fixedrate_group(r, t, track, conn, group_id, object_id, now_ms);
    return;
  }
  r->initialized = true;
  r->group_id = group_id;
  if (first_group && r->checkpoint_recovery && object_id >= r->capacity) {
    /* hold high-numbered arrivals until in-flight baseline frame lands */
    r->next_object_id = object_id - QLINQ_RECOVERY_WINDOW_OBJECTS;
    r->awaiting_baseline = true;
  } else {
    r->next_object_id = 0;
    r->awaiting_baseline = false;
  }
}

static bool advance_fixedrate_bounded(qlinq_reorder_t *r, const transport_t *t,
                                      transport_conn_t *conn,
                                      const moq_track_id_t *track,
                                      int64_t now_ms, bool force_step,
                                      uint64_t max_object_id) {
  if (!r->slots || !r->allow_fixedrate_heuristics || !r->initialized)
    return true;
  if (!drain_reorder(r, conn, track))
    return false;
  if (!r->startup && r->active_count == 0)
    return true;

  int64_t timeout = force_step ? 0 : fixedrate_gap_timeout_ms(t, track);
  if (r->startup) {
    if (!force_step && now_ms - r->startup_at_ms < timeout)
      return true;
    uint64_t prev_next = r->next_object_id;
    uint64_t first_id = earliest_observed_id(r, t, conn, track, !force_step);
    if (first_id > max_object_id)
      first_id = max_object_id;
    r->startup = false;
    if (first_id > r->next_object_id)
      r->next_object_id = first_id;
    if (!drain_reorder(r, conn, track))
      return false;
    if (force_step &&
        (r->next_object_id > prev_next || r->next_object_id >= max_object_id))
      return true;
  }

  while (r->active_count != 0 && r->next_object_id < max_object_id) {
    if (!drain_reorder(r, conn, track))
      return false;
    if (r->active_count == 0 || r->next_object_id >= max_object_id)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r);
    if (!next)
      break;
    if (!force_step && now_ms - next->received_at_ms < timeout)
      break;

    if (next->object_id == r->next_object_id) {
      /* intra-block symbol gap inside head slot */
      if (!force_step &&
          has_assembler(conn, track, r->group_id, r->next_object_id))
        break;
      size_t hidx = (size_t)(r->next_object_id % r->capacity);
      qlinq_reorder_slot_t *hslot = &r->slots[hidx];
      if (!hslot->retired && r->objects_lost)
        (*r->objects_lost)++;
      hslot->retired = true;
      if (!drain_reorder(r, conn, track))
        return false;
      if (force_step)
        break;
      continue;
    }

    uint64_t limit_id =
        next->object_id < max_object_id ? next->object_id : max_object_id;
    bool progressed = false;
    while (r->next_object_id < limit_id) {
      size_t idx = (size_t)(r->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &r->slots[idx];
      if (slot->active && slot->object_id == r->next_object_id) {
        if (!force_step &&
            has_assembler(conn, track, r->group_id, r->next_object_id))
          break;
        if (!slot->retired && r->objects_lost)
          (*r->objects_lost)++;
        slot->retired = true;
        if (!drain_reorder(r, conn, track))
          return false;
        progressed = true;
        if (force_step)
          break;
        continue;
      }
      if (!force_step &&
          has_assembler(conn, track, r->group_id, r->next_object_id))
        break;
      if (r->objects_lost)
        (*r->objects_lost)++;
      r->next_object_id++;
      progressed = true;
      if (force_step)
        break;
    }
    if (!progressed)
      break;
    if (!drain_reorder(r, conn, track))
      return false;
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
  r->slots = calloc(capacity, sizeof(*r->slots));
  if (!r->slots)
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
  if (r->slots) {
    for (size_t i = 0; i < r->capacity; i++)
      release_slot(r, &r->slots[i]);
    memset(r->slots, 0, r->capacity * sizeof(*r->slots));
  }
  r->bytes = 0;
  r->active_count = 0;
  r->group_id = 0;
  r->next_object_id = 0;
  r->startup_at_ms = 0;
  r->initialized = false;
  r->awaiting_baseline = false;
  r->startup = false;
}

void qlinq_reorder_destroy(qlinq_reorder_t *r) {
  if (!r)
    return;
  qlinq_reorder_reset(r);
  free(r->slots);
  r->slots = NULL;
  r->capacity = 0;
}

bool qlinq_reorder_has_pending(const qlinq_reorder_t *r) {
  return r && r->active_count != 0;
}

bool qlinq_reorder_sync_baseline(qlinq_reorder_t *r, transport_conn_t *conn,
                                 const moq_track_id_t *track) {
  if (!r || !r->slots || !conn || !track)
    return true;
  if (!r->checkpoint_recovery)
    return r->initialized ? drain_reorder(r, conn, track) : true;

  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return true;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  if (!st || !st->object_gap.baseline_initialized ||
      st->object_gap.baseline_object_id == UINT64_MAX)
    return r->initialized ? drain_reorder(r, conn, track) : true;

  uint64_t start_id = st->object_gap.baseline_object_id + 1U;
  uint64_t group_id = st->object_gap.baseline_group_id;
  if (!r->initialized) {
    r->initialized = true;
    r->awaiting_baseline = false;
    r->group_id = group_id;
    r->next_object_id = start_id;
    return true;
  }

  if (r->group_id == group_id &&
      (r->next_object_id < start_id || r->awaiting_baseline)) {
    for (size_t i = 0; i < r->capacity; i++) {
      if (r->slots[i].active && r->slots[i].object_id < start_id)
        release_slot(r, &r->slots[i]);
    }
    if (r->next_object_id < start_id)
      r->next_object_id = start_id;
    r->awaiting_baseline = false;
  }
  return drain_reorder(r, conn, track);
}

int64_t qlinq_reorder_deadline_ms(const qlinq_reorder_t *r,
                                  const transport_t *t, transport_conn_t *conn,
                                  const moq_track_id_t *track) {
  if (!r || !r->slots || !r->allow_fixedrate_heuristics || !r->initialized ||
      (!r->startup && r->active_count == 0) || !t || !track)
    return INT64_MAX;
  int64_t timeout = fixedrate_gap_timeout_ms(t, track);
  if (r->startup) {
    return r->startup_at_ms > INT64_MAX - timeout ? INT64_MAX
                                                  : r->startup_at_ms + timeout;
  }
  size_t head_idx = (size_t)(r->next_object_id % r->capacity);
  const qlinq_reorder_slot_t *head = &r->slots[head_idx];
  if (head->active && head->object_id == r->next_object_id &&
      (head->retired || slot_has_ready_record(head) ||
       (head->record_count == 0 &&
        ((head->data_symbols > 0 && head->next_symbol >= head->data_symbols) ||
         object_is_terminal(conn, track, r->group_id, head->object_id)))))
    return 0;
  if (has_assembler(conn, track, r->group_id, r->next_object_id))
    return INT64_MAX;
  const qlinq_reorder_slot_t *next = earliest_pending_slot(r);
  if (!next)
    return INT64_MAX;
  return next->received_at_ms > INT64_MAX - timeout
             ? INT64_MAX
             : next->received_at_ms + timeout;
}

bool qlinq_reorder_advance_fixedrate(qlinq_reorder_t *r, const transport_t *t,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     int64_t now_ms, bool force_step) {
  return advance_fixedrate_bounded(r, t, conn, track, now_ms, force_step,
                                   UINT64_MAX);
}

bool qlinq_reorder_flush(qlinq_reorder_t *r) {
  if (!r || !r->slots || !r->initialized)
    return true;
  if (r->startup || r->awaiting_baseline) {
    uint64_t first_id = earliest_observed_id(r, NULL, NULL, NULL, false);
    r->startup = false;
    r->awaiting_baseline = false;
    if (first_id != UINT64_MAX)
      r->next_object_id = first_id;
  }
  while (r->active_count != 0) {
    if (!drain_reorder(r, NULL, NULL))
      return false;
    if (r->active_count == 0)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r);
    if (!next)
      break;
    if (next->object_id == r->next_object_id) {
      size_t hidx = (size_t)(r->next_object_id % r->capacity);
      qlinq_reorder_slot_t *hslot = &r->slots[hidx];
      if (!hslot->retired && r->objects_lost)
        (*r->objects_lost)++;
      hslot->retired = true;
      continue;
    }
    while (r->next_object_id < next->object_id) {
      size_t idx = (size_t)(r->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &r->slots[idx];
      if (slot->active && slot->object_id == r->next_object_id) {
        if (!slot->retired && r->objects_lost)
          (*r->objects_lost)++;
        slot->retired = true;
        if (!drain_reorder(r, NULL, NULL))
          return false;
        continue;
      }
      if (r->objects_lost)
        (*r->objects_lost)++;
      r->next_object_id++;
    }
  }
  qlinq_reorder_reset(r);
  return true;
}

qlinq_reorder_result_t qlinq_reorder_receive(qlinq_reorder_t *r,
                                             const transport_t *t,
                                             transport_conn_t *conn,
                                             const moq_track_id_t *track,
                                             const transport_event_t *ev) {
  if (!qlinq_reorder_sync_baseline(r, conn, track))
    return QLINQ_REORDER_EMIT_FAILED;

  int64_t now_ms = transport_now_ms(t);
  if (!r->initialized) {
    init_group(r, t, track, ev->conn, ev->object.group_id, ev->object.object_id,
               now_ms, true);
  } else if (ev->object.group_id > r->group_id) {
    if (r->flush_on_group_change) {
      if (!qlinq_reorder_flush(r))
        return QLINQ_REORDER_EMIT_FAILED;
    } else {
      qlinq_reorder_reset(r);
    }
    init_group(r, t, track, ev->conn, ev->object.group_id, ev->object.object_id,
               now_ms, false);
  } else if (ev->object.group_id < r->group_id ||
             ev->object.object_id < r->next_object_id) {
    return QLINQ_REORDER_OK;
  }

  if (r->startup && ev->object.object_id == 0) {
    r->startup = false;
    r->next_object_id = 0;
  }

  bool symbol_framed = ev->block_symbol_framed;
  uint16_t sym_idx = symbol_framed ? ev->block_symbol_index : 0U;
  uint16_t sym_span = symbol_framed ? ev->block_symbol_span : 1U;
  uint16_t data_syms = symbol_framed ? ev->block_data_symbols : 1U;
  size_t charge =
      ev->object.size <= SIZE_MAX - 2U ? ev->object.size + 2U : SIZE_MAX;

  if (ev->object.object_id - r->next_object_id < r->capacity) {
    const qlinq_reorder_slot_t *dup =
        &r->slots[ev->object.object_id % r->capacity];
    if (dup->active && dup->object_id == ev->object.object_id) {
      if (dup->retired)
        return QLINQ_REORDER_OK;
      if (!symbol_framed && (dup->next_symbol > 0 || dup->records != NULL))
        return QLINQ_REORDER_OK;
      if (symbol_framed && (sym_idx < dup->next_symbol ||
                            slot_has_complete_symbol(dup, sym_idx)))
        return QLINQ_REORDER_OK;
    }
  }

  /* immediate zero-copy head-of-line emission when in-order */
  if (!r->awaiting_baseline && !r->startup &&
      ev->object.object_id == r->next_object_id) {
    size_t hidx = (size_t)(ev->object.object_id % r->capacity);
    qlinq_reorder_slot_t *hentry = &r->slots[hidx];
    if (hentry->active && hentry->object_id < r->next_object_id)
      release_slot(r, hentry);
    uint16_t expected_sym =
        (hentry->active && hentry->object_id == ev->object.object_id)
            ? hentry->next_symbol
            : 0U;
    if ((!hentry->active || hentry->object_id == ev->object.object_id) &&
        !hentry->retired && sym_idx == expected_sym) {
      if (!hentry->active) {
        hentry->active = true;
        hentry->retired = false;
        hentry->object_id = ev->object.object_id;
        hentry->received_at_ms = now_ms;
        hentry->next_symbol = 0;
        hentry->data_symbols = 0;
        hentry->symbol_framed = symbol_framed;
      }
      if (data_syms > 0)
        hentry->data_symbols = data_syms;
      hentry->next_symbol = (uint16_t)(hentry->next_symbol + sym_span);
      if (hentry->records == NULL &&
          ((hentry->data_symbols > 0 &&
            hentry->next_symbol >= hentry->data_symbols) ||
           object_is_terminal(conn, track, r->group_id, hentry->object_id))) {
        release_slot(r, hentry);
        r->next_object_id++;
      }
      if (!r->emit(r->emit_ctx, ev->object.group_id, ev->object.object_id,
                   ev->object.data, ev->object.size, ev->object.is_keyframe,
                   ev->object.priority))
        return QLINQ_REORDER_EMIT_FAILED;
      return drain_reorder(r, conn, track) ? QLINQ_REORDER_OK
                                           : QLINQ_REORDER_EMIT_FAILED;
    }
  }

  /* bound pressure eviction at incoming object_id so it never steps past it */
  while (r->allow_fixedrate_heuristics && r->active_count != 0 &&
         (r->startup || r->next_object_id < ev->object.object_id) &&
         (ev->object.object_id - r->next_object_id >= r->capacity ||
          charge > r->max_bytes - r->bytes)) {
    uint64_t prev_next = r->next_object_id;
    bool prev_startup = r->startup;
    if (!advance_fixedrate_bounded(r, t, conn, track, now_ms, true,
                                   ev->object.object_id))
      return QLINQ_REORDER_EMIT_FAILED;
    if (r->next_object_id == prev_next && r->startup == prev_startup)
      break;
  }

  if (ev->object.object_id < r->next_object_id)
    return QLINQ_REORDER_OK;

  if (r->allow_fixedrate_heuristics && r->active_count == 0 &&
      ev->object.object_id - r->next_object_id >= r->capacity) {
    /* slide an empty reorder window forward across a long fixed-rate outage */
    uint64_t min_keep = ev->object.object_id - (r->capacity - 1U);
    uint64_t already_retired = 0;
    for (size_t i = 0; i < r->capacity; i++) {
      qlinq_reorder_slot_t *s = &r->slots[i];
      if (s->active && s->object_id < min_keep) {
        if (s->retired && s->object_id >= r->next_object_id)
          already_retired++;
        release_slot(r, s);
      }
    }
    if (r->objects_lost && !r->startup && min_keep > r->next_object_id) {
      uint64_t skipped = min_keep - r->next_object_id;
      if (skipped > already_retired)
        *r->objects_lost += skipped - already_retired;
    }
    r->next_object_id = min_keep;
  }

  size_t idx = (size_t)(ev->object.object_id % r->capacity);
  qlinq_reorder_slot_t *entry = &r->slots[idx];
  if (entry->active && entry->object_id < r->next_object_id)
    release_slot(r, entry);
  if (entry->active && entry->object_id != ev->object.object_id)
    return QLINQ_REORDER_LIMIT;
  if (entry->active && entry->retired)
    return QLINQ_REORDER_OK;

  /* re-check immediate emission if pressure eviction advanced next_object_id */
  if (!r->awaiting_baseline && !r->startup &&
      ev->object.object_id == r->next_object_id) {
    uint16_t expected_sym = entry->active ? entry->next_symbol : 0U;
    if (sym_idx == expected_sym) {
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
          ((entry->data_symbols > 0 &&
            entry->next_symbol >= entry->data_symbols) ||
           object_is_terminal(conn, track, r->group_id, entry->object_id))) {
        release_slot(r, entry);
        r->next_object_id++;
      }
      if (!r->emit(r->emit_ctx, ev->object.group_id, ev->object.object_id,
                   ev->object.data, ev->object.size, ev->object.is_keyframe,
                   ev->object.priority))
        return QLINQ_REORDER_EMIT_FAILED;
      return drain_reorder(r, conn, track) ? QLINQ_REORDER_OK
                                           : QLINQ_REORDER_EMIT_FAILED;
    }
  }

  uint64_t distance = ev->object.object_id - r->next_object_id;
  if (distance >= r->capacity || charge > r->max_bytes - r->bytes ||
      ev->object.size > SIZE_MAX - sizeof(qlinq_reorder_record_t))
    return QLINQ_REORDER_LIMIT;

  qlinq_reorder_record_t *rec =
      malloc(sizeof(qlinq_reorder_record_t) + ev->object.size);
  if (!rec)
    return QLINQ_REORDER_NO_MEMORY;
  rec->next = NULL;
  rec->size = ev->object.size;
  rec->charge = charge;
  rec->symbol_index = sym_idx;
  rec->symbol_span = sym_span;
  rec->keyframe = ev->object.is_keyframe;
  rec->priority = ev->object.priority;
  if (ev->object.size != 0)
    memcpy(rec->data, ev->object.data, ev->object.size);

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
    r->active_count++;
  entry->record_count++;
  entry->bytes += charge;
  r->bytes += charge;

  return drain_reorder(r, conn, track) ? QLINQ_REORDER_OK
                                       : QLINQ_REORDER_EMIT_FAILED;
}

bool qlinq_reorder_object_lost(qlinq_reorder_t *r, const transport_t *t,
                               transport_conn_t *conn,
                               const moq_track_id_t *track,
                               const transport_event_t *ev) {
  if (!qlinq_reorder_sync_baseline(r, conn, track))
    return false;

  int64_t now_ms = transport_now_ms(t);
  if (!r->initialized) {
    init_group(r, t, track, ev->conn, ev->object.group_id, ev->object.object_id,
               now_ms, true);
  } else if (ev->object.group_id > r->group_id) {
    if (r->flush_on_group_change) {
      if (!qlinq_reorder_flush(r))
        return false;
    } else {
      qlinq_reorder_reset(r);
    }
    init_group(r, t, track, ev->conn, ev->object.group_id, ev->object.object_id,
               now_ms, false);
  }

  if (ev->object.group_id != r->group_id ||
      ev->object.object_id < r->next_object_id)
    return true;
  if (r->startup && ev->object.object_id == 0) {
    r->startup = false;
    r->next_object_id = 0;
  }
  if (ev->object.object_id - r->next_object_id >= r->capacity)
    return true;

  size_t idx = (size_t)(ev->object.object_id % r->capacity);
  qlinq_reorder_slot_t *entry = &r->slots[idx];
  if (entry->active && entry->object_id < r->next_object_id)
    release_slot(r, entry);
  if (!entry->active) {
    entry->object_id = ev->object.object_id;
    entry->received_at_ms = now_ms;
    entry->active = true;
    entry->retired = true;
  } else if (entry->object_id == ev->object.object_id) {
    entry->retired = true;
  }
  return drain_reorder(r, conn, track);
}
