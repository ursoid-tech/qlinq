#include "qlinq_reorder.h"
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
  if (!slot->retired) {
    r->bytes -= slot->size;
    r->active_count--;
  }
  free(slot->data);
  memset(slot, 0, sizeof(*slot));
}

static const qlinq_reorder_slot_t *
earliest_pending_slot(const qlinq_reorder_t *r) {
  const qlinq_reorder_slot_t *best = NULL;
  for (size_t i = 0; i < r->capacity; i++) {
    const qlinq_reorder_slot_t *slot = &r->slots[i];
    if (!slot->active || slot->retired || slot->object_id < r->next_object_id)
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

static bool drain_reorder(qlinq_reorder_t *r) {
  if (r->awaiting_baseline || r->startup)
    return true;
  while (r->initialized) {
    size_t idx = (size_t)(r->next_object_id % r->capacity);
    qlinq_reorder_slot_t *entry = &r->slots[idx];
    if (!entry->active || entry->object_id != r->next_object_id)
      break;
    if (!entry->retired) {
      uint8_t *payload = entry->data;
      size_t payload_size = entry->size;
      uint64_t object_id = entry->object_id;
      bool keyframe = entry->keyframe;
      uint8_t priority = entry->priority;
      r->bytes -= payload_size;
      r->active_count--;
      memset(entry, 0, sizeof(*entry));
      r->next_object_id++;
      bool ok = r->emit(r->emit_ctx, r->group_id, object_id, payload,
                        payload_size, keyframe, priority);
      free(payload);
      if (!ok)
        return false;
    } else {
      memset(entry, 0, sizeof(*entry));
      r->next_object_id++;
    }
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
  if (sub && t) {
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
  if (!r->slots || !r->allow_fixedrate_heuristics || !r->initialized ||
      (!r->startup && r->active_count == 0))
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
    if (!drain_reorder(r))
      return false;
    if (force_step &&
        (r->next_object_id > prev_next || r->next_object_id >= max_object_id))
      return true;
  }

  while (r->active_count != 0 && r->next_object_id < max_object_id) {
    if (!drain_reorder(r))
      return false;
    if (r->active_count == 0 || r->next_object_id >= max_object_id)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r);
    if (!next)
      break;
    if (!force_step && now_ms - next->received_at_ms < timeout)
      break;

    uint64_t limit_id =
        next->object_id < max_object_id ? next->object_id : max_object_id;
    bool progressed = false;
    while (r->next_object_id < limit_id) {
      size_t idx = (size_t)(r->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &r->slots[idx];
      if (slot->active && slot->object_id == r->next_object_id)
        break;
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
    if (!drain_reorder(r))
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
      free(r->slots[i].data);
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
  if (!r || !r->slots || !r->checkpoint_recovery || !conn || !track)
    return true;

  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, track);
  if (!sub)
    return true;
  const transport_subscription_state_t *st = transport_subscriptions_get_state(
      &conn->receive_subscriptions, sub->alias);
  if (!st || !st->object_gap.baseline_initialized ||
      st->object_gap.baseline_object_id == UINT64_MAX)
    return true;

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
    return drain_reorder(r);
  }
  return true;
}

int64_t qlinq_reorder_deadline_ms(const qlinq_reorder_t *r,
                                  const transport_t *t, transport_conn_t *conn,
                                  const moq_track_id_t *track) {
  if (!r || !r->slots || !r->allow_fixedrate_heuristics || !r->initialized ||
      r->active_count == 0 || !t || !track)
    return INT64_MAX;
  int64_t timeout = fixedrate_gap_timeout_ms(t, track);
  if (r->startup) {
    return r->startup_at_ms > INT64_MAX - timeout ? INT64_MAX
                                                  : r->startup_at_ms + timeout;
  }
  size_t head_idx = (size_t)(r->next_object_id % r->capacity);
  const qlinq_reorder_slot_t *head = &r->slots[head_idx];
  if (head->active && head->object_id == r->next_object_id)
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
    if (!drain_reorder(r))
      return false;
    if (r->active_count == 0)
      break;
    const qlinq_reorder_slot_t *next = earliest_pending_slot(r);
    if (!next)
      break;
    while (r->next_object_id < next->object_id) {
      size_t idx = (size_t)(r->next_object_id % r->capacity);
      qlinq_reorder_slot_t *slot = &r->slots[idx];
      if (slot->active && slot->object_id == r->next_object_id)
        break;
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

  if (ev->object.object_id - r->next_object_id < r->capacity) {
    const qlinq_reorder_slot_t *dup =
        &r->slots[ev->object.object_id % r->capacity];
    if (dup->active && dup->object_id == ev->object.object_id)
      return QLINQ_REORDER_OK;
  }

  /* bound pressure eviction at incoming object_id so it never steps past it */
  while (r->allow_fixedrate_heuristics && r->active_count != 0 &&
         (r->startup || r->next_object_id < ev->object.object_id) &&
         (ev->object.object_id - r->next_object_id >= r->capacity ||
          ev->object.size > r->max_bytes - r->bytes)) {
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
        free(s->data);
        memset(s, 0, sizeof(*s));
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
  if (entry->active)
    return entry->object_id == ev->object.object_id ? QLINQ_REORDER_OK
                                                    : QLINQ_REORDER_LIMIT;

  if (!r->awaiting_baseline && !r->startup &&
      ev->object.object_id == r->next_object_id) {
    r->next_object_id++;
    if (!r->emit(r->emit_ctx, ev->object.group_id, ev->object.object_id,
                 ev->object.data, ev->object.size, ev->object.is_keyframe,
                 ev->object.priority))
      return QLINQ_REORDER_EMIT_FAILED;
    return drain_reorder(r) ? QLINQ_REORDER_OK : QLINQ_REORDER_EMIT_FAILED;
  }

  uint64_t distance = ev->object.object_id - r->next_object_id;
  if (distance >= r->capacity || ev->object.size > r->max_bytes - r->bytes)
    return QLINQ_REORDER_LIMIT;

  if (ev->object.size != 0) {
    entry->data = malloc(ev->object.size);
    if (!entry->data)
      return QLINQ_REORDER_NO_MEMORY;
    memcpy(entry->data, ev->object.data, ev->object.size);
  }
  entry->size = ev->object.size;
  entry->object_id = ev->object.object_id;
  entry->received_at_ms = now_ms;
  entry->active = true;
  entry->retired = false;
  entry->keyframe = ev->object.is_keyframe;
  entry->priority = ev->object.priority;
  r->bytes += entry->size;
  r->active_count++;

  return drain_reorder(r) ? QLINQ_REORDER_OK : QLINQ_REORDER_EMIT_FAILED;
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
  }
  return drain_reorder(r);
}
