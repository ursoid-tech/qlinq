#include "transport_publish_internal.h"

static bool fec_track_has_cached_objects(const transport_sent_cache_t *cache,
                                         const moq_track_id_t *track_id) {
  if (!cache->entries || cache->count == 0)
    return false;
  size_t capacity =
      cache->capacity ? cache->capacity : TRANSPORT_SENT_CACHE_SIZE;
  for (size_t i = 0; i < capacity; i++) {
    const sent_object_cache_t *entry = &cache->entries[i];
    if (entry->data && transport_track_id_equal(&entry->track_id, track_id))
      return true;
  }
  return false;
}

bool tp_fec_track_is_reclaimable(transport_t *t,
                                 const transport_fec_track_state_t *state) {
  if (!state->active || state->deferred_retire_count)
    return false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b)
    if (t->pending_groups[b].size &&
        transport_track_id_equal(&t->pending_groups[b].track_id,
                                 &state->track_id))
      return false;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (tp_matching_send_subscription(conn, &state->track_id))
      return false;
  }
  return !fec_track_has_cached_objects(&t->sent_cache, &state->track_id);
}

transport_fec_track_state_t *
tp_find_fec_track_state(transport_t *t, const moq_track_id_t *track_id,
                        bool create) {
  transport_fec_track_state_t *available = NULL;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_fec_track_state_t *state = &t->fec_tracks[i];
    if (state->active && transport_track_id_equal(&state->track_id, track_id))
      return state;
    if (!state->active && !available)
      available = state;
  }
  if (!create)
    return NULL;
  if (!available) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_fec_track_state_t *state = &t->fec_tracks[i];
      if (tp_fec_track_is_reclaimable(t, state)) {
        memset(state, 0, sizeof(*state));
        available = state;
        break;
      }
    }
  }
  if (!available)
    return NULL;
  memset(available, 0, sizeof(*available));
  available->track_id = *track_id;
  available->active = true;
  return available;
}

static bool
checkpoint_ack_pending(const transport_checkpoint_ack_state_t *state) {
  return state && state->sent_initialized &&
         (!state->acked_initialized ||
          state->acked_group_id != state->sent_group_id ||
          state->acked_object_id < state->sent_object_id);
}

static bool
checkpoint_member_precedes_join(const transport_checkpoint_ack_state_t *ack,
                                uint64_t group_id, uint64_t object_id) {
  return ack && ack->join_initialized &&
         (group_id < ack->join_group_id ||
          (group_id == ack->join_group_id && object_id <= ack->join_object_id));
}

bool tp_checkpoint_clip_window_for_member(
    const transport_checkpoint_ack_state_t *ack, uint64_t group_id,
    uint64_t first_object_id, uint64_t final_object_id,
    uint64_t *out_first_object_id) {
  if (!ack || first_object_id > final_object_id)
    return false;
  uint64_t rec_first = first_object_id;
  if (ack->join_initialized) {
    if (group_id < ack->join_group_id)
      return false;
    if (group_id == ack->join_group_id) {
      if (ack->join_object_id >= final_object_id)
        return false;
      if (ack->join_object_id >= rec_first)
        rec_first = ack->join_object_id + 1U;
    }
  }
  const transport_group_sent_watermark_t *gs = &ack->sent_groups[group_id & 1U];
  if (gs->initialized && gs->group_id == group_id) {
    if (gs->object_id >= final_object_id)
      return false;
    if (gs->object_id >= rec_first)
      rec_first = gs->object_id + 1U;
  } else if (ack->sent_initialized && ack->sent_group_id == group_id) {
    if (ack->sent_object_id >= final_object_id)
      return false;
    if (ack->sent_object_id >= rec_first)
      rec_first = ack->sent_object_id + 1U;
  }
  if (out_first_object_id)
    *out_first_object_id = rec_first;
  return true;
}

static void checkpoint_record_group_sent(transport_checkpoint_ack_state_t *ack,
                                         uint64_t group_id,
                                         uint64_t object_id) {
  transport_group_sent_watermark_t *gs = &ack->sent_groups[group_id & 1U];
  if (!gs->initialized || gs->group_id != group_id ||
      object_id > gs->object_id) {
    gs->initialized = true;
    gs->group_id = group_id;
    gs->object_id = object_id;
  }
}

void tp_checkpoint_mark_sent(transport_t *t,
                             transport_checkpoint_ack_state_t *state,
                             uint64_t group_id, uint64_t object_id) {
  bool already_pending = checkpoint_ack_pending(state);
  checkpoint_record_group_sent(state, group_id, object_id);
  if (!state->sent_initialized || group_id > state->sent_group_id ||
      (group_id == state->sent_group_id && object_id > state->sent_object_id)) {
    state->sent_initialized = true;
    state->sent_group_id = group_id;
    state->sent_object_id = object_id;
  }
  if (!already_pending || state->oldest_unacked_sent_at_ms <= 0)
    state->oldest_unacked_sent_at_ms = transport_now_ms(t);
}

static void release_acked_checkpoints(transport_t *t,
                                      const moq_track_id_t *track_id) {
  bool found_capable_member = false;
  bool found_legacy_member = false;
  bool minimum_initialized = false;
  uint64_t minimum_group_id = 0;
  uint64_t minimum_object_id = 0;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_matching_send_subscription(conn, track_id);
    if (!sub)
      continue;
    if ((conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0) {
      found_legacy_member = true;
      continue;
    }
    transport_checkpoint_ack_state_t *state =
        transport_checkpoint_ack(conn, sub->alias);
    if (!state->participating)
      continue;
    found_capable_member = true;
    if (!state->acked_initialized)
      return;
    if (!minimum_initialized || state->acked_group_id < minimum_group_id ||
        (state->acked_group_id == minimum_group_id &&
         state->acked_object_id < minimum_object_id)) {
      minimum_initialized = true;
      minimum_group_id = state->acked_group_id;
      minimum_object_id = state->acked_object_id;
    }
  }
  if (found_legacy_member)
    return;
  size_t released = 0;
  if (found_capable_member && minimum_initialized) {
    released = transport_sent_cache_release_through(
        &t->sent_cache, track_id, minimum_group_id, minimum_object_id);
    if (minimum_group_id > 0 && t->sent_cache.entries) {
      size_t cap = t->sent_cache.capacity ? t->sent_cache.capacity
                                          : TRANSPORT_SENT_CACHE_SIZE;
      for (size_t i = 0; i < cap; i++) {
        const sent_object_cache_t *entry = &t->sent_cache.entries[i];
        if (entry->data && entry->group_id < minimum_group_id &&
            transport_track_id_equal(&entry->track_id, track_id)) {
          released += transport_sent_cache_release_through(
              &t->sent_cache, track_id, entry->group_id, UINT64_MAX);
        }
      }
    }
  } else if (!found_capable_member)
    released = transport_sent_cache_release_track(&t->sent_cache, track_id);
  t->stats.ep.recovery_cache_releases += released;
  transport_fec_track_state_t *track =
      tp_find_fec_track_state(t, track_id, false);
  if (track && tp_fec_track_is_reclaimable(t, track))
    memset(track, 0, sizeof(*track));
}

bool tp_flush_checkpoint_baseline(transport_t *t, transport_conn_t *conn,
                                  uint8_t alias,
                                  transport_checkpoint_ack_state_t *ack) {
  if (!ack->baseline_pending)
    return true;
  if (!conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
      !transport_stream_can_accept(conn->stream,
                                   QLINQ_WIRE_FRAME_HEADER_SIZE +
                                       QLINQ_WIRE_TRACK_CHECKPOINT_SIZE,
                                   false) ||
      !transport_stream_write_track_checkpoint_frame(
          conn->stream, alias, ack->acked_group_id, ack->acked_object_id,
          ack->acked_object_id, true))
    return false;
  ack->baseline_pending = false;
  ack->sent_initialized = true;
  ack->sent_group_id = ack->acked_group_id;
  ack->sent_object_id = ack->acked_object_id;
  checkpoint_record_group_sent(ack, ack->acked_group_id, ack->acked_object_id);
  t->stats.ep.recovery_checkpoints_sent++;
  return true;
}

void transport_publish_checkpoint_member_added(transport_t *t,
                                               transport_conn_t *conn,
                                               const moq_track_id_t *track_id,
                                               uint8_t alias) {
  /* A newly created subscription is a new recipient, even on an existing
   * connection that accepted this pending group under an earlier alias. */
  if (t && conn && track_id) {
    for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
      if (t->pending_groups[b].size &&
          transport_track_id_equal(track_id, &t->pending_groups[b].track_id)) {
        conn->fec_groups_delivered[b] = false;
        conn->has_pinned_open_paths[b] = false;
        conn->fec_blocks_symbols_sent[b] = 0;
        conn->fec_blocks_total_planned[b] = 0;
      }
    }
  }
  if (!t || !conn || !track_id ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0 ||
      !transport_get_track_profile(t, track_id).checkpoint_recovery)
    return;
  transport_checkpoint_ack_state_t *ack = transport_checkpoint_ack(conn, alias);
  if (!ack)
    return;
  memset(ack, 0, sizeof(*ack));
  ack->participating = true;

  transport_fec_track_state_t *track =
      tp_find_fec_track_state(t, track_id, false);
  /* new recipient owes no records before join; retry failed baseline */
  if (track) {
    const transport_track_group_slot_t *best = NULL;
    for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
      const transport_track_group_slot_t *c = &track->groups[i];
      if (c->active && (c->has_objects || c->next_object_id > 0) &&
          (!best || c->group_id > best->group_id))
        best = c;
    }
    if (best) {
      ack->baseline_pending = true;
      ack->join_initialized = true;
      ack->join_group_id = best->group_id;
      ack->join_object_id =
          best->next_object_id > 0 ? best->next_object_id - 1U : 0;
      ack->acked_initialized = true;
      ack->acked_group_id = ack->join_group_id;
      ack->acked_object_id = ack->join_object_id;
      (void)tp_flush_checkpoint_baseline(t, conn, alias, ack);
    }
  }
}

void transport_publish_checkpoint_member_removed(transport_t *t,
                                                 transport_conn_t *conn,
                                                 const moq_track_id_t *track_id,
                                                 uint8_t alias) {
  if (!t || !conn || !track_id)
    return;
  transport_checkpoint_ack_state_t *ack = transport_checkpoint_ack(conn, alias);
  if (ack)
    memset(ack, 0, sizeof(*ack));
  release_acked_checkpoints(t, track_id);
}

void transport_publish_checkpoint_connection_removed(transport_t *t,
                                                     transport_conn_t *conn) {
  if (!t || !conn)
    return;
  for (size_t i = 0; i < conn->send_subscriptions.capacity; i++) {
    track_subscription_t *subscription = &conn->send_subscriptions.entries[i];
    if (!subscription->active)
      continue;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, subscription->alias);
    if (!ack->participating)
      continue;
    moq_track_id_t track_id = subscription->track_id;
    memset(ack, 0, sizeof(*ack));
    release_acked_checkpoints(t, &track_id);
  }
}

bool transport_publish_checkpoint_acked(
    transport_t *t, transport_conn_t *conn,
    const qlinq_wire_track_checkpoint_ack_t *ack,
    const moq_track_id_t *track_id) {
  if (!t || !conn || !ack || !track_id ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
    return false;
  transport_checkpoint_ack_state_t *state =
      transport_checkpoint_ack(conn, ack->alias);
  if (!state->participating || !state->sent_initialized ||
      ack->group_id > state->sent_group_id ||
      (ack->group_id == state->sent_group_id &&
       ack->final_object_id > state->sent_object_id))
    return false;
  if (ack->group_id < state->sent_group_id) {
    bool valid_lower = state->acked_initialized &&
                       ack->group_id == state->acked_group_id &&
                       ack->final_object_id <= state->acked_object_id;
    for (size_t w = 0; !valid_lower && w < state->pending_window_count; w++) {
      const transport_pending_window_t *pw =
          &state->pending_windows[(state->pending_window_head + w) %
                                  QLINQ_RECOVERY_MAX_WINDOWS];
      if (pw->group_id == ack->group_id &&
          ack->final_object_id <= pw->end_object_id)
        valid_lower = true;
    }
    const transport_fec_track_state_t *ts =
        tp_find_fec_track_state(t, track_id, false);
    const transport_track_group_slot_t *gs =
        transport_fec_track_find_group_const(ts, ack->group_id);
    if (!valid_lower && gs && gs->checkpoint_initialized &&
        ack->final_object_id <= gs->last_checkpoint_object_id)
      valid_lower = true;
    if (!valid_lower)
      return false;
  }
  bool advanced = !state->acked_initialized ||
                  ack->group_id > state->acked_group_id ||
                  (ack->group_id == state->acked_group_id &&
                   ack->final_object_id > state->acked_object_id);
  if (advanced) {
    state->acked_initialized = true;
    state->acked_group_id = ack->group_id;
    state->acked_object_id = ack->final_object_id;
  }
  size_t kept = 0;
  for (size_t w = 0; w < state->pending_window_count; w++) {
    size_t idx = (state->pending_window_head + w) % QLINQ_RECOVERY_MAX_WINDOWS;
    transport_pending_window_t pw = state->pending_windows[idx];
    bool covered = (pw.group_id == ack->group_id &&
                    pw.end_object_id <= ack->final_object_id) ||
                   (advanced && (pw.group_id < ack->group_id ||
                                 (pw.group_id == ack->group_id &&
                                  pw.end_object_id <= ack->final_object_id)));
    if (!covered) {
      if (pw.group_id == ack->group_id &&
          ack->final_object_id >= pw.start_object_id &&
          ack->final_object_id < pw.end_object_id) {
        pw.start_object_id = ack->final_object_id + 1U;
      }
      size_t dst =
          (state->pending_window_head + kept) % QLINQ_RECOVERY_MAX_WINDOWS;
      state->pending_windows[dst] = pw;
      kept++;
    }
  }
  state->pending_window_count = kept;
  if (!advanced && state->acked_initialized &&
      ack->group_id < state->acked_group_id &&
      transport_connection_count(t) == 1U) {
    t->stats.ep.recovery_cache_releases += transport_sent_cache_release_through(
        &t->sent_cache, track_id, ack->group_id, ack->final_object_id);
  }
  if (!checkpoint_ack_pending(state))
    state->oldest_unacked_sent_at_ms = 0;
  else if (advanced)
    state->oldest_unacked_sent_at_ms = transport_now_ms(t);
  release_acked_checkpoints(t, track_id);
  return true;
}

void tp_reap_expired_sent_cache(transport_t *t, uint64_t now_ns) {
  transport_sent_cache_t *cache = &t->sent_cache;
  if (!cache->entries || cache->count == 0)
    return;
  size_t capacity =
      cache->capacity ? cache->capacity : TRANSPORT_SENT_CACHE_SIZE;
  for (size_t i = 0; i < capacity; i++) {
    sent_object_cache_t *entry = &cache->entries[i];
    if (!entry->data)
      continue;
    uint64_t exp_ns = transport_sent_cache_expires_ns(entry);
    if (exp_ns != 0 && now_ns >= exp_ns) {
      moq_track_id_t trk = entry->track_id;
      uint64_t gid = entry->group_id;
      uint64_t oid = entry->object_id;
      if (transport_sent_cache_release_object(cache, &trk, gid, oid))
        t->stats.ep.recovery_cache_releases++;
    }
  }
}

static bool track_has_finite_default_deadline(const transport_t *t,
                                              const moq_track_id_t *track_id) {
  transport_track_profile_t prof = transport_get_track_profile(t, track_id);
  return prof.policy.enabled && prof.policy.max_object_age_ms != 0;
}

bool tp_checkpoint_cache_is_protected(transport_t *t,
                                      const moq_track_id_t *track_id) {
  bool found = false;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_matching_send_subscription(conn, track_id);
    if (!sub)
      continue;
    if ((conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
      return false;
    const transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub->alias);
    if (ack->participating)
      found = true;
  }
  return found;
}

void tp_append_pending_window(transport_checkpoint_ack_state_t *ack,
                              uint64_t group_id, uint64_t start_object_id,
                              uint64_t end_object_id, uint64_t expires_at_ns) {
  size_t slot = (ack->pending_window_head + ack->pending_window_count) %
                QLINQ_RECOVERY_MAX_WINDOWS;
  ack->pending_windows[slot] =
      (transport_pending_window_t){.group_id = group_id,
                                   .start_object_id = start_object_id,
                                   .end_object_id = end_object_id,
                                   .expires_at_ns = expires_at_ns,
                                   .retire_next_object_id = start_object_id,
                                   .retired = false};
  ack->pending_window_count++;
}

static void
pop_retired_head_pending_windows(transport_t *t, const moq_track_id_t *track_id,
                                 transport_checkpoint_ack_state_t *ack) {
  if (!ack)
    return;
  while (ack->pending_window_count > 0 &&
         ack->pending_windows[ack->pending_window_head].retired) {
    const transport_pending_window_t *hw =
        &ack->pending_windows[ack->pending_window_head];
    if (!ack->retired_initialized || hw->group_id > ack->retired_group_id ||
        (hw->group_id == ack->retired_group_id &&
         hw->end_object_id > ack->retired_object_id)) {
      ack->retired_initialized = true;
      ack->retired_group_id = hw->group_id;
      ack->retired_object_id = hw->end_object_id;
    }
    if (t && track_id && transport_connection_count(t) == 1U) {
      t->stats.ep.recovery_cache_releases +=
          transport_sent_cache_release_through(&t->sent_cache, track_id,
                                               hw->group_id, hw->end_object_id);
    }
    ack->pending_window_head =
        (ack->pending_window_head + 1U) % QLINQ_RECOVERY_MAX_WINDOWS;
    ack->pending_window_count--;
  }
}

static bool
can_merge_pending_window_tail(const transport_checkpoint_ack_state_t *ack,
                              uint64_t group_id, uint64_t first_object_id,
                              uint64_t final_object_id,
                              uint64_t window_exp_ns) {
  if (!ack || ack->pending_window_count == 0 || window_exp_ns == 0 ||
      first_object_id > final_object_id)
    return false;
  const transport_pending_window_t *tw =
      &ack->pending_windows[(ack->pending_window_head +
                             ack->pending_window_count - 1U) %
                            QLINQ_RECOVERY_MAX_WINDOWS];
  return !tw->retired && tw->expires_at_ns != 0 && tw->group_id == group_id &&
         tw->end_object_id + 1U == first_object_id &&
         tw->start_object_id / QLINQ_RECOVERY_WINDOW_OBJECTS ==
             final_object_id / QLINQ_RECOVERY_WINDOW_OBJECTS &&
         final_object_id - tw->start_object_id < QLINQ_RECOVERY_WINDOW_OBJECTS;
}

static uint64_t
group_slot_uncheckpointed_objects(const transport_track_group_slot_t *gs) {
  if (!gs || !gs->active || !gs->has_objects || gs->next_object_id == 0)
    return 0;
  if (!gs->checkpoint_initialized)
    return gs->next_object_id;
  return gs->next_object_id > gs->last_checkpoint_object_id + 1U
             ? gs->next_object_id - (gs->last_checkpoint_object_id + 1U)
             : 0U;
}

uint64_t
tp_track_uncheckpointed_objects(const transport_fec_track_state_t *ts) {
  return ts ? group_slot_uncheckpointed_objects(
                  transport_fec_track_active_group_const(ts))
            : 0U;
}

static bool track_checkpoint_boundary_due(const transport_fec_track_state_t *ts,
                                          bool finite_publication) {
  uint64_t unckpt = tp_track_uncheckpointed_objects(ts);
  if (unckpt == 0)
    return false;
  const transport_track_group_slot_t *gs =
      transport_fec_track_active_group_const(ts);
  if (gs->next_object_id % QLINQ_RECOVERY_WINDOW_OBJECTS == 0)
    return true;
  return !finite_publication && unckpt >= QLINQ_RECOVERY_WINDOW_OBJECTS;
}

static bool can_retire_head_finite_pending_window(
    const transport_t *t, const transport_conn_t *conn,
    const moq_track_id_t *track_id, const transport_checkpoint_ack_state_t *ack,
    uint64_t now_ns) {
  if (!t || !conn || !conn->stream || !track_id || !ack ||
      ack->pending_window_count == 0 ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) == 0)
    return false;
  const transport_pending_window_t *hw =
      &ack->pending_windows[ack->pending_window_head];
  if (hw->retired)
    return true;
  if (hw->expires_at_ns == 0)
    return false;
  uint64_t cur = hw->retire_next_object_id;
  if (ack->acked_initialized) {
    if (hw->group_id < ack->acked_group_id ||
        (hw->group_id == ack->acked_group_id &&
         ack->acked_object_id >= hw->end_object_id))
      return true;
    if (hw->group_id == ack->acked_group_id && ack->acked_object_id >= cur)
      cur = ack->acked_object_id + 1U;
  }
  /* keep unexpired finite windows while unacked source remains in sent_cache */
  if (now_ns < hw->expires_at_ns) {
    for (uint64_t oid = cur; oid <= hw->end_object_id; oid++) {
      if (transport_sent_cache_find((transport_sent_cache_t *)&t->sent_cache,
                                    track_id, hw->group_id, oid) != NULL)
        return false;
      if (oid == UINT64_MAX)
        break;
    }
  }
  uint64_t count =
      hw->end_object_id >= cur ? (hw->end_object_id - cur + 1U) : 0U;
  size_t retire_bytes = (size_t)count * (QLINQ_WIRE_FRAME_HEADER_SIZE +
                                         QLINQ_WIRE_OBJECT_RETIRE_SIZE);
  size_t ckpt_bytes =
      QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_CHECKPOINT_SIZE;
  return transport_stream_can_accept(conn->stream, retire_bytes + ckpt_bytes,
                                     false);
}

bool tp_retire_head_finite_pending_window(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track_id,
    uint8_t alias, transport_checkpoint_ack_state_t *ack, uint64_t now_ns) {
  if (!can_retire_head_finite_pending_window(t, conn, track_id, ack, now_ns))
    return false;
  transport_pending_window_t *hw =
      &ack->pending_windows[ack->pending_window_head];
  if (!hw->retired) {
    uint64_t cur = hw->retire_next_object_id;
    if (ack->acked_initialized) {
      if (hw->group_id < ack->acked_group_id ||
          (hw->group_id == ack->acked_group_id &&
           ack->acked_object_id >= hw->end_object_id)) {
        hw->retired = true;
      } else if (hw->group_id == ack->acked_group_id &&
                 ack->acked_object_id >= cur) {
        cur = ack->acked_object_id + 1U;
      }
    }
    while (!hw->retired && cur <= hw->end_object_id) {
      if (!transport_recovery_send_retire(conn, alias, hw->group_id, cur)) {
        hw->retire_next_object_id = cur;
        return false;
      }
      if (cur == hw->end_object_id) {
        hw->retire_next_object_id = cur;
        hw->retired = true;
        break;
      }
      cur++;
    }
  }
  pop_retired_head_pending_windows(t, track_id, ack);
  return ack->pending_window_count < QLINQ_RECOVERY_MAX_WINDOWS;
}

void tp_service_expired_pending_windows(transport_t *t, transport_conn_t *conn,
                                        const moq_track_id_t *track_id,
                                        uint8_t alias,
                                        transport_checkpoint_ack_state_t *ack,
                                        uint64_t now_ns) {
  if (!conn || !ack ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) == 0)
    return;
  pop_retired_head_pending_windows(t, track_id, ack);
  size_t budget = 32U;
  for (size_t w = 0; w < ack->pending_window_count && budget > 0; w++) {
    transport_pending_window_t *pw =
        &ack->pending_windows[(ack->pending_window_head + w) %
                              QLINQ_RECOVERY_MAX_WINDOWS];
    if (pw->expires_at_ns == 0 || now_ns < pw->expires_at_ns)
      break;
    if (pw->retired)
      continue;
    uint64_t cur = pw->retire_next_object_id;
    if (ack->acked_initialized) {
      if (pw->group_id < ack->acked_group_id) {
        pw->retired = true;
        continue;
      }
      if (pw->group_id == ack->acked_group_id && ack->acked_object_id >= cur) {
        if (ack->acked_object_id >= pw->end_object_id) {
          pw->retired = true;
          continue;
        }
        cur = ack->acked_object_id + 1U;
      }
    }
    while (cur <= pw->end_object_id && budget > 0) {
      if (!transport_recovery_send_retire(conn, alias, pw->group_id, cur)) {
        pw->retire_next_object_id = cur;
        pop_retired_head_pending_windows(t, track_id, ack);
        return;
      }
      budget--;
      if (cur == pw->end_object_id) {
        pw->retire_next_object_id = cur;
        pw->retired = true;
        break;
      }
      cur++;
    }
    if (!pw->retired)
      pw->retire_next_object_id = cur;
  }
  pop_retired_head_pending_windows(t, track_id, ack);
}

bool tp_conn_control_stream_ready(const transport_conn_t *conn) {
  return conn && conn->quic && conn->protocol_ready && conn->authenticated &&
         conn->stream && quicly_sendstate_is_open(&conn->stream->sendstate) &&
         quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING;
}

const track_subscription_t *
tp_conn_is_checkpoint_subscriber(const transport_conn_t *conn,
                                 const moq_track_id_t *track_id,
                                 bool require_capability) {
  if (!tp_conn_control_stream_ready(conn))
    return NULL;
  if (require_capability &&
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
    return NULL;
  return tp_matching_send_subscription(conn, track_id);
}

static bool checkpoint_windows_saturated(transport_t *t,
                                         const moq_track_id_t *track_id) {
  const transport_fec_track_state_t *ts =
      tp_find_fec_track_state(t, track_id, false);
  if (!ts || !track_checkpoint_boundary_due(ts, false))
    return false;
  const transport_track_group_slot_t *gs =
      transport_fec_track_active_group_const(ts);
  uint64_t final_oid = gs->next_object_id - 1U;
  if (gs->checkpoint_initialized && gs->last_checkpoint_object_id >= final_oid)
    return false;
  uint64_t first_oid =
      gs->checkpoint_initialized ? gs->last_checkpoint_object_id + 1U : 0U;
  uint64_t chunk_end = final_oid - first_oid >= QLINQ_RECOVERY_WINDOW_OBJECTS
                           ? first_oid + QLINQ_RECOVERY_WINDOW_OBJECTS - 1U
                           : final_oid;
  uint64_t window_exp_ns =
      (gs->window_deadline_tracked && !gs->window_has_unlimited)
          ? gs->window_max_expires_ns
          : 0U;
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_conn_is_checkpoint_subscriber(conn, track_id, true);
    if (!sub)
      continue;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub->alias);
    if (!ack)
      continue;
    tp_service_expired_pending_windows(t, conn, track_id, sub->alias, ack,
                                       now_ns);
    uint64_t rec_first = first_oid;
    if (!tp_checkpoint_clip_window_for_member(ack, gs->group_id, first_oid,
                                              chunk_end, &rec_first))
      continue;
    if (can_merge_pending_window_tail(ack, gs->group_id, rec_first, chunk_end,
                                      window_exp_ns))
      continue;
    if (ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
        !can_retire_head_finite_pending_window(t, conn, track_id, ack, now_ns))
      return true;
  }
  return false;
}

bool transport_publish_recovery_ready(transport_t *t,
                                      const moq_track_id_t *track_id) {
  if (!t || !track_id)
    return false;
  transport_track_profile_t profile = transport_get_track_profile(t, track_id);
  if (!profile.checkpoint_recovery)
    return true;
  const transport_sent_cache_t *cache = &t->sent_cache;
  const transport_pending_group_t *group = NULL;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    const transport_pending_group_t *g = &t->pending_groups[b];
    if (g->size && transport_track_id_equal(&g->track_id, track_id) &&
        transport_group_matches_bucket(g, &profile.route_policy, 0)) {
      group = g;
      break;
    }
  }
  if (!group && !profile.route_policy.enabled && !profile.route_policy.tag &&
      t->pending_groups[0].size &&
      transport_group_matches_bucket(&t->pending_groups[0],
                                     &profile.route_policy, 0))
    group = &t->pending_groups[0];
  const moq_track_id_t *pending_track = group ? &group->track_id : track_id;
  const transport_fec_track_state_t *ts =
      tp_find_fec_track_state(t, pending_track, false);
  const transport_track_group_slot_t *gs =
      ts ? transport_fec_track_active_group_const(ts) : NULL;
  bool finite =
      group ? tp_resolve_pending_group_expiry_ns(group, &profile) != 0
            : track_has_finite_default_deadline(t, pending_track) ||
                  (gs && gs->has_closed_block && gs->last_closed_expires_ns);
  if (!finite && checkpoint_windows_saturated(t, track_id))
    return false;
  size_t needed = group ? (size_t)group->symbol_count * group->row_stride : 1;
  if (needed == 0)
    needed = 1;
  if (cache->payload_bytes > transport_sent_cache_byte_limit(cache))
    return false;
  size_t available =
      transport_sent_cache_byte_limit(cache) - cache->payload_bytes;
  size_t capacity =
      cache->capacity ? cache->capacity : TRANSPORT_SENT_CACHE_SIZE;
  bool slot = cache->count < capacity;
  /* The normal query stays constant-time. Recipient and eviction scans are
   * needed only when the count or byte budget actually prevents admission. */
  if (slot && needed <= available)
    return true;
  tp_reap_expired_sent_cache(t, transport_now_ns(t));
  available = transport_sent_cache_byte_limit(cache) - cache->payload_bytes;
  slot = cache->count < capacity;
  if (slot && needed <= available)
    return true;
  if (!finite && tp_checkpoint_cache_is_protected(t, pending_track))
    return false;
  /* Preserve legacy eviction, without advertising protected entries as free
   * space to a different track. Actual send still performs exact admission. */
  for (size_t i = 0; cache->entries && i < capacity; i++) {
    const sent_object_cache_t *entry = &cache->entries[i];
    if (entry->data && !entry->recovery_protected) {
      available += entry->size;
      slot = true;
    }
  }
  return slot && needed <= available;
}

void tp_note_group_window_expiry(transport_track_group_slot_t *slot,
                                 uint64_t expires_at_ns) {
  if (!slot)
    return;
  slot->window_deadline_tracked = true;
  if (expires_at_ns == 0) {
    slot->window_has_unlimited = true;
  } else if (expires_at_ns > slot->window_max_expires_ns) {
    slot->window_max_expires_ns = expires_at_ns;
  }
}

static uint64_t resolve_catchup_chunk_expiry_ns(
    const transport_t *t, const transport_fec_track_state_t *track,
    uint64_t group_id, bool window_has_unlimited, uint64_t first_object_id,
    uint64_t final_object_id) {
  uint64_t max_exp = 0;
  bool any_cached = false;
  for (uint64_t oid = first_object_id; oid <= final_object_id; oid++) {
    const sent_object_cache_t *ce =
        transport_sent_cache_find((transport_sent_cache_t *)&t->sent_cache,
                                  &track->track_id, group_id, oid);
    if (ce) {
      any_cached = true;
      uint64_t cexp = transport_sent_cache_expires_ns(ce);
      if (cexp == 0)
        return 0U;
      if (cexp > max_exp)
        max_exp = cexp;
    }
    if (oid == UINT64_MAX)
      break;
  }
  if (any_cached)
    return max_exp;
  return window_has_unlimited ? 0U : 1U;
}

static bool emit_rolling_checkpoint_chunk(transport_t *t,
                                          transport_fec_track_state_t *track,
                                          transport_track_group_slot_t *slot,
                                          uint64_t first_object_id,
                                          uint64_t final_object_id,
                                          uint64_t window_exp_ns,
                                          bool reset_window_deadline) {
  uint64_t group_id = slot->group_id;
  bool succeeded = true;
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_conn_is_checkpoint_subscriber(conn, &track->track_id, true);
    if (!sub)
      continue;
    uint8_t alias = sub->alias;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, alias);
    if (!ack->participating)
      transport_publish_checkpoint_member_added(t, conn, &track->track_id,
                                                alias);
    uint64_t recipient_first_object_id = first_object_id;
    if (!tp_checkpoint_clip_window_for_member(ack, group_id, first_object_id,
                                              final_object_id,
                                              &recipient_first_object_id))
      continue;
    if (!tp_flush_checkpoint_baseline(t, conn, alias, ack)) {
      succeeded = false;
      continue;
    }
    tp_service_expired_pending_windows(t, conn, &track->track_id, alias, ack,
                                       now_ns);
    bool merge_tail =
        can_merge_pending_window_tail(ack, group_id, recipient_first_object_id,
                                      final_object_id, window_exp_ns);
    if (!merge_tail &&
        ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
        !tp_retire_head_finite_pending_window(t, conn, &track->track_id, alias,
                                              ack, now_ns)) {
      succeeded = false;
      continue;
    }
    if (!transport_stream_can_accept(conn->stream,
                                     QLINQ_WIRE_FRAME_HEADER_SIZE +
                                         QLINQ_WIRE_TRACK_CHECKPOINT_SIZE,
                                     false) ||
        !transport_stream_write_track_checkpoint_frame(
            conn->stream, alias, group_id, recipient_first_object_id,
            final_object_id, false)) {
      succeeded = false;
      continue;
    }
    tp_checkpoint_mark_sent(t, ack, group_id, final_object_id);
    if (merge_tail) {
      transport_pending_window_t *tw =
          &ack->pending_windows[(ack->pending_window_head +
                                 ack->pending_window_count - 1U) %
                                QLINQ_RECOVERY_MAX_WINDOWS];
      tw->end_object_id = final_object_id;
      if (tw->expires_at_ns == 0 || window_exp_ns == 0)
        tw->expires_at_ns = 0;
      else if (window_exp_ns > tw->expires_at_ns)
        tw->expires_at_ns = window_exp_ns;
    } else {
      tp_append_pending_window(ack, group_id, recipient_first_object_id,
                               final_object_id, window_exp_ns);
    }
    t->stats.ep.recovery_checkpoints_sent++;
  }
  if (succeeded) {
    slot->checkpoint_initialized = true;
    slot->last_checkpoint_object_id = final_object_id;
    if (reset_window_deadline) {
      slot->window_deadline_tracked = false;
      slot->window_has_unlimited = false;
      slot->window_max_expires_ns = 0;
    }
  }
  return succeeded;
}

static bool emit_rolling_checkpoint_slot(transport_t *t,
                                         transport_fec_track_state_t *track,
                                         transport_track_group_slot_t *slot,
                                         uint64_t first_object_id,
                                         uint64_t final_object_id) {
  uint64_t window_exp_ns =
      (slot->window_deadline_tracked && !slot->window_has_unlimited)
          ? slot->window_max_expires_ns
          : 0U;
  return emit_rolling_checkpoint_chunk(t, track, slot, first_object_id,
                                       final_object_id, window_exp_ns, true);
}

static bool emit_rolling_checkpoint(transport_t *t,
                                    transport_fec_track_state_t *track,
                                    uint64_t group_id, uint64_t first_object_id,
                                    uint64_t final_object_id) {
  transport_track_group_slot_t *slot =
      transport_fec_track_find_group(track, group_id);
  if (!slot)
    slot = transport_fec_track_active_group(track);
  return emit_rolling_checkpoint_slot(t, track, slot, first_object_id,
                                      final_object_id);
}

/* A timeout probe follows the same recipient order as the writer. Once the
 * first outstanding recipient blocks, a later writable peer cannot help. */
static bool service_frontier_head(transport_t *t,
                                  const transport_fec_track_state_t *track,
                                  bool write) {
  const transport_pending_frontier_t *f =
      &track->pending_frontiers[track->pending_frontier_head];
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_matching_send_subscription(conn, &track->track_id);
    if (!sub ||
        !transport_publish_recipient_eligible(t, conn, &track->track_id))
      continue;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub->alias);
    if (ack && ack->frontier_sent_initialized &&
        ack->frontier_group_id == f->group_id &&
        ack->frontier_object_id == f->object_id &&
        (!f->group_end || ack->frontier_group_end_sent))
      continue;
    if (!conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        !transport_stream_can_accept(conn->stream,
                                     QLINQ_WIRE_FRAME_HEADER_SIZE +
                                         QLINQ_WIRE_BLOCK_FRONTIER_SIZE,
                                     false))
      return false;
    if (!write)
      return true;
    uint64_t f_now_ns = transport_now_ns(t);
    uint64_t f_rem_us = qlinq_wire_budget_from_deadline(
        f_now_ns, f->expires_at_ns, f->explicit_unlimited);
    if (!transport_stream_write_block_frontier_frame(
            conn->stream, sub->alias, f->group_id, f->object_id, f->final_k,
            f->group_end, f_now_ns, f_rem_us)) {
      return false;
    }
    if (ack) {
      ack->frontier_sent_initialized = true;
      ack->frontier_group_id = f->group_id;
      ack->frontier_object_id = f->object_id;
      ack->frontier_group_end_sent = f->group_end;
    }
  }
  return true;
}

bool transport_publish_frontier_ready(
    transport_t *t, const transport_fec_track_state_t *track) {
  return track->pending_frontier_count != 0 &&
         service_frontier_head(t, track, false);
}

bool tp_drain_pending_frontiers(transport_t *t,
                                transport_fec_track_state_t *track) {
  if (!t || !track || !track->active)
    return true;
  while (track->pending_frontier_count > 0) {
    if (!service_frontier_head(t, track, true))
      return false;
    track->pending_frontier_head =
        (uint8_t)((track->pending_frontier_head + 1U) %
                  QLINQ_PENDING_FRONTIER_SLOTS);
    track->pending_frontier_count--;
  }
  return true;
}

bool tp_enqueue_block_frontier(transport_t *t,
                               transport_fec_track_state_t *track,
                               uint64_t group_id, uint64_t object_id,
                               uint16_t final_k, bool group_end,
                               bool open_block, uint64_t expires_at_ns,
                               bool explicit_unlimited) {
  if (!t || !track || !track->active || final_k == 0)
    return true;
  const transport_track_group_slot_t *cur =
      transport_fec_track_active_group_const(track);
  if (track->idle_frontier_pending && cur->active &&
      cur->group_id == group_id && cur->last_closed_object_id <= object_id)
    track->idle_frontier_pending = false;
  if (track->pending_frontier_count > 0) {
    size_t tail =
        (track->pending_frontier_head + track->pending_frontier_count - 1U) %
        QLINQ_PENDING_FRONTIER_SLOTS;
    transport_pending_frontier_t *tf = &track->pending_frontiers[tail];
    if (tf->group_id == group_id && tf->object_id == object_id) {
      if (group_end)
        tf->group_end = true;
      if (open_block)
        tf->open_block = true;
      tf->expires_at_ns = expires_at_ns;
      tf->explicit_unlimited = explicit_unlimited;
      return true;
    }
    /* coalesce consecutive closed-block watermarks in the same group so tight
     * same-turn flush loops advance one idle frontier without mid-turn stream
     * writes, while preserving per-block finite or explicit-unlimited cutoffs
     */
    if (tf->group_id == group_id && !tf->group_end && !tf->open_block &&
        !open_block && !tf->explicit_unlimited && !explicit_unlimited &&
        tf->expires_at_ns == 0 && expires_at_ns == 0 &&
        object_id > tf->object_id) {
      tf->object_id = object_id;
      tf->final_k = final_k;
      tf->group_end = group_end;
      tf->expires_at_ns = expires_at_ns;
      tf->explicit_unlimited = explicit_unlimited;
      return true;
    }
  }
  if (track->pending_frontier_count >= QLINQ_PENDING_FRONTIER_SLOTS) {
    (void)tp_drain_pending_frontiers(t, track);
    if (track->pending_frontier_count >= QLINQ_PENDING_FRONTIER_SLOTS)
      return false;
  }
  size_t slot = (track->pending_frontier_head + track->pending_frontier_count) %
                QLINQ_PENDING_FRONTIER_SLOTS;
  track->pending_frontiers[slot] =
      (transport_pending_frontier_t){.group_id = group_id,
                                     .object_id = object_id,
                                     .final_k = final_k,
                                     .group_end = group_end,
                                     .open_block = open_block,
                                     .explicit_unlimited = explicit_unlimited,
                                     .expires_at_ns = expires_at_ns};
  track->pending_frontier_count++;
  return true;
}

uint64_t
tp_pending_group_bucket_object_id(const transport_t *t, size_t bucket_index,
                                  const transport_track_group_slot_t *slot) {
  const transport_pending_group_t *group = &t->pending_groups[bucket_index];
  if (group->object_id_assigned)
    return group->object_id;
  uint64_t obj_id = slot ? slot->next_object_id : 0;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (b == bucket_index)
      continue;
    const transport_pending_group_t *other = &t->pending_groups[b];
    if (other->size != 0 && other->object_id_assigned &&
        other->group_id == group->group_id &&
        transport_track_id_equal(&other->track_id, &group->track_id) &&
        other->object_id >= obj_id)
      obj_id = other->object_id + 1U;
  }
  return obj_id;
}

uint64_t tp_first_pending_object_id(const transport_t *t,
                                    const moq_track_id_t *track,
                                    uint64_t group_id) {
  uint64_t first = UINT64_MAX;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    const transport_pending_group_t *g = &t->pending_groups[b];
    if (g->size && g->object_id_assigned && g->group_id == group_id &&
        transport_track_id_equal(&g->track_id, track) && g->object_id < first)
      first = g->object_id;
  }
  return first;
}

bool tp_track_has_uncheckpointed_closed_group(
    const transport_fec_track_state_t *ts) {
  if (!ts || !ts->active)
    return false;
  const transport_track_group_slot_t *cur =
      transport_fec_track_active_group_const(ts);
  for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
    const transport_track_group_slot_t *c = &ts->groups[i];
    if (c->active && c->group_closed &&
        (!cur->active || c->group_id < cur->group_id) &&
        c->next_object_id > 0 &&
        (!c->checkpoint_initialized ||
         c->last_checkpoint_object_id + 1U < c->next_object_id))
      return true;
  }
  return false;
}

static bool
flush_group_recovery_checkpoint(transport_t *t,
                                transport_fec_track_state_t *track,
                                transport_track_group_slot_t *slot) {
  if (!track->active || !slot || !slot->active ||
      (!slot->has_objects && slot->next_object_id == 0) ||
      slot->next_object_id == 0 ||
      !transport_get_track_profile(t, &track->track_id).checkpoint_recovery)
    return true;
  uint64_t final_object_id = slot->next_object_id - 1U;
  uint64_t first_open =
      tp_first_pending_object_id(t, &track->track_id, slot->group_id);
  if (!first_open)
    return true;
  if (final_object_id >= first_open)
    final_object_id = first_open - 1U;
  if (slot->checkpoint_initialized &&
      slot->last_checkpoint_object_id >= final_object_id)
    return true;
  uint64_t first_object_id =
      slot->checkpoint_initialized ? slot->last_checkpoint_object_id + 1U : 0;
  if (final_object_id - first_object_id < QLINQ_RECOVERY_WINDOW_OBJECTS)
    return emit_rolling_checkpoint_slot(t, track, slot, first_object_id,
                                        final_object_id);

  /* catch up decoupled finite checkpoints in <= 32-object windows, skipping
   * past 4096 via BASELINE once older windows drain */
  if (!slot->window_has_unlimited &&
      final_object_id - first_object_id >= QLINQ_RECOVERY_HISTORY_OBJECTS) {
    uint64_t skip_oid = final_object_id - QLINQ_RECOVERY_HISTORY_OBJECTS;
    uint64_t now_ns = transport_now_ns(t);
    bool can_skip = true;
    size_t active_count = transport_connection_count(t);
    for (size_t i = 0; i < active_count; i++) {
      transport_conn_t *conn = transport_connection_at(t, i);
      const track_subscription_t *sub =
          tp_conn_is_checkpoint_subscriber(conn, &track->track_id, true);
      if (!sub)
        continue;
      transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, sub->alias);
      if (!ack->participating)
        transport_publish_checkpoint_member_added(t, conn, &track->track_id,
                                                  sub->alias);
      if (checkpoint_member_precedes_join(ack, slot->group_id, skip_oid))
        continue;
      tp_service_expired_pending_windows(t, conn, &track->track_id, sub->alias,
                                         ack, now_ns);
      if (!tp_flush_checkpoint_baseline(t, conn, sub->alias, ack) ||
          ack->pending_window_count != 0 ||
          !transport_stream_can_accept(conn->stream,
                                       QLINQ_WIRE_FRAME_HEADER_SIZE +
                                           QLINQ_WIRE_TRACK_CHECKPOINT_SIZE,
                                       false)) {
        can_skip = false;
        break;
      }
    }
    if (can_skip) {
      bool skipped_all = true;
      for (size_t i = 0; i < active_count; i++) {
        transport_conn_t *conn = transport_connection_at(t, i);
        const track_subscription_t *sub =
            tp_conn_is_checkpoint_subscriber(conn, &track->track_id, true);
        if (!sub)
          continue;
        transport_checkpoint_ack_state_t *ack =
            transport_checkpoint_ack(conn, sub->alias);
        if (checkpoint_member_precedes_join(ack, slot->group_id, skip_oid) ||
            (ack->sent_initialized && (slot->group_id < ack->sent_group_id ||
                                       (slot->group_id == ack->sent_group_id &&
                                        skip_oid <= ack->sent_object_id))))
          continue;
        if (!transport_stream_write_track_checkpoint_frame(
                conn->stream, sub->alias, slot->group_id, skip_oid, skip_oid,
                true)) {
          skipped_all = false;
          continue;
        }
        tp_checkpoint_mark_sent(t, ack, slot->group_id, skip_oid);
        t->stats.ep.recovery_checkpoints_sent++;
      }
      if (skipped_all) {
        slot->checkpoint_initialized = true;
        slot->last_checkpoint_object_id = skip_oid;
        first_object_id = skip_oid + 1U;
      }
    }
  }

  while (first_object_id <= final_object_id) {
    uint64_t chunk_end =
        final_object_id - first_object_id >= QLINQ_RECOVERY_WINDOW_OBJECTS
            ? first_object_id + QLINQ_RECOVERY_WINDOW_OBJECTS - 1U
            : final_object_id;
    bool is_last = (chunk_end == final_object_id);
    uint64_t chunk_exp_ns = resolve_catchup_chunk_expiry_ns(
        t, track, slot->group_id, slot->window_has_unlimited, first_object_id,
        chunk_end);
    if (!emit_rolling_checkpoint_chunk(t, track, slot, first_object_id,
                                       chunk_end, chunk_exp_ns, is_last))
      return false;
    if (chunk_end == UINT64_MAX)
      break;
    first_object_id = chunk_end + 1U;
  }
  return true;
}

bool tp_flush_recovery_checkpoint(transport_t *t,
                                  transport_fec_track_state_t *track) {
  if (!track || !track->active ||
      !transport_get_track_profile(t, &track->track_id).checkpoint_recovery)
    return true;
  transport_track_group_slot_t *cur = transport_fec_track_active_group(track);
  while (tp_track_has_uncheckpointed_closed_group(track)) {
    size_t best = SIZE_MAX;
    for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
      const transport_track_group_slot_t *c = &track->groups[i];
      if (!c->active || !c->group_closed ||
          (cur->active && c->group_id >= cur->group_id) ||
          c->next_object_id == 0 ||
          (c->checkpoint_initialized &&
           c->last_checkpoint_object_id + 1U >= c->next_object_id))
        continue;
      if (best == SIZE_MAX || c->group_id < track->groups[best].group_id)
        best = i;
    }
    if (best == SIZE_MAX)
      break;
    if (!flush_group_recovery_checkpoint(t, track, &track->groups[best]))
      return false;
  }
  return flush_group_recovery_checkpoint(t, track, cur);
}

/* One pending route can hold the contiguous checkpoint behind later buckets.
 * Keep all reserved IDs inside the receiver's bounded recovery window. */
bool tp_group_checkpoint_ready(transport_t *t,
                               transport_fec_track_state_t *track,
                               uint64_t object_id) {
  const transport_track_group_slot_t *slot =
      transport_fec_track_active_group_const(track);
  if (!transport_get_track_profile(t, &track->track_id).checkpoint_recovery)
    return true;
  uint64_t first =
      slot->checkpoint_initialized ? slot->last_checkpoint_object_id + 1U : 0;
  if (object_id < first || object_id - first < QLINQ_RECOVERY_WINDOW_OBJECTS)
    return true;
  if (!tp_flush_recovery_checkpoint(t, track))
    return false;
  first =
      slot->checkpoint_initialized ? slot->last_checkpoint_object_id + 1U : 0;
  return object_id < first || object_id - first < QLINQ_RECOVERY_WINDOW_OBJECTS;
}

static inline bool group_within_active_window(uint64_t group_id,
                                              uint64_t max_gid) {
  return max_gid <= 1U || group_id >= max_gid - 1U;
}

static bool track_has_group(const transport_fec_track_state_t *ts,
                            uint64_t group_id) {
  const transport_track_group_slot_t *s =
      transport_fec_track_find_group_const(ts, group_id);
  return s && (s->has_objects || s->next_object_id > 0);
}

bool tp_track_is_group_closed(const transport_fec_track_state_t *ts,
                              uint64_t group_id) {
  const transport_track_group_slot_t *s =
      transport_fec_track_find_group_const(ts, group_id);
  return s && s->group_closed;
}

transport_track_group_slot_t *
tp_select_fec_track_group_slot(transport_fec_track_state_t *track,
                               uint64_t group_id) {
  if (!track || tp_track_is_group_closed(track, group_id))
    return NULL;
  bool any_init = track->max_group_initialized;
  uint64_t eff_max =
      track->max_group_initialized ? track->max_seen_group_id : 0;
  for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
    const transport_track_group_slot_t *s = &track->groups[i];
    if (s->active && (s->has_objects || s->next_object_id > 0)) {
      if (!any_init || s->group_id > eff_max)
        eff_max = s->group_id;
      any_init = true;
    }
  }
  if (any_init && !group_within_active_window(group_id, eff_max))
    return NULL;

  const transport_track_group_slot_t *cur =
      transport_fec_track_active_group_const(track);
  if (!cur->active || cur->group_id != group_id)
    track->idle_frontier_pending = false;

  if (!track->max_group_initialized || group_id > track->max_seen_group_id) {
    track->max_group_initialized = true;
    track->max_seen_group_id = group_id;
  }
  for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
    if (track->groups[i].active &&
        !group_within_active_window(track->groups[i].group_id,
                                    track->max_seen_group_id))
      memset(&track->groups[i], 0, sizeof(track->groups[i]));
  }

  uint8_t slot = (uint8_t)(group_id % QLINQ_TRACK_GROUP_HISTORY);
  if (!track->groups[slot].active || track->groups[slot].group_id != group_id) {
    track->groups[slot] =
        (transport_track_group_slot_t){.active = true, .group_id = group_id};
  }
  track->active_group_slot = slot;
  return &track->groups[slot];
}

bool tp_track_group_within_lifetime(transport_t *t,
                                    const moq_track_id_t *track_id,
                                    uint64_t group_id) {
  transport_track_profile_t profile = transport_get_track_profile(t, track_id);
  transport_fec_track_state_t *ts = tp_find_fec_track_state(t, track_id, false);
  if (ts && tp_fec_track_is_reclaimable(t, ts)) {
    memset(ts, 0, sizeof(*ts));
    ts = NULL;
  }
  if (ts && tp_track_is_group_closed(ts, group_id))
    return false;
  bool has_max = false;
  uint64_t max_gid = 0;
  if (ts && ts->max_group_initialized) {
    has_max = true;
    max_gid = ts->max_seen_group_id;
  }
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    const transport_pending_group_t *group = &t->pending_groups[b];
    if (!group->size || !transport_track_id_equal(&group->track_id, track_id))
      continue;
    if (group->group_id > group_id && ts && track_has_group(ts, group_id))
      return false;
    if (!has_max || group->group_id > max_gid) {
      has_max = true;
      max_gid = group->group_id;
    }
  }
  if (!has_max)
    return true;
  if (profile.grouped_records)
    return group_id >= max_gid;
  return group_within_active_window(group_id, max_gid);
}

bool tp_sync_fec_track_group(transport_t *t, transport_fec_track_state_t *track,
                             const transport_pending_group_t *group) {
  uint64_t group_id = group->group_id;
  transport_track_group_slot_t *cur = transport_fec_track_active_group(track);
  if (!cur->active && !track->max_group_initialized)
    return tp_select_fec_track_group_slot(track, group_id) != NULL;
  if (tp_track_is_group_closed(track, group_id))
    return false;
  if (cur->active && cur->group_id == group_id) {
    if (!track->max_group_initialized || group_id > track->max_seen_group_id) {
      track->max_group_initialized = true;
      track->max_seen_group_id = group_id;
    }
    return true;
  }
  if (track->max_group_initialized && group_id < track->max_seen_group_id)
    return false;
  bool end_prev = cur->active && group_id > cur->group_id;
  if (cur->active && cur->has_closed_block && cur->last_closed_k > 0) {
    if (!tp_enqueue_block_frontier(
            t, track, cur->group_id, cur->last_closed_object_id,
            cur->last_closed_k, end_prev, false, cur->last_closed_expires_ns,
            cur->last_closed_explicit_unlimited))
      return false;
  } else {
    (void)tp_drain_pending_frontiers(t, track);
  }
  for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
    transport_track_group_slot_t *c = &track->groups[i];
    if (!c->active || c == cur || c->group_closed || group_id <= c->group_id)
      continue;
    if (c->has_closed_block && c->last_closed_k > 0 &&
        !tp_enqueue_block_frontier(t, track, c->group_id,
                                   c->last_closed_object_id, c->last_closed_k,
                                   true, false, c->last_closed_expires_ns,
                                   c->last_closed_explicit_unlimited))
      return false;
    c->group_closed = true;
  }
  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  if (!tp_flush_recovery_checkpoint(t, track) &&
      !tp_resolve_pending_group_expiry_ns(group, &profile))
    return false;
  if (end_prev && (cur->has_objects || cur->next_object_id > 0))
    cur->group_closed = true;
  return tp_select_fec_track_group_slot(track, group_id) != NULL;
}

bool tp_pending_group_expired(transport_t *t, size_t bucket_index) {
  const transport_pending_group_t *group = &t->pending_groups[bucket_index];
  if (group->size == 0)
    return false;
  if (group->retiring)
    return true;
  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  transport_fec_track_state_t *track =
      tp_find_fec_track_state(t, &group->track_id, false);
  const transport_track_group_slot_t *slot =
      transport_fec_track_find_group_const(track, group->group_id);
  uint64_t obj_id = tp_pending_group_bucket_object_id(t, bucket_index, slot);
  const sent_object_cache_t *retained =
      track ? transport_sent_cache_find(&t->sent_cache, &group->track_id,
                                        group->group_id, obj_id)
            : NULL;
  uint64_t cutoff = retained && retained->policy_initialized
                        ? retained->expires_at_ns
                        : tp_resolve_pending_group_expiry_ns(group, &profile);
  return cutoff && transport_now_ns(t) >= cutoff;
}

/* An expired group still consumes its object ID. Announce its checkpoint
 * before retirement can emit a loss callback that unsubscribes the receiver.
 * Missing recipients cannot ACK that checkpoint until their terminal outcome;
 * retain the group on control pressure so every recipient gets that outcome. */
void tp_enqueue_deferred_retire(transport_fec_track_state_t *track,
                                uint64_t group_id, uint64_t object_id) {
  if (!track)
    return;
  if (track->deferred_retire_count > 0) {
    size_t tail =
        (track->deferred_retire_head + track->deferred_retire_count - 1U) %
        QLINQ_DEFERRED_RETIRE_SLOTS;
    if (track->deferred_retires[tail].group_id == group_id &&
        track->deferred_retires[tail].final_object_id < UINT64_MAX &&
        track->deferred_retires[tail].final_object_id + 1U == object_id) {
      track->deferred_retires[tail].final_object_id = object_id;
      return;
    }
  }
  if (track->deferred_retire_count >= QLINQ_DEFERRED_RETIRE_SLOTS) {
    track->deferred_retire_head = (uint8_t)((track->deferred_retire_head + 1U) %
                                            QLINQ_DEFERRED_RETIRE_SLOTS);
    track->deferred_retire_count--;
  }
  size_t slot = (track->deferred_retire_head + track->deferred_retire_count) %
                QLINQ_DEFERRED_RETIRE_SLOTS;
  track->deferred_retires[slot] =
      (transport_deferred_retire_range_t){.group_id = group_id,
                                          .first_object_id = object_id,
                                          .final_object_id = object_id};
  track->deferred_retire_count++;
}

bool tp_drain_deferred_retires(transport_t *t,
                               transport_fec_track_state_t *track) {
  if (!t || !track || !track->active || !track->deferred_retire_count)
    return true;
  size_t budget = 64U;
  while (track->deferred_retire_count > 0 && budget > 0) {
    transport_deferred_retire_range_t *r =
        &track->deferred_retires[track->deferred_retire_head];
    uint64_t gid = r->group_id;
    uint64_t oid = r->first_object_id;
    size_t count = transport_connection_count(t);
    for (size_t i = 0; i < count; i++) {
      transport_conn_t *conn = transport_connection_at(t, i);
      if (!transport_publish_recipient_eligible(t, conn, &track->track_id))
        continue;
      const track_subscription_t *sub =
          tp_matching_send_subscription(conn, &track->track_id);
      if (!sub)
        continue;
      if ((conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) !=
          0) {
        const transport_checkpoint_ack_state_t *ack =
            transport_checkpoint_ack(conn, sub->alias);
        if (checkpoint_member_precedes_join(ack, gid, oid))
          continue;
        if (ack && ack->acked_initialized &&
            (ack->acked_group_id > gid ||
             (ack->acked_group_id == gid && ack->acked_object_id >= oid)))
          continue;
        if (ack && ack->retired_initialized &&
            (ack->retired_group_id > gid ||
             (ack->retired_group_id == gid && ack->retired_object_id >= oid)))
          continue;
        const transport_group_sent_watermark_t *gs =
            ack ? &ack->sent_groups[gid & 1U] : NULL;
        bool covered =
            ack &&
            ((gs->initialized && gs->group_id == gid && gs->object_id >= oid) ||
             (!gs->initialized && ack->sent_initialized &&
              ack->sent_group_id == gid && ack->sent_object_id >= oid));
        for (size_t w = 0; !covered && ack && w < ack->pending_window_count;
             w++) {
          const transport_pending_window_t *pw =
              &ack->pending_windows[(ack->pending_window_head + w) %
                                    QLINQ_RECOVERY_MAX_WINDOWS];
          if (pw->group_id == gid && oid <= pw->end_object_id)
            covered = true;
        }
        if (!covered) {
          if (!transport_fec_track_find_group_const(track, gid))
            continue;
          return false;
        }
      }
      if (!transport_recovery_send_retire(conn, sub->alias, gid, oid))
        return false;
    }
    budget--;
    if (r->first_object_id >= r->final_object_id) {
      track->deferred_retire_head =
          (uint8_t)((track->deferred_retire_head + 1U) %
                    QLINQ_DEFERRED_RETIRE_SLOTS);
      track->deferred_retire_count--;
    } else {
      r->first_object_id++;
    }
  }
  if (track->deferred_retire_count == 0)
    release_acked_checkpoints(t, &track->track_id);
  return track->deferred_retire_count == 0;
}

bool tp_checkpoint_blocks_retirement(transport_t *t,
                                     const transport_fec_track_state_t *track) {
  if (!t || !track)
    return false;
  if (tp_track_uncheckpointed_objects(track) >= QLINQ_RECOVERY_WINDOW_OBJECTS)
    return true;
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_conn_is_checkpoint_subscriber(conn, &track->track_id, true);
    if (!sub)
      continue;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub->alias);
    if (!ack)
      continue;
    tp_service_expired_pending_windows(t, conn, &track->track_id, sub->alias,
                                       ack, now_ns);
    if (ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
        !can_retire_head_finite_pending_window(t, conn, &track->track_id, ack,
                                               now_ns))
      return true;
  }
  return false;
}

bool tp_retire_pending_group(transport_t *t, transport_fec_track_state_t *track,
                             uint64_t object_id) {
  transport_track_group_slot_t *cur = transport_fec_track_active_group(track);
  uint64_t group_id = cur->group_id;
  if (!transport_get_track_profile(t, &track->track_id).checkpoint_recovery) {
    (void)transport_sent_cache_release_object(&t->sent_cache, &track->track_id,
                                              group_id, object_id);
    return true;
  }

  /* A prior attempt may have announced this checkpoint before retirement
   * hit pressure. Retry the current ID so a newly joined peer also gets it;
   * recipients already covered are skipped by their sent watermark. */
  uint64_t first_object_id = !cur->checkpoint_initialized ? 0
                             : cur->last_checkpoint_object_id < object_id
                                 ? cur->last_checkpoint_object_id + 1U
                                 : object_id;
  /* An older bucket can still be issuing systematic rows. In that case send
   * this object's explicit retirement now and announce the contiguous window
   * when the older bucket closes. */
  if (tp_first_pending_object_id(t, &track->track_id, group_id) >= object_id) {
    uint64_t chunk_first = first_object_id;
    while (chunk_first <= object_id) {
      uint64_t chunk_last =
          object_id - chunk_first >= QLINQ_RECOVERY_WINDOW_OBJECTS
              ? chunk_first + QLINQ_RECOVERY_WINDOW_OBJECTS - 1U
              : object_id;
      if (!emit_rolling_checkpoint(t, track, group_id, chunk_first, chunk_last))
        return false;
      if (chunk_last == UINT64_MAX)
        break;
      chunk_first = chunk_last + 1U;
    }
  }

  bool succeeded = true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, &track->track_id))
      continue;
    const track_subscription_t *sub =
        tp_matching_send_subscription(conn, &track->track_id);
    if (checkpoint_member_precedes_join(
            transport_checkpoint_ack(conn, sub->alias), group_id, object_id))
      continue;
    if (!transport_recovery_send_retire(conn, sub->alias, group_id, object_id))
      succeeded = false;
  }
  if (!succeeded)
    return false;
  /* Partial publication source stays protected until all terminal ACKs. With
   * no remaining subscribers there is no outstanding recovery obligation. */
  release_acked_checkpoints(t, &track->track_id);
  return true;
}
