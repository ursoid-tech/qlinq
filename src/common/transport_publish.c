#include "transport_publish_internal.h"

static qlinq_send_result_t
publish_reliable(transport_t *t, const moq_object_t *obj, bool independent) {
  if (obj->size > t->limits.max_reliable_record_bytes)
    return QLINQ_SEND_INVALID;
  size_t first = 0, end = transport_connection_count(t);
  if (obj->target_peer_id) {
    /* limit both admission and writing to the same connection */
    for (; first < end; first++) {
      const transport_conn_t *conn = transport_connection_at(t, first);
      if (conn && conn->id == obj->target_peer_id)
        break;
    }
    if (first == end)
      return QLINQ_SEND_NO_SUBSCRIBERS;
    end = first + 1;
  }
  size_t eligible = 0, open_failed = 0, blocked = 0, reserved_bytes = 0,
         reserved_vectors = 0;
  bool admitted[TRANSPORT_HARD_MAX_CONNECTIONS] = {false};
  /* preflight every recipient before writing any frame; a full stream or
   * endpoint budget is retryable without duplicating earlier recipients */
  for (size_t i = first; i < end; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
      continue;
    if (obj->size > conn->negotiated_limits.max_reliable_record_bytes) {
      if (!independent)
        return QLINQ_SEND_INVALID;
      eligible++;
      continue;
    }
    eligible++;
    track_subscription_t *sub =
        transport_subscriptions_find(&conn->send_subscriptions, &obj->track_id);
    if (!sub)
      continue;
    if (!sub->stream || !quicly_sendstate_is_open(&sub->stream->sendstate)) {
      sub->stream = NULL;
      int err = quicly_open_stream(conn->quic, &sub->stream, 1);
      if (err != 0 || !sub->stream) {
        transport_log(t, QLINQ_LOG_ERROR, "stream", conn->id, SIZE_MAX,
                      "failed to open reliable track stream: %d", err);
        if (!independent)
          return QLINQ_SEND_FAILED;
        open_failed++;
        continue;
      }
    }
    quicly_stream_t *stream = sub->stream;
    transport_stream_ctx_t *ctx = stream->data;
    size_t frame_len =
        transport_stream_object_frame_size(stream, sub->sub_id, obj);
    if (ctx && ctx->route_policy_set &&
        !qlinq_route_policy_equal(&ctx->route_policy, &obj->route_policy) &&
        (ctx->retained_frame_bytes || ctx->streambuf.egress.vecs.size)) {
      if (!independent)
        return QLINQ_SEND_WOULD_BLOCK;
      blocked++;
      continue;
    }
    if (!transport_stream_can_accept_batch(stream, frame_len, &reserved_bytes,
                                           &reserved_vectors)) {
      t->stats.ep.publish_blocked_stream_sendbuf++;
      if (!independent)
        return QLINQ_SEND_WOULD_BLOCK;
      blocked++;
      continue;
    }
    admitted[i] = true;
  }
  if (t->publication_attempt && t->publication_attempt->cutoff_ns &&
      transport_sample_now_ns(t) >= t->publication_attempt->cutoff_ns) {
    t->publication_attempt->terminal = true;
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  size_t delivered = 0;
  for (size_t i = first; i < end; i++) {
    if (!admitted[i])
      continue;
    transport_conn_t *conn = transport_connection_at(t, i);
    track_subscription_t *sub =
        transport_subscriptions_find(&conn->send_subscriptions, &obj->track_id);
    if (sub && sub->stream && sub->stream->data) {
      transport_stream_ctx_t *ctx = sub->stream->data;
      if ((ctx->route_policy_set &&
           !qlinq_route_policy_equal(&ctx->route_policy, &obj->route_policy)) ||
          ctx->work_id == 0)
        ctx->work_id = transport_next_work_id(t);
      ctx->track_id = obj->track_id;
      ctx->priority = obj->priority;
      ctx->route_policy = obj->route_policy;
      ctx->route_policy_set = true;
    }
    size_t framing_bytes = 0;
    bool written = sub && transport_stream_write_object_frame(
                              sub->stream, sub->sub_id, obj, &framing_bytes);
    if (!written) /* Allocation failure after preflight remains explicit. */
      return delivered ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    t->stats.ep.reliable_payload_bytes_sent += obj->size;
    t->stats.ep.reliable_framing_bytes_sent += framing_bytes;
    delivered++;
  }
  if (!eligible)
    return QLINQ_SEND_NO_SUBSCRIBERS;
  if (!delivered) {
    if (blocked > 0)
      return QLINQ_SEND_WOULD_BLOCK;
    if (open_failed > 0)
      return QLINQ_SEND_FAILED;
    return QLINQ_SEND_INVALID;
  }
  return delivered == eligible ? QLINQ_SEND_SENT : QLINQ_SEND_PARTIAL;
}

static bool subblock_k_feasible(transport_t *t, const moq_object_t *obj,
                                const transport_track_profile_t *profile,
                                size_t estimate_symbol_size, size_t codec_max,
                                size_t k) {
  if (k == 0 || k > codec_max)
    return false;

#if QUICLY_HAVE_FLEXICAST
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && t->is_server && fc) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (!flow->active || !flow->source ||
          !transport_track_id_equal(&flow->track_id, &obj->track_id) ||
          fc->listening_members(flow) == 0)
        continue;
      if (k > QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
        return false;
      if (!profile->proactive_fec)
        continue;
      path_state_t worst_state = {0};
      if (tp_collect_flexicast_cohort_state(t, fc, flow, &obj->track_id,
                                            estimate_symbol_size, FP_MAX, false,
                                            &worst_state, NULL)) {
        transport_schedule_t csched;
        size_t rr = 0;
        if (!transport_policy_build_schedule(
                profile, &worst_state, NULL, 1, k, QLINQ_FEC_MAX_TOTAL_SYMBOLS,
                obj->priority, FP_MAX, &rr, &csched))
          return false;
        size_t tot = k + csched.parity_symbols;
        if (tot > QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY || tot > codec_max)
          return false;
      }
    }
  }
#endif

  size_t payload_needed = QLINQ_WIRE_FEC_HEADER_SIZE + estimate_symbol_size;
  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
      continue;
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t max_caps[TRANSPORT_POLICY_PATHS];
    size_t n = 0;
    transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS];
    transport_path_mask_t selected = transport_publication_geometry_paths(
        conn, &obj->route_policy, 0, true, payload_needed, paths);
    for (size_t nat = 0; nat < TRANSPORT_MAX_SEND_PATHS; nat++) {
      if (!transport_path_mask_test(&selected, nat))
        continue;
      const transport_publication_geometry_path_t *geometry = &paths[nat];
      transport_conn_path_t *slot =
          transport_conn_slot_for_native(conn, geometry->physical, nat);
      bool measured =
          slot->measurement.initialized && slot->measurement.quic_path == nat;
      fp_t rel_owd = transport_slot_relative_owd_fp(
          slot, nat, transport_now_ns(t), &geometry->stats);
      path_t sample = transport_path_estimate(&geometry->stats, 0, 0,
                                              estimate_symbol_size, rel_owd);
      sample.p =
          transport_path_recent_loss(measured ? &slot->measurement : NULL);
      path_state_t st =
          slot->state_overridden || measured ? slot->state : (path_state_t){0};
      if (!slot->state_overridden) {
        transport_path_update_state(&st, &sample, false);
        st.q_ewma = 0;
        if (st.b_ewma > sample.b && sample.b > 0)
          st.b_ewma = sample.b;
      }
      states[n] = st;
      max_caps[n++] = quicly_get_max_datagram_frames_path(conn->quic, nat);
    }
    if (n == 0) {
      /* all paths temporarily below payload_needed; cap by single-path queue */
      if (k > QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
        return false;
      continue;
    }
    transport_schedule_t sched;
    size_t rr = conn->round_robin_path;
    bool ok = transport_policy_build_schedule(
        profile, states, NULL, n, k, QLINQ_FEC_MAX_TOTAL_SYMBOLS, obj->priority,
        FP_MAX, &rr, &sched);
    if (ok && k + sched.parity_symbols <= codec_max) {
      bool fits_all = true;
      for (size_t i = 0; i < n; i++) {
        if (sched.paths[i].x > max_caps[i]) {
          fits_all = false;
          break;
        }
      }
      if (fits_all)
        continue;
    }
    if (n > 1) {
      transport_schedule_t csched;
      size_t crr = conn->round_robin_path;
      uint32_t fatal =
          TRANSPORT_PROTECTION_QUEUE_LIMIT | TRANSPORT_PROTECTION_MINIMUM_UNMET;
      if (transport_policy_build_schedule(
              profile, states, max_caps, n, k, QLINQ_FEC_MAX_TOTAL_SYMBOLS,
              obj->priority, FP_MAX, &crr, &csched) &&
          (csched.reasons & fatal) == 0 &&
          k + csched.parity_symbols <= codec_max)
        continue;
    }
    return false;
  }
  return true;
}

static size_t
effective_subblock_max_source_symbols(transport_t *t, const moq_object_t *obj,
                                      const transport_track_profile_t *profile,
                                      size_t estimate_symbol_size,
                                      size_t configured_max) {
  if (configured_max <= 1U)
    return 1U;
  size_t codec_max = (!profile->fec_rateless && profile->fec_enabled)
                         ? 255U
                         : QLINQ_FEC_MAX_TOTAL_SYMBOLS;
  size_t ceiling = profile->proactive_fec ? codec_max - 1U : codec_max;
  size_t limit_k = configured_max < ceiling ? configured_max : ceiling;
  if (limit_k <= 1U)
    return 1U;
  if (subblock_k_feasible(t, obj, profile, estimate_symbol_size, codec_max,
                          limit_k))
    return limit_k;
  size_t lo = 1U;
  size_t hi = limit_k - 1U;
  size_t best = 1U;
  while (lo <= hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (subblock_k_feasible(t, obj, profile, estimate_symbol_size, codec_max,
                            mid)) {
      best = mid;
      lo = mid + 1U;
    } else {
      if (mid == 0)
        break;
      hi = mid - 1U;
    }
  }
  return best;
}

static bool conn_can_carry_subblock_stride(transport_conn_t *conn,
                                           const qlinq_route_policy_t *route,
                                           size_t cand_symbol_size,
                                           size_t max_rem_slice_bytes) {
  if (!conn || !conn->quic ||
      cand_symbol_size <= QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE ||
      cand_symbol_size > conn->negotiated_limits.max_fec_record_bytes)
    return false;
  size_t chunk = cand_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  size_t need_k =
      max_rem_slice_bytes > 0 ? (max_rem_slice_bytes + chunk - 1U) / chunk : 1U;
  if (need_k > QLINQ_MAX_PENDING_GROUP_SYMBOLS * 16U ||
      need_k > QLINQ_FEC_MAX_TOTAL_SYMBOLS)
    return false;
  size_t wire_needed = QLINQ_WIRE_FEC_HEADER_SIZE + cand_symbol_size;
  transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS];
  transport_path_mask_t selected = transport_publication_geometry_paths(
      conn, route, 0, true, wire_needed, paths);
  size_t total_cap = 0;
  for (size_t n = 0; n < TRANSPORT_MAX_SEND_PATHS; ++n)
    if (transport_path_mask_test(&selected, n))
      total_cap += quicly_get_max_datagram_frames_path(conn->quic, n);
  return total_cap >= need_k;
}

static size_t resolve_resumed_subblock_symbol_size(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_route_policy_t *route, uint64_t cohort_id,
    size_t plan_symbol_size, size_t max_rem_slice_bytes,
    uint8_t importance_class, bool *out_no_members, bool *out_stranded) {
  *out_no_members = false;
  *out_stranded = false;
  publication_frame_meta_t cmeta = {.subblock_cohort_id = cohort_id};
  size_t cohort_min = 0;
  size_t best_feasible = 0;
  size_t member_count = 0;
  bool any_busy = false;
  size_t conn_count = transport_connection_count(t);

  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!tp_recipient_eligible_for_meta(t, conn, track_id, &cmeta))
      continue;
    member_count++;
    size_t lim =
        transport_publication_symbol_size(conn, route, importance_class);
    if (lim == 0) {
      if (route->enabled || tp_conn_has_queue_full_send_path(t, conn))
        any_busy = true;
      continue;
    }
    if (cohort_min == 0 || lim < cohort_min)
      cohort_min = lim;
    size_t cand = lim < plan_symbol_size ? lim : plan_symbol_size;
    if (conn_can_carry_subblock_stride(conn, route, cand,
                                       max_rem_slice_bytes) &&
        (best_feasible == 0 || cand < best_feasible))
      best_feasible = cand;
  }

  if (member_count == 0) {
    *out_no_members = true;
    return plan_symbol_size;
  }
  size_t preferred = (cohort_min != 0 && cohort_min < plan_symbol_size)
                         ? cohort_min
                         : plan_symbol_size;
  bool all_nonbusy_fit_preferred =
      cohort_min != 0 && preferred > QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  if (all_nonbusy_fit_preferred) {
    for (size_t c = 0; c < conn_count; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (!tp_recipient_eligible_for_meta(t, conn, track_id, &cmeta))
        continue;
      if (transport_publication_symbol_size(conn, route, importance_class) == 0)
        continue;
      if (!conn_can_carry_subblock_stride(conn, route, preferred,
                                          max_rem_slice_bytes)) {
        all_nonbusy_fit_preferred = false;
        break;
      }
    }
  }

  if (all_nonbusy_fit_preferred && best_feasible != 0)
    return preferred;
  if (best_feasible != 0)
    return best_feasible;
  if (!any_busy)
    *out_stranded = true;
  return plan_symbol_size;
}

static bool subblock_deadline_terminally_unsendable(
    transport_t *t, const moq_object_t *track_obj, uint64_t cohort_id,
    uint64_t expires_at_ns, uint64_t attempt_now_ns) {
  if (expires_at_ns == 0)
    return false;
  uint64_t now_ns = transport_now_ns(t);
  if (now_ns >= expires_at_ns)
    return true;
  if (transport_policy_remaining_horizon_ns(
          expires_at_ns, now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0)
    return true;
  transport_track_profile_t prof =
      transport_get_track_profile(t, &track_obj->track_id);
  if (prof.checkpoint_recovery &&
      !transport_sent_cache_can_store(&t->sent_cache, track_obj, true))
    return false;
  publication_frame_meta_t cmeta = {.subblock_cohort_id = cohort_id};
#if QUICLY_HAVE_FLEXICAST
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && t->is_server && fc) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      const transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (flow->active && flow->source &&
          transport_track_id_equal(&flow->track_id, &track_obj->track_id) &&
          fc->listening_members(flow) != 0 &&
          tp_flexicast_flow_matches_meta(t, flow, &track_obj->track_id,
                                         &cmeta) &&
          flow->data_queue.count != 0)
        return false;
    }
  }
#endif
  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!tp_recipient_eligible_for_meta(t, conn, &track_obj->track_id, &cmeta))
      continue;
    if (transport_conn_control_pending(conn) || conn->dgram_stage_count != 0)
      return false;
    if (t->has_scheduler_ops) {
      const track_subscription_t *sub = transport_subscriptions_find_const(
          &conn->send_subscriptions, &track_obj->track_id);
      if (sub && sub->scheduler_deferred) {
        if (sub->scheduler_defer_until_ns < expires_at_ns)
          return false;
        continue;
      }
    }
    if (conn->admission_retry_at_ns > attempt_now_ns &&
        conn->admission_retry_at_ns < expires_at_ns)
      return false;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (quicly_is_path_available(conn->quic, p) &&
          quicly_get_num_datagram_frames_path(conn->quic, p) > 0)
        return false;
    }
  }
  return true;
}

static qlinq_send_result_t publish_subblocked_object(
    transport_t *t, const moq_object_t *obj, size_t fec_limit,
    size_t symbol_size, size_t subblock_max, transport_deadline_meta_t frame) {
  if (subblock_max == 0)
    return QLINQ_SEND_INVALID;

  transport_fec_track_state_t *track_state =
      tp_find_fec_track_state(t, &obj->track_id, true);
  if (!track_state)
    return QLINQ_SEND_FAILED;

  bool resuming = track_state->subblock_resume.active &&
                  track_state->subblock_resume.group_id == obj->group_id &&
                  track_state->subblock_resume.frame_id == obj->object_id;
  if (!resuming && symbol_size <= QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE)
    return QLINQ_SEND_INVALID;
  if (!resuming &&
      !tp_track_group_within_lifetime(t, &obj->track_id, obj->group_id))
    return QLINQ_SEND_INVALID;

  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (resuming) {
    frame.origin_time_ns = track_state->subblock_resume.origin_time_ns;
    frame.expires_at_ns = track_state->subblock_resume.expires_at_ns;
    frame.explicit_unlimited = track_state->subblock_resume.explicit_unlimited;
    if (transport_policy_remaining_horizon_ns(
            frame.expires_at_ns, transport_now_ns(t),
            QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0) {
      track_state->subblock_resume.active = false;
      t->stats.ep.publish_expired_before_wire++;
      if (t->publication_attempt)
        t->publication_attempt->terminal = true;
      return QLINQ_SEND_PARTIAL;
    }
    frame.has_finite_record = frame.expires_at_ns != 0;
    tp_classify_publication_source(&frame, obj, &profile);
  }
  size_t plan_symbol_size = symbol_size;
  size_t subblock_count = 0;
  transport_track_group_slot_t saved_groups[QLINQ_TRACK_GROUP_HISTORY];
  memcpy(saved_groups, track_state->groups, sizeof(saved_groups));
  uint8_t saved_active_slot = track_state->active_group_slot;
  bool saved_max_init = track_state->max_group_initialized;
  uint64_t saved_max_gid = track_state->max_seen_group_id;
  bool saved_idle_pending = track_state->idle_frontier_pending;

  uint64_t cohort_id = 0;
  if (resuming) {
    if (obj->size != track_state->subblock_resume.frame_size)
      return QLINQ_SEND_INVALID;
    plan_symbol_size = track_state->subblock_resume.symbol_size;
    subblock_count = track_state->subblock_resume.subblock_count;
    cohort_id = track_state->subblock_resume.cohort_id;
  } else {
    memset(&track_state->subblock_resume, 0,
           sizeof(track_state->subblock_resume));
    cohort_id = ++t->next_subblock_cohort_id;
    if (cohort_id == 0)
      cohort_id = ++t->next_subblock_cohort_id;
    for (size_t c = 0; c < transport_connection_count(t); c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
        continue;
      track_subscription_t *sub = transport_subscriptions_find(
          &conn->send_subscriptions, &obj->track_id);
      if (sub && sub->track_id.flags == obj->track_id.flags)
        sub->subblock_cohort_id = cohort_id;
    }
    size_t plan_chunk =
        plan_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
    size_t plan_k = (obj->size + plan_chunk - 1U) / plan_chunk;
    size_t eff_max = effective_subblock_max_source_symbols(
        t, obj, &profile, plan_symbol_size,
        plan_k < subblock_max ? plan_k : subblock_max);
    size_t min_slice_k = (plan_k + QLINQ_MAX_SUBBLOCKS_PER_FRAME - 1U) /
                         QLINQ_MAX_SUBBLOCKS_PER_FRAME;
    if (eff_max < min_slice_k)
      eff_max = min_slice_k;
    subblock_count = (plan_k + eff_max - 1U) / eff_max;
    if (subblock_count == 0U || subblock_count > QLINQ_MAX_SUBBLOCKS_PER_FRAME)
      return QLINQ_SEND_INVALID;
    transport_track_group_slot_t *gslot =
        tp_select_fec_track_group_slot(track_state, obj->group_id);
    if (!gslot)
      return QLINQ_SEND_INVALID;
    uint64_t start_oid = obj->object_id > gslot->next_object_id
                             ? obj->object_id
                             : gslot->next_object_id;
    if (start_oid > QLINQ_WIRE_MAX_VARINT ||
        subblock_count - 1U > QLINQ_WIRE_MAX_VARINT - start_oid) {
      memcpy(track_state->groups, saved_groups, sizeof(saved_groups));
      track_state->active_group_slot = saved_active_slot;
      track_state->max_group_initialized = saved_max_init;
      track_state->max_seen_group_id = saved_max_gid;
      track_state->idle_frontier_pending = saved_idle_pending;
      return QLINQ_SEND_INVALID;
    }
    if (subblock_count >= 2U)
      gslot->subblocked_group = true;
    gslot->next_object_id = start_oid;
  }

  size_t plan_chunk = plan_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  size_t total_k = (obj->size + plan_chunk - 1U) / plan_chunk;
  size_t base_k = total_k / subblock_count;
  size_t extra_k = total_k % subblock_count;

  size_t start_b = resuming ? track_state->subblock_resume.next_subblock : 0U;
  bool had_partial =
      resuming ? track_state->subblock_resume.had_partial : false;
  size_t offset = 0;
  for (size_t prev = 0; prev < start_b && prev < subblock_count; prev++) {
    size_t prev_k = base_k + (prev < extra_k ? 1U : 0U);
    size_t slice_bytes = prev_k * plan_chunk;
    offset =
        offset + slice_bytes < obj->size ? offset + slice_bytes : obj->size;
  }

  size_t max_rem_slice_bytes = 0;
  size_t sim_off = offset;
  for (size_t sb = start_b; sb < subblock_count; sb++) {
    size_t pk = base_k + (sb < extra_k ? 1U : 0U);
    size_t starget = pk * plan_chunk;
    size_t rframe = sim_off < obj->size ? obj->size - sim_off : 0;
    size_t slen = rframe < starget ? rframe : starget;
    if (slen > max_rem_slice_bytes)
      max_rem_slice_bytes = slen;
    sim_off += slen;
  }

  size_t use_symbol_size =
      symbol_size < plan_symbol_size ? symbol_size : plan_symbol_size;
  if (resuming) {
    bool no_members = false;
    bool stranded = false;
    use_symbol_size = resolve_resumed_subblock_symbol_size(
        t, &obj->track_id, &obj->route_policy, cohort_id, plan_symbol_size,
        max_rem_slice_bytes, frame.importance_class, &no_members, &stranded);
    if (no_members || stranded) {
      /* original frame cohort departed or remaining members have paths too
       * narrow to fit the frozen slices within empty queue bounds */
      memset(&track_state->subblock_resume, 0,
             sizeof(track_state->subblock_resume));
      return QLINQ_SEND_PARTIAL;
    }
  }
  if (use_symbol_size <= QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE)
    return QLINQ_SEND_INVALID;
  size_t use_chunk = use_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  size_t max_slice_bytes = (base_k + (extra_k ? 1U : 0U)) * plan_chunk;
  if (resuming && max_rem_slice_bytes > 0)
    max_slice_bytes = max_rem_slice_bytes;
  size_t max_k_b = (max_slice_bytes + use_chunk - 1U) / use_chunk;
  if (max_k_b == 0)
    max_k_b = 1U;

  uint8_t *row_buf = malloc(max_k_b * use_symbol_size);
  if (!row_buf)
    return QLINQ_SEND_FAILED;

  for (size_t b = start_b; b < subblock_count; b++) {
    size_t planned_k_b = base_k + (b < extra_k ? 1U : 0U);
    size_t slice_target = planned_k_b * plan_chunk;
    size_t rem_frame = offset < obj->size ? obj->size - offset : 0;
    size_t slice_len = rem_frame < slice_target ? rem_frame : slice_target;
    size_t k_b = slice_len > 0 ? (slice_len + use_chunk - 1U) / use_chunk : 1U;
    uint16_t row_lens[QLINQ_MAX_PENDING_GROUP_SYMBOLS * 16U];
    if (k_b > max_k_b || k_b > sizeof(row_lens) / sizeof(row_lens[0])) {
      free(row_buf);
      return (b > 0 || resuming) ? QLINQ_SEND_PARTIAL : QLINQ_SEND_INVALID;
    }
    memset(row_buf, 0, k_b * use_symbol_size);
    size_t slice_consumed = 0;
    for (size_t j = 0; j < k_b; j++) {
      size_t chunk =
          slice_consumed < slice_len ? slice_len - slice_consumed : 0;
      if (chunk > use_chunk)
        chunk = use_chunk;
      uint8_t kind = k_b == 1U       ? QLINQ_WIRE_SYM_WHOLE
                     : j == 0U       ? QLINQ_WIRE_SYM_FRAG_START
                     : j + 1U == k_b ? QLINQ_WIRE_SYM_FRAG_END
                                     : QLINQ_WIRE_SYM_FRAG_CONT;
      qlinq_wire_symbol_frame_t sf = {
          .kind = kind,
          .subblock = true,
          .budget_delta_us = tp_compute_origin_budget_us(
              frame.origin_time_ns, frame.expires_at_ns,
              frame.explicit_unlimited),
          .content_len = (uint16_t)chunk,
          .frame_id = obj->object_id,
          .subblock_index = (uint8_t)b,
          .subblock_count = (uint8_t)subblock_count};
      size_t hdr_len = 0;
      uint8_t *row = row_buf + j * use_symbol_size;
      if (qlinq_wire_encode_symbol_frame(row, use_symbol_size, &sf, &hdr_len) !=
          QLINQ_WIRE_OK) {
        free(row_buf);
        return (b > 0 || resuming) ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      }
      if (chunk > 0)
        memcpy(row + hdr_len, obj->data + offset + slice_consumed, chunk);
      row_lens[j] = (uint16_t)(hdr_len + chunk);
      slice_consumed += chunk;
    }
    transport_track_group_slot_t *slot =
        transport_fec_track_active_group(track_state);
    uint64_t wire_oid = slot->next_object_id;
    moq_object_t sub_obj = {.track_id = obj->track_id,
                            .route_policy = obj->route_policy,
                            .group_id = obj->group_id,
                            .object_id = wire_oid,
                            .data = row_buf,
                            .size = k_b * use_symbol_size,
                            .is_keyframe = obj->is_keyframe,
                            .priority = obj->priority};
    publication_frame_meta_t sub_meta = {.symbol_framed = true,
                                         .deadline = frame,
                                         .row_lens = row_lens,
                                         .row_stride = use_symbol_size,
                                         .subblock_cohort_id = cohort_id,
                                         .prev_block_k = 0};
    uint64_t attempt_now_ns = transport_now_ns(t);
    if (t->publication_attempt) {
      t->publication_attempt->terminal = false;
      t->publication_attempt->retryable = false;
    }
    qlinq_send_result_t last_res =
        tp_publish_object_ex(t, &sub_obj, fec_limit, &sub_meta, NULL);
    if (last_res == QLINQ_SEND_SENT || last_res == QLINQ_SEND_PARTIAL) {
      tp_note_group_window_expiry(slot, frame.expires_at_ns);
      slot->next_object_id = wire_oid + 1U;
      slot->has_objects = true;
      if (last_res == QLINQ_SEND_PARTIAL)
        had_partial = true;
      offset += slice_len;
      continue;
    }
    free(row_buf);
    if (last_res == QLINQ_SEND_WOULD_BLOCK) {
      if (b == 0 && !resuming) {
        memcpy(track_state->groups, saved_groups, sizeof(saved_groups));
        track_state->active_group_slot = saved_active_slot;
        track_state->max_group_initialized = saved_max_init;
        track_state->max_seen_group_id = saved_max_gid;
        track_state->idle_frontier_pending = saved_idle_pending;
        return QLINQ_SEND_WOULD_BLOCK;
      }
      if (subblock_deadline_terminally_unsendable(
              t, &sub_obj, cohort_id, frame.expires_at_ns, attempt_now_ns)) {
        memset(&track_state->subblock_resume, 0,
               sizeof(track_state->subblock_resume));
        if (t->publication_attempt)
          t->publication_attempt->terminal = true;
        return QLINQ_SEND_PARTIAL;
      }
      track_state->subblock_resume.origin_time_ns = frame.origin_time_ns;
      track_state->subblock_resume.expires_at_ns = frame.expires_at_ns;
      track_state->subblock_resume.explicit_unlimited =
          frame.explicit_unlimited;
      track_state->subblock_resume.route_policy = obj->route_policy;
      track_state->subblock_resume.active = true;
      track_state->subblock_resume.group_id = obj->group_id;
      track_state->subblock_resume.frame_id = obj->object_id;
      track_state->subblock_resume.cohort_id = cohort_id;
      track_state->subblock_resume.frame_size = obj->size;
      track_state->subblock_resume.symbol_size = plan_symbol_size;
      track_state->subblock_resume.subblock_count = (uint8_t)subblock_count;
      track_state->subblock_resume.next_subblock = (uint8_t)b;
      track_state->subblock_resume.had_partial = had_partial;
      if (t->publication_attempt)
        t->publication_attempt->retryable = true;
      return QLINQ_SEND_WOULD_BLOCK;
    }
    memset(&track_state->subblock_resume, 0,
           sizeof(track_state->subblock_resume));
    if (b == 0 && !resuming) {
      memcpy(track_state->groups, saved_groups, sizeof(saved_groups));
      track_state->active_group_slot = saved_active_slot;
      track_state->max_group_initialized = saved_max_init;
      track_state->max_seen_group_id = saved_max_gid;
      track_state->idle_frontier_pending = saved_idle_pending;
      return last_res;
    }
    return last_res == QLINQ_SEND_NO_SUBSCRIBERS ? QLINQ_SEND_PARTIAL
                                                 : last_res;
  }
  memset(&track_state->subblock_resume, 0,
         sizeof(track_state->subblock_resume));
  free(row_buf);
  return had_partial ? QLINQ_SEND_PARTIAL : QLINQ_SEND_SENT;
}

static void note_blocked_recipient(transport_publication_attempt_t *attempt) {
  if (!attempt)
    return;
  if (attempt->recipient_terminal)
    attempt->terminal = true;
  else
    attempt->retryable = true;
}

qlinq_send_result_t tp_publish_object_ex(transport_t *t,
                                         const moq_object_t *obj,
                                         size_t fec_limit,
                                         const publication_frame_meta_t *meta,
                                         transport_pending_group_t *group) {
  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (profile.reliable)
    return publish_reliable(t, obj, false);

  /* audio, video, text tracks go over unreliable datagram frames with FEC */
  bool symbol_framed = meta && meta->symbol_framed;
  size_t data_size = obj->size;
  if (data_size == 0 || (!symbol_framed && data_size > fec_limit))
    return QLINQ_SEND_INVALID;
  bool fixed_repair = profile.reactive_repair && !profile.fec_rateless;
  const sent_object_cache_t *retained =
      profile.reactive_repair || profile.checkpoint_recovery
          ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                      obj->group_id, obj->object_id)
          : NULL;
  if (retained && retained->symbol_framed != symbol_framed)
    retained = NULL;
  if (retained &&
      (!qlinq_route_policy_equal(&retained->route_policy, &obj->route_policy) ||
       retained->size != obj->size ||
       memcmp(retained->data, obj->data, obj->size) != 0))
    return QLINQ_SEND_INVALID;
  uint64_t now_ns = transport_now_ns(t);
  publication_frame_meta_t resolved =
      meta ? *meta : (publication_frame_meta_t){0};
  if (retained && retained->policy_initialized) {
    resolved.deadline = (transport_deadline_meta_t){
        .origin_time_ns = retained->origin_time_ns,
        .expires_at_ns = retained->expires_at_ns,
        .has_finite_record = retained->has_finite_record,
        .explicit_unlimited = retained->explicit_unlimited};
  } else if (!meta) {
    resolved.deadline.origin_time_ns = now_ns;
    if (t->publication_attempt && t->publication_attempt->cutoff_ns) {
      resolved.deadline.expires_at_ns = t->publication_attempt->cutoff_ns;
    } else if (!transport_repair_policy_record_expiry_ns(
                   &profile.policy, obj->deadline_mode, obj->deadline_budget_us,
                   resolved.deadline.origin_time_ns,
                   &resolved.deadline.expires_at_ns)) {
      return QLINQ_SEND_INVALID;
    }
    resolved.deadline.explicit_unlimited =
        obj->deadline_mode == QLINQ_DEADLINE_NONE;
    resolved.deadline.has_finite_record = resolved.deadline.expires_at_ns != 0;
  }
  if (!meta || (retained && retained->policy_initialized))
    tp_classify_publication_source(&resolved.deadline, obj, &profile);
  meta = &resolved;
  if (profile.checkpoint_recovery && !retained)
    tp_reap_expired_sent_cache(t, now_ns);
  bool protect_repair_cache =
      profile.checkpoint_recovery && !meta->deadline.expires_at_ns &&
      tp_checkpoint_cache_is_protected(t, &obj->track_id);
  if (profile.checkpoint_recovery &&
      !transport_sent_cache_can_store(&t->sent_cache, obj,
                                      !protect_repair_cache)) {
    t->stats.ep.recovery_cache_backpressure++;
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  /* Stored rates use full-sized symbols even when a small object shrinks its
   * payload. Resolve the cohort-wide size only once for all recipients. */
  size_t estimate_symbol_size = 0;
  size_t recipients = 0;
  for (size_t c = 0; c < transport_connection_count(t); c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!tp_recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
      continue;
    recipients++;
    size_t limit = transport_publication_symbol_size(
        conn, &obj->route_policy, meta->deadline.importance_class);
    bool already_all_source =
        group && group->symbol_count > 0 &&
        conn->fec_blocks_symbols_sent[group - t->pending_groups] >=
            group->symbol_count;
    if (limit == 0 && group &&
        !conn->fec_groups_delivered[group - t->pending_groups] &&
        !already_all_source) {
      tp_note_full_datagram_queues(conn);
      return QLINQ_SEND_WOULD_BLOCK;
    }
    if (limit != 0 &&
        (estimate_symbol_size == 0 || limit < estimate_symbol_size))
      estimate_symbol_size = limit;
  }
  if (recipients == 0) {
    tp_publish_log_no_recipients(t, &obj->track_id);
    return QLINQ_SEND_NO_SUBSCRIBERS;
  }
  if (!group && !symbol_framed &&
      !tp_track_group_within_lifetime(t, &obj->track_id, obj->group_id))
    return QLINQ_SEND_INVALID;
  /* A partial group publication must keep its encoding across MTU changes
   * and retries. Newly joined recipients must accept that same geometry. */
  if (group && group->symbol_size != 0)
    estimate_symbol_size = group->symbol_size;
  if (retained)
    estimate_symbol_size = retained->symbol_size;
  if (estimate_symbol_size == 0) {
    for (size_t c = 0; c < transport_connection_count(t); c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (tp_recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
        tp_note_full_datagram_queues(conn);
    }
    return QLINQ_SEND_WOULD_BLOCK;
  }
  size_t symbol_size = estimate_symbol_size;
  size_t data_symbols = 1;
  if (symbol_framed) {
    if (group && group->row_stride != 0)
      symbol_size = group->row_stride;
    else if (meta && meta->row_stride != 0)
      symbol_size = meta->row_stride;
    if (symbol_size == 0 || data_size % symbol_size != 0)
      return QLINQ_SEND_INVALID;
    data_symbols = data_size / symbol_size;
    if (data_symbols == 0)
      return QLINQ_SEND_INVALID;
  } else {
    /* The object envelope and repair cache retain this exact symbol size. */
    if (symbol_size > data_size)
      symbol_size = data_size;
    data_symbols = (data_size + symbol_size - 1) / symbol_size;
    if (data_symbols == 0)
      data_symbols = 1;
    uint16_t subblock_max = t->subblock_max_source_symbols;
    if (profile.fec_enabled && !profile.fec_rateless &&
        subblock_max > QLINQ_RS_SUBBLOCK_MAX_SYMBOLS)
      subblock_max = QLINQ_RS_SUBBLOCK_MAX_SYMBOLS;
    if (!group && (profile.fec_enabled || profile.fec_rateless)) {
      transport_fec_track_state_t *ts =
          tp_find_fec_track_state(t, &obj->track_id, false);
      if (ts && ts->subblock_resume.active &&
          ts->subblock_resume.group_id == obj->group_id &&
          ts->subblock_resume.frame_id == obj->object_id) {
        return publish_subblocked_object(
            t, obj, fec_limit, estimate_symbol_size,
            subblock_max ? subblock_max : 1U, meta->deadline);
      }
      const transport_track_group_slot_t *gs =
          transport_fec_track_find_group_const(ts, obj->group_id);
      bool group_already_subblocked =
          gs && (gs->has_objects || gs->next_object_id > 0) &&
          gs->subblocked_group;
      if (subblock_max > 0 &&
          estimate_symbol_size > QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE) {
        size_t max_chunk =
            estimate_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
        size_t sub_k = (data_size + max_chunk - 1U) / max_chunk;
        size_t eff_max = effective_subblock_max_source_symbols(
            t, obj, &profile, estimate_symbol_size,
            sub_k < subblock_max ? sub_k : subblock_max);
        size_t min_slice_k = (sub_k + QLINQ_MAX_SUBBLOCKS_PER_FRAME - 1U) /
                             QLINQ_MAX_SUBBLOCKS_PER_FRAME;
        if (eff_max < min_slice_k)
          eff_max = min_slice_k;
        if (group_already_subblocked || data_symbols > eff_max) {
          size_t sub_cnt = (sub_k + eff_max - 1U) / eff_max;
          if ((group_already_subblocked ? sub_cnt >= 1U : sub_cnt >= 2U) &&
              sub_cnt <= QLINQ_MAX_SUBBLOCKS_PER_FRAME)
            return publish_subblocked_object(t, obj, fec_limit,
                                             estimate_symbol_size, eff_max,
                                             meta->deadline);
        }
      }
    }
  }

  size_t active_count = transport_connection_count(t);
  bool created_fixed_entry = fixed_repair && retained == NULL;
  /* Reserve fixed geometry bookkeeping before sending: an allocation failure
   * after a group recipient was marked delivered cannot be retried safely. */
  if (fixed_repair) {
    if (!transport_sent_cache_store(&t->sent_cache, obj, (uint16_t)data_symbols,
                                    (uint16_t)data_symbols,
                                    (uint16_t)symbol_size, true))
      return QLINQ_SEND_FAILED;
    sent_object_cache_t *entry = transport_sent_cache_find(
        &t->sent_cache, &obj->track_id, obj->group_id, obj->object_id);
    if (entry && symbol_framed) {
      entry->symbol_framed = true;
      entry->max_framed_row_len = tp_longest_row(meta, 0, data_symbols);
      entry->prev_block_k = meta->prev_block_k;
    }
    size_t capacity = entry->recipient_count;
    for (size_t c = 0; c < active_count; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (tp_recipient_eligible_for_meta(t, conn, &obj->track_id, meta) &&
          !transport_sent_recipient_total(entry, conn->id))
        capacity++;
    }
    if (!transport_sent_recipient_reserve(entry, capacity))
      return QLINQ_SEND_FAILED;
  }
  size_t eligible = 0;
  size_t delivered = 0;
  uint16_t maximum_sent_symbols = (uint16_t)data_symbols;
  bool partially_queued = false;
  qlinq_send_result_t failure = QLINQ_SEND_FAILED;
  publication_symbols_t cached_symbols = {0};
  size_t cached_total_symbols = 0;
  uint16_t recipient_totals[TRANSPORT_HARD_MAX_CONNECTIONS];
  if (active_count > 0)
    memset(recipient_totals, 0, active_count * sizeof(recipient_totals[0]));

#if QUICLY_HAVE_FLEXICAST
  struct {
    transport_flexicast_flow_t *flow;
    uint16_t total_symbols;
    bool complete;
  } sent_flows[TRANSPORT_FLEXICAST_MAX_FLOWS];
  size_t sent_flow_count = 0;
  transport_flexicast_flow_t *blocked_flows[TRANSPORT_FLEXICAST_MAX_FLOWS];
  size_t blocked_flow_count = 0;
  bool shared_backpressure = false;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && t->is_server && fc) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (!flow->active || !flow->source ||
          !transport_track_id_equal(&flow->track_id, &obj->track_id) ||
          fc->listening_members(flow) == 0 ||
          !tp_flexicast_flow_matches_meta(t, flow, &obj->track_id, meta))
        continue;
      uint16_t sent_symbols = 0;
      bool fc_deadline_rejected = false;
      if (t->publication_attempt) {
        t->publication_attempt->recipient_terminal = false;
      }
      qlinq_send_result_t result = tp_publish_datagram_to_flexicast(
          t, flow, obj, &profile, symbol_size, data_symbols, &cached_symbols,
          &cached_total_symbols, &sent_symbols, meta, group,
          &fc_deadline_rejected);
      if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) {
        if (sent_symbols > maximum_sent_symbols)
          maximum_sent_symbols = sent_symbols;
        sent_flows[sent_flow_count].flow = flow;
        sent_flows[sent_flow_count].total_symbols = sent_symbols;
        sent_flows[sent_flow_count++].complete = result == QLINQ_SEND_SENT;
        partially_queued |= result == QLINQ_SEND_PARTIAL;
      } else if (result == QLINQ_SEND_WOULD_BLOCK) {
        failure = QLINQ_SEND_WOULD_BLOCK;
        note_blocked_recipient(t->publication_attempt);
        blocked_flows[blocked_flow_count++] = flow;
        if (!fc_deadline_rejected) {
          shared_backpressure = true;
          break;
        }
      }
    }
  }
#endif

  for (size_t c = 0; c < active_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!tp_recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
      continue;
    eligible++;
    if (group && conn->fec_groups_delivered[group - t->pending_groups]) {
      delivered++;
      continue;
    }
#if QUICLY_HAVE_FLEXICAST
    bool flexicast_delivered = false;
    for (size_t f = 0; f < sent_flow_count; f++) {
      if (fc && fc->member_is_listening(sent_flows[f].flow, conn)) {
        recipient_totals[c] = sent_flows[f].total_symbols;
        flexicast_delivered = sent_flows[f].complete;
        break;
      }
    }
    if (flexicast_delivered) {
      delivered++;
      if (group)
        conn->fec_groups_delivered[group - t->pending_groups] = true;
      continue;
    }
    /* Retain metadata for earlier shared deliveries, but do not bypass a
     * blocked shared queue by admitting this publication over unicast. */
    bool shared_blocked = false;
    for (size_t f = 0; f < blocked_flow_count; f++)
      shared_blocked |= fc->member_is_listening(blocked_flows[f], conn);
    if (shared_backpressure || shared_blocked) {
      if (shared_backpressure && !shared_blocked && t->publication_attempt)
        t->publication_attempt->retryable = true;
      continue;
    }
#endif
    if (!symbol_framed &&
        obj->size > conn->negotiated_limits.max_fec_record_bytes) {
      failure = QLINQ_SEND_INVALID;
      continue;
    }
    if (symbol_framed &&
        symbol_size > conn->negotiated_limits.max_fec_record_bytes) {
      failure = QLINQ_SEND_INVALID;
      continue;
    }
    uint16_t sent_symbols = 0;
    size_t conn_est_symbol_size =
        symbol_framed ? symbol_size : estimate_symbol_size;
    /* admission observes mutable rate and pacing budgets for each recipient */
    uint64_t admission_now = transport_now_ns(t);
    if (t->publication_attempt) {
      t->publication_attempt->recipient_terminal = false;
    }
    qlinq_send_result_t result = tp_publish_datagram_to_conn(
        t, conn, obj, &profile, symbol_size, conn_est_symbol_size, data_symbols,
        fixed_repair ? recipient_totals[c] : 0, &cached_symbols,
        &cached_total_symbols, &sent_symbols, meta, group, admission_now);
    if (result == QLINQ_SEND_WOULD_BLOCK)
      note_blocked_recipient(t->publication_attempt);
    if ((result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) &&
        sent_symbols > maximum_sent_symbols)
      maximum_sent_symbols = sent_symbols;
    if (result == QLINQ_SEND_SENT) {
      recipient_totals[c] = sent_symbols;
      delivered++;
      if (group)
        conn->fec_groups_delivered[group - t->pending_groups] = true;
    } else if (result == QLINQ_SEND_NO_SUBSCRIBERS) {
      eligible--;
    } else {
      if (result == QLINQ_SEND_PARTIAL) {
        recipient_totals[c] = sent_symbols;
        partially_queued = true;
      }
      if (result == QLINQ_SEND_WOULD_BLOCK)
        failure = QLINQ_SEND_WOULD_BLOCK;
    }
  }
  transport_arena_reset(&t->arena);

  if ((delivered > 0 || partially_queued) && group)
    group->symbol_size = symbol_size;

  if ((delivered > 0 || partially_queued) && !group && !symbol_framed) {
    transport_fec_track_state_t *ts =
        tp_find_fec_track_state(t, &obj->track_id, true);
    if (ts) {
      if (ts->subblock_resume.active)
        memset(&ts->subblock_resume, 0, sizeof(ts->subblock_resume));
      transport_track_group_slot_t *gs =
          tp_select_fec_track_group_slot(ts, obj->group_id);
      if (gs) {
        tp_note_group_window_expiry(gs, meta->deadline.expires_at_ns);
        if (obj->object_id >= gs->next_object_id)
          gs->next_object_id = obj->object_id + 1U;
        gs->has_objects = true;
      }
    }
  }

  if (!group && delivered == 0 && !partially_queued && created_fixed_entry) {
    (void)transport_sent_cache_release_object(&t->sent_cache, &obj->track_id,
                                              obj->group_id, obj->object_id);
  }

  if ((delivered > 0 || partially_queued) &&
      (profile.reactive_repair || profile.checkpoint_recovery)) {
    if (!transport_sent_cache_store(
            &t->sent_cache, obj, maximum_sent_symbols, (uint16_t)data_symbols,
            (uint16_t)symbol_size, !protect_repair_cache)) {
      if (profile.checkpoint_recovery || fixed_repair)
        return delivered > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    } else {
      sent_object_cache_t *cached_entry = transport_sent_cache_find(
          &t->sent_cache, &obj->track_id, obj->group_id, obj->object_id);
      if (cached_entry && symbol_framed) {
        cached_entry->symbol_framed = true;
        cached_entry->max_framed_row_len =
            tp_longest_row(meta, 0, data_symbols);
        cached_entry->prev_block_k = meta->prev_block_k;
      }
      if (fixed_repair || profile.reactive_repair)
        for (size_t c = 0; c < active_count; c++)
          if (recipient_totals[c] &&
              !transport_sent_recipient_store(cached_entry,
                                              transport_connection_at(t, c)->id,
                                              recipient_totals[c]) &&
              fixed_repair)
            return delivered > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      if (cached_entry && !cached_entry->policy_initialized) {
        cached_entry->policy_initialized = true;
        if (profile.policy.enabled &&
            (profile.policy.present & QLINQ_REPAIR_MAX_EXTRA) != 0) {
          size_t max_extra =
              data_symbols * profile.policy.max_extra_percent / 100U;
          size_t initial_parity = maximum_sent_symbols > data_symbols
                                      ? maximum_sent_symbols - data_symbols
                                      : 0U;
          cached_entry->remaining_repair_symbols =
              max_extra > initial_parity
                  ? (uint32_t)(max_extra - initial_parity)
                  : 0U;
        }
        tp_populate_sent_cache_deadline(cached_entry, &meta->deadline);
      }
    }
  }

  if (partially_queued || (delivered > 0 && delivered != eligible)) {
    if (t->publication_attempt)
      t->publication_attempt->terminal = false;
    return QLINQ_SEND_PARTIAL;
  }
  if (delivered == 0) {
    if (eligible == 0) {
      tp_publish_log_no_recipients(t, &obj->track_id);
      return QLINQ_SEND_NO_SUBSCRIBERS;
    }
    return failure;
  }
  return QLINQ_SEND_SENT;
}

static qlinq_send_result_t
publish_record(transport_t *t, const moq_object_t *obj, bool independent) {
  if (!obj || obj->deadline_mode > QLINQ_DEADLINE_NONE ||
      !transport_track_id_valid(&obj->track_id) ||
      !qlinq_route_policy_valid(&obj->route_policy))
    return QLINQ_SEND_INVALID;
  if (t->publication_attempt && t->publication_attempt->cutoff_ns &&
      transport_sample_now_ns(t) >= t->publication_attempt->cutoff_ns) {
    t->publication_attempt->terminal = true;
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (((independent || obj->target_peer_id) && !profile.reliable) ||
      (profile.reliable && obj->deadline_mode == QLINQ_DEADLINE_FINITE))
    return QLINQ_SEND_INVALID;
  if (profile.reliable &&
      (obj->route_policy.enabled || obj->route_policy.tag != 0) &&
      (profile.route_policy.enabled || profile.route_policy.tag != 0) &&
      !qlinq_route_policy_equal(&obj->route_policy, &profile.route_policy))
    return QLINQ_SEND_INVALID;
  moq_object_t effective_obj = *obj;
  qlinq_route_policy_resolve(&profile.route_policy, &obj->route_policy,
                             &effective_obj.route_policy);
  if (!profile.grouped_records &&
      (profile.fec_enabled || profile.fec_rateless)) {
    const transport_fec_track_state_t *state =
        tp_find_fec_track_state(t, &obj->track_id, false);
    if (state && state->subblock_resume.active &&
        state->subblock_resume.group_id == obj->group_id &&
        state->subblock_resume.frame_id == obj->object_id) {
      if ((obj->route_policy.enabled || obj->route_policy.tag) &&
          !qlinq_route_policy_equal(&effective_obj.route_policy,
                                    &state->subblock_resume.route_policy))
        return QLINQ_SEND_INVALID;
      if (transport_policy_remaining_horizon_ns(
              state->subblock_resume.expires_at_ns, transport_now_ns(t),
              QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0) {
        tp_find_fec_track_state(t, &obj->track_id, false)
            ->subblock_resume.active = false;
        t->stats.ep.publish_expired_before_wire++;
        if (t->publication_attempt) {
          t->publication_attempt->terminal = true;
        }
        return QLINQ_SEND_PARTIAL;
      }
      effective_obj.route_policy = state->subblock_resume.route_policy;
    }
  }
  if (!tp_publication_valid(t, &effective_obj))
    return QLINQ_SEND_INVALID;
  if (independent || obj->target_peer_id)
    return publish_reliable(t, &effective_obj, independent);
  size_t fec_limit = tp_publication_fec_limit(t, &effective_obj.track_id);
  if (profile.grouped_records) {
    if (!tp_record_fits_fec_limit(obj->size, fec_limit))
      return QLINQ_SEND_INVALID;
    if (tp_publication_needs_group(t, &effective_obj))
      return tp_group_record(t, &effective_obj, fec_limit);
  }
  return tp_publish_object(t, &effective_obj, fec_limit, NULL);
}

static qlinq_send_result_t publish(transport_t *t, const moq_object_t *obj,
                                   bool independent) {
  if (!transport_owner_ok(t))
    return QLINQ_SEND_INVALID;
  if (t->publication_attempt) {
    t->publication_attempt->terminal = false;
    t->publication_attempt->retryable = false;
  }
  qlinq_send_result_t result = publish_record(t, obj, independent);
  switch (result) {
  case QLINQ_SEND_SENT:
    t->stats.ep.publish_delivered++;
    break;
  case QLINQ_SEND_BUFFERED:
    t->stats.ep.publish_buffered++;
    break;
  case QLINQ_SEND_NO_SUBSCRIBERS:
    t->stats.ep.publish_no_recipients++;
    break;
  case QLINQ_SEND_PARTIAL:
    t->stats.ep.publish_partial++;
    break;
  case QLINQ_SEND_WOULD_BLOCK:
    t->stats.ep.publish_backpressure++;
    break;
  case QLINQ_SEND_INVALID:
    t->stats.ep.publish_invalid++;
    break;
  case QLINQ_SEND_FAILED:
    t->stats.ep.publish_errors++;
    break;
  }
  return result;
}

qlinq_send_result_t transport_publish_ex(transport_t *t,
                                         const moq_object_t *obj) {
  if (t && t->protocol_ops && t->protocol_ops->publish) {
    if (!transport_owner_ok(t) || !obj ||
        !transport_track_id_valid(&obj->track_id) ||
        (obj->size > 0 && !obj->data))
      return QLINQ_SEND_INVALID;
    return t->protocol_ops->publish(t, obj, false);
  }
  return publish(t, obj, false);
}

qlinq_send_result_t transport_publish_independent(transport_t *t,
                                                  const moq_object_t *obj) {
  if (t && t->protocol_ops && t->protocol_ops->publish) {
    if (!transport_owner_ok(t) || !obj ||
        !transport_track_id_valid(&obj->track_id) ||
        (obj->size > 0 && !obj->data))
      return QLINQ_SEND_INVALID;
    return t->protocol_ops->publish(t, obj, true);
  }
  return publish(t, obj, true);
}

bool transport_publish(transport_t *t, const moq_object_t *obj) {
  qlinq_send_result_t result = transport_publish_ex(t, obj);
  return result == QLINQ_SEND_SENT || result == QLINQ_SEND_BUFFERED ||
         result == QLINQ_SEND_NO_SUBSCRIBERS;
}

bool transport_track_has_checkpoint_subscribers(transport_t *t,
                                                moq_track_id_t track_id) {
  if (!t)
    return false;
  for (size_t i = 0; i < transport_connection_count(t); i++)
    if (tp_conn_is_checkpoint_subscriber(transport_connection_at(t, i),
                                         &track_id, true))
      return true;
  return false;
}

bool transport_finish_track(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;
  if (t->protocol_ops && t->protocol_ops->finish_track)
    return t->protocol_ops->finish_track(t, &track_id);
  if (!transport_get_track_profile(t, &track_id).checkpoint_recovery)
    return false;

  uint64_t final_object_id = 0;
  bool has_objects = false;
  if (!transport_publish_finish_grouped(t, &track_id, &final_object_id,
                                        &has_objects))
    return false;
  transport_fec_track_state_t *fin_state =
      tp_find_fec_track_state(t, &track_id, false);
  if (has_objects && fin_state &&
      (tp_track_has_uncheckpointed_closed_group(fin_state) ||
       tp_track_uncheckpointed_objects(fin_state) >
           QLINQ_RECOVERY_WINDOW_OBJECTS) &&
      !tp_flush_recovery_checkpoint(t, fin_state))
    return false;

  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_conn_is_checkpoint_subscriber(conn, &track_id, !has_objects);
    if (!sub)
      continue;
    uint64_t sub_id = sub->sub_id;
    size_t needed =
        QLINQ_WIRE_FRAME_HEADER_MAX_SIZE + QLINQ_WIRE_TRACK_END_MAX_SIZE;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub_id);
    if (!ack->participating)
      transport_publish_checkpoint_member_added(t, conn, &track_id, sub_id);
    tp_service_expired_pending_windows(t, conn, &track_id, sub_id, ack,
                                       transport_now_ns(t));
    const transport_fec_track_state_t *fstate =
        tp_find_fec_track_state(t, &track_id, false);
    const transport_track_group_slot_t *fgs =
        fstate ? transport_fec_track_active_group_const(fstate) : NULL;
    uint64_t final_gid = (fgs && fgs->active) ? fgs->group_id : 0;
    uint64_t pre_tail_first = 0;
    bool opens_tail_window =
        has_objects &&
        (!fgs || !fgs->active || !fgs->checkpoint_initialized ||
         final_object_id > fgs->last_checkpoint_object_id) &&
        tp_checkpoint_clip_window_for_member(ack, final_gid, 0, final_object_id,
                                             &pre_tail_first);
    if (opens_tail_window &&
        ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
        !tp_retire_head_finite_pending_window(t, conn, &track_id, sub_id, ack,
                                              transport_now_ns(t)))
      return false;
    if (!has_objects && !ack->sent_initialized && !ack->baseline_pending) {
      ack->baseline_pending = true;
      ack->join_initialized = true;
      ack->join_group_id = 0;
      ack->join_object_id = 0;
      ack->acked_initialized = true;
      ack->acked_group_id = 0;
      ack->acked_object_id = 0;
    }
    if (ack->baseline_pending)
      needed += QLINQ_WIRE_FRAME_HEADER_MAX_SIZE +
                QLINQ_WIRE_TRACK_CHECKPOINT_MAX_SIZE;
    if (!transport_stream_can_accept(conn->stream, needed, false))
      return false;
  }

  bool found = false;
  bool succeeded = true;
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        tp_conn_is_checkpoint_subscriber(conn, &track_id, !has_objects);
    if (!sub)
      continue;
    uint64_t sub_id = sub->sub_id;
    found = true;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub_id);
    if (!tp_flush_checkpoint_baseline(t, conn, sub_id, ack)) {
      succeeded = false;
      continue;
    }
    transport_fec_track_state_t *fstate =
        tp_find_fec_track_state(t, &track_id, false);
    const transport_track_group_slot_t *fgs =
        fstate ? transport_fec_track_active_group_const(fstate) : NULL;
    uint64_t final_group_id = (fgs && fgs->active) ? fgs->group_id : 0;
    if (!transport_stream_can_accept(conn->stream,
                                     QLINQ_WIRE_FRAME_HEADER_MAX_SIZE +
                                         QLINQ_WIRE_TRACK_END_MAX_SIZE,
                                     false) ||
        !transport_stream_write_track_end_frame(
            conn->stream, sub_id, final_group_id, final_object_id)) {
      succeeded = false;
      continue;
    }
    t->stats.ep.track_ends_sent++;
    if (ack && has_objects) {
      uint64_t tail_first = 0;
      bool has_unannounced = tp_checkpoint_clip_window_for_member(
          ack, final_group_id, 0, final_object_id, &tail_first);
      tp_checkpoint_mark_sent(t, ack, final_group_id, final_object_id);
      if (has_unannounced &&
          ack->pending_window_count < QLINQ_RECOVERY_MAX_WINDOWS) {
        uint64_t tail_exp =
            (fgs && fgs->active && fgs->window_deadline_tracked &&
             !fgs->window_has_unlimited)
                ? fgs->window_max_expires_ns
                : 0U;
        tp_append_pending_window(ack, final_group_id, tail_first,
                                 final_object_id, tail_exp);
      }
    }
  }
  transport_fec_track_state_t *state =
      tp_find_fec_track_state(t, &track_id, false);
  if (state && has_objects && (!found || succeeded)) {
    transport_track_group_slot_t *sgs = transport_fec_track_active_group(state);
    sgs->checkpoint_initialized = true;
    sgs->last_checkpoint_object_id = final_object_id;
    if (state->deferred_retire_count != 0 &&
        !tp_drain_deferred_retires(t, state))
      return false;
    state->finished = true;
    if (!found && tp_fec_track_is_reclaimable(t, state))
      memset(state, 0, sizeof(*state));
  }
  return !found || succeeded;
}

bool transport_publish_retire_frame(transport_t *t, const moq_track_id_t *track,
                                    uint64_t group_id, uint64_t frame_id) {
  transport_fec_track_state_t *state = tp_find_fec_track_state(t, track, false);
  if (state && state->subblock_resume.active &&
      state->subblock_resume.group_id == group_id &&
      state->subblock_resume.frame_id == frame_id) {
    memset(&state->subblock_resume, 0, sizeof(state->subblock_resume));
    return true;
  }
  return false;
}
