#include "transport_publish_internal.h"

qlinq_send_result_t tp_publish_object(transport_t *t, const moq_object_t *obj,
                                      size_t fec_limit,
                                      transport_pending_group_t *group) {
  return tp_publish_object_ex(t, obj, fec_limit, NULL, group);
}

/* Recovery membership must match the publication mode even while a peer is
 * closing and still owes acknowledgements for retained objects. */
const track_subscription_t *
tp_matching_send_subscription(const transport_conn_t *conn,
                              const moq_track_id_t *track) {
  if (!conn || !track)
    return NULL;
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->send_subscriptions, track);
  return sub && sub->track_id.flags == track->flags ? sub : NULL;
}

bool transport_publish_recipient_eligible(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track) {
  if (!t || !conn || !track || !conn->quic || !conn->protocol_ready ||
      !conn->authenticated ||
      (t->tls_group_policy != QLINQ_TLS_GROUP_CLASSICAL &&
       !conn->tls.policy_accepted) ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return false;
  return tp_matching_send_subscription(conn, track) != NULL;
}

bool tp_recipient_eligible_for_meta(const transport_t *t,
                                    const transport_conn_t *conn,
                                    const moq_track_id_t *track,
                                    const publication_frame_meta_t *meta) {
  if (!transport_publish_recipient_eligible(t, conn, track))
    return false;
  if (meta && meta->subblock_cohort_id != 0) {
    const track_subscription_t *sub =
        tp_matching_send_subscription(conn, track);
    if (!sub || sub->subblock_cohort_id != meta->subblock_cohort_id)
      return false;
  }
  return true;
}

/* A publication can become ineligible between group flushes. Preserve the
 * reason at the API boundary: callers otherwise cannot distinguish a missing
 * subscription from a connection that has begun closing. */
void tp_publish_log_no_recipients(transport_t *t, const moq_track_id_t *track) {
  size_t absent = 0, no_quic = 0, unready = 0, unauthenticated = 0;
  size_t closing = 0, unsubscribed = 0;
  int64_t close_error = 0;
  const char *close_reason = "none";
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn) {
      absent++;
    } else if (!conn->quic) {
      no_quic++;
    } else if (!conn->protocol_ready) {
      unready++;
    } else if (!conn->authenticated) {
      unauthenticated++;
    } else if (quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING) {
      closing++;
      if (closing == 1) {
        uint64_t offending_frame_type;
        int is_remote;
        const char *reason = NULL;
        close_error = quicly_get_close_reason(conn->quic, &offending_frame_type,
                                              &reason, &is_remote);
        if (reason && reason[0])
          close_reason = reason;
      }
    } else if (t->is_server && !transport_subscriptions_contains(
                                   &conn->send_subscriptions, track)) {
      unsubscribed++;
    }
  }
  transport_log(
      t, QLINQ_LOG_WARNING, "publish", 0, SIZE_MAX,
      "no eligible recipients: connections=%zu absent=%zu no_quic=%zu "
      "unready=%zu unauthenticated=%zu closing=%zu unsubscribed=%zu "
      "close_raw=%" PRId64 " close_reason=%s",
      count, absent, no_quic, unready, unauthenticated, closing, unsubscribed,
      close_error, close_reason);
}

bool tp_publication_valid(transport_t *t, const moq_object_t *obj) {
  if (!transport_owner_ok(t) || !obj ||
      !transport_track_id_valid(&obj->track_id) ||
      obj->group_id > QLINQ_WIRE_MAX_VARINT ||
      obj->object_id > QLINQ_WIRE_MAX_VARINT ||
      obj->deadline_mode > QLINQ_DEADLINE_NONE ||
      !qlinq_route_policy_valid(&obj->route_policy) ||
      (obj->route_policy.enabled &&
       (t->flexicast_enabled || !t->drive_host.supports_egress_confinement)) ||
      (t->has_scheduler_ops &&
       !transport_scheduler_allows_delivery(
           &t->scheduler_ops, transport_track_delivery(obj->track_id.flags))) ||
      (obj->size > 0 && !obj->data))
    return false;
  /* publish_reliable checks the target's exact subscription. A different
   * peer's delivery mode must not influence this send. */
  if (obj->target_peer_id)
    return transport_track_delivery(obj->track_id.flags) ==
           QLINQ_DELIVERY_RELIABLE;

  bool matched = false;
  bool mismatched = false;
  size_t recipients = transport_connection_count(t);
  for (size_t i = 0; i < recipients; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    const track_subscription_t *sub = transport_subscriptions_find_const(
        &conn->send_subscriptions, &obj->track_id);
    if (!sub)
      continue;
    if (sub->track_id.flags == obj->track_id.flags)
      matched = true;
    else
      mismatched = true;
  }
  return !(mismatched && !matched);
}

size_t tp_publication_fec_limit(const transport_t *t,
                                const moq_track_id_t *track) {
  size_t limit = t->limits.max_fec_record_bytes;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at(t, i);
    if (transport_publish_recipient_eligible(t, conn, track) &&
        conn->negotiated_limits.max_fec_record_bytes < limit)
      limit = conn->negotiated_limits.max_fec_record_bytes;
  }
  return limit;
}

static void note_admission_retry(transport_conn_t *conn,
                                 const transport_conn_path_t *slot,
                                 size_t burst, size_t symbols,
                                 uint64_t now_ns) {
  uint64_t wait = transport_path_budget_wait(&slot->budget, burst, symbols);
  if (wait == 0 || wait == UINT64_MAX)
    return;
  conn->transport->stats.ep.datagram_admission_waits++;
  if (wait > conn->transport->stats.ep.datagram_admission_wait_max_ns)
    conn->transport->stats.ep.datagram_admission_wait_max_ns = wait;
  uint64_t base = now_ns > slot->budget.at_ns ? now_ns : slot->budget.at_ns;
  uint64_t at = wait > UINT64_MAX - base ? UINT64_MAX : base + wait;
  if (conn->admission_retry_at_ns == 0 || at < conn->admission_retry_at_ns)
    conn->admission_retry_at_ns = at;
}

_Static_assert(TRANSPORT_POLICY_PATHS >= TRANSPORT_MAX_SEND_PATHS,
               "policy path capacity must cover send-capable QUIC paths");

static size_t collect_native_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now, uint8_t importance_class,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS],
    bool include_full) {
  if (conn->deferred_repair_count != 0 &&
      importance_class < TRANSPORT_DGRAM_URGENT_REPAIR &&
      t->socket_count <= 1 && !quicly_is_multipath(conn->quic))
    return 0;
  size_t active_paths = 0;
  bool use_probe_cap = t->socket_count > 1 || quicly_is_multipath(conn->quic);
  transport_path_mask_t native_seen = {0};
  uint64_t measure_now = admission_now / 1000000U;
  transport_sched_refresh_paths(t, conn, measure_now, false);
  for (size_t physical = 0; physical < t->socket_count; physical++) {
    for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
      if (transport_path_mask_test(&native_seen, native))
        continue;
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
          !quicly_is_path_available(conn->quic, native) ||
          transport_conn_path_is_suspect(conn, &stats) ||
          transport_socket_for_source(t, &stats.local.sa) != physical)
        continue;
      size_t available = 0;
      size_t limit = transport_datagram_payload_limit_for_class(
          conn, native, importance_class, &available);
      /* keep full native queues visible to deadline and route scoping */
      if (!limit && include_full &&
          quicly_get_max_datagram_frames_path(conn->quic, native))
        limit = quicly_get_datagram_frame_mtu(conn->quic, native);
      if (!limit || limit < payload_bytes)
        continue;
      size_t queued = quicly_get_num_datagram_frames_path(conn->quic, native);
      size_t mapped = native;
      transport_publication_path_t *candidate = &paths[active_paths];
      candidate->selected = false;
      transport_conn_path_t *path =
          transport_conn_slot_for_native(conn, physical, mapped);
      /* Publications can precede the first periodic measurement. Establish its
       * native owner now so the sampled state and queue remain available to the
       * next publication; an unowned automatic EWMA is not usable history. */
      if (!path->state_overridden && !path->measurement.initialized) {
        (void)transport_path_measure_on_path(&path->measurement, conn->quic,
                                             &stats, mapped, queued,
                                             measure_now);
        memset(&path->state, 0, sizeof(path->state));
      }
      bool measured = path->measurement.initialized &&
                      path->measurement.quic_path == mapped;
      fp_t relative_owd =
          transport_slot_relative_owd_fp(path, mapped, admission_now, &stats);
      candidate->quic = mapped;
      candidate->payload_limit = limit;
      candidate->available = available;
      qlinq_uplink_policy_t up =
          transport_socket_uplink_policy(t, &t->sockets[physical]);
      fp_t uplink_fp_cap = 0;
      if (up.max_bytes_per_second > 0) {
        size_t wire_need =
            (payload_bytes > 0 ? payload_bytes : estimate_symbol_size) +
            QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
        if (wire_need < 64U)
          wire_need = 64U;
        size_t rate_avail = transport_egress_rate_available(
            &t->sockets[physical].egress, admission_now);
        /* block admission only while the uplink bucket lacks room for this
         * encoded record; once tokens are available, allow multi-symbol objects
         * larger than one burst to enter egress and pace out at the cap */
        if (rate_avail < wire_need) {
          candidate->available = 0;
          uint64_t retry_ns = transport_egress_wait_for_bytes_ns(
              &t->sockets[physical].egress, admission_now, wire_need);
          if (retry_ns && (!conn->admission_retry_at_ns ||
                           retry_ns < conn->admission_retry_at_ns))
            conn->admission_retry_at_ns = retry_ns;
        }
        size_t wire_sym =
            (payload_bytes > estimate_symbol_size ? payload_bytes
                                                  : estimate_symbol_size) +
            QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
        if (wire_sym < 64U)
          wire_sym = 64U;
        double cap_pps = (double)up.max_bytes_per_second / (double)wire_sym;
        if (cap_pps > (double)FP_SAFE_WHOLE)
          cap_pps = (double)FP_SAFE_WHOLE;
        uplink_fp_cap = FP_FROM_FLOAT((float)cap_pps);
        if (uplink_fp_cap < 1)
          uplink_fp_cap = 1;
      }
      size_t ahead =
          transport_conn_queued_ahead_for_class(conn, mapped, importance_class);
      candidate->sample = transport_path_estimate(
          &stats, ahead, t->sockets[physical].egress.bytes,
          estimate_symbol_size, relative_owd);
      candidate->sample.p =
          transport_path_recent_loss(measured ? &path->measurement : NULL);
      /* Datagram groups leave QLINQ's queue quickly, but remain serialized by
       * QUIC until the path ACKs them.  Include that outstanding work in the
       * Pathflow input, as the stream scheduler does, so a fast path is not
       * repeatedly selected simply because its local queue has drained. */
      if (use_probe_cap) {
        size_t in_flight = stats.bytes_in_flight / estimate_symbol_size +
                           (stats.bytes_in_flight % estimate_symbol_size != 0);
        candidate->sample.q = in_flight > FP_SAFE_WHOLE - candidate->sample.q
                                  ? FP_SAFE_WHOLE
                                  : candidate->sample.q + in_flight;
      }
      candidate->physical_b = candidate->sample.b;
      if (use_probe_cap && !path->state_overridden) {
        fp_t cap =
            transport_path_probe_cap(measured ? &path->measurement : NULL,
                                     &stats, estimate_symbol_size, measure_now);
        if (candidate->sample.b > cap)
          candidate->sample.b = cap;
        candidate->physical_b = candidate->sample.b;
        if (uplink_fp_cap > 0 && cap > uplink_fp_cap)
          cap = uplink_fp_cap;
        if (uplink_fp_cap > 0 && candidate->sample.b > uplink_fp_cap)
          candidate->sample.b = uplink_fp_cap;
        /* use current estimate with headroom for multipath admission */
        fp_t rate = transport_path_admission_rate(candidate->sample.b, cap);
        if (uplink_fp_cap > 0 && rate > uplink_fp_cap)
          rate = uplink_fp_cap;
        size_t reserved =
            transport_path_budget_update(&path->budget, rate, admission_now);
        if (reserved > candidate->sample.q)
          candidate->sample.q = reserved;
      } else if (uplink_fp_cap > 0 && candidate->sample.b > uplink_fp_cap) {
        candidate->sample.b = uplink_fp_cap;
      }
      candidate->rate_known = stats.cwnd > 0 && isfinite(stats.rtt.smoothed) &&
                              stats.rtt.smoothed > 0.0f;
      candidate->physical = physical;
      /* A healthy alternate can share the failed path's socket. Its native
       * measurements are independent; only the physical egress budget is
       * shared. Do not overwrite the history still owned by the measured native
       * path. */
      candidate->state =
          path->state_overridden || measured ? path->state : (path_state_t){0};
      if (!path->state_overridden) {
        transport_path_update_state(&candidate->state, &candidate->sample,
                                    false);
        if (measured)
          path->state = candidate->state;
      }
      if (!path->state_overridden &&
          candidate->state.b_ewma > candidate->sample.b)
        candidate->state.b_ewma = candidate->sample.b;
      transport_path_mask_set(&native_seen, native);
      active_paths++;
    }
  }
  transport_conn_observe_ecn(t, conn, measure_now);
  return active_paths;
}

size_t transport_publish_collect_native_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now, uint8_t importance_class,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  return collect_native_paths(t, conn, estimate_symbol_size, payload_bytes,
                              admission_now, importance_class, paths, false);
}

/* Keep every route visible to a custom scheduler, with capacity only on paths
 * selected from this work's permissible native candidates. */
size_t tp_scope_publication_paths(transport_t *t, transport_conn_t *conn,
                                  const qlinq_route_policy_t *route,
                                  transport_publication_path_t *paths,
                                  size_t count) {
  transport_path_mask_t eligible = {0};
  for (size_t i = 0; i < count; ++i) {
    const transport_local_path_t *sock = &t->sockets[paths[i].physical];
    if (qlinq_route_policy_allows_uplink(route, sock->uplink_id,
                                         sock->egress_confined))
      transport_path_mask_set(&eligible, paths[i].quic);
  }
  transport_path_mask_t selected =
      transport_sched_select_paths(t, conn, &eligible, transport_now_ms(t));
  size_t active = 0;
  for (size_t i = 0; i < count; ++i) {
    paths[i].selected = transport_path_mask_test(&selected, paths[i].quic);
    active += paths[i].selected;
  }
  return active;
}

/* sum queued egress bytes on sibling sockets and staged datagrams on sibling
 * connections that share this uplink's rate bucket */
static size_t uplink_other_queued_bytes(const transport_t *t,
                                        const transport_conn_t *self_conn,
                                        size_t self_physical,
                                        uint8_t uplink_id) {
  if (!t || uplink_id >= TRANSPORT_MAX_PATHS)
    return 0;
  size_t total = 0;
  for (size_t s = 0; s < t->socket_count; s++) {
    if (s != self_physical && t->sockets[s].uplink_id == uplink_id)
      total += t->sockets[s].egress.bytes;
  }
  size_t conns = transport_connection_count(t);
  for (size_t c = 0; c < conns; c++) {
    const transport_conn_t *other =
        transport_connection_at((transport_t *)t, c);
    if (!other || other == self_conn)
      continue;
    for (size_t i = 0; i < other->dgram_stage_count; i++) {
      const transport_staged_dgram_t *d =
          &other->dgram_stage[(other->dgram_stage_head + i) %
                              QLINQ_DGRAM_STAGE_CAPACITY];
      if (d->meta.uplink_id == uplink_id)
        total += (size_t)d->len + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
    }
  }
  return total;
}

size_t tp_keep_selected_paths(transport_publication_path_t *paths,
                              size_t count) {
  size_t kept = 0;
  for (size_t i = 0; i < count; ++i)
    if (paths[i].selected)
      paths[kept++] = paths[i];
  return kept;
}

uint32_t tp_publication_path_priority(const transport_t *t,
                                      const transport_publication_path_t *p) {
  return transport_socket_uplink_policy(t, &t->sockets[p->physical]).priority;
}

bool tp_sort_paths_by_priority(const transport_t *t,
                               transport_publication_path_t *paths,
                               size_t count) {
  bool distinct = false;
  for (size_t i = 1; i < count; i++) {
    transport_publication_path_t cur = paths[i];
    uint32_t cur_prio = tp_publication_path_priority(t, &cur);
    if (cur_prio != tp_publication_path_priority(t, &paths[0]))
      distinct = true;
    size_t j = i;
    while (j > 0 && tp_publication_path_priority(t, &paths[j - 1]) > cur_prio) {
      paths[j] = paths[j - 1];
      j--;
    }
    paths[j] = cur;
  }
  return distinct;
}

size_t transport_publish_collect_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now,
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS]) {
  size_t n = transport_publish_collect_native_paths(
      t, conn, estimate_symbol_size, payload_bytes, admission_now,
      TRANSPORT_DGRAM_DISPOSABLE_DELTA, paths);
  tp_scope_publication_paths(t, conn, NULL, paths, n);
  return tp_keep_selected_paths(paths, n);
}

size_t transport_publish_path_capacity(transport_conn_t *conn,
                                       const transport_publication_path_t *path,
                                       uint64_t now_ns) {
  const transport_conn_path_t *slot =
      transport_conn_slot_for_native(conn, path->physical, path->quic);
  if (slot->state_overridden)
    return path->available;
  const transport_path_budget_t *budget = &slot->budget;
  size_t burst = transport_path_budget_burst(budget->rate);
  for (size_t count = path->available; count > 0; count--) {
    size_t allowance = burst > count ? burst : count;
    if (transport_path_budget_wait(budget, allowance, count) == 0)
      return count;
  }
  note_admission_retry(conn, slot, burst, 1, now_ns);
  return 0;
}

fp_t tp_schedule_path_finish(const path_t *path, size_t symbols) {
  if (symbols == 0)
    return 0;
  if (path->b <= 0 || path->p >= FP_ONE)
    return FP_MAX;
  return FP_ADD(
      path->l,
      FP_DIV(FP_ADD(FP_FROM_INT(path->q), FP_FROM_INT(symbols)), path->b));
}

/* shift scheduled symbols from lower-priority uplinks to higher-priority ones
 * while respecting usable capacities and delivery horizon */
void tp_shift_schedule_to_preferred(const transport_t *t,
                                    const transport_publication_path_t *paths,
                                    const size_t *capacities,
                                    size_t active_paths, fp_t horizon,
                                    transport_schedule_t *schedule) {
  for (size_t hi = 0; hi < active_paths; hi++) {
    uint32_t hi_prio = tp_publication_path_priority(t, &paths[hi]);
    path_t *dst = &schedule->paths[hi];
    if (dst->b <= 0 || dst->p >= FP_ONE)
      continue;
    for (size_t lo = active_paths; lo-- > hi + 1U;) {
      if (tp_publication_path_priority(t, &paths[lo]) <= hi_prio)
        break;
      path_t *src = &schedule->paths[lo];
      while (src->x > 0 && dst->x < capacities[hi]) {
        if (horizon != FP_MAX &&
            tp_schedule_path_finish(dst, dst->x + 1U) > horizon)
          break;
        src->x--;
        dst->x++;
        if (src->m > src->x) {
          src->m--;
          dst->m++;
        }
      }
    }
  }
}

static bool resize_schedule_parity(transport_schedule_t *schedule,
                                   size_t active_paths, size_t parity_symbols,
                                   const size_t *capacities, fp_t horizon,
                                   bool require_exact) {
  size_t placed = 0;
  for (size_t i = 0; i < active_paths; i++) {
    if (schedule->paths[i].x > schedule->paths[i].m)
      placed += schedule->paths[i].x - schedule->paths[i].m;
    else
      schedule->paths[i].x = schedule->paths[i].m;
  }
  for (;;) {
    size_t worst = SIZE_MAX;
    fp_t latest = -1;
    for (size_t i = 0; i < active_paths; i++) {
      if (schedule->paths[i].x <= schedule->paths[i].m)
        continue;
      fp_t finish =
          tp_schedule_path_finish(&schedule->paths[i], schedule->paths[i].x);
      if ((placed > parity_symbols || finish > horizon) && finish >= latest) {
        latest = finish;
        worst = i;
      }
    }
    if (worst == SIZE_MAX)
      break;
    schedule->paths[worst].x--;
    placed--;
  }
  while (placed < parity_symbols) {
    size_t best = SIZE_MAX;
    fp_t earliest = FP_MAX;
    for (size_t i = 0; i < active_paths; i++) {
      if (schedule->paths[i].m == 0 ||
          (capacities && schedule->paths[i].x >= capacities[i]))
        continue;
      fp_t finish = tp_schedule_path_finish(&schedule->paths[i],
                                            schedule->paths[i].x + 1U);
      if (finish <= horizon && finish < earliest) {
        earliest = finish;
        best = i;
      }
    }
    if (best == SIZE_MAX) {
      if (require_exact || horizon == FP_MAX)
        return false;
      break;
    }
    schedule->paths[best].x++;
    placed++;
  }
  if (require_exact && placed != parity_symbols)
    return false;
  schedule->parity_symbols = placed;
  return true;
}

static fp_t
publication_deadline_latency(transport_conn_t *conn,
                             const transport_publication_path_t *path,
                             fp_t horizon) {
  const transport_conn_path_t *slot =
      transport_conn_slot_for_native(conn, path->physical, path->quic);
  if (horizon != FP_MAX && !slot->state_overridden) {
    if (!path->rate_known)
      return 0;
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path->quic, &stats) == 0) {
      uint64_t owd_us = 0;
      transport_conn_path_latency_us(conn->transport, conn, path->physical,
                                     path->quic, &stats, &owd_us, NULL, NULL);
      return transport_policy_horizon_from_us(owd_us) == FP_MAX
                 ? path->sample.l
                 : transport_policy_horizon_from_us(owd_us);
    }
    return path->sample.l;
  }
  return path->state.l_ewma;
}

uint64_t
tp_resolve_pending_group_expiry_ns(const transport_pending_group_t *g,
                                   const transport_track_profile_t *profile) {
  if (!g || g->size == 0)
    return 0;
  if (g->deadline_resolved)
    return g->has_unlimited_record ? 0U : g->max_expires_ns;
  if (!profile->policy.enabled || profile->policy.max_object_age_ms == 0)
    return 0;
  uint64_t start_ns = g->started_at_ns != 0
                          ? g->started_at_ns
                          : g->started_at_ms * UINT64_C(1000000);
  uint64_t age_ns =
      (uint64_t)profile->policy.max_object_age_ms * UINT64_C(1000000);
  return start_ns > UINT64_MAX - age_ns ? UINT64_MAX : start_ns + age_ns;
}

transport_deadline_meta_t
tp_group_deadline(const transport_pending_group_t *group,
                  const transport_track_profile_t *profile) {
  uint64_t expiry = tp_resolve_pending_group_expiry_ns(group, profile);
  transport_deadline_meta_t deadline = {
      .origin_time_ns = group->origin_time_ns,
      .expires_at_ns = expiry,
      .explicit_unlimited = group->has_explicit_unlimited_record,
      .has_finite_record = expiry || group->max_expires_ns};
  deadline.importance_class = transport_classify_object_importance(
      &group->track_id, group->is_keyframe, group->priority,
      profile->checkpoint_recovery, expiry, &deadline.evictable);
  return deadline;
}

void tp_classify_publication_source(transport_deadline_meta_t *deadline,
                                    const moq_object_t *obj,
                                    const transport_track_profile_t *profile) {
  deadline->importance_class = transport_classify_object_importance(
      &obj->track_id, obj->is_keyframe, obj->priority,
      profile->checkpoint_recovery, deadline->expires_at_ns,
      &deadline->evictable);
}

uint64_t tp_compute_origin_budget_us(uint64_t origin_time_ns,
                                     uint64_t inner_expires_ns,
                                     bool explicit_unlimited) {
  return qlinq_wire_budget_from_deadline(origin_time_ns, inner_expires_ns,
                                         explicit_unlimited);
}

bool tp_track_has_listening_flexicast(const transport_t *t,
                                      const moq_track_id_t *track_id);

static void build_regime_context(const transport_t *t, transport_conn_t *conn,
                                 const moq_track_id_t *track,
                                 const transport_track_profile_t *profile,
                                 const transport_publication_path_t *paths,
                                 size_t active_paths, size_t data_symbols,
                                 bool grouped, uint64_t expires_at_ns,
                                 uint64_t now_ns,
                                 transport_regime_context_t *regime) {
  memset(regime, 0, sizeof(*regime));
  if (expires_at_ns == 0 || now_ns >= expires_at_ns)
    return;
  regime->has_deadline = true;
  regime->remaining_budget_us = (expires_at_ns - now_ns) / UINT64_C(1000);
  regime->unicast_feedback_active =
      conn != NULL && (!track || !tp_track_has_listening_flexicast(t, track));
  regime->decode_margin_us = QLINQ_DEADLINE_DECODE_MARGIN_US;

  uint64_t best_rtt_us = UINT64_MAX;
  uint64_t best_var_us = UINT64_MAX;
  uint64_t max_var_us = 0;
  uint64_t min_owd_us = UINT64_MAX;
  uint64_t max_owd_us = 0;
  int64_t min_base_delta_ns = INT64_MAX;
  int64_t max_base_delta_ns = INT64_MIN;
  int64_t min_latest_delta_ns = INT64_MAX;
  int64_t max_latest_delta_ns = INT64_MIN;
  size_t measured_paths = 0;
  size_t delta_paths = 0;
  bool all_have_delta = true;
  if (conn && conn->quic) {
    for (size_t i = 0; i < active_paths; i++) {
      const transport_conn_path_t *slot = transport_conn_slot_for_native(
          conn, paths[i].physical, paths[i].quic);
      quicly_path_stats_t qstats;
      const quicly_path_stats_t *qst =
          (!(slot && slot->state_overridden) &&
           quicly_get_path_stats(conn->quic, paths[i].quic, &qstats) == 0)
              ? &qstats
              : NULL;
      if ((slot && slot->state_overridden) || qst) {
        uint64_t owd = 0, srtt = 0, rvar = 0;
        transport_conn_path_latency_us(t, conn, paths[i].physical,
                                       paths[i].quic, qst, &owd, &srtt, &rvar);
        if ((slot && slot->state_overridden) || srtt > 0) {
          if (srtt < best_rtt_us)
            best_rtt_us = srtt;
          if (rvar < best_var_us)
            best_var_us = rvar;
          if (rvar > max_var_us)
            max_var_us = rvar;
          if (owd > 0) {
            if (owd < min_owd_us)
              min_owd_us = owd;
            if (owd > max_owd_us)
              max_owd_us = owd;
            measured_paths++;
          }
          uint64_t active_window_ns = srtt > UINT64_C(125000)
                                          ? srtt * UINT64_C(4000)
                                          : UINT64_C(500000000);
          bool has_delta =
              slot && !slot->state_overridden && slot->owd_initialized &&
              slot->telemetry_path == paths[i].quic &&
              slot->last_telemetry_s_ns != 0U &&
              !(now_ns > slot->last_telemetry_s_ns &&
                now_ns - slot->last_telemetry_s_ns > active_window_ns);
          if (has_delta) {
            int64_t latest_ns = slot->latest_owd_delta_ns;
            int64_t base_ns = slot->min_owd_ns;
            if (base_ns > latest_ns)
              base_ns = latest_ns;
            if (base_ns < min_base_delta_ns)
              min_base_delta_ns = base_ns;
            if (base_ns > max_base_delta_ns)
              max_base_delta_ns = base_ns;
            if (latest_ns < min_latest_delta_ns)
              min_latest_delta_ns = latest_ns;
            if (latest_ns > max_latest_delta_ns)
              max_latest_delta_ns = latest_ns;
            delta_paths++;
          } else {
            all_have_delta = false;
          }
        }
      }
    }
  }
  if (best_rtt_us == UINT64_MAX)
    best_rtt_us = UINT64_C(100000);
  if (best_var_us == UINT64_MAX)
    best_var_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;

  uint64_t skew_us = 0;
  if (active_paths > 1U) {
    if (all_have_delta && delta_paths > 1U) {
      uint64_t base_skew_ns =
          max_base_delta_ns > min_base_delta_ns
              ? (uint64_t)max_base_delta_ns - (uint64_t)min_base_delta_ns
              : 0U;
      uint64_t cur_skew_ns =
          max_latest_delta_ns > min_latest_delta_ns
              ? (uint64_t)max_latest_delta_ns - (uint64_t)min_latest_delta_ns
              : 0U;
      uint64_t skew_ns =
          base_skew_ns > cur_skew_ns ? base_skew_ns : cur_skew_ns;
      skew_us = skew_ns / UINT64_C(1000);
    } else if (measured_paths > 1U && max_owd_us > min_owd_us) {
      skew_us = max_owd_us - min_owd_us;
    }
    if (skew_us > QLINQ_FEC_MULTIPATH_SKEW_MAX_DELAY_US)
      skew_us = QLINQ_FEC_MULTIPATH_SKEW_MAX_DELAY_US;
  }

  uint64_t fast = (active_paths > 1U && max_var_us > best_var_us) ? max_var_us
                                                                  : best_var_us;
  if (fast < QLINQ_FEC_FAST_NACK_MIN_DELAY_US)
    fast = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
  if (fast > QLINQ_FEC_FAST_NACK_MAX_DELAY_US)
    fast = QLINQ_FEC_FAST_NACK_MAX_DELAY_US;

  regime->rtt_smooth_us = best_rtt_us;
  if (data_symbols > 1U || grouped || profile->checkpoint_recovery) {
    regime->loss_detect_delay_us = fast + skew_us;
  } else {
    uint64_t base = (uint64_t)QLINQ_FEC_NACK_DELAY_MS * UINT64_C(1000);
    regime->loss_detect_delay_us =
        base > fast + skew_us ? base : fast + skew_us;
  }
}

static void note_queue_block(transport_t *t, bool cwnd_full) {
  t->stats.ep.publish_blocked_quic_datagram_queue++;
  if (cwnd_full)
    t->stats.ep.publish_blocked_cwnd++;
}

static bool path_cwnd_full(transport_conn_t *conn, size_t path) {
  quicly_path_stats_t stats;
  return quicly_get_path_stats(conn->quic, path, &stats) == 0 &&
         stats.cwnd > 0 && stats.bytes_in_flight >= stats.cwnd;
}

/* Quicly reports a zero payload limit for a full native queue as well as
 * for an unusable path. Only charge queues on usable, locally owned paths. */
void tp_note_full_datagram_queues(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  bool full_queue = false, cwnd_full = false;
  for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++) {
    size_t capacity = quicly_get_max_datagram_frames_path(conn->quic, path);
    if (capacity == 0 ||
        quicly_get_num_datagram_frames_path(conn->quic, path) < capacity)
      continue;
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, path) ||
        quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        transport_conn_path_is_suspect(conn, &stats))
      continue;
    for (size_t i = 0; i < t->socket_count; i++) {
      if (transport_path_matches_local(&stats, &t->sockets[i].local_addr)) {
        full_queue = true;
        cwnd_full |= stats.cwnd > 0 && stats.bytes_in_flight >= stats.cwnd;
        break;
      }
    }
  }
  if (full_queue)
    note_queue_block(t, cwnd_full);
}

bool tp_conn_has_queue_full_send_path(const transport_t *t,
                                      const transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return false;
  for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, native) ||
        quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
        transport_conn_path_is_suspect(conn, &stats) ||
        transport_socket_for_source(t, &stats.local.sa) >= t->socket_count)
      continue;
    size_t max_frames = quicly_get_max_datagram_frames_path(conn->quic, native);
    if (max_frames > 0 &&
        quicly_get_num_datagram_frames_path(conn->quic, native) >= max_frames)
      return true;
  }
  return false;
}

uint16_t tp_longest_row(const publication_frame_meta_t *meta, size_t first,
                        size_t end) {
  uint16_t largest = 0;
  if (meta && meta->symbol_framed && meta->row_lens)
    for (size_t i = first; i < end; i++)
      if (meta->row_lens[i] > largest)
        largest = meta->row_lens[i];
  return largest;
}

static transport_parity_credit_t *
connection_parity_credit(const transport_conn_t *conn,
                         const moq_track_id_t *track) {
  const track_subscription_t *sub = tp_matching_send_subscription(conn, track);
  transport_subscription_state_t *state =
      sub ? transport_subscriptions_get_state(&conn->send_subscriptions,
                                              sub->sub_id)
          : NULL;
  return state ? &state->parity_credit : NULL;
}

static qlinq_wire_fec_header_t
publication_header(qlinq_wire_fec_header_t header, const moq_object_t *obj,
                   const publication_frame_meta_t *meta, uint64_t send_ns) {
  header.group_id = obj->group_id;
  header.object_id = obj->object_id;
  header.is_keyframe = obj->is_keyframe;
  header.priority = obj->priority;
  header.original_size = (uint32_t)obj->size;
  qlinq_wire_set_fec_deadline(&header, meta->deadline.origin_time_ns,
                              meta->deadline.expires_at_ns,
                              meta->deadline.explicit_unlimited, send_ns);
  header.prev_block_k = meta->prev_block_k;
  bool source = header.symbol_index < header.data_symbols;
  if (meta->symbol_framed) {
    header.flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED;
    if (source)
      header.wire_payload_size = meta->row_lens[header.symbol_index];
  }
  return header;
}

/* The first parity row gives the cost of any grant under a fractional
 * RS cap. A singleton can earn at most one row, larger K always carries
 * explicit geometry. An already emitted open prefix has its own widths. */
static size_t publication_credit_header(const moq_object_t *obj,
                                        const publication_frame_meta_t *meta,
                                        size_t k, size_t symbol_size,
                                        uint16_t trimmed_size, size_t row,
                                        size_t open_prefix, uint64_t sub_id) {
  qlinq_wire_fec_header_t h = publication_header(
      (qlinq_wire_fec_header_t){.sub_id = sub_id,
                                .symbol_index = (uint16_t)row,
                                .data_symbols = (uint16_t)k,
                                .total_symbols = (uint16_t)(k + 1),
                                .symbol_size = (uint16_t)symbol_size,
                                .wire_payload_size = trimmed_size},
      obj, meta, meta->deadline.origin_time_ns);
  if (row < k && row < open_prefix) {
    h.flags |= QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK;
    h.original_size = h.data_symbols = h.total_symbols = 0;
  }
  h = qlinq_wire_fec_symbol_header(h);
  return qlinq_wire_fec_header_size(&h);
}

static publication_credit_t prepare_parity_credit(
    transport_parity_credit_t *account, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t k, size_t symbol_size,
    uint16_t trimmed_size, const publication_frame_meta_t *meta,
    uint16_t retained_total, size_t open_prefix, uint64_t sub_id) {
  const qlinq_effective_repair_policy_t *policy = &profile->policy;
  bool same = account && account->valid && account->last_gid == obj->group_id &&
              account->last_oid == obj->object_id;
  if (!account || !(profile->fec_enabled || profile->fec_rateless) ||
      !profile->proactive_fec || !policy->enabled ||
      !(policy->present & QLINQ_REPAIR_MAX_INITIAL_EXTRA) ||
      (policy->present & QLINQ_REPAIR_MIN_INITIAL) ||
      policy->max_initial_extra_percent == 0 ||
      policy->max_initial_extra_percent >= 100U ||
      policy->proactive_confidence == 0 ||
      ((policy->present & QLINQ_REPAIR_MAX_EXTRA) &&
       policy->max_extra_percent == 0) ||
      (retained_total && !same))
    return (publication_credit_t){0};

  size_t parity_overhead =
      QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES +
      publication_credit_header(obj, meta, k, symbol_size, trimmed_size, k,
                                open_prefix, sub_id);
  uint64_t source_bytes = obj->size + k * parity_overhead;
  if (meta->symbol_framed) {
    source_bytes = 0;
    for (size_t i = 0; i < k; i++)
      source_bytes +=
          meta->row_lens[i] + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES +
          publication_credit_header(obj, meta, k, symbol_size, trimmed_size, i,
                                    open_prefix, sub_id);
  }
  publication_credit_t credit = {
      .account = account,
      .accrual = source_bytes * policy->max_initial_extra_percent,
      .cost = ((trimmed_size ? trimmed_size : symbol_size) + parity_overhead) *
              UINT64_C(100)};
  if (same) {
    credit.budget = account->last_granted;
  } else {
    credit.budget = (size_t)((account->balance + credit.accrual) / credit.cost);
    /* Carry may round one block up. A run of tiny blocks cannot fund a burst.
     */
    size_t ceiling = (size_t)(credit.accrual / credit.cost) + 1U;
    if (credit.budget > ceiling)
      credit.budget = ceiling;
    if (credit.budget > UINT8_MAX)
      credit.budget = UINT8_MAX;
    if (policy->present & QLINQ_REPAIR_MAX_EXTRA) {
      size_t hard_cap = k * policy->max_extra_percent / 100U;
      if (credit.budget > hard_cap)
        credit.budget = hard_cap;
    }
  }
  return credit;
}

static void settle_parity_credit(publication_credit_t credit,
                                 const moq_object_t *obj, size_t granted,
                                 size_t emitted) {
  transport_parity_credit_t *account = credit.account;
  if (!account)
    return;
  if (!account->valid || account->last_gid != obj->group_id ||
      account->last_oid != obj->object_id) {
    account->balance += credit.accrual;
    account->last_gid = obj->group_id;
    account->last_oid = obj->object_id;
    account->last_granted = (uint8_t)granted;
    account->last_charged = 0;
    account->valid = true;
  }
  if (emitted > account->last_charged) {
    uint64_t spent = (emitted - account->last_charged) * credit.cost;
    account->balance = spent < account->balance ? account->balance - spent : 0;
    account->last_charged = (uint8_t)emitted;
  }
  /* Reserve the outstanding prefix on partial enqueue, plus at most one
   * full-size parity packet of carry for the next block. */
  uint64_t carry =
      (QLINQ_FEC_MAX_SYMBOL_SIZE + QLINQ_WIRE_FEC_HEADER_SIZE +
       QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES) *
          UINT64_C(100) +
      (account->last_granted - account->last_charged) * credit.cost;
  if (account->balance > carry)
    account->balance = carry;
}

static size_t single_path_feasible_parity_cap(
    transport_conn_t *conn, const transport_publication_path_t *path,
    const path_state_t *st, size_t estimate_symbol_size, size_t data_symbols,
    fp_t horizon) {
  if (horizon == FP_MAX)
    return QLINQ_FEC_MAX_TOTAL_SYMBOLS;
  if (horizon <= st->l_ewma || st->b_ewma <= 0)
    return 0;
  fp_t rem = horizon - st->l_ewma;
  quicly_path_stats_t qst;
  bool have_qst = conn && conn->quic && estimate_symbol_size > 0 &&
                  quicly_get_path_stats(conn->quic, path->quic, &qst) == 0;
  const transport_conn_path_t *slot =
      conn ? transport_conn_slot_for_native(conn, path->physical, path->quic)
           : NULL;
  uint64_t srtt_us = have_qst ? transport_path_smoothed_rtt_us(&qst) : 0U;
  if (have_qst && slot && slot->owd_initialized &&
      slot->telemetry_path == path->quic && conn->transport) {
    srtt_us = transport_effective_tx_true_rtt_us(
        slot, transport_now_ns(conn->transport), &qst);
  }
  fp_t srtt_fp =
      srtt_us > 0 ? fp_from_us(srtt_us)
      : (have_qst && isfinite(qst.rtt.smoothed) && qst.rtt.smoothed > 0.0f)
          ? FP_FROM_FLOAT(qst.rtt.smoothed / 1000.0f)
          : (st->l_ewma > 0 ? st->l_ewma * 2 : FP_ONE / 10);
  size_t sym_wire = estimate_symbol_size + QLINQ_WIRE_FEC_HEADER_SIZE +
                    QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
  uint64_t avail = (have_qst && qst.cwnd > qst.bytes_in_flight)
                       ? (qst.cwnd - qst.bytes_in_flight)
                       : 0U;
  size_t cwnd_syms =
      (have_qst && sym_wire > 0) ? (size_t)(qst.cwnd / sym_wire) : 0U;
  size_t free_cwnd = (sym_wire > 0 && avail > 0)
                         ? ((data_symbols > 0 && rem <= srtt_fp)
                                ? (size_t)((avail - 1U) / sym_wire)
                                : (size_t)(avail / sym_wire))
                         : 0U;
  const fp_t min_open_step = FP_ONE / 10000; /* 100 us pacing floor */
  fp_t ack_step = FP_DIV(FP_ONE, st->b_ewma);
  fp_t open_step = min_open_step < ack_step ? min_open_step : ack_step;
  if (open_step <= 0)
    open_step = 1;
  size_t open_fit = (size_t)(rem / open_step);
  size_t total_fit = 0;
  if (open_fit <= free_cwnd) {
    total_fit = open_fit;
  } else if (data_symbols == 0U) {
    fp_t wait_before_ack = (fp_t)(free_cwnd * (size_t)open_step);
    if ((!have_qst || qst.bytes_in_flight == 0) && srtt_fp > wait_before_ack)
      wait_before_ack = srtt_fp;
    fp_t rem_after = rem - wait_before_ack;
    size_t ack_fit =
        rem_after > 0 ? (size_t)FP_TO_INT(FP_MUL(rem_after, st->b_ewma)) : 0U;
    total_fit = free_cwnd + ack_fit;
  } else if (rem <= srtt_fp) {
    /* in-flight bytes may have just departed; never count unguaranteed sub-RTT
     * ACKs or close CWND with proactive parity under a sub-RTT budget */
    total_fit = free_cwnd;
  } else {
    fp_t t_open = (fp_t)(free_cwnd * (size_t)open_step);
    size_t pre_rtt_ack = 0U;
    if (have_qst && qst.bytes_in_flight > 0 && cwnd_syms > free_cwnd) {
      fp_t pre_end = rem < srtt_fp ? rem : srtt_fp;
      if (pre_end > t_open) {
        size_t rate_syms =
            (size_t)FP_TO_INT(FP_MUL(pre_end - t_open, st->b_ewma));
        size_t flight_syms = cwnd_syms - free_cwnd;
        pre_rtt_ack = rate_syms < flight_syms ? rate_syms : flight_syms;
      }
    }
    fp_t post_start = srtt_fp > t_open ? srtt_fp : t_open;
    size_t post_rtt_ack =
        rem > post_start
            ? (size_t)FP_TO_INT(FP_MUL(rem - post_start, st->b_ewma))
            : 0U;
    total_fit = free_cwnd + pre_rtt_ack + post_rtt_ack;
  }
  size_t q_syms = st->q_ewma > 0 ? st->q_ewma : 0U;
  if (total_fit <= q_syms + data_symbols)
    return 0;
  return total_fit - q_syms - data_symbols;
}

/* weight congestion by emitted parity row placement [data_symbols, total) */
static double effective_parity_congestion(const transport_schedule_t *schedule,
                                          size_t data_symbols,
                                          size_t active_paths,
                                          const double *cong_levels) {
  if (!schedule || !cong_levels || active_paths == 0)
    return 0.0;
  double weighted = 0.0;
  size_t total_w = 0;
  size_t cursor = 0;
  for (size_t i = 0; i < active_paths; i++) {
    size_t start = cursor;
    size_t end = cursor + schedule->paths[i].x;
    cursor = end;
    if (end > data_symbols) {
      size_t parity_start = start > data_symbols ? start : data_symbols;
      size_t parity_on_path = end - parity_start;
      weighted += cong_levels[i] * (double)parity_on_path;
      total_w += parity_on_path;
    }
  }
  if (total_w == 0) {
    for (size_t i = 0; i < active_paths; i++) {
      if (schedule->paths[i].x > 0) {
        weighted += cong_levels[i] * (double)schedule->paths[i].x;
        total_w += schedule->paths[i].x;
      }
    }
  }
  return total_w > 0 ? weighted / (double)total_w : cong_levels[0];
}

static size_t
clamp_target_parity_for_congestion(const transport_track_profile_t *profile,
                                   const transport_schedule_t *schedule,
                                   size_t data_symbols, size_t active_paths,
                                   size_t target, const double *cong_levels) {
  if (target == 0 || !cong_levels)
    return target;
  double eff_cong = effective_parity_congestion(schedule, data_symbols,
                                                active_paths, cong_levels);
  size_t rank_slack = profile->fec_rateless ? QLINQ_HARQ_IR_SLACK : 0U;
  size_t clamped =
      transport_policy_clamp_proactive_parity(target, rank_slack, eff_cong);
  size_t min_floor = profile->policy.enabled && (profile->policy.present &
                                                 QLINQ_REPAIR_MIN_INITIAL) != 0
                         ? profile->policy.min_initial_parity_symbols
                         : 0U;
  if (clamped < min_floor)
    clamped = min_floor < target ? min_floor : target;
  return clamped;
}

static bool adjust_publication_parity(const transport_track_profile_t *profile,
                                      size_t data_symbols, size_t max_total,
                                      size_t active_paths, const size_t *caps,
                                      fp_t horizon, size_t parity_cap,
                                      uint16_t retained_total,
                                      const publication_credit_t *credit,
                                      const double *cong_levels,
                                      transport_schedule_t *schedule) {
  /* An uncoded path's x is its source allocation. It has no parity rows. */
  if (!profile->fec_enabled && !profile->fec_rateless)
    return true;
  if (retained_total)
    return retained_total >= data_symbols &&
           resize_schedule_parity(schedule, active_paths,
                                  retained_total - data_symbols, caps, horizon,
                                  true);
  size_t target = 0;
  if (!credit->account) {
    target = schedule->parity_symbols;
    if (target > parity_cap)
      target = parity_cap;
  } else {
    size_t demand = 0, room = 0;
    fp_t floor_loss =
        profile->fec_rateless ? 0 : transport_path_default_sample().p;
    fp_t max_loss = 0;
    for (size_t i = 0; i < active_paths; i++) {
      const path_t *path = &schedule->paths[i];
      if (!path->m)
        continue;
      fp_t loss = path->p > floor_loss ? path->p : floor_loss;
      if (loss > max_loss)
        max_loss = loss;
      if (loss > 0) {
        size_t requested = transport_policy_estimate_parity(
            path->m, loss, profile->policy.proactive_confidence);
        if (requested != SIZE_MAX)
          demand += requested;
      }
      if (caps && caps[i] > path->m)
        room += caps[i] - path->m;
    }
    /* cross-object byte credit budgets fractional proactive parity across tiny
     * blocks; for rateless tracks require >= 0.5% observed loss so clean or
     * near-clean links do not spend the full initial parity cap */
    if (demand == 0 &&
        (!profile->fec_rateless || max_loss >= FP_FROM_FLOAT(0.005f)))
      demand = 1U;
    target = credit->budget < demand ? credit->budget : demand;
    if (target > max_total - data_symbols)
      target = max_total - data_symbols;
    if (target > parity_cap)
      target = parity_cap;
    if (caps && target > room)
      target = room;
  }
  /* place candidate parity rows first so congestion weights match emitted rows
   */
  bool resized = false;
  if (target > 0 && (horizon != FP_MAX || target != schedule->parity_symbols)) {
    if (!resize_schedule_parity(schedule, active_paths, target, caps, horizon,
                                false))
      return false;
    target = schedule->parity_symbols;
    resized = true;
  }
  size_t clamped = clamp_target_parity_for_congestion(
      profile, schedule, data_symbols, active_paths, target, cong_levels);
  if (resized && clamped == schedule->parity_symbols)
    return true;
  if (!resized && horizon == FP_MAX && clamped == schedule->parity_symbols)
    return true;
  return resize_schedule_parity(schedule, active_paths, clamped, caps, horizon,
                                false);
}

static bool trim_schedule_prefix(transport_schedule_t *schedule,
                                 size_t active_paths, size_t skip_prefix) {
  for (size_t i = 0; i < active_paths && skip_prefix; i++) {
    size_t take =
        schedule->paths[i].x < skip_prefix ? schedule->paths[i].x : skip_prefix;
    schedule->paths[i].x -= take;
    schedule->paths[i].m =
        schedule->paths[i].m > take ? schedule->paths[i].m - take : 0;
    skip_prefix -= take;
  }
  return skip_prefix == 0;
}

/* A previously emitted group stays on its path when another would gain less
 * than 1ms. Compare single-path candidates against the striped completion
 * before accepting this preference. */
static bool prefer_pin(size_t path, size_t best_path, size_t incumbent,
                       fp_t finish, fp_t best_finish) {
  if (best_path == SIZE_MAX)
    return true;
  fp_t hysteresis = FP_FROM_FLOAT(0.001f);
  if (path == incumbent)
    return finish <= FP_ADD(best_finish, hysteresis);
  if (best_path == incumbent)
    return FP_ADD(finish, hysteresis) < best_finish;
  return finish < best_finish;
}

static fp_t schedule_finish(const transport_schedule_t *schedule,
                            size_t count) {
  fp_t finish = 0;
  for (size_t i = 0; i < count; ++i) {
    fp_t path_finish =
        tp_schedule_path_finish(&schedule->paths[i], schedule->paths[i].x);
    if (path_finish > finish)
      finish = path_finish;
  }
  return finish;
}

#define PUBLICATION_PIN_TOLERANCE_FP FP_FROM_FLOAT(0.002f)

bool tp_publication_pin_eligible(const moq_track_id_t *track_id,
                                 const transport_track_profile_t *profile,
                                 size_t symbols, size_t incumbent) {
  return symbols <= 4U || transport_track_is_interactive(track_id) ||
         profile->checkpoint_recovery || incumbent != SIZE_MAX;
}

static void pin_publication(transport_t *t, transport_conn_t *conn,
                            const moq_object_t *obj,
                            const transport_track_profile_t *profile,
                            const transport_pending_group_t *group,
                            publication_plan_t *plan, size_t count,
                            uint16_t retained_total, size_t max_total,
                            fp_t horizon, uint64_t admission_now,
                            uint64_t deadline_now) {
  if (count < 2)
    return;
  size_t incumbent = SIZE_MAX;
  if (group && conn->has_pinned_open_paths[group - t->pending_groups])
    incumbent = conn->pinned_open_quic_paths[group - t->pending_groups];
  if (!tp_publication_pin_eligible(&obj->track_id, profile, plan->data_symbols,
                                   incumbent))
    return;

  size_t best = SIZE_MAX;
  fp_t best_finish = FP_MAX;
  transport_schedule_t best_schedule;
  publication_credit_t best_credit;
  fp_t stripe_finish = schedule_finish(&plan->schedule, count);
  for (size_t off = 0; off < count; ++off) {
    size_t i = (conn->round_robin_path + off) % count;
    const transport_publication_path_t *path = &plan->paths[i];
    path_state_t state = path->state;
    state.l_ewma = publication_deadline_latency(conn, path, horizon);
    size_t capacity =
        transport_publish_path_capacity(conn, path, admission_now);
    if (!capacity)
      continue;
    transport_regime_context_t regime;
    build_regime_context(t, conn, &obj->track_id, profile, path, 1,
                         plan->data_symbols, group != NULL,
                         plan->deadline->expires_at_ns, deadline_now, &regime);
    publication_credit_t credit = plan->credit;
    if (!retained_total && transport_policy_proactive_suppressed(
                               profile, &state, &capacity, 1,
                               plan->data_symbols, max_total, &regime))
      credit = (publication_credit_t){0};
    size_t rr = 0;
    transport_schedule_t candidate;
    const transport_conn_path_t *pslot =
        transport_conn_slot_for_native(conn, path->physical, path->quic);
    double path_cong =
        (pslot && !pslot->state_overridden && pslot->measurement.initialized &&
         pslot->measurement.quic_path == path->quic)
            ? transport_path_congestion_level(&pslot->measurement)
            : 0.0;
    if (!transport_policy_build_schedule_ex(
            profile, &state, NULL, 1, plan->data_symbols, max_total,
            obj->priority, FP_MAX, &regime, &rr, &candidate) ||
        !adjust_publication_parity(profile, plan->data_symbols, max_total, 1,
                                   NULL, horizon, SIZE_MAX, retained_total,
                                   &credit, &path_cong, &candidate) ||
        candidate.parity_symbols < plan->schedule.parity_symbols ||
        !trim_schedule_prefix(&candidate, 1, plan->skip_prefix) ||
        candidate.paths[0].x > capacity)
      continue;
    fp_t finish =
        tp_schedule_path_finish(&candidate.paths[0], candidate.paths[0].x);
    if (finish == FP_MAX || finish > horizon ||
        (plan->data_symbols > 1 &&
         finish > FP_ADD(stripe_finish, PUBLICATION_PIN_TOLERANCE_FP)))
      continue;
    if (prefer_pin(path->quic, best < count ? plan->paths[best].quic : SIZE_MAX,
                   incumbent, finish, best_finish)) {
      best = i;
      best_finish = finish;
      best_schedule = candidate;
      best_credit = credit;
    }
  }
  if (best == SIZE_MAX)
    return;
  for (size_t i = 0; i < count; ++i) {
    plan->schedule.paths[i].m = 0;
    plan->schedule.paths[i].x = 0;
  }
  plan->schedule.paths[best] = best_schedule.paths[0];
  plan->schedule.parity_symbols = best_schedule.parity_symbols;
  plan->schedule.reasons = best_schedule.reasons;
  plan->credit = best_credit;
}

size_t tp_filter_deadline_viable_paths(transport_conn_t *conn,
                                       transport_publication_path_t *paths,
                                       size_t path_count, fp_t horizon) {
  if (horizon == FP_MAX)
    return path_count;
  size_t viable = 0;
  for (size_t i = 0; i < path_count; ++i)
    if (publication_deadline_latency(conn, &paths[i], horizon) < horizon)
      paths[viable++] = paths[i];
  return viable;
}

void tp_build_path_states_and_caps(transport_conn_t *conn,
                                   const transport_publication_path_t *paths,
                                   size_t path_count, fp_t horizon,
                                   uint64_t now_ns, bool multipath_budget,
                                   path_state_t states[TRANSPORT_POLICY_PATHS],
                                   size_t capacities[TRANSPORT_POLICY_PATHS],
                                   size_t max_caps[TRANSPORT_POLICY_PATHS]) {
  for (size_t i = 0; i < path_count; i++) {
    states[i] = paths[i].state;
    states[i].l_ewma = publication_deadline_latency(conn, &paths[i], horizon);
    capacities[i] =
        multipath_budget
            ? transport_publish_path_capacity(conn, &paths[i], now_ns)
            : paths[i].available;
    if (max_caps)
      max_caps[i] =
          quicly_get_max_datagram_frames_path(conn->quic, paths[i].quic);
  }
}

bool tp_schedule_within_caps(const transport_schedule_t *sched,
                             const size_t *capacities, size_t path_count,
                             fp_t horizon, size_t expected_symbols) {
  if ((sched->reasons & tp_schedule_fatal_reasons(horizon)) != 0)
    return false;
  size_t sum_x = 0;
  for (size_t i = 0; i < path_count; i++) {
    sum_x += sched->paths[i].x;
    if (sched->paths[i].x > capacities[i] ||
        (horizon != FP_MAX && sched->paths[i].x > 0 &&
         tp_schedule_path_finish(&sched->paths[i], sched->paths[i].x) >
             horizon))
      return false;
  }
  return sum_x == expected_symbols;
}

bool tp_queue_fec_symbol(transport_t *t, transport_conn_t *conn,
                         const transport_publication_path_t *path,
                         const uint8_t *pkt_buf, size_t pkt_len,
                         uint64_t work_id, const qlinq_route_policy_t *route,
                         transport_deadline_meta_t deadline, bool is_source,
                         size_t payload_bytes, bool multipath_budget) {
  ptls_iovec_t datagram = ptls_iovec_init(pkt_buf, pkt_len);
  if (!transport_queue_datagram_on_quic_path_deadline(
          conn, path->quic, path->payload_limit, datagram, work_id,
          QLINQ_SCHEDULER_REASON_INITIAL, route, deadline))
    return false;
  tp_count_publication_symbol(t, is_source, payload_bytes,
                              pkt_len - payload_bytes);
  tp_charge_publication_path_budget(conn, path->physical, path->quic,
                                    multipath_budget);
  return true;
}

void tp_charge_publication_path_budget(transport_conn_t *conn, size_t physical,
                                       size_t quic_path,
                                       bool multipath_budget) {
  if (!multipath_budget)
    return;
  transport_conn_path_t *slot =
      transport_conn_slot_for_native(conn, physical, quic_path);
  if (slot && !slot->state_overridden)
    transport_path_budget_charge(&slot->budget);
}

size_t tp_pin_open_schedule(transport_conn_t *conn,
                            const transport_publication_path_t *paths,
                            size_t path_count, transport_schedule_t *sched,
                            const size_t *capacities, size_t count,
                            size_t incumbent, fp_t horizon) {
  size_t best = SIZE_MAX;
  fp_t best_finish = FP_MAX;
  fp_t stripe_finish = schedule_finish(sched, path_count);
  for (size_t off = 0; off < path_count; ++off) {
    size_t i = (conn->round_robin_path + off) % path_count;
    fp_t finish = tp_schedule_path_finish(&sched->paths[i], count);
    if (capacities[i] < count || finish == FP_MAX || finish > horizon ||
        (count > 1U &&
         finish > FP_ADD(stripe_finish, PUBLICATION_PIN_TOLERANCE_FP)))
      continue;
    if (prefer_pin(paths[i].quic,
                   best < path_count ? paths[best].quic : SIZE_MAX, incumbent,
                   finish, best_finish)) {
      best = i;
      best_finish = finish;
    }
  }
  if (best == SIZE_MAX)
    return SIZE_MAX;
  for (size_t i = 0; i < path_count; ++i)
    sched->paths[i].m = sched->paths[i].x = i == best ? count : 0;
  return paths[best].quic;
}

static qlinq_send_result_t plan_datagrams_external(
    transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
    const transport_track_profile_t *profile, publication_plan_t *plan,
    uint16_t retained_total, size_t max_total, fp_t horizon,
    uint64_t admission_now, size_t active_paths, size_t wire_symbol_size,
    track_subscription_t *subscription, bool *use_default) {
  if (use_default)
    *use_default = false;
  size_t symbol_size = plan->symbol_size;
  size_t data_symbols = plan->data_symbols;
  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  qlinq_scheduler_path_t sched_paths[TRANSPORT_MAX_SEND_PATHS];
  memset(sched_paths, 0, sizeof(sched_paths));

  bool ext_multipath = plan->multipath_budget;

  for (size_t i = 0; i < active_paths; i++) {
    const transport_publication_path_t *p = &plan->paths[i];
    size_t cap = !p->selected ? 0
                 : ext_multipath
                     ? transport_publish_path_capacity(conn, p, admission_now)
                     : p->available;
    path_t sample = {.b = p->state.b_ewma,
                     .l = publication_deadline_latency(conn, p, horizon),
                     .p = p->state.p_ewma,
                     .q = p->state.q_ewma};
    sched_paths[i] = transport_scheduler_datagram_path(
        conn, p, &obj->route_policy, cap, &sample);
  }

  size_t max_codec_parity =
      data_symbols < max_total ? max_total - data_symbols : 0U;
  size_t min_parity = 0;
  size_t default_parity = 0;
  size_t max_parity = use_fec ? max_codec_parity : 0U;
  if (retained_total != 0) {
    if (retained_total < data_symbols || retained_total > max_total)
      return QLINQ_SEND_FAILED;
    min_parity = default_parity = max_parity = retained_total - data_symbols;
  } else if (use_fec) {
    if (!profile->proactive_fec) {
      min_parity = 0;
      default_parity = 0;
      max_parity = 0;
    } else if (profile->policy.enabled) {
      size_t requested = profile->fec_enabled && data_symbols > 1 ? 1U : 0U;
      transport_protection_plan_t prot = {0};
      if (!transport_repair_policy_plan(&profile->policy, data_symbols,
                                        requested, QLINQ_FEC_MAX_TOTAL_SYMBOLS,
                                        &prot))
        return QLINQ_SEND_FAILED;
      default_parity = prot.initial_parity;
      max_parity = prot.initial_extra_limit < max_codec_parity
                       ? prot.initial_extra_limit
                       : max_codec_parity;
      min_parity = profile->policy.min_initial_parity_symbols < max_parity
                       ? profile->policy.min_initial_parity_symbols
                       : max_parity;
    } else {
      default_parity = profile->fec_enabled && data_symbols > 1 ? 1U : 0U;
      min_parity = 0;
      max_parity = max_codec_parity;
    }
  }

  if (!retained_total && plan->credit.account &&
      max_parity > plan->credit.budget) {
    max_parity = plan->credit.budget;
    if (min_parity > max_parity)
      min_parity = max_parity;
    if (default_parity > max_parity)
      default_parity = max_parity;
  }

  uint64_t work_id = transport_next_work_id(t);
  qlinq_scheduler_datagram_input_t input = {
      .work_id = work_id,
      .peer_id = conn->id,
      .topology_generation = t->topology_generation,
      .reason = QLINQ_SCHEDULER_REASON_INITIAL,
      .content_type = (qlinq_content_type_t)obj->track_id.type,
      .delivery = transport_track_delivery(obj->track_id.flags),
      .group_id = obj->group_id,
      .sequence = obj->object_id,
      .object_bytes = obj->size,
      .symbol_size = symbol_size,
      .wire_symbol_size = wire_symbol_size,
      .data_symbols = data_symbols,
      .min_parity_symbols = min_parity,
      .default_parity_symbols = default_parity,
      .max_parity_symbols = max_parity,
      .repair_symbol_count = 0,
      .priority = obj->priority,
      .keyframe = obj->is_keyframe,
      .rateless_repair = false,
      .remaining_budget_us = transport_scheduler_budget_us(
          plan->deadline->expires_at_ns, transport_sample_now_ns(t)),
      .importance_class = plan->deadline->importance_class,
      .block_k = data_symbols,
      .route_policy = obj->route_policy,
      .repair_policy = profile->policy,
      .paths = sched_paths,
      .path_count = active_paths};
  snprintf(input.stream_name, sizeof(input.stream_name), "%s",
           obj->track_id.name);

  qlinq_scheduler_datagram_plan_t out_plan = {.parity_symbols = default_parity};
  qlinq_scheduler_result_t res =
      transport_scheduler_invoke_plan_datagram(t, &input, &out_plan);
  if (res == QLINQ_SCHEDULER_USE_DEFAULT) {
    plan->work_id = work_id;
    if (use_default)
      *use_default = true;
    return QLINQ_SEND_SENT;
  }
  if (res == QLINQ_SCHEDULER_DEFER) {
    t->stats.ep.scheduler_defers++;
    if (subscription) {
      subscription->scheduler_deferred = true;
      if (out_plan.retry_after_ms > 0) {
        uint64_t wait_ns = (uint64_t)out_plan.retry_after_ms * 1000000ULL;
        uint64_t defer_now = transport_sample_now_ns(t);
        /* other streams can refresh connection-wide capacity estimates
         * without changing this subscription's explicit delay */
        subscription->scheduler_defer_until_ns =
            wait_ns > UINT64_MAX - defer_now ? UINT64_MAX : defer_now + wait_ns;
      }
    }
    return QLINQ_SEND_WOULD_BLOCK;
  }

  bool valid = res == QLINQ_SCHEDULER_COMMIT &&
               transport_scheduler_validate_datagram_plan(&t->scheduler_ops,
                                                          &input, &out_plan);
  /* A timer flush runs with a fixed turn timestamp. Sample the host clock
   * again so the scheduler's own work consumes the deadline budget. */
  if (valid && plan->deadline->expires_at_ns) {
    horizon = transport_policy_remaining_horizon_ns(
        plan->deadline->expires_at_ns, transport_sample_now_ns(t),
        QLINQ_DEADLINE_DECODE_MARGIN_US);
    if (horizon <= 0) {
      if (t->publication_attempt) {
        t->publication_attempt->recipient_terminal = true;
      }
      t->stats.ep.publish_expired_before_wire++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
  }
  if (valid && horizon != FP_MAX) {
    for (size_t i = 0; i < active_paths; i++) {
      size_t alloc =
          out_plan.source_symbols[i] + out_plan.parity_symbols_by_path[i];
      if (alloc == 0)
        continue;
      path_t p_i = {
          .b = plan->paths[i].state.b_ewma,
          .l = publication_deadline_latency(conn, &plan->paths[i], horizon),
          .p = plan->paths[i].state.p_ewma,
          .q = plan->paths[i].state.q_ewma};
      if (tp_schedule_path_finish(&p_i, alloc) > horizon) {
        valid = false;
        break;
      }
    }
  }
  if (!valid) {
    t->stats.ep.scheduler_validation_errors++;
    return QLINQ_SEND_WOULD_BLOCK;
  }

  t->stats.ep.scheduler_commits++;
  plan->work_id = work_id;
  plan->separate_row_allocations = true;
  memset(&plan->schedule, 0, sizeof(plan->schedule));
  plan->schedule.parity_symbols = out_plan.parity_symbols;
  for (size_t i = 0; i < active_paths; i++) {
    plan->schedule.paths[i].m = out_plan.source_symbols[i];
    plan->schedule.paths[i].x =
        out_plan.source_symbols[i] + out_plan.parity_symbols_by_path[i];
  }
  plan->path_count = active_paths;
  plan->total_symbols = data_symbols + out_plan.parity_symbols;
  return QLINQ_SEND_SENT;
}

/* Re-evaluate viable paths after collection or an external scheduler call.
 * Path budgets remain anchored to their original admission sample. */
static fp_t scope_publication_deadline(
    transport_conn_t *conn, const qlinq_route_policy_t *route,
    publication_plan_t *plan, uint64_t now_ns, size_t *count, size_t *eligible,
    size_t estimate_symbol_size, size_t required_wire_bytes) {
  fp_t horizon = transport_policy_remaining_horizon_ns(
      plan->deadline->expires_at_ns, now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon == FP_MAX)
    return horizon;
  if (horizon > 0) {
    bool had_eligible = *eligible != 0;
    *count =
        tp_filter_deadline_viable_paths(conn, plan->paths, *count, horizon);
    *eligible = tp_scope_publication_paths(conn->transport, conn, route,
                                           plan->paths, *count);
    if (*count && (!had_eligible || *eligible))
      return horizon;
    /* full native queues are alternatives for a later retry, rather than
     * selectable paths for this attempt. keep them out of active-path limits */
    transport_publication_path_t alternatives[TRANSPORT_MAX_SEND_PATHS];
    size_t alternative_count = collect_native_paths(
        conn->transport, conn, estimate_symbol_size, required_wire_bytes,
        now_ns, plan->deadline->importance_class, alternatives, true);
    alternative_count = tp_filter_deadline_viable_paths(
        conn, alternatives, alternative_count, horizon);
    if (alternative_count &&
        tp_scope_publication_paths(conn->transport, conn, route, alternatives,
                                   alternative_count)) {
      tp_note_full_datagram_queues(conn);
      return horizon;
    }
  }
  if (conn->transport->publication_attempt) {
    conn->transport->publication_attempt->recipient_terminal = true;
  }
  conn->transport->stats.ep.publish_expired_before_wire++;
  return 0;
}

static size_t publication_symbol_limit(const publication_plan_t *plan,
                                       size_t count, bool source_only) {
  if (plan->trimmed_parity_size && !source_only) {
    for (size_t i = 0; i < count; i++) {
      if (plan->paths[i].selected &&
          plan->paths[i].payload_limit <
              QLINQ_WIRE_FEC_HEADER_SIZE + plan->symbol_size)
        return 255U; /* a longer codeword would require full RaptorQ rows */
    }
  }
  return QLINQ_FEC_MAX_TOTAL_SYMBOLS;
}

static qlinq_send_result_t
plan_datagrams(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
               const transport_track_profile_t *profile,
               publication_plan_t *plan, uint16_t retained_total,
               const publication_frame_meta_t *meta,
               const transport_pending_group_t *group, uint64_t admission_now) {
  size_t data_symbols = plan->data_symbols;
  if (group && conn->fec_blocks_total_planned[group - t->pending_groups] &&
      !retained_total)
    retained_total = conn->fec_blocks_total_planned[group - t->pending_groups];
  const sent_object_cache_t *retained =
      (profile->reactive_repair || profile->checkpoint_recovery)
          ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                      obj->group_id, obj->object_id)
          : NULL;
  if (retained && retained->symbol_framed != (meta && meta->symbol_framed))
    retained = NULL;
  if (!retained_total && profile->reactive_repair && !profile->fec_rateless)
    retained_total = transport_sent_recipient_total(retained, conn->id);
  if (retained_total && retained_total < data_symbols)
    return QLINQ_SEND_INVALID;
  size_t skip_prefix =
      group ? conn->fec_blocks_symbols_sent[group - t->pending_groups] : 0;
  if (skip_prefix > (retained_total ? retained_total : data_symbols))
    return QLINQ_SEND_INVALID;
  plan->skip_prefix = skip_prefix;
  uint16_t max_row = tp_longest_row(meta, 0, data_symbols);
  /* Under a fractional initial parity budget, K <= 127 always fits RS.
   * When the codeword has been frozen, check its actual geometry. */
  uint16_t candidate_total = retained_total ? retained_total
                             : data_symbols <= 127U
                                 ? (uint16_t)(2U * data_symbols)
                                 : 0;
  if (max_row < plan->symbol_size &&
      transport_can_trim_rs_parity(conn->peer_capabilities, &obj->track_id,
                                   candidate_total))
    plan->trimmed_parity_size = max_row;
  if ((profile->fec_enabled || profile->fec_rateless) &&
      profile->proactive_fec && profile->policy.enabled) {
    uint64_t credit_sub_id = 1U;
    (void)transport_subscriptions_find_id(&conn->send_subscriptions,
                                          &obj->track_id, &credit_sub_id);
    plan->credit = prepare_parity_credit(
        connection_parity_credit(conn, &obj->track_id), obj, profile,
        data_symbols, plan->symbol_size, plan->trimmed_parity_size, meta,
        retained_total, skip_prefix, credit_sub_id);
  }

  /* if all source symbols were already sent and no proactive parity applies,
   * no additional datagram queue capacity is required to close this block */
  if ((retained_total && skip_prefix == retained_total) ||
      (!retained_total && skip_prefix == data_symbols &&
       !profile->proactive_fec)) {
    plan->path_count = 0;
    plan->total_symbols = skip_prefix;
    return QLINQ_SEND_SENT;
  }

  /* yield new datagram admission until pending control can be emitted */
  if (transport_stream_control_pending(conn->stream)) {
    t->stats.ep.publish_blocked_control_pending++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  track_subscription_t *subscription = NULL;
  if (t->has_scheduler_ops) {
    subscription =
        transport_subscriptions_find(&conn->send_subscriptions, &obj->track_id);
    if (subscription) {
      if (subscription->scheduler_defer_until_ns) {
        if (subscription->scheduler_defer_until_ns > admission_now)
          return QLINQ_SEND_WOULD_BLOCK;
        subscription->scheduler_defer_until_ns = 0;
      }
      subscription->scheduler_deferred = false;
    }
  }
  size_t symbol_size = plan->symbol_size;
  size_t estimate_symbol_size = plan->estimate_symbol_size;
  transport_publication_path_t *paths = plan->paths;
  bool source_only =
      retained_total ? retained_total == data_symbols : !profile->proactive_fec;
  uint16_t remaining_row = tp_longest_row(meta, skip_prefix, data_symbols);
  /* Before a peer has accepted its first source row it must admit the
   * frozen stride, as advertised by transport_is_track_ready(). */
  uint16_t required_row = source_only   ? remaining_row
                          : skip_prefix ? plan->trimmed_parity_size
                                        : 0;
  size_t required_wire_bytes =
      QLINQ_WIRE_FEC_HEADER_SIZE + (required_row ? required_row : symbol_size);
  conn->admission_retry_at_ns = 0;
  size_t active_paths = transport_publish_collect_native_paths(
      t, conn, estimate_symbol_size, required_wire_bytes, admission_now,
      meta->deadline.importance_class, paths);
  size_t eligible_count = tp_scope_publication_paths(
      t, conn, &obj->route_policy, paths, active_paths);
  transport_track_profile_t source_profile;
  if (eligible_count == 0 && skip_prefix && !retained_total && remaining_row &&
      QLINQ_WIRE_FEC_HEADER_SIZE + remaining_row < required_wire_bytes) {
    /* MTU fell during an open block. The remaining systematic rows can still
     * close it even if the longest protected row cannot travel as parity. */
    active_paths = transport_publish_collect_native_paths(
        t, conn, estimate_symbol_size,
        QLINQ_WIRE_FEC_HEADER_SIZE + remaining_row, admission_now,
        meta->deadline.importance_class, paths);
    eligible_count = tp_scope_publication_paths(t, conn, &obj->route_policy,
                                                paths, active_paths);
    if (eligible_count) {
      source_profile = *profile;
      source_profile.proactive_fec = false;
      profile = &source_profile;
      plan->credit = (publication_credit_t){0};
      source_only = true;
      required_row = remaining_row;
      required_wire_bytes = QLINQ_WIRE_FEC_HEADER_SIZE + remaining_row;
    }
  }
  if (eligible_count == 0 && skip_prefix == plan->data_symbols &&
      (!retained_total || retained_total == plan->data_symbols)) {
    plan->path_count = 0;
    plan->total_symbols = plan->data_symbols;
    return QLINQ_SEND_SENT;
  }
  if (active_paths == 0) {
    tp_note_full_datagram_queues(conn);
    return QLINQ_SEND_WOULD_BLOCK;
  }
  const size_t initial_active_paths = eligible_count;
  plan->multipath_candidate = initial_active_paths > 1;

  uint64_t deadline_now =
      meta->deadline.expires_at_ns ? transport_now_ns(t) : admission_now;
  fp_t horizon = scope_publication_deadline(
      conn, &obj->route_policy, plan, deadline_now, &active_paths,
      &eligible_count, estimate_symbol_size, required_wire_bytes);
  if (horizon <= 0 || active_paths == 0)
    return QLINQ_SEND_WOULD_BLOCK;
  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  if (profile->fec_rateless) {
    /* use ewma snap-to-zero loss for rateless tracks so proactive parity
     * returns to zero quickly after transient loss bursts */
    for (size_t i = 0; i < active_paths; i++) {
      transport_conn_path_t *path = transport_conn_slot_for_native(
          conn, paths[i].physical, paths[i].quic);
      if (path && !path->state_overridden && path->measurement.initialized &&
          path->measurement.quic_path == paths[i].quic) {
        fp_t ewma_p = transport_path_ewma_loss(&path->measurement);
        paths[i].sample.p = ewma_p;
        paths[i].state.p_ewma = ewma_p;
      }
    }
  }
  size_t max_total = publication_symbol_limit(plan, active_paths, source_only);
  plan->multipath_budget = eligible_count > 1;
  if (t->has_scheduler_ops &&
      transport_scheduler_supports_track(
          &t->scheduler_ops, transport_track_delivery(obj->track_id.flags))) {
    bool use_default = false;
    qlinq_send_result_t result = plan_datagrams_external(
        t, conn, obj, profile, plan, retained_total, max_total, horizon,
        admission_now, active_paths, required_row ? required_row : symbol_size,
        subscription, &use_default);
    if (!use_default) {
      if (result == QLINQ_SEND_SENT) {
        if (plan->total_symbols > max_total ||
            skip_prefix > plan->total_symbols)
          return QLINQ_SEND_WOULD_BLOCK;
        plan->trimmed_parity_size =
            max_row < symbol_size &&
                    transport_can_trim_rs_parity(conn->peer_capabilities,
                                                 &obj->track_id,
                                                 (uint16_t)plan->total_symbols)
                ? max_row
                : 0;
      }
      return result;
    }
    if (meta->deadline.expires_at_ns) {
      deadline_now = transport_sample_now_ns(t);
      horizon = scope_publication_deadline(
          conn, &obj->route_policy, plan, deadline_now, &active_paths,
          &eligible_count, estimate_symbol_size, required_wire_bytes);
      if (horizon <= 0)
        return QLINQ_SEND_WOULD_BLOCK;
      max_total = publication_symbol_limit(plan, active_paths, source_only);
    }
  }
  active_paths = tp_keep_selected_paths(paths, active_paths);
  if (!active_paths)
    return QLINQ_SEND_WOULD_BLOCK;
  bool has_priority_tiers =
      active_paths > 1 && tp_sort_paths_by_priority(t, paths, active_paths);
  transport_publication_path_t all_sorted_paths[TRANSPORT_POLICY_PATHS];
  size_t total_sorted_paths = active_paths;
  size_t tier_end = active_paths;
  if (has_priority_tiers) {
    memcpy(all_sorted_paths, paths, active_paths * sizeof(all_sorted_paths[0]));
    uint32_t first_prio = tp_publication_path_priority(t, &paths[0]);
    tier_end = 1;
    while (tier_end < total_sorted_paths &&
           tp_publication_path_priority(t, &paths[tier_end]) == first_prio)
      tier_end++;
    active_paths = tier_end;
  }
  plan->multipath_budget = active_paths > 1;
  /* fast path: single-symbol plain datagram on one unconstrained path */
  if (!use_fec && data_symbols == 1 && !group && total_sorted_paths == 1 &&
      horizon == FP_MAX && skip_prefix == 0 && !retained_total &&
      !t->log_callback && paths[0].state.b_ewma > 0 &&
      paths[0].state.p_ewma < FP_ONE &&
      FP_MUL(paths[0].state.b_ewma, FP_ONE - paths[0].state.p_ewma) > 0 &&
      paths[0].state.l_ewma < FP_MAX) {
    /* a full native queue or uplink rate limiter remains retryable */
    if (paths[0].available == 0)
      return QLINQ_SEND_WOULD_BLOCK;
    plan->schedule = (transport_schedule_t){0};
    plan->schedule.paths[0].m = 1;
    plan->schedule.paths[0].x = 1;
    plan->total_symbols = 1;
    plan->path_count = 1;
    if (t->has_scheduler_ops && !plan->work_id)
      plan->work_id = transport_next_work_id(t);
    return QLINQ_SEND_SENT;
  }
  for (;;) {
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t capacities[TRANSPORT_POLICY_PATHS];
    size_t max_caps[TRANSPORT_POLICY_PATHS];
    double cong_levels[TRANSPORT_POLICY_PATHS];
    tp_build_path_states_and_caps(conn, paths, active_paths, horizon,
                                  admission_now, plan->multipath_budget, states,
                                  capacities, max_caps);
    for (size_t i = 0; i < active_paths; i++) {
      const transport_conn_path_t *cslot = transport_conn_slot_for_native(
          conn, paths[i].physical, paths[i].quic);
      cong_levels[i] =
          (cslot && !cslot->state_overridden &&
           cslot->measurement.initialized &&
           cslot->measurement.quic_path == paths[i].quic)
              ? transport_path_congestion_level(&cslot->measurement)
              : 0.0;
    }
    transport_regime_context_t regime;
    build_regime_context(t, conn, &obj->track_id, profile, paths, active_paths,
                         data_symbols, group != NULL,
                         meta->deadline.expires_at_ns, deadline_now, &regime);
    publication_credit_t iter_credit = plan->credit;
    if (!retained_total && transport_policy_proactive_suppressed(
                               profile, states, capacities, active_paths,
                               data_symbols, max_total, &regime)) {
      iter_credit = (publication_credit_t){0};
    }
    if (profile == &source_profile && !source_profile.proactive_fec)
      max_total = data_symbols;
    size_t parity_cap = SIZE_MAX;
    if (use_fec && active_paths == 1 && horizon != FP_MAX &&
        !transport_conn_slot_for_native(conn, paths[0].physical, paths[0].quic)
             ->state_overridden)
      parity_cap = single_path_feasible_parity_cap(
          conn, paths, states,
          required_row ? required_row : estimate_symbol_size,
          data_symbols > skip_prefix ? data_symbols - skip_prefix : 0, horizon);
    fp_t parity_horizon = parity_cap < SIZE_MAX ? FP_MAX : horizon;
    size_t next_rr = conn->round_robin_path;
    if (!transport_policy_build_schedule_ex(
            profile, states, NULL, active_paths, data_symbols, max_total,
            obj->priority, FP_MAX, &regime, &next_rr, &plan->schedule) ||
        !adjust_publication_parity(profile, data_symbols, max_total,
                                   active_paths, NULL, parity_horizon,
                                   parity_cap, retained_total, &iter_credit,
                                   cong_levels, &plan->schedule)) {
      if (has_priority_tiers && tier_end < total_sorted_paths) {
        uint32_t next_prio =
            tp_publication_path_priority(t, &all_sorted_paths[tier_end]);
        while (tier_end < total_sorted_paths &&
               tp_publication_path_priority(t, &all_sorted_paths[tier_end]) ==
                   next_prio)
          tier_end++;
        memcpy(paths, all_sorted_paths, tier_end * sizeof(paths[0]));
        active_paths = tier_end;
        plan->multipath_budget = active_paths > 1;
        continue;
      }
      return QLINQ_SEND_FAILED;
    }

    /* if unconstrained parity exceeds the connection's full empty-queue path
     * ceiling (for example, when loss rises before resuming a video subblock),
     * cap proactive parity to empty-queue hardware capacities while still
     * checking live queue availability below */
    if (!retained_total && active_paths == initial_active_paths &&
        active_paths <= TRANSPORT_POLICY_PATHS) {
      bool over_hw_queue = false;
      for (size_t i = 0; i < active_paths; i++) {
        if (plan->schedule.paths[i].x > max_caps[i]) {
          over_hw_queue = true;
          break;
        }
      }
      if (over_hw_queue && !tp_conn_has_queue_full_send_path(t, conn)) {
        transport_schedule_t hw_sched;
        size_t hw_rr = conn->round_robin_path;
        if (transport_policy_build_schedule_ex(
                profile, states, max_caps, active_paths, data_symbols,
                max_total, obj->priority, FP_MAX, &regime, &hw_rr, &hw_sched) &&
            adjust_publication_parity(profile, data_symbols, max_total,
                                      active_paths, max_caps, parity_horizon,
                                      parity_cap, 0, &iter_credit, cong_levels,
                                      &hw_sched)) {
          plan->schedule = hw_sched;
          next_rr = hw_rr;
        }
      }
    }

    if (!trim_schedule_prefix(&plan->schedule, active_paths, skip_prefix))
      return QLINQ_SEND_FAILED;

    if (has_priority_tiers && active_paths > 1)
      tp_shift_schedule_to_preferred(t, paths, capacities, active_paths,
                                     horizon, &plan->schedule);

    size_t blocked = active_paths;
    for (size_t i = 0; i < active_paths; i++) {
      size_t symbols = plan->schedule.paths[i].x;
      if (symbols == 0)
        continue;
      const transport_conn_path_t *slot = transport_conn_slot_for_native(
          conn, paths[i].physical, paths[i].quic);
      if (!slot->state_overridden && symbols <= paths[i].available &&
          symbols > capacities[i]) {
        /* admit one whole allocation once prior debt is repaid */
        size_t burst = transport_path_budget_burst(slot->budget.rate);
        if (burst < symbols)
          burst = symbols;
        note_admission_retry(conn, slot, burst, symbols, admission_now);
        t->stats.ep.publish_blocked_path_budget++;
      } else if (paths[i].available != 0 && symbols > paths[i].available) {
        note_queue_block(t, path_cwnd_full(conn, paths[i].quic));
      }
      bool over_deadline = false;
      if (horizon != FP_MAX && symbols) {
        bool capped =
            transport_socket_uplink_policy(t, &t->sockets[paths[i].physical])
                .max_bytes_per_second > 0;
        if (capped) {
          size_t row_bytes = required_row        ? required_row
                             : max_row           ? max_row
                             : plan->symbol_size ? plan->symbol_size
                                                 : estimate_symbol_size;
          size_t wire_sym = row_bytes + QLINQ_WIRE_FEC_HEADER_SIZE +
                            QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
          if (wire_sym < 64U)
            wire_sym = 64U;
          size_t rate_avail = transport_egress_rate_available(
              &t->sockets[paths[i].physical].egress, admission_now);
          size_t other_queued = uplink_other_queued_bytes(
              t, conn, paths[i].physical,
              t->sockets[paths[i].physical].uplink_id);
          rate_avail =
              rate_avail > other_queued ? rate_avail - other_queued : 0;
          size_t burst_pkts = rate_avail / wire_sym;
          const path_t *sp = &plan->schedule.paths[i];
          /* packets already queued/staged ahead consume burst credit first */
          size_t total_syms = sp->q + symbols;
          size_t paced_syms =
              total_syms > burst_pkts ? total_syms - burst_pkts : 0;
          fp_t finish = sp->l;
          if (paced_syms) {
            finish =
                (sp->b <= 0 || sp->p >= FP_ONE)
                    ? FP_MAX
                    : FP_ADD(sp->l, FP_DIV(FP_FROM_INT(paced_syms), sp->b));
          }
          /* even when burst credit covers the object, account for physical
           * link serialization time */
          fp_t phys_b = paths[i].physical_b > 0 ? paths[i].physical_b : sp->b;
          fp_t phys_finish =
              (phys_b <= 0 || sp->p >= FP_ONE)
                  ? FP_MAX
                  : FP_ADD(sp->l, FP_DIV(FP_FROM_INT(total_syms), phys_b));
          if (phys_finish > finish)
            finish = phys_finish;
          over_deadline = finish > horizon;
        } else if (parity_cap == SIZE_MAX) {
          over_deadline = tp_schedule_path_finish(&plan->schedule.paths[i],
                                                  symbols) > horizon;
        } else if (paths[i].available < max_caps[i]) {
          size_t can_send = single_path_feasible_parity_cap(
              conn, &paths[i], &states[i],
              required_row ? required_row : estimate_symbol_size, 0, horizon);
          over_deadline = symbols > can_send;
        } else {
          /* send systematic rows into an empty native queue while CWND grows;
           * parity allocation above already reserves their space */
          over_deadline = plan->schedule.paths[i].l >= horizon;
        }
      }
      if (symbols > capacities[i] || over_deadline) {
        blocked = i;
        break;
      }
    }
    if (blocked == active_paths) {
      plan->credit = iter_credit;
      conn->round_robin_path = next_rr;
      break;
    }
    if (active_paths >= 1 &&
        (active_paths > 1 || (skip_prefix > 0 && !retained_total)) &&
        (capacities[blocked] > 0 || horizon != FP_MAX ||
         skip_prefix == data_symbols) &&
        active_paths <= TRANSPORT_POLICY_PATHS) {
      transport_schedule_t constrained;
      size_t constrained_rr = conn->round_robin_path;
      uint32_t fatal_reasons = tp_schedule_fatal_reasons(horizon);
      if (transport_policy_build_schedule_ex(
              profile, states, capacities, active_paths, data_symbols,
              max_total, obj->priority, horizon, &regime, &constrained_rr,
              &constrained) &&
          (constrained.reasons & fatal_reasons) == 0 &&
          adjust_publication_parity(profile, data_symbols, max_total,
                                    active_paths, capacities, parity_horizon,
                                    parity_cap, retained_total, &iter_credit,
                                    cong_levels, &constrained) &&
          trim_schedule_prefix(&constrained, active_paths, skip_prefix)) {
        if (has_priority_tiers && active_paths > 1)
          tp_shift_schedule_to_preferred(t, paths, capacities, active_paths,
                                         horizon, &constrained);
        plan->credit = iter_credit;
        plan->schedule = constrained;
        conn->round_robin_path = constrained_rr;
        break;
      }
    }
    if (has_priority_tiers && tier_end < total_sorted_paths) {
      /* spill over to the next priority tier */
      uint32_t next_prio =
          tp_publication_path_priority(t, &all_sorted_paths[tier_end]);
      while (tier_end < total_sorted_paths &&
             tp_publication_path_priority(t, &all_sorted_paths[tier_end]) ==
                 next_prio)
        tier_end++;
      memcpy(paths, all_sorted_paths, tier_end * sizeof(paths[0]));
      active_paths = tier_end;
      plan->multipath_budget = active_paths > 1;
      continue;
    }
    if (--active_paths == 0) {
      if (horizon != FP_MAX &&
          capacities[blocked] >= plan->schedule.paths[blocked].x) {
        if (t->publication_attempt) {
          t->publication_attempt->recipient_terminal = true;
        }
        t->stats.ep.publish_expired_before_wire++;
      }
      return QLINQ_SEND_WOULD_BLOCK;
    }
    for (size_t i = blocked; i < active_paths; i++)
      paths[i] = paths[i + 1];
  }

  pin_publication(t, conn, obj, profile, group, plan, active_paths,
                  retained_total, max_total, horizon, admission_now,
                  deadline_now);
  if (t->log_callback) {
    for (size_t i = 0; i < active_paths; i++) {
      const path_t *raw = &paths[i].sample, *used = &plan->schedule.paths[i];
      transport_log(
          t, QLINQ_LOG_DEBUG, "scheduler", conn->id, paths[i].physical,
          "group=%" PRIu64 " object=%" PRIu64
          " mode=%s source=%s symbol_bytes=%zu "
          "raw_b_pps=%.3f raw_l_ms=%.3f raw_loss=%.5f raw_q=%zu "
          "b_pps=%.3f l_ms=%.3f loss=%.5f q=%zu data=%zu total=%zu",
          obj->group_id, obj->object_id,
          !use_fec           ? "completion"
          : data_symbols > 1 ? "greedy"
                             : "round_robin",
          transport_conn_slot_for_native(conn, paths[i].physical, paths[i].quic)
                  ->state_overridden
              ? "override"
              : (paths[i].rate_known ? "cwnd_rtt" : "default"),
          estimate_symbol_size, (double)FP_TO_FLOAT(raw->b),
          (double)FP_TO_FLOAT(raw->l) * 1000, (double)FP_TO_FLOAT(raw->p),
          raw->q, (double)FP_TO_FLOAT(used->b),
          (double)FP_TO_FLOAT(used->l) * 1000, (double)FP_TO_FLOAT(used->p),
          used->q, use_fec && data_symbols > 1 ? used->m : used->x, used->x);
    }
  }

  size_t parity_symbols = plan->schedule.parity_symbols;
  size_t total_symbols = data_symbols + parity_symbols;
  if (total_symbols > QLINQ_FEC_MAX_TOTAL_SYMBOLS || total_symbols > UINT16_MAX)
    return QLINQ_SEND_INVALID;
  size_t allocated = 0;
  for (size_t i = 0; i < active_paths; i++)
    allocated += plan->schedule.paths[i].x;
  if (allocated + skip_prefix != total_symbols)
    return QLINQ_SEND_FAILED;
  plan->trimmed_parity_size =
      max_row < symbol_size && transport_can_trim_rs_parity(
                                   conn->peer_capabilities, &obj->track_id,
                                   (uint16_t)total_symbols)
          ? max_row
          : 0;
  plan->path_count = active_paths;
  plan->total_symbols = total_symbols;
  if (t->has_scheduler_ops && !plan->work_id)
    plan->work_id = transport_next_work_id(t);
  return QLINQ_SEND_SENT;
}

static bool encode_symbols(transport_t *t, const moq_object_t *obj,
                           const transport_track_profile_t *profile,
                           size_t symbol_size, size_t data_symbols,
                           size_t total_symbols,
                           publication_symbols_t *symbols) {
  size_t parity_symbols = total_symbols - data_symbols;
  uint8_t **data_blocks =
      transport_arena_alloc(&t->arena, data_symbols * sizeof(*data_blocks));
  uint8_t **parity_blocks =
      transport_arena_alloc(&t->arena, parity_symbols * sizeof(*parity_blocks));
  if (!data_blocks || (parity_symbols > 0 && !parity_blocks))
    return false;

  for (size_t i = 0; i < data_symbols; i++) {
    size_t offset = i * symbol_size;
    size_t chunk = offset < obj->size ? obj->size - offset : 0;
    if (chunk >= symbol_size) {
      data_blocks[i] = (uint8_t *)obj->data + offset;
    } else {
      data_blocks[i] = transport_arena_alloc(&t->arena, symbol_size);
      if (!data_blocks[i])
        return false;
      if (chunk > 0)
        memcpy(data_blocks[i], obj->data + offset, chunk);
      memset(data_blocks[i] + chunk, 0, symbol_size - chunk);
    }
  }

  for (size_t i = 0; i < parity_symbols; i++) {
    parity_blocks[i] = transport_arena_alloc(&t->arena, symbol_size);
    if (!parity_blocks[i])
      return false;
  }

  if (parity_symbols > 0) {
    fec_type_t fec_type = fec_select_type(profile->fec_rateless, total_symbols);
    fec_t *fec = transport_fec_cache_get(&t->fec_cache, fec_type, data_symbols,
                                         parity_symbols, symbol_size);
    if (!fec ||
        !fec_encode(fec, (const uint8_t *const *)data_blocks, parity_blocks))
      return false;
  }
  symbols->data = data_blocks;
  symbols->parity = parity_blocks;
  return true;
}

static bool ensure_encoded_symbols(transport_t *t, const moq_object_t *obj,
                                   const transport_track_profile_t *profile,
                                   size_t symbol_size, size_t data_symbols,
                                   size_t total_symbols,
                                   publication_symbols_t *cached,
                                   size_t *cached_total_symbols) {
  bool can_reuse =
      *cached_total_symbols != 0 &&
      (*cached_total_symbols == total_symbols ||
       (profile->fec_rateless && *cached_total_symbols >= total_symbols));
  if (can_reuse)
    return true;
  transport_arena_reset(&t->arena);
  if (!encode_symbols(t, obj, profile, symbol_size, data_symbols, total_symbols,
                      cached)) {
    *cached_total_symbols = 0;
    return false;
  }
  *cached_total_symbols = total_symbols;
  return true;
}

void tp_count_publication_symbol(transport_t *t, bool source,
                                 size_t payload_size, size_t header_size) {
  if (source) {
    t->stats.ep.proactive_source_symbols_sent++;
    t->stats.ep.proactive_source_bytes_sent += payload_size;
  } else {
    t->stats.ep.proactive_parity_symbols_sent++;
    t->stats.ep.proactive_parity_bytes_sent += payload_size;
  }
  t->stats.ep.datagram_framing_bytes_sent += header_size;
}

/* Unicast and Flexicast encode the same closed block; the selected path and
 * subscriber alias are set by each transport before writing its symbol. */
static size_t write_publication_symbol(uint64_t send_now_ns, uint8_t *packet,
                                       size_t capacity,
                                       qlinq_wire_fec_header_t header,
                                       const moq_object_t *obj,
                                       const publication_symbols_t *symbols,
                                       const publication_frame_meta_t *meta,
                                       size_t *header_size) {
  header = publication_header(header, obj, meta, send_now_ns);
  bool source = header.symbol_index < header.data_symbols;
  const uint8_t *symbol =
      source ? symbols->data[header.symbol_index]
             : symbols->parity[header.symbol_index - header.data_symbols];
  return qlinq_wire_write_fec_symbol_ex(packet, capacity, header, symbol,
                                        header_size);
}

static transport_deadline_meta_t
publication_row_meta(transport_deadline_meta_t meta, bool is_parity) {
  meta.is_parity = is_parity;
  meta.evictable |= is_parity;
  return meta;
}

static size_t publication_row_path(const publication_plan_t *plan,
                                   size_t symbol) {
  if (!plan->separate_row_allocations)
    return transport_path_select_physical(
        plan->schedule.paths, plan->path_count, symbol - plan->skip_prefix);
  /* The custom callback plans the full block, including any rows already
   * sent. Systematic and parity indices each use their own per-path counts. */
  bool source = symbol < plan->data_symbols;
  size_t offset = source ? symbol : symbol - plan->data_symbols;
  for (size_t i = 0; i < plan->path_count; ++i) {
    const path_t *path = &plan->schedule.paths[i];
    size_t count = source ? path->m : path->x - path->m;
    if (offset < count)
      return i;
    offset -= count;
  }
  return SIZE_MAX;
}

static qlinq_send_result_t
enqueue_symbols(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
                const publication_plan_t *plan,
                const publication_symbols_t *symbols,
                const publication_frame_meta_t *meta,
                const transport_pending_group_t *group, size_t *emitted_parity,
                uint64_t now_ns) {
  size_t symbol_size = plan->symbol_size;
  size_t data_symbols = plan->data_symbols;
  size_t total_symbols = plan->total_symbols;
  size_t skip_prefix = plan->skip_prefix;
  size_t active_paths = plan->path_count;
  const transport_publication_path_t *paths = plan->paths;
  if (skip_prefix >= total_symbols)
    return QLINQ_SEND_SENT;
  uint64_t sub_id = 0;
  if (transport_subscriptions_find_id(&conn->send_subscriptions, &obj->track_id,
                                      &sub_id) != 0)
    return QLINQ_SEND_NO_SUBSCRIBERS;

  size_t packet_capacity = QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size;
  uint8_t *pkt_buf = transport_arena_alloc(&t->arena, packet_capacity);
  if (!pkt_buf)
    return QLINQ_SEND_FAILED;

  qlinq_wire_fec_header_t header = {.sub_id = sub_id,
                                    .total_symbols = (uint16_t)total_symbols,
                                    .data_symbols = (uint16_t)data_symbols,
                                    .symbol_size = (uint16_t)symbol_size};
  header.wire_payload_size = plan->trimmed_parity_size;
  *emitted_parity = skip_prefix > data_symbols ? skip_prefix - data_symbols : 0;
  size_t queued = 0, queued_bytes = 0;
  uint32_t uplink_mask = 0;
  uint64_t send_now_ns =
      meta->deadline.expires_at_ns ? transport_now_ns(t) : now_ns;
  qlinq_send_result_t status = QLINQ_SEND_SENT;
  for (size_t s = skip_prefix; s < total_symbols; s++) {
    size_t scheduled = publication_row_path(plan, s);
    if (scheduled >= active_paths) {
      status = queued ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      break;
    }
    size_t mapped = paths[scheduled].quic;
    if (mapped > UINT8_MAX) {
      status = queued ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      break;
    }
    header.path_id = (uint8_t)mapped;
    header.symbol_index = (uint16_t)s;
    size_t width;
    size_t pkt_len =
        write_publication_symbol(send_now_ns, pkt_buf, packet_capacity, header,
                                 obj, symbols, meta, &width);
    if (!pkt_len) {
      status = queued ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      break;
    }
    if (!tp_queue_fec_symbol(
            t, conn, &paths[scheduled], pkt_buf, pkt_len, plan->work_id,
            &obj->route_policy,
            publication_row_meta(meta->deadline, s >= data_symbols),
            s < data_symbols, pkt_len - width, plan->multipath_budget)) {
      note_queue_block(t, path_cwnd_full(conn, mapped));
      if (group && queued > 0)
        conn->fec_blocks_total_planned[group - t->pending_groups] =
            (uint16_t)total_symbols;
      status = (queued > 0 || skip_prefix > 0) ? QLINQ_SEND_PARTIAL
                                               : QLINQ_SEND_WOULD_BLOCK;
      break;
    }
    if (s >= data_symbols)
      *emitted_parity = s + 1U - data_symbols;
    if (group)
      conn->fec_blocks_symbols_sent[group - t->pending_groups] =
          (uint16_t)(s + 1U);
    queued++;
    queued_bytes += pkt_len;
    uint8_t uplink = t->sockets[paths[scheduled].physical].uplink_id;
    if (uplink < QLINQ_MAX_PATHS)
      uplink_mask |= UINT32_C(1) << uplink;
  }
  if (status == QLINQ_SEND_SENT && plan->multipath_candidate) {
    size_t used = 0;
    for (size_t i = 0; i < active_paths; ++i)
      used += plan->schedule.paths[i].x != 0;
    if (used > 1)
      t->stats.ep.multipath_striped_blocks++;
    else if (used == 1)
      t->stats.ep.multipath_pinned_blocks++;
  }
  if (plan->work_id && queued) {
    qlinq_scheduler_outcome_t outcome = {.kind =
                                             QLINQ_SCHEDULER_OUTCOME_COMMITTED,
                                         .work_id = plan->work_id,
                                         .peer_id = conn->id,
                                         .uplink_mask = uplink_mask,
                                         .tag = obj->route_policy.tag,
                                         .symbols = queued,
                                         .bytes = queued_bytes};
    transport_scheduler_emit_outcome(t, &outcome);
  }
  return status;
}

#if QUICLY_HAVE_FLEXICAST
bool tp_flexicast_flow_matches_meta(const transport_t *t,
                                    const transport_flexicast_flow_t *flow,
                                    const moq_track_id_t *track,
                                    const publication_frame_meta_t *meta) {
  if (!meta || meta->subblock_cohort_id == 0)
    return true;
  for (size_t i = 0; i < flow->member_count; i++) {
    const transport_flexicast_member_t *m = &flow->members[i];
    if (m->listening &&
        transport_publish_recipient_eligible(t, m->conn, track) &&
        !tp_recipient_eligible_for_meta(t, m->conn, track, meta))
      return false;
  }
  return true;
}

static bool flexicast_group_needs_admission(
    const transport_t *t, const transport_flexicast_flow_t *flow,
    const moq_track_id_t *track, const transport_pending_group_t *group) {
  for (size_t i = 0; i < flow->member_count; i++) {
    const transport_flexicast_member_t *member = &flow->members[i];
    if (member->listening &&
        transport_publish_recipient_eligible(t, member->conn, track) &&
        !member->conn->fec_groups_delivered[group - t->pending_groups])
      return true;
  }
  return false;
}

bool tp_collect_flexicast_cohort_state(
    const transport_t *t, const qlinq_fc_ops_t *fc,
    transport_flexicast_flow_t *flow, const moq_track_id_t *track_id,
    size_t symbol_size, fp_t horizon, bool include_live_queues,
    path_state_t *out_worst, fp_t *out_fastest_l) {
  path_state_t worst_state = {0};
  fp_t fastest_l = 0;
  bool initialized = false;
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_conn_t *member = flow->members[i].conn;
    if (!member || !flow->members[i].listening || !member->quic ||
        !transport_publish_recipient_eligible(t, member, track_id))
      continue;
    path_state_t best_member_state = {0};
    bool member_has_path = false;
    fp_t shared_loss = fc->member_loss_fp(flow, member->id);
    for (size_t physical = 0; physical < t->socket_count; physical++) {
      for (size_t mapped = 0; mapped < TRANSPORT_MAX_SEND_PATHS; mapped++) {
        quicly_path_stats_t stats;
        if (quicly_get_path_stats(member->quic, mapped, &stats) != 0 ||
            !quicly_is_path_available(member->quic, mapped) ||
            transport_conn_path_is_suspect(member, &stats) ||
            transport_socket_for_source(t, &stats.local.sa) != physical)
          continue;
        transport_conn_path_t *live =
            transport_conn_slot_for_native(member, physical, mapped);
        path_state_t state = live->state;
        if (!live->state_overridden) {
          size_t queued =
              include_live_queues
                  ? quicly_get_num_datagram_frames_path(member->quic, mapped)
                  : 0;
          size_t egress_bytes =
              include_live_queues ? t->sockets[physical].egress.bytes : 0;
          path_t sample = transport_path_estimate(
              &stats, queued, egress_bytes, symbol_size,
              transport_slot_relative_owd_fp(live, mapped, transport_now_ns(t),
                                             &stats));
          if (live->measurement.quic_path != mapped)
            memset(&state, 0, sizeof(state));
          transport_path_update_state(&state, &sample, false);
          if (!include_live_queues)
            state.q_ewma = 0;
          if (horizon != FP_MAX) {
            if (isfinite(stats.rtt.smoothed) && stats.rtt.smoothed > 0.0f) {
              uint64_t owd_us = 0;
              transport_conn_path_latency_us(t, member, physical, mapped,
                                             &stats, &owd_us, NULL, NULL);
              fp_t owd_fp = transport_policy_horizon_from_us(owd_us);
              state.l_ewma = owd_fp == FP_MAX ? sample.l : owd_fp;
            } else {
              state.l_ewma = 0;
            }
          }
        }
        if (horizon != FP_MAX && state.l_ewma >= horizon)
          continue;
        if (shared_loss > state.p_ewma)
          state.p_ewma = shared_loss;
        if (!member_has_path || state.p_ewma < best_member_state.p_ewma ||
            (state.p_ewma == best_member_state.p_ewma &&
             state.b_ewma > best_member_state.b_ewma)) {
          best_member_state = state;
          member_has_path = true;
        }
      }
    }
    if (!member_has_path)
      continue;
    if (!initialized) {
      worst_state = best_member_state;
      fastest_l = best_member_state.l_ewma;
      initialized = true;
    } else {
      if (best_member_state.p_ewma > worst_state.p_ewma)
        worst_state.p_ewma = best_member_state.p_ewma;
      if (best_member_state.b_ewma < worst_state.b_ewma)
        worst_state.b_ewma = best_member_state.b_ewma;
      if (best_member_state.l_ewma > worst_state.l_ewma)
        worst_state.l_ewma = best_member_state.l_ewma;
      if (best_member_state.l_ewma < fastest_l)
        fastest_l = best_member_state.l_ewma;
      if (include_live_queues && best_member_state.q_ewma > worst_state.q_ewma)
        worst_state.q_ewma = best_member_state.q_ewma;
    }
  }
  if (!initialized)
    return false;
  if (out_worst)
    *out_worst = worst_state;
  if (out_fastest_l)
    *out_fastest_l = fastest_l;
  return true;
}

qlinq_send_result_t tp_publish_datagram_to_flexicast(
    transport_t *t, transport_flexicast_flow_t *flow, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t data_symbols, publication_symbols_t *cached,
    size_t *cached_total_symbols, uint16_t *sent_total_symbols,
    const publication_frame_meta_t *meta,
    const transport_pending_group_t *group, bool *deadline_rejected) {
  if (deadline_rejected)
    *deadline_rejected = false;
  /* A blocked independent subscriber can keep a group pending after the
   * entire listening cohort accepted it, including packets still paced. */
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (!fc || flow->listening_count == 0 ||
      (group &&
       !flexicast_group_needs_admission(t, flow, &obj->track_id, group)))
    return QLINQ_SEND_NO_SUBSCRIBERS;
  size_t parity_symbols = 0;
  bool scheduled = false;
  uint16_t retained_total = 0;
  const sent_object_cache_t *retained =
      (profile->reactive_repair || profile->checkpoint_recovery)
          ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                      obj->group_id, obj->object_id)
          : NULL;
  if (profile->reactive_repair && !profile->fec_rateless) {
    for (size_t i = 0; i < flow->member_count; i++) {
      const transport_conn_t *member = flow->members[i].conn;
      if (!member || !flow->members[i].listening)
        continue;
      uint16_t total = transport_sent_recipient_total(retained, member->id);
      /* different previous unicast geometries cannot share a fixed codeword */
      if (total && retained_total && total != retained_total)
        return QLINQ_SEND_NO_SUBSCRIBERS;
      if (total)
        retained_total = total;
    }
  }
  uint32_t cohort_caps = UINT32_MAX;
  for (size_t i = 0; i < flow->member_count; i++)
    if (flow->members[i].listening)
      cohort_caps &=
          flow->members[i].conn ? flow->members[i].conn->peer_capabilities : 0;
  uint16_t max_row = tp_longest_row(meta, 0, data_symbols);
  uint16_t credit_trim =
      max_row < symbol_size && transport_can_trim_rs_parity(
                                   cohort_caps, &obj->track_id,
                                   (uint16_t)QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
          ? max_row
          : 0;
  publication_credit_t credit = prepare_parity_credit(
      &flow->parity_credit, obj, profile, data_symbols, symbol_size,
      credit_trim, meta, retained_total, 0, 0);
  fp_t horizon = transport_policy_remaining_horizon_ns(
      meta->deadline.expires_at_ns, transport_now_ns(t),
      QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0) {
    if (deadline_rejected)
      *deadline_rejected = true;
    if (t->publication_attempt) {
      t->publication_attempt->recipient_terminal = true;
    }
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }

  path_state_t worst_state = {0};
  fp_t fastest_l = 0;
  bool worst_initialized = false;
  if (!profile->proactive_fec && horizon == FP_MAX) {
    for (size_t i = 0; i < flow->member_count && !scheduled; i++) {
      transport_conn_t *member = flow->members[i].conn;
      if (!member || !flow->members[i].listening || !member->quic ||
          !transport_publish_recipient_eligible(t, member, &obj->track_id))
        continue;
      for (size_t physical = 0; physical < t->socket_count; physical++) {
        quicly_path_stats_t stats;
        size_t mapped = transport_path_get_eligible_by_local(
            member->quic, &t->sockets[physical].local_addr, &stats);
        if (mapped < TRANSPORT_MAX_QUIC_PATHS &&
            quicly_is_path_available(member->quic, mapped)) {
          scheduled = true;
          break;
        }
      }
    }
  } else {
    worst_initialized = tp_collect_flexicast_cohort_state(
        t, fc, flow, &obj->track_id, symbol_size, horizon, true, &worst_state,
        &fastest_l);
    scheduled = worst_initialized;
  }
  if (!scheduled) {
    if (horizon != FP_MAX) {
      if (deadline_rejected)
        *deadline_rejected = true;
      if (t->publication_attempt) {
        t->publication_attempt->recipient_terminal = true;
      }
      t->stats.ep.publish_expired_before_wire++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
    return QLINQ_SEND_NO_SUBSCRIBERS;
  }
  uint64_t now_ns = transport_now_ns(t);
  transport_regime_context_t regime = {
      .has_deadline = meta->deadline.expires_at_ns != 0,
      .remaining_budget_us =
          meta->deadline.expires_at_ns > now_ns
              ? (meta->deadline.expires_at_ns - now_ns) / 1000U
              : 0,
      .decode_margin_us = QLINQ_DEADLINE_DECODE_MARGIN_US};
  if ((profile->proactive_fec || regime.has_deadline) && worst_initialized) {
    transport_schedule_t cohort_schedule;
    size_t scratch_round_robin = 0;
    size_t fc_max_total =
        !retained_total && data_symbols <= QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY
            ? QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY
            : QLINQ_FEC_MAX_TOTAL_SYMBOLS;
    if (!transport_policy_build_schedule_ex(
            profile, &worst_state, NULL, 1, data_symbols, fc_max_total,
            obj->priority, FP_MAX, &regime, &scratch_round_robin,
            &cohort_schedule) ||
        !adjust_publication_parity(profile, data_symbols, fc_max_total, 1, NULL,
                                   horizon, SIZE_MAX, retained_total, &credit,
                                   NULL, &cohort_schedule))
      return QLINQ_SEND_FAILED;
    parity_symbols = cohort_schedule.parity_symbols;
  }

  size_t total_symbols =
      retained_total ? retained_total : data_symbols + parity_symbols;
  if (total_symbols > QLINQ_FEC_MAX_TOTAL_SYMBOLS || total_symbols > UINT16_MAX)
    return QLINQ_SEND_INVALID;
  if (sent_total_symbols)
    *sent_total_symbols = (uint16_t)total_symbols;
  uint16_t trimmed = max_row < symbol_size && transport_can_trim_rs_parity(
                                                  cohort_caps, &obj->track_id,
                                                  (uint16_t)total_symbols)
                         ? max_row
                         : 0;
  size_t wire_row = (total_symbols == data_symbols && max_row)
                        ? max_row
                        : (trimmed ? trimmed : symbol_size);
  size_t packet_size = QLINQ_WIRE_FEC_HEADER_SIZE + wire_row;
  size_t protected_size = fc->datagram_size(flow, packet_size);
  if (protected_size == 0 || protected_size > t->limits.max_udp_payload_bytes)
    return QLINQ_SEND_INVALID;
  /* preserve per-publication backpressure bound and atomic object admission */
  if (total_symbols > QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY ||
      packet_size > SIZE_MAX / total_symbols ||
      !fc->can_queue(t, flow, total_symbols, packet_size * total_symbols)) {
    t->stats.flexicast_pacing_backpressure++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  if (packet_size > SIZE_MAX - protected_size ||
      !fc->reserve_queue_slots(flow, total_symbols,
                               packet_size + protected_size))
    return QLINQ_SEND_FAILED;

  if (!ensure_encoded_symbols(t, obj, profile, symbol_size, data_symbols,
                              total_symbols, cached, cached_total_symbols))
    return QLINQ_SEND_FAILED;

  uint8_t *packet = transport_arena_alloc(&t->arena, packet_size);
  if (!packet)
    return QLINQ_SEND_FAILED;

  qlinq_wire_fec_header_t header = {.total_symbols = (uint16_t)total_symbols,
                                    .data_symbols = (uint16_t)data_symbols,
                                    .symbol_size = (uint16_t)symbol_size};
  header.wire_payload_size = trimmed;
  size_t sent = 0;
  uint64_t send_now_ns =
      meta->deadline.expires_at_ns ? transport_now_ns(t) : now_ns;
  for (size_t s = 0; s < total_symbols; s++) {
    header.symbol_index = (uint16_t)s;
    size_t width;
    size_t encoded_size = write_publication_symbol(
        send_now_ns, packet, packet_size, header, obj, cached, meta, &width);
    if (!encoded_size ||
        !fc->enqueue_payload_deadline(
            t, flow, ptls_iovec_init(packet, encoded_size),
            publication_row_meta(meta->deadline, s >= data_symbols),
            fp_to_us(fastest_l) + QLINQ_DEADLINE_DECODE_MARGIN_US))
      break;
    tp_count_publication_symbol(t, s < data_symbols, encoded_size - width,
                                width);
    sent++;
  }
  /* drain once after enqueuing all symbols of the object */
  fc->drain_paced_payloads(t, flow);
  if (flow->data_queue.count != 0)
    t->stats.flexicast_pacing_delays++;
  if (sent)
    settle_parity_credit(credit, obj, total_symbols - data_symbols,
                         sent > data_symbols ? sent - data_symbols : 0);
  if (sent == total_symbols)
    return QLINQ_SEND_SENT;
  return sent > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
}
#endif /* QUICLY_HAVE_FLEXICAST */

qlinq_send_result_t tp_publish_datagram_to_conn(
    transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t estimate_symbol_size, size_t data_symbols, uint16_t retained_total,
    publication_symbols_t *cached, size_t *cached_total_symbols,
    uint16_t *sent_total_symbols, const publication_frame_meta_t *meta,
    const transport_pending_group_t *group, uint64_t now_ns) {
  publication_plan_t plan = {.symbol_size = symbol_size,
                             .estimate_symbol_size = estimate_symbol_size,
                             .data_symbols = data_symbols,
                             .deadline = &meta->deadline};
  qlinq_send_result_t result = plan_datagrams(
      t, conn, obj, profile, &plan, retained_total, meta, group, now_ns);
  if (result != QLINQ_SEND_SENT)
    return result;
  if (sent_total_symbols)
    *sent_total_symbols = (uint16_t)plan.total_symbols;
  if (plan.skip_prefix >= plan.total_symbols) {
    size_t parity = plan.total_symbols - data_symbols;
    settle_parity_credit(plan.credit, obj, parity, parity);
    conn->admission_retry_at_ns = 0;
    return QLINQ_SEND_SENT;
  }

  if (!ensure_encoded_symbols(t, obj, profile, symbol_size, data_symbols,
                              plan.total_symbols, cached, cached_total_symbols))
    return QLINQ_SEND_FAILED;
  size_t emitted_parity = 0;
  result = enqueue_symbols(t, conn, obj, &plan, cached, meta, group,
                           &emitted_parity, now_ns);
  if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) {
    size_t granted = plan.total_symbols - data_symbols;
    /* reserve parity when a partially admitted grouped codeword is frozen so
     * another route bucket cannot spend it */
    if (group && result == QLINQ_SEND_PARTIAL &&
        conn->fec_blocks_total_planned[group - t->pending_groups] != 0)
      emitted_parity = granted;
    settle_parity_credit(plan.credit, obj, granted, emitted_parity);
  }
  if (result == QLINQ_SEND_SENT)
    conn->admission_retry_at_ns = 0;
  return result;
}
