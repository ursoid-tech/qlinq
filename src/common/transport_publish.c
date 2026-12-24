#include "transport_publish.h"
#include "transport_scheduler.h"

#include "fec.h"
#include "portable_sockets.h"
#include "transport_fec_state.h"
#include "transport_policy_scheduler.h"
#include "transport_recovery.h"
#include "transport_stream.h"
#include "transport_subscriptions.h"
#include "transport_tracks.h"
#include "transport_wire.h"

#include "quicly/sendstate.h"

#include <inttypes.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  bool symbol_framed;
  transport_deadline_meta_t deadline;
  const uint16_t *row_lens;
  size_t row_stride;
  uint64_t subblock_cohort_id;
  uint16_t prev_block_k;
} publication_frame_meta_t;

static qlinq_send_result_t
publish_object_ex(transport_t *t, const moq_object_t *obj, size_t fec_limit,
                  const publication_frame_meta_t *meta,
                  transport_pending_group_t *group);

static qlinq_send_result_t publish_object(transport_t *t,
                                          const moq_object_t *obj,
                                          size_t fec_limit,
                                          transport_pending_group_t *group) {
  return publish_object_ex(t, obj, fec_limit, NULL, group);
}

/* Recovery membership must match the publication mode even while a peer is
 * closing and still owes acknowledgements for retained objects. */
static const track_subscription_t *
matching_send_subscription(const transport_conn_t *conn,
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
  return matching_send_subscription(conn, track) != NULL;
}

static bool recipient_eligible_for_meta(const transport_t *t,
                                        const transport_conn_t *conn,
                                        const moq_track_id_t *track,
                                        const publication_frame_meta_t *meta) {
  if (!transport_publish_recipient_eligible(t, conn, track))
    return false;
  if (meta && meta->subblock_cohort_id != 0) {
    const track_subscription_t *sub = matching_send_subscription(conn, track);
    if (!sub || sub->subblock_cohort_id != meta->subblock_cohort_id)
      return false;
  }
  return true;
}

/* A publication can become ineligible between group flushes. Preserve the
 * reason at the API boundary: callers otherwise cannot distinguish a missing
 * subscription from a connection that has begun closing. */
static void publish_log_no_recipients(transport_t *t,
                                      const moq_track_id_t *track) {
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

static bool publication_valid(transport_t *t, const moq_object_t *obj) {
  if (!transport_owner_ok(t) || !obj ||
      !transport_track_id_valid(&obj->track_id) ||
      obj->deadline_mode > QLINQ_DEADLINE_NONE ||
      !qlinq_route_policy_valid(&obj->route_policy) ||
      (obj->route_policy.enabled &&
       (t->flexicast_enabled || !t->drive_host.supports_egress_confinement)) ||
      (t->has_scheduler_ops &&
       !transport_scheduler_allows_delivery(
           &t->scheduler_ops, transport_track_delivery(obj->track_id.flags))) ||
      (obj->size > 0 && !obj->data))
    return false;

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

static size_t publication_fec_limit(const transport_t *t,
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
  uint64_t at = wait > UINT64_MAX - now_ns ? UINT64_MAX : now_ns + wait;
  if (conn->admission_retry_at_ns == 0 || at < conn->admission_retry_at_ns)
    conn->admission_retry_at_ns = at;
}

typedef struct {
  transport_parity_credit_t *account;
  uint64_t accrual, cost;
  size_t budget;
} publication_credit_t;

typedef struct {
  transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
  size_t path_count;
  transport_schedule_t schedule;
  size_t symbol_size, estimate_symbol_size, data_symbols, total_symbols;
  size_t skip_prefix;
  publication_credit_t credit;
  uint16_t trimmed_parity_size;
  bool multipath_budget, multipath_candidate, separate_row_allocations;
  uint64_t work_id;
  const transport_deadline_meta_t *deadline;
} publication_plan_t;

typedef struct {
  uint8_t **data, **parity;
} publication_symbols_t;

_Static_assert(TRANSPORT_POLICY_PATHS >= TRANSPORT_MAX_SEND_PATHS,
               "policy path capacity must cover send-capable QUIC paths");

size_t transport_publish_collect_native_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now, uint8_t importance_class,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  size_t active_paths = 0;
  bool use_probe_cap = t->socket_count > 1 || quicly_is_multipath(conn->quic);
  transport_path_mask_t native_seen = {0};
  uint64_t measure_now = transport_now_ms(t);
  transport_sched_refresh_paths(t, conn, measure_now, false);
  for (size_t physical = 0; physical < t->socket_count; physical++) {
    for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
      if (transport_path_mask_test(&native_seen, native))
        continue;
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
          !quicly_is_path_available(conn->quic, native) ||
          transport_path_is_suspect(&stats) ||
          transport_socket_for_source(t, &stats.local.sa) != physical)
        continue;
      size_t available = 0;
      size_t limit = transport_datagram_payload_limit_for_class(
          conn, native, importance_class, &available);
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
          path->owd_initialized && path->telemetry_path == mapped
              ? path->latest_owd_fp
              : 0;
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

/* Keep every route visible to a custom scheduler, with capacity only on paths
 * selected from this work's permissible native candidates. */
static size_t scope_publication_paths(transport_t *t, transport_conn_t *conn,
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

static size_t keep_selected_paths(transport_publication_path_t *paths,
                                  size_t count) {
  size_t kept = 0;
  for (size_t i = 0; i < count; ++i)
    if (paths[i].selected)
      paths[kept++] = paths[i];
  return kept;
}

static uint32_t
publication_path_priority(const transport_t *t,
                          const transport_publication_path_t *p) {
  return transport_socket_uplink_policy(t, &t->sockets[p->physical]).priority;
}

static bool sort_paths_by_priority(const transport_t *t,
                                   transport_publication_path_t *paths,
                                   size_t count) {
  bool distinct = false;
  for (size_t i = 1; i < count; i++) {
    transport_publication_path_t cur = paths[i];
    uint32_t cur_prio = publication_path_priority(t, &cur);
    if (cur_prio != publication_path_priority(t, &paths[0]))
      distinct = true;
    size_t j = i;
    while (j > 0 && publication_path_priority(t, &paths[j - 1]) > cur_prio) {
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
  scope_publication_paths(t, conn, NULL, paths, n);
  return keep_selected_paths(paths, n);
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

static fp_t schedule_path_finish(const path_t *path, size_t symbols) {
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
static void
shift_schedule_to_preferred(const transport_t *t,
                            const transport_publication_path_t *paths,
                            const size_t *capacities, size_t active_paths,
                            fp_t horizon, transport_schedule_t *schedule) {
  for (size_t hi = 0; hi < active_paths; hi++) {
    uint32_t hi_prio = publication_path_priority(t, &paths[hi]);
    path_t *dst = &schedule->paths[hi];
    if (dst->b <= 0 || dst->p >= FP_ONE)
      continue;
    for (size_t lo = active_paths; lo-- > hi + 1U;) {
      if (publication_path_priority(t, &paths[lo]) <= hi_prio)
        break;
      path_t *src = &schedule->paths[lo];
      while (src->x > 0 && dst->x < capacities[hi]) {
        if (horizon != FP_MAX &&
            schedule_path_finish(dst, dst->x + 1U) > horizon)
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
          schedule_path_finish(&schedule->paths[i], schedule->paths[i].x);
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
      fp_t finish =
          schedule_path_finish(&schedule->paths[i], schedule->paths[i].x + 1U);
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

static uint64_t
resolve_pending_group_expiry_ns(const transport_pending_group_t *g,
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

static transport_deadline_meta_t
group_deadline(const transport_pending_group_t *group,
               const transport_track_profile_t *profile) {
  uint64_t expiry = resolve_pending_group_expiry_ns(group, profile);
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

static void
classify_publication_source(transport_deadline_meta_t *deadline,
                            const moq_object_t *obj,
                            const transport_track_profile_t *profile) {
  deadline->importance_class = transport_classify_object_importance(
      &obj->track_id, obj->is_keyframe, obj->priority,
      profile->checkpoint_recovery, deadline->expires_at_ns,
      &deadline->evictable);
}

static uint64_t compute_origin_budget_us(uint64_t origin_time_ns,
                                         uint64_t inner_expires_ns,
                                         bool explicit_unlimited) {
  return qlinq_wire_budget_from_deadline(origin_time_ns, inner_expires_ns,
                                         explicit_unlimited);
}

static bool track_has_listening_flexicast(const transport_t *t,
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
      conn != NULL && (!track || !track_has_listening_flexicast(t, track));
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
static void note_full_datagram_queues(transport_conn_t *conn) {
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
        transport_path_is_suspect(&stats))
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

static bool conn_has_queue_full_send_path(const transport_t *t,
                                          const transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return false;
  for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, native) ||
        quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
        transport_path_is_suspect(&stats) ||
        transport_socket_for_source(t, &stats.local.sa) >= t->socket_count)
      continue;
    size_t max_frames = quicly_get_max_datagram_frames_path(conn->quic, native);
    if (max_frames > 0 &&
        quicly_get_num_datagram_frames_path(conn->quic, native) >= max_frames)
      return true;
  }
  return false;
}

static uint16_t longest_row(const publication_frame_meta_t *meta, size_t first,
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
  const track_subscription_t *sub = matching_send_subscription(conn, track);
  transport_subscription_state_t *state =
      sub ? transport_subscriptions_get_state(&conn->send_subscriptions,
                                              sub->alias)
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
                                        size_t open_prefix, bool compact) {
  if (!compact)
    return QLINQ_WIRE_FEC_HEADER_SIZE;
  qlinq_wire_fec_header_t h = publication_header(
      (qlinq_wire_fec_header_t){.compact = true,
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
    uint16_t retained_total, size_t open_prefix, bool compact) {
  const qlinq_effective_repair_policy_t *policy = &profile->policy;
  bool same = account && account->valid && account->last_gid == obj->group_id &&
              account->last_oid == obj->object_id;
  if (!account || !profile->fec_enabled || profile->fec_rateless ||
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
                                open_prefix, compact);
  uint64_t source_bytes = obj->size + k * parity_overhead;
  if (meta->symbol_framed) {
    source_bytes = 0;
    for (size_t i = 0; i < k; i++)
      source_bytes +=
          meta->row_lens[i] + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES +
          publication_credit_header(obj, meta, k, symbol_size, trimmed_size, i,
                                    open_prefix, compact);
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
        slot->true_rtt_us, slot->true_rtt_at_ns,
        transport_now_ns(conn->transport), &qst);
  }
  fp_t srtt_fp =
      srtt_us > 0 ? (fp_t)(((fp_wide_t)srtt_us * FP_ONE) / UINT64_C(1000000))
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
    fp_t floor_loss = transport_path_default_sample().p;
    for (size_t i = 0; i < active_paths; i++) {
      const path_t *path = &schedule->paths[i];
      if (!path->m)
        continue;
      fp_t loss = path->p > floor_loss ? path->p : floor_loss;
      size_t requested = transport_policy_estimate_parity(
          path->m, loss, profile->policy.proactive_confidence);
      if (requested != SIZE_MAX)
        demand += requested;
      if (caps && caps[i] > path->m)
        room += caps[i] - path->m;
    }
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
        schedule_path_finish(&schedule->paths[i], schedule->paths[i].x);
    if (path_finish > finish)
      finish = path_finish;
  }
  return finish;
}

#define PUBLICATION_PIN_TOLERANCE_FP FP_FROM_FLOAT(0.002f)

static bool publication_pin_eligible(const moq_track_id_t *track_id,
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
                            fp_t horizon, uint64_t now_ns) {
  if (count < 2)
    return;
  size_t incumbent = SIZE_MAX;
  if (group && conn->has_pinned_open_paths[group - t->pending_groups])
    incumbent = conn->pinned_open_quic_paths[group - t->pending_groups];
  if (!publication_pin_eligible(&obj->track_id, profile, plan->data_symbols,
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
    size_t capacity = transport_publish_path_capacity(conn, path, now_ns);
    if (!capacity)
      continue;
    transport_regime_context_t regime;
    build_regime_context(t, conn, &obj->track_id, profile, path, 1,
                         plan->data_symbols, group != NULL,
                         plan->deadline->expires_at_ns, now_ns, &regime);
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
        schedule_path_finish(&candidate.paths[0], candidate.paths[0].x);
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

static size_t filter_deadline_viable_paths(transport_conn_t *conn,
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

static void build_path_states_and_caps(
    transport_conn_t *conn, const transport_publication_path_t *paths,
    size_t path_count, fp_t horizon, uint64_t now_ns, bool multipath_budget,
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

static void charge_publication_path_budget(transport_conn_t *conn,
                                           size_t physical, size_t quic_path,
                                           bool multipath_budget) {
  if (!multipath_budget)
    return;
  transport_conn_path_t *slot =
      transport_conn_slot_for_native(conn, physical, quic_path);
  if (slot && !slot->state_overridden)
    transport_path_budget_charge(&slot->budget);
}

static size_t pin_open_schedule(transport_conn_t *conn,
                                const transport_publication_path_t *paths,
                                size_t path_count, transport_schedule_t *sched,
                                const size_t *capacities, size_t count,
                                size_t incumbent, fp_t horizon) {
  size_t best = SIZE_MAX;
  fp_t best_finish = FP_MAX;
  fp_t stripe_finish = schedule_finish(sched, path_count);
  for (size_t off = 0; off < path_count; ++off) {
    size_t i = (conn->round_robin_path + off) % path_count;
    fp_t finish = schedule_path_finish(&sched->paths[i], count);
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
    bool *use_default) {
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
          plan->deadline->expires_at_ns, admission_now),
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
    if (out_plan.retry_after_ms > 0) {
      uint64_t wait_ns = (uint64_t)out_plan.retry_after_ms * 1000000ULL;
      uint64_t at_ns = wait_ns > UINT64_MAX - admission_now
                           ? UINT64_MAX
                           : admission_now + wait_ns;
      if (conn->admission_retry_at_ns == 0 ||
          at_ns < conn->admission_retry_at_ns)
        conn->admission_retry_at_ns = at_ns;
    }
    return QLINQ_SEND_WOULD_BLOCK;
  }

  bool valid = res == QLINQ_SCHEDULER_COMMIT &&
               transport_scheduler_validate_datagram_plan(&t->scheduler_ops,
                                                          &input, &out_plan);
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
      if (schedule_path_finish(&p_i, alloc) > horizon) {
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

static qlinq_send_result_t
plan_datagrams(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
               const transport_track_profile_t *profile,
               publication_plan_t *plan, uint16_t retained_total,
               const publication_frame_meta_t *meta,
               const transport_pending_group_t *group) {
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
  uint16_t max_row = longest_row(meta, 0, data_symbols);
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
  plan->credit = prepare_parity_credit(
      connection_parity_credit(conn, &obj->track_id), obj, profile,
      data_symbols, plan->symbol_size, plan->trimmed_parity_size, meta,
      retained_total, skip_prefix,
      (conn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC) != 0);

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
  uint64_t admission_now = transport_now_ns(t);
  size_t symbol_size = plan->symbol_size;
  size_t estimate_symbol_size = plan->estimate_symbol_size;
  transport_publication_path_t *paths = plan->paths;
  bool source_only =
      retained_total ? retained_total == data_symbols : !profile->proactive_fec;
  uint16_t remaining_row = longest_row(meta, skip_prefix, data_symbols);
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
  size_t eligible_count =
      scope_publication_paths(t, conn, &obj->route_policy, paths, active_paths);
  transport_track_profile_t source_profile;
  if (eligible_count == 0 && skip_prefix && !retained_total && remaining_row &&
      QLINQ_WIRE_FEC_HEADER_SIZE + remaining_row < required_wire_bytes) {
    /* MTU fell during an open block. The remaining systematic rows can still
     * close it even if the longest protected row cannot travel as parity. */
    active_paths = transport_publish_collect_native_paths(
        t, conn, estimate_symbol_size,
        QLINQ_WIRE_FEC_HEADER_SIZE + remaining_row, admission_now,
        meta->deadline.importance_class, paths);
    eligible_count = scope_publication_paths(t, conn, &obj->route_policy, paths,
                                             active_paths);
    if (eligible_count) {
      source_profile = *profile;
      source_profile.proactive_fec = false;
      profile = &source_profile;
      plan->credit = (publication_credit_t){0};
      source_only = true;
      required_row = remaining_row;
    }
  }
  if (eligible_count == 0 && skip_prefix == plan->data_symbols &&
      (!retained_total || retained_total == plan->data_symbols)) {
    plan->path_count = 0;
    plan->total_symbols = plan->data_symbols;
    return QLINQ_SEND_SENT;
  }
  if (active_paths == 0) {
    note_full_datagram_queues(conn);
    return QLINQ_SEND_WOULD_BLOCK;
  }
  const size_t initial_active_paths = eligible_count;
  plan->multipath_candidate = initial_active_paths > 1;

  fp_t horizon = transport_policy_remaining_horizon_ns(
      meta->deadline.expires_at_ns, admission_now,
      QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0) {
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  if (horizon != FP_MAX) {
    active_paths =
        filter_deadline_viable_paths(conn, paths, active_paths, horizon);
    eligible_count = scope_publication_paths(t, conn, &obj->route_policy, paths,
                                             active_paths);
    if (!active_paths || (initial_active_paths > 0 && eligible_count == 0)) {
      t->stats.ep.publish_expired_before_wire++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
  }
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
  size_t max_total = QLINQ_FEC_MAX_TOTAL_SYMBOLS;
  if (plan->trimmed_parity_size && !source_only)
    for (size_t i = 0; i < active_paths; i++)
      if (paths[i].selected &&
          paths[i].payload_limit < QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size)
        max_total =
            255U; /* a longer codeword would require full RaptorQ rows */
  plan->multipath_budget = eligible_count > 1;
  if (t->has_scheduler_ops &&
      transport_scheduler_supports_track(
          &t->scheduler_ops, transport_track_delivery(obj->track_id.flags))) {
    bool use_default = false;
    qlinq_send_result_t result = plan_datagrams_external(
        t, conn, obj, profile, plan, retained_total, max_total, horizon,
        admission_now, active_paths, required_row ? required_row : symbol_size,
        &use_default);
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
  }
  active_paths = keep_selected_paths(paths, active_paths);
  if (!active_paths)
    return QLINQ_SEND_WOULD_BLOCK;
  bool has_priority_tiers =
      active_paths > 1 && sort_paths_by_priority(t, paths, active_paths);
  transport_publication_path_t all_sorted_paths[TRANSPORT_POLICY_PATHS];
  size_t total_sorted_paths = active_paths;
  size_t tier_end = active_paths;
  if (has_priority_tiers) {
    memcpy(all_sorted_paths, paths, active_paths * sizeof(all_sorted_paths[0]));
    uint32_t first_prio = publication_path_priority(t, &paths[0]);
    tier_end = 1;
    while (tier_end < total_sorted_paths &&
           publication_path_priority(t, &paths[tier_end]) == first_prio)
      tier_end++;
    active_paths = tier_end;
  }
  plan->multipath_budget = active_paths > 1;
  /* fast path: single-symbol plain datagram on one unconstrained path */
  if (!use_fec && data_symbols == 1 && !group && total_sorted_paths == 1 &&
      horizon == FP_MAX && skip_prefix == 0 && !retained_total) {
    if (paths[0].available == 0) {
      note_full_datagram_queues(conn);
      return QLINQ_SEND_WOULD_BLOCK;
    }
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
    build_path_states_and_caps(conn, paths, active_paths, horizon,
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
                         meta->deadline.expires_at_ns, admission_now, &regime);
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
            publication_path_priority(t, &all_sorted_paths[tier_end]);
        while (tier_end < total_sorted_paths &&
               publication_path_priority(t, &all_sorted_paths[tier_end]) ==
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
      if (over_hw_queue && !conn_has_queue_full_send_path(t, conn)) {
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
      shift_schedule_to_preferred(t, paths, capacities, active_paths, horizon,
                                  &plan->schedule);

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
      } else if (symbols > paths[i].available) {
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
          over_deadline =
              schedule_path_finish(&plan->schedule.paths[i], symbols) > horizon;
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
      uint32_t fatal_reasons = TRANSPORT_PROTECTION_QUEUE_LIMIT;
      if (horizon == FP_MAX)
        fatal_reasons |= TRANSPORT_PROTECTION_MINIMUM_UNMET;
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
          shift_schedule_to_preferred(t, paths, capacities, active_paths,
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
          publication_path_priority(t, &all_sorted_paths[tier_end]);
      while (tier_end < total_sorted_paths &&
             publication_path_priority(t, &all_sorted_paths[tier_end]) ==
                 next_prio)
        tier_end++;
      memcpy(paths, all_sorted_paths, tier_end * sizeof(paths[0]));
      active_paths = tier_end;
      plan->multipath_budget = active_paths > 1;
      continue;
    }
    if (--active_paths == 0) {
      if (horizon != FP_MAX &&
          capacities[blocked] >= plan->schedule.paths[blocked].x)
        t->stats.ep.publish_expired_before_wire++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
    for (size_t i = blocked; i < active_paths; i++)
      paths[i] = paths[i + 1];
  }

  pin_publication(t, conn, obj, profile, group, plan, active_paths,
                  retained_total, max_total, horizon, admission_now);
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

static void count_publication_symbol(transport_t *t, bool source,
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

static qlinq_send_result_t enqueue_symbols(
    transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
    const publication_plan_t *plan, const publication_symbols_t *symbols,
    const publication_frame_meta_t *meta,
    const transport_pending_group_t *group, size_t *emitted_parity) {
  size_t symbol_size = plan->symbol_size;
  size_t data_symbols = plan->data_symbols;
  size_t total_symbols = plan->total_symbols;
  size_t skip_prefix = plan->skip_prefix;
  size_t active_paths = plan->path_count;
  const transport_publication_path_t *paths = plan->paths;
  if (skip_prefix >= total_symbols)
    return QLINQ_SEND_SENT;
  uint8_t alias;
  if (transport_subscriptions_find_alias(&conn->send_subscriptions,
                                         &obj->track_id, &alias) != 0)
    return QLINQ_SEND_NO_SUBSCRIBERS;

  size_t packet_capacity = QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size;
  uint8_t *pkt_buf = transport_arena_alloc(&t->arena, packet_capacity);
  if (!pkt_buf)
    return QLINQ_SEND_FAILED;

  qlinq_wire_fec_header_t header = {
      .alias = alias,
      .compact = (conn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC) != 0,
      .total_symbols = (uint16_t)total_symbols,
      .data_symbols = (uint16_t)data_symbols,
      .symbol_size = (uint16_t)symbol_size};
  header.wire_payload_size = plan->trimmed_parity_size;
  *emitted_parity = skip_prefix > data_symbols ? skip_prefix - data_symbols : 0;
  size_t queued = 0, queued_bytes = 0;
  uint32_t uplink_mask = 0;
  uint64_t send_now_ns = transport_now_ns(t);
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
    size_t pkt_len = write_publication_symbol(
        send_now_ns, pkt_buf, packet_capacity, header, obj, symbols, meta,
        &width);
    if (!pkt_len) {
      status = queued ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      break;
    }
    ptls_iovec_t datagram = ptls_iovec_init(pkt_buf, pkt_len);
    if (!transport_queue_datagram_on_quic_path_deadline(
            conn, mapped, paths[scheduled].payload_limit, datagram,
            plan->work_id, QLINQ_SCHEDULER_REASON_INITIAL, &obj->route_policy,
            publication_row_meta(meta->deadline, s >= data_symbols))) {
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
    count_publication_symbol(t, s < data_symbols, pkt_len - width, width);
    charge_publication_path_budget(conn, paths[scheduled].physical, mapped,
                                   plan->multipath_budget);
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
static bool flexicast_flow_matches_meta(const transport_t *t,
                                        const transport_flexicast_flow_t *flow,
                                        const moq_track_id_t *track,
                                        const publication_frame_meta_t *meta) {
  if (!meta || meta->subblock_cohort_id == 0)
    return true;
  for (size_t i = 0; i < flow->member_count; i++) {
    const transport_flexicast_member_t *m = &flow->members[i];
    if (m->listening &&
        transport_publish_recipient_eligible(t, m->conn, track) &&
        !recipient_eligible_for_meta(t, m->conn, track, meta))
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

static bool collect_flexicast_cohort_state(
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
            transport_path_is_suspect(&stats) ||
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
              live->owd_initialized && live->telemetry_path == mapped
                  ? live->latest_owd_fp
                  : 0);
          if (live->measurement.quic_path != mapped)
            memset(&state, 0, sizeof(state));
          transport_path_update_state(&state, &sample, false);
          if (!include_live_queues)
            state.q_ewma = 0;
          if (horizon != FP_MAX)
            state.l_ewma =
                isfinite(stats.rtt.smoothed) && stats.rtt.smoothed > 0.0f
                    ? sample.l
                    : 0;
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

static qlinq_send_result_t publish_datagram_to_flexicast(
    transport_t *t, transport_flexicast_flow_t *flow, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t data_symbols, publication_symbols_t *cached,
    size_t *cached_total_symbols, uint16_t *sent_total_symbols,
    const publication_frame_meta_t *meta,
    const transport_pending_group_t *group) {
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
  uint16_t max_row = longest_row(meta, 0, data_symbols);
  uint16_t credit_trim =
      max_row < symbol_size && transport_can_trim_rs_parity(
                                   cohort_caps, &obj->track_id,
                                   (uint16_t)QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
          ? max_row
          : 0;
  publication_credit_t credit = prepare_parity_credit(
      &flow->parity_credit, obj, profile, data_symbols, symbol_size,
      credit_trim, meta, retained_total, 0, false);
  fp_t horizon = transport_policy_remaining_horizon_ns(
      meta->deadline.expires_at_ns, transport_now_ns(t),
      QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0) {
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
    worst_initialized =
        collect_flexicast_cohort_state(t, fc, flow, &obj->track_id, symbol_size,
                                       horizon, true, &worst_state, &fastest_l);
    scheduled = worst_initialized;
  }
  if (!scheduled) {
    if (horizon != FP_MAX) {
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
  uint64_t send_now_ns = transport_now_ns(t);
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
    count_publication_symbol(t, s < data_symbols, encoded_size - width, width);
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

static qlinq_send_result_t publish_datagram_to_conn(
    transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t estimate_symbol_size, size_t data_symbols, uint16_t retained_total,
    publication_symbols_t *cached, size_t *cached_total_symbols,
    uint16_t *sent_total_symbols, const publication_frame_meta_t *meta,
    const transport_pending_group_t *group) {
  publication_plan_t plan = {.symbol_size = symbol_size,
                             .estimate_symbol_size = estimate_symbol_size,
                             .data_symbols = data_symbols,
                             .deadline = &meta->deadline};
  qlinq_send_result_t result =
      plan_datagrams(t, conn, obj, profile, &plan, retained_total, meta, group);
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
                           &emitted_parity);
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

static bool fec_track_is_reclaimable(transport_t *t,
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
    if (matching_send_subscription(conn, &state->track_id))
      return false;
  }
  return !fec_track_has_cached_objects(&t->sent_cache, &state->track_id);
}

static transport_fec_track_state_t *
find_fec_track_state(transport_t *t, const moq_track_id_t *track_id,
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
      if (fec_track_is_reclaimable(t, state)) {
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

static bool
checkpoint_clip_window_for_member(const transport_checkpoint_ack_state_t *ack,
                                  uint64_t group_id, uint64_t first_object_id,
                                  uint64_t final_object_id,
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

static void checkpoint_mark_sent(transport_t *t,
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
        matching_send_subscription(conn, track_id);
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
  transport_fec_track_state_t *track = find_fec_track_state(t, track_id, false);
  if (track && fec_track_is_reclaimable(t, track))
    memset(track, 0, sizeof(*track));
}

static bool flush_checkpoint_baseline(transport_t *t, transport_conn_t *conn,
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

  transport_fec_track_state_t *track = find_fec_track_state(t, track_id, false);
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
      (void)flush_checkpoint_baseline(t, conn, alias, ack);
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
        find_fec_track_state(t, track_id, false);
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

static void reap_expired_sent_cache(transport_t *t, uint64_t now_ns) {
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

static bool checkpoint_cache_is_protected(transport_t *t,
                                          const moq_track_id_t *track_id) {
  bool found = false;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        matching_send_subscription(conn, track_id);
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

static void append_pending_window(transport_checkpoint_ack_state_t *ack,
                                  uint64_t group_id, uint64_t start_object_id,
                                  uint64_t end_object_id,
                                  uint64_t expires_at_ns) {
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

static uint64_t
track_uncheckpointed_objects(const transport_fec_track_state_t *ts) {
  return ts ? group_slot_uncheckpointed_objects(
                  transport_fec_track_active_group_const(ts))
            : 0U;
}

static bool track_checkpoint_boundary_due(const transport_fec_track_state_t *ts,
                                          bool finite_publication) {
  uint64_t unckpt = track_uncheckpointed_objects(ts);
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

static bool retire_head_finite_pending_window(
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

static void service_expired_pending_windows(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track_id,
    uint8_t alias, transport_checkpoint_ack_state_t *ack, uint64_t now_ns) {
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

static bool conn_control_stream_ready(const transport_conn_t *conn) {
  return conn && conn->quic && conn->protocol_ready && conn->authenticated &&
         conn->stream && quicly_sendstate_is_open(&conn->stream->sendstate) &&
         quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING;
}

static const track_subscription_t *
conn_is_checkpoint_subscriber(const transport_conn_t *conn,
                              const moq_track_id_t *track_id,
                              bool require_capability) {
  if (!conn_control_stream_ready(conn))
    return NULL;
  if (require_capability &&
      (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
    return NULL;
  return matching_send_subscription(conn, track_id);
}

static bool checkpoint_windows_saturated(transport_t *t,
                                         const moq_track_id_t *track_id) {
  const transport_fec_track_state_t *ts =
      find_fec_track_state(t, track_id, false);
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
        conn_is_checkpoint_subscriber(conn, track_id, true);
    if (!sub)
      continue;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub->alias);
    if (!ack)
      continue;
    service_expired_pending_windows(t, conn, track_id, sub->alias, ack, now_ns);
    uint64_t rec_first = first_oid;
    if (!checkpoint_clip_window_for_member(ack, gs->group_id, first_oid,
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
      find_fec_track_state(t, pending_track, false);
  const transport_track_group_slot_t *gs =
      ts ? transport_fec_track_active_group_const(ts) : NULL;
  bool finite =
      group ? resolve_pending_group_expiry_ns(group, &profile) != 0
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
  reap_expired_sent_cache(t, transport_now_ns(t));
  available = transport_sent_cache_byte_limit(cache) - cache->payload_bytes;
  slot = cache->count < capacity;
  if (slot && needed <= available)
    return true;
  if (!finite && checkpoint_cache_is_protected(t, pending_track))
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

static void note_group_window_expiry(transport_track_group_slot_t *slot,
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
        conn_is_checkpoint_subscriber(conn, &track->track_id, true);
    if (!sub)
      continue;
    uint8_t alias = sub->alias;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, alias);
    if (!ack->participating)
      transport_publish_checkpoint_member_added(t, conn, &track->track_id,
                                                alias);
    uint64_t recipient_first_object_id = first_object_id;
    if (!checkpoint_clip_window_for_member(ack, group_id, first_object_id,
                                           final_object_id,
                                           &recipient_first_object_id))
      continue;
    if (!flush_checkpoint_baseline(t, conn, alias, ack)) {
      succeeded = false;
      continue;
    }
    service_expired_pending_windows(t, conn, &track->track_id, alias, ack,
                                    now_ns);
    bool merge_tail =
        can_merge_pending_window_tail(ack, group_id, recipient_first_object_id,
                                      final_object_id, window_exp_ns);
    if (!merge_tail &&
        ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
        !retire_head_finite_pending_window(t, conn, &track->track_id, alias,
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
    checkpoint_mark_sent(t, ack, group_id, final_object_id);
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
      append_pending_window(ack, group_id, recipient_first_object_id,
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
        matching_send_subscription(conn, &track->track_id);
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

static bool drain_pending_frontiers(transport_t *t,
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

static bool enqueue_block_frontier(transport_t *t,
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
    (void)drain_pending_frontiers(t, track);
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

static uint64_t
pending_group_bucket_object_id(const transport_t *t, size_t bucket_index,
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

static uint64_t first_pending_object_id(const transport_t *t,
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

static bool
track_has_uncheckpointed_closed_group(const transport_fec_track_state_t *ts) {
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
      first_pending_object_id(t, &track->track_id, slot->group_id);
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
          conn_is_checkpoint_subscriber(conn, &track->track_id, true);
      if (!sub)
        continue;
      transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, sub->alias);
      if (!ack->participating)
        transport_publish_checkpoint_member_added(t, conn, &track->track_id,
                                                  sub->alias);
      if (checkpoint_member_precedes_join(ack, slot->group_id, skip_oid))
        continue;
      service_expired_pending_windows(t, conn, &track->track_id, sub->alias,
                                      ack, now_ns);
      if (!flush_checkpoint_baseline(t, conn, sub->alias, ack) ||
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
            conn_is_checkpoint_subscriber(conn, &track->track_id, true);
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
        checkpoint_mark_sent(t, ack, slot->group_id, skip_oid);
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

static bool flush_recovery_checkpoint(transport_t *t,
                                      transport_fec_track_state_t *track) {
  if (!track || !track->active ||
      !transport_get_track_profile(t, &track->track_id).checkpoint_recovery)
    return true;
  transport_track_group_slot_t *cur = transport_fec_track_active_group(track);
  while (track_has_uncheckpointed_closed_group(track)) {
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
static bool group_checkpoint_ready(transport_t *t,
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
  if (!flush_recovery_checkpoint(t, track))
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

static bool track_is_group_closed(const transport_fec_track_state_t *ts,
                                  uint64_t group_id) {
  const transport_track_group_slot_t *s =
      transport_fec_track_find_group_const(ts, group_id);
  return s && s->group_closed;
}

static transport_track_group_slot_t *
select_fec_track_group_slot(transport_fec_track_state_t *track,
                            uint64_t group_id) {
  if (!track || track_is_group_closed(track, group_id))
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

static bool track_group_within_lifetime(transport_t *t,
                                        const moq_track_id_t *track_id,
                                        uint64_t group_id) {
  transport_track_profile_t profile = transport_get_track_profile(t, track_id);
  transport_fec_track_state_t *ts = find_fec_track_state(t, track_id, false);
  if (ts && fec_track_is_reclaimable(t, ts)) {
    memset(ts, 0, sizeof(*ts));
    ts = NULL;
  }
  if (ts && track_is_group_closed(ts, group_id))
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

static bool sync_fec_track_group(transport_t *t,
                                 transport_fec_track_state_t *track,
                                 const transport_pending_group_t *group) {
  uint64_t group_id = group->group_id;
  transport_track_group_slot_t *cur = transport_fec_track_active_group(track);
  if (!cur->active && !track->max_group_initialized)
    return select_fec_track_group_slot(track, group_id) != NULL;
  if (track_is_group_closed(track, group_id))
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
    if (!enqueue_block_frontier(t, track, cur->group_id,
                                cur->last_closed_object_id, cur->last_closed_k,
                                end_prev, false, cur->last_closed_expires_ns,
                                cur->last_closed_explicit_unlimited))
      return false;
  } else {
    (void)drain_pending_frontiers(t, track);
  }
  for (size_t i = 0; i < QLINQ_TRACK_GROUP_HISTORY; i++) {
    transport_track_group_slot_t *c = &track->groups[i];
    if (!c->active || c == cur || c->group_closed || group_id <= c->group_id)
      continue;
    if (c->has_closed_block && c->last_closed_k > 0 &&
        !enqueue_block_frontier(t, track, c->group_id, c->last_closed_object_id,
                                c->last_closed_k, true, false,
                                c->last_closed_expires_ns,
                                c->last_closed_explicit_unlimited))
      return false;
    c->group_closed = true;
  }
  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  if (!flush_recovery_checkpoint(t, track) &&
      !resolve_pending_group_expiry_ns(group, &profile))
    return false;
  if (end_prev && (cur->has_objects || cur->next_object_id > 0))
    cur->group_closed = true;
  return select_fec_track_group_slot(track, group_id) != NULL;
}

static bool pending_group_expired(transport_t *t, size_t bucket_index) {
  const transport_pending_group_t *group = &t->pending_groups[bucket_index];
  if (group->size == 0)
    return false;
  if (group->retiring)
    return true;
  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  transport_fec_track_state_t *track =
      find_fec_track_state(t, &group->track_id, false);
  const transport_track_group_slot_t *slot =
      transport_fec_track_find_group_const(track, group->group_id);
  uint64_t obj_id = pending_group_bucket_object_id(t, bucket_index, slot);
  const sent_object_cache_t *retained =
      track ? transport_sent_cache_find(&t->sent_cache, &group->track_id,
                                        group->group_id, obj_id)
            : NULL;
  uint64_t cutoff = retained && retained->policy_initialized
                        ? retained->expires_at_ns
                        : resolve_pending_group_expiry_ns(group, &profile);
  return cutoff && transport_now_ns(t) >= cutoff;
}

/* An expired group still consumes its object ID. Announce its checkpoint
 * before retirement can emit a loss callback that unsubscribes the receiver.
 * Missing recipients cannot ACK that checkpoint until their terminal outcome;
 * retain the group on control pressure so every recipient gets that outcome. */
static void enqueue_deferred_retire(transport_fec_track_state_t *track,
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

static bool drain_deferred_retires(transport_t *t,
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
          matching_send_subscription(conn, &track->track_id);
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

static bool
checkpoint_blocks_retirement(transport_t *t,
                             const transport_fec_track_state_t *track) {
  if (!t || !track)
    return false;
  if (track_uncheckpointed_objects(track) >= QLINQ_RECOVERY_WINDOW_OBJECTS)
    return true;
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        conn_is_checkpoint_subscriber(conn, &track->track_id, true);
    if (!sub)
      continue;
    transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, sub->alias);
    if (!ack)
      continue;
    service_expired_pending_windows(t, conn, &track->track_id, sub->alias, ack,
                                    now_ns);
    if (ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
        !can_retire_head_finite_pending_window(t, conn, &track->track_id, ack,
                                               now_ns))
      return true;
  }
  return false;
}

static bool retire_pending_group(transport_t *t,
                                 transport_fec_track_state_t *track,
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
  if (first_pending_object_id(t, &track->track_id, group_id) >= object_id) {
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
        matching_send_subscription(conn, &track->track_id);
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

static void reset_pending_group(transport_pending_group_t *group) {
  uint8_t *data = group->data, *raw_data = group->raw_data;
  size_t cap = group->capacity, raw_cap = group->raw_capacity;
  memset(group, 0, sizeof(*group));
  group->data = data;
  group->capacity = cap;
  group->raw_data = raw_data;
  group->raw_capacity = raw_cap;
}

static bool ensure_group_data_capacity(transport_pending_group_t *group,
                                       size_t needed) {
  if (needed <= group->capacity)
    return true;
  size_t new_cap = group->capacity == 0 ? 4096U : group->capacity * 2U;
  if (new_cap < group->capacity)
    return false;
  while (new_cap < needed) {
    if (new_cap > SIZE_MAX / 2U)
      return false;
    new_cap *= 2U;
  }
  uint8_t *new_buf = realloc(group->data, new_cap);
  if (!new_buf)
    return false;
  group->data = new_buf;
  group->capacity = new_cap;
  return true;
}

static bool ensure_group_raw_capacity(transport_pending_group_t *group,
                                      size_t needed) {
  if (needed <= group->raw_capacity)
    return true;
  size_t new_cap = group->raw_capacity == 0 ? 4096U : group->raw_capacity * 2U;
  if (new_cap < group->raw_capacity)
    return false;
  while (new_cap < needed) {
    if (new_cap > SIZE_MAX / 2U)
      return false;
    new_cap *= 2U;
  }
  uint8_t *new_buf = realloc(group->raw_data, new_cap);
  if (!new_buf)
    return false;
  group->raw_data = new_buf;
  group->raw_capacity = new_cap;
  return true;
}

transport_path_mask_t transport_publication_geometry_paths(
    transport_conn_t *conn, const qlinq_route_policy_t *route,
    uint8_t importance_class, bool empty_queue, size_t min_mtu,
    transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  transport_path_mask_t eligible = {0};
  if (!conn || !conn->quic)
    return eligible;
  transport_t *t = conn->transport;
  for (size_t n = 0; n < TRANSPORT_MAX_SEND_PATHS; ++n) {
    transport_publication_geometry_path_t *path = &paths[n];
    if (!transport_conn_resolve_quic_path(t, conn, n, true, &path->stats,
                                          &path->physical))
      continue;
    const transport_local_path_t *sock = &t->sockets[path->physical];
    if (!qlinq_route_policy_allows_uplink(route, sock->uplink_id,
                                          sock->egress_confined))
      continue;
    path->mtu = empty_queue ? quicly_get_datagram_frame_mtu(conn->quic, n)
                            : transport_datagram_payload_limit_for_class(
                                  conn, n, importance_class, NULL);
    if (path->mtu >= min_mtu &&
        quicly_get_max_datagram_frames_path(conn->quic, n))
      transport_path_mask_set(&eligible, n);
  }
  return transport_sched_select_paths(t, conn, &eligible, transport_now_ms(t));
}

size_t transport_publication_symbol_size(transport_conn_t *conn,
                                         const qlinq_route_policy_t *route,
                                         uint8_t importance_class) {
  if (!conn || !conn->quic)
    return 0;
  transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS];
  transport_path_mask_t selected = transport_publication_geometry_paths(
      conn, route, importance_class, false, QLINQ_WIRE_FEC_HEADER_SIZE + 1U,
      paths);
  size_t smallest = 0;
  for (size_t n = 0; n < TRANSPORT_MAX_SEND_PATHS; ++n) {
    if (!transport_path_mask_test(&selected, n))
      continue;
    size_t size = paths[n].mtu - QLINQ_WIRE_FEC_HEADER_SIZE;
    if (!smallest || size < smallest)
      smallest = size;
  }
  return smallest > QLINQ_FEC_MAX_SYMBOL_SIZE ? QLINQ_FEC_MAX_SYMBOL_SIZE
                                              : smallest;
}

static size_t resolve_group_symbol_capacity(transport_t *t,
                                            const moq_track_id_t *track_id,
                                            const qlinq_route_policy_t *route,
                                            uint8_t importance_class,
                                            size_t group_limit,
                                            bool *all_peers_ready) {
  size_t min_limit = 0;
  bool ready_all = true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, track_id))
      continue;
    size_t limit =
        transport_publication_symbol_size(conn, route, importance_class);
    if (limit == 0) {
      ready_all = false;
      continue;
    }
    if (min_limit == 0 || limit < min_limit)
      min_limit = limit;
  }
  if (all_peers_ready)
    *all_peers_ready = ready_all;
  if (min_limit == 0)
    min_limit = 1200U;
  if (min_limit > group_limit)
    min_limit = group_limit;
  if (min_limit > QLINQ_FEC_MAX_SYMBOL_SIZE)
    min_limit = QLINQ_FEC_MAX_SYMBOL_SIZE;
  return min_limit;
}

/* Converting a WHOLE row adds a subrecord header to its existing record
 * as well as the incoming record. */
static size_t coalesced_record_growth(const transport_pending_group_t *group,
                                      size_t rec_size) {
  if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
      rec_size > group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
      group->sealed_symbols >= group->symbol_count)
    return 0;
  const transport_pending_group_row_t *row =
      &group->rows[group->symbol_count - 1U];
  if (row->subrecords < 1U || row->subrecords >= QLINQ_MAX_COALESCED_SUBRECORDS)
    return 0;
  size_t extra =
      (row->subrecords == 1U ? 2U : 1U) * QLINQ_WIRE_SUBRECORD_HEADER_SIZE +
      rec_size;
  size_t limit = group->row_stride < 1100U ? group->row_stride : 1100U;
  return row->len + extra <= limit ? extra : 0;
}

static bool
pack_record_into_group_rows(transport_pending_group_t *group, uint8_t raw_index,
                            const uint8_t *rec_data, size_t rec_size,
                            uint64_t rec_expires_ns,
                            bool rec_explicit_unlimited, bool allow_coalesce) {
  if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE || rec_size == 0)
    return false;
  size_t max_payload = group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE;

  /* coalesce whole records within the same turn so QUIC never packs two
   * distinct FEC symbols of one block into the same outer UDP datagram */
  size_t extra = allow_coalesce ? coalesced_record_growth(group, rec_size) : 0;
  if (extra > 0) {
    uint16_t s = (uint16_t)(group->symbol_count - 1U);
    transport_pending_group_row_t *r = &group->rows[s];
    uint8_t subs = r->subrecords;
    size_t cur_len = r->len;
    uint8_t *row = group->data + (size_t)s * group->row_stride;
    uint16_t total_content;
    if (subs == 1U) {
      size_t first_len = cur_len - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
      memmove(row + QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                  QLINQ_WIRE_SUBRECORD_HEADER_SIZE,
              row + QLINQ_WIRE_SYMBOL_FRAME_SIZE, first_len);
      qlinq_wire_write_subrecord_header(row + QLINQ_WIRE_SYMBOL_FRAME_SIZE,
                                        (uint16_t)first_len, 0U);
      size_t off = QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                   QLINQ_WIRE_SUBRECORD_HEADER_SIZE + first_len;
      qlinq_wire_write_subrecord_header(row + off, (uint16_t)rec_size, 0U);
      memcpy(row + off + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, rec_data, rec_size);
      total_content = (uint16_t)(2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE +
                                 first_len + rec_size);
    } else {
      qlinq_wire_write_subrecord_header(row + cur_len, (uint16_t)rec_size, 0U);
      memcpy(row + cur_len + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, rec_data,
             rec_size);
      total_content = (uint16_t)(cur_len - QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                                 QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rec_size);
    }
    qlinq_wire_symbol_frame_t sf = {.kind = QLINQ_WIRE_SYM_MULTI_RECORD,
                                    .content_len = total_content};
    size_t hdr_written = 0;
    (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf,
                                         &hdr_written);
    r->len = (uint16_t)(QLINQ_WIRE_SYMBOL_FRAME_SIZE + total_content);
    if (rec_expires_ns == 0) {
      r->has_unlimited = true;
      if (rec_explicit_unlimited)
        r->explicit_unlimited = true;
    } else if (rec_expires_ns > r->expires_ns) {
      r->expires_ns = rec_expires_ns;
    }
    r->stamped = false;
    r->subrecords++;
    group->size += extra;
    return true;
  }

  /* seal any open coalescing symbol before starting fresh symbol(s) */
  group->sealed_symbols = group->symbol_count;
  size_t frags = (rec_size + max_payload - 1U) / max_payload;
  if (frags == 0 ||
      group->symbol_count + frags > QLINQ_MAX_PENDING_GROUP_SYMBOLS)
    return false;
  size_t total_rows_bytes =
      (size_t)(group->symbol_count + frags) * group->row_stride;
  if (!ensure_group_data_capacity(group, total_rows_bytes))
    return false;

  bool balance_base_mtu =
      frags > 1U &&
      (rec_size + frags - 1U) / frags + QLINQ_WIRE_SYMBOL_FRAME_SIZE <= 1100U;
  size_t offset = 0;
  for (size_t j = 0; j < frags; j++) {
    uint16_t s = group->symbol_count++;
    size_t rem = rec_size - offset;
    size_t frags_left = frags - j;
    size_t chunk = balance_base_mtu ? (rem + frags_left - 1U) / frags_left
                                    : (rem > max_payload ? max_payload : rem);
    if (chunk > max_payload)
      chunk = max_payload;
    uint8_t kind = frags == 1U      ? QLINQ_WIRE_SYM_WHOLE
                   : j == 0U        ? QLINQ_WIRE_SYM_FRAG_START
                   : j + 1 == frags ? QLINQ_WIRE_SYM_FRAG_END
                                    : QLINQ_WIRE_SYM_FRAG_CONT;
    uint8_t *row = group->data + (size_t)s * group->row_stride;
    memset(row, 0, group->row_stride);
    qlinq_wire_symbol_frame_t sf = {.kind = kind,
                                    .content_len = (uint16_t)chunk};
    size_t hdr_written = 0;
    if (qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf,
                                       &hdr_written) != QLINQ_WIRE_OK)
      return false;
    memcpy(row + hdr_written, rec_data + offset, chunk);
    transport_pending_group_row_t *r = &group->rows[s];
    memset(r, 0, sizeof(*r));
    r->len = (uint16_t)(hdr_written + chunk);
    r->subrecords = frags == 1U ? 1U : 0U;
    r->first_record = raw_index;
    r->expires_ns = rec_expires_ns;
    r->has_unlimited = (rec_expires_ns == 0);
    r->explicit_unlimited = rec_explicit_unlimited;
    group->size += hdr_written + chunk;
    offset += chunk;
  }
  if (!allow_coalesce || frags > 1U ||
      group->rows[group->symbol_count - 1U].len +
              2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE >
          group->row_stride)
    group->sealed_symbols = group->symbol_count;
  return true;
}

static void stamp_pending_group_row(transport_pending_group_t *group,
                                    uint16_t s, uint64_t now_ns,
                                    bool mark_frozen) {
  if (!group || !group->deadline_resolved || group->row_stride == 0 ||
      s >= group->symbol_count)
    return;
  if (group->origin_time_ns == 0)
    group->origin_time_ns =
        group->started_at_ns != 0 ? group->started_at_ns : now_ns;
  transport_pending_group_row_t *r = &group->rows[s];
  if (r->stamped)
    return;
  uint8_t *row = group->data + (size_t)s * group->row_stride;
  qlinq_wire_symbol_frame_t sf;
  size_t hdr_len = 0;
  if (qlinq_wire_decode_symbol_frame(row, r->len, &sf, NULL, &hdr_len) !=
      QLINQ_WIRE_OK)
    return;
  bool row_unlim = r->has_unlimited;
  uint64_t row_exp = row_unlim ? 0U : r->expires_ns;
  sf.budget_delta_us = compute_origin_budget_us(
      group->origin_time_ns, row_exp, row_unlim && r->explicit_unlimited);
  size_t written = 0;
  (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf, &written);
  if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
    size_t off = hdr_len;
    for (uint8_t idx = 0; idx < r->subrecords; idx++) {
      if (off + QLINQ_WIRE_SUBRECORD_HEADER_SIZE > r->len ||
          (size_t)r->first_record + idx >= QLINQ_MAX_PENDING_GROUP_RECORDS)
        break;
      const transport_pending_raw_record_t *raw =
          &group->raw_records[r->first_record + idx];
      uint16_t rlen = (uint16_t)(((uint16_t)row[off] << 8) | row[off + 1U]);
      uint64_t sub_budget = compute_origin_budget_us(
          group->origin_time_ns, raw->expires_ns, raw->explicit_unlimited);
      qlinq_wire_write_subrecord_header(row + off, rlen, sub_budget);
      off += QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rlen;
    }
  }
  if (mark_frozen)
    r->stamped = true;
}

static void freeze_pending_group_row_deltas(transport_pending_group_t *group,
                                            uint16_t up_to_symbols,
                                            uint64_t now_ns) {
  if (!group || !group->deadline_resolved || group->row_stride == 0)
    return;
  for (uint16_t s = 0; s < up_to_symbols && s < group->symbol_count; s++)
    stamp_pending_group_row(group, s, now_ns, true);
}

static bool repack_pending_group_rows(transport_pending_group_t *group,
                                      size_t new_stride) {
  if (group->open_emitted || new_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return false;
  if (new_stride == group->row_stride)
    return true;
  if (new_stride < group->row_stride) {
    bool needs_split = false;
    for (uint16_t s = 0; s < group->symbol_count; s++) {
      if (group->rows[s].len > new_stride) {
        needs_split = true;
        break;
      }
    }
    if (!needs_split) {
      for (uint16_t s = 1; s < group->symbol_count; s++) {
        memmove(group->data + (size_t)s * new_stride,
                group->data + (size_t)s * group->row_stride, new_stride);
      }
      group->row_stride = new_stride;
      return true;
    }
  }
  uint32_t saved_records = group->record_count;
  group->symbol_count = 0;
  group->sealed_symbols = 0;
  group->size = 0;
  group->row_stride = new_stride;
  memset(group->rows, 0, sizeof(group->rows));
  for (uint32_t r = 0; r < saved_records; r++) {
    const transport_pending_raw_record_t *rec = &group->raw_records[r];
    if (!pack_record_into_group_rows(
            group, (uint8_t)r, group->raw_data + rec->offset, rec->length,
            rec->expires_ns, rec->explicit_unlimited, true))
      return false;
  }
  group->sealed_symbols = group->symbol_count;
  return true;
}

static bool track_has_listening_flexicast(const transport_t *t,
                                          const moq_track_id_t *track_id) {
#if QUICLY_HAVE_FLEXICAST
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && t->is_server && fc) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      const transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (flow->active && flow->source &&
          transport_track_id_equal(&flow->track_id, track_id) &&
          fc->listening_members(flow) != 0)
        return true;
    }
  }
#else
  (void)t;
  (void)track_id;
#endif
  return false;
}

/* emit sealed systematic symbols immediately as OPEN_BLOCK datagrams */
static void emit_open_systematic_symbols(transport_t *t,
                                         transport_pending_group_t *group) {
  /* Wait for the closed block's final geometry before requesting a custom
   * placement. */
  if (t->has_scheduler_ops &&
      transport_scheduler_supports_track(
          &t->scheduler_ops, transport_track_delivery(group->track_id.flags)))
    return;
  if (group->size == 0 || group->sealed_symbols == 0 || group->pending ||
      group->retiring)
    return;
  if (!group->route_policy.enabled &&
      track_has_listening_flexicast(t, &group->track_id))
    return;

  transport_fec_track_state_t *track_state =
      find_fec_track_state(t, &group->track_id, true);
  if (!track_state || !sync_fec_track_group(t, track_state, group))
    return;
  transport_track_group_slot_t *cur =
      transport_fec_track_active_group(track_state);
  uint64_t object_id =
      pending_group_bucket_object_id(t, group - t->pending_groups, cur);
  if (!group_checkpoint_ready(t, track_state, object_id))
    return;

  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  size_t fec_limit = publication_fec_limit(t, &group->track_id);
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  bool all_ready = false;
  transport_deadline_meta_t deadline = group_deadline(group, &profile);
  size_t cap = resolve_group_symbol_capacity(
      t, &group->track_id, &group->route_policy, deadline.importance_class,
      group_limit, &all_ready);
  if (!group->open_emitted) {
    if (!all_ready)
      return;
    if (cap != group->row_stride && !repack_pending_group_rows(group, cap))
      return;
  }
  if (profile.fec_enabled && !profile.fec_rateless &&
      group->symbol_count > QLINQ_RS_SUBBLOCK_MAX_SYMBOLS)
    return;
  size_t sym_size = group->symbol_size ? group->symbol_size : group->row_stride;
  if (profile.checkpoint_recovery) {
    reap_expired_sent_cache(t, transport_now_ns(t));
    bool protect = !deadline.expires_at_ns &&
                   checkpoint_cache_is_protected(t, &group->track_id);
    moq_object_t probe = {.track_id = group->track_id,
                          .group_id = group->group_id,
                          .object_id = object_id,
                          .data = group->data,
                          .size = (size_t)group->symbol_count * sym_size};
    if (!transport_sent_cache_can_store(&t->sent_cache, &probe, !protect))
      return;
  }
  fp_t horizon = transport_policy_remaining_horizon_ns(
      deadline.expires_at_ns, transport_now_ns(t),
      QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0)
    return;

  uint16_t prev_k =
      (cur->has_closed_block && cur->group_id == group->group_id &&
       object_id > 0 && cur->last_closed_object_id + 1U == object_id)
          ? cur->last_closed_k
          : 0;

  uint8_t pkt_buf[QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_FEC_MAX_SYMBOL_SIZE];
  size_t active_conns = transport_connection_count(t);
  uint64_t admission_now = transport_now_ns(t);
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!transport_publish_recipient_eligible(t, conn, &group->track_id))
      continue;
    if (conn->fec_blocks_symbols_sent[group - t->pending_groups] >=
        group->sealed_symbols)
      continue;
    uint8_t alias = 0;
    if (transport_subscriptions_find_alias(&conn->send_subscriptions,
                                           &group->track_id, &alias) != 0)
      continue;
    if (transport_stream_control_pending(conn->stream))
      continue;
    uint16_t max_open_row = 0;
    for (uint16_t s = conn->fec_blocks_symbols_sent[group - t->pending_groups];
         s < group->sealed_symbols; s++) {
      if (group->rows[s].len > max_open_row)
        max_open_row = group->rows[s].len;
    }
    size_t open_wire =
        QLINQ_WIRE_FEC_HEADER_SIZE + (max_open_row ? max_open_row : sym_size);
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
    size_t path_count = transport_publish_collect_native_paths(
        t, conn, sym_size, open_wire, admission_now, deadline.importance_class,
        paths);
    size_t viable =
        filter_deadline_viable_paths(conn, paths, path_count, horizon);
    scope_publication_paths(t, conn, &group->route_policy, paths, viable);
    path_count = keep_selected_paths(paths, viable);
    if (path_count == 0)
      continue;

    size_t count = group->sealed_symbols -
                   conn->fec_blocks_symbols_sent[group - t->pending_groups];
    bool has_prio =
        path_count > 1U && sort_paths_by_priority(t, paths, path_count);
    size_t total_paths = path_count;
    size_t try_paths = path_count;
    if (has_prio) {
      uint32_t first_prio = publication_path_priority(t, &paths[0]);
      try_paths = 1U;
      while (try_paths < total_paths &&
             publication_path_priority(t, &paths[try_paths]) == first_prio)
        try_paths++;
    }
    transport_schedule_t sched;
    size_t rr = conn->round_robin_path;
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t capacities[TRANSPORT_POLICY_PATHS];
    bool multipath_budget = false;
    bool scheduled = false;
    for (;;) {
      multipath_budget = try_paths > 1U;
      build_path_states_and_caps(conn, paths, try_paths, horizon, admission_now,
                                 multipath_budget, states, capacities, NULL);
      transport_track_profile_t uncoded_prof = profile;
      uncoded_prof.proactive_fec = false;
      rr = conn->round_robin_path;
      bool built = transport_policy_build_schedule(
          &uncoded_prof, states, capacities, try_paths, count,
          QLINQ_FEC_MAX_TOTAL_SYMBOLS, group->priority, horizon, &rr, &sched);
      uint32_t fatal = TRANSPORT_PROTECTION_QUEUE_LIMIT;
      if (horizon == FP_MAX)
        fatal |= TRANSPORT_PROTECTION_MINIMUM_UNMET;
      if (built && (sched.reasons & fatal) == 0) {
        if (has_prio && try_paths > 1U)
          shift_schedule_to_preferred(t, paths, capacities, try_paths, horizon,
                                      &sched);
        bool over = false;
        size_t sum_x = 0;
        for (size_t i = 0; i < try_paths; i++) {
          sum_x += sched.paths[i].x;
          if (sched.paths[i].x > capacities[i] ||
              (horizon != FP_MAX && sched.paths[i].x > 0 &&
               schedule_path_finish(&sched.paths[i], sched.paths[i].x) >
                   horizon)) {
            over = true;
            break;
          }
        }
        if (!over && sum_x == count) {
          path_count = try_paths;
          scheduled = true;
          break;
        }
      }
      if (!has_prio || try_paths >= total_paths)
        break;
      uint32_t next_prio = publication_path_priority(t, &paths[try_paths]);
      while (try_paths < total_paths &&
             publication_path_priority(t, &paths[try_paths]) == next_prio)
        try_paths++;
    }
    if (!scheduled)
      continue;

    size_t bucket = (size_t)(group - t->pending_groups);
    size_t pinned = SIZE_MAX;
    size_t incumbent = conn->has_pinned_open_paths[bucket]
                           ? conn->pinned_open_quic_paths[bucket]
                           : SIZE_MAX;
    if (publication_pin_eligible(&group->track_id, &profile,
                                 group->sealed_symbols, incumbent))
      pinned = pin_open_schedule(conn, paths, path_count, &sched, capacities,
                                 count, incumbent, horizon);
    size_t start_s = conn->fec_blocks_symbols_sent[bucket];
    bool ok_all = true;
    for (size_t s = start_s; s < group->sealed_symbols; s++) {
      size_t scheduled =
          transport_path_select_physical(sched.paths, path_count, s - start_s);
      if (scheduled >= path_count || paths[scheduled].quic > UINT8_MAX) {
        ok_all = false;
        break;
      }
      size_t mapped = paths[scheduled].quic;
      uint16_t wire_len = group->rows[s].len;
      qlinq_wire_fec_header_t hdr = {
          .alias = alias,
          .compact =
              (conn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC) != 0,
          .is_keyframe = group->is_keyframe,
          .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                   QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK,
          .priority = group->priority,
          .path_id = (uint8_t)mapped,
          .group_id = group->group_id,
          .object_id = object_id,
          .symbol_index = (uint16_t)s,
          .total_symbols = 0,
          .data_symbols = 0,
          .symbol_size = (uint16_t)sym_size,
          .original_size = 0,
          .send_time_ns = transport_now_ns(t),
          .wire_payload_size = wire_len,
          .prev_block_k = prev_k};
      stamp_pending_group_row(group, (uint16_t)s, hdr.send_time_ns, false);
      qlinq_wire_set_fec_deadline(
          &hdr, deadline.origin_time_ns, deadline.expires_at_ns,
          deadline.explicit_unlimited, hdr.send_time_ns);
      size_t pkt_len = qlinq_wire_write_fec_symbol(
          pkt_buf, sizeof(pkt_buf), hdr, group->data + s * group->row_stride);
      if (!pkt_len) {
        ok_all = false;
        break;
      }
      ptls_iovec_t dgram = ptls_iovec_init(pkt_buf, pkt_len);
      if (!transport_queue_datagram_on_quic_path_deadline(
              conn, mapped, paths[scheduled].payload_limit, dgram, 0,
              QLINQ_SCHEDULER_REASON_INITIAL, &group->route_policy, deadline)) {
        ok_all = false;
        break;
      }
      conn->has_pinned_open_paths[bucket] = pinned != SIZE_MAX;
      conn->pinned_open_quic_paths[bucket] = (uint8_t)mapped;
      group->rows[s].stamped = true;
      conn->fec_blocks_symbols_sent[group - t->pending_groups] =
          (uint16_t)(s + 1U);
      group->object_id = object_id;
      group->object_id_assigned = true;
      group->symbol_size = sym_size;
      group->open_emitted = true;
      count_publication_symbol(t, true, wire_len, pkt_len - wire_len);
      charge_publication_path_budget(conn, paths[scheduled].physical, mapped,
                                     multipath_budget);
    }
    if (ok_all)
      conn->round_robin_path = rr;
  }
}

int64_t transport_publish_idle_frontier_deadline(const transport_t *t) {
  if (!t)
    return INT64_MAX;
  int64_t best = INT64_MAX;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    const transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *slot =
        transport_fec_track_active_group_const(ts);
    if (ts->active && ts->idle_frontier_pending && slot->has_closed_block &&
        slot->last_closed_k > 0 && ts->idle_frontier_due_ms < best)
      best = ts->idle_frontier_due_ms;
  }
  return best;
}

void transport_publish_flush_idle_frontiers(transport_t *t, int64_t now_ms) {
  if (!t)
    return;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *slot =
        transport_fec_track_active_group_const(ts);
    if (!ts->active || !ts->idle_frontier_pending)
      continue;
    if (!slot->has_closed_block || slot->last_closed_k == 0) {
      ts->idle_frontier_pending = false;
      continue;
    }
    if (now_ms < ts->idle_frontier_due_ms)
      continue;
    if (enqueue_block_frontier(t, ts, slot->group_id,
                               slot->last_closed_object_id, slot->last_closed_k,
                               false, false, slot->last_closed_expires_ns,
                               slot->last_closed_explicit_unlimited))
      ts->idle_frontier_pending = false;
  }
}

void transport_publish_service_open_blocks(transport_t *t) {
  if (!t)
    return;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    transport_pending_group_t *group = &t->pending_groups[b];
    if (group->size && !group->pending && !group->retiring) {
      uint16_t prev_sealed = group->sealed_symbols;
      group->sealed_symbols = group->symbol_count;
      emit_open_systematic_symbols(t, group);
      if (group->sealed_symbols > prev_sealed) {
        bool emitted = false;
        for (size_t c = 0; c < transport_connection_count(t); c++) {
          if (transport_connection_at(t, c)->fec_blocks_symbols_sent[b] >
              prev_sealed) {
            emitted = true;
            break;
          }
        }
        if (!emitted)
          group->sealed_symbols = prev_sealed;
      }
    }
  }
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    if (t->fec_tracks[i].active && t->fec_tracks[i].pending_frontier_count != 0)
      (void)drain_pending_frontiers(t, &t->fec_tracks[i]);
  }
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn_control_stream_ready(conn) ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
      continue;
    for (size_t s = 0; s < conn->send_subscriptions.capacity; s++) {
      const track_subscription_t *sub = &conn->send_subscriptions.entries[s];
      if (!sub->active)
        continue;
      transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, sub->alias);
      if (ack && ack->pending_window_count > 0)
        service_expired_pending_windows(t, conn, &sub->track_id, sub->alias,
                                        ack, now_ns);
    }
  }
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    if (!ts->active)
      continue;
    if (ts->pending_frontier_count == 0 &&
        (track_has_uncheckpointed_closed_group(ts) ||
         track_uncheckpointed_objects(ts) > QLINQ_RECOVERY_WINDOW_OBJECTS ||
         (ts->deferred_retire_count != 0 &&
          track_uncheckpointed_objects(ts) > 0)))
      (void)flush_recovery_checkpoint(t, ts);
    if (ts->deferred_retire_count != 0)
      (void)drain_deferred_retires(t, ts);
  }
}

static bool
pending_group_has_wire_progress(const transport_t *t,
                                const transport_pending_group_t *group) {
  if (group->open_emitted)
    return true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at((transport_t *)t, i);
    if (conn && (conn->fec_groups_delivered[group - t->pending_groups] ||
                 conn->fec_blocks_symbols_sent[group - t->pending_groups] > 0))
      return true;
  }
  return false;
}

static void populate_sent_cache_deadline(sent_object_cache_t *ce,
                                         const transport_deadline_meta_t *dl) {
  ce->origin_time_ns = dl->origin_time_ns;
  ce->expires_at_ns = dl->expires_at_ns;
  ce->has_finite_record = dl->has_finite_record;
  ce->explicit_unlimited = dl->explicit_unlimited;
}

static void store_expired_group_cache(transport_t *t, const moq_object_t *obj,
                                      const transport_pending_group_t *group,
                                      const publication_frame_meta_t *meta,
                                      uint16_t prev_k, bool protect) {
  if (!transport_sent_cache_store(&t->sent_cache, obj, group->symbol_count,
                                  group->symbol_count,
                                  (uint16_t)group->row_stride, !protect))
    return;
  sent_object_cache_t *ce = transport_sent_cache_find(
      &t->sent_cache, &obj->track_id, obj->group_id, obj->object_id);
  if (!ce)
    return;
  ce->symbol_framed = true;
  ce->policy_initialized = true;
  populate_sent_cache_deadline(ce, &meta->deadline);
  ce->max_framed_row_len = longest_row(meta, 0, group->symbol_count);
  ce->prev_block_k = prev_k;
}

static qlinq_send_result_t handle_expired_pending_group(
    transport_t *t, transport_fec_track_state_t *track_state,
    transport_track_group_slot_t *cur, transport_pending_group_t *group,
    const transport_track_profile_t *group_profile, const moq_object_t *obj,
    const publication_frame_meta_t *meta, uint64_t object_id, uint16_t prev_k,
    bool had_open_emitted, bool admitting_record, bool *expired) {
  bool all_systematic_delivered = had_open_emitted;
  if (all_systematic_delivered) {
    size_t active_conns = transport_connection_count(t);
    bool any_eligible = false;
    for (size_t c = 0; c < active_conns; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (!transport_publish_recipient_eligible(t, conn, &group->track_id))
        continue;
      any_eligible = true;
      if (conn->fec_blocks_symbols_sent[group - t->pending_groups] <
          group->symbol_count) {
        all_systematic_delivered = false;
        break;
      }
    }
    if (!any_eligible)
      all_systematic_delivered = false;
  }
  if (all_systematic_delivered && !group->retiring) {
    /* all source symbols already departed before deadline; close block with
     * zero late parity rather than retiring an already-transmitted block */
    if (group_profile->reactive_repair || group_profile->checkpoint_recovery) {
      bool protect = group_profile->checkpoint_recovery &&
                     checkpoint_cache_is_protected(t, &group->track_id);
      store_expired_group_cache(t, obj, group, meta, prev_k, protect);
    }
    return QLINQ_SEND_SENT;
  }
  group->retiring = true;
  if (had_open_emitted && group_profile->checkpoint_recovery &&
      !transport_sent_cache_find(&t->sent_cache, &obj->track_id, obj->group_id,
                                 obj->object_id)) {
    bool protect = checkpoint_cache_is_protected(t, &group->track_id);
    store_expired_group_cache(t, obj, group, meta, prev_k, protect);
  }
  note_group_window_expiry(cur, meta->deadline.expires_at_ns);
  if (!retire_pending_group(t, track_state, object_id)) {
    if (!checkpoint_blocks_retirement(t, track_state) && !admitting_record)
      return QLINQ_SEND_WOULD_BLOCK;
    if (group_profile->checkpoint_recovery)
      enqueue_deferred_retire(track_state, cur->group_id, object_id);
    (void)enqueue_block_frontier(t, track_state, cur->group_id, object_id,
                                 group->symbol_count, false, true,
                                 meta->deadline.expires_at_ns, false);
  }
  if (!had_open_emitted)
    t->stats.ep.publish_expired_before_wire += group->record_count;
  if (expired)
    *expired = true;
  return QLINQ_SEND_SENT;
}

static void update_closed_block_frontier(
    transport_t *t, transport_fec_track_state_t *track_state,
    transport_track_group_slot_t *cur, const transport_pending_group_t *group,
    const transport_track_profile_t *group_profile,
    const publication_frame_meta_t *meta, uint64_t object_id, uint16_t closed_k,
    bool had_open_emitted, bool emit_frontier) {
  if (cur->has_closed_block && cur->last_closed_object_id > object_id) {
    (void)enqueue_block_frontier(t, track_state, cur->group_id, object_id,
                                 closed_k, false, had_open_emitted,
                                 meta->deadline.expires_at_ns,
                                 meta->deadline.explicit_unlimited);
    return;
  }
  if (cur->has_closed_block && track_state->idle_frontier_pending &&
      (group->has_deadline_override || cur->last_closed_explicit_unlimited ||
       (cur->last_closed_expires_ns == 0) !=
           (meta->deadline.expires_at_ns == 0)))
    (void)enqueue_block_frontier(t, track_state, cur->group_id,
                                 cur->last_closed_object_id, cur->last_closed_k,
                                 false, true, cur->last_closed_expires_ns,
                                 cur->last_closed_explicit_unlimited);
  cur->last_closed_expires_ns = meta->deadline.expires_at_ns;
  cur->last_closed_explicit_unlimited = meta->deadline.explicit_unlimited;
  cur->has_closed_block = true;
  cur->last_closed_object_id = object_id;
  cur->last_closed_k = closed_k;
  uint64_t default_age =
      group_profile->policy.enabled
          ? (uint64_t)group_profile->policy.max_object_age_ms *
                UINT64_C(1000000)
          : 0;
  bool overrides_default =
      group->has_deadline_override || meta->deadline.explicit_unlimited ||
      (default_age &&
       (!meta->deadline.expires_at_ns ||
        (meta->deadline.expires_at_ns >= meta->deadline.origin_time_ns &&
         meta->deadline.expires_at_ns - meta->deadline.origin_time_ns >
             default_age)));
  if (had_open_emitted || emit_frontier || overrides_default) {
    track_state->idle_frontier_pending = false;
    (void)enqueue_block_frontier(
        t, track_state, cur->group_id, object_id, closed_k, false,
        had_open_emitted || overrides_default, meta->deadline.expires_at_ns,
        meta->deadline.explicit_unlimited);
  } else {
    int64_t now_ms = transport_now_ms(t);
    track_state->idle_frontier_pending = true;
    track_state->idle_frontier_due_ms =
        now_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS
            ? INT64_MAX
            : now_ms + QLINQ_GROUP_FLUSH_MS;
  }
}

static qlinq_send_result_t flush_group(transport_t *t,
                                       transport_pending_group_t *group,
                                       bool *expired, bool emit_frontier,
                                       bool admitting_record) {
  if (expired)
    *expired = false;
  if (group->size == 0)
    return QLINQ_SEND_SENT;
  transport_fec_track_state_t *track_state =
      find_fec_track_state(t, &group->track_id, true);
  if (!track_state) {
    reset_pending_group(group);
    return QLINQ_SEND_FAILED;
  }
  if ((track_state->max_group_initialized &&
       group->group_id < track_state->max_seen_group_id) ||
      track_is_group_closed(track_state, group->group_id)) {
    reset_pending_group(group);
    return QLINQ_SEND_INVALID;
  }
  if (!sync_fec_track_group(t, track_state, group)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  if (track_state->pending_frontier_count >= QLINQ_PENDING_FRONTIER_SLOTS &&
      !drain_pending_frontiers(t, track_state)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  /* A failed rolling checkpoint must be retried before admitting another
   * window. Otherwise a control-stream allocation failure can leave a gap
   * larger than the receiver's bounded recovery history. */
  transport_track_group_slot_t *cur =
      transport_fec_track_active_group(track_state);
  uint64_t object_id =
      pending_group_bucket_object_id(t, group - t->pending_groups, cur);
  transport_track_profile_t group_profile =
      transport_get_track_profile(t, &group->track_id);
  transport_deadline_meta_t deadline = group_deadline(group, &group_profile);
  if (!group_checkpoint_ready(t, track_state, object_id) &&
      (!deadline.expires_at_ns ||
       first_pending_object_id(t, &group->track_id, cur->group_id) <
           object_id)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  group->sealed_symbols = group->symbol_count;
  size_t fec_limit = publication_fec_limit(t, &group->track_id);
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!pending_group_has_wire_progress(t, group)) {
    bool all_ready = false;
    size_t peer_cap = resolve_group_symbol_capacity(
        t, &group->track_id, &group->route_policy, deadline.importance_class,
        group_limit, &all_ready);
    if (all_ready && peer_cap > QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
        peer_cap < group->row_stride) {
      if (!repack_pending_group_rows(group, peer_cap)) {
        reset_pending_group(group);
        return QLINQ_SEND_FAILED;
      }
    }
    uint16_t max_row = 0;
    for (uint16_t s = 0; s < group->symbol_count; s++) {
      if (group->rows[s].len > max_row)
        max_row = group->rows[s].len;
    }
    if (max_row > QLINQ_WIRE_SYMBOL_FRAME_SIZE && max_row < group->row_stride)
      (void)repack_pending_group_rows(group, max_row);
    group->symbol_size = group->row_stride;
  } else if (group->symbol_size == 0) {
    group->symbol_size = group->row_stride;
  }

  group->object_id = object_id;
  group->object_id_assigned = true;
  uint16_t prev_k = (cur->has_closed_block && object_id > 0 &&
                     cur->last_closed_object_id + 1U == object_id)
                        ? cur->last_closed_k
                        : 0;
  moq_object_t obj = {.track_id = group->track_id,
                      .route_policy = group->route_policy,
                      .group_id = cur->group_id,
                      .object_id = object_id,
                      .data = group->data,
                      .size = (size_t)group->symbol_count * group->row_stride,
                      .is_keyframe = group->is_keyframe,
                      .priority = group->priority};
  freeze_pending_group_row_deltas(group, group->symbol_count,
                                  transport_now_ns(t));
  deadline.origin_time_ns = group->origin_time_ns;
  uint16_t row_lens[QLINQ_MAX_PENDING_GROUP_SYMBOLS];
  for (size_t i = 0; i < group->symbol_count; i++)
    row_lens[i] = group->rows[i].len;
  publication_frame_meta_t meta = {.symbol_framed = true,
                                   .deadline = deadline,
                                   .row_lens = row_lens,
                                   .prev_block_k = prev_k};
  bool was_pending = group->pending;
  bool had_open_emitted = group->open_emitted;
  group->pending = true;
  if (pending_group_expired(t, group - t->pending_groups)) {
    qlinq_send_result_t exp_res = handle_expired_pending_group(
        t, track_state, cur, group, &group_profile, &obj, &meta, object_id,
        prev_k, had_open_emitted, admitting_record, expired);
    if (exp_res != QLINQ_SEND_SENT)
      return exp_res;
  } else {
    if (!publication_valid(t, &obj)) {
      if (was_pending || had_open_emitted) {
        if (cur->next_object_id <= object_id)
          cur->next_object_id = object_id + 1U;
        cur->has_objects = true;
      }
      reset_pending_group(group);
      return QLINQ_SEND_INVALID;
    }
    qlinq_send_result_t result =
        publish_object_ex(t, &obj, fec_limit, &meta, group);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return result;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS) {
      if (was_pending || had_open_emitted) {
        if (cur->next_object_id <= object_id)
          cur->next_object_id = object_id + 1U;
        cur->has_objects = true;
      }
      reset_pending_group(group);
      return result;
    }
  }
  uint16_t closed_k = group->symbol_count;
  bool retired_block = group->retiring;
  if (!retired_block)
    note_group_window_expiry(cur, meta.deadline.expires_at_ns);
  if (cur->next_object_id <= object_id)
    cur->next_object_id = object_id + 1U;
  cur->has_objects = true;
  track_state->finished = false;
  if (!retired_block && closed_k > 0)
    update_closed_block_frontier(t, track_state, cur, group, &group_profile,
                                 &meta, object_id, closed_k, had_open_emitted,
                                 emit_frontier);
  reset_pending_group(group);
  if (transport_get_track_profile(t, &track_state->track_id)
          .checkpoint_recovery &&
      cur->next_object_id % QLINQ_RECOVERY_WINDOW_OBJECTS == 0) {
    (void)flush_recovery_checkpoint(t, track_state);
  }
  return QLINQ_SEND_SENT;
}

bool transport_publish_flush_group_bucket(transport_t *t, size_t bucket_index) {
  if (!t || bucket_index >= TRANSPORT_MAX_GROUP_BUCKETS)
    return false;
  qlinq_send_result_t result =
      flush_group(t, &t->pending_groups[bucket_index], NULL, true, false);
  return result == QLINQ_SEND_SENT || result == QLINQ_SEND_NO_SUBSCRIBERS;
}

bool transport_publish_flush_grouped(transport_t *t) {
  if (!t)
    return false;
  bool all_flushed = true;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size == 0)
      continue;
    if (!transport_publish_flush_group_bucket(t, b))
      all_flushed = false;
  }
  return all_flushed;
}

bool transport_publish_flush(transport_t *t) {
  if (!transport_owner_ok(t) || !transport_publish_flush_grouped(t))
    return false;
  bool succeeded = true;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *slot =
        transport_fec_track_active_group_const(ts);
    if (ts->active && ts->idle_frontier_pending && slot->has_closed_block &&
        slot->last_closed_k > 0) {
      if (!enqueue_block_frontier(
              t, ts, slot->group_id, slot->last_closed_object_id,
              slot->last_closed_k, false, false, slot->last_closed_expires_ns,
              slot->last_closed_explicit_unlimited))
        succeeded = false;
    }
    if (ts->active && !drain_pending_frontiers(t, ts))
      succeeded = false;
    if (!flush_recovery_checkpoint(t, ts) || !drain_deferred_retires(t, ts))
      succeeded = false;
  }
  return succeeded;
}

bool transport_publish_finish_grouped(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      uint64_t *final_object_id,
                                      bool *has_objects) {
  if (!t || !track_id || !final_object_id || !has_objects)
    return false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size > 0 &&
        transport_track_id_equal(&t->pending_groups[b].track_id, track_id) &&
        !transport_publish_flush_group_bucket(t, b))
      return false;
  }
  transport_fec_track_state_t *state = find_fec_track_state(t, track_id, false);
  const transport_track_group_slot_t *slot =
      state ? transport_fec_track_active_group_const(state) : NULL;
  if (state && state->idle_frontier_pending && slot->has_closed_block &&
      slot->last_closed_k > 0 &&
      !enqueue_block_frontier(t, state, slot->group_id,
                              slot->last_closed_object_id, slot->last_closed_k,
                              false, false, slot->last_closed_expires_ns,
                              slot->last_closed_explicit_unlimited))
    return false;
  if (state && !drain_pending_frontiers(t, state))
    return false;
  *has_objects = slot && slot->has_objects && slot->next_object_id > 0;
  *final_object_id = *has_objects ? slot->next_object_id - 1U : 0;
  return true;
}

static bool publication_needs_group(transport_t *t, const moq_object_t *obj) {
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (transport_publish_recipient_eligible(t, conn, &obj->track_id))
      return true;
  }
  return false;
}

static bool record_fits_fec_limit(size_t rec_size, size_t fec_limit) {
  if (rec_size == 0 || rec_size > TRANSPORT_MAX_FEC_RECORD_SIZE ||
      fec_limit <= QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return false;
  size_t max_stride = fec_limit < QLINQ_FEC_MAX_SYMBOL_SIZE
                          ? fec_limit
                          : QLINQ_FEC_MAX_SYMBOL_SIZE;
  size_t max_payload = max_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
  size_t frags = (rec_size + max_payload - 1U) / max_payload;
  if (frags == 0 || frags > QLINQ_MAX_PENDING_GROUP_SYMBOLS)
    return false;
  if (frags > (SIZE_MAX - rec_size) / QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return false;
  return rec_size + frags * QLINQ_WIRE_SYMBOL_FRAME_SIZE <= fec_limit;
}

static qlinq_send_result_t select_group_bucket(transport_t *t,
                                               const moq_object_t *obj,
                                               size_t *out_bucket) {
  bool default_bucket = !obj->route_policy.enabled &&
                        obj->route_policy.tag == 0 &&
                        obj->fec_bucket_class == 0;
  if (default_bucket && (t->pending_groups[0].size == 0 ||
                         transport_group_matches_bucket(
                             &t->pending_groups[0], &obj->route_policy, 0))) {
    *out_bucket = 0;
    return QLINQ_SEND_SENT;
  }
  size_t matching = SIZE_MAX;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    const transport_pending_group_t *g = &t->pending_groups[b];
    if (!g->size || !transport_group_matches_bucket(g, &obj->route_policy,
                                                    obj->fec_bucket_class))
      continue;
    if (transport_track_id_equal(&g->track_id, &obj->track_id) &&
        g->priority == obj->priority) {
      matching = b;
      break;
    }
    if (matching == SIZE_MAX)
      matching = b;
  }
  if (matching != SIZE_MAX) {
    *out_bucket = matching;
    return QLINQ_SEND_SENT;
  }
  for (size_t i = 0; i < TRANSPORT_MAX_GROUP_BUCKETS; i++) {
    size_t b = default_bucket ? i : (i + 1U) % TRANSPORT_MAX_GROUP_BUCKETS;
    if (t->pending_groups[b].size == 0) {
      *out_bucket = b;
      return QLINQ_SEND_SENT;
    }
  }
  for (size_t i = 0; i < TRANSPORT_MAX_GROUP_BUCKETS; i++) {
    size_t b = (i + 1U) % TRANSPORT_MAX_GROUP_BUCKETS;
    qlinq_send_result_t res =
        flush_group(t, &t->pending_groups[b], NULL, true, false);
    if (res == QLINQ_SEND_SENT || res == QLINQ_SEND_NO_SUBSCRIBERS) {
      *out_bucket = b;
      return QLINQ_SEND_SENT;
    }
    if (res != QLINQ_SEND_WOULD_BLOCK && res != QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_FAILED;
  }
  return QLINQ_SEND_WOULD_BLOCK;
}

static qlinq_send_result_t group_record(transport_t *t, const moq_object_t *obj,
                                        size_t fec_limit) {
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!record_fits_fec_limit(obj->size, fec_limit) ||
      !track_group_within_lifetime(t, &obj->track_id, obj->group_id))
    return QLINQ_SEND_INVALID;
  size_t bucket_index;
  qlinq_send_result_t selection = select_group_bucket(t, obj, &bucket_index);
  if (selection != QLINQ_SEND_SENT)
    return selection;
  transport_pending_group_t *group = &t->pending_groups[bucket_index];

  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    transport_pending_group_t *other = &t->pending_groups[b];
    if (other != group && other->size && other->group_id < obj->group_id &&
        transport_track_id_equal(&other->track_id, &obj->track_id) &&
        !transport_publish_flush_group_bucket(t, b))
      return QLINQ_SEND_WOULD_BLOCK;
  }
  transport_track_profile_t rec_profile =
      transport_get_track_profile(t, &obj->track_id);
  uint64_t rec_now_ns = transport_now_ns(t);
  uint64_t rec_expires_ns = 0;
  if (!transport_repair_policy_record_expiry_ns(
          &rec_profile.policy, obj->deadline_mode, obj->deadline_budget_us,
          rec_now_ns, &rec_expires_ns))
    return QLINQ_SEND_INVALID;

  bool must_flush = false;
  if (group->size > 0) {
    size_t max_payload = group->row_stride > QLINQ_WIRE_SYMBOL_FRAME_SIZE
                             ? group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE
                             : 1U;
    size_t frags = (obj->size + max_payload - 1U) / max_payload;
    size_t framed_add = obj->size + frags * QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t growth = coalesced_record_growth(group, obj->size);
    if (growth != 0) {
      frags = 0;
      framed_add = growth;
    }
    /* A single large DATA record still uses the PR3 closed-block limit.
     * Bound only growth of the open systematic window. */
    size_t window_limit =
        (obj->track_id.flags & MOQ_TRACK_FLAG_FEC_ENABLED) &&
                !(obj->track_id.flags & MOQ_TRACK_FLAG_FEC_RATELESS)
            ? QLINQ_RS_SUBBLOCK_MAX_SYMBOLS
            : QLINQ_MAX_PENDING_GROUP_SYMBOLS;
    bool rec_is_explicit_unlim =
        rec_expires_ns == 0 && obj->deadline_mode == QLINQ_DEADLINE_NONE;
    bool min_member_expired =
        group->min_expires_ns != 0 && transport_policy_remaining_horizon_ns(
                                          group->min_expires_ns, rec_now_ns,
                                          QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0;
    bool extends_open_deadline =
        group->open_emitted && group->deadline_resolved &&
        ((!group->has_unlimited_record &&
          (rec_expires_ns == 0 || rec_expires_ns > group->max_expires_ns)) ||
         (group->has_unlimited_record &&
          !group->has_explicit_unlimited_record && rec_is_explicit_unlim));
    must_flush =
        min_member_expired || extends_open_deadline || group->pending ||
        pending_group_expired(t, group - t->pending_groups) ||
        !transport_track_id_equal(&group->track_id, &obj->track_id) ||
        group->group_id != obj->group_id || group->priority != obj->priority ||
        !transport_group_matches_bucket(group, &obj->route_policy,
                                        obj->fec_bucket_class) ||
        group->record_count >= QLINQ_MAX_PENDING_GROUP_RECORDS ||
        group->symbol_count + frags > window_limit ||
        framed_add > group_limit || group->size > group_limit - framed_add;
  }

  if (must_flush) {
    bool switching_track =
        !transport_track_id_equal(&group->track_id, &obj->track_id);
    qlinq_send_result_t result =
        flush_group(t, group, NULL, switching_track, true);
    /* This record has not been admitted while an earlier group is pending,
     * even when that group has already reached some recipients. */
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_WOULD_BLOCK;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS)
      return QLINQ_SEND_FAILED;
    if (!track_group_within_lifetime(t, &obj->track_id, obj->group_id))
      return QLINQ_SEND_INVALID;
  }

  uint64_t now = transport_now_ms(t);
  if (group->size == 0) {
    size_t count = transport_connection_count(t);
    for (size_t i = 0; i < count; i++) {
      transport_conn_t *peer = transport_connection_at(t, i);
      peer->fec_groups_delivered[group - t->pending_groups] = false;
      peer->has_pinned_open_paths[group - t->pending_groups] = false;
      peer->fec_blocks_symbols_sent[group - t->pending_groups] = 0;
      peer->fec_blocks_total_planned[group - t->pending_groups] = 0;
    }
    group->started_at_ms = now;
    group->origin_time_ns = group->started_at_ns = rec_now_ns;
    group->flush_retry_at_ms = 0;
    group->flush_retry_cache_releases = 0;
    group->track_id = obj->track_id;
    group->group_id = obj->group_id;
    group->priority = obj->priority;
    group->is_keyframe = obj->is_keyframe;
    group->route_policy = obj->route_policy;
    group->fec_bucket_class = obj->fec_bucket_class;
    group->object_id = 0;
    group->object_id_assigned = false;
    group->symbol_size = 0;
    group->symbol_count = 0;
    group->sealed_symbols = 0;
    group->raw_size = 0;
    group->record_count = 0;
    group->open_emitted = false;
    group->retiring = false;
    uint8_t importance_class = transport_classify_object_importance(
        &obj->track_id, obj->is_keyframe, obj->priority,
        rec_profile.checkpoint_recovery, rec_expires_ns, NULL);
    group->row_stride =
        resolve_group_symbol_capacity(t, &obj->track_id, &obj->route_policy,
                                      importance_class, group_limit, NULL);
    if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE)
      return QLINQ_SEND_INVALID;
  } else if (obj->is_keyframe) {
    group->is_keyframe = true;
  }

  if (obj->size > SIZE_MAX - group->raw_size ||
      !ensure_group_raw_capacity(group, group->raw_size + obj->size))
    return QLINQ_SEND_FAILED;
  bool rec_exp_unlim =
      rec_expires_ns == 0 && obj->deadline_mode == QLINQ_DEADLINE_NONE;
  group->raw_records[group->record_count] =
      (transport_pending_raw_record_t){.offset = group->raw_size,
                                       .length = obj->size,
                                       .expires_ns = rec_expires_ns,
                                       .explicit_unlimited = rec_exp_unlim};
  memcpy(group->raw_data + group->raw_size, obj->data, obj->size);
  group->raw_size += obj->size;
  group->deadline_resolved = true;
  if (obj->deadline_mode != QLINQ_DEADLINE_INHERIT)
    group->has_deadline_override = true;
  if (rec_expires_ns == 0) {
    group->has_unlimited_record = true;
    if (rec_exp_unlim)
      group->has_explicit_unlimited_record = true;
  } else {
    if (group->min_expires_ns == 0 || rec_expires_ns < group->min_expires_ns)
      group->min_expires_ns = rec_expires_ns;
    if (rec_expires_ns > group->max_expires_ns)
      group->max_expires_ns = rec_expires_ns;
  }

  if (!pack_record_into_group_rows(group, (uint8_t)group->record_count,
                                   obj->data, obj->size, rec_expires_ns,
                                   rec_exp_unlim, true)) {
    if (group->record_count == 0)
      reset_pending_group(group);
    return QLINQ_SEND_FAILED;
  }
  group->record_count++;

  if (obj->flush_fec_block ||
      group->record_count >= QLINQ_MAX_PENDING_GROUP_RECORDS ||
      group->size >= group_limit || group->symbol_count >= 32U) {
    bool expired;
    qlinq_send_result_t result = flush_group(t, group, &expired, false, false);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL) {
      if (obj->flush_fec_block)
        group->pending = true;
      return QLINQ_SEND_BUFFERED;
    }
    /* an expired block's object id is retired; the caller must not retry it */
    if (result == QLINQ_SEND_SENT && expired)
      return QLINQ_SEND_PARTIAL;
    return result == QLINQ_SEND_SENT && !expired ? QLINQ_SEND_SENT
                                                 : QLINQ_SEND_FAILED;
  }
  if (group->sealed_symbols > 0)
    emit_open_systematic_symbols(t, group);
  return QLINQ_SEND_BUFFERED;
}

static qlinq_send_result_t publish_reliable(transport_t *t,
                                            const moq_object_t *obj) {
  if (obj->size > t->limits.max_reliable_record_bytes)
    return QLINQ_SEND_INVALID;
  size_t active_count = transport_connection_count(t);
  size_t eligible = 0, reserved_bytes = 0, reserved_vectors = 0;
  /* Preflight every recipient before writing any frame. A full stream or
   * endpoint budget is retryable without duplicating earlier recipients. */
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
      continue;
    if (obj->size > conn->negotiated_limits.max_reliable_record_bytes)
      return QLINQ_SEND_INVALID;
    eligible++;
    track_subscription_t *sub =
        transport_subscriptions_find(&conn->send_subscriptions, &obj->track_id);
    quicly_stream_t *stream = conn->stream;
    size_t frame_len = QLINQ_WIRE_FRAME_HEADER_SIZE + obj->size;
    if (sub) {
      if (!sub->stream || !quicly_sendstate_is_open(&sub->stream->sendstate)) {
        sub->stream = NULL;
        int err = quicly_open_stream(conn->quic, &sub->stream, 1);
        if (err != 0 || !sub->stream) {
          transport_log(t, QLINQ_LOG_ERROR, "stream", conn->id, SIZE_MAX,
                        "failed to open reliable track stream: %d", err);
          return QLINQ_SEND_FAILED;
        }
      }
      stream = sub->stream;
      transport_stream_ctx_t *ctx = stream->data;
      if (ctx && ctx->route_policy_set &&
          !qlinq_route_policy_equal(&ctx->route_policy, &obj->route_policy) &&
          (ctx->retained_frame_bytes != 0 ||
           ctx->streambuf.egress.vecs.size != 0))
        return QLINQ_SEND_WOULD_BLOCK;
      frame_len += QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE;
    }
    if (!transport_stream_can_accept_batch(stream, frame_len, &reserved_bytes,
                                           &reserved_vectors)) {
      t->stats.ep.publish_blocked_stream_sendbuf++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
  }
  size_t delivered = 0;
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
      continue;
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
    bool written =
        sub ? transport_stream_write_object_frame(sub->stream, sub->alias, obj)
            : transport_send_unicast(t, conn, obj->data, obj->size);
    if (!written) /* Allocation failure after preflight remains explicit. */
      return delivered ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    t->stats.ep.reliable_payload_bytes_sent += obj->size;
    t->stats.ep.reliable_framing_bytes_sent +=
        QLINQ_WIRE_FRAME_HEADER_SIZE +
        (sub ? QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE : 0U);
    delivered++;
  }
  return eligible == 0 ? QLINQ_SEND_NO_SUBSCRIBERS : QLINQ_SEND_SENT;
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
      if (collect_flexicast_cohort_state(t, fc, flow, &obj->track_id,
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
      fp_t rel_owd = slot->owd_initialized && slot->telemetry_path == nat
                         ? slot->latest_owd_fp
                         : 0;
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
    if (!recipient_eligible_for_meta(t, conn, track_id, &cmeta))
      continue;
    member_count++;
    size_t lim =
        transport_publication_symbol_size(conn, route, importance_class);
    if (lim == 0) {
      if (route->enabled || conn_has_queue_full_send_path(t, conn))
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
      if (!recipient_eligible_for_meta(t, conn, track_id, &cmeta))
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
    uint64_t expires_at_ns) {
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
          flexicast_flow_matches_meta(t, flow, &track_obj->track_id, &cmeta) &&
          flow->data_queue.count != 0)
        return false;
    }
  }
#endif
  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!recipient_eligible_for_meta(t, conn, &track_obj->track_id, &cmeta))
      continue;
    if (transport_stream_control_pending(conn->stream) ||
        conn->dgram_stage_count != 0)
      return false;
    if (conn->admission_retry_at_ns > now_ns &&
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
      find_fec_track_state(t, &obj->track_id, true);
  if (!track_state)
    return QLINQ_SEND_FAILED;

  bool resuming = track_state->subblock_resume.active &&
                  track_state->subblock_resume.group_id == obj->group_id &&
                  track_state->subblock_resume.frame_id == obj->object_id;
  if (!resuming && symbol_size <= QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE)
    return QLINQ_SEND_INVALID;
  if (!resuming &&
      !track_group_within_lifetime(t, &obj->track_id, obj->group_id))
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
      return QLINQ_SEND_PARTIAL;
    }
    frame.has_finite_record = frame.expires_at_ns != 0;
    classify_publication_source(&frame, obj, &profile);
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
        select_fec_track_group_slot(track_state, obj->group_id);
    if (!gslot)
      return QLINQ_SEND_INVALID;
    if (subblock_count >= 2U)
      gslot->subblocked_group = true;
    if (obj->object_id > gslot->next_object_id)
      gslot->next_object_id = obj->object_id;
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
          .budget_delta_us = compute_origin_budget_us(frame.origin_time_ns,
                                                      frame.expires_at_ns,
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
    qlinq_send_result_t last_res =
        publish_object_ex(t, &sub_obj, fec_limit, &sub_meta, NULL);
    if (last_res == QLINQ_SEND_SENT || last_res == QLINQ_SEND_PARTIAL) {
      note_group_window_expiry(slot, frame.expires_at_ns);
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
      if (subblock_deadline_terminally_unsendable(t, &sub_obj, cohort_id,
                                                  frame.expires_at_ns)) {
        memset(&track_state->subblock_resume, 0,
               sizeof(track_state->subblock_resume));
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

static qlinq_send_result_t
publish_object_ex(transport_t *t, const moq_object_t *obj, size_t fec_limit,
                  const publication_frame_meta_t *meta,
                  transport_pending_group_t *group) {
  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (profile.reliable)
    return publish_reliable(t, obj);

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
  publication_frame_meta_t resolved =
      meta ? *meta : (publication_frame_meta_t){0};
  if (retained && retained->policy_initialized) {
    resolved.deadline = (transport_deadline_meta_t){
        .origin_time_ns = retained->origin_time_ns,
        .expires_at_ns = retained->expires_at_ns,
        .has_finite_record = retained->has_finite_record,
        .explicit_unlimited = retained->explicit_unlimited};
  } else if (!meta) {
    resolved.deadline.origin_time_ns = transport_now_ns(t);
    if (!transport_repair_policy_record_expiry_ns(
            &profile.policy, obj->deadline_mode, obj->deadline_budget_us,
            resolved.deadline.origin_time_ns, &resolved.deadline.expires_at_ns))
      return QLINQ_SEND_INVALID;
    resolved.deadline.explicit_unlimited =
        obj->deadline_mode == QLINQ_DEADLINE_NONE;
    resolved.deadline.has_finite_record = resolved.deadline.expires_at_ns != 0;
  }
  if (!meta || (retained && retained->policy_initialized))
    classify_publication_source(&resolved.deadline, obj, &profile);
  meta = &resolved;
  if (profile.checkpoint_recovery && !retained)
    reap_expired_sent_cache(t, transport_now_ns(t));
  bool protect_repair_cache = profile.checkpoint_recovery &&
                              !meta->deadline.expires_at_ns &&
                              checkpoint_cache_is_protected(t, &obj->track_id);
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
    if (!recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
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
      note_full_datagram_queues(conn);
      return QLINQ_SEND_WOULD_BLOCK;
    }
    if (limit != 0 &&
        (estimate_symbol_size == 0 || limit < estimate_symbol_size))
      estimate_symbol_size = limit;
  }
  if (recipients == 0) {
    publish_log_no_recipients(t, &obj->track_id);
    return QLINQ_SEND_NO_SUBSCRIBERS;
  }
  if (!group && !symbol_framed &&
      !track_group_within_lifetime(t, &obj->track_id, obj->group_id))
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
      if (recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
        note_full_datagram_queues(conn);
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
          find_fec_track_state(t, &obj->track_id, false);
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
      entry->max_framed_row_len = longest_row(meta, 0, data_symbols);
      entry->prev_block_k = meta->prev_block_k;
    }
    size_t capacity = entry->recipient_count;
    for (size_t c = 0; c < active_count; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (recipient_eligible_for_meta(t, conn, &obj->track_id, meta) &&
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
  uint16_t recipient_totals[TRANSPORT_HARD_MAX_CONNECTIONS] = {0};

#if QUICLY_HAVE_FLEXICAST
  struct {
    transport_flexicast_flow_t *flow;
    uint16_t total_symbols;
    bool complete;
  } sent_flows[TRANSPORT_FLEXICAST_MAX_FLOWS];
  size_t sent_flow_count = 0;
  bool flexicast_backpressure = false;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && t->is_server && fc) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (!flow->active || !flow->source ||
          !transport_track_id_equal(&flow->track_id, &obj->track_id) ||
          fc->listening_members(flow) == 0 ||
          !flexicast_flow_matches_meta(t, flow, &obj->track_id, meta))
        continue;
      uint16_t sent_symbols = 0;
      qlinq_send_result_t result = publish_datagram_to_flexicast(
          t, flow, obj, &profile, symbol_size, data_symbols, &cached_symbols,
          &cached_total_symbols, &sent_symbols, meta, group);
      if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) {
        if (sent_symbols > maximum_sent_symbols)
          maximum_sent_symbols = sent_symbols;
        sent_flows[sent_flow_count].flow = flow;
        sent_flows[sent_flow_count].total_symbols = sent_symbols;
        sent_flows[sent_flow_count++].complete = result == QLINQ_SEND_SENT;
        partially_queued |= result == QLINQ_SEND_PARTIAL;
      } else if (result == QLINQ_SEND_WOULD_BLOCK) {
        failure = QLINQ_SEND_WOULD_BLOCK;
        flexicast_backpressure = true;
        break;
      }
    }
  }
#endif

  for (size_t c = 0; c < active_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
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
    if (flexicast_backpressure)
      continue;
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
    qlinq_send_result_t result = publish_datagram_to_conn(
        t, conn, obj, &profile, symbol_size, conn_est_symbol_size, data_symbols,
        fixed_repair ? recipient_totals[c] : 0, &cached_symbols,
        &cached_total_symbols, &sent_symbols, meta, group);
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
        find_fec_track_state(t, &obj->track_id, true);
    if (ts) {
      memset(&ts->subblock_resume, 0, sizeof(ts->subblock_resume));
      transport_track_group_slot_t *gs =
          select_fec_track_group_slot(ts, obj->group_id);
      if (gs) {
        note_group_window_expiry(gs, meta->deadline.expires_at_ns);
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
        cached_entry->max_framed_row_len = longest_row(meta, 0, data_symbols);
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
        populate_sent_cache_deadline(cached_entry, &meta->deadline);
      }
    }
  }

  if (partially_queued || (delivered > 0 && delivered != eligible))
    return QLINQ_SEND_PARTIAL;
  if (delivered == 0) {
    if (eligible == 0) {
      publish_log_no_recipients(t, &obj->track_id);
      return QLINQ_SEND_NO_SUBSCRIBERS;
    }
    return failure;
  }
  return QLINQ_SEND_SENT;
}

static qlinq_send_result_t publish_record(transport_t *t,
                                          const moq_object_t *obj) {
  if (!obj || obj->deadline_mode > QLINQ_DEADLINE_NONE ||
      !transport_track_id_valid(&obj->track_id) ||
      !qlinq_route_policy_valid(&obj->route_policy))
    return QLINQ_SEND_INVALID;
  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (profile.reliable && obj->deadline_mode == QLINQ_DEADLINE_FINITE)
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
        find_fec_track_state(t, &obj->track_id, false);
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
        find_fec_track_state(t, &obj->track_id, false)->subblock_resume.active =
            false;
        t->stats.ep.publish_expired_before_wire++;
        return QLINQ_SEND_PARTIAL;
      }
      effective_obj.route_policy = state->subblock_resume.route_policy;
    }
  }
  if (!publication_valid(t, &effective_obj))
    return QLINQ_SEND_INVALID;
  size_t fec_limit = publication_fec_limit(t, &effective_obj.track_id);
  if (profile.grouped_records) {
    if (!record_fits_fec_limit(obj->size, fec_limit))
      return QLINQ_SEND_INVALID;
    if (publication_needs_group(t, &effective_obj))
      return group_record(t, &effective_obj, fec_limit);
  }
  return publish_object(t, &effective_obj, fec_limit, NULL);
}

qlinq_send_result_t transport_publish_ex(transport_t *t,
                                         const moq_object_t *obj) {
  if (!transport_owner_ok(t))
    return QLINQ_SEND_INVALID;
  qlinq_send_result_t result = publish_record(t, obj);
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

bool transport_publish(transport_t *t, const moq_object_t *obj) {
  qlinq_send_result_t result = transport_publish_ex(t, obj);
  return result == QLINQ_SEND_SENT || result == QLINQ_SEND_BUFFERED ||
         result == QLINQ_SEND_NO_SUBSCRIBERS;
}

bool transport_finish_track(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id) ||
      !transport_get_track_profile(t, &track_id).checkpoint_recovery)
    return false;

  uint64_t final_object_id = 0;
  bool has_objects = false;
  if (!transport_publish_finish_grouped(t, &track_id, &final_object_id,
                                        &has_objects))
    return false;
  transport_fec_track_state_t *fin_state =
      find_fec_track_state(t, &track_id, false);
  if (has_objects && fin_state &&
      (track_has_uncheckpointed_closed_group(fin_state) ||
       track_uncheckpointed_objects(fin_state) >
           QLINQ_RECOVERY_WINDOW_OBJECTS) &&
      !flush_recovery_checkpoint(t, fin_state))
    return false;

  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        conn_is_checkpoint_subscriber(conn, &track_id, !has_objects);
    if (!sub)
      continue;
    bool checkpoints_capable =
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) != 0;
    uint8_t alias = sub->alias;
    size_t needed = QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_END_SIZE;
    if (checkpoints_capable) {
      transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, alias);
      if (!ack->participating)
        transport_publish_checkpoint_member_added(t, conn, &track_id, alias);
      service_expired_pending_windows(t, conn, &track_id, alias, ack,
                                      transport_now_ns(t));
      const transport_fec_track_state_t *fstate =
          find_fec_track_state(t, &track_id, false);
      const transport_track_group_slot_t *fgs =
          fstate ? transport_fec_track_active_group_const(fstate) : NULL;
      uint64_t final_gid = (fgs && fgs->active) ? fgs->group_id : 0;
      uint64_t pre_tail_first = 0;
      bool opens_tail_window =
          has_objects &&
          (!fgs || !fgs->active || !fgs->checkpoint_initialized ||
           final_object_id > fgs->last_checkpoint_object_id) &&
          checkpoint_clip_window_for_member(ack, final_gid, 0, final_object_id,
                                            &pre_tail_first);
      if (opens_tail_window &&
          ack->pending_window_count >= QLINQ_RECOVERY_MAX_WINDOWS &&
          !retire_head_finite_pending_window(t, conn, &track_id, alias, ack,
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
        needed +=
            QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_CHECKPOINT_SIZE;
    }
    if (!transport_stream_can_accept(conn->stream, needed, false))
      return false;
  }

  bool found = false;
  bool succeeded = true;
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    const track_subscription_t *sub =
        conn_is_checkpoint_subscriber(conn, &track_id, !has_objects);
    if (!sub)
      continue;
    bool checkpoints_capable =
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) != 0;
    uint8_t alias = sub->alias;
    found = true;
    transport_checkpoint_ack_state_t *ack = NULL;
    if (checkpoints_capable) {
      ack = transport_checkpoint_ack(conn, alias);
      if (!flush_checkpoint_baseline(t, conn, alias, ack)) {
        succeeded = false;
        continue;
      }
    }
    transport_fec_track_state_t *fstate =
        find_fec_track_state(t, &track_id, false);
    const transport_track_group_slot_t *fgs =
        fstate ? transport_fec_track_active_group_const(fstate) : NULL;
    uint64_t final_group_id = (fgs && fgs->active) ? fgs->group_id : 0;
    if (!transport_stream_can_accept(
            conn->stream,
            QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_END_SIZE, false) ||
        !transport_stream_write_track_end_frame(
            conn->stream, alias, final_group_id, final_object_id)) {
      succeeded = false;
      continue;
    }
    t->stats.ep.track_ends_sent++;
    if (ack && has_objects) {
      uint64_t tail_first = 0;
      bool has_unannounced = checkpoint_clip_window_for_member(
          ack, final_group_id, 0, final_object_id, &tail_first);
      checkpoint_mark_sent(t, ack, final_group_id, final_object_id);
      if (has_unannounced &&
          ack->pending_window_count < QLINQ_RECOVERY_MAX_WINDOWS) {
        uint64_t tail_exp =
            (fgs && fgs->active && fgs->window_deadline_tracked &&
             !fgs->window_has_unlimited)
                ? fgs->window_max_expires_ns
                : 0U;
        append_pending_window(ack, final_group_id, tail_first, final_object_id,
                              tail_exp);
      }
    }
  }
  transport_fec_track_state_t *state =
      find_fec_track_state(t, &track_id, false);
  if (state && has_objects && (!found || succeeded)) {
    transport_track_group_slot_t *sgs = transport_fec_track_active_group(state);
    sgs->checkpoint_initialized = true;
    sgs->last_checkpoint_object_id = final_object_id;
    if (state->deferred_retire_count != 0 && !drain_deferred_retires(t, state))
      return false;
    state->finished = true;
    if (!found && fec_track_is_reclaimable(t, state))
      memset(state, 0, sizeof(*state));
  }
  return !found || succeeded;
}
