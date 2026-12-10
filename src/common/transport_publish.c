#include "transport_publish.h"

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
  bool has_explicit_expiry;
  bool explicit_unlimited;
  bool has_finite_record;
  uint64_t origin_time_ns;
  uint64_t expires_at_ns;
  const uint16_t *row_lens;
  size_t row_stride;
  uint64_t subblock_cohort_id;
  uint16_t prev_block_k;
} publication_frame_meta_t;

static qlinq_send_result_t
publish_object_ex(transport_t *t, const moq_object_t *obj, size_t fec_limit,
                  const publication_frame_meta_t *meta, bool grouped);

static qlinq_send_result_t publish_object(transport_t *t,
                                          const moq_object_t *obj,
                                          size_t fec_limit, bool grouped) {
  return publish_object_ex(t, obj, fec_limit, NULL, grouped);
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

/* A publication can become ineligible between grouped flushes. Preserve the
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
      obj->deadline_mode > QLINQ_DEADLINE_NONE || (obj->size > 0 && !obj->data))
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
  uint64_t at = wait > UINT64_MAX - now_ns ? UINT64_MAX : now_ns + wait;
  if (conn->admission_retry_at_ns == 0 || at < conn->admission_retry_at_ns)
    conn->admission_retry_at_ns = at;
}

typedef struct {
  transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
  size_t path_count;
  transport_schedule_t schedule;
  size_t symbol_size, estimate_symbol_size, data_symbols, total_symbols;
  size_t skip_prefix;
  uint64_t origin_time_ns;
  uint64_t expires_at_ns;
  uint8_t importance_class;
  bool checkpoint_recovery;
  bool has_finite_record;
  bool explicit_unlimited;
  bool multipath_budget;
  bool credit_eligible;
  bool peer_trimmed_parity;
} publication_plan_t;

typedef struct {
  uint8_t **data, **parity;
} publication_symbols_t;

_Static_assert(TRANSPORT_POLICY_PATHS >= TRANSPORT_MAX_SEND_PATHS,
               "policy path capacity must cover send-capable QUIC paths");

static size_t collect_publication_paths_ex(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now, uint8_t importance_class,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  size_t active_paths = 0;
  transport_path_mask_t native_seen = {0};
  uint64_t measure_now = transport_now_ms(t);
  transport_phase5_refresh_paths(t, conn, measure_now, false);
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  for (size_t physical = 0; physical < t->socket_count; physical++) {
    for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
      if (transport_path_mask_test(&native_seen, native))
        continue;
      if (!transport_phase5_path_is_schedulable(conn, native, measure_now))
        continue;
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
          !quicly_is_path_available(conn->quic, native) ||
          transport_path_is_suspect(&stats) ||
          transport_path_socket_for_source(local_addrs, t->socket_count,
                                           &stats.local.sa) != physical)
        continue;
      size_t queued = transport_conn_num_datagrams_path(conn, native);
      size_t evictable = 0;
      size_t limit = transport_datagram_payload_limit_for_class(
          conn, native, importance_class, &evictable);
      if (limit == 0 || limit < payload_bytes)
        continue;
      if (active_paths == TRANSPORT_MAX_SEND_PATHS)
        return active_paths;
      size_t mapped = native;
      transport_publication_path_t *candidate = &paths[active_paths];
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
      size_t max_frames =
          quicly_get_max_datagram_frames_path(conn->quic, mapped);
      size_t free_slots = max_frames > queued ? max_frames - queued : 0U;
      size_t avail_slots = free_slots + evictable;
      if (avail_slots > max_frames)
        avail_slots = max_frames;
      size_t queued_ahead =
          transport_conn_queued_ahead_for_class(conn, mapped, importance_class);
      candidate->quic = mapped;
      candidate->payload_limit = limit;
      candidate->available = avail_slots;
      candidate->sample = transport_path_estimate(
          &stats, queued_ahead, t->sockets[physical].egress.bytes,
          estimate_symbol_size, relative_owd);
      candidate->sample.p =
          transport_path_recent_loss(measured ? &path->measurement : NULL);
      bool use_mp_cap =
          t->socket_count > 1U || quicly_is_multipath(conn->quic) != 0;
      if (use_mp_cap) {
        /* datagram groups leave QLINQ's queue quickly, but remain serialized by
         * QUIC until the path ACKs them; include that outstanding work in
         * multipath pathflow input so a fast path is not repeatedly selected
         * simply because its local queue has drained */
        size_t in_flight = stats.bytes_in_flight / estimate_symbol_size +
                           (stats.bytes_in_flight % estimate_symbol_size != 0);
        candidate->sample.q = in_flight > FP_SAFE_WHOLE - candidate->sample.q
                                  ? FP_SAFE_WHOLE
                                  : candidate->sample.q + in_flight;
      }
      if (!path->state_overridden) {
        fp_t cap = use_mp_cap ? transport_path_probe_cap(
                                    measured ? &path->measurement : NULL,
                                    &stats, estimate_symbol_size, measure_now)
                              : FP_FROM_INT(FP_SAFE_WHOLE);
        if (candidate->sample.b > cap)
          candidate->sample.b = cap;
        /* use current estimate rather than lagging ewma for admission rate */
        fp_t rate = candidate->sample.b;
        if (rate > cap)
          rate = cap;
        /* supply admission headroom up to capacity ceiling so cwnd can grow */
        rate = transport_path_admission_rate(rate, cap);
        size_t reserved =
            transport_path_budget_update(&path->budget, rate, admission_now);
        if (use_mp_cap && reserved > candidate->sample.q)
          candidate->sample.q = reserved;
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
  return active_paths;
}

static size_t collect_publication_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  return collect_publication_paths_ex(t, conn, estimate_symbol_size,
                                      payload_bytes, admission_now,
                                      TRANSPORT_DGRAM_DISPOSABLE_DELTA, paths);
}

size_t transport_publish_collect_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now,
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS]) {
  return collect_publication_paths(t, conn, estimate_symbol_size, payload_bytes,
                                   admission_now, paths);
}

size_t transport_publish_collect_native_paths_for_class(
    transport_t *t, transport_conn_t *conn, size_t symbol_bytes,
    size_t payload_bytes, uint64_t now_ns, uint8_t importance_class,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  return collect_publication_paths_ex(t, conn, symbol_bytes, payload_bytes,
                                      now_ns, importance_class, paths);
}

size_t transport_publish_collect_native_paths(
    transport_t *t, transport_conn_t *conn, size_t symbol_bytes,
    size_t payload_bytes, uint64_t now_ns,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  return collect_publication_paths(t, conn, symbol_bytes, payload_bytes, now_ns,
                                   paths);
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
  if (horizon != FP_MAX && !slot->state_overridden)
    return path->rate_known ? path->sample.l : 0;
  return path->state.l_ewma;
}

static bool track_has_listening_flexicast(const transport_t *t,
                                          const moq_track_id_t *track_id);

static uint64_t compute_origin_budget_us(uint64_t origin_time_ns,
                                         uint64_t inner_expires_ns,
                                         bool explicit_unlimited) {
  if (inner_expires_ns == 0)
    return explicit_unlimited ? QLINQ_WIRE_BUDGET_EXPLICIT_NONE
                              : QLINQ_WIRE_BUDGET_NONE;
  if (inner_expires_ns <= origin_time_ns)
    return QLINQ_WIRE_BUDGET_EXPIRED;
  uint64_t rem_us = (inner_expires_ns - origin_time_ns) / UINT64_C(1000);
  if (rem_us == 0)
    return 1U;
  return rem_us > QLINQ_WIRE_BUDGET_MAX_FINITE ? QLINQ_WIRE_BUDGET_MAX_FINITE
                                               : rem_us;
}

static bool resolve_publication_explicit_unlimited(
    const transport_t *t, const moq_object_t *obj,
    const sent_object_cache_t *retained, const publication_frame_meta_t *meta,
    bool grouped) {
  if (retained && retained->policy_initialized)
    return retained->explicit_unlimited;
  if (meta && meta->has_explicit_expiry)
    return meta->explicit_unlimited;
  if (grouped && t->pending_group.size != 0)
    return t->pending_group.has_explicit_unlimited_record;
  return obj && obj->deadline_mode == QLINQ_DEADLINE_NONE;
}

static uint64_t
resolve_pending_group_expiry_ns(const transport_t *t,
                                const transport_track_profile_t *profile) {
  const transport_pending_group_t *g = &t->pending_group;
  if (g->size == 0)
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

static uint64_t
resolve_publication_expiry_ns(transport_t *t, const moq_object_t *obj,
                              const transport_track_profile_t *profile,
                              const sent_object_cache_t *retained,
                              const publication_frame_meta_t *meta,
                              bool grouped, uint64_t now_ns) {
  uint64_t retained_exp = transport_sent_cache_expires_ns(retained);
  if (retained && (retained_exp != 0 || retained->policy_initialized))
    return retained_exp;
  if (meta && meta->has_explicit_expiry)
    return meta->expires_at_ns;
  if (grouped && t->pending_group.size != 0)
    return resolve_pending_group_expiry_ns(t, profile);
  if (!obj)
    return 0;
  uint64_t exp_ns = 0;
  if (!transport_repair_policy_record_expiry_ns(
          &profile->policy, obj->deadline_mode, obj->deadline_budget_us, now_ns,
          &exp_ns))
    return UINT64_MAX;
  return exp_ns;
}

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
  if (conn && conn->quic) {
    for (size_t i = 0; i < active_paths; i++) {
      const transport_conn_path_t *slot = transport_conn_slot_for_native(
          conn, paths[i].physical, paths[i].quic);
      if (slot && slot->state_overridden) {
        uint64_t owd_us = slot->state.l_ewma > 0
                              ? (uint64_t)(((fp_wide_t)slot->state.l_ewma *
                                            UINT64_C(1000000)) /
                                           FP_ONE)
                              : 0U;
        uint64_t mock_rtt = owd_us * 2U;
        if (mock_rtt < best_rtt_us)
          best_rtt_us = mock_rtt;
        if (QLINQ_FEC_FAST_NACK_MIN_DELAY_US < best_var_us)
          best_var_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
        continue;
      }
      quicly_path_stats_t qstats;
      if (quicly_get_path_stats(conn->quic, paths[i].quic, &qstats) == 0) {
        uint64_t srtt =
            (slot && slot->owd_initialized &&
             slot->telemetry_path == paths[i].quic)
                ? transport_effective_tx_true_rtt_us(
                      slot->true_rtt_us, slot->true_rtt_at_ns, now_ns, &qstats)
                : transport_path_smoothed_rtt_us(&qstats);
        uint64_t rvar = transport_path_rtt_var_us(&qstats);
        if (srtt > 0 && srtt < best_rtt_us)
          best_rtt_us = srtt;
        if (srtt > 0 && rvar < best_var_us)
          best_var_us = rvar;
      }
    }
  }
  if (best_rtt_us == UINT64_MAX)
    best_rtt_us = UINT64_C(100000);
  if (best_var_us == UINT64_MAX)
    best_var_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;

  regime->rtt_smooth_us = best_rtt_us;
  if (data_symbols > 1U || grouped || profile->checkpoint_recovery) {
    uint64_t fast = best_var_us;
    if (fast < QLINQ_FEC_FAST_NACK_MIN_DELAY_US)
      fast = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
    if (fast > QLINQ_FEC_FAST_NACK_MAX_DELAY_US)
      fast = QLINQ_FEC_FAST_NACK_MAX_DELAY_US;
    regime->loss_detect_delay_us = fast;
  } else {
    regime->loss_detect_delay_us =
        (uint64_t)QLINQ_FEC_NACK_DELAY_MS * UINT64_C(1000);
  }
}

static void note_full_datagram_queue_block(transport_t *t,
                                           transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return;
  bool full_queue = false;
  bool cwnd_full = false;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    quicly_path_stats_t qstats;
    if (!quicly_is_path_available(conn->quic, p) ||
        quicly_get_path_stats(conn->quic, p, &qstats) != 0)
      continue;
    size_t max_frames = quicly_get_max_datagram_frames_path(conn->quic, p);
    if (max_frames > 0 &&
        transport_conn_num_datagrams_path(conn, p) >= max_frames) {
      full_queue = true;
      if (qstats.cwnd > 0 && qstats.bytes_in_flight >= qstats.cwnd)
        cwnd_full = true;
    }
  }
  if (full_queue) {
    t->stats.ep.publish_blocked_quic_datagram_queue++;
    if (cwnd_full)
      t->stats.ep.publish_blocked_cwnd++;
  }
}

static bool conn_has_queue_full_send_path(const transport_t *t,
                                          const transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return false;
  uint64_t now_ms = transport_now_ms(t);
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
    if (!transport_phase5_path_is_schedulable_query(t, conn, native, now_ms))
      continue;
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, native) ||
        quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
        transport_path_is_suspect(&stats) ||
        transport_path_socket_for_source(local_addrs, t->socket_count,
                                         &stats.local.sa) >= t->socket_count)
      continue;
    size_t max_frames = quicly_get_max_datagram_frames_path(conn->quic, native);
    if (max_frames > 0 &&
        transport_conn_num_datagrams_path(conn, native) >= max_frames)
      return true;
  }
  return false;
}

static transport_fec_track_state_t *
find_fec_track_state(transport_t *t, const moq_track_id_t *track_id,
                     bool create);

static bool track_uses_parity_credit(const transport_track_profile_t *profile,
                                     size_t data_symbols,
                                     uint16_t retained_total) {
  if (!profile || !profile->fec_enabled || profile->fec_rateless ||
      !profile->proactive_fec || retained_total != 0 || data_symbols == 0 ||
      !profile->policy.enabled ||
      (profile->policy.present & QLINQ_REPAIR_MAX_INITIAL_EXTRA) == 0 ||
      (profile->policy.present & QLINQ_REPAIR_MIN_INITIAL) != 0 ||
      profile->policy.max_initial_extra_percent == 0 ||
      profile->policy.max_initial_extra_percent >= 100U ||
      profile->policy.proactive_confidence == 0)
    return false;
  if ((profile->policy.present & QLINQ_REPAIR_MAX_EXTRA) != 0 &&
      profile->policy.max_extra_percent == 0U)
    return false;
  return true;
}

static size_t
cap_credit_target_by_policy(const transport_track_profile_t *profile,
                            size_t data_symbols, size_t target) {
  if (profile && profile->policy.enabled &&
      (profile->policy.present & QLINQ_REPAIR_MAX_EXTRA) != 0) {
    size_t max_extra =
        (data_symbols * (size_t)profile->policy.max_extra_percent) / 100U;
    if (target > max_extra)
      target = max_extra;
  }
  return target;
}

static transport_parity_credit_t *
conn_send_parity_credit(const transport_conn_t *conn,
                        const moq_track_id_t *track_id) {
  const track_subscription_t *sub = matching_send_subscription(conn, track_id);
  if (!sub)
    return NULL;
  transport_subscription_state_t *st =
      transport_subscriptions_get_state(&conn->send_subscriptions, sub->alias);
  return st ? &st->parity_credit : NULL;
}

static void block_parity_credit_wire_bytes(
    const moq_object_t *obj, const transport_track_profile_t *profile,
    size_t symbol_size, size_t data_symbols,
    const publication_frame_meta_t *meta, bool allow_trimmed_parity,
    uint64_t *out_accrual_cb, uint64_t *out_cost_cb) {
  const size_t hdr_bytes =
      QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
  size_t src_payload = 0;
  size_t par_payload = symbol_size;
  if (meta && meta->symbol_framed && meta->row_lens) {
    uint16_t max_row = 0;
    for (size_t s = 0; s < data_symbols; s++) {
      src_payload += meta->row_lens[s];
      if (meta->row_lens[s] > max_row)
        max_row = meta->row_lens[s];
    }
    if (allow_trimmed_parity && !profile->fec_rateless && max_row > 0 &&
        data_symbols + 1U <= 255U)
      par_payload = max_row;
  } else {
    src_payload = obj ? obj->size : (data_symbols * symbol_size);
  }
  uint64_t src_wire =
      (uint64_t)src_payload + (uint64_t)data_symbols * (uint64_t)hdr_bytes;
  uint64_t par_wire = (uint64_t)par_payload + (uint64_t)hdr_bytes;
  *out_accrual_cb =
      src_wire * (uint64_t)profile->policy.max_initial_extra_percent;
  *out_cost_cb = par_wire * UINT64_C(100);
}

static size_t peek_parity_credit(const transport_parity_credit_t *pc,
                                 uint64_t gid, uint64_t oid,
                                 uint64_t accrual_cb, uint64_t cost_cb) {
  if (!pc || cost_cb == 0)
    return 0;
  if (pc->valid && pc->last_gid == gid && pc->last_oid == oid)
    return pc->last_granted;
  uint64_t avail_cb = pc->credit_cb > UINT64_MAX - accrual_cb
                          ? UINT64_MAX
                          : pc->credit_cb + accrual_cb;
  size_t max_affordable = (size_t)(avail_cb / cost_cb);
  size_t base_par = (size_t)(accrual_cb / cost_cb);
  size_t target =
      max_affordable > base_par + 1U ? base_par + 1U : max_affordable;
  return target > UINT8_MAX ? UINT8_MAX : target;
}

static void commit_parity_credit(transport_parity_credit_t *pc, uint64_t gid,
                                 uint64_t oid, uint64_t accrual_cb,
                                 uint64_t cost_cb, size_t emitted_parity) {
  if (!pc || cost_cb == 0)
    return;
  if (pc->valid && pc->last_gid == gid && pc->last_oid == oid)
    return;
  uint64_t next_cb = pc->credit_cb > UINT64_MAX - accrual_cb
                         ? UINT64_MAX
                         : pc->credit_cb + accrual_cb;
  uint64_t spent_cb = emitted_parity > UINT64_MAX / cost_cb
                          ? UINT64_MAX
                          : (uint64_t)emitted_parity * cost_cb;
  next_cb = next_cb > spent_cb ? next_cb - spent_cb : 0U;
  const uint64_t max_carry_cb =
      ((uint64_t)QLINQ_FEC_MAX_SYMBOL_SIZE + QLINQ_WIRE_FEC_HEADER_SIZE +
       QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES) *
      UINT64_C(100);
  if (next_cb > max_carry_cb)
    next_cb = max_carry_cb;
  pc->credit_cb = next_cb;
  pc->last_gid = gid;
  pc->last_oid = oid;
  pc->last_granted =
      emitted_parity > UINT8_MAX ? UINT8_MAX : (uint8_t)emitted_parity;
  pc->valid = true;
}

static size_t
estimate_credit_demand_parity(const transport_schedule_t *sched,
                              size_t active_paths,
                              const transport_track_profile_t *profile,
                              size_t max_total_symbols, size_t data_symbols) {
  fp_t floor_p = transport_path_default_sample().p;
  size_t req = 0;
  for (size_t i = 0; i < active_paths; i++) {
    if (sched->paths[i].m == 0)
      continue;
    fp_t eff_p = sched->paths[i].p > floor_p ? sched->paths[i].p : floor_p;
    size_t part = transport_policy_estimate_parity(
        sched->paths[i].m, eff_p, profile->policy.proactive_confidence);
    if (part == SIZE_MAX)
      return 0;
    req += part;
  }
  size_t room =
      max_total_symbols > data_symbols ? max_total_symbols - data_symbols : 0U;
  return req < room ? req : room;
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

static bool apply_credit_parity_target(transport_schedule_t *sched,
                                       size_t active_paths, size_t target,
                                       const size_t *caps, fp_t horizon) {
  if (caps && horizon == FP_MAX) {
    size_t room = 0;
    for (size_t i = 0; i < active_paths; i++) {
      if (sched->paths[i].m > 0 && caps[i] > sched->paths[i].m)
        room += caps[i] - sched->paths[i].m;
    }
    if (target > room)
      target = room;
  }
  return resize_schedule_parity(sched, active_paths, target, caps, horizon,
                                false);
}

static qlinq_send_result_t
plan_datagrams(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
               const transport_track_profile_t *profile,
               publication_plan_t *plan, uint16_t retained_total,
               const publication_frame_meta_t *meta, bool grouped) {
  size_t skip_prefix = grouped ? conn->fec_block_symbols_sent : 0;
  if (skip_prefix > plan->data_symbols)
    skip_prefix = plan->data_symbols;
  plan->skip_prefix = skip_prefix;
  if (grouped && conn->fec_block_total_planned != 0 && !retained_total)
    retained_total = conn->fec_block_total_planned;

  uint64_t admission_now = transport_now_ns(t);
  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  const sent_object_cache_t *retained =
      (profile->reactive_repair || profile->checkpoint_recovery)
          ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                      obj->group_id, obj->object_id)
          : NULL;
  if (retained && retained->symbol_framed != (meta && meta->symbol_framed))
    retained = NULL;
  if (!retained_total && profile->reactive_repair && !profile->fec_rateless)
    retained_total = transport_sent_recipient_total(retained, conn->id);
  uint64_t expires_at_ns = resolve_publication_expiry_ns(
      t, obj, profile, retained, meta, grouped, admission_now);
  plan->expires_at_ns = expires_at_ns;
  plan->has_finite_record = expires_at_ns != 0 ||
                            (retained && retained->has_finite_record) ||
                            (meta && meta->has_finite_record) ||
                            (grouped && t->pending_group.max_expires_ns != 0);
  plan->explicit_unlimited =
      expires_at_ns == 0 &&
      resolve_publication_explicit_unlimited(t, obj, retained, meta, grouped);
  plan->origin_time_ns =
      (retained && retained->origin_time_ns != 0) ? retained->origin_time_ns
      : (meta && meta->origin_time_ns != 0)       ? meta->origin_time_ns
      : (grouped && t->pending_group.origin_time_ns != 0)
          ? t->pending_group.origin_time_ns
          : admission_now;

  /* if all source symbols were already sent and no proactive parity applies,
   * no additional datagram queue capacity is required to close this block */
  if (skip_prefix == plan->data_symbols && !profile->proactive_fec &&
      expires_at_ns == 0 &&
      (!retained_total || retained_total == plan->data_symbols)) {
    plan->path_count = 0;
    plan->total_symbols = plan->data_symbols;
    return QLINQ_SEND_SENT;
  }

  /* yield new datagram admission until pending control can be emitted */
  if (transport_stream_control_pending(conn->stream)) {
    t->stats.ep.publish_blocked_control_pending++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  /* enforce cross-turn deficit round-robin when starting a new block */
  if (transport_conn_has_stream_work(conn)) {
    if (!conn->dgram_drr_initialized) {
      conn->dgram_drr_initialized = true;
      conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
    }
    if (skip_prefix == 0 &&
        (conn->dgram_drr_deficit <= 0 || conn->dgram_stage_count != 0)) {
      conn->dgram_drr_blocked = true;
      t->send_backlog = true;
      t->stats.ep.publish_blocked_control_pending++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
  } else {
    if (conn->dgram_stage_count != 0)
      transport_flush_staged_datagrams(t, conn);
    if (conn->dgram_drr_initialized) {
      conn->dgram_drr_blocked = false;
      if (!transport_conn_has_datagrams(conn))
        conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
    }
  }
  size_t symbol_size = plan->symbol_size;
  size_t estimate_symbol_size = plan->estimate_symbol_size;
  size_t data_symbols = plan->data_symbols;
  transport_publication_path_t *paths = plan->paths;
  size_t required_wire_bytes = QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size;
  uint16_t max_all_row = 0;
  uint16_t max_rem_row = 0;
  if (meta && meta->symbol_framed && meta->row_lens) {
    for (size_t s = 0; s < data_symbols; s++) {
      if (meta->row_lens[s] > max_all_row)
        max_all_row = meta->row_lens[s];
      if (s >= skip_prefix && meta->row_lens[s] > max_rem_row)
        max_rem_row = meta->row_lens[s];
    }
    bool no_parity = !profile->proactive_fec && expires_at_ns == 0 &&
                     (!retained_total || retained_total == data_symbols);
    bool peer_trimmed_parity =
        (conn->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY) != 0;
    bool rs_trimmed = peer_trimmed_parity && skip_prefix > 0 &&
                      !profile->fec_rateless && data_symbols <= 127U &&
                      (!retained_total || retained_total <= 255U);
    if (no_parity && skip_prefix < data_symbols && max_rem_row > 0)
      required_wire_bytes = QLINQ_WIRE_FEC_HEADER_SIZE + max_rem_row;
    else if (rs_trimmed && max_all_row > 0)
      required_wire_bytes = QLINQ_WIRE_FEC_HEADER_SIZE + max_all_row;
  }
  plan->peer_trimmed_parity =
      (conn->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY) != 0;
  plan->checkpoint_recovery = profile->checkpoint_recovery;
  plan->importance_class = transport_classify_object_importance(
      &obj->track_id, obj->is_keyframe, obj->priority,
      profile->checkpoint_recovery, expires_at_ns, false, NULL);
  conn->admission_retry_at_ns = 0;
  bool mtu_systematic_only = false;
  size_t active_paths = collect_publication_paths_ex(
      t, conn, estimate_symbol_size, required_wire_bytes, admission_now,
      plan->importance_class, paths);
  if (active_paths == 0 && skip_prefix > 0 && meta && meta->symbol_framed &&
      meta->row_lens && skip_prefix < data_symbols && !retained_total &&
      max_rem_row > 0 &&
      QLINQ_WIRE_FEC_HEADER_SIZE + max_rem_row < required_wire_bytes) {
    active_paths = collect_publication_paths_ex(
        t, conn, estimate_symbol_size, QLINQ_WIRE_FEC_HEADER_SIZE + max_rem_row,
        admission_now, plan->importance_class, paths);
    if (active_paths > 0)
      mtu_systematic_only = true;
  }
  if (active_paths == 0) {
    if (skip_prefix == plan->data_symbols &&
        (!retained_total || retained_total == plan->data_symbols)) {
      plan->path_count = 0;
      plan->total_symbols = plan->data_symbols;
      return QLINQ_SEND_SENT;
    }
    note_full_datagram_queue_block(t, conn);
    return QLINQ_SEND_WOULD_BLOCK;
  }
  size_t max_sched_total = QLINQ_FEC_MAX_TOTAL_SYMBOLS;
  if (!profile->fec_rateless &&
      required_wire_bytes < QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size) {
    for (size_t i = 0; i < active_paths; i++) {
      if (paths[i].payload_limit < QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size) {
        max_sched_total = 255U;
        break;
      }
    }
  }
  const bool multipath_budget = active_paths > 1U;
  const size_t initial_active_paths = active_paths;
  const bool hidden_full_path = conn_has_queue_full_send_path(t, conn);
  plan->multipath_budget = multipath_budget;

  fp_t horizon = transport_policy_remaining_horizon_ns(
      expires_at_ns, admission_now, QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0) {
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  bool saw_deadline_reject = false;
  bool saw_queue_reject = false;
  if (active_paths > 1U && horizon != FP_MAX) {
    size_t viable_count = 0;
    for (size_t i = 0; i < active_paths; i++) {
      fp_t l_i = publication_deadline_latency(conn, &paths[i], horizon);
      bool viable = l_i < horizon;
      if (viable && paths[i].state.b_ewma > 0 &&
          paths[i].state.p_ewma < FP_ONE) {
        path_t tmp_p = {.b = paths[i].state.b_ewma,
                        .l = l_i,
                        .p = paths[i].state.p_ewma,
                        .q = paths[i].state.q_ewma};
        viable = schedule_path_finish(&tmp_p, 1U) <= horizon;
      }
      if (viable)
        paths[viable_count++] = paths[i];
      else
        saw_deadline_reject = true;
    }
    if (viable_count == 0) {
      t->stats.ep.publish_expired_before_wire++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
    active_paths = viable_count;
  }
  transport_regime_context_t regime;
  build_regime_context(t, conn, &obj->track_id, profile, paths, active_paths,
                       data_symbols, grouped, expires_at_ns, admission_now,
                       &regime);
  bool use_credit =
      !mtu_systematic_only &&
      track_uses_parity_credit(profile, data_symbols, retained_total);
  size_t credit_budget_par = 0;
  if (use_credit) {
    uint64_t accrual_cb = 0, cost_cb = 0;
    block_parity_credit_wire_bytes(obj, profile, symbol_size, data_symbols,
                                   meta, plan->peer_trimmed_parity, &accrual_cb,
                                   &cost_cb);
    credit_budget_par =
        peek_parity_credit(conn_send_parity_credit(conn, &obj->track_id),
                           obj->group_id, obj->object_id, accrual_cb, cost_cb);
  }
  transport_track_profile_t eff_profile = *profile;
  if (mtu_systematic_only) {
    eff_profile.proactive_fec = false;
    eff_profile.policy.proactive_confidence = 0;
    eff_profile.policy.min_initial_parity_symbols = 0;
    eff_profile.policy.max_initial_extra_percent = 0;
  }
  const transport_track_profile_t *sched_profile =
      mtu_systematic_only ? &eff_profile : profile;
  for (;;) {
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t capacities[TRANSPORT_POLICY_PATHS];
    size_t max_caps[TRANSPORT_POLICY_PATHS];
    for (size_t i = 0; i < active_paths; i++) {
      states[i] = paths[i].state;
      states[i].l_ewma = publication_deadline_latency(conn, &paths[i], horizon);
      capacities[i] =
          multipath_budget
              ? transport_publish_path_capacity(conn, &paths[i], admission_now)
              : paths[i].available;
      max_caps[i] =
          quicly_get_max_datagram_frames_path(conn->quic, paths[i].quic);
    }
    bool proactive_suppressed = transport_policy_proactive_suppressed(
        sched_profile, states, capacities, active_paths, data_symbols,
        max_sched_total, &regime);
    bool credit_active = use_credit && !proactive_suppressed;
    plan->credit_eligible = credit_active;
    bool live_single_cwnd = false;
    size_t single_par_cap = QLINQ_FEC_MAX_TOTAL_SYMBOLS;
    if (active_paths == 1U && horizon != FP_MAX) {
      const transport_conn_path_t *s0 = transport_conn_slot_for_native(
          conn, paths[0].physical, paths[0].quic);
      if (!s0->state_overridden) {
        live_single_cwnd = true;
        single_par_cap = single_path_feasible_parity_cap(
            conn, &paths[0], &states[0], estimate_symbol_size, data_symbols,
            horizon);
      }
    }
    fp_t par_horizon = live_single_cwnd ? FP_MAX : horizon;
    size_t next_rr = conn->round_robin_path;
    if (!transport_policy_build_schedule_ex(
            sched_profile, states, NULL, active_paths, data_symbols,
            max_sched_total, obj->priority, FP_MAX, &regime, &next_rr,
            &plan->schedule))
      return QLINQ_SEND_FAILED;
    if (credit_active) {
      size_t demand = estimate_credit_demand_parity(
          &plan->schedule, active_paths, sched_profile, max_sched_total,
          data_symbols);
      size_t target = credit_budget_par < demand ? credit_budget_par : demand;
      target = cap_credit_target_by_policy(sched_profile, data_symbols, target);
      if (live_single_cwnd && target > single_par_cap)
        target = single_par_cap;
      if (!apply_credit_parity_target(&plan->schedule, active_paths, target,
                                      NULL, par_horizon))
        return QLINQ_SEND_FAILED;
    } else if (use_fec && horizon != FP_MAX) {
      size_t target = plan->schedule.parity_symbols;
      if (live_single_cwnd && target > single_par_cap)
        target = single_par_cap;
      if (!resize_schedule_parity(&plan->schedule, active_paths, target, NULL,
                                  par_horizon, false))
        return QLINQ_SEND_FAILED;
    }
    if (use_fec && retained_total &&
        !resize_schedule_parity(&plan->schedule, active_paths,
                                retained_total - data_symbols, NULL,
                                par_horizon, true))
      return QLINQ_SEND_FAILED;

    /* if unconstrained parity exceeds the connection's full empty-queue path
     * ceiling (for example, when loss rises before resuming a video subblock),
     * cap proactive parity to empty-queue hardware capacities while still
     * checking live queue availability below */
    if (!retained_total && !hidden_full_path &&
        active_paths == initial_active_paths &&
        active_paths <= TRANSPORT_POLICY_PATHS) {
      bool over_hw_queue = false;
      for (size_t i = 0; i < active_paths; i++) {
        if (plan->schedule.paths[i].x > max_caps[i]) {
          over_hw_queue = true;
          break;
        }
      }
      if (over_hw_queue) {
        transport_schedule_t hw_sched;
        size_t hw_rr = conn->round_robin_path;
        if (transport_policy_build_schedule_ex(
                sched_profile, states, max_caps, active_paths, data_symbols,
                max_sched_total, obj->priority, FP_MAX, &regime, &hw_rr,
                &hw_sched)) {
          bool hw_ok = true;
          if (credit_active) {
            size_t demand = estimate_credit_demand_parity(
                &hw_sched, active_paths, sched_profile, max_sched_total,
                data_symbols);
            size_t target =
                credit_budget_par < demand ? credit_budget_par : demand;
            target = cap_credit_target_by_policy(sched_profile, data_symbols,
                                                 target);
            if (live_single_cwnd && target > single_par_cap)
              target = single_par_cap;
            hw_ok = apply_credit_parity_target(&hw_sched, active_paths, target,
                                               max_caps, par_horizon);
          } else if (use_fec && horizon != FP_MAX) {
            size_t target = hw_sched.parity_symbols;
            if (live_single_cwnd && target > single_par_cap)
              target = single_par_cap;
            hw_ok = resize_schedule_parity(&hw_sched, active_paths, target,
                                           max_caps, par_horizon, false);
          }
          if (hw_ok) {
            plan->schedule = hw_sched;
            next_rr = hw_rr;
          }
        }
      }
    }

    if (skip_prefix == data_symbols && plan->schedule.parity_symbols == 0 &&
        (!retained_total || retained_total == data_symbols)) {
      plan->path_count = 0;
      plan->total_symbols = data_symbols;
      return QLINQ_SEND_SENT;
    }

    if (skip_prefix > 0) {
      size_t to_trim = skip_prefix;
      for (size_t i = 0; i < active_paths && to_trim > 0; i++) {
        size_t take = plan->schedule.paths[i].x < to_trim
                          ? plan->schedule.paths[i].x
                          : to_trim;
        plan->schedule.paths[i].x -= take;
        if (plan->schedule.paths[i].m >= take)
          plan->schedule.paths[i].m -= take;
        else
          plan->schedule.paths[i].m = 0;
        to_trim -= take;
      }
      if (to_trim != 0)
        return QLINQ_SEND_FAILED;
    }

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
        t->stats.ep.publish_blocked_quic_datagram_queue++;
        quicly_path_stats_t qstats;
        if (quicly_get_path_stats(conn->quic, paths[i].quic, &qstats) == 0 &&
            qstats.cwnd > 0 && qstats.bytes_in_flight >= qstats.cwnd)
          t->stats.ep.publish_blocked_cwnd++;
      }
      bool over_deadline = false;
      if (horizon != FP_MAX) {
        if (slot->state_overridden || active_paths > 1U) {
          over_deadline =
              schedule_path_finish(&plan->schedule.paths[i], symbols) > horizon;
        } else if (paths[i].available < max_caps[i]) {
          size_t max_sys = single_path_feasible_parity_cap(
              conn, &paths[i], &states[i], estimate_symbol_size, 0U, horizon);
          over_deadline = symbols > max_sys;
        } else {
          /* allow systematic symbols onto an empty single path so CWND can
           * probe and grow; native and egress cutoffs prune if delay rises */
          over_deadline = plan->schedule.paths[i].l >= horizon;
        }
      }
      if (over_deadline)
        saw_deadline_reject = true;
      if (symbols > capacities[i])
        saw_queue_reject = true;
      if (symbols > capacities[i] || over_deadline) {
        blocked = i;
        break;
      }
    }
    if (blocked == active_paths) {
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
              sched_profile, states, capacities, active_paths, data_symbols,
              max_sched_total, obj->priority, horizon, &regime, &constrained_rr,
              &constrained) &&
          (constrained.reasons & fatal_reasons) == 0 &&
          (!credit_active ||
           apply_credit_parity_target(
               &constrained, active_paths,
               cap_credit_target_by_policy(
                   sched_profile, data_symbols,
                   credit_budget_par < estimate_credit_demand_parity(
                                           &constrained, active_paths,
                                           sched_profile, max_sched_total,
                                           data_symbols)
                       ? credit_budget_par
                       : estimate_credit_demand_parity(
                             &constrained, active_paths, sched_profile,
                             max_sched_total, data_symbols)),
               capacities, horizon)) &&
          (!retained_total ||
           resize_schedule_parity(&constrained, active_paths,
                                  retained_total - data_symbols, capacities,
                                  horizon, true))) {
        if (skip_prefix > 0) {
          size_t to_trim = skip_prefix;
          for (size_t i = 0; i < active_paths && to_trim > 0; i++) {
            size_t take = constrained.paths[i].x < to_trim
                              ? constrained.paths[i].x
                              : to_trim;
            constrained.paths[i].x -= take;
            if (constrained.paths[i].m >= take)
              constrained.paths[i].m -= take;
            else
              constrained.paths[i].m = 0;
            to_trim -= take;
          }
          if (to_trim != 0)
            return QLINQ_SEND_FAILED;
        }
        plan->schedule = constrained;
        conn->round_robin_path = constrained_rr;
        break;
      }
    }
    if (--active_paths == 0) {
      if (saw_deadline_reject && !saw_queue_reject)
        t->stats.ep.publish_expired_before_wire++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
    for (size_t i = blocked; i < active_paths; i++)
      paths[i] = paths[i + 1];
  }

  /* pin small blocks (K <= 4), single-MTU writes, and interactive tracks to
   * the single deadline-viable path minimizing completion time */
  if (active_paths > 1U) {
    bool all_overridden = true;
    fp_t multi_finish = 0;
    size_t multi_used = 0;
    for (size_t i = 0; i < active_paths; i++) {
      const transport_conn_path_t *s_i = transport_conn_slot_for_native(
          conn, paths[i].physical, paths[i].quic);
      if (!s_i || !s_i->state_overridden)
        all_overridden = false;
      if (plan->schedule.paths[i].x > 0) {
        multi_used++;
        fp_t f_i = schedule_path_finish(&plan->schedule.paths[i],
                                        plan->schedule.paths[i].x);
        if (f_i > multi_finish)
          multi_finish = f_i;
      }
    }
    bool interactive_track = obj->track_id.type == MOQ_TRACK_AUDIO ||
                             obj->track_id.type == MOQ_TRACK_INPUT ||
                             obj->track_id.type == MOQ_TRACK_TEXT ||
                             obj->track_id.type == MOQ_TRACK_TELEMETRY;
    bool should_pin =
        multi_used > 1U &&
        (data_symbols == 1U || interactive_track ||
         (grouped && conn->has_pinned_open_path) ||
         (data_symbols <= 4U && (!all_overridden || horizon != FP_MAX ||
                                 obj->track_id.type != MOQ_TRACK_VIDEO)));
    if (should_pin) {
      size_t best_pin = SIZE_MAX;
      fp_t best_finish = FP_MAX;
      fp_t best_goodput = 0;
      transport_schedule_t best_single = {0};
      for (size_t off = 0; off < active_paths; off++) {
        size_t i = (conn->round_robin_path + off) % active_paths;
        path_state_t p_st = paths[i].state;
        p_st.l_ewma = publication_deadline_latency(conn, &paths[i], horizon);
        size_t p_cap = multipath_budget ? transport_publish_path_capacity(
                                              conn, &paths[i], admission_now)
                                        : paths[i].available;
        bool p_supp = transport_policy_proactive_suppressed(
            sched_profile, &p_st, &p_cap, 1U, data_symbols, max_sched_total,
            &regime);
        bool p_cred = use_credit && !p_supp;
        transport_schedule_t cand_sched;
        size_t cand_rr = 0;
        if (!transport_policy_build_schedule_ex(
                sched_profile, &p_st, NULL, 1U, data_symbols, max_sched_total,
                obj->priority, FP_MAX, &regime, &cand_rr, &cand_sched))
          continue;
        if (p_cred) {
          size_t dem = estimate_credit_demand_parity(
              &cand_sched, 1U, sched_profile, max_sched_total, data_symbols);
          size_t tgt = credit_budget_par < dem ? credit_budget_par : dem;
          tgt = cap_credit_target_by_policy(sched_profile, data_symbols, tgt);
          if (!apply_credit_parity_target(&cand_sched, 1U, tgt, NULL, horizon))
            continue;
        } else if (use_fec && horizon != FP_MAX) {
          if (!resize_schedule_parity(&cand_sched, 1U,
                                      cand_sched.parity_symbols, NULL, horizon,
                                      false))
            continue;
        }
        if (use_fec && !retained_total &&
            cand_sched.parity_symbols < plan->schedule.parity_symbols)
          continue;
        if (use_fec && retained_total &&
            !resize_schedule_parity(&cand_sched, 1U,
                                    retained_total - data_symbols, NULL,
                                    horizon, true))
          continue;
        if (skip_prefix > 0) {
          if (cand_sched.paths[0].x < skip_prefix)
            continue;
          cand_sched.paths[0].x -= skip_prefix;
          if (cand_sched.paths[0].m >= skip_prefix)
            cand_sched.paths[0].m -= skip_prefix;
          else
            cand_sched.paths[0].m = 0;
        }
        size_t rem_x = cand_sched.paths[0].x;
        if (rem_x > p_cap)
          continue;
        fp_t c_finish = rem_x > 0
                            ? schedule_path_finish(&cand_sched.paths[0], rem_x)
                            : p_st.l_ewma;
        if (horizon != FP_MAX && c_finish > horizon)
          continue;
        bool on_pinned_open = grouped && conn->has_pinned_open_path &&
                              paths[i].quic == conn->pinned_open_quic_path;
        fp_t c_goodput = p_st.p_ewma < FP_ONE
                             ? FP_MUL(p_st.b_ewma, FP_ONE - p_st.p_ewma)
                             : 0;
        bool tie_prev = on_pinned_open && best_pin != SIZE_MAX &&
                        c_finish <= FP_ADD(best_finish, FP_FROM_FLOAT(0.001f));
        bool cur_is_prev = grouped && conn->has_pinned_open_path &&
                           best_pin != SIZE_MAX &&
                           paths[best_pin].quic == conn->pinned_open_quic_path;
        bool beats_best =
            best_pin == SIZE_MAX ||
            (cur_is_prev
                 ? (FP_ADD(c_finish, FP_FROM_FLOAT(0.001f)) < best_finish)
                 : (c_finish < best_finish ||
                    (c_finish == best_finish && c_goodput > best_goodput)));
        if (tie_prev || beats_best) {
          best_pin = i;
          best_finish = c_finish;
          best_goodput = c_goodput;
          best_single = cand_sched;
        }
      }
      if (best_pin != SIZE_MAX &&
          (data_symbols == 1U ||
           best_finish <= FP_ADD(multi_finish, FP_FROM_FLOAT(0.002f)))) {
        for (size_t i = 0; i < active_paths; i++) {
          if (i == best_pin) {
            plan->schedule.paths[i] = best_single.paths[0];
          } else {
            plan->schedule.paths[i].m = 0;
            plan->schedule.paths[i].x = 0;
          }
        }
        plan->schedule.parity_symbols = best_single.parity_symbols;
        plan->schedule.reasons = best_single.reasons;
        plan->credit_eligible =
            use_credit && !transport_policy_proactive_suppressed(
                              sched_profile, &paths[best_pin].state, NULL, 1U,
                              data_symbols, max_sched_total, &regime);
      }
    }
  }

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
  plan->path_count = active_paths;
  plan->total_symbols = total_symbols;
  if (initial_active_paths > 1U) {
    size_t used_paths = 0;
    for (size_t i = 0; i < active_paths; i++) {
      if (plan->schedule.paths[i].x > 0)
        used_paths++;
    }
    if (used_paths == 1U)
      t->stats.ep.multipath_pinned_blocks++;
    else if (used_paths > 1U)
      t->stats.ep.multipath_striped_blocks++;
  }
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

static bool submit_unicast_fec_datagram(transport_conn_t *conn, size_t mapped,
                                        size_t payload_limit,
                                        ptls_iovec_t datagram,
                                        transport_deadline_meta_t deadline,
                                        bool *out_staged,
                                        bool *out_stream_work) {
  bool stream_work = transport_conn_has_stream_work(conn);
  if (stream_work && !conn->dgram_drr_initialized) {
    conn->dgram_drr_initialized = true;
    conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
  }
  bool stage = stream_work &&
               (conn->dgram_stage_count != 0 || conn->dgram_drr_deficit <= 0);
  *out_staged = stage;
  *out_stream_work = stream_work;
  return stage ? transport_stage_datagram_on_quic_path_meta(
                     conn, mapped, payload_limit, datagram, deadline)
               : transport_queue_datagram_on_quic_path_meta(
                     conn, mapped, payload_limit, datagram, deadline);
}

static void commit_unicast_fec_drr(transport_t *t, transport_conn_t *conn,
                                   size_t pkt_len, bool staged,
                                   bool stream_work) {
  if (staged) {
    conn->dgram_drr_blocked = true;
    t->send_backlog = true;
    return;
  }
  if (!conn->dgram_drr_initialized) {
    conn->dgram_drr_initialized = true;
    conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
  }
  int64_t next_def = conn->dgram_drr_deficit -
                     (int64_t)(pkt_len + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES);
  if (!stream_work && next_def < -QLINQ_MIXED_DRR_QUANTUM_BYTES)
    next_def = -QLINQ_MIXED_DRR_QUANTUM_BYTES;
  conn->dgram_drr_deficit = next_def;
}

static uint16_t max_symbol_framed_parity_len(bool symbol_framed, bool rateless,
                                             const uint16_t *row_lens,
                                             size_t data_symbols,
                                             size_t total_symbols) {
  if (!symbol_framed || !row_lens || total_symbols <= data_symbols ||
      fec_select_type(rateless, total_symbols) != FEC_REED_SOLOMON)
    return 0U;
  uint16_t max_row = 0U;
  for (size_t j = 0; j < data_symbols; j++) {
    if (row_lens[j] > max_row)
      max_row = row_lens[j];
  }
  return max_row;
}

static qlinq_send_result_t
enqueue_symbols(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
                const publication_plan_t *plan,
                const publication_symbols_t *symbols,
                const publication_frame_meta_t *meta, bool grouped) {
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

  size_t pkt_cap = QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size;
  uint8_t *pkt_buf = transport_arena_alloc(&t->arena, pkt_cap);
  if (!pkt_buf)
    return QLINQ_SEND_FAILED;

  bool symbol_framed = meta && meta->symbol_framed;
  bool rateless_track =
      (obj->track_id.flags & MOQ_TRACK_FLAG_FEC_RATELESS) != 0;
  uint16_t max_framed_row =
      plan->peer_trimmed_parity
          ? max_symbol_framed_parity_len(symbol_framed, rateless_track,
                                         meta ? meta->row_lens : NULL,
                                         data_symbols, total_symbols)
          : 0U;
  size_t queued = 0;
  for (size_t s = skip_prefix; s < total_symbols; s++) {
    size_t scheduled = transport_path_select_physical(
        plan->schedule.paths, active_paths, s - skip_prefix);
    if (scheduled >= active_paths)
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    size_t mapped = paths[scheduled].quic;
    if (mapped > UINT8_MAX)
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    const uint8_t *symbol =
        s < data_symbols ? symbols->data[s] : symbols->parity[s - data_symbols];
    transport_fec_symbol_spec_t spec = {
        .alias = alias,
        .is_keyframe = obj->is_keyframe,
        .priority = obj->priority,
        .path_id = (uint8_t)mapped,
        .group_id = obj->group_id,
        .object_id = obj->object_id,
        .symbol_index = (uint16_t)s,
        .total_symbols = (uint16_t)total_symbols,
        .data_symbols = (uint16_t)data_symbols,
        .symbol_size = (uint16_t)symbol_size,
        .original_size = (uint32_t)obj->size,
        .prev_block_k = meta ? meta->prev_block_k : 0U,
        .framed_row_len = symbol_framed ? (s < data_symbols ? meta->row_lens[s]
                                                            : max_framed_row)
                                        : 0U,
        .symbol_framed = symbol_framed,
        .send_time_ns = transport_now_ns(t),
        .origin_time_ns = plan->origin_time_ns,
        .expires_at_ns = plan->expires_at_ns,
        .has_finite_record = plan->has_finite_record,
        .explicit_unlimited = plan->explicit_unlimited,
        .symbol_bytes = symbol};
    size_t pkt_len = 0, payload_size = 0;
    transport_deadline_meta_t sym_dl;
    if (!transport_fec_build_symbol_packet(&spec, pkt_buf, pkt_cap, &pkt_len,
                                           &payload_size, &sym_dl))
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    bool is_par = s >= data_symbols;
    sym_dl.is_parity = is_par;
    sym_dl.importance_class = transport_classify_object_importance(
        &obj->track_id, obj->is_keyframe, obj->priority,
        plan->checkpoint_recovery, plan->expires_at_ns, is_par,
        &sym_dl.evictable);
    bool stage_symbol = false, stream_work = false;
    if (!submit_unicast_fec_datagram(conn, mapped,
                                     paths[scheduled].payload_limit,
                                     ptls_iovec_init(pkt_buf, pkt_len), sym_dl,
                                     &stage_symbol, &stream_work)) {
      t->stats.ep.publish_blocked_quic_datagram_queue++;
      quicly_path_stats_t qstats;
      if (quicly_get_path_stats(conn->quic, mapped, &qstats) == 0 &&
          qstats.cwnd > 0 && qstats.bytes_in_flight >= qstats.cwnd)
        t->stats.ep.publish_blocked_cwnd++;
      if (grouped && queued > 0)
        conn->fec_block_total_planned = (uint16_t)total_symbols;
      return (queued > 0 || skip_prefix > 0) ? QLINQ_SEND_PARTIAL
                                             : QLINQ_SEND_WOULD_BLOCK;
    }
    if (grouped)
      conn->fec_block_symbols_sent = (uint16_t)(s + 1U);
    if (s < data_symbols) {
      t->stats.ep.proactive_source_symbols_sent++;
      t->stats.ep.proactive_source_bytes_sent += payload_size;
    } else {
      t->stats.ep.proactive_parity_symbols_sent++;
      t->stats.ep.proactive_parity_bytes_sent += payload_size;
    }
    t->stats.ep.datagram_framing_bytes_sent += QLINQ_WIRE_FEC_HEADER_SIZE;
    transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, paths[scheduled].physical, mapped);
    if (plan->multipath_budget && !slot->state_overridden)
      transport_path_budget_charge(&slot->budget);
    commit_unicast_fec_drr(t, conn, pkt_len, stage_symbol, stream_work);
    queued++;
  }
  return QLINQ_SEND_SENT;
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

static bool
flexicast_group_needs_admission(const transport_t *t,
                                const transport_flexicast_flow_t *flow,
                                const moq_track_id_t *track) {
  for (size_t i = 0; i < flow->member_count; i++) {
    const transport_flexicast_member_t *member = &flow->members[i];
    if (member->listening &&
        transport_publish_recipient_eligible(t, member->conn, track) &&
        !member->conn->fec_group_delivered)
      return true;
  }
  return false;
}

static qlinq_send_result_t publish_datagram_to_flexicast(
    transport_t *t, transport_flexicast_flow_t *flow, const moq_object_t *obj,
    const transport_track_profile_t *profile, size_t symbol_size,
    size_t data_symbols, publication_symbols_t *cached,
    size_t *cached_total_symbols, uint16_t *sent_total_symbols,
    const publication_frame_meta_t *meta, bool grouped,
    bool *out_credit_eligible, bool *out_trimmed_parity) {
  /* A blocked independent subscriber can keep a group pending after the
   * entire listening cohort accepted it, including packets still paced. */
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (!fc || flow->listening_count == 0 ||
      (grouped && !flexicast_group_needs_admission(t, flow, &obj->track_id)))
    return QLINQ_SEND_NO_SUBSCRIBERS;
  size_t packet_size = QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size;
  size_t protected_size = fc->datagram_size(flow, packet_size);
  if (protected_size == 0 || protected_size > t->limits.max_udp_payload_bytes)
    return QLINQ_SEND_INVALID;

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
  uint64_t fc_now_ns = transport_now_ns(t);
  uint64_t fc_origin_ns =
      (retained && retained->origin_time_ns != 0) ? retained->origin_time_ns
      : (meta && meta->origin_time_ns != 0)       ? meta->origin_time_ns
      : (grouped && t->pending_group.origin_time_ns != 0)
          ? t->pending_group.origin_time_ns
          : fc_now_ns;
  uint64_t fc_expires_ns = resolve_publication_expiry_ns(
      t, obj, profile, retained, meta, grouped, fc_now_ns);
  bool fc_explicit_unlim =
      fc_expires_ns == 0 &&
      resolve_publication_explicit_unlimited(t, obj, retained, meta, grouped);
  bool fc_has_finite = fc_expires_ns != 0 ||
                       (retained && retained->has_finite_record) ||
                       (meta && meta->has_finite_record) ||
                       (grouped && t->pending_group.max_expires_ns != 0);
  fp_t horizon = transport_policy_remaining_horizon_ns(
      fc_expires_ns, fc_now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0) {
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }

  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  bool need_schedule = profile->proactive_fec ||
                       (use_fec && fc_expires_ns != 0) || horizon != FP_MAX;
  path_state_t worst_state = {0};
  bool worst_initialized = false;
  uint64_t worst_rtt_us = 0;
  uint64_t worst_var_us = 0;
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_conn_t *member = flow->members[i].conn;
    if (!member || !flow->members[i].listening || !member->quic ||
        !transport_publish_recipient_eligible(t, member, &obj->track_id))
      continue;
    if (!need_schedule) {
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
      if (scheduled)
        break;
      continue;
    }
    path_state_t best_member_state = {0};
    uint64_t best_member_rtt_us = UINT64_MAX;
    uint64_t best_member_var_us = UINT64_MAX;
    bool member_has_path = false;
    fp_t shared_loss = fc->member_loss_fp(flow, member->id);
    struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
    for (size_t s_idx = 0; s_idx < t->socket_count; s_idx++)
      local_addrs[s_idx] = t->sockets[s_idx].local_addr;
    for (size_t physical = 0; physical < t->socket_count; physical++) {
      for (size_t mapped = 0; mapped < TRANSPORT_MAX_SEND_PATHS; mapped++) {
        quicly_path_stats_t stats;
        if (quicly_get_path_stats(member->quic, mapped, &stats) != 0 ||
            !quicly_is_path_available(member->quic, mapped) ||
            transport_path_is_suspect(&stats) ||
            transport_path_socket_for_source(local_addrs, t->socket_count,
                                             &stats.local.sa) != physical)
          continue;
        transport_conn_path_t *live =
            transport_conn_slot_for_native(member, physical, mapped);
        path_state_t state = live->state;
        uint64_t path_rtt_us = 0;
        uint64_t path_var_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
        if (live->state_overridden) {
          uint64_t owd_us =
              state.l_ewma > 0
                  ? (uint64_t)(((fp_wide_t)state.l_ewma * UINT64_C(1000000)) /
                               FP_ONE)
                  : 0U;
          path_rtt_us = owd_us * 2U;
        } else {
          path_t sample = transport_path_estimate(
              &stats, quicly_get_num_datagram_frames_path(member->quic, mapped),
              t->sockets[physical].egress.bytes, symbol_size,
              live->owd_initialized && live->telemetry_path == mapped
                  ? live->latest_owd_fp
                  : 0);
          if (live->measurement.quic_path != mapped)
            memset(&state, 0, sizeof(state));
          transport_path_update_state(&state, &sample, false);
          if (horizon != FP_MAX)
            state.l_ewma =
                isfinite(stats.rtt.smoothed) && stats.rtt.smoothed > 0.0f
                    ? sample.l
                    : 0;
          path_rtt_us = transport_path_smoothed_rtt_us(&stats);
          if (path_rtt_us > 0)
            path_var_us = transport_path_rtt_var_us(&stats);
        }
        if (shared_loss > state.p_ewma)
          state.p_ewma = shared_loss;
        if (!member_has_path || state.p_ewma < best_member_state.p_ewma ||
            (state.p_ewma == best_member_state.p_ewma &&
             state.b_ewma > best_member_state.b_ewma)) {
          best_member_state = state;
          member_has_path = true;
        }
        if (path_rtt_us > 0 && path_rtt_us < best_member_rtt_us)
          best_member_rtt_us = path_rtt_us;
        if (path_rtt_us > 0 && path_var_us < best_member_var_us)
          best_member_var_us = path_var_us;
      }
    }
    if (!member_has_path)
      continue;
    scheduled = true;
    if (best_member_rtt_us != UINT64_MAX && best_member_rtt_us > worst_rtt_us)
      worst_rtt_us = best_member_rtt_us;
    if (best_member_var_us != UINT64_MAX && best_member_var_us > worst_var_us)
      worst_var_us = best_member_var_us;
    if (!worst_initialized) {
      worst_state = best_member_state;
      worst_initialized = true;
    } else {
      if (best_member_state.p_ewma > worst_state.p_ewma)
        worst_state.p_ewma = best_member_state.p_ewma;
      if (best_member_state.b_ewma < worst_state.b_ewma)
        worst_state.b_ewma = best_member_state.b_ewma;
      if (best_member_state.l_ewma > worst_state.l_ewma)
        worst_state.l_ewma = best_member_state.l_ewma;
      if (best_member_state.q_ewma > worst_state.q_ewma)
        worst_state.q_ewma = best_member_state.q_ewma;
    }
  }
  if (!scheduled)
    return QLINQ_SEND_NO_SUBSCRIBERS;
  if (need_schedule && worst_initialized) {
    transport_regime_context_t fc_regime = {0};
    if (fc_expires_ns != 0 && fc_now_ns < fc_expires_ns) {
      fc_regime.has_deadline = true;
      fc_regime.remaining_budget_us =
          (fc_expires_ns - fc_now_ns) / UINT64_C(1000);
      fc_regime.rtt_smooth_us =
          worst_rtt_us != 0 ? worst_rtt_us : UINT64_C(100000);
      fc_regime.unicast_feedback_active = false;
      fc_regime.decode_margin_us = QLINQ_DEADLINE_DECODE_MARGIN_US;
      if (data_symbols > 1U || grouped || profile->checkpoint_recovery) {
        uint64_t fast =
            worst_var_us != 0 ? worst_var_us : QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
        if (fast < QLINQ_FEC_FAST_NACK_MIN_DELAY_US)
          fast = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
        if (fast > QLINQ_FEC_FAST_NACK_MAX_DELAY_US)
          fast = QLINQ_FEC_FAST_NACK_MAX_DELAY_US;
        fc_regime.loss_detect_delay_us = fast;
      } else {
        fc_regime.loss_detect_delay_us =
            (uint64_t)QLINQ_FEC_NACK_DELAY_MS * UINT64_C(1000);
      }
    }
    bool fc_trimmed_parity = true;
    for (size_t i = 0; i < flow->member_count; i++) {
      if (flow->members[i].listening && flow->members[i].conn &&
          (flow->members[i].conn->peer_capabilities &
           QLINQ_WIRE_CAP_TRIMMED_PARITY) == 0) {
        fc_trimmed_parity = false;
        break;
      }
    }
    if (out_trimmed_parity)
      *out_trimmed_parity = fc_trimmed_parity;
    transport_schedule_t cohort_schedule;
    size_t scratch_round_robin = 0;
    size_t fc_max_total =
        !retained_total && data_symbols <= QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY
            ? QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY
            : QLINQ_FEC_MAX_TOTAL_SYMBOLS;
    bool fc_proactive_suppressed = transport_policy_proactive_suppressed(
        profile, &worst_state, NULL, 1, data_symbols, fc_max_total, &fc_regime);
    bool fc_credit_active =
        !fc_proactive_suppressed &&
        track_uses_parity_credit(profile, data_symbols, retained_total);
    if (out_credit_eligible)
      *out_credit_eligible = fc_credit_active;
    size_t fc_credit_budget = 0;
    if (fc_credit_active) {
      uint64_t accrual_cb = 0, cost_cb = 0;
      block_parity_credit_wire_bytes(obj, profile, symbol_size, data_symbols,
                                     meta, fc_trimmed_parity, &accrual_cb,
                                     &cost_cb);
      fc_credit_budget =
          peek_parity_credit(&flow->parity_credit, obj->group_id,
                             obj->object_id, accrual_cb, cost_cb);
    }
    if (!transport_policy_build_schedule_ex(
            profile, &worst_state, NULL, 1, data_symbols, fc_max_total,
            obj->priority, FP_MAX, &fc_regime, &scratch_round_robin,
            &cohort_schedule))
      return QLINQ_SEND_FAILED;
    if (horizon != FP_MAX) {
      size_t sys_syms =
          use_fec ? cohort_schedule.paths[0].m : cohort_schedule.paths[0].x;
      if (sys_syms > 0 &&
          schedule_path_finish(&cohort_schedule.paths[0], sys_syms) > horizon) {
        t->stats.ep.publish_expired_before_wire++;
        return QLINQ_SEND_WOULD_BLOCK;
      }
    }
    if (fc_credit_active) {
      size_t demand = estimate_credit_demand_parity(
          &cohort_schedule, 1, profile, fc_max_total, data_symbols);
      size_t target = fc_credit_budget < demand ? fc_credit_budget : demand;
      target = cap_credit_target_by_policy(profile, data_symbols, target);
      if (!apply_credit_parity_target(&cohort_schedule, 1, target, NULL,
                                      horizon))
        return QLINQ_SEND_FAILED;
    } else if (horizon != FP_MAX && use_fec &&
               !resize_schedule_parity(&cohort_schedule, 1,
                                       cohort_schedule.parity_symbols, NULL,
                                       horizon, false)) {
      return QLINQ_SEND_FAILED;
    }
    parity_symbols = cohort_schedule.parity_symbols;
  }

  size_t total_symbols =
      retained_total ? retained_total : data_symbols + parity_symbols;
  if (total_symbols > QLINQ_FEC_MAX_TOTAL_SYMBOLS || total_symbols > UINT16_MAX)
    return QLINQ_SEND_INVALID;
  if (sent_total_symbols)
    *sent_total_symbols = (uint16_t)total_symbols;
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

  uint64_t fc_owd_us =
      worst_initialized && worst_state.l_ewma > 0
          ? (uint64_t)(((fp_wide_t)worst_state.l_ewma * UINT64_C(1000000)) /
                       FP_ONE)
          : (worst_rtt_us / 2U);
  uint64_t fc_min_transit_us = fc_owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US;
  bool symbol_framed = meta && meta->symbol_framed;
  bool fc_all_trimmed = true;
  for (size_t i = 0; i < flow->member_count; i++) {
    if (flow->members[i].listening && flow->members[i].conn &&
        (flow->members[i].conn->peer_capabilities &
         QLINQ_WIRE_CAP_TRIMMED_PARITY) == 0) {
      fc_all_trimmed = false;
      break;
    }
  }
  uint16_t max_framed_row =
      fc_all_trimmed
          ? max_symbol_framed_parity_len(symbol_framed, profile->fec_rateless,
                                         meta ? meta->row_lens : NULL,
                                         data_symbols, total_symbols)
          : 0U;
  size_t sent = 0;
  for (size_t s = 0; s < total_symbols; s++) {
    const uint8_t *symbol =
        s < data_symbols ? cached->data[s] : cached->parity[s - data_symbols];
    transport_fec_symbol_spec_t spec = {
        .alias = 0,
        .is_keyframe = obj->is_keyframe,
        .priority = obj->priority,
        .path_id = 0,
        .group_id = obj->group_id,
        .object_id = obj->object_id,
        .symbol_index = (uint16_t)s,
        .total_symbols = (uint16_t)total_symbols,
        .data_symbols = (uint16_t)data_symbols,
        .symbol_size = (uint16_t)symbol_size,
        .original_size = (uint32_t)obj->size,
        .prev_block_k = meta ? meta->prev_block_k : 0U,
        .framed_row_len = symbol_framed ? (s < data_symbols ? meta->row_lens[s]
                                                            : max_framed_row)
                                        : 0U,
        .symbol_framed = symbol_framed,
        .send_time_ns = transport_now_ns(t),
        .origin_time_ns = fc_origin_ns,
        .expires_at_ns = fc_expires_ns,
        .has_finite_record = fc_has_finite,
        .explicit_unlimited = fc_explicit_unlim,
        .symbol_bytes = symbol};
    size_t encoded_size = 0, payload_size = 0;
    transport_deadline_meta_t fc_dl;
    if (!transport_fec_build_symbol_packet(
            &spec, packet, packet_size, &encoded_size, &payload_size, &fc_dl))
      break;
    if (!fc->enqueue_payload(t, flow, ptls_iovec_init(packet, encoded_size),
                             fc_dl, fc_min_transit_us))
      break;
    if (s < data_symbols) {
      t->stats.ep.proactive_source_symbols_sent++;
      t->stats.ep.proactive_source_bytes_sent += payload_size;
    } else {
      t->stats.ep.proactive_parity_symbols_sent++;
      t->stats.ep.proactive_parity_bytes_sent += payload_size;
    }
    sent++;
  }
  /* drain once after enqueuing all symbols of the object */
  fc->drain_paced_payloads(t, flow);
  if (flow->data_queue.count != 0)
    t->stats.flexicast_pacing_delays++;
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
    bool grouped, bool *out_credit_eligible, bool *out_trimmed_parity) {
  publication_plan_t plan = {.symbol_size = symbol_size,
                             .estimate_symbol_size = estimate_symbol_size,
                             .data_symbols = data_symbols};
  qlinq_send_result_t result = plan_datagrams(t, conn, obj, profile, &plan,
                                              retained_total, meta, grouped);
  if (out_credit_eligible)
    *out_credit_eligible = plan.credit_eligible;
  if (out_trimmed_parity)
    *out_trimmed_parity = plan.peer_trimmed_parity;
  if (result != QLINQ_SEND_SENT)
    return result;
  if (sent_total_symbols)
    *sent_total_symbols = (uint16_t)plan.total_symbols;
  if (plan.skip_prefix >= plan.total_symbols) {
    conn->admission_retry_at_ns = 0;
    return QLINQ_SEND_SENT;
  }

  if (!ensure_encoded_symbols(t, obj, profile, symbol_size, data_symbols,
                              plan.total_symbols, cached, cached_total_symbols))
    return QLINQ_SEND_FAILED;
  result = enqueue_symbols(t, conn, obj, &plan, cached, meta, grouped);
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
  if (!state->active)
    return false;
  if (t->pending_group.size != 0 &&
      transport_track_id_equal(&t->pending_group.track_id, &state->track_id))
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
  if (t && conn && track_id && t->pending_group.size != 0 &&
      transport_track_id_equal(track_id, &t->pending_group.track_id)) {
    conn->fec_group_delivered = false;
    conn->fec_block_symbols_sent = 0;
    conn->fec_block_total_planned = 0;
    conn->has_pinned_open_path = false;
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
    bool valid_lower =
        (state->acked_initialized && ack->group_id == state->acked_group_id &&
         ack->final_object_id <= state->acked_object_id) ||
        (state->retired_initialized &&
         (ack->group_id < state->retired_group_id ||
          (ack->group_id == state->retired_group_id &&
           ack->final_object_id <= state->retired_object_id)));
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
        if (pw.retire_next_object_id < pw.start_object_id)
          pw.retire_next_object_id = pw.start_object_id;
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

static bool pending_group_is_finite_deadline(const transport_t *t) {
  if (!t || t->pending_group.size == 0)
    return false;
  transport_track_profile_t prof =
      transport_get_track_profile(t, &t->pending_group.track_id);
  return resolve_pending_group_expiry_ns(t, &prof) != 0;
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
        matching_send_subscription(conn, track_id);
    if (!sub || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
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
  if (!transport_get_track_profile(t, track_id).checkpoint_recovery)
    return true;
  const moq_track_id_t *pending_track =
      t->pending_group.size != 0 ? &t->pending_group.track_id : track_id;
  const transport_fec_track_state_t *pending_ts =
      find_fec_track_state(t, pending_track, false);
  const transport_track_group_slot_t *pending_gs =
      pending_ts ? transport_fec_track_active_group_const(pending_ts) : NULL;
  bool pending_finite =
      t->pending_group.size != 0
          ? pending_group_is_finite_deadline(t)
          : (track_has_finite_default_deadline(t, pending_track) ||
             (pending_gs && pending_gs->active &&
              pending_gs->has_closed_block &&
              pending_gs->last_closed_expires_ns != 0));
  if (!pending_finite && checkpoint_windows_saturated(t, track_id))
    return false;
  const transport_sent_cache_t *cache = &t->sent_cache;
  size_t needed =
      t->pending_group.size != 0
          ? (size_t)t->pending_group.symbol_count * t->pending_group.row_stride
          : 1;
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
  if (!pending_finite && checkpoint_cache_is_protected(t, pending_track))
    return false;
  /* Preserve legacy eviction, without advertising protected entries as free
   * space to a finite publication or different track. */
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
        matching_send_subscription(conn, &track->track_id);
    if (!sub || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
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

static bool drain_pending_frontiers(transport_t *t,
                                    transport_fec_track_state_t *track) {
  if (!t || !track || !track->active)
    return true;
  while (track->pending_frontier_count > 0) {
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
      if ((conn->peer_capabilities & QLINQ_WIRE_CAP_BLOCK_FRONTIER) == 0)
        continue;
      transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, sub->alias);
      if (ack && ack->frontier_sent_initialized &&
          ack->frontier_group_id == f->group_id &&
          ack->frontier_object_id == f->object_id &&
          (!f->group_end || ack->frontier_group_end_sent))
        continue;
      if (!conn->stream ||
          !quicly_sendstate_is_open(&conn->stream->sendstate) ||
          !transport_stream_can_accept(conn->stream,
                                       QLINQ_WIRE_FRAME_HEADER_SIZE +
                                           QLINQ_WIRE_BLOCK_FRONTIER_SIZE,
                                       false)) {
        return false;
      }
      uint64_t f_now_ns = transport_now_ns(t);
      uint64_t f_rem_us =
          f->expires_at_ns == 0
              ? (f->explicit_unlimited ? QLINQ_WIRE_BUDGET_EXPLICIT_NONE
                                       : QLINQ_WIRE_BUDGET_NONE)
              : (f_now_ns >= f->expires_at_ns
                     ? QLINQ_WIRE_BUDGET_EXPIRED
                     : transport_fec_wire_budget_us(f->expires_at_ns, false,
                                                    f_now_ns));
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
          matching_send_subscription(conn, &track->track_id);
      if (!sub || !conn->quic || !conn->protocol_ready ||
          !conn->authenticated || !conn->stream ||
          !quicly_sendstate_is_open(&conn->stream->sendstate) ||
          quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
          (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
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
            matching_send_subscription(conn, &track->track_id);
        if (!sub || !conn->quic || !conn->protocol_ready ||
            !conn->authenticated || !conn->stream ||
            !quicly_sendstate_is_open(&conn->stream->sendstate) ||
            quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
            (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) ==
                0)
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
  if (t->pending_group.size != 0 &&
      transport_track_id_equal(&t->pending_group.track_id, track_id)) {
    if (t->pending_group.group_id > group_id && ts &&
        track_has_group(ts, group_id))
      return false;
    if (!has_max || t->pending_group.group_id > max_gid) {
      has_max = true;
      max_gid = t->pending_group.group_id;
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
                                 uint64_t group_id) {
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
  if (!flush_recovery_checkpoint(t, track) &&
      !pending_group_is_finite_deadline(t))
    return false;
  if (end_prev && (cur->has_objects || cur->next_object_id > 0))
    cur->group_closed = true;
  return select_fec_track_group_slot(track, group_id) != NULL;
}

static bool pending_group_expired(transport_t *t) {
  const transport_pending_group_t *group = &t->pending_group;
  if (group->size == 0)
    return false;
  if (group->retiring)
    return true;
  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  const transport_fec_track_state_t *track =
      find_fec_track_state(t, &group->track_id, false);
  const transport_track_group_slot_t *gs =
      transport_fec_track_find_group_const(track, group->group_id);
  uint64_t obj_id = gs ? gs->next_object_id : 0;
  const sent_object_cache_t *retained =
      track ? transport_sent_cache_find(&t->sent_cache, &group->track_id,
                                        group->group_id, obj_id)
            : NULL;
  uint64_t now_ns = transport_now_ns(t);
  uint64_t exp_ns = resolve_publication_expiry_ns(t, NULL, &profile, retained,
                                                  NULL, true, now_ns);
  return exp_ns != 0 && now_ns >= exp_ns;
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
  if (!t || !track || !track->active)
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
        matching_send_subscription(conn, &track->track_id);
    if (!sub || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0)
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
                                 transport_fec_track_state_t *track) {
  transport_track_group_slot_t *cur = transport_fec_track_active_group(track);
  uint64_t group_id = cur->group_id;
  uint64_t object_id = cur->next_object_id;
  if (!transport_get_track_profile(t, &track->track_id).checkpoint_recovery) {
    (void)transport_sent_cache_release_object(&t->sent_cache, &track->track_id,
                                              group_id, object_id);
    return true;
  }

  /* A prior attempt may have announced this checkpoint before retirement
   * hit pressure. Retry the current ID so a newly joined peer also gets it;
   * recipients already covered are skipped by their sent watermark. */
  if (object_id > 0 &&
      (!cur->checkpoint_initialized ||
       (object_id > cur->last_checkpoint_object_id + 1U &&
        object_id - (cur->last_checkpoint_object_id + 1U) >=
            QLINQ_RECOVERY_WINDOW_OBJECTS)) &&
      !flush_recovery_checkpoint(t, track))
    return false;
  uint64_t first_object_id = !cur->checkpoint_initialized ? 0
                             : cur->last_checkpoint_object_id < object_id
                                 ? cur->last_checkpoint_object_id + 1U
                                 : object_id;
  if (!emit_rolling_checkpoint(t, track, group_id, first_object_id, object_id))
    return false;

  bool succeeded = true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, &track->track_id))
      continue;
    const track_subscription_t *sub =
        matching_send_subscription(conn, &track->track_id);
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
  group->size = 0;
  group->raw_size = 0;
  group->symbol_count = 0;
  group->sealed_symbols = 0;
  group->row_stride = 0;
  group->started_at_ms = 0;
  group->started_at_ns = 0;
  group->origin_time_ns = 0;
  group->min_expires_ns = 0;
  group->max_expires_ns = 0;
  group->has_unlimited_record = false;
  group->has_explicit_unlimited_record = false;
  group->has_deadline_override = false;
  group->deadline_resolved = false;
  group->flush_retry_at_ms = 0;
  group->flush_retry_cache_releases = 0;
  group->record_count = 0;
  group->symbol_size = 0;
  group->is_keyframe = false;
  group->open_emitted = false;
  group->pending = false;
  group->retiring = false;
  memset(group->raw_explicit_unlimited, 0,
         sizeof(group->raw_explicit_unlimited));
  memset(group->row_expires_ns, 0, sizeof(group->row_expires_ns));
  memset(group->row_has_unlimited, 0, sizeof(group->row_has_unlimited));
  memset(group->row_explicit_unlimited, 0,
         sizeof(group->row_explicit_unlimited));
  memset(group->row_stamped, 0, sizeof(group->row_stamped));
  memset(group->row_subrecord_expires_ns, 0,
         sizeof(group->row_subrecord_expires_ns));
  memset(group->row_subrecord_explicit_unlimited, 0,
         sizeof(group->row_subrecord_explicit_unlimited));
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

static size_t resolve_group_symbol_capacity(transport_t *t,
                                            const moq_track_id_t *track_id,
                                            size_t group_limit,
                                            uint8_t importance_class,
                                            bool *all_peers_ready) {
  size_t min_limit = 0;
  bool ready_all = true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, track_id))
      continue;
    size_t limit = transport_connection_datagram_symbol_size_for_class(
        conn, importance_class);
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

static bool pack_record_into_group_rows(
    transport_pending_group_t *group, const uint8_t *rec_data, size_t rec_size,
    uint64_t rec_expires_ns, bool rec_explicit_unlimited, bool allow_coalesce) {
  if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE || rec_size == 0)
    return false;
  size_t max_payload = group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE;

  /* coalesce whole records within the same turn so QUIC never packs two
   * distinct FEC symbols of one block into the same outer UDP datagram */
  if (allow_coalesce && rec_size <= max_payload &&
      group->sealed_symbols < group->symbol_count) {
    uint16_t s = (uint16_t)(group->symbol_count - 1U);
    uint8_t subs = group->row_subrecords[s];
    size_t cur_len = group->row_lens[s];
    size_t extra = subs == 1U
                       ? (2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rec_size)
                       : (QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rec_size);
    size_t coalesce_limit =
        group->row_stride < 1100U ? group->row_stride : 1100U;
    if (subs >= 1U && subs < QLINQ_MAX_COALESCED_SUBRECORDS &&
        cur_len + extra <= coalesce_limit) {
      uint8_t *row = group->data + (size_t)s * group->row_stride;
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
        memcpy(row + off + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, rec_data,
               rec_size);
        uint16_t total_content =
            (uint16_t)(2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + first_len +
                       rec_size);
        qlinq_wire_symbol_frame_t sf = {.kind = QLINQ_WIRE_SYM_MULTI_RECORD,
                                        .content_len = total_content};
        size_t hdr_written = 0;
        (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf,
                                             &hdr_written);
        group->row_lens[s] =
            (uint16_t)(QLINQ_WIRE_SYMBOL_FRAME_SIZE + total_content);
      } else {
        qlinq_wire_write_subrecord_header(row + cur_len, (uint16_t)rec_size,
                                          0U);
        memcpy(row + cur_len + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, rec_data,
               rec_size);
        uint16_t total_content =
            (uint16_t)(cur_len - QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                       QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rec_size);
        qlinq_wire_symbol_frame_t sf = {.kind = QLINQ_WIRE_SYM_MULTI_RECORD,
                                        .content_len = total_content};
        size_t hdr_written = 0;
        (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf,
                                             &hdr_written);
        group->row_lens[s] =
            (uint16_t)(QLINQ_WIRE_SYMBOL_FRAME_SIZE + total_content);
      }
      group->row_subrecord_expires_ns[s][subs] = rec_expires_ns;
      group->row_subrecord_explicit_unlimited[s][subs] = rec_explicit_unlimited;
      if (rec_expires_ns == 0) {
        group->row_has_unlimited[s] = true;
        if (rec_explicit_unlimited)
          group->row_explicit_unlimited[s] = true;
      } else if (rec_expires_ns > group->row_expires_ns[s]) {
        group->row_expires_ns[s] = rec_expires_ns;
      }
      group->row_stamped[s] = false;
      group->row_subrecords[s]++;
      group->size += extra;
      return true;
    }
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
    group->row_lens[s] = (uint16_t)(hdr_written + chunk);
    group->row_subrecords[s] = frags == 1U ? 1U : 0U;
    group->row_expires_ns[s] = rec_expires_ns;
    group->row_has_unlimited[s] = (rec_expires_ns == 0);
    group->row_explicit_unlimited[s] = rec_explicit_unlimited;
    group->row_stamped[s] = false;
    if (frags == 1U) {
      group->row_subrecord_expires_ns[s][0] = rec_expires_ns;
      group->row_subrecord_explicit_unlimited[s][0] = rec_explicit_unlimited;
    }
    group->size += hdr_written + chunk;
    offset += chunk;
  }
  if (!allow_coalesce || frags > 1U ||
      group->row_lens[group->symbol_count - 1U] +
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
  if (group->row_stamped[s])
    return;
  uint8_t *row = group->data + (size_t)s * group->row_stride;
  qlinq_wire_symbol_frame_t sf;
  size_t hdr_len = 0;
  if (qlinq_wire_decode_symbol_frame(row, group->row_lens[s], &sf, NULL,
                                     &hdr_len) != QLINQ_WIRE_OK)
    return;
  bool row_unlim = group->row_has_unlimited[s];
  uint64_t row_exp = row_unlim ? 0U : group->row_expires_ns[s];
  sf.budget_delta_us =
      compute_origin_budget_us(group->origin_time_ns, row_exp,
                               row_unlim && group->row_explicit_unlimited[s]);
  size_t written = 0;
  (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf, &written);
  if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
    size_t off = hdr_len;
    uint8_t subs = group->row_subrecords[s];
    for (uint8_t idx = 0; idx < subs; idx++) {
      if (off + QLINQ_WIRE_SUBRECORD_HEADER_SIZE > group->row_lens[s])
        break;
      uint16_t rlen = (uint16_t)(((uint16_t)row[off] << 8) | row[off + 1U]);
      uint64_t sub_budget = compute_origin_budget_us(
          group->origin_time_ns, group->row_subrecord_expires_ns[s][idx],
          group->row_subrecord_explicit_unlimited[s][idx]);
      qlinq_wire_write_subrecord_header(row + off, rlen, sub_budget);
      off += QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rlen;
    }
  }
  if (mark_frozen)
    group->row_stamped[s] = true;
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
      if (group->row_lens[s] > new_stride) {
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
  memset(group->row_expires_ns, 0, sizeof(group->row_expires_ns));
  memset(group->row_has_unlimited, 0, sizeof(group->row_has_unlimited));
  memset(group->row_explicit_unlimited, 0,
         sizeof(group->row_explicit_unlimited));
  memset(group->row_stamped, 0, sizeof(group->row_stamped));
  memset(group->row_subrecord_expires_ns, 0,
         sizeof(group->row_subrecord_expires_ns));
  memset(group->row_subrecord_explicit_unlimited, 0,
         sizeof(group->row_subrecord_explicit_unlimited));
  for (uint32_t r = 0; r < saved_records; r++) {
    if (!pack_record_into_group_rows(
            group, group->raw_data + group->raw_offsets[r],
            group->raw_lengths[r], group->raw_expires_ns[r],
            group->raw_explicit_unlimited[r], true))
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
static void emit_open_systematic_symbols(transport_t *t) {
  transport_pending_group_t *group = &t->pending_group;
  if (group->size == 0 || group->sealed_symbols == 0 || group->pending ||
      group->retiring)
    return;
  if (track_has_listening_flexicast(t, &group->track_id))
    return;

  transport_fec_track_state_t *track_state =
      find_fec_track_state(t, &group->track_id, true);
  if (!track_state || !sync_fec_track_group(t, track_state, group->group_id))
    return;
  bool open_finite = pending_group_is_finite_deadline(t);
  if (track_checkpoint_boundary_due(track_state, open_finite) &&
      !flush_recovery_checkpoint(t, track_state) && !open_finite)
    return;

  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  uint64_t group_exp_ns = resolve_pending_group_expiry_ns(t, &profile);
  bool open_evict_cap = false;
  uint8_t open_cap_cls = transport_classify_object_importance(
      &group->track_id, group->is_keyframe, group->priority,
      profile.checkpoint_recovery, group_exp_ns, false, &open_evict_cap);
  size_t fec_limit = publication_fec_limit(t, &group->track_id);
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  bool all_ready = false;
  size_t cap = resolve_group_symbol_capacity(t, &group->track_id, group_limit,
                                             open_cap_cls, &all_ready);
  if (!group->open_emitted) {
    if (!all_ready)
      return;
    if (cap != group->row_stride && !repack_pending_group_rows(group, cap))
      return;
  }
  transport_track_group_slot_t *gslot =
      transport_fec_track_active_group(track_state);
  size_t sym_size = group->symbol_size ? group->symbol_size : group->row_stride;
  uint64_t admission_now = transport_now_ns(t);
  if (profile.checkpoint_recovery) {
    reap_expired_sent_cache(t, admission_now);
    bool protect =
        group_exp_ns == 0 && checkpoint_cache_is_protected(t, &group->track_id);
    moq_object_t probe = {.track_id = group->track_id,
                          .group_id = group->group_id,
                          .object_id = gslot->next_object_id,
                          .data = group->data,
                          .size = (size_t)group->symbol_count * sym_size};
    if (!transport_sent_cache_can_store(&t->sent_cache, &probe, !protect))
      return;
  }
  fp_t horizon = transport_policy_remaining_horizon_ns(
      group_exp_ns, admission_now, QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0)
    return;

  uint64_t object_id = gslot->next_object_id;
  uint16_t prev_k = (gslot->has_closed_block && object_id > 0 &&
                     gslot->last_closed_object_id + 1U == object_id)
                        ? gslot->last_closed_k
                        : 0;

  uint8_t pkt_buf[QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_FEC_MAX_SYMBOL_SIZE];
  size_t active_conns = transport_connection_count(t);
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!transport_publish_recipient_eligible(t, conn, &group->track_id))
      continue;
    if (conn->fec_block_symbols_sent >= group->sealed_symbols)
      continue;
    uint8_t alias = 0;
    if (transport_subscriptions_find_alias(&conn->send_subscriptions,
                                           &group->track_id, &alias) != 0)
      continue;
    if (transport_stream_control_pending(conn->stream))
      continue;
    bool stream_work = transport_conn_has_stream_work(conn);
    if (stream_work) {
      if (!conn->dgram_drr_initialized) {
        conn->dgram_drr_initialized = true;
        conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
      }
      if (conn->fec_block_symbols_sent == 0 &&
          (conn->dgram_drr_deficit <= 0 || conn->dgram_stage_count != 0))
        continue;
    } else if (conn->dgram_stage_count != 0) {
      transport_flush_staged_datagrams(t, conn);
    }

    uint16_t max_open_row = 0;
    for (uint16_t s = conn->fec_block_symbols_sent; s < group->sealed_symbols;
         s++) {
      if (group->row_lens[s] > max_open_row)
        max_open_row = group->row_lens[s];
    }
    if (conn->fec_block_symbols_sent == 0)
      conn->has_pinned_open_path = false;
    bool open_evictable = false;
    uint8_t open_cls = transport_classify_object_importance(
        &group->track_id, group->is_keyframe, group->priority,
        profile.checkpoint_recovery, group_exp_ns, false, &open_evictable);
    size_t open_wire =
        QLINQ_WIRE_FEC_HEADER_SIZE + (max_open_row ? max_open_row : sym_size);
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
    size_t path_count = collect_publication_paths_ex(
        t, conn, sym_size, open_wire, admission_now, open_cls, paths);
    if (path_count == 0)
      continue;

    size_t count = group->sealed_symbols - conn->fec_block_symbols_sent;
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t capacities[TRANSPORT_POLICY_PATHS];
    bool multipath_budget = path_count > 1U;
    for (size_t i = 0; i < path_count; i++) {
      states[i] = paths[i].state;
      states[i].l_ewma = publication_deadline_latency(conn, &paths[i], horizon);
      capacities[i] =
          multipath_budget
              ? transport_publish_path_capacity(conn, &paths[i], admission_now)
              : paths[i].available;
    }
    transport_track_profile_t uncoded_prof = profile;
    uncoded_prof.proactive_fec = false;
    transport_schedule_t sched;
    size_t rr = conn->round_robin_path;
    if (!transport_policy_build_schedule(
            &uncoded_prof, states, capacities, path_count, count,
            QLINQ_FEC_MAX_TOTAL_SYMBOLS, group->priority, horizon, &rr, &sched))
      continue;
    uint32_t fatal = TRANSPORT_PROTECTION_QUEUE_LIMIT;
    if (horizon == FP_MAX)
      fatal |= TRANSPORT_PROTECTION_MINIMUM_UNMET;
    if ((sched.reasons & fatal) != 0)
      continue;
    bool over = false;
    size_t sum_x = 0;
    for (size_t i = 0; i < path_count; i++) {
      sum_x += sched.paths[i].x;
      if (sched.paths[i].x > capacities[i] ||
          (horizon != FP_MAX && sched.paths[i].x > 0 &&
           schedule_path_finish(&sched.paths[i], sched.paths[i].x) > horizon)) {
        over = true;
        break;
      }
    }
    if (over || sum_x != count)
      continue;
    if (path_count > 1U && group->sealed_symbols <= 4U) {
      fp_t open_multi_f = 0;
      for (size_t i = 0; i < path_count; i++) {
        if (sched.paths[i].x > 0) {
          fp_t mf = schedule_path_finish(&sched.paths[i], sched.paths[i].x);
          if (mf > open_multi_f)
            open_multi_f = mf;
        }
      }
      size_t best_open = SIZE_MAX;
      fp_t best_open_f = FP_MAX;
      for (size_t i = 0; i < path_count; i++) {
        if (capacities[i] < count)
          continue;
        path_t p_cand = {.b = states[i].b_ewma,
                         .l = states[i].l_ewma,
                         .p = states[i].p_ewma,
                         .q = states[i].q_ewma};
        fp_t f_i = schedule_path_finish(&p_cand, count);
        if (horizon != FP_MAX && f_i > horizon)
          continue;
        bool match_prev = conn->has_pinned_open_path &&
                          paths[i].quic == conn->pinned_open_quic_path;
        bool cur_is_prev = conn->has_pinned_open_path &&
                           best_open != SIZE_MAX &&
                           paths[best_open].quic == conn->pinned_open_quic_path;
        bool tie_prev = match_prev && best_open != SIZE_MAX &&
                        f_i <= FP_ADD(best_open_f, FP_FROM_FLOAT(0.001f));
        bool beats =
            best_open == SIZE_MAX ||
            (cur_is_prev ? (FP_ADD(f_i, FP_FROM_FLOAT(0.001f)) < best_open_f)
                         : (f_i < best_open_f));
        if (tie_prev || beats) {
          best_open = i;
          best_open_f = f_i;
        }
      }
      if (best_open != SIZE_MAX &&
          (count == 1U ||
           best_open_f <= FP_ADD(open_multi_f, FP_FROM_FLOAT(0.002f)))) {
        for (size_t i = 0; i < path_count; i++) {
          sched.paths[i].m = (i == best_open) ? count : 0U;
          sched.paths[i].x = (i == best_open) ? count : 0U;
        }
        conn->pinned_open_quic_path = (uint8_t)paths[best_open].quic;
        conn->has_pinned_open_path = true;
      }
    }

    size_t start_s = conn->fec_block_symbols_sent;
    bool ok_all = true;
    for (size_t s = start_s; s < group->sealed_symbols; s++) {
      size_t scheduled =
          transport_path_select_physical(sched.paths, path_count, s - start_s);
      if (scheduled >= path_count || paths[scheduled].quic > UINT8_MAX) {
        ok_all = false;
        break;
      }
      size_t mapped = paths[scheduled].quic;
      uint16_t wire_len = group->row_lens[s];
      uint64_t open_send_ns = transport_now_ns(t);
      if (wire_len < QLINQ_WIRE_SYMBOL_FRAME_SIZE || wire_len > sym_size ||
          QLINQ_WIRE_FEC_HEADER_SIZE + wire_len > sizeof(pkt_buf)) {
        ok_all = false;
        break;
      }
      stamp_pending_group_row(group, (uint16_t)s, open_send_ns, false);
      transport_fec_symbol_spec_t spec = {
          .alias = alias,
          .is_keyframe = group->is_keyframe,
          .priority = group->priority,
          .path_id = (uint8_t)mapped,
          .group_id = group->group_id,
          .object_id = object_id,
          .symbol_index = (uint16_t)s,
          .symbol_size = (uint16_t)sym_size,
          .prev_block_k = prev_k,
          .framed_row_len = wire_len,
          .symbol_framed = true,
          .open_block = true,
          .send_time_ns = open_send_ns,
          .origin_time_ns = group->origin_time_ns,
          .expires_at_ns = group_exp_ns,
          .has_finite_record = group_exp_ns != 0 || group->max_expires_ns != 0,
          .explicit_unlimited =
              group_exp_ns == 0 && group->has_explicit_unlimited_record,
          .symbol_bytes = group->data + s * group->row_stride};
      size_t pkt_len = 0, payload_len = 0;
      transport_deadline_meta_t open_dl;
      if (!transport_fec_build_symbol_packet(&spec, pkt_buf, sizeof(pkt_buf),
                                             &pkt_len, &payload_len,
                                             &open_dl)) {
        ok_all = false;
        break;
      }
      open_dl.importance_class = open_cls;
      open_dl.evictable = open_evictable;
      bool stage_sym = false;
      if (!submit_unicast_fec_datagram(conn, mapped,
                                       paths[scheduled].payload_limit,
                                       ptls_iovec_init(pkt_buf, pkt_len),
                                       open_dl, &stage_sym, &stream_work)) {
        ok_all = false;
        break;
      }
      group->row_stamped[s] = true;
      conn->fec_block_symbols_sent = (uint16_t)(s + 1U);
      group->symbol_size = sym_size;
      group->open_emitted = true;
      t->stats.ep.proactive_source_symbols_sent++;
      t->stats.ep.proactive_source_bytes_sent += payload_len;
      t->stats.ep.datagram_framing_bytes_sent += QLINQ_WIRE_FEC_HEADER_SIZE;
      transport_conn_path_t *slot = transport_conn_slot_for_native(
          conn, paths[scheduled].physical, mapped);
      if (multipath_budget && !slot->state_overridden)
        transport_path_budget_charge(&slot->budget);
      commit_unicast_fec_drr(t, conn, pkt_len, stage_sym, stream_work);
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
    const transport_track_group_slot_t *gs =
        transport_fec_track_active_group_const(ts);
    if (ts->active && ts->idle_frontier_pending && gs->active &&
        gs->has_closed_block && gs->last_closed_k > 0 &&
        ts->idle_frontier_due_ms < best)
      best = ts->idle_frontier_due_ms;
  }
  return best;
}

void transport_publish_flush_idle_frontiers(transport_t *t, int64_t now_ms) {
  if (!t)
    return;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    if (!ts->active || !ts->idle_frontier_pending)
      continue;
    const transport_track_group_slot_t *gs =
        transport_fec_track_active_group_const(ts);
    if (!gs->active || !gs->has_closed_block || gs->last_closed_k == 0) {
      ts->idle_frontier_pending = false;
      continue;
    }
    if (now_ms < ts->idle_frontier_due_ms)
      continue;
    if (enqueue_block_frontier(t, ts, gs->group_id, gs->last_closed_object_id,
                               gs->last_closed_k, false, false,
                               gs->last_closed_expires_ns,
                               gs->last_closed_explicit_unlimited))
      ts->idle_frontier_pending = false;
  }
}

static bool pending_group_symbol_emitted(const transport_t *t,
                                         uint16_t sym_idx) {
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at((transport_t *)t, i);
    if (conn && conn->fec_block_symbols_sent > sym_idx)
      return true;
  }
  return false;
}

void transport_publish_service_open_blocks(transport_t *t) {
  if (!t)
    return;
  if (t->pending_group.size != 0 && !t->pending_group.pending &&
      !t->pending_group.retiring) {
    uint16_t prev_sealed = t->pending_group.sealed_symbols;
    if (t->pending_group.sealed_symbols < t->pending_group.symbol_count)
      t->pending_group.sealed_symbols = t->pending_group.symbol_count;
    emit_open_systematic_symbols(t);
    if (prev_sealed < t->pending_group.sealed_symbols &&
        !pending_group_symbol_emitted(t, prev_sealed))
      t->pending_group.sealed_symbols = prev_sealed;
  }
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    if (t->fec_tracks[i].active && t->fec_tracks[i].pending_frontier_count != 0)
      (void)drain_pending_frontiers(t, &t->fec_tracks[i]);
  }
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING ||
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
                                const transport_pending_group_t *g) {
  if (g->open_emitted)
    return true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at((transport_t *)t, i);
    if (conn && (conn->fec_group_delivered || conn->fec_block_symbols_sent > 0))
      return true;
  }
  return false;
}

static void init_expired_group_cache_entry(sent_object_cache_t *ce,
                                           uint16_t prev_k, uint64_t origin_ns,
                                           uint64_t group_exp_ns,
                                           bool has_finite,
                                           bool explicit_unlim) {
  if (!ce)
    return;
  ce->symbol_framed = true;
  ce->prev_block_k = prev_k;
  ce->origin_time_ns = origin_ns;
  ce->policy_initialized = true;
  ce->has_finite_record = group_exp_ns != 0 || has_finite;
  ce->explicit_unlimited = group_exp_ns == 0 && explicit_unlim;
  ce->expires_at_ns = group_exp_ns;
}

static qlinq_send_result_t flush_group(transport_t *t, bool *expired,
                                       bool emit_frontier,
                                       bool admitting_fresh_record) {
  transport_pending_group_t *group = &t->pending_group;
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
  if (!sync_fec_track_group(t, track_state, group->group_id)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  if (track_state->pending_frontier_count >= QLINQ_PENDING_FRONTIER_SLOTS &&
      !drain_pending_frontiers(t, track_state)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  /* finite media publications bypass checkpoint saturation; unlimited
   * publications keep strict 32-object window admission */
  bool group_finite = pending_group_is_finite_deadline(t);
  if (track_checkpoint_boundary_due(track_state, group_finite)) {
    if (!flush_recovery_checkpoint(t, track_state) && !group_finite) {
      t->stats.ep.publish_blocked_sent_cache++;
      return QLINQ_SEND_WOULD_BLOCK;
    }
  }
  group->sealed_symbols = group->symbol_count;
  size_t fec_limit = publication_fec_limit(t, &group->track_id);
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!pending_group_has_wire_progress(t, group)) {
    transport_track_profile_t fprof =
        transport_get_track_profile(t, &group->track_id);
    uint64_t fexp_ns = resolve_pending_group_expiry_ns(t, &fprof);
    uint8_t fcls = transport_classify_object_importance(
        &group->track_id, group->is_keyframe, group->priority,
        fprof.checkpoint_recovery, fexp_ns, false, NULL);
    bool all_ready = false;
    size_t peer_cap = resolve_group_symbol_capacity(
        t, &group->track_id, group_limit, fcls, &all_ready);
    if (all_ready && peer_cap > QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
        peer_cap < group->row_stride) {
      if (!repack_pending_group_rows(group, peer_cap)) {
        reset_pending_group(group);
        return QLINQ_SEND_FAILED;
      }
    }
    uint16_t max_row = 0;
    for (uint16_t s = 0; s < group->symbol_count; s++) {
      if (group->row_lens[s] > max_row)
        max_row = group->row_lens[s];
    }
    if (max_row > QLINQ_WIRE_SYMBOL_FRAME_SIZE && max_row < group->row_stride)
      (void)repack_pending_group_rows(group, max_row);
    group->symbol_size = group->row_stride;
  } else if (group->symbol_size == 0) {
    group->symbol_size = group->row_stride;
  }

  uint64_t flush_now_ns = transport_now_ns(t);
  transport_track_profile_t group_prof =
      transport_get_track_profile(t, &group->track_id);
  uint64_t group_exp_ns = resolve_pending_group_expiry_ns(t, &group_prof);
  freeze_pending_group_row_deltas(group, group->symbol_count, flush_now_ns);
  transport_track_group_slot_t *gslot =
      transport_fec_track_active_group(track_state);
  uint64_t object_id = gslot->next_object_id;
  uint16_t prev_k = (gslot->has_closed_block && object_id > 0 &&
                     gslot->last_closed_object_id + 1U == object_id)
                        ? gslot->last_closed_k
                        : 0;
  moq_object_t obj = {.track_id = group->track_id,
                      .group_id = gslot->group_id,
                      .object_id = object_id,
                      .data = group->data,
                      .size = (size_t)group->symbol_count * group->row_stride,
                      .is_keyframe = group->is_keyframe,
                      .priority = group->priority};
  publication_frame_meta_t meta = {
      .symbol_framed = true,
      .has_explicit_expiry = true,
      .explicit_unlimited =
          group_exp_ns == 0 && group->has_explicit_unlimited_record,
      .has_finite_record = group_exp_ns != 0 || group->max_expires_ns != 0,
      .origin_time_ns = group->origin_time_ns,
      .expires_at_ns = group_exp_ns,
      .row_lens = group->row_lens,
      .prev_block_k = prev_k};
  bool was_pending = group->pending;
  bool had_open_emitted = group->open_emitted;
  group->pending = true;
  if (pending_group_expired(t)) {
    bool all_systematic_delivered = had_open_emitted;
    if (all_systematic_delivered) {
      size_t active_conns = transport_connection_count(t);
      bool any_eligible = false;
      for (size_t c = 0; c < active_conns; c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        if (!transport_publish_recipient_eligible(t, conn, &group->track_id))
          continue;
        any_eligible = true;
        if (conn->fec_block_symbols_sent < group->symbol_count) {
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
      transport_track_profile_t prof =
          transport_get_track_profile(t, &group->track_id);
      if (prof.reactive_repair || prof.checkpoint_recovery) {
        bool protect = prof.checkpoint_recovery && group_exp_ns == 0 &&
                       checkpoint_cache_is_protected(t, &group->track_id);
        if (transport_sent_cache_store(&t->sent_cache, &obj,
                                       group->symbol_count, group->symbol_count,
                                       (uint16_t)group->row_stride, !protect)) {
          sent_object_cache_t *ce = transport_sent_cache_find(
              &t->sent_cache, &obj.track_id, obj.group_id, obj.object_id);
          init_expired_group_cache_entry(
              ce, prev_k, group->origin_time_ns, group_exp_ns,
              group->max_expires_ns != 0, group->has_explicit_unlimited_record);
        }
      }
    } else {
      group->retiring = true;
      if (had_open_emitted &&
          transport_get_track_profile(t, &group->track_id)
              .checkpoint_recovery &&
          !transport_sent_cache_find(&t->sent_cache, &obj.track_id,
                                     obj.group_id, obj.object_id)) {
        bool protect = checkpoint_cache_is_protected(t, &group->track_id);
        if (transport_sent_cache_store(&t->sent_cache, &obj,
                                       group->symbol_count, group->symbol_count,
                                       (uint16_t)group->row_stride, !protect)) {
          sent_object_cache_t *ce = transport_sent_cache_find(
              &t->sent_cache, &obj.track_id, obj.group_id, obj.object_id);
          init_expired_group_cache_entry(
              ce, prev_k, group->origin_time_ns, group_exp_ns,
              group->max_expires_ns != 0, group->has_explicit_unlimited_record);
        }
      }
      note_group_window_expiry(gslot, group_exp_ns);
      if (!retire_pending_group(t, track_state)) {
        if (!admitting_fresh_record &&
            !checkpoint_blocks_retirement(t, track_state))
          return QLINQ_SEND_WOULD_BLOCK;
        if (!had_open_emitted)
          t->stats.ep.publish_expired_before_wire +=
              group->record_count > 0 ? group->record_count : 1U;
        if (group_prof.checkpoint_recovery) {
          enqueue_deferred_retire(track_state, gslot->group_id, object_id);
        } else {
          (void)transport_sent_cache_release_object(
              &t->sent_cache, &group->track_id, gslot->group_id, object_id);
        }
        if (group->symbol_count > 0) {
          track_state->idle_frontier_pending = false;
          (void)enqueue_block_frontier(
              t, track_state, gslot->group_id, object_id, group->symbol_count,
              false, true, group_exp_ns != 0 ? group_exp_ns : 1U, false);
        }
      }
      if (expired)
        *expired = true;
    }
  } else {
    if (!publication_valid(t, &obj)) {
      if (was_pending || had_open_emitted) {
        note_group_window_expiry(gslot, group_exp_ns);
        gslot->next_object_id++;
        gslot->has_objects = true;
      }
      reset_pending_group(group);
      return QLINQ_SEND_INVALID;
    }
    qlinq_send_result_t result =
        publish_object_ex(t, &obj, fec_limit, &meta, true);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return result;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS) {
      if (was_pending || had_open_emitted) {
        note_group_window_expiry(gslot, group_exp_ns);
        gslot->next_object_id++;
        gslot->has_objects = true;
      }
      reset_pending_group(group);
      return result;
    }
  }
  uint16_t closed_k = group->symbol_count;
  bool retired_block = group->retiring;
  if (!retired_block)
    note_group_window_expiry(gslot, group_exp_ns);
  gslot->next_object_id++;
  gslot->has_objects = true;
  track_state->finished = false;
  if (!retired_block && closed_k > 0) {
    bool group_exp_unlim =
        group_exp_ns == 0 && group->has_explicit_unlimited_record;
    uint64_t default_age_ns =
        (group_prof.policy.enabled && group_prof.policy.max_object_age_ms != 0)
            ? (uint64_t)group_prof.policy.max_object_age_ms * UINT64_C(1000000)
            : 0U;
    bool extends_default_cutoff =
        group_exp_unlim ||
        (default_age_ns != 0 &&
         (group_exp_ns == 0 ||
          (group->origin_time_ns != 0 && group_exp_ns > group->origin_time_ns &&
           group_exp_ns - group->origin_time_ns > default_age_ns)));
    bool overrides_default_cutoff =
        group->has_deadline_override || extends_default_cutoff;
    if (track_state->idle_frontier_pending && gslot->has_closed_block &&
        gslot->last_closed_k > 0 &&
        (gslot->last_closed_explicit_unlimited != group_exp_unlim ||
         (gslot->last_closed_expires_ns == 0) != (group_exp_ns == 0))) {
      track_state->idle_frontier_pending = false;
      (void)enqueue_block_frontier(
          t, track_state, gslot->group_id, gslot->last_closed_object_id,
          gslot->last_closed_k, false, true, gslot->last_closed_expires_ns,
          gslot->last_closed_explicit_unlimited);
    }
    gslot->has_closed_block = true;
    gslot->last_closed_object_id = object_id;
    gslot->last_closed_k = closed_k;
    gslot->last_closed_explicit_unlimited = group_exp_unlim;
    gslot->last_closed_expires_ns = group_exp_ns;
    if (had_open_emitted || emit_frontier || overrides_default_cutoff) {
      track_state->idle_frontier_pending = false;
      (void)enqueue_block_frontier(t, track_state, gslot->group_id, object_id,
                                   closed_k, false,
                                   had_open_emitted || overrides_default_cutoff,
                                   group_exp_ns, group_exp_unlim);
    } else {
      int64_t now_ms = transport_now_ms(t);
      track_state->idle_frontier_pending = true;
      track_state->idle_frontier_due_ms =
          now_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS
              ? INT64_MAX
              : now_ms + QLINQ_GROUP_FLUSH_MS;
    }
  }
  reset_pending_group(group);
  if (transport_get_track_profile(t, &track_state->track_id)
          .checkpoint_recovery &&
      gslot->next_object_id % QLINQ_RECOVERY_WINDOW_OBJECTS == 0) {
    (void)drain_pending_frontiers(t, track_state);
    (void)flush_recovery_checkpoint(t, track_state);
  }
  return QLINQ_SEND_SENT;
}

bool transport_publish_flush_grouped(transport_t *t) {
  qlinq_send_result_t result = flush_group(t, NULL, true, false);
  return result == QLINQ_SEND_SENT || result == QLINQ_SEND_NO_SUBSCRIBERS;
}

bool transport_publish_flush(transport_t *t) {
  if (!transport_owner_ok(t) || !transport_publish_flush_grouped(t))
    return false;
  bool succeeded = true;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *gs =
        transport_fec_track_active_group_const(ts);
    if (ts->active && ts->idle_frontier_pending && gs->active &&
        gs->has_closed_block && gs->last_closed_k > 0) {
      if (!enqueue_block_frontier(t, ts, gs->group_id,
                                  gs->last_closed_object_id, gs->last_closed_k,
                                  false, false, gs->last_closed_expires_ns,
                                  gs->last_closed_explicit_unlimited))
        succeeded = false;
    }
    if (ts->active && !drain_pending_frontiers(t, ts))
      succeeded = false;
    if (!flush_recovery_checkpoint(t, ts))
      succeeded = false;
    if (ts->active && ts->deferred_retire_count != 0 &&
        !drain_deferred_retires(t, ts))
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
  if (t->pending_group.size > 0 &&
      transport_track_id_equal(&t->pending_group.track_id, track_id) &&
      !transport_publish_flush_grouped(t))
    return false;
  transport_fec_track_state_t *state = find_fec_track_state(t, track_id, false);
  const transport_track_group_slot_t *gs =
      state ? transport_fec_track_active_group_const(state) : NULL;
  if (state && state->idle_frontier_pending && gs->active &&
      gs->has_closed_block && gs->last_closed_k > 0 &&
      !enqueue_block_frontier(t, state, gs->group_id, gs->last_closed_object_id,
                              gs->last_closed_k, false, false,
                              gs->last_closed_expires_ns,
                              gs->last_closed_explicit_unlimited))
    return false;
  if (state && !drain_pending_frontiers(t, state))
    return false;
  *has_objects = gs && gs->active && gs->has_objects && gs->next_object_id > 0;
  *final_object_id = *has_objects ? gs->next_object_id - 1U : 0;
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

static qlinq_send_result_t group_record(transport_t *t, const moq_object_t *obj,
                                        size_t fec_limit) {
  transport_pending_group_t *group = &t->pending_group;
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!record_fits_fec_limit(obj->size, fec_limit) ||
      !track_group_within_lifetime(t, &obj->track_id, obj->group_id))
    return QLINQ_SEND_INVALID;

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
    if (obj->size <= max_payload &&
        group->sealed_symbols < group->symbol_count) {
      uint16_t s = (uint16_t)(group->symbol_count - 1U);
      uint8_t subs = group->row_subrecords[s];
      size_t extra = subs == 1U
                         ? (2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + obj->size)
                         : (QLINQ_WIRE_SUBRECORD_HEADER_SIZE + obj->size);
      size_t coalesce_limit =
          group->row_stride < 1100U ? group->row_stride : 1100U;
      if (subs >= 1U && subs < QLINQ_MAX_COALESCED_SUBRECORDS &&
          group->row_lens[s] + extra <= coalesce_limit) {
        frags = 0;
        framed_add = extra;
      }
    }
    bool rec_is_explicit_unlim =
        rec_expires_ns == 0 && obj->deadline_mode == QLINQ_DEADLINE_NONE;
    bool min_member_expired =
        group->min_expires_ns != 0 &&
        rec_now_ns + QLINQ_DEADLINE_DECODE_MARGIN_US * UINT64_C(1000) >=
            group->min_expires_ns;
    bool extends_open_deadline =
        group->open_emitted && group->deadline_resolved &&
        ((!group->has_unlimited_record &&
          (rec_expires_ns == 0 || rec_expires_ns > group->max_expires_ns)) ||
         (group->has_unlimited_record &&
          !group->has_explicit_unlimited_record && rec_is_explicit_unlim));
    must_flush =
        group->pending || pending_group_expired(t) || min_member_expired ||
        extends_open_deadline ||
        !transport_track_id_equal(&group->track_id, &obj->track_id) ||
        group->group_id != obj->group_id || group->priority != obj->priority ||
        group->record_count >= QLINQ_MAX_PENDING_GROUP_RECORDS ||
        group->symbol_count + frags > QLINQ_MAX_PENDING_GROUP_SYMBOLS ||
        framed_add > group_limit || group->size > group_limit - framed_add;
  }

  if (must_flush) {
    bool switching_track =
        !transport_track_id_equal(&group->track_id, &obj->track_id);
    qlinq_send_result_t result = flush_group(t, NULL, switching_track, true);
    /* This record has not been admitted while an earlier group is pending,
     * even when that group has already reached some recipients. */
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_WOULD_BLOCK;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS)
      return QLINQ_SEND_FAILED;
    if (!track_group_within_lifetime(t, &obj->track_id, obj->group_id))
      return QLINQ_SEND_INVALID;
    rec_now_ns = transport_now_ns(t);
    if (!transport_repair_policy_record_expiry_ns(
            &rec_profile.policy, obj->deadline_mode, obj->deadline_budget_us,
            rec_now_ns, &rec_expires_ns))
      return QLINQ_SEND_INVALID;
  }

  uint64_t now = transport_now_ms(t);
  if (group->size == 0) {
    size_t count = transport_connection_count(t);
    for (size_t i = 0; i < count; i++) {
      transport_conn_t *peer = transport_connection_at(t, i);
      peer->fec_group_delivered = false;
      peer->fec_block_symbols_sent = 0;
      peer->fec_block_total_planned = 0;
      peer->has_pinned_open_path = false;
    }
    group->started_at_ms = now;
    group->started_at_ns = rec_now_ns;
    group->origin_time_ns = rec_now_ns;
    group->min_expires_ns = 0;
    group->max_expires_ns = 0;
    group->has_unlimited_record = false;
    group->has_explicit_unlimited_record = false;
    group->deadline_resolved = false;
    group->flush_retry_at_ms = 0;
    group->flush_retry_cache_releases = 0;
    group->track_id = obj->track_id;
    group->group_id = obj->group_id;
    group->priority = obj->priority;
    group->is_keyframe = obj->is_keyframe;
    group->symbol_size = 0;
    group->symbol_count = 0;
    group->sealed_symbols = 0;
    group->raw_size = 0;
    group->record_count = 0;
    group->open_emitted = false;
    group->retiring = false;
    memset(group->raw_explicit_unlimited, 0,
           sizeof(group->raw_explicit_unlimited));
    memset(group->row_expires_ns, 0, sizeof(group->row_expires_ns));
    memset(group->row_has_unlimited, 0, sizeof(group->row_has_unlimited));
    memset(group->row_explicit_unlimited, 0,
           sizeof(group->row_explicit_unlimited));
    memset(group->row_stamped, 0, sizeof(group->row_stamped));
    memset(group->row_subrecord_expires_ns, 0,
           sizeof(group->row_subrecord_expires_ns));
    memset(group->row_subrecord_explicit_unlimited, 0,
           sizeof(group->row_subrecord_explicit_unlimited));
    uint8_t init_gcls = transport_classify_object_importance(
        &obj->track_id, obj->is_keyframe, obj->priority,
        rec_profile.checkpoint_recovery, rec_expires_ns, false, NULL);
    group->row_stride = resolve_group_symbol_capacity(
        t, &obj->track_id, group_limit, init_gcls, NULL);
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
  group->raw_offsets[group->record_count] = group->raw_size;
  group->raw_lengths[group->record_count] = obj->size;
  group->raw_expires_ns[group->record_count] = rec_expires_ns;
  group->raw_explicit_unlimited[group->record_count] = rec_exp_unlim;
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

  if (!pack_record_into_group_rows(group, obj->data, obj->size, rec_expires_ns,
                                   rec_exp_unlim, true)) {
    if (group->record_count == 0)
      reset_pending_group(group);
    return QLINQ_SEND_FAILED;
  }
  group->record_count++;

  if (group->record_count >= QLINQ_MAX_PENDING_GROUP_RECORDS ||
      group->size >= group_limit || group->symbol_count >= 32U) {
    bool expired;
    qlinq_send_result_t result = flush_group(t, &expired, false, false);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_BUFFERED;
    return result == QLINQ_SEND_SENT && !expired ? QLINQ_SEND_SENT
                                                 : QLINQ_SEND_FAILED;
  }
  if (group->sealed_symbols > 0)
    emit_open_systematic_symbols(t);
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

  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;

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
      bool worst_init = false;
      for (size_t m = 0; m < flow->member_count; m++) {
        transport_conn_t *member = flow->members[m].conn;
        if (!member || !flow->members[m].listening || !member->quic ||
            !transport_publish_recipient_eligible(t, member, &obj->track_id))
          continue;
        path_state_t best_member = {0};
        bool has_path = false;
        fp_t shared_loss = fc->member_loss_fp(flow, member->id);
        for (size_t phys = 0; phys < t->socket_count; phys++) {
          for (size_t nat = 0; nat < TRANSPORT_MAX_SEND_PATHS; nat++) {
            quicly_path_stats_t stats;
            if (quicly_get_path_stats(member->quic, nat, &stats) != 0 ||
                !quicly_is_path_available(member->quic, nat) ||
                transport_path_is_suspect(&stats) ||
                transport_path_socket_for_source(local_addrs, t->socket_count,
                                                 &stats.local.sa) != phys)
              continue;
            transport_conn_path_t *live =
                transport_conn_slot_for_native(member, phys, nat);
            path_state_t st = live->state;
            if (!live->state_overridden) {
              path_t sample = transport_path_estimate(
                  &stats, 0, 0, estimate_symbol_size,
                  live->owd_initialized && live->telemetry_path == nat
                      ? live->latest_owd_fp
                      : 0);
              if (live->measurement.quic_path != nat)
                memset(&st, 0, sizeof(st));
              transport_path_update_state(&st, &sample, false);
              st.q_ewma = 0;
            }
            if (shared_loss > st.p_ewma)
              st.p_ewma = shared_loss;
            if (!has_path || st.p_ewma < best_member.p_ewma ||
                (st.p_ewma == best_member.p_ewma &&
                 st.b_ewma > best_member.b_ewma)) {
              best_member = st;
              has_path = true;
            }
          }
        }
        if (!has_path)
          continue;
        if (!worst_init) {
          worst_state = best_member;
          worst_init = true;
        } else {
          if (best_member.p_ewma > worst_state.p_ewma)
            worst_state.p_ewma = best_member.p_ewma;
          if (best_member.b_ewma < worst_state.b_ewma)
            worst_state.b_ewma = best_member.b_ewma;
          if (best_member.l_ewma > worst_state.l_ewma)
            worst_state.l_ewma = best_member.l_ewma;
        }
      }
      if (worst_init) {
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
  uint64_t now_ns = transport_now_ns(t);
  uint64_t measure_now = transport_now_ms(t);
  uint64_t expires_at_ns = 0;
  if (!transport_repair_policy_record_expiry_ns(
          &profile->policy, obj->deadline_mode, obj->deadline_budget_us, now_ns,
          &expires_at_ns))
    return false;
  fp_t req_horizon = transport_policy_remaining_horizon_ns(
      expires_at_ns, now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (req_horizon <= 0)
    return false;

  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
      continue;
    transport_publication_path_t pub_paths[TRANSPORT_POLICY_PATHS];
    size_t max_caps[TRANSPORT_POLICY_PATHS];
    size_t n = 0;
    bool use_mp_cap =
        t->socket_count > 1U || quicly_is_multipath(conn->quic) != 0;
    transport_path_mask_t seen = {0};
    for (size_t phys = 0; phys < t->socket_count; phys++) {
      for (size_t nat = 0; nat < TRANSPORT_MAX_SEND_PATHS; nat++) {
        if (transport_path_mask_test(&seen, nat))
          continue;
        if (!transport_phase5_path_is_schedulable_query(t, conn, nat,
                                                        measure_now))
          continue;
        quicly_path_stats_t stats;
        if (quicly_get_path_stats(conn->quic, nat, &stats) != 0 ||
            !quicly_is_path_available(conn->quic, nat) ||
            transport_path_is_suspect(&stats) ||
            transport_path_socket_for_source(local_addrs, t->socket_count,
                                             &stats.local.sa) != phys)
          continue;
        size_t max_frames =
            quicly_get_max_datagram_frames_path(conn->quic, nat);
        size_t dgram_lim = quicly_get_datagram_payload_limit(conn->quic, nat);
        if (dgram_lim == 0 && conn->cached_dgram_limit[nat] > 0)
          dgram_lim = conn->cached_dgram_limit[nat];
        if (max_frames == 0 || dgram_lim < payload_needed)
          continue;
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(conn, phys, nat);
        bool measured =
            slot->measurement.initialized && slot->measurement.quic_path == nat;
        fp_t rel_owd = slot->owd_initialized && slot->telemetry_path == nat
                           ? slot->latest_owd_fp
                           : 0;
        path_t sample = transport_path_estimate(&stats, 0, 0,
                                                estimate_symbol_size, rel_owd);
        sample.p =
            transport_path_recent_loss(measured ? &slot->measurement : NULL);
        if (!slot->state_overridden && use_mp_cap) {
          fp_t cap = transport_path_probe_cap(
              measured ? &slot->measurement : NULL, &stats,
              estimate_symbol_size, measure_now);
          if (sample.b > cap)
            sample.b = cap;
        }
        path_state_t st = slot->state_overridden || measured
                              ? slot->state
                              : (path_state_t){0};
        if (!slot->state_overridden) {
          transport_path_update_state(&st, &sample, false);
          st.q_ewma = 0;
          if (st.b_ewma > sample.b && sample.b > 0)
            st.b_ewma = sample.b;
        }
        pub_paths[n] = (transport_publication_path_t){
            .sample = sample,
            .state = st,
            .physical = phys,
            .quic = nat,
            .available = max_frames,
            .payload_limit = dgram_lim,
            .rate_known = stats.cwnd > 0 && isfinite(stats.rtt.smoothed) &&
                          stats.rtt.smoothed > 0.0f};
        max_caps[n] = max_frames;
        transport_path_mask_set(&seen, nat);
        if (++n == TRANSPORT_POLICY_PATHS)
          break;
      }
      if (n == TRANSPORT_POLICY_PATHS)
        break;
    }
    if (n == 0) {
      /* all paths temporarily below payload_needed; cap by single-path queue */
      if (k > QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
        return false;
      continue;
    }
    bool any_viable = true;
    if (req_horizon != FP_MAX) {
      if (n > 1U) {
        size_t viable_n = 0;
        for (size_t i = 0; i < n; i++) {
          fp_t l_i =
              publication_deadline_latency(conn, &pub_paths[i], req_horizon);
          bool viable = l_i < req_horizon;
          if (viable && pub_paths[i].state.b_ewma > 0 &&
              pub_paths[i].state.p_ewma < FP_ONE) {
            path_t tmp_p = {.b = pub_paths[i].state.b_ewma,
                            .l = l_i,
                            .p = pub_paths[i].state.p_ewma,
                            .q = pub_paths[i].state.q_ewma};
            viable = schedule_path_finish(&tmp_p, 1U) <= req_horizon;
          }
          if (viable) {
            pub_paths[viable_n] = pub_paths[i];
            max_caps[viable_n] = max_caps[i];
            viable_n++;
          }
        }
        if (viable_n > 0)
          n = viable_n;
        else
          any_viable = false;
      } else {
        fp_t l_0 =
            publication_deadline_latency(conn, &pub_paths[0], req_horizon);
        if (l_0 >= req_horizon)
          any_viable = false;
      }
    }

    path_state_t states[TRANSPORT_POLICY_PATHS];
    for (size_t i = 0; i < n; i++) {
      states[i] = pub_paths[i].state;
      states[i].l_ewma =
          publication_deadline_latency(conn, &pub_paths[i], req_horizon);
    }
    const transport_conn_path_t *s0 =
        n == 1U ? transport_conn_slot_for_native(conn, pub_paths[0].physical,
                                                 pub_paths[0].quic)
                : NULL;
    fp_t eff_horizon = (any_viable && (n > 1U || (s0 && s0->state_overridden)))
                           ? req_horizon
                           : FP_MAX;

    transport_regime_context_t regime;
    build_regime_context(t, conn, &obj->track_id, profile, pub_paths, n, k,
                         false, expires_at_ns, now_ns, &regime);
    bool proactive_suppressed = transport_policy_proactive_suppressed(
        profile, states, max_caps, n, k, codec_max, &regime);
    bool use_credit = track_uses_parity_credit(profile, k, 0U);
    bool credit_active = use_credit && !proactive_suppressed;
    size_t credit_budget_par = 0;
    if (credit_active) {
      uint64_t accrual_cb = 0, cost_cb = 0;
      bool peer_trimmed =
          (conn->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY) != 0;
      block_parity_credit_wire_bytes(NULL, profile, estimate_symbol_size, k,
                                     NULL, peer_trimmed, &accrual_cb, &cost_cb);
      credit_budget_par =
          peek_parity_credit(conn_send_parity_credit(conn, &obj->track_id),
                             UINT64_MAX, UINT64_MAX, accrual_cb, cost_cb);
    }

    uint32_t fatal =
        TRANSPORT_PROTECTION_QUEUE_LIMIT | TRANSPORT_PROTECTION_MINIMUM_UNMET;
    transport_schedule_t fp_sched;
    size_t rr = conn->round_robin_path;
    if (!transport_policy_build_schedule_ex(profile, states, NULL, n, k,
                                            codec_max, obj->priority, FP_MAX,
                                            &regime, &rr, &fp_sched))
      return false;
    size_t fp_credit_target = 0;
    if (credit_active) {
      size_t demand =
          estimate_credit_demand_parity(&fp_sched, n, profile, codec_max, k);
      fp_credit_target = cap_credit_target_by_policy(
          profile, k, credit_budget_par < demand ? credit_budget_par : demand);
      if (!apply_credit_parity_target(&fp_sched, n, fp_credit_target, NULL,
                                      FP_MAX))
        return false;
    }
    size_t fp_par = fp_sched.parity_symbols;
    if (k + fp_par > codec_max)
      return false;
    bool fp_fits = true;
    for (size_t i = 0; i < n; i++) {
      if (fp_sched.paths[i].x > max_caps[i]) {
        fp_fits = false;
        break;
      }
    }
    if (!fp_fits) {
      if (n == 1U)
        return false;
      transport_schedule_t fp_csched;
      size_t crr = conn->round_robin_path;
      if (!transport_policy_build_schedule_ex(profile, states, max_caps, n, k,
                                              codec_max, obj->priority, FP_MAX,
                                              &regime, &crr, &fp_csched) ||
          (fp_csched.reasons & fatal) != 0 ||
          (credit_active &&
           !apply_credit_parity_target(&fp_csched, n, fp_credit_target,
                                       max_caps, FP_MAX)) ||
          k + fp_csched.parity_symbols > codec_max ||
          fp_csched.parity_symbols < fp_par)
        return false;
    }

    if (eff_horizon != FP_MAX) {
      transport_schedule_t hz_unb;
      size_t hrr = conn->round_robin_path;
      if (transport_policy_build_schedule_ex(
              profile, states, NULL, n, k, codec_max, obj->priority,
              eff_horizon, &regime, &hrr, &hz_unb)) {
        size_t hz_credit_target = 0;
        bool hz_ok = true;
        if (credit_active) {
          size_t demand =
              estimate_credit_demand_parity(&hz_unb, n, profile, codec_max, k);
          hz_credit_target = cap_credit_target_by_policy(
              profile, k,
              credit_budget_par < demand ? credit_budget_par : demand);
          hz_ok = apply_credit_parity_target(&hz_unb, n, hz_credit_target, NULL,
                                             eff_horizon);
        }
        if (hz_ok) {
          size_t hz_par = hz_unb.parity_symbols;
          bool hz_fits = k + hz_par <= codec_max;
          for (size_t i = 0; i < n && hz_fits; i++) {
            if (hz_unb.paths[i].x > max_caps[i] ||
                (hz_unb.paths[i].x > 0 &&
                 schedule_path_finish(&hz_unb.paths[i], hz_unb.paths[i].x) >
                     eff_horizon))
              hz_fits = false;
          }
          if (!hz_fits) {
            if (n == 1U)
              return false;
            transport_schedule_t hz_csched;
            size_t hcrr = conn->round_robin_path;
            if (!transport_policy_build_schedule_ex(
                    profile, states, max_caps, n, k, codec_max, obj->priority,
                    eff_horizon, &regime, &hcrr, &hz_csched) ||
                (hz_csched.reasons & fatal) != 0 ||
                (credit_active &&
                 !apply_credit_parity_target(&hz_csched, n, hz_credit_target,
                                             max_caps, eff_horizon)) ||
                k + hz_csched.parity_symbols > codec_max ||
                hz_csched.parity_symbols < hz_par)
              return false;
            for (size_t i = 0; i < n; i++) {
              if (hz_csched.paths[i].x > 0 &&
                  schedule_path_finish(&hz_csched.paths[i],
                                       hz_csched.paths[i].x) > eff_horizon)
                return false;
            }
          }
        }
      }
    }
    continue;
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

static bool conn_can_carry_subblock_stride(const transport_t *t,
                                           transport_conn_t *conn,
                                           size_t cand_symbol_size,
                                           size_t max_rem_slice_bytes,
                                           uint64_t expires_at_ns) {
  if (!t || !conn || !conn->quic ||
      cand_symbol_size <= QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE ||
      cand_symbol_size > conn->negotiated_limits.max_fec_record_bytes)
    return false;
  size_t chunk = cand_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  size_t need_k =
      max_rem_slice_bytes > 0 ? (max_rem_slice_bytes + chunk - 1U) / chunk : 1U;
  if (need_k > QLINQ_MAX_PENDING_GROUP_SYMBOLS * 16U ||
      need_k > QLINQ_FEC_MAX_TOTAL_SYMBOLS)
    return false;
  fp_t rem_horizon = transport_policy_remaining_horizon_ns(
      expires_at_ns, transport_now_ns(t), QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (rem_horizon <= 0)
    return false;
  size_t wire_needed = QLINQ_WIRE_FEC_HEADER_SIZE + cand_symbol_size;
  uint64_t measure_now = transport_now_ms(t);
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  transport_path_mask_t seen = {0};
  size_t path_caps[TRANSPORT_POLICY_PATHS];
  bool path_viable[TRANSPORT_POLICY_PATHS];
  size_t path_cnt = 0;
  size_t viable_cnt = 0;
  for (size_t phys = 0; phys < t->socket_count; phys++) {
    for (size_t nat = 0; nat < TRANSPORT_MAX_SEND_PATHS; nat++) {
      if (transport_path_mask_test(&seen, nat))
        continue;
      if (!transport_phase5_path_is_schedulable_query(t, conn, nat,
                                                      measure_now))
        continue;
      quicly_path_stats_t stats;
      if (!quicly_is_path_available(conn->quic, nat) ||
          quicly_get_path_stats(conn->quic, nat, &stats) != 0 ||
          transport_path_is_suspect(&stats) ||
          transport_path_socket_for_source(local_addrs, t->socket_count,
                                           &stats.local.sa) != phys)
        continue;
      size_t max_frames = quicly_get_max_datagram_frames_path(conn->quic, nat);
      size_t dgram_lim = quicly_get_datagram_payload_limit(conn->quic, nat);
      if (dgram_lim == 0 && conn->cached_dgram_limit[nat] > 0)
        dgram_lim = conn->cached_dgram_limit[nat];
      if (max_frames == 0 || dgram_lim < wire_needed)
        continue;
      bool viable = true;
      if (rem_horizon != FP_MAX) {
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(conn, phys, nat);
        fp_t rel_owd = slot->owd_initialized && slot->telemetry_path == nat
                           ? slot->latest_owd_fp
                           : 0;
        path_t sample =
            transport_path_estimate(&stats, 0, 0, cand_symbol_size, rel_owd);
        fp_t l_i = slot->state_overridden
                       ? slot->state.l_ewma
                       : ((stats.cwnd > 0 && isfinite(stats.rtt.smoothed) &&
                           stats.rtt.smoothed > 0.0f)
                              ? sample.l
                              : 0);
        viable = l_i < rem_horizon;
      }
      path_caps[path_cnt] = max_frames;
      path_viable[path_cnt] = viable;
      if (viable)
        viable_cnt++;
      transport_path_mask_set(&seen, nat);
      if (++path_cnt == TRANSPORT_POLICY_PATHS)
        break;
    }
    if (path_cnt == TRANSPORT_POLICY_PATHS)
      break;
  }
  if (rem_horizon != FP_MAX && viable_cnt == 0)
    return false;
  size_t total_cap = 0;
  for (size_t i = 0; i < path_cnt; i++) {
    if (rem_horizon == FP_MAX || path_viable[i])
      total_cap += path_caps[i];
  }
  return total_cap >= need_k;
}

static size_t resolve_resumed_subblock_symbol_size(
    transport_t *t, const moq_track_id_t *track_id, uint64_t cohort_id,
    size_t plan_symbol_size, size_t max_rem_slice_bytes, uint64_t expires_at_ns,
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
    size_t lim = transport_connection_datagram_symbol_size_for_class(
        conn, importance_class);
    if (lim == 0) {
      if (conn_has_queue_full_send_path(t, conn))
        any_busy = true;
      continue;
    }
    if (cohort_min == 0 || lim < cohort_min)
      cohort_min = lim;
    size_t cand = lim < plan_symbol_size ? lim : plan_symbol_size;
    if (conn_can_carry_subblock_stride(t, conn, cand, max_rem_slice_bytes,
                                       expires_at_ns) &&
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
      if (transport_connection_datagram_symbol_size_for_class(
              conn, importance_class) == 0)
        continue;
      if (!conn_can_carry_subblock_stride(t, conn, preferred,
                                          max_rem_slice_bytes, expires_at_ns)) {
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
    if (transport_conn_has_stream_work(conn) && conn->dgram_drr_initialized &&
        conn->dgram_drr_deficit <= 0)
      return false;
    if (conn->admission_retry_at_ns > now_ns &&
        conn->admission_retry_at_ns < expires_at_ns)
      return false;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (quicly_is_path_available(conn->quic, p) &&
          transport_conn_num_datagrams_path(conn, p) > 0)
        return false;
    }
  }
  return true;
}

static qlinq_send_result_t publish_subblocked_object(transport_t *t,
                                                     const moq_object_t *obj,
                                                     size_t fec_limit,
                                                     size_t symbol_size,
                                                     size_t subblock_max) {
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
    size_t cap_max = plan_k < subblock_max ? plan_k : subblock_max;
    size_t eff_max = effective_subblock_max_source_symbols(
        t, obj, &profile, plan_symbol_size, cap_max);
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
    uint64_t sb_exp_hint =
        track_state->subblock_resume.expires_at_ns != 0 ? 1U : 0U;
    uint8_t sb_imp_cls = transport_classify_object_importance(
        &obj->track_id, obj->is_keyframe, obj->priority,
        profile.checkpoint_recovery, sb_exp_hint, false, NULL);
    use_symbol_size = resolve_resumed_subblock_symbol_size(
        t, &obj->track_id, cohort_id, plan_symbol_size, max_rem_slice_bytes,
        track_state->subblock_resume.expires_at_ns, sb_imp_cls, &no_members,
        &stranded);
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

  uint64_t frame_origin_ns = 0;
  uint64_t frame_expires_ns = 0;
  bool frame_explicit_unlim = false;
  if (resuming) {
    frame_origin_ns = track_state->subblock_resume.origin_time_ns;
    frame_expires_ns = track_state->subblock_resume.expires_at_ns;
    frame_explicit_unlim = track_state->subblock_resume.explicit_unlimited;
    if (frame_expires_ns != 0 && transport_policy_remaining_horizon_ns(
                                     frame_expires_ns, transport_now_ns(t),
                                     QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0) {
      t->stats.ep.publish_expired_before_wire++;
      memset(&track_state->subblock_resume, 0,
             sizeof(track_state->subblock_resume));
      return QLINQ_SEND_PARTIAL;
    }
  } else {
    frame_origin_ns = transport_now_ns(t);
    if (!transport_repair_policy_record_expiry_ns(
            &profile.policy, obj->deadline_mode, obj->deadline_budget_us,
            frame_origin_ns, &frame_expires_ns)) {
      return QLINQ_SEND_INVALID;
    }
    frame_explicit_unlim =
        frame_expires_ns == 0 && obj->deadline_mode == QLINQ_DEADLINE_NONE;
  }
  uint64_t sub_origin_budget = compute_origin_budget_us(
      frame_origin_ns, frame_expires_ns, frame_explicit_unlim);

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
      qlinq_wire_symbol_frame_t sf = {.kind = kind,
                                      .subblock = true,
                                      .content_len = (uint16_t)chunk,
                                      .budget_delta_us = sub_origin_budget,
                                      .frame_id = obj->object_id,
                                      .subblock_index = (uint8_t)b,
                                      .subblock_count =
                                          (uint8_t)subblock_count};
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
    transport_track_group_slot_t *gslot =
        transport_fec_track_active_group(track_state);
    uint64_t wire_oid = gslot->next_object_id;
    moq_object_t sub_obj = {.track_id = obj->track_id,
                            .group_id = obj->group_id,
                            .object_id = wire_oid,
                            .data = row_buf,
                            .size = k_b * use_symbol_size,
                            .is_keyframe = obj->is_keyframe,
                            .priority = obj->priority};
    publication_frame_meta_t sub_meta = {
        .symbol_framed = true,
        .has_explicit_expiry = true,
        .explicit_unlimited = frame_explicit_unlim,
        .has_finite_record = frame_expires_ns != 0,
        .origin_time_ns = frame_origin_ns,
        .expires_at_ns = frame_expires_ns,
        .row_lens = row_lens,
        .row_stride = use_symbol_size,
        .subblock_cohort_id = cohort_id,
        .prev_block_k = 0};
    qlinq_send_result_t last_res =
        publish_object_ex(t, &sub_obj, fec_limit, &sub_meta, false);
    if (last_res == QLINQ_SEND_SENT || last_res == QLINQ_SEND_PARTIAL) {
      note_group_window_expiry(gslot, frame_expires_ns);
      gslot->next_object_id = wire_oid + 1U;
      gslot->has_objects = true;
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
                                                  frame_expires_ns)) {
        memset(&track_state->subblock_resume, 0,
               sizeof(track_state->subblock_resume));
        return QLINQ_SEND_PARTIAL;
      }
      track_state->subblock_resume.active = true;
      track_state->subblock_resume.group_id = obj->group_id;
      track_state->subblock_resume.frame_id = obj->object_id;
      track_state->subblock_resume.cohort_id = cohort_id;
      track_state->subblock_resume.frame_size = obj->size;
      track_state->subblock_resume.symbol_size = plan_symbol_size;
      track_state->subblock_resume.subblock_count = (uint8_t)subblock_count;
      track_state->subblock_resume.next_subblock = (uint8_t)b;
      track_state->subblock_resume.had_partial = had_partial;
      track_state->subblock_resume.explicit_unlimited = frame_explicit_unlim;
      track_state->subblock_resume.origin_time_ns = frame_origin_ns;
      track_state->subblock_resume.expires_at_ns = frame_expires_ns;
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
                  const publication_frame_meta_t *meta, bool grouped) {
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
      fixed_repair ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                               obj->group_id, obj->object_id)
                   : NULL;
  if (retained && retained->symbol_framed != symbol_framed)
    retained = NULL;
  if (retained && (retained->size != obj->size ||
                   memcmp(retained->data, obj->data, obj->size) != 0))
    return QLINQ_SEND_INVALID;
  uint64_t pub_now_ns = transport_now_ns(t);
  uint64_t pub_expires_ns = resolve_publication_expiry_ns(
      t, obj, &profile, retained, meta, grouped, pub_now_ns);
  if (profile.checkpoint_recovery)
    reap_expired_sent_cache(t, pub_now_ns);
  bool protect_repair_cache = profile.checkpoint_recovery &&
                              pub_expires_ns == 0 &&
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
  uint64_t pub_exp_hint =
      obj->deadline_mode == QLINQ_DEADLINE_FINITE && obj->deadline_budget_us > 0
          ? UINT64_C(1)
          : UINT64_C(0);
  uint8_t pub_imp_cls = transport_classify_object_importance(
      &obj->track_id, obj->is_keyframe, obj->priority,
      profile.checkpoint_recovery, pub_exp_hint, false, NULL);
  size_t estimate_symbol_size = 0;
  size_t recipients = 0;
  bool has_pending_recipient = false;
  bool any_ready = false;
  for (size_t c = 0; c < transport_connection_count(t); c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
      continue;
    recipients++;
    bool pending_recipient = !(grouped && conn->fec_group_delivered);
    if (pending_recipient)
      has_pending_recipient = true;
    size_t limit =
        transport_connection_datagram_symbol_size_for_class(conn, pub_imp_cls);
    bool already_all_source =
        grouped && t->pending_group.symbol_count > 0 &&
        conn->fec_block_symbols_sent >= t->pending_group.symbol_count;
    if (limit == 0 && grouped && pending_recipient && !already_all_source) {
      note_full_datagram_queue_block(t, conn);
      return QLINQ_SEND_WOULD_BLOCK;
    }
    if (limit != 0 || already_all_source) {
      if (pending_recipient)
        any_ready = true;
      if (limit != 0 &&
          (estimate_symbol_size == 0 || limit < estimate_symbol_size))
        estimate_symbol_size = limit;
    }
  }
  if (recipients == 0) {
    publish_log_no_recipients(t, &obj->track_id);
    return QLINQ_SEND_NO_SUBSCRIBERS;
  }
  if (!grouped && !symbol_framed &&
      !track_group_within_lifetime(t, &obj->track_id, obj->group_id))
    return QLINQ_SEND_INVALID;
  /* A partial grouped publication must keep its encoding across MTU changes
   * and retries. Newly joined recipients must accept that same geometry. */
  if (grouped && t->pending_group.symbol_size != 0)
    estimate_symbol_size = t->pending_group.symbol_size;
  if (retained)
    estimate_symbol_size = retained->symbol_size;
  /* Check an active subblock resume cursor for terminal expiry BEFORE returning
   * WOULD_BLOCK on a full native queue, so expired partial video frames clear
   * their resume cursor immediately instead of spinning on WOULD_BLOCK. */
  if (!grouped && !symbol_framed &&
      (profile.fec_enabled || profile.fec_rateless)) {
    transport_fec_track_state_t *ts =
        find_fec_track_state(t, &obj->track_id, false);
    if (ts && ts->subblock_resume.active &&
        ts->subblock_resume.group_id == obj->group_id &&
        ts->subblock_resume.frame_id == obj->object_id) {
      uint64_t res_exp_ns = ts->subblock_resume.expires_at_ns;
      if (res_exp_ns != 0 &&
          (pub_now_ns >= res_exp_ns ||
           transport_policy_remaining_horizon_ns(
               res_exp_ns, pub_now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0)) {
        t->stats.ep.publish_expired_before_wire++;
        memset(&ts->subblock_resume, 0, sizeof(ts->subblock_resume));
        return QLINQ_SEND_PARTIAL;
      }
      if ((has_pending_recipient && !any_ready) || estimate_symbol_size == 0) {
        for (size_t c = 0; c < transport_connection_count(t); c++) {
          transport_conn_t *conn = transport_connection_at(t, c);
          if (recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
            note_full_datagram_queue_block(t, conn);
        }
        return QLINQ_SEND_WOULD_BLOCK;
      }
      uint16_t subblock_max = t->subblock_max_source_symbols;
      return publish_subblocked_object(t, obj, fec_limit, estimate_symbol_size,
                                       subblock_max ? subblock_max : 1U);
    }
  }
  if ((has_pending_recipient && !any_ready) || estimate_symbol_size == 0) {
    for (size_t c = 0; c < transport_connection_count(t); c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (recipient_eligible_for_meta(t, conn, &obj->track_id, meta))
        note_full_datagram_queue_block(t, conn);
    }
    return QLINQ_SEND_WOULD_BLOCK;
  }
  size_t symbol_size = estimate_symbol_size;
  size_t data_symbols = 1;
  if (symbol_framed) {
    if (grouped && t->pending_group.row_stride != 0)
      symbol_size = t->pending_group.row_stride;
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
    if (!grouped && (profile.fec_enabled || profile.fec_rateless)) {
      transport_fec_track_state_t *ts =
          find_fec_track_state(t, &obj->track_id, false);
      if (ts && ts->subblock_resume.active &&
          ts->subblock_resume.group_id == obj->group_id &&
          ts->subblock_resume.frame_id == obj->object_id) {
        return publish_subblocked_object(t, obj, fec_limit,
                                         estimate_symbol_size,
                                         subblock_max ? subblock_max : 1U);
      }
      const transport_track_group_slot_t *gs =
          transport_fec_track_find_group_const(ts, obj->group_id);
      bool group_already_subblocked =
          gs && (gs->has_objects || gs->next_object_id > 0) &&
          gs->subblocked_group;
      if (subblock_max > 0 &&
          estimate_symbol_size > QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE) {
        size_t eff_max = effective_subblock_max_source_symbols(
            t, obj, &profile, estimate_symbol_size, subblock_max);
        size_t max_chunk =
            estimate_symbol_size - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
        size_t sub_k = (data_size + max_chunk - 1U) / max_chunk;
        size_t min_slice_k = (sub_k + QLINQ_MAX_SUBBLOCKS_PER_FRAME - 1U) /
                             QLINQ_MAX_SUBBLOCKS_PER_FRAME;
        if (eff_max < min_slice_k)
          eff_max = min_slice_k;
        if (group_already_subblocked || data_symbols > eff_max) {
          size_t sub_cnt = (sub_k + eff_max - 1U) / eff_max;
          if ((group_already_subblocked ? sub_cnt >= 1U : sub_cnt >= 2U) &&
              sub_cnt <= QLINQ_MAX_SUBBLOCKS_PER_FRAME)
            return publish_subblocked_object(t, obj, fec_limit,
                                             estimate_symbol_size, eff_max);
        }
      }
    }
  }

  size_t active_count = transport_connection_count(t);
  bool created_fixed_entry = fixed_repair && retained == NULL;
  /* Reserve fixed geometry bookkeeping before sending: an allocation failure
   * after a grouped recipient was marked delivered cannot be retried safely. */
  if (fixed_repair) {
    if (!transport_sent_cache_store(
            &t->sent_cache, obj, (uint16_t)data_symbols, (uint16_t)data_symbols,
            (uint16_t)symbol_size, !protect_repair_cache))
      return QLINQ_SEND_FAILED;
    sent_object_cache_t *entry = transport_sent_cache_find(
        &t->sent_cache, &obj->track_id, obj->group_id, obj->object_id);
    if (entry && symbol_framed) {
      entry->symbol_framed = true;
      entry->prev_block_k = meta->prev_block_k;
    }
    if (entry && entry->origin_time_ns == 0) {
      entry->origin_time_ns =
          (meta && meta->origin_time_ns != 0) ? meta->origin_time_ns
          : (grouped && t->pending_group.origin_time_ns != 0)
              ? t->pending_group.origin_time_ns
              : pub_now_ns;
    }
    if (entry) {
      entry->has_finite_record =
          pub_expires_ns != 0 || (meta && meta->has_finite_record) ||
          (grouped && t->pending_group.max_expires_ns != 0);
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
      bool fc_credit_elig = false, fc_trimmed = true;
      qlinq_send_result_t result = publish_datagram_to_flexicast(
          t, flow, obj, &profile, symbol_size, data_symbols, &cached_symbols,
          &cached_total_symbols, &sent_symbols, meta, grouped, &fc_credit_elig,
          &fc_trimmed);
      if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) {
        if (fc_credit_elig) {
          uint64_t accrual_cb = 0, cost_cb = 0;
          block_parity_credit_wire_bytes(obj, &profile, symbol_size,
                                         data_symbols, meta, fc_trimmed,
                                         &accrual_cb, &cost_cb);
          size_t emitted_par = sent_symbols > data_symbols
                                   ? (size_t)(sent_symbols - data_symbols)
                                   : 0U;
          commit_parity_credit(&flow->parity_credit, obj->group_id,
                               obj->object_id, accrual_cb, cost_cb,
                               emitted_par);
        }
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
    if (grouped && conn->fec_group_delivered) {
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
      if (grouped)
        conn->fec_group_delivered = true;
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
    bool conn_credit_elig = false, conn_trimmed = true;
    qlinq_send_result_t result = publish_datagram_to_conn(
        t, conn, obj, &profile, symbol_size, conn_est_symbol_size, data_symbols,
        fixed_repair ? recipient_totals[c] : 0, &cached_symbols,
        &cached_total_symbols, &sent_symbols, meta, grouped, &conn_credit_elig,
        &conn_trimmed);
    if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) {
      if (conn_credit_elig) {
        uint64_t accrual_cb = 0, cost_cb = 0;
        block_parity_credit_wire_bytes(obj, &profile, symbol_size, data_symbols,
                                       meta, conn_trimmed, &accrual_cb,
                                       &cost_cb);
        size_t emitted_par = sent_symbols > data_symbols
                                 ? (size_t)(sent_symbols - data_symbols)
                                 : 0U;
        commit_parity_credit(conn_send_parity_credit(conn, &obj->track_id),
                             obj->group_id, obj->object_id, accrual_cb, cost_cb,
                             emitted_par);
      }
      if (sent_symbols > maximum_sent_symbols)
        maximum_sent_symbols = sent_symbols;
    }
    if (result == QLINQ_SEND_SENT) {
      recipient_totals[c] = sent_symbols;
      delivered++;
      if (grouped)
        conn->fec_group_delivered = true;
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

  if ((delivered > 0 || partially_queued) && grouped)
    t->pending_group.symbol_size = symbol_size;

  if ((delivered > 0 || partially_queued) && !grouped && !symbol_framed) {
    transport_fec_track_state_t *ts =
        find_fec_track_state(t, &obj->track_id, true);
    if (ts) {
      memset(&ts->subblock_resume, 0, sizeof(ts->subblock_resume));
      transport_track_group_slot_t *gs =
          select_fec_track_group_slot(ts, obj->group_id);
      if (gs) {
        if (obj->object_id >= gs->next_object_id) {
          note_group_window_expiry(gs, pub_expires_ns);
          gs->next_object_id = obj->object_id + 1U;
        }
        gs->has_objects = true;
      }
    }
  }

  if (!grouped && delivered == 0 && !partially_queued && created_fixed_entry) {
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
        cached_entry->prev_block_k = meta->prev_block_k;
      }
      if (cached_entry && cached_entry->origin_time_ns == 0) {
        cached_entry->origin_time_ns =
            (meta && meta->origin_time_ns != 0) ? meta->origin_time_ns
            : (grouped && t->pending_group.origin_time_ns != 0)
                ? t->pending_group.origin_time_ns
                : pub_now_ns;
      }
      if (cached_entry) {
        cached_entry->has_finite_record =
            pub_expires_ns != 0 || (meta && meta->has_finite_record) ||
            (grouped && t->pending_group.max_expires_ns != 0);
      }
      if (fixed_repair)
        for (size_t c = 0; c < active_count; c++)
          if (recipient_totals[c] &&
              !transport_sent_recipient_store(cached_entry,
                                              transport_connection_at(t, c)->id,
                                              recipient_totals[c]))
            return delivered > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
      if (cached_entry && !cached_entry->policy_initialized) {
        cached_entry->policy_initialized = true;
        cached_entry->explicit_unlimited =
            pub_expires_ns == 0 && resolve_publication_explicit_unlimited(
                                       t, obj, retained, meta, grouped);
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
        cached_entry->expires_at_ns = pub_expires_ns;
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
  if (!publication_valid(t, obj))
    return QLINQ_SEND_INVALID;
  size_t fec_limit = publication_fec_limit(t, &obj->track_id);
  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (profile.grouped_records) {
    if (!record_fits_fec_limit(obj->size, fec_limit))
      return QLINQ_SEND_INVALID;
    if (publication_needs_group(t, obj))
      return group_record(t, obj, fec_limit);
  }
  return publish_object(t, obj, fec_limit, false);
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
        matching_send_subscription(conn, &track_id);
    if (!sub || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    bool checkpoints_capable =
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) != 0;
    if (!has_objects && !checkpoints_capable)
      continue;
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
        matching_send_subscription(conn, &track_id);
    if (!sub || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        !conn->stream || !quicly_sendstate_is_open(&conn->stream->sendstate) ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    bool checkpoints_capable =
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) != 0;
    if (!has_objects && !checkpoints_capable)
      continue;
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
