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

static qlinq_send_result_t publish_object(transport_t *t,
                                          const moq_object_t *obj,
                                          size_t fec_limit, bool grouped);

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
  uint64_t at = wait > UINT64_MAX - now_ns ? UINT64_MAX : now_ns + wait;
  if (conn->admission_retry_at_ns == 0 || at < conn->admission_retry_at_ns)
    conn->admission_retry_at_ns = at;
}

typedef struct {
  transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
  size_t path_count;
  transport_schedule_t schedule;
  size_t symbol_size, estimate_symbol_size, data_symbols, total_symbols;
  bool multipath_budget;
} publication_plan_t;

typedef struct {
  uint8_t **data, **parity;
} publication_symbols_t;

_Static_assert(TRANSPORT_POLICY_PATHS >= TRANSPORT_MAX_SEND_PATHS,
               "policy path capacity must cover send-capable QUIC paths");

static size_t collect_publication_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  size_t active_paths = 0;
  transport_path_mask_t native_seen = {0};
  uint64_t measure_now = transport_now_ms(t);
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  for (size_t physical = 0; physical < t->socket_count; physical++) {
    for (size_t native = 0; native < TRANSPORT_MAX_SEND_PATHS; native++) {
      if (transport_path_mask_test(&native_seen, native))
        continue;
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, native, &stats) != 0 ||
          !quicly_is_path_available(conn->quic, native) ||
          transport_path_is_suspect(&stats) ||
          transport_path_socket_for_source(local_addrs, t->socket_count,
                                           &stats.local.sa) != physical)
        continue;
      size_t queued = transport_conn_num_datagrams_path(conn, native);
      size_t limit = transport_datagram_payload_limit(conn, native);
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
      candidate->quic = mapped;
      candidate->payload_limit = limit;
      candidate->available =
          quicly_get_max_datagram_frames_path(conn->quic, mapped) - queued;
      candidate->sample = transport_path_estimate(
          &stats, queued, t->sockets[physical].egress.bytes,
          estimate_symbol_size, relative_owd);
      candidate->sample.p =
          transport_path_recent_loss(measured ? &path->measurement : NULL);
      /* Datagram groups leave QLINQ's queue quickly, but remain serialized by
       * QUIC until the path ACKs them.  Include that outstanding work in the
       * Pathflow input, as the stream scheduler does, so a fast path is not
       * repeatedly selected simply because its local queue has drained. */
      size_t in_flight = stats.bytes_in_flight / estimate_symbol_size +
                         (stats.bytes_in_flight % estimate_symbol_size != 0);
      candidate->sample.q = in_flight > FP_SAFE_WHOLE - candidate->sample.q
                                ? FP_SAFE_WHOLE
                                : candidate->sample.q + in_flight;
      if (!path->state_overridden) {
        bool use_mp_cap =
            t->socket_count > 1U || quicly_is_multipath(conn->quic) != 0;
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

size_t transport_publish_collect_paths(
    transport_t *t, transport_conn_t *conn, size_t estimate_symbol_size,
    size_t payload_bytes, uint64_t admission_now,
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS]) {
  return collect_publication_paths(t, conn, estimate_symbol_size, payload_bytes,
                                   admission_now, paths);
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

static fp_t publication_horizon(transport_t *t,
                                const transport_track_profile_t *profile,
                                const sent_object_cache_t *retained,
                                bool grouped) {
  if (retained && retained->expires_at_ms > 0)
    return transport_policy_remaining_horizon(retained->expires_at_ms,
                                              transport_now_ms(t));
  if (!profile->policy.enabled || profile->policy.max_object_age_ms == 0)
    return FP_MAX;
  if (grouped && t->pending_group.size != 0) {
    int64_t start_ms = (int64_t)t->pending_group.started_at_ms;
    uint32_t age_ms = profile->policy.max_object_age_ms;
    int64_t expires_at_ms = (uint64_t)age_ms > (uint64_t)(INT64_MAX - start_ms)
                                ? INT64_MAX
                                : start_ms + (int64_t)age_ms;
    return transport_policy_remaining_horizon(expires_at_ms,
                                              transport_now_ms(t));
  }
  return transport_policy_horizon_seconds(profile->policy.max_object_age_ms);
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

static qlinq_send_result_t
plan_datagrams(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
               const transport_track_profile_t *profile,
               publication_plan_t *plan, uint16_t retained_total,
               bool grouped) {
  /* yield new datagram admission until pending control can be emitted */
  if (transport_stream_control_pending(conn->stream)) {
    t->stats.ep.publish_blocked_control_pending++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  /* enforce cross-turn deficit round-robin when reliable streams have work */
  if (transport_conn_has_stream_work(conn)) {
    if (!conn->dgram_drr_initialized) {
      conn->dgram_drr_initialized = true;
      conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
    }
    if (conn->dgram_drr_deficit <= 0 || conn->dgram_stage_count != 0) {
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
  uint64_t admission_now = transport_now_ns(t);
  size_t symbol_size = plan->symbol_size;
  size_t estimate_symbol_size = plan->estimate_symbol_size;
  size_t data_symbols = plan->data_symbols;
  transport_publication_path_t *paths = plan->paths;
  conn->admission_retry_at_ns = 0;
  size_t active_paths = transport_publish_collect_paths(
      t, conn, estimate_symbol_size, QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size,
      admission_now, paths);
  if (active_paths == 0) {
    note_full_datagram_queue_block(t, conn);
    return QLINQ_SEND_WOULD_BLOCK;
  }
  const bool multipath_budget = active_paths > 1U;
  plan->multipath_budget = multipath_budget;

  bool use_fec = profile->fec_enabled || profile->fec_rateless;
  const sent_object_cache_t *retained =
      (profile->reactive_repair || profile->checkpoint_recovery)
          ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                      obj->group_id, obj->object_id)
          : NULL;
  if (!retained_total && profile->reactive_repair && !profile->fec_rateless)
    retained_total = transport_sent_recipient_total(retained, conn->id);
  fp_t horizon = publication_horizon(t, profile, retained, grouped);
  if (horizon < 0)
    return QLINQ_SEND_WOULD_BLOCK;
  for (;;) {
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t capacities[TRANSPORT_POLICY_PATHS];
    for (size_t i = 0; i < active_paths; i++) {
      states[i] = paths[i].state;
      states[i].l_ewma = publication_deadline_latency(conn, &paths[i], horizon);
      capacities[i] =
          multipath_budget
              ? transport_publish_path_capacity(conn, &paths[i], admission_now)
              : paths[i].available;
    }
    size_t next_rr = conn->round_robin_path;
    if (!transport_policy_build_schedule(
            profile, states, NULL, active_paths, data_symbols,
            QLINQ_FEC_MAX_TOTAL_SYMBOLS, obj->priority, FP_MAX, &next_rr,
            &plan->schedule) ||
        (horizon != FP_MAX &&
         !resize_schedule_parity(&plan->schedule, active_paths,
                                 plan->schedule.parity_symbols, NULL, horizon,
                                 false)) ||
        (retained_total &&
         !resize_schedule_parity(&plan->schedule, active_paths,
                                 retained_total - data_symbols, NULL, horizon,
                                 true)))
      return QLINQ_SEND_FAILED;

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
      bool over_deadline =
          horizon != FP_MAX &&
          schedule_path_finish(&plan->schedule.paths[i], symbols) > horizon;
      if (symbols > capacities[i] || over_deadline) {
        blocked = i;
        break;
      }
    }
    if (blocked == active_paths) {
      conn->round_robin_path = next_rr;
      break;
    }
    if (active_paths > 1 && (capacities[blocked] > 0 || horizon != FP_MAX) &&
        active_paths <= TRANSPORT_POLICY_PATHS) {
      transport_schedule_t constrained;
      size_t constrained_rr = conn->round_robin_path;
      uint32_t fatal_reasons = TRANSPORT_PROTECTION_QUEUE_LIMIT;
      if (horizon == FP_MAX)
        fatal_reasons |= TRANSPORT_PROTECTION_MINIMUM_UNMET;
      if (transport_policy_build_schedule(
              profile, states, capacities, active_paths, data_symbols,
              QLINQ_FEC_MAX_TOTAL_SYMBOLS, obj->priority, horizon,
              &constrained_rr, &constrained) &&
          (constrained.reasons & fatal_reasons) == 0 &&
          (!retained_total ||
           resize_schedule_parity(&constrained, active_paths,
                                  retained_total - data_symbols, capacities,
                                  horizon, true))) {
        plan->schedule = constrained;
        conn->round_robin_path = constrained_rr;
        break;
      }
    }
    if (--active_paths == 0)
      return QLINQ_SEND_WOULD_BLOCK;
    for (size_t i = blocked; i < active_paths; i++)
      paths[i] = paths[i + 1];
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
  if (allocated != total_symbols)
    return QLINQ_SEND_FAILED;
  plan->path_count = active_paths;
  plan->total_symbols = total_symbols;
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

static qlinq_send_result_t
enqueue_symbols(transport_t *t, transport_conn_t *conn, const moq_object_t *obj,
                const publication_plan_t *plan,
                const publication_symbols_t *symbols) {
  size_t symbol_size = plan->symbol_size;
  size_t data_symbols = plan->data_symbols;
  size_t total_symbols = plan->total_symbols;
  size_t active_paths = plan->path_count;
  const transport_publication_path_t *paths = plan->paths;
  uint8_t alias;
  if (transport_subscriptions_find_alias(&conn->send_subscriptions,
                                         &obj->track_id, &alias) != 0)
    return QLINQ_SEND_NO_SUBSCRIBERS;

  uint8_t *pkt_buf = transport_arena_alloc(
      &t->arena, QLINQ_WIRE_FEC_HEADER_SIZE + symbol_size);
  if (!pkt_buf)
    return QLINQ_SEND_FAILED;

  size_t queued = 0;
  for (size_t s = 0; s < total_symbols; s++) {
    size_t scheduled =
        transport_path_select_physical(plan->schedule.paths, active_paths, s);
    if (scheduled >= active_paths)
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    size_t mapped = paths[scheduled].quic;
    if (mapped > UINT8_MAX)
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    qlinq_wire_fec_header_t header = {.alias = alias,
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
                                      .send_time_ns = transport_now_ns(t)};
    size_t payload_size = qlinq_wire_fec_payload_size(&header);
    if (payload_size == 0)
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    size_t pkt_len = QLINQ_WIRE_FEC_HEADER_SIZE + payload_size;
    if (qlinq_wire_encode_fec_header(pkt_buf, pkt_len, &header) !=
        QLINQ_WIRE_OK)
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_FAILED;
    const uint8_t *symbol =
        s < data_symbols ? symbols->data[s] : symbols->parity[s - data_symbols];
    memcpy(pkt_buf + QLINQ_WIRE_FEC_HEADER_SIZE, symbol, payload_size);
    ptls_iovec_t datagram = ptls_iovec_init(pkt_buf, pkt_len);
    bool stream_work = transport_conn_has_stream_work(conn);
    if (stream_work && !conn->dgram_drr_initialized) {
      conn->dgram_drr_initialized = true;
      conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
    }
    bool stage_symbol = stream_work && (conn->dgram_stage_count != 0 ||
                                        conn->dgram_drr_deficit <= 0);
    bool accepted =
        stage_symbol
            ? transport_stage_datagram_on_quic_path(
                  conn, mapped, paths[scheduled].payload_limit, datagram)
            : transport_queue_datagram_on_quic_path(
                  conn, mapped, paths[scheduled].payload_limit, datagram);
    if (!accepted) {
      t->stats.ep.publish_blocked_quic_datagram_queue++;
      quicly_path_stats_t qstats;
      if (quicly_get_path_stats(conn->quic, mapped, &qstats) == 0 &&
          qstats.cwnd > 0 && qstats.bytes_in_flight >= qstats.cwnd)
        t->stats.ep.publish_blocked_cwnd++;
      return queued > 0 ? QLINQ_SEND_PARTIAL : QLINQ_SEND_WOULD_BLOCK;
    }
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
    if (stage_symbol) {
      conn->dgram_drr_blocked = true;
      t->send_backlog = true;
    } else {
      if (!conn->dgram_drr_initialized) {
        conn->dgram_drr_initialized = true;
        conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
      }
      int64_t next_def =
          conn->dgram_drr_deficit -
          (int64_t)(pkt_len + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES);
      if (!stream_work && next_def < -QLINQ_MIXED_DRR_QUANTUM_BYTES)
        next_def = -QLINQ_MIXED_DRR_QUANTUM_BYTES;
      conn->dgram_drr_deficit = next_def;
    }
    queued++;
  }
  return QLINQ_SEND_SENT;
}

#if QUICLY_HAVE_FLEXICAST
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
    size_t *cached_total_symbols, uint16_t *sent_total_symbols, bool grouped) {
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
  fp_t horizon = publication_horizon(t, profile, retained, grouped);
  if (horizon < 0)
    return QLINQ_SEND_WOULD_BLOCK;

  path_state_t worst_state = {0};
  bool worst_initialized = false;
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_conn_t *member = flow->members[i].conn;
    if (!member || !flow->members[i].listening || !member->quic ||
        !transport_publish_recipient_eligible(t, member, &obj->track_id))
      continue;
    if (!profile->proactive_fec) {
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
    bool member_has_path = false;
    fp_t shared_loss = fc->member_loss_fp(flow, member->id);
    struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
    for (size_t i = 0; i < t->socket_count; i++)
      local_addrs[i] = t->sockets[i].local_addr;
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
        if (!live->state_overridden) {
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
        }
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
    scheduled = true;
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
  if (profile->proactive_fec && worst_initialized) {
    transport_schedule_t cohort_schedule;
    size_t scratch_round_robin = 0;
    if (!transport_policy_build_schedule(
            profile, &worst_state, NULL, 1, data_symbols,
            QLINQ_FEC_MAX_TOTAL_SYMBOLS, obj->priority, FP_MAX,
            &scratch_round_robin, &cohort_schedule) ||
        (horizon != FP_MAX &&
         !resize_schedule_parity(&cohort_schedule, 1,
                                 cohort_schedule.parity_symbols, NULL, horizon,
                                 false)))
      return QLINQ_SEND_FAILED;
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

  size_t sent = 0;
  for (size_t s = 0; s < total_symbols; s++) {
    qlinq_wire_fec_header_t header = {.alias = 0,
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
                                      .send_time_ns = transport_now_ns(t)};
    if (qlinq_wire_encode_fec_header(packet, packet_size, &header) !=
        QLINQ_WIRE_OK)
      break;
    const uint8_t *symbol =
        s < data_symbols ? cached->data[s] : cached->parity[s - data_symbols];
    size_t payload_size = qlinq_wire_fec_payload_size(&header);
    memcpy(packet + QLINQ_WIRE_FEC_HEADER_SIZE, symbol, payload_size);
    size_t encoded_size = QLINQ_WIRE_FEC_HEADER_SIZE + payload_size;
    if (!fc->enqueue_payload(t, flow, ptls_iovec_init(packet, encoded_size)))
      break;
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
    uint16_t *sent_total_symbols, bool grouped) {
  publication_plan_t plan = {.symbol_size = symbol_size,
                             .estimate_symbol_size = estimate_symbol_size,
                             .data_symbols = data_symbols};
  qlinq_send_result_t result =
      plan_datagrams(t, conn, obj, profile, &plan, retained_total, grouped);
  if (result != QLINQ_SEND_SENT)
    return result;
  if (sent_total_symbols)
    *sent_total_symbols = (uint16_t)plan.total_symbols;

  if (!ensure_encoded_symbols(t, obj, profile, symbol_size, data_symbols,
                              plan.total_symbols, cached, cached_total_symbols))
    return QLINQ_SEND_FAILED;
  result = enqueue_symbols(t, conn, obj, &plan, cached);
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

static void checkpoint_mark_sent(transport_t *t,
                                 transport_checkpoint_ack_state_t *state,
                                 uint64_t group_id, uint64_t object_id) {
  bool already_pending = checkpoint_ack_pending(state);
  state->sent_initialized = true;
  state->sent_group_id = group_id;
  state->sent_object_id = object_id;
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
    if (!minimum_initialized || state->acked_object_id < minimum_object_id) {
      minimum_initialized = true;
      minimum_group_id = state->acked_group_id;
      minimum_object_id = state->acked_object_id;
    } else if (state->acked_group_id != minimum_group_id) {
      return;
    }
  }
  if (found_legacy_member)
    return;
  size_t released = 0;
  if (found_capable_member && minimum_initialized)
    released = transport_sent_cache_release_through(
        &t->sent_cache, track_id, minimum_group_id, minimum_object_id);
  else if (!found_capable_member)
    released = transport_sent_cache_release_track(&t->sent_cache, track_id);
  t->stats.ep.recovery_cache_releases += released;
  transport_fec_track_state_t *track = find_fec_track_state(t, track_id, false);
  if (track && track->finished && fec_track_is_reclaimable(t, track))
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
  t->stats.ep.recovery_checkpoints_sent++;
  return true;
}

void transport_publish_checkpoint_member_added(transport_t *t,
                                               transport_conn_t *conn,
                                               const moq_track_id_t *track_id,
                                               uint8_t alias) {
  /* A newly created subscription is a new recipient, even on an existing
   * connection that accepted this pending group under an earlier alias. */
  if (t && conn && track_id && t->pending_group.pending &&
      transport_track_id_equal(track_id, &t->pending_group.track_id))
    conn->fec_group_delivered = false;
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
  if (track && track->has_objects) {
    ack->baseline_pending = true;
    ack->acked_initialized = true;
    ack->acked_group_id = 0;
    ack->acked_object_id = track->next_object_id - 1U;
    (void)flush_checkpoint_baseline(t, conn, alias, ack);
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
      ack->group_id != state->sent_group_id ||
      ack->final_object_id > state->sent_object_id)
    return false;
  bool advanced = !state->acked_initialized ||
                  ack->final_object_id > state->acked_object_id;
  if (advanced) {
    state->acked_initialized = true;
    state->acked_group_id = ack->group_id;
    state->acked_object_id = ack->final_object_id;
    while (state->pending_window_count != 0 &&
           state->pending_window_ends[state->pending_window_head] <=
               ack->final_object_id) {
      state->pending_window_head =
          (state->pending_window_head + 1U) % QLINQ_RECOVERY_MAX_WINDOWS;
      state->pending_window_count--;
    }
  }
  if (!checkpoint_ack_pending(state))
    state->oldest_unacked_sent_at_ms = 0;
  else if (advanced)
    state->oldest_unacked_sent_at_ms = transport_now_ms(t);
  release_acked_checkpoints(t, track_id);
  return true;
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

bool transport_publish_recovery_ready(transport_t *t,
                                      const moq_track_id_t *track_id) {
  if (!t || !track_id)
    return false;
  if (!transport_get_track_profile(t, track_id).checkpoint_recovery)
    return true;
  const transport_sent_cache_t *cache = &t->sent_cache;
  size_t needed = t->pending_group.size != 0 ? t->pending_group.size : 1;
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
  const moq_track_id_t *pending_track =
      t->pending_group.size != 0 ? &t->pending_group.track_id : track_id;
  if (checkpoint_cache_is_protected(t, pending_track))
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

static bool emit_rolling_checkpoint(transport_t *t,
                                    transport_fec_track_state_t *track,
                                    uint64_t group_id, uint64_t first_object_id,
                                    uint64_t final_object_id) {
  bool succeeded = true;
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
    if (!flush_checkpoint_baseline(t, conn, alias, ack)) {
      succeeded = false;
      continue;
    }
    uint64_t recipient_first_object_id = first_object_id;
    if (ack->sent_initialized && ack->sent_group_id == group_id &&
        ack->sent_object_id >= recipient_first_object_id) {
      if (ack->sent_object_id >= final_object_id)
        continue;
      recipient_first_object_id = ack->sent_object_id + 1U;
    }
    if (ack->pending_window_count == QLINQ_RECOVERY_MAX_WINDOWS) {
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
    ack->pending_window_ends[(ack->pending_window_head +
                              ack->pending_window_count) %
                             QLINQ_RECOVERY_MAX_WINDOWS] = final_object_id;
    ack->pending_window_count++;
    t->stats.ep.recovery_checkpoints_sent++;
  }
  if (succeeded) {
    track->checkpoint_initialized = true;
    track->last_checkpoint_object_id = final_object_id;
  }
  return succeeded;
}

static bool flush_recovery_checkpoint(transport_t *t,
                                      transport_fec_track_state_t *track) {
  if (!track->active || !track->has_objects ||
      !transport_get_track_profile(t, &track->track_id).checkpoint_recovery)
    return true;
  uint64_t final_object_id = track->next_object_id - 1U;
  if (track->checkpoint_initialized &&
      track->last_checkpoint_object_id >= final_object_id)
    return true;
  uint64_t first_object_id =
      track->checkpoint_initialized ? track->last_checkpoint_object_id + 1U : 0;
  if (final_object_id - first_object_id >= QLINQ_RECOVERY_WINDOW_OBJECTS)
    return false;
  return emit_rolling_checkpoint(t, track, 0, first_object_id, final_object_id);
}

static bool pending_group_expired(transport_t *t) {
  const transport_pending_group_t *group = &t->pending_group;
  if (group->size == 0)
    return false;
  if (group->retiring)
    return true;
  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  transport_fec_track_state_t *track =
      find_fec_track_state(t, &group->track_id, false);
  const sent_object_cache_t *retained =
      track ? transport_sent_cache_find(&t->sent_cache, &group->track_id, 0,
                                        track->next_object_id)
            : NULL;
  return publication_horizon(t, &profile, retained, true) < 0;
}

/* An expired group still consumes its object ID. Announce its checkpoint
 * before retirement can emit a loss callback that unsubscribes the receiver.
 * Missing recipients cannot ACK that checkpoint until their terminal outcome;
 * retain the group on control pressure so every recipient gets that outcome. */
static bool retire_pending_group(transport_t *t,
                                 transport_fec_track_state_t *track) {
  uint64_t object_id = track->next_object_id;
  if (!transport_get_track_profile(t, &track->track_id).checkpoint_recovery) {
    (void)transport_sent_cache_release_object(&t->sent_cache, &track->track_id,
                                              0, object_id);
    return true;
  }

  /* A prior attempt may have announced this checkpoint before retirement
   * hit pressure. Retry the current ID so a newly joined peer also gets it;
   * recipients already covered are skipped by their sent watermark. */
  uint64_t first_object_id = !track->checkpoint_initialized ? 0
                             : track->last_checkpoint_object_id < object_id
                                 ? track->last_checkpoint_object_id + 1U
                                 : object_id;
  if (!emit_rolling_checkpoint(t, track, 0, first_object_id, object_id))
    return false;

  bool succeeded = true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, &track->track_id))
      continue;
    const track_subscription_t *sub =
        matching_send_subscription(conn, &track->track_id);
    if (!transport_recovery_send_retire(conn, sub->alias, 0, object_id))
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
  group->started_at_ms = 0;
  group->flush_retry_at_ms = 0;
  group->flush_retry_cache_releases = 0;
  group->record_count = 0;
  group->symbol_size = 0;
  group->pending = false;
  group->retiring = false;
}

static qlinq_send_result_t flush_group(transport_t *t, bool *expired) {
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
  /* A failed rolling checkpoint must be retried before admitting another
   * window. Otherwise a control-stream allocation failure can leave a gap
   * larger than the receiver's bounded recovery history. */
  if (track_state->has_objects &&
      track_state->next_object_id % QLINQ_RECOVERY_WINDOW_OBJECTS == 0 &&
      !flush_recovery_checkpoint(t, track_state)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  moq_object_t obj = {.track_id = group->track_id,
                      .group_id = 0,
                      .object_id = track_state->next_object_id,
                      .data = group->data,
                      .size = group->size,
                      .is_keyframe = false,
                      .priority = group->priority};
  bool was_pending = group->pending;
  group->pending = true;
  if (pending_group_expired(t)) {
    group->retiring = true;
    if (!retire_pending_group(t, track_state))
      return QLINQ_SEND_WOULD_BLOCK;
    if (expired)
      *expired = true;
  } else {
    if (!publication_valid(t, &obj)) {
      if (was_pending) {
        track_state->next_object_id++;
        track_state->has_objects = true;
      }
      reset_pending_group(group);
      return QLINQ_SEND_INVALID;
    }
    qlinq_send_result_t result =
        publish_object(t, &obj, publication_fec_limit(t, &obj.track_id), true);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return result;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS) {
      if (was_pending) {
        track_state->next_object_id++;
        track_state->has_objects = true;
      }
      reset_pending_group(group);
      return result;
    }
  }
  track_state->next_object_id++;
  track_state->has_objects = true;
  track_state->finished = false;
  reset_pending_group(group);
  if (transport_get_track_profile(t, &track_state->track_id)
          .checkpoint_recovery &&
      track_state->next_object_id % QLINQ_RECOVERY_WINDOW_OBJECTS == 0) {
    (void)flush_recovery_checkpoint(t, track_state);
  }
  return QLINQ_SEND_SENT;
}

bool transport_publish_flush_grouped(transport_t *t) {
  qlinq_send_result_t result = flush_group(t, NULL);
  return result == QLINQ_SEND_SENT || result == QLINQ_SEND_NO_SUBSCRIBERS;
}

bool transport_publish_flush(transport_t *t) {
  if (!transport_owner_ok(t) || !transport_publish_flush_grouped(t))
    return false;
  bool succeeded = true;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++)
    if (!flush_recovery_checkpoint(t, &t->fec_tracks[i]))
      succeeded = false;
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
  *has_objects = state && state->has_objects;
  *final_object_id = *has_objects ? state->next_object_id - 1U : 0;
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

static qlinq_send_result_t group_record(transport_t *t, const moq_object_t *obj,
                                        size_t fec_limit) {
  transport_pending_group_t *group = &t->pending_group;
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (obj->size > TRANSPORT_MAX_FEC_RECORD_SIZE || fec_limit < 2U ||
      obj->size > fec_limit - 2U)
    return QLINQ_SEND_INVALID;

  if (group->size > 0 &&
      (group->pending || pending_group_expired(t) ||
       !transport_track_id_equal(&group->track_id, &obj->track_id) ||
       group->priority != obj->priority || group->record_count >= 4 ||
       obj->size > group_limit - 2U ||
       group->size > group_limit - 2U - obj->size)) {
    qlinq_send_result_t result = flush_group(t, NULL);
    /* This record has not been admitted while an earlier group is pending,
     * even when that group has already reached some recipients. */
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_WOULD_BLOCK;
    if (result != QLINQ_SEND_SENT)
      return QLINQ_SEND_FAILED;
  }

  uint64_t now = transport_now_ms(t);
  if (group->size == 0) {
    size_t count = transport_connection_count(t);
    for (size_t i = 0; i < count; i++) {
      transport_conn_t *peer = transport_connection_at(t, i);
      peer->fec_group_delivered = false;
    }
    group->started_at_ms = now;
    group->flush_retry_at_ms = 0;
    group->flush_retry_cache_releases = 0;
    group->track_id = obj->track_id;
    group->priority = obj->priority;
    group->symbol_size = 0;
    group->retiring = false;
  }

  if (obj->size > SIZE_MAX - 2 - group->size)
    return QLINQ_SEND_INVALID;
  size_t needed = group->size + 2 + obj->size;
  if (needed > group->capacity) {
    size_t new_cap = group->capacity == 0 ? 4096 : group->capacity * 2;
    if (new_cap < group->capacity)
      return QLINQ_SEND_FAILED;
    while (new_cap < needed) {
      if (new_cap > SIZE_MAX / 2)
        return QLINQ_SEND_FAILED;
      new_cap *= 2;
    }
    uint8_t *new_buf = realloc(group->data, new_cap);
    if (!new_buf)
      return QLINQ_SEND_FAILED;
    group->data = new_buf;
    group->capacity = new_cap;
  }

  uint16_t len_be = htons((uint16_t)obj->size);
  memcpy(group->data + group->size, &len_be, 2);
  memcpy(group->data + group->size + 2, obj->data, obj->size);
  group->size = needed;
  group->record_count++;

  if (group->record_count >= 4 || group->size >= group_limit) {
    bool expired;
    qlinq_send_result_t result = flush_group(t, &expired);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_BUFFERED;
    return result == QLINQ_SEND_SENT && !expired ? QLINQ_SEND_SENT
                                                 : QLINQ_SEND_FAILED;
  }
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

static qlinq_send_result_t publish_object(transport_t *t,
                                          const moq_object_t *obj,
                                          size_t fec_limit, bool grouped) {
  transport_track_profile_t profile =
      transport_get_track_profile(t, &obj->track_id);
  if (profile.reliable)
    return publish_reliable(t, obj);

  /* audio, video, text tracks go over unreliable datagram frames with FEC */
  size_t data_size = obj->size;
  if (data_size == 0 || data_size > fec_limit)
    return QLINQ_SEND_INVALID;
  bool fixed_repair = profile.reactive_repair && !profile.fec_rateless;
  const sent_object_cache_t *retained =
      fixed_repair ? transport_sent_cache_find(&t->sent_cache, &obj->track_id,
                                               obj->group_id, obj->object_id)
                   : NULL;
  if (retained && (retained->size != obj->size ||
                   memcmp(retained->data, obj->data, obj->size) != 0))
    return QLINQ_SEND_INVALID;
  bool protect_repair_cache = profile.checkpoint_recovery &&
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
  bool has_pending_recipient = false;
  bool any_ready = false;
  for (size_t c = 0; c < transport_connection_count(t); c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
      continue;
    recipients++;
    bool pending_recipient = !(grouped && conn->fec_group_delivered);
    if (pending_recipient)
      has_pending_recipient = true;
    size_t limit = transport_connection_datagram_symbol_size(conn);
    if (limit == 0 && grouped && pending_recipient) {
      note_full_datagram_queue_block(t, conn);
      return QLINQ_SEND_WOULD_BLOCK;
    }
    if (limit != 0) {
      if (pending_recipient)
        any_ready = true;
      if (estimate_symbol_size == 0 || limit < estimate_symbol_size)
        estimate_symbol_size = limit;
    }
  }
  if (recipients == 0) {
    publish_log_no_recipients(t, &obj->track_id);
    return QLINQ_SEND_NO_SUBSCRIBERS;
  }
  /* A partial grouped publication must keep its encoding across MTU changes
   * and retries. Newly joined recipients must accept that same geometry. */
  if (grouped && t->pending_group.symbol_size != 0)
    estimate_symbol_size = t->pending_group.symbol_size;
  if (retained)
    estimate_symbol_size = retained->symbol_size;
  if ((has_pending_recipient && !any_ready) || estimate_symbol_size == 0) {
    for (size_t c = 0; c < transport_connection_count(t); c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (transport_publish_recipient_eligible(t, conn, &obj->track_id))
        note_full_datagram_queue_block(t, conn);
    }
    return QLINQ_SEND_WOULD_BLOCK;
  }
  size_t symbol_size = estimate_symbol_size;
  /* The object envelope and repair cache retain this exact symbol size. */
  if (symbol_size > data_size)
    symbol_size = data_size;
  size_t data_symbols = (data_size + symbol_size - 1) / symbol_size;
  if (data_symbols == 0)
    data_symbols = 1;

  size_t active_count = transport_connection_count(t);
  /* Reserve fixed geometry bookkeeping before sending: an allocation failure
   * after a grouped recipient was marked delivered cannot be retried safely. */
  if (fixed_repair) {
    if (!transport_sent_cache_store(&t->sent_cache, obj, (uint16_t)data_symbols,
                                    (uint16_t)data_symbols,
                                    (uint16_t)symbol_size, true))
      return QLINQ_SEND_FAILED;
    sent_object_cache_t *entry = transport_sent_cache_find(
        &t->sent_cache, &obj->track_id, obj->group_id, obj->object_id);
    size_t capacity = entry->recipient_count;
    for (size_t c = 0; c < active_count; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (transport_publish_recipient_eligible(t, conn, &obj->track_id) &&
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
          fc->listening_members(flow) == 0)
        continue;
      uint16_t sent_symbols = 0;
      qlinq_send_result_t result = publish_datagram_to_flexicast(
          t, flow, obj, &profile, symbol_size, data_symbols, &cached_symbols,
          &cached_total_symbols, &sent_symbols, grouped);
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
    if (!transport_publish_recipient_eligible(t, conn, &obj->track_id))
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
    if (obj->size > conn->negotiated_limits.max_fec_record_bytes) {
      failure = QLINQ_SEND_INVALID;
      continue;
    }
    uint16_t sent_symbols = 0;
    qlinq_send_result_t result = publish_datagram_to_conn(
        t, conn, obj, &profile, symbol_size, estimate_symbol_size, data_symbols,
        fixed_repair ? recipient_totals[c] : 0, &cached_symbols,
        &cached_total_symbols, &sent_symbols, grouped);
    if ((result == QLINQ_SEND_SENT || result == QLINQ_SEND_PARTIAL) &&
        sent_symbols > maximum_sent_symbols)
      maximum_sent_symbols = sent_symbols;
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
      if (fixed_repair)
        for (size_t c = 0; c < active_count; c++)
          if (recipient_totals[c] &&
              !transport_sent_recipient_store(cached_entry,
                                              transport_connection_at(t, c)->id,
                                              recipient_totals[c]))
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
        if (profile.policy.enabled && profile.policy.max_object_age_ms != 0) {
          int64_t start_ms = grouped && t->pending_group.size != 0
                                 ? (int64_t)t->pending_group.started_at_ms
                                 : transport_now_ms(t);
          uint32_t age_ms = profile.policy.max_object_age_ms;
          cached_entry->expires_at_ms =
              (uint64_t)age_ms > (uint64_t)(INT64_MAX - start_ms)
                  ? INT64_MAX
                  : start_ms + (int64_t)age_ms;
        }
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
    if (obj->size == 0 || obj->size > TRANSPORT_MAX_FEC_RECORD_SIZE ||
        fec_limit < 2U || obj->size > fec_limit - 2U)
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
      if (!has_objects && !ack->sent_initialized && !ack->baseline_pending) {
        ack->baseline_pending = true;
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
    if (!transport_stream_can_accept(
            conn->stream,
            QLINQ_WIRE_FRAME_HEADER_SIZE + QLINQ_WIRE_TRACK_END_SIZE, false) ||
        !transport_stream_write_track_end_frame(conn->stream, alias, 0,
                                                final_object_id)) {
      succeeded = false;
      continue;
    }
    t->stats.ep.track_ends_sent++;
    if (ack && has_objects)
      checkpoint_mark_sent(t, ack, 0, final_object_id);
  }
  transport_fec_track_state_t *state =
      find_fec_track_state(t, &track_id, false);
  if (state && has_objects && (!found || succeeded)) {
    state->checkpoint_initialized = true;
    state->last_checkpoint_object_id = final_object_id;
    state->finished = true;
    if (!found && fec_track_is_reclaimable(t, state))
      memset(state, 0, sizeof(*state));
  }
  return !found || succeeded;
}
