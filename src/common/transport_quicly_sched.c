/* transport_quicly_sched.c */

#include "transport_quicly_internal.h"

static bool stream_has_usable_path(const transport_conn_t *conn,
                                   const quicly_stream_t *stream);

static quicly_stream_t *pending_stream(quicly_linklist_t *node) {
  return (void *)((char *)node -
                  offsetof(quicly_stream_t,
                           _send_aux.pending_link.default_scheduler));
}

/* Charge DRR against independently runnable STREAM work. During a DATAGRAM
 * send, the path scheduler temporarily hides application streams from Quicly.
 * MAX_DATA can still allow STREAM retransmissions. */
bool tq_conn_has_stream_work(const transport_conn_t *conn) {
  int blocked = quicly_is_blocked(conn->quic);
  if (!quicly_default_stream_scheduler.can_send(
          &quicly_default_stream_scheduler, conn->quic, blocked))
    return false;
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)conn->quic)->_default_scheduler;
  for (quicly_linklist_t *node = sched->active.next; node != &sched->active;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if ((!blocked || quicly_stream_can_send(stream, 0)) &&
        stream_has_usable_path(conn, stream))
      return true;
  }
  return false;
}

void transport_scheduler_emit_outcome(
    transport_t *t, const qlinq_scheduler_outcome_t *outcome) {
  if (!t || !outcome || !t->has_scheduler_ops || !t->scheduler_ops.on_outcome)
    return;
  tq_scheduler_callback_guard_t prev = tq_enter_scheduler_callback(t);
  t->scheduler_ops.on_outcome(t->scheduler_user_data, t->scheduler_endpoint,
                              outcome);
  tq_leave_scheduler_callback(t, prev);
}

qlinq_scheduler_result_t transport_scheduler_invoke_plan_datagram(
    transport_t *t, const qlinq_scheduler_datagram_input_t *input,
    qlinq_scheduler_datagram_plan_t *plan) {
  if (!t || !input || !plan || !t->has_scheduler_ops ||
      !t->scheduler_ops.plan_datagram)
    return QLINQ_SCHEDULER_DEFER;
  t->stats.ep.scheduler_invocations++;
  tq_scheduler_callback_guard_t prev = tq_enter_scheduler_callback(t);
  qlinq_scheduler_result_t res = t->scheduler_ops.plan_datagram(
      t->scheduler_user_data, t->scheduler_endpoint, input, plan);
  tq_leave_scheduler_callback(t, prev);
  return res;
}

qlinq_scheduler_result_t transport_scheduler_invoke_select_reliable(
    transport_t *t, const qlinq_scheduler_reliable_input_t *input,
    qlinq_scheduler_reliable_plan_t *plan) {
  if (!t || !input || !plan || !t->has_scheduler_ops ||
      !t->scheduler_ops.select_reliable)
    return QLINQ_SCHEDULER_DEFER;
  t->stats.ep.scheduler_invocations++;
  tq_scheduler_callback_guard_t prev = tq_enter_scheduler_callback(t);
  qlinq_scheduler_result_t res = t->scheduler_ops.select_reliable(
      t->scheduler_user_data, t->scheduler_endpoint, input, plan);
  tq_leave_scheduler_callback(t, prev);
  return res;
}

bool transport_wake_scheduler(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
    conn->admission_retry_at_ns = 0;
    conn->scheduler_retry_at_ms = 0;
    conn->scheduler_retry_pending = false;
    for (size_t si = 0; si < conn->send_subscriptions.capacity; si++) {
      if (conn->send_subscriptions.entries[si].active) {
        conn->send_subscriptions.entries[si].scheduler_deferred = false;
        conn->send_subscriptions.entries[si].scheduler_defer_until_ns = 0;
      }
    }
  }
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size > 0)
      t->pending_groups[b].flush_retry_at_ms = 0;
  }
  t->send_backlog = true;
  return true;
}

void tq_wake_deferred_schedulers_on_state_change(transport_t *t) {
  if (!t)
    return;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->scheduler_retry_pending &&
        conn->scheduler_retry_at_ms == INT64_MAX) {
      conn->scheduler_retry_pending = false;
      conn->scheduler_retry_at_ms = 0;
    }
  }
}

static int qlinq_path_is_eligible(quicly_path_scheduler_t *scheduler,
                                  quicly_conn_t *quic, size_t path_index) {
  (void)scheduler;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  quicly_path_stats_t stats;
  if (!conn || !conn->transport ||
      quicly_get_path_stats(quic, path_index, &stats) != 0)
    return 0;
  transport_t *t = conn->transport;
  for (size_t i = 0; i < t->socket_count; i++)
    if (transport_path_matches_local(&stats, &t->sockets[i].local_addr))
      return 1;
  return 0;
}

void tq_abandon_removed_paths(transport_conn_t *conn) {
  /* closing a socket must retire its QUIC paths and notify peer */
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        qlinq_path_is_eligible(NULL, conn->quic, path))
      continue;
    if (quicly_get_num_datagram_frames_path(conn->quic, path) != 0)
      quicly_discard_datagram_frames(conn->quic, path);
    if (!stats.abandoned &&
        quicly_abandon_path(conn->quic, stats.path_id,
                            QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0 &&
        conn->transport) {
      conn->transport->topology_generation++;
      tq_wake_deferred_schedulers_on_state_change(conn->transport);
    }
  }
}

/* drop frames that no longer fit after MTU drop; 0 MTU means unavailable */
static void discard_oversized_datagrams(transport_conn_t *conn, size_t path) {
  if (!conn->dgram_stage_path_counts[path])
    return;
  size_t mtu = quicly_get_datagram_frame_mtu(conn->quic, path);
  if (!mtu)
    return;
  for (size_t i = 0; i < conn->dgram_stage_count;) {
    const transport_staged_dgram_t *d = tq_staged_at(conn, i);
    if (d->quic_path == path && !d->in_flight_pkt && d->len > mtu)
      tq_cancel_staged_datagram(conn, i);
    else
      i++;
  }
  if (!conn->dgram_stage_path_counts[path])
    quicly_datagram_scheduler_notify(conn->quic, path);
}

void tq_refresh_scheduler_paths(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  conn->scheduler_paths = (transport_path_mask_t){0};
  transport_flush_staged_datagrams(t, conn);
  bool has_datagrams = quicly_has_datagram_frames(conn->quic) != 0;
  transport_path_mask_t suspect_paths = {0};
  /* The pinned QUIC API has no path iterator. Snapshot slot ownership once
   * before a service pass; each send batch refreshes only these paths' live
   * congestion and health state. Multiple remote paths may share one socket. */
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0)
      continue;
    size_t matched = transport_socket_for_source(t, &stats.local.sa);
    /* discard stale datagrams on unowned or abandoned paths unconditionally */
    if (has_datagrams && (matched == SIZE_MAX || stats.abandoned) &&
        quicly_get_num_datagram_frames_path(conn->quic, path) != 0)
      quicly_discard_datagram_frames(conn->quic, path);
    if (matched != SIZE_MAX && quicly_is_path_available(conn->quic, path)) {
      discard_oversized_datagrams(conn, path);
      transport_path_mask_set(&conn->scheduler_paths, path);
      conn->scheduler_sockets[path] = (uint8_t)matched;
      if (has_datagrams && transport_path_is_suspect(&stats))
        transport_path_mask_set(&suspect_paths, path);
    }
  }
  /* only discard datagrams on suspect paths when another path exists */
  if (has_datagrams &&
      transport_path_mask_has_multiple(&conn->scheduler_paths)) {
    for (size_t path = transport_path_mask_next(&suspect_paths, 0);
         path != SIZE_MAX;
         path = transport_path_mask_next(&suspect_paths, path + 1U)) {
      if (quicly_get_num_datagram_frames_path(conn->quic, path) != 0)
        quicly_discard_datagram_frames(conn->quic, path);
    }
  }
}

/* quicly counts staged frames even when DRR or backpressure blocks pull */
static bool path_has_sendable_datagrams(transport_conn_t *conn, size_t path) {
  size_t total = quicly_get_num_datagram_frames_path(conn->quic, path);
  if (!total)
    return false;
  if (total > conn->dgram_stage_path_counts[path])
    return true; /* queued via quicly native API */
  return tq_next_staged_datagram(
             conn, path, quicly_get_datagram_frame_mtu(conn->quic, path)) !=
         NULL;
}

static bool transport_conn_has_sendable_datagrams(transport_conn_t *conn) {
  if (!conn->dgram_stage_count)
    return quicly_has_datagram_frames(conn->quic) != 0;
  for (size_t path = transport_path_mask_next(&conn->scheduler_paths, 0);
       path != SIZE_MAX;
       path = transport_path_mask_next(&conn->scheduler_paths, path + 1U)) {
    if (path_has_sendable_datagrams(conn, path))
      return true;
  }
  return false;
}

static bool is_reliable_app_stream(const transport_conn_t *conn,
                                   const quicly_stream_t *stream) {
  return conn && stream && stream->stream_id >= 0 &&
         transport_stream_is_data(stream);
}

static bool stream_allowed_on_uplink(const transport_conn_t *conn,
                                     const quicly_stream_t *stream,
                                     uint8_t uplink_id, bool egress_confined) {
  if (!is_reliable_app_stream(conn, stream))
    return true;
  const transport_stream_ctx_t *ctx = stream->data;
  if (!ctx)
    return true;
  return qlinq_route_policy_allows_uplink(&ctx->route_policy, uplink_id,
                                          egress_confined);
}

static bool is_scoped_stream(const transport_conn_t *conn,
                             const quicly_stream_t *stream) {
  if (!is_reliable_app_stream(conn, stream) || !stream->data)
    return false;
  const transport_stream_ctx_t *ctx = stream->data;
  return conn->transport->has_scheduler_ops || ctx->route_policy.enabled ||
         ctx->route_policy.tag != 0;
}

static bool stream_can_emit_on_current_send(const transport_conn_t *conn,
                                            const quicly_stream_t *stream) {
  if (!is_reliable_app_stream(conn, stream))
    return true;
  if (conn->pending_send_meta.has_app_payload &&
      conn->current_send_selected_stream != stream)
    return false;
  /* Native path schedulers may send without a QLINQ path selection. Only an
   * unscoped application stream can emit without that ownership context. */
  if (!conn->current_send_in_progress)
    return stream->data && !is_scoped_stream(conn, stream);
  if (!conn->current_send_allow_app_streams)
    return false;
  if (conn->current_send_selected_stream &&
      stream != conn->current_send_selected_stream)
    return false;
  return stream_allowed_on_uplink(conn, stream, conn->current_send_uplink_id,
                                  conn->current_send_egress_confined);
}

static bool stream_has_usable_path(const transport_conn_t *conn,
                                   const quicly_stream_t *stream) {
  if (!conn || !conn->transport || !conn->quic)
    return false;
  if (!is_reliable_app_stream(conn, stream))
    return true;
  const transport_t *t = conn->transport;
  if (conn->scheduler_retry_pending) {
    int64_t now_ms = transport_now_ms((transport_t *)t);
    if (conn->scheduler_retry_at_ms == INT64_MAX ||
        now_ms < conn->scheduler_retry_at_ms)
      return false;
  }
  const transport_stream_ctx_t *ctx = stream->data;
  if (!ctx || !ctx->route_policy.enabled)
    return true;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (!quicly_is_path_available(conn->quic, path) ||
        quicly_get_path_stats(conn->quic, path, &stats) != 0 ||
        transport_conn_path_is_suspect(conn, &stats))
      continue;
    for (size_t physical = 0; physical < t->socket_count; physical++) {
      if (transport_path_matches_local(&stats,
                                       &t->sockets[physical].local_addr) &&
          qlinq_route_policy_allows_uplink(
              &ctx->route_policy, t->sockets[physical].uplink_id,
              t->sockets[physical].egress_confined))
        return true;
    }
  }
  return false;
}

bool tq_has_scoped_stream_work(const transport_conn_t *conn) {
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)conn->quic)->_default_scheduler;
  quicly_linklist_t *lists[] = {&sched->active, &sched->blocked};
  for (size_t i = 0; i < 2; i++)
    for (quicly_linklist_t *node = lists[i]->next; node != lists[i];
         node = node->next)
      if (is_scoped_stream(conn, pending_stream(node)))
        return true;
  return false;
}

static int qlinq_stream_scheduler_can_send(quicly_stream_scheduler_t *self,
                                           quicly_conn_t *quic,
                                           int conn_is_saturated) {
  if (!quicly_default_stream_scheduler.can_send(self, quic, conn_is_saturated))
    return 0;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  if (!conn)
    return 1;
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)quic)->_default_scheduler;
  for (quicly_linklist_t *node = sched->active.next; node != &sched->active;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if (conn->current_send_in_progress) {
      if (stream_can_emit_on_current_send(conn, stream))
        return 1;
    } else {
      if (stream_has_usable_path(conn, stream))
        return 1;
    }
  }
  return 0;
}

static void link_stream_tail(struct st_quicly_default_scheduler_state_t *sched,
                             quicly_stream_t *stream, int conn_is_blocked) {
  if (!quicly_linklist_is_linked(
          &stream->_send_aux.pending_link.default_scheduler)) {
    quicly_linklist_t *slot = &sched->active;
    if (conn_is_blocked && !quicly_stream_can_send(stream, 0))
      slot = &sched->blocked;
    quicly_linklist_insert(slot->prev,
                           &stream->_send_aux.pending_link.default_scheduler);
  }
}

static quicly_error_t
qlinq_stream_scheduler_do_send(quicly_stream_scheduler_t *self,
                               quicly_conn_t *quic, quicly_send_context_t *s) {
  (void)self;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)quic)->_default_scheduler;
  int conn_is_blocked = quicly_is_blocked(quic);
  quicly_error_t ret = 0;

  if (!conn_is_blocked)
    quicly_linklist_insert_list(&sched->active, &sched->blocked);

  quicly_linklist_t *node = sched->active.next;
  while (quicly_can_send_data(quic, s) && node != &sched->active) {
    quicly_stream_t *stream = pending_stream(node);
    quicly_linklist_t *next_node = node->next;

    if (conn && !stream_can_emit_on_current_send(conn, stream)) {
      node = next_node;
      continue;
    }

    quicly_linklist_unlink(&stream->_send_aux.pending_link.default_scheduler);
    if (conn_is_blocked && !quicly_stream_can_send(stream, 0)) {
      quicly_linklist_insert(sched->blocked.prev,
                             &stream->_send_aux.pending_link.default_scheduler);
      node = next_node;
      continue;
    }

    if ((ret = quicly_send_stream(stream, s)) != 0) {
      if (ret == QUICLY_ERROR_SENDBUF_FULL) {
        assert(quicly_stream_can_send(stream, 1));
        link_stream_tail(sched, stream, conn_is_blocked);
      }
      break;
    }
    if (is_scoped_stream(conn, stream)) {
      const transport_stream_ctx_t *ctx = stream->data;
      size_t physical = conn->current_send_path < TRANSPORT_MAX_QUIC_PATHS
                            ? conn->scheduler_sockets[conn->current_send_path]
                            : SIZE_MAX;
      uint64_t incarnation =
          physical < conn->transport->socket_count
              ? conn->transport->sockets[physical].incarnation
              : 0;
      conn->current_send_selected_stream = stream;
      conn->pending_send_meta =
          (transport_egress_meta_t){.has_app_payload = true,
                                    .peer_id = conn->id,
                                    .work_id = ctx->work_id,
                                    .route_policy = ctx->route_policy,
                                    .uplink_id = conn->current_send_uplink_id,
                                    .socket_incarnation = incarnation};
    }
    conn_is_blocked = quicly_is_blocked(quic);
    if (quicly_stream_can_send(stream, 1))
      link_stream_tail(sched, stream, conn_is_blocked);

    node = sched->active.next;
  }
  return ret;
}

static void qlinq_stream_scheduler_update_state(quicly_stream_scheduler_t *self,
                                                quicly_stream_t *stream) {
  quicly_default_stream_scheduler.update_state(self, stream);
}

quicly_stream_scheduler_t tq_stream_scheduler = {
    .can_send = qlinq_stream_scheduler_can_send,
    .do_send = qlinq_stream_scheduler_do_send,
    .update_state = qlinq_stream_scheduler_update_state};

static quicly_error_t send_on_path_scoped(transport_conn_t *conn,
                                          quicly_send_context_t *send_context,
                                          size_t path, bool allow_app_streams,
                                          quicly_stream_t *selected_stream,
                                          size_t *packets_sent) {
  transport_t *t = conn->transport;
  size_t physical = conn->scheduler_sockets[path];
  conn->current_send_in_progress = true;
  conn->current_send_path = path;
  conn->current_send_uplink_id =
      physical < t->socket_count ? t->sockets[physical].uplink_id : UINT8_MAX;
  conn->current_send_egress_confined =
      physical < t->socket_count && t->sockets[physical].egress_confined;
  conn->current_send_allow_app_streams = allow_app_streams;
  conn->current_send_selected_stream = selected_stream;

  conn->pending_send_meta =
      (transport_egress_meta_t){.peer_id = conn->id, .uplink_id = UINT8_MAX};
  quicly_error_t ret =
      quicly_send_on_path(conn->quic, send_context, path, packets_sent);
  if (ret != 0 || *packets_sent == 0)
    conn->pending_send_meta =
        (transport_egress_meta_t){.peer_id = conn->id, .uplink_id = UINT8_MAX};
  conn->current_send_in_progress = false;
  conn->current_send_path = SIZE_MAX;
  conn->current_send_uplink_id = UINT8_MAX;
  conn->current_send_egress_confined = false;
  conn->current_send_allow_app_streams = false;
  conn->current_send_selected_stream = NULL;
  return ret;
}

static bool send_staged_datagrams(transport_conn_t *conn,
                                  quicly_send_context_t *send_context,
                                  quicly_error_t *out_ret) {
  quicly_conn_t *quic = conn->quic;
  transport_t *t = conn->transport;
  if (!quicly_has_datagram_frames(quic))
    return false;
  size_t first = conn->feedback_path % TRANSPORT_MAX_QUIC_PATHS;
  for (size_t offset = 0; offset < TRANSPORT_MAX_QUIC_PATHS; offset++) {
    size_t path = (first + offset) % TRANSPORT_MAX_QUIC_PATHS;
    if (!transport_path_mask_test(&conn->scheduler_paths, path) ||
        !path_has_sendable_datagrams(conn, path) ||
        !quicly_is_path_available(quic, path))
      continue;
    size_t datagram_physical = conn->scheduler_sockets[path];
    if (datagram_physical < t->socket_count &&
        !transport_egress_can_accept(&t->sockets[datagram_physical].egress, 64U,
                                     64U * 1500U))
      continue;
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(quic, path, &stats) != 0)
      continue;
    if (stats.abandoned || transport_conn_path_is_suspect(conn, &stats)) {
      quicly_discard_datagram_frames(quic, path);
      continue;
    }
    size_t packets_sent = 0;
    quicly_error_t ret = send_on_path_scoped(conn, send_context, path, false,
                                             NULL, &packets_sent);
    if (ret != 0) {
      *out_ret = ret;
      return true;
    }
    if (packets_sent != 0) {
      conn->feedback_path = (path + 1U) % TRANSPORT_MAX_QUIC_PATHS;
      *out_ret = 0;
      return true;
    }
  }
  return false;
}

static bool schedule_reliable_with_plugin(
    transport_conn_t *conn, quicly_send_context_t *send_context,
    struct st_quicly_default_scheduler_state_t *sched, const size_t *quic_paths,
    const path_t *paths, size_t count, bool *allow_app_streams,
    bool *feedback_only, quicly_error_t *out_ret) {
  transport_t *t = conn->transport;
  quicly_conn_t *quic = conn->quic;
  int64_t now_ms = transport_now_ms(t);
  if (conn->scheduler_retry_pending &&
      conn->scheduler_retry_at_ms != INT64_MAX &&
      now_ms >= conn->scheduler_retry_at_ms) {
    conn->scheduler_retry_pending = false;
    conn->scheduler_retry_at_ms = 0;
  }
  if (conn->scheduler_retry_pending) {
    *allow_app_streams = false;
    *feedback_only = true;
    return false;
  }

  size_t rel_count =
      count < QLINQ_MAX_QUIC_PATHS ? count : QLINQ_MAX_QUIC_PATHS;
  qlinq_scheduler_path_t rel_paths[QLINQ_MAX_QUIC_PATHS];
  memset(rel_paths, 0, sizeof(rel_paths));
  for (size_t p = 0; p < rel_count; p++) {
    size_t qpath = quic_paths[p];
    size_t physical = conn->scheduler_sockets[qpath];
    if (physical >= t->socket_count)
      continue;
    rel_paths[p] =
        transport_scheduler_reliable_path(conn, physical, qpath, &paths[p]);
  }

  qlinq_scheduler_reliable_work_t rel_work[QLINQ_MAX_RELIABLE_WORK];
  quicly_stream_t *work_streams[QLINQ_MAX_RELIABLE_WORK];
  size_t work_count = 0;
  for (quicly_linklist_t *node = sched->active.next;
       node != &sched->active && work_count < QLINQ_MAX_RELIABLE_WORK;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if (!is_reliable_app_stream(conn, stream))
      continue;
    transport_stream_ctx_t *ctx = stream->data;
    if (!ctx)
      continue;
    transport_path_mask_t eligible = {0};
    for (size_t p = 0; p < rel_count; p++) {
      if (rel_paths[p].active && qlinq_route_policy_allows_uplink(
                                     &ctx->route_policy, rel_paths[p].uplink_id,
                                     rel_paths[p].egress_confined))
        transport_path_mask_set(&eligible, quic_paths[p]);
    }
    transport_path_mask_t selected =
        transport_sched_select_paths(t, conn, &eligible, (uint64_t)now_ms);
    uint32_t allowed_mask = 0;
    for (size_t p = 0; p < rel_count; p++) {
      if (transport_path_mask_test(&selected, quic_paths[p]))
        allowed_mask |= UINT32_C(1) << p;
    }
    /* skip ineligible streams so they cannot hide runnable streams */
    if (allowed_mask == 0 ||
        !quicly_stream_can_send(stream, !quicly_is_blocked(quic)))
      continue;
    if (ctx->work_id == 0)
      ctx->work_id = transport_next_work_id(t);
    uint64_t written = ctx->streambuf.egress.bytes_written;
    uint64_t sent = stream->sendstate.size_inflight;
    uint64_t acked = stream->sendstate.acked.ranges[0].end;
    rel_work[work_count] = (qlinq_scheduler_reliable_work_t){
        .work_id = ctx->work_id,
        .content_type = (qlinq_content_type_t)ctx->track_id.type,
        .priority = ctx->priority,
        .unsent_bytes = written > sent ? (size_t)(written - sent) : 0U,
        .inflight_bytes = sent > acked ? (size_t)(sent - acked) : 0U,
        .route_policy = ctx->route_policy,
        .allowed_path_mask = allowed_mask};
    snprintf(rel_work[work_count].stream_name,
             sizeof(rel_work[work_count].stream_name), "%s",
             ctx->track_id.name);
    work_streams[work_count] = stream;
    work_count++;
  }

  if (work_count == 0)
    return false;

  qlinq_scheduler_reliable_input_t rel_input = {.peer_id = conn->id,
                                                .topology_generation =
                                                    t->topology_generation,
                                                .work = rel_work,
                                                .work_count = work_count,
                                                .paths = rel_paths,
                                                .path_count = rel_count};
  qlinq_scheduler_reliable_plan_t rel_plan = {0};
  for (size_t w = 0; w < work_count; w++) {
    if (rel_work[w].allowed_path_mask != 0) {
      size_t p = (size_t)__builtin_ctz(rel_work[w].allowed_path_mask);
      rel_plan.work_id = rel_work[w].work_id;
      rel_plan.path_token = rel_paths[p].path_token;
      break;
    }
  }
  qlinq_scheduler_result_t res =
      transport_scheduler_invoke_select_reliable(t, &rel_input, &rel_plan);
  if (res == QLINQ_SCHEDULER_USE_DEFAULT) {
    *allow_app_streams = true;
    return false;
  }
  if (res == QLINQ_SCHEDULER_DEFER) {
    t->stats.ep.scheduler_defers++;
    conn->scheduler_retry_pending = true;
    conn->scheduler_retry_at_ms =
        rel_plan.retry_after_ms == 0
            ? INT64_MAX
            : ((uint64_t)rel_plan.retry_after_ms >
                       (uint64_t)(INT64_MAX - now_ms)
                   ? INT64_MAX
                   : now_ms + (int64_t)rel_plan.retry_after_ms);
    *allow_app_streams = false;
    *feedback_only = true;
    return false;
  }
  if (res == QLINQ_SCHEDULER_COMMIT &&
      transport_scheduler_validate_reliable_plan(&t->scheduler_ops, &rel_input,
                                                 &rel_plan)) {
    t->stats.ep.scheduler_commits++;
    quicly_stream_t *selected_stream = NULL;
    for (size_t w = 0; w < work_count; w++) {
      if (rel_work[w].work_id == rel_plan.work_id) {
        selected_stream = work_streams[w];
        break;
      }
    }
    size_t selected_p = 0;
    for (size_t p = 0; p < rel_count; p++) {
      if (rel_paths[p].path_token == rel_plan.path_token) {
        selected_p = p;
        break;
      }
    }
    transport_stream_ctx_t *sel_ctx =
        selected_stream ? selected_stream->data : NULL;
    size_t before_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
    size_t packets_sent = 0;
    *out_ret = send_on_path_scoped(conn, send_context, quic_paths[selected_p],
                                   true, selected_stream, &packets_sent);
    size_t after_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
    if (sel_ctx && after_bytes > before_bytes)
      tq_emit_scheduler_outcome(
          t, QLINQ_SCHEDULER_OUTCOME_COMMITTED, rel_plan.work_id, conn->id,
          rel_paths[selected_p].uplink_id, sel_ctx->route_policy.tag,
          packets_sent, after_bytes - before_bytes);
    return true;
  }
  t->stats.ep.scheduler_validation_errors++;
  *allow_app_streams = false;
  *feedback_only = true;
  return false;
}

quicly_error_t tq_path_scheduler_send(quicly_path_scheduler_t *scheduler,
                                      quicly_conn_t *quic,
                                      quicly_send_context_t *send_context) {
  (void)scheduler;
  transport_conn_t *conn = *(transport_conn_t **)quicly_get_data(quic);
  if (!conn || !conn->transport)
    return 0;
  transport_t *t = conn->transport;

  /* datagram publication already assigned a QUIC path; drain runnable paths */
  quicly_error_t staged_ret = 0;
  if (send_staged_datagrams(conn, send_context, &staged_ret))
    return staged_ret;

  size_t quic_paths[TRANSPORT_MAX_QUIC_PATHS];
  size_t throttled_paths[TRANSPORT_MAX_QUIC_PATHS];
  path_t paths[TRANSPORT_MAX_QUIC_PATHS];
  uint32_t path_prios[TRANSPORT_MAX_QUIC_PATHS];
  size_t count = 0;
  size_t throttled_count = 0;
  uint64_t now_ns = transport_now_ns(t);
  uint64_t rate_retry_ns = 0;
  bool has_datagrams = transport_conn_has_sendable_datagrams(conn);
  bool feedback_only = !quicly_has_pending_stream_data(quic) && !has_datagrams;
  if (!feedback_only)
    conn->rate_retry_at_ns = 0;
  size_t symbol_size = 0;
  if (!feedback_only) {
    symbol_size = transport_connection_datagram_symbol_size(conn);
    if (symbol_size == 0)
      symbol_size = 1200;
  }

  /* lone path must still send ACKs and PTO probes */
  bool multiple_paths =
      transport_path_mask_has_multiple(&conn->scheduler_paths);
  for (size_t path = transport_path_mask_next(&conn->scheduler_paths, 0);
       path != SIZE_MAX;
       path = transport_path_mask_next(&conn->scheduler_paths, path + 1U)) {
    size_t physical = conn->scheduler_sockets[path];
    if (physical < t->socket_count &&
        !transport_egress_can_accept(&t->sockets[physical].egress, 64U,
                                     64U * 1500U))
      continue;
    if (!quicly_is_path_available(quic, path))
      continue;
    quicly_path_stats_t stats;
    bool have_stats = quicly_get_path_stats(quic, path, &stats) == 0;
    if (multiple_paths && have_stats && transport_path_is_suspect(&stats))
      continue;
    /* Feedback uses round-robin selection, so congestion-derived scores do
     * not influence its ordering. Keep the same owned, available, healthy
     * candidates without calculating estimates. */
    if (feedback_only) {
      quic_paths[count] = path;
      path_prios[count++] = 0;
      continue;
    }
    if (!have_stats)
      continue;
    qlinq_uplink_policy_t up =
        physical < t->socket_count
            ? transport_socket_uplink_policy(t, &t->sockets[physical])
            : (qlinq_uplink_policy_t){0};
    if (up.max_bytes_per_second > 0 && physical < t->socket_count) {
      size_t wire_need = symbol_size + 64U;
      size_t rate_avail =
          transport_egress_rate_available(&t->sockets[physical].egress, now_ns);
      if (rate_avail < wire_need) {
        uint64_t retry_ns = transport_egress_wait_for_bytes_ns(
            &t->sockets[physical].egress, now_ns, wire_need);
        if (retry_ns && (!conn->admission_retry_at_ns ||
                         retry_ns < conn->admission_retry_at_ns))
          conn->admission_retry_at_ns = retry_ns;
        if (retry_ns && (!rate_retry_ns || retry_ns < rate_retry_ns))
          rate_retry_ns = retry_ns;
        throttled_paths[throttled_count++] = path;
        continue;
      }
    }
    const transport_conn_path_t *physical_path =
        transport_conn_slot_for_native(conn, physical, path);
    fp_t relative_owd =
        transport_slot_relative_owd_fp(physical_path, path, now_ns, &stats);
    path_t sample = transport_path_estimate(
        &stats, quicly_get_num_datagram_frames_path(quic, path),
        t->sockets[physical].egress.bytes, symbol_size, relative_owd);
    bool measured = physical_path->measurement.initialized &&
                    physical_path->measurement.quic_path == path;
    sample.p = transport_path_recent_loss(measured ? &physical_path->measurement
                                                   : NULL);
    const path_state_t *state = &physical_path->state;
    if (state->initialized && (physical_path->state_overridden || measured)) {
      /* Delivery-rate EWMA is demand-limited when this path has been
       * underused. Keep the live cwnd / RTT rate for stream scheduling, while
       * retaining conservative history for latency, loss, and queued work. */
      if (state->l_ewma > sample.l)
        sample.l = state->l_ewma;
      if (state->p_ewma > sample.p)
        sample.p = state->p_ewma;
      if (state->q_ewma > sample.q)
        sample.q = state->q_ewma;
    }
    /* Estimate forward-flight pressure using the same symmetric RTT/2
     * assumption as latency; unacknowledged bytes also span the ACK return
     * trip. Quicly still enforces the full congestion window. */
    size_t in_flight = stats.bytes_in_flight / (2 * symbol_size) +
                       (stats.bytes_in_flight % (2 * symbol_size) != 0);
    sample.q = in_flight > FP_SAFE_WHOLE - sample.q ? FP_SAFE_WHOLE
                                                    : sample.q + in_flight;
    /* Quicly emits at most one path per send call.  A stream call can consume
     * a small packet batch, so account for that whole batch when comparing
     * completion times; otherwise each decision charges one packet then sends
     * several and flattens heterogeneous-link scheduling. */
    size_t batch = has_datagrams ? 1U : QLINQ_STREAM_MULTIPATH_SEND_BATCH;
    if (batch > 1U) {
      size_t additional = batch - 1U;
      sample.q = additional > FP_SAFE_WHOLE - sample.q ? FP_SAFE_WHOLE
                                                       : sample.q + additional;
    }
    if (up.max_bytes_per_second > 0) {
      size_t wire_sym = symbol_size + 64U;
      double cap_pps = (double)up.max_bytes_per_second / (double)wire_sym;
      if (cap_pps > (double)FP_SAFE_WHOLE)
        cap_pps = (double)FP_SAFE_WHOLE;
      fp_t fp_cap = FP_FROM_FLOAT((float)cap_pps);
      if (fp_cap < 1)
        fp_cap = 1;
      if (sample.b > fp_cap)
        sample.b = fp_cap;
    }
    quic_paths[count] = path;
    path_prios[count] = up.priority;
    paths[count++] = sample;
  }
  if (count == 0) {
    if (!feedback_only && rate_retry_ns > now_ns)
      conn->rate_retry_at_ns = rate_retry_ns;
    if (throttled_count == 0)
      return 0;
    /* keep QUIC ACKs and control frames eligible while app stream data waits
     * for rate-limit refill */
    for (size_t i = 0; i < throttled_count; i++) {
      quic_paths[i] = throttled_paths[i];
      path_prios[i] = 0;
    }
    count = throttled_count;
    feedback_only = true;
  }

  struct st_quicly_default_scheduler_state_t *sched =
      &((struct _st_quicly_conn_public_t *)quic)->_default_scheduler;
  if (!quicly_is_blocked(quic))
    quicly_linklist_insert_list(&sched->active, &sched->blocked);

  bool has_control_stream = false;
  bool has_app_streams = false;
  quicly_stream_t *head_app_stream = NULL;
  for (quicly_linklist_t *node = sched->active.next; node != &sched->active;
       node = node->next) {
    quicly_stream_t *stream = pending_stream(node);
    if (!is_reliable_app_stream(conn, stream)) {
      has_control_stream = true;
    } else {
      has_app_streams = true;
      if (!head_app_stream &&
          quicly_stream_can_send(stream, !quicly_is_blocked(quic))) {
        for (size_t p = 0; p < count; p++) {
          size_t physical = conn->scheduler_sockets[quic_paths[p]];
          if (physical < t->socket_count &&
              stream_allowed_on_uplink(conn, stream,
                                       t->sockets[physical].uplink_id,
                                       t->sockets[physical].egress_confined)) {
            head_app_stream = stream;
            break;
          }
        }
      }
    }
  }

  bool allow_app_streams = !feedback_only;
  if (has_control_stream &&
      (conn->scheduler_retry_pending ||
       (t->has_scheduler_ops &&
        transport_scheduler_supports_track(&t->scheduler_ops,
                                           QLINQ_DELIVERY_RELIABLE)))) {
    allow_app_streams = false;
  } else if (!feedback_only && has_app_streams && !has_control_stream &&
             t->has_scheduler_ops &&
             transport_scheduler_supports_track(&t->scheduler_ops,
                                                QLINQ_DELIVERY_RELIABLE)) {
    quicly_error_t plugin_ret = 0;
    if (schedule_reliable_with_plugin(conn, send_context, sched, quic_paths,
                                      paths, count, &allow_app_streams,
                                      &feedback_only, &plugin_ret))
      return plugin_ret;
  }

  /* reliable streams recover with QUIC retransmission; select by expected cost
   */
  size_t feedback_start = conn->feedback_path % count;
  transport_path_mask_t head_disallowed_paths = {0};
  /* A mixed batch can carry control and the head application stream on a
   * route-permitted standby. The second pass leaves control free to use any
   * remaining path when the head stream cannot make progress. */
  if (!feedback_only && allow_app_streams && head_app_stream) {
    transport_path_mask_t eligible = {0};
    for (size_t p = 0; p < count; p++) {
      size_t physical = conn->scheduler_sockets[quic_paths[p]];
      if (physical < t->socket_count &&
          stream_allowed_on_uplink(conn, head_app_stream,
                                   t->sockets[physical].uplink_id,
                                   t->sockets[physical].egress_confined))
        transport_path_mask_set(&eligible, quic_paths[p]);
    }
    transport_path_mask_t selected = transport_sched_select_paths(
        t, conn, &eligible, (uint64_t)transport_now_ms(t));
    for (size_t p = 0; p < count; p++) {
      if (!transport_path_mask_test(&selected, quic_paths[p]))
        transport_path_mask_set(&head_disallowed_paths, p);
    }
  }

  transport_path_mask_t attempted_paths = head_disallowed_paths;
  quicly_stream_t *target_stream =
      !feedback_only && allow_app_streams ? head_app_stream : NULL;
  for (size_t pass = 0; pass < 2; pass++) {
    for (size_t attempt = 0; attempt < count; attempt++) {
      size_t index = SIZE_MAX;
      if (feedback_only) {
        index = (feedback_start + attempt) % count;
      } else {
        while (index == SIZE_MAX) {
          bool found_prio = false;
          uint32_t best_prio = 0;
          for (size_t p = 0; p < count; p++) {
            if (!transport_path_mask_test(&attempted_paths, p) &&
                (!found_prio || path_prios[p] < best_prio)) {
              best_prio = path_prios[p];
              found_prio = true;
            }
          }
          if (!found_prio)
            break;
          transport_path_mask_t tier_excluded = attempted_paths;
          for (size_t p = 0; p < count; p++) {
            if (path_prios[p] != best_prio)
              transport_path_mask_set(&tier_excluded, p);
          }
          index = transport_stream_select_path(paths, count, &tier_excluded);
          if (index == SIZE_MAX) {
            /* preferred tier is unusable; mark it attempted and try next tier
             */
            for (size_t p = 0; p < count; p++) {
              if (path_prios[p] == best_prio)
                transport_path_mask_set(&attempted_paths, p);
            }
          }
        }
      }
      if (index == SIZE_MAX)
        break;
      transport_path_mask_set(&attempted_paths,
                              index); /* do not retry an empty send path */
      transport_stream_ctx_t *sel_ctx =
          target_stream ? target_stream->data : NULL;
      size_t before_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
      size_t packets_sent = 0;
      bool send_app =
          allow_app_streams &&
          (target_stream || transport_sched_path_is_schedulable(
                                conn, quic_paths[index], transport_now_ms(t)));
      quicly_error_t ret =
          send_on_path_scoped(conn, send_context, quic_paths[index], send_app,
                              target_stream, &packets_sent);
      if (ret != 0)
        return ret;
      size_t after_bytes = sel_ctx ? sel_ctx->emitted_bytes : 0;
      if (sel_ctx && after_bytes > before_bytes) {
        size_t physical = conn->scheduler_sockets[quic_paths[index]];
        uint8_t uplink_id = physical < t->socket_count
                                ? t->sockets[physical].uplink_id
                                : UINT8_MAX;
        tq_emit_scheduler_outcome(t, QLINQ_SCHEDULER_OUTCOME_COMMITTED,
                                  sel_ctx->work_id, conn->id, uplink_id,
                                  sel_ctx->route_policy.tag, packets_sent,
                                  after_bytes - before_bytes);
      }
      if (packets_sent != 0) {
        if (feedback_only)
          conn->feedback_path = (index + 1U) % count;
        return 0;
      }
    }
    if (feedback_only ||
        transport_path_mask_next(&head_disallowed_paths, 0) == SIZE_MAX)
      break;
    attempted_paths = (transport_path_mask_t){0};
    for (size_t i = 0; i < count; i++)
      if (!transport_path_mask_test(&head_disallowed_paths, i))
        transport_path_mask_set(&attempted_paths, i);
    target_stream = NULL;
  }
  if (!feedback_only && rate_retry_ns > now_ns)
    conn->rate_retry_at_ns = rate_retry_ns;
  return 0;
}

quicly_path_scheduler_t tq_path_scheduler = {.do_send = tq_path_scheduler_send,
                                             .is_path_eligible =
                                                 qlinq_path_is_eligible};

static uint64_t latest_path_rtt_us(const quicly_path_stats_t *stats) {
  if (!stats || !isfinite(stats->rtt.latest) || stats->rtt.latest <= 0.0f)
    return 0U;
  return (uint64_t)((double)stats->rtt.latest * 1000.0 + 0.5);
}

bool transport_sched_path_is_sbd_cooled(const transport_conn_t *conn,
                                        size_t quic_path, uint64_t now_ms) {
  if (!conn || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  const transport_sched_path_t *sp = &conn->sched_paths[quic_path];
  return sp->initialized && sp->sbd_cooldown_until_ms > now_ms;
}

bool transport_sched_path_is_schedulable(const transport_conn_t *conn,
                                         size_t quic_path, uint64_t now_ms) {
  if (!conn || quic_path >= TRANSPORT_MAX_SEND_PATHS)
    return false;
  if (transport_sched_path_is_sbd_cooled(conn, quic_path, now_ms))
    return false;
  if (!conn->active_set_initialized)
    return true;
  return transport_path_mask_test(&conn->active_path_mask, quic_path);
}

static const transport_conn_path_t *
sched_query_slot_const(const transport_conn_t *conn, size_t physical,
                       size_t native, size_t phys_owner) {
  if (!conn || native >= TRANSPORT_MAX_SEND_PATHS ||
      physical >= TRANSPORT_MAX_PATHS)
    return NULL;
  if (conn->native_paths[native].state_overridden)
    return &conn->native_paths[native];
  const transport_conn_path_t *primary = &conn->paths[physical];
  if (primary->state_overridden)
    return primary;
  size_t current = transport_conn_slot_owner(primary);
  if (native == phys_owner) {
    if (!conn->native_paths[phys_owner].state_overridden &&
        transport_conn_slot_owner(&conn->native_paths[phys_owner]) ==
            phys_owner)
      return &conn->native_paths[phys_owner];
    if (current == SIZE_MAX || current == phys_owner)
      return primary;
    return NULL;
  }
  if (current == native && !conn->native_paths[native].state_overridden &&
      transport_conn_slot_owner(&conn->native_paths[native]) == SIZE_MAX)
    return primary;
  return &conn->native_paths[native];
}

static bool sched_same_path(const transport_sched_path_t *sp,
                            const quicly_path_stats_t *stats) {
  return sp->initialized && sp->path_id == stats->path_id &&
         transport_endpoint_equal(&sp->local.sa, &stats->local.sa) &&
         transport_endpoint_equal(&sp->remote.sa, &stats->remote.sa);
}

/* Rank an idle standby and a loaded active path using the same unloaded
 * RTT/2 and loss estimate. Only the periodic/drive caller persists samples. */
static fp_t sched_path_cost(const transport_conn_t *conn, size_t p,
                            const quicly_path_stats_t *st,
                            const transport_conn_path_t *slot_p,
                            transport_sched_path_t *sp, uint64_t now_ns) {
  uint64_t lat_us = latest_path_rtt_us(st);
  if (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p &&
      slot_p->true_rtt_us > 0 && now_ns >= slot_p->true_rtt_at_ns &&
      now_ns - slot_p->true_rtt_at_ns <= transport_telemetry_max_age_ns(st)) {
    sp->probe_rtt_us = transport_effective_tx_true_rtt_us(slot_p, now_ns, st);
    sp->probe_rtt_at_ns = slot_p->true_rtt_at_ns;
    sp->prev_acked = st->acked;
  } else if (lat_us > 0 &&
             (sp->probe_rtt_us == 0 || st->acked > sp->prev_acked)) {
    uint64_t min_us = transport_path_min_rtt_us(st);
    fp_t cur_owd = transport_slot_relative_owd_fp(slot_p, p, now_ns, st);
    /* On quiet paths quicly's latest RTT can retain the 25 ms ACK delay. */
    if (min_us > 0 && lat_us >= min_us + UINT64_C(24500) &&
        lat_us <= min_us + UINT64_C(25500) && cur_owd <= FP_FROM_FLOAT(0.002f))
      lat_us = min_us;
    sp->probe_rtt_us = transport_update_true_rtt_ewma(
        sp->probe_rtt_us, sp->probe_rtt_at_ns, lat_us, now_ns, st);
    sp->probe_rtt_at_ns = now_ns;
    sp->prev_acked = st->acked;
  }
  if (slot_p && slot_p->state_overridden && slot_p->state.initialized)
    return transport_path_intrinsic_cost(&slot_p->state);
  quicly_path_stats_t eff_st = *st;
  if (sp->probe_rtt_us > 0)
    eff_st.rtt.smoothed = (float)((double)sp->probe_rtt_us / 1000.0);
  path_t est = transport_path_estimate(&eff_st, 0U, 0U, 1200U, 0);
  if (slot_p && slot_p->measurement.initialized &&
      slot_p->measurement.quic_path == p && slot_p->measurement.loss_sampled)
    est.p = transport_path_recent_loss(&slot_p->measurement);
  path_state_t tmp = {0};
  transport_path_update_state(&tmp, &est, false);
  if (!transport_path_mask_test(&conn->standby_path_mask, p) && slot_p &&
      slot_p->state.initialized && slot_p->measurement.quic_path == p)
    tmp.p_ewma = slot_p->state.p_ewma;
  return transport_path_intrinsic_cost(&tmp);
}

static size_t
sched_pick_lowest_cost_path(const bool p_healthy[TRANSPORT_MAX_SEND_PATHS],
                            const bool p_cooled[TRANSPORT_MAX_SEND_PATHS],
                            const transport_path_mask_t *exclude,
                            const fp_t p_cost[TRANSPORT_MAX_SEND_PATHS]) {
  size_t best = SIZE_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p] || (p_cooled && p_cooled[p]) ||
        (exclude && transport_path_mask_test(exclude, p)))
      continue;
    if (best == SIZE_MAX || p_cost[p] < p_cost[best])
      best = p;
  }
  return best;
}

static void sched_sample_sbd_signals(
    transport_conn_t *conn, const quicly_path_stats_t p_stats[],
    transport_conn_path_t *const p_slot[], const bool p_healthy[],
    uint64_t now_ms, bool non_hot_flat[TRANSPORT_MAX_SEND_PATHS]) {
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p] || !p_slot[p] || p_slot[p]->state_overridden)
      continue;
    transport_sched_path_t *sp = &conn->sched_paths[p];
    uint64_t sent_delta =
        p_stats[p].sent >= sp->prev_sent ? p_stats[p].sent - sp->prev_sent : 0U;
    uint64_t acked_delta = p_stats[p].acked > sp->sbd_prev_acked
                               ? p_stats[p].acked - sp->sbd_prev_acked
                               : 0U;
    uint64_t lost_delta =
        p_stats[p].lost > sp->prev_lost ? p_stats[p].lost - sp->prev_lost : 0U;
    bool cwnd_drop =
        sp->prev_cwnd > 0 && p_stats[p].cwnd > 0 &&
        (uint64_t)p_stats[p].cwnd * 8U < (uint64_t)sp->prev_cwnd * 7U &&
        (lost_delta > 0 || p_stats[p].bytes_in_flight > 0);
    sp->prev_sent = p_stats[p].sent;
    sp->sbd_prev_acked = p_stats[p].acked;
    sp->prev_lost = p_stats[p].lost;
    sp->prev_cwnd = p_stats[p].cwnd;

    bool fresh_owd = false;
    uint64_t rel_owd_us = 0U;
    if (p_slot[p]->owd_initialized && p_slot[p]->telemetry_path == p &&
        p_slot[p]->owd_sample_seq != sp->sbd_prev_owd_seq) {
      fresh_owd = true;
      sp->sbd_prev_owd_seq = p_slot[p]->owd_sample_seq;
      rel_owd_us = fp_to_us(p_slot[p]->latest_owd_fp);
    }
    uint64_t min_us = transport_path_min_rtt_us(&p_stats[p]);
    uint64_t rtt_excess_us = 0U;
    if (acked_delta > 0) {
      uint64_t latest_us = latest_path_rtt_us(&p_stats[p]);
      if (min_us > 0 && latest_us > min_us + UINT64_C(26000))
        rtt_excess_us = latest_us - min_us - UINT64_C(25000);
      else if (!p_slot[p]->owd_initialized && p_stats[p].acked > 4U &&
               p_stats[p].bytes_in_flight > 0) {
        uint64_t srtt_us = transport_path_smoothed_rtt_us(&p_stats[p]);
        if (min_us > 0 && srtt_us > min_us + UINT64_C(8000))
          rtt_excess_us = srtt_us - min_us;
      }
    }
    uint64_t fwd_queue_us =
        rel_owd_us > rtt_excess_us ? rel_owd_us : rtt_excess_us;
    uint64_t spike_thresh_us = min_us / 3U;
    if (spike_thresh_us < UINT64_C(6000))
      spike_thresh_us = UINT64_C(6000);

    if ((fresh_owd || acked_delta > 0) && fwd_queue_us >= spike_thresh_us)
      sp->last_owd_spike_ms = now_ms;
    if (lost_delta > 0 || cwnd_drop)
      sp->last_cong_drop_ms = now_ms;
    if (sent_delta >= 2U && (fresh_owd || acked_delta >= 2U) &&
        fwd_queue_us < UINT64_C(2500) && lost_delta == 0 && !cwnd_drop)
      non_hot_flat[p] = true;
  }
}

static void sched_evaluate_sbd_pairs(
    transport_t *t, transport_conn_t *conn, const quicly_path_stats_t p_stats[],
    const size_t p_phys[], transport_conn_path_t *const p_slot[],
    const fp_t p_cost[], const bool p_healthy[], const bool non_hot_flat[],
    uint64_t now_ms) {
  for (size_t a = 0; a < TRANSPORT_MAX_SEND_PATHS; a++) {
    if (!p_healthy[a] || !p_slot[a] || p_slot[a]->state_overridden ||
        conn->sched_paths[a].sbd_cooldown_until_ms > now_ms ||
        (conn->active_set_initialized &&
         !transport_path_mask_test(&conn->active_path_mask, a)))
      continue;
    for (size_t b = a + 1U; b < TRANSPORT_MAX_SEND_PATHS; b++) {
      if (!p_healthy[b] || !p_slot[b] || p_slot[b]->state_overridden ||
          conn->sched_paths[b].sbd_cooldown_until_ms > now_ms ||
          (conn->active_set_initialized &&
           !transport_path_mask_test(&conn->active_path_mask, b)))
        continue;
      transport_sched_path_t *pa = &conn->sched_paths[a];
      transport_sched_path_t *pb = &conn->sched_paths[b];
      uint64_t srtt_a_ms = transport_path_smoothed_rtt_us(&p_stats[a]) / 1000U;
      uint64_t srtt_b_ms = transport_path_smoothed_rtt_us(&p_stats[b]) / 1000U;
      uint64_t corr_win_ms =
          2U * (srtt_a_ms > srtt_b_ms ? srtt_a_ms : srtt_b_ms);
      if (corr_win_ms < 80U)
        corr_win_ms = 80U;
      if (corr_win_ms > 250U)
        corr_win_ms = 250U;

      uint64_t ep_a = pa->last_owd_spike_ms > pa->last_cong_drop_ms
                          ? pa->last_owd_spike_ms
                          : pa->last_cong_drop_ms;
      uint64_t ep_b = pb->last_owd_spike_ms > pb->last_cong_drop_ms
                          ? pb->last_owd_spike_ms
                          : pb->last_cong_drop_ms;
      bool a_hot = ep_a > 0 && now_ms >= ep_a && now_ms - ep_a <= corr_win_ms;
      bool b_hot = ep_b > 0 && now_ms >= ep_b && now_ms - ep_b <= corr_win_ms;

      transport_sbd_pair_t *pair = transport_sbd_pair(conn, a, b);
      if (a_hot && b_hot && ep_a > pair->consumed_low_ms &&
          ep_b > pair->consumed_high_ms) {
        bool any_owd = (pa->last_owd_spike_ms > 0 &&
                        now_ms - pa->last_owd_spike_ms <= corr_win_ms) ||
                       (pb->last_owd_spike_ms > 0 &&
                        now_ms - pb->last_owd_spike_ms <= corr_win_ms);
        bool any_drop = (pa->last_cong_drop_ms > 0 &&
                         now_ms - pa->last_cong_drop_ms <= corr_win_ms) ||
                        (pb->last_cong_drop_ms > 0 &&
                         now_ms - pb->last_cong_drop_ms <= corr_win_ms);
        bool topo = transport_paths_share_topology_hint(
            &p_stats[a].local.sa, t->sockets[p_phys[a]].interface_index,
            t->sockets[p_phys[a]].interface_name, &p_stats[a].remote.sa,
            &p_stats[b].local.sa, t->sockets[p_phys[b]].interface_index,
            t->sockets[p_phys[b]].interface_name, &p_stats[b].remote.sa);
        uint8_t gain = topo ? 2U : 1U;
        if (any_owd && any_drop)
          gain++;
        uint8_t next_s = pair->score + gain;
        if (next_s > 12U)
          next_s = 12U;
        pair->score = next_s;
        pair->last_ms = now_ms;
        pair->consumed_low_ms = ep_a;
        pair->consumed_high_ms = ep_b;
      } else if ((a_hot != b_hot) &&
                 ((a_hot && ep_a > pair->consumed_low_ms && non_hot_flat[b]) ||
                  (b_hot && ep_b > pair->consumed_high_ms &&
                   non_hot_flat[a])) &&
                 pair->score > 0 && now_ms >= pair->last_ms + corr_win_ms) {
        pair->score--;
        pair->last_ms = now_ms;
        if (a_hot)
          pair->consumed_low_ms = ep_a;
        if (b_hot)
          pair->consumed_high_ms = ep_b;
        if (pair->score == 0)
          pair->demote_streak = 0;
      }

      if (pair->score >= QLINQ_SBD_SCORE_THRESHOLD) {
        bool a_wins =
            p_cost[a] < p_cost[b] ||
            (p_cost[a] == p_cost[b] && p_stats[a].cwnd >= p_stats[b].cwnd);
        size_t winner = a_wins ? a : b;
        size_t loser = a_wins ? b : a;
        transport_sched_path_t *pl = &conn->sched_paths[loser];
        uint32_t shift = pair->demote_streak < 2U ? pair->demote_streak : 2U;
        uint32_t base_cd = QLINQ_SBD_BASE_COOLDOWN_MS << shift;
        if (base_cd > QLINQ_SBD_MAX_COOLDOWN_MS)
          base_cd = QLINQ_SBD_MAX_COOLDOWN_MS;
        uint32_t cd_ms = base_cd;
        if (t->tls_ctx.random_bytes) {
          uint32_t r32 = 0;
          t->tls_ctx.random_bytes(&r32, sizeof(r32));
          cd_ms = transport_jitter_interval_ms(base_cd, r32, NULL, NULL);
        }
        pl->sbd_cooldown_until_ms = now_ms + cd_ms;
        pl->sbd_leader = (uint8_t)winner;
        if (pair->demote_streak < 4U)
          pair->demote_streak++;
        pa->last_owd_spike_ms = 0;
        pa->last_cong_drop_ms = 0;
        pb->last_owd_spike_ms = 0;
        pb->last_cong_drop_ms = 0;
        pair->consumed_low_ms = pair->consumed_high_ms = now_ms;
        pair->score = 2U;
        t->stats.ep.sbd_demotions++;
        if (loser == a)
          break;
      }
    }
  }
}

static void sched_apply_hysteresis_promotion(
    transport_t *t, transport_conn_t *conn, const bool p_healthy[],
    const bool p_cooled[], const fp_t p_cost[], uint64_t now_ms,
    bool periodic_sample, transport_path_mask_t *next_active) {
  size_t worst_act = SIZE_MAX;
  fp_t worst_c = -1;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!transport_path_mask_test(next_active, p))
      continue;
    if (worst_act == SIZE_MAX || p_cost[p] >= worst_c) {
      worst_act = p;
      worst_c = p_cost[p];
    }
  }
  size_t best_stby =
      sched_pick_lowest_cost_path(p_healthy, p_cooled, next_active, p_cost);
  fp_t best_sc =
      best_stby < TRANSPORT_MAX_SEND_PATHS ? p_cost[best_stby] : FP_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (p != best_stby)
      conn->sched_paths[p].hysteresis_win_streak = 0;
  }
  if (worst_act < TRANSPORT_MAX_SEND_PATHS &&
      best_stby < TRANSPORT_MAX_SEND_PATHS && worst_c > 0 && worst_c < FP_MAX &&
      best_sc > 0 && best_sc < FP_MAX) {
    transport_sched_path_t *ps = &conn->sched_paths[best_stby];
    if (qlinq_mul_le_mul_u64((uint64_t)best_sc, 6U, (uint64_t)worst_c, 5U)) {
      if (periodic_sample && ps->hysteresis_win_streak < UINT8_MAX)
        ps->hysteresis_win_streak++;
      if (ps->hysteresis_win_streak >= QLINQ_HYSTERESIS_WINDOW_STREAK) {
        transport_path_mask_clear(next_active, worst_act);
        transport_path_mask_set(next_active, best_stby);
        ps->hysteresis_win_streak = 0;
        conn->sched_paths[worst_act].hysteresis_win_streak = 0;
        t->stats.ep.active_path_promotions++;
      }
    } else if (best_sc < worst_c) {
      ps->hysteresis_win_streak = 0;
      if (periodic_sample &&
          (ps->hysteresis_last_suppressed_ms == 0 ||
           now_ms >= ps->hysteresis_last_suppressed_ms + 100U)) {
        ps->hysteresis_last_suppressed_ms = now_ms;
        t->stats.ep.hysteresis_suppressed_switches++;
      }
    } else {
      ps->hysteresis_win_streak = 0;
    }
  } else if (best_stby < TRANSPORT_MAX_SEND_PATHS) {
    conn->sched_paths[best_stby].hysteresis_win_streak = 0;
  }
}

transport_path_mask_t
transport_sched_select_paths(const transport_t *t, const transport_conn_t *conn,
                             const transport_path_mask_t *eligible,
                             uint64_t now_ms) {
  transport_path_mask_t selected = {0};
  if (!t || !conn || !conn->quic)
    return selected;
  size_t phys_owner[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    phys_owner[i] = SIZE_MAX;
  quicly_path_stats_t p_stats[TRANSPORT_MAX_SEND_PATHS];
  size_t p_phys[TRANSPORT_MAX_SEND_PATHS];
  bool p_healthy[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t healthy_count = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_phys[p] = SIZE_MAX;
    size_t phys;
    if (!transport_conn_resolve_quic_path(t, conn, p, true, &p_stats[p], &phys))
      continue;
    p_phys[p] = phys;
    if (phys_owner[phys] == SIZE_MAX)
      phys_owner[phys] = p;
    if (eligible && !transport_path_mask_test(eligible, p))
      continue;
    p_healthy[p] = true;
    healthy_count++;
  }
  bool p_cooled[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t non_cooled = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p])
      continue;
    const transport_sched_path_t *sp = &conn->sched_paths[p];
    bool same_inc = sched_same_path(sp, &p_stats[p]);
    if (!t->sbd_disabled && same_inc && sp->sbd_cooldown_until_ms > now_ms &&
        sp->sbd_leader < TRANSPORT_MAX_SEND_PATHS &&
        p_healthy[sp->sbd_leader] &&
        sched_same_path(&conn->sched_paths[sp->sbd_leader],
                        &p_stats[sp->sbd_leader])) {
      p_cooled[p] = true;
    } else {
      non_cooled++;
    }
  }
  if (non_cooled == 0 && healthy_count > 0)
    memset(p_cooled, 0, sizeof(p_cooled));
  size_t max_active =
      t->max_active_paths ? t->max_active_paths : QLINQ_MAX_PATHS;
  size_t count = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS && count < max_active; p++) {
    if (!p_healthy[p] || p_cooled[p])
      continue;
    if (healthy_count <= max_active ||
        (conn->active_set_initialized &&
         transport_path_mask_test(&conn->active_path_mask, p) &&
         sched_same_path(&conn->sched_paths[p], &p_stats[p]))) {
      transport_path_mask_set(&selected, p);
      count++;
    }
  }
  if (count == max_active || healthy_count <= max_active)
    return selected;

  fp_t costs[TRANSPORT_MAX_SEND_PATHS];
  uint64_t now_ns = transport_now_ns(t);
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (!p_healthy[p] || p_cooled[p] || transport_path_mask_test(&selected, p))
      continue;
    const transport_conn_path_t *slot =
        sched_query_slot_const(conn, p_phys[p], p, phys_owner[p_phys[p]]);
    transport_sched_path_t sample = {0};
    if (sched_same_path(&conn->sched_paths[p], &p_stats[p]))
      sample = conn->sched_paths[p];
    costs[p] = sched_path_cost(conn, p, &p_stats[p], slot, &sample, now_ns);
  }
  while (count < max_active) {
    size_t best =
        sched_pick_lowest_cost_path(p_healthy, p_cooled, &selected, costs);
    if (best == SIZE_MAX)
      break;
    transport_path_mask_set(&selected, best);
    count++;
  }
  return selected;
}

void transport_sched_refresh_paths(transport_t *t, transport_conn_t *conn,
                                   uint64_t now_ms, bool periodic_sample) {
  if (!t || !conn || !conn->quic)
    return;

  quicly_path_stats_t p_stats[TRANSPORT_MAX_SEND_PATHS];
  size_t p_phys[TRANSPORT_MAX_SEND_PATHS];
  transport_conn_path_t *p_slot[TRANSPORT_MAX_SEND_PATHS];
  fp_t p_cost[TRANSPORT_MAX_SEND_PATHS];
  bool p_healthy[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t healthy_count = 0;
  uint64_t now_ns = transport_now_ns(t);

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_phys[p] = SIZE_MAX;
    p_slot[p] = NULL;
    p_cost[p] = FP_MAX;
    if (quicly_get_path_stats(conn->quic, p, &p_stats[p]) != 0 ||
        p_stats[p].abandoned) {
      conn->sched_paths[p].initialized = false;
      continue;
    }
    size_t phys = transport_socket_for_source(t, &p_stats[p].local.sa);
    if (phys == SIZE_MAX || !quicly_is_path_available(conn->quic, p) ||
        transport_conn_path_is_suspect(conn, &p_stats[p]))
      continue;

    transport_conn_path_t *slot_p =
        transport_conn_slot_for_native(conn, phys, p);
    transport_sched_path_t *sp = &conn->sched_paths[p];
    if (!sched_same_path(sp, &p_stats[p])) {
      transport_path_mask_clear(&conn->active_path_mask, p);
      transport_path_mask_clear(&conn->standby_path_mask, p);
      uint64_t init_owd_seq =
          (slot_p && slot_p->owd_initialized && slot_p->telemetry_path == p)
              ? slot_p->owd_sample_seq
              : 0U;
      *sp = (transport_sched_path_t){.local = p_stats[p].local,
                                     .remote = p_stats[p].remote,
                                     .path_id = p_stats[p].path_id,
                                     .prev_cwnd = p_stats[p].cwnd,
                                     .prev_sent = p_stats[p].sent,
                                     .prev_acked = p_stats[p].acked,
                                     .sbd_prev_acked = p_stats[p].acked,
                                     .sbd_prev_owd_seq = init_owd_seq,
                                     .prev_lost = p_stats[p].lost,
                                     .initialized = true};
      for (size_t k = 0; k < TRANSPORT_MAX_SEND_PATHS; k++) {
        if (conn->sched_paths[k].sbd_leader == p)
          conn->sched_paths[k].sbd_cooldown_until_ms = 0;
        if (k != p)
          *transport_sbd_pair(conn, p, k) = (transport_sbd_pair_t){0};
      }
    }

    p_healthy[p] = true;
    p_phys[p] = phys;
    p_slot[p] = slot_p;
    healthy_count++;

    p_cost[p] = sched_path_cost(conn, p, &p_stats[p], slot_p, sp, now_ns);
  }

  /* immediately release SBD cooldowns whose leader became unhealthy */
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    transport_sched_path_t *sp = &conn->sched_paths[p];
    if (!sp->initialized || sp->sbd_cooldown_until_ms <= now_ms)
      continue;
    if (sp->sbd_leader >= TRANSPORT_MAX_SEND_PATHS ||
        !p_healthy[sp->sbd_leader]) {
      sp->sbd_cooldown_until_ms = 0;
    }
  }

  if (t->sbd_disabled) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->sched_paths[p].sbd_cooldown_until_ms = 0;
  }

  if (!t->sbd_disabled && periodic_sample && healthy_count >= 2U) {
    bool non_hot_flat[TRANSPORT_MAX_SEND_PATHS] = {0};
    sched_sample_sbd_signals(conn, p_stats, p_slot, p_healthy, now_ms,
                             non_hot_flat);
    sched_evaluate_sbd_pairs(t, conn, p_stats, p_phys, p_slot, p_cost,
                             p_healthy, non_hot_flat, now_ms);
  }

  bool p_cooled[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t non_cooled = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    p_cooled[p] = conn->sched_paths[p].sbd_cooldown_until_ms > now_ms;
    if (p_healthy[p] && !p_cooled[p])
      non_cooled++;
  }
  if (non_cooled == 0 && healthy_count > 0) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      conn->sched_paths[p].sbd_cooldown_until_ms = 0;
      p_cooled[p] = false;
    }
  }

  size_t max_k = t->max_active_paths != 0 ? (size_t)t->max_active_paths
                                          : (size_t)QLINQ_MAX_PATHS;
  if (max_k == 0)
    max_k = 1U;
  transport_path_mask_t prev_active = conn->active_path_mask;
  bool had_active = conn->active_set_initialized;
  bool lost_incumbent = false;
  transport_path_mask_t next_active = {0};
  size_t active_count = 0;

  if (had_active) {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      if (!transport_path_mask_test(&prev_active, p))
        continue;
      if (p_healthy[p] && !p_cooled[p] && active_count < max_k) {
        transport_path_mask_set(&next_active, p);
        active_count++;
      } else {
        lost_incumbent = true;
      }
    }
  }

  while (active_count < max_k) {
    size_t best =
        sched_pick_lowest_cost_path(p_healthy, p_cooled, &next_active, p_cost);
    if (best >= TRANSPORT_MAX_SEND_PATHS)
      break;
    transport_path_mask_set(&next_active, best);
    conn->sched_paths[best].hysteresis_win_streak = 0;
    active_count++;
    if (had_active && lost_incumbent &&
        !transport_path_mask_test(&prev_active, best))
      t->stats.ep.active_path_promotions++;
  }

  if (active_count == max_k) {
    sched_apply_hysteresis_promotion(t, conn, p_healthy, p_cooled, p_cost,
                                     now_ms, periodic_sample, &next_active);
  } else {
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++)
      conn->sched_paths[p].hysteresis_win_streak = 0;
  }

  transport_path_mask_t next_standby = {0};
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (p_healthy[p] && !transport_path_mask_test(&next_active, p))
      transport_path_mask_set(&next_standby, p);
  }
  conn->active_path_mask = next_active;
  conn->standby_path_mask = next_standby;
  conn->active_set_initialized = !transport_path_mask_empty(&next_active);
}

/* attribute connection-wide ECN counters only to paths with clear ACK ownership
 * across distinct QUIC packet-number spaces */
void transport_conn_observe_ecn_sample(transport_t *t, transport_conn_t *conn,
                                       uint64_t ecn_tot, uint64_t ecn_ce,
                                       uint64_t now_ms) {
  if (!t || !conn || !conn->quic)
    return;
  uint64_t cur_acked[TRANSPORT_MAX_SEND_PATHS] = {0};
  uint64_t delta_acked[TRANSPORT_MAX_SEND_PATHS] = {0};
  size_t path_physical[TRANSPORT_MAX_SEND_PATHS];
  bool path_live[TRANSPORT_MAX_SEND_PATHS] = {false};
  size_t live_paths = 0;
  size_t prev_live_paths = 0;
  size_t only_live_path = SIZE_MAX;
  size_t ack_owners = 0;
  size_t only_ack_owner = SIZE_MAX;
  bool any_departed = false;

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    path_physical[p] = SIZE_MAX;
    if (conn->ecn_baseline_init && conn->ecn_prev_live[p])
      prev_live_paths++;
    quicly_path_stats_t stats;
    int st_rc = quicly_get_path_stats(conn->quic, p, &stats);
    if (st_rc != 0 || stats.abandoned) {
      if (conn->ecn_baseline_init &&
          (conn->ecn_prev_live[p] ||
           (st_rc == 0 && stats.acked > conn->ecn_prev_acked[p]))) {
        any_departed = true;
      }
      cur_acked[p] = st_rc == 0 ? stats.acked : 0U;
      continue;
    }
    path_live[p] = true;
    path_physical[p] = transport_socket_for_source(t, &stats.local.sa);
    cur_acked[p] = stats.acked;
    live_paths++;
    only_live_path = p;
    if (conn->ecn_baseline_init) {
      if (!conn->ecn_prev_live[p]) {
        if (cur_acked[p] > 0) {
          delta_acked[p] = cur_acked[p];
          ack_owners++;
          only_ack_owner = p;
        }
      } else if (cur_acked[p] > conn->ecn_prev_acked[p]) {
        delta_acked[p] = cur_acked[p] - conn->ecn_prev_acked[p];
        ack_owners++;
        only_ack_owner = p;
      } else if (cur_acked[p] < conn->ecn_prev_acked[p]) {
        /* path space recycled across an abandonment */
        any_departed = true;
      }
    }
  }

  if (!conn->ecn_baseline_init || ecn_tot < conn->last_ecn_total ||
      ecn_ce < conn->last_ecn_ce) {
    conn->ecn_baseline_init = true;
    conn->last_ecn_total = ecn_tot;
    conn->last_ecn_ce = ecn_ce;
    for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
      conn->ecn_prev_acked[p] = cur_acked[p];
      conn->ecn_prev_live[p] = path_live[p];
    }
    return;
  }

  uint64_t d_tot = ecn_tot - conn->last_ecn_total;
  uint64_t d_ce = ecn_ce - conn->last_ecn_ce;
  conn->last_ecn_total = ecn_tot;
  conn->last_ecn_ce = ecn_ce;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    conn->ecn_prev_acked[p] = cur_acked[p];
    conn->ecn_prev_live[p] = path_live[p];
  }

  bool updated[TRANSPORT_MAX_SEND_PATHS] = {false};
  if ((d_ce > 0 || d_tot > 0) && !any_departed) {
    if (ack_owners == 1 || (live_paths == 1 && prev_live_paths == 1 &&
                            only_live_path < TRANSPORT_MAX_SEND_PATHS)) {
      size_t target_p = ack_owners == 1 ? only_ack_owner : only_live_path;
      size_t physical = path_physical[target_p];
      if (physical < t->socket_count &&
          quicly_is_path_available(conn->quic, target_p)) {
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(conn, physical, target_p);
        if (slot && !slot->state_overridden && slot->measurement.initialized &&
            slot->measurement.quic_path == target_p) {
          transport_path_observe_ecn_delta(&slot->measurement, d_tot, d_ce,
                                           now_ms);
          updated[target_p] = true;
        }
      }
    } else if (d_ce == 0 && ack_owners > 1) {
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        size_t physical = path_physical[p];
        if (delta_acked[p] == 0 || physical >= t->socket_count ||
            !quicly_is_path_available(conn->quic, p))
          continue;
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(conn, physical, p);
        if (slot && !slot->state_overridden && slot->measurement.initialized &&
            slot->measurement.quic_path == p) {
          transport_path_observe_ecn_delta(&slot->measurement, delta_acked[p],
                                           0, now_ms);
          updated[p] = true;
        }
      }
    }
  }

  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    size_t physical = path_physical[p];
    if (!path_live[p] || updated[p] || physical >= t->socket_count ||
        !quicly_is_path_available(conn->quic, p))
      continue;
    transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, physical, p);
    if (slot && !slot->state_overridden && slot->measurement.initialized &&
        slot->measurement.quic_path == p) {
      transport_path_decay_ecn(&slot->measurement, now_ms);
    }
  }
}

void transport_conn_observe_ecn(transport_t *t, transport_conn_t *conn,
                                uint64_t now_ms) {
  if (!t || !conn || !conn->quic)
    return;
  quicly_stats_t qstats;
  if (quicly_get_stats(conn->quic, &qstats) != 0)
    return;
  uint64_t ecn_ce = qstats.num_packets.acked_ecn_counts[2];
  uint64_t ecn_tot = qstats.num_packets.acked_ecn_counts[0] +
                     qstats.num_packets.acked_ecn_counts[1] + ecn_ce;
  transport_conn_observe_ecn_sample(t, conn, ecn_tot, ecn_ce, now_ms);
}

void tq_update_path_measurements(transport_t *t, uint64_t now) {
  if (now - t->last_pathflow_update >= QLINQ_PATHFLOW_UPDATE_MS) {
    t->last_pathflow_update = now;
    uint64_t now_ns = transport_now_ns(t);
    /* Peer limits are unchanged throughout this synchronous update. Resolve
     * their common symbol size once, instead of scanning the cohort again
     * for each connection. */
    size_t symbol_size = transport_get_datagram_symbol_size(t);
    if (symbol_size == 0)
      symbol_size =
          1200; /* measurement units while every native queue is full */

    size_t update_count = transport_connection_count(t);
    for (size_t c = 0; c < update_count; c++) {
      transport_conn_t *target = transport_connection_at(t, c);
      if (!target || !target->quic)
        continue;
      bool socket_has_slot[TRANSPORT_MAX_PATHS] = {0};
      for (size_t mapped = 0; mapped < TRANSPORT_MAX_SEND_PATHS; mapped++) {
        quicly_path_stats_t stats;
        size_t physical = SIZE_MAX;
        if (quicly_get_path_stats(target->quic, mapped, &stats) == 0 &&
            !stats.abandoned) {
          physical = transport_socket_for_source(t, &stats.local.sa);
        }
        if (physical == SIZE_MAX) {
          if (!target->native_paths[mapped].state_overridden) {
            memset(&target->native_paths[mapped], 0,
                   sizeof(target->native_paths[mapped]));
          }
          continue;
        }
        socket_has_slot[physical] = true;
        if (!target->native_paths[mapped].state_overridden &&
            target->native_paths[mapped].measurement.initialized &&
            (!transport_endpoint_equal(
                 &stats.local.sa,
                 &target->native_paths[mapped].measurement.baseline.local.sa) ||
             !transport_endpoint_equal(&stats.remote.sa,
                                       &target->native_paths[mapped]
                                            .measurement.baseline.remote.sa))) {
          memset(&target->native_paths[mapped], 0,
                 sizeof(target->native_paths[mapped]));
        }
        if (!quicly_is_path_available(target->quic, mapped) ||
            transport_conn_path_is_suspect(target, &stats))
          continue;
        transport_conn_path_t *slot =
            transport_conn_slot_for_native(target, physical, mapped);
        if (slot != &target->native_paths[mapped] &&
            !target->native_paths[mapped].state_overridden &&
            !target->paths[physical].state_overridden) {
          memset(&target->native_paths[mapped], 0,
                 sizeof(target->native_paths[mapped]));
        }
        if (slot->state_overridden)
          continue;
        size_t queued =
            quicly_get_num_datagram_frames_path(target->quic, mapped);
        if (transport_path_measure_on_path(&slot->measurement, target->quic,
                                           &stats, mapped, queued, now)) {
          memset(&slot->state, 0, sizeof(slot->state));
          memset(&slot->budget, 0, sizeof(slot->budget));
        }
        fp_t relative_owd =
            transport_slot_relative_owd_fp(slot, mapped, now_ns, &stats);
        path_t sample = transport_path_estimate(
            &stats, queued, t->sockets[physical].egress.bytes, symbol_size,
            relative_owd);
        sample.p = transport_path_recent_loss(&slot->measurement);
        if (t->socket_count > 1 || quicly_is_multipath(target->quic)) {
          fp_t cap = transport_path_probe_cap(&slot->measurement, &stats,
                                              symbol_size, now);
          if (sample.b > cap)
            sample.b = cap;
        }
        transport_path_update_state(&slot->state, &sample, true);
      }
      transport_conn_observe_ecn(t, target, now);
      for (size_t i = 0; i < t->socket_count; i++) {
        if (target->paths[i].state_overridden)
          continue;
        size_t owner = transport_conn_slot_owner(&target->paths[i]);
        quicly_path_stats_t owner_stats;
        bool owner_live =
            socket_has_slot[i] && owner < TRANSPORT_MAX_SEND_PATHS &&
            quicly_get_path_stats(target->quic, owner, &owner_stats) == 0 &&
            !owner_stats.abandoned &&
            transport_socket_for_source(t, &owner_stats.local.sa) == i;
        if (!owner_live) {
          /* a newly available path must start from its own measurements */
          memset(&target->paths[i].state, 0, sizeof(target->paths[i].state));
          memset(&target->paths[i].measurement, 0,
                 sizeof(target->paths[i].measurement));
          memset(&target->paths[i].budget, 0, sizeof(target->paths[i].budget));
        }
      }
      transport_sched_refresh_paths(t, target, now, true);
    }
  }
}
