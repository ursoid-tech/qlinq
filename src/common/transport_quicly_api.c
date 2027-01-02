/* transport_quicly_api.c */

#include "transport_quicly_internal.h"

static bool conn_control_stream_ready(transport_conn_t *conn,
                                      bool require_auth) {
  return conn && transport_tls_application_allowed(conn) &&
         conn->protocol_ready && (!require_auth || conn->authenticated) &&
         conn->stream && quicly_sendstate_is_open(&conn->stream->sendstate);
}

static bool unsubscribe_connection(transport_t *, transport_conn_t *,
                                   const moq_track_id_t *);

static bool subscribe_connection(transport_conn_t *conn,
                                 const moq_track_id_t *track_id) {
  if (conn && conn->transport && conn->transport->protocol_ops &&
      conn->transport->protocol_ops->subscribe)
    return conn->transport->protocol_ops->subscribe(conn->transport, conn,
                                                    track_id);
  if (!conn_control_stream_ready(conn, true))
    return false;

  size_t name_len = strnlen(track_id->name, QLINQ_WIRE_MAX_TRACK_NAME);
  size_t max_subscribe_len = QLINQ_WIRE_FRAME_HEADER_MAX_SIZE + 7U + name_len;
  if (!transport_stream_can_accept(conn->stream, max_subscribe_len, false))
    return false;

  const track_subscription_t *existing = transport_subscriptions_find_const(
      &conn->receive_subscriptions, track_id);
  if (existing && existing->pending_unsubscribe) {
    moq_track_id_t old_track = existing->track_id;
    if (!unsubscribe_connection(conn->transport, conn, &old_track))
      return false;
    if (!transport_stream_can_accept(conn->stream, max_subscribe_len, false))
      return false;
    existing = NULL;
  }
  if (existing && existing->track_id.flags != track_id->flags)
    return false;
  uint64_t sub_id = existing ? existing->sub_id : 0;
  if (!existing) {
    if (transport_subscriptions_count(&conn->receive_subscriptions) >=
        conn->negotiated_limits.max_subscriptions_per_peer)
      return false;
    sub_id = transport_subscriptions_allocate_id(&conn->receive_subscriptions);
    if (sub_id == 0)
      return false;
    if (!transport_subscriptions_add(&conn->receive_subscriptions,
                                     track_id->type, track_id->flags,
                                     track_id->name, sub_id))
      return false;
  }

  if (!transport_stream_write_track_frame(conn->stream, QLINQ_WIRE_SUBSCRIBE,
                                          sub_id, track_id)) {
    if (!existing)
      transport_subscriptions_remove(&conn->receive_subscriptions,
                                     track_id->type, track_id->name);
    return false;
  }
  if (!existing && transport_object_gap(conn, sub_id))
    memset(transport_object_gap(conn, sub_id), 0,
           sizeof(*transport_object_gap(conn, sub_id)));
  return true;
}

bool transport_subscribe_conn(transport_t *t, transport_conn_t *conn,
                              moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id) ||
      !tq_has_connection(t, conn))
    return false;
  return subscribe_connection(conn, &track_id);
}

bool transport_subscribe(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;
  if (!t->is_server)
    return t->client_conn && subscribe_connection(t->client_conn, &track_id);

  bool found = false;
  bool succeeded = true;
  for (size_t i = 0; i < t->conn_count; i++) {
    transport_conn_t *conn = t->conns[i];
    if (!conn || !conn->protocol_ready || !conn->authenticated)
      continue;
    found = true;
    if (!subscribe_connection(conn, &track_id))
      succeeded = false;
  }
  return !found || succeeded;
}

void transport_receive_subscription_cleanup(
    transport_t *t, transport_conn_t *conn, uint64_t sub_id,
    const moq_track_id_t *subscribed_track) {
  if (!t || !conn || !subscribed_track)
    return;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->unsubscribe(t, conn, subscribed_track);
  transport_object_gap_state_t *gap = transport_object_gap(conn, sub_id);
  if (gap)
    memset(gap, 0, sizeof(*gap));
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1))
    if (conn->receive->assemblers[i].total_symbols &&
        conn->receive->assemblers[i].track_id == sub_id)
      transport_release_assembler(t, &conn->receive->assemblers[i]);
  if (conn->receive) {
    for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
      if (conn->receive->subblock_frames[i].active &&
          conn->receive->subblock_frames[i].sub_id == sub_id) {
        transport_clear_subblock_frame(t, conn, i);
      }
    }
  }
  transport_subscriptions_retire(&conn->receive_subscriptions, sub_id);
  transport_subscriptions_remove(&conn->receive_subscriptions,
                                 subscribed_track->type,
                                 subscribed_track->name);
}

static bool unsubscribe_connection(transport_t *t, transport_conn_t *conn,
                                   const moq_track_id_t *track_id) {
  if (!conn)
    return false;
  if (t && t->protocol_ops && t->protocol_ops->unsubscribe)
    return t->protocol_ops->unsubscribe(t, conn, track_id);
  track_subscription_t *subscription =
      transport_subscriptions_find(&conn->receive_subscriptions, track_id);
  if (!subscription)
    return false;
  if (!conn_control_stream_ready(conn, true))
    return false;
  moq_track_id_t subscribed_track = subscription->track_id;
  uint64_t sub_id = subscription->sub_id;
  size_t name_len = strnlen(subscribed_track.name, QLINQ_WIRE_MAX_TRACK_NAME);
  size_t unsubscribe_payload = qlinq_wire_varint_size(sub_id) + 3U + name_len;
  size_t unsubscribe_len =
      qlinq_wire_frame_header_size(unsubscribe_payload) + unsubscribe_payload;
  if (!transport_stream_can_accept(conn->stream, unsubscribe_len, false) ||
      !transport_stream_write_track_frame(conn->stream, QLINQ_WIRE_UNSUBSCRIBE,
                                          sub_id, &subscribed_track))
    return false;

  transport_receive_subscription_cleanup(t, conn, sub_id, &subscribed_track);
  return true;
}

void transport_retry_unsubscribes(transport_t *t) {
  for (size_t c = 0; c < transport_connection_count(t); c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->receive_subscriptions.pending_unsubscribe_count)
      continue;
    for (size_t i = 0; i < conn->receive_subscriptions.capacity; i++) {
      track_subscription_t *sub = &conn->receive_subscriptions.entries[i];
      if (sub->active && sub->pending_unsubscribe) {
        moq_track_id_t track = sub->track_id;
        (void)unsubscribe_connection(t, conn, &track);
      }
    }
  }
}

/* public handles can close immediately; bridge callers retain synchronous try
 * semantics */
void transport_unsubscribe_deferred(transport_t *t, moq_track_id_t track) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track))
    return;
  for (size_t c = 0; c < transport_connection_count(t); c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn)
      continue;
    if (t->protocol_ops && t->protocol_ops->unsubscribe) {
      (void)t->protocol_ops->unsubscribe(t, conn, &track);
      continue;
    }
    track_subscription_t *sub =
        transport_subscriptions_find(&conn->receive_subscriptions, &track);
    if (!sub)
      continue;
    if (!sub->pending_unsubscribe) {
      sub->pending_unsubscribe = true;
      conn->receive_subscriptions.pending_unsubscribe_count++;
    }
    (void)unsubscribe_connection(t, conn, &track);
  }
}

bool transport_unsubscribe(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;

  if (!t->is_server)
    return t->client_conn &&
           unsubscribe_connection(t, t->client_conn, &track_id);

  bool found = false;
  bool succeeded = true;
  for (size_t i = 0; i < t->conn_count; i++) {
    transport_conn_t *conn = t->conns[i];
    if (!conn)
      continue;
    if (t->protocol_ops && t->protocol_ops->unsubscribe) {
      if (t->protocol_ops->unsubscribe(t, conn, &track_id))
        found = true;
      continue;
    }
    if (!transport_subscriptions_contains(&conn->receive_subscriptions,
                                          &track_id))
      continue;
    found = true;
    if (!unsubscribe_connection(t, conn, &track_id))
      succeeded = false;
  }
  return !found || succeeded;
}

static bool request_keyframe_conn(transport_conn_t *conn, uint64_t sub_id,
                                  const moq_track_id_t *track_id) {
  if (!conn_control_stream_ready(conn, true))
    return false;
  size_t name_len = strnlen(track_id->name, QLINQ_WIRE_MAX_TRACK_NAME);
  size_t payload_len = qlinq_wire_varint_size(sub_id) + 3U + name_len;
  size_t keyframe_len = qlinq_wire_frame_header_size(payload_len) + payload_len;
  if (!transport_stream_can_accept(conn->stream, keyframe_len, true))
    return false;
  return transport_stream_write_track_frame(
      conn->stream, QLINQ_WIRE_KEYFRAME_REQUEST, sub_id, track_id);
}

bool transport_request_keyframe(transport_t *t, moq_track_id_t track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(&track_id))
    return false;

  if (!t->is_server) {
    if (!t->client_conn)
      return false;
    const track_subscription_t *sub = transport_subscriptions_find_const(
        &t->client_conn->receive_subscriptions, &track_id);
    return request_keyframe_conn(t->client_conn, sub ? sub->sub_id : 0,
                                 &track_id);
  }

  bool sent = false;
  for (size_t i = 0; i < t->conn_count; i++) {
    transport_conn_t *conn = t->conns[i];
    if (!conn)
      continue;
    const track_subscription_t *sub = transport_subscriptions_find_const(
        &conn->receive_subscriptions, &track_id);
    if (!sub)
      continue;
    if (request_keyframe_conn(conn, sub->sub_id, &track_id))
      sent = true;
  }
  return sent;
}

bool transport_revoke_subscriber(transport_t *t, transport_conn_t *conn,
                                 const moq_track_id_t *track_id) {
  if (!transport_owner_ok(t) || !tq_has_connection(t, conn) ||
      !transport_track_id_valid(track_id))
    return false;
  if (t->protocol_ops && t->protocol_ops->revoke_subscriber)
    return t->protocol_ops->revoke_subscriber(t, conn, track_id);
  return false;
}

bool transport_watch_announces(transport_t *t, const char *prefix, bool watch) {
  if (!transport_owner_ok(t) || !prefix)
    return false;
  if (t->protocol_ops && t->protocol_ops->watch_announces)
    return t->protocol_ops->watch_announces(t, prefix, watch);
  return false;
}

void transport_close_conn(transport_t *t, transport_conn_t *conn) {
  transport_close_conn_with_error(t, conn, 0, "application close");
}

void transport_close_conn_with_error(transport_t *t, transport_conn_t *conn,
                                     int64_t error, const char *reason) {
  if (!transport_owner_ok(t))
    return;
  if (error != 0 && !QUICLY_ERROR_IS_QUIC_APPLICATION(error))
    return;
  if (tq_has_connection(t, conn) && conn->quic &&
      quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
    if (error == TRANSPORT_APP_ERROR_RESOURCE_LIMIT)
      t->stats.ep.resource_limit_errors++;
    quicly_close(conn->quic, error, reason ? reason : "application close");
  }
}

void transport_shutdown(transport_t *t, const char *reason) {
  if (!transport_owner_ok(t))
    return;
  t->shutting_down = true;
  t->reconnect_in_progress = false;
  const char *phrase = reason && reason[0] ? reason : "application shutdown";
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->quic &&
        quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
      if (t->protocol_ops && t->protocol_ops->on_shutdown &&
          t->protocol_ops->on_shutdown(t, conn, phrase))
        continue;
      (void)quicly_close(conn->quic, 0, phrase);
    }
  }
}

bool transport_is_drained(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  if (t->is_server ? t->conn_count != 0 : t->client_conn != NULL)
    return false;
  for (size_t i = 0; i < t->socket_count; i++) {
    if (t->sockets[i].egress.count != 0)
      return false;
  }
  return true;
}

bool transport_reload_credentials_pair(
    transport_t *first, const char *first_cert, const char *first_key,
    transport_t *second, const char *second_cert, const char *second_key) {
  struct {
    transport_t *t;
    const char *cert;
    const char *key;
    ptls_context_t candidate;
    ptls_openssl_sign_certificate_t signer;
  } items[2] = {
      {.t = first, .cert = first_cert, .key = first_key},
      {.t = second, .cert = second_cert, .key = second_key},
  };
  if (!first_cert && !second_cert)
    return false;
  for (size_t i = 0; i < 2; i++) {
    if ((items[i].cert != NULL) != (items[i].key != NULL))
      return false;
    if (items[i].cert && !transport_owner_ok(items[i].t))
      return false;
  }

  for (size_t i = 0; i < 2; i++) {
    if (!items[i].cert)
      continue;
    if (transport_tls_load_certificate_and_key(&items[i].candidate,
                                               &items[i].signer, items[i].cert,
                                               items[i].key) != 0) {
      for (size_t j = 0; j <= i; j++) {
        if (items[j].cert)
          tq_dispose_tls_identity(&items[j].candidate, &items[j].signer);
      }
      transport_log(items[i].t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                    "credential reload failed; retaining current identity");
      return false;
    }
  }

  for (size_t i = 0; i < 2; i++) {
    if (!items[i].cert)
      continue;
    transport_t *t = items[i].t;
    tq_dispose_tls_identity(&t->tls_ctx, &t->sign_cert);
    t->sign_cert = items[i].signer;
    t->tls_ctx.certificates = items[i].candidate.certificates;
    t->tls_ctx.sign_certificate = &t->sign_cert.super;
    transport_log(t, QLINQ_LOG_INFO, "tls", 0, SIZE_MAX,
                  "credentials reloaded for future handshakes");
  }
  return true;
}

bool transport_reload_credentials(transport_t *t, const char *cert_file,
                                  const char *key_file) {
  return transport_reload_credentials_pair(t, cert_file, key_file, NULL, NULL,
                                           NULL);
}

bool transport_send_auth(transport_t *t, transport_conn_t *conn,
                         const uint8_t *token, size_t token_len) {
  if (!transport_owner_ok(t) || !tq_has_connection(t, conn))
    return false;
  if (t->protocol_ops && t->protocol_ops->send_auth)
    return t->protocol_ops->send_auth(t, conn, token, token_len);
  if (!conn_control_stream_ready(conn, false))
    return false;
  if (token_len > 65535 || (token_len > 0 && !token))
    return false;

  return transport_stream_write_frame(conn->stream, QLINQ_WIRE_AUTH_REQUEST,
                                      token, token_len);
}

bool transport_respond_auth(transport_t *t, transport_conn_t *conn,
                            bool success) {
  if (!transport_owner_ok(t) || !tq_has_connection(t, conn))
    return false;
  if (t->protocol_ops && t->protocol_ops->respond_auth)
    return t->protocol_ops->respond_auth(t, conn, success);
  if (!conn_control_stream_ready(conn, false))
    return false;

  uint8_t status = success ? 1 : 0;
  if (!transport_stream_write_frame(conn->stream, QLINQ_WIRE_AUTH_RESPONSE,
                                    &status, sizeof(status)))
    return false;

  if (success) {
    conn->authenticated = true;
  } else {
    quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                 "authentication failed");
  }
  return true;
}

bool tq_has_connection(const transport_t *t, const transport_conn_t *conn) {
  if (!t || !conn)
    return false;
  if (!t->is_server)
    return t->client_conn == conn;
  for (size_t i = 0; i < t->conn_count; i++) {
    if (t->conns[i] == conn)
      return true;
  }
  return false;
}

bool transport_get_stats(transport_t *t, transport_stats_t *stats) {
  if (!transport_owner_ok(t) || !stats)
    return false;
  *stats = t->stats;
  stats->ep.codec_memory_bytes = t->fec_cache.memory.current;
  stats->codec_peak_memory_bytes = t->fec_cache.memory.peak;
  stats->ep.codec_peak_memory_bytes = stats->codec_peak_memory_bytes;
  stats->codec_memory_refusals = t->fec_cache.memory.refusals;
  stats->ep.recovery_cache_payload_bytes = t->sent_cache.payload_bytes;
  stats->ep.recovery_cache_peak_payload_bytes =
      t->sent_cache.peak_payload_bytes;
  stats->ep.recovery_cache_entries = t->sent_cache.count;
  stats->ep.recovery_cache_peak_entries = t->sent_cache.peak_count;
  stats->api_thread_violations +=
      atomic_load_explicit(&t->cross_thread_violations, memory_order_relaxed);
  stats->ep.active_connections = transport_connection_count(t);
  stats->ep.assembler_memory_bytes = t->assembler_memory_bytes;
  stats->ep.assembler_peak_memory_bytes = t->assembler_peak_memory_bytes;
  stats->ep.active_group_flows = 0;
  stats->ep.active_group_members = 0;
  stats->ep.fec_pending_objects = 0;
  stats->ep.fec_oldest_pending_age_ms = 0;
  int64_t now_ms = transport_now_ms(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    const transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
    for (size_t a = transport_next_assembler(conn, 0);
         a < t->limits.max_active_receive_objects_per_peer;
         a = transport_next_assembler(conn, a + 1U)) {
      const frame_assembler_t *assembler = &conn->receive->assemblers[a];
      if (!assembler->total_symbols)
        continue;
      stats->ep.fec_pending_objects++;
      uint64_t age = now_ms > assembler->first_symbol_time_ms
                         ? (uint64_t)(now_ms - assembler->first_symbol_time_ms)
                         : 0;
      if (age > stats->ep.fec_oldest_pending_age_ms)
        stats->ep.fec_oldest_pending_age_ms = age;
    }
    for (size_t slot = 0; slot < conn->send_subscriptions.capacity; slot++) {
      const track_subscription_t *sub = &conn->send_subscriptions.entries[slot];
      if (!sub->active)
        continue;
      const transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, sub->sub_id);
      if (!ack || !ack->participating || !ack->sent_initialized ||
          (ack->acked_initialized &&
           ack->acked_group_id == ack->sent_group_id &&
           ack->acked_object_id >= ack->sent_object_id))
        continue;
      stats->ep.recovery_checkpoints_pending++;
      if (ack->oldest_unacked_sent_at_ms > 0 &&
          now_ms > ack->oldest_unacked_sent_at_ms &&
          (uint64_t)(now_ms - ack->oldest_unacked_sent_at_ms) >
              stats->ep.recovery_oldest_checkpoint_age_ms)
        stats->ep.recovery_oldest_checkpoint_age_ms =
            (uint64_t)(now_ms - ack->oldest_unacked_sent_at_ms);
    }
  }
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->collect_stats(t, stats);
  for (size_t i = 0; i < t->socket_count; i++) {
    const transport_egress_t *egress = &t->sockets[i].egress;
    tq_accumulate_egress_stats(stats, egress, false);
    stats->ep.queued_packets += egress->count;
    stats->ep.queued_bytes += egress->bytes;
  }
  stats->ep.udp_packets_sent = stats->udp_packets_sent;
  stats->ep.udp_bytes_sent = stats->udp_bytes_sent;
  stats->ep.topology_generation = t->topology_generation;
  stats->ep.configured_uplink_mask = transport_configured_uplink_mask(t);
  stats->ep.active_uplink_mask = transport_active_uplink_mask(t);
  return true;
}

bool transport_get_conn_stats(transport_t *t, transport_conn_t *conn,
                              transport_conn_stats_t *stats) {
  if (!transport_owner_ok(t) || !stats || !tq_has_connection(t, conn))
    return false;
  memset(stats, 0, sizeof(*stats));
  stats->peer.peer_id = conn->id;
  stats->peer.outgoing = !t->is_server;
  stats->peer.closing =
      !conn->quic || quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING;
  stats->peer.quic_ready = conn->quic_ready;
  stats->multipath_negotiated = quicly_is_multipath(conn->quic) != 0;
  stats->peer.multipath_negotiated = stats->multipath_negotiated;
  stats->peer.protocol_ready = conn->protocol_ready;
  stats->peer.authenticated = conn->authenticated;
  transport_tls_get_info(conn, &stats->peer.tls);
  stats->subscriptions =
      transport_subscriptions_count(&conn->receive_subscriptions) +
      transport_subscriptions_count(&conn->send_subscriptions);
  stats->peer_capabilities = conn->peer_capabilities;
  stats->negotiated_limits = conn->negotiated_limits;
  if (conn->protocol_ready) {
    stats->peer.max_reliable_record_bytes =
        conn->negotiated_limits.max_reliable_record_bytes;
    stats->peer.max_subscriptions_per_peer =
        conn->negotiated_limits.max_subscriptions_per_peer;
  }
  stats->stream_frames_received = conn->stream_frames_received;
  stats->datagrams_received = conn->datagrams_received;
  stats->malformed_datagrams = conn->malformed_datagrams;
  quicly_get_max_data(conn->quic, &stats->peer.quic_send_permitted,
                      &stats->peer.quic_stream_bytes_sent, NULL, NULL);
  for (size_t i = 0; i < conn->send_subscriptions.capacity; i++) {
    const track_subscription_t *sub = &conn->send_subscriptions.entries[i];
    quicly_stream_t *stream = sub->stream;
    if (!sub->active || !stream || !stream->data)
      continue;
    const transport_stream_ctx_t *ctx = stream->data;
    uint64_t written = ctx->streambuf.egress.bytes_written;
    uint64_t sent = stream->sendstate.size_inflight;
    uint64_t acked = stream->sendstate.acked.ranges[0].end;
    stats->peer.track_streams++;
    if (written > acked)
      stats->peer.track_retained_bytes += written - acked;
    if (written > sent) {
      stats->peer.track_unsent_bytes += written - sent;
      if (sent >= stream->_send_aux.max_stream_data)
        stats->peer.track_flow_limited_streams++;
    }
  }
  quicly_stats_t quic_stats;
  if (quicly_get_stats(conn->quic, &quic_stats) == 0) {
    stats->peer.quic_packets_sent = quic_stats.num_packets.sent;
    stats->peer.quic_packets_lost = quic_stats.num_packets.lost;
    stats->peer.quic_packets_lost_time_threshold =
        quic_stats.num_packets.lost_time_threshold;
    stats->peer.quic_packets_late_acked = quic_stats.num_packets.late_acked;
    stats->peer.quic_data_blocked_frames =
        quic_stats.num_frames_sent.data_blocked;
    stats->peer.quic_stream_data_blocked_frames =
        quic_stats.num_frames_sent.stream_data_blocked;
    snprintf(stats->peer.congestion_control,
             sizeof(stats->peer.congestion_control), "%s",
             quic_stats.cc.type->name);
    stats->peer.jumpstart_applicable = quic_stats.num_jumpstart_applicable;
    stats->peer.primary_jumpstart_cwnd = quic_stats.jumpstart.cwnd;
    stats->quic_paths_created = quic_stats.num_paths.created;
    stats->peer.paths_validated = quic_stats.num_paths.validated;
    stats->peer.paths_validation_failed =
        quic_stats.num_paths.validation_failed;
  }
  return true;
}

uint32_t transport_get_conn_id(transport_t *t, transport_conn_t *conn) {
  return transport_owner_ok(t) && tq_has_connection(t, conn) ? conn->id : 0;
}

qlinq_repair_mode_t
transport_get_effective_repair_mode(transport_t *t, transport_conn_t *conn,
                                    const moq_track_id_t *track_id) {
  if (!transport_owner_ok(t) || !tq_has_connection(t, conn) ||
      !transport_track_id_valid(track_id))
    return QLINQ_REPAIR_INDEXED;
  return t->repair_mode != QLINQ_REPAIR_INDEXED &&
                 (track_id->flags & MOQ_TRACK_FLAG_FEC_RATELESS) != 0
             ? QLINQ_REPAIR_RATELESS
             : QLINQ_REPAIR_INDEXED;
}

static bool fill_path_stats_for_conn(transport_t *t, transport_conn_t *target,
                                     size_t path_idx,
                                     transport_path_stats_t *stats) {
  memset(stats, 0, sizeof(*stats));
  stats->uplink_id = t->sockets[path_idx].uplink_id;
  stats->egress_confined = t->sockets[path_idx].egress_confined;
  stats->incarnation = t->sockets[path_idx].incarnation;
  tq_copy_interface_name(stats->interface_name,
                         t->sockets[path_idx].interface_name);
  const void *address = NULL;
  if (t->sockets[path_idx].local_addr.ss_family == AF_INET) {
    const struct sockaddr_in *sin =
        (const struct sockaddr_in *)&t->sockets[path_idx].local_addr;
    address = &sin->sin_addr;
    stats->local_port = ntohs(sin->sin_port);
  } else if (t->sockets[path_idx].local_addr.ss_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 =
        (const struct sockaddr_in6 *)&t->sockets[path_idx].local_addr;
    address = &sin6->sin6_addr;
    stats->local_port = ntohs(sin6->sin6_port);
  }
  if (address)
    (void)inet_ntop(t->sockets[path_idx].local_addr.ss_family, address,
                    stats->local_address, sizeof(stats->local_address));
  if (!stats->interface_name[0])
    tq_copy_interface_name(stats->interface_name, stats->local_address);
  stats->bytes_sent = t->sockets[path_idx].egress.bytes_sent;
  stats->bytes_received = t->sockets[path_idx].bytes_received;

  stats->state = t->shutting_down
                     ? QLINQ_PATH_DRAINING
                     : (target ? QLINQ_PATH_DISCOVERED
                               : (t->is_server ? QLINQ_PATH_DISCOVERED
                                               : QLINQ_PATH_FAILED));
  size_t mapped_path_idx = SIZE_MAX;
  quicly_path_stats_t path_stats = {0};
  bool have_path_stats = false;
  if (target && target->quic) {
    mapped_path_idx = transport_path_get_stats_by_local(
        target->quic, &t->sockets[path_idx].local_addr, &path_stats);
    have_path_stats = mapped_path_idx < TRANSPORT_MAX_QUIC_PATHS;
    if (quicly_get_state(target->quic) >= QUICLY_STATE_CLOSING) {
      stats->state = QLINQ_PATH_DRAINING;
    } else if (!have_path_stats) {
      stats->state = t->sockets[path_idx].open_pending ? QLINQ_PATH_OPENING
                                                       : QLINQ_PATH_DISCOVERED;
    } else if (!quicly_is_path_available(target->quic, mapped_path_idx)) {
      stats->state = QLINQ_PATH_VALIDATING;
    } else {
      stats->state = QLINQ_PATH_ACTIVE;
      stats->packets_sent = path_stats.sent;
      stats->packets_acked = path_stats.acked;
      stats->bytes_acked = path_stats.bytes_acked;
      stats->congestion_window_bytes = path_stats.cwnd;
      stats->bytes_in_flight = path_stats.bytes_in_flight > UINT32_MAX
                                   ? UINT32_MAX
                                   : (uint32_t)path_stats.bytes_in_flight;
      stats->packets_lost = path_stats.lost;
      stats->smoothed_rtt_ms = transport_path_rtt_ms(&path_stats);
    }
  }

  fp_t rel_owd = 0;
  if (target) {
    const transport_conn_path_t *slot = &target->paths[path_idx];
    if (mapped_path_idx < TRANSPORT_MAX_SEND_PATHS &&
        (!slot->owd_initialized || slot->telemetry_path != mapped_path_idx)) {
      const transport_conn_path_t *native_slot =
          &target->native_paths[mapped_path_idx];
      if (native_slot->owd_initialized &&
          native_slot->telemetry_path == mapped_path_idx)
        slot = native_slot;
    }
    size_t owd_path = mapped_path_idx < TRANSPORT_MAX_SEND_PATHS
                          ? mapped_path_idx
                          : slot->telemetry_path;
    rel_owd =
        transport_slot_relative_owd_fp(slot, owd_path, transport_now_ns(t),
                                       have_path_stats ? &path_stats : NULL);
  }
  stats->relative_one_way_delay_ms = (double)FP_TO_FLOAT(rel_owd) * 1000.0;
  stats->ewma_latency_ms =
      target
          ? (double)FP_TO_FLOAT(target->paths[path_idx].state.l_ewma) * 1000.0
          : 0.0;

  return true;
}

bool transport_get_path_stats(transport_t *t, size_t path_idx,
                              transport_path_stats_t *stats) {
  if (!transport_owner_ok(t) || !stats || path_idx >= t->socket_count)
    return false;
  transport_conn_t *target =
      t->is_server ? (t->conn_count > 0 ? t->conns[0] : NULL) : t->client_conn;
  return fill_path_stats_for_conn(t, target, path_idx, stats);
}

bool transport_get_conn_path_stats(transport_t *t, transport_conn_t *conn,
                                   size_t path_idx,
                                   transport_path_stats_t *stats) {
  if (!transport_owner_ok(t) || !tq_has_connection(t, conn) || !stats ||
      path_idx >= t->socket_count)
    return false;
  return fill_path_stats_for_conn(t, conn, path_idx, stats);
}

/* deterministic interface changes for integration tests */

bool transport_mock_path_state(transport_t *t, size_t path_idx,
                               uint32_t packets_per_second, double latency_ms,
                               double loss_rate) {
  if (!transport_owner_ok(t) || path_idx >= t->socket_count ||
      packets_per_second == 0 || latency_ms < 0.0 || loss_rate < 0.0 ||
      loss_rate > 1.0)
    return false;
  size_t active_count = transport_connection_count(t);
  if (active_count == 0)
    return false;
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;
    path_state_t *state = &conn->paths[path_idx].state;
    state->initialized = 1;
    state->b_ewma = FP_FROM_INT(packets_per_second);
    state->l_ewma = FP_FROM_FLOAT((float)(latency_ms / 1000.0));
    state->p_ewma = FP_FROM_FLOAT((float)loss_rate);
    state->q_ewma = 0;
    conn->paths[path_idx].state_overridden = true;
    memset(&conn->paths[path_idx].budget, 0,
           sizeof(conn->paths[path_idx].budget));
    conn->admission_retry_at_ns = 0;
  }
  return true;
}

bool transport_mock_native_path_state(transport_t *t, transport_conn_t *conn,
                                      size_t quic_path,
                                      uint32_t packets_per_second,
                                      double latency_ms, double loss_rate) {
  if (!transport_owner_ok(t) || !tq_has_connection(t, conn) ||
      quic_path >= TRANSPORT_MAX_SEND_PATHS || packets_per_second == 0 ||
      !isfinite(latency_ms) || !isfinite(loss_rate) || latency_ms < 0.0 ||
      loss_rate < 0.0 || loss_rate > 1.0)
    return false;
  transport_conn_path_t *slot = &conn->native_paths[quic_path];
  slot->state.initialized = 1;
  slot->state.b_ewma = FP_FROM_INT(packets_per_second);
  slot->state.l_ewma = FP_FROM_FLOAT((float)(latency_ms / 1000.0));
  slot->state.p_ewma = FP_FROM_FLOAT((float)loss_rate);
  slot->state.q_ewma = 0;
  slot->state_overridden = true;
  memset(&slot->budget, 0, sizeof(slot->budget));
  conn->admission_retry_at_ns = 0;
  return true;
}

size_t transport_connection_datagram_symbol_size(transport_conn_t *conn) {
  size_t symbol_size = 0;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    size_t size = transport_protocol_usable_datagram_payload(conn, path);
    if (size == 0)
      continue;
    if (size > QLINQ_FEC_MAX_SYMBOL_SIZE)
      size = QLINQ_FEC_MAX_SYMBOL_SIZE;
    if (symbol_size == 0 || size < symbol_size)
      symbol_size = size;
  }
  return symbol_size;
}

size_t transport_get_datagram_symbol_size(const transport_t *t) {
  if (!t || !transport_owner_ok((transport_t *)t))
    return 0;
  size_t symbol_size = 0;
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn || !conn->protocol_ready)
      continue;
    size_t size = transport_connection_datagram_symbol_size(conn);
    if (size != 0 && (symbol_size == 0 || size < symbol_size))
      symbol_size = size;
  }
  return symbol_size;
}

bool transport_is_track_ready(transport_t *t, const moq_track_id_t *track_id) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id))
    return false;
  if (t->protocol_ops && t->protocol_ops->is_track_ready)
    return t->protocol_ops->is_track_ready(t, track_id);

  if (!transport_publish_recovery_ready(t, track_id))
    return false;

  bool any_socket_ready = t->socket_count == 0;
  for (size_t i = 0; i < t->socket_count; i++) {
    const transport_egress_t *egress = &t->sockets[i].egress;
    if (egress->count < egress->capacity * 3U / 4U &&
        egress->bytes < egress->max_bytes * 3U / 4U) {
      any_socket_ready = true;
      break;
    }
  }
  if (!any_socket_ready)
    return false;

  transport_track_profile_t profile = transport_get_track_profile(t, track_id);

  transport_publication_geometry_path_t geometry[TRANSPORT_MAX_SEND_PATHS];
  uint64_t readiness_now = profile.reliable ? 0 : transport_now_ns(t);

  /* A partially published group keeps its encoding on retries and blocks new
   * grouped data tracks in the same policy bucket until its remaining
   * recipients accept it. */
  if (profile.grouped_records) {
    for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
      const transport_pending_group_t *group = &t->pending_groups[b];
      if (group->size == 0 || (!group->symbol_size && !t->has_scheduler_ops))
        continue;
      if (!transport_group_matches_bucket(group, &profile.route_policy, 0))
        continue;
      transport_track_profile_t group_profile =
          transport_get_track_profile(t, &group->track_id);
      uint8_t importance = transport_classify_object_importance(
          &group->track_id, group->is_keyframe, group->priority,
          group_profile.checkpoint_recovery,
          group->has_unlimited_record ? 0 : group->max_expires_ns, NULL);
      for (size_t c = 0; c < transport_connection_count(t); c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        if (!transport_publish_recipient_eligible(t, conn, &group->track_id) ||
            conn->fec_groups_delivered[b])
          continue;
        if (t->has_scheduler_ops) {
          const track_subscription_t *sub = transport_subscriptions_find_const(
              &conn->send_subscriptions, &group->track_id);
          if (sub->scheduler_defer_until_ns > readiness_now)
            return false;
        }
        if (!group->symbol_size)
          continue;
        transport_path_mask_t paths = transport_publication_geometry_paths(
            conn, &group->route_policy, importance, false,
            QLINQ_WIRE_FEC_HEADER_SIZE + group->symbol_size, geometry);
        if (transport_path_mask_empty(&paths))
          return false;
      }
    }
  }
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (!profile.reliable && t->is_server && t->flexicast_enabled &&
      (!fc || !fc->track_ready(t, track_id)))
    return false;

  size_t active_count = transport_connection_count(t);
  if (active_count == 0)
    return true; /* no peers means data is dropped anyway, so it's "ready" */

  bool matched_subscription = false;
  bool mismatched_subscription = false;
  for (size_t c = 0; c < active_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;

    if (!t->is_server && (!conn->authenticated || !conn->protocol_ready))
      return false;
    const track_subscription_t *subscription =
        transport_subscriptions_find_const(&conn->send_subscriptions, track_id);
    if (subscription && subscription->track_id.flags != track_id->flags) {
      mismatched_subscription = true;
      continue;
    }
    if (!transport_publish_recipient_eligible(t, conn, track_id))
      continue;
    matched_subscription = true;

    if (!profile.reliable && conn->deferred_repair_count != 0 &&
        (!profile.route_policy.enabled ||
         (t->socket_count <= 1 && !quicly_is_multipath(conn->quic))))
      return false;
    if (profile.reliable) {
      quicly_stream_t *stream = subscription ? subscription->stream : NULL;
      if (stream) {
        const transport_stream_ctx_t *ctx = stream->data;
        if (ctx && ctx->route_policy_set &&
            !qlinq_route_policy_equal(&ctx->route_policy,
                                      &profile.route_policy) &&
            (ctx->retained_frame_bytes != 0 ||
             ctx->streambuf.egress.vecs.size != 0))
          return false;
        if (!transport_stream_can_accept(
                stream,
                QLINQ_WIRE_STREAM_PREFACE_MAX_SIZE +
                    QLINQ_WIRE_RELIABLE_RECORD_HEADER_MAX_SIZE,
                true))
          return false;
      }
    } else {
      if (transport_conn_control_pending(conn))
        return false;
      uint8_t importance = transport_classify_object_importance(
          track_id, false, 0, profile.checkpoint_recovery, 0, NULL);
      transport_path_mask_t paths = transport_publication_geometry_paths(
          conn, &profile.route_policy, importance, false,
          QLINQ_WIRE_FEC_HEADER_SIZE + 1, geometry);
      if (subscription &&
          subscription->scheduler_defer_until_ns > readiness_now)
        return false;
      if (conn->admission_retry_at_ns > readiness_now &&
          transport_path_mask_has_multiple(&paths))
        return false;
      bool ready = false;
      for (size_t p = transport_path_mask_next(&paths, 0); p != SIZE_MAX;
           p = transport_path_mask_next(&paths, p + 1)) {
        const quicly_path_stats_t *stats = &geometry[p].stats;
        const transport_egress_t *egress =
            &t->sockets[geometry[p].physical].egress;
        size_t capacity = quicly_get_max_datagram_frames_path(conn->quic, p);
        if (egress->count < egress->capacity * 3U / 4U &&
            egress->bytes < egress->max_bytes * 3U / 4U &&
            transport_conn_queued_ahead_for_class(conn, p, importance) <
                capacity - capacity / 4 &&
            stats->cwnd != 0 && stats->bytes_in_flight / 2 < stats->cwnd) {
          ready = true;
          break;
        }
      }
      if (!ready)
        return false;
    }
  }

  return !(mismatched_subscription && !matched_subscription);
}

int64_t transport_get_first_timeout(transport_t *t) {
  if (!transport_owner_ok(t))
    return INT64_MAX;
  if (t->send_backlog)
    return 0;

  if (transport_drive_input_pending(t))
    return 0;

  int64_t first_timeout = t->aggregate_nack_retry_at_ms > 0
                              ? t->aggregate_nack_retry_at_ms
                              : INT64_MAX;
  size_t active_conns = transport_connection_count(t);
  bool needs_measurement_tick = false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    const transport_pending_group_t *group = &t->pending_groups[b];
    if (!group->size)
      continue;
    /* seal a new row on the next service turn when open-block emission is
     * active for this group */
    if (!group->pending && !group->retiring &&
        group->sealed_symbols < group->symbol_count &&
        !transport_publish_group_defers_open_emit(t, group))
      return 0;
    needs_measurement_tick = true;
  }
  for (size_t f = 0; f < transport_fec_track_scan_limit(t); f++) {
    const transport_fec_track_state_t *track = &t->fec_tracks[f];
    if (!track->active || track->pending_frontier_count == 0)
      continue;
    if (transport_publish_frontier_ready(t, track))
      return 0;
    needs_measurement_tick = true;
  }
  uint64_t egress_now = transport_now_ns(t);
  int64_t egress_timer_now = transport_now_ms(t);
  for (size_t p = 0; p < t->socket_count; p++) {
    transport_egress_t *egress = &t->sockets[p].egress;
    if (!egress->count)
      continue;
    needs_measurement_tick = true;
    if (egress->earliest_cutoff_ns) {
      int64_t due =
          (int64_t)((egress->earliest_cutoff_ns - 1U) / UINT64_C(1000000) + 1U);
      if (due < first_timeout)
        first_timeout = due;
    }
    uint64_t next_rate_ns = transport_egress_next_send_ns(egress, egress_now);
    if (next_rate_ns > egress_now) {
      uint64_t delta = next_rate_ns - egress_now;
      uint64_t delay_ms = delta / 1000000U + (delta % 1000000U != 0);
      int64_t due = delay_ms > (uint64_t)(INT64_MAX - egress_timer_now)
                        ? INT64_MAX
                        : egress_timer_now + (int64_t)delay_ms;
      if (due < first_timeout)
        first_timeout = due;
    }
  }
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic)
      continue;
    int64_t quic_deadline = quicly_get_first_timeout(conn->quic);
    if (conn->rate_retry_at_ns > egress_now &&
        quic_deadline <= egress_timer_now) {
      uint64_t delta = conn->rate_retry_at_ns - egress_now;
      uint64_t delay_ms = delta / 1000000U + (delta % 1000000U != 0);
      int64_t floor_ms = delay_ms > (uint64_t)(INT64_MAX - egress_timer_now)
                             ? INT64_MAX
                             : egress_timer_now + (int64_t)delay_ms;
      if (quic_deadline < floor_ms)
        quic_deadline = floor_ms;
    }
    if (quic_deadline < first_timeout)
      first_timeout = quic_deadline;
    if (quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    if (t->protocol_ops && t->protocol_ops->connection_deadline) {
      int64_t due = t->protocol_ops->connection_deadline(conn);
      if (due < first_timeout)
        first_timeout = due;
    }
    if (!conn->quic_ready || conn->admission_retry_at_ns != 0 ||
        conn->deferred_repair_count != 0 ||
        quicly_has_datagram_frames(conn->quic))
      needs_measurement_tick = true;
    for (size_t path = transport_path_mask_next(&conn->scheduler_paths, 0);
         !needs_measurement_tick && path != SIZE_MAX;
         path = transport_path_mask_next(&conn->scheduler_paths, path + 1U)) {
      size_t physical = conn->scheduler_sockets[path];
      const transport_conn_path_t *slot =
          physical < t->socket_count
              ? transport_conn_slot_for_native(conn, physical, path)
              : NULL;
      if (slot && !slot->state_overridden && !slot->state.initialized) {
        needs_measurement_tick = true;
        break;
      }
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(conn->quic, path, &stats) == 0 &&
          stats.bytes_in_flight != 0) {
        needs_measurement_tick = true;
        break;
      }
    }
    uint64_t retry_ns = conn->admission_retry_at_ns;
    if (retry_ns && retry_ns <= egress_now)
      conn->admission_retry_at_ns = 0;
    if (t->has_scheduler_ops) {
      for (size_t si = 0; si < conn->send_subscriptions.capacity; si++) {
        track_subscription_t *sub = &conn->send_subscriptions.entries[si];
        if (!sub->active || !sub->scheduler_defer_until_ns)
          continue;
        if (!retry_ns || sub->scheduler_defer_until_ns < retry_ns)
          retry_ns = sub->scheduler_defer_until_ns;
        if (sub->scheduler_defer_until_ns <= egress_now)
          sub->scheduler_defer_until_ns = 0;
      }
    }
    if (retry_ns) {
      int64_t due;
      if (retry_ns <= egress_now) {
        due = (int64_t)(egress_now / 1000000U);
      } else {
        uint64_t due_ms = retry_ns / 1000000U + (retry_ns % 1000000U != 0);
        due = due_ms > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)due_ms;
      }
      if (due < first_timeout)
        first_timeout = due;
    }
    if (conn->scheduler_retry_pending &&
        conn->scheduler_retry_at_ms != INT64_MAX) {
      if (conn->scheduler_retry_at_ms <= egress_timer_now) {
        conn->scheduler_retry_pending = false;
        conn->scheduler_retry_at_ms = 0;
        if (egress_timer_now < first_timeout)
          first_timeout = egress_timer_now;
      } else if (conn->scheduler_retry_at_ms < first_timeout) {
        first_timeout = conn->scheduler_retry_at_ms;
      }
    }
    int64_t recovery_at =
        transport_recovery_deadline_at(conn, egress_now, egress_timer_now);
    if (recovery_at < first_timeout)
      first_timeout = recovery_at;
    int64_t probe_at = transport_probe_deadline(conn, egress_timer_now);
    if (probe_at < first_timeout)
      first_timeout = probe_at;
  }

  if (active_conns != 0 && needs_measurement_tick &&
      t->last_pathflow_update <= INT64_MAX - QLINQ_PATHFLOW_UPDATE_MS &&
      (int64_t)t->last_pathflow_update + QLINQ_PATHFLOW_UPDATE_MS <
          first_timeout)
    first_timeout = (int64_t)t->last_pathflow_update + QLINQ_PATHFLOW_UPDATE_MS;
  int64_t group_at = tq_group_flush_deadline(t);
  if (group_at < first_timeout)
    first_timeout = group_at;
  int64_t frontier_at = transport_publish_idle_frontier_deadline(t);
  if (frontier_at < first_timeout)
    first_timeout = frontier_at;

  if (!t->is_server && !t->client_conn && t->reconnect_enabled &&
      !t->shutting_down && t->reconnect_at_ms < first_timeout)
    first_timeout = t->reconnect_at_ms;
  if (!t->is_server && t->client_conn && t->client_conn->quic_ready) {
    for (size_t i = 0; i < t->socket_count; i++) {
      if (t->sockets[i].open_pending &&
          t->sockets[i].open_retry_at_ms <= (uint64_t)INT64_MAX &&
          (int64_t)t->sockets[i].open_retry_at_ms < first_timeout) {
        if (!transport_handshake_confirmed(t->client_conn))
          break;
        first_timeout = (int64_t)t->sockets[i].open_retry_at_ms;
      }
    }
  }

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc) {
    int64_t flexicast_timeout = fc->get_first_timeout(t);
    if (flexicast_timeout < first_timeout)
      first_timeout = flexicast_timeout;
  }

  return first_timeout;
}

bool transport_get_track_stats(transport_t *t, const moq_track_id_t *track,
                               transport_track_stats_t *stats) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track) || !stats)
    return false;
  *stats = (transport_track_stats_t){0};
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->authenticated && conn->quic &&
        quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
      if (t->protocol_ops && t->protocol_ops->count_track_subscribers) {
        stats->subscribers +=
            t->protocol_ops->count_track_subscribers(t, conn, track);
      } else {
        const track_subscription_t *sub = transport_subscriptions_find_const(
            &conn->send_subscriptions, track);
        if (sub && sub->track_id.flags == track->flags)
          stats->subscribers++;
      }
    }
  }
  return true;
}

bool transport_set_repair_policy(transport_t *t,
                                 const qlinq_repair_policy_t *policy) {
  if (!transport_owner_ok(t) || !policy)
    return false;
  qlinq_effective_repair_policy_t resolved;
  if (!qlinq_repair_policy_resolve(policy, NULL, &resolved, NULL, 0))
    return false;
  qlinq_effective_repair_policy_t
      track_resolved[TRANSPORT_TRACK_DIRECTIONS]
                    [TRANSPORT_HARD_MAX_SUBSCRIPTIONS];
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      const transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->repair_active &&
          !qlinq_repair_policy_resolve(policy, &entry->config,
                                       &track_resolved[direction][i], NULL, 0))
        return false;
    }
  }
  t->repair_policy_config = *policy;
  t->repair_policy = resolved;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->repair_active)
        entry->effective = track_resolved[direction][i];
    }
  }
  return true;
}

static transport_track_policy_t *
find_track_policy_slot(const transport_t *t, const moq_track_id_t *track_id,
                       size_t direction) {
  if (t->track_policy_count[direction] == 0)
    return NULL;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    transport_track_policy_t *entry =
        (transport_track_policy_t *)&t->track_policies[direction][i];
    if (entry->active && transport_track_id_equal(&entry->track_id, track_id))
      return entry;
  }
  return NULL;
}

static void activate_track_policy_slot(transport_t *t, size_t direction,
                                       transport_track_policy_t *slot) {
  if (!slot->active) {
    slot->active = true;
    t->track_policy_count[direction]++;
  }
}

static void release_track_policy_slot(transport_t *t, size_t direction,
                                      transport_track_policy_t *slot) {
  if (slot->active && t->track_policy_count[direction] > 0)
    t->track_policy_count[direction]--;
  memset(slot, 0, sizeof(*slot));
}

static bool reserve_track_policy_slots(
    transport_t *t, const moq_track_id_t *track_id, unsigned directions,
    bool allocate,
    transport_track_policy_t *slots[TRANSPORT_TRACK_DIRECTIONS]) {
  memset(slots, 0, TRANSPORT_TRACK_DIRECTIONS * sizeof(*slots));
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    if (!(directions & (1U << direction)))
      continue;
    transport_track_policy_t *available = NULL;
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active &&
          transport_track_id_equal(&entry->track_id, track_id)) {
        slots[direction] = entry;
        break;
      }
      if (!entry->active && !available)
        available = entry;
    }
    if (allocate && !slots[direction]) {
      if (!available)
        return false;
      slots[direction] = available;
    }
  }
  return true;
}

static void clear_track_repair_slot(transport_t *t, size_t direction,
                                    transport_track_policy_t *slot) {
  slot->config = (qlinq_repair_policy_t){0};
  slot->effective = (qlinq_effective_repair_policy_t){0};
  slot->repair_active = false;
  if (!slot->route_active && !slot->group_active)
    release_track_policy_slot(t, direction, slot);
}

static void clear_track_route_slot(transport_t *t, size_t direction,
                                   transport_track_policy_t *slot) {
  slot->route_config = (qlinq_route_policy_t){0};
  slot->route_effective = (qlinq_route_policy_t){0};
  slot->route_active = false;
  if (!slot->repair_active && !slot->group_active)
    release_track_policy_slot(t, direction, slot);
}

static void clear_track_group_slot(transport_t *t, size_t direction,
                                   transport_track_policy_t *slot) {
  slot->group_config = (qlinq_group_policy_t){0};
  slot->group_effective = (qlinq_effective_group_policy_t){0};
  slot->group_active = false;
  if (!slot->repair_active && !slot->route_active)
    release_track_policy_slot(t, direction, slot);
}

static bool set_track_repair_policy(transport_t *t,
                                    const moq_track_id_t *track_id,
                                    const qlinq_repair_policy_t *policy,
                                    unsigned directions) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) || !policy)
    return false;
  transport_track_profile_t base_profile = transport_track_profile(track_id);
  if (policy->present != 0 &&
      (base_profile.reliable ||
       !(base_profile.fec_enabled || base_profile.fec_rateless)))
    return false;
  qlinq_effective_repair_policy_t effective;
  if (!qlinq_repair_policy_resolve(&t->repair_policy_config, policy, &effective,
                                   NULL, 0))
    return false;

  /* reserve both slots before updating either direction; zero removes state */
  transport_track_policy_t *slots[TRANSPORT_TRACK_DIRECTIONS];
  if (!reserve_track_policy_slots(t, track_id, directions, policy->present != 0,
                                  slots))
    return false;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    transport_track_policy_t *slot = slots[direction];
    if (!slot)
      continue;
    if (policy->present == 0) {
      clear_track_repair_slot(t, direction, slot);
    } else {
      slot->track_id = *track_id;
      slot->config = *policy;
      slot->effective = effective;
      slot->repair_active = true;
      activate_track_policy_slot(t, direction, slot);
    }
  }
  return true;
}

bool transport_set_track_repair_policy(transport_t *t,
                                       const moq_track_id_t *track_id,
                                       const qlinq_repair_policy_t *policy) {
  return set_track_repair_policy(t, track_id, policy,
                                 (1U << TRANSPORT_TRACK_DIRECTIONS) - 1U);
}

bool transport_set_directional_track_repair_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_repair_policy_t *policy,
    transport_track_direction_t direction) {
  if ((unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  return set_track_repair_policy(t, track_id, policy, 1U << direction);
}

void transport_clear_directional_track_repair_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return;
  transport_track_policy_t *entry =
      find_track_policy_slot(t, track_id, direction);
  if (!entry)
    return;
  clear_track_repair_slot(t, direction, entry);
}

bool transport_set_route_policy(transport_t *t,
                                const qlinq_route_policy_t *policy) {
  if (!transport_owner_ok(t) || !policy || !qlinq_route_policy_valid(policy) ||
      (policy->enabled &&
       (t->flexicast_enabled || !t->drive_host.supports_egress_confinement)))
    return false;
  t->route_policy = *policy;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->route_active)
        qlinq_route_policy_resolve(&t->route_policy, &entry->route_config,
                                   &entry->route_effective);
    }
  }
  tq_wake_deferred_schedulers_on_state_change(t);
  return true;
}

bool transport_get_route_policy(const transport_t *t,
                                qlinq_route_policy_t *policy) {
  if (!t || !transport_owner_ok((transport_t *)t) || !policy)
    return false;
  *policy = t->route_policy;
  return true;
}

static bool set_track_route_policy(transport_t *t,
                                   const moq_track_id_t *track_id,
                                   const qlinq_route_policy_t *policy,
                                   unsigned directions) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      !policy || !qlinq_route_policy_valid(policy) ||
      (policy->enabled &&
       (t->flexicast_enabled || !t->drive_host.supports_egress_confinement)))
    return false;
  bool has_override = policy->enabled || policy->tag != 0;
  qlinq_route_policy_t effective;
  qlinq_route_policy_resolve(&t->route_policy, policy, &effective);

  transport_track_policy_t *slots[TRANSPORT_TRACK_DIRECTIONS];
  if (!reserve_track_policy_slots(t, track_id, directions, has_override, slots))
    return false;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    transport_track_policy_t *slot = slots[direction];
    if (!slot)
      continue;
    if (!has_override) {
      clear_track_route_slot(t, direction, slot);
    } else {
      slot->track_id = *track_id;
      slot->route_config = *policy;
      slot->route_effective = effective;
      slot->route_active = true;
      activate_track_policy_slot(t, direction, slot);
    }
  }
  tq_wake_deferred_schedulers_on_state_change(t);
  return true;
}

bool transport_set_track_route_policy(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      const qlinq_route_policy_t *policy) {
  return set_track_route_policy(t, track_id, policy,
                                (1U << TRANSPORT_TRACK_DIRECTIONS) - 1U);
}

bool transport_set_directional_track_route_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_route_policy_t *policy, transport_track_direction_t direction) {
  if ((unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  return set_track_route_policy(t, track_id, policy, 1U << direction);
}

void transport_clear_directional_track_route_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return;
  transport_track_policy_t *entry =
      find_track_policy_slot(t, track_id, direction);
  if (!entry)
    return;
  clear_track_route_slot(t, direction, entry);
  tq_wake_deferred_schedulers_on_state_change(t);
}

static transport_track_profile_t
get_directional_track_profile(const transport_t *t,
                              const moq_track_id_t *track_id,
                              transport_track_direction_t direction) {
  if (!t || !track_id)
    return transport_track_profile(track_id);
  const qlinq_effective_repair_policy_t *repair = &t->repair_policy;
  qlinq_route_policy_t route = t->route_policy;
  const transport_track_policy_t *entry =
      find_track_policy_slot(t, track_id, direction);
  if (entry) {
    if (entry->repair_active)
      repair = &entry->effective;
    if (entry->route_active)
      route = entry->route_effective;
  }
  transport_track_profile_t profile =
      transport_track_profile_resolve(track_id, repair);
  profile.route_policy = route;
  return profile;
}

bool transport_get_directional_track_route_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_route_policy_t *effective, transport_track_direction_t direction) {
  if (!t || !transport_owner_ok((transport_t *)t) ||
      !transport_track_id_valid(track_id) || !effective ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  *effective =
      get_directional_track_profile(t, track_id, direction).route_policy;
  return true;
}

bool transport_get_track_route_policy(const transport_t *t,
                                      const moq_track_id_t *track_id,
                                      qlinq_route_policy_t *effective) {
  return transport_get_directional_track_route_policy(t, track_id, effective,
                                                      TRANSPORT_TRACK_SEND);
}

bool transport_get_directional_track_repair_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_repair_policy_t *effective,
    transport_track_direction_t direction) {
  if (!t || !transport_owner_ok((transport_t *)t) ||
      !transport_track_id_valid(track_id) || !effective ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  *effective = get_directional_track_profile(t, track_id, direction).policy;
  return true;
}

bool transport_get_track_repair_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_repair_policy_t *effective) {
  return transport_get_directional_track_repair_policy(t, track_id, effective,
                                                       TRANSPORT_TRACK_SEND);
}

transport_track_profile_t
transport_get_track_profile(const transport_t *t,
                            const moq_track_id_t *track_id) {
  return get_directional_track_profile(t, track_id, TRANSPORT_TRACK_SEND);
}

transport_track_profile_t
transport_get_receive_track_profile(const transport_t *t,
                                    const moq_track_id_t *track_id) {
  return get_directional_track_profile(t, track_id, TRANSPORT_TRACK_RECEIVE);
}

bool transport_group_policy_allowed_for_direction(
    const qlinq_group_policy_t *policy, transport_track_direction_t direction) {
  if (!policy || policy->present == 0)
    return true;
  if (policy->present & QLINQ_GROUP_ENDPOINT_ONLY_FIELDS)
    return false;
  uint32_t allowed = direction == TRANSPORT_TRACK_SEND
                         ? QLINQ_GROUP_PUBLISH_STREAM_FIELDS
                         : QLINQ_GROUP_SUBSCRIBE_STREAM_FIELDS;
  return (policy->present & ~allowed) == 0;
}

static void sync_transport_group_fields(transport_t *t) {
  t->group_policy.enabled =
      t->flexicast_enabled && t->group_policy.mode == QLINQ_GROUP_MODE_ALLOW;
  t->flexicast_cc_startup_rate = t->group_policy.startup_rate_bytes_per_second;
  t->flexicast_cc_minimum_rate = t->group_policy.minimum_rate_bytes_per_second;
  t->flexicast_cc_maximum_rate = t->group_policy.maximum_rate_bytes_per_second;
  t->flexicast_cc_aggregate_rate_limit =
      t->group_policy.aggregate_rate_bytes_per_second;
  t->flexicast_cc_feedback_timeout_ms = t->group_policy.feedback_timeout_ms;
}

static void notify_flexicast_policy_updated(transport_t *t,
                                            const moq_track_id_t *track_id) {
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && fc && fc->on_policy_updated)
    fc->on_policy_updated(t, track_id);
}

bool transport_set_group_policy(transport_t *t,
                                const qlinq_group_policy_t *policy) {
  if (!transport_owner_ok(t) || !policy)
    return false;
  qlinq_group_policy_t merged =
      transport_merge_group_policy(&t->group_policy_legacy, policy);
  qlinq_effective_group_policy_t resolved;
  if (!transport_resolve_group_policy(&merged, NULL, &resolved, NULL, 0))
    return false;
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      const transport_track_policy_t *entry = &t->track_policies[direction][i];
      qlinq_effective_group_policy_t check;
      if (entry->active && entry->group_active &&
          !transport_resolve_group_policy(&merged, &entry->group_config, &check,
                                          NULL, 0))
        return false;
    }
  }
  t->group_policy_configured = *policy;
  t->group_policy_config = merged;
  t->group_policy = resolved;
  sync_transport_group_fields(t);
  for (size_t direction = 0; direction < TRANSPORT_TRACK_DIRECTIONS;
       direction++) {
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
      transport_track_policy_t *entry = &t->track_policies[direction][i];
      if (entry->active && entry->group_active) {
        (void)transport_resolve_group_policy(&merged, &entry->group_config,
                                             &entry->group_effective, NULL, 0);
        entry->group_effective.enabled =
            t->flexicast_enabled &&
            entry->group_effective.mode == QLINQ_GROUP_MODE_ALLOW;
      }
    }
  }
  notify_flexicast_policy_updated(t, NULL);
  return true;
}

bool transport_get_group_policy(const transport_t *t,
                                qlinq_group_policy_t *policy) {
  if (!t || !transport_owner_ok((transport_t *)t) || !policy)
    return false;
  *policy = t->group_policy_configured;
  return true;
}

bool transport_set_directional_track_group_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_group_policy_t *policy, transport_track_direction_t direction) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      !policy || (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  if (policy->present != 0 &&
      (transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_RELIABLE ||
       !transport_group_policy_allowed_for_direction(policy, direction)))
    return false;
  qlinq_effective_group_policy_t effective;
  if (!transport_resolve_group_policy(&t->group_policy_config, policy,
                                      &effective, NULL, 0))
    return false;
  effective.enabled =
      t->flexicast_enabled && effective.mode == QLINQ_GROUP_MODE_ALLOW;

  transport_track_policy_t *slots[TRANSPORT_TRACK_DIRECTIONS];
  if (!reserve_track_policy_slots(t, track_id, 1U << direction,
                                  policy->present != 0, slots))
    return false;
  transport_track_policy_t *slot = slots[direction];
  if (slot) {
    if (policy->present == 0) {
      clear_track_group_slot(t, direction, slot);
    } else {
      slot->track_id = *track_id;
      slot->group_config = *policy;
      slot->group_effective = effective;
      slot->group_active = true;
      activate_track_policy_slot(t, direction, slot);
    }
  }
  notify_flexicast_policy_updated(t, track_id);
  return true;
}

void transport_clear_directional_track_group_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction) {
  if (!transport_owner_ok(t) || !transport_track_id_valid(track_id) ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return;
  transport_track_policy_t *entry =
      find_track_policy_slot(t, track_id, direction);
  if (!entry || !entry->group_active)
    return;
  clear_track_group_slot(t, direction, entry);
  notify_flexicast_policy_updated(t, track_id);
}

bool transport_set_track_group_policy(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      const qlinq_group_policy_t *policy) {
  return transport_set_directional_track_group_policy(t, track_id, policy,
                                                      TRANSPORT_TRACK_SEND);
}

qlinq_effective_group_policy_t transport_effective_group_policy_for_track(
    const transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction) {
  qlinq_effective_group_policy_t effective = {0};
  if (!t)
    return effective;
  effective = t->group_policy;
  if (track_id && (unsigned)direction < TRANSPORT_TRACK_DIRECTIONS) {
    const transport_track_policy_t *entry =
        find_track_policy_slot(t, track_id, direction);
    if (entry && entry->group_active)
      effective = entry->group_effective;
  }
  if (track_id &&
      transport_track_delivery(track_id->flags) == QLINQ_DELIVERY_RELIABLE)
    effective.enabled = false;
  else
    effective.enabled =
        t->flexicast_enabled && effective.mode == QLINQ_GROUP_MODE_ALLOW;
  return effective;
}

bool transport_get_directional_track_group_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_group_policy_t *effective,
    transport_track_direction_t direction) {
  if (!t || !transport_owner_ok((transport_t *)t) ||
      !transport_track_id_valid(track_id) || !effective ||
      (unsigned)direction >= TRANSPORT_TRACK_DIRECTIONS)
    return false;
  *effective =
      transport_effective_group_policy_for_track(t, track_id, direction);
  return true;
}

bool transport_get_track_group_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_group_policy_t *effective) {
  return transport_get_directional_track_group_policy(t, track_id, effective,
                                                      TRANSPORT_TRACK_SEND);
}
