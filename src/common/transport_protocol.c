#include "transport_internal.h"
#include "transport_recovery.h"

#include "fec.h"
#include "transport_policy_scheduler.h"
#include "transport_publish.h"
#include "transport_repair.h"
#include "transport_scheduler.h"
#include "transport_stream.h"
#include "transport_tracks.h"
#include "transport_tls.h"
#include "transport_wire.h"

#include "quicly/sendstate.h"
#include "quicly/streambuf.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t conn_rx_ingress_quic_path(const transport_conn_t *tconn) {
  if (!tconn || !tconn->quic || !tconn->active_rx_valid)
    return SIZE_MAX;
  if (tconn->active_rx_quic_path < TRANSPORT_MAX_QUIC_PATHS)
    return tconn->active_rx_quic_path;
  if (tconn->active_rx_local && tconn->active_rx_remote)
    return transport_path_find_by_addresses(tconn->quic, tconn->active_rx_local,
                                            tconn->active_rx_remote);
  return SIZE_MAX;
}

static void conn_rx_rtt_metrics_us(const transport_conn_t *tconn,
                                   size_t rx_quic_path, uint64_t *out_min_us,
                                   uint64_t *out_smooth_us) {
  uint64_t best_min = UINT64_MAX;
  uint64_t best_smooth = UINT64_MAX;
  uint64_t now_ns =
      (tconn && tconn->transport) ? transport_now_ns(tconn->transport) : 0U;
  if (tconn && tconn->quic) {
    if (rx_quic_path < TRANSPORT_MAX_QUIC_PATHS) {
      quicly_path_stats_t ws;
      if (quicly_get_path_stats(tconn->quic, rx_quic_path, &ws) == 0 &&
          !ws.abandoned) {
        uint64_t m = transport_path_min_rtt_us(&ws);
        uint64_t s = transport_effective_rx_true_rtt_us(
            &tconn->rx_telemetry[rx_quic_path], now_ns, &ws);
        if (m > 0)
          best_min = m;
        if (s > 0)
          best_smooth = s;
      }
    }
    if (best_min == UINT64_MAX || best_smooth == UINT64_MAX) {
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        quicly_path_stats_t ps;
        if (!quicly_is_path_available(tconn->quic, p) ||
            quicly_get_path_stats(tconn->quic, p, &ps) != 0)
          continue;
        uint64_t m = transport_path_min_rtt_us(&ps);
        uint64_t s = p < TRANSPORT_MAX_QUIC_PATHS
                         ? transport_effective_rx_true_rtt_us(
                               &tconn->rx_telemetry[p], now_ns, &ps)
                         : transport_path_smoothed_rtt_us(&ps);
        if (m > 0 && m < best_min)
          best_min = m;
        if (s > 0 && s < best_smooth)
          best_smooth = s;
      }
    }
  }
  if (out_min_us)
    *out_min_us = best_min == UINT64_MAX ? 0U : best_min;
  if (out_smooth_us)
    *out_smooth_us = best_smooth == UINT64_MAX ? 0U : best_smooth;
}

static uint64_t conn_rx_rtt_inflation_ns(const transport_conn_t *tconn,
                                         size_t rx_quic_path) {
  if (!tconn || !tconn->quic)
    return 0;
  if (rx_quic_path < TRANSPORT_MAX_QUIC_PATHS) {
    quicly_path_stats_t ws;
    if (quicly_get_path_stats(tconn->quic, rx_quic_path, &ws) == 0 &&
        !ws.abandoned)
      return transport_path_rtt_inflation_ns(&ws);
  }
  uint64_t best = UINT64_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    quicly_path_stats_t ps;
    if (!quicly_is_path_available(tconn->quic, p) ||
        quicly_get_path_stats(tconn->quic, p, &ps) != 0)
      continue;
    if (transport_path_min_rtt_us(&ps) == 0)
      continue;
    uint64_t inf = transport_path_rtt_inflation_ns(&ps);
    if (inf < best)
      best = inf;
  }
  return best == UINT64_MAX ? 0U : best;
}

static bool receive_block_frontier(transport_t *t, transport_conn_t *conn,
                                   ptls_iovec_t input);

static uint32_t local_capabilities(const transport_t *t) {
  uint32_t capabilities =
      QLINQ_WIRE_CAP_RELIABLE | QLINQ_WIRE_CAP_DATAGRAM |
      QLINQ_WIRE_CAP_FEC_REED_SOLOMON | QLINQ_WIRE_CAP_FEC_RATELESS |
      QLINQ_WIRE_CAP_MULTIPATH | QLINQ_WIRE_CAP_AUTHENTICATION |
      QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS | QLINQ_WIRE_CAP_RATELESS_REPAIR |
      QLINQ_WIRE_CAP_RECOVERY_RETIREMENT | QLINQ_WIRE_CAP_BLOCK_FRONTIER |
      QLINQ_WIRE_CAP_TRIMMED_PARITY | QLINQ_WIRE_CAP_COMPACT_FEC;
  if (t->flexicast_enabled)
    capabilities |= QLINQ_WIRE_CAP_FLEXICAST_DATAGRAM;
  return capabilities;
}

bool transport_protocol_send_hello(transport_conn_t *conn) {
  if (!transport_tls_application_allowed(conn))
    return false;
  if (!conn || conn->hello_sent || !conn->stream ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return conn && conn->hello_sent;
  transport_t *t = conn->transport;
  size_t datagram_size = t->limits.max_udp_payload_bytes;
  if (datagram_size > UINT16_MAX)
    datagram_size = UINT16_MAX;
  qlinq_wire_hello_t hello = {
      .role = t->is_server ? QLINQ_WIRE_ROLE_SERVER : QLINQ_WIRE_ROLE_CLIENT,
      .max_paths = (uint16_t)t->socket_count,
      .capabilities = local_capabilities(t),
      .max_reliable_object_size = (uint32_t)t->limits.max_reliable_record_bytes,
      .max_fec_object_size = (uint32_t)t->limits.max_fec_record_bytes,
      .max_subscriptions = (uint16_t)t->limits.max_subscriptions_per_peer,
      .max_datagram_size = (uint16_t)datagram_size};
  uint8_t payload[QLINQ_WIRE_HELLO_SIZE];
  if (qlinq_wire_encode_hello(payload, sizeof(payload), &hello) !=
          QLINQ_WIRE_OK ||
      !transport_stream_write_frame(conn->stream, QLINQ_WIRE_HELLO, payload,
                                    sizeof(payload)))
    return false;
  conn->hello_sent = true;
  return true;
}

void transport_protocol_maybe_emit_connected(transport_conn_t *conn) {
  if (!conn || conn->connected_emitted || !conn->quic_ready ||
      !conn->protocol_ready || !transport_tls_application_allowed(conn))
    return;
  conn->connected_emitted = true;
  transport_t *t = conn->transport;
  t->stats.protocol_handshakes_completed++;
  if (t->reconnect_in_progress) {
    t->stats.ep.reconnect_succeeded++;
    t->reconnect_in_progress = false;
    t->reconnect_current_delay_ms = t->reconnect_initial_delay_ms;
    transport_log(t, QLINQ_LOG_INFO, "connection", conn->id, SIZE_MAX,
                  "reconnect completed");
  }
  transport_event_t event = {.type = TRANSPORT_EVENT_CONNECTED, .conn = conn};
  transport_emit_event(t, &event);
}

static bool receive_hello(transport_conn_t *conn, const uint8_t *payload,
                          size_t payload_len) {
  if (!conn || conn->hello_received)
    return false;
  qlinq_wire_hello_t hello;
  if (qlinq_wire_decode_hello(payload, payload_len, &hello) != QLINQ_WIRE_OK)
    return false;
  transport_t *t = conn->transport;
  uint8_t expected_role =
      t->is_server ? QLINQ_WIRE_ROLE_CLIENT : QLINQ_WIRE_ROLE_SERVER;
  uint32_t required = QLINQ_WIRE_CAP_RELIABLE | QLINQ_WIRE_CAP_DATAGRAM |
                      QLINQ_WIRE_CAP_BLOCK_FRONTIER;
  if (hello.role != expected_role ||
      (hello.capabilities & required) != required)
    return false;

  conn->peer_capabilities = hello.capabilities;
  conn->negotiated_limits = t->limits;
  if (conn->negotiated_limits.max_reliable_record_bytes >
      hello.max_reliable_object_size)
    conn->negotiated_limits.max_reliable_record_bytes =
        hello.max_reliable_object_size;
  if (conn->negotiated_limits.max_fec_record_bytes > hello.max_fec_object_size)
    conn->negotiated_limits.max_fec_record_bytes = hello.max_fec_object_size;
  if (conn->negotiated_limits.max_subscriptions_per_peer >
      hello.max_subscriptions)
    conn->negotiated_limits.max_subscriptions_per_peer =
        hello.max_subscriptions;
  if (conn->negotiated_limits.max_udp_payload_bytes > hello.max_datagram_size)
    conn->negotiated_limits.max_udp_payload_bytes = hello.max_datagram_size;
  /* Older peers advertised this ceiling only in HELLO. Keep native probes
   * and packets inside that bound without rewriting their QUIC parameters. */
  if (quicly_set_max_udp_payload_size(
          conn->quic,
          (uint16_t)conn->negotiated_limits.max_udp_payload_bytes) != 0)
    return false;
  conn->hello_received = true;
  if (!transport_protocol_send_hello(conn))
    return false;
  conn->protocol_ready = true;
  transport_protocol_maybe_emit_connected(conn);
  return true;
}

static bool close_protocol_error(transport_conn_t *conn, const char *reason) {
  conn->transport->stats.ep.protocol_errors++;
  quicly_close(conn->quic, TRANSPORT_APP_ERROR_PROTOCOL, reason);
  return false;
}

static void close_wire_error(transport_conn_t *conn,
                             qlinq_wire_result_t result) {
  const char *reason = result == QLINQ_WIRE_UNSUPPORTED_VERSION
                           ? "protocol version mismatch"
                           : "protocol error: malformed frame";
  (void)close_protocol_error(conn, reason);
}

static bool repair_request_allowed(transport_conn_t *conn) {
  int64_t now = transport_now_ms(conn->transport);
  conn->transport->stats.ep.repair_requests_received++;
  size_t limit = transport_effective_repair_limit(conn->transport, conn,
                                                  QLINQ_LIMITER_PEER_REPAIR);
  if (!transport_repair_limiter_take(&conn->repair_request_limiter, limit,
                                     now)) {
    conn->transport->stats.ep.repair_requests_throttled++;
    return false;
  }
  return true;
}

static bool receive_track_command(transport_t *t, transport_conn_t *conn,
                                  uint8_t type, ptls_iovec_t input) {
  qlinq_wire_track_t wire_track;
  if (qlinq_wire_decode_track(input.base, input.len, &wire_track) !=
      QLINQ_WIRE_OK) {
    return close_protocol_error(conn, "protocol error: invalid track");
  }

  if (!conn->authenticated) {
    quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                 "unauthorized");
    return false;
  }

  uint8_t alias = wire_track.alias;
  uint8_t track_type = wire_track.track_type;
  uint8_t flags = wire_track.flags;
  if (!transport_track_type_valid(track_type) ||
      (flags & ~(MOQ_TRACK_FLAG_RELIABLE | MOQ_TRACK_FLAG_FEC_ENABLED |
                 MOQ_TRACK_FLAG_FEC_RATELESS)) != 0) {
    return close_protocol_error(conn, "protocol error: invalid track");
  }

  moq_track_id_t parsed_track = {.type = (moq_track_type_t)track_type,
                                 .flags = flags};
  strcpy(parsed_track.name, wire_track.name);

  if (type == QLINQ_WIRE_SUBSCRIBE) {
    moq_track_id_t aliased_track;
    if (transport_subscriptions_find_by_alias(&conn->send_subscriptions, alias,
                                              &aliased_track) == 0 &&
        (aliased_track.type != parsed_track.type ||
         strcmp(aliased_track.name, parsed_track.name) != 0)) {
      return close_protocol_error(conn,
                                  "protocol error: track alias collision");
    }
    const track_subscription_t *existing = transport_subscriptions_find_const(
        &conn->send_subscriptions, &parsed_track);
    bool already_same_alias = existing && existing->active &&
                              existing->track_id.flags == flags &&
                              existing->alias == alias;
    if (existing && existing->active && existing->track_id.flags == flags &&
        existing->alias != alias) {
      transport_publish_checkpoint_member_removed(t, conn, &parsed_track,
                                                  existing->alias);
    }
    quicly_debug_printf(
        conn->quic,
        "Subscription mapping: track '%s' (type %d) mapped to alias %d",
        wire_track.name, track_type, alias);
    if (!transport_subscriptions_add(&conn->send_subscriptions,
                                     (moq_track_type_t)track_type, flags,
                                     wire_track.name, alias)) {
      t->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "protocol error: too many tracks");
      return false;
    }
    const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
    if (fc)
      (void)fc->offer(t, conn, &parsed_track, alias);
    /* unicast may send while multicast offer is pending; capture baseline now
     */
    if (!already_same_alias)
      transport_publish_checkpoint_member_added(t, conn, &parsed_track, alias);
  } else if (type == QLINQ_WIRE_UNSUBSCRIBE) {
    const track_subscription_t *existing = transport_subscriptions_find_const(
        &conn->send_subscriptions, &parsed_track);
    if (!existing)
      return true;
    if (existing->alias != alias)
      return close_protocol_error(conn, "protocol error: track alias mismatch");
    uint8_t existing_alias = existing->alias;
    const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
    if (fc)
      fc->remove_member(t, conn, &parsed_track);
    transport_subscriptions_remove(&conn->send_subscriptions,
                                   (moq_track_type_t)track_type,
                                   wire_track.name);
    transport_publish_checkpoint_member_removed(t, conn, &parsed_track,
                                                existing_alias);
  }

  transport_event_type_t ev_type = TRANSPORT_EVENT_SUBSCRIBE;
  if (type == QLINQ_WIRE_UNSUBSCRIBE) {
    ev_type = TRANSPORT_EVENT_UNSUBSCRIBE;
  } else if (type == QLINQ_WIRE_KEYFRAME_REQUEST) {
    ev_type = TRANSPORT_EVENT_KEYFRAME_REQUEST;
  }

  transport_event_t ev = {
      .type = ev_type, .conn = conn, .track_id = parsed_track};
  transport_emit_event(t, &ev);
  return true;
}

typedef struct {
  transport_publication_path_t native[TRANSPORT_MAX_SEND_PATHS];
  path_t paths[TRANSPORT_MAX_SEND_PATHS];
  size_t count, allowed_count;
  uint16_t parity_len;
  size_t wire_payload;
  size_t capacity[TRANSPORT_MAX_SEND_PATHS];
  uint32_t priority[TRANSPORT_MAX_SEND_PATHS];
} repair_placement_t;

static void collect_repair_paths(transport_conn_t *conn,
                                 const qlinq_route_policy_t *route_policy,
                                 size_t packet_len, fp_t horizon,
                                 repair_placement_t *plan) {
  memset(plan, 0, sizeof(*plan));
  transport_t *t = conn->transport;
  plan->wire_payload = packet_len - QLINQ_WIRE_FEC_HEADER_SIZE;
  uint64_t admission_ns = transport_now_ns(t);
  plan->count = transport_publish_collect_native_paths(
      t, conn, packet_len, packet_len, admission_ns,
      TRANSPORT_DGRAM_URGENT_REPAIR, plan->native);
  transport_path_mask_t eligible = {0};
  for (size_t i = 0; i < plan->count; i++) {
    const transport_publication_path_t *native = &plan->native[i];
    const transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, native->physical, native->quic);
    const transport_local_path_t *sock = &t->sockets[native->physical];
    bool policy_allowed = qlinq_route_policy_allows_uplink(
        route_policy, sock->uplink_id, sock->egress_confined);
    plan->allowed_count += policy_allowed;
    fp_t success = FP_ONE - native->state.p_ewma;
    fp_t usable_b = success > 0 ? FP_MUL(native->state.b_ewma, success) : 0;
    fp_t latency = native->state.l_ewma;
    if (horizon != FP_MAX && !slot->state_overridden) {
      latency = native->rate_known ? native->sample.l : 0;
      quicly_path_stats_t qst;
      if (slot->owd_initialized && slot->telemetry_path == native->quic &&
          quicly_get_path_stats(conn->quic, native->quic, &qst) == 0) {
        uint64_t trtt_us = 0;
        transport_conn_path_latency_us(conn->transport, conn, native->physical,
                                       native->quic, &qst, NULL, &trtt_us,
                                       NULL);
        if (trtt_us > 0) {
          fp_t trtt_owd = FP_ADD(fp_from_us(trtt_us / 2U), slot->latest_owd_fp);
          if (trtt_owd < latency)
            latency = trtt_owd;
        }
      }
    }
    plan->paths[i] = (path_t){.b = usable_b,
                              .l = latency,
                              .p = native->state.p_ewma,
                              .q = native->state.q_ewma};
    plan->priority[i] = transport_socket_uplink_policy(t, sock).priority;
    if (policy_allowed && (horizon == FP_MAX || latency < horizon))
      transport_path_mask_set(&eligible, native->quic);
  }
  transport_path_mask_t selected = transport_sched_select_paths(
      t, conn, &eligible, (uint64_t)transport_now_ms(t));
  for (size_t i = 0; i < plan->count; i++) {
    const transport_publication_path_t *native = &plan->native[i];
    if (!transport_path_mask_test(&selected, native->quic))
      continue;
    plan->capacity[i] =
        horizon != FP_MAX && plan->allowed_count > 1
            ? transport_publish_path_capacity(conn, native, admission_ns)
            : native->available;
  }
}

static size_t select_repair_path(const repair_placement_t *plan, fp_t horizon) {
  size_t best = SIZE_MAX, fallback = SIZE_MAX;
  uint32_t best_prio = UINT32_MAX, fallback_prio = UINT32_MAX;
  fp_t earliest = FP_MAX;
  for (size_t i = 0; i < plan->count; i++) {
    const transport_publication_path_t *native = &plan->native[i];
    const path_t *path = &plan->paths[i];
    uint32_t prio = plan->priority[i];
    if (path->x >= native->available || path->x >= plan->capacity[i])
      continue;
    if (fallback == SIZE_MAX || prio < fallback_prio ||
        (prio == fallback_prio &&
         (native->sample.q < plan->native[fallback].sample.q ||
          (native->sample.q == plan->native[fallback].sample.q &&
           native->sample.l < plan->native[fallback].sample.l)))) {
      fallback = i;
      fallback_prio = prio;
    }
    if (path->b <= 0 || path->p >= FP_ONE)
      continue;
    /* include repairs already placed on this native path in its finish time */
    fp_t finish = FP_ADD(
        path->l, FP_DIV(FP_ADD(FP_FROM_INT(path->q), FP_FROM_INT(path->x + 1U)),
                        path->b));
    if (finish <= horizon &&
        (prio < best_prio || (prio == best_prio && finish < earliest))) {
      earliest = finish;
      best_prio = prio;
      best = i;
    }
  }
  /* Unbounded repairs retain the legacy fallback when estimates are unusable.
   * A deadline always requires an eligible predicted completion. */
  return best == SIZE_MAX && horizon == FP_MAX ? fallback : best;
}

static bool enqueue_one_repair_symbol(transport_conn_t *conn, uint8_t alias,
                                      const sent_object_cache_t *cached,
                                      const transport_repair_batch_t *repair,
                                      repair_placement_t *plan, fp_t horizon,
                                      size_t slot, size_t symbol_offset,
                                      uint64_t work_id, size_t *wire_bytes,
                                      uint32_t *uplink_mask) {
  transport_t *t = conn->transport;
  size_t path = plan->native[slot].quic;
  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_FEC_MAX_SYMBOL_SIZE];
  qlinq_wire_fec_header_t header = {
      .alias = alias,
      .compact = (conn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC) != 0,
      .path_id = (uint8_t)path,
      .flags = cached->symbol_framed ? QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED : 0,
      .is_keyframe = cached->is_keyframe,
      .priority = cached->priority,
      .group_id = cached->group_id,
      .object_id = cached->object_id,
      .data_symbols = cached->data_symbols,
      .total_symbols = repair->total_symbols,
      .symbol_size = repair->symbol_size,
      .original_size = (uint32_t)cached->size,
      .prev_block_k = cached->symbol_framed ? cached->prev_block_k : 0};
  const uint8_t *sym_bytes =
      repair->symbols + symbol_offset * repair->symbol_size;
  header.symbol_index = repair->indices[symbol_offset];
  header.wire_payload_size = plan->parity_len;
  if (cached->symbol_framed && header.symbol_index < cached->data_symbols) {
    qlinq_wire_symbol_frame_t sf;
    size_t sf_hdr = 0;
    if (qlinq_wire_decode_symbol_frame(sym_bytes, repair->symbol_size, &sf,
                                       NULL, &sf_hdr) != QLINQ_WIRE_OK)
      return false;
    header.wire_payload_size = (uint16_t)(sf_hdr + sf.content_len);
  }
  uint64_t expires_ns = transport_sent_cache_expires_ns(cached);
  qlinq_wire_set_fec_deadline(&header, cached->origin_time_ns, expires_ns,
                              cached->explicit_unlimited, transport_now_ns(t));
  const transport_subscription_state_t *sub =
      transport_subscriptions_get_state(&conn->send_subscriptions, alias);
  transport_deadline_meta_t deadline = {
      .origin_time_ns = header.origin_time_ns,
      .expires_at_ns = expires_ns,
      .has_finite_record = expires_ns != 0 || cached->has_finite_record,
      .explicit_unlimited = cached->explicit_unlimited,
      .is_repair = true,
      .importance_class = TRANSPORT_DGRAM_URGENT_REPAIR,
      .is_parity = header.symbol_index >= cached->data_symbols,
      .repair_alias = alias,
      .repair_sub_generation = sub ? sub->generation : 0,
      .repair_group_id = cached->group_id,
      .repair_object_id = cached->object_id};
  size_t width;
  size_t wire_len = qlinq_wire_write_fec_symbol_ex(packet, sizeof(packet),
                                                   header, sym_bytes, &width);
  if (!wire_len)
    return false;
  if (!transport_queue_datagram_on_quic_path_deadline(
          conn, path, plan->native[slot].payload_limit,
          ptls_iovec_init(packet, wire_len), work_id,
          QLINQ_SCHEDULER_REASON_REPAIR, &cached->route_policy, deadline))
    return false;
  t->stats.ep.reactive_repair_bytes_sent += wire_len - width;
  t->stats.ep.datagram_framing_bytes_sent += width;
  plan->paths[slot].x++;
  transport_conn_path_t *target =
      transport_conn_slot_for_native(conn, plan->native[slot].physical, path);
  if (plan->allowed_count > 1 && horizon != FP_MAX && !target->state_overridden)
    transport_path_budget_charge(&target->budget);
  size_t physical = plan->native[slot].physical;
  uint8_t uplink_id = t->sockets[physical].uplink_id;
  if (uplink_id < TRANSPORT_MAX_PATHS)
    *uplink_mask |= UINT32_C(1) << uplink_id;
  *wire_bytes += wire_len;
  return true;
}

static size_t queue_repairs(transport_conn_t *conn, uint8_t alias,
                            const sent_object_cache_t *cached,
                            const transport_repair_batch_t *repair,
                            repair_placement_t *plan, fp_t horizon,
                            uint64_t work_id, const size_t *scheduled) {
  transport_t *t = conn->transport;
  size_t queued = 0;
  size_t queued_bytes = 0;
  uint32_t uplink_mask = 0;
  size_t slot = 0;
  for (size_t i = 0; i < repair->count; i++) {
    if (scheduled) {
      while (slot < plan->count && plan->paths[slot].x >= scheduled[slot])
        slot++;
    } else {
      slot = select_repair_path(plan, horizon);
    }
    if (slot >= plan->count)
      break;
    if (!enqueue_one_repair_symbol(conn, alias, cached, repair, plan, horizon,
                                   slot, i, work_id, &queued_bytes,
                                   &uplink_mask))
      break;
    queued++;
  }
  if (work_id != 0 && queued > 0) {
    qlinq_scheduler_outcome_t outcome = {.kind =
                                             QLINQ_SCHEDULER_OUTCOME_COMMITTED,
                                         .work_id = work_id,
                                         .peer_id = conn->id,
                                         .uplink_mask = uplink_mask,
                                         .tag = cached->route_policy.tag,
                                         .symbols = queued,
                                         .bytes = queued_bytes};
    transport_scheduler_emit_outcome(t, &outcome);
  }
  return queued;
}

static size_t queue_repairs_external(transport_conn_t *conn, uint8_t alias,
                                     const moq_track_id_t *track,
                                     const transport_track_profile_t *profile,
                                     bool rateless_repair,
                                     const sent_object_cache_t *cached,
                                     const transport_repair_batch_t *repair,
                                     repair_placement_t *plan, fp_t horizon) {
  transport_t *t = conn->transport;
  if (plan->count == 0 || repair->count == 0)
    return 0;

  qlinq_scheduler_path_t sched_paths[TRANSPORT_MAX_SEND_PATHS];
  for (size_t i = 0; i < plan->count; i++) {
    const transport_publication_path_t *native = &plan->native[i];
    const path_t *sample = &plan->paths[i];
    sched_paths[i] = transport_scheduler_datagram_path(
        conn, native, &cached->route_policy, plan->capacity[i], sample);
  }

  uint64_t work_id = transport_next_work_id(t);
  qlinq_scheduler_datagram_input_t input = {
      .work_id = work_id,
      .peer_id = conn->id,
      .topology_generation = t->topology_generation,
      .reason = QLINQ_SCHEDULER_REASON_REPAIR,
      .content_type = (qlinq_content_type_t)track->type,
      .delivery = transport_track_delivery(track->flags),
      .group_id = cached->group_id,
      .sequence = cached->object_id,
      .object_bytes = cached->size,
      .symbol_size = repair->symbol_size,
      .wire_symbol_size = plan->wire_payload,
      .data_symbols = cached->data_symbols,
      .repair_symbol_count = repair->count,
      .priority = cached->priority,
      .keyframe = cached->is_keyframe,
      .rateless_repair = rateless_repair,
      .remaining_budget_us = transport_scheduler_budget_us(
          transport_sent_cache_expires_ns(cached), transport_now_ns(t)),
      .importance_class = QLINQ_IMPORTANCE_URGENT_REPAIR,
      .block_k = cached->data_symbols,
      .route_policy = cached->route_policy,
      .repair_policy = profile->policy,
      .paths = sched_paths,
      .path_count = plan->count};
  snprintf(input.stream_name, sizeof(input.stream_name), "%s", track->name);

  qlinq_scheduler_datagram_plan_t out_plan = {0};
  qlinq_scheduler_result_t res =
      transport_scheduler_invoke_plan_datagram(t, &input, &out_plan);
  if (res == QLINQ_SCHEDULER_USE_DEFAULT)
    return queue_repairs(conn, alias, cached, repair, plan, horizon, work_id,
                         NULL);
  if (res == QLINQ_SCHEDULER_DEFER) {
    t->stats.ep.scheduler_defers++;
    return 0;
  }

  bool valid = res == QLINQ_SCHEDULER_COMMIT &&
               transport_scheduler_validate_repair_plan(&t->scheduler_ops,
                                                        &input, &out_plan);
  if (valid && horizon != FP_MAX) {
    for (size_t i = 0; i < plan->count; i++) {
      size_t count = out_plan.repair_symbols_by_path[i];
      if (!count)
        continue;
      const path_t *path = &plan->paths[i];
      if (path->b <= 0 || path->p >= FP_ONE ||
          FP_ADD(path->l,
                 FP_DIV(FP_ADD(FP_FROM_INT(path->q), FP_FROM_INT(count)),
                        path->b)) > horizon) {
        valid = false;
        break;
      }
    }
  }
  if (!valid) {
    t->stats.ep.scheduler_validation_errors++;
    return 0;
  }

  t->stats.ep.scheduler_commits++;
  return queue_repairs(conn, alias, cached, repair, plan, horizon, work_id,
                       out_plan.repair_symbols_by_path);
}

static uint64_t conn_repair_dedup_window_ns(const transport_conn_t *conn) {
  uint64_t best_us = 0;
  if (conn && conn->quic) {
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
      quicly_path_stats_t stats;
      if (!quicly_is_path_available(conn->quic, p) ||
          quicly_get_path_stats(conn->quic, p, &stats) != 0 ||
          transport_path_is_suspect(&stats))
        continue;
      uint32_t rtt_ms = transport_path_rtt_ms(&stats);
      if (rtt_ms > 0) {
        uint64_t us = (uint64_t)rtt_ms * UINT64_C(1000);
        if (best_us == 0 || us < best_us)
          best_us = us;
      }
    }
  }
  uint64_t ns = best_us ? best_us * UINT64_C(1000) : UINT64_C(25000000);
  if (ns < UINT64_C(5000000))
    ns = UINT64_C(5000000);
  if (ns > UINT64_C(500000000))
    ns = UINT64_C(500000000);
  return ns;
}

static bool receive_nack(transport_t *t, transport_conn_t *conn,
                         ptls_iovec_t input) {
  qlinq_wire_nack_t nack;
  if (qlinq_wire_decode_nack(input.base, input.len, &nack) != QLINQ_WIRE_OK)
    return close_protocol_error(conn, "protocol error: invalid nack");
  if (!conn->authenticated) {
    quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                 "unauthorized");
    return false;
  }
  if (!repair_request_allowed(conn))
    return true;
  moq_track_id_t track;
  if (transport_subscriptions_find_by_alias(&conn->send_subscriptions,
                                            nack.alias, &track) != 0)
    return true;
  transport_track_profile_t profile = transport_get_track_profile(t, &track);
  bool rateless = (nack.flags & QLINQ_WIRE_NACK_RATELESS) != 0;
  if (rateless &&
      (!profile.fec_rateless ||
       (conn->peer_capabilities & QLINQ_WIRE_CAP_RATELESS_REPAIR) == 0))
    return close_protocol_error(conn, "protocol error: repair mode mismatch");
  if (rateless)
    t->stats.ep.repair_rateless_requests_received++;
  else
    t->stats.ep.repair_indexed_requests_received++;
  if (!profile.reactive_repair) {
    t->stats.ep.repair_cache_misses++;
    if (profile.checkpoint_recovery)
      (void)transport_recovery_send_retire(conn, nack.alias, nack.group_id,
                                           nack.object_id);
    return true;
  }
  int64_t now = transport_now_ms(t);
  uint64_t now_ns = transport_now_ns(t);
  sent_object_cache_t *cached = transport_sent_cache_find(
      &t->sent_cache, &track, nack.group_id, nack.object_id);
  uint64_t cached_exp_ns = transport_sent_cache_expires_ns(cached);
  bool cached_expired = cached && cached_exp_ns != 0 && now_ns >= cached_exp_ns;
  if (!cached || cached_expired || cached->remaining_repair_symbols == 0) {
    if (cached_expired)
      t->stats.ep.repairs_suppressed_by_deadline++;
    t->stats.ep.repair_cache_misses++;
    const transport_checkpoint_ack_state_t *ack =
        transport_checkpoint_ack(conn, nack.alias);
    /* An expired group may be checkpointed without ever allocating source
     * storage. Repeat its terminal response after receiver control pressure,
     * but never retire arbitrary future objects or records predating a join. */
    bool outstanding =
        ack && ack->participating && ack->sent_initialized &&
        ack->sent_group_id == nack.group_id &&
        nack.object_id <= ack->sent_object_id &&
        (!ack->acked_initialized || ack->acked_group_id != nack.group_id ||
         nack.object_id > ack->acked_object_id);
    if (profile.checkpoint_recovery && (cached || outstanding))
      (void)transport_recovery_send_retire(conn, nack.alias, nack.group_id,
                                           nack.object_id);
    return true;
  }

  uint16_t missing[TRANSPORT_REPAIR_MAX_SYMBOLS] = {0};
  size_t missing_count = nack.missing_count;
  if (missing_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
    missing_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
  bool indices_valid = true;
  if (!rateless) {
    for (size_t i = 0; i < missing_count; i++) {
      if (!qlinq_wire_nack_index(&nack, i, &missing[i]) ||
          missing[i] >= QLINQ_FEC_MAX_TOTAL_SYMBOLS) {
        indices_valid = false;
        break;
      }
    }
    if (indices_valid)
      missing_count =
          transport_repair_normalize_indices(missing, missing_count);
  }
  bool whole_object = (nack.flags & QLINQ_WIRE_NACK_WHOLE_OBJECT) != 0;
  uint64_t dedup_ns = conn_repair_dedup_window_ns(conn);
  transport_sent_recipient_t *rec =
      transport_sent_recipient_find(cached, conn->id);
  if (!rateless && !whole_object && indices_valid && rec &&
      rec->rack_repaired_mask != 0 && now_ns >= rec->last_rack_repair_ns) {
    if (now_ns - rec->last_rack_repair_ns >= dedup_ns) {
      rec->rack_repaired_mask = 0;
    } else {
      size_t kept = 0;
      for (size_t i = 0; i < missing_count; i++) {
        if (missing[i] < 64U &&
            (rec->rack_repaired_mask & (UINT64_C(1) << missing[i])) != 0)
          continue;
        missing[kept++] = missing[i];
      }
      missing_count = kept;
      if (missing_count == 0)
        return true;
    }
  }
  if (rateless && whole_object) {
    missing_count = cached->data_symbols;
    if (missing_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
      missing_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
  }
  if (missing_count > cached->remaining_repair_symbols)
    missing_count = cached->remaining_repair_symbols;
  size_t agg_repair_limit =
      transport_effective_repair_limit(t, conn, QLINQ_LIMITER_AGGREGATE_REPAIR);
  if (!transport_repair_limiter_take(&t->aggregate_repair_limiter,
                                     agg_repair_limit, now)) {
    t->stats.ep.repair_requests_aggregate_throttled++;
    return true;
  }
  /* charge the request, but avoid encoding when no eligible path can deliver */
  uint16_t parity_len = 0;
  if (cached->max_framed_row_len &&
      transport_can_trim_rs_parity(
          conn->peer_capabilities, &cached->track_id,
          transport_sent_recipient_total(cached, conn->id)))
    parity_len = cached->max_framed_row_len;
  size_t packet_len = QLINQ_WIRE_FEC_HEADER_SIZE +
                      (parity_len ? parity_len : cached->symbol_size);
  fp_t horizon = transport_policy_remaining_horizon_ns(
      cached_exp_ns, now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US);
  repair_placement_t plan;
  collect_repair_paths(conn, &cached->route_policy, packet_len, horizon, &plan);
  bool can_queue =
      horizon > 0 && select_repair_path(&plan, horizon) != SIZE_MAX;
  bool mtu_systematic_only = false;
  size_t check_packet_len = packet_len;
  if (!can_queue && horizon > 0 && !parity_len &&
      cached->max_framed_row_len > 0 &&
      cached->max_framed_row_len < cached->symbol_size) {
    check_packet_len = QLINQ_WIRE_FEC_HEADER_SIZE + cached->max_framed_row_len;
    collect_repair_paths(conn, &cached->route_policy, check_packet_len, horizon,
                         &plan);
    can_queue = select_repair_path(&plan, horizon) != SIZE_MAX;
    mtu_systematic_only = can_queue;
  }
  plan.parity_len = parity_len;
  bool external_sched =
      t->has_scheduler_ops && t->scheduler_ops.plan_datagram &&
      (t->scheduler_ops.capabilities & QLINQ_SCHEDULER_CAP_REPAIR);
  if (indices_valid && missing_count != 0 && !can_queue) {
    if (horizon != FP_MAX) {
      bool deadline_blocked = horizon <= 0;
      if (!deadline_blocked) {
        repair_placement_t unb_plan;
        collect_repair_paths(conn, &cached->route_policy, check_packet_len,
                             FP_MAX, &unb_plan);
        deadline_blocked = select_repair_path(&unb_plan, FP_MAX) != SIZE_MAX;
      }
      if (deadline_blocked)
        t->stats.ep.repairs_suppressed_by_deadline++;
    }
    if (rateless && cached->next_repair_symbol >= QLINQ_FEC_MAX_TOTAL_SYMBOLS)
      t->stats.ep.repair_rateless_exhausted++;
    t->stats.ep.repair_queue_failures++;
    return true;
  }

  transport_repair_batch_t repair;
  bool systematic_fallback = false;
  bool built = false;
  if (indices_valid && mtu_systematic_only && rateless &&
      cached->data_symbols > 0 &&
      cached->next_systematic_repair_symbol < cached->data_symbols) {
    size_t sys_count = cached->data_symbols;
    if (sys_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
      sys_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
    if (sys_count > cached->remaining_repair_symbols)
      sys_count = cached->remaining_repair_symbols;
    uint16_t sys_indices[TRANSPORT_REPAIR_MAX_SYMBOLS];
    for (size_t i = 0; i < sys_count; i++)
      sys_indices[i] = (uint16_t)((cached->next_systematic_repair_symbol + i) %
                                  cached->data_symbols);
    built = sys_count > 0 &&
            transport_repair_build(&t->fec_cache, cached, false, sys_indices,
                                   sys_count, &repair);
    systematic_fallback = built;
  } else {
    built = indices_valid &&
            (rateless ? transport_repair_build_rateless(&t->fec_cache, cached,
                                                        missing_count, &repair)
                      : transport_repair_build_for_recipient(
                            &t->fec_cache, cached, conn->id, whole_object,
                            missing, missing_count, &repair));
  }
  if (!built && indices_valid && rateless &&
      cached->next_repair_symbol >= QLINQ_FEC_MAX_TOTAL_SYMBOLS) {
    t->stats.ep.repair_rateless_exhausted++;
    built = transport_repair_build_systematic_fallback(&t->fec_cache, cached,
                                                       missing_count, &repair);
    systematic_fallback = built;
  }
  if (!built) {
    t->stats.ep.repair_build_failures++;
    return true;
  }
  if (repair.count > cached->remaining_repair_symbols)
    repair.count = cached->remaining_repair_symbols;

  size_t queued =
      external_sched
          ? queue_repairs_external(conn, nack.alias, &track, &profile, rateless,
                                   cached, &repair, &plan, horizon)
          : queue_repairs(conn, nack.alias, cached, &repair, &plan, horizon,
                          t->has_scheduler_ops ? transport_next_work_id(t) : 0,
                          NULL);
  if (queued < repair.count)
    t->stats.ep.repair_queue_failures++;
  if (cached->remaining_repair_symbols != UINT32_MAX) {
    cached->remaining_repair_symbols =
        queued < cached->remaining_repair_symbols
            ? cached->remaining_repair_symbols - (uint32_t)queued
            : 0U;
  }
  if (queued != 0 && rateless) {
    bool committed =
        systematic_fallback
            ? transport_repair_commit_systematic_fallback(cached, &repair,
                                                          queued)
            : transport_repair_commit_rateless(cached, &repair, queued);
    if (!committed)
      t->stats.ep.protocol_errors++;
  }
  if (queued != 0 && !rateless && rec) {
    if (rec->last_nack_repair_ns != 0 && now_ns >= rec->last_nack_repair_ns &&
        now_ns - rec->last_nack_repair_ns >= dedup_ns)
      rec->nack_repaired_mask = 0;
    rec->last_nack_repair_ns = now_ns;
    for (size_t i = 0; i < queued && i < repair.count; i++) {
      if (repair.indices[i] < 64U)
        rec->nack_repaired_mask |= UINT64_C(1) << repair.indices[i];
    }
  }
  t->stats.ep.repair_symbols_sent += queued;
  if (rateless)
    t->stats.ep.repair_rateless_symbols_sent += queued;
  transport_repair_batch_destroy(&repair);
  return true;
}

void transport_protocol_on_rack_loss(transport_conn_t *conn, uint8_t alias,
                                     uint64_t sub_generation, uint64_t group_id,
                                     uint64_t object_id, uint16_t symbol_index,
                                     bool is_parity) {
  if (!conn || !conn->transport || !conn->quic || !conn->authenticated ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return;
  transport_t *t = conn->transport;
  moq_track_id_t track;
  if (transport_subscriptions_find_by_alias(&conn->send_subscriptions, alias,
                                            &track) != 0)
    return;
  const transport_subscription_state_t *sub =
      transport_subscriptions_get_state(&conn->send_subscriptions, alias);
  if (!sub || sub->generation != sub_generation)
    return;
  transport_track_profile_t profile = transport_get_track_profile(t, &track);
  if (!profile.reactive_repair || !profile.policy.rack_repair ||
      (!profile.fec_enabled && !profile.fec_rateless))
    return;
  sent_object_cache_t *cached =
      transport_sent_cache_find(&t->sent_cache, &track, group_id, object_id);
  if (!cached || cached->remaining_repair_symbols == 0)
    return;
  transport_sent_recipient_t *rec =
      transport_sent_recipient_find(cached, conn->id);
  if (!rec)
    return;
  /* suppress RACK retransmit while proactive parity still covers block loss */
  size_t rec_total = transport_sent_recipient_total(cached, conn->id);
  uint16_t proactive_m = rec_total > cached->data_symbols
                             ? (uint16_t)(rec_total - cached->data_symbols)
                             : 0U;
  if (rec->rack_losses < UINT16_MAX)
    rec->rack_losses++;
  if (rec->rack_losses <= proactive_m) {
    if (!is_parity && symbol_index < cached->data_symbols && symbol_index < 64U)
      rec->rack_suppressed_mask |= UINT64_C(1) << symbol_index;
    return;
  }
  if (is_parity || symbol_index >= cached->data_symbols) {
    /* parity loss pushed block past proactive coverage: repair a suppressed
     * source symbol if one was recorded */
    if (rec->rack_suppressed_mask == 0)
      return;
    uint16_t suppressed = (uint16_t)__builtin_ctzll(rec->rack_suppressed_mask);
    rec->rack_suppressed_mask &= rec->rack_suppressed_mask - 1U;
    if (suppressed >= cached->data_symbols)
      return;
    symbol_index = suppressed;
  } else if (symbol_index < 64U) {
    rec->rack_suppressed_mask &= ~(UINT64_C(1) << symbol_index);
  }
  uint64_t now_ns = transport_now_ns(t);
  uint64_t dedup_ns = conn_repair_dedup_window_ns(conn);
  if (rec->nack_repaired_mask != 0 && now_ns >= rec->last_nack_repair_ns) {
    if (now_ns - rec->last_nack_repair_ns >= dedup_ns)
      rec->nack_repaired_mask = 0;
    else if (symbol_index < 64U &&
             (rec->nack_repaired_mask & (UINT64_C(1) << symbol_index)) != 0)
      return;
  }
  uint64_t cached_exp_ns = transport_sent_cache_expires_ns(cached);
  if (cached_exp_ns != 0 && now_ns >= cached_exp_ns) {
    t->stats.ep.repairs_suppressed_by_deadline++;
    return;
  }
  fp_t horizon = transport_policy_remaining_horizon_ns(
      cached_exp_ns, now_ns, QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0) {
    t->stats.ep.repairs_suppressed_by_deadline++;
    return;
  }

  transport_repair_batch_t repair;
  if (!transport_repair_build_for_recipient(&t->fec_cache, cached, conn->id,
                                            false, &symbol_index, 1U, &repair))
    return;
  uint16_t parity_len = 0;
  if (cached->max_framed_row_len &&
      transport_can_trim_rs_parity(conn->peer_capabilities, &cached->track_id,
                                   rec_total))
    parity_len = cached->max_framed_row_len;
  size_t row_len = cached->symbol_size;
  if (cached->symbol_framed) {
    qlinq_wire_symbol_frame_t sf;
    size_t sf_hdr = 0;
    if (qlinq_wire_decode_symbol_frame(repair.symbols, repair.symbol_size, &sf,
                                       NULL, &sf_hdr) == QLINQ_WIRE_OK)
      row_len = sf_hdr + sf.content_len;
  } else {
    size_t sym_offset = (size_t)symbol_index * cached->symbol_size;
    if (cached->size > sym_offset &&
        cached->size - sym_offset < cached->symbol_size)
      row_len = cached->size - sym_offset;
  }
  size_t packet_len = QLINQ_WIRE_FEC_HEADER_SIZE + row_len;
  repair_placement_t plan;
  collect_repair_paths(conn, &cached->route_policy, packet_len, horizon, &plan);
  if (select_repair_path(&plan, horizon) == SIZE_MAX) {
    transport_repair_batch_destroy(&repair);
    return;
  }
  plan.parity_len = parity_len;
  bool external_sched =
      t->has_scheduler_ops && t->scheduler_ops.plan_datagram &&
      (t->scheduler_ops.capabilities & QLINQ_SCHEDULER_CAP_REPAIR);
  size_t queued =
      external_sched
          ? queue_repairs_external(conn, alias, &track, &profile, false, cached,
                                   &repair, &plan, horizon)
          : queue_repairs(conn, alias, cached, &repair, &plan, horizon,
                          t->has_scheduler_ops ? transport_next_work_id(t) : 0,
                          NULL);
  if (cached->remaining_repair_symbols != UINT32_MAX) {
    cached->remaining_repair_symbols =
        queued < cached->remaining_repair_symbols
            ? cached->remaining_repair_symbols - (uint32_t)queued
            : 0U;
  }
  if (queued != 0) {
    if (rec->last_rack_repair_ns != 0 && now_ns >= rec->last_rack_repair_ns &&
        now_ns - rec->last_rack_repair_ns >= dedup_ns)
      rec->rack_repaired_mask = 0;
    rec->last_rack_repair_ns = now_ns;
    if (symbol_index < 64U)
      rec->rack_repaired_mask |= UINT64_C(1) << symbol_index;
  }
  t->stats.ep.repair_symbols_sent += queued;
  transport_repair_batch_destroy(&repair);
}

static bool receive_control_frame(transport_t *t, transport_conn_t *conn,
                                  const qlinq_wire_frame_t *frame) {
  if (!transport_tls_application_allowed(conn))
    return false;
  ptls_iovec_t input = ptls_iovec_init(frame->payload, frame->payload_len);
  switch (frame->type) {
  case QLINQ_WIRE_HELLO: {
    if (conn->stream_frames_received != 1 ||
        !receive_hello(conn, input.base, input.len)) {
      return close_protocol_error(conn, "protocol error: invalid HELLO");
    }
    return true;
  }
  case QLINQ_WIRE_UNICAST: {
    size_t payload_size = input.len;
    if (payload_size > conn->negotiated_limits.max_reliable_record_bytes) {
      t->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "protocol error: payload too large");
      return false;
    }

    if (!conn->authenticated) {
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                   "unauthorized");
      return false;
    }

    transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT,
                            .conn = conn,
                            .track_id = {.type = MOQ_TRACK_INPUT},
                            .object = {.track_id = {.type = MOQ_TRACK_INPUT},
                                       .group_id = 0,
                                       .object_id = 0,
                                       .data = input.base,
                                       .size = payload_size,
                                       .is_keyframe = false}};
    transport_emit_event(t, &ev);
    return true;
  }
  case QLINQ_WIRE_AUTH_REQUEST: {
    size_t token_len = input.len;
    if (token_len > UINT16_MAX) {
      t->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "protocol error: auth token too large");
      return false;
    }

    if (!t->is_server) {
      return close_protocol_error(conn,
                                  "protocol error: unexpected auth request");
    }

    transport_event_t ev = {.type = TRANSPORT_EVENT_AUTH,
                            .conn = conn,
                            .auth = {.token = input.base,
                                     .token_len = token_len,
                                     .success = false}};
    transport_emit_event(t, &ev);
    return true;
  }
  case QLINQ_WIRE_AUTH_RESPONSE: {
    if (input.len != 1 || input.base[0] > 1) {
      return close_protocol_error(conn,
                                  "protocol error: invalid auth response");
    }

    if (t->is_server) {
      return close_protocol_error(conn,
                                  "protocol error: unexpected auth response");
    }

    uint8_t status = input.base[0];
    if (status == 1) {
      conn->authenticated = true;
    }
    transport_event_t ev = {
        .type = TRANSPORT_EVENT_AUTH_COMPLETE,
        .conn = conn,
        .auth = {.token = NULL, .token_len = 0, .success = (status == 1)}};
    transport_emit_event(t, &ev);
    return true;
  }
  case QLINQ_WIRE_TRACK_OBJECT: {
    return close_protocol_error(
        conn, "protocol error: track object on control stream");
  }
  case QLINQ_WIRE_TRACK_CHECKPOINT: {
    qlinq_wire_track_checkpoint_t checkpoint;
    moq_track_id_t resolved_track;
    if (!conn->authenticated ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS) == 0 ||
        qlinq_wire_decode_track_checkpoint(input.base, input.len,
                                           &checkpoint) != QLINQ_WIRE_OK) {
      return close_protocol_error(
          conn, "protocol error: invalid recovery checkpoint");
    }
    if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                              checkpoint.alias,
                                              &resolved_track) != 0) {
      /* ignore in-flight checkpoints for a recently unsubscribed alias */
      bool valid_shape =
          checkpoint.first_object_id <= checkpoint.final_object_id &&
          ((checkpoint.flags & QLINQ_WIRE_CHECKPOINT_BASELINE)
               ? checkpoint.first_object_id == checkpoint.final_object_id
               : checkpoint.final_object_id - checkpoint.first_object_id <
                     QLINQ_RECOVERY_WINDOW_OBJECTS);
      if (valid_shape &&
          transport_subscriptions_find_retired_by_alias(
              &conn->receive_subscriptions, checkpoint.alias,
              &resolved_track) == 0 &&
          transport_track_profile(&resolved_track).checkpoint_recovery) {
        t->stats.ep.recovery_checkpoints_received++;
        return true;
      }
      return close_protocol_error(
          conn, "protocol error: invalid recovery checkpoint");
    }
    if (!transport_get_receive_track_profile(t, &resolved_track)
             .checkpoint_recovery) {
      return close_protocol_error(
          conn, "protocol error: invalid recovery checkpoint");
    }
    transport_subscriptions_confirm_peer_sync(&conn->receive_subscriptions,
                                              checkpoint.alias);
    const char *reason = transport_recovery_checkpoint(conn, &checkpoint);
    if (reason) {
      return close_protocol_error(conn, reason);
    }
    t->stats.ep.recovery_checkpoints_received++;
    return true;
  }
  case QLINQ_WIRE_TRACK_CHECKPOINT_ACK: {
    qlinq_wire_track_checkpoint_ack_t ack;
    moq_track_id_t resolved_track;
    if (!conn->authenticated ||
        qlinq_wire_decode_track_checkpoint_ack(input.base, input.len, &ack) !=
            QLINQ_WIRE_OK ||
        transport_subscriptions_find_by_alias(
            &conn->send_subscriptions, ack.alias, &resolved_track) != 0 ||
        !transport_get_track_profile(t, &resolved_track).checkpoint_recovery ||
        !transport_publish_checkpoint_acked(t, conn, &ack, &resolved_track)) {
      return close_protocol_error(
          conn, "protocol error: invalid recovery checkpoint ACK");
    }
    t->stats.ep.recovery_checkpoint_acks_received++;
    return true;
  }
  case QLINQ_WIRE_OBJECT_RETIRE:
  case QLINQ_WIRE_OBJECT_RETIRE_ACK: {
    qlinq_wire_object_retire_t retire;
    moq_track_id_t track;
    bool from_sender = frame->type == QLINQ_WIRE_OBJECT_RETIRE;
    if (!conn->authenticated ||
        !(conn->peer_capabilities & QLINQ_WIRE_CAP_RECOVERY_RETIREMENT) ||
        qlinq_wire_decode_object_retire(input.base, input.len, &retire) !=
            QLINQ_WIRE_OK)
      return close_protocol_error(conn, "protocol error: invalid retirement");
    if (transport_subscriptions_find_by_alias(from_sender
                                                  ? &conn->receive_subscriptions
                                                  : &conn->send_subscriptions,
                                              retire.alias, &track) != 0) {
      if (from_sender &&
          transport_subscriptions_find_retired_by_alias(
              &conn->receive_subscriptions, retire.alias, &track) == 0 &&
          transport_track_profile(&track).checkpoint_recovery)
        return true;
      return close_protocol_error(conn, "protocol error: invalid retirement");
    }
    transport_track_profile_t profile =
        from_sender ? transport_get_receive_track_profile(t, &track)
                    : transport_get_track_profile(t, &track);
    if (!profile.checkpoint_recovery)
      return close_protocol_error(conn,
                                  "protocol error: invalid retirement track");
    if (from_sender) {
      transport_subscriptions_confirm_peer_sync(&conn->receive_subscriptions,
                                                retire.alias);
      transport_subscription_state_t *sub_st =
          transport_subscriptions_get_state(&conn->receive_subscriptions,
                                            retire.alias);
      if (sub_st)
        transport_dedup_note_control_group(&sub_st->dedup, retire.group_id,
                                           retire.object_id, false);
      (void)transport_recovery_retire(conn, retire.alias, retire.group_id,
                                      retire.object_id);
    }
    /* RETIRE_ACK explicitly reports failed delivery. Its following cumulative
     * checkpoint ACK releases storage after all recipients are terminal. No
     * successful-delivery event or counter is synthesized for this outcome. */
    return true;
  }
  case QLINQ_WIRE_TRACK_END: {
    qlinq_wire_track_end_t end;
    moq_track_id_t resolved_track;
    if (!conn->authenticated ||
        qlinq_wire_decode_track_end(input.base, input.len, &end) !=
            QLINQ_WIRE_OK) {
      return close_protocol_error(conn,
                                  "protocol error: invalid track completion");
    }
    if (transport_subscriptions_find_by_alias(
            &conn->receive_subscriptions, end.alias, &resolved_track) != 0) {
      if (transport_subscriptions_find_retired_by_alias(
              &conn->receive_subscriptions, end.alias, &resolved_track) == 0 &&
          transport_track_profile(&resolved_track).checkpoint_recovery) {
        t->stats.ep.track_ends_received++;
        return true;
      }
      return close_protocol_error(conn,
                                  "protocol error: invalid track completion");
    }
    if (!transport_get_receive_track_profile(t, &resolved_track)
             .checkpoint_recovery) {
      return close_protocol_error(conn,
                                  "protocol error: invalid track completion");
    }
    transport_subscriptions_confirm_peer_sync(&conn->receive_subscriptions,
                                              end.alias);

    const char *reason = transport_recovery_finish(conn, &end);
    if (reason) {
      return close_protocol_error(conn, reason);
    }
    t->stats.ep.track_ends_received++;
    transport_event_t ev = {.type = TRANSPORT_EVENT_TRACK_END,
                            .conn = conn,
                            .track_id = resolved_track,
                            .object = {.track_id = resolved_track,
                                       .group_id = end.group_id,
                                       .object_id = end.final_object_id}};
    transport_emit_event(t, &ev);
    return true;
  }
  case QLINQ_WIRE_SUBSCRIBE:
  case QLINQ_WIRE_UNSUBSCRIBE:
  case QLINQ_WIRE_KEYFRAME_REQUEST:
    return receive_track_command(t, conn, frame->type, input);
  case QLINQ_WIRE_NACK:
    return receive_nack(t, conn, input);
  case QLINQ_WIRE_BLOCK_FRONTIER:
    return receive_block_frontier(t, conn, input);
  case QLINQ_WIRE_FLEXICAST_BIND: {
    qlinq_wire_flexicast_bind_t bind;
    const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
    if (!conn->authenticated || !fc ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_FLEXICAST_DATAGRAM) == 0 ||
        qlinq_wire_decode_flexicast_bind(input.base, input.len, &bind) !=
            QLINQ_WIRE_OK ||
        !fc->receive_bind(t, conn, &bind)) {
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_PROTOCOL,
                   "protocol error: invalid Flexicast binding");
      return false;
    }
    return true;
  }
  default:
    return close_protocol_error(conn, "protocol error: unexpected frame");
  }
}

/* The dispatcher borrows payload bytes; consume each accepted frame once. */
static void parse_control_messages(transport_t *t, transport_conn_t *conn,
                                   quicly_stream_t *stream) {
  if (!transport_tls_application_allowed(conn))
    return;
  while (quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
    ptls_iovec_t input = transport_stream_ingress_get(stream);
    if (input.len == 0)
      return;
    qlinq_wire_frame_t frame;
    qlinq_wire_result_t result = qlinq_wire_decode_frame(
        input.base, input.len, TRANSPORT_WIRE_MAX_STREAM_PAYLOAD, &frame);
    if (result == QLINQ_WIRE_NEED_MORE)
      return;
    if (result != QLINQ_WIRE_OK) {
      close_wire_error(conn, result);
      return;
    }
    t->stats.ep.stream_frames_received++;
    conn->stream_frames_received++;
    if (frame.type != QLINQ_WIRE_HELLO && !conn->hello_received) {
      (void)close_protocol_error(conn, "protocol error: HELLO must be first");
      return;
    }
    if (!receive_control_frame(t, conn, &frame))
      return;
    transport_stream_ingress_shift(stream, frame.consumed);
  }
}

static void release_deferred(transport_conn_t *conn, quicly_stream_t *stream) {
  transport_stream_ctx_t *ctx = stream->data;
  if (!ctx->tls_deferred)
    return;
  quicly_stream_t **link = &conn->tls_deferred_head;
  while (*link && *link != stream)
    link = &((transport_stream_ctx_t *)(*link)->data)->tls_deferred_next;
  if (*link)
    *link = ctx->tls_deferred_next;
  conn->tls_deferred_bytes -= ctx->tls_deferred_extent;
  ctx->tls_deferred_extent = 0;
  ctx->tls_deferred_next = NULL;
  ctx->tls_deferred = false;
  conn->tls_deferred = conn->tls_deferred_head != NULL;
}

static void on_stream_destroy(quicly_stream_t *stream, quicly_error_t err) {
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  if (conn) {
    if (conn->stream == stream)
      conn->stream = NULL;
    transport_stream_ctx_t *ctx = stream->data;
    if (ctx)
      release_deferred(conn, stream);
    transport_subscriptions_clear_stream(&conn->send_subscriptions, stream);
  }
  transport_stream_destroy(stream, err);
}

static void parse_track_stream_messages(transport_t *t, transport_conn_t *conn,
                                        quicly_stream_t *stream) {
  if (!transport_tls_application_allowed(conn))
    return;
  transport_stream_ctx_t *ctx = (transport_stream_ctx_t *)stream->data;
  ptls_iovec_t input = transport_stream_ingress_get(stream);
  size_t consumed = 0;
  while (consumed < input.len &&
         quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
    qlinq_wire_frame_t frame;
    qlinq_wire_result_t result =
        qlinq_wire_decode_frame(input.base + consumed, input.len - consumed,
                                TRANSPORT_WIRE_MAX_STREAM_PAYLOAD, &frame);
    if (result == QLINQ_WIRE_NEED_MORE)
      break;
    if (result != QLINQ_WIRE_OK) {
      close_wire_error(conn, result);
      break;
    }
    t->stats.ep.stream_frames_received++;
    conn->stream_frames_received++;
    if (frame.type != QLINQ_WIRE_TRACK_OBJECT ||
        frame.payload_len < QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE) {
      (void)close_protocol_error(conn,
                                 "protocol error: unexpected track frame");
      break;
    }

    if (!conn->authenticated) {
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                   "unauthorized");
      break;
    }

    qlinq_wire_track_object_t wire_object;
    const uint8_t *object_payload = NULL;
    size_t payload_size = 0;
    if (qlinq_wire_decode_track_object(frame.payload, frame.payload_len,
                                       &wire_object, &object_payload,
                                       &payload_size) != QLINQ_WIRE_OK) {
      (void)close_protocol_error(conn, "protocol error: invalid track object");
      break;
    }
    if (payload_size > conn->negotiated_limits.max_reliable_record_bytes) {
      t->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "protocol error: reliable object too large");
      break;
    }
    uint8_t alias = wire_object.alias;
    if (ctx->alias_bound && ctx->alias != alias) {
      (void)close_protocol_error(conn, "protocol error: track alias changed");
      break;
    }
    if (!ctx->alias_bound) {
      ctx->alias = alias;
      ctx->alias_bound = true;
    }

    moq_track_id_t resolved_track = {0};
    if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                              alias, &resolved_track) == 0) {
      if ((resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) == 0) {
        (void)close_protocol_error(conn,
                                   "protocol error: stream on datagram track");
        break;
      }
      transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT,
                              .conn = conn,
                              .track_id = resolved_track,
                              .object = {.track_id = resolved_track,
                                         .group_id = wire_object.group_id,
                                         .object_id = wire_object.object_id,
                                         .data = object_payload,
                                         .size = payload_size,
                                         .is_keyframe = wire_object.is_keyframe,
                                         .priority = wire_object.priority}};
      transport_emit_event(t, &ev);
    }

    consumed += frame.consumed;
  }
  /* A repaired gap can release many objects at once. Keep callback payloads
   * borrowed until dispatch returns, then compact the unconsumed tail once. */
  if (consumed != 0)
    transport_stream_ingress_shift(stream, consumed);
}

/* Pending application input stays in QUIC's ingress buffer, under explicit
 * per-stream and per-connection bounds. ACK/CRYPTO processing is unaffected. */
static void dispatch_stream(transport_conn_t *conn, quicly_stream_t *stream) {
  transport_stream_ctx_t *ctx = stream->data;
  release_deferred(conn, stream);
  if (ctx->is_control)
    parse_control_messages(conn->transport, conn, stream);
  else
    parse_track_stream_messages(conn->transport, conn, stream);
}

void transport_protocol_resume_deferred(transport_conn_t *conn) {
  if (!conn->tls_deferred || !transport_tls_application_allowed(conn))
    return;
  /* Pop owned stream entries rather than walking Quicly's mutable hash table:
   * application callbacks can open/reset streams while controls are replayed.
   */
  if (conn->stream &&
      ((transport_stream_ctx_t *)conn->stream->data)->tls_deferred)
    dispatch_stream(conn, conn->stream);
  while (conn->tls_deferred_head && transport_tls_application_allowed(conn))
    dispatch_stream(conn, conn->tls_deferred_head);
}

static void on_receive(quicly_stream_t *stream, size_t off, const void *src,
                       size_t len) {
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  if (!conn)
    return;
  bool allowed = transport_tls_application_allowed(conn);
  if (!allowed) {
    if (len == 0 || conn->tls.exchange == QLINQ_TLS_EXCHANGE_REJECTED)
      return;
    transport_stream_ctx_t *ctx = stream->data;
    enum {
      STREAM_PENDING_MAX = 64 * 1024,
      CONNECTION_PENDING_MAX = 256 * 1024
    };
    if (off > STREAM_PENDING_MAX || len > STREAM_PENDING_MAX - off) {
      conn->transport->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "pending TLS stream bound exceeded");
      return;
    }
    size_t extent = off + len > ctx->tls_deferred_extent
                        ? off + len
                        : ctx->tls_deferred_extent;
    size_t growth = extent - ctx->tls_deferred_extent;
    if (growth > CONNECTION_PENDING_MAX - conn->tls_deferred_bytes) {
      conn->transport->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "pending TLS connection bound exceeded");
      return;
    }
    if (!ctx->tls_deferred) {
      ctx->tls_deferred_next = conn->tls_deferred_head;
      conn->tls_deferred_head = stream;
    }
    ctx->tls_deferred = conn->tls_deferred = true;
    conn->tls_deferred_bytes += growth;
    ctx->tls_deferred_extent = extent;
  }
  if (transport_stream_ingress_receive(stream, off, src, len) != 0 || !allowed)
    return;
  dispatch_stream(conn, stream);
}

static void on_stop_sending(quicly_stream_t *stream, quicly_error_t err) {
  (void)err;
  transport_stream_ctx_t *ctx = (transport_stream_ctx_t *)stream->data;
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  if (ctx && ctx->is_control) {
    quicly_close(stream->conn, 0, "");
  } else if (conn) {
    /* quicly resets sendstate before invoking on_send_stop */
    transport_subscriptions_clear_stream(&conn->send_subscriptions, stream);
  }
}

static void on_receive_reset(quicly_stream_t *stream, quicly_error_t err) {
  (void)err;
  transport_stream_ctx_t *ctx = (transport_stream_ctx_t *)stream->data;
  if (ctx && ctx->is_control) {
    quicly_close(stream->conn, 0, "");
  } else if (quicly_stream_has_send_side(quicly_is_client(stream->conn),
                                         stream->stream_id) &&
             !quicly_sendstate_transfer_complete(&stream->sendstate) &&
             quicly_sendstate_eos_type(&stream->sendstate) !=
                 QUICLY_SENDSTATE_EOS_TYPE_RESET) {
    quicly_reset_stream(stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0));
  }
}

static quicly_error_t on_stream_open(quicly_stream_open_t *self,
                                     quicly_stream_t *stream) {
  (void)self;
  static const quicly_stream_callbacks_t stream_callbacks = {
      on_stream_destroy,
      transport_stream_egress_shift,
      transport_stream_egress_emit,
      on_stop_sending,
      on_receive,
      on_receive_reset};
  int ret;

  if ((ret = quicly_streambuf_create(stream, sizeof(transport_stream_ctx_t))) !=
      0)
    return ret;
  stream->callbacks = &stream_callbacks;

  transport_stream_ctx_t *ctx = (transport_stream_ctx_t *)stream->data;
  ctx->owner = NULL;
  ctx->retained_frame_bytes = 0;
  ctx->tls_deferred = false;
  ctx->tls_deferred_next = NULL;
  ctx->tls_deferred_extent = 0;
  ctx->is_control = (stream->stream_id == 0);
  ctx->alias_bound = false;

  transport_conn_t *conn = *quicly_get_data(stream->conn);
  if (stream->stream_id != 0 &&
      !quicly_stream_is_unidirectional(stream->stream_id) &&
      quicly_stream_is_client_initiated(stream->stream_id) !=
          quicly_is_client(stream->conn)) {
    if (conn)
      (void)close_protocol_error(
          conn, "protocol error: unexpected bidirectional stream");
    else
      quicly_close(stream->conn, TRANSPORT_APP_ERROR_PROTOCOL,
                   "protocol error: unexpected bidirectional stream");
    return 0;
  }
  if (conn && ctx->is_control) {
    conn->stream = stream;
  }

  return 0;
}

static bool completed_contains(const transport_conn_t *conn, uint8_t alias,
                               uint64_t generation, uint64_t group_id,
                               uint64_t object_id) {
  if (!conn->receive)
    return false;
  size_t bucket = transport_receive_bucket(alias, group_id, object_id);
  for (uint16_t ref = conn->receive->completed_buckets[bucket]; ref != 0;) {
    size_t i = ref - 1U;
    ref = conn->receive->completed_objects[i].hash_next;
    if (conn->receive->completed_objects[i].active &&
        conn->receive->completed_objects[i].alias == alias &&
        conn->receive->completed_objects[i].generation == generation &&
        conn->receive->completed_objects[i].group_id == group_id &&
        conn->receive->completed_objects[i].object_id == object_id)
      return true;
  }
  return false;
}

static void completed_remember(transport_conn_t *conn, uint8_t alias,
                               uint64_t generation, uint64_t group_id,
                               uint64_t object_id) {
  size_t completed = conn->receive->completed_cursor;
  conn->receive->completed_cursor = (completed + 1U) % QLINQ_COMPLETED_OBJECTS;
  if (conn->receive->completed_objects[completed].active) {
    size_t bucket = transport_receive_bucket(
        conn->receive->completed_objects[completed].alias,
        conn->receive->completed_objects[completed].group_id,
        conn->receive->completed_objects[completed].object_id);
    uint16_t *link = &conn->receive->completed_buckets[bucket];
    while (*link != 0 && *link != completed + 1U)
      link = &conn->receive->completed_objects[*link - 1U].hash_next;
    if (*link != 0)
      *link = conn->receive->completed_objects[completed].hash_next;
  }
  size_t bucket = transport_receive_bucket(alias, group_id, object_id);
  conn->receive->completed_objects[completed].hash_next =
      conn->receive->completed_buckets[bucket];
  conn->receive->completed_buckets[bucket] = (uint16_t)(completed + 1U);
  conn->receive->completed_objects[completed].active = true;
  conn->receive->completed_objects[completed].alias = alias;
  conn->receive->completed_objects[completed].generation = generation;
  conn->receive->completed_objects[completed].group_id = group_id;
  conn->receive->completed_objects[completed].object_id = object_id;
}

static bool receive_subscription_alive(transport_conn_t *conn, uint8_t alias,
                                       uint64_t generation) {
  if (!conn || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return false;
  transport_subscription_state_t *st =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  return st && st->generation == generation;
}

static bool framed_assembler_live(transport_conn_t *conn,
                                  const frame_assembler_t *asm_slot,
                                  uint8_t alias, uint64_t generation,
                                  uint64_t group_id, uint64_t object_id) {
  return receive_subscription_alive(conn, alias, generation) &&
         asm_slot->total_symbols != 0 && asm_slot->track_id == alias &&
         asm_slot->group_id == group_id && asm_slot->object_id == object_id;
}

static void emit_object_expired_event(transport_t *t, transport_conn_t *conn,
                                      const moq_track_id_t *track,
                                      uint64_t group_id, uint64_t object_id,
                                      uint16_t sym_index, uint16_t sym_span,
                                      uint16_t data_symbols,
                                      bool symbol_framed) {
  t->stats.ep.records_expired_at_playout++;
  transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT_EXPIRED,
                          .conn = conn,
                          .track_id = *track,
                          .block_symbol_index = sym_index,
                          .block_symbol_span = sym_span,
                          .block_data_symbols = data_symbols,
                          .block_symbol_framed = symbol_framed,
                          .object = {.track_id = *track,
                                     .group_id = group_id,
                                     .object_id = object_id}};
  transport_emit_event(t, &ev);
}

static void emit_object_record_event(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track,
    uint64_t group_id, uint64_t object_id, const uint8_t *data, size_t size,
    bool is_keyframe, uint8_t priority, uint16_t sym_index, uint16_t sym_span,
    uint16_t data_symbols, bool symbol_framed, bool has_deadline,
    uint64_t expires_ns, bool early_pass) {
  if (early_pass)
    t->stats.ep.early_records_delivered++;
  transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT,
                          .conn = conn,
                          .track_id = *track,
                          .block_symbol_index = sym_index,
                          .block_symbol_span = sym_span,
                          .block_data_symbols = data_symbols,
                          .block_symbol_framed = symbol_framed,
                          .has_playout_deadline = has_deadline,
                          .playout_expires_ns = expires_ns,
                          .object = {.track_id = *track,
                                     .group_id = group_id,
                                     .object_id = object_id,
                                     .data = data,
                                     .size = size,
                                     .is_keyframe = is_keyframe,
                                     .priority = priority}};
  transport_emit_event(t, &ev);
}

static void emit_fec_record_or_expired(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track,
    uint64_t group_id, uint64_t object_id, const uint8_t *data, size_t size,
    bool is_keyframe, uint8_t priority, uint16_t sym_index, uint16_t sym_span,
    uint16_t data_symbols, bool symbol_framed, bool has_deadline,
    uint64_t expires_ns, bool early_pass) {
  if (has_deadline && transport_now_ns(t) >= expires_ns) {
    emit_object_expired_event(t, conn, track, group_id, object_id, sym_index,
                              sym_span, data_symbols, symbol_framed);
    return;
  }
  emit_object_record_event(t, conn, track, group_id, object_id, data, size,
                           is_keyframe, priority, sym_index, sym_span,
                           data_symbols, symbol_framed, has_deadline,
                           expires_ns, early_pass);
}

static bool decode_wire_playout_deadline(uint64_t wire_budget_us,
                                         uint64_t owd_deduct_us,
                                         uint64_t now_ns, bool *out_unlimited,
                                         uint64_t *out_expires_ns) {
  *out_unlimited = false;
  *out_expires_ns = 0U;
  if (wire_budget_us == QLINQ_WIRE_BUDGET_NONE)
    return false;
  if (wire_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE) {
    *out_unlimited = true;
    return true;
  }
  if (wire_budget_us == QLINQ_WIRE_BUDGET_EXPIRED ||
      wire_budget_us <= owd_deduct_us) {
    *out_expires_ns = 1U;
    return true;
  }
  uint64_t rem_us = wire_budget_us - owd_deduct_us;
  uint64_t rem_ns = rem_us > UINT64_MAX / UINT64_C(1000)
                        ? UINT64_MAX
                        : rem_us * UINT64_C(1000);
  *out_expires_ns = now_ns > UINT64_MAX - rem_ns ? UINT64_MAX : now_ns + rem_ns;
  return true;
}

static uint64_t symbol_origin_elapsed_ns(uint64_t origin_time_ns,
                                         uint64_t send_time_ns,
                                         uint64_t owd_deduct_us) {
  uint64_t tx_res_ns = origin_time_ns != 0 && send_time_ns > origin_time_ns
                           ? send_time_ns - origin_time_ns
                           : 0U;
  uint64_t owd_ns = owd_deduct_us > UINT64_MAX / UINT64_C(1000)
                        ? UINT64_MAX
                        : owd_deduct_us * UINT64_C(1000);
  return tx_res_ns > UINT64_MAX - owd_ns ? UINT64_MAX : tx_res_ns + owd_ns;
}

static bool ensure_delivery_buffer(transport_t *t, size_t needed) {
  if (needed <= t->delivery_buffer_capacity)
    return true;
  size_t next_cap =
      t->delivery_buffer_capacity ? t->delivery_buffer_capacity : 4096U;
  while (next_cap < needed) {
    if (next_cap > SIZE_MAX / 2U) {
      next_cap = needed;
      break;
    }
    next_cap *= 2U;
  }
  uint8_t *grown = realloc(t->delivery_buffer, next_cap);
  if (!grown)
    return false;
  t->delivery_buffer = grown;
  t->delivery_buffer_capacity = next_cap;
  return true;
}

static bool completed_frame_contains(const transport_conn_t *conn,
                                     uint8_t alias, uint64_t generation,
                                     uint64_t group_id, uint64_t frame_id) {
  if (!conn->receive)
    return false;
  for (size_t i = 0; i < 64U; i++) {
    if (conn->receive->completed_frames[i].active &&
        conn->receive->completed_frames[i].alias == alias &&
        conn->receive->completed_frames[i].generation == generation &&
        conn->receive->completed_frames[i].group_id == group_id &&
        conn->receive->completed_frames[i].frame_id == frame_id)
      return true;
  }
  return false;
}

static void completed_frame_remember(transport_conn_t *conn, uint8_t alias,
                                     uint64_t generation, uint64_t group_id,
                                     uint64_t frame_id) {
  if (!conn->receive)
    return;
  size_t idx = conn->receive->completed_frame_cursor % 64U;
  conn->receive->completed_frame_cursor = (idx + 1U) % 64U;
  conn->receive->completed_frames[idx].active = true;
  conn->receive->completed_frames[idx].alias = alias;
  conn->receive->completed_frames[idx].generation = generation;
  conn->receive->completed_frames[idx].group_id = group_id;
  conn->receive->completed_frames[idx].frame_id = frame_id;
}

static void deliver_subblock_slice(
    transport_t *t, transport_conn_t *tconn,
    const moq_track_id_t *resolved_track, uint8_t alias, uint64_t generation,
    uint64_t group_id, uint64_t frame_id, uint8_t sub_idx, uint8_t sub_cnt,
    uint8_t *slice_buf, size_t slice_len, bool is_keyframe, uint8_t priority,
    bool has_playout_deadline, uint64_t playout_expires_ns) {
  if (completed_frame_contains(tconn, alias, generation, group_id, frame_id)) {
    free(slice_buf);
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }
  size_t slot = SIZE_MAX;
  size_t lru = 0;
  for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
    if (tconn->receive->subblock_frames[i].active &&
        tconn->receive->subblock_frames[i].alias == alias &&
        tconn->receive->subblock_frames[i].generation == generation &&
        tconn->receive->subblock_frames[i].group_id == group_id &&
        tconn->receive->subblock_frames[i].frame_id == frame_id) {
      slot = i;
      break;
    }
    if (slot == SIZE_MAX && !tconn->receive->subblock_frames[i].active)
      slot = i;
    if (tconn->receive->subblock_frames[i].active &&
        tconn->receive->subblock_frames[i].last_activity_ms <
            tconn->receive->subblock_frames[lru].last_activity_ms)
      lru = i;
  }
  if (slot == SIZE_MAX) {
    slot = lru;
    /* terminal eviction of stalled multi-subblock frame prevents duplicates */
    completed_frame_remember(tconn, tconn->receive->subblock_frames[slot].alias,
                             tconn->receive->subblock_frames[slot].generation,
                             tconn->receive->subblock_frames[slot].group_id,
                             tconn->receive->subblock_frames[slot].frame_id);
    for (size_t j = 0; j < QLINQ_MAX_SUBBLOCKS_PER_FRAME; j++)
      free(tconn->receive->subblock_frames[slot].slices[j]);
    memset(&tconn->receive->subblock_frames[slot], 0,
           sizeof(tconn->receive->subblock_frames[slot]));
  }
  if (!tconn->receive->subblock_frames[slot].active) {
    tconn->receive->subblock_frames[slot].active = true;
    tconn->receive->subblock_frames[slot].alias = alias;
    tconn->receive->subblock_frames[slot].generation = generation;
    tconn->receive->subblock_frames[slot].group_id = group_id;
    tconn->receive->subblock_frames[slot].frame_id = frame_id;
    tconn->receive->subblock_frames[slot].subblock_count = sub_cnt;
    tconn->receive->subblock_frames[slot].priority = priority;
    tconn->receive->subblock_frames[slot].is_keyframe = is_keyframe;
    tconn->receive->subblock_frames[slot].has_playout_deadline =
        has_playout_deadline;
    tconn->receive->subblock_frames[slot].playout_expires_ns =
        playout_expires_ns;
  } else if (tconn->receive->subblock_frames[slot].subblock_count != sub_cnt) {
    free(slice_buf);
    t->stats.ep.malformed_datagrams++;
    tconn->malformed_datagrams++;
    return;
  } else if (has_playout_deadline &&
             (!tconn->receive->subblock_frames[slot].has_playout_deadline ||
              playout_expires_ns <
                  tconn->receive->subblock_frames[slot].playout_expires_ns)) {
    tconn->receive->subblock_frames[slot].has_playout_deadline = true;
    tconn->receive->subblock_frames[slot].playout_expires_ns =
        playout_expires_ns;
  }
  if (tconn->receive->subblock_frames[slot].slices[sub_idx] != NULL) {
    free(slice_buf);
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }
  if (slice_len > tconn->negotiated_limits.max_fec_record_bytes -
                      tconn->receive->subblock_frames[slot].total_bytes) {
    free(slice_buf);
    for (size_t j = 0; j < QLINQ_MAX_SUBBLOCKS_PER_FRAME; j++)
      free(tconn->receive->subblock_frames[slot].slices[j]);
    memset(&tconn->receive->subblock_frames[slot], 0,
           sizeof(tconn->receive->subblock_frames[slot]));
    t->stats.ep.malformed_datagrams++;
    tconn->malformed_datagrams++;
    return;
  }
  tconn->receive->subblock_frames[slot].slices[sub_idx] = slice_buf;
  tconn->receive->subblock_frames[slot].slice_lens[sub_idx] = slice_len;
  tconn->receive->subblock_frames[slot].total_bytes += slice_len;
  tconn->receive->subblock_frames[slot].received_subblocks++;
  tconn->receive->subblock_frames[slot].last_activity_ms = transport_now_ms(t);
  if (is_keyframe)
    tconn->receive->subblock_frames[slot].is_keyframe = true;

  if (tconn->receive->subblock_frames[slot].received_subblocks < sub_cnt)
    return;

  size_t total_len = tconn->receive->subblock_frames[slot].total_bytes;
  if (total_len == 0 || !ensure_delivery_buffer(t, total_len)) {
    for (size_t j = 0; j < QLINQ_MAX_SUBBLOCKS_PER_FRAME; j++)
      free(tconn->receive->subblock_frames[slot].slices[j]);
    memset(&tconn->receive->subblock_frames[slot], 0,
           sizeof(tconn->receive->subblock_frames[slot]));
    return;
  }
  size_t off = 0;
  for (uint8_t j = 0; j < sub_cnt; j++) {
    size_t slen = tconn->receive->subblock_frames[slot].slice_lens[j];
    if (slen > 0)
      memcpy(t->delivery_buffer + off,
             tconn->receive->subblock_frames[slot].slices[j], slen);
    free(tconn->receive->subblock_frames[slot].slices[j]);
    off += slen;
  }
  bool kf = tconn->receive->subblock_frames[slot].is_keyframe;
  uint8_t prio = tconn->receive->subblock_frames[slot].priority;
  bool sb_has_dl = tconn->receive->subblock_frames[slot].has_playout_deadline;
  uint64_t sb_exp_ns = tconn->receive->subblock_frames[slot].playout_expires_ns;
  memset(&tconn->receive->subblock_frames[slot], 0,
         sizeof(tconn->receive->subblock_frames[slot]));
  completed_frame_remember(tconn, alias, generation, group_id, frame_id);

  emit_fec_record_or_expired(t, tconn, resolved_track, group_id, frame_id,
                             t->delivery_buffer, total_len, kf, prio, 0, 1U, 1U,
                             false, sb_has_dl, sb_exp_ns, false);
}

static void resolve_origin_budget_playout_ns(const frame_assembler_t *asm_slot,
                                             uint64_t origin_budget_us,
                                             bool fallback_has_deadline,
                                             uint64_t fallback_expires_ns,
                                             bool *out_has_deadline,
                                             uint64_t *out_expires_ns) {
  if (origin_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE) {
    *out_has_deadline = false;
    *out_expires_ns = 0U;
    return;
  }
  if (origin_budget_us == QLINQ_WIRE_BUDGET_NONE) {
    *out_has_deadline = fallback_has_deadline;
    *out_expires_ns = fallback_has_deadline ? fallback_expires_ns : 0U;
    return;
  }
  *out_has_deadline = true;
  if (origin_budget_us == QLINQ_WIRE_BUDGET_EXPIRED) {
    *out_expires_ns = 1U;
    return;
  }
  uint64_t budget_ns = origin_budget_us > UINT64_MAX / UINT64_C(1000)
                           ? UINT64_MAX
                           : origin_budget_us * UINT64_C(1000);
  if (budget_ns <= asm_slot->origin_elapsed_ns) {
    *out_expires_ns = 1U;
    return;
  }
  uint64_t rem_ns = budget_ns - asm_slot->origin_elapsed_ns;
  *out_expires_ns = asm_slot->first_symbol_time_ns > UINT64_MAX - rem_ns
                        ? UINT64_MAX
                        : asm_slot->first_symbol_time_ns + rem_ns;
}

static void resolve_symbol_playout_ns(const frame_assembler_t *asm_slot,
                                      uint64_t sym_budget_us,
                                      bool *out_has_deadline,
                                      uint64_t *out_expires_ns) {
  resolve_origin_budget_playout_ns(
      asm_slot, sym_budget_us, asm_slot->has_playout_deadline,
      asm_slot->playout_expires_ns, out_has_deadline, out_expires_ns);
}

/* unpack and emit any ready symbol-framed records; returns false on malformed
 */
static bool scan_and_deliver_framed_symbols(
    transport_t *t, transport_conn_t *tconn, frame_assembler_t *asm_slot,
    const moq_track_id_t *resolved_track, uint8_t alias, uint64_t generation,
    bool early_pass) {
  uint64_t group_id = asm_slot->group_id;
  uint64_t object_id = asm_slot->object_id;
  uint16_t scan_limit =
      asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;

  /* check if this block is a sub-block of a multi-subblock frame */
  for (uint16_t s = 0; s < scan_limit; s++) {
    if (!asm_slot->received_mask[s])
      continue;
    qlinq_wire_symbol_frame_t probe;
    if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[s],
                                       asm_slot->symbol_size, &probe, NULL,
                                       NULL) != QLINQ_WIRE_OK)
      return false;
    if (probe.subblock) {
      if (early_pass || !asm_slot->k_known)
        return true;
      size_t total_slice = 0;
      for (uint16_t j = 0; j < asm_slot->data_symbols; j++) {
        qlinq_wire_symbol_frame_t sf;
        if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[j],
                                           asm_slot->symbol_size, &sf, NULL,
                                           NULL) != QLINQ_WIRE_OK ||
            !sf.subblock || sf.frame_id != probe.frame_id ||
            sf.subblock_index != probe.subblock_index ||
            sf.subblock_count != probe.subblock_count)
          return false;
        total_slice += sf.content_len;
      }
      if (total_slice == 0 ||
          total_slice > tconn->negotiated_limits.max_fec_record_bytes)
        return false;
      uint8_t *slice_buf = malloc(total_slice);
      if (!slice_buf)
        return true;
      size_t off = 0;
      for (uint16_t j = 0; j < asm_slot->data_symbols; j++) {
        qlinq_wire_symbol_frame_t sf;
        const uint8_t *content = NULL;
        (void)qlinq_wire_decode_symbol_frame(
            asm_slot->buffers[j], asm_slot->symbol_size, &sf, &content, NULL);
        if (sf.content_len > 0)
          memcpy(slice_buf + off, content, sf.content_len);
        off += sf.content_len;
        asm_slot->delivered_mask[j] = true;
      }
      bool kf = asm_slot->is_keyframe;
      uint8_t prio = asm_slot->priority;
      bool sb_dl = false;
      uint64_t sb_exp = 0;
      resolve_symbol_playout_ns(asm_slot, probe.budget_delta_us, &sb_dl,
                                &sb_exp);
      transport_reset_assembler(t, asm_slot);
      deliver_subblock_slice(t, tconn, resolved_track, alias, generation,
                             group_id, probe.frame_id, probe.subblock_index,
                             probe.subblock_count, slice_buf, total_slice, kf,
                             prio, sb_dl, sb_exp);
      return true;
    }
    break;
  }

  uint16_t s = 0;
  while (s < scan_limit) {
    if (!asm_slot->received_mask[s] || asm_slot->delivered_mask[s]) {
      s++;
      continue;
    }
    qlinq_wire_symbol_frame_t sf;
    const uint8_t *content = NULL;
    if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[s],
                                       asm_slot->symbol_size, &sf, &content,
                                       NULL) != QLINQ_WIRE_OK ||
        sf.subblock)
      return false;

    if (sf.kind == QLINQ_WIRE_SYM_WHOLE) {
      if (sf.content_len == 0 ||
          sf.content_len > tconn->negotiated_limits.max_fec_record_bytes)
        return false;
      bool sym_has_dl = false;
      uint64_t sym_exp_ns = 0;
      resolve_symbol_playout_ns(asm_slot, sf.budget_delta_us, &sym_has_dl,
                                &sym_exp_ns);
      bool expired = sym_has_dl && transport_now_ns(t) >= sym_exp_ns;
      if (!expired) {
        if (!ensure_delivery_buffer(t, sf.content_len))
          return true;
        memcpy(t->delivery_buffer, content, sf.content_len);
      }
      asm_slot->delivered_mask[s] = true;
      uint16_t known_k = asm_slot->k_known ? asm_slot->data_symbols : 0;
      if (expired) {
        emit_object_expired_event(t, tconn, resolved_track, group_id, object_id,
                                  s, 1U, known_k, true);
      } else {
        emit_object_record_event(
            t, tconn, resolved_track, group_id, object_id, t->delivery_buffer,
            sf.content_len, asm_slot->is_keyframe, asm_slot->priority, s, 1U,
            known_k, true, sym_has_dl, sym_exp_ns, early_pass);
      }
      if (!framed_assembler_live(tconn, asm_slot, alias, generation, group_id,
                                 object_id))
        return true;
      scan_limit =
          asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;
      s++;
      continue;
    }

    if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
      if (sf.content_len < QLINQ_WIRE_SUBRECORD_HEADER_SIZE ||
          sf.content_len > QLINQ_FEC_MAX_SYMBOL_SIZE)
        return false;
      qlinq_wire_cursor_t check = {content, sf.content_len};
      uint64_t expires[QLINQ_MAX_COALESCED_SUBRECORDS];
      bool has_deadline[QLINQ_MAX_COALESCED_SUBRECORDS];
      size_t sub_count = 0;
      while (check.remaining != 0) {
        const uint8_t *rec = NULL;
        size_t rlen = 0;
        uint64_t sdelta = 0;
        if (!qlinq_wire_next_subrecord(&check, &rec, &rlen, &sdelta) ||
            rlen == 0 || rlen > tconn->negotiated_limits.max_fec_record_bytes ||
            sub_count >= QLINQ_MAX_COALESCED_SUBRECORDS)
          return false;
        resolve_symbol_playout_ns(asm_slot, sdelta, &has_deadline[sub_count],
                                  &expires[sub_count]);
        sub_count++;
      }
      if (sub_count == 0)
        return false;
      /* the application can reenter receive and recycle the assembler */
      uint8_t multi_copy[QLINQ_FEC_MAX_SYMBOL_SIZE];
      memcpy(multi_copy, content, sf.content_len);
      asm_slot->delivered_mask[s] = true;
      uint16_t known_k = asm_slot->k_known ? asm_slot->data_symbols : 0;
      bool kf = asm_slot->is_keyframe;
      uint8_t prio = asm_slot->priority;
      qlinq_wire_cursor_t cur = {multi_copy, sf.content_len};
      for (size_t idx = 0; idx < sub_count; idx++) {
        const uint8_t *rec = NULL;
        size_t rlen = 0;
        (void)qlinq_wire_next_subrecord(&cur, &rec, &rlen, NULL);
        emit_fec_record_or_expired(
            t, tconn, resolved_track, group_id, object_id, rec, rlen, kf, prio,
            s, idx + 1U == sub_count ? 1U : 0U, known_k, true,
            has_deadline[idx], expires[idx], early_pass);
        if (!receive_subscription_alive(tconn, alias, generation))
          return true;
      }
      if (!framed_assembler_live(tconn, asm_slot, alias, generation, group_id,
                                 object_id))
        return true;
      scan_limit =
          asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;
      s++;
      continue;
    }

    if (sf.kind == QLINQ_WIRE_SYM_FRAG_START) {
      if (sf.content_len == 0)
        return false;
      size_t total_frag = sf.content_len;
      uint16_t end_s = 0;
      bool found_end = false;
      bool missing_mid = false;
      for (uint16_t e = (uint16_t)(s + 1U); e < scan_limit; e++) {
        if (!asm_slot->received_mask[e]) {
          missing_mid = true;
          s = (uint16_t)(e + 1U);
          break;
        }
        qlinq_wire_symbol_frame_t sfe;
        if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[e],
                                           asm_slot->symbol_size, &sfe, NULL,
                                           NULL) != QLINQ_WIRE_OK ||
            sfe.subblock || sfe.content_len == 0 ||
            (sfe.kind != QLINQ_WIRE_SYM_FRAG_CONT &&
             sfe.kind != QLINQ_WIRE_SYM_FRAG_END))
          return false;
        if (sfe.content_len >
            tconn->negotiated_limits.max_fec_record_bytes - total_frag)
          return false;
        total_frag += sfe.content_len;
        if (sfe.kind == QLINQ_WIRE_SYM_FRAG_END) {
          end_s = e;
          found_end = true;
          break;
        }
      }
      if (missing_mid)
        continue;
      if (!found_end) {
        if (!early_pass && asm_slot->k_known)
          return false;
        break;
      }
      bool frag_has_dl = false;
      uint64_t frag_exp_ns = 0;
      resolve_symbol_playout_ns(asm_slot, sf.budget_delta_us, &frag_has_dl,
                                &frag_exp_ns);
      bool expired = frag_has_dl && transport_now_ns(t) >= frag_exp_ns;
      if (!expired) {
        if (!ensure_delivery_buffer(t, total_frag))
          return true;
        size_t off = 0;
        for (uint16_t j = s; j <= end_s; j++) {
          qlinq_wire_symbol_frame_t sfj;
          const uint8_t *cj = NULL;
          (void)qlinq_wire_decode_symbol_frame(
              asm_slot->buffers[j], asm_slot->symbol_size, &sfj, &cj, NULL);
          memcpy(t->delivery_buffer + off, cj, sfj.content_len);
          off += sfj.content_len;
        }
      }
      for (uint16_t j = s; j <= end_s; j++)
        asm_slot->delivered_mask[j] = true;
      uint16_t span = (uint16_t)(end_s - s + 1U);
      uint16_t known_k = asm_slot->k_known ? asm_slot->data_symbols : 0;
      if (expired) {
        emit_object_expired_event(t, tconn, resolved_track, group_id, object_id,
                                  s, span, known_k, true);
      } else {
        emit_object_record_event(
            t, tconn, resolved_track, group_id, object_id, t->delivery_buffer,
            total_frag, asm_slot->is_keyframe, asm_slot->priority, s, span,
            known_k, true, frag_has_dl, frag_exp_ns, early_pass);
      }
      if (!framed_assembler_live(tconn, asm_slot, alias, generation, group_id,
                                 object_id))
        return true;
      scan_limit =
          asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;
      s = (uint16_t)(end_s + 1U);
      continue;
    }

    /* FRAG_CONT or FRAG_END waiting for an earlier missing FRAG_START */
    if (!early_pass && asm_slot->k_known)
      return false;
    s++;
  }
  return true;
}

static inline void assembler_open_gap(frame_assembler_t *asm_slot,
                                      int64_t now_ms) {
  if (!asm_slot->gap_opened) {
    asm_slot->gap_opened = true;
    asm_slot->gap_opened_at_ms = now_ms;
  }
}

static void record_fec_object_completed(transport_t *t, bool got_all_data,
                                        int64_t first_symbol_time_ms) {
  int64_t completed_ms = transport_now_ms(t);
  uint64_t elapsed_ms = completed_ms > first_symbol_time_ms
                            ? (uint64_t)(completed_ms - first_symbol_time_ms)
                            : 0;
  t->stats.ep.fec_assembly_ms_total += elapsed_ms;
  if (elapsed_ms > t->stats.ep.fec_assembly_ms_max)
    t->stats.ep.fec_assembly_ms_max = elapsed_ms;
  t->stats.ep.fec_objects_recovered++;
  if (!got_all_data)
    t->stats.ep.fec_objects_decoded++;
}

/* attempt block completion once final K is known and >= K symbols exist */
static bool try_complete_assembler(transport_t *t, transport_conn_t *tconn,
                                   frame_assembler_t *asm_slot,
                                   const moq_track_id_t *resolved_track,
                                   uint8_t track_id, uint64_t generation,
                                   bool rateless, bool rateless_data) {
  if (!asm_slot || asm_slot->total_symbols == 0 || !asm_slot->k_known ||
      asm_slot->data_symbols == 0 ||
      asm_slot->received_count < asm_slot->data_symbols)
    return true;

  uint16_t data_symbols = asm_slot->data_symbols;
  uint16_t total_symbols = asm_slot->total_symbols;
  uint16_t symbol_size = asm_slot->symbol_size;
  uint32_t original_size = asm_slot->original_size;
  uint64_t group_id = asm_slot->group_id;
  uint64_t object_id = asm_slot->object_id;

  bool got_all_data = true;
  for (size_t i = 0; i < data_symbols; i++) {
    if (!asm_slot->received_mask[i]) {
      got_all_data = false;
      break;
    }
  }

  bool success = false;
  bool rank_deficient_rq = false;
  if (got_all_data) {
    success = true;
  } else {
    size_t parity_symbols = total_symbols - data_symbols;
    if (parity_symbols > 0) {
      fec_type_t fec_type = fec_select_type(rateless, total_symbols);
      fec_t *fec = transport_fec_cache_get(
          &t->fec_cache, fec_type, data_symbols, parity_symbols, symbol_size);
      if (fec) {
        for (size_t i = 0; i < total_symbols; i++)
          asm_slot->missing_mask[i] = !asm_slot->received_mask[i];
        fec_decode_status_t status =
            fec_decode_ex(fec, asm_slot->buffers, asm_slot->missing_mask);
        success = (status == FEC_DECODE_OK);
        rank_deficient_rq =
            (fec_type == FEC_RAPTORQ && status == FEC_DECODE_RANK_DEFICIENT);
        if (success) {
          for (size_t i = 0; i < data_symbols; i++)
            asm_slot->received_mask[i] = true;
          asm_slot->received_count = data_symbols;
        }
      }
    }
  }

  if (!success) {
    if (rank_deficient_rq) {
      /* raptorq rank deficiency: request additional IR slack beyond received */
      uint16_t extra = asm_slot->received_count > data_symbols
                           ? (uint16_t)(asm_slot->received_count - data_symbols)
                           : 0U;
      uint16_t needed =
          extra < QLINQ_FEC_MAX_TOTAL_SYMBOLS - QLINQ_HARQ_IR_SLACK
              ? (uint16_t)(extra + QLINQ_HARQ_IR_SLACK)
              : QLINQ_FEC_MAX_TOTAL_SYMBOLS;
      if (needed > asm_slot->ir_slack)
        asm_slot->ir_slack = needed;
      assembler_open_gap(asm_slot, transport_now_ms(t));
    }
    return true;
  }

  int64_t first_symbol_time_ms = asm_slot->first_symbol_time_ms;
  transport_subscription_state_t *sub_state = transport_subscriptions_get_state(
      &tconn->receive_subscriptions, track_id);
  if (asm_slot->symbol_framed) {
    completed_remember(tconn, track_id, generation, group_id, object_id);
    if (sub_state)
      transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
    bool ok = scan_and_deliver_framed_symbols(
        t, tconn, asm_slot, resolved_track, track_id, generation, false);
    if (framed_assembler_live(tconn, asm_slot, track_id, generation, group_id,
                              object_id)) {
      transport_reset_assembler(t, asm_slot);
    }
    if (!ok)
      return false;
    if (receive_subscription_alive(tconn, track_id, generation) &&
        rateless_data)
      transport_recovery_delivered(tconn, track_id, group_id, object_id);
    record_fec_object_completed(t, got_all_data, first_symbol_time_ms);
    return true;
  }

  if (!ensure_delivery_buffer(t, original_size)) {
    transport_reset_assembler(t, asm_slot);
    return true;
  }
  uint8_t *full_data = t->delivery_buffer;
  size_t bytes_left = original_size;
  for (size_t i = 0; i < data_symbols; i++) {
    size_t chunk = (bytes_left < symbol_size) ? bytes_left : symbol_size;
    if (chunk > 0) {
      memcpy(full_data + i * symbol_size, asm_slot->buffers[i], chunk);
      bytes_left -= chunk;
    }
  }
  bool kf = asm_slot->is_keyframe;
  uint8_t completed_priority = asm_slot->priority;
  bool unframed_has_dl = asm_slot->has_playout_deadline;
  uint64_t unframed_exp_ns = asm_slot->playout_expires_ns;
  transport_reset_assembler(t, asm_slot);
  bool grouped =
      transport_get_receive_track_profile(t, resolved_track).grouped_records;

  if (grouped) {
    qlinq_wire_cursor_t check = {full_data, original_size};
    size_t rec_count = 0;
    while (check.remaining != 0) {
      const uint8_t *rec = NULL;
      size_t rlen = 0;
      if (!qlinq_wire_next_record(&check, &rec, &rlen) || rlen == 0 ||
          rlen > tconn->negotiated_limits.max_fec_record_bytes)
        return false;
      rec_count++;
    }
    if (rec_count == 0)
      return false;
    completed_remember(tconn, track_id, generation, group_id, object_id);
    if (sub_state)
      transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
    if (rateless_data)
      transport_recovery_delivered(tconn, track_id, group_id, object_id);
    record_fec_object_completed(t, got_all_data, first_symbol_time_ms);
    uint8_t *owned_copy = NULL;
    const uint8_t *walk_buf = full_data;
    if (rec_count > 1U) {
      owned_copy = malloc(original_size);
      if (!owned_copy)
        return true;
      memcpy(owned_copy, full_data, original_size);
      walk_buf = owned_copy;
    }
    qlinq_wire_cursor_t cur = {walk_buf, original_size};
    for (size_t idx = 0; idx < rec_count; idx++) {
      const uint8_t *rec = NULL;
      size_t rlen = 0;
      (void)qlinq_wire_next_record(&cur, &rec, &rlen);
      emit_fec_record_or_expired(t, tconn, resolved_track, group_id, object_id,
                                 rec, rlen, kf, completed_priority, 0,
                                 (idx + 1U == rec_count) ? 1U : 0U, 1U, true,
                                 unframed_has_dl, unframed_exp_ns, false);
      if (!receive_subscription_alive(tconn, track_id, generation))
        break;
    }
    free(owned_copy);
    return true;
  }

  completed_remember(tconn, track_id, generation, group_id, object_id);
  if (sub_state)
    transport_dedup_mark_terminal(&sub_state->dedup, group_id, object_id);
  if (rateless_data)
    transport_recovery_delivered(tconn, track_id, group_id, object_id);
  record_fec_object_completed(t, got_all_data, first_symbol_time_ms);
  emit_fec_record_or_expired(t, tconn, resolved_track, group_id, object_id,
                             full_data, original_size, kf, completed_priority,
                             0, 1U, 1U, false, unframed_has_dl, unframed_exp_ns,
                             false);
  return true;
}

static bool receive_block_frontier(transport_t *t, transport_conn_t *conn,
                                   ptls_iovec_t input) {
  qlinq_wire_block_frontier_t frontier;
  if (!conn->authenticated ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_BLOCK_FRONTIER) == 0 ||
      qlinq_wire_decode_block_frontier(input.base, input.len, &frontier) !=
          QLINQ_WIRE_OK)
    return close_protocol_error(conn, "protocol error: invalid block frontier");

  moq_track_id_t resolved_track;
  if (transport_subscriptions_find_by_alias(
          &conn->receive_subscriptions, frontier.alias, &resolved_track) != 0) {
    if (transport_subscriptions_find_retired_by_alias(
            &conn->receive_subscriptions, frontier.alias, &resolved_track) ==
            0 &&
        (resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) == 0)
      return true;
    return close_protocol_error(conn, "protocol error: unknown frontier alias");
  }
  if ((resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0)
    return close_protocol_error(conn,
                                "protocol error: frontier on reliable track");

  transport_subscriptions_confirm_peer_sync(&conn->receive_subscriptions,
                                            frontier.alias);
  transport_subscription_state_t *sub_state = transport_subscriptions_get_state(
      &conn->receive_subscriptions, frontier.alias);
  if (!sub_state)
    return true;
  if (!conn->receive) {
    conn->receive = calloc(1, sizeof(*conn->receive));
    if (!conn->receive) {
      t->stats.ep.resource_limit_errors++;
      return true;
    }
  }
  uint64_t generation = sub_state->generation;
  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, &resolved_track);
  bool rateless = profile.fec_rateless;
  bool rateless_data = profile.checkpoint_recovery;

  uint64_t f_now_ns = transport_now_ns(t);
  size_t f_rx_path = conn_rx_ingress_quic_path(conn);
  uint64_t f_rtt_min_us = 0;
  conn_rx_rtt_metrics_us(conn, f_rx_path, &f_rtt_min_us, NULL);
  uint8_t f_owd_mode =
      profile.policy.enabled ? profile.policy.owd_deduction_mode : 0U;
  uint64_t f_owd_us = 0;
  if (frontier.send_time_ns != 0 && f_rx_path < TRANSPORT_MAX_QUIC_PATHS) {
    uint64_t f_rtt_inf_ns = conn_rx_rtt_inflation_ns(conn, f_rx_path);
    f_owd_us = transport_rx_owd_filter_deduct_ex_us(
        &conn->rx_telemetry[f_rx_path].owd_filter, frontier.send_time_ns,
        f_now_ns, f_rtt_min_us, f_rtt_inf_ns, f_owd_mode, NULL);
  } else {
    int64_t f_min_delta = 0;
    bool f_delta_init = false;
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
      int64_t cand = 0;
      if (transport_owd_min_filter_current(&conn->rx_telemetry[p].owd_filter,
                                           f_now_ns, &cand) &&
          (!f_delta_init || cand < f_min_delta)) {
        f_min_delta = cand;
        f_delta_init = true;
      }
    }
    f_owd_us = frontier.send_time_ns != 0
                   ? transport_rx_owd_deduct_us(&f_min_delta, &f_delta_init,
                                                frontier.send_time_ns, f_now_ns,
                                                f_rtt_min_us, f_owd_mode, NULL)
                   : (f_owd_mode != 0 ? f_rtt_min_us : (f_rtt_min_us / 2U));
  }
  bool f_unlimited = false;
  uint64_t f_expires_ns = 0;
  bool f_has_dl_info =
      decode_wire_playout_deadline(frontier.remaining_budget_us, f_owd_us,
                                   f_now_ns, &f_unlimited, &f_expires_ns);

  if (!transport_dedup_remember_frontier_ex(
          &sub_state->dedup, frontier.group_id, frontier.object_id,
          frontier.final_k, frontier.group_end, f_has_dl_info, f_unlimited,
          f_expires_ns))
    return close_protocol_error(conn,
                                "protocol error: conflicting block frontier");
  if (f_has_dl_info)
    transport_recovery_note_object_deadline(sub_state, frontier.group_id,
                                            frontier.object_id, f_unlimited,
                                            f_expires_ns);
  transport_dedup_note_control_group(&sub_state->dedup, frontier.group_id,
                                     frontier.object_id, frontier.group_end);

  if (completed_contains(conn, frontier.alias, generation, frontier.group_id,
                         frontier.object_id) ||
      transport_dedup_should_drop(&sub_state->dedup, frontier.group_id,
                                  frontier.object_id) ||
      (rateless_data &&
       transport_recovery_is_terminal(&sub_state->object_gap, frontier.group_id,
                                      frontier.object_id)))
    return true;

  frame_assembler_t *asm_slot = transport_find_assembler(
      conn, frontier.alias, frontier.group_id, frontier.object_id);
  if (asm_slot) {
    if (!asm_slot->symbol_framed ||
        (asm_slot->k_known && asm_slot->data_symbols != frontier.final_k))
      return close_protocol_error(conn,
                                  "protocol error: conflicting block frontier");
    if (!asm_slot->k_known) {
      for (uint16_t s = frontier.final_k; s < asm_slot->total_symbols; s++) {
        if (asm_slot->received_mask[s])
          return close_protocol_error(
              conn, "protocol error: block frontier below received source");
      }
      if (frontier.final_k > asm_slot->total_symbols) {
        if (!transport_grow_assembler(t, asm_slot, frontier.final_k,
                                      asm_slot->symbol_size))
          return true;
        asm_slot->total_symbols = frontier.final_k;
        (void)transport_dedup_load_partial(
            &sub_state->dedup, frontier.group_id, frontier.object_id,
            asm_slot->delivered_mask, asm_slot->capacity_symbols);
      }
      asm_slot->k_known = true;
      asm_slot->data_symbols = frontier.final_k;
    }
    if (f_has_dl_info && !asm_slot->playout_unlimited &&
        !asm_slot->has_playout_deadline) {
      asm_slot->playout_unlimited = f_unlimited;
      asm_slot->has_playout_deadline = !f_unlimited;
      asm_slot->playout_expires_ns = f_unlimited ? 0U : f_expires_ns;
    }
    if (!try_complete_assembler(t, conn, asm_slot, &resolved_track,
                                frontier.alias, generation, rateless,
                                rateless_data)) {
      t->stats.ep.malformed_datagrams++;
      conn->malformed_datagrams++;
    }
    if (!receive_subscription_alive(conn, frontier.alias, generation))
      return true;
    sub_state = transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                  frontier.alias);
    asm_slot = transport_find_assembler(conn, frontier.alias, frontier.group_id,
                                        frontier.object_id);
    if (asm_slot && asm_slot->total_symbols > 0 && asm_slot->k_known &&
        asm_slot->received_count < asm_slot->data_symbols)
      assembler_open_gap(asm_slot, transport_now_ms(t));
  }

  bool terminal_now = transport_dedup_should_drop(
      &sub_state->dedup, frontier.group_id, frontier.object_id);
  if (!terminal_now && profile.reactive_repair) {
    if (rateless_data) {
      int64_t f_now_ms = transport_now_ms(t);
      transport_recovery_observe_frontier(&sub_state->object_gap, f_now_ms,
                                          frontier.group_id, frontier.object_id,
                                          asm_slot != NULL);
      transport_recovery_sync_gap_deadlines(sub_state);
      transport_recovery_refill_frontier_gaps(conn, frontier.alias, f_now_ms);
    } else if (!asm_slot) {
      /* defer whole-object NACK so in-flight datagrams can arrive first */
      transport_recovery_defer_frontier_nack(
          sub_state, transport_now_ms(t), frontier.group_id, frontier.object_id,
          f_has_dl_info, f_unlimited, f_expires_ns);
    } else {
      transport_recovery_cancel_frontier_nack(sub_state, frontier.group_id,
                                              frontier.object_id);
    }
  } else if (terminal_now) {
    transport_recovery_cancel_frontier_nack(sub_state, frontier.group_id,
                                            frontier.object_id);
  }
  return true;
}

void transport_protocol_receive_datagram(transport_conn_t *tconn,
                                         ptls_iovec_t payload,
                                         bool allow_telemetry) {
  if (!tconn)
    return;

  transport_t *t = tconn->transport;
  t->stats.ep.datagrams_received++;
  tconn->datagrams_received++;
  if (!transport_tls_application_allowed(tconn) || !tconn->authenticated)
    return;

  uint8_t datagram_type;
  qlinq_wire_result_t wire_result = qlinq_wire_decode_datagram_type(
      payload.base, payload.len, &datagram_type);
  if (wire_result != QLINQ_WIRE_OK)
    goto malformed_datagram;

  if (datagram_type == QLINQ_WIRE_DATAGRAM_TELEMETRY) {
    if (!allow_telemetry)
      return;
    qlinq_wire_telemetry_t telemetry;
    if (qlinq_wire_decode_telemetry(payload.base, payload.len, &telemetry) !=
        QLINQ_WIRE_OK)
      goto malformed_datagram;
    uint64_t tel_now_ns = transport_now_ns(t);
    if (telemetry.recv_time_ns == 0) {
      size_t rx_p = conn_rx_ingress_quic_path(tconn);
      if (rx_p >= TRANSPORT_MAX_QUIC_PATHS)
        rx_p = telemetry.path_id;
      if (telemetry.send_time_ns > 0 && tel_now_ns >= telemetry.send_time_ns &&
          tel_now_ns - telemetry.send_time_ns < QLINQ_OWD_MIN_WINDOW_NS &&
          rx_p < TRANSPORT_MAX_QUIC_PATHS) {
        uint64_t sample_us =
            (tel_now_ns - telemetry.send_time_ns) / UINT64_C(1000);
        if (sample_us == 0)
          sample_us = 1U;
        transport_rx_path_telemetry_t *rx_tel = &tconn->rx_telemetry[rx_p];
        rx_tel->true_rtt_us = transport_update_true_rtt_ewma(
            rx_tel->true_rtt_us, rx_tel->true_rtt_at_ns, sample_us, tel_now_ns);
        rx_tel->true_rtt_at_ns = tel_now_ns;
        quicly_path_stats_t rx_ws;
        if (tconn->quic &&
            quicly_get_path_stats(tconn->quic, rx_p, &rx_ws) == 0) {
          rx_tel->true_rtt_acked = rx_ws.acked;
          rx_tel->true_rtt_base_srtt_us =
              transport_path_smoothed_rtt_us(&rx_ws);
        }
      }
      return;
    }
    /* The wire carries a QUIC path index, while scheduling state follows
     * physical sockets (which can be compacted after interface removal). */
    size_t pid = SIZE_MAX;
    size_t telemetry_path = telemetry.path_id;
    quicly_path_stats_t path;
    if (telemetry_path < TRANSPORT_MAX_SEND_PATHS &&
        quicly_get_path_stats(tconn->quic, telemetry_path, &path) == 0 &&
        quicly_is_path_available(tconn->quic, telemetry_path))
      pid = transport_socket_for_source(t, &path.local.sa);
    if (pid == SIZE_MAX)
      return; /* a delayed reply may refer to a retired path */
    uint64_t s_ns = telemetry.send_time_ns, r_ns = telemetry.recv_time_ns;
    if (s_ns > INT64_MAX || r_ns > INT64_MAX)
      goto malformed_datagram;
    transport_conn_path_t *physical =
        transport_conn_slot_for_native(tconn, pid, telemetry_path);
    if (physical->owd_initialized &&
        physical->telemetry_path == telemetry.path_id &&
        s_ns <= physical->last_telemetry_s_ns)
      return; /* Do not let reordered replies move a newer baseline. */

    /* Both operands are nonnegative signed values, so their difference fits.
     * Subtract the baseline as unsigned to represent the full possible span. */
    int64_t current = (int64_t)r_ns - (int64_t)s_ns;
    if (!physical->owd_initialized ||
        physical->telemetry_path != telemetry.path_id)
      memset(&physical->owd_filter, 0, sizeof(physical->owd_filter));
    uint64_t tx_rtt_inf_ns = transport_path_rtt_inflation_ns(&path);
    int64_t base_owd = transport_owd_min_filter_observe_ex(
        &physical->owd_filter, current, r_ns, tx_rtt_inf_ns);
    uint64_t relative = 0;
    if (current > base_owd) {
      relative = (uint64_t)current - (uint64_t)base_owd;
      /* Beyond ten seconds this is not a useful queue-delay sample. Treat it
       * as a clock discontinuity and establish a fresh baseline. */
      if (relative > QLINQ_OWD_MIN_WINDOW_NS) {
        memset(&physical->owd_filter, 0, sizeof(physical->owd_filter));
        base_owd = transport_owd_min_filter_observe_ex(
            &physical->owd_filter, current, r_ns, tx_rtt_inf_ns);
        relative = 0;
      }
    }
    physical->min_owd_ns = base_owd;
    physical->latest_owd_delta_ns = current;
    physical->owd_initialized = true;
    physical->telemetry_path = telemetry.path_id;
    physical->latest_owd_fp = FP_FROM_INT(relative / 1000U) / 1000000;
    ++physical->owd_sample_seq;
    physical->last_telemetry_s_ns = s_ns;
    bool rtt_changed_sharply = false;
    if (s_ns >= UINT64_C(1000000) && tel_now_ns >= s_ns &&
        tel_now_ns - s_ns < QLINQ_OWD_MIN_WINDOW_NS) {
      uint64_t tx_rtt_us = (tel_now_ns - s_ns) / UINT64_C(1000);
      if (tx_rtt_us == 0)
        tx_rtt_us = 1U;
      if (physical->true_rtt_us > 0 &&
          (tx_rtt_us * 4U <= physical->true_rtt_us * 3U ||
           tx_rtt_us * 3U >= physical->true_rtt_us * 4U))
        rtt_changed_sharply = true;
      physical->true_rtt_us = transport_update_true_rtt_ewma(
          physical->true_rtt_us, physical->true_rtt_at_ns, tx_rtt_us,
          tel_now_ns);
      physical->true_rtt_at_ns = tel_now_ns;
    }
    if (allow_telemetry && r_ns >= UINT64_C(1000000) &&
        (rtt_changed_sharply ||
         tel_now_ns >= physical->next_telemetry_pong_ns) &&
        quicly_get_num_datagram_frames_path(tconn->quic, telemetry_path) <
            quicly_get_max_datagram_frames_path(tconn->quic, telemetry_path) /
                2U) {
      uint8_t pong[QLINQ_WIRE_TELEMETRY_SIZE];
      qlinq_wire_telemetry_t echo = {.path_id = telemetry.path_id,
                                     .send_time_ns = r_ns,
                                     .recv_time_ns = 0};
      if (qlinq_wire_encode_telemetry(pong, sizeof(pong), &echo) ==
              QLINQ_WIRE_OK &&
          transport_queue_datagram(tconn, telemetry_path,
                                   ptls_iovec_init(pong, sizeof(pong)))) {
        physical->next_telemetry_pong_ns =
            tel_now_ns + UINT64_C(100) * UINT64_C(1000000);
      }
    }
    return;
  }

  if (datagram_type == QLINQ_WIRE_DATAGRAM_FEC_COMPACT &&
      (!tconn->protocol_ready ||
       !(tconn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC)))
    goto malformed_datagram;
  qlinq_wire_fec_header_t hdr;
  if (qlinq_wire_decode_fec_header(payload.base, payload.len, &hdr) !=
      QLINQ_WIRE_OK)
    goto malformed_datagram;

  uint8_t track_id = hdr.alias;
  moq_track_id_t resolved_track;
  if (transport_subscriptions_find_by_alias(&tconn->receive_subscriptions,
                                            track_id, &resolved_track) != 0) {
    return;
  }

  if ((resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0) {
    (void)close_protocol_error(tconn,
                               "protocol error: datagram on reliable track");
    return;
  }

  bool symbol_framed = (hdr.flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0;
  bool open_block = (hdr.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
  uint8_t is_keyframe = hdr.is_keyframe;
  uint64_t group_id = hdr.group_id;
  uint64_t object_id = hdr.object_id;
  uint16_t symbol_index = hdr.symbol_index;
  uint16_t total_symbols = hdr.total_symbols;
  uint16_t data_symbols = hdr.data_symbols;
  uint16_t symbol_size = hdr.symbol_size;
  uint32_t original_size = hdr.original_size;

  size_t header_size = qlinq_wire_fec_header_size(&hdr);
  size_t payload_size = qlinq_wire_fec_payload_size(&hdr);
  if (payload_size == 0 || symbol_index >= QLINQ_FEC_MAX_TOTAL_SYMBOLS ||
      total_symbols > QLINQ_FEC_MAX_TOTAL_SYMBOLS ||
      symbol_size > QLINQ_FEC_MAX_SYMBOL_SIZE ||
      (!symbol_framed &&
       original_size > tconn->negotiated_limits.max_fec_record_bytes) ||
      (symbol_framed &&
       symbol_size > tconn->negotiated_limits.max_fec_record_bytes) ||
      payload.len != header_size + payload_size)
    goto malformed_datagram;

  if (symbol_framed && !open_block && symbol_index >= data_symbols &&
      payload_size < symbol_size &&
      !transport_can_trim_rs_parity(tconn->peer_capabilities, &resolved_track,
                                    total_symbols))
    goto malformed_datagram;

  /* validate systematic symbol framing prefix before mutating state */
  if (symbol_framed && (open_block || symbol_index < data_symbols)) {
    qlinq_wire_symbol_frame_t check_sf;
    const uint8_t *check_content = NULL;
    size_t check_hdr = 0;
    if (qlinq_wire_decode_symbol_frame(payload.base + header_size, payload_size,
                                       &check_sf, &check_content,
                                       &check_hdr) != QLINQ_WIRE_OK ||
        check_hdr + check_sf.content_len != payload_size ||
        check_sf.content_len == 0 ||
        check_sf.content_len > tconn->negotiated_limits.max_fec_record_bytes)
      goto malformed_datagram;
    if (check_sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
      qlinq_wire_cursor_t mc = {check_content, check_sf.content_len};
      size_t mcnt = 0;
      while (mc.remaining != 0) {
        const uint8_t *mr = NULL;
        size_t mlen = 0;
        uint64_t mdelta = 0;
        if (!qlinq_wire_next_subrecord(&mc, &mr, &mlen, &mdelta) || mlen == 0 ||
            mlen > tconn->negotiated_limits.max_fec_record_bytes ||
            mcnt >= QLINQ_MAX_COALESCED_SUBRECORDS)
          goto malformed_datagram;
        mcnt++;
      }
      if (mcnt == 0)
        goto malformed_datagram;
    }
  }

  /* The echoed ID belongs to the sender, never to our local path table.
   * Bound feedback per wire path, and reserve queue space for application data.
   */
  uint64_t now_ns = transport_now_ns(t);
  size_t wire_path = hdr.path_id;
  if (allow_telemetry && wire_path < TRANSPORT_MAX_QUIC_PATHS &&
      now_ns >= tconn->rx_telemetry[wire_path].reply_at_ns) {
    tconn->rx_telemetry[wire_path].reply_at_ns = now_ns + 10000000U;
    size_t reply_path = transport_select_datagram_path_for_size(
        tconn, QLINQ_WIRE_TELEMETRY_SIZE);
    if (reply_path != SIZE_MAX &&
        quicly_get_num_datagram_frames_path(tconn->quic, reply_path) <
            quicly_get_max_datagram_frames_path(tconn->quic, reply_path) / 2) {
      uint8_t reply[QLINQ_WIRE_TELEMETRY_SIZE];
      qlinq_wire_telemetry_t telemetry = {.path_id = hdr.path_id,
                                          .send_time_ns = hdr.send_time_ns,
                                          .recv_time_ns = now_ns};
      if (qlinq_wire_encode_telemetry(reply, sizeof(reply), &telemetry) ==
          QLINQ_WIRE_OK)
        (void)transport_queue_datagram(tconn, reply_path,
                                       ptls_iovec_init(reply, sizeof(reply)));
    }
  }

  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, &resolved_track);
  bool rateless = profile.fec_rateless;
  bool rateless_data = profile.checkpoint_recovery;
  uint64_t rx_rtt_min_us = 0;
  size_t rx_path = conn_rx_ingress_quic_path(tconn);
  if (hdr.send_time_ns != 0 && rx_path < TRANSPORT_MAX_QUIC_PATHS &&
      now_ns >= tconn->rx_telemetry[rx_path].owd_rtt_probe_ns) {
    quicly_path_stats_t probe_st;
    if (quicly_is_path_available(tconn->quic, rx_path) &&
        quicly_get_path_stats(tconn->quic, rx_path, &probe_st) == 0 &&
        probe_st.validated && !probe_st.probe_only && !probe_st.abandoned &&
        probe_st.bytes_in_flight == 0 && probe_st.pto_count == 0) {
      (void)quicly_request_path_probe(tconn->quic, rx_path);
    }
    tconn->rx_telemetry[rx_path].owd_rtt_probe_ns =
        now_ns + UINT64_C(250) * UINT64_C(1000000);
  }
  conn_rx_rtt_metrics_us(tconn, rx_path, &rx_rtt_min_us, NULL);
  uint8_t owd_mode =
      profile.policy.enabled ? profile.policy.owd_deduction_mode : 0U;
  uint64_t rx_rel_owd_us = 0;
  uint64_t rx_rtt_inf_ns = conn_rx_rtt_inflation_ns(tconn, rx_path);
  transport_owd_min_filter_t *owd_filter =
      rx_path < TRANSPORT_MAX_QUIC_PATHS
          ? &tconn->rx_telemetry[rx_path].owd_filter
          : &tconn->rx_flexicast_owd_filter;
  uint64_t rx_owd_deduct_us = transport_rx_owd_filter_deduct_ex_us(
      owd_filter, hdr.send_time_ns, now_ns, rx_rtt_min_us, rx_rtt_inf_ns,
      owd_mode, &rx_rel_owd_us);
  if (rx_path < TRANSPORT_MAX_QUIC_PATHS) {
    tconn->rx_telemetry[rx_path].latest_rel_owd_us = rx_rel_owd_us;
    if (hdr.send_time_ns != 0 && now_ns != 0) {
      tconn->rx_telemetry[rx_path].latest_rx_delta_ns =
          (int64_t)(now_ns - hdr.send_time_ns);
      tconn->rx_telemetry[rx_path].latest_rx_delta_at_ns = now_ns;
    }
  }
  transport_subscription_state_t *subscription_state =
      transport_subscriptions_get_state(&tconn->receive_subscriptions,
                                        track_id);
  if (!subscription_state)
    return;
  if (rx_path < TRANSPORT_MAX_QUIC_PATHS)
    subscription_state->path_fec_rx_ns[rx_path] = now_ns ? now_ns : 1U;
  /* Only validated data for a live subscription needs receive metadata.
   * Leave recovery and completion state untouched if allocation fails so a
   * later symbol or repair can retry the object. */
  if (!tconn->receive) {
    tconn->receive = calloc(1, sizeof(*tconn->receive));
    if (!tconn->receive) {
      t->stats.ep.resource_limit_errors++;
      return;
    }
  }
  uint64_t generation = subscription_state->generation;
  transport_object_gap_state_t *object_state = &subscription_state->object_gap;
  transport_assembler_observe_receive(tconn, symbol_size);
  if (completed_contains(tconn, track_id, generation, group_id, object_id) ||
      transport_dedup_should_drop(&subscription_state->dedup, group_id,
                                  object_id)) {
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }
  if (rateless_data &&
      transport_recovery_is_terminal(object_state, group_id, object_id)) {
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }

  /* close preceding open block when prev_block_k arrives on block g + 1 */
  if (symbol_framed && hdr.prev_block_k > 0 &&
      hdr.prev_block_k <= QLINQ_FEC_MAX_TOTAL_SYMBOLS && object_id > 0) {
    frame_assembler_t *prev_asm =
        transport_find_assembler(tconn, track_id, group_id, object_id - 1U);
    if (prev_asm && prev_asm->symbol_framed && !prev_asm->k_known) {
      bool valid_prev = true;
      for (uint16_t s = hdr.prev_block_k; s < prev_asm->total_symbols; s++) {
        if (prev_asm->received_mask[s]) {
          valid_prev = false;
          break;
        }
      }
      if (valid_prev) {
        if (hdr.prev_block_k > prev_asm->total_symbols &&
            transport_grow_assembler(t, prev_asm, hdr.prev_block_k,
                                     prev_asm->symbol_size)) {
          prev_asm->total_symbols = hdr.prev_block_k;
        }
        if (prev_asm->total_symbols >= hdr.prev_block_k) {
          prev_asm->k_known = true;
          prev_asm->data_symbols = hdr.prev_block_k;
          (void)try_complete_assembler(t, tconn, prev_asm, &resolved_track,
                                       track_id, generation, rateless,
                                       rateless_data);
          if (!receive_subscription_alive(tconn, track_id, generation))
            return;
          subscription_state = transport_subscriptions_get_state(
              &tconn->receive_subscriptions, track_id);
          object_state = &subscription_state->object_gap;
        }
      }
    } else if (!prev_asm) {
      (void)transport_dedup_remember_frontier(&subscription_state->dedup,
                                              group_id, object_id - 1U,
                                              hdr.prev_block_k, false);
    }
  }

  /* mark earlier incomplete assemblers on this track as gap-opened immediately
   */
  int64_t rx_now_ms = transport_now_ms(t);
  for (size_t ai = transport_next_assembler(tconn, 0);
       ai < t->limits.max_active_receive_objects_per_peer;
       ai = transport_next_assembler(tconn, ai + 1U)) {
    frame_assembler_t *older = &tconn->receive->assemblers[ai];
    if (older->total_symbols != 0 && older->track_id == track_id &&
        (older->group_id < group_id ||
         (older->group_id == group_id && older->object_id < object_id))) {
      assembler_open_gap(older, rx_now_ms);
    }
  }

  transport_dedup_observe(&subscription_state->dedup, group_id, object_id);
  transport_recovery_cancel_frontier_nack(subscription_state, group_id,
                                          object_id);
  if (rateless_data) {
    transport_recovery_observe_at(object_state, transport_now_ms(t), group_id,
                                  object_id);
    transport_recovery_sync_gap_deadlines(subscription_state);
  }

  frame_assembler_t *asm_slot =
      transport_find_assembler(tconn, track_id, group_id, object_id);
  if (asm_slot) {
    if (asm_slot->symbol_framed != symbol_framed ||
        asm_slot->symbol_size != symbol_size)
      goto malformed_datagram;
    if (!symbol_framed) {
      if (asm_slot->data_symbols != data_symbols ||
          asm_slot->original_size != original_size ||
          (!rateless && asm_slot->total_symbols != total_symbols))
        goto malformed_datagram;
    } else if (open_block) {
      if (asm_slot->k_known && symbol_index >= asm_slot->data_symbols)
        goto malformed_datagram;
    } else if (asm_slot->k_known) {
      if (asm_slot->data_symbols != data_symbols ||
          (asm_slot->total_known && !rateless &&
           asm_slot->total_symbols != total_symbols) ||
          (!rateless && total_symbols < asm_slot->total_symbols))
        goto malformed_datagram;
    } else {
      for (uint16_t s = data_symbols; s < asm_slot->total_symbols; s++) {
        if (asm_slot->received_mask[s])
          goto malformed_datagram;
      }
    }
  }

  if (!asm_slot) {
    uint16_t remembered_k = transport_dedup_lookup_frontier(
        &subscription_state->dedup, group_id, object_id);
    uint16_t partial_span = transport_dedup_partial_span(
        &subscription_state->dedup, group_id, object_id);
    if (remembered_k > 0) {
      if (!symbol_framed)
        goto malformed_datagram;
      if (open_block && symbol_index >= remembered_k)
        goto malformed_datagram;
      if (!open_block &&
          (data_symbols != remembered_k || total_symbols < remembered_k))
        goto malformed_datagram;
    }
    if (partial_span > 0 && !open_block && partial_span > data_symbols)
      goto malformed_datagram;
    uint16_t init_total =
        open_block
            ? (remembered_k > 0 ? remembered_k : (uint16_t)(symbol_index + 1U))
            : total_symbols;
    if (open_block && remembered_k == 0 && partial_span > init_total)
      init_total = partial_span;
    uint16_t alloc_total = open_block && init_total < 8U ? 8U : init_total;
    if (partial_span > alloc_total)
      alloc_total = partial_span;
    size_t assembler_limit =
        transport_assembler_window(tconn, alloc_total, symbol_size);
    size_t selected = tconn->receive->assembler_index % assembler_limit;
    for (size_t offset = 0; offset < assembler_limit; offset++) {
      size_t index =
          (tconn->receive->assembler_index + offset) % assembler_limit;
      if (tconn->receive->assemblers[index].total_symbols == 0) {
        selected = index;
        break;
      }
      if (tconn->receive->assemblers[index].last_activity_time_ms <
          tconn->receive->assemblers[selected].last_activity_time_ms)
        selected = index;
    }
    tconn->receive->assembler_index = selected;
    asm_slot = &tconn->receive->assemblers[tconn->receive->assembler_index];
    tconn->receive->assembler_index =
        (tconn->receive->assembler_index + 1) % assembler_limit;

    if (asm_slot->total_symbols > 0) {
      transport_retire_incomplete_assembler(tconn, asm_slot, false, false, 0,
                                            false);
      if (!receive_subscription_alive(tconn, track_id, generation)) {
        transport_release_assembler(t, asm_slot);
        return;
      }
      subscription_state = transport_subscriptions_get_state(
          &tconn->receive_subscriptions, track_id);
      object_state = &subscription_state->object_gap;
      if (completed_contains(tconn, track_id, generation, group_id,
                             object_id) ||
          transport_dedup_should_drop(&subscription_state->dedup, group_id,
                                      object_id) ||
          (rateless_data &&
           transport_recovery_is_terminal(object_state, group_id, object_id))) {
        transport_release_assembler(t, asm_slot);
        t->stats.fec_duplicate_objects_suppressed++;
        return;
      }
    } else {
      transport_unindex_assembler(asm_slot);
    }

    remembered_k = transport_dedup_lookup_frontier(&subscription_state->dedup,
                                                   group_id, object_id);
    partial_span = transport_dedup_partial_span(&subscription_state->dedup,
                                                group_id, object_id);
    if (open_block && remembered_k > init_total)
      init_total = remembered_k;
    if (open_block && remembered_k == 0 && partial_span > init_total)
      init_total = partial_span;
    if (init_total > alloc_total)
      alloc_total = init_total;
    if (partial_span > alloc_total)
      alloc_total = partial_span;

    if (!asm_slot->buffers || asm_slot->capacity_symbols < alloc_total ||
        asm_slot->capacity_symbol_size < symbol_size)
      transport_release_assembler(t, asm_slot);
    if (!transport_grow_assembler(t, asm_slot, alloc_total, symbol_size)) {
      transport_release_assembler(t, asm_slot);
      return;
    }

    memset(asm_slot->received_mask, 0,
           asm_slot->capacity_symbols * sizeof(bool));
    memset(asm_slot->delivered_mask, 0,
           asm_slot->capacity_symbols * sizeof(bool));
    asm_slot->track_id = track_id;
    asm_slot->group_id = group_id;
    asm_slot->object_id = object_id;
    asm_slot->total_symbols = init_total;
    asm_slot->data_symbols =
        open_block ? (remembered_k > 0 ? remembered_k : 0) : data_symbols;
    asm_slot->k_known = !open_block || remembered_k > 0;
    asm_slot->total_known = !open_block;
    asm_slot->symbol_framed = symbol_framed;
    asm_slot->symbol_size = symbol_size;
    asm_slot->original_size = original_size;
    asm_slot->priority = hdr.priority;
    asm_slot->is_keyframe = (is_keyframe != 0);
    asm_slot->received_count = 0;
    asm_slot->ir_slack = 0;
    asm_slot->nack_sent = false;
    asm_slot->gap_opened = false;
    asm_slot->gap_opened_at_ms = 0;
    asm_slot->nack_deadline_suppressed = false;
    asm_slot->first_symbol_time_ms = transport_now_ms(t);
    asm_slot->first_symbol_time_ns = now_ns;
    asm_slot->last_activity_time_ms = asm_slot->first_symbol_time_ms;
    asm_slot->owd_deduct_us = rx_owd_deduct_us;
    asm_slot->origin_elapsed_ns = symbol_origin_elapsed_ns(
        hdr.origin_time_ns, hdr.send_time_ns, rx_owd_deduct_us);
    bool dl_unlim = false;
    uint64_t dl_exp_ns = 0;
    if (decode_wire_playout_deadline(hdr.remaining_budget_us, rx_owd_deduct_us,
                                     now_ns, &dl_unlim, &dl_exp_ns) ||
        transport_dedup_lookup_frontier_deadline(&subscription_state->dedup,
                                                 group_id, object_id, &dl_unlim,
                                                 &dl_exp_ns)) {
      asm_slot->playout_unlimited = dl_unlim;
      asm_slot->has_playout_deadline = !dl_unlim;
      asm_slot->playout_expires_ns = dl_unlim ? 0U : dl_exp_ns;
    } else {
      asm_slot->playout_unlimited = false;
      asm_slot->has_playout_deadline = false;
      asm_slot->playout_expires_ns = 0U;
    }
    if (asm_slot->playout_unlimited || asm_slot->has_playout_deadline) {
      transport_recovery_note_object_deadline(
          subscription_state, group_id, object_id, asm_slot->playout_unlimited,
          asm_slot->playout_expires_ns);
    }
    (void)transport_dedup_load_partial(&subscription_state->dedup, group_id,
                                       object_id, asm_slot->delivered_mask,
                                       asm_slot->capacity_symbols);
    transport_index_assembler(tconn, asm_slot);
  } else {
    uint64_t sym_elapsed_ns = symbol_origin_elapsed_ns(
        hdr.origin_time_ns, hdr.send_time_ns, rx_owd_deduct_us);
    if (now_ns >= asm_slot->first_symbol_time_ns) {
      uint64_t since_first_ns = now_ns - asm_slot->first_symbol_time_ns;
      if (sym_elapsed_ns > since_first_ns) {
        uint64_t inferred_first_elapsed = sym_elapsed_ns - since_first_ns;
        if (inferred_first_elapsed > asm_slot->origin_elapsed_ns)
          asm_slot->origin_elapsed_ns = inferred_first_elapsed;
      }
    }
    if (is_keyframe != 0)
      asm_slot->is_keyframe = true;
    if (!asm_slot->playout_unlimited && !asm_slot->has_playout_deadline) {
      bool dl_unlim = false;
      uint64_t dl_exp_ns = 0;
      if (decode_wire_playout_deadline(hdr.remaining_budget_us,
                                       rx_owd_deduct_us, now_ns, &dl_unlim,
                                       &dl_exp_ns)) {
        asm_slot->playout_unlimited = dl_unlim;
        asm_slot->has_playout_deadline = !dl_unlim;
        asm_slot->playout_expires_ns = dl_exp_ns;
        transport_recovery_note_object_deadline(subscription_state, group_id,
                                                object_id, dl_unlim, dl_exp_ns);
      }
    }
    if (open_block) {
      if (!asm_slot->k_known && symbol_index + 1U > asm_slot->total_symbols) {
        uint16_t needed_syms = (uint16_t)(symbol_index + 1U);
        if (!transport_grow_assembler(t, asm_slot, needed_syms, symbol_size))
          return;
        asm_slot->total_symbols = needed_syms;
        (void)transport_dedup_load_partial(&subscription_state->dedup, group_id,
                                           object_id, asm_slot->delivered_mask,
                                           asm_slot->capacity_symbols);
      }
    } else if (!asm_slot->total_known) {
      if (total_symbols > asm_slot->capacity_symbols &&
          !transport_grow_assembler(t, asm_slot, total_symbols, symbol_size))
        return;
      asm_slot->k_known = true;
      asm_slot->total_known = true;
      asm_slot->data_symbols = data_symbols;
      asm_slot->total_symbols = total_symbols;
      asm_slot->original_size = original_size;
      (void)transport_dedup_load_partial(&subscription_state->dedup, group_id,
                                         object_id, asm_slot->delivered_mask,
                                         asm_slot->capacity_symbols);
    } else if (rateless && total_symbols > asm_slot->total_symbols) {
      if (!transport_grow_assembler(t, asm_slot, total_symbols, symbol_size))
        return;
      asm_slot->total_symbols = total_symbols;
      (void)transport_dedup_load_partial(&subscription_state->dedup, group_id,
                                         object_id, asm_slot->delivered_mask,
                                         asm_slot->capacity_symbols);
    }
  }

  if (symbol_index >= asm_slot->total_symbols)
    return;

  if (!asm_slot->received_mask[symbol_index]) {
    memcpy(asm_slot->buffers[symbol_index], payload.base + header_size,
           payload_size);
    /* zero any omitted source tail before FEC decoding */
    memset(asm_slot->buffers[symbol_index] + payload_size, 0,
           asm_slot->symbol_size - payload_size);
    asm_slot->received_mask[symbol_index] = true;
    asm_slot->received_count++;
    asm_slot->last_activity_time_ms = transport_now_ms(t);
    uint16_t check_hi = symbol_index;
    if (asm_slot->k_known && check_hi > asm_slot->data_symbols)
      check_hi = asm_slot->data_symbols;
    for (uint16_t gs = 0; gs < check_hi; gs++) {
      if (!asm_slot->received_mask[gs]) {
        assembler_open_gap(asm_slot, asm_slot->last_activity_time_ms);
        break;
      }
    }
    if (!asm_slot->gap_opened && asm_slot->k_known &&
        ((hdr.flags & (QLINQ_WIRE_FEC_FLAG_EOB | QLINQ_WIRE_FEC_FLAG_PARITY)) !=
             0 ||
         symbol_index >= asm_slot->data_symbols) &&
        asm_slot->received_count < asm_slot->data_symbols) {
      assembler_open_gap(asm_slot, asm_slot->last_activity_time_ms);
    }
  }

  if (asm_slot->k_known && asm_slot->received_count >= asm_slot->data_symbols) {
    if (!try_complete_assembler(t, tconn, asm_slot, &resolved_track, track_id,
                                generation, rateless, rateless_data))
      goto malformed_datagram;
    if (!receive_subscription_alive(tconn, track_id, generation))
      return;
    asm_slot = transport_find_assembler(tconn, track_id, group_id, object_id);
  }

  /* emit intact systematic records immediately without waiting for block decode
   */
  if (asm_slot && asm_slot->total_symbols != 0 && asm_slot->symbol_framed &&
      (!asm_slot->k_known || symbol_index < asm_slot->data_symbols)) {
    if (!scan_and_deliver_framed_symbols(t, tconn, asm_slot, &resolved_track,
                                         track_id, generation, true))
      goto malformed_datagram;
  }
  return;

malformed_datagram:
  t->stats.ep.malformed_datagrams++;
  tconn->malformed_datagrams++;
}

static void on_receive_datagram_frame(quicly_receive_datagram_frame_t *self,
                                      quicly_conn_t *conn,
                                      ptls_iovec_t payload) {
  (void)self;
  transport_protocol_receive_datagram(*quicly_get_data(conn), payload, true);
}

#if QUICLY_HAVE_FLEXICAST
static quicly_error_t
on_receive_flexicast_frame(quicly_receive_flexicast_frame_t *self,
                           quicly_conn_t *conn,
                           const quicly_flexicast_frame_t *frame) {
  (void)self;
  transport_conn_t *tconn = *quicly_get_data(conn);
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (!tconn || !tconn->authenticated || !fc ||
      !fc->receive_quic_frame(tconn->transport, tconn, frame))
    return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
  return 0;
}

static quicly_error_t
on_receive_flexicast_ack(quicly_receive_flexicast_ack_t *self,
                         quicly_conn_t *conn, uint64_t ack_path_id,
                         const quicly_flexicast_flow_id_t *flow_id,
                         const quicly_ack_frame_t *ack) {
  (void)self;
  (void)ack_path_id;
  transport_conn_t *tconn = *quicly_get_data(conn);
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (!tconn || !tconn->authenticated || !fc ||
      !fc->receive_path_ack(tconn->transport, tconn, flow_id, ack))
    return QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
  return 0;
}
#endif

void transport_protocol_setup(transport_t *t) {
  if (!t)
    return;
  t->stream_open.cb = on_stream_open;
  t->receive_datagram.cb = on_receive_datagram_frame;
#if QUICLY_HAVE_FLEXICAST
  t->receive_flexicast.cb = on_receive_flexicast_frame;
  t->receive_flexicast_ack.cb = on_receive_flexicast_ack;
#endif
}
