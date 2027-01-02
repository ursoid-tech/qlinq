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

static uint32_t local_capabilities(const transport_t *t) {
  uint32_t capabilities = QLINQ_WIRE_CAP_MULTIPATH |
                          QLINQ_WIRE_CAP_AUTHENTICATION |
                          QLINQ_WIRE_CAP_SUBSCRIBE_REJECT;
  if (t->flexicast_enabled)
    capabilities |= QLINQ_WIRE_CAP_FLEXICAST;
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
  uint8_t payload[QLINQ_WIRE_HELLO_MAX_SIZE];
  size_t payload_len = 0;
  if (qlinq_wire_encode_hello(payload, sizeof(payload), &hello, &payload_len) !=
          QLINQ_WIRE_OK ||
      !transport_stream_write_frame(conn->stream, QLINQ_WIRE_HELLO, payload,
                                    payload_len))
    return false;
  conn->hello_sent = true;
  return true;
}

void transport_protocol_maybe_emit_connected(transport_conn_t *conn) {
  if (conn && conn->protocol_ready)
    transport_protocol_emit_connected(conn);
}

void transport_protocol_emit_connected(transport_conn_t *conn) {
  if (!conn || conn->connected_emitted || !conn->quic_ready ||
      !transport_tls_application_allowed(conn))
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
  if (hello.role != expected_role)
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

bool transport_protocol_close_error(transport_conn_t *conn,
                                    const char *reason) {
  conn->transport->stats.ep.protocol_errors++;
  quicly_close(conn->quic, TRANSPORT_APP_ERROR_PROTOCOL, reason);
  return false;
}

static void close_wire_error(transport_conn_t *conn,
                             qlinq_wire_result_t result) {
  const char *reason = result == QLINQ_WIRE_UNSUPPORTED_VERSION
                           ? "protocol version mismatch"
                           : "protocol error: malformed frame";
  (void)transport_protocol_close_error(conn, reason);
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

static void send_subscribe_reject(transport_conn_t *conn, uint64_t sub_id,
                                  uint8_t reason) {
  if (!conn || !conn->stream ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_SUBSCRIBE_REJECT) == 0 ||
      !quicly_sendstate_is_open(&conn->stream->sendstate))
    return;
  uint8_t payload[QLINQ_WIRE_SUBSCRIBE_REJECT_MAX_SIZE];
  size_t len = 0;
  qlinq_wire_subscribe_reject_t reject = {.sub_id = sub_id, .reason = reason};
  if (qlinq_wire_encode_subscribe_reject(payload, sizeof(payload), &reject,
                                         &len) == QLINQ_WIRE_OK)
    (void)transport_stream_write_frame(
        conn->stream, QLINQ_WIRE_SUBSCRIBE_REJECT, payload, len);
}

static bool receive_track_command(transport_t *t, transport_conn_t *conn,
                                  uint8_t type, ptls_iovec_t input) {
  qlinq_wire_track_t wire_track;
  if (qlinq_wire_decode_track(input.base, input.len, &wire_track) !=
      QLINQ_WIRE_OK) {
    return transport_protocol_close_error(conn,
                                          "protocol error: invalid track");
  }

  if (!conn->authenticated) {
    quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                 "unauthorized");
    return false;
  }

  uint64_t sub_id = wire_track.sub_id;
  uint8_t track_type = wire_track.track_type;
  uint8_t flags = wire_track.flags;
  if ((type != QLINQ_WIRE_KEYFRAME_REQUEST && sub_id == 0) ||
      !transport_track_type_valid(track_type) ||
      (flags & ~(MOQ_TRACK_FLAG_RELIABLE | MOQ_TRACK_FLAG_FEC_ENABLED |
                 MOQ_TRACK_FLAG_FEC_RATELESS)) != 0) {
    return transport_protocol_close_error(conn,
                                          "protocol error: invalid track");
  }

  moq_track_id_t parsed_track = {.type = (moq_track_type_t)track_type,
                                 .flags = flags};
  strcpy(parsed_track.name, wire_track.name);

  if (type == QLINQ_WIRE_SUBSCRIBE) {
    moq_track_id_t existing_track;
    if (transport_subscriptions_find_by_id(&conn->send_subscriptions, sub_id,
                                           &existing_track) == 0 &&
        (existing_track.type != parsed_track.type ||
         strcmp(existing_track.name, parsed_track.name) != 0)) {
      return transport_protocol_close_error(
          conn, "protocol error: subscription id collision");
    }
    const track_subscription_t *existing = transport_subscriptions_find_const(
        &conn->send_subscriptions, &parsed_track);
    if (!transport_authorize_track_subscription(t, conn, &parsed_track)) {
      if (existing && existing->active) {
        moq_track_id_t prev_track = existing->track_id;
        uint64_t existing_sub_id = existing->sub_id;
        const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
        if (fc)
          fc->remove_member(t, conn, &prev_track);
        transport_subscriptions_retire(&conn->send_subscriptions,
                                       existing_sub_id);
        transport_subscriptions_remove(&conn->send_subscriptions,
                                       prev_track.type, prev_track.name);
        transport_publish_checkpoint_member_removed(t, conn, &prev_track,
                                                    existing_sub_id);
        transport_event_t ev = {.type = TRANSPORT_EVENT_UNSUBSCRIBE,
                                .conn = conn,
                                .track_id = prev_track};
        transport_emit_event(t, &ev);
        if (existing_sub_id != sub_id)
          send_subscribe_reject(conn, existing_sub_id,
                                QLINQ_WIRE_REJECT_REVOKED);
      }
      send_subscribe_reject(conn, sub_id, QLINQ_WIRE_REJECT_UNAUTHORIZED);
      return true;
    }
    bool already_same_id = existing && existing->active &&
                           existing->track_id.flags == flags &&
                           existing->sub_id == sub_id;
    if (existing && existing->active && existing->track_id.flags == flags &&
        existing->sub_id != sub_id) {
      transport_publish_checkpoint_member_removed(t, conn, &parsed_track,
                                                  existing->sub_id);
    }
    quicly_debug_printf(
        conn->quic,
        "Subscription mapping: track '%s' (type %d) mapped to sub_id %" PRIu64,
        wire_track.name, track_type, sub_id);
    if (!transport_subscriptions_add(&conn->send_subscriptions,
                                     (moq_track_type_t)track_type, flags,
                                     wire_track.name, sub_id)) {
      t->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "protocol error: too many tracks");
      return false;
    }
    const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
    if (fc)
      (void)fc->offer(t, conn, &parsed_track, sub_id);
    /* unicast may send while multicast offer is pending; capture baseline now
     */
    if (!already_same_id)
      transport_publish_checkpoint_member_added(t, conn, &parsed_track, sub_id);
  } else if (type == QLINQ_WIRE_UNSUBSCRIBE) {
    const track_subscription_t *existing = transport_subscriptions_find_const(
        &conn->send_subscriptions, &parsed_track);
    if (!existing)
      return true;
    if (existing->sub_id != sub_id)
      return transport_protocol_close_error(
          conn, "protocol error: subscription id mismatch");
    uint64_t existing_sub_id = existing->sub_id;
    const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
    if (fc)
      fc->remove_member(t, conn, &parsed_track);
    transport_subscriptions_remove(&conn->send_subscriptions,
                                   (moq_track_type_t)track_type,
                                   wire_track.name);
    transport_publish_checkpoint_member_removed(t, conn, &parsed_track,
                                                existing_sub_id);
  } else if (type == QLINQ_WIRE_KEYFRAME_REQUEST) {
    if (!transport_authorize_track_subscription(t, conn, &parsed_track))
      return true;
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
        uint64_t trtt_owd_us = 0, trtt_us = 0;
        transport_conn_path_latency_us(conn->transport, conn, native->physical,
                                       native->quic, &qst, &trtt_owd_us,
                                       &trtt_us, NULL);
        if (trtt_us > 0) {
          fp_t trtt_owd = fp_from_us(trtt_owd_us);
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

static bool enqueue_one_repair_symbol(transport_conn_t *conn, uint64_t sub_id,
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
      .sub_id = sub_id,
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
      transport_subscriptions_get_state(&conn->send_subscriptions, sub_id);
  transport_deadline_meta_t deadline = {
      .origin_time_ns = header.origin_time_ns,
      .expires_at_ns = expires_ns,
      .has_finite_record = expires_ns != 0 || cached->has_finite_record,
      .explicit_unlimited = cached->explicit_unlimited,
      .is_repair = true,
      .importance_class = TRANSPORT_DGRAM_URGENT_REPAIR,
      .is_parity = header.symbol_index >= cached->data_symbols,
      .repair_sub_id = sub_id,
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

static size_t queue_repairs(transport_conn_t *conn, uint64_t sub_id,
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
    if (!enqueue_one_repair_symbol(conn, sub_id, cached, repair, plan, horizon,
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

static size_t queue_repairs_external(transport_conn_t *conn, uint64_t sub_id,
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
    return queue_repairs(conn, sub_id, cached, repair, plan, horizon, work_id,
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
  return queue_repairs(conn, sub_id, cached, repair, plan, horizon, work_id,
                       out_plan.repair_symbols_by_path);
}

static uint64_t conn_repair_dedup_window_ns(const transport_conn_t *conn) {
  uint64_t best_us = 0;
  if (conn && conn->quic) {
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
      quicly_path_stats_t stats;
      if (!quicly_is_path_available(conn->quic, p) ||
          quicly_get_path_stats(conn->quic, p, &stats) != 0 ||
          transport_conn_path_is_suspect(conn, &stats))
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

static size_t dispatch_repair_batch(transport_conn_t *conn, uint64_t sub_id,
                                    const moq_track_id_t *track,
                                    const transport_track_profile_t *profile,
                                    bool rateless, sent_object_cache_t *cached,
                                    const transport_repair_batch_t *repair,
                                    repair_placement_t *plan, fp_t horizon) {
  transport_t *t = conn->transport;
  bool external_sched =
      t->has_scheduler_ops && t->scheduler_ops.plan_datagram &&
      (t->scheduler_ops.capabilities & QLINQ_SCHEDULER_CAP_REPAIR);
  size_t queued =
      external_sched
          ? queue_repairs_external(conn, sub_id, track, profile, rateless,
                                   cached, repair, plan, horizon)
          : queue_repairs(conn, sub_id, cached, repair, plan, horizon,
                          t->has_scheduler_ops ? transport_next_work_id(t) : 0,
                          NULL);
  if (cached->remaining_repair_symbols != UINT32_MAX) {
    cached->remaining_repair_symbols =
        queued < cached->remaining_repair_symbols
            ? cached->remaining_repair_symbols - (uint32_t)queued
            : 0U;
  }
  t->stats.ep.repair_symbols_sent += queued;
  return queued;
}

static void record_repair_dedup_mask(uint64_t *mask, uint64_t *last_ns,
                                     uint64_t now_ns, uint64_t dedup_ns,
                                     const uint16_t *indices, size_t count) {
  if (*last_ns != 0 && now_ns >= *last_ns && now_ns - *last_ns >= dedup_ns)
    *mask = 0;
  *last_ns = now_ns;
  for (size_t i = 0; i < count; i++) {
    if (indices[i] < 64U)
      *mask |= UINT64_C(1) << indices[i];
  }
}

static bool repair_has_viable_path(transport_conn_t *conn,
                                   const qlinq_route_policy_t *route_policy,
                                   size_t packet_len) {
  transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS];
  transport_path_mask_t selected = transport_publication_geometry_paths(
      conn, route_policy, TRANSPORT_DGRAM_URGENT_REPAIR, true, packet_len,
      paths);
  return !transport_path_mask_empty(&selected);
}

static inline transport_deferred_repair_t *
deferred_repair_at(transport_conn_t *conn, size_t offset) {
  return &conn->deferred_repairs[(conn->deferred_repair_head + offset) %
                                 conn->deferred_repair_capacity];
}

static bool grow_deferred_repairs(transport_conn_t *conn) {
  if (conn->deferred_repair_count < conn->deferred_repair_capacity)
    return true;
  if (conn->deferred_repair_capacity >= QLINQ_MAX_DEFERRED_REPAIRS)
    return false;
  size_t next_cap = conn->deferred_repair_capacity
                        ? conn->deferred_repair_capacity * 2U
                        : QLINQ_DEFERRED_REPAIRS_INITIAL;
  if (next_cap > QLINQ_MAX_DEFERRED_REPAIRS)
    next_cap = QLINQ_MAX_DEFERRED_REPAIRS;
  transport_deferred_repair_t *grown =
      calloc(next_cap, sizeof(*conn->deferred_repairs));
  if (!grown)
    return false;
  for (size_t i = 0; i < conn->deferred_repair_count; i++)
    grown[i] = *deferred_repair_at(conn, i);
  free(conn->deferred_repairs);
  conn->deferred_repairs = grown;
  conn->deferred_repair_head = 0;
  conn->deferred_repair_capacity = next_cap;
  return true;
}

static bool enqueue_deferred_repair(transport_conn_t *conn, uint64_t sub_id,
                                    uint64_t sub_generation, uint64_t group_id,
                                    uint64_t object_id, bool rateless,
                                    bool whole_object, bool from_rack,
                                    bool exhausted_counted,
                                    const uint16_t *missing,
                                    size_t missing_count) {
  if (!conn || (!rateless && !whole_object && (!missing || !missing_count)))
    return false;
  if (missing_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
    missing_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
  /* coalesce repeated requests for the same object and mode */
  for (size_t i = 0; i < conn->deferred_repair_count; i++) {
    transport_deferred_repair_t *e = deferred_repair_at(conn, i);
    if (e->sub_id != sub_id || e->sub_generation != sub_generation ||
        e->group_id != group_id || e->object_id != object_id ||
        e->rateless != rateless)
      continue;
    e->from_rack = e->from_rack && from_rack;
    e->exhausted_counted = e->exhausted_counted || exhausted_counted;
    if (rateless) {
      e->whole_object |= whole_object;
      if (missing_count > e->missing_count)
        e->missing_count = (uint16_t)missing_count;
      return true;
    }
    if (whole_object || e->whole_object) {
      e->whole_object = true;
      e->missing_count = 0;
      return true;
    }
    for (size_t j = 0; j < missing_count; j++) {
      bool dup = false;
      for (size_t k = 0; k < e->missing_count; k++) {
        if (e->missing[k] == missing[j]) {
          dup = true;
          break;
        }
      }
      if (!dup && e->missing_count < TRANSPORT_REPAIR_MAX_SYMBOLS)
        e->missing[e->missing_count++] = missing[j];
    }
    return true;
  }
  if (!grow_deferred_repairs(conn))
    return false;
  transport_deferred_repair_t *slot =
      deferred_repair_at(conn, conn->deferred_repair_count++);
  *slot =
      (transport_deferred_repair_t){.rateless = rateless,
                                    .whole_object = whole_object,
                                    .from_rack = from_rack,
                                    .exhausted_counted = exhausted_counted,
                                    .sub_id = sub_id,
                                    .sub_generation = sub_generation,
                                    .group_id = group_id,
                                    .object_id = object_id,
                                    .missing_count = (uint16_t)missing_count};
  if (!rateless && !whole_object && missing && missing_count)
    memcpy(slot->missing, missing, missing_count * sizeof(slot->missing[0]));
  return true;
}

static void erase_deferred_repair(transport_conn_t *conn, size_t offset) {
  if (!conn || offset >= conn->deferred_repair_count)
    return;
  if (offset == 0) {
    conn->deferred_repair_head =
        (conn->deferred_repair_head + 1U) % conn->deferred_repair_capacity;
  } else {
    for (size_t i = offset; i + 1U < conn->deferred_repair_count; i++)
      *deferred_repair_at(conn, i) = *deferred_repair_at(conn, i + 1U);
  }
  conn->deferred_repair_count--;
  if (conn->deferred_repair_count == 0)
    conn->deferred_repair_head = 0;
}

static bool dispatch_nack_repair(
    transport_t *t, transport_conn_t *conn, uint64_t sub_id,
    const moq_track_id_t *track, const transport_track_profile_t *profile,
    bool rateless, bool whole_object, bool from_rack, bool allow_defer,
    bool exhausted_counted, sent_object_cache_t *cached,
    transport_sent_recipient_t *rec, const uint16_t *missing,
    size_t missing_count, bool indices_valid, uint64_t now_ns,
    uint64_t dedup_ns, uint64_t sub_generation, bool *still_full_out,
    size_t *queued_out, size_t *built_out, uint16_t *rem_indices_out,
    size_t *rem_count_out) {
  if (still_full_out)
    *still_full_out = false;
  if (queued_out)
    *queued_out = 0;
  if (built_out)
    *built_out = 0;
  if (rem_count_out)
    *rem_count_out = 0;

  uint64_t cached_exp_ns = transport_sent_cache_expires_ns(cached);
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
  if (indices_valid && missing_count != 0 && !can_queue) {
    bool deadline_blocked = false;
    if (horizon != FP_MAX) {
      deadline_blocked = horizon <= 0;
      if (!deadline_blocked) {
        repair_placement_t unb_plan;
        collect_repair_paths(conn, &cached->route_policy, check_packet_len,
                             FP_MAX, &unb_plan);
        deadline_blocked = select_repair_path(&unb_plan, FP_MAX) != SIZE_MAX;
      }
      if (deadline_blocked)
        t->stats.ep.repairs_suppressed_by_deadline++;
    }
    bool viable =
        !deadline_blocked && horizon > 0 &&
        repair_has_viable_path(conn, &cached->route_policy, check_packet_len);
    bool is_exhausted =
        rateless && cached->next_repair_symbol >= QLINQ_FEC_MAX_TOTAL_SYMBOLS;
    if (is_exhausted && !exhausted_counted && (allow_defer || !viable)) {
      t->stats.ep.repair_rateless_exhausted++;
      exhausted_counted = true;
    }
    if (viable) {
      if (allow_defer) {
        if (enqueue_deferred_repair(conn, sub_id, sub_generation,
                                    cached->group_id, cached->object_id,
                                    rateless, whole_object, from_rack,
                                    exhausted_counted, missing, missing_count))
          return true;
      } else {
        if (still_full_out)
          *still_full_out = true;
        return false;
      }
    }
    if (!from_rack)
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
    if (!exhausted_counted) {
      t->stats.ep.repair_rateless_exhausted++;
      exhausted_counted = true;
    }
    built = transport_repair_build_systematic_fallback(&t->fec_cache, cached,
                                                       missing_count, &repair);
    systematic_fallback = built;
  }
  if (!built) {
    if (!from_rack)
      t->stats.ep.repair_build_failures++;
    return true;
  }
  if (repair.count > cached->remaining_repair_symbols)
    repair.count = cached->remaining_repair_symbols;

  size_t queued = dispatch_repair_batch(conn, sub_id, track, profile, rateless,
                                        cached, &repair, &plan, horizon);
  bool external_sched =
      t->has_scheduler_ops && t->scheduler_ops.plan_datagram &&
      (t->scheduler_ops.capabilities & QLINQ_SCHEDULER_CAP_REPAIR);
  if (queued_out)
    *queued_out = queued;
  if (built_out)
    *built_out = repair.count;
  if (queued < repair.count) {
    size_t rem = repair.count - queued;
    if (allow_defer && !external_sched) {
      bool deferred = enqueue_deferred_repair(
          conn, sub_id, sub_generation, cached->group_id, cached->object_id,
          rateless, false, from_rack, exhausted_counted,
          rateless ? NULL : repair.indices + queued, rem);
      if (!deferred && !from_rack)
        t->stats.ep.repair_queue_failures++;
    } else if (!external_sched) {
      if (still_full_out)
        *still_full_out = true;
      if (rem_count_out)
        *rem_count_out = rem;
      if (!rateless && rem_indices_out)
        memcpy(rem_indices_out, repair.indices + queued,
               rem * sizeof(rem_indices_out[0]));
    } else if (!from_rack) {
      t->stats.ep.repair_queue_failures++;
    }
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
  if (queued != 0 && rec) {
    if (rateless) {
      if (rec->last_rateless_repair_ns != 0 &&
          now_ns >= rec->last_rateless_repair_ns &&
          now_ns - rec->last_rateless_repair_ns >= dedup_ns) {
        rec->rateless_repaired_count = 0;
        rec->rateless_rack_suppressed = 0;
      }
      rec->last_rateless_repair_ns = now_ns;
      size_t total_rl = (size_t)rec->rateless_repaired_count + queued;
      rec->rateless_repaired_count =
          total_rl > UINT16_MAX ? UINT16_MAX : (uint16_t)total_rl;
    } else {
      size_t n = queued < repair.count ? queued : repair.count;
      if (from_rack) {
        if (rec->last_rack_repair_ns != 0 &&
            now_ns >= rec->last_rack_repair_ns &&
            now_ns - rec->last_rack_repair_ns >= dedup_ns)
          rec->rack_repaired_count = 0;
        record_repair_dedup_mask(&rec->rack_repaired_mask,
                                 &rec->last_rack_repair_ns, now_ns, dedup_ns,
                                 repair.indices, n);
        size_t total_rack = (size_t)rec->rack_repaired_count + n;
        rec->rack_repaired_count =
            total_rack > UINT16_MAX ? UINT16_MAX : (uint16_t)total_rack;
      } else {
        record_repair_dedup_mask(&rec->nack_repaired_mask,
                                 &rec->last_nack_repair_ns, now_ns, dedup_ns,
                                 repair.indices, n);
      }
    }
  }
  if (rateless)
    t->stats.ep.repair_rateless_symbols_sent += queued;
  transport_repair_batch_destroy(&repair);
  return queued >= repair.count;
}

void transport_protocol_drain_deferred_repairs(transport_conn_t *conn) {
  if (!conn || !conn->transport || !conn->deferred_repair_count ||
      !conn->quic || !conn->authenticated ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return;
  transport_t *t = conn->transport;
  uint64_t now_ns = transport_now_ns(t);
  uint64_t dedup_ns = conn_repair_dedup_window_ns(conn);
  size_t i = 0;
  while (i < conn->deferred_repair_count) {
    transport_deferred_repair_t entry = *deferred_repair_at(conn, i);
    moq_track_id_t track;
    if (transport_subscriptions_find_by_id(&conn->send_subscriptions,
                                           entry.sub_id, &track) != 0) {
      erase_deferred_repair(conn, i);
      continue;
    }
    const transport_subscription_state_t *sub =
        transport_subscriptions_get_state(&conn->send_subscriptions,
                                          entry.sub_id);
    if (!sub || sub->generation != entry.sub_generation) {
      erase_deferred_repair(conn, i);
      continue;
    }
    const transport_checkpoint_ack_state_t *ack = &sub->checkpoint_ack;
    if (ack->acked_initialized && (ack->acked_group_id > entry.group_id ||
                                   (ack->acked_group_id == entry.group_id &&
                                    ack->acked_object_id >= entry.object_id))) {
      erase_deferred_repair(conn, i);
      continue;
    }
    transport_track_profile_t profile = transport_get_track_profile(t, &track);
    sent_object_cache_t *cached = transport_sent_cache_find(
        &t->sent_cache, &track, entry.group_id, entry.object_id);
    uint64_t cached_exp_ns = transport_sent_cache_expires_ns(cached);
    bool cached_expired =
        cached && cached_exp_ns != 0 && now_ns >= cached_exp_ns;
    if (!profile.reactive_repair || !cached || cached_expired ||
        cached->remaining_repair_symbols == 0) {
      if (cached_expired)
        t->stats.ep.repairs_suppressed_by_deadline++;
      erase_deferred_repair(conn, i);
      continue;
    }
    size_t missing_count = entry.missing_count;
    if (entry.rateless && entry.whole_object) {
      missing_count = cached->data_symbols;
      if (missing_count > TRANSPORT_REPAIR_MAX_SYMBOLS)
        missing_count = TRANSPORT_REPAIR_MAX_SYMBOLS;
    }
    if (missing_count > cached->remaining_repair_symbols)
      missing_count = cached->remaining_repair_symbols;
    if (missing_count == 0 && !entry.whole_object) {
      erase_deferred_repair(conn, i);
      continue;
    }
    transport_sent_recipient_t *rec =
        transport_sent_recipient_find(cached, conn->id);
    bool still_full = false;
    size_t queued = 0, built = 0, rem_count = 0;
    uint16_t rem_indices[TRANSPORT_REPAIR_MAX_SYMBOLS];
    bool done = dispatch_nack_repair(
        t, conn, entry.sub_id, &track, &profile, entry.rateless,
        entry.whole_object, entry.from_rack, false, entry.exhausted_counted,
        cached, rec, entry.missing, missing_count, true, now_ns, dedup_ns,
        entry.sub_generation, &still_full, &queued, &built, rem_indices,
        &rem_count);
    if (done) {
      erase_deferred_repair(conn, i);
      continue;
    }
    if (still_full) {
      if (queued > 0 && rem_count > 0) {
        transport_deferred_repair_t *cur = deferred_repair_at(conn, i);
        cur->whole_object = false;
        cur->missing_count = (uint16_t)rem_count;
        if (!cur->rateless)
          memcpy(cur->missing, rem_indices,
                 rem_count * sizeof(cur->missing[0]));
      }
      /* avoid head-of-line blocking other uplinks on multipath connections */
      if (t->socket_count <= 1 && !quicly_is_multipath(conn->quic))
        break;
      i++;
      continue;
    }
    erase_deferred_repair(conn, i);
  }
}

static bool receive_nack(transport_t *t, transport_conn_t *conn,
                         ptls_iovec_t input) {
  qlinq_wire_nack_t nack;
  if (qlinq_wire_decode_nack(input.base, input.len, &nack) != QLINQ_WIRE_OK)
    return transport_protocol_close_error(conn, "protocol error: invalid nack");
  if (!conn->authenticated) {
    quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                 "unauthorized");
    return false;
  }
  if (!repair_request_allowed(conn))
    return true;
  moq_track_id_t track;
  if (transport_subscriptions_find_by_id(&conn->send_subscriptions, nack.sub_id,
                                         &track) != 0)
    return true;
  transport_track_profile_t profile = transport_get_track_profile(t, &track);
  bool rateless = (nack.flags & QLINQ_WIRE_NACK_RATELESS) != 0;
  if (rateless && !profile.fec_rateless)
    return transport_protocol_close_error(
        conn, "protocol error: repair mode mismatch");
  if (rateless)
    t->stats.ep.repair_rateless_requests_received++;
  else
    t->stats.ep.repair_indexed_requests_received++;
  if (!profile.reactive_repair) {
    t->stats.ep.repair_cache_misses++;
    if (profile.checkpoint_recovery)
      (void)transport_recovery_send_retire(conn, nack.sub_id, nack.group_id,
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
        transport_checkpoint_ack(conn, nack.sub_id);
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
      (void)transport_recovery_send_retire(conn, nack.sub_id, nack.group_id,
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
      rec->rack_repaired_count = 0;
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
  /* suppress overlapping rateless and RACK repairs within one dedup window */
  if (rateless && rec && missing_count > 0) {
    uint32_t in_flight = 0;
    if (rec->rateless_repaired_count != 0 &&
        now_ns >= rec->last_rateless_repair_ns) {
      if (now_ns - rec->last_rateless_repair_ns >= dedup_ns) {
        rec->rateless_repaired_count = 0;
        rec->rateless_rack_suppressed = 0;
      } else {
        in_flight += rec->rateless_repaired_count;
      }
    }
    if (rec->rack_repaired_count != 0 && now_ns >= rec->last_rack_repair_ns) {
      if (now_ns - rec->last_rack_repair_ns >= dedup_ns) {
        rec->rack_repaired_mask = 0;
        rec->rack_repaired_count = 0;
      } else {
        in_flight += rec->rack_repaired_count;
      }
    }
    if (in_flight >= missing_count)
      return true;
    missing_count -= in_flight;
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
  const transport_subscription_state_t *sub =
      transport_subscriptions_get_state(&conn->send_subscriptions, nack.sub_id);
  uint64_t sub_generation = sub ? sub->generation : 0;
  (void)dispatch_nack_repair(
      t, conn, nack.sub_id, &track, &profile, rateless, whole_object, false,
      true, false, cached, rec, missing, missing_count, indices_valid, now_ns,
      dedup_ns, sub_generation, NULL, NULL, NULL, NULL, NULL);
  return true;
}

void transport_protocol_on_rack_loss(transport_conn_t *conn, uint64_t sub_id,
                                     uint64_t sub_generation, uint64_t group_id,
                                     uint64_t object_id, uint16_t symbol_index,
                                     bool is_parity) {
  if (!conn || !conn->transport || !conn->quic || !conn->authenticated ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return;
  transport_t *t = conn->transport;
  moq_track_id_t track;
  if (transport_subscriptions_find_by_id(&conn->send_subscriptions, sub_id,
                                         &track) != 0)
    return;
  const transport_subscription_state_t *sub =
      transport_subscriptions_get_state(&conn->send_subscriptions, sub_id);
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
  if (rec->rateless_repaired_count != 0 &&
      now_ns >= rec->last_rateless_repair_ns) {
    if (now_ns - rec->last_rateless_repair_ns >= dedup_ns) {
      rec->rateless_repaired_count = 0;
      rec->rateless_rack_suppressed = 0;
    } else if (rec->rateless_rack_suppressed < rec->rateless_repaired_count) {
      rec->rateless_rack_suppressed++;
      return;
    }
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
    if (repair_has_viable_path(conn, &cached->route_policy, packet_len))
      (void)enqueue_deferred_repair(conn, sub_id, sub->generation, group_id,
                                    object_id, false, false, true, false,
                                    &symbol_index, 1U);
    transport_repair_batch_destroy(&repair);
    return;
  }
  plan.parity_len = parity_len;
  size_t queued = dispatch_repair_batch(conn, sub_id, &track, &profile, false,
                                        cached, &repair, &plan, horizon);
  if (queued != 0) {
    if (rec->last_rack_repair_ns != 0 && now_ns >= rec->last_rack_repair_ns &&
        now_ns - rec->last_rack_repair_ns >= dedup_ns)
      rec->rack_repaired_count = 0;
    record_repair_dedup_mask(&rec->rack_repaired_mask,
                             &rec->last_rack_repair_ns, now_ns, dedup_ns,
                             &symbol_index, 1U);
    size_t total_rack = (size_t)rec->rack_repaired_count + queued;
    rec->rack_repaired_count =
        total_rack > UINT16_MAX ? UINT16_MAX : (uint16_t)total_rack;
  }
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
      return transport_protocol_close_error(conn,
                                            "protocol error: invalid HELLO");
    }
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
      return transport_protocol_close_error(
          conn, "protocol error: unexpected auth request");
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
      return transport_protocol_close_error(
          conn, "protocol error: invalid auth response");
    }

    if (t->is_server) {
      return transport_protocol_close_error(
          conn, "protocol error: unexpected auth response");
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
  case QLINQ_WIRE_TRACK_CHECKPOINT: {
    qlinq_wire_track_checkpoint_t checkpoint;
    moq_track_id_t resolved_track;
    if (!conn->authenticated ||
        qlinq_wire_decode_track_checkpoint(input.base, input.len,
                                           &checkpoint) != QLINQ_WIRE_OK) {
      return transport_protocol_close_error(
          conn, "protocol error: invalid recovery checkpoint");
    }
    if (transport_subscriptions_find_by_id(&conn->receive_subscriptions,
                                           checkpoint.sub_id,
                                           &resolved_track) != 0) {
      /* ignore in-flight checkpoints for a recently unsubscribed id */
      bool valid_shape =
          checkpoint.first_object_id <= checkpoint.final_object_id &&
          ((checkpoint.flags & QLINQ_WIRE_CHECKPOINT_BASELINE)
               ? checkpoint.first_object_id == checkpoint.final_object_id
               : checkpoint.final_object_id - checkpoint.first_object_id <
                     QLINQ_RECOVERY_WINDOW_OBJECTS);
      if (valid_shape && transport_subscriptions_is_retired(
                             &conn->receive_subscriptions, checkpoint.sub_id,
                             TRANSPORT_SUB_RETIRED_CHECKPOINT)) {
        t->stats.ep.recovery_checkpoints_received++;
        return true;
      }
      return transport_protocol_close_error(
          conn, "protocol error: invalid recovery checkpoint");
    }
    if (!transport_get_receive_track_profile(t, &resolved_track)
             .checkpoint_recovery) {
      return transport_protocol_close_error(
          conn, "protocol error: invalid recovery checkpoint");
    }
    const char *reason = transport_recovery_checkpoint(conn, &checkpoint);
    if (reason) {
      return transport_protocol_close_error(conn, reason);
    }
    t->stats.ep.recovery_checkpoints_received++;
    return true;
  }
  case QLINQ_WIRE_TRACK_CHECKPOINT_ACK: {
    qlinq_wire_track_checkpoint_ack_t ack;
    moq_track_id_t resolved_track;
    if (!conn->authenticated ||
        qlinq_wire_decode_track_checkpoint_ack(input.base, input.len, &ack) !=
            QLINQ_WIRE_OK) {
      return transport_protocol_close_error(
          conn, "protocol error: invalid recovery checkpoint ACK");
    }
    if (transport_subscriptions_find_by_id(&conn->send_subscriptions,
                                           ack.sub_id, &resolved_track) != 0) {
      if (transport_subscriptions_is_retired(&conn->send_subscriptions,
                                             ack.sub_id,
                                             TRANSPORT_SUB_RETIRED_CHECKPOINT))
        return true;
      return transport_protocol_close_error(
          conn, "protocol error: invalid recovery checkpoint ACK");
    }
    if (!transport_get_track_profile(t, &resolved_track).checkpoint_recovery ||
        !transport_publish_checkpoint_acked(t, conn, &ack, &resolved_track)) {
      return transport_protocol_close_error(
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
        qlinq_wire_decode_object_retire(input.base, input.len, &retire) !=
            QLINQ_WIRE_OK)
      return transport_protocol_close_error(
          conn, "protocol error: invalid retirement");
    if (transport_subscriptions_find_by_id(from_sender
                                               ? &conn->receive_subscriptions
                                               : &conn->send_subscriptions,
                                           retire.sub_id, &track) != 0) {
      if (transport_subscriptions_is_retired(
              from_sender ? &conn->receive_subscriptions
                          : &conn->send_subscriptions,
              retire.sub_id, TRANSPORT_SUB_RETIRED_CHECKPOINT))
        return true;
      return transport_protocol_close_error(
          conn, "protocol error: invalid retirement");
    }
    transport_track_profile_t profile =
        from_sender ? transport_get_receive_track_profile(t, &track)
                    : transport_get_track_profile(t, &track);
    if (!profile.checkpoint_recovery)
      return transport_protocol_close_error(
          conn, "protocol error: invalid retirement track");
    if (from_sender) {
      (void)transport_rx_history_retire(conn, retire.sub_id, retire.group_id,
                                        retire.object_id, true);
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
      return transport_protocol_close_error(
          conn, "protocol error: invalid track completion");
    }
    if (transport_subscriptions_find_by_id(&conn->receive_subscriptions,
                                           end.sub_id, &resolved_track) != 0) {
      if (transport_subscriptions_is_retired(
              &conn->receive_subscriptions, end.sub_id,
              TRANSPORT_SUB_RETIRED_CHECKPOINT)) {
        t->stats.ep.track_ends_received++;
        return true;
      }
      return transport_protocol_close_error(
          conn, "protocol error: invalid track completion");
    }
    if (!transport_get_receive_track_profile(t, &resolved_track)
             .checkpoint_recovery) {
      return transport_protocol_close_error(
          conn, "protocol error: invalid track completion");
    }

    const char *reason = transport_recovery_finish(conn, &end);
    if (reason) {
      return transport_protocol_close_error(conn, reason);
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
    return transport_protocol_receive_block_frontier(t, conn, input);
  case QLINQ_WIRE_SUBSCRIBE_REJECT: {
    qlinq_wire_subscribe_reject_t reject;
    if (!conn->authenticated ||
        qlinq_wire_decode_subscribe_reject(input.base, input.len, &reject) !=
            QLINQ_WIRE_OK)
      return transport_protocol_close_error(
          conn, "protocol error: invalid subscribe reject");
    moq_track_id_t resolved_track;
    if (transport_subscriptions_find_by_id(&conn->receive_subscriptions,
                                           reject.sub_id,
                                           &resolved_track) != 0) {
      if (transport_subscriptions_is_retired(&conn->receive_subscriptions,
                                             reject.sub_id,
                                             TRANSPORT_SUB_RETIRED_RELIABLE) ||
          transport_subscriptions_is_retired(&conn->receive_subscriptions,
                                             reject.sub_id,
                                             TRANSPORT_SUB_RETIRED_DATAGRAM))
        return true;
      return transport_protocol_close_error(
          conn, "protocol error: unknown subscription in subscribe reject");
    }
    transport_receive_subscription_cleanup(t, conn, reject.sub_id,
                                           &resolved_track);
    transport_event_t ev = {.type = TRANSPORT_EVENT_SUBSCRIBE_FAILED,
                            .conn = conn,
                            .track_id = resolved_track};
    transport_emit_event(t, &ev);
    return true;
  }
  case QLINQ_WIRE_FLEXICAST_BIND: {
    qlinq_wire_flexicast_bind_t bind;
    const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
    if (!conn->authenticated || !fc ||
        (conn->peer_capabilities & QLINQ_WIRE_CAP_FLEXICAST) == 0 ||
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
    return transport_protocol_close_error(conn,
                                          "protocol error: unexpected frame");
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
      (void)transport_protocol_close_error(
          conn, "protocol error: HELLO must be first");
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

static void v2_on_stream_destroy(transport_t *t, transport_conn_t *conn,
                                 quicly_stream_t *stream, quicly_error_t err) {
  (void)t;
  (void)err;
  if (conn) {
    if (conn->stream == stream)
      conn->stream = NULL;
    transport_subscriptions_clear_stream(&conn->send_subscriptions, stream);
  }
}

static void on_stream_destroy(quicly_stream_t *stream, quicly_error_t err) {
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  if (conn) {
    transport_stream_ctx_t *ctx = stream->data;
    if (ctx)
      release_deferred(conn, stream);
    const transport_protocol_ops_t *ops =
        conn->transport ? conn->transport->protocol_ops : NULL;
    if (ops && ops->on_stream_destroy)
      ops->on_stream_destroy(conn->transport, conn, stream, err);
    else
      v2_on_stream_destroy(conn->transport, conn, stream, err);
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

  if (!ctx->preface_received && consumed < input.len &&
      quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
    uint8_t stream_type = 0;
    uint64_t sub_id = 0;
    size_t preface_consumed = 0;
    qlinq_wire_result_t preface_result = qlinq_wire_decode_stream_preface(
        input.base + consumed, input.len - consumed, &stream_type, &sub_id,
        &preface_consumed);
    if (preface_result == QLINQ_WIRE_NEED_MORE)
      return;
    if (preface_result != QLINQ_WIRE_OK) {
      close_wire_error(conn, preface_result);
      return;
    }
    if (!conn->authenticated) {
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                   "unauthorized");
      return;
    }
    const track_subscription_t *preface_entry =
        transport_subscriptions_find_entry_by_id(&conn->receive_subscriptions,
                                                 sub_id);
    if (preface_entry) {
      if ((preface_entry->track_id.flags & MOQ_TRACK_FLAG_RELIABLE) == 0) {
        (void)transport_protocol_close_error(
            conn, "protocol error: stream on datagram track");
        return;
      }
    } else if (!transport_subscriptions_is_retired(
                   &conn->receive_subscriptions, sub_id,
                   TRANSPORT_SUB_RETIRED_RELIABLE)) {
      (void)transport_protocol_close_error(
          conn, "protocol error: unknown reliable subscription");
      return;
    }
    ctx->sub_id = sub_id;
    ctx->preface_received = true;
    consumed += preface_consumed;
  }

  while (ctx->preface_received && consumed < input.len &&
         quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING) {
    qlinq_wire_reliable_record_t wire_object;
    const uint8_t *object_payload = NULL;
    size_t payload_size = 0;
    size_t record_consumed = 0;
    qlinq_wire_result_t result = qlinq_wire_decode_reliable_record(
        input.base + consumed, input.len - consumed,
        conn->negotiated_limits.max_reliable_record_bytes, &wire_object,
        &object_payload, &payload_size, &record_consumed);
    if (result == QLINQ_WIRE_NEED_MORE)
      break;
    if (result == QLINQ_WIRE_TOO_LARGE) {
      t->stats.ep.resource_limit_errors++;
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                   "protocol error: reliable object too large");
      break;
    }
    if (result != QLINQ_WIRE_OK) {
      close_wire_error(conn, result);
      break;
    }
    t->stats.ep.stream_frames_received++;
    conn->stream_frames_received++;
    if (!conn->authenticated) {
      quicly_close(conn->quic, TRANSPORT_APP_ERROR_AUTHENTICATION,
                   "unauthorized");
      break;
    }

    const track_subscription_t *entry =
        transport_subscriptions_find_entry_by_id(&conn->receive_subscriptions,
                                                 ctx->sub_id);
    if (entry && !entry->pending_unsubscribe) {
      moq_track_id_t resolved_track = entry->track_id;
      if ((resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) == 0) {
        (void)transport_protocol_close_error(
            conn, "protocol error: stream on datagram track");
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

    consumed += record_consumed;
  }
  /* A repaired gap can release many objects at once. Keep callback payloads
   * borrowed until dispatch returns, then compact the unconsumed tail once. */
  if (consumed != 0)
    transport_stream_ingress_shift(stream, consumed);
}

static void v2_on_stream_receive(transport_t *t, transport_conn_t *conn,
                                 quicly_stream_t *stream) {
  if (transport_stream_is_control(stream))
    parse_control_messages(t, conn, stream);
  else
    parse_track_stream_messages(t, conn, stream);
}

/* Pending application input stays in QUIC's ingress buffer, under explicit
 * per-stream and per-connection bounds. ACK/CRYPTO processing is unaffected. */
static void dispatch_stream(transport_conn_t *conn, quicly_stream_t *stream) {
  release_deferred(conn, stream);
  const transport_protocol_ops_t *ops =
      conn->transport ? conn->transport->protocol_ops : NULL;
  if (ops && ops->on_stream_receive)
    ops->on_stream_receive(conn->transport, conn, stream);
  else
    v2_on_stream_receive(conn->transport, conn, stream);
}

void transport_protocol_resume_deferred(transport_conn_t *conn) {
  if (!conn->tls_deferred || !transport_tls_application_allowed(conn))
    return;
  /* Replay deferred control streams before data streams. Pop owned entries
   * rather than walking Quicly's hash table: callbacks can open/reset streams.
   */
  for (;;) {
    quicly_stream_t *deferred_ctrl = NULL;
    for (quicly_stream_t *s = conn->control_streams; s;) {
      transport_stream_ctx_t *sctx = s->data;
      if (sctx && sctx->tls_deferred) {
        deferred_ctrl = s;
        break;
      }
      s = sctx ? sctx->control_next : NULL;
    }
    if (!deferred_ctrl || !transport_tls_application_allowed(conn))
      break;
    dispatch_stream(conn, deferred_ctrl);
  }
  if (conn->stream && conn->stream->data &&
      ((transport_stream_ctx_t *)conn->stream->data)->tls_deferred &&
      transport_tls_application_allowed(conn))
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

static void v2_on_stream_stop_sending(transport_t *t, transport_conn_t *conn,
                                      quicly_stream_t *stream,
                                      quicly_error_t err) {
  (void)t;
  (void)err;
  if (transport_stream_is_control(stream)) {
    quicly_close(stream->conn, 0, "");
  } else if (conn) {
    /* quicly resets sendstate before invoking on_send_stop */
    transport_subscriptions_clear_stream(&conn->send_subscriptions, stream);
  }
}

static void on_stop_sending(quicly_stream_t *stream, quicly_error_t err) {
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  const transport_protocol_ops_t *ops =
      (conn && conn->transport) ? conn->transport->protocol_ops : NULL;
  if (ops && ops->on_stream_stop_sending)
    ops->on_stream_stop_sending(conn->transport, conn, stream, err);
  else
    v2_on_stream_stop_sending(conn ? conn->transport : NULL, conn, stream, err);
}

static void v2_on_stream_reset(transport_t *t, transport_conn_t *conn,
                               quicly_stream_t *stream, quicly_error_t err) {
  (void)t;
  (void)conn;
  (void)err;
  if (transport_stream_is_control(stream)) {
    quicly_close(stream->conn, 0, "");
  } else if (quicly_stream_has_send_side(quicly_is_client(stream->conn),
                                         stream->stream_id) &&
             !quicly_sendstate_transfer_complete(&stream->sendstate) &&
             quicly_sendstate_eos_type(&stream->sendstate) !=
                 QUICLY_SENDSTATE_EOS_TYPE_RESET) {
    quicly_reset_stream(stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0));
  }
}

static void on_receive_reset(quicly_stream_t *stream, quicly_error_t err) {
  transport_conn_t *conn = *quicly_get_data(stream->conn);
  const transport_protocol_ops_t *ops =
      (conn && conn->transport) ? conn->transport->protocol_ops : NULL;
  if (ops && ops->on_stream_reset)
    ops->on_stream_reset(conn->transport, conn, stream, err);
  else
    v2_on_stream_reset(conn ? conn->transport : NULL, conn, stream, err);
}

static bool v2_on_connection_open(transport_t *t, transport_conn_t *conn,
                                  bool is_client) {
  (void)t;
  if (!is_client)
    return true;
  return quicly_open_stream(conn->quic, &conn->stream, 0) == 0 &&
         conn->stream != NULL;
}

static void v2_on_connection_service(transport_t *t, transport_conn_t *conn) {
  (void)t;
  if (conn->quic_ready)
    (void)transport_protocol_send_hello(conn);
  transport_protocol_maybe_emit_connected(conn);
}

static quicly_error_t v2_on_stream_open(transport_t *t, transport_conn_t *conn,
                                        quicly_stream_t *stream) {
  (void)t;
  bool is_control = (stream->stream_id == 0);
  transport_stream_set_role(stream, is_control ? TRANSPORT_STREAM_ROLE_CONTROL
                                               : TRANSPORT_STREAM_ROLE_DATA);
  if (stream->stream_id != 0 &&
      !quicly_stream_is_unidirectional(stream->stream_id) &&
      quicly_stream_is_client_initiated(stream->stream_id) !=
          quicly_is_client(stream->conn)) {
    if (conn)
      (void)transport_protocol_close_error(
          conn, "protocol error: unexpected bidirectional stream");
    else
      quicly_close(stream->conn, TRANSPORT_APP_ERROR_PROTOCOL,
                   "protocol error: unexpected bidirectional stream");
    return 0;
  }
  if (conn && is_control)
    conn->stream = stream;
  return 0;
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
  ctx->role = TRANSPORT_STREAM_ROLE_UNCLASSIFIED;
  ctx->control_next = NULL;
  ctx->control_linked = false;
  ctx->proto_data = NULL;
  ctx->preface_sent = false;
  ctx->preface_received = false;
  ctx->sub_id = 0;

  transport_conn_t *conn = *quicly_get_data(stream->conn);
  const transport_protocol_ops_t *ops =
      (conn && conn->transport) ? conn->transport->protocol_ops : NULL;
  if (ops && ops->on_stream_open)
    return ops->on_stream_open(conn->transport, conn, stream);
  return v2_on_stream_open(conn ? conn->transport : NULL, conn, stream);
}

static void v2_on_datagram(transport_t *t, transport_conn_t *conn,
                           ptls_iovec_t payload) {
  (void)t;
  transport_protocol_receive_datagram(conn, payload, true, 0);
}

static uint64_t v2_max_streams_bidi(const transport_t *t) {
  (void)t;
  return 1U;
}

static size_t v2_datagram_overhead(const transport_t *t,
                                   const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  return QLINQ_WIRE_FEC_HEADER_SIZE;
}

static size_t v2_datagram_body_cap(const transport_t *t,
                                   const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  return SIZE_MAX;
}

static size_t v2_max_stream_frame_bytes(const transport_t *t) {
  (void)t;
  return TRANSPORT_WIRE_MAX_STREAM_PAYLOAD + QLINQ_WIRE_FRAME_HEADER_MAX_SIZE +
         QLINQ_WIRE_STREAM_PREFACE_MAX_SIZE;
}

static bool v2_revoke_subscriber(transport_t *t, transport_conn_t *conn,
                                 const moq_track_id_t *track_id) {
  const track_subscription_t *existing =
      transport_subscriptions_find_const(&conn->send_subscriptions, track_id);
  if (!existing || !existing->active ||
      existing->track_id.flags != track_id->flags)
    return false;
  moq_track_id_t prev_track = existing->track_id;
  uint64_t existing_sub_id = existing->sub_id;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->remove_member(t, conn, &prev_track);
  transport_subscriptions_retire(&conn->send_subscriptions, existing_sub_id);
  transport_subscriptions_remove(&conn->send_subscriptions, prev_track.type,
                                 prev_track.name);
  transport_publish_checkpoint_member_removed(t, conn, &prev_track,
                                              existing_sub_id);
  transport_event_t ev = {.type = TRANSPORT_EVENT_UNSUBSCRIBE,
                          .conn = conn,
                          .track_id = prev_track};
  transport_emit_event(t, &ev);
  send_subscribe_reject(conn, existing_sub_id, QLINQ_WIRE_REJECT_REVOKED);
  return true;
}

const transport_protocol_ops_t qlinq_protocol_v2_ops = {
    .protocol = QLINQ_PROTOCOL_V2,
    .alpn = TRANSPORT_ALPN,
    .alpn_len = sizeof(TRANSPORT_ALPN) - 1U,
    .on_connection_open = v2_on_connection_open,
    .on_connection_service = v2_on_connection_service,
    .on_connection_close = NULL,
    .on_stream_open = v2_on_stream_open,
    .on_stream_receive = v2_on_stream_receive,
    .on_stream_stop_sending = v2_on_stream_stop_sending,
    .on_stream_reset = v2_on_stream_reset,
    .on_stream_destroy = v2_on_stream_destroy,
    .on_datagram = v2_on_datagram,
    .max_streams_bidi = v2_max_streams_bidi,
    .datagram_overhead = v2_datagram_overhead,
    .datagram_body_cap = v2_datagram_body_cap,
    .max_stream_frame_bytes = v2_max_stream_frame_bytes,
    .revoke_subscriber = v2_revoke_subscriber,
};

const transport_protocol_ops_t *
transport_protocol_ops_for(qlinq_protocol_t protocol) {
  switch (protocol) {
  case QLINQ_PROTOCOL_V2:
    return &qlinq_protocol_v2_ops;
  case QLINQ_PROTOCOL_MOQ_LITE_07:
    return &qlinq_protocol_moq_lite_07_ops;
  }
  return NULL;
}

size_t transport_protocol_datagram_overhead(const transport_t *t,
                                            const transport_conn_t *conn) {
  const transport_protocol_ops_t *ops = t ? t->protocol_ops : NULL;
  if (ops && ops->datagram_overhead)
    return ops->datagram_overhead(t, conn);
  return QLINQ_WIRE_FEC_HEADER_SIZE;
}

size_t transport_protocol_datagram_body_cap(const transport_t *t,
                                            const transport_conn_t *conn) {
  const transport_protocol_ops_t *ops = t ? t->protocol_ops : NULL;
  if (ops && ops->datagram_body_cap)
    return ops->datagram_body_cap(t, conn);
  return SIZE_MAX;
}

size_t transport_protocol_usable_datagram_payload(transport_conn_t *conn,
                                                  size_t path_index) {
  if (!conn)
    return 0;
  size_t limit = transport_datagram_payload_limit(conn, path_index);
  size_t cap = transport_protocol_datagram_body_cap(conn->transport, conn);
  if (limit > cap)
    limit = cap;
  size_t overhead = transport_protocol_datagram_overhead(conn->transport, conn);
  return limit > overhead ? limit - overhead : 0;
}

static void on_receive_datagram_frame(quicly_receive_datagram_frame_t *self,
                                      quicly_conn_t *conn,
                                      ptls_iovec_t payload) {
  (void)self;
  transport_conn_t *tconn = *quicly_get_data(conn);
  if (!tconn)
    return;
  const transport_protocol_ops_t *ops =
      tconn->transport ? tconn->transport->protocol_ops : NULL;
  if (ops && ops->on_datagram)
    ops->on_datagram(tconn->transport, tconn, payload);
  else
    v2_on_datagram(tconn->transport, tconn, payload);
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
