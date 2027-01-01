#include "portable_sockets.h"
#include "transport_fixture.h"
#include "transport_group_cc.h"
#include "quicly/defaults.h"

#ifdef __linux__
#include <ifaddrs.h>
#endif
#include <inttypes.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
  transport_t *transport;
  bool connected;
  size_t subscriptions;
  size_t unsubscriptions;
  size_t auth_requests;
  bool received;
  size_t objects_received;
  uint8_t payload[2048];
  size_t payload_size;
} flexicast_test_state_t;

static void on_server(void *user_data, const transport_event_t *event) {
  flexicast_test_state_t *state = user_data;
  if (event->type == TRANSPORT_EVENT_CONNECTED) {
    state->connected = true;
  } else if (event->type == TRANSPORT_EVENT_AUTH) {
    state->auth_requests++;
    (void)transport_respond_auth(state->transport, event->conn, true);
  } else if (event->type == TRANSPORT_EVENT_SUBSCRIBE) {
    state->subscriptions++;
  } else if (event->type == TRANSPORT_EVENT_UNSUBSCRIBE) {
    state->unsubscriptions++;
  }
}

static void on_client(void *user_data, const transport_event_t *event) {
  flexicast_test_state_t *state = user_data;
  if (event->type == TRANSPORT_EVENT_CONNECTED) {
    (void)transport_send_auth(state->transport, event->conn,
                              (const uint8_t *)"flexicast-test", 14);
  } else if (event->type == TRANSPORT_EVENT_AUTH_COMPLETE &&
             event->auth.success) {
    state->connected = true;
  } else if (event->type == TRANSPORT_EVENT_OBJECT) {
    state->objects_received++;
    if (event->object.size <= sizeof(state->payload)) {
      memcpy(state->payload, event->object.data, event->object.size);
      state->payload_size = event->object.size;
      state->received = true;
    }
  }
}

static void drive(transport_t *server, transport_t *a, transport_t *b) {
  transport_tick(server);
  if (a)
    transport_tick(a);
  if (b)
    transport_tick(b);
}

/* Both members receive each source while the native flow spends one budget. */
static void test_native_parity_credit(transport_t *server,
                                      flexicast_test_state_t *a,
                                      flexicast_test_state_t *b,
                                      const moq_track_id_t *track) {
  const qlinq_repair_policy_t policy = {
      .present = QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA,
      .max_initial_extra_percent = 10U,
      .max_extra_percent = 100U};
  assert(transport_set_track_repair_policy(server, track, &policy));
  size_t a_before = a->objects_received, b_before = b->objects_received;
  transport_stats_t before, after;
  assert(transport_get_stats(server, &before));
  uint8_t payload[200] = {0};
  for (unsigned i = 0; i < 100U; i++) {
    payload[0] = (uint8_t)i;
    moq_object_t object = {.track_id = *track,
                           .group_id = 8,
                           .object_id = 64U + i,
                           .data = payload,
                           .size = sizeof(payload)};
    qlinq_send_result_t result = QLINQ_SEND_WOULD_BLOCK;
    for (unsigned attempt = 0;
         attempt < 200 && result == QLINQ_SEND_WOULD_BLOCK; attempt++) {
      result = transport_publish_ex(server, &object);
      drive(server, a->transport, b->transport);
      usleep(1000);
    }
    assert(result == QLINQ_SEND_SENT);
  }
  for (unsigned i = 0; i < 400; i++) {
    drive(server, a->transport, b->transport);
    assert(transport_get_stats(server, &after));
    if (a->objects_received == a_before + 100U &&
        b->objects_received == b_before + 100U &&
        after.ep.group_native_packets_sent >=
            before.ep.group_native_packets_sent + 110U)
      break;
    usleep(5000);
  }
  assert(a->objects_received == a_before + 100U);
  assert(b->objects_received == b_before + 100U);
  assert(after.ep.proactive_source_symbols_sent -
             before.ep.proactive_source_symbols_sent ==
         100U);
  assert(after.ep.proactive_parity_symbols_sent -
             before.ep.proactive_parity_symbols_sent ==
         10U);
  assert(after.ep.group_native_packets_sent -
             before.ep.group_native_packets_sent ==
         110U);
}

static void test_fallback_recovery(transport_t *server,
                                   flexicast_test_state_t *client) {
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "fallback/recovery"};
  assert(transport_subscribe(client->transport, track));
  transport_conn_t *recipient = NULL;
  for (int i = 0; i < 300; i++) {
    drive(server, client->transport, NULL);
    for (size_t c = 0; c < server->conn_count; c++)
      if (transport_subscriptions_find_const(
              &server->conns[c]->send_subscriptions, &track))
        recipient = server->conns[c];
    if (recipient && transport_is_track_ready(server, &track))
      break;
    usleep(5000);
  }
  assert(recipient && transport_is_track_ready(server, &track));

  static const uint8_t payload[] = "recover the first fallback record";
  moq_object_t obj = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  assert(transport_publish_ex(server, &obj) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(server));
  /* drop first object while its checkpoint is still in flight */
  assert(quicly_get_num_datagram_frames_path(recipient->quic, 0) > 0);
  quicly_discard_datagram_frames(recipient->quic, 0);
  size_t before = client->objects_received;
  uint64_t repairs =
      client->transport->stats.ep.repair_whole_object_requests_sent;
  for (int i = 0; i < 300 && client->objects_received == before; i++) {
    drive(server, client->transport, NULL);
    usleep(5000);
  }
  assert(client->objects_received == before + 1);
  assert(client->payload_size == sizeof(payload));
  assert(memcmp(client->payload, payload, sizeof(payload)) == 0);
  assert(client->transport->stats.ep.repair_whole_object_requests_sent >
         repairs);
}

static void test_mixed_group_retry(transport_t *server,
                                   const flexicast_test_state_t *shared,
                                   const flexicast_test_state_t *unicast,
                                   const moq_track_id_t *track) {
  transport_flexicast_flow_t *flow = NULL;
  for (size_t i = 0; i < server->flexicast.capacity; i++) {
    transport_flexicast_flow_t *candidate = &server->flexicast.flows[i];
    if (candidate->active && candidate->source &&
        transport_track_id_equal(&candidate->track_id, track)) {
      flow = candidate;
      break;
    }
  }
  assert(flow && flow->listening_count == 1 && flow->data_queue.count == 0);
  transport_conn_t *blocked = NULL;
  for (size_t i = 0; i < server->conn_count; i++)
    if (!transport_flexicast_member_is_listening(flow, server->conns[i]))
      blocked = server->conns[i];
  assert(blocked);

  /* Leave the native datagram size query usable while blocking admission of
   * this two-symbol group on the ordinary unicast connection. */
  const size_t queue_limit = QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1;
  uint8_t filler = 0xff;
  ptls_iovec_t frame = ptls_iovec_init(&filler, sizeof(filler));
  for (size_t queued = quicly_get_num_datagram_frames_path(blocked->quic, 0);
       queued < queue_limit; queued++) {
    quicly_send_datagram_frames_path(blocked->quic, 0, &frame, 1);
    assert(quicly_get_num_datagram_frames_path(blocked->quic, 0) == queued + 1);
  }

  static const uint8_t payload[2000] = {17, 23, 41};
  moq_object_t object = {
      .track_id = *track, .data = payload, .size = sizeof(payload)};
  uint64_t sent_before = server->stats.ep.group_packets_sent;
  flow->dispatch_retry_at_ms = INT64_MAX;
  assert(transport_publish_ex(server, &object) == QLINQ_SEND_BUFFERED);
  assert(!transport_publish_flush(server));
  size_t admitted = flow->data_queue.count;
  assert(admitted > 0 && server->stats.ep.group_packets_sent == sent_before);
  assert(!transport_publish_flush(server));
  assert(flow->data_queue.count == admitted);
  assert(quicly_get_num_datagram_frames_path(blocked->quic, 0) == queue_limit);

  flow->dispatch_retry_at_ms = 0;
  tf_drain_paced_payloads(server, flow);
  assert(flow->data_queue.count == 0);
  uint64_t sent = server->stats.ep.group_packets_sent;
  assert(sent - sent_before == admitted);
  assert(!transport_publish_flush(server));
  assert(flow->data_queue.count == 0 &&
         server->stats.ep.group_packets_sent == sent);

  quicly_discard_datagram_frames(blocked->quic, 0);
  assert(transport_publish_flush(server));
  assert(flow->data_queue.count == 0 &&
         server->stats.ep.group_packets_sent == sent);
  for (size_t i = 0; i < 400 && (!shared->received || !unicast->received);
       i++) {
    drive(server, shared->transport, unicast->transport);
    usleep(5000);
  }
  assert(shared->objects_received == 1 && unicast->objects_received == 1);
  assert(shared->payload_size == sizeof(payload) &&
         unicast->payload_size == sizeof(payload));
  assert(memcmp(shared->payload, payload, sizeof(payload)) == 0 &&
         memcmp(unicast->payload, payload, sizeof(payload)) == 0);
}

/* a cohort that cannot meet the cutoff must not consume the attempt's
 * terminal state or block the independent fast unicast recipient */
static void test_mixed_deadline(transport_t *server,
                                flexicast_test_state_t *shared,
                                flexicast_test_state_t *unicast,
                                const moq_track_id_t *track) {
  transport_flexicast_flow_t *flow = NULL;
  for (size_t i = 0; i < server->flexicast.capacity; i++) {
    transport_flexicast_flow_t *candidate = &server->flexicast.flows[i];
    if (candidate->active && candidate->source &&
        transport_track_id_equal(&candidate->track_id, track))
      flow = candidate;
  }
  assert(flow && flow->listening_count == 1);
  for (size_t i = 0; i < server->conn_count; i++) {
    transport_conn_t *conn = server->conns[i];
    bool listening = transport_flexicast_member_is_listening(flow, conn);
    assert(transport_mock_native_path_state(server, conn, 0, 50000,
                                            listening ? 250 : 1, 0));
  }
  static const uint8_t payload[] = "fast independent subscriber";
  moq_object_t object = {.track_id = *track,
                         .object_id = 1,
                         .data = payload,
                         .size = sizeof(payload)};
  transport_publication_attempt_t attempt = {
      .cutoff_ns = transport_now_ns(server) + UINT64_C(100000000)};
  server->publication_attempt = &attempt;
  qlinq_send_result_t result = transport_publish_ex(server, &object);
  server->publication_attempt = NULL;
  assert(result == QLINQ_SEND_PARTIAL && !attempt.terminal);
  for (unsigned i = 0; i < 40; i++) {
    drive(server, shared->transport, unicast->transport);
    usleep(1000);
  }
  assert(shared->objects_received == 0);
  assert(unicast->objects_received == 1);
  assert(unicast->payload_size == sizeof(payload));
  assert(memcmp(unicast->payload, payload, sizeof(payload)) == 0);

  /* direct publication without publication_attempt must also reach unicast */
  object.object_id = 2;
  object.deadline_mode = QLINQ_DEADLINE_FINITE;
  object.deadline_budget_us = QLINQ_DEADLINE_MS(100);
  assert(transport_publish_ex(server, &object) == QLINQ_SEND_PARTIAL);
  for (unsigned i = 0; i < 40; i++) {
    drive(server, shared->transport, unicast->transport);
    usleep(1000);
  }
  assert(shared->objects_received == 0);
  assert(unicast->objects_received == 2);
}

static transport_config_t fc_config(bool server, bool ipv6, uint16_t port,
                                    const char *group, uint16_t group_port,
                                    const char *iface,
                                    flexicast_test_state_t *state) {
  const char *host = ipv6 ? "::1" : "127.0.0.1";
  transport_config_t cfg = transport_test_multipath_config(
      server, port, host, NULL, server ? NULL : host, NULL,
      server ? on_server : on_client, state);
  cfg.ep.group_delivery.enabled = true;
  cfg.ep.group_delivery.interface_address = iface ? iface : host;
  if (server && group) {
    cfg.ep.group_delivery.group_address = group;
    cfg.ep.group_delivery.port = group_port;
  }
  return cfg;
}

/* remote throttling retains an offer, but must not retry it automatically */
static void check_throttled_rejoin(bool ipv6) {
  flexicast_test_state_t ss = {0}, cs = {0};
  transport_config_t sc =
      fc_config(true, ipv6, 10061, ipv6 ? "ff32::8000:61" : "232.42.42.61",
                10062, NULL, &ss);
  transport_config_t cc = fc_config(false, ipv6, 10061, NULL, 0, NULL, &cs);
  transport_t *server = transport_create(&sc), *client = transport_create(&cc);
  assert(server && client);
  ss.transport = server;
  cs.transport = client;
  for (int i = 0; i < 1200 && !cs.connected; i++) {
    drive(server, client, NULL);
    usleep(5000);
  }
  assert(cs.connected);
  qlinq_group_policy_t limit = {.present = QLINQ_GROUP_MAX_TRANSITIONS_PER_SEC |
                                           QLINQ_GROUP_REKEY_HOLDOFF,
                                .max_transitions_per_sec = 1,
                                .rekey_holdoff_ms = 0};
  assert(transport_set_group_policy(server, &limit));
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO, .name = "throttle/video"};
  assert(transport_subscribe(client, track));
  transport_stats_t stats;
  for (int i = 0; i < 600; i++) {
    drive(server, client, NULL);
    assert(transport_get_stats(server, &stats));
    if (stats.ep.active_group_members == 1)
      break;
    usleep(1000);
  }
  assert(stats.ep.active_group_members == 1);
  qlinq_group_policy_t off = {.present = QLINQ_GROUP_MODE,
                              .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
  assert(transport_set_directional_track_group_policy(client, &track, &off,
                                                      TRANSPORT_TRACK_RECEIVE));
  for (int i = 0; i < 20; i++) {
    drive(server, client, NULL);
    usleep(1000);
  }
  assert(transport_set_directional_track_group_policy(
      client, &track, &(qlinq_group_policy_t){0}, TRANSPORT_TRACK_RECEIVE));
  for (int i = 0; i < 200; i++) {
    drive(server, client, NULL);
    usleep(1000);
  }
  assert(transport_get_stats(server, &stats));
  assert(stats.flexicast_control_frames_throttled > 0);
  assert(stats.ep.active_group_members == 0);
  assert(transport_get_stats(client, &stats));
  assert(stats.flexicast_active_memberships == 0);
  /* let the throttle expire while enabled: this must stay dormant */
  for (int i = 0; i < 1200; i++) {
    drive(server, client, NULL);
    usleep(1000);
  }
  assert(transport_get_stats(server, &stats));
  assert(stats.ep.active_group_members == 0);
  assert(transport_set_directional_track_group_policy(client, &track, &off,
                                                      TRANSPORT_TRACK_RECEIVE));
  assert(transport_set_directional_track_group_policy(
      client, &track, &(qlinq_group_policy_t){0}, TRANSPORT_TRACK_RECEIVE));
  for (int i = 0; i < 600; i++) {
    drive(server, client, NULL);
    assert(transport_get_stats(server, &stats));
    if (stats.ep.active_group_members == 1)
      break;
    usleep(5000);
  }
  assert(stats.ep.active_group_members == 1);
  assert(transport_unsubscribe(client, track));
  assert(transport_get_stats(client, &stats));
  assert(stats.ep.active_group_flows == 0);
  transport_destroy(client);
  transport_destroy(server);
}

static int run_unsubscribe_lifecycle(bool ipv6) {
  check_throttled_rejoin(ipv6);
  flexicast_test_state_t server_state = {0}, client_a_state = {0},
                         client_b_state = {0};
  transport_config_t server_config =
      fc_config(true, ipv6, 10041, ipv6 ? "ff32::8000:41" : "232.42.42.41",
                10042, NULL, &server_state);
  transport_config_t client_config =
      fc_config(false, ipv6, 10041, NULL, 0, NULL, &client_a_state);
  transport_config_t client_b_config = client_config;
  client_b_config.user_data = &client_b_state;

  transport_t *server = transport_create(&server_config);
  transport_t *client_a = transport_create(&client_config);
  transport_t *client_b = transport_create(&client_b_config);
  if (!server || !client_a || !client_b) {
    fprintf(stderr, "failed to create unsubscribe lifecycle transports\n");
    goto Fail;
  }
  server_state.transport = server;
  client_a_state.transport = client_a;
  client_b_state.transport = client_b;

  int retries = 1200;
  while (retries-- > 0 &&
         (!client_a_state.connected || !client_b_state.connected)) {
    drive(server, client_a, client_b);
    usleep(5000);
  }
  if (!client_a_state.connected || !client_b_state.connected) {
    fprintf(stderr, "unsubscribe lifecycle clients did not authenticate\n");
    goto Fail;
  }

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO, .name = "unsubscribe/video"};
  if (!transport_subscribe(client_a, track) ||
      !transport_subscribe(client_b, track)) {
    fprintf(stderr, "unsubscribe lifecycle subscriptions failed\n");
    goto Fail;
  }

  transport_stats_t source_stats = {0}, a_stats = {0}, b_stats = {0};
  retries = 600;
  while (retries-- > 0) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &source_stats);
    (void)transport_get_stats(client_a, &a_stats);
    (void)transport_get_stats(client_b, &b_stats);
    if (source_stats.ep.active_group_members == 2 &&
        a_stats.flexicast_active_memberships == 1 &&
        b_stats.flexicast_active_memberships == 1)
      break;
    usleep(5000);
  }
  if (source_stats.ep.active_group_members != 2 ||
      a_stats.flexicast_active_memberships != 1 ||
      b_stats.flexicast_active_memberships != 1) {
    fprintf(stderr, "unsubscribe lifecycle cohort did not become ready\n");
    goto Fail;
  }

  uint64_t rekeys_before_leave = source_stats.ep.group_rekeys;
  if (!transport_unsubscribe(client_a, track) ||
      !transport_get_stats(client_a, &a_stats) ||
      a_stats.ep.active_group_flows != 0 ||
      a_stats.flexicast_active_memberships != 0 ||
      a_stats.flexicast_membership_leaves != 1) {
    fprintf(stderr, "unsubscribe did not immediately release membership\n");
    goto Fail;
  }

  retries = 600;
  while (retries-- > 0) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &source_stats);
    if (server_state.unsubscriptions == 1 &&
        source_stats.ep.active_group_members == 1 &&
        source_stats.ep.group_rekeys > rekeys_before_leave)
      break;
    usleep(5000);
  }
  if (server_state.unsubscriptions != 1 ||
      source_stats.ep.active_group_members != 1 ||
      source_stats.ep.group_rekeys <= rekeys_before_leave) {
    fprintf(stderr, "remaining cohort was not rekeyed after unsubscribe\n");
    goto Fail;
  }
  {
    /* unsubscribed peer must be detached from quicly source session and
     * unable to rejoin via a late or forged FC_STATE(JOIN) */
    transport_flexicast_flow_t *sflow = NULL;
    for (size_t i = 0; i < server->flexicast.capacity; i++) {
      if (server->flexicast.flows[i].active &&
          server->flexicast.flows[i].source) {
        sflow = &server->flexicast.flows[i];
        break;
      }
    }
    if (!sflow || !sflow->source_session ||
        quicly_flexicast_source_num_listening(sflow->source_session) != 1U) {
      fprintf(stderr, "unsubscribed member still listening in flexicast\n");
      goto Fail;
    }
    transport_conn_t *unsub_conn = NULL;
    for (size_t i = 0; i < server->conn_count; i++) {
      if (!transport_flexicast_member_is_listening(sflow, server->conns[i])) {
        unsub_conn = server->conns[i];
        break;
      }
    }
    if (!unsub_conn) {
      fprintf(stderr, "missing unsubscribed connection handle\n");
      goto Fail;
    }
    quicly_flexicast_frame_t forged = {
        .type = QUICLY_FRAME_TYPE_FC_STATE,
        .data.state = {.flow_id = {.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE},
                       .action = QUICLY_FLEXICAST_STATE_JOIN,
                       .sequence = 1U}};
    for (size_t b = 0; b < 8U; b++)
      forged.data.state.flow_id.bytes[b] =
          (uint8_t)(sflow->flow_id >> (56U - b * 8U));
    quicly_flexicast_member_state_t st = QUICLY_FLEXICAST_MEMBER_LISTENING;
    if (!transport_flexicast_receive_quic_frame(server, unsub_conn, &forged) ||
        quicly_flexicast_source_num_listening(sflow->source_session) != 1U ||
        quicly_flexicast_source_get_member_state(
            sflow->source_session, unsub_conn->quic, &st, NULL) != 0 ||
        st != QUICLY_FLEXICAST_MEMBER_OFFERED) {
      fprintf(stderr, "forged JOIN from unsubscribed peer altered source\n");
      goto Fail;
    }
  }

  static const uint8_t remaining_payload[] = "remaining subscriber";
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = 1,
                         .data = remaining_payload,
                         .size = sizeof(remaining_payload),
                         .priority = 1};
  client_a_state.received = false;
  client_b_state.received = false;
  if (!transport_publish(server, &object)) {
    fprintf(stderr, "remaining cohort publication failed\n");
    goto Fail;
  }
  retries = 400;
  while (retries-- > 0 && !client_b_state.received) {
    drive(server, client_a, client_b);
    usleep(5000);
  }
  if (client_a_state.received || !client_b_state.received) {
    fprintf(stderr, "unsubscribed receiver still received publication\n");
    goto Fail;
  }

  uint64_t rekeys_before_rejoin = source_stats.ep.group_rekeys;
  if (!transport_subscribe(client_a, track)) {
    fprintf(stderr, "resubscribe failed\n");
    goto Fail;
  }
  retries = 600;
  while (retries-- > 0) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &source_stats);
    (void)transport_get_stats(client_a, &a_stats);
    if (source_stats.ep.active_group_members == 2 &&
        source_stats.ep.group_rekeys > rekeys_before_rejoin &&
        a_stats.flexicast_active_memberships == 1)
      break;
    usleep(5000);
  }
  if (source_stats.ep.active_group_members != 2 ||
      source_stats.ep.group_rekeys <= rekeys_before_rejoin ||
      a_stats.flexicast_membership_joins != 2 ||
      a_stats.flexicast_active_memberships != 1) {
    fprintf(stderr, "resubscribe did not establish a fresh SSM join\n");
    goto Fail;
  }

  static const uint8_t rejoined_payload[] = "rejoined subscriber";
  object.object_id++;
  object.data = rejoined_payload;
  object.size = sizeof(rejoined_payload);
  client_a_state.received = false;
  client_b_state.received = false;
  if (!transport_publish(server, &object)) {
    fprintf(stderr, "rejoined cohort publication failed\n");
    goto Fail;
  }
  retries = 400;
  while (retries-- > 0 &&
         (!client_a_state.received || !client_b_state.received)) {
    drive(server, client_a, client_b);
    usleep(5000);
  }
  if (!client_a_state.received || !client_b_state.received) {
    fprintf(stderr, "rejoined cohort did not receive publication\n");
    goto Fail;
  }

  uint64_t retired_sub_id = 0;
  if (transport_subscriptions_find_id(
          &client_a->client_conn->receive_subscriptions, &track,
          &retired_sub_id) != 0) {
    fprintf(stderr, "missing client_a subscription before final unsubscribe\n");
    goto Fail;
  }
  if (!transport_unsubscribe(client_a, track) ||
      !transport_unsubscribe(client_b, track)) {
    fprintf(stderr, "final unsubscribe failed\n");
    goto Fail;
  }
  (void)transport_get_stats(client_a, &a_stats);
  (void)transport_get_stats(client_b, &b_stats);
  if (a_stats.flexicast_membership_leaves != 2 ||
      b_stats.flexicast_membership_leaves != 1 ||
      a_stats.flexicast_active_memberships != 0 ||
      b_stats.flexicast_active_memberships != 0) {
    fprintf(stderr, "final unsubscribe retained a kernel membership\n");
    goto Fail;
  }
  retries = 400;
  while (retries-- > 0) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &source_stats);
    if (server_state.unsubscriptions == 3 &&
        source_stats.ep.active_group_flows == 0)
      break;
    usleep(5000);
  }
  if (server_state.unsubscriptions != 3 ||
      source_stats.ep.active_group_flows != 0) {
    fprintf(stderr, "source retained the final unsubscribed cohort\n");
    goto Fail;
  }

  if (!ipv6) {
    /* late BIND after ANNOUNCE + UNSUBSCRIBE must release group membership */
    quicly_flexicast_frame_t late_ann = {.type = QUICLY_FRAME_TYPE_FC_ANNOUNCE};
    late_ann.data.announce.flow_id.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE;
    quicly_encode64(late_ann.data.announce.flow_id.bytes,
                    UINT64_C(0xfeedbeef42));
    late_ann.data.announce.sequence = 1;
    late_ann.data.announce.ip_version = 4;
    late_ann.data.announce.source_ip[0] = 127;
    late_ann.data.announce.source_ip[3] = 1;
    late_ann.data.announce.group_ip[0] = 232;
    late_ann.data.announce.group_ip[1] = 42;
    late_ann.data.announce.group_ip[2] = 42;
    late_ann.data.announce.group_ip[3] = 99;
    late_ann.data.announce.udp_port = 19959;
    late_ann.data.announce.ack_delay_msec = 25;
    if (!transport_flexicast_receive_quic_frame(client_a, client_a->client_conn,
                                                &late_ann) ||
        !transport_get_stats(client_a, &a_stats) ||
        a_stats.flexicast_active_memberships != 0) {
      fprintf(stderr, "unbound announce acquired SSM membership\n");
      goto Fail;
    }
    qlinq_wire_flexicast_bind_t late_bind = {.sub_id = retired_sub_id,
                                             .flow_id = UINT64_C(0xfeedbeef42),
                                             .key_epoch = 1,
                                             .ack_path_id = 1};
    if (!transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                          &late_bind) ||
        !transport_get_stats(client_a, &a_stats) ||
        a_stats.flexicast_active_memberships != 0 ||
        a_stats.ep.active_group_flows != 0) {
      fprintf(stderr, "late BIND for retired sub_id leaked SSM membership\n");
      goto Fail;
    }

    /* fresh offer must recover from an ACK-path credit timeout */
    moq_track_id_t credit_track = {.type = MOQ_TRACK_VIDEO,
                                   .name = "credit/recover"};
    uint64_t credit_sub_id = 0;
    if (!transport_subscribe(client_a, credit_track) ||
        transport_subscriptions_find_id(
            &client_a->client_conn->receive_subscriptions, &credit_track,
            &credit_sub_id) != 0) {
      fprintf(stderr, "failed to stage credit recovery subscription\n");
      goto Fail;
    }
    /* both message orders must retire a BIND whose ANNOUNCE was cancelled */
    for (int bind_first = 0; bind_first <= 1; bind_first++) {
      qlinq_wire_flexicast_bind_t bind = {.sub_id = credit_sub_id,
                                          .flow_id = UINT64_C(0xfeedbeef50) +
                                                     bind_first,
                                          .key_epoch = 3,
                                          .ack_path_id = 1};
      quicly_flexicast_frame_t withdraw = {.type =
                                               QUICLY_FRAME_TYPE_FC_ANNOUNCE};
      withdraw.data.announce.ip_version = 4;
      withdraw.data.announce.sequence = 2;
      withdraw.data.announce.flow_id.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE;
      quicly_encode64(withdraw.data.announce.flow_id.bytes, bind.flow_id);
      if (bind_first) {
        assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                                &bind));
        assert(client_a->flexicast.active_count == 1);
      }
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &withdraw));
      assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                              &bind));
      assert(!client_a->flexicast.active_count);
      quicly_flexicast_frame_t reoffer = late_ann;
      reoffer.data.announce.flow_id = withdraw.data.announce.flow_id;
      reoffer.data.announce.sequence = 3;
      bind.key_epoch = 4;
      bind.ack_path_id =
          (uint32_t)quicly_get_remote_max_path_id(client_a->client_conn->quic) -
          1U - bind_first;
      if (bind_first)
        assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                                &bind));
      /* a duplicate withdrawal cannot discard the new BIND-only offer */
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &withdraw));
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &reoffer));
      assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                              &bind));
      assert(client_a->flexicast.active_count == 1);
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &withdraw));
      assert(client_a->flexicast.active_count == 1);
      transport_flexicast_flow_t *reoffered = NULL;
      for (size_t j = 0; j < client_a->flexicast.capacity; j++)
        if (client_a->flexicast.flows[j].active &&
            client_a->flexicast.flows[j].flow_id == bind.flow_id)
          reoffered = &client_a->flexicast.flows[j];
      assert(reoffered && reoffered->binding_received &&
             reoffered->announcement_received && reoffered->join_sent &&
             reoffered->bind_generation == 4);
      transport_flexicast_unsubscribe(client_a, client_a->client_conn,
                                      &credit_track);
      assert(!client_a->flexicast.active_count);
    }

    /* unsubscribe retiring a BIND before WITHDRAW must not arm
     * awaiting_retired_bind and eat a later re-offer on the same flow ID */
    {
      uint64_t reuse_id = UINT64_C(0xfeedbeef52);
      qlinq_wire_flexicast_bind_t rbind = {
          .sub_id = credit_sub_id,
          .flow_id = reuse_id,
          .key_epoch = 1,
          .ack_path_id = (uint32_t)quicly_get_remote_max_path_id(
                             client_a->client_conn->quic) -
                         3U};
      quicly_flexicast_frame_t rann = late_ann;
      rann.data.announce.flow_id.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE;
      quicly_encode64(rann.data.announce.flow_id.bytes, reuse_id);
      rann.data.announce.sequence = 1;
      assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                              &rbind));
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &rann));
      assert(client_a->flexicast.active_count == 1);
      transport_flexicast_unsubscribe(client_a, client_a->client_conn,
                                      &credit_track);
      assert(!client_a->flexicast.active_count);
      quicly_flexicast_frame_t rwithdraw = {.type =
                                                QUICLY_FRAME_TYPE_FC_ANNOUNCE};
      rwithdraw.data.announce.ip_version = 4;
      rwithdraw.data.announce.sequence = 2;
      rwithdraw.data.announce.flow_id = rann.data.announce.flow_id;
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &rwithdraw));
      rann.data.announce.sequence = 3;
      rbind.key_epoch = 2;
      assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                              &rbind));
      assert(transport_flexicast_receive_quic_frame(
          client_a, client_a->client_conn, &rann));
      assert(client_a->flexicast.active_count == 1);
      transport_flexicast_unsubscribe(client_a, client_a->client_conn,
                                      &credit_track);
      assert(!client_a->flexicast.active_count);
    }

    const uint64_t credit_flow_id = UINT64_C(0xfeedbeef43);
    quicly_flexicast_frame_t credit_ann = {.type =
                                               QUICLY_FRAME_TYPE_FC_ANNOUNCE};
    credit_ann.data.announce.flow_id.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE;
    quicly_encode64(credit_ann.data.announce.flow_id.bytes, credit_flow_id);
    credit_ann.data.announce.sequence = 1;
    credit_ann.data.announce.ip_version = 4;
    credit_ann.data.announce.source_ip[0] = 127;
    credit_ann.data.announce.source_ip[3] = 1;
    credit_ann.data.announce.group_ip[0] = 232;
    credit_ann.data.announce.group_ip[1] = 42;
    credit_ann.data.announce.group_ip[2] = 42;
    credit_ann.data.announce.group_ip[3] = 100;
    credit_ann.data.announce.udp_port = 19960;
    credit_ann.data.announce.ack_delay_msec = 25;
    uint64_t max_pid =
        quicly_get_remote_max_path_id(client_a->client_conn->quic);
    qlinq_wire_flexicast_bind_t credit_bind = {.sub_id = credit_sub_id,
                                               .flow_id = credit_flow_id,
                                               .key_epoch = 1,
                                               .ack_path_id =
                                                   (uint32_t)(max_pid + 1U)};
    qlinq_group_policy_t off = {.present = QLINQ_GROUP_MODE,
                                .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
    assert(transport_set_group_policy(client_a, &off));
    if (!transport_flexicast_receive_quic_frame(client_a, client_a->client_conn,
                                                &credit_ann) ||
        !transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                          &credit_bind)) {
      fprintf(stderr, "credit wait offer rejected\n");
      goto Fail;
    }
    transport_flexicast_flow_t *cflow = NULL;
    for (size_t i = 0; i < client_a->flexicast.capacity; i++) {
      if (client_a->flexicast.flows[i].active &&
          client_a->flexicast.flows[i].flow_id == credit_flow_id) {
        cflow = &client_a->flexicast.flows[i];
        break;
      }
    }
    assert(cflow && !cflow->membership_acquired && !cflow->join_sent);
    assert(transport_set_group_policy(client_a, &(qlinq_group_policy_t){0}));
    if (!cflow->membership_acquired || cflow->join_sent ||
        cflow->multicast_unavailable || cflow->ack_path_wait_deadline_ms <= 0) {
      fprintf(stderr, "receiver did not enter ACK-path credit wait\n");
      goto Fail;
    }
    cflow->ack_path_wait_deadline_ms = transport_now_ms(client_a) + 3;
    assert(transport_flexicast_get_first_timeout(client_a) ==
           cflow->ack_path_wait_deadline_ms);
    cflow->ack_path_wait_deadline_ms = transport_now_ms(client_a) - 1;
    cflow->ack_path_wait_start_ms =
        cflow->ack_path_wait_deadline_ms - cflow->policy.receiver_join_wait_ms;
    transport_flexicast_tick(client_a);
    if (!cflow->join_credit_expired || cflow->multicast_unavailable ||
        cflow->join_sent) {
      fprintf(stderr, "expired ACK-path credit wait did not fall back\n");
      goto Fail;
    }
    /* a live extension retries credit without resetting the wait start;
     * unrelated changes must not keep extending it */
    int64_t expired_at = cflow->ack_path_wait_deadline_ms;
    qlinq_group_policy_t wait = {.present = QLINQ_GROUP_RECEIVER_JOIN_WAIT,
                                 .receiver_join_wait_ms =
                                     QLINQ_GROUP_DEFAULT_RECEIVER_JOIN_WAIT_MS +
                                     5000};
    assert(transport_set_group_policy(client_a, &wait));
    assert(!cflow->join_credit_expired &&
           cflow->ack_path_wait_deadline_ms == expired_at + 5000);
    wait.present |= QLINQ_GROUP_FEEDBACK_TIMEOUT;
    wait.feedback_timeout_ms = 250;
    assert(transport_set_group_policy(client_a, &wait));
    assert(cflow->ack_path_wait_deadline_ms == expired_at + 5000);
    cflow->ack_path_wait_deadline_ms = transport_now_ms(client_a) - 1;
    cflow->ack_path_wait_start_ms =
        cflow->ack_path_wait_deadline_ms - cflow->policy.receiver_join_wait_ms;
    transport_flexicast_tick(client_a);
    assert(cflow->join_credit_expired);
    assert(transport_set_group_policy(client_a, &off));
    assert(!cflow->membership_acquired && !cflow->join_sent);
    assert(transport_set_group_policy(client_a, &wait));
    assert(cflow->membership_acquired && !cflow->join_credit_expired &&
           cflow->ack_path_wait_deadline_ms > transport_now_ms(client_a));
    cflow->ack_path_wait_deadline_ms = transport_now_ms(client_a) - 1;
    cflow->ack_path_wait_start_ms =
        cflow->ack_path_wait_deadline_ms - cflow->policy.receiver_join_wait_ms;
    transport_flexicast_tick(client_a);
    assert(cflow->join_credit_expired);
    /* fresh announce resets wait deadline instead of immediately re-expiring */
    credit_ann.data.announce.sequence = 2;
    if (!transport_flexicast_receive_quic_frame(client_a, client_a->client_conn,
                                                &credit_ann) ||
        cflow->multicast_unavailable || cflow->join_credit_expired ||
        cflow->ack_path_wait_deadline_ms <= transport_now_ms(client_a)) {
      fprintf(stderr, "fresh announce did not reset credit wait deadline\n");
      goto Fail;
    }
    cflow->ack_path_wait_deadline_ms = transport_now_ms(client_a) - 1;
    cflow->ack_path_wait_start_ms =
        cflow->ack_path_wait_deadline_ms - cflow->policy.receiver_join_wait_ms;
    transport_flexicast_tick(client_a);
    if (!cflow->join_credit_expired) {
      fprintf(stderr, "second credit wait expiration did not fall back\n");
      goto Fail;
    }
    /* unlimited waits retain their first blocked attempt across live toggles */
    assert(transport_set_group_policy(client_a, &off));
    wait.receiver_join_wait_ms = 0;
    assert(transport_set_group_policy(client_a, &wait));
    assert(cflow->ack_path_wait_started && !cflow->ack_path_wait_deadline_ms);
    /* the original unlimited wait has already lasted six seconds */
    cflow->ack_path_wait_start_ms -= 6000;
    int64_t blocked_at = cflow->ack_path_wait_start_ms;
    wait.receiver_join_wait_ms = 10000;
    assert(transport_set_group_policy(client_a, &wait));
    assert(cflow->ack_path_wait_deadline_ms == blocked_at + 10000);
    wait.receiver_join_wait_ms = 0;
    assert(transport_set_group_policy(client_a, &wait));
    assert(!cflow->ack_path_wait_deadline_ms);
    wait.receiver_join_wait_ms = 5000;
    assert(transport_set_group_policy(client_a, &wait));
    assert(cflow->ack_path_wait_deadline_ms == blocked_at + 5000 &&
           cflow->join_credit_expired);
    /* fresh BIND with available ack_path_id clears timeout and sends JOIN */
    credit_bind.key_epoch = 2;
    credit_bind.ack_path_id = (uint32_t)max_pid;
    if (!transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                          &credit_bind) ||
        cflow->multicast_unavailable || cflow->join_credit_expired ||
        !cflow->join_sent || cflow->ack_path_wait_deadline_ms != 0) {
      fprintf(stderr, "fresh BIND did not recover from ACK-path timeout\n");
      goto Fail;
    }
    /* deferred UNSUBSCRIBE suppresses policy, ANNOUNCE, timeout and BIND */
    assert(transport_set_group_policy(client_a, &off));
    size_t stream_limit = client_a->limits.max_stream_egress_bytes;
    client_a->limits.max_stream_egress_bytes = 0;
    transport_unsubscribe_deferred(client_a, credit_track);
    assert(client_a->client_conn->receive_subscriptions
               .pending_unsubscribe_count == 1);
    assert(transport_set_group_policy(client_a, &(qlinq_group_policy_t){0}));
    assert(!cflow->membership_acquired && !cflow->join_sent);
    assert(transport_flexicast_get_first_timeout(client_a) == INT64_MAX);
    credit_ann.data.announce.sequence++;
    assert(transport_flexicast_receive_quic_frame(
        client_a, client_a->client_conn, &credit_ann));
    assert(!cflow->membership_acquired && !cflow->join_sent);
    assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                            &credit_bind));
    assert(!client_a->flexicast.active_count);
    /* reliable subscription with deferred UNSUBSCRIBE still rejects BIND */
    moq_track_id_t rel_track = {.type = MOQ_TRACK_DATA,
                                .flags = MOQ_TRACK_FLAG_RELIABLE,
                                .name = "rel/deferred"};
    uint64_t rel_sub_id = 0;
    client_a->limits.max_stream_egress_bytes = stream_limit;
    assert(transport_subscribe(client_a, rel_track) &&
           transport_subscriptions_find_id(
               &client_a->client_conn->receive_subscriptions, &rel_track,
               &rel_sub_id) == 0);
    client_a->limits.max_stream_egress_bytes = 0;
    transport_unsubscribe_deferred(client_a, rel_track);
    qlinq_wire_flexicast_bind_t bad_rel_bind = {.sub_id = rel_sub_id,
                                                .flow_id =
                                                    UINT64_C(0xfeedbeef53),
                                                .key_epoch = 1,
                                                .ack_path_id = 1};
    assert(!transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                             &bad_rel_bind));
    client_a->limits.max_stream_egress_bytes = stream_limit;
    transport_retry_unsubscribes(client_a);
    assert(!client_a->client_conn->receive_subscriptions
                .pending_unsubscribe_count);
  }

  /* connection teardown also retires the old connection's sequence space */
  assert(client_a->flexicast.retired->count != 0);
  transport_flexicast_remove_connection(client_a, client_a->client_conn);
  assert(client_a->flexicast.retired->count == 0);
  {
    moq_track_id_t track = {.type = MOQ_TRACK_VIDEO, .name = "reset/reoffer"};
    uint64_t sub_id = 0;
    assert(transport_subscribe(client_a, track));
    assert(transport_subscriptions_find_id(
               &client_a->client_conn->receive_subscriptions, &track,
               &sub_id) == 0);
    qlinq_wire_flexicast_bind_t bind = {.sub_id = sub_id,
                                        .flow_id = UINT64_C(0xfeedbeef50),
                                        .key_epoch = 1,
                                        .ack_path_id = 1};
    assert(transport_flexicast_receive_bind(client_a, client_a->client_conn,
                                            &bind));
    assert(client_a->flexicast.active_count == 1);
    transport_flexicast_flow_t *flow = NULL;
    for (size_t i = 0; i < client_a->flexicast.capacity; i++)
      if (client_a->flexicast.flows[i].active)
        flow = &client_a->flexicast.flows[i];
    assert(flow && flow->binding_received && flow->bind_generation == 1);
    transport_flexicast_unsubscribe(client_a, client_a->client_conn, &track);
  }

  printf(ipv6 ? "===FLEXICAST IPV6 UNSUBSCRIBE OK===\n"
              : "===FLEXICAST UNSUBSCRIBE OK===\n");
  transport_destroy(client_b);
  transport_destroy(client_a);
  transport_destroy(server);
  return 0;

Fail:
  if (client_b)
    transport_destroy(client_b);
  if (client_a)
    transport_destroy(client_a);
  if (server)
    transport_destroy(server);
  return 1;
}

static int run_membership_lifecycle(bool ipv6) {
  flexicast_test_state_t server_state = {0}, client_state = {0};
  transport_config_t server_config =
      fc_config(true, ipv6, 10031, ipv6 ? "ff32::8000:31" : "232.42.42.31",
                10032, NULL, &server_state);
  /* keep feedback deadline short */
  server_config.ep.group_delivery.minimum_rate_bytes_per_second = 64000;
  server_config.ep.group_delivery.feedback_timeout_ms = 100;
  transport_config_t client_config =
      fc_config(false, ipv6, 10031, NULL, 0, NULL, &client_state);
  transport_t *server = transport_create(&server_config);
  transport_t *client = transport_create(&client_config);
  if (!server || !client) {
    fprintf(stderr, "failed to create membership lifecycle transports\n");
    goto Fail;
  }
  server_state.transport = server;
  client_state.transport = client;

  int retries = 1000;
  while (retries-- > 0 && !client_state.connected) {
    drive(server, client, NULL);
    usleep(5000);
  }
  if (!client_state.connected) {
    fprintf(stderr, "membership lifecycle client did not authenticate\n");
    goto Fail;
  }

  moq_track_id_t tracks[2] = {
      {.type = MOQ_TRACK_VIDEO, .name = "membership/video"},
      {.type = MOQ_TRACK_AUDIO, .name = "membership/audio"}};
  qlinq_group_policy_t initial_off = {.present = QLINQ_GROUP_MODE,
                                      .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
  for (size_t i = 0; i < 2; i++)
    assert(transport_set_directional_track_group_policy(
        client, &tracks[i], &initial_off, TRANSPORT_TRACK_RECEIVE));
  if (!transport_subscribe(client, tracks[0]) ||
      !transport_subscribe(client, tracks[1])) {
    fprintf(stderr, "membership lifecycle subscriptions failed\n");
    goto Fail;
  }

  transport_stats_t source_stats = {0}, receiver_stats = {0};
  for (int i = 0; i < 200; i++) {
    drive(server, client, NULL);
    usleep(5000);
  }
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.flexicast_membership_joins == 0);
  assert(receiver_stats.flexicast_membership_leaves == 0);
  assert(transport_get_stats(server, &source_stats));
  assert(source_stats.ep.active_group_members == 0);
  /* a family mismatch makes each explicit enable fail once; reapplying
   * an unrelated policy must not count the same failed transition again */
  int saved_family = client->flexicast_interface_family;
  client->flexicast_interface_family = ipv6 ? AF_INET : AF_INET6;
  uint64_t fallbacks = receiver_stats.ep.group_fallbacks;
  for (size_t i = 0; i < 2; i++)
    assert(transport_set_directional_track_group_policy(
        client, &tracks[i], &(qlinq_group_policy_t){0},
        TRANSPORT_TRACK_RECEIVE));
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.ep.group_fallbacks == fallbacks + 2);
  for (size_t i = 0; i < 2; i++)
    assert(transport_set_directional_track_group_policy(
        client, &tracks[i], &(qlinq_group_policy_t){0},
        TRANSPORT_TRACK_RECEIVE));
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.ep.group_fallbacks == fallbacks + 2);
  /* a new disable/enable cycle is a distinct attempt */
  assert(transport_set_directional_track_group_policy(
      client, &tracks[0], &initial_off, TRANSPORT_TRACK_RECEIVE));
  assert(transport_set_directional_track_group_policy(
      client, &tracks[0], &(qlinq_group_policy_t){0}, TRANSPORT_TRACK_RECEIVE));
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.ep.group_fallbacks == fallbacks + 3);
  client->flexicast_interface_family = saved_family;
  for (size_t i = 0; i < 2; i++)
    assert(transport_set_directional_track_group_policy(
        client, &tracks[i], &(qlinq_group_policy_t){0},
        TRANSPORT_TRACK_RECEIVE));
  retries = 600;
  while (retries-- > 0) {
    drive(server, client, NULL);
    (void)transport_get_stats(server, &source_stats);
    (void)transport_get_stats(client, &receiver_stats);
    if (source_stats.ep.active_group_flows == 2 &&
        source_stats.ep.active_group_members == 2 &&
        receiver_stats.flexicast_active_memberships == 1)
      break;
    usleep(5000);
  }
  if (source_stats.ep.active_group_flows != 2 ||
      source_stats.ep.active_group_members != 2 ||
      receiver_stats.flexicast_membership_joins != 1 ||
      receiver_stats.flexicast_active_memberships != 1) {
    fprintf(stderr,
            "two flows did not share one kernel membership "
            "(flows=%zu, members=%zu, joins=%" PRIu64 ", active=%zu)\n",
            source_stats.ep.active_group_flows,
            source_stats.ep.active_group_members,
            receiver_stats.flexicast_membership_joins,
            receiver_stats.flexicast_active_memberships);
    goto Fail;
  }

  uint8_t interface_address[16] = {0};
  uint32_t interface_index = if_nametoindex("lo");
  int family = ipv6 ? AF_INET6 : AF_INET;
  if (interface_index == 0 ||
      inet_pton(family, ipv6 ? "::1" : "127.0.0.1", interface_address) != 1) {
    fprintf(stderr, "unable to identify loopback multicast interface\n");
    goto Fail;
  }
  /* switching one subscriber must preserve the other flow's shared socket */
  qlinq_group_policy_t off = {.present = QLINQ_GROUP_MODE,
                              .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
  assert(transport_set_directional_track_group_policy(client, &tracks[0], &off,
                                                      TRANSPORT_TRACK_RECEIVE));
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.flexicast_active_memberships == 1 &&
         receiver_stats.flexicast_membership_leaves == 0);
  assert(transport_set_directional_track_group_policy(
      client, &tracks[0], &(qlinq_group_policy_t){0}, TRANSPORT_TRACK_RECEIVE));
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.flexicast_membership_joins == 1);
  /* exercise interface index-only teardown path */
  transport_flexicast_interface_removed(client, 0, NULL, interface_index);
  (void)transport_get_stats(client, &receiver_stats);
  if (receiver_stats.flexicast_active_memberships != 0 ||
      receiver_stats.flexicast_membership_leaves != 1 ||
      receiver_stats.flexicast_interface_fallbacks != 2) {
    fprintf(stderr, "interface loss did not release shared membership\n");
    goto Fail;
  }
  retries = 400;
  while (retries-- > 0) {
    drive(server, client, NULL);
    (void)transport_get_stats(server, &source_stats);
    if (source_stats.ep.active_group_members == 0)
      break;
    usleep(5000);
  }
  if (source_stats.ep.active_group_members != 0) {
    fprintf(stderr, "source did not fall back after interface loss\n");
    goto Fail;
  }

  qlinq_group_policy_t feedback_update = {
      .present = QLINQ_GROUP_FEEDBACK_TIMEOUT, .feedback_timeout_ms = 2000};
  assert(transport_set_group_policy(client, &feedback_update));
  assert(transport_get_stats(client, &receiver_stats));
  assert(receiver_stats.flexicast_active_memberships == 0);
  assert(receiver_stats.flexicast_membership_joins == 1);

  transport_flexicast_interface_added(client, ipv6 ? 6U : 4U, interface_address,
                                      interface_index);
  retries = 600;
  while (retries-- > 0) {
    drive(server, client, NULL);
    (void)transport_get_stats(server, &source_stats);
    (void)transport_get_stats(client, &receiver_stats);
    if (source_stats.ep.active_group_members == 2 &&
        receiver_stats.flexicast_active_memberships == 1)
      break;
    usleep(5000);
  }
  if (source_stats.ep.active_group_members != 2 ||
      receiver_stats.flexicast_active_memberships != 1 ||
      receiver_stats.flexicast_membership_joins != 2 ||
      receiver_stats.flexicast_interface_rejoins != 2) {
    fprintf(stderr,
            "Flexicast cohort did not recover after interface return\n");
    goto Fail;
  }

  static const uint8_t probe[] = "membership timeout probe";
  for (size_t track_index = 0; track_index < 2; track_index++) {
    for (uint64_t i = 0; i < 40; i++) {
      moq_object_t object = {.track_id = tracks[track_index],
                             .group_id = 1,
                             .object_id = i,
                             .data = probe,
                             .size = sizeof(probe),
                             .priority = 1};
      if (!transport_publish(server, &object)) {
        fprintf(stderr, "membership timeout probe publication failed\n");
        goto Fail;
      }
    }
  }

  retries = 800;
  while (retries-- > 0) {
    transport_tick(server); /* deliberately withhold receiver PATH_ACKs */
    (void)transport_get_stats(server, &source_stats);
    if (source_stats.flexicast_feedback_fallbacks >= 2 &&
        source_stats.ep.active_group_members == 0)
      break;
    usleep(5000);
  }
  if (source_stats.flexicast_feedback_fallbacks != 2 ||
      source_stats.ep.active_group_members != 0) {
    fprintf(stderr,
            "feedback loss did not retire both multicast flows "
            "(fallbacks=%" PRIu64 ", members=%zu)\n",
            source_stats.flexicast_feedback_fallbacks,
            source_stats.ep.active_group_members);
    goto Fail;
  }

  retries = 300;
  while (retries-- > 0) {
    drive(server, client, NULL);
    (void)transport_get_stats(client, &receiver_stats);
    if (receiver_stats.flexicast_active_memberships == 0 &&
        receiver_stats.flexicast_membership_leaves == 2)
      break;
    usleep(5000);
  }
  if (receiver_stats.flexicast_membership_joins != 2 ||
      receiver_stats.flexicast_membership_leaves != 2 ||
      receiver_stats.flexicast_active_memberships != 0) {
    fprintf(stderr,
            "last flow did not drop the shared kernel membership "
            "(joins=%" PRIu64 ", leaves=%" PRIu64 ", active=%zu)\n",
            receiver_stats.flexicast_membership_joins,
            receiver_stats.flexicast_membership_leaves,
            receiver_stats.flexicast_active_memberships);
    goto Fail;
  }

  printf(ipv6 ? "===FLEXICAST IPV6 MEMBERSHIP OK===\n"
              : "===FLEXICAST MEMBERSHIP OK===\n");
  transport_destroy(client);
  transport_destroy(server);
  return 0;

Fail:
  if (client)
    transport_destroy(client);
  if (server)
    transport_destroy(server);
  return 1;
}

static const char ipv6_group[] = "ff32::8000:1";

/* Verify native SSM independently of the transport and its fallback. */
static const char *native_ipv6_unavailable(const char *address) {
#if defined(__linux__) && defined(MCAST_JOIN_SOURCE_GROUP)
  struct sockaddr_in6 source = {.sin6_family = AF_INET6};
  if (inet_pton(AF_INET6, address, &source.sin6_addr) != 1)
    return "invalid IPv6 test address";
  struct ifaddrs *interfaces = NULL;
  unsigned int ifindex = 0;
  if (getifaddrs(&interfaces) != 0)
    return "cannot list IPv6 interfaces";
  for (const struct ifaddrs *item = interfaces; item; item = item->ifa_next) {
    if (item->ifa_addr && item->ifa_addr->sa_family == AF_INET6 &&
        memcmp(&((const struct sockaddr_in6 *)item->ifa_addr)->sin6_addr,
               &source.sin6_addr, sizeof(source.sin6_addr)) == 0) {
      ifindex = if_nametoindex(item->ifa_name);
      break;
    }
  }
  freeifaddrs(interfaces);
  if (ifindex == 0)
    return "no interface has the IPv6 test address";

  int receiver = socket(AF_INET6, SOCK_DGRAM, 0);
  int sender = socket(AF_INET6, SOCK_DGRAM, 0);
  const char *reason = "cannot open IPv6 UDP sockets";
  if (receiver < 0 || sender < 0)
    goto Done;

  const int enabled = 1;
  struct sockaddr_in6 local = {.sin6_family = AF_INET6};
  socklen_t local_len = sizeof(local);
  reason = "cannot bind IPv6 UDP sockets";
  if (bind(receiver, (struct sockaddr *)&local, sizeof(local)) != 0 ||
      getsockname(receiver, (struct sockaddr *)&local, &local_len) != 0 ||
      bind(sender, (struct sockaddr *)&source, sizeof(source)) != 0)
    goto Done;

  struct sockaddr_in6 destination = {.sin6_family = AF_INET6,
                                     .sin6_port = local.sin6_port,
                                     .sin6_scope_id = ifindex};
  if (inet_pton(AF_INET6, ipv6_group, &destination.sin6_addr) != 1)
    abort();
  struct group_source_req request = {.gsr_interface = ifindex};
  struct sockaddr_in6 group = {.sin6_family = AF_INET6,
                               .sin6_addr = destination.sin6_addr};
  memcpy(&request.gsr_group, &group, sizeof(group));
  memcpy(&request.gsr_source, &source, sizeof(source));
  reason = "cannot join IPv6 source-specific multicast on the test interface";
  if (setsockopt(receiver, IPPROTO_IPV6, IPV6_RECVPKTINFO, &enabled,
                 sizeof(enabled)) != 0 ||
      setsockopt(receiver, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP, &request,
                 sizeof(request)) != 0)
    goto Done;

  const uint8_t probe = 0x42;
  reason = "cannot send IPv6 source-specific multicast on the test interface";
  if (sendto(sender, &probe, sizeof(probe), 0, (struct sockaddr *)&destination,
             sizeof(destination)) != sizeof(probe))
    goto Done;

  struct pollfd ready = {.fd = receiver, .events = POLLIN};
  uint8_t received = 0;
  reason = "IPv6 source-specific multicast did not reach the test socket";
  int result;
  do {
    result = poll(&ready, 1, 250);
  } while (result < 0 && errno == EINTR);
  if (result == 1 && (ready.revents & POLLIN) &&
      recv(receiver, &received, sizeof(received), 0) == sizeof(received) &&
      received == probe)
    reason = NULL;

Done:
  if (receiver >= 0)
    CLOSE_SOCKET(receiver);
  if (sender >= 0)
    CLOSE_SOCKET(sender);
  return reason;
#else
  (void)address;
  return "IPv6 source-specific multicast socket support is unavailable";
#endif
}

static transport_drive_host_t ipv6_fallback_host;
static size_t ipv6_multicast_send_failures;

static ssize_t fail_ipv6_multicast_send(
    void *context, const transport_drive_path_t *path,
    const struct sockaddr *source, const struct sockaddr *destination,
    socklen_t destination_len, uint32_t interface_index, uint8_t ecn,
    size_t max_gso_segments, const struct iovec *datagrams, size_t count) {
  if (destination->sa_family == AF_INET6 &&
      IN6_IS_ADDR_MULTICAST(
          &((const struct sockaddr_in6 *)destination)->sin6_addr)) {
    ipv6_multicast_send_failures++;
    errno = ENETUNREACH;
    return -1;
  }
  return ipv6_fallback_host.send(context, path, source, destination,
                                 destination_len, interface_index, ecn,
                                 max_gso_segments, datagrams, count);
}

static size_t flexicast_dgram_cost(const transport_flexicast_flow_t *flow,
                                   const moq_object_t *object) {
  qlinq_wire_fec_header_t hdr = {.sub_id = 0,
                                 .group_id = object->group_id,
                                 .object_id = object->object_id,
                                 .symbol_index = 0,
                                 .total_symbols = 1,
                                 .data_symbols = 1,
                                 .symbol_size = (uint16_t)object->size,
                                 .original_size = (uint32_t)object->size,
                                 .is_keyframe = object->is_keyframe,
                                 .priority = object->priority};
  size_t wire_len = qlinq_wire_fec_header_size(&hdr) + object->size;
  return quicly_flexicast_datagram_size(flow->crypto, wire_len);
}

static bool check_replica_order(transport_t *server,
                                transport_flexicast_flow_t *flow,
                                moq_object_t object) {
  flow->pacer.last_refill_at = INT64_MAX;
  flow->pacer.tokens = 0;
  server->flexicast.aggregate_pacer.tokens =
      server->flexicast.aggregate_pacer.burst_bytes;
  object.object_id += 500;
  size_t first = flexicast_dgram_cost(flow, &object);
  if (!transport_publish(server, &object))
    return false;
  ++object.object_id;
  object.size = 1;
  size_t second = flexicast_dgram_cost(flow, &object);
  if (!transport_publish(server, &object) || flow->data_queue.count != 2)
    return false;

  /* The smaller record fits, but the first still owes its second copy. */
  flow->pacer.tokens = first + second;
  tf_drain_paced_payloads(server, flow);
  if (flow->pacer.tokens != second || flow->data_queue.count != 2)
    return false;
  flow->pacer.tokens = first + 2 * second;
  tf_drain_paced_payloads(server, flow);
  flow->pacer.last_refill_at = transport_now_ms(server);
  return !flow->pacer.tokens && !flow->data_queue.count;
}

static bool check_closing_recipient(transport_t *server,
                                    transport_flexicast_flow_t *flow,
                                    moq_object_t object) {
  if (flow->data_queue.count || flow->listening_count != 2 ||
      server->socket_count != 1 || server->sockets[0].egress.count != 0)
    return false;
  object.object_id += 2000;
  size_t cost = flexicast_dgram_cost(flow, &object);
  flow->pacer.tokens = cost;
  flow->pacer.last_refill_at = INT64_MAX;
  server->flexicast.aggregate_pacer.tokens =
      server->flexicast.aggregate_pacer.burst_bytes;
  uint64_t native_before = server->stats.ep.group_native_packets_sent;
  /* busy egress retains first ciphertext and queues second record as
   * plaintext; closing connection stays in LISTEN member table */
  server->sockets[0].egress.count = 1;
  bool ok = false;
  if (!transport_publish(server, &object))
    goto Exit;
  object.object_id++;
  if (!transport_publish(server, &object) || flow->data_queue.count != 2)
    goto Exit;
  transport_flexicast_queued_payload_t *head =
      &flow->data_queue.entries[flow->data_queue.head];
  size_t pending = 0;
  if (!head->packet_ready ||
      quicly_flexicast_get_pending_members(flow->crypto, head->packet_number,
                                           &pending) ||
      pending != 2 ||
      quicly_close(flow->members[0].conn->quic, 0, "closing recipient test"))
    goto Exit;
  for (size_t i = 0; i < 2; ++i) {
    head = &flow->data_queue.entries[flow->data_queue.head];
    flow->pacer.tokens = cost;
    flow->dispatch_retry_at_ms = 0;
    server->sockets[0].egress.count = 1;
    tf_drain_paced_payloads(server, flow);
    if (!head->packet_ready || !head->replicated ||
        !(head->cc_sample_flags & QUICLY_FLEXICAST_SAMPLE_MIXED) ||
        quicly_flexicast_get_pending_members(flow->crypto, head->packet_number,
                                             &pending) ||
        pending != 1)
      goto Exit;
    flow->dispatch_retry_at_ms = 0;
    for (size_t m = 0; m < flow->member_count; ++m)
      flow->members[m].dispatch_retry_at_ms = 0;
    server->sockets[0].egress.count = 0;
    tf_drain_paced_payloads(server, flow);
    if (flow->data_queue.count != 1 - i || flow->pacer.tokens != 0)
      goto Exit;
  }
  ok = server->stats.ep.group_native_packets_sent == native_before;
Exit:
  server->sockets[0].egress.count = 0;
  return ok;
}

static bool check_joiner_native_multicast(transport_t *server,
                                          transport_flexicast_flow_t *flow,
                                          moq_object_t object) {
  if (!flow->native_multicast || flow->data_queue.count != 0 ||
      flow->listening_count != 2 || flow->member_count < 2)
    return false;
  object.object_id += 2100;
  size_t cost = flexicast_dgram_cost(flow, &object);
  flow->pacer.tokens = cost * 4;
  flow->pacer.last_refill_at = INT64_MAX;
  server->flexicast.aggregate_pacer.tokens =
      server->flexicast.aggregate_pacer.burst_bytes;

  /* pre-rekey joiner has no current key; keep native multicast active */
  flow->members[1].listening = false;
  flow->members[1].joined = true;
  flow->members[1].key_sent = false;
  flow->listening_count = 1;
  uint64_t native_before = server->stats.ep.group_native_packets_sent;
  bool ok = transport_publish(server, &object) &&
            server->stats.ep.group_native_packets_sent == native_before + 1;

  /* post-rekey joiner may hold current key before LISTEN; replicate instead */
  if (ok) {
    flow->members[1].key_sent = true;
    object.object_id++;
    ok = transport_publish(server, &object) &&
         server->stats.ep.group_native_packets_sent == native_before + 1;
  }

  flow->members[1].key_sent = true;
  flow->members[1].listening = true;
  flow->listening_count = 2;
  flow->pacer.last_refill_at = transport_now_ms(server);
  return ok;
}

/* freeze the transport turn so policy refresh and enqueue share a millisecond
 */
static bool check_policy_pacing_changes(transport_t *server,
                                        transport_flexicast_flow_t *flow,
                                        moq_object_t object) {
  transport_flexicast_flow_t *other = NULL;
  for (size_t i = 0; i < server->flexicast.capacity; ++i) {
    transport_flexicast_flow_t *candidate = &server->flexicast.flows[i];
    if (candidate != flow && candidate->active && candidate->source &&
        candidate->listening_count != 0)
      other = candidate;
  }
  if (!other)
    return false;
  uint64_t cap = server->flexicast_cc_aggregate_rate_limit;
  qlinq_group_policy_t restore = {
      .present = QLINQ_GROUP_AGGREGATE_RATE | QLINQ_GROUP_FEEDBACK_TIMEOUT |
                 QLINQ_GROUP_MIN_RATE | QLINQ_GROUP_MAX_RATE,
      .aggregate_rate_bytes_per_second = cap,
      .feedback_timeout_ms = flow->policy.feedback_timeout_ms,
      .minimum_rate_bytes_per_second =
          flow->policy.minimum_rate_bytes_per_second,
      .maximum_rate_bytes_per_second =
          flow->policy.maximum_rate_bytes_per_second};
  bool turn = server->turn_active;
  uint64_t clock = server->drive_now_ns;
  int64_t now = transport_now_ms(server);
  server->drive_now_ns = (uint64_t)now * 1000000U;
  server->turn_active = true;
  int64_t last = flow->last_payload_sent_ms;
  int64_t other_last = other->last_payload_sent_ms;
  flow->last_payload_sent_ms = now;
  other->last_payload_sent_ms = now - 500;
  qlinq_group_policy_t setup = {.present = restore.present,
                                .aggregate_rate_bytes_per_second = 32000,
                                .feedback_timeout_ms = 100,
                                .minimum_rate_bytes_per_second = 65536,
                                .maximum_rate_bytes_per_second = 65536};
  bool ok = transport_set_group_policy(server, &setup);
  flow->pacer.tokens = 0;
  flow->pacer.last_refill_at = now;
  flow->cc_idle_ready_at_ms = quicly_flexicast_pacer_ready_at(
      &flow->pacer, NULL, server->limits.max_udp_payload_bytes, now);
  int64_t old_ready = flow->cc_idle_ready_at_ms;
  qlinq_group_policy_t timeout = {.present = QLINQ_GROUP_FEEDBACK_TIMEOUT,
                                  .feedback_timeout_ms = 1000};
  ok = ok && transport_set_group_policy(server, &timeout);
  int64_t expected = quicly_flexicast_pacer_ready_at(
      &flow->pacer, &server->flexicast.aggregate_pacer,
      server->limits.max_udp_payload_bytes, now);
  ok = ok && flow->pacer.rate_numerator / flow->pacer.rate_divisor == 16000 &&
       expected > old_ready && flow->cc_idle_ready_at_ms == expected;

  /* a changed effective share keeps an already elapsed opportunity when
   * both buckets still have a full datagram available */
  flow->pacer.tokens = flow->pacer.burst_bytes;
  server->flexicast.aggregate_pacer.tokens =
      server->flexicast.aggregate_pacer.burst_bytes;
  flow->cc_idle_ready_at_ms = now - 1;
  timeout.feedback_timeout_ms = 100;
  ok = ok && transport_set_group_policy(server, &timeout) &&
       flow->cc_idle_ready_at_ms == now - 1;

  /* a newly enabled, full bucket preserves unlimited shared idle credit */
  setup.present = QLINQ_GROUP_AGGREGATE_RATE;
  setup.aggregate_rate_bytes_per_second = 0;
  ok = ok && transport_set_group_policy(server, &setup);
  flow->pacer.tokens = flow->pacer.burst_bytes;
  flow->cc_idle_ready_at_ms = now - 1;
  setup.aggregate_rate_bytes_per_second = 32000;
  ok = ok && transport_set_group_policy(server, &setup) &&
       server->flexicast.shared_credit_ready_at_ms == 0 &&
       quicly_flexicast_pacer_ready_at(&server->flexicast.aggregate_pacer, NULL,
                                       server->limits.max_udp_payload_bytes,
                                       now) == now;
  /* hold dispatch after enqueue to inspect the actual classification */
  flow->dispatch_retry_at_ms = INT64_MAX;
  object.object_id += 10000;
  ok = ok && transport_publish(server, &object) && flow->data_queue.count == 1;
  if (ok) {
    const transport_flexicast_queued_payload_t *queued =
        &flow->data_queue.entries[flow->data_queue.head];
    ok = (queued->cc_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0;
  }
  flow->dispatch_retry_at_ms = 0;
  flow->last_payload_sent_ms = last;
  other->last_payload_sent_ms = other_last;
  bool restored = transport_set_group_policy(server, &restore);
  server->turn_active = turn;
  server->drive_now_ns = clock;
  transport_flexicast_tick(server);
  return ok && restored;
}

static bool check_live_pacing_credit(transport_t *server,
                                     transport_flexicast_flow_t *flow) {
  uint64_t saved = server->flexicast_cc_aggregate_rate_limit;
  const uint64_t caps[] = {2048, 65536, 0, saved};
  for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); ++i) {
    int64_t now = transport_now_ms(server);
    flow->pacer.tokens = 0;
    flow->pacer.last_refill_at = now;
    server->flexicast.aggregate_pacer.tokens = 0;
    server->flexicast.aggregate_pacer.last_refill_at = now;
    /* tightening must replace expired deadlines; raising must replace future
     * deadlines; removing the shared cap must clear shared classification */
    flow->cc_idle_ready_at_ms = i % 2 ? INT64_MAX : 1;
    server->flexicast.shared_credit_ready_at_ms = i % 2 ? INT64_MAX : 1;
    qlinq_group_policy_t update = {.present = QLINQ_GROUP_AGGREGATE_RATE,
                                   .aggregate_rate_bytes_per_second = caps[i]};
    if (!transport_set_group_policy(server, &update))
      return false;
    int64_t at = flow->pacer.last_refill_at;
    const quicly_flexicast_pacer_t *aggregate =
        caps[i] ? &server->flexicast.aggregate_pacer : NULL;
    int64_t expected = quicly_flexicast_pacer_ready_at(
        &flow->pacer, aggregate, server->limits.max_udp_payload_bytes, at);
    if (i % 2 == 0 && expected <= at)
      expected = 1;
    if (flow->cc_idle_ready_at_ms != expected ||
        server->flexicast.shared_credit_ready_at_ms !=
            (aggregate ? quicly_flexicast_pacer_ready_at(
                             aggregate, NULL,
                             server->limits.max_udp_payload_bytes, at)
                       : 0))
      return false;
  }
  uint64_t saved_maximum = flow->policy.maximum_rate_bytes_per_second;
  const uint64_t rates[] = {4096, 65536, saved_maximum};
  for (size_t i = 0; i < sizeof(rates) / sizeof(rates[0]); ++i) {
    flow->cc_idle_ready_at_ms = INT64_MAX;
    quicly_flexicast_pacer_t previous = flow->pacer;
    qlinq_group_policy_t update = {.present = QLINQ_GROUP_MAX_RATE,
                                   .maximum_rate_bytes_per_second = rates[i]};
    if (!transport_set_group_policy(server, &update))
      return false;
    bool changed = previous.rate_numerator != flow->pacer.rate_numerator ||
                   previous.rate_divisor != flow->pacer.rate_divisor ||
                   previous.burst_bytes != flow->pacer.burst_bytes;
    if (changed == (flow->cc_idle_ready_at_ms == INT64_MAX))
      return false;
  }
  /* credit available across a real cap change retains the elapsed interval,
   * allowing an enqueue in this same millisecond to be app-limited */
  flow->pacer.tokens = flow->pacer.burst_bytes;
  server->flexicast.aggregate_pacer.tokens =
      server->flexicast.aggregate_pacer.burst_bytes;
  flow->cc_idle_ready_at_ms = 1;
  server->flexicast.shared_credit_ready_at_ms = 1;
  qlinq_group_policy_t raised = {.present = QLINQ_GROUP_AGGREGATE_RATE,
                                 .aggregate_rate_bytes_per_second = saved * 2};
  if (!transport_set_group_policy(server, &raised) ||
      flow->cc_idle_ready_at_ms != 1 ||
      server->flexicast.shared_credit_ready_at_ms != 1)
    return false;
  qlinq_group_policy_t restore = {.present = QLINQ_GROUP_AGGREGATE_RATE,
                                  .aggregate_rate_bytes_per_second = saved};
  if (!transport_set_group_policy(server, &restore))
    return false;
  flow->cc_idle_ready_at_ms = 123;
  server->flexicast.shared_credit_ready_at_ms = 456;
  qlinq_group_policy_t unrelated = {.present = QLINQ_GROUP_SLOW_MEMBER_RATIO,
                                    .slow_member_ratio_percent =
                                        flow->policy.slow_member_ratio_percent};
  if (!transport_set_group_policy(server, &unrelated) ||
      flow->cc_idle_ready_at_ms != 123 ||
      server->flexicast.shared_credit_ready_at_ms != 456)
    return false;
  flow->cc_idle_ready_at_ms = 0;
  server->flexicast.shared_credit_ready_at_ms = 0;
  return true;
}

static bool check_shared_credit(transport_t *server, transport_t *a,
                                transport_t *b,
                                transport_flexicast_flow_t *flow,
                                moq_object_t object) {
  moq_object_t sibling = object;
  strcpy(sibling.track_id.name, "other-paced-track");
  if (!transport_subscribe(a, sibling.track_id))
    return false;
  transport_stats_t stats = {0};
  for (size_t i = 0; i < 300; i++) {
    drive(server, a, b);
    (void)transport_get_stats(server, &stats);
    if (stats.ep.active_group_flows == 2 && stats.ep.active_group_members == 3)
      break;
    usleep(5000);
  }
  if (stats.ep.active_group_flows != 2 || stats.ep.active_group_members != 3)
    return false;

  object.object_id += 1000;
  for (int starved = 0; starved <= 1; starved++) {
    /* establish an idle interval with enough private and shared credit */
    flow->pacer.tokens = flow->pacer.burst_bytes;
    server->flexicast.aggregate_pacer.tokens =
        server->flexicast.aggregate_pacer.burst_bytes;
    if (!transport_publish(server, &object) || flow->data_queue.count != 0)
      return false;
    ++object.object_id;
    usleep(5000);
    if (starved) {
      /* enough for sibling's small record, too little for a full packet */
      server->flexicast.aggregate_pacer.tokens =
          server->limits.max_udp_payload_bytes / 2;
      server->flexicast.aggregate_pacer.last_refill_at = INT64_MAX;
    }
    if (!transport_publish(server, &sibling))
      return false;
    ++sibling.object_id;

    /* keep next record queued so we can inspect packet's sample flag */
    flow->dispatch_retry_at_ms = INT64_MAX;
    if (!transport_publish(server, &object) || flow->data_queue.count != 1)
      return false;
    const transport_flexicast_queued_payload_t *queued =
        &flow->data_queue.entries[flow->data_queue.head];
    bool app_limited =
        (queued->cc_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0;
    if (app_limited == (starved != 0))
      return false;
    flow->dispatch_retry_at_ms = 0;
    transport_flexicast_tick(server);
    ++object.object_id;
  }
  return check_policy_pacing_changes(server, flow, object) &&
         check_live_pacing_credit(server, flow);
}

static transport_flexicast_flow_t *
find_source_flow(transport_t *server, const moq_track_id_t *track) {
  for (size_t i = 0; i < server->flexicast.capacity; i++) {
    if (server->flexicast.flows[i].active &&
        server->flexicast.flows[i].source &&
        !server->flexicast.flows[i].withdrawing &&
        transport_track_id_equal(&server->flexicast.flows[i].track_id, track))
      return &server->flexicast.flows[i];
  }
  return NULL;
}

/* report one measured interval for the current replicas; record the send as
 * well, so MCBBR can match each ACK to the packet's physical fanout */
static void policy_delivery_sample(transport_flexicast_flow_t *flow,
                                   uint64_t epoch, uint64_t second_rate) {
  int64_t now = transport_now_ms(flow->owner);
  uint32_t fanout = second_rate ? 2 : 1;
  quicly_flexicast_feedback_t feedback = {
      .epoch = epoch,
      .largest_acknowledged = epoch * 10,
      .acked_packets = 10,
      .acked_bytes = 12000,
      .delivered_bytes = 12000,
      .delivery_rate_sample_epoch = epoch,
      .delivery_sample_flags = QUICLY_FLEXICAST_SAMPLE_VALID,
      .latest_rtt_msec = 10,
      .minimum_rtt_msec = 10,
      .smoothed_rtt_msec = 10,
      .rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH,
      .now = now};
  transport_group_cc_mcbbr_on_packet_submitted(
      flow->cc, feedback.largest_acknowledged, 500000 * fanout, fanout,
      now - 10);
  for (uint32_t i = 0; i < fanout; ++i) {
    feedback.member_id = flow->members[i].conn->id;
    feedback.delivery_rate_bytes_per_second = i ? second_rate : 500000;
    quicly_flexicast_cc_on_feedback(flow->cc, &feedback);
  }
  transport_flexicast_tick(flow->owner);
}

static void deterministic_policy_sample(transport_flexicast_flow_t *flow,
                                        uint64_t id, int64_t now,
                                        uint64_t epoch, uint64_t rate) {
  quicly_flexicast_feedback_t feedback = {
      .member_id = id,
      .now = now,
      .epoch = epoch,
      .largest_acknowledged = epoch,
      .acked_packets = 1,
      .acked_bytes = 1200,
      .delivered_bytes = 1200 * epoch,
      .delivery_rate_sample_epoch = epoch,
      .delivery_sample_flags = QUICLY_FLEXICAST_SAMPLE_VALID,
      .delivery_rate_bytes_per_second = rate,
      .latest_rtt_msec = 10,
      .minimum_rtt_msec = 10,
      .smoothed_rtt_msec = 10,
      .rtt_sample_status = QUICLY_FLEXICAST_RTT_FRESH};
  transport_group_cc_mcbbr_on_packet_submitted(flow->cc, epoch, 32000, 1,
                                               now - 10);
  quicly_flexicast_cc_on_feedback(flow->cc, &feedback);
}

static void test_policy_ratio_and_batched_recovery(void) {
  transport_t *server = calloc(1, sizeof(*server));
  assert(server);
  for (unsigned ratio = 0; ratio < 2; ++ratio) {
    quicly_flexicast_cc_config_t config = {.maximum_members = 4,
                                           .startup_rate_bytes_per_second =
                                               32000,
                                           .minimum_rate_bytes_per_second = 250,
                                           .maximum_datagram_size = 1200,
                                           .feedback_timeout_msec = 200};
    transport_conn_t conns[2] = {{.id = 1}, {.id = 2}};
    transport_flexicast_member_t members[2] = {
        {.conn = &conns[0], .listening = true},
        {.conn = &conns[1], .listening = true}};
    transport_flexicast_flow_t flow = {
        .cc = transport_group_cc_mcbbr_new(&config, 100000),
        .members = members,
        .member_count = 2,
        .listening_count = 2,
        .policy = {.enabled = true,
                   .slow_member_sustain_ms = 50,
                   .slow_member_min_rate_bytes_per_second = ratio ? 0 : 50000,
                   .slow_member_ratio_percent = ratio ? 60 : 0}};
    assert(flow.cc);
    assert(!quicly_flexicast_cc_on_member_added(flow.cc, 1, 100000));
    assert(!quicly_flexicast_cc_on_member_added(flow.cc, 2, 100000));
    deterministic_policy_sample(&flow, 1, 100000, 1, 10000);
    deterministic_policy_sample(&flow, 2, 100000, 1, 10000);
    tf_evaluate_slow_members(server, &flow, 100000);
    if (ratio) {
      assert(members[0].slow_since_ms == 0);
      deterministic_policy_sample(&flow, 2, 100080, 2, 100000);
      tf_evaluate_slow_members(server, &flow, 100080);
      deterministic_policy_sample(&flow, 1, 100081, 3, 10000);
      tf_evaluate_slow_members(server, &flow, 100081);
      assert(members[0].slow_since_ms >= 100080);
      assert(members[0].slow_since_ms <= 100081);
      /* a temporary change in the peer reference also breaks the streak */
      deterministic_policy_sample(&flow, 2, 100130, 4, 10000);
      deterministic_policy_sample(&flow, 2, 100140, 5, 100000);
      deterministic_policy_sample(&flow, 1, 100141, 6, 10000);
      tf_evaluate_slow_members(server, &flow, 100141);
      assert(members[0].slow_since_ms == 100141);
      /* dropping below two listeners clears ratio-only slow timers */
      flow.listening_count = 1;
      tf_evaluate_slow_members(server, &flow, 100142);
      assert(members[0].slow_since_ms == 0);
    } else {
      assert(members[0].slow_since_ms == 100000);
      /* both feedback callbacks happen before the next service turn */
      deterministic_policy_sample(&flow, 1, 100055, 2, 100000);
      deterministic_policy_sample(&flow, 1, 100056, 3, 10000);
      tf_evaluate_slow_members(server, &flow, 100056);
      assert(members[0].slow_since_ms == 100056);
    }
    transport_group_cc_mcbbr_free(flow.cc);
  }
  free(server);
}

/* peer silence must break ratio evidence even without an expiry service turn */
static void test_policy_peer_delivery_gap(void) {
  transport_t *server = calloc(1, sizeof(*server));
  assert(server);
  for (unsigned variant = 0; variant < 4; ++variant) {
    bool floor = variant == 2;
    size_t count = variant == 3 ? 4 : 2;
    quicly_flexicast_cc_config_t config = {.maximum_members = 4,
                                           .startup_rate_bytes_per_second =
                                               32000,
                                           .minimum_rate_bytes_per_second = 250,
                                           .maximum_datagram_size = 1200,
                                           .feedback_timeout_msec = 200};
    transport_conn_t *conns = calloc(count, sizeof(*conns));
    assert(conns);
    transport_flexicast_member_t members[4] = {0};
    transport_flexicast_flow_t flow = {
        .cc = transport_group_cc_mcbbr_new(&config, 100000),
        .members = members,
        .member_count = count,
        .listening_count = count,
        .policy = {.enabled = true,
                   .slow_member_sustain_ms = 250,
                   .slow_member_ratio_percent = 60,
                   .slow_member_min_rate_bytes_per_second = floor ? 50000 : 0}};
    assert(flow.cc);
    for (size_t i = 0; i < count; i++) {
      conns[i].id = i + 1;
      members[i].conn = &conns[i];
      members[i].listening = true;
      assert(!quicly_flexicast_cc_on_member_added(flow.cc, i + 1, 100000));
    }
    for (unsigned elapsed = 0; elapsed <= 350; elapsed += 50) {
      int64_t now = 100000 + elapsed;
      if (elapsed % 100 == 0 || elapsed == 350) {
        deterministic_policy_sample(&flow, 1, now, elapsed + 1, 10000);
        for (size_t i = 1; i < count; i++)
          if (elapsed == 0 || elapsed >= 300 || (count == 4 && i < 3))
            deterministic_policy_sample(&flow, i + 1, now, elapsed + 1, 100000);
      }
      /* variant 1 omits every service turn inside the stale interval */
      if (variant != 1 || elapsed <= 200 || elapsed >= 300)
        tf_evaluate_slow_members(server, &flow, now);
      if (elapsed == 350)
        assert(members[0].slow_since_ms ==
               (floor || count == 4 ? 100000 : 100300));
    }
    transport_group_cc_mcbbr_free(flow.cc);
    free(conns);
  }
  free(server);
}

/* real quicly ACK publication must retain the completed interval clock */
static void test_policy_measurement_clock(void) {
  for (unsigned resumed = 0; resumed < 2; ++resumed) {
    quicly_flexicast_cc_config_t cc_config = {
        .maximum_members = 4,
        .startup_rate_bytes_per_second = 32000,
        .minimum_rate_bytes_per_second = 250,
        .maximum_datagram_size = 1200,
        .feedback_timeout_msec = 200};
    quicly_flexicast_cc_t *cc =
        transport_group_cc_mcbbr_new(&cc_config, 100000);
    assert(cc);
    uint8_t secret[PTLS_MAX_DIGEST_SIZE] = {0};
    quicly_flexicast_config_t config = {
        .flow_id = {.len = 8, .bytes = {0, 0, 0, 0, 0, 0, 0, 42}},
        .cipher_suite = &ptls_openssl_aes128gcmsha256,
        .crypto_engine = &quicly_default_crypto_engine,
        .traffic_secret = ptls_iovec_init(
            secret, ptls_openssl_aes128gcmsha256.hash->digest_size),
        .cc = cc,
        .max_members = 4,
        .packet_reordering_threshold = 3,
        .now = 100000};
    quicly_flexicast_flow_t *crypto = NULL;
    assert(!quicly_flexicast_flow_create(&crypto, &config));
    assert(!quicly_flexicast_attach(crypto, 1, 100000));
    uint64_t pn[4];
    uint8_t packet[1200], payload[1100] = {1};
    /* first three ACKs establish two completed measurement intervals;
     * the final ACK publishes the latter after an idle gap */
    for (unsigned step = 0; step < 8; ++step) {
      bool send = step < (resumed ? 3U : 4U) || (resumed && step == 6);
      unsigned k = send ? (step == 6 ? 3 : step)
                        : (step == 7 ? 3 : step - (resumed ? 3 : 4));
      int64_t now = send ? 100010 : 100020 + k;
      if (k == 3)
        now = send ? (resumed ? 100110 : 100010) : 100120;
      if (send) {
        size_t len;
        quicly_flexicast_send_context_t context = {
            .pacing_rate_bytes_per_second = 32000,
            .physical_fanout = 1,
            .flags = QUICLY_FLEXICAST_SAMPLE_VALID};
        if (resumed && k == 3)
          context.flags |= QUICLY_FLEXICAST_SAMPLE_APP_LIMITED;
        assert(!quicly_flexicast_send_datagram(
            crypto, ptls_iovec_init(payload, sizeof(payload)), packet,
            sizeof(packet), &len, &pn[k], now));
        assert(
            !quicly_flexicast_mark_submitted(crypto, 1, pn[k], now, &context));
        transport_group_cc_mcbbr_on_packet_submitted(cc, pn[k], 32000, 1, now);
      } else {
        quicly_ack_frame_t ack = {.largest_acknowledged = pn[k],
                                  .smallest_acknowledged = pn[k],
                                  .ack_block_lengths = {1}};
        size_t acked = 0, lost = 0, completed = 0;
        assert(!quicly_flexicast_ack_frame(crypto, 1, &ack, 0, &acked, &lost,
                                           &completed, now));
        if (k >= 2) {
          transport_group_cc_member_info_t info;
          assert(transport_group_cc_mcbbr_get_member_info(cc, 1, &info));
          assert(info.delivery_at == 100019 + k);
          assert(info.delivery_since == 100021);
        }
      }
    }
    quicly_flexicast_flow_free(crypto);
    transport_group_cc_mcbbr_free(cc);
  }
}

static void test_native_withdrawal(bool suppress_feedback) {
  flexicast_test_state_t ss = {0}, cs = {0};
  transport_config_t sc =
      fc_config(true, false, 10072, "232.42.42.72", 19972, NULL, &ss);
  transport_config_t cc = fc_config(false, false, 10072, NULL, 0, NULL, &cs);
  cc.ep.limits.max_packets_per_service = 2;
  transport_t *server = ss.transport = transport_create(&sc);
  transport_t *client = cs.transport = transport_create(&cc);
  assert(server && client);
  for (int i = 0; i < 2000 && !cs.connected; ++i) {
    drive(server, client, NULL);
    usleep(1000);
  }
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO, .name = "drain"};
  qlinq_group_policy_t policy = {.present = QLINQ_GROUP_FEEDBACK_TIMEOUT |
                                            QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS,
                                 .feedback_timeout_ms = 200,
                                 .missed_feedback_windows = 3};
  assert(cs.connected &&
         transport_set_track_group_policy(server, &track, &policy));
  assert(transport_subscribe(client, track));
  transport_flexicast_flow_t *flow = NULL;
  for (int i = 0; i < 2000; ++i) {
    drive(server, client, NULL);
    flow = find_source_flow(server, &track);
    if (flow && flow->listening_count)
      break;
    usleep(1000);
  }
  assert(flow && flow->listening_count == 1);
  static const uint8_t data[] = "drain";
  moq_object_t object = {
      .track_id = track, .group_id = 1, .data = data, .size = sizeof(data)};
  for (unsigned i = 1; i <= 8; ++i) {
    if (i == 2 && !suppress_feedback)
      flow->dispatch_retry_at_ms = INT64_MAX;
    object.object_id = i;
    assert(transport_publish_ex(server, &object) == QLINQ_SEND_SENT);
  }
  assert(flow->data_queue.count == (suppress_feedback ? 0U : 7U));
  transport_flexicast_member_t *member = &flow->members[0];
  int64_t start = member->first_unacknowledged_ms;
  assert(start > 0 && tf_member_feedback_deadline(flow, member) == start + 600);
  policy.present |= QLINQ_GROUP_MODE;
  policy.mode = QLINQ_GROUP_MODE_UNICAST_ONLY;
  policy.feedback_timeout_ms = suppress_feedback ? 100 : 2000;
  policy.missed_feedback_windows = suppress_feedback ? 0 : 1;
  assert(transport_set_track_group_policy(server, &track, &policy));
  assert(flow->active && !flow->withdrawing);
  if (suppress_feedback) {
    /* no queued work, no ACKs and no eviction timer; withdrawal still has
     * its own wakeup and must complete without any further publications */
    int64_t until = flow->last_payload_sent_ms + 100;
    assert(transport_flexicast_get_first_timeout(server) <= until);
    while (find_source_flow(server, &track) &&
           transport_now_ms(server) < until + 500) {
      transport_tick(server);
      usleep(1000);
    }
    assert(transport_now_ms(server) >= until);
  } else {
    assert(tf_member_feedback_deadline(flow, member) == start + 2000);
    assert(flow->cc->config.feedback_timeout_msec == 2000);
    flow->dispatch_retry_at_ms = 0;
    drive(server, client, NULL);
    assert(cs.objects_received < 8 && client->flexicast.active_count == 1);
    for (int i = 0; i < 800 && client->flexicast.active_count; ++i) {
      drive(server, client, NULL);
      usleep(1000);
    }
    assert(cs.objects_received == 8 && !client->flexicast.active_count);
  }
  assert(!find_source_flow(server, &track));
  transport_stats_t stats;
  assert(transport_get_stats(server, &stats));
  assert(stats.ep.group_native_packets_sent == 8);
  assert(!stats.flexicast_pacing_dropped && !stats.ep.group_feedback_fallbacks);
  transport_destroy(client);
  transport_destroy(server);
}

static int run_group_policy_tests(void) {
  test_native_withdrawal(false);
  test_native_withdrawal(true);
  test_policy_measurement_clock();
  test_policy_ratio_and_batched_recovery();
  test_policy_peer_delivery_gap();
  flexicast_test_state_t server_state = {0}, a_state = {0}, b_state = {0};
  transport_config_t srv_cfg = transport_test_multipath_config(
      true, 10071, "127.0.0.1", NULL, NULL, NULL, on_server, &server_state);
  srv_cfg.ep.group_delivery.enabled = true;
  srv_cfg.ep.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_FEEDBACK_TIMEOUT |
                 QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS | QLINQ_GROUP_MAX_RATE,
      .feedback_timeout_ms = 200,
      .missed_feedback_windows = 3,
      .maximum_rate_bytes_per_second = 4000000};
  transport_config_t a_cfg = transport_test_multipath_config(
      false, 10071, "127.0.0.1", NULL, "127.0.0.1", NULL, on_client, &a_state);
  a_cfg.ep.group_delivery.enabled = true;
  transport_config_t b_cfg = a_cfg;
  b_cfg.user_data = &b_state;

  transport_t *server = transport_create(&srv_cfg);
  transport_t *client_a = transport_create(&a_cfg);
  transport_t *client_b = NULL;
  if (!server || !client_a)
    goto Fail;
  server_state.transport = server;
  a_state.transport = client_a;

  for (int i = 0; i < 1000 && !a_state.connected; i++) {
    drive(server, client_a, NULL);
    usleep(5000);
  }
  if (!a_state.connected)
    goto Fail;

  client_b = transport_create(&b_cfg);
  if (!client_b)
    goto Fail;
  b_state.transport = client_b;
  for (int i = 0; i < 1000 && !b_state.connected; i++) {
    drive(server, client_a, client_b);
    usleep(5000);
  }
  if (!b_state.connected)
    goto Fail;

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO, .flags = 0};
  strcpy(track.name, "policy-track");
  if (!transport_subscribe(client_a, track) ||
      !transport_subscribe(client_b, track))
    goto Fail;

  transport_stats_t stats = {0};
  for (int i = 0; i < 400; i++) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &stats);
    if (stats.ep.active_group_members == 2)
      break;
    usleep(5000);
  }
  if (stats.ep.active_group_members != 2) {
    fprintf(stderr, "policy test: initial 2 listeners not reached (%zu)\n",
            stats.ep.active_group_members);
    goto Fail;
  }

  /* switch with one partially dispatched and one fully blocked packet;
   * the third publication must bypass the draining group immediately */
  transport_flexicast_flow_t *flow = find_source_flow(server, &track);
  assert(flow && flow->member_count == 2);
  static const uint8_t uni_msg[] = "policy payload";
  moq_object_t obj = {.track_id = track,
                      .group_id = 1,
                      .object_id = 1,
                      .data = uni_msg,
                      .size = sizeof(uni_msg)};
  flow->members[1].dispatch_retry_at_ms = INT64_MAX;
  assert(transport_publish_ex(server, &obj) == QLINQ_SEND_SENT);
  assert(flow->data_queue.count == 1 &&
         flow->data_queue.entries[flow->data_queue.head].counted);
  flow->dispatch_retry_at_ms = INT64_MAX;
  obj.object_id++;
  assert(transport_publish_ex(server, &obj) == QLINQ_SEND_SENT);
  assert(flow->data_queue.count == 2);

  qlinq_group_policy_t uni_only = {.present = QLINQ_GROUP_MODE,
                                   .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
  assert(transport_set_track_group_policy(server, &track, &uni_only));
  obj.object_id++;
  assert(transport_publish_ex(server, &obj) == QLINQ_SEND_SENT);
  assert(flow->data_queue.count == 2);
  for (int i = 0; i < 200 && (!a_state.received || !b_state.received); i++) {
    drive(server, client_a, client_b);
    usleep(2000);
  }
  assert(a_state.received && b_state.received);
  flow->dispatch_retry_at_ms = 0;
  flow->members[1].dispatch_retry_at_ms = 0;
  for (int i = 0; i < 200; i++) {
    drive(server, client_a, client_b);
    if (a_state.objects_received == 3 && b_state.objects_received == 3 &&
        !client_a->flexicast.active_count && !client_b->flexicast.active_count)
      break;
    usleep(2000);
  }
  assert(transport_get_stats(server, &stats));
  assert(!stats.ep.active_group_members && !find_source_flow(server, &track));
  assert(!stats.flexicast_pacing_dropped && stats.ep.group_packets_sent == 2);
  assert(a_state.objects_received == 3 && b_state.objects_received == 3);

  /* 2. switching back to ALLOW live re-offers Flexicast to both subscribers */
  qlinq_group_policy_t allow_gp = {.present = QLINQ_GROUP_MODE,
                                   .mode = QLINQ_GROUP_MODE_ALLOW};
  /* a withdrawal can overtake the reliable BIND if ANNOUNCE was cancelled */
  for (int i = 0; i < 3; i++) {
    assert(transport_set_track_group_policy(server, &track, &allow_gp));
    assert(transport_set_track_group_policy(server, &track, &uni_only));
    for (int tick = 0; tick < 15; tick++) {
      drive(server, client_a, client_b);
      usleep(1000);
    }
    assert(!client_a->flexicast.active_count &&
           !client_b->flexicast.active_count);
  }
  if (!transport_set_track_group_policy(server, &track, &allow_gp))
    goto Fail;
  for (int i = 0; i < 400; i++) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &stats);
    if (stats.ep.active_group_members == 2)
      break;
    usleep(5000);
  }
  flow = find_source_flow(server, &track);
  if (!flow || stats.ep.active_group_members != 2) {
    fprintf(stderr, "policy test: ALLOW re-offer failed (%zu)\n",
            stats.ep.active_group_members);
    goto Fail;
  }

  /* 3. live rate bound update clamps active mcbbr output immediately */
  qlinq_group_policy_t tight_rate = {.present = QLINQ_GROUP_MAX_RATE,
                                     .maximum_rate_bytes_per_second = 20000};
  if (!transport_set_track_group_policy(server, &track, &tight_rate))
    goto Fail;
  if (flow->cc->output.rate_bytes_per_second > 20000) {
    fprintf(stderr, "policy test: live max rate did not clamp mcbbr\n");
    goto Fail;
  }
  qlinq_group_policy_t wide_rate = {.present = QLINQ_GROUP_MAX_RATE,
                                    .maximum_rate_bytes_per_second = 4000000};
  if (!transport_set_track_group_policy(server, &track, &wide_rate))
    goto Fail;

  /* one acknowledged datagram followed by idle time cannot establish a
   * sustained delivery-rate violation, even above the startup rate */
  qlinq_group_policy_t idle_floor = {
      .present =
          QLINQ_GROUP_SLOW_MEMBER_MIN_RATE | QLINQ_GROUP_SLOW_MEMBER_SUSTAIN,
      .slow_member_min_rate_bytes_per_second = 100000,
      .slow_member_sustain_ms = 50};
  assert(transport_set_track_group_policy(server, &track, &idle_floor));
  obj.object_id++;
  assert(transport_publish_ex(server, &obj) == QLINQ_SEND_SENT);
  for (int i = 0; i < 100; ++i) {
    drive(server, client_a, client_b);
    usleep(2000);
  }
  assert(transport_get_stats(server, &stats));
  assert(a_state.objects_received == 4 && b_state.objects_received == 4);
  assert(stats.ep.active_group_members == 2 &&
         stats.ep.group_slow_member_fallbacks == 0);

  /* 4. missed_feedback_windows == 0 suppresses feedback eviction; setting 1
   * re-enables it and updates group_feedback_fallbacks */
  qlinq_group_policy_t no_fb_kick = {.present =
                                         QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS |
                                         QLINQ_GROUP_FEEDBACK_TIMEOUT,
                                     .missed_feedback_windows = 0,
                                     .feedback_timeout_ms = 100};
  if (!transport_set_track_group_policy(server, &track, &no_fb_kick))
    goto Fail;
  client_b->simulated_flexicast_feedback_loss_rate = 100;
  obj.group_id = 2;
  obj.object_id = 1;
  if (!transport_publish(server, &obj))
    goto Fail;
  for (int i = 0; i < 80; i++) {
    drive(server, client_a, client_b);
    usleep(5000);
  }
  (void)transport_get_stats(server, &stats);
  if (stats.ep.active_group_members != 2 ||
      stats.ep.group_feedback_fallbacks != 0) {
    fprintf(stderr,
            "policy test: missed_feedback_windows=0 still evicted "
            "(members=%zu, fb=%" PRIu64 ")\n",
            stats.ep.active_group_members, stats.ep.group_feedback_fallbacks);
    goto Fail;
  }
  qlinq_group_policy_t one_fb_kick = {.present =
                                          QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS |
                                          QLINQ_GROUP_FEEDBACK_TIMEOUT,
                                      .missed_feedback_windows = 1,
                                      .feedback_timeout_ms = 100};
  if (!transport_set_track_group_policy(server, &track, &one_fb_kick))
    goto Fail;
  for (int i = 0; i < 100; i++) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &stats);
    if (stats.ep.group_feedback_fallbacks == 1 &&
        stats.ep.active_group_members == 1)
      break;
    usleep(5000);
  }
  if (stats.ep.group_feedback_fallbacks != 1 ||
      stats.ep.active_group_members != 1) {
    fprintf(stderr,
            "policy test: live missed_feedback_windows=1 did not kick "
            "(members=%zu, fb=%" PRIu64 ")\n",
            stats.ep.active_group_members, stats.ep.group_feedback_fallbacks);
    goto Fail;
  }

  /* rejoin client_b so both are listening for slow-member tests */
  client_b->simulated_flexicast_feedback_loss_rate = 0;
  for (size_t i = 0; i < flow->member_count; i++) {
    if (!flow->members[i].listening && flow->members[i].conn) {
      if (!transport_flexicast_offer(server, flow->members[i].conn, &track,
                                     flow->members[i].sub_id))
        goto Fail;
    }
  }
  for (int i = 0; i < 400; i++) {
    drive(server, client_a, client_b);
    if (transport_flexicast_listening_members(flow) == 2)
      break;
    usleep(5000);
  }
  if (transport_flexicast_listening_members(flow) != 2) {
    fprintf(stderr, "policy test: client_b failed to rejoin\n");
    goto Fail;
  }

  /* 5. slow-member relative ratio kicks only the slow member after sustain */
  qlinq_group_policy_t slow_ratio = {.present =
                                         QLINQ_GROUP_SLOW_MEMBER_RATIO |
                                         QLINQ_GROUP_SLOW_MEMBER_SUSTAIN |
                                         QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS,
                                     .slow_member_ratio_percent = 60,
                                     .slow_member_sustain_ms = 60,
                                     .missed_feedback_windows = 0};
  if (!transport_set_track_group_policy(server, &track, &slow_ratio))
    goto Fail;
  /* identical 500 kB/s replicas share 1 MB/s of physical sender bandwidth;
   * comparing either member to 60% of that bandwidth would evict it */
  uint64_t sample_epoch = 100;
  for (int i = 0; i < 6; ++i) {
    policy_delivery_sample(flow, sample_epoch++, 500000);
    assert(flow->listening_count == 2);
    usleep(35000);
  }
  transport_group_cc_cohort_info_t cohort;
  assert(transport_group_cc_mcbbr_get_cohort_info(flow->cc, &cohort));
  assert(cohort.bw_hi == 1000000);
  policy_delivery_sample(flow, sample_epoch++, 20000);
  (void)transport_get_stats(server, &stats);
  if (stats.ep.group_slow_member_fallbacks != 0 ||
      stats.ep.active_group_members != 2) {
    fprintf(stderr, "policy test: slow member kicked before sustain elapsed\n");
    goto Fail;
  }
  usleep(80000);
  policy_delivery_sample(flow, sample_epoch++, 20000);
  /* the ACK above published the previous interval; only the next one
   * confirms a full sustain period of measured low delivery */
  assert(flow->listening_count == 2);
  usleep(5000);
  policy_delivery_sample(flow, sample_epoch++, 20000);
  drive(server, client_a, client_b);
  (void)transport_get_stats(server, &stats);
  if (stats.ep.group_slow_member_fallbacks != 1 ||
      stats.ep.active_group_members != 1 || !flow->members[0].listening ||
      flow->members[1].listening) {
    fprintf(stderr,
            "policy test: relative slow-member eviction failed "
            "(slow_fb=%" PRIu64 ", members=%zu)\n",
            stats.ep.group_slow_member_fallbacks,
            stats.ep.active_group_members);
    goto Fail;
  }
  /* evicted slow member still receives publications via unicast fallback */
  a_state.received = b_state.received = false;
  obj.group_id = 3;
  obj.object_id = 1;
  if (!transport_publish(server, &obj))
    goto Fail;
  for (int i = 0; i < 200 && (!a_state.received || !b_state.received); i++) {
    drive(server, client_a, client_b);
    usleep(2000);
  }
  if (!a_state.received || !b_state.received) {
    fprintf(stderr,
            "policy test: post-slow-eviction unicast delivery failed\n");
    goto Fail;
  }

  /* let the remaining listener finish the rekey after its peer left */
  for (int i = 0; i < 160; i++) {
    drive(server, client_a, client_b);
    usleep(2000);
  }
  assert(flow->listening_count == 1);

  /* 6. absolute floor evicts even the sole remaining listener after sustain */
  qlinq_group_policy_t abs_floor = {
      .present =
          QLINQ_GROUP_SLOW_MEMBER_MIN_RATE | QLINQ_GROUP_SLOW_MEMBER_RATIO |
          QLINQ_GROUP_SLOW_MEMBER_SUSTAIN | QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS,
      .slow_member_min_rate_bytes_per_second = 1000000,
      .slow_member_ratio_percent = 0,
      .slow_member_sustain_ms = 50,
      .missed_feedback_windows = 0};
  if (!transport_set_track_group_policy(server, &track, &abs_floor))
    goto Fail;
  policy_delivery_sample(flow, sample_epoch++, 0);
  /* a stale low sample cannot bridge a gap longer than the feedback window */
  usleep(250000);
  transport_flexicast_tick(server);
  assert(flow->listening_count == 1);
  policy_delivery_sample(flow, sample_epoch++, 0);
  assert(flow->listening_count == 1);
  usleep(70000);
  policy_delivery_sample(flow, sample_epoch++, 0);
  assert(flow->listening_count == 1);
  usleep(70000);
  policy_delivery_sample(flow, sample_epoch++, 0);
  usleep(5000);
  if (flow->listening_count)
    policy_delivery_sample(flow, sample_epoch++, 0);
  drive(server, client_a, client_b);
  (void)transport_get_stats(server, &stats);
  if (stats.ep.group_slow_member_fallbacks != 2 ||
      stats.ep.active_group_members != 0) {
    fprintf(stderr,
            "policy test: absolute floor did not evict sole listener "
            "(slow_fb=%" PRIu64 ", members=%zu)\n",
            stats.ep.group_slow_member_fallbacks,
            stats.ep.active_group_members);
    goto Fail;
  }

  /* unrelated policy updates must not clear replicated-unicast failure state */
  transport_flexicast_flow_t *rflow = NULL;
  for (size_t i = 0; i < client_a->flexicast.capacity; i++) {
    if (client_a->flexicast.flows[i].active &&
        !client_a->flexicast.flows[i].source) {
      rflow = &client_a->flexicast.flows[i];
      break;
    }
  }
  assert(rflow && rflow->binding_received && rflow->announcement_received);
  uint64_t saved_ack_path_id = rflow->ack_path_id;
  rflow->remote_leave = false;
  rflow->join_sent = false;
  rflow->multicast_unavailable = true;
  rflow->ack_path_id = 0;
  uint64_t client_fb = client_a->stats.ep.group_fallbacks;
  qlinq_group_policy_t unrelated = {.present = QLINQ_GROUP_FEEDBACK_TIMEOUT,
                                    .feedback_timeout_ms = 500};
  assert(transport_set_group_policy(client_a, &unrelated));
  assert(rflow->multicast_unavailable &&
         client_a->stats.ep.group_fallbacks == client_fb);

  /* unsupported cipher suite must retire and release the receiver flow slot */
  qlinq_group_policy_t toggle_uni = {.present = QLINQ_GROUP_MODE,
                                     .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
  qlinq_group_policy_t toggle_allow = {.present = QLINQ_GROUP_MODE,
                                       .mode = QLINQ_GROUP_MODE_ALLOW};
  uint64_t unsup_flow_id = rflow->flow_id;
  rflow->remote_leave = false;
  rflow->multicast_unavailable = false;
  rflow->join_sent = true;
  rflow->ack_path_id = saved_ack_path_id;
  uint64_t fb_before_unsup = client_a->stats.ep.group_fallbacks;
  uint8_t dummy_secret[48] = {1};
  quicly_flexicast_frame_t unsup_key = {.type = QUICLY_FRAME_TYPE_FC_KEY};
  unsup_key.data.key.flow_id.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE;
  quicly_encode64(unsup_key.data.key.flow_id.bytes, unsup_flow_id);
  unsup_key.data.key.sequence = 100;
  unsup_key.data.key.algorithm = 0x1302;
  unsup_key.data.key.first_packet_number = 0;
  unsup_key.data.key.key = ptls_iovec_init(dummy_secret, sizeof(dummy_secret));
  assert(quicly_flexicast_receiver_join(client_a->client_conn->fc_receiver,
                                        &unsup_key.data.key.flow_id,
                                        saved_ack_path_id, 1) == 0);
  assert(transport_flexicast_receive_quic_frame(client_a, client_a->client_conn,
                                                &unsup_key));
  assert(client_a->stats.ep.group_fallbacks == fb_before_unsup + 1);
  assert(client_a->flexicast.active_count == 0);
  assert(transport_set_group_policy(client_a, &toggle_uni));
  assert(transport_set_group_policy(client_a, &toggle_allow));
  assert(client_a->stats.ep.group_fallbacks == fb_before_unsup + 1);
  assert(client_a->flexicast.active_count == 0);

  printf("===FLEXICAST GROUP POLICY OK===\n");
  transport_destroy(client_b);
  transport_destroy(client_a);
  transport_destroy(server);
  return 0;

Fail:
  if (client_b)
    transport_destroy(client_b);
  if (client_a)
    transport_destroy(client_a);
  if (server)
    transport_destroy(server);
  return 1;
}

int main(int argc, char **argv) {
  const char *mode = argc == 2 ? argv[1] : NULL;
  if (argc == 2 && strcmp(mode, "--policy") == 0)
    return run_group_policy_tests();
  if (argc == 2 && strcmp(mode, "--membership") == 0)
    return run_membership_lifecycle(false);
  if (argc == 2 && strcmp(mode, "--membership6") == 0)
    return run_membership_lifecycle(true);
  if (argc == 2 && strcmp(mode, "--unsubscribe") == 0)
    return run_unsubscribe_lifecycle(false);
  if (argc == 2 && strcmp(mode, "--unsubscribe6") == 0)
    return run_unsubscribe_lifecycle(true);
  bool mcbbr_native = argc == 2 && strcmp(mode, "--mcbbr") == 0;
  bool mcbbr_replicated = argc == 2 && strcmp(mode, "--mcbbr-replicated") == 0;
  bool mcbbr = mcbbr_native || mcbbr_replicated;
  bool native6 = argc == 2 && strcmp(mode, "--native6") == 0;
  bool native6_fallback = argc == 2 && strcmp(mode, "--native6-fallback") == 0;
  bool mixed_deadline = argc == 2 && strcmp(mode, "--mixed-deadline") == 0;
  bool mixed_retry =
      mixed_deadline || (argc == 2 && strcmp(mode, "--mixed-retry") == 0);
  bool native_multicast =
      argc == 2 &&
      (mcbbr_native || strcmp(mode, "--native") == 0 || native6 ||
       native6_fallback || strcmp(mode, "--join-fallback") == 0 ||
       strcmp(mode, "--ack-fallback") == 0 || strcmp(mode, "--pacing") == 0);
  bool join_fallback = argc == 2 && strcmp(mode, "--join-fallback") == 0;
  bool ack_fallback = argc == 2 && strcmp(mode, "--ack-fallback") == 0;
  bool pacing = argc == 2 && strcmp(mode, "--pacing") == 0;
  bool control_flood = argc == 2 && strcmp(mode, "--control-flood") == 0;
  bool base = argc == 1 || (argc == 2 && strcmp(mode, "--base") == 0);
  bool ipv6 = native6 || native6_fallback;
  if (argc > 2 || (!base && !mcbbr && !native_multicast && !control_flood &&
                   !mixed_retry)) {
    fprintf(stderr,
            "usage: %s "
            "[--base|--mcbbr|--mcbbr-replicated|--native|--native6|"
            "--native6-fallback|--join-fallback|--ack-fallback|--pacing|"
            "--control-flood|--membership|--membership6|--unsubscribe|"
            "--unsubscribe6|--mixed-retry|--mixed-deadline]\n",
            argv[0]);
    return 1;
  }
  const char *ipv6_address = "::1";
  if (native6) {
    const char *configured_address = getenv("QLINQ_TEST_NATIVE6_ADDRESS");
    if (configured_address)
      ipv6_address = configured_address;
    const char *reason = native_ipv6_unavailable(ipv6_address);
    if (reason) {
      if (configured_address) {
        fprintf(stderr, "IPv6 SSM on %s: %s\n", ipv6_address, reason);
        return 1;
      }
      printf("SKIP %s\n", reason);
      return 0;
    }
  }

  flexicast_test_state_t server_state = {0}, client_a_state = {0},
                         client_b_state = {0};
  const char *host = ipv6 ? ipv6_address : "127.0.0.1";
  transport_config_t server_config = transport_test_multipath_config(
      true, 10001, host, NULL, NULL, NULL, on_server, &server_state);
  server_config.ep.group_delivery.enabled = true;
  if (mcbbr) {
    server_config.ep.limits.max_connections =
        QUICLY_FLEXICAST_CC_DEFAULT_MAX_MEMBERS + 1;
  }
  if (mcbbr_replicated)
    server_config.ep.group_delivery.aggregate_rate_bytes_per_second = 32000;
  transport_config_t client_a_config = transport_test_multipath_config(
      false, 10001, host, NULL, host, NULL, on_client, &client_a_state);
  client_a_config.ep.group_delivery.enabled = true;
  if (native_multicast) {
    server_config.ep.group_delivery.group_address =
        ipv6 ? ipv6_group : "232.42.42.1";
    server_config.ep.group_delivery.port = 10002;
    server_config.ep.group_delivery.interface_address = host;
    client_a_config.ep.group_delivery.interface_address =
        ipv6 ? ipv6_address : (join_fallback ? "192.0.2.99" : "127.0.0.1");
  }
  if (mixed_retry) {
    server_config.ep.limits.max_udp_payload_bytes = 1452;
    client_a_config.ep.limits.max_udp_payload_bytes = 1200;
  }
  transport_config_t client_b_config = client_a_config;
  if (mixed_retry)
    client_b_config.ep.group_delivery.enabled = false;
  client_b_config.user_data = &client_b_state;
  if (ack_fallback) {
    client_b_config.simulated_flexicast_feedback_loss_rate = 100;
    /* keep deterministic fallback test short */
    server_config.ep.group_delivery.minimum_rate_bytes_per_second = 12000;
  }

  transport_t *server = transport_create(&server_config);
  transport_t *client_a = transport_create(&client_a_config);
  transport_t *client_b = NULL;
  if (!server || !client_a) {
    fprintf(stderr, "failed to create Flexicast transports\n");
    if (client_a)
      transport_destroy(client_a);
    if (server)
      transport_destroy(server);
    return 1;
  }
  if (native6_fallback) {
    ipv6_fallback_host = server->drive_host;
    server->drive_host.send = fail_ipv6_multicast_send;
  }
  server_state.transport = server;
  client_a_state.transport = client_a;

  int retries = 1000;
  while (retries-- > 0 && !client_a_state.connected) {
    drive(server, client_a, NULL);
    usleep(5000);
  }
  if (!client_a_state.connected) {
    fprintf(stderr, "first Flexicast client did not authenticate\n");
    goto Fail;
  }

  client_b = transport_create(&client_b_config);
  if (!client_b) {
    fprintf(stderr, "failed to create second Flexicast client\n");
    goto Fail;
  }
  client_b_state.transport = client_b;
  retries = 1000;
  while (retries-- > 0 && !client_b_state.connected) {
    drive(server, client_a, client_b);
    usleep(5000);
  }
  if (!client_b_state.connected) {
    transport_stats_t connection_stats = {0};
    transport_stats_t b_stats = {0};
    (void)transport_get_stats(server, &connection_stats);
    (void)transport_get_stats(client_b, &b_stats);
    fprintf(stderr,
            "Flexicast clients did not authenticate (server=%d, a=%d, b=%d, "
            "connections=%zu, handshakes=%" PRIu64 ", auth=%zu, "
            "protocol_errors=%" PRIu64 "; b_handshakes=%" PRIu64
            ", b_closed=%" PRIu64 ")\n",
            server_state.connected, client_a_state.connected,
            client_b_state.connected, connection_stats.ep.active_connections,
            connection_stats.protocol_handshakes_completed,
            server_state.auth_requests, connection_stats.ep.protocol_errors,
            b_stats.protocol_handshakes_completed,
            b_stats.ep.connections_closed);
    goto Fail;
  }

  moq_track_id_t track = {
      .type = mixed_retry && !mixed_deadline ? MOQ_TRACK_DATA : MOQ_TRACK_VIDEO,
      .flags = ((mixed_deadline || ack_fallback || pacing || mcbbr)
                    ? 0
                    : MOQ_TRACK_FLAG_FEC_ENABLED)};
  strcpy(track.name, mixed_retry ? "mixed-retry" : "shared-video");
  if (!transport_subscribe(client_a, track) ||
      !transport_subscribe(client_b, track)) {
    fprintf(stderr, "Flexicast subscriptions failed\n");
    goto Fail;
  }

  transport_stats_t source_stats = {0};
  const size_t expected_members = join_fallback ? 0U : mixed_retry ? 1U : 2U;
  retries = 300;
  while (retries-- > 0) {
    drive(server, client_a, client_b);
    (void)transport_get_stats(server, &source_stats);
    if (server_state.subscriptions == 2 &&
        source_stats.ep.active_group_flows == 1 &&
        source_stats.ep.active_group_members == expected_members)
      break;
    usleep(5000);
  }
  if (source_stats.ep.active_group_flows != 1 ||
      source_stats.ep.active_group_members != expected_members) {
    fprintf(stderr, "subscribers did not join one shared flow\n");
    goto Fail;
  }

  if (mixed_retry) {
    if (mixed_deadline)
      test_mixed_deadline(server, &client_a_state, &client_b_state, &track);
    else
      test_mixed_group_retry(server, &client_a_state, &client_b_state, &track);
    puts(mixed_deadline ? "===FLEXICAST MIXED DEADLINE OK==="
                        : "===FLEXICAST MIXED GROUP RETRY OK===");
    goto Success;
  }

  static const uint8_t payload[] = "one ciphertext, two subscribers";
  moq_object_t object = {.track_id = track,
                         .group_id = 7,
                         .object_id = 11,
                         .data = payload,
                         .size = sizeof(payload),
                         .is_keyframe = true,
                         .priority = 2};
  /* Three distinct ACK rounds open and then publish a delivery-rate sample. */
  size_t publications = mcbbr ? 3 : 1;
  for (size_t n = 1; n <= publications; n++, object.object_id++) {
    if (!transport_publish(server, &object)) {
      fprintf(stderr, "shared publication failed\n");
      goto Fail;
    }
    retries = 300;
    while (retries-- > 0) {
      drive(server, client_a, client_b);
      usleep(5000);
      if (mcbbr)
        (void)transport_get_stats(server, &source_stats);
      if (client_a_state.objects_received >= n &&
          client_b_state.objects_received >= n &&
          (!mcbbr || source_stats.flexicast_acks_received >= 2 * n))
        break;
    }
    if (retries < 0) {
      fprintf(
          stderr,
          "shared publication %zu timed out (a=%zu, b=%zu, acks=%" PRIu64 ")\n",
          n, client_a_state.objects_received, client_b_state.objects_received,
          source_stats.flexicast_acks_received);
      goto Fail;
    }
  }
  for (int i = 0; i < 10; i++)
    drive(server, client_a, client_b);
  (void)transport_get_stats(server, &source_stats);
  transport_stats_t client_a_stats = {0}, client_b_stats = {0};
  (void)transport_get_stats(client_a, &client_a_stats);
  (void)transport_get_stats(client_b, &client_b_stats);
  /* For native IPv6, both peers must receive a Flexicast packet and all
   * shared submissions must have used the multicast destination. */
  if (!client_a_state.received || !client_b_state.received ||
      client_a_state.payload_size != sizeof(payload) ||
      client_b_state.payload_size != sizeof(payload) ||
      memcmp(client_a_state.payload, payload, sizeof(payload)) != 0 ||
      memcmp(client_b_state.payload, payload, sizeof(payload)) != 0 ||
      (!join_fallback && source_stats.ep.group_packets_sent == 0) ||
      (native_multicast && !join_fallback && !native6_fallback &&
       source_stats.ep.group_native_packets_sent == 0) ||
      (native6 && source_stats.ep.group_native_packets_sent !=
                      source_stats.ep.group_packets_sent) ||
      (ipv6 && (client_a_stats.ep.group_packets_received == 0 ||
                client_b_stats.ep.group_packets_received == 0)) ||
      (native6_fallback && (ipv6_multicast_send_failures == 0 ||
                            source_stats.ep.group_fallbacks == 0 ||
                            source_stats.ep.group_native_packets_sent != 0)) ||
      (!join_fallback && source_stats.ep.group_rekeys == 0) ||
      (join_fallback && (client_a_stats.ep.group_fallbacks == 0 ||
                         client_b_stats.ep.group_fallbacks == 0)) ||
      (!join_fallback && !ack_fallback &&
       source_stats.flexicast_acks_received < 2) ||
      (ack_fallback && source_stats.flexicast_acks_received < 1)) {
    fprintf(stderr,
            "shared delivery failed (a=%d, b=%d, packets=%" PRIu64
            ", native=%" PRIu64 ", a_rx=%" PRIu64 ", b_rx=%" PRIu64
            ", acks=%" PRIu64 ")\n",
            client_a_state.received, client_b_state.received,
            source_stats.ep.group_packets_sent,
            source_stats.ep.group_native_packets_sent,
            client_a_stats.ep.group_packets_received,
            client_b_stats.ep.group_packets_received,
            source_stats.flexicast_acks_received);
    goto Fail;
  }

  if (mode && strcmp(mode, "--native") == 0)
    test_native_parity_credit(server, &client_a_state, &client_b_state, &track);

  if (join_fallback)
    test_fallback_recovery(server, &client_a_state);

  transport_flexicast_flow_t *flow = NULL;
  for (size_t i = 0; i < server->flexicast.capacity; i++) {
    transport_flexicast_flow_t *candidate = &server->flexicast.flows[i];
    if (candidate->active && candidate->source &&
        transport_track_id_equal(&candidate->track_id, &track)) {
      flow = candidate;
      break;
    }
  }
  if (!flow || !flow->cc || !transport_group_cc_mcbbr_is(flow->cc)) {
    fprintf(stderr, "shared flow did not select the MCBBR controller\n");
    goto Fail;
  }
  if (mcbbr) {
    if (flow->member_count != 2) {
      fprintf(stderr, "MCBBR flow lost a subscriber\n");
      goto Fail;
    }
    for (size_t i = 0; i < flow->member_count; i++) {
      transport_group_cc_trace_state_t state = {0};
      uint64_t id = flow->members[i].conn->id;
      if (!transport_group_cc_mcbbr_get_trace_state(flow->cc, id, &state) ||
          !state.member_present || !state.last_rtt_sample_epoch ||
          !state.last_delivery_sample_epoch) {
        fprintf(
            stderr,
            "MCBBR member %" PRIu64 " missing feedback samples (rtt=%" PRIu64
            ", delivery=%" PRIu64 ")\n",
            id, state.last_rtt_sample_epoch, state.last_delivery_sample_epoch);
        goto Fail;
      }
    }
  }

  if (base || mcbbr_replicated) {
    if (flow->listening_count != 2) {
      fprintf(stderr, "replicated flow missing two active listeners\n");
      goto Fail;
    }
    static const uint8_t holdoff_payload[] = "nonblocking holdoff check";
    qlinq_wire_fec_header_t holdoff_hdr = {
        .sub_id = 0,
        .group_id = 7,
        .object_id = object.object_id,
        .symbol_index = 0,
        .total_symbols = 1,
        .data_symbols = 1,
        .symbol_size = sizeof(holdoff_payload),
        .original_size = sizeof(holdoff_payload),
        .priority = 1};
    size_t wire_len =
        qlinq_wire_fec_header_size(&holdoff_hdr) + sizeof(holdoff_payload);
    size_t expected_cost =
        quicly_flexicast_datagram_size(flow->crypto, wire_len);
    /* Give the pacer one datagram and control the refill for the second copy.
     */
    flow->pacer.tokens = expected_cost;
    flow->pacer.last_refill_at = INT64_MAX;
    client_a_state.received = false;
    client_b_state.received = false;
    moq_object_t holdoff_obj = {.track_id = track,
                                .group_id = 7,
                                .object_id = object.object_id,
                                .data = holdoff_payload,
                                .size = sizeof(holdoff_payload),
                                .is_keyframe = false,
                                .priority = 1};
    size_t previous_a = client_a_state.objects_received;
    size_t previous_b = client_b_state.objects_received;
    if (mcbbr_replicated && (flow->feedback_outstanding_count != 0 ||
                             flow->cc->output.next_timeout != INT64_MAX)) {
      fprintf(stderr, "idle MCBBR source still has a feedback deadline\n");
      goto Fail;
    }
    if (mcbbr_replicated) {
      /* A finite controller deadline (e.g. drain expiry) must be polled
       * and serviced independently of the transport's ACK debt. */
      int64_t deadline = transport_now_ms(server);
      flow->cc->output.next_timeout = deadline;
      if (transport_flexicast_get_first_timeout(server) != deadline) {
        fprintf(stderr, "idle controller deadline was absent from polling\n");
        goto Fail;
      }
      transport_flexicast_tick(server);
      if (flow->cc->output.next_timeout != INT64_MAX) {
        fprintf(stderr, "idle controller deadline was not serviced\n");
        goto Fail;
      }
    }
    int64_t first_send = transport_now_ms(server);
    if (!transport_publish(server, &holdoff_obj)) {
      fprintf(stderr, "holdoff publication failed\n");
      goto Fail;
    }
    if (expected_cost == 0 || flow->pacer.tokens != 0 ||
        flow->data_queue.count != 1U) {
      fprintf(stderr,
              "replicated pacing used the wrong first debit "
              "(credit=%" PRIu64 ", queued=%zu)\n",
              flow->pacer.tokens, flow->data_queue.count);
      goto Fail;
    }
    if (mcbbr_replicated) {
      if (flow->feedback_outstanding_count != 1 ||
          flow->cc->output.next_timeout == INT64_MAX ||
          flow->cc->output.next_timeout <
              first_send + (int64_t)flow->cc_config.feedback_timeout_msec) {
        fprintf(
            stderr,
            "first physical replica did not start a fresh feedback window\n");
        goto Fail;
      }
      /* Accept another publication before rekey. Its first replica has not
       * been sent; both publications retain their original recipients. */
      static const uint8_t followup_payload[] = "queued before rotation";
      holdoff_obj.object_id++;
      holdoff_obj.data = followup_payload;
      holdoff_obj.size = sizeof(followup_payload);
      if (!transport_publish(server, &holdoff_obj) ||
          flow->data_queue.count != 2)
        goto Fail;
      retries = 100;
      while (retries-- > 0 && !client_a_state.received &&
             !client_b_state.received) {
        drive(server, client_a, client_b);
        usleep(2000);
      }
      if (client_a_state.received == client_b_state.received ||
          !tf_rotate_source_flow(server, flow))
        goto Fail;
      transport_t *first = client_a_state.received ? client_a : client_b;
      size_t followup_cost = flexicast_dgram_cost(flow, &holdoff_obj);
      flow->pacer.tokens = expected_cost + 2 * followup_cost;
      retries = 100;
      while (retries-- > 0 && !flow->listening_count) {
        drive(server, first, NULL);
        usleep(2000);
      }
      if (flow->listening_count != 1 || flow->data_queue.count != 2) {
        fprintf(stderr,
                "rekey discarded a publication owed to a slow rejoiner\n");
        goto Fail;
      }
      if (!tf_rotate_source_flow(server, flow))
        goto Fail;
      retries = 100;
      while (retries-- > 0 && flow->listening_count == 0) {
        drive(server, first, NULL);
        usleep(2000);
      }
      if (flow->listening_count != 1 ||
          !flow->data_queue.entries[flow->data_queue.head].waiting_for_members)
        goto Fail;
      /* model another flow consuming shared bucket while delayed LISTEN is
       * in flight; its arrival must expose our refill deadline */
      server->flexicast.aggregate_pacer.tokens = 0;
      server->flexicast.aggregate_pacer.last_refill_at = INT64_MAX;
      retries = 100;
      while (retries-- > 0 && flow->listening_count < 2) {
        drive(server, client_a, client_b);
        usleep(2000);
      }
      int64_t refill = transport_flexicast_get_first_timeout(server);
      if (flow->listening_count != 2 || flow->data_queue.count != 2 ||
          refill > transport_now_ms(server) + 100) {
        fprintf(stderr,
                "last LISTEN did not expose the shared pacing refill\n");
        goto Fail;
      }
      server->flexicast.aggregate_pacer.last_refill_at =
          transport_now_ms(server);
      retries = 300;
      while (retries-- > 0 &&
             (client_a_state.objects_received < previous_a + 2 ||
              client_b_state.objects_received < previous_b + 2)) {
        drive(server, client_a, client_b);
        usleep(2000);
      }
      if (flow->data_queue.count || flow->pacer.tokens ||
          client_a_state.objects_received != previous_a + 2 ||
          client_b_state.objects_received != previous_b + 2 ||
          client_a_state.payload_size != sizeof(followup_payload) ||
          client_b_state.payload_size != sizeof(followup_payload) ||
          memcmp(client_a_state.payload, followup_payload,
                 sizeof(followup_payload)) ||
          memcmp(client_b_state.payload, followup_payload,
                 sizeof(followup_payload))) {
        fprintf(
            stderr,
            "rekey failed to complete the original replica set exactly once\n");
        goto Fail;
      }
    }
    flow->pacer.last_refill_at = transport_now_ms(server);
    retries = 100;
    while (retries-- > 0 &&
           (!client_a_state.received || !client_b_state.received)) {
      drive(server, client_a, client_b);
      usleep(2000);
    }
    if (!client_a_state.received || !client_b_state.received) {
      fprintf(stderr, "replicated pacing check delivery failed\n");
      goto Fail;
    }
    /* verify scheduled rekey holdoff does not stall remaining active listener
     */
    if (base) {
      if (quicly_flexicast_source_evict(
              flow->source_session, flow->members[1].conn->quic,
              transport_now_ms(server)) != QUICLY_FLEXICAST_OK) {
        fprintf(stderr, "failed to schedule rekey holdoff via eviction\n");
        goto Fail;
      }
      client_a_state.received = false;
      holdoff_obj.object_id = 13;
      if (!transport_publish(server, &holdoff_obj)) {
        fprintf(stderr, "publication during rekey holdoff failed\n");
        goto Fail;
      }
      retries = 50;
      while (retries-- > 0 && !client_a_state.received) {
        drive(server, client_a, client_b);
        usleep(2000);
      }
      if (!client_a_state.received) {
        fprintf(stderr, "rekey holdoff stalled remaining listening member\n");
        goto Fail;
      }
    }
  }

  if (ack_fallback) {
    client_a_state.received = false;
    client_b_state.received = false;
    static const uint8_t loss_probe[] = "multicast health probe";
    for (uint64_t i = 0; i < 40; i++) {
      moq_object_t probe = {.track_id = track,
                            .group_id = 8,
                            .object_id = 100 + i,
                            .data = loss_probe,
                            .size = sizeof(loss_probe),
                            .priority = 1};
      if (!transport_publish(server, &probe)) {
        fprintf(stderr, "feedback fallback probe failed\n");
        goto Fail;
      }
      drive(server, client_a, client_b);
    }
    retries = 2000;
    while (retries-- > 0) {
      drive(server, client_a, client_b);
      (void)transport_get_stats(server, &source_stats);
      if (source_stats.flexicast_feedback_fallbacks >= 1 &&
          source_stats.ep.active_group_members == 1)
        break;
      usleep(5000);
    }
    if (source_stats.flexicast_feedback_fallbacks != 1 ||
        source_stats.ep.group_feedback_fallbacks != 1 ||
        source_stats.ep.active_group_members != 1) {
      fprintf(stderr,
              "missing PATH_ACK did not demote one member (fallbacks=%" PRIu64
              ", members=%zu)\n",
              source_stats.flexicast_feedback_fallbacks,
              source_stats.ep.active_group_members);
      goto Fail;
    }

    for (int i = 0; i < 40; i++)
      drive(server, client_a, client_b);
    static const uint8_t fallback_payload[] = "unicast after feedback timeout";
    moq_object_t fallback_object = {.track_id = track,
                                    .group_id = 9,
                                    .object_id = 200,
                                    .data = fallback_payload,
                                    .size = sizeof(fallback_payload),
                                    .priority = 2};
    client_a_state.received = false;
    client_b_state.received = false;
    if (!transport_publish(server, &fallback_object)) {
      fprintf(stderr, "post-timeout publication failed\n");
      goto Fail;
    }
    retries = 300;
    while (retries-- > 0 &&
           (!client_a_state.received || !client_b_state.received)) {
      drive(server, client_a, client_b);
      usleep(5000);
    }
    if (!client_a_state.received || !client_b_state.received ||
        client_a_state.payload_size != sizeof(fallback_payload) ||
        client_b_state.payload_size != sizeof(fallback_payload) ||
        memcmp(client_a_state.payload, fallback_payload,
               sizeof(fallback_payload)) != 0 ||
        memcmp(client_b_state.payload, fallback_payload,
               sizeof(fallback_payload)) != 0) {
      transport_stats_t a_diagnostic = {0}, b_diagnostic = {0};
      (void)transport_get_stats(client_a, &a_diagnostic);
      (void)transport_get_stats(client_b, &b_diagnostic);
      fprintf(
          stderr,
          "post-timeout unicast fallback delivery failed "
          "(a=%d/%zu rx=%" PRIu64 " errors=%" PRIu64 ", b=%d/%zu rx=%" PRIu64
          " errors=%" PRIu64 " conns=%zu closed=%" PRIu64
          ", source_packets=%" PRIu64 " udp=%" PRIu64
          " egress=%zu conns=%zu queued=%zu drops=%" PRIu64 ")\n",
          client_a_state.received, client_a_state.payload_size,
          a_diagnostic.ep.datagrams_received, a_diagnostic.ep.protocol_errors,
          client_b_state.received, client_b_state.payload_size,
          b_diagnostic.ep.datagrams_received, b_diagnostic.ep.protocol_errors,
          b_diagnostic.ep.active_connections,
          b_diagnostic.ep.connections_closed,
          source_stats.ep.group_packets_sent, source_stats.udp_packets_sent,
          source_stats.ep.queued_packets, source_stats.ep.active_connections,
          source_stats.flexicast_queued_packets,
          source_stats.flexicast_pacing_dropped);
      goto Fail;
    }
  }

  if (pacing) {
    static const uint8_t paced_payload[32] = {0x51, 0x4c, 0x49, 0x4e, 0x51};
    size_t accepted = 0;
    bool saw_backpressure = false;
    client_a_state.received = false;
    client_b_state.received = false;
    /* Keep the subsequent joiner check in the active publication group. */
    object.group_id = 10;
    for (uint64_t i = 0; i < 400; i++) {
      moq_object_t paced = {.track_id = track,
                            .group_id = object.group_id,
                            .object_id = 300 + i,
                            .data = paced_payload,
                            .size = sizeof(paced_payload),
                            .priority = 1};
      if (!transport_publish(server, &paced)) {
        saw_backpressure = true;
        break;
      }
      accepted++;
    }
    (void)transport_get_stats(server, &source_stats);
    if (!saw_backpressure || accepted == 0 ||
        source_stats.flexicast_queued_packets == 0 ||
        source_stats.flexicast_pacing_delays == 0 ||
        source_stats.flexicast_pacing_backpressure == 0 ||
        transport_is_track_ready(server, &track) ||
        source_stats.flexicast_pacing_rate_bytes_per_second == 0) {
      fprintf(stderr,
              "multicast burst bypassed bounds (accepted=%zu, queued=%zu, "
              "delays=%" PRIu64 ", backpressure=%" PRIu64
              ", ready=%d, rate=%" PRIu64 ")\n",
              accepted, source_stats.flexicast_queued_packets,
              source_stats.flexicast_pacing_delays,
              source_stats.flexicast_pacing_backpressure,
              transport_is_track_ready(server, &track),
              source_stats.flexicast_pacing_rate_bytes_per_second);
      goto Fail;
    }
    retries = 600;
    while (retries-- > 0) {
      drive(server, client_a, client_b);
      (void)transport_get_stats(server, &source_stats);
      if (source_stats.flexicast_queued_packets == 0 &&
          client_a_state.received && client_b_state.received)
        break;
      usleep(5000);
    }
    if (source_stats.flexicast_queued_packets != 0 ||
        !client_a_state.received || !client_b_state.received ||
        source_stats.flexicast_paced_packets < accepted + 1U) {
      fprintf(stderr,
              "paced queue did not drain (queued=%zu, paced=%" PRIu64 ")\n",
              source_stats.flexicast_queued_packets,
              source_stats.flexicast_paced_packets);
      goto Fail;
    }
  }

  if (ack_fallback) {
    /* after feedback demotion (LEAVE), re-offering allocates a fresh
     * ack_path_id and receiver re-joins cleanly without closing QUIC */
    transport_flexicast_flow_t *sflow = NULL;
    for (size_t i = 0; i < server->flexicast.capacity; i++) {
      if (server->flexicast.flows[i].active &&
          server->flexicast.flows[i].source &&
          transport_track_id_equal(&server->flexicast.flows[i].track_id,
                                   &track)) {
        sflow = &server->flexicast.flows[i];
        break;
      }
    }
    if (!sflow) {
      fprintf(stderr, "missing source flow after ack fallback\n");
      goto Fail;
    }
    for (size_t i = 0; i < sflow->member_count; i++) {
      if (!sflow->members[i].joined && !sflow->members[i].listening) {
        quicly_flexicast_member_state_t mstate;
        if (quicly_flexicast_source_get_member_state(
                sflow->source_session, sflow->members[i].conn->quic, &mstate,
                NULL) != QUICLY_FLEXICAST_OK ||
            mstate != QUICLY_FLEXICAST_MEMBER_OFFERED) {
          fprintf(stderr, "demoted member not in OFFERED state\n");
          goto Fail;
        }
        if (!transport_flexicast_offer(server, sflow->members[i].conn, &track,
                                       sflow->members[i].sub_id)) {
          fprintf(stderr, "reoffer after demotion failed\n");
          goto Fail;
        }
      }
    }
    client_b->simulated_flexicast_feedback_loss_rate = 0.0;
    for (int i = 0; i < 600; i++) {
      transport_tick(server);
      transport_tick(client_a);
      transport_tick(client_b);
      if (transport_flexicast_listening_members(sflow) == 2)
        break;
      usleep(2000);
    }
    if (transport_flexicast_listening_members(sflow) != 2) {
      fprintf(stderr, "demoted member failed to rejoin on fresh ack_path_id\n");
      goto Fail;
    }
  }

  if (mcbbr_replicated && !check_replica_order(server, flow, object)) {
    fprintf(stderr, "later record bypassed a replica waiting for credit\n");
    goto Fail;
  }
  if (mcbbr_replicated &&
      !check_shared_credit(server, client_a, client_b, flow, object)) {
    fprintf(stderr, "sibling traffic misclassified unused pacing credit\n");
    goto Fail;
  }
  if (native_multicast && !join_fallback && !native6_fallback &&
      !ack_fallback && !check_joiner_native_multicast(server, flow, object)) {
    fprintf(stderr,
            "pre-rekey joiner suppressed native multicast or post-rekey "
            "joiner bypassed replication\n");
    goto Fail;
  }
  if (mcbbr && !check_closing_recipient(server, flow, object)) {
    fprintf(stderr,
            "closing subscriber retained a pending delivery or sample\n");
    goto Fail;
  }
  if (control_flood) {
    if (flow->member_count < 2 ||
        !transport_flexicast_listening_members(flow)) {
      fprintf(stderr, "control-throttle flow was not established\n");
      goto Fail;
    }
    transport_flexicast_member_t *member = &flow->members[0];
    quicly_flexicast_frame_t frame = {.type = QUICLY_FRAME_TYPE_FC_STATE};
    frame.data.state.flow_id.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE;
    quicly_encode64(frame.data.state.flow_id.bytes, flow->flow_id);
    uint64_t state_seq = 1000;
    for (size_t i = 0;
         i < TRANSPORT_FLEXICAST_MEMBER_TRANSITIONS_PER_SECOND + 2U; i++) {
      frame.data.state.sequence = ++state_seq;
      frame.data.state.action = member->joined ? QUICLY_FLEXICAST_STATE_LEAVE
                                               : QUICLY_FLEXICAST_STATE_JOIN;
      if (!transport_flexicast_receive_quic_frame(server, member->conn,
                                                  &frame)) {
        fprintf(stderr, "control transition was rejected at %zu\n", i);
        goto Fail;
      }
    }
    (void)transport_get_stats(server, &source_stats);
    if (source_stats.flexicast_control_frames_throttled == 0 ||
        member->joined || member->listening) {
      fprintf(stderr,
              "control transition flood was not safely demoted "
              "(throttled=%" PRIu64 ")\n",
              source_stats.flexicast_control_frames_throttled);
      goto Fail;
    }
  }

  printf(native6            ? "===FLEXICAST IPV6 MULTICAST OK===\n"
         : native6_fallback ? "===FLEXICAST IPV6 SEND FALLBACK OK===\n"
         : mcbbr_replicated ? "===FLEXICAST REPLICATED MCBBR OK===\n"
         : mcbbr_native     ? "===FLEXICAST MCBBR OK===\n"
         : pacing           ? "===FLEXICAST PACING OK===\n"
         : control_flood    ? "===FLEXICAST CONTROL THROTTLE OK===\n"
         : ack_fallback     ? "===FLEXICAST ACK FALLBACK OK===\n"
         : join_fallback    ? "===FLEXICAST JOIN FALLBACK OK===\n"
         : native_multicast ? "===FLEXICAST MULTICAST OK===\n"
                            : "===FLEXICAST TRANSPORT OK===\n");
Success:
  transport_destroy(client_b);
  transport_destroy(client_a);
  transport_destroy(server);
  return 0;

Fail:
  if (client_b)
    transport_destroy(client_b);
  transport_destroy(client_a);
  transport_destroy(server);
  return 1;
}
