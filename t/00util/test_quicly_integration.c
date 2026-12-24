#include "transport_fixture.h"
#include "transport_paths.h"
#include "quicly/cc.h"
#include <math.h>
#include <stdio.h>

/* exercise connection lifecycle with injected return values */
static quicly_error_t send_error, receive_error;
static unsigned close_calls, receive_calls, disconnects;
static quicly_error_t last_error;

/* observe scheduler reservation before quicly abandons it */
static transport_conn_t *fail_bbr_commit;
static int64_t deficit_at_failed_commit;

quicly_error_t __real_quicly_bbr_record_packet(quicly_cc_t *,
                                               quicly_sentmap_t *, uint16_t,
                                               uint64_t, double, int);
quicly_error_t __wrap_quicly_bbr_record_packet(quicly_cc_t *cc,
                                               quicly_sentmap_t *map,
                                               uint16_t bytes, uint64_t pn,
                                               double now, int app_blocked) {
  if (fail_bbr_commit) {
    deficit_at_failed_commit = fail_bbr_commit->dgram_drr_deficit;
    fail_bbr_commit = NULL;
    return QUICLY_TRANSPORT_ERROR_INTERNAL;
  }
  return __real_quicly_bbr_record_packet(cc, map, bytes, pn, now, app_blocked);
}

quicly_error_t __real_quicly_send(quicly_conn_t *, quicly_address_t *,
                                  quicly_address_t *, struct iovec *, size_t *,
                                  void *, size_t);
quicly_error_t __wrap_quicly_send(quicly_conn_t *conn, quicly_address_t *dest,
                                  quicly_address_t *src,
                                  struct iovec *datagrams, size_t *count,
                                  void *buffer, size_t size) {
  if (send_error) {
    *count = 0;
    quicly_error_t ret = send_error;
    send_error = 0;
    return ret;
  }
  return __real_quicly_send(conn, dest, src, datagrams, count, buffer, size);
}
quicly_error_t __real_quicly_receive(quicly_conn_t *, struct sockaddr *,
                                     struct sockaddr *,
                                     quicly_decoded_packet_t *);
quicly_error_t __wrap_quicly_receive(quicly_conn_t *conn, struct sockaddr *dest,
                                     struct sockaddr *src,
                                     quicly_decoded_packet_t *packet) {
  receive_calls++;
  if (receive_error) {
    quicly_error_t ret = receive_error;
    receive_error = 0;
    return ret;
  }
  return __real_quicly_receive(conn, dest, src, packet);
}
quicly_error_t __real_quicly_close(quicly_conn_t *, quicly_error_t,
                                   const char *);
quicly_error_t __wrap_quicly_close(quicly_conn_t *conn, quicly_error_t err,
                                   const char *reason) {
  close_calls++;
  return __real_quicly_close(conn, err, reason);
}
static void event(void *data, const transport_event_t *ev) {
  (void)data;
  if (ev->type == TRANSPORT_EVENT_DISCONNECTED) {
    disconnects++;
    last_error = ev->disconnect.info.raw_error;
    assert(ev->disconnect.quic_error == QUICLY_ERROR_IS_QUIC(last_error));
    assert(!ev->disconnect.info.remote &&
           !ev->disconnect.info.application_error);
    assert(ev->disconnect.info.reason &&
           strstr(ev->disconnect.info.reason, "failure"));
  }
}
static transport_config_t config(bool server) {
  transport_config_t c =
      transport_test_loopback_config(server, 19946, event, NULL);
  if (!server) {
    c.ep.reconnect_enabled = true;
    c.ep.reconnect_initial_delay_ms = 10;
    c.ep.reconnect_max_delay_ms = 100;
  }
  return c;
}
static void reset(void) {
  send_error = receive_error = last_error = 0;
  close_calls = receive_calls = disconnects = 0;
}
static void test_send_error(quicly_error_t error) {
  reset();
  transport_config_t c = config(false);
  transport_t *client = transport_create(&c);
  assert(client && client->client_conn);
  transport_disconnect_t info;
  assert(!transport_get_client_close(client, &info));
  send_error = error;
  transport_tick(client);
  assert(!send_error);
  if (error == QUICLY_ERROR_STATE_EXHAUSTION) {
    assert(close_calls == 1 && disconnects == 0 && client->client_conn);
    /* first send failed before application received a connection */
    assert(transport_get_client_close(client, &info));
    assert(!info.quic_error && !info.info.application_error &&
           !info.info.remote);
    assert(info.info.raw_error == error &&
           info.info.error_code == (uint64_t)error);
    assert(strcmp(info.info.reason, "send failure") == 0);
  } else {
    assert(close_calls == 0 && disconnects == 1 && !client->client_conn);
    assert(last_error == error && client->stats.ep.connections_closed == 1);
    assert(!transport_get_client_close(client, &info));
    assert(client->reconnect_at_ms > 0);
    client->reconnect_at_ms = transport_get_time_ms();
    transport_tick(client);
    assert(client->client_conn && client->stats.ep.reconnect_attempts == 1);
  }
  transport_destroy(client);
}
static void test_receive_error(quicly_error_t error) {
  reset();
  transport_config_t sc = config(true), cc = config(false);
  transport_t *server = transport_create(&sc), *client = transport_create(&cc);
  assert(server && client);
  receive_error = error;
  TRANSPORT_TICK_PAIR_UNTIL(client, server, !receive_error, 100, 1000);
  assert(receive_calls && !receive_error);
  if (error == QUICLY_ERROR_PACKET_IGNORED) {
    assert(!disconnects && !close_calls && server->conn_count == 1);
  } else if (error == QUICLY_ERROR_STATE_EXHAUSTION) {
    assert(!disconnects && close_calls == 1 && server->conn_count == 1);
  } else {
    assert(disconnects == 1 && close_calls == 0 && server->conn_count == 0);
    assert(last_error == error && server->stats.ep.connections_closed == 1);
    for (size_t i = 0; i < QLINQ_CONNECTION_CACHE_SLOTS; i++)
      assert(!server->connection_cache[i]);
  }
  transport_destroy(client);
  transport_destroy(server);
}
static void test_fractional_rtt(void) {
  transport_config_t c = config(false);
  transport_t *client = transport_create(&c);
  assert(client);
  quicly_path_stats_t live;
  assert(quicly_get_path_stats(client->client_conn->quic, 0, &live) == 0);
  assert(live.rtt.latest == 0.0f && live.rtt.smoothed > 0.0f);
  quicly_path_stats_t stats = {.cwnd = 12000,
                               .rtt = {.smoothed = 0.25f, .latest = 0.25f}};
  path_t fast = transport_path_estimate(&stats, 0, 0, 1000, 0);
  stats.rtt.smoothed = 0.75f;
  path_t slow = transport_path_estimate(&stats, 0, 0, 1000, 0);
  assert(fast.b == FP_FROM_INT(48000) && slow.b == FP_FROM_INT(16000));
  assert(fast.l > 0 && fast.l < slow.l && slow.l < FP_ONE / 1000);
  stats.rtt.smoothed = 0.01f;
  path_t ultra_fast = transport_path_estimate(&stats, 0, 0, 1000, 0);
  assert(ultra_fast.l == 1);
  stats.rtt = (quicly_rtt_t){0};
  path_t cold = transport_path_estimate(&stats, 0, 0, 1000, 0);
  assert(cold.b == FP_FROM_INT(100) && cold.l == FP_FROM_FLOAT(0.050f));
  stats.rtt.smoothed = NAN;
  assert(transport_path_estimate(&stats, 0, 0, 1000, 0).b == cold.b);
  transport_destroy(client);
}
static void test_native_ecn(void) {
  reset();
  transport_config_t sc = config(true), cc = config(false);
  transport_t *server = transport_create(&sc), *client = transport_create(&cc);
  assert(server && client);
  bool validated = false;
  for (unsigned i = 0; i < 1000; i++) {
    transport_tick(client);
    transport_tick(server);
    quicly_stats_t stats;
    assert(client->client_conn);
    assert(quicly_get_stats(client->client_conn->quic, &stats) == 0);
    if (stats.num_paths.ecn_validated &&
        stats.num_packets.acked_ecn_counts[0] != 0) {
      validated = true;
      break;
    }
    usleep(1000);
  }
  assert(validated && server->conn_count == 1);
  quicly_stats_t stats;
  assert(quicly_get_stats(server->conns[0]->quic, &stats) == 0);
  assert(stats.num_packets.received_ecn_counts[0] != 0);
  transport_destroy(client);
  transport_destroy(server);
}

static void test_stream_reset_and_stop_sending(void) {
  reset();
  transport_fixture_t f = {0};
  f.server.allow_disconnect = f.client.allow_disconnect = true;
  f.client.auth_token = "ok";
  transport_config_t sc = config(true), cc = config(false);
  sc.callback = cc.callback = fixture_event;
  sc.user_data = &f.server;
  cc.user_data = &f.client;
  fixture_create_configs(&f, &sc, &cc);
  transport_t *server = f.server.transport, *client = f.client.transport;

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "reset-test");
  fixture_subscribe(&f, &f.client, track);
  const uint8_t payload[64] = {1, 2, 3, 4};
  moq_object_t obj = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  assert(transport_publish(server, &obj));
  quicly_stream_t *recv_stream = NULL;
  for (unsigned i = 0; i < 200 && !recv_stream; i++) {
    transport_test_tick_pair(server, client, 1000);
    recv_stream = quicly_get_stream(client->client_conn->quic, 3);
  }
  assert(recv_stream);
  /* peer sends STOP_SENDING on server's unidirectional track stream 3 */
  quicly_request_stop(recv_stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0));
  /* server also resets another unidirectional stream toward client */
  quicly_stream_t *uni = NULL;
  assert(quicly_open_stream(server->conns[0]->quic, &uni, 1) == 0 && uni);
  quicly_reset_stream(uni, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0));
  for (unsigned i = 0; i < 100; i++)
    transport_test_tick_pair(client, server, 1000);
  assert(server->conn_count == 1 &&
         quicly_get_state(server->conns[0]->quic) < QUICLY_STATE_CLOSING &&
         quicly_get_state(client->client_conn->quic) < QUICLY_STATE_CLOSING);
  /* server can still publish again on a fresh unidirectional track stream */
  assert(transport_publish(server, &obj));
  for (unsigned i = 0; i < 50; i++)
    transport_test_tick_pair(server, client, 1000);
  assert(quicly_get_state(server->conns[0]->quic) < QUICLY_STATE_CLOSING);
  transport_disconnect_t info;
  assert(!transport_get_client_close(server, &info));
  transport_conn_stats_t stats;
  assert(transport_get_conn_stats(client, client->client_conn, &stats));
  assert(!stats.multipath_negotiated);
  transport_close_conn_with_error(server, server->conns[0],
                                  TRANSPORT_APP_ERROR_PROTOCOL, "peer reason");
  TRANSPORT_TICK_PAIR_UNTIL(
      server, client, transport_get_client_close(client, &info), 1000, 1000);
  assert(transport_get_client_close(client, &info));
  assert(info.quic_error && info.info.application_error && info.info.remote);
  assert(info.info.error_code ==
         QUICLY_ERROR_GET_ERROR_CODE(TRANSPORT_APP_ERROR_PROTOCOL));
  assert(info.info.raw_error == TRANSPORT_APP_ERROR_PROTOCOL);
  assert(info.info.offending_frame_type == UINT64_MAX &&
         !strcmp(info.info.reason, "peer reason"));
  fixture_destroy(&f);
}

static size_t received_stream, received_datagram;
static void count_lane(fixture_endpoint_t *ep, const transport_event_t *ev) {
  (void)ep;
  if (ev->type == TRANSPORT_EVENT_OBJECT) {
    if (ev->track_id.flags & MOQ_TRACK_FLAG_RELIABLE)
      received_stream++;
    else
      received_datagram++;
  }
}

static void test_mixed_one_packet_turns(void) {
  transport_fixture_t f;
  fixture_create(&f, 19949, NULL, NULL);
  f.server.transport->limits.max_packets_per_service = 1;
  f.client.on_event = count_lane;
  moq_track_id_t reliable =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "stream");
  moq_track_id_t datagram = transport_test_track(MOQ_TRACK_DATA, 0, "dgram");
  fixture_subscribe(&f, &f.client, reliable);
  fixture_subscribe(&f, &f.client, datagram);
  uint8_t payload[1100] = {9};
  moq_object_t obj = {
      .track_id = datagram, .data = payload, .size = sizeof(payload)};
  for (size_t i = 0; i < 40; ++i) {
    obj.object_id = i;
    assert(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
  }

  /* control generated after datagram admission runs ahead of queued data */
  moq_track_id_t control = transport_test_track(MOQ_TRACK_DATA, 0, "request");
  assert(transport_subscribe_conn(f.server.transport, f.server.conn, control));
  quicly_datagram_scheduler_t *sched =
      f.server.transport->quic_ctx.datagram_scheduler;
  assert(!sched->can_send(sched, f.server.conn->quic, 0, 1200));
  FIXTURE_PUMP_UNTIL(&f, f.client.subscriptions == 1, 20);
  assert(f.client.subscriptions == 1 && received_datagram < 8);

  obj.track_id = reliable;
  for (size_t i = 0; i < 40; ++i) {
    obj.object_id = i;
    assert(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
  }
  size_t dgram_at_start = received_datagram;
  /* both lanes preloaded; neither can exhaust the first 20 single-pkt turns */
  for (size_t turn = 0; turn < 20; ++turn)
    fixture_tick(&f);
  assert(received_stream >= 4 && received_datagram >= dgram_at_start + 4);
  FIXTURE_PUMP_UNTIL(&f, received_stream == 40 && received_datagram == 40, 200);
  assert(received_stream == 40 && received_datagram == 40);
  fixture_destroy(&f);
}

/* negative DRR balance cannot stall datagrams when STREAM is MAX_DATA blocked
 */
static void test_flow_blocked_stream_yields(void) {
  transport_fixture_t f = {0};
  transport_config_t sc =
      transport_test_loopback_config(true, 19949, fixture_event, &f.server);
  transport_config_t cc =
      transport_test_loopback_config(false, 19949, fixture_event, &f.client);
  f.server.server = true;
  f.server.transport = transport_create(&sc);
  assert(f.server.transport);
  f.server.transport->quic_ctx.transport_params.max_data = 4096;
  f.server.transport->quic_ctx.transport_params.max_stream_data.uni = 8192;
  f.client.transport = transport_create(&cc);
  assert(f.client.transport);
  FIXTURE_PUMP_UNTIL(&f, f.server.authenticated && f.client.authenticated,
                     2000);
  assert(f.server.authenticated && f.client.authenticated);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "blocked");
  fixture_subscribe(&f, &f.server, track);
  for (size_t i = 0; i < 10; ++i)
    fixture_tick(&f);
  uint8_t payload[1000] = {7};
  moq_object_t obj = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  for (uint64_t i = 0; i < 8; ++i) {
    obj.object_id = i;
    assert(transport_publish_ex(f.client.transport, &obj) == QLINQ_SEND_SENT);
  }
  for (size_t i = 0; i < 6; ++i)
    transport_tick(f.client.transport);
  transport_conn_t *conn = f.client.conn;
  assert(quicly_is_blocked(conn->quic));
  conn->dgram_drr_deficit = -600;
  assert(transport_queue_datagram(conn, 0, ptls_iovec_init(payload, 64)));
  quicly_datagram_scheduler_t *sched =
      f.client.transport->quic_ctx.datagram_scheduler;
  assert(sched->can_send(sched, conn->quic, 0, 1200));
  transport_tick(f.client.transport);
  assert(conn->dgram_stage_count == 0 && conn->dgram_drr_deficit == -600);
  fixture_destroy(&f);
}

static void test_abandoned_pull_restores_credit(void) {
  transport_fixture_t f = {0};
  transport_config_t sc =
      transport_test_loopback_config(true, 19946, fixture_event, &f.server);
  transport_config_t cc =
      transport_test_loopback_config(false, 19946, fixture_event, &f.client);
  sc.ep.congestion_control = QLINQ_CC_BBR;
  fixture_create_configs(&f, &sc, &cc);
  transport_conn_t *conn = f.server.conn;
  quicly_stats_t stats;
  assert(quicly_get_stats(conn->quic, &stats) == 0 &&
         stats.cc.type == &quicly_cc_type_bbr);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "mixed");
  fixture_subscribe(&f, &f.client, track);
  for (size_t i = 0; i < 10; ++i)
    fixture_tick(&f);

  uint8_t buf[64] = {4};
  moq_object_t obj = {.track_id = track, .data = buf, .size = sizeof(buf)};
  assert(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
  assert(transport_queue_datagram(conn, 0, ptls_iovec_init(buf, sizeof(buf))));
  quicly_datagram_scheduler_t *sched =
      f.server.transport->quic_ctx.datagram_scheduler;
  size_t length;
  uint64_t token, retry;
  int isolate;
  assert(sched->peek(sched, conn->quic, 0, 1200, &length, &token, &isolate));
  assert(length == sizeof(buf));
  int64_t initial = conn->dgram_drr_deficit;
  fail_bbr_commit = conn;
  quicly_address_t dest, src;
  uint8_t packets[2048];
  struct iovec dgram;
  size_t count = 1;
  assert(__real_quicly_send(conn->quic, &dest, &src, &dgram, &count, packets,
                            sizeof(packets)) ==
         QUICLY_TRANSPORT_ERROR_INTERNAL);
  assert(count == 0 && fail_bbr_commit == NULL);
  assert(deficit_at_failed_commit == initial - (int64_t)sizeof(buf));
  assert(conn->dgram_drr_deficit == initial);
  assert(sched->peek(sched, conn->quic, 0, 1200, &length, &retry, &isolate));
  assert(token == retry && length == sizeof(buf));
  fixture_destroy(&f);
}

int main(void) {
  test_native_ecn();
  test_fractional_rtt();
  test_stream_reset_and_stop_sending();
  test_mixed_one_packet_turns();
  test_flow_blocked_stream_yields();
  test_abandoned_pull_restores_credit();
  test_send_error(PTLS_ERROR_NO_MEMORY);
  test_send_error(QUICLY_TRANSPORT_ERROR_INTERNAL);
  test_send_error(QUICLY_ERROR_STATE_EXHAUSTION);
  test_receive_error(PTLS_ERROR_NO_MEMORY);
  test_receive_error(QUICLY_ERROR_PACKET_IGNORED);
  test_receive_error(QUICLY_ERROR_STATE_EXHAUSTION);
  puts("===QUICLY INTEGRATION OK===");
  return 0;
}
