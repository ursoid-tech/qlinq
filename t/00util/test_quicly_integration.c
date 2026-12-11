#include "transport_fixture.h"
#include "transport_paths.h"
#include "quicly/cc.h"
#include <math.h>
#include <stdio.h>

/* exercise connection lifecycle with injected return values */
static quicly_error_t send_error, receive_error;
static int fail_bbr_packet_sent;
static unsigned close_calls, receive_calls, disconnects;
static quicly_error_t last_error;

int __real_quicly_bbr_packet_sent(quicly_cc_t *, quicly_bbr_packet_t *,
                                  uint16_t, uint32_t, uint64_t, double);
int __wrap_quicly_bbr_packet_sent(quicly_cc_t *cc, quicly_bbr_packet_t *pkt,
                                  uint16_t bytes, uint32_t inflight,
                                  uint64_t pn, double now) {
  if (fail_bbr_packet_sent) {
    fail_bbr_packet_sent = 0;
    return 0;
  }
  return __real_quicly_bbr_packet_sent(cc, pkt, bytes, inflight, pn, now);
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

typedef struct {
  size_t offered;
  int fail_write_on_call;
  int write_calls;
  int isolate;
  unsigned commits;
  unsigned abandons;
  uint64_t last_committed_token;
  uint8_t last_has_other_dgrams;
  uint64_t last_abandoned_token;
} mock_dsched_state_t;

static mock_dsched_state_t mock_ds;

static int mock_ds_can_send(quicly_datagram_scheduler_t *sched,
                            quicly_conn_t *conn, size_t path_index,
                            size_t max_payload_size) {
  (void)sched;
  (void)conn;
  (void)path_index;
  (void)max_payload_size;
  return mock_ds.offered != 0;
}

static int mock_ds_peek(quicly_datagram_scheduler_t *sched, quicly_conn_t *conn,
                        size_t path_index, size_t max_payload_size,
                        size_t *out_len, uint64_t *out_tok, int *out_iso) {
  (void)sched;
  (void)conn;
  (void)path_index;
  if (mock_ds.offered == 0 || max_payload_size < 32U)
    return 0;
  *out_len = 32U;
  *out_tok = 100U + (uint64_t)mock_ds.write_calls;
  *out_iso = mock_ds.isolate;
  return 1;
}

static int mock_ds_write(quicly_datagram_scheduler_t *sched,
                         quicly_conn_t *conn, size_t path_index, uint64_t tok,
                         uint8_t *dst, size_t len) {
  (void)sched;
  (void)conn;
  (void)path_index;
  mock_ds.write_calls++;
  if (mock_ds.write_calls == mock_ds.fail_write_on_call)
    return -1;
  if (mock_ds.offered > 0)
    mock_ds.offered--;
  memset(dst, (int)(tok & 0xffU), len);
  return 0;
}

static void mock_ds_commit(quicly_datagram_scheduler_t *sched,
                           quicly_conn_t *conn, size_t path_index,
                           const quicly_datagram_packetized_t *recs,
                           size_t num_recs) {
  (void)sched;
  (void)conn;
  (void)path_index;
  mock_ds.commits += (unsigned)num_recs;
  if (num_recs != 0) {
    mock_ds.last_committed_token = recs[num_recs - 1].token;
    mock_ds.last_has_other_dgrams =
        recs[num_recs - 1].has_other_datagram_frames;
  }
}

static void mock_ds_abandon(quicly_datagram_scheduler_t *sched,
                            quicly_conn_t *conn, size_t path_index,
                            const quicly_datagram_packetized_t *recs,
                            size_t num_recs) {
  (void)sched;
  (void)conn;
  (void)path_index;
  mock_ds.abandons += (unsigned)num_recs;
  if (num_recs != 0)
    mock_ds.last_abandoned_token = recs[num_recs - 1].token;
}

static size_t mock_ds_count_path(quicly_datagram_scheduler_t *sched,
                                 quicly_conn_t *conn, size_t path_index) {
  (void)sched;
  (void)conn;
  return path_index == 0 ? mock_ds.offered : 0U;
}

static quicly_datagram_scheduler_t mock_dgram_scheduler = {
    .can_send = mock_ds_can_send,
    .peek = mock_ds_peek,
    .write = mock_ds_write,
    .commit = mock_ds_commit,
    .abandon = mock_ds_abandon,
    .count_path = mock_ds_count_path,
};

static void test_datagram_scheduler_write_fail_and_commit_order(void) {
  reset();
  fail_bbr_packet_sent = 0;
  transport_config_t sc = config(true), cc = config(false);
  sc.ep.congestion_control = QLINQ_CC_BBR;
  cc.ep.congestion_control = QLINQ_CC_BBR;
  transport_t *server = transport_create(&sc), *client = transport_create(&cc);
  assert(server && client);
  TRANSPORT_TICK_PAIR_UNTIL(
      client, server,
      server->conn_count == 1 && client->client_conn &&
          quicly_get_datagram_frame_mtu(client->client_conn->quic, 0) > 0,
      200, 1000);
  /* settle any post-handshake ACKs so the client connection is completely idle
   */
  for (unsigned i = 0; i < 10; i++)
    transport_test_tick_pair(client, server, 1000);

  quicly_conn_t *qconn = client->client_conn->quic;
  quicly_datagram_scheduler_t *orig_sched = client->quic_ctx.datagram_scheduler;
  quicly_path_scheduler_t *orig_psched = client->quic_ctx.path_scheduler;
  client->quic_ctx.datagram_scheduler = &mock_dgram_scheduler;
  client->quic_ctx.path_scheduler = NULL;

  quicly_address_t dest, src;
  struct iovec dgrams[4];
  uint8_t buf[6144];

  /* 1. idle connection provider write failure (-1) leaves zero open packets */
  mock_ds = (mock_dsched_state_t){
      .offered = 1, .fail_write_on_call = 1, .isolate = 1};
  size_t num_dgrams = 4;
  assert(__real_quicly_send(qconn, &dest, &src, dgrams, &num_dgrams, buf,
                            sizeof(buf)) == 0);
  assert(num_dgrams == 0 && mock_ds.write_calls == 1 && mock_ds.commits == 0 &&
         mock_ds.abandons == 0);

  /* 2. second record write failure inside an open packet commits first record
   */
  mock_ds = (mock_dsched_state_t){
      .offered = 2, .fail_write_on_call = 2, .isolate = 0};
  num_dgrams = 4;
  assert(__real_quicly_send(qconn, &dest, &src, dgrams, &num_dgrams, buf,
                            sizeof(buf)) == 0);
  assert(num_dgrams == 1 && mock_ds.write_calls == 2 && mock_ds.commits == 1 &&
         mock_ds.abandons == 0 && mock_ds.last_committed_token == 100U);

  /* 3. push-API datagram + non-isolated pull marks has_other_datagram_frames;
   *    push-API datagram + isolated pull splits into 2 separate UDP packets */
  uint8_t native_payload[24] = {0x5a};
  ptls_iovec_t native_vec =
      ptls_iovec_init(native_payload, sizeof(native_payload));
  quicly_send_datagram_frames_path(qconn, 0, &native_vec, 1);
  mock_ds = (mock_dsched_state_t){.offered = 1, .isolate = 0};
  num_dgrams = 4;
  assert(__real_quicly_send(qconn, &dest, &src, dgrams, &num_dgrams, buf,
                            sizeof(buf)) == 0);
  assert(num_dgrams == 1 && mock_ds.commits == 1 &&
         mock_ds.last_has_other_dgrams == 1);

  quicly_send_datagram_frames_path(qconn, 0, &native_vec, 1);
  mock_ds = (mock_dsched_state_t){.offered = 1, .isolate = 1};
  num_dgrams = 4;
  assert(__real_quicly_send(qconn, &dest, &src, dgrams, &num_dgrams, buf,
                            sizeof(buf)) == 0);
  assert(num_dgrams == 2 && mock_ds.commits == 1 &&
         mock_ds.last_has_other_dgrams == 0);

  /* 4. fallible BBR bookkeeping failure in commit_send_packet abandons record
   *    without firing commit */
  mock_ds = (mock_dsched_state_t){.offered = 1, .isolate = 1};
  fail_bbr_packet_sent = 1;
  num_dgrams = 4;
  assert(__real_quicly_send(qconn, &dest, &src, dgrams, &num_dgrams, buf,
                            sizeof(buf)) == QUICLY_TRANSPORT_ERROR_INTERNAL);
  assert(num_dgrams == 0 && mock_ds.commits == 0 && mock_ds.abandons == 1 &&
         mock_ds.last_abandoned_token == 100U);

  mock_ds = (mock_dsched_state_t){0};
  client->quic_ctx.datagram_scheduler = orig_sched;
  client->quic_ctx.path_scheduler = orig_psched;
  transport_destroy(client);
  transport_destroy(server);
}

int main(void) {
  test_native_ecn();
  test_fractional_rtt();
  test_stream_reset_and_stop_sending();
  test_datagram_scheduler_write_fail_and_commit_order();
  test_send_error(PTLS_ERROR_NO_MEMORY);
  test_send_error(QUICLY_TRANSPORT_ERROR_INTERNAL);
  test_send_error(QUICLY_ERROR_STATE_EXHAUSTION);
  test_receive_error(PTLS_ERROR_NO_MEMORY);
  test_receive_error(QUICLY_ERROR_PACKET_IGNORED);
  test_receive_error(QUICLY_ERROR_STATE_EXHAUSTION);
  puts("===QUICLY INTEGRATION OK===");
  return 0;
}
