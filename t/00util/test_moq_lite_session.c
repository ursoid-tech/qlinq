#include "qlinq_fixture.h"
#include "qlinq_internal.h"
#include "moq_lite_fixture.h"

#include <stdio.h>

static void shutdown_case(bool finish, uint16_t port) {
  transport_fixture_t f = {0};
  lite_fixture_create(&f, port);
  fixture_subscribe(&f, &f.client, lite_fixture_track);
  for (int i = 0; i < 10; i++)
    fixture_tick(&f);
  f.client.skip_payload_copy = true;
  f.client.allow_disconnect = f.server.allow_disconnect = true;
  static uint8_t data[65536];
  moq_object_t obj = {
      .track_id = lite_fixture_track, .data = data, .size = sizeof(data)};
  for (int i = 0; i < 8; i++) {
    obj.object_id = i;
    assert(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
  }
  if (finish)
    assert(transport_finish_track(f.server.transport, lite_fixture_track));
  transport_shutdown(f.server.transport, "done");
  transport_shutdown(f.server.transport,
                     "done"); /* idempotent while draining */
  for (int i = 0; i < 1000 && !f.client.disconnected; i++)
    fixture_tick(&f);

  assert(f.client.disconnected == 1);
  assert(f.client.objects == 8);
  assert(f.client.total_bytes == sizeof(data) * 8);
  assert(f.client.track_ends == 1);
  fixture_destroy(&f);
}

static qlinq_scheduler_result_t
defer_datagrams(void *data, qlinq_endpoint_t *endpoint,
                const qlinq_scheduler_datagram_input_t *input,
                qlinq_scheduler_datagram_plan_t *plan) {
  (void)data;
  (void)endpoint;
  (void)input;
  (void)plan;
  return QLINQ_SCHEDULER_DEFER;
}

static void scheduler_case(void) {
  qlinq_context_t *context = qlinq_context_create(NULL);
  assert(context);
  qlinq_endpoint_config_t config =
      qlinq_test_endpoint_config(true, 29516, "test");
  qlinq_scheduler_ops_t ops = {.version = QLINQ_SCHEDULER_OPS_VERSION,
                               .struct_size = sizeof(ops),
                               .name = "defer",
                               .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM,
                               .plan_datagram = defer_datagrams};
  config.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  config.scheduler_ops = &ops;
  qlinq_endpoint_t *endpoint = qlinq_listen(context, &config);
  assert(endpoint);
  qlinq_stream_config_t cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "live/data");
  assert(!qlinq_publish(endpoint, &cfg));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  assert(qlinq_subscribe(endpoint, &cfg));
  cfg.delivery = QLINQ_DELIVERY_RELIABLE;
  assert(qlinq_publish(endpoint, &cfg));
  qlinq_context_destroy(context);
}

static void rejected_subscription(qlinq_delivery_t delivery, uint16_t port) {
  qlinq_context_t *context = qlinq_context_create(NULL);
  assert(context);
  qlinq_endpoint_config_t sc = qlinq_test_endpoint_config(true, port, "test");
  qlinq_endpoint_config_t cc = qlinq_test_endpoint_config(false, port, "test");
  sc.protocol = cc.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *server = qlinq_listen(context, &sc);
  qlinq_endpoint_t *client = qlinq_connect(context, &cc);
  assert(server && client);
  qlinq_stream_config_t cfg =
      qlinq_test_stream_config(QLINQ_CONTENT_DATA, delivery, "live/data");
  qlinq_stream_t *pub = qlinq_publish(server, &cfg);
  cfg.single_publisher = true;
  qlinq_stream_t *sub = qlinq_subscribe(client, &cfg);
  assert(pub && sub && qlinq_test_wait_joined(context, pub, 500, 2));
  transport_t *transport = qlinq_endpoint_transport(server);
  assert(transport && transport->conn_count == 1);
  quicly_stream_t *ctrl = quicly_get_stream(transport->conns[0]->quic, 4);
  assert(ctrl);
  quicly_reset_stream(ctrl, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(
                                MOQ_LITE_STREAM_NOT_FOUND));
  unsigned failures = 0;
  for (int i = 0; i < 50; ++i) {
    qlinq_status_t status = qlinq_service(context, 2);
    assert(status >= QLINQ_STATUS_OK || status == QLINQ_STATUS_STATE);
    if (status == QLINQ_STATUS_STATE)
      assert(failures == 0);
    qlinq_event_t ev;
    while (qlinq_next_event(context, &ev)) {
      assert(ev.type != QLINQ_EVENT_PEER_DISCONNECTED &&
             ev.type != QLINQ_EVENT_SUBSCRIBER_JOINED);
      if (ev.type == QLINQ_EVENT_ERROR) {
        assert(ev.stream == sub && ev.endpoint == client && ev.peer_id);
        assert(ev.status == QLINQ_STATUS_STATE);
        ++failures;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(failures == 1);
  qlinq_stream_close(sub);
  assert(qlinq_subscribe(client, &cfg));
  assert(qlinq_test_wait_joined(context, pub, 500, 2));
  qlinq_context_destroy(context);
}

static void rejected_subscription_failover(uint16_t port) {
  qlinq_context_t *context = qlinq_context_create(NULL);
  assert(context);
  qlinq_endpoint_config_t lc = qlinq_test_endpoint_config(true, port, "test");
  qlinq_endpoint_config_t pc = qlinq_test_endpoint_config(false, port, "test");
  lc.protocol = pc.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *listener = qlinq_listen(context, &lc);
  qlinq_endpoint_t *peer1 = qlinq_connect(context, &pc);
  assert(listener && peer1);

  qlinq_stream_config_t scfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "live/failover");
  qlinq_stream_t *pub1 = qlinq_publish(peer1, &scfg);
  scfg.single_publisher = true;
  qlinq_stream_t *sub = qlinq_subscribe(listener, &scfg);
  assert(pub1 && sub && qlinq_test_wait_joined(context, pub1, 500, 2));

  /* peer1 rejects the subscription */
  transport_t *p1_tp = qlinq_endpoint_transport(peer1);
  assert(p1_tp && p1_tp->client_conn);
  quicly_stream_t *ctrl = quicly_get_stream(p1_tp->client_conn->quic, 1);
  assert(ctrl);
  quicly_reset_stream(ctrl, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(
                                MOQ_LITE_STREAM_NOT_FOUND));
  unsigned rejections = 0;
  for (int i = 0; i < 60 && rejections == 0; ++i) {
    qlinq_status_t st = qlinq_service(context, 2);
    assert(st >= QLINQ_STATUS_OK || st == QLINQ_STATUS_STATE);
    qlinq_event_t ev;
    while (qlinq_next_event(context, &ev)) {
      if (ev.type == QLINQ_EVENT_ERROR && ev.stream == sub)
        rejections++;
      qlinq_event_release(&ev);
    }
  }
  assert(rejections == 1);

  /* a replacement peer2 connects; the open single_publisher stream fails over
   * cleanly instead of staying permanently stopped */
  qlinq_endpoint_t *peer2 = qlinq_connect(context, &pc);
  scfg.single_publisher = false;
  qlinq_stream_t *pub2 = qlinq_publish(peer2, &scfg);
  assert(peer2 && pub2 && qlinq_test_wait_joined(context, pub2, 500, 2));
  const uint8_t msg[] = "failover-ok";
  qlinq_record_t rec = {
      .group_id = 0, .sequence = 0, .data = msg, .size = sizeof(msg) - 1U};
  assert(qlinq_stream_send(pub2, &rec) == QLINQ_SEND_SENT);
  bool got = false;
  for (int i = 0; i < 200 && !got; ++i) {
    assert(qlinq_service(context, 2) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(context, &ev)) {
      if (ev.endpoint == listener && ev.type == QLINQ_EVENT_RECORD &&
          ev.record.size == sizeof(msg) - 1U)
        got = true;
      qlinq_event_release(&ev);
    }
  }
  assert(got);
  qlinq_context_destroy(context);
}

int main(void) {
  rejected_subscription(QLINQ_DELIVERY_RELIABLE, 29517);
  rejected_subscription(QLINQ_DELIVERY_DATAGRAM, 29518);
  rejected_subscription_failover(29519);
  scheduler_case();
  shutdown_case(true, 29493);
  shutdown_case(false, 29515);
  puts("===MOQ LITE SESSION OK===");
  return 0;
}
