#include "moq_lite_fixture.h"
#include "portable_sockets.h"
#include "qlinq_bridge.h"
#include "qlinq_fixture.h"
#include "qlinq_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition, message)                                              \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "moq_lite bridge test failed (line %d): %s\n", __LINE__, \
              message);                                                        \
      return 1;                                                                \
    }                                                                          \
  } while (0)

typedef struct {
  size_t joined;
  size_t records;
  uint8_t payloads[2];
} bridge_obs_t;

static void drain_events(qlinq_context_t *ctx, qlinq_endpoint_t *publisher,
                         qlinq_endpoint_t *subscriber, bridge_obs_t *obs) {
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev)) {
    if (ev.endpoint == publisher && ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
      ++obs->joined;
    if (ev.endpoint == subscriber && ev.type == QLINQ_EVENT_RECORD) {
      assert(obs->records < 2 && ev.record.size == 1 && ev.record.data);
      obs->payloads[obs->records++] = *(const uint8_t *)ev.record.data;
    }
    qlinq_event_release(&ev);
  }
}

static int
run_mixed_bridge_case(uint16_t up_port, uint16_t dn_port,
                      qlinq_protocol_t up_proto, qlinq_delivery_t up_delivery,
                      qlinq_protocol_t dn_proto, qlinq_delivery_t dn_delivery,
                      qlinq_content_type_t content, bool propagate_end) {
  const char *secret = "bridge-secret";
  const char *track = "demo/bridge";

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create bridge test context");

  qlinq_endpoint_config_t pub_cfg =
      qlinq_test_endpoint_config(true, up_port, secret);
  pub_cfg.protocol = up_proto;
  qlinq_endpoint_t *pub_ep = qlinq_listen(ctx, &pub_cfg);
  CHECK(pub_ep != NULL, "listen upstream publisher");
  qlinq_stream_config_t pub_sc =
      qlinq_test_stream_config(content, up_delivery, track);
  qlinq_stream_t *pub_s = qlinq_publish(pub_ep, &pub_sc);
  CHECK(pub_s != NULL, "publish upstream stream");

  qlinq_bridge_config_t bcfg = {
      .upstream = {.listen = false,
                   .endpoint =
                       qlinq_test_endpoint_config(false, up_port, secret),
                   .stream =
                       qlinq_test_stream_config(content, up_delivery, track)},
      .downstream = {.listen = true,
                     .endpoint =
                         qlinq_test_endpoint_config(true, dn_port, secret),
                     .stream =
                         qlinq_test_stream_config(content, dn_delivery, track)},
      .propagate_track_end = propagate_end,
  };
  bcfg.upstream.endpoint.protocol = up_proto;
  bcfg.downstream.endpoint.protocol = dn_proto;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  CHECK(bridge != NULL, "open mixed-protocol bridge");

  qlinq_endpoint_config_t sub_cfg =
      qlinq_test_endpoint_config(false, dn_port, secret);
  sub_cfg.protocol = dn_proto;
  qlinq_endpoint_t *sub_ep = qlinq_connect(ctx, &sub_cfg);
  CHECK(sub_ep != NULL, "connect downstream subscriber");
  qlinq_stream_config_t sub_sc =
      qlinq_test_stream_config(content, dn_delivery, track);
  qlinq_stream_t *sub_s = qlinq_subscribe(sub_ep, &sub_sc);
  CHECK(sub_s != NULL, "subscribe downstream stream");

  bridge_obs_t obs = {0};
  qlinq_bridge_stats_t bstats = {0};
  for (unsigned i = 0;
       i < 400 && !(obs.joined >= 1 && bstats.downstream_subscribers >= 1 &&
                    bstats.upstream_subscribed);
       i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service bridge handshake");
    CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
          "bridge service handshake");
    drain_events(ctx, pub_ep, sub_ep, &obs);
    CHECK(qlinq_bridge_get_stats(bridge, &bstats), "bridge stats handshake");
  }
  CHECK(obs.joined >= 1 && bstats.downstream_subscribers >= 1 &&
            bstats.upstream_subscribed,
        "bridge established mixed-protocol upstream and downstream");

  for (int i = 0; i < 10; ++i) {
    qlinq_service(ctx, 1);
    qlinq_bridge_service(bridge, 1);
    qlinq_test_drain_events(ctx);
  }
  transport_conn_t *conn = qlinq_endpoint_transport(pub_ep)->conns[0];
  lite_fixture_send_group(conn, 1, 1);
  if (propagate_end) {
    quicly_stream_t *sub = quicly_get_stream(conn->quic, 4);
    assert(sub);
    uint8_t buf[64];
    size_t n = 0;
    moq_lite_subscribe_end_t e = {.group_end = 2};
    assert(moq_lite_encode_subscribe_end(buf, sizeof(buf), &e, &n) ==
           MOQ_LITE_OK);
    assert(
        transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
  }
  bool sent_missing = false;
  for (int i = 0; i < 400; ++i) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service endpoints");
    int ret = qlinq_bridge_service(bridge, 1);
    drain_events(ctx, pub_ep, sub_ep, &obs);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    CHECK(ret == QLINQ_STATUS_OK, "bridge remains live after reordered input");
    if (!sent_missing && bstats.records_received == 1) {
      CHECK(!bstats.completed, "end waits for missing group");
      lite_fixture_send_group(conn, 0, true);
      sent_missing = true;
    }
    if (obs.records == 2 && (!propagate_end || bstats.completed))
      break;
  }
  CHECK(bstats.records_received == 2 && bstats.records_forwarded == 2,
        "both reordered groups forwarded");
  CHECK(obs.records == 2, "downstream receives both records");
  CHECK(obs.payloads[0] == 0x42 && obs.payloads[1] == 0x41,
        "payloads retain input delivery order");
  if (propagate_end)
    CHECK(bstats.completed, "one-shot completes after both groups");

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
  return 0;
}
int main(void) {
  qlinq_delivery_t deliveries[] = {QLINQ_DELIVERY_RATELESS,
                                   QLINQ_DELIVERY_FIXEDRATE};
  qlinq_content_type_t contents[] = {QLINQ_CONTENT_DATA, QLINQ_CONTENT_VIDEO};
  unsigned idx = 0;
  for (unsigned c = 0; c < 2; c++) {
    for (unsigned d = 0; d < 2; d++) {
      for (unsigned end = 0; end < 2; end++) {
        if (run_mixed_bridge_case(29500 + 2 * idx, 29501 + 2 * idx,
                                  QLINQ_PROTOCOL_MOQ_LITE_07,
                                  QLINQ_DELIVERY_RELIABLE, QLINQ_PROTOCOL_V2,
                                  deliveries[d], contents[c], end))
          return 1;
        idx++;
      }
    }
  }
  puts("===MOQ LITE BRIDGE OK===");
  return 0;
}
