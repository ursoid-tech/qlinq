#include "qlinq_bridge.h"

#include "transport.h"
#include "transport_internal.h"
#include "transport_recovery.h"
#include "transport_stream.h"
#include "transport_wire.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_config_validation(void) {
  assert(qlinq_bridge_open(NULL) == NULL);

  qlinq_bridge_config_t base = {
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19810,
                                .security = {.shared_secret = "up",
                                             .shared_secret_size = 2,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19811,
                       .security = {.shared_secret = "down",
                                    .shared_secret_size = 4,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true},
                       .group_delivery = {.enabled = true,
                                          .group_address = "232.42.42.21",
                                          .port = 19911,
                                          .interface_address = "127.0.0.1"}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "feed"}}};

  /* reject reliable delivery on downstream flexicast leg */
  qlinq_bridge_config_t bad = base;
  bad.downstream.stream.delivery = QLINQ_DELIVERY_RELIABLE;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject reliable delivery on upstream flexicast leg */
  bad = base;
  bad.upstream.endpoint.group_delivery.enabled = true;
  bad.upstream.stream.delivery = QLINQ_DELIVERY_RELIABLE;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject listening upstream flexicast leg */
  bad = base;
  bad.upstream.listen = true;
  bad.upstream.endpoint.remote_address_count = 0;
  bad.upstream.endpoint.security.certificate_file = "t/assets/server.crt";
  bad.upstream.endpoint.security.private_key_file = "t/assets/server.key";
  bad.upstream.endpoint.group_delivery.enabled = true;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject downstream flexicast without group address */
  bad = base;
  bad.downstream.endpoint.group_delivery.group_address = NULL;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject group fields when group_delivery is disabled */
  bad = base;
  bad.downstream.endpoint.group_delivery.enabled = false;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject listener without TLS certificate */
  bad = base;
  bad.downstream.endpoint.security.certificate_file = NULL;
  bad.downstream.endpoint.security.private_key_file = NULL;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject listening upstream leg allowing multiple publishers */
  bad = base;
  bad.upstream.listen = true;
  bad.upstream.endpoint.remote_address_count = 0;
  bad.upstream.endpoint.security.certificate_file = "t/assets/server.crt";
  bad.upstream.endpoint.security.private_key_file = "t/assets/server.key";
  bad.upstream.endpoint.limits.max_connections = 2;
  assert(qlinq_bridge_open(&bad) == NULL);
}

static size_t drain_rx_records(qlinq_context_t *ctx, qlinq_stream_t *target,
                               uint8_t *buf, size_t cap, size_t *offset) {
  size_t count = 0;
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev)) {
    if (ev.type == QLINQ_EVENT_RECORD && ev.stream == target) {
      assert(*offset + ev.record.size <= cap);
      memcpy(buf + *offset, ev.record.data, ev.record.size);
      *offset += ev.record.size;
      count++;
    }
    qlinq_event_release(&ev);
  }
  return count;
}

static void drain_other_events(qlinq_context_t *ctx) {
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev))
    qlinq_event_release(&ev);
}

/* test p2p reliable -> flexicast rateless with demand gating and separate PKI
 */
static void test_p2p_to_flexicast_demand_gate(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t wan_src_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = 19820,
      .security = {.shared_secret = "wan-secret",
                   .shared_secret_size = 10,
                   .certificate_file = "t/assets/verified.crt",
                   .private_key_file = "t/assets/verified.key",
                   .trust_store_file = "t/assets/verified.crt",
                   .verify_peer = true}};
  qlinq_endpoint_t *wan_src = qlinq_listen(ctx, &wan_src_cfg);
  assert(wan_src != NULL);

  qlinq_stream_config_t wan_stream_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                          .delivery = QLINQ_DELIVERY_RELIABLE,
                                          .name = "wan/feed"};
  qlinq_stream_t *wan_pub = qlinq_publish(wan_src, &wan_stream_cfg);
  assert(wan_pub != NULL);

  qlinq_bridge_config_t bridge_cfg = {
      .min_downstream_subscribers = 2,
      .eager_subscribe = false,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19820,
                                .security = {.shared_secret = "wan-secret",
                                             .shared_secret_size = 10,
                                             .certificate_file =
                                                 "t/assets/verified.crt",
                                             .private_key_file =
                                                 "t/assets/verified.key",
                                             .trust_store_file =
                                                 "t/assets/verified.crt",
                                             .verify_peer = true}},
                   .stream = wan_stream_cfg},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19821,
                       .security = {.shared_secret = "lan-secret",
                                    .shared_secret_size = 10,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true},
                       .group_delivery = {.enabled = true,
                                          .group_address = "232.42.42.22",
                                          .port = 19921,
                                          .interface_address = "127.0.0.1"}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "lan/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bridge_cfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t lan_rx_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19821,
      .security = {.shared_secret = "lan-secret",
                   .shared_secret_size = 10,
                   .allow_insecure_peer = true},
      .group_delivery = {.enabled = true, .interface_address = "127.0.0.1"}};

  qlinq_endpoint_t *rx1_ep = qlinq_connect(ctx, &lan_rx_cfg);
  assert(rx1_ep != NULL);
  qlinq_stream_config_t lan_stream_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                          .delivery = QLINQ_DELIVERY_RATELESS,
                                          .name = "lan/feed"};
  qlinq_stream_t *rx1_sub = qlinq_subscribe(rx1_ep, &lan_stream_cfg);
  assert(rx1_sub != NULL);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 150; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 1 && bstats.downstream_subscribers == 1)
      break;
  }
  assert(bstats.upstream_connections == 1);
  assert(bstats.downstream_subscribers == 1);
  /* threshold is 2, so upstream must still be unsubscribed */
  assert(!bstats.upstream_subscribed);
  assert(bstats.upstream_subscriptions == 0);

  qlinq_endpoint_t *rx2_ep = qlinq_connect(ctx, &lan_rx_cfg);
  assert(rx2_ep != NULL);
  qlinq_stream_t *rx2_sub = qlinq_subscribe(rx2_ep, &lan_stream_cfg);
  assert(rx2_sub != NULL);

  qlinq_stream_stats_t pub_stats = {0};
  for (int i = 0; i < 300; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(wan_pub, &pub_stats));
    if (bstats.downstream_subscribers == 2 && bstats.upstream_subscribed &&
        pub_stats.subscribers == 1 &&
        bstats.downstream.active_group_members == 2)
      break;
  }
  assert(bstats.upstream_subscribed);
  assert(bstats.upstream_subscriptions == 1);
  assert(pub_stats.subscribers == 1);

  uint8_t expected[32 * 256];
  size_t expected_len = 0;
  for (size_t r = 0; r < 32; r++) {
    size_t sz = 64 + (r * 5U);
    uint8_t rec[256];
    for (size_t b = 0; b < sz; b++)
      rec[b] = (uint8_t)((r * 31U + b) & 0xffU);
    memcpy(expected + expected_len, rec, sz);
    expected_len += sz;

    qlinq_record_t qrec = {.sequence = r, .data = rec, .size = sz};
    while (qlinq_stream_send(wan_pub, &qrec) == QLINQ_SEND_WOULD_BLOCK) {
      (void)qlinq_service(ctx, 2);
      drain_other_events(ctx);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    }
  }
  (void)qlinq_endpoint_flush(wan_src);

  uint8_t got1[sizeof(expected)];
  uint8_t got2[sizeof(expected)];
  size_t off1 = 0, off2 = 0;
  size_t cnt1 = 0, cnt2 = 0;

  for (int i = 0; i < 500 && (cnt1 < 32 || cnt2 < 32); i++) {
    (void)qlinq_service(ctx, 2);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(bridge);

    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.stream == rx1_sub) {
          assert(off1 + ev.record.size <= sizeof(got1));
          memcpy(got1 + off1, ev.record.data, ev.record.size);
          off1 += ev.record.size;
          cnt1++;
        } else if (ev.stream == rx2_sub) {
          assert(off2 + ev.record.size <= sizeof(got2));
          memcpy(got2 + off2, ev.record.data, ev.record.size);
          off2 += ev.record.size;
          cnt2++;
        }
      }
      qlinq_event_release(&ev);
    }
  }

  assert(cnt1 == 32 && cnt2 == 32);
  assert(off1 == expected_len && off2 == expected_len);
  assert(memcmp(got1, expected, expected_len) == 0);
  assert(memcmp(got2, expected, expected_len) == 0);

  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.records_forwarded == 32);
  assert(bstats.downstream.group_native_packets_sent > 0);

  /* close both downstream subscriptions and verify upstream unsubscribes */
  qlinq_stream_close(rx1_sub);
  qlinq_stream_close(rx2_sub);
  for (int i = 0; i < 200; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(wan_pub, &pub_stats));
    if (!bstats.upstream_subscribed && pub_stats.subscribers == 0)
      break;
  }
  assert(!bstats.upstream_subscribed);
  assert(bstats.upstream_unsubscriptions == 1);
  assert(pub_stats.subscribers == 0);

  /* re-subscribe two streams and verify bridge re-subscribes upstream */
  rx1_sub = qlinq_subscribe(rx1_ep, &lan_stream_cfg);
  rx2_sub = qlinq_subscribe(rx2_ep, &lan_stream_cfg);
  assert(rx1_sub && rx2_sub);
  for (int i = 0; i < 200; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed)
      break;
  }
  assert(bstats.upstream_subscribed);
  assert(bstats.upstream_subscriptions == 2);

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test two-bridge mesh chain: flexicast A -> p2p -> flexicast B */
static void test_mesh_chain_and_eager_subscribe(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_stream_config_t stream_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                      .delivery = QLINQ_DELIVERY_FIXEDRATE,
                                      .name = "mesh/bus"};

  /* site A flexicast publisher */
  qlinq_endpoint_config_t site_a_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = 19830,
      .security = {.shared_secret = "site-a",
                   .shared_secret_size = 6,
                   .certificate_file = "t/assets/server.crt",
                   .private_key_file = "t/assets/server.key",
                   .allow_insecure_peer = true},
      .group_delivery = {.enabled = true,
                         .group_address = "232.42.42.30",
                         .port = 19930,
                         .interface_address = "127.0.0.1"}};
  qlinq_endpoint_t *site_a = qlinq_listen(ctx, &site_a_cfg);
  assert(site_a != NULL);
  qlinq_stream_t *pub_a = qlinq_publish(site_a, &stream_cfg);
  assert(pub_a != NULL);

  /* bridge 1 (egress): multicast-fanout -> p2p listener, eager_subscribe */
  qlinq_bridge_config_t b1_cfg = {
      .eager_subscribe = true,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19830,
                                .security = {.shared_secret = "site-a",
                                             .shared_secret_size = 6,
                                             .allow_insecure_peer = true},
                                .group_delivery = {.enabled = true,
                                                   .interface_address =
                                                       "127.0.0.1"}},
                   .stream = stream_cfg},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19831,
                       .security = {.shared_secret = "wan-hop",
                                    .shared_secret_size = 7,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "mesh/bus"}}};
  qlinq_bridge_t *b1 = qlinq_bridge_open(&b1_cfg);
  assert(b1 != NULL);

  /* verify eager_subscribe subscribes to site A with zero downstream peers */
  qlinq_bridge_stats_t s1 = {0};
  for (int i = 0; i < 200; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(b1, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(b1, &s1));
    if (s1.upstream_subscribed)
      break;
  }
  assert(s1.upstream_subscribed);
  assert(s1.downstream_subscribers == 0);

  /* bridge 2 (ingress): p2p client -> site B flexicast publisher */
  qlinq_bridge_config_t b2_cfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19831,
                                .security = {.shared_secret = "wan-hop",
                                             .shared_secret_size = 7,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RELIABLE,
                              .name = "mesh/bus"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19832,
                       .security = {.shared_secret = "site-b",
                                    .shared_secret_size = 6,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true},
                       .group_delivery = {.enabled = true,
                                          .group_address = "232.42.42.32",
                                          .port = 19932,
                                          .interface_address = "127.0.0.1"}},
          .stream = stream_cfg}};
  qlinq_bridge_t *b2 = qlinq_bridge_open(&b2_cfg);
  assert(b2 != NULL);

  qlinq_endpoint_config_t site_b_rx_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19832,
      .security = {.shared_secret = "site-b",
                   .shared_secret_size = 6,
                   .allow_insecure_peer = true},
      .group_delivery = {.enabled = true, .interface_address = "127.0.0.1"}};
  qlinq_endpoint_t *rx_b = qlinq_connect(ctx, &site_b_rx_cfg);
  assert(rx_b != NULL);
  qlinq_stream_t *sub_b = qlinq_subscribe(rx_b, &stream_cfg);
  assert(sub_b != NULL);

  qlinq_bridge_stats_t s2 = {0};
  qlinq_endpoint_stats_t a_stats = {0};
  for (int i = 0; i < 400; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(b1, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_service(b2, 2) == QLINQ_STATUS_OK);
    assert(qlinq_endpoint_get_stats(site_a, &a_stats));
    assert(qlinq_bridge_get_stats(b1, &s1));
    assert(qlinq_bridge_get_stats(b2, &s2));
    if (a_stats.active_group_members == 1 && s1.downstream_subscribers == 1 &&
        s2.upstream_subscribed && s2.downstream.active_group_members == 1)
      break;
  }
  assert(a_stats.active_group_members == 1);
  assert(s1.downstream_subscribers == 1);
  assert(s2.upstream_subscribed);

  uint8_t expected[20 * 200];
  for (size_t i = 0; i < sizeof(expected); i++)
    expected[i] = (uint8_t)((i * 17U + 3U) & 0xffU);

  for (size_t r = 0; r < 20; r++) {
    qlinq_record_t qrec = {
        .sequence = r, .data = expected + r * 200U, .size = 200U};
    assert(qlinq_stream_send(pub_a, &qrec) != QLINQ_SEND_INVALID);
  }
  (void)qlinq_endpoint_flush(site_a);

  uint8_t received[sizeof(expected)];
  size_t rx_off = 0;
  size_t rx_cnt = 0;
  for (int i = 0; i < 500 && rx_cnt < 20; i++) {
    (void)qlinq_service(ctx, 2);
    assert(qlinq_bridge_service(b1, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(b1);
    assert(qlinq_bridge_service(b2, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(b2);
    rx_cnt += drain_rx_records(ctx, sub_b, received, sizeof(received), &rx_off);
  }
  assert(rx_cnt == 20);
  assert(rx_off == sizeof(expected));
  assert(memcmp(received, expected, sizeof(expected)) == 0);

  assert(qlinq_bridge_get_stats(b1, &s1));
  assert(qlinq_bridge_get_stats(b2, &s2));
  assert(s1.upstream.group_packets_received > 0);
  assert(s2.downstream.group_native_packets_sent > 0);

  qlinq_bridge_close(b2);
  qlinq_bridge_close(b1);
  qlinq_context_destroy(ctx);
}

typedef struct {
  transport_t *tp;
  size_t subscribers;
} lossy_src_t;

static void on_lossy_src(void *user_data, const transport_event_t *ev) {
  lossy_src_t *st = user_data;
  if (ev->type == TRANSPORT_EVENT_AUTH)
    (void)transport_respond_auth(st->tp, ev->conn, true);
  else if (ev->type == TRANSPORT_EVENT_SUBSCRIBE)
    st->subscribers++;
  else if (ev->type == TRANSPORT_EVENT_UNSUBSCRIBE && st->subscribers > 0)
    st->subscribers--;
}

typedef struct {
  transport_t *tp;
  bool authed;
  size_t records;
  size_t track_ends;
  uint8_t buf[64 * 512];
  size_t bytes;
} raw_rx_t;

static void on_raw_rx(void *user_data, const transport_event_t *ev) {
  raw_rx_t *rx = user_data;
  if (ev->type == TRANSPORT_EVENT_CONNECTED) {
    (void)transport_send_auth(rx->tp, ev->conn, (const uint8_t *)"loss-test",
                              9);
  } else if (ev->type == TRANSPORT_EVENT_AUTH_COMPLETE && ev->auth.success) {
    rx->authed = true;
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "loss/feed"};
    (void)transport_subscribe_conn(rx->tp, ev->conn, track);
  } else if (ev->type == TRANSPORT_EVENT_OBJECT) {
    qlinq_wire_cursor_t cur = {ev->object.data, ev->object.size};
    while (cur.remaining != 0) {
      const uint8_t *rec;
      size_t sz;
      assert(qlinq_wire_next_record(&cur, &rec, &sz) && sz > 0);
      assert(rx->bytes + sz <= sizeof(rx->buf));
      memcpy(rx->buf + rx->bytes, rec, sz);
      rx->bytes += sz;
      rx->records++;
    }
  } else if (ev->type == TRANSPORT_EVENT_TRACK_END) {
    rx->track_ends++;
  }
}

/* test lossy upstream NACK repair ordering and TRACK_END propagation */
static void test_lossy_track_end_propagation(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19840,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .simulated_loss_rate = 12,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .propagate_track_end = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19840,
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19841,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true},
                       .group_delivery = {.enabled = true,
                                          .group_address = "232.42.42.41",
                                          .port = 19941,
                                          .interface_address = "127.0.0.1"}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  raw_rx_t rx_state = {0};
  transport_config_t rx_cfg = {.bind_hosts = {"127.0.0.1"},
                               .num_bind_hosts = 1,
                               .remote_hosts = {"127.0.0.1"},
                               .num_remote_hosts = 1,
                               .port = 19841,
                               .allow_insecure_peer = true,
                               .enable_flexicast = true,
                               .flexicast_interface = "127.0.0.1",
                               .callback = on_raw_rx,
                               .user_data = &rx_state};
  rx_state.tp = transport_create(&rx_cfg);
  assert(rx_state.tp != NULL);

  for (int i = 0; i < 400 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    transport_tick(rx_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    usleep(2000);
  }
  assert(src_state.subscribers == 1);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "loss/feed"};
  uint8_t expected[40 * 512];
  for (size_t r = 0; r < 40; r++) {
    for (size_t b = 0; b < 512; b++)
      expected[r * 512 + b] = (uint8_t)((r * 13U + b) & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .object_id = r,
                        .data = expected + r * 512,
                        .size = 512,
                        .priority = 1};
    while (transport_publish_ex(src_state.tp, &obj) ==
           TRANSPORT_PUBLISH_BACKPRESSURE) {
      transport_tick(src_state.tp);
      transport_tick(rx_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    }
    /* flush every record into its own coding object so loss exercises NACKs */
    while (!transport_publish_flush(src_state.tp)) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    }
  }
  while (!transport_finish_track(src_state.tp, track)) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 1000; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(rx_state.tp);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && rx_state.records == 40 && rx_state.track_ends >= 1)
      break;
    usleep(2000);
  }

  assert(bstats.completed);
  assert(bstats.track_ends_received >= 1);
  assert(bstats.track_ends_forwarded == 1);
  assert(rx_state.records == 40);
  assert(rx_state.bytes == sizeof(expected));
  assert(rx_state.track_ends >= 1);
  assert(memcmp(rx_state.buf, expected, sizeof(expected)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test p2p -> p2p and multicast-fanout -> multicast-fanout hops */
static void test_same_mode_hop(bool multicast, uint16_t base_port) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RATELESS,
                                  .name = "hop/feed"};

  qlinq_endpoint_config_t src_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = base_port,
      .security = {.shared_secret = "hop-secret",
                   .shared_secret_size = 10,
                   .certificate_file = "t/assets/server.crt",
                   .private_key_file = "t/assets/server.key",
                   .allow_insecure_peer = true}};
  if (multicast) {
    src_cfg.group_delivery.enabled = true;
    src_cfg.group_delivery.group_address = "232.42.42.51";
    src_cfg.group_delivery.port = (uint16_t)(base_port + 100U);
    src_cfg.group_delivery.interface_address = "127.0.0.1";
  }
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_t *pub = qlinq_publish(src, &st_cfg);
  assert(pub != NULL);

  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = base_port,
                                .security = {.shared_secret = "hop-secret",
                                             .shared_secret_size = 10,
                                             .allow_insecure_peer = true}},
                   .stream = st_cfg},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = (uint16_t)(base_port + 1U),
                       .security = {.shared_secret = "hop-secret",
                                    .shared_secret_size = 10,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = st_cfg}};
  if (multicast) {
    bcfg.upstream.endpoint.group_delivery.enabled = true;
    bcfg.upstream.endpoint.group_delivery.interface_address = "127.0.0.1";
    bcfg.downstream.endpoint.group_delivery.enabled = true;
    bcfg.downstream.endpoint.group_delivery.group_address = "232.42.42.52";
    bcfg.downstream.endpoint.group_delivery.port = (uint16_t)(base_port + 101U);
    bcfg.downstream.endpoint.group_delivery.interface_address = "127.0.0.1";
  }

  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t rx_cfg = {.bind_addresses = {"127.0.0.1"},
                                    .bind_address_count = 1,
                                    .remote_addresses = {"127.0.0.1"},
                                    .remote_address_count = 1,
                                    .port = (uint16_t)(base_port + 1U),
                                    .security = {.shared_secret = "hop-secret",
                                                 .shared_secret_size = 10,
                                                 .allow_insecure_peer = true}};
  if (multicast) {
    rx_cfg.group_delivery.enabled = true;
    rx_cfg.group_delivery.interface_address = "127.0.0.1";
  }
  qlinq_endpoint_t *rx = qlinq_connect(ctx, &rx_cfg);
  assert(rx != NULL);
  qlinq_stream_t *sub = qlinq_subscribe(rx, &st_cfg);
  assert(sub != NULL);

  qlinq_bridge_stats_t bstats = {0};
  qlinq_endpoint_stats_t src_stats = {0};
  qlinq_stream_stats_t pub_stats = {0};
  for (int i = 0; i < 400; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_endpoint_get_stats(src, &src_stats));
    assert(qlinq_stream_get_stats(pub, &pub_stats));
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed && pub_stats.subscribers == 1 &&
        (!multicast || (src_stats.active_group_members == 1 &&
                        bstats.downstream.active_group_members == 1)))
      break;
  }
  assert(bstats.upstream_subscribed && pub_stats.subscribers == 1);

  uint8_t expected[16 * 128];
  for (size_t i = 0; i < sizeof(expected); i++)
    expected[i] = (uint8_t)((i * 23U + 9U) & 0xffU);
  for (size_t r = 0; r < 16; r++) {
    qlinq_record_t qrec = {
        .sequence = r, .data = expected + r * 128U, .size = 128U};
    assert(qlinq_stream_send(pub, &qrec) != QLINQ_SEND_INVALID);
  }
  (void)qlinq_endpoint_flush(src);

  uint8_t got[sizeof(expected)];
  size_t off = 0;
  size_t cnt = 0;
  for (int i = 0; i < 400 && cnt < 16; i++) {
    (void)qlinq_service(ctx, 2);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(bridge);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
  }
  assert(cnt == 16 && off == sizeof(expected));
  assert(memcmp(got, expected, sizeof(expected)) == 0);
  if (multicast) {
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(bstats.upstream.group_packets_received > 0);
    assert(bstats.downstream.group_native_packets_sent > 0);
  }

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test rateless demand unsubscribe with in-flight checkpoints, finished track,
 * and baseline resume */
static void test_rateless_demand_baseline_and_unsubscribe(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19860,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  /* keep a standing subscriber on src so mid-stream objects advance baseline */
  raw_rx_t tap_state = {0};
  transport_config_t tap_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .remote_hosts = {"127.0.0.1"},
                                .num_remote_hosts = 1,
                                .port = 19860,
                                .allow_insecure_peer = true,
                                .callback = on_raw_rx,
                                .user_data = &tap_state};
  tap_state.tp = transport_create(&tap_cfg);
  assert(tap_state.tp != NULL);

  for (int i = 0; i < 300 && src_state.subscribers < 1; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    usleep(1000);
  }
  assert(src_state.subscribers == 1);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "loss/feed"};
  /* advance upstream object_id before bridge ever subscribes */
  for (size_t r = 0; r < 24; r++) {
    uint8_t pre[64];
    memset(pre, (int)(0xa0U + r), sizeof(pre));
    moq_object_t obj = {
        .track_id = track, .object_id = r, .data = pre, .size = sizeof(pre)};
    assert(transport_publish_ex(src_state.tp, &obj) != TRANSPORT_PUBLISH_ERROR);
    (void)transport_publish_flush(src_state.tp);
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
  }

  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .propagate_track_end = false,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19860,
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19861,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t rx_cfg = {.bind_addresses = {"127.0.0.1"},
                                    .bind_address_count = 1,
                                    .remote_addresses = {"127.0.0.1"},
                                    .remote_address_count = 1,
                                    .port = 19861,
                                    .security = {.shared_secret = "loss-test",
                                                 .shared_secret_size = 9,
                                                 .allow_insecure_peer = true}};
  qlinq_endpoint_t *rx_ep = qlinq_connect(ctx, &rx_cfg);
  assert(rx_ep != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RATELESS,
                                  .name = "loss/feed"};
  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed && src_state.subscribers == 2)
      break;
  }
  assert(bstats.upstream_subscribed && src_state.subscribers == 2);

  /* send first batch after baseline and finish track on non-propagating bridge
   */
  uint8_t batch1[16 * 128];
  for (size_t r = 0; r < 16; r++) {
    memset(batch1 + r * 128, (int)(0x10U + r), 128);
    moq_object_t obj = {.track_id = track,
                        .object_id = 24 + r,
                        .data = batch1 + r * 128,
                        .size = 128};
    assert(transport_publish_ex(src_state.tp, &obj) != TRANSPORT_PUBLISH_ERROR);
  }
  assert(transport_finish_track(src_state.tp, track));

  uint8_t got1[sizeof(batch1)];
  size_t off1 = 0, cnt1 = 0;
  for (int i = 0; i < 400 && cnt1 < 16; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(bridge);
    (void)qlinq_service(ctx, 2);
    cnt1 += drain_rx_records(ctx, sub, got1, sizeof(got1), &off1);
  }
  assert(cnt1 == 16 && off1 == sizeof(batch1));
  assert(memcmp(got1, batch1, sizeof(batch1)) == 0);

  /* close downstream so bridge unsubscribes upstream while src still sends a
   * checkpoint on the retired alias */
  (void)qlinq_bridge_flush(bridge);
  qlinq_stream_close(sub);
  for (int i = 0; i < 100; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (!bstats.upstream_subscribed)
      break;
  }
  assert(!bstats.upstream_subscribed);

  uint8_t inflight[64] = {0x55};
  moq_object_t inf_obj = {.track_id = track,
                          .object_id = 40,
                          .data = inflight,
                          .size = sizeof(inflight)};
  (void)transport_publish_ex(src_state.tp, &inf_obj);
  (void)transport_publish_flush(src_state.tp);

  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (src_state.subscribers == 1)
      break;
  }
  /* demand gating must unsubscribe even after TRACK_END, with 0 protocol errors
   */
  assert(!bstats.upstream_subscribed);
  assert(src_state.subscribers == 1);
  assert(bstats.upstream_unsubscriptions == 1);
  assert(bstats.upstream.protocol_errors == 0);
  assert(bstats.downstream.protocol_errors == 0);

  /* publish while unsubscribed, then re-subscribe and verify second baseline */
  for (size_t r = 0; r < 10; r++) {
    uint8_t skip[64];
    memset(skip, (int)(0xc0U + r), sizeof(skip));
    moq_object_t obj = {.track_id = track,
                        .object_id = 50 + r,
                        .data = skip,
                        .size = sizeof(skip)};
    (void)transport_publish_ex(src_state.tp, &obj);
    (void)transport_publish_flush(src_state.tp);
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
  }

  sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed && src_state.subscribers == 2)
      break;
  }
  assert(bstats.upstream_subscribed && src_state.subscribers == 2);
  assert(bstats.upstream_subscriptions == 2);

  uint8_t batch2[8 * 96];
  for (size_t r = 0; r < 8; r++) {
    memset(batch2 + r * 96, (int)(0x30U + r), 96);
    moq_object_t obj = {.track_id = track,
                        .object_id = 60 + r,
                        .data = batch2 + r * 96,
                        .size = 96};
    while (transport_publish_ex(src_state.tp, &obj) ==
           TRANSPORT_PUBLISH_BACKPRESSURE) {
      transport_tick(src_state.tp);
      transport_tick(tap_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    }
    while (!transport_publish_flush(src_state.tp)) {
      transport_tick(src_state.tp);
      transport_tick(tap_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    }
  }
  uint8_t got2[sizeof(batch2)];
  size_t off2 = 0, cnt2 = 0;
  for (int i = 0; i < 400 && cnt2 < 8; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(bridge);
    (void)qlinq_service(ctx, 2);
    cnt2 += drain_rx_records(ctx, sub, got2, sizeof(got2), &off2);
  }
  assert(cnt2 == 8 && off2 == sizeof(batch2));
  assert(memcmp(got2, batch2, sizeof(batch2)) == 0);
  qlinq_endpoint_stats_t rx_estats = {0};
  assert(qlinq_endpoint_get_stats(rx_ep, &rx_estats));
  assert(rx_estats.protocol_errors == 0);
  assert(rx_estats.connections_closed == 0);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(tap_state.tp);
  transport_destroy(src_state.tp);
}

/* test settled TRACK_END survives upstream disconnect while queue drains */
static void test_settled_track_end_across_disconnect(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19864,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  /* eager_subscribe buffers all records + TRACK_END before downstream joins */
  qlinq_bridge_config_t bcfg = {
      .eager_subscribe = true,
      .ordered_fec_data = true,
      .propagate_track_end = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19864,
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19865,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  for (int i = 0; i < 300 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "loss/feed"};
  uint8_t expected[20 * 128];
  for (size_t r = 0; r < 20; r++) {
    memset(expected + r * 128, (int)(0x40U + r), 128);
    moq_object_t obj = {.track_id = track,
                        .object_id = r,
                        .data = expected + r * 128,
                        .size = 128};
    assert(transport_publish_ex(src_state.tp, &obj) != TRANSPORT_PUBLISH_ERROR);
  }
  assert(transport_finish_track(src_state.tp, track));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 20 && bstats.track_ends_received == 1)
      break;
  }
  assert(bstats.records_received == 20);
  assert(bstats.queued_records == 20);
  assert(bstats.track_ends_received == 1);
  assert(!bstats.completed);

  /* disconnect upstream before any downstream subscriber drains the queue */
  transport_shutdown(src_state.tp, "publisher done");
  for (int i = 0; i < 200; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 0)
      break;
  }
  assert(bstats.upstream_connections == 0);
  transport_destroy(src_state.tp);
  src_state.tp = NULL;

  raw_rx_t rx_state = {0};
  transport_config_t rx_cfg = {.bind_hosts = {"127.0.0.1"},
                               .num_bind_hosts = 1,
                               .remote_hosts = {"127.0.0.1"},
                               .num_remote_hosts = 1,
                               .port = 19865,
                               .allow_insecure_peer = true,
                               .callback = on_raw_rx,
                               .user_data = &rx_state};
  rx_state.tp = transport_create(&rx_cfg);
  assert(rx_state.tp != NULL);

  for (int i = 0; i < 400; i++) {
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(rx_state.tp);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && rx_state.records == 20 && rx_state.track_ends >= 1)
      break;
    usleep(1000);
  }
  assert(bstats.completed);
  assert(bstats.track_ends_forwarded == 1);
  assert(rx_state.records == 20);
  assert(rx_state.track_ends >= 1);
  assert(memcmp(rx_state.buf, expected, sizeof(expected)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
}

typedef struct {
  int fd;
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;
  bool has_client;
  unsigned drop_every_s2c;
  uint64_t s2c_packets;
} udp_proxy_t;

static void udp_proxy_open(udp_proxy_t *p, uint16_t listen_port,
                           uint16_t server_port) {
  memset(p, 0, sizeof(*p));
  p->fd = socket(AF_INET, SOCK_DGRAM, 0);
  assert(p->fd >= 0);
  int flags = fcntl(p->fd, F_GETFL, 0);
  assert(flags >= 0 && fcntl(p->fd, F_SETFL, flags | O_NONBLOCK) == 0);
  struct sockaddr_in bind_addr = {.sin_family = AF_INET,
                                  .sin_port = htons(listen_port),
                                  .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  assert(bind(p->fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0);
  p->server_addr.sin_family = AF_INET;
  p->server_addr.sin_port = htons(server_port);
  p->server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

static void udp_proxy_pump(udp_proxy_t *p) {
  uint8_t buf[2048];
  for (int i = 0; i < 256; i++) {
    struct sockaddr_in from = {0};
    socklen_t flen = sizeof(from);
    ssize_t n =
        recvfrom(p->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
    if (n <= 0)
      break;
    if (from.sin_port == p->server_addr.sin_port) {
      if (!p->has_client)
        continue;
      p->s2c_packets++;
      if (p->drop_every_s2c != 0 && (p->s2c_packets % p->drop_every_s2c) == 0)
        continue;
      (void)sendto(p->fd, buf, (size_t)n, 0,
                   (const struct sockaddr *)&p->client_addr,
                   sizeof(p->client_addr));
    } else {
      p->client_addr = from;
      p->has_client = true;
      (void)sendto(p->fd, buf, (size_t)n, 0,
                   (const struct sockaddr *)&p->server_addr,
                   sizeof(p->server_addr));
    }
  }
}

/* test fixed-rate ordered forwarding advances past wholly lost objects */
static void test_fixedrate_wholly_lost_progress(void) {
  udp_proxy_t proxy;
  udp_proxy_open(&proxy, 19868, 19867);

  lossy_src_t lossy_src = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19867,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &lossy_src};
  lossy_src.tp = transport_create(&src_cfg);
  assert(lossy_src.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19868,
                                .receive_object_timeout_ms = 20,
                                .security = {.shared_secret = "fixed",
                                             .shared_secret_size = 5,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_FIXEDRATE,
                              .name = "fixed/feed",
                              .repair_policy = {.present =
                                                    QLINQ_REPAIR_CONFIDENCE,
                                                .proactive_confidence = 0}}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19869,
                       .security = {.shared_secret = "fixed",
                                    .shared_secret_size = 5,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "fixed/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  /* disable proactive parity on source so single-symbol drops are wholly lost
   */
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "fixed/feed"};
  qlinq_repair_policy_t uncoded = {.present = QLINQ_REPAIR_CONFIDENCE,
                                   .proactive_confidence = 0};
  assert(transport_set_track_repair_policy(lossy_src.tp, &track, &uncoded));

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t rx_cfg = {.bind_addresses = {"127.0.0.1"},
                                    .bind_address_count = 1,
                                    .remote_addresses = {"127.0.0.1"},
                                    .remote_address_count = 1,
                                    .port = 19869,
                                    .security = {.shared_secret = "fixed",
                                                 .shared_secret_size = 5,
                                                 .allow_insecure_peer = true}};
  qlinq_endpoint_t *rx_ep = qlinq_connect(ctx, &rx_cfg);
  assert(rx_ep != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RELIABLE,
                                  .name = "fixed/feed"};
  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);

  for (int i = 0; i < 400 && lossy_src.subscribers == 0; i++) {
    udp_proxy_pump(&proxy);
    transport_tick(lossy_src.tp);
    udp_proxy_pump(&proxy);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
    usleep(1000);
  }
  assert(lossy_src.subscribers == 1);

  /* deterministically drop every 4th source-to-bridge packet */
  proxy.drop_every_s2c = 4;
  for (size_t r = 0; r < 24; r++) {
    uint8_t msg[64];
    memset(msg, (int)(r + 1U), sizeof(msg));
    moq_object_t obj = {
        .track_id = track, .object_id = r, .data = msg, .size = sizeof(msg)};
    (void)transport_publish_ex(lossy_src.tp, &obj);
    (void)transport_publish_flush(lossy_src.tp);
    transport_tick(lossy_src.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
  }

  uint8_t got[24 * 64];
  size_t off = 0, cnt = 0;
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 200; i++) {
    udp_proxy_pump(&proxy);
    transport_tick(lossy_src.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_objects_lost > 0 && cnt >= 16 &&
        bstats.queued_records == 0 && cnt == bstats.records_received)
      break;
  }
  assert(bstats.upstream_objects_lost > 0);
  assert(cnt >= 16);
  assert(cnt == bstats.records_forwarded);
  /* verify monotonic record ordering across skipped holes */
  uint8_t prev = 0;
  for (size_t i = 0; i < cnt; i++) {
    uint8_t cur = got[i * 64];
    assert(cur > prev);
    prev = cur;
  }

  close(proxy.fd);
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(lossy_src.tp);
}

/* test non-terminal assembler eviction recovers via whole-object repair */
static void test_assembler_loss_vs_terminal_retirement(void) {
  udp_proxy_t proxy;
  udp_proxy_open(&proxy, 19872, 19871);

  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19871,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  /* 1 assembler slot + 4 KiB multi-symbol objects forces LRU assembler eviction
   */
  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .propagate_track_end = true,
      .upstream =
          {.listen = false,
           .endpoint = {.bind_addresses = {"127.0.0.1"},
                        .bind_address_count = 1,
                        .remote_addresses = {"127.0.0.1"},
                        .remote_address_count = 1,
                        .port = 19872,
                        .receive_object_timeout_ms = 15,
                        .limits = {.max_active_receive_objects_per_peer = 1},
                        .security = {.shared_secret = "loss-test",
                                     .shared_secret_size = 9,
                                     .allow_insecure_peer = true}},
           .stream = {.content_type = QLINQ_CONTENT_DATA,
                      .delivery = QLINQ_DELIVERY_RATELESS,
                      .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19873,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t rx_cfg = {.bind_addresses = {"127.0.0.1"},
                                    .bind_address_count = 1,
                                    .remote_addresses = {"127.0.0.1"},
                                    .remote_address_count = 1,
                                    .port = 19873,
                                    .security = {.shared_secret = "loss-test",
                                                 .shared_secret_size = 9,
                                                 .allow_insecure_peer = true}};
  qlinq_endpoint_t *rx_ep = qlinq_connect(ctx, &rx_cfg);
  assert(rx_ep != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RELIABLE,
                                  .name = "loss/feed"};
  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);

  for (int i = 0; i < 400 && src_state.subscribers == 0; i++) {
    udp_proxy_pump(&proxy);
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
    usleep(1000);
  }
  assert(src_state.subscribers == 1);

  proxy.drop_every_s2c = 5;
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "loss/feed"};
  enum { NREC = 12, RECSZ = 4096 };
  uint8_t *expected = malloc(NREC * RECSZ);
  uint8_t *got = malloc(NREC * RECSZ);
  assert(expected && got);

  for (size_t r = 0; r < NREC; r++) {
    for (size_t b = 0; b < RECSZ; b++)
      expected[r * RECSZ + b] = (uint8_t)((r * 37U + b) & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .object_id = r,
                        .data = expected + r * RECSZ,
                        .size = RECSZ};
    while (transport_publish_ex(src_state.tp, &obj) ==
           TRANSPORT_PUBLISH_BACKPRESSURE) {
      transport_tick(src_state.tp);
      udp_proxy_pump(&proxy);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      udp_proxy_pump(&proxy);
    }
    while (!transport_publish_flush(src_state.tp)) {
      transport_tick(src_state.tp);
      udp_proxy_pump(&proxy);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      udp_proxy_pump(&proxy);
    }
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
  }
  /* stop dropping during repair tail so recovery completes deterministically */
  proxy.drop_every_s2c = 0;
  while (!transport_finish_track(src_state.tp, track)) {
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
  }

  size_t off = 0, cnt = 0;
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 1500; i++) {
    udp_proxy_pump(&proxy);
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, NREC * RECSZ, &off);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && cnt == NREC)
      break;
    usleep(1000);
  }
  assert(bstats.completed);
  assert(cnt == NREC && off == NREC * RECSZ);
  assert(memcmp(got, expected, NREC * RECSZ) == 0);
  /* partial assemblers were evicted, yet 0 terminal upstream losses occurred */
  assert(bstats.upstream.fec_objects_lost > 0);
  assert(bstats.upstream_objects_lost == 0);

  close(proxy.fd);
  free(got);
  free(expected);
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test forwarding FIFO overflow surfaces QLINQ_STATUS_RESOURCE_LIMIT + drops */
static void test_fifo_overflow_surfaces_loss(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19876,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .eager_subscribe = true,
      .ordered_fec_data = true,
      .max_queued_records = 3,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19876,
                                .security = {.shared_secret = "fifo",
                                             .shared_secret_size = 4,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "fifo/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19877,
                       .security = {.shared_secret = "fifo",
                                    .shared_secret_size = 4,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "fifo/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  for (int i = 0; i < 300 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "fifo/feed"};
  /* send 2 grouped coding objects (4 records each = 8 records > cap 3) */
  for (size_t r = 0; r < 8; r++) {
    uint8_t rec[32];
    memset(rec, (int)(r + 1U), sizeof(rec));
    moq_object_t obj = {
        .track_id = track, .object_id = r, .data = rec, .size = sizeof(rec)};
    assert(transport_publish_ex(src_state.tp, &obj) != TRANSPORT_PUBLISH_ERROR);
  }
  assert(transport_publish_flush(src_state.tp));

  qlinq_status_t st = QLINQ_STATUS_OK;
  for (int i = 0; i < 200; i++) {
    transport_tick(src_state.tp);
    st = qlinq_bridge_service(bridge, 2);
    if (st != QLINQ_STATUS_OK)
      break;
  }
  assert(st == QLINQ_STATUS_RESOURCE_LIMIT);

  qlinq_bridge_stats_t bstats = {0};
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.records_received == 3);
  assert(bstats.records_dropped >= 1);

  /* before shutdown, service continues surfacing the fatal error */
  assert(qlinq_bridge_service(bridge, 0) == QLINQ_STATUS_RESOURCE_LIMIT);
  /* after shutdown, embedded callers can service transports to drain */
  assert(qlinq_bridge_shutdown(bridge, "fifo error") == QLINQ_STATUS_OK);
  for (int i = 0; i < 400 && !qlinq_bridge_is_drained(bridge); i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
  }
  assert(qlinq_bridge_is_drained(bridge));

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

typedef struct {
  transport_t *tp;
  bool authed;
  size_t subscribers;
  size_t keyframe_requests;
  char last_keyframe_track[64];
} video_pub_t;

static void on_video_pub(void *user_data, const transport_event_t *ev) {
  video_pub_t *pub = user_data;
  if (ev->type == TRANSPORT_EVENT_CONNECTED) {
    (void)transport_send_auth(pub->tp, ev->conn, (const uint8_t *)"vid-up", 6);
  } else if (ev->type == TRANSPORT_EVENT_AUTH_COMPLETE && ev->auth.success) {
    pub->authed = true;
  } else if (ev->type == TRANSPORT_EVENT_SUBSCRIBE) {
    pub->subscribers++;
  } else if (ev->type == TRANSPORT_EVENT_KEYFRAME_REQUEST) {
    pub->keyframe_requests++;
    strcpy(pub->last_keyframe_track, ev->track_id.name);
  }
}

typedef struct {
  transport_t *tp;
  transport_conn_t *conn;
  bool authed;
  size_t frames;
} video_rx_t;

static void on_video_rx(void *user_data, const transport_event_t *ev) {
  video_rx_t *rx = user_data;
  if (ev->type == TRANSPORT_EVENT_CONNECTED) {
    rx->conn = ev->conn;
    (void)transport_send_auth(rx->tp, ev->conn, (const uint8_t *)"vid-down", 8);
  } else if (ev->type == TRANSPORT_EVENT_AUTH_COMPLETE && ev->auth.success) {
    rx->authed = true;
    moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "cam/down"};
    (void)transport_subscribe_conn(rx->tp, ev->conn, track);
  } else if (ev->type == TRANSPORT_EVENT_OBJECT) {
    rx->frames++;
  }
}

/* test rateless media finish, keyframe routing to listening publisher, and
 * atomic two-leg credential reload */
static void test_rateless_media_keyframe_and_reload(void) {
  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .record_limit = 4,
      .upstream =
          {.listen = true,
           .endpoint = {.bind_addresses = {"127.0.0.1"},
                        .bind_address_count = 1,
                        .port = 19880,
                        .security = {.shared_secret = "vid-up",
                                     .shared_secret_size = 6,
                                     .certificate_file = "t/assets/server.crt",
                                     .private_key_file = "t/assets/server.key",
                                     .allow_insecure_peer = true}},
           .stream = {.content_type = QLINQ_CONTENT_VIDEO,
                      .delivery = QLINQ_DELIVERY_RATELESS,
                      .name = "cam/up"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19881,
                       .security = {.shared_secret = "vid-down",
                                    .shared_secret_size = 8,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_VIDEO,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "cam/down"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  /* failed downstream reload must not mutate upstream identity */
  assert(qlinq_bridge_reload_credentials(
             bridge, "t/assets/untrusted.crt", "t/assets/untrusted.key",
             "t/assets/does-not-exist.crt",
             "t/assets/does-not-exist.key") == QLINQ_STATUS_IO);
  /* reload both legs atomically to verified.crt */
  assert(qlinq_bridge_reload_credentials(
             bridge, "t/assets/verified.crt", "t/assets/verified.key",
             "t/assets/verified.crt",
             "t/assets/verified.key") == QLINQ_STATUS_OK);
  /* fail again and verify verified.crt was retained on upstream */
  assert(qlinq_bridge_reload_credentials(
             bridge, "t/assets/untrusted.crt", "t/assets/untrusted.key",
             "t/assets/does-not-exist.crt",
             "t/assets/does-not-exist.key") == QLINQ_STATUS_IO);

  video_pub_t pub = {0};
  transport_config_t pub_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .remote_hosts = {"127.0.0.1"},
                                .num_remote_hosts = 1,
                                .port = 19880,
                                .ca_file = "t/assets/verified.crt",
                                .cert_file = "t/assets/verified.crt",
                                .key_file = "t/assets/verified.key",
                                .verify_peer = true,
                                .callback = on_video_pub,
                                .user_data = &pub};
  pub.tp = transport_create(&pub_cfg);
  assert(pub.tp != NULL);

  video_rx_t rx = {0};
  transport_config_t rx_cfg = {.bind_hosts = {"127.0.0.1"},
                               .num_bind_hosts = 1,
                               .remote_hosts = {"127.0.0.1"},
                               .num_remote_hosts = 1,
                               .port = 19881,
                               .ca_file = "t/assets/verified.crt",
                               .cert_file = "t/assets/verified.crt",
                               .key_file = "t/assets/verified.key",
                               .verify_peer = true,
                               .callback = on_video_rx,
                               .user_data = &rx};
  rx.tp = transport_create(&rx_cfg);
  assert(rx.tp != NULL);

  for (int i = 0; i < 400 && pub.subscribers == 0; i++) {
    transport_tick(pub.tp);
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    usleep(1000);
  }
  assert(pub.subscribers == 1);

  /* unrelated downstream track keyframe request must not forward */
  moq_track_id_t wrong_track = {.type = MOQ_TRACK_VIDEO, .name = "other/cam"};
  assert(transport_request_keyframe(rx.tp, wrong_track));
  for (int i = 0; i < 40; i++) {
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(pub.tp);
  }
  assert(pub.keyframe_requests == 0);

  /* matching downstream track keyframe request routes to listening publisher */
  moq_track_id_t right_track = {.type = MOQ_TRACK_VIDEO, .name = "cam/down"};
  assert(transport_request_keyframe(rx.tp, right_track));
  for (int i = 0; i < 100 && pub.keyframe_requests == 0; i++) {
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(pub.tp);
    usleep(1000);
  }
  assert(pub.keyframe_requests == 1);
  assert(strcmp(pub.last_keyframe_track, "cam/up") == 0);

  /* send 4 rateless video frames and verify record_limit completes cleanly */
  moq_track_id_t up_track = {.type = MOQ_TRACK_VIDEO,
                             .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                             .name = "cam/up"};
  for (size_t f = 0; f < 4; f++) {
    uint8_t frame[256];
    memset(frame, (int)(0x70U + f), sizeof(frame));
    moq_object_t obj = {.track_id = up_track,
                        .group_id = f,
                        .object_id = 0,
                        .data = frame,
                        .size = sizeof(frame),
                        .is_keyframe = f == 0};
    assert(transport_publish_ex(pub.tp, &obj) != TRANSPORT_PUBLISH_ERROR);
  }

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(pub.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(rx.tp);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && rx.frames == 4)
      break;
    usleep(1000);
  }
  assert(bstats.completed);
  assert(bstats.track_ends_forwarded == 0);
  assert(rx.frames == 4);

  transport_destroy(rx.tp);
  transport_destroy(pub.tp);
  qlinq_bridge_close(bridge);
}

/* test partial downstream publication accounting when one peer backpressures */
static void test_partial_downstream_publication(void) {
  udp_proxy_t stall_proxy;
  udp_proxy_open(&stall_proxy, 19886, 19885);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = 19884,
      .security = {.shared_secret = "part",
                   .shared_secret_size = 4,
                   .certificate_file = "t/assets/server.crt",
                   .private_key_file = "t/assets/server.key",
                   .allow_insecure_peer = true}};
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_VIDEO,
                                  .delivery = QLINQ_DELIVERY_DATAGRAM,
                                  .name = "vid/part"};
  qlinq_stream_t *pub = qlinq_publish(src, &st_cfg);
  assert(pub != NULL);

  /* small initial_cwnd_packets so blackholed peer backpressures quickly */
  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 2,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19884,
                                .security = {.shared_secret = "part",
                                             .shared_secret_size = 4,
                                             .allow_insecure_peer = true}},
                   .stream = st_cfg},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19885,
                       .initial_cwnd_packets = 4,
                       .security = {.shared_secret = "part",
                                    .shared_secret_size = 4,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = st_cfg}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t rx_ok_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19885,
      .security = {.shared_secret = "part",
                   .shared_secret_size = 4,
                   .allow_insecure_peer = true}};
  qlinq_endpoint_config_t rx_stall_cfg = rx_ok_cfg;
  rx_stall_cfg.port = 19886;

  qlinq_endpoint_t *rx_ok = qlinq_connect(ctx, &rx_ok_cfg);
  qlinq_endpoint_t *rx_stall = qlinq_connect(ctx, &rx_stall_cfg);
  assert(rx_ok && rx_stall);
  qlinq_stream_t *sub_ok = qlinq_subscribe(rx_ok, &st_cfg);
  qlinq_stream_t *sub_stall = qlinq_subscribe(rx_stall, &st_cfg);
  assert(sub_ok && sub_stall);

  qlinq_bridge_stats_t bstats = {0};
  qlinq_stream_stats_t pstats = {0};
  for (int i = 0; i < 400; i++) {
    udp_proxy_pump(&stall_proxy);
    (void)qlinq_service(ctx, 2);
    udp_proxy_pump(&stall_proxy);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&stall_proxy);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(pub, &pstats));
    if (bstats.downstream_subscribers == 2 && pstats.subscribers == 1)
      break;
  }
  assert(bstats.downstream_subscribers == 2 && pstats.subscribers == 1);

  /* blackhole rx_stall so its 64-frame datagram queue saturates */
  stall_proxy.drop_every_s2c = 1;
  for (size_t f = 0; f < 96; f++) {
    uint8_t frame[900];
    memset(frame, (int)(0x20U + f), sizeof(frame));
    qlinq_record_t rec = {
        .group_id = f, .sequence = 0, .data = frame, .size = sizeof(frame)};
    (void)qlinq_stream_send(pub, &rec);
    (void)qlinq_service(ctx, 1);
    udp_proxy_pump(&stall_proxy);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    udp_proxy_pump(&stall_proxy);
  }

  for (int i = 0; i < 100; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    udp_proxy_pump(&stall_proxy);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&stall_proxy);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_partial > 0)
      break;
  }
  assert(bstats.records_partial > 0);
  assert(bstats.records_partial == bstats.downstream.publish_partial);

  close(stall_proxy.fd);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test empty one-shot observable TRACK_END and first-end boundary fencing */
static void test_one_shot_fencing_and_empty_end(void) {
  /* part 1: empty eager one-shot publication waits for subscriber + sends end
   */
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19890,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .eager_subscribe = true,
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .propagate_track_end = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19890,
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19891,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RATELESS,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  for (int i = 0; i < 300 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "loss/feed"};
  assert(transport_finish_track(src_state.tp, track));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 200; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.track_ends_received == 1 && !bstats.upstream_subscribed)
      break;
  }
  assert(bstats.track_ends_received == 1);
  assert(!bstats.completed);

  /* disconnect upstream before downstream attaches, then publish a second run
   */
  transport_destroy(src_state.tp);
  src_state = (lossy_src_t){0};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);
  for (int i = 0; i < 60; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  /* finished eager one-shot bridge must not subscribe to a second publication
   */
  assert(src_state.subscribers == 0);

  raw_rx_t rx_state = {0};
  transport_config_t rx_cfg = {.bind_hosts = {"127.0.0.1"},
                               .num_bind_hosts = 1,
                               .remote_hosts = {"127.0.0.1"},
                               .num_remote_hosts = 1,
                               .port = 19891,
                               .allow_insecure_peer = true,
                               .callback = on_raw_rx,
                               .user_data = &rx_state};
  rx_state.tp = transport_create(&rx_cfg);
  assert(rx_state.tp != NULL);

  for (int i = 0; i < 300; i++) {
    transport_tick(rx_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && rx_state.track_ends == 1)
      break;
  }
  assert(bstats.completed);
  assert(bstats.records_forwarded == 0);
  assert(bstats.track_ends_forwarded == 1);
  assert(rx_state.records == 0 && rx_state.track_ends == 1);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);

  /* part 2: fence extra objects and second TRACK_END beyond first TRACK_END */
  src_state = (lossy_src_t){0};
  src_cfg.port = 19892;
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);
  bcfg.upstream.endpoint.port = 19892;
  bcfg.downstream.endpoint.port = 19893;
  bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  for (int i = 0; i < 300 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  uint8_t first_rec[32] = {0xaa};
  moq_object_t first_obj = {.track_id = track,
                            .object_id = 0,
                            .data = first_rec,
                            .size = sizeof(first_rec)};
  assert(transport_publish_ex(src_state.tp, &first_obj) !=
         TRANSPORT_PUBLISH_ERROR);
  assert(transport_finish_track(src_state.tp, track));

  /* inject a rogue post-end object_id=1 and second TRACK_END from publisher */
  uint8_t extra_rec[32] = {0xbb};
  moq_object_t extra_obj = {.track_id = track,
                            .object_id = 1,
                            .data = extra_rec,
                            .size = sizeof(extra_rec)};
  (void)transport_publish_ex(src_state.tp, &extra_obj);
  (void)transport_finish_track(src_state.tp, track);

  for (int i = 0; i < 200; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.track_ends_received >= 1 && bstats.records_received >= 1)
      break;
  }
  assert(bstats.records_received == 1);
  assert(bstats.track_ends_received == 1);

  rx_state = (raw_rx_t){0};
  rx_cfg.port = 19893;
  rx_state.tp = transport_create(&rx_cfg);
  assert(rx_state.tp != NULL);
  for (int i = 0; i < 300; i++) {
    transport_tick(rx_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && rx_state.track_ends == 1)
      break;
  }
  assert(bstats.completed);
  assert(rx_state.records == 1 && rx_state.bytes == sizeof(first_rec));
  assert(memcmp(rx_state.buf, first_rec, sizeof(first_rec)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test fixed-rate startup reordering, recoverable eviction, and outage slide */
static void test_fixedrate_startup_eviction_and_outage(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19894,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .eager_subscribe = true,
      .ordered_fec_data = true,
      .upstream =
          {.listen = false,
           .endpoint = {.bind_addresses = {"127.0.0.1"},
                        .bind_address_count = 1,
                        .remote_addresses = {"127.0.0.1"},
                        .remote_address_count = 1,
                        .port = 19894,
                        .receive_object_timeout_ms = 20,
                        .limits = {.max_active_receive_objects_per_peer = 1},
                        .security = {.shared_secret = "loss-test",
                                     .shared_secret_size = 9,
                                     .allow_insecure_peer = true}},
           .stream = {.content_type = QLINQ_CONTENT_DATA,
                      .delivery = QLINQ_DELIVERY_FIXEDRATE,
                      .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19895,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t rx_ep_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19895,
      .security = {.shared_secret = "loss-test",
                   .shared_secret_size = 9,
                   .allow_insecure_peer = true}};
  qlinq_endpoint_t *rx_ep = qlinq_connect(ctx, &rx_ep_cfg);
  assert(rx_ep != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RELIABLE,
                                  .name = "loss/feed"};
  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (src_state.subscribers == 1 && bstats.downstream_subscribers == 1)
      break;
  }
  assert(src_state.subscribers == 1 && bstats.downstream_subscribers == 1);

  /* inject out-of-order mid-stream join datagrams (101 before 100), then LRU
   * assembler eviction on 102 vs 103 with recovery, then 5000-object outage */
  transport_conn_t *sconn = transport_connection_at(src_state.tp, 0);
  assert(sconn != NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "loss/feed"};
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &track,
                                            &alias) == 0);

  /* helper macro-free loop to send single-symbol grouped records 101 then 100
   */
  uint64_t startup_ids[2] = {101, 100};
  for (size_t k = 0; k < 2; k++) {
    uint8_t grp[6] = {0, 4, (uint8_t)(0x10U + startup_ids[k]), 1, 2, 3};
    uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(grp)];
    qlinq_wire_fec_header_t hdr = {.alias = alias,
                                   .group_id = 0,
                                   .object_id = startup_ids[k],
                                   .symbol_index = 0,
                                   .total_symbols = 1,
                                   .data_symbols = 1,
                                   .symbol_size = sizeof(grp),
                                   .original_size = sizeof(grp)};
    assert(qlinq_wire_encode_fec_header(pkt, sizeof(pkt), &hdr) ==
           QLINQ_WIRE_OK);
    memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE, grp, sizeof(grp));
    assert(
        transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt, sizeof(pkt))));
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }

  uint8_t got[64];
  size_t off = 0, cnt = 0;
  for (int i = 0; i < 100 && cnt < 2; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
    usleep(1000);
  }
  assert(cnt == 2 && off == 8);
  /* 100 must be delivered before 101 with zero false pre-join loss */
  assert(got[0] == (uint8_t)(0x10U + 100U));
  assert(got[4] == (uint8_t)(0x10U + 101U));
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream_objects_lost == 0);

  /* now force fixed-rate LRU eviction on 2-symbol object 102 by symbol 0 of 103
   */
  uint8_t grp102[8] = {0, 6, 0x66, 1, 2, 3, 4, 5};
  uint8_t grp103[8] = {0, 6, 0x67, 1, 2, 3, 4, 5};
  const uint8_t *src_Pair[2][2] = {{grp102, grp102 + 4}, {grp103, grp103 + 4}};
  /* send sym 0 of 102, then sym 0 of 103 (evicting 102), then sym 1 of 103,
   * then sym 0 + sym 1 of 102 */
  const struct {
    size_t which;
    uint16_t sym;
  } seq[] = {{0, 0}, {1, 0}, {1, 1}, {0, 0}, {0, 1}};
  for (size_t s = 0; s < sizeof(seq) / sizeof(seq[0]); s++) {
    uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + 4];
    qlinq_wire_fec_header_t hdr = {.alias = alias,
                                   .group_id = 0,
                                   .object_id = 102U + seq[s].which,
                                   .symbol_index = seq[s].sym,
                                   .total_symbols = 2,
                                   .data_symbols = 2,
                                   .symbol_size = 4,
                                   .original_size = 8};
    assert(qlinq_wire_encode_fec_header(pkt, sizeof(pkt), &hdr) ==
           QLINQ_WIRE_OK);
    memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE, src_Pair[seq[s].which][seq[s].sym],
           4);
    assert(
        transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt, sizeof(pkt))));
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
  }

  for (int i = 0; i < 100 && cnt < 4; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
    usleep(1000);
  }
  assert(cnt == 4 && off == 20);
  assert(got[8] == 0x66 && got[14] == 0x67);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream.fec_objects_lost >= 1);
  assert(bstats.upstream_objects_lost == 0);

  /* reorder window is now empty at next=104; jump 5000 objects to 5104 */
  uint8_t grp5104[6] = {0, 4, 0x99, 9, 8, 7};
  uint8_t pkt5104[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(grp5104)];
  qlinq_wire_fec_header_t hdr5104 = {.alias = alias,
                                     .group_id = 0,
                                     .object_id = 5104,
                                     .symbol_index = 0,
                                     .total_symbols = 1,
                                     .data_symbols = 1,
                                     .symbol_size = sizeof(grp5104),
                                     .original_size = sizeof(grp5104)};
  assert(qlinq_wire_encode_fec_header(pkt5104, sizeof(pkt5104), &hdr5104) ==
         QLINQ_WIRE_OK);
  memcpy(pkt5104 + QLINQ_WIRE_FEC_HEADER_SIZE, grp5104, sizeof(grp5104));
  assert(transport_queue_datagram(sconn, 0,
                                  ptls_iovec_init(pkt5104, sizeof(pkt5104))));

  for (int i = 0; i < 100 && cnt < 5; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
    usleep(1000);
  }
  assert(cnt == 5 && off == 24 && got[20] == 0x99);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream_objects_lost == 5000);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test terminal retirement before first object + unnamed alias reuse safety */
static void test_pre_first_object_retire_and_unnamed_alias(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19896,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .min_downstream_subscribers = 1,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19896,
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RATELESS,
                              .name = "retire/first"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19897,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "retire/first"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t rx_ep_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19897,
      .security = {.shared_secret = "loss-test",
                   .shared_secret_size = 9,
                   .allow_insecure_peer = true}};
  qlinq_endpoint_t *rx_ep = qlinq_connect(ctx, &rx_ep_cfg);
  assert(rx_ep != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RELIABLE,
                                  .name = "retire/first"};
  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);

  for (int i = 0; i < 300 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  transport_conn_t *sconn = transport_connection_at(src_state.tp, 0);
  assert(sconn != NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "retire/first"};
  uint8_t first_alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &track,
                                            &first_alias) == 0);
  assert(first_alias == 8);

  /* send checkpoint [0..0] + OBJECT_RETIRE(0, 0) before any decoded object! */
  assert(transport_stream_write_track_checkpoint_frame(
      sconn->stream, first_alias, 0, 0, 0, false));
  transport_checkpoint_ack_state_t *cack =
      transport_checkpoint_ack(sconn, first_alias);
  cack->participating = true;
  cack->sent_initialized = true;
  cack->sent_group_id = 0;
  cack->sent_object_id = 0;
  assert(transport_recovery_send_retire(sconn, first_alias, 0, 0));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 100; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_objects_lost == 1)
      break;
  }
  assert(bstats.upstream_objects_lost == 1);

  /* now send object_id = 1; it must not wedge waiting for retired object 0 */
  uint8_t grp1[6] = {0, 4, 0x42, 1, 2, 3};
  uint8_t pkt1[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(grp1)];
  qlinq_wire_fec_header_t hdr1 = {.alias = first_alias,
                                  .group_id = 0,
                                  .object_id = 1,
                                  .symbol_index = 0,
                                  .total_symbols = 1,
                                  .data_symbols = 1,
                                  .symbol_size = sizeof(grp1),
                                  .original_size = sizeof(grp1)};
  assert(qlinq_wire_encode_fec_header(pkt1, sizeof(pkt1), &hdr1) ==
         QLINQ_WIRE_OK);
  memcpy(pkt1 + QLINQ_WIRE_FEC_HEADER_SIZE, grp1, sizeof(grp1));
  assert(
      transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt1, sizeof(pkt1))));
  assert(transport_stream_write_track_checkpoint_frame(
      sconn->stream, first_alias, 0, 1, 1, false));
  cack->sent_object_id = 1;

  uint8_t got[16];
  size_t off = 0, cnt = 0;
  for (int i = 0; i < 100 && cnt < 1; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
  }
  assert(cnt == 1 && off == 4 && got[0] == 0x42);

  /* demand-unsubscribe unnamed track, queue an in-flight checkpoint on old
   * alias 4, and immediately re-subscribe before ticking src_state.tp! */
  qlinq_stream_close(sub);
  for (int i = 0; i < 100; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (!bstats.upstream_subscribed)
      break;
  }
  assert(!bstats.upstream_subscribed);

  /* queue stale checkpoint on old alias 4 before src processes UNSUBSCRIBE */
  assert(transport_stream_write_track_checkpoint_frame(
      sconn->stream, first_alias, 0, 2, 5, false));

  /* re-subscribe downstream -> bridge subscribes unnamed track with new alias
   */
  sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);
  for (int i = 0; i < 100; i++) {
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed)
      break;
  }
  assert(bstats.upstream_subscribed);

  /* now tick src so the stale checkpoint on alias 4 lands while resubscribed */
  for (int i = 0; i < 100; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
  }
  uint8_t second_alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &track,
                                            &second_alias) == 0);
  assert(second_alias == 9);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream.protocol_errors == 0);
  /* stale checkpoint [2..5] must not trigger NACKs on the new subscription */
  assert(bstats.upstream.repair_requests_sent == 0);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);

  /* also verify unnamed transport_subscribe does not reuse static alias 4 */
  raw_rx_t u_rx = {0};
  transport_config_t u_cfg = {.bind_hosts = {"127.0.0.1"},
                              .num_bind_hosts = 1,
                              .remote_hosts = {"127.0.0.1"},
                              .num_remote_hosts = 1,
                              .port = 19896,
                              .allow_insecure_peer = true,
                              .callback = on_raw_rx,
                              .user_data = &u_rx};
  u_rx.tp = transport_create(&u_cfg);
  assert(u_rx.tp != NULL);
  for (int i = 0; i < 200 && !u_rx.authed; i++) {
    transport_tick(src_state.tp);
    transport_tick(u_rx.tp);
    usleep(1000);
  }
  assert(u_rx.authed);

  moq_track_id_t utrack = {
      .type = MOQ_TRACK_DATA, .flags = MOQ_TRACK_FLAG_FEC_RATELESS, .name = ""};
  assert(transport_subscribe(u_rx.tp, utrack));
  for (int i = 0; i < 100; i++) {
    transport_tick(u_rx.tp);
    transport_tick(src_state.tp);
  }
  transport_conn_t *u_sconn = NULL;
  for (size_t c = 0; c < transport_connection_count(src_state.tp); c++) {
    transport_conn_t *cand = transport_connection_at(src_state.tp, c);
    if (transport_subscriptions_contains(&cand->send_subscriptions, &utrack)) {
      u_sconn = cand;
      break;
    }
  }
  assert(u_sconn != NULL);
  uint8_t u_alias1 = 0;
  assert(transport_subscriptions_find_alias(&u_sconn->send_subscriptions,
                                            &utrack, &u_alias1) == 0);
  assert(u_alias1 == (uint8_t)MOQ_TRACK_DATA);

  assert(transport_unsubscribe(u_rx.tp, utrack));
  assert(transport_stream_write_track_checkpoint_frame(
      u_sconn->stream, u_alias1, 0, 0, 3, false));
  assert(transport_subscribe(u_rx.tp, utrack));

  for (int i = 0; i < 100; i++) {
    transport_tick(src_state.tp);
    transport_tick(u_rx.tp);
  }
  uint8_t u_alias2 = 0;
  assert(transport_subscriptions_find_alias(&u_sconn->send_subscriptions,
                                            &utrack, &u_alias2) == 0);
  assert(u_alias2 >= 8);
  transport_stats_t u_stats = {0};
  assert(transport_get_stats(u_rx.tp, &u_stats));
  assert(u_stats.protocol_errors == 0 && u_stats.repair_requests_sent == 0);
  assert(transport_unsubscribe(u_rx.tp, utrack));

  /* 300 ordinary fixed-rate subscribe/unsubscribe cycles must never exhaust
   * dynamic aliases 8..255 even without peer control-stream frames */
  moq_track_id_t ord_track = {.type = MOQ_TRACK_DATA,
                              .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                              .name = "ordinary/cycle"};
  for (int c = 0; c < 300; c++) {
    assert(transport_subscribe(u_rx.tp, ord_track));
    assert(transport_unsubscribe(u_rx.tp, ord_track));
    if ((c & 15) == 15) {
      for (int t = 0; t < 10; t++) {
        transport_tick(u_rx.tp);
        transport_tick(src_state.tp);
      }
    }
  }

  /* 260 idle rateless subscribe/unsubscribe cycles also reclaim once ACKed */
  moq_track_id_t idle_rl = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "idle/rateless"};
  for (int c = 0; c < 260; c++) {
    assert(transport_subscribe(u_rx.tp, idle_rl));
    assert(transport_unsubscribe(u_rx.tp, idle_rl));
    for (int t = 0; t < 6; t++) {
      transport_tick(u_rx.tp);
      transport_tick(src_state.tp);
    }
  }
  assert(transport_get_stats(u_rx.tp, &u_stats));
  assert(u_stats.protocol_errors == 0);

  transport_destroy(u_rx.tp);
  transport_destroy(src_state.tp);
}

/* test byte-pressure eviction does not step past an earlier incoming object */
static void test_fixedrate_byte_pressure_incoming_bound(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19898,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .limits = {.max_udp_payload_size = 1500},
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg = {
      .eager_subscribe = true,
      .ordered_fec_data = true,
      .max_queued_records = 2048,
      .max_queued_bytes = 128U * 1024U * 1024U,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19898,
                                .receive_object_timeout_ms = 5000,
                                .limits = {.max_udp_payload_bytes = 1500},
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_FIXEDRATE,
                              .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19899,
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  for (int i = 0; i < 300 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  transport_conn_t *sconn = transport_connection_at(src_state.tp, 0);
  assert(sconn != NULL);
  sconn->negotiated_limits.max_fec_object_size = TRANSPORT_MAX_FEC_OBJECT_SIZE;
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "loss/feed"};
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &track,
                                            &alias) == 0);

  /* send object 0 so startup clears and reorder_next_object_id == 1 */
  uint8_t grp0[6] = {0, 4, 0xaa, 0, 0, 0};
  uint8_t pkt0[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(grp0)];
  qlinq_wire_fec_header_t hdr0 = {.alias = alias,
                                  .group_id = 0,
                                  .object_id = 0,
                                  .symbol_index = 0,
                                  .total_symbols = 1,
                                  .data_symbols = 1,
                                  .symbol_size = sizeof(grp0),
                                  .original_size = sizeof(grp0)};
  assert(qlinq_wire_encode_fec_header(pkt0, sizeof(pkt0), &hdr0) ==
         QLINQ_WIRE_OK);
  memcpy(pkt0 + QLINQ_WIRE_FEC_HEADER_SIZE, grp0, sizeof(grp0));
  assert(
      transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt0, sizeof(pkt0))));
  for (int i = 0; i < 40; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
  }

  /* build one 1 MiB grouped payload (16 x 65534-byte records = 1048576 B) */
  uint8_t *big_obj = malloc(TRANSPORT_MAX_FEC_OBJECT_SIZE);
  assert(big_obj != NULL);
  memset(big_obj, 0x33, TRANSPORT_MAX_FEC_OBJECT_SIZE);
  for (size_t r = 0; r < 16; r++) {
    uint16_t rlen = htons(65534U);
    memcpy(big_obj + r * 65536U, &rlen, 2);
  }

  /* leave object 1 and 2 missing; buffer 64 x 1 MiB objects (3..66) = 64 MiB */
  enum { SYM_SZ = 1024, DATA_SYMS = 1024 };
  for (uint64_t oid = 3; oid < 67; oid++) {
    big_obj[2] = (uint8_t)oid;
    for (uint16_t sym = 0; sym < DATA_SYMS; sym++) {
      uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + SYM_SZ];
      qlinq_wire_fec_header_t hdr = {.alias = alias,
                                     .group_id = 0,
                                     .object_id = oid,
                                     .symbol_index = sym,
                                     .total_symbols = DATA_SYMS,
                                     .data_symbols = DATA_SYMS,
                                     .symbol_size = SYM_SZ,
                                     .original_size =
                                         TRANSPORT_MAX_FEC_OBJECT_SIZE};
      assert(qlinq_wire_encode_fec_header(pkt, sizeof(pkt), &hdr) ==
             QLINQ_WIRE_OK);
      memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE, big_obj + (size_t)sym * SYM_SZ,
             SYM_SZ);
      while (!transport_queue_datagram(sconn, 0,
                                       ptls_iovec_init(pkt, sizeof(pkt)))) {
        transport_tick(src_state.tp);
        assert(qlinq_bridge_service(bridge, 0) == QLINQ_STATUS_OK);
      }
      if ((sym & 31U) == 31U) {
        transport_tick(src_state.tp);
        assert(qlinq_bridge_service(bridge, 0) == QLINQ_STATUS_OK);
      }
    }
    for (int d = 0; d < 8; d++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 0) == QLINQ_STATUS_OK);
    }
  }
  free(big_obj);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 60; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream.fec_objects_decoded >= 65)
      break;
  }
  /* object 0 unpacked (1 rec); 3..66 sit in reorder at 64 MiB behind missing
   * 1,2
   */
  assert(bstats.records_received == 1);

  /* now send object 2 (1 < 2 < 3) under full 64 MiB byte pressure!
   * pressure eviction must step 1 -> 2 (not past 2!), deliver 2, and
   * drain 3..66
   */
  uint8_t grp2[6] = {0, 4, 0xbb, 1, 2, 3};
  uint8_t pkt2[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(grp2)];
  qlinq_wire_fec_header_t hdr2 = {.alias = alias,
                                  .group_id = 0,
                                  .object_id = 2,
                                  .symbol_index = 0,
                                  .total_symbols = 1,
                                  .data_symbols = 1,
                                  .symbol_size = sizeof(grp2),
                                  .original_size = sizeof(grp2)};
  assert(qlinq_wire_encode_fec_header(pkt2, sizeof(pkt2), &hdr2) ==
         QLINQ_WIRE_OK);
  memcpy(pkt2 + QLINQ_WIRE_FEC_HEADER_SIZE, grp2, sizeof(grp2));
  assert(
      transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt2, sizeof(pkt2))));

  for (int i = 0; i < 80; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 1 + 1 + 64 * 16)
      break;
  }
  assert(bstats.records_received == 1 + 1 + 64 * 16);
  assert(bstats.upstream_objects_lost == 1);
  assert(bstats.records_dropped == 0);

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test upstream disconnect flushes decoded objects and backpressure waits */
static void test_disconnect_flush_and_backpressure_wait(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 19902,
                                .cert_file = "t/assets/server.crt",
                                .key_file = "t/assets/server.key",
                                .allow_insecure_peer = true,
                                .callback = on_lossy_src,
                                .user_data = &src_state};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  /* 96 KiB stream budget leaves ~32 KiB above the 64 KiB control reserve */
  qlinq_bridge_config_t bcfg = {
      .eager_subscribe = true,
      .ordered_fec_data = true,
      .upstream = {.listen = false,
                   .endpoint = {.bind_addresses = {"127.0.0.1"},
                                .bind_address_count = 1,
                                .remote_addresses = {"127.0.0.1"},
                                .remote_address_count = 1,
                                .port = 19902,
                                .reconnect_enabled = true,
                                .reconnect_initial_delay_ms = 5,
                                .receive_object_timeout_ms = 5000,
                                .security = {.shared_secret = "loss-test",
                                             .shared_secret_size = 9,
                                             .allow_insecure_peer = true}},
                   .stream = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_FIXEDRATE,
                              .name = "loss/feed"}},
      .downstream = {
          .listen = true,
          .endpoint = {.bind_addresses = {"127.0.0.1"},
                       .bind_address_count = 1,
                       .port = 19903,
                       .limits = {.max_reliable_record_bytes = 20480U,
                                  .max_stream_egress_bytes = 96U * 1024U,
                                  .max_total_stream_egress_bytes =
                                      3U * 1024U * 1024U},
                       .security = {.shared_secret = "loss-test",
                                    .shared_secret_size = 9,
                                    .certificate_file = "t/assets/server.crt",
                                    .private_key_file = "t/assets/server.key",
                                    .allow_insecure_peer = true}},
          .stream = {.content_type = QLINQ_CONTENT_DATA,
                     .delivery = QLINQ_DELIVERY_RELIABLE,
                     .name = "loss/feed"}}};
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t rx_ep_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19903,
      .security = {.shared_secret = "loss-test",
                   .shared_secret_size = 9,
                   .allow_insecure_peer = true}};
  qlinq_endpoint_t *rx_ep = qlinq_connect(ctx, &rx_ep_cfg);
  assert(rx_ep != NULL);
  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RELIABLE,
                                  .name = "loss/feed"};
  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    (void)qlinq_service(ctx, 2);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (src_state.subscribers == 1 && bstats.downstream_subscribers == 1)
      break;
  }
  assert(src_state.subscribers == 1 && bstats.downstream_subscribers == 1);

  transport_conn_t *sconn = transport_connection_at(src_state.tp, 0);
  assert(sconn != NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "loss/feed"};
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &track,
                                            &alias) == 0);

  /* part 1: send mid-stream objects 100 and 102 (101 missing, held in 5000 ms
   * startup window), then disconnect upstream and verify both flush in order */
  uint64_t ids[2] = {100, 102};
  for (size_t k = 0; k < 2; k++) {
    uint8_t grp[6] = {0, 4, (uint8_t)ids[k], 1, 2, 3};
    uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(grp)];
    qlinq_wire_fec_header_t hdr = {.alias = alias,
                                   .group_id = 0,
                                   .object_id = ids[k],
                                   .symbol_index = 0,
                                   .total_symbols = 1,
                                   .data_symbols = 1,
                                   .symbol_size = sizeof(grp),
                                   .original_size = sizeof(grp)};
    assert(qlinq_wire_encode_fec_header(pkt, sizeof(pkt), &hdr) ==
           QLINQ_WIRE_OK);
    memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE, grp, sizeof(grp));
    assert(
        transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt, sizeof(pkt))));
  }
  for (int i = 0; i < 40; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream.datagrams_received >= 2)
      break;
  }
  assert(bstats.upstream.datagrams_received >= 2);
  /* still held inside 5000 ms startup window */
  assert(bstats.records_received == 0);

  transport_shutdown(src_state.tp, "publisher exit");
  uint8_t got[32];
  size_t off = 0, cnt = 0;
  for (int i = 0; i < 100 && cnt < 2; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
  }
  assert(cnt == 2 && off == 8);
  assert(got[0] == 100 && got[4] == 102);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream_objects_lost == 1);

  /* part 2: reconnect a new publisher and send five 20 KiB records while
   * withholding downstream rx service so record 5 hits stream backpressure
   * under the 96 KiB stream limit while 22-byte track readiness stays true */
  transport_destroy(src_state.tp);
  src_state = (lossy_src_t){0};
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);
  for (int i = 0; i < 400 && src_state.subscribers == 0; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
  }
  assert(src_state.subscribers == 1);

  sconn = transport_connection_at(src_state.tp, 0);
  assert(sconn != NULL);
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &track,
                                            &alias) == 0);

  enum { REC20K = 20480, GRP_SZ = 2 + REC20K, SYM_K = 21, SYM_BYTES = 1000 };
  uint8_t *grp20k = calloc(SYM_K, SYM_BYTES);
  assert(grp20k != NULL);
  uint16_t len_be = htons(REC20K);
  memcpy(grp20k, &len_be, 2);
  memset(grp20k + 2, 0x5a, REC20K);

  for (uint64_t oid = 0; oid < 5; oid++) {
    for (uint16_t sym = 0; sym < SYM_K; sym++) {
      uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + SYM_BYTES];
      qlinq_wire_fec_header_t hdr = {.alias = alias,
                                     .group_id = 0,
                                     .object_id = oid,
                                     .symbol_index = sym,
                                     .total_symbols = SYM_K,
                                     .data_symbols = SYM_K,
                                     .symbol_size = SYM_BYTES,
                                     .original_size = GRP_SZ};
      assert(qlinq_wire_encode_fec_header(pkt, sizeof(pkt), &hdr) ==
             QLINQ_WIRE_OK);
      size_t pay = qlinq_wire_fec_payload_size(&hdr);
      assert(pay > 0 && pay <= SYM_BYTES);
      memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE, grp20k + (size_t)sym * SYM_BYTES,
             pay);
      assert(transport_queue_datagram(
          sconn, 0, ptls_iovec_init(pkt, QLINQ_WIRE_FEC_HEADER_SIZE + pay)));
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    }
  }
  free(grp20k);

  for (int i = 0; i < 40; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.queued_records >= 1 && bstats.downstream_backpressure > 0)
      break;
  }
  assert(bstats.queued_records >= 1 && bstats.downstream_backpressure > 0);
  /* settle any immediate quicly send timer before measuring poll wait */
  for (int i = 0; i < 4; i++)
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);

  int64_t t0 = transport_get_time_ms();
  for (int i = 0; i < 3; i++)
    assert(qlinq_bridge_service(bridge, 20) == QLINQ_STATUS_OK);
  int64_t waited = transport_get_time_ms() - t0;
  assert(waited >= 25);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

int main(void) {
  test_config_validation();
  test_p2p_to_flexicast_demand_gate();
  test_mesh_chain_and_eager_subscribe();
  test_same_mode_hop(false, 19850);
  test_same_mode_hop(true, 19854);
  test_lossy_track_end_propagation();
  test_rateless_demand_baseline_and_unsubscribe();
  test_settled_track_end_across_disconnect();
  test_fixedrate_wholly_lost_progress();
  test_assembler_loss_vs_terminal_retirement();
  test_fifo_overflow_surfaces_loss();
  test_rateless_media_keyframe_and_reload();
  test_partial_downstream_publication();
  test_one_shot_fencing_and_empty_end();
  test_fixedrate_startup_eviction_and_outage();
  test_pre_first_object_retire_and_unnamed_alias();
  test_fixedrate_byte_pressure_incoming_bound();
  test_disconnect_flush_and_backpressure_wait();
  printf("===QLINQ BRIDGE OK===\n");
  return 0;
}
