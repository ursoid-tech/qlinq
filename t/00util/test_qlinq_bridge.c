#include "qlinq_bridge.h"

#include "transport.h"
#include "transport_wire.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

int main(void) {
  test_config_validation();
  test_p2p_to_flexicast_demand_gate();
  test_mesh_chain_and_eager_subscribe();
  test_same_mode_hop(false, 19850);
  test_same_mode_hop(true, 19854);
  test_lossy_track_end_propagation();
  printf("===QLINQ BRIDGE OK===\n");
  return 0;
}
