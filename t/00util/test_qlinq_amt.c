#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "qlinq_amt.h"

#include "nanoamt/openssl.h"
#include "nanoamt/posix.h"
#include "nanoamt/relay_posix.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int64_t now_ms(void) {
  struct timespec ts;
  assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  int64_t ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  return ms > 0 ? ms : 1;
}

static size_t build_ipv4_udp(uint8_t *out, const uint8_t *payload, size_t size,
                             const uint8_t src[4], const uint8_t grp[4],
                             uint16_t port) {
  memset(out, 0, 28U);
  uint16_t total = (uint16_t)(28U + size);
  uint16_t ulen = (uint16_t)(8U + size);
  out[0] = 0x45U;
  out[2] = (uint8_t)(total >> 8);
  out[3] = (uint8_t)total;
  out[8] = 64U;
  out[9] = 17U;
  memcpy(out + 12U, src, 4U);
  memcpy(out + 16U, grp, 4U);
  uint32_t sum = 0;
  for (size_t i = 0; i < 20U; i += 2U)
    sum += ((uint32_t)out[i] << 8) | out[i + 1U];
  while (sum >> 16)
    sum = (sum & 0xffffU) + (sum >> 16);
  uint16_t csum = (uint16_t)~sum;
  out[10] = (uint8_t)(csum >> 8);
  out[11] = (uint8_t)csum;
  out[20] = 0x27U;
  out[21] = 0x10U;
  out[22] = (uint8_t)(port >> 8);
  out[23] = (uint8_t)port;
  out[24] = (uint8_t)(ulen >> 8);
  out[25] = (uint8_t)ulen;
  memcpy(out + 28U, payload, size);
  return total;
}

static void drain_ctx_events(qlinq_context_t *ctx) {
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev))
    qlinq_event_release(&ev);
}

static void test_validation(void) {
  assert(qlinq_amt_open(NULL) == NULL && errno == EINVAL);

  qlinq_amt_config_t base = {
      .direction = QLINQ_AMT_TO_QLINQ,
      .qlinq_listen = true,
      .qlinq_endpoint = {.bind_addresses = {"127.0.0.1"},
                         .bind_address_count = 1,
                         .port = 19510,
                         .security = {.shared_secret = "amt-test",
                                      .shared_secret_size = 8,
                                      .certificate_file = "t/assets/server.crt",
                                      .private_key_file = "t/assets/server.key",
                                      .allow_insecure_peer = true}},
      .qlinq_stream = {.content_type = QLINQ_CONTENT_DATA,
                       .delivery = QLINQ_DELIVERY_RATELESS,
                       .name = "amt/feed"},
      .amt_address = "127.0.0.1",
      .amt_port = 19511,
      .channel = {.source_address = "198.51.100.1",
                  .group_address = "232.42.42.1",
                  .udp_port = 5004}};

  /* reject missing amt_address in AMT_TO_QLINQ */
  qlinq_amt_config_t bad = base;
  bad.amt_address = NULL;
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);

  /* reject relay-only MTU setting in AMT_TO_QLINQ */
  bad = base;
  bad.amt_path_mtu = 1400;
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);

  /* reject link-local multicast group 224.0.0.1 */
  bad = base;
  bad.channel.group_address = "224.0.0.1";
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);

  /* reject non-unicast source address */
  bad = base;
  bad.channel.source_address = "232.1.1.1";
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);

  /* reject mismatched inner address families */
  bad = base;
  bad.channel.group_address = "ff3e::1";
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);

  /* reject reliable delivery on flexicast qlinq leg */
  bad = base;
  bad.qlinq_endpoint.group_delivery.enabled = true;
  bad.qlinq_endpoint.group_delivery.group_address = "232.42.42.10";
  bad.qlinq_endpoint.group_delivery.port = 19512;
  bad.qlinq_endpoint.group_delivery.interface_address = "127.0.0.1";
  bad.qlinq_stream.delivery = QLINQ_DELIVERY_RELIABLE;
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);

  /* reject MTU < 576 in QLINQ_TO_AMT */
  bad = base;
  bad.direction = QLINQ_QLINQ_TO_AMT;
  bad.qlinq_listen = false;
  bad.qlinq_endpoint.remote_addresses[0] = "127.0.0.1";
  bad.qlinq_endpoint.remote_address_count = 1;
  bad.amt_path_mtu = 575;
  assert(qlinq_amt_open(&bad) == NULL && errno == EINVAL);
}

/* test qlinq -> AMT relay (IPv4 fragmentation, demand gate, and IPv6 checksum)
 */
static void test_qlinq_to_amt_ipv4_and_ipv6(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = 19520,
      .security = {.shared_secret = "out-secret",
                   .shared_secret_size = 10,
                   .certificate_file = "t/assets/server.crt",
                   .private_key_file = "t/assets/server.key",
                   .allow_insecure_peer = true}};
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);

  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RELIABLE,
                                  .name = "export/v4"};
  qlinq_stream_t *pub = qlinq_publish(src, &st_cfg);
  assert(pub != NULL);

  qlinq_amt_config_t bcfg = {
      .direction = QLINQ_QLINQ_TO_AMT,
      .qlinq_listen = false,
      .qlinq_endpoint = {.bind_addresses = {"127.0.0.1"},
                         .bind_address_count = 1,
                         .remote_addresses = {"127.0.0.1"},
                         .remote_address_count = 1,
                         .port = 19520,
                         .security = {.shared_secret = "out-secret",
                                      .shared_secret_size = 10,
                                      .allow_insecure_peer = true}},
      .qlinq_stream = st_cfg,
      .amt_address = "127.0.0.1",
      .amt_port = 19521,
      .amt_path_mtu = 1400,
      .channel = {.source_address = "192.0.2.10",
                  .group_address = "232.42.42.10",
                  .udp_port = 5004,
                  .source_port = 12345},
      .min_subscribers = 1};
  qlinq_amt_t *bridge = qlinq_amt_open(&bcfg);
  assert(bridge != NULL);

  qlinq_amt_stats_t bstats = {0};
  qlinq_stream_stats_t pstats = {0};
  for (int i = 0; i < 150; i++) {
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_amt_get_stats(bridge, &bstats));
    if (bstats.qlinq.active_connections == 1)
      break;
  }
  assert(bstats.qlinq.active_connections == 1);
  assert(!bstats.upstream_joined);
  assert(qlinq_stream_get_stats(pub, &pstats) && pstats.subscribers == 0);

  /* open RFC 7450 AMT gateway for (192.0.2.10, 232.42.42.10, 5004) */
  nanoamt_config gw_cfg = {
      .discovery = {.ip = {127, 0, 0, 1}, .ip_version = 4, .port = 19521},
      .source = {192, 0, 2, 10},
      .group = {232, 42, 42, 10},
      .port = 5004,
      .ip_version = 4,
      .random_bytes = nanoamt_openssl_random};
  nanoamt_posix *gw = nanoamt_posix_open(&gw_cfg, now_ms());
  assert(gw != NULL);

  for (int i = 0; i < 300; i++) {
    assert(nanoamt_posix_send(gw, now_ms()) >= 0);
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(bridge, 2) == QLINQ_STATUS_OK);
    nanoamt_packet pkt;
    while (nanoamt_posix_receive(gw, now_ms(), &pkt) != NANOAMT_AGAIN) {
    }
    assert(qlinq_amt_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(pub, &pstats));
    if (nanoamt_posix_is_joined(gw) && bstats.upstream_joined &&
        pstats.subscribers == 1)
      break;
  }
  assert(nanoamt_posix_is_joined(gw));
  assert(bstats.upstream_joined && bstats.upstream_joins == 1);
  assert(pstats.subscribers == 1);

  /* send 64-byte record and 3000-byte record (exercises outer AMT
   * fragmentation) */
  uint8_t large[3000];
  for (size_t i = 0; i < sizeof(large); i++)
    large[i] = (uint8_t)((i * 37U + 5U) & 0xffU);

  size_t sizes[2] = {64U, sizeof(large)};
  for (size_t s = 0; s < 2; s++) {
    qlinq_record_t qrec = {.sequence = s, .data = large, .size = sizes[s]};
    assert(qlinq_stream_send(pub, &qrec) == QLINQ_SEND_SENT);
    (void)qlinq_endpoint_flush(src);

    bool got = false;
    for (int i = 0; i < 300 && !got; i++) {
      (void)qlinq_service(ctx, 2);
      drain_ctx_events(ctx);
      assert(qlinq_amt_service(bridge, 2) == QLINQ_STATUS_OK);
      nanoamt_packet pkt;
      int rc;
      while ((rc = nanoamt_posix_receive(gw, now_ms(), &pkt)) !=
             NANOAMT_AGAIN) {
        assert(rc >= 0);
        if (rc == NANOAMT_PACKET) {
          assert(pkt.source.port == 12345 && pkt.destination.port == 5004);
          assert(pkt.size == sizes[s]);
          assert(memcmp(pkt.data, large, sizes[s]) == 0);
          got = true;
        }
      }
    }
    assert(got);
  }

  /* leave AMT group and verify qlinq subscription closes */
  assert(nanoamt_posix_leave(gw, now_ms()) == 0);
  assert(nanoamt_posix_send(gw, now_ms()) >= 0);
  for (int i = 0; i < 200; i++) {
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_amt_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(pub, &pstats));
    if (!bstats.upstream_joined && pstats.subscribers == 0)
      break;
  }
  assert(!bstats.upstream_joined && bstats.upstream_leaves == 1);
  assert(pstats.subscribers == 0);

  nanoamt_posix_close(gw);
  qlinq_amt_close(bridge);

  /* test IPv6 inner + outer AMT export */
  qlinq_stream_config_t st6_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                   .delivery = QLINQ_DELIVERY_RATELESS,
                                   .name = "export/v6"};
  qlinq_stream_t *pub6 = qlinq_publish(src, &st6_cfg);
  assert(pub6 != NULL);

  qlinq_amt_config_t b6_cfg = bcfg;
  b6_cfg.qlinq_stream = st6_cfg;
  b6_cfg.amt_address = "::1";
  b6_cfg.amt_port = 19522;
  b6_cfg.amt_path_mtu = 1500;
  b6_cfg.channel.source_address = "2001:db8::1";
  b6_cfg.channel.group_address = "ff3e::1";
  b6_cfg.channel.udp_port = 5006;
  qlinq_amt_t *b6 = qlinq_amt_open(&b6_cfg);
  assert(b6 != NULL);

  nanoamt_config gw6_cfg = {
      .port = 5006, .ip_version = 6, .random_bytes = nanoamt_openssl_random};
  gw6_cfg.discovery.ip_version = 6;
  gw6_cfg.discovery.ip[15] = 1;
  gw6_cfg.discovery.port = 19522;
  gw6_cfg.source[0] = 0x20;
  gw6_cfg.source[1] = 0x01;
  gw6_cfg.source[2] = 0x0d;
  gw6_cfg.source[3] = 0xb8;
  gw6_cfg.source[15] = 1;
  gw6_cfg.group[0] = 0xff;
  gw6_cfg.group[1] = 0x3e;
  gw6_cfg.group[15] = 1;
  nanoamt_posix *gw6 = nanoamt_posix_open(&gw6_cfg, now_ms());
  assert(gw6 != NULL);

  for (int i = 0; i < 300; i++) {
    assert(nanoamt_posix_send(gw6, now_ms()) >= 0);
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(b6, 2) == QLINQ_STATUS_OK);
    nanoamt_packet pkt;
    while (nanoamt_posix_receive(gw6, now_ms(), &pkt) != NANOAMT_AGAIN) {
    }
    assert(qlinq_amt_get_stats(b6, &bstats));
    assert(qlinq_stream_get_stats(pub6, &pstats));
    if (nanoamt_posix_is_joined(gw6) && bstats.upstream_joined &&
        pstats.subscribers == 1)
      break;
  }
  assert(nanoamt_posix_is_joined(gw6) && pstats.subscribers == 1);

  qlinq_record_t q6 = {.sequence = 0, .data = large, .size = 256U};
  assert(qlinq_stream_send(pub6, &q6) != QLINQ_SEND_INVALID);
  (void)qlinq_endpoint_flush(src);

  bool got6 = false;
  for (int i = 0; i < 300 && !got6; i++) {
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(b6, 2) == QLINQ_STATUS_OK);
    nanoamt_packet pkt;
    int rc;
    while ((rc = nanoamt_posix_receive(gw6, now_ms(), &pkt)) != NANOAMT_AGAIN) {
      assert(rc >= 0);
      if (rc == NANOAMT_PACKET) {
        assert(pkt.size == 256U && memcmp(pkt.data, large, 256U) == 0);
        got6 = true;
      }
    }
  }
  assert(got6);

  nanoamt_posix_close(gw6);
  qlinq_amt_close(b6);
  qlinq_context_destroy(ctx);
}

/* test AMT gateway -> qlinq Flexicast group + back-to-back AMT roundtrip */
static void test_amt_to_qlinq_flexicast_and_roundtrip(void) {
  /* 1. raw nanoamt_relay_posix -> qlinq_amt (AMT_TO_QLINQ) -> 2 Flexicast rx */
  nanoamt_relay_posix_config rcfg = {0};
  rcfg.listen.ip_version = 4;
  rcfg.listen.ip[0] = 127;
  rcfg.listen.ip[3] = 1;
  rcfg.listen.port = 19530;
  rcfg.input_capacity = 64U;
  rcfg.relay.random_bytes = nanoamt_openssl_random;
  rcfg.relay.response_mac = nanoamt_openssl_response_mac;
  nanoamt_relay_posix *ext_relay = nanoamt_relay_posix_open(&rcfg, now_ms());
  assert(ext_relay != NULL);

  qlinq_stream_config_t st_cfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = QLINQ_DELIVERY_RATELESS,
                                  .name = "ingest/mcast"};

  qlinq_amt_config_t in_cfg = {
      .direction = QLINQ_AMT_TO_QLINQ,
      .qlinq_listen = true,
      .qlinq_endpoint = {.bind_addresses = {"127.0.0.1"},
                         .bind_address_count = 1,
                         .port = 19531,
                         .security = {.shared_secret = "lan-mcast",
                                      .shared_secret_size = 9,
                                      .certificate_file = "t/assets/server.crt",
                                      .private_key_file = "t/assets/server.key",
                                      .allow_insecure_peer = true},
                         .group_delivery = {.enabled = true,
                                            .group_address = "232.42.42.31",
                                            .port = 19631,
                                            .interface_address = "127.0.0.1"}},
      .qlinq_stream = st_cfg,
      .amt_address = "127.0.0.1",
      .amt_port = 19530,
      .channel = {.source_address = "198.51.100.5",
                  .group_address = "232.42.42.30",
                  .udp_port = 5010},
      .min_subscribers = 2};
  qlinq_amt_t *in_bridge = qlinq_amt_open(&in_cfg);
  assert(in_bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t rx_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = 19531,
      .security = {.shared_secret = "lan-mcast",
                   .shared_secret_size = 9,
                   .allow_insecure_peer = true},
      .group_delivery = {.enabled = true, .interface_address = "127.0.0.1"}};

  qlinq_endpoint_t *rx1 = qlinq_connect(ctx, &rx_cfg);
  qlinq_stream_t *sub1 = qlinq_subscribe(rx1, &st_cfg);
  assert(rx1 && sub1);

  qlinq_amt_stats_t bstats = {0};
  for (int i = 0; i < 150; i++) {
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(in_bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_amt_get_stats(in_bridge, &bstats));
    if (bstats.qlinq_subscribers == 1)
      break;
  }
  assert(bstats.qlinq_subscribers == 1);
  assert(!bstats.upstream_joined && bstats.upstream_joins == 0);

  qlinq_endpoint_t *rx2 = qlinq_connect(ctx, &rx_cfg);
  qlinq_stream_t *sub2 = qlinq_subscribe(rx2, &st_cfg);
  assert(rx2 && sub2);

  for (int i = 0; i < 400; i++) {
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(in_bridge, 2) == QLINQ_STATUS_OK);
    while (nanoamt_relay_posix_receive(ext_relay, now_ms()) != NANOAMT_AGAIN) {
    }
    assert(nanoamt_relay_posix_send(ext_relay, now_ms()) >= 0);
    assert(qlinq_amt_get_stats(in_bridge, &bstats));
    if (bstats.upstream_joined && bstats.qlinq.active_group_members == 2)
      break;
  }
  assert(bstats.upstream_joined && bstats.upstream_joins == 1);
  assert(bstats.qlinq.active_group_members == 2);

  uint8_t src4[4] = {198, 51, 100, 5};
  uint8_t grp4[4] = {232, 42, 42, 30};
  uint8_t expected[16 * 128];
  for (size_t i = 0; i < sizeof(expected); i++)
    expected[i] = (uint8_t)((i * 19U + 11U) & 0xffU);

  /* inject wrong destination port packet first (must be rejected) */
  uint8_t ip_pkt[512];
  size_t ip_len = build_ipv4_udp(ip_pkt, expected, 64U, src4, grp4, 9999U);
  assert(nanoamt_relay_posix_forward(ext_relay, now_ms(), ip_pkt, ip_len) == 0);
  assert(nanoamt_relay_posix_send(ext_relay, now_ms()) >= 0);

  for (size_t r = 0; r < 16; r++) {
    ip_len =
        build_ipv4_udp(ip_pkt, expected + r * 128U, 128U, src4, grp4, 5010U);
    assert(nanoamt_relay_posix_forward(ext_relay, now_ms(), ip_pkt, ip_len) ==
           0);
    assert(nanoamt_relay_posix_send(ext_relay, now_ms()) >= 0);
  }

  uint8_t got1[sizeof(expected)], got2[sizeof(expected)];
  size_t off1 = 0, off2 = 0, cnt1 = 0, cnt2 = 0;
  for (int i = 0; i < 400 && (cnt1 < 16 || cnt2 < 16); i++) {
    assert(nanoamt_relay_posix_send(ext_relay, now_ms()) >= 0);
    assert(qlinq_amt_service(in_bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_amt_flush(in_bridge);
    (void)qlinq_service(ctx, 2);

    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.stream == sub1) {
          memcpy(got1 + off1, ev.record.data, ev.record.size);
          off1 += ev.record.size;
          cnt1++;
        } else if (ev.stream == sub2) {
          memcpy(got2 + off2, ev.record.data, ev.record.size);
          off2 += ev.record.size;
          cnt2++;
        }
      }
      qlinq_event_release(&ev);
    }
  }
  assert(cnt1 == 16 && cnt2 == 16);
  assert(memcmp(got1, expected, sizeof(expected)) == 0);
  assert(memcmp(got2, expected, sizeof(expected)) == 0);

  assert(qlinq_amt_get_stats(in_bridge, &bstats));
  assert(bstats.amt_packets_rejected == 1);
  assert(bstats.qlinq.group_native_packets_sent > 0);

  /* close both subscribers and verify AMT gateway leaves */
  qlinq_stream_close(sub1);
  qlinq_stream_close(sub2);
  for (int i = 0; i < 200; i++) {
    (void)qlinq_service(ctx, 2);
    drain_ctx_events(ctx);
    assert(qlinq_amt_service(in_bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_amt_get_stats(in_bridge, &bstats));
    if (!bstats.upstream_joined && bstats.upstream_leaves == 1)
      break;
  }
  assert(!bstats.upstream_joined && bstats.upstream_leaves == 1);

  qlinq_amt_close(in_bridge);
  nanoamt_relay_posix_close(ext_relay);
  qlinq_context_destroy(ctx);
}

int main(void) {
  test_validation();
  test_qlinq_to_amt_ipv4_and_ipv6();
  test_amt_to_qlinq_flexicast_and_roundtrip();
  printf("===QLINQ AMT BRIDGE OK===\n");
  return 0;
}
