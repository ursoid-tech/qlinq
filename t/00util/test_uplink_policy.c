#include "transport_egress.h"
#include "transport_fixture.h"
#include "transport_internal.h"
#include "transport_paths.h"
#include "transport_publish.h"
#include "transport_sim_host.h"
#include "transport_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
  uint64_t now_ns;
  size_t packets_sent;
  size_t bytes_sent;
} fake_egress_ctx_t;

static uint64_t fake_egress_now(void *ctx) {
  return ((fake_egress_ctx_t *)ctx)->now_ns;
}

static ssize_t fake_egress_send(void *ctx, int path_token,
                                const struct sockaddr *dest, socklen_t dest_len,
                                const struct sockaddr *src, uint32_t ifindex,
                                const struct iovec *datagrams, size_t count,
                                size_t gso, uint8_t ecn) {
  (void)path_token;
  (void)dest;
  (void)dest_len;
  (void)src;
  (void)ifindex;
  (void)gso;
  (void)ecn;
  fake_egress_ctx_t *f = ctx;
  for (size_t i = 0; i < count; i++) {
    f->packets_sent++;
    f->bytes_sent += datagrams[i].iov_len;
  }
  return (ssize_t)count;
}

static void test_egress_rate_cap_unit(void) {
  transport_egress_t egress;
  assert(transport_egress_init(&egress, 64, 64 * 1500));
  fake_egress_ctx_t ctx = {.now_ns = 1000000000ULL};
  egress.sender = fake_egress_send;
  egress.sender_context = &ctx;
  egress.now_ns = fake_egress_now;

  /* 100 KB/s cap, 4 KB burst */
  transport_egress_set_rate_limit(&egress, 100000ULL, 4000ULL);

  struct sockaddr_in dst = {0};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(4433);
  dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  uint8_t buf[1000];
  memset(buf, 0x5a, sizeof(buf));
  struct iovec iovs[20];
  for (size_t i = 0; i < 20; i++) {
    iovs[i].iov_base = buf;
    iovs[i].iov_len = sizeof(buf);
  }

  /* first burst allows exactly 4 packets; remaining 16 queue */
  assert(transport_egress_submit(&egress, 1, (const struct sockaddr *)&dst,
                                 sizeof(dst), iovs, 20, 0));
  assert(ctx.packets_sent == 4);
  assert(ctx.bytes_sent == 4000);
  assert(egress.count == 16);
  assert(egress.rate_throttled_packets >= 16);
  assert(transport_egress_rate_available(&egress, ctx.now_ns) == 0);
  assert(!transport_egress_ready_to_send(&egress, ctx.now_ns));

  /* next wakeup should be 10 ms later (1000 bytes at 100 KB/s) */
  uint64_t next_ns = transport_egress_next_send_ns(&egress, ctx.now_ns);
  assert(next_ns == ctx.now_ns + 10000000ULL);

  /* advance 5 ms: still not enough for a 1000-byte packet */
  ctx.now_ns += 5000000ULL;
  assert(!transport_egress_ready_to_send(&egress, ctx.now_ns));
  assert(transport_egress_flush(&egress, 1));
  assert(ctx.packets_sent == 4);

  /* advance another 5 ms: ready to send and exactly 1 more packet drains */
  ctx.now_ns += 5000000ULL;
  assert(transport_egress_ready_to_send(&egress, ctx.now_ns));
  assert(transport_egress_flush(&egress, 1));
  assert(ctx.packets_sent == 5);
  assert(egress.count == 15);

  /* advance 150 ms in 10 ms steps: drains remaining 15 packets at 100 KB/s */
  for (size_t step = 0; step < 15; step++) {
    ctx.now_ns += 10000000ULL;
    assert(transport_egress_flush(&egress, 1));
    assert(ctx.packets_sent == 6 + step);
  }
  assert(egress.count == 0);
  assert(ctx.bytes_sent == 20000);

  transport_egress_destroy(&egress);

  /* two sockets sharing one uplink rate bucket share a single 100 KB/s cap */
  transport_rate_bucket_t shared = {0};
  transport_rate_bucket_set(&shared, 100000ULL, 4000ULL);
  transport_egress_t e1, e2;
  assert(transport_egress_init(&e1, 32, 32 * 1500));
  assert(transport_egress_init(&e2, 32, 32 * 1500));
  fake_egress_ctx_t sctx = {.now_ns = 1000000000ULL};
  e1.sender = e2.sender = fake_egress_send;
  e1.sender_context = e2.sender_context = &sctx;
  e1.now_ns = e2.now_ns = fake_egress_now;
  e1.rate_bucket = e2.rate_bucket = &shared;
  assert(transport_egress_submit(&e1, 1, (const struct sockaddr *)&dst,
                                 sizeof(dst), iovs, 3, 0));
  assert(transport_egress_submit(&e2, 2, (const struct sockaddr *)&dst,
                                 sizeof(dst), iovs, 3, 0));
  /* combined immediate send is capped at 4000 B (3 on e1 + 1 on e2) */
  assert(sctx.packets_sent == 4 && sctx.bytes_sent == 4000);
  assert(e1.count == 0 && e2.count == 2);
  transport_egress_destroy(&e1);
  transport_egress_destroy(&e2);
}

static void test_priority_preference_and_spillover(void) {
  transport_fixture_t f = {0};
  fixture_create_multipath(&f, 19911, "127.85.3.1", "127.85.4.1", "127.85.3.2",
                           "127.85.4.2");

  transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
  size_t path_count = 0;
  for (size_t attempt = 0; attempt < 2000; attempt++) {
    fixture_tick(&f);
    if (f.server.authenticated && f.client.authenticated) {
      path_count = transport_publish_collect_paths(
          f.server.transport, f.server.conn, 1200, 0,
          transport_get_monotonic_ns(), paths);
      if (path_count == 2)
        break;
    }
  }
  assert(path_count == 2);

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "prio-test"};
  fixture_subscribe(&f, &f.client, track);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);

  transport_t *t = f.server.transport;
  transport_conn_t *conn = f.server.conn;

  /* prefer uplink 0 (priority 0) over uplink 1 (priority 1) */
  uint8_t u0 = t->sockets[paths[0].physical].uplink_id;
  uint8_t u1 = t->sockets[paths[1].physical].uplink_id;
  assert(u0 != u1 && u0 < TRANSPORT_MAX_PATHS && u1 < TRANSPORT_MAX_PATHS);

  t->uplink_policies[u0] =
      (qlinq_uplink_policy_t){.priority = 0, .max_bytes_per_second = 0};
  t->uplink_policies[u1] =
      (qlinq_uplink_policy_t){.priority = 1, .max_bytes_per_second = 250000};
  transport_rate_bucket_set(&t->uplink_rate_buckets[u0], 0, 0);
  transport_rate_bucket_set(&t->uplink_rate_buckets[u1], 250000, 0);
  assert(t->sockets[paths[1].physical].egress.rate_bucket->rate_limit_bps ==
         250000);

  /* make secondary look slightly lower-latency so priority is what wins */
  transport_conn_path_t *slot0 =
      transport_conn_slot_for_native(conn, paths[0].physical, paths[0].quic);
  transport_conn_path_t *slot1 =
      transport_conn_slot_for_native(conn, paths[1].physical, paths[1].quic);
  slot0->state = (path_state_t){.b_ewma = FP_FROM_INT(1000),
                                .l_ewma = FP_FROM_FLOAT(0.025f),
                                .p_ewma = 0,
                                .q_ewma = 0,
                                .initialized = true};
  slot0->state_overridden = true;
  slot1->state = (path_state_t){.b_ewma = FP_FROM_INT(1000),
                                .l_ewma = FP_FROM_FLOAT(0.010f),
                                .p_ewma = 0,
                                .q_ewma = 0,
                                .initialized = true};
  slot1->state_overridden = true;

  /* healthy preferred link: all symbols go to path 0 */
  uint8_t payload[2400];
  memset(payload, 0x42, sizeof(payload));
  moq_object_t obj = {.track_id = track,
                      .group_id = 1,
                      .object_id = 0,
                      .data = payload,
                      .size = sizeof(payload)};
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_SENT);
  size_t on_p0 = 0, on_p1 = 0;
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d =
        &conn->dgram_stage[(conn->dgram_stage_head + i) %
                           QLINQ_DGRAM_STAGE_CAPACITY];
    if (d->quic_path == paths[0].quic)
      on_p0++;
    else if (d->quic_path == paths[1].quic)
      on_p1++;
  }
  assert(on_p0 > 0 && on_p1 == 0);

  /* drain staged datagrams */
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);

  /* now cap preferred uplink 0 to 0 available tokens by depleting its bucket
   * with a tiny rate cap, forcing spillover onto secondary uplink 1 */
  t->uplink_policies[u0] =
      (qlinq_uplink_policy_t){.priority = 0, .max_bytes_per_second = 1000};
  transport_rate_bucket_set(&t->uplink_rate_buckets[u0], 1000, 0);
  t->sockets[paths[0].physical].egress.rate_bucket->initialized = true;
  t->sockets[paths[0].physical].egress.rate_bucket->last_ns =
      transport_now_ns(t);
  t->sockets[paths[0].physical].egress.rate_bucket->tokens_bytes = 0;

  obj.object_id = 1;
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_SENT);
  size_t spill_p0 = 0, spill_p1 = 0;
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d =
        &conn->dgram_stage[(conn->dgram_stage_head + i) %
                           QLINQ_DGRAM_STAGE_CAPACITY];
    if (d->quic_path == paths[0].quic)
      spill_p0++;
    else if (d->quic_path == paths[1].quic)
      spill_p1++;
  }
  assert(spill_p1 > 0 && spill_p0 == 0);

  fixture_destroy(&f);
}

typedef struct {
  sim_node_t base;
  size_t wifi_socket_idx;
  size_t cell_socket_idx;
  uint64_t wifi_bytes_sent;
  uint64_t cell_bytes_sent;
  uint32_t wifi_loss_pct;
  uint32_t loss_rng;
  bool loss_active;
} cap_sim_node_t;

static ssize_t cap_sim_send(void *context, const transport_drive_path_t *path,
                            const struct sockaddr *source,
                            const struct sockaddr *destination, socklen_t len,
                            uint32_t ifindex, uint8_t ecn, size_t gso,
                            const struct iovec *datagrams, size_t count) {
  cap_sim_node_t *cn = context;
  bool is_wifi = (path->uplink_id == 0);
  bool is_cell = (path->uplink_id == 1);
  size_t total_bytes = 0;
  for (size_t i = 0; i < count; i++)
    total_bytes += datagrams[i].iov_len;
  if (is_wifi)
    cn->wifi_bytes_sent += total_bytes;
  else if (is_cell)
    cn->cell_bytes_sent += total_bytes;

  if (cn->loss_active && is_wifi && cn->wifi_loss_pct > 0) {
    /* simulate loss on wi-fi link while still counting wire attempts */
    size_t accepted = 0;
    for (size_t i = 0; i < count; i++) {
      uint32_t x = cn->loss_rng ? cn->loss_rng : 0x12345678U;
      x ^= x << 13;
      x ^= x >> 17;
      x ^= x << 5;
      cn->loss_rng = x;
      if ((x % 100U) < cn->wifi_loss_pct) {
        accepted++;
        continue;
      }
      ssize_t r = sim_send(&cn->base, path, source, destination, len, ifindex,
                           ecn, gso, &datagrams[i], 1);
      if (r < 0)
        return accepted ? (ssize_t)accepted : -1;
      if (r == 0)
        break;
      accepted++;
    }
    return (ssize_t)accepted;
  }
  return sim_send(&cn->base, path, source, destination, len, ifindex, ecn, gso,
                  datagrams, count);
}

static void run_cellular_cap_scenario(uint32_t wifi_loss_pct,
                                      uint64_t cell_cap_bps) {
  sim_network_t net = {.now_ns = 1000000000ULL, .delay_ns = 5000000ULL};
  cap_sim_node_t server_cn = {.wifi_loss_pct = wifi_loss_pct};
  sim_node_t client_n = {0};
  fixture_endpoint_t sep = {.server = true};
  fixture_endpoint_t cep = {.server = false};

  transport_drive_host_t shost = sim_host(&server_cn.base, &net);
  shost.context = &server_cn;
  shost.send = cap_sim_send;
  transport_drive_host_t chost = sim_host(&client_n, &net);

  transport_config_t scfg = transport_test_multipath_config(
      true, 19922, "127.90.1.1", "127.90.2.1", NULL, NULL, fixture_event, &sep);
  scfg.ep.uplink_policies[0] =
      (qlinq_uplink_policy_t){.priority = 0, .max_bytes_per_second = 0};
  scfg.ep.uplink_policies[1] = (qlinq_uplink_policy_t){
      .priority = 1, .max_bytes_per_second = cell_cap_bps};
  scfg.drive_host = &shost;

  transport_config_t ccfg = transport_test_multipath_config(
      false, 19922, "127.90.1.2", "127.90.2.2", "127.90.1.1", "127.90.2.1",
      fixture_event, &cep);
  ccfg.drive_host = &chost;

  transport_t *st = transport_drive_create(&scfg);
  transport_t *ct = transport_drive_create(&ccfg);
  assert(st && ct);
  server_cn.base.transport = sep.transport = st;
  client_n.transport = cep.transport = ct;

  /* handshake and validate both paths */
  sim_advance_ms(&net, 1500);
  assert(sep.authenticated && cep.authenticated);

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "cap-loss-test"};
  assert(transport_subscribe(ct, track));
  sim_advance_ms(&net, 200);
  assert(sep.subscriptions == 1);

  /* start 1.0s measurement window with wi-fi loss and heavy traffic */
  uint64_t win_start_ns = net.now_ns;
  uint64_t cell_start = server_cn.cell_bytes_sent;
  server_cn.loss_active = true;
  uint8_t frame[3600];
  memset(frame, 0xab, sizeof(frame));
  uint64_t obj_id = 0;

  for (size_t step = 0; step < 200; step++) {
    sim_advance(&net, 5000000ULL); /* 5 ms steps -> 1.0 s total */
    for (size_t burst_i = 0; burst_i < 2; burst_i++) {
      moq_object_t obj = {.track_id = track,
                          .group_id = 1,
                          .object_id = obj_id++,
                          .data = frame,
                          .size = sizeof(frame),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = 120000};
      (void)transport_publish_ex(st, &obj);
    }
    transport_drive_tick(st, net.now_ns);
  }

  uint64_t elapsed_ns = net.now_ns - win_start_ns;
  uint64_t cell_delta = server_cn.cell_bytes_sent - cell_start;
  uint64_t burst = st->sockets[1].egress.rate_bucket->burst_bytes;
  uint64_t max_allowed = (uint64_t)(((__uint128_t)cell_cap_bps * elapsed_ns) /
                                    UINT64_C(1000000000)) +
                         burst + 1500ULL;
  printf("cellular_cap_under_wifi_loss(loss=%u%% cap=%llu B/s): "
         "elapsed_ms=%llu cell_bytes=%llu max_allowed=%llu wifi_bytes=%llu\n",
         wifi_loss_pct, (unsigned long long)cell_cap_bps,
         (unsigned long long)(elapsed_ns / 1000000ULL),
         (unsigned long long)cell_delta, (unsigned long long)max_allowed,
         (unsigned long long)server_cn.wifi_bytes_sent);
  assert(cell_delta > 0);
  assert(cell_delta <= max_allowed);

  transport_destroy(ct);
  transport_destroy(st);
}

static void test_cellular_cap_under_wifi_loss(void) {
  run_cellular_cap_scenario(50, 125000ULL);
  run_cellular_cap_scenario(90, 20000ULL);
}

int main(void) {
  test_egress_rate_cap_unit();
  test_priority_preference_and_spillover();
  test_cellular_cap_under_wifi_loss();
  printf("===UPLINK POLICY OK===\n");
  return 0;
}
