#include "transport_fixture.h"
#include "transport_poll_host.h"
#include "transport_paths.h"
#include "transport_udp.h"
#include <errno.h>
#include <stdio.h>

#define transport_udp_send_batch_ecn real_udp_send_batch_ecn
#define transport_udp_send_batch_pktinfo real_udp_send_batch_pktinfo
#include "../../src/common/transport_udp.c"
#undef transport_udp_send_batch_pktinfo
#undef transport_udp_send_batch_ecn

/* Replace only the socket send boundary. Both real QLINQ schedulers and
 * encrypted QUIC recovery run unchanged; a dropped send still succeeds. */
static int dropped_fds[2] = {-1, -1};
static size_t dropped_packets;
static size_t forced_path;

/* Hold only the client's primary flight while allowing the secondary through.
 * Every held UDP datagram is delivered once, so a setup loss can only come
 * from protocol ordering, not the simulated network dropping a packet. */
static transport_t *startup_client;
static bool startup_delay, startup_released;
static int64_t startup_hold_at;
static size_t startup_early_secondary, startup_held_count, startup_delivered;
static struct {
  struct sockaddr_storage source, destination;
  socklen_t destination_len;
  uint32_t ifindex;
  uint8_t ecn;
  size_t size;
  uint8_t data[1500];
} startup_held[64];

static quicly_error_t force_path(quicly_path_scheduler_t *scheduler,
                                 quicly_conn_t *conn,
                                 quicly_send_context_t *s) {
  (void)scheduler;
  return quicly_send_on_path(conn, s, forced_path, NULL);
}

static quicly_path_scheduler_t forced_scheduler = {.do_send = force_path};

ssize_t transport_udp_send_batch_ecn(int fd, const struct sockaddr *destination,
                                     socklen_t destination_len,
                                     const struct iovec *datagrams,
                                     size_t count, size_t max_gso_segments,
                                     uint8_t ecn) {
  return transport_udp_send_batch_pktinfo(fd, destination, destination_len,
                                          NULL, 0, datagrams, count,
                                          max_gso_segments, ecn);
}

ssize_t transport_udp_send_batch_pktinfo(
    int fd, const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, size_t count, size_t max_gso_segments,
    uint8_t ecn) {
  assert(max_gso_segments == 0 || max_gso_segments == 6 ||
         max_gso_segments == 32);
  if (startup_client && startup_client->client_conn) {
    quicly_conn_t *quic = startup_client->client_conn->quic;
    quicly_stats_t stats;
    assert(quicly_get_stats(quic, &stats) == 0);
    bool confirmed = stats.handshake_confirmed_msec != UINT64_MAX;
    if (fd == transport_poll_host(startup_client)->sockets[1].fd && !confirmed)
      startup_early_secondary += count;
    if (startup_delay && !startup_released &&
        fd == transport_poll_host(startup_client)->sockets[0].fd &&
        !confirmed && quicly_connection_is_ready(quic)) {
      if (startup_hold_at == 0)
        startup_hold_at = transport_get_time_ms();
      for (size_t i = 0; i < count; i++) {
        assert(startup_held_count < 64);
        assert(datagrams[i].iov_len <= sizeof(startup_held[0].data));
        assert(destination_len <= sizeof(startup_held[0].destination));
        size_t slot = startup_held_count++;
        memcpy(&startup_held[slot].destination, destination, destination_len);
        startup_held[slot].destination_len = destination_len;
        startup_held[slot].source = (struct sockaddr_storage){0};
        if (source && source->sa_family != AF_UNSPEC) {
          assert(source->sa_family == destination->sa_family);
          memcpy(&startup_held[slot].source, source, destination_len);
        }
        startup_held[slot].ifindex = ifindex;
        startup_held[slot].ecn = ecn;
        startup_held[slot].size = datagrams[i].iov_len;
        memcpy(startup_held[slot].data, datagrams[i].iov_base,
               datagrams[i].iov_len);
      }
      return (ssize_t)count;
    }
  }
  if (fd == dropped_fds[0] || fd == dropped_fds[1]) {
    dropped_packets += count;
    return (ssize_t)count;
  }
  return real_udp_send_batch_pktinfo(fd, destination, destination_len, source,
                                     ifindex, datagrams, count,
                                     max_gso_segments, ecn);
}

static void check_ordered_object(fixture_endpoint_t *ep,
                                 const transport_event_t *e) {
  if (e->type != TRANSPORT_EVENT_OBJECT)
    return;
  size_t idx = ep->objects - 1;
  assert(e->object.object_id == idx && e->object.size == 4096);
  for (size_t i = 0; i < e->object.size; i++)
    assert(e->object.data[i] == (uint8_t)(idx + i));
}

static void release_startup_flight(void) {
  if (!startup_delay || startup_released || startup_hold_at == 0 ||
      transport_get_time_ms() - startup_hold_at < 20)
    return;
  /* The release deadline is independent of secondary activity: a correct
   * implementation waits for this primary handshake instead of opening it. */
  startup_released = true;
  for (size_t i = 0; i < startup_held_count; i++) {
    struct iovec datagram = {.iov_base = startup_held[i].data,
                             .iov_len = startup_held[i].size};
    assert(real_udp_send_batch_pktinfo(
               transport_poll_host(startup_client)->sockets[0].fd,
               (struct sockaddr *)&startup_held[i].destination,
               startup_held[i].destination_len,
               (struct sockaddr *)&startup_held[i].source,
               startup_held[i].ifindex, &datagram, 1, 0,
               startup_held[i].ecn) == 1);
    startup_delivered++;
  }
}

static bool run_startup(bool delay_primary) {
  transport_fixture_t f = {0};
  f.server.server = true;
  f.server.on_event = check_ordered_object;
  f.client.on_event = check_ordered_object;
  uint16_t port = (uint16_t)(19873 + delay_primary);
  transport_config_t scfg = transport_test_multipath_config(
      true, port, "127.85.1.1", NULL, NULL, NULL, fixture_event, &f.server);
  scfg.ep.congestion_control = QLINQ_CC_CUBIC;
  scfg.ep.pacing = QLINQ_PACING_ENABLED;
  f.server.transport = transport_create(&scfg);
  assert(f.server.transport);
  transport_config_t ccfg = transport_test_multipath_config(
      false, port, "127.85.1.2", "127.85.2.2", "127.85.1.1", NULL,
      fixture_event, &f.client);
  ccfg.ep.congestion_control = QLINQ_CC_CUBIC;
  ccfg.ep.pacing = QLINQ_PACING_ENABLED;
  f.client.transport = transport_create(&ccfg);
  assert(f.client.transport);
  f.client.conn = f.client.transport->client_conn;
  assert(f.client.conn);
  startup_client = f.client.transport;
  startup_delay = delay_primary;
  startup_released = !delay_primary;
  startup_hold_at = 0;
  startup_early_secondary = startup_held_count = startup_delivered = 0;

  bool opened_early = false, validated = false;
  uint32_t minimum_cwnd = UINT32_MAX;
  uint64_t losses = 0;
  size_t settled = 0;
  for (size_t i = 0; i < 3000; i++) {
    release_startup_flight();
    fixture_tick(&f);
    quicly_stats_t stats;
    assert(quicly_get_stats(f.client.conn->quic, &stats) == 0);
    quicly_path_stats_t secondary;
    size_t path = transport_path_get_stats_by_local(
        f.client.conn->quic, &f.client.transport->sockets[1].local_addr,
        &secondary);
    if (path == SIZE_MAX)
      continue;
    opened_early |= stats.handshake_confirmed_msec == UINT64_MAX;
    if (secondary.cwnd < minimum_cwnd)
      minimum_cwnd = secondary.cwnd;
    losses = secondary.lost;
    validated = secondary.validated && !secondary.probe_only;
    if (validated && f.server.authenticated && f.client.authenticated &&
        ++settled == 250)
      break;
  }
  uint32_t initial_cwnd = quicly_cc_calc_initial_cwnd(
      f.client.transport->quic_ctx.egress[0].cc.initcwnd_packets,
      f.client.transport->quic_ctx.initial_egress_max_udp_payload_size);
  bool success = startup_released &&
                 (!delay_primary || startup_held_count != 0) &&
                 startup_held_count == startup_delivered && !opened_early &&
                 startup_early_secondary == 0 && validated &&
                 f.server.authenticated && f.client.authenticated &&
                 minimum_cwnd >= initial_cwnd && losses == 0 && settled == 250;
  fprintf(success ? stdout : stderr,
          "startup %s: held=%zu delivered=%zu early_packets=%zu early_path=%d "
          "validated=%d min_cwnd=%u initial_cwnd=%u lost=%llu\n",
          delay_primary ? "reordered" : "ordinary", startup_held_count,
          startup_delivered, startup_early_secondary, opened_early, validated,
          minimum_cwnd, initial_cwnd, (unsigned long long)losses);
  startup_client = NULL;
  fixture_destroy(&f);
  return success;
}

static quicly_path_stats_t path_stats(fixture_endpoint_t *ep, size_t physical) {
  quicly_path_stats_t stats;
  assert(transport_path_get_stats_by_local(
             ep->conn->quic, &ep->transport->sockets[physical].local_addr,
             &stats) != SIZE_MAX);
  return stats;
}

static bool path_is_suspect(fixture_endpoint_t *ep, size_t physical) {
  quicly_path_stats_t stats = path_stats(ep, physical);
  return transport_path_is_suspect(&stats);
}

static void publish(fixture_endpoint_t *ep, moq_track_id_t track,
                    size_t *offered) {
  for (size_t n = 0; n < 8; n++) {
    uint8_t payload[4096];
    for (size_t i = 0; i < sizeof(payload); i++)
      payload[i] = (uint8_t)(*offered + i);
    moq_object_t object = {.track_id = track,
                           .group_id = 1,
                           .object_id = *offered,
                           .data = payload,
                           .size = sizeof(payload)};
    if (!transport_publish(ep->transport, &object))
      break;
    (*offered)++;
  }
}

static void run(size_t failed_path, bool bidirectional) {
  transport_fixture_t f = {0};
  fixture_create_multipath(
      &f, (uint16_t)(19880 + failed_path + 2 * bidirectional), "127.82.1.1",
      "127.82.2.1", "127.82.1.2", "127.82.2.2");
  f.server.on_event = check_ordered_object;
  f.client.on_event = check_ordered_object;
  for (size_t i = 0; i < 2000; i++) {
    fixture_tick(&f);
    transport_conn_stats_t stats;
    if (transport_get_conn_stats(f.client.transport, f.client.conn, &stats) &&
        stats.peer.paths_validated >= 2)
      break;
  }
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_RELIABLE, "failover");
  fixture_subscribe(&f, &f.server, track);
  size_t offered = 0;
  for (size_t i = 0; i < 100; i++) {
    publish(&f.client, track, &offered);
    fixture_tick(&f);
  }
  size_t before = f.server.objects;
  assert(before > 0);
  quicly_path_scheduler_t *scheduler =
      f.client.transport->quic_ctx.path_scheduler;
  f.client.transport->quic_ctx.path_scheduler = &forced_scheduler;
  /* exercise both paths before faulting either one, even at loopback rates */
  size_t warm_paths[2];
  for (size_t p = 0; p < 2; p++) {
    quicly_path_stats_t stats;
    warm_paths[p] = transport_path_get_stats_by_local(
        f.client.conn->quic, &f.client.transport->sockets[p].local_addr,
        &stats);
    assert(warm_paths[p] != SIZE_MAX);
  }
  size_t offered_before_warmup = offered;
  for (size_t i = 0; i < 4000; i++) {
    forced_path = warm_paths[i % 2];
    publish(&f.client, track, &offered);
    fixture_tick(&f);
    if (f.server.objects > offered_before_warmup &&
        path_stats(&f.client, 0).acked > 10 &&
        path_stats(&f.client, 1).acked > 10 && !path_is_suspect(&f.client, 0) &&
        !path_is_suspect(&f.client, 1))
      break;
  }
  for (size_t p = 0; p < 2; p++) {
    quicly_path_stats_t warm = path_stats(&f.client, p);
    if (warm.acked <= 10 || transport_path_is_suspect(&warm))
      fprintf(stderr,
              "warm p%zu sent=%llu acked=%llu pto=%d cwnd=%u flight=%zu "
              "received=%zu offered=%zu\n",
              p, (unsigned long long)warm.sent, (unsigned long long)warm.acked,
              warm.pto_count, warm.cwnd, warm.bytes_in_flight, f.server.objects,
              offered);
    assert(warm.acked > 10 && !transport_path_is_suspect(&warm));
  }
  /* ACKs and probes alone can warm both paths while reliable data stalls. */
  assert(f.server.objects > offered_before_warmup);
  dropped_fds[0] =
      transport_poll_host(f.client.transport)->sockets[failed_path].fd;
  dropped_fds[1] =
      bidirectional
          ? transport_poll_host(f.server.transport)->sockets[failed_path].fd
          : -1;
  dropped_packets = 0;
  quicly_path_stats_t stats;
  forced_path = transport_path_get_stats_by_local(
      f.client.conn->quic, &f.client.transport->sockets[failed_path].local_addr,
      &stats);
  publish(&f.client, track, &offered);
  fixture_tick(&f);
  f.client.transport->quic_ctx.path_scheduler = scheduler;
  bool suspected = false;
  size_t suspect_tick = 0;
  for (size_t i = 0; i < 3000; i++) {
    publish(&f.client, track, &offered);
    fixture_tick(&f);
    if (path_is_suspect(&f.client, failed_path)) {
      suspected = true;
      suspect_tick = i;
      break;
    }
  }
  if (!suspected) {
    fprintf(
        stderr,
        "no suspicion: path=%zu drop=%zu before=%zu received=%zu offered=%zu\n",
        failed_path, dropped_packets, before, f.server.objects, offered);
    for (size_t p = 0; p < 2; p++) {
      quicly_path_stats_t s = path_stats(&f.client, p);
      fprintf(stderr, "p%zu pto=%d sent=%llu acked=%llu flight=%zu cwnd=%u\n",
              p, s.pto_count, (unsigned long long)s.sent,
              (unsigned long long)s.acked, s.bytes_in_flight, s.cwnd);
    }
  }
  assert(dropped_packets > 0 && suspected);
  size_t received_mid_fault = f.server.objects;
  for (size_t i = 0; i < 1500; i++) {
    publish(&f.client, track, &offered);
    fixture_tick(&f);
    if (i >= 500 && f.server.objects > received_mid_fault + 100)
      break;
  }
  if (f.server.objects <= received_mid_fault + 100) {
    fprintf(stderr,
            "outage stalled: path=%zu bidirectional=%d suspect_tick=%zu "
            "mid=%zu end=%zu offered=%zu\n",
            failed_path, bidirectional, suspect_tick, received_mid_fault,
            f.server.objects, offered);
    for (size_t p = 0; p < 2; p++) {
      quicly_path_stats_t cs = path_stats(&f.client, p);
      quicly_path_stats_t ss = path_stats(&f.server, p);
      fprintf(stderr,
              "client p%zu pto=%d sent=%llu acked=%llu flight=%zu cwnd=%u\n", p,
              cs.pto_count, (unsigned long long)cs.sent,
              (unsigned long long)cs.acked, cs.bytes_in_flight, cs.cwnd);
      fprintf(stderr,
              "server p%zu pto=%d sent=%llu acked=%llu flight=%zu cwnd=%u\n", p,
              ss.pto_count, (unsigned long long)ss.sent,
              (unsigned long long)ss.acked, ss.bytes_in_flight, ss.cwnd);
    }
  }
  assert(f.server.objects > received_mid_fault + 100);
  dropped_fds[0] = dropped_fds[1] = -1;
  bool recovered = false;
  for (size_t i = 0; i < 5000; i++) {
    publish(&f.client, track, &offered);
    fixture_tick(&f);
    if (!path_is_suspect(&f.client, failed_path)) {
      recovered = true;
      break;
    }
  }
  assert(recovered);
  FIXTURE_PUMP_UNTIL(&f, f.server.objects == offered, 3000);
  assert(f.server.objects == offered);
  printf("path %zu %s: %zu records delivered, %zu packets dropped\n",
         failed_path, bidirectional ? "bidirectional" : "forward", offered,
         dropped_packets);
  fixture_destroy(&f);
}

int main(int argc, char **argv) {
  assert(argc == 1 || (argc == 2 && strcmp(argv[1], "--startup-only") == 0));
  if (!run_startup(true) || !run_startup(false))
    return 1;
  puts("===MULTIPATH STARTUP OK===");
  if (argc == 2)
    return 0;
  run(0, false);
  run(1, false);
  run(0, true);
  puts("===MULTIPATH FAILOVER OK===");
  return 0;
}
