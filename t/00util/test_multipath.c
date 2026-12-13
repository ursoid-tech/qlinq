/* test_multipath.c */

#include "ifmon.h"
#include "transport_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

static int setup_qlog_listener(const char *path) {
  unlink(path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
      listen(fd, 5) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static size_t total_qlog_bytes = 0;

static void drain_qlog(int log_fd) {
  if (log_fd < 0)
    return;
  char trash[2048];
  ssize_t r;
  while ((r = read(log_fd, trash, sizeof(trash))) > 0)
    total_qlog_bytes += (size_t)r;
}

static void tick_qlog(transport_t *s, transport_t *c, int log_fd,
                      useconds_t us) {
  transport_tick(s);
  transport_tick(c);
  drain_qlog(log_fd);
  if (us)
    usleep(us);
}

static bool removed_paths_retired(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    quicly_path_stats_t stats;
    if (quicly_get_path_stats(conn->quic, path, &stats) != 0)
      continue;
    bool has_socket = false;
    for (size_t i = 0; i < t->socket_count; i++)
      has_socket |=
          transport_path_matches_local(&stats, &t->sockets[i].local_addr);
    if (!has_socket &&
        (!stats.abandoned || !t->quic_ctx.path_scheduler->is_path_eligible ||
         t->quic_ctx.path_scheduler->is_path_eligible(
             t->quic_ctx.path_scheduler, conn->quic, path))) {
      fprintf(stderr, "removed path %zu remained eligible or unretired\n",
              path);
      return false;
    }
  }
  return true;
}

static bool test_single_remote_fanout(void) {
  transport_fixture_t f = {0};
  f.server.server = true;
  f.client.auth_token = "secret";
  transport_config_t server_cfg = transport_test_multipath_config(
      true, 9877, "127.70.1.1", NULL, NULL, NULL, fixture_event, &f.server);
  transport_config_t client_cfg = transport_test_multipath_config(
      false, 9877, "127.71.1.2", "127.72.2.23", "127.70.1.1", NULL,
      fixture_event, &f.client);
  client_cfg.ep.bind_addresses[client_cfg.ep.bind_address_count++] =
      "127.73.3.34";

  f.server.transport = transport_create(&server_cfg);
  if (!f.server.transport)
    return false;
  f.client.transport = transport_create(&client_cfg);
  if (!f.client.transport) {
    transport_destroy(f.server.transport);
    return false;
  }

  transport_conn_stats_t stats = {0};
  for (int retries = 300; retries > 0; retries--) {
    transport_test_tick_pair(f.server.transport, f.client.transport, 0);
    if (f.server.authenticated && f.client.authenticated && f.client.conn &&
        transport_get_conn_stats(f.client.transport, f.client.conn, &stats) &&
        stats.peer.paths_validated >= 2)
      break;
    usleep(10 * 1000);
  }

  bool ok =
      f.server.authenticated && f.client.authenticated && f.client.conn &&
      transport_get_conn_stats(f.client.transport, f.client.conn, &stats) &&
      stats.multipath_negotiated && stats.quic_paths_created >= 2 &&
      stats.peer.paths_validated >= 2 &&
      stats.peer.paths_validation_failed == 0;
  if (!ok)
    fprintf(stderr,
            "single-remote path validation failed: created=%lu "
            "validated=%lu failed=%lu\n",
            (unsigned long)stats.quic_paths_created,
            (unsigned long)stats.peer.paths_validated,
            (unsigned long)stats.peer.paths_validation_failed);
  fixture_destroy(&f);
  return ok;
}

typedef struct {
  size_t expected_queue[TRANSPORT_MAX_PATHS];
  size_t events;
  bool valid;
} scheduler_log_check_t;

static void check_scheduler_log(void *data, const qlinq_log_event_t *event) {
  scheduler_log_check_t *check = data;
  if (strcmp(event->component, "scheduler") != 0)
    return;
  size_t raw_q = SIZE_MAX, used_q = SIZE_MAX;
  const char *raw = strstr(event->message, " raw_q=");
  const char *used = strstr(event->message, " q=");
  check->events++;
  check->valid &= event->level == QLINQ_LOG_DEBUG &&
                  event->path_index < TRANSPORT_MAX_PATHS &&
                  strstr(event->message, "mode=greedy") != NULL &&
                  strstr(event->message, "raw_b_pps=") != NULL &&
                  strstr(event->message, " total=") != NULL && raw && used &&
                  sscanf(raw, " raw_q=%zu", &raw_q) == 1 &&
                  sscanf(used, " q=%zu", &used_q) == 1;
  if (event->path_index < TRANSPORT_MAX_PATHS)
    check->valid &=
        raw_q == check->expected_queue[event->path_index] && used_q == raw_q;
}

/* exercise real path mapping, quicly queues, and publication sampler */
static bool test_live_path_inputs(transport_fixture_t *f, moq_track_id_t track,
                                  int log_fd) {
  transport_t *t = f->server.transport;
  transport_conn_t *conn = f->server.conn;
  size_t symbol_size = transport_get_datagram_symbol_size(t);
  uint8_t *payload = calloc(12, symbol_size);
  if (!payload)
    return false;
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = 2,
                         .data = payload,
                         .size = 1};
  size_t received_before = f->client.objects;
  for (size_t i = 0; i < t->socket_count; i++)
    conn->paths[i].state = (path_state_t){0};
  /* a short object's shrunken payload must not seed inflated rate units */
  bool ok = transport_publish_ex(t, &object) == QLINQ_SEND_SENT;
  object.size = 12 * symbol_size;
  object.object_id++;
  scheduler_log_check_t check = {.valid = true};
  t->log_callback = check_scheduler_log;
  t->log_user_data = &check;
  fp_t initial_rate[TRANSPORT_MAX_PATHS] = {0};
  for (size_t publication = 0; publication < 2 && ok; publication++) {
    size_t queued = 0;
    for (size_t i = 0; i < t->socket_count; i++) {
      quicly_path_stats_t stats;
      size_t mapped = transport_path_get_stats_by_local(
          conn->quic, &t->sockets[i].local_addr, &stats);
      if (mapped == SIZE_MAX || !quicly_is_path_available(conn->quic, mapped)) {
        ok = false;
        break;
      }
      path_t expected = transport_path_estimate(
          &stats, quicly_get_num_datagram_frames_path(conn->quic, mapped),
          t->sockets[i].egress.bytes, symbol_size,
          conn->paths[i].latest_owd_fp);
      expected.q += stats.bytes_in_flight / symbol_size +
                    (stats.bytes_in_flight % symbol_size != 0);
      check.expected_queue[i] = expected.q;
      queued += expected.q;
      initial_rate[i] = expected.b;
    }
    if (!ok || (publication == 1 && queued < 12)) {
      ok = false;
      break;
    }
    check.events = 0;
    ok = transport_publish_ex(t, &object) == QLINQ_SEND_SENT;
    for (size_t i = 0; i < t->socket_count; i++)
      ok &= conn->paths[i].state.initialized &&
            conn->paths[i].state.b_ewma == initial_rate[i] &&
            conn->paths[i].state.q_ewma == check.expected_queue[i];
    ok &= check.valid && check.events == t->socket_count;
    object.object_id++;
  }
  t->log_callback = NULL;
  t->log_user_data = NULL;
  free(payload);
  for (size_t i = 0; i < 2000 && ok && f->client.objects < received_before + 3;
       i++)
    tick_qlog(t, f->client.transport, log_fd, 500);
  ok &= f->client.objects == received_before + 3;
  /* a striped block fills the last preferred-path slot and spills the
   * remaining symbols to alternate paths */
  if (ok) {
    for (size_t i = 0; i < t->socket_count; i++)
      ok &= transport_mock_path_state(t, i, i == 0 ? 10000 : 1000,
                                      i == 0 ? 1.0 : 100.0, 0);
    size_t primary =
        transport_path_find_by_local(conn->quic, &t->sockets[0].local_addr);
    uint8_t ignored = 0xff;
    ptls_iovec_t frame = ptls_iovec_init(&ignored, 1);
    while (ok && quicly_get_num_datagram_frames_path(conn->quic, primary) <
                     QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1U)
      ok &= transport_queue_datagram(conn, primary, frame);
    uint8_t striped_payload[7200] = {19};
    object.data = striped_payload;
    object.size = sizeof(striped_payload);
    ok &= transport_publish_ex(t, &object) == QLINQ_SEND_SENT;
    ok &= quicly_get_num_datagram_frames_path(conn->quic, primary) ==
          QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
    for (size_t i = 0;
         i < 2000 && ok && f->client.objects < received_before + 4; i++)
      tick_qlog(t, f->client.transport, log_fd, 500);
    ok &= f->client.objects == received_before + 4;
  }
  fprintf(
      ok ? stdout : stderr, "%s\n",
      ok ? "live per-path inputs and queued publication diagnostics verified"
         : "live path inputs, queue refresh or scheduler diagnostics failed");
  return ok;
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  const char *qlog_path = "tmp/test_qlog.sock";
  mkdir("tmp", 0777);

  printf("testing multiple local interfaces with one remote endpoint...\n");
  if (!test_single_remote_fanout())
    return 1;

  int listener_fd = setup_qlog_listener(qlog_path);
  int log_fd = -1;
  int rc = 1;
  transport_fixture_t f = {0};
  f.server.server = true;
  f.client.auth_token = "secret";
  f.client.skip_payload_copy = true;
  if (listener_fd < 0) {
    fprintf(stderr, "failed to setup qlog listener\n");
    return 1;
  }

  /* these loopback tuples deliberately do not share /24 prefixes */
  transport_config_t server_cfg =
      transport_test_multipath_config(true, 9876, "127.0.1.1", "127.10.2.41",
                                      NULL, NULL, fixture_event, &f.server);
  server_cfg.ep.bind_addresses[server_cfg.ep.bind_address_count++] =
      "127.20.3.77";
  server_cfg.ep.bind_addresses[server_cfg.ep.bind_address_count++] =
      "127.30.4.99";

  /* start with two configured local paths; add the other two at runtime */
  transport_config_t client_cfg = transport_test_multipath_config(
      false, 9876, "127.0.1.2", "127.40.9.12", "127.0.1.1", "127.10.2.41",
      fixture_event, &f.client);
  client_cfg.ep.remote_addresses[client_cfg.ep.remote_address_count++] =
      "127.20.3.77";
  client_cfg.ep.remote_addresses[client_cfg.ep.remote_address_count++] =
      "127.30.4.99";

  printf("creating transports...\n");
  f.server.transport = transport_create(&server_cfg);
  f.client.transport =
      f.server.transport ? transport_create(&client_cfg) : NULL;
  if (!f.server.transport || !f.client.transport) {
    fprintf(stderr, "failed to create transports\n");
    goto cleanup;
  }
  transport_t *server = f.server.transport, *client = f.client.transport;

  if (transport_enable_qlog(qlog_path) != 0) {
    fprintf(stderr, "failed to enable qlog\n");
    goto cleanup;
  }
  log_fd = accept(listener_fd, NULL, NULL);
  if (log_fd < 0) {
    fprintf(stderr, "immediate accept failed: %s (errno=%d)\n", strerror(errno),
            errno);
    goto cleanup;
  }
  fcntl(listener_fd, F_SETFL, fcntl(listener_fd, F_GETFL, 0) | O_NONBLOCK);
  fcntl(log_fd, F_SETFL, fcntl(log_fd, F_GETFL, 0) | O_NONBLOCK);

  for (int i = 0;
       i < 200 && !(f.server.authenticated && f.client.authenticated); i++)
    tick_qlog(server, client, log_fd, 10 * 1000);
  if (!f.server.authenticated || !f.client.authenticated) {
    fprintf(stderr, "connection timeout\n");
    goto cleanup;
  }

  /* hot-added addresses also have unrelated prefixes and host octets */
  transport_mock_iface_add(client, "127.50.8.23");
  transport_mock_iface_add(client, "127.60.7.34");
  transport_conn_stats_t conn_stats = {0};
  for (int i = 0; i < 200; i++) {
    tick_qlog(server, client, log_fd, 10 * 1000);
    if (f.client.conn &&
        transport_get_conn_stats(client, f.client.conn, &conn_stats) &&
        conn_stats.peer.paths_validated >= 3)
      break;
  }
  if (!f.client.conn ||
      !transport_get_conn_stats(client, f.client.conn, &conn_stats) ||
      conn_stats.quic_paths_created < 3 ||
      conn_stats.peer.paths_validated < 3 ||
      conn_stats.peer.paths_validation_failed != 0) {
    fprintf(stderr,
            "secondary path validation failed: created=%lu validated=%lu "
            "failed=%lu\n",
            (unsigned long)conn_stats.quic_paths_created,
            (unsigned long)conn_stats.peer.paths_validated,
            (unsigned long)conn_stats.peer.paths_validation_failed);
    goto cleanup;
  }

  moq_track_id_t t_video = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "video_track");
  transport_subscribe(client, t_video);
  for (int i = 0; i < 200 && f.server.subscriptions == 0; i++)
    tick_qlog(server, client, log_fd, 10 * 1000);
  if (f.server.subscriptions == 0) {
    fprintf(stderr, "subscribe timeout\n");
    goto cleanup;
  }

  /* publish object and verify payload */
  f.client.skip_payload_copy = false;
  const char *payload = "hello sleepy bishop multipath!";
  moq_object_t obj = {.track_id = t_video,
                      .group_id = 1,
                      .object_id = 1,
                      .data = (const uint8_t *)payload,
                      .size = strlen(payload),
                      .is_keyframe = true};
  transport_publish(server, &obj);
  for (int i = 0; i < 200 && f.client.objects == 0; i++)
    tick_qlog(server, client, log_fd, 10 * 1000);
  if (f.client.objects == 0 || f.client.payload_size != strlen(payload) ||
      memcmp(f.client.payload, payload, strlen(payload)) != 0) {
    fprintf(stderr, "object receive or payload mismatch\n");
    goto cleanup;
  }
  f.client.skip_payload_copy = true;

  /* verify all four local sockets remain observable */
  int socket_count = 0;
  for (size_t i = 0; i < 4; i++) {
    transport_path_stats_t stats;
    if (transport_get_path_stats(client, i, &stats))
      socket_count++;
  }
  if (socket_count < 4) {
    fprintf(stderr, "not all 4 path sockets are active: count=%d\n",
            socket_count);
    goto cleanup;
  }

  if (!test_live_path_inputs(&f, t_video, log_fd))
    goto cleanup;

  /* test 60/5/10/25 split for 1000 packets */
  printf("testing 60/5/10/25 split for 1000 packets...\n");
  if (!transport_mock_path_state(server, 0, 60, 10.0, 0.0) ||
      !transport_mock_path_state(server, 1, 5, 10.0, 0.0) ||
      !transport_mock_path_state(server, 2, 10, 10.0, 0.0) ||
      !transport_mock_path_state(server, 3, 25, 10.0, 0.0)) {
    fprintf(stderr, "failed to install deterministic path state\n");
    goto cleanup;
  }

  transport_path_stats_t base_stats[4];
  for (size_t i = 0; i < 4; i++) {
    if (!transport_get_path_stats(server, i, &base_stats[i])) {
      fprintf(stderr, "failed to get server base path stats for path %zu\n", i);
      goto cleanup;
    }
  }

  size_t symbol_size = transport_get_datagram_symbol_size(server);
  /* Keep each publication in one RS codeword. The 40 source symbols split
   * 24/2/4/10, with one proactive parity symbol on the fastest path. */
  size_t chunk_size = 40 * symbol_size;
  uint8_t *chunk_payload = malloc(chunk_size);
  if (!chunk_payload)
    goto cleanup;
  memset(chunk_payload, 'A', chunk_size);
  const size_t expected[4] = {25, 2, 4, 10};
  for (int chunk = 0; chunk < 25; chunk++) {
    size_t want_objects = f.client.objects + 1;
    moq_object_t chunk_obj = {.track_id = t_video,
                              .group_id = 2 + chunk,
                              .object_id = 2 + chunk,
                              .data = chunk_payload,
                              .size = chunk_size,
                              .is_keyframe = true};
    size_t mapped[4], queued_before[4];
    for (size_t i = 0; i < 4; ++i) {
      mapped[i] = transport_path_find_by_local(f.server.conn->quic,
                                               &server->sockets[i].local_addr);
      queued_before[i] =
          quicly_get_num_datagram_frames_path(f.server.conn->quic, mapped[i]);
    }
    bool allocation_ok =
        transport_publish_ex(server, &chunk_obj) == QLINQ_SEND_SENT;
    for (size_t i = 0; i < 4; ++i) {
      size_t queued =
          quicly_get_num_datagram_frames_path(f.server.conn->quic, mapped[i]);
      if (queued != queued_before[i] + expected[i]) {
        fprintf(stderr, "chunk %d path %zu: queued %zu, expected %zu\n", chunk,
                i, queued, queued_before[i] + expected[i]);
        allocation_ok = false;
      }
    }
    if (!allocation_ok) {
      free(chunk_payload);
      goto cleanup;
    }
    for (int i = 0; i < 2000 && f.client.objects < want_objects; i++)
      tick_qlog(server, client, log_fd, 500);
    if (f.client.objects < want_objects) {
      fprintf(stderr, "chunk %d receive timeout\n", chunk);
      free(chunk_payload);
      goto cleanup;
    }
  }
  free(chunk_payload);

  for (size_t i = 0; i < 4; i++) {
    transport_path_stats_t final_stats;
    if (!transport_get_path_stats(server, i, &final_stats)) {
      fprintf(stderr, "failed to get server final stats for path %zu\n", i);
      goto cleanup;
    }
    printf("path %zu: base_sent=%lu, final_sent=%lu, diff=%ld\n", i,
           (unsigned long)base_stats[i].packets_sent,
           (unsigned long)final_stats.packets_sent,
           (long)final_stats.packets_sent - (long)base_stats[i].packets_sent);
  }
  printf("60/5/10/25 split verified successfully!\n");

  /* remove one established path at each endpoint */
  transport_mock_iface_remove(server, "127.30.4.99");
  transport_mock_iface_remove(client, "127.60.7.34");
  for (int i = 0; i < 100; i++)
    tick_qlog(server, client, log_fd, 1000);
  transport_path_stats_t removed_path_stats = {0};
  if (transport_get_path_stats(server, 3, &removed_path_stats) ||
      transport_get_path_stats(client, 3, &removed_path_stats) ||
      !removed_paths_retired(f.server.conn) ||
      !removed_paths_retired(f.client.conn)) {
    fprintf(stderr, "removed interface remained QUIC- or scheduler-visible\n");
    goto cleanup;
  }

  size_t want_post = f.client.objects + 1;
  moq_object_t post_remove = {.track_id = t_video,
                              .group_id = 999,
                              .object_id = 999,
                              .data = (const uint8_t *)payload,
                              .size = strlen(payload),
                              .is_keyframe = true};
  if (!transport_publish(server, &post_remove)) {
    fprintf(stderr, "publication failed after interface removal\n");
    goto cleanup;
  }
  for (int i = 0; i < 1000 && f.client.objects < want_post; i++)
    tick_qlog(server, client, log_fd, 1000);
  if (f.client.objects < want_post) {
    fprintf(stderr, "connection did not survive interface removal\n");
    goto cleanup;
  }

  /* destroy client transport to flush final trace logs to socket */
  transport_destroy(f.client.transport);
  f.client.transport = NULL;
  usleep(50 * 1000);
  drain_qlog(log_fd);
  printf("total qlog bytes received: %zu\n", total_qlog_bytes);
  if (total_qlog_bytes == 0) {
    fprintf(stderr, "no qlog data received on debug socket\n");
    goto cleanup;
  }
  printf("===MULTIPATH OK===\n");
  rc = 0;

cleanup:
  if (log_fd >= 0)
    close(log_fd);
  if (f.client.transport)
    transport_destroy(f.client.transport);
  if (f.server.transport)
    transport_destroy(f.server.transport);
  close(listener_fd);
  unlink(qlog_path);
  return rc;
}
