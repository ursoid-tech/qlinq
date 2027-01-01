#include "transport_fixture.h"
#include "transport_wire.h"

#include <stdio.h>

/* The test-specific transport object redirects only these native operations.
 * Ordinary integration traffic below always delegates to the pinned library. */
static struct {
  bool enabled, delegate_stats, mirror_candidate;
  transport_path_mask_t available, suspect, stats_unavailable, sendable;
  uint64_t acked_bonus[TRANSPORT_MAX_SEND_PATHS];
  size_t stats_queries, candidate_queries;
  size_t attempted[TRANSPORT_MAX_QUIC_PATHS], attempts;
} scheduler_check;

int test_quicly_get_path_stats(quicly_conn_t *conn, size_t path,
                               quicly_path_stats_t *stats) {
  if (!scheduler_check.enabled)
    return quicly_get_path_stats(conn, path, stats);
  scheduler_check.stats_queries++;
  if (path >= TRANSPORT_MAX_SEND_PATHS) {
    scheduler_check.candidate_queries++;
    if (scheduler_check.mirror_candidate && path == TRANSPORT_MAX_SEND_PATHS &&
        quicly_get_path_stats(conn, 0, stats) == 0) {
      stats->path_index = path;
      stats->acked += scheduler_check.acked_bonus[0];
      return 0;
    }
  }
  if (transport_path_mask_test(&scheduler_check.stats_unavailable, path))
    return -1;
  if (scheduler_check.delegate_stats) {
    if (quicly_get_path_stats(conn, path, stats) != 0)
      return -1;
    if (path < TRANSPORT_MAX_SEND_PATHS)
      stats->acked += scheduler_check.acked_bonus[path];
    if (transport_path_mask_test(&scheduler_check.suspect, path))
      stats->pto_count = TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD;
    return 0;
  }
  *stats = (quicly_path_stats_t){
      .pto_count = transport_path_mask_test(&scheduler_check.suspect, path)
                       ? TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD
                       : 0};
  return 0;
}

int test_quicly_is_path_available(quicly_conn_t *conn, size_t path) {
  return scheduler_check.enabled
             ? transport_path_mask_test(&scheduler_check.available, path)
             : quicly_is_path_available(conn, path);
}

quicly_error_t test_quicly_send_on_path(quicly_conn_t *conn,
                                        quicly_send_context_t *context,
                                        size_t path, size_t *packets_sent) {
  if (!scheduler_check.enabled)
    return quicly_send_on_path(conn, context, path, packets_sent);
  assert(scheduler_check.attempts < TRANSPORT_MAX_QUIC_PATHS);
  scheduler_check.attempted[scheduler_check.attempts++] = path;
  *packets_sent = transport_path_mask_test(&scheduler_check.sendable, path);
  return 0;
}

static void check_feedback_selection(fixture_endpoint_t *server,
                                     const size_t paths[2]) {
  transport_conn_t *conn = server->conn;
  quicly_path_scheduler_t *scheduler =
      server->transport->quic_ctx.path_scheduler;
  assert(!quicly_has_pending_stream_data(conn->quic));
  assert(!quicly_has_datagram_frames(conn->quic));
  transport_path_mask_t owned = {0}, only_second = {0}, only_first = {0};
  transport_path_mask_set(&owned, paths[0]);
  transport_path_mask_set(&owned, paths[1]);
  transport_path_mask_set(&only_first, paths[0]);
  transport_path_mask_set(&only_second, paths[1]);
  assert(transport_path_mask_equal(&conn->scheduler_paths, &owned));
  assert(conn->scheduler_sockets[paths[0]] == 0);
  assert(conn->scheduler_sockets[paths[1]] == 0);
  size_t saved_cursor = conn->feedback_path;
  conn->feedback_path = 0;
  scheduler_check.enabled = true;
  /* even an available native path outside the owned mask must be ignored */
  transport_path_mask_fill(&scheduler_check.available);
  scheduler_check.sendable = scheduler_check.available;
  for (size_t i = 0; i < 4; i++) {
    scheduler_check.attempts = 0;
    scheduler_check.stats_queries = 0;
    assert(scheduler->do_send(scheduler, conn->quic, NULL) == 0);
    assert(scheduler_check.attempts == 1);
    assert(scheduler_check.attempted[0] == paths[i % 2]);
    assert(scheduler_check.stats_queries == 2);
  }

  /* a pacing/cwnd-blocked first choice must fall through to the other path */
  conn->feedback_path = 0;
  scheduler_check.sendable = only_second;
  scheduler_check.attempts = 0;
  assert(scheduler->do_send(scheduler, conn->quic, NULL) == 0);
  assert(scheduler_check.attempts == 2);
  assert(scheduler_check.attempted[0] == paths[0]);
  assert(scheduler_check.attempted[1] == paths[1]);

  /* availability and suspect state exclude paths before round-robin ranking */
  for (size_t suspect = 0; suspect < 2; suspect++) {
    scheduler_check.available = suspect ? owned : only_second;
    scheduler_check.suspect = suspect ? only_first : (transport_path_mask_t){0};
    scheduler_check.attempts = 0;
    assert(scheduler->do_send(scheduler, conn->quic, NULL) == 0);
    assert(scheduler_check.attempts == 1);
    assert(scheduler_check.attempted[0] == paths[1]);
  }
  scheduler_check.suspect = owned;
  scheduler_check.attempts = 0;
  assert(scheduler->do_send(scheduler, conn->quic, NULL) == 0);
  assert(scheduler_check.attempts == 0);

  /* remaining path must still send ACKs and PTO probes past suspect threshold
   */
  conn->scheduler_paths = only_first;
  scheduler_check.attempts = 0;
  scheduler_check.sendable = only_first;
  assert(scheduler->do_send(scheduler, conn->quic, NULL) == 0);
  assert(scheduler_check.attempts == 1 &&
         scheduler_check.attempted[0] == paths[0]);
  conn->scheduler_paths = owned;

  /* preserve the existing fallback when health information is unavailable */
  scheduler_check.suspect = (transport_path_mask_t){0};
  scheduler_check.stats_unavailable = owned;
  scheduler_check.sendable = owned;
  scheduler_check.attempts = 0;
  scheduler_check.stats_queries = 0;
  conn->feedback_path = 0;
  assert(scheduler->do_send(scheduler, conn->quic, NULL) == 0);
  assert(scheduler_check.attempts == 1);
  assert(scheduler_check.attempted[0] == paths[0]);
  assert(scheduler_check.stats_queries == 2);
  memset(&scheduler_check, 0, sizeof(scheduler_check));
  conn->feedback_path = saved_cursor;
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

static void check_reliable_override(transport_fixture_t *f,
                                    moq_track_id_t track,
                                    size_t measured_path) {
  transport_conn_path_t *physical = &f->server.conn->paths[0];
  /* exercise an explicit override before any automatic measurement, then an
   * override with history for only one of the socket's two remote paths */
  *physical = (transport_conn_path_t){0};
  if (measured_path != SIZE_MAX) {
    quicly_path_stats_t stats;
    assert(quicly_get_path_stats(f->server.conn->quic, measured_path, &stats) ==
           0);
    assert(transport_path_measure(&physical->measurement, &stats, measured_path,
                                  0, (uint64_t)transport_get_time_ms()));
  }
  assert(transport_mock_path_state(f->server.transport, 0, 1000, 0.0, 1.0));
  size_t before = f->client.objects;
  uint8_t payload[4096];
  for (size_t i = 0; i < sizeof(payload); i++)
    payload[i] = (uint8_t)(before + i);
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = before,
                         .data = payload,
                         .size = sizeof(payload)};
  assert(transport_publish(f->server.transport, &object));
  for (size_t attempt = 0; attempt < 20; attempt++)
    fixture_tick(f);
  assert(f->client.objects == before);
  assert(quicly_has_pending_stream_data(f->server.conn->quic));
  assert(physical->measurement.initialized == (measured_path != SIZE_MAX));
  if (measured_path != SIZE_MAX)
    assert(physical->measurement.quic_path == measured_path);

  /* removing the deterministic block restores delivery of the same queued
   * record, proving that admission or subscription did not reject it */
  *physical = (transport_conn_path_t){0};
  fixture_receive(f, &f->client, before + 1);
}

int main(void) {
  transport_fixture_t f = {0};
  f.client.auth_token = "feedback";
  f.client.on_event = check_ordered_object;
  f.server.on_event = check_ordered_object;
  transport_config_t scfg = transport_test_multipath_config(
      true, 19877, "127.83.1.1", NULL, NULL, NULL, fixture_event, &f.server);
  transport_config_t ccfg = transport_test_multipath_config(
      false, 19877, "127.83.1.2", "127.83.2.2", "127.83.1.1", NULL,
      fixture_event, &f.client);
  fixture_create_configs(&f, &scfg, &ccfg);

  size_t paths[2], count = 0;
  for (size_t attempt = 0; attempt < 2000; attempt++) {
    fixture_tick(&f);
    count = 0;
    for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS && count < 2;
         path++) {
      quicly_path_stats_t stats;
      if (quicly_get_path_stats(f.server.conn->quic, path, &stats) == 0 &&
          stats.validated && !stats.abandoned && !stats.probe_only &&
          !transport_path_is_suspect(&stats))
        paths[count++] = path;
    }
    if (count == 2)
      break;
  }
  assert(f.server.transport->socket_count == 1 && count == 2);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);
  check_feedback_selection(&f.server, paths);

  /* the listener owns one socket but both remote paths have path-bound
   * feedback; a physical-socket-only scheduler would leave one runnable */
  for (size_t i = 0; i < 2; i++) {
    uint8_t payload[QLINQ_WIRE_TELEMETRY_SIZE];
    qlinq_wire_telemetry_t telemetry = {.path_id = (uint8_t)paths[i],
                                        .send_time_ns = 1000U + i,
                                        .recv_time_ns = 2000U + i};
    assert(qlinq_wire_encode_telemetry(payload, sizeof(payload), &telemetry) ==
           QLINQ_WIRE_OK);
    assert(transport_queue_datagram(f.server.conn, paths[i],
                                    ptls_iovec_init(payload, sizeof(payload))));
  }
  for (size_t attempt = 0; attempt < 100; attempt++)
    fixture_tick(&f);
  for (size_t i = 0; i < 2; i++) {
    assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[i]) ==
           0);
    bool received = false;
    for (size_t physical = 0; physical < f.client.transport->socket_count;
         physical++) {
      const transport_conn_path_t *path = &f.client.conn->paths[physical];
      received |= path->owd_initialized && path->telemetry_path == paths[i] &&
                  path->last_telemetry_s_ns == 1000U + i;
    }
    assert(received);
  }
  size_t immediate = 0;
  for (size_t attempt = 0; attempt < 1000; attempt++) {
    transport_test_tick_pair(f.server.transport, f.client.transport, 0);
    immediate += transport_get_first_timeout(f.server.transport) <=
                 transport_get_time_ms();
  }
  assert(immediate < 1000); /* no permanently due but unserviceable queue */

  /* reverse reliable traffic has the same topology */
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "reverse");
  fixture_subscribe(&f, &f.client, track);
  uint64_t sent_before[2];
  for (size_t i = 0; i < 2; i++) {
    quicly_path_stats_t stats;
    assert(quicly_get_path_stats(f.server.conn->quic, paths[i], &stats) == 0);
    sent_before[i] = stats.sent;
  }
  for (size_t sequence = 0; sequence < 128; sequence++) {
    uint8_t payload[4096];
    for (size_t i = 0; i < sizeof(payload); i++)
      payload[i] = (uint8_t)(sequence + i);
    moq_object_t object = {.track_id = track,
                           .group_id = 1,
                           .object_id = sequence,
                           .data = payload,
                           .size = sizeof(payload)};
    assert(transport_publish(f.server.transport, &object));
  }
  immediate = 0;
  for (size_t attempt = 0; attempt < 128; attempt++) {
    transport_tick(f.server.transport); /* withhold ACK input to fill windows */
    immediate += transport_get_first_timeout(f.server.transport) <=
                 transport_get_time_ms();
  }
  for (size_t i = 0; i < 2; i++) {
    quicly_path_stats_t stats;
    assert(quicly_get_path_stats(f.server.conn->quic, paths[i], &stats) == 0);
    assert(stats.sent > sent_before[i] + 4);
  }
  assert(immediate < 128);
  FIXTURE_PUMP_UNTIL(&f, f.client.objects == 128, 3000);
  assert(f.client.objects == 128);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);
  check_reliable_override(&f, track, SIZE_MAX);
  check_reliable_override(&f, track, paths[0]);

  /* transient PTO suspicion or unavailability must keep sibling state intact */
  f.server.transport->last_pathflow_update = 0;
  transport_tick(f.server.transport);
  assert(f.server.conn->paths[0].measurement.quic_path == paths[0]);
  assert(f.server.conn->native_paths[paths[1]].measurement.quic_path ==
         paths[1]);
  uint64_t owd_now = transport_now_ns(f.server.transport);
  f.server.conn->paths[0].owd_initialized = true;
  f.server.conn->paths[0].telemetry_path = paths[0];
  f.server.conn->paths[0].latest_owd_fp = FP_FROM_FLOAT(0.02f);
  f.server.conn->paths[0].owd_at_ns = owd_now;
  f.server.conn->paths[0].budget.debt = 2 * FP_ONE;
  f.server.conn->native_paths[paths[1]].owd_initialized = true;
  f.server.conn->native_paths[paths[1]].telemetry_path = paths[1];
  f.server.conn->native_paths[paths[1]].latest_owd_fp = FP_FROM_FLOAT(0.07f);
  f.server.conn->native_paths[paths[1]].owd_at_ns = owd_now;
  f.server.conn->native_paths[paths[1]].budget.debt = 4 * FP_ONE;
  transport_path_mask_t both_paths = {0}, only_first = {0}, only_second = {0};
  transport_path_mask_set(&both_paths, paths[0]);
  transport_path_mask_set(&both_paths, paths[1]);
  transport_path_mask_set(&only_first, paths[0]);
  transport_path_mask_set(&only_second, paths[1]);
  memset(&scheduler_check, 0, sizeof(scheduler_check));
  scheduler_check.enabled = true;
  scheduler_check.delegate_stats = true;
  scheduler_check.available = both_paths;
  scheduler_check.suspect = only_second;
  scheduler_check.sendable = both_paths;
  f.server.transport->last_pathflow_update = 0;
  transport_tick(f.server.transport);
  assert(f.server.conn->native_paths[paths[1]].measurement.initialized &&
         f.server.conn->native_paths[paths[1]].measurement.quic_path ==
             paths[1] &&
         f.server.conn->native_paths[paths[1]].owd_initialized &&
         f.server.conn->native_paths[paths[1]].latest_owd_fp ==
             FP_FROM_FLOAT(0.07f) &&
         f.server.conn->native_paths[paths[1]].budget.debt == 4 * FP_ONE);
  scheduler_check.available = only_first;
  scheduler_check.suspect = (transport_path_mask_t){0};
  f.server.transport->last_pathflow_update = 0;
  transport_tick(f.server.transport);
  assert(f.server.conn->native_paths[paths[1]].measurement.initialized &&
         f.server.conn->native_paths[paths[1]].budget.debt == 4 * FP_ONE);

  /* PTO failover promotes the sibling and failback restores both histories */
  scheduler_check.available = both_paths;
  scheduler_check.suspect = only_first;
  f.server.transport->last_pathflow_update = 0;
  transport_tick(f.server.transport);
  assert(f.server.conn->paths[0].measurement.quic_path == paths[1] &&
         f.server.conn->paths[0].latest_owd_fp == FP_FROM_FLOAT(0.07f) &&
         f.server.conn->paths[0].budget.debt == 4 * FP_ONE);
  assert(f.server.conn->native_paths[paths[0]].measurement.quic_path ==
             paths[0] &&
         f.server.conn->native_paths[paths[0]].latest_owd_fp ==
             FP_FROM_FLOAT(0.02f) &&
         f.server.conn->native_paths[paths[0]].budget.debt == 2 * FP_ONE);
  memset(&scheduler_check, 0, sizeof(scheduler_check));
  transport_conn_path_t *restored =
      transport_conn_slot_for_native(f.server.conn, 0, paths[1]);
  assert(restored == &f.server.conn->native_paths[paths[1]] &&
         restored->measurement.quic_path == paths[1] &&
         restored->latest_owd_fp == FP_FROM_FLOAT(0.07f) &&
         restored->budget.debt == 4 * FP_ONE);
  assert(f.server.conn->paths[0].measurement.quic_path == paths[0] &&
         f.server.conn->paths[0].latest_owd_fp == FP_FROM_FLOAT(0.02f) &&
         f.server.conn->paths[0].budget.debt == 2 * FP_ONE);

  /* ECN ACK attribution must count each QUIC packet-number space once and
   * ignore migration candidates sharing path_space[0] at >= MAX_SEND_PATHS */
  transport_conn_t *sc = f.server.conn;
  transport_conn_path_t *s0 = transport_conn_slot_for_native(sc, 0, paths[0]);
  transport_conn_path_t *s1 = transport_conn_slot_for_native(sc, 0, paths[1]);
  assert(s0 && s1 && s0->measurement.initialized &&
         s1->measurement.initialized);
  s0->measurement.ecn_cong_level = 0.0;
  s0->measurement.ecn_alpha = 0.0;
  s0->measurement.delay_cong_level = 0.0;
  s1->measurement.ecn_cong_level = 0.0;
  s1->measurement.ecn_alpha = 0.0;
  s1->measurement.delay_cong_level = 0.0;
  memset(&scheduler_check, 0, sizeof(scheduler_check));
  scheduler_check.enabled = true;
  scheduler_check.delegate_stats = true;
  scheduler_check.mirror_candidate = true;
  transport_path_mask_fill(&scheduler_check.available);
  uint64_t ecn_now = (uint64_t)transport_now_ms(f.server.transport);
  sc->ecn_baseline_init = false;
  transport_conn_observe_ecn_sample(f.server.transport, sc, 100U, 0U, ecn_now);
  scheduler_check.acked_bonus[paths[0]] = 20U;
  transport_conn_observe_ecn_sample(f.server.transport, sc, 120U, 16U,
                                    ecn_now + 20U);
  assert(scheduler_check.candidate_queries == 0U);
  assert(transport_path_congestion_level(&s0->measurement) > 0.0);
  assert(transport_path_congestion_level(&s1->measurement) == 0.0);
  memset(&scheduler_check, 0, sizeof(scheduler_check));

  fixture_destroy(&f);
  puts("===MULTIPATH FEEDBACK OK===");
  return 0;
}
