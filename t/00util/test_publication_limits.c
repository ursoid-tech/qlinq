#include "transport_poll_host.h"
#include "transport_fixture.h"
#include "transport_publish.h"
#include "transport_stream.h"
#include <stdio.h>
#include <stdlib.h>

static uint64_t group_timer_now;

/* stale ewma must not starve native cwnd with available capacity */
static void test_native_window_admission(void) {
  transport_fixture_t f;
  fixture_create(&f, 19948, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "native-window-admission"};
  fixture_subscribe(&f, &f.client, track);
  transport_conn_t *conn = f.server.conn;
  quicly_path_stats_t stats;
  size_t mapped = transport_path_get_eligible_by_local(
      conn->quic, &f.server.transport->sockets[0].local_addr, &stats);
  assert(mapped != SIZE_MAX);
  (void)transport_path_measure(&conn->paths[0].measurement, &stats, mapped, 0,
                               (uint64_t)transport_get_time_ms());
  conn->paths[0].state.initialized = true;
  conn->paths[0].state.b_ewma = FP_FROM_INT(1);
  uint8_t payload[1000] = {17};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  assert(transport_publish_ex(f.server.transport, &object) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(f.server.transport));
  assert(conn->paths[0].budget.rate == 0);
  fixture_receive(&f, &f.client, 1);
  fixture_destroy(&f);
}

static void test_send_service_quantum(void) {
  transport_fixture_t f;
  fixture_create(&f, 19946, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_RELIABLE,
                          .name = "send-service-quantum"};
  fixture_subscribe(&f, &f.client, track);
  uint8_t payload[4096] = {37};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  for (size_t i = 0; i < 16; i++) {
    object.object_id = i;
    assert(transport_publish_ex(f.server.transport, &object) ==
           QLINQ_SEND_SENT);
  }
  f.server.transport->limits.max_packets_per_service = 4;
  transport_stats_t queued, sent;
  assert(transport_get_stats(f.server.transport, &queued));
  assert(queued.ep.reliable_payload_bytes_sent == 16 * sizeof(payload));
  assert(queued.ep.reliable_framing_bytes_sent ==
         16 * (QLINQ_WIRE_FRAME_HEADER_SIZE +
               QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE));
  transport_path_stats_t before, after;
  assert(transport_get_path_stats(f.server.transport, 0, &before));
  transport_tick(f.server.transport);
  assert(transport_get_stats(f.server.transport, &sent));
  assert(sent.ep.udp_packets_sent > queued.ep.udp_packets_sent);
  assert(sent.ep.udp_bytes_sent > queued.ep.udp_bytes_sent);
  assert(sent.ep.udp_packets_sent == sent.udp_packets_sent &&
         sent.ep.udp_bytes_sent == sent.udp_bytes_sent);
  assert(transport_get_path_stats(f.server.transport, 0, &after));
  fprintf(stderr, "send service generated %llu packets with budget 4\n",
          (unsigned long long)(after.packets_sent - before.packets_sent));
  assert(after.packets_sent > before.packets_sent &&
         after.packets_sent - before.packets_sent <= 4);
  /* Exhausting a send turn must yield to the owner without sleeping while
   * more work may be runnable. Normal ACK/timer service still drains it. */
  assert(transport_get_first_timeout(f.server.transport) == 0);
  fixture_receive(&f, &f.client, 16);
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);
  fixture_destroy(&f);
}

int test_clock_gettime(clockid_t id, struct timespec *ts) {
  if (id != CLOCK_MONOTONIC || group_timer_now == 0)
    return clock_gettime(id, ts);
  ts->tv_sec = group_timer_now / 1000;
  ts->tv_nsec = (group_timer_now % 1000) * 1000000;
  return 0;
}

static void fill_queue(transport_conn_t *conn, size_t count) {
  /* Unknown application datagrams are discarded by the receiver. Queue them
   * directly in Quicly so the test also checks our capacity assumption. */
  uint8_t ignored = 0xff;
  ptls_iovec_t frame = ptls_iovec_init(&ignored, 1);
  while (quicly_get_num_datagram_frames_path(conn->quic, 0) < count) {
    size_t before = quicly_get_num_datagram_frames_path(conn->quic, 0);
    quicly_send_datagram_frames_path(conn->quic, 0, &frame, 1);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == before + 1);
  }
}

static void test_queue_boundary(void) {
  transport_fixture_t f;
  fixture_create(&f, 19932, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "queue-boundary"};
  fixture_subscribe(&f, &f.client, track);
  transport_conn_t *conn = f.server.conn;
  uint8_t payload[2000] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  fill_queue(conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 2);
  assert(transport_publish_ex(f.server.transport, &object) ==
         QLINQ_SEND_WOULD_BLOCK);
  assert(f.server.transport->stats.ep.publish_blocked_quic_datagram_queue == 1);
  assert(f.server.transport->stats.ep.proactive_source_symbols_sent == 0);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 2);
  fill_queue(conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  assert(transport_publish_ex(f.server.transport, &object) ==
         QLINQ_SEND_WOULD_BLOCK);
  assert(f.server.transport->stats.ep.publish_blocked_quic_datagram_queue == 2);
  uint8_t ignored = 0xff;
  ptls_iovec_t frame = ptls_iovec_init(&ignored, 1);
  quicly_send_datagram_frames_path(conn->quic, 0, &frame, 1);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 64);
  assert(QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY == 64);
  for (size_t i = 0;
       i < 2000 && quicly_get_num_datagram_frames_path(conn->quic, 0); i++)
    fixture_tick(&f);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0);
  fill_queue(conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 3);
  assert(transport_publish_ex(f.server.transport, &object) == QLINQ_SEND_SENT);
  transport_stats_t stats;
  assert(transport_get_stats(f.server.transport, &stats));
  assert(stats.ep.proactive_source_symbols_sent == 2 &&
         stats.ep.proactive_source_bytes_sent == sizeof(payload));
  assert(stats.ep.proactive_parity_symbols_sent == 1 &&
         stats.ep.proactive_parity_bytes_sent > 0);
  /* The two-source unframed block carries eight extra geometry bytes. */
  assert(conn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC);
  assert(stats.ep.datagram_framing_bytes_sent ==
         3 * (QLINQ_WIRE_FEC_COMPACT_BASE_SIZE + 8U));
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  fixture_receive(&f, &f.client, 1);
  assert(transport_get_stats(f.client.transport, &stats));
  assert(stats.ep.assembler_peak_memory_bytes > 0 &&
         stats.ep.assembler_peak_memory_bytes >=
             stats.ep.assembler_memory_bytes);
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);
  fixture_destroy(&f);
}

static void test_partial_group_retry(void) {
  transport_fixture_t f;
  fixture_create(&f, 19933, NULL, NULL);
  fixture_endpoint_t second = {0};
  transport_config_t config = {.ep.bind_addresses = {"127.0.0.1"},
                               .ep.bind_address_count = 1,
                               .ep.remote_addresses = {"127.0.0.1"},
                               .ep.remote_address_count = 1,
                               .ep.port = 19933,
                               .ep.security.allow_insecure_peer = true,
                               .callback = fixture_event,
                               .user_data = &second};
  second.transport = transport_create(&config);
  assert(second.transport);
  for (size_t i = 0; i < 2000 && !second.authenticated; i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(second.authenticated && f.server.transport->conn_count == 2);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "frozen-group"};
  fixture_subscribe(&f, &f.client, track);
  assert(transport_subscribe_conn(second.transport, second.conn, track));
  for (size_t i = 0; i < 2000 && f.server.subscriptions < 2; i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(f.server.subscriptions == 2);
  moq_track_id_t other_track = {.type = MOQ_TRACK_DATA,
                                .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                                .name = "after-frozen-group"};
  fixture_subscribe(&f, &f.client, other_track);
  moq_track_id_t independent_track = {.type = MOQ_TRACK_VIDEO,
                                      .name = "independent-datagram"};
  fixture_subscribe(&f, &f.client, independent_track);
  transport_t *t = f.server.transport;
  transport_conn_t *first_conn = t->conns[0], *blocked_conn = t->conns[1];
  /* Leave headroom for native binary probing when the smaller cap is later
   * removed; a search may stop just below its configured upper bound. */
  assert(quicly_set_max_udp_payload_size(first_conn->quic, 1270) == 0);
  assert(quicly_set_max_udp_payload_size(blocked_conn->quic, 1270) == 0);
  for (size_t i = 0;
       i < 2000 &&
       (quicly_get_datagram_payload_limit(first_conn->quic, 0) <= 1200 ||
        quicly_get_datagram_payload_limit(blocked_conn->quic, 0) <= 1200);
       i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(quicly_get_datagram_payload_limit(first_conn->quic, 0) > 1200 &&
         quicly_get_datagram_payload_limit(blocked_conn->quic, 0) > 1200);
  /* Keep the native size query available, but leave too little room for the
   * whole FEC allocation. A completely full queue now backpressures the cohort
   * before encoding because its native payload limit is unavailable. */
  fill_queue(blocked_conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1);
  uint8_t original[2000], next[2000];
  memset(original, 17, sizeof(original));
  memset(next, 23, sizeof(next));
  moq_object_t object = {
      .track_id = track, .data = original, .size = sizeof(original)};
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
  assert(!transport_publish_flush_grouped(
      t)); /* First peer accepted, second did not. */
  sent_object_cache_t *cached =
      transport_sent_cache_find(&t->sent_cache, &track, 0, 0);
  assert(cached == NULL); /* Fixed-rate FEC never retains repair obligations. */
  assert(t->pending_group.raw_size == 2000 &&
         t->pending_group.size == 2000 + 2U * QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
         memcmp(t->pending_group.raw_data, original, 2000) == 0);
  size_t first_queued =
      quicly_get_num_datagram_frames_path(first_conn->quic, 0);
  assert(first_queued > 0);
  size_t frozen_symbol_size = t->pending_group.symbol_size;
  assert(frozen_symbol_size > 0 && frozen_symbol_size < sizeof(original));
  object.data = next;
  for (size_t i = 0; i < 3; i++) {
    assert(transport_publish_ex(t, &object) == QLINQ_SEND_WOULD_BLOCK);
    assert(t->pending_group.raw_size == 2000 &&
           t->pending_group.size == 2000 + 2U * QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
           memcmp(t->pending_group.raw_data, original, 2000) == 0);
    assert(quicly_get_num_datagram_frames_path(first_conn->quic, 0) ==
           first_queued);
    assert(t->stats.ep.recovery_cache_backpressure == 0);
    assert(t->pending_group.symbol_size == frozen_symbol_size);
  }
  /* Once another recipient accepted these symbols, lowering this peer's MTU
   * cannot re-encode the group. An empty native queue must not advertise
   * writable, even on a different grouped track subscribed only by the first
   * peer: the transport-wide pending group must flush before it can start. */
  assert(quicly_set_max_udp_payload_size(blocked_conn->quic, 1200) == 0);
  quicly_discard_datagram_frames(blocked_conn->quic, 0);
  size_t smaller_limit =
      quicly_get_datagram_payload_limit(blocked_conn->quic, 0);
  assert(smaller_limit > QLINQ_WIRE_FEC_HEADER_SIZE &&
         smaller_limit < QLINQ_WIRE_FEC_HEADER_SIZE + frozen_symbol_size);
  assert(!transport_is_track_ready(t, &track));
  assert(!transport_is_track_ready(t, &other_track));
  assert(transport_is_track_ready(t, &independent_track));
  moq_object_t other_object = object;
  other_object.track_id = other_track;
  assert(transport_publish_ex(t, &other_object) == QLINQ_SEND_WOULD_BLOCK);
  assert(t->pending_group.symbol_size == frozen_symbol_size &&
         t->pending_group.raw_size == 2000 &&
         t->pending_group.size == 2000 + 2U * QLINQ_WIRE_SYMBOL_FRAME_SIZE);
  assert(quicly_get_num_datagram_frames_path(blocked_conn->quic, 0) == 0 &&
         quicly_get_num_datagram_frames_path(first_conn->quic, 0) ==
             first_queued);
  /* Restoring the cap permits native probes to grow the path again. The
   * original frozen group must then reach both recipients exactly once. */
  assert(quicly_set_max_udp_payload_size(blocked_conn->quic, 1280) == 0);
  for (size_t i = 0; i < 2000 && (t->pending_group.size ||
                                  f.client.objects < 1 || second.objects < 1);
       i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(!t->pending_group.size && f.client.objects == 1 &&
         second.objects == 1);
  assert(f.client.payload_size == 2000 && second.payload_size == 2000 &&
         memcmp(f.client.payload, original, 2000) == 0 &&
         memcmp(second.payload, original, 2000) == 0);
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(t));
  for (size_t i = 0; i < 2000 && (f.client.objects < 2 || second.objects < 2);
       i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(f.client.objects == 2 && second.objects == 2 && !second.failed);
  assert(f.client.payload_size == 2000 && second.payload_size == 2000 &&
         memcmp(f.client.payload, next, 2000) == 0 &&
         memcmp(second.payload, next, 2000) == 0);
  assert(t->stats.ep.recovery_cache_backpressure == 0);
  /* The record triggering a partial flush is itself retained, so it must be
   * reported as BUFFERED rather than failed or rejected. */
  fill_queue(blocked_conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1);
  object.data = original;
  object.size =
      1000; /* Four framed records fit the fixture's receive buffer. */
  for (size_t i = 0; i < 4; i++)
    assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
  assert(t->pending_group.raw_size == 4000 &&
         t->pending_group.size == 4000 + 4U * QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
         t->pending_group.pending);
  for (size_t i = 0; i < 2000 && (t->pending_group.size ||
                                  f.client.objects < 6 || second.objects < 6);
       i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(!t->pending_group.size && f.client.objects == 6 &&
         second.objects == 6);
  assert(f.client.payload_size == 1000 && second.payload_size == 1000);
  assert(memcmp(f.client.payload, original, 1000) == 0);
  assert(memcmp(second.payload, original, 1000) == 0);
  /* Membership stays live while a group is pending. Change subscriptions
   * directly so no event-loop tick drains the deliberately blocked queue. */
  assert(transport_mock_path_state(t, 0, 200000, 1, 0));
  uint8_t alias;
  assert(transport_subscriptions_find_alias(&first_conn->send_subscriptions,
                                            &track, &alias) == 0);
  transport_subscriptions_remove(&first_conn->send_subscriptions, track.type,
                                 track.name);
  transport_publish_checkpoint_member_removed(t, first_conn, &track, alias);
  fill_queue(blocked_conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1);
  object.size = sizeof(original);
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
  assert(!transport_publish_flush_grouped(t));
  uint64_t pending_object_id =
      transport_fec_track_active_group_const(&t->fec_tracks[0])->next_object_id;
  size_t before_join = quicly_get_num_datagram_frames_path(first_conn->quic, 0);
  assert(transport_subscriptions_add(&first_conn->send_subscriptions,
                                     track.type, track.flags, track.name,
                                     alias));
  transport_publish_checkpoint_member_added(t, first_conn, &track, alias);
  assert(!transport_publish_flush_grouped(t));
  size_t after_join = quicly_get_num_datagram_frames_path(first_conn->quic, 0);
  assert(after_join > before_join && first_conn->fec_group_delivered);
  assert(!transport_publish_flush_grouped(t));
  assert(quicly_get_num_datagram_frames_path(first_conn->quic, 0) ==
         after_join);

  /* Re-subscribing on an existing connection also creates a new recipient. */
  transport_subscriptions_remove(&first_conn->send_subscriptions, track.type,
                                 track.name);
  transport_publish_checkpoint_member_removed(t, first_conn, &track, alias);
  assert(transport_subscriptions_add(&first_conn->send_subscriptions,
                                     track.type, track.flags, track.name,
                                     alias));
  transport_publish_checkpoint_member_added(t, first_conn, &track, alias);
  assert(!first_conn->fec_group_delivered);
  assert(!transport_publish_flush_grouped(t));
  assert(quicly_get_num_datagram_frames_path(first_conn->quic, 0) > after_join);
  assert(t->pending_group.raw_size == 2000 &&
         t->pending_group.size == 2000 + 2U * QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
         memcmp(t->pending_group.raw_data, original, 2000) == 0);
  assert(transport_fec_track_active_group_const(&t->fec_tracks[0])
             ->next_object_id == pending_object_id);
  transport_destroy(second.transport);
  fixture_destroy(&f);
}

/* A single path stages sealed rows until its bounded queue blocks the group. */
static void test_slow_group_admission(void) {
  const uint8_t modes[] = {MOQ_TRACK_FLAG_FEC_ENABLED,
                           MOQ_TRACK_FLAG_FEC_RATELESS};
  for (size_t mode = 0; mode < sizeof(modes); mode++) {
    transport_fixture_t f;
    fixture_create(&f, 19934, NULL, NULL);
    moq_track_id_t track = {
        .type = MOQ_TRACK_DATA, .flags = modes[mode], .name = "slow-group"};
    fixture_subscribe(&f, &f.client, track);
    transport_conn_t *conn = f.server.conn;
    /* Seed a measured rate for this native path. An automatic EWMA without
     * native ownership must not override a freshly selected path's estimate. */
    quicly_path_stats_t stats;
    size_t mapped = transport_path_get_eligible_by_local(
        conn->quic, &f.server.transport->sockets[0].local_addr, &stats);
    assert(mapped != SIZE_MAX);
    (void)transport_path_measure(&conn->paths[0].measurement, &stats, mapped, 0,
                                 (uint64_t)transport_get_time_ms());
    conn->paths[0].state.initialized = true;
    conn->paths[0].state.b_ewma = FP_FROM_INT(100);
    /* old debt cannot throttle the only available QUIC path */
    conn->paths[0].budget =
        (transport_path_budget_t){.rate = FP_FROM_INT(100),
                                  .debt = FP_FROM_INT(64),
                                  .at_ns = transport_get_monotonic_ns()};
    uint8_t payload[8000] = {42};
    moq_object_t object = {
        .track_id = track, .data = payload, .size = sizeof(payload)};
    for (size_t i = 0; i < 3; i++)
      assert(transport_publish_ex(f.server.transport, &object) ==
             QLINQ_SEND_BUFFERED);
    assert(transport_publish_ex(f.server.transport, &object) ==
           QLINQ_SEND_SENT);
    size_t queued = quicly_get_num_datagram_frames_path(conn->quic, 0);
    assert(queued >= 27 && queued <= QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
    assert(conn->paths[0].budget.debt == FP_FROM_INT(64));
    assert(transport_is_track_ready(f.server.transport, &track));
    for (size_t i = 0; i < 4; i++)
      assert(transport_publish_ex(f.server.transport, &object) ==
             (i < 3 ? QLINQ_SEND_BUFFERED : QLINQ_SEND_SENT));
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 2 * queued);
    for (size_t i = 0; i < 4; i++)
      assert(transport_publish_ex(f.server.transport, &object) ==
             QLINQ_SEND_BUFFERED);
    assert(!transport_publish_flush_grouped(f.server.transport));
    assert(f.server.transport->pending_group.raw_size == sizeof(payload) * 4U);
    size_t staged = quicly_get_num_datagram_frames_path(conn->quic, 0);
    assert(staged == 2 * queued + conn->fec_block_symbols_sent);
    assert(staged <= QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
    assert(!transport_publish_flush_grouped(f.server.transport));
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == staged);
    assert(conn->admission_retry_at_ns == 0);
    assert(f.server.transport->stats.ep.publish_blocked_path_budget == 0);
    assert(f.server.transport->stats.ep.publish_blocked_quic_datagram_queue >
           0);
    fixture_destroy(&f);
  }
}

static void test_cc_state_entries(void) {
  transport_fixture_t f = {0};
  transport_config_t server =
      transport_test_loopback_config(true, 19951, fixture_event, &f.server);
  transport_config_t client =
      transport_test_loopback_config(false, 19951, fixture_event, &f.client);
  server.ep.congestion_control = QLINQ_CC_BBR;
  fixture_create_configs(&f, &server, &client);
  transport_t *t = f.server.transport;
  quicly_stats_t stats;
  assert(quicly_get_stats(f.server.conn->quic, &stats) == 0 &&
         stats.cc.type == &quicly_cc_type_bbr);
  moq_track_id_t track = transport_test_track(MOQ_TRACK_VIDEO, 0, "cc-state");
  fixture_subscribe(&f, &f.client, track);
  f.server.conn->cc_state_initialized = false;
  uint64_t previous = t->stats.ep.quic_app_limited_entries;
  uint8_t payload[120] = {5};
  moq_object_t obj = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  for (uint64_t i = 0; i < 12; i++) {
    obj.object_id = i;
    assert(transport_publish_ex(t, &obj) == QLINQ_SEND_SENT);
    fixture_tick(&f);
  }
  /* Repeated app-limited sends count a single entry into that state. */
  assert(t->stats.ep.quic_app_limited_entries == previous + 1);

  /* Backlogged reliable stream under BBR enters CC-limited state via pacing. */
  moq_track_id_t rtrack =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "cc-bulk");
  fixture_subscribe(&f, &f.client, rtrack);
  uint64_t cc_before = t->stats.ep.quic_cc_limited_entries;
  uint8_t bulk[65536] = {7};
  moq_object_t robj = {
      .track_id = rtrack, .object_id = 1, .data = bulk, .size = sizeof(bulk)};
  assert(transport_publish_ex(t, &robj) == QLINQ_SEND_SENT);
  for (int i = 0; i < 64 && t->stats.ep.quic_cc_limited_entries == cc_before;
       i++) {
    transport_tick(t);
  }
  assert(t->stats.ep.quic_cc_limited_entries > cc_before);
  fixture_destroy(&f);
}

static void test_rateless_queue_boundary(void) {
  transport_fixture_t f;
  fixture_create(&f, 19935, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "rateless-boundary"};
  fixture_subscribe(&f, &f.client, track);
  assert(transport_mock_path_state(f.server.transport, 0, 100000, 1, 0));
  uint8_t payload[2000] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  fill_queue(f.server.conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 2);
  assert(transport_publish_ex(f.server.transport, &object) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(f.server.transport));
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  sent_object_cache_t *cached =
      transport_sent_cache_find(&f.server.transport->sent_cache, &track, 0, 0);
  assert(cached && cached->data_symbols == 2 && cached->total_symbols == 2);
  fixture_receive(&f, &f.client, 1);
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);
  fixture_destroy(&f);
}

/* File-transfer track names must preserve the same repair obligation as any
 * other rateless DATA track; otherwise admission can evict an unacked prefix.
 */
static void test_xfer_recovery_protection(void) {
  transport_fixture_t f;
  qlinq_limits_t limits = {.max_fec_record_bytes = 1024};
  fixture_create(&f, 19930, &limits, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "qlinq-xfer-up"};
  fixture_subscribe(&f, &f.client, track);
  uint8_t payload[1000] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  assert(transport_publish(f.server.transport, &object));
  assert(transport_publish_flush_grouped(f.server.transport));
  sent_object_cache_t *cached =
      transport_sent_cache_find(&f.server.transport->sent_cache, &track, 0, 0);
  assert(cached && cached->recovery_protected);
  fixture_destroy(&f);
}

/* An application can pause after a short request while waiting for a reply.
 * Flush must expose that tail to recovery without ending the track. */
static void test_short_flush_recovery(void) {
  transport_fixture_t f;
  fixture_create(&f, 19929, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "short-request"};
  fixture_subscribe(&f, &f.client, track);
  uint8_t payload[48] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  assert(transport_publish(f.server.transport, &object));
  assert(transport_publish_flush_grouped(f.server.transport));
  unsigned discarded = 0;
  for (unsigned i = 0; i < 100; i++) {
    transport_tick(f.server.transport);
    uint8_t packet[65536];
    while (recv(transport_poll_host(f.client.transport)->sockets[0].fd, packet,
                sizeof(packet), MSG_DONTWAIT) > 0)
      discarded++;
    usleep(1000);
  }
  assert(discarded > 0 && f.client.objects == 0);
  size_t stream_limit = f.server.transport->limits.max_stream_egress_bytes;
  f.server.transport->limits.max_stream_egress_bytes = 1;
  assert(!transport_publish_flush(f.server.transport));
  assert(f.server.transport->stats.ep.recovery_checkpoints_sent == 0);
  f.server.transport->limits.max_stream_egress_bytes = stream_limit;
  assert(transport_publish_flush(f.server.transport));
  fixture_receive(&f, &f.client, 1);
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);
  assert(f.server.transport->stats.ep.track_ends_sent == 0);
  /* Continue through the next automatic boundary. Partial checkpoints must
   * remain contiguous with later rolling checkpoints. */
  for (unsigned i = 0; i < 128; i++)
    assert(transport_publish(f.server.transport, &object));
  /* rolling checkpoint can pause grouped tail; retry without duplicating */
  bool flushed = false;
  for (unsigned i = 0; i < 2000 && !flushed; i++) {
    flushed = transport_publish_flush(f.server.transport);
    fixture_tick(&f);
  }
  assert(flushed);
  fixture_receive(&f, &f.client, 129);
  assert(f.server.transport->stats.ep.recovery_checkpoints_sent == 3 &&
         f.client.transport->stats.ep.recovery_checkpoints_received == 3);
  fixture_destroy(&f);
}

/* verify late-joining rateless subscriber skips pre-join tail */
static void test_rateless_late_join_tail(void) {
  for (unsigned warm = 25; warm <= 37; warm += 12) {
    transport_fixture_t f;
    fixture_create(&f, 19947, NULL, NULL);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "late-join-tail"};
    fixture_subscribe(&f, &f.client, track);
    uint8_t payload[48] = {17};
    moq_object_t object = {
        .track_id = track, .data = payload, .size = sizeof(payload)};
    for (unsigned i = 0; i < warm; i++) {
      assert(transport_publish(f.server.transport, &object));
      assert(transport_publish_flush_grouped(f.server.transport));
      fixture_receive(&f, &f.client, i + 1);
    }
    fixture_endpoint_t second = {0};
    transport_config_t config = {.ep.bind_addresses = {"127.0.0.1"},
                                 .ep.bind_address_count = 1,
                                 .ep.remote_addresses = {"127.0.0.1"},
                                 .ep.remote_address_count = 1,
                                 .ep.port = 19947,
                                 .ep.security.allow_insecure_peer = true,
                                 .callback = fixture_event,
                                 .user_data = &second};
    second.transport = transport_create(&config);
    assert(second.transport);
    for (unsigned i = 0; i < 2000 && !second.authenticated; i++) {
      fixture_tick(&f);
      transport_tick(second.transport);
    }
    assert(second.authenticated);
    size_t limit = f.server.transport->limits.max_stream_egress_bytes;
    f.server.transport->limits.max_stream_egress_bytes = 1;
    assert(transport_subscribe_conn(second.transport, second.conn, track));
    for (unsigned i = 0; i < 2000 && f.server.subscriptions < 2; i++) {
      fixture_tick(&f);
      transport_tick(second.transport);
    }
    assert(f.server.subscriptions == 2);
    f.server.transport->limits.max_stream_egress_bytes = limit;
    for (unsigned i = 0; i < 64; i++) {
      assert(transport_publish(f.server.transport, &object));
      bool flushed = false;
      for (unsigned retry = 0; retry < 2000 && !flushed; retry++) {
        flushed = transport_publish_flush_grouped(f.server.transport);
        fixture_tick(&f);
        transport_tick(second.transport);
      }
      assert(flushed);
    }
    assert(transport_publish_flush(f.server.transport));
    for (unsigned i = 0; i < 2000 && (second.objects < 64 ||
                                      f.server.transport->sent_cache.count);
         i++) {
      fixture_tick(&f);
      transport_tick(second.transport);
    }
    assert(!second.failed && second.objects == 64);
    assert(f.client.objects == warm + 64);
    assert(f.server.transport->sent_cache.count == 0);
    transport_destroy(second.transport);
    fixture_destroy(&f);
  }
}

/* Same-name subscribers with another mode neither receive recovery control
 * nor participate in the rateless cohort's cache protection and release. */
static void test_mixed_mode_recovery(uint8_t other_flags, bool legacy) {
  transport_fixture_t f;
  fixture_create(&f, 19956, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "mixed-mode-recovery"};
  fixture_subscribe(&f, &f.client, track);
  transport_conn_t *matching = f.server.conn;
  fixture_endpoint_t second = {0};
  transport_config_t config = {.ep.bind_addresses = {"127.0.0.1"},
                               .ep.bind_address_count = 1,
                               .ep.remote_addresses = {"127.0.0.1"},
                               .ep.remote_address_count = 1,
                               .ep.port = 19956,
                               .ep.security.allow_insecure_peer = true,
                               .callback = fixture_event,
                               .user_data = &second};
  second.transport = transport_create(&config);
  assert(second.transport);
  for (unsigned i = 0; i < 2000 && !second.authenticated; i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(second.authenticated);
  moq_track_id_t other = track;
  other.flags = other_flags;
  assert(transport_subscribe_conn(second.transport, second.conn, other));
  for (unsigned i = 0; i < 2000 && f.server.subscriptions < 2; i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(f.server.subscriptions == 2 && f.server.conn != matching);
  if (legacy)
    f.server.conn->peer_capabilities &= ~QLINQ_WIRE_CAP_RECOVERY_CHECKPOINTS;

  transport_t *t = f.server.transport;
  transport_track_stats_t stats;
  assert(transport_get_track_stats(t, &track, &stats) &&
         stats.subscribers == 1);
  assert(transport_get_track_stats(t, &other, &stats) &&
         stats.subscribers == 1);
  moq_track_id_t absent = track;
  absent.flags = 0;
  assert(transport_get_track_stats(t, &absent, &stats) &&
         stats.subscribers == 0);

  uint8_t payload[48] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  for (unsigned round = 0; round < 2; round++) {
    assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_flush_grouped(t));
    sent_object_cache_t *cached =
        transport_sent_cache_find(&t->sent_cache, &track, 0, round);
    assert(cached && cached->recovery_protected && t->sent_cache.count == 1);
    if (round == 0) {
      assert(transport_publish_flush(t));
      assert(t->stats.ep.recovery_checkpoints_sent == 1);
    } else {
      assert(transport_finish_track(t, track));
      assert(t->stats.ep.track_ends_sent == 1);
    }
    for (unsigned i = 0;
         i < 2000 && (f.client.objects < round + 1 || t->sent_cache.count);
         i++) {
      fixture_tick(&f);
      transport_tick(second.transport);
    }
    assert(f.client.objects == round + 1 && t->sent_cache.count == 0);
    assert(f.client.payload_size == sizeof(payload) &&
           memcmp(f.client.payload, payload, sizeof(payload)) == 0);
    assert(!second.failed && second.objects == 0 &&
           second.transport->stats.ep.protocol_errors == 0 &&
           second.transport->stats.ep.recovery_checkpoints_received == 0 &&
           second.transport->stats.ep.track_ends_received == 0);
  }
  assert(f.client.transport->stats.ep.recovery_checkpoints_received == 1 &&
         f.client.transport->stats.ep.track_ends_received == 1);

  /* The other mode remains usable after the rateless track ends. */
  object.track_id = other;
  assert(transport_publish(t, &object));
  for (unsigned i = 0; i < 2000 && second.objects == 0; i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(!second.failed && second.objects == 1 && f.client.objects == 2);
  assert(second.last_track.flags == other_flags);

  assert(transport_unsubscribe(f.client.transport, track));
  for (unsigned i = 0; i < 2000 && transport_subscriptions_contains(
                                       &matching->send_subscriptions, &track);
       i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(transport_get_track_stats(t, &track, &stats) &&
         stats.subscribers == 0);
  assert(transport_get_track_stats(t, &other, &stats) &&
         stats.subscribers == 1);
  transport_destroy(second.transport);
  fixture_destroy(&f);
}

/* Small objects used to derive 16384 cache slots, exceeding the receiver's
 * 4096-object history. A missing prefix must stop new admission before the
 * sender can produce a checkpoint that the receiver cannot retain. */
static void test_recovery_history_bound(void) {
  transport_fixture_t f;
  qlinq_limits_t limits = {.max_fec_record_bytes = 1024};
  fixture_create(&f, 19936, &limits, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "history-bound"};
  fixture_subscribe(&f, &f.client, track);
  transport_t *t = f.server.transport;
  assert(t->sent_cache.capacity == QLINQ_RECOVERY_HISTORY_OBJECTS);
  uint8_t payload[1000] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  for (size_t i = 0; i < t->sent_cache.capacity; i++) {
    object.object_id = i;
    assert(transport_sent_cache_store(&t->sent_cache, &object, 1, 1,
                                      sizeof(payload), false));
  }
  t->fec_tracks[0] = (transport_fec_track_state_t){
      .track_id = track,
      .active = true,
      .max_group_initialized = true,
      .groups[0] = {.active = true,
                    .has_objects = true,
                    .next_object_id = t->sent_cache.capacity,
                    .checkpoint_initialized = true,
                    .last_checkpoint_object_id = t->sent_cache.capacity - 1}};
  assert(!transport_publish_recovery_ready(t, &track));
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
  assert(!transport_publish_flush_grouped(t));
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, 0) == 0);
  assert(t->stats.ep.publish_blocked_sent_cache > 0);
  assert(transport_sent_cache_release_through(&t->sent_cache, &track, 0, 31) ==
         32);
  assert(transport_publish_recovery_ready(t, &track));
  assert(transport_publish_flush_grouped(t));
  assert(quicly_get_state(f.server.conn->quic) < QUICLY_STATE_CLOSING);
  fixture_destroy(&f);
}

static void test_group_timer_backpressure(void) {
  transport_fixture_t f;
  qlinq_limits_t limits = {.max_fec_record_bytes = 1024};
  fixture_create(&f, 19937, &limits, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "group-timer"};
  fixture_subscribe(&f, &f.client, track);
  transport_t *t = f.server.transport;
  uint8_t payload[1000] = {42};
  moq_object_t object = {
      .track_id = track, .data = payload, .size = sizeof(payload)};
  for (size_t i = 0; i < t->sent_cache.capacity; i++) {
    object.object_id = i;
    assert(transport_sent_cache_store(&t->sent_cache, &object, 1, 1,
                                      sizeof(payload), false));
  }
  t->fec_tracks[0] = (transport_fec_track_state_t){
      .track_id = track,
      .active = true,
      .max_group_initialized = true,
      .groups[0] = {.active = true,
                    .has_objects = true,
                    .next_object_id = t->sent_cache.capacity,
                    .checkpoint_initialized = true,
                    .last_checkpoint_object_id = t->sent_cache.capacity - 1}};
  group_timer_now = transport_get_time_ms();
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED);
  uint64_t started = t->pending_group.started_at_ms;
  group_timer_now += 3;
  uint64_t blocked = t->stats.ep.recovery_cache_backpressure;
  transport_tick(t);
  assert(t->stats.ep.recovery_cache_backpressure == blocked + 1 &&
         t->pending_group.flush_retry_at_ms == (int64_t)group_timer_now + 1 &&
         t->pending_group.started_at_ms == started);
  blocked = t->stats.ep.recovery_cache_backpressure;
  for (size_t i = 0; i < 64; i++)
    transport_tick(t);
  assert(t->stats.ep.recovery_cache_backpressure == blocked &&
         t->pending_group.raw_size == 1000 &&
         t->pending_group.size == 1000 + QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
         memcmp(t->pending_group.raw_data, payload, sizeof(payload)) == 0);

  /* isolate group deadline from independent QUIC/Pathflow deadlines */
  transport_t *timer_view = calloc(1, sizeof(*timer_view));
  assert(timer_view);
  timer_view->owner_thread = pthread_self();
  timer_view->pending_group = t->pending_group;
  timer_view->stats.ep.recovery_cache_releases =
      t->stats.ep.recovery_cache_releases;
  assert(transport_get_first_timeout(timer_view) ==
         (int64_t)group_timer_now + 1);
  assert(!transport_publish_flush_grouped(t));
  assert(t->stats.ep.recovery_cache_backpressure == blocked + 1);
  group_timer_now++;
  transport_tick(t);
  assert(t->stats.ep.recovery_cache_backpressure == blocked + 2 &&
         t->pending_group.flush_retry_at_ms == (int64_t)group_timer_now + 1);

  /* explicit readiness and flush bypass the timer, even without a release
   * notification; next group starts with fresh age and no retry state */
  assert(transport_sent_cache_release_through(&t->sent_cache, &track, 0, 0) ==
         1);
  assert(transport_is_track_ready(t, &track));
  assert(transport_publish_flush_grouped(t));
  assert(t->pending_group.size == 0 && t->pending_group.flush_retry_at_ms == 0);
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_BUFFERED &&
         t->pending_group.started_at_ms == group_timer_now &&
         t->pending_group.flush_retry_at_ms == 0);
  group_timer_now += 3;
  transport_tick(t);
  assert(t->pending_group.size != 0 &&
         t->pending_group.flush_retry_at_ms == (int64_t)group_timer_now + 1);

  /* deliver a real checkpoint ACK while group timer is in the future;
   * its cache release must allow the same receive tick to flush the group */
  uint8_t alias;
  assert(transport_subscriptions_find_alias(&f.server.conn->send_subscriptions,
                                            &track, &alias) == 0);
  transport_checkpoint_ack_state_t *ack =
      transport_checkpoint_ack(f.server.conn, alias);
  ack->sent_initialized = true;
  ack->sent_group_id = 0;
  ack->sent_object_id = t->sent_cache.capacity;
  assert(transport_stream_write_track_checkpoint_ack_frame(
      f.client.conn->stream, alias, 0, 31));
  uint64_t releases = t->stats.ep.recovery_cache_releases;
  blocked = t->stats.ep.recovery_cache_backpressure;
  for (size_t i = 0; i < 100 && t->stats.ep.recovery_cache_releases == releases;
       i++) {
    transport_tick(f.client.transport);
    transport_tick(t);
    if (t->stats.ep.recovery_cache_releases == releases)
      usleep(1000);
  }
  assert(t->stats.ep.recovery_cache_releases == releases + 31 &&
         t->stats.ep.recovery_cache_backpressure == blocked &&
         t->pending_group.size == 0 &&
         t->pending_group.flush_retry_at_ms == 0 && !f.server.failed &&
         !f.client.failed);
  group_timer_now = 0;
  free(timer_view);
  fixture_destroy(&f);
}

/* checkpoint acks must progress under continuous datagram pressure */
static void test_checkpoint_progress_under_datagram_pressure(bool drop_first) {
  transport_fixture_t f;
  fixture_create(&f, (uint16_t)(19954 + drop_first), NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "checkpoint-under-load"};
  fixture_subscribe(&f, &f.client, track);
  quicly_stream_t *control = f.server.conn->stream;
  transport_stream_ctx_t *ctx = control->data;
  for (size_t i = 0; i < 1000 && control->sendstate.size_inflight <
                                     ctx->streambuf.egress.bytes_written;
       i++)
    fixture_tick(&f);
  assert(control->sendstate.size_inflight ==
         ctx->streambuf.egress.bytes_written);
  assert(transport_mock_path_state(f.server.transport, 0, 100000, 1, 0));
  f.server.transport->limits.max_packets_per_service = 1;
  uint8_t payload[1024] = {77};
  moq_object_t object = {.track_id = track,
                         .data = payload,
                         .size = sizeof(payload),
                         .priority = 1};
  size_t accepted = 0;
  for (size_t i = 0; i < 32; i++) {
    assert(transport_publish_ex(f.server.transport, &object) ==
           QLINQ_SEND_BUFFERED);
    accepted++;
    assert(transport_publish_flush_grouped(f.server.transport));
  }
  uint8_t alias;
  assert(transport_subscriptions_find_alias(&f.server.conn->send_subscriptions,
                                            &track, &alias) == 0);
  transport_checkpoint_ack_state_t *ack =
      transport_checkpoint_ack(f.server.conn, alias);
  assert(ack->sent_initialized && ack->sent_object_id == 31);
  uint64_t control_end = ctx->streambuf.egress.bytes_written;
  bool progressed = false, resumed_before_ack = false, discarded = false;
  size_t blocked = 0;
  for (size_t turn = 0; turn < 600; turn++) {
    for (size_t i = 0; i < 64; i++) {
      qlinq_send_result_t result =
          transport_publish_ex(f.server.transport, &object);
      if (result == QLINQ_SEND_WOULD_BLOCK) {
        blocked++;
        break;
      }
      assert(result == QLINQ_SEND_BUFFERED || result == QLINQ_SEND_SENT);
      accepted++;
      if (!transport_publish_flush_grouped(f.server.transport))
        break;
    }
    transport_tick(f.server.transport);
    if (!resumed_before_ack &&
        control->sendstate.size_inflight >= control_end) {
      assert(!ack->acked_initialized || ack->acked_object_id < 31);
      if (drop_first) {
        /* drop initial checkpoint packet to verify control retransmission */
        uint8_t packet[65536];
        assert(recv(transport_poll_host(f.client.transport)->sockets[0].fd,
                    packet, sizeof(packet), MSG_DONTWAIT) > 0);
        discarded = true;
      }
      qlinq_send_result_t result =
          transport_publish_ex(f.server.transport, &object);
      assert(result == QLINQ_SEND_BUFFERED || result == QLINQ_SEND_SENT);
      accepted++;
      assert(transport_publish_flush_grouped(f.server.transport));
      resumed_before_ack = true;
    }
    transport_tick(f.client.transport);
    assert(!f.server.failed && !f.client.failed);
    usleep(1000);
    if (ack->acked_initialized && ack->acked_group_id == 0 &&
        ack->acked_object_id >= 31) {
      progressed = true;
      break;
    }
  }
  fprintf(stderr,
          "checkpoint pressure: ack=%d objects=%zu blocked=%zu "
          "queued=%zu cache=%zu\n",
          progressed, accepted, blocked,
          quicly_get_num_datagram_frames_path(f.server.conn->quic, 0),
          f.server.transport->sent_cache.count);
  assert(progressed &&
         "continuous DATAGRAM publication starved checkpoint ACK");
  assert(resumed_before_ack && discarded == drop_first);
  for (size_t i = 0; i < 4000 && f.client.objects < accepted; i++) {
    (void)transport_publish_flush(f.server.transport);
    fixture_tick(&f);
  }
  assert(f.client.objects == accepted);
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);
  fixture_destroy(&f);
}

int main(void) {
  test_checkpoint_progress_under_datagram_pressure(false);
  test_checkpoint_progress_under_datagram_pressure(true);
  test_native_window_admission();
  test_send_service_quantum();
  test_queue_boundary();
  test_slow_group_admission();
  test_cc_state_entries();
  test_rateless_queue_boundary();
  test_recovery_history_bound();
  test_xfer_recovery_protection();
  test_short_flush_recovery();
  test_rateless_late_join_tail();
  test_mixed_mode_recovery(MOQ_TRACK_FLAG_RELIABLE, false);
  test_mixed_mode_recovery(MOQ_TRACK_FLAG_RELIABLE, true);
  test_mixed_mode_recovery(MOQ_TRACK_FLAG_FEC_ENABLED, false);
  test_mixed_mode_recovery(MOQ_TRACK_FLAG_FEC_ENABLED, true);
  test_group_timer_backpressure();
  test_partial_group_retry();
  transport_fixture_t fixture;
  qlinq_limits_t limits = {.max_fec_record_bytes = 48};
  fixture_create(&fixture, 19931, NULL, &limits);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "small"};
  fixture_subscribe(&fixture, &fixture.client, track);
  uint8_t payload[49];
  memset(payload, 17, sizeof(payload));
  moq_object_t object = {.track_id = track, .data = payload, .size = 40};
  assert(transport_publish_ex(fixture.server.transport, &object) ==
         QLINQ_SEND_INVALID);
  assert(fixture.server.transport->pending_group.size == 0);
  object.size = 6;
  /* Three framed records cannot share one 48-byte object: flush the first
   * two before admitting the third, preserving every record exactly once. */
  for (size_t i = 0; i < 3; i++)
    assert(transport_publish(fixture.server.transport, &object));
  fixture_receive(&fixture, &fixture.client, 3);
  assert(fixture.client.payload_size == 6);
  sent_object_cache_t *cached = transport_sent_cache_find(
      &fixture.server.transport->sent_cache, &track, 0, 0);
  assert(cached &&
         cached->symbol_size ==
             QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                 2U * (QLINQ_WIRE_SUBRECORD_HEADER_SIZE + 6U) &&
         cached->data_symbols == 1);
  assert(memcmp(fixture.client.payload, payload, 6) == 0);
  track.type = MOQ_TRACK_VIDEO;
  track.flags = 0;
  fixture_subscribe(&fixture, &fixture.client, track);
  object.track_id = track;
  object.size = 49;
  assert(transport_publish_ex(fixture.server.transport, &object) ==
         QLINQ_SEND_INVALID);
  const uint8_t flags[] = {0, MOQ_TRACK_FLAG_FEC_ENABLED,
                           MOQ_TRACK_FLAG_FEC_RATELESS};
  for (size_t i = 0; i < sizeof(flags); i++) {
    track.flags = flags[i];
    snprintf(track.name, sizeof(track.name), "mode-%zu", i);
    fixture_subscribe(&fixture, &fixture.client, track);
    object.track_id = track;
    object.size = 17;
    size_t expected = fixture.client.objects + 1;
    assert(transport_publish(fixture.server.transport, &object));
    fixture_receive(&fixture, &fixture.client, expected);
    assert(fixture.client.last_track.flags == track.flags);
    assert(strcmp(fixture.client.last_track.name, track.name) == 0);
    assert(fixture.client.payload_size == 17 &&
           memcmp(fixture.client.payload, payload, 17) == 0);
  }
  fixture_destroy(&fixture);
  puts("===PUBLICATION LIMITS OK===");
  return 0;
}
