#include "transport_poll_host.h"
#include "transport_fixture.h"
#include "transport_publish.h"
#include "transport_stream.h"
#include <stdio.h>
#include <stdlib.h>

static uint64_t group_timer_now;
static fp_t admission_ceiling;

/* isolate whole-group debt check from native capacity estimation */
fp_t test_path_admission_rate(fp_t estimate, fp_t ceiling) {
  if (admission_ceiling > 0 && ceiling > admission_ceiling)
    ceiling = admission_ceiling;
  return transport_path_admission_rate(estimate, ceiling);
}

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
  assert(conn->paths[0].budget.rate > FP_FROM_INT(10));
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
  transport_path_stats_t before, after;
  assert(transport_get_path_stats(f.server.transport, 0, &before));
  transport_tick(f.server.transport);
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
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 2);
  fill_queue(conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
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
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  fixture_receive(&f, &f.client, 1);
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
  /* when the last undelivered subscriber leaves, the partial group completes */
  uint8_t blocked_alias;
  assert(transport_subscriptions_find_alias(&blocked_conn->send_subscriptions,
                                            &track, &blocked_alias) == 0);
  transport_subscriptions_remove(&blocked_conn->send_subscriptions, track.type,
                                 track.name);
  transport_publish_checkpoint_member_removed(t, blocked_conn, &track,
                                              blocked_alias);
  size_t first_before_finish =
      quicly_get_num_datagram_frames_path(first_conn->quic, 0);
  assert(transport_publish_flush_grouped(t));
  assert(t->pending_group.size == 0);
  assert(transport_fec_track_active_group_const(&t->fec_tracks[0])
             ->next_object_id == pending_object_id + 1U);
  assert(quicly_get_num_datagram_frames_path(first_conn->quic, 0) ==
         first_before_finish);
  /* ungrouped media isolates a healthy peer from a full 64-frame peer queue */
  assert(transport_subscribe_conn(second.transport, second.conn,
                                  independent_track));
  for (size_t i = 0; i < 2000 && f.server.subscriptions < 5; i++) {
    fixture_tick(&f);
    transport_tick(second.transport);
  }
  assert(f.server.subscriptions == 5);
  fill_queue(blocked_conn, QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  assert(quicly_get_datagram_payload_limit(blocked_conn->quic, 0) == 0);
  uint64_t qblocks_before = t->stats.ep.publish_blocked_quic_datagram_queue;
  uint8_t media_frame[600];
  memset(media_frame, 0x4b, sizeof(media_frame));
  moq_object_t media_obj = {.track_id = independent_track,
                            .group_id = 7,
                            .object_id = 0,
                            .data = media_frame,
                            .size = sizeof(media_frame)};
  size_t client_before = f.client.objects;
  assert(transport_publish_ex(t, &media_obj) == QLINQ_SEND_PARTIAL);
  assert(t->stats.ep.publish_blocked_quic_datagram_queue > qblocks_before);
  for (size_t i = 0; i < 500 && f.client.objects == client_before; i++)
    fixture_tick(&f);
  assert(f.client.objects == client_before + 1);
  assert(f.client.payload_size == sizeof(media_frame) &&
         memcmp(f.client.payload, media_frame, sizeof(media_frame)) == 0);
  transport_destroy(second.transport);
  fixture_destroy(&f);
}

/* single-path admission uses the native datagram queue directly without
 * synthetic budget throttling; queue capacity bounds bursts */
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
    quicly_path_stats_t stats;
    size_t mapped = transport_path_get_eligible_by_local(
        conn->quic, &f.server.transport->sockets[0].local_addr, &stats);
    assert(mapped != SIZE_MAX);
    (void)transport_path_measure(&conn->paths[0].measurement, &stats, mapped, 0,
                                 (uint64_t)transport_get_time_ms());
    conn->paths[0].state.initialized = true;
    conn->paths[0].state.b_ewma = FP_FROM_INT(100);
    admission_ceiling = FP_FROM_INT(100);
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
    assert(conn->admission_retry_at_ns == 0);
    /* second group fits the 64-slot queue directly without path-budget wait */
    for (size_t i = 0; i < 4; i++)
      assert(transport_publish_ex(f.server.transport, &object) ==
             (i < 3 ? QLINQ_SEND_BUFFERED : QLINQ_SEND_SENT));
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 2 * queued);
    assert(f.server.transport->stats.ep.publish_blocked_path_budget == 0);
    /* third group exceeds 64-slot datagram queue and blocks on queue limit */
    for (size_t i = 0; i < 4; i++)
      assert(transport_publish_ex(f.server.transport, &object) ==
             QLINQ_SEND_BUFFERED);
    assert(!transport_publish_flush_grouped(f.server.transport));
    assert(f.server.transport->stats.ep.publish_blocked_quic_datagram_queue >
           0);
    admission_ceiling = 0;
    fixture_destroy(&f);
  }
}

typedef struct {
  size_t stream_received;
  size_t dgram_received;
  size_t max_stream_gap_turns;
  size_t max_dgram_gap_turns;
  size_t turns_since_stream;
  size_t turns_since_dgram;
} mixed_fairness_rx_t;

static mixed_fairness_rx_t g_mixed_rx;

static void mixed_fairness_cb(fixture_endpoint_t *ep,
                              const transport_event_t *ev) {
  (void)ep;
  if (ev->type != TRANSPORT_EVENT_OBJECT)
    return;
  if ((ev->track_id.flags & MOQ_TRACK_FLAG_RELIABLE) != 0) {
    g_mixed_rx.stream_received++;
    g_mixed_rx.turns_since_stream = 0;
  } else {
    g_mixed_rx.dgram_received++;
    g_mixed_rx.turns_since_dgram = 0;
  }
}

/* verify 1-packet-per-turn DRR fairness between STREAM and DATAGRAM lanes */
static void test_mixed_stream_datagram_one_packet_fairness(void) {
  memset(&g_mixed_rx, 0, sizeof(g_mixed_rx));
  transport_fixture_t f;
  fixture_create(&f, 19949, NULL, NULL);
  f.client.on_event = mixed_fairness_cb;
  f.server.transport->limits.max_packets_per_service = 1U;

  moq_track_id_t stream_track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "auto-s");
  moq_track_id_t dgram_track =
      transport_test_track(MOQ_TRACK_DATA, 0, "auto-d");
  fixture_subscribe(&f, &f.client, stream_track);
  fixture_subscribe(&f, &f.client, dgram_track);

  uint8_t payload[1100] = {9};
  moq_object_t s_obj = {
      .track_id = stream_track, .data = payload, .size = sizeof(payload)};
  moq_object_t d_obj = {
      .track_id = dgram_track, .data = payload, .size = sizeof(payload)};
  uint64_t s_seq = 0, d_seq = 0;

  for (size_t turn = 0; turn < 80; turn++) {
    /* keep both STREAM and DATAGRAM continuously backlogged every turn */
    for (size_t k = 0; k < 4; k++) {
      s_obj.object_id = s_seq;
      if (transport_publish_ex(f.server.transport, &s_obj) == QLINQ_SEND_SENT)
        s_seq++;
      d_obj.object_id = d_seq;
      if (transport_publish_ex(f.server.transport, &d_obj) == QLINQ_SEND_SENT)
        d_seq++;
    }
    g_mixed_rx.turns_since_stream++;
    g_mixed_rx.turns_since_dgram++;
    fixture_tick(&f);
    if (g_mixed_rx.stream_received > 0 &&
        g_mixed_rx.turns_since_stream > g_mixed_rx.max_stream_gap_turns)
      g_mixed_rx.max_stream_gap_turns = g_mixed_rx.turns_since_stream;
    if (g_mixed_rx.dgram_received > 0 &&
        g_mixed_rx.turns_since_dgram > g_mixed_rx.max_dgram_gap_turns)
      g_mixed_rx.max_dgram_gap_turns = g_mixed_rx.turns_since_dgram;
  }
  assert(g_mixed_rx.stream_received >= 20);
  assert(g_mixed_rx.dgram_received >= 20);
  assert(g_mixed_rx.max_stream_gap_turns <= 8);
  assert(g_mixed_rx.max_dgram_gap_turns <= 8);
  fixture_destroy(&f);
}

/* verify coalesced mixed-packet DRR credit, MAX_DATA unblock, and BBR counts */
static void test_mixed_flow_control_and_coalescing(void) {
  transport_fixture_t f;
  fixture_create(&f, 19951, NULL, NULL);
  transport_t *st = f.server.transport;
  transport_conn_t *sconn = f.server.conn;
  assert(quicly_set_cc(sconn->quic, &quicly_cc_type_bbr) == 0);

  moq_track_id_t stream_track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "fc-s");
  moq_track_id_t dgram_track = transport_test_track(MOQ_TRACK_DATA, 0, "fc-d");
  fixture_subscribe(&f, &f.client, stream_track);
  fixture_subscribe(&f, &f.client, dgram_track);

  /* part 1: intermittent app-limited BBR sends count transitions, not markers
   */
  sconn->cc_state_initialized = false;
  st->stats.ep.quic_app_limited_entries = 0;
  st->stats.ep.quic_cc_limited_entries = 0;
  uint8_t small_dgram[120] = {5};
  moq_object_t dobj = {.track_id = dgram_track,
                       .data = small_dgram,
                       .size = sizeof(small_dgram)};
  for (uint64_t i = 0; i < 12; i++) {
    dobj.object_id = i;
    assert(transport_publish_ex(st, &dobj) == QLINQ_SEND_SENT);
    fixture_tick(&f);
  }
  assert(st->stats.ep.quic_app_limited_entries == 1);

  /* part 2: coalesced small DATAGRAM + STREAM in 1 UDP packet credits STREAM */
  uint8_t med_stream[1400] = {7};
  moq_object_t sobj = {
      .track_id = stream_track, .data = med_stream, .size = sizeof(med_stream)};
  dobj.object_id = 50;
  assert(transport_publish_ex(st, &dobj) == QLINQ_SEND_SENT);
  sobj.object_id = 50;
  assert(transport_publish_ex(st, &sobj) == QLINQ_SEND_SENT);
  sconn->dgram_drr_initialized = true;
  sconn->dgram_drr_deficit = -200;
  sconn->dgram_drr_blocked = true;
  uint32_t saved_quantum = st->limits.max_packets_per_service;
  st->limits.max_packets_per_service = 1U;
  transport_stats_t sstats = {0};
  transport_get_stats(st, &sstats);
  uint64_t udp_before = sstats.ep.udp_packets_sent;
  transport_tick(st);
  st->limits.max_packets_per_service = saved_quantum;
  transport_get_stats(st, &sstats);
  assert(sstats.ep.udp_packets_sent == udp_before + 1U);
  assert(transport_conn_has_stream_work(sconn));
  assert(sconn->dgram_drr_deficit >= 500 &&
         sconn->dgram_drr_deficit < QLINQ_MIXED_DRR_QUANTUM_BYTES);
  assert(!sconn->dgram_drr_blocked);
  for (int i = 0; i < 10; i++)
    fixture_tick(&f);

  /* part 3: exhausting MAX_DATA on STREAM does not block DATAGRAMs */
  uint64_t saved_max_data = st->quic_ctx.transport_params.max_data;
  uint64_t saved_max_uni = st->quic_ctx.transport_params.max_stream_data.uni;
  uint64_t saved_max_bidi =
      st->quic_ctx.transport_params.max_stream_data.bidi_remote;
  st->quic_ctx.transport_params.max_data = 4096;
  st->quic_ctx.transport_params.max_stream_data.uni = 8192;
  st->quic_ctx.transport_params.max_stream_data.bidi_remote = 8192;
  fixture_endpoint_t capped = {0};
  transport_config_t ccfg = {.ep.bind_addresses = {"127.0.0.1"},
                             .ep.bind_address_count = 1,
                             .ep.remote_addresses = {"127.0.0.1"},
                             .ep.remote_address_count = 1,
                             .ep.port = 19951,
                             .ep.security.allow_insecure_peer = true,
                             .callback = fixture_event,
                             .user_data = &capped};
  capped.transport = transport_create(&ccfg);
  assert(capped.transport != NULL);
  for (size_t i = 0; i < 2000 && !capped.authenticated; i++) {
    fixture_tick(&f);
    transport_tick(capped.transport);
  }
  assert(capped.authenticated && st->conn_count == 2);
  transport_conn_t *capped_sconn = st->conns[1];
  assert(transport_subscribe_conn(st, capped_sconn, stream_track));
  assert(transport_subscribe_conn(st, capped_sconn, dgram_track));
  for (size_t i = 0; i < 2000 && capped.subscriptions < 2; i++) {
    fixture_tick(&f);
    transport_tick(capped.transport);
  }
  assert(capped.subscriptions == 2);

  /* fill 8 KiB of reliable stream buffer while withholding server ACKs */
  uint8_t chunk[1000] = {11};
  sobj.data = chunk;
  sobj.size = sizeof(chunk);
  for (uint64_t i = 0; i < 8; i++) {
    sobj.object_id = 100 + i;
    assert(transport_publish_ex(capped.transport, &sobj) == QLINQ_SEND_SENT);
  }
  for (int i = 0; i < 6; i++)
    transport_tick(capped.transport);
  assert(quicly_is_blocked(capped.conn->quic));
  assert(!transport_conn_has_stream_work(capped.conn));

  /* even with negative DRR deficit, DATAGRAMs keep flowing */
  capped.conn->dgram_drr_initialized = true;
  capped.conn->dgram_drr_deficit = -600;
  capped.conn->dgram_drr_blocked = true;
  for (uint64_t i = 0; i < 6; i++) {
    dobj.object_id = 200 + i;
    assert(transport_publish_ex(capped.transport, &dobj) == QLINQ_SEND_SENT);
  }
  assert(!capped.conn->dgram_drr_blocked);

  st->quic_ctx.transport_params.max_data = saved_max_data;
  st->quic_ctx.transport_params.max_stream_data.uni = saved_max_uni;
  st->quic_ctx.transport_params.max_stream_data.bidi_remote = saved_max_bidi;

  transport_destroy(capped.transport);

  /* part 4: waiting external DATAGRAM publisher regains control immediately */
  for (uint64_t i = 0; i < 8; i++) {
    sobj.object_id = 300 + i;
    assert(transport_publish_ex(st, &sobj) == QLINQ_SEND_SENT);
  }
  sconn->dgram_drr_initialized = true;
  sconn->dgram_drr_deficit = -400;
  dobj.object_id = 300;
  assert(transport_publish_ex(st, &dobj) == QLINQ_SEND_WOULD_BLOCK);
  assert(sconn->dgram_drr_blocked);
  assert(!transport_is_track_ready(st, &dgram_track));
  transport_get_stats(st, &sstats);
  udp_before = sstats.ep.udp_packets_sent;
  transport_tick(st);
  transport_get_stats(st, &sstats);
  uint64_t yield_sent = sstats.ep.udp_packets_sent - udp_before;
  assert(yield_sent >= 1U && yield_sent <= 2U);
  assert(transport_conn_has_stream_work(sconn));
  assert(st->send_backlog);
  assert(transport_publish_ex(st, &dobj) == QLINQ_SEND_SENT);
  for (int i = 0; i < 30; i++)
    fixture_tick(&f);

  /* part 5: large multi-symbol DATAGRAM publication interleaves with STREAM */
  moq_track_id_t big_dgram_track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "fc-big-d");
  fixture_subscribe(&f, &f.client, big_dgram_track);
  f.client.skip_payload_copy = true;
  memset(&g_mixed_rx, 0, sizeof(g_mixed_rx));
  f.client.on_event = mixed_fairness_cb;
  for (uint64_t i = 0; i < 16; i++) {
    sobj.object_id = 400 + i;
    assert(transport_publish_ex(st, &sobj) == QLINQ_SEND_SENT);
  }
  sconn->dgram_drr_initialized = true;
  sconn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
  uint8_t big_chunk[8000] = {19};
  moq_object_t big_obj = {.track_id = big_dgram_track,
                          .data = big_chunk,
                          .size = sizeof(big_chunk)};
  for (size_t i = 0; i < 4; i++) {
    qlinq_send_result_t r = transport_publish_ex(st, &big_obj);
    assert(r == (i < 3 ? QLINQ_SEND_BUFFERED : QLINQ_SEND_SENT));
  }
  /* ~30 total symbols: overflow must be staged rather than jamming quicly */
  assert(sconn->dgram_stage_count > 20);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) <= 2);
  st->limits.max_packets_per_service = 1U;
  bool stream_arrived_before_big_dgram = false;
  for (size_t turn = 0; turn < 120 && (g_mixed_rx.stream_received < 16 ||
                                       g_mixed_rx.dgram_received < 4);
       turn++) {
    g_mixed_rx.turns_since_stream++;
    fixture_tick(&f);
    if (g_mixed_rx.stream_received > 0 && g_mixed_rx.dgram_received == 0)
      stream_arrived_before_big_dgram = true;
    if (g_mixed_rx.stream_received < 16 &&
        g_mixed_rx.turns_since_stream > g_mixed_rx.max_stream_gap_turns)
      g_mixed_rx.max_stream_gap_turns = g_mixed_rx.turns_since_stream;
  }
  assert(stream_arrived_before_big_dgram);
  assert(g_mixed_rx.stream_received == 16);
  assert(g_mixed_rx.dgram_received == 4);
  assert(g_mixed_rx.max_stream_gap_turns <= 6);
  assert(sconn->dgram_stage_count == 0);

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
  test_mixed_stream_datagram_one_packet_fairness();
  test_mixed_flow_control_and_coalescing();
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
