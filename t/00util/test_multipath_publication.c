#include "transport_fixture.h"
#include "transport_paths.h"
#include "transport_publish.h"
#include "transport_internal.h"
#include "transport_repair.h"
#include "transport_sim_host.h"
#include "transport_stream.h"
#include "transport_wire.h"

#include <stdio.h>

static void inject_nack(quicly_stream_t *stream, uint64_t sub_id,
                        uint64_t group_id, uint64_t object_id,
                        const uint16_t *missing, uint16_t count) {
  fixture_inject_nack(stream, sub_id, 0, group_id, object_id, missing, count);
}

static uint64_t record_clock_ns;
static uint64_t record_clock_step_ns = 1000;

static uint64_t advancing_record_clock(void *unused) {
  (void)unused;
  return record_clock_ns += record_clock_step_ns;
}

static void check_media_buckets(transport_fixture_t *f, moq_track_id_t track,
                                qlinq_route_policy_t route, size_t path) {
  transport_t *t = f->server.transport;
  transport_conn_t *conn = f->server.conn;
  uint8_t payload[64] = {0};
  moq_object_t record = {.track_id = track,
                         .group_id = 2,
                         .data = payload,
                         .size = sizeof(payload),
                         .priority = 1};
  /* equal routes and priorities can still carry independent delivery classes;
   * returning to a class appends to its existing open block */
  for (uint8_t i = 0; i < 4; ++i) {
    record.fec_bucket_class = i % 3;
    assert(transport_publish_ex(t, &record) == QLINQ_SEND_BUFFERED);
  }

  /* same class on a constrained route flushes immediately */
  record.route_policy = route;
  record.fec_bucket_class = 1;
  record.flush_fec_block = true;
  record.deadline_mode = QLINQ_DEADLINE_FINITE;
  record.deadline_budget_us = 100000;
  assert(transport_publish_ex(t, &record) == QLINQ_SEND_SENT);
  bool saw_source = false;
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d =
        &conn->dgram_stage[(conn->dgram_stage_head + i) %
                           QLINQ_DGRAM_STAGE_CAPACITY];
    qlinq_wire_fec_header_t h;
    if (qlinq_wire_decode_fec_header(d->data, d->len, &h) != QLINQ_WIRE_OK ||
        h.group_id != record.group_id)
      continue;
    assert(d->quic_path == path && d->deadline.expires_at_ns != 0);
    assert(qlinq_route_policy_equal(&d->meta.route_policy, &route));
    assert(h.data_symbols == 1);
    saw_source |= h.symbol_index == 0;
  }
  assert(saw_source);
  size_t records[3] = {0};
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    const transport_pending_group_t *group = &t->pending_groups[b];
    if (!group->size)
      continue;
    assert(!group->route_policy.enabled && group->fec_bucket_class < 3);
    assert(records[group->fec_bucket_class] == 0);
    records[group->fec_bucket_class] = group->record_count;
  }
  assert(records[0] == 2 && records[1] == 1 && records[2] == 1);

  /* expiry during a flush retires the admitted record (immediate or grouped) */
  uint64_t (*saved_clock)(void *) = t->drive_host.monotonic_ns;
  record_clock_ns = transport_now_ns(t);
  record_clock_step_ns = 1000;
  t->drive_host.monotonic_ns = advancing_record_clock;
  record.deadline_budget_us = 1;
  uint64_t expired = t->stats.ep.publish_expired_before_wire;
  assert(transport_publish_ex(t, &record) == QLINQ_SEND_PARTIAL);
  assert(t->stats.ep.publish_expired_before_wire == expired + 1);
  record.flush_fec_block = false;
  record.fec_bucket_class = 2;
  record_clock_step_ns = 0;
  record.deadline_budget_us = 1000;
  for (size_t n = 0; n + 1 < QLINQ_MAX_PENDING_GROUP_RECORDS; n++)
    assert(transport_publish_ex(t, &record) == QLINQ_SEND_BUFFERED);
  record_clock_step_ns = 300000;
  record.deadline_budget_us = 1;
  assert(transport_publish_ex(t, &record) == QLINQ_SEND_PARTIAL);
  assert(t->stats.ep.publish_expired_before_wire ==
         expired + 1 + QLINQ_MAX_PENDING_GROUP_RECORDS);
  record.fec_bucket_class = 1;
  record.flush_fec_block = true;
  t->drive_host.monotonic_ns = saved_clock;

  /* an immediate block on a denied route stays sealed across admission
   * retries; a second packet cannot join it or spill onto a different route */
  record.route_policy.allowed_uplinks = 0;
  record.deadline_budget_us = 100000;
  assert(transport_publish_ex(t, &record) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(t, &record) == QLINQ_SEND_WOULD_BLOCK);
  size_t blocked_count = 0;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    const transport_pending_group_t *group = &t->pending_groups[b];
    if (group->size && group->pending &&
        qlinq_route_policy_equal(&group->route_policy, &record.route_policy)) {
      assert(group->record_count == 1 && group->symbol_count == 1);
      blocked_count++;
    }
  }
  assert(blocked_count == 1);
}

static void check_constrained_multipath(void) {
  transport_fixture_t f = {0};
  fixture_create_multipath(&f, 19877, "127.84.3.1", "127.84.4.1", "127.84.3.2",
                           "127.84.4.2");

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
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "partial-capacity"};
  moq_track_id_t gtrack = {.type = MOQ_TRACK_DATA,
                           .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                           .name = "grouped-pbr"};
  fixture_subscribe(&f, &f.client, track);
  fixture_subscribe(&f, &f.client, gtrack);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);

  transport_t *t = f.server.transport;
  transport_conn_t *conn = f.server.conn;
  qlinq_repair_policy_t reactive = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = true};
  assert(transport_set_track_repair_policy(t, &track, &reactive));

  uint8_t payload[2000];
  memset(payload, 0x3c, sizeof(payload));
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = 0,
                         .data = payload,
                         .size = sizeof(payload)};
  /* debt on both paths must still block multipath placement */
  for (size_t i = 0; i < path_count; i++) {
    transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, paths[i].physical, paths[i].quic);
    slot->budget = (transport_path_budget_t){.debt = FP_FROM_INT(4096),
                                             .rate = FP_ONE,
                                             .at_ns = transport_now_ns(t)};
  }
  uint64_t blocks = t->stats.ep.publish_blocked_path_budget;
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_WOULD_BLOCK);
  assert(t->stats.ep.publish_blocked_path_budget > blocks);
  assert(conn->admission_retry_at_ns != 0);
  transport_stats_t admission_stats;
  assert(transport_get_stats(t, &admission_stats));
  assert(admission_stats.ep.datagram_admission_waits > 0 &&
         admission_stats.ep.datagram_admission_wait_max_ns > 0);
  assert(!transport_is_track_ready(t, &track));
  /* one eligible path left: prior multipath retry must not suppress writable */
  uint8_t ignored = 0xff;
  ptls_iovec_t frame = ptls_iovec_init(&ignored, 1);
  while (quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) <
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
    assert(transport_queue_datagram(conn, paths[1].quic, frame));
  assert(transport_is_track_ready(t, &track));
  quicly_discard_datagram_frames(conn->quic, paths[1].quic);
  for (size_t i = 0; i < path_count; i++) {
    assert(quicly_get_num_datagram_frames_path(conn->quic, paths[i].quic) == 0);
    transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, paths[i].physical, paths[i].quic);
    slot->budget = (transport_path_budget_t){0};
  }

  /* leave 2 datagram slots on each path so a 3-symbol object must split */
  for (size_t p = 0; p < 2; p++) {
    while (quicly_get_num_datagram_frames_path(conn->quic, paths[p].quic) <
           QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 2U)
      assert(transport_queue_datagram(conn, paths[p].quic, frame));
  }
  assert(transport_mock_path_state(t, 0, 100000, 10, 0));
  assert(transport_mock_path_state(t, 1, 20000, 10, 0));

  assert(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1U);
  fixture_receive(&f, &f.client, 1);
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);

  /* repair responses must avoid a degraded path when a healthy path exists */
  assert(transport_sent_cache_find(&t->sent_cache, &track, 1, 0));
  uint64_t alias = 0;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &alias) == 0);
  assert(transport_mock_path_state(t, 0, 100000, 10, 0.95f));
  assert(transport_mock_path_state(t, 1, 100000, 10, 0.0f));
  size_t p0_before =
      quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic);
  size_t p1_before =
      quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic);
  const uint16_t missing[2] = {0, 1};
  inject_nack(conn->stream, alias, 1, 0, missing, 2);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         p0_before);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) ==
         p1_before + 2U);

  /* deadline-aware publication and repair must exclude paths above max age */
  for (size_t i = 0; i < 20; i++)
    fixture_tick(&f);
  qlinq_repair_policy_t deadline_policy = {.present = QLINQ_REPAIR_REACTIVE |
                                                      QLINQ_REPAIR_MAX_AGE |
                                                      QLINQ_REPAIR_MAX_EXTRA,
                                           .reactive_repair = true,
                                           .max_object_age_ms = 25,
                                           .max_extra_percent = 200};
  assert(transport_set_track_repair_policy(t, &track, &deadline_policy));
  assert(transport_mock_path_state(t, 0, 100000, 100, 0.0f));
  assert(transport_mock_path_state(t, 1, 100000, 100, 0.0f));
  moq_object_t deadline_obj = {.track_id = track,
                               .group_id = 2,
                               .object_id = 0,
                               .data = payload,
                               .size = sizeof(payload)};
  assert(transport_publish_ex(t, &deadline_obj) == QLINQ_SEND_WOULD_BLOCK);

  assert(transport_mock_path_state(t, 0, 100000, 100, 0.0f));
  assert(transport_mock_path_state(t, 1, 100000, 5, 0.0f));
  p0_before = quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic);
  p1_before = quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic);
  assert(transport_publish_ex(t, &deadline_obj) == QLINQ_SEND_SENT);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         p0_before);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) >
         p1_before);
  fixture_receive(&f, &f.client, 1);

  sent_object_cache_t *deadline_cached =
      transport_sent_cache_find(&t->sent_cache, &track, 2, 0);
  assert(deadline_cached && deadline_cached->expires_at_ns > 0);
  deadline_cached->expires_at_ns = transport_now_ns(t) + UINT64_C(20000000);
  uint32_t budget_before = deadline_cached->remaining_repair_symbols;
  assert(budget_before >= 2U);

  /* neither path can meet a 20 ms remaining deadline at 100 ms latency */
  assert(transport_mock_path_state(t, 0, 100000, 100, 0.0f));
  assert(transport_mock_path_state(t, 1, 100000, 100, 0.0f));
  p0_before = quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic);
  p1_before = quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic);
  inject_nack(conn->stream, alias, 2, 0, missing, 2);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         p0_before);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) ==
         p1_before);
  assert(deadline_cached->remaining_repair_symbols == budget_before);

  /* cap repair burst to the 1 symbol that can finish before deadline */
  deadline_cached->expires_at_ns = transport_now_ns(t) + UINT64_C(20000000);
  conn->paths[1].state.b_ewma = FP_FROM_INT(100);
  conn->paths[1].state.l_ewma = FP_FROM_FLOAT(0.005f);
  conn->paths[1].state.p_ewma = 0;
  conn->paths[1].state.q_ewma = 0;
  inject_nack(conn->stream, alias, 2, 0, missing, 2);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         p0_before);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) ==
         p1_before + 1U);
  assert(deadline_cached->remaining_repair_symbols == budget_before - 1U);

  /* Cached object's route_policy survives later track route-policy changes:
   * repairs for an already-sent object stay confined to its original uplinks.
   */
  for (size_t i = 0; i < 20; i++)
    fixture_tick(&f);
  t->sockets[0].uplink_id = 0;
  t->sockets[0].egress_confined = true;
  t->sockets[1].uplink_id = 1;
  t->sockets[1].egress_confined = true;
  assert(transport_mock_path_state(t, 0, 100000, 5, 0.0f));
  assert(transport_mock_path_state(t, 1, 100000, 5, 0.0f));
  qlinq_repair_policy_t no_deadline = {.present = QLINQ_REPAIR_REACTIVE,
                                       .reactive_repair = true};
  assert(transport_set_track_repair_policy(t, &track, &no_deadline));
  qlinq_route_policy_t pol_u1 = {
      .enabled = true, .allowed_uplinks = 0x2U, .tag = 77};
  qlinq_route_policy_t pol_u0 = {
      .enabled = true, .allowed_uplinks = 0x1U, .tag = 88};
  assert(transport_set_track_route_policy(t, &track, &pol_u1));
  moq_object_t pinned_obj = {.track_id = track,
                             .group_id = 3,
                             .object_id = 0,
                             .data = payload,
                             .size = sizeof(payload)};
  p0_before = quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic);
  p1_before = quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic);
  assert(transport_publish_ex(t, &pinned_obj) == QLINQ_SEND_SENT);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         p0_before);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) >
         p1_before);
  fixture_receive(&f, &f.client, f.client.objects + 1U);

  /* Change live track route policy to uplink 0 only; repairs for group 3 must
   * still use uplink 1 from the cached object's route_policy. */
  assert(transport_set_track_route_policy(t, &track, &pol_u0));
  p0_before = quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic);
  p1_before = quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic);
  inject_nack(conn->stream, alias, 3, 0, missing, 1);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
         p0_before);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) ==
         p1_before + 1U);
  for (size_t i = 0; i < 20; i++)
    fixture_tick(&f);

  /* Exhaust the only permitted repair path. Neither a finite horizon nor
   * an unlimited one can authorize a repair on the other uplink. */
  sent_object_cache_t *pinned_cache =
      transport_sent_cache_find(&t->sent_cache, &track, 3, 0);
  assert(pinned_cache);
  while (quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) <
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
    assert(transport_queue_datagram(conn, paths[1].quic, frame));
  p0_before = quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic);
  budget_before = pinned_cache->remaining_repair_symbols;
  uint64_t expiry = pinned_cache->expires_at_ns;
  for (int finite = 0; finite <= 1; finite++) {
    pinned_cache->expires_at_ns =
        finite ? transport_now_ns(t) + UINT64_C(50000000) : 0;
    inject_nack(conn->stream, alias, 3, 0, missing, 1);
    assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) ==
           p0_before);
    assert(pinned_cache->remaining_repair_symbols == budget_before);
  }
  pinned_cache->expires_at_ns = expiry;
  quicly_discard_datagram_frames(conn->quic, paths[1].quic);

  /* Policy-partitioned grouping buckets: records with incompatible route_policy
   * on a grouped track do not mix into one FEC block, and blocking one class's
   * uplink does not block the other class's bucket from flushing. */
  uint8_t rec_u0_bytes[64], rec_u1_bytes[64];
  memset(rec_u0_bytes, 0xa1, sizeof(rec_u0_bytes));
  memset(rec_u1_bytes, 0xb2, sizeof(rec_u1_bytes));
  moq_object_t rec_u0 = {.track_id = gtrack,
                         .data = rec_u0_bytes,
                         .size = sizeof(rec_u0_bytes),
                         .route_policy = pol_u0};
  moq_object_t rec_u1 = {.track_id = gtrack,
                         .data = rec_u1_bytes,
                         .size = sizeof(rec_u1_bytes),
                         .route_policy = pol_u1};
  assert(transport_publish_ex(t, &rec_u0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(t, &rec_u1) == QLINQ_SEND_BUFFERED);
  size_t active_buckets = 0;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++)
    if (t->pending_groups[b].size > 0)
      active_buckets++;
  assert(active_buckets == 2);

  /* Block uplink 0's datagram queue; flushing grouped buckets must still flush
   * uplink 1's bucket while keeping uplink 0's bucket buffered. */
  while (quicly_get_num_datagram_frames_path(conn->quic, paths[0].quic) <
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
    assert(transport_queue_datagram(conn, paths[0].quic, frame));
  p1_before = quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic);
  transport_publish_service_open_blocks(t);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) >
         p1_before);
  bool found_open = false;
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d =
        &conn->dgram_stage[(conn->dgram_stage_head + i) %
                           QLINQ_DGRAM_STAGE_CAPACITY];
    qlinq_wire_fec_header_t h;
    if (qlinq_wire_decode_fec_header(d->data, d->len, &h) != QLINQ_WIRE_OK ||
        !(h.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK))
      continue;
    assert(d->quic_path == paths[1].quic);
    assert(qlinq_route_policy_equal(&d->meta.route_policy, &pol_u1));
    found_open = true;
  }
  assert(found_open);
  assert(!transport_publish_flush_grouped(t));
  active_buckets = 0;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++)
    if (t->pending_groups[b].size > 0)
      active_buckets++;
  assert(active_buckets == 1);

  /* Queued datagram validation cancels restricted datagrams if socket
   * confinement is lost before quicly drains the path queue. */
  t->sockets[1].egress_confined = false;
  fixture_tick(&f);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1].quic) == 0);
  t->sockets[1].egress_confined = true;

  for (size_t i = 0; i < 40; i++)
    fixture_tick(&f);
  assert(transport_publish_flush_grouped(t));
  for (size_t i = 0; i < 40; i++)
    fixture_tick(&f);
  check_media_buckets(&f, gtrack, pol_u1, paths[1].quic);
  fixture_destroy(&f);
}

static void create_shared_socket(transport_fixture_t *f, size_t paths[2]) {
  memset(f, 0, sizeof(*f));
  transport_config_t scfg = transport_test_multipath_config(
      true, 19876, "127.84.1.1", NULL, NULL, NULL, fixture_event, &f->server);
  transport_config_t ccfg = transport_test_multipath_config(
      false, 19876, "127.84.1.2", "127.84.2.2", "127.84.1.1", NULL,
      fixture_event, &f->client);
  fixture_create_configs(f, &scfg, &ccfg);

  size_t count = 0;
  for (size_t attempt = 0; attempt < 2000; attempt++) {
    fixture_tick(f);
    count = 0;
    if (f->server.authenticated && f->client.authenticated)
      for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS && count < 2;
           path++) {
        quicly_path_stats_t stats;
        if (quicly_get_path_stats(f->server.conn->quic, path, &stats) == 0 &&
            stats.validated && !stats.abandoned && !stats.probe_only &&
            !transport_path_is_suspect(&stats))
          paths[count++] = path;
      }
    if (count == 2)
      break;
  }
  assert(f->server.transport->socket_count == 1 && count == 2);
}

static void check_shared_socket_repair_deadline(void) {
  transport_fixture_t f;
  size_t paths[2];
  create_shared_socket(&f, paths);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "shared-repair-deadline"};
  fixture_subscribe(&f, &f.client, track);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);
  transport_t *t = f.server.transport;
  transport_conn_t *conn = f.server.conn;
  qlinq_repair_policy_t policy = {.present = QLINQ_REPAIR_REACTIVE |
                                             QLINQ_REPAIR_MAX_AGE,
                                  .reactive_repair = true,
                                  .max_object_age_ms = 1000};
  assert(transport_set_track_repair_policy(t, &track, &policy));
  uint8_t data[32] = {0};
  moq_object_t object = {
      .track_id = track, .group_id = 1, .data = data, .size = sizeof(data)};
  assert(transport_sent_cache_store(&t->sent_cache, &object, 2, 2, 16, false));
  sent_object_cache_t *cached =
      transport_sent_cache_find(&t->sent_cache, &track, 1, 0);
  assert(cached && transport_sent_recipient_store(cached, conn->id, 2));
  cached->expires_at_ns = transport_now_ns(t) + UINT64_C(1000000000);
  cached->remaining_repair_symbols = 3;
  uint64_t alias;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &alias) == 0);
  uint8_t ignored = 0xff;
  while (quicly_get_num_datagram_frames_path(conn->quic, paths[0]) <
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1U)
    assert(
        transport_queue_datagram(conn, paths[0], ptls_iovec_init(&ignored, 1)));
  size_t alternate_before =
      quicly_get_num_datagram_frames_path(conn->quic, paths[1]);
  uint16_t missing[] = {0, 1};

  /* A full deadline rejection cannot consume the repair budget. */
  assert(transport_mock_path_state(t, 0, 100000, 2000, 0));
  inject_nack(conn->stream, alias, 1, 0, missing, 2);
  assert(cached->remaining_repair_symbols == 3 &&
         quicly_get_num_datagram_frames_path(conn->quic, paths[1]) ==
             alternate_before);

  /* The first native remains eligible, but only its sibling can meet the
   * deadline. Its per-path delay and historical loss must stay with its owner.
   */
  transport_conn_path_t *physical = &conn->paths[0];
  physical->state_overridden = false;
  physical->state = (path_state_t){.b_ewma = FP_FROM_INT(10000),
                                   .l_ewma = FP_FROM_INT(2),
                                   .p_ewma = FP_FROM_FLOAT(0.25f),
                                   .initialized = true};
  physical->budget = (transport_path_budget_t){0};
  physical->owd_initialized = true;
  physical->telemetry_path = paths[0];
  physical->latest_owd_fp = FP_FROM_INT(2);
  physical->owd_at_ns = transport_now_ns(t);
  assert(physical->measurement.quic_path == paths[0]);
  inject_nack(conn->stream, alias, 1, 0, missing, 2);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0]) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1U);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1]) ==
         alternate_before + 2U);
  assert(cached->remaining_repair_symbols == 1 &&
         conn->native_paths[paths[1]].budget.debt == 2 * FP_ONE);
  assert(physical->measurement.quic_path == paths[0] &&
         physical->state.l_ewma == FP_FROM_INT(2) &&
         physical->state.p_ewma == FP_FROM_FLOAT(0.25f) &&
         physical->telemetry_path == paths[0]);

  /* swapping the delayed native must select the first path independently */
  physical->owd_initialized = false;
  conn->native_paths[paths[1]].owd_initialized = true;
  conn->native_paths[paths[1]].telemetry_path = paths[1];
  conn->native_paths[paths[1]].latest_owd_fp = FP_FROM_INT(2);
  conn->native_paths[paths[1]].owd_at_ns = transport_now_ns(t);
  inject_nack(conn->stream, alias, 1, 0, missing, 1);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0]) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1]) ==
         alternate_before + 2U);
  assert(cached->remaining_repair_symbols == 0);
  fixture_destroy(&f);
}

static void update_measurements(transport_fixture_t *f) {
  f->server.transport->last_pathflow_update = 0;
  transport_tick(f->server.transport);
}

static void check_feedback(transport_fixture_t *f,
                           const moq_track_id_t *track) {
  transport_conn_t *conn = f->client.conn;
  transport_t *t = conn->transport;
  uint64_t sub_id;
  assert(transport_subscriptions_find_id(&conn->receive_subscriptions, track,
                                         &sub_id) == 0);
  size_t wire_limit = TRANSPORT_MAX_QUIC_PATHS <= (size_t)UINT8_MAX + 1U
                          ? TRANSPORT_MAX_QUIC_PATHS
                          : (size_t)UINT8_MAX + 1U;
  assert(wire_limit >= 2U);
  uint8_t last_id = (uint8_t)(wire_limit - 1U);
  uint8_t prev_id = (uint8_t)(last_id - 1U);
  size_t path = transport_select_datagram_path_for_size(conn, 1);
  assert(path != SIZE_MAX && path != last_id);
  size_t before = quicly_get_num_datagram_frames_path(conn->quic, path);
  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 3] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = sub_id,
                                    .path_id = last_id,
                                    .group_id = 999,
                                    .object_id = 999,
                                    .total_symbols = 2,
                                    .data_symbols = 2,
                                    .symbol_size = 3,
                                    .original_size = 6};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(packet, sizeof(packet),
                                                  &header) == QLINQ_WIRE_OK);
  t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                         ptls_iovec_init(packet, hlen + 3));
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == before + 1);
  assert(quicly_get_num_datagram_frames_path(conn->quic, last_id) == 0);
  conn->rx_telemetry[last_id].reply_at_ns =
      transport_get_monotonic_ns() + 1000000000U;
  for (size_t i = 0; i < 100; i++)
    t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                           ptls_iovec_init(packet, hlen + 3));
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == before + 1);
  if (TRANSPORT_MAX_QUIC_PATHS <= UINT8_MAX) {
    header.path_id = (uint8_t)TRANSPORT_MAX_QUIC_PATHS;
    assert(qlinq_wire_encode_fec_header(packet, sizeof(packet), &header) ==
           QLINQ_WIRE_OK);
    t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                           ptls_iovec_init(packet, hlen + 3));
    assert(quicly_get_num_datagram_frames_path(conn->quic, path) == before + 1);
  }
  header.path_id = UINT8_MAX;
  assert(qlinq_wire_encode_fec_header(packet, sizeof(packet), &header) ==
         QLINQ_WIRE_OK);
  t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                         ptls_iovec_init(packet, hlen + 3));
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == before + 1);
  /* malformed datagram (truncated payload) must not emit telemetry */
  header.path_id = prev_id;
  assert(qlinq_wire_encode_fec_header(packet, sizeof(packet), &header) ==
         QLINQ_WIRE_OK);
  t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                         ptls_iovec_init(packet, hlen + 2));
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == before + 1);
  /* Clear the incomplete synthetic object without affecting delivery counts. */
  for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++)
    if (conn->receive->assemblers[i].total_symbols)
      transport_release_assembler(t, &conn->receive->assemblers[i]);
  transport_subscription_state_t *sub_st =
      transport_subscriptions_get_state(&conn->receive_subscriptions, sub_id);
  if (sub_st)
    memset(&sub_st->dedup, 0, sizeof(sub_st->dedup));
}

static void check_striped_local_sockets(const char *client_bind,
                                        uint16_t port) {
  transport_fixture_t f = {0};
  transport_config_t scfg = transport_test_multipath_config(
      true, port, "127.84.6.1", NULL, NULL, NULL, fixture_event, &f.server);
  transport_config_t ccfg = transport_test_multipath_config(
      false, port, client_bind, client_bind, "127.84.6.1", NULL, fixture_event,
      &f.client);
  ccfg.ep.bind_addresses[ccfg.ep.bind_address_count++] = client_bind;
  fixture_create_configs(&f, &scfg, &ccfg);

  transport_publication_path_t collected[TRANSPORT_POLICY_PATHS];
  size_t count = 0;
  for (size_t attempt = 0; attempt < 2000; attempt++) {
    fixture_tick(&f);
    if (f.server.authenticated && f.client.authenticated) {
      count = transport_publish_collect_paths(
          f.client.transport, f.client.conn, 1200, 0,
          transport_get_monotonic_ns(), collected);
      if (count == 3)
        break;
    }
  }
  assert(count == 3);
  for (size_t i = 0; i < 3; i++)
    assert(collected[i].physical == i);

  f.client.transport->last_pathflow_update = 0;
  transport_tick(f.client.transport);
  for (size_t i = 0; i < 3; i++) {
    assert(f.client.conn->paths[i].measurement.initialized);
    assert(f.client.conn->paths[i].measurement.quic_path == collected[i].quic);
    assert(transport_mock_path_state(f.client.transport, i, 50000, 10.0, 0.0));
  }

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "client-stripes"};
  fixture_subscribe(&f, &f.server, track);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);

  size_t before[3];
  for (size_t i = 0; i < 3; i++)
    before[i] = quicly_get_num_datagram_frames_path(f.client.conn->quic,
                                                    collected[i].quic);
  /* Use more than four source symbols to exercise striping. */
  uint8_t payload[7200];
  memset(payload, 0x4b, sizeof(payload));
  moq_object_t obj = {.track_id = track,
                      .group_id = 1,
                      .object_id = 0,
                      .data = payload,
                      .size = sizeof(payload)};
  assert(transport_publish_ex(f.client.transport, &obj) == QLINQ_SEND_SENT);
  for (size_t i = 0; i < 3; i++)
    assert(quicly_get_num_datagram_frames_path(f.client.conn->quic,
                                               collected[i].quic) > before[i]);
  fixture_receive(&f, &f.server, 1);
  assert(f.server.payload_size == sizeof(payload) &&
         memcmp(f.server.payload, payload, sizeof(payload)) == 0);
  fixture_destroy(&f);
}

static void receive_fixed_symbol(transport_conn_t *conn, uint64_t sub_id,
                                 uint16_t index, uint16_t total,
                                 const sent_object_cache_t *object,
                                 const uint8_t *payload) {
  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_FEC_MAX_SYMBOL_SIZE];
  qlinq_wire_fec_header_t header = {.sub_id = sub_id,
                                    .group_id = object->group_id,
                                    .object_id = object->object_id,
                                    .symbol_index = index,
                                    .total_symbols = total,
                                    .data_symbols = object->data_symbols,
                                    .symbol_size = object->symbol_size,
                                    .original_size = (uint32_t)object->size};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  size_t payload_size = qlinq_wire_fec_payload_size(&header);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(packet, sizeof(packet),
                                                  &header) == QLINQ_WIRE_OK);
  memcpy(packet + hlen, payload, payload_size);
  transport_protocol_receive_datagram(
      conn, ptls_iovec_init(packet, hlen + payload_size), false, 0);
}

/* A shared source cache must reproduce each recipient's fixed codeword,
 * including when path estimates change before a publication retry. */
static void check_fixed_recipient_geometry(void) {
  sim_network_t net = {.now_ns = 1000000000};
  sim_node_t nodes[3] = {0};
  fixture_endpoint_t endpoints[3] = {0};
  transport_drive_host_t hosts[3];
  const char *addresses[] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++)
    hosts[i] = sim_host(&nodes[i], &net);
  for (size_t i = 0; i < 3; i++) {
    endpoints[i].server = i == 0;
    transport_config_t config = transport_test_multipath_config(
        i == 0, 19928, addresses[i], NULL, i ? addresses[0] : NULL, NULL,
        fixture_event, &endpoints[i]);
    config.drive_host = &hosts[i];
    nodes[i].transport = endpoints[i].transport =
        transport_drive_create(&config);
    assert(nodes[i].transport);
  }
  sim_advance_ms(&net, 1000);
  assert(endpoints[1].authenticated && endpoints[2].authenticated);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "fixed-geometry");
  assert(transport_subscribe(endpoints[1].transport, track));
  assert(transport_subscribe(endpoints[2].transport, track));
  sim_advance_ms(&net, 100);
  assert(endpoints[0].subscriptions == 2);
  transport_t *sender = endpoints[0].transport;
  qlinq_repair_policy_t policy = {.present = QLINQ_REPAIR_REACTIVE,
                                  .reactive_repair = true};
  assert(transport_set_track_repair_policy(sender, &track, &policy));
  for (size_t i = 0; i < 2; i++) {
    transport_conn_t *conn = transport_connection_at(sender, i);
    conn->paths[0].state_overridden = true;
    conn->paths[0].state = (path_state_t){.initialized = true,
                                          .b_ewma = FP_FROM_INT(100000),
                                          .l_ewma = FP_FROM_FLOAT(.01f),
                                          .p_ewma = i ? FP_FROM_FLOAT(.5f) : 0};
  }
  uint8_t payload[3000];
  for (size_t i = 0; i < sizeof(payload); i++)
    payload[i] = (uint8_t)(i * 37U + i / 64U);
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = 1,
                         .data = payload,
                         .size = sizeof(payload)};
  assert(transport_publish_ex(sender, &object) == QLINQ_SEND_SENT);
  sent_object_cache_t *cached = transport_sent_cache_find(
      &sender->sent_cache, &track, object.group_id, object.object_id);
  assert(cached && cached->data_symbols == 3 && cached->recipient_count == 2);
  uint16_t totals[2];
  for (size_t i = 0; i < 2; i++) {
    transport_conn_t *conn = transport_connection_at(sender, i);
    totals[i] = transport_sent_recipient_total(cached, conn->id);
    assert(totals[i] == quicly_get_num_datagram_frames_path(conn->quic, 0));
    conn->paths[0].state.p_ewma = i ? 0 : FP_FROM_FLOAT(.5f);
  }
  assert(totals[0] < totals[1] && cached->total_symbols == totals[1]);
  assert(transport_publish_ex(sender, &object) == QLINQ_SEND_SENT);
  for (size_t i = 0; i < 2; i++) {
    transport_conn_t *conn = transport_connection_at(sender, i);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) ==
           2U * totals[i]);
    assert(transport_sent_recipient_total(cached, conn->id) == totals[i]);
    transport_conn_t *receiver = endpoints[i + 1].conn;
    uint64_t alias;
    assert(transport_subscriptions_find_id(&receiver->receive_subscriptions,
                                           &track, &alias) == 0);
    /* Deliver two systematic symbols, then repair with parity: this also
     * verifies the encoder uses the recipient's geometry, not just its header.
     */
    for (uint16_t symbol = 0; symbol < 2; symbol++)
      receive_fixed_symbol(receiver, alias, symbol, totals[i], cached,
                           cached->data + symbol * cached->symbol_size);
    uint16_t missing[] = {cached->data_symbols};
    transport_repair_batch_t repair;
    assert(transport_repair_build_for_recipient(
        &sender->fec_cache, cached, conn->id, false, missing, 1, &repair));
    assert(repair.total_symbols == totals[i]);
    receive_fixed_symbol(receiver, alias, repair.indices[0],
                         repair.total_symbols, cached, repair.symbols);
    transport_repair_batch_destroy(&repair);
    assert(endpoints[i + 1].objects == 1);
    assert(endpoints[i + 1].payload_size == sizeof(payload));
    assert(memcmp(endpoints[i + 1].payload, payload, sizeof(payload)) == 0);
    assert(receiver->transport->stats.ep.malformed_datagrams == 0);
  }
  transport_repair_batch_t repair;
  const uint16_t missing[] = {0};
  assert(!transport_repair_build_for_recipient(
      &sender->fec_cache, cached, UINT32_MAX, false, missing, 1, &repair));
  assert(transport_sent_cache_release_track(&sender->sent_cache, &track) == 1);
  assert(sender->sent_cache.count == 0);
  for (size_t i = 3; i > 0; i--)
    transport_destroy(nodes[i - 1].transport);
}

int main(void) {
  check_fixed_recipient_geometry();
  check_shared_socket_repair_deadline();
  transport_fixture_t f;
  size_t paths[2];
  create_shared_socket(&f, paths);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "native-path-history"};
  fixture_subscribe(&f, &f.client, track);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);

  check_feedback(&f, &track);

  /* An occupied primary queue must not hide another native path sharing
   * the same local socket. Both repair routing and readiness need it. */
  uint8_t ignored = 0xff;
  ptls_iovec_t frame = ptls_iovec_init(&ignored, 1);
  for (size_t i =
           quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[0]);
       i < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; i++)
    assert(transport_queue_datagram(f.server.conn, paths[0], frame));
  assert(transport_select_datagram_path_for_size(f.server.conn, 1) == paths[1]);
  assert(transport_is_track_ready(f.server.transport, &track));
  uint8_t shared_payload[2000];
  memset(shared_payload, 0x24, sizeof(shared_payload));
  moq_object_t shared_obj = {.track_id = track,
                             .group_id = 0,
                             .object_id = 0,
                             .data = shared_payload,
                             .size = sizeof(shared_payload)};
  assert(transport_publish_ex(f.server.transport, &shared_obj) ==
         QLINQ_SEND_SENT);
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[1]) >
         0);
  fixture_receive(&f, &f.client, 1);
  assert(f.client.payload_size == sizeof(shared_payload) &&
         memcmp(f.client.payload, shared_payload, sizeof(shared_payload)) == 0);
  for (size_t i = 0; i < 100; i++)
    fixture_tick(&f);

  transport_conn_path_t *physical = &f.server.conn->paths[0];
  quicly_path_stats_t stats;
  assert(transport_path_get_eligible_by_local(
             f.server.conn->quic, &f.server.transport->sockets[0].local_addr,
             &stats) == paths[0]);

  /* A reply from a second remote path must not become the first path's OWD
   * through their shared physical EWMA. The matching-path control still uses
   * the same two-second queue-delay observation. */
  physical->state = (path_state_t){0};
  physical->owd_initialized = true;
  physical->telemetry_path = paths[1];
  physical->latest_owd_fp = FP_FROM_INT(2);
  physical->owd_at_ns = transport_now_ns(f.server.transport);
  update_measurements(&f);
  assert(physical->measurement.quic_path == paths[0]);
  assert(physical->state.l_ewma < FP_ONE);
  physical->state = (path_state_t){0};
  physical->telemetry_path = paths[0];
  update_measurements(&f);
  assert(physical->state.l_ewma >= FP_FROM_INT(2));
  physical->owd_initialized = false;

  /* When native measurement ownership changes, old loss and latency history
   * must reset along with its counters rather than survive in the new EWMA. */
  physical->measurement.quic_path = paths[1];
  physical->state = (path_state_t){.b_ewma = FP_ONE,
                                   .l_ewma = FP_FROM_INT(5),
                                   .p_ewma = FP_ONE,
                                   .initialized = true};
  update_measurements(&f);
  assert(physical->measurement.quic_path == paths[0]);
  assert(physical->state.p_ewma < FP_ONE / 2);
  assert(physical->state.l_ewma < FP_ONE);

  /* Publish immediately after the first native path retires, before periodic
   * measurement can switch ownership. Its 100% loss history must not prevent
   * admission of a coded object on the independently healthy alternate. */
  physical->state = (path_state_t){.b_ewma = FP_ONE,
                                   .l_ewma = FP_FROM_INT(5),
                                   .p_ewma = FP_ONE,
                                   .initialized = true};
  physical->budget = (transport_path_budget_t){0};
  physical->owd_initialized = true;
  physical->telemetry_path = paths[0];
  physical->latest_owd_fp = FP_FROM_INT(2);
  physical->owd_at_ns = transport_now_ns(f.server.transport);
  uint8_t stale_dgram[16] = {0xa5};
  assert(transport_queue_datagram(
      f.server.conn, paths[0],
      ptls_iovec_init(stale_dgram, sizeof(stale_dgram))));
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[0]) ==
         1);
  assert(quicly_get_path_stats(f.server.conn->quic, paths[0], &stats) == 0);
  assert(quicly_abandon_path(f.server.conn->quic, stats.path_id, 0) == 0);
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[0]) ==
         0);
  assert(transport_path_get_eligible_by_local(
             f.server.conn->quic, &f.server.transport->sockets[0].local_addr,
             &stats) == paths[1]);
  assert(transport_select_datagram_path_for_size(f.server.conn, 1) == paths[1]);
  assert(transport_is_track_ready(f.server.transport, &track));
  uint8_t payload[2000];
  memset(payload, 0x5a, sizeof(payload));
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = 0,
                         .data = payload,
                         .size = sizeof(payload)};
  /* An explicit physical override still governs its alternate native path.
   * Only automatic measurements must be kept separate. */
  physical->state_overridden = true;
  update_measurements(&f);
  assert(physical->state.p_ewma == FP_ONE &&
         physical->measurement.quic_path == paths[0]);
  assert(transport_publish_ex(f.server.transport, &object) != QLINQ_SEND_SENT);
  physical->state_overridden = false;
  assert(transport_publish_ex(f.server.transport, &object) == QLINQ_SEND_SENT);
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[1]) >
         0);
  assert(physical->budget.rate > FP_ONE);
  update_measurements(&f);
  assert(physical->measurement.initialized &&
         physical->measurement.quic_path == paths[1]);
  assert(physical->state.p_ewma < FP_ONE / 2);
  assert(physical->state.l_ewma < FP_ONE);
  fixture_receive(&f, &f.client, 2);
  assert(quicly_get_num_datagram_frames_path(f.server.conn->quic, paths[0]) ==
         0);
  assert(!quicly_has_datagram_frames(f.server.conn->quic));
  assert(f.client.payload_size == sizeof(payload) &&
         memcmp(f.client.payload, payload, sizeof(payload)) == 0);
  fixture_destroy(&f);
  check_constrained_multipath();
  {
    transport_fixture_t sf;
    size_t spaths[2];
    create_shared_socket(&sf, spaths);
    moq_track_id_t strack = {.type = MOQ_TRACK_VIDEO,
                             .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                             .name = "shared-socket-striping"};
    fixture_subscribe(&sf, &sf.client, strack);
    for (size_t i = 0; i < 100; i++)
      fixture_tick(&sf);
    transport_t *st = sf.server.transport;
    transport_conn_t *sconn = sf.server.conn;
    qlinq_repair_policy_t spolicy = {.present = QLINQ_REPAIR_REACTIVE,
                                     .reactive_repair = true};
    assert(transport_set_track_repair_policy(st, &strack, &spolicy));
    transport_publication_path_t collected[TRANSPORT_POLICY_PATHS];
    size_t n = transport_publish_collect_paths(
        st, sconn, 1200, 0, transport_get_monotonic_ns(), collected);
    assert(n == 2 && collected[0].quic == spaths[0] &&
           collected[1].quic == spaths[1]);
    /* Application history accepts the last active slot, but never migration
     * candidates in the rest of Quicly's flat address table. */
    size_t last_active = TRANSPORT_MAX_SEND_PATHS - 1U;
    transport_conn_path_t saved_last = sconn->native_paths[last_active];
    assert(transport_mock_native_path_state(st, sconn, last_active, 50000, 10.0,
                                            0.0));
    assert(sconn->native_paths[last_active].state_overridden);
    assert(!transport_mock_native_path_state(
        st, sconn, TRANSPORT_MAX_SEND_PATHS, 50000, 10.0, 0.0));
    assert(!transport_mock_native_path_state(
        st, sconn, TRANSPORT_MAX_QUIC_PATHS, 50000, 10.0, 0.0));
    assert(!transport_mock_native_path_state(st, sconn, SIZE_MAX, 50000, 10.0,
                                             0.0));
    assert(transport_conn_slot_for_native(sconn, 0, TRANSPORT_MAX_SEND_PATHS) ==
           NULL);
    sconn->native_paths[last_active] = saved_last;
    assert(transport_mock_native_path_state(st, sconn, spaths[0], 50000, 10.0,
                                            0.0));
    assert(transport_mock_native_path_state(st, sconn, spaths[1], 50000, 10.0,
                                            0.0));
    size_t q0_before =
        quicly_get_num_datagram_frames_path(sconn->quic, spaths[0]);
    size_t q1_before =
        quicly_get_num_datagram_frames_path(sconn->quic, spaths[1]);
    /* Use a block above the small-block pinning threshold. */
    uint8_t spayload[7200];
    memset(spayload, 0x5a, sizeof(spayload));
    moq_object_t sobj = {.track_id = strack,
                         .group_id = 1,
                         .object_id = 0,
                         .data = spayload,
                         .size = sizeof(spayload)};
    assert(transport_publish_ex(st, &sobj) == QLINQ_SEND_SENT);
    assert(quicly_get_num_datagram_frames_path(sconn->quic, spaths[0]) >
           q0_before);
    assert(quicly_get_num_datagram_frames_path(sconn->quic, spaths[1]) >
           q1_before);
    fixture_receive(&sf, &sf.client, 1);
    assert(sf.client.payload_size == sizeof(spayload) &&
           memcmp(sf.client.payload, spayload, sizeof(spayload)) == 0);

    /* equal sibling native paths also stripe multi-symbol reactive repairs */
    uint64_t salias;
    assert(transport_subscriptions_find_id(&sconn->send_subscriptions, &strack,
                                           &salias) == 0);
    size_t r0_before =
        quicly_get_num_datagram_frames_path(sconn->quic, spaths[0]);
    size_t r1_before =
        quicly_get_num_datagram_frames_path(sconn->quic, spaths[1]);
    uint16_t smissing[] = {0, 1};
    inject_nack(sconn->stream, salias, 1, 0, smissing, 2);
    assert(quicly_get_num_datagram_frames_path(sconn->quic, spaths[0]) ==
           r0_before + 1U);
    assert(quicly_get_num_datagram_frames_path(sconn->quic, spaths[1]) ==
           r1_before + 1U);

    /* abandoning the primary promotes the surviving sibling's live state */
    sconn->native_paths[spaths[0]].state_overridden = false;
    sconn->native_paths[spaths[1]].state_overridden = false;
    update_measurements(&sf);
    assert(sconn->paths[0].measurement.quic_path == spaths[0]);
    assert(sconn->native_paths[spaths[1]].measurement.quic_path == spaths[1]);
    sconn->native_paths[spaths[1]].state.l_ewma = FP_FROM_FLOAT(0.125f);
    sconn->native_paths[spaths[1]].state.p_ewma = FP_FROM_FLOAT(0.2f);
    sconn->native_paths[spaths[1]].owd_initialized = true;
    sconn->native_paths[spaths[1]].telemetry_path = spaths[1];
    sconn->native_paths[spaths[1]].latest_owd_fp = FP_FROM_FLOAT(0.05f);
    sconn->native_paths[spaths[1]].owd_at_ns = transport_now_ns(st);
    sconn->native_paths[spaths[1]].budget =
        (transport_path_budget_t){.debt = 3 * FP_ONE,
                                  .rate = FP_FROM_INT(1000),
                                  .at_ns = transport_now_ns(st)};
    quicly_path_stats_t s0_stats;
    assert(quicly_get_path_stats(sconn->quic, spaths[0], &s0_stats) == 0);
    assert(quicly_abandon_path(sconn->quic, s0_stats.path_id, 0) == 0);
    transport_conn_path_t *promoted =
        transport_conn_slot_for_native(sconn, 0, spaths[1]);
    assert(promoted == &sconn->paths[0]);
    assert(promoted->measurement.initialized &&
           promoted->measurement.quic_path == spaths[1]);
    assert(promoted->state.l_ewma == FP_FROM_FLOAT(0.125f) &&
           promoted->state.p_ewma == FP_FROM_FLOAT(0.2f));
    assert(promoted->owd_initialized && promoted->telemetry_path == spaths[1] &&
           promoted->latest_owd_fp == FP_FROM_FLOAT(0.05f));
    assert(promoted->budget.debt == 3 * FP_ONE);
    fixture_destroy(&sf);
  }
  check_striped_local_sockets("127.84.6.2", 19881);
  check_striped_local_sockets("0.0.0.0", 19882);
  puts("===MULTIPATH PUBLICATION OK===");
  return 0;
}
