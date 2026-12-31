#include "transport_fixture.h"
#include "transport_publish.h"
#include "transport_sim_host.h"
#include "transport_stream.h"
#include "transport_wire.h"

#include <stdio.h>
#include <stdlib.h>

/* Drop over-MTU UDP packets after the host accepts them. This exercises the
 * native probe and loss timers without sockets or direct Quicly state edits. */
typedef struct {
  sim_node_t node;
  size_t mtu[TRANSPORT_MAX_PATHS];
  size_t oversized[TRANSPORT_MAX_PATHS];
  size_t largest[TRANSPORT_MAX_PATHS];
} mtu_host_t;

typedef struct mtu_endpoint mtu_endpoint_t;
typedef struct {
  quicly_receive_datagram_frame_t callback;
  mtu_endpoint_t *endpoint;
} capture_t;

struct mtu_endpoint {
  fixture_endpoint_t base;
  capture_t capture;
  size_t symbols, largest_symbol;
  uint64_t observe_group;
  size_t observed_symbols, observed_symbol_size, observed_source_bytes;
  unsigned route_markers;
};

typedef struct {
  sim_network_t network;
  mtu_host_t hosts[2];
  mtu_endpoint_t endpoints[2];
} mtu_fixture_t;

static ssize_t send_mtu(void *context, const transport_drive_path_t *path,
                        const struct sockaddr *source,
                        const struct sockaddr *destination, socklen_t len,
                        uint32_t ifindex, uint8_t ecn, size_t gso,
                        const struct iovec *datagrams, size_t count) {
  mtu_host_t *host = context;
  size_t physical = 0;
  while (physical < host->node.path_count &&
         host->node.paths[physical].id != path->id)
    physical++;
  assert(physical < host->node.path_count);
  size_t mtu = host->mtu[physical];
  for (size_t n = 0; n < host->node.network->nodes_count; n++) {
    mtu_host_t *peer = (mtu_host_t *)host->node.network->nodes[n];
    for (size_t p = 0; p < peer->node.path_count; p++)
      if (transport_endpoint_equal(
              destination,
              (const struct sockaddr *)&peer->node.paths[p].local) &&
          peer->mtu[p] < mtu)
        mtu = peer->mtu[p];
  }
  size_t accepted = 0;
  for (size_t i = 0; i < count; i++) {
    if (QUICLY_PACKET_IS_INITIAL(*(const uint8_t *)datagrams[i].iov_base))
      assert(datagrams[i].iov_len >= 1200);
    if (datagrams[i].iov_len > host->largest[physical])
      host->largest[physical] = datagrams[i].iov_len;
    if (datagrams[i].iov_len > mtu) {
      host->oversized[physical]++;
      host->node.network->dropped++;
      accepted++;
      continue;
    }
    ssize_t sent = sim_send(&host->node, path, source, destination, len,
                            ifindex, ecn, gso, &datagrams[i], 1);
    if (sent <= 0)
      return accepted ? (ssize_t)accepted : sent;
    accepted++;
  }
  return (ssize_t)accepted;
}

static void capture_datagram(quicly_receive_datagram_frame_t *self,
                             quicly_conn_t *quic, ptls_iovec_t payload) {
  mtu_endpoint_t *endpoint = ((capture_t *)self)->endpoint;
  if (payload.len == 2 && payload.base[0] == 0xe1 && payload.base[1] < 8) {
    endpoint->route_markers |= 1U << payload.base[1];
    return;
  }
  qlinq_wire_fec_header_t header;
  if (qlinq_wire_decode_fec_header(payload.base, payload.len, &header) ==
      QLINQ_WIRE_OK) {
    size_t header_size = qlinq_wire_fec_header_size(&header);
    assert(payload.len == header_size + qlinq_wire_fec_payload_size(&header));
    endpoint->symbols++;
    if (header.symbol_size > endpoint->largest_symbol)
      endpoint->largest_symbol = header.symbol_size;
    if (header.group_id == endpoint->observe_group) {
      endpoint->observed_symbols++;
      if (header.symbol_index < header.data_symbols)
        endpoint->observed_source_bytes += payload.len - header_size;
      if (endpoint->observed_symbol_size)
        assert(endpoint->observed_symbol_size == header.symbol_size);
      endpoint->observed_symbol_size = header.symbol_size;
    }
  }
  transport_t *t = endpoint->base.transport;
  t->receive_datagram.cb(&t->receive_datagram, quic, payload);
}

static void step(mtu_fixture_t *f, size_t milliseconds) {
  for (size_t i = 0; i < milliseconds; i++) {
    sim_advance(&f->network, 1000000U);
    assert(!f->endpoints[0].base.failed && !f->endpoints[1].base.failed);
  }
}

static mtu_fixture_t *create_topology(size_t paths, size_t first_mtu,
                                      size_t second_mtu, size_t server_limit,
                                      size_t client_limit, bool legacy_server,
                                      bool shared_socket) {
  mtu_fixture_t *f = calloc(1, sizeof(*f));
  assert(f);
  f->network.now_ns = 1000000000U;
  f->endpoints[0].base.server = true;
  for (size_t i = 0; i < 2; i++) {
    f->hosts[i].mtu[0] = shared_socket && !i ? second_mtu : first_mtu;
    f->hosts[i].mtu[1] = second_mtu;
    transport_drive_host_t host = sim_host(&f->hosts[i].node, &f->network);
    host.send = send_mtu;
    transport_config_t config = transport_test_multipath_config(
        i == 0, 19879, i ? "127.85.1.2" : "127.85.1.1",
        (shared_socket && !i) || paths < 2 ? NULL
                                           : (i ? "127.85.2.2" : "127.85.2.1"),
        i ? "127.85.1.1" : NULL,
        i && !shared_socket && paths >= 2 ? "127.85.2.1" : NULL, fixture_event,
        &f->endpoints[i].base);
    config.drive_host = &host;
    config.ep.limits.max_udp_payload_bytes = i ? client_limit : server_limit;
    transport_t *t = transport_drive_create(&config);
    assert(t && t->quic_ctx.egress[0].enable_pmtud);
    /* Older QLINQ advertised its default native receive size independently
     * of the lower application ceiling subsequently sent in HELLO. */
    if (legacy_server && i == 0)
      t->quic_ctx.transport_params.max_udp_payload_size = 1472;
    f->endpoints[i].base.transport = t;
    f->hosts[i].node.transport = t;
    f->endpoints[i].capture = (capture_t){.callback = {capture_datagram},
                                          .endpoint = &f->endpoints[i]};
    t->quic_ctx.receive_datagram_frame = &f->endpoints[i].capture.callback;
  }
  for (size_t i = 0; i < 10000 && !f->endpoints[1].base.authenticated; i++)
    step(f, 1);
  assert(f->endpoints[0].base.authenticated &&
         f->endpoints[1].base.authenticated);
  return f;
}

static mtu_fixture_t *create_limits_native(size_t paths, size_t first_mtu,
                                           size_t second_mtu,
                                           size_t server_limit,
                                           size_t client_limit,
                                           bool legacy_server) {
  return create_topology(paths, first_mtu, second_mtu, server_limit,
                         client_limit, legacy_server, false);
}

static mtu_fixture_t *create_limits(size_t paths, size_t first_mtu,
                                    size_t second_mtu, size_t server_limit,
                                    size_t client_limit) {
  return create_limits_native(paths, first_mtu, second_mtu, server_limit,
                              client_limit, false);
}

static mtu_fixture_t *create(size_t paths, size_t first_mtu,
                             size_t second_mtu) {
  return create_limits(paths, first_mtu, second_mtu, 1280, 1280);
}

static void destroy(mtu_fixture_t *f) {
  for (size_t i = 0; i < 2; i++) {
    transport_destroy(f->endpoints[i].base.transport);
    f->hosts[i].node.transport = NULL;
  }
  free(f);
}

static void subscribe(mtu_fixture_t *f, moq_track_id_t track) {
  fixture_endpoint_t *client = &f->endpoints[1].base;
  size_t expected = f->endpoints[0].base.subscriptions + 1;
  assert(transport_subscribe_conn(client->transport, client->conn, track));
  for (size_t i = 0; i < 5000 && f->endpoints[0].base.subscriptions < expected;
       i++)
    step(f, 1);
  assert(f->endpoints[0].base.subscriptions == expected);
}

static size_t native_path(mtu_fixture_t *f, size_t physical) {
  transport_t *t = f->endpoints[0].base.transport;
  quicly_path_stats_t stats;
  return transport_path_get_eligible_by_local(f->endpoints[0].base.conn->quic,
                                              &t->sockets[physical].local_addr,
                                              &stats);
}

static void receive_object(mtu_fixture_t *f, size_t expected,
                           const uint8_t *payload, size_t size) {
  for (size_t i = 0; i < 5000 && f->endpoints[1].base.objects < expected; i++)
    step(f, 1);
  fixture_endpoint_t *client = &f->endpoints[1].base;
  assert(client->objects == expected && client->payload_size == size &&
         memcmp(client->payload, payload, size) == 0);
}

static void inject_nack(quicly_stream_t *stream, uint64_t sub_id,
                        uint64_t group, uint64_t object, uint16_t missing) {
  fixture_inject_nack(stream, sub_id, 0, group, object, &missing, 1);
}

/* Synthetic cached publications must retain the recipient's original geometry
 * and explicitly enable the repair path exercised by the injected NACKs. */
static void retain_for_repair(transport_t *t, transport_conn_t *conn,
                              const moq_object_t *object,
                              uint16_t source_symbols, uint16_t symbol_size) {
  qlinq_repair_policy_t reactive = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = true};
  assert(transport_set_track_repair_policy(t, &object->track_id, &reactive));
  assert(transport_sent_cache_store(&t->sent_cache, object, source_symbols,
                                    source_symbols, symbol_size, true));
  sent_object_cache_t *cached = transport_sent_cache_find(
      &t->sent_cache, &object->track_id, object->group_id, object->object_id);
  assert(cached &&
         transport_sent_recipient_store(cached, conn->id, source_symbols));
}

static void differing_path_mtu(void) {
  mtu_fixture_t *f = create(2, 1200, 1280);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "path-mtu"};
  subscribe(f, track);
  /* Let each native PMTU search finish, including lost probes on path zero. */
  step(f, 5000);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  size_t paths[2] = {native_path(f, 0), native_path(f, 1)};
  assert(paths[0] != SIZE_MAX && paths[1] != SIZE_MAX);
  size_t limits[2] = {quicly_get_datagram_payload_limit(conn->quic, paths[0]),
                      quicly_get_datagram_payload_limit(conn->quic, paths[1])};
  assert(limits[0] > QLINQ_WIRE_FEC_HEADER_SIZE && limits[1] > limits[0]);
  assert(transport_mock_path_state(t, 0, 100000, 10, 0));
  assert(transport_mock_path_state(t, 1, 100000, 10, 0));
  uint8_t payload[3000];
  memset(payload, 0x5a, sizeof(payload));
  moq_object_t object = {.track_id = track,
                         .group_id = 1,
                         .object_id = 0,
                         .data = payload,
                         .size = sizeof(payload)};
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
  receive_object(f, 1, payload, sizeof(payload));
  assert(f->endpoints[1].symbols > 0 &&
         f->endpoints[1].largest_symbol + QLINQ_WIRE_FEC_HEADER_SIZE <=
             limits[0]);

  /* A cached object keeps its original symbol size; repair placement must
   * avoid the smaller path even when its queue and bandwidth look preferable.
   */
  step(f, 100);
  size_t symbol_size = limits[1] - QLINQ_WIRE_FEC_HEADER_SIZE;
  object.group_id = 900;
  object.size = 2000;
  retain_for_repair(t, conn, &object, 2, (uint16_t)symbol_size);
  sent_object_cache_t *cached =
      transport_sent_cache_find(&t->sent_cache, &track, 900, 0);
  assert(cached && cached->symbol_size == symbol_size);
  uint64_t sub_id;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &sub_id) == 0);
  size_t before[2] = {
      quicly_get_num_datagram_frames_path(conn->quic, paths[0]),
      quicly_get_num_datagram_frames_path(conn->quic, paths[1])};
  f->endpoints[1].observe_group = 900;
  inject_nack(conn->stream, sub_id, 900, 0, 0);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0]) ==
         before[0]);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1]) ==
         before[1] + 1);
  for (size_t i = 0; i < 100 && !f->endpoints[1].observed_symbols; i++)
    step(f, 1);
  assert(f->endpoints[1].observed_symbols > 0 &&
         f->endpoints[1].observed_symbol_size == symbol_size &&
         cached->symbol_size == symbol_size);
  assert(f->hosts[0].largest[0] <= 1280 && f->hosts[0].largest[1] <= 1280);
  destroy(f);
}

/* staged bytes stay owned until quicly commits the packet or drops the path */
static void pull_queue_ownership(void) {
  mtu_fixture_t *f = create(2, 1280, 1280);
  step(f, 500);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  quicly_conn_t *quic = conn->quic;
  quicly_datagram_scheduler_t *scheduler = t->quic_ctx.datagram_scheduler;
  size_t a = native_path(f, 0), b = native_path(f, 1);
  assert(scheduler && a != SIZE_MAX && b != SIZE_MAX && a != b);
  quicly_discard_datagram_frames(quic, a);
  quicly_discard_datagram_frames(quic, b);
  uint8_t payload[] = {1, 2, 3};
  ptls_iovec_t frame = ptls_iovec_init(payload, sizeof(payload));
  assert(transport_queue_datagram(conn, a, frame));
  payload[0] = 4;
  assert(transport_queue_datagram(conn, b, frame));
  payload[0] = 5;
  assert(transport_queue_datagram(conn, a, frame));
  assert(scheduler->count_path(scheduler, quic, a) == 2);
  assert(scheduler->count_path(scheduler, quic, b) == 1);

  size_t len;
  int isolate;
  uint64_t first, second, retry;
  uint8_t dst[sizeof(payload)];
  assert(scheduler->peek(scheduler, quic, a, sizeof(dst), &len, &first,
                         &isolate) &&
         len == sizeof(dst) && !isolate);
  assert(scheduler->write(scheduler, quic, a, first, dst, len) == 0);
  assert(dst[0] == 1 && dst[1] == 2 && dst[2] == 3);
  assert(scheduler->peek(scheduler, quic, a, sizeof(dst), &len, &second,
                         &isolate) &&
         second != first);
  assert(scheduler->write(scheduler, quic, a, second, dst, len) == 0);
  assert(dst[0] == 5);
  assert(!scheduler->peek(scheduler, quic, a, sizeof(dst), &len, &retry,
                          &isolate));
  quicly_datagram_packetized_t records[] = {
      {.token = first, .payload_len = sizeof(dst)},
      {.token = second, .payload_len = sizeof(dst)}};
  scheduler->abandon(scheduler, quic, a, records, 2);
  assert(scheduler->peek(scheduler, quic, a, sizeof(dst), &len, &retry,
                         &isolate) &&
         retry == first);
  assert(scheduler->write(scheduler, quic, a, retry, dst, len) == 0);
  scheduler->commit(scheduler, quic, a, records, 1);
  assert(scheduler->count_path(scheduler, quic, a) == 1);
  assert(scheduler->peek(scheduler, quic, a, sizeof(dst), &len, &retry,
                         &isolate) &&
         retry == second);
  quicly_discard_datagram_frames(quic, a);
  assert(scheduler->count_path(scheduler, quic, a) == 0);
  assert(!scheduler->can_send(scheduler, quic, a, sizeof(dst)));
  assert(transport_queue_datagram(conn, a, ptls_iovec_init(NULL, 0)));
  assert(scheduler->peek(scheduler, quic, a, sizeof(dst), &len, &retry,
                         &isolate) &&
         len == 0);
  assert(scheduler->write(scheduler, quic, a, retry, dst, 0) == 0);
  quicly_datagram_packetized_t empty = {.token = retry};
  scheduler->commit(scheduler, quic, a, &empty, 1);
  assert(scheduler->count_path(scheduler, quic, a) == 0);
  assert(
      scheduler->peek(scheduler, quic, b, sizeof(dst), &len, &retry, &isolate));
  assert(scheduler->write(scheduler, quic, b, retry, dst, len) == 0);
  assert(dst[0] == 4);
  /* leave outstanding write on path b for connection teardown */
  destroy(f);
}

static void test_finite_fec_commit_ownership(void) {
  mtu_fixture_t *f = create(1, 1280, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO, .name = "finite-commit"};
  subscribe(f, track);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  size_t path = native_path(f, 0);
  assert(path != SIZE_MAX && conn->dgram_stage_count == 0);
  transport_slab_pool_destroy(&t->dgram_pool);
  transport_slab_pool_init(&t->dgram_pool, 1, TRANSPORT_DGRAM_POOL_SLOT_SIZE);
  uint8_t payload[64] = {0};
  moq_object_t obj = {.track_id = track,
                      .data = payload,
                      .size = sizeof(payload),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = 1000000U};
  for (obj.object_id = 0; obj.object_id < 2; ++obj.object_id)
    assert(transport_publish_ex(t, &obj) == QLINQ_SEND_SENT);
  assert(conn->dgram_stage_count == 2);

  quicly_datagram_scheduler_t *sched = t->quic_ctx.datagram_scheduler;
  transport_egress_meta_t meta = {0};
  conn->packet_meta = &meta;
  conn->packet_meta_count = 1;
  for (unsigned i = 0; i < 2; ++i) {
    uint8_t *staged = conn->dgram_stage[conn->dgram_stage_head].data;
    assert(transport_slab_pool_owns(&t->dgram_pool, staged) == (i == 0));
    uint8_t dst[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(payload)];
    size_t len;
    uint64_t token;
    int isolate;
    assert(sched->peek(sched, conn->quic, path, sizeof(dst), &len, &token,
                       &isolate) &&
           isolate);
    assert(sched->write(sched, conn->quic, path, token, dst, len) == 0);
    quicly_datagram_packetized_t record = {.token = token, .payload_len = len};
    sched->commit(sched, conn->quic, path, &record, 1);
    /* both pool and fallback transfer their original buffer without allocating
     */
    assert(meta.fec_data == staged && meta.fec_size == len);
    transport_slab_pool_free(&t->dgram_pool, meta.fec_data);
  }
  conn->packet_meta = NULL;
  conn->packet_meta_count = 0;
  destroy(f);
}

static void test_route_metadata_on_pull_and_flush(void) {
  mtu_fixture_t *f = create(1, 1280, 0);
  step(f, 100);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  quicly_conn_t *quic = conn->quic;
  quicly_datagram_scheduler_t *scheduler = t->quic_ctx.datagram_scheduler;
  size_t path = native_path(f, 0);
  assert(path != SIZE_MAX);
  t->drive_host.supports_egress_confinement = true;
  t->sockets[0].uplink_id = 0;
  t->sockets[0].egress_confined = true;

  qlinq_route_policy_t route = {
      .enabled = true, .allowed_uplinks = 1, .tag = 10};
  uint8_t marker[] = {0xe1, 0};
  ptls_iovec_t frame = ptls_iovec_init(marker, sizeof(marker));
  assert(transport_queue_datagram_meta(conn, path, frame, 10,
                                       QLINQ_SCHEDULER_REASON_INITIAL, &route));
  size_t len;
  uint64_t token;
  int isolate;
  uint8_t dst[sizeof(marker)];
  assert(scheduler->peek(scheduler, quic, path, sizeof(dst), &len, &token,
                         &isolate));
  assert(len == sizeof(marker) && isolate);
  assert(scheduler->write(scheduler, quic, path, token, dst, len) == 0);
  quicly_datagram_packetized_t record = {.token = token, .payload_len = len};
  scheduler->abandon(scheduler, quic, path, &record, 1);

  uint64_t retry;
  assert(scheduler->peek(scheduler, quic, path, sizeof(dst), &len, &retry,
                         &isolate));
  assert(retry == token && isolate);
  t->sockets[0].egress_confined = false;
  assert(scheduler->write(scheduler, quic, path, retry, dst, len) != 0);
  marker[1] = 1;
  assert(transport_queue_datagram(conn, path, frame));
  step(f, 100);
  assert(f->endpoints[1].route_markers == (1U << 1));

  /* UDP backpressure can leave work staged or retained after encryption. */
  t->sockets[0].egress_confined = true;
  f->hosts[0].node.blocked = true;
  for (uint8_t i = 2; i <= 3; i++) {
    marker[1] = i;
    route.tag = i;
    assert(transport_queue_datagram_meta(
        conn, path, frame, i, QLINQ_SCHEDULER_REASON_REPAIR, &route));
  }
  marker[1] = 4;
  assert(transport_queue_datagram(conn, path, frame));
  step(f, 20);
  transport_egress_t *egress = &t->sockets[0].egress;
  unsigned retained = 0;
  for (size_t i = 0; i < egress->count; i++) {
    const transport_egress_meta_t *meta =
        &egress->packets[(egress->head + i) % egress->capacity].meta;
    if (!meta->route_policy.enabled)
      continue;
    assert(meta->work_id == 2 || meta->work_id == 3);
    assert(meta->route_policy.tag == meta->work_id);
    assert(meta->reason == QLINQ_SCHEDULER_REASON_REPAIR);
    assert(meta->socket_incarnation == t->sockets[0].incarnation);
    assert(!(retained & (1U << meta->work_id)));
    retained |= 1U << meta->work_id;
  }
  assert(retained != 0);
  unsigned pending = retained;
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d =
        &conn->dgram_stage[(conn->dgram_stage_head + i) %
                           QLINQ_DGRAM_STAGE_CAPACITY];
    if (!d->meta.route_policy.enabled)
      continue;
    assert(d->meta.work_id == 2 || d->meta.work_id == 3);
    assert(d->meta.route_policy.tag == d->meta.work_id);
    assert(d->meta.reason == QLINQ_SCHEDULER_REASON_REPAIR);
    assert(!(pending & (1U << d->meta.work_id)));
    pending |= 1U << d->meta.work_id;
  }
  assert(pending == ((1U << 2) | (1U << 3)));
  t->sockets[0].egress_confined = false;
  f->hosts[0].node.blocked = false;
  step(f, 100);
  assert(f->endpoints[1].route_markers == ((1U << 1) | (1U << 4)));
  destroy(f);
}

static void admission_limits(void) {
  mtu_fixture_t *f = create(1, 1280, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "native-admission"};
  subscribe(f, track);
  step(f, 100);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  size_t path = native_path(f, 0);
  assert(path != SIZE_MAX);
  quicly_discard_datagram_frames(conn->quic, path);
  t->quic_ctx.max_datagram_frame_payloads = 4;
  assert(quicly_get_max_datagram_frames_path(conn->quic, path) == 4);
  size_t limit = quicly_get_datagram_payload_limit(conn->quic, path);
  uint8_t payload[1500] = {0xff};
  assert(limit > 0 && limit < sizeof(payload));
  assert(!transport_queue_datagram(conn, path,
                                   ptls_iovec_init(payload, limit + 1)));
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == 0);
  assert(transport_mock_path_state(t, 0, 100000, 10, 0));
  assert(transport_is_track_ready(t, &track));
  for (size_t i = 0; i < 4; i++)
    assert(transport_queue_datagram(conn, path, ptls_iovec_init(payload, 1)));
  assert(quicly_get_datagram_payload_limit(conn->quic, path) == 0);
  assert(!transport_is_track_ready(t, &track));
  assert(!transport_queue_datagram(conn, path, ptls_iovec_init(payload, 1)));
  moq_object_t object = {.track_id = track, .data = payload, .size = 1000};
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_WOULD_BLOCK);
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == 4);
  step(f, 100);
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == 0);
  assert(transport_is_track_ready(t, &track));
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
  receive_object(f, 1, payload, 1000);
  destroy(f);
}

static void mtu_blackhole_fallback(void) {
  mtu_fixture_t *f = create(1, 1280, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "mtu-fallback"};
  subscribe(f, track);
  step(f, 200);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  size_t path = native_path(f, 0);
  assert(path != SIZE_MAX);
  size_t large_limit = quicly_get_datagram_payload_limit(conn->quic, path);
  assert(large_limit > 1200);
  uint8_t object_payload[3000];
  memset(object_payload, 0x6b, sizeof(object_payload));
  moq_object_t object = {
      .track_id = track, .group_id = 54, .data = object_payload, .size = 2000};
  size_t original_symbol = large_limit - QLINQ_WIRE_FEC_HEADER_SIZE;
  retain_for_repair(t, conn, &object, 2, (uint16_t)original_symbol);
  sent_object_cache_t *cached =
      transport_sent_cache_find(&t->sent_cache, &track, 54, 0);
  assert(cached);
  f->hosts[0].mtu[0] = 1200;
  uint8_t payload[1500] = {0xff};
  size_t small_limit = large_limit;
  for (size_t i = 0; i < 100 && small_limit == large_limit; i++) {
    /* Full packets are lost while small packets and their ACKs still pass. */
    assert(transport_queue_datagram(conn, path,
                                    ptls_iovec_init(payload, large_limit)));
    step(f, 10);
    assert(transport_queue_datagram(conn, path, ptls_iovec_init(payload, 1)));
    step(f, 30);
    small_limit = quicly_get_datagram_payload_limit(conn->quic, path);
  }
  assert(f->hosts[0].oversized[0] >= 3 && small_limit > 0 &&
         small_limit < large_limit && small_limit < 1200);
  assert(!transport_queue_datagram(conn, path,
                                   ptls_iovec_init(payload, large_limit)));
  /* A cached repair cannot be resized after its object envelope was sent.
   * With no sufficiently large path, it must remain out of the native queue. */
  uint64_t alias;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &alias) == 0);
  size_t queued = quicly_get_num_datagram_frames_path(conn->quic, path);
  uint64_t failures = t->stats.ep.repair_queue_failures;
  inject_nack(conn->stream, alias, 54, 0, 0);
  assert(quicly_get_num_datagram_frames_path(conn->quic, path) == queued &&
         t->stats.ep.repair_queue_failures > failures &&
         cached->symbol_size == original_symbol);
  assert(transport_mock_path_state(t, 0, 100000, 10, 0));
  object.group_id = 55;
  object.size = sizeof(object_payload);
  assert(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
  receive_object(f, 1, object_payload, sizeof(object_payload));
  assert(f->endpoints[1].largest_symbol + QLINQ_WIRE_FEC_HEADER_SIZE <=
         small_limit);
  assert(f->hosts[0].largest[0] <= 1280);
  destroy(f);
}

static void asymmetric_configured_limits(void) {
  /* The peer and physical network allow 1472, but the server's configured
   * 1280 ceiling must bound native probes as well as application packets. */
  mtu_fixture_t *f = create_limits(1, 1472, 0, 1280, 1472);
  step(f, 500);
  quicly_conn_t *server = f->endpoints[0].base.conn->quic;
  quicly_conn_t *client = f->endpoints[1].base.conn->quic;
  assert(quicly_get_remote_transport_parameters(server)->max_udp_payload_size ==
         1472);
  assert(quicly_get_remote_transport_parameters(client)->max_udp_payload_size ==
         1280);
  size_t limit = quicly_get_datagram_payload_limit(server, native_path(f, 0));
  assert(limit > 1200 && limit < 1280);
  assert(f->hosts[0].largest[0] <= 1280 && f->hosts[1].largest[0] <= 1280);
  assert(!f->hosts[0].oversized[0] && !f->hosts[1].oversized[0]);
  destroy(f);
}

static void legacy_hello_limit(void) {
  mtu_fixture_t *f = create_limits_native(1, 1472, 0, 1200, 1472, true);
  transport_t *sender = f->endpoints[1].base.transport;
  transport_conn_t *conn = f->endpoints[1].base.conn;
  assert(conn->negotiated_limits.max_udp_payload_bytes == 1200);
  assert(quicly_get_remote_transport_parameters(conn->quic)
             ->max_udp_payload_size == 1472);
  assert(quicly_set_max_udp_payload_size(conn->quic, 1199) == -1);
  assert(quicly_set_max_udp_payload_size(NULL, 1200) == -1);
  /* HELLO has completed. Every subsequent UDP packet, including PMTU probes
   * and repair/control traffic, must respect its additional 1200-byte cap. */
  f->hosts[1].largest[0] = 0;
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "legacy-hello"};
  fixture_endpoint_t *receiver = &f->endpoints[0].base;
  assert(transport_subscribe_conn(receiver->transport, receiver->conn, track));
  for (size_t i = 0; i < 5000 && !f->endpoints[1].base.subscriptions; i++)
    step(f, 1);
  assert(f->endpoints[1].base.subscriptions == 1);
  assert(transport_mock_path_state(sender, 0, 100000, 10, 0));
  uint8_t payload[3000];
  memset(payload, 0x5d, sizeof(payload));
  moq_object_t object = {.track_id = track,
                         .group_id = 902,
                         .data = payload,
                         .size = sizeof(payload)};
  assert(transport_publish_ex(sender, &object) == QLINQ_SEND_SENT);
  for (size_t i = 0; i < 5000 && !receiver->objects; i++)
    step(f, 1);
  assert(receiver->objects == 1 && receiver->payload_size == sizeof(payload));
  assert(memcmp(receiver->payload, payload, sizeof(payload)) == 0);
  step(f, 5000);
  assert(f->hosts[1].largest[0] > 0 && f->hosts[1].largest[0] <= 1200);
  assert(quicly_get_remote_transport_parameters(conn->quic)
             ->max_udp_payload_size == 1472);
  destroy(f);
}

static void shared_socket_mtu(void) {
  mtu_fixture_t *f = create_topology(2, 1200, 1280, 1280, 1280, false, true);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "shared-socket-mtu"};
  subscribe(f, track);
  step(f, 5000);
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  assert(t->socket_count == 1 && f->hosts[1].node.path_count == 2);
  size_t paths[2], limits[2], count = 0;
  for (size_t path = 0; path < TRANSPORT_MAX_QUIC_PATHS; path++) {
    size_t limit = transport_datagram_payload_limit(conn, path);
    if (limit != 0) {
      assert(count < 2);
      paths[count] = path;
      limits[count++] = limit;
    }
  }
  assert(count == 2 && limits[0] < limits[1]);
  assert(transport_mock_path_state(t, 0, 100000, 10, 0));
  /* The first path on this socket cannot fit the cached symbol. Selection
   * must continue to the alternate instead of dropping the physical socket. */
  transport_publication_path_t candidates[TRANSPORT_POLICY_PATHS];
  assert(transport_publish_collect_paths(t, conn, limits[1], limits[1],
                                         transport_now_ns(t), candidates) == 1);
  assert(candidates[0].physical == 0 && candidates[0].quic == paths[1]);
  uint8_t payload[2000];
  memset(payload, 0x79, sizeof(payload));
  moq_object_t object = {.track_id = track,
                         .group_id = 903,
                         .data = payload,
                         .size = sizeof(payload)};
  size_t symbol_size = limits[1] - QLINQ_WIRE_FEC_HEADER_SIZE;
  retain_for_repair(t, conn, &object, 2, (uint16_t)symbol_size);
  uint64_t alias;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &alias) == 0);
  size_t before[2] = {
      quicly_get_num_datagram_frames_path(conn->quic, paths[0]),
      quicly_get_num_datagram_frames_path(conn->quic, paths[1])};
  f->endpoints[1].observe_group = 903;
  inject_nack(conn->stream, alias, 903, 0, 0);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[0]) ==
         before[0]);
  assert(quicly_get_num_datagram_frames_path(conn->quic, paths[1]) ==
         before[1] + 1);
  for (size_t i = 0; i < 100 && !f->endpoints[1].observed_symbols; i++)
    step(f, 1);
  assert(f->endpoints[1].observed_symbols &&
         f->endpoints[1].observed_symbol_size == symbol_size);
  destroy(f);
}

/* keep capacity-sized FEC/cache strides, but send only actual source bytes */
static void implicit_source_tails(void) {
  const uint8_t flags[] = {0, MOQ_TRACK_FLAG_FEC_ENABLED,
                           MOQ_TRACK_FLAG_FEC_RATELESS};
  for (size_t mode = 0; mode < sizeof(flags) / sizeof(flags[0]); mode++) {
    mtu_fixture_t *f = create(1, 1280, 0);
    moq_track_id_t track = {
        .type = MOQ_TRACK_VIDEO, .flags = flags[mode], .name = "compact"};
    subscribe(f, track);
    step(f, 5000);
    transport_t *t = f->endpoints[0].base.transport;
    transport_conn_t *conn = f->endpoints[0].base.conn;
    assert(transport_mock_path_state(t, 0, 100000, 10, 0));
    size_t capacity = transport_get_datagram_symbol_size(t);
    const size_t sizes[] = {1,    capacity,     capacity + 1,
                            1400, capacity * 2, capacity * 2 + 17};
    uint8_t data[4096];
    for (size_t i = 0; i < sizeof(data); i++)
      data[i] = (uint8_t)(i * 37U + i / 700U);
    mtu_endpoint_t *receiver = &f->endpoints[1];
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
      assert(sizes[i] <= sizeof(data));
      receiver->observe_group = 1000 + i;
      receiver->observed_symbols = receiver->observed_symbol_size = 0;
      receiver->observed_source_bytes = 0;
      moq_object_t object = {.track_id = track,
                             .group_id = 1000 + i,
                             .data = data,
                             .size = sizes[i]};
      assert(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
      receive_object(f, i + 1, data, sizes[i]);
      step(f, 100);
      assert(receiver->observed_source_bytes == sizes[i]);
      assert(receiver->observed_symbol_size ==
             (sizes[i] < capacity ? sizes[i] : capacity));
    }
    if (flags[mode] == MOQ_TRACK_FLAG_FEC_ENABLED) {
      /* NACK for the final systematic symbol trims its zero tail */
      uint64_t alias;
      assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                             &alias) == 0);
      moq_object_t retained = {.track_id = track,
                               .group_id = receiver->observe_group,
                               .data = data,
                               .size = capacity * 2 + 17};
      retain_for_repair(t, conn, &retained, 3, (uint16_t)capacity);
      size_t before = receiver->observed_symbols;
      receiver->observed_source_bytes = 0;
      inject_nack(conn->stream, alias, receiver->observe_group, 0, 2);
      step(f, 100);
      assert(receiver->observed_symbols == before + 1);
      assert(receiver->observed_source_bytes == 17);
    }
    assert(f->endpoints[1].base.transport->stats.ep.malformed_datagrams == 0);
    destroy(f);
  }
}

static void implicit_tail_recovery(void) {
  for (size_t rateless = 0; rateless < 2; rateless++) {
    mtu_fixture_t *f = create(1, 1280, 0);
    moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                            .flags = rateless ? MOQ_TRACK_FLAG_FEC_RATELESS
                                              : MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "tail-recovery"};
    subscribe(f, track);
    transport_t *t = f->endpoints[1].base.transport;
    transport_conn_t *conn = f->endpoints[1].base.conn;
    uint64_t sub_id;
    assert(transport_subscriptions_find_id(&conn->receive_subscriptions, &track,
                                           &sub_id) == 0);
    uint8_t source[3][700] = {{0}}, parity[8][700];
    const uint8_t *sources[] = {source[0], source[1], source[2]};
    uint8_t *repairs[8];
    uint8_t expected[1401];
    for (size_t i = 0; i < sizeof(expected); i++) {
      expected[i] = (uint8_t)(i * 37U + i / 700U);
      source[i / 700][i % 700] = expected[i];
    }
    for (size_t i = 0; i < 8; i++)
      repairs[i] = parity[i];
    fec_t *fec =
        fec_create_ex(rateless ? FEC_RAPTORQ : FEC_REED_SOLOMON, 3, 8, 700);
    assert(fec && fec_encode(fec, sources, repairs));
    fec_destroy(fec);
    /* model a reused slot whose old tail must not reach the decoder */
    assert(!conn->receive);
    conn->receive = calloc(1, sizeof(*conn->receive));
    assert(conn->receive);
    assert(transport_grow_assembler(t, &conn->receive->assemblers[0], 11, 700));
    for (size_t i = 0; i < 11; i++)
      memset(conn->receive->assemblers[0].buffers[i], 0xa5, 700);
    conn->receive->assembler_index = 0;
    uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 701] = {0};
    qlinq_wire_fec_header_t header = {.sub_id = sub_id,
                                      .group_id = 2000,
                                      .data_symbols = 3,
                                      .total_symbols = 11,
                                      .symbol_size = 700,
                                      .original_size = 1401,
                                      .symbol_index = 2};
    size_t hdr_len = qlinq_wire_fec_header_size(&header);
    assert(hdr_len > 0 &&
           qlinq_wire_encode_fec_header(packet, sizeof(packet), &header) ==
               QLINQ_WIRE_OK);
    const size_t invalid_sizes[] = {0, 2, 700, 701};
    for (size_t i = 0; i < sizeof(invalid_sizes) / sizeof(invalid_sizes[0]);
         i++) {
      uint64_t before = t->stats.ep.malformed_datagrams;
      t->receive_datagram.cb(
          &t->receive_datagram, conn->quic,
          ptls_iovec_init(packet, hdr_len + invalid_sizes[i]));
      assert(t->stats.ep.malformed_datagrams == before + 1);
      assert(f->endpoints[1].base.objects == 0);
    }
    /* lose source zero; keep the compact tail and enough repair equations */
    for (uint16_t i = 1; i < 11 && !f->endpoints[1].base.objects; i++) {
      header.symbol_index = i;
      size_t sym_hdr = qlinq_wire_fec_header_size(&header);
      assert(sym_hdr > 0 &&
             qlinq_wire_encode_fec_header(packet, sizeof(packet), &header) ==
                 QLINQ_WIRE_OK);
      size_t bytes = i == 2 ? 1 : 700;
      memcpy(packet + sym_hdr, i < 3 ? source[i] : parity[i - 3], bytes);
      t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                             ptls_iovec_init(packet, sym_hdr + bytes));
      if (i == 1) {
        step(f, 95);
        transport_stats_t pending, repeated;
        assert(transport_get_stats(t, &pending));
        assert(transport_get_stats(t, &repeated));
        assert(pending.ep.fec_pending_objects == 1 &&
               pending.ep.fec_oldest_pending_age_ms >= 90 &&
               repeated.ep.fec_pending_objects ==
                   pending.ep.fec_pending_objects &&
               repeated.ep.fec_oldest_pending_age_ms ==
                   pending.ep.fec_oldest_pending_age_ms);
      }
    }
    receive_object(f, 1, expected, sizeof(expected));
    assert(t->stats.ep.fec_objects_decoded > 0);
    transport_stats_t complete;
    assert(transport_get_stats(t, &complete));
    assert(complete.ep.fec_pending_objects == 0 &&
           complete.ep.fec_oldest_pending_age_ms == 0 &&
           complete.ep.fec_assembly_ms_max >= 90 &&
           complete.ep.fec_assembly_ms_total >=
               complete.ep.fec_assembly_ms_max);
    destroy(f);
  }
}

static void variable_udp_batches(void) {
  mtu_fixture_t *f = create(1, 1280, 0);
  step(f, 5000); /* finish PMTU probes before measuring ordinary traffic */
  transport_t *t = f->endpoints[0].base.transport;
  transport_conn_t *conn = f->endpoints[0].base.conn;
  size_t path = native_path(f, 0);
  assert(path != SIZE_MAX && t->quic_ctx.allow_variable_datagram_sizes);
  /* equal payloads form GSO runs; mixed sizes still share one send batch */
  const size_t sizes[] = {744, 744, 744, 744, 144, 844, 844, 844, 844};
  uint8_t payload[844];
  memset(payload, 0x5a, sizeof(payload));
  for (unsigned variable = 0; variable < 2; variable++) {
    t->quic_ctx.allow_variable_datagram_sizes = variable;
    size_t payload_bytes = 0;
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
      assert(transport_queue_datagram(conn, path,
                                      ptls_iovec_init(payload, sizes[i])));
      payload_bytes += sizes[i];
    }
    uint8_t buffer[32 * 1500];
    struct iovec datagrams[32];
    size_t count = 32;
    quicly_address_t destination, source;
    assert(quicly_send(conn->quic, &destination, &source, datagrams, &count,
                       buffer, sizeof(buffer)) == 0);
    assert(count >= 8 && count <= 10 &&
           quicly_get_num_datagram_frames_path(conn->quic, path) == 0);
    size_t bytes = 0, equal_pairs = 0;
    for (size_t i = 0; i < count; i++) {
      bytes += datagrams[i].iov_len;
      if (i != 0) {
        assert((uint8_t *)datagrams[i - 1].iov_base +
                   datagrams[i - 1].iov_len ==
               datagrams[i].iov_base);
        equal_pairs += datagrams[i - 1].iov_len == datagrams[i].iov_len;
      }
      if (!variable && i + 1 < count)
        assert(datagrams[i].iov_len == datagrams[0].iov_len);
    }
    assert(equal_pairs >= 2);
    if (variable)
      assert(bytes <= payload_bytes + count * 100);
    else
      assert(bytes > payload_bytes + count * 100);
  }
  destroy(f);
}

int main(void) {
  pull_queue_ownership();
  test_finite_fec_commit_ownership();
  test_route_metadata_on_pull_and_flush();
  implicit_source_tails();
  implicit_tail_recovery();
  variable_udp_batches();
  differing_path_mtu();
  admission_limits();
  mtu_blackhole_fallback();
  asymmetric_configured_limits();
  legacy_hello_limit();
  shared_socket_mtu();
  puts("===DATAGRAM MTU OK===");
  return 0;
}
