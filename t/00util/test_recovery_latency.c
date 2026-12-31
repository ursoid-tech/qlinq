/* end-to-end recovery latency under explicit virtual time without native I/O */
#include "transport_fixture.h"
#include "transport_sim_host.h"
#include "transport_wire.h"
#include "transport_recovery.h"
#include "transport_stream.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define RECORDS 64U
#define MAX_BYTES 1372U
#define MS 1000000ULL

int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
  (void)id;
  (void)ts;
  assert(!"engine recovery consulted a platform clock");
  return -1;
}
typedef struct latency_fixture latency_fixture_t;
typedef struct {
  fixture_endpoint_t base;
  latency_fixture_t *fixture;
  size_t received, lost, disconnected;
} endpoint_t;
struct latency_fixture {
  sim_network_t net;
  sim_node_t host[2];
  endpoint_t endpoint[2];
  unsigned sender, receiver, first_record;
  bool ipv6;
  uint32_t seed;
  size_t turns;
  moq_track_id_t track;
  bool seen[RECORDS], attempted[RECORDS], planned_disconnect;
  size_t size[RECORDS], blocked;
  uint64_t submitted[RECORDS], admitted[RECORDS], delivered[RECORDS];
};
static void record(endpoint_t *endpoint, const uint8_t *data, size_t size) {
  latency_fixture_t *f = endpoint->fixture;
  assert(endpoint == &f->endpoint[f->receiver] && size >= 8);
  unsigned id = (unsigned)data[0] << 24 | (unsigned)data[1] << 16 |
                (unsigned)data[2] << 8 | data[3];
  assert(id < RECORDS && f->attempted[id] && size == f->size[id] &&
         !f->seen[id]);
  for (size_t i = 4; i < size; i++)
    assert(data[i] == (uint8_t)(i + id * 17U));
  if (f->track.flags & MOQ_TRACK_FLAG_RELIABLE)
    assert(id == f->first_record + endpoint->received);
  f->seen[id] = true;
  f->delivered[id] = f->net.now_ns;
  endpoint->received++;
}
static void event(void *context, const transport_event_t *ev) {
  endpoint_t *endpoint = context;
  latency_fixture_t *f = endpoint->fixture;
  if (ev->type == TRANSPORT_EVENT_OBJECT) {
    record(endpoint, ev->object.data, ev->object.size);
    return;
  }
  if (ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    endpoint->lost++;
    return;
  }
  if (ev->type == TRANSPORT_EVENT_DISCONNECTED) {
    assert(f->planned_disconnect);
    endpoint->disconnected++;
    endpoint->base.conn = NULL;
    endpoint->base.authenticated = false;
    endpoint->base.subscriptions = 0;
    return;
  }
  fixture_event(&endpoint->base, ev);
}
/* advance to the next engine deadline or simulated input */
static void progress(latency_fixture_t *f, uint64_t horizon) {
  assert(horizon > f->net.now_ns);
  uint64_t next = horizon;
  for (size_t i = 0; i < SIM_PACKETS; i++)
    if (f->net.packets[i].active) {
      uint64_t due = f->net.packets[i].due_ns;
      if (due <= f->net.now_ns)
        due = f->net.now_ns + MS;
      if (due < next)
        next = due;
    }
  for (unsigned i = 0; i < 2; i++) {
    int64_t deadline = transport_get_first_timeout(f->host[i].transport);
    uint64_t due = deadline == INT64_MAX ? UINT64_MAX : (uint64_t)deadline * MS;
    if (!deadline || due <= f->net.now_ns)
      due = f->net.now_ns + MS;
    if (due < next)
      next = due;
  }
  assert(next > f->net.now_ns && ++f->turns < 200000);
  sim_advance(&f->net, next - f->net.now_ns);
  assert(!f->endpoint[0].base.failed && !f->endpoint[1].base.failed);
  assert(f->net.count <= SIM_PACKETS &&
         f->net.bytes <= SIM_PACKETS * SIM_PACKET_SIZE);
}
static void advance(latency_fixture_t *f, unsigned ms) {
  uint64_t until = f->net.now_ns + ms * MS;
  while (f->net.now_ns < until)
    progress(f, until);
}
static void await_records(latency_fixture_t *f, unsigned count,
                          uint64_t until) {
  while (f->endpoint[f->receiver].received < count && f->net.now_ns < until)
    progress(f, until);
}
static latency_fixture_t *create(uint8_t flags, bool ipv6, bool client_source) {
  latency_fixture_t *f = calloc(1, sizeof(*f));
  assert(f);
  f->net.now_ns = 1000 * MS;
  f->ipv6 = ipv6;
  f->sender = client_source ? 1 : 0;
  f->receiver = 1 - f->sender;
  f->track = (moq_track_id_t){
      .type = MOQ_TRACK_DATA, .flags = flags, .name = "latency"};
  for (unsigned i = 0; i < 2; i++)
    f->endpoint[i].fixture = f;
  f->endpoint[0].base.server = true;
  transport_drive_host_t adapters[2] = {sim_host(&f->host[0], &f->net),
                                        sim_host(&f->host[1], &f->net)};
  transport_config_t cfg =
      transport_test_multipath_config(true, 19929, ipv6 ? "::1" : "127.0.0.1",
                                      NULL, NULL, NULL, event, &f->endpoint[0]);
  cfg.drive_host = &adapters[0];
  cfg.ep.reconnect_enabled = true;
  cfg.ep.reconnect_initial_delay_ms = 20;
  cfg.ep.reconnect_max_delay_ms = 80;
  f->host[0].transport = f->endpoint[0].base.transport =
      transport_drive_create(&cfg);
  assert(f->host[0].transport);
  cfg.ep.bind_addresses[0] = ipv6 ? "::2" : "127.0.0.2";
  cfg.ep.remote_addresses[0] = ipv6 ? "::1" : "127.0.0.1";
  cfg.ep.remote_address_count = 1;
  cfg.user_data = &f->endpoint[1];
  cfg.drive_host = &adapters[1];
  f->host[1].transport = f->endpoint[1].base.transport =
      transport_drive_create(&cfg);
  assert(f->host[1].transport);
  for (unsigned i = 0; i < 2000 && !f->endpoint[1].base.authenticated; i++)
    advance(f, 1);
  assert(f->endpoint[0].base.authenticated &&
         f->endpoint[1].base.authenticated);
  assert(transport_subscribe(f->host[f->receiver].transport, f->track));
  for (unsigned i = 0; i < 2000 && !f->endpoint[f->sender].base.subscriptions;
       i++)
    advance(f, 1);
  assert(f->endpoint[f->sender].base.subscriptions == 1);
  /* settle handshake and ACK traffic before faulting the first data flight */
  for (unsigned i = 0; i < 100; i++)
    advance(f, 1);
  return f;
}
static bool send_record(latency_fixture_t *f, unsigned id, size_t size) {
  assert(id < RECORDS && size <= MAX_BYTES);
  if (!f->attempted[id]) {
    f->attempted[id] = true;
    f->submitted[id] = f->net.now_ns;
    f->size[id] = size;
  }
  uint8_t data[MAX_BYTES];
  for (size_t i = 0; i < size; i++)
    data[i] = (uint8_t)(i + id * 17U);
  data[0] = (uint8_t)(id >> 24);
  data[1] = (uint8_t)(id >> 16);
  data[2] = (uint8_t)(id >> 8);
  data[3] = (uint8_t)id;
  moq_object_t obj = {.track_id = f->track,
                      .group_id = 1,
                      .object_id = id,
                      .data = data,
                      .size = size};
  qlinq_send_result_t result =
      transport_publish_ex(f->host[f->sender].transport, &obj);
  if (result == QLINQ_SEND_WOULD_BLOCK) {
    f->blocked++;
    return false;
  }
  assert(result == QLINQ_SEND_SENT || result == QLINQ_SEND_BUFFERED);
  f->admitted[id] = f->net.now_ns;
  memset(data, 0, sizeof(data));
  return true;
}
static void flush(latency_fixture_t *f) {
  for (unsigned i = 0; i < 1000; i++) {
    if (transport_publish_flush(f->host[f->sender].transport))
      return;
    advance(f, 1);
  }
  assert(!"publication flush stalled");
}
static void destroy(latency_fixture_t *f) {
  for (unsigned i = 0; i < 2; i++) {
    transport_destroy(f->host[i].transport);
    f->host[i].transport = NULL;
    assert(f->host[i].opens == f->host[i].closes);
  }
  assert(!f->net.count && !f->net.bytes);
  free(f);
}
static void report(latency_fixture_t *f, const char *name, unsigned count,
                   unsigned budget_ms) {
  double worst = 0, latency_values[RECORDS];
  for (unsigned i = 0; i < count; i++) {
    assert(f->seen[i] && f->delivered[i] >= f->admitted[i]);
    double latency = (f->delivered[i] - f->submitted[i]) / (double)MS;
    latency_values[i] = latency;
    if (latency > worst)
      worst = latency;
  }
  assert(worst <= budget_ms);
  assert(!f->endpoint[f->receiver].lost);
  for (unsigned i = 1; i < count; i++) {
    double value = latency_values[i];
    unsigned j = i;
    while (j && latency_values[j - 1] > value) {
      latency_values[j] = latency_values[j - 1];
      j--;
    }
    latency_values[j] = value;
  }
  printf("{\"case\":\"%s\",\"flags\":%u,\"ip\":%u,\"seed\":%u,\"records\":%u,"
         "\"one_way_ms\":%.3f,"
         "\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f,"
         "\"budget_ms\":%u,"
         "\"drops\":%zu,\"partial\":%zu,\"peak_packets\":%zu,\"peak_bytes\":%"
         "zu,\"turns\":%zu}\n",
         name, f->track.flags, f->ipv6 ? 6 : 4, f->seed, count,
         f->net.delay_ns / (double)MS,
         latency_values[(count * 50 + 99) / 100 - 1],
         latency_values[(count * 95 + 99) / 100 - 1],
         latency_values[(count * 99 + 99) / 100 - 1], worst, budget_ms,
         f->net.dropped, f->net.partial, f->net.peak_count, f->net.peak_bytes,
         f->turns);
  for (unsigned i = 0; i < 100; i++)
    advance(f, 1);
  assert(f->endpoint[f->receiver].received == count);
}
static void tail(uint8_t flags, bool loss, bool ipv6, unsigned delay_ms) {
  latency_fixture_t *f = create(flags, ipv6, false);
  f->net.delay_ns = delay_ms * MS;
  if (loss)
    f->host[0].drop_until_ns = f->net.now_ns + 20 * MS;
  assert(send_record(f, 0, MAX_BYTES));
  flush(f);
  unsigned limit = flags == 0 && loss ? 900 : 1000;
  await_records(f, 1, f->submitted[0] + limit * MS);
  if (loss)
    assert(f->net.dropped);
  if (!flags && loss) {
    assert(!f->seen[0]);
    puts("{\"case\":\"unreliable-loss-control\",\"records\":0}");
  } else {
    unsigned budget =
        loss ? (flags == MOQ_TRACK_FLAG_RELIABLE ? (delay_ms == 1 ? 150 : 300)
                                                 : (delay_ms == 1 ? 750 : 1000))
             : 10;
    report(f, loss ? "tail-loss" : "baseline", 1, budget);
    if (loss) {
      assert(f->delivered[0] - f->submitted[0] >= 20 * MS);
      if (flags & MOQ_TRACK_FLAG_FEC_RATELESS) {
        transport_stats_t stats;
        assert(transport_get_stats(f->host[1].transport, &stats));
        assert(stats.ep.repair_whole_object_requests_sent);
      }
    }
  }
  destroy(f);
}
/* sole path past failover PTO threshold must keep probing and recover */
static void sole_path_pto_recovery(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  f->net.delay_ns = 15 * MS;
  for (unsigned i = 0; i < 16; i++) {
    assert(send_record(f, i, 96));
    flush(f);
    advance(f, 10);
  }
  advance(f, 100);
  assert(f->endpoint[f->receiver].received == 16);

  uint64_t until = f->net.now_ns + 2000 * MS;
  f->host[0].drop_until_ns = f->host[1].drop_until_ns = until;
  assert(send_record(f, 16, 96));
  flush(f);
  quicly_path_stats_t stats;
  do {
    progress(f, until);
    assert(quicly_get_path_stats(f->endpoint[f->sender].base.conn->quic, 0,
                                 &stats) == 0);
  } while (stats.pto_count < TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD &&
           f->net.now_ns < until);
  assert(stats.pto_count >= TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD);
  assert(!f->seen[16]);
  f->host[0].drop_until_ns = f->host[1].drop_until_ns = 0;
  await_records(f, 17, f->net.now_ns + 3000 * MS);
  assert(f->seen[16] && f->endpoint[f->receiver].received == 17);
  destroy(f);
}

static void burst(uint8_t flags, uint32_t seed, bool ipv6) {
  latency_fixture_t *f = create(flags, ipv6, false);
  f->net.delay_ns = 5 * MS;
  f->net.jitter_ns = 3 * MS;
  f->net.rng = seed;
  f->seed = seed;
  f->net.loss_per_mille = 10;
  f->net.reorder = 1;
  f->host[0].drop_until_ns = f->net.now_ns + 8 * MS;
  f->host[0].max_accept = 1;
  unsigned sent = 0;
  for (unsigned i = 0; i < 2000 && sent < RECORDS; i++) {
    if (send_record(f, sent, sent % 2 ? MAX_BYTES : 512))
      sent++;
    advance(f, 1);
  }
  assert(sent == RECORDS);
  flush(f);
  await_records(f, RECORDS, f->net.now_ns + 2000 * MS);
  assert(f->net.dropped && f->net.partial);
  report(f, "seeded-burst", RECORDS,
         flags == MOQ_TRACK_FLAG_RELIABLE ? 300 : 1250);
  destroy(f);
}
static void blocked_output(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_RELIABLE, false, false);
  f->host[0].blocked = true;
  assert(send_record(f, 0, 512));
  for (unsigned i = 0; i < 40; i++)
    advance(f, 1);
  assert(!f->seen[0] && f->host[0].transport->sockets[0].egress.count);
  f->host[0].blocked = false;
  for (unsigned i = 0; i < 100 && !f->seen[0]; i++)
    advance(f, 1);
  assert(f->delivered[0] - f->submitted[0] >= 40 * MS);
  report(f, "blocked-output", 1, 100);
  destroy(f);
}
/* A reliable frontier and its sources may travel in different QUIC packets.
 * Drop one decoded source DATAGRAM so the test exercises parity on every run.
 */
typedef struct {
  quicly_receive_datagram_frame_t cb;
  quicly_receive_datagram_frame_t *forward;
  size_t *drops;
  bool dropped;
} parity_loss_t;

static void drop_first_source(quicly_receive_datagram_frame_t *self,
                              quicly_conn_t *conn, ptls_iovec_t payload) {
  parity_loss_t *loss = (parity_loss_t *)self;
  qlinq_wire_fec_header_t header;
  if (!loss->dropped &&
      qlinq_wire_decode_fec_header(payload.base, payload.len, &header) ==
          QLINQ_WIRE_OK &&
      header.symbol_index == 0) {
    loss->dropped = true;
    ++*loss->drops;
    return;
  }
  loss->forward->cb(loss->forward, conn, payload);
}

static void fixed_repair(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_ENABLED, true, false);
  quicly_context_t *ctx = &f->host[f->receiver].transport->quic_ctx;
  parity_loss_t loss = {.cb = {drop_first_source},
                        .forward = ctx->receive_datagram_frame,
                        .drops = &f->net.dropped};
  ctx->receive_datagram_frame = &loss.cb;
  for (unsigned i = 0; i < 4; i++)
    assert(send_record(f, i, 512));
  flush(f);
  f->host[0].max_accept = 1;
  await_records(f, 4, f->net.now_ns + 100 * MS);
  assert(loss.dropped);
  ctx->receive_datagram_frame = loss.forward;
  transport_stats_t stats;
  assert(transport_get_stats(f->host[1].transport, &stats));
  assert(stats.ep.fec_objects_decoded);
  report(f, "fixed-parity-repair", 4, 100);
  destroy(f);
}
static void reconnect(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_RELIABLE, false, true);
  transport_t *client = f->host[1].transport;
  transport_drive_path_t path;
  assert(transport_drive_paths(client, &path, 1) == 1);
  uint32_t old_connection =
      transport_get_conn_id(client, f->endpoint[1].base.conn);
  f->host[1].blocked = true;
  assert(send_record(f, 0, 512));
  advance(f, 1);
  assert(client->sockets[0].egress.count && !f->seen[0]);
  f->planned_disconnect = true;
  assert(transport_drive_interface(client, false, &path.local,
                                   path.interface_index, "sim"));
  assert(f->endpoint[1].disconnected == 1 && !client->socket_count);
  assert(transport_drive_interface(client, true, &path.local,
                                   path.interface_index, "sim"));
  transport_drive_path_t returned;
  assert(transport_drive_paths(client, &returned, 1) == 1 &&
         returned.id != path.id);
  f->host[1].blocked = false;
  uint64_t started = f->net.now_ns, until = started + 300 * MS;
  while (!f->endpoint[1].base.authenticated && f->net.now_ns < until)
    progress(f, until);
  assert(f->endpoint[1].base.authenticated);
  assert(transport_get_conn_id(client, f->endpoint[1].base.conn) !=
         old_connection);
  assert(transport_subscribe_conn(f->host[0].transport,
                                  f->endpoint[0].base.conn, f->track));
  while (!f->endpoint[1].base.subscriptions && f->net.now_ns < until)
    progress(f, until);
  assert(f->endpoint[1].base.subscriptions && !f->seen[0]);
  f->first_record = 1;
  assert(send_record(f, 1, 512));
  await_records(f, 1, until);
  assert(f->seen[1] && !f->seen[0] && f->delivered[1] - started <= 300 * MS);
  printf("{\"case\":\"reconnect-no-replay\",\"return_to_record_ms\":%.3f,"
         "\"budget_ms\":300}\n",
         (f->delivered[1] - started) / (double)MS);
  advance(f, 100);
  assert(f->endpoint[0].received == 1 && !f->seen[0]);
  destroy(f);
}

/* A bounded repair policy may lose an object without wedging all subsequent
 * checkpoints. Exercise asymmetric policy settings over the real wire. */
static void policy_retirement(qlinq_repair_policy_t policy, unsigned sides,
                              bool control_pressure) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  for (unsigned side = 0; side < 2; side++)
    if (sides & (1U << side))
      assert(transport_set_repair_policy(f->host[side].transport, &policy));
  transport_t *receiver = f->host[1].transport;
  transport_conn_t *conn = f->endpoint[1].base.conn;
  track_subscription_t *sub =
      transport_subscriptions_find(&conn->receive_subscriptions, &f->track);
  assert(sub);
  transport_stream_ctx_t *control = conn->stream->data;
  size_t pressure = receiver->limits.max_stream_egress_bytes;
  if (control_pressure)
    control->retained_frame_bytes += pressure;
  f->host[0].drop_until_ns = f->net.now_ns + 20 * MS;
  assert(send_record(f, 0, MAX_BYTES));
  flush(f);
  advance(f, 1000);
  if (control_pressure) {
    assert(!f->endpoint[1].lost);
    assert(!transport_recovery_was_retired(
        transport_object_gap(conn, sub->sub_id), 0));
    control->retained_frame_bytes -= pressure;
    /* Exhausted feedback tokens must not prevent terminal control progress. */
    receiver->aggregate_nack_limiter.last_refill_ms =
        transport_now_ms(receiver);
    receiver->aggregate_nack_limiter.tokens_milli = 0;
    advance(f, 1000);
  }
  assert(f->endpoint[1].lost == 1 && !f->endpoint[1].received);
  assert(f->host[0].transport->sent_cache.count == 0);
  assert(transport_recovery_was_retired(transport_object_gap(conn, sub->sub_id),
                                        0));
  assert(!transport_recovery_was_delivered(
      transport_object_gap(conn, sub->sub_id), 0));
  if ((sides & 2U) && (policy.present & QLINQ_REPAIR_REACTIVE) &&
      !policy.reactive_repair)
    assert(receiver->stats.ep.repair_requests_sent == 0);

  /* More than the entire checkpoint-window table must continue flowing. The
   * payload record ID is reused; coding-object IDs remain distinct. */
  for (unsigned i = 0; i < TRANSPORT_RECOVERY_MAX_WINDOWS + 2U; i++) {
    f->seen[0] = false;
    f->attempted[0] = false;
    assert(send_record(f, 0, 512));
    flush(f);
    await_records(f, i + 1U, f->net.now_ns + 100 * MS);
    assert(f->endpoint[1].received == i + 1U);
  }
  advance(f, 100);
  assert(f->endpoint[1].lost == 1 &&
         f->host[0].transport->sent_cache.count == 0);
  /* Late packets and duplicate retirement cannot resurrect a failed object or
   * emit another loss event. */
  uint8_t datagram[QLINQ_WIRE_FEC_HEADER_SIZE + 3] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = sub->sub_id,
                                    .group_id = 1,
                                    .object_id = 0,
                                    .total_symbols = 1,
                                    .data_symbols = 1,
                                    .symbol_size = 3,
                                    .original_size = 3};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                  &header) == QLINQ_WIRE_OK);
  memcpy(datagram + hlen, "abc", 3);
  receiver->receive_datagram.cb(&receiver->receive_datagram, conn->quic,
                                ptls_iovec_init(datagram, hlen + 3));
  assert(transport_recovery_retire(conn, sub->sub_id, 1, 0));
  assert(f->endpoint[1].lost == 1 &&
         f->endpoint[1].received == TRANSPORT_RECOVERY_MAX_WINDOWS + 2U);
  destroy(f);
}

static void retired_gap_reobservation(bool receiver_disabled) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  qlinq_repair_policy_t disabled = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = false};
  assert(transport_set_repair_policy(f->host[0].transport, &disabled));
  if (receiver_disabled)
    assert(transport_set_repair_policy(f->host[1].transport, &disabled));
  assert(send_record(f, 0, 512));
  flush(f);
  await_records(f, 1, f->net.now_ns + 100 * MS);
  assert(f->endpoint[1].received == 1);
  advance(f, 100);

  /* A checkpoint retires a completely lost object without observing any of
   * its datagrams, so the last observed object remains zero. */
  f->host[0].drop_until_ns = f->net.now_ns + 20 * MS;
  assert(send_record(f, 1, 512));
  flush(f);
  advance(f, 1000);
  transport_t *receiver = f->host[1].transport;
  transport_conn_t *conn = f->endpoint[1].base.conn;
  track_subscription_t *sub =
      transport_subscriptions_find(&conn->receive_subscriptions, &f->track);
  assert(sub);
  transport_object_gap_state_t *gap = transport_object_gap(conn, sub->sub_id);
  transport_group_gap_slot_t *gslot = transport_gap_active_slot(gap);
  assert(f->endpoint[1].received == 1 && f->endpoint[1].lost == 1);
  assert(gslot->last_seen == 0 && gslot->pending.mask == 0);
  assert(transport_recovery_was_retired(gap, 1) &&
         !transport_recovery_was_delivered(gap, 1));
  uint64_t nacks = receiver->stats.ep.repair_requests_sent;
  assert(!receiver_disabled || nacks == 0);

  /* Let the normal group timer publish the next object. Explicit flush would
   * add a checkpoint whose ACK masks a spuriously reintroduced gap. */
  assert(send_record(f, 2, 512));
  advance(f, 1000);
  assert(f->endpoint[1].received == 2 && f->endpoint[1].lost == 1);
  assert(gslot->last_seen == 2 && gslot->pending.mask == 0);
  assert(receiver->stats.ep.repair_requests_sent == nacks);
  assert(transport_recovery_deadline(conn) == INT64_MAX);
  advance(f, 2000);
  assert(gslot->pending.mask == 0 && f->endpoint[1].lost == 1);
  assert(receiver->stats.ep.repair_requests_sent == nacks);
  assert(transport_recovery_deadline(conn) == INT64_MAX);

  /* Even stale state must reconcile idempotently. Leave a genuine missing
   * object in each window to ensure terminal cleanup never ACKs across it. */
  transport_recovery_window_t *window = &gap->recovery_windows[0];
  assert(!window->active);
  uint64_t pending_base = gslot->pending_base;
  size_t frames = receiver->stats.ep.stream_egress_frames;
  uint64_t checkpoint_acks = receiver->stats.ep.recovery_checkpoint_acks_sent;
  for (uint64_t object_id = 1; object_id <= 2; object_id++) {
    gslot->pending_base = object_id;
    gslot->pending.mask = 1U | (1U << (3U - object_id));
    *window =
        (transport_recovery_window_t){.group_id = gslot->group_id,
                                      .first_object_id = object_id,
                                      .final_object_id = 3,
                                      .missing.mask = gslot->pending.mask};
    transport_gap_window_set_active(gap, 0);
    assert(transport_recovery_retire(conn, sub->sub_id, gslot->group_id,
                                     object_id));
    assert(gslot->pending.mask == (1U << (3U - object_id)));
    assert(window->active && window->missing.mask == gslot->pending.mask);
    assert(receiver->stats.ep.stream_egress_frames == frames);
    assert(receiver->stats.ep.recovery_checkpoint_acks_sent == checkpoint_acks);
    assert(f->endpoint[1].lost == 1);
  }
  assert(transport_recovery_was_retired(gap, 1) &&
         !transport_recovery_was_delivered(gap, 1));
  assert(transport_recovery_was_delivered(gap, 2) &&
         !transport_recovery_was_retired(gap, 2));
  transport_gap_window_clear(gap, 0);
  gslot->pending_base = pending_base;
  gslot->pending.mask = 0;
  destroy(f);
}

static void uncached_retirement_bounds(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  transport_conn_t *sender = f->endpoint[0].base.conn;
  transport_conn_t *receiver = f->endpoint[1].base.conn;
  track_subscription_t *send_sub =
      transport_subscriptions_find(&sender->send_subscriptions, &f->track);
  track_subscription_t *receive_sub =
      transport_subscriptions_find(&receiver->receive_subscriptions, &f->track);
  assert(send_sub && receive_sub &&
         f->host[0].transport->sent_cache.count == 0);
  /* Model an expired, never transmitted object after a join baseline. Only
   * the outstanding checkpoint interval authorizes a cache-miss retirement. */
  transport_checkpoint_ack_state_t *ack =
      transport_checkpoint_ack(sender, send_sub->sub_id);
  transport_checkpoint_ack_state_t saved = *ack;
  *ack = (transport_checkpoint_ack_state_t){.participating = true,
                                            .sent_initialized = true,
                                            .sent_group_id = 0,
                                            .sent_object_id = 2,
                                            .acked_initialized = true,
                                            .acked_group_id = 0,
                                            .acked_object_id = 1};
  const uint64_t groups[] = {0, 0, 1, 0};
  const uint64_t objects[] = {1, 3, 2, 2};
  for (size_t i = 0; i < 4; i++) {
    assert(transport_recovery_send_nack(receiver, receive_sub->sub_id,
                                        groups[i], objects[i], NULL, 0, true));
    advance(f, 100);
    assert(f->endpoint[1].lost == (i == 3 ? 1U : 0U));
  }
  transport_object_gap_state_t *gap =
      transport_object_gap(receiver, receive_sub->sub_id);
  assert(!transport_recovery_was_retired(gap, 1) &&
         transport_recovery_was_retired(gap, 2) &&
         !transport_recovery_was_retired(gap, 3));
  *ack = saved;
  destroy(f);
}

static void legacy_assembler_retry(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  transport_t *receiver = f->host[1].transport;
  transport_conn_t *conn = f->endpoint[1].base.conn;
  track_subscription_t *sub =
      transport_subscriptions_find(&conn->receive_subscriptions, &f->track);
  receiver->fec_assembler_timeout_ms = 5;
  uint8_t datagram[QLINQ_WIRE_FEC_HEADER_SIZE + 8] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = sub->sub_id,
                                    .total_symbols = 2,
                                    .data_symbols = 2,
                                    .symbol_size = 8,
                                    .original_size = 16};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                  &header) == QLINQ_WIRE_OK);
  receiver->receive_datagram.cb(&receiver->receive_datagram, conn->quic,
                                ptls_iovec_init(datagram, hlen + 8));
  assert(transport_find_assembler(conn, sub->sub_id, 0, 0));
  advance(f, 6);
  assert(!transport_find_assembler(conn, sub->sub_id, 0, 0));
  assert(!transport_recovery_was_retired(
      transport_object_gap(conn, sub->sub_id), 0));
  assert(send_record(f, 0, 512));
  flush(f);
  await_records(f, 1, f->net.now_ns + 100 * MS);
  assert(f->endpoint[1].received == 1 && f->endpoint[1].lost == 1);
  destroy(f);
}

static void checkpoint_window_pressure(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  qlinq_repair_policy_t disabled = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = false};
  assert(transport_set_repair_policy(f->host[0].transport, &disabled));
  f->host[1].blocked =
      true; /* Delay checkpoint ACKs for an entire window table. */
  for (unsigned i = 0; i <= TRANSPORT_RECOVERY_MAX_WINDOWS; i++) {
    f->seen[0] = f->attempted[0] = false;
    assert(send_record(f, 0, 512));
    bool flushed = transport_publish_flush(f->host[0].transport);
    assert(flushed == (i < TRANSPORT_RECOVERY_MAX_WINDOWS));
    await_records(f, i + 1U, f->net.now_ns + 100 * MS);
    assert(f->endpoint[1].received == i + 1U);
  }
  transport_conn_t *sender = f->endpoint[0].base.conn;
  track_subscription_t *sub =
      transport_subscriptions_find(&sender->send_subscriptions, &f->track);
  assert(transport_checkpoint_ack(sender, sub->sub_id)->pending_window_count ==
         TRANSPORT_RECOVERY_MAX_WINDOWS);
  f->host[1].blocked = false;
  advance(f, 1000);
  assert(transport_publish_flush(f->host[0].transport));
  advance(f, 100);
  assert(f->host[0].transport->sent_cache.count == 0 && !f->endpoint[1].lost);
  destroy(f);
}

static void beyond_history_and_group_advance(void) {
  latency_fixture_t *f = create(MOQ_TRACK_FLAG_FEC_RATELESS, false, false);
  transport_t *receiver = f->host[1].transport;
  transport_conn_t *conn = f->endpoint[1].base.conn;
  track_subscription_t *sub =
      transport_subscriptions_find(&conn->receive_subscriptions, &f->track);
  assert(sub);
  transport_object_gap_state_t *gap = transport_object_gap(conn, sub->sub_id);
  transport_group_gap_slot_t *gslot = transport_gap_active_slot(gap);
  /* model an unacknowledged recovery window whose missing object falls beyond
   * the 4096-object sliding bitmap while later objects advance
   * largest_delivered */
  gslot->active = true;
  gslot->group_id = 0;
  gslot->seen_initialized = true;
  gslot->last_seen = QLINQ_RECOVERY_HISTORY_OBJECTS + 10U;
  gslot->delivered.initialized = true;
  gslot->delivered.largest = QLINQ_RECOVERY_HISTORY_OBJECTS + 10U;
  gslot->delivered.mask[0] = 1U;
  gap->checkpoint_initialized = true;
  gap->last_checkpoint_object_id = 31;
  const size_t slot = QLINQ_RECOVERY_MAX_WINDOWS - 1;
  gap->recovery_windows[slot] = (transport_recovery_window_t){
      .group_id = 0,
      .first_object_id = 0,
      .final_object_id = 31,
      .missing.mask = 1U,
      .created_at_ms = transport_now_ms(receiver)};
  transport_gap_window_set_active(gap, slot);
  assert(!transport_recovery_was_delivered(gap, 0));
  assert(!transport_recovery_was_retired(gap, 0));
  assert(!transport_recovery_is_terminal(gap, 0, 0));

  /* late repair datagram for object 0 must be accepted and complete window 0 */
  uint8_t record_buf[10] = {0, 8, 0, 0, 0, 0, 4, 21, 38, 55};
  f->attempted[0] = true;
  f->size[0] = 8;
  for (size_t i = 4; i < 8; i++)
    record_buf[2 + i] = (uint8_t)i;
  uint8_t datagram[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(record_buf)] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = sub->sub_id,
                                    .group_id = 0,
                                    .object_id = 0,
                                    .total_symbols = 1,
                                    .data_symbols = 1,
                                    .symbol_size = sizeof(record_buf),
                                    .original_size = sizeof(record_buf)};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                  &header) == QLINQ_WIRE_OK);
  memcpy(datagram + hlen, record_buf, sizeof(record_buf));
  receiver->receive_datagram.cb(
      &receiver->receive_datagram, conn->quic,
      ptls_iovec_init(datagram, hlen + sizeof(record_buf)));
  assert(f->seen[0] && !transport_gap_has_active_windows(gap));
  assert(receiver->stats.ep.recovery_checkpoint_acks_sent == 1);
  /* once cumulatively ACKed, ancient duplicates before watermark are dropped */
  assert(transport_recovery_is_terminal(gap, 0, 0));

  /* advancing group_id must not mistake new group object 0 for old group */
  f->seen[0] = false;
  header.group_id = 1;
  header.object_id = 0;
  assert(!transport_recovery_is_terminal(gap, 1, 0));
  hlen = qlinq_wire_fec_header_size(&header);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                  &header) == QLINQ_WIRE_OK);
  memcpy(datagram + hlen, record_buf, sizeof(record_buf));
  receiver->receive_datagram.cb(
      &receiver->receive_datagram, conn->quic,
      ptls_iovec_init(datagram, hlen + sizeof(record_buf)));
  assert(f->seen[0] && transport_gap_active_slot(gap)->group_id == 1 &&
         transport_gap_active_slot(gap)->delivered.largest == 0);
  destroy(f);
}

int main(void) {
  qlinq_repair_policy_t disabled = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = false};
  qlinq_repair_policy_t expiry = {.present = QLINQ_REPAIR_MAX_AGE,
                                  .max_object_age_ms = 10};
  qlinq_repair_policy_t exhausted = {.present = QLINQ_REPAIR_MAX_EXTRA,
                                     .max_extra_percent = 0};
  for (unsigned sides = 1; sides <= 3; sides++) {
    policy_retirement(disabled, sides, false);
    policy_retirement(expiry, sides, false);
  }
  policy_retirement(exhausted, 1, false);
  policy_retirement(disabled, 2, true);
  retired_gap_reobservation(false);
  retired_gap_reobservation(true);
  uncached_retirement_bounds();
  legacy_assembler_retry();
  checkpoint_window_pressure();
  beyond_history_and_group_advance();
  tail(0, false, false, 1);
  tail(MOQ_TRACK_FLAG_RELIABLE, false, false, 1);
  tail(MOQ_TRACK_FLAG_FEC_RATELESS, false, true, 1);
  tail(0, true, false, 1);
  tail(MOQ_TRACK_FLAG_RELIABLE, true, false, 1);
  tail(MOQ_TRACK_FLAG_FEC_RATELESS, true, false, 1);
  tail(MOQ_TRACK_FLAG_RELIABLE, true, false, 5);
  tail(MOQ_TRACK_FLAG_FEC_RATELESS, true, false, 5);
  tail(MOQ_TRACK_FLAG_RELIABLE, true, false, 25);
  tail(MOQ_TRACK_FLAG_FEC_RATELESS, true, false, 25);
  sole_path_pto_recovery();
  blocked_output();
  fixed_repair();
  reconnect();
  for (uint32_t seed = 1; seed <= 3; seed++) {
    burst(MOQ_TRACK_FLAG_RELIABLE, seed, seed == 3);
    burst(MOQ_TRACK_FLAG_FEC_RATELESS, seed, seed == 3);
  }
  puts("===RECOVERY LATENCY OK===");
}
