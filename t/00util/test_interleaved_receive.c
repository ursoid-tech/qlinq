#include "fec.h"
#include "transport_fixture.h"
#include "transport_recovery.h"
#include "transport_subscriptions.h"
#include "transport_wire.h"

#include <stdio.h>
#include <stdlib.h>

static bool fail_receive_allocation;
static size_t receive_allocation_attempts;

/* Only this test's protocol object redirects calloc. Other transport and
 * dependency allocations retain their normal behavior. */
void *test_receive_calloc(size_t count, size_t size) {
  if (count == 1 && size == sizeof(transport_receive_state_t)) {
    receive_allocation_attempts++;
    if (fail_receive_allocation)
      return NULL;
  }
  return calloc(count, size);
}

static void count_record(void *data, const transport_event_t *event) {
  if (event->type == TRANSPORT_EVENT_OBJECT)
    ++*(unsigned *)data;
}

static void receive_symbol(transport_conn_t *conn, uint64_t sub_id, uint64_t id,
                           uint16_t index, uint16_t symbols) {
  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 3] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = sub_id,
                                    .object_id = id,
                                    .symbol_index = index,
                                    .total_symbols = symbols,
                                    .data_symbols = symbols,
                                    .symbol_size = 3,
                                    .original_size = 3U * symbols};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  (void)qlinq_wire_encode_fec_header(packet, sizeof(packet), &header);
  if (index == 0) {
    uint8_t prefix[3] = {0, (uint8_t)(3U * symbols - 2U), 'a'};
    memcpy(packet + hlen, prefix, 3);
  } else {
    memcpy(packet + hlen, "abc", 3);
  }
  conn->transport->receive_datagram.cb(&conn->transport->receive_datagram,
                                       conn->quic,
                                       ptls_iovec_init(packet, hlen + 3));
}

static int check_lazy_receive_state(void) {
  unsigned records = 0;
  transport_config_t config =
      transport_test_loopback_config(false, 19867, count_record, &records);
  transport_t *t = transport_create(&config);
  if (!t)
    return 1;
  int failed = 0;
#define REQUIRE(test)                                                          \
  do {                                                                         \
    if (!(test)) {                                                             \
      fprintf(stderr, "lazy receive line %d: %s\n", __LINE__, #test);          \
      failed = 1;                                                              \
      goto cleanup;                                                            \
    }                                                                          \
  } while (0)
  transport_conn_t *conn = t->client_conn;
  REQUIRE(conn && !conn->receive);
  transport_tick(t);
  REQUIRE(!conn->receive && !transport_find_assembler(conn, 8, 0, 0) &&
          transport_next_assembler(conn, 0) == TRANSPORT_HARD_MAX_ASSEMBLERS);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "lazy"};
  REQUIRE(transport_subscriptions_add(&conn->receive_subscriptions, track.type,
                                      track.flags, track.name, 8));
  conn->negotiated_limits = t->limits;
  conn->negotiated_limits.max_fec_record_bytes = 1024;
  receive_symbol(conn, 8, 0, 0, 2); /* unauthenticated */
  REQUIRE(!conn->receive);
  conn->authenticated = conn->protocol_ready = true;
  receive_symbol(conn, 9, 0, 0, 2); /* unknown alias */
  REQUIRE(!conn->receive);

  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 3] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = 8,
                                    .total_symbols = 2,
                                    .data_symbols = 2,
                                    .symbol_size = 3,
                                    .original_size = 6};
  size_t hlen = qlinq_wire_fec_header_size(&header);
  REQUIRE(hlen > 0 && qlinq_wire_encode_fec_header(packet, sizeof(packet),
                                                   &header) == QLINQ_WIRE_OK);
  uint64_t malformed_before = t->stats.ep.malformed_datagrams;
  transport_protocol_receive_datagram(conn, ptls_iovec_init(packet, 1), false,
                                      0);
  transport_protocol_receive_datagram(conn, ptls_iovec_init(packet, hlen + 2U),
                                      false, 0);
  conn->negotiated_limits.max_fec_record_bytes = 5;
  transport_protocol_receive_datagram(conn, ptls_iovec_init(packet, hlen + 3U),
                                      false, 0);
  REQUIRE(!conn->receive &&
          t->stats.ep.malformed_datagrams == malformed_before + 3U);
  conn->negotiated_limits.max_fec_record_bytes = 1024;

  transport_object_gap_state_t *gap = transport_object_gap(conn, 8);
  REQUIRE(gap && !transport_gap_active_slot(gap)->seen_initialized);
  uint64_t refusals_before = t->stats.ep.resource_limit_errors;
  size_t attempts_before = receive_allocation_attempts;
  fail_receive_allocation = true;
  receive_symbol(conn, 8, 0, 0, 2);
  fail_receive_allocation = false;
  REQUIRE(!conn->receive &&
          receive_allocation_attempts == attempts_before + 1U &&
          t->stats.ep.resource_limit_errors == refusals_before + 1U &&
          !transport_gap_active_slot(gap)->seen_initialized && !records &&
          !t->assembler_memory_bytes && !t->assembler_pool_bytes);

  receive_symbol(conn, 8, 0, 0, 2); /* retry the same valid symbol */
  transport_receive_state_t *receive = conn->receive;
  frame_assembler_t *assembler = transport_find_assembler(conn, 8, 0, 0);
  REQUIRE(receive && assembler && assembler->received_count == 1 &&
          receive->assembler_count == 1 && t->assembler_memory_bytes > 0 &&
          receive_allocation_attempts == attempts_before + 2U);
  receive_symbol(conn, 8, 0, 0, 2);
  REQUIRE(conn->receive == receive && assembler->received_count == 1);
  receive_symbol(conn, 8, 0, 1, 2);
  REQUIRE(records == 1 && t->stats.ep.fec_objects_recovered == 1 &&
          !receive->assembler_count && !t->assembler_memory_bytes);
  uint64_t duplicates_before = t->stats.fec_duplicate_objects_suppressed;
  receive_symbol(conn, 8, 0, 1, 2);
  REQUIRE(conn->receive == receive && records == 1 &&
          t->stats.ep.fec_objects_recovered == 1 &&
          t->stats.fec_duplicate_objects_suppressed == duplicates_before + 1U &&
          receive_allocation_attempts == attempts_before + 2U);

  receive_symbol(conn, 8, 1, 0, 2);
  REQUIRE(conn->receive == receive && receive->assembler_count == 1 &&
          t->assembler_memory_bytes > 0 &&
          receive_allocation_attempts == attempts_before + 2U);
  REQUIRE(transport_unsubscribe(t, track));
  REQUIRE(conn->receive == receive && !receive->assembler_count &&
          !t->assembler_memory_bytes);
cleanup:
  fail_receive_allocation = false;
  transport_destroy(t);
#undef REQUIRE
  return failed;
}

/* A slowly arriving image must survive arbitrarily many completed small
 * records while other assembler slots are empty. Exercise the wire receiver,
 * not a model of the cache replacement algorithm. */
static int check_interleaved_records(void) {
  unsigned records = 0;
  transport_config_t config = {
      .ep.bind_addresses = {"127.0.0.1"},
      .ep.bind_address_count = 1,
      .ep.remote_addresses = {"127.0.0.1"},
      .ep.remote_address_count = 1,
      .ep.port = 19867,
      .ep.security.allow_insecure_peer = true,
      .callback = count_record,
      .user_data = &records,
      .ep.limits = {.max_active_receive_objects_per_peer = 8,
                    .max_receive_memory_bytes = 1024 * 1024}};
  transport_t *t = transport_create(&config);
  if (!t)
    return 1;
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = true;
  conn->negotiated_limits.max_fec_record_bytes = 1024;
  int failed =
      !transport_subscriptions_init(&conn->receive_subscriptions, 2) ||
      !transport_subscriptions_add(&conn->receive_subscriptions, MOQ_TRACK_DATA,
                                   MOQ_TRACK_FLAG_FEC_RATELESS, "image", 8) ||
      !transport_subscriptions_add(&conn->receive_subscriptions, MOQ_TRACK_DATA,
                                   MOQ_TRACK_FLAG_FEC_RATELESS, "chat", 9);
  if (!failed) {
    receive_symbol(conn, 8, 0, 0, 2);
    for (unsigned i = 0; i < 24; i++)
      receive_symbol(conn, 9, i, 0, 1);
    receive_symbol(conn, 8, 0, 1, 2);
    failed = records != 25 || t->stats.ep.fec_objects_lost != 0 ||
             t->stats.ep.fec_objects_recovered != 25 ||
             t->stats.ep.fec_objects_decoded != 0;
    /* Repeated source symbols must not count another completion or decode. */
    receive_symbol(conn, 8, 0, 1, 2);
    failed |= records != 25 || t->stats.ep.fec_objects_recovered != 25 ||
              t->stats.ep.fec_objects_decoded != 0;
    /* Exhausting every live slot still enforces the bounded receive policy. */
    for (unsigned i = 1; i <= 9; i++)
      receive_symbol(conn, 8, i, 0, 2);
    failed |= t->stats.ep.fec_objects_lost != 1 ||
              t->stats.ep.fec_objects_recovered != 25 ||
              t->stats.ep.fec_objects_decoded != 0;
  }
  transport_destroy(t);
  return failed;
}

/* A full window can contain stalled objects alongside an older object still
 * making progress. Evict the stalled object, even when the ring cursor points
 * at the progressing one. Drive actual datagrams through the wire receiver. */
static int check_stalled_object_eviction(void) {
  unsigned records = 0;
  transport_config_t config = {
      .ep.bind_addresses = {"127.0.0.1"},
      .ep.bind_address_count = 1,
      .ep.remote_addresses = {"127.0.0.1"},
      .ep.remote_address_count = 1,
      .ep.port = 19867,
      .ep.security.allow_insecure_peer = true,
      .callback = count_record,
      .user_data = &records,
      .ep.limits = {.max_active_receive_objects_per_peer = 2}};
  transport_t *t = transport_create(&config);
  if (!t)
    return 1;
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = true;
  conn->negotiated_limits.max_fec_record_bytes = 1024;
  if (!transport_subscriptions_add(&conn->receive_subscriptions,
                                   MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                                   "eviction", 8)) {
    transport_destroy(t);
    return 1;
  }
  receive_symbol(conn, 8, 0, 0, 3);
  receive_symbol(conn, 8, 1, 0, 3);
  receive_symbol(conn, 8, 0, 1, 3);
  frame_assembler_t *progressing = NULL, *stalled = NULL;
  for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++) {
    frame_assembler_t *slot = &conn->receive->assemblers[i];
    if (slot->total_symbols && slot->track_id == 8 && slot->group_id == 0) {
      if (slot->object_id == 0)
        progressing = slot;
      else if (slot->object_id == 1)
        stalled = slot;
    }
  }
  if (!progressing || !stalled)
    abort();
  int64_t now = transport_get_time_ms();
  progressing->first_symbol_time_ms = now - 200;
  progressing->last_activity_time_ms = now - 1;
  stalled->first_symbol_time_ms = stalled->last_activity_time_ms = now - 100;
  /* A repeated symbol is not progress and must not refresh its eviction age. */
  receive_symbol(conn, 8, 1, 0, 3);
  receive_symbol(conn, 8, 2, 0, 1);
  receive_symbol(conn, 8, 0, 2, 3);
  int failed = records != 2 || t->stats.ep.fec_objects_lost != 1 ||
               conn->receive->assemblers[0].total_symbols != 0 ||
               conn->receive->assemblers[1].total_symbols != 0 ||
               t->assembler_memory_bytes != 0;
  if (!failed) {
    /* trickle symbols must not keep an incomplete object pinned forever */
    receive_symbol(conn, 8, 9, 0, 4);
    frame_assembler_t *trickle = transport_find_assembler(conn, 8, 0, 9);
    if (!trickle)
      abort();
    int64_t max_age = (int64_t)t->fec_assembler_timeout_ms *
                      (int64_t)QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR;
    trickle->first_symbol_time_ms = now - max_age;
    trickle->last_activity_time_ms = now - 1;
    failed = transport_recovery_deadline(conn) != now ||
             (transport_recovery_tick(t, now),
              t->stats.ep.fec_objects_lost != 2 ||
                  transport_find_assembler(conn, 8, 0, 9) != NULL ||
                  t->assembler_memory_bytes != 0);
  }
  if (failed)
    fputs("stalled-object eviction discarded progressing data\n", stderr);
  transport_destroy(t);
  return failed;
}

typedef struct {
  uint8_t expected[4 * 64];
  unsigned records;
  bool corrupted;
} recovered_record_t;

static void check_recovered_record(void *data, const transport_event_t *event) {
  recovered_record_t *record = data;
  if (event->type != TRANSPORT_EVENT_OBJECT)
    return;
  record->records++;
  bool grouped = event->track_id.type == MOQ_TRACK_DATA;
  size_t exp_sz =
      grouped ? sizeof(record->expected) - 2U : sizeof(record->expected);
  const uint8_t *exp_ptr = grouped ? record->expected + 2U : record->expected;
  if (event->object.size != exp_sz ||
      memcmp(event->object.data, exp_ptr, exp_sz) != 0)
    record->corrupted = true;
}

/* Exercise the wire receiver with a missing source symbol. Receiving every
 * source symbol bypasses fec_decode and cannot detect a codec mismatch. */
static int check_fec_loss_recovery(void) {
  recovered_record_t record = {0};
  transport_config_t config = {.ep.bind_addresses = {"127.0.0.1"},
                               .ep.bind_address_count = 1,
                               .ep.remote_addresses = {"127.0.0.1"},
                               .ep.remote_address_count = 1,
                               .ep.port = 19867,
                               .ep.security.allow_insecure_peer = true,
                               .callback = check_recovered_record,
                               .user_data = &record};
  transport_t *t = transport_create(&config);
  if (!t)
    return 1;
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = true;
  conn->negotiated_limits.max_fec_record_bytes = sizeof(record.expected);
  const moq_track_type_t types[] = {MOQ_TRACK_VIDEO, MOQ_TRACK_AUDIO,
                                    MOQ_TRACK_INPUT, MOQ_TRACK_TEXT,
                                    MOQ_TRACK_DATA,  MOQ_TRACK_TELEMETRY};
  int failed = 0;
  for (unsigned mode = 0; mode < 2; mode++) {
    uint8_t flags =
        mode ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED;
    uint8_t parity[4][64];
    const uint8_t *data_blocks[4];
    uint8_t *parity_blocks[4];
    for (size_t i = 0; i < sizeof(record.expected); i++)
      record.expected[i] = (uint8_t)(i * 37U + i / 64U);
    record.expected[0] = 0;
    record.expected[1] = (uint8_t)(sizeof(record.expected) - 2U);
    for (size_t i = 0; i < 4; i++) {
      data_blocks[i] = record.expected + i * 64;
      parity_blocks[i] = parity[i];
    }
    fec_t *fec = fec_create_ex(mode ? FEC_RAPTORQ : FEC_REED_SOLOMON, 4, 4, 64);
    if (!fec || !fec_encode(fec, data_blocks, parity_blocks)) {
      fec_destroy(fec);
      failed = 1;
      break;
    }
    fec_destroy(fec);

    for (size_t type = 0; type < sizeof(types) / sizeof(types[0]); type++) {
      uint64_t completed_before = t->stats.ep.fec_objects_recovered;
      uint64_t decoded_before = t->stats.ep.fec_objects_decoded;
      record.records = 0;
      record.corrupted = false;
      if (!transport_subscriptions_add(&conn->receive_subscriptions,
                                       types[type], flags, "loss", 8)) {
        failed = 1;
        break;
      }
      /* Drop symbol zero, then feed the other source symbols and enough
       * repair equations for RaptorQ even if its first solve is singular. */
      for (uint16_t index = 1; index < 8 && record.records == 0; index++) {
        uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 64];
        qlinq_wire_fec_header_t header = {.sub_id = 8,
                                          .object_id = mode * 16U + type,
                                          .symbol_index = index,
                                          .total_symbols = 8,
                                          .data_symbols = 4,
                                          .symbol_size = 64,
                                          .original_size =
                                              sizeof(record.expected)};
        size_t hlen = qlinq_wire_fec_header_size(&header);
        if (hlen == 0 ||
            qlinq_wire_encode_fec_header(packet, sizeof(packet), &header) !=
                QLINQ_WIRE_OK) {
          failed = 1;
          break;
        }
        memcpy(packet + hlen,
               index < 4 ? data_blocks[index] : parity_blocks[index - 4], 64);
        t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                               ptls_iovec_init(packet, hlen + 64));
        if (record.records != 0) {
          /* Replay the completing symbol to check duplicate suppression does
           * not inflate either successful-completion counter. */
          t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                                 ptls_iovec_init(packet, hlen + 64));
        }
      }
      if (record.records != 1 || record.corrupted ||
          t->stats.ep.fec_objects_recovered != completed_before + 1 ||
          t->stats.ep.fec_objects_decoded != decoded_before + 1) {
        fprintf(stderr,
                "FEC receive failed: type=%d rateless=%u records=%u "
                "corrupted=%d\n",
                types[type], mode, record.records, record.corrupted);
        failed = 1;
      }
      transport_subscriptions_remove(&conn->receive_subscriptions, types[type],
                                     "loss");
    }
  }
  transport_destroy(t);
  return failed;
}

typedef struct {
  transport_t *transport;
  unsigned records, losses;
  bool resubscribe, unsubscribe;
} callback_state_t;

static void mutate_subscription(void *data, const transport_event_t *event) {
  callback_state_t *state = data;
  if (event->type == TRANSPORT_EVENT_OBJECT)
    state->records++;
  if (event->type != TRANSPORT_EVENT_OBJECT_LOST)
    return;
  state->losses++;
  if (state->unsubscribe) {
    if (!transport_unsubscribe(state->transport, event->track_id))
      abort();
    if (state->resubscribe &&
        !transport_subscribe(state->transport, event->track_id))
      abort();
  }
}

static int check_callback_and_completion_lifetimes(void) {
  for (unsigned mode = 0; mode < 6; mode++) {
    callback_state_t state = {.unsubscribe = mode < 2 || mode >= 4,
                              .resubscribe = mode == 1 || mode == 5};
    transport_config_t config = {
        .ep.bind_addresses = {"127.0.0.1"},
        .ep.bind_address_count = 1,
        .ep.remote_addresses = {"127.0.0.1"},
        .ep.remote_address_count = 1,
        .ep.port = 19867,
        .ep.security.allow_insecure_peer = true,
        .callback = mutate_subscription,
        .user_data = &state,
        .ep.limits = {.max_active_receive_objects_per_peer = 1}};
    state.transport = transport_create(&config);
    if (!state.transport)
      return 1;
    transport_t *t = state.transport;
    transport_conn_t *conn = t->client_conn;
    conn->authenticated = conn->protocol_ready = true;
    conn->negotiated_limits = t->limits;
    conn->negotiated_limits.max_fec_record_bytes = 1024;
    moq_track_id_t track = {
        .type = mode < 2 || mode >= 4 ? MOQ_TRACK_DATA : MOQ_TRACK_VIDEO,
        .flags = mode < 2 || mode >= 4 ? MOQ_TRACK_FLAG_FEC_RATELESS
                                       : MOQ_TRACK_FLAG_FEC_ENABLED,
        .name = "lifetime"};
    if (!transport_subscribe(t, track))
      abort();
    uint64_t initial_id = 0;
    if (transport_subscriptions_find_id(&conn->receive_subscriptions, &track,
                                        &initial_id) != 0)
      abort();
    if (mode >= 4) {
      receive_symbol(conn, initial_id, 0, 0, 2);
      conn->receive->assemblers[0].last_activity_time_ms =
          transport_get_time_ms() - 10000;
      transport_tick(t);
      if (state.losses != 1 || state.records != 0 ||
          t->assembler_memory_bytes != 0)
        abort();
      if (mode == 5) {
        uint64_t active_id = 0;
        if (transport_subscriptions_find_id(&conn->receive_subscriptions,
                                            &track, &active_id) != 0 ||
            active_id == initial_id)
          abort();
        receive_symbol(conn, initial_id, 1, 0, 1);
        receive_symbol(conn, active_id, 1, 0, 1);
        if (state.records != 1)
          abort();
      }
    } else if (mode < 2) {
      receive_symbol(conn, initial_id, 0, 0, 2);
      receive_symbol(conn, initial_id, 1, 0,
                     1); /* evicts while holding incoming state */
      if (state.records != 0 || state.losses != 1)
        abort();
      if (mode == 1) {
        uint64_t active_id = 0;
        if (transport_subscriptions_find_id(&conn->receive_subscriptions,
                                            &track, &active_id) != 0 ||
            active_id == initial_id)
          abort();
        receive_symbol(conn, initial_id, 1, 0, 1);
        receive_symbol(conn, active_id, 1, 0, 1);
        if (state.records != 1)
          abort();
      }
    } else {
      /* The receiver must ignore late parity even when it could independently
       * reconstruct the object. Feed actual encoder output. */
      uint8_t parity[3];
      const uint8_t *data_blocks[2] = {(const uint8_t *)"abc",
                                       (const uint8_t *)"abc"};
      uint8_t *parity_blocks[1] = {parity};
      unsigned sources = mode == 2 ? 1 : 2;
      fec_t *fec = fec_create_ex(FEC_REED_SOLOMON, sources, 1, 3);
      if (!fec || !fec_encode(fec, data_blocks, parity_blocks))
        abort();
      fec_destroy(fec);
      for (uint16_t index = 0; index <= sources; index++) {
        uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 3];
        qlinq_wire_fec_header_t header = {.sub_id = initial_id,
                                          .group_id = 1,
                                          .object_id = 0,
                                          .symbol_index = index,
                                          .total_symbols = sources + 1,
                                          .data_symbols = sources,
                                          .symbol_size = 3,
                                          .original_size = 3 * sources};
        size_t hlen = qlinq_wire_fec_header_size(&header);
        if (hlen == 0 || qlinq_wire_encode_fec_header(packet, sizeof(packet),
                                                      &header) != QLINQ_WIRE_OK)
          abort();
        memcpy(packet + hlen, index < sources ? data_blocks[index] : parity, 3);
        t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                               ptls_iovec_init(packet, hlen + 3));
      }
      if (state.records != 1 || conn->receive->assemblers[0].total_symbols != 0)
        abort();
      /* Equal object IDs in different groups and new subscriptions are new
       * objects. Completion history must not leak across either boundary. */
      receive_symbol(conn, initial_id, 0, 0, 1);
      uint64_t active_id = 0;
      if (state.records != 2 || !transport_unsubscribe(t, track) ||
          !transport_subscribe(t, track) ||
          transport_subscriptions_find_id(&conn->receive_subscriptions, &track,
                                          &active_id) != 0)
        abort();
      receive_symbol(conn, active_id, 0, 0, 1);
      if (state.records != 3)
        abort();
      /* Also verify same-id generation isolation on explicit re-registration */
      transport_subscriptions_remove(&conn->receive_subscriptions, track.type,
                                     track.name);
      if (!transport_subscriptions_add(&conn->receive_subscriptions, track.type,
                                       track.flags, track.name, initial_id))
        abort();
      receive_symbol(conn, initial_id, 0, 0, 1);
      if (state.records != 4)
        abort();
      transport_tick(t);
      if (state.losses != 0)
        abort();
    }
    transport_destroy(t);
  }
  return 0;
}

int main(void) {
  if (check_lazy_receive_state())
    return 1;
  if (check_stalled_object_eviction())
    return 1;
  if (check_callback_and_completion_lifetimes() || check_fec_loss_recovery())
    return 1;
  if (check_interleaved_records()) {
    fputs("interleaved receive regression failed\n", stderr);
    return 1;
  }
  puts("===INTERLEAVED RECEIVE OK===");
  return 0;
}
