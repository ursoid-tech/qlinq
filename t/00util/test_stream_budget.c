#include "moq_lite_wire.h"
#include "quicly/streambuf.h"
#include "transport_fixture.h"
#include "transport_recovery.h"
#include "transport_stream.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(test)                                                            \
  do {                                                                         \
    if (!(test)) {                                                             \
      fprintf(stderr, "stream budget line %d: %s\n", __LINE__, #test);         \
      failed = 1;                                                              \
      goto cleanup;                                                            \
    }                                                                          \
  } while (0)

static transport_t *fixture(void) {
  transport_config_t config = transport_test_loopback_config(
      false, 19869, transport_test_ignore_event, NULL);
  return transport_create(&config);
}

/* establish real application keys, then stop socket service while inspecting */
static transport_t *repair_fixture(transport_t **server) {
  transport_config_t config = transport_test_loopback_config(
      true, 19869, transport_test_ignore_event, NULL);
  *server = transport_create(&config);
  if (!*server)
    return NULL;
  transport_t *client = fixture();
  if (!client)
    return NULL;
  for (size_t i = 0; i < 2000; i++) {
    transport_test_tick_pair(client, *server, 0);
    transport_conn_t *conn = client->client_conn;
    if (conn && conn->hello_received &&
        quicly_get_datagram_payload_limit(conn->quic, 0) >=
            QLINQ_WIRE_FEC_HEADER_SIZE + 1024)
      return client;
    usleep(1000);
  }
  transport_destroy(client);
  return NULL;
}

/* Invoke the actual QUIC stream destruction callbacks while the transport's
 * accounting still exists. Release synthetic receive state as well. */
static bool dispose(transport_t *t) {
  if (!t)
    return false;
  bool control_released = true;
  transport_conn_t *conn = t->client_conn;
  if (conn) {
    quicly_free(conn->quic);
    control_released = conn->stream == NULL && conn->control_streams == NULL;
    transport_subscriptions_destroy(&conn->send_subscriptions);
    transport_subscriptions_destroy(&conn->receive_subscriptions);
    if (conn->receive) {
      for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++)
        transport_release_assembler(t, &conn->receive->assemblers[i]);
      free(conn->receive);
    }
    free(conn);
    t->client_conn = NULL;
  }
  bool released = t->stats.ep.stream_egress_bytes == 0 &&
                  t->stats.ep.stream_egress_frames == 0 &&
                  t->stats.ep.stream_egress_vector_capacity == 0;
  transport_destroy(t);
  return released && control_released;
}

static bool acknowledge(quicly_stream_t *stream, size_t bytes) {
  uint64_t first = stream->sendstate.acked.ranges[0].end;
  quicly_sendstate_sent_t sent = {.start = first, .end = first + bytes};
  if (stream->sendstate.size_inflight < sent.end)
    stream->sendstate.size_inflight = sent.end;
  size_t shift = 0;
  if (quicly_sendstate_acked(&stream->sendstate, &sent, &shift) != 0 ||
      shift != bytes)
    return false;
  stream->callbacks->on_send_shift(stream, shift);
  return true;
}

static bool emission_matches(quicly_stream_t *stream, size_t off, size_t size) {
  uint8_t expected[1536], actual[1536];
  if (size > sizeof(actual))
    return false;
  memset(expected, 0xa5, sizeof(expected));
  memset(actual, 0xa5, sizeof(actual));
  size_t expected_size = size, actual_size = size;
  int expected_all = -1, actual_all = -1;
  quicly_streambuf_egress_emit(stream, off, expected, &expected_size,
                               &expected_all);
  stream->callbacks->on_send_emit(stream, off, actual, &actual_size,
                                  &actual_all);
  return expected_size == actual_size && expected_all == actual_all &&
         memcmp(expected, actual, sizeof(actual)) == 0;
}

static bool replay_emissions(quicly_stream_t *stream) {
  quicly_sendbuf_t *sb =
      &((transport_stream_ctx_t *)stream->data)->streambuf.egress;
  size_t remaining = sb->bytes_written - stream->sendstate.acked.ranges[0].end;
  for (size_t off = 0; off < remaining; off += 733)
    if (!emission_matches(stream, off, 1536))
      return false;
  /* Retransmit backwards after the forward pass, revisit newer bytes, and
   * check both exact exhaustion and a zero-capacity request. */
  return emission_matches(stream, 0, 1536) &&
         emission_matches(stream, remaining / 2, 1) &&
         emission_matches(stream, remaining / 3, 1200) &&
         emission_matches(stream, remaining ? remaining - 1 : 0, 1) &&
         emission_matches(stream, remaining, 1536) &&
         emission_matches(stream, remaining, 0);
}

static bool write_app_bytes(quicly_stream_t *stream, const void *data,
                            size_t size, size_t *wire_len_out) {
  moq_object_t obj = {.data = data, .size = size};
  size_t framing = 0;
  if (!transport_stream_write_object_frame(stream, 1, &obj, &framing))
    return false;
  if (wire_len_out)
    *wire_len_out = framing + size;
  return true;
}

static bool append_emission_frames(quicly_stream_t *stream, size_t count) {
  uint8_t payload[4096];
  for (size_t i = 0; i < count; i++) {
    size_t size = 1 + i * 997 % sizeof(payload);
    for (size_t j = 0; j < size; j++)
      payload[j] = (uint8_t)(i + j);
    if (!write_app_bytes(stream, payload, size, NULL))
      return false;
  }
  return true;
}

static int stream_emission_cursor(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  quicly_stream_t *stream = t->client_conn->stream;
  quicly_sendbuf_t *sb =
      &((transport_stream_ctx_t *)stream->data)->streambuf.egress;
  CHECK(append_emission_frames(stream, 8) && replay_emissions(stream));
  CHECK(acknowledge(stream, 1) && replay_emissions(stream));
  CHECK(acknowledge(stream, sb->vecs.entries[0].len - 1 +
                                sb->vecs.entries[1].len + 3) &&
        replay_emissions(stream));
  size_t old_capacity = sb->vecs.capacity;
  CHECK(append_emission_frames(stream, 40) &&
        sb->vecs.capacity > old_capacity && replay_emissions(stream));
  size_t remaining = sb->bytes_written - stream->sendstate.acked.ranges[0].end;
  CHECK(acknowledge(stream, remaining - 1) && replay_emissions(stream));
  CHECK(acknowledge(stream, 1) && replay_emissions(stream));
  /* ACK past a cursor near the beginning, retaining later vectors. */
  CHECK(append_emission_frames(stream, 8) && emission_matches(stream, 0, 1));
  CHECK(acknowledge(stream,
                    sb->vecs.entries[0].len + sb->vecs.entries[1].len + 1) &&
        replay_emissions(stream));
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int entry_limit_and_control_failure(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  quicly_stream_t *stream = t->client_conn->stream;
  size_t accepted = 0, first_len = 0;
  while (accepted <= TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS &&
         write_app_bytes(stream, "x", 1, accepted == 0 ? &first_len : NULL))
    accepted++;
  CHECK(accepted > 0 && accepted < TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  CHECK(quicly_get_state(stream->conn) < QUICLY_STATE_CLOSING);
  size_t retained = t->stats.ep.stream_egress_bytes;
  size_t vectors = t->stats.ep.stream_egress_vector_capacity;
  CHECK(acknowledge(stream, 1));
  CHECK(t->stats.ep.stream_egress_bytes == retained &&
        t->stats.ep.stream_egress_frames == accepted);
  CHECK(!write_app_bytes(stream, "x", 1, NULL));
  CHECK(acknowledge(stream, first_len - 1));
  CHECK(t->stats.ep.stream_egress_bytes < retained &&
        t->stats.ep.stream_egress_vector_capacity == vectors);
  CHECK(write_app_bytes(stream, "x", 1, NULL));
  size_t controls = 0;
  while (controls < TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS &&
         transport_stream_write_track_checkpoint_frame(stream, 1, 0, controls,
                                                       controls, false))
    controls++;
  CHECK(controls > 0 &&
        accepted + controls <= TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  CHECK(quicly_get_state(stream->conn) >= QUICLY_STATE_CLOSING &&
        t->stats.ep.stream_control_failures == 1 &&
        t->stats.ep.resource_limit_errors == 1);
  CHECK(QUICLY_ERROR_GET_ERROR_CODE(
            quicly_get_close_reason(stream->conn, NULL, NULL, NULL)) == 0x04);
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int byte_limits_and_recovery(void) {
  int failed = 0;
  transport_t *t = fixture();
  uint8_t *payload = malloc(TRANSPORT_MAX_RELIABLE_OBJECT_SIZE);
  CHECK(t && t->client_conn && payload);
  memset(payload, 0x5a, TRANSPORT_MAX_RELIABLE_OBJECT_SIZE);
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = true;
  conn->negotiated_limits = t->limits;
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_RELIABLE,
                          .name = "pressure"};
  CHECK(transport_subscriptions_add(&conn->send_subscriptions, track.type,
                                    track.flags, track.name, 1));
  moq_object_t object = {.track_id = track,
                         .data = payload,
                         .size = TRANSPORT_MAX_RELIABLE_OBJECT_SIZE};
  CHECK(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
  quicly_stream_t *stream =
      transport_subscriptions_find(&conn->send_subscriptions, &track)->stream;
  CHECK(stream);
  CHECK(transport_publish_ex(t, &object) == QLINQ_SEND_WOULD_BLOCK);
  CHECK(t->stats.ep.publish_blocked_stream_sendbuf == 1);
  size_t retained = t->stats.ep.stream_egress_bytes;
  CHECK(retained <= TRANSPORT_STREAM_MAX_BYTES);
  size_t frame_size =
      ((transport_stream_ctx_t *)stream->data)->streambuf.egress.bytes_written;
  CHECK(acknowledge(stream, frame_size / 2));
  CHECK(t->stats.ep.stream_egress_bytes == retained);
  CHECK(transport_publish_ex(t, &object) == QLINQ_SEND_WOULD_BLOCK);
  CHECK(t->stats.ep.publish_blocked_stream_sendbuf == 2);
  CHECK(acknowledge(stream, frame_size - frame_size / 2));
  CHECK(t->stats.ep.stream_egress_bytes == 0 &&
        t->stats.ep.stream_egress_vector_capacity == 0);
  CHECK(transport_publish_ex(t, &object) == QLINQ_SEND_SENT);
  /* Open independent streams so endpoint pressure cannot be mistaken for the
   * per-stream byte or frame limits. No socket service/ACKs occur in this part.
   */
  size_t streams = 1;
  while (streams < 32) {
    CHECK(quicly_open_stream(conn->quic, &stream, 1) == 0);
    if (!transport_stream_write_object_frame(stream, 1, &object, NULL))
      break;
    streams++;
  }
  CHECK(streams >= 8 && streams < 32);
  CHECK(t->stats.ep.stream_egress_bytes <= TRANSPORT_STREAM_ENDPOINT_MAX_BYTES);
  CHECK(quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING);
  CHECK(transport_stream_write_track_checkpoint_frame(conn->stream, 1, 0, 0, 0,
                                                      false));
cleanup:
  free(payload);
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int endpoint_vector_limit(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn);
  size_t accepted = 0;
  for (size_t n = 0; n < 32; n++) {
    quicly_stream_t *stream;
    CHECK(quicly_open_stream(t->client_conn->quic, &stream, 1) == 0);
    size_t before = accepted;
    for (size_t i = 0; i < TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS; i++) {
      if (!write_app_bytes(stream, "x", 1, NULL))
        break;
      accepted++;
    }
    if (accepted == before)
      break;
  }
  CHECK(accepted > 256 && accepted < TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  CHECK(t->stats.ep.stream_egress_bytes < 1024 * 1024 &&
        t->stats.ep.stream_egress_vector_capacity <=
            TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  CHECK(transport_stream_write_track_checkpoint_frame(t->client_conn->stream, 1,
                                                      0, 0, 0, false));
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

/* A control reserve below a power-of-two endpoint cap must not strand half
 * the available vector slots in one busy data stream. */
static int single_stream_vector_headroom(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn);
  quicly_stream_t *stream;
  CHECK(quicly_open_stream(t->client_conn->quic, &stream, 1) == 0);
  size_t accepted = 0, first_len = 0, next_len = 0;
  while (accepted < TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS &&
         write_app_bytes(stream, "x", 1,
                         accepted == 0 ? &first_len
                                       : (accepted == 1 ? &next_len : NULL)))
    accepted++;
  CHECK(accepted > 4096);
  CHECK(accepted >= 5000);
  CHECK(accepted <= TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS -
                        TRANSPORT_STREAM_ENDPOINT_CONTROL_VECTOR_RESERVE);
  CHECK(t->stats.ep.stream_egress_vector_capacity <=
        TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS -
            TRANSPORT_STREAM_ENDPOINT_CONTROL_VECTOR_RESERVE);
  CHECK(transport_stream_write_track_checkpoint_frame(t->client_conn->stream, 1,
                                                      0, 0, 0, false));
  CHECK(t->stats.ep.stream_egress_vector_capacity <=
        TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  CHECK(acknowledge(stream, first_len + (accepted - 5001) * next_len));
  CHECK(acknowledge(stream, 5000 * next_len));
  CHECK(((transport_stream_ctx_t *)stream->data)
            ->streambuf.egress.vecs.capacity == 0);
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int vector_capacity_compaction(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  quicly_stream_t *stream = t->client_conn->stream;
  size_t first_len = 0, next_len = 0;
  for (size_t i = 0; i < 129; i++)
    CHECK(write_app_bytes(stream, "x", 1,
                          i == 0 ? &first_len : (i == 1 ? &next_len : NULL)));
  CHECK(t->stats.ep.stream_egress_frames == 129 &&
        t->stats.ep.stream_egress_vector_capacity == 256);
  CHECK(acknowledge(stream, first_len + 119 * next_len));
  CHECK(t->stats.ep.stream_egress_frames == 9 &&
        t->stats.ep.stream_egress_vector_capacity == 16);
  CHECK(acknowledge(stream, 9 * next_len));
  CHECK(t->stats.ep.stream_egress_frames == 0 &&
        t->stats.ep.stream_egress_vector_capacity == 0);
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int configurable_limits(void) {
  int failed = 0;
  transport_t *t = NULL;
  qlinq_limits_t requested = {
      .max_reliable_record_bytes = 64U * 1024U,
      .max_stream_egress_bytes = 128U * 1024U + 1024U,
      .max_total_stream_egress_bytes =
          128U * 1024U + 1024U +
          TRANSPORT_STREAM_ENDPOINT_CONTROL_BYTE_RESERVE};
  qlinq_limits_t resolved;
  char error[256];
  CHECK(transport_limits_resolve(&requested, &resolved, error, sizeof(error)));
  requested.max_stream_egress_bytes--;
  CHECK(!transport_limits_resolve(&requested, &resolved, error, sizeof(error)));
  requested.max_stream_egress_bytes++;
  requested.max_total_stream_egress_bytes--;
  CHECK(!transport_limits_resolve(&requested, &resolved, error, sizeof(error)));
  requested.max_total_stream_egress_bytes++;
  transport_config_t config = transport_test_loopback_config(
      false, 19869, transport_test_ignore_event, NULL);
  config.ep.limits = requested;
  t = transport_create(&config);
  CHECK(t && t->client_conn && t->client_conn->stream);
  quicly_stream_t *stream;
  CHECK(quicly_open_stream(t->client_conn->quic, &stream, 1) == 0);
  uint8_t payload[64U * 1024U] = {0};
  size_t len1 = 0, len2 = 0;
  CHECK(write_app_bytes(stream, payload, sizeof(payload), &len1));
  CHECK(write_app_bytes(stream, payload, sizeof(payload), &len2));
  CHECK(!write_app_bytes(stream, payload, sizeof(payload), NULL));
  CHECK(t->stats.ep.stream_egress_bytes <= requested.max_stream_egress_bytes);
  CHECK(acknowledge(stream, len1 + len2));
  CHECK(t->stats.ep.stream_egress_bytes == 0);
  CHECK(write_app_bytes(stream, payload, sizeof(payload), NULL));
cleanup:
  if (t && !dispose(t))
    failed = 1;
  return failed;
}

static int unsent_bql_and_scaled_vectors(void) {
  int failed = 0;
  transport_config_t config = transport_test_loopback_config(
      false, 19869, transport_test_ignore_event, NULL);
  config.ep.limits = (qlinq_limits_t){
      .max_reliable_record_bytes = 64U * 1024U,
      .max_stream_egress_bytes = 16U * 1024U * 1024U,
      .max_total_stream_egress_bytes = 32U * 1024U * 1024U,
      .max_stream_unsent_bytes = 4096U,
  };
  transport_t *t = transport_create(&config);
  CHECK(t && t->client_conn && t->client_conn->stream);
  quicly_stream_t *stream;
  CHECK(quicly_open_stream(t->client_conn->quic, &stream, 1) == 0);
  uint8_t big[8192] = {0};
  /* Each recipient can take one large frame on its empty data stream even
   * after preflight has reserved endpoint memory for another recipient. */
  quicly_stream_t *other;
  CHECK(quicly_open_stream(t->client_conn->quic, &other, 1) == 0);
  moq_object_t big_obj = {.data = big, .size = sizeof(big)};
  size_t frame_len = transport_stream_object_frame_size(stream, 1, &big_obj);
  size_t bytes = 0, vectors = 0;
  CHECK(transport_stream_can_accept_batch(stream, frame_len, &bytes, &vectors));
  CHECK(transport_stream_can_accept_batch(other, frame_len, &bytes, &vectors));
  CHECK(write_app_bytes(stream, big, sizeof(big), NULL));
  CHECK(!write_app_bytes(stream, "x", 1, NULL));
  /* The control stream can queue a checkpoint even with its own unsent
   * backlog above the data threshold. */
  CHECK(write_app_bytes(t->client_conn->stream, big, sizeof(big), NULL));
  CHECK(transport_stream_write_track_checkpoint_frame(t->client_conn->stream, 1,
                                                      0, 0, 0, false));
  /* Emitting bytes makes space before the peer's cumulative ACK. */
  quicly_sendbuf_t *sb =
      &((transport_stream_ctx_t *)stream->data)->streambuf.egress;
  stream->sendstate.size_inflight = sb->bytes_written;
  uint8_t chunk[2048] = {0};
  CHECK(write_app_bytes(stream, chunk, sizeof(chunk), NULL));
  CHECK(write_app_bytes(stream, chunk, sizeof(chunk), NULL));
  CHECK(!write_app_bytes(stream, chunk, sizeof(chunk), NULL));
  /* A 32 MiB total budget raises endpoint vector capacity above 8192. */
  t->limits.max_stream_unsent_bytes = 0U;
  size_t accepted = 0;
  while (accepted < 12000U && write_app_bytes(stream, "x", 1, NULL))
    accepted++;
  CHECK(accepted == 12000U);
cleanup:
  if (t && !dispose(t))
    failed = 1;
  return failed;
}

/* Tiny frames should scale with the configured byte budget, rather than
 * stopping at the old 256-frame cap. These sizes reach the frame bound before
 * either the retained-byte or endpoint-vector budget is exhausted. */
static int configured_frame_capacity(size_t stream_bytes, size_t expected) {
  int failed = 0;
  transport_config_t config = transport_test_loopback_config(
      false, 19869, transport_test_ignore_event, NULL);
  config.ep.limits = (qlinq_limits_t){.max_reliable_record_bytes = 1024,
                                      .max_stream_egress_bytes = stream_bytes};
  transport_t *t = transport_create(&config);
  CHECK(t && t->client_conn);
  quicly_stream_t *stream;
  CHECK(quicly_open_stream(t->client_conn->quic, &stream, 1) == 0);
  size_t first_len = 0;
  for (size_t i = 0; i < expected; i++)
    CHECK(write_app_bytes(stream, "x", 1, i == 0 ? &first_len : NULL));
  CHECK(!write_app_bytes(stream, "x", 1, NULL));
  CHECK(t->stats.ep.stream_egress_frames == expected &&
        t->stats.ep.stream_egress_bytes < stream_bytes);
  CHECK(acknowledge(stream, first_len));
  CHECK(write_app_bytes(stream, "x", 1, NULL));
  CHECK(transport_stream_write_track_checkpoint_frame(t->client_conn->stream, 1,
                                                      0, 0, 0, false));
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int retained_nack_retries(bool rateless) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  qlinq_repair_policy_t reactive = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = true};
  CHECK(transport_set_repair_policy(t, &reactive));
  transport_conn_t *conn = t->client_conn;
  quicly_stream_t *stream = conn->stream;
  quicly_sendbuf_t *sb =
      &((transport_stream_ctx_t *)stream->data)->streambuf.egress;
  uint8_t flags =
      MOQ_TRACK_FLAG_FEC_ENABLED | (rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : 0);
  moq_track_id_t track = {
      .type = MOQ_TRACK_DATA, .flags = flags, .name = "nack-one"};
  CHECK(transport_get_effective_repair_mode(t, conn, &track) ==
        (rateless ? QLINQ_REPAIR_RATELESS : QLINQ_REPAIR_INDEXED));
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, flags, "nack-one", 1));
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, flags, "nack-two", 2));
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  size_t first_size = sb->bytes_written;
  CHECK(t->stats.ep.stream_egress_frames == 1);
  /* Repeated timer callbacks cannot multiply a request which has not had a
   * chance to leave this reliable stream. No packet service occurs here. */
  for (size_t i = 0; i < 512; i++) {
    CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
    CHECK(t->stats.ep.stream_egress_frames == 1 &&
          sb->bytes_written == first_size);
  }
  CHECK(t->stats.ep.repair_requests_sent == 1);
  CHECK(t->stats.ep.repair_requests_coalesced == 512 &&
        t->stats.ep.repair_requests_deferred == 0);
  fprintf(stderr,
          "%s: 512 unsent retries retained %zu frame, %zu vector slots, %zu "
          "bytes\n",
          rateless ? "rateless" : "fixed", t->stats.ep.stream_egress_frames,
          t->stats.ep.stream_egress_vector_capacity,
          t->stats.ep.stream_egress_bytes);
  CHECK(quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING);
  /* QUIC owns reliable retransmission until the request is acknowledged.
   * Repeated application timers must not append another identical frame even
   * when packet service has marked every queued byte as transmitted. */
  for (size_t i = 0; i < 512; i++) {
    stream->sendstate.size_inflight = sb->bytes_written;
    CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
    CHECK(t->stats.ep.stream_egress_frames == 1 &&
          sb->bytes_written == first_size);
  }
  CHECK(t->stats.ep.repair_requests_sent == 1 &&
        t->stats.ep.repair_requests_coalesced == 1024);
  /* A partial ACK retains the entire original frame and must still coalesce. */
  CHECK(acknowledge(stream, 1));
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  CHECK(t->stats.ep.stream_egress_frames == 1);
  CHECK(acknowledge(stream, first_size - 1));
  CHECK(t->stats.ep.stream_egress_bytes == 0 &&
        t->stats.ep.stream_egress_vector_capacity == 0);
  /* The request arrived, but its repair response can be lost. After QUIC
   * releases that request, the existing application retry can enqueue again. */
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  CHECK(t->stats.ep.repair_requests_sent == 2 &&
        t->stats.ep.stream_egress_frames == 1);
  stream->sendstate.size_inflight = sb->bytes_written;
  CHECK(acknowledge(stream, first_size));
  CHECK(t->stats.ep.stream_egress_bytes == 0 &&
        t->stats.ep.stream_egress_vector_capacity == 0);
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  CHECK(t->stats.ep.repair_requests_sent == 3);
  /* Different aliases, groups, objects, request scopes and missing symbols
   * are independent requests, even when none has been transmitted. */
  CHECK(transport_recovery_send_nack(conn, 2, 7, 11, NULL, 0, true));
  CHECK(transport_recovery_send_nack(conn, 1, 8, 11, NULL, 0, true));
  CHECK(transport_recovery_send_nack(conn, 1, 7, 12, NULL, 0, true));
  uint16_t missing[] = {3, 5};
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, rateless ? NULL : missing,
                                     2, false));
  missing[1] = 6;
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, rateless ? NULL : missing,
                                     rateless ? 3 : 2, false));
  CHECK(t->stats.ep.repair_requests_sent == 8 &&
        t->stats.ep.stream_egress_frames == 6);
  uint16_t maximum_missing[QLINQ_WIRE_MAX_NACK_SYMBOLS];
  for (size_t i = 0; i < QLINQ_WIRE_MAX_NACK_SYMBOLS; i++)
    maximum_missing[i] = (uint16_t)i;
  const uint16_t *indices = rateless ? NULL : maximum_missing;
  CHECK(!transport_recovery_send_nack(conn, 1, 7, 13, indices,
                                      QLINQ_WIRE_MAX_NACK_SYMBOLS + 1U, false));
  CHECK(t->stats.ep.repair_requests_sent == 8 &&
        t->stats.ep.stream_egress_frames == 6);
  CHECK(transport_recovery_send_nack(conn, 1, 7, 13, indices,
                                     QLINQ_WIRE_MAX_NACK_SYMBOLS, false));
  uint8_t payload[QLINQ_WIRE_NACK_HEADER_MAX_SIZE +
                  2U * QLINQ_WIRE_MAX_NACK_SYMBOLS];
  size_t written = 0;
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 1,
                               rateless ? QLINQ_WIRE_NACK_RATELESS : 0, 7, 13,
                               indices, QLINQ_WIRE_MAX_NACK_SYMBOLS,
                               &written) == QLINQ_WIRE_OK);
  CHECK(written == (6U + (rateless ? 0U : 2U * QLINQ_WIRE_MAX_NACK_SYMBOLS)) &&
        transport_stream_has_retained_frame(stream, QLINQ_WIRE_NACK, payload,
                                            written));
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

/* QUIC can ACK a later STREAM range before its prefix arrives. That frame
 * remains retained and the peer cannot parse it until the prefix is repaired.
 */
static int retained_nack_ack_gap(bool rateless) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  qlinq_repair_policy_t reactive = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = true};
  CHECK(transport_set_repair_policy(t, &reactive));
  transport_conn_t *conn = t->client_conn;
  uint8_t flags =
      MOQ_TRACK_FLAG_FEC_ENABLED | (rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : 0);
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, flags, "ack-gap", 1));
  moq_track_id_t track = {
      .type = MOQ_TRACK_DATA, .flags = flags, .name = "ack-gap"};
  CHECK(transport_get_effective_repair_mode(t, conn, &track) ==
        (rateless ? QLINQ_REPAIR_RATELESS : QLINQ_REPAIR_INDEXED));
  quicly_stream_t *stream = conn->stream;
  quicly_sendbuf_t *sb =
      &((transport_stream_ctx_t *)stream->data)->streambuf.egress;
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  size_t first_size = sb->bytes_written;
  CHECK(transport_recovery_send_nack(conn, 1, 7, 12, NULL, 0, true));
  stream->sendstate.size_inflight = sb->bytes_written;
  quicly_sendstate_sent_t later = {.start = first_size,
                                   .end = sb->bytes_written};
  size_t shift = 0;
  CHECK(quicly_sendstate_acked(&stream->sendstate, &later, &shift) == 0 &&
        shift == 0);
  stream->callbacks->on_send_shift(stream, shift);
  CHECK(transport_recovery_send_nack(conn, 1, 7, 12, NULL, 0, true));
  CHECK(t->stats.ep.stream_egress_frames == 2 &&
        t->stats.ep.repair_requests_sent == 2);
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  CHECK(t->stats.ep.stream_egress_frames == 2 &&
        t->stats.ep.repair_requests_coalesced == 2);
  quicly_sendstate_sent_t first = {.start = 0, .end = first_size};
  CHECK(quicly_sendstate_acked(&stream->sendstate, &first, &shift) == 0 &&
        shift == sb->bytes_written);
  stream->callbacks->on_send_shift(stream, shift);
  CHECK(t->stats.ep.stream_egress_frames == 0 &&
        t->stats.ep.stream_egress_bytes == 0 &&
        t->stats.ep.stream_egress_vector_capacity == 0);
  CHECK(transport_recovery_send_nack(conn, 1, 7, 12, NULL, 0, true));
  CHECK(t->stats.ep.stream_egress_frames == 1 &&
        t->stats.ep.repair_requests_sent == 3);
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int repair_pressure(bool endpoint, bool rateless) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  qlinq_repair_policy_t reactive = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = true};
  CHECK(transport_set_repair_policy(t, &reactive));
  transport_conn_t *conn = t->client_conn;
  uint8_t flags =
      MOQ_TRACK_FLAG_FEC_ENABLED | (rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : 0);
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, flags, "pressure", 1));
  moq_track_id_t track = {
      .type = MOQ_TRACK_DATA, .flags = flags, .name = "pressure"};
  CHECK(transport_get_effective_repair_mode(t, conn, &track) ==
        (rateless ? QLINQ_REPAIR_RATELESS : QLINQ_REPAIR_INDEXED));
  quicly_stream_t *release = conn->stream;
  if (endpoint) {
    /* Fill independent streams to exhaust endpoint capacity while the actual
     * control stream is empty. This distinguishes endpoint and stream caps. */
    size_t total = 0;
    for (unsigned n = 0; n < 32; n++) {
      quicly_stream_t *stream;
      CHECK(quicly_open_stream(conn->quic, &stream, 1) == 0);
      if (n == 0)
        release = stream;
      size_t before = total;
      while (write_app_bytes(stream, "x", 1, NULL))
        total++;
      if (total == before)
        break;
    }
    CHECK(total > 256 && total <= TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  } else {
    size_t total = 0;
    while (write_app_bytes(conn->stream, "x", 1, NULL))
      total++;
    CHECK(total > 256 && total < TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  }
  size_t bytes = t->stats.ep.stream_egress_bytes;
  size_t frames = t->stats.ep.stream_egress_frames;
  size_t vectors = t->stats.ep.stream_egress_vector_capacity;
  /* Repair timers own retry state. Queue pressure must neither consume the
   * essential-control reserve nor turn an unanswered request into a close. */
  for (unsigned n = 0; n < 512; n++) {
    CHECK(!transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
    CHECK(t->stats.ep.stream_egress_bytes == bytes &&
          t->stats.ep.stream_egress_frames == frames &&
          t->stats.ep.stream_egress_vector_capacity == vectors);
    CHECK(quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING);
  }
  CHECK(t->stats.ep.repair_requests_sent == 0 &&
        t->stats.ep.repair_requests_deferred == 512 &&
        t->stats.ep.stream_control_failures == 0 &&
        t->stats.ep.resource_limit_errors == 0);
  CHECK(transport_stream_write_track_checkpoint_frame(conn->stream, 1, 7, 0, 11,
                                                      false));
  quicly_sendbuf_t *sb =
      &((transport_stream_ctx_t *)release->data)->streambuf.egress;
  CHECK(acknowledge(release, sb->bytes_written));
  CHECK(transport_recovery_send_nack(conn, 1, 7, 11, NULL, 0, true));
  CHECK(t->stats.ep.repair_requests_sent == 1 &&
        t->stats.ep.repair_requests_deferred == 512 &&
        t->stats.ep.stream_control_failures == 0 &&
        t->stats.ep.resource_limit_errors == 0);
  fprintf(stderr,
          "%s %s: 512 deferred requests, essential checkpoint accepted, retry "
          "after ACK accepted\n",
          endpoint ? "endpoint" : "stream", rateless ? "rateless" : "fixed");
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static bool receive_bytes(quicly_stream_t *stream, const uint8_t *data,
                          size_t size) {
  size_t offset = transport_stream_ingress_get(stream).len;
  uint64_t absolute_offset = stream->recvstate.data_off + offset;
  size_t received = size;
  uint64_t max_committed =
      stream->stream_id >= 0
          ? (uint64_t)stream->_send_aux.max_stream_data_sender.committed
          : UINT64_MAX;
  if (quicly_recvstate_update(&stream->recvstate, &absolute_offset, &received,
                              0, max_committed) != 0 ||
      received != size)
    return false;
  stream->callbacks->on_receive(stream, offset, data, size);
  return true;
}

static bool receive_ingress_range(quicly_stream_t *stream, size_t off,
                                  const uint8_t *data, size_t size, bool fin) {
  size_t received = size;
  uint64_t absolute_offset = off;
  uint64_t max_committed =
      stream->stream_id >= 0
          ? (uint64_t)stream->_send_aux.max_stream_data_sender.committed
          : UINT64_MAX;
  return quicly_recvstate_update(&stream->recvstate, &absolute_offset,
                                 &received, fin, max_committed) == 0 &&
         received == size &&
         transport_stream_ingress_receive(
             stream, off - stream->recvstate.data_off, data, size) == 0;
}

static bool ingress_matches(quicly_stream_t *stream, const uint8_t *data,
                            size_t off, size_t size) {
  ptls_iovec_t input = transport_stream_ingress_get(stream);
  return stream->recvstate.data_off == off && input.len == size &&
         (size == 0 || memcmp(input.base, data + off, size) == 0);
}

static int ingress_compaction(void) {
  int failed = 0;
  transport_t *t = fixture();
  uint8_t *data = malloc(131073);
  CHECK(t && t->client_conn && data);
  for (size_t i = 0; i < 131073; i++)
    data[i] = (uint8_t)(i * 37 + (i >> 8));
  quicly_stream_t *stream = NULL;
  CHECK(quicly_get_or_open_stream(t->client_conn->quic, 3, &stream) == 0 &&
        stream);
  transport_stream_ctx_t *ctx = stream->data;
  ptls_buffer_t *buffer = &ctx->streambuf.ingress;
  CHECK(receive_ingress_range(stream, 0, data, 4096, false));
  CHECK(receive_ingress_range(stream, 8192, data + 8192, 57344, false));
  CHECK(ingress_matches(stream, data, 0, 4096));
  /* Retire the available prefix without moving the large sparse tail. QUIC
   * receives consumption credit immediately, before physical compaction. */
  transport_stream_ingress_shift(stream, 4096);
  CHECK(ctx->ingress_prefix == 4096 && buffer->off == 65536 &&
        ingress_matches(stream, data, 4096, 0));
  CHECK(receive_ingress_range(stream, 4096, data + 4096, 4096, false));
  CHECK(ingress_matches(stream, data, 4096, 61440));
  transport_stream_ingress_shift(stream, 8192);
  CHECK(ctx->ingress_prefix == 12288 &&
        ingress_matches(stream, data, 12288, 53248));
  /* Growing an allocation with a retained prefix must preserve both offsets
   * and bytes. Consumption leaves the sparse tail in place until new input
   * would require more capacity. */
  size_t capacity = buffer->capacity;
  CHECK(receive_ingress_range(stream, 65536, data + 65536, 32768, false));
  CHECK(buffer->capacity > capacity &&
        ingress_matches(stream, data, 12288, 86016));
  transport_stream_ingress_shift(stream, 40960);
  CHECK(ctx->ingress_prefix == 53248 && buffer->off == 98304 &&
        ingress_matches(stream, data, 53248, 45056));
  capacity = buffer->capacity;
  CHECK(capacity == 131072);
  transport_stream_ingress_shift(stream, 4096);
  CHECK(ctx->ingress_prefix == 57344 &&
        ingress_matches(stream, data, 57344, 40960));
  /* Appending past the allocation reclaims the prefix without allocating.
   * The shifted receive offsets and payload must still agree. */
  CHECK(receive_ingress_range(stream, 98304, data + 98304, 32769, false));
  CHECK(ctx->ingress_prefix == 0 && buffer->off == 73729 &&
        buffer->capacity == capacity &&
        ingress_matches(stream, data, 57344, 73729));
  /* FIN uses the physical buffer extent in Quicly; the virtual view must
   * exclude consumed bytes even when receive ranges become empty. */
  transport_stream_ingress_shift(stream, 4096);
  CHECK(ctx->ingress_prefix == 4096);
  CHECK(receive_ingress_range(stream, 131073, NULL, 0, true));
  CHECK(ingress_matches(stream, data, 61440, 69633));
  transport_stream_ingress_shift(stream, 69633);
  CHECK(ctx->ingress_prefix == 0 && buffer->off == 0 &&
        ingress_matches(stream, data, 131073, 0));
  CHECK(transport_stream_ingress_receive(stream, SIZE_MAX, data, 1) == -1 &&
        quicly_get_state(stream->conn) >= QUICLY_STATE_CLOSING);
  CHECK(t->stats.ep.resource_limit_errors == 1 &&
        QUICLY_ERROR_GET_ERROR_CODE(
            quicly_get_close_reason(stream->conn, NULL, NULL, NULL)) == 0x04);
cleanup:
  free(data);
  if (!dispose(t))
    failed = 1;
  return failed;
}

static bool receive_control(quicly_stream_t *stream, uint8_t type,
                            const uint8_t *payload, size_t payload_size) {
  uint8_t frame[128];
  size_t size = 0;
  if (qlinq_wire_encode_frame(frame, sizeof(frame), type, payload, payload_size,
                              TRANSPORT_WIRE_MAX_STREAM_PAYLOAD,
                              &size) != QLINQ_WIRE_OK)
    return false;
  if (!receive_bytes(stream, frame, size))
    return false;
  if (quicly_get_state(stream->conn) >= QUICLY_STATE_CLOSING) {
    const char *reason = NULL;
    (void)quicly_get_close_reason(stream->conn, NULL, &reason, NULL);
    fprintf(stderr, "control receive closed: %s\n",
            reason ? reason : "unknown");
    return false;
  }
  return true;
}

static int repair_response_outcomes(void) {
  int failed = 0;
  transport_t *server = NULL;
  transport_t *t = repair_fixture(&server);
  CHECK(t && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = conn->hello_received = true;
  conn->negotiated_limits = t->limits;
  CHECK(transport_subscriptions_add(&conn->send_subscriptions, MOQ_TRACK_DATA,
                                    MOQ_TRACK_FLAG_FEC_RATELESS, "repair", 7));
  uint8_t payload[32];
  size_t payload_size;
  uint16_t missing = 0;
  /* An unknown track is not a source-cache miss. */
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 8, 0, 3, 9, &missing,
                               1, &payload_size) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
  CHECK(t->stats.ep.repair_requests_received == 1 &&
        t->stats.ep.repair_cache_misses == 0);
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 7, 0, 3, 9, &missing,
                               1, &payload_size) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
  CHECK(t->stats.ep.repair_cache_misses == 1 &&
        t->stats.ep.repair_build_failures == 0 &&
        t->stats.ep.repair_queue_failures == 0);

  const uint8_t data[] = {1, 2, 3, 4};
  moq_object_t object = {.track_id = {.type = MOQ_TRACK_DATA,
                                      .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                                      .name = "repair"},
                         .group_id = 3,
                         .object_id = 9,
                         .data = data,
                         .size = sizeof(data)};
  CHECK(transport_sent_cache_store(&t->sent_cache, &object, 2, 2, 2, false));
  /* The frame is valid, but its requested symbol cannot be produced. */
  missing = QLINQ_FEC_MAX_TOTAL_SYMBOLS;
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 7, 0, 3, 9, &missing,
                               1, &payload_size) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
  CHECK(t->stats.ep.repair_build_failures == 1 &&
        t->stats.ep.repair_symbols_sent == 0 &&
        t->stats.ep.repair_queue_failures == 0);
  /* A later valid response queues normally without another failure. */
  missing = 0;
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 7, 0, 3, 9, &missing,
                               1, &payload_size) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
  CHECK(t->stats.ep.repair_symbols_sent == 1 &&
        quicly_get_num_datagram_frames_path(conn->quic, 0) == 1);

  transport_stats_t stats;
  CHECK(transport_get_stats(t, &stats));
  CHECK(stats.ep.repair_requests_received == 4 &&
        stats.ep.repair_indexed_requests_received == 3 &&
        stats.ep.repair_requests_throttled == 0 &&
        stats.ep.repair_cache_misses == 1 &&
        stats.ep.repair_build_failures == 1 &&
        stats.ep.repair_queue_failures == 0 &&
        stats.ep.reactive_repair_bytes_sent == 2 &&
        /* K=2 unframed, one-byte group and object identifiers. */
        stats.ep.datagram_framing_bytes_sent ==
            QLINQ_WIRE_FEC_HEADER_BASE_SIZE + 1U + 8U &&
        stats.ep.repair_symbols_sent == 1 && stats.ep.protocol_errors == 0);
cleanup:
  if (!dispose(t))
    failed = 1;
  transport_destroy(server);
  return failed;
}

/* repair queue preflight when datagram queue is full */
static int repair_queue_preflight(size_t queued, uint16_t first_esi) {
  int failed = 0;
  transport_t *server = NULL;
  transport_t *t = repair_fixture(&server);
  CHECK(t && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = conn->hello_received = true;
  conn->negotiated_limits = t->limits;
  CHECK(transport_subscriptions_add(&conn->send_subscriptions, MOQ_TRACK_DATA,
                                    MOQ_TRACK_FLAG_FEC_RATELESS, "repair", 7));

  uint8_t data[24008] = {0};
  moq_object_t object = {.track_id = {.type = MOQ_TRACK_DATA,
                                      .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                                      .name = "repair"},
                         .group_id = 3,
                         .object_id = 9,
                         .data = data,
                         .size = sizeof(data)};
  CHECK(
      transport_sent_cache_store(&t->sent_cache, &object, 24, 24, 1024, false));
  sent_object_cache_t *cached =
      transport_sent_cache_find(&t->sent_cache, &object.track_id, 3, 9);
  CHECK(cached);
  cached->next_repair_symbol = first_esi;
  const uint8_t filler = 0;
  for (size_t i = 0; i < queued; i++)
    CHECK(transport_queue_datagram(conn, 0, ptls_iovec_init(&filler, 1)));
  CHECK(quicly_get_num_datagram_frames_path(conn->quic, 0) == queued);

  uint8_t payload[32];
  size_t payload_size;
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 7,
                               QLINQ_WIRE_NACK_RATELESS |
                                   QLINQ_WIRE_NACK_WHOLE_OBJECT,
                               3, 9, NULL, 0, &payload_size) == QLINQ_WIRE_OK);
  bool fallback = first_esi == QLINQ_FEC_MAX_TOTAL_SYMBOLS;
  size_t admitted = QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - queued;
  for (size_t request = 0; request < 2; request++) {
    /* start full so token spending does not depend on clock */
    uint64_t peer_tokens = t->limits.max_repair_requests_per_second * 1000U;
    uint64_t aggregate_tokens =
        t->limits.max_aggregate_repair_requests_per_second * 1000U;
    int64_t now = transport_get_time_ms();
    conn->repair_request_limiter =
        (transport_repair_limiter_t){peer_tokens, now, true};
    t->aggregate_repair_limiter =
        (transport_repair_limiter_t){aggregate_tokens, now, true};
    CHECK(
        receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
    CHECK(conn->repair_request_limiter.tokens_milli == peer_tokens - 1000U &&
          t->aggregate_repair_limiter.tokens_milli == aggregate_tokens - 1000U);
    CHECK(quicly_get_num_datagram_frames_path(conn->quic, 0) ==
          QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
    CHECK(cached->next_repair_symbol == first_esi + (fallback ? 0 : admitted) &&
          cached->next_systematic_repair_symbol == (fallback ? admitted : 0));
    CHECK(t->stats.ep.repair_requests_received == request + 1 &&
          t->stats.ep.repair_rateless_requests_received == request + 1 &&
          t->stats.ep.repair_symbols_sent == admitted &&
          t->stats.ep.repair_rateless_symbols_sent == admitted &&
          t->stats.ep.repair_rateless_exhausted ==
              (fallback ? request + 1 : 0) &&
          t->stats.ep.repair_queue_failures == 0 &&
          conn->deferred_repair_count == 1 &&
          t->stats.ep.repair_cache_misses == 0 &&
          t->stats.ep.repair_build_failures == 0 &&
          t->stats.ep.repair_requests_throttled == 0 &&
          t->stats.ep.repair_requests_aggregate_throttled == 0 &&
          t->stats.ep.protocol_errors == 0);
    size_t fec_contexts = 0;
    for (size_t i = 0; i < TRANSPORT_FEC_CACHE_SIZE; i++) {
      const transport_fec_cache_entry_t *entry = &t->fec_cache.entries[i];
      if (entry->fec) {
        fec_contexts++;
        CHECK(!fallback && admitted == 1 && entry->type == FEC_RAPTORQ &&
              entry->data_symbols == 24 && entry->parity_symbols == 24 &&
              entry->symbol_size == 1024);
      }
    }
    /* second request after partial admission does not re-encode */
    CHECK(fec_contexts == (!fallback && admitted == 1 ? 1U : 0U));
  }
  /* while deferred repairs wait on a full queue, source tracks yield and
   * repeated drain attempts do not double-count exhaustion */
  uint64_t exhausted_before = t->stats.ep.repair_rateless_exhausted;
  CHECK(!transport_is_track_ready(t, &object.track_id));
  transport_protocol_drain_deferred_repairs(conn);
  CHECK(conn->deferred_repair_count == 1 &&
        t->stats.ep.repair_rateless_exhausted == exhausted_before);
  /* freeing the datagram queue lets deferred repairs drain without loss or
   * double-counting exhaustion */
  quicly_discard_datagram_frames(conn->quic, 0);
  transport_protocol_drain_deferred_repairs(conn);
  CHECK(conn->deferred_repair_count == 0 &&
        t->stats.ep.repair_symbols_sent >= 24 &&
        t->stats.ep.repair_rateless_symbols_sent ==
            t->stats.ep.repair_symbols_sent &&
        t->stats.ep.repair_rateless_exhausted == exhausted_before &&
        t->stats.ep.repair_queue_failures == 0);
cleanup:
  if (!dispose(t))
    failed = 1;
  transport_destroy(server);
  return failed;
}

static void count_objects(void *data, const transport_event_t *event) {
  if (event->type == TRANSPORT_EVENT_OBJECT ||
      event->type == TRANSPORT_EVENT_KEYFRAME_REQUEST)
    (*(size_t *)data)++;
}

typedef struct {
  transport_t *transport;
  size_t received;
  bool invalid;
} track_dispatch_state_t;

static void check_track_object(void *data, const transport_event_t *event) {
  if (event->type != TRANSPORT_EVENT_OBJECT)
    return;
  track_dispatch_state_t *state = data;
  const moq_object_t *object = &event->object;
  state->invalid |=
      object->group_id != 7 || object->object_id != state->received ||
      object->size != 8192 || strcmp(event->track_id.name, "burst") != 0;
  /* Publishing is allowed from a callback and must leave its borrowed input
   * valid until return, even with later objects waiting in the same buffer. */
  moq_object_t echo = {.track_id = {.type = MOQ_TRACK_DATA,
                                    .flags = MOQ_TRACK_FLAG_RELIABLE,
                                    .name = "echo"},
                       .group_id = object->group_id,
                       .object_id = object->object_id,
                       .data = object->data,
                       .size = object->size};
  if (transport_publish_ex(state->transport, &echo) != QLINQ_SEND_SENT)
    state->invalid = true;
  for (size_t i = 0; i < object->size; i++)
    state->invalid |= object->data[i] != (uint8_t)state->received;
  state->received++;
}

static int track_dispatch_consumption(void) {
  int failed = 0;
  uint8_t *frames = malloc(132 * (8192 + 32));
  size_t offsets[132] = {0};
  transport_t *t = fixture();
  CHECK(t && t->client_conn && frames);
  track_dispatch_state_t state = {.transport = t};
  t->callback = check_track_object;
  t->user_data = &state;
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = true;
  conn->negotiated_limits = t->limits;
  CHECK(transport_subscriptions_add(&conn->send_subscriptions, MOQ_TRACK_DATA,
                                    MOQ_TRACK_FLAG_RELIABLE, "echo", 8));
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE,
                                    "burst", 7));
  quicly_stream_t *stream = NULL;
  CHECK(quicly_get_or_open_stream(conn->quic, 3, &stream) == 0 && stream);
  size_t pos = 0;
  size_t preface_len = 0;
  CHECK(qlinq_wire_encode_stream_preface(frames, 16,
                                         QLINQ_WIRE_STREAM_TYPE_RELIABLE, 7,
                                         &preface_len) == QLINQ_WIRE_OK);
  pos += preface_len;
  for (size_t i = 0; i < 131; i++) {
    offsets[i] = pos;
    qlinq_wire_reliable_record_t object = {.group_id = 7, .object_id = i};
    size_t hdr_len = 0;
    CHECK(qlinq_wire_encode_reliable_record_header(
              frames + pos, 32, &object, 8192,
              t->limits.max_reliable_record_bytes, &hdr_len) == QLINQ_WIRE_OK);
    if (i == 130)
      frames[pos] |= 0x80; /* invalid reserved flag bit */
    memset(frames + pos + hdr_len, (uint8_t)i, 8192);
    pos += hdr_len + 8192;
  }
  offsets[131] = pos;
  /* A large contiguous burst ends first in a partial header, then in a
   * partial payload. Neither may repeat callbacks for the consumed prefix. */
  size_t first = offsets[128] + 3;
  CHECK(receive_bytes(stream, frames, first));
  CHECK(!state.invalid && state.received == 128 &&
        stream->recvstate.data_off == offsets[128] &&
        transport_stream_ingress_get(stream).len == 3);
  size_t rec128_len = offsets[129] - offsets[128];
  size_t second = rec128_len - 8;
  CHECK(receive_bytes(stream, frames + first, second));
  ptls_iovec_t tail = transport_stream_ingress_get(stream);
  CHECK(!state.invalid && state.received == 128 && tail.len == rec128_len - 5 &&
        memcmp(tail.base, frames + offsets[128], tail.len) == 0);
  /* An invalid record after two complete objects must close the connection
   * while retiring only the accepted prefix, including the previous tail. */
  size_t rest = offsets[131] - (first + second);
  CHECK(receive_bytes(stream, frames + first + second, rest));
  tail = transport_stream_ingress_get(stream);
  size_t rec130_len = offsets[131] - offsets[130];
  CHECK(!state.invalid && state.received == 130 &&
        stream->recvstate.data_off == offsets[130] && tail.len == rec130_len &&
        memcmp(tail.base, frames + offsets[130], tail.len) == 0);
  CHECK(quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING &&
        t->stats.ep.protocol_errors == 1 &&
        t->stats.ep.stream_frames_received == 130);
cleanup:
  free(frames);
  if (!dispose(t))
    failed = 1;
  return failed;
}

/* A fragmented request and the next frame must each be consumed exactly once,
 * including the NACK path that runs out of aggregate repair tokens. */
static int control_dispatch_consumption(void) {
  int failed = 0;
  transport_t *t = fixture();
  size_t delivered = 0;
  CHECK(t && t->client_conn && t->client_conn->stream);
  t->callback = count_objects;
  t->user_data = &delivered;
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = conn->hello_received = true;
  conn->negotiated_limits = t->limits;
  t->limits.max_aggregate_repair_requests_per_second = 0;
  moq_object_t object = {.track_id = {.type = MOQ_TRACK_DATA,
                                      .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                                      .name = "throttled"},
                         .data = (const uint8_t *)"abc",
                         .size = 3};
  qlinq_repair_policy_t reactive = {.present = QLINQ_REPAIR_REACTIVE,
                                    .reactive_repair = true};
  CHECK(transport_set_track_repair_policy(t, &object.track_id, &reactive));
  CHECK(transport_subscriptions_add(&conn->send_subscriptions,
                                    object.track_id.type, object.track_id.flags,
                                    object.track_id.name, 1));
  CHECK(transport_sent_cache_store(&t->sent_cache, &object, 1, 1, 3, false));
  uint8_t nack[20], kreq[QLINQ_WIRE_TRACK_MAX_SIZE], frames[128];
  size_t nack_size = 0, kreq_size = 0, first_size = 0, second_size = 0;
  CHECK(qlinq_wire_encode_nack(nack, sizeof(nack), 1,
                               QLINQ_WIRE_NACK_WHOLE_OBJECT, 0, 0, NULL, 0,
                               &nack_size) == QLINQ_WIRE_OK);
  CHECK(qlinq_wire_encode_frame(frames, sizeof(frames), QLINQ_WIRE_NACK, nack,
                                nack_size, TRANSPORT_WIRE_MAX_STREAM_PAYLOAD,
                                &first_size) == QLINQ_WIRE_OK);
  qlinq_wire_track_t kf_track = {.sub_id = 1,
                                 .track_type = (uint8_t)object.track_id.type,
                                 .flags = object.track_id.flags};
  strcpy(kf_track.name, object.track_id.name);
  CHECK(qlinq_wire_encode_track(kreq, sizeof(kreq), &kf_track, &kreq_size) ==
        QLINQ_WIRE_OK);
  CHECK(qlinq_wire_encode_frame(
            frames + first_size, sizeof(frames) - first_size,
            QLINQ_WIRE_KEYFRAME_REQUEST, kreq, kreq_size,
            TRANSPORT_WIRE_MAX_STREAM_PAYLOAD, &second_size) == QLINQ_WIRE_OK);
  CHECK(receive_bytes(conn->stream, frames, 3));
  CHECK(t->stats.ep.stream_frames_received == 0 && delivered == 0);
  CHECK(receive_bytes(conn->stream, frames + 3, first_size + second_size - 3));
  CHECK(quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING &&
        transport_stream_ingress_get(conn->stream).len == 0);
  CHECK(t->stats.ep.stream_frames_received == 2 && delivered == 1 &&
        t->stats.ep.repair_requests_received == 1 &&
        t->stats.ep.repair_requests_aggregate_throttled == 1 &&
        t->stats.ep.protocol_errors == 0);
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int control_error_accounting(void) {
  static const struct {
    uint8_t type;
    bool hello, authenticated, valid_nack, valid_sub;
    uint64_t error;
    const char *reason;
  } cases[] = {
      {QLINQ_WIRE_NACK, false, false, false, false, 0x03,
       "protocol error: HELLO must be first"},
      {QLINQ_WIRE_NACK, true, false, false, false, 0x03,
       "protocol error: invalid nack"},
      {QLINQ_WIRE_NACK, true, false, true, false, 0x02, "unauthorized"},
      {QLINQ_WIRE_TRACK_CHECKPOINT, true, false, false, false, 0x03,
       "protocol error: invalid recovery checkpoint"},
      {QLINQ_WIRE_AUTH_RESPONSE, true, true, false, false, 0x03,
       "protocol error: invalid auth response"},
      {QLINQ_WIRE_SUBSCRIBE, true, true, false, true, 0x04,
       "protocol error: too many tracks"},
      {QLINQ_WIRE_TRACK_END, true, true, false, false, 0x03,
       "protocol error: invalid track completion"}};
  int failed = 0;
  transport_t *t = NULL;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    t = fixture();
    CHECK(t && t->client_conn && t->client_conn->stream);
    transport_conn_t *conn = t->client_conn;
    conn->hello_received = cases[i].hello;
    conn->authenticated = cases[i].authenticated;
    conn->negotiated_limits = t->limits;
    uint8_t payload[QLINQ_WIRE_TRACK_MAX_SIZE] = {2}, frame[128];
    size_t payload_size = 1, frame_size = 0;
    if (cases[i].valid_nack)
      CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 1,
                                   QLINQ_WIRE_NACK_WHOLE_OBJECT, 0, 0, NULL, 0,
                                   &payload_size) == QLINQ_WIRE_OK);
    if (cases[i].valid_sub) {
      conn->send_subscriptions.capacity = 0;
      qlinq_wire_track_t trk = {.sub_id = 1, .track_type = MOQ_TRACK_DATA};
      strcpy(trk.name, "over");
      CHECK(qlinq_wire_encode_track(payload, sizeof(payload), &trk,
                                    &payload_size) == QLINQ_WIRE_OK);
    }
    CHECK(qlinq_wire_encode_frame(
              frame, sizeof(frame), cases[i].type, payload, payload_size,
              TRANSPORT_WIRE_MAX_STREAM_PAYLOAD, &frame_size) == QLINQ_WIRE_OK);
    CHECK(receive_bytes(conn->stream, frame, frame_size));
    const char *reason = NULL;
    quicly_error_t error =
        quicly_get_close_reason(conn->quic, NULL, &reason, NULL);
    CHECK(quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING &&
          QUICLY_ERROR_GET_ERROR_CODE(error) == cases[i].error && reason &&
          strcmp(reason, cases[i].reason) == 0);
    CHECK(t->stats.ep.protocol_errors == (cases[i].error == 0x03) &&
          t->stats.ep.resource_limit_errors == (cases[i].error == 0x04));
    bool released = dispose(t);
    t = NULL;
    CHECK(released);
  }
cleanup:
  if (t && !dispose(t))
    failed = 1;
  return failed;
}

static int checkpoint_retires_redundant_recovery(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;
  CHECK(!conn->receive);
  conn->receive = calloc(1, sizeof(*conn->receive));
  CHECK(conn->receive);
  conn->authenticated = conn->protocol_ready = true;
  conn->negotiated_limits = t->limits;
  conn->hello_received = true;
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                                    "completion", 7));
  transport_object_gap_state_t *gap = transport_object_gap(conn, 7);
  transport_group_gap_slot_t *gslot = transport_gap_active_slot(gap);
  gslot->active = true;
  gslot->group_id = 3;
  gslot->pending_base = 10;
  gslot->pending.mask = 7;
  gslot->last_seen = gslot->delivered.largest = 11;
  gslot->seen_initialized = gslot->delivered.initialized = true;
  gslot->delivered.mask[0] = 3;
  /* Covered, future, other-track and other-group partial objects coexist. */
  for (unsigned i = 0; i < 4; i++) {
    frame_assembler_t *a = &conn->receive->assemblers[i];
    CHECK(transport_grow_assembler(t, a, 2, 32));
    a->track_id = i == 2 ? 8 : 7;
    a->group_id = i == 3 ? 4 : 3;
    a->object_id = i == 1 ? 13 : 11;
    a->total_symbols = 2;
    transport_index_assembler(conn, a);
  }
  size_t memory = t->assembler_memory_bytes;
  uint8_t payload[QLINQ_WIRE_TRACK_CHECKPOINT_MAX_SIZE];
  size_t payload_len = 0;
  qlinq_wire_track_checkpoint_t checkpoint = {
      .sub_id = 7, .group_id = 3, .first_object_id = 10, .final_object_id = 11};
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint,
                                           &payload_len) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_TRACK_CHECKPOINT, payload,
                        payload_len));
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 1 &&
        gslot->pending.mask == 4);
  CHECK(conn->receive->assemblers[0].total_symbols == 0 &&
        t->assembler_memory_bytes < memory);
  for (unsigned i = 1; i < 4; i++)
    CHECK(conn->receive->assemblers[i].total_symbols == 2);
  /* A repeated completion also retires stale duplicates behind its watermark.
   */
  gslot->pending.mask = 7;
  CHECK(transport_grow_assembler(t, &conn->receive->assemblers[0], 2, 32));
  conn->receive->assemblers[0].track_id = 7;
  conn->receive->assemblers[0].group_id = 3;
  conn->receive->assemblers[0].object_id = 11;
  conn->receive->assemblers[0].total_symbols = 2;
  transport_index_assembler(conn, &conn->receive->assemblers[0]);
  uint8_t end_payload[QLINQ_WIRE_TRACK_END_MAX_SIZE];
  size_t end_len = 0;
  qlinq_wire_track_end_t end = {
      .sub_id = 7, .group_id = 3, .final_object_id = 11};
  CHECK(qlinq_wire_encode_track_end(end_payload, sizeof(end_payload), &end,
                                    &end_len) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_TRACK_END, end_payload,
                        end_len));
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 2 &&
        gslot->pending.mask == 4 &&
        conn->receive->assemblers[0].total_symbols == 0);
  /* An incomplete next window retains recovery until the actual data arrives.
   */
  checkpoint.first_object_id = checkpoint.final_object_id = 12;
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint,
                                           &payload_len) == QLINQ_WIRE_OK);
  CHECK(receive_control(conn->stream, QLINQ_WIRE_TRACK_CHECKPOINT, payload,
                        payload_len));
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 2 &&
        gslot->pending.mask == 4);
  uint8_t datagram[QLINQ_WIRE_FEC_HEADER_SIZE + 5] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = 7,
                                    .group_id = 3,
                                    .object_id = 12,
                                    .total_symbols = 1,
                                    .data_symbols = 1,
                                    .symbol_size = 5,
                                    .original_size = 5};
  size_t dhdr = qlinq_wire_fec_header_size(&header);
  CHECK(dhdr > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                 &header) == QLINQ_WIRE_OK);
  const uint8_t framed_abc[5] = {0, 3, 'a', 'b', 'c'};
  memcpy(datagram + dhdr, framed_abc, sizeof(framed_abc));
  t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                         ptls_iovec_init(datagram, dhdr + sizeof(framed_abc)));
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 3 &&
        gslot->pending.mask == 0);
  CHECK(t->stats.ep.fec_objects_recovered == 1);
  for (unsigned i = 1; i < 4; i++)
    CHECK(conn->receive->assemblers[i].total_symbols == 2);
cleanup:
  if (t) {
    if (t->client_conn->receive)
      for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++)
        transport_release_assembler(t, &t->client_conn->receive->assemblers[i]);
    if (t->assembler_memory_bytes != 0 || !dispose(t))
      failed = 1;
  }
  return failed;
}

/* A burst of entirely absent objects must request distinct repairs in one
 * bounded sweep, including cursor wrap, without exceeding either token cap. */
static int checkpoint_repair_batch(size_t peer_limit, size_t aggregate_limit) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = true;
  conn->negotiated_limits = t->limits;
  t->limits.max_repair_requests_per_second = peer_limit;
  t->limits.max_aggregate_nack_requests_per_second = aggregate_limit;
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                                    "batch", 7));
  transport_object_gap_state_t *gap = transport_object_gap(conn, 7);
  for (size_t n = 0; n < 2; n++) {
    gap->recovery_windows[n] =
        (transport_recovery_window_t){.group_id = 3,
                                      .first_object_id = 32 * n,
                                      .final_object_id = 32 * n + 31,
                                      .missing.mask = UINT32_MAX,
                                      .missing.cursor = 13};
    transport_gap_window_set_active(gap, n);
  }
  size_t expected = peer_limit < aggregate_limit ? peer_limit : aggregate_limit;
  if (expected > 32)
    expected = 32;
  transport_tick(t);
  CHECK(t->stats.ep.repair_requests_sent == expected);
  CHECK(t->stats.ep.repair_whole_object_requests_sent == expected);
  CHECK(gap->recovery_windows[0].missing.cursor == (13 + expected) % 32);
  CHECK(gap->recovery_windows[0].last_request_ms > 0);
  CHECK(gap->recovery_windows[1].last_request_ms == 0);
  for (size_t n = 0; n < 32; n++) {
    uint8_t payload[32];
    size_t written;
    CHECK(qlinq_wire_encode_nack(
              payload, sizeof(payload), 7,
              QLINQ_WIRE_NACK_RATELESS | QLINQ_WIRE_NACK_WHOLE_OBJECT, 3,
              (13 + n) % 32, NULL, 0, &written) == QLINQ_WIRE_OK);
    CHECK(transport_stream_has_retained_frame(conn->stream, QLINQ_WIRE_NACK,
                                              payload,
                                              written) == (n < expected));
  }
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

/* Completing several windows may happen behind a full retained control queue.
 * Keep the completed prefix and later acknowledge it with one cumulative frame.
 */
static int checkpoint_ack_pressure(void) {
  int failed = 0;
  transport_t *t = fixture();
  CHECK(t && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = true;
  conn->negotiated_limits = t->limits;
  CHECK(transport_subscriptions_add(&conn->receive_subscriptions,
                                    MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                                    "ack-pressure", 7));
  transport_object_gap_state_t *gap = transport_object_gap(conn, 7);
  /* Deliberately reverse physical slots: ACK order is by object ID. */
  for (size_t i = 0; i < 5; i++) {
    gap->recovery_windows[4 - i] = (transport_recovery_window_t){
        .group_id = 3,
        .first_object_id = 32 * i,
        .final_object_id = 32 * i + 31,
        .missing.mask = (i == 0 || i == 3) ? 1U : 0U};
    transport_gap_window_set_active(gap, 4 - i);
  }
  gap->recovery_windows[0].group_id = 4; /* Must never merge distinct groups. */
  uint8_t cp_probe[QLINQ_WIRE_TRACK_CHECKPOINT_MAX_SIZE];
  size_t cp_len = 0;
  qlinq_wire_track_checkpoint_t cp_hdr = {
      .sub_id = 7, .group_id = 3, .first_object_id = 0, .final_object_id = 31};
  CHECK(qlinq_wire_encode_track_checkpoint(cp_probe, sizeof(cp_probe), &cp_hdr,
                                           &cp_len) == QLINQ_WIRE_OK);
  const size_t frame_size = qlinq_wire_frame_header_size(cp_len) + cp_len;
  while (transport_stream_can_accept(conn->stream, frame_size, false))
    CHECK(transport_stream_write_track_checkpoint_frame(conn->stream, 7, 3, 0,
                                                        31, false));
  CHECK(t->stats.ep.stream_egress_frames > 256 &&
        t->stats.ep.stream_egress_frames <=
            TRANSPORT_STREAM_ENDPOINT_MAX_VECTORS);
  uint8_t datagram[QLINQ_WIRE_FEC_HEADER_SIZE + 5] = {0};
  qlinq_wire_fec_header_t header = {.sub_id = 7,
                                    .group_id = 3,
                                    .object_id = 0,
                                    .total_symbols = 1,
                                    .data_symbols = 1,
                                    .symbol_size = 5,
                                    .original_size = 5};
  size_t dhdr = qlinq_wire_fec_header_size(&header);
  CHECK(dhdr > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                 &header) == QLINQ_WIRE_OK);
  const uint8_t framed_abc[5] = {0, 3, 'a', 'b', 'c'};
  memcpy(datagram + dhdr, framed_abc, sizeof(framed_abc));
  t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                         ptls_iovec_init(datagram, dhdr + sizeof(framed_abc)));
  CHECK(quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING);
  CHECK(t->stats.ep.stream_control_failures == 0 &&
        t->stats.ep.recovery_checkpoint_acks_sent == 0);
  CHECK(gap->recovery_windows[4].active &&
        gap->recovery_windows[4].missing.mask == 0);
  CHECK(transport_get_first_timeout(t) <=
        (int64_t)t->last_pathflow_update + 25);
  CHECK(
      acknowledge(conn->stream, frame_size)); /* Only one frame becomes free. */
  /* Empty feedback tokens cannot prevent completion acknowledgment. */
  t->aggregate_nack_limiter.last_refill_ms = transport_get_time_ms();
  t->aggregate_nack_limiter.tokens_milli = 0;
  transport_tick(t);
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 1 &&
        t->stats.ep.stream_control_failures == 0);
  for (size_t i = 2; i < 5; i++)
    CHECK(!gap->recovery_windows[i].active);
  CHECK(gap->recovery_windows[1].active &&
        gap->recovery_windows[1].missing.mask == 1 &&
        gap->recovery_windows[0].active);
  uint8_t payload[QLINQ_WIRE_TRACK_CHECKPOINT_ACK_MAX_SIZE];
  size_t ack_len = 0;
  qlinq_wire_track_checkpoint_ack_t ack = {
      .sub_id = 7, .group_id = 3, .final_object_id = 95};
  CHECK(qlinq_wire_encode_track_checkpoint_ack(payload, sizeof(payload), &ack,
                                               &ack_len) == QLINQ_WIRE_OK);
  CHECK(transport_stream_has_retained_frame(
      conn->stream, QLINQ_WIRE_TRACK_CHECKPOINT_ACK, payload, ack_len));
  transport_recovery_flush_acks(conn);
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 1);
  /* Once the gap closes, two groups require two separate cumulative ACKs. */
  header.object_id = 96;
  dhdr = qlinq_wire_fec_header_size(&header);
  CHECK(dhdr > 0 && qlinq_wire_encode_fec_header(datagram, sizeof(datagram),
                                                 &header) == QLINQ_WIRE_OK);
  memcpy(datagram + dhdr, framed_abc, sizeof(framed_abc));
  t->receive_datagram.cb(&t->receive_datagram, conn->quic,
                         ptls_iovec_init(datagram, dhdr + sizeof(framed_abc)));
  CHECK(quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING &&
        t->stats.ep.recovery_checkpoint_acks_sent == 1);
  CHECK(acknowledge(conn->stream, 2 * frame_size));
  transport_recovery_flush_acks(conn);
  CHECK(t->stats.ep.recovery_checkpoint_acks_sent == 3 &&
        !gap->recovery_windows[0].active && !gap->recovery_windows[1].active);
  for (unsigned group = 3; group <= 4; group++) {
    ack.group_id = group;
    ack.final_object_id = group == 3 ? 127 : 159;
    CHECK(qlinq_wire_encode_track_checkpoint_ack(payload, sizeof(payload), &ack,
                                                 &ack_len) == QLINQ_WIRE_OK);
    CHECK(transport_stream_has_retained_frame(
        conn->stream, QLINQ_WIRE_TRACK_CHECKPOINT_ACK, payload, ack_len));
  }
cleanup:
  if (!dispose(t))
    failed = 1;
  return failed;
}

static int deferred_repair_bounds_and_prune(void) {
  int failed = 0;
  transport_t *server = NULL;
  transport_t *t = repair_fixture(&server);
  CHECK(t && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;
  conn->authenticated = conn->protocol_ready = conn->hello_received = true;
  conn->negotiated_limits = t->limits;
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "deferred-bounds"};
  CHECK(transport_subscriptions_add(&conn->send_subscriptions, track.type,
                                    track.flags, track.name, 9));
  /* fill the native datagram queue so NACKs defer instead of sending */
  const uint8_t filler = 0;
  for (size_t i = 0; i < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; i++)
    CHECK(transport_queue_datagram(conn, 0, ptls_iovec_init(&filler, 1)));

  uint8_t data[1024] = {0x5a};
  /* exercise O(1) head advancement before dynamic growth (64 -> 128 -> ... ->
   * 512) so ring wraparound linearization is tested */
  for (uint64_t oid = 0; oid < 40U; oid++) {
    moq_object_t obj = {.track_id = track,
                        .group_id = 1,
                        .object_id = oid,
                        .data = data,
                        .size = sizeof(data)};
    CHECK(transport_sent_cache_store(&t->sent_cache, &obj, 1, 1, 1024, false));
    int64_t now = transport_get_time_ms();
    conn->repair_request_limiter = (transport_repair_limiter_t){
        t->limits.max_repair_requests_per_second * 1000U, now, true};
    t->aggregate_repair_limiter = (transport_repair_limiter_t){
        t->limits.max_aggregate_repair_requests_per_second * 1000U, now, true};
    uint8_t payload[32];
    size_t payload_size = 0;
    CHECK(qlinq_wire_encode_nack(
              payload, sizeof(payload), 9,
              QLINQ_WIRE_NACK_RATELESS | QLINQ_WIRE_NACK_WHOLE_OBJECT, 1, oid,
              NULL, 0, &payload_size) == QLINQ_WIRE_OK);
    CHECK(
        receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
  }
  CHECK(conn->deferred_repair_capacity == QLINQ_DEFERRED_REPAIRS_INITIAL &&
        conn->deferred_repair_count == 40U && conn->deferred_repair_head == 0);
  transport_subscription_state_t *sub =
      transport_subscriptions_get_state(&conn->send_subscriptions, 9);
  CHECK(sub);
  sub->checkpoint_ack.acked_initialized = true;
  sub->checkpoint_ack.acked_group_id = 1;
  sub->checkpoint_ack.acked_object_id = 19U;
  transport_protocol_drain_deferred_repairs(conn);
  CHECK(conn->deferred_repair_count == 20U &&
        conn->deferred_repair_head == 20U &&
        t->stats.ep.repair_queue_failures == 0);

  /* fill past 64 up to QLINQ_MAX_DEFERRED_REPAIRS + 1; first 512 defer cleanly
   * across growth, and the 513th overflows into repair_queue_failures */
  for (uint64_t oid = 40U; oid <= 20U + QLINQ_MAX_DEFERRED_REPAIRS; oid++) {
    moq_object_t obj = {.track_id = track,
                        .group_id = 1,
                        .object_id = oid,
                        .data = data,
                        .size = sizeof(data)};
    CHECK(transport_sent_cache_store(&t->sent_cache, &obj, 1, 1, 1024, false));
    int64_t now = transport_get_time_ms();
    conn->repair_request_limiter = (transport_repair_limiter_t){
        t->limits.max_repair_requests_per_second * 1000U, now, true};
    t->aggregate_repair_limiter = (transport_repair_limiter_t){
        t->limits.max_aggregate_repair_requests_per_second * 1000U, now, true};
    uint8_t payload[32];
    size_t payload_size = 0;
    CHECK(qlinq_wire_encode_nack(
              payload, sizeof(payload), 9,
              QLINQ_WIRE_NACK_RATELESS | QLINQ_WIRE_NACK_WHOLE_OBJECT, 1, oid,
              NULL, 0, &payload_size) == QLINQ_WIRE_OK);
    CHECK(
        receive_control(conn->stream, QLINQ_WIRE_NACK, payload, payload_size));
  }
  CHECK(conn->deferred_repair_capacity == QLINQ_MAX_DEFERRED_REPAIRS &&
        conn->deferred_repair_count == QLINQ_MAX_DEFERRED_REPAIRS &&
        t->stats.ep.repair_queue_failures == 1);

  /* advancing checkpoint_ack prunes obsolete deferred repairs without sending
   */
  sub->checkpoint_ack.acked_object_id = 20U + QLINQ_MAX_DEFERRED_REPAIRS - 2U;
  quicly_discard_datagram_frames(conn->quic, 0);
  transport_protocol_drain_deferred_repairs(conn);
  CHECK(conn->deferred_repair_count == 0 && conn->deferred_repair_head == 0 &&
        t->stats.ep.repair_symbols_sent == 1 &&
        t->stats.ep.repair_queue_failures == 1);
cleanup:
  if (!dispose(t))
    failed = 1;
  transport_destroy(server);
  return failed;
}

static size_t test_lite_overhead(const transport_t *t,
                                 const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  return 32U;
}

static size_t test_lite_body_cap(const transport_t *t,
                                 const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  return 1200U;
}

static size_t test_tiny_body_cap(const transport_t *t,
                                 const transport_conn_t *conn) {
  (void)t;
  (void)conn;
  return 16U;
}

typedef struct {
  unsigned stream_destroys;
  unsigned conn_closes;
  bool stream_destroyed_before_conn_close;
} test_teardown_order_t;

static void test_record_stream_destroy(transport_t *t, transport_conn_t *conn,
                                       quicly_stream_t *stream,
                                       quicly_error_t err) {
  test_teardown_order_t *order = conn ? conn->proto_state : NULL;
  if (order) {
    order->stream_destroys++;
    if (order->conn_closes == 0)
      order->stream_destroyed_before_conn_close = true;
  }
  if (qlinq_protocol_v2_ops.on_stream_destroy)
    qlinq_protocol_v2_ops.on_stream_destroy(t, conn, stream, err);
}

static void test_record_conn_close(transport_t *t, transport_conn_t *conn) {
  (void)t;
  test_teardown_order_t *order = conn ? conn->proto_state : NULL;
  if (order) {
    order->conn_closes++;
    conn->proto_state = NULL;
  }
}

static int protocol_ops_and_multi_control_streams(void) {
  int failed = 0;
  transport_t *server = NULL;
  transport_t *t = repair_fixture(&server);
  CHECK(t && server && t->client_conn && t->client_conn->stream);
  transport_conn_t *conn = t->client_conn;

  /* protocol ops registry and fail-fast endpoint config validation */
  const transport_protocol_ops_t *v2 =
      transport_protocol_ops_for(QLINQ_PROTOCOL_V2);
  CHECK(v2 == &qlinq_protocol_v2_ops);
  CHECK(v2->protocol == QLINQ_PROTOCOL_V2 &&
        v2->alpn_len == sizeof(TRANSPORT_ALPN) - 1U &&
        memcmp(v2->alpn, TRANSPORT_ALPN, v2->alpn_len) == 0);
  CHECK(v2->max_streams_bidi && v2->max_streams_bidi(t) == 1U);
  CHECK(v2->on_connection_service != NULL);
  const transport_protocol_ops_t *lite =
      transport_protocol_ops_for(QLINQ_PROTOCOL_MOQ_LITE_07);
  CHECK(lite == &qlinq_protocol_moq_lite_07_ops &&
        lite->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 && lite->alpn_len == 11U &&
        memcmp(lite->alpn, "moq-lite-07", 11U) == 0 &&
        lite->datagram_body_cap(t, conn) == 1200U);
  CHECK(transport_protocol_ops_for((qlinq_protocol_t)99) == NULL);
  CHECK(transport_protocol_datagram_overhead(t, conn) ==
        QLINQ_WIRE_FEC_HEADER_SIZE);
  CHECK(transport_protocol_datagram_body_cap(t, conn) == SIZE_MAX);

  qlinq_endpoint_config_t cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = 19869,
  };
  CHECK(cfg.protocol == QLINQ_PROTOCOL_V2);
  CHECK(transport_endpoint_config_valid(&cfg, true));
  cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  CHECK(transport_endpoint_config_valid(&cfg, true));
  cfg.group_delivery.enabled = true;
  CHECK(!transport_endpoint_config_valid(&cfg, true));
  cfg.group_delivery.enabled = false;
  cfg.protocol = (qlinq_protocol_t)99;
  CHECK(!transport_endpoint_config_valid(&cfg, true));

  /* datagram usable payload obeys both body_cap and overhead */
  size_t raw_limit = transport_datagram_payload_limit(conn, 0);
  CHECK(raw_limit > QLINQ_WIRE_FEC_HEADER_SIZE);
  CHECK(transport_protocol_usable_datagram_payload(conn, 0) ==
        raw_limit - QLINQ_WIRE_FEC_HEADER_SIZE);
  transport_protocol_ops_t capped_ops = qlinq_protocol_v2_ops;
  capped_ops.datagram_overhead = test_lite_overhead;
  capped_ops.datagram_body_cap = test_lite_body_cap;
  t->protocol_ops = &capped_ops;
  size_t expected_cap = raw_limit < 1200U ? raw_limit : 1200U;
  CHECK(transport_protocol_usable_datagram_payload(conn, 0) ==
        expected_cap - 32U);
  capped_ops.datagram_body_cap = test_tiny_body_cap;
  CHECK(transport_protocol_usable_datagram_payload(conn, 0) == 0);
  t->protocol_ops = &qlinq_protocol_v2_ops;

  /* multi-control-stream roles and protocol-neutral retained writes */
  quicly_sendbuf_t *primary_sb =
      &((transport_stream_ctx_t *)conn->stream->data)->streambuf.egress;
  if (primary_sb->bytes_written > conn->stream->sendstate.acked.ranges[0].end) {
    CHECK(acknowledge(conn->stream,
                      primary_sb->bytes_written -
                          conn->stream->sendstate.acked.ranges[0].end));
  }
  CHECK(!transport_conn_control_pending(conn));
  CHECK(!transport_conn_control_can_send(conn));

  quicly_stream_t *ctrl2 = NULL;
  CHECK(quicly_open_stream(conn->quic, &ctrl2, 1) == 0 && ctrl2 != NULL);
  CHECK(transport_stream_is_data(ctrl2) && !transport_stream_is_control(ctrl2));
  transport_stream_set_role(ctrl2, TRANSPORT_STREAM_ROLE_UNCLASSIFIED);
  CHECK(!transport_stream_is_control(ctrl2) &&
        !transport_stream_is_data(ctrl2));
  transport_stream_set_role(ctrl2, TRANSPORT_STREAM_ROLE_CONTROL);
  CHECK(transport_stream_is_control(ctrl2) && !transport_stream_is_data(ctrl2));
  const uint8_t p0[] = {0x10, 0x20};
  const uint8_t p1[] = {0x30, 0x40, 0x50};
  const uint8_t p2[] = {0x60};
  CHECK(transport_stream_write_retained(ctrl2, false, p0, sizeof(p0), p1,
                                        sizeof(p1), p2, sizeof(p2)));
  CHECK(transport_conn_control_pending(conn));
  CHECK(transport_conn_control_can_send(conn));
  uint8_t emitted[16] = {0};
  size_t emit_len = sizeof(emitted);
  int wrote_all = 0;
  ctrl2->callbacks->on_send_emit(ctrl2, 0, emitted, &emit_len, &wrote_all);
  const uint8_t expected_bytes[] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
  CHECK(emit_len == sizeof(expected_bytes) && wrote_all == 1 &&
        memcmp(emitted, expected_bytes, sizeof(expected_bytes)) == 0);

  /* switching ctrl2 to data unlinks it from conn->control_streams */
  transport_stream_set_role(ctrl2, TRANSPORT_STREAM_ROLE_DATA);
  CHECK(!transport_stream_is_control(ctrl2) && transport_stream_is_data(ctrl2));
  CHECK(!transport_conn_control_pending(conn));
  CHECK(!transport_conn_control_can_send(conn));

  /* re-link as control and verify teardown releases all retained bytes */
  transport_stream_set_role(ctrl2, TRANSPORT_STREAM_ROLE_CONTROL);
  CHECK(transport_conn_control_pending(conn));

  /* verify destroy_connection destroys streams before on_connection_close */
  test_teardown_order_t order = {0};
  transport_protocol_ops_t order_ops = qlinq_protocol_v2_ops;
  order_ops.on_stream_destroy = test_record_stream_destroy;
  order_ops.on_connection_close = test_record_conn_close;
  server->protocol_ops = &order_ops;
  CHECK(server->conn_count == 1 && server->conns[0]);
  server->conns[0]->proto_state = &order;
  transport_destroy(server);
  server = NULL;
  CHECK(order.stream_destroys >= 1 && order.conn_closes == 1 &&
        order.stream_destroyed_before_conn_close);
cleanup:
  if (t)
    t->protocol_ops = &qlinq_protocol_v2_ops;
  if (!dispose(t))
    failed = 1;
  transport_destroy(server);
  return failed;
}

static int moq_lite_session_edge_cases(void) {
  int failed = 0;
  transport_config_t scfg = transport_test_loopback_config(
      true, 19871, transport_test_ignore_event, NULL);
  scfg.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  transport_config_t ccfg = transport_test_loopback_config(
      false, 19871, transport_test_ignore_event, NULL);
  ccfg.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  transport_t *server = transport_create(&scfg);
  transport_t *client = transport_create(&ccfg);
  CHECK(server && client);

  for (size_t i = 0; i < 1000; i++) {
    transport_test_tick_pair(client, server, 0);
    if (server->conn_count == 1 && client->client_conn &&
        client->client_conn->quic_ready && server->conns[0]->quic_ready)
      break;
    usleep(1000);
  }
  CHECK(server->conn_count == 1 && server->conns[0] && client->client_conn);
  transport_conn_t *sconn = server->conns[0];
  sconn->authenticated = true;
  sconn->protocol_ready = true;

  /* unknown stream type resets only that stream, keeping session open */
  quicly_stream_t *unk = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 30, &unk) == 0 && unk);
  uint8_t unk_type = 0x55;
  CHECK(receive_bytes(unk, &unk_type, 1));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);

  /* early / unknown Track Datagram drops silently without closing session */
  uint8_t dg_buf[32];
  size_t dg_len = 0;
  const uint8_t dg_pay[] = "early";
  moq_lite_datagram_t dg = {.type = MOQ_LITE_DGRAM_TYPE_TRACK,
                            .subscribe_id = 999,
                            .timestamp = 1,
                            .payload = {dg_pay, sizeof(dg_pay) - 1U}};
  CHECK(moq_lite_encode_datagram(dg_buf, sizeof(dg_buf), 1200, &dg, &dg_len) ==
        MOQ_LITE_OK);
  server->protocol_ops->on_datagram(server, sconn,
                                    ptls_iovec_init(dg_buf, dg_len));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);

  /* duplicate Subscribe ID across SUBSCRIBE and DATAGRAMS -> PROTOCOL_VIOLATION
   */
  uint8_t buf[256];
  size_t tlen = 0, mlen = 0;
  quicly_stream_t *sub_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 16, &sub_s) == 0 && sub_s);
  moq_lite_subscribe_t sub = {
      .subscribe_id = 42,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"v", 1},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(buf, sizeof(buf), MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(buf + tlen, sizeof(buf) - tlen, &sub,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(sub_s, buf, tlen + mlen));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);

  /* backwards group_id rejected without corrupting active group */
  const uint8_t frame_pay[] = "abc";
  moq_object_t g5 = {.track_id = {.type = MOQ_TRACK_DATA,
                                  .flags = MOQ_TRACK_FLAG_RELIABLE,
                                  .name = "live/v"},
                     .group_id = 5,
                     .object_id = 0,
                     .data = frame_pay,
                     .size = sizeof(frame_pay) - 1U};
  CHECK(transport_publish_ex(server, &g5) == QLINQ_SEND_SENT);
  g5.group_id = 4;
  CHECK(transport_publish_ex(server, &g5) == QLINQ_SEND_INVALID);

  /* publish track advertisement: ANNOUNCE_REQUEST -> ANNOUNCE_START +
   * TRACKS -> TRACKS_ADD + unpublish -> ANNOUNCE_END */
  moq_track_id_t pub_tid = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_RELIABLE,
                            .name = "live/v"};
  server->protocol_ops->on_publish_track(server, &pub_tid, true);
  quicly_stream_t *peer_ann = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 34, &peer_ann) == 0 && peer_ann);
  moq_lite_announce_add_t ann_add = {.prefix = {(const uint8_t *)"live", 4},
                                     .hidden = 0};
  moq_lite_announce_request_t ann_req = {
      .more = 0, .add_count = 1, .adds = {ann_add}};
  CHECK(moq_lite_encode_varint(buf, sizeof(buf), MOQ_LITE_STREAM_UNI_ANNOUNCE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_announce_request(buf + tlen, sizeof(buf) - tlen,
                                         &ann_req, &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(peer_ann, buf, tlen + mlen));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);
  /* TRACKS request on "live" queues TRACKS_ADD("v") + SYNCED */
  quicly_stream_t *tracks_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 28, &tracks_s) == 0 && tracks_s);
  moq_lite_target_t tr_tgt = {.broadcast_path = {(const uint8_t *)"live", 4}};
  CHECK(moq_lite_encode_varint(buf, sizeof(buf), MOQ_LITE_STREAM_BIDI_TRACKS,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_tracks_req(buf + tlen, sizeof(buf) - tlen, &tr_tgt,
                                   &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(tracks_s, buf, tlen + mlen));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);
  transport_stream_ctx_t *tr_ctx = tracks_s->data;
  CHECK(tr_ctx && tr_ctx->retained_frame_bytes > 4U);
  server->protocol_ops->on_publish_track(server, &pub_tid, false);
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);

  /* truncated TRACK stream at FIN resets only that stream, not the session */
  quicly_stream_t *trunc_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 24, &trunc_s) == 0 && trunc_s);
  uint8_t trunc_track[] = {MOQ_LITE_STREAM_BIDI_TRACK, 20, 1, 'a'};
  CHECK(receive_ingress_range(trunc_s, 0, trunc_track, sizeof(trunc_track),
                              true));
  trunc_s->callbacks->on_receive(trunc_s, 0, trunc_track, 0);
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING);
  CHECK(quicly_sendstate_is_open(&trunc_s->sendstate) == 0);

  /* duplicate Subscribe ID across SUBSCRIBE and DATAGRAMS -> PROTOCOL_VIOLATION
   */
  quicly_stream_t *dg_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 20, &dg_s) == 0 && dg_s);
  moq_lite_datagrams_req_t dreq = {
      .subscribe_id = 42, /* collides with SUBSCRIBE ID 42 */
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"d", 1},
      .subscriber_priority = 128,
  };
  CHECK(moq_lite_encode_varint(buf, sizeof(buf), MOQ_LITE_STREAM_BIDI_DATAGRAMS,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_datagrams_req(buf + tlen, sizeof(buf) - tlen, &dreq,
                                      &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(dg_s, buf, tlen + mlen));
  CHECK(quicly_get_state(sconn->quic) >= QUICLY_STATE_CLOSING);
  CHECK(QUICLY_ERROR_GET_ERROR_CODE(
            quicly_get_close_reason(sconn->quic, NULL, NULL, NULL)) ==
        MOQ_LITE_SESSION_PROTOCOL_VIOLATION);

  /* malformed ANNOUNCE_UPDATE on client triggers PROTOCOL_VIOLATION */
  quicly_stream_t *ann_s = NULL;
  transport_conn_t *cconn = client->client_conn;
  CHECK(quicly_get_or_open_stream(cconn->quic, 35, &ann_s) == 0 && ann_s);
  /* STREAM_TYPE(0x3) + ANNOUNCE_UPDATE(0x2) + len(7) + invalid flags(0x80) */
  const uint8_t bad_ann[] = {MOQ_LITE_STREAM_UNI_ANNOUNCE,
                             MOQ_LITE_ANNOUNCE_UPDATE,
                             7,
                             0,
                             1,
                             1,
                             0,
                             0x80,
                             128,
                             0};
  CHECK(receive_bytes(ann_s, bad_ann, sizeof(bad_ann)));
  CHECK(quicly_get_state(cconn->quic) >= QUICLY_STATE_CLOSING);
  CHECK(QUICLY_ERROR_GET_ERROR_CODE(
            quicly_get_close_reason(cconn->quic, NULL, NULL, NULL)) ==
        MOQ_LITE_SESSION_PROTOCOL_VIOLATION);
  transport_destroy(client);
  transport_destroy(server);
  client = NULL;
  server = NULL;

  /* second pair: duplicate SETUP stream closes session with PROTOCOL_VIOLATION
   */
  server = transport_create(&scfg);
  client = transport_create(&ccfg);
  CHECK(server && client);
  for (size_t i = 0; i < 1000; i++) {
    transport_test_tick_pair(client, server, 0);
    if (server->conn_count == 1 && client->client_conn &&
        client->client_conn->quic_ready && server->conns[0]->quic_ready)
      break;
    usleep(1000);
  }
  CHECK(server->conn_count == 1 && server->conns[0] && client->client_conn);
  quicly_stream_t *dup_setup = NULL;
  cconn = client->client_conn;
  CHECK(quicly_get_or_open_stream(cconn->quic, 31, &dup_setup) == 0 &&
        dup_setup);
  uint8_t setup_type = MOQ_LITE_STREAM_UNI_SETUP;
  CHECK(receive_bytes(dup_setup, &setup_type, 1));
  CHECK(quicly_get_state(cconn->quic) >= QUICLY_STATE_CLOSING);
  CHECK(QUICLY_ERROR_GET_ERROR_CODE(
            quicly_get_close_reason(cconn->quic, NULL, NULL, NULL)) ==
        MOQ_LITE_SESSION_PROTOCOL_VIOLATION);
cleanup:
  transport_destroy(client);
  transport_destroy(server);
  return failed;
}

typedef struct {
  size_t count;
  size_t track_ends;
  size_t lost;
  uint8_t payloads[8];
  size_t sizes[8];
} lite_rx_obs_t;

static void observe_lite_objects(void *data, const transport_event_t *event) {
  lite_rx_obs_t *obs = data;
  if (!obs || !event)
    return;
  if (event->type == TRANSPORT_EVENT_TRACK_END)
    obs->track_ends++;
  if (event->type == TRANSPORT_EVENT_OBJECT_LOST)
    obs->lost++;
  if (event->type == TRANSPORT_EVENT_OBJECT && obs->count < 8) {
    obs->sizes[obs->count] = event->object.size;
    obs->payloads[obs->count] = (event->object.size > 0 && event->object.data)
                                    ? event->object.data[0]
                                    : 0;
    obs->count++;
  }
}

static int moq_lite_review_regressions(void) {
  int failed = 0;
  lite_rx_obs_t cobs = {0};
  transport_config_t scfg = transport_test_loopback_config(
      true, 19873, transport_test_ignore_event, NULL);
  scfg.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  transport_config_t ccfg =
      transport_test_loopback_config(false, 19873, observe_lite_objects, &cobs);
  ccfg.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  transport_t *server = transport_create(&scfg);
  transport_t *client = transport_create(&ccfg);
  CHECK(server && client);

  for (size_t i = 0; i < 1000; i++) {
    transport_test_tick_pair(client, server, 0);
    if (server->conn_count == 1 && client->client_conn &&
        client->client_conn->quic_ready && server->conns[0]->quic_ready)
      break;
    usleep(1000);
  }
  CHECK(server->conn_count == 1 && server->conns[0] && client->client_conn);
  transport_conn_t *sconn = server->conns[0];
  transport_conn_t *cconn = client->client_conn;
  sconn->authenticated = sconn->protocol_ready = true;
  cconn->authenticated = cconn->protocol_ready = true;

  /* 1. Timed GROUP arriving before TRACK_INFO buffers and decodes cleanly */
  moq_track_id_t timed_track = {.type = MOQ_TRACK_DATA,
                                .flags = MOQ_TRACK_FLAG_RELIABLE,
                                .name = "live/timed"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &timed_track));
  /* find client's TRACK stream (client bidi stream opened for sub_id=1) */
  quicly_stream_t *track_s = NULL;
  for (uint64_t sid = 0; sid <= 16; sid += 4) {
    quicly_stream_t *cand = quicly_get_stream(cconn->quic, sid);
    if (cand && cand->data) {
      uint8_t type = 0;
      size_t len = 1;
      int wrote_all = 0;
      cand->callbacks->on_send_emit(cand, 0, &type, &len, &wrote_all);
      if (len == 1 && type == MOQ_LITE_STREAM_BIDI_TRACK) {
        track_s = cand;
        break;
      }
    }
  }
  CHECK(track_s != NULL);

  /* inject timed GROUP (frame 0 = 0x41, frame 1 ts_delta=5 payload=0x42)
   * BEFORE TRACK_INFO arrives */
  quicly_stream_t *grp_s = NULL;
  CHECK(quicly_get_or_open_stream(cconn->quic, 39, &grp_s) == 0 && grp_s);
  uint8_t gbuf[128];
  size_t pos = 0, n = 0;
  moq_lite_group_t grp = {
      .subscribe_id = 1, .group_start = 10, .frame_start = 0};
  CHECK(moq_lite_encode_varint(gbuf + pos, sizeof(gbuf) - pos,
                               MOQ_LITE_STREAM_UNI_GROUP, &n) == MOQ_LITE_OK);
  pos += n;
  CHECK(moq_lite_encode_group(gbuf + pos, sizeof(gbuf) - pos, &grp, &n) ==
        MOQ_LITE_OK);
  pos += n;
  /* frame 0: payload len 1 (encoded as 2), no ts_delta, byte 0x41 */
  CHECK(moq_lite_encode_frame_header(gbuf + pos, sizeof(gbuf) - pos, 1, false,
                                     0, false, 0, &n) == MOQ_LITE_OK);
  pos += n;
  gbuf[pos++] = 0x41;
  /* frame 1: payload len 1 (encoded as 2), ts_delta=5, byte 0x42 */
  CHECK(moq_lite_encode_frame_header(gbuf + pos, sizeof(gbuf) - pos, 1, true, 5,
                                     false, 0, &n) == MOQ_LITE_OK);
  pos += n;
  gbuf[pos++] = 0x42;
  CHECK(receive_bytes(grp_s, gbuf, pos));
  /* must remain buffered until TRACK_INFO supplies timescale */
  CHECK(cobs.count == 0);

  moq_lite_track_info_t tinfo = {.publisher_priority = 128,
                                 .timescale = 1000,
                                 .compression = MOQ_LITE_COMPRESSION_NONE};
  uint8_t ibuf[32];
  size_t ilen = 0;
  CHECK(moq_lite_encode_track_info(ibuf, sizeof(ibuf), &tinfo, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(track_s, ibuf, ilen));
  CHECK(cobs.count == 2 && cobs.sizes[0] == 1 && cobs.payloads[0] == 0x41 &&
        cobs.sizes[1] == 1 && cobs.payloads[1] == 0x42);

  /* timed GROUP_END is relative to last frame timestamp (10 + 5 + 5 = 20)
   * and must wait for stream FIN before settling */
  quicly_stream_t *timed_ctrl = quicly_get_stream(cconn->quic, 0);
  CHECK(timed_ctrl != NULL);
  moq_lite_subscribe_start_t timed_start = {
      .range_start = {true, 10}, .largest_type = MOQ_LITE_LARGEST_EMPTY};
  CHECK(moq_lite_encode_subscribe_start(ibuf, sizeof(ibuf), &timed_start,
                                        &ilen) == MOQ_LITE_OK);
  CHECK(receive_bytes(timed_ctrl, ibuf, ilen));
  CHECK(moq_lite_encode_group_end(ibuf, sizeof(ibuf), 5, &ilen) == MOQ_LITE_OK);
  CHECK(receive_bytes(grp_s, ibuf, ilen));
  moq_lite_subscribe_end_t timed_end = {.group_end = 20};
  CHECK(moq_lite_encode_subscribe_end(ibuf, sizeof(ibuf), &timed_end, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(timed_ctrl, ibuf, ilen));
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(cobs.track_ends == 0);
  CHECK(receive_ingress_range(grp_s, (size_t)grp_s->recvstate.data_off,
                              (const uint8_t *)"", 0, true));
  grp_s->callbacks->on_receive(grp_s, 0, (const uint8_t *)"", 0);
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(cobs.track_ends == 1 &&
        !quicly_sendstate_is_open(&timed_ctrl->sendstate));

  /* zero-duration single-frame group (end_delta=0) settles after FIN */
  moq_track_id_t zero_track = {.type = MOQ_TRACK_DATA,
                               .flags = MOQ_TRACK_FLAG_RELIABLE,
                               .name = "live/zero"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &zero_track));
  quicly_stream_t *zero_ctrl = quicly_get_stream(cconn->quic, 8);
  quicly_stream_t *zero_meta = quicly_get_stream(cconn->quic, 12);
  CHECK(zero_ctrl && zero_meta);
  moq_lite_track_info_t zinfo = {.publisher_priority = 128,
                                 .timescale = 1000,
                                 .compression = MOQ_LITE_COMPRESSION_NONE};
  CHECK(moq_lite_encode_track_info(ibuf, sizeof(ibuf), &zinfo, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(zero_meta, ibuf, ilen));
  CHECK(moq_lite_encode_subscribe_start(ibuf, sizeof(ibuf), &timed_start,
                                        &ilen) == MOQ_LITE_OK);
  CHECK(receive_bytes(zero_ctrl, ibuf, ilen));
  quicly_stream_t *zgrp_s = NULL;
  CHECK(quicly_get_or_open_stream(cconn->quic, 47, &zgrp_s) == 0 && zgrp_s);
  moq_lite_group_t zgrp = {
      .subscribe_id = 2, .group_start = 10, .frame_start = 0};
  pos = 0;
  gbuf[pos++] = MOQ_LITE_STREAM_UNI_GROUP;
  CHECK(moq_lite_encode_group(gbuf + pos, sizeof(gbuf) - pos, &zgrp, &n) ==
        MOQ_LITE_OK);
  pos += n;
  CHECK(moq_lite_encode_frame_header(gbuf + pos, sizeof(gbuf) - pos, 1, false,
                                     0, false, 0, &n) == MOQ_LITE_OK);
  pos += n;
  gbuf[pos++] = 0x55;
  CHECK(moq_lite_encode_group_end(gbuf + pos, sizeof(gbuf) - pos, 0, &n) ==
        MOQ_LITE_OK);
  pos += n;
  CHECK(receive_ingress_range(zgrp_s, 0, gbuf, pos, true));
  zgrp_s->callbacks->on_receive(zgrp_s, 0, gbuf, 0);
  moq_lite_subscribe_end_t zero_end = {.group_end = 11};
  CHECK(moq_lite_encode_subscribe_end(ibuf, sizeof(ibuf), &zero_end, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(zero_ctrl, ibuf, ilen));
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(cobs.track_ends == 2 && cobs.count == 3 && cobs.payloads[2] == 0x55);

  /* empty track with SUBSCRIBE_END(0) alone settles without SUBSCRIBE_START */
  moq_track_id_t empty_track = {.type = MOQ_TRACK_DATA,
                                .flags = MOQ_TRACK_FLAG_RELIABLE,
                                .name = "live/empty"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &empty_track));
  quicly_stream_t *empty_ctrl = quicly_get_stream(cconn->quic, 16);
  quicly_stream_t *empty_meta = quicly_get_stream(cconn->quic, 20);
  CHECK(empty_ctrl && empty_meta);
  moq_lite_subscribe_end_t empty_end = {.group_end = 0};
  CHECK(moq_lite_encode_subscribe_end(ibuf, sizeof(ibuf), &empty_end, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(empty_ctrl, ibuf, ilen));
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(cobs.track_ends == 3 &&
        !quicly_sendstate_is_open(&empty_ctrl->sendstate) &&
        !quicly_sendstate_is_open(&empty_meta->sendstate));

  /* datagram subscription closes send side on publisher FIN after INFO and
   * drops any datagrams arriving after TRACK_END */
  moq_track_id_t dg_fin_track = {
      .type = MOQ_TRACK_DATA, .flags = 0, .name = "live/dgfin"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &dg_fin_track));
  quicly_stream_t *dg_ctrl = quicly_get_stream(cconn->quic, 24);
  CHECK(dg_ctrl != NULL);
  moq_lite_datagrams_info_t dinfo = {.publisher_priority = 128, .timescale = 0};
  CHECK(moq_lite_encode_datagrams_info(ibuf, sizeof(ibuf), &dinfo, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_ingress_range(dg_ctrl, 0, ibuf, ilen, true));
  dg_ctrl->callbacks->on_receive(dg_ctrl, 0, ibuf, 0);
  CHECK(!quicly_sendstate_is_open(&dg_ctrl->sendstate) && cobs.track_ends == 4);
  uint8_t late_dg[32];
  size_t late_dg_len = 0;
  uint8_t late_pay[1] = {0x99};
  moq_lite_datagram_t dg_msg = {.type = MOQ_LITE_DGRAM_TYPE_TRACK,
                                .subscribe_id = 4,
                                .timestamp = 1,
                                .payload = {late_pay, 1}};
  CHECK(moq_lite_encode_datagram(late_dg, sizeof(late_dg),
                                 MOQ_LITE_MAX_DATAGRAM_BYTES, &dg_msg,
                                 &late_dg_len) == MOQ_LITE_OK);
  client->protocol_ops->on_datagram(client, cconn,
                                    ptls_iovec_init(late_dg, late_dg_len));
  CHECK(cobs.count == 3);

  /* SUBSCRIBE_START can precede a NOT_SUPPORTED response to TRACK.
   * Buffered frames must still drain when the fallback becomes known. */
  moq_track_id_t fallback = {.type = MOQ_TRACK_DATA,
                             .flags = MOQ_TRACK_FLAG_RELIABLE,
                             .name = "live/fallback"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &fallback));
  quicly_stream_t *control = quicly_get_stream(cconn->quic, 28);
  quicly_stream_t *metadata = quicly_get_stream(cconn->quic, 32);
  CHECK(control && metadata);
  moq_lite_subscribe_start_t start = {.range_start = {true, 0},
                                      .largest_type = MOQ_LITE_LARGEST_EMPTY};
  CHECK(moq_lite_encode_subscribe_start(ibuf, sizeof(ibuf), &start, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(control, ibuf, ilen));
  CHECK(quicly_get_or_open_stream(cconn->quic, 43, &grp_s) == 0 && grp_s);
  grp.subscribe_id = 5;
  pos = 0;
  gbuf[pos++] = MOQ_LITE_STREAM_UNI_GROUP;
  CHECK(moq_lite_encode_group(gbuf + pos, sizeof(gbuf) - pos, &grp, &n) ==
        MOQ_LITE_OK);
  pos += n;
  CHECK(moq_lite_encode_frame_header(gbuf + pos, sizeof(gbuf) - pos, 1, false,
                                     0, false, 0, &n) == MOQ_LITE_OK);
  pos += n;
  gbuf[pos++] = 0x43;
  CHECK(receive_bytes(grp_s, gbuf, pos));
  CHECK(cobs.count == 3);
  client->protocol_ops->on_stream_reset(
      client, cconn, metadata,
      QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(MOQ_LITE_STREAM_NOT_SUPPORTED));
  CHECK(cobs.count == 4 && cobs.payloads[3] == 0x43);

  /* delayed group arriving after DROP [0,1) + END(1) emits zero records */
  moq_track_id_t drop_track = {.type = MOQ_TRACK_DATA,
                               .flags = MOQ_TRACK_FLAG_RELIABLE,
                               .name = "live/dropdelay"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &drop_track));
  quicly_stream_t *drop_ctrl = quicly_get_stream(cconn->quic, 36);
  quicly_stream_t *drop_meta = quicly_get_stream(cconn->quic, 40);
  CHECK(drop_ctrl && drop_meta);
  moq_lite_track_info_t dti = {.publisher_priority = 128,
                               .timescale = 0,
                               .compression = MOQ_LITE_COMPRESSION_NONE};
  CHECK(moq_lite_encode_track_info(ibuf, sizeof(ibuf), &dti, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(drop_meta, ibuf, ilen));
  CHECK(moq_lite_encode_subscribe_start(ibuf, sizeof(ibuf), &start, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(drop_ctrl, ibuf, ilen));
  moq_lite_subscribe_span_t drop01 = {.group_start = 0, .group_end = 1};
  CHECK(moq_lite_encode_subscribe_span(ibuf, sizeof(ibuf),
                                       MOQ_LITE_SUBSCRIBE_DROP, &drop01,
                                       &ilen) == MOQ_LITE_OK);
  CHECK(receive_bytes(drop_ctrl, ibuf, ilen));
  moq_lite_subscribe_end_t drop_end = {.group_end = 1};
  CHECK(moq_lite_encode_subscribe_end(ibuf, sizeof(ibuf), &drop_end, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(drop_ctrl, ibuf, ilen));
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(cobs.track_ends == 5);
  quicly_stream_t *late_grp = NULL;
  CHECK(quicly_get_or_open_stream(cconn->quic, 51, &late_grp) == 0 && late_grp);
  moq_lite_group_t lgrp = {
      .subscribe_id = 6, .group_start = 0, .frame_start = 0};
  pos = 0;
  gbuf[pos++] = MOQ_LITE_STREAM_UNI_GROUP;
  CHECK(moq_lite_encode_group(gbuf + pos, sizeof(gbuf) - pos, &lgrp, &n) ==
        MOQ_LITE_OK);
  pos += n;
  CHECK(moq_lite_encode_frame_header(gbuf + pos, sizeof(gbuf) - pos, 1, false,
                                     0, false, 0, &n) == MOQ_LITE_OK);
  pos += n;
  gbuf[pos++] = 0x77;
  CHECK(receive_bytes(late_grp, gbuf, pos));
  CHECK(cobs.count == 4);

  /* oversized frame with FIN already arrived reports loss and settles END */
  size_t saved_limit = client->limits.max_reliable_record_bytes;
  client->limits.max_reliable_record_bytes = 64;
  moq_track_id_t big_track = {.type = MOQ_TRACK_DATA,
                              .flags = MOQ_TRACK_FLAG_RELIABLE,
                              .name = "live/toobig"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &big_track));
  quicly_stream_t *big_ctrl = quicly_get_stream(cconn->quic, 44);
  quicly_stream_t *big_meta = quicly_get_stream(cconn->quic, 48);
  CHECK(big_ctrl && big_meta);
  CHECK(moq_lite_encode_track_info(ibuf, sizeof(ibuf), &dti, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(big_meta, ibuf, ilen));
  CHECK(moq_lite_encode_subscribe_start(ibuf, sizeof(ibuf), &start, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(big_ctrl, ibuf, ilen));
  quicly_stream_t *big_grp = NULL;
  CHECK(quicly_get_or_open_stream(cconn->quic, 55, &big_grp) == 0 && big_grp);
  uint8_t big_wire[256];
  moq_lite_group_t bgrp = {
      .subscribe_id = 7, .group_start = 0, .frame_start = 0};
  pos = 0;
  big_wire[pos++] = MOQ_LITE_STREAM_UNI_GROUP;
  CHECK(moq_lite_encode_group(big_wire + pos, sizeof(big_wire) - pos, &bgrp,
                              &n) == MOQ_LITE_OK);
  pos += n;
  CHECK(moq_lite_encode_frame_header(big_wire + pos, sizeof(big_wire) - pos,
                                     128, false, 0, false, 0,
                                     &n) == MOQ_LITE_OK);
  pos += n;
  memset(big_wire + pos, 0xaa, 128);
  pos += 128;
  CHECK(moq_lite_encode_group_end(big_wire + pos, sizeof(big_wire) - pos, 1,
                                  &n) == MOQ_LITE_OK);
  pos += n;
  CHECK(receive_ingress_range(big_grp, 0, big_wire, pos, true));
  big_grp->callbacks->on_receive(big_grp, 0, big_wire, 0);
  CHECK(moq_lite_encode_subscribe_end(ibuf, sizeof(ibuf), &drop_end, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(big_ctrl, ibuf, ilen));
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(cobs.lost >= 1 && cobs.track_ends == 6 &&
        !quicly_sendstate_is_open(&big_ctrl->sendstate));

  /* delayed TRACK_INFO after oversized detached group reports loss without
   * closing the session */
  moq_track_id_t delay_big_track = {.type = MOQ_TRACK_DATA,
                                    .flags = MOQ_TRACK_FLAG_RELIABLE,
                                    .name = "live/delaybig"};
  CHECK(client->protocol_ops->subscribe(client, cconn, &delay_big_track));
  quicly_stream_t *db_ctrl = quicly_get_stream(cconn->quic, 52);
  quicly_stream_t *db_meta = quicly_get_stream(cconn->quic, 56);
  CHECK(db_ctrl && db_meta);
  CHECK(moq_lite_encode_subscribe_start(ibuf, sizeof(ibuf), &start, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(db_ctrl, ibuf, ilen));
  quicly_stream_t *db_grp = NULL;
  CHECK(quicly_get_or_open_stream(cconn->quic, 59, &db_grp) == 0 && db_grp);
  moq_lite_group_t dbgrp = {
      .subscribe_id = 8, .group_start = 0, .frame_start = 0};
  pos = 0;
  big_wire[pos++] = MOQ_LITE_STREAM_UNI_GROUP;
  CHECK(moq_lite_encode_group(big_wire + pos, sizeof(big_wire) - pos, &dbgrp,
                              &n) == MOQ_LITE_OK);
  pos += n;
  CHECK(moq_lite_encode_frame_header(big_wire + pos, sizeof(big_wire) - pos,
                                     128, false, 0, false, 0,
                                     &n) == MOQ_LITE_OK);
  pos += n;
  memset(big_wire + pos, 0xbb, 128);
  pos += 128;
  CHECK(moq_lite_encode_group_end(big_wire + pos, sizeof(big_wire) - pos, 1,
                                  &n) == MOQ_LITE_OK);
  pos += n;
  CHECK(receive_ingress_range(db_grp, 0, big_wire, pos, true));
  db_grp->callbacks->on_receive(db_grp, 0, big_wire, 0);
  /* simulate stream close/destroy before TRACK_INFO arrives (detached group) */
  client->protocol_ops->on_stream_destroy(client, cconn, db_grp, 0);
  size_t lost_before = cobs.lost;
  CHECK(moq_lite_encode_track_info(ibuf, sizeof(ibuf), &dti, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(db_meta, ibuf, ilen));
  CHECK(moq_lite_encode_subscribe_end(ibuf, sizeof(ibuf), &drop_end, &ilen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(db_ctrl, ibuf, ilen));
  client->protocol_ops->on_connection_service(client, cconn);
  CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
        cobs.lost == lost_before + 1 && cobs.track_ends == 7);
  client->limits.max_reliable_record_bytes = saved_limit;

  /* 2. Identity pin mismatch rejected on SUBSCRIBE and DATAGRAMS */
  uint8_t bad_id[32];
  memset(bad_id, 'z', sizeof(bad_id));
  uint8_t sbuf[256];
  size_t tlen = 0, mlen = 0;
  quicly_stream_t *bad_sub = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 40, &bad_sub) == 0 && bad_sub);
  moq_lite_subscribe_t sub_bad_id = {
      .subscribe_id = 100,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4},
                 .identity = {bad_id, sizeof(bad_id)}},
      .track_name = {(const uint8_t *)"v", 1},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_bad_id,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(bad_sub, sbuf, tlen + mlen));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING &&
        quicly_sendstate_is_open(&bad_sub->sendstate) == 0);

  quicly_stream_t *bad_dg = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 44, &bad_dg) == 0 && bad_dg);
  moq_lite_datagrams_req_t dg_bad_id = {
      .subscribe_id = 101,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4},
                 .identity = {bad_id, sizeof(bad_id)}},
      .track_name = {(const uint8_t *)"d", 1},
      .subscriber_priority = 128,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_DATAGRAMS,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_datagrams_req(sbuf + tlen, sizeof(sbuf) - tlen,
                                      &dg_bad_id, &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(bad_dg, sbuf, tlen + mlen));
  CHECK(quicly_get_state(sconn->quic) < QUICLY_STATE_CLOSING &&
        quicly_sendstate_is_open(&bad_dg->sendstate) == 0);

  /* 3. Empty bounded range receives nothing; meta=1 omits payload bytes */
  quicly_stream_t *empty_rng_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 48, &empty_rng_s) == 0 &&
        empty_rng_s);
  moq_lite_subscribe_t sub_empty = {
      .subscribe_id = 102,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"r", 1},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_TIME, .timestamp = 10},
                  .end = {.type = MOQ_LITE_ANCHOR_TIME, .timestamp = 5}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_empty,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(empty_rng_s, sbuf, tlen + mlen));

  const uint8_t pay16[] = "0123456789abcdef";
  moq_object_t robj = {.track_id = {.type = MOQ_TRACK_DATA,
                                    .flags = MOQ_TRACK_FLAG_RELIABLE,
                                    .name = "live/r"},
                       .group_id = 7,
                       .object_id = 0,
                       .data = pay16,
                       .size = sizeof(pay16) - 1U};
  /* empty range does not match group 7 */
  CHECK(transport_publish_ex(server, &robj) == QLINQ_SEND_NO_SUBSCRIBERS);

  /* meta=1 subscription emits header only (never 16-byte payload) */
  quicly_stream_t *meta_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 52, &meta_s) == 0 && meta_s);
  moq_lite_subscribe_t sub_meta = {
      .subscribe_id = 103,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"m", 1},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 1,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_meta,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(meta_s, sbuf, tlen + mlen));

  uint8_t big_pay[256];
  memset(big_pay, 0xaa, sizeof(big_pay));
  moq_object_t mobj = {.track_id = {.type = MOQ_TRACK_DATA,
                                    .flags = MOQ_TRACK_FLAG_RELIABLE,
                                    .name = "live/m"},
                       .group_id = 1,
                       .object_id = 0,
                       .data = big_pay,
                       .size = sizeof(big_pay)};
  size_t before_bytes = server->stats.ep.stream_egress_bytes;
  CHECK(transport_publish_ex(server, &mobj) == QLINQ_SEND_SENT);
  /* header-only metadata frame uses far less than 256 bytes */
  CHECK(server->stats.ep.stream_egress_bytes - before_bytes < 160U);

  /* 4. Future range does not advance publication state on widen or finish */
  quicly_stream_t *fut_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 56, &fut_s) == 0 && fut_s);
  moq_lite_subscribe_t sub_fut = {
      .subscribe_id = 104,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"fut", 3},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_TIME, .timestamp = 10},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_fut,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(fut_s, sbuf, tlen + mlen));
  moq_lite_subscribe_update_t widen = {
      .remove_count = 1,
      .remove_ids = {0},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
  };
  CHECK(moq_lite_encode_subscribe_update(sbuf, sizeof(sbuf), &widen, &mlen) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(fut_s, sbuf, mlen));
  moq_object_t fut_obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                       .flags = MOQ_TRACK_FLAG_RELIABLE,
                                       .name = "live/fut"},
                          .group_id = 0,
                          .object_id = 0,
                          .data = pay16,
                          .size = 4};
  CHECK(transport_publish_ex(server, &fut_obj) == QLINQ_SEND_SENT);

  quicly_stream_t *fut_empty_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 60, &fut_empty_s) == 0 &&
        fut_empty_s);
  moq_lite_subscribe_t sub_fut_empty = sub_fut;
  sub_fut_empty.subscribe_id = 105;
  sub_fut_empty.track_name = (moq_lite_bytes_t){(const uint8_t *)"fute", 4};
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen,
                                  &sub_fut_empty, &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(fut_empty_s, sbuf, tlen + mlen));
  moq_track_id_t fute_track = {.type = MOQ_TRACK_DATA,
                               .flags = MOQ_TRACK_FLAG_RELIABLE,
                               .name = "live/fute"};
  CHECK(server->protocol_ops->finish_track(server, &fute_track));
  uint8_t ctrl_out[256];
  size_t ctrl_len = sizeof(ctrl_out);
  int wrote_all = 0;
  fut_empty_s->callbacks->on_send_emit(fut_empty_s, 0, ctrl_out, &ctrl_len,
                                       &wrote_all);
  bool saw_end0 = false;
  for (size_t off = 0; off < ctrl_len;) {
    uint64_t mtype = 0;
    moq_lite_bytes_t mbody = {0};
    size_t used = 0;
    CHECK(moq_lite_peek_typed_message(ctrl_out + off, ctrl_len - off, &mtype,
                                      &mbody, &used) == MOQ_LITE_OK);
    if (mtype == MOQ_LITE_SUBSCRIBE_END) {
      moq_lite_subscribe_end_t ev_end = {0};
      CHECK(moq_lite_decode_subscribe_end_body(mbody.data, mbody.len,
                                               &ev_end) == MOQ_LITE_OK);
      CHECK(ev_end.group_end == 0);
      saw_end0 = true;
    }
    off += used;
  }
  CHECK(saw_end0);

  /* 5. STOP_SENDING(EVICTED) abandons group (no duplicate stream, emits DROP)
   */
  quicly_stream_t *stop_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 64, &stop_s) == 0 && stop_s);
  moq_lite_subscribe_t sub_stop = {
      .subscribe_id = 106,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"stop", 4},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_stop,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(stop_s, sbuf, tlen + mlen));
  uint64_t max_uni_before = 0;
  for (uint64_t sid = 3; sid < 200; sid += 4) {
    if (quicly_get_stream(sconn->quic, sid))
      max_uni_before = sid;
  }
  moq_object_t stop_obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                        .flags = MOQ_TRACK_FLAG_RELIABLE,
                                        .name = "live/stop"},
                           .group_id = 0,
                           .object_id = 0,
                           .data = pay16,
                           .size = 4};
  CHECK(transport_publish_ex(server, &stop_obj) == QLINQ_SEND_SENT);
  quicly_stream_t *stop_gs = NULL;
  for (uint64_t sid = max_uni_before + 4; sid < 200; sid += 4) {
    quicly_stream_t *cand = quicly_get_stream(sconn->quic, sid);
    if (cand) {
      stop_gs = cand;
      break;
    }
  }
  CHECK(stop_gs != NULL);
  server->protocol_ops->on_stream_stop_sending(
      server, sconn, stop_gs,
      QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(MOQ_LITE_STREAM_EVICTED));
  /* next frame in group 0 must not open a second group-0 stream */
  stop_obj.object_id = 1;
  CHECK(transport_publish_ex(server, &stop_obj) == QLINQ_SEND_NO_SUBSCRIBERS);
  /* advancing to group 1 succeeds and emits SUBSCRIBE_DROP [0, 1) */
  stop_obj.group_id = 1;
  stop_obj.object_id = 0;
  CHECK(transport_publish_ex(server, &stop_obj) == QLINQ_SEND_SENT);
  ctrl_len = sizeof(ctrl_out);
  wrote_all = 0;
  stop_s->callbacks->on_send_emit(stop_s, 0, ctrl_out, &ctrl_len, &wrote_all);
  bool saw_drop01 = false;
  for (size_t off = 0; off < ctrl_len;) {
    uint64_t mtype = 0;
    moq_lite_bytes_t mbody = {0};
    size_t used = 0;
    CHECK(moq_lite_peek_typed_message(ctrl_out + off, ctrl_len - off, &mtype,
                                      &mbody, &used) == MOQ_LITE_OK);
    if (mtype == MOQ_LITE_SUBSCRIBE_DROP) {
      moq_lite_subscribe_span_t sp = {0};
      CHECK(moq_lite_decode_subscribe_span_body(mtype, mbody.data, mbody.len,
                                                &sp) == MOQ_LITE_OK);
      if (sp.group_start == 0 && sp.group_end == 1)
        saw_drop01 = true;
    }
    off += used;
  }
  CHECK(saw_drop01);

  /* 6. Mid-group Position(6,1) subscription does not block existing viewer */
  quicly_stream_t *pos_a_s = NULL, *pos_b_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 68, &pos_a_s) == 0 && pos_a_s);
  moq_lite_subscribe_t sub_pos_a = {
      .subscribe_id = 107,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"pos6", 4},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_pos_a,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(pos_a_s, sbuf, tlen + mlen));
  moq_object_t pos_obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                       .flags = MOQ_TRACK_FLAG_RELIABLE,
                                       .name = "live/pos6"},
                          .group_id = 6,
                          .object_id = 0,
                          .data = pay16,
                          .size = 4};
  CHECK(transport_publish_ex(server, &pos_obj) == QLINQ_SEND_SENT);
  CHECK(quicly_get_or_open_stream(sconn->quic, 72, &pos_b_s) == 0 && pos_b_s);
  moq_lite_subscribe_t sub_pos_b = sub_pos_a;
  sub_pos_b.subscribe_id = 108;
  sub_pos_b.ranges[0].start = (moq_lite_anchor_t){
      .type = MOQ_LITE_ANCHOR_POSITION, .timestamp = 6, .frame = 1};
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_pos_b,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(pos_b_s, sbuf, tlen + mlen));
  pos_obj.object_id = 1;
  CHECK(transport_publish_ex(server, &pos_obj) == QLINQ_SEND_SENT);

  /* 7. Bounded [Time(0), Time(0)] + FIN finishes once publisher passes it */
  quicly_stream_t *bnd_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 76, &bnd_s) == 0 && bnd_s);
  moq_lite_subscribe_t sub_bnd = {
      .subscribe_id = 109,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"bnd", 3},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_TIME, .timestamp = 0},
                  .end = {.type = MOQ_LITE_ANCHOR_TIME, .timestamp = 0}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_bnd,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_ingress_range(bnd_s, 0, sbuf, tlen + mlen, true));
  bnd_s->callbacks->on_receive(bnd_s, 0, sbuf, 0);
  max_uni_before = 0;
  for (uint64_t sid = 3; sid < 200; sid += 4) {
    if (quicly_get_stream(sconn->quic, sid))
      max_uni_before = sid;
  }
  moq_object_t bnd_obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                       .flags = MOQ_TRACK_FLAG_RELIABLE,
                                       .name = "live/bnd"},
                          .group_id = 0,
                          .object_id = 0,
                          .data = pay16,
                          .size = 4};
  CHECK(transport_publish_ex(server, &bnd_obj) == QLINQ_SEND_SENT);
  quicly_stream_t *bnd_gs = NULL;
  for (uint64_t sid = max_uni_before + 4; sid < 200; sid += 4) {
    quicly_stream_t *cand = quicly_get_stream(sconn->quic, sid);
    if (cand) {
      bnd_gs = cand;
      break;
    }
  }
  CHECK(bnd_gs != NULL && quicly_sendstate_is_open(&bnd_gs->sendstate) &&
        quicly_sendstate_is_open(&bnd_s->sendstate));
  bnd_obj.group_id = 1;
  CHECK(transport_publish_ex(server, &bnd_obj) == QLINQ_SEND_NO_SUBSCRIBERS);
  CHECK(!quicly_sendstate_is_open(&bnd_gs->sendstate) &&
        !quicly_sendstate_is_open(&bnd_s->sendstate));

  /* 8. Disjoint frame ranges within group 6 must not open two Group Streams */
  quicly_stream_t *disj_s = NULL;
  CHECK(quicly_get_or_open_stream(sconn->quic, 80, &disj_s) == 0 && disj_s);
  moq_lite_subscribe_t sub_disj = {
      .subscribe_id = 110,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"disj", 4},
      .range_count = 2,
      .ranges =
          {
              {.subscriber_priority = 128,
               .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
               .start = {.type = MOQ_LITE_ANCHOR_POSITION,
                         .timestamp = 6,
                         .frame = 0},
               .end = {.type = MOQ_LITE_ANCHOR_POSITION,
                       .timestamp = 6,
                       .frame = 1}},
              {.subscriber_priority = 128,
               .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
               .start = {.type = MOQ_LITE_ANCHOR_POSITION,
                         .timestamp = 6,
                         .frame = 2},
               .end = {.type = MOQ_LITE_ANCHOR_POSITION,
                       .timestamp = 6,
                       .frame = 3}},
          },
      .meta = 0,
  };
  CHECK(moq_lite_encode_varint(sbuf, sizeof(sbuf),
                               MOQ_LITE_STREAM_BIDI_SUBSCRIBE,
                               &tlen) == MOQ_LITE_OK &&
        moq_lite_encode_subscribe(sbuf + tlen, sizeof(sbuf) - tlen, &sub_disj,
                                  &mlen) == MOQ_LITE_OK);
  CHECK(receive_bytes(disj_s, sbuf, tlen + mlen));
  moq_object_t disj_obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                        .flags = MOQ_TRACK_FLAG_RELIABLE,
                                        .name = "live/disj"},
                           .group_id = 6,
                           .object_id = 0,
                           .data = pay16,
                           .size = 4};
  CHECK(transport_publish_ex(server, &disj_obj) == QLINQ_SEND_SENT);
  /* frame 1 closes range 0 */
  disj_obj.object_id = 1;
  CHECK(transport_publish_ex(server, &disj_obj) == QLINQ_SEND_NO_SUBSCRIBERS);
  /* frame 2 matches range 1 but must NOT reopen group 6 */
  disj_obj.object_id = 2;
  CHECK(transport_publish_ex(server, &disj_obj) == QLINQ_SEND_NO_SUBSCRIBERS);

cleanup:
  transport_destroy(client);
  transport_destroy(server);
  return failed;
}

static bool lite_test_subscribe(transport_conn_t *conn, uint64_t id,
                                uint64_t first_frame, uint64_t end_frame) {
  quicly_stream_t *stream = NULL;
  if (quicly_get_or_open_stream(conn->quic, 64 + 4 * id, &stream) != 0)
    return false;
  moq_lite_subscribe_t sub = {
      .subscribe_id = id,
      .target = {.broadcast_path = {(const uint8_t *)"live", 4}},
      .track_name = {(const uint8_t *)"data", 4},
      .range_count = 1,
      .ranges = {{.subscriber_priority = 128,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_NONE},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}}};
  if (first_frame)
    sub.ranges[0].start = (moq_lite_anchor_t){
        .type = MOQ_LITE_ANCHOR_POSITION, .timestamp = 6, .frame = first_frame};
  if (end_frame)
    sub.ranges[0].end = (moq_lite_anchor_t){
        .type = MOQ_LITE_ANCHOR_POSITION, .timestamp = 6, .frame = end_frame};
  uint8_t buf[256] = {MOQ_LITE_STREAM_BIDI_SUBSCRIBE};
  size_t len = 0;
  return moq_lite_encode_subscribe(buf + 1, sizeof(buf) - 1, &sub, &len) ==
             MOQ_LITE_OK &&
         receive_bytes(stream, buf, len + 1);
}

static int moq_lite_publisher_regressions(bool slice) {
  int failed = 0;
  transport_fixture_t f = {0};
  transport_config_t sc = transport_test_loopback_config(
      true, 19878 + slice, fixture_event, &f.server);
  transport_config_t cc = transport_test_loopback_config(
      false, 19878 + slice, fixture_event, &f.client);
  sc.ep.protocol = cc.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  sc.ep.limits.max_stream_unsent_bytes = 8;
  fixture_create_configs(&f, &sc, &cc);
  moq_object_t obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                   .name = "live/data",
                                   .flags = MOQ_TRACK_FLAG_RELIABLE},
                      .group_id = slice ? 6 : 5,
                      .data = (uint8_t *)"abc",
                      .size = 3};
  f.server.transport->protocol_ops->on_publish_track(f.server.transport,
                                                     &obj.track_id, true);
  CHECK(lite_test_subscribe(f.server.conn, 1, slice ? 1 : 0, slice ? 2 : 0));
  if (slice) {
    CHECK(transport_publish_ex(f.server.transport, &obj) ==
          QLINQ_SEND_NO_SUBSCRIBERS);
    obj.object_id = 1;
    CHECK(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
    quicly_stream_t *group = NULL;
    for (int64_t sid = 3; sid < 128; sid += 4) {
      quicly_stream_t *candidate = quicly_get_stream(f.server.conn->quic, sid);
      if (candidate && transport_stream_is_data(candidate))
        group = candidate;
    }
    CHECK(group && quicly_sendstate_is_open(&group->sendstate));
    size_t bytes =
        ((transport_stream_ctx_t *)group->data)->streambuf.egress.bytes_written;
    obj.object_id = 2;
    CHECK(transport_publish_ex(f.server.transport, &obj) ==
          QLINQ_SEND_NO_SUBSCRIBERS);
    CHECK(!quicly_sendstate_is_open(&group->sendstate));
    CHECK(((transport_stream_ctx_t *)group->data)
              ->streambuf.egress.bytes_written == bytes);
  } else {
    CHECK(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
    CHECK(lite_test_subscribe(f.server.conn, 2, 0, 0));
    size_t frames = f.server.transport->stats.ep.stream_egress_frames;
    obj.group_id = 6;
    CHECK(transport_publish_ex(f.server.transport, &obj) ==
          QLINQ_SEND_WOULD_BLOCK);
    CHECK(f.server.transport->stats.ep.stream_egress_frames == frames);
  }
cleanup:
  fixture_destroy(&f);
  return failed;
}

/* A newly positioned reader and an existing reader of the same GROUP have
 * different first timestamp deltas. Inspect the actual QUIC egress buffers,
 * including the exclusive GROUP_END, independently of the Lite decoder. */
static int moq_lite_timed_positioned_join(void) {
  int failed = 0;
  transport_fixture_t f = {0};
  transport_config_t sc =
      transport_test_loopback_config(true, 19880, fixture_event, &f.server);
  transport_config_t cc =
      transport_test_loopback_config(false, 19880, fixture_event, &f.client);
  sc.ep.protocol = cc.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  fixture_create_configs(&f, &sc, &cc);
  uint8_t payload = 0xa0;
  moq_object_t obj = {.track_id = {.type = MOQ_TRACK_DATA,
                                   .name = "live/data",
                                   .flags = MOQ_TRACK_FLAG_RELIABLE,
                                   .moq_timescale = 1000},
                      .group_id = 6,
                      .size = 1,
                      .data = &payload};
  f.server.transport->protocol_ops->on_publish_track(f.server.transport,
                                                     &obj.track_id, true);
  CHECK(lite_test_subscribe(f.server.conn, 1, 0, 0));
  const uint64_t timestamps[] = {6, 10, 25, 31, 50};
  for (size_t i = 0; i < 5; ++i) {
    if (i == 2) {
      CHECK(lite_test_subscribe(f.server.conn, 2, 2, 0));
      /* late whole-group join after last_timestamp=10 starts at 11, not 7 */
      CHECK(lite_test_subscribe(f.server.conn, 3, 0, 0));
    }
    obj.moq_timestamp = timestamps[i];
    obj.object_id = i;
    if (i == 4)
      obj.group_id = timestamps[i];
    CHECK(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
    ++payload;
  }

  quicly_stream_t *late_ctrl = quicly_get_stream(f.server.conn->quic, 76);
  CHECK(late_ctrl != NULL);
  uint8_t lbuf[64];
  size_t llen = sizeof(lbuf);
  int ldone = 0;
  late_ctrl->callbacks->on_send_emit(late_ctrl, 0, lbuf, &llen, &ldone);
  uint64_t lmtype = 0;
  moq_lite_bytes_t lbody = {0};
  size_t lused = 0;
  CHECK(moq_lite_peek_typed_message(lbuf, llen, &lmtype, &lbody, &lused) ==
            MOQ_LITE_OK &&
        lmtype == MOQ_LITE_SUBSCRIBE_START);
  moq_lite_subscribe_start_t lstart = {0};
  CHECK(moq_lite_decode_subscribe_start_body(lbody.data, lbody.len, &lstart) ==
            MOQ_LITE_OK &&
        lstart.range_start.present && lstart.range_start.value == 11);

  const uint8_t whole[] = {MOQ_LITE_STREAM_UNI_GROUP,
                           3,
                           1,
                           6,
                           0,
                           2,
                           0xa0,
                           2,
                           4,
                           0xa1,
                           2,
                           15,
                           0xa2,
                           2,
                           6,
                           0xa3,
                           0,
                           19};
  const uint8_t slice[] = {
      MOQ_LITE_STREAM_UNI_GROUP, 3, 2, 6, 2, 2, 19, 0xa2, 2, 6, 0xa3, 0, 19};
  bool got_whole = false, got_slice = false;
  for (int64_t sid = 3; sid < 128; sid += 4) {
    quicly_stream_t *stream = quicly_get_stream(f.server.conn->quic, sid);
    if (!stream || !transport_stream_is_data(stream) ||
        quicly_sendstate_is_open(&stream->sendstate))
      continue;
    uint8_t bytes[64];
    size_t len = sizeof(bytes);
    int complete = 0;
    stream->callbacks->on_send_emit(stream, 0, bytes, &len, &complete);
    CHECK(complete);
    got_whole |= len == sizeof(whole) && memcmp(bytes, whole, len) == 0;
    got_slice |= len == sizeof(slice) && memcmp(bytes, slice, len) == 0;
  }
  CHECK(got_whole && got_slice);
cleanup:
  fixture_destroy(&f);
  return failed;
}

int main(void) {
  int failed =
      stream_emission_cursor() || ingress_compaction() ||
      protocol_ops_and_multi_control_streams() ||
      moq_lite_session_edge_cases() || moq_lite_review_regressions() ||
      moq_lite_timed_positioned_join() ||
      moq_lite_publisher_regressions(false) ||
      moq_lite_publisher_regressions(true) || track_dispatch_consumption() ||
      control_dispatch_consumption() || control_error_accounting() ||
      checkpoint_ack_pressure() || repair_response_outcomes() ||
      repair_queue_preflight(64, 24) || repair_queue_preflight(64, 1000) ||
      repair_queue_preflight(63, 24) ||
      repair_queue_preflight(64, QLINQ_FEC_MAX_TOTAL_SYMBOLS) ||
      repair_queue_preflight(63, QLINQ_FEC_MAX_TOTAL_SYMBOLS) ||
      deferred_repair_bounds_and_prune() ||
      checkpoint_repair_batch(1024, 1024) || checkpoint_repair_batch(2, 1024) ||
      checkpoint_repair_batch(1024, 3) || entry_limit_and_control_failure() ||
      byte_limits_and_recovery() || endpoint_vector_limit() ||
      single_stream_vector_headroom() || vector_capacity_compaction() ||
      configurable_limits() || unsent_bql_and_scaled_vectors() ||
      configured_frame_capacity(128U * 1024U, 2048) ||
      configured_frame_capacity(256U * 1024U, 4096) ||
      retained_nack_retries(false) || retained_nack_retries(true) ||
      retained_nack_ack_gap(false) || retained_nack_ack_gap(true) ||
      repair_pressure(false, false) || repair_pressure(false, true) ||
      repair_pressure(true, false) || repair_pressure(true, true) ||
      checkpoint_retires_redundant_recovery();
  if (!failed)
    puts("===STREAM BUDGET OK===");
  return failed;
}
