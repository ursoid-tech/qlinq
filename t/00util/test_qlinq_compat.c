#include "qlinq_fixture.h"
#include "transport_fixture.h"
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  transport_t *transport;
  transport_conn_t *conn;
  unsigned received;
  uint8_t flags;
  uint8_t payload[27];
} legacy_t;

static void legacy_event(void *data, const transport_event_t *event) {
  legacy_t *legacy = data;
  if (event->type == TRANSPORT_EVENT_AUTH) {
    assert(event->auth.token_len == 6 &&
           memcmp(event->auth.token, "secret", 6) == 0);
    assert(transport_respond_auth(legacy->transport, event->conn, true));
    legacy->conn = event->conn;
    moq_track_id_t track = {
        .type = MOQ_TRACK_DATA, .flags = legacy->flags, .name = "compat"};
    assert(transport_subscribe_conn(legacy->transport, event->conn, track));
  } else if (event->type == TRANSPORT_EVENT_OBJECT) {
    assert(event->object.size == sizeof(legacy->payload));
    assert(memcmp(event->object.data, legacy->payload,
                  sizeof(legacy->payload)) == 0);
    legacy->received++;
  }
}

static void pump_compat(transport_t *tp, qlinq_context_t *ctx) {
  transport_tick(tp);
  assert(qlinq_test_service_drain(ctx, 1) >= QLINQ_STATUS_OK);
}

static void run(qlinq_delivery_t mode, uint8_t flags) {
  legacy_t legacy = {.flags = flags, .payload = {'Q', 'S', 'R', 1}};
  /* Looks like the old wrapper's private envelope. It must remain payload. */
  legacy.payload[25] = 1;
  legacy.payload[26] = 'x';
  transport_config_t tc =
      transport_test_loopback_config(true, 19937, legacy_event, &legacy);
  legacy.transport = transport_create(&tc);
  assert(legacy.transport);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_endpoint_config_t config =
      qlinq_test_endpoint_config(false, 19937, "secret");
  config.limits.max_codec_memory_bytes = 8U * 1024U * 1024U;
  qlinq_endpoint_t *ep = qlinq_connect(ctx, &config);
  assert(ep);
  qlinq_stream_config_t sc =
      qlinq_test_stream_config(QLINQ_CONTENT_DATA, mode, "compat");
  qlinq_stream_config_t invalid = sc;
  invalid.content_type = (qlinq_content_type_t)(256 + QLINQ_CONTENT_DATA);
  assert(!qlinq_publish(ep, &invalid) &&
         qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID);
  qlinq_stream_t *pub = qlinq_publish(ep, &sc), *sub = qlinq_subscribe(ep, &sc);
  assert(pub && sub);
  bool ready = false, joined = false;
  qlinq_event_t held = {0};
  for (size_t i = 0; i < 2000; i++) {
    transport_tick(legacy.transport);
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t event;
    while (qlinq_next_event(ctx, &event)) {
      if (event.type == QLINQ_EVENT_PEER_READY) {
        qlinq_peer_info_t info;
        assert(qlinq_endpoint_get_peer(ep, event.peer_id, &info));
        assert(info.ready && info.outgoing && info.authenticated);
        qlinq_path_info_t path_info;
        assert(qlinq_endpoint_get_path(ep, 0, &path_info));
        assert(path_info.state == QLINQ_PATH_ACTIVE ||
               path_info.state == QLINQ_PATH_VALIDATING);
        ready = true;
      }
      if (event.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
        joined = true;
      qlinq_event_release(&event);
    }
    transport_track_stats_t stats;
    moq_track_id_t track = {
        .type = MOQ_TRACK_DATA, .flags = flags, .name = "compat"};
    assert(transport_get_track_stats(legacy.transport, &track, &stats));
    if (ready && joined && stats.subscribers == 1)
      break;
  }
  assert(ready && joined && qlinq_stream_is_writable(pub));
  int application_pipe[2];
  assert(pipe(application_pipe) == 0);
  assert(write(application_pipe[1], "x", 1) == 1);
  short revents = 0;
  for (unsigned attempt = 0; attempt < 20 && !(revents & POLLIN); attempt++) {
    assert(qlinq_service_fd(ctx, 100, application_pipe[0], POLLIN, &revents) >=
           0);
    qlinq_test_drain_events(ctx);
  }
  assert(revents & POLLIN);
  char untouched;
  assert(read(application_pipe[0], &untouched, 1) == 1 && untouched == 'x');
  close(application_pipe[0]);
  close(application_pipe[1]);
  qlinq_path_info_t snapshot;
  assert(qlinq_endpoint_get_path(ep, 0, &snapshot));
  assert(strcmp(snapshot.local_address, "127.0.0.1") == 0);
  assert(!qlinq_endpoint_get_path(ep, QLINQ_MAX_PATHS, &snapshot));
  assert(!qlinq_endpoint_get_path(NULL, 0, &snapshot));
  assert(!qlinq_endpoint_get_path(ep, 0, NULL));
  assert(qlinq_service(ctx, -2) == QLINQ_STATUS_INVALID &&
         qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID);
  qlinq_record_t record = {.group_id = 1,
                           .sequence = 2,
                           .data = legacy.payload,
                           .size = sizeof(legacy.payload)};
  qlinq_send_result_t sent = qlinq_stream_send(pub, &record);
  assert(qlinq_test_send_ok(sent));
  if (sent == QLINQ_SEND_BUFFERED)
    assert(qlinq_endpoint_flush(ep) == QLINQ_STATUS_OK);
  moq_object_t object = {
      .track_id = {.type = MOQ_TRACK_DATA, .flags = flags, .name = "compat"},
      .group_id = 2,
      .object_id = 3,
      .data = legacy.payload,
      .size = sizeof(legacy.payload)};
  assert(transport_publish(legacy.transport, &object));
  for (size_t i = 0; i < 2000 && (!held._private || !legacy.received); i++) {
    transport_tick(legacy.transport);
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    if (qlinq_publish(ep, &invalid) == NULL) {
      assert(qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID);
      assert(qlinq_service(ctx, 0) == QLINQ_STATUS_OK);
      assert(qlinq_context_last_status(ctx) == QLINQ_STATUS_OK);
    }
    qlinq_event_t event;
    while (qlinq_next_event(ctx, &event)) {
      if (event.type == QLINQ_EVENT_RECORD) {
        assert(!held._private && event.stream == sub);
        assert(event.record.size == sizeof(legacy.payload));
        assert(memcmp(event.record.data, legacy.payload,
                      sizeof(legacy.payload)) == 0);
        held = event;
      } else
        qlinq_event_release(&event);
    }
  }
  assert(held._private && legacy.received == 1);
  qlinq_stream_stats_t stats;
  assert(qlinq_stream_get_stats(pub, &stats) && stats.subscribers == 1 &&
         stats.records_sent == 1);
  qlinq_stream_close(sub);
  record.sequence++;
  /* closing reverse subscription queues control; retry transient backpressure
   */
  for (size_t i = 0; i < 2000; i++) {
    sent = qlinq_stream_send(pub, &record);
    if (sent != QLINQ_SEND_WOULD_BLOCK)
      break;
    pump_compat(legacy.transport, ctx);
  }
  assert(qlinq_test_send_ok(sent));
  for (size_t i = 0; i < 2000; i++) {
    qlinq_status_t fin = qlinq_stream_finish(pub);
    assert(fin == QLINQ_STATUS_OK || fin == QLINQ_STATUS_AGAIN);
    if (fin == QLINQ_STATUS_OK)
      break;
    pump_compat(legacy.transport, ctx);
  }
  for (size_t i = 0; i < 2000 && legacy.received < 2; i++)
    pump_compat(legacy.transport, ctx);
  assert(legacy.received ==
         2); /* Removing the reverse subscription is independent. */
  qlinq_endpoint_stats_t ep_stats = {0};
  assert(qlinq_endpoint_get_stats(ep, &ep_stats));
  if (mode == QLINQ_DELIVERY_FIXEDRATE || mode == QLINQ_DELIVERY_RATELESS)
    assert(ep_stats.codec_memory_bytes <= 8U * 1024U * 1024U);
  qlinq_stream_close(pub);
  assert(!qlinq_stream_is_writable(pub) &&
         qlinq_stream_send(pub, &record) == QLINQ_SEND_INVALID &&
         qlinq_stream_finish(pub) == QLINQ_STATUS_STATE);
  assert(qlinq_stream_get_stats(pub, &stats) &&
         stats.state == QLINQ_STREAM_CLOSED);
  assert(qlinq_endpoint_shutdown(ep, "done") == QLINQ_STATUS_OK);
  for (size_t i = 0; i < 2000 && !qlinq_endpoint_is_drained(ep); i++)
    pump_compat(legacy.transport, ctx);
  assert(qlinq_endpoint_is_drained(ep));
  qlinq_endpoint_close(ep);
  assert(!qlinq_endpoint_get_path(ep, 0, &snapshot));
  assert(qlinq_endpoint_flush(ep) == QLINQ_STATUS_STATE);
  qlinq_context_destroy(ctx);
  assert(held.record.size == sizeof(legacy.payload) &&
         memcmp(held.record.data, legacy.payload, sizeof(legacy.payload)) == 0);
  qlinq_event_release(&held);
  transport_destroy(legacy.transport);
}

typedef struct {
  qlinq_context_t *ctx;
  qlinq_endpoint_t *ep;
  unsigned calls;
  unsigned accepted;
  unsigned rejected;
  bool reentrant_blocked;
  uint32_t peer_a_id;
  uint32_t peer_c_id;
} admission_test_t;

static bool admission_cb(void *user_data, uint32_t peer_id,
                         qlinq_bytes_t credential) {
  admission_test_t *st = user_data;
  st->calls++;
  /* re-entrant QLINQ calls inside the admission callback must fail */
  if (qlinq_service(st->ctx, 0) != QLINQ_STATUS_STATE ||
      qlinq_endpoint_disconnect_peer(st->ep, peer_id, "no") !=
          QLINQ_STATUS_STATE)
    st->reentrant_blocked = false;
  if (credential.size == 7 && memcmp(credential.data, "allow-a", 7) == 0) {
    st->accepted++;
    st->peer_a_id = peer_id;
    return true;
  }
  if (credential.size == 7 && memcmp(credential.data, "allow-c", 7) == 0) {
    st->accepted++;
    st->peer_c_id = peer_id;
    return true;
  }
  st->rejected++;
  return false;
}

static void test_admission_and_disconnect_peer(void) {
  qlinq_context_t *sctx = qlinq_context_create(NULL);
  qlinq_context_t *cctx_a = qlinq_context_create(NULL);
  qlinq_context_t *cctx_b = qlinq_context_create(NULL);
  qlinq_context_t *cctx_c = qlinq_context_create(NULL);
  assert(sctx && cctx_a && cctx_b && cctx_c);

  qlinq_endpoint_config_t scfg =
      qlinq_test_endpoint_config(true, 19938, "unused-secret");
  assert(!qlinq_listen_with_admission(sctx, &scfg, NULL, NULL) &&
         qlinq_context_last_status(sctx) == QLINQ_STATUS_INVALID);

  admission_test_t adm = {.ctx = sctx, .reentrant_blocked = true};
  qlinq_endpoint_t *srv =
      qlinq_listen_with_admission(sctx, &scfg, admission_cb, &adm);
  assert(srv != NULL);
  adm.ep = srv;

  qlinq_stream_config_t st_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "adm-feed");
  qlinq_stream_t *pub = qlinq_publish(srv, &st_cfg);
  assert(pub != NULL);

  /* connect two allowed clients and one rejected client */
  qlinq_endpoint_config_t cfg_a =
      qlinq_test_endpoint_config(false, 19938, "allow-a");
  qlinq_endpoint_config_t cfg_b =
      qlinq_test_endpoint_config(false, 19938, "unused-secret");
  qlinq_endpoint_config_t cfg_c =
      qlinq_test_endpoint_config(false, 19938, "allow-c");
  qlinq_endpoint_t *ep_a = qlinq_connect(cctx_a, &cfg_a);
  qlinq_endpoint_t *ep_b = qlinq_connect(cctx_b, &cfg_b);
  qlinq_endpoint_t *ep_c = qlinq_connect(cctx_c, &cfg_c);
  assert(ep_a && ep_b && ep_c);
  qlinq_stream_t *sub_a = qlinq_subscribe(ep_a, &st_cfg);
  qlinq_stream_t *sub_c = qlinq_subscribe(ep_c, &st_cfg);
  assert(sub_a && sub_c);

  unsigned srv_ready = 0, srv_rejected = 0, srv_joined = 0;
  bool b_rejected = false;
  for (size_t i = 0; i < 600; i++) {
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(cctx_a, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(cctx_b, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(cctx_c, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY)
        srv_ready++;
      else if (ev.type == QLINQ_EVENT_PEER_REJECTED)
        srv_rejected++;
      else if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
        srv_joined++;
      qlinq_event_release(&ev);
    }
    while (qlinq_next_event(cctx_b, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_REJECTED ||
          (ev.type == QLINQ_EVENT_PEER_DISCONNECTED &&
           !ev.disconnect.was_ready))
        b_rejected = true;
      qlinq_event_release(&ev);
    }
    qlinq_test_drain_events(cctx_a);
    qlinq_test_drain_events(cctx_c);
    if (srv_ready == 2 && srv_rejected == 1 && srv_joined == 2 && b_rejected)
      break;
  }
  assert(adm.calls == 3 && adm.accepted == 2 && adm.rejected == 1);
  assert(adm.reentrant_blocked && adm.peer_a_id != 0 && adm.peer_c_id != 0);
  assert(srv_ready == 2 && srv_rejected == 1 && srv_joined == 2 && b_rejected);

  /* validate status reporting on invalid and repeated disconnects */
  assert(qlinq_endpoint_disconnect_peer(srv, 0, "bad") ==
             QLINQ_STATUS_INVALID &&
         qlinq_context_last_status(sctx) == QLINQ_STATUS_INVALID);
  assert(qlinq_endpoint_disconnect_peer(srv, 99999U, "bad") ==
             QLINQ_STATUS_INVALID &&
         qlinq_context_last_status(sctx) == QLINQ_STATUS_INVALID);
  assert(qlinq_endpoint_disconnect_peer(srv, adm.peer_a_id, "kicked") ==
             QLINQ_STATUS_OK &&
         qlinq_context_last_status(sctx) == QLINQ_STATUS_OK);
  assert(qlinq_endpoint_disconnect_peer(srv, adm.peer_a_id, "again") ==
             QLINQ_STATUS_STATE &&
         qlinq_context_last_status(sctx) == QLINQ_STATUS_STATE);

  /* peer a disconnects while peer c remains healthy and receives records */
  bool a_disconnected = false, srv_saw_a_disc = false;
  for (size_t i = 0; i < 400 && (!a_disconnected || !srv_saw_a_disc); i++) {
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(cctx_a, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(cctx_c, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED &&
          ev.peer_id == adm.peer_a_id)
        srv_saw_a_disc = true;
      qlinq_event_release(&ev);
    }
    while (qlinq_next_event(cctx_a, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED)
        a_disconnected = true;
      qlinq_event_release(&ev);
    }
    qlinq_test_drain_events(cctx_c);
  }
  assert(a_disconnected && srv_saw_a_disc);

  const uint8_t msg[] = "still-alive";
  qlinq_record_t rec = {.sequence = 1, .data = msg, .size = sizeof(msg)};
  assert(qlinq_stream_send_peer(pub, adm.peer_a_id, &rec) ==
         QLINQ_SEND_NO_SUBSCRIBERS);
  assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_SENT);
  uint8_t got[64] = {0};
  size_t off = 0, recs = 0;
  for (size_t i = 0; i < 300 && recs == 0; i++) {
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(cctx_c, 1) >= QLINQ_STATUS_OK);
    qlinq_test_drain_events(sctx);
    recs += qlinq_test_drain_records(cctx_c, sub_c, got, sizeof(got), &off);
  }
  assert(recs == 1 && off == sizeof(msg) && memcmp(got, msg, sizeof(msg)) == 0);

  qlinq_context_destroy(cctx_c);
  qlinq_context_destroy(cctx_b);
  qlinq_context_destroy(cctx_a);
  qlinq_context_destroy(sctx);
}

static void test_independent_reliable_send(void) {
  qlinq_context_t *sctx = qlinq_context_create(NULL);
  qlinq_context_t *fctx = qlinq_context_create(NULL);
  qlinq_context_t *stctx = qlinq_context_create(NULL);
  assert(sctx && fctx && stctx);

  qlinq_endpoint_config_t scfg =
      qlinq_test_endpoint_config(true, 19939, "ind-secret");
  scfg.limits.max_stream_unsent_bytes = 4096U;
  qlinq_endpoint_t *srv = qlinq_listen(sctx, &scfg);
  assert(srv != NULL);

  /* independent send must reject non-reliable streams */
  qlinq_stream_config_t dg_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "dg-check");
  qlinq_stream_t *dg_pub = qlinq_publish(srv, &dg_cfg);
  assert(dg_pub != NULL);
  uint8_t small[16] = {1};
  qlinq_record_t dg_rec = {.data = small, .size = sizeof(small)};
  assert(qlinq_stream_send_independent(dg_pub, &dg_rec) == QLINQ_SEND_INVALID);
  qlinq_stream_close(dg_pub);

  qlinq_stream_config_t rel_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "ind-feed");
  qlinq_stream_t *pub = qlinq_publish(srv, &rel_cfg);
  assert(pub != NULL);

  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 19939, "ind-secret");
  qlinq_endpoint_t *fast_ep = qlinq_connect(fctx, &ccfg);
  qlinq_endpoint_t *stalled_ep = qlinq_connect(stctx, &ccfg);
  assert(fast_ep && stalled_ep);
  qlinq_stream_t *fast_sub = qlinq_subscribe(fast_ep, &rel_cfg);
  qlinq_stream_t *stalled_sub = qlinq_subscribe(stalled_ep, &rel_cfg);
  assert(fast_sub && stalled_sub);

  unsigned joined = 0;
  for (size_t i = 0; i < 600 && joined < 2; i++) {
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(fctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(stctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
        joined++;
      qlinq_event_release(&ev);
    }
    qlinq_test_drain_events(fctx);
    qlinq_test_drain_events(stctx);
  }
  assert(joined == 2);

  /* stop servicing stalled_ep and fill its stream backlog while fast_ep drains
   */
  uint8_t chunk[16384];
  memset(chunk, 0x4b, sizeof(chunk));
  size_t fast_recs = 0;
  size_t sent_to_fast = 0;
  bool saw_partial = false;
  for (size_t seq = 0; seq < 60; seq++) {
    qlinq_record_t rec = {
        .sequence = seq, .data = chunk, .size = sizeof(chunk)};
    qlinq_send_result_t res = qlinq_stream_send_independent(pub, &rec);
    assert(res == QLINQ_SEND_SENT || res == QLINQ_SEND_PARTIAL);
    sent_to_fast++;
    if (res == QLINQ_SEND_PARTIAL) {
      /* non-independent send must block while stalled_ep is full */
      assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_WOULD_BLOCK);
      saw_partial = true;
    }
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(fctx, 1) >= QLINQ_STATUS_OK);
    qlinq_test_drain_events(sctx);
    qlinq_event_t ev;
    while (qlinq_next_event(fctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == fast_sub) {
        assert(ev.record.size == sizeof(chunk) &&
               memcmp(ev.record.data, chunk, sizeof(chunk)) == 0);
        fast_recs++;
      }
      qlinq_event_release(&ev);
    }
    if (saw_partial && fast_recs >= sent_to_fast)
      break;
  }
  assert(saw_partial);
  for (size_t i = 0; i < 300 && fast_recs < sent_to_fast; i++) {
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(fctx, 1) >= QLINQ_STATUS_OK);
    qlinq_test_drain_events(sctx);
    qlinq_event_t ev;
    while (qlinq_next_event(fctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == fast_sub) {
        assert(ev.record.size == sizeof(chunk) &&
               memcmp(ev.record.data, chunk, sizeof(chunk)) == 0);
        fast_recs++;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(fast_recs == sent_to_fast);

  /* resume stalled_ep until both subscribers accept a fresh record */
  for (size_t i = 0; i < 400; i++) {
    assert(qlinq_service(sctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(fctx, 1) >= QLINQ_STATUS_OK);
    assert(qlinq_service(stctx, 1) >= QLINQ_STATUS_OK);
    qlinq_test_drain_events(sctx);
    qlinq_test_drain_events(fctx);
    qlinq_test_drain_events(stctx);
    if (qlinq_stream_is_writable(pub))
      break;
  }
  qlinq_record_t final_rec = {
      .sequence = 100, .data = chunk, .size = sizeof(chunk)};
  assert(qlinq_stream_send_independent(pub, &final_rec) == QLINQ_SEND_SENT);

  qlinq_context_destroy(stctx);
  qlinq_context_destroy(fctx);
  qlinq_context_destroy(sctx);
}

static uint32_t wait_peer_join(qlinq_context_t *ctx, qlinq_stream_t *pub,
                               size_t bytes, size_t subscriptions) {
  for (size_t i = 0; i < 600; i++) {
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.stream == pub) {
        uint32_t id = ev.peer_id;
        qlinq_peer_info_t info;
        assert(id && qlinq_endpoint_get_peer(ev.endpoint, id, &info));
        assert(info.ready && info.max_reliable_record_bytes == bytes &&
               info.max_subscriptions_per_peer == subscriptions);
        qlinq_event_release(&ev);
        return id;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(0 && "subscriber did not join");
  return 0;
}

static void test_reliable_peer_send(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_endpoint_config_t server =
      qlinq_test_endpoint_config(true, 19974, "peer-secret");
  server.limits.max_reliable_record_bytes = 256;
  server.limits.max_subscriptions_per_peer = 3;
  server.limits.max_stream_unsent_bytes = 128;
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &server);
  assert(srv);
  qlinq_stream_config_t cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "peer-feed");
  qlinq_stream_t *pub = qlinq_publish(srv, &cfg);
  assert(pub);

  /* Join in order so we know which peer negotiated each limit. */
  qlinq_endpoint_config_t client =
      qlinq_test_endpoint_config(false, 19974, "peer-secret");
  client.limits.max_reliable_record_bytes = 128;
  client.limits.max_subscriptions_per_peer = 2;
  qlinq_endpoint_t *a = qlinq_connect(ctx, &client);
  assert(a);
  qlinq_stream_t *sub_a = qlinq_subscribe(a, &cfg);
  assert(sub_a);
  uint32_t peer_a = wait_peer_join(ctx, pub, 128, 2);
  client.limits.max_reliable_record_bytes = 512;
  client.limits.max_subscriptions_per_peer = 4;
  qlinq_endpoint_t *b = qlinq_connect(ctx, &client);
  assert(b);
  qlinq_stream_t *sub_b = qlinq_subscribe(b, &cfg);
  assert(sub_b);
  uint32_t peer_b = wait_peer_join(ctx, pub, 256, 3);
  assert(peer_a != peer_b);

  /* A connecting endpoint can also publish to its subscribing peer. */
  qlinq_stream_t *reply = qlinq_publish(b, &cfg);
  qlinq_stream_t *sub_srv = qlinq_subscribe(srv, &cfg);
  assert(reply && sub_srv);
  uint32_t peer_srv = wait_peer_join(ctx, reply, 256, 3);
  uint8_t payload[256] = {0x5a};
  qlinq_record_t rec = {.sequence = 1, .data = payload, .size = 128};
  assert(qlinq_stream_send_peer(pub, 0, &rec) == QLINQ_SEND_INVALID);
  assert(qlinq_stream_send_peer(pub, UINT32_MAX, &rec) ==
         QLINQ_SEND_NO_SUBSCRIBERS);
  cfg.name = "other";
  qlinq_stream_t *other = qlinq_publish(srv, &cfg);
  assert(other && qlinq_stream_send_peer(other, peer_a, &rec) ==
                      QLINQ_SEND_NO_SUBSCRIBERS);
  cfg.delivery = QLINQ_DELIVERY_DATAGRAM;
  cfg.name = "datagram";
  qlinq_stream_t *dg = qlinq_publish(srv, &cfg);
  assert(dg && qlinq_stream_send_peer(dg, peer_a, &rec) == QLINQ_SEND_INVALID);
  assert(qlinq_stream_send_peer(pub, peer_a, &rec) == QLINQ_SEND_SENT);
  rec.sequence = 2;
  /* A's unsent backlog must not prevent B from accepting a larger record. */
  assert(qlinq_stream_send_peer(pub, peer_a, &rec) == QLINQ_SEND_WOULD_BLOCK);
  rec.size = sizeof(payload);
  assert(qlinq_stream_send_peer(pub, peer_a, &rec) == QLINQ_SEND_INVALID);
  assert(qlinq_stream_send_peer(pub, peer_b, &rec) == QLINQ_SEND_SENT);
  assert(qlinq_stream_send_peer(reply, peer_srv, &rec) == QLINQ_SEND_SENT);
  qlinq_stream_stats_t stats;
  assert(qlinq_stream_get_stats(pub, &stats) && stats.records_sent == 2);

  /* Each direction must receive exactly its own record. */
  bool got_a = false, got_b = false, got_srv = false;
  for (size_t i = 0; i < 600 && !(got_a && got_b && got_srv); i++) {
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        bool first = ev.stream == sub_a;
        assert(first || ev.stream == sub_b || ev.stream == sub_srv);
        bool *got = first ? &got_a : ev.stream == sub_b ? &got_b : &got_srv;
        assert(!*got && ev.record.sequence == (first ? 1U : 2U) &&
               ev.record.size == (first ? 128U : sizeof(payload)));
        assert(memcmp(ev.record.data, payload, ev.record.size) == 0);
        *got = true;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(got_a && got_b && got_srv);

  /* retry peer_a once its backlog drains to verify recovery from WOULD_BLOCK */
  rec.sequence = 3;
  rec.size = 128;
  assert(qlinq_stream_send_peer(pub, peer_a, &rec) == QLINQ_SEND_SENT);
  bool got_a_retry = false;
  for (size_t i = 0; i < 600 && !got_a_retry; i++) {
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        assert(ev.stream == sub_a && !got_a_retry && ev.record.sequence == 3U &&
               ev.record.size == 128U &&
               memcmp(ev.record.data, payload, 128U) == 0);
        got_a_retry = true;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(got_a_retry);

  /* B is still subscribed. A leaves and subscribes to the other name with
   * the wrong delivery mode. Neither track should accept a send to A. */
  qlinq_stream_close(sub_a);
  cfg.name = "other";
  assert(qlinq_subscribe(a, &cfg));
  bool left = false, mismatch = false;
  for (size_t i = 0; i < 600 && !(left && mismatch); i++) {
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.endpoint == srv && ev.peer_id == peer_a) {
        if (ev.type == QLINQ_EVENT_SUBSCRIBER_LEFT && ev.stream == pub)
          left = true;
        if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED &&
            ev.delivery == QLINQ_DELIVERY_DATAGRAM &&
            !strcmp(ev.stream_name, "other"))
          mismatch = true;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(left && mismatch);
  rec.size = 128;
  assert(qlinq_stream_send_peer(pub, peer_a, &rec) ==
         QLINQ_SEND_NO_SUBSCRIBERS);
  assert(qlinq_stream_send_peer(other, peer_a, &rec) ==
         QLINQ_SEND_NO_SUBSCRIBERS);

  /* peer_a's mismatched subscription on other must not block peer_b */
  cfg.delivery = QLINQ_DELIVERY_RELIABLE;
  qlinq_stream_t *sub_b_other = qlinq_subscribe(b, &cfg);
  assert(sub_b_other);
  assert(wait_peer_join(ctx, other, 256, 3) == peer_b);
  rec.sequence = 4;
  assert(qlinq_stream_send_peer(other, peer_b, &rec) == QLINQ_SEND_SENT);
  bool got_b_other = false;
  for (size_t i = 0; i < 600 && !got_b_other; i++) {
    assert(qlinq_service(ctx, 1) >= QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        assert(ev.stream == sub_b_other && !got_b_other &&
               ev.record.sequence == 4U && ev.record.size == 128U &&
               memcmp(ev.record.data, payload, 128U) == 0);
        got_b_other = true;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(got_b_other);
  qlinq_context_destroy(ctx);
}

int main(void) {
  /* existing positional initializers end with the bind-interface array */
  const qlinq_endpoint_config_t config = {.max_active_paths = 1, {"eth0"}};
  assert(strcmp(config.bind_interface_names[0], "eth0") == 0);
  assert(config.group_policy.present == 0);
  run(QLINQ_DELIVERY_DATAGRAM, 0);
  run(QLINQ_DELIVERY_RELIABLE, MOQ_TRACK_FLAG_RELIABLE);
  run(QLINQ_DELIVERY_FIXEDRATE, MOQ_TRACK_FLAG_FEC_ENABLED);
  run(QLINQ_DELIVERY_RATELESS, MOQ_TRACK_FLAG_FEC_RATELESS);
  test_admission_and_disconnect_peer();
  test_independent_reliable_send();
  test_reliable_peer_send();
  puts("===QLINQ COMPATIBILITY OK===");
  return 0;
}
