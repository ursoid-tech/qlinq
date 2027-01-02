#include "qlinq_fixture.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* preserve existing field offsets / positional initializers */
_Static_assert(offsetof(qlinq_endpoint_config_t, track_admission_callback) >
                   offsetof(qlinq_endpoint_config_t, group_policy),
               "track_admission_callback must be appended after group_policy");

#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "test_protocol_fixes:%d: %s\n", __LINE__, (msg));        \
      return 1;                                                                \
    }                                                                          \
  } while (0)

typedef struct {
  uint32_t allowed_peer_id;
  size_t calls;
  size_t denied;
  bool reentry_blocked;
} track_admission_ctx_t;

static bool test_track_admission_cb(void *user_data, qlinq_endpoint_t *endpoint,
                                    const qlinq_track_admission_info_t *info) {
  track_admission_ctx_t *ctx = user_data;
  ctx->calls++;
  if (!endpoint || !info || !info->stream_name)
    return false;
  /* verify re-entrancy guard rejects API calls inside the callback */
  qlinq_endpoint_stats_t st;
  if (!qlinq_endpoint_get_stats(endpoint, &st))
    ctx->reentry_blocked = true;
  if (strstr(info->stream_name, "private") != NULL &&
      info->peer_id != ctx->allowed_peer_id) {
    ctx->denied++;
    return false;
  }
  return true;
}

/* 1. Safe public stream handle reclamation */
static int test_stream_reclamation(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");
  qlinq_endpoint_config_t cfg = qlinq_test_endpoint_config(true, 29410, "tok");
  qlinq_endpoint_t *ep = qlinq_listen(ctx, &cfg);
  CHECK(ep != NULL, "create listener");

  /* closing with no queued events reclaims immediately */
  qlinq_stream_config_t s1_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "a");
  qlinq_stream_config_t s2_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "b");
  qlinq_stream_t *s1 = qlinq_publish(ep, &s1_cfg);
  qlinq_stream_t *s2 = qlinq_publish(ep, &s2_cfg);
  CHECK(s1 && s2, "open two streams");
  qlinq_stream_close(s1);
  qlinq_stream_close(s2);
  CHECK(qlinq_endpoint_reclaim_closed_streams(ep) == 2U,
        "reclaim two closed streams");
  CHECK(qlinq_endpoint_reclaim_closed_streams(ep) == 0U,
        "second reclaim returns zero");

  /* stream with a queued writable event is retained until popped, while an
   * unrelated closed stream is reclaimed immediately */
  qlinq_stream_t *s_queued = qlinq_publish(ep, &s1_cfg);
  CHECK(s_queued != NULL, "reopen stream a");
  CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service writable event");
  qlinq_stream_t *s_idle = qlinq_subscribe(ep, &s2_cfg);
  CHECK(s_idle != NULL, "open subscribe stream b");
  qlinq_stream_close(s_queued);
  qlinq_stream_close(s_idle);

  size_t reclaimed_first = qlinq_endpoint_reclaim_closed_streams(ep);
  CHECK(reclaimed_first == 1U,
        "only unreferenced closed stream reclaimed while event is queued");

  qlinq_event_t ev;
  bool saw_queued = false;
  while (qlinq_next_event(ctx, &ev)) {
    if (ev.stream == s_queued)
      saw_queued = true;
    qlinq_event_release(&ev);
  }
  CHECK(saw_queued, "popped queued event referencing closed stream");
  CHECK(qlinq_endpoint_reclaim_closed_streams(ep) == 1U,
        "reclaim closed stream after event is popped");

  /* churn loop stays bounded */
  for (unsigned i = 0; i < 128; i++) {
    char name[32];
    snprintf(name, sizeof(name), "churn/%u", i);
    qlinq_stream_config_t sc = qlinq_test_stream_config(
        QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, name);
    qlinq_stream_t *s = qlinq_subscribe(ep, &sc);
    CHECK(s != NULL, "churn open");
    qlinq_stream_close(s);
    CHECK(qlinq_endpoint_reclaim_closed_streams(ep) == 1U, "churn reclaim");
  }

  qlinq_context_destroy(ctx);
  return 0;
}

/* 2. Public qlinq_stream_send_until and qlinq_monotonic_ns */
static int test_send_until(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");
  qlinq_endpoint_config_t scfg = qlinq_test_endpoint_config(true, 29411, "tok");
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 29411, "tok");
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &scfg);
  qlinq_endpoint_t *cli = qlinq_connect(ctx, &ccfg);
  CHECK(srv && cli, "create endpoints");

  qlinq_stream_config_t fcfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "video/live");
  qlinq_stream_config_t rcfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "ctrl/rel");
  qlinq_stream_t *pub = qlinq_publish(srv, &fcfg);
  qlinq_stream_t *pub_rel = qlinq_publish(srv, &rcfg);
  qlinq_stream_t *sub = qlinq_subscribe(cli, &fcfg);
  CHECK(pub && pub_rel && sub, "open streams");
  CHECK(qlinq_test_wait_joined(ctx, pub, 500, 5), "subscriber joined");

  uint8_t payload[64];
  memset(payload, 0x5a, sizeof(payload));
  qlinq_record_t rec = {.group_id = 1,
                        .sequence = 1,
                        .data = payload,
                        .size = sizeof(payload),
                        .keyframe = true};

  /* invalid arguments */
  qlinq_send_disposition_t disp = {0};
  CHECK(qlinq_stream_send_until(pub, &rec, 0, &disp) == QLINQ_SEND_INVALID,
        "zero cutoff rejected");
  qlinq_record_t none_rec = rec;
  none_rec.deadline_mode = QLINQ_DEADLINE_NONE;
  CHECK(qlinq_stream_send_until(pub, &none_rec,
                                qlinq_monotonic_ns() + 100000000ULL,
                                &disp) == QLINQ_SEND_INVALID,
        "DEADLINE_NONE rejected");
  CHECK(qlinq_stream_send_until(pub_rel, &rec,
                                qlinq_monotonic_ns() + 100000000ULL,
                                &disp) == QLINQ_SEND_INVALID,
        "reliable stream rejected");

  /* already-expired cutoff reports terminal expiry */
  uint64_t now_ns = qlinq_monotonic_ns();
  CHECK(now_ns > 1000000ULL, "monotonic ns nonzero");
  qlinq_send_result_t exp_res =
      qlinq_stream_send_until(pub, &rec, now_ns - 1000000ULL, &disp);
  CHECK(exp_res == QLINQ_SEND_WOULD_BLOCK, "expired send returns WOULD_BLOCK");
  CHECK(disp.expired && !disp.retryable,
        "expired disposition marks terminal and non-retryable");

  /* future cutoff succeeds and carries playout deadline to subscriber */
  rec.sequence = 2;
  uint64_t cutoff_ns = qlinq_monotonic_ns() + 500000000ULL;
  qlinq_send_result_t ok_res =
      qlinq_stream_send_until(pub, &rec, cutoff_ns, &disp);
  CHECK(qlinq_test_send_ok(ok_res), "future cutoff send succeeds");
  CHECK(!disp.expired && !disp.retryable, "successful disposition clean");

  bool got_record = false;
  bool got_deadline = false;
  for (int i = 0; i < 400 && !got_record; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service delivery");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub &&
          ev.record.sequence == 2 && ev.record.size == sizeof(payload)) {
        got_record = true;
        got_deadline =
            ev.record.has_playout_deadline && ev.record.playout_expires_ns > 0;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(got_record && got_deadline,
        "subscriber received record with playout deadline");

  qlinq_context_destroy(ctx);
  return 0;
}

/* 3. Per-peer path snapshot + qlinq-2 per-track admission and revocation */
static int test_v2_admission_revocation_and_peer_paths(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");

  track_admission_ctx_t adm = {0};
  qlinq_endpoint_config_t scfg = qlinq_test_endpoint_config(true, 29412, "tok");
  scfg.track_admission_callback = test_track_admission_cb;
  scfg.track_admission_user_data = &adm;
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &scfg);
  CHECK(srv != NULL, "create listener");

  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 29412, "tok");
  qlinq_endpoint_t *cli_a = qlinq_connect(ctx, &ccfg);
  qlinq_endpoint_t *cli_b = qlinq_connect(ctx, &ccfg);
  CHECK(cli_a && cli_b, "connect two clients");

  uint32_t peer_a = 0, peer_b = 0;
  bool cli_a_ready = false, cli_b_ready = false;
  for (int i = 0;
       i < 400 && (!peer_a || !peer_b || !cli_a_ready || !cli_b_ready); i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service handshake");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == srv) {
          if (!peer_a)
            peer_a = ev.peer_id;
          else if (!peer_b && ev.peer_id != peer_a)
            peer_b = ev.peer_id;
        } else if (ev.endpoint == cli_a) {
          cli_a_ready = true;
        } else if (ev.endpoint == cli_b) {
          cli_b_ready = true;
        }
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(peer_a != 0 && peer_b != 0 && peer_a != peer_b,
        "two distinct peers ready on listener");

  /* identify which client maps to peer_a by sending a probe reliable record */
  qlinq_stream_config_t pub_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "public/data");
  qlinq_stream_config_t priv_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "private/secret");
  qlinq_stream_config_t rate_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "private/rateless");

  /* allow peer_a on private tracks, deny peer_b */
  adm.allowed_peer_id = peer_a;

  qlinq_stream_t *srv_pub = qlinq_publish(srv, &pub_cfg);
  qlinq_stream_t *srv_priv = qlinq_publish(srv, &priv_cfg);
  qlinq_stream_t *srv_rate = qlinq_publish(srv, &rate_cfg);
  CHECK(srv_pub && srv_priv && srv_rate, "open server publish streams");

  /* subscribe both clients to public/data to identify peer_a's client */
  qlinq_stream_t *a_pub = qlinq_subscribe(cli_a, &pub_cfg);
  qlinq_stream_t *b_pub = qlinq_subscribe(cli_b, &pub_cfg);
  CHECK(a_pub && b_pub, "subscribe public/data");

  size_t pub_joins = 0;
  for (int i = 0; i < 300 && pub_joins < 2; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service public joins");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.stream == srv_pub)
        pub_joins++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(pub_joins == 2U, "both peers joined public/data");

  /* send targeted record to peer_a so we know which client handle is peer_a */
  uint8_t tag[4] = {'T', 'A', 'G', 'A'};
  qlinq_record_t tag_rec = {
      .group_id = 1, .sequence = 1, .data = tag, .size = sizeof(tag)};
  CHECK(qlinq_stream_send_peer(srv_pub, peer_a, &tag_rec) == QLINQ_SEND_SENT,
        "send tag to peer_a");
  qlinq_endpoint_t *ep_a = NULL, *ep_b = NULL;
  for (int i = 0; i < 300 && !ep_a; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service tag");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.endpoint == cli_a) {
          ep_a = cli_a;
          ep_b = cli_b;
        } else if (ev.endpoint == cli_b) {
          ep_a = cli_b;
          ep_b = cli_a;
        }
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(ep_a && ep_b, "identified client handles for peer_a and peer_b");
  qlinq_stream_t *ep_a_pub = (ep_a == cli_a) ? a_pub : b_pub;

  /* per-peer path snapshots */
  qlinq_path_info_t pinfo = {0};
  CHECK(!qlinq_endpoint_get_peer_path(srv, 0, 0, &pinfo), "peer_id 0 rejected");
  CHECK(!qlinq_endpoint_get_peer_path(srv, 999999U, 0, &pinfo),
        "unknown peer_id rejected");
  qlinq_path_info_t pa_before = {0}, pb_before = {0};
  CHECK(qlinq_endpoint_get_peer_path(srv, peer_a, 0, &pa_before) &&
            pa_before.state == QLINQ_PATH_ACTIVE,
        "peer_a path active");
  CHECK(qlinq_endpoint_get_peer_path(srv, peer_b, 0, &pb_before) &&
            pb_before.state == QLINQ_PATH_ACTIVE,
        "peer_b path active");

  /* send traffic only to peer_b and verify peer_b's path stats advance */
  uint8_t bulk[512];
  memset(bulk, 0x33, sizeof(bulk));
  for (uint64_t seq = 2; seq <= 12; seq++) {
    qlinq_record_t brec = {
        .group_id = 1, .sequence = seq, .data = bulk, .size = sizeof(bulk)};
    CHECK(qlinq_stream_send_peer(srv_pub, peer_b, &brec) == QLINQ_SEND_SENT,
          "send bulk to peer_b");
  }
  size_t b_got_bulk = 0;
  for (int i = 0; i < 400 && b_got_bulk < 11; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service bulk");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.endpoint == ep_b)
        b_got_bulk++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(b_got_bulk == 11U, "peer_b received all bulk records");
  qlinq_path_info_t pa_after = {0}, pb_after = {0};
  for (int i = 0; i < 100; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service ack return");
    qlinq_test_drain_events(ctx);
    CHECK(qlinq_endpoint_get_peer_path(srv, peer_a, 0, &pa_after) &&
              qlinq_endpoint_get_peer_path(srv, peer_b, 0, &pb_after),
          "read updated per-peer paths");
    if (pb_after.packets_sent > pb_before.packets_sent &&
        pb_after.bytes_acked > pb_before.bytes_acked)
      break;
  }
  CHECK(pb_after.packets_sent > pb_before.packets_sent &&
            pb_after.bytes_acked > pb_before.bytes_acked,
        "peer_b path stats reflected peer_b traffic");
  CHECK(pb_after.bytes_acked - pb_before.bytes_acked >
            pa_after.bytes_acked - pa_before.bytes_acked,
        "peer_b acked bytes diverged from quiet peer_a");

  /* now subscribe both peers to private/secret and private/rateless:
   * peer_a must be admitted, peer_b must be vetoed pre-mutation */
  qlinq_stream_t *a_priv = qlinq_subscribe(ep_a, &priv_cfg);
  qlinq_stream_t *b_priv = qlinq_subscribe(ep_b, &priv_cfg);
  qlinq_stream_t *a_rate = qlinq_subscribe(ep_a, &rate_cfg);
  qlinq_stream_t *b_rate = qlinq_subscribe(ep_b, &rate_cfg);
  CHECK(a_priv && b_priv && a_rate && b_rate, "subscribe private tracks");

  bool a_joined_priv = false, a_joined_rate = false, b_joined_priv = false;
  size_t b_reject_errors = 0;
  for (int i = 0; i < 300 && (!a_joined_priv || !a_joined_rate ||
                              adm.denied < 2 || b_reject_errors < 2);
       i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service private subs");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.endpoint == srv) {
        if (ev.stream == srv_priv && ev.peer_id == peer_a)
          a_joined_priv = true;
        if (ev.stream == srv_rate && ev.peer_id == peer_a)
          a_joined_rate = true;
        if ((ev.stream == srv_priv || ev.stream == srv_rate) &&
            ev.peer_id == peer_b)
          b_joined_priv = true;
      } else if (ev.type == QLINQ_EVENT_ERROR && ev.endpoint == ep_b &&
                 (ev.stream == b_priv || ev.stream == b_rate)) {
        b_reject_errors++;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(adm.reentry_blocked, "re-entrancy inside track admission blocked");
  CHECK(adm.denied >= 2U, "peer_b denied on both private tracks");
  CHECK(a_joined_priv && a_joined_rate && !b_joined_priv &&
            b_reject_errors == 2U,
        "only peer_a admitted and peer_b notified of rejection on v2");

  qlinq_stream_stats_t pst = {0};
  CHECK(qlinq_stream_get_stats(srv_priv, &pst) && pst.subscribers == 1U,
        "private/secret has exactly 1 subscriber");

  /* publish on private/secret and private/rateless: only peer_a receives */
  uint8_t secret[32] = "classified-payload-1";
  qlinq_record_t srec = {.group_id = 1,
                         .sequence = 1,
                         .data = secret,
                         .size = sizeof(secret),
                         .keyframe = true};
  CHECK(qlinq_test_send_ok(qlinq_stream_send(srv_priv, &srec)),
        "publish private/secret");
  CHECK(qlinq_test_send_ok(qlinq_stream_send(srv_rate, &srec)),
        "publish private/rateless");
  CHECK(qlinq_endpoint_flush(srv) == QLINQ_STATUS_OK, "flush rateless");

  size_t a_priv_rx = 0, a_rate_rx = 0, b_priv_rx = 0;
  for (int i = 0; i < 300 && (a_priv_rx < 1 || a_rate_rx < 1); i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service private data");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.stream == a_priv)
          a_priv_rx++;
        else if (ev.stream == a_rate)
          a_rate_rx++;
        else if (ev.stream == b_priv || ev.stream == b_rate)
          b_priv_rx++;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(a_priv_rx == 1U && a_rate_rx == 1U && b_priv_rx == 0U,
        "private payload reached only peer_a");

  /* revoke peer_a from private/secret and private/rateless */
  CHECK(qlinq_stream_revoke_peer(srv_priv, 0) == QLINQ_STATUS_INVALID,
        "revoke peer_id 0 rejected");
  CHECK(qlinq_stream_revoke_peer(a_priv, peer_a) == QLINQ_STATUS_STATE,
        "revoke on subscribe stream rejected");
  CHECK(qlinq_stream_revoke_peer(srv_priv, peer_a) == QLINQ_STATUS_OK,
        "revoke peer_a on private/secret");
  CHECK(qlinq_stream_revoke_peer(srv_rate, peer_a) == QLINQ_STATUS_OK,
        "revoke peer_a on private/rateless");

  bool left_priv = false, left_rate = false;
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev)) {
    if (ev.type == QLINQ_EVENT_SUBSCRIBER_LEFT && ev.endpoint == srv &&
        ev.peer_id == peer_a) {
      if (ev.stream == srv_priv)
        left_priv = true;
      if (ev.stream == srv_rate)
        left_rate = true;
    }
    qlinq_event_release(&ev);
  }
  CHECK(left_priv && left_rate, "revocation emitted SUBSCRIBER_LEFT");
  CHECK(qlinq_stream_get_stats(srv_priv, &pst) && pst.subscribers == 0U,
        "private/secret subscriber count dropped to 0");

  srec.sequence = 2;
  CHECK(qlinq_stream_send(srv_priv, &srec) == QLINQ_SEND_NO_SUBSCRIBERS,
        "post-revocation publish has no subscribers");

  /* verify peer_a remains connected and still receives public/data */
  uint8_t pub2[8] = "stillok";
  qlinq_record_t pub_rec2 = {
      .group_id = 2, .sequence = 20, .data = pub2, .size = sizeof(pub2)};
  CHECK(qlinq_stream_send_peer(srv_pub, peer_a, &pub_rec2) == QLINQ_SEND_SENT,
        "public/data still works after private revocation");
  bool a_got_pub2 = false, disconnected = false;
  size_t a_revoke_errors = 0;
  for (int i = 0; i < 300 && (!a_got_pub2 || a_revoke_errors < 2); i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service post-revoke");
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == ep_a_pub &&
          ev.record.sequence == 20)
        a_got_pub2 = true;
      if (ev.type == QLINQ_EVENT_ERROR && ev.endpoint == ep_a)
        a_revoke_errors++;
      if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED)
        disconnected = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(a_got_pub2 && !disconnected && a_revoke_errors == 2U,
        "peer_a stayed connected, received revocation notices and public/data");

  qlinq_context_destroy(ctx);
  return 0;
}

static bool deny_all_cb(void *user_data, qlinq_endpoint_t *endpoint,
                        const qlinq_track_admission_info_t *info) {
  (void)endpoint;
  (void)info;
  size_t *denied = user_data;
  (*denied)++;
  return false;
}

/* 3b. qlinq-2 admission veto triggers single_publisher failover to healthy peer
 */
static int test_v2_single_publisher_failover_on_veto(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");

  qlinq_endpoint_config_t lcfg = qlinq_test_endpoint_config(true, 29415, "tok");
  qlinq_endpoint_t *sub_ep = qlinq_listen(ctx, &lcfg);
  CHECK(sub_ep != NULL, "create listener subscriber");

  size_t denied = 0;
  qlinq_endpoint_config_t p1cfg =
      qlinq_test_endpoint_config(false, 29415, "tok");
  p1cfg.track_admission_callback = deny_all_cb;
  p1cfg.track_admission_user_data = &denied;
  qlinq_endpoint_t *pub1 = qlinq_connect(ctx, &p1cfg);

  qlinq_endpoint_config_t p2cfg =
      qlinq_test_endpoint_config(false, 29415, "tok");
  qlinq_endpoint_t *pub2 = qlinq_connect(ctx, &p2cfg);
  CHECK(pub1 && pub2, "connect two publishers");

  size_t ready_peers = 0;
  bool p1_ready = false, p2_ready = false;
  for (int i = 0; i < 400 && (ready_peers < 2 || !p1_ready || !p2_ready); i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service failover auth");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == sub_ep)
          ready_peers++;
        else if (ev.endpoint == pub1)
          p1_ready = true;
        else if (ev.endpoint == pub2)
          p2_ready = true;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(ready_peers == 2U && p1_ready && p2_ready, "both publishers ready");

  qlinq_stream_config_t scfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "failover/video");
  qlinq_stream_t *s1 = qlinq_publish(pub1, &scfg);
  qlinq_stream_t *s2 = qlinq_publish(pub2, &scfg);
  scfg.single_publisher = true;
  qlinq_stream_t *sub = qlinq_subscribe(sub_ep, &scfg);
  CHECK(s1 && s2 && sub, "open failover streams");

  /* wait until pub2 gets the subscriber (whether chosen first or after pub1
   * rejects) */
  bool pub2_joined = false;
  for (int i = 0; i < 400 && !pub2_joined; i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service failover join");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.stream == s2)
        pub2_joined = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(pub2_joined, "single_publisher failed over to allowing publisher");

  uint8_t frame[32] = "failover-ok";
  qlinq_record_t rec = {.group_id = 1,
                        .sequence = 1,
                        .data = frame,
                        .size = sizeof(frame),
                        .keyframe = true};
  CHECK(qlinq_test_send_ok(qlinq_stream_send(s2, &rec)), "publish from pub2");
  bool received = false;
  for (int i = 0; i < 300 && !received; i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service failover record");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub &&
          ev.record.size == sizeof(frame))
        received = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(received, "single_publisher received media after veto failover");

  qlinq_context_destroy(ctx);
  return 0;
}

static bool deny_video_allow_data_cb(void *user_data,
                                     qlinq_endpoint_t *endpoint,
                                     const qlinq_track_admission_info_t *info) {
  (void)endpoint;
  size_t *video_denied = user_data;
  if (info && info->content_type == QLINQ_CONTENT_VIDEO) {
    (*video_denied)++;
    return false;
  }
  return true;
}

/* 4. moq-lite-07 per-track admission/revocation and public ANNOUNCE events */
static int test_moq_lite_admission_and_announces(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");

  /* verify watch_announces rejects v2 endpoints */
  qlinq_endpoint_config_t v2cfg =
      qlinq_test_endpoint_config(true, 29413, "tok");
  qlinq_endpoint_t *v2ep = qlinq_listen(ctx, &v2cfg);
  CHECK(v2ep != NULL, "create v2 endpoint");
  CHECK(qlinq_endpoint_watch_announces(v2ep, "live") == QLINQ_STATUS_INVALID,
        "watch_announces rejected on v2");
  CHECK(qlinq_endpoint_unwatch_announces(v2ep, "live") == QLINQ_STATUS_INVALID,
        "unwatch_announces rejected on v2");
  qlinq_endpoint_close(v2ep);

  track_admission_ctx_t adm = {0};
  qlinq_endpoint_config_t scfg = qlinq_test_endpoint_config(true, 29414, "tok");
  scfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  scfg.track_admission_callback = test_track_admission_cb;
  scfg.track_admission_user_data = &adm;
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &scfg);
  CHECK(srv != NULL, "create moq-lite listener");

  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 29414, "tok");
  ccfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *cli_a = qlinq_connect(ctx, &ccfg);
  qlinq_endpoint_t *cli_b = qlinq_connect(ctx, &ccfg);
  CHECK(cli_a && cli_b, "connect two moq-lite clients");

  /* validate prefix rules before connect completes */
  CHECK(qlinq_endpoint_watch_announces(cli_a, "/bad") == QLINQ_STATUS_INVALID,
        "leading slash prefix rejected");
  CHECK(qlinq_endpoint_watch_announces(cli_a, "live//x") ==
            QLINQ_STATUS_INVALID,
        "empty segment prefix rejected");
  CHECK(qlinq_endpoint_watch_announces(cli_a, "live") == QLINQ_STATUS_OK,
        "watch prefix live accepted");
  CHECK(qlinq_endpoint_watch_announces(cli_a, "live") == QLINQ_STATUS_OK,
        "duplicate exact watch prefix is idempotent");
  CHECK(qlinq_endpoint_watch_announces(cli_a, "live/cam1") ==
            QLINQ_STATUS_INVALID,
        "overlapping watch prefix rejected");

  uint32_t peer_a = 0, peer_b = 0;
  bool cli_a_ready = false, cli_b_ready = false;
  for (int i = 0;
       i < 400 && (!peer_a || !peer_b || !cli_a_ready || !cli_b_ready); i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service moq-lite auth");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == srv) {
          if (!peer_a)
            peer_a = ev.peer_id;
          else if (!peer_b && ev.peer_id != peer_a)
            peer_b = ev.peer_id;
        } else if (ev.endpoint == cli_a) {
          cli_a_ready = true;
        } else if (ev.endpoint == cli_b) {
          cli_b_ready = true;
        }
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(peer_a != 0 && peer_b != 0 && cli_a_ready && cli_b_ready,
        "both moq-lite clients ready");

  /* publish under live/cam1 and observe QLINQ_EVENT_ANNOUNCE on cli_a */
  qlinq_stream_config_t cam1_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "live/cam1/video");
  qlinq_stream_t *cam1_pub = qlinq_publish(srv, &cam1_cfg);
  CHECK(cam1_pub != NULL, "publish live/cam1/video");

  bool saw_start = false;
  char saved_path[128] = {0};
  char saved_ident[64] = {0};
  for (int i = 0; i < 400 && !saw_start; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service announce start");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_ANNOUNCE && ev.endpoint == cli_a &&
          ev.announce.active && !ev.announce.updated &&
          ev.announce.broadcast_path &&
          strcmp(ev.announce.broadcast_path, "live/cam1") == 0) {
        saw_start = true;
        snprintf(saved_path, sizeof(saved_path), "%s",
                 ev.announce.broadcast_path);
        if (ev.announce.identity)
          snprintf(saved_ident, sizeof(saved_ident), "%s",
                   ev.announce.identity);
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(saw_start && strcmp(saved_path, "live/cam1") == 0 &&
            saved_ident[0] != '\0',
        "cli_a received ANNOUNCE start for live/cam1");

  /* closing live/cam1/video triggers ANNOUNCE end */
  qlinq_stream_close(cam1_pub);
  bool saw_end = false;
  for (int i = 0; i < 400 && !saw_end; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service announce end");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_ANNOUNCE && ev.endpoint == cli_a &&
          !ev.announce.active && !ev.announce.lost &&
          ev.announce.broadcast_path &&
          strcmp(ev.announce.broadcast_path, "live/cam1") == 0) {
        saw_end = true;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(saw_end, "cli_a received ANNOUNCE end for live/cam1");

  /* unwatch retires active covered announcements */
  qlinq_stream_config_t cam2_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "live/cam2/video");
  qlinq_stream_t *cam2_pub = qlinq_publish(srv, &cam2_cfg);
  CHECK(cam2_pub != NULL, "publish live/cam2/video");
  bool saw_cam2 = false;
  for (int i = 0; i < 400 && !saw_cam2; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service cam2 start");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_ANNOUNCE && ev.endpoint == cli_a &&
          ev.announce.active && ev.announce.broadcast_path &&
          strcmp(ev.announce.broadcast_path, "live/cam2") == 0)
        saw_cam2 = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(saw_cam2, "cli_a received ANNOUNCE start for live/cam2");
  CHECK(qlinq_endpoint_unwatch_announces(cli_a, "live") == QLINQ_STATUS_OK,
        "unwatch live");
  bool saw_cam2_retired = false;
  qlinq_event_t ev;
  for (int i = 0; i < 300 && !saw_cam2_retired; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK,
          "service unwatch ANNOUNCE_OK");
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_ANNOUNCE && ev.endpoint == cli_a &&
          !ev.announce.active && ev.announce.broadcast_path &&
          strcmp(ev.announce.broadcast_path, "live/cam2") == 0)
        saw_cam2_retired = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(saw_cam2_retired, "unwatching prefix retired active announcement");
  qlinq_stream_close(cam2_pub);

  /* back-to-back watch calls on authenticated connection must serialize edits
   * via ANNOUNCE_OK rather than closing the session */
  CHECK(qlinq_endpoint_watch_announces(cli_a, "alpha") == QLINQ_STATUS_OK &&
            qlinq_endpoint_watch_announces(cli_a, "beta") == QLINQ_STATUS_OK,
        "back-to-back watch calls accepted");
  qlinq_stream_config_t alpha_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "alpha/s1/t");
  qlinq_stream_config_t beta_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "beta/s2/t");
  qlinq_stream_t *alpha_pub = qlinq_publish(srv, &alpha_cfg);
  qlinq_stream_t *beta_pub = qlinq_publish(srv, &beta_cfg);
  CHECK(alpha_pub && beta_pub, "publish alpha and beta tracks");
  bool saw_alpha = false, saw_beta = false, watch_disc = false;
  for (int i = 0; i < 400 && (!saw_alpha || !saw_beta); i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service queued watches");
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_ANNOUNCE && ev.endpoint == cli_a &&
          ev.announce.active && ev.announce.broadcast_path) {
        if (strcmp(ev.announce.broadcast_path, "alpha/s1") == 0)
          saw_alpha = true;
        if (strcmp(ev.announce.broadcast_path, "beta/s2") == 0)
          saw_beta = true;
      } else if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED) {
        watch_disc = true;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(saw_alpha && saw_beta && !watch_disc,
        "queued back-to-back watches both delivered without closing session");
  qlinq_stream_close(alpha_pub);
  qlinq_stream_close(beta_pub);

  /* moq-lite-07 per-track admission veto + revocation (reliable + datagram) */
  adm.allowed_peer_id = peer_a;
  adm.denied = 0;

  qlinq_stream_config_t pub_rel_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "room/public");
  qlinq_stream_config_t priv_rel_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "room/private");
  qlinq_stream_config_t priv_dg_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "room/private_dg");
  qlinq_stream_t *s_pub = qlinq_publish(srv, &pub_rel_cfg);
  qlinq_stream_t *s_priv = qlinq_publish(srv, &priv_rel_cfg);
  qlinq_stream_t *s_priv_dg = qlinq_publish(srv, &priv_dg_cfg);
  CHECK(s_pub && s_priv && s_priv_dg, "publish moq-lite room tracks");

  /* both clients subscribe to private tracks: one gets admitted (peer_a), the
   * other gets reset with UNAUTHORIZED (peer_b) */
  qlinq_stream_t *a_priv = qlinq_subscribe(cli_a, &priv_rel_cfg);
  qlinq_stream_t *b_priv = qlinq_subscribe(cli_b, &priv_rel_cfg);
  qlinq_stream_t *a_dg = qlinq_subscribe(cli_a, &priv_dg_cfg);
  qlinq_stream_t *b_dg = qlinq_subscribe(cli_b, &priv_dg_cfg);
  CHECK(a_priv && b_priv && a_dg && b_dg, "subscribe moq-lite private tracks");

  size_t priv_joins = 0, sub_errors = 0;
  for (int i = 0; i < 400 && (priv_joins < 2 || sub_errors < 2); i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service moq-lite subs");
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.endpoint == srv &&
          (ev.stream == s_priv || ev.stream == s_priv_dg)) {
        CHECK(ev.peer_id == peer_a, "only peer_a admitted on moq-lite private");
        priv_joins++;
      } else if (ev.type == QLINQ_EVENT_ERROR &&
                 (ev.endpoint == cli_a || ev.endpoint == cli_b)) {
        sub_errors++;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(priv_joins == 2U && adm.denied == 2U && sub_errors >= 2U,
        "peer_b rejected with UNAUTHORIZED on both moq-lite private tracks");

  /* revoke peer_a on room/private and room/private_dg */
  CHECK(qlinq_stream_revoke_peer(s_priv, peer_a) == QLINQ_STATUS_OK,
        "revoke moq-lite reliable subscriber");
  CHECK(qlinq_stream_revoke_peer(s_priv_dg, peer_a) == QLINQ_STATUS_OK,
        "revoke moq-lite datagram subscriber");

  size_t revoke_left = 0, revoke_errors = 0;
  for (int i = 0; i < 300 && (revoke_left < 2 || revoke_errors < 2); i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service moq-lite revoke");
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_LEFT && ev.endpoint == srv &&
          ev.peer_id == peer_a)
        revoke_left++;
      else if (ev.type == QLINQ_EVENT_ERROR &&
               (ev.endpoint == cli_a || ev.endpoint == cli_b))
        revoke_errors++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(revoke_left == 2U && revoke_errors >= 2U,
        "moq-lite revocation reset peer_a streams and emitted SUBSCRIBER_LEFT");

  /* room/public still works on both peers after revocations */
  qlinq_stream_t *a_pub = qlinq_subscribe(cli_a, &pub_rel_cfg);
  qlinq_stream_t *b_pub = qlinq_subscribe(cli_b, &pub_rel_cfg);
  CHECK(a_pub && b_pub, "subscribe room/public");
  size_t pub_joined = 0;
  for (int i = 0; i < 300 && pub_joined < 2; i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service room/public");
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.stream == s_pub)
        pub_joined++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(pub_joined == 2U, "both moq-lite peers still active on room/public");

  qlinq_context_destroy(ctx);
  return 0;
}

/* 5. moq-lite-07 admission uses publisher content_type (including pending subs)
 */
static int test_moq_lite_content_type_admission(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");

  size_t video_denied = 0;
  qlinq_endpoint_config_t scfg = qlinq_test_endpoint_config(true, 29416, "tok");
  scfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  scfg.track_admission_callback = deny_video_allow_data_cb;
  scfg.track_admission_user_data = &video_denied;
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &scfg);

  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 29416, "tok");
  ccfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *cli = qlinq_connect(ctx, &ccfg);
  CHECK(srv && cli, "create moq-lite endpoints");

  bool srv_ready = false, cli_ready = false;
  for (int i = 0; i < 400 && (!srv_ready || !cli_ready); i++) {
    CHECK(qlinq_service(ctx, 5) == QLINQ_STATUS_OK, "service auth");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == srv)
          srv_ready = true;
        if (ev.endpoint == cli)
          cli_ready = true;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(srv_ready && cli_ready, "peers ready");

  /* Case A: video publisher already open -> subscribe denied immediately */
  qlinq_stream_config_t v1_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RELIABLE, "media/v1");
  qlinq_stream_config_t d1_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "media/d1");
  qlinq_stream_t *srv_v1 = qlinq_publish(srv, &v1_cfg);
  qlinq_stream_t *srv_d1 = qlinq_publish(srv, &d1_cfg);
  qlinq_stream_t *cli_v1 = qlinq_subscribe(cli, &v1_cfg);
  qlinq_stream_t *cli_d1 = qlinq_subscribe(cli, &d1_cfg);
  CHECK(srv_v1 && srv_d1 && cli_v1 && cli_d1, "open media streams");

  /* Case B: subscribe arrives BEFORE video publisher opens -> rechecked when
   * publisher opens */
  qlinq_stream_config_t v2_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_DATAGRAM, "media/v2");
  qlinq_stream_t *cli_v2 = qlinq_subscribe(cli, &v2_cfg);
  CHECK(cli_v2 != NULL, "subscribe pending v2");

  bool d1_joined = false, v1_rejected = false, v2_pending_joined = false;
  for (int i = 0; i < 300 && (!d1_joined || !v1_rejected || !v2_pending_joined);
       i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service initial subs");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.endpoint == srv) {
        if (ev.stream == srv_d1)
          d1_joined = true;
        if (strcmp(ev.stream_name, "media/v2") == 0)
          v2_pending_joined = true;
        CHECK(ev.stream != srv_v1, "video v1 must not admit subscriber");
      } else if (ev.type == QLINQ_EVENT_ERROR && ev.stream == cli_v1) {
        v1_rejected = true;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(d1_joined && v1_rejected && v2_pending_joined && video_denied == 1U,
        "v1 video denied immediately, d1 data allowed, v2 pending");

  /* Now open video publisher for v2: pending subscriber must be rechecked and
   * rejected */
  qlinq_stream_t *srv_v2 = qlinq_publish(srv, &v2_cfg);
  CHECK(srv_v2 != NULL, "open video publisher v2");
  bool v2_rejected = false;
  for (int i = 0; i < 300 && !v2_rejected; i++) {
    qlinq_status_t svc = qlinq_service(ctx, 5);
    CHECK(svc == QLINQ_STATUS_OK || svc == QLINQ_STATUS_STATE,
          "service v2 recheck");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_ERROR && ev.stream == cli_v2)
        v2_rejected = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(v2_rejected && video_denied == 2U,
        "pending subscriber rejected when video publisher opened");

  /* 6. Bound total encoded watch set size to MOQ_LITE_MAX_MESSAGE_BYTES */
  {
    qlinq_endpoint_config_t wcfg =
        qlinq_test_endpoint_config(true, 29417, "tok");
    wcfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
    qlinq_endpoint_t *wep = qlinq_listen(ctx, &wcfg);
    CHECK(wep != NULL, "create watch-bound endpoint");
    char big[4097];
    memset(big, 'a', 4096);
    big[4096] = '\0';
    size_t added = 0;
    for (unsigned i = 0; i < 18; i++) {
      big[0] = (char)('a' + (i / 26));
      big[1] = (char)('a' + (i % 26));
      qlinq_status_t st = qlinq_endpoint_watch_announces(wep, big);
      if (st == QLINQ_STATUS_OK)
        added++;
      else
        break;
    }
    /* 15 * (2 + 4096 + 1) + 3 = 61488 <= 65535; 16th exceeds 65535 */
    CHECK(added == 15U, "watch set rejects 16th 4096-byte prefix at 65535B");
    qlinq_endpoint_close(wep);
  }

  qlinq_context_destroy(ctx);
  return 0;
}

static bool toggle_admission_cb(void *user_data, qlinq_endpoint_t *endpoint,
                                const qlinq_track_admission_info_t *info) {
  (void)endpoint;
  (void)info;
  bool *allow = user_data;
  return *allow;
}

/* 7. Flexicast policy change to ALLOW rechecks track admission */
static int test_flexicast_policy_change_admission(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context");

  bool allow = true;
  qlinq_endpoint_config_t scfg =
      qlinq_test_fc_endpoint_config(true, 29418, "tok", "232.0.1.99", 29419);
  scfg.group_policy.present = QLINQ_GROUP_MODE;
  scfg.group_policy.mode = QLINQ_GROUP_MODE_UNICAST_ONLY;
  scfg.track_admission_callback = toggle_admission_cb;
  scfg.track_admission_user_data = &allow;

  qlinq_endpoint_config_t ccfg =
      qlinq_test_fc_endpoint_config(false, 29418, "tok", NULL, 0);

  qlinq_endpoint_t *srv = qlinq_listen(ctx, &scfg);
  qlinq_endpoint_t *cli = qlinq_connect(ctx, &ccfg);
  CHECK(srv && cli, "create flexicast endpoints");

  qlinq_stream_config_t fcfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "fc/guarded");
  qlinq_stream_t *pub = qlinq_publish(srv, &fcfg);
  qlinq_stream_t *sub = qlinq_subscribe(cli, &fcfg);
  CHECK(pub && sub, "open flexicast streams");
  CHECK(qlinq_test_wait_joined(ctx, pub, 500, 5), "subscriber joined unicast");

  /* Flip admission to deny BEFORE enabling Flexicast on the stream */
  allow = false;
  qlinq_group_policy_t gp = {.present = QLINQ_GROUP_MODE,
                             .mode = QLINQ_GROUP_MODE_ALLOW};
  CHECK(qlinq_stream_set_group_policy(pub, &gp) == QLINQ_STATUS_OK,
        "enable group mode ALLOW");
  for (int i = 0; i < 40; i++)
    CHECK(qlinq_test_service_drain(ctx, 5) == QLINQ_STATUS_OK,
          "service after group policy flip");
  qlinq_endpoint_stats_t st = {0};
  CHECK(qlinq_endpoint_get_stats(srv, &st) && st.active_group_members == 0U,
        "denied peer was not offered Flexicast membership on policy change");

  qlinq_context_destroy(ctx);
  return 0;
}

int main(void) {
  if (test_stream_reclamation() != 0)
    return 1;
  if (test_send_until() != 0)
    return 1;
  if (test_v2_admission_revocation_and_peer_paths() != 0)
    return 1;
  if (test_v2_single_publisher_failover_on_veto() != 0)
    return 1;
  if (test_moq_lite_admission_and_announces() != 0)
    return 1;
  if (test_moq_lite_content_type_admission() != 0)
    return 1;
  if (test_flexicast_policy_change_admission() != 0)
    return 1;
  printf("===PROTOCOL FIXES OK===\n");
  return 0;
}
