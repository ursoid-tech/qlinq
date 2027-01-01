#include "moq_lite_wire.h"
#include "portable_sockets.h"
#include "qlinq_bridge.h"
#include "qlinq_fixture.h"
#include "qlinq_internal.h"
#include "transport_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition, message)                                              \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "moq_lite endpoint test failed (line %d): %s\n",         \
              __LINE__, message);                                              \
      return 1;                                                                \
    }                                                                          \
  } while (0)

typedef struct {
  unsigned peer_ready;
  unsigned peer_rejected;
  unsigned peer_disconnected;
  unsigned sub_joined;
  unsigned sub_left;
  unsigned stream_ended;
  uint32_t last_peer_id;
  size_t record_count;
  uint64_t groups[32];
  uint64_t seqs[32];
  uint64_t timestamps[32];
  uint64_t timescales[32];
  size_t sizes[32];
  uint8_t first_byte[32];
  qlinq_delivery_t deliveries[32];
} endpoint_obs_t;

static void drain_events(qlinq_context_t *ctx, qlinq_endpoint_t *ep_a,
                         endpoint_obs_t *obs_a, qlinq_endpoint_t *ep_b,
                         endpoint_obs_t *obs_b) {
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev)) {
    endpoint_obs_t *obs = NULL;
    if (ev.endpoint == ep_a)
      obs = obs_a;
    else if (ev.endpoint == ep_b)
      obs = obs_b;
    if (!obs) {
      qlinq_event_release(&ev);
      continue;
    }
    switch (ev.type) {
    case QLINQ_EVENT_PEER_READY:
      obs->peer_ready++;
      obs->last_peer_id = ev.peer_id;
      break;
    case QLINQ_EVENT_PEER_REJECTED:
      obs->peer_rejected++;
      break;
    case QLINQ_EVENT_PEER_DISCONNECTED:
      obs->peer_disconnected++;
      break;
    case QLINQ_EVENT_SUBSCRIBER_JOINED:
      obs->sub_joined++;
      break;
    case QLINQ_EVENT_SUBSCRIBER_LEFT:
      obs->sub_left++;
      break;
    case QLINQ_EVENT_RECORD:
      if (obs->record_count < 32U) {
        size_t i = obs->record_count;
        obs->groups[i] = ev.record.group_id;
        obs->seqs[i] = ev.record.sequence;
        obs->sizes[i] = ev.record.size;
        obs->first_byte[i] = (ev.record.size > 0 && ev.record.data)
                                 ? ((const uint8_t *)ev.record.data)[0]
                                 : 0;
        obs->deliveries[i] = ev.delivery;
      }
      obs->record_count++;
      break;
    default:
      break;
    }
    qlinq_event_release(&ev);
  }
}

static qlinq_endpoint_config_t lite_cfg(bool listener, uint16_t port,
                                        const char *secret) {
  qlinq_endpoint_config_t cfg =
      qlinq_test_endpoint_config(listener, port, secret);
  cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  return cfg;
}

static int test_fail_fast_contract(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for fail-fast checks");

  /* Flexicast rejected on Lite */
  qlinq_endpoint_config_t cfg = lite_cfg(true, 19410, "lite-secret");
  cfg.group_delivery.enabled = true;
  CHECK(qlinq_listen(ctx, &cfg) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "Flexicast rejected on Lite listener");
  cfg.group_delivery.enabled = false;

  /* repair policy and non-auto repair mode rejected on Lite */
  cfg.repair_policy.present = QLINQ_REPAIR_REACTIVE;
  cfg.repair_policy.reactive_repair = true;
  CHECK(qlinq_listen(ctx, &cfg) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "repair_policy override rejected on Lite endpoint");
  cfg.repair_policy.present = 0;

  cfg.repair_mode = QLINQ_REPAIR_RATELESS;
  CHECK(qlinq_listen(ctx, &cfg) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "non-auto repair_mode rejected on Lite endpoint");
  cfg.repair_mode = QLINQ_REPAIR_AUTO;

  /* auth secret length bounds: 65532 accepted, 65533 and 65535 rejected */
  uint8_t *secret_buf = malloc(65535U);
  CHECK(secret_buf != NULL, "allocate secret buffer");
  memset(secret_buf, 'k', 65535U);
  cfg.security.shared_secret = secret_buf;
  cfg.security.shared_secret_size = 65533U;
  CHECK(qlinq_listen(ctx, &cfg) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "65533-byte secret rejected on Lite endpoint");
  cfg.security.shared_secret_size = 65535U;
  CHECK(qlinq_listen(ctx, &cfg) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "65535-byte secret rejected on Lite endpoint");
  cfg.security.shared_secret_size = MOQ_LITE_MAX_AUTH_TOKEN_BYTES;
  qlinq_endpoint_t *ep = qlinq_listen(ctx, &cfg);
  CHECK(ep != NULL, "65532-byte secret accepted on Lite endpoint");
  free(secret_buf);

  /* FIXEDRATE and RATELESS rejected at publish and subscribe */
  qlinq_stream_config_t sc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_FIXEDRATE, "demo/fec");
  CHECK(qlinq_publish(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "FIXEDRATE publish rejected on Lite");
  CHECK(qlinq_subscribe(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "FIXEDRATE subscribe rejected on Lite");
  sc.delivery = QLINQ_DELIVERY_RATELESS;
  CHECK(qlinq_publish(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "RATELESS publish rejected on Lite");
  CHECK(qlinq_subscribe(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "RATELESS subscribe rejected on Lite");

  /* invalid broadcast path names rejected */
  sc = qlinq_test_stream_config(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RELIABLE,
                                "/leading/slash");
  CHECK(qlinq_publish(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "leading slash path rejected on Lite");
  sc.name = "trailing/";
  CHECK(qlinq_publish(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID,
        "trailing slash path rejected on Lite");

  /* valid RELIABLE and DATAGRAM tracks can share a name (disjoint kinds) */
  sc = qlinq_test_stream_config(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RELIABLE,
                                "demo/stream");
  qlinq_stream_t *rpub = qlinq_publish(ep, &sc);
  CHECK(rpub != NULL, "RELIABLE publish accepted on Lite");
  /* duplicate RELIABLE with different content_type rejected */
  sc.content_type = QLINQ_CONTENT_DATA;
  CHECK(qlinq_publish(ep, &sc) == NULL &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_STATE,
        "duplicate Lite Group Track name rejected regardless of content_type");
  /* DATAGRAM track with same name allowed per section 3.2 */
  sc.delivery = QLINQ_DELIVERY_DATAGRAM;
  qlinq_stream_t *dpub = qlinq_publish(ep, &sc);
  CHECK(dpub != NULL, "DATAGRAM publish with same name accepted on Lite");

  /* send_peer, finite deadline, and >1200 B datagram rejected */
  uint8_t payload[1200];
  memset(payload, 0x42, sizeof(payload));
  qlinq_record_t rec = {
      .group_id = 0, .sequence = 0, .data = payload, .size = 16};
  CHECK(qlinq_stream_send_peer(rpub, 1, &rec) == QLINQ_SEND_INVALID,
        "send_peer rejected on Lite");
  rec.deadline_mode = QLINQ_DEADLINE_FINITE;
  rec.deadline_budget_us = 10000;
  CHECK(qlinq_stream_send(rpub, &rec) == QLINQ_SEND_INVALID,
        "finite per-record deadline rejected on Lite RELIABLE");
  CHECK(qlinq_stream_send(dpub, &rec) == QLINQ_SEND_INVALID,
        "finite per-record deadline rejected on Lite DATAGRAM");
  rec.deadline_mode = QLINQ_DEADLINE_INHERIT;
  rec.deadline_budget_us = 0;
  rec.size = MOQ_LITE_MAX_DATAGRAM_BYTES;
  CHECK(qlinq_stream_send(dpub, &rec) == QLINQ_SEND_INVALID,
        "oversized 1200-byte datagram payload rejected fail-fast on Lite");

  /* reserved close codes 0x01..0x3f rejected */
  CHECK(qlinq_endpoint_disconnect_peer_with_error(ep, 1, 0x01, "bad") ==
            QLINQ_STATUS_INVALID,
        "close code 0x01 rejected");
  CHECK(qlinq_endpoint_disconnect_peer_with_error(ep, 1, 0x3f, "bad") ==
            QLINQ_STATUS_INVALID,
        "close code 0x3f rejected");

  qlinq_context_destroy(ctx);
  return 0;
}

static int test_cross_protocol_rejection(void) {
  static const char secret[] = "cross-proto-sec";
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for ALPN isolation");

  /* case 1: v2 client dialing Lite listener */
  qlinq_endpoint_config_t lcfg = lite_cfg(true, 19411, secret);
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 19411, secret);
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &lcfg);
  qlinq_endpoint_t *cli = qlinq_connect(ctx, &ccfg);
  CHECK(srv && cli, "open Lite listener + v2 client");

  endpoint_obs_t sobs = {0}, cobs = {0};
  for (unsigned i = 0; i < 300 && cobs.peer_disconnected == 0; i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service v2->Lite");
    drain_events(ctx, srv, &sobs, cli, &cobs);
  }
  CHECK(sobs.peer_ready == 0 && cobs.peer_ready == 0 &&
            cobs.peer_disconnected >= 1,
        "v2 client dialing Lite listener rejected at TLS/ALPN");
  qlinq_endpoint_close(cli);
  qlinq_endpoint_close(srv);

  /* case 2: Lite client dialing v2 listener */
  lcfg = qlinq_test_endpoint_config(true, 19412, secret);
  ccfg = lite_cfg(false, 19412, secret);
  srv = qlinq_listen(ctx, &lcfg);
  cli = qlinq_connect(ctx, &ccfg);
  CHECK(srv && cli, "open v2 listener + Lite client");

  sobs = (endpoint_obs_t){0};
  cobs = (endpoint_obs_t){0};
  for (unsigned i = 0; i < 300 && cobs.peer_disconnected == 0; i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service Lite->v2");
    drain_events(ctx, srv, &sobs, cli, &cobs);
  }
  CHECK(sobs.peer_ready == 0 && cobs.peer_ready == 0 &&
            cobs.peer_disconnected >= 1,
        "Lite client dialing v2 listener rejected at TLS/ALPN");

  qlinq_context_destroy(ctx);
  return 0;
}

static int test_lite_delivery_and_coexistence(bool timed, bool early_demand) {
  static const char lite_secret[] = "lite-room-secret";
  static const char v2_secret[] = "v2-private-secret";
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create shared context for v2 + Lite coexistence");

  /* wrong secret rejected via AUTH_ERROR */
  qlinq_endpoint_config_t bad_lcfg = lite_cfg(true, 19413, lite_secret);
  qlinq_endpoint_config_t bad_ccfg = lite_cfg(false, 19413, "wrong-secret");
  qlinq_endpoint_t *bad_srv = qlinq_listen(ctx, &bad_lcfg);
  qlinq_endpoint_t *bad_cli = qlinq_connect(ctx, &bad_ccfg);
  CHECK(bad_srv && bad_cli, "open auth-reject pair");
  endpoint_obs_t bsobs = {0}, bcobs = {0};
  for (unsigned i = 0; i < 300 && !(bsobs.peer_rejected && bcobs.peer_rejected);
       i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service auth reject");
    drain_events(ctx, bad_srv, &bsobs, bad_cli, &bcobs);
  }
  CHECK(bsobs.peer_rejected == 1 && bcobs.peer_rejected == 1 &&
            bsobs.peer_ready == 0 && bcobs.peer_ready == 0,
        "wrong secret rejected cleanly via Lite AUTH_ERROR");
  qlinq_endpoint_close(bad_cli);
  qlinq_endpoint_close(bad_srv);

  /* coexisting Lite pair + v2 pair inside the same qlinq_context_t */
  qlinq_endpoint_config_t l_lcfg = lite_cfg(true, 19414, lite_secret);
  qlinq_endpoint_config_t l_ccfg = lite_cfg(false, 19414, lite_secret);
  qlinq_endpoint_config_t v_lcfg =
      qlinq_test_endpoint_config(true, 19415, v2_secret);
  qlinq_endpoint_config_t v_ccfg =
      qlinq_test_endpoint_config(false, 19415, v2_secret);

  qlinq_endpoint_t *l_srv = qlinq_listen(ctx, &l_lcfg);
  qlinq_endpoint_t *l_cli = qlinq_connect(ctx, &l_ccfg);
  qlinq_endpoint_t *v_srv = qlinq_listen(ctx, &v_lcfg);
  qlinq_endpoint_t *v_cli = qlinq_connect(ctx, &v_ccfg);
  CHECK(l_srv && l_cli && v_srv && v_cli,
        "open coexisting v2 and Lite endpoints in one context");

  qlinq_stream_config_t rel_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RELIABLE, "live/demo/video");
  qlinq_stream_config_t dg_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "live/demo/video");
  qlinq_stream_config_t v2_cfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "private/vpn");

  qlinq_stream_config_t rel_pub_cfg = rel_cfg, dg_pub_cfg = dg_cfg;
  rel_pub_cfg.moq_timescale = timed ? 1000000 : 0;
  dg_pub_cfg.moq_timescale = timed ? 48000 : 0;
  qlinq_stream_t *l_rsub = qlinq_subscribe(l_cli, &rel_cfg);
  qlinq_stream_t *l_dsub = qlinq_subscribe(l_cli, &dg_cfg);
  qlinq_stream_t *l_rpub =
      early_demand ? NULL : qlinq_publish(l_srv, &rel_pub_cfg);
  qlinq_stream_t *l_dpub =
      early_demand ? NULL : qlinq_publish(l_srv, &dg_pub_cfg);
  qlinq_stream_t *v_pub = qlinq_publish(v_srv, &v2_cfg);
  qlinq_stream_t *v_sub = qlinq_subscribe(v_cli, &v2_cfg);
  CHECK(l_rsub && l_dsub && v_pub && v_sub,
        "create streams on both Lite and v2 endpoints");

  endpoint_obs_t ls = {0}, lc = {0}, vs = {0}, vc = {0};
  unsigned demanded = 0;
  for (unsigned i = 0;
       i < 400 && !(ls.peer_ready && lc.peer_ready &&
                    (early_demand || ls.sub_joined == 2) && vs.peer_ready &&
                    vc.peer_ready && vs.sub_joined == 1 && l_rpub && l_dpub);
       i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service handshake+subs");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      endpoint_obs_t *obs = ev.endpoint == l_srv   ? &ls
                            : ev.endpoint == l_cli ? &lc
                            : ev.endpoint == v_srv ? &vs
                            : ev.endpoint == v_cli ? &vc
                                                   : NULL;
      if (obs && ev.type == QLINQ_EVENT_PEER_READY) {
        obs->peer_ready++;
        obs->last_peer_id = ev.peer_id;
      } else if (obs && ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED) {
        obs->sub_joined++;
      }
      qlinq_event_release(&ev);
    }
    if (early_demand && !l_rpub &&
        qlinq_endpoint_transport(l_srv)->lite_pending_track_info &&
        ++demanded == 10) {
      l_rpub = qlinq_publish(l_srv, &rel_pub_cfg);
      l_dpub = qlinq_publish(l_srv, &dg_pub_cfg);
    }
  }
  CHECK(l_rpub && l_dpub && ls.peer_ready == 1 && lc.peer_ready == 1 &&
            (early_demand || ls.sub_joined == 2),
        "Lite pair authenticated and subscribed to Group + Datagram tracks");
  CHECK(vs.peer_ready == 1 && vc.peer_ready == 1 && vs.sub_joined == 1,
        "v2 pair authenticated and subscribed in same context");

  /* let DATAGRAMS_INFO arrive on Lite client before sending datagrams */
  for (unsigned i = 0; i < 20; i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "settle DATAGRAMS_INFO");
  }

  /* send Lite reliable multi-group frames including an empty 0-byte frame */
  static const uint8_t g0f0[] = "group0-frame0";
  static const uint8_t g0f2[] = "group0-frame2";
  static const uint8_t g1f0[] = "group1-frame0";
  qlinq_record_t r0 = {
      .group_id = 0, .sequence = 0, .data = g0f0, .size = sizeof(g0f0) - 1U};
  qlinq_record_t r1 = {.group_id = 0, .sequence = 1, .data = NULL, .size = 0};
  qlinq_record_t r2 = {
      .group_id = 0, .sequence = 2, .data = g0f2, .size = sizeof(g0f2) - 1U};
  qlinq_record_t r3 = {
      .group_id = 1, .sequence = 0, .data = g1f0, .size = sizeof(g1f0) - 1U};
  if (timed) {
    r1.moq_timestamp = 3000;
    r2.moq_timestamp = 7500;
    r3.group_id = 12500;
    r3.moq_timestamp = r3.group_id;
    qlinq_record_t bad = r0;
    bad.moq_timestamp = 100;
    CHECK(qlinq_stream_send(l_rpub, &bad) == QLINQ_SEND_INVALID,
          "first frame timestamp must equal Group Start");
  }
  CHECK(qlinq_stream_send(l_rpub, &r0) == QLINQ_SEND_SENT, "send g0 f0");
  CHECK(qlinq_stream_send(l_rpub, &r1) == QLINQ_SEND_SENT,
        "send g0 f1 empty frame");
  CHECK(qlinq_stream_send(l_rpub, &r2) == QLINQ_SEND_SENT, "send g0 f2");
  if (timed) {
    qlinq_record_t bad = r2;
    bad.moq_timestamp--;
    CHECK(qlinq_stream_send(l_rpub, &bad) == QLINQ_SEND_INVALID,
          "reject a backwards frame timestamp");
    bad.group_id = bad.moq_timestamp;
    CHECK(qlinq_stream_send(l_rpub, &bad) == QLINQ_SEND_INVALID,
          "reject a new group overlapping the preceding group");
  }
  CHECK(qlinq_stream_send(l_rpub, &r3) == QLINQ_SEND_SENT, "send g1 f0");
  CHECK(qlinq_stream_finish(l_rpub) == QLINQ_STATUS_OK,
        "finish Lite reliable track (GROUP_END + SUBSCRIBE_END)");

  /* send Lite Track Datagram (near 1,200 B cap) and verify >1,200 B fails */
  uint8_t dpay[1100];
  memset(dpay, 0x55, sizeof(dpay));
  qlinq_record_t drec = {
      .group_id = 0, .sequence = 77, .data = dpay, .size = sizeof(dpay)};
  drec.moq_timestamp = timed ? 960 : 0;
  CHECK(qlinq_stream_send(l_dpub, &drec) == QLINQ_SEND_SENT,
        "send Lite Track Datagram");
  uint8_t big_dpay[1199];
  memset(big_dpay, 0xAA, sizeof(big_dpay));
  qlinq_record_t big_drec = {.group_id = 0,
                             .sequence = 78,
                             .data = big_dpay,
                             .size = sizeof(big_dpay)};
  CHECK(qlinq_stream_send(l_dpub, &big_drec) == QLINQ_SEND_INVALID,
        "reject Lite Track Datagram exceeding 1,200-byte body cap");

  /* send v2 record concurrently in same context */
  static const uint8_t v2_msg[] = "v2-coexist";
  qlinq_record_t vrec = {.group_id = 0,
                         .sequence = 1,
                         .data = v2_msg,
                         .size = sizeof(v2_msg) - 1U};
  CHECK(qlinq_stream_send(v_pub, &vrec) == QLINQ_SEND_SENT,
        "send v2 record in same context");

  for (unsigned i = 0;
       i < 400 && !(lc.record_count >= 5 && vc.record_count >= 1); i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service delivery");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      endpoint_obs_t *obs = ev.endpoint == l_srv   ? &ls
                            : ev.endpoint == l_cli ? &lc
                            : ev.endpoint == v_srv ? &vs
                            : ev.endpoint == v_cli ? &vc
                                                   : NULL;
      if (obs && ev.type == QLINQ_EVENT_RECORD && obs->record_count < 32U) {
        size_t idx = obs->record_count++;
        obs->groups[idx] = ev.record.group_id;
        obs->seqs[idx] = ev.record.sequence;
        obs->timestamps[idx] = ev.record.moq_timestamp;
        obs->timescales[idx] = ev.record.moq_timescale;
        obs->sizes[idx] = ev.record.size;
        obs->first_byte[idx] = (ev.record.size > 0 && ev.record.data)
                                   ? ((const uint8_t *)ev.record.data)[0]
                                   : 0;
        obs->deliveries[idx] = ev.delivery;
      }
      qlinq_event_release(&ev);
    }
  }

  CHECK(vc.record_count == 1 && vc.sizes[0] == sizeof(v2_msg) - 1U,
        "v2 subscriber received exact record while coexisting with Lite");
  CHECK(vc.timescales[0] == 0 && vc.timestamps[0] == 0,
        "native records expose no MoQ timing metadata");
  CHECK(lc.record_count == 5,
        "Lite subscriber received all 4 Group frames + 1 Track Datagram");

  bool saw_empty = false, saw_g1 = false, saw_dgram = false;
  for (size_t i = 0; i < lc.record_count; i++) {
    if (lc.deliveries[i] == QLINQ_DELIVERY_RELIABLE) {
      const uint64_t group_zero_pts[] = {0, 3000, 7500};
      CHECK(lc.seqs[i] < 3, "valid group frame index");
      uint64_t pts =
          lc.groups[i] ? r3.moq_timestamp : group_zero_pts[lc.seqs[i]];
      CHECK(lc.timescales[i] == (timed ? 1000000U : 0U) &&
                lc.timestamps[i] == (timed ? pts : 0U),
            "decoded reliable frame timing");
    } else {
      CHECK(lc.timescales[i] == (timed ? 48000U : 0U) &&
                lc.timestamps[i] == drec.moq_timestamp,
            "decoded datagram timing");
    }
    if (lc.deliveries[i] == QLINQ_DELIVERY_RELIABLE && lc.groups[i] == 0 &&
        lc.seqs[i] == 1 && lc.sizes[i] == 0)
      saw_empty = true;
    if (lc.deliveries[i] == QLINQ_DELIVERY_RELIABLE &&
        lc.groups[i] == r3.group_id && lc.seqs[i] == 0 &&
        lc.sizes[i] == sizeof(g1f0) - 1U)
      saw_g1 = true;
    if (lc.deliveries[i] == QLINQ_DELIVERY_DATAGRAM &&
        lc.seqs[i] == (timed ? 960U : 77U) && lc.sizes[i] == sizeof(dpay) &&
        lc.first_byte[i] == 0x55)
      saw_dgram = true;
  }
  CHECK(saw_empty, "received empty 0-byte Lite FRAME distinct from GROUP_END");
  CHECK(saw_g1, "received second Group Stream after GROUP_END");
  CHECK(saw_dgram, "received 1,100-byte Lite Track Datagram");

  /* unsubscribe notifies publisher via CANCELLED reset */
  qlinq_stream_close(l_dsub);
  for (unsigned i = 0; i < 200 && ls.sub_left == 0; i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service unsubscribe");
    drain_events(ctx, l_srv, &ls, l_cli, &lc);
  }
  CHECK(ls.sub_left >= 1, "Lite unsubscribe delivered SUBSCRIBER_LEFT");

  /* orderly shutdown sends GOAWAY and disconnects cleanly */
  CHECK(qlinq_endpoint_shutdown(l_srv, "maintenance") == QLINQ_STATUS_OK,
        "Lite orderly shutdown");
  for (unsigned i = 0; i < 200 && lc.peer_disconnected == 0; i++) {
    CHECK(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK, "service shutdown");
    drain_events(ctx, l_srv, &ls, l_cli, &lc);
  }
  CHECK(lc.peer_disconnected >= 1, "Lite peer observed clean shutdown");

  qlinq_context_destroy(ctx);
  return 0;
}

static int run_mixed_bridge_case(uint16_t up_port, uint16_t dn_port,
                                 qlinq_protocol_t up_proto,
                                 qlinq_delivery_t up_delivery,
                                 qlinq_protocol_t dn_proto,
                                 qlinq_delivery_t dn_delivery,
                                 bool propagate_end) {
  const char *secret = "bridge-secret";
  const char *track = "demo/bridge";

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create bridge test context");

  qlinq_endpoint_config_t pub_cfg =
      qlinq_test_endpoint_config(true, up_port, secret);
  pub_cfg.protocol = up_proto;
  qlinq_endpoint_t *pub_ep = qlinq_listen(ctx, &pub_cfg);
  CHECK(pub_ep != NULL, "listen upstream publisher");
  qlinq_stream_config_t pub_sc =
      qlinq_test_stream_config(QLINQ_CONTENT_DATA, up_delivery, track);
  qlinq_stream_t *pub_s = qlinq_publish(pub_ep, &pub_sc);
  CHECK(pub_s != NULL, "publish upstream stream");

  qlinq_bridge_config_t bcfg = {
      .upstream = {.listen = false,
                   .endpoint =
                       qlinq_test_endpoint_config(false, up_port, secret),
                   .stream = qlinq_test_stream_config(QLINQ_CONTENT_DATA,
                                                      up_delivery, track)},
      .downstream = {.listen = true,
                     .endpoint =
                         qlinq_test_endpoint_config(true, dn_port, secret),
                     .stream = qlinq_test_stream_config(QLINQ_CONTENT_DATA,
                                                        dn_delivery, track)},
      .propagate_track_end = propagate_end,
  };
  bcfg.upstream.endpoint.protocol = up_proto;
  bcfg.downstream.endpoint.protocol = dn_proto;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  CHECK(bridge != NULL, "open mixed-protocol bridge");

  qlinq_endpoint_config_t sub_cfg =
      qlinq_test_endpoint_config(false, dn_port, secret);
  sub_cfg.protocol = dn_proto;
  qlinq_endpoint_t *sub_ep = qlinq_connect(ctx, &sub_cfg);
  CHECK(sub_ep != NULL, "connect downstream subscriber");
  qlinq_stream_config_t sub_sc =
      qlinq_test_stream_config(QLINQ_CONTENT_DATA, dn_delivery, track);
  qlinq_stream_t *sub_s = qlinq_subscribe(sub_ep, &sub_sc);
  CHECK(sub_s != NULL, "subscribe downstream stream");

  endpoint_obs_t po = {0}, so = {0};
  qlinq_bridge_stats_t bstats = {0};
  for (unsigned i = 0;
       i < 400 && !(po.sub_joined >= 1 && bstats.downstream_subscribers >= 1 &&
                    bstats.upstream_subscribed);
       i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service bridge handshake");
    CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
          "bridge service handshake");
    drain_events(ctx, pub_ep, &po, sub_ep, &so);
    CHECK(qlinq_bridge_get_stats(bridge, &bstats), "bridge stats handshake");
  }
  CHECK(po.sub_joined >= 1 && bstats.downstream_subscribers >= 1 &&
            bstats.upstream_subscribed,
        "bridge established mixed-protocol upstream and downstream");

  const uint8_t p0[] = "bridge-frame-0";
  const uint8_t p1[] = "bridge-frame-1";
  qlinq_record_t r0 = {.group_id = 0,
                       .sequence = 0,
                       .data = p0,
                       .size = sizeof(p0) - 1U,
                       .keyframe = true};
  qlinq_record_t r1 = {.group_id = 1,
                       .sequence = 1,
                       .data = p1,
                       .size = sizeof(p1) - 1U,
                       .keyframe = true};
  qlinq_send_result_t s0 = qlinq_stream_send(pub_s, &r0);
  CHECK(s0 == QLINQ_SEND_SENT || s0 == QLINQ_SEND_BUFFERED,
        "publish bridge record 0");
  qlinq_send_result_t s1 = qlinq_stream_send(pub_s, &r1);
  CHECK(s1 == QLINQ_SEND_SENT || s1 == QLINQ_SEND_BUFFERED,
        "publish bridge record 1");
  bool finish_sent = !propagate_end;
  for (unsigned i = 0; i < 400; i++) {
    if (!finish_sent) {
      qlinq_status_t fst = qlinq_stream_finish(pub_s);
      CHECK(fst == QLINQ_STATUS_OK || fst == QLINQ_STATUS_AGAIN,
            "finish upstream bridge track");
      if (fst == QLINQ_STATUS_OK)
        finish_sent = true;
    }
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service bridge forward");
    CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
          "bridge service forward");
    drain_events(ctx, pub_ep, &po, sub_ep, &so);
    CHECK(qlinq_bridge_get_stats(bridge, &bstats), "bridge stats forward");
    if (finish_sent && so.record_count >= 2 &&
        (!propagate_end || bstats.completed))
      break;
  }
  CHECK(finish_sent, "upstream track finish succeeded");

  CHECK(so.record_count == 2, "downstream subscriber received both records");
  CHECK(so.sizes[0] == sizeof(p0) - 1U && so.sizes[1] == sizeof(p1) - 1U,
        "downstream record sizes match");
  CHECK(bstats.records_received == 2 && bstats.records_forwarded == 2,
        "bridge forwarded both records");
  if (propagate_end)
    CHECK(bstats.completed && bstats.track_ends_forwarded == 1,
          "bridge propagated track end to downstream");

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
  return 0;
}

static int test_mixed_protocol_bridge(void) {
  /* fail-fast: invalid moq_session_path rejected (missing '/', or on v2) */
  qlinq_endpoint_config_t bad_path =
      qlinq_test_endpoint_config(false, 22692, "sec");
  bad_path.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  bad_path.moq_session_path = "no-leading-slash";
  qlinq_context_t *pctx = qlinq_context_create(NULL);
  CHECK(pctx != NULL, "create path validation context");
  CHECK(qlinq_connect(pctx, &bad_path) == NULL,
        "Lite rejects moq_session_path without leading slash");
  bad_path.protocol = QLINQ_PROTOCOL_V2;
  bad_path.moq_session_path = "/demo";
  CHECK(qlinq_connect(pctx, &bad_path) == NULL, "v2 rejects moq_session_path");
  qlinq_context_destroy(pctx);

  /* fail-fast: moq-lite-07 leg rejects RATELESS FEC delivery */
  qlinq_bridge_config_t bad = {
      .upstream = {.listen = false,
                   .endpoint = qlinq_test_endpoint_config(false, 22690, "sec"),
                   .stream = qlinq_test_stream_config(
                       QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "demo/v")},
      .downstream = {.listen = true,
                     .endpoint = qlinq_test_endpoint_config(true, 22691, "sec"),
                     .stream = qlinq_test_stream_config(QLINQ_CONTENT_DATA,
                                                        QLINQ_DELIVERY_RATELESS,
                                                        "demo/v")},
  };
  bad.downstream.endpoint.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  CHECK(qlinq_bridge_open(&bad) == NULL,
        "bridge rejects moq-lite-07 leg with RATELESS delivery");

  /* 1. qlinq-2 rateless FEC -> moq-lite-07 reliable + track end */
  if (run_mixed_bridge_case(22701, 22702, QLINQ_PROTOCOL_V2,
                            QLINQ_DELIVERY_RATELESS, QLINQ_PROTOCOL_MOQ_LITE_07,
                            QLINQ_DELIVERY_RELIABLE, true) != 0)
    return 1;
  /* 2. moq-lite-07 reliable -> qlinq-2 reliable */
  if (run_mixed_bridge_case(22703, 22704, QLINQ_PROTOCOL_MOQ_LITE_07,
                            QLINQ_DELIVERY_RELIABLE, QLINQ_PROTOCOL_V2,
                            QLINQ_DELIVERY_RELIABLE, false) != 0)
    return 1;
  /* 3. moq-lite-07 reliable -> qlinq-2 rateless one-shot track-end */
  if (run_mixed_bridge_case(22707, 22708, QLINQ_PROTOCOL_MOQ_LITE_07,
                            QLINQ_DELIVERY_RELIABLE, QLINQ_PROTOCOL_V2,
                            QLINQ_DELIVERY_RATELESS, true) != 0)
    return 1;
  /* 4. moq-lite-07 datagram -> qlinq-2 datagram */
  if (run_mixed_bridge_case(22705, 22706, QLINQ_PROTOCOL_MOQ_LITE_07,
                            QLINQ_DELIVERY_DATAGRAM, QLINQ_PROTOCOL_V2,
                            QLINQ_DELIVERY_DATAGRAM, false) != 0)
    return 1;

  /* 5. replacement subscriber on v2 -> moq-lite-07 reliable bridge does not
   * stall on queued group-0 records */
  {
    const char *secret = "bridge-repl";
    const char *track = "demo/repl";
    qlinq_context_t *ctx = qlinq_context_create(NULL);
    CHECK(ctx != NULL, "create replacement bridge context");

    qlinq_endpoint_config_t pub_cfg =
        qlinq_test_endpoint_config(true, 22709, secret);
    qlinq_endpoint_t *pub_ep = qlinq_listen(ctx, &pub_cfg);
    CHECK(pub_ep != NULL, "listen replacement upstream publisher");
    qlinq_stream_config_t pub_sc = qlinq_test_stream_config(
        QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, track);
    qlinq_stream_t *pub_s = qlinq_publish(pub_ep, &pub_sc);
    CHECK(pub_s != NULL, "publish replacement upstream track");

    qlinq_bridge_config_t bcfg = {
        .upstream = {.listen = false,
                     .endpoint =
                         qlinq_test_endpoint_config(false, 22709, secret),
                     .stream = qlinq_test_stream_config(
                         QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, track)},
        .downstream = {.listen = true,
                       .endpoint =
                           qlinq_test_endpoint_config(true, 22710, secret),
                       .stream = qlinq_test_stream_config(
                           QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, track)},
    };
    bcfg.downstream.endpoint.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
    qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
    CHECK(bridge != NULL, "open replacement bridge");

    qlinq_endpoint_config_t v_cfg =
        qlinq_test_endpoint_config(false, 22710, secret);
    v_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
    qlinq_endpoint_t *v1 = qlinq_connect(ctx, &v_cfg);
    qlinq_stream_config_t v_sc = qlinq_test_stream_config(
        QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, track);
    qlinq_stream_t *v1_s = qlinq_subscribe(v1, &v_sc);
    CHECK(v1 && v1_s, "connect viewer 1");

    qlinq_bridge_stats_t bst = {0};
    qlinq_stream_stats_t pst = {0};
    for (unsigned i = 0; i < 400; i++) {
      CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service v1 join");
      CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
            "bridge v1 join");
      qlinq_test_drain_events(ctx);
      CHECK(qlinq_bridge_get_stats(bridge, &bst), "stats v1 join");
      CHECK(qlinq_stream_get_stats(pub_s, &pst), "pub stats v1 join");
      if (pst.subscribers >= 1 && bst.downstream_subscribers >= 1 &&
          bst.upstream_subscribed)
        break;
    }
    CHECK(pst.subscribers >= 1 && bst.downstream_subscribers >= 1 &&
              bst.upstream_subscribed,
          "v1 joined replacement bridge");

    const uint8_t d0[] = "rec-0";
    qlinq_record_t r0 = {
        .group_id = 0, .sequence = 0, .data = d0, .size = sizeof(d0) - 1U};
    CHECK(qlinq_stream_send(pub_s, &r0) == QLINQ_SEND_SENT, "send rec 0");
    unsigned v1_rx = 0;
    for (unsigned i = 0; i < 300 && v1_rx == 0; i++) {
      CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service rec 0");
      CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK, "bridge rec 0");
      qlinq_event_t ev;
      while (qlinq_next_event(ctx, &ev)) {
        if (ev.endpoint == v1 && ev.type == QLINQ_EVENT_RECORD)
          v1_rx++;
        qlinq_event_release(&ev);
      }
    }
    CHECK(v1_rx == 1, "v1 received group 0 record 0");

    /* viewer 2 joins, viewer 1 leaves */
    qlinq_endpoint_t *v2 = qlinq_connect(ctx, &v_cfg);
    qlinq_stream_t *v2_s = qlinq_subscribe(v2, &v_sc);
    CHECK(v2 && v2_s, "connect viewer 2");
    for (unsigned i = 0; i < 400; i++) {
      CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service v2 join");
      CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
            "bridge v2 join");
      qlinq_test_drain_events(ctx);
      CHECK(qlinq_bridge_get_stats(bridge, &bst), "stats v2 join");
      if (bst.downstream_subscribers >= 2)
        break;
    }
    CHECK(bst.downstream_subscribers == 2, "v2 joined before v1 left");
    qlinq_stream_close(v1_s);
    for (unsigned i = 0; i < 200; i++) {
      CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service v1 leave");
      CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
            "bridge v1 leave");
      qlinq_test_drain_events(ctx);
      CHECK(qlinq_bridge_get_stats(bridge, &bst), "stats v1 leave");
      if (bst.downstream_subscribers == 1)
        break;
    }
    CHECK(bst.downstream_subscribers == 1, "v1 left, v2 active");

    /* send another group-0 record and a group-1 record; v2 must get both */
    const uint8_t d1[] = "rec-1";
    const uint8_t d2[] = "rec-2";
    qlinq_record_t r1 = {
        .group_id = 0, .sequence = 1, .data = d1, .size = sizeof(d1) - 1U};
    qlinq_record_t r2 = {
        .group_id = 1, .sequence = 2, .data = d2, .size = sizeof(d2) - 1U};
    CHECK(qlinq_stream_send(pub_s, &r1) == QLINQ_SEND_SENT, "send rec 1");
    CHECK(qlinq_stream_send(pub_s, &r2) == QLINQ_SEND_SENT, "send rec 2");
    unsigned v2_rx = 0;
    for (unsigned i = 0; i < 400 && v2_rx < 2; i++) {
      CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service v2 rx");
      CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK, "bridge v2 rx");
      qlinq_event_t ev;
      while (qlinq_next_event(ctx, &ev)) {
        if (ev.endpoint == v2 && ev.type == QLINQ_EVENT_RECORD)
          v2_rx++;
        qlinq_event_release(&ev);
      }
    }
    CHECK(qlinq_bridge_get_stats(bridge, &bst), "final replacement stats");
    CHECK(v2_rx == 2 && bst.records_forwarded == 3 && bst.queued_records == 0,
          "replacement viewer received both records with zero bridge stall");

    qlinq_bridge_close(bridge);
    qlinq_context_destroy(ctx);
  }
  return 0;
}

static int test_lite_review_regressions(void) {
  const char *secret = "review-secret";
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create review regression context");

  /* tight total stream egress budget: 2 MiB control reserve + 128 KiB stream
   * + 32 KiB room so a single 24 KiB frame fits for 1 subscriber but not 2 */
  qlinq_endpoint_config_t srv_cfg =
      qlinq_test_endpoint_config(true, 22720, secret);
  srv_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  srv_cfg.limits.max_reliable_record_bytes = 64U * 1024U;
  srv_cfg.limits.max_stream_egress_bytes = 192U * 1024U;
  srv_cfg.limits.max_total_stream_egress_bytes =
      (2U * 1024U * 1024U) + (224U * 1024U);
  qlinq_endpoint_t *srv = qlinq_listen(ctx, &srv_cfg);
  CHECK(srv != NULL, "listen Lite server for review regressions");

  qlinq_stream_config_t rsc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "demo/fanout");
  qlinq_stream_t *rpub = qlinq_publish(srv, &rsc);
  CHECK(rpub != NULL, "publish reliable fanout track");

  qlinq_stream_config_t dsc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "demo/dgram");
  qlinq_stream_t *dpub = qlinq_publish(srv, &dsc);
  CHECK(dpub != NULL, "publish datagram track");

  qlinq_stream_config_t bsc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "demo/blocked");
  bsc.route_policy =
      (qlinq_route_policy_t){.enabled = true, .allowed_uplinks = 0};
  qlinq_stream_t *rpub_blocked = qlinq_publish(srv, &bsc);
  CHECK(rpub_blocked != NULL, "publish blocked reliable track");

  /* connect subscriber 1 */
  qlinq_endpoint_config_t c1_cfg =
      qlinq_test_endpoint_config(false, 22720, secret);
  c1_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *c1 = qlinq_connect(ctx, &c1_cfg);
  CHECK(c1 != NULL, "connect Lite subscriber 1");
  qlinq_stream_t *c1_rsub = qlinq_subscribe(c1, &rsc);
  qlinq_stream_t *c1_dsub = qlinq_subscribe(c1, &dsc);
  qlinq_stream_config_t c1_bsc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "demo/blocked");
  qlinq_stream_t *c1_bsub = qlinq_subscribe(c1, &c1_bsc);
  CHECK(c1_rsub && c1_dsub && c1_bsub, "subscribe c1 reliable + datagram");

  endpoint_obs_t so = {0}, o1 = {0}, o2 = {0};
  for (unsigned i = 0; i < 400 && so.sub_joined < 3; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service c1 join");
    drain_events(ctx, srv, &so, c1, &o1);
  }
  CHECK(so.sub_joined >= 3, "c1 subscribed to all tracks");

  /* conservative datagram max record size <= 1181 bytes */
  size_t max_dg = qlinq_endpoint_get_datagram_symbol_size(srv);
  CHECK(max_dg > 0 && max_dg <= 1181U,
        "Lite datagram max record size accounts for worst-case header");

  /* 1. Route policy allowed_uplinks = 0 blocks both datagram and reliable */
  const uint8_t blocked_pay[] = "nope";
  qlinq_record_t blocked_rec = {
      .group_id = 0,
      .sequence = 0,
      .data = blocked_pay,
      .size = sizeof(blocked_pay) - 1U,
      .route_policy = {.enabled = true, .allowed_uplinks = 0},
  };
  CHECK(qlinq_stream_send(dpub, &blocked_rec) == QLINQ_SEND_WOULD_BLOCK,
        "Lite datagram respects route policy allowed_uplinks=0");
  qlinq_record_t blocked_rel = {.group_id = 0,
                                .sequence = 0,
                                .data = blocked_pay,
                                .size = sizeof(blocked_pay) - 1U};
  CHECK(qlinq_stream_send(rpub_blocked, &blocked_rel) == QLINQ_SEND_WOULD_BLOCK,
        "Lite reliable respects stream route policy allowed_uplinks=0");
  CHECK(!qlinq_stream_is_writable(rpub_blocked),
        "Lite reliable is_writable false when route policy allows no uplink");

  /* 2. Datagram backpressure returns WOULD_BLOCK (not INVALID) + is_writable */
  const uint8_t dg_pay[32] = {0x77};
  size_t dg_sent = 0;
  qlinq_send_result_t dg_res = QLINQ_SEND_SENT;
  for (size_t i = 0; i < 80; i++) {
    qlinq_record_t drec = {
        .sequence = i + 1U, .data = dg_pay, .size = sizeof(dg_pay)};
    dg_res = qlinq_stream_send(dpub, &drec);
    if (dg_res != QLINQ_SEND_SENT)
      break;
    dg_sent++;
  }
  CHECK(dg_sent == 64U && dg_res == QLINQ_SEND_WOULD_BLOCK,
        "Lite datagram queue saturation returns WOULD_BLOCK after 64 sends");
  CHECK(!qlinq_stream_is_writable(dpub),
        "qlinq_stream_is_writable returns false when datagram queue is full");

  /* 3. A late whole-group subscriber waits for a complete group. */
  const uint8_t f0[] = "key0";
  qlinq_record_t r0 = {.group_id = 1,
                       .sequence = 0,
                       .data = f0,
                       .size = sizeof(f0) - 1U,
                       .keyframe = true};
  CHECK(qlinq_stream_send(rpub, &r0) == QLINQ_SEND_SENT,
        "send group 1 frame 0 to c1");
  bool c1_got_f0 = false;
  for (unsigned i = 0; i < 300 && !c1_got_f0; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "deliver frame 0 to c1");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.endpoint == c1 && ev.type == QLINQ_EVENT_RECORD &&
          ev.delivery == QLINQ_DELIVERY_RELIABLE && ev.record.group_id == 1 &&
          ev.record.sequence == 0)
        c1_got_f0 = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(c1_got_f0, "c1 received frame 0");

  /* connect subscriber 2 mid-group */
  qlinq_endpoint_config_t c2_cfg =
      qlinq_test_endpoint_config(false, 22720, secret);
  c2_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *c2 = qlinq_connect(ctx, &c2_cfg);
  CHECK(c2 != NULL, "connect Lite subscriber 2");
  qlinq_stream_t *c2_rsub = qlinq_subscribe(c2, &rsc);
  CHECK(c2_rsub != NULL, "subscribe c2 mid-group");
  for (unsigned i = 0; i < 400 && so.sub_joined < 4; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service c2 join");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.endpoint == srv && ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
        so.sub_joined++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(so.sub_joined >= 4, "c2 subscribed mid-group");

  const uint8_t f1[] = "delta1";
  qlinq_record_t r1 = {.group_id = 1,
                       .sequence = 1,
                       .data = f1,
                       .size = sizeof(f1) - 1U,
                       .keyframe = false};
  CHECK(qlinq_stream_send(rpub, &r1) == QLINQ_SEND_SENT,
        "send group 1 frame 1 to c1 + c2");

  bool c1_got_f1 = false, c2_got_f1 = false;
  for (unsigned i = 0; i < 100; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "deliver frame 1");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD &&
          ev.delivery == QLINQ_DELIVERY_RELIABLE) {
        if (ev.endpoint == c1 && ev.record.group_id == 1 &&
            ev.record.sequence == 1)
          c1_got_f1 = true;
        if (ev.endpoint == c2 && ev.record.group_id == 1 &&
            ev.record.sequence == 1) {
          c2_got_f1 = true;
        }
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(c1_got_f1 && !c2_got_f1,
        "late whole-group subscriber skips the unavailable group prefix");
  r0.group_id = 2;
  CHECK(qlinq_stream_send(rpub, &r0) == QLINQ_SEND_SENT,
        "start a complete group for both subscribers");
  bool c2_got_next = false;
  for (unsigned i = 0; i < 300 && !c2_got_next; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK,
          "deliver next complete group");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.endpoint == c2 && ev.type == QLINQ_EVENT_RECORD &&
          ev.record.group_id == 2 && ev.record.sequence == 0)
        c2_got_next = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(c2_got_next, "late subscriber receives next group from frame zero");

  /* 4. Reliable fan-out all-recipient retryability under tight egress budget */
  uint8_t *big = calloc(1, 56U * 1024U);
  CHECK(big != NULL, "alloc fanout test payload");
  qlinq_send_result_t fan_res = QLINQ_SEND_SENT;
  for (unsigned k = 0; k < 6; k++) {
    qlinq_record_t brec = {
        .group_id = 2, .sequence = 1U + k, .data = big, .size = 56U * 1024U};
    fan_res = qlinq_stream_send(rpub, &brec);
    if (fan_res != QLINQ_SEND_SENT)
      break;
  }
  free(big);
  CHECK(fan_res == QLINQ_SEND_WOULD_BLOCK,
        "ordinary reliable fan-out returns WOULD_BLOCK (not PARTIAL) when "
        "endpoint budget cannot admit all subscribers");
  (void)o2;

  qlinq_context_destroy(ctx);
  return 0;
}

static bool always_accept_admission(void *user_data, uint32_t peer_id,
                                    qlinq_bytes_t token) {
  (void)peer_id;
  (void)token;
  unsigned *calls = user_data;
  if (calls)
    (*calls)++;
  return true;
}

static int test_hybrid_admission_and_reopen(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create hybrid admission context");

  /* 1. Hybrid TLS preference with always-accept admission callback */
  unsigned admit_calls = 0;
  qlinq_endpoint_config_t srv_cfg =
      qlinq_test_endpoint_config(true, 22723, "hyb-secret");
  srv_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  srv_cfg.security.tls_group_policy = QLINQ_TLS_GROUP_PREFER_HYBRID;
  qlinq_endpoint_t *srv = qlinq_listen_with_admission(
      ctx, &srv_cfg, always_accept_admission, &admit_calls);
  CHECK(srv != NULL, "listen hybrid Lite server");

  qlinq_endpoint_config_t cli_cfg =
      qlinq_test_endpoint_config(false, 22723, "hyb-secret");
  cli_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  cli_cfg.security.tls_group_policy = QLINQ_TLS_GROUP_PREFER_HYBRID;
  qlinq_endpoint_t *cli = qlinq_connect(ctx, &cli_cfg);
  CHECK(cli != NULL, "connect hybrid Lite client");

  endpoint_obs_t so = {0}, co = {0};
  for (unsigned i = 0; i < 400 && (so.peer_ready == 0 || co.peer_ready == 0);
       i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service hybrid auth");
    drain_events(ctx, srv, &so, cli, &co);
  }
  CHECK(admit_calls == 1 && so.peer_ready == 1 && co.peer_ready == 1 &&
            so.peer_rejected == 0 && co.peer_rejected == 0,
        "hybrid Lite client admitted without premature rejection");

  /* 2. Reopening a finished track resets lite_track_pos cleanly */
  qlinq_stream_config_t rsc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "demo/reopen");
  qlinq_stream_t *pub1 = qlinq_publish(srv, &rsc);
  qlinq_stream_t *sub1 = qlinq_subscribe(cli, &rsc);
  CHECK(pub1 && sub1, "open initial reopen track");
  CHECK(qlinq_test_wait_joined(ctx, pub1, 300, 2), "sub1 joined");

  const uint8_t p1[] = "first";
  qlinq_record_t r1 = {
      .group_id = 5, .sequence = 0, .data = p1, .size = sizeof(p1) - 1U};
  CHECK(qlinq_stream_send(pub1, &r1) == QLINQ_SEND_SENT, "send initial group");
  CHECK(qlinq_stream_finish(pub1) == QLINQ_STATUS_OK, "finish initial track");
  qlinq_stream_close(pub1);
  qlinq_stream_close(sub1);
  for (unsigned i = 0; i < 100; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "drain closed track");
    qlinq_test_drain_events(ctx);
  }

  qlinq_stream_t *pub2 = qlinq_publish(srv, &rsc);
  qlinq_stream_t *sub2 = qlinq_subscribe(cli, &rsc);
  CHECK(pub2 && sub2, "reopen track with same name");
  CHECK(qlinq_test_wait_joined(ctx, pub2, 300, 2), "sub2 joined");
  const uint8_t p2[] = "second";
  qlinq_record_t r2 = {
      .group_id = 0, .sequence = 0, .data = p2, .size = sizeof(p2) - 1U};
  CHECK(qlinq_stream_send(pub2, &r2) == QLINQ_SEND_SENT,
        "reopened track accepts fresh group 0 immediately");

  bool got_p2 = false;
  for (unsigned i = 0; i < 300 && !got_p2; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "deliver reopened frame");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.endpoint == cli && ev.type == QLINQ_EVENT_RECORD &&
          ev.record.group_id == 0 && ev.record.size == sizeof(p2) - 1U)
        got_p2 = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(got_p2, "subscriber received frame on reopened track");

  /* 3. Publisher-only close tears down stale subscription cleanly */
  qlinq_stream_close(pub2);
  for (unsigned i = 0; i < 100; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "drain pub-only close");
    qlinq_test_drain_events(ctx);
  }
  qlinq_stream_t *pub3 = qlinq_publish(srv, &rsc);
  CHECK(pub3 != NULL, "reopen publisher after pub-only close");
  qlinq_stream_stats_t p3_stats = {0};
  CHECK(qlinq_stream_get_stats(pub3, &p3_stats) && p3_stats.subscribers == 0,
        "stale subscription removed on publisher-only close");
  qlinq_stream_close(sub2);
  qlinq_stream_t *sub3 = qlinq_subscribe(cli, &rsc);
  CHECK(sub3 != NULL && qlinq_test_wait_joined(ctx, pub3, 300, 2),
        "fresh subscriber joins reopened publisher");
  CHECK(qlinq_stream_send(pub3, &r2) == QLINQ_SEND_SENT,
        "publisher-only reopen delivers fresh group 0 cleanly");

  /* 4. Datagram burst followed immediately by finish drains all 16 records */
  qlinq_stream_config_t dsc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "demo/dgburst");
  qlinq_stream_t *dpub = qlinq_publish(srv, &dsc);
  qlinq_stream_t *dsub = qlinq_subscribe(cli, &dsc);
  CHECK(dpub && dsub && qlinq_test_wait_joined(ctx, dpub, 300, 2),
        "datagram burst subscriber joined");
  for (unsigned k = 0; k < 16; k++) {
    uint8_t dp[4] = {'d', 'g', (uint8_t)k, 0};
    qlinq_record_t dr = {
        .group_id = 0, .sequence = k, .data = dp, .size = sizeof(dp)};
    CHECK(qlinq_stream_send(dpub, &dr) == QLINQ_SEND_SENT,
          "queue datagram burst record");
  }
  CHECK(qlinq_stream_finish(dpub) == QLINQ_STATUS_OK,
        "finish datagram track immediately after burst");
  unsigned dg_rx = 0;
  for (unsigned i = 0; i < 400 && dg_rx < 16; i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "drain datagram burst");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.endpoint == cli && ev.type == QLINQ_EVENT_RECORD &&
          ev.stream == dsub)
        dg_rx++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(dg_rx == 16, "all 16 queued datagrams delivered before FIN");

  /* 5. Finishing datagram track A completes even while track B stays busy */
  qlinq_stream_config_t dsc_a = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "demo/dg_a");
  qlinq_stream_config_t dsc_b = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "demo/dg_b");
  transport_t *cli_tp = qlinq_endpoint_transport(cli);
  CHECK(cli_tp && cli_tp->client_conn, "get client transport for busy test");
  uint64_t max_cli_bidi = 0;
  for (uint64_t sid = 0; sid < 200; sid += 4) {
    if (quicly_get_stream(cli_tp->client_conn->quic, sid))
      max_cli_bidi = sid;
  }
  qlinq_stream_t *pub_a = qlinq_publish(srv, &dsc_a);
  qlinq_stream_t *pub_b = qlinq_publish(srv, &dsc_b);
  qlinq_stream_t *sub_a = qlinq_subscribe(cli, &dsc_a);
  qlinq_stream_t *sub_b = qlinq_subscribe(cli, &dsc_b);
  CHECK(pub_a && pub_b && sub_a && sub_b &&
            qlinq_test_wait_joined(ctx, pub_a, 300, 2) &&
            qlinq_test_wait_joined(ctx, pub_b, 300, 2),
        "datagram tracks A and B subscribed");
  quicly_stream_t *sub_a_ctrl =
      quicly_get_stream(cli_tp->client_conn->quic, max_cli_bidi + 4U);
  CHECK(sub_a_ctrl && quicly_sendstate_is_open(&sub_a_ctrl->sendstate),
        "track A subscriber control stream open before finish");
  uint8_t da[4] = {'a', 'a', 'a', 'a'};
  qlinq_record_t ra = {.group_id = 0, .sequence = 0, .data = da, .size = 4};
  CHECK(qlinq_stream_send(pub_a, &ra) == QLINQ_SEND_SENT, "send track A");
  CHECK(qlinq_stream_finish(pub_a) == QLINQ_STATUS_OK, "finish track A");
  unsigned b_sent = 0;
  bool a_done = false;
  for (unsigned i = 0; i < 300 && !a_done; i++) {
    uint8_t db[4] = {'b', (uint8_t)i, 0, 0};
    qlinq_record_t rb = {
        .group_id = 0, .sequence = i, .data = db, .size = sizeof(db)};
    for (unsigned burst = 0; burst < 4; burst++) {
      if (qlinq_stream_send(pub_b, &rb) == QLINQ_SEND_SENT)
        b_sent++;
    }
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service busy track B");
    qlinq_test_drain_events(ctx);
    quicly_stream_t *cur =
        quicly_get_stream(cli_tp->client_conn->quic, max_cli_bidi + 4U);
    if (!cur || !quicly_sendstate_is_open(&cur->sendstate))
      a_done = true;
  }
  CHECK(a_done && b_sent > 0,
        "track A FIN reached subscriber without waiting for busy track B");

  qlinq_context_destroy(ctx);
  return 0;
}

static int test_independent_frame_identity(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  qlinq_endpoint_config_t cfg = qlinq_test_endpoint_config(true, 22721, "test");
  cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  cfg.limits.max_reliable_record_bytes = 128 * 1024;
  cfg.limits.max_stream_egress_bytes = 200 * 1024;
  cfg.limits.max_total_stream_egress_bytes = 2 * 1024 * 1024 + 224 * 1024;
  qlinq_endpoint_t *server = qlinq_listen(ctx, &cfg);
  qlinq_stream_config_t sc = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "live/data");
  qlinq_stream_t *pub = qlinq_publish(server, &sc);
  CHECK(pub, "publish independent track");
  cfg = qlinq_test_endpoint_config(false, 22721, "test");
  cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *clients[2];
  for (int i = 0; i < 2; i++) {
    clients[i] = qlinq_connect(ctx, &cfg);
    CHECK(qlinq_subscribe(clients[i], &sc), "subscribe independent track");
    CHECK(qlinq_test_wait_joined(ctx, pub, 300, 2),
          "join independent subscriber");
  }
  static uint8_t payload[120 * 1024];
  /* consecutive sends without servicing between them: frame 0 -> both,
   * frame 1 (120 KiB) -> partial (blocked subscriber aborts group 0 and
   * emits SUBSCRIBE_DROP), frame 2 -> only unblocked subscriber, then
   * group 1 frame 0 -> both, then miss group 2 frame 0 while group 1 is
   * open -> group 2 frame 1 must NOT open partial group 2, then group 3
   * frame 0 -> both, then finish -> both settle cleanly */
  payload[0] = 0;
  qlinq_record_t f0 = {
      .group_id = 0, .data = payload, .size = 1, .sequence = 0};
  CHECK(qlinq_stream_send_independent(pub, &f0) == QLINQ_SEND_SENT,
        "independent group 0 frame 0 sent to both");
  payload[0] = 1;
  qlinq_record_t f1 = {
      .group_id = 0, .data = payload, .size = sizeof(payload), .sequence = 1};
  CHECK(qlinq_stream_send_independent(pub, &f1) == QLINQ_SEND_PARTIAL,
        "consecutive independent group 0 frame 1 partial without servicing");
  payload[0] = 2;
  qlinq_record_t f2 = {
      .group_id = 0, .data = payload, .size = 1, .sequence = 2};
  CHECK(qlinq_stream_send_independent(pub, &f2) == QLINQ_SEND_SENT,
        "group 0 frame 2 delivered only to unblocked subscriber");
  for (int j = 0; j < 150; j++) {
    qlinq_service(ctx, 2);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        CHECK(ev.record.group_id == 0 &&
                  ev.record.sequence == *(const uint8_t *)ev.record.data,
              "group 0 frames retain publication identity");
      }
      qlinq_event_release(&ev);
    }
  }
  payload[0] = 0;
  qlinq_record_t g1f0 = {
      .group_id = 1, .data = payload, .size = 1, .sequence = 0};
  CHECK(qlinq_stream_send_independent(pub, &g1f0) == QLINQ_SEND_SENT,
        "group 1 frame 0 sent to both");
  /* miss group 2 frame 0 on one subscriber while group 1 is still active */
  payload[0] = 0;
  qlinq_record_t g2f0 = {
      .group_id = 2, .data = payload, .size = sizeof(payload), .sequence = 0};
  CHECK(qlinq_stream_send_independent(pub, &g2f0) == QLINQ_SEND_PARTIAL,
        "group 2 frame 0 partial while blocked subscriber still has group 1");
  for (int j = 0; j < 150; j++) {
    qlinq_service(ctx, 2);
    qlinq_test_drain_events(ctx);
  }
  /* group 2 frame 1 must NOT deliver to the subscriber that missed frame 0 */
  payload[0] = 1;
  qlinq_record_t g2f1 = {
      .group_id = 2, .data = payload, .size = 1, .sequence = 1};
  CHECK(qlinq_stream_send_independent(pub, &g2f1) == QLINQ_SEND_SENT,
        "group 2 frame 1 skips subscriber that missed frame 0");
  unsigned g2f1_rx = 0;
  for (int j = 0; j < 100; j++) {
    qlinq_service(ctx, 2);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.record.group_id == 2 &&
          ev.record.sequence == 1)
        g2f1_rx++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(
      g2f1_rx == 1,
      "subscriber that missed group 2 frame 0 does not receive partial group");

  payload[0] = 0;
  qlinq_record_t g3f0 = {
      .group_id = 3, .data = payload, .size = 1, .sequence = 0};
  CHECK(qlinq_stream_send_independent(pub, &g3f0) == QLINQ_SEND_SENT,
        "group 3 frame 0 sent to both");
  unsigned g3_rx = 0;
  for (int j = 0; j < 150 && g3_rx < 2; j++) {
    qlinq_service(ctx, 2);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.record.group_id == 3 &&
          ev.record.sequence == 0)
        g3_rx++;
      qlinq_event_release(&ev);
    }
  }
  CHECK(g3_rx == 2, "both subscribers resume cleanly on group 3");
  CHECK(qlinq_stream_finish(pub) == QLINQ_STATUS_OK,
        "finish track after independent partial sends");
  for (int j = 0; j < 200; j++) {
    qlinq_service(ctx, 2);
    qlinq_test_drain_events(ctx);
  }
  /* both clients must settle the track and close their subscribe streams */
  qlinq_stream_stats_t pub_stats = {0};
  CHECK(qlinq_stream_get_stats(pub, &pub_stats) && pub_stats.subscribers == 0,
        "all subscribers completed track after independent partial sends");
  qlinq_context_destroy(ctx);
  return 0;
}

int main(void) {
  if (portable_socket_init() != 0)
    return 1;
  int rc = test_fail_fast_contract() || test_cross_protocol_rejection() ||
           test_lite_delivery_and_coexistence(false, false) ||
           test_lite_delivery_and_coexistence(true, false) ||
           test_lite_delivery_and_coexistence(false, true) ||
           test_lite_delivery_and_coexistence(true, true) ||
           test_mixed_protocol_bridge() || test_lite_review_regressions() ||
           test_independent_frame_identity() ||
           test_hybrid_admission_and_reopen();
  portable_socket_cleanup();
  if (!rc)
    puts("===MOQ LITE ENDPOINT OK===");
  return rc;
}
