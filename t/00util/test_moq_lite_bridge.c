#include "moq_lite_fixture.h"
#include "portable_sockets.h"
#include "qlinq_bridge.h"
#include "qlinq_fixture.h"
#include "qlinq_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition, message)                                              \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "moq_lite bridge test failed (line %d): %s\n", __LINE__, \
              message);                                                        \
      return 1;                                                                \
    }                                                                          \
  } while (0)

typedef struct {
  size_t joined;
  size_t records;
  uint8_t payloads[2];
} bridge_obs_t;

static void drain_events(qlinq_context_t *ctx, qlinq_endpoint_t *publisher,
                         qlinq_endpoint_t *subscriber, bridge_obs_t *obs) {
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev)) {
    if (ev.endpoint == publisher && ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
      ++obs->joined;
    if (ev.endpoint == subscriber && ev.type == QLINQ_EVENT_RECORD) {
      assert(obs->records < 2 && ev.record.size == 1 && ev.record.data);
      obs->payloads[obs->records++] = *(const uint8_t *)ev.record.data;
    }
    qlinq_event_release(&ev);
  }
}

static int
run_mixed_bridge_case(uint16_t up_port, uint16_t dn_port,
                      qlinq_protocol_t up_proto, qlinq_delivery_t up_delivery,
                      qlinq_protocol_t dn_proto, qlinq_delivery_t dn_delivery,
                      qlinq_content_type_t content, bool propagate_end) {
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
      qlinq_test_stream_config(content, up_delivery, track);
  qlinq_stream_t *pub_s = qlinq_publish(pub_ep, &pub_sc);
  CHECK(pub_s != NULL, "publish upstream stream");

  qlinq_bridge_config_t bcfg = {
      .upstream = {.listen = false,
                   .endpoint =
                       qlinq_test_endpoint_config(false, up_port, secret),
                   .stream =
                       qlinq_test_stream_config(content, up_delivery, track)},
      .downstream = {.listen = true,
                     .endpoint =
                         qlinq_test_endpoint_config(true, dn_port, secret),
                     .stream =
                         qlinq_test_stream_config(content, dn_delivery, track)},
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
      qlinq_test_stream_config(content, dn_delivery, track);
  qlinq_stream_t *sub_s = qlinq_subscribe(sub_ep, &sub_sc);
  CHECK(sub_s != NULL, "subscribe downstream stream");

  bridge_obs_t obs = {0};
  qlinq_bridge_stats_t bstats = {0};
  for (unsigned i = 0;
       i < 400 && !(obs.joined >= 1 && bstats.downstream_subscribers >= 1 &&
                    bstats.upstream_subscribed);
       i++) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service bridge handshake");
    CHECK(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK,
          "bridge service handshake");
    drain_events(ctx, pub_ep, sub_ep, &obs);
    CHECK(qlinq_bridge_get_stats(bridge, &bstats), "bridge stats handshake");
  }
  CHECK(obs.joined >= 1 && bstats.downstream_subscribers >= 1 &&
            bstats.upstream_subscribed,
        "bridge established mixed-protocol upstream and downstream");

  for (int i = 0; i < 10; ++i) {
    qlinq_service(ctx, 1);
    qlinq_bridge_service(bridge, 1);
    qlinq_test_drain_events(ctx);
  }
  transport_conn_t *conn = qlinq_endpoint_transport(pub_ep)->conns[0];
  lite_fixture_send_group(conn, 1, 1);
  if (propagate_end) {
    quicly_stream_t *sub = quicly_get_stream(conn->quic, 4);
    assert(sub);
    uint8_t buf[64];
    size_t n = 0;
    moq_lite_subscribe_end_t e = {.group_end = 2};
    assert(moq_lite_encode_subscribe_end(buf, sizeof(buf), &e, &n) ==
           MOQ_LITE_OK);
    assert(
        transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
  }
  bool sent_missing = false;
  for (int i = 0; i < 400; ++i) {
    CHECK(qlinq_service(ctx, 2) >= QLINQ_STATUS_OK, "service endpoints");
    int ret = qlinq_bridge_service(bridge, 1);
    drain_events(ctx, pub_ep, sub_ep, &obs);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    CHECK(ret == QLINQ_STATUS_OK, "bridge remains live after reordered input");
    if (!sent_missing && bstats.records_received == 1) {
      CHECK(!bstats.completed, "end waits for missing group");
      lite_fixture_send_group(conn, 0, true);
      sent_missing = true;
    }
    if (obs.records == 2 && (!propagate_end || bstats.completed))
      break;
  }
  CHECK(bstats.records_received == 2 && bstats.records_forwarded == 2,
        "both reordered groups forwarded");
  CHECK(obs.records == 2, "downstream receives both records");
  CHECK(obs.payloads[0] == 0x42 && obs.payloads[1] == 0x41,
        "payloads retain input delivery order");
  if (propagate_end)
    CHECK(bstats.completed, "one-shot completes after both groups");

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
  return 0;
}
typedef struct {
  qlinq_context_t *ctx;
  qlinq_bridge_t *bridge;
  qlinq_stream_t *pub[2], *sub[2];
} shared_fixture_t;

static qlinq_status_t shared_test_timing(void *arg, const qlinq_event_t *ev,
                                         bool start,
                                         qlinq_bridge_timing_t *out) {
  (void)start;
  if (ev->record.size != 1)
    return QLINQ_STATUS_INVALID;
  uint8_t byte = *(const uint8_t *)ev->record.data;
  out->timestamp = *(uint64_t *)arg + byte;
  out->group_id = out->timestamp;
  return QLINQ_STATUS_OK;
}

static int wait_shared_demand(shared_fixture_t *f, size_t video, size_t audio) {
  for (int i = 0; i < 400; i++) {
    CHECK(qlinq_service(f->ctx, 2) >= QLINQ_STATUS_OK, "service A/V endpoints");
    CHECK(qlinq_bridge_service(f->bridge, 2) == QLINQ_STATUS_OK,
          "service shared bridge");
    qlinq_test_drain_events(f->ctx);
    qlinq_bridge_stats_t bridge;
    qlinq_stream_stats_t v, a;
    CHECK(qlinq_bridge_get_stats(f->bridge, &bridge) &&
              qlinq_stream_get_stats(f->pub[0], &v) &&
              qlinq_stream_get_stats(f->pub[1], &a),
          "read per-track demand");
    if (v.subscribers == video && a.subscribers == audio &&
        bridge.downstream_subscribers == video + audio &&
        bridge.downstream_connections == 1 && bridge.upstream_connections == 1)
      return 0;
  }
  CHECK(false, "shared connections carry exactly the requested subscriptions");
}

static int forward_shared_sample(shared_fixture_t *f, size_t track,
                                 uint8_t byte, uint64_t expected_pts) {
  qlinq_record_t record = {.group_id = byte,
                           .sequence = byte,
                           .size = 1,
                           .data = &byte,
                           .keyframe = true};
  CHECK(qlinq_test_send_ok(qlinq_stream_send(f->pub[track], &record)),
        "send on the selected upstream track");
  for (int i = 0; i < 400; i++) {
    CHECK(qlinq_service(f->ctx, 2) >= QLINQ_STATUS_OK, "service sample");
    CHECK(qlinq_bridge_service(f->bridge, 2) == QLINQ_STATUS_OK,
          "service bridge sample");
    qlinq_event_t ev;
    while (qlinq_next_event(f->ctx, &ev)) {
      bool received = ev.type == QLINQ_EVENT_RECORD;
      if (received) {
        CHECK(ev.stream == f->sub[track] && ev.record.size == 1 &&
                  *(const uint8_t *)ev.record.data == byte &&
                  ev.record.moq_timescale == 1000000 &&
                  ev.record.moq_timestamp == expected_pts,
              "payload and timestamp use the selected track's mapping");
      }
      qlinq_event_release(&ev);
      if (received)
        return 0;
    }
  }
  CHECK(false, "selected track delivered a record");
}

static int test_shared_broadcast(void) {
  shared_fixture_t f = {.ctx = qlinq_context_create(NULL)};
  CHECK(f.ctx, "create A/V context");
  const char *secret = "multi-track-test";
  qlinq_endpoint_config_t host_cfg =
      qlinq_test_endpoint_config(true, 29610, secret);
  qlinq_endpoint_t *host = qlinq_listen(f.ctx, &host_cfg);
  CHECK(host, "listen on the shared native endpoint");
  qlinq_stream_config_t video = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RELIABLE, "native/h264");
  qlinq_stream_config_t audio = qlinq_test_stream_config(
      QLINQ_CONTENT_AUDIO, QLINQ_DELIVERY_DATAGRAM, "native/opus");
  f.pub[0] = qlinq_publish(host, &video);
  f.pub[1] = qlinq_publish(host, &audio);
  CHECK(f.pub[0] && f.pub[1], "publish two native tracks");

  uint64_t video_base = 0, audio_base = 125000;
  qlinq_stream_config_t video_out = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "shared/video");
  qlinq_stream_config_t audio_out = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "shared/audio");
  video_out.moq_timescale = audio_out.moq_timescale = 1000000;
  qlinq_bridge_track_config_t companion = {.upstream = audio,
                                           .downstream = audio_out,
                                           .timing_callback =
                                               shared_test_timing,
                                           .timing_user_data = &audio_base};
  qlinq_bridge_config_t cfg = {
      .upstream = {.endpoint = qlinq_test_endpoint_config(false, 29610, secret),
                   .stream = video},
      .downstream = {.listen = true,
                     .endpoint =
                         qlinq_test_endpoint_config(true, 29611, secret),
                     .stream = video_out},
      .timing_callback = shared_test_timing,
      .timing_user_data = &video_base,
      .additional_tracks = &companion,
      .additional_track_count = 1};
  cfg.downstream.endpoint.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  companion.downstream.name = video_out.name;
  CHECK(!qlinq_bridge_open(&cfg), "reject two writers to the same MoQ track");
  companion.downstream = audio_out;
  f.bridge = qlinq_bridge_open(&cfg);
  CHECK(f.bridge, "open one bridge with two tracks");

  qlinq_endpoint_config_t viewer_cfg =
      qlinq_test_endpoint_config(false, 29611, secret);
  viewer_cfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  qlinq_endpoint_t *viewer = qlinq_connect(f.ctx, &viewer_cfg);
  CHECK(viewer, "connect one MoQ viewer");
  video_out.moq_timescale = audio_out.moq_timescale = 0;
  f.sub[0] = qlinq_subscribe(viewer, &video_out);
  CHECK(f.sub[0] && !wait_shared_demand(&f, 1, 0), "video-only viewer");
  CHECK(!forward_shared_sample(&f, 0, 1, 1), "video before audio joins");
  f.sub[1] = qlinq_subscribe(viewer, &audio_out);
  CHECK(f.sub[1] && !wait_shared_demand(&f, 1, 1), "viewer adds audio");
  CHECK(!forward_shared_sample(&f, 1, 1, 125001), "audio on the same session");
  CHECK(!forward_shared_sample(&f, 0, 2, 2), "video continues");
  qlinq_stream_close(f.sub[0]);
  CHECK(!wait_shared_demand(&f, 0, 1), "dropping video keeps audio subscribed");
  CHECK(!forward_shared_sample(&f, 1, 2, 125002), "audio continues alone");

  qlinq_bridge_close(f.bridge);
  qlinq_context_destroy(f.ctx);
  return 0;
}

int main(void) {
  if (test_shared_broadcast())
    return 1;
  qlinq_delivery_t deliveries[] = {QLINQ_DELIVERY_RATELESS,
                                   QLINQ_DELIVERY_FIXEDRATE};
  qlinq_content_type_t contents[] = {QLINQ_CONTENT_DATA, QLINQ_CONTENT_VIDEO};
  unsigned idx = 0;
  for (unsigned c = 0; c < 2; c++) {
    for (unsigned d = 0; d < 2; d++) {
      for (unsigned end = 0; end < 2; end++) {
        if (run_mixed_bridge_case(29500 + 2 * idx, 29501 + 2 * idx,
                                  QLINQ_PROTOCOL_MOQ_LITE_07,
                                  QLINQ_DELIVERY_RELIABLE, QLINQ_PROTOCOL_V2,
                                  deliveries[d], contents[c], end))
          return 1;
        idx++;
      }
    }
  }
  puts("===MOQ LITE BRIDGE OK===");
  return 0;
}
