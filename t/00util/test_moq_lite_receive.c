#include "moq_lite_fixture.h"

static void before_metadata(int fin) {
  transport_fixture_t f = {0};
  lite_fixture_create(&f, 29490 + fin);
  assert(transport_subscribe_conn(f.client.transport, f.client.conn,
                                  lite_fixture_track));
  lite_fixture_send_group(f.server.conn, 0, fin);
  for (int i = 0; i < 60; i++)
    fixture_tick(&f);
  assert(f.server.subscriptions == 1);
  assert(f.client.objects == 1);
  assert(f.client.transport->stats.ep.protocol_errors == 0);
  fixture_destroy(&f);
}

static void record_events(fixture_endpoint_t *ep, const transport_event_t *ev) {
  if (ev->type == TRANSPORT_EVENT_TRACK_END)
    assert(ep->objects == 2);
  if (ev->type == TRANSPORT_EVENT_OBJECT)
    assert(ep->track_ends == 0);
}

static void out_of_order(void) {
  transport_fixture_t f = {0};
  lite_fixture_create(&f, 29492);
  f.client.on_event = record_events;
  fixture_subscribe(&f, &f.client, lite_fixture_track);
  for (int i = 0; i < 10; i++)
    fixture_tick(&f);
  lite_fixture_send_group(f.server.conn, 1, 1);
  quicly_stream_t *sub = quicly_get_stream(f.server.conn->quic, 4);
  assert(sub);
  uint8_t buf[64];
  size_t n = 0;
  moq_lite_subscribe_end_t e = {.group_end = 2};
  assert(moq_lite_encode_subscribe_end(buf, sizeof(buf), &e, &n) ==
         MOQ_LITE_OK);
  assert(transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
  for (int i = 0; i < 10; i++)
    fixture_tick(&f);
  assert(f.client.track_ends == 0);
  lite_fixture_send_group(f.server.conn, 0, 1);
  for (int i = 0; i < 30; i++)
    fixture_tick(&f);
  assert(f.client.objects == 2);
  assert(f.client.track_ends == 1);
  fixture_destroy(&f);
}

static void skipped_prefix(uint64_t type) {
  transport_fixture_t f = {0};
  lite_fixture_create(&f, 29494);
  fixture_subscribe(&f, &f.client, lite_fixture_track);
  for (int i = 0; i < 10; ++i)
    fixture_tick(&f);
  lite_fixture_send_group(f.server.conn, 1, 1);
  quicly_stream_t *sub = quicly_get_stream(f.server.conn->quic, 4);
  assert(sub);
  uint8_t buf[64];
  size_t n = 0;
  moq_lite_subscribe_end_t end = {.group_end = 2};
  assert(moq_lite_encode_subscribe_end(buf, sizeof(buf), &end, &n) ==
         MOQ_LITE_OK);
  assert(transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
  for (int i = 0; i < 60; ++i)
    fixture_tick(&f);
  assert(f.client.objects == 1 && f.client.track_ends == 0);
  moq_lite_subscribe_span_t span = {.group_start = 0, .group_end = 1};
  assert(moq_lite_encode_subscribe_span(buf, sizeof(buf), type, &span, &n) ==
         MOQ_LITE_OK);
  assert(transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
  for (int i = 0; i < 20; ++i)
    fixture_tick(&f);
  assert(f.client.objects == 1 && f.client.track_ends == 1);
  fixture_destroy(&f);
}

static unsigned failures;
static void failed_request(fixture_endpoint_t *ep,
                           const transport_event_t *ev) {
  (void)ep;
  if (ev->type == TRANSPORT_EVENT_SUBSCRIBE_FAILED)
    ++failures;
}

static void reset_request(void) {
  transport_fixture_t f = {0};
  lite_fixture_create(&f, 29495);
  f.client.on_event = failed_request;
  fixture_subscribe(&f, &f.client, lite_fixture_track);
  quicly_stream_t *sub = quicly_get_stream(f.server.conn->quic, 4);
  assert(sub);
  quicly_reset_stream(
      sub, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(MOQ_LITE_STREAM_NOT_FOUND));
  for (int i = 0; i < 20; ++i)
    fixture_tick(&f);
  assert(failures == 1);
  assert(transport_subscribe_conn(f.client.transport, f.client.conn,
                                  lite_fixture_track));
  for (int i = 0; i < 20; ++i)
    fixture_tick(&f);
  assert(f.server.subscriptions == 2);
  fixture_destroy(&f);
}

static void alternating_drops_270(void) {
  transport_fixture_t f = {0};
  lite_fixture_create(&f, 29496);
  fixture_subscribe(&f, &f.client, lite_fixture_track);
  for (int i = 0; i < 10; ++i)
    fixture_tick(&f);
  quicly_stream_t *sub = quicly_get_stream(f.server.conn->quic, 4);
  assert(sub);
  for (uint64_t cycle = 0; cycle < 270; ++cycle) {
    uint8_t buf[64];
    size_t n = 0;
    moq_lite_subscribe_span_t span = {.group_start = cycle * 2U,
                                      .group_end = cycle * 2U + 1U};
    assert(moq_lite_encode_subscribe_span(buf, sizeof(buf),
                                          MOQ_LITE_SUBSCRIBE_DROP, &span,
                                          &n) == MOQ_LITE_OK);
    assert(
        transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
    lite_fixture_send_group(f.server.conn, cycle * 2U + 1U, 1);
    for (int t = 0; t < 4; ++t)
      fixture_tick(&f);
  }
  for (int i = 0; i < 40; ++i)
    fixture_tick(&f);
  assert(f.client.transport->stats.ep.protocol_errors == 0);
  assert(f.client.objects == 270);
  /* a late dropped group below the settled watermark is still rejected */
  lite_fixture_send_group(f.server.conn, 0, 1);
  for (int i = 0; i < 20; ++i)
    fixture_tick(&f);
  assert(f.client.objects == 270);
  fixture_destroy(&f);
}

/* A retained timed track can announce all timestamp gaps on its control
 * stream before the first batch of GROUP streams arrives. */
static void cached_timestamp_gaps(void) {
  const uint64_t groups = 300, step = 116100;
  transport_fixture_t f = {0};
  lite_fixture_create(&f, 29497);
  fixture_subscribe(&f, &f.client, lite_fixture_track);
  quicly_stream_t *sub = quicly_get_stream(f.server.conn->quic, 4);
  assert(sub);
  uint8_t buf[64];
  size_t n;
  for (uint64_t i = 0; i < groups; ++i) {
    moq_lite_subscribe_span_t span = {.group_start = i * step + 1,
                                      .group_end = (i + 1) * step};
    assert(moq_lite_encode_subscribe_span(buf, sizeof(buf),
                                          MOQ_LITE_SUBSCRIBE_SKIP, &span,
                                          &n) == MOQ_LITE_OK);
    assert(transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL,
                                           0));
  }
  moq_lite_subscribe_end_t end = {.group_end = groups * step};
  assert(moq_lite_encode_subscribe_end(buf, sizeof(buf), &end, &n) ==
         MOQ_LITE_OK);
  assert(transport_stream_write_retained(sub, false, buf, n, NULL, 0, NULL, 0));
  for (int i = 0; i < 20; ++i)
    fixture_tick(&f);
  assert(f.client.transport->stats.ep.protocol_errors == 0);
  assert(f.client.track_ends == 0);

  for (uint64_t i = 0; i < groups; ++i) {
    lite_fixture_send_group(f.server.conn, i * step, 1);
    if (i % 12 == 11)
      for (int tick = 0; tick < 6; ++tick)
        fixture_tick(&f);
  }
  for (int i = 0; i < 40; ++i)
    fixture_tick(&f);
  assert(f.client.objects == groups && f.client.track_ends == 1);
  assert(f.client.transport->stats.ep.protocol_errors == 0);
  fixture_destroy(&f);
}

int main(void) {
  before_metadata(0);
  before_metadata(1);
  out_of_order();
  skipped_prefix(MOQ_LITE_SUBSCRIBE_SKIP);
  skipped_prefix(MOQ_LITE_SUBSCRIBE_DROP);
  skipped_prefix(MOQ_LITE_SUBSCRIBE_OLD);
  reset_request();
  alternating_drops_270();
  cached_timestamp_gaps();
  return 0;
}
