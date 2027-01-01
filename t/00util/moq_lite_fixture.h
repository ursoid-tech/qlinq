#ifndef TEST_MOQ_LITE_FIXTURE_H
#define TEST_MOQ_LITE_FIXTURE_H

#include "moq_lite_wire.h"
#include "transport_fixture.h"

static const moq_track_id_t lite_fixture_track = {.type = MOQ_TRACK_DATA,
                                                  .name = "live/data",
                                                  .flags =
                                                      MOQ_TRACK_FLAG_RELIABLE};

static inline void lite_fixture_create(transport_fixture_t *f, uint16_t port) {
  transport_config_t sc =
      transport_test_loopback_config(true, port, fixture_event, &f->server);
  transport_config_t cc =
      transport_test_loopback_config(false, port, fixture_event, &f->client);
  sc.ep.protocol = cc.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  fixture_create_configs(f, &sc, &cc);
  f->server.transport->protocol_ops->on_publish_track(
      f->server.transport, &lite_fixture_track, true);
}

/* Inject a group independently of publisher state, to control stream order. */
static inline void lite_fixture_send_group(transport_conn_t *conn,
                                           uint64_t group, bool fin) {
  quicly_stream_t *s = NULL;
  assert(quicly_open_stream(conn->quic, &s, 1) == 0);
  transport_stream_set_role(s, TRANSPORT_STREAM_ROLE_DATA);
  uint8_t wire[128];
  size_t i = 0, n = 0;
  moq_lite_group_t g = {
      .subscribe_id = 1, .group_start = group, .frame_start = 0};
  wire[i++] = MOQ_LITE_STREAM_UNI_GROUP;
  assert(moq_lite_encode_group(wire + i, sizeof(wire) - i, &g, &n) ==
         MOQ_LITE_OK);
  i += n;
  assert(moq_lite_encode_frame_header(wire + i, sizeof(wire) - i, 1, false, 0,
                                      false, 0, &n) == MOQ_LITE_OK);
  i += n;
  wire[i++] = 0x41 + group;
  assert(moq_lite_encode_group_end(wire + i, sizeof(wire) - i, 1, &n) ==
         MOQ_LITE_OK);
  i += n;
  assert(transport_stream_write_retained(s, true, wire, i, NULL, 0, NULL, 0));
  if (fin)
    assert(quicly_streambuf_egress_shutdown(s) == 0);
}

#endif
