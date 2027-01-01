#include "moq_lite_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "moq_lite_wire test failed at line %d: %s\n", __LINE__,  \
              #cond);                                                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static moq_lite_bytes_t cstr(const char *s) {
  return (moq_lite_bytes_t){(const uint8_t *)s, strlen(s)};
}

static int test_varints_and_opt(void) {
  const uint64_t values[] = {
      0,
      1,
      127,
      128,
      16383,
      16384,
      (UINT64_C(1) << 21) - 1,
      UINT64_C(1) << 21,
      (UINT64_C(1) << 28) - 1,
      UINT64_C(1) << 28,
      (UINT64_C(1) << 35) - 1,
      UINT64_C(1) << 35,
      (UINT64_C(1) << 42) - 1,
      UINT64_C(1) << 42,
      (UINT64_C(1) << 49) - 1,
      UINT64_C(1) << 49,
      (UINT64_C(1) << 56) - 1,
      UINT64_C(1) << 56,
      UINT64_MAX - 1,
      UINT64_MAX,
  };
  const size_t expected_sizes[] = {1, 1, 1, 2, 2, 3, 3, 4, 4, 5,
                                   5, 6, 6, 7, 7, 8, 8, 9, 9, 9};
  for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
    uint8_t buf[16];
    size_t written = 0, consumed = 0;
    uint64_t decoded = 0;
    CHECK(moq_lite_varint_size(values[i]) == expected_sizes[i]);
    CHECK(moq_lite_encode_varint(buf, sizeof(buf), values[i], &written) ==
          MOQ_LITE_OK);
    CHECK(written == expected_sizes[i]);
    CHECK(moq_lite_decode_varint(buf, written, &decoded, &consumed) ==
          MOQ_LITE_OK);
    CHECK(decoded == values[i] && consumed == written);
    for (size_t trunc = 0; trunc < written; trunc++) {
      CHECK(moq_lite_decode_varint(buf, trunc, &decoded, &consumed) ==
            MOQ_LITE_NEED_MORE);
    }
    if (written > 0) {
      CHECK(moq_lite_encode_varint(buf, written - 1U, values[i], &written) ==
            MOQ_LITE_BUFFER_TOO_SMALL);
    }
  }
  /* non-minimal leading-ones encodings are valid per section 8.1 */
  const uint8_t nonmin2[] = {0x80, 0x05};
  uint64_t v = 0;
  size_t n = 0;
  CHECK(moq_lite_decode_varint(nonmin2, sizeof(nonmin2), &v, &n) ==
            MOQ_LITE_OK &&
        v == 5 && n == 2);
  const uint8_t nonmin9[] = {0xFF, 0, 0, 0, 0, 0, 0, 0, 0x2A};
  CHECK(moq_lite_decode_varint(nonmin9, sizeof(nonmin9), &v, &n) ==
            MOQ_LITE_OK &&
        v == 0x2A && n == 9);

  /* opt(i) encoding */
  uint8_t obuf[16];
  size_t ow = 0, oc = 0;
  moq_lite_opt_u64_t opt = {.present = false, .value = 999};
  moq_lite_opt_u64_t dec = {0};
  CHECK(moq_lite_encode_opt(obuf, sizeof(obuf), opt, &ow) == MOQ_LITE_OK &&
        ow == 1 && obuf[0] == 0);
  CHECK(moq_lite_decode_opt(obuf, ow, &dec, &oc) == MOQ_LITE_OK &&
        !dec.present && dec.value == 0 && oc == 1);
  opt = (moq_lite_opt_u64_t){.present = true, .value = 0};
  CHECK(moq_lite_encode_opt(obuf, sizeof(obuf), opt, &ow) == MOQ_LITE_OK &&
        ow == 1 && obuf[0] == 1);
  CHECK(moq_lite_decode_opt(obuf, ow, &dec, &oc) == MOQ_LITE_OK &&
        dec.present && dec.value == 0 && oc == 1);
  opt = (moq_lite_opt_u64_t){.present = true, .value = UINT64_MAX};
  CHECK(moq_lite_encode_opt(obuf, sizeof(obuf), opt, &ow) == MOQ_LITE_INVALID);
  return 0;
}

static int test_utf8_and_paths(void) {
  const uint8_t good_utf8[] = {'a',  0xC3, 0xA9, 0xE2, 0x82,
                               0xAC, 0xF0, 0x9F, 0x98, 0x80};
  CHECK(moq_lite_utf8_valid(good_utf8, sizeof(good_utf8)));
  const uint8_t overlong[] = {0xC0, 0xAF};
  const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
  const uint8_t truncated[] = {0xE2, 0x82};
  CHECK(!moq_lite_utf8_valid(overlong, sizeof(overlong)));
  CHECK(!moq_lite_utf8_valid(surrogate, sizeof(surrogate)));
  CHECK(!moq_lite_utf8_valid(truncated, sizeof(truncated)));

  size_t segs = 0;
  CHECK(moq_lite_path_valid(NULL, 0, &segs) && segs == 0);
  CHECK(moq_lite_path_valid((const uint8_t *)"live/room1", 10, &segs) &&
        segs == 2);
  CHECK(moq_lite_path_valid((const uint8_t *)"a\\/b/c\\\\d", 9, &segs) &&
        segs == 2);
  CHECK(!moq_lite_path_valid((const uint8_t *)"/leading", 8, &segs));
  CHECK(!moq_lite_path_valid((const uint8_t *)"trailing/", 9, &segs));
  CHECK(!moq_lite_path_valid((const uint8_t *)"a//b", 4, &segs));
  CHECK(!moq_lite_path_valid((const uint8_t *)"bad\\escape", 10, &segs));
  CHECK(!moq_lite_path_valid((const uint8_t *)"dangling\\", 9, &segs));

  CHECK(moq_lite_path_has_prefix((const uint8_t *)"live/room1", 10, NULL, 0));
  CHECK(moq_lite_path_has_prefix((const uint8_t *)"live/room1", 10,
                                 (const uint8_t *)"live", 4));
  CHECK(moq_lite_path_has_prefix((const uint8_t *)"live/room1", 10,
                                 (const uint8_t *)"live/room1", 10));
  CHECK(!moq_lite_path_has_prefix((const uint8_t *)"live2/room1", 11,
                                  (const uint8_t *)"live", 4));

  moq_lite_bytes_t bcast = {0}, track = {0};
  CHECK(moq_lite_split_stream_name("demo/room1/video", &bcast, &track));
  CHECK(bcast.len == 10 && memcmp(bcast.data, "demo/room1", 10) == 0);
  CHECK(track.len == 5 && memcmp(track.data, "video", 5) == 0);
  char joined[64];
  CHECK(moq_lite_join_stream_name(bcast, track, joined, sizeof(joined)));
  CHECK(strcmp(joined, "demo/room1/video") == 0);

  CHECK(moq_lite_split_stream_name("audio", &bcast, &track));
  CHECK(bcast.len == 0 && track.len == 5 &&
        memcmp(track.data, "audio", 5) == 0);
  CHECK(moq_lite_join_stream_name(bcast, track, joined, sizeof(joined)));
  CHECK(strcmp(joined, "audio") == 0);

  CHECK(!moq_lite_split_stream_name("", &bcast, &track));
  CHECK(!moq_lite_split_stream_name("/leading", &bcast, &track));
  CHECK(!moq_lite_split_stream_name("trailing/", &bcast, &track));
  /* join rejects unescaped '/' in track name to keep split/join bijective */
  CHECK(!moq_lite_join_stream_name(cstr("live"), cstr("a/b"), joined,
                                   sizeof(joined)));
  CHECK(moq_lite_join_stream_name(cstr("live"), cstr("a\\/b"), joined,
                                  sizeof(joined)));
  return 0;
}

static int test_setup_auth_goaway_probe(void) {
  uint8_t buf[1024];
  size_t written = 0, consumed = 0;

  /* SETUP round-trip and role checks */
  moq_lite_setup_t s = {.has_probe = true,
                        .probe = 1,
                        .has_path = true,
                        .path = cstr("/live?k=1"),
                        .has_role = true,
                        .role = 2,
                        .has_cost = true,
                        .cost = 5,
                        .has_implementation = true,
                        .implementation = cstr("qlinq/0.1"),
                        .has_token = true,
                        .token = cstr("secret-token")};
  CHECK(moq_lite_encode_setup(buf, sizeof(buf), &s, &written) == MOQ_LITE_OK);
  moq_lite_setup_t ds = {0};
  CHECK(moq_lite_decode_setup(buf, written, true, &ds, &consumed) ==
        MOQ_LITE_OK);
  CHECK(consumed == written && ds.has_probe && ds.probe == 1 && ds.has_path &&
        ds.path.len == 9 && ds.has_role && ds.role == 2 && ds.has_cost &&
        ds.cost == 5 && ds.has_implementation && ds.has_token &&
        ds.token.len == 12);
  /* server sending client-only params is PROTOCOL_VIOLATION */
  CHECK(moq_lite_decode_setup(buf, written, false, &ds, &consumed) ==
        MOQ_LITE_INVALID);

  /* AUTH / AUTH_OK / AUTH_ERROR */
  moq_lite_auth_t auth = {.token = cstr("tok123")};
  CHECK(moq_lite_encode_auth(buf, sizeof(buf), &auth, &written) == MOQ_LITE_OK);
  moq_lite_auth_t dauth = {0};
  CHECK(moq_lite_decode_auth(buf, written, &dauth, &consumed) == MOQ_LITE_OK &&
        consumed == written && dauth.token.len == 6 &&
        memcmp(dauth.token.data, "tok123", 6) == 0);
  /* token exceeding 65532 fails with TOO_LARGE */
  moq_lite_auth_t big_auth = {
      .token = {buf, MOQ_LITE_MAX_AUTH_TOKEN_BYTES + 1U}};
  CHECK(moq_lite_encode_auth(buf, sizeof(buf), &big_auth, &written) ==
        MOQ_LITE_TOO_LARGE);

  moq_lite_auth_ok_t aok = {.publish_count = 1,
                            .publish_prefixes = {cstr("pub")},
                            .subscribe_count = 1,
                            .subscribe_prefixes = {cstr("")},
                            .expires_ms = 60000};
  CHECK(moq_lite_encode_auth_ok(buf, sizeof(buf), &aok, &written) ==
        MOQ_LITE_OK);
  uint64_t mtype = 99;
  moq_lite_bytes_t body = {0};
  CHECK(moq_lite_peek_typed_message(buf, written, &mtype, &body, &consumed) ==
            MOQ_LITE_OK &&
        mtype == MOQ_LITE_AUTH_OK && consumed == written);
  moq_lite_auth_ok_t daok = {0};
  CHECK(moq_lite_decode_auth_ok_body(body.data, body.len, &daok) ==
            MOQ_LITE_OK &&
        daok.publish_count == 1 && daok.subscribe_count == 1 &&
        daok.expires_ms == 60000);

  moq_lite_auth_error_t aerr = {.error_code = MOQ_LITE_SESSION_UNAUTHORIZED,
                                .reason = cstr("denied")};
  CHECK(moq_lite_encode_auth_error(buf, sizeof(buf), &aerr, &written) ==
        MOQ_LITE_OK);
  CHECK(moq_lite_peek_typed_message(buf, written, &mtype, &body, &consumed) ==
            MOQ_LITE_OK &&
        mtype == MOQ_LITE_AUTH_ERROR && consumed == written);
  moq_lite_auth_error_t daerr = {0};
  CHECK(moq_lite_decode_auth_error_body(body.data, body.len, &daerr) ==
            MOQ_LITE_OK &&
        daerr.error_code == MOQ_LITE_SESSION_UNAUTHORIZED &&
        daerr.reason.len == 6);

  /* GOAWAY: non-empty URI valid from server, invalid from client */
  moq_lite_goaway_t ga = {.new_session_uri = cstr("https://next.example/moq")};
  CHECK(moq_lite_encode_goaway(buf, sizeof(buf), &ga, &written) == MOQ_LITE_OK);
  moq_lite_goaway_t dga = {0};
  CHECK(moq_lite_decode_goaway(buf, written, false, &dga, &consumed) ==
            MOQ_LITE_OK &&
        consumed == written && dga.new_session_uri.len == 24);
  CHECK(moq_lite_decode_goaway(buf, written, true, &dga, &consumed) ==
        MOQ_LITE_INVALID);

  /* PROBE */
  moq_lite_probe_t pr = {.bitrate = 5000000, .rtt_ms = 23};
  CHECK(moq_lite_encode_probe(buf, sizeof(buf), &pr, &written) == MOQ_LITE_OK);
  moq_lite_probe_t dpr = {0};
  CHECK(moq_lite_decode_probe(buf, written, &dpr, &consumed) == MOQ_LITE_OK &&
        dpr.bitrate == 5000000 && dpr.rtt_ms == 23);

  /* ANNOUNCE_UPDATE round-trip and invalid claim rejection */
  moq_lite_announce_update_t au = {
      .announce_id = 3,
      .epoch = 2,
      .claim = {.cost = 10,
                .above = 0,
                .flags = 0x2,
                .priority = 128,
                .chain_count = 1,
                .chain = {42}},
  };
  CHECK(moq_lite_encode_announce_update(buf, sizeof(buf), &au, &written) ==
        MOQ_LITE_OK);
  CHECK(moq_lite_peek_typed_message(buf, written, &mtype, &body, &consumed) ==
            MOQ_LITE_OK &&
        mtype == MOQ_LITE_ANNOUNCE_UPDATE && consumed == written);
  moq_lite_announce_update_t dau = {0};
  CHECK(moq_lite_decode_announce_update_body(body.data, body.len, &dau) ==
            MOQ_LITE_OK &&
        dau.announce_id == 3 && dau.epoch == 2 && dau.claim.cost == 10 &&
        dau.claim.chain_count == 1 && dau.claim.chain[0] == 42);
  /* bad flags bit in ANNOUNCE_UPDATE fails decode */
  uint8_t bad_au[] = {3, 2, 10, 0, 0x80, 128, 0};
  CHECK(moq_lite_decode_announce_update_body(bad_au, sizeof(bad_au), &dau) ==
        MOQ_LITE_INVALID);
  return 0;
}

static int test_subscribe_group_frame_datagram(void) {
  uint8_t buf[2048];
  size_t written = 0, consumed = 0;

  /* TRACK + TRACK_INFO */
  moq_lite_track_req_t tr = {
      .target = {.broadcast_path = cstr("demo/cam"),
                 .identity = cstr(""),
                 .minted = 0,
                 .node = {0, 0}},
      .track_name = cstr("video"),
  };
  CHECK(moq_lite_encode_track_req(buf, sizeof(buf), &tr, &written) ==
        MOQ_LITE_OK);
  moq_lite_track_req_t dtr = {0};
  CHECK(moq_lite_decode_track_req(buf, written, &dtr, &consumed) ==
            MOQ_LITE_OK &&
        dtr.target.broadcast_path.len == 8 && dtr.track_name.len == 5);

  moq_lite_track_info_t ti = {.publisher_priority = 128,
                              .publisher_max_age = {true, 0},
                              .timescale = 90000,
                              .compression = MOQ_LITE_COMPRESSION_NONE};
  CHECK(moq_lite_encode_track_info(buf, sizeof(buf), &ti, &written) ==
        MOQ_LITE_OK);
  moq_lite_track_info_t dti = {0};
  CHECK(moq_lite_decode_track_info(buf, written, &dti, &consumed) ==
            MOQ_LITE_OK &&
        dti.publisher_priority == 128 && dti.publisher_max_age.present &&
        dti.publisher_max_age.value == 0 && dti.timescale == 90000);

  /* SUBSCRIBE with Live start and None end */
  moq_lite_subscribe_t sub = {
      .subscribe_id = 7,
      .target = tr.target,
      .track_name = cstr("video"),
      .range_count = 1,
      .ranges = {{.subscriber_priority = 200,
                  .group_order = MOQ_LITE_GROUP_ORDER_ASCENDING,
                  .start = {.type = MOQ_LITE_ANCHOR_LIVE,
                            .min_age = {true, 0},
                            .max_age = {false, 0}},
                  .end = {.type = MOQ_LITE_ANCHOR_NONE}}},
      .meta = 0,
  };
  CHECK(moq_lite_encode_subscribe(buf, sizeof(buf), &sub, &written) ==
        MOQ_LITE_OK);
  moq_lite_subscribe_t dsub = {0};
  CHECK(moq_lite_decode_subscribe(buf, written, &dsub, &consumed) ==
            MOQ_LITE_OK &&
        dsub.subscribe_id == 7 && dsub.range_count == 1 &&
        dsub.ranges[0].start.type == MOQ_LITE_ANCHOR_LIVE &&
        dsub.ranges[0].start.min_age.present &&
        dsub.ranges[0].start.min_age.value == 0 &&
        dsub.ranges[0].end.type == MOQ_LITE_ANCHOR_NONE);

  /* Live as End anchor is invalid */
  sub.ranges[0].end.type = MOQ_LITE_ANCHOR_LIVE;
  CHECK(moq_lite_encode_subscribe(buf, sizeof(buf), &sub, &written) ==
        MOQ_LITE_INVALID);

  /* SUBSCRIBE_START / SUBSCRIBE_END / SUBSCRIBE_DROP / SUBSCRIBE_OLD */
  moq_lite_subscribe_start_t st = {.range_id = 0,
                                   .range_start = {true, 0},
                                   .largest_type = MOQ_LITE_LARGEST_EMPTY};
  CHECK(moq_lite_encode_subscribe_start(buf, sizeof(buf), &st, &written) ==
        MOQ_LITE_OK);
  uint64_t mtype = 0;
  moq_lite_bytes_t body = {0};
  CHECK(moq_lite_peek_typed_message(buf, written, &mtype, &body, &consumed) ==
            MOQ_LITE_OK &&
        mtype == MOQ_LITE_SUBSCRIBE_START);
  moq_lite_subscribe_start_t dst = {0};
  CHECK(moq_lite_decode_subscribe_start_body(body.data, body.len, &dst) ==
            MOQ_LITE_OK &&
        dst.range_id == 0 && dst.range_start.present &&
        dst.range_start.value == 0 &&
        dst.largest_type == MOQ_LITE_LARGEST_EMPTY);

  moq_lite_subscribe_span_t span = {
      .group_start = 10, .group_end = 12, .max_age_ms = 500};
  CHECK(moq_lite_encode_subscribe_span(buf, sizeof(buf), MOQ_LITE_SUBSCRIBE_OLD,
                                       &span, &written) == MOQ_LITE_OK);
  CHECK(moq_lite_peek_typed_message(buf, written, &mtype, &body, &consumed) ==
            MOQ_LITE_OK &&
        mtype == MOQ_LITE_SUBSCRIBE_OLD);
  moq_lite_subscribe_span_t dspan = {0};
  CHECK(moq_lite_decode_subscribe_span_body(mtype, body.data, body.len,
                                            &dspan) == MOQ_LITE_OK &&
        dspan.group_start == 10 && dspan.group_end == 12 &&
        dspan.max_age_ms == 500);

  /* GROUP + FRAME empty payload (wire 1) vs GROUP_END (wire 0) */
  moq_lite_group_t grp = {
      .subscribe_id = 7, .group_start = 42, .frame_start = 0};
  CHECK(moq_lite_encode_group(buf, sizeof(buf), &grp, &written) == MOQ_LITE_OK);
  moq_lite_group_t dgrp = {0};
  CHECK(moq_lite_decode_group(buf, written, &dgrp, &consumed) == MOQ_LITE_OK &&
        dgrp.subscribe_id == 7 && dgrp.group_start == 42 &&
        dgrp.frame_start == 0);
  /* reserved group_start UINT64_MAX must fail */
  grp.group_start = UINT64_MAX;
  CHECK(moq_lite_encode_group(buf, sizeof(buf), &grp, &written) ==
        MOQ_LITE_INVALID);

  /* empty frame (payload_len = 0 -> wire value 1) */
  CHECK(moq_lite_encode_frame_header(buf, sizeof(buf), 0, false, 0, false, 0,
                                     &written) == MOQ_LITE_OK &&
        written == 1 && buf[0] == 1);
  moq_lite_frame_header_t fhdr = {0};
  CHECK(moq_lite_decode_frame_header(buf, written, true, false, false, false,
                                     &fhdr) == MOQ_LITE_OK &&
        !fhdr.is_group_end && fhdr.payload_len == 0 && fhdr.header_len == 1);

  /* GROUP_END (wire value 0 + End Delta) */
  CHECK(moq_lite_encode_group_end(buf, sizeof(buf), 3000, &written) ==
        MOQ_LITE_OK);
  CHECK(moq_lite_decode_frame_header(buf, written, false, true, false, false,
                                     &fhdr) == MOQ_LITE_OK &&
        fhdr.is_group_end && fhdr.end_delta == 3000 &&
        fhdr.header_len == written);

  /* Track Datagram 1,200 B ceiling */
  size_t max_p = moq_lite_datagram_max_payload(1400, 1, 1);
  CHECK(max_p == MOQ_LITE_MAX_DATAGRAM_BYTES - 3U);
  uint8_t payload[MOQ_LITE_MAX_DATAGRAM_BYTES];
  memset(payload, 0xAB, sizeof(payload));
  moq_lite_datagram_t dg = {.type = MOQ_LITE_DGRAM_TYPE_TRACK,
                            .subscribe_id = 1,
                            .timestamp = 1,
                            .payload = {payload, max_p}};
  CHECK(moq_lite_encode_datagram(buf, sizeof(buf), 1400, &dg, &written) ==
            MOQ_LITE_OK &&
        written == MOQ_LITE_MAX_DATAGRAM_BYTES);
  moq_lite_datagram_t ddg = {0};
  CHECK(moq_lite_decode_datagram(buf, written, &ddg) == MOQ_LITE_OK &&
        ddg.type == 0 && ddg.subscribe_id == 1 && ddg.timestamp == 1 &&
        ddg.payload.len == max_p);

  /* 1 byte past 1,200 B rejected on both encode and decode */
  dg.payload.len = max_p + 1U;
  CHECK(moq_lite_encode_datagram(buf, sizeof(buf), 1400, &dg, &written) ==
        MOQ_LITE_TOO_LARGE);
  CHECK(moq_lite_decode_datagram(buf, MOQ_LITE_MAX_DATAGRAM_BYTES + 1U, &ddg) ==
        MOQ_LITE_TOO_LARGE);
  return 0;
}

int main(void) {
  int failed = test_varints_and_opt() || test_utf8_and_paths() ||
               test_setup_auth_goaway_probe() ||
               test_subscribe_group_frame_datagram();
  if (!failed)
    puts("===MOQ LITE WIRE OK===");
  return failed;
}
