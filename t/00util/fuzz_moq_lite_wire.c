#include "moq_lite_wire.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size == 0)
    return 0;

  uint8_t selector = data[0];
  const uint8_t *input = data + 1U;
  size_t len = size - 1U;

  uint64_t val = 0;
  size_t consumed = 0;
  if (moq_lite_decode_varint(input, len, &val, &consumed) == MOQ_LITE_OK) {
    uint8_t out[16];
    size_t written = 0;
    (void)moq_lite_encode_varint(out, sizeof(out), val, &written);
  }

  moq_lite_opt_u64_t opt = {0};
  (void)moq_lite_decode_opt(input, len, &opt, &consumed);

  (void)moq_lite_utf8_valid(input, len);
  size_t segs = 0;
  (void)moq_lite_path_valid(input, len, &segs);

  switch (selector % 14U) {
  case 0: {
    moq_lite_setup_t s = {0};
    if (moq_lite_decode_setup(input, len, (selector & 1U) != 0, &s,
                              &consumed) == MOQ_LITE_OK) {
      uint8_t reenc[256];
      size_t w = 0;
      (void)moq_lite_encode_setup(reenc, sizeof(reenc), &s, &w);
    }
    break;
  }
  case 1: {
    moq_lite_auth_t a = {0};
    (void)moq_lite_decode_auth(input, len, &a, &consumed);
    break;
  }
  case 2: {
    moq_lite_auth_ok_t ok = {0};
    (void)moq_lite_decode_auth_ok_body(input, len, &ok);
    break;
  }
  case 3: {
    moq_lite_auth_error_t err = {0};
    (void)moq_lite_decode_auth_error_body(input, len, &err);
    break;
  }
  case 4: {
    moq_lite_goaway_t ga = {0};
    (void)moq_lite_decode_goaway(input, len, (selector & 1U) != 0, &ga,
                                 &consumed);
    break;
  }
  case 5: {
    moq_lite_probe_t pr = {0};
    (void)moq_lite_decode_probe(input, len, &pr, &consumed);
    break;
  }
  case 6: {
    moq_lite_track_req_t tr = {0};
    (void)moq_lite_decode_track_req(input, len, &tr, &consumed);
    moq_lite_track_info_t ti = {0};
    (void)moq_lite_decode_track_info(input, len, &ti, &consumed);
    break;
  }
  case 7: {
    moq_lite_subscribe_t sub = {0};
    if (moq_lite_decode_subscribe(input, len, &sub, &consumed) == MOQ_LITE_OK) {
      uint8_t reenc[512];
      size_t w = 0;
      (void)moq_lite_encode_subscribe(reenc, sizeof(reenc), &sub, &w);
    }
    break;
  }
  case 8: {
    moq_lite_subscribe_update_t upd = {0};
    (void)moq_lite_decode_subscribe_update(input, len, &upd, &consumed);
    break;
  }
  case 9: {
    moq_lite_subscribe_start_t st = {0};
    (void)moq_lite_decode_subscribe_start_body(input, len, &st);
    moq_lite_subscribe_end_t end = {0};
    (void)moq_lite_decode_subscribe_end_body(input, len, &end);
    moq_lite_subscribe_span_t sp = {0};
    (void)moq_lite_decode_subscribe_span_body(MOQ_LITE_SUBSCRIBE_DROP, input,
                                              len, &sp);
    (void)moq_lite_decode_subscribe_span_body(MOQ_LITE_SUBSCRIBE_OLD, input,
                                              len, &sp);
    break;
  }
  case 10: {
    moq_lite_datagrams_req_t dr = {0};
    (void)moq_lite_decode_datagrams_req(input, len, &dr, &consumed);
    moq_lite_datagrams_info_t di = {0};
    (void)moq_lite_decode_datagrams_info(input, len, &di, &consumed);
    uint8_t prio = 0;
    (void)moq_lite_decode_datagrams_update(input, len, &prio, &consumed);
    break;
  }
  case 11: {
    moq_lite_announce_request_t ar = {0};
    (void)moq_lite_decode_announce_request_body(input, len, &ar);
    moq_lite_announce_start_t as = {0};
    (void)moq_lite_decode_announce_start_body(input, len, &as);
    moq_lite_announce_end_t ae = {0};
    (void)moq_lite_decode_announce_end_body(input, len, &ae);
    moq_lite_announce_update_t au = {0};
    (void)moq_lite_decode_announce_update_body(input, len, &au);
    break;
  }
  case 12: {
    moq_lite_group_t grp = {0};
    (void)moq_lite_decode_group(input, len, &grp, &consumed);
    moq_lite_frame_header_t fhdr = {0};
    (void)moq_lite_decode_frame_header(
        input, len, (selector & 1U) != 0, (selector & 2U) != 0,
        (selector & 4U) != 0, (selector & 8U) != 0, &fhdr);
    break;
  }
  case 13: {
    moq_lite_datagram_t dg = {0};
    (void)moq_lite_decode_datagram(input, len, &dg);
    break;
  }
  }
  return 0;
}
