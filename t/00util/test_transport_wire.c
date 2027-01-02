#include "transport_wire.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition, message)                                              \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "wire test failed: %s\n", message);                      \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static int test_grouped_records(void) {
  const uint8_t grouped[] = {0, 3, 'a', 'b', 'c', 0, 0, 0, 1, 'd'};
  qlinq_wire_cursor_t cursor = {grouped, sizeof(grouped)};
  const uint8_t *record = NULL;
  size_t size = 99;
  CHECK(qlinq_wire_next_record(&cursor, &record, &size) &&
            record == grouped + 2 && size == 3 && cursor.remaining == 5,
        "grouped record is a borrowed slice");
  CHECK(qlinq_wire_next_record(&cursor, &record, &size) && size == 0 &&
            cursor.remaining == 3,
        "empty record remains available to caller policy");
  CHECK(qlinq_wire_next_record(&cursor, &record, &size) &&
            record == grouped + 9 && size == 1 && cursor.remaining == 0 &&
            !qlinq_wire_next_record(&cursor, &record, &size),
        "grouped records consume exactly their payload");

  for (size_t length = 0; length < 5; length++) {
    cursor = (qlinq_wire_cursor_t){grouped, length};
    record = NULL;
    size = 99;
    CHECK(!qlinq_wire_next_record(&cursor, &record, &size) &&
              cursor.data == grouped && cursor.remaining == length &&
              record == NULL && size == 99,
          "truncated record leaves cursor and output unchanged");
  }
  const uint8_t tail[] = {0, 1, 'x', 0};
  cursor = (qlinq_wire_cursor_t){tail, sizeof(tail)};
  CHECK(qlinq_wire_next_record(&cursor, &record, &size) && size == 1 &&
            !qlinq_wire_next_record(&cursor, &record, &size) &&
            cursor.remaining == 1,
        "complete records preceding a truncated tail remain available");

  uint8_t largest[UINT16_MAX + 2U] = {0xff, 0xff};
  cursor = (qlinq_wire_cursor_t){largest, sizeof(largest)};
  CHECK(qlinq_wire_next_record(&cursor, &record, &size) && size == UINT16_MAX &&
            cursor.remaining == 0,
        "record length uses the full unsigned network-order prefix");
  return 0;
}

static int test_unified_fec(void) {
  const uint8_t audio[] = {'a', 'b', 'c'};
  /* type(1), flags(1), priority(1), path_id(1), send_time(8), elapsed(2),
   * budget(2), sub_id(1), object_id(1), group_id(1), geom(2) = 21 bytes */
  const uint8_t golden[] = {1, 0x41, 2, 4,    1, 2,   3,    4,
                            5, 6,    7, 8,    0, 17,  0x9c, 0x40,
                            9, 63,   0, 0x60, 0, 'a', 'b',  'c'};
  qlinq_wire_fec_header_t h = {.sub_id = 9,
                               .is_keyframe = true,
                               .priority = 2,
                               .path_id = 4,
                               .object_id = 63,
                               .data_symbols = 1,
                               .total_symbols = 1,
                               .symbol_size = 3,
                               .original_size = 3,
                               .remaining_budget_us = 40000,
                               .send_time_ns = UINT64_C(0x0102030405060708)};
  h.origin_time_ns = h.send_time_ns - 17000;
  uint8_t buf[96], type;
  qlinq_wire_fec_header_t out;
  CHECK(QLINQ_WIRE_FEC_HEADER_BASE_SIZE == 21 &&
            qlinq_wire_write_fec_symbol(buf, sizeof(golden), h, audio) ==
                sizeof(golden) &&
            !memcmp(buf, golden, sizeof(golden)) &&
            qlinq_wire_decode_datagram_type(buf, sizeof(golden), &type) ==
                QLINQ_WIRE_OK &&
            type == QLINQ_WIRE_DATAGRAM_FEC,
        "unified audio wire image with 40 ms budget");
  CHECK(qlinq_wire_decode_fec_header(buf, 21, &out) == QLINQ_WIRE_OK &&
            out.is_keyframe && out.sub_id == 9 && out.priority == 2 &&
            out.path_id == 4 && out.object_id == 63 &&
            out.remaining_budget_us == 40000 &&
            out.origin_time_ns == h.origin_time_ns &&
            out.send_time_ns == h.send_time_ns &&
            qlinq_wire_fec_payload_size(&out) == 3,
        "unified audio header roundtrip");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, 21, 1000, 65536000, false, 2000) ==
                QLINQ_WIRE_INVALID &&
            !memcmp(buf, golden, sizeof(golden)),
        "restamp cannot widen a short lifetime");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, 21, 1000, 3000, false, 3000) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, 21, &out) == QLINQ_WIRE_OK &&
            out.remaining_budget_us == QLINQ_WIRE_BUDGET_EXPIRED &&
            out.origin_time_ns == 1000 && out.send_time_ns == 3000 &&
            !memcmp(buf + 21, audio, 3),
        "short expiry preserves payload");
  buf[14] = buf[15] = 0;
  CHECK(qlinq_wire_decode_fec_header(buf, 21, &out) == QLINQ_WIRE_INVALID,
        "reject zero short budget");

  /* rounding both halves down at enqueue must not force a wider header
   * at packetization. the lifetime here is exactly 65,535 us. */
  qlinq_wire_fec_header_t edge = h;
  qlinq_wire_set_fec_deadline(&edge, 1000, 65536000, false, 2500);
  size_t edge_hdr = qlinq_wire_fec_header_size(&edge);
  CHECK(edge_hdr == 27 &&
            qlinq_wire_write_fec_symbol(buf, sizeof(buf), edge, audio) ==
                edge_hdr + 3 &&
            qlinq_wire_stamp_fec_deadline(buf, edge_hdr, 1000, 65536000, false,
                                          3000) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, edge_hdr, &out) ==
                QLINQ_WIRE_OK &&
            out.long_budget && out.remaining_budget_us == 65533 &&
            !memcmp(buf + edge_hdr, audio, 3),
        "fractional enqueue time preserves the lifetime on retry");
  memcpy(buf, golden, sizeof(golden));
  buf[12] = 0x9c;
  buf[13] = 0x40;
  CHECK(qlinq_wire_decode_fec_header(buf, 21, &out) == QLINQ_WIRE_INVALID,
        "reject short lifetime with 40 ms elapsed and 40 ms remaining");

  /* max RFC 9000 varint group_id / object_id, 8-bit priority / path_id,
   * flexicast sub_id=0 and max sub_id all fit inside the unified header */
  qlinq_wire_fec_header_t wide = h;
  wide.sub_id = QLINQ_WIRE_MAX_SUB_ID;
  wide.priority = 255;
  wide.path_id = 255;
  wide.group_id = QLINQ_WIRE_MAX_VARINT;
  wide.object_id = UINT64_C(0x3edcba9876543210);
  wide.data_symbols = 16;
  wide.total_symbols = 1024;
  wide.symbol_index = 1023;
  wide.symbol_size = 1500;
  wide.original_size = 16U * 1500U;
  wide.remaining_budget_us = UINT64_C(7200000000);
  wide.long_budget = true;
  wide.flags = 0;
  size_t wide_hdr = qlinq_wire_fec_header_size(&wide);
  CHECK(
      wide_hdr == QLINQ_WIRE_FEC_HEADER_SIZE &&
          qlinq_wire_encode_fec_header(buf, wide_hdr, &wide) == QLINQ_WIRE_OK &&
          qlinq_wire_decode_fec_header(buf, wide_hdr, &out) == QLINQ_WIRE_OK &&
          out.sub_id == wide.sub_id && out.priority == 255 &&
          out.path_id == 255 && out.group_id == QLINQ_WIRE_MAX_VARINT &&
          out.object_id == wide.object_id && out.data_symbols == 16 &&
          out.total_symbols == 1024 && out.symbol_index == 1023 &&
          out.symbol_size == 1500 && out.original_size == wide.original_size,
      "worst-case unified header stays within QLINQ_WIRE_FEC_HEADER_SIZE");

  qlinq_wire_fec_header_t over_varint = wide;
  over_varint.group_id = QLINQ_WIRE_MAX_VARINT + 1U;
  CHECK(qlinq_wire_fec_header_size(&over_varint) == 0 &&
            qlinq_wire_encode_fec_header(buf, sizeof(buf), &over_varint) ==
                QLINQ_WIRE_INVALID,
        "reject group_id above 2^62 - 1");
  over_varint = wide;
  over_varint.object_id = QLINQ_WIRE_MAX_VARINT + 1U;
  CHECK(qlinq_wire_fec_header_size(&over_varint) == 0 &&
            qlinq_wire_encode_fec_header(buf, sizeof(buf), &over_varint) ==
                QLINQ_WIRE_INVALID,
        "reject object_id above 2^62 - 1");

  /* flexicast shared datagrams encode sub_id = 0 */
  qlinq_wire_fec_header_t fc = h;
  fc.sub_id = 0;
  size_t fc_hdr = qlinq_wire_fec_header_size(&fc);
  CHECK(fc_hdr == 21 &&
            qlinq_wire_encode_fec_header(buf, fc_hdr, &fc) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, fc_hdr, &out) == QLINQ_WIRE_OK &&
            out.sub_id == 0,
        "flexicast sub_id = 0 roundtrip");

  /* out-of-range sub_id / symbol_size / total_symbols rejected */
  qlinq_wire_fec_header_t bad = h;
  bad.sub_id = QLINQ_WIRE_MAX_SUB_ID + 1U;
  CHECK(qlinq_wire_fec_header_size(&bad) == 0 &&
            qlinq_wire_encode_fec_header(buf, sizeof(buf), &bad) ==
                QLINQ_WIRE_INVALID,
        "reject out-of-range sub_id");
  bad = h;
  bad.total_symbols = 1025;
  CHECK(qlinq_wire_fec_header_size(&bad) == 0, "reject total_symbols > 1024");
  bad = h;
  bad.symbol_size = 2048;
  CHECK(qlinq_wire_fec_header_size(&bad) == 0, "reject symbol_size > 2047");

  h.remaining_budget_us = QLINQ_WIRE_BUDGET_EXPLICIT_NONE;
  h.data_symbols = h.total_symbols = 2;
  h.symbol_index = 1;
  h.original_size = 5;
  h.object_id = 16383;
  size_t ext_hdr = qlinq_wire_fec_header_size(&h);
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, audio) ==
                ext_hdr + 2 &&
            qlinq_wire_decode_fec_header(buf, ext_hdr, &out) == QLINQ_WIRE_OK &&
            out.data_symbols == 2 && out.symbol_index == 1 &&
            out.original_size == 5 &&
            out.remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE &&
            qlinq_wire_fec_payload_size(&out) == 2,
        "extended unframed geometry");
  return 0;
}

static int test_unified_framed(void) {
  const uint8_t row[] = {
      QLINQ_WIRE_SYM_WHOLE, 0, 2, 0, 0, 0, 0, 0, 0, 'o', 'k'};
  qlinq_wire_fec_header_t h = {.sub_id = 9,
                               .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                                        QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK,
                               .symbol_size = 1200,
                               .wire_payload_size = sizeof(row),
                               .prev_block_k = 1};
  uint8_t buf[96];
  qlinq_wire_fec_header_t out;
  size_t open_hdr = qlinq_wire_fec_header_size(&h);
  CHECK(open_hdr == 21 &&
            qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, row) ==
                open_hdr + sizeof(row) &&
            qlinq_wire_decode_fec_header(buf, open_hdr, &out) ==
                QLINQ_WIRE_OK &&
            out.sub_id == 9 && out.prev_block_k == 1 &&
            out.wire_payload_size == sizeof(row) && !out.data_symbols &&
            !out.total_symbols,
        "first unified open source");
  /* closed single-symbol full-width framed block with implicit original_size=0
   * must select basic geometry and round-trip through decode */
  qlinq_wire_fec_header_t full_single = {
      .sub_id = 9,
      .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED | QLINQ_WIRE_FEC_FLAG_EOB,
      .symbol_index = 0,
      .data_symbols = 1,
      .total_symbols = 1,
      .symbol_size = 100,
      .wire_payload_size = 100,
      .original_size = 0};
  size_t full_hdr = qlinq_wire_fec_header_size(&full_single);
  CHECK(full_hdr == 21 &&
            qlinq_wire_encode_fec_header(buf, full_hdr, &full_single) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, full_hdr, &out) ==
                QLINQ_WIRE_OK &&
            out.original_size == 100 && out.wire_payload_size == 100,
        "closed full-width framed single symbol normalizes original_size=0");
  h.symbol_index = 1;
  size_t open2_hdr = qlinq_wire_fec_header_size(&h);
  CHECK(open2_hdr == 27 &&
            qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, row) ==
                open2_hdr + sizeof(row) &&
            qlinq_wire_decode_fec_header(buf, open2_hdr, &out) ==
                QLINQ_WIRE_OK &&
            out.flags == h.flags && out.symbol_index == 1,
        "later open source");
  buf[open2_hdr - 4] |= 4;
  CHECK(qlinq_wire_decode_fec_header(buf, open2_hdr, &out) ==
            QLINQ_WIRE_INVALID,
        "open row cannot advertise final counts");

  h.flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED;
  h.symbol_size = 16;
  h.original_size = 32;
  h.data_symbols = 2;
  h.total_symbols = 1024;
  h.object_id = 16384;
  h.group_id = 64;
  h.prev_block_k = 1024;
  h.remaining_budget_us = UINT64_C(0x010203040506);
  qlinq_wire_fec_header_t nh = qlinq_wire_fec_symbol_header(h);
  size_t eob_hdr = qlinq_wire_fec_header_size(&nh);
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, row) ==
                eob_hdr + sizeof(row) &&
            (buf[1] & QLINQ_WIRE_FEC_FLAG_EOB) != 0,
        "framed final source sets EOB");
  h.symbol_index = 1023;
  nh = qlinq_wire_fec_symbol_header(h);
  size_t par_hdr = qlinq_wire_fec_header_size(&nh);
  CHECK(!qlinq_wire_write_fec_symbol(buf, par_hdr + sizeof(row) - 1, h, row) &&
            qlinq_wire_write_fec_symbol(buf, par_hdr + sizeof(row), h, row) ==
                par_hdr + sizeof(row) &&
            (buf[1] & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 &&
            !memcmp(buf + par_hdr, row, sizeof(row)),
        "trimmed parity wire image");
  for (size_t n = 0; n < par_hdr; ++n)
    CHECK(qlinq_wire_decode_fec_header(buf, n, &out) == QLINQ_WIRE_NEED_MORE &&
              qlinq_wire_stamp_fec_deadline(buf, n, 1, 10000, false, 2) ==
                  QLINQ_WIRE_NEED_MORE,
          "truncated unified header");
  uint8_t saved[96];
  memcpy(saved, buf, par_hdr + sizeof(row));
  CHECK(qlinq_wire_stamp_fec_deadline(buf, par_hdr, 1000, 0, false, 2000) ==
                QLINQ_WIRE_INVALID &&
            !memcmp(buf, saved, par_hdr + sizeof(row)),
        "cannot remove long budget in place");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, par_hdr, 1000, 5000, false, 2000) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, par_hdr, &out) == QLINQ_WIRE_OK &&
            out.long_budget && out.remaining_budget_us == 3 &&
            qlinq_wire_fec_header_size(&out) == par_hdr &&
            out.object_id == h.object_id && out.group_id == h.group_id &&
            out.prev_block_k == 1024 && out.symbol_index == 1023 &&
            out.total_symbols == 1024 && out.original_size == 32 &&
            out.wire_payload_size == sizeof(row),
        "long deadline retains width and parity geometry after restamp");

  /* EOB on parity, reserved elapsed scale, zero long budget */
  uint8_t bad[96];
  memcpy(bad, buf, par_hdr);
  bad[1] |= QLINQ_WIRE_FEC_FLAG_EOB;
  CHECK(qlinq_wire_decode_fec_header(bad, par_hdr, &out) == QLINQ_WIRE_INVALID,
        "reject EOB on parity");
  memcpy(bad, buf, par_hdr);
  bad[12] |= 0xc0;
  CHECK(qlinq_wire_decode_fec_header(bad, par_hdr, &out) == QLINQ_WIRE_INVALID,
        "reject reserved elapsed-time scale");
  memcpy(bad, buf, par_hdr);
  memset(bad + 16, 0, 6);
  CHECK(qlinq_wire_decode_fec_header(bad, par_hdr, &out) == QLINQ_WIRE_INVALID,
        "reject zero long budget");
  return 0;
}

static int test_hello_tlv(void) {
  uint8_t payload[QLINQ_WIRE_HELLO_MAX_SIZE];
  uint8_t frame_buf[128];
  size_t payload_len = 0, frame_len = 0;

  qlinq_wire_hello_t hello = {.role = QLINQ_WIRE_ROLE_CLIENT,
                              .max_paths = 4,
                              .capabilities = QLINQ_WIRE_CAP_FLEXICAST |
                                              QLINQ_WIRE_CAP_MULTIPATH |
                                              QLINQ_WIRE_CAP_AUTHENTICATION,
                              .max_reliable_object_size = 1024U * 1024U - 16U,
                              .max_fec_object_size = 1024U * 1024U,
                              .max_subscriptions = 32,
                              .max_datagram_size = 1500};
  CHECK(qlinq_wire_encode_hello(payload, sizeof(payload), &hello,
                                &payload_len) == QLINQ_WIRE_OK,
        "hello encode");
  qlinq_wire_hello_t decoded = {0};
  CHECK(qlinq_wire_decode_hello(payload, payload_len, &decoded) ==
            QLINQ_WIRE_OK,
        "hello decode");
  CHECK(decoded.role == hello.role && decoded.max_paths == hello.max_paths &&
            decoded.capabilities == hello.capabilities &&
            decoded.max_reliable_object_size ==
                hello.max_reliable_object_size &&
            decoded.max_fec_object_size == hello.max_fec_object_size &&
            decoded.max_subscriptions == hello.max_subscriptions &&
            decoded.max_datagram_size == hello.max_datagram_size,
        "hello roundtrip");

  qlinq_wire_frame_t frame;
  CHECK(qlinq_wire_encode_frame(frame_buf, sizeof(frame_buf), QLINQ_WIRE_HELLO,
                                payload, payload_len, sizeof(payload),
                                &frame_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_frame(frame_buf, frame_len, sizeof(payload),
                                    &frame) == QLINQ_WIRE_OK &&
            frame.type == QLINQ_WIRE_HELLO,
        "hello frame");

  /* unknown optional (odd) TLV key is skipped */
  uint8_t with_opt[96];
  memcpy(with_opt, payload, payload_len);
  with_opt[1] = (uint8_t)(with_opt[1] + 1U); /* param_count++ */
  with_opt[payload_len] = 0x11;              /* odd optional key > 0x0a */
  with_opt[payload_len + 1] = 0x2a;          /* value 42 */
  CHECK(qlinq_wire_decode_hello(with_opt, payload_len + 2U, &decoded) ==
                QLINQ_WIRE_OK &&
            decoded.max_datagram_size == hello.max_datagram_size,
        "hello skips unknown odd optional param");

  /* unknown required (even) TLV key is rejected */
  with_opt[payload_len] = 0x12; /* even required key */
  CHECK(qlinq_wire_decode_hello(with_opt, payload_len + 2U, &decoded) ==
            QLINQ_WIRE_INVALID,
        "hello rejects unknown even required param");

  /* unsorted / duplicate TLV keys are rejected */
  with_opt[payload_len] = 0x09; /* < 0x0a */
  CHECK(qlinq_wire_decode_hello(with_opt, payload_len + 2U, &decoded) ==
            QLINQ_WIRE_INVALID,
        "hello rejects unsorted param keys");

  /* invalid role rejected */
  payload[0] = 2;
  CHECK(qlinq_wire_decode_hello(payload, payload_len, &decoded) ==
            QLINQ_WIRE_INVALID,
        "hello role validation");
  return 0;
}

static int test_reliable_stream(void) {
  uint8_t buf[256];
  size_t preface_len = 0;
  CHECK(qlinq_wire_encode_stream_preface(buf, sizeof(buf),
                                         QLINQ_WIRE_STREAM_TYPE_RELIABLE, 17,
                                         &preface_len) == QLINQ_WIRE_OK &&
            preface_len == 2,
        "reliable stream preface encode");
  uint8_t stype = 0;
  uint64_t sub_id = 0;
  size_t consumed = 0;
  CHECK(qlinq_wire_decode_stream_preface(buf, 1, &stype, &sub_id, &consumed) ==
            QLINQ_WIRE_NEED_MORE,
        "truncated stream preface");
  CHECK(qlinq_wire_decode_stream_preface(buf, preface_len, &stype, &sub_id,
                                         &consumed) == QLINQ_WIRE_OK &&
            stype == QLINQ_WIRE_STREAM_TYPE_RELIABLE && sub_id == 17 &&
            consumed == preface_len,
        "reliable stream preface roundtrip");
  CHECK(qlinq_wire_encode_stream_preface(buf, sizeof(buf),
                                         QLINQ_WIRE_STREAM_TYPE_RELIABLE, 0,
                                         &preface_len) == QLINQ_WIRE_INVALID,
        "stream preface rejects sub_id == 0");
  CHECK(qlinq_wire_encode_stream_preface(buf, sizeof(buf), 2, 17,
                                         &preface_len) == QLINQ_WIRE_INVALID,
        "stream preface rejects unknown stream type");

  const uint64_t large_group_id = UINT64_C(0x12345678abcdef01);
  const uint64_t large_object_id = UINT64_C(0x3edcba9876543210);
  const uint8_t object_bytes[] = {4, 3, 2, 1};
  qlinq_wire_reliable_record_t rec = {.is_keyframe = true,
                                      .priority = 2,
                                      .group_id = large_group_id,
                                      .object_id = large_object_id};
  size_t hdr_len = 0;
  CHECK(qlinq_wire_encode_reliable_record_header(buf, sizeof(buf), &rec,
                                                 sizeof(object_bytes), 1024,
                                                 &hdr_len) == QLINQ_WIRE_OK &&
            hdr_len == qlinq_wire_reliable_record_header_size(
                           &rec, sizeof(object_bytes)),
        "reliable record header encode");
  memcpy(buf + hdr_len, object_bytes, sizeof(object_bytes));
  size_t total = hdr_len + sizeof(object_bytes);
  qlinq_wire_reliable_record_t decoded = {0};
  const uint8_t *decoded_payload = NULL;
  size_t decoded_len = 0;
  CHECK(qlinq_wire_decode_reliable_record(buf, total - 1, 1024, &decoded,
                                          &decoded_payload, &decoded_len,
                                          &consumed) == QLINQ_WIRE_NEED_MORE,
        "partial reliable record");
  CHECK(qlinq_wire_decode_reliable_record(buf, total, 1024, &decoded,
                                          &decoded_payload, &decoded_len,
                                          &consumed) == QLINQ_WIRE_OK &&
            consumed == total && decoded.is_keyframe == rec.is_keyframe &&
            decoded.priority == rec.priority &&
            decoded.group_id == large_group_id &&
            decoded.object_id == large_object_id &&
            decoded_len == sizeof(object_bytes) &&
            memcmp(decoded_payload, object_bytes, sizeof(object_bytes)) == 0,
        "reliable record roundtrip");
  CHECK(qlinq_wire_decode_reliable_record(buf, total, 3, &decoded,
                                          &decoded_payload, &decoded_len,
                                          &consumed) == QLINQ_WIRE_TOO_LARGE,
        "reliable record max payload limit");
  buf[0] |= 0x80;
  CHECK(qlinq_wire_decode_reliable_record(buf, total, 1024, &decoded,
                                          &decoded_payload, &decoded_len,
                                          &consumed) == QLINQ_WIRE_INVALID,
        "reliable record reserved flag bits");
  return 0;
}

int main(void) {
  CHECK(test_grouped_records() == 0, "grouped record cursor");
  CHECK(test_unified_fec() == 0, "unified unframed FEC");
  CHECK(test_unified_framed() == 0, "unified framed FEC");
  CHECK(test_hello_tlv() == 0, "HELLO TLV");
  CHECK(test_reliable_stream() == 0, "reliable stream preface & records");

  uint8_t payload[4096];
  uint8_t frame_buf[8192];
  size_t payload_len = 0;
  size_t frame_len = 0;

  qlinq_wire_track_t track = {
      .sub_id = 9000, .track_type = 4, .flags = 6, .name = "telemetry/input"};
  CHECK(qlinq_wire_encode_track(payload, sizeof(payload), &track,
                                &payload_len) == QLINQ_WIRE_OK,
        "track encode");
  CHECK(qlinq_wire_encode_frame(frame_buf, sizeof(frame_buf),
                                QLINQ_WIRE_SUBSCRIBE, payload, payload_len,
                                sizeof(payload), &frame_len) == QLINQ_WIRE_OK,
        "frame encode");

  qlinq_wire_frame_t frame;
  CHECK(qlinq_wire_decode_frame(frame_buf, 1, sizeof(payload), &frame) ==
            QLINQ_WIRE_NEED_MORE,
        "partial header");
  CHECK(qlinq_wire_decode_frame(frame_buf, frame_len - 1, sizeof(payload),
                                &frame) == QLINQ_WIRE_NEED_MORE,
        "partial payload");
  CHECK(qlinq_wire_decode_frame(frame_buf, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_OK,
        "frame decode");
  CHECK(frame.type == QLINQ_WIRE_SUBSCRIBE && frame.consumed == frame_len,
        "frame metadata");

  qlinq_wire_track_t decoded_track;
  CHECK(qlinq_wire_decode_track(frame.payload, frame.payload_len,
                                &decoded_track) == QLINQ_WIRE_OK,
        "track decode");
  CHECK(decoded_track.sub_id == track.sub_id &&
            decoded_track.track_type == track.track_type &&
            decoded_track.flags == track.flags &&
            strcmp(decoded_track.name, track.name) == 0,
        "track roundtrip");

  qlinq_wire_flexicast_bind_t bind = {.sub_id = 700,
                                      .flow_id = UINT64_C(0xfedcba9876543210),
                                      .key_epoch = 3,
                                      .ack_path_id = 5};
  qlinq_wire_flexicast_bind_t decoded_bind;
  uint8_t binding[QLINQ_WIRE_FLEXICAST_BIND_MAX_SIZE];
  size_t bind_len = 0;
  CHECK(qlinq_wire_encode_flexicast_bind(binding, sizeof(binding), &bind,
                                         &bind_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_flexicast_bind(binding, bind_len,
                                             &decoded_bind) == QLINQ_WIRE_OK &&
            decoded_bind.sub_id == bind.sub_id &&
            decoded_bind.flow_id == bind.flow_id &&
            decoded_bind.key_epoch == bind.key_epoch &&
            decoded_bind.ack_path_id == bind.ack_path_id,
        "Flexicast binding roundtrip");
  CHECK(qlinq_wire_decode_flexicast_bind(binding, bind_len - 1,
                                         &decoded_bind) == QLINQ_WIRE_INVALID,
        "truncated Flexicast binding");
  bind.key_epoch = 0;
  CHECK(qlinq_wire_encode_flexicast_bind(binding, sizeof(binding), &bind,
                                         &bind_len) == QLINQ_WIRE_INVALID,
        "zero Flexicast key epoch");
  bind.key_epoch = 3;
  bind.ack_path_id = 0;
  CHECK(qlinq_wire_encode_flexicast_bind(binding, sizeof(binding), &bind,
                                         &bind_len) == QLINQ_WIRE_INVALID,
        "zero Flexicast ack path id");

  uint8_t corrupted[8192];
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[0] = 3; /* removed UNICAST type */
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "removed type 3 rejection");
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[0] = 7; /* removed TRACK_OBJECT type */
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "removed type 7 rejection");
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[0] = 17; /* removed RELIABLE_ALIAS_FENCE type */
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "removed type 17 rejection");

  qlinq_wire_subscribe_reject_t srej = {.sub_id = 42,
                                        .reason = QLINQ_WIRE_REJECT_REVOKED};
  qlinq_wire_subscribe_reject_t srej_out = {0};
  size_t srej_len = 0;
  CHECK(qlinq_wire_encode_subscribe_reject(payload, sizeof(payload), &srej,
                                           &srej_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_subscribe_reject(payload, srej_len, &srej_out) ==
                QLINQ_WIRE_OK &&
            srej_out.sub_id == 42 &&
            srej_out.reason == QLINQ_WIRE_REJECT_REVOKED,
        "subscribe reject roundtrip");
  payload[srej_len - 1] = 2;
  CHECK(qlinq_wire_decode_subscribe_reject(payload, srej_len, &srej_out) ==
            QLINQ_WIRE_INVALID,
        "subscribe reject invalid reason");
  srej.sub_id = 0;
  CHECK(qlinq_wire_encode_subscribe_reject(payload, sizeof(payload), &srej,
                                           &srej_len) == QLINQ_WIRE_INVALID,
        "subscribe reject sub_id 0 rejected");
  qlinq_wire_hello_t h_cap = {.role = QLINQ_WIRE_ROLE_CLIENT,
                              .max_paths = 2,
                              .capabilities = QLINQ_WIRE_CAP_SUBSCRIBE_REJECT,
                              .max_reliable_object_size = 4096,
                              .max_fec_object_size = 4096,
                              .max_subscriptions = 8,
                              .max_datagram_size = 1200};
  qlinq_wire_hello_t h_cap_out = {0};
  size_t h_cap_len = 0;
  CHECK(qlinq_wire_encode_hello(payload, sizeof(payload), &h_cap, &h_cap_len) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_hello(payload, h_cap_len, &h_cap_out) ==
                QLINQ_WIRE_OK &&
            (h_cap_out.capabilities & QLINQ_WIRE_CAP_SUBSCRIBE_REJECT) != 0,
        "hello subscribe reject capability roundtrip");
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[0] = 0xff;
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "unknown type rejection");
  CHECK(qlinq_wire_decode_frame(frame_buf, frame_len, payload_len - 1,
                                &frame) == QLINQ_WIRE_TOO_LARGE,
        "configured size limit");
  size_t hdr_written = 0;
  CHECK(qlinq_wire_encode_frame_header(frame_buf, sizeof(frame_buf),
                                       QLINQ_WIRE_AUTH_REQUEST, 17, 16,
                                       &hdr_written) == QLINQ_WIRE_TOO_LARGE,
        "frame header size limit");

  uint8_t malformed_track[] = {9, 4, 0, 2, 'x'};
  CHECK(qlinq_wire_decode_track(malformed_track, sizeof(malformed_track),
                                &decoded_track) == QLINQ_WIRE_INVALID,
        "track length mismatch");

  const uint16_t missing[] = {1, 7, 1023};
  const uint64_t large_group_id = UINT64_C(0x12345678abcdef01);
  const uint64_t large_object_id = UINT64_C(0x3edcba9876543210);
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 1300, 0,
                               large_group_id, large_object_id, missing, 3,
                               &payload_len) == QLINQ_WIRE_OK,
        "nack encode");
  qlinq_wire_nack_t nack;
  CHECK(qlinq_wire_decode_nack(payload, payload_len, &nack) == QLINQ_WIRE_OK,
        "nack decode");
  CHECK(nack.sub_id == 1300 && nack.flags == 0 &&
            nack.group_id == large_group_id &&
            nack.object_id == large_object_id && nack.missing_count == 3,
        "nack metadata");
  for (size_t i = 0; i < 3; i++) {
    uint16_t index = 0;
    CHECK(qlinq_wire_nack_index(&nack, i, &index) && index == missing[i],
          "nack index roundtrip");
  }
  /* sub_id=1300 is 2 bytes, so flags is at byte 2 */
  payload[2] = 4;
  CHECK(qlinq_wire_decode_nack(payload, payload_len, &nack) ==
            QLINQ_WIRE_INVALID,
        "nack reserved flags");
  payload[2] = 0;
  CHECK(qlinq_wire_decode_nack(payload, payload_len - 2, &nack) ==
            QLINQ_WIRE_INVALID,
        "nack count mismatch");
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 13,
                               QLINQ_WIRE_NACK_WHOLE_OBJECT, large_group_id,
                               large_object_id, NULL, 0,
                               &payload_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_nack(payload, payload_len, &nack) ==
                QLINQ_WIRE_OK &&
            nack.flags == QLINQ_WIRE_NACK_WHOLE_OBJECT &&
            nack.missing_count == 0,
        "whole-object nack roundtrip");
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 13,
                               QLINQ_WIRE_NACK_RATELESS, large_group_id,
                               large_object_id, NULL, 7,
                               &payload_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_nack(payload, payload_len, &nack) ==
                QLINQ_WIRE_OK &&
            nack.flags == QLINQ_WIRE_NACK_RATELESS && nack.missing_count == 7 &&
            nack.encoded_indices == NULL,
        "rateless nack deficit encoding");
  uint16_t unused_index = 0;
  CHECK(!qlinq_wire_nack_index(&nack, 0, &unused_index) &&
            qlinq_wire_encode_nack(payload, sizeof(payload), 13,
                                   QLINQ_WIRE_NACK_RATELESS, large_group_id,
                                   large_object_id, missing, 1,
                                   &payload_len) == QLINQ_WIRE_INVALID &&
            qlinq_wire_encode_nack(payload, sizeof(payload), 13,
                                   QLINQ_WIRE_NACK_RATELESS, large_group_id,
                                   large_object_id, NULL, 0,
                                   &payload_len) == QLINQ_WIRE_INVALID,
        "rateless nack rejects indices and empty partial deficit");
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 13,
                               QLINQ_WIRE_NACK_RATELESS |
                                   QLINQ_WIRE_NACK_WHOLE_OBJECT,
                               large_group_id, large_object_id, NULL, 0,
                               &payload_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_nack(payload, payload_len, &nack) ==
                QLINQ_WIRE_OK,
        "rateless whole-object request");

  qlinq_wire_fec_header_t fec = {.sub_id = 12,
                                 .is_keyframe = true,
                                 .priority = 2,
                                 .path_id = 3,
                                 .group_id = large_group_id,
                                 .object_id = large_object_id,
                                 .symbol_index = 7,
                                 .total_symbols = 20,
                                 .data_symbols = 16,
                                 .symbol_size = 1200,
                                 .original_size = 19000,
                                 .send_time_ns = UINT64_C(1234567890123)};
  size_t fec_hdr_len = qlinq_wire_fec_header_size(&fec);
  CHECK(fec_hdr_len > 0 && fec_hdr_len <= QLINQ_WIRE_FEC_HEADER_SIZE &&
            qlinq_wire_encode_fec_header(payload, sizeof(payload), &fec) ==
                QLINQ_WIRE_OK,
        "FEC encode");
  qlinq_wire_fec_header_t decoded_fec;
  CHECK(qlinq_wire_decode_fec_header(payload, fec_hdr_len - 1, &decoded_fec) ==
            QLINQ_WIRE_NEED_MORE,
        "truncated FEC header");
  CHECK(qlinq_wire_decode_fec_header(payload, fec_hdr_len, &decoded_fec) ==
            QLINQ_WIRE_OK,
        "FEC decode");
  uint8_t datagram_type = 0;
  CHECK(qlinq_wire_decode_datagram_type(payload, fec_hdr_len, &datagram_type) ==
                QLINQ_WIRE_OK &&
            datagram_type == QLINQ_WIRE_DATAGRAM_FEC,
        "FEC datagram type");
  CHECK(decoded_fec.sub_id == fec.sub_id &&
            decoded_fec.is_keyframe == fec.is_keyframe &&
            decoded_fec.priority == fec.priority &&
            decoded_fec.path_id == fec.path_id &&
            decoded_fec.group_id == fec.group_id &&
            decoded_fec.object_id == fec.object_id &&
            decoded_fec.symbol_index == fec.symbol_index &&
            decoded_fec.total_symbols == fec.total_symbols &&
            decoded_fec.data_symbols == fec.data_symbols &&
            decoded_fec.symbol_size == fec.symbol_size &&
            decoded_fec.original_size == fec.original_size &&
            decoded_fec.send_time_ns == fec.send_time_ns,
        "FEC roundtrip");
  const uint64_t budgets[] = {QLINQ_WIRE_BUDGET_NONE,
                              QLINQ_WIRE_BUDGET_EXPLICIT_NONE,
                              QLINQ_WIRE_BUDGET_EXPIRED, UINT64_C(7200000000)};
  for (size_t i = 0; i < sizeof(budgets) / sizeof(budgets[0]); i++) {
    uint8_t stamped[QLINQ_WIRE_FEC_HEADER_SIZE];
    qlinq_wire_fec_header_t timed = fec;
    timed.origin_time_ns = timed.send_time_ns - UINT64_C(76000);
    timed.remaining_budget_us = budgets[i];
    size_t tlen = qlinq_wire_fec_header_size(&timed);
    CHECK(tlen > 0 && tlen <= sizeof(stamped) &&
              qlinq_wire_encode_fec_header(stamped, tlen, &timed) ==
                  QLINQ_WIRE_OK &&
              qlinq_wire_decode_fec_header(stamped, tlen, &decoded_fec) ==
                  QLINQ_WIRE_OK &&
              decoded_fec.remaining_budget_us == budgets[i] &&
              decoded_fec.origin_time_ns == timed.origin_time_ns,
          "origin and deadline roundtrip");
  }

  CHECK(qlinq_wire_fec_payload_size(NULL) == 0 &&
            qlinq_wire_fec_payload_size(&fec) == 1200,
        "FEC full source payload size");
  fec.symbol_index = 15;
  CHECK(qlinq_wire_fec_payload_size(&fec) == 1000,
        "FEC trimmed final source payload size");
  fec.symbol_index = 16;
  CHECK(qlinq_wire_fec_payload_size(&fec) == 1200, "FEC parity payload size");
  fec.original_size = 18000;
  CHECK(qlinq_wire_fec_payload_size(&fec) == 0,
        "FEC rejects empty tail symbol");
  fec.original_size = 19201;
  CHECK(qlinq_wire_fec_payload_size(&fec) == 0,
        "FEC rejects oversized object geometry");
  fec.original_size = 19000;
  fec.symbol_index = 20;
  CHECK(qlinq_wire_fec_payload_size(&fec) == 0,
        "FEC rejects out-of-range symbol index");

  qlinq_wire_telemetry_t telemetry = {.path_id = 2,
                                      .send_time_ns = UINT64_C(987654321),
                                      .recv_time_ns = UINT64_C(987655555)};
  CHECK(QLINQ_WIRE_TELEMETRY_SIZE == 18 &&
            qlinq_wire_encode_telemetry(payload, sizeof(payload), &telemetry) ==
                QLINQ_WIRE_OK,
        "telemetry encode");
  qlinq_wire_telemetry_t decoded_telemetry;
  CHECK(qlinq_wire_decode_telemetry(payload, QLINQ_WIRE_TELEMETRY_SIZE,
                                    &decoded_telemetry) == QLINQ_WIRE_OK,
        "telemetry decode");
  CHECK(qlinq_wire_decode_datagram_type(payload, QLINQ_WIRE_TELEMETRY_SIZE,
                                        &datagram_type) == QLINQ_WIRE_OK &&
            datagram_type == QLINQ_WIRE_DATAGRAM_TELEMETRY,
        "telemetry datagram type");
  CHECK(decoded_telemetry.path_id == telemetry.path_id &&
            decoded_telemetry.send_time_ns == telemetry.send_time_ns &&
            decoded_telemetry.recv_time_ns == telemetry.recv_time_ns,
        "telemetry roundtrip");
  CHECK(qlinq_wire_decode_telemetry(payload, QLINQ_WIRE_TELEMETRY_SIZE + 1,
                                    &decoded_telemetry) == QLINQ_WIRE_INVALID,
        "telemetry trailing bytes");
  payload[0] = 0xff;
  CHECK(qlinq_wire_decode_datagram_type(payload, QLINQ_WIRE_TELEMETRY_SIZE,
                                        &datagram_type) == QLINQ_WIRE_INVALID,
        "unknown datagram type");
  CHECK(qlinq_wire_decode_datagram_type(payload, 0, &datagram_type) ==
            QLINQ_WIRE_NEED_MORE,
        "empty datagram envelope");

  qlinq_wire_track_end_t track_end = {
      .sub_id = 22,
      .group_id = large_group_id,
      .final_object_id = large_object_id,
  };
  CHECK(qlinq_wire_encode_track_end(payload, sizeof(payload), &track_end,
                                    &payload_len) == QLINQ_WIRE_OK,
        "track completion encode");
  qlinq_wire_track_end_t decoded_end;
  CHECK(qlinq_wire_decode_track_end(payload, payload_len, &decoded_end) ==
                QLINQ_WIRE_OK &&
            decoded_end.sub_id == track_end.sub_id &&
            decoded_end.group_id == track_end.group_id &&
            decoded_end.final_object_id == track_end.final_object_id,
        "track completion roundtrip");

  qlinq_wire_track_checkpoint_t checkpoint = {
      .sub_id = 22,
      .flags = 0,
      .group_id = large_group_id,
      .first_object_id = 64,
      .final_object_id = 95,
  };
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint,
                                           &payload_len) == QLINQ_WIRE_OK,
        "recovery checkpoint encode");
  qlinq_wire_track_checkpoint_t decoded_checkpoint;
  CHECK(qlinq_wire_decode_track_checkpoint(
            payload, payload_len, &decoded_checkpoint) == QLINQ_WIRE_OK &&
            decoded_checkpoint.sub_id == checkpoint.sub_id &&
            decoded_checkpoint.flags == checkpoint.flags &&
            decoded_checkpoint.group_id == checkpoint.group_id &&
            decoded_checkpoint.first_object_id == checkpoint.first_object_id &&
            decoded_checkpoint.final_object_id == checkpoint.final_object_id,
        "recovery checkpoint roundtrip");
  checkpoint.first_object_id = 96;
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint,
                                           &payload_len) == QLINQ_WIRE_INVALID,
        "recovery checkpoint range validation");
  checkpoint.first_object_id = checkpoint.final_object_id;
  checkpoint.flags = 0x80;
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint,
                                           &payload_len) == QLINQ_WIRE_INVALID,
        "recovery checkpoint flag validation");

  qlinq_wire_track_checkpoint_ack_t checkpoint_ack = {
      .sub_id = 22,
      .group_id = large_group_id,
      .final_object_id = 95,
  };
  CHECK(qlinq_wire_encode_track_checkpoint_ack(payload, sizeof(payload),
                                               &checkpoint_ack,
                                               &payload_len) == QLINQ_WIRE_OK,
        "recovery checkpoint ACK encode");
  qlinq_wire_track_checkpoint_ack_t decoded_checkpoint_ack;
  CHECK(qlinq_wire_decode_track_checkpoint_ack(
            payload, payload_len, &decoded_checkpoint_ack) == QLINQ_WIRE_OK &&
            decoded_checkpoint_ack.sub_id == checkpoint_ack.sub_id &&
            decoded_checkpoint_ack.group_id == checkpoint_ack.group_id &&
            decoded_checkpoint_ack.final_object_id ==
                checkpoint_ack.final_object_id,
        "recovery checkpoint ACK roundtrip");

  qlinq_wire_object_retire_t retire = {
      .sub_id = 22, .group_id = large_group_id, .object_id = large_object_id};
  CHECK(qlinq_wire_encode_object_retire(payload, sizeof(payload), &retire,
                                        &payload_len) == QLINQ_WIRE_OK,
        "object retirement encode");
  qlinq_wire_object_retire_t decoded_retire;
  CHECK(qlinq_wire_decode_object_retire(payload, payload_len,
                                        &decoded_retire) == QLINQ_WIRE_OK &&
            decoded_retire.sub_id == retire.sub_id &&
            decoded_retire.group_id == retire.group_id &&
            decoded_retire.object_id == retire.object_id,
        "object retirement roundtrip preserves full identifiers");
  CHECK(qlinq_wire_decode_object_retire(
            payload, payload_len - 1U, &decoded_retire) == QLINQ_WIRE_INVALID &&
            qlinq_wire_decode_object_retire(payload, payload_len + 1U,
                                            &decoded_retire) ==
                QLINQ_WIRE_INVALID,
        "object retirement requires exact payload size");
  CHECK(qlinq_wire_encode_object_retire(payload, payload_len - 1U, &retire,
                                        &payload_len) == QLINQ_WIRE_TOO_LARGE,
        "object retirement output capacity");
  CHECK(qlinq_wire_encode_object_retire(payload, sizeof(payload), &retire,
                                        &payload_len) == QLINQ_WIRE_OK,
        "object retirement re-encode");
  const uint8_t retirement_types[] = {QLINQ_WIRE_OBJECT_RETIRE,
                                      QLINQ_WIRE_OBJECT_RETIRE_ACK};
  for (size_t i = 0; i < sizeof(retirement_types); i++) {
    CHECK(qlinq_wire_encode_frame(
              frame_buf, sizeof(frame_buf), retirement_types[i], payload,
              payload_len, sizeof(payload), &frame_len) == QLINQ_WIRE_OK &&
              qlinq_wire_decode_frame(frame_buf, frame_len, sizeof(payload),
                                      &frame) == QLINQ_WIRE_OK &&
              frame.type == retirement_types[i],
          "retirement and acknowledgement frame types");
  }

  /* open-block, EOB, symbol-framed FEC header, and BLOCK_FRONTIER */
  qlinq_wire_fec_header_t open_fec = {.sub_id = 9,
                                      .flags =
                                          QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                                          QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK,
                                      .symbol_index = 0,
                                      .total_symbols = 0,
                                      .data_symbols = 0,
                                      .symbol_size = 1348,
                                      .wire_payload_size = 503,
                                      .prev_block_k = 4,
                                      .send_time_ns = UINT64_C(777777)};
  size_t open_fec_len = qlinq_wire_fec_header_size(&open_fec);
  CHECK(qlinq_wire_encode_fec_header(payload, sizeof(payload), &open_fec) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(payload, open_fec_len, &decoded_fec) ==
                QLINQ_WIRE_OK &&
            decoded_fec.flags == open_fec.flags &&
            decoded_fec.wire_payload_size == 503 &&
            decoded_fec.prev_block_k == 4 &&
            qlinq_wire_fec_payload_size(&decoded_fec) == 503,
        "open-block symbol-framed FEC header roundtrip");

  qlinq_wire_fec_header_t eob_fec = {
      .sub_id = 9,
      .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED | QLINQ_WIRE_FEC_FLAG_EOB,
      .symbol_index = 3,
      .data_symbols = 4,
      .total_symbols = 6,
      .symbol_size = 1348,
      .wire_payload_size = 38};
  CHECK(qlinq_wire_fec_payload_size(&eob_fec) == 38,
        "EOB trimmed systematic symbol payload");
  eob_fec.symbol_index = 2;
  CHECK(qlinq_wire_fec_payload_size(&eob_fec) == 0,
        "EOB rejected on non-final source symbol");

  uint8_t row[16] = {QLINQ_WIRE_SYM_WHOLE, 0, 2, 0, 0, 0, 0, 0, 0, 'o', 'k'};
  qlinq_wire_fec_header_t symbol = {.sub_id = 1,
                                    .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED,
                                    .data_symbols = 1,
                                    .total_symbols = 2,
                                    .symbol_size = sizeof(row),
                                    .wire_payload_size = 11};
  size_t sym_hdr_w = 0;
  qlinq_wire_fec_header_t nsym = qlinq_wire_fec_symbol_header(symbol);
  size_t short_size = qlinq_wire_fec_header_size(&nsym) + 11;
  memset(frame_buf, 0xcc, short_size + 1);
  CHECK(!qlinq_wire_write_fec_symbol(frame_buf, short_size - 1, symbol, row) &&
            frame_buf[0] == 0xcc,
        "short FEC output buffer rejected");
  CHECK(qlinq_wire_write_fec_symbol_ex(frame_buf, short_size, symbol, row,
                                       &sym_hdr_w) == short_size &&
            (frame_buf[1] & QLINQ_WIRE_FEC_FLAG_EOB) != 0 &&
            memcmp(frame_buf + sym_hdr_w, row, 11) == 0 &&
            frame_buf[short_size] == 0xcc,
        "write short final source row");
  symbol.symbol_index = 1;
  nsym = qlinq_wire_fec_symbol_header(symbol);
  size_t par_size = qlinq_wire_fec_header_size(&nsym) + 11;
  CHECK(qlinq_wire_write_fec_symbol_ex(frame_buf, par_size, symbol, row,
                                       &sym_hdr_w) == par_size &&
            (frame_buf[1] & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 &&
            memcmp(frame_buf + sym_hdr_w, row, 11) == 0,
        "write parity with omitted zero suffix");
  CHECK(qlinq_wire_fec_payload_size(&symbol) == 0,
        "short parity requires explicit parity flag");
  symbol.flags |= QLINQ_WIRE_FEC_FLAG_PARITY;
  symbol.wire_payload_size = QLINQ_WIRE_SYMBOL_FRAME_SIZE;
  CHECK(qlinq_wire_fec_payload_size(&symbol) == QLINQ_WIRE_SYMBOL_FRAME_SIZE,
        "minimum short parity length");
  symbol.wire_payload_size--;
  CHECK(qlinq_wire_fec_payload_size(&symbol) == 0,
        "reject parity shorter than the framing prefix");
  symbol.wire_payload_size = sizeof(row) + 1;
  CHECK(qlinq_wire_fec_payload_size(&symbol) == 0,
        "reject parity wider than its symbol");
  symbol.wire_payload_size = 0;
  CHECK(qlinq_wire_fec_payload_size(&symbol) == sizeof(row),
        "implicit full-width parity length");
  nsym = qlinq_wire_fec_symbol_header(symbol);
  size_t full_par_size = qlinq_wire_fec_header_size(&nsym) + sizeof(row);
  CHECK(qlinq_wire_write_fec_symbol_ex(frame_buf, sizeof(frame_buf), symbol,
                                       row, &sym_hdr_w) == full_par_size &&
            (frame_buf[1] & QLINQ_WIRE_FEC_FLAG_PARITY) != 0,
        "write full parity row");

  qlinq_wire_symbol_frame_t sym_in = {.kind = QLINQ_WIRE_SYM_FRAG_START,
                                      .subblock = true,
                                      .content_len = 1300,
                                      .frame_id = large_object_id,
                                      .subblock_index = 1,
                                      .subblock_count = 3};
  size_t sym_hdr_len = 0;
  CHECK(qlinq_wire_encode_symbol_frame(payload, sizeof(payload), &sym_in,
                                       &sym_hdr_len) == QLINQ_WIRE_OK &&
            sym_hdr_len == QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE,
        "symbol frame subblock encode");
  memset(payload + sym_hdr_len, 0x5a, sym_in.content_len);
  qlinq_wire_symbol_frame_t sym_out = {0};
  const uint8_t *sym_content = NULL;
  size_t decoded_hdr_len = 0;
  CHECK(qlinq_wire_decode_symbol_frame(payload, 1348, &sym_out, &sym_content,
                                       &decoded_hdr_len) == QLINQ_WIRE_OK &&
            decoded_hdr_len == QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE &&
            sym_out.kind == QLINQ_WIRE_SYM_FRAG_START && sym_out.subblock &&
            sym_out.content_len == 1300 &&
            sym_out.frame_id == large_object_id &&
            sym_out.subblock_index == 1 && sym_out.subblock_count == 3 &&
            sym_content == payload + QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE,
        "symbol frame subblock decode");

  uint8_t sub_buf[48] = {0};
  qlinq_wire_write_subrecord_header(sub_buf, 3U, UINT64_C(7200000000));
  memcpy(sub_buf + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, "abc", 3U);
  qlinq_wire_write_subrecord_header(sub_buf + QLINQ_WIRE_SUBRECORD_HEADER_SIZE +
                                        3U,
                                    2U, QLINQ_WIRE_BUDGET_NONE);
  memcpy(sub_buf + 2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + 3U, "xy", 2U);
  qlinq_wire_cursor_t sub_cur = {sub_buf,
                                 2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + 5U};
  const uint8_t *sub_rec = NULL;
  size_t sub_len = 0;
  uint64_t sub_delta = 0;
  CHECK(
      qlinq_wire_next_subrecord(&sub_cur, &sub_rec, &sub_len, &sub_delta) &&
          sub_len == 3U && sub_delta == UINT64_C(7200000000) &&
          memcmp(sub_rec, "abc", 3U) == 0 &&
          qlinq_wire_next_subrecord(&sub_cur, &sub_rec, &sub_len, &sub_delta) &&
          sub_len == 2U && sub_delta == QLINQ_WIRE_BUDGET_NONE &&
          memcmp(sub_rec, "xy", 2U) == 0 && sub_cur.remaining == 0,
      "coalesced subrecord 64-bit budget header roundtrip");

  qlinq_wire_block_frontier_t frontier = {.sub_id = 9,
                                          .group_id = large_group_id,
                                          .object_id = large_object_id,
                                          .final_k = 4,
                                          .send_time_ns = UINT64_C(1234567890),
                                          .remaining_budget_us =
                                              UINT64_C(7200000000)};
  qlinq_wire_block_frontier_t decoded_frontier = {0};
  CHECK(qlinq_wire_encode_block_frontier(payload, sizeof(payload), &frontier,
                                         &payload_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_block_frontier(
                payload, payload_len, &decoded_frontier) == QLINQ_WIRE_OK &&
            decoded_frontier.sub_id == frontier.sub_id &&
            decoded_frontier.group_id == frontier.group_id &&
            decoded_frontier.object_id == frontier.object_id &&
            decoded_frontier.final_k == 4 &&
            decoded_frontier.send_time_ns == UINT64_C(1234567890) &&
            decoded_frontier.remaining_budget_us == UINT64_C(7200000000),
        "block frontier roundtrip with recovery cutoff");
  frontier.final_k = 0;
  CHECK(qlinq_wire_encode_block_frontier(payload, sizeof(payload), &frontier,
                                         &payload_len) == QLINQ_WIRE_INVALID,
        "block frontier rejects zero final_k");

  const uint8_t *decoded_payload = NULL;
  size_t decoded_payload_len = 0;
  qlinq_wire_cursor_t truncated = {sub_buf, QLINQ_WIRE_SUBRECORD_HEADER_SIZE};
  CHECK(!qlinq_wire_next_subrecord(&truncated, &decoded_payload,
                                   &decoded_payload_len, NULL) &&
            truncated.data == sub_buf,
        "truncated subrecord preserves cursor");
  printf("===TRANSPORT WIRE OK===\n");
  return 0;
}
