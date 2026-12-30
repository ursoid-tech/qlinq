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

static int test_compact_fec(void) {
  const uint8_t audio[] = {'a', 'b', 'c'};
  const uint8_t golden[] = {0x51, 0x4c, 2, 3,    9, 0x41, 0x24, 1,  2,
                            3,    4,    5, 6,    7, 8,    0,    17, 0x9c,
                            0x40, 63,   0, 0x60, 0, 'a',  'b',  'c'};
  qlinq_wire_fec_header_t h = {.compact = true,
                               .alias = 9,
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
  CHECK(QLINQ_WIRE_FEC_COMPACT_BASE_SIZE == 23 &&
            qlinq_wire_write_fec_symbol(buf, sizeof(golden), h, audio) ==
                sizeof(golden) &&
            !memcmp(buf, golden, sizeof(golden)) &&
            qlinq_wire_decode_datagram_type(buf, sizeof(golden), &type) ==
                QLINQ_WIRE_OK &&
            type == QLINQ_WIRE_DATAGRAM_FEC_COMPACT,
        "compact audio wire image with 40 ms budget");
  CHECK(qlinq_wire_decode_fec_header(buf, 23, &out) == QLINQ_WIRE_OK &&
            out.compact && out.is_keyframe && out.alias == 9 &&
            out.priority == 2 && out.path_id == 4 && out.object_id == 63 &&
            out.remaining_budget_us == 40000 &&
            out.origin_time_ns == h.origin_time_ns &&
            out.send_time_ns == h.send_time_ns &&
            qlinq_wire_fec_payload_size(&out) == 3,
        "compact audio header roundtrip");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, 23, 1000, 65536000, false, 2000) ==
                QLINQ_WIRE_INVALID &&
            !memcmp(buf, golden, sizeof(golden)),
        "restamp cannot widen a short lifetime");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, 23, 1000, 3000, false, 3000) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, 23, &out) == QLINQ_WIRE_OK &&
            out.remaining_budget_us == QLINQ_WIRE_BUDGET_EXPIRED &&
            out.origin_time_ns == 1000 && out.send_time_ns == 3000 &&
            !memcmp(buf + 23, audio, 3),
        "short expiry preserves payload");
  buf[17] = buf[18] = 0;
  CHECK(qlinq_wire_decode_fec_header(buf, 23, &out) == QLINQ_WIRE_INVALID,
        "reject zero short budget");

  /* Rounding both halves down at enqueue must not force a wider header
   * at packetization. The lifetime here is exactly 65,535 us. */
  qlinq_wire_fec_header_t edge = h;
  qlinq_wire_set_fec_deadline(&edge, 1000, 65536000, false, 2500);
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), edge, audio) == 32 &&
            qlinq_wire_stamp_fec_deadline(buf, 29, 1000, 65536000, false,
                                          3000) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, 29, &out) == QLINQ_WIRE_OK &&
            out.long_budget && out.remaining_budget_us == 65533 &&
            !memcmp(buf + 29, audio, 3),
        "fractional enqueue time preserves the lifetime on retry");
  memcpy(buf, golden, sizeof(golden));
  buf[15] = 0x9c;
  buf[16] = 0x40;
  CHECK(qlinq_wire_decode_fec_header(buf, 23, &out) == QLINQ_WIRE_INVALID,
        "reject short lifetime with 40 ms elapsed and 40 ms remaining");

  qlinq_wire_fec_header_t wide[] = {h, h, h, h, h, h, h};
  wide[0].compact = false;
  wide[1].object_id = UINT64_C(1) << 30;
  wide[2].group_id = UINT64_MAX;
  wide[3].total_symbols = 1025;
  wide[4].priority = 16;
  wide[5].path_id = 16;
  wide[6].symbol_size = 2048;
  for (size_t i = 0; i < sizeof(wide) / sizeof(wide[0]); ++i) {
    CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), wide[i], audio) == 61 &&
              buf[3] == QLINQ_WIRE_DATAGRAM_FEC &&
              qlinq_wire_decode_fec_header(buf, 58, &out) == QLINQ_WIRE_OK &&
              !out.compact && out.group_id == wide[i].group_id &&
              out.object_id == wide[i].object_id,
          "fallback preserves full v2 identifiers");
  }

  h.remaining_budget_us = QLINQ_WIRE_BUDGET_EXPLICIT_NONE;
  h.data_symbols = h.total_symbols = 2;
  h.symbol_index = 1;
  h.original_size = 5;
  h.object_id = 16383;
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, audio) == 34 &&
            buf[5] == 0x81 && buf[19] == 0x7f && buf[20] == 0xff &&
            qlinq_wire_decode_fec_header(buf, 32, &out) == QLINQ_WIRE_OK &&
            out.data_symbols == 2 && out.symbol_index == 1 &&
            out.original_size == 5 &&
            out.remaining_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE &&
            qlinq_wire_fec_payload_size(&out) == 2,
        "extended unframed geometry");
  return 0;
}

static int test_compact_framed(void) {
  const uint8_t row[] = {
      QLINQ_WIRE_SYM_WHOLE, 0, 2, 0, 0, 0, 0, 0, 0, 'o', 'k'};
  qlinq_wire_fec_header_t h = {.compact = true,
                               .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                                        QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK,
                               .symbol_size = 1200,
                               .wire_payload_size = sizeof(row),
                               .prev_block_k = 1};
  uint8_t buf[96];
  qlinq_wire_fec_header_t out;
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, row) ==
                23 + sizeof(row) &&
            buf[5] == 0x0c && buf[20] == 0x96 && buf[21] == 0 &&
            buf[22] == 0x2e &&
            qlinq_wire_decode_fec_header(buf, 23, &out) == QLINQ_WIRE_OK &&
            out.prev_block_k == 1 && out.wire_payload_size == sizeof(row) &&
            !out.data_symbols && !out.total_symbols,
        "first compact open source");
  h.symbol_index = 1;
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, row) ==
                29 + sizeof(row) &&
            qlinq_wire_decode_fec_header(buf, 29, &out) == QLINQ_WIRE_OK &&
            out.flags == h.flags && out.symbol_index == 1,
        "later open source");
  buf[25] |= 4;
  CHECK(qlinq_wire_decode_fec_header(buf, 29, &out) == QLINQ_WIRE_INVALID,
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
  CHECK(qlinq_wire_write_fec_symbol(buf, sizeof(buf), h, row) ==
                40 + sizeof(row) &&
            buf[5] == 0xea,
        "compact framed final source sets EOB");
  h.symbol_index = 1023;
  const uint8_t tail[] = {1,    2, 3, 4,    5, 6,    0x80, 0,    0x40, 0, 0x40,
                          0x40, 2, 0, 0x2d, 0, 0x1f, 0xff, 0xff, 4,    0};
  CHECK(!qlinq_wire_write_fec_symbol(buf, 39 + sizeof(row), h, row) &&
            qlinq_wire_write_fec_symbol(buf, 40 + sizeof(row), h, row) ==
                40 + sizeof(row) &&
            buf[5] == 0xf8 && !memcmp(buf + 19, tail, sizeof(tail)) &&
            !memcmp(buf + 40, row, sizeof(row)),
        "trimmed parity wire image");
  for (size_t n = 0; n < 40; ++n)
    CHECK(qlinq_wire_decode_fec_header(buf, n, &out) == QLINQ_WIRE_NEED_MORE &&
              qlinq_wire_stamp_fec_deadline(buf, n, 1, 10000, false, 2) ==
                  QLINQ_WIRE_NEED_MORE,
          "truncated compact header");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, 40, 1000, 0, false, 2000) ==
                QLINQ_WIRE_INVALID &&
            !memcmp(buf + 19, tail, sizeof(tail)),
        "cannot remove long budget in place");
  CHECK(qlinq_wire_stamp_fec_deadline(buf, 40, 1000, 5000, false, 2000) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(buf, 40, &out) == QLINQ_WIRE_OK &&
            out.long_budget && out.remaining_budget_us == 3 &&
            qlinq_wire_fec_header_size(&out) == 40 &&
            out.object_id == h.object_id && out.group_id == h.group_id &&
            out.prev_block_k == 1024 && out.symbol_index == 1023 &&
            out.total_symbols == 1024 && out.original_size == 32 &&
            out.wire_payload_size == sizeof(row),
        "long deadline retains width and parity geometry after restamp");

  const uint8_t invalid[][2] = {
      {5, 0xea},  {15, 0xc0}, {24, 0}, /* EOB on parity, scale, zero budget */
      {25, 0xc0}, {25, 0x40}, {29, 0}, /* noncanonical IDs */
      {33, 0x2f}, {33, 0x45}, {34, 0x40}, {36, 0xfb}, {39, 1} /* geometry */
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    uint8_t bad[40];
    memcpy(bad, buf, sizeof(bad));
    bad[invalid[i][0]] = invalid[i][1];
    CHECK(qlinq_wire_decode_fec_header(bad, sizeof(bad), &out) ==
              QLINQ_WIRE_INVALID,
          "reject malformed compact parity");
  }
  return 0;
}

int main(void) {
  CHECK(test_grouped_records() == 0, "grouped record cursor");
  CHECK(test_compact_fec() == 0, "compact unframed FEC");
  CHECK(test_compact_framed() == 0, "compact framed FEC");
  uint8_t payload[4096];
  uint8_t frame_buf[8192];
  size_t payload_len = 0;
  size_t frame_len = 0;

  qlinq_wire_track_t track = {
      .alias = 9, .track_type = 4, .flags = 6, .name = "telemetry/input"};
  CHECK(qlinq_wire_encode_track(payload, sizeof(payload), &track,
                                &payload_len) == QLINQ_WIRE_OK,
        "track encode");
  CHECK(qlinq_wire_encode_frame(frame_buf, sizeof(frame_buf),
                                QLINQ_WIRE_SUBSCRIBE, payload, payload_len,
                                sizeof(payload), &frame_len) == QLINQ_WIRE_OK,
        "frame encode");

  qlinq_wire_frame_t frame;
  CHECK(qlinq_wire_decode_frame(frame_buf, QLINQ_WIRE_FRAME_HEADER_SIZE - 1,
                                sizeof(payload),
                                &frame) == QLINQ_WIRE_NEED_MORE,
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
  CHECK(decoded_track.alias == track.alias &&
            decoded_track.track_type == track.track_type &&
            decoded_track.flags == track.flags &&
            strcmp(decoded_track.name, track.name) == 0,
        "track roundtrip");

  qlinq_wire_flexicast_bind_t bind = {.alias = 7,
                                      .flow_id = UINT64_C(0xfedcba9876543210),
                                      .key_epoch = 3,
                                      .ack_path_id = 5};
  qlinq_wire_flexicast_bind_t decoded_bind;
  uint8_t binding[QLINQ_WIRE_FLEXICAST_BIND_SIZE];
  CHECK(qlinq_wire_encode_flexicast_bind(binding, sizeof(binding), &bind) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_flexicast_bind(binding, sizeof(binding),
                                             &decoded_bind) == QLINQ_WIRE_OK &&
            decoded_bind.alias == bind.alias &&
            decoded_bind.flow_id == bind.flow_id &&
            decoded_bind.key_epoch == bind.key_epoch &&
            decoded_bind.ack_path_id == bind.ack_path_id,
        "Flexicast binding roundtrip");
  binding[1] = 1;
  CHECK(qlinq_wire_decode_flexicast_bind(binding, sizeof(binding),
                                         &decoded_bind) == QLINQ_WIRE_INVALID,
        "Flexicast binding reserved bytes");
  binding[1] = 0;
  CHECK(qlinq_wire_decode_flexicast_bind(binding, sizeof(binding) - 1,
                                         &decoded_bind) == QLINQ_WIRE_INVALID,
        "truncated Flexicast binding");
  bind.key_epoch = 0;
  CHECK(qlinq_wire_encode_flexicast_bind(binding, sizeof(binding), &bind) ==
            QLINQ_WIRE_INVALID,
        "zero Flexicast key epoch");
  bind.key_epoch = 3;
  bind.ack_path_id = 0;
  CHECK(qlinq_wire_encode_flexicast_bind(binding, sizeof(binding), &bind) ==
            QLINQ_WIRE_INVALID,
        "zero Flexicast ack path id");

  uint8_t corrupted[8192];
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[2] = QLINQ_WIRE_VERSION + 1;
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_UNSUPPORTED_VERSION,
        "version rejection");
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[0] ^= 0xff;
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "magic rejection");
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[3] = QLINQ_WIRE_RELIABLE_ALIAS_FENCE + 1;
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "unassigned type rejection");
  memcpy(corrupted, frame_buf, frame_len);
  corrupted[3] = 0xff;
  CHECK(qlinq_wire_decode_frame(corrupted, frame_len, sizeof(payload),
                                &frame) == QLINQ_WIRE_INVALID,
        "unknown type rejection");
  CHECK(qlinq_wire_decode_frame(frame_buf, frame_len, payload_len - 1,
                                &frame) == QLINQ_WIRE_TOO_LARGE,
        "configured size limit");
  CHECK(qlinq_wire_encode_frame_header(frame_buf, QLINQ_WIRE_FRAME_HEADER_SIZE,
                                       QLINQ_WIRE_TRACK_OBJECT, 17,
                                       16) == QLINQ_WIRE_TOO_LARGE,
        "frame header size limit");

  uint8_t malformed_track[] = {9, 4, 0, 2, 'x'};
  CHECK(qlinq_wire_decode_track(malformed_track, sizeof(malformed_track),
                                &decoded_track) == QLINQ_WIRE_INVALID,
        "track length mismatch");

  const uint16_t missing[] = {1, 7, 1023};
  const uint64_t large_group_id = UINT64_C(0x12345678abcdef01);
  const uint64_t large_object_id = UINT64_C(0xfedcba9876543210);
  CHECK(qlinq_wire_encode_nack(payload, sizeof(payload), 13, 0, large_group_id,
                               large_object_id, missing, 3,
                               &payload_len) == QLINQ_WIRE_OK,
        "nack encode");
  qlinq_wire_nack_t nack;
  CHECK(qlinq_wire_decode_nack(payload, payload_len, &nack) == QLINQ_WIRE_OK,
        "nack decode");
  CHECK(nack.alias == 13 && nack.flags == 0 &&
            nack.group_id == large_group_id &&
            nack.object_id == large_object_id && nack.missing_count == 3,
        "nack metadata");
  for (size_t i = 0; i < 3; i++) {
    uint16_t index = 0;
    CHECK(qlinq_wire_nack_index(&nack, i, &index) && index == missing[i],
          "nack index roundtrip");
  }
  payload[1] = 4;
  CHECK(qlinq_wire_decode_nack(payload, payload_len, &nack) ==
            QLINQ_WIRE_INVALID,
        "nack reserved byte");
  payload[1] = 0;
  payload[19] = 4;
  CHECK(qlinq_wire_decode_nack(payload, payload_len, &nack) ==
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
            payload_len == 20 &&
            qlinq_wire_decode_nack(payload, payload_len, &nack) ==
                QLINQ_WIRE_OK &&
            nack.flags == QLINQ_WIRE_NACK_RATELESS && nack.missing_count == 7 &&
            nack.encoded_indices == NULL,
        "rateless nack uses constant-size deficit encoding");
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
            payload_len == 20 &&
            qlinq_wire_decode_nack(payload, payload_len, &nack) ==
                QLINQ_WIRE_OK,
        "rateless whole-object request is constant-sized");

  qlinq_wire_track_object_t track_object = {.alias = 17,
                                            .is_keyframe = true,
                                            .priority = 2,
                                            .group_id = large_group_id,
                                            .object_id = large_object_id};
  const uint8_t object_bytes[] = {4, 3, 2, 1};
  CHECK(qlinq_wire_encode_track_object(payload, sizeof(payload),
                                       &track_object) == QLINQ_WIRE_OK,
        "track object encode");
  memcpy(payload + QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE, object_bytes,
         sizeof(object_bytes));
  qlinq_wire_track_object_t decoded_object;
  const uint8_t *decoded_payload = NULL;
  size_t decoded_payload_len = 0;
  CHECK(qlinq_wire_decode_track_object(
            payload, QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE + sizeof(object_bytes),
            &decoded_object, &decoded_payload,
            &decoded_payload_len) == QLINQ_WIRE_OK,
        "track object decode");
  CHECK(decoded_object.alias == track_object.alias &&
            decoded_object.is_keyframe == track_object.is_keyframe &&
            decoded_object.priority == track_object.priority &&
            decoded_object.group_id == large_group_id &&
            decoded_object.object_id == large_object_id &&
            decoded_payload_len == sizeof(object_bytes) &&
            memcmp(decoded_payload, object_bytes, sizeof(object_bytes)) == 0,
        "track object roundtrip");
  payload[3] = 1;
  CHECK(qlinq_wire_decode_track_object(
            payload, QLINQ_WIRE_TRACK_OBJECT_HEADER_SIZE, &decoded_object,
            &decoded_payload, &decoded_payload_len) == QLINQ_WIRE_INVALID,
        "track object reserved byte");

  qlinq_wire_fec_header_t fec = {.alias = 12,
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
  CHECK(qlinq_wire_encode_fec_header(payload, sizeof(payload), &fec) ==
            QLINQ_WIRE_OK,
        "FEC encode");
  qlinq_wire_fec_header_t decoded_fec;
  CHECK(payload[2] == 2 && QLINQ_WIRE_FEC_HEADER_SIZE == 58 &&
            qlinq_wire_decode_fec_header(payload, 57, &decoded_fec) ==
                QLINQ_WIRE_NEED_MORE,
        "extended version 2 FEC layout");
  CHECK(qlinq_wire_decode_fec_header(payload, QLINQ_WIRE_FEC_HEADER_SIZE,
                                     &decoded_fec) == QLINQ_WIRE_OK,
        "FEC decode");
  uint8_t datagram_type = 0;
  CHECK(qlinq_wire_decode_datagram_type(payload, QLINQ_WIRE_FEC_HEADER_SIZE,
                                        &datagram_type) == QLINQ_WIRE_OK &&
            datagram_type == QLINQ_WIRE_DATAGRAM_FEC,
        "FEC datagram type");
  CHECK(decoded_fec.alias == fec.alias &&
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
    CHECK(qlinq_wire_encode_fec_header(stamped, sizeof(stamped), &timed) ==
                  QLINQ_WIRE_OK &&
              qlinq_wire_decode_fec_header(stamped, sizeof(stamped),
                                           &decoded_fec) == QLINQ_WIRE_OK &&
              decoded_fec.remaining_budget_us == budgets[i] &&
              decoded_fec.origin_time_ns == timed.origin_time_ns,
          "v2 origin and deadline roundtrip");
    stamped[54] |= 0xc0;
    CHECK(qlinq_wire_decode_fec_header(stamped, sizeof(stamped),
                                       &decoded_fec) == QLINQ_WIRE_INVALID,
          "reserved elapsed-time scale");
  }

  payload[5] = 0x80;
  CHECK(qlinq_wire_decode_fec_header(payload, QLINQ_WIRE_FEC_HEADER_SIZE,
                                     &decoded_fec) == QLINQ_WIRE_INVALID,
        "FEC flag validation");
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
  CHECK(qlinq_wire_encode_telemetry(payload, sizeof(payload), &telemetry) ==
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
  payload[3] = 0xff;
  CHECK(qlinq_wire_decode_datagram_type(payload, QLINQ_WIRE_TELEMETRY_SIZE,
                                        &datagram_type) == QLINQ_WIRE_INVALID,
        "unknown datagram type");
  CHECK(qlinq_wire_decode_datagram_type(payload, 3, &datagram_type) ==
            QLINQ_WIRE_NEED_MORE,
        "partial datagram envelope");

  qlinq_wire_hello_t hello = {.role = QLINQ_WIRE_ROLE_CLIENT,
                              .max_paths = 4,
                              .capabilities = QLINQ_WIRE_CAP_RELIABLE |
                                              QLINQ_WIRE_CAP_DATAGRAM |
                                              QLINQ_WIRE_CAP_FEC_RATELESS |
                                              QLINQ_WIRE_CAP_RATELESS_REPAIR |
                                              QLINQ_WIRE_CAP_TRIMMED_PARITY,
                              .max_reliable_object_size = 1024U * 1024U - 16U,
                              .max_fec_object_size = 1024U * 1024U,
                              .max_subscriptions = 32,
                              .max_datagram_size = 1500};
  hello.capabilities |=
      QLINQ_WIRE_CAP_COMPACT_FEC | QLINQ_WIRE_CAP_FLEXICAST_REQUIRED;
  CHECK(qlinq_wire_encode_hello(payload, sizeof(payload), &hello) ==
            QLINQ_WIRE_OK,
        "hello encode");
  qlinq_wire_hello_t decoded_hello;
  CHECK(qlinq_wire_decode_hello(payload, QLINQ_WIRE_HELLO_SIZE,
                                &decoded_hello) == QLINQ_WIRE_OK,
        "hello decode");
  CHECK(decoded_hello.role == hello.role &&
            decoded_hello.max_paths == hello.max_paths &&
            decoded_hello.capabilities == hello.capabilities &&
            decoded_hello.max_reliable_object_size ==
                hello.max_reliable_object_size &&
            decoded_hello.max_fec_object_size == hello.max_fec_object_size &&
            decoded_hello.max_subscriptions == hello.max_subscriptions &&
            decoded_hello.max_datagram_size == hello.max_datagram_size,
        "hello roundtrip");
  CHECK(qlinq_wire_encode_frame(frame_buf, sizeof(frame_buf), QLINQ_WIRE_HELLO,
                                payload, QLINQ_WIRE_HELLO_SIZE, sizeof(payload),
                                &frame_len) == QLINQ_WIRE_OK &&
            qlinq_wire_decode_frame(frame_buf, frame_len, sizeof(payload),
                                    &frame) == QLINQ_WIRE_OK &&
            frame.type == QLINQ_WIRE_HELLO,
        "hello frame");
  payload[1] = 1;
  CHECK(qlinq_wire_decode_hello(payload, QLINQ_WIRE_HELLO_SIZE,
                                &decoded_hello) == QLINQ_WIRE_INVALID,
        "hello reserved byte");
  payload[1] = 0;
  payload[0] = 2;
  CHECK(qlinq_wire_decode_hello(payload, QLINQ_WIRE_HELLO_SIZE,
                                &decoded_hello) == QLINQ_WIRE_INVALID,
        "hello role validation");

  qlinq_wire_track_end_t track_end = {
      .alias = 22,
      .group_id = large_group_id,
      .final_object_id = large_object_id,
  };
  CHECK(qlinq_wire_encode_track_end(payload, sizeof(payload), &track_end) ==
            QLINQ_WIRE_OK,
        "track completion encode");
  qlinq_wire_track_end_t decoded_end;
  CHECK(qlinq_wire_decode_track_end(payload, QLINQ_WIRE_TRACK_END_SIZE,
                                    &decoded_end) == QLINQ_WIRE_OK &&
            decoded_end.alias == track_end.alias &&
            decoded_end.group_id == track_end.group_id &&
            decoded_end.final_object_id == track_end.final_object_id,
        "track completion roundtrip");

  qlinq_wire_track_checkpoint_t checkpoint = {
      .alias = 22,
      .flags = 0,
      .group_id = large_group_id,
      .first_object_id = 64,
      .final_object_id = 95,
  };
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint) == QLINQ_WIRE_OK,
        "recovery checkpoint encode");
  qlinq_wire_track_checkpoint_t decoded_checkpoint;
  CHECK(qlinq_wire_decode_track_checkpoint(
            payload, QLINQ_WIRE_TRACK_CHECKPOINT_SIZE, &decoded_checkpoint) ==
                QLINQ_WIRE_OK &&
            decoded_checkpoint.alias == checkpoint.alias &&
            decoded_checkpoint.flags == checkpoint.flags &&
            decoded_checkpoint.group_id == checkpoint.group_id &&
            decoded_checkpoint.first_object_id == checkpoint.first_object_id &&
            decoded_checkpoint.final_object_id == checkpoint.final_object_id,
        "recovery checkpoint roundtrip");
  checkpoint.first_object_id = 96;
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint) == QLINQ_WIRE_INVALID,
        "recovery checkpoint range validation");
  checkpoint.first_object_id = checkpoint.final_object_id;
  checkpoint.flags = 0x80;
  CHECK(qlinq_wire_encode_track_checkpoint(payload, sizeof(payload),
                                           &checkpoint) == QLINQ_WIRE_INVALID,
        "recovery checkpoint flag validation");

  qlinq_wire_track_checkpoint_ack_t checkpoint_ack = {
      .alias = 22,
      .group_id = large_group_id,
      .final_object_id = 95,
  };
  CHECK(qlinq_wire_encode_track_checkpoint_ack(
            payload, sizeof(payload), &checkpoint_ack) == QLINQ_WIRE_OK,
        "recovery checkpoint ACK encode");
  qlinq_wire_track_checkpoint_ack_t decoded_checkpoint_ack;
  CHECK(qlinq_wire_decode_track_checkpoint_ack(
            payload, QLINQ_WIRE_TRACK_CHECKPOINT_ACK_SIZE,
            &decoded_checkpoint_ack) == QLINQ_WIRE_OK &&
            decoded_checkpoint_ack.alias == checkpoint_ack.alias &&
            decoded_checkpoint_ack.group_id == checkpoint_ack.group_id &&
            decoded_checkpoint_ack.final_object_id ==
                checkpoint_ack.final_object_id,
        "recovery checkpoint ACK roundtrip");

  qlinq_wire_object_retire_t retire = {
      .alias = 22, .group_id = large_group_id, .object_id = large_object_id};
  CHECK(qlinq_wire_encode_object_retire(payload, sizeof(payload), &retire) ==
            QLINQ_WIRE_OK,
        "object retirement encode");
  qlinq_wire_object_retire_t decoded_retire;
  CHECK(qlinq_wire_decode_object_retire(payload, QLINQ_WIRE_OBJECT_RETIRE_SIZE,
                                        &decoded_retire) == QLINQ_WIRE_OK &&
            decoded_retire.alias == retire.alias &&
            decoded_retire.group_id == retire.group_id &&
            decoded_retire.object_id == retire.object_id,
        "object retirement roundtrip preserves full identifiers");
  CHECK(qlinq_wire_decode_object_retire(
            payload, QLINQ_WIRE_OBJECT_RETIRE_SIZE - 1U, &decoded_retire) ==
                QLINQ_WIRE_INVALID &&
            qlinq_wire_decode_object_retire(
                payload, QLINQ_WIRE_OBJECT_RETIRE_SIZE + 1U, &decoded_retire) ==
                QLINQ_WIRE_INVALID,
        "object retirement requires exact payload size");
  CHECK(qlinq_wire_encode_object_retire(payload,
                                        QLINQ_WIRE_OBJECT_RETIRE_SIZE - 1U,
                                        &retire) == QLINQ_WIRE_TOO_LARGE,
        "object retirement output capacity");
  const uint8_t retirement_types[] = {QLINQ_WIRE_OBJECT_RETIRE,
                                      QLINQ_WIRE_OBJECT_RETIRE_ACK};
  for (size_t i = 0; i < sizeof(retirement_types); i++) {
    CHECK(qlinq_wire_encode_frame_header(
              frame_buf, sizeof(frame_buf), retirement_types[i],
              QLINQ_WIRE_OBJECT_RETIRE_SIZE, sizeof(payload)) == QLINQ_WIRE_OK,
          "retirement frame header encode");
    memcpy(frame_buf + QLINQ_WIRE_FRAME_HEADER_SIZE, payload,
           QLINQ_WIRE_OBJECT_RETIRE_SIZE);
    CHECK(qlinq_wire_decode_frame(frame_buf,
                                  QLINQ_WIRE_FRAME_HEADER_SIZE +
                                      QLINQ_WIRE_OBJECT_RETIRE_SIZE,
                                  sizeof(payload), &frame) == QLINQ_WIRE_OK &&
              frame.type == retirement_types[i],
          "retirement and acknowledgement frame types");
  }

  /* Open-block, EOB, symbol-framed FEC header, and BLOCK_FRONTIER. */
  qlinq_wire_fec_header_t open_fec = {.alias = 9,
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
  CHECK(qlinq_wire_encode_fec_header(payload, sizeof(payload), &open_fec) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_fec_header(payload, QLINQ_WIRE_FEC_HEADER_SIZE,
                                         &decoded_fec) == QLINQ_WIRE_OK &&
            decoded_fec.flags == open_fec.flags &&
            decoded_fec.wire_payload_size == 503 &&
            decoded_fec.prev_block_k == 4 &&
            qlinq_wire_fec_payload_size(&decoded_fec) == 503,
        "open-block symbol-framed FEC header roundtrip");

  qlinq_wire_fec_header_t eob_fec = {
      .alias = 9,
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
  qlinq_wire_fec_header_t symbol = {.flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED,
                                    .data_symbols = 1,
                                    .total_symbols = 2,
                                    .symbol_size = sizeof(row),
                                    .wire_payload_size = 11};
  size_t short_size = QLINQ_WIRE_FEC_HEADER_SIZE + symbol.wire_payload_size;
  memset(frame_buf, 0xcc, short_size + 1);
  CHECK(!qlinq_wire_write_fec_symbol(frame_buf, short_size - 1, symbol, row) &&
            frame_buf[0] == 0xcc,
        "short FEC output buffer rejected");
  CHECK(qlinq_wire_write_fec_symbol(frame_buf, short_size, symbol, row) ==
                short_size &&
            frame_buf[5] == (symbol.flags | QLINQ_WIRE_FEC_FLAG_EOB) &&
            memcmp(frame_buf + QLINQ_WIRE_FEC_HEADER_SIZE, row, 11) == 0 &&
            frame_buf[short_size] == 0xcc,
        "write short final source row");
  symbol.symbol_index = 1;
  CHECK(qlinq_wire_write_fec_symbol(frame_buf, short_size, symbol, row) ==
                short_size &&
            frame_buf[5] == (symbol.flags | QLINQ_WIRE_FEC_FLAG_PARITY) &&
            frame_buf[45] == 11 &&
            memcmp(frame_buf + QLINQ_WIRE_FEC_HEADER_SIZE, row, 11) == 0 &&
            frame_buf[short_size] == 0xcc,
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
  CHECK(
      qlinq_wire_write_fec_symbol(frame_buf, sizeof(frame_buf), symbol, row) ==
              QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(row) &&
          frame_buf[5] == (symbol.flags | QLINQ_WIRE_FEC_FLAG_PARITY) &&
          frame_buf[45] == sizeof(row),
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

  qlinq_wire_block_frontier_t frontier = {.alias = 9,
                                          .group_id = large_group_id,
                                          .object_id = large_object_id,
                                          .final_k = 4,
                                          .send_time_ns = UINT64_C(1234567890),
                                          .remaining_budget_us =
                                              UINT64_C(7200000000)};
  qlinq_wire_block_frontier_t decoded_frontier = {0};
  CHECK(qlinq_wire_encode_block_frontier(payload, sizeof(payload), &frontier) ==
                QLINQ_WIRE_OK &&
            qlinq_wire_decode_block_frontier(
                payload, QLINQ_WIRE_BLOCK_FRONTIER_SIZE, &decoded_frontier) ==
                QLINQ_WIRE_OK &&
            decoded_frontier.alias == frontier.alias &&
            decoded_frontier.group_id == frontier.group_id &&
            decoded_frontier.object_id == frontier.object_id &&
            decoded_frontier.final_k == 4 &&
            decoded_frontier.send_time_ns == UINT64_C(1234567890) &&
            decoded_frontier.remaining_budget_us == UINT64_C(7200000000),
        "block frontier roundtrip with recovery cutoff");
  frontier.final_k = 0;
  CHECK(qlinq_wire_encode_block_frontier(payload, sizeof(payload), &frontier) ==
            QLINQ_WIRE_INVALID,
        "block frontier rejects zero final_k");

  qlinq_wire_cursor_t truncated = {sub_buf, QLINQ_WIRE_SUBRECORD_HEADER_SIZE};
  CHECK(!qlinq_wire_next_subrecord(&truncated, &decoded_payload,
                                   &decoded_payload_len, NULL) &&
            truncated.data == sub_buf,
        "truncated subrecord preserves cursor");
  printf("===TRANSPORT WIRE OK===\n");
  return 0;
}
