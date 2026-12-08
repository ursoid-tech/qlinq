#include "transport_wire.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  qlinq_wire_cursor_t cursor = {data, size};
  const uint8_t *record;
  size_t record_size;
  while (qlinq_wire_next_record(&cursor, &record, &record_size))
    ;
  qlinq_wire_cursor_t sub_cursor = {data, size};
  uint32_t budget_delta = 0;
  while (qlinq_wire_next_subrecord(&sub_cursor, &record, &record_size,
                                   &budget_delta))
    ;

  qlinq_wire_frame_t frame;
  (void)qlinq_wire_decode_frame(data, size, 1024U * 1024U, &frame);

  qlinq_wire_track_t track;
  (void)qlinq_wire_decode_track(data, size, &track);

  qlinq_wire_nack_t nack;
  if (qlinq_wire_decode_nack(data, size, &nack) == QLINQ_WIRE_OK) {
    for (size_t i = 0; i < nack.missing_count; i++) {
      uint16_t index;
      (void)qlinq_wire_nack_index(&nack, i, &index);
    }
  }

  qlinq_wire_track_object_t object;
  const uint8_t *payload;
  size_t payload_len;
  (void)qlinq_wire_decode_track_object(data, size, &object, &payload,
                                       &payload_len);

  qlinq_wire_fec_header_t fec;
  if (qlinq_wire_decode_fec_header(data, size, &fec) == QLINQ_WIRE_OK)
    (void)qlinq_wire_fec_payload_size(&fec);

  qlinq_wire_telemetry_t telemetry;
  (void)qlinq_wire_decode_telemetry(data, size, &telemetry);

  uint8_t datagram_type;
  (void)qlinq_wire_decode_datagram_type(data, size, &datagram_type);

  qlinq_wire_symbol_frame_t sym_frame;
  const uint8_t *sym_content;
  size_t sym_hdr_len;
  (void)qlinq_wire_decode_symbol_frame(data, size, &sym_frame, &sym_content,
                                       &sym_hdr_len);

  qlinq_wire_block_frontier_t frontier;
  (void)qlinq_wire_decode_block_frontier(data, size, &frontier);
  return 0;
}
