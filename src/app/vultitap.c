#include "vultitap.h"

#include <stdio.h>
#include <string.h>

enum {
  VTS_HEADER = 40,
  VTS_KEY = 1,
  VTS_OVERRUN = 2,
  VTS_MORE = 4,
  VTS_ECHOES = 8,
  VTS_FRAME_INDEX = 16,
  VTS_DIMS = 32,
  VTS_MAX_ECHOES = 4,
  VTS_AUDIO_HEADER = 8
};

static uint32_t read_u32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 |
         p[3];
}

static uint64_t read_u64(const uint8_t *p) {
  return (uint64_t)read_u32(p) << 32 | read_u32(p + 4);
}

static bool valid_video_header(const uint8_t *p, size_t size, uint32_t flags) {
  if (flags & ~(VTS_KEY | VTS_MORE | VTS_ECHOES | VTS_FRAME_INDEX | VTS_DIMS))
    return false;
  size_t offset = VTS_HEADER;
  if (flags & VTS_ECHOES) {
    if (offset >= size)
      return false;
    unsigned count = p[offset++];
    if (!count || count > VTS_MAX_ECHOES)
      return false;
    offset += 12u * count;
  }
  if (flags & VTS_FRAME_INDEX)
    offset += 8;
  if (flags & VTS_DIMS) {
    if (offset + 3 > size)
      return false;
    uint32_t dims = (uint32_t)p[offset] << 16 | (uint32_t)p[offset + 1] << 8 |
                    p[offset + 2];
    uint32_t w = (dims >> 12) + 1, h = (dims & 4095) + 1;
    if (h > 2160 || w * h > 3840 * 2160)
      return false;
    offset += 3;
  }
  return offset < size;
}

static qlinq_status_t invalid_sample(const char *reason) {
  fprintf(stderr, "qlinq-app: Vultitap export: %s\n", reason);
  return QLINQ_STATUS_INVALID;
}

qlinq_status_t app_vultitap_timing(void *context, const qlinq_event_t *event,
                                   bool subscription_start,
                                   qlinq_bridge_timing_t *out) {
  app_vultitap_export_t *state = context;
  const qlinq_record_t *rec = &event->record;
  const uint8_t *p = rec->data;
  if (!p || rec->size < VTS_HEADER || rec->size > QLINQ_MAX_FEC_OBJECT_BYTES ||
      memcmp(p, "VTS1", 4))
    return invalid_sample("expected a VTS1 record");

  uint32_t flags = read_u32(p + 4);
  uint64_t generation = read_u64(p + 8), binding = read_u64(p + 16);
  uint64_t sequence = read_u64(p + 24), pts_ns = read_u64(p + 32);
  if (!generation || !binding || !sequence)
    return invalid_sample("invalid generation, binding, or sequence");
  if (state->generation &&
      (state->generation != generation || state->binding != binding))
    return invalid_sample(
        "source generation or binding changed; start a new timed publication");
  state->generation = generation;
  state->binding = binding;
  if (subscription_start)
    state->wait_for_key = true;
  if (flags == VTS_OVERRUN) {
    if (rec->size != VTS_HEADER)
      return invalid_sample("malformed overrun control record");
    /* The +32 field of an overrun sentinel is a drop count, not a PTS. */
    state->wait_for_key = true;
    return QLINQ_STATUS_AGAIN;
  }
  bool video = state->codec != APP_VULTITAP_OPUS;
  if (video ? !valid_video_header(p, rec->size, flags)
            : (flags || rec->size <= VTS_HEADER + VTS_AUDIO_HEADER ||
               rec->size > VTS_HEADER + VTS_AUDIO_HEADER + 1275))
    return invalid_sample("invalid media header or empty payload");
  if (sequence <= state->sequence)
    return QLINQ_STATUS_AGAIN; /* old records replayed after a subscription */
  if (state->have_group && pts_ns < state->timestamp_ns)
    return invalid_sample("PTS regressed in the current publication");

  bool gap = state->sequence && sequence != state->sequence + 1;
  state->sequence = sequence;
  uint64_t timestamp = pts_ns / 1000;
  if (gap)
    state->wait_for_key = true;
  /* Vultitap marks the first slice of framed video in the QLINQ priority.
   * All slices of a picture may carry the same key flag and PTS. */
  bool first = !(rec->group_id & (UINT64_C(1) << 29)) || (rec->priority & 1);
  bool key = (flags & VTS_KEY) && first;
  if (video && (!state->have_group || state->wait_for_key) && !key)
    return QLINQ_STATUS_AGAIN;
  bool start = !state->have_group || state->wait_for_key ||
               (video ? key : timestamp - state->group_timestamp >= 100000);
  if (start) {
    if (state->have_group && timestamp <= state->timestamp_ns / 1000) {
      if (video)
        state->wait_for_key = true;
      return QLINQ_STATUS_AGAIN; /* a new GROUP must have a later start */
    }
    state->group_timestamp = timestamp;
    state->have_group = true;
    state->wait_for_key = false;
  }
  state->timestamp_ns = pts_ns;
  out->timestamp = timestamp;
  out->group_id = state->group_timestamp;
  return QLINQ_STATUS_OK;
}
