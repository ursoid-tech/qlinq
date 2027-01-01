#include "../../src/app/vultitap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "Vultitap timing test failed at line %d: %s\n",          \
              __LINE__, #cond);                                                \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

enum { KEY = 1, OVERRUN = 2, MORE = 4, ECHOES = 8, INDEX = 16, DIMS = 32 };

typedef struct {
  app_vultitap_export_t state;
  qlinq_event_t event;
  uint8_t bytes[80];
  qlinq_bridge_timing_t result;
} fixture_t;

static void put64(uint8_t *p, uint64_t n) {
  for (int i = 7; i >= 0; i--) {
    p[i] = (uint8_t)n;
    n >>= 8;
  }
}

static void init(fixture_t *f, app_vultitap_codec_t codec) {
  memset(f, 0, sizeof(*f));
  f->state.codec = codec;
  f->event.record.data = f->bytes;
  f->event.record.size = sizeof(f->bytes);
  memcpy(f->bytes, "VTS1", 4);
  put64(f->bytes + 8, 1);
  put64(f->bytes + 16, 2);
  /* Framed Vultitap video sets priority bit 0 on the picture's first slice. */
  f->event.record.group_id = (UINT64_C(1) << 29) | 1;
  f->event.record.priority = 1;
}

static qlinq_status_t sample(fixture_t *f, uint8_t flags, uint64_t sequence,
                             uint64_t pts_ns, bool subscription_start) {
  f->bytes[7] = flags;
  put64(f->bytes + 24, sequence);
  put64(f->bytes + 32, pts_ns);
  uint8_t original[sizeof(f->bytes)];
  memcpy(original, f->bytes, sizeof(original));
  f->result = (qlinq_bridge_timing_t){UINT64_MAX, UINT64_MAX};
  qlinq_status_t rc =
      app_vultitap_timing(&f->state, &f->event, subscription_start, &f->result);
  CHECK(memcmp(original, f->bytes, sizeof(original)) == 0);
  if (rc != QLINQ_STATUS_OK)
    CHECK(f->result.timestamp == UINT64_MAX &&
          f->result.group_id == UINT64_MAX);
  return rc;
}

static void video_timing(app_vultitap_codec_t codec) {
  fixture_t f;
  init(&f, codec);
  /* Optional echo, frame-index and dimension extensions precede the payload. */
  f.bytes[40] = 1;
  CHECK(sample(&f, KEY | MORE | ECHOES | INDEX | DIMS, 1, 0, true) ==
        QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 0 && f.result.group_id == 0);
  f.event.record.priority = 0;
  CHECK(sample(&f, KEY, 2, 0, false) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 0 && f.result.group_id == 0);
  f.event.record.priority = 1;
  CHECK(sample(&f, 0, 3, 41666667, false) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 41666 && f.result.group_id == 0);

  /* Missing frame, then a keyframe. A replayed old record cannot rewind the
   * track. */
  CHECK(sample(&f, 0, 5, 125000000, false) == QLINQ_STATUS_AGAIN);
  CHECK(sample(&f, KEY, 6, 166666667, false) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 166666 && f.result.group_id == 166666);
  CHECK(sample(&f, KEY, 1, 0, true) == QLINQ_STATUS_AGAIN);
  CHECK(sample(&f, 0, 7, 208333333, false) == QLINQ_STATUS_AGAIN);
  CHECK(sample(&f, KEY, 8, 250000000, false) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 250000 && f.result.group_id == 250000);
  f.event.record.size = 40;
  CHECK(sample(&f, OVERRUN, 9, 123, false) == QLINQ_STATUS_AGAIN);
  f.event.record.size = sizeof(f.bytes);
  CHECK(sample(&f, 0, 10, 333333333, false) == QLINQ_STATUS_AGAIN);
  CHECK(sample(&f, KEY, 11, 375000000, false) == QLINQ_STATUS_OK);
  CHECK(f.result.group_id == 375000);
  /* a same-microsecond keyframe cannot open a new group; drop it and wait for
   * the next keyframe rather than appending orphaned P-frames to the old group
   */
  CHECK(sample(&f, KEY, 12, 375000500, false) == QLINQ_STATUS_AGAIN);
  CHECK(sample(&f, 0, 13, 416666000, false) == QLINQ_STATUS_AGAIN);
  CHECK(sample(&f, KEY, 14, 458333000, false) == QLINQ_STATUS_OK);
  CHECK(f.result.group_id == 458333);
  CHECK(sample(&f, 0, 15, 458332999, false) == QLINQ_STATUS_INVALID);
  put64(f.bytes + 16, 3);
  CHECK(sample(&f, KEY, 16, 500000000, true) == QLINQ_STATUS_INVALID);
}

static void audio_timing(void) {
  fixture_t f;
  init(&f, APP_VULTITAP_OPUS);
  put64(f.bytes + 40, 0); /* Sample index zero preserves the A/V offset. */
  CHECK(sample(&f, 0, 1, 175000999, true) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 175000 && f.result.group_id == 175000);
  put64(f.bytes + 40, 480);
  CHECK(sample(&f, 0, 2, 185000999, false) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 185000 && f.result.group_id == 175000);
  CHECK(sample(&f, 0, 3, 275000999, false) == QLINQ_STATUS_OK);
  CHECK(f.result.timestamp == 275000 && f.result.group_id == 275000);
}

static void malformed_headers(void) {
  fixture_t f;
  init(&f, APP_VULTITAP_H264);
  f.event.record.size = 39;
  CHECK(sample(&f, KEY, 1, 0, true) == QLINQ_STATUS_INVALID);
  f.event.record.size = 45;
  f.bytes[40] = 2;
  CHECK(sample(&f, KEY | ECHOES, 1, 0, true) == QLINQ_STATUS_INVALID);
  CHECK(sample(&f, KEY | INDEX, 1, 0, true) == QLINQ_STATUS_INVALID);
  CHECK(sample(&f, OVERRUN, 1, 0, true) == QLINQ_STATUS_INVALID);
  init(&f, APP_VULTITAP_OPUS);
  f.event.record.size = 48;
  CHECK(sample(&f, 0, 1, 0, true) == QLINQ_STATUS_INVALID);
}

int main(void) {
  video_timing(APP_VULTITAP_H264);
  video_timing(APP_VULTITAP_HEVC);
  audio_timing();
  malformed_headers();
  puts("===VULTITAP TIMING OK===");
  return 0;
}
