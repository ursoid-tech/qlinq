#ifndef QLINQ_APP_VULTITAP_H
#define QLINQ_APP_VULTITAP_H

#include "qlinq_bridge.h"

typedef enum {
  APP_VULTITAP_NONE,
  APP_VULTITAP_H264,
  APP_VULTITAP_HEVC,
  APP_VULTITAP_OPUS
} app_vultitap_codec_t;

typedef struct {
  app_vultitap_codec_t codec;
  bool wait_for_key, have_group;
  uint64_t generation, binding, sequence, timestamp_ns, group_timestamp;
} app_vultitap_export_t;

qlinq_status_t app_vultitap_timing(void *context, const qlinq_event_t *event,
                                   bool subscription_start,
                                   qlinq_bridge_timing_t *out);
#endif
