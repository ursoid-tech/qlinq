#ifndef QLINQ_APP_BRIDGE_H
#define QLINQ_APP_BRIDGE_H

#include "qlinq_bridge.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct {
  qlinq_bridge_config_t bridge;
  const char *node_id;
  const char *stats_path;
  const char *upstream_cert_file;
  const char *upstream_key_file;
  const char *downstream_cert_file;
  const char *downstream_key_file;
  uint32_t stats_ms;
  uint32_t drain_ms;
  bool one_shot;
  bool stop_on_limit;
  bool verbose;
} app_bridge_options_t;

int app_bridge_run(const app_bridge_options_t *options);

#endif
