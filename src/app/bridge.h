#ifndef QLINQ_APP_BRIDGE_H
#define QLINQ_APP_BRIDGE_H

#include "qlinq_bridge.h"

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
  struct sigaction prev_int;
  struct sigaction prev_term;
#ifdef SIGHUP
  struct sigaction prev_hup;
#endif
} app_signals_t;

void app_signals_install(app_signals_t *saved);
void app_signals_restore(const app_signals_t *saved);
bool app_signal_stopping(void);
bool app_signal_consume_reload(void);
int64_t app_monotonic_ms(void);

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
