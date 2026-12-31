#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bridge.h"

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t app_stopping_flag = 0;
static volatile sig_atomic_t app_reload_flag = 0;

static void handle_app_signal(int sig) {
#ifdef SIGHUP
  if (sig == SIGHUP) {
    app_reload_flag = 1;
    return;
  }
#endif
  (void)sig;
  app_stopping_flag = 1;
}

void app_signals_install(app_signals_t *saved) {
  app_stopping_flag = 0;
  app_reload_flag = 0;
  struct sigaction act = {0};
  act.sa_handler = handle_app_signal;
  sigemptyset(&act.sa_mask);
  (void)sigaction(SIGINT, &act, saved ? &saved->prev_int : NULL);
  (void)sigaction(SIGTERM, &act, saved ? &saved->prev_term : NULL);
#ifdef SIGHUP
  (void)sigaction(SIGHUP, &act, saved ? &saved->prev_hup : NULL);
#endif
}

void app_signals_restore(const app_signals_t *saved) {
  if (!saved)
    return;
  (void)sigaction(SIGINT, &saved->prev_int, NULL);
  (void)sigaction(SIGTERM, &saved->prev_term, NULL);
#ifdef SIGHUP
  (void)sigaction(SIGHUP, &saved->prev_hup, NULL);
#endif
}

bool app_signal_stopping(void) {
  return app_stopping_flag != 0;
}

bool app_signal_consume_reload(void) {
  if (!app_reload_flag)
    return false;
  app_reload_flag = 0;
  return true;
}

int64_t app_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return -1;
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void on_bridge_log(void *user_data, const qlinq_log_event_t *event) {
  const app_bridge_options_t *options = user_data;
  if (!event || !event->component || !event->message)
    return;
  if (event->level >= QLINQ_LOG_WARNING || (options && options->verbose))
    fprintf(stderr, "qlinq[%s] %s\n", event->component, event->message);
}

static void emit_bridge_stats(qlinq_bridge_t *bridge,
                              const app_bridge_options_t *options,
                              FILE *stats_output, int64_t elapsed_ms,
                              bool force) {
  if (!force && options->stats_ms == 0)
    return;
  if (options->stats_ms == 0 && !stats_output)
    return;

  qlinq_bridge_stats_t s;
  if (!qlinq_bridge_get_stats(bridge, &s))
    return;

  if (stats_output) {
    fprintf(stats_output,
            "%" PRId64 "\t%s\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%zu\t%zu\t%zu\t%u"
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%zu\t%zu\t%" PRIu64
            "\t%" PRIu64 "\n",
            elapsed_ms, options->node_id ? options->node_id : "qlinq-bridge",
            s.records_received, s.bytes_received, s.records_forwarded,
            s.bytes_forwarded, s.records_dropped, s.track_ends_received,
            s.track_ends_forwarded, s.upstream_connections,
            s.downstream_connections, s.downstream_subscribers,
            s.upstream_subscribed ? 1U : 0U, s.downstream_backpressure,
            s.upstream.group_packets_received,
            s.downstream.group_native_packets_sent, s.queued_records,
            s.queued_bytes, s.records_partial, s.records_expired);
    fflush(stats_output);
  } else {
    fprintf(stderr,
            "{\"network_mode\":\"bridge\",\"rx_records\":%" PRIu64
            ",\"rx_bytes\":%" PRIu64 ",\"tx_records\":%" PRIu64
            ",\"tx_bytes\":%" PRIu64 ",\"partial\":%" PRIu64
            ",\"dropped\":%" PRIu64
            ",\"queued_records\":%zu,\"upstream_connections\":%zu"
            ",\"downstream_connections\":%zu,\"downstream_subscribers\":%zu"
            ",\"upstream_subscribed\":%s,\"group_rx\":%" PRIu64
            ",\"group_native_tx\":%" PRIu64 ",\"backpressure\":%" PRIu64
            ",\"records_expired\":%" PRIu64 "}\n",
            s.records_received, s.bytes_received, s.records_forwarded,
            s.bytes_forwarded, s.records_partial, s.records_dropped,
            s.queued_records, s.upstream_connections, s.downstream_connections,
            s.downstream_subscribers, s.upstream_subscribed ? "true" : "false",
            s.upstream.group_packets_received,
            s.downstream.group_native_packets_sent, s.downstream_backpressure,
            s.records_expired);
  }
}

int app_bridge_run(const app_bridge_options_t *options) {
  if (!options)
    return 1;

  FILE *stats_output = NULL;
  if (options->stats_path) {
    stats_output = fopen(options->stats_path, "w");
    if (!stats_output) {
      fprintf(stderr, "qlinq-app: unable to open stats: %s\n", strerror(errno));
      return 1;
    }
    fprintf(stats_output,
            "elapsed_ms\tnode\trx_records\trx_bytes\ttx_records\ttx_bytes\t"
            "dropped_records\ttrack_ends_rx\ttrack_ends_tx\t"
            "upstream_connections\tdownstream_connections\t"
            "downstream_subscribers\tupstream_subscribed\t"
            "downstream_backpressure\tgroup_packets_rx\t"
            "group_native_packets_tx\tqueued_records\tqueued_bytes\t"
            "partial_records\trecords_expired\n");
  }

  qlinq_bridge_config_t cfg = options->bridge;
  cfg.log_callback = on_bridge_log;
  cfg.log_user_data = (void *)options;

  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  if (!bridge) {
    fprintf(stderr, "qlinq-app: unable to open bridge\n");
    if (stats_output)
      fclose(stats_output);
    return 1;
  }

  app_signals_t saved_signals;
  app_signals_install(&saved_signals);

  int64_t started_at = app_monotonic_ms();
  int64_t next_stats_at = started_at + options->stats_ms;
  int64_t completed_at = 0;
  bool failed = false;

  while (!app_signal_stopping() && !failed) {
#ifdef SIGHUP
    if (app_signal_consume_reload()) {
      if (!options->upstream_cert_file && !options->downstream_cert_file) {
        fprintf(stderr, "qlinq-app: TLS credential reload skipped; no identity "
                        "configured\n");
      } else if (qlinq_bridge_reload_credentials(
                     bridge, options->upstream_cert_file,
                     options->upstream_key_file, options->downstream_cert_file,
                     options->downstream_key_file) != QLINQ_STATUS_OK) {
        fprintf(stderr, "qlinq-app: TLS credential reload failed\n");
      } else {
        fprintf(stderr, "qlinq-app: TLS credentials reloaded\n");
      }
    }
#endif

    int wait_ms = 25;
    if (options->stats_ms != 0 && options->stats_ms < (uint32_t)wait_ms)
      wait_ms = (int)options->stats_ms;

    qlinq_status_t st = qlinq_bridge_service(bridge, wait_ms);
    if (st < 0) {
      fprintf(stderr, "qlinq-app: bridge service failed (%d)\n", (int)st);
      failed = true;
      break;
    }

    int64_t now = app_monotonic_ms();
    if (now < 0) {
      failed = true;
      break;
    }

    if (options->stats_ms != 0 && now >= next_stats_at) {
      emit_bridge_stats(bridge, options, stats_output, now - started_at, false);
      next_stats_at = now + options->stats_ms;
    }

    if (options->one_shot || options->stop_on_limit) {
      qlinq_bridge_stats_t bstats;
      if (qlinq_bridge_get_stats(bridge, &bstats) && bstats.completed) {
        if (completed_at == 0)
          completed_at = now;
        if (now - completed_at >= (int64_t)options->drain_ms)
          break;
      }
    }
  }

  int64_t shutdown_started = app_monotonic_ms();
  (void)qlinq_bridge_shutdown(bridge, app_signal_stopping() ? "signal shutdown"
                                      : failed ? "bridge error"
                                               : "bridge complete");
  while (!failed && !qlinq_bridge_is_drained(bridge)) {
    int64_t now = app_monotonic_ms();
    if (now < 0 || now - shutdown_started >= (int64_t)options->drain_ms)
      break;
    if (qlinq_bridge_service(bridge, 5) < 0)
      break;
  }

  int64_t ended_at = app_monotonic_ms();
  emit_bridge_stats(bridge, options, stats_output,
                    ended_at >= started_at ? ended_at - started_at : 0, true);
  qlinq_bridge_close(bridge);

  app_signals_restore(&saved_signals);

  if (stats_output && fclose(stats_output) != 0)
    failed = true;
  return failed ? 1 : 0;
}
