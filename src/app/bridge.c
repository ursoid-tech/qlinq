#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bridge.h"
#include "transport.h"

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t bridge_stopping = 0;
static volatile sig_atomic_t bridge_reload_requested = 0;

static void handle_bridge_signal(int sig) {
#ifdef SIGHUP
  if (sig == SIGHUP) {
    bridge_reload_requested = 1;
    return;
  }
#endif
  (void)sig;
  bridge_stopping = 1;
}

static int64_t monotonic_ms(void) {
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
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%zu\t%zu\t%" PRIu64 "\n",
            elapsed_ms, options->node_id ? options->node_id : "qlinq-bridge",
            s.records_received, s.bytes_received, s.records_forwarded,
            s.bytes_forwarded, s.records_dropped, s.track_ends_received,
            s.track_ends_forwarded, s.upstream_connections,
            s.downstream_connections, s.downstream_subscribers,
            s.upstream_subscribed ? 1U : 0U, s.downstream_backpressure,
            s.upstream.group_packets_received,
            s.downstream.group_native_packets_sent, s.queued_records,
            s.queued_bytes, s.records_partial);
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
            ",\"group_native_tx\":%" PRIu64 ",\"backpressure\":%" PRIu64 "}\n",
            s.records_received, s.bytes_received, s.records_forwarded,
            s.bytes_forwarded, s.records_partial, s.records_dropped,
            s.queued_records, s.upstream_connections, s.downstream_connections,
            s.downstream_subscribers, s.upstream_subscribed ? "true" : "false",
            s.upstream.group_packets_received,
            s.downstream.group_native_packets_sent, s.downstream_backpressure);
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
            "partial_records\n");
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

  bridge_stopping = 0;
  bridge_reload_requested = 0;
  struct sigaction act = {0}, prev_int, prev_term;
  act.sa_handler = handle_bridge_signal;
  sigemptyset(&act.sa_mask);
  (void)sigaction(SIGINT, &act, &prev_int);
  (void)sigaction(SIGTERM, &act, &prev_term);
#ifdef SIGHUP
  struct sigaction prev_hup;
  (void)sigaction(SIGHUP, &act, &prev_hup);
#endif

  int64_t started_at = monotonic_ms();
  int64_t next_stats_at = started_at + options->stats_ms;
  int64_t completed_at = 0;
  bool failed = false;

  while (!bridge_stopping && !failed) {
#ifdef SIGHUP
    if (bridge_reload_requested) {
      bridge_reload_requested = 0;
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

    int64_t now = monotonic_ms();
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

  int64_t shutdown_started = monotonic_ms();
  (void)qlinq_bridge_shutdown(bridge, bridge_stopping ? "signal shutdown"
                                      : failed        ? "bridge error"
                                                      : "bridge complete");
  while (!failed && !qlinq_bridge_is_drained(bridge)) {
    int64_t now = monotonic_ms();
    if (now < 0 || now - shutdown_started >= (int64_t)options->drain_ms)
      break;
    if (qlinq_bridge_service(bridge, 5) < 0)
      break;
  }

  int64_t ended_at = monotonic_ms();
  emit_bridge_stats(bridge, options, stats_output,
                    ended_at >= started_at ? ended_at - started_at : 0, true);
  qlinq_bridge_close(bridge);

  (void)sigaction(SIGINT, &prev_int, NULL);
  (void)sigaction(SIGTERM, &prev_term, NULL);
#ifdef SIGHUP
  (void)sigaction(SIGHUP, &prev_hup, NULL);
#endif

  if (stats_output && fclose(stats_output) != 0)
    failed = true;
  return failed ? 1 : 0;
}
