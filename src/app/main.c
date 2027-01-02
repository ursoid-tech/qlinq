/* qlinq-app: public qlinq API file and stream bridge. */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bridge.h"
#include "cli_parse.h"
#include "moq_lite_wire.h"
#include "qlinq.h"
#include "qlinq_bridge.h"
#include "vultitap.h"
#include "xfer.h"
#include "xfer_file.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define APP_PV_INTERVAL_MS 1000U

typedef struct {
  char interface_name[64];
  char local_address[64];
  uint64_t bytes_sent;
  uint64_t bytes_received;
  bool initialized;
} pv_path_t;

typedef enum {
  NETWORK_P2P = 0,
  NETWORK_MULTICAST,
  NETWORK_BRIDGE
} network_mode_t;

enum { LEG_UPSTREAM = 0, LEG_DOWNSTREAM = 1 };

typedef struct {
  network_mode_t net_mode;
  bool net_mode_set;
  uint16_t listen_port;
  const char *peers[QLINQ_MAX_PATHS];
  size_t num_peers;
  const char *binds[QLINQ_MAX_PATHS];
  size_t num_binds;
  const char *group;
  const char *group_interface;
  uint16_t group_port;
  qlinq_delivery_t delivery;
  bool mode_set;
  const char *track_name;
  const char *cert_file;
  const char *key_file;
  const char *ca_file;
  const char *auth_token;
  const char *auth_token_file;
  const char *moq_path;
  const char *tls_server_name;
  qlinq_protocol_t protocol;
  bool protocol_set;
  bool allow_insecure;
} bridge_leg_opts_t;

typedef struct {
  network_mode_t network_mode;
  qlinq_protocol_t protocol;
  bool protocol_set;
  const char *moq_path;
  const char *tls_server_name;
  const char *group;
  const char *group_interface;
  uint16_t group_port;

  /* bridge per-leg options */
  bridge_leg_opts_t legs[2];
  app_vultitap_codec_t vultitap_export;
  const char *vultitap_audio_track;
  qlinq_delivery_t default_delivery;
  bool mode_set;
  bool eager_subscribe;
  bool unordered;
  bool wait_subscribers_set;

  char track_name[QLINQ_STREAM_NAME_CAPACITY];
  const uint8_t *auth_token;
  size_t auth_token_len;
  const char *node_id;
  uint64_t count_limit;
  uint64_t receive_limit;
  size_t required_subscriptions;
  uint32_t interval_ms;
  uint32_t drain_ms;
  uint32_t stats_ms;
  uint32_t pv_ms;
  bool is_server;
  bool one_shot;
  bool transfer;
  bool streaming_source_hash;
  uint32_t transfer_timeout_ms;
  bool pv;
  bool verbose;
  bool help;
  const char *bind_host;
  const char *bind_hosts[QLINQ_MAX_PATHS];
  size_t num_bind_hosts;
  const char *peer_arg;
  const char *peer_args[QLINQ_MAX_PATHS];
  size_t num_peer_args;
  size_t stripes;
  bool multihome;
  qlinq_congestion_control_t congestion_control;
  bool experimental_cuback;
  bool enable_flexicast;
  const char *flexicast_group;
  uint16_t flexicast_port;
  const char *flexicast_interface;
  qlinq_group_policy_t group_policy;
  uint32_t initial_cwnd_packets;
  size_t max_udp_payload_size;
  uint32_t jumpstart_packets;
  bool jumpstart_set;
  const char *cert_file;
  const char *key_file;
  const char *ca_file;
  qlinq_tls_group_policy_t tls_group_policy;
  const char *input_path;
  const char *output_path;
  const char *stats_path;
  uint16_t listen_port;
  uint64_t idle_timeout_ms;
  uint32_t path_probe_interval_ms;
  uint8_t simulated_loss;
  size_t message_size;
  size_t max_connections;
  size_t max_repair_requests;
  size_t max_aggregate_repairs;
  qlinq_repair_mode_t repair_mode;
  size_t send_batch;
  double mbps;
  bool verify_peer;
  bool allow_insecure;
} options_t;

typedef struct {
  const options_t *options;
  qlinq_context_t *context;
  qlinq_endpoint_t *endpoint;
  qlinq_stream_t *pub_stream;
  qlinq_stream_t *sub_stream;
  app_xfer_t *xfer;
  uint32_t xfer_peer_id;
  int64_t transfer_progress_at;
  int64_t transfer_notify_at;
  int64_t transfer_failure_at;
  int64_t transfer_done_at;
  uint64_t transfer_disk_bytes;
  bool transfer_batch_ready;
  bool transfer_flush_pending;
  int input_flags;
  bool input_flags_changed;
  FILE *input;
  FILE *output;
  FILE *stats_output;
  uint8_t *message;
  size_t pending_size;
  uint64_t sent_records;
  uint64_t pub_group_id;
  bool pub_group_used;
  uint64_t received_records;
  uint64_t received_bytes;
  size_t subscriptions;
  int64_t next_send_at;
  int64_t next_stats_at;
  int64_t finished_at;
  int64_t received_at;
  int64_t started_at;
  int64_t pv_last_at;
  int64_t next_pv_at;
  bool input_eof;
  bool track_finished;
  bool failed;
  pv_path_t pv_paths[QLINQ_MAX_PATHS];
} app_t;

static void show_help(FILE *out, const char *program) {
  fprintf(
      out,
      "usage: %s (--listen PORT | --peer HOST[:PORT] | --network-mode bridge "
      "...) [options]\n\n"
      "Network modes:\n"
      "  --network-mode p2p|multicast-fanout|bridge (default: p2p)\n"
      "  --group IP --group-port PORT  multicast source SSM destination\n"
      "  --group-interface IP        local multicast interface address\n\n"
      "Bridge (--network-mode bridge):\n"
      "  --upstream-peer HOST[:PORT] | --upstream-listen PORT\n"
      "  --downstream-listen PORT | --downstream-peer HOST[:PORT]\n"
      "  --upstream-protocol qlinq-2|moq-lite-07\n"
      "  --downstream-protocol qlinq-2|moq-lite-07\n"
      "  --upstream-moq-path PATH    moq-lite-07 SETUP Path override\n"
      "  --downstream-moq-path PATH  moq-lite-07 SETUP Path override\n"
      "  --upstream-tls-server-name HOST\n"
      "  --downstream-tls-server-name HOST\n"
      "  --upstream-network-mode p2p|multicast-fanout (default: p2p)\n"
      "  --downstream-network-mode p2p|multicast-fanout\n"
      "  --upstream-bind ADDRESS     repeatable local bind for upstream\n"
      "  --downstream-bind ADDRESS   repeatable local bind for downstream\n"
      "  --upstream-group-interface IP  local interface for multicast "
      "upstream\n"
      "  --downstream-group IP --downstream-group-port PORT\n"
      "  --downstream-group-interface IP\n"
      "  --upstream-mode MODE        per-leg delivery override\n"
      "  --downstream-mode MODE      per-leg delivery override\n"
      "  --upstream-track NAME       per-leg track name override\n"
      "  --downstream-track NAME     per-leg track name override\n"
      "  --upstream-cert FILE --upstream-key FILE [--upstream-ca FILE]\n"
      "  --downstream-cert FILE --downstream-key FILE [--downstream-ca FILE]\n"
      "  --upstream-auth-token TOK   per-leg authentication token override\n"
      "  --downstream-auth-token TOK per-leg authentication token override\n"
      "  --upstream-insecure-no-verify / --downstream-insecure-no-verify\n"
      "  --vultitap-export h264|hevc|opus  export unchanged VTS1 records on a "
      "timed MoQ Lite track\n"
      "  --vultitap-audio-track NAME  also publish audio/opus in the same "
      "broadcast as the video track\n"
      "  --upstream-auth-token-file FILE  exact binary credential for upstream "
      "qlinq-2\n"
      "  --eager-subscribe           subscribe upstream without waiting\n"
      "  --unordered                 skip FEC coding-object reordering\n\n"
      "Network:\n"
      "  --protocol qlinq-2|moq-lite-07  wire protocol (default: qlinq-2)\n"
      "  --moq-path PATH             moq-lite-07 client SETUP Path (e.g. "
      "/demo)\n"
      "  --tls-server-name HOST      explicit TLS SNI / hostname override\n"
      "  --bind ADDRESS              numeric local address (repeatable)\n"
      "  --stripes N                 multi-socket striping paths (1..4)\n"
      "  --multihome                 auto-bind all active non-loopback "
      "interfaces\n"
      "  --cc cubic|cuback|bbr   congestion controller (default: cubic)\n"
      "  --flexicast                 enable Flexicast group delivery\n"
      "  --flexicast-group GROUP --flexicast-port PORT\n"
      "  --flexicast-interface ADDRESS\n"
      "  --group-startup-rate BPS    Flexicast startup pacing rate\n"
      "  --group-min-rate BPS        Flexicast minimum pacing rate\n"
      "  --group-max-rate BPS        Flexicast maximum pacing rate\n"
      "  --group-aggregate-rate BPS  Flexicast aggregate rate cap (0: none)\n"
      "  --group-feedback-timeout-ms MS\n"
      "                              Flexicast feedback window (default: "
      "1000)\n"
      "  --group-missed-feedback-windows N\n"
      "                              missed windows before kick (default: 3; "
      "0: off)\n"
      "  --group-slow-min-rate BPS   evict member below rate floor (0: off)\n"
      "  --group-slow-ratio-percent PCT\n"
      "                              evict member below cohort %% (1..99; "
      "0: off)\n"
      "  --group-slow-sustain-ms MS  sustain time before slow-member kick\n"
      "  --initial-cwnd N            initial window packets (default: 4096)\n"
      "  --udp-payload N             maximum UDP payload, 1200..1500 bytes "
      "(default: 1280; must fit the path MTU)\n"
      "  --jumpstart N               quickstart initial window packets "
      "(default: 256 for transfer)\n"
      "  --cert FILE --key FILE      TLS identity; required for listeners "
      "and verified peers\n"
      "  --ca FILE                   peer CA bundle\n"
      "  --auth-token TOKEN          application authentication token\n"
      "  --tls-group-policy POLICY   classical (default), prefer-hybrid, "
      "require-hybrid\n"
      "  --insecure-no-verify        test-only certificate bypass\n"
      "  --idle-timeout-ms MS        QUIC session idle timeout\n"
      "  --path-probe-ms MS          idle path probe interval (default: "
      "0/off)\n"
      "  --max-connections N         listener connection capacity\n"
      "  --max-repair-requests N     per-peer repair requests/second\n"
      "  --max-aggregate-repairs N   source-wide repair requests/second\n"
      "  --loss PERCENT              test-only simulated packet loss\n\n"
      "Data:\n"
      "  --track NAME                default qlinq-app/data (xfer-v1 for "
      "--transfer)\n"
      "  --mode datagram|fixedrate|rateless|reliable (fec is an alias)\n"
      "  --repair-mode auto|indexed|rateless\n"
      "  --transfer                  verified, resumable single-file copy\n"
      "  --transfer-timeout-ms MS     no-progress timeout; default 60000\n"
      "  --streaming-source-hash     experimental sender hash during transfer; "
      "new peers required\n"
      "  --input FILE|-              publish fixed-size records\n"
      "  --output FILE|-             write received records\n"
      "  --message-size BYTES        default 1200\n"
      "  --count N                   stop after N sent records\n"
      "  --receive-count N           exit after N received records\n"
      "  --wait-subscribers N        default 1 when publishing\n"
      "  --send-batch N              batch send size; default 32\n"
      "  --mbps RATE                 target send rate in Mbps (0 unpaced)\n"
      "  --interval-ms MS            minimum send interval\n"
      "  --one-shot                  exit after input and drain\n"
      "  --drain-ms MS               default 1000\n"
      "  --stats-ms MS               periodically print counters\n"
      "  --stats-file FILE           write TSV counter snapshots\n"
      "  --pv                        pv-style throughput per interface\n"
      "  --pv-ms MS                  pv snapshot interval; default 1000\n"
      "  --node-id ID                TSV node label\n"
      "  --verbose\n\n"
      "Signals:\n"
      "  SIGHUP                      reload --cert and --key atomically\n",
      program);
}

static bool app_wants_receive(const options_t *options) {
  return options &&
         (options->output_path != NULL || options->receive_limit != 0);
}

static bool on_record(void *user_data, const qlinq_event_t *event) {
  app_t *app = user_data;
  if (!app || !event || event->stream != app->sub_stream)
    return true;
  if (app->xfer) {
    if (app->xfer_peer_id == 0) {
      app->xfer_peer_id = event->peer_id;
      app_xfer_link(app->xfer, true);
    } else if (event->peer_id != app->xfer_peer_id) {
      return true;
    }
  }

  if (!app->xfer && app->options->receive_limit != 0 &&
      app->received_records >= app->options->receive_limit)
    return true;

  const uint8_t *data = event->record.data;
  size_t size = event->record.size;
  if (app->xfer) {
    if (!app_xfer_receive(app->xfer, data, size)) {
      fprintf(stderr, "qlinq-app: invalid transfer record size=%zu\n", size);
      app->failed = true;
      return false;
    }
    app->transfer_progress_at = app_monotonic_ms();
  } else if (app->output && size != 0 &&
             fwrite(data, 1, size, app->output) != size) {
    fprintf(stderr, "qlinq-app: malformed object or output error\n");
    app->failed = true;
    return false;
  }
  app->received_records++;
  app->received_bytes += size;
  if (!app->xfer && app->options->receive_limit != 0 &&
      app->received_records >= app->options->receive_limit) {
    if (app->output && fflush(app->output) != 0) {
      fprintf(stderr, "qlinq-app: malformed object or output error\n");
      app->failed = true;
      return false;
    }
    if (app->received_at == 0)
      app->received_at = app_monotonic_ms();
  }
  return true;
}

static void app_advance_pub_group(app_t *app) {
  if (!app || !app->pub_group_used)
    return;
  if (app->options->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
      app->options->default_delivery == QLINQ_DELIVERY_RELIABLE) {
    app->pub_group_id++;
    app->pub_group_used = false;
  }
}

static void handle_app_events(app_t *app) {
  const options_t *options = app->options;
  qlinq_event_t event;
  while (qlinq_next_event(app->context, &event)) {
    switch (event.type) {
    case QLINQ_EVENT_PEER_READY: {
      if (options->pv) {
        qlinq_peer_info_t info;
        if (qlinq_endpoint_get_peer(app->endpoint, event.peer_id, &info))
          fprintf(stderr, "qlinq-app: conn=%u cc=%s\n", info.peer_id,
                  info.congestion_control);
      }
      if (options->verbose)
        fprintf(stderr, "qlinq-app: peer connected\n");
      if (app->xfer) {
        if (app->xfer_peer_id != event.peer_id) {
          app->xfer_peer_id = event.peer_id;
          app_xfer_link(app->xfer, true);
        }
      }
      break;
    }
    case QLINQ_EVENT_PEER_REJECTED:
      if (!options->is_server)
        app->failed = true;
      break;
    case QLINQ_EVENT_SUBSCRIBER_JOINED:
    case QLINQ_EVENT_SUBSCRIBER_LEFT:
      app_advance_pub_group(app);
      break;
    case QLINQ_EVENT_PEER_DISCONNECTED:
      app_advance_pub_group(app);
      if (app->xfer && event.peer_id == app->xfer_peer_id) {
        app->subscriptions = 0;
        app->xfer_peer_id = 0;
        app_xfer_link(app->xfer, false);
      }
      if (options->verbose)
        fprintf(stderr,
                "qlinq-app: peer disconnected origin=%s class=%s code=%" PRIu64
                " raw=%" PRId64 " reason=%s\n",
                event.disconnect.remote ? "remote" : "local",
                event.disconnect.application_error
                    ? "application"
                    : (event.disconnect.quic_error ? "transport" : "internal"),
                event.disconnect.error_code, event.disconnect.raw_error,
                event.disconnect.reason && event.disconnect.reason[0]
                    ? event.disconnect.reason
                    : "none");
      break;
    case QLINQ_EVENT_RECORD_EXPIRED:
      if (options->verbose)
        fprintf(stderr, "qlinq-app: record expired before playout\n");
      break;
    case QLINQ_EVENT_RECORD_LOST:
      if (options->verbose)
        fprintf(stderr, "qlinq-app: object recovery failed\n");
      break;
    case QLINQ_EVENT_ERROR:
      if (event.status == QLINQ_STATUS_INVALID) {
        fprintf(stderr, "qlinq-app: malformed object or output error\n");
        app->failed = true;
      }
      break;
    case QLINQ_EVENT_RECORD:
    case QLINQ_EVENT_KEYFRAME_REQUESTED:
    case QLINQ_EVENT_STREAM_WRITABLE:
    case QLINQ_EVENT_ANNOUNCE:
      break;
    }
    qlinq_event_release(&event);
  }
  if (app->pub_stream) {
    qlinq_stream_stats_t stats;
    if (qlinq_stream_get_stats(app->pub_stream, &stats))
      app->subscriptions = stats.subscribers;
  }
}

static void on_log(void *user_data, const qlinq_log_event_t *event) {
  const app_t *app = user_data;
  if (!event || !event->component || !event->message)
    return;
  bool accepted_tls = strcmp(event->component, "tls") == 0 &&
                      strstr(event->message, "accepted=1") != NULL;
  bool explicit_crypto = strcmp(event->component, "crypto") == 0 &&
                         getenv("QLINQ_CRYPTO_BACKEND") != NULL;
  if (event->level >= QLINQ_LOG_WARNING ||
      (app && app->options && app->options->verbose) || accepted_tls ||
      explicit_crypto) {
    fprintf(stderr, "qlinq[%s] %s\n", event->component, event->message);
  }
}

static uint64_t publish_target(const app_t *app, int64_t now) {
  if (app->options->mbps <= 0)
    return UINT64_MAX;
  int64_t elapsed_ms = now > app->started_at ? now - app->started_at : 0;
  double target = (double)elapsed_ms / 1000.0 * (app->options->mbps * 1e6) /
                  (8.0 * app->options->message_size);
  return target >= (double)UINT64_MAX ? UINT64_MAX : (uint64_t)target;
}

static void service_publish(app_t *app, int64_t now) {
  if (!app->input || app->input_eof ||
      app->subscriptions < app->options->required_subscriptions)
    return;

  uint64_t target_records = publish_target(app, now);

  size_t batch = app->options->send_batch ? app->options->send_batch : 32;
  for (size_t i = 0; i < batch; i++) {
    if (app->options->count_limit != 0 &&
        app->sent_records >= app->options->count_limit) {
      app->input_eof = true;
      break;
    }
    if (app->sent_records >= target_records)
      break;
    if (now < app->next_send_at)
      break;

    if (app->pending_size == 0) {
      ssize_t n =
          read(fileno(app->input), app->message, app->options->message_size);
      if (n > 0) {
        app->pending_size = (size_t)n;
      } else if (n == 0) {
        app->input_eof = true;
        break;
      } else {
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
          fprintf(stderr, "qlinq-app: input read failed: %s\n",
                  strerror(errno));
          app->failed = true;
        }
        break;
      }
    }

    uint64_t group_id =
        (app->options->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
         app->options->default_delivery == QLINQ_DELIVERY_RELIABLE)
            ? app->pub_group_id
            : 0;
    qlinq_record_t record = {.group_id = group_id,
                             .sequence = app->sent_records,
                             .data = app->message,
                             .size = app->pending_size,
                             .priority = 1};
    qlinq_send_result_t result = qlinq_stream_send(app->pub_stream, &record);
    if (result == QLINQ_SEND_WOULD_BLOCK)
      break;
    if (result == QLINQ_SEND_NO_SUBSCRIBERS) {
      qlinq_stream_stats_t st = {0};
      if (app->options->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
          app->options->default_delivery == QLINQ_DELIVERY_RELIABLE &&
          qlinq_stream_get_stats(app->pub_stream, &st) && st.subscribers > 0) {
        /* active subscribers filtered this position; advance instead of
         * retrying the same payload at the next frame index */
        app->pub_group_used = true;
        app->pending_size = 0;
        app->sent_records++;
        app->next_send_at = now + app->options->interval_ms;
        continue;
      }
      break;
    }
    if (result == QLINQ_SEND_INVALID || result == QLINQ_SEND_FAILED ||
        result == QLINQ_SEND_PARTIAL) {
      fprintf(stderr, "qlinq-app: publication failed (%d)\n", result);
      app->failed = true;
      break;
    }
    app->pub_group_used = true;
    app->pending_size = 0;
    app->sent_records++;
    app->next_send_at = now + app->options->interval_ms;
  }
}

static void finish_track(app_t *app, int64_t now) {
  if (!app->input_eof || app->pending_size != 0 || app->track_finished)
    return;
  if (app->pub_stream &&
      qlinq_stream_finish(app->pub_stream) != QLINQ_STATUS_OK)
    return;
  app->track_finished = true;
  app->finished_at = now;
}

static void print_stats(app_t *app, int64_t now, bool force) {
  if (!force && (app->options->stats_ms == 0 || now < app->next_stats_at))
    return;
  if (app->options->stats_ms == 0 && !app->stats_output)
    return;
  qlinq_endpoint_stats_t stats = {0};
  if (!qlinq_endpoint_get_stats(app->endpoint, &stats))
    return;
  if (app->stats_output) {
    fprintf(app->stats_output,
            "%" PRId64 "\t%s\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%zu"
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
            "\t%" PRIu64 "\t%" PRIu64 "\t%zu\t%" PRIu64 "\t%zu\t%zu\t%zu\t%zu"
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\n",
            now - app->started_at, app->options->node_id, app->sent_records,
            app->received_records, app->received_bytes, stats.track_ends_sent,
            stats.track_ends_received, stats.recovery_checkpoints_sent,
            stats.recovery_checkpoints_received, stats.active_connections,
            stats.reconnect_attempts, stats.reconnect_succeeded,
            stats.reconnect_failed, stats.repair_requests_sent,
            stats.repair_requests_received, stats.repair_requests_deferred,
            stats.repair_requests_throttled +
                stats.repair_requests_aggregate_throttled,
            stats.recovery_checkpoints_pending,
            stats.recovery_oldest_checkpoint_age_ms, stats.queued_packets,
            stats.queued_bytes, stats.egress_peak_packets,
            stats.egress_peak_bytes, stats.udp_would_block,
            stats.publish_backpressure, stats.publish_errors);
    fflush(app->stats_output);
  } else {
    fprintf(stderr,
            "qlinq-app: tx=%" PRIu64 " rx=%" PRIu64 " bytes=%" PRIu64
            " connections=%zu\n",
            app->sent_records, app->received_records, app->received_bytes,
            stats.active_connections);
  }
  app->next_stats_at = now + app->options->stats_ms;
}

static void format_bytes(double bytes, char *output, size_t capacity) {
  static const char *const units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
  size_t unit = 0;
  while (bytes >= 1024.0 && unit + 1 < sizeof(units) / sizeof(units[0])) {
    bytes /= 1024.0;
    unit++;
  }
  if (unit == 0)
    snprintf(output, capacity, "%.0f %s", bytes, units[unit]);
  else
    snprintf(output, capacity, "%.2f %s", bytes, units[unit]);
}

static void print_pv(app_t *app, int64_t now, bool force) {
  if (!app->options->pv || (!force && now < app->next_pv_at))
    return;
  int64_t interval_ms = now - app->pv_last_at;
  if (interval_ms <= 0)
    interval_ms = 1;
  uint64_t elapsed_seconds =
      now > app->started_at ? (uint64_t)(now - app->started_at) / 1000U : 0;

  for (size_t path = 0; path < QLINQ_MAX_PATHS; path++) {
    qlinq_path_info_t stats;
    if (!qlinq_endpoint_get_path(app->endpoint, path, &stats))
      break;
    pv_path_t *previous = &app->pv_paths[path];
    bool same_path =
        previous->initialized &&
        strcmp(previous->interface_name, stats.interface_name) == 0 &&
        strcmp(previous->local_address, stats.local_address) == 0;
    uint64_t sent_delta = same_path && stats.bytes_sent >= previous->bytes_sent
                              ? stats.bytes_sent - previous->bytes_sent
                              : stats.bytes_sent;
    uint64_t received_delta =
        same_path && stats.bytes_received >= previous->bytes_received
            ? stats.bytes_received - previous->bytes_received
            : stats.bytes_received;
    double sent_rate = (double)sent_delta * 1000.0 / (double)interval_ms;
    double received_rate =
        (double)received_delta * 1000.0 / (double)interval_ms;

    char sent_total[32], received_total[32], sent_per_second[32];
    char received_per_second[32], label[136];
    format_bytes((double)stats.bytes_sent, sent_total, sizeof(sent_total));
    format_bytes((double)stats.bytes_received, received_total,
                 sizeof(received_total));
    format_bytes(sent_rate, sent_per_second, sizeof(sent_per_second));
    format_bytes(received_rate, received_per_second,
                 sizeof(received_per_second));
    if (stats.local_address[0] &&
        strcmp(stats.interface_name, stats.local_address) != 0)
      snprintf(label, sizeof(label), "%s (%s)", stats.interface_name,
               stats.local_address);
    else
      snprintf(label, sizeof(label), "%s", stats.interface_name);
    fprintf(stderr,
            "qlinq-app: pv %s tx %s %" PRIu64 ":%02" PRIu64 ":%02" PRIu64
            " [%s/s] rx %s [%s/s] path=%zu state=%u rtt_ms=%u cwnd=%u "
            "inflight=%u tx_bytes=%" PRIu64 " rx_bytes=%" PRIu64
            " packets_sent=%" PRIu64 " acked=%" PRIu64 " lost=%" PRIu64 "\n",
            label, sent_total, elapsed_seconds / 3600U,
            (elapsed_seconds / 60U) % 60U, elapsed_seconds % 60U,
            sent_per_second, received_total, received_per_second, path,
            (unsigned)stats.state, stats.smoothed_rtt_ms,
            stats.congestion_window_bytes, stats.bytes_in_flight,
            stats.bytes_sent, stats.bytes_received, stats.packets_sent,
            stats.packets_acked, stats.packets_lost);

    memcpy(previous->interface_name, stats.interface_name,
           sizeof(previous->interface_name));
    memcpy(previous->local_address, stats.local_address,
           sizeof(previous->local_address));
    previous->bytes_sent = stats.bytes_sent;
    previous->bytes_received = stats.bytes_received;
    previous->initialized = true;
  }
  qlinq_peer_info_t conn_stats;
  if (app->xfer_peer_id != 0 &&
      qlinq_endpoint_get_peer(app->endpoint, app->xfer_peer_id, &conn_stats)) {
    fprintf(stderr,
            "qlinq-app: pv conn=%u cc=%s jumpstart_applicable=%" PRIu64
            " primary_jumpstart_cwnd=%u quic_packets_sent=%" PRIu64
            " quic_packets_lost=%" PRIu64
            " quic_packets_lost_time_threshold=%" PRIu64
            " quic_packets_late_acked=%" PRIu64 "\n",
            conn_stats.peer_id, conn_stats.congestion_control,
            conn_stats.jumpstart_applicable, conn_stats.primary_jumpstart_cwnd,
            conn_stats.quic_packets_sent, conn_stats.quic_packets_lost,
            conn_stats.quic_packets_lost_time_threshold,
            conn_stats.quic_packets_late_acked);
    fprintf(
        stderr,
        "qlinq-app: pv stream elapsed_ms=%" PRId64 " send_permitted=%" PRIu64
        " sent=%" PRIu64 " data_blocked_frames=%" PRIu64
        " stream_data_blocked_frames=%" PRIu64
        " tracks=%zu track_unsent=%" PRIu64 " track_retained=%" PRIu64
        " track_flow_limited=%zu\n",
        now - app->started_at, conn_stats.quic_send_permitted,
        conn_stats.quic_stream_bytes_sent, conn_stats.quic_data_blocked_frames,
        conn_stats.quic_stream_data_blocked_frames, conn_stats.track_streams,
        conn_stats.track_unsent_bytes, conn_stats.track_retained_bytes,
        conn_stats.track_flow_limited_streams);
  }
  if (app->xfer) {
    app_xfer_status_t status;
    app_xfer_status(app->xfer, &status);
    qlinq_endpoint_stats_t aggregate_stats = {0};
    (void)qlinq_endpoint_get_stats(app->endpoint, &aggregate_stats);
    fprintf(stderr,
            "qlinq-app: pv file source_prepare_ms=%" PRIu64
            " commit_ms=%" PRIu64 " credit_wait_ms=%" PRIu64
            " input_queue_bytes=%zu output_queue_bytes=%zu"
            " stream_egress_bytes=%zu publish_backpressure=%" PRIu64 "\n",
            status.source_prepare_ms, status.commit_ms, status.credit_wait_ms,
            status.input_queue_bytes, status.output_queue_bytes,
            aggregate_stats.stream_egress_bytes,
            aggregate_stats.publish_backpressure);
  }
  app->pv_last_at = now;
  app->next_pv_at = now + app->options->pv_ms;
}

static bool parse_net_mode_leg(const char *value, network_mode_t *out) {
  if (strcmp(value, "p2p") == 0) {
    *out = NETWORK_P2P;
    return true;
  }
  if (strcmp(value, "multicast-fanout") == 0 ||
      strcmp(value, "multicast") == 0) {
    *out = NETWORK_MULTICAST;
    return true;
  }
  return false;
}

static bool parse_peer_list(const char *const *peers, size_t count,
                            char hosts[][256], uint16_t *out_port) {
  uint16_t port = 8888;
  for (size_t i = 0; i < count; i++) {
    uint16_t p = i == 0 ? 8888 : port;
    bool has_port = false;
    if (!cli_parse_endpoint(peers[i], hosts[i], sizeof(hosts[i]), &p,
                            &has_port) ||
        p == 0)
      return false;
    if (i == 0)
      port = p;
    else if (has_port && p != port)
      return false;
  }
  if (out_port)
    *out_port = port;
  return true;
}

static bool resolve_peer_host(const char *host, char *ip_out, size_t ip_cap,
                              char *sni_out, size_t sni_cap) {
  struct in_addr v4;
  struct in6_addr v6;
  if (inet_pton(AF_INET, host, &v4) == 1 ||
      inet_pton(AF_INET6, host, &v6) == 1) {
    if (strlen(host) >= ip_cap)
      return false;
    strcpy(ip_out, host);
    return true;
  }
  struct addrinfo hints = {0};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  struct addrinfo *res = NULL;
  if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
    return false;
  bool ok = false;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    const void *src = NULL;
    if (ai->ai_family == AF_INET)
      src = &((const struct sockaddr_in *)ai->ai_addr)->sin_addr;
    else if (ai->ai_family == AF_INET6)
      src = &((const struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
    if (src && inet_ntop(ai->ai_family, src, ip_out, (socklen_t)ip_cap)) {
      if (sni_out && !sni_out[0] && strlen(host) < sni_cap)
        strcpy(sni_out, host);
      ok = true;
      break;
    }
  }
  freeaddrinfo(res);
  return ok;
}

static bool parse_protocol_name(const char *value, qlinq_protocol_t *out) {
  if (!value || !out)
    return false;
  if (strcmp(value, "qlinq-2") == 0) {
    *out = QLINQ_PROTOCOL_V2;
    return true;
  }
  if (strcmp(value, "moq-lite-07") == 0) {
    *out = QLINQ_PROTOCOL_MOQ_LITE_07;
    return true;
  }
  return false;
}

static bool parse_bridge_leg_opt(bridge_leg_opts_t *leg, const char *suffix,
                                 const char *value, bool is_downstream) {
  uint64_t parsed;
  if (strcmp(suffix, "protocol") == 0) {
    if (!parse_protocol_name(value, &leg->protocol))
      return false;
    leg->protocol_set = true;
  } else if (strcmp(suffix, "moq-path") == 0) {
    leg->moq_path = value;
  } else if (strcmp(suffix, "tls-server-name") == 0) {
    leg->tls_server_name = value;
  } else if (strcmp(suffix, "network-mode") == 0) {
    if (!parse_net_mode_leg(value, &leg->net_mode))
      return false;
    leg->net_mode_set = true;
  } else if (strcmp(suffix, "listen") == 0) {
    if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
      return false;
    leg->listen_port = (uint16_t)parsed;
  } else if (strcmp(suffix, "peer") == 0) {
    if (leg->num_peers >= QLINQ_MAX_PATHS)
      return false;
    leg->peers[leg->num_peers++] = value;
  } else if (strcmp(suffix, "bind") == 0) {
    if (leg->num_binds >= QLINQ_MAX_PATHS)
      return false;
    leg->binds[leg->num_binds++] = value;
  } else if (strcmp(suffix, "group-interface") == 0) {
    leg->group_interface = value;
  } else if (is_downstream && strcmp(suffix, "group") == 0) {
    leg->group = value;
  } else if (is_downstream && strcmp(suffix, "group-port") == 0) {
    if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
      return false;
    leg->group_port = (uint16_t)parsed;
  } else if (strcmp(suffix, "mode") == 0) {
    if (!cli_parse_delivery(value, &leg->delivery))
      return false;
    leg->mode_set = true;
  } else if (strcmp(suffix, "track") == 0) {
    if (!value[0] || strlen(value) >= QLINQ_STREAM_NAME_CAPACITY)
      return false;
    leg->track_name = value;
  } else if (strcmp(suffix, "cert") == 0) {
    leg->cert_file = value;
  } else if (strcmp(suffix, "key") == 0) {
    leg->key_file = value;
  } else if (strcmp(suffix, "ca") == 0) {
    leg->ca_file = value;
  } else if (strcmp(suffix, "auth-token") == 0) {
    leg->auth_token = value;
  } else {
    return false;
  }
  return true;
}

static bool valid_moq_path(const char *path, qlinq_protocol_t protocol,
                           bool listener) {
  if (!path || !path[0])
    return true;
  size_t len = strlen(path);
  return protocol == QLINQ_PROTOCOL_MOQ_LITE_07 && !listener && len < 256 &&
         path[0] == '/' && moq_lite_utf8_valid((const uint8_t *)path, len);
}

/* returns 1 if valid, 0 if invalid (print usage), -1 if error already printed
 */
static int validate_bridge_options(options_t *options) {
  if (options->experimental_cuback ||
      (options->eager_subscribe && options->wait_subscribers_set))
    return 0;

  if (!valid_moq_path(options->moq_path, QLINQ_PROTOCOL_MOQ_LITE_07, false))
    return 0;

  bridge_leg_opts_t *up = &options->legs[LEG_UPSTREAM];
  bridge_leg_opts_t *down = &options->legs[LEG_DOWNSTREAM];
  char peer_hosts[QLINQ_MAX_PATHS][256];

  for (int i = 0; i < 2; i++) {
    bridge_leg_opts_t *leg = &options->legs[i];
    if ((leg->listen_port != 0) == (leg->num_peers != 0))
      return 0;
    if (leg->num_peers != 0 &&
        !parse_peer_list(leg->peers, leg->num_peers, peer_hosts, NULL))
      return 0;
  }

  down->group = down->group ? down->group : options->group;
  down->group_port = down->group_port ? down->group_port : options->group_port;
  down->group_interface =
      down->group_interface ? down->group_interface : options->group_interface;
  if (!down->net_mode_set)
    down->net_mode =
        (down->group || down->group_port != 0 || down->group_interface)
            ? NETWORK_MULTICAST
            : NETWORK_P2P;

  if (up->net_mode == NETWORK_P2P ? (up->group_interface != NULL)
                                  : (up->listen_port != 0))
    return 0;
  if (down->net_mode == NETWORK_P2P
          ? (down->group || down->group_port != 0 || down->group_interface)
          : (down->listen_port == 0 || !down->group || down->group_port == 0 ||
             !down->group_interface))
    return 0;

  for (int i = 0; i < 2; i++) {
    bridge_leg_opts_t *leg = &options->legs[i];
    if (!leg->protocol_set)
      leg->protocol = options->protocol;
    if (!leg->mode_set)
      leg->delivery =
          leg->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 && !options->mode_set
              ? QLINQ_DELIVERY_RELIABLE
              : options->default_delivery;
    if (leg->net_mode == NETWORK_MULTICAST &&
        (leg->delivery == QLINQ_DELIVERY_RELIABLE ||
         leg->protocol == QLINQ_PROTOCOL_MOQ_LITE_07))
      return 0;
    if (!valid_moq_path(leg->moq_path, leg->protocol, leg->listen_port != 0))
      return 0;
    if (leg->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
        (options->repair_mode != QLINQ_REPAIR_AUTO ||
         (leg->delivery != QLINQ_DELIVERY_RELIABLE &&
          leg->delivery != QLINQ_DELIVERY_DATAGRAM)))
      return 0;
  }

  if (options->vultitap_export &&
      (up->protocol != QLINQ_PROTOCOL_V2 ||
       down->protocol != QLINQ_PROTOCOL_MOQ_LITE_07 ||
       down->delivery != QLINQ_DELIVERY_RELIABLE))
    return 0;
  if (options->vultitap_audio_track) {
    const char *video =
        down->track_name ? down->track_name : options->track_name;
    const char *audio = options->vultitap_audio_track;
    moq_lite_bytes_t video_broadcast, audio_broadcast;
    if ((options->vultitap_export != APP_VULTITAP_H264 &&
         options->vultitap_export != APP_VULTITAP_HEVC) ||
        !moq_lite_split_stream_name(video, &video_broadcast, NULL) ||
        !moq_lite_split_stream_name(audio, &audio_broadcast, NULL) ||
        video_broadcast.len != audio_broadcast.len ||
        memcmp(video_broadcast.data, audio_broadcast.data,
               video_broadcast.len) ||
        !strcmp(video, audio)) {
      fputs("qlinq-app: --vultitap-audio-track requires a video export and "
            "distinct tracks in the same broadcast\n",
            stderr);
      return -1;
    }
  }
  if (up->auth_token_file &&
      (up->auth_token || up->protocol != QLINQ_PROTOCOL_V2))
    return 0;

  uint64_t limit =
      options->count_limit != 0 ? options->count_limit : options->receive_limit;
  if (options->one_shot && limit == 0 &&
      up->delivery != QLINQ_DELIVERY_RATELESS &&
      !(up->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
        up->delivery == QLINQ_DELIVERY_RELIABLE))
    return 0;

  bool bad_tls = (options->cert_file == NULL) != (options->key_file == NULL);
  for (int i = 0; i < 2 && !bad_tls; i++) {
    const bridge_leg_opts_t *leg = &options->legs[i];
    const char *cert = leg->cert_file ? leg->cert_file : options->cert_file;
    bool insecure = options->allow_insecure || leg->allow_insecure;
    bool need_client_cert = leg->protocol != QLINQ_PROTOCOL_MOQ_LITE_07;
    if ((leg->cert_file == NULL) != (leg->key_file == NULL) ||
        ((leg->listen_port != 0 || (need_client_cert && !insecure)) && !cert))
      bad_tls = true;
  }
  if (bad_tls) {
    fprintf(stderr,
            "qlinq-app: a TLS identity is required; use both --cert and "
            "--key (insecure clients may omit both)\n");
    return -1;
  }

  for (int i = 0; i < 2; i++) {
    const bridge_leg_opts_t *leg = &options->legs[i];
    const char *auth =
        leg->auth_token ? leg->auth_token : (const char *)options->auth_token;
    if (leg->protocol == QLINQ_PROTOCOL_MOQ_LITE_07) {
      if (auth && strlen(auth) > 65532U)
        return 0;
    } else if (!leg->auth_token_file &&
               (!auth || !auth[0] || strlen(auth) > UINT16_MAX)) {
      return 0;
    }
  }
  return 1;
}

static bool parse_options(int argc, char **argv, options_t *options) {
  *options = (options_t){.default_delivery = QLINQ_DELIVERY_RATELESS,
                         .track_name = "qlinq-app/data",
                         .drain_ms = 1000,
                         .pv_ms = APP_PV_INTERVAL_MS,
                         .transfer_timeout_ms = 60000,
                         .node_id = "qlinq-app",
                         .message_size = 1200,
                         .send_batch = 32,
                         .congestion_control = QLINQ_CC_CUBIC,
                         .initial_cwnd_packets = 4096,
                         .mbps = 0.0,
                         .repair_mode = QLINQ_REPAIR_AUTO,
                         .verify_peer = true};
  options->auth_token = (const uint8_t *)getenv("QLINQ_AUTH_TOKEN");
  uint64_t parsed;
  bool raw_options = false, transfer_timeout_set = false;
  bool track_set = false, bridge_only = false, bridge_incompatible = false;
  bool message_size_set = false;

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (strcmp(arg, "--help") == 0) {
      options->help = true;
      return true;
    }
    if (strcmp(arg, "--insecure-no-verify") == 0) {
      options->verify_peer = false;
      options->allow_insecure = true;
      continue;
    }
    if (strcmp(arg, "--upstream-insecure-no-verify") == 0) {
      options->legs[LEG_UPSTREAM].allow_insecure = true;
      bridge_only = true;
      continue;
    }
    if (strcmp(arg, "--downstream-insecure-no-verify") == 0) {
      options->legs[LEG_DOWNSTREAM].allow_insecure = true;
      bridge_only = true;
      continue;
    }
    if (strcmp(arg, "--eager-subscribe") == 0) {
      options->eager_subscribe = true;
      bridge_only = true;
      continue;
    }
    if (strcmp(arg, "--unordered") == 0) {
      options->unordered = true;
      bridge_only = true;
      continue;
    }
    if (strcmp(arg, "--flexicast") == 0) {
      options->enable_flexicast = true;
      continue;
    }
    if (strcmp(arg, "--transfer") == 0) {
      options->transfer = true;
      bridge_incompatible = true;
      continue;
    }
    if (strcmp(arg, "--streaming-source-hash") == 0) {
      options->streaming_source_hash = true;
      bridge_incompatible = true;
      continue;
    }
    if (strcmp(arg, "--one-shot") == 0) {
      options->one_shot = true;
      continue;
    }
    if (strcmp(arg, "--pv") == 0) {
      options->pv = true;
      bridge_incompatible = true;
      continue;
    }
    if (strcmp(arg, "--verbose") == 0) {
      options->verbose = true;
      continue;
    }
    if (strcmp(arg, "--multihome") == 0) {
      options->multihome = true;
      continue;
    }
    if (++i >= argc)
      goto invalid;
    const char *value = argv[i];
    if (strcmp(arg, "--message-size") == 0 || strcmp(arg, "--count") == 0 ||
        strcmp(arg, "--receive-count") == 0 ||
        strcmp(arg, "--wait-subscribers") == 0 ||
        strcmp(arg, "--repair-mode") == 0 ||
        strcmp(arg, "--max-repair-requests") == 0 ||
        strcmp(arg, "--max-aggregate-repairs") == 0 ||
        strcmp(arg, "--send-batch") == 0 || strcmp(arg, "--batch") == 0 ||
        strcmp(arg, "--mbps") == 0)
      raw_options = true;
    if (strcmp(arg, "--input") == 0 || strcmp(arg, "--output") == 0 ||
        strcmp(arg, "--transfer-timeout-ms") == 0 ||
        strcmp(arg, "--listen") == 0 || strcmp(arg, "--peer") == 0 ||
        strcmp(arg, "--message-size") == 0 ||
        strcmp(arg, "--send-batch") == 0 || strcmp(arg, "--batch") == 0 ||
        strcmp(arg, "--mbps") == 0 || strcmp(arg, "--interval-ms") == 0 ||
        strcmp(arg, "--pv-ms") == 0 || strcmp(arg, "--loss") == 0 ||
        strcmp(arg, "--group-startup-rate") == 0 ||
        strcmp(arg, "--group-min-rate") == 0 ||
        strcmp(arg, "--group-max-rate") == 0 ||
        strcmp(arg, "--group-aggregate-rate") == 0 ||
        strcmp(arg, "--group-feedback-timeout-ms") == 0 ||
        strcmp(arg, "--group-missed-feedback-windows") == 0 ||
        strcmp(arg, "--group-slow-min-rate") == 0 ||
        strcmp(arg, "--group-slow-ratio-percent") == 0 ||
        strcmp(arg, "--group-slow-sustain-ms") == 0)
      bridge_incompatible = true;
    if (strncmp(arg, "--upstream-", 11) == 0 ||
        strncmp(arg, "--downstream-", 13) == 0)
      bridge_only = true;

    if (strcmp(arg, "--network-mode") == 0) {
      if (strcmp(value, "bridge") == 0)
        options->network_mode = NETWORK_BRIDGE;
      else if (!parse_net_mode_leg(value, &options->network_mode))
        goto invalid;
    } else if (strcmp(arg, "--group") == 0) {
      options->group = value;
    } else if (strcmp(arg, "--group-interface") == 0) {
      options->group_interface = value;
    } else if (strcmp(arg, "--group-port") == 0) {
      if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->group_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--vultitap-export") == 0) {
      bridge_only = true;
      if (!strcmp(value, "h264"))
        options->vultitap_export = APP_VULTITAP_H264;
      else if (!strcmp(value, "hevc"))
        options->vultitap_export = APP_VULTITAP_HEVC;
      else if (!strcmp(value, "opus"))
        options->vultitap_export = APP_VULTITAP_OPUS;
      else
        goto invalid;
    } else if (strcmp(arg, "--vultitap-audio-track") == 0) {
      bridge_only = true;
      if (!value[0] || strlen(value) >= QLINQ_STREAM_NAME_CAPACITY)
        goto invalid;
      options->vultitap_audio_track = value;
    } else if (strcmp(arg, "--upstream-auth-token-file") == 0) {
      options->legs[LEG_UPSTREAM].auth_token_file = value;
    } else if (strncmp(arg, "--upstream-", 11) == 0) {
      if (!parse_bridge_leg_opt(&options->legs[LEG_UPSTREAM], arg + 11, value,
                                false))
        goto invalid;
    } else if (strncmp(arg, "--downstream-", 13) == 0) {
      if (!parse_bridge_leg_opt(&options->legs[LEG_DOWNSTREAM], arg + 13, value,
                                true))
        goto invalid;
    } else if (strcmp(arg, "--transfer-timeout-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->transfer_timeout_ms = (uint32_t)parsed;
      transfer_timeout_set = true;
    } else if (strcmp(arg, "--listen") == 0) {
      if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->listen_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--peer") == 0) {
      if (options->num_peer_args < QLINQ_MAX_PATHS) {
        options->peer_args[options->num_peer_args++] = value;
      }
      options->peer_arg = options->peer_args[0];
    } else if (strcmp(arg, "--bind") == 0) {
      if (options->num_bind_hosts < QLINQ_MAX_PATHS) {
        options->bind_hosts[options->num_bind_hosts++] = value;
      }
      options->bind_host = options->bind_hosts[0];
    } else if (strcmp(arg, "--stripes") == 0) {
      if (!cli_parse_u64(value, QLINQ_MAX_PATHS, &parsed) || parsed == 0)
        goto invalid;
      options->stripes = (size_t)parsed;
    } else if (strcmp(arg, "--cc") == 0) {
      options->experimental_cuback = false;
      if (strcmp(value, "cubic") == 0)
        options->congestion_control = QLINQ_CC_CUBIC;
      else if (strcmp(value, "cuback") == 0) {
        options->congestion_control = QLINQ_CC_DEFAULT;
        options->experimental_cuback = true;
      } else if (strcmp(value, "bbr") == 0)
        options->congestion_control = QLINQ_CC_BBR;
      else
        goto invalid;
    } else if (strcmp(arg, "--flexicast-group") == 0) {
      options->flexicast_group = value;
      options->enable_flexicast = true;
    } else if (strcmp(arg, "--flexicast-port") == 0) {
      if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->flexicast_port = (uint16_t)parsed;
      options->enable_flexicast = true;
    } else if (strcmp(arg, "--flexicast-interface") == 0) {
      options->flexicast_interface = value;
      options->enable_flexicast = true;
    } else if (strcmp(arg, "--group-startup-rate") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_STARTUP_RATE;
      options->group_policy.startup_rate_bytes_per_second = parsed;
    } else if (strcmp(arg, "--group-min-rate") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_MIN_RATE;
      options->group_policy.minimum_rate_bytes_per_second = parsed;
    } else if (strcmp(arg, "--group-max-rate") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_MAX_RATE;
      options->group_policy.maximum_rate_bytes_per_second = parsed;
    } else if (strcmp(arg, "--group-aggregate-rate") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &parsed))
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_AGGREGATE_RATE;
      options->group_policy.aggregate_rate_bytes_per_second = parsed;
    } else if (strcmp(arg, "--group-feedback-timeout-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_FEEDBACK_TIMEOUT;
      options->group_policy.feedback_timeout_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--group-missed-feedback-windows") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed))
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS;
      options->group_policy.missed_feedback_windows = (uint32_t)parsed;
    } else if (strcmp(arg, "--group-slow-min-rate") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &parsed))
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_SLOW_MEMBER_MIN_RATE;
      options->group_policy.slow_member_min_rate_bytes_per_second = parsed;
    } else if (strcmp(arg, "--group-slow-ratio-percent") == 0) {
      if (!cli_parse_u64(value, 99, &parsed))
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_SLOW_MEMBER_RATIO;
      options->group_policy.slow_member_ratio_percent = (uint8_t)parsed;
    } else if (strcmp(arg, "--group-slow-sustain-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->group_policy.present |= QLINQ_GROUP_SLOW_MEMBER_SUSTAIN;
      options->group_policy.slow_member_sustain_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--initial-cwnd") == 0) {
      if (!cli_parse_u64(value, 65535, &parsed) || parsed == 0)
        goto invalid;
      options->initial_cwnd_packets = (uint32_t)parsed;
    } else if (strcmp(arg, "--udp-payload") == 0) {
      if (!cli_parse_u64(value, 1500, &parsed) || parsed < 1200)
        goto invalid;
      options->max_udp_payload_size = (size_t)parsed;
    } else if (strcmp(arg, "--jumpstart") == 0 ||
               strcmp(arg, "--quickstart") == 0) {
      if (!cli_parse_u64(value, 65535, &parsed))
        goto invalid;
      options->jumpstart_packets = (uint32_t)parsed;
      options->jumpstart_set = true;
    } else if (strcmp(arg, "--cert") == 0) {
      options->cert_file = value;
    } else if (strcmp(arg, "--key") == 0) {
      options->key_file = value;
    } else if (strcmp(arg, "--tls-group-policy") == 0) {
      if (!qlinq_tls_group_policy_parse(value, &options->tls_group_policy))
        goto invalid;
    } else if (strcmp(arg, "--ca") == 0) {
      options->ca_file = value;
    } else if (strcmp(arg, "--auth-token") == 0) {
      options->auth_token = (const uint8_t *)value;
    } else if (strcmp(arg, "--idle-timeout-ms") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &options->idle_timeout_ms) ||
          options->idle_timeout_ms == 0)
        goto invalid;
    } else if (strcmp(arg, "--path-probe-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed))
        goto invalid;
      options->path_probe_interval_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--max-connections") == 0) {
      if (!cli_parse_u64(value, QLINQ_MAX_CONNECTIONS, &parsed) || parsed == 0)
        goto invalid;
      options->max_connections = (size_t)parsed;
    } else if (strcmp(arg, "--max-repair-requests") == 0) {
      if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->max_repair_requests = (size_t)parsed;
    } else if (strcmp(arg, "--max-aggregate-repairs") == 0) {
      if (!cli_parse_u64(value, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->max_aggregate_repairs = (size_t)parsed;
    } else if (strcmp(arg, "--loss") == 0) {
      if (!cli_parse_u64(value, 100, &parsed))
        goto invalid;
      options->simulated_loss = (uint8_t)parsed;
    } else if (strcmp(arg, "--track") == 0) {
      track_set = true;
      if (strlen(value) >= sizeof(options->track_name))
        goto invalid;
      strcpy(options->track_name, value);
    } else if (strcmp(arg, "--protocol") == 0) {
      if (!parse_protocol_name(value, &options->protocol))
        goto invalid;
      options->protocol_set = true;
    } else if (strcmp(arg, "--moq-path") == 0) {
      options->moq_path = value;
    } else if (strcmp(arg, "--tls-server-name") == 0) {
      options->tls_server_name = value;
    } else if (strcmp(arg, "--mode") == 0) {
      options->mode_set = true;
      if (!cli_parse_delivery(value, &options->default_delivery))
        goto invalid;
    } else if (strcmp(arg, "--repair-mode") == 0) {
      if (strcmp(value, "auto") == 0)
        options->repair_mode = QLINQ_REPAIR_AUTO;
      else if (strcmp(value, "indexed") == 0)
        options->repair_mode = QLINQ_REPAIR_INDEXED;
      else if (strcmp(value, "rateless") == 0)
        options->repair_mode = QLINQ_REPAIR_RATELESS;
      else
        goto invalid;
    } else if (strcmp(arg, "--input") == 0) {
      options->input_path = value;
    } else if (strcmp(arg, "--output") == 0) {
      options->output_path = value;
    } else if (strcmp(arg, "--message-size") == 0) {
      if (!cli_parse_u64(value, QLINQ_MAX_FEC_OBJECT_BYTES, &parsed) ||
          parsed == 0)
        goto invalid;
      options->message_size = (size_t)parsed;
      message_size_set = true;
    } else if (strcmp(arg, "--count") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &options->count_limit))
        goto invalid;
    } else if (strcmp(arg, "--receive-count") == 0) {
      if (!cli_parse_u64(value, UINT64_MAX, &options->receive_limit) ||
          options->receive_limit == 0)
        goto invalid;
    } else if (strcmp(arg, "--wait-subscribers") == 0) {
      if (!cli_parse_u64(value, SIZE_MAX, &parsed))
        goto invalid;
      options->required_subscriptions = (size_t)parsed;
      options->wait_subscribers_set = true;
    } else if (strcmp(arg, "--interval-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed))
        goto invalid;
      options->interval_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--drain-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed))
        goto invalid;
      options->drain_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--stats-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed))
        goto invalid;
      options->stats_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--pv-ms") == 0) {
      if (!cli_parse_u64(value, UINT32_MAX, &parsed) || parsed == 0)
        goto invalid;
      options->pv_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--stats-file") == 0) {
      options->stats_path = value;
    } else if (strcmp(arg, "--node-id") == 0) {
      if (!value[0] || strchr(value, '\t') || strchr(value, '\n'))
        goto invalid;
      options->node_id = value;
    } else if (strcmp(arg, "--send-batch") == 0 ||
               strcmp(arg, "--batch") == 0) {
      if (!cli_parse_u64(value, 4096, &parsed) || parsed == 0)
        goto invalid;
      options->send_batch = (size_t)parsed;
    } else if (strcmp(arg, "--mbps") == 0) {
      char *end = NULL;
      options->mbps = strtod(value, &end);
      if (end == value || *end != '\0' || options->mbps < 0)
        goto invalid;
    } else {
      goto invalid;
    }
  }

  if (options->group_policy.present != 0) {
    if (options->network_mode != NETWORK_BRIDGE &&
        options->network_mode != NETWORK_MULTICAST &&
        !options->enable_flexicast) {
      fprintf(stderr, "qlinq-app: --group-* options require --flexicast or "
                      "multicast mode\n");
      goto invalid;
    }
    qlinq_effective_group_policy_t effective_group;
    char policy_error[128];
    if (!qlinq_group_policy_resolve(&options->group_policy, NULL,
                                    &effective_group, policy_error,
                                    sizeof(policy_error))) {
      fprintf(stderr, "qlinq-app: %s\n", policy_error);
      goto invalid;
    }
  }
  if (options->network_mode == NETWORK_BRIDGE) {
    if (bridge_incompatible)
      goto invalid;
    int valid = validate_bridge_options(options);
    if (valid < 0)
      return false;
    if (valid == 0)
      goto invalid;
    return true;
  }
  if (bridge_only)
    goto invalid;
  if (options->network_mode == NETWORK_P2P) {
    if (options->group || options->group_port != 0 || options->group_interface)
      goto invalid;
  } else {
    if (options->transfer ||
        options->default_delivery == QLINQ_DELIVERY_RELIABLE)
      goto invalid;
    if (options->listen_port != 0) {
      if (!options->input_path || !options->group || options->group_port == 0 ||
          !options->group_interface)
        goto invalid;
    } else if (options->input_path || options->group ||
               options->group_port != 0) {
      goto invalid;
    }
  }

  if (!valid_moq_path(options->moq_path, options->protocol,
                      options->listen_port != 0))
    goto invalid;
  if (options->protocol == QLINQ_PROTOCOL_MOQ_LITE_07) {
    if (!options->mode_set)
      options->default_delivery = QLINQ_DELIVERY_RELIABLE;
    if (!moq_lite_split_stream_name(options->track_name, NULL, NULL) ||
        options->enable_flexicast || options->network_mode != NETWORK_P2P ||
        options->repair_mode != QLINQ_REPAIR_AUTO ||
        (options->default_delivery != QLINQ_DELIVERY_RELIABLE &&
         options->default_delivery != QLINQ_DELIVERY_DATAGRAM))
      goto invalid;
    if (options->default_delivery == QLINQ_DELIVERY_DATAGRAM &&
        !message_size_set)
      options->message_size = 1181;
  }
  if ((options->cert_file == NULL) != (options->key_file == NULL) ||
      ((options->listen_port != 0 ||
        (options->protocol != QLINQ_PROTOCOL_MOQ_LITE_07 &&
         options->verify_peer)) &&
       options->cert_file == NULL)) {
    fprintf(stderr,
            "qlinq-app: a TLS identity is required; use both --cert and "
            "--key (insecure clients may omit both)\n");
    return false;
  }
  bool need_auth = options->protocol != QLINQ_PROTOCOL_MOQ_LITE_07;
  if ((options->listen_port == 0) == (options->peer_arg == NULL) ||
      (!options->input_path && !options->output_path) ||
      (options->one_shot && !options->input_path) ||
      (need_auth && (!options->auth_token || !options->auth_token[0])))
    goto invalid;
  if (options->streaming_source_hash &&
      (!options->transfer || !options->input_path))
    goto invalid;
  if (options->transfer) {
    if ((options->input_path != NULL) == (options->output_path != NULL) ||
        strcmp(options->input_path ? options->input_path : options->output_path,
               "-") == 0 ||
        raw_options || options->max_connections > 1 ||
        options->track_name[0] == '\0' ||
        (options->mode_set &&
         options->default_delivery != QLINQ_DELIVERY_RELIABLE &&
         options->default_delivery != QLINQ_DELIVERY_FIXEDRATE &&
         options->default_delivery != QLINQ_DELIVERY_RATELESS)) {
      fprintf(stderr,
              "qlinq-app: --transfer requires one regular input or output "
              "file, valid mode (reliable, fixedrate, rateless), and one peer; "
              "raw record options are incompatible\n");
      return false;
    }
    if (!track_set)
      strcpy(options->track_name, "qlinq-app/xfer-v1");
    if (!options->mode_set)
      options->default_delivery = QLINQ_DELIVERY_RELIABLE;
    options->max_connections = 1;
  } else if (transfer_timeout_set) {
    goto invalid;
  }
  options->auth_token_len =
      options->auth_token ? strlen((const char *)options->auth_token) : 0;
  if (options->auth_token_len > UINT16_MAX ||
      (options->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
       options->auth_token_len > MOQ_LITE_MAX_AUTH_TOKEN_BYTES) ||
      ((options->default_delivery == QLINQ_DELIVERY_FIXEDRATE ||
        options->default_delivery == QLINQ_DELIVERY_RATELESS) &&
       options->message_size > QLINQ_MAX_FEC_RECORD_BYTES))
    goto invalid;
  options->is_server = options->listen_port != 0;
  if (options->input_path && options->required_subscriptions == 0)
    options->required_subscriptions = 1;

  return true;

invalid:
  fprintf(stderr, "qlinq-app: invalid command line\n");
  show_help(stderr, argv[0]);
  return false;
}

/* service transfer worker queue and completion handshake */
static bool service_transfer(app_t *app, int64_t now) {
  const options_t *options = app->options;
  app->transfer_batch_ready = false;
  if (now >= app->transfer_notify_at) {
    app_xfer_progress(app->xfer);
    uint32_t interval = options->transfer_timeout_ms / 3;
    if (interval == 0)
      interval = 1;
    if (interval > 1000)
      interval = 1000;
    app->transfer_notify_at = now + interval;
  }
  unsigned published = 0;
  for (; app->subscriptions != 0 && published < 64; published++) {
    if (app->transfer_flush_pending) {
      if (qlinq_endpoint_flush(app->endpoint) != QLINQ_STATUS_OK)
        break;
      app->transfer_flush_pending = false;
    }
    const void *data;
    size_t size;
    bool is_data;
    if (!app_xfer_peek(app->xfer, &data, &size, &is_data) ||
        (is_data && now < app->next_send_at))
      break;
    uint64_t group_id = (options->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
                         options->default_delivery == QLINQ_DELIVERY_RELIABLE)
                            ? app->pub_group_id
                            : 0;
    qlinq_record_t record = {.group_id = group_id,
                             .sequence = app->sent_records,
                             .data = data,
                             .size = size,
                             .priority = 1};
    qlinq_send_result_t result = qlinq_stream_send(app->pub_stream, &record);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_NO_SUBSCRIBERS)
      break;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_BUFFERED) {
      fprintf(stderr, "qlinq-app: transfer publication failed (%d)\n", result);
      app->failed = true;
      return false;
    }
    app->pub_group_used = true;
    app_xfer_consume(app->xfer);
    app->sent_records++;
    app->transfer_progress_at = now;
    if (is_data)
      app->next_send_at = now + options->interval_ms;
    else
      app->transfer_flush_pending =
          qlinq_endpoint_flush(app->endpoint) != QLINQ_STATUS_OK;
  }
  app->transfer_batch_ready = published == 64;
  app_xfer_status_t status;
  app_xfer_status(app->xfer, &status);
  qlinq_endpoint_stats_t stats = {0};
  (void)qlinq_endpoint_get_stats(app->endpoint, &stats);
  if (status.failed) {
    /* allow time for diagnostic egress to drain */
    if (app->transfer_failure_at == 0)
      app->transfer_failure_at = now;
    if ((!status.output_pending && stats.stream_egress_bytes == 0) ||
        app->xfer_peer_id == 0 ||
        now - app->transfer_failure_at >= options->drain_ms) {
      fprintf(stderr, "qlinq-app: transfer failed: %s\n", status.error);
      app->failed = true;
    }
    return false;
  }
  if (status.done &&
      (!status.output_pending && stats.stream_egress_bytes == 0)) {
    (void)qlinq_endpoint_flush(app->endpoint);
    if (app->transfer_done_at == 0)
      app->transfer_done_at = now;
    if (!options->input_path || app->xfer_peer_id == 0 ||
        now - app->transfer_done_at >= 100) {
      fprintf(stderr, "qlinq-app: transfer committed\n");
      return true;
    }
  } else if (status.done && app->xfer_peer_id == 0) {
    (void)qlinq_endpoint_flush(app->endpoint);
    fprintf(stderr, "qlinq-app: transfer committed\n");
    return true;
  }
  if (status.disk_bytes != app->transfer_disk_bytes) {
    app->transfer_disk_bytes = status.disk_bytes;
    app->transfer_progress_at = now;
  }
  if (now - app->transfer_progress_at >= options->transfer_timeout_ms) {
    fprintf(stderr, "qlinq-app: transfer timed out without progress\n");
    app->failed = true;
  }
  return false;
}

static void service_app(app_t *app) {
  const options_t *options = app->options;
  app->started_at = app_monotonic_ms();
  app->transfer_progress_at = app->started_at;
  app->next_stats_at = app->started_at + options->stats_ms;
  app->pv_last_at = app->started_at;
  app->next_pv_at = app->started_at + options->pv_ms;
  while (!app_signal_stopping() && !app->failed) {
    int64_t now = app_monotonic_ms();
#ifdef SIGHUP
    if (app_signal_consume_reload()) {
      if (!options->cert_file) {
        fprintf(stderr, "qlinq-app: TLS credential reload skipped; no identity "
                        "configured\n");
      } else if (qlinq_endpoint_reload_credentials(
                     app->endpoint, options->cert_file, options->key_file) !=
                 QLINQ_STATUS_OK) {
        fprintf(stderr, "qlinq-app: TLS credential reload failed\n");
      } else {
        fprintf(stderr, "qlinq-app: TLS credentials reloaded\n");
      }
    }
#endif
    handle_app_events(app);
    if (app->failed)
      break;
    if (app->xfer) {
      app_xfer_drain(app->xfer);
      if (service_transfer(app, now))
        break;
    } else {
      service_publish(app, now);
      finish_track(app, now);
    }
    print_stats(app, now, false);
    print_pv(app, now, false);

    bool send_done =
        !options->one_shot ||
        (app->track_finished && now - app->finished_at >= options->drain_ms);
    bool receive_done =
        options->receive_limit == 0 ||
        (app->received_at != 0 && now - app->received_at >= options->drain_ms);
    if (!app->xfer && (options->one_shot || options->receive_limit != 0) &&
        send_done && receive_done)
      break;

    int timeout = 10;
    if (app->transfer_batch_ready)
      timeout = 0;

    int xfer_fd = app->xfer ? app_xfer_get_fd(app->xfer) : -1;
    if (!app->xfer && app->input && !app->input_eof && app->pending_size == 0 &&
        app->subscriptions >= options->required_subscriptions &&
        app_monotonic_ms() >= app->next_send_at &&
        app->sent_records < publish_target(app, app_monotonic_ms()))
      xfer_fd = fileno(app->input);
    qlinq_status_t st =
        qlinq_service_fd(app->context, timeout, xfer_fd, POLLIN, NULL);
    if (st < QLINQ_STATUS_OK && st != QLINQ_STATUS_AGAIN) {
      app->failed = true;
      break;
    }
  }
  if (app->xfer) {
    app_xfer_status_t status;
    app_xfer_status(app->xfer, &status);
    if (!status.done || status.failed)
      app->failed = true;
  }
  int64_t shutdown_started = app_monotonic_ms();
  (void)qlinq_endpoint_shutdown(app->endpoint, !app_signal_stopping()
                                                   ? "application complete"
                                                   : "signal shutdown");
  while (!qlinq_endpoint_is_drained(app->endpoint) &&
         app_monotonic_ms() - shutdown_started < options->drain_ms) {
    (void)qlinq_service(app->context, 1);
    handle_app_events(app);
  }
  int64_t stopped_at = app_monotonic_ms();
  print_stats(app, stopped_at, true);
  print_pv(app, stopped_at, true);
}

static void populate_binds(const char **out, size_t *out_count,
                           const char *const *preferred, size_t preferred_count,
                           const options_t *options, const char *default_bind) {
  size_t stripes = options->stripes ? options->stripes : 1;
  const char *const *binds =
      preferred_count > 0 ? preferred : options->bind_hosts;
  size_t num_binds =
      preferred_count > 0 ? preferred_count : options->num_bind_hosts;
  if (num_binds > 0) {
    for (size_t i = 0; i < num_binds && i < QLINQ_MAX_PATHS; i++)
      out[i] = binds[i];
    *out_count = num_binds;
    if (num_binds == 1 && stripes > 1) {
      for (size_t i = 1; i < stripes && i < QLINQ_MAX_PATHS; i++)
        out[i] = binds[0];
      *out_count = stripes;
    }
  } else {
    for (size_t i = 0; i < stripes && i < QLINQ_MAX_PATHS; i++)
      out[i] = default_bind;
    *out_count = stripes;
  }
}

static void populate_limits(qlinq_limits_t *limits, const options_t *options,
                            bool include_max_connections) {
  limits->max_stream_egress_bytes = 128 * 1024 * 1024;
  limits->max_total_stream_egress_bytes = 256 * 1024 * 1024;
  limits->max_egress_packets_per_socket = 8192;
  limits->max_egress_bytes_per_socket = 16 * 1024 * 1024;
  limits->max_recovery_cache_bytes = 64 * 1024 * 1024;
  if (include_max_connections)
    limits->max_connections = options->max_connections;
  limits->max_repair_requests_per_second =
      options->max_repair_requests ? options->max_repair_requests : 16384;
  limits->max_aggregate_repair_requests_per_second =
      options->max_aggregate_repairs ? options->max_aggregate_repairs : 32768;
  limits->max_aggregate_nack_requests_per_second = 32768;
  limits->max_udp_payload_bytes = options->max_udp_payload_size;
}

static FILE *open_destination(const char *path, bool *created) {
  *created = false;
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0666);
  if (fd >= 0) {
    *created = true;
  } else if (errno == EEXIST) {
    fd = open(path, O_WRONLY, 0666);
  }
  if (fd < 0)
    return NULL;
  FILE *file = fdopen(fd, "wb");
  if (!file) {
    int saved_errno = errno;
    close(fd);
    if (*created)
      unlink(path);
    *created = false;
    errno = saved_errno;
  }
  return file;
}

static int run_app(const options_t *options) {
  app_t app = {.options = options};
  bool created[3] = {false, false, false};
  if (options->input_path && !options->transfer) {
    app.input = strcmp(options->input_path, "-") == 0
                    ? stdin
                    : fopen(options->input_path, "rb");
    if (!app.input) {
      fprintf(stderr, "qlinq-app: unable to open input: %s\n", strerror(errno));
      app.failed = true;
      goto cleanup;
    }
  }
  if (options->output_path && !options->transfer) {
    app.output = strcmp(options->output_path, "-") == 0
                     ? stdout
                     : open_destination(options->output_path, &created[1]);
    if (!app.output) {
      fprintf(stderr, "qlinq-app: unable to open output: %s\n",
              strerror(errno));
      app.failed = true;
      goto cleanup;
    }
  }
  if (options->stats_path) {
    app.stats_output = open_destination(options->stats_path, &created[2]);
    if (!app.stats_output) {
      fprintf(stderr, "qlinq-app: unable to open stats: %s\n", strerror(errno));
      app.failed = true;
      goto cleanup;
    }
  }

  /* open destinations without truncation, then compare the opened identities;
   * this also catches redirected standard streams and hard links */
  struct stat identities[3];
  bool present[3] = {false, false, false};
  FILE *files[3] = {app.input, app.output, app.stats_output};
  const char *paths[3] = {options->input_path, options->output_path,
                          options->stats_path};
  for (size_t i = 0; i < 3; i++) {
    if (files[i]) {
      if (fstat(fileno(files[i]), &identities[i]) != 0) {
        fprintf(stderr, "qlinq-app: inspect file failed: %s\n",
                strerror(errno));
        app.failed = true;
        goto cleanup;
      }
      present[i] = true;
    } else if (options->transfer && paths[i] && strcmp(paths[i], "-") != 0) {
      if (stat(paths[i], &identities[i]) == 0)
        present[i] = true;
      else if (errno != ENOENT) {
        fprintf(stderr, "qlinq-app: inspect transfer path failed: %s\n",
                strerror(errno));
        app.failed = true;
        goto cleanup;
      }
    }
    for (size_t j = 0; j < i; j++) {
      if (present[i] && present[j] &&
          (S_ISREG(identities[i].st_mode) || S_ISREG(identities[j].st_mode)) &&
          identities[i].st_dev == identities[j].st_dev &&
          identities[i].st_ino == identities[j].st_ino) {
        fprintf(stderr,
                "qlinq-app: input, output and stats must be distinct files\n");
        app.failed = true;
        goto cleanup;
      }
    }
  }
  if (options->transfer && options->output_path && app.stats_output) {
    for (unsigned sidecar = 0; sidecar < XFER_FILE_SIDECAR_COUNT; sidecar++) {
      char *path = xfer_file_sidecar_path(options->output_path, sidecar);
      struct stat st;
      if (!path) {
        fprintf(stderr,
                "qlinq-app: allocate transfer sidecar path failed: %s\n",
                strerror(errno));
        app.failed = true;
        goto cleanup;
      }
      int status = stat(path, &st);
      int error = errno;
      free(path);
      if (status != 0 && error != ENOENT) {
        fprintf(stderr, "qlinq-app: inspect transfer sidecar failed: %s\n",
                strerror(error));
        app.failed = true;
        goto cleanup;
      }
      if (status == 0 && st.st_dev == identities[2].st_dev &&
          st.st_ino == identities[2].st_ino) {
        fprintf(
            stderr,
            "qlinq-app: stats and transfer sidecars must be distinct files\n");
        app.failed = true;
        goto cleanup;
      }
    }
  }
  for (size_t i = 1; i < 3; i++) {
    if (files[i] && files[i] != stdout && S_ISREG(identities[i].st_mode) &&
        ftruncate(fileno(files[i]), 0) != 0) {
      fprintf(stderr, "qlinq-app: truncate destination failed: %s\n",
              strerror(errno));
      app.failed = true;
      goto cleanup;
    }
  }
  created[1] = created[2] = false;
  if (app.input) {
    app.input_flags = fcntl(fileno(app.input), F_GETFL);
    if (app.input_flags < 0 ||
        fcntl(fileno(app.input), F_SETFL, app.input_flags | O_NONBLOCK) < 0) {
      fprintf(stderr, "qlinq-app: make input nonblocking failed: %s\n",
              strerror(errno));
      app.failed = true;
      goto cleanup;
    }
    app.input_flags_changed = true;
  }
  if (app.stats_output) {
    fprintf(app.stats_output,
            "elapsed_ms\tnode\ttx_records\trx_records\trx_bytes\t"
            "track_ends_sent\ttrack_ends_received\tcheckpoints_sent\t"
            "checkpoints_received\tactive_connections\treconnect_attempts\t"
            "reconnect_succeeded\treconnect_failed\trepair_requests_sent\t"
            "repair_requests_received\trepair_requests_deferred\t"
            "repair_requests_throttled\trecovery_checkpoints_pending\t"
            "recovery_oldest_checkpoint_age_ms\tegress_current_packets\t"
            "egress_current_bytes\tegress_peak_packets\tegress_peak_bytes\t"
            "udp_would_block\tpublish_backpressure\tpublish_errors\n");
  }
  if (options->transfer) {
    app.xfer = options->streaming_source_hash
                   ? app_xfer_create_streaming(options->input_path,
                                               options->output_path)
                   : app_xfer_create(options->input_path, options->output_path);
    if (!app.xfer) {
      fprintf(stderr, "qlinq-app: unable to create transfer worker\n");
      app.failed = true;
      goto cleanup;
    }
  }
  app.message = malloc(options->message_size);
  if (!app.message) {
    app.failed = true;
    goto cleanup;
  }
  app_signals_install(NULL);

  char peer_hosts[QLINQ_MAX_PATHS][256];
  char resolved_sni[256] = {0};
  memset(peer_hosts, 0, sizeof(peer_hosts));
  uint16_t port = options->listen_port;
  size_t num_remotes = options->num_peer_args;
  if (num_remotes > 0) {
    port = 8888;
    for (size_t i = 0; i < num_remotes; i++) {
      uint16_t p = 8888;
      char parsed_host[256] = {0};
      if (!cli_parse_endpoint(options->peer_args[i], parsed_host,
                              sizeof(parsed_host), &p, NULL) ||
          !resolve_peer_host(parsed_host, peer_hosts[i], sizeof(peer_hosts[i]),
                             resolved_sni, sizeof(resolved_sni))) {
        fprintf(stderr, "qlinq-app: unable to resolve peer %s\n",
                options->peer_args[i]);
        app.failed = true;
        goto cleanup;
      }
      if (i == 0)
        port = p;
    }
  }

  qlinq_context_config_t ctx_cfg = {.log_callback = on_log,
                                    .log_user_data = &app,
                                    .record_callback = on_record,
                                    .record_user_data = &app};
  app.context = qlinq_context_create(&ctx_cfg);
  if (!app.context) {
    app.failed = true;
    goto cleanup;
  }

  qlinq_endpoint_config_t config = {0};
  config.protocol = options->protocol;
  config.moq_session_path = options->moq_path;
  config.group_delivery.enabled =
      options->network_mode == NETWORK_MULTICAST || options->enable_flexicast;
  config.group_delivery.group_address =
      options->flexicast_group ? options->flexicast_group : options->group;
  config.group_delivery.port =
      options->flexicast_port ? options->flexicast_port : options->group_port;
  config.group_delivery.interface_address = options->flexicast_interface
                                                ? options->flexicast_interface
                                                : options->group_interface;
  config.group_policy = options->group_policy;
  config.multihome = options->multihome;
  const char *default_bind =
      num_remotes > 0
          ? (strchr(peer_hosts[0], ':') ? "::" : "0.0.0.0")
          : (((config.group_delivery.group_address &&
               strchr(config.group_delivery.group_address, ':')) ||
              (config.group_delivery.interface_address &&
               strchr(config.group_delivery.interface_address, ':')))
                 ? "::"
                 : "0.0.0.0");
  populate_binds(config.bind_addresses, &config.bind_address_count, NULL, 0,
                 options, default_bind);
  if (num_remotes > 0) {
    for (size_t i = 0; i < num_remotes && i < QLINQ_MAX_PATHS; i++)
      config.remote_addresses[i] = peer_hosts[i];
    config.remote_address_count = num_remotes;
  }
  config.port = port;
  config.idle_timeout_ms = options->idle_timeout_ms;
  config.path_probe_interval_ms = options->path_probe_interval_ms;
  config.security.shared_secret = options->auth_token;
  config.security.shared_secret_size = options->auth_token_len;
  config.security.certificate_file = options->cert_file;
  config.security.private_key_file = options->key_file;
  config.security.tls_group_policy = options->tls_group_policy;
  config.security.trust_store_file = options->ca_file;
  config.security.verify_peer = options->verify_peer;
  config.security.allow_insecure_peer = options->allow_insecure;
  if (options->verify_peer && num_remotes > 0) {
    if (options->tls_server_name)
      config.security.tls_server_name = options->tls_server_name;
    else if (resolved_sni[0])
      config.security.tls_server_name = resolved_sni;
  }
  config.simulated_loss_rate = options->simulated_loss;
  config.reconnect_enabled = options->peer_arg != NULL;
  config.repair_mode = options->repair_mode;
  config.congestion_control = options->congestion_control;
  config.experimental_cuback = options->experimental_cuback;
  populate_limits(&config.limits, options, true);
  /* A transfer has one connection. Return to ACK and file-worker service
   * after a short packet turn rather than draining the full default budget. */
  if (options->transfer)
    config.limits.max_packets_per_service = 128;
  config.initial_cwnd_packets = options->initial_cwnd_packets;
  if (options->jumpstart_set) {
    config.default_jumpstart_packets = options->jumpstart_packets;
    config.max_jumpstart_packets =
        options->jumpstart_packets != 0 ? options->jumpstart_packets : 4096;
  } else if (options->transfer) {
    config.default_jumpstart_packets = 256;
    config.max_jumpstart_packets = 4096;
  }
  fprintf(stderr, "qlinq-app: tls-group-policy=%s\n",
          qlinq_tls_group_policy_name(options->tls_group_policy));
  app.endpoint = options->is_server ? qlinq_listen(app.context, &config)
                                    : qlinq_connect(app.context, &config);
  if (!app.endpoint) {
    fprintf(stderr, "qlinq-app: unable to create transport\n");
    app.failed = true;
    goto cleanup;
  }

  qlinq_stream_config_t sc = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = options->default_delivery,
                              .name = options->track_name,
                              .ordered_delivery = true};
  if (options->input_path || options->transfer) {
    app.pub_stream = qlinq_publish(app.endpoint, &sc);
    if (!app.pub_stream) {
      fprintf(stderr, "qlinq-app: unable to open publish stream\n");
      app.failed = true;
      goto cleanup;
    }
  }
  if (app_wants_receive(options) || options->transfer) {
    qlinq_stream_config_t sub_sc = sc;
    sub_sc.single_publisher = !options->transfer && app_wants_receive(options);
    app.sub_stream = qlinq_subscribe(app.endpoint, &sub_sc);
    if (!app.sub_stream) {
      fprintf(stderr, "qlinq-app: unable to subscribe to '%s'\n",
              options->track_name);
      app.failed = true;
      goto cleanup;
    }
  }

  service_app(&app);

cleanup:
  if (app.context)
    qlinq_context_destroy(app.context);
  app_xfer_destroy(app.xfer);
  free(app.message);
  if (app.input_flags_changed)
    (void)fcntl(fileno(app.input), F_SETFL, app.input_flags);
  if (app.input && app.input != stdin)
    fclose(app.input);
  if (app.output && app.output != stdout && fclose(app.output) != 0) {
    fprintf(stderr, "qlinq-app: output close failed\n");
    app.failed = true;
  }
  if (app.stats_output)
    fclose(app.stats_output);
  if (created[1] && options->output_path)
    unlink(options->output_path);
  if (created[2] && options->stats_path)
    unlink(options->stats_path);
  return app.failed ? 1 : 0;
}

static bool configure_bridge_leg(qlinq_bridge_leg_config_t *dst,
                                 const bridge_leg_opts_t *leg,
                                 const options_t *options, bool is_downstream,
                                 char peer_hosts[QLINQ_MAX_PATHS][256],
                                 char resolved_sni[256]) {
  dst->listen = leg->listen_port != 0;
  uint16_t port = leg->listen_port;
  if (!dst->listen) {
    char raw_hosts[QLINQ_MAX_PATHS][256];
    memset(raw_hosts, 0, sizeof(raw_hosts));
    if (!parse_peer_list(leg->peers, leg->num_peers, raw_hosts, &port))
      return false;
    for (size_t i = 0; i < leg->num_peers; i++) {
      if (!resolve_peer_host(raw_hosts[i], peer_hosts[i], sizeof(peer_hosts[i]),
                             resolved_sni, 256))
        return false;
      dst->endpoint.remote_addresses[i] = peer_hosts[i];
    }
    dst->endpoint.remote_address_count = leg->num_peers;
    dst->endpoint.reconnect_enabled = true;
  }
  dst->endpoint.port = port;
  bool ipv6_default =
      !dst->listen
          ? (strchr(peer_hosts[0], ':') != NULL)
          : (is_downstream &&
             ((leg->group && strchr(leg->group, ':')) ||
              (leg->group_interface && strchr(leg->group_interface, ':'))));
  populate_binds(dst->endpoint.bind_addresses,
                 &dst->endpoint.bind_address_count, leg->binds, leg->num_binds,
                 options, ipv6_default ? "::" : "0.0.0.0");

  dst->endpoint.protocol = leg->protocol;
  dst->endpoint.moq_session_path =
      leg->moq_path
          ? leg->moq_path
          : (leg->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 && !dst->listen
                 ? options->moq_path
                 : NULL);
  dst->endpoint.idle_timeout_ms = options->idle_timeout_ms;
  dst->endpoint.path_probe_interval_ms = options->path_probe_interval_ms;
  dst->endpoint.repair_mode = options->repair_mode;
  dst->endpoint.congestion_control =
      (qlinq_congestion_control_t)options->congestion_control;
  dst->endpoint.initial_cwnd_packets = options->initial_cwnd_packets;
  dst->endpoint.multihome = options->multihome;
  if (options->jumpstart_set) {
    dst->endpoint.default_jumpstart_packets = options->jumpstart_packets;
    dst->endpoint.max_jumpstart_packets =
        options->jumpstart_packets != 0 ? options->jumpstart_packets : 4096;
  }
  populate_limits(&dst->endpoint.limits, options, is_downstream);

  const char *auth =
      leg->auth_token ? leg->auth_token : (const char *)options->auth_token;
  bool insecure = options->allow_insecure || leg->allow_insecure;
  dst->endpoint.security.shared_secret = auth ? auth : "";
  dst->endpoint.security.shared_secret_size = auth ? strlen(auth) : 0;
  dst->endpoint.security.certificate_file =
      leg->cert_file ? leg->cert_file : options->cert_file;
  dst->endpoint.security.private_key_file =
      leg->key_file ? leg->key_file : options->key_file;
  dst->endpoint.security.trust_store_file =
      leg->ca_file ? leg->ca_file : options->ca_file;
  dst->endpoint.security.allow_insecure_peer = insecure;
  dst->endpoint.security.verify_peer = !insecure;
  if (!insecure && !dst->listen) {
    const char *sni =
        leg->tls_server_name ? leg->tls_server_name : options->tls_server_name;
    dst->endpoint.security.tls_server_name =
        sni ? sni : (resolved_sni[0] ? resolved_sni : NULL);
  }
  dst->endpoint.security.tls_group_policy = options->tls_group_policy;
  if (leg->net_mode == NETWORK_MULTICAST) {
    dst->endpoint.group_delivery.enabled = true;
    if (is_downstream) {
      dst->endpoint.group_delivery.group_address = leg->group;
      dst->endpoint.group_delivery.port = leg->group_port;
    }
    dst->endpoint.group_delivery.interface_address = leg->group_interface;
  }
  dst->stream.content_type = QLINQ_CONTENT_DATA;
  dst->stream.delivery = leg->delivery;
  dst->stream.name = leg->track_name ? leg->track_name : options->track_name;
  return true;
}

static bool read_bridge_auth(const char *path, uint8_t **bytes, size_t *size) {
  FILE *file = fopen(path, "rb");
  if (!file) {
    perror("qlinq-app: upstream auth token file");
    return false;
  }
  uint8_t *buffer = malloc((size_t)UINT16_MAX + 1);
  if (!buffer) {
    fclose(file);
    return false;
  }
  size_t n = fread(buffer, 1, (size_t)UINT16_MAX + 1, file);
  bool valid = !ferror(file) && n > 0 && n <= UINT16_MAX;
  fclose(file);
  if (!valid) {
    OPENSSL_cleanse(buffer, n);
    free(buffer);
    fputs("qlinq-app: expected 1..65535 bytes in upstream auth token file\n",
          stderr);
    return false;
  }
  *bytes = buffer;
  *size = n;
  return true;
}

static int run_bridge_app(const options_t *options) {
  char peer_hosts[2][QLINQ_MAX_PATHS][256];
  char resolved_sni[2][256];
  memset(peer_hosts, 0, sizeof(peer_hosts));
  memset(resolved_sni, 0, sizeof(resolved_sni));

  app_bridge_options_t bopt = {0};
  bopt.node_id = options->node_id;
  bopt.stats_path = options->stats_path;
  bopt.stats_ms = options->stats_ms;
  bopt.drain_ms = options->drain_ms;
  bopt.one_shot = options->one_shot;
  bopt.verbose = options->verbose;

  uint64_t limit =
      options->count_limit != 0 ? options->count_limit : options->receive_limit;
  bopt.stop_on_limit = limit != 0;
  bopt.bridge.record_limit = options->count_limit;
  bopt.bridge.receive_record_limit = options->receive_limit;
  bopt.bridge.eager_subscribe = options->eager_subscribe;
  bopt.bridge.min_downstream_subscribers =
      options->required_subscriptions ? options->required_subscriptions : 1U;
  bopt.bridge.ordered_fec_data = !options->unordered;
  bopt.bridge.propagate_track_end = options->one_shot;

  if (!configure_bridge_leg(&bopt.bridge.upstream, &options->legs[LEG_UPSTREAM],
                            options, false, peer_hosts[LEG_UPSTREAM],
                            resolved_sni[LEG_UPSTREAM]) ||
      !configure_bridge_leg(
          &bopt.bridge.downstream, &options->legs[LEG_DOWNSTREAM], options,
          true, peer_hosts[LEG_DOWNSTREAM], resolved_sni[LEG_DOWNSTREAM]))
    return 1;

  bopt.upstream_cert_file =
      bopt.bridge.upstream.endpoint.security.certificate_file;
  bopt.upstream_key_file =
      bopt.bridge.upstream.endpoint.security.private_key_file;
  bopt.downstream_cert_file =
      bopt.bridge.downstream.endpoint.security.certificate_file;
  bopt.downstream_key_file =
      bopt.bridge.downstream.endpoint.security.private_key_file;

  fprintf(stderr, "qlinq-app: tls-group-policy=%s\n",
          qlinq_tls_group_policy_name(options->tls_group_policy));
  app_vultitap_export_t timing = {.codec = options->vultitap_export};
  if (timing.codec) {
    bopt.bridge.upstream.stream.content_type = timing.codec == APP_VULTITAP_OPUS
                                                   ? QLINQ_CONTENT_AUDIO
                                                   : QLINQ_CONTENT_VIDEO;
    bopt.bridge.downstream.stream.moq_timescale = 1000000;
    bopt.bridge.timing_callback = app_vultitap_timing;
    bopt.bridge.timing_user_data = &timing;
  }
  app_vultitap_export_t audio_timing = {.codec = APP_VULTITAP_OPUS};
  qlinq_bridge_track_config_t audio;
  if (options->vultitap_audio_track) {
    audio = (qlinq_bridge_track_config_t){
        .upstream = {.name = "audio/opus",
                     .content_type = QLINQ_CONTENT_AUDIO,
                     .delivery = QLINQ_DELIVERY_DATAGRAM},
        .downstream = bopt.bridge.downstream.stream,
        .timing_callback = app_vultitap_timing,
        .timing_user_data = &audio_timing};
    audio.downstream.name = options->vultitap_audio_track;
    bopt.bridge.additional_tracks = &audio;
    bopt.bridge.additional_track_count = 1;
  }

  uint8_t *credential = NULL;
  size_t credential_size = 0;
  if (options->legs[LEG_UPSTREAM].auth_token_file) {
    if (!read_bridge_auth(options->legs[LEG_UPSTREAM].auth_token_file,
                          &credential, &credential_size))
      return 1;
    bopt.bridge.upstream.endpoint.security.shared_secret = credential;
    bopt.bridge.upstream.endpoint.security.shared_secret_size = credential_size;
  }
  int result = app_bridge_run(&bopt);
  if (credential) {
    OPENSSL_cleanse(credential, credential_size);
    free(credential);
  }
  return result;
}

int main(int argc, char **argv) {
  options_t options;
  if (!parse_options(argc, argv, &options))
    return 1;
  if (options.help) {
    show_help(stdout, argv[0]);
    return 0;
  }
  if (options.network_mode == NETWORK_BRIDGE)
    return run_bridge_app(&options);
  return run_app(&options);
}
