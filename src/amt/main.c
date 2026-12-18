/* qlinq-amt: standalone classic RFC 7450 AMT <-> qlinq stream bridge */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "cli_parse.h"
#include "qlinq_amt.h"

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef enum { NET_P2P = 0, NET_MULTICAST } net_mode_t;

typedef struct {
  bool help;
  bool direction_set;
  qlinq_amt_direction_t direction;
  net_mode_t net_mode;

  const char *amt_relay;
  const char *amt_bind;
  uint16_t amt_port;
  const char *amt_source;
  const char *amt_group;
  uint16_t amt_udp_port;
  uint16_t amt_source_port;
  uint32_t amt_mtu;
  unsigned amt_max_clients;
  unsigned linux_gateway_family;

  uint16_t listen_port;
  const char *peers[QLINQ_MAX_PATHS];
  size_t num_peers;
  const char *binds[QLINQ_MAX_PATHS];
  size_t num_binds;
  size_t stripes;
  bool multihome;

  const char *group;
  const char *group_interface;
  uint16_t group_port;

  const char *track_name;
  qlinq_delivery_t delivery;
  qlinq_repair_mode_t repair_mode;
  qlinq_congestion_control_t cc;
  uint32_t initial_cwnd;
  size_t udp_payload;
  uint64_t idle_timeout_ms;
  uint32_t path_probe_ms;
  size_t max_connections;

  const char *cert_file;
  const char *key_file;
  const char *ca_file;
  const char *auth_token;
  qlinq_tls_group_policy_t tls_group_policy;
  bool allow_insecure;

  size_t wait_subscribers;
  bool wait_subscribers_set;
  bool eager_subscribe;
  uint64_t count_limit;
  uint32_t drain_ms;
  uint32_t stats_ms;
  const char *stats_path;
  const char *node_id;
  bool verbose;
} amt_cli_options_t;

static volatile sig_atomic_t stopping = 0;
static volatile sig_atomic_t reload_requested = 0;

static void on_signal(int sig) {
#ifdef SIGHUP
  if (sig == SIGHUP) {
    reload_requested = 1;
    return;
  }
#endif
  (void)sig;
  stopping = 1;
}

static int64_t clock_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return -1;
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void show_help(FILE *out, const char *prog) {
  fprintf(
      out,
      "usage: %s --direction amt-to-qlinq|qlinq-to-amt [options]\n\n"
      "AMT options:\n"
      "  --direction amt-to-qlinq|qlinq-to-amt\n"
      "  --amt-relay IP              remote AMT relay (amt-to-qlinq)\n"
      "  --amt-bind IP               local AMT relay bind IP (qlinq-to-amt, "
      "default: 0.0.0.0)\n"
      "  --amt-port PORT             AMT UDP port (default: 2268)\n"
      "  --amt-source IP             inner multicast SSM source IP\n"
      "  --amt-group IP              inner multicast SSM group IP\n"
      "  --amt-udp-port PORT         inner multicast UDP destination port\n"
      "  --amt-source-port PORT      inner UDP source port (qlinq-to-amt, "
      "default: 10000)\n"
      "  --amt-mtu BYTES             AMT relay path MTU, 576..65535 "
      "(default: 1500)\n"
      "  --amt-max-clients N         AMT relay client limit, 1..1024 "
      "(default: 64)\n"
      "  --linux-gateway-family 4|6  Linux AMT gateway compatibility\n\n"
      "qlinq options:\n"
      "  --listen PORT | --peer HOST[:PORT] (repeatable)\n"
      "  --bind ADDRESS              local qlinq bind address (repeatable)\n"
      "  --stripes N                 multi-socket striping paths (1..4)\n"
      "  --multihome                 auto-bind non-loopback interfaces\n"
      "  --network-mode p2p|multicast-fanout (default: p2p)\n"
      "  --group IP --group-port PORT  Flexicast source SSM group\n"
      "  --group-interface IP        local Flexicast interface IP\n"
      "  --track NAME                stream name (default: qlinq-amt/data)\n"
      "  --qlinq-mode MODE           datagram|fixedrate|rateless|reliable "
      "(--mode alias)\n"
      "  --repair-mode auto|indexed|rateless\n"
      "  --cc cubic|bbr              congestion controller (default: cubic)\n"
      "  --initial-cwnd N            initial window packets (default: 4096)\n"
      "  --udp-payload N             maximum UDP payload, 1200..1500\n"
      "  --cert FILE --key FILE      TLS identity\n"
      "  --ca FILE                   peer CA bundle\n"
      "  --auth-token TOKEN          application authentication token\n"
      "  --tls-group-policy POLICY   classical|prefer-hybrid|require-hybrid\n"
      "  --insecure-no-verify        test-only certificate bypass\n"
      "  --idle-timeout-ms MS        QUIC session idle timeout\n"
      "  --path-probe-ms MS          idle path probe interval\n"
      "  --max-connections N         listener connection capacity\n\n"
      "Lifecycle & telemetry:\n"
      "  --wait-subscribers N        demand threshold (default: 1)\n"
      "  --eager-subscribe           join/subscribe upstream immediately\n"
      "  --count N                   exit after N forwarded records\n"
      "  --drain-ms MS               shutdown drain window (default: 1000)\n"
      "  --stats-ms MS               periodic JSON stats to stderr\n"
      "  --stats-file FILE           TSV counter snapshots\n"
      "  --node-id ID                TSV node label (default: qlinq-amt)\n"
      "  --verbose\n",
      prog);
}

static bool parse_cli(int argc, char **argv, amt_cli_options_t *opt) {
  *opt = (amt_cli_options_t){.track_name = "qlinq-amt/data",
                             .delivery = QLINQ_DELIVERY_RATELESS,
                             .repair_mode = QLINQ_REPAIR_AUTO,
                             .cc = QLINQ_CC_CUBIC,
                             .initial_cwnd = 4096,
                             .drain_ms = 1000,
                             .node_id = "qlinq-amt"};
  uint64_t parsed = 0;

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (strcmp(arg, "--help") == 0) {
      opt->help = true;
      return true;
    }
    if (strcmp(arg, "--insecure-no-verify") == 0) {
      opt->allow_insecure = true;
      continue;
    }
    if (strcmp(arg, "--multihome") == 0) {
      opt->multihome = true;
      continue;
    }
    if (strcmp(arg, "--eager-subscribe") == 0) {
      opt->eager_subscribe = true;
      continue;
    }
    if (strcmp(arg, "--verbose") == 0) {
      opt->verbose = true;
      continue;
    }
    if (++i >= argc)
      goto invalid;
    const char *val = argv[i];

    if (strcmp(arg, "--direction") == 0) {
      if (strcmp(val, "amt-to-qlinq") == 0)
        opt->direction = QLINQ_AMT_TO_QLINQ;
      else if (strcmp(val, "qlinq-to-amt") == 0)
        opt->direction = QLINQ_QLINQ_TO_AMT;
      else
        goto invalid;
      opt->direction_set = true;
    } else if (strcmp(arg, "--amt-relay") == 0) {
      opt->amt_relay = val;
    } else if (strcmp(arg, "--amt-bind") == 0) {
      opt->amt_bind = val;
    } else if (strcmp(arg, "--amt-port") == 0) {
      if (!cli_parse_u64(val, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      opt->amt_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--amt-source") == 0) {
      opt->amt_source = val;
    } else if (strcmp(arg, "--amt-group") == 0) {
      opt->amt_group = val;
    } else if (strcmp(arg, "--amt-udp-port") == 0) {
      if (!cli_parse_u64(val, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      opt->amt_udp_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--amt-source-port") == 0) {
      if (!cli_parse_u64(val, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      opt->amt_source_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--amt-mtu") == 0) {
      if (!cli_parse_u64(val, 65535, &parsed) || parsed < 576)
        goto invalid;
      opt->amt_mtu = (uint32_t)parsed;
    } else if (strcmp(arg, "--amt-max-clients") == 0) {
      if (!cli_parse_u64(val, 1024, &parsed) || parsed == 0)
        goto invalid;
      opt->amt_max_clients = (unsigned)parsed;
    } else if (strcmp(arg, "--linux-gateway-family") == 0) {
      if (!cli_parse_u64(val, 6, &parsed) || (parsed != 4 && parsed != 6))
        goto invalid;
      opt->linux_gateway_family = (unsigned)parsed;
    } else if (strcmp(arg, "--listen") == 0) {
      if (!cli_parse_u64(val, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      opt->listen_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--peer") == 0) {
      if (opt->num_peers >= QLINQ_MAX_PATHS)
        goto invalid;
      opt->peers[opt->num_peers++] = val;
    } else if (strcmp(arg, "--bind") == 0) {
      if (opt->num_binds >= QLINQ_MAX_PATHS)
        goto invalid;
      opt->binds[opt->num_binds++] = val;
    } else if (strcmp(arg, "--stripes") == 0) {
      if (!cli_parse_u64(val, QLINQ_MAX_PATHS, &parsed) || parsed == 0)
        goto invalid;
      opt->stripes = (size_t)parsed;
    } else if (strcmp(arg, "--network-mode") == 0) {
      if (strcmp(val, "p2p") == 0)
        opt->net_mode = NET_P2P;
      else if (strcmp(val, "multicast-fanout") == 0 ||
               strcmp(val, "multicast") == 0)
        opt->net_mode = NET_MULTICAST;
      else
        goto invalid;
    } else if (strcmp(arg, "--group") == 0) {
      opt->group = val;
    } else if (strcmp(arg, "--group-interface") == 0) {
      opt->group_interface = val;
    } else if (strcmp(arg, "--group-port") == 0) {
      if (!cli_parse_u64(val, UINT16_MAX, &parsed) || parsed == 0)
        goto invalid;
      opt->group_port = (uint16_t)parsed;
    } else if (strcmp(arg, "--track") == 0) {
      if (!val[0] || strlen(val) >= QLINQ_STREAM_NAME_CAPACITY)
        goto invalid;
      opt->track_name = val;
    } else if (strcmp(arg, "--qlinq-mode") == 0 || strcmp(arg, "--mode") == 0 ||
               strcmp(arg, "--delivery") == 0) {
      if (!cli_parse_delivery(val, &opt->delivery))
        goto invalid;
    } else if (strcmp(arg, "--repair-mode") == 0) {
      if (strcmp(val, "auto") == 0)
        opt->repair_mode = QLINQ_REPAIR_AUTO;
      else if (strcmp(val, "indexed") == 0)
        opt->repair_mode = QLINQ_REPAIR_INDEXED;
      else if (strcmp(val, "rateless") == 0)
        opt->repair_mode = QLINQ_REPAIR_RATELESS;
      else
        goto invalid;
    } else if (strcmp(arg, "--cc") == 0) {
      if (!cli_parse_congestion_control(val, &opt->cc) ||
          opt->cc == QLINQ_CC_DEFAULT)
        goto invalid;
    } else if (strcmp(arg, "--initial-cwnd") == 0) {
      if (!cli_parse_u64(val, QLINQ_MAX_INITIAL_CWND_PACKETS, &parsed) ||
          parsed == 0)
        goto invalid;
      opt->initial_cwnd = (uint32_t)parsed;
    } else if (strcmp(arg, "--udp-payload") == 0) {
      if (!cli_parse_u64(val, 1500, &parsed) || parsed < 1200)
        goto invalid;
      opt->udp_payload = (size_t)parsed;
    } else if (strcmp(arg, "--cert") == 0) {
      opt->cert_file = val;
    } else if (strcmp(arg, "--key") == 0) {
      opt->key_file = val;
    } else if (strcmp(arg, "--ca") == 0) {
      opt->ca_file = val;
    } else if (strcmp(arg, "--auth-token") == 0) {
      opt->auth_token = val;
    } else if (strcmp(arg, "--tls-group-policy") == 0) {
      if (!qlinq_tls_group_policy_parse(val, &opt->tls_group_policy))
        goto invalid;
    } else if (strcmp(arg, "--idle-timeout-ms") == 0) {
      if (!cli_parse_u64(val, UINT64_MAX, &opt->idle_timeout_ms) ||
          opt->idle_timeout_ms == 0)
        goto invalid;
    } else if (strcmp(arg, "--path-probe-ms") == 0) {
      if (!cli_parse_u64(val, UINT32_MAX, &parsed))
        goto invalid;
      opt->path_probe_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--max-connections") == 0) {
      if (!cli_parse_u64(val, 1024, &parsed) || parsed == 0)
        goto invalid;
      opt->max_connections = (size_t)parsed;
    } else if (strcmp(arg, "--wait-subscribers") == 0) {
      if (!cli_parse_u64(val, SIZE_MAX, &parsed))
        goto invalid;
      opt->wait_subscribers = (size_t)parsed;
      opt->wait_subscribers_set = true;
    } else if (strcmp(arg, "--count") == 0) {
      if (!cli_parse_u64(val, UINT64_MAX, &opt->count_limit) ||
          opt->count_limit == 0)
        goto invalid;
    } else if (strcmp(arg, "--drain-ms") == 0) {
      if (!cli_parse_u64(val, UINT32_MAX, &parsed))
        goto invalid;
      opt->drain_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--stats-ms") == 0) {
      if (!cli_parse_u64(val, UINT32_MAX, &parsed))
        goto invalid;
      opt->stats_ms = (uint32_t)parsed;
    } else if (strcmp(arg, "--stats-file") == 0) {
      opt->stats_path = val;
    } else if (strcmp(arg, "--node-id") == 0) {
      if (!val[0] || strchr(val, '\t') || strchr(val, '\n'))
        goto invalid;
      opt->node_id = val;
    } else {
      goto invalid;
    }
  }

  if (!opt->direction_set || !opt->amt_source || !opt->amt_group ||
      opt->amt_udp_port == 0 ||
      (opt->eager_subscribe && opt->wait_subscribers_set) ||
      (opt->listen_port != 0) == (opt->num_peers != 0) || !opt->auth_token ||
      !opt->auth_token[0] || strlen(opt->auth_token) > UINT16_MAX)
    goto invalid;

  if (opt->direction == QLINQ_AMT_TO_QLINQ) {
    if (!opt->amt_relay || opt->amt_bind != NULL || opt->amt_source_port != 0 ||
        opt->amt_mtu != 0 || opt->amt_max_clients != 0 ||
        opt->linux_gateway_family != 0)
      goto invalid;
  } else {
    if (opt->amt_relay != NULL)
      goto invalid;
  }

  if (opt->net_mode == NET_P2P) {
    if (opt->group || opt->group_port != 0 || opt->group_interface)
      goto invalid;
  } else {
    if (opt->delivery == QLINQ_DELIVERY_RELIABLE)
      goto invalid;
    if (opt->direction == QLINQ_AMT_TO_QLINQ) {
      if (opt->listen_port == 0 || !opt->group || opt->group_port == 0 ||
          !opt->group_interface)
        goto invalid;
    } else {
      if (opt->listen_port != 0 || opt->group || opt->group_port != 0)
        goto invalid;
    }
  }

  for (size_t i = 0; i < opt->num_peers; i++) {
    char host[256];
    uint16_t p = 8888;
    if (!cli_parse_endpoint(opt->peers[i], host, sizeof(host), &p, NULL) ||
        p == 0)
      goto invalid;
  }

  if ((opt->cert_file == NULL) != (opt->key_file == NULL) ||
      ((opt->listen_port != 0 || !opt->allow_insecure) && !opt->cert_file)) {
    fprintf(stderr,
            "qlinq-amt: a TLS identity is required; use both --cert and "
            "--key (insecure clients may omit both)\n");
    return false;
  }

  return true;

invalid:
  fprintf(stderr, "qlinq-amt: invalid command line\n");
  show_help(stderr, argv[0]);
  return false;
}

static void on_log(void *user_data, const qlinq_log_event_t *ev) {
  const amt_cli_options_t *opt = user_data;
  if (!ev || !ev->component || !ev->message)
    return;
  if (ev->level >= QLINQ_LOG_WARNING || (opt && opt->verbose))
    fprintf(stderr, "qlinq[%s] %s\n", ev->component, ev->message);
}

static void print_stats(qlinq_amt_t *bridge, const amt_cli_options_t *opt,
                        FILE *tsv, int64_t elapsed_ms, bool force) {
  if (!force && opt->stats_ms == 0)
    return;
  if (opt->stats_ms == 0 && !tsv)
    return;

  qlinq_amt_stats_t s;
  if (!qlinq_amt_get_stats(bridge, &s))
    return;

  const char *dir =
      opt->direction == QLINQ_AMT_TO_QLINQ ? "amt-to-qlinq" : "qlinq-to-amt";
  if (tsv) {
    fprintf(tsv,
            "%" PRId64 "\t%s\t%s\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
            "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
            "\t%zu\t%zu\t%u\t%zu\t%zu\n",
            elapsed_ms, opt->node_id, dir, s.records_received, s.bytes_received,
            s.records_forwarded, s.bytes_forwarded, s.records_dropped,
            s.amt_packets_rejected, s.amt_send_errors, s.amt_mtu_drops,
            s.amt_clients, s.qlinq_subscribers, s.upstream_joined ? 1U : 0U,
            s.queued_records, s.queued_bytes);
    fflush(tsv);
  } else {
    fprintf(stderr,
            "{\"direction\":\"%s\",\"rx_records\":%" PRIu64
            ",\"rx_bytes\":%" PRIu64 ",\"tx_records\":%" PRIu64
            ",\"tx_bytes\":%" PRIu64 ",\"dropped\":%" PRIu64
            ",\"amt_rejected\":%" PRIu64 ",\"amt_send_errors\":%" PRIu64
            ",\"amt_mtu_drops\":%" PRIu64 ",\"amt_clients\":%zu"
            ",\"qlinq_subscribers\":%zu,\"upstream_joined\":%s"
            ",\"queued_records\":%zu}\n",
            dir, s.records_received, s.bytes_received, s.records_forwarded,
            s.bytes_forwarded, s.records_dropped, s.amt_packets_rejected,
            s.amt_send_errors, s.amt_mtu_drops, s.amt_clients,
            s.qlinq_subscribers, s.upstream_joined ? "true" : "false",
            s.queued_records);
  }
}

int main(int argc, char **argv) {
  amt_cli_options_t opt;
  if (!parse_cli(argc, argv, &opt))
    return 1;
  if (opt.help) {
    show_help(stdout, argv[0]);
    return 0;
  }

  char peer_hosts[QLINQ_MAX_PATHS][256];
  memset(peer_hosts, 0, sizeof(peer_hosts));

  qlinq_amt_config_t cfg = {0};
  cfg.direction = opt.direction;
  cfg.qlinq_listen = opt.listen_port != 0;
  cfg.amt_address =
      opt.direction == QLINQ_AMT_TO_QLINQ ? opt.amt_relay : opt.amt_bind;
  cfg.amt_port = opt.amt_port;
  cfg.channel.source_address = opt.amt_source;
  cfg.channel.group_address = opt.amt_group;
  cfg.channel.udp_port = opt.amt_udp_port;
  cfg.channel.source_port = opt.amt_source_port;
  cfg.amt_path_mtu = opt.amt_mtu;
  cfg.max_amt_clients = opt.amt_max_clients;
  cfg.linux_gateway_family = opt.linux_gateway_family;
  cfg.min_subscribers = opt.wait_subscribers ? opt.wait_subscribers : 1U;
  cfg.eager_subscribe = opt.eager_subscribe;
  cfg.record_limit = opt.count_limit;
  cfg.log_callback = on_log;
  cfg.log_user_data = &opt;

  uint16_t qport = opt.listen_port;
  if (!cfg.qlinq_listen) {
    qport = 8888;
    for (size_t i = 0; i < opt.num_peers; i++) {
      uint16_t p = 8888;
      if (!cli_parse_endpoint(opt.peers[i], peer_hosts[i],
                              sizeof(peer_hosts[i]), &p, NULL))
        return 1;
      if (i == 0)
        qport = p;
      cfg.qlinq_endpoint.remote_addresses[i] = peer_hosts[i];
    }
    cfg.qlinq_endpoint.remote_address_count = opt.num_peers;
    cfg.qlinq_endpoint.reconnect_enabled = true;
  }
  cfg.qlinq_endpoint.port = qport;

  const char *default_bind =
      ((!cfg.qlinq_listen && strchr(peer_hosts[0], ':')) ||
       (opt.group && strchr(opt.group, ':')))
          ? "::"
          : "0.0.0.0";
  size_t stripes = opt.stripes ? opt.stripes : 1U;
  if (opt.num_binds > 0) {
    for (size_t i = 0; i < opt.num_binds; i++)
      cfg.qlinq_endpoint.bind_addresses[i] = opt.binds[i];
    cfg.qlinq_endpoint.bind_address_count = opt.num_binds;
    if (opt.num_binds == 1 && stripes > 1) {
      for (size_t i = 1; i < stripes && i < QLINQ_MAX_PATHS; i++)
        cfg.qlinq_endpoint.bind_addresses[i] = opt.binds[0];
      cfg.qlinq_endpoint.bind_address_count = stripes;
    }
  } else {
    for (size_t i = 0; i < stripes && i < QLINQ_MAX_PATHS; i++)
      cfg.qlinq_endpoint.bind_addresses[i] = default_bind;
    cfg.qlinq_endpoint.bind_address_count = stripes;
  }

  cfg.qlinq_endpoint.idle_timeout_ms = opt.idle_timeout_ms;
  cfg.qlinq_endpoint.path_probe_interval_ms = opt.path_probe_ms;
  cfg.qlinq_endpoint.repair_mode = opt.repair_mode;
  cfg.qlinq_endpoint.congestion_control = opt.cc;
  cfg.qlinq_endpoint.initial_cwnd_packets = opt.initial_cwnd;
  cfg.qlinq_endpoint.multihome = opt.multihome;
  cfg.qlinq_endpoint.limits.max_connections = opt.max_connections;
  cfg.qlinq_endpoint.limits.max_udp_payload_bytes = opt.udp_payload;
  cfg.qlinq_endpoint.limits.max_stream_egress_bytes = 64 * 1024 * 1024;
  cfg.qlinq_endpoint.limits.max_total_stream_egress_bytes = 128 * 1024 * 1024;
  cfg.qlinq_endpoint.limits.max_recovery_cache_bytes = 64 * 1024 * 1024;

  cfg.qlinq_endpoint.security.shared_secret = opt.auth_token;
  cfg.qlinq_endpoint.security.shared_secret_size = strlen(opt.auth_token);
  cfg.qlinq_endpoint.security.certificate_file = opt.cert_file;
  cfg.qlinq_endpoint.security.private_key_file = opt.key_file;
  cfg.qlinq_endpoint.security.trust_store_file = opt.ca_file;
  cfg.qlinq_endpoint.security.allow_insecure_peer = opt.allow_insecure;
  cfg.qlinq_endpoint.security.verify_peer = !opt.allow_insecure;
  cfg.qlinq_endpoint.security.tls_group_policy = opt.tls_group_policy;

  if (opt.net_mode == NET_MULTICAST) {
    cfg.qlinq_endpoint.group_delivery.enabled = true;
    cfg.qlinq_endpoint.group_delivery.group_address = opt.group;
    cfg.qlinq_endpoint.group_delivery.port = opt.group_port;
    cfg.qlinq_endpoint.group_delivery.interface_address = opt.group_interface;
  }

  cfg.qlinq_stream.content_type = QLINQ_CONTENT_DATA;
  cfg.qlinq_stream.delivery = opt.delivery;
  cfg.qlinq_stream.name = opt.track_name;

  FILE *tsv = NULL;
  if (opt.stats_path) {
    tsv = fopen(opt.stats_path, "w");
    if (!tsv) {
      fprintf(stderr, "qlinq-amt: unable to open stats: %s\n", strerror(errno));
      return 1;
    }
    fprintf(tsv,
            "elapsed_ms\tnode\tdirection\trx_records\trx_bytes\ttx_records\t"
            "tx_bytes\tdropped_records\tamt_rejected\tamt_send_errors\t"
            "amt_mtu_drops\tamt_clients\tqlinq_subscribers\tupstream_joined\t"
            "queued_records\tqueued_bytes\n");
  }

  qlinq_amt_t *bridge = qlinq_amt_open(&cfg);
  if (!bridge) {
    fprintf(stderr, "qlinq-amt: cannot open bridge: %s\n", strerror(errno));
    if (tsv)
      fclose(tsv);
    return 1;
  }

  stopping = 0;
  reload_requested = 0;
  struct sigaction act = {0}, prev_int, prev_term;
  act.sa_handler = on_signal;
  sigemptyset(&act.sa_mask);
  (void)sigaction(SIGINT, &act, &prev_int);
  (void)sigaction(SIGTERM, &act, &prev_term);
#ifdef SIGHUP
  struct sigaction prev_hup;
  (void)sigaction(SIGHUP, &act, &prev_hup);
#endif

  int64_t started_at = clock_ms();
  int64_t next_stats = started_at + opt.stats_ms;
  int64_t completed_at = 0;
  bool failed = false;

  while (!stopping && !failed) {
#ifdef SIGHUP
    if (reload_requested) {
      reload_requested = 0;
      if (!opt.cert_file) {
        fprintf(stderr, "qlinq-amt: TLS credential reload skipped; no identity "
                        "configured\n");
      } else if (qlinq_amt_reload_credentials(
                     bridge, opt.cert_file, opt.key_file) != QLINQ_STATUS_OK) {
        fprintf(stderr, "qlinq-amt: TLS credential reload failed\n");
      } else {
        fprintf(stderr, "qlinq-amt: TLS credentials reloaded\n");
      }
    }
#endif

    int wait_ms = 25;
    if (opt.stats_ms != 0 && opt.stats_ms < (uint32_t)wait_ms)
      wait_ms = (int)opt.stats_ms;
    if (qlinq_amt_service(bridge, wait_ms) < 0) {
      fprintf(stderr, "qlinq-amt: bridge service failed\n");
      failed = true;
      break;
    }

    int64_t now = clock_ms();
    if (now < 0) {
      failed = true;
      break;
    }
    if (opt.stats_ms != 0 && now >= next_stats) {
      print_stats(bridge, &opt, tsv, now - started_at, false);
      next_stats = now + opt.stats_ms;
    }
    if (opt.count_limit != 0) {
      qlinq_amt_stats_t s;
      if (qlinq_amt_get_stats(bridge, &s) && s.completed) {
        if (completed_at == 0)
          completed_at = now;
        if (now - completed_at >= (int64_t)opt.drain_ms)
          break;
      }
    }
  }

  int64_t shutdown_at = clock_ms();
  (void)qlinq_amt_shutdown(bridge,
                           stopping ? "signal shutdown" : "bridge complete");
  while (!qlinq_amt_is_drained(bridge)) {
    int64_t now = clock_ms();
    if (now < 0 || now - shutdown_at >= (int64_t)opt.drain_ms)
      break;
    (void)qlinq_amt_service(bridge, 5);
  }

  int64_t end_at = clock_ms();
  print_stats(bridge, &opt, tsv, end_at >= started_at ? end_at - started_at : 0,
              true);
  qlinq_amt_close(bridge);

  (void)sigaction(SIGINT, &prev_int, NULL);
  (void)sigaction(SIGTERM, &prev_term, NULL);
#ifdef SIGHUP
  (void)sigaction(SIGHUP, &prev_hup, NULL);
#endif
  if (tsv && fclose(tsv) != 0)
    failed = true;
  return failed ? 1 : 0;
}
