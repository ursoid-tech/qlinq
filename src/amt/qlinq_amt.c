#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "qlinq_amt.h"

#include "nanoamt/membership.h"
#include "nanoamt/openssl.h"
#include "nanoamt/posix.h"
#include "nanoamt/relay_posix.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define AMT_BRIDGE_DEFAULT_RECORDS 4096U
#define AMT_BRIDGE_DEFAULT_BYTES (64U * 1024U * 1024U)
#define AMT_BRIDGE_BATCH 64U
#define AMT_BRIDGE_MAX_FEC_RECORD 65535U
#define AMT_BRIDGE_MAX_IPV4_PAYLOAD 65507U
#define AMT_BRIDGE_MAX_IPV6_PAYLOAD 65487U
#define AMT_BRIDGE_RETRY_MS 500

typedef struct amt_queued_record {
  struct amt_queued_record *next;
  size_t size;
  uint8_t data[];
} amt_queued_record_t;

struct qlinq_amt {
  pthread_t owner_thread;
  qlinq_amt_direction_t direction;
  bool qlinq_listen;
  bool shutting_down;
  bool failed;
  qlinq_status_t failure_status;

  qlinq_context_t *context;
  qlinq_endpoint_t *endpoint;
  qlinq_stream_t *stream;
  qlinq_stream_config_t stream_cfg;
  char stream_name[QLINQ_STREAM_NAME_CAPACITY];
  bool fec_grouped_data;

  nanoamt_endpoint amt_endpoint;
  uint8_t inner_version;
  uint8_t source_ip[16];
  uint8_t group_ip[16];
  uint16_t udp_port;
  uint16_t source_port;
  uint16_t ip_id_seq;
  uint8_t synth_buf[65535];

  nanoamt_posix *gateway;
  nanoamt_relay_posix *relay;
  int64_t now_ms;
  int64_t reconcile_at_ms;
  int64_t retry_at_ms;
  bool relay_channel_wanted;

  size_t min_subscribers;
  bool eager_subscribe;
  uint64_t record_limit;
  size_t max_queued_records;
  size_t max_queued_bytes;

  amt_queued_record_t *queue_head;
  amt_queued_record_t *queue_tail;
  size_t queued_records;
  size_t queued_bytes;

  uint64_t next_sequence;
  uint64_t records_received;
  uint64_t bytes_received;
  uint64_t records_forwarded;
  uint64_t bytes_forwarded;
  uint64_t records_dropped;
  uint64_t amt_packets_rejected;
  uint64_t backpressure_events;
  uint64_t upstream_joins;
  uint64_t upstream_leaves;
  bool upstream_joined;
  bool completed;
  bool finish_sent;
};

static int64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return -1;
  int64_t ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  return ms > 0 ? ms : 1;
}

static bool owner_ok(const qlinq_amt_t *bridge) {
  return bridge && pthread_equal(bridge->owner_thread, pthread_self());
}

static bool is_zero(const uint8_t *p, size_t n) {
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++)
    acc |= p[i];
  return acc == 0;
}

static bool valid_unicast_ip(const uint8_t *ip, uint8_t version) {
  if (version == 4)
    return ip[0] != 0 && ip[0] < 224U;
  return ip[0] != 0xffU && !is_zero(ip, 16);
}

static bool valid_forwardable_group(const uint8_t *ip, uint8_t version) {
  if (version == 4) {
    if ((ip[0] & 0xf0U) != 0xe0U)
      return false;
    return !(ip[0] == 224U && ip[1] == 0 && ip[2] == 0);
  }
  return ip[0] == 0xffU && (ip[1] & 0x0fU) > 2U;
}

static bool parse_ip(const char *text, uint8_t out[16], uint8_t *version) {
  if (!text)
    return false;
  memset(out, 0, 16);
  if (inet_pton(AF_INET, text, out) == 1) {
    *version = 4;
    return true;
  }
  if (inet_pton(AF_INET6, text, out) == 1) {
    *version = 6;
    return true;
  }
  return false;
}

static void clear_queue(qlinq_amt_t *bridge) {
  while (bridge->queue_head) {
    amt_queued_record_t *node = bridge->queue_head;
    bridge->queue_head = node->next;
    free(node);
  }
  bridge->queue_tail = NULL;
  bridge->queued_records = 0;
  bridge->queued_bytes = 0;
}

static bool enqueue_record(qlinq_amt_t *bridge, const uint8_t *data,
                           size_t size) {
  if (bridge->record_limit != 0 &&
      bridge->records_received >= bridge->record_limit)
    return true;

  size_t max_payload = bridge->inner_version == 4 ? AMT_BRIDGE_MAX_IPV4_PAYLOAD
                                                  : AMT_BRIDGE_MAX_IPV6_PAYLOAD;
  if (bridge->direction == QLINQ_QLINQ_TO_AMT && size > max_payload) {
    bridge->records_dropped++;
    return true;
  }
  if (bridge->direction == QLINQ_AMT_TO_QLINQ && bridge->fec_grouped_data &&
      size > AMT_BRIDGE_MAX_FEC_RECORD) {
    bridge->amt_packets_rejected++;
    return true;
  }

  if (size > SIZE_MAX - sizeof(amt_queued_record_t) ||
      bridge->queued_records >= bridge->max_queued_records ||
      size > bridge->max_queued_bytes - bridge->queued_bytes) {
    bridge->records_dropped++;
    return false;
  }

  amt_queued_record_t *node = malloc(sizeof(*node) + size);
  if (!node) {
    bridge->failed = true;
    bridge->failure_status = QLINQ_STATUS_NO_MEMORY;
    return false;
  }
  node->next = NULL;
  node->size = size;
  if (size != 0)
    memcpy(node->data, data, size);

  if (bridge->queue_tail)
    bridge->queue_tail->next = node;
  else
    bridge->queue_head = node;
  bridge->queue_tail = node;

  bridge->queued_records++;
  bridge->queued_bytes += size;
  bridge->records_received++;
  bridge->bytes_received += size;
  return true;
}

/* compute internet checksum over header/payload words */
static uint16_t finish_checksum(uint32_t sum) {
  while (sum >> 16)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t)~sum;
}

static uint32_t add_checksum_bytes(uint32_t sum, const uint8_t *bytes,
                                   size_t len) {
  size_t i = 0;
  for (; i + 1U < len; i += 2U)
    sum += ((uint32_t)bytes[i] << 8) | bytes[i + 1U];
  if (i < len)
    sum += (uint32_t)bytes[i] << 8;
  return sum;
}

/* build inner IPv4 or IPv6 multicast UDP packet in userspace */
static size_t synthesize_multicast_udp(qlinq_amt_t *bridge,
                                       const uint8_t *payload, size_t size) {
  uint8_t *out = bridge->synth_buf;
  uint16_t udp_len = (uint16_t)(8U + size);

  if (bridge->inner_version == 4) {
    uint16_t total_len = (uint16_t)(28U + size);
    uint16_t id = ++bridge->ip_id_seq;
    memset(out, 0, 28U);
    out[0] = 0x45U;
    out[2] = (uint8_t)(total_len >> 8);
    out[3] = (uint8_t)total_len;
    out[4] = (uint8_t)(id >> 8);
    out[5] = (uint8_t)id;
    /* leave DF clear so nanoamt_relay can fragment oversized IPv4 packets */
    out[8] = 64U;
    out[9] = 17U;
    memcpy(out + 12U, bridge->source_ip, 4U);
    memcpy(out + 16U, bridge->group_ip, 4U);
    uint16_t ip_csum = finish_checksum(add_checksum_bytes(0, out, 20U));
    out[10] = (uint8_t)(ip_csum >> 8);
    out[11] = (uint8_t)ip_csum;

    out[20] = (uint8_t)(bridge->source_port >> 8);
    out[21] = (uint8_t)bridge->source_port;
    out[22] = (uint8_t)(bridge->udp_port >> 8);
    out[23] = (uint8_t)bridge->udp_port;
    out[24] = (uint8_t)(udp_len >> 8);
    out[25] = (uint8_t)udp_len;
    if (size != 0)
      memcpy(out + 28U, payload, size);

    uint32_t psum = 17U + udp_len;
    psum = add_checksum_bytes(psum, bridge->source_ip, 4U);
    psum = add_checksum_bytes(psum, bridge->group_ip, 4U);
    psum = add_checksum_bytes(psum, out + 20U, 8U + size);
    uint16_t ucsum = finish_checksum(psum);
    if (ucsum == 0)
      ucsum = 0xffffU;
    out[26] = (uint8_t)(ucsum >> 8);
    out[27] = (uint8_t)ucsum;
    return total_len;
  }

  memset(out, 0, 48U);
  out[0] = 0x60U;
  out[4] = (uint8_t)(udp_len >> 8);
  out[5] = (uint8_t)udp_len;
  out[6] = 17U;
  out[7] = 64U;
  memcpy(out + 8U, bridge->source_ip, 16U);
  memcpy(out + 24U, bridge->group_ip, 16U);
  out[40] = (uint8_t)(bridge->source_port >> 8);
  out[41] = (uint8_t)bridge->source_port;
  out[42] = (uint8_t)(bridge->udp_port >> 8);
  out[43] = (uint8_t)bridge->udp_port;
  out[44] = (uint8_t)(udp_len >> 8);
  out[45] = (uint8_t)udp_len;
  if (size != 0)
    memcpy(out + 48U, payload, size);

  uint32_t psum = 17U + udp_len;
  psum = add_checksum_bytes(psum, bridge->source_ip, 16U);
  psum = add_checksum_bytes(psum, bridge->group_ip, 16U);
  psum = add_checksum_bytes(psum, out + 40U, 8U + size);
  uint16_t ucsum = finish_checksum(psum);
  if (ucsum == 0)
    ucsum = 0xffffU;
  out[46] = (uint8_t)(ucsum >> 8);
  out[47] = (uint8_t)ucsum;
  return 48U + size;
}

static int relay_authorize(void *context, const nanoamt_endpoint *peer,
                           const nanoamt_memberships *requested,
                           const nanoamt_memberships *aggregate) {
  (void)peer;
  (void)requested;
  qlinq_amt_t *bridge = context;
  bridge->relay_channel_wanted =
      aggregate &&
      nanoamt_memberships_allows(aggregate, bridge->inner_version,
                                 bridge->group_ip, bridge->source_ip) != 0;
  return 0;
}

static void refresh_relay_membership(qlinq_amt_t *bridge, int64_t now_ms) {
  if (!bridge->relay)
    return;
  nanoamt_memberships *snap = NULL;
  if (nanoamt_relay_snapshot(nanoamt_relay_posix_core(bridge->relay), now_ms,
                             &snap) == 0) {
    bridge->relay_channel_wanted =
        snap &&
        nanoamt_memberships_allows(snap, bridge->inner_version,
                                   bridge->group_ip, bridge->source_ip) != 0;
  }
  nanoamt_memberships_free(snap);
}

static size_t current_qlinq_subscribers(qlinq_amt_t *bridge) {
  if (!bridge->stream || bridge->direction != QLINQ_AMT_TO_QLINQ)
    return 0;
  qlinq_stream_stats_t st = {0};
  if (!qlinq_stream_get_stats(bridge->stream, &st))
    return 0;
  return st.subscribers;
}

static bool open_gateway(qlinq_amt_t *bridge, int64_t now_ms) {
  nanoamt_config cfg = {.discovery = bridge->amt_endpoint,
                        .port = 0,
                        .ip_version = bridge->inner_version,
                        .ecn = 1,
                        .random_bytes = nanoamt_openssl_random};
  size_t addr_len = bridge->inner_version == 4 ? 4U : 16U;
  memcpy(cfg.source, bridge->source_ip, addr_len);
  memcpy(cfg.group, bridge->group_ip, addr_len);

  bridge->gateway = nanoamt_posix_open(&cfg, now_ms);
  if (!bridge->gateway)
    return false;
  bridge->upstream_joined = true;
  bridge->upstream_joins++;
  (void)nanoamt_posix_send(bridge->gateway, now_ms);
  return true;
}

static void close_gateway(qlinq_amt_t *bridge, int64_t now_ms,
                          bool count_leave) {
  if (!bridge->gateway)
    return;
  if (now_ms > 0) {
    (void)nanoamt_posix_leave(bridge->gateway, now_ms);
    (void)nanoamt_posix_send(bridge->gateway, now_ms);
  }
  nanoamt_posix_close(bridge->gateway);
  bridge->gateway = NULL;
  if (bridge->upstream_joined) {
    bridge->upstream_joined = false;
    if (count_leave)
      bridge->upstream_leaves++;
  }
}

static void reconcile_demand(qlinq_amt_t *bridge, int64_t now_ms) {
  if (bridge->shutting_down || bridge->completed || bridge->failed)
    return;

  if (bridge->direction == QLINQ_AMT_TO_QLINQ) {
    size_t subs = current_qlinq_subscribers(bridge);
    bool want = bridge->eager_subscribe || subs >= bridge->min_subscribers;
    if (want && !bridge->gateway && now_ms >= bridge->retry_at_ms) {
      if (!open_gateway(bridge, now_ms))
        bridge->retry_at_ms = now_ms + AMT_BRIDGE_RETRY_MS;
    } else if (!want && !bridge->eager_subscribe && bridge->gateway) {
      close_gateway(bridge, now_ms, true);
    }
    return;
  }

  /* QLINQ_QLINQ_TO_AMT: subscribe qlinq stream when AMT clients want (S,G) */
  nanoamt_relay_stats rstats = {0};
  nanoamt_relay_get_stats(nanoamt_relay_posix_core(bridge->relay), &rstats);
  bool want =
      bridge->eager_subscribe || (bridge->relay_channel_wanted &&
                                  rstats.clients >= bridge->min_subscribers);
  if (want && !bridge->stream) {
    bridge->stream = qlinq_subscribe(bridge->endpoint, &bridge->stream_cfg);
    if (bridge->stream) {
      bridge->upstream_joined = true;
      bridge->upstream_joins++;
    }
  } else if (!want && !bridge->eager_subscribe && bridge->stream) {
    qlinq_stream_close(bridge->stream);
    bridge->stream = NULL;
    bridge->upstream_joined = false;
    bridge->upstream_leaves++;
  }
}

static bool packet_matches_channel(const qlinq_amt_t *bridge,
                                   const nanoamt_packet *pkt) {
  size_t len = bridge->inner_version == 4 ? 4U : 16U;
  return pkt->protocol == 17U &&
         pkt->source.ip_version == bridge->inner_version &&
         pkt->destination.ip_version == bridge->inner_version &&
         pkt->destination.port == bridge->udp_port &&
         memcmp(pkt->source.ip, bridge->source_ip, len) == 0 &&
         memcmp(pkt->destination.ip, bridge->group_ip, len) == 0;
}

static void drain_qlinq_events(qlinq_amt_t *bridge) {
  qlinq_event_t ev;
  while (qlinq_next_event(bridge->context, &ev)) {
    if (ev.type == QLINQ_EVENT_RECORD &&
        bridge->direction == QLINQ_QLINQ_TO_AMT &&
        ev.stream == bridge->stream) {
      (void)enqueue_record(bridge, ev.record.data, ev.record.size);
    } else if (ev.type == QLINQ_EVENT_PEER_REJECTED && !bridge->qlinq_listen) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_STATE;
    } else if (ev.type == QLINQ_EVENT_ERROR && ev.status < 0) {
      bridge->failed = true;
      bridge->failure_status = ev.status;
    }
    qlinq_event_release(&ev);
  }
}

static void flush_forwarding_queue(qlinq_amt_t *bridge, int64_t now_ms) {
  if (bridge->failed)
    return;

  if (bridge->direction == QLINQ_AMT_TO_QLINQ) {
    if (!bridge->stream || current_qlinq_subscribers(bridge) == 0)
      return;
    for (size_t i = 0; i < AMT_BRIDGE_BATCH && bridge->queue_head; i++) {
      amt_queued_record_t *node = bridge->queue_head;
      qlinq_record_t rec = {.sequence = bridge->next_sequence,
                            .data = node->data,
                            .size = node->size,
                            .priority = 1};
      qlinq_send_result_t res = qlinq_stream_send(bridge->stream, &rec);
      if (res == QLINQ_SEND_WOULD_BLOCK || res == QLINQ_SEND_NO_SUBSCRIBERS) {
        if (res == QLINQ_SEND_WOULD_BLOCK)
          bridge->backpressure_events++;
        break;
      }
      if (res == QLINQ_SEND_INVALID || res == QLINQ_SEND_FAILED) {
        bridge->failed = true;
        bridge->failure_status = QLINQ_STATUS_IO;
        return;
      }
      bridge->next_sequence++;
      bridge->records_forwarded++;
      bridge->bytes_forwarded += node->size;
      bridge->queue_head = node->next;
      if (!bridge->queue_head)
        bridge->queue_tail = NULL;
      bridge->queued_records--;
      bridge->queued_bytes -= node->size;
      free(node);
    }
    return;
  }

  /* QLINQ_QLINQ_TO_AMT: synthesize inner IP/UDP packet and forward to AMT */
  if (!bridge->relay)
    return;
  for (size_t i = 0; i < AMT_BRIDGE_BATCH && bridge->queue_head; i++) {
    amt_queued_record_t *node = bridge->queue_head;
    size_t ip_len = synthesize_multicast_udp(bridge, node->data, node->size);
    int rc = nanoamt_relay_posix_forward(bridge->relay, now_ms,
                                         bridge->synth_buf, ip_len);
    if (rc == NANOAMT_RELAY_ERROR_LIMIT) {
      bridge->backpressure_events++;
      (void)nanoamt_relay_posix_send(bridge->relay, now_ms);
      break;
    }
    if (rc < 0) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_IO;
      return;
    }
    bridge->records_forwarded++;
    bridge->bytes_forwarded += node->size;
    bridge->queue_head = node->next;
    if (!bridge->queue_head)
      bridge->queue_tail = NULL;
    bridge->queued_records--;
    bridge->queued_bytes -= node->size;
    free(node);

    if (((i + 1U) & 15U) == 0)
      (void)nanoamt_relay_posix_send(bridge->relay, now_ms);
  }
  (void)nanoamt_relay_posix_send(bridge->relay, now_ms);
}

static void maybe_complete(qlinq_amt_t *bridge) {
  if (bridge->completed || bridge->record_limit == 0 ||
      bridge->records_forwarded < bridge->record_limit ||
      bridge->queued_records != 0)
    return;

  if (bridge->direction == QLINQ_AMT_TO_QLINQ && bridge->stream &&
      !bridge->finish_sent) {
    if (qlinq_stream_finish(bridge->stream) == QLINQ_STATUS_AGAIN)
      return;
    bridge->finish_sent = true;
  }
  bridge->completed = true;
}

qlinq_amt_t *qlinq_amt_open(const qlinq_amt_config_t *config) {
  if (!config ||
      (config->direction != QLINQ_AMT_TO_QLINQ &&
       config->direction != QLINQ_QLINQ_TO_AMT) ||
      !config->channel.source_address || !config->channel.group_address ||
      config->channel.udp_port == 0 || !config->qlinq_stream.name ||
      config->qlinq_stream.name[0] == '\0' ||
      strlen(config->qlinq_stream.name) >= QLINQ_STREAM_NAME_CAPACITY ||
      (config->amt_path_mtu != 0 &&
       (config->amt_path_mtu < 576U || config->amt_path_mtu > 65535U)) ||
      config->max_amt_clients > 1024U ||
      (config->linux_gateway_family != 0 &&
       config->linux_gateway_family != 4U &&
       config->linux_gateway_family != 6U)) {
    errno = EINVAL;
    return NULL;
  }

  uint8_t src_ip[16], grp_ip[16];
  uint8_t src_ver = 0, grp_ver = 0;
  if (!parse_ip(config->channel.source_address, src_ip, &src_ver) ||
      !parse_ip(config->channel.group_address, grp_ip, &grp_ver) ||
      src_ver != grp_ver || !valid_unicast_ip(src_ip, src_ver) ||
      !valid_forwardable_group(grp_ip, grp_ver)) {
    errno = EINVAL;
    return NULL;
  }

  if (config->direction == QLINQ_AMT_TO_QLINQ &&
      (!config->amt_address || config->amt_path_mtu != 0 ||
       config->max_amt_clients != 0 || config->linux_gateway_family != 0)) {
    errno = EINVAL;
    return NULL;
  }

  nanoamt_endpoint amt_ep = {0};
  const char *amt_addr = config->amt_address ? config->amt_address : "0.0.0.0";
  uint8_t outer_ver = 0;
  if (!parse_ip(amt_addr, amt_ep.ip, &outer_ver)) {
    errno = EINVAL;
    return NULL;
  }
  amt_ep.ip_version = outer_ver;
  amt_ep.port = config->amt_port ? config->amt_port : NANOAMT_PORT;
  if (config->direction == QLINQ_AMT_TO_QLINQ &&
      !valid_unicast_ip(amt_ep.ip, outer_ver)) {
    errno = EINVAL;
    return NULL;
  }

  /* validate flexicast vs reliable constraints before opening sockets */
  if (config->qlinq_endpoint.group_delivery.enabled) {
    if (config->qlinq_stream.delivery == QLINQ_DELIVERY_RELIABLE) {
      errno = EINVAL;
      return NULL;
    }
    if (config->direction == QLINQ_AMT_TO_QLINQ) {
      if (!config->qlinq_listen ||
          !config->qlinq_endpoint.group_delivery.group_address ||
          config->qlinq_endpoint.group_delivery.port == 0 ||
          !config->qlinq_endpoint.group_delivery.interface_address) {
        errno = EINVAL;
        return NULL;
      }
    } else {
      if (config->qlinq_listen ||
          config->qlinq_endpoint.group_delivery.group_address != NULL ||
          config->qlinq_endpoint.group_delivery.port != 0) {
        errno = EINVAL;
        return NULL;
      }
    }
  } else if (config->qlinq_endpoint.group_delivery.group_address != NULL ||
             config->qlinq_endpoint.group_delivery.port != 0 ||
             config->qlinq_endpoint.group_delivery.interface_address != NULL) {
    errno = EINVAL;
    return NULL;
  }

  int64_t now = monotonic_ms();
  if (now < 0)
    return NULL;

  qlinq_amt_t *bridge = calloc(1, sizeof(*bridge));
  if (!bridge)
    return NULL;

  bridge->owner_thread = pthread_self();
  bridge->direction = config->direction;
  bridge->qlinq_listen = config->qlinq_listen;
  bridge->now_ms = now;
  bridge->amt_endpoint = amt_ep;
  bridge->inner_version = src_ver;
  memcpy(bridge->source_ip, src_ip, 16);
  memcpy(bridge->group_ip, grp_ip, 16);
  bridge->udp_port = config->channel.udp_port;
  bridge->source_port =
      config->channel.source_port ? config->channel.source_port : 10000U;
  bridge->min_subscribers =
      config->min_subscribers ? config->min_subscribers : 1U;
  bridge->eager_subscribe = config->eager_subscribe;
  bridge->record_limit = config->record_limit;
  bridge->max_queued_records = config->max_queued_records
                                   ? config->max_queued_records
                                   : AMT_BRIDGE_DEFAULT_RECORDS;
  bridge->max_queued_bytes = config->max_queued_bytes
                                 ? config->max_queued_bytes
                                 : AMT_BRIDGE_DEFAULT_BYTES;

  strcpy(bridge->stream_name, config->qlinq_stream.name);
  bridge->stream_cfg = config->qlinq_stream;
  bridge->stream_cfg.name = bridge->stream_name;
  bridge->fec_grouped_data =
      bridge->stream_cfg.content_type == QLINQ_CONTENT_DATA &&
      (bridge->stream_cfg.delivery == QLINQ_DELIVERY_FIXEDRATE ||
       bridge->stream_cfg.delivery == QLINQ_DELIVERY_RATELESS);

  qlinq_context_config_t ctx_cfg = {.log_callback = config->log_callback,
                                    .log_user_data = config->log_user_data};
  bridge->context = qlinq_context_create(&ctx_cfg);
  if (!bridge->context) {
    errno = EINVAL;
    goto fail;
  }

  bridge->endpoint =
      config->qlinq_listen
          ? qlinq_listen(bridge->context, &config->qlinq_endpoint)
          : qlinq_connect(bridge->context, &config->qlinq_endpoint);
  if (!bridge->endpoint) {
    errno = EINVAL;
    goto fail;
  }

  if (bridge->direction == QLINQ_AMT_TO_QLINQ) {
    bridge->stream = qlinq_publish(bridge->endpoint, &bridge->stream_cfg);
    if (!bridge->stream) {
      errno = EINVAL;
      goto fail;
    }
    if (bridge->eager_subscribe && !open_gateway(bridge, now))
      goto fail;
  } else {
    nanoamt_relay_posix_config rcfg = {0};
    rcfg.listen = amt_ep;
    rcfg.input_capacity = 256U;
    rcfg.input_bytes = 4U * 1024U * 1024U;
    rcfg.relay.random_bytes = nanoamt_openssl_random;
    rcfg.relay.response_mac = nanoamt_openssl_response_mac;
    rcfg.relay.path_mtu = config->amt_path_mtu;
    rcfg.relay.max_clients = config->max_amt_clients;
    rcfg.relay.aggregate.max_groups = 16U;
    rcfg.relay.aggregate.max_sources = 16U;
    rcfg.relay.linux_gateway_family = config->linux_gateway_family;
    rcfg.relay.authorize = relay_authorize;
    rcfg.relay.authorize_context = bridge;
    bridge->relay = nanoamt_relay_posix_open(&rcfg, now);
    if (!bridge->relay)
      goto fail;
    if (bridge->eager_subscribe) {
      bridge->stream = qlinq_subscribe(bridge->endpoint, &bridge->stream_cfg);
      if (!bridge->stream) {
        errno = EINVAL;
        goto fail;
      }
      bridge->upstream_joined = true;
      bridge->upstream_joins++;
    }
  }

  return bridge;

fail: {
  int saved = errno;
  qlinq_amt_close(bridge);
  errno = saved ? saved : EINVAL;
  return NULL;
}
}

qlinq_status_t qlinq_amt_service(qlinq_amt_t *bridge, int timeout_ms) {
  if (!owner_ok(bridge) || !bridge->context || !bridge->endpoint)
    return QLINQ_STATUS_STATE;
  if (timeout_ms < -1)
    return QLINQ_STATUS_INVALID;
  if (bridge->failed)
    return bridge->failure_status;

  int64_t now = monotonic_ms();
  if (now < 0)
    return QLINQ_STATUS_IO;
  if (now < bridge->now_ms)
    now = bridge->now_ms;
  bridge->now_ms = now;

  drain_qlinq_events(bridge);
  if (bridge->direction == QLINQ_QLINQ_TO_AMT &&
      now >= bridge->reconcile_at_ms) {
    refresh_relay_membership(bridge, now);
    bridge->reconcile_at_ms = now + 1000;
  }
  reconcile_demand(bridge, now);

  if (bridge->gateway) {
    if (nanoamt_posix_send(bridge->gateway, now) < 0 ||
        nanoamt_posix_get_state(bridge->gateway) == NANOAMT_STATE_FAILED) {
      close_gateway(bridge, 0, false);
      bridge->retry_at_ms = now + AMT_BRIDGE_RETRY_MS;
    }
  }
  if (bridge->relay && nanoamt_relay_posix_send(bridge->relay, now) < 0)
    return QLINQ_STATUS_IO;

  flush_forwarding_queue(bridge, now);
  maybe_complete(bridge);
  if (bridge->failed)
    return bridge->failure_status;

  int amt_fd = -1;
  short amt_events = 0;
  int64_t amt_deadline = INT64_MAX;
  if (bridge->gateway) {
    amt_fd = nanoamt_posix_fd(bridge->gateway);
    amt_events =
        POLLIN | (nanoamt_posix_wants_write(bridge->gateway) ? POLLOUT : 0);
    amt_deadline = nanoamt_posix_next_timeout(bridge->gateway);
  } else if (bridge->direction == QLINQ_AMT_TO_QLINQ &&
             (bridge->eager_subscribe ||
              current_qlinq_subscribers(bridge) >= bridge->min_subscribers)) {
    amt_deadline = bridge->retry_at_ms;
  } else if (bridge->relay) {
    amt_fd = nanoamt_relay_posix_fd(bridge->relay);
    amt_events =
        POLLIN | (nanoamt_relay_posix_wants_write(bridge->relay) ? POLLOUT : 0);
    amt_deadline = nanoamt_relay_posix_next_timeout(bridge->relay);
    if (bridge->reconcile_at_ms < amt_deadline)
      amt_deadline = bridge->reconcile_at_ms;
  }

  int wait_ms = timeout_ms;
  if (amt_deadline != INT64_MAX) {
    int64_t rem = amt_deadline <= now ? 0 : amt_deadline - now;
    int t_wait = rem > INT_MAX ? INT_MAX : (int)rem;
    if (wait_ms < 0 || t_wait < wait_ms)
      wait_ms = t_wait;
  }
  if (bridge->queued_records != 0 &&
      ((bridge->direction == QLINQ_AMT_TO_QLINQ && bridge->stream &&
        qlinq_stream_is_writable(bridge->stream)) ||
       (bridge->direction == QLINQ_QLINQ_TO_AMT && bridge->relay &&
        !nanoamt_relay_posix_wants_write(bridge->relay)))) {
    wait_ms = 0;
  }

  short revents = 0;
  qlinq_status_t st =
      qlinq_service_fd(bridge->context, wait_ms, amt_fd, amt_events, &revents);
  if (st < 0)
    return st;

  now = monotonic_ms();
  if (now < 0)
    return QLINQ_STATUS_IO;
  if (now < bridge->now_ms)
    now = bridge->now_ms;
  bridge->now_ms = now;

  drain_qlinq_events(bridge);

  if (bridge->gateway) {
    if (revents & (POLLIN | POLLERR | POLLHUP)) {
      for (unsigned i = 0; i < AMT_BRIDGE_BATCH && bridge->gateway; i++) {
        nanoamt_packet pkt;
        int rc = nanoamt_posix_receive(bridge->gateway, now, &pkt);
        if (rc == NANOAMT_AGAIN)
          break;
        if (rc < 0) {
          close_gateway(bridge, 0, false);
          bridge->retry_at_ms = now + AMT_BRIDGE_RETRY_MS;
          break;
        }
        if (rc == NANOAMT_PACKET) {
          if (packet_matches_channel(bridge, &pkt))
            (void)enqueue_record(bridge, pkt.data, pkt.size);
          else
            bridge->amt_packets_rejected++;
        }
      }
    }
    if (bridge->gateway &&
        (nanoamt_posix_send(bridge->gateway, now) < 0 ||
         nanoamt_posix_get_state(bridge->gateway) == NANOAMT_STATE_FAILED)) {
      close_gateway(bridge, 0, false);
      bridge->retry_at_ms = now + AMT_BRIDGE_RETRY_MS;
    }
  } else if (bridge->relay) {
    if (revents & (POLLIN | POLLERR | POLLHUP)) {
      for (unsigned i = 0; i < AMT_BRIDGE_BATCH; i++) {
        int rc = nanoamt_relay_posix_receive(bridge->relay, now);
        if (rc == NANOAMT_AGAIN)
          break;
        if (rc < 0)
          return QLINQ_STATUS_IO;
        bridge->reconcile_at_ms = 0;
      }
    }
    if (now >= bridge->reconcile_at_ms) {
      refresh_relay_membership(bridge, now);
      bridge->reconcile_at_ms = now + 1000;
    }
  }

  reconcile_demand(bridge, now);
  flush_forwarding_queue(bridge, now);
  maybe_complete(bridge);

  return bridge->failed ? bridge->failure_status : QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_amt_flush(qlinq_amt_t *bridge) {
  if (!owner_ok(bridge) || !bridge->endpoint)
    return QLINQ_STATUS_STATE;
  int64_t now = monotonic_ms();
  if (now < 0)
    return QLINQ_STATUS_IO;
  if (now < bridge->now_ms)
    now = bridge->now_ms;
  bridge->now_ms = now;

  flush_forwarding_queue(bridge, now);
  if (bridge->failed)
    return bridge->failure_status;
  if (bridge->queued_records != 0)
    return QLINQ_STATUS_AGAIN;
  if (bridge->direction == QLINQ_AMT_TO_QLINQ)
    return qlinq_endpoint_flush(bridge->endpoint);
  if (bridge->relay && nanoamt_relay_posix_send(bridge->relay, now) < 0)
    return QLINQ_STATUS_IO;
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_amt_reload_credentials(qlinq_amt_t *bridge,
                                            const char *cert_file,
                                            const char *key_file) {
  if (!owner_ok(bridge) || !bridge->endpoint)
    return QLINQ_STATUS_STATE;
  return qlinq_endpoint_reload_credentials(bridge->endpoint, cert_file,
                                           key_file);
}

qlinq_status_t qlinq_amt_shutdown(qlinq_amt_t *bridge, const char *reason) {
  if (!owner_ok(bridge) || !bridge->endpoint)
    return QLINQ_STATUS_STATE;
  bridge->shutting_down = true;
  int64_t now = monotonic_ms();
  if (now > 0 && now < bridge->now_ms)
    now = bridge->now_ms;
  close_gateway(bridge, now, true);
  return qlinq_endpoint_shutdown(bridge->endpoint, reason);
}

bool qlinq_amt_is_drained(qlinq_amt_t *bridge) {
  if (!owner_ok(bridge) || !bridge->endpoint)
    return false;
  bool amt_done =
      !bridge->relay || !nanoamt_relay_posix_wants_write(bridge->relay);
  return bridge->queued_records == 0 && amt_done &&
         qlinq_endpoint_is_drained(bridge->endpoint);
}

bool qlinq_amt_get_stats(qlinq_amt_t *bridge, qlinq_amt_stats_t *stats) {
  if (!owner_ok(bridge) || !stats || !bridge->endpoint)
    return false;

  memset(stats, 0, sizeof(*stats));
  stats->records_received = bridge->records_received;
  stats->bytes_received = bridge->bytes_received;
  stats->records_forwarded = bridge->records_forwarded;
  stats->bytes_forwarded = bridge->bytes_forwarded;
  stats->records_dropped = bridge->records_dropped;
  stats->amt_packets_rejected = bridge->amt_packets_rejected;
  stats->backpressure_events = bridge->backpressure_events;
  stats->upstream_joins = bridge->upstream_joins;
  stats->upstream_leaves = bridge->upstream_leaves;
  stats->queued_records = bridge->queued_records;
  stats->queued_bytes = bridge->queued_bytes;
  stats->qlinq_subscribers = current_qlinq_subscribers(bridge);
  stats->upstream_joined =
      bridge->direction == QLINQ_AMT_TO_QLINQ
          ? (bridge->gateway && nanoamt_posix_is_joined(bridge->gateway) != 0)
          : bridge->upstream_joined;
  stats->completed = bridge->completed;

  if (bridge->relay) {
    nanoamt_relay_posix_stats io_st = {0};
    nanoamt_relay_stats core_st = {0};
    nanoamt_relay_posix_get_stats(bridge->relay, &io_st);
    nanoamt_relay_get_stats(nanoamt_relay_posix_core(bridge->relay), &core_st);
    stats->amt_clients = core_st.clients;
    stats->amt_send_errors = io_st.send_errors;
    stats->amt_mtu_drops = core_st.mtu_drops;
  }

  (void)qlinq_endpoint_get_stats(bridge->endpoint, &stats->qlinq);
  return true;
}

void qlinq_amt_close(qlinq_amt_t *bridge) {
  if (!bridge || !owner_ok(bridge))
    return;

  int64_t now = monotonic_ms();
  if (now > 0 && now < bridge->now_ms)
    now = bridge->now_ms;
  close_gateway(bridge, now, false);

  if (bridge->relay) {
    nanoamt_relay_posix_close(bridge->relay);
    bridge->relay = NULL;
  }
  if (bridge->context) {
    qlinq_context_destroy(bridge->context);
    bridge->context = NULL;
    bridge->endpoint = NULL;
    bridge->stream = NULL;
  }
  clear_queue(bridge);
  free(bridge);
}
