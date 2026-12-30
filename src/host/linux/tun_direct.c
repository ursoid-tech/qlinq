#include "cli_parse.h"
#include "qlinq.h"
#include "tun_control.h"
#include "tun_device.h"
#include "tun_packet.h"
#include "tun_policy.h"
#include "tun_receive_batch.h"
#include "tun_coalesce.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#define DEFAULT_TUN_MTU 1400U
#define PACKET_CAPACITY TUN_RX_PACKET_CAPACITY
#define RECEIVE_WRITE_BUDGET 2048U

typedef struct {
  uint8_t bytes[PACKET_CAPACITY];
  size_t size;
  uint64_t queued_us;
} packet_t;

typedef struct {
  bool listen;
  bool mock;
  bool tx_gso, rx_gro, media_detection;
  bool insecure;
  const char *bind;
  const char *interface_name;
  const char *ip;
  const char *track;
  const char *token;
  const char *cert;
  const char *key;
  const char *ca;
  const char *run_as;
  const char *peer_ip;
  const char *binds[QLINQ_MAX_PATHS];
  const char *bind_interfaces[QLINQ_MAX_PATHS];
  size_t bind_count;
  const char *uplinks[QLINQ_MAX_PATHS];
  size_t uplink_count;
  const char *routes[16];
  size_t route_count;
  uint64_t mtu;
  uint64_t stats_ms;
  uint32_t path_probe_interval_ms;
  uint64_t queue_ms;
  uint64_t parent_pid;
  int shutdown_fd;
  char peer[256];
  uint16_t port;
  uint64_t run_ms;
  qlinq_delivery_t delivery;
  qlinq_congestion_control_t congestion_control;
  const tun_policy_t *policy;
  qlinq_route_policy_t reliable_route_policy;
  qlinq_tls_group_policy_t tls_group_policy;
} options_t;

static volatile sig_atomic_t stopping;

static void stop_on_signal(int signal_number) {
  (void)signal_number;
  stopping = 1;
}

static uint64_t monotonic_ms(void) {
  return (uint64_t)qlinq_monotonic_ms();
}

static uint64_t monotonic_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000U + (uint64_t)ts.tv_nsec / 1000U;
}

static void usage(FILE *out, const char *program) {
  fprintf(
      out,
      "Usage: %s (--listen PORT | --peer HOST[:PORT]) --auth-token TOKEN "
      "[options]\n"
      "  --bind ADDRESS          Local IP (default: 0.0.0.0 or ::)\n"
      "  --interface NAME        TUN name (default: tun0)\n"
      "  --ip CIDR               TUN address (default: 10.8.0.1/24)\n"
      "  --peer-ip ADDRESS       Explicit IPv4 tunnel peer (--ip is a bare "
      "IP)\n"
      "  --mtu N                 Tunnel MTU, 1280..2000 (default: 1400)\n"
      "  --route CIDR            Add a subnet route (repeatable, no default)\n"
      "  --uplink NAME           Allow discovered paths on this interface\n"
      "  --stats-ms N            Emit JSON health snapshots periodically\n"
      "  --path-probe-ms N       Idle path probe interval (default: 0/off)\n"
      "  --queue-ms N            Local queue age limit (default: 100 ms)\n"
      "  --media-detect          Classify inner traffic for media delivery\n"
      "  --track NAME            Packet stream (default: tund/tun0)\n"
      "  --mode MODE             fixedrate/fec (default), rateless, reliable, "
      "datagram\n"
      "  --cc default|reno|pico|cubic|bbr (default: Reno; BBR enables pacing)\n"
      "  --cert FILE --key FILE  TLS identity (required on listener)\n"
      "  --tls-group-policy POLICY classical (default), prefer-hybrid, "
      "require-hybrid\n"
      "  --ca FILE               Trust store for verified peers\n"
      "  --insecure-no-verify    Disable certificate verification (tests "
      "only)\n"
      "  --run-as USER           Drop root privileges after TUN setup\n"
      "  --rx-gro                Try Linux TCP receive coalescing (default: "
      "off)\n"
      "  --tx-gso                Try Linux TCP transmit offloads (default: "
      "off)\n"
      "  --mock                  Generate/receive packets without a TUN\n"
      "  --run-ms N              Stop mock mode after N milliseconds\n",
      program);
}

static bool validate_options(const options_t *options, bool have_role);

static bool parse_options(int argc, char **argv, options_t *options) {
  *options = (options_t){.shutdown_fd = -1,
                         .interface_name = "tun0",
                         .ip = "10.8.0.1/24",
                         .track = "tund/tun0",
                         .port = 8888,
                         .mtu = DEFAULT_TUN_MTU,
                         .queue_ms = 100,
                         .delivery = QLINQ_DELIVERY_FIXEDRATE};
  bool have_role = false;
  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (strcmp(arg, "--help") == 0) {
      usage(stdout, argv[0]);
      exit(0);
    }
    if (strcmp(arg, "--media-detect") == 0) {
      options->media_detection = true;
    } else if (strcmp(arg, "--rx-gro") == 0) {
      options->rx_gro = true;
    } else if (strcmp(arg, "--tx-gso") == 0) {
      options->tx_gso = true;
    } else if (strcmp(arg, "--mock") == 0) {
      options->mock = true;
    } else if (strcmp(arg, "--insecure-no-verify") == 0) {
      options->insecure = true;
    } else {
      if (++i >= argc)
        return false;
      const char *value = argv[i];
      if (strcmp(arg, "--listen") == 0) {
        uint64_t port;
        if (have_role || !cli_parse_u64(value, UINT16_MAX, &port) || port == 0)
          return false;
        options->listen = have_role = true;
        options->port = (uint16_t)port;
      } else if (strcmp(arg, "--peer") == 0) {
        if (have_role ||
            !cli_parse_endpoint(value, options->peer, sizeof(options->peer),
                                &options->port, NULL))
          return false;
        have_role = true;
      } else if (strcmp(arg, "--bind") == 0) {
        if (options->bind_count == QLINQ_MAX_PATHS)
          return false;
        options->bind = value;
        options->binds[options->bind_count++] = value;
      } else if (strcmp(arg, "--uplink") == 0) {
        if (options->uplink_count == QLINQ_MAX_PATHS || !value[0] ||
            strlen(value) >= IFNAMSIZ)
          return false;
        for (size_t j = 0; j < options->uplink_count; j++)
          if (strcmp(options->uplinks[j], value) == 0)
            return false;
        options->uplinks[options->uplink_count++] = value;
      } else if (strcmp(arg, "--peer-ip") == 0) {
        options->peer_ip = value;
      } else if (strcmp(arg, "--route") == 0) {
        if (options->route_count == 16)
          return false;
        options->routes[options->route_count++] = value;
      } else if (strcmp(arg, "--mtu") == 0) {
        if (!cli_parse_u64(value, 2000, &options->mtu) || options->mtu < 1280)
          return false;
      } else if (strcmp(arg, "--stats-ms") == 0) {
        if (!cli_parse_u64(value, UINT32_MAX, &options->stats_ms) ||
            options->stats_ms < 50)
          return false;
      } else if (strcmp(arg, "--queue-ms") == 0) {
        if (!cli_parse_u64(value, 60000, &options->queue_ms) ||
            options->queue_ms == 0)
          return false;
      } else if (strcmp(arg, "--path-probe-ms") == 0) {
        uint64_t parsed;
        if (!cli_parse_u64(value, UINT32_MAX, &parsed))
          return false;
        options->path_probe_interval_ms = (uint32_t)parsed;
      } else if (strcmp(arg, "--parent-pid") == 0) {
        if (!cli_parse_u64(value, INT32_MAX, &options->parent_pid) ||
            options->parent_pid == 0)
          return false;
      } else if (strcmp(arg, "--interface") == 0) {
        options->interface_name = value;
      } else if (strcmp(arg, "--ip") == 0) {
        options->ip = value;
      } else if (strcmp(arg, "--track") == 0) {
        options->track = value;
      } else if (strcmp(arg, "--auth-token") == 0) {
        options->token = value;
      } else if (strcmp(arg, "--cert") == 0) {
        options->cert = value;
      } else if (strcmp(arg, "--key") == 0) {
        options->key = value;
      } else if (strcmp(arg, "--tls-group-policy") == 0) {
        if (!qlinq_tls_group_policy_parse(value, &options->tls_group_policy))
          return false;
      } else if (strcmp(arg, "--ca") == 0) {
        options->ca = value;
      } else if (strcmp(arg, "--run-as") == 0) {
        options->run_as = value;
      } else if (strcmp(arg, "--run-ms") == 0) {
        if (!cli_parse_u64(value, UINT32_MAX, &options->run_ms) ||
            options->run_ms == 0)
          return false;
      } else if (strcmp(arg, "--mode") == 0) {
        if (!cli_parse_delivery(value, &options->delivery))
          return false;
      } else if (strcmp(arg, "--cc") == 0) {
        if (!cli_parse_congestion_control(value, &options->congestion_control))
          return false;
      } else {
        return false;
      }
    }
  }
  if (!options->token)
    options->token = getenv("QLINQ_AUTH_TOKEN");
  return validate_options(options, have_role);
}

static bool validate_options(const options_t *options, bool have_role) {
  if (!have_role || !options->interface_name || !options->ip ||
      !options->track || !options->token)
    return false;
  if (options->mtu < 1280 || options->mtu > 2000 || options->queue_ms == 0 ||
      options->queue_ms > 60000 || options->port == 0)
    return false;
  if (options->peer_ip) {
    struct in_addr local, peer;
    if (inet_pton(AF_INET, options->ip, &local) != 1 ||
        inet_pton(AF_INET, options->peer_ip, &peer) != 1 ||
        local.s_addr == peer.s_addr)
      return false;
  }
  for (size_t i = 0; i < options->route_count; i++) {
    uint32_t network, mask;
    struct in_addr remote;
    if (!options->peer_ip ||
        !cli_parse_ipv4_cidr(options->routes[i], &network, &mask))
      return false;
    if (!options->listen && inet_pton(AF_INET, options->peer, &remote) == 1 &&
        (ntohl(remote.s_addr) & mask) == network) {
      fprintf(stderr, "route would capture the transport peer\n");
      return false;
    }
  }
  if (options->policy && options->policy->class_count > TUN_POLICY_MAX_CLASSES)
    return false;
  return options->token[0] && strlen(options->token) <= UINT16_MAX &&
         strlen(options->interface_name) < IFNAMSIZ &&
         strlen(options->track) > 0 &&
         strlen(options->track) < QLINQ_STREAM_NAME_CAPACITY &&
         (options->cert != NULL) == (options->key != NULL) &&
         (!options->listen || options->cert != NULL) &&
         (options->insecure || options->cert != NULL) &&
         (!options->run_ms || options->mock);
}

static bool drop_privileges(const char *name, bool keep_net_raw,
                            bool keep_bind_service) {
  struct passwd *account = getpwnam(name);
  if (!account || account->pw_uid == 0) {
    fprintf(stderr, "--run-as must name an existing unprivileged user\n");
    return false;
  }
#ifdef __linux__
  bool keep_caps = keep_net_raw || keep_bind_service;
  if (keep_caps && prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) {
    perror("keeping capabilities");
    return false;
  }
#else
  (void)keep_net_raw;
  (void)keep_bind_service;
#endif
  if (setgroups(0, NULL) != 0 || setgid(account->pw_gid) != 0 ||
      setuid(account->pw_uid) != 0) {
    perror("dropping privileges");
    return false;
  }
#ifdef __linux__
  if (keep_caps) {
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0};
    struct __user_cap_data_struct available[2] = {{0}}, data[2] = {{0}};
    if (syscall(SYS_capget, &hdr, available) != 0) {
      perror("reading retained capabilities");
      return false;
    }
    if (keep_bind_service &&
        !(available[CAP_TO_INDEX(CAP_NET_BIND_SERVICE)].permitted &
          CAP_TO_MASK(CAP_NET_BIND_SERVICE))) {
      fprintf(stderr, "privileged listener recovery requires permitted "
                      "CAP_NET_BIND_SERVICE\n");
      return false;
    }
    const int caps[] = {CAP_NET_RAW, CAP_NET_BIND_SERVICE};
    const bool wanted[] = {keep_net_raw, keep_bind_service};
    for (size_t i = 0; i < 2; i++) {
      if (!wanted[i])
        continue;
      unsigned index = CAP_TO_INDEX(caps[i]);
      uint32_t mask = (uint32_t)CAP_TO_MASK(caps[i]);
      /* never add capabilities outside the original permitted set */
      data[index].permitted |= available[index].permitted & mask;
      data[index].effective |= available[index].permitted & mask;
    }
    if (syscall(SYS_capset, &hdr, data) != 0 ||
        prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0) {
      perror("retaining network capabilities");
      return false;
    }
  }
#endif
  return true;
}

static bool listener_needs_bind_capability(const options_t *options) {
  if (!options->listen)
    return false;
  unsigned first_unprivileged = 1024;
#ifdef __linux__
  FILE *file = fopen("/proc/sys/net/ipv4/ip_unprivileged_port_start", "r");
  if (file) {
    unsigned value;
    if (fscanf(file, "%u", &value) == 1 && value <= 65536)
      first_unprivileged = value;
    fclose(file);
  }
#endif
  return options->port < first_unprivileged;
}

static bool set_nonblocking(int fd) {
  int flags = fcntl(fd, F_GETFL);
  return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

typedef struct {
  tun_rx_batch_t *queue;
  qlinq_stream_t *subscriber;
  int fd;
  size_t mtu, write_budget;
  uint64_t received, bytes;
  bool write_blocked, stopped, failed, vnet, coalesce;
  uint64_t write_calls, written_packets, aggregates, coalesced_packets,
      copied_bytes;
} tunnel_receiver_t;

static ssize_t write_receive_packet(tunnel_receiver_t *receiver,
                                    const void *data, size_t size) {
  receiver->write_calls++;
  return receiver->vnet ? tun_write_vnet(receiver->fd, data, size)
                        : tun_write(receiver->fd, data, size);
}

static void begin_receive_batch(tunnel_receiver_t *receiver) {
  (void)tun_rx_batch_begin(receiver->queue);
  receiver->write_budget = RECEIVE_WRITE_BUDGET;
  receiver->write_blocked = false;
}

/* consume owned storage only after whole-packet writes; bound syscalls */
static bool flush_packets(tunnel_receiver_t *receiver, uint64_t now_ms) {
  if (receiver->failed)
    return false;
  if (!receiver->queue->count)
    return true;
  tun_rx_batch_expire(receiver->queue, now_ms);
  tun_rx_view_t view;
  while (receiver->queue->count && !receiver->write_blocked &&
         receiver->write_budget &&
         tun_rx_batch_peek(receiver->queue, now_ms, &view)) {
    receiver->write_budget--;
    uint8_t header_scratch[TUN_COALESCE_HEADER_CAPACITY];
    struct iovec iov[TUN_RX_BATCH_CAPACITY + 1];
    size_t iov_count = 0;
    tun_coalesce_output_t output = {.packet = view.packet, .count = 1};
    if (receiver->coalesce) {
      tun_packet_view_t packets[TUN_RX_BATCH_CAPACITY];
      size_t count = 0;
      while (count < receiver->queue->count) {
        const tun_rx_slot_t *slot =
            &receiver->queue->slots[(receiver->queue->head + count) %
                                    TUN_RX_BATCH_CAPACITY];
        if (slot->batch_id != view.batch_id)
          break;
        packets[count++] = (tun_packet_view_t){.data = slot->bytes,
                                               .size = slot->size,
                                               .header_size = slot->header_size,
                                               .version = slot->version};
        if (slot->end_of_batch)
          break;
      }
      if (count > 1) {
        (void)tun_coalesce_iov(packets, count, header_scratch, iov,
                               TUN_RX_BATCH_CAPACITY + 1,
                               TUN_RX_AGGREGATE_CAPACITY, &output, &iov_count);
      }
    }
    ssize_t written;
    if (output.count > 1) {
      receiver->write_calls++;
      receiver->copied_bytes += iov[0].iov_len;
      written = tun_write_offload_iov(receiver->fd, iov, iov_count,
                                      output.packet.size, &output.offload);
    } else
      written = write_receive_packet(receiver, output.packet.data,
                                     output.packet.size);
    if (written < 0 && errno == EINTR)
      continue;
    if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      receiver->write_blocked = true;
      return true;
    }
    if (written != (ssize_t)output.packet.size) {
      fprintf(stderr, "queued TUN packet write failed: %s\n",
              written < 0 ? strerror(errno) : "short write");
      receiver->failed = true;
      return false;
    }
    receiver->written_packets += output.count;
    if (output.count > 1) {
      receiver->aggregates++;
      receiver->coalesced_packets += output.count;
    }
    for (size_t i = 0; i < output.count; i++)
      tun_rx_batch_consume(receiver->queue);
  }
  return true;
}

static bool end_receive_batch(tunnel_receiver_t *receiver, uint64_t now_ms) {
  tun_rx_batch_end(receiver->queue);
  return receiver->fd < 0 || flush_packets(receiver, now_ms);
}

/* use earliest batch expiry for poll wakeups to avoid EAGAIN spinning */
static int receive_poll_timeout(tunnel_receiver_t *receiver, int timeout_ms,
                                uint64_t now_ms) {
  uint64_t deadline;
  if (tun_rx_batch_deadline(receiver->queue, &deadline)) {
    uint64_t remaining = deadline > now_ms ? deadline - now_ms : 0;
    if (remaining < (uint64_t)timeout_ms)
      timeout_ms = (int)remaining;
  }
  return timeout_ms;
}

/* borrow immediate records when queue is empty; copy retained packets */
static bool receive_packet(void *data, const qlinq_event_t *event) {
  tunnel_receiver_t *receiver = data;
  if (receiver->stopped || event->stream != receiver->subscriber)
    return true;
  if (receiver->failed)
    return false;
  tun_packet_config_t config = {.mtu = receiver->mtu,
                                .max_packet_size = PACKET_CAPACITY};
  tun_packet_input_t input = {.data = event->record.data,
                              .size = event->record.size,
                              .origin = TUN_PACKET_FROM_PEER};
  tun_packet_output_t output;
  tun_packet_result_t processed =
      tun_packet_process(&config, &input, &output, 1);
  if (processed.status != TUN_PACKET_OK) {
    receiver->queue->dropped++;
    return true;
  }
  const tun_packet_view_t *packet = &output.packet;
  receiver->received++;
  receiver->bytes += packet->size;
  if (receiver->fd < 0)
    return true;
  uint64_t now_ms = monotonic_ms();
  bool candidate = receiver->coalesce && tun_coalesce_candidate(packet);
  if (receiver->coalesce && (receiver->queue->count || candidate)) {
    /* copy before callback returns; flush on pressure or incompatible prefix */
    if (receiver->queue->count && !flush_packets(receiver, now_ms))
      return false;
    bool incompatible = false;
    size_t head_size = packet->size;
    if (receiver->queue->open_has_packets) {
      const tun_rx_slot_t *head =
          &receiver->queue->slots[receiver->queue->open_head];
      const tun_rx_slot_t *tail =
          &receiver->queue
               ->slots[(receiver->queue->head + receiver->queue->count - 1) %
                       TUN_RX_BATCH_CAPACITY];
      tun_packet_view_t previous = {.data = tail->bytes, .size = tail->size};
      head_size = head->size;
      incompatible =
          tail->size < head_size || !tun_coalesce_pair(&previous, packet);
    }
    if (incompatible ||
        receiver->queue->count == receiver->queue->limits.packets ||
        packet->size > receiver->queue->limits.bytes - receiver->queue->bytes) {
      tun_rx_batch_end(receiver->queue);
      if (!flush_packets(receiver, now_ms))
        return false;
      (void)tun_rx_batch_begin(receiver->queue);
      head_size = packet->size;
    }
    (void)tun_rx_batch_push(receiver->queue, packet, now_ms);
    if (!candidate || packet->size < head_size) {
      tun_rx_batch_end(receiver->queue);
      if (!flush_packets(receiver, now_ms))
        return false;
      (void)tun_rx_batch_begin(receiver->queue);
      return true;
    }
    return flush_packets(receiver, now_ms);
  }
  if (!flush_packets(receiver, now_ms))
    return false;
  if (receiver->queue->count || receiver->write_blocked ||
      !receiver->write_budget) {
    (void)tun_rx_batch_push(receiver->queue, packet, now_ms);
    return true;
  }
  ssize_t written = -1;
  while (receiver->write_budget) {
    receiver->write_budget--;
    written = write_receive_packet(receiver, packet->data, packet->size);
    if (written >= 0 || errno != EINTR)
      break;
  }
  if (written < 0 &&
      (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
    receiver->write_blocked = errno != EINTR;
    (void)tun_rx_batch_push(receiver->queue, packet, now_ms);
    return true;
  }
  if (written != (ssize_t)packet->size) {
    fprintf(stderr, "direct TUN packet write failed: %s\n",
            written < 0 ? strerror(errno) : "short write");
    receiver->failed = true;
    return false;
  }
  receiver->written_packets++;
  return true;
}

static void make_mock_packet(packet_t *packet, uint64_t sequence) {
  packet->size = 64;
  memset(packet->bytes, 0, packet->size);
  packet->bytes[0] = 0x45;
  packet->bytes[2] = 0;
  packet->bytes[3] = (uint8_t)packet->size;
  packet->bytes[8] = 64;
  packet->bytes[9] = 17;
  uint16_t udp[] = {htons(8999), htons(9000),
                    htons((uint16_t)(packet->size - 20)), 0};
  memcpy(packet->bytes + 20, udp, sizeof(udp));
  memcpy(packet->bytes + 28, &sequence, sizeof(sequence));
}

typedef struct {
  tun_segment_t plan;
  uint64_t queued_us, read_calls, frames, gso_reads, gso_packets, checksums,
      dropped;
  bool vnet, offload;
} tunnel_transmitter_t;

static void expire_transmit(tunnel_transmitter_t *tx, uint64_t now,
                            uint64_t max_age) {
  if (tx->plan.pending && now - tx->queued_us >= max_age)
    tx->dropped += tun_segment_cancel(&tx->plan);
}

/* read and segment TUN transmit frames */
static ssize_t read_transmit(tunnel_transmitter_t *tx, int fd, uint8_t *frame,
                             packet_t *packet, tun_packet_output_t *output,
                             const tun_packet_config_t *config, uint64_t now) {
  if (!tx->offload) {
    tx->read_calls++;
    tun_offload_t metadata = {0};
    ssize_t n = tx->vnet ? tun_read_vnet(fd, packet->bytes,
                                         sizeof(packet->bytes), &metadata)
                         : tun_read(fd, packet->bytes, sizeof(packet->bytes));
    if (n > 0 && tx->vnet &&
        ((metadata.flags & ~TUN_CSUM_VALID) != 0 || metadata.gso_type ||
         metadata.gso_size)) {
      tx->dropped++;
      errno = EBADMSG;
      return -1;
    }
    if (n > 0)
      tx->frames++;
    packet->queued_us = now;
    return n;
  }
  if (!tx->plan.pending) {
    tun_offload_t metadata;
    tx->read_calls++;
    ssize_t n = tun_read_vnet(fd, frame, TUN_TX_FRAME_CAPACITY + 1, &metadata);
    if (n <= 0) {
      if (n < 0 && errno == EBADMSG)
        tx->dropped++;
      return n;
    }
    tx->frames++;
    tun_packet_input_t input = {
        .data = frame, .size = (size_t)n, .origin = TUN_PACKET_FROM_DEVICE};
    if (!tun_segment_prepare(&tx->plan, config, &input, &metadata)) {
      tx->dropped++;
      errno = EBADMSG;
      return -1;
    }
    tx->queued_us = now;
    if (tx->plan.segmented)
      tx->gso_reads++;
  }
  bool segmented = tx->plan.segmented;
  tun_packet_result_t result =
      tun_segment_next(&tx->plan, segmented ? packet->bytes : frame,
                       sizeof(packet->bytes), output);
  if (result.status != TUN_PACKET_OK) {
    tx->dropped += tun_segment_cancel(&tx->plan);
    errno = EBADMSG;
    return -1;
  }
  if (segmented)
    tx->gso_packets++;
  if (tx->plan.partial)
    tx->checksums++;
  packet->queued_us = tx->queued_us;
  return (ssize_t)output->packet.size;
}

static void print_tls(qlinq_endpoint_t *endpoint, uint32_t peer_id,
                      qlinq_tls_group_policy_t policy) {
  printf("\"tls_group_policy\":\"%s\",\"peer_id\":%u,\"tls\":",
         qlinq_tls_group_policy_name(policy), peer_id);
  qlinq_peer_info_t peer;
  if (!peer_id || !qlinq_endpoint_get_peer(endpoint, peer_id, &peer)) {
    fputs("null", stdout);
    return;
  }
  const qlinq_tls_info_t *tls = &peer.tls;
  printf("{\"complete\":%s,\"policy_accepted\":%s,\"selected_group\":%u,"
         "\"verify_peer\":%s,\"selected_group_name\":",
         tls->complete ? "true" : "false",
         tls->policy_accepted ? "true" : "false", tls->selected_group,
         tls->verify_peer ? "true" : "false");
  tj_quote(stdout, tls->selected_group_name);
  fputs(",\"exchange\":", stdout);
  tj_quote(stdout, tls->exchange == QLINQ_TLS_EXCHANGE_HYBRID      ? "hybrid"
                   : tls->exchange == QLINQ_TLS_EXCHANGE_CLASSICAL ? "classical"
                   : tls->exchange == QLINQ_TLS_EXCHANGE_REJECTED  ? "rejected"
                                                                   : "pending");
  fputs(",\"handshake\":", stdout);
  tj_quote(stdout, tls->handshake == QLINQ_TLS_HANDSHAKE_FULL  ? "full"
                   : tls->handshake == QLINQ_TLS_HANDSHAKE_PSK ? "psk"
                                                               : "pending");
  fputs(",\"local_hybrid_capability\":", stdout);
  tj_quote(stdout,
           tls->local_hybrid_capability == QLINQ_TLS_HYBRID_AVAILABLE
               ? "available"
           : tls->local_hybrid_capability == QLINQ_TLS_HYBRID_UNAVAILABLE
               ? "unavailable"
               : "not-probed");
  fputs(",\"local_hybrid_reason\":", stdout);
  tj_quote(stdout, tls->local_hybrid_reason);
  fputs(",\"rejection_reason\":", stdout);
  tj_quote(stdout, tls->rejection_reason);
  putchar('}');
}

static void print_stats(qlinq_endpoint_t *endpoint, uint32_t peer_id,
                        qlinq_tls_group_policy_t policy, const char *state,
                        uint64_t sent, uint64_t received, uint64_t tx_bytes,
                        uint64_t rx_bytes, double tx_rate, double rx_rate,
                        uint64_t dropped, const tunnel_transmitter_t *tx,
                        const tunnel_receiver_t *rx,
                        const tun_policy_t *route_policy,
                        const tun_policy_stats_t *policy_stats) {
  qlinq_endpoint_stats_t stats = {0};
  qlinq_endpoint_get_stats(endpoint, &stats);
  bool have_active_path = false;
  for (size_t i = 0; i < QLINQ_MAX_PATHS; i++) {
    qlinq_path_info_t path;
    if (qlinq_endpoint_get_path(endpoint, i, &path) &&
        path.state == QLINQ_PATH_ACTIVE)
      have_active_path = true;
  }
  if (strcmp(state, "connected") == 0 && !have_active_path)
    state = "degraded";
  printf("QLINQ_STATUS {\"sample_time_ms\":%llu,",
         (unsigned long long)monotonic_ms());
  print_tls(endpoint, peer_id, policy);
  printf(",\"state\":\"%s\",\"sent\":%llu,\"received\":%llu,"
         "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_mbps\":%.3f,"
         "\"rx_mbps\":%.3f,\"dropped\":%llu,"
         "\"fec_recovered\":%llu,\"fec_decoded\":%llu,\"fec_lost\":%llu,"
         "\"reconnects\":%llu,"
         "\"queued_bytes\":%zu,\"tx_gso_active\":%s,"
         "\"rx_gro_active\":%s,\"rx_tun_writes\":%llu,"
         "\"rx_written_packets\":%llu,\"rx_aggregates\":%llu,"
         "\"rx_coalesced_packets\":%llu,\"rx_aggregate_copy_bytes\":%llu,"
         "\"tx_tun_reads\":%llu,\"tx_tun_frames\":%llu,"
         "\"tx_gso_reads\":%llu,\"tx_gso_packets\":%llu,"
         "\"tx_csum_packets\":%llu,\"tx_gso_pending_packets\":%zu,"
         "\"topology_generation\":%llu,\"route_policy_generation\":%u,"
         "\"configured_uplink_mask\":%u,\"active_uplink_mask\":%u,"
         "\"scheduler\":",
         state, (unsigned long long)sent, (unsigned long long)received,
         (unsigned long long)tx_bytes, (unsigned long long)rx_bytes, tx_rate,
         rx_rate, (unsigned long long)dropped,
         (unsigned long long)stats.fec_objects_recovered,
         (unsigned long long)stats.fec_objects_decoded,
         (unsigned long long)stats.fec_objects_lost,
         (unsigned long long)stats.reconnect_attempts, stats.queued_bytes,
         tx->offload ? "true" : "false", rx->coalesce ? "true" : "false",
         (unsigned long long)rx->write_calls,
         (unsigned long long)rx->written_packets,
         (unsigned long long)rx->aggregates,
         (unsigned long long)rx->coalesced_packets,
         (unsigned long long)rx->copied_bytes,
         (unsigned long long)tx->read_calls, (unsigned long long)tx->frames,
         (unsigned long long)tx->gso_reads, (unsigned long long)tx->gso_packets,
         (unsigned long long)tx->checksums, tun_segment_remaining(&tx->plan),
         (unsigned long long)stats.topology_generation,
         route_policy->generation, stats.configured_uplink_mask,
         stats.active_uplink_mask);
  tj_quote(stdout, route_policy->scheduler);
  printf(",\"media_detection\":%s,\"policy_enabled\":%s,"
         "\"policy_malformed_drops\":%llu,"
         "\"policy_fragment_drops\":%llu,"
         "\"policy_rule_drops\":%llu,"
         "\"policy_no_allowed_path_drops\":%llu,"
         "\"policy_queue_age_drops\":%llu,"
         "\"classes\":[",
         route_policy->media_detection ? "true" : "false",
         route_policy->enabled ? "true" : "false",
         (unsigned long long)policy_stats->malformed_drops,
         (unsigned long long)policy_stats->fragment_drops,
         (unsigned long long)policy_stats->rule_drops,
         (unsigned long long)policy_stats->no_allowed_path_drops,
         (unsigned long long)policy_stats->queue_age_drops);
  if (route_policy->enabled) {
    for (size_t i = 0; i < route_policy->class_count; i++) {
      const tun_policy_class_t *cls = &route_policy->classes[i];
      const tun_policy_class_stats_t *cs = &policy_stats->classes[i];
      printf("%s{\"name\":", i ? "," : "");
      tj_quote(stdout, cls->name);
      printf(",\"priority\":%u,\"allowed_uplink_mask\":%u,"
             "\"admitted\":%llu,\"sent\":%llu,\"tx_bytes\":%llu,"
             "\"dropped\":%llu,\"dropped_no_allowed_path\":%llu,"
             "\"dropped_queue_age\":%llu,\"dropped_queue_full\":%llu,"
             "\"deferred\":%llu}",
             (unsigned)cls->priority, cls->allowed_uplinks,
             (unsigned long long)cs->admitted_packets,
             (unsigned long long)cs->sent_packets,
             (unsigned long long)cs->tx_bytes,
             (unsigned long long)cs->dropped_packets,
             (unsigned long long)cs->dropped_no_allowed_path,
             (unsigned long long)cs->dropped_queue_age,
             (unsigned long long)cs->dropped_queue_full,
             (unsigned long long)cs->deferred_packets);
    }
  }
  fputs("],\"paths\":[", stdout);
  bool first = true;
  for (size_t i = 0; i < QLINQ_MAX_PATHS; i++) {
    qlinq_path_info_t path;
    if (!qlinq_endpoint_get_path(endpoint, i, &path))
      continue;
    char interface_name[64];
    tun_resolve_interface_name(path.local_address, path.interface_name,
                               interface_name);
    printf("%s{\"interface\":", first ? "" : ",");
    tj_quote(stdout, interface_name);
    printf(",\"address\":");
    tj_quote(stdout, path.local_address);
    if (path.uplink_id < QLINQ_MAX_PATHS)
      printf(",\"uplink_id\":%u", (unsigned)path.uplink_id);
    printf(",\"egress_confined\":%s,\"incarnation\":%llu,"
           "\"active\":%s,\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"rtt_ms\":%u,"
           "\"packets_lost\":%llu,\"congestion_window_bytes\":%u,"
           "\"bytes_in_flight\":%u}",
           path.egress_confined ? "true" : "false",
           (unsigned long long)path.incarnation,
           path.state == QLINQ_PATH_ACTIVE ? "true" : "false",
           (unsigned long long)path.bytes_sent,
           (unsigned long long)path.bytes_received, path.smoothed_rtt_ms,
           (unsigned long long)path.packets_lost, path.congestion_window_bytes,
           path.bytes_in_flight);
    first = false;
  }
  fputs("]", stdout);
  printf(",\"publish_backpressure\":%llu",
         (unsigned long long)stats.publish_backpressure);
  printf(",\"publish_partial\":%llu",
         (unsigned long long)stats.publish_partial);
  printf(",\"datagram_admission_waits\":%llu",
         (unsigned long long)stats.datagram_admission_waits);
  printf(",\"datagram_admission_wait_max_ns\":%llu",
         (unsigned long long)stats.datagram_admission_wait_max_ns);
  printf(",\"stream_egress_bytes\":%llu",
         (unsigned long long)stats.stream_egress_bytes);
  printf(",\"stream_egress_blocked\":%llu",
         (unsigned long long)stats.stream_egress_blocked);
  printf(",\"stream_control_failures\":%llu",
         (unsigned long long)stats.stream_control_failures);
  printf(",\"repair_requests_sent\":%llu",
         (unsigned long long)stats.repair_requests_sent);
  printf(",\"repair_requests_received\":%llu",
         (unsigned long long)stats.repair_requests_received);
  printf(",\"repair_requests_deferred\":%llu",
         (unsigned long long)stats.repair_requests_deferred);
  printf(",\"repair_requests_throttled\":%llu",
         (unsigned long long)stats.repair_requests_throttled);
  printf(",\"repair_requests_aggregate_throttled\":%llu",
         (unsigned long long)stats.repair_requests_aggregate_throttled);
  printf(",\"repair_whole_object_requests_sent\":%llu",
         (unsigned long long)stats.repair_whole_object_requests_sent);
  printf(",\"repair_symbols_sent\":%llu",
         (unsigned long long)stats.repair_symbols_sent);
  printf(",\"repair_cache_misses\":%llu",
         (unsigned long long)stats.repair_cache_misses);
  printf(",\"repair_build_failures\":%llu",
         (unsigned long long)stats.repair_build_failures);
  printf(",\"repair_queue_failures\":%llu",
         (unsigned long long)stats.repair_queue_failures);
  printf(",\"recovery_cache_backpressure\":%llu",
         (unsigned long long)stats.recovery_cache_backpressure);
  printf(",\"recovery_cache_payload_bytes\":%llu",
         (unsigned long long)stats.recovery_cache_payload_bytes);
  printf(",\"recovery_checkpoints_pending\":%llu",
         (unsigned long long)stats.recovery_checkpoints_pending);
  printf(",\"recovery_oldest_checkpoint_age_ms\":%llu",
         (unsigned long long)stats.recovery_oldest_checkpoint_age_ms);
  printf(",\"fec_pending_objects\":%llu",
         (unsigned long long)stats.fec_pending_objects);
  printf(",\"fec_oldest_pending_age_ms\":%llu",
         (unsigned long long)stats.fec_oldest_pending_age_ms);
  printf(",\"fec_assembly_ms_total\":%llu",
         (unsigned long long)stats.fec_assembly_ms_total);
  printf(",\"fec_assembly_ms_max\":%llu",
         (unsigned long long)stats.fec_assembly_ms_max);
  printf(",\"udp_would_block\":%llu",
         (unsigned long long)stats.udp_would_block);
  printf(",\"udp_send_errors\":%llu",
         (unsigned long long)stats.udp_send_errors);
  puts("}");
}

typedef struct {
  packet_t packet;
  tun_policy_decision_t decision;
} tun_deferred_t;

#define TUN_HOLD_SLOTS (TUN_POLICY_MAX_CLASSES + TUN_MEDIA_BULK)

typedef struct {
  uint64_t sent, bytes, partial, dropped;
  tun_policy_stats_t policy;
  tun_deferred_t held[TUN_HOLD_SLOTS];
  bool reliable;
} tunnel_output_t;

typedef enum {
  TUN_SEND_DONE,
  TUN_SEND_BLOCKED,
  TUN_SEND_NO_SUBSCRIBERS,
  TUN_SEND_ERROR
} tun_send_result_t;

static tun_policy_class_stats_t *tun_class_stats(tunnel_output_t *out,
                                                 int class_index) {
  if (class_index < 0 || (size_t)class_index >= TUN_POLICY_MAX_CLASSES)
    return NULL;
  return &out->policy.classes[class_index];
}

static uint64_t packet_age_limit_us(const tun_policy_decision_t *decision,
                                    uint64_t max_age_us) {
  uint32_t budget_us = tun_media_budget_us(decision->media_class);
  return budget_us && budget_us < max_age_us ? budget_us : max_age_us;
}

static void drop_aged_packet(tunnel_output_t *out,
                             const tun_policy_decision_t *decision) {
  tun_policy_class_stats_t *cls = tun_class_stats(out, decision->class_index);
  if (cls || decision->media_class != TUN_MEDIA_NONE)
    out->policy.queue_age_drops++;
  if (cls) {
    cls->dropped_queue_age++;
    cls->dropped_packets++;
  }
  out->dropped++;
}

static tun_send_result_t
publish_tun_packet(tunnel_output_t *out, qlinq_stream_t *publisher,
                   uint32_t active_uplinks,
                   const tun_policy_decision_t *decision, const uint8_t *data,
                   size_t size, uint64_t age_us) {
  tun_policy_class_stats_t *cls = tun_class_stats(out, decision->class_index);
  if (decision->route_policy.enabled &&
      !(decision->route_policy.allowed_uplinks & active_uplinks)) {
    out->policy.no_allowed_path_drops++;
    if (cls) {
      cls->dropped_no_allowed_path++;
      cls->dropped_packets++;
    }
    out->dropped++;
    return TUN_SEND_DONE;
  }
  uint32_t budget_us = tun_media_budget_us(decision->media_class);
  if (budget_us && age_us >= budget_us) {
    drop_aged_packet(out, decision);
    return TUN_SEND_DONE;
  }
  /* generic readiness query cannot see record-specific queue priority */
  if ((decision->media_class == TUN_MEDIA_NONE || out->reliable) &&
      !qlinq_stream_is_writable(publisher))
    return TUN_SEND_BLOCKED;
  qlinq_record_t record = {.data = data,
                           .size = size,
                           .sequence = out->sent + 1,
                           .priority = decision->priority,
                           .route_policy = decision->route_policy};
  if (!out->reliable) {
    record.fec_bucket_class = decision->media_class;
    record.flush_fec_block = decision->media_class == TUN_MEDIA_VOICE ||
                             decision->media_class == TUN_MEDIA_INTERACTIVE;
    if (budget_us) {
      record.deadline_mode = QLINQ_DEADLINE_FINITE;
      record.deadline_budget_us = budget_us - age_us;
    }
  }
  qlinq_send_result_t result = qlinq_stream_send(publisher, &record);
  switch (result) {
  case QLINQ_SEND_WOULD_BLOCK:
    return TUN_SEND_BLOCKED;
  case QLINQ_SEND_NO_SUBSCRIBERS:
    if (cls)
      cls->dropped_packets++;
    out->dropped++;
    return TUN_SEND_NO_SUBSCRIBERS;
  case QLINQ_SEND_PARTIAL:
    out->partial++;
    break;
  case QLINQ_SEND_SENT:
  case QLINQ_SEND_BUFFERED:
    break;
  default:
    fprintf(stderr, "packet send failed: %d\n", result);
    return TUN_SEND_ERROR;
  }
  if (cls) {
    cls->sent_packets++;
    cls->tx_bytes += size;
  }
  out->sent++;
  out->bytes += size;
  return TUN_SEND_DONE;
}

/* a blocked class keeps one normalized packet so other classes can publish */
static tun_send_result_t
submit_tun_packet(tunnel_output_t *out, qlinq_stream_t *publisher,
                  uint32_t active_uplinks,
                  const tun_policy_decision_t *decision, const uint8_t *data,
                  size_t size, uint64_t queued_us, uint64_t now_us) {
  tun_policy_class_stats_t *cls = tun_class_stats(out, decision->class_index);
  tun_deferred_t *slot = cls ? &out->held[decision->class_index] : NULL;
  if (!out->reliable && decision->media_class != TUN_MEDIA_NONE)
    slot = &out->held[TUN_POLICY_MAX_CLASSES + decision->media_class - 1U];
  if (slot && slot->packet.size) {
    if (cls) {
      cls->dropped_queue_full++;
      cls->dropped_packets++;
    }
    out->dropped++;
    return TUN_SEND_DONE;
  }
  tun_send_result_t result = publish_tun_packet(
      out, publisher, active_uplinks, decision, data, size, now_us - queued_us);
  if (result != TUN_SEND_BLOCKED || !slot)
    return result;
  if (size > sizeof(slot->packet.bytes))
    return TUN_SEND_ERROR;
  memcpy(slot->packet.bytes, data, size);
  slot->packet.size = size;
  slot->packet.queued_us = queued_us;
  slot->decision = *decision;
  if (cls)
    cls->deferred_packets++;
  return TUN_SEND_DONE;
}

static bool retry_tun_classes(tunnel_output_t *out, qlinq_stream_t *publisher,
                              uint32_t active_uplinks, size_t slot_count,
                              uint64_t now, uint64_t max_age) {
  for (size_t i = 0; i < slot_count; i++) {
    tun_deferred_t *slot = &out->held[i];
    packet_t *p = &slot->packet;
    if (!p->size)
      continue;
    uint64_t age_us = now - p->queued_us;
    if (age_us >= packet_age_limit_us(&slot->decision, max_age)) {
      drop_aged_packet(out, &slot->decision);
    } else {
      tun_send_result_t result =
          publish_tun_packet(out, publisher, active_uplinks, &slot->decision,
                             p->bytes, p->size, age_us);
      if (result == TUN_SEND_BLOCKED)
        continue;
      if (result == TUN_SEND_ERROR)
        return false;
    }
    p->size = 0;
  }
  return true;
}

static void cancel_tun_classes(tunnel_output_t *out, size_t slot_count) {
  for (size_t i = 0; i < slot_count; i++) {
    if (out->held[i].packet.size) {
      tun_policy_class_stats_t *cls =
          tun_class_stats(out, out->held[i].decision.class_index);
      out->held[i].packet.size = 0;
      if (cls)
        cls->dropped_packets++;
      out->dropped++;
    }
  }
}

static int run_tunnel(const options_t *options) {
  int tun_fd = -1;
  bool ipv6_peer = !options->listen && strchr(options->peer, ':') != NULL;
  char uplink_binds[QLINQ_MAX_PATHS][INET6_ADDRSTRLEN];
  unsigned resolved = 0;
  const char *resolved_interfaces[QLINQ_MAX_PATHS] = {0};
  if (!options->bind_count && options->uplink_count) {
    tc_config lookup = {.uplink_count = (unsigned)options->uplink_count};
    for (size_t i = 0; i < options->uplink_count; i++)
      snprintf(lookup.uplinks[i], sizeof(lookup.uplinks[i]), "%s",
               options->uplinks[i]);
    bool found[QLINQ_MAX_PATHS];
    resolved = tc_addresses(&lookup, ipv6_peer ? AF_INET6 : AF_INET,
                            uplink_binds, found);
    for (size_t i = 0, slot = 0; i < options->uplink_count; i++)
      if (found[i])
        resolved_interfaces[slot++] = options->uplinks[i];
    if (!resolved) {
      fprintf(stderr, "no selected uplink has a usable %s address\n",
              ipv6_peer ? "IPv6" : "IPv4");
      return 1;
    }
  }
  tunnel_transmitter_t tx = {0};
  uint8_t tx_frame[TUN_TX_FRAME_CAPACITY + 1];
  char interface_name[IFNAMSIZ];
  snprintf(interface_name, sizeof(interface_name), "%s",
           options->interface_name);
  if (!options->mock) {
    if (if_nametoindex(interface_name) != 0) {
      fprintf(stderr, "interface %s already exists; refusing to modify it\n",
              interface_name);
      return 1;
    }
    if (geteuid() == 0 && !options->run_as) {
      fprintf(stderr, "root execution requires --run-as USER\n");
      return 1;
    }
    if (geteuid() != 0 && options->run_as) {
      fprintf(stderr, "--run-as requires root for initial TUN setup\n");
      return 1;
    }
    tun_fd = options->tx_gso || options->rx_gro
                 ? tun_alloc_vnet(interface_name, options->tx_gso, &tx.vnet)
                 : tun_alloc(interface_name);
    if (tun_fd < 0)
      return 1;
    if ((options->tx_gso || options->rx_gro) && !tx.vnet)
      fprintf(stderr, "TUN offloads unavailable; using ordinary TUN I/O\n");
    int configured =
        options->peer_ip
            ? tun_configure_peer(interface_name, options->ip, options->peer_ip)
            : configure_ip_and_up(interface_name, options->ip);
    if (configured != 0 || tun_set_mtu(interface_name, options->mtu) != 0 ||
        !set_nonblocking(tun_fd)) {
      fprintf(stderr, "failed to configure TUN interface %s\n", interface_name);
      close(tun_fd);
      return 1;
    }
    for (size_t i = 0; i < options->route_count; i++) {
      if (tun_add_route(interface_name, options->routes[i]) != 0) {
        fprintf(stderr, "failed to add route %s\n", options->routes[i]);
        close(tun_fd);
        return 1;
      }
    }
  }

  tx.offload = tx.vnet && options->tx_gso;
  tun_rx_batch_t queue;
  tun_rx_limits_t receive_limits = {.packets = TUN_RX_BATCH_CAPACITY,
                                    .bytes =
                                        TUN_RX_BATCH_CAPACITY * options->mtu,
                                    .max_age_ms = options->queue_ms};
  if (!tun_rx_batch_init(&queue, &receive_limits)) {
    if (tun_fd >= 0)
      close(tun_fd);
    return 1;
  }
  tunnel_receiver_t receiver = {.queue = &queue,
                                .fd = tun_fd,
                                .mtu = options->mtu,
                                .vnet = tx.vnet,
                                .coalesce = options->rx_gro && tx.vnet};
  qlinq_context_config_t context_config = {.record_callback = receive_packet,
                                           .record_user_data = &receiver};
  qlinq_context_t *context = qlinq_context_create(&context_config);
  if (!context) {
    fprintf(stderr, "failed to create qlinq context\n");
    if (tun_fd >= 0)
      close(tun_fd);
    return 1;
  }
  const char *bind = options->bind ? options->bind
                     : ipv6_peer   ? "::"
                                   : "0.0.0.0";
  qlinq_endpoint_config_t config = {
      .bind_addresses = {bind},
      .bind_address_count = 1,
      .port = options->port,
      .congestion_control = options->congestion_control,
      .reconnect_enabled = !options->listen,
      .idle_timeout_ms = 10000,
      .path_probe_interval_ms = options->path_probe_interval_ms,
      .limits = {.max_connections = 1},
      .security = {.shared_secret = options->token,
                   .shared_secret_size = strlen(options->token),
                   .certificate_file = options->cert,
                   .private_key_file = options->key,
                   .trust_store_file = options->ca,
                   .tls_group_policy = options->tls_group_policy,
                   .verify_peer = !options->insecure,
                   .allow_insecure_peer = options->insecure}};
  if (options->bind_count) {
    config.bind_address_count = options->bind_count;
    for (size_t i = 0; i < options->bind_count; i++)
      config.bind_addresses[i] = options->binds[i];
    for (size_t i = 0; i < options->bind_count; i++)
      config.bind_interface_names[i] = options->bind_interfaces[i];
  } else if (resolved) {
    config.bind_address_count = resolved;
    for (unsigned i = 0; i < resolved; i++)
      config.bind_addresses[i] = uplink_binds[i];
    for (unsigned i = 0; i < resolved; i++)
      config.bind_interface_names[i] = resolved_interfaces[i];
  }
  config.multihome = options->uplink_count > 0 && !options->mock;
  config.path_interface_count = options->uplink_count;
  for (size_t i = 0; i < options->uplink_count; i++)
    config.path_interface_names[i] = options->uplinks[i];
  if (!options->listen) {
    config.remote_addresses[0] = options->peer;
    config.remote_address_count = 1;
  }
  qlinq_endpoint_t *endpoint = options->listen
                                   ? qlinq_listen(context, &config)
                                   : qlinq_connect(context, &config);
  qlinq_stream_config_t stream_config = {.content_type = QLINQ_CONTENT_DATA,
                                         .delivery = options->delivery,
                                         .name = options->track};
  stream_config.route_policy = options->reliable_route_policy;
  qlinq_stream_t *publisher =
      endpoint ? qlinq_publish(endpoint, &stream_config) : NULL;
  stream_config.route_policy = (qlinq_route_policy_t){0};
  qlinq_stream_t *subscriber =
      endpoint ? qlinq_subscribe(endpoint, &stream_config) : NULL;
  receiver.subscriber = subscriber;
  if (!endpoint || !publisher || !subscriber) {
    fprintf(stderr, "failed to open direct packet stream (status=%d)\n",
            qlinq_context_last_status(context));
    qlinq_context_destroy(context);
    if (tun_fd >= 0)
      close(tun_fd);
    return 1;
  }
  /* load root-owned identity files and bind sockets before dropping uid;
   * no peer packets are serviced until privilege drop succeeds */
  if (!options->mock && geteuid() == 0 &&
      !drop_privileges(options->run_as, options->uplink_count > 0,
                       listener_needs_bind_capability(options))) {
    qlinq_context_destroy(context);
    close(tun_fd);
    return 1;
  }
#ifdef __linux__
  /* setuid clears parent-death signal, arm it after dropping uid;
   * checking the original parent closes the setup-time race */
  if (options->parent_pid && (prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 ||
                              (uint64_t)getppid() != options->parent_pid)) {
    fprintf(stderr, "tunnel supervisor disappeared during startup\n");
    qlinq_context_destroy(context);
    if (tun_fd >= 0)
      close(tun_fd);
    return 1;
  }
#endif
  printf("direct TUN %s, track=%s, mode=%d, interface=%s%s\n",
         options->listen ? "listening" : "connecting", options->track,
         options->delivery, interface_name, options->mock ? " (mock)" : "");

  fprintf(stderr, "qlinq-tun: tls-group-policy=%s\n",
          qlinq_tls_group_policy_name(options->tls_group_policy));
  tun_policy_t default_policy;
  const tun_policy_t *route_policy = options->policy;
  if (!route_policy) {
    tun_policy_init(&default_policy);
    default_policy.media_detection = options->media_detection;
    route_policy = &default_policy;
  } else if (options->media_detection && !route_policy->media_detection) {
    default_policy = *route_policy;
    default_policy.media_detection = true;
    route_policy = &default_policy;
  }
  tun_policy_cache_t policy_cache;
  tun_policy_cache_init(&policy_cache, TUN_POLICY_CACHE_DEFAULT_TTL_MS);
  tunnel_output_t output = {.reliable =
                                options->delivery == QLINQ_DELIVERY_RELIABLE};
  size_t slot_count = route_policy->media_detection && !output.reliable
                          ? TUN_HOLD_SLOTS
                          : route_policy->class_count;
  uint64_t max_age_us = options->queue_ms * 1000U;
  packet_t pending = {0};
  tun_policy_decision_t pending_decision = {0};
  /* pending_output borrows the current input or segment buffer. */
  tun_packet_output_t pending_output = {0};
  tun_packet_config_t packet_config = {.mtu = options->mtu,
                                       .max_packet_size = PACKET_CAPACITY};
  uint64_t last_stats = 0;
  uint64_t prev_tx_bytes = 0, prev_rx_bytes = 0;
  uint32_t peer_id = 0;
  const char *state = options->listen ? "listening" : "connecting";
  uint64_t started = monotonic_ms(), last_mock = 0;
  int result = 0;
  while (!stopping &&
         (!options->run_ms || monotonic_ms() - started < options->run_ms)) {
    if (options->parent_pid && options->shutdown_fd >= 0) {
      struct pollfd shutdown = {.fd = options->shutdown_fd, .events = POLLIN};
      if (poll(&shutdown, 1, 0) > 0 &&
          (shutdown.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
        break;
    }
    short ready_events = 0;
    uint64_t turn_now = monotonic_us();
    expire_transmit(&tx, turn_now, max_age_us);
    int timeout_ms = receive_poll_timeout(&receiver, options->mock ? 10 : 50,
                                          monotonic_ms());
    /* handle disconnect events before closing or flushing the receive batch */
    if (!pending.size && tx.plan.pending)
      timeout_ms = 0; /* buffered segments need service without fd readiness */
    for (size_t i = 0; i <= slot_count; i++) {
      const packet_t *p = i == slot_count ? &pending : &output.held[i].packet;
      if (!p->size)
        continue;
      const tun_policy_decision_t *d =
          i == slot_count ? &pending_decision : &output.held[i].decision;
      uint64_t limit = packet_age_limit_us(d, max_age_us);
      uint64_t age = turn_now - p->queued_us;
      uint64_t left = age < limit ? (limit - age + 999U) / 1000U : 0;
      if (left < (uint64_t)timeout_ms)
        timeout_ms = (int)left;
    }
    short requested_events =
        (tun_fd >= 0 && !pending.size && !tx.plan.pending ? POLLIN : 0) |
        (tun_fd >= 0 && queue.count ? POLLOUT : 0);
    begin_receive_batch(&receiver);
    qlinq_status_t status = qlinq_service_fd(context, timeout_ms, tun_fd,
                                             requested_events, &ready_events);
    if (status < QLINQ_STATUS_OK) {
      fprintf(stderr, "qlinq service failed: %d\n", status);
      tun_rx_batch_cancel(&queue);
      result = 1;
      break;
    }
    qlinq_event_t event;
    while (qlinq_next_event(context, &event)) {
      if (event.type == QLINQ_EVENT_PEER_READY) {
        state = "connected";
        peer_id = event.peer_id;
        fprintf(stderr, "peer %u ready\n", event.peer_id);
      } else if (event.type == QLINQ_EVENT_SUBSCRIBER_JOINED) {
        if (peer_id != 0 && event.peer_id == peer_id)
          state = "connected";
      } else if (event.type == QLINQ_EVENT_PEER_DISCONNECTED ||
                 event.type == QLINQ_EVENT_SUBSCRIBER_LEFT) {
        if (peer_id != 0 && event.peer_id != peer_id) {
          qlinq_event_release(&event);
          continue;
        }
        /* do not replay an old IP packet after reconnect */
        if (event.type == QLINQ_EVENT_PEER_DISCONNECTED)
          peer_id = 0;
        if (pending.size)
          output.dropped++;
        pending.size = 0;
        cancel_tun_classes(&output, slot_count);
        tx.dropped += tun_segment_cancel(&tx.plan);
        tun_rx_batch_cancel(&queue);
        state = options->listen ? "listening" : "reconnecting";
      } else if (event.type == QLINQ_EVENT_PEER_REJECTED) {
        if (peer_id == 0 || event.peer_id == peer_id) {
          peer_id = 0;
          if (pending.size)
            output.dropped++;
          pending.size = 0;
          cancel_tun_classes(&output, slot_count);
          tx.dropped += tun_segment_cancel(&tx.plan);
          tun_rx_batch_cancel(&queue);
          state = "error";
        }
        fprintf(stderr, "peer error: %s (status=%d)\n",
                event.message ? event.message : "unknown", event.status);
      } else if (event.type == QLINQ_EVENT_ERROR) {
        if (peer_id == 0)
          state = "error";
        fprintf(stderr, "peer error: %s (status=%d)\n",
                event.message ? event.message : "unknown", event.status);
      }
      qlinq_event_release(&event);
    }
    uint64_t now_ms = monotonic_ms();
    if (options->stats_ms && now_ms - last_stats >= options->stats_ms) {
      uint64_t prev_stats = last_stats ? last_stats : started;
      double elapsed =
          now_ms > prev_stats ? (double)(now_ms - prev_stats) : 1.0;
      double tx_rate =
          output.bytes >= prev_tx_bytes
              ? (double)(output.bytes - prev_tx_bytes) * 0.008 / elapsed
              : 0.0;
      double rx_rate =
          receiver.bytes >= prev_rx_bytes
              ? (double)(receiver.bytes - prev_rx_bytes) * 0.008 / elapsed
              : 0.0;
      prev_tx_bytes = output.bytes;
      prev_rx_bytes = receiver.bytes;
      print_stats(endpoint, peer_id, options->tls_group_policy, state,
                  output.sent, receiver.received, output.bytes, receiver.bytes,
                  tx_rate, rx_rate, queue.dropped + output.dropped + tx.dropped,
                  &tx, &receiver, route_policy, &output.policy);
      last_stats = now_ms;
    }
    if ((requested_events & POLLOUT) != 0 && status == QLINQ_STATUS_OK &&
        (ready_events & (POLLOUT | POLLERR | POLLHUP)) == 0)
      receiver.write_blocked = true;
    if (!end_receive_batch(&receiver, now_ms)) {
      result = 1;
      break;
    }
    uint32_t active_uplinks = 0;
    if (slot_count && strcmp(state, "connected") == 0) {
      qlinq_endpoint_stats_t stats;
      if (route_policy->enabled) {
        if (!qlinq_endpoint_get_stats(endpoint, &stats)) {
          result = 1;
          break;
        }
        active_uplinks = stats.active_uplink_mask;
      }
      if (!retry_tun_classes(&output, publisher, active_uplinks, slot_count,
                             monotonic_us(), max_age_us)) {
        result = 1;
        break;
      }
    }
    bool can_read_tun = options->mock || (requested_events & POLLIN) == 0 ||
                        status != QLINQ_STATUS_OK ||
                        (ready_events & (POLLIN | POLLERR | POLLHUP)) != 0;
    for (size_t batch = 0; batch < 64; batch++) {
      uint64_t packet_now = monotonic_us();
      expire_transmit(&tx, packet_now, max_age_us);
      if (pending.size == 0) {
        if (options->mock) {
          uint64_t now = packet_now;
          if (now - last_mock < 100000U)
            break;
          make_mock_packet(&pending, output.sent + 1);
          pending.queued_us = now;
          last_mock = now;
        } else {
          if (!tx.plan.pending && !can_read_tun)
            break;
          ssize_t count =
              read_transmit(&tx, tun_fd, tx_frame, &pending, &pending_output,
                            &packet_config, packet_now);
          if (count < 0 && errno == EBADMSG) {
            if (route_policy->enabled)
              output.policy.malformed_drops++;
            continue;
          }
          if (count < 0 && errno == EINTR)
            continue;
          if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
          if (count <= 0) {
            perror("reading TUN packet");
            result = 1;
            stopping = 1;
            break;
          }
          pending.size = (size_t)count;
        }
        if (!tx.offload) {
          tun_packet_input_t input = {.data = pending.bytes,
                                      .size = pending.size,
                                      .origin = TUN_PACKET_FROM_DEVICE};
          tun_packet_result_t processed =
              tun_packet_process(&packet_config, &input, &pending_output, 1);
          if (processed.status != TUN_PACKET_OK) {
            if (route_policy->enabled)
              output.policy.malformed_drops++;
            pending.size = 0;
            output.dropped++;
            continue;
          }
        }
        pending_decision =
            tun_policy_classify_view(route_policy, &policy_cache,
                                     &pending_output.packet, pending.queued_us);
        if (pending_decision.action == TUN_POLICY_ACTION_DROP) {
          if (pending_decision.drop_reason == TUN_POLICY_DROP_MALFORMED ||
              pending_decision.drop_reason == TUN_POLICY_DROP_UNSUPPORTED_EXT)
            output.policy.malformed_drops++;
          else if (pending_decision.drop_reason == TUN_POLICY_DROP_FRAGMENT)
            output.policy.fragment_drops++;
          else
            output.policy.rule_drops++;
          pending.size = 0;
          output.dropped++;
          if (options->mock)
            break;
          continue;
        }
        if (pending_decision.class_index >= 0)
          output.policy.classes[pending_decision.class_index]
              .admitted_packets++;
      }
      tun_policy_class_stats_t *cls =
          pending_decision.class_index < 0
              ? NULL
              : &output.policy.classes[pending_decision.class_index];
      uint64_t send_now = monotonic_us();
      if (send_now - pending.queued_us >=
          packet_age_limit_us(&pending_decision, max_age_us)) {
        drop_aged_packet(&output, &pending_decision);
        pending.size = 0;
        continue;
      }
      if (strcmp(state, "connected") != 0) {
        /* Drain kernel packets while disconnected. */
        if (cls)
          cls->dropped_packets++;
        pending.size = 0;
        output.dropped++;
        tx.dropped += tun_segment_cancel(&tx.plan);
        if (options->mock)
          break;
        continue;
      }
      tun_send_result_t send_result = submit_tun_packet(
          &output, publisher, active_uplinks, &pending_decision,
          pending_output.packet.data, pending_output.packet.size,
          pending.queued_us, send_now);
      if (send_result == TUN_SEND_BLOCKED)
        break; /* The legacy unclassified packet remains in the input buffer. */
      if (send_result == TUN_SEND_ERROR) {
        if (cls)
          cls->dropped_packets++;
        result = 1;
        stopping = 1;
        break;
      }
      if (send_result == TUN_SEND_NO_SUBSCRIBERS) {
        pending.size = 0;
        tx.dropped += tun_segment_cancel(&tx.plan);
        break;
      }
      pending.size = 0;
      if (options->mock)
        break;
    }
  }
  if (pending.size) {
    output.dropped++;
    pending.size = 0;
  }
  cancel_tun_classes(&output, slot_count);
  tx.dropped += tun_segment_cancel(&tx.plan);
  receiver.stopped = true;
  tun_rx_batch_cancel(&queue);
  if (options->stats_ms)
    print_stats(endpoint, peer_id, options->tls_group_policy, "stopped",
                output.sent, receiver.received, output.bytes, receiver.bytes,
                0.0, 0.0, queue.dropped + output.dropped + tx.dropped, &tx,
                &receiver, route_policy, &output.policy);
  printf("direct TUN summary: sent=%llu received=%llu partial=%llu "
         "dropped=%llu\n",
         (unsigned long long)output.sent, (unsigned long long)receiver.received,
         (unsigned long long)output.partial,
         (unsigned long long)(queue.dropped + output.dropped + tx.dropped));
  printf("TUN RX: coalescing=%u write_calls=%llu packets=%llu aggregates=%llu "
         "coalesced_packets=%llu aggregate_copy_bytes=%llu\n",
         receiver.coalesce, (unsigned long long)receiver.write_calls,
         (unsigned long long)receiver.written_packets,
         (unsigned long long)receiver.aggregates,
         (unsigned long long)receiver.coalesced_packets,
         (unsigned long long)receiver.copied_bytes);
  printf("TUN TX: offload=%u read_calls=%llu frames=%llu gso_reads=%llu "
         "gso_packets=%llu checksum_packets=%llu\n",
         tx.offload, (unsigned long long)tx.read_calls,
         (unsigned long long)tx.frames, (unsigned long long)tx.gso_reads,
         (unsigned long long)tx.gso_packets, (unsigned long long)tx.checksums);
  if (options->mock && options->run_ms && (!output.sent || !receiver.received))
    result = 1;
  qlinq_endpoint_shutdown(endpoint, "tunnel stopped");
  uint64_t drain_until = monotonic_ms() + 250;
  while (!qlinq_endpoint_is_drained(endpoint) && monotonic_ms() < drain_until) {
    if (qlinq_service(context, 10) < QLINQ_STATUS_OK)
      break;
    qlinq_event_t event;
    while (qlinq_next_event(context, &event))
      qlinq_event_release(&event);
  }
  qlinq_context_destroy(context);
  if (tun_fd >= 0)
    close(tun_fd);
  return result;
}

int tun_worker_run(const tun_worker_config_t *config) {
  if (!config || (!config->listen && (!config->peer || !config->peer[0])))
    return 1;
  options_t options = {.listen = config->listen,
                       .mock = config->mock,
                       .tx_gso = config->tx_gso,
                       .rx_gro = config->rx_gro,
                       .interface_name = config->interface_name,
                       .ip = config->ip,
                       .peer_ip = config->peer_ip,
                       .track = config->track,
                       .token = config->token,
                       .cert = config->cert,
                       .key = config->key,
                       .ca = config->ca,
                       .run_as = config->run_as,
                       .port = config->port,
                       .mtu = config->mtu ? config->mtu : DEFAULT_TUN_MTU,
                       .stats_ms = config->stats_ms,
                       .queue_ms = config->queue_ms ? config->queue_ms : 100,
                       .parent_pid = config->parent_pid,
                       .shutdown_fd = config->shutdown_fd,
                       .delivery = config->delivery,
                       .policy = config->policy,
                       .reliable_route_policy = config->reliable_route_policy,
                       .tls_group_policy = config->tls_group_policy};
  if (!config->listen) {
    if (strlen(config->peer) >= sizeof(options.peer))
      return 1;
    strcpy(options.peer, config->peer);
  }
  if (config->bind_count > QLINQ_MAX_PATHS ||
      config->uplink_count > QLINQ_MAX_PATHS || config->route_count > 16)
    return 1;
  options.bind_count = config->bind_count;
  for (size_t i = 0; i < config->bind_count; i++) {
    options.binds[i] = config->binds[i];
    options.bind_interfaces[i] = config->bind_interfaces[i];
    options.bind = config->binds[i];
  }
  options.uplink_count = config->uplink_count;
  for (size_t i = 0; i < config->uplink_count; i++)
    options.uplinks[i] = config->uplinks[i];
  options.route_count = config->route_count;
  for (size_t i = 0; i < config->route_count; i++)
    options.routes[i] = config->routes[i];
  if (!validate_options(&options, true))
    return 1;
  setvbuf(stdout, NULL, _IONBF, 0);
  signal(SIGINT, stop_on_signal);
  signal(SIGTERM, stop_on_signal);
  return run_tunnel(&options);
}

int tun_worker_main(int argc, char **argv) {
  options_t options;
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!parse_options(argc, argv, &options)) {
    fprintf(stderr, "invalid command line\n");
    usage(stderr, argv[0]);
    return 1;
  }
  signal(SIGINT, stop_on_signal);
  signal(SIGTERM, stop_on_signal);
  return run_tunnel(&options);
}
