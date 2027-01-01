#include "qlinq_bridge.h"
#include "qlinq_fixture.h"

#include "transport.h"
#include "transport_fixture.h"
#include "transport_internal.h"
#include "transport_recovery.h"
#include "transport_stream.h"
#include "transport_wire.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __linux__
#include <errno.h>
#include <poll.h>
#endif

#define make_ep qlinq_test_endpoint_config
#define make_fc_ep qlinq_test_fc_endpoint_config
#define set_verified_tls qlinq_test_set_verified_tls
#define make_stream qlinq_test_stream_config
#define make_raw_tp_cfg transport_test_loopback_config
#define drain_other_events qlinq_test_drain_events

static qlinq_bridge_config_t make_bridge_cfg(qlinq_endpoint_config_t up_ep,
                                             qlinq_stream_config_t up_st,
                                             qlinq_endpoint_config_t dn_ep,
                                             qlinq_stream_config_t dn_st) {
  return (qlinq_bridge_config_t){
      .upstream = {.listen = false, .endpoint = up_ep, .stream = up_st},
      .downstream = {.listen = true, .endpoint = dn_ep, .stream = dn_st}};
}

static qlinq_bridge_config_t
make_p2p_bridge_cfg(uint16_t up_port, uint16_t dn_port, const char *secret,
                    qlinq_delivery_t up_deliv, qlinq_delivery_t dn_deliv,
                    const char *name) {
  return make_bridge_cfg(make_ep(false, up_port, secret),
                         make_stream(QLINQ_CONTENT_DATA, up_deliv, name),
                         make_ep(true, dn_port, secret),
                         make_stream(QLINQ_CONTENT_DATA, dn_deliv, name));
}

static size_t drain_rx_records(qlinq_context_t *ctx, qlinq_stream_t *target,
                               uint8_t *buf, size_t cap, size_t *offset) {
  size_t count = qlinq_test_drain_records(ctx, target, buf, cap, offset);
  assert(count != SIZE_MAX);
  return count;
}

static void pump_ctx_bridge(qlinq_context_t *ctx, qlinq_bridge_t *bridge,
                            int ms, bool drain) {
  (void)qlinq_service(ctx, ms);
  if (drain)
    drain_other_events(ctx);
  assert(qlinq_bridge_service(bridge, ms) == QLINQ_STATUS_OK);
}

static void wait_bridge_sub(qlinq_context_t *ctx, qlinq_bridge_t *bridge,
                            bool want, int iters, qlinq_bridge_stats_t *out) {
  qlinq_bridge_stats_t st = {0};
  for (int i = 0; i < iters; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
    if (st.upstream_subscribed == want)
      break;
  }
  if (out)
    *out = st;
}

static qlinq_stream_t *open_ctx_sub(qlinq_context_t *ctx,
                                    const qlinq_endpoint_config_t *ep_cfg,
                                    const qlinq_stream_config_t *st_cfg,
                                    qlinq_endpoint_t **ep_out) {
  qlinq_endpoint_t *ep = qlinq_connect(ctx, ep_cfg);
  assert(ep != NULL);
  qlinq_stream_t *sub = qlinq_subscribe(ep, st_cfg);
  assert(sub != NULL);
  if (ep_out)
    *ep_out = ep;
  return sub;
}

static qlinq_stream_t *open_p2p_rx(qlinq_context_t *ctx, uint16_t port,
                                   const char *secret, qlinq_delivery_t deliv,
                                   const char *name,
                                   qlinq_endpoint_t **ep_out) {
  qlinq_endpoint_config_t ep_cfg = make_ep(false, port, secret);
  qlinq_stream_config_t st_cfg = make_stream(QLINQ_CONTENT_DATA, deliv, name);
  return open_ctx_sub(ctx, &ep_cfg, &st_cfg, ep_out);
}

static moq_track_id_t make_data_track(uint8_t flags, const char *name) {
  moq_track_id_t t = {.type = MOQ_TRACK_DATA, .flags = flags};
  snprintf(t.name, sizeof(t.name), "%s", name);
  return t;
}

static uint64_t find_send_alias(transport_t *tp, const moq_track_id_t *track,
                                transport_conn_t **conn_out) {
  transport_conn_t *sconn = transport_connection_at(tp, 0);
  assert(sconn != NULL);
  uint64_t alias = 0;
  assert(transport_subscriptions_find_id(&sconn->send_subscriptions, track,
                                         &alias) == 0);
  if (conn_out)
    *conn_out = sconn;
  return alias;
}

static void pump_pair(transport_t *a, transport_t *b, int iters) {
  for (int i = 0; i < iters; i++) {
    transport_tick(a);
    transport_tick(b);
  }
}

static void pump_tp_bridge(transport_t *tp, qlinq_bridge_t *bridge, int ms,
                           int iters) {
  for (int i = 0; i < iters; i++) {
    transport_tick(tp);
    assert(qlinq_bridge_service(bridge, ms) == QLINQ_STATUS_OK);
  }
}

typedef struct {
  transport_t *tp;
  size_t subscribers;
} lossy_src_t;

static void on_lossy_src(void *user_data, const transport_event_t *ev) {
  lossy_src_t *st = user_data;
  if (ev->type == TRANSPORT_EVENT_AUTH)
    (void)transport_respond_auth(st->tp, ev->conn, true);
  else if (ev->type == TRANSPORT_EVENT_SUBSCRIBE)
    st->subscribers++;
  else if (ev->type == TRANSPORT_EVENT_UNSUBSCRIBE && st->subscribers > 0)
    st->subscribers--;
}

static void open_raw_src(lossy_src_t *st, uint16_t port) {
  memset(st, 0, sizeof(*st));
  transport_config_t cfg = make_raw_tp_cfg(true, port, on_lossy_src, st);
  st->tp = transport_create(&cfg);
  assert(st->tp != NULL);
}

#ifdef __linux__
static _Thread_local unsigned fail_poll_allocations;
static _Thread_local bool fail_stream_allocation;
static _Thread_local bool opening_stream;
static _Thread_local bool pause_before_admission;
static _Thread_local bool pause_after_stream_preflight;

bool __real_transport_stream_can_accept_batch(quicly_stream_t *, size_t,
                                              size_t *, size_t *);
bool __wrap_transport_stream_can_accept_batch(quicly_stream_t *stream,
                                              size_t frame, size_t *bytes,
                                              size_t *vecs) {
  bool accepted =
      __real_transport_stream_can_accept_batch(stream, frame, bytes, vecs);
  if (accepted && pause_after_stream_preflight) {
    pause_after_stream_preflight = false;
    usleep(80000);
  }
  return accepted;
}
static _Thread_local int *bridge_wait_ms;

qlinq_send_result_t
__real_qlinq_stream_send_cutoff(qlinq_stream_t *, const qlinq_record_t *,
                                uint64_t, transport_publication_attempt_t *);
qlinq_send_result_t
__wrap_qlinq_stream_send_cutoff(qlinq_stream_t *stream,
                                const qlinq_record_t *rec, uint64_t cutoff_ns,
                                transport_publication_attempt_t *attempt) {
  if (pause_before_admission) {
    pause_before_admission = false;
    usleep(80000);
  }
  return __real_qlinq_stream_send_cutoff(stream, rec, cutoff_ns, attempt);
}

qlinq_status_t __real_qlinq_service(qlinq_context_t *, int);
qlinq_status_t __wrap_qlinq_service(qlinq_context_t *ctx, int timeout_ms) {
  if (bridge_wait_ms) {
    if (timeout_ms != 0)
      *bridge_wait_ms = timeout_ms;
    timeout_ms = 0;
  }
  return __real_qlinq_service(ctx, timeout_ms);
}

qlinq_stream_t *__real_qlinq_subscribe(qlinq_endpoint_t *,
                                       const qlinq_stream_config_t *);
qlinq_stream_t *__wrap_qlinq_subscribe(qlinq_endpoint_t *ep,
                                       const qlinq_stream_config_t *cfg) {
  opening_stream = true;
  qlinq_stream_t *stream = __real_qlinq_subscribe(ep, cfg);
  opening_stream = false;
  return stream;
}

void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t n, size_t size) {
  if (fail_stream_allocation && opening_stream) {
    fail_stream_allocation = false;
    errno = ENOMEM;
    return NULL;
  }
  if (fail_poll_allocations && size == sizeof(struct pollfd) &&
      n == 2 * TRANSPORT_MAX_POLL_FDS + 1) {
    fail_poll_allocations--;
    errno = ENOMEM;
    return NULL;
  }
  return __real_calloc(n, size);
}

static _Thread_local bool fail_next_poll;
static _Thread_local uint8_t blocked_command;
static _Thread_local size_t admission_retries, blocking_polls;

bool __real_transport_stream_write_track_frame(quicly_stream_t *, uint8_t,
                                               uint64_t,
                                               const moq_track_id_t *);
bool __wrap_transport_stream_write_track_frame(quicly_stream_t *stream,
                                               uint8_t type, uint64_t alias,
                                               const moq_track_id_t *track) {
  if (type == blocked_command && (strcmp(track->name, "pressure/up") == 0 ||
                                  strcmp(track->name, "loss/feed") == 0)) {
    admission_retries++;
    return false;
  }
  return __real_transport_stream_write_track_frame(stream, type, alias, track);
}

int __real_poll(struct pollfd *, nfds_t, int);
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout) {
  if (fail_next_poll && count > 0) {
    fail_next_poll = false;
    errno = EIO;
    return -1;
  }
  if (blocked_command && timeout > 0)
    blocking_polls++;
  return __real_poll(fds, count, timeout);
}

static void check_control_wait(qlinq_bridge_t *bridge) {
  blocking_polls = 0;
  for (int i = 0; i < 100 && !blocking_polls; i++)
    assert(qlinq_bridge_service(bridge, 20) == QLINQ_STATUS_OK);
  assert(blocking_polls != 0);
}

static void test_control_admission_retry(void) {
  lossy_src_t src;
  open_raw_src(&src, 19904);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(19904, 19905, "loss-test", QLINQ_DELIVERY_DATAGRAM,
                          QLINQ_DELIVERY_DATAGRAM, "pressure/up");
  cfg.downstream.stream.name = "pressure/down";
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_stream_t *sub = open_p2p_rx(
      ctx, 19905, "loss-test", QLINQ_DELIVERY_DATAGRAM, "pressure/down", NULL);
  admission_retries = 0;
  blocked_command = QLINQ_WIRE_SUBSCRIBE;
  for (int i = 0; i < 400 && !admission_retries; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(admission_retries != 0 && src.subscribers == 0);
  qlinq_bridge_stats_t st;
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(!st.upstream_subscribed && st.upstream_subscriptions == 0);
  check_control_wait(bridge);
  blocked_command = 0;
  for (int i = 0; i < 400 && src.subscribers == 0; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(src.subscribers == 1);

  blocked_command = QLINQ_WIRE_UNSUBSCRIBE;
  admission_retries = 0;
  qlinq_stream_close(sub);
  for (int i = 0; i < 400 && !admission_retries; i++)
    pump_ctx_bridge(ctx, bridge, 2, true);
  assert(admission_retries != 0);
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(st.upstream_subscribed && st.upstream_unsubscriptions == 0);
  check_control_wait(bridge);
  blocked_command = 0;
  for (int i = 0; i < 400 && src.subscribers != 0; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(src.subscribers == 0);
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(!st.upstream_subscribed && st.upstream_subscriptions == 1 &&
         st.upstream_unsubscriptions == 1);
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
}
#endif

typedef struct {
  transport_t *tp;
  bool authed;
  size_t records;
  size_t track_ends;
  uint8_t buf[64 * 512];
  size_t bytes;
} raw_rx_t;

static void on_raw_rx(void *user_data, const transport_event_t *ev) {
  raw_rx_t *rx = user_data;
  if (ev->type == TRANSPORT_EVENT_CONNECTED) {
    (void)transport_send_auth(rx->tp, ev->conn, (const uint8_t *)"loss-test",
                              9);
  } else if (ev->type == TRANSPORT_EVENT_AUTH_COMPLETE && ev->auth.success) {
    rx->authed = true;
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "loss/feed"};
    (void)transport_subscribe_conn(rx->tp, ev->conn, track);
  } else if (ev->type == TRANSPORT_EVENT_OBJECT) {
    assert(ev->object.size > 0);
    assert(rx->bytes + ev->object.size <= sizeof(rx->buf));
    memcpy(rx->buf + rx->bytes, ev->object.data, ev->object.size);
    rx->bytes += ev->object.size;
    rx->records++;
  } else if (ev->type == TRANSPORT_EVENT_TRACK_END) {
    rx->track_ends++;
  }
}

static void open_raw_rx(raw_rx_t *rx, uint16_t port, bool flexicast) {
  memset(rx, 0, sizeof(*rx));
  transport_config_t cfg = make_raw_tp_cfg(false, port, on_raw_rx, rx);
  if (flexicast) {
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.group_delivery.interface_address = "127.0.0.1";
  }
  rx->tp = transport_create(&cfg);
  assert(rx->tp != NULL);
}

static void wait_raw_rx_done(transport_t *src_tp, raw_rx_t *rx,
                             qlinq_bridge_t *bridge, size_t want_recs,
                             size_t want_ends, int iters, unsigned sleep_us,
                             qlinq_bridge_stats_t *out) {
  qlinq_bridge_stats_t st = {0};
  for (int i = 0; i < iters; i++) {
    if (src_tp)
      transport_tick(src_tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(rx->tp);
    assert(qlinq_bridge_get_stats(bridge, &st));
    if (st.completed && rx->records == want_recs && rx->track_ends >= want_ends)
      break;
    if (sleep_us)
      usleep(sleep_us);
  }
  if (out)
    *out = st;
}

typedef struct {
  int fd;
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;
  bool has_client;
  unsigned drop_every_s2c;
  uint64_t s2c_packets;
} udp_proxy_t;

static void udp_proxy_open(udp_proxy_t *p, uint16_t listen_port,
                           uint16_t server_port) {
  memset(p, 0, sizeof(*p));
  p->fd = socket(AF_INET, SOCK_DGRAM, 0);
  assert(p->fd >= 0);
  int flags = fcntl(p->fd, F_GETFL, 0);
  assert(flags >= 0 && fcntl(p->fd, F_SETFL, flags | O_NONBLOCK) == 0);
  struct sockaddr_in bind_addr = {.sin_family = AF_INET,
                                  .sin_port = htons(listen_port),
                                  .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  assert(bind(p->fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0);
  p->server_addr.sin_family = AF_INET;
  p->server_addr.sin_port = htons(server_port);
  p->server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

static void udp_proxy_pump(udp_proxy_t *p) {
  uint8_t buf[2048];
  for (int i = 0; i < 256; i++) {
    struct sockaddr_in from = {0};
    socklen_t flen = sizeof(from);
    ssize_t n =
        recvfrom(p->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
    if (n <= 0)
      break;
    if (from.sin_port == p->server_addr.sin_port) {
      if (!p->has_client)
        continue;
      p->s2c_packets++;
      if (p->drop_every_s2c != 0 && (p->s2c_packets % p->drop_every_s2c) == 0)
        continue;
      (void)sendto(p->fd, buf, (size_t)n, 0,
                   (const struct sockaddr *)&p->client_addr,
                   sizeof(p->client_addr));
    } else {
      p->client_addr = from;
      p->has_client = true;
      (void)sendto(p->fd, buf, (size_t)n, 0,
                   (const struct sockaddr *)&p->server_addr,
                   sizeof(p->server_addr));
    }
  }
}

static void wait_src_sub(lossy_src_t *src, transport_t *extra_tp,
                         qlinq_context_t *ctx, qlinq_bridge_t *bridge,
                         udp_proxy_t *proxy, int iters, int bridge_ms,
                         unsigned sleep_us) {
  for (int i = 0; i < iters && src->subscribers == 0; i++) {
    if (proxy)
      udp_proxy_pump(proxy);
    transport_tick(src->tp);
    if (extra_tp)
      transport_tick(extra_tp);
    if (proxy)
      udp_proxy_pump(proxy);
    if (ctx) {
      (void)qlinq_service(ctx, 2);
      drain_other_events(ctx);
    }
    if (bridge)
      assert(qlinq_bridge_service(bridge, bridge_ms) == QLINQ_STATUS_OK);
    if (proxy)
      udp_proxy_pump(proxy);
    if (sleep_us)
      usleep(sleep_us);
  }
  assert(src->subscribers == 1);
}

static void wait_src_and_dn_sub(lossy_src_t *src, qlinq_context_t *ctx,
                                qlinq_bridge_t *bridge, int iters) {
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < iters; i++) {
    transport_tick(src->tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (src->subscribers == 1 && bstats.downstream_subscribers == 1)
      break;
  }
  assert(src->subscribers == 1 && bstats.downstream_subscribers == 1);
}

static void recv_records_loop(transport_t *t1, transport_t *t2,
                              qlinq_context_t *ctx, qlinq_bridge_t *bridge,
                              qlinq_stream_t *sub, uint8_t *buf, size_t cap,
                              size_t *off, size_t *cnt, size_t target,
                              int iters, bool flush_bridge, unsigned sleep_us) {
  for (int i = 0; i < iters && *cnt < target; i++) {
    if (t1)
      transport_tick(t1);
    if (t2)
      transport_tick(t2);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    if (flush_bridge)
      (void)qlinq_bridge_flush(bridge);
    (void)qlinq_service(ctx, 2);
    *cnt += drain_rx_records(ctx, sub, buf, cap, off);
    if (sleep_us)
      usleep(sleep_us);
  }
}

static void publish_raw_obj(transport_t *src, transport_t *other,
                            qlinq_bridge_t *bridge, udp_proxy_t *proxy,
                            const moq_object_t *obj, bool flush) {
  while (transport_publish_ex(src, obj) == QLINQ_SEND_WOULD_BLOCK) {
    transport_tick(src);
    if (other)
      transport_tick(other);
    if (proxy)
      udp_proxy_pump(proxy);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    if (proxy)
      udp_proxy_pump(proxy);
  }
  if (flush) {
    while (!transport_publish_flush(src)) {
      transport_tick(src);
      if (other)
        transport_tick(other);
      if (proxy)
        udp_proxy_pump(proxy);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      if (proxy)
        udp_proxy_pump(proxy);
    }
  }
}

static bool send_raw_fec_sym(transport_conn_t *sconn, uint64_t alias,
                             uint64_t oid, uint16_t sym, uint16_t total,
                             uint16_t sym_sz, size_t orig_sz,
                             const void *payload, size_t pay_sz) {
  uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + 1500];
  assert(pay_sz <= 1500);
  qlinq_wire_fec_header_t hdr = {.sub_id = alias,
                                 .group_id = 0,
                                 .object_id = oid,
                                 .symbol_index = sym,
                                 .total_symbols = total,
                                 .data_symbols = total,
                                 .symbol_size = sym_sz,
                                 .original_size = (uint32_t)orig_sz};
  size_t hlen = qlinq_wire_fec_header_size(&hdr);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(pkt, hlen + pay_sz, &hdr) ==
                         QLINQ_WIRE_OK);
  memcpy(pkt + hlen, payload, pay_sz);
  return transport_queue_datagram(sconn, 0,
                                  ptls_iovec_init(pkt, hlen + pay_sz));
}

static void send_single_fec_obj(transport_conn_t *sconn, uint64_t alias,
                                uint64_t oid, const void *grp, size_t grp_sz) {
  assert(send_raw_fec_sym(sconn, alias, oid, 0, 1, (uint16_t)grp_sz, grp_sz,
                          grp, grp_sz));
}

static void test_config_validation(void) {
  assert(qlinq_bridge_open(NULL) == NULL);

  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "feed");
  qlinq_bridge_config_t base = make_bridge_cfg(
      make_ep(false, 19810, "up"), st,
      make_fc_ep(true, 19811, "down", "232.42.42.21", 19911), st);

  /* reject reliable delivery on downstream flexicast leg */
  qlinq_bridge_config_t bad = base;
  bad.downstream.stream.delivery = QLINQ_DELIVERY_RELIABLE;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject reliable delivery on upstream flexicast leg */
  bad = base;
  bad.upstream.endpoint.group_delivery.enabled = true;
  bad.upstream.stream.delivery = QLINQ_DELIVERY_RELIABLE;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject listening upstream flexicast leg */
  bad = base;
  bad.upstream.listen = true;
  bad.upstream.endpoint = make_ep(true, 19810, "up");
  bad.upstream.endpoint.group_delivery.enabled = true;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject downstream flexicast without group address */
  bad = base;
  bad.downstream.endpoint.group_delivery.group_address = NULL;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject group fields when group_delivery is disabled */
  bad = base;
  bad.downstream.endpoint.group_delivery.enabled = false;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject listener without TLS certificate */
  bad = base;
  bad.downstream.endpoint.security.certificate_file = NULL;
  bad.downstream.endpoint.security.private_key_file = NULL;
  assert(qlinq_bridge_open(&bad) == NULL);

  /* reject listening upstream leg allowing multiple publishers */
  bad = base;
  bad.upstream.listen = true;
  bad.upstream.endpoint = make_ep(true, 19810, "up");
  bad.upstream.endpoint.limits.max_connections = 2;
  assert(qlinq_bridge_open(&bad) == NULL);
}

#if QUICLY_HAVE_FLEXICAST
/* test p2p reliable -> flexicast rateless with demand gating and separate PKI
 */
static void test_p2p_to_flexicast_demand_gate(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t wan_src_cfg = make_ep(true, 19820, "wan-secret");
  set_verified_tls(&wan_src_cfg);
  qlinq_endpoint_t *wan_src = qlinq_listen(ctx, &wan_src_cfg);
  assert(wan_src != NULL);

  qlinq_stream_config_t wan_stream_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "wan/feed");
  qlinq_stream_t *wan_pub = qlinq_publish(wan_src, &wan_stream_cfg);
  assert(wan_pub != NULL);

  qlinq_endpoint_config_t up_ep = make_ep(false, 19820, "wan-secret");
  set_verified_tls(&up_ep);
  qlinq_stream_config_t lan_stream_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "lan/feed");
  qlinq_bridge_config_t bridge_cfg = make_bridge_cfg(
      up_ep, wan_stream_cfg,
      make_fc_ep(true, 19821, "lan-secret", "232.42.42.22", 19921),
      lan_stream_cfg);
  bridge_cfg.min_downstream_subscribers = 2;
  bridge_cfg.eager_subscribe = false;
  bridge_cfg.ordered_fec_data = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bridge_cfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t lan_rx_cfg =
      make_fc_ep(false, 19821, "lan-secret", NULL, 0);
  qlinq_endpoint_t *rx1_ep = NULL;
  qlinq_stream_t *rx1_sub =
      open_ctx_sub(ctx, &lan_rx_cfg, &lan_stream_cfg, &rx1_ep);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 150; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 1 && bstats.downstream_subscribers == 1)
      break;
  }
  assert(bstats.upstream_connections == 1);
  assert(bstats.downstream_subscribers == 1);
  /* threshold is 2, so upstream must still be unsubscribed */
  assert(!bstats.upstream_subscribed);
  assert(bstats.upstream_subscriptions == 0);

  qlinq_endpoint_t *rx2_ep = NULL;
  qlinq_stream_t *rx2_sub =
      open_ctx_sub(ctx, &lan_rx_cfg, &lan_stream_cfg, &rx2_ep);

  qlinq_stream_stats_t pub_stats = {0};
  for (int i = 0; i < 300; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(wan_pub, &pub_stats));
    if (bstats.downstream_subscribers == 2 && bstats.upstream_subscribed &&
        pub_stats.subscribers == 1 &&
        bstats.downstream.active_group_members == 2)
      break;
  }
  assert(bstats.upstream_subscribed);
  assert(bstats.upstream_subscriptions == 1);
  assert(pub_stats.subscribers == 1);

  uint8_t expected[32 * 256];
  size_t expected_len = 0;
  for (size_t r = 0; r < 32; r++) {
    size_t sz = 64 + (r * 5U);
    uint8_t rec[256];
    for (size_t b = 0; b < sz; b++)
      rec[b] = (uint8_t)((r * 31U + b) & 0xffU);
    memcpy(expected + expected_len, rec, sz);
    expected_len += sz;

    qlinq_record_t qrec = {.sequence = r, .data = rec, .size = sz};
    while (qlinq_stream_send(wan_pub, &qrec) == QLINQ_SEND_WOULD_BLOCK)
      pump_ctx_bridge(ctx, bridge, 2, true);
  }
  (void)qlinq_endpoint_flush(wan_src);

  uint8_t got1[sizeof(expected)], got2[sizeof(expected)];
  size_t off1 = 0, off2 = 0, cnt1 = 0, cnt2 = 0;
  for (int i = 0; i < 500 && (cnt1 < 32 || cnt2 < 32); i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    (void)qlinq_bridge_flush(bridge);

    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.stream == rx1_sub) {
          assert(off1 + ev.record.size <= sizeof(got1));
          memcpy(got1 + off1, ev.record.data, ev.record.size);
          off1 += ev.record.size;
          cnt1++;
        } else if (ev.stream == rx2_sub) {
          assert(off2 + ev.record.size <= sizeof(got2));
          memcpy(got2 + off2, ev.record.data, ev.record.size);
          off2 += ev.record.size;
          cnt2++;
        }
      }
      qlinq_event_release(&ev);
    }
  }

  assert(cnt1 == 32 && cnt2 == 32);
  assert(off1 == expected_len && off2 == expected_len);
  assert(memcmp(got1, expected, expected_len) == 0);
  assert(memcmp(got2, expected, expected_len) == 0);

  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.records_forwarded == 32);
  assert(bstats.downstream.group_native_packets_sent > 0);

  /* close both downstream subscriptions and verify upstream unsubscribes */
  qlinq_stream_close(rx1_sub);
  qlinq_stream_close(rx2_sub);
  for (int i = 0; i < 200; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(wan_pub, &pub_stats));
    if (!bstats.upstream_subscribed && pub_stats.subscribers == 0)
      break;
  }
  assert(!bstats.upstream_subscribed);
  assert(bstats.upstream_unsubscriptions == 1);
  assert(pub_stats.subscribers == 0);

  /* re-subscribe two streams and verify bridge re-subscribes upstream */
  rx1_sub = qlinq_subscribe(rx1_ep, &lan_stream_cfg);
  rx2_sub = qlinq_subscribe(rx2_ep, &lan_stream_cfg);
  assert(rx1_sub && rx2_sub);
  wait_bridge_sub(ctx, bridge, true, 200, &bstats);
  assert(bstats.upstream_subscribed);
  assert(bstats.upstream_subscriptions == 2);

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test two-bridge mesh chain: flexicast A -> p2p -> flexicast B */
static void test_mesh_chain_and_eager_subscribe(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_stream_config_t stream_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_FIXEDRATE, "mesh/bus");
  qlinq_stream_config_t rel_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "mesh/bus");

  /* site A flexicast publisher */
  qlinq_endpoint_config_t site_a_cfg =
      make_fc_ep(true, 19830, "site-a", "232.42.42.30", 19930);
  qlinq_endpoint_t *site_a = qlinq_listen(ctx, &site_a_cfg);
  assert(site_a != NULL);
  qlinq_stream_t *pub_a = qlinq_publish(site_a, &stream_cfg);
  assert(pub_a != NULL);

  /* bridge 1 (egress): multicast-fanout -> p2p listener, eager_subscribe */
  qlinq_bridge_config_t b1_cfg =
      make_bridge_cfg(make_fc_ep(false, 19830, "site-a", NULL, 0), stream_cfg,
                      make_ep(true, 19831, "wan-hop"), rel_cfg);
  b1_cfg.eager_subscribe = true;
  b1_cfg.ordered_fec_data = true;
  qlinq_bridge_t *b1 = qlinq_bridge_open(&b1_cfg);
  assert(b1 != NULL);

  /* verify eager_subscribe subscribes to site A with zero downstream peers */
  qlinq_bridge_stats_t s1 = {0};
  wait_bridge_sub(ctx, b1, true, 200, &s1);
  assert(s1.upstream_subscribed);
  assert(s1.downstream_subscribers == 0);

  /* bridge 2 (ingress): p2p client -> site B flexicast publisher */
  qlinq_bridge_config_t b2_cfg = make_bridge_cfg(
      make_ep(false, 19831, "wan-hop"), rel_cfg,
      make_fc_ep(true, 19832, "site-b", "232.42.42.32", 19932), stream_cfg);
  b2_cfg.min_downstream_subscribers = 1;
  b2_cfg.ordered_fec_data = true;
  qlinq_bridge_t *b2 = qlinq_bridge_open(&b2_cfg);
  assert(b2 != NULL);

  qlinq_endpoint_config_t site_b_rx_cfg =
      make_fc_ep(false, 19832, "site-b", NULL, 0);
  qlinq_stream_t *sub_b = open_ctx_sub(ctx, &site_b_rx_cfg, &stream_cfg, NULL);

  qlinq_bridge_stats_t s2 = {0};
  qlinq_endpoint_stats_t a_stats = {0};
  for (int i = 0; i < 400; i++) {
    pump_ctx_bridge(ctx, b1, 2, true);
    assert(qlinq_bridge_service(b2, 2) == QLINQ_STATUS_OK);
    assert(qlinq_endpoint_get_stats(site_a, &a_stats));
    assert(qlinq_bridge_get_stats(b1, &s1));
    assert(qlinq_bridge_get_stats(b2, &s2));
    if (a_stats.active_group_members == 1 && s1.downstream_subscribers == 1 &&
        s2.upstream_subscribed && s2.downstream.active_group_members == 1)
      break;
  }
  assert(a_stats.active_group_members == 1);
  assert(s1.downstream_subscribers == 1);
  assert(s2.upstream_subscribed);

  uint8_t expected[20 * 200];
  for (size_t i = 0; i < sizeof(expected); i++)
    expected[i] = (uint8_t)((i * 17U + 3U) & 0xffU);
  for (size_t r = 0; r < 20; r++) {
    qlinq_record_t qrec = {
        .sequence = r, .data = expected + r * 200U, .size = 200U};
    assert(qlinq_stream_send(pub_a, &qrec) != QLINQ_SEND_INVALID);
  }
  (void)qlinq_endpoint_flush(site_a);

  uint8_t received[sizeof(expected)];
  size_t rx_off = 0, rx_cnt = 0;
  for (int i = 0; i < 500 && rx_cnt < 20; i++) {
    (void)qlinq_service(ctx, 2);
    assert(qlinq_bridge_service(b1, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(b1);
    assert(qlinq_bridge_service(b2, 2) == QLINQ_STATUS_OK);
    (void)qlinq_bridge_flush(b2);
    rx_cnt += drain_rx_records(ctx, sub_b, received, sizeof(received), &rx_off);
  }
  assert(rx_cnt == 20 && rx_off == sizeof(expected));
  assert(memcmp(received, expected, sizeof(expected)) == 0);

  assert(qlinq_bridge_get_stats(b1, &s1));
  assert(qlinq_bridge_get_stats(b2, &s2));
  assert(s1.upstream.group_packets_received > 0);
  assert(s2.downstream.group_native_packets_sent > 0);

  qlinq_bridge_close(b2);
  qlinq_bridge_close(b1);
  qlinq_context_destroy(ctx);
}

/* test lossy upstream NACK repair ordering and TRACK_END propagation */
static void test_lossy_track_end_propagation(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg =
      make_raw_tp_cfg(true, 19840, on_lossy_src, &src_state);
  src_cfg.ep.simulated_loss_rate = 12;
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "loss/feed");
  qlinq_bridge_config_t bcfg = make_bridge_cfg(
      make_ep(false, 19840, "loss-test"), st,
      make_fc_ep(true, 19841, "loss-test", "232.42.42.41", 19941), st);
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  raw_rx_t rx_state;
  open_raw_rx(&rx_state, 19841, true);

  wait_src_sub(&src_state, rx_state.tp, NULL, bridge, NULL, 400, 2, 2000);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  uint8_t expected[40 * 512];
  for (size_t r = 0; r < 40; r++) {
    for (size_t b = 0; b < 512; b++)
      expected[r * 512 + b] = (uint8_t)((r * 13U + b) & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .object_id = r,
                        .data = expected + r * 512,
                        .size = 512,
                        .priority = 1};
    /* flush every record into its own coding object so loss exercises NACKs */
    publish_raw_obj(src_state.tp, rx_state.tp, bridge, NULL, &obj, true);
  }
  while (!transport_finish_track(src_state.tp, track))
    pump_tp_bridge(src_state.tp, bridge, 2, 1);

  qlinq_bridge_stats_t bstats = {0};
  wait_raw_rx_done(src_state.tp, &rx_state, bridge, 40, 1, 1000, 2000, &bstats);

  assert(bstats.completed);
  assert(bstats.track_ends_received >= 1);
  assert(bstats.track_ends_forwarded == 1);
  assert(rx_state.records == 40);
  assert(rx_state.bytes == sizeof(expected));
  assert(rx_state.track_ends >= 1);
  assert(memcmp(rx_state.buf, expected, sizeof(expected)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}
#endif

/* test p2p -> p2p and multicast-fanout -> multicast-fanout hops */
static void test_same_mode_hop(bool multicast, uint16_t base_port) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_stream_config_t st_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "hop/feed");
  uint16_t dn_port = (uint16_t)(base_port + 1U);

  qlinq_endpoint_config_t src_cfg =
      multicast ? make_fc_ep(true, base_port, "hop-secret", "232.42.42.51",
                             (uint16_t)(base_port + 100U))
                : make_ep(true, base_port, "hop-secret");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_t *pub = qlinq_publish(src, &st_cfg);
  assert(pub != NULL);

  qlinq_endpoint_config_t up_ep =
      multicast ? make_fc_ep(false, base_port, "hop-secret", NULL, 0)
                : make_ep(false, base_port, "hop-secret");
  qlinq_endpoint_config_t dn_ep =
      multicast ? make_fc_ep(true, dn_port, "hop-secret", "232.42.42.52",
                             (uint16_t)(base_port + 101U))
                : make_ep(true, dn_port, "hop-secret");
  qlinq_bridge_config_t bcfg = make_bridge_cfg(up_ep, st_cfg, dn_ep, st_cfg);
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t rx_cfg =
      multicast ? make_fc_ep(false, dn_port, "hop-secret", NULL, 0)
                : make_ep(false, dn_port, "hop-secret");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &st_cfg, NULL);

  qlinq_bridge_stats_t bstats = {0};
  qlinq_endpoint_stats_t src_stats = {0};
  qlinq_stream_stats_t pub_stats = {0};
  for (int i = 0; i < 400; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_endpoint_get_stats(src, &src_stats));
    assert(qlinq_stream_get_stats(pub, &pub_stats));
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed && pub_stats.subscribers == 1 &&
        (!multicast || (src_stats.active_group_members == 1 &&
                        bstats.downstream.active_group_members == 1)))
      break;
  }
  assert(bstats.upstream_subscribed && pub_stats.subscribers == 1);

  uint8_t expected[16 * 128];
  for (size_t i = 0; i < sizeof(expected); i++)
    expected[i] = (uint8_t)((i * 23U + 9U) & 0xffU);
  for (size_t r = 0; r < 16; r++) {
    qlinq_record_t qrec = {
        .sequence = r, .data = expected + r * 128U, .size = 128U};
    assert(qlinq_stream_send(pub, &qrec) != QLINQ_SEND_INVALID);
  }
  (void)qlinq_endpoint_flush(src);

  uint8_t got[sizeof(expected)];
  size_t off = 0, cnt = 0;
  recv_records_loop(NULL, NULL, ctx, bridge, sub, got, sizeof(got), &off, &cnt,
                    16, 400, true, 0);
  assert(cnt == 16 && off == sizeof(expected));
  assert(memcmp(got, expected, sizeof(expected)) == 0);
  if (multicast) {
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(bstats.upstream.group_packets_received > 0);
    assert(bstats.downstream.group_native_packets_sent > 0);
  }

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test rateless demand unsubscribe with in-flight checkpoints, finished track,
 * and baseline resume */
static void test_rateless_demand_baseline_and_unsubscribe(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19860);

  /* keep a standing subscriber on src so mid-stream objects advance baseline */
  raw_rx_t tap_state;
  open_raw_rx(&tap_state, 19860, false);

  wait_src_sub(&src_state, tap_state.tp, NULL, NULL, NULL, 300, 0, 1000);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  /* advance upstream object_id before bridge ever subscribes */
  for (size_t r = 0; r < 24; r++) {
    uint8_t pre[64];
    memset(pre, (int)(0xa0U + r), sizeof(pre));
    moq_object_t obj = {
        .track_id = track, .object_id = r, .data = pre, .size = sizeof(pre)};
    assert(transport_publish_ex(src_state.tp, &obj) != QLINQ_SEND_FAILED);
    (void)transport_publish_flush(src_state.tp);
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
  }

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19860, 19861, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = false;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_config_t st_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "loss/feed");
  qlinq_endpoint_t *rx_ep = NULL;
  qlinq_stream_t *sub = open_p2p_rx(
      ctx, 19861, "loss-test", QLINQ_DELIVERY_RATELESS, "loss/feed", &rx_ep);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed && src_state.subscribers == 2)
      break;
  }
  assert(bstats.upstream_subscribed && src_state.subscribers == 2);

  /* send first batch after baseline and finish track on non-propagating bridge
   */
  uint8_t batch1[16 * 128];
  for (size_t r = 0; r < 16; r++) {
    memset(batch1 + r * 128, (int)(0x10U + r), 128);
    moq_object_t obj = {.track_id = track,
                        .object_id = 24 + r,
                        .data = batch1 + r * 128,
                        .size = 128};
    assert(transport_publish_ex(src_state.tp, &obj) != QLINQ_SEND_FAILED);
  }
  assert(transport_finish_track(src_state.tp, track));

  uint8_t got1[sizeof(batch1)];
  size_t off1 = 0, cnt1 = 0;
  recv_records_loop(src_state.tp, tap_state.tp, ctx, bridge, sub, got1,
                    sizeof(got1), &off1, &cnt1, 16, 400, true, 0);
  assert(cnt1 == 16 && off1 == sizeof(batch1));
  assert(memcmp(got1, batch1, sizeof(batch1)) == 0);

  /* close downstream so bridge unsubscribes upstream while src still sends a
   * checkpoint on the retired alias */
  (void)qlinq_bridge_flush(bridge);
  qlinq_stream_close(sub);
  wait_bridge_sub(ctx, bridge, false, 100, &bstats);
  assert(!bstats.upstream_subscribed);

  uint8_t inflight[64] = {0x55};
  moq_object_t inf_obj = {.track_id = track,
                          .object_id = 40,
                          .data = inflight,
                          .size = sizeof(inflight)};
  (void)transport_publish_ex(src_state.tp, &inf_obj);
  (void)transport_publish_flush(src_state.tp);

  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (src_state.subscribers == 1)
      break;
  }
  /* demand gating must unsubscribe even after TRACK_END, with 0 protocol errors
   */
  assert(!bstats.upstream_subscribed);
  assert(src_state.subscribers == 1);
  assert(bstats.upstream_unsubscriptions == 1);
  assert(bstats.upstream.protocol_errors == 0);
  assert(bstats.downstream.protocol_errors == 0);

  /* publish while unsubscribed, then re-subscribe and verify second baseline */
  for (size_t r = 0; r < 10; r++) {
    uint8_t skip[64];
    memset(skip, (int)(0xc0U + r), sizeof(skip));
    moq_object_t obj = {.track_id = track,
                        .object_id = 50 + r,
                        .data = skip,
                        .size = sizeof(skip)};
    (void)transport_publish_ex(src_state.tp, &obj);
    (void)transport_publish_flush(src_state.tp);
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
  }

  sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);
  for (int i = 0; i < 300; i++) {
    transport_tick(src_state.tp);
    transport_tick(tap_state.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_subscribed && src_state.subscribers == 2)
      break;
  }
  assert(bstats.upstream_subscribed && src_state.subscribers == 2);
  assert(bstats.upstream_subscriptions == 2);

  uint8_t batch2[8 * 96];
  for (size_t r = 0; r < 8; r++) {
    memset(batch2 + r * 96, (int)(0x30U + r), 96);
    moq_object_t obj = {.track_id = track,
                        .object_id = 60 + r,
                        .data = batch2 + r * 96,
                        .size = 96};
    publish_raw_obj(src_state.tp, tap_state.tp, bridge, NULL, &obj, true);
  }
  uint8_t got2[sizeof(batch2)];
  size_t off2 = 0, cnt2 = 0;
  recv_records_loop(src_state.tp, tap_state.tp, ctx, bridge, sub, got2,
                    sizeof(got2), &off2, &cnt2, 8, 400, true, 0);
  assert(cnt2 == 8 && off2 == sizeof(batch2));
  assert(memcmp(got2, batch2, sizeof(batch2)) == 0);
  qlinq_endpoint_stats_t rx_estats = {0};
  assert(qlinq_endpoint_get_stats(rx_ep, &rx_estats));
  assert(rx_estats.protocol_errors == 0);
  assert(rx_estats.connections_closed == 0);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(tap_state.tp);
  transport_destroy(src_state.tp);
}

/* test settled TRACK_END survives upstream disconnect while queue drains */
static void test_settled_track_end_across_disconnect(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19864);

  /* eager_subscribe buffers all records + TRACK_END before downstream joins */
  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19864, 19865, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  uint8_t expected[20 * 128];
  for (size_t r = 0; r < 20; r++) {
    memset(expected + r * 128, (int)(0x40U + r), 128);
    moq_object_t obj = {.track_id = track,
                        .object_id = r,
                        .data = expected + r * 128,
                        .size = 128};
    assert(transport_publish_ex(src_state.tp, &obj) != QLINQ_SEND_FAILED);
  }
  assert(transport_finish_track(src_state.tp, track));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 20 && bstats.track_ends_received == 1)
      break;
  }
  assert(bstats.records_received == 20);
  assert(bstats.queued_records == 20);
  assert(bstats.track_ends_received == 1);
  assert(!bstats.completed);

  /* disconnect upstream before any downstream subscriber drains the queue */
  transport_shutdown(src_state.tp, "publisher done");
  for (int i = 0; i < 200; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 0)
      break;
  }
  assert(bstats.upstream_connections == 0);
  transport_destroy(src_state.tp);
  src_state.tp = NULL;

  raw_rx_t rx_state;
  open_raw_rx(&rx_state, 19865, false);
  wait_raw_rx_done(NULL, &rx_state, bridge, 20, 1, 400, 1000, &bstats);
  assert(bstats.completed);
  assert(bstats.track_ends_forwarded == 1);
  assert(rx_state.records == 20);
  assert(rx_state.track_ends >= 1);
  assert(memcmp(rx_state.buf, expected, sizeof(expected)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
}

/* test fixed-rate ordered forwarding advances past wholly lost objects */
static void test_fixedrate_wholly_lost_progress(void) {
  lossy_src_t lossy_src;
  open_raw_src(&lossy_src, 19867);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19867, 19869, "fixed", QLINQ_DELIVERY_FIXEDRATE,
                          QLINQ_DELIVERY_RELIABLE, "fixed/feed");
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  bcfg.upstream.endpoint.receive_object_timeout_ms = 20;
  bcfg.upstream.stream.repair_policy.present = QLINQ_REPAIR_CONFIDENCE;
  bcfg.upstream.stream.repair_policy.proactive_confidence = 0;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  /* disable proactive parity on source so single-symbol drops are wholly lost
   */
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_ENABLED, "fixed/feed");
  qlinq_repair_policy_t uncoded = {.present = QLINQ_REPAIR_CONFIDENCE,
                                   .proactive_confidence = 0};
  assert(transport_set_track_repair_policy(lossy_src.tp, &track, &uncoded));

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_t *sub = open_p2p_rx(
      ctx, 19869, "fixed", QLINQ_DELIVERY_RELIABLE, "fixed/feed", NULL);

  wait_src_sub(&lossy_src, NULL, ctx, bridge, NULL, 400, 2, 1000);
  transport_conn_t *sender = transport_connection_at(lossy_src.tp, 0);
  assert(sender);

  /* Remove two complete source rows before packetization. The reliable
   * frontiers still reach the bridge even when they share a send turn. */
  for (size_t r = 0; r < 24; r++) {
    uint8_t msg[64];
    memset(msg, (int)(r + 1U), sizeof(msg));
    moq_object_t obj = {
        .track_id = track, .object_id = r, .data = msg, .size = sizeof(msg)};
    publish_raw_obj(lossy_src.tp, NULL, bridge, NULL, &obj, true);
    if (r == 8 || r == 15) {
      assert(quicly_get_num_datagram_frames_path(sender->quic, 0) == 1);
      quicly_discard_datagram_frames(sender->quic, 0);
    }
    for (unsigned turn = 0;
         turn < 400 && quicly_get_num_datagram_frames_path(sender->quic, 0);
         turn++)
      pump_tp_bridge(lossy_src.tp, bridge, 1, 1);
    assert(quicly_get_num_datagram_frames_path(sender->quic, 0) == 0);
  }

  uint8_t got[24 * 64];
  size_t off = 0, cnt = 0;
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 200; i++) {
    transport_tick(lossy_src.tp);
    assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, sizeof(got), &off);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (cnt == 22 && bstats.queued_records == 0)
      break;
  }
  assert(bstats.upstream_objects_lost == 2);
  assert(cnt == 22);
  assert(cnt == bstats.records_forwarded);
  /* verify monotonic record ordering across skipped holes */
  uint8_t prev = 0;
  for (size_t i = 0; i < cnt; i++) {
    uint8_t cur = got[i * 64];
    assert(cur > prev);
    prev = cur;
  }

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(lossy_src.tp);
}

/* test non-terminal assembler eviction recovers via whole-object repair */
static void test_assembler_loss_vs_terminal_retirement(void) {
  udp_proxy_t proxy;
  udp_proxy_open(&proxy, 19872, 19871);

  lossy_src_t src_state;
  open_raw_src(&src_state, 19871);

  /* 1 assembler slot + 4 KiB multi-symbol objects forces LRU assembler eviction
   */
  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19872, 19873, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  bcfg.upstream.endpoint.receive_object_timeout_ms = 15;
  bcfg.upstream.endpoint.limits.max_active_receive_objects_per_peer = 1;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_t *sub = open_p2p_rx(ctx, 19873, "loss-test",
                                    QLINQ_DELIVERY_RELIABLE, "loss/feed", NULL);

  wait_src_sub(&src_state, NULL, ctx, bridge, &proxy, 400, 2, 1000);

  proxy.drop_every_s2c = 5;
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  enum { NREC = 12, RECSZ = 4096 };
  uint8_t *expected = malloc(NREC * RECSZ);
  uint8_t *got = malloc(NREC * RECSZ);
  assert(expected && got);

  for (size_t r = 0; r < NREC; r++) {
    for (size_t b = 0; b < RECSZ; b++)
      expected[r * RECSZ + b] = (uint8_t)((r * 37U + b) & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .object_id = r,
                        .data = expected + r * RECSZ,
                        .size = RECSZ};
    publish_raw_obj(src_state.tp, NULL, bridge, &proxy, &obj, true);
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
  }
  /* stop dropping during repair tail so recovery completes deterministically */
  proxy.drop_every_s2c = 0;
  while (!transport_finish_track(src_state.tp, track)) {
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
  }

  size_t off = 0, cnt = 0;
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 1500; i++) {
    udp_proxy_pump(&proxy);
    transport_tick(src_state.tp);
    udp_proxy_pump(&proxy);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&proxy);
    (void)qlinq_service(ctx, 2);
    cnt += drain_rx_records(ctx, sub, got, NREC * RECSZ, &off);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && cnt == NREC)
      break;
    usleep(1000);
  }
  assert(bstats.completed);
  assert(cnt == NREC && off == NREC * RECSZ);
  assert(memcmp(got, expected, NREC * RECSZ) == 0);
  /* partial assemblers were evicted, yet 0 terminal upstream losses occurred */
  assert(bstats.upstream.fec_objects_lost > 0);
  assert(bstats.upstream_objects_lost == 0);

  close(proxy.fd);
  free(got);
  free(expected);
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test forwarding FIFO overflow surfaces QLINQ_STATUS_RESOURCE_LIMIT + drops */
static void test_fifo_overflow_surfaces_loss(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19876);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19876, 19877, "fifo", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "fifo/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.max_queued_records = 3;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "fifo/feed");
  /* send 2 grouped coding objects (4 records each = 8 records > cap 3) */
  for (size_t r = 0; r < 8; r++) {
    uint8_t rec[32];
    memset(rec, (int)(r + 1U), sizeof(rec));
    moq_object_t obj = {
        .track_id = track, .object_id = r, .data = rec, .size = sizeof(rec)};
    assert(transport_publish_ex(src_state.tp, &obj) != QLINQ_SEND_FAILED);
  }
  assert(transport_publish_flush(src_state.tp));

  qlinq_status_t st = QLINQ_STATUS_OK;
  for (int i = 0; i < 200; i++) {
    transport_tick(src_state.tp);
    st = qlinq_bridge_service(bridge, 2);
    if (st != QLINQ_STATUS_OK)
      break;
  }
  assert(st == QLINQ_STATUS_RESOURCE_LIMIT);

  qlinq_bridge_stats_t bstats = {0};
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.records_received == 3);
  assert(bstats.records_dropped >= 1);

  /* before shutdown, service continues surfacing the fatal error */
  assert(qlinq_bridge_service(bridge, 0) == QLINQ_STATUS_RESOURCE_LIMIT);
  /* after shutdown, embedded callers can service transports to drain */
  assert(qlinq_bridge_shutdown(bridge, "fifo error") == QLINQ_STATUS_OK);
  for (int i = 0; i < 400 && !qlinq_bridge_is_drained(bridge); i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
  }
  assert(qlinq_bridge_is_drained(bridge));

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

typedef struct {
  transport_t *tp;
  bool authed;
  size_t subscribers;
  size_t keyframe_requests;
  char last_keyframe_track[64];
} video_pub_t;

static void on_video_pub(void *user_data, const transport_event_t *ev) {
  video_pub_t *pub = user_data;
  if (ev->type == TRANSPORT_EVENT_CONNECTED) {
    (void)transport_send_auth(pub->tp, ev->conn, (const uint8_t *)"vid-up", 6);
  } else if (ev->type == TRANSPORT_EVENT_AUTH_COMPLETE && ev->auth.success) {
    pub->authed = true;
  } else if (ev->type == TRANSPORT_EVENT_SUBSCRIBE) {
    pub->subscribers++;
  } else if (ev->type == TRANSPORT_EVENT_KEYFRAME_REQUEST) {
    pub->keyframe_requests++;
    strcpy(pub->last_keyframe_track, ev->track_id.name);
  }
}

typedef struct {
  transport_t *tp;
  transport_conn_t *conn;
  bool authed;
  size_t frames;
} video_rx_t;

static void on_video_rx(void *user_data, const transport_event_t *ev) {
  video_rx_t *rx = user_data;
  if (ev->type == TRANSPORT_EVENT_CONNECTED) {
    rx->conn = ev->conn;
    (void)transport_send_auth(rx->tp, ev->conn, (const uint8_t *)"vid-down", 8);
  } else if (ev->type == TRANSPORT_EVENT_AUTH_COMPLETE && ev->auth.success) {
    rx->authed = true;
    moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "cam/down"};
    (void)transport_subscribe_conn(rx->tp, ev->conn, track);
  } else if (ev->type == TRANSPORT_EVENT_OBJECT) {
    rx->frames++;
  }
}

static transport_config_t make_verified_raw_client(uint16_t port,
                                                   transport_callback_t cb,
                                                   void *user_data) {
  transport_config_t cfg = make_raw_tp_cfg(false, port, cb, user_data);
  cfg.ep.security.trust_store_file = QLINQ_TEST_VERIFIED_CERT;
  cfg.ep.security.certificate_file = QLINQ_TEST_VERIFIED_CERT;
  cfg.ep.security.private_key_file = QLINQ_TEST_VERIFIED_KEY;
  cfg.ep.security.verify_peer = true;
  cfg.ep.security.allow_insecure_peer = false;
  return cfg;
}

/* test rateless media finish, keyframe routing to listening publisher, and
 * atomic two-leg credential reload */
static void test_rateless_media_keyframe_and_reload(void) {
  qlinq_bridge_config_t bcfg = make_bridge_cfg(
      make_ep(true, 19880, "vid-up"),
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RATELESS, "cam/up"),
      make_ep(true, 19881, "vid-down"),
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RATELESS, "cam/down"));
  bcfg.upstream.listen = true;
  bcfg.min_downstream_subscribers = 1;
  bcfg.record_limit = 4;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  /* failed downstream reload must not mutate upstream identity */
  assert(qlinq_bridge_reload_credentials(
             bridge, "t/assets/untrusted.crt", "t/assets/untrusted.key",
             "t/assets/does-not-exist.crt",
             "t/assets/does-not-exist.key") == QLINQ_STATUS_IO);
  /* reload both legs atomically to verified.crt */
  assert(qlinq_bridge_reload_credentials(
             bridge, "t/assets/verified.crt", "t/assets/verified.key",
             "t/assets/verified.crt",
             "t/assets/verified.key") == QLINQ_STATUS_OK);
  /* fail again and verify verified.crt was retained on upstream */
  assert(qlinq_bridge_reload_credentials(
             bridge, "t/assets/untrusted.crt", "t/assets/untrusted.key",
             "t/assets/does-not-exist.crt",
             "t/assets/does-not-exist.key") == QLINQ_STATUS_IO);

  video_pub_t pub = {0};
  transport_config_t pub_cfg =
      make_verified_raw_client(19880, on_video_pub, &pub);
  pub.tp = transport_create(&pub_cfg);
  assert(pub.tp != NULL);

  video_rx_t rx = {0};
  transport_config_t rx_cfg = make_verified_raw_client(19881, on_video_rx, &rx);
  rx.tp = transport_create(&rx_cfg);
  assert(rx.tp != NULL);

  for (int i = 0; i < 400 && pub.subscribers == 0; i++) {
    transport_tick(pub.tp);
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    usleep(1000);
  }
  assert(pub.subscribers == 1);

  /* unrelated downstream track keyframe request must not forward */
  moq_track_id_t wrong_track = {.type = MOQ_TRACK_VIDEO, .name = "other/cam"};
  assert(transport_request_keyframe(rx.tp, wrong_track));
  for (int i = 0; i < 40; i++) {
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(pub.tp);
  }
  assert(pub.keyframe_requests == 0);

  /* matching downstream track keyframe request routes to listening publisher */
  moq_track_id_t right_track = {.type = MOQ_TRACK_VIDEO, .name = "cam/down"};
  moq_track_id_t subscribed_track = right_track;
  subscribed_track.flags = MOQ_TRACK_FLAG_FEC_RATELESS;
  moq_track_id_t other_mode = right_track;
  other_mode.flags = MOQ_TRACK_FLAG_FEC_ENABLED;
  /* An unrelated subscription change in this batch must see the same demand
   * that exists before the later unsubscribe. */
  assert(transport_subscribe_conn(rx.tp, rx.conn, wrong_track));
  assert(transport_request_keyframe(rx.tp, other_mode));
  assert(transport_request_keyframe(rx.tp, right_track));
  /* Both commands arrive on the same control stream. The earlier request
   * belongs to the subscription that is still active when it arrives. */
  assert(transport_unsubscribe(rx.tp, subscribed_track));
  for (int i = 0; i < 100 && pub.keyframe_requests == 0; i++) {
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(pub.tp);
    usleep(1000);
  }
  assert(pub.keyframe_requests == 1);
  assert(strcmp(pub.last_keyframe_track, "cam/up") == 0);
  assert(transport_subscribe_conn(rx.tp, rx.conn, subscribed_track));
  assert(transport_request_keyframe(rx.tp, subscribed_track));
  for (int i = 0; i < 100 && pub.keyframe_requests < 2; i++) {
    transport_tick(rx.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(pub.tp);
  }
  assert(pub.keyframe_requests == 2);

  /* send 4 rateless video frames and verify record_limit completes cleanly */
  moq_track_id_t up_track = {.type = MOQ_TRACK_VIDEO,
                             .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                             .name = "cam/up"};
  for (size_t f = 0; f < 4; f++) {
    uint8_t frame[256];
    memset(frame, (int)(0x70U + f), sizeof(frame));
    moq_object_t obj = {.track_id = up_track,
                        .group_id = f,
                        .object_id = 0,
                        .data = frame,
                        .size = sizeof(frame),
                        .is_keyframe = f == 0};
    assert(transport_publish_ex(pub.tp, &obj) != QLINQ_SEND_FAILED);
  }

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 300; i++) {
    transport_tick(pub.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    transport_tick(rx.tp);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.completed && rx.frames == 4)
      break;
    usleep(1000);
  }
  assert(bstats.completed);
  assert(bstats.track_ends_forwarded == 0);
  assert(rx.frames == 4);

  transport_destroy(rx.tp);
  transport_destroy(pub.tp);
  qlinq_bridge_close(bridge);
}

/* test partial downstream publication accounting when one peer backpressures */
static void test_partial_downstream_publication(void) {
  udp_proxy_t stall_proxy;
  udp_proxy_open(&stall_proxy, 19886, 19885);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = make_ep(true, 19884, "part");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t st_cfg =
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_DATAGRAM, "vid/part");
  qlinq_stream_t *pub = qlinq_publish(src, &st_cfg);
  assert(pub != NULL);

  /* small initial_cwnd_packets so blackholed peer backpressures quickly */
  qlinq_bridge_config_t bcfg =
      make_bridge_cfg(make_ep(false, 19884, "part"), st_cfg,
                      make_ep(true, 19885, "part"), st_cfg);
  bcfg.min_downstream_subscribers = 2;
  bcfg.downstream.endpoint.initial_cwnd_packets = 4;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t rx_ok_cfg = make_ep(false, 19885, "part");
  qlinq_endpoint_config_t rx_stall_cfg = make_ep(false, 19886, "part");
  qlinq_stream_t *healthy = open_ctx_sub(ctx, &rx_ok_cfg, &st_cfg, NULL);
  (void)open_ctx_sub(ctx, &rx_stall_cfg, &st_cfg, NULL);

  qlinq_bridge_stats_t bstats = {0};
  qlinq_stream_stats_t pstats = {0};
  for (int i = 0; i < 400; i++) {
    udp_proxy_pump(&stall_proxy);
    (void)qlinq_service(ctx, 2);
    udp_proxy_pump(&stall_proxy);
    drain_other_events(ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    udp_proxy_pump(&stall_proxy);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(pub, &pstats));
    if (bstats.downstream_subscribers == 2 && pstats.subscribers == 1)
      break;
  }
  assert(bstats.downstream_subscribers == 2 && pstats.subscribers == 1);

  /* each record uses >half of 64 DATAGRAM slots: stalled peer holds record 1 */
  stall_proxy.drop_every_s2c = 1;
  uint8_t frame[48 * 1024], received[sizeof(frame)];
  for (size_t f = 0; f < 2; f++) {
    memset(frame, (int)(0x20U + f), sizeof(frame));
    qlinq_record_t rec = {.group_id = f, .data = frame, .size = sizeof(frame)};
    assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_SENT);

    size_t bytes = 0;
    for (int i = 0; i < 400 && bytes == 0; i++) {
      (void)qlinq_service(ctx, 1);
      (void)drain_rx_records(ctx, healthy, received, sizeof(received), &bytes);
      udp_proxy_pump(&stall_proxy);
      assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
      udp_proxy_pump(&stall_proxy);
    }
    assert(bytes == sizeof(frame) && memcmp(frame, received, bytes) == 0);
  }
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.records_forwarded == 2 && bstats.records_partial == 1);
  assert(bstats.records_partial == bstats.downstream.publish_partial);

  close(stall_proxy.fd);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

static void test_expired_one_shot_at_limit(void) {
  lossy_src_t src;
  open_raw_src(&src, 22154);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(22154, 22155, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  cfg.eager_subscribe = true;
  cfg.ordered_fec_data = true;
  cfg.propagate_track_end = true;
  cfg.downstream.endpoint.limits.max_connections = 2;
  cfg.receive_record_limit = 1;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  wait_src_sub(&src, NULL, NULL, bridge, NULL, 300, 2, 0);

  uint8_t payload = 42;
  moq_object_t record = {
      .track_id = make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed"),
      .data = &payload,
      .size = sizeof(payload),
      .deadline_mode = QLINQ_DEADLINE_FINITE,
      .deadline_budget_us = QLINQ_DEADLINE_MS(100),
      .flush_fec_block = true};
  assert(transport_publish_ex(src.tp, &record) == QLINQ_SEND_SENT);
  assert(transport_finish_track(src.tp, record.track_id));
  qlinq_bridge_stats_t st;
  for (int i = 0; i < 300; i++) {
    pump_tp_bridge(src.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &st));
    if (st.records_expired && st.track_ends_received)
      break;
  }
  assert(st.records_expired == 1 && st.track_ends_received == 1);
  assert(!st.completed && st.track_ends_forwarded == 0);

  raw_rx_t rx;
  open_raw_rx(&rx, 22155, false);
  wait_raw_rx_done(src.tp, &rx, bridge, 0, 1, 300, 0, &st);
  assert(st.completed && st.track_ends_forwarded == 1);
  assert(rx.records == 0 && rx.track_ends == 1);
  assert(st.downstream.track_ends_sent == 1);
  transport_destroy(rx.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
}

/* test empty one-shot observable TRACK_END and first-end boundary fencing */
static void test_one_shot_fencing_and_empty_end(void) {
  /* part 1: empty eager one-shot publication waits for subscriber + sends end
   */
  lossy_src_t src_state;
  open_raw_src(&src_state, 19890);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19890, 19891, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  assert(transport_finish_track(src_state.tp, track));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 200; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.track_ends_received == 1 && !bstats.upstream_subscribed)
      break;
  }
  assert(bstats.track_ends_received == 1);
  assert(!bstats.completed);

  /* disconnect upstream before downstream attaches, then publish a second run
   */
  transport_destroy(src_state.tp);
  open_raw_src(&src_state, 19890);
  pump_tp_bridge(src_state.tp, bridge, 2, 60);
  /* finished eager one-shot bridge must not subscribe to a second publication
   */
  assert(src_state.subscribers == 0);

  raw_rx_t rx_state;
  open_raw_rx(&rx_state, 19891, false);
  wait_raw_rx_done(NULL, &rx_state, bridge, 0, 1, 300, 0, &bstats);
  assert(bstats.completed);
  assert(bstats.records_forwarded == 0);
  assert(bstats.track_ends_forwarded == 1);
  assert(rx_state.records == 0 && rx_state.track_ends == 1);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);

  /* part 2: fence extra objects and second TRACK_END beyond first TRACK_END */
  open_raw_src(&src_state, 19892);
  bcfg.upstream.endpoint.port = 19892;
  bcfg.downstream.endpoint.port = 19893;
  bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  uint8_t first_rec[32] = {0xaa};
  moq_object_t first_obj = {.track_id = track,
                            .object_id = 0,
                            .data = first_rec,
                            .size = sizeof(first_rec)};
  assert(transport_publish_ex(src_state.tp, &first_obj) != QLINQ_SEND_FAILED);
  assert(transport_finish_track(src_state.tp, track));

  /* inject a rogue post-end object_id=1 and second TRACK_END from publisher */
  uint8_t extra_rec[32] = {0xbb};
  moq_object_t extra_obj = {.track_id = track,
                            .object_id = 1,
                            .data = extra_rec,
                            .size = sizeof(extra_rec)};
  (void)transport_publish_ex(src_state.tp, &extra_obj);
  (void)transport_finish_track(src_state.tp, track);

  for (int i = 0; i < 200; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.track_ends_received >= 1 && bstats.records_received >= 1)
      break;
  }
  assert(bstats.records_received == 1);
  assert(bstats.track_ends_received == 1);

  open_raw_rx(&rx_state, 19893, false);
  wait_raw_rx_done(NULL, &rx_state, bridge, 1, 1, 300, 0, &bstats);
  assert(bstats.completed);
  assert(rx_state.records == 1 && rx_state.bytes == sizeof(first_rec));
  assert(memcmp(rx_state.buf, first_rec, sizeof(first_rec)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* Test fixed-rate startup reordering, terminal eviction, and outage slide. */
static void test_fixedrate_startup_eviction_and_outage(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19894);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19894, 19895, "loss-test", QLINQ_DELIVERY_FIXEDRATE,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.upstream.endpoint.receive_object_timeout_ms = 20;
  bcfg.upstream.endpoint.limits.max_active_receive_objects_per_peer = 1;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_t *sub = open_p2p_rx(ctx, 19895, "loss-test",
                                    QLINQ_DELIVERY_RELIABLE, "loss/feed", NULL);

  wait_src_and_dn_sub(&src_state, ctx, bridge, 300);

  /* inject out-of-order mid-stream join datagrams (101 before 100), then LRU
   * assembler eviction on 102 vs 103, then a 5000-object outage */
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_ENABLED, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

  uint64_t startup_ids[2] = {101, 100};
  for (size_t k = 0; k < 2; k++) {
    uint8_t grp[6] = {0, 4, (uint8_t)(0x10U + startup_ids[k]), 1, 2, 3};
    send_single_fec_obj(sconn, alias, startup_ids[k], grp, sizeof(grp));
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  }

  uint8_t got[64];
  size_t off = 0, cnt = 0;
  qlinq_bridge_stats_t bstats = {0};
  recv_records_loop(src_state.tp, NULL, ctx, bridge, sub, got, sizeof(got),
                    &off, &cnt, 2, 100, false, 1000);
  assert(cnt == 2 && off == 8);
  /* 100 must be delivered before 101 with zero false pre-join loss */
  assert(got[0] == (uint8_t)(0x10U + 100U));
  assert(got[4] == (uint8_t)(0x10U + 101U));
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream_objects_lost == 0);

  /* now force fixed-rate LRU eviction on 2-symbol object 102 by symbol 0 of 103
   */
  uint8_t grp102[8] = {0, 6, 0x66, 1, 2, 3, 4, 5};
  uint8_t grp103[8] = {0, 6, 0x67, 1, 2, 3, 4, 5};
  const uint8_t *src_pair[2][2] = {{grp102, grp102 + 4}, {grp103, grp103 + 4}};
  /* send sym 0 of 102, then sym 0 of 103 (evicting 102), then sym 1 of 103,
   * then sym 0 + sym 1 of 102 */
  const struct {
    size_t which;
    uint16_t sym;
  } seq[] = {{0, 0}, {1, 0}, {1, 1}, {0, 0}, {0, 1}};
  for (size_t s = 0; s < sizeof(seq) / sizeof(seq[0]); s++) {
    assert(send_raw_fec_sym(sconn, alias, 102U + seq[s].which, seq[s].sym, 2, 4,
                            8, src_pair[seq[s].which][seq[s].sym], 4));
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
  }

  recv_records_loop(src_state.tp, NULL, ctx, bridge, sub, got, sizeof(got),
                    &off, &cnt, 3, 100, false, 1000);
  assert(cnt == 3 && off == 14);
  assert(got[8] == 0x67);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream.fec_objects_lost >= 1);
  assert(bstats.upstream_objects_lost == 1);

  /* reorder window is now empty at next=104; jump 5000 objects to 5104 */
  uint8_t grp5104[6] = {0, 4, 0x99, 9, 8, 7};
  send_single_fec_obj(sconn, alias, 5104, grp5104, sizeof(grp5104));

  recv_records_loop(src_state.tp, NULL, ctx, bridge, sub, got, sizeof(got),
                    &off, &cnt, 4, 100, false, 1000);
  assert(cnt == 4 && off == 18 && got[14] == 0x99);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream_objects_lost == 5001);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test terminal retirement before first object + unnamed alias reuse safety */
static void test_pre_first_object_retire_and_unnamed_alias(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19896);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19896, 19897, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RELIABLE, "retire/first");
  bcfg.min_downstream_subscribers = 1;
  bcfg.ordered_fec_data = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_config_t st_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "retire/first");
  qlinq_endpoint_t *rx_ep = NULL;
  qlinq_stream_t *sub = open_p2p_rx(
      ctx, 19897, "loss-test", QLINQ_DELIVERY_RELIABLE, "retire/first", &rx_ep);

  wait_src_sub(&src_state, NULL, ctx, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "retire/first");
  transport_conn_t *sconn = NULL;
  uint64_t first_alias = find_send_alias(src_state.tp, &track, &sconn);
  assert(first_alias == 1);

  /* send checkpoint [0..0] + OBJECT_RETIRE(0, 0) before any decoded object! */
  assert(transport_stream_write_track_checkpoint_frame(
      sconn->stream, first_alias, 0, 0, 0, false));
  transport_checkpoint_ack_state_t *cack =
      transport_checkpoint_ack(sconn, first_alias);
  cack->participating = true;
  cack->sent_initialized = true;
  cack->sent_group_id = 0;
  cack->sent_object_id = 0;
  assert(transport_recovery_send_retire(sconn, first_alias, 0, 0));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 100; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_objects_lost == 1)
      break;
  }
  assert(bstats.upstream_objects_lost == 1);

  /* now send object_id = 1; it must not wedge waiting for retired object 0 */
  uint8_t grp1[6] = {0, 4, 0x42, 1, 2, 3};
  send_single_fec_obj(sconn, first_alias, 1, grp1, sizeof(grp1));
  assert(transport_stream_write_track_checkpoint_frame(
      sconn->stream, first_alias, 0, 1, 1, false));
  cack->sent_object_id = 1;

  uint8_t got[16];
  size_t off = 0, cnt = 0;
  recv_records_loop(src_state.tp, NULL, ctx, bridge, sub, got, sizeof(got),
                    &off, &cnt, 1, 100, false, 0);
  assert(cnt == 1 && off == 4 && got[0] == 0x42);

  /* demand-unsubscribe unnamed track, queue an in-flight checkpoint on old
   * alias 4, and immediately re-subscribe before ticking src_state.tp! */
  qlinq_stream_close(sub);
  wait_bridge_sub(ctx, bridge, false, 100, &bstats);
  assert(!bstats.upstream_subscribed);

  /* queue stale checkpoint on old alias 4 before src processes UNSUBSCRIBE */
  assert(transport_stream_write_track_checkpoint_frame(
      sconn->stream, first_alias, 0, 2, 5, false));

  /* re-subscribe downstream -> bridge subscribes unnamed track with new alias
   */
  sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub != NULL);
  wait_bridge_sub(ctx, bridge, true, 100, &bstats);
  assert(bstats.upstream_subscribed);

  /* now tick src so the stale checkpoint on alias 4 lands while resubscribed */
  for (int i = 0; i < 100; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    (void)qlinq_service(ctx, 2);
  }
  uint64_t second_alias = 0;
  assert(transport_subscriptions_find_id(&sconn->send_subscriptions, &track,
                                         &second_alias) == 0);
  assert(second_alias == 2);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream.protocol_errors == 0);
  /* stale checkpoint [2..5] must not trigger NACKs on the new subscription */
  assert(bstats.upstream.repair_requests_sent == 0);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);

  /* also verify unnamed transport_subscribe gets monotonic sub_ids */
  raw_rx_t u_rx;
  open_raw_rx(&u_rx, 19896, false);
  for (int i = 0; i < 200 && !u_rx.authed; i++) {
    pump_pair(src_state.tp, u_rx.tp, 1);
    usleep(1000);
  }
  assert(u_rx.authed);

  moq_track_id_t utrack = make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "");
  assert(transport_subscribe(u_rx.tp, utrack));
  pump_pair(u_rx.tp, src_state.tp, 100);
  transport_conn_t *u_sconn = NULL;
  for (size_t c = 0; c < transport_connection_count(src_state.tp); c++) {
    transport_conn_t *cand = transport_connection_at(src_state.tp, c);
    if (transport_subscriptions_contains(&cand->send_subscriptions, &utrack)) {
      u_sconn = cand;
      break;
    }
  }
  assert(u_sconn != NULL);
  uint64_t u_alias1 = 0;
  assert(transport_subscriptions_find_id(&u_sconn->send_subscriptions, &utrack,
                                         &u_alias1) == 0);
  assert(u_alias1 >= 1);

  assert(transport_unsubscribe(u_rx.tp, utrack));
  assert(transport_stream_write_track_checkpoint_frame(
      u_sconn->stream, u_alias1, 0, 0, 3, false));
  assert(transport_subscribe(u_rx.tp, utrack));
  pump_pair(src_state.tp, u_rx.tp, 100);

  uint64_t u_alias2 = 0;
  assert(transport_subscriptions_find_id(&u_sconn->send_subscriptions, &utrack,
                                         &u_alias2) == 0);
  assert(u_alias2 > u_alias1);
  transport_stats_t u_stats = {0};
  assert(transport_get_stats(u_rx.tp, &u_stats));
  assert(u_stats.ep.protocol_errors == 0 &&
         u_stats.ep.repair_requests_sent == 0);
  assert(transport_unsubscribe(u_rx.tp, utrack));

  /* 300 ordinary fixed-rate media subscribe/unsubscribe cycles never exhaust
   * monotonic subscription ids */
  moq_track_id_t ord_track = {.type = MOQ_TRACK_VIDEO,
                              .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                              .name = "ordinary/cycle"};
  for (int c = 0; c < 300; c++) {
    assert(transport_subscribe(u_rx.tp, ord_track));
    assert(transport_unsubscribe(u_rx.tp, ord_track));
    if ((c & 15) == 15)
      pump_pair(u_rx.tp, src_state.tp, 10);
  }

  /* 300 idle rateless cycles also never exhaust monotonic subscription ids */
  moq_track_id_t idle_rl =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "idle/rateless");
  for (int c = 0; c < 300; c++) {
    assert(transport_subscribe(u_rx.tp, idle_rl));
    assert(transport_unsubscribe(u_rx.tp, idle_rl));
    pump_pair(u_rx.tp, src_state.tp, 4);
  }
  pump_pair(u_rx.tp, src_state.tp, 10);
  assert(transport_subscribe(u_rx.tp, idle_rl));
  assert(transport_unsubscribe(u_rx.tp, idle_rl));
  assert(transport_get_stats(u_rx.tp, &u_stats));
  assert(u_stats.ep.protocol_errors == 0);

  transport_destroy(u_rx.tp);
  transport_destroy(src_state.tp);
}

/* test byte-pressure eviction does not step past an earlier incoming object */
static void test_fixedrate_byte_pressure_incoming_bound(void) {
  lossy_src_t src_state = {0};
  transport_config_t src_cfg =
      make_raw_tp_cfg(true, 19898, on_lossy_src, &src_state);
  src_cfg.ep.limits.max_udp_payload_bytes = 1500;
  src_state.tp = transport_create(&src_cfg);
  assert(src_state.tp != NULL);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19898, 19899, "loss-test", QLINQ_DELIVERY_FIXEDRATE,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.max_queued_records = 2048;
  bcfg.max_queued_bytes = 128U * 1024U * 1024U;
  /* filling 64 MiB can take several seconds; keep objects 1 and 2 pending
   * until byte pressure triggers eviction, regardless of host load */
  bcfg.upstream.endpoint.receive_object_timeout_ms = UINT32_MAX;
  bcfg.upstream.endpoint.limits.max_udp_payload_bytes = 1500;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_ENABLED, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);
  sconn->negotiated_limits.max_fec_record_bytes = TRANSPORT_MAX_FEC_OBJECT_SIZE;

  /* send object 0 so startup clears and reorder_next_object_id == 1 */
  uint8_t grp0[6] = {0, 4, 0xaa, 0, 0, 0};
  send_single_fec_obj(sconn, alias, 0, grp0, sizeof(grp0));
  pump_tp_bridge(src_state.tp, bridge, 1, 40);

  /* build one 1 MiB grouped payload (16 x 65534-byte records = 1048576 B) */
  uint8_t *big_obj = malloc(TRANSPORT_MAX_FEC_OBJECT_SIZE);
  assert(big_obj != NULL);
  memset(big_obj, 0x33, TRANSPORT_MAX_FEC_OBJECT_SIZE);
  for (size_t r = 0; r < 16; r++) {
    uint16_t rlen = htons(65534U);
    memcpy(big_obj + r * 65536U, &rlen, 2);
  }

  /* leave object 1 and 2 missing; buffer 64 x 1 MiB objects (3..66) = 64 MiB */
  enum { SYM_SZ = 1024, DATA_SYMS = 1024 };
  for (uint64_t oid = 3; oid < 67; oid++) {
    big_obj[2] = (uint8_t)oid;
    for (uint16_t sym = 0; sym < DATA_SYMS; sym++) {
      while (!send_raw_fec_sym(sconn, alias, oid, sym, DATA_SYMS, SYM_SZ,
                               TRANSPORT_MAX_FEC_OBJECT_SIZE,
                               big_obj + (size_t)sym * SYM_SZ, SYM_SZ))
        pump_tp_bridge(src_state.tp, bridge, 0, 1);
      if ((sym & 31U) == 31U)
        pump_tp_bridge(src_state.tp, bridge, 0, 1);
    }
    pump_tp_bridge(src_state.tp, bridge, 0, 8);
  }
  free(big_obj);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 60; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream.fec_objects_decoded >= 65)
      break;
  }
  /* object 0 unpacked (1 rec); 3..66 sit in reorder at 64 MiB behind missing
   * 1,2 */
  assert(bstats.records_received == 1);

  /* now send object 2 (1 < 2 < 3) under full 64 MiB byte pressure!
   * pressure eviction must step 1 -> 2 (not past 2!), deliver 2, and
   * drain 3..66 */
  uint8_t grp2[6] = {0, 4, 0xbb, 1, 2, 3};
  send_single_fec_obj(sconn, alias, 2, grp2, sizeof(grp2));

  for (int i = 0; i < 80; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 1 + 1 + 64 * 16)
      break;
  }
  assert(bstats.records_received == 1 + 1 + 64 * 16);
  assert(bstats.upstream_objects_lost == 1);
  assert(bstats.records_dropped == 0);

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* test upstream disconnect flushes decoded objects and backpressure waits */
static void test_disconnect_flush_and_backpressure_wait(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19902);

  /* 96 KiB stream budget leaves ~32 KiB above the 64 KiB control reserve */
  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19902, 19903, "loss-test", QLINQ_DELIVERY_FIXEDRATE,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.upstream.endpoint.reconnect_enabled = true;
  bcfg.upstream.endpoint.reconnect_initial_delay_ms = 5;
  bcfg.upstream.endpoint.receive_object_timeout_ms = 5000;
  bcfg.downstream.endpoint.limits.max_reliable_record_bytes = 20480U;
  bcfg.downstream.endpoint.limits.max_stream_egress_bytes = 96U * 1024U;
  bcfg.downstream.endpoint.limits.max_total_stream_egress_bytes =
      3U * 1024U * 1024U;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_t *sub = open_p2p_rx(ctx, 19903, "loss-test",
                                    QLINQ_DELIVERY_RELIABLE, "loss/feed", NULL);

  wait_src_and_dn_sub(&src_state, ctx, bridge, 300);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_ENABLED, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

  /* part 1: send mid-stream objects 100 and 102 (101 missing, held in 5000 ms
   * startup window), then disconnect upstream and verify both flush in order */
  uint64_t ids[2] = {100, 102};
  for (size_t k = 0; k < 2; k++) {
    uint8_t grp[6] = {0, 4, (uint8_t)ids[k], 1, 2, 3};
    send_single_fec_obj(sconn, alias, ids[k], grp, sizeof(grp));
  }
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 40; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream.datagrams_received >= 2)
      break;
  }
  assert(bstats.upstream.datagrams_received >= 2);
  /* still held inside 5000 ms startup window */
  assert(bstats.records_received == 0);

  transport_shutdown(src_state.tp, "publisher exit");
  uint8_t got[32];
  size_t off = 0, cnt = 0;
  recv_records_loop(src_state.tp, NULL, ctx, bridge, sub, got, sizeof(got),
                    &off, &cnt, 2, 100, false, 0);
  assert(cnt == 2 && off == 8);
  assert(got[0] == 100 && got[4] == 102);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(bstats.upstream_objects_lost == 1);

  /* part 2: reconnect a new publisher and send five 20 KiB records while
   * withholding downstream rx service so record 5 hits stream backpressure
   * under the 96 KiB stream limit while 22-byte track readiness stays true */
  transport_destroy(src_state.tp);
  open_raw_src(&src_state, 19902);
  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 400, 5, 0);
  alias = find_send_alias(src_state.tp, &track, &sconn);

  enum { REC20K = 20480, GRP_SZ = 2 + REC20K, SYM_K = 21, SYM_BYTES = 1000 };
  uint8_t *grp20k = calloc(SYM_K, SYM_BYTES);
  assert(grp20k != NULL);
  uint16_t len_be = htons(REC20K);
  memcpy(grp20k, &len_be, 2);
  memset(grp20k + 2, 0x5a, REC20K);

  for (uint64_t oid = 0; oid < 5; oid++) {
    for (uint16_t sym = 0; sym < SYM_K; sym++) {
      qlinq_wire_fec_header_t hdr = {.sub_id = alias,
                                     .group_id = 0,
                                     .object_id = oid,
                                     .symbol_index = sym,
                                     .total_symbols = SYM_K,
                                     .data_symbols = SYM_K,
                                     .symbol_size = SYM_BYTES,
                                     .original_size = GRP_SZ};
      size_t pay = qlinq_wire_fec_payload_size(&hdr);
      assert(pay > 0 && pay <= SYM_BYTES);
      assert(send_raw_fec_sym(sconn, alias, oid, sym, SYM_K, SYM_BYTES, GRP_SZ,
                              grp20k + (size_t)sym * SYM_BYTES, pay));
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    }
  }
  free(grp20k);

  for (int i = 0; i < 40; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.queued_records >= 1 && bstats.downstream_backpressure > 0)
      break;
  }
  assert(bstats.queued_records >= 1 && bstats.downstream_backpressure > 0);
  /* settle any immediate quicly send timer before measuring poll wait */
  for (int i = 0; i < 4; i++)
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);

  /* verify backpressure sleeps in poll instead of busy-spinning; allow a few
   * extra calls for legitimate QUIC PTO / delayed-ACK wakeups while downstream
   * rx is withheld */
  int64_t t0 = transport_get_time_ms();
  for (int i = 0; i < 10 && transport_get_time_ms() - t0 < 40; i++)
    assert(qlinq_bridge_service(bridge, 20) == QLINQ_STATUS_OK);
  int64_t waited = transport_get_time_ms() - t0;
  assert(waited >= 40);

  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

typedef struct {
  size_t calls;
  bool saw_non_null_endpoint;
} bridge_iface_probe_t;

static bool bridge_iface_probe(void *user_data, qlinq_endpoint_t *endpoint,
                               const qlinq_interface_info_t *iface) {
  (void)iface;
  bridge_iface_probe_t *probe = user_data;
  probe->calls++;
  if (endpoint != NULL)
    probe->saw_non_null_endpoint = true;
  return false;
}

static void send_single_fec_group_obj(transport_conn_t *sconn, uint64_t alias,
                                      uint64_t group_id, uint64_t oid,
                                      const void *grp, size_t grp_sz) {
  uint8_t pkt[256];
  assert(QLINQ_WIRE_FEC_HEADER_SIZE + grp_sz <= sizeof(pkt));
  qlinq_wire_fec_header_t hdr = {.sub_id = alias,
                                 .group_id = group_id,
                                 .object_id = oid,
                                 .symbol_index = 0,
                                 .total_symbols = 1,
                                 .data_symbols = 1,
                                 .symbol_size = (uint16_t)grp_sz,
                                 .original_size = (uint32_t)grp_sz};
  size_t hlen = qlinq_wire_fec_header_size(&hdr);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(pkt, hlen + grp_sz, &hdr) ==
                         QLINQ_WIRE_OK);
  memcpy(pkt + hlen, grp, grp_sz);
  assert(
      transport_queue_datagram(sconn, 0, ptls_iovec_init(pkt, hlen + grp_sz)));
}

static void test_review_regressions(void) {
  /* 1. disconnect flush finishes all buffered records before latching
   * one-shot track completion */
  {
    lossy_src_t src_state;
    open_raw_src(&src_state, 19950);

    qlinq_bridge_config_t bcfg =
        make_p2p_bridge_cfg(19950, 19951, "loss-test", QLINQ_DELIVERY_RATELESS,
                            QLINQ_DELIVERY_RATELESS, "loss/feed");
    bcfg.eager_subscribe = true;
    bcfg.ordered_fec_data = true;
    bcfg.propagate_track_end = true;
    qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
    assert(bridge != NULL);

    qlinq_context_t *ctx = qlinq_context_create(NULL);
    assert(ctx != NULL);
    qlinq_stream_t *sub = open_p2p_rx(
        ctx, 19951, "loss-test", QLINQ_DELIVERY_RATELESS, "loss/feed", NULL);
    wait_src_and_dn_sub(&src_state, ctx, bridge, 300);

    moq_track_id_t track =
        make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
    transport_conn_t *sconn = NULL;
    uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

    /* high-numbered objects hold in reorder awaiting baseline; a non-baseline
     * checkpoint covering 5000..5001 settles transport rx history while both
     * records remain buffered in reorder until disconnect flush */
    uint64_t ids[2] = {5000, 5001};
    for (size_t k = 0; k < 2; k++) {
      uint8_t grp[6] = {0, 4, (uint8_t)(0x60U + k), 1, 2, 3};
      send_single_fec_obj(sconn, alias, ids[k], grp, sizeof(grp));
    }

    qlinq_bridge_stats_t bstats = {0};
    for (int i = 0; i < 60; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.upstream.datagrams_received >= 2)
        break;
    }
    assert(bstats.upstream.datagrams_received >= 2);
    assert(bstats.records_received == 0);

    assert(transport_stream_write_track_checkpoint_frame(sconn->stream, alias,
                                                         0, 5000, 5001, false));
    assert(
        transport_stream_write_track_end_frame(sconn->stream, alias, 0, 5001));
    for (int i = 0; i < 60; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.track_ends_received == 1)
        break;
    }
    assert(bstats.track_ends_received == 1);
    assert(bstats.records_received == 0 && !bstats.completed);

    transport_shutdown(src_state.tp, "publisher exit");
    uint8_t got[32];
    size_t off = 0, cnt = 0;
    recv_records_loop(src_state.tp, NULL, ctx, bridge, sub, got, sizeof(got),
                      &off, &cnt, 2, 200, false, 0);
    assert(cnt == 2 && off == 8);
    assert(got[0] == 0x60U && got[4] == 0x61U);
    for (int i = 0; i < 80; i++) {
      (void)qlinq_service(ctx, 2);
      drain_other_events(ctx);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.completed)
        break;
    }
    assert(bstats.completed && bstats.track_ends_forwarded == 1);

    qlinq_context_destroy(ctx);
    qlinq_bridge_close(bridge);
    transport_destroy(src_state.tp);
  }

  /* 2. TRACK_END boundary is applied before baseline sync drains staged
   * post-end records */
  {
    lossy_src_t src_state;
    open_raw_src(&src_state, 19952);

    qlinq_bridge_config_t bcfg =
        make_p2p_bridge_cfg(19952, 19953, "loss-test", QLINQ_DELIVERY_RATELESS,
                            QLINQ_DELIVERY_RATELESS, "loss/feed");
    bcfg.eager_subscribe = true;
    bcfg.ordered_fec_data = true;
    bcfg.propagate_track_end = true;
    qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
    assert(bridge != NULL);

    wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);
    moq_track_id_t track =
        make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
    transport_conn_t *sconn = NULL;
    uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

    /* buffer post-end objects 2 and 5 out of order, then send baseline 1 +
     * TRACK_END at 1; truncating post-end slots prevents both delivery and
     * spurious gap-loss counting on disconnect */
    uint8_t grp2[6] = {0, 4, 0x22, 0x33, 0x44, 0x55};
    uint8_t grp5[6] = {0, 4, 0x55, 0x66, 0x77, 0x88};
    send_single_fec_obj(sconn, alias, 2, grp2, sizeof(grp2));
    send_single_fec_obj(sconn, alias, 5, grp5, sizeof(grp5));
    qlinq_bridge_stats_t bstats = {0};
    for (int i = 0; i < 40; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.upstream.datagrams_received >= 2)
        break;
    }
    assert(bstats.upstream.datagrams_received >= 2);
    assert(bstats.records_received == 0);

    assert(transport_stream_write_track_checkpoint_frame(sconn->stream, alias,
                                                         0, 1, 1, true));
    assert(transport_stream_write_track_end_frame(sconn->stream, alias, 0, 1));
    for (int i = 0; i < 80; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.track_ends_received == 1)
        break;
    }
    assert(bstats.track_ends_received == 1);
    transport_shutdown(src_state.tp, "done");
    for (int i = 0; i < 60; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.upstream_connections == 0)
        break;
    }
    /* objects 2 and 5 are past TRACK_END (0, 1) and must not be accepted or
     * produce post-end gap losses or drops */
    assert(bstats.records_received == 0);
    assert(bstats.upstream_objects_lost == 0);
    assert(bstats.records_dropped == 0);

    qlinq_bridge_close(bridge);
    transport_destroy(src_state.tp);
  }

  /* 3. FIFO overflow during ordered drain counts remaining buffered reorder
   * records as dropped */
  {
    lossy_src_t src_state;
    open_raw_src(&src_state, 19954);

    qlinq_bridge_config_t bcfg =
        make_p2p_bridge_cfg(19954, 19955, "loss-test", QLINQ_DELIVERY_RATELESS,
                            QLINQ_DELIVERY_RATELESS, "loss/feed");
    bcfg.eager_subscribe = true;
    bcfg.ordered_fec_data = true;
    bcfg.max_queued_records = 1;
    qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
    assert(bridge != NULL);

    wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);
    moq_track_id_t track =
        make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
    transport_conn_t *sconn = NULL;
    uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

    /* buffer objects 1, 2, 3 awaiting object 0 */
    for (uint64_t oid = 1; oid <= 3; oid++) {
      uint8_t grp[6] = {0, 4, (uint8_t)oid, 1, 2, 3};
      send_single_fec_obj(sconn, alias, oid, grp, sizeof(grp));
    }
    qlinq_bridge_stats_t bstats = {0};
    for (int i = 0; i < 60; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.upstream.datagrams_received >= 3)
        break;
    }
    assert(bstats.upstream.datagrams_received >= 3 &&
           bstats.records_received == 0);

    /* object 0 fills the 1-record FIFO; object 1 overflows; objects 2 and 3
     * buffered in the reorder queue must also be counted in records_dropped */
    uint8_t grp0[6] = {0, 4, 0, 1, 2, 3};
    send_single_fec_obj(sconn, alias, 0, grp0, sizeof(grp0));
    qlinq_status_t st = QLINQ_STATUS_OK;
    for (int i = 0; i < 100; i++) {
      transport_tick(src_state.tp);
      st = qlinq_bridge_service(bridge, 2);
      if (st != QLINQ_STATUS_OK)
        break;
    }
    assert(st == QLINQ_STATUS_RESOURCE_LIMIT);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(bstats.records_received == 1);
    assert(bstats.records_dropped == 3);

    qlinq_bridge_close(bridge);
    transport_destroy(src_state.tp);
  }

  /* 4. bridge leg interface filter receives NULL endpoint without requiring a
   * second loopback address */
  {
    bridge_iface_probe_t probe = {0};
    qlinq_bridge_config_t bcfg =
        make_p2p_bridge_cfg(19956, 19957, "loss-test", QLINQ_DELIVERY_RATELESS,
                            QLINQ_DELIVERY_RATELESS, "loss/feed");
    bcfg.downstream.endpoint.bind_addresses[0] = "0.0.0.0";
    bcfg.downstream.endpoint.multihome = true;
    bcfg.downstream.endpoint.interface_callback = bridge_iface_probe;
    bcfg.downstream.endpoint.interface_user_data = &probe;
    qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
    assert(bridge != NULL);
    for (int i = 0; i < 40 && probe.calls == 0; i++)
      assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
    assert(probe.calls > 0);
    assert(!probe.saw_non_null_endpoint);
    qlinq_bridge_close(bridge);
  }

  /* 5. pre-admission drain failure on group change counts the incoming record
   * alongside buffered reorder records */
  {
    lossy_src_t src_state;
    open_raw_src(&src_state, 19958);

    qlinq_bridge_config_t bcfg =
        make_p2p_bridge_cfg(19958, 19959, "loss-test", QLINQ_DELIVERY_FIXEDRATE,
                            QLINQ_DELIVERY_RATELESS, "loss/feed");
    bcfg.eager_subscribe = true;
    bcfg.ordered_fec_data = true;
    bcfg.max_queued_records = 1;
    bcfg.upstream.endpoint.receive_object_timeout_ms = 5000;
    qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
    assert(bridge != NULL);

    wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);
    moq_track_id_t track =
        make_data_track(MOQ_TRACK_FLAG_FEC_ENABLED, "loss/feed");
    transport_conn_t *sconn = NULL;
    uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

    /* (0,0) fills the 1-record FIFO; (0,2) buffers in head; (1,0) stages */
    uint8_t g00[6] = {0, 4, 0x10, 1, 2, 3};
    uint8_t g02[6] = {0, 4, 0x12, 1, 2, 3};
    uint8_t g10[6] = {0, 4, 0x20, 1, 2, 3};
    send_single_fec_group_obj(sconn, alias, 0, 0, g00, sizeof(g00));
    send_single_fec_group_obj(sconn, alias, 0, 2, g02, sizeof(g02));
    send_single_fec_group_obj(sconn, alias, 1, 0, g10, sizeof(g10));

    qlinq_bridge_stats_t bstats = {0};
    for (int i = 0; i < 60; i++) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.upstream.datagrams_received >= 3 &&
          bstats.records_received == 1)
        break;
    }
    assert(bstats.upstream.datagrams_received >= 3);
    assert(bstats.records_received == 1 && bstats.queued_records == 1);

    /* (2,0) forces slide_staged_to_head before admission: (0,2) overflows FIFO,
     * staged (1,0) is discarded, and incoming (2,0) must also be counted */
    uint8_t g20[6] = {0, 4, 0x30, 1, 2, 3};
    send_single_fec_group_obj(sconn, alias, 2, 0, g20, sizeof(g20));
    qlinq_status_t st = QLINQ_STATUS_OK;
    for (int i = 0; i < 100; i++) {
      transport_tick(src_state.tp);
      st = qlinq_bridge_service(bridge, 2);
      if (st != QLINQ_STATUS_OK)
        break;
    }
    assert(st == QLINQ_STATUS_RESOURCE_LIMIT);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(bstats.records_received == 1);
    assert(bstats.records_dropped == 3);

    qlinq_bridge_close(bridge);
    transport_destroy(src_state.tp);
  }
}

#ifdef __linux__
static void test_subscription_allocation_failure(void) {
  lossy_src_t src;
  open_raw_src(&src, 21507);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(21507, 21508, "loss-test", QLINQ_DELIVERY_DATAGRAM,
                          QLINQ_DELIVERY_DATAGRAM, "pressure/up");
  cfg.eager_subscribe = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  fail_stream_allocation = true;
  qlinq_status_t rc = QLINQ_STATUS_OK;
  for (int i = 0; i < 120 && rc == QLINQ_STATUS_OK; i++) {
    transport_tick(src.tp);
    rc = qlinq_bridge_service(bridge, 2);
  }
  assert(!fail_stream_allocation && rc == QLINQ_STATUS_NO_MEMORY);
  qlinq_bridge_stats_t stats;
  assert(qlinq_bridge_get_stats(bridge, &stats));
  assert(!stats.upstream_subscribed && stats.upstream_subscriptions == 0);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
}

static void test_shutdown_poll_failure(void) {
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(21509, 21510, "loss-test", QLINQ_DELIVERY_DATAGRAM,
                          QLINQ_DELIVERY_DATAGRAM, "shutdown");
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  fail_next_poll = true;
  qlinq_status_t rc = qlinq_bridge_shutdown(bridge, "test");
  assert(!fail_next_poll);
  assert(rc == QLINQ_STATUS_IO);
  qlinq_bridge_close(bridge);

  bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  fail_poll_allocations = 4;
  assert(qlinq_bridge_shutdown(bridge, "test") == QLINQ_STATUS_NO_MEMORY);
  for (unsigned i = 0; i < 3; i++)
    assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_NO_MEMORY);
  assert(fail_poll_allocations == 0);
  assert(qlinq_bridge_service(bridge, 5) == QLINQ_STATUS_OK);
  qlinq_bridge_close(bridge);
}

static void test_demand_falls_before_admission(void) {
  lossy_src_t src;
  open_raw_src(&src, 21507);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(21507, 21508, "loss-test", QLINQ_DELIVERY_DATAGRAM,
                          QLINQ_DELIVERY_DATAGRAM, "pressure/up");
  cfg.min_downstream_subscribers = 2;
  cfg.downstream.stream.name = "pressure/down";
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(bridge && ctx);

  admission_retries = 0;
  blocked_command = QLINQ_WIRE_SUBSCRIBE;
  qlinq_stream_t *first = open_p2p_rx(
      ctx, 21508, "loss-test", QLINQ_DELIVERY_DATAGRAM, "pressure/down", NULL);
  open_p2p_rx(ctx, 21508, "loss-test", QLINQ_DELIVERY_DATAGRAM, "pressure/down",
              NULL);
  for (int i = 0; i < 300 && !admission_retries; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  qlinq_bridge_stats_t st;
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(admission_retries && st.downstream_subscribers == 2);
  assert(!st.upstream_subscribed && src.subscribers == 0);

  qlinq_stream_close(first);
  for (int i = 0; i < 300 && st.downstream_subscribers != 1; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  assert(st.downstream_subscribers == 1);
  blocked_command = 0;
  for (int i = 0; i < 100 && !src.subscribers; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(!st.upstream_subscribed && src.subscribers == 0);

  /* New demand should still activate the subscription. */
  open_p2p_rx(ctx, 21508, "loss-test", QLINQ_DELIVERY_DATAGRAM, "pressure/down",
              NULL);
  for (int i = 0; i < 300 && !src.subscribers; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(src.subscribers == 1);
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
}
#endif

static void test_completed_bridge_reconnect(bool block_unsubscribe) {
  lossy_src_t src;
  open_raw_src(&src, 21505);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(21505, 21506, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  cfg.ordered_fec_data = true;
  cfg.propagate_track_end = true;
  cfg.upstream.endpoint.reconnect_enabled = true;
  cfg.upstream.endpoint.reconnect_initial_delay_ms = 5;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(bridge && ctx);
  open_p2p_rx(ctx, 21506, "loss-test", QLINQ_DELIVERY_RELIABLE, "loss/feed",
              NULL);
  wait_src_and_dn_sub(&src, ctx, bridge, 300);
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  uint8_t value[8] = {0, 1, 2, 3, 4, 5, 6, 7};
  moq_object_t obj = {.track_id = track, .data = value, .size = sizeof(value)};
  assert(transport_publish_ex(src.tp, &obj) != QLINQ_SEND_FAILED);
#ifdef __linux__
  admission_retries = 0;
  if (block_unsubscribe)
    blocked_command = QLINQ_WIRE_UNSUBSCRIBE;
#else
  (void)block_unsubscribe;
#endif
  assert(transport_finish_track(src.tp, track));
  qlinq_bridge_stats_t st = {0};
  for (int i = 0; i < 300 && !st.completed; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  assert(st.completed && st.records_forwarded == 1);
#ifdef __linux__
  if (block_unsubscribe) {
    assert(admission_retries > 0);
    assert(st.upstream_subscribed && st.upstream_unsubscriptions == 0);
  } else {
    assert(!st.upstream_subscribed && st.upstream_unsubscriptions == 1);
  }
#endif

  /* Keep the downstream subscriber connected while replacing the publisher. */
  transport_shutdown(src.tp, "publisher exit");
  for (int i = 0; i < 300 && st.upstream_connections; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  assert(st.upstream_connections == 0);
  transport_destroy(src.tp);
  open_raw_src(&src, 21505);
#ifdef __linux__
  blocked_command = QLINQ_WIRE_SUBSCRIBE;
  admission_retries = 0;
#endif
  for (int i = 0; i < 300; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(st.completed && st.downstream_subscribers == 1);
  assert(src.subscribers == 0 && st.upstream_connections == 1);
  assert(!st.upstream_subscribed && st.upstream_subscriptions == 1);
#ifdef __linux__
  assert(admission_retries == 0);
  blocked_command = 0;
#endif
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
}

static void test_limit_end_disconnect(void) {
  lossy_src_t src;
  open_raw_src(&src, 21944);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(21944, 21945, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  cfg.ordered_fec_data = true;
  cfg.propagate_track_end = true;
  cfg.record_limit = 1;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(bridge && ctx);
  open_p2p_rx(ctx, 21945, "loss-test", QLINQ_DELIVERY_RELIABLE, "loss/feed",
              NULL);
  wait_src_and_dn_sub(&src, ctx, bridge, 300);
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  transport_conn_t *sconn;
  uint64_t alias = find_send_alias(src.tp, &track, &sconn);
  assert(transport_stream_write_track_end_frame(sconn->stream, alias, 0, 1));
  qlinq_bridge_stats_t st = {0};
  for (int i = 0; i < 300 && !st.track_ends_received; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  uint8_t grp0[6] = {0, 4, 0, 1, 2, 3};
  send_single_fec_obj(sconn, alias, 0, grp0, sizeof(grp0));
  for (int i = 0; i < 300 && !st.completed; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  assert(st.completed && st.records_forwarded == 1 &&
         st.track_ends_received == 1);
  send_single_fec_obj(sconn, alias, 1, grp0, sizeof(grp0));
  for (int i = 0; i < 40; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  transport_shutdown(src.tp, "publisher exit");
  qlinq_status_t rc = 0;
  for (int i = 0; i < 300 && st.upstream_connections && !rc; i++) {
    transport_tick(src.tp);
    qlinq_service(ctx, 2);
    drain_other_events(ctx);
    rc = qlinq_bridge_service(bridge, 2);
    assert(qlinq_bridge_get_stats(bridge, &st));
  }
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
  assert(rc == QLINQ_STATUS_OK && st.upstream_connections == 0);
}

static void run_retirement_case(int start_id, int incomplete, int next_id,
                                int port) {
  lossy_src_t src;
  open_raw_src(&src, port);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  qlinq_endpoint_config_t ep_cfg = make_ep(false, port, "loss-test");
  ep_cfg.receive_object_timeout_ms = 20;
  qlinq_stream_config_t st_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_FIXEDRATE, "loss/feed");
  st_cfg.ordered_delivery = true;
  qlinq_endpoint_t *ep;
  qlinq_stream_t *sub = open_ctx_sub(ctx, &ep_cfg, &st_cfg, &ep);
  for (int i = 0; i < 200 && !src.subscribers; i++) {
    transport_tick(src.tp);
    assert(qlinq_service(ctx, 2) == QLINQ_STATUS_OK);
    drain_other_events(ctx);
  }
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_ENABLED, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src.tp, &track, &sconn);
  uint8_t grp[8] = {0, 4, 1, 2, 3, 4, 5, 6};
  for (unsigned phase = 0; phase < 3; phase++) {
    if (phase == 1)
      assert(send_raw_fec_sym(sconn, alias, incomplete, 0, 2, 4, 8, grp, 4));
    else
      send_single_fec_obj(sconn, alias, phase == 0 ? start_id : next_id, grp,
                          6);
    for (int i = 0; i < 60; i++) {
      transport_tick(src.tp);
      assert(qlinq_service(ctx, 2) == QLINQ_STATUS_OK);
      drain_other_events(ctx);
    }
    qlinq_stream_stats_t stats;
    qlinq_endpoint_stats_t ep_stats;
    assert(qlinq_stream_get_stats(sub, &stats));
    assert(qlinq_endpoint_get_stats(ep, &ep_stats));
    if (phase == 2) {
      assert(ep_stats.fec_objects_lost == 1);
      assert(stats.records_received == 2);
      assert(stats.objects_lost == (uint64_t)(next_id - start_id - 1));
    }
  }
  qlinq_context_destroy(ctx);
  transport_destroy(src.tp);
}

static void test_far_terminal_retirement(void) {
  run_retirement_case(0, 4096, 4097, 22348);
  run_retirement_case(0, 4097, 4098, 22349);
}

#ifdef __linux__
static size_t retry_joins, retry_leaves;
static void count_retry_events(void *user_data, const transport_event_t *ev) {
  if (ev->type == TRANSPORT_EVENT_SUBSCRIBE)
    retry_joins++;
  if (ev->type == TRANSPORT_EVENT_UNSUBSCRIBE)
    retry_leaves++;
  on_lossy_src(user_data, ev);
}
static void test_same_tick_subscription_accounting(void) {
  admission_retries = 0;
  retry_joins = retry_leaves = 0;
  lossy_src_t src = {0};
  transport_config_t raw =
      make_raw_tp_cfg(true, 24501, count_retry_events, &src);
  src.tp = transport_create(&raw);
  assert(src.tp);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(24501, 24502, "loss-test", QLINQ_DELIVERY_DATAGRAM,
                          QLINQ_DELIVERY_DATAGRAM, "pressure/up");
  cfg.downstream.stream.name = "pressure/down";
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_stream_t *sub = open_p2p_rx(
      ctx, 24502, "loss-test", QLINQ_DELIVERY_DATAGRAM, "pressure/down", NULL);
  admission_retries = 0;
  blocked_command = QLINQ_WIRE_SUBSCRIBE;
  for (int i = 0; i < 400 && !admission_retries; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(admission_retries != 0 && src.subscribers == 0);
  qlinq_bridge_stats_t st;
  assert(qlinq_bridge_get_stats(bridge, &st));
  assert(!st.upstream_subscribed && st.upstream_subscriptions == 0);
  for (int i = 0; i < 16; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  qlinq_stream_close(sub);
  assert(transport_subscribe_conn(
      src.tp, transport_connection_at(src.tp, 0),
      (moq_track_id_t){.type = MOQ_TRACK_DATA, .name = "wake"}));
  for (int i = 0; i < 4; i++) {
    transport_tick(src.tp);
    qlinq_service(ctx, 1);
    drain_other_events(ctx);
  }
  blocked_command = 0;
  for (int i = 0; i < 30; i++) {
    transport_tick(src.tp);
    pump_ctx_bridge(ctx, bridge, 1, true);
  }
  assert(qlinq_bridge_get_stats(bridge, &st));
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
  assert(retry_joins == 1 && retry_leaves == 1);
  assert(retry_joins == st.upstream_subscriptions);
  assert(retry_leaves == st.upstream_unsubscriptions);
  admission_retries = 0;
}

#endif

static void test_loss_burst_end(uint64_t count) {
  lossy_src_t src = {0};
  transport_config_t raw = make_raw_tp_cfg(true, 24944, on_lossy_src, &src);
  raw.ep.initial_cwnd_packets = 64;
  src.tp = transport_create(&raw);
  assert(src.tp);
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(24944, 24945, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RELIABLE, "loss/feed");
  cfg.eager_subscribe = true;
  cfg.propagate_track_end = true;
  cfg.ordered_fec_data = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  wait_src_sub(&src, NULL, NULL, bridge, NULL, 300, 2, 0);
  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  transport_conn_t *conn;
  uint64_t alias = find_send_alias(src.tp, &track, &conn);
  transport_checkpoint_ack_state_t *ack = transport_checkpoint_ack(conn, alias);
  ack->participating = true;
  ack->sent_initialized = true;
  ack->sent_group_id = 0;
  ack->sent_object_id = count - 1;
  for (uint64_t i = 0; i < count; i++) {
    if (i % TRANSPORT_RECOVERY_WINDOW_OBJECTS == 0) {
      uint64_t end = i + TRANSPORT_RECOVERY_WINDOW_OBJECTS - 1;
      assert(transport_stream_write_track_checkpoint_frame(
          conn->stream, alias, 0, i, end < count ? end : count - 1, false));
    }
    assert(transport_recovery_send_retire(conn, alias, 0, i));
  }
  assert(transport_stream_write_track_end_frame(conn->stream, alias, 0,
                                                count - 1));
  qlinq_bridge_stats_t stats = {0};
  for (int i = 0; i < 30; i++) {
    transport_tick(src.tp);
    int rc = qlinq_bridge_service(bridge, 2);
    assert(qlinq_bridge_get_stats(bridge, &stats));
    assert(rc == QLINQ_STATUS_OK || rc == QLINQ_STATUS_AGAIN);
    if (stats.completed)
      break;
  }
  assert(stats.upstream_objects_lost == count);
  assert(stats.queued_records == 0 && stats.peak_queued_records == 0);
  assert(stats.track_ends_received == 1 && stats.completed);
  assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
  qlinq_bridge_close(bridge);
  transport_destroy(src.tp);
}

static void test_unsettled_reorder_gap_disconnect(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19956);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19956, 19957, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  bcfg.upstream.endpoint.receive_object_timeout_ms = 5000;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_stream_t *sub = open_p2p_rx(ctx, 19957, "loss-test",
                                    QLINQ_DELIVERY_RATELESS, "loss/feed", NULL);
  wait_src_and_dn_sub(&src_state, ctx, bridge, 300);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

  /* send objects 0 and 2 (1 missing) plus TRACK_END at 2 with no checkpoint
   * window so only the reorder buffer knows object 1 is missing */
  uint8_t g0[6] = {0, 4, 0x11, 1, 2, 3};
  uint8_t g2[6] = {0, 4, 0x22, 1, 2, 3};
  send_single_fec_obj(sconn, alias, 0, g0, sizeof(g0));
  send_single_fec_obj(sconn, alias, 2, g2, sizeof(g2));
  assert(transport_stream_write_track_end_frame(sconn->stream, alias, 0, 2));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 60; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.track_ends_received == 1 &&
        bstats.upstream.datagrams_received >= 2)
      break;
  }
  assert(bstats.track_ends_received == 1 && !bstats.completed);

  transport_shutdown(src_state.tp, "publisher exit");
  qlinq_status_t st = QLINQ_STATUS_OK;
  for (int i = 0; i < 200; i++) {
    transport_tick(src_state.tp);
    st = qlinq_bridge_service(bridge, 2);
    if (st != QLINQ_STATUS_OK)
      break;
  }
  assert(st == QLINQ_STATUS_IO);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(!bstats.completed && bstats.track_ends_forwarded == 0 &&
         bstats.upstream_objects_lost == 0);

  qlinq_stream_close(sub);
  qlinq_context_destroy(ctx);
  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* verify downstream subscribe during internal pass unblocks queued records
 * without sleeping in the next poll */
static void test_bridge_subscriber_unblocks_queued_record(void) {
  qlinq_context_t *src_ctx = qlinq_context_create(NULL);
  qlinq_context_t *rx_ctx = qlinq_context_create(NULL);
  assert(src_ctx && rx_ctx);

  qlinq_endpoint_config_t up_cfg = make_ep(true, 19896, "unblock-test");
  qlinq_endpoint_t *src_ep = qlinq_listen(src_ctx, &up_cfg);
  assert(src_ep);
  qlinq_stream_config_t st_cfg =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "unblock/feed");
  qlinq_stream_t *pub = qlinq_publish(src_ep, &st_cfg);
  assert(pub);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19896, 19897, "unblock-test", QLINQ_DELIVERY_RELIABLE,
                          QLINQ_DELIVERY_RELIABLE, "unblock/feed");
  bcfg.eager_subscribe = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge);

  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19897, "unblock-test");
  qlinq_endpoint_t *rx_ep = qlinq_connect(rx_ctx, &rx_cfg);
  assert(rx_ep);

  /* wait for upstream subscription on publisher and downstream connection */
  qlinq_bridge_stats_t bstats = {0};
  qlinq_stream_stats_t pub_stats = {0};
  for (int i = 0; i < 300; i++) {
    (void)qlinq_service(src_ctx, 2);
    drain_other_events(src_ctx);
    (void)qlinq_service(rx_ctx, 2);
    drain_other_events(rx_ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(pub, &pub_stats));
    if (bstats.upstream_subscribed && pub_stats.subscribers == 1 &&
        bstats.downstream_connections == 1)
      break;
  }
  assert(bstats.upstream_subscribed && pub_stats.subscribers == 1 &&
         bstats.downstream_connections == 1);

  /* queue first record with zero downstream subscribers */
  const uint8_t msg1[] = "queued-before-sub-1";
  qlinq_record_t rec1 = {.sequence = 0, .data = msg1, .size = sizeof(msg1)};
  qlinq_send_result_t s1 = qlinq_stream_send(pub, &rec1);
  assert(s1 == QLINQ_SEND_SENT || s1 == QLINQ_SEND_BUFFERED);
  (void)qlinq_endpoint_flush(src_ep);
  for (int i = 0; i < 200; i++) {
    (void)qlinq_service(src_ctx, 2);
    drain_other_events(src_ctx);
    assert(qlinq_bridge_service(bridge, 2) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.queued_records == 1)
      break;
  }
  assert(bstats.queued_records == 1 && bstats.records_forwarded == 0);

  /* send a second upstream record and subscribe downstream concurrently */
  const uint8_t msg2[] = "queued-before-sub-2";
  qlinq_record_t rec2 = {.sequence = 1, .data = msg2, .size = sizeof(msg2)};
  assert(qlinq_stream_send(pub, &rec2) != QLINQ_SEND_INVALID);
  (void)qlinq_endpoint_flush(src_ep);
  (void)qlinq_service(src_ctx, 0);

  qlinq_stream_t *sub = qlinq_subscribe(rx_ep, &st_cfg);
  assert(sub);
  (void)qlinq_service(rx_ctx, 0);
  usleep(5000);

  int64_t t0 = transport_get_time_ms();
  assert(qlinq_bridge_service(bridge, 200) == QLINQ_STATUS_OK);
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  if (bstats.records_forwarded < 2) {
    assert(qlinq_bridge_service(bridge, 200) == QLINQ_STATUS_OK);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
  }
  int64_t elapsed = transport_get_time_ms() - t0;
  assert(bstats.records_forwarded == 2 && bstats.queued_records == 0);
  assert(elapsed < 100);

  qlinq_stream_close(sub);
  qlinq_context_destroy(rx_ctx);
  qlinq_context_destroy(src_ctx);
  qlinq_bridge_close(bridge);
}

/* verify a single-record open-block rateless stream settles on disconnect even
 * when symbol 0 arrived before the closing frontier established final_k */
static void test_open_block_single_rateless_disconnect(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19898);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19898, 19899, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  uint8_t expected[64];
  memset(expected, 0x6b, sizeof(expected));
  moq_object_t obj = {.track_id = track,
                      .object_id = 0,
                      .data = expected,
                      .size = sizeof(expected)};
  assert(transport_publish_ex(src_state.tp, &obj) != QLINQ_SEND_FAILED);

  /* deliver the open-block systematic symbol before closing the block */
  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 60; i++) {
    pump_tp_bridge(src_state.tp, bridge, 1, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream.datagrams_received >= 1)
      break;
  }
  assert(bstats.upstream.datagrams_received >= 1);

  assert(transport_finish_track(src_state.tp, track));
  for (int i = 0; i < 120; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.track_ends_received == 1)
      break;
  }
  assert(bstats.track_ends_received == 1);

  transport_shutdown(src_state.tp, "single done");
  for (int i = 0; i < 200; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 0)
      break;
  }
  assert(bstats.upstream_connections == 0);
  assert(bstats.records_received == 1 && bstats.queued_records == 1);
  assert(bstats.upstream_objects_lost == 0);
  transport_destroy(src_state.tp);
  src_state.tp = NULL;

  raw_rx_t rx_state;
  open_raw_rx(&rx_state, 19899, false);
  wait_raw_rx_done(NULL, &rx_state, bridge, 1, 1, 400, 1000, &bstats);
  assert(bstats.completed && bstats.track_ends_forwarded == 1);
  assert(bstats.upstream_objects_lost == 0);
  assert(rx_state.records == 1 && rx_state.track_ends >= 1);
  assert(memcmp(rx_state.buf, expected, sizeof(expected)) == 0);

  transport_destroy(rx_state.tp);
  qlinq_bridge_close(bridge);
}

/* verify unused upstream control notifications do not exhaust the bridge event
 * queue */
static void test_bridge_ignores_upstream_control_events(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19900);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19900, 19901, "loss-test", QLINQ_DELIVERY_RELIABLE,
                          QLINQ_DELIVERY_RELIABLE, "ctrl/feed");
  bcfg.eager_subscribe = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track = make_data_track(MOQ_TRACK_FLAG_RELIABLE, "ctrl/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

  /* flood more upstream keyframe requests than the default 1024 event limit */
  for (size_t i = 0; i < 1200; i++) {
    while (!transport_stream_write_track_frame(
        sconn->stream, QLINQ_WIRE_KEYFRAME_REQUEST, alias, &track)) {
      transport_tick(src_state.tp);
      assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
    }
  }
  for (int i = 0; i < 60; i++) {
    transport_tick(src_state.tp);
    assert(qlinq_bridge_service(bridge, 1) == QLINQ_STATUS_OK);
  }

  /* verify the bridge stays healthy and forwards a subsequent record */
  uint8_t payload[32];
  memset(payload, 0x3c, sizeof(payload));
  moq_object_t obj = {.track_id = track,
                      .object_id = 0,
                      .data = payload,
                      .size = sizeof(payload)};
  assert(transport_publish_ex(src_state.tp, &obj) == QLINQ_SEND_SENT);

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 100; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 1)
      break;
  }
  assert(bstats.records_received == 1);

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* verify same-tick closing frontier + disconnect on an already-emitted open
 * block (without TRACK_END) does not count the delivered record as lost */
static void test_open_block_same_tick_close_disconnect_no_loss(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19906);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19906, 19907, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

  /* publish and close record 0 first so the rateless baseline is established */
  uint8_t payload0[64];
  memset(payload0, 0x71, sizeof(payload0));
  moq_object_t obj0 = {.track_id = track,
                       .object_id = 0,
                       .data = payload0,
                       .size = sizeof(payload0)};
  assert(transport_publish_ex(src_state.tp, &obj0) != QLINQ_SEND_FAILED);
  assert(transport_publish_flush(src_state.tp));

  qlinq_bridge_stats_t bstats = {0};
  for (int i = 0; i < 100; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 1)
      break;
  }
  assert(bstats.records_received == 1 && bstats.upstream_objects_lost == 0);

  /* deliver record 1 as an open block so it emits immediately while leaving
   * head->active_count == 0 and head->next_object_id == 1 */
  uint8_t payload1[64];
  memset(payload1, 0x7a, sizeof(payload1));
  moq_object_t obj1 = {.track_id = track,
                       .object_id = 1,
                       .data = payload1,
                       .size = sizeof(payload1)};
  assert(transport_publish_ex(src_state.tp, &obj1) != QLINQ_SEND_FAILED);

  for (int i = 0; i < 60; i++) {
    pump_tp_bridge(src_state.tp, bridge, 1, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 2)
      break;
  }
  assert(bstats.records_received == 2 && bstats.upstream_objects_lost == 0);

  /* send closing frontier for object 1 and disconnect together with no
   * TRACK_END so only flush_head_group drains the now-terminal open block */
  assert(transport_stream_write_block_frontier_frame(sconn->stream, alias, 0, 1,
                                                     1, false, 0, 0));
  transport_tick(src_state.tp);
  transport_shutdown(src_state.tp, "same-tick close");
  transport_tick(src_state.tp);

  for (int i = 0; i < 200; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 0)
      break;
  }
  assert(bstats.upstream_connections == 0);
  assert(bstats.records_received == 2);
  assert(bstats.upstream_objects_lost == 0);

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

/* verify a post-end group_end frontier does not inflate upstream loss stats
 * when flushing on disconnect */
static void test_post_end_frontier_does_not_inflate_loss(void) {
  lossy_src_t src_state;
  open_raw_src(&src_state, 19908);

  qlinq_bridge_config_t bcfg =
      make_p2p_bridge_cfg(19908, 19909, "loss-test", QLINQ_DELIVERY_RATELESS,
                          QLINQ_DELIVERY_RATELESS, "loss/feed");
  bcfg.eager_subscribe = true;
  bcfg.ordered_fec_data = true;
  bcfg.propagate_track_end = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  wait_src_sub(&src_state, NULL, NULL, bridge, NULL, 300, 2, 0);

  moq_track_id_t track =
      make_data_track(MOQ_TRACK_FLAG_FEC_RATELESS, "loss/feed");
  transport_conn_t *sconn = NULL;
  uint64_t alias = find_send_alias(src_state.tp, &track, &sconn);

  /* publish and close records 0 and 1 */
  qlinq_bridge_stats_t bstats = {0};
  uint8_t payload[64];
  for (uint64_t oid = 0; oid < 2; oid++) {
    memset(payload, (int)(0x71 + oid), sizeof(payload));
    moq_object_t obj = {.track_id = track,
                        .object_id = oid,
                        .data = payload,
                        .size = sizeof(payload)};
    assert(transport_publish_ex(src_state.tp, &obj) != QLINQ_SEND_FAILED);
    assert(transport_publish_flush(src_state.tp));
    for (int i = 0; i < 120; i++) {
      pump_tp_bridge(src_state.tp, bridge, 2, 1);
      assert(qlinq_bridge_get_stats(bridge, &bstats));
      if (bstats.records_received == oid + 1)
        break;
    }
    assert(bstats.records_received == oid + 1);
  }
  assert(bstats.records_received == 2 && bstats.upstream_objects_lost == 0);

  /* send a post-end closing frontier at object 2 with group_end=true alongside
   * TRACK_END at object 1 and disconnect in the same tick */
  assert(transport_stream_write_block_frontier_frame(sconn->stream, alias, 0, 2,
                                                     1, true, 0, 0));
  assert(transport_stream_write_track_end_frame(sconn->stream, alias, 0, 1));
  transport_tick(src_state.tp);
  transport_shutdown(src_state.tp, "post-end close");
  transport_tick(src_state.tp);

  for (int i = 0; i < 200; i++) {
    pump_tp_bridge(src_state.tp, bridge, 2, 1);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.upstream_connections == 0)
      break;
  }
  assert(bstats.upstream_connections == 0);
  assert(bstats.records_received == 2 && bstats.track_ends_received == 1);
  assert(bstats.upstream_objects_lost == 0);

  qlinq_bridge_close(bridge);
  transport_destroy(src_state.tp);
}

static void test_group_policy_direction_validation(void) {
  qlinq_bridge_config_t cfg =
      make_p2p_bridge_cfg(21509, 21510, "loss-test", QLINQ_DELIVERY_DATAGRAM,
                          QLINQ_DELIVERY_DATAGRAM, "policy");
  cfg.upstream.stream.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_MAX_RATE, .maximum_rate_bytes_per_second = 100000};
  assert(!qlinq_bridge_open(&cfg));
  cfg.upstream.stream.group_policy = (qlinq_group_policy_t){0};
  cfg.downstream.stream.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_RECEIVER_JOIN_WAIT, .receiver_join_wait_ms = 250};
  assert(!qlinq_bridge_open(&cfg));
  cfg.downstream.stream.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_MAX_RATE, .maximum_rate_bytes_per_second = 50000};
  cfg.downstream.endpoint.group_delivery.minimum_rate_bytes_per_second = 60000;
  assert(!qlinq_bridge_open(&cfg));
  cfg.downstream.endpoint.group_delivery.minimum_rate_bytes_per_second = 40000;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  qlinq_bridge_close(bridge);
  cfg.downstream.endpoint.group_delivery.minimum_rate_bytes_per_second = 0;
  cfg.downstream.endpoint.group_delivery.startup_rate_bytes_per_second = 1000;
  cfg.downstream.stream.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_MIN_RATE | QLINQ_GROUP_MAX_RATE,
      .minimum_rate_bytes_per_second = 500,
      .maximum_rate_bytes_per_second = 2000};
  bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  qlinq_bridge_close(bridge);
}

typedef struct {
  struct sockaddr_in dst;
  int64_t release_ms;
  size_t len;
  uint8_t data[2048];
} delayed_pkt_t;

typedef struct {
  udp_proxy_t base;
  int64_t delay_ms;
  delayed_pkt_t ring[128];
  size_t head;
  size_t count;
} delayed_udp_proxy_t;

static void delayed_udp_proxy_pump(delayed_udp_proxy_t *p) {
  int64_t now = qlinq_monotonic_ms();
  while (p->count > 0 && p->ring[p->head].release_ms <= now) {
    delayed_pkt_t *pkt = &p->ring[p->head];
    (void)sendto(p->base.fd, pkt->data, pkt->len, 0,
                 (const struct sockaddr *)&pkt->dst, sizeof(pkt->dst));
    p->head = (p->head + 1U) % 128U;
    p->count--;
  }
  uint8_t buf[2048];
  for (int i = 0; i < 64 && p->count < 128U; i++) {
    struct sockaddr_in from = {0};
    socklen_t flen = sizeof(from);
    ssize_t n = recvfrom(p->base.fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&from, &flen);
    if (n <= 0)
      break;
    struct sockaddr_in dst;
    if (from.sin_port == p->base.server_addr.sin_port) {
      if (!p->base.has_client)
        continue;
      dst = p->base.client_addr;
    } else {
      p->base.client_addr = from;
      p->base.has_client = true;
      dst = p->base.server_addr;
    }
    size_t idx = (p->head + p->count) % 128U;
    p->ring[idx].dst = dst;
    p->ring[idx].release_ms = now + p->delay_ms;
    p->ring[idx].len = (size_t)n;
    memcpy(p->ring[idx].data, buf, (size_t)n);
    p->count++;
  }
}

static void wait_pub_bridge_ready(qlinq_context_t *ctx, qlinq_stream_t *pub,
                                  qlinq_bridge_t *bridge, size_t want_dn_subs,
                                  delayed_udp_proxy_t *proxy,
                                  qlinq_bridge_stats_t *out) {
  qlinq_bridge_stats_t bstats = {0};
  qlinq_stream_stats_t pstats = {0};
  for (int i = 0; i < 400; i++) {
    if (proxy)
      delayed_udp_proxy_pump(proxy);
    pump_ctx_bridge(ctx, bridge, 2, true);
    if (proxy)
      delayed_udp_proxy_pump(proxy);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    assert(qlinq_stream_get_stats(pub, &pstats));
    if (pstats.subscribers == 1 && bstats.upstream_subscribed &&
        bstats.downstream_subscribers >= want_dn_subs)
      break;
    if (proxy)
      usleep(2000);
  }
  assert(pstats.subscribers == 1 && bstats.upstream_subscribed &&
         bstats.downstream_subscribers >= want_dn_subs);
  if (out)
    *out = bstats;
}

typedef struct {
  unsigned calls;
  unsigned deferred;
  bool release;
} fifo_resume_scheduler_t;

static qlinq_scheduler_result_t
fifo_resume_plan(void *user_data, qlinq_endpoint_t *endpoint,
                 const qlinq_scheduler_datagram_input_t *input,
                 qlinq_scheduler_datagram_plan_t *plan) {
  (void)endpoint;
  (void)input;
  fifo_resume_scheduler_t *state = user_data;
  if (++state->calls > 1 && !state->release) {
    state->deferred++;
    plan->retry_after_ms = 1;
    return QLINQ_SCHEDULER_DEFER;
  }
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

/* a blocked frame has already sent its first subblock. after that frame
 * expires, a fresh frame in the same group must arrive with its own payload */
static void test_deadline_fifo_partial_resume(void) {
  const size_t frame_size = 180000;
  const qlinq_scheduler_ops_t ops = {.version = QLINQ_SCHEDULER_OPS_VERSION,
                                     .struct_size = sizeof(ops),
                                     .name = "fifo-resume",
                                     .capabilities =
                                         QLINQ_SCHEDULER_CAP_FIXEDRATE,
                                     .plan_datagram = fifo_resume_plan};
  fifo_resume_scheduler_t scheduler = {0};
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_endpoint_config_t src_cfg = make_ep(true, 19838, "fifo-resume");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src);
  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "fifo/resume");
  qlinq_stream_t *pub = qlinq_publish(src, &st);
  assert(pub);
  qlinq_bridge_config_t cfg =
      make_bridge_cfg(make_ep(false, 19838, "fifo-resume"), st,
                      make_ep(true, 19839, "fifo-resume"), st);
  cfg.downstream.endpoint.scheduler_ops = &ops;
  cfg.downstream.endpoint.scheduler_user_data = &scheduler;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19839, "fifo-resume");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &st, NULL);
  qlinq_bridge_stats_t stats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 1, NULL, &stats);

  uint8_t *payload = malloc(frame_size), *received = malloc(frame_size);
  assert(payload && received);
  for (size_t seq = 0; seq < 2; seq++) {
    memset(payload, seq == 0 ? 0x51 : 0xa7, frame_size);
    qlinq_record_t rec = {.group_id = 7,
                          .sequence = seq,
                          .data = payload,
                          .size = frame_size,
                          .keyframe = true,
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us =
                              QLINQ_DEADLINE_MS(seq == 0 ? 800 : 10000)};
    qlinq_send_result_t result;
    for (int i = 0; i < 400; i++) {
      result = qlinq_stream_send(pub, &rec);
      if (result != QLINQ_SEND_WOULD_BLOCK)
        break;
      pump_ctx_bridge(ctx, bridge, 2, true);
    }
    assert(result == QLINQ_SEND_SENT);
    for (int i = 0; i < 400; i++) {
      pump_ctx_bridge(ctx, bridge, 2, true);
      assert(qlinq_bridge_get_stats(bridge, &stats));
      if (scheduler.deferred && stats.queued_records == seq + 1)
        break;
    }
    assert(scheduler.deferred && stats.queued_records == seq + 1);
  }
  sleep(1);
  scheduler.release = true;
  size_t count = 0, offset = 0;
  for (int i = 0; i < 1000 && count == 0; i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    count += drain_rx_records(ctx, sub, received, frame_size, &offset);
  }
  assert(qlinq_bridge_get_stats(bridge, &stats));
  assert(stats.records_expired == 1 && stats.records_forwarded == 1);
  assert(stats.queued_records == 0 && count == 1 && offset == frame_size);
  assert(memcmp(received, payload, frame_size) == 0);
  free(received);
  free(payload);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

typedef struct {
  unsigned calls;
  bool abort_next;
  bool release;
} subblock_abort_scheduler_t;

static qlinq_scheduler_result_t
subblock_abort_plan(void *user_data, qlinq_endpoint_t *endpoint,
                    const qlinq_scheduler_datagram_input_t *input,
                    qlinq_scheduler_datagram_plan_t *plan) {
  (void)endpoint;
  (void)input;
  subblock_abort_scheduler_t *state = user_data;
  state->calls++;
  if (state->release)
    return QLINQ_SCHEDULER_USE_DEFAULT;
  if (state->calls == 1)
    return QLINQ_SCHEDULER_USE_DEFAULT;
  if (state->abort_next) {
    state->abort_next = false;
    state->release = true;
    plan->retry_after_ms = 250;
    return QLINQ_SCHEDULER_DEFER;
  }
  plan->retry_after_ms = 5;
  return QLINQ_SCHEDULER_DEFER;
}

/* when a resuming subblock frame aborts inside transport_publish with PARTIAL
 * and terminal=true, the bridge must count it as expired and still advance
 * next_downstream_object_id so the next frame in the same group does not
 * collide with subblock 0 on the receiver */
static void test_deadline_subblock_abort_advances_frame_id(void) {
  const size_t frame_size = 180000;
  const qlinq_scheduler_ops_t ops = {.version = QLINQ_SCHEDULER_OPS_VERSION,
                                     .struct_size = sizeof(ops),
                                     .name = "subblock-abort",
                                     .capabilities =
                                         QLINQ_SCHEDULER_CAP_FIXEDRATE,
                                     .plan_datagram = subblock_abort_plan};
  subblock_abort_scheduler_t scheduler = {0};
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_endpoint_config_t src_cfg = make_ep(true, 19977, "sb-abort");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src);
  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "sb/abort");
  qlinq_stream_t *pub = qlinq_publish(src, &st);
  assert(pub);
  qlinq_bridge_config_t cfg =
      make_bridge_cfg(make_ep(false, 19977, "sb-abort"), st,
                      make_ep(true, 19978, "sb-abort"), st);
  cfg.downstream.endpoint.scheduler_ops = &ops;
  cfg.downstream.endpoint.scheduler_user_data = &scheduler;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge);
  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19978, "sb-abort");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &st, NULL);
  qlinq_bridge_stats_t stats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 1, NULL, &stats);

  uint8_t *payload = malloc(frame_size), *received = malloc(frame_size);
  assert(payload && received);

  memset(payload, 0x51, frame_size);
  qlinq_record_t r0 = {.group_id = 7,
                       .sequence = 0,
                       .data = payload,
                       .size = frame_size,
                       .keyframe = true,
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(200)};
  qlinq_send_result_t res;
  for (int i = 0; i < 400; i++) {
    res = qlinq_stream_send(pub, &r0);
    if (res != QLINQ_SEND_WOULD_BLOCK)
      break;
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(res == QLINQ_SEND_SENT);

  /* let subblock 0 transmit and drain while subblock 1 is deferred */
  for (int i = 0; i < 200; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &stats));
    if (scheduler.calls >= 2 && stats.queued_records == 1)
      break;
  }
  assert(scheduler.calls >= 2 && stats.queued_records == 1);
  for (int i = 0; i < 20; i++)
    pump_ctx_bridge(ctx, bridge, 1, true);

  /* next defer exceeds frame 0's remaining deadline so transport aborts it */
  scheduler.abort_next = true;
  for (int i = 0; i < 200; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &stats));
    if (stats.records_expired == 1)
      break;
  }
  assert(stats.records_expired == 1 && stats.records_forwarded == 0 &&
         stats.records_partial == 0 && stats.queued_records == 0);

  /* send fresh frame 1 in the same group and verify uncorrupted delivery */
  memset(payload, 0xa7, frame_size);
  qlinq_record_t r1 = {.group_id = 7,
                       .sequence = 1,
                       .data = payload,
                       .size = frame_size,
                       .keyframe = true,
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
  for (int i = 0; i < 400; i++) {
    res = qlinq_stream_send(pub, &r1);
    if (res != QLINQ_SEND_WOULD_BLOCK)
      break;
    pump_ctx_bridge(ctx, bridge, 2, true);
  }
  assert(res == QLINQ_SEND_SENT);

  size_t count = 0, offset = 0;
  for (int i = 0; i < 1000 && count == 0; i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    count += drain_rx_records(ctx, sub, received, frame_size, &offset);
  }
  assert(qlinq_bridge_get_stats(bridge, &stats));
  assert(stats.records_expired == 1 && stats.records_forwarded == 1 &&
         stats.records_partial == 0);
  assert(stats.queued_records == 0 && count == 1 && offset == frame_size);
  assert(memcmp(received, payload, frame_size) == 0);

  free(received);
  free(payload);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test finite deadline forwarding and monotonic downstream tightening */
static void test_deadline_relay_and_tightening(qlinq_content_type_t content) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = make_ep(true, 19960, "dl-relay");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t up_st =
      make_stream(content, QLINQ_DELIVERY_RATELESS, "dl/relay");
  qlinq_stream_t *pub = qlinq_publish(src, &up_st);
  assert(pub != NULL);

  /* downstream leg without max_object_age_ms preserves remaining budget */
  qlinq_bridge_config_t bcfg =
      make_bridge_cfg(make_ep(false, 19960, "dl-relay"), up_st,
                      make_ep(true, 19961, "dl-relay"), up_st);
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19961, "dl-relay");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &up_st, NULL);

  qlinq_bridge_stats_t bstats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 1, NULL, &bstats);

  uint8_t payload[64];
  memset(payload, 0x42, sizeof(payload));
  uint64_t send_ns = transport_get_monotonic_ns();
  qlinq_record_t rec = {.group_id = 1,
                        .sequence = 0,
                        .data = payload,
                        .size = sizeof(payload),
                        .keyframe = true,
                        .flush_fec_block = true,
                        .priority = 2,
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(400)};
#ifdef __linux__
  /* a preempted bridge must charge the pause against this record's budget */
  pause_before_admission = true;
#endif
  assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_SENT);

  bool got = false;
  bool got_has_dl = false;
  uint64_t got_exp_ns = 0;
  for (int i = 0; i < 300 && !got; i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub) {
        got = true;
        got_has_dl = ev.record.has_playout_deadline;
        got_exp_ns = ev.record.playout_expires_ns;
        assert(ev.record.size == sizeof(payload));
        assert(memcmp(ev.record.data, payload, sizeof(payload)) == 0);
        assert(ev.record.keyframe && ev.record.priority == 2);
      }
      qlinq_event_release(&ev);
    }
  }
  assert(got && got_has_dl);
#ifdef __linux__
  assert(!pause_before_admission);
#endif
  assert(got_exp_ns > send_ns);
  assert(got_exp_ns <= send_ns + UINT64_C(460) * UINT64_C(1000000));

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);

  /* downstream leg with tighter max_object_age_ms caps upstream budget */
  ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  src_cfg = make_ep(true, 19962, "dl-tight");
  src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  pub = qlinq_publish(src, &up_st);
  assert(pub != NULL);

  qlinq_stream_config_t dn_st = up_st;
  dn_st.repair_policy = (qlinq_repair_policy_t){.present = QLINQ_REPAIR_MAX_AGE,
                                                .max_object_age_ms = 120};
  bcfg = make_bridge_cfg(make_ep(false, 19962, "dl-tight"), up_st,
                         make_ep(true, 19963, "dl-tight"), dn_st);
  bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  rx_cfg = make_ep(false, 19963, "dl-tight");
  sub = open_ctx_sub(ctx, &rx_cfg, &up_st, NULL);
  wait_pub_bridge_ready(ctx, pub, bridge, 1, NULL, &bstats);

  send_ns = transport_get_monotonic_ns();
  rec.deadline_budget_us = QLINQ_DEADLINE_MS(900);
#ifdef __linux__
  pause_before_admission = true;
#endif
  assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_SENT);

  got = false;
  got_has_dl = false;
  got_exp_ns = 0;
  for (int i = 0; i < 300 && !got; i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub) {
        got = true;
        got_has_dl = ev.record.has_playout_deadline;
        got_exp_ns = ev.record.playout_expires_ns;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(got && got_has_dl);
  assert(got_exp_ns > send_ns);
  /* 900 ms upstream budget must be tightened to downstream 120 ms cap */
  assert(got_exp_ns <= send_ns + UINT64_C(180) * UINT64_C(1000000));

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test fifo expiry reclamation, eviction without hol-block, and record_limit */
static void test_deadline_fifo_expiry_and_limit(bool long_deadline) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = make_ep(true, 19964, "dl-fifo");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_RATELESS, "dl/fifo");
  qlinq_stream_t *pub = qlinq_publish(src, &st);
  assert(pub != NULL);

  qlinq_bridge_config_t bcfg =
      make_bridge_cfg(make_ep(false, 19964, "dl-fifo"), st,
                      make_ep(true, 19965, "dl-fifo"), st);
  bcfg.eager_subscribe = true;
  bcfg.max_queued_records = long_deadline ? 2 : 1;
  bcfg.record_limit = 1;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_bridge_stats_t bstats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 0, NULL, &bstats);
  assert(bstats.upstream_subscribed && bstats.downstream_subscribers == 0);

  uint8_t p0[32], p1[32];
  memset(p0, 0x11, sizeof(p0));
  memset(p1, 0x22, sizeof(p1));
  qlinq_record_t r0 = {.group_id = 1,
                       .sequence = 0,
                       .data = p0,
                       .size = sizeof(p0),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(40)};
  assert(qlinq_stream_send(pub, &r0) == QLINQ_SEND_SENT);
  for (int i = 0; i < 200; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 1)
      break;
  }
  assert(bstats.records_received == 1 && bstats.queued_records == 1);

  /* exercise reclamation of an expired one-slot FIFO as well as two queued
   * records whose deadlines expire independently */
  if (!long_deadline)
    usleep(60000);

  qlinq_record_t r1 = {.group_id = 1,
                       .sequence = 1,
                       .data = p1,
                       .size = sizeof(p1),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(
                           long_deadline ? (uint64_t)INT_MAX + 1000 : 2000)};
  assert(qlinq_stream_send(pub, &r1) == QLINQ_SEND_SENT);
  for (int i = 0; i < 200; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 2)
      break;
  }
  assert(bstats.records_received == 2 && bstats.records_dropped == 0);
  if (long_deadline) {
    assert(bstats.records_expired == 0 && bstats.queued_records == 2);
    usleep(60000);
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
  }
  assert(bstats.records_expired == 1 && bstats.queued_records == 1);

#ifdef __linux__
  /* an earlier QUIC timer could mask an unbounded bridge wait. check the
   * timeout the bridge itself delegates to the context */
  const int timeouts[] = {-1, 10000};
  for (size_t i = 0; i < sizeof(timeouts) / sizeof(timeouts[0]); i++) {
    int requested = 0;
    bridge_wait_ms = &requested;
    for (int attempt = 0; attempt < 8 && requested == 0; attempt++)
      assert(qlinq_bridge_service(bridge, timeouts[i]) == QLINQ_STATUS_OK);
    bridge_wait_ms = NULL;
    if (long_deadline)
      assert(requested == (timeouts[i] < 0 ? INT_MAX : timeouts[i]));
    else
      assert(requested > 0 && requested <= 2000);
  }
#endif

  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19965, "dl-fifo");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &st, NULL);

  uint8_t got_buf[64];
  size_t got_off = 0, got_cnt = 0;
  for (int i = 0; i < 300 && (!bstats.completed || got_cnt < 1); i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    got_cnt += drain_rx_records(ctx, sub, got_buf, sizeof(got_buf), &got_off);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
  }
  assert(got_cnt == 1 && got_off == sizeof(p1));
  assert(memcmp(got_buf, p1, sizeof(p1)) == 0);
  assert(bstats.completed && bstats.records_forwarded == 1 &&
         bstats.records_expired == 1 && bstats.records_dropped == 0);

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test path-unfeasible deadline drops without hol-blocking or backpressure */
static void test_deadline_path_unfeasible_no_hol_block(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = make_ep(true, 19966, "dl-path");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_DATAGRAM, "dl/path");
  qlinq_stream_t *pub = qlinq_publish(src, &st);
  assert(pub != NULL);

  qlinq_bridge_config_t bcfg =
      make_bridge_cfg(make_ep(false, 19966, "dl-path"), st,
                      make_ep(true, 19967, "dl-path"), st);
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  /* add 40 ms one-way delay (80 ms rtt) on downstream leg via proxy */
  delayed_udp_proxy_t proxy = {0};
  udp_proxy_open(&proxy.base, 19968, 19967);
  proxy.delay_ms = 40;

  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19968, "dl-path");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &st, NULL);

  qlinq_bridge_stats_t bstats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 1, &proxy, &bstats);

  /* record 0 has 15 ms budget: viable on loopback upstream, unfeasible on
   * 40 ms owd downstream; record 1 has 2000 ms budget and must pass right away
   */
  uint8_t p0[48], p1[48];
  memset(p0, 0xaa, sizeof(p0));
  memset(p1, 0xbb, sizeof(p1));
  qlinq_record_t r0 = {.group_id = 1,
                       .sequence = 0,
                       .data = p0,
                       .size = sizeof(p0),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(15)};
  qlinq_record_t r1 = {.group_id = 1,
                       .sequence = 1,
                       .data = p1,
                       .size = sizeof(p1),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(2000)};
  assert(qlinq_stream_send(pub, &r0) == QLINQ_SEND_SENT);
  assert(qlinq_stream_send(pub, &r1) == QLINQ_SEND_SENT);

  uint8_t got_buf[128];
  size_t got_off = 0, got_cnt = 0;
  for (int i = 0; i < 400 && got_cnt < 1; i++) {
    delayed_udp_proxy_pump(&proxy);
    pump_ctx_bridge(ctx, bridge, 2, false);
    delayed_udp_proxy_pump(&proxy);
    got_cnt += drain_rx_records(ctx, sub, got_buf, sizeof(got_buf), &got_off);
    usleep(2000);
  }
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(got_cnt == 1 && got_off == sizeof(p1));
  assert(memcmp(got_buf, p1, sizeof(p1)) == 0);
  assert(bstats.records_expired == 1 && bstats.records_forwarded == 1);
  assert(bstats.downstream.publish_expired_before_wire >= 1);
  assert(bstats.downstream_backpressure == 0);

  close(proxy.base.fd);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test fec with finite deadlines bridging into reliable downstream */
static void test_deadline_reliable_downstream_compat(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = make_ep(true, 19969, "dl-rel");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t up_st =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "dl/rel");
  qlinq_stream_config_t dn_st =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "dl/rel");
  qlinq_stream_t *pub = qlinq_publish(src, &up_st);
  assert(pub != NULL);

  qlinq_bridge_config_t bcfg =
      make_bridge_cfg(make_ep(false, 19969, "dl-rel"), up_st,
                      make_ep(true, 19970, "dl-rel"), dn_st);
  bcfg.eager_subscribe = true;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  qlinq_bridge_stats_t bstats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 0, NULL, &bstats);

  uint8_t p0[40], p1[40];
  memset(p0, 0x33, sizeof(p0));
  memset(p1, 0x44, sizeof(p1));
  qlinq_record_t r0 = {.group_id = 0,
                       .sequence = 0,
                       .data = p0,
                       .size = sizeof(p0),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(40),
                       .flush_fec_block = true};
  assert(qlinq_stream_send(pub, &r0) != QLINQ_SEND_INVALID);
  for (int i = 0; i < 200; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.records_received == 1)
      break;
  }
  assert(bstats.records_received == 1 && bstats.queued_records == 1);

  usleep(60000);

  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19970, "dl-rel");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &dn_st, NULL);
  for (int i = 0; i < 300; i++) {
    pump_ctx_bridge(ctx, bridge, 2, true);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (bstats.downstream_subscribers == 1)
      break;
  }
  assert(bstats.downstream_subscribers == 1);

  qlinq_record_t r1 = {.group_id = 0,
                       .sequence = 1,
                       .data = p1,
                       .size = sizeof(p1),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(2000),
                       .flush_fec_block = true};
  assert(qlinq_stream_send(pub, &r1) != QLINQ_SEND_INVALID);

  uint8_t got_buf[128];
  size_t got_off = 0, got_cnt = 0;
  for (int i = 0; i < 300 && got_cnt < 1; i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    got_cnt += drain_rx_records(ctx, sub, got_buf, sizeof(got_buf), &got_off);
  }
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(got_cnt == 1 && got_off == sizeof(p1));
  assert(memcmp(got_buf, p1, sizeof(p1)) == 0);
  assert(bstats.records_expired == 1 && bstats.records_forwarded == 1);
#ifdef __linux__
  /* cross the finite cutoff after reliable stream capacity preflight */
  r1.sequence++;
  r1.deadline_budget_us = QLINQ_DEADLINE_MS(40);
  assert(qlinq_stream_send(pub, &r1) == QLINQ_SEND_SENT);
  pause_after_stream_preflight = true;
  for (int i = 0; i < 300; i++) {
    pump_ctx_bridge(ctx, bridge, 2, false);
    got_cnt += drain_rx_records(ctx, sub, got_buf, sizeof(got_buf), &got_off);
    assert(qlinq_bridge_get_stats(bridge, &bstats));
    if (!pause_after_stream_preflight && bstats.records_expired == 2)
      break;
  }
  assert(!pause_after_stream_preflight);
  assert(bstats.records_expired == 2 && bstats.records_forwarded == 1);
  assert(got_cnt == 1 && got_off == sizeof(p1));
#endif

  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* test grouped rateless data downstream handles expired blocks without failing
 */
static void test_deadline_grouped_rateless_downstream_case(bool new_group) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);

  qlinq_endpoint_config_t src_cfg = make_ep(true, 19971, "dl-grp");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RATELESS, "dl/grp");
  qlinq_stream_t *pub = qlinq_publish(src, &st);
  assert(pub != NULL);

  qlinq_bridge_config_t bcfg = make_bridge_cfg(
      make_ep(false, 19971, "dl-grp"), st, make_ep(true, 19972, "dl-grp"), st);
  qlinq_bridge_t *bridge = qlinq_bridge_open(&bcfg);
  assert(bridge != NULL);

  delayed_udp_proxy_t proxy = {0};
  udp_proxy_open(&proxy.base, 19973, 19972);
  proxy.delay_ms = 40;

  qlinq_endpoint_config_t rx_cfg = make_ep(false, 19973, "dl-grp");
  qlinq_stream_t *sub = open_ctx_sub(ctx, &rx_cfg, &st, NULL);

  qlinq_bridge_stats_t bstats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 1, &proxy, &bstats);

  /* send an expired-on-wire grouped record followed by a live grouped record */
  uint8_t p0[64], p1[64];
  memset(p0, 0x55, sizeof(p0));
  memset(p1, 0x66, sizeof(p1));
  qlinq_record_t r0 = {.group_id = 0,
                       .sequence = 0,
                       .data = p0,
                       .size = sizeof(p0),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(15),
                       .flush_fec_block = true};
  qlinq_record_t r1 = {.group_id = new_group ? 1 : 0,
                       .sequence = 1,
                       .priority = new_group ? 2 : 0,
                       .data = p1,
                       .size = sizeof(p1),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(2000),
                       .flush_fec_block = true};
  assert(qlinq_stream_send(pub, &r0) != QLINQ_SEND_INVALID);
  assert(qlinq_stream_send(pub, &r1) != QLINQ_SEND_INVALID);

  uint8_t got_buf[256];
  size_t got_off = 0, got_cnt = 0;
  for (int i = 0; i < 400 && got_cnt < 1; i++) {
    delayed_udp_proxy_pump(&proxy);
    pump_ctx_bridge(ctx, bridge, 2, false);
    (void)qlinq_bridge_flush(bridge);
    delayed_udp_proxy_pump(&proxy);
    got_cnt += drain_rx_records(ctx, sub, got_buf, sizeof(got_buf), &got_off);
    usleep(2000);
  }
  assert(qlinq_bridge_get_stats(bridge, &bstats));
  assert(got_cnt == 1 && got_off == sizeof(p1));
  assert(memcmp(got_buf, p1, sizeof(p1)) == 0);
  assert(bstats.records_forwarded >= 1);

  close(proxy.base.fd);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

/* a new group/priority flushes the preceding expired block while admitting the
 * live record. keep the original same-group case covered as well */
static void test_deadline_grouped_rateless_downstream(void) {
  test_deadline_grouped_rateless_downstream_case(false);
  test_deadline_grouped_rateless_downstream_case(true);
}

static qlinq_scheduler_result_t
defer_first_datagram(void *ctx, qlinq_endpoint_t *endpoint,
                     const qlinq_scheduler_datagram_input_t *input,
                     qlinq_scheduler_datagram_plan_t *plan) {
  (void)endpoint;
  (void)input;
  unsigned *calls = ctx;
  if (++*calls == 1) {
    plan->retry_after_ms = 8;
    return QLINQ_SCHEDULER_DEFER;
  }
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

/* one peer is path-infeasible; the viable peer must survive repeated bridge
 * attempts during its scheduler retry interval */
static void test_deadline_mixed_peer_scheduler_defer(void) {
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t src_cfg = make_ep(true, 19974, "dl-mixed");
  qlinq_endpoint_t *src = qlinq_listen(ctx, &src_cfg);
  assert(src != NULL);
  qlinq_stream_config_t st =
      make_stream(QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_DATAGRAM, "dl/mixed");
  qlinq_stream_t *pub = qlinq_publish(src, &st);
  assert(pub != NULL);
  unsigned scheduler_calls = 0;
  qlinq_scheduler_ops_t ops = {.version = QLINQ_SCHEDULER_OPS_VERSION,
                               .struct_size = sizeof(ops),
                               .name = "defer-first",
                               .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM,
                               .plan_datagram = defer_first_datagram};
  qlinq_bridge_config_t cfg =
      make_bridge_cfg(make_ep(false, 19974, "dl-mixed"), st,
                      make_ep(true, 19975, "dl-mixed"), st);
  cfg.downstream.endpoint.scheduler_ops = &ops;
  cfg.downstream.endpoint.scheduler_user_data = &scheduler_calls;
  cfg.downstream.endpoint.limits.max_connections = 4;
  qlinq_bridge_t *bridge = qlinq_bridge_open(&cfg);
  assert(bridge != NULL);
  delayed_udp_proxy_t proxy = {0};
  udp_proxy_open(&proxy.base, 19976, 19975);
  proxy.delay_ms = 80;
  qlinq_endpoint_config_t fast_cfg = make_ep(false, 19975, "dl-mixed");
  qlinq_endpoint_config_t slow_cfg = make_ep(false, 19976, "dl-mixed");
  qlinq_stream_t *fast = open_ctx_sub(ctx, &fast_cfg, &st, NULL);
  open_ctx_sub(ctx, &slow_cfg, &st, NULL);
  qlinq_bridge_stats_t stats = {0};
  wait_pub_bridge_ready(ctx, pub, bridge, 2, &proxy, &stats);
  uint8_t payload[48];
  memset(payload, 0x7a, sizeof(payload));
  qlinq_record_t rec = {.group_id = 1,
                        .sequence = 0,
                        .data = payload,
                        .size = sizeof(payload),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(45)};
  assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_SENT);
  uint8_t got[64];
  size_t got_off = 0, got_count = 0;
  uint64_t start = transport_get_monotonic_ns();
  while (transport_get_monotonic_ns() - start < UINT64_C(250000000)) {
    delayed_udp_proxy_pump(&proxy);
    pump_ctx_bridge(ctx, bridge, 0, false);
    got_count += drain_rx_records(ctx, fast, got, sizeof(got), &got_off);
    assert(qlinq_bridge_get_stats(bridge, &stats));
    if (got_count > 0 || stats.records_expired > 0)
      break;
    usleep(500);
  }
  assert(scheduler_calls >= 2);
  assert(stats.downstream_backpressure > 0);
  assert(got_count == 1 && got_off == sizeof(payload));
  assert(memcmp(got, payload, sizeof(payload)) == 0);
  assert(stats.records_forwarded == 1 && stats.records_expired == 0);
  close(proxy.base.fd);
  qlinq_bridge_close(bridge);
  qlinq_context_destroy(ctx);
}

int main(void) {
  test_group_policy_direction_validation();
  test_loss_burst_end(1024);
  test_loss_burst_end(1025);
  test_limit_end_disconnect();
  test_far_terminal_retirement();
#ifdef __linux__
  test_same_tick_subscription_accounting();
#endif

  test_config_validation();
#ifdef __linux__
  test_control_admission_retry();
  test_demand_falls_before_admission();
  test_subscription_allocation_failure();
  test_shutdown_poll_failure();
#endif
  test_completed_bridge_reconnect(false);
#ifdef __linux__
  test_completed_bridge_reconnect(true);
#endif
#if QUICLY_HAVE_FLEXICAST
  test_p2p_to_flexicast_demand_gate();
  test_mesh_chain_and_eager_subscribe();
#endif
  test_same_mode_hop(false, 19850);
#if QUICLY_HAVE_FLEXICAST
  test_same_mode_hop(true, 19854);
#endif
#if QUICLY_HAVE_FLEXICAST
  test_lossy_track_end_propagation();
#endif
  test_rateless_demand_baseline_and_unsubscribe();
  test_settled_track_end_across_disconnect();
  test_fixedrate_wholly_lost_progress();
  test_assembler_loss_vs_terminal_retirement();
  test_fifo_overflow_surfaces_loss();
  test_rateless_media_keyframe_and_reload();
  test_partial_downstream_publication();
  test_one_shot_fencing_and_empty_end();
  test_expired_one_shot_at_limit();
  test_fixedrate_startup_eviction_and_outage();
  test_pre_first_object_retire_and_unnamed_alias();
  test_fixedrate_byte_pressure_incoming_bound();
  test_disconnect_flush_and_backpressure_wait();
  test_review_regressions();
  test_unsettled_reorder_gap_disconnect();
  test_bridge_subscriber_unblocks_queued_record();
  test_open_block_single_rateless_disconnect();
  test_bridge_ignores_upstream_control_events();
  test_open_block_same_tick_close_disconnect_no_loss();
  test_post_end_frontier_does_not_inflate_loss();
  test_deadline_relay_and_tightening(QLINQ_CONTENT_VIDEO);
  test_deadline_relay_and_tightening(QLINQ_CONTENT_DATA);
  test_deadline_fifo_partial_resume();
  test_deadline_subblock_abort_advances_frame_id();
  test_deadline_fifo_expiry_and_limit(false);
  test_deadline_fifo_expiry_and_limit(true);
  test_deadline_path_unfeasible_no_hol_block();
  test_deadline_mixed_peer_scheduler_defer();
  test_deadline_reliable_downstream_compat();
  test_deadline_grouped_rateless_downstream();
  printf("===QLINQ BRIDGE OK===\n");
  return 0;
}
