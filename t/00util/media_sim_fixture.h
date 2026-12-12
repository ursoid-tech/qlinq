#ifndef TEST_MEDIA_SIM_FIXTURE_H
#define TEST_MEDIA_SIM_FIXTURE_H

#include "qlinq_fixture.h"
#include "qlinq_reorder.h"
#include "transport_fixture.h"
#include "transport_internal.h"
#include "transport_publish.h"
#include "transport_recovery.h"
#include "transport_sim_host.h"
#include "transport_stream.h"
#include "transport_wire.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define MEDIA_MS UINT64_C(1000000)
#define MEDIA_US UINT64_C(1000)
#define MEDIA_MAX_RECORDS 5000U
#define MEDIA_COPY_RECORDS 1024U
#define MEDIA_MAX_PKT 2048U

typedef struct media_capture media_capture_t;
typedef struct media_sim_rig media_sim_rig_t;

typedef bool (*media_filter_fn)(media_sim_rig_t *rig,
                                const qlinq_wire_fec_header_t *hdr,
                                ptls_iovec_t payload);

struct media_capture {
  quicly_receive_datagram_frame_t cb;
  media_sim_rig_t *rig;
};

typedef struct {
  uint8_t bytes[MEDIA_MAX_PKT];
  size_t len;
} media_saved_dgram_t;

struct media_sim_rig {
  sim_network_t net;
  sim_node_t nodes[3];
  fixture_endpoint_t ep[3];
  transport_drive_host_t hosts[3];
  media_capture_t rx_hook;
  quicly_receive_datagram_frame_t *orig_rx_cb;
  media_filter_fn filter;
  void *filter_ctx;

  uint64_t fwd_delay_ns;
  uint64_t rev_delay_ns;
  uint16_t port;
  size_t max_fec_record_bytes;
  uint8_t *client2_last_copy;
  size_t client2_last_size;

  uint64_t second_path_delay_ns;
  uint64_t extra_fwd_queue_ns;
  int64_t rx_clock_skew_ns;
  size_t block_fwd_after;

  bool use_reorder;
  qlinq_reorder_t reorder_storage;
  uint64_t reorder_lost;
  qlinq_reorder_t *reorder;
  moq_track_id_t reorder_track;
  bool has_reorder_track;

  size_t delivered_count;
  size_t delivered_sizes[MEDIA_MAX_RECORDS];
  uint8_t *delivered_copy[MEDIA_COPY_RECORDS];
  uint64_t delivered_oids[MEDIA_MAX_RECORDS];
  uint64_t delivered_gids[MEDIA_MAX_RECORDS];
  uint64_t delivered_at_ns[MEDIA_MAX_RECORDS];

  size_t lost_events, expired_events;
  bool last_loss_terminal;
};

typedef struct {
  uint16_t port;
  uint64_t fwd_delay_ns;
  uint64_t rev_delay_ns;
  int64_t rx_clock_skew_ns;
  size_t max_udp_payload;
  size_t max_assemblers;
  bool ordered;
  bool checkpoint_recovery;
  bool group_delivery;
  uint64_t group_rate_bps;
  unsigned post_auth_ms;
  const char *second_client_ip;
  uint64_t second_path_delay_ns;
  uint32_t initial_cwnd_packets;
  const qlinq_scheduler_ops_t *sender_ops;
  void *scheduler_user_data;
} media_sim_opts_t;

static inline uint64_t media_rig_node_time_ns(const media_sim_rig_t *rig,
                                              size_t node_idx) {
  if (node_idx == 1U && rig->rx_clock_skew_ns != 0)
    return (uint64_t)((int64_t)rig->net.now_ns + rig->rx_clock_skew_ns);
  return rig->net.now_ns;
}

static inline void media_record_delivery(media_sim_rig_t *rig,
                                         uint64_t group_id, uint64_t object_id,
                                         const uint8_t *data, size_t size) {
  assert(rig->delivered_count < MEDIA_MAX_RECORDS);
  size_t idx = rig->delivered_count++;
  rig->delivered_gids[idx] = group_id;
  rig->delivered_oids[idx] = object_id;
  rig->delivered_sizes[idx] = size;
  rig->delivered_at_ns[idx] = rig->net.now_ns;
  if (idx < MEDIA_COPY_RECORDS) {
    rig->delivered_copy[idx] = malloc(size ? size : 1U);
    assert(rig->delivered_copy[idx] != NULL);
    if (size > 0)
      memcpy(rig->delivered_copy[idx], data, size);
  }
}

static inline bool media_on_reorder_emit(void *ctx, uint64_t group_id,
                                         uint64_t object_id,
                                         const uint8_t *data, size_t size,
                                         bool keyframe, uint8_t priority) {
  (void)keyframe;
  (void)priority;
  media_record_delivery(ctx, group_id, object_id, data, size);
  return true;
}

static inline void media_on_rig_event(void *user_data,
                                      const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  media_sim_rig_t *rig =
      (media_sim_rig_t *)((uint8_t *)ep -
                          (ep->server ? offsetof(media_sim_rig_t, ep[0])
                                      : offsetof(media_sim_rig_t, ep[1])));
  const moq_track_id_t *trk =
      rig->has_reorder_track ? &rig->reorder_track : &ev->track_id;
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (rig->reorder) {
      assert(qlinq_reorder_receive(rig->reorder, ep->transport, ev->conn, trk,
                                   ev) == QLINQ_REORDER_OK);
    } else {
      media_record_delivery(rig, ev->object.group_id, ev->object.object_id,
                            ev->object.data, ev->object.size);
    }
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED) {
    rig->expired_events++;
    if (rig->reorder) {
      assert(qlinq_reorder_receive(rig->reorder, ep->transport, ev->conn, trk,
                                   ev) == QLINQ_REORDER_OK);
    }
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    rig->lost_events++;
    rig->last_loss_terminal = ev->loss_terminal;
    if (rig->reorder && (!rig->use_reorder || ev->loss_terminal)) {
      assert(qlinq_reorder_object_lost(rig->reorder, ep->transport, ev->conn,
                                       trk, ev));
    }
    return;
  }
  fixture_event(ep, ev);
}

static inline void
media_on_intercept_datagram(quicly_receive_datagram_frame_t *self,
                            quicly_conn_t *quic, ptls_iovec_t payload) {
  media_capture_t *cap = (media_capture_t *)self;
  media_sim_rig_t *rig = cap->rig;
  qlinq_wire_fec_header_t hdr;
  if (rig->filter && qlinq_wire_decode_fec_header(payload.base, payload.len,
                                                  &hdr) == QLINQ_WIRE_OK) {
    if (!rig->filter(rig, &hdr, payload))
      return;
  }
  rig->orig_rx_cb->cb(rig->orig_rx_cb, quic, payload);
}

static inline ssize_t
media_sim_send(void *context, const transport_drive_path_t *path,
               const struct sockaddr *source,
               const struct sockaddr *destination, socklen_t len,
               uint32_t ifindex, uint8_t ecn, size_t gso,
               const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  media_sim_rig_t *rig = (media_sim_rig_t *)((uint8_t *)node->network -
                                             offsetof(media_sim_rig_t, net));
  bool is_fwd = (node == &rig->nodes[0]);
  if (rig->fwd_delay_ns != 0 || rig->rev_delay_ns != 0 ||
      rig->extra_fwd_queue_ns != 0 || rig->second_path_delay_ns != 0) {
    rig->net.delay_ns = is_fwd ? (rig->fwd_delay_ns + rig->extra_fwd_queue_ns)
                               : rig->rev_delay_ns;
  }

  const struct sockaddr *client = is_fwd ? destination : source;
  if (rig->second_path_delay_ns && client && client->sa_family == AF_INET &&
      ntohl(((const struct sockaddr_in *)client)->sin_addr.s_addr) ==
          0x7f000003U)
    rig->net.delay_ns = rig->second_path_delay_ns;

  /* align skewed receiver clock temporarily for sim_send reentrancy check */
  if (!is_fwd && rig->rx_clock_skew_ns != 0) {
    uint64_t saved_now = rig->net.now_ns;
    size_t prev_seq = rig->net.sequence;
    rig->net.now_ns = media_rig_node_time_ns(rig, 1);
    ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                          gso, datagrams, count);
    rig->net.now_ns = saved_now;
    for (size_t i = 0; i < SIM_PACKETS; i++) {
      if (rig->net.packets[i].active &&
          rig->net.packets[i].sequence > prev_seq) {
        rig->net.packets[i].due_ns =
            (uint64_t)((int64_t)rig->net.packets[i].due_ns -
                       rig->rx_clock_skew_ns);
      }
    }
    return rc;
  }

  ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                        gso, datagrams, count);
  if (is_fwd && rc > 0 && rig->block_fwd_after != 0) {
    if ((size_t)rc >= rig->block_fwd_after) {
      rig->block_fwd_after = 0;
      rig->nodes[0].blocked = true;
    } else {
      rig->block_fwd_after -= (size_t)rc;
    }
  }
  return rc;
}

static inline void media_rig_advance_ns(media_sim_rig_t *rig,
                                        uint64_t delta_ns) {
  if (rig->rx_clock_skew_ns == 0) {
    sim_advance(&rig->net, delta_ns);
    return;
  }
  sim_network_t *net = &rig->net;
  net->now_ns += delta_ns;
  for (size_t n = 0; n < net->nodes_count; n++) {
    if (net->nodes[n]->transport) {
      assert(transport_drive_time(net->nodes[n]->transport,
                                  media_rig_node_time_ns(rig, n)));
    }
  }
  for (size_t serviced = 0; serviced < SIM_PACKETS; serviced++) {
    size_t slot = SIM_PACKETS;
    uint64_t order = net->reorder ? 0 : UINT64_MAX;
    for (size_t i = 0; i < SIM_PACKETS; i++) {
      if (net->packets[i].active && net->packets[i].due_ns <= net->now_ns) {
        uint64_t seq = net->packets[i].sequence;
        if ((net->reorder && seq > order) || (!net->reorder && seq < order)) {
          slot = i;
          order = seq;
        }
      }
    }
    if (slot == SIM_PACKETS)
      break;
    sim_packet_t *p = &net->packets[slot];
    bool accepted =
        p->target->transport &&
        transport_drive_receive(p->target->transport, p->path_id, p->data,
                                p->size, &p->source, &p->destination,
                                p->interface_index, p->ecn);
    if (accepted)
      net->delivered++;
    else
      net->dropped++;
    net->count--;
    net->bytes -= p->size;
    memset(p, 0, sizeof(*p));
  }
  for (size_t n = 0; n < net->nodes_count; n++) {
    if (net->nodes[n]->transport) {
      assert(transport_drive_tick(net->nodes[n]->transport,
                                  media_rig_node_time_ns(rig, n)));
    }
  }
}

static inline void media_rig_step_ms_track(media_sim_rig_t *rig, unsigned ms,
                                           const moq_track_id_t *trk) {
  for (unsigned i = 0; i < ms; i++) {
    media_rig_advance_ns(rig, MEDIA_MS);
    if (rig->use_reorder && trk && rig->ep[1].conn) {
      int64_t now_ms = transport_now_ms(rig->ep[1].transport);
      assert(qlinq_reorder_advance_fixedrate(
          &rig->reorder_storage, rig->ep[1].transport, rig->ep[1].conn, trk,
          now_ms, false));
    }
  }
}

static inline void media_rig_step_ms(media_sim_rig_t *rig, unsigned ms) {
  media_rig_step_ms_track(rig, ms, NULL);
}

static inline media_sim_rig_t *
media_rig_create_opts(const media_sim_opts_t *opts) {
  media_sim_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * MEDIA_MS;
  rig->fwd_delay_ns = opts->fwd_delay_ns;
  rig->rev_delay_ns = opts->rev_delay_ns;
  rig->rx_clock_skew_ns = opts->rx_clock_skew_ns;
  rig->second_path_delay_ns = opts->second_path_delay_ns;
  rig->port = opts->port;
  rig->max_fec_record_bytes = 65535U;
  rig->ep[0].server = true;

  rig->hosts[0] = sim_host(&rig->nodes[0], &rig->net);
  rig->hosts[1] = sim_host(&rig->nodes[1], &rig->net);
  rig->hosts[0].send = media_sim_send;
  rig->hosts[1].send = media_sim_send;
  rig->hosts[1].initial_time_ns = media_rig_node_time_ns(rig, 1);

  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, opts->port, i == 0 ? "127.0.0.1" : "127.0.0.2",
        i == 0 ? NULL : opts->second_client_ip, i == 0 ? NULL : "127.0.0.1",
        NULL, media_on_rig_event, &rig->ep[i]);
    cfg.ep.initial_cwnd_packets = opts->initial_cwnd_packets;
    if (i == 0) {
      cfg.ep.scheduler_ops = opts->sender_ops;
      cfg.ep.scheduler_user_data = opts->scheduler_user_data;
    }
    cfg.drive_host = &rig->hosts[i];
    cfg.ep.limits.max_udp_payload_bytes =
        opts->max_udp_payload ? opts->max_udp_payload : 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    if (i == 1 && opts->max_assemblers != 0)
      cfg.ep.limits.max_active_receive_objects_per_peer = opts->max_assemblers;
    if (opts->group_delivery) {
      cfg.ep.group_delivery.enabled = true;
      if (i == 0 && opts->group_rate_bps != 0) {
        cfg.ep.group_delivery.startup_rate_bytes_per_second =
            opts->group_rate_bps;
        cfg.ep.group_delivery.maximum_rate_bytes_per_second =
            opts->group_rate_bps;
      }
    }
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  rig->rx_hook.cb.cb = media_on_intercept_datagram;
  rig->rx_hook.rig = rig;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook.cb;

  if (opts->ordered) {
    rig->use_reorder = true;
    assert(qlinq_reorder_init(&rig->reorder_storage, 256U, 8U * 1024U * 1024U,
                              opts->checkpoint_recovery,
                              !opts->checkpoint_recovery, true,
                              media_on_reorder_emit, rig, &rig->reorder_lost));
    rig->reorder = &rig->reorder_storage;
  }

  for (unsigned i = 0; i < 3000U && !rig->ep[1].authenticated; i++)
    media_rig_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  if (opts->post_auth_ms > 0)
    media_rig_step_ms(rig, opts->post_auth_ms);
  return rig;
}

static inline media_sim_rig_t *media_rig_create_p3(uint16_t port,
                                                   uint64_t fwd_delay_ns,
                                                   uint64_t rev_delay_ns,
                                                   int64_t rx_clock_skew_ns) {
  media_sim_opts_t opts = {.port = port,
                           .fwd_delay_ns = fwd_delay_ns,
                           .rev_delay_ns = rev_delay_ns,
                           .rx_clock_skew_ns = rx_clock_skew_ns,
                           .max_udp_payload = 1472U,
                           .post_auth_ms = 120U};
  return media_rig_create_opts(&opts);
}

static inline media_sim_rig_t *
media_rig_create_fc1(uint16_t port, uint64_t delay_ns, uint64_t rate_bps) {
  media_sim_opts_t opts = {.port = port,
                           .fwd_delay_ns = delay_ns,
                           .rev_delay_ns = delay_ns,
                           .max_udp_payload = 1472U,
                           .group_delivery = true,
                           .group_rate_bps = rate_bps,
                           .post_auth_ms = 0U};
  return media_rig_create_opts(&opts);
}

static inline media_sim_rig_t *media_rig_create_path(
    uint16_t port, size_t max_udp_payload, size_t max_assemblers, bool ordered,
    bool checkpoint_recovery, uint64_t delay_ns, uint32_t initial_cwnd_packets,
    const qlinq_scheduler_ops_t *sender_ops, void *scheduler_user_data) {
  media_sim_opts_t opts = {.port = port,
                           .fwd_delay_ns = delay_ns,
                           .rev_delay_ns = delay_ns,
                           .max_udp_payload = max_udp_payload,
                           .max_assemblers = max_assemblers,
                           .ordered = ordered,
                           .checkpoint_recovery = checkpoint_recovery,
                           .post_auth_ms = 50U,
                           .initial_cwnd_packets = initial_cwnd_packets,
                           .sender_ops = sender_ops,
                           .scheduler_user_data = scheduler_user_data};
  return media_rig_create_opts(&opts);
}
static inline media_sim_rig_t *
media_rig_create(uint16_t port, size_t max_udp_payload, size_t max_assemblers,
                 bool ordered, bool checkpoint_recovery) {
  return media_rig_create_path(port, max_udp_payload, max_assemblers, ordered,
                               checkpoint_recovery, 0, 0, NULL, NULL);
}

static inline void media_set_max_fec_bytes(media_sim_rig_t *rig,
                                           size_t max_bytes) {
  rig->max_fec_record_bytes = max_bytes;
  rig->ep[0].transport->limits.max_fec_record_bytes = max_bytes;
  rig->ep[1].transport->limits.max_fec_record_bytes = max_bytes;
  rig->ep[0].conn->negotiated_limits.max_fec_record_bytes = max_bytes;
  rig->ep[1].conn->negotiated_limits.max_fec_record_bytes = max_bytes;
}

static inline void media_rig_attach_reorder(media_sim_rig_t *rig,
                                            qlinq_reorder_t *reorder,
                                            moq_track_id_t track) {
  rig->reorder = reorder;
  rig->reorder_track = track;
  rig->has_reorder_track = (reorder != NULL);
}

static inline void media_rig_subscribe_ex(media_sim_rig_t *rig,
                                          moq_track_id_t track,
                                          unsigned settle_ms) {
  size_t before = rig->ep[0].subscriptions;
  assert(transport_subscribe(rig->ep[1].transport, track));
  for (unsigned i = 0; i < 1000U && rig->ep[0].subscriptions <= before; i++)
    media_rig_step_ms_track(rig, 1, &track);
  assert(rig->ep[0].subscriptions == before + 1U);
  media_rig_step_ms_track(rig, settle_ms, &track);
}

static inline void media_rig_subscribe_fc1(media_sim_rig_t *rig,
                                           moq_track_id_t track) {
  assert(transport_subscribe(rig->ep[1].transport, track));
  transport_stats_t srv_st = {0};
  for (unsigned i = 0; i < 1000U; i++) {
    media_rig_step_ms(rig, 2);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (rig->ep[0].subscriptions >= 1U && srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 1U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 1U);
}

static inline void media_rig_clear_deliveries(media_sim_rig_t *rig) {
  for (size_t i = 0; i < rig->delivered_count && i < MEDIA_COPY_RECORDS; i++) {
    free(rig->delivered_copy[i]);
    rig->delivered_copy[i] = NULL;
  }
  rig->delivered_count = 0;
}

static inline size_t media_count_delivered_id(const media_sim_rig_t *rig,
                                              uint64_t gid, uint64_t oid) {
  size_t hits = 0;
  for (size_t i = 0; rig && i < rig->delivered_count; i++) {
    if (rig->delivered_gids[i] == gid && rig->delivered_oids[i] == oid)
      hits++;
  }
  return hits;
}

static inline void media_assert_delivered(const media_sim_rig_t *rig,
                                          size_t idx, const void *expected,
                                          size_t expected_len) {
  assert(rig && idx < rig->delivered_count);
  assert(rig->delivered_sizes[idx] == expected_len);
  if (expected_len > 0U) {
    assert(idx < MEDIA_COPY_RECORDS);
    assert(memcmp(rig->delivered_copy[idx], expected, expected_len) == 0);
  }
}

static inline void media_rig_destroy(media_sim_rig_t *rig) {
  if (!rig)
    return;
  media_rig_clear_deliveries(rig);
  if (rig->use_reorder)
    qlinq_reorder_destroy(&rig->reorder_storage);
  free(rig->client2_last_copy);
  if (rig->ep[2].transport)
    transport_destroy(rig->ep[2].transport);
  transport_destroy(rig->ep[1].transport);
  transport_destroy(rig->ep[0].transport);
  free(rig);
}

static inline void media_fill_pattern(uint8_t *buf, size_t len, uint32_t id) {
  assert(len >= 4U);
  buf[0] = (uint8_t)(id >> 24);
  buf[1] = (uint8_t)(id >> 16);
  buf[2] = (uint8_t)(id >> 8);
  buf[3] = (uint8_t)id;
  for (size_t i = 4; i < len; i++)
    buf[i] = (uint8_t)((i * 31U + id * 17U) & 0xffU);
}

static inline moq_object_t
media_make_obj_deadline(moq_track_id_t track, uint64_t gid, uint64_t oid,
                        const uint8_t *data, size_t size,
                        qlinq_deadline_mode_t mode, uint64_t budget_us) {
  return (moq_object_t){.track_id = track,
                        .group_id = gid,
                        .object_id = oid,
                        .data = data,
                        .size = size,
                        .deadline_mode = mode,
                        .deadline_budget_us = budget_us};
}

static inline void media_pub_deadline(transport_t *tx, moq_track_id_t track,
                                      uint64_t gid, uint64_t oid,
                                      const uint8_t *data, size_t size,
                                      qlinq_deadline_mode_t mode,
                                      uint64_t budget_us) {
  moq_object_t obj =
      media_make_obj_deadline(track, gid, oid, data, size, mode, budget_us);
  assert(transport_publish(tx, &obj));
}

static inline qlinq_send_result_t
media_pub_ex_deadline(transport_t *tx, moq_track_id_t track, uint64_t gid,
                      uint64_t oid, const uint8_t *data, size_t size,
                      qlinq_deadline_mode_t mode, uint64_t budget_us) {
  moq_object_t obj =
      media_make_obj_deadline(track, gid, oid, data, size, mode, budget_us);
  return transport_publish_ex(tx, &obj);
}

static inline void media_warm_owd(media_sim_rig_t *rig, moq_track_id_t track,
                                  const uint8_t *buf, size_t len,
                                  unsigned step_ms, bool flush) {
  media_pub_deadline(rig->ep[0].transport, track, 0U, 0U, buf, len,
                     QLINQ_DEADLINE_NONE, 0U);
  if (flush)
    assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, step_ms);
  assert(rig->delivered_count == 1U);
  media_rig_clear_deliveries(rig);
}

static inline void media_set_policy_pair(media_sim_rig_t *rig,
                                         const qlinq_repair_policy_t *pol) {
  assert(transport_set_repair_policy(rig->ep[0].transport, pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, pol));
}

/* shared packet-filter contexts */
typedef struct {
  bool active;
  bool match_group;
  uint64_t target_gid;
  uint64_t target_oid;
  unsigned max_drops;
  unsigned dropped;
} media_drop_target_filter_t;

static inline bool media_filter_drop_target(media_sim_rig_t *rig,
                                            const qlinq_wire_fec_header_t *hdr,
                                            ptls_iovec_t payload) {
  (void)payload;
  media_drop_target_filter_t *ctx = rig->filter_ctx;
  if (!ctx || !ctx->active)
    return true;
  if (ctx->match_group && hdr->group_id != ctx->target_gid)
    return true;
  if (hdr->object_id != ctx->target_oid)
    return true;
  if (ctx->max_drops != 0U && ctx->dropped >= ctx->max_drops)
    return true;
  ctx->dropped++;
  return false;
}

typedef struct {
  uint64_t seen_oids[16];
  uint64_t seen_budgets[16];
  uint64_t seen_send_ns[16];
  size_t count;
} media_stage_obs_t;

static inline bool
media_filter_observe_staged(media_sim_rig_t *rig,
                            const qlinq_wire_fec_header_t *hdr,
                            ptls_iovec_t payload) {
  (void)payload;
  media_stage_obs_t *obs = rig->filter_ctx;
  if (obs->count < 16U) {
    obs->seen_oids[obs->count] = hdr->object_id;
    obs->seen_budgets[obs->count] = hdr->remaining_budget_us;
    obs->seen_send_ns[obs->count] = hdr->send_time_ns;
    obs->count++;
  }
  return true;
}

#if QUICLY_HAVE_FLEXICAST
/* explicit 3-node flexicast / native-multicast simulation fixture */
typedef struct media_fc3_rig media_fc3_rig_t;
typedef struct {
  media_fc3_rig_t *rig;
  size_t idx;
} media_fc3_ep_ctx_t;

struct media_fc3_rig {
  sim_network_t net;
  sim_node_t nodes[3];
  fixture_endpoint_t ep[3];
  media_fc3_ep_ctx_t ep_ctx[3];
  transport_drive_host_t hosts[3];
  bool block_member_a;
  bool block_member_b;
  bool block_multicast;
  size_t delivered_a;
  uint64_t a_oids[16];
  size_t a_sizes[16];
  uint8_t a_tags[16];
  size_t delivered_b;
  uint64_t b_oids[16];
  size_t b_sizes[16];
  uint8_t b_tags[16];
};

static inline void media_on_fc3_event(void *user_data,
                                      const transport_event_t *ev) {
  media_fc3_ep_ctx_t *ctx = user_data;
  media_fc3_rig_t *rig = ctx->rig;
  fixture_endpoint_t *ep = &rig->ep[ctx->idx];
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (ctx->idx == 1U) {
      if (rig->delivered_a < 16U) {
        rig->a_oids[rig->delivered_a] = ev->object.object_id;
        rig->a_sizes[rig->delivered_a] = ev->object.size;
        rig->a_tags[rig->delivered_a] =
            (ev->object.data && ev->object.size > 0) ? ev->object.data[0] : 0U;
      }
      rig->delivered_a++;
    } else if (ctx->idx == 2U) {
      if (rig->delivered_b < 16U) {
        rig->b_oids[rig->delivered_b] = ev->object.object_id;
        rig->b_sizes[rig->delivered_b] = ev->object.size;
        rig->b_tags[rig->delivered_b] =
            (ev->object.data && ev->object.size > 0) ? ev->object.data[0] : 0U;
      }
      rig->delivered_b++;
    }
    return;
  }
  fixture_event(ep, ev);
}

static inline ssize_t
media_fc3_srv_send(void *context, const transport_drive_path_t *path,
                   const struct sockaddr *source,
                   const struct sockaddr *destination, socklen_t len,
                   uint32_t ifindex, uint8_t ecn, size_t gso,
                   const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  media_fc3_rig_t *rig = (media_fc3_rig_t *)((uint8_t *)node->network -
                                             offsetof(media_fc3_rig_t, net));
  if (destination && destination->sa_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)destination;
    uint32_t dst_ip = ntohl(sin->sin_addr.s_addr);
    if (IN_MULTICAST(dst_ip)) {
      if (rig->block_multicast)
        return 0;
      for (size_t m = 1; m <= 2; m++) {
        if (rig->nodes[m].path_count > 0) {
          (void)sim_send(context, path, (const struct sockaddr *)&path->local,
                         (const struct sockaddr *)&rig->nodes[m].paths[0].local,
                         sizeof(struct sockaddr_in), ifindex, ecn, gso,
                         datagrams, count);
        }
      }
      return (ssize_t)count;
    }
    if ((rig->block_member_a && dst_ip == 0x7f000002U) ||
        (rig->block_member_b && dst_ip == 0x7f000003U))
      return 0;
  }
  return sim_send(context, path, source, destination, len, ifindex, ecn, gso,
                  datagrams, count);
}

static inline uint32_t media_fc3_mcast_ifindex(int family, const void *addr) {
  (void)family;
  (void)addr;
  return 100U;
}

static inline int media_fc3_mcast_open(uint8_t version, uint16_t port) {
  (void)version;
  (void)port;
  return 77;
}

static inline int media_fc3_mcast_membership(transport_t *t, int fd,
                                             uint8_t version,
                                             const uint8_t *src,
                                             const uint8_t *grp, uint32_t ifidx,
                                             bool join) {
  (void)t;
  (void)fd;
  (void)version;
  (void)src;
  (void)grp;
  (void)ifidx;
  (void)join;
  return 0;
}

static inline void media_fc3_mcast_close(int fd) {
  (void)fd;
}

static const transport_flexicast_io_t media_fc3_sim_mcast_io = {
    .interface_index = media_fc3_mcast_ifindex,
    .open = media_fc3_mcast_open,
    .membership = media_fc3_mcast_membership,
    .close = media_fc3_mcast_close};

static inline media_fc3_rig_t *
media_fc3_create(uint16_t port, uint64_t delay_ns, bool native_multicast,
                 uint16_t mcast_port, bool zero_proactive_conf) {
  media_fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * MEDIA_MS;
  rig->net.delay_ns = delay_ns;
  rig->ep[0].server = true;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    rig->hosts[i] = sim_host(&rig->nodes[i], &rig->net);
    if (native_multicast)
      rig->hosts[i].flexicast_io = &media_fc3_sim_mcast_io;
  }
  rig->hosts[0].send = media_fc3_srv_send;

  for (size_t i = 0; i < 3; i++) {
    rig->ep_ctx[i] = (media_fc3_ep_ctx_t){.rig = rig, .idx = i};
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, port, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        media_on_fc3_event, &rig->ep_ctx[i]);
    cfg.drive_host = &rig->hosts[i];
    cfg.ep.group_delivery.enabled = true;
    if (native_multicast) {
      cfg.ep.group_delivery.interface_address = ips[i];
      if (i == 0) {
        cfg.ep.group_delivery.group_address = "232.42.42.99";
        cfg.ep.group_delivery.port = mcast_port;
      }
    }
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
    if (zero_proactive_conf) {
      qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                                   .proactive_confidence = 0};
      assert(transport_set_repair_policy(rig->ep[i].transport, &pol));
    }
  }

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, MEDIA_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);
  return rig;
}

static inline void media_fc3_subscribe_both(media_fc3_rig_t *rig,
                                            moq_track_id_t track) {
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));
  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * MEDIA_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);
}

static inline media_fc3_rig_t *
media_fc3_setup_track(uint16_t port, uint64_t delay_ns, bool native_multicast,
                      uint16_t mcast_port, bool zero_proactive_conf,
                      moq_track_type_t type, uint8_t flags, const char *name,
                      moq_track_id_t *out_track) {
  media_fc3_rig_t *rig = media_fc3_create(port, delay_ns, native_multicast,
                                          mcast_port, zero_proactive_conf);
  *out_track = transport_test_track(type, flags, name);
  media_fc3_subscribe_both(rig, *out_track);
  return rig;
}

static inline void media_fc3_destroy(media_fc3_rig_t *rig) {
  if (!rig)
    return;
  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
}
#endif

static inline void media_on_added_client(void *context,
                                         const transport_event_t *ev) {
  fixture_endpoint_t *ep = context;
  media_sim_rig_t *rig =
      (media_sim_rig_t *)((uint8_t *)ep - offsetof(media_sim_rig_t, ep[2]));
  if (ev->type == TRANSPORT_EVENT_OBJECT) {
    free(rig->client2_last_copy);
    rig->client2_last_copy = NULL;
    if (ev->object.size > 0U) {
      rig->client2_last_copy = malloc(ev->object.size);
      assert(rig->client2_last_copy != NULL);
      memcpy(rig->client2_last_copy, ev->object.data, ev->object.size);
    }
    rig->client2_last_size = ev->object.size;
    ep->objects++;
    return;
  }
  fixture_event(ep, ev);
}

static inline bool media_fec_is_parity(const qlinq_wire_fec_header_t *hdr) {
  return hdr != NULL &&
         ((hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
          ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0 &&
           hdr->data_symbols > 0 && hdr->symbol_index >= hdr->data_symbols));
}

static inline uint32_t media_read_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void media_inject_framed_symbol(
    transport_conn_t *conn, uint8_t alias, uint64_t group_id,
    uint64_t object_id, uint16_t sym_idx, uint16_t data_syms,
    uint16_t total_syms, uint16_t sym_size, bool open_block, bool eob,
    uint8_t kind, const uint8_t *rec, uint16_t rec_len) {
  uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + 512] = {0};
  assert(sym_size <= 512U);
  size_t hlen = 0;
  qlinq_wire_symbol_frame_t sf = {.kind = kind, .content_len = rec_len};
  assert(qlinq_wire_encode_symbol_frame(pkt + QLINQ_WIRE_FEC_HEADER_SIZE,
                                        sym_size, &sf, &hlen) == QLINQ_WIRE_OK);
  memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE + hlen, rec, rec_len);
  uint16_t wire_len = (uint16_t)(hlen + rec_len);
  qlinq_wire_fec_header_t hdr = {
      .alias = alias,
      .flags = (uint8_t)(QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                         (open_block ? QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK : 0U) |
                         (eob ? QLINQ_WIRE_FEC_FLAG_EOB : 0U)),
      .group_id = group_id,
      .object_id = object_id,
      .symbol_index = sym_idx,
      .total_symbols = open_block ? 0 : total_syms,
      .data_symbols = open_block ? 0 : data_syms,
      .symbol_size = sym_size,
      .original_size = open_block ? 0 : (uint32_t)(data_syms * sym_size),
      .wire_payload_size = wire_len};
  size_t tot = QLINQ_WIRE_FEC_HEADER_SIZE + wire_len;
  assert(qlinq_wire_encode_fec_header(pkt, tot, &hdr) == QLINQ_WIRE_OK);
  transport_protocol_receive_datagram(conn, ptls_iovec_init(pkt, tot), false);
}

static inline void media_fill_quic_queues(quicly_conn_t *quic,
                                          const uint8_t *pad_pkt,
                                          size_t pad_len,
                                          size_t leave_free_path0) {
  ptls_iovec_t iov = ptls_iovec_init(pad_pkt, pad_len);
  for (size_t qp = 0; qp < TRANSPORT_MAX_SEND_PATHS; qp++) {
    if (!quicly_is_path_available(quic, qp))
      continue;
    size_t pcap = quicly_get_max_datagram_frames_path(quic, qp);
    size_t keep = (qp == 0U) ? leave_free_path0 : 0U;
    while (quicly_get_num_datagram_frames_path(quic, qp) + keep < pcap)
      quicly_send_datagram_frames_path(quic, qp, &iov, 1);
  }
}

typedef struct {
  uint64_t target_gid, target_oid;
  media_saved_dgram_t held[32];
  size_t held_count;
  bool active, match_group, match_oid, parity_only;
} media_hold_dgrams_filter_t;

typedef struct {
  uint64_t seen_sym0_budget;
  size_t max_symbol_size_seen;
  uint16_t target_sym;
  bool drop_sym, drop_once, drop_parity;
  bool require_open_block, dropped;
} media_drop_sym_filter_t;

static inline bool media_filter_drop_sym(media_sim_rig_t *rig,
                                         const qlinq_wire_fec_header_t *hdr,
                                         ptls_iovec_t payload) {
  (void)payload;
  media_drop_sym_filter_t *ctx = rig->filter_ctx;
  if (hdr->symbol_size > ctx->max_symbol_size_seen)
    ctx->max_symbol_size_seen = hdr->symbol_size;
  bool is_parity = media_fec_is_parity(hdr);
  if (!is_parity && hdr->symbol_index == 0U)
    ctx->seen_sym0_budget = hdr->remaining_budget_us;
  if (ctx->drop_parity && is_parity)
    return false;
  if (ctx->drop_sym && !is_parity && (!ctx->drop_once || !ctx->dropped) &&
      (!ctx->require_open_block ||
       (hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0) &&
      hdr->symbol_index == ctx->target_sym) {
    ctx->dropped = true;
    return false;
  }
  return true;
}

static inline bool media_filter_hold_dgrams(media_sim_rig_t *rig,
                                            const qlinq_wire_fec_header_t *hdr,
                                            ptls_iovec_t payload) {
  media_hold_dgrams_filter_t *ctx = rig->filter_ctx;
  if (!ctx || !ctx->active || (ctx->parity_only && !media_fec_is_parity(hdr)) ||
      (ctx->match_group && hdr->group_id != ctx->target_gid) ||
      (ctx->match_oid && hdr->object_id != ctx->target_oid))
    return true;
  assert(ctx->held_count < 32U && payload.len <= MEDIA_MAX_PKT);
  memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
  ctx->held[ctx->held_count++].len = payload.len;
  return false;
}

static inline void media_replay_held_dgrams(transport_conn_t *conn,
                                            media_hold_dgrams_filter_t *ctx) {
  for (size_t i = 0; ctx && i < ctx->held_count; i++)
    transport_protocol_receive_datagram(
        conn, ptls_iovec_init(ctx->held[i].bytes, ctx->held[i].len), false);
  if (ctx)
    ctx->held_count = 0U;
}

static inline fixture_endpoint_t *
media_rig_add_client(media_sim_rig_t *rig, const char *bind_ip,
                     size_t max_udp_payload, const moq_track_id_t *step_track) {
  rig->hosts[2] = sim_host(&rig->nodes[2], &rig->net);
  transport_config_t cfg = transport_test_multipath_config(
      false, rig->port, bind_ip, NULL, "127.0.0.1", NULL, media_on_added_client,
      &rig->ep[2]);
  cfg.drive_host = &rig->hosts[2];
  cfg.ep.limits.max_udp_payload_bytes = max_udp_payload;
  cfg.ep.limits.max_fec_record_bytes = rig->max_fec_record_bytes;
  rig->nodes[2].transport = rig->ep[2].transport = transport_drive_create(&cfg);
  assert(rig->ep[2].transport);
  for (unsigned i = 0; i < 3000U && !rig->ep[2].authenticated; i++)
    media_rig_step_ms_track(rig, 1, step_track);
  assert(rig->ep[2].authenticated);
  return &rig->ep[2];
}

static inline void media_encode_fec_dgram(uint8_t *buf, size_t total_len,
                                          uint8_t alias, uint64_t gid,
                                          uint64_t oid, uint16_t sym_idx,
                                          uint16_t k, bool is_kf, uint8_t prio,
                                          uint64_t origin_ns,
                                          uint64_t budget_us) {
  assert(total_len >= QLINQ_WIRE_FEC_HEADER_SIZE);
  uint16_t pay_len = (uint16_t)(total_len - QLINQ_WIRE_FEC_HEADER_SIZE);
  memset(buf, 0x5a, total_len);
  qlinq_wire_fec_header_t h = {.alias = alias,
                               .flags = QLINQ_WIRE_FEC_FLAG_EOB,
                               .group_id = gid,
                               .object_id = oid,
                               .symbol_index = sym_idx,
                               .total_symbols = k,
                               .data_symbols = k,
                               .symbol_size = pay_len,
                               .original_size = pay_len,
                               .wire_payload_size = pay_len,
                               .is_keyframe = is_kf,
                               .priority = prio,
                               .send_time_ns = origin_ns,
                               .origin_time_ns = origin_ns,
                               .remaining_budget_us = budget_us};
  assert(qlinq_wire_encode_fec_header(buf, total_len, &h) == QLINQ_WIRE_OK);
}

static inline moq_object_t media_make_obj(moq_track_id_t track, uint64_t gid,
                                          uint64_t oid, const uint8_t *data,
                                          size_t size) {
  return media_make_obj_deadline(track, gid, oid, data, size,
                                 QLINQ_DEADLINE_INHERIT, 0);
}

static inline void media_pub(transport_t *tx, moq_track_id_t track,
                             uint64_t gid, uint64_t oid, const uint8_t *data,
                             size_t size) {
  media_pub_deadline(tx, track, gid, oid, data, size, QLINQ_DEADLINE_INHERIT,
                     0);
}

static inline qlinq_send_result_t
media_pub_ex(transport_t *tx, moq_track_id_t track, uint64_t gid, uint64_t oid,
             const uint8_t *data, size_t size) {
  return media_pub_ex_deadline(tx, track, gid, oid, data, size,
                               QLINQ_DEADLINE_INHERIT, 0);
}

#endif
