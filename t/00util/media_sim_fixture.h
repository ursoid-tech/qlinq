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

  uint16_t port;
  size_t max_fec_record_bytes;
  uint8_t *client2_last_copy;
  size_t client2_last_size;

  bool use_reorder;
  qlinq_reorder_t reorder_storage;
  uint64_t reorder_lost;

  size_t delivered_count;
  size_t delivered_sizes[MEDIA_MAX_RECORDS];
  uint8_t *delivered_copy[MEDIA_COPY_RECORDS];
  uint64_t delivered_oids[MEDIA_MAX_RECORDS];
  uint64_t delivered_gids[MEDIA_MAX_RECORDS];

  size_t lost_events;
  bool last_loss_terminal;
};

static inline void media_record_delivery(media_sim_rig_t *rig,
                                         uint64_t group_id, uint64_t object_id,
                                         const uint8_t *data, size_t size) {
  assert(rig->delivered_count < MEDIA_MAX_RECORDS);
  size_t idx = rig->delivered_count++;
  rig->delivered_gids[idx] = group_id;
  rig->delivered_oids[idx] = object_id;
  rig->delivered_sizes[idx] = size;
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
  const moq_track_id_t *trk = &ev->track_id;
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (rig->use_reorder) {
      assert(qlinq_reorder_receive(&rig->reorder_storage, ep->transport,
                                   ev->conn, trk, ev) == QLINQ_REORDER_OK);
    } else {
      media_record_delivery(rig, ev->object.group_id, ev->object.object_id,
                            ev->object.data, ev->object.size);
    }
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    rig->lost_events++;
    rig->last_loss_terminal = ev->loss_terminal;
    if (rig->use_reorder && ev->loss_terminal) {
      assert(qlinq_reorder_object_lost(&rig->reorder_storage, ep->transport,
                                       ev->conn, trk, ev));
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

static inline void media_rig_step_ms_track(media_sim_rig_t *rig, unsigned ms,
                                           const moq_track_id_t *trk) {
  for (unsigned i = 0; i < ms; i++) {
    sim_advance(&rig->net, MEDIA_MS);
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

static inline media_sim_rig_t *media_rig_create_path(
    uint16_t port, size_t max_udp_payload, size_t max_assemblers, bool ordered,
    bool checkpoint_recovery, uint64_t delay_ns, uint32_t initial_cwnd_packets,
    const qlinq_scheduler_ops_t *sender_ops, void *scheduler_user_data) {
  media_sim_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * MEDIA_MS;
  rig->net.delay_ns = delay_ns;
  rig->port = port;
  rig->max_fec_record_bytes = 65535U;
  rig->ep[0].server = true;

  rig->hosts[0] = sim_host(&rig->nodes[0], &rig->net);
  rig->hosts[1] = sim_host(&rig->nodes[1], &rig->net);
  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, port, i == 0 ? "127.0.0.1" : "127.0.0.2", NULL,
        i == 0 ? NULL : "127.0.0.1", NULL, media_on_rig_event, &rig->ep[i]);
    cfg.ep.initial_cwnd_packets = initial_cwnd_packets;
    if (i == 0) {
      cfg.ep.scheduler_ops = sender_ops;
      cfg.ep.scheduler_user_data = scheduler_user_data;
    }
    cfg.drive_host = &rig->hosts[i];
    cfg.ep.limits.max_udp_payload_bytes =
        max_udp_payload ? max_udp_payload : 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    if (i == 1 && max_assemblers != 0)
      cfg.ep.limits.max_active_receive_objects_per_peer = max_assemblers;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  rig->rx_hook.cb.cb = media_on_intercept_datagram;
  rig->rx_hook.rig = rig;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook.cb;

  if (ordered) {
    rig->use_reorder = true;
    assert(qlinq_reorder_init(&rig->reorder_storage, 256U, 8U * 1024U * 1024U,
                              checkpoint_recovery, !checkpoint_recovery, true,
                              media_on_reorder_emit, rig, &rig->reorder_lost));
  }

  for (unsigned i = 0; i < 3000U && !rig->ep[1].authenticated; i++)
    media_rig_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  media_rig_step_ms(rig, 50U);
  return rig;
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
  if (expected_len > 0U)
    assert(memcmp(rig->delivered_copy[idx], expected, expected_len) == 0);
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

static inline moq_object_t media_make_obj(moq_track_id_t track, uint64_t gid,
                                          uint64_t oid, const uint8_t *data,
                                          size_t size) {
  return (moq_object_t){.track_id = track,
                        .group_id = gid,
                        .object_id = oid,
                        .data = data,
                        .size = size};
}

static inline void media_pub(transport_t *tx, moq_track_id_t track,
                             uint64_t gid, uint64_t oid, const uint8_t *data,
                             size_t size) {
  moq_object_t obj = media_make_obj(track, gid, oid, data, size);
  assert(transport_publish(tx, &obj));
}

static inline qlinq_send_result_t
media_pub_ex(transport_t *tx, moq_track_id_t track, uint64_t gid, uint64_t oid,
             const uint8_t *data, size_t size) {
  moq_object_t obj = media_make_obj(track, gid, oid, data, size);
  return transport_publish_ex(tx, &obj);
}

static inline void media_on_added_client(void *context,
                                         const transport_event_t *ev) {
  fixture_endpoint_t *ep = context;
  media_sim_rig_t *rig =
      (media_sim_rig_t *)((uint8_t *)ep - offsetof(media_sim_rig_t, ep[2]));
  if (ev->type == TRANSPORT_EVENT_OBJECT) {
    free(rig->client2_last_copy);
    rig->client2_last_copy = malloc(ev->object.size);
    assert(rig->client2_last_copy != NULL);
    memcpy(rig->client2_last_copy, ev->object.data, ev->object.size);
    rig->client2_last_size = ev->object.size;
    ep->objects++;
    return;
  }
  fixture_event(ep, ev);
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

/* shared packet-filter contexts */
typedef struct {
  uint16_t target_sym;
  bool drop_sym, drop_once, drop_parity;
  bool require_open_block, dropped;
} media_drop_sym_filter_t;

static inline bool media_filter_drop_sym(media_sim_rig_t *rig,
                                         const qlinq_wire_fec_header_t *hdr,
                                         ptls_iovec_t payload) {
  (void)payload;
  media_drop_sym_filter_t *ctx = rig->filter_ctx;
  bool is_parity = media_fec_is_parity(hdr);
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

typedef struct {
  uint64_t target_gid, target_oid;
  unsigned max_drops, dropped;
  bool active, match_group;
} media_drop_target_filter_t;

static inline bool media_filter_drop_target(media_sim_rig_t *rig,
                                            const qlinq_wire_fec_header_t *hdr,
                                            ptls_iovec_t payload) {
  (void)payload;
  media_drop_target_filter_t *ctx = rig->filter_ctx;
  if (!ctx || !ctx->active ||
      (ctx->match_group && hdr->group_id != ctx->target_gid) ||
      hdr->object_id != ctx->target_oid ||
      (ctx->max_drops != 0U && ctx->dropped >= ctx->max_drops))
    return true;
  ctx->dropped++;
  return false;
}

typedef struct {
  uint64_t target_gid, target_oid;
  media_saved_dgram_t held[32];
  size_t held_count;
  bool active, match_group, match_oid, parity_only;
} media_hold_dgrams_filter_t;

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

#endif
