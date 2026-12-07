/* phase 2 gate tests: early systematic delivery, MTU fragmentation, & dedup */
#include "qlinq_fixture.h"
#include "qlinq_reorder.h"
#include "transport_fixture.h"
#include "transport_internal.h"
#include "transport_publish.h"
#include "transport_recovery.h"
#include "transport_sim_host.h"
#include "transport_wire.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P2_MS 1000000ULL
#define P2_MAX_RECORDS 1024U
#define P2_MAX_PKT 2048U

typedef struct p2_capture p2_capture_t;
typedef struct p2_rig p2_rig_t;

typedef bool (*p2_filter_fn)(p2_rig_t *rig, const qlinq_wire_fec_header_t *hdr,
                             ptls_iovec_t payload);

struct p2_capture {
  quicly_receive_datagram_frame_t cb;
  p2_rig_t *rig;
};

typedef struct {
  uint8_t bytes[P2_MAX_PKT];
  size_t len;
} p2_saved_dgram_t;

struct p2_rig {
  sim_network_t net;
  sim_node_t nodes[2];
  fixture_endpoint_t ep[2];
  p2_capture_t rx_hook;
  quicly_receive_datagram_frame_t *orig_rx_cb;
  p2_filter_fn filter;
  void *filter_ctx;

  bool use_reorder;
  qlinq_reorder_t reorder;
  uint64_t reorder_lost;

  size_t delivered_count;
  size_t delivered_sizes[P2_MAX_RECORDS];
  uint8_t *delivered_copy[P2_MAX_RECORDS];
  uint64_t delivered_oids[P2_MAX_RECORDS];
  uint64_t delivered_gids[P2_MAX_RECORDS];

  size_t lost_events;
  bool last_loss_terminal;
};

static void record_delivery(p2_rig_t *rig, uint64_t group_id,
                            uint64_t object_id, const uint8_t *data,
                            size_t size) {
  assert(rig->delivered_count < P2_MAX_RECORDS);
  size_t idx = rig->delivered_count++;
  rig->delivered_gids[idx] = group_id;
  rig->delivered_oids[idx] = object_id;
  rig->delivered_sizes[idx] = size;
  rig->delivered_copy[idx] = malloc(size ? size : 1U);
  assert(rig->delivered_copy[idx] != NULL);
  if (size > 0)
    memcpy(rig->delivered_copy[idx], data, size);
}

static bool on_reordered_emit(void *ctx, uint64_t group_id, uint64_t object_id,
                              const uint8_t *data, size_t size, bool keyframe,
                              uint8_t priority) {
  (void)keyframe;
  (void)priority;
  record_delivery(ctx, group_id, object_id, data, size);
  return true;
}

static void on_rig_event(void *user_data, const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  p2_rig_t *rig =
      (p2_rig_t *)((uint8_t *)ep - (ep->server ? offsetof(p2_rig_t, ep[0])
                                               : offsetof(p2_rig_t, ep[1])));
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (rig->use_reorder) {
      qlinq_reorder_result_t rc = qlinq_reorder_receive(
          &rig->reorder, rig->ep[1].transport, ev->conn, &ev->track_id, ev);
      assert(rc == QLINQ_REORDER_OK);
    } else {
      record_delivery(rig, ev->object.group_id, ev->object.object_id,
                      ev->object.data, ev->object.size);
    }
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    rig->lost_events++;
    rig->last_loss_terminal = ev->loss_terminal;
    if (rig->use_reorder && ev->loss_terminal) {
      assert(qlinq_reorder_object_lost(&rig->reorder, rig->ep[1].transport,
                                       ev->conn, &ev->track_id, ev));
    }
    return;
  }
  fixture_event(ep, ev);
}

static void on_intercept_datagram(quicly_receive_datagram_frame_t *self,
                                  quicly_conn_t *quic, ptls_iovec_t payload) {
  p2_capture_t *cap = (p2_capture_t *)self;
  p2_rig_t *rig = cap->rig;
  qlinq_wire_fec_header_t hdr;
  if (rig->filter && qlinq_wire_decode_fec_header(payload.base, payload.len,
                                                  &hdr) == QLINQ_WIRE_OK) {
    if (!rig->filter(rig, &hdr, payload))
      return;
  }
  rig->orig_rx_cb->cb(rig->orig_rx_cb, quic, payload);
}

static void rig_step_ms(p2_rig_t *rig, unsigned ms, const moq_track_id_t *trk) {
  for (unsigned i = 0; i < ms; i++) {
    sim_advance(&rig->net, P2_MS);
    if (rig->use_reorder && trk && rig->ep[1].conn) {
      int64_t now_ms = transport_now_ms(rig->ep[1].transport);
      assert(
          qlinq_reorder_advance_fixedrate(&rig->reorder, rig->ep[1].transport,
                                          rig->ep[1].conn, trk, now_ms, false));
    }
  }
}

static p2_rig_t *rig_create(uint16_t port, size_t max_udp_payload,
                            size_t max_assemblers, bool ordered,
                            bool checkpoint_recovery) {
  p2_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P2_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[2] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net)};
  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, port, i == 0 ? "127.0.0.1" : "127.0.0.2", NULL,
        i == 0 ? NULL : "127.0.0.1", NULL, on_rig_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    if (max_udp_payload != 0)
      cfg.ep.limits.max_udp_payload_bytes = max_udp_payload;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    if (i == 1 && max_assemblers != 0)
      cfg.ep.limits.max_active_receive_objects_per_peer = max_assemblers;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  rig->rx_hook.cb.cb = on_intercept_datagram;
  rig->rx_hook.rig = rig;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook.cb;

  if (ordered) {
    rig->use_reorder = true;
    assert(qlinq_reorder_init(&rig->reorder, 256U, 8U * 1024U * 1024U,
                              checkpoint_recovery, !checkpoint_recovery, true,
                              on_reordered_emit, rig, &rig->reorder_lost));
  }

  for (unsigned i = 0; i < 1000 && !rig->ep[1].authenticated; i++)
    rig_step_ms(rig, 1, NULL);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  rig_step_ms(rig, 50, NULL);
  return rig;
}

static void rig_subscribe(p2_rig_t *rig, moq_track_id_t track) {
  size_t before = rig->ep[0].subscriptions;
  assert(transport_subscribe(rig->ep[1].transport, track));
  for (unsigned i = 0; i < 500 && rig->ep[0].subscriptions <= before; i++)
    rig_step_ms(rig, 1, &track);
  assert(rig->ep[0].subscriptions == before + 1U);
  rig_step_ms(rig, 20, &track);
}

static void rig_clear_deliveries(p2_rig_t *rig) {
  for (size_t i = 0; i < rig->delivered_count; i++) {
    free(rig->delivered_copy[i]);
    rig->delivered_copy[i] = NULL;
  }
  rig->delivered_count = 0;
}

static void rig_destroy(p2_rig_t *rig) {
  if (!rig)
    return;
  rig_clear_deliveries(rig);
  if (rig->use_reorder)
    qlinq_reorder_destroy(&rig->reorder);
  transport_destroy(rig->ep[1].transport);
  transport_destroy(rig->ep[0].transport);
  free(rig);
}

static void fill_pattern(uint8_t *buf, size_t len, uint32_t id) {
  assert(len >= 4U);
  buf[0] = (uint8_t)(id >> 24);
  buf[1] = (uint8_t)(id >> 16);
  buf[2] = (uint8_t)(id >> 8);
  buf[3] = (uint8_t)id;
  for (size_t i = 4; i < len; i++)
    buf[i] = (uint8_t)((i * 31U + id * 17U) & 0xffU);
}

/* 1. early systematic delivery, MULTI_RECORD coalescing, & stream ordering */
typedef struct {
  uint16_t drop_sym;
  bool hold_parity;
  p2_saved_dgram_t held_parity[8];
  size_t held_parity_count;
  size_t seen_systematic_wire_lens[8];
  size_t seen_systematic_count;
} early_filter_t;

static bool filter_early_block(p2_rig_t *rig, const qlinq_wire_fec_header_t *h,
                               ptls_iovec_t payload) {
  early_filter_t *ctx = rig->filter_ctx;
  bool is_parity = (h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
                   (!(h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) &&
                    h->symbol_index >= h->data_symbols);
  if (!is_parity && ctx->seen_systematic_count < 8U) {
    ctx->seen_systematic_wire_lens[ctx->seen_systematic_count++] =
        payload.len - QLINQ_WIRE_FEC_HEADER_SIZE;
  }
  if (!is_parity && h->symbol_index == ctx->drop_sym)
    return false;
  if (is_parity && ctx->hold_parity) {
    if (ctx->held_parity_count < 8U && payload.len <= P2_MAX_PKT) {
      memcpy(ctx->held_parity[ctx->held_parity_count].bytes, payload.base,
             payload.len);
      ctx->held_parity[ctx->held_parity_count].len = payload.len;
      ctx->held_parity_count++;
    }
    return false;
  }
  return true;
}

static void test_early_systematic_and_ordering(void) {
  /* 1a. unordered: drop symbol 0 of K=3 block; symbols 1 & 2 deliver early */
  {
    p2_rig_t *rig = rig_create(19601, 1472, 0, false, false);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p2-unordered"};
    rig_subscribe(rig, track);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.20f));

    early_filter_t fctx = {.drop_sym = 0, .hold_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t recs[3][500];
    for (uint32_t r = 0; r < 3; r++) {
      fill_pattern(recs[r], sizeof(recs[r]), r);
      moq_object_t obj = {.track_id = track,
                          .group_id = 1,
                          .object_id = r,
                          .data = recs[r],
                          .size = sizeof(recs[r])};
      qlinq_send_result_t sr = transport_publish_ex(rig->ep[0].transport, &obj);
      assert(sr == QLINQ_SEND_BUFFERED || sr == QLINQ_SEND_SENT);
      /* step < 1 ms or 1 ms so each record seals its own OPEN_BLOCK symbol */
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }
    assert(transport_publish_flush(rig->ep[0].transport));
    rig_step_ms(rig, 3, &track);

    /* before parity is released, records 1 & 2 already delivered early */
    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rig->delivered_count == 2U);
    assert(rx_st.ep.early_records_delivered == 2U);
    assert(rx_st.ep.fec_objects_recovered == 0U);
    assert(memcmp(rig->delivered_copy[0], recs[1], sizeof(recs[1])) == 0);
    assert(memcmp(rig->delivered_copy[1], recs[2], sizeof(recs[2])) == 0);
    /* verify unpadded wire payload: 3 B symbol frame + 500 B record = 503 B */
    assert(fctx.seen_systematic_count >= 2U &&
           fctx.seen_systematic_wire_lens[0] == 503U);
    assert(fctx.held_parity_count >= 1U);

    /* release 1 parity symbol -> decodes ONLY missing record 0, 0 duplicates */
    rig->filter = NULL;
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(fctx.held_parity[0].bytes, fctx.held_parity[0].len),
        false);
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rig->delivered_count == 3U);
    assert(rx_st.ep.fec_objects_recovered == 1U);
    assert(rx_st.ep.fec_objects_decoded == 1U);
    assert(memcmp(rig->delivered_copy[2], recs[0], sizeof(recs[0])) == 0);
    rig_destroy(rig);
  }

  /* 1b. ordered == true: symbol 0 emits immediately while block is open,
   * symbol 2 buffers behind missing symbol 1 until parity completes (0,1,2) */
  {
    p2_rig_t *rig = rig_create(19602, 1472, 0, true, false);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p2-ordered"};
    rig_subscribe(rig, track);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.20f));

    early_filter_t fctx = {.drop_sym = 1, .hold_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t recs[3][480];
    for (uint32_t r = 0; r < 3; r++) {
      fill_pattern(recs[r], sizeof(recs[r]), 10U + r);
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .object_id = r,
                          .data = recs[r],
                          .size = sizeof(recs[r])};
      assert(transport_publish(rig->ep[0].transport, &obj));
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }
    assert(transport_publish_flush(rig->ep[0].transport));
    rig_step_ms(rig, 3, &track);

    /* record 0 emitted immediately; record 2 buffered behind missing sym 1 */
    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.early_records_delivered == 2U);
    assert(rig->delivered_count == 1U);
    assert(memcmp(rig->delivered_copy[0], recs[0], sizeof(recs[0])) == 0);
    assert(qlinq_reorder_has_pending(&rig->reorder));

    /* inject parity -> recovers record 1, then drains buffered record 2 */
    assert(fctx.held_parity_count >= 1U);
    rig->filter = NULL;
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(fctx.held_parity[0].bytes, fctx.held_parity[0].len),
        false);
    assert(rig->delivered_count == 3U);
    assert(!qlinq_reorder_has_pending(&rig->reorder));
    assert(memcmp(rig->delivered_copy[1], recs[1], sizeof(recs[1])) == 0);
    assert(memcmp(rig->delivered_copy[2], recs[2], sizeof(recs[2])) == 0);

    /* 1c. same-turn MULTI_RECORD coalescing unpacks 3 whole records cleanly */
    rig_clear_deliveries(rig);
    memset(&fctx, 0, sizeof(fctx));
    fctx.drop_sym = UINT16_MAX;
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t tiny0[100], tiny1[120], tiny2[140];
    fill_pattern(tiny0, sizeof(tiny0), 100U);
    fill_pattern(tiny1, sizeof(tiny1), 101U);
    fill_pattern(tiny2, sizeof(tiny2), 102U);
    const uint8_t *ptrs[3] = {tiny0, tiny1, tiny2};
    const size_t lens[3] = {sizeof(tiny0), sizeof(tiny1), sizeof(tiny2)};
    for (size_t r = 0; r < 3; r++) {
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .object_id = 20U + r,
                          .data = ptrs[r],
                          .size = lens[r]};
      assert(transport_publish(rig->ep[0].transport, &obj));
    }
    rig_step_ms(rig, 5, &track);
    /* 3 B frame + (2+100) + (2+120) + (2+140) = 369 B single wire symbol */
    assert(fctx.seen_systematic_count == 1U &&
           fctx.seen_systematic_wire_lens[0] == 369U);
    assert(rig->delivered_count == 3U);
    for (size_t r = 0; r < 3; r++) {
      assert(rig->delivered_sizes[r] == lens[r] &&
             memcmp(rig->delivered_copy[r], ptrs[r], lens[r]) == 0);
    }
    rig_destroy(rig);
  }
}

/* 2. lost last source symbol + lost ALL parity before idle (M >= 1 & M == 0) */
typedef struct {
  uint16_t last_source_sym;
  bool dropped_once;
} idle_tail_filter_t;

static bool filter_drop_last_and_all_parity(p2_rig_t *rig,
                                            const qlinq_wire_fec_header_t *h,
                                            ptls_iovec_t payload) {
  (void)payload;
  idle_tail_filter_t *ctx = rig->filter_ctx;
  bool is_parity = (h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
                   (!(h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) &&
                    h->symbol_index >= h->data_symbols);
  if (is_parity)
    return false;
  if (h->symbol_index == ctx->last_source_sym && !ctx->dropped_once) {
    ctx->dropped_once = true;
    return false;
  }
  return true;
}

static void test_lost_last_source_and_all_parity_idle_tail(void) {
  /* test both M >= 1 (fixedrate + reactive) and M == 0 (rateless) */
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    p2_rig_t *rig =
        rig_create((uint16_t)(19610 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-tail-m0" : "p2-tail-m1");
    if (!rateless) {
      qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                                   .reactive_repair = true};
      assert(transport_set_track_repair_policy(rig->ep[0].transport, &track,
                                               &pol));
      assert(transport_set_track_repair_policy(rig->ep[1].transport, &track,
                                               &pol));
      assert(transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0,
                                       0.25f));
    }
    rig_subscribe(rig, track);

    idle_tail_filter_t fctx = {.last_source_sym = 2, .dropped_once = false};
    rig->filter_ctx = &fctx;
    rig->filter = filter_drop_last_and_all_parity;

    uint8_t recs[3][400];
    for (uint32_t r = 0; r < 3; r++) {
      fill_pattern(recs[r], sizeof(recs[r]), 200U + r);
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .object_id = r,
                          .data = recs[r],
                          .size = sizeof(recs[r])};
      assert(transport_publish(rig->ep[0].transport, &obj));
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }

    /* do NOT call finish_track or publish a 2nd block: pure idle tail!
     * timer closes block, emits BLOCK_FRONTIER(final_k=3), receiver NACKs
     * missing symbol 2 (for M==0 rateless parity is allowed once repair runs)
     */
    rig_step_ms(rig, 15, &track);
    assert(fctx.dropped_once);
    /* records 0 and 1 already delivered early; now let reactive repair arrive
     */
    assert(rig->delivered_count >= 2U);
    rig->filter = NULL;
    rig_step_ms(rig, 150, &track);

    assert(rig->delivered_count == 3U);
    for (size_t r = 0; r < 3; r++) {
      assert(rig->delivered_sizes[r] == sizeof(recs[r]) &&
             memcmp(rig->delivered_copy[r], recs[r], sizeof(recs[r])) == 0);
    }
    rig_destroy(rig);
  }
}

/* 3. 1,380 B record over ~1,348 B symbol path in fixedrate mode with lost
 * FRAG_START and lost trailing-zero FRAG_END (proactive parity only!) */
typedef struct {
  uint16_t drop_sym;
  size_t max_symbol_size_seen;
} frag_filter_t;

static bool filter_drop_one_frag(p2_rig_t *rig,
                                 const qlinq_wire_fec_header_t *h,
                                 ptls_iovec_t payload) {
  (void)payload;
  frag_filter_t *ctx = rig->filter_ctx;
  if (h->symbol_size > ctx->max_symbol_size_seen)
    ctx->max_symbol_size_seen = h->symbol_size;
  bool is_parity = (h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0;
  if (!is_parity && h->symbol_index == ctx->drop_sym)
    return false;
  return true;
}

static void test_fixedrate_mtu_fragmentation_and_length_recovery(void) {
  /* max_udp_payload_bytes = 1426 -> QUIC datagram payload ~1396 -> symbol ~1348
   */
  p2_rig_t *rig = rig_create(19620, 1426, 0, false, false);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p2-frag-1380"};
  rig_subscribe(rig, track);
  size_t sym_cap = transport_get_datagram_symbol_size(rig->ep[0].transport);
  assert(sym_cap >= 1100U && sym_cap < 1380U);
  /* proactive parity M >= 1, reactive_repair disabled by default */
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.25f));

  uint8_t pkt_a[1380], pkt_b[1380];
  fill_pattern(pkt_a, sizeof(pkt_a), 301U);
  fill_pattern(pkt_b, sizeof(pkt_b), 302U);
  /* trailing 32 zero bytes verify RFC 5109 length_recovery preserves 0x00s */
  memset(pkt_a + sizeof(pkt_a) - 32U, 0, 32U);
  memset(pkt_b + sizeof(pkt_b) - 32U, 0, 32U);

  /* block 0: drop FRAG_START (symbol 0) */
  frag_filter_t fctx = {.drop_sym = 0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_one_frag;
  moq_object_t obj_a = {.track_id = track,
                        .group_id = 1,
                        .object_id = 0,
                        .data = pkt_a,
                        .size = sizeof(pkt_a)};
  assert(transport_publish(rig->ep[0].transport, &obj_a));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 15, &track);

  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(pkt_a));
  assert(memcmp(rig->delivered_copy[0], pkt_a, sizeof(pkt_a)) == 0);

  /* block 1: drop FRAG_END (symbol 1, containing the trailing 0x00 bytes!) */
  fctx.drop_sym = 1;
  moq_object_t obj_b = {.track_id = track,
                        .group_id = 1,
                        .object_id = 1,
                        .data = pkt_b,
                        .size = sizeof(pkt_b)};
  assert(transport_publish(rig->ep[0].transport, &obj_b));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 15, &track);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[1] == sizeof(pkt_b));
  assert(memcmp(rig->delivered_copy[1], pkt_b, sizeof(pkt_b)) == 0);
  assert(rx_st.ep.fec_objects_decoded == 2U);
  assert(rx_st.ep.malformed_datagrams == 0U);
  rig_destroy(rig);
}

/* 4. reordered frame sub-blocks & duplicate sub-block suppression */
typedef struct {
  p2_saved_dgram_t by_oid[3][16];
  size_t counts[3];
} subblock_capture_t;

static bool filter_capture_subblocks(p2_rig_t *rig,
                                     const qlinq_wire_fec_header_t *h,
                                     ptls_iovec_t payload) {
  subblock_capture_t *cap = rig->filter_ctx;
  assert(h->object_id >= 55U && h->object_id < 58U);
  size_t sb = (size_t)(h->object_id - 55U);
  assert(cap->counts[sb] < 16U);
  size_t idx = cap->counts[sb]++;
  memcpy(cap->by_oid[sb][idx].bytes, payload.base, payload.len);
  cap->by_oid[sb][idx].len = payload.len;
  return false;
}

static void replay_subblock(p2_rig_t *rig, const subblock_capture_t *cap,
                            size_t oid) {
  for (size_t i = 0; i < cap->counts[oid]; i++) {
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(cap->by_oid[oid][i].bytes, cap->by_oid[oid][i].len),
        false);
  }
}

static void test_reordered_subblocks(void) {
  p2_rig_t *rig = rig_create(19630, 1472, 0, false, false);
  rig->ep[0].transport->subblock_max_source_symbols = 4U;
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p2-subblock-video"};
  rig_subscribe(rig, track);

  subblock_capture_t cap = {0};
  rig->filter_ctx = &cap;
  rig->filter = filter_capture_subblocks;

  /* 12,000 B across ~1,380 B symbols = 9 source symbols -> 3 sub-blocks (4,4,1)
   */
  uint8_t frame[12000];
  fill_pattern(frame, sizeof(frame), 4242U);
  moq_object_t obj = {.track_id = track,
                      .group_id = 7,
                      .object_id = 55,
                      .data = frame,
                      .size = sizeof(frame),
                      .is_keyframe = true};
  assert(transport_publish_ex(rig->ep[0].transport, &obj) == QLINQ_SEND_SENT);
  rig_step_ms(rig, 10, &track);
  assert(cap.counts[0] >= 3U && cap.counts[1] >= 3U && cap.counts[2] >= 1U);
  assert(rig->delivered_count == 0U);

  rig->filter = NULL;
  /* deliver out of order: sub-block 2, then 0, then duplicate 2, then 1, then
   * dup 0 */
  replay_subblock(rig, &cap, 2);
  assert(rig->delivered_count == 0U);
  replay_subblock(rig, &cap, 0);
  assert(rig->delivered_count == 0U);
  replay_subblock(rig, &cap, 2);
  assert(rig->delivered_count == 0U);
  replay_subblock(rig, &cap, 1);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_gids[0] == 7U && rig->delivered_oids[0] == 55U);
  assert(rig->delivered_sizes[0] == sizeof(frame));
  assert(memcmp(rig->delivered_copy[0], frame, sizeof(frame)) == 0);

  /* post-completion duplicate sub-block must also be suppressed */
  replay_subblock(rig, &cap, 0);
  assert(rig->delivered_count == 1U);
  transport_stats_t st;
  assert(transport_get_stats(rig->ep[1].transport, &st));
  assert(st.fec_duplicate_objects_suppressed >= 2U);
  assert(st.ep.malformed_datagrams == 0U);
  rig_destroy(rig);
}

/* helper to encode and inject a single symbol-framed datagram */
static void inject_framed_symbol(transport_conn_t *conn, uint8_t alias,
                                 uint64_t group_id, uint64_t object_id,
                                 uint16_t sym_idx, uint16_t data_syms,
                                 uint16_t total_syms, uint16_t sym_size,
                                 bool open_block, bool eob, uint8_t kind,
                                 const uint8_t *rec, uint16_t rec_len) {
  uint8_t row[512] = {0};
  assert(sym_size <= sizeof(row));
  qlinq_wire_symbol_frame_t sf = {.kind = kind, .content_len = rec_len};
  size_t hlen = 0;
  assert(qlinq_wire_encode_symbol_frame(row, sym_size, &sf, &hlen) ==
         QLINQ_WIRE_OK);
  memcpy(row + hlen, rec, rec_len);
  uint16_t wire_len = (uint16_t)(hlen + rec_len);

  uint8_t flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED;
  if (open_block)
    flags |= QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK;
  if (eob)
    flags |= QLINQ_WIRE_FEC_FLAG_EOB;

  uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + sizeof(row)];
  qlinq_wire_fec_header_t hdr = {
      .alias = alias,
      .flags = flags,
      .group_id = group_id,
      .object_id = object_id,
      .symbol_index = sym_idx,
      .total_symbols = open_block ? 0 : total_syms,
      .data_symbols = open_block ? 0 : data_syms,
      .symbol_size = sym_size,
      .original_size = open_block ? 0 : (uint32_t)(data_syms * sym_size),
      .wire_payload_size = wire_len};
  assert(qlinq_wire_encode_fec_header(pkt,
                                      QLINQ_WIRE_FEC_HEADER_SIZE + wire_len,
                                      &hdr) == QLINQ_WIRE_OK);
  memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE, row, wire_len);
  transport_protocol_receive_datagram(
      conn, ptls_iovec_init(pkt, QLINQ_WIRE_FEC_HEADER_SIZE + wire_len), false);
}

/* 5. forced assembler eviction after partial early delivery (fixedrate &
 * rateless) */
static void test_forced_assembler_eviction(void) {
  /* 5a. fixedrate: eviction is terminal; late resends produce 0 duplicates */
  {
    p2_rig_t *rig = rig_create(19640, 1472, 2U, false, false);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p2-evict-fixed"};
    rig_subscribe(rig, track);
    uint8_t alias = 0;
    assert(transport_subscriptions_find_alias(
               &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

    const uint8_t r0[] = "fixed-early-0";
    const uint8_t r1[] = "fixed-late-1";
    const uint8_t dummy[] = "evictor";
    /* object 0: symbol 0 arrives early, symbol 1 missing */
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 0, 0, 64, true, false,
                         QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    assert(rig->delivered_count == 1U &&
           memcmp(rig->delivered_copy[0], r0, sizeof(r0)) == 0);

    /* force LRU eviction of object 0 using incomplete objects 1 and 2 */
    rig_step_ms(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 1, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    rig_step_ms(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 2, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    assert(rig->lost_events == 1U && rig->last_loss_terminal);

    /* wrap completed_objects[256] so terminal dedup horizon alone guards (1,0)
     */
    for (uint64_t oid = 3; oid < 270; oid++) {
      inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 0, 1, 1, 64, false,
                           true, QLINQ_WIRE_SYM_WHOLE, dummy,
                           (uint16_t)sizeof(dummy));
    }
    size_t count_before = rig->delivered_count;
    transport_stats_t st_before, st_after;
    assert(transport_get_stats(rig->ep[1].transport, &st_before));

    /* late arrival of BOTH symbols of evicted object (1,0) must be dropped */
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64, false,
                         false, QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_WHOLE, r1, (uint16_t)sizeof(r1));
    assert(rig->delivered_count == count_before);
    assert(transport_get_stats(rig->ep[1].transport, &st_after));
    assert(st_after.fec_duplicate_objects_suppressed >=
           st_before.fec_duplicate_objects_suppressed + 2U);
    rig_destroy(rig);
  }

  /* 5b. rateless: non-terminal eviction preserves partial_delivery mask so
   * whole-object repair emits ONLY symbol 1 and NEVER re-emits symbol 0 */
  {
    p2_rig_t *rig = rig_create(19641, 1472, 2U, false, true);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p2-evict-rateless"};
    rig_subscribe(rig, track);
    uint8_t alias = 0;
    assert(transport_subscriptions_find_alias(
               &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

    const uint8_t r0[] = "rateless-early-0";
    const uint8_t r1[] = "rateless-repaired-1";
    const uint8_t dummy[] = "evictor";
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 0, 0, 64, true, false,
                         QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    assert(rig->delivered_count == 1U &&
           memcmp(rig->delivered_copy[0], r0, sizeof(r0)) == 0);

    /* force non-terminal LRU eviction of (1, 0) */
    rig_step_ms(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 1, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    rig_step_ms(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 2, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    assert(rig->lost_events == 1U && !rig->last_loss_terminal);

    /* whole-object repair delivers both symbols 0 and 1 of (1, 0):
     * symbol 0 MUST be suppressed, symbol 1 MUST deliver once! */
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64, false,
                         false, QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    assert(rig->delivered_count == 1U);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_WHOLE, r1, (uint16_t)sizeof(r1));
    assert(rig->delivered_count == 2U);
    assert(rig->delivered_sizes[1] == sizeof(r1) &&
           memcmp(rig->delivered_copy[1], r1, sizeof(r1)) == 0);
    rig_destroy(rig);
  }
}

/* 6. group rollover + completed_objects ring wrap + G=2 active group horizon */
static void test_group_rollover_and_ring_wrap(void) {
  p2_rig_t *rig = rig_create(19650, 1472, 0, false, false);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p2-group-rollover"};
  rig_subscribe(rig, track);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

  const uint8_t g0_rec[] = "group0-obj0";
  const uint8_t g1_rec0[] = "group1-obj0";
  const uint8_t g1_tail[] = "group1-inflight-tail";
  const uint8_t g2_rec0[] = "group2-obj0";
  const uint8_t filler[] = "ring-wrap";

  /* deliver (group 0, object 0) */
  inject_framed_symbol(rig->ep[1].conn, alias, 0, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g0_rec, (uint16_t)sizeof(g0_rec));
  assert(rig->delivered_count == 1U);

  /* roll over to (group 1, object 0): must open cleanly and deliver once */
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g1_rec0,
                       (uint16_t)sizeof(g1_rec0));
  assert(rig->delivered_count == 2U && rig->delivered_gids[1] == 1U &&
         rig->delivered_oids[1] == 0U &&
         memcmp(rig->delivered_copy[1], g1_rec0, sizeof(g1_rec0)) == 0);

  /* wrap completed_objects[256] inside group 1 */
  for (uint64_t oid = 1; oid <= 300U; oid++) {
    inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 0, 1, 1, 64, false,
                         true, QLINQ_WIRE_SYM_WHOLE, filler,
                         (uint16_t)sizeof(filler));
  }
  size_t after_g1 = rig->delivered_count;
  assert(after_g1 == 302U);

  /* replay (group 1, object 0) after ring wrap -> suppressed by group 1 mask */
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g1_rec0,
                       (uint16_t)sizeof(g1_rec0));
  assert(rig->delivered_count == after_g1);

  /* roll over to (group 2, object 0) -> delivers once, active horizon=[1..2] */
  inject_framed_symbol(rig->ep[1].conn, alias, 2, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g2_rec0,
                       (uint16_t)sizeof(g2_rec0));
  assert(rig->delivered_count == after_g1 + 1U &&
         rig->delivered_gids[after_g1] == 2U &&
         rig->delivered_oids[after_g1] == 0U);

  /* in-flight tail of group 1 (group_id == max_group_id - 1) still delivers! */
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 301U, 0, 1, 1, 64, false,
                       true, QLINQ_WIRE_SYM_WHOLE, g1_tail,
                       (uint16_t)sizeof(g1_tail));
  assert(rig->delivered_count == after_g1 + 2U &&
         rig->delivered_gids[after_g1 + 1U] == 1U &&
         rig->delivered_oids[after_g1 + 1U] == 301U);

  /* wrap completed_objects[256] in group 2 so group 0 is completely gone from
   * completed_objects; group < min_active_group_id must drop BOTH seen (0,0)
   * AND unseen delayed repair (0, 77) from old group 0! */
  for (uint64_t oid = 1; oid <= 280U; oid++) {
    inject_framed_symbol(rig->ep[1].conn, alias, 2, oid, 0, 1, 1, 64, false,
                         true, QLINQ_WIRE_SYM_WHOLE, filler,
                         (uint16_t)sizeof(filler));
  }
  size_t count_before_old = rig->delivered_count;
  transport_stats_t st0, st1;
  assert(transport_get_stats(rig->ep[1].transport, &st0));

  inject_framed_symbol(rig->ep[1].conn, alias, 0, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g0_rec, (uint16_t)sizeof(g0_rec));
  inject_framed_symbol(rig->ep[1].conn, alias, 0, 77U, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g0_rec, (uint16_t)sizeof(g0_rec));
  assert(rig->delivered_count == count_before_old);
  assert(transport_get_stats(rig->ep[1].transport, &st1));
  assert(st1.fec_duplicate_objects_suppressed ==
         st0.fec_duplicate_objects_suppressed + 2U);
  rig_destroy(rig);
}

/* 7. random loss + burst loss across mixed sub-MTU & fragmented 1,380 B records
 */
static void test_random_and_burst_loss_zero_duplicates(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    p2_rig_t *rig =
        rig_create((uint16_t)(19660 + mode), 1426, 0, false, rateless);
    rig->net.delay_ns = 3ULL * P2_MS;
    rig->net.rng = 0x51525354U + (uint32_t)mode;
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-loss-rateless" : "p2-loss-fixed");
    if (!rateless) {
      qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                                   .reactive_repair = true};
      assert(transport_set_track_repair_policy(rig->ep[0].transport, &track,
                                               &pol));
      assert(transport_set_track_repair_policy(rig->ep[1].transport, &track,
                                               &pol));
    }
    rig_subscribe(rig, track);

    /* enable 5% random packet loss + an 8 ms burst blackout mid-stream */
    rig->net.loss_per_mille = 50U;
    enum { NREC = 96 };
    size_t expected_sizes[NREC];
    uint8_t expected_bufs[NREC][1380];
    for (uint32_t i = 0; i < NREC; i++) {
      size_t sz = (i % 5U == 0U)   ? 1380U
                  : (i % 3U == 0U) ? 96U
                                   : (300U + (i * 19U) % 700U);
      expected_sizes[i] = sz;
      fill_pattern(expected_bufs[i], sz, i);
      if (i == 40U)
        rig->nodes[0].drop_until_ns = rig->net.now_ns + 8ULL * P2_MS;

      moq_object_t obj = {.track_id = track,
                          .group_id = (i >= 48U) ? 1U : 0U,
                          .object_id = (i >= 48U) ? (i - 48U) : i,
                          .data = expected_bufs[i],
                          .size = sz};
      for (unsigned retry = 0; retry < 200; retry++) {
        qlinq_send_result_t sr =
            transport_publish_ex(rig->ep[0].transport, &obj);
        if (sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED)
          break;
        rig_step_ms(rig, 1, &track);
      }
      if (i % 2U == 1U)
        rig_step_ms(rig, 1, &track);
    }

    rig->net.loss_per_mille = 0;
    if (rateless)
      assert(transport_finish_track(rig->ep[0].transport, track));
    else
      assert(transport_publish_flush(rig->ep[0].transport));
    rig_step_ms(rig, 1000, &track);

    bool seen[NREC] = {0};
    for (size_t d = 0; d < rig->delivered_count; d++) {
      assert(rig->delivered_sizes[d] >= 4U);
      const uint8_t *p = rig->delivered_copy[d];
      uint32_t id = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    ((uint32_t)p[2] << 8) | (uint32_t)p[3];
      assert(id < NREC);
      /* every original record produces AT MOST ONE application delivery! */
      assert(!seen[id]);
      seen[id] = true;
      assert(rig->delivered_sizes[d] == expected_sizes[id]);
      assert(memcmp(p, expected_bufs[id], expected_sizes[id]) == 0);
    }
    if (rateless)
      assert(rig->delivered_count == NREC);
    else
      assert(rig->delivered_count >= 80U);

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.early_records_delivered > 0U);
    assert(rx_st.ep.malformed_datagrams == 0U);
    rig_destroy(rig);
  }
}

int main(void) {
  test_early_systematic_and_ordering();
  test_lost_last_source_and_all_parity_idle_tail();
  test_fixedrate_mtu_fragmentation_and_length_recovery();
  test_reordered_subblocks();
  test_forced_assembler_eviction();
  test_group_rollover_and_ring_wrap();
  test_random_and_burst_loss_zero_duplicates();
  puts("===PHASE 2 DELIVERY OK===");
  return 0;
}
