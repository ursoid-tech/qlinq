/* phase 2 gate tests: early systematic delivery, MTU fragmentation, & dedup */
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
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED) {
    if (rig->use_reorder) {
      qlinq_reorder_result_t rc = qlinq_reorder_receive(
          &rig->reorder, rig->ep[1].transport, ev->conn, &ev->track_id, ev);
      assert(rc == QLINQ_REORDER_OK);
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
    /* verify unpadded wire payload: symbol frame + 500 B record */
    assert(fctx.seen_systematic_count >= 2U &&
           fctx.seen_systematic_wire_lens[0] ==
               QLINQ_WIRE_SYMBOL_FRAME_SIZE + 500U);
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
    /* symbol frame + 3 subrecord headers + 360 B payload in one wire symbol */
    assert(fctx.seen_systematic_count == 1U &&
           fctx.seen_systematic_wire_lens[0] ==
               QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                   3U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + 360U);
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

/* 8. ordered group rollover preserves previous group's buffered & in-flight
 * tail */
typedef struct {
  uint64_t hold_gid;
  uint64_t hold_oid;
  bool active;
  p2_saved_dgram_t held[16];
  size_t held_count;
} hold_oid_filter_t;

static bool filter_hold_group_oid(p2_rig_t *rig,
                                  const qlinq_wire_fec_header_t *h,
                                  ptls_iovec_t payload) {
  hold_oid_filter_t *ctx = rig->filter_ctx;
  if (ctx->active && h->group_id == ctx->hold_gid &&
      h->object_id == ctx->hold_oid) {
    if (ctx->held_count < 16U && payload.len <= P2_MAX_PKT) {
      memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
      ctx->held[ctx->held_count].len = payload.len;
      ctx->held_count++;
    }
    return false;
  }
  return true;
}

static void replay_held_dgrams(p2_rig_t *rig, hold_oid_filter_t *ctx) {
  for (size_t i = 0; i < ctx->held_count; i++) {
    transport_protocol_receive_datagram(
        rig->ep[1].conn, ptls_iovec_init(ctx->held[i].bytes, ctx->held[i].len),
        false);
  }
  ctx->held_count = 0;
}

static void test_ordered_group_tail_preservation(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    p2_rig_t *rig =
        rig_create((uint16_t)(19670 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-tail-rateless" : "p2-tail-fixed");
    rig_subscribe(rig, track);

    uint8_t recs[6][256];
    for (uint32_t i = 0; i < 6U; i++)
      fill_pattern(recs[i], sizeof(recs[i]), 800U + i);

    /* hold (group 0, wire object 1) so (0, 2) buffers in group 0 while
     * (group 1, object 0) and (group 1, object 1) arrive early */
    hold_oid_filter_t hctx = {.hold_gid = 0, .hold_oid = 1, .active = true};
    rig->filter_ctx = &hctx;
    rig->filter = filter_hold_group_oid;

    for (uint32_t i = 0; i < 3U; i++) {
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .object_id = i,
                          .data = recs[i],
                          .size = sizeof(recs[i])};
      assert(transport_publish(rig->ep[0].transport, &obj));
      while (!transport_publish_flush_grouped(rig->ep[0].transport))
        rig_step_ms(rig, 1, &track);
    }
    for (uint32_t i = 0; i < 2U; i++) {
      moq_object_t obj = {.track_id = track,
                          .group_id = 1,
                          .object_id = i,
                          .data = recs[3U + i],
                          .size = sizeof(recs[3U + i])};
      assert(transport_publish(rig->ep[0].transport, &obj));
      while (!transport_publish_flush_grouped(rig->ep[0].transport))
        rig_step_ms(rig, 1, &track);
    }
    rig_step_ms(rig, 5, &track);

    /* only (0, 0) emitted; (0, 2) preserved in group 0 and (1, 0..1) staged */
    assert(rig->delivered_count == 1U);
    assert(rig->delivered_gids[0] == 0U &&
           memcmp(rig->delivered_copy[0], recs[0], sizeof(recs[0])) == 0);
    assert(hctx.held_count >= 1U);

    hctx.active = false;
    replay_held_dgrams(rig, &hctx);
    rig_step_ms(rig, 5, &track);

    assert(rig->delivered_count == 5U);
    for (size_t i = 0; i < 5U; i++) {
      uint64_t exp_gid = i < 3U ? 0U : 1U;
      assert(rig->delivered_gids[i] == exp_gid);
      assert(memcmp(rig->delivered_copy[i], recs[i], sizeof(recs[i])) == 0);
    }

    /* now test unbuffered tail (group 1, wire object 2) arriving AFTER
     * (group 2, object 0) when group 1 had active_count == 0 */
    uint8_t g1_tail[256];
    fill_pattern(g1_tail, sizeof(g1_tail), 899U);
    hctx.hold_gid = 1U;
    hctx.hold_oid = 2U;
    hctx.active = true;

    moq_object_t tail_obj = {.track_id = track,
                             .group_id = 1,
                             .object_id = 2,
                             .data = g1_tail,
                             .size = sizeof(g1_tail)};
    assert(transport_publish(rig->ep[0].transport, &tail_obj));
    assert(transport_publish_flush_grouped(rig->ep[0].transport));

    moq_object_t g2_obj = {.track_id = track,
                           .group_id = 2,
                           .object_id = 0,
                           .data = recs[5],
                           .size = sizeof(recs[5])};
    assert(transport_publish(rig->ep[0].transport, &g2_obj));
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track);
    rig_step_ms(rig, 5, &track);

    /* (2, 0) is held staged until group 1's in-flight tail (1, 2) lands */
    assert(rig->delivered_count == 5U);
    assert(hctx.held_count >= 1U);

    hctx.active = false;
    replay_held_dgrams(rig, &hctx);
    rig_step_ms(rig, 5, &track);

    assert(rig->delivered_count == 7U);
    assert(rig->delivered_gids[5] == 1U &&
           memcmp(rig->delivered_copy[5], g1_tail, sizeof(g1_tail)) == 0);
    assert(rig->delivered_gids[6] == 2U &&
           memcmp(rig->delivered_copy[6], recs[5], sizeof(recs[5])) == 0);

    rig->filter = NULL;
    rig_destroy(rig);
  }
}

/* 9. timer-closed idle block immediately transmits BLOCK_FRONTIER */
typedef struct {
  bool dropped_once;
} drop_sym1_once_t;

static bool filter_drop_sym1_once(p2_rig_t *rig,
                                  const qlinq_wire_fec_header_t *h,
                                  ptls_iovec_t payload) {
  (void)payload;
  drop_sym1_once_t *ctx = rig->filter_ctx;
  if (!ctx->dropped_once && (h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0 &&
      h->symbol_index == 1U) {
    ctx->dropped_once = true;
    return false;
  }
  return true;
}

static void test_timer_closed_idle_block_frontier(void) {
  p2_rig_t *rig = rig_create(19675, 1426, 0, false, true);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p2-idle-timer-frontier"};
  rig_subscribe(rig, track);

  drop_sym1_once_t fctx = {0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym1_once;

  transport_stats_t st_before;
  assert(transport_get_stats(rig->ep[1].transport, &st_before));

  /* 1,380 B splits into 2 OPEN_BLOCK symbols; symbol 1 is dropped, and NO
   * explicit flush is called — only the 2 ms group-flush timer closes it */
  uint8_t payload[1380];
  fill_pattern(payload, sizeof(payload), 910U);
  moq_object_t obj = {.track_id = track,
                      .group_id = 0,
                      .object_id = 0,
                      .data = payload,
                      .size = sizeof(payload)};
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_BUFFERED);

  /* step 4 ms so the 2 ms timer closes the idle block and emits frontier */
  rig_step_ms(rig, 4, &track);
  assert(fctx.dropped_once);

  transport_stats_t st_mid;
  assert(transport_get_stats(rig->ep[1].transport, &st_mid));
  assert(st_mid.ep.stream_frames_received >
         st_before.ep.stream_frames_received);

  /* step ~60 ms so NACK triggered by known final_k=2 repairs symbol 1 */
  rig_step_ms(rig, 60, &track);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(payload) &&
         memcmp(rig->delivered_copy[0], payload, sizeof(payload)) == 0);

  rig->filter = NULL;
  rig_destroy(rig);
}

/* 10. unsent BLOCK_FRONTIER is retained across group rollover */
static void test_unsent_frontier_retained_across_rollover(void) {
  p2_rig_t *rig = rig_create(19676, 1426, 0, false, false);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p2-rollover-frontier"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                               .reactive_repair = true};
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &track, &pol));
  assert(transport_set_track_repair_policy(rig->ep[1].transport, &track, &pol));
  rig_subscribe(rig, track);
  /* 0% estimated loss -> M = 0 proactive parity, so receiver needs frontier */
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.0f));

  drop_sym1_once_t fctx = {0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym1_once;

  uint8_t rec_g0[1380], rec_g1[200];
  fill_pattern(rec_g0, sizeof(rec_g0), 920U);
  fill_pattern(rec_g1, sizeof(rec_g1), 921U);

  /* emit 2 OPEN_BLOCK symbols in group 0 (symbol 1 dropped) */
  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = rec_g0,
                       .size = sizeof(rec_g0)};
  assert(transport_publish_ex(rig->ep[0].transport, &obj0) ==
         QLINQ_SEND_BUFFERED);
  sim_advance(&rig->net, 400000ULL);
  sim_advance(&rig->net, 1100000ULL);
  assert(fctx.dropped_once);

  /* clamp sender stream memory so control stream temporarily blocks frontier
   * while group 0 closes and rolls over to group 1 */
  size_t saved_mem = rig->ep[0].transport->limits.max_stream_egress_bytes;
  size_t saved_ep_mem =
      rig->ep[0].transport->limits.max_total_stream_egress_bytes;
  rig->ep[0].transport->limits.max_stream_egress_bytes = 1U;
  rig->ep[0].transport->limits.max_total_stream_egress_bytes = 1U;

  moq_object_t obj1 = {.track_id = track,
                       .group_id = 1,
                       .object_id = 0,
                       .data = rec_g1,
                       .size = sizeof(rec_g1)};
  assert(transport_publish_ex(rig->ep[0].transport, &obj1) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(rig->ep[0].transport));

  /* group rolled over to 1, yet group 0's pending frontier is retained! */
  bool found_retained = false;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    const transport_fec_track_state_t *ts =
        &rig->ep[0].transport->fec_tracks[i];
    if (ts->active && ts->current_group_id == 1U &&
        ts->pending_frontier_count >= 1U)
      found_retained = true;
  }
  assert(found_retained);

  /* lift control-stream backpressure -> retained group 0 frontier drains and
   * repairs group 0's block */
  rig->ep[0].transport->limits.max_stream_egress_bytes = saved_mem;
  rig->ep[0].transport->limits.max_total_stream_egress_bytes = saved_ep_mem;
  rig_step_ms(rig, 80, &track);

  assert(rig->delivered_count == 2U);
  bool saw_g0 = false, saw_g1 = false;
  for (size_t i = 0; i < 2U; i++) {
    if (rig->delivered_gids[i] == 0U &&
        rig->delivered_sizes[i] == sizeof(rec_g0) &&
        memcmp(rig->delivered_copy[i], rec_g0, sizeof(rec_g0)) == 0)
      saw_g0 = true;
    if (rig->delivered_gids[i] == 1U &&
        rig->delivered_sizes[i] == sizeof(rec_g1) &&
        memcmp(rig->delivered_copy[i], rec_g1, sizeof(rec_g1)) == 0)
      saw_g1 = true;
  }
  assert(saw_g0 && saw_g1);
  rig->filter = NULL;
  rig_destroy(rig);
}

/* 11. partial dedup ring wrap promotes displaced entry to terminal (0 dups) */
static void test_partial_dedup_ring_wrap_at_most_once(void) {
  p2_rig_t *rig = rig_create(19677, 1472, 2U, false, true);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p2-partial-wrap"};
  rig_subscribe(rig, track);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

  const uint8_t target_r0[] = "wrapped-early-0";
  const uint8_t target_r1[] = "wrapped-late-1";
  const uint8_t tail_r0[] = "recent-early-0";
  const uint8_t tail_r1[] = "recent-repaired-1";
  const uint8_t evict_sym[] = "partial-early";
  const uint8_t flush_sym[] = "flush-evictor";

  /* (1, 0): deliver symbol 0 early, leave symbol 1 missing */
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 0, 0, 64, true, false,
                       QLINQ_WIRE_SYM_WHOLE, target_r0,
                       (uint16_t)sizeof(target_r0));
  assert(rig->delivered_count == 1U);

  /* evict > QLINQ_DEDUP_PARTIAL_SLOTS (70) partially-delivered blocks so the
   * 64-slot partial ring wraps past (1, 0) */
  for (uint64_t oid = 1; oid <= 70U; oid++) {
    rig_step_ms(rig, 1, &track);
    const uint8_t *p = (oid == 70U) ? tail_r0 : evict_sym;
    uint16_t plen =
        (uint16_t)((oid == 70U) ? sizeof(tail_r0) : sizeof(evict_sym));
    inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 0, 0, 0, 64, true,
                         false, QLINQ_WIRE_SYM_WHOLE, p, plen);
  }
  /* evict (1, 69) and (1, 70) from the 2-slot assembler pool into partial[] */
  for (uint64_t oid = 71U; oid <= 72U; oid++) {
    rig_step_ms(rig, 1, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 1, 2, 2, 64, false,
                         true, QLINQ_WIRE_SYM_FRAG_END, flush_sym,
                         (uint16_t)sizeof(flush_sym));
  }

  size_t before_late = rig->delivered_count;
  assert(before_late == 71U);

  /* late whole-object repair for wrapped (1, 0): must be terminal -> 0 dups! */
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64, false, false,
                       QLINQ_WIRE_SYM_WHOLE, target_r0,
                       (uint16_t)sizeof(target_r0));
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, target_r1,
                       (uint16_t)sizeof(target_r1));
  assert(rig->delivered_count == before_late);

  /* non-displaced recent partial entry (1, 70) still repairs missing sym 1
   * while suppressing already-delivered sym 0! */
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 70U, 0, 2, 2, 64, false,
                       false, QLINQ_WIRE_SYM_WHOLE, tail_r0,
                       (uint16_t)sizeof(tail_r0));
  assert(rig->delivered_count == before_late);
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 70U, 1, 2, 2, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, tail_r1,
                       (uint16_t)sizeof(tail_r1));
  assert(rig->delivered_count == before_late + 1U);
  assert(rig->delivered_sizes[before_late] == sizeof(tail_r1) &&
         memcmp(rig->delivered_copy[before_late], tail_r1, sizeof(tail_r1)) ==
             0);
  rig_destroy(rig);
}

/* 12. resume partially sent multi-subblock video frames across backpressure */
static void test_resume_partially_sent_video_frame(void) {
  p2_rig_t *rig = rig_create(19678, 1472, 0, false, false);
  rig->ep[0].transport->subblock_max_source_symbols = 10U;
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p2-resume-video"};
  rig_subscribe(rig, track);

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  assert(sconn != NULL && sconn->quic != NULL);
  size_t qcap = quicly_get_max_datagram_frames_path(sconn->quic, 0);
  assert(qcap >= 32U);

  enum { VFRAME_BYTES = 60000 };
  uint8_t *frame = malloc(VFRAME_BYTES);
  assert(frame != NULL);
  fill_pattern(frame, VFRAME_BYTES, 1200U);

  moq_object_t obj = {.track_id = track,
                      .group_id = 4,
                      .object_id = 0,
                      .data = frame,
                      .size = VFRAME_BYTES,
                      .is_keyframe = true};

  /* 12a. full queue at b == 0 must return WOULD_BLOCK without leaking oid 0 */
  uint8_t pad_telemetry[QLINQ_WIRE_TELEMETRY_SIZE] = {0};
  qlinq_wire_telemetry_t tframe = {
      .path_id = 0, .send_time_ns = 1, .recv_time_ns = 2};
  assert(qlinq_wire_encode_telemetry(pad_telemetry, sizeof(pad_telemetry),
                                     &tframe) == QLINQ_WIRE_OK);
  for (size_t qp = 0; qp < TRANSPORT_MAX_SEND_PATHS; qp++) {
    if (!quicly_is_path_available(sconn->quic, qp))
      continue;
    size_t pcap = quicly_get_max_datagram_frames_path(sconn->quic, qp);
    while (quicly_get_num_datagram_frames_path(sconn->quic, qp) < pcap) {
      ptls_iovec_t iov = ptls_iovec_init(pad_telemetry, sizeof(pad_telemetry));
      quicly_send_datagram_frames_path(sconn->quic, qp, &iov, 1);
    }
  }
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_WOULD_BLOCK);
  rig_step_ms(rig, 5, &track);

  /* 12b. leave room for 1 sub-block (~15 datagrams) on path 0 and fill any
   * secondary paths so sub-block 0 succeeds and sub-block 1 blocks mid-frame */
  size_t leave_free = 15U;
  for (size_t qp = 0; qp < TRANSPORT_MAX_SEND_PATHS; qp++) {
    if (!quicly_is_path_available(sconn->quic, qp))
      continue;
    size_t pcap = quicly_get_max_datagram_frames_path(sconn->quic, qp);
    size_t keep = (qp == 0U) ? leave_free : 0U;
    while (quicly_get_num_datagram_frames_path(sconn->quic, qp) + keep < pcap) {
      ptls_iovec_t iov = ptls_iovec_init(pad_telemetry, sizeof(pad_telemetry));
      quicly_send_datagram_frames_path(sconn->quic, qp, &iov, 1);
    }
  }

  qlinq_send_result_t first = transport_publish_ex(rig->ep[0].transport, &obj);
  assert(first == QLINQ_SEND_WOULD_BLOCK);

  /* verify subblock_resume was recorded and partial progress did not report
   * non-retryable QLINQ_SEND_PARTIAL */
  const transport_fec_track_state_t *vts = NULL;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    if (rig->ep[0].transport->fec_tracks[i].active &&
        strcmp(rig->ep[0].transport->fec_tracks[i].track_id.name,
               "p2-resume-video") == 0)
      vts = &rig->ep[0].transport->fec_tracks[i];
  }
  assert(vts != NULL && vts->subblock_resume.active);
  assert(vts->subblock_resume.next_subblock > 0U &&
         vts->subblock_resume.next_subblock <
             vts->subblock_resume.subblock_count);
  uint8_t total_sb = vts->subblock_resume.subblock_count;

  qlinq_send_result_t res = first;
  for (unsigned retry = 0; retry < 50 && res == QLINQ_SEND_WOULD_BLOCK;
       retry++) {
    rig_step_ms(rig, 2, &track);
    res = transport_publish_ex(rig->ep[0].transport, &obj);
  }
  assert(res == QLINQ_SEND_SENT);
  assert(!vts->subblock_resume.active);
  /* contiguous wire object IDs 0 .. total_sb - 1 with zero leaked gaps */
  assert(vts->next_object_id == (uint64_t)total_sb);

  rig_step_ms(rig, 20, &track);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_gids[0] == 4U && rig->delivered_oids[0] == 0U);
  assert(rig->delivered_sizes[0] == VFRAME_BYTES &&
         memcmp(rig->delivered_copy[0], frame, VFRAME_BYTES) == 0);

  free(frame);
  rig_destroy(rig);
}

/* 13. remember a BLOCK_FRONTIER that arrives before its OPEN_BLOCK datagrams */
typedef struct {
  bool hold_all;
  p2_saved_dgram_t held[8];
  size_t held_count;
} hold_open_dgrams_t;

static bool filter_hold_open_dgrams(p2_rig_t *rig,
                                    const qlinq_wire_fec_header_t *h,
                                    ptls_iovec_t payload) {
  hold_open_dgrams_t *ctx = rig->filter_ctx;
  if (ctx->hold_all && h->group_id == 3U && h->object_id == 0U) {
    assert(ctx->held_count < 8U && payload.len <= P2_MAX_PKT);
    memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
    ctx->held[ctx->held_count].len = payload.len;
    ctx->held_count++;
    return false;
  }
  return true;
}

static void test_prearrival_block_frontier(void) {
  p2_rig_t *rig = rig_create(19679, 1426, 0, false, true);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p2-prearrival-frontier"};
  rig_subscribe(rig, track);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

  hold_open_dgrams_t hctx = {.hold_all = true};
  rig->filter_ctx = &hctx;
  rig->filter = filter_hold_open_dgrams;

  transport_stats_t st0, st1, st2;
  assert(transport_get_stats(rig->ep[1].transport, &st0));

  uint8_t rec[1380];
  fill_pattern(rec, sizeof(rec), 1300U);
  moq_object_t obj = {.track_id = track,
                      .group_id = 3,
                      .object_id = 0,
                      .data = rec,
                      .size = sizeof(rec)};
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  /* deliver control-stream BLOCK_FRONTIER while all UDP datagrams are held */
  rig_step_ms(rig, 5, &track);
  assert(hctx.held_count == 2U);
  assert(transport_find_assembler(rig->ep[1].conn, alias, 3U, 0U) == NULL);
  assert(transport_get_stats(rig->ep[1].transport, &st1));
  assert(st1.ep.stream_frames_received > st0.ep.stream_frames_received);

  /* now deliver the 2 delayed OPEN_BLOCK datagrams: remembered final_k=2 must
   * complete and release the assembler immediately */
  rig->filter = NULL;
  for (size_t i = 0; i < hctx.held_count; i++) {
    transport_protocol_receive_datagram(
        rig->ep[1].conn, ptls_iovec_init(hctx.held[i].bytes, hctx.held[i].len),
        false);
  }
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rec) &&
         memcmp(rig->delivered_copy[0], rec, sizeof(rec)) == 0);
  assert(transport_find_assembler(rig->ep[1].conn, alias, 3U, 0U) == NULL);
  assert(transport_get_stats(rig->ep[1].transport, &st2));
  assert(st2.ep.fec_objects_recovered == st1.ep.fec_objects_recovered + 1U);

  rig_destroy(rig);
}

/* 14. unsubscribe retires grouped aliases against in-flight BLOCK_FRONTIER */
static void test_unsubscribe_inflight_frontier_isolation(void) {
  p2_rig_t *rig = rig_create(19680, 1472, 0, false, false);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p2-unsub-frontier"};
  rig_subscribe(rig, track);

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  transport_conn_t *cconn = rig->ep[1].conn;
  assert(sconn != NULL && cconn != NULL);
  uint8_t old_alias = 0;
  assert(transport_subscriptions_find_alias(&cconn->receive_subscriptions,
                                            &track, &old_alias) == 0);

  /* queue an in-flight BLOCK_FRONTIER on old_alias before server sees
   * UNSUBSCRIBE, then unsubscribe and immediately subscribe a RELIABLE track */
  assert(transport_stream_write_block_frontier_frame(
      sconn->stream, old_alias, 0, 0, 2, false, 0, QLINQ_WIRE_BUDGET_NONE));
  assert(transport_unsubscribe(rig->ep[1].transport, track));

  moq_track_id_t rel_track = {.type = MOQ_TRACK_DATA,
                              .flags = MOQ_TRACK_FLAG_RELIABLE,
                              .name = "p2-after-unsub-rel"};
  assert(transport_subscribe(rig->ep[1].transport, rel_track));
  uint8_t rel_alias = 0;
  assert(transport_subscriptions_find_alias(&cconn->receive_subscriptions,
                                            &rel_track, &rel_alias) == 0);
  /* old_alias must be retired, never reused for rel_track while unconfirmed */
  assert(rel_alias != old_alias);

  rig_step_ms(rig, 30, NULL);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING);

  const uint8_t msg[] = "reliable-after-frontier-unsub";
  moq_object_t robj = {.track_id = rel_track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = msg,
                       .size = sizeof(msg)};
  assert(transport_publish(rig->ep[0].transport, &robj));
  rig_step_ms(rig, 20, NULL);
  assert(rig->delivered_count == 1U &&
         memcmp(rig->delivered_copy[0], msg, sizeof(msg)) == 0);
  rig_destroy(rig);
}

/* 15. returning to a previous group never reuses coding object IDs */
typedef struct {
  uint64_t seen_gids[64];
  uint64_t seen_oids[64];
  size_t seen_count;
} wire_id_log_t;

static bool filter_log_wire_ids(p2_rig_t *rig, const qlinq_wire_fec_header_t *h,
                                ptls_iovec_t payload) {
  (void)payload;
  wire_id_log_t *log = rig->filter_ctx;
  if (h->symbol_index == 0U && (h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) == 0 &&
      log->seen_count < 64U) {
    bool already = false;
    for (size_t i = 0; i < log->seen_count; i++) {
      if (log->seen_gids[i] == h->group_id &&
          log->seen_oids[i] == h->object_id) {
        /* never allow a distinct block to reuse (group_id, object_id) */
        already = true;
      }
    }
    assert(!already);
    log->seen_gids[log->seen_count] = h->group_id;
    log->seen_oids[log->seen_count] = h->object_id;
    log->seen_count++;
  }
  return true;
}

static void test_publisher_return_to_previous_group_no_oid_reuse(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    p2_rig_t *rig =
        rig_create((uint16_t)(19681 + mode), 1200, 0, false, rateless);
    rig->ep[0].transport->subblock_max_source_symbols = 2U;
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_VIDEO,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-return-grp-rl" : "p2-return-grp-fx");
    if (!rateless) {
      qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                                   .reactive_repair = true};
      assert(transport_set_track_repair_policy(rig->ep[0].transport, &track,
                                               &pol));
      assert(transport_set_track_repair_policy(rig->ep[1].transport, &track,
                                               &pol));
    }
    rig_subscribe(rig, track);

    wire_id_log_t log = {0};
    rig->filter_ctx = &log;
    rig->filter = filter_log_wire_ids;

    /* ungrouped video track interleaves 0 -> 1 -> 0 -> 1 within G = 2; each
     * 3-symbol frame splits into 2 subblocks so wire coding-object IDs advance
     * (0, 0..1), (1, 0..1), (0, 2..3), (1, 2..3) without reuse */
    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_bytes = 3U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    const uint64_t gseq[4] = {0, 1, 0, 1};
    const uint64_t fseq[4] = {0, 0, 1, 1};
    uint8_t *payloads[4];
    for (size_t i = 0; i < 4U; i++) {
      payloads[i] = malloc(frame_bytes);
      assert(payloads[i] != NULL);
      fill_pattern(payloads[i], frame_bytes, (uint32_t)(1500U + i));
      moq_object_t obj = {.track_id = track,
                          .group_id = gseq[i],
                          .object_id = fseq[i],
                          .data = payloads[i],
                          .size = frame_bytes,
                          .is_keyframe = true};
      assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
             QLINQ_SEND_SENT);
      rig_step_ms(rig, 4, &track);
    }
    rig_step_ms(rig, 15, &track);

    assert(log.seen_count == 8U);
    assert(log.seen_gids[0] == 0U && log.seen_oids[0] == 0U);
    assert(log.seen_gids[1] == 0U && log.seen_oids[1] == 1U);
    assert(log.seen_gids[2] == 1U && log.seen_oids[2] == 0U);
    assert(log.seen_gids[3] == 1U && log.seen_oids[3] == 1U);
    assert(log.seen_gids[4] == 0U && log.seen_oids[4] == 2U);
    assert(log.seen_gids[5] == 0U && log.seen_oids[5] == 3U);
    assert(log.seen_gids[6] == 1U && log.seen_oids[6] == 2U);
    assert(log.seen_gids[7] == 1U && log.seen_oids[7] == 3U);
    assert(rig->delivered_count == 4U);
    for (size_t i = 0; i < 4U; i++) {
      assert(rig->delivered_gids[i] == gseq[i]);
      assert(rig->delivered_sizes[i] == frame_bytes &&
             memcmp(rig->delivered_copy[i], payloads[i], frame_bytes) == 0);
      free(payloads[i]);
    }

    transport_stats_t tx_st, rx_st;
    assert(transport_get_stats(rig->ep[0].transport, &tx_st));
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    if (rateless)
      assert(rx_st.fec_duplicate_objects_suppressed == 0U);

    /* advance past the G = 2 active group window (2..5) to retire group 0;
     * publishing on retired group 0 must return QLINQ_SEND_INVALID without
     * emitting dead wire datagrams */
    uint8_t *filler = malloc(frame_bytes);
    assert(filler != NULL);
    fill_pattern(filler, frame_bytes, 1599U);
    for (uint64_t g = 2U; g <= 5U; g++) {
      moq_object_t obj = {.track_id = track,
                          .group_id = g,
                          .object_id = 0,
                          .data = filler,
                          .size = frame_bytes};
      assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
             QLINQ_SEND_SENT);
      rig_step_ms(rig, 4, &track);
    }
    rig_step_ms(rig, 15, &track);
    size_t wire_before = log.seen_count;
    size_t deliv_before = rig->delivered_count;

    moq_object_t back0 = {.track_id = track,
                          .group_id = 0,
                          .object_id = 2,
                          .data = filler,
                          .size = frame_bytes};
    assert(transport_publish_ex(rig->ep[0].transport, &back0) ==
           QLINQ_SEND_INVALID);
    rig_step_ms(rig, 10, &track);

    assert(log.seen_count == wire_before);
    assert(rig->delivered_count == deliv_before);
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);

    free(filler);
    rig->filter = NULL;
    rig_destroy(rig);
  }
}

/* 16. idle frontier is emitted even when the 2 ms timer runs first before any
 * open-block systematic emission */
typedef struct {
  size_t dropped;
  bool drop_first_wave;
} timer_first_drop_t;

static bool filter_drop_initial_wave(p2_rig_t *rig,
                                     const qlinq_wire_fec_header_t *h,
                                     ptls_iovec_t payload) {
  (void)h;
  (void)payload;
  timer_first_drop_t *ctx = rig->filter_ctx;
  if (ctx->drop_first_wave) {
    ctx->dropped++;
    return false;
  }
  return true;
}

static void test_timer_first_idle_block_frontier(void) {
  p2_rig_t *rig = rig_create(19683, 1472, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-timer-first-frontier");
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                               .reactive_repair = true};
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &track, &pol));
  assert(transport_set_track_repair_policy(rig->ep[1].transport, &track, &pol));
  rig_subscribe(rig, track);

  timer_first_drop_t dctx = {.drop_first_wave = true};
  rig->filter_ctx = &dctx;
  rig->filter = filter_drop_initial_wave;

  /* 120 B coalescible record stays unsealed (open_emitted == false) */
  uint8_t rec[120];
  fill_pattern(rec, sizeof(rec), 1601U);
  moq_object_t obj = {
      .track_id = track, .group_id = 0, .data = rec, .size = sizeof(rec)};
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_BUFFERED);
  assert(!rig->ep[0].transport->pending_group.open_emitted);

  /* jump clock 3 ms in one step so transport_engine_begin_turn runs
   * flush_group_on_timer BEFORE transport_publish_service_open_blocks */
  sim_advance(&rig->net, 3ULL * P2_MS);
  sim_advance(&rig->net, 2ULL * P2_MS);
  assert(dctx.dropped >= 1U);
  assert(rig->delivered_count == 0U);

  /* allow NACK repair elicited by BLOCK_FRONTIER to deliver the record */
  dctx.drop_first_wave = false;
  rig_step_ms(rig, 40, &track);

  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rec) &&
         memcmp(rig->delivered_copy[0], rec, sizeof(rec)) == 0);

  rig->filter = NULL;
  rig_destroy(rig);
}

/* 17. first ordered group is preserved in order when its data arrives after
 * group 1 (both after control frames and even before control frames arrive),
 * while a track starting at group > 0 still settles cleanly */
typedef struct {
  bool hold_group0;
  p2_saved_dgram_t held[32];
  size_t held_count;
} late_g0_filter_t;

static bool filter_hold_group0(p2_rig_t *rig, const qlinq_wire_fec_header_t *h,
                               ptls_iovec_t payload) {
  late_g0_filter_t *ctx = rig->filter_ctx;
  if (ctx->hold_group0 && h->group_id == 0U) {
    if (ctx->held_count < 32U && payload.len <= P2_MAX_PKT) {
      memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
      ctx->held[ctx->held_count].len = payload.len;
      ctx->held_count++;
    }
    return false;
  }
  return true;
}

static void test_late_first_ordered_group_preserved(void) {
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    p2_rig_t *rig =
        rig_create((uint16_t)(19684 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-late-g0-rl" : "p2-late-g0-fx");
    rig_subscribe(rig, track);

    late_g0_filter_t fctx = {.hold_group0 = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_hold_group0;

    uint8_t recs[3][220];
    const uint64_t gids[3] = {0U, 0U, 1U};
    for (size_t i = 0; i < 3U; i++) {
      fill_pattern(recs[i], sizeof(recs[i]), (uint32_t)(1700U + i));
      moq_object_t obj = {.track_id = track,
                          .group_id = gids[i],
                          .data = recs[i],
                          .size = sizeof(recs[i])};
      assert(transport_publish(rig->ep[0].transport, &obj));
      while (!transport_publish_flush_grouped(rig->ep[0].transport))
        rig_step_ms(rig, 1, &track);
    }

    /* group 1 arrives first while all group 0 datagrams are held; group 1 must
     * stay staged without emitting ahead of group 0 */
    rig_step_ms(rig, 4, &track);
    assert(fctx.held_count >= 2U);
    assert(rig->delivered_count == 0U);

    /* deliver late group 0 datagrams and verify strict (0, 0, 1) order */
    fctx.hold_group0 = false;
    for (size_t i = 0; i < fctx.held_count; i++) {
      transport_protocol_receive_datagram(
          rig->ep[1].conn,
          ptls_iovec_init(fctx.held[i].bytes, fctx.held[i].len), false);
    }
    rig_step_ms(rig, 15, &track);

    assert(rig->delivered_count == 3U);
    assert(rig->reorder_lost == 0U);
    for (size_t i = 0; i < 3U; i++) {
      assert(rig->delivered_gids[i] == gids[i]);
      assert(rig->delivered_sizes[i] == sizeof(recs[i]) &&
             memcmp(rig->delivered_copy[i], recs[i], sizeof(recs[i])) == 0);
    }

    rig->filter = NULL;
    rig_destroy(rig);
  }

  /* also test when group 1's datagram arrives BEFORE any group 0 packet OR
   * control frame reaches the receiver */
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    p2_rig_t *rig =
        rig_create((uint16_t)(19692 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-prectrl-g0-rl" : "p2-prectrl-g0-fx");
    rig_subscribe(rig, track);

    uint8_t alias = 0;
    assert(transport_subscriptions_find_alias(
               &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);
    uint8_t rec0[140], rec1[140];
    fill_pattern(rec0, sizeof(rec0), 1750U);
    fill_pattern(rec1, sizeof(rec1), 1751U);

    /* craft and deliver (1, 0) directly before (0, 0) or any control frame */
    uint8_t row1[256] = {0}, pkt1[512] = {0};
    size_t hlen1 = 0;
    qlinq_wire_symbol_frame_t sf1 = {.kind = QLINQ_WIRE_SYM_WHOLE,
                                     .content_len = sizeof(rec1)};
    assert(qlinq_wire_encode_symbol_frame(row1, sizeof(row1), &sf1, &hlen1) ==
           QLINQ_WIRE_OK);
    memcpy(row1 + hlen1, rec1, sizeof(rec1));
    uint16_t wlen1 = (uint16_t)(hlen1 + sizeof(rec1));
    qlinq_wire_fec_header_t fh1 = {.alias = alias,
                                   .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                                            QLINQ_WIRE_FEC_FLAG_EOB,
                                   .group_id = 1U,
                                   .object_id = 0U,
                                   .symbol_index = 0U,
                                   .total_symbols = 1U,
                                   .data_symbols = 1U,
                                   .symbol_size = wlen1,
                                   .original_size = wlen1,
                                   .wire_payload_size = wlen1};
    assert(qlinq_wire_encode_fec_header(pkt1, sizeof(pkt1), &fh1) ==
           QLINQ_WIRE_OK);
    memcpy(pkt1 + QLINQ_WIRE_FEC_HEADER_SIZE, row1, wlen1);
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(pkt1, QLINQ_WIRE_FEC_HEADER_SIZE + wlen1), false);
    assert(rig->delivered_count == 0U);

    /* now publish real (0, 0) and finish group 0 -> roll to group 1 */
    moq_object_t obj0 = {
        .track_id = track, .group_id = 0U, .data = rec0, .size = sizeof(rec0)};
    assert(transport_publish(rig->ep[0].transport, &obj0));
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track);
    moq_object_t obj1 = {
        .track_id = track, .group_id = 1U, .data = rec1, .size = sizeof(rec1)};
    assert(transport_publish(rig->ep[0].transport, &obj1));
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track);
    rig_step_ms(rig, 20, &track);

    assert(rig->delivered_count == 2U);
    assert(rig->reorder_lost == 0U);
    assert(rig->delivered_gids[0] == 0U &&
           memcmp(rig->delivered_copy[0], rec0, sizeof(rec0)) == 0);
    assert(rig->delivered_gids[1] == 1U &&
           memcmp(rig->delivered_copy[1], rec1, sizeof(rec1)) == 0);

    rig_destroy(rig);
  }

  /* also verify an ordered track whose very first publication has group_id > 0
   * settles via BLOCK_FRONTIER without counting synthetic lost objects */
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    p2_rig_t *rig =
        rig_create((uint16_t)(19686 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-start-g17-rl" : "p2-start-g17-fx");
    rig_subscribe(rig, track);

    uint8_t rec[180];
    fill_pattern(rec, sizeof(rec), 1799U);
    moq_object_t obj = {
        .track_id = track, .group_id = 17U, .data = rec, .size = sizeof(rec)};
    assert(transport_publish(rig->ep[0].transport, &obj));
    rig_step_ms(rig, 20, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_gids[0] == 17U);
    assert(rig->reorder_lost == 0U);
    assert(rig->delivered_sizes[0] == sizeof(rec) &&
           memcmp(rig->delivered_copy[0], rec, sizeof(rec)) == 0);

    rig_destroy(rig);
  }
}

/* 18. video subblock sizing reserves room for proactive parity in 64-slot path
 * datagram queues (both when data_symbols == 64 with configured 64-symbol limit
 * at 0% loss and under 20% loss where 48 source symbols + parity > 64) */
static void test_video_subblock_parity_headroom(void) {
  for (unsigned lossy = 0; lossy < 2U; lossy++) {
    /* 1200 B single-path UDP payload -> ~1122 B datagram symbol */
    p2_rig_t *rig =
        rig_create((uint16_t)(19688 + lossy), 1200, 0, false, false);
    rig->ep[0].transport->subblock_max_source_symbols =
        lossy ? QLINQ_DEFAULT_SUBBLOCK_MAX_SYMBOLS : 64U;
    rig->ep[0].transport->limits.max_fec_record_bytes = 90000U;
    rig->ep[1].transport->limits.max_fec_record_bytes = 90000U;
    rig->ep[0].conn->negotiated_limits.max_fec_record_bytes = 90000U;
    rig->ep[1].conn->negotiated_limits.max_fec_record_bytes = 90000U;
    assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0,
                                     lossy ? 0.20 : 0.0));

    moq_track_id_t track =
        transport_test_track(MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                             lossy ? "p2-vid-parity-20" : "p2-vid-parity-0");
    rig_subscribe(rig, track);

    /* at 0% loss, pick exact 64 * symbol_size so un-trimmed subblock_max = 64
     * would skip subblocking and deadlock at 64 + 1 parity = 65 > 64; at 20%
     * loss, 62000 B (~56 symbols) exceeds 64 once parity is added */
    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_len = lossy ? 62000U : 64U * sym_cap;
    uint8_t *frame = malloc(frame_len);
    assert(frame != NULL);
    fill_pattern(frame, frame_len, 1800U + lossy);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = frame,
                        .size = frame_len,
                        .is_keyframe = true};
    qlinq_send_result_t res = QLINQ_SEND_WOULD_BLOCK;
    for (unsigned attempt = 0; attempt < 10U; attempt++) {
      res = transport_publish_ex(rig->ep[0].transport, &obj);
      if (res != QLINQ_SEND_WOULD_BLOCK)
        break;
      rig_step_ms(rig, 2, &track);
    }
    assert(res == QLINQ_SEND_SENT);
    rig_step_ms(rig, 30, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == frame_len &&
           memcmp(rig->delivered_copy[0], frame, frame_len) == 0);

    free(frame);
    rig_destroy(rig);
  }
}

/* 19. assembler replacement preserves partial delivery history across high
 * symbol indices (>= 8), remembered frontiers, and subsequent growth */
typedef struct {
  bool drop_obj0_sym0;
  bool hold_evictors;
  p2_saved_dgram_t saved_obj0_sym0;
  bool has_saved_sym0;
} replace_hist_ctx_t;

static bool filter_replace_history(p2_rig_t *rig,
                                   const qlinq_wire_fec_header_t *h,
                                   ptls_iovec_t payload) {
  replace_hist_ctx_t *ctx = rig->filter_ctx;
  if (h->group_id == 0U && h->object_id == 0U && ctx->drop_obj0_sym0) {
    bool is_parity = (h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
                     (!(h->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) &&
                      h->symbol_index >= h->data_symbols);
    if (is_parity)
      return false;
    if (h->symbol_index == 0U) {
      if (!ctx->has_saved_sym0 && payload.len <= P2_MAX_PKT) {
        memcpy(ctx->saved_obj0_sym0.bytes, payload.base, payload.len);
        ctx->saved_obj0_sym0.len = payload.len;
        ctx->has_saved_sym0 = true;
      }
      return false;
    }
  }
  if (ctx->hold_evictors && h->group_id == 0U &&
      (h->object_id == 1U || h->object_id == 2U) && h->symbol_index == 0U)
    return false;
  return true;
}

static void test_assembler_replacement_preserves_high_partial_delivery(void) {
  p2_rig_t *rig = rig_create(19690, 1320, 2U, false, true);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p2-replace-partial-hist");
  rig_subscribe(rig, track);

  replace_hist_ctx_t rctx = {.drop_obj0_sym0 = true, .hold_evictors = true};
  rig->filter_ctx = &rctx;
  rig->filter = filter_replace_history;

  /* publish 4 x 4200 B records into block (0, 0) over 1320 B MTU (~1215 B
   * symbol -> 4 symbols per record, K = 16 > 8 initial open capacity); drop
   * symbol 0 so record 0 (symbols 0..3) stays incomplete while records 1..3
   * (symbols 4..15, including high indices 8..15) deliver early */
  uint8_t recs[4][4200];
  for (size_t i = 0; i < 4U; i++) {
    fill_pattern(recs[i], sizeof(recs[i]), (uint32_t)(1900U + i));
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = recs[i],
                        .size = sizeof(recs[i])};
    assert(transport_publish(rig->ep[0].transport, &obj));
  }
  /* 4th record reaches QLINQ_MAX_PENDING_GROUP_RECORDS and flushes (0, 0) */
  rig_step_ms(rig, 4, &track);
  assert(rctx.has_saved_sym0);
  assert(rig->delivered_count == 3U);

  /* evict (0, 0) by sending incomplete 2-symbol blocks (0, 1) and (0, 2) with
   * max_assemblers = 2; remember BLOCK_FRONTIER(0, 0, final_k = 16) too */
  for (uint64_t e = 0; e < 2U; e++) {
    uint8_t ev_rec[2000];
    fill_pattern(ev_rec, sizeof(ev_rec), (uint32_t)(1950U + e));
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = ev_rec,
                        .size = sizeof(ev_rec)};
    assert(transport_publish(rig->ep[0].transport, &obj));
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track);
    rig_step_ms(rig, 2, &track);
  }
  assert(rig->lost_events >= 1U);

  /* saved_obj0_sym0 was emitted early as an OPEN_BLOCK datagram (data_symbols
   * == 0) while BLOCK_FRONTIER(0, 0, final_k = 16) is already remembered in
   * sub_st->dedup; replaying saved_obj0_sym0 exercises replacement allocation
   * with remembered_k >= 12 + whole-object repair without re-emitting 1..3 */
  qlinq_wire_fec_header_t shdr;
  assert(qlinq_wire_decode_fec_header(rctx.saved_obj0_sym0.bytes,
                                      rctx.saved_obj0_sym0.len,
                                      &shdr) == QLINQ_WIRE_OK);
  assert((shdr.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0);
  transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
      &rig->ep[1].conn->receive_subscriptions, shdr.alias);
  assert(sub_st != NULL);
  assert(transport_dedup_lookup_frontier(&sub_st->dedup, 0U, 0U) >= 12U);
  assert(transport_dedup_partial_span(&sub_st->dedup, 0U, 0U) >= 12U);

  rctx.drop_obj0_sym0 = false;
  rctx.hold_evictors = false;
  rig->orig_rx_cb->cb(
      rig->orig_rx_cb, rig->ep[1].conn->quic,
      ptls_iovec_init(rctx.saved_obj0_sym0.bytes, rctx.saved_obj0_sym0.len));
  rig_step_ms(rig, 50, &track);

  /* count how many times each of the 4 records of (0, 0) was delivered */
  size_t seen_obj0[4] = {0};
  for (size_t d = 0; d < rig->delivered_count; d++) {
    if (rig->delivered_sizes[d] != sizeof(recs[0]))
      continue;
    for (size_t i = 0; i < 4U; i++) {
      if (memcmp(rig->delivered_copy[d], recs[i], sizeof(recs[i])) == 0)
        seen_obj0[i]++;
    }
  }
  for (size_t i = 0; i < 4U; i++)
    assert(seen_obj0[i] == 1U);

  rig->filter = NULL;
  rig_destroy(rig);
}

/* 20. group closure is binding for ordered delivery (0 -> 1 rejects seen 0,
 * and 0 -> 2 -> 1 / 1 -> 0 reject previously unseen groups behind max_gid) */
static void test_group_closure_binding_for_ordered_delivery(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    p2_rig_t *rig =
        rig_create((uint16_t)(19692 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-bind-close-rl" : "p2-bind-close-fx");
    if (!rateless) {
      qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                                   .reactive_repair = true};
      assert(transport_set_track_repair_policy(rig->ep[0].transport, &track,
                                               &pol));
      assert(transport_set_track_repair_policy(rig->ep[1].transport, &track,
                                               &pol));
    }
    rig_subscribe(rig, track);

    wire_id_log_t log = {0};
    rig->filter_ctx = &log;
    rig->filter = filter_log_wire_ids;

    uint8_t rec0[180], rec1[180], late0[180];
    fill_pattern(rec0, sizeof(rec0), 2001U);
    fill_pattern(rec1, sizeof(rec1), 2002U);
    fill_pattern(late0, sizeof(late0), 2003U);

    moq_object_t o0 = {
        .track_id = track, .group_id = 0, .data = rec0, .size = sizeof(rec0)};
    moq_object_t o1 = {
        .track_id = track, .group_id = 1, .data = rec1, .size = sizeof(rec1)};
    moq_object_t o0_late = {
        .track_id = track, .group_id = 0, .data = late0, .size = sizeof(late0)};

    assert(transport_publish(rig->ep[0].transport, &o0));
    /* advancing to group 1 flushes group 0 and buffers group 1; returning to
     * group 0 must already fail before group 1 is even flushed */
    assert(transport_publish(rig->ep[0].transport, &o1));
    assert(transport_publish_ex(rig->ep[0].transport, &o0_late) ==
           QLINQ_SEND_INVALID);
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track);
    rig_step_ms(rig, 15, &track);
    /* returning to closed group 0 after flush must also fail cleanly */
    size_t wire_after_g1 = log.seen_count;
    assert(transport_publish_ex(rig->ep[0].transport, &o0_late) ==
           QLINQ_SEND_INVALID);
    rig_step_ms(rig, 10, &track);
    assert(log.seen_count == wire_after_g1);

    assert(rig->delivered_count == 2U);
    assert(rig->delivered_gids[0] == 0U);
    assert(rig->delivered_gids[1] == 1U);
    assert(memcmp(rig->delivered_copy[0], rec0, sizeof(rec0)) == 0);
    assert(memcmp(rig->delivered_copy[1], rec1, sizeof(rec1)) == 0);
    assert(rig->reorder_lost == 0U);

    rig->filter = NULL;
    rig_destroy(rig);
  }

  /* previously unseen groups behind max_gid (0 -> 2 -> 1 and 1 -> 0) must also
   * be rejected on grouped tracks once ordered delivery has passed them */
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    p2_rig_t *rig =
        rig_create((uint16_t)(19694 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-unseen-past-rl" : "p2-unseen-past-fx");
    rig_subscribe(rig, track);

    uint8_t rec0[160], rec1[160], rec2[160];
    fill_pattern(rec0, sizeof(rec0), 2010U);
    fill_pattern(rec1, sizeof(rec1), 2011U);
    fill_pattern(rec2, sizeof(rec2), 2012U);

    moq_object_t o0 = {
        .track_id = track, .group_id = 0U, .data = rec0, .size = sizeof(rec0)};
    moq_object_t o1 = {
        .track_id = track, .group_id = 1U, .data = rec1, .size = sizeof(rec1)};
    moq_object_t o2 = {
        .track_id = track, .group_id = 2U, .data = rec2, .size = sizeof(rec2)};

    /* 0 -> 2 -> unseen 1 must fail both before and after flushing group 2 */
    assert(transport_publish(rig->ep[0].transport, &o0));
    assert(transport_publish(rig->ep[0].transport, &o2));
    assert(transport_publish_ex(rig->ep[0].transport, &o1) ==
           QLINQ_SEND_INVALID);
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track);
    rig_step_ms(rig, 20, &track);
    assert(transport_publish_ex(rig->ep[0].transport, &o1) ==
           QLINQ_SEND_INVALID);

    assert(rig->delivered_count == 2U);
    assert(rig->delivered_gids[0] == 0U);
    assert(rig->delivered_gids[1] == 2U);
    assert(memcmp(rig->delivered_copy[0], rec0, sizeof(rec0)) == 0);
    assert(memcmp(rig->delivered_copy[1], rec2, sizeof(rec2)) == 0);
    assert(rig->reorder_lost == 0U);

    /* starting a fresh grouped track at group 1 must also reject unseen 0 */
    moq_track_id_t track_hi = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-unseen-start1-rl" : "p2-unseen-start1-fx");
    rig_subscribe(rig, track_hi);
    moq_object_t hi1 = {.track_id = track_hi,
                        .group_id = 1U,
                        .data = rec1,
                        .size = sizeof(rec1)};
    moq_object_t hi0 = {.track_id = track_hi,
                        .group_id = 0U,
                        .data = rec0,
                        .size = sizeof(rec0)};
    assert(transport_publish(rig->ep[0].transport, &hi1));
    assert(transport_publish_ex(rig->ep[0].transport, &hi0) ==
           QLINQ_SEND_INVALID);
    while (!transport_publish_flush(rig->ep[0].transport))
      rig_step_ms(rig, 1, &track_hi);
    rig_step_ms(rig, 15, &track_hi);
    assert(transport_publish_ex(rig->ep[0].transport, &hi0) ==
           QLINQ_SEND_INVALID);

    rig_destroy(rig);
  }
}

/* 21. video retries remain sendable when path loss estimate increases after
 * partial subblock progress or pre-progress fixed_repair backpressure */
static void test_video_retry_sendable_on_loss_change(void) {
  /* part a: resume partially sent subblocked frame after p_ewma jumps 0->35% */
  {
    p2_rig_t *rig = rig_create(19696, 1200, 0, false, false);
    rig->ep[0].transport->limits.max_fec_record_bytes = 120000U;
    rig->ep[1].transport->limits.max_fec_record_bytes = 120000U;
    rig->ep[0].conn->negotiated_limits.max_fec_record_bytes = 120000U;
    rig->ep[1].conn->negotiated_limits.max_fec_record_bytes = 120000U;
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-vid-loss-resume");
    rig_subscribe(rig, track);

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t chunk = sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
    /* 96 source symbols -> 2 subblocks of 48 symbols at 0% loss; subblock 0
     * (49 datagrams) fits 64-slot queue while subblock 1 blocks */
    size_t frame_len = 96U * chunk;
    uint8_t *frame = malloc(frame_len);
    assert(frame != NULL);
    fill_pattern(frame, frame_len, 2101U);

    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = frame,
                        .size = frame_len,
                        .is_keyframe = true};
    assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
           QLINQ_SEND_WOULD_BLOCK);

    /* raise estimated loss to 35% before retry so 48 + unconstrained parity
     * exceeds 64 slots; retry must cap parity to queue ceiling and complete */
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.35));
    qlinq_send_result_t res = QLINQ_SEND_WOULD_BLOCK;
    for (unsigned retry = 0; retry < 20U && res == QLINQ_SEND_WOULD_BLOCK;
         retry++) {
      rig_step_ms(rig, 2, &track);
      res = transport_publish_ex(rig->ep[0].transport, &obj);
    }
    assert(res == QLINQ_SEND_SENT);
    rig_step_ms(rig, 30, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == frame_len &&
           memcmp(rig->delivered_copy[0], frame, frame_len) == 0);

    free(frame);
    rig_destroy(rig);
  }

  /* part b: pre-progress fixed_repair video retry transitions cleanly into
   * subblocking when loss rises, and extreme 95% loss stays <= 64 subblocks */
  {
    p2_rig_t *rig = rig_create(19697, 1200, 0, false, false);
    rig->ep[0].transport->limits.max_fec_record_bytes = 120000U;
    rig->ep[1].transport->limits.max_fec_record_bytes = 120000U;
    rig->ep[0].conn->negotiated_limits.max_fec_record_bytes = 120000U;
    rig->ep[1].conn->negotiated_limits.max_fec_record_bytes = 120000U;
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-vid-fixed-retry");
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                                 .reactive_repair = true};
    assert(
        transport_set_track_repair_policy(rig->ep[0].transport, &track, &pol));
    assert(
        transport_set_track_repair_policy(rig->ep[1].transport, &track, &pol));
    rig_subscribe(rig, track);

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    /* pre-fill 40 dummy datagrams so a 50-symbol un-subblocked frame blocks
     * with zero wire progress at 0% loss */
    uint8_t dummy = 0xff;
    ptls_iovec_t dvec = ptls_iovec_init(&dummy, 1);
    for (size_t i = 0; i < 40U; i++)
      quicly_send_datagram_frames_path(rig->ep[0].conn->quic, 0, &dvec, 1);

    size_t frame_len = 50U * sym_cap;
    uint8_t *frame = malloc(frame_len);
    assert(frame != NULL);
    fill_pattern(frame, frame_len, 2102U);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = frame,
                        .size = frame_len,
                        .is_keyframe = true};
    assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
           QLINQ_SEND_WOULD_BLOCK);

    /* increase loss to 35% so retry switches to subblocking without colliding
     * against an un-transmitted sent_cache reservation */
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.35));
    qlinq_send_result_t res = QLINQ_SEND_WOULD_BLOCK;
    for (unsigned retry = 0; retry < 25U && res == QLINQ_SEND_WOULD_BLOCK;
         retry++) {
      rig_step_ms(rig, 2, &track);
      res = transport_publish_ex(rig->ep[0].transport, &obj);
    }
    assert(res == QLINQ_SEND_SENT);
    rig_step_ms(rig, 30, &track);
    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == frame_len &&
           memcmp(rig->delivered_copy[0], frame, frame_len) == 0);
    free(frame);

    /* extreme 95% loss with 72-symbol frame stays <= 64 subblocks and sends */
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.95));
    size_t big_len = 72U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    uint8_t *big = malloc(big_len);
    assert(big != NULL);
    fill_pattern(big, big_len, 2103U);
    moq_object_t big_obj = {.track_id = track,
                            .group_id = 1,
                            .object_id = 0,
                            .data = big,
                            .size = big_len,
                            .is_keyframe = true};
    res = QLINQ_SEND_WOULD_BLOCK;
    for (unsigned retry = 0; retry < 80U && res == QLINQ_SEND_WOULD_BLOCK;
         retry++) {
      res = transport_publish_ex(rig->ep[0].transport, &big_obj);
      if (res == QLINQ_SEND_WOULD_BLOCK)
        rig_step_ms(rig, 2, &track);
    }
    assert(res == QLINQ_SEND_SENT);
    rig_step_ms(rig, 40, &track);
    assert(rig->delivered_count == 2U);
    assert(rig->delivered_sizes[1] == big_len &&
           memcmp(rig->delivered_copy[1], big, big_len) == 0);

    free(big);
    rig_destroy(rig);
  }
}

/* 22. group lifetime checks at UINT64_MAX do not wrap uint64_t arithmetic */
static void test_group_lifetime_uint64_max_no_overflow(void) {
  p2_rig_t *rig = rig_create(19698, 1472, 0, false, false);
  moq_track_id_t dtrack = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-u64max-data");
  moq_track_id_t vtrack = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-u64max-vid");
  rig_subscribe(rig, dtrack);
  rig_subscribe(rig, vtrack);

  uint8_t d0[128], d1[128], v0[300], v1[300];
  fill_pattern(d0, sizeof(d0), 2201U);
  fill_pattern(d1, sizeof(d1), 2202U);
  fill_pattern(v0, sizeof(v0), 2203U);
  fill_pattern(v1, sizeof(v1), 2204U);

  moq_object_t od_prev = {.track_id = dtrack,
                          .group_id = UINT64_MAX - 1U,
                          .data = d0,
                          .size = sizeof(d0)};
  moq_object_t od_max = {.track_id = dtrack,
                         .group_id = UINT64_MAX,
                         .data = d1,
                         .size = sizeof(d1)};
  moq_object_t od_old = {.track_id = dtrack,
                         .group_id = UINT64_MAX - 2U,
                         .data = d0,
                         .size = sizeof(d0)};
  assert(transport_publish(rig->ep[0].transport, &od_prev));
  assert(transport_publish(rig->ep[0].transport, &od_max));
  /* second record in UINT64_MAX must also pass track_group_within_lifetime */
  assert(transport_publish(rig->ep[0].transport, &od_max));
  while (!transport_publish_flush(rig->ep[0].transport))
    rig_step_ms(rig, 1, &dtrack);
  rig_step_ms(rig, 3, &dtrack);
  assert(transport_publish_ex(rig->ep[0].transport, &od_old) ==
         QLINQ_SEND_INVALID);

  moq_object_t ov_max = {.track_id = vtrack,
                         .group_id = UINT64_MAX,
                         .object_id = 0,
                         .data = v0,
                         .size = sizeof(v0)};
  moq_object_t ov_prev = {.track_id = vtrack,
                          .group_id = UINT64_MAX - 1U,
                          .object_id = 0,
                          .data = v1,
                          .size = sizeof(v1)};
  moq_object_t ov_old = {.track_id = vtrack,
                         .group_id = UINT64_MAX - 2U,
                         .object_id = 0,
                         .data = v0,
                         .size = sizeof(v0)};
  assert(transport_publish_ex(rig->ep[0].transport, &ov_max) ==
         QLINQ_SEND_SENT);
  assert(transport_publish_ex(rig->ep[0].transport, &ov_prev) ==
         QLINQ_SEND_SENT);
  assert(transport_publish_ex(rig->ep[0].transport, &ov_old) ==
         QLINQ_SEND_INVALID);

  rig_step_ms(rig, 20, &dtrack);
  assert(rig->delivered_count == 5U);

  rig_destroy(rig);
}

/* 23. an in-progress subblocked video frame remains sendable when a smaller-MTU
 * subscriber joins mid-frame, and subsequent frames adapt to the smaller MTU */
typedef struct {
  fixture_endpoint_t base;
  size_t rx_count;
  size_t last_size;
  uint8_t *last_copy;
} late_sub_ep_t;

static void on_late_sub_event(void *user, const transport_event_t *ev) {
  late_sub_ep_t *sub = user;
  if (ev->type == TRANSPORT_EVENT_OBJECT) {
    free(sub->last_copy);
    sub->last_copy = malloc(ev->object.size);
    assert(sub->last_copy != NULL);
    memcpy(sub->last_copy, ev->object.data, ev->object.size);
    sub->last_size = ev->object.size;
    sub->rx_count++;
    return;
  }
  fixture_event(&sub->base, ev);
}

static void test_in_progress_video_frame_smaller_mtu_subscriber_join(void) {
  p2_rig_t *rig = rig_create(19699, 1500, 0, false, false);
  rig->ep[0].transport->limits.max_fec_record_bytes = 200000U;
  rig->ep[1].transport->limits.max_fec_record_bytes = 200000U;
  rig->ep[0].conn->negotiated_limits.max_fec_record_bytes = 200000U;
  rig->ep[1].conn->negotiated_limits.max_fec_record_bytes = 200000U;

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-vid-small-mtu-join");
  rig_subscribe(rig, track);
  /* let native PMTU probe up to 1500 B on the original subscriber */
  for (unsigned i = 0; i < 2000U && transport_connection_datagram_symbol_size(
                                        rig->ep[0].conn) < 1350U;
       i++)
    rig_step_ms(rig, 5, &track);
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

  size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
  assert(sym_cap >= 1350U);
  size_t chunk = sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  /* 124 source symbols at ~1420 B -> 2 slices of 62 symbols (~87 KB per slice);
   * slice 0 queues 63 datagrams and slice 1 blocks (WOULD_BLOCK) */
  size_t frame0_len = 124U * chunk;
  uint8_t *frame0 = malloc(frame0_len);
  assert(frame0 != NULL);
  fill_pattern(frame0, frame0_len, 2301U);

  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = frame0,
                       .size = frame0_len,
                       .is_keyframe = true};
  assert(transport_publish_ex(rig->ep[0].transport, &obj0) ==
         QLINQ_SEND_WOULD_BLOCK);

  /* connect a second subscriber with a 1200 B UDP MTU (~1120 B symbol size, so
   * ~87 KB slice would require ~79 > 64 source symbols if re-packed at 1120 B)
   * before retrying the in-progress frame */
  sim_node_t node2 = {0};
  late_sub_ep_t sub2 = {0};
  transport_drive_host_t host2 = sim_host(&node2, &rig->net);
  transport_config_t cfg2 = transport_test_multipath_config(
      false, 19699, "127.0.0.3", NULL, "127.0.0.1", NULL, on_late_sub_event,
      &sub2);
  cfg2.drive_host = &host2;
  cfg2.ep.limits.max_udp_payload_bytes = 1200U;
  cfg2.ep.limits.max_fec_record_bytes = 200000U;
  node2.transport = sub2.base.transport = transport_drive_create(&cfg2);
  assert(node2.transport != NULL);

  for (unsigned i = 0; i < 1000U && !sub2.base.authenticated; i++)
    rig_step_ms(rig, 1, &track);
  assert(sub2.base.authenticated);

  size_t subs_before = rig->ep[0].subscriptions;
  assert(transport_subscribe(sub2.base.transport, track));
  for (unsigned i = 0; i < 500U && rig->ep[0].subscriptions <= subs_before; i++)
    rig_step_ms(rig, 1, &track);
  assert(rig->ep[0].subscriptions == subs_before + 1U);

  /* retry in-progress frame0: original subscriber must complete and deliver it
   * without wedging on the late 600 B subscriber */
  qlinq_send_result_t res0 = QLINQ_SEND_WOULD_BLOCK;
  for (unsigned retry = 0; retry < 20U && res0 == QLINQ_SEND_WOULD_BLOCK;
       retry++) {
    res0 = transport_publish_ex(rig->ep[0].transport, &obj0);
    if (res0 == QLINQ_SEND_WOULD_BLOCK)
      rig_step_ms(rig, 2, &track);
  }
  assert(res0 == QLINQ_SEND_SENT);
  rig_step_ms(rig, 30, &track);

  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == frame0_len &&
         memcmp(rig->delivered_copy[0], frame0, frame0_len) == 0);
  assert(sub2.rx_count == 0U);

  /* next frame re-plans from slice 0 at the 600 B cohort MTU and delivers to
   * both the original 1472 B subscriber and the new 600 B subscriber */
  size_t frame1_len = 50000U;
  uint8_t *frame1 = malloc(frame1_len);
  assert(frame1 != NULL);
  fill_pattern(frame1, frame1_len, 2302U);
  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 1,
                       .data = frame1,
                       .size = frame1_len,
                       .is_keyframe = true};
  qlinq_send_result_t res1 = QLINQ_SEND_WOULD_BLOCK;
  for (unsigned retry = 0; retry < 30U && res1 == QLINQ_SEND_WOULD_BLOCK;
       retry++) {
    res1 = transport_publish_ex(rig->ep[0].transport, &obj1);
    if (res1 == QLINQ_SEND_WOULD_BLOCK)
      rig_step_ms(rig, 2, &track);
  }
  assert(res1 == QLINQ_SEND_SENT);
  rig_step_ms(rig, 40, &track);

  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[1] == frame1_len &&
         memcmp(rig->delivered_copy[1], frame1, frame1_len) == 0);
  assert(sub2.rx_count == 1U);
  assert(sub2.last_size == frame1_len &&
         memcmp(sub2.last_copy, frame1, frame1_len) == 0);

  free(sub2.last_copy);
  transport_destroy(sub2.base.transport);
  free(frame1);
  free(frame0);
  rig_destroy(rig);
}

int main(void) {
  test_early_systematic_and_ordering();
  test_lost_last_source_and_all_parity_idle_tail();
  test_fixedrate_mtu_fragmentation_and_length_recovery();
  test_reordered_subblocks();
  test_forced_assembler_eviction();
  test_group_rollover_and_ring_wrap();
  test_random_and_burst_loss_zero_duplicates();
  test_ordered_group_tail_preservation();
  test_timer_closed_idle_block_frontier();
  test_unsent_frontier_retained_across_rollover();
  test_partial_dedup_ring_wrap_at_most_once();
  test_resume_partially_sent_video_frame();
  test_prearrival_block_frontier();
  test_unsubscribe_inflight_frontier_isolation();
  test_publisher_return_to_previous_group_no_oid_reuse();
  test_timer_first_idle_block_frontier();
  test_late_first_ordered_group_preserved();
  test_video_subblock_parity_headroom();
  test_assembler_replacement_preserves_high_partial_delivery();
  test_group_closure_binding_for_ordered_delivery();
  test_video_retry_sendable_on_loss_change();
  test_group_lifetime_uint64_max_no_overflow();
  test_in_progress_video_frame_smaller_mtu_subscriber_join();
  puts("===PHASE 2 DELIVERY OK===");
  return 0;
}
