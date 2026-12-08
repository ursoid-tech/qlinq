/* phase 2 gate tests: early systematic delivery, MTU fragmentation, & dedup */
#include "media_sim_fixture.h"

#include <stdio.h>

static void p2_subscribe(media_sim_rig_t *rig, moq_track_id_t track) {
  media_rig_subscribe_ex(rig, track, 20U);
}

static void p2_flush_all(media_sim_rig_t *rig, const moq_track_id_t *track) {
  while (!transport_publish_flush(rig->ep[0].transport))
    media_rig_step_ms_track(rig, 1, track);
}

static void p2_flush_grouped(media_sim_rig_t *rig,
                             const moq_track_id_t *track) {
  while (!transport_publish_flush_grouped(rig->ep[0].transport))
    media_rig_step_ms_track(rig, 1, track);
}

static void p2_set_reactive_track_policy(media_sim_rig_t *rig,
                                         const moq_track_id_t *track) {
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE,
                               .reactive_repair = true};
  assert(transport_set_track_repair_policy(rig->ep[0].transport, track, &pol));
  assert(transport_set_track_repair_policy(rig->ep[1].transport, track, &pol));
}

static void p2_set_max_fec_bytes(media_sim_rig_t *rig, size_t max_bytes) {
  rig->ep[0].transport->limits.max_fec_record_bytes = max_bytes;
  rig->ep[1].transport->limits.max_fec_record_bytes = max_bytes;
  rig->ep[0].conn->negotiated_limits.max_fec_record_bytes = max_bytes;
  rig->ep[1].conn->negotiated_limits.max_fec_record_bytes = max_bytes;
}

static qlinq_send_result_t p2_retry_publish(media_sim_rig_t *rig,
                                            const moq_object_t *obj,
                                            const moq_track_id_t *track,
                                            unsigned max_attempts) {
  qlinq_send_result_t res = QLINQ_SEND_WOULD_BLOCK;
  for (unsigned attempt = 0;
       attempt < max_attempts && res == QLINQ_SEND_WOULD_BLOCK; attempt++) {
    res = transport_publish_ex(rig->ep[0].transport, obj);
    if (res == QLINQ_SEND_WOULD_BLOCK)
      media_rig_step_ms_track(rig, 2, track);
  }
  return res;
}

/* 1. early systematic delivery, MULTI_RECORD coalescing, & stream ordering */
typedef struct {
  uint16_t drop_sym;
  bool hold_parity;
  media_saved_dgram_t held_parity[8];
  size_t held_parity_count;
  size_t seen_systematic_wire_lens[8];
  size_t seen_systematic_count;
} early_filter_t;

static bool filter_early_block(media_sim_rig_t *rig,
                               const qlinq_wire_fec_header_t *h,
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
    if (ctx->held_parity_count < 8U && payload.len <= MEDIA_MAX_PKT) {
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
    media_sim_rig_t *rig = media_rig_create_p2(19601, 1472, 0, false, false);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-unordered");
    p2_subscribe(rig, track);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.20f));

    early_filter_t fctx = {.drop_sym = 0, .hold_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t recs[3][500];
    for (uint32_t r = 0; r < 3; r++) {
      media_fill_pattern(recs[r], sizeof(recs[r]), r);
      qlinq_send_result_t sr =
          media_pub_ex(rig->ep[0].transport, track, 1, r, recs[r],
                       sizeof(recs[r]), QLINQ_DEADLINE_INHERIT, 0);
      assert(sr == QLINQ_SEND_BUFFERED || sr == QLINQ_SEND_SENT);
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms_track(rig, 3, &track);

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rig->delivered_count == 2U);
    assert(rx_st.ep.early_records_delivered == 2U);
    assert(rx_st.ep.fec_objects_recovered == 0U);
    assert(memcmp(rig->delivered_copy[0], recs[1], sizeof(recs[1])) == 0);
    assert(memcmp(rig->delivered_copy[1], recs[2], sizeof(recs[2])) == 0);
    assert(fctx.seen_systematic_count >= 2U &&
           fctx.seen_systematic_wire_lens[0] ==
               QLINQ_WIRE_SYMBOL_FRAME_SIZE + 500U);
    assert(fctx.held_parity_count >= 1U);

    /* release 1 parity symbol -> decodes only missing record 0, 0 duplicates */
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
    media_rig_destroy(rig);
  }

  /* 1b. ordered == true: symbol 0 emits immediately while block is open,
   * symbol 2 buffers behind missing symbol 1 until parity completes (0,1,2) */
  {
    media_sim_rig_t *rig = media_rig_create_p2(19602, 1472, 0, true, false);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-ordered");
    p2_subscribe(rig, track);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.20f));

    early_filter_t fctx = {.drop_sym = 1, .hold_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t recs[3][480];
    for (uint32_t r = 0; r < 3; r++) {
      media_fill_pattern(recs[r], sizeof(recs[r]), 10U + r);
      media_pub(rig->ep[0].transport, track, 0, r, recs[r], sizeof(recs[r]),
                QLINQ_DEADLINE_INHERIT, 0);
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms_track(rig, 3, &track);

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.early_records_delivered == 2U);
    assert(rig->delivered_count == 1U);
    assert(memcmp(rig->delivered_copy[0], recs[0], sizeof(recs[0])) == 0);
    assert(qlinq_reorder_has_pending(&rig->reorder_storage));

    assert(fctx.held_parity_count >= 1U);
    rig->filter = NULL;
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(fctx.held_parity[0].bytes, fctx.held_parity[0].len),
        false);
    assert(rig->delivered_count == 3U);
    assert(!qlinq_reorder_has_pending(&rig->reorder_storage));
    assert(memcmp(rig->delivered_copy[1], recs[1], sizeof(recs[1])) == 0);
    assert(memcmp(rig->delivered_copy[2], recs[2], sizeof(recs[2])) == 0);

    /* 1c. same-turn MULTI_RECORD coalescing unpacks 3 whole records cleanly */
    media_rig_clear_deliveries(rig);
    memset(&fctx, 0, sizeof(fctx));
    fctx.drop_sym = UINT16_MAX;
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t tiny0[100], tiny1[120], tiny2[140];
    media_fill_pattern(tiny0, sizeof(tiny0), 100U);
    media_fill_pattern(tiny1, sizeof(tiny1), 101U);
    media_fill_pattern(tiny2, sizeof(tiny2), 102U);
    const uint8_t *ptrs[3] = {tiny0, tiny1, tiny2};
    const size_t lens[3] = {sizeof(tiny0), sizeof(tiny1), sizeof(tiny2)};
    for (size_t r = 0; r < 3; r++) {
      media_pub(rig->ep[0].transport, track, 0, 20U + r, ptrs[r], lens[r],
                QLINQ_DEADLINE_INHERIT, 0);
    }
    media_rig_step_ms_track(rig, 5, &track);
    assert(fctx.seen_systematic_count == 1U &&
           fctx.seen_systematic_wire_lens[0] ==
               QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                   3U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + 360U);
    assert(rig->delivered_count == 3U);
    for (size_t r = 0; r < 3; r++) {
      assert(rig->delivered_sizes[r] == lens[r] &&
             memcmp(rig->delivered_copy[r], ptrs[r], lens[r]) == 0);
    }
    media_rig_destroy(rig);
  }
}

/* 2. lost last source symbol + lost all parity before idle (M >= 1 & M == 0) */
typedef struct {
  uint16_t last_source_sym;
  bool dropped_once;
} idle_tail_filter_t;

static bool filter_drop_last_and_all_parity(media_sim_rig_t *rig,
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
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19610 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-tail-m0" : "p2-tail-m1");
    if (!rateless) {
      p2_set_reactive_track_policy(rig, &track);
      assert(transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0,
                                       0.25f));
    }
    p2_subscribe(rig, track);

    idle_tail_filter_t fctx = {.last_source_sym = 2, .dropped_once = false};
    rig->filter_ctx = &fctx;
    rig->filter = filter_drop_last_and_all_parity;

    uint8_t recs[3][400];
    for (uint32_t r = 0; r < 3; r++) {
      media_fill_pattern(recs[r], sizeof(recs[r]), 200U + r);
      media_pub(rig->ep[0].transport, track, 0, r, recs[r], sizeof(recs[r]),
                QLINQ_DEADLINE_INHERIT, 0);
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }

    /* pure idle tail: timer closes block and emits BLOCK_FRONTIER(final_k=3) */
    media_rig_step_ms_track(rig, 15, &track);
    assert(fctx.dropped_once);
    assert(rig->delivered_count >= 2U);
    rig->filter = NULL;
    media_rig_step_ms_track(rig, 150, &track);

    assert(rig->delivered_count == 3U);
    for (size_t r = 0; r < 3; r++) {
      assert(rig->delivered_sizes[r] == sizeof(recs[r]) &&
             memcmp(rig->delivered_copy[r], recs[r], sizeof(recs[r])) == 0);
    }
    media_rig_destroy(rig);
  }
}

/* 3. 1,380 B record over ~1,348 B symbol path with proactive parity recovery */
typedef struct {
  uint16_t drop_sym;
  size_t max_symbol_size_seen;
} frag_filter_t;

static bool filter_drop_one_frag(media_sim_rig_t *rig,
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
  media_sim_rig_t *rig = media_rig_create_p2(19620, 1426, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-frag-1380");
  p2_subscribe(rig, track);
  size_t sym_cap = transport_get_datagram_symbol_size(rig->ep[0].transport);
  assert(sym_cap >= 1100U && sym_cap < 1380U);
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.25f));

  uint8_t pkt_a[1380], pkt_b[1380];
  media_fill_pattern(pkt_a, sizeof(pkt_a), 301U);
  media_fill_pattern(pkt_b, sizeof(pkt_b), 302U);
  /* trailing 32 zero bytes verify length_recovery preserves 0x00 bytes */
  memset(pkt_a + sizeof(pkt_a) - 32U, 0, 32U);
  memset(pkt_b + sizeof(pkt_b) - 32U, 0, 32U);

  frag_filter_t fctx = {.drop_sym = 0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_one_frag;
  media_pub(rig->ep[0].transport, track, 1, 0, pkt_a, sizeof(pkt_a),
            QLINQ_DEADLINE_INHERIT, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms_track(rig, 15, &track);

  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(pkt_a));
  assert(memcmp(rig->delivered_copy[0], pkt_a, sizeof(pkt_a)) == 0);

  fctx.drop_sym = 1;
  media_pub(rig->ep[0].transport, track, 1, 1, pkt_b, sizeof(pkt_b),
            QLINQ_DEADLINE_INHERIT, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms_track(rig, 15, &track);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[1] == sizeof(pkt_b));
  assert(memcmp(rig->delivered_copy[1], pkt_b, sizeof(pkt_b)) == 0);
  assert(rx_st.ep.fec_objects_decoded == 2U);
  assert(rx_st.ep.malformed_datagrams == 0U);
  media_rig_destroy(rig);
}

/* 4. reordered frame sub-blocks & duplicate sub-block suppression */
typedef struct {
  media_saved_dgram_t by_oid[3][16];
  size_t counts[3];
} subblock_capture_t;

static bool filter_capture_subblocks(media_sim_rig_t *rig,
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

static void replay_subblock(media_sim_rig_t *rig, const subblock_capture_t *cap,
                            size_t oid) {
  for (size_t i = 0; i < cap->counts[oid]; i++) {
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(cap->by_oid[oid][i].bytes, cap->by_oid[oid][i].len),
        false);
  }
}

static void test_reordered_subblocks(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19630, 1472, 0, false, false);
  rig->ep[0].transport->subblock_max_source_symbols = 4U;
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-subblock-video");
  p2_subscribe(rig, track);

  subblock_capture_t cap = {0};
  rig->filter_ctx = &cap;
  rig->filter = filter_capture_subblocks;

  uint8_t frame[12000];
  media_fill_pattern(frame, sizeof(frame), 4242U);
  moq_object_t obj = {.track_id = track,
                      .group_id = 7,
                      .object_id = 55,
                      .data = frame,
                      .size = sizeof(frame),
                      .is_keyframe = true};
  assert(transport_publish_ex(rig->ep[0].transport, &obj) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 10, &track);
  assert(cap.counts[0] >= 3U && cap.counts[1] >= 3U && cap.counts[2] >= 1U);
  assert(rig->delivered_count == 0U);

  rig->filter = NULL;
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

  replay_subblock(rig, &cap, 0);
  assert(rig->delivered_count == 1U);
  transport_stats_t st;
  assert(transport_get_stats(rig->ep[1].transport, &st));
  assert(st.fec_duplicate_objects_suppressed >= 2U);
  assert(st.ep.malformed_datagrams == 0U);
  media_rig_destroy(rig);
}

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

/* 5. forced assembler eviction after partial early delivery */
static void test_forced_assembler_eviction(void) {
  /* 5a. fixedrate: eviction is terminal; late resends produce 0 duplicates */
  {
    media_sim_rig_t *rig = media_rig_create_p2(19640, 1472, 2U, false, false);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-evict-fixed");
    p2_subscribe(rig, track);
    uint8_t alias = 0;
    assert(transport_subscriptions_find_alias(
               &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

    const uint8_t r0[] = "fixed-early-0";
    const uint8_t r1[] = "fixed-late-1";
    const uint8_t dummy[] = "evictor";
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 0, 0, 64, true, false,
                         QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    assert(rig->delivered_count == 1U &&
           memcmp(rig->delivered_copy[0], r0, sizeof(r0)) == 0);

    media_rig_step_ms_track(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 1, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    media_rig_step_ms_track(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 2, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    assert(rig->lost_events == 1U && rig->last_loss_terminal);

    for (uint64_t oid = 3; oid < 270; oid++) {
      inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 0, 1, 1, 64, false,
                           true, QLINQ_WIRE_SYM_WHOLE, dummy,
                           (uint16_t)sizeof(dummy));
    }
    size_t count_before = rig->delivered_count;
    transport_stats_t st_before, st_after;
    assert(transport_get_stats(rig->ep[1].transport, &st_before));

    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64, false,
                         false, QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_WHOLE, r1, (uint16_t)sizeof(r1));
    assert(rig->delivered_count == count_before);
    assert(transport_get_stats(rig->ep[1].transport, &st_after));
    assert(st_after.fec_duplicate_objects_suppressed >=
           st_before.fec_duplicate_objects_suppressed + 2U);
    media_rig_destroy(rig);
  }

  /* 5b. rateless: non-terminal eviction preserves partial_delivery mask */
  {
    media_sim_rig_t *rig = media_rig_create_p2(19641, 1472, 2U, false, true);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p2-evict-rateless");
    p2_subscribe(rig, track);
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

    media_rig_step_ms_track(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 1, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    media_rig_step_ms_track(rig, 2, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 2, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_FRAG_END, dummy,
                         (uint16_t)sizeof(dummy));
    assert(rig->lost_events == 1U && !rig->last_loss_terminal);

    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64, false,
                         false, QLINQ_WIRE_SYM_WHOLE, r0, (uint16_t)sizeof(r0));
    assert(rig->delivered_count == 1U);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64, false, true,
                         QLINQ_WIRE_SYM_WHOLE, r1, (uint16_t)sizeof(r1));
    assert(rig->delivered_count == 2U);
    assert(rig->delivered_sizes[1] == sizeof(r1) &&
           memcmp(rig->delivered_copy[1], r1, sizeof(r1)) == 0);
    media_rig_destroy(rig);
  }
}

/* 6. group rollover + completed_objects ring wrap + G=2 active group horizon */
static void test_group_rollover_and_ring_wrap(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19650, 1472, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-group-rollover");
  p2_subscribe(rig, track);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

  const uint8_t g0_rec[] = "group0-obj0";
  const uint8_t g1_rec0[] = "group1-obj0";
  const uint8_t g1_tail[] = "group1-inflight-tail";
  const uint8_t g2_rec0[] = "group2-obj0";
  const uint8_t filler[] = "ring-wrap";

  inject_framed_symbol(rig->ep[1].conn, alias, 0, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g0_rec, (uint16_t)sizeof(g0_rec));
  assert(rig->delivered_count == 1U);

  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g1_rec0,
                       (uint16_t)sizeof(g1_rec0));
  assert(rig->delivered_count == 2U && rig->delivered_gids[1] == 1U &&
         rig->delivered_oids[1] == 0U &&
         memcmp(rig->delivered_copy[1], g1_rec0, sizeof(g1_rec0)) == 0);

  for (uint64_t oid = 1; oid <= 300U; oid++) {
    inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 0, 1, 1, 64, false,
                         true, QLINQ_WIRE_SYM_WHOLE, filler,
                         (uint16_t)sizeof(filler));
  }
  size_t after_g1 = rig->delivered_count;
  assert(after_g1 == 302U);

  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g1_rec0,
                       (uint16_t)sizeof(g1_rec0));
  assert(rig->delivered_count == after_g1);

  inject_framed_symbol(rig->ep[1].conn, alias, 2, 0, 0, 1, 1, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, g2_rec0,
                       (uint16_t)sizeof(g2_rec0));
  assert(rig->delivered_count == after_g1 + 1U &&
         rig->delivered_gids[after_g1] == 2U &&
         rig->delivered_oids[after_g1] == 0U);

  inject_framed_symbol(rig->ep[1].conn, alias, 1, 301U, 0, 1, 1, 64, false,
                       true, QLINQ_WIRE_SYM_WHOLE, g1_tail,
                       (uint16_t)sizeof(g1_tail));
  assert(rig->delivered_count == after_g1 + 2U &&
         rig->delivered_gids[after_g1 + 1U] == 1U &&
         rig->delivered_oids[after_g1 + 1U] == 301U);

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
  media_rig_destroy(rig);
}

/* 7. random loss + burst loss across mixed sub-MTU & fragmented records */
static void test_random_and_burst_loss_zero_duplicates(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19660 + mode), 1426, 0, false, rateless);
    rig->net.delay_ns = 3ULL * MEDIA_MS;
    rig->net.rng = 0x51525354U + (uint32_t)mode;
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-loss-rateless" : "p2-loss-fixed");
    if (!rateless)
      p2_set_reactive_track_policy(rig, &track);
    p2_subscribe(rig, track);

    rig->net.loss_per_mille = 50U;
    enum { NREC = 96 };
    size_t expected_sizes[NREC];
    uint8_t expected_bufs[NREC][1380];
    for (uint32_t i = 0; i < NREC; i++) {
      size_t sz = (i % 5U == 0U)   ? 1380U
                  : (i % 3U == 0U) ? 96U
                                   : (300U + (i * 19U) % 700U);
      expected_sizes[i] = sz;
      media_fill_pattern(expected_bufs[i], sz, i);
      if (i == 40U)
        rig->nodes[0].drop_until_ns = rig->net.now_ns + 8ULL * MEDIA_MS;

      moq_object_t obj = media_make_obj(
          track, (i >= 48U) ? 1U : 0U, (i >= 48U) ? (i - 48U) : i,
          expected_bufs[i], sz, QLINQ_DEADLINE_INHERIT, 0);
      for (unsigned retry = 0; retry < 200; retry++) {
        qlinq_send_result_t sr =
            transport_publish_ex(rig->ep[0].transport, &obj);
        if (sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED)
          break;
        media_rig_step_ms_track(rig, 1, &track);
      }
      if (i % 2U == 1U)
        media_rig_step_ms_track(rig, 1, &track);
    }

    rig->net.loss_per_mille = 0;
    if (rateless)
      assert(transport_finish_track(rig->ep[0].transport, track));
    else
      assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms_track(rig, 1000, &track);

    bool seen[NREC] = {0};
    for (size_t d = 0; d < rig->delivered_count; d++) {
      assert(rig->delivered_sizes[d] >= 4U);
      const uint8_t *p = rig->delivered_copy[d];
      uint32_t id = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                    ((uint32_t)p[2] << 8) | (uint32_t)p[3];
      assert(id < NREC);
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
    media_rig_destroy(rig);
  }
}

/* 8. ordered group rollover preserves previous group's buffered & in-flight
 * tail */
typedef struct {
  uint64_t hold_gid;
  uint64_t hold_oid;
  bool active;
  media_saved_dgram_t held[16];
  size_t held_count;
} hold_oid_filter_t;

static bool filter_hold_group_oid(media_sim_rig_t *rig,
                                  const qlinq_wire_fec_header_t *h,
                                  ptls_iovec_t payload) {
  hold_oid_filter_t *ctx = rig->filter_ctx;
  if (ctx->active && h->group_id == ctx->hold_gid &&
      h->object_id == ctx->hold_oid) {
    if (ctx->held_count < 16U && payload.len <= MEDIA_MAX_PKT) {
      memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
      ctx->held[ctx->held_count].len = payload.len;
      ctx->held_count++;
    }
    return false;
  }
  return true;
}

static void replay_held_dgrams(media_sim_rig_t *rig, hold_oid_filter_t *ctx) {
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
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19670 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-tail-rateless" : "p2-tail-fixed");
    p2_subscribe(rig, track);

    uint8_t recs[6][256];
    for (uint32_t i = 0; i < 6U; i++)
      media_fill_pattern(recs[i], sizeof(recs[i]), 800U + i);

    hold_oid_filter_t hctx = {.hold_gid = 0, .hold_oid = 1, .active = true};
    rig->filter_ctx = &hctx;
    rig->filter = filter_hold_group_oid;

    for (uint32_t i = 0; i < 3U; i++) {
      media_pub(rig->ep[0].transport, track, 0, i, recs[i], sizeof(recs[i]),
                QLINQ_DEADLINE_INHERIT, 0);
      p2_flush_grouped(rig, &track);
    }
    for (uint32_t i = 0; i < 2U; i++) {
      media_pub(rig->ep[0].transport, track, 1, i, recs[3U + i],
                sizeof(recs[3U + i]), QLINQ_DEADLINE_INHERIT, 0);
      p2_flush_grouped(rig, &track);
    }
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_gids[0] == 0U &&
           memcmp(rig->delivered_copy[0], recs[0], sizeof(recs[0])) == 0);
    assert(hctx.held_count >= 1U);

    hctx.active = false;
    replay_held_dgrams(rig, &hctx);
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 5U);
    for (size_t i = 0; i < 5U; i++) {
      uint64_t exp_gid = i < 3U ? 0U : 1U;
      assert(rig->delivered_gids[i] == exp_gid);
      assert(memcmp(rig->delivered_copy[i], recs[i], sizeof(recs[i])) == 0);
    }

    uint8_t g1_tail[256];
    media_fill_pattern(g1_tail, sizeof(g1_tail), 899U);
    hctx.hold_gid = 1U;
    hctx.hold_oid = 2U;
    hctx.active = true;

    media_pub(rig->ep[0].transport, track, 1, 2, g1_tail, sizeof(g1_tail),
              QLINQ_DEADLINE_INHERIT, 0);
    assert(transport_publish_flush_grouped(rig->ep[0].transport));

    media_pub(rig->ep[0].transport, track, 2, 0, recs[5], sizeof(recs[5]),
              QLINQ_DEADLINE_INHERIT, 0);
    p2_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 5U);
    assert(hctx.held_count >= 1U);

    hctx.active = false;
    replay_held_dgrams(rig, &hctx);
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 7U);
    assert(rig->delivered_gids[5] == 1U &&
           memcmp(rig->delivered_copy[5], g1_tail, sizeof(g1_tail)) == 0);
    assert(rig->delivered_gids[6] == 2U &&
           memcmp(rig->delivered_copy[6], recs[5], sizeof(recs[5])) == 0);

    rig->filter = NULL;
    media_rig_destroy(rig);
  }
}

/* 9. timer-closed idle block immediately transmits BLOCK_FRONTIER */
typedef struct {
  bool dropped_once;
} drop_sym1_once_t;

static bool filter_drop_sym1_once(media_sim_rig_t *rig,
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
  media_sim_rig_t *rig = media_rig_create_p2(19675, 1426, 0, false, true);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p2-idle-timer-frontier");
  p2_subscribe(rig, track);

  drop_sym1_once_t fctx = {0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym1_once;

  transport_stats_t st_before;
  assert(transport_get_stats(rig->ep[1].transport, &st_before));

  uint8_t payload[1380];
  media_fill_pattern(payload, sizeof(payload), 910U);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, payload,
                      sizeof(payload), QLINQ_DEADLINE_INHERIT,
                      0) == QLINQ_SEND_BUFFERED);

  media_rig_step_ms_track(rig, 4, &track);
  assert(fctx.dropped_once);

  transport_stats_t st_mid;
  assert(transport_get_stats(rig->ep[1].transport, &st_mid));
  assert(st_mid.ep.stream_frames_received >
         st_before.ep.stream_frames_received);

  media_rig_step_ms_track(rig, 60, &track);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(payload) &&
         memcmp(rig->delivered_copy[0], payload, sizeof(payload)) == 0);

  rig->filter = NULL;
  media_rig_destroy(rig);
}

/* 10. unsent BLOCK_FRONTIER is retained across group rollover */
static void test_unsent_frontier_retained_across_rollover(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19676, 1426, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-rollover-frontier");
  p2_set_reactive_track_policy(rig, &track);
  p2_subscribe(rig, track);
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.0f));

  drop_sym1_once_t fctx = {0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym1_once;

  uint8_t rec_g0[1380], rec_g1[200];
  media_fill_pattern(rec_g0, sizeof(rec_g0), 920U);
  media_fill_pattern(rec_g1, sizeof(rec_g1), 921U);

  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, rec_g0, sizeof(rec_g0),
                      QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_BUFFERED);
  sim_advance(&rig->net, 400000ULL);
  sim_advance(&rig->net, 1100000ULL);
  assert(fctx.dropped_once);

  size_t saved_mem = rig->ep[0].transport->limits.max_stream_egress_bytes;
  size_t saved_ep_mem =
      rig->ep[0].transport->limits.max_total_stream_egress_bytes;
  rig->ep[0].transport->limits.max_stream_egress_bytes = 1U;
  rig->ep[0].transport->limits.max_total_stream_egress_bytes = 1U;

  assert(media_pub_ex(rig->ep[0].transport, track, 1, 0, rec_g1, sizeof(rec_g1),
                      QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(rig->ep[0].transport));

  bool found_retained = false;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    const transport_fec_track_state_t *ts =
        &rig->ep[0].transport->fec_tracks[i];
    if (ts->active &&
        transport_fec_track_active_group_const(ts)->group_id == 1U &&
        ts->pending_frontier_count >= 1U)
      found_retained = true;
  }
  assert(found_retained);

  rig->ep[0].transport->limits.max_stream_egress_bytes = saved_mem;
  rig->ep[0].transport->limits.max_total_stream_egress_bytes = saved_ep_mem;
  media_rig_step_ms_track(rig, 80, &track);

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
  media_rig_destroy(rig);
}

/* 11. partial dedup ring wrap promotes displaced entry to terminal (0 dups) */
static void test_partial_dedup_ring_wrap_at_most_once(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19677, 1472, 2U, false, true);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p2-partial-wrap");
  p2_subscribe(rig, track);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

  const uint8_t target_r0[] = "wrapped-early-0";
  const uint8_t target_r1[] = "wrapped-late-1";
  const uint8_t tail_r0[] = "recent-early-0";
  const uint8_t tail_r1[] = "recent-repaired-1";
  const uint8_t evict_sym[] = "partial-early";
  const uint8_t flush_sym[] = "flush-evictor";

  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 0, 0, 64, true, false,
                       QLINQ_WIRE_SYM_WHOLE, target_r0,
                       (uint16_t)sizeof(target_r0));
  assert(rig->delivered_count == 1U);

  for (uint64_t oid = 1; oid <= 70U; oid++) {
    media_rig_step_ms_track(rig, 1, &track);
    const uint8_t *p = (oid == 70U) ? tail_r0 : evict_sym;
    uint16_t plen =
        (uint16_t)((oid == 70U) ? sizeof(tail_r0) : sizeof(evict_sym));
    inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 0, 0, 0, 64, true,
                         false, QLINQ_WIRE_SYM_WHOLE, p, plen);
  }
  for (uint64_t oid = 71U; oid <= 72U; oid++) {
    media_rig_step_ms_track(rig, 1, &track);
    inject_framed_symbol(rig->ep[1].conn, alias, 1, oid, 1, 2, 2, 64, false,
                         true, QLINQ_WIRE_SYM_FRAG_END, flush_sym,
                         (uint16_t)sizeof(flush_sym));
  }

  size_t before_late = rig->delivered_count;
  assert(before_late == 71U);

  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64, false, false,
                       QLINQ_WIRE_SYM_WHOLE, target_r0,
                       (uint16_t)sizeof(target_r0));
  inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64, false, true,
                       QLINQ_WIRE_SYM_WHOLE, target_r1,
                       (uint16_t)sizeof(target_r1));
  assert(rig->delivered_count == before_late);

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
  media_rig_destroy(rig);
}

/* 12. resume partially sent multi-subblock video frames across backpressure */
static void fill_quic_datagram_queues(quicly_conn_t *quic,
                                      const uint8_t *pad_pkt, size_t pad_len,
                                      size_t leave_free_path0) {
  for (size_t qp = 0; qp < TRANSPORT_MAX_SEND_PATHS; qp++) {
    if (!quicly_is_path_available(quic, qp))
      continue;
    size_t pcap = quicly_get_max_datagram_frames_path(quic, qp);
    size_t keep = (qp == 0U) ? leave_free_path0 : 0U;
    while (quicly_get_num_datagram_frames_path(quic, qp) + keep < pcap) {
      ptls_iovec_t iov = ptls_iovec_init(pad_pkt, pad_len);
      quicly_send_datagram_frames_path(quic, qp, &iov, 1);
    }
  }
}

static void test_resume_partially_sent_video_frame(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19678, 1472, 0, false, false);
  rig->ep[0].transport->subblock_max_source_symbols = 10U;
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-resume-video");
  p2_subscribe(rig, track);

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  assert(sconn != NULL && sconn->quic != NULL);
  assert(quicly_get_max_datagram_frames_path(sconn->quic, 0) >= 32U);

  enum { VFRAME_BYTES = 60000 };
  uint8_t *frame = malloc(VFRAME_BYTES);
  assert(frame != NULL);
  media_fill_pattern(frame, VFRAME_BYTES, 1200U);

  moq_object_t obj = {.track_id = track,
                      .group_id = 4,
                      .object_id = 0,
                      .data = frame,
                      .size = VFRAME_BYTES,
                      .is_keyframe = true};

  uint8_t pad_telemetry[QLINQ_WIRE_TELEMETRY_SIZE] = {0};
  qlinq_wire_telemetry_t tframe = {
      .path_id = 0, .send_time_ns = 1, .recv_time_ns = 2};
  assert(qlinq_wire_encode_telemetry(pad_telemetry, sizeof(pad_telemetry),
                                     &tframe) == QLINQ_WIRE_OK);

  /* 12a. full queue at b == 0 must return WOULD_BLOCK without leaking oid 0 */
  fill_quic_datagram_queues(sconn->quic, pad_telemetry, sizeof(pad_telemetry),
                            0U);
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_WOULD_BLOCK);
  media_rig_step_ms_track(rig, 5, &track);

  /* 12b. leave room for 1 sub-block on path 0 so sub-block 1 blocks */
  fill_quic_datagram_queues(sconn->quic, pad_telemetry, sizeof(pad_telemetry),
                            15U);
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_WOULD_BLOCK);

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

  assert(p2_retry_publish(rig, &obj, &track, 50U) == QLINQ_SEND_SENT);
  assert(!vts->subblock_resume.active);
  assert(transport_fec_track_active_group_const(vts)->next_object_id ==
         (uint64_t)total_sb);

  media_rig_step_ms_track(rig, 20, &track);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_gids[0] == 4U && rig->delivered_oids[0] == 0U);
  assert(rig->delivered_sizes[0] == VFRAME_BYTES &&
         memcmp(rig->delivered_copy[0], frame, VFRAME_BYTES) == 0);

  free(frame);
  media_rig_destroy(rig);
}

/* 13. remember a BLOCK_FRONTIER that arrives before its OPEN_BLOCK datagrams */
typedef struct {
  bool hold_all;
  media_saved_dgram_t held[8];
  size_t held_count;
} hold_open_dgrams_t;

static bool filter_hold_open_dgrams(media_sim_rig_t *rig,
                                    const qlinq_wire_fec_header_t *h,
                                    ptls_iovec_t payload) {
  hold_open_dgrams_t *ctx = rig->filter_ctx;
  if (ctx->hold_all && h->group_id == 3U && h->object_id == 0U) {
    assert(ctx->held_count < 8U && payload.len <= MEDIA_MAX_PKT);
    memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
    ctx->held[ctx->held_count].len = payload.len;
    ctx->held_count++;
    return false;
  }
  return true;
}

static void test_prearrival_block_frontier(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19679, 1426, 0, false, true);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p2-prearrival-frontier");
  p2_subscribe(rig, track);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);

  hold_open_dgrams_t hctx = {.hold_all = true};
  rig->filter_ctx = &hctx;
  rig->filter = filter_hold_open_dgrams;

  transport_stats_t st0, st1, st2;
  assert(transport_get_stats(rig->ep[1].transport, &st0));

  uint8_t rec[1380];
  media_fill_pattern(rec, sizeof(rec), 1300U);
  assert(media_pub_ex(rig->ep[0].transport, track, 3, 0, rec, sizeof(rec),
                      QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  media_rig_step_ms_track(rig, 5, &track);
  assert(hctx.held_count == 2U);
  assert(transport_find_assembler(rig->ep[1].conn, alias, 3U, 0U) == NULL);
  assert(transport_get_stats(rig->ep[1].transport, &st1));
  assert(st1.ep.stream_frames_received > st0.ep.stream_frames_received);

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

  media_rig_destroy(rig);
}

/* 14. unsubscribe retires grouped aliases against in-flight BLOCK_FRONTIER */
static void test_unsubscribe_inflight_frontier_isolation(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19680, 1472, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-unsub-frontier");
  p2_subscribe(rig, track);

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  transport_conn_t *cconn = rig->ep[1].conn;
  assert(sconn != NULL && cconn != NULL);
  uint8_t old_alias = 0;
  assert(transport_subscriptions_find_alias(&cconn->receive_subscriptions,
                                            &track, &old_alias) == 0);

  assert(transport_stream_write_block_frontier_frame(
      sconn->stream, old_alias, 0, 0, 2, false, 0, QLINQ_WIRE_BUDGET_NONE));
  assert(transport_unsubscribe(rig->ep[1].transport, track));

  moq_track_id_t rel_track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "p2-after-unsub-rel");
  assert(transport_subscribe(rig->ep[1].transport, rel_track));
  uint8_t rel_alias = 0;
  assert(transport_subscriptions_find_alias(&cconn->receive_subscriptions,
                                            &rel_track, &rel_alias) == 0);
  assert(rel_alias != old_alias);

  media_rig_step_ms(rig, 30);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING);

  const uint8_t msg[] = "reliable-after-frontier-unsub";
  media_pub(rig->ep[0].transport, rel_track, 0, 0, msg, sizeof(msg),
            QLINQ_DEADLINE_INHERIT, 0);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 1U &&
         memcmp(rig->delivered_copy[0], msg, sizeof(msg)) == 0);
  media_rig_destroy(rig);
}

/* 15. returning to a previous group never reuses coding object IDs */
typedef struct {
  uint64_t seen_gids[64];
  uint64_t seen_oids[64];
  size_t seen_count;
} wire_id_log_t;

static bool filter_log_wire_ids(media_sim_rig_t *rig,
                                const qlinq_wire_fec_header_t *h,
                                ptls_iovec_t payload) {
  (void)payload;
  wire_id_log_t *log = rig->filter_ctx;
  if (h->symbol_index == 0U && (h->flags & QLINQ_WIRE_FEC_FLAG_PARITY) == 0 &&
      log->seen_count < 64U) {
    for (size_t i = 0; i < log->seen_count; i++) {
      assert(!(log->seen_gids[i] == h->group_id &&
               log->seen_oids[i] == h->object_id));
    }
    log->seen_gids[log->seen_count] = h->group_id;
    log->seen_oids[log->seen_count] = h->object_id;
    log->seen_count++;
  }
  return true;
}

static void test_publisher_return_to_previous_group_no_oid_reuse(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19681 + mode), 1200, 0, false, rateless);
    rig->ep[0].transport->subblock_max_source_symbols = 2U;
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_VIDEO,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-return-grp-rl" : "p2-return-grp-fx");
    if (!rateless)
      p2_set_reactive_track_policy(rig, &track);
    p2_subscribe(rig, track);

    wire_id_log_t log = {0};
    rig->filter_ctx = &log;
    rig->filter = filter_log_wire_ids;

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_bytes = 3U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    const uint64_t gseq[4] = {0, 1, 0, 1};
    const uint64_t fseq[4] = {0, 0, 1, 1};
    uint8_t *payloads[4];
    for (size_t i = 0; i < 4U; i++) {
      payloads[i] = malloc(frame_bytes);
      assert(payloads[i] != NULL);
      media_fill_pattern(payloads[i], frame_bytes, (uint32_t)(1500U + i));
      moq_object_t obj = {.track_id = track,
                          .group_id = gseq[i],
                          .object_id = fseq[i],
                          .data = payloads[i],
                          .size = frame_bytes,
                          .is_keyframe = true};
      assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
             QLINQ_SEND_SENT);
      media_rig_step_ms_track(rig, 4, &track);
    }
    media_rig_step_ms_track(rig, 15, &track);

    assert(log.seen_count == 8U);
    const uint64_t exp_g[8] = {0, 0, 1, 1, 0, 0, 1, 1};
    const uint64_t exp_o[8] = {0, 1, 0, 1, 2, 3, 2, 3};
    for (size_t i = 0; i < 8U; i++)
      assert(log.seen_gids[i] == exp_g[i] && log.seen_oids[i] == exp_o[i]);

    assert(rig->delivered_count == 4U);
    for (size_t i = 0; i < 4U; i++) {
      assert(rig->delivered_gids[i] == gseq[i]);
      assert(rig->delivered_sizes[i] == frame_bytes &&
             memcmp(rig->delivered_copy[i], payloads[i], frame_bytes) == 0);
      free(payloads[i]);
    }

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    if (rateless)
      assert(rx_st.fec_duplicate_objects_suppressed == 0U);

    uint8_t *filler = malloc(frame_bytes);
    assert(filler != NULL);
    media_fill_pattern(filler, frame_bytes, 1599U);
    for (uint64_t g = 2U; g <= 5U; g++) {
      assert(media_pub_ex(rig->ep[0].transport, track, g, 0, filler,
                          frame_bytes, QLINQ_DEADLINE_INHERIT,
                          0) == QLINQ_SEND_SENT);
      media_rig_step_ms_track(rig, 4, &track);
    }
    media_rig_step_ms_track(rig, 15, &track);
    size_t wire_before = log.seen_count;
    size_t deliv_before = rig->delivered_count;

    assert(media_pub_ex(rig->ep[0].transport, track, 0, 2, filler, frame_bytes,
                        QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_INVALID);
    media_rig_step_ms_track(rig, 10, &track);

    assert(log.seen_count == wire_before);
    assert(rig->delivered_count == deliv_before);
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);

    free(filler);
    rig->filter = NULL;
    media_rig_destroy(rig);
  }
}

/* 16. idle frontier is emitted when 2 ms timer runs before open emission */
typedef struct {
  size_t dropped;
  bool drop_first_wave;
} timer_first_drop_t;

static bool filter_drop_initial_wave(media_sim_rig_t *rig,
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
  media_sim_rig_t *rig = media_rig_create_p2(19683, 1472, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-timer-first-frontier");
  p2_set_reactive_track_policy(rig, &track);
  p2_subscribe(rig, track);

  timer_first_drop_t dctx = {.drop_first_wave = true};
  rig->filter_ctx = &dctx;
  rig->filter = filter_drop_initial_wave;

  uint8_t rec[120];
  media_fill_pattern(rec, sizeof(rec), 1601U);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, rec, sizeof(rec),
                      QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_BUFFERED);
  assert(!rig->ep[0].transport->pending_group.open_emitted);

  sim_advance(&rig->net, 3ULL * MEDIA_MS);
  sim_advance(&rig->net, 2ULL * MEDIA_MS);
  assert(dctx.dropped >= 1U);
  assert(rig->delivered_count == 0U);

  dctx.drop_first_wave = false;
  media_rig_step_ms_track(rig, 40, &track);

  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rec) &&
         memcmp(rig->delivered_copy[0], rec, sizeof(rec)) == 0);

  rig->filter = NULL;
  media_rig_destroy(rig);
}

/* 17. first ordered group is preserved in order when arriving after group 1 */
typedef struct {
  bool hold_group0;
  media_saved_dgram_t held[32];
  size_t held_count;
} late_g0_filter_t;

static bool filter_hold_group0(media_sim_rig_t *rig,
                               const qlinq_wire_fec_header_t *h,
                               ptls_iovec_t payload) {
  late_g0_filter_t *ctx = rig->filter_ctx;
  if (ctx->hold_group0 && h->group_id == 0U) {
    if (ctx->held_count < 32U && payload.len <= MEDIA_MAX_PKT) {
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
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19684 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-late-g0-rl" : "p2-late-g0-fx");
    p2_subscribe(rig, track);

    late_g0_filter_t fctx = {.hold_group0 = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_hold_group0;

    uint8_t recs[3][220];
    const uint64_t gids[3] = {0U, 0U, 1U};
    for (size_t i = 0; i < 3U; i++) {
      media_fill_pattern(recs[i], sizeof(recs[i]), (uint32_t)(1700U + i));
      media_pub(rig->ep[0].transport, track, gids[i], 0, recs[i],
                sizeof(recs[i]), QLINQ_DEADLINE_INHERIT, 0);
      p2_flush_grouped(rig, &track);
    }

    media_rig_step_ms_track(rig, 4, &track);
    assert(fctx.held_count >= 2U);
    assert(rig->delivered_count == 0U);

    fctx.hold_group0 = false;
    for (size_t i = 0; i < fctx.held_count; i++) {
      transport_protocol_receive_datagram(
          rig->ep[1].conn,
          ptls_iovec_init(fctx.held[i].bytes, fctx.held[i].len), false);
    }
    media_rig_step_ms_track(rig, 15, &track);

    assert(rig->delivered_count == 3U);
    assert(rig->reorder_lost == 0U);
    for (size_t i = 0; i < 3U; i++) {
      assert(rig->delivered_gids[i] == gids[i]);
      assert(rig->delivered_sizes[i] == sizeof(recs[i]) &&
             memcmp(rig->delivered_copy[i], recs[i], sizeof(recs[i])) == 0);
    }

    rig->filter = NULL;
    media_rig_destroy(rig);
  }

  /* group 1 datagram arriving before any group 0 packet or control frame */
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19692 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-prectrl-g0-rl" : "p2-prectrl-g0-fx");
    p2_subscribe(rig, track);

    uint8_t alias = 0;
    assert(transport_subscriptions_find_alias(
               &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);
    uint8_t rec0[140], rec1[140];
    media_fill_pattern(rec0, sizeof(rec0), 1750U);
    media_fill_pattern(rec1, sizeof(rec1), 1751U);

    uint16_t wlen1 = (uint16_t)(QLINQ_WIRE_SYMBOL_FRAME_SIZE + sizeof(rec1));
    inject_framed_symbol(rig->ep[1].conn, alias, 1U, 0U, 0U, 1U, 1U, wlen1,
                         false, true, QLINQ_WIRE_SYM_WHOLE, rec1,
                         (uint16_t)sizeof(rec1));
    assert(rig->delivered_count == 0U);

    media_pub(rig->ep[0].transport, track, 0U, 0, rec0, sizeof(rec0),
              QLINQ_DEADLINE_INHERIT, 0);
    p2_flush_all(rig, &track);
    media_pub(rig->ep[0].transport, track, 1U, 0, rec1, sizeof(rec1),
              QLINQ_DEADLINE_INHERIT, 0);
    p2_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 20, &track);

    assert(rig->delivered_count == 2U);
    assert(rig->reorder_lost == 0U);
    assert(rig->delivered_gids[0] == 0U &&
           memcmp(rig->delivered_copy[0], rec0, sizeof(rec0)) == 0);
    assert(rig->delivered_gids[1] == 1U &&
           memcmp(rig->delivered_copy[1], rec1, sizeof(rec1)) == 0);

    media_rig_destroy(rig);
  }

  /* ordered track whose first publication has group_id > 0 settles cleanly */
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19686 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-start-g17-rl" : "p2-start-g17-fx");
    p2_subscribe(rig, track);

    uint8_t rec[180];
    media_fill_pattern(rec, sizeof(rec), 1799U);
    media_pub(rig->ep[0].transport, track, 17U, 0, rec, sizeof(rec),
              QLINQ_DEADLINE_INHERIT, 0);
    media_rig_step_ms_track(rig, 20, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_gids[0] == 17U);
    assert(rig->reorder_lost == 0U);
    assert(rig->delivered_sizes[0] == sizeof(rec) &&
           memcmp(rig->delivered_copy[0], rec, sizeof(rec)) == 0);

    media_rig_destroy(rig);
  }
}

/* 18. video subblock sizing reserves room for proactive parity in 64-slot path
 * datagram queues */
static void test_video_subblock_parity_headroom(void) {
  for (unsigned lossy = 0; lossy < 2U; lossy++) {
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19688 + lossy), 1200, 0, false, false);
    rig->ep[0].transport->subblock_max_source_symbols =
        lossy ? QLINQ_DEFAULT_SUBBLOCK_MAX_SYMBOLS : 64U;
    p2_set_max_fec_bytes(rig, 90000U);
    assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0,
                                     lossy ? 0.20 : 0.0));

    moq_track_id_t track =
        transport_test_track(MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                             lossy ? "p2-vid-parity-20" : "p2-vid-parity-0");
    p2_subscribe(rig, track);

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_len = lossy ? 62000U : 64U * sym_cap;
    uint8_t *frame = malloc(frame_len);
    assert(frame != NULL);
    media_fill_pattern(frame, frame_len, 1800U + lossy);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = frame,
                        .size = frame_len,
                        .is_keyframe = true};
    assert(p2_retry_publish(rig, &obj, &track, 10U) == QLINQ_SEND_SENT);
    media_rig_step_ms_track(rig, 30, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == frame_len &&
           memcmp(rig->delivered_copy[0], frame, frame_len) == 0);

    free(frame);
    media_rig_destroy(rig);
  }
}

/* 19. assembler replacement preserves partial delivery history across high
 * symbol indices (>= 8), remembered frontiers, and subsequent growth */
typedef struct {
  bool drop_obj0_sym0;
  bool hold_evictors;
  media_saved_dgram_t saved_obj0_sym0;
  bool has_saved_sym0;
} replace_hist_ctx_t;

static bool filter_replace_history(media_sim_rig_t *rig,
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
      if (!ctx->has_saved_sym0 && payload.len <= MEDIA_MAX_PKT) {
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
  media_sim_rig_t *rig = media_rig_create_p2(19690, 1320, 2U, false, true);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p2-replace-partial-hist");
  p2_subscribe(rig, track);

  replace_hist_ctx_t rctx = {.drop_obj0_sym0 = true, .hold_evictors = true};
  rig->filter_ctx = &rctx;
  rig->filter = filter_replace_history;

  uint8_t recs[4][4200];
  for (size_t i = 0; i < 4U; i++) {
    media_fill_pattern(recs[i], sizeof(recs[i]), (uint32_t)(1900U + i));
    media_pub(rig->ep[0].transport, track, 0, 0, recs[i], sizeof(recs[i]),
              QLINQ_DEADLINE_INHERIT, 0);
  }
  media_rig_step_ms_track(rig, 4, &track);
  assert(rctx.has_saved_sym0);
  assert(rig->delivered_count == 3U);

  for (uint64_t e = 0; e < 2U; e++) {
    uint8_t ev_rec[2000];
    media_fill_pattern(ev_rec, sizeof(ev_rec), (uint32_t)(1950U + e));
    media_pub(rig->ep[0].transport, track, 0, 0, ev_rec, sizeof(ev_rec),
              QLINQ_DEADLINE_INHERIT, 0);
    p2_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 2, &track);
  }
  assert(rig->lost_events >= 1U);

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
  media_rig_step_ms_track(rig, 50, &track);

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
  media_rig_destroy(rig);
}

/* 20. group closure is binding for ordered delivery */
static void test_group_closure_binding_for_ordered_delivery(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19692 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-bind-close-rl" : "p2-bind-close-fx");
    if (!rateless)
      p2_set_reactive_track_policy(rig, &track);
    p2_subscribe(rig, track);

    wire_id_log_t log = {0};
    rig->filter_ctx = &log;
    rig->filter = filter_log_wire_ids;

    uint8_t rec0[180], rec1[180], late0[180];
    media_fill_pattern(rec0, sizeof(rec0), 2001U);
    media_fill_pattern(rec1, sizeof(rec1), 2002U);
    media_fill_pattern(late0, sizeof(late0), 2003U);

    media_pub(rig->ep[0].transport, track, 0, 0, rec0, sizeof(rec0),
              QLINQ_DEADLINE_INHERIT, 0);
    media_pub(rig->ep[0].transport, track, 1, 0, rec1, sizeof(rec1),
              QLINQ_DEADLINE_INHERIT, 0);
    assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, late0, sizeof(late0),
                        QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_INVALID);
    p2_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 15, &track);

    size_t wire_after_g1 = log.seen_count;
    assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, late0, sizeof(late0),
                        QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_INVALID);
    media_rig_step_ms_track(rig, 10, &track);
    assert(log.seen_count == wire_after_g1);

    assert(rig->delivered_count == 2U);
    assert(rig->delivered_gids[0] == 0U && rig->delivered_gids[1] == 1U);
    assert(memcmp(rig->delivered_copy[0], rec0, sizeof(rec0)) == 0);
    assert(memcmp(rig->delivered_copy[1], rec1, sizeof(rec1)) == 0);
    assert(rig->reorder_lost == 0U);

    rig->filter = NULL;
    media_rig_destroy(rig);
  }

  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    media_sim_rig_t *rig =
        media_rig_create_p2((uint16_t)(19694 + mode), 1472, 0, true, rateless);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-unseen-past-rl" : "p2-unseen-past-fx");
    p2_subscribe(rig, track);

    uint8_t rec0[160], rec1[160], rec2[160];
    media_fill_pattern(rec0, sizeof(rec0), 2010U);
    media_fill_pattern(rec1, sizeof(rec1), 2011U);
    media_fill_pattern(rec2, sizeof(rec2), 2012U);

    media_pub(rig->ep[0].transport, track, 0U, 0, rec0, sizeof(rec0),
              QLINQ_DEADLINE_INHERIT, 0);
    media_pub(rig->ep[0].transport, track, 2U, 0, rec2, sizeof(rec2),
              QLINQ_DEADLINE_INHERIT, 0);
    assert(media_pub_ex(rig->ep[0].transport, track, 1U, 0, rec1, sizeof(rec1),
                        QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_INVALID);
    p2_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 20, &track);
    assert(media_pub_ex(rig->ep[0].transport, track, 1U, 0, rec1, sizeof(rec1),
                        QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_INVALID);

    assert(rig->delivered_count == 2U);
    assert(rig->delivered_gids[0] == 0U && rig->delivered_gids[1] == 2U);
    assert(memcmp(rig->delivered_copy[0], rec0, sizeof(rec0)) == 0);
    assert(memcmp(rig->delivered_copy[1], rec2, sizeof(rec2)) == 0);
    assert(rig->reorder_lost == 0U);

    moq_track_id_t track_hi = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "p2-unseen-start1-rl" : "p2-unseen-start1-fx");
    p2_subscribe(rig, track_hi);
    media_pub(rig->ep[0].transport, track_hi, 1U, 0, rec1, sizeof(rec1),
              QLINQ_DEADLINE_INHERIT, 0);
    assert(media_pub_ex(rig->ep[0].transport, track_hi, 0U, 0, rec0,
                        sizeof(rec0), QLINQ_DEADLINE_INHERIT,
                        0) == QLINQ_SEND_INVALID);
    p2_flush_all(rig, &track_hi);
    media_rig_step_ms_track(rig, 15, &track_hi);
    assert(media_pub_ex(rig->ep[0].transport, track_hi, 0U, 0, rec0,
                        sizeof(rec0), QLINQ_DEADLINE_INHERIT,
                        0) == QLINQ_SEND_INVALID);

    media_rig_destroy(rig);
  }
}

/* 21. video retries remain sendable when path loss estimate increases */
static void test_video_retry_sendable_on_loss_change(void) {
  /* part a: resume partially sent subblocked frame after p_ewma jumps 0->35% */
  {
    media_sim_rig_t *rig = media_rig_create_p2(19696, 1200, 0, false, false);
    p2_set_max_fec_bytes(rig, 120000U);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-vid-loss-resume");
    p2_subscribe(rig, track);

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_len = 96U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    uint8_t *frame = malloc(frame_len);
    assert(frame != NULL);
    media_fill_pattern(frame, frame_len, 2101U);

    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = frame,
                        .size = frame_len,
                        .is_keyframe = true};
    assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
           QLINQ_SEND_WOULD_BLOCK);

    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.35));
    assert(p2_retry_publish(rig, &obj, &track, 20U) == QLINQ_SEND_SENT);
    media_rig_step_ms_track(rig, 30, &track);

    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == frame_len &&
           memcmp(rig->delivered_copy[0], frame, frame_len) == 0);

    free(frame);
    media_rig_destroy(rig);
  }

  /* part b: pre-progress fixed_repair video retry switches to subblocking */
  {
    media_sim_rig_t *rig = media_rig_create_p2(19697, 1200, 0, false, false);
    p2_set_max_fec_bytes(rig, 120000U);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-vid-fixed-retry");
    p2_set_reactive_track_policy(rig, &track);
    p2_subscribe(rig, track);

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    uint8_t dummy = 0xff;
    ptls_iovec_t dvec = ptls_iovec_init(&dummy, 1);
    for (size_t i = 0; i < 40U; i++)
      quicly_send_datagram_frames_path(rig->ep[0].conn->quic, 0, &dvec, 1);

    size_t frame_len = 50U * sym_cap;
    uint8_t *frame = malloc(frame_len);
    assert(frame != NULL);
    media_fill_pattern(frame, frame_len, 2102U);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = frame,
                        .size = frame_len,
                        .is_keyframe = true};
    assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
           QLINQ_SEND_WOULD_BLOCK);

    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.35));
    assert(p2_retry_publish(rig, &obj, &track, 25U) == QLINQ_SEND_SENT);
    media_rig_step_ms_track(rig, 30, &track);
    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == frame_len &&
           memcmp(rig->delivered_copy[0], frame, frame_len) == 0);
    free(frame);

    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.95));
    size_t big_len = 72U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    uint8_t *big = malloc(big_len);
    assert(big != NULL);
    media_fill_pattern(big, big_len, 2103U);
    moq_object_t big_obj = {.track_id = track,
                            .group_id = 1,
                            .object_id = 0,
                            .data = big,
                            .size = big_len,
                            .is_keyframe = true};
    assert(p2_retry_publish(rig, &big_obj, &track, 80U) == QLINQ_SEND_SENT);
    media_rig_step_ms_track(rig, 40, &track);
    assert(rig->delivered_count == 2U);
    assert(rig->delivered_sizes[1] == big_len &&
           memcmp(rig->delivered_copy[1], big, big_len) == 0);

    free(big);
    media_rig_destroy(rig);
  }
}

/* 22. group lifetime checks at UINT64_MAX do not wrap uint64_t arithmetic */
static void test_group_lifetime_uint64_max_no_overflow(void) {
  media_sim_rig_t *rig = media_rig_create_p2(19698, 1472, 0, false, false);
  moq_track_id_t dtrack = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-u64max-data");
  moq_track_id_t vtrack = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-u64max-vid");
  p2_subscribe(rig, dtrack);
  p2_subscribe(rig, vtrack);

  uint8_t d0[128], d1[128], v0[300], v1[300];
  media_fill_pattern(d0, sizeof(d0), 2201U);
  media_fill_pattern(d1, sizeof(d1), 2202U);
  media_fill_pattern(v0, sizeof(v0), 2203U);
  media_fill_pattern(v1, sizeof(v1), 2204U);

  media_pub(rig->ep[0].transport, dtrack, UINT64_MAX - 1U, 0, d0, sizeof(d0),
            QLINQ_DEADLINE_INHERIT, 0);
  media_pub(rig->ep[0].transport, dtrack, UINT64_MAX, 0, d1, sizeof(d1),
            QLINQ_DEADLINE_INHERIT, 0);
  media_pub(rig->ep[0].transport, dtrack, UINT64_MAX, 0, d1, sizeof(d1),
            QLINQ_DEADLINE_INHERIT, 0);
  p2_flush_all(rig, &dtrack);
  media_rig_step_ms_track(rig, 3, &dtrack);
  assert(media_pub_ex(rig->ep[0].transport, dtrack, UINT64_MAX - 2U, 0, d0,
                      sizeof(d0), QLINQ_DEADLINE_INHERIT,
                      0) == QLINQ_SEND_INVALID);

  assert(media_pub_ex(rig->ep[0].transport, vtrack, UINT64_MAX, 0, v0,
                      sizeof(v0), QLINQ_DEADLINE_INHERIT,
                      0) == QLINQ_SEND_SENT);
  assert(media_pub_ex(rig->ep[0].transport, vtrack, UINT64_MAX - 1U, 0, v1,
                      sizeof(v1), QLINQ_DEADLINE_INHERIT,
                      0) == QLINQ_SEND_SENT);
  assert(media_pub_ex(rig->ep[0].transport, vtrack, UINT64_MAX - 2U, 0, v0,
                      sizeof(v0), QLINQ_DEADLINE_INHERIT,
                      0) == QLINQ_SEND_INVALID);

  media_rig_step_ms_track(rig, 20, &dtrack);
  assert(rig->delivered_count == 5U);

  media_rig_destroy(rig);
}

/* 23. in-progress subblocked video frame remains sendable when a smaller-MTU
 * subscriber joins mid-frame, and subsequent frames adapt to smaller MTU */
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
  media_sim_rig_t *rig = media_rig_create_p2(19699, 1500, 0, false, false);
  p2_set_max_fec_bytes(rig, 200000U);

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p2-vid-small-mtu-join");
  p2_subscribe(rig, track);
  for (unsigned i = 0; i < 2000U && transport_connection_datagram_symbol_size(
                                        rig->ep[0].conn) < 1350U;
       i++)
    media_rig_step_ms_track(rig, 5, &track);
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

  size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
  assert(sym_cap >= 1350U);
  size_t frame0_len = 124U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
  uint8_t *frame0 = malloc(frame0_len);
  assert(frame0 != NULL);
  media_fill_pattern(frame0, frame0_len, 2301U);

  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = frame0,
                       .size = frame0_len,
                       .is_keyframe = true};
  assert(transport_publish_ex(rig->ep[0].transport, &obj0) ==
         QLINQ_SEND_WOULD_BLOCK);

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
    media_rig_step_ms_track(rig, 1, &track);
  assert(sub2.base.authenticated);

  size_t subs_before = rig->ep[0].subscriptions;
  assert(transport_subscribe(sub2.base.transport, track));
  for (unsigned i = 0; i < 500U && rig->ep[0].subscriptions <= subs_before; i++)
    media_rig_step_ms_track(rig, 1, &track);
  assert(rig->ep[0].subscriptions == subs_before + 1U);

  assert(p2_retry_publish(rig, &obj0, &track, 20U) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 30, &track);

  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == frame0_len &&
         memcmp(rig->delivered_copy[0], frame0, frame0_len) == 0);
  assert(sub2.rx_count == 0U);

  size_t frame1_len = 50000U;
  uint8_t *frame1 = malloc(frame1_len);
  assert(frame1 != NULL);
  media_fill_pattern(frame1, frame1_len, 2302U);
  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 1,
                       .data = frame1,
                       .size = frame1_len,
                       .is_keyframe = true};
  assert(p2_retry_publish(rig, &obj1, &track, 30U) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 40, &track);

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
  media_rig_destroy(rig);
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
