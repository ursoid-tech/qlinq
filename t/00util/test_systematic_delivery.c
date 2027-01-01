/* systematic delivery, MTU fragmentation, and deduplication tests */
#include "media_sim_fixture.h"
#include "transport_quicly_internal.h"

#include <stdio.h>

static const qlinq_repair_policy_t SD_POL_REACTIVE = {
    .present = QLINQ_REPAIR_REACTIVE, .reactive_repair = true};

static void sd_subscribe(media_sim_rig_t *rig, moq_track_id_t track) {
  media_rig_subscribe_ex(rig, track, 20U);
}

static media_sim_rig_t *sd_setup_track(uint16_t port, size_t max_udp,
                                       size_t max_asm, bool ordered,
                                       bool rateless, bool reactive_track,
                                       moq_track_type_t type, const char *name,
                                       moq_track_id_t *out_trk,
                                       uint64_t *out_rx_alias) {
  media_sim_rig_t *rig =
      media_rig_create(port, max_udp, max_asm, ordered, rateless);
  *out_trk = transport_test_track(
      type, rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
      name);
  if (reactive_track) {
    assert(transport_set_track_repair_policy(rig->ep[0].transport, out_trk,
                                             &SD_POL_REACTIVE));
    assert(transport_set_track_repair_policy(rig->ep[1].transport, out_trk,
                                             &SD_POL_REACTIVE));
  }
  sd_subscribe(rig, *out_trk);
  if (out_rx_alias) {
    assert(
        transport_subscriptions_find_id(&rig->ep[1].conn->receive_subscriptions,
                                        out_trk, out_rx_alias) == 0);
  }
  return rig;
}

static void sd_flush_all(media_sim_rig_t *rig, const moq_track_id_t *track) {
  while (!transport_publish_flush(rig->ep[0].transport))
    media_rig_step_ms_track(rig, 1, track);
}

static void sd_flush_grouped(media_sim_rig_t *rig,
                             const moq_track_id_t *track) {
  while (!transport_publish_flush_grouped(rig->ep[0].transport))
    media_rig_step_ms_track(rig, 1, track);
}

static qlinq_send_result_t sd_retry_publish(media_sim_rig_t *rig,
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

static moq_object_t sd_alloc_keyframe(moq_track_id_t track, uint64_t gid,
                                      uint64_t oid, size_t len, uint32_t seed,
                                      uint8_t **out_buf) {
  uint8_t *buf = malloc(len);
  assert(buf != NULL);
  media_fill_pattern(buf, len, seed);
  *out_buf = buf;
  moq_object_t obj = media_make_obj(track, gid, oid, buf, len);
  obj.is_keyframe = true;
  return obj;
}

static void sd_inject_whole(transport_conn_t *conn, uint64_t alias,
                            uint64_t gid, uint64_t oid, const uint8_t *rec,
                            uint16_t rec_len) {
  media_inject_framed_symbol(conn, alias, gid, oid, 0, 1, 1, 64, false, true,
                             QLINQ_WIRE_SYM_WHOLE, rec, rec_len);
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
  bool is_parity = media_fec_is_parity(h);
  if (!is_parity && ctx->seen_systematic_count < 8U) {
    ctx->seen_systematic_wire_lens[ctx->seen_systematic_count++] =
        payload.len - qlinq_wire_fec_header_size(h);
  }
  if (!is_parity && h->symbol_index == ctx->drop_sym)
    return false;
  if (is_parity && ctx->hold_parity) {
    if (ctx->held_parity_count < 8U && payload.len <= MEDIA_MAX_PKT) {
      memcpy(ctx->held_parity[ctx->held_parity_count].bytes, payload.base,
             payload.len);
      ctx->held_parity[ctx->held_parity_count++].len = payload.len;
    }
    return false;
  }
  return true;
}

static void test_early_systematic_and_ordering(void) {
  /* 1a. unordered: drop symbol 0 of K=3 block; symbols 1 & 2 deliver early */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig =
        sd_setup_track(19601, 1472, 0, false, false, false, MOQ_TRACK_DATA,
                       "sd-unordered", &track, NULL);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.20f));

    early_filter_t fctx = {.drop_sym = 0, .hold_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t recs[3][500];
    for (uint32_t r = 0; r < 3; r++) {
      media_fill_pattern(recs[r], sizeof(recs[r]), r);
      qlinq_send_result_t sr = media_pub_ex(rig->ep[0].transport, track, 1, r,
                                            recs[r], sizeof(recs[r]));
      assert(sr == QLINQ_SEND_BUFFERED || sr == QLINQ_SEND_SENT);
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms_track(rig, 3, &track);

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rig->delivered_count == 2U &&
           rx_st.ep.early_records_delivered == 2U &&
           rx_st.ep.fec_objects_recovered == 0U);
    media_assert_delivered(rig, 0, recs[1], sizeof(recs[1]));
    media_assert_delivered(rig, 1, recs[2], sizeof(recs[2]));
    assert(fctx.seen_systematic_count >= 2U &&
           fctx.seen_systematic_wire_lens[0] ==
               QLINQ_WIRE_SYMBOL_FRAME_SIZE + 500U);
    assert(fctx.held_parity_count >= 1U);

    /* release 1 parity symbol -> decodes only missing record 0, 0 duplicates */
    rig->filter = NULL;
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(fctx.held_parity[0].bytes, fctx.held_parity[0].len),
        false, 0);
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rig->delivered_count == 3U && rx_st.ep.fec_objects_recovered == 1U &&
           rx_st.ep.fec_objects_decoded == 1U);
    media_assert_delivered(rig, 2, recs[0], sizeof(recs[0]));
    media_rig_destroy(rig);
  }

  /* 1b. ordered == true: symbol 0 emits immediately while block is open,
   * symbol 2 buffers behind missing symbol 1 until parity completes (0,1,2) */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig =
        sd_setup_track(19602, 1472, 0, true, false, false, MOQ_TRACK_DATA,
                       "sd-ordered", &track, NULL);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.20f));

    early_filter_t fctx = {.drop_sym = 1, .hold_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t recs[3][480];
    for (uint32_t r = 0; r < 3; r++) {
      media_fill_pattern(recs[r], sizeof(recs[r]), 10U + r);
      media_pub(rig->ep[0].transport, track, 0, r, recs[r], sizeof(recs[r]));
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms_track(rig, 3, &track);

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.early_records_delivered == 2U &&
           rig->delivered_count == 1U);
    media_assert_delivered(rig, 0, recs[0], sizeof(recs[0]));
    assert(qlinq_reorder_has_pending(&rig->reorder_storage));

    assert(fctx.held_parity_count >= 1U);
    rig->filter = NULL;
    transport_protocol_receive_datagram(
        rig->ep[1].conn,
        ptls_iovec_init(fctx.held_parity[0].bytes, fctx.held_parity[0].len),
        false, 0);
    assert(rig->delivered_count == 3U &&
           !qlinq_reorder_has_pending(&rig->reorder_storage));
    media_assert_delivered(rig, 1, recs[1], sizeof(recs[1]));
    media_assert_delivered(rig, 2, recs[2], sizeof(recs[2]));

    /* 1c. same-turn MULTI_RECORD coalescing unpacks 3 whole records cleanly */
    media_rig_clear_deliveries(rig);
    fctx = (early_filter_t){.drop_sym = UINT16_MAX};
    rig->filter_ctx = &fctx;
    rig->filter = filter_early_block;

    uint8_t tiny0[100], tiny1[120], tiny2[140];
    media_fill_pattern(tiny0, sizeof(tiny0), 100U);
    media_fill_pattern(tiny1, sizeof(tiny1), 101U);
    media_fill_pattern(tiny2, sizeof(tiny2), 102U);
    const uint8_t *ptrs[3] = {tiny0, tiny1, tiny2};
    const size_t lens[3] = {sizeof(tiny0), sizeof(tiny1), sizeof(tiny2)};
    for (size_t r = 0; r < 3; r++) {
      media_pub(rig->ep[0].transport, track, 0, 20U + r, ptrs[r], lens[r]);
    }
    media_rig_step_ms_track(rig, 5, &track);
    assert(fctx.seen_systematic_count == 1U &&
           fctx.seen_systematic_wire_lens[0] ==
               QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                   3U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE + 360U);
    assert(rig->delivered_count == 3U);
    for (size_t r = 0; r < 3; r++)
      media_assert_delivered(rig, r, ptrs[r], lens[r]);
    media_rig_destroy(rig);
  }
}

static bool observe_compact_voice(media_sim_rig_t *rig,
                                  const qlinq_wire_fec_header_t *h,
                                  ptls_iovec_t payload) {
  if (media_fec_is_parity(h))
    return true;
  size_t *seen = rig->filter_ctx;
  assert(h->group_id == 0 && h->object_id == *seen);
  assert(h->flags ==
         (QLINQ_WIRE_FEC_FLAG_KEYFRAME | QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK |
          QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED));
  assert(h->priority == 2 && h->data_symbols == 0 && h->total_symbols == 0);
  assert(h->prev_block_k == (*seen != 0) && h->symbol_index == 0);
  assert(h->remaining_budget_us > 0 && h->remaining_budget_us <= 40000);
  const size_t header_size = 21;
  assert(qlinq_wire_fec_header_size(h) == header_size &&
         payload.len == header_size + h->wire_payload_size);
  ++*seen;
  return true;
}

/* qvpn's auto media lane uses fixed-rate DATA and lets the timer close each
 * block. Voice must be playable before closure, even with a short first row. */
static void test_compact_voice_open_rows(void) {
  media_sim_rig_t *rig = media_rig_create(19603, 1472, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "sd-voice");
  qlinq_repair_policy_t policy = {
      .present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                 QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA |
                 QLINQ_REPAIR_RACK,
      .proactive_confidence = 95,
      .reactive_repair = true,
      .max_initial_extra_percent = 25,
      .max_extra_percent = 100,
      .rack_repair = true};
  media_set_policy_pair(rig, &policy);
  sd_subscribe(rig, track);
  size_t seen = 0;
  rig->filter_ctx = &seen;
  rig->filter = observe_compact_voice;
  uint8_t packet[120];
  for (unsigned i = 0; i < 5; ++i) {
    media_fill_pattern(packet, sizeof(packet), i);
    moq_object_t obj =
        media_make_obj_deadline(track, 0, i, packet, sizeof(packet),
                                QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(40));
    obj.is_keyframe = true;
    obj.priority = 2;
    assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
           QLINQ_SEND_BUFFERED);
    media_rig_step_ms(rig, 2);
    assert(seen == i + 1 && rig->delivered_count == i + 1);
    media_assert_delivered(rig, i, packet, sizeof(packet));
    media_rig_step_ms(rig, 18);
    assert(rig->delivered_count == i + 1);
  }
  media_rig_destroy(rig);
}

/* 2. lost last source symbol + lost all parity before idle (M >= 1 & M == 0) */
static void test_lost_last_source_and_all_parity_idle_tail(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19610 + mode), 1472, 0, true, rateless, !rateless,
        MOQ_TRACK_DATA, rateless ? "sd-tail-m0" : "sd-tail-m1", &track, NULL);
    if (!rateless) {
      assert(transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0,
                                       0.25f));
    }

    media_drop_sym_filter_t fctx = {.target_sym = 2U,
                                    .drop_sym = true,
                                    .drop_once = true,
                                    .drop_parity = true};
    rig->filter_ctx = &fctx;
    rig->filter = media_filter_drop_sym;

    uint8_t recs[3][400];
    for (uint32_t r = 0; r < 3; r++) {
      media_fill_pattern(recs[r], sizeof(recs[r]), 200U + r);
      media_pub(rig->ep[0].transport, track, 0, r, recs[r], sizeof(recs[r]));
      if (r < 2U)
        sim_advance(&rig->net, 400000ULL);
    }

    /* pure idle tail: timer closes block and emits BLOCK_FRONTIER(final_k=3) */
    media_rig_step_ms_track(rig, 15, &track);
    assert(fctx.dropped && rig->delivered_count >= 2U);
    rig->filter = NULL;
    media_rig_step_ms_track(rig, 150, &track);

    assert(rig->delivered_count == 3U);
    for (size_t r = 0; r < 3; r++)
      media_assert_delivered(rig, r, recs[r], sizeof(recs[r]));
    media_rig_destroy(rig);
  }
}

/* 3. 1,380 B record over ~1,348 B symbol path with proactive parity recovery */
static void test_fixedrate_mtu_fragmentation_and_length_recovery(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19620, 1426, 0, false, false, false, MOQ_TRACK_DATA,
                     "sd-frag-1380", &track, NULL);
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

  media_drop_sym_filter_t fctx = {.target_sym = 0U, .drop_sym = true};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_sym;
  media_pub(rig->ep[0].transport, track, 1, 0, pkt_a, sizeof(pkt_a));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms_track(rig, 15, &track);

  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, pkt_a, sizeof(pkt_a));

  fctx.target_sym = 1U;
  media_pub(rig->ep[0].transport, track, 1, 1, pkt_b, sizeof(pkt_b));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms_track(rig, 15, &track);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rig->delivered_count == 2U);
  media_assert_delivered(rig, 1, pkt_b, sizeof(pkt_b));
  assert(rx_st.ep.fec_objects_decoded == 2U &&
         rx_st.ep.malformed_datagrams == 0U);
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
        false, 0);
  }
}

static void test_reordered_subblocks(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19630, 1472, 0, false, false, false, MOQ_TRACK_VIDEO,
                     "sd-subblock-video", &track, NULL);
  rig->ep[0].transport->subblock_max_source_symbols = 4U;

  subblock_capture_t cap = {0};
  rig->filter_ctx = &cap;
  rig->filter = filter_capture_subblocks;

  uint8_t frame[12000];
  media_fill_pattern(frame, sizeof(frame), 4242U);
  moq_object_t obj = media_make_obj(track, 7, 55, frame, sizeof(frame));
  obj.is_keyframe = true;
  assert(transport_publish_ex(rig->ep[0].transport, &obj) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 10, &track);
  assert(cap.counts[0] >= 3U && cap.counts[1] >= 3U && cap.counts[2] >= 1U);
  assert(rig->delivered_count == 0U);

  rig->filter = NULL;
  const size_t order[3] = {2U, 0U, 2U};
  for (size_t i = 0; i < 3U; i++) {
    replay_subblock(rig, &cap, order[i]);
    assert(rig->delivered_count == 0U);
  }
  replay_subblock(rig, &cap, 1);
  assert(rig->delivered_count == 1U && rig->delivered_gids[0] == 7U &&
         rig->delivered_oids[0] == 55U);
  media_assert_delivered(rig, 0, frame, sizeof(frame));

  replay_subblock(rig, &cap, 0);
  assert(rig->delivered_count == 1U);
  transport_stats_t st;
  assert(transport_get_stats(rig->ep[1].transport, &st));
  assert(st.fec_duplicate_objects_suppressed >= 2U &&
         st.ep.malformed_datagrams == 0U);
  media_rig_destroy(rig);
}

/* 5. forced assembler eviction after partial early delivery */
static void test_forced_assembler_eviction(void) {
  const uint8_t dummy[] = "evictor";
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19640 + mode), 1472, 2U, false, rateless, false,
        MOQ_TRACK_DATA, rateless ? "sd-evict-rateless" : "sd-evict-fixed",
        &track, &alias);
    transport_conn_t *cconn = rig->ep[1].conn;

    const uint8_t *r0 =
        (const uint8_t *)(rateless ? "rateless-early-0" : "fixed-early-0");
    const uint8_t *r1 =
        (const uint8_t *)(rateless ? "rateless-repaired-1" : "fixed-late-1");
    uint16_t r0_len = (uint16_t)(strlen((const char *)r0) + 1U);
    uint16_t r1_len = (uint16_t)(strlen((const char *)r1) + 1U);

    media_inject_framed_symbol(cconn, alias, 1, 0, 0, 0, 0, 64, true, false,
                               QLINQ_WIRE_SYM_WHOLE, r0, r0_len);
    assert(rig->delivered_count == 1U);
    media_assert_delivered(rig, 0, r0, r0_len);

    for (uint64_t oid = 1U; oid <= 2U; oid++) {
      media_rig_step_ms_track(rig, 2, &track);
      media_inject_framed_symbol(cconn, alias, 1, oid, 1, 2, 2, 64, false, true,
                                 QLINQ_WIRE_SYM_FRAG_END, dummy,
                                 (uint16_t)sizeof(dummy));
    }
    assert(rig->lost_events == 1U && rig->last_loss_terminal == !rateless);

    if (!rateless) {
      for (uint64_t oid = 3; oid < 270; oid++)
        sd_inject_whole(cconn, alias, 1, oid, dummy, (uint16_t)sizeof(dummy));
      size_t count_before = rig->delivered_count;
      transport_stats_t st_before, st_after;
      assert(transport_get_stats(rig->ep[1].transport, &st_before));

      media_inject_framed_symbol(cconn, alias, 1, 0, 0, 2, 2, 64, false, false,
                                 QLINQ_WIRE_SYM_WHOLE, r0, r0_len);
      media_inject_framed_symbol(cconn, alias, 1, 0, 1, 2, 2, 64, false, true,
                                 QLINQ_WIRE_SYM_WHOLE, r1, r1_len);
      assert(rig->delivered_count == count_before);
      assert(transport_get_stats(rig->ep[1].transport, &st_after));
      assert(st_after.fec_duplicate_objects_suppressed >=
             st_before.fec_duplicate_objects_suppressed + 2U);
    } else {
      media_inject_framed_symbol(cconn, alias, 1, 0, 0, 2, 2, 64, false, false,
                                 QLINQ_WIRE_SYM_WHOLE, r0, r0_len);
      assert(rig->delivered_count == 1U);
      media_inject_framed_symbol(cconn, alias, 1, 0, 1, 2, 2, 64, false, true,
                                 QLINQ_WIRE_SYM_WHOLE, r1, r1_len);
      assert(rig->delivered_count == 2U);
      media_assert_delivered(rig, 1, r1, r1_len);
    }
    media_rig_destroy(rig);
  }
}

/* 6. group rollover + completed_objects ring wrap + G=2 active group horizon */
static void test_group_rollover_and_ring_wrap(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19650, 1472, 0, false, false, false, MOQ_TRACK_DATA,
                     "sd-group-rollover", &track, &alias);
  transport_conn_t *cconn = rig->ep[1].conn;

  const uint8_t g0_rec[] = "group0-obj0";
  const uint8_t g1_rec0[] = "group1-obj0";
  const uint8_t g1_tail[] = "group1-inflight-tail";
  const uint8_t g2_rec0[] = "group2-obj0";
  const uint8_t filler[] = "ring-wrap";

  sd_inject_whole(cconn, alias, 0, 0, g0_rec, (uint16_t)sizeof(g0_rec));
  assert(rig->delivered_count == 1U);

  sd_inject_whole(cconn, alias, 1, 0, g1_rec0, (uint16_t)sizeof(g1_rec0));
  assert(rig->delivered_count == 2U && rig->delivered_gids[1] == 1U &&
         rig->delivered_oids[1] == 0U);
  media_assert_delivered(rig, 1, g1_rec0, sizeof(g1_rec0));

  for (uint64_t oid = 1; oid <= 300U; oid++)
    sd_inject_whole(cconn, alias, 1, oid, filler, (uint16_t)sizeof(filler));
  size_t after_g1 = rig->delivered_count;
  assert(after_g1 == 302U);

  sd_inject_whole(cconn, alias, 1, 0, g1_rec0, (uint16_t)sizeof(g1_rec0));
  assert(rig->delivered_count == after_g1);

  sd_inject_whole(cconn, alias, 2, 0, g2_rec0, (uint16_t)sizeof(g2_rec0));
  assert(rig->delivered_count == after_g1 + 1U &&
         rig->delivered_gids[after_g1] == 2U &&
         rig->delivered_oids[after_g1] == 0U);

  sd_inject_whole(cconn, alias, 1, 301U, g1_tail, (uint16_t)sizeof(g1_tail));
  assert(rig->delivered_count == after_g1 + 2U &&
         rig->delivered_gids[after_g1 + 1U] == 1U &&
         rig->delivered_oids[after_g1 + 1U] == 301U);

  for (uint64_t oid = 1; oid <= 280U; oid++)
    sd_inject_whole(cconn, alias, 2, oid, filler, (uint16_t)sizeof(filler));
  size_t count_before_old = rig->delivered_count;
  transport_stats_t st0, st1;
  assert(transport_get_stats(rig->ep[1].transport, &st0));

  sd_inject_whole(cconn, alias, 0, 0, g0_rec, (uint16_t)sizeof(g0_rec));
  sd_inject_whole(cconn, alias, 0, 77U, g0_rec, (uint16_t)sizeof(g0_rec));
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
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19660 + mode), 1426, 0, false, rateless, !rateless,
        MOQ_TRACK_DATA, rateless ? "sd-loss-rateless" : "sd-loss-fixed", &track,
        NULL);
    rig->net.delay_ns = 3ULL * MEDIA_MS;
    rig->net.rng = 0x51525354U + (uint32_t)mode;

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

      moq_object_t obj =
          media_make_obj(track, (i >= 48U) ? 1U : 0U,
                         (i >= 48U) ? (i - 48U) : i, expected_bufs[i], sz);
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
      uint32_t id = media_read_be32(rig->delivered_copy[d]);
      assert(id < NREC && !seen[id]);
      seen[id] = true;
      media_assert_delivered(rig, d, expected_bufs[id], expected_sizes[id]);
    }
    assert(rateless ? rig->delivered_count == NREC
                    : rig->delivered_count >= 80U);

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.early_records_delivered > 0U &&
           rx_st.ep.malformed_datagrams == 0U);
    media_rig_destroy(rig);
  }
}

/* 8. ordered group rollover preserves previous group's buffered & in-flight
 * tail */
static void test_ordered_group_tail_preservation(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19670 + mode), 1472, 0, true, rateless, false,
        MOQ_TRACK_DATA, rateless ? "sd-tail-rateless" : "sd-tail-fixed", &track,
        NULL);

    uint8_t recs[6][256], g1_tail[256];
    for (uint32_t i = 0; i < 6U; i++)
      media_fill_pattern(recs[i], sizeof(recs[i]), 800U + i);
    media_fill_pattern(g1_tail, sizeof(g1_tail), 899U);

    media_hold_dgrams_filter_t hctx = {.active = true,
                                       .match_group = true,
                                       .match_oid = true,
                                       .target_gid = 0U,
                                       .target_oid = 1U};
    rig->filter_ctx = &hctx;
    rig->filter = media_filter_hold_dgrams;

    for (uint32_t i = 0; i < 5U; i++) {
      media_pub(rig->ep[0].transport, track, i < 3U ? 0U : 1U,
                i < 3U ? i : (i - 3U), recs[i], sizeof(recs[i]));
      sd_flush_grouped(rig, &track);
    }
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 1U && rig->delivered_gids[0] == 0U);
    media_assert_delivered(rig, 0, recs[0], sizeof(recs[0]));
    assert(hctx.held_count >= 1U);

    hctx.active = false;
    media_replay_held_dgrams(rig->ep[1].conn, &hctx);
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 5U);
    for (size_t i = 0; i < 5U; i++) {
      assert(rig->delivered_gids[i] == (i < 3U ? 0U : 1U));
      media_assert_delivered(rig, i, recs[i], sizeof(recs[i]));
    }

    hctx.target_gid = 1U;
    hctx.target_oid = 2U;
    hctx.active = true;

    media_pub(rig->ep[0].transport, track, 1, 2, g1_tail, sizeof(g1_tail));
    assert(transport_publish_flush_grouped(rig->ep[0].transport));

    media_pub(rig->ep[0].transport, track, 2, 0, recs[5], sizeof(recs[5]));
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 5U && hctx.held_count >= 1U);

    hctx.active = false;
    media_replay_held_dgrams(rig->ep[1].conn, &hctx);
    media_rig_step_ms_track(rig, 5, &track);

    assert(rig->delivered_count == 7U && rig->delivered_gids[5] == 1U &&
           rig->delivered_gids[6] == 2U);
    media_assert_delivered(rig, 5, g1_tail, sizeof(g1_tail));
    media_assert_delivered(rig, 6, recs[5], sizeof(recs[5]));

    rig->filter = NULL;
    media_rig_destroy(rig);
  }
}

/* 9. timer-closed idle block immediately transmits BLOCK_FRONTIER */
static void test_timer_closed_idle_block_frontier(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19675, 1426, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-idle-timer-frontier", &track, NULL);

  media_drop_sym_filter_t fctx = {.target_sym = 1U,
                                  .drop_sym = true,
                                  .drop_once = true,
                                  .require_open_block = true};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_sym;

  transport_stats_t st_before, st_mid;
  assert(transport_get_stats(rig->ep[1].transport, &st_before));

  uint8_t payload[1380];
  media_fill_pattern(payload, sizeof(payload), 910U);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, payload,
                      sizeof(payload)) == QLINQ_SEND_BUFFERED);

  media_rig_step_ms_track(rig, 4, &track);
  assert(fctx.dropped);

  assert(transport_get_stats(rig->ep[1].transport, &st_mid));
  assert(st_mid.ep.stream_frames_received >
         st_before.ep.stream_frames_received);

  media_rig_step_ms_track(rig, 60, &track);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, payload, sizeof(payload));

  rig->filter = NULL;
  media_rig_destroy(rig);
}

/* 10. unsent BLOCK_FRONTIER is retained across group rollover */
static void test_unsent_frontier_retained_across_rollover(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19676, 1426, 0, false, false, true, MOQ_TRACK_DATA,
                     "sd-rollover-frontier", &track, NULL);
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.0f));

  media_drop_sym_filter_t fctx = {.target_sym = 1U,
                                  .drop_sym = true,
                                  .drop_once = true,
                                  .require_open_block = true};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_sym;

  uint8_t rec_g0[1380], rec_g1[200];
  media_fill_pattern(rec_g0, sizeof(rec_g0), 920U);
  media_fill_pattern(rec_g1, sizeof(rec_g1), 921U);

  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, rec_g0,
                      sizeof(rec_g0)) == QLINQ_SEND_BUFFERED);
  sim_advance(&rig->net, 400000ULL);
  sim_advance(&rig->net, 1100000ULL);
  assert(fctx.dropped);

  size_t saved_mem = rig->ep[0].transport->limits.max_stream_egress_bytes;
  size_t saved_ep_mem =
      rig->ep[0].transport->limits.max_total_stream_egress_bytes;
  rig->ep[0].transport->limits.max_stream_egress_bytes = 1U;
  rig->ep[0].transport->limits.max_total_stream_egress_bytes = 1U;

  assert(media_pub_ex(rig->ep[0].transport, track, 1, 0, rec_g1,
                      sizeof(rec_g1)) == QLINQ_SEND_BUFFERED);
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
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19677, 1472, 2U, false, true, false, MOQ_TRACK_DATA,
                     "sd-partial-wrap", &track, &alias);
  transport_conn_t *cconn = rig->ep[1].conn;

  const uint8_t target_r0[] = "wrapped-early-0";
  const uint8_t target_r1[] = "wrapped-late-1";
  const uint8_t tail_r0[] = "recent-early-0";
  const uint8_t tail_r1[] = "recent-repaired-1";
  const uint8_t evict_sym[] = "partial-early";
  const uint8_t flush_sym[] = "flush-evictor";

  media_inject_framed_symbol(cconn, alias, 1, 0, 0, 0, 0, 64, true, false,
                             QLINQ_WIRE_SYM_WHOLE, target_r0,
                             (uint16_t)sizeof(target_r0));
  assert(rig->delivered_count == 1U);

  for (uint64_t oid = 1; oid <= 70U; oid++) {
    media_rig_step_ms_track(rig, 1, &track);
    const uint8_t *p = (oid == 70U) ? tail_r0 : evict_sym;
    uint16_t plen =
        (uint16_t)((oid == 70U) ? sizeof(tail_r0) : sizeof(evict_sym));
    media_inject_framed_symbol(cconn, alias, 1, oid, 0, 0, 0, 64, true, false,
                               QLINQ_WIRE_SYM_WHOLE, p, plen);
  }
  for (uint64_t oid = 71U; oid <= 72U; oid++) {
    media_rig_step_ms_track(rig, 1, &track);
    media_inject_framed_symbol(cconn, alias, 1, oid, 1, 2, 2, 64, false, true,
                               QLINQ_WIRE_SYM_FRAG_END, flush_sym,
                               (uint16_t)sizeof(flush_sym));
  }

  size_t before_late = rig->delivered_count;
  assert(before_late == 71U);

  media_inject_framed_symbol(cconn, alias, 1, 0, 0, 2, 2, 64, false, false,
                             QLINQ_WIRE_SYM_WHOLE, target_r0,
                             (uint16_t)sizeof(target_r0));
  media_inject_framed_symbol(cconn, alias, 1, 0, 1, 2, 2, 64, false, true,
                             QLINQ_WIRE_SYM_WHOLE, target_r1,
                             (uint16_t)sizeof(target_r1));
  assert(rig->delivered_count == before_late);

  media_inject_framed_symbol(cconn, alias, 1, 70U, 0, 2, 2, 64, false, false,
                             QLINQ_WIRE_SYM_WHOLE, tail_r0,
                             (uint16_t)sizeof(tail_r0));
  assert(rig->delivered_count == before_late);
  media_inject_framed_symbol(cconn, alias, 1, 70U, 1, 2, 2, 64, false, true,
                             QLINQ_WIRE_SYM_WHOLE, tail_r1,
                             (uint16_t)sizeof(tail_r1));
  assert(rig->delivered_count == before_late + 1U);
  media_assert_delivered(rig, before_late, tail_r1, sizeof(tail_r1));
  media_rig_destroy(rig);
}

/* 12. resume partially sent multi-subblock video frames across backpressure */
static void test_resume_partially_sent_video_frame(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19678, 1472, 0, false, false, false, MOQ_TRACK_VIDEO,
                     "sd-resume-video", &track, NULL);
  rig->ep[0].transport->subblock_max_source_symbols = 10U;

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  assert(sconn != NULL && sconn->quic != NULL);
  assert(quicly_get_max_datagram_frames_path(sconn->quic, 0) >= 32U);

  enum { VFRAME_BYTES = 60000 };
  uint8_t *frame = NULL;
  moq_object_t obj =
      sd_alloc_keyframe(track, 4, 0, VFRAME_BYTES, 1200U, &frame);

  uint8_t pad_telemetry[QLINQ_WIRE_TELEMETRY_SIZE] = {0};
  qlinq_wire_telemetry_t tframe = {
      .path_id = 0, .send_time_ns = 1, .recv_time_ns = 2};
  assert(qlinq_wire_encode_telemetry(pad_telemetry, sizeof(pad_telemetry),
                                     &tframe) == QLINQ_WIRE_OK);

  /* 12a. full queue at b == 0 must return WOULD_BLOCK without leaking oid 0 */
  media_fill_quic_queues(sconn->quic, pad_telemetry, sizeof(pad_telemetry), 0U);
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_WOULD_BLOCK);
  media_rig_step_ms_track(rig, 5, &track);

  /* 12b. leave room for 1 sub-block on path 0 so sub-block 1 blocks */
  media_fill_quic_queues(sconn->quic, pad_telemetry, sizeof(pad_telemetry),
                         15U);
  assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
         QLINQ_SEND_WOULD_BLOCK);

  const transport_fec_track_state_t *vts = NULL;
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    if (rig->ep[0].transport->fec_tracks[i].active &&
        strcmp(rig->ep[0].transport->fec_tracks[i].track_id.name,
               "sd-resume-video") == 0)
      vts = &rig->ep[0].transport->fec_tracks[i];
  }
  assert(vts != NULL && vts->subblock_resume.active);
  assert(vts->subblock_resume.next_subblock > 0U &&
         vts->subblock_resume.next_subblock <
             vts->subblock_resume.subblock_count);
  uint8_t total_sb = vts->subblock_resume.subblock_count;

  assert(sd_retry_publish(rig, &obj, &track, 50U) == QLINQ_SEND_SENT);
  assert(!vts->subblock_resume.active);
  assert(transport_fec_track_active_group_const(vts)->next_object_id ==
         (uint64_t)total_sb);

  media_rig_step_ms_track(rig, 20, &track);
  assert(rig->delivered_count == 1U && rig->delivered_gids[0] == 4U &&
         rig->delivered_oids[0] == 0U);
  media_assert_delivered(rig, 0, frame, VFRAME_BYTES);

  free(frame);
  media_rig_destroy(rig);
}

/* 13. remember a BLOCK_FRONTIER that arrives before its OPEN_BLOCK datagrams */
static void test_prearrival_block_frontier(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19679, 1426, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-prearrival-frontier", &track, &alias);

  media_hold_dgrams_filter_t hctx = {.active = true,
                                     .match_group = true,
                                     .match_oid = true,
                                     .target_gid = 3U,
                                     .target_oid = 0U};
  rig->filter_ctx = &hctx;
  rig->filter = media_filter_hold_dgrams;

  transport_stats_t st0, st1, st2;
  assert(transport_get_stats(rig->ep[1].transport, &st0));

  uint8_t rec[1380];
  media_fill_pattern(rec, sizeof(rec), 1300U);
  assert(media_pub_ex(rig->ep[0].transport, track, 3, 0, rec, sizeof(rec)) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  media_rig_step_ms_track(rig, 5, &track);
  assert(hctx.held_count == 2U);
  assert(transport_find_assembler(rig->ep[1].conn, alias, 3U, 0U) == NULL);
  assert(transport_get_stats(rig->ep[1].transport, &st1));
  assert(st1.ep.stream_frames_received > st0.ep.stream_frames_received);

  rig->filter = NULL;
  media_replay_held_dgrams(rig->ep[1].conn, &hctx);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, rec, sizeof(rec));
  assert(transport_find_assembler(rig->ep[1].conn, alias, 3U, 0U) == NULL);
  assert(transport_get_stats(rig->ep[1].transport, &st2));
  assert(st2.ep.fec_objects_recovered == st1.ep.fec_objects_recovered + 1U);

  media_rig_destroy(rig);
}

/* pre-arrival BLOCK_FRONTIER on reactive fixed-rate defers whole-object NACK */
static void test_prearrival_frontier_defers_fixedrate_nack(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19695, 1426, 0, false, false, true, MOQ_TRACK_DATA,
                     "sd-prearrival-fixed-nack", &track, &alias);

  /* part 1: frontier arrives just before datagrams -> zero spurious NACKs */
  media_hold_dgrams_filter_t hctx = {.active = true,
                                     .match_group = true,
                                     .match_oid = true,
                                     .target_gid = 0U,
                                     .target_oid = 0U};
  rig->filter_ctx = &hctx;
  rig->filter = media_filter_hold_dgrams;

  transport_stats_t st0, st1;
  assert(transport_get_stats(rig->ep[1].transport, &st0));

  uint8_t rec0[1100];
  media_fill_pattern(rec0, sizeof(rec0), 1301U);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, rec0, sizeof(rec0)) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  /* step until the frontier arrives on the control stream while datagrams are
   * held */
  for (unsigned step = 0; step < 20U; step++) {
    media_rig_step_ms_track(rig, 1, &track);
    assert(transport_get_stats(rig->ep[1].transport, &st1));
    if (hctx.held_count >= 1U &&
        st1.ep.stream_frames_received > st0.ep.stream_frames_received)
      break;
  }
  assert(hctx.held_count >= 1U);
  assert(transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U) == NULL);
  assert(st1.ep.stream_frames_received > st0.ep.stream_frames_received);
  assert(st1.ep.repair_requests_sent == st0.ep.repair_requests_sent);

  rig->filter = NULL;
  media_replay_held_dgrams(rig->ep[1].conn, &hctx);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, rec0, sizeof(rec0));
  media_rig_step_ms_track(rig, 10, &track);
  assert(transport_get_stats(rig->ep[1].transport, &st1));
  assert(st1.ep.repair_requests_sent == st0.ep.repair_requests_sent);

  /* part 2: all datagrams of block 1 dropped -> deferred NACK recovers it */
  media_hold_dgrams_filter_t drop1 = {.active = true,
                                      .match_group = true,
                                      .match_oid = true,
                                      .target_gid = 0U,
                                      .target_oid = 1U};
  rig->filter_ctx = &drop1;
  rig->filter = media_filter_hold_dgrams;

  uint8_t rec1[1100];
  media_fill_pattern(rec1, sizeof(rec1), 1302U);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 1, rec1, sizeof(rec1)) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));
  for (unsigned step = 0; step < 20U && drop1.held_count == 0U; step++)
    media_rig_step_ms_track(rig, 1, &track);
  assert(drop1.held_count >= 1U);

  /* allow repairs to flow; deferred frontier NACK must fire and recover rec1 */
  rig->filter = NULL;
  media_rig_step_ms_track(rig, 30, &track);
  assert(rig->delivered_count == 2U);
  media_assert_delivered(rig, 1, rec1, sizeof(rec1));
  assert(transport_get_stats(rig->ep[1].transport, &st1));
  assert(st1.ep.repair_requests_sent > st0.ep.repair_requests_sent);

  media_rig_destroy(rig);
}

typedef struct {
  bool active;
  uint64_t target_oid;
  uint32_t drop_sym_mask;
  size_t dropped;
} sd_drop_sym_mask_ctx_t;

static bool sd_filter_drop_sym_mask(media_sim_rig_t *rig,
                                    const qlinq_wire_fec_header_t *hdr,
                                    ptls_iovec_t payload) {
  (void)payload;
  sd_drop_sym_mask_ctx_t *d = (sd_drop_sym_mask_ctx_t *)rig->filter_ctx;
  if (!d || !d->active || !hdr)
    return true;
  if (hdr->object_id == d->target_oid && hdr->symbol_index < 32U &&
      (d->drop_sym_mask & (UINT32_C(1) << hdr->symbol_index)) != 0U) {
    d->drop_sym_mask &= ~(UINT32_C(1) << hdr->symbol_index);
    d->dropped++;
    return false;
  }
  return true;
}

/* rateless AUTO uses P_0=0 on clean link, SACK for 1..2 drops, IR for bursts */
static void test_rateless_harq_sack_and_ir_escalation(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19696, 1426, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-harq-sack-ir", &track, &alias);

  qlinq_repair_policy_t pol;
  qlinq_repair_policy_init(&pol);
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                QLINQ_REPAIR_MAX_INITIAL_EXTRA;
  pol.proactive_confidence = 95.0;
  pol.reactive_repair = true;
  pol.max_initial_extra_percent = 15U;
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &track, &pol));
  assert(transport_set_track_repair_policy(rig->ep[1].transport, &track, &pol));

  /* part 1: clean link -> P_0 = 0 (zero proactive parity) */
  uint8_t rec[1100];
  transport_stats_t tx0, tx1, rx0, rx1;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(2000U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 30, &track);
  assert(rig->delivered_count == 4U);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(tx1.ep.proactive_parity_symbols_sent ==
         tx0.ep.proactive_parity_symbols_sent);

  /* part 2: single symbol drop -> indexed SACK retransmit, zero FEC decode */
  sd_drop_sym_mask_ctx_t drop1 = {
      .active = true, .target_oid = 1U, .drop_sym_mask = (UINT32_C(1) << 1U)};
  rig->filter_ctx = &drop1;
  rig->filter = sd_filter_drop_sym_mask;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(2100U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 4U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 60, &track);
  assert(drop1.dropped == 1U);
  assert(rig->delivered_count == 8U);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(tx1.ep.repair_indexed_requests_received ==
         tx0.ep.repair_indexed_requests_received + 1U);
  assert(tx1.ep.repair_rateless_requests_received ==
         tx0.ep.repair_rateless_requests_received);
  assert(rx1.ep.fec_objects_decoded == rx0.ep.fec_objects_decoded);

  /* part 3: 3-symbol burst drop -> escalates to rateless IR + FEC decode */
  sd_drop_sym_mask_ctx_t drop3 = {.active = true,
                                  .target_oid = 2U,
                                  .drop_sym_mask = (UINT32_C(1) << 0U) |
                                                   (UINT32_C(1) << 1U) |
                                                   (UINT32_C(1) << 2U)};
  rig->filter_ctx = &drop3;
  rig->filter = sd_filter_drop_sym_mask;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(2200U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 8U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 60, &track);
  assert(drop3.dropped == 3U);
  assert(rig->delivered_count == 12U);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(tx1.ep.repair_rateless_requests_received >
         tx0.ep.repair_rateless_requests_received);
  assert(rx1.ep.fec_objects_decoded == rx0.ep.fec_objects_decoded + 1U);

  media_rig_destroy(rig);
}

static bool sd_filter_drop_all_oid(media_sim_rig_t *rig,
                                   const qlinq_wire_fec_header_t *hdr,
                                   ptls_iovec_t payload) {
  (void)payload;
  const uint64_t *target_oid = (const uint64_t *)rig->filter_ctx;
  return !target_oid || !hdr || hdr->object_id != *target_oid;
}

static void sd_inject_cached_symbols(media_sim_rig_t *rig, uint64_t rx_alias,
                                     const sent_object_cache_t *cached,
                                     const uint16_t *indices, size_t count) {
  transport_t *tx = rig->ep[0].transport;
  transport_repair_batch_t batch;
  assert(transport_repair_build(&tx->fec_cache, cached, false, indices, count,
                                &batch));
  for (size_t i = 0; i < batch.count; i++) {
    uint16_t sym_idx = batch.indices[i];
    const uint8_t *sym_bytes = batch.symbols + i * batch.symbol_size;
    uint16_t wire_payload = 0;
    if (cached->symbol_framed && sym_idx < cached->data_symbols) {
      qlinq_wire_symbol_frame_t sf;
      size_t sf_hdr = 0;
      assert(qlinq_wire_decode_symbol_frame(sym_bytes, batch.symbol_size, &sf,
                                            NULL, &sf_hdr) == QLINQ_WIRE_OK);
      wire_payload = (uint16_t)(sf_hdr + sf.content_len);
    }
    qlinq_wire_fec_header_t hdr = {
        .sub_id = rx_alias,
        .flags =
            (uint8_t)((cached->symbol_framed ? QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED
                                             : 0U) |
                      (sym_idx >= cached->data_symbols
                           ? QLINQ_WIRE_FEC_FLAG_PARITY
                           : 0U)),
        .is_keyframe = cached->is_keyframe,
        .priority = cached->priority,
        .group_id = cached->group_id,
        .object_id = cached->object_id,
        .symbol_index = sym_idx,
        .data_symbols = cached->data_symbols,
        .total_symbols = batch.total_symbols,
        .symbol_size = batch.symbol_size,
        .wire_payload_size = wire_payload,
        .original_size = (uint32_t)cached->size,
        .send_time_ns = transport_now_ns(tx),
        .origin_time_ns = cached->origin_time_ns};
    uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_FEC_MAX_SYMBOL_SIZE];
    size_t wire_len =
        qlinq_wire_write_fec_symbol(packet, sizeof(packet), hdr, sym_bytes);
    assert(wire_len != 0U);
    transport_protocol_receive_datagram(
        rig->ep[1].conn, ptls_iovec_init(packet, wire_len), false, 0);
  }
  transport_repair_batch_destroy(&batch);
}

/* SACK/IR crossover with partial parity on hand and IR slack preservation */
static void test_rateless_harq_sack_ir_crossover(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19697, 1426, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-harq-crossover", &track, &alias);
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 100000, 2.0, 0.05f));

  qlinq_repair_policy_t pol;
  qlinq_repair_policy_init(&pol);
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                QLINQ_REPAIR_MIN_INITIAL | QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                QLINQ_REPAIR_MAX_EXTRA;
  pol.proactive_confidence = 95.0;
  pol.reactive_repair = true;
  pol.min_initial_parity_symbols = 1U;
  pol.max_initial_extra_percent = 25U;
  pol.max_extra_percent = 200U;
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &track, &pol));
  assert(transport_set_track_repair_policy(rig->ep[1].transport, &track, &pol));

  uint8_t rec[1100];
  transport_stats_t tx0, tx1, rx0, rx1;

  /* part 1: AUTO, miss_sys=2, rx_repairs=1 -> ir_deficit=2 == miss_sys -> SACK
   */
  sd_drop_sym_mask_ctx_t drop2_auto = {.active = true,
                                       .target_oid = 0U,
                                       .drop_sym_mask = (UINT32_C(1) << 0U) |
                                                        (UINT32_C(1) << 1U)};
  rig->filter_ctx = &drop2_auto;
  rig->filter = sd_filter_drop_sym_mask;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(3000U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 60, &track);
  assert(drop2_auto.dropped == 2U);
  assert(rig->delivered_count == 4U);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(tx1.ep.proactive_parity_symbols_sent ==
         tx0.ep.proactive_parity_symbols_sent + 1U);
  assert(tx1.ep.repair_indexed_requests_received ==
         tx0.ep.repair_indexed_requests_received + 1U);
  assert(tx1.ep.repair_rateless_requests_received ==
         tx0.ep.repair_rateless_requests_received);
  assert(tx1.ep.repair_symbols_sent == tx0.ep.repair_symbols_sent + 2U);

  /* part 2: explicit RATELESS, miss_sys=2, rx_repairs=1 -> IR(2) with slack */
  rig->ep[1].transport->repair_mode = QLINQ_REPAIR_RATELESS;
  sd_drop_sym_mask_ctx_t drop2_rl = {.active = true,
                                     .target_oid = 1U,
                                     .drop_sym_mask = (UINT32_C(1) << 0U) |
                                                      (UINT32_C(1) << 1U)};
  rig->filter_ctx = &drop2_rl;
  rig->filter = sd_filter_drop_sym_mask;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(3100U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 4U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 60, &track);
  assert(drop2_rl.dropped == 2U);
  assert(rig->delivered_count == 8U);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(tx1.ep.proactive_parity_symbols_sent ==
         tx0.ep.proactive_parity_symbols_sent + 1U);
  assert(tx1.ep.repair_indexed_requests_received ==
         tx0.ep.repair_indexed_requests_received);
  assert(tx1.ep.repair_rateless_requests_received ==
         tx0.ep.repair_rateless_requests_received + 1U);
  assert(tx1.ep.repair_rateless_symbols_sent ==
         tx0.ep.repair_rateless_symbols_sent + 2U);
  assert(rx1.ep.fec_objects_decoded == rx0.ep.fec_objects_decoded + 1U);

  /* part 3: AUTO, miss_sys=3, rx_repairs=1 -> IR(3) preserving IR slack */
  rig->ep[1].transport->repair_mode = QLINQ_REPAIR_AUTO;
  sd_drop_sym_mask_ctx_t drop3_auto = {.active = true,
                                       .target_oid = 2U,
                                       .drop_sym_mask = (UINT32_C(1) << 0U) |
                                                        (UINT32_C(1) << 1U) |
                                                        (UINT32_C(1) << 2U)};
  rig->filter_ctx = &drop3_auto;
  rig->filter = sd_filter_drop_sym_mask;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(3200U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 8U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 60, &track);
  assert(drop3_auto.dropped == 3U);
  assert(rig->delivered_count == 12U);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(tx1.ep.proactive_parity_symbols_sent ==
         tx0.ep.proactive_parity_symbols_sent + 1U);
  assert(tx1.ep.repair_indexed_requests_received ==
         tx0.ep.repair_indexed_requests_received);
  assert(tx1.ep.repair_rateless_requests_received ==
         tx0.ep.repair_rateless_requests_received + 1U);
  assert(tx1.ep.repair_rateless_symbols_sent ==
         tx0.ep.repair_rateless_symbols_sent + 3U);
  assert(rx1.ep.fec_objects_decoded == rx0.ep.fec_objects_decoded + 1U);

  media_rig_destroy(rig);
}

/* real RaptorQ rank-deficiency at received_count == K recovers via extra IR */
static void test_raptorq_rank_deficiency_recovery(void) {
  /* part 1: K=8, missing={4,7}, repairs={10,14} -> rank-deficient at K+0.
   * AUTO crosses over to IR(1) (cheaper than SACK(2)) and decodes at ESI 15. */
  {
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig =
        sd_setup_track(19698, 1426, 0, false, true, true, MOQ_TRACK_DATA,
                       "sd-rq-rank-k8", &track, &alias);
    uint64_t drop_oid = 0U;
    rig->filter_ctx = &drop_oid;
    rig->filter = sd_filter_drop_all_oid;

    size_t sym_cap = transport_get_datagram_symbol_size(rig->ep[0].transport);
    size_t max_payload = sym_cap - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t rec_len = 7U * max_payload + 200U;
    uint8_t *rec = malloc(rec_len);
    assert(rec != NULL);
    media_fill_pattern(rec, rec_len, 4000U);
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 0, rec, rec_len);
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 10, &track);
    assert(rig->delivered_count == 0U);

    sent_object_cache_t *cached = transport_sent_cache_find(
        &rig->ep[0].transport->sent_cache, &track, 0U, 0U);
    assert(cached != NULL && cached->data_symbols == 8U);
    cached->next_repair_symbol = 15U;
    cached->remaining_repair_symbols = 8U;

    rig->filter = NULL;
    const uint16_t init_syms[8] = {0, 1, 2, 3, 5, 6, 10, 14};
    sd_inject_cached_symbols(rig, alias, cached, init_syms, 8U);

    frame_assembler_t *asm_slot =
        transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U);
    assert(asm_slot != NULL);
    assert(asm_slot->k_known && asm_slot->received_count == 8U);
    assert(asm_slot->ir_slack == 1U && asm_slot->gap_opened);
    assert(rig->delivered_count == 0U);

    /* duplicate symbol must not inflate ir_slack */
    const uint16_t dup_sym[1] = {14};
    sd_inject_cached_symbols(rig, alias, cached, dup_sym, 1U);
    assert(asm_slot->ir_slack == 1U && asm_slot->received_count == 8U);

    /* recovery deadline must wake up before assembler timeout */
    int64_t now_ms = transport_now_ms(rig->ep[1].transport);
    int64_t dl_ms = transport_recovery_deadline(rig->ep[1].conn);
    assert(dl_ms <
           now_ms + (int64_t)rig->ep[1].transport->fec_assembler_timeout_ms);

    transport_stats_t tx0, tx1, rx0, rx1;
    assert(transport_get_stats(rig->ep[0].transport, &tx0));
    assert(transport_get_stats(rig->ep[1].transport, &rx0));
    media_rig_step_ms_track(rig, 60, &track);

    assert(rig->delivered_count == 1U && rig->lost_events == 0U);
    assert(transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U) == NULL);
    assert(transport_get_stats(rig->ep[0].transport, &tx1));
    assert(transport_get_stats(rig->ep[1].transport, &rx1));
    assert(tx1.ep.repair_rateless_requests_received ==
           tx0.ep.repair_rateless_requests_received + 1U);
    assert(tx1.ep.repair_rateless_symbols_sent ==
           tx0.ep.repair_rateless_symbols_sent + 1U);
    assert(tx1.ep.repair_indexed_requests_received ==
           tx0.ep.repair_indexed_requests_received);
    assert(rx1.ep.fec_objects_decoded == rx0.ep.fec_objects_decoded + 1U);
    media_assert_delivered(rig, 0, rec, rec_len);
    free(rec);
    media_rig_destroy(rig);
  }

  /* part 2: K=4, missing={0,2,3}, repairs={4,6,12} -> rank-deficient at K+0.
   * explicit RATELESS requests IR(1) (ESI 13) and decodes cleanly. */
  {
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig =
        sd_setup_track(19699, 1426, 0, false, true, true, MOQ_TRACK_DATA,
                       "sd-rq-rank-k4", &track, &alias);
    rig->ep[1].transport->repair_mode = QLINQ_REPAIR_RATELESS;
    uint64_t drop_oid = 0U;
    rig->filter_ctx = &drop_oid;
    rig->filter = sd_filter_drop_all_oid;

    uint8_t recs[4][1100];
    for (uint64_t i = 0; i < 4U; i++) {
      media_fill_pattern(recs[i], sizeof(recs[i]), (unsigned)(4100U + i));
      qlinq_send_result_t r = media_pub_ex(rig->ep[0].transport, track, 0, i,
                                           recs[i], sizeof(recs[i]));
      assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    }
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 10, &track);
    assert(rig->delivered_count == 0U);

    sent_object_cache_t *cached = transport_sent_cache_find(
        &rig->ep[0].transport->sent_cache, &track, 0U, 0U);
    assert(cached != NULL && cached->data_symbols == 4U);
    cached->next_repair_symbol = 13U;
    cached->remaining_repair_symbols = 8U;

    rig->filter = NULL;
    const uint16_t init_syms[4] = {1, 4, 6, 12};
    sd_inject_cached_symbols(rig, alias, cached, init_syms, 4U);

    frame_assembler_t *asm_slot =
        transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U);
    assert(asm_slot != NULL);
    assert(asm_slot->k_known && asm_slot->received_count == 4U);
    assert(asm_slot->ir_slack == 1U && asm_slot->gap_opened);
    assert(rig->delivered_count == 1U);

    transport_stats_t tx0, tx1, rx0, rx1;
    assert(transport_get_stats(rig->ep[0].transport, &tx0));
    assert(transport_get_stats(rig->ep[1].transport, &rx0));
    media_rig_step_ms_track(rig, 60, &track);

    assert(rig->delivered_count == 4U && rig->lost_events == 0U);
    assert(transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U) == NULL);
    assert(transport_get_stats(rig->ep[0].transport, &tx1));
    assert(transport_get_stats(rig->ep[1].transport, &rx1));
    assert(tx1.ep.repair_rateless_requests_received ==
           tx0.ep.repair_rateless_requests_received + 1U);
    assert(tx1.ep.repair_rateless_symbols_sent ==
           tx0.ep.repair_rateless_symbols_sent + 1U);
    assert(rx1.ep.fec_objects_decoded == rx0.ep.fec_objects_decoded + 1U);
    media_assert_delivered(rig, 1, recs[0], sizeof(recs[0]));
    media_assert_delivered(rig, 2, recs[2], sizeof(recs[2]));
    media_assert_delivered(rig, 3, recs[3], sizeof(recs[3]));
    media_rig_destroy(rig);
  }

  /* part 3: indexed repair accepted after IR expands symbol-framed block
   * (K=14, missing={13}, repair={24} -> total_symbols grows to 25, then AUTO
   * sends indexed SACK(1) for ESI 13 carrying hdr.total_symbols=14 < 25). */
  {
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig =
        sd_setup_track(19701, 1426, 0, false, true, true, MOQ_TRACK_DATA,
                       "sd-rq-ir-then-sack", &track, &alias);
    uint64_t drop_oid = 0U;
    rig->filter_ctx = &drop_oid;
    rig->filter = sd_filter_drop_all_oid;

    size_t sym_cap = transport_get_datagram_symbol_size(rig->ep[0].transport);
    size_t max_payload = sym_cap - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t rec_len = 13U * max_payload + 200U;
    uint8_t *rec = malloc(rec_len);
    assert(rec != NULL);
    media_fill_pattern(rec, rec_len, 4200U);
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 0, rec, rec_len);
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 10, &track);
    assert(rig->delivered_count == 0U);

    sent_object_cache_t *cached = transport_sent_cache_find(
        &rig->ep[0].transport->sent_cache, &track, 0U, 0U);
    assert(cached != NULL && cached->data_symbols == 14U &&
           cached->total_symbols == 14U);
    cached->next_repair_symbol = 25U;
    cached->remaining_repair_symbols = 8U;

    rig->filter = NULL;
    const uint16_t init_syms[14] = {0, 1, 2, 3,  4,  5,  6,
                                    7, 8, 9, 10, 11, 12, 24};
    sd_inject_cached_symbols(rig, alias, cached, init_syms, 14U);

    frame_assembler_t *asm_slot =
        transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U);
    assert(asm_slot != NULL);
    assert(asm_slot->k_known && asm_slot->total_known &&
           asm_slot->total_symbols == 25U);
    assert(asm_slot->received_count == 14U && asm_slot->ir_slack == 1U);

    uint64_t mal0 = rig->ep[1].conn->malformed_datagrams;
    transport_stats_t tx0, tx1;
    assert(transport_get_stats(rig->ep[0].transport, &tx0));
    media_rig_step_ms_track(rig, 60, &track);

    assert(rig->ep[1].conn->malformed_datagrams == mal0);
    assert(rig->delivered_count == 1U && rig->lost_events == 0U);
    assert(transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U) == NULL);
    assert(transport_get_stats(rig->ep[0].transport, &tx1));
    assert(tx1.ep.repair_indexed_requests_received ==
           tx0.ep.repair_indexed_requests_received + 1U);
    assert(tx1.ep.repair_rateless_requests_received ==
           tx0.ep.repair_rateless_requests_received);
    media_assert_delivered(rig, 0, rec, rec_len);
    free(rec);
    media_rig_destroy(rig);
  }

  /* part 4: decoder workspace memory refusal does not masquerade as rank
   * deficiency or trigger an ir_slack/IR NACK spiral. */
  {
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig =
        sd_setup_track(19702, 1426, 0, false, true, true, MOQ_TRACK_DATA,
                       "sd-rq-oom-no-spiral", &track, &alias);
    uint64_t drop_oid = 0U;
    rig->filter_ctx = &drop_oid;
    rig->filter = sd_filter_drop_all_oid;

    size_t sym_cap = transport_get_datagram_symbol_size(rig->ep[0].transport);
    size_t max_payload = sym_cap - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t rec_len = 7U * max_payload + 200U;
    uint8_t *rec = malloc(rec_len);
    assert(rec != NULL);
    media_fill_pattern(rec, rec_len, 4300U);
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 0, rec, rec_len);
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 10, &track);
    assert(rig->delivered_count == 0U);

    sent_object_cache_t *cached = transport_sent_cache_find(
        &rig->ep[0].transport->sent_cache, &track, 0U, 0U);
    assert(cached != NULL && cached->data_symbols == 8U);

    /* warm cached codec object, then cap budget right above current usage so
     * reserve_raptorq_workspace() refuses the decode matrix allocation */
    transport_t *rx_t = rig->ep[1].transport;
    fec_t *warm = transport_fec_cache_get(&rx_t->fec_cache, FEC_RAPTORQ, 8U, 2U,
                                          cached->symbol_size);
    assert(warm != NULL);
    size_t saved_limit = rx_t->fec_cache.memory.limit;
    uint64_t refusals0 = rx_t->fec_cache.memory.refusals;
    rx_t->fec_cache.memory.limit = rx_t->fec_cache.memory.current + 1U;

    rig->filter = NULL;
    const uint16_t init_syms[8] = {0, 1, 2, 3, 5, 6, 8, 9};
    sd_inject_cached_symbols(rig, alias, cached, init_syms, 8U);

    frame_assembler_t *asm_slot =
        transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U);
    assert(asm_slot != NULL);
    assert(rx_t->fec_cache.memory.refusals > refusals0);
    assert(asm_slot->received_count == 8U);
    assert(asm_slot->ir_slack == 0U);
    assert(rig->delivered_count == 0U);

    /* stepping the recovery timer must not trigger an IR/SACK NACK spiral */
    transport_stats_t tx0, tx1;
    assert(transport_get_stats(rig->ep[0].transport, &tx0));
    media_rig_step_ms_track(rig, 40, &track);
    assert(transport_get_stats(rig->ep[0].transport, &tx1));
    assert(tx1.ep.repair_rateless_requests_received ==
           tx0.ep.repair_rateless_requests_received);
    assert(tx1.ep.repair_indexed_requests_received ==
           tx0.ep.repair_indexed_requests_received);
    assert(asm_slot->ir_slack == 0U);

    /* lifting memory pressure allows clean decode without bogus ir_slack */
    rx_t->fec_cache.memory.limit = saved_limit;
    const uint16_t extra_sym[1] = {10};
    sd_inject_cached_symbols(rig, alias, cached, extra_sym, 1U);
    assert(rig->delivered_count == 1U && rig->lost_events == 0U);
    media_assert_delivered(rig, 0, rec, rec_len);
    free(rec);
    media_rig_destroy(rig);
  }

  /* part 5: steady in-order arrival restarts the no-gap idle timer instead of
   * firing a premature tail NACK anchored on first_symbol_time_ms. */
  {
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig =
        sd_setup_track(19703, 1426, 0, false, true, true, MOQ_TRACK_DATA,
                       "sd-in-order-nogap", &track, &alias);
    uint64_t drop_oid = 0U;
    rig->filter_ctx = &drop_oid;
    rig->filter = sd_filter_drop_all_oid;

    size_t sym_cap = transport_get_datagram_symbol_size(rig->ep[0].transport);
    size_t max_payload = sym_cap - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t rec_len = 7U * max_payload + 200U;
    uint8_t *rec = malloc(rec_len);
    assert(rec != NULL);
    media_fill_pattern(rec, rec_len, 4400U);
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 0, rec, rec_len);
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 10, &track);
    assert(rig->delivered_count == 0U);

    sent_object_cache_t *cached = transport_sent_cache_find(
        &rig->ep[0].transport->sent_cache, &track, 0U, 0U);
    assert(cached != NULL && cached->data_symbols == 8U);
    rig->filter = NULL;

    transport_stats_t rx0, rx1;
    assert(transport_get_stats(rig->ep[1].transport, &rx0));
    /* drip symbols 0..4 in order every 10 ms (40 ms total > 20 ms base timer)
     */
    for (uint16_t s = 0; s < 5U; s++) {
      sd_inject_cached_symbols(rig, alias, cached, &s, 1U);
      media_rig_step_ms_track(rig, 10, &track);
    }
    frame_assembler_t *asm_slot =
        transport_find_assembler(rig->ep[1].conn, alias, 0U, 0U);
    assert(asm_slot != NULL && !asm_slot->gap_opened && !asm_slot->nack_sent);
    assert(transport_get_stats(rig->ep[1].transport, &rx1));
    assert(rx1.ep.repair_requests_sent == rx0.ep.repair_requests_sent);

    /* once in-order arrival stalls, tail-loss NACK fires and recovers block */
    media_rig_step_ms_track(rig, 60, &track);
    assert(transport_get_stats(rig->ep[1].transport, &rx1));
    assert(rx1.ep.repair_requests_sent > rx0.ep.repair_requests_sent);
    assert(rig->delivered_count == 1U && rig->lost_events == 0U);
    media_assert_delivered(rig, 0, rec, rec_len);
    free(rec);
    media_rig_destroy(rig);
  }
}

/* ECN/queue congestion scales down proactive parity while preserving explicit
 * min_initial_parity_symbols floor */
static void test_congestion_proactive_parity_clamp(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19700, 1426, 0, false, false, false, MOQ_TRACK_DATA,
                     "sd-cong-clamp", &track, &alias);

  /* establish non-overridden path measurement with 10% recent loss */
  uint8_t rec[1100];
  media_fill_pattern(rec, sizeof(rec), 5000U);
  media_pub(rig->ep[0].transport, track, 0, 0, rec, sizeof(rec));
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 15, &track);

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  assert(sconn != NULL);
  transport_conn_path_t *slot = transport_conn_slot_for_native(sconn, 0, 0);
  assert(slot != NULL && !slot->state_overridden);
  slot->measurement.initialized = true;
  slot->measurement.quic_path = 0;
  slot->measurement.loss_sampled = true;
  slot->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot->state.initialized = 1;
  slot->state.p_ewma = FP_FROM_FLOAT(0.10f);

  /* clean congestion: proactive parity is emitted */
  transport_stats_t tx0, tx1;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(5010U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 10U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 15, &track);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(tx1.ep.proactive_parity_symbols_sent >
         tx0.ep.proactive_parity_symbols_sent);

  /* high congestion (>= 0.45): clamps proactive parity to 0 */
  slot->measurement.delay_cong_level = 0.60;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(5020U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 20U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 15, &track);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(tx1.ep.proactive_parity_symbols_sent ==
         tx0.ep.proactive_parity_symbols_sent);

  /* explicit min_initial_parity_symbols floor is preserved under congestion */
  qlinq_repair_policy_t pol;
  qlinq_repair_policy_init(&pol);
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_MIN_INITIAL |
                QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA;
  pol.proactive_confidence = 95.0;
  pol.min_initial_parity_symbols = 1U;
  pol.max_initial_extra_percent = 100U;
  pol.max_extra_percent = 100U;
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &track, &pol));
  slot->measurement.delay_cong_level = 0.60;
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  for (uint64_t i = 0; i < 4U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(5030U + i));
    qlinq_send_result_t r =
        media_pub_ex(rig->ep[0].transport, track, 0, 30U + i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 15, &track);
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(tx1.ep.proactive_parity_symbols_sent ==
         tx0.ep.proactive_parity_symbols_sent + 1U);

  media_rig_destroy(rig);
}

/* 14. unsubscribe retires grouped aliases against in-flight BLOCK_FRONTIER */
static void test_unsubscribe_inflight_frontier_isolation(void) {
  moq_track_id_t track;
  uint64_t old_alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19680, 1472, 0, false, false, false, MOQ_TRACK_DATA,
                     "sd-unsub-frontier", &track, &old_alias);

  transport_conn_t *sconn = rig->ep[0].transport->conns[0];
  transport_conn_t *cconn = rig->ep[1].conn;
  assert(sconn != NULL && cconn != NULL);

  assert(transport_stream_write_block_frontier_frame(sconn->stream, old_alias,
                                                     0, 0, 2, false, 0, 0));
  assert(transport_unsubscribe(rig->ep[1].transport, track));

  moq_track_id_t rel_track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "sd-after-unsub-rel");
  assert(transport_subscribe(rig->ep[1].transport, rel_track));
  uint64_t rel_alias = 0;
  assert(transport_subscriptions_find_id(&cconn->receive_subscriptions,
                                         &rel_track, &rel_alias) == 0);
  assert(rel_alias != old_alias);

  media_rig_step_ms(rig, 30);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U &&
         quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING);

  const uint8_t msg[] = "reliable-after-frontier-unsub";
  media_pub(rig->ep[0].transport, rel_track, 0, 0, msg, sizeof(msg));
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, msg, sizeof(msg));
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
  if (h->symbol_index == 0U && !media_fec_is_parity(h) &&
      log->seen_count < 64U) {
    log->seen_gids[log->seen_count] = h->group_id;
    log->seen_oids[log->seen_count++] = h->object_id;
  }
  return true;
}

static void test_publisher_return_to_previous_group_no_oid_reuse(void) {
  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19681 + mode), 1200, 0, false, rateless, !rateless,
        MOQ_TRACK_VIDEO, rateless ? "sd-return-grp-rl" : "sd-return-grp-fx",
        &track, NULL);
    rig->ep[0].transport->subblock_max_source_symbols = 2U;

    wire_id_log_t log = {0};
    rig->filter_ctx = &log;
    rig->filter = filter_log_wire_ids;

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_bytes = 3U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    const uint64_t gseq[4] = {0, 1, 0, 1}, fseq[4] = {0, 0, 1, 1};
    uint8_t *payloads[4];
    for (size_t i = 0; i < 4U; i++) {
      moq_object_t obj = sd_alloc_keyframe(track, gseq[i], fseq[i], frame_bytes,
                                           (uint32_t)(1500U + i), &payloads[i]);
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
      media_assert_delivered(rig, i, payloads[i], frame_bytes);
      free(payloads[i]);
    }

    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    if (rateless)
      assert(rx_st.fec_duplicate_objects_suppressed == 0U);

    uint8_t *filler = NULL;
    (void)sd_alloc_keyframe(track, 0, 0, frame_bytes, 1599U, &filler);
    for (uint64_t g = 2U; g <= 5U; g++) {
      assert(media_pub_ex(rig->ep[0].transport, track, g, 0, filler,
                          frame_bytes) == QLINQ_SEND_SENT);
      media_rig_step_ms_track(rig, 4, &track);
    }
    media_rig_step_ms_track(rig, 15, &track);
    size_t wire_before = log.seen_count, deliv_before = rig->delivered_count;

    assert(media_pub_ex(rig->ep[0].transport, track, 0, 2, filler,
                        frame_bytes) == QLINQ_SEND_INVALID);
    media_rig_step_ms_track(rig, 10, &track);

    assert(log.seen_count == wire_before &&
           rig->delivered_count == deliv_before);
    for (size_t i = 0; i < log.seen_count; i++)
      for (size_t j = 0; j < i; j++)
        assert(log.seen_gids[i] != log.seen_gids[j] ||
               log.seen_oids[i] != log.seen_oids[j]);
    assert(transport_get_stats(rig->ep[1].transport, &rx_st) &&
           rx_st.ep.protocol_errors == 0U);

    free(filler);
    rig->filter = NULL;
    media_rig_destroy(rig);
  }
}

/* 16. idle frontier is emitted when 2 ms timer runs before open emission */
static void test_timer_first_idle_block_frontier(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19683, 1472, 0, false, false, true, MOQ_TRACK_DATA,
                     "sd-timer-first-frontier", &track, NULL);

  media_drop_target_filter_t dctx = {.active = true, .target_oid = 0U};
  rig->filter_ctx = &dctx;
  rig->filter = media_filter_drop_target;

  uint8_t rec[120];
  media_fill_pattern(rec, sizeof(rec), 1601U);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, rec, sizeof(rec)) ==
         QLINQ_SEND_BUFFERED);
  assert(!rig->ep[0].transport->pending_group.open_emitted);

  sim_advance(&rig->net, 3ULL * MEDIA_MS);
  sim_advance(&rig->net, 2ULL * MEDIA_MS);
  assert(dctx.dropped >= 1U && rig->delivered_count == 0U);

  dctx.active = false;
  media_rig_step_ms_track(rig, 40, &track);

  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, rec, sizeof(rec));

  rig->filter = NULL;
  media_rig_destroy(rig);
}

/* 17. first ordered group is preserved in order when arriving after group 1 */
static void test_late_first_ordered_group_preserved(void) {
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19684 + mode), 1472, 0, true, rateless, false,
        MOQ_TRACK_DATA, rateless ? "sd-late-g0-rl" : "sd-late-g0-fx", &track,
        NULL);

    media_hold_dgrams_filter_t fctx = {
        .active = true, .match_group = true, .target_gid = 0U};
    rig->filter_ctx = &fctx;
    rig->filter = media_filter_hold_dgrams;

    uint8_t recs[3][220];
    const uint64_t gids[3] = {0U, 0U, 1U};
    for (size_t i = 0; i < 3U; i++) {
      media_fill_pattern(recs[i], sizeof(recs[i]), (uint32_t)(1700U + i));
      media_pub(rig->ep[0].transport, track, gids[i], 0, recs[i],
                sizeof(recs[i]));
      sd_flush_grouped(rig, &track);
    }

    media_rig_step_ms_track(rig, 4, &track);
    assert(fctx.held_count >= 2U && rig->delivered_count == 0U);

    fctx.active = false;
    media_replay_held_dgrams(rig->ep[1].conn, &fctx);
    media_rig_step_ms_track(rig, 15, &track);

    assert(rig->delivered_count == 3U && rig->reorder_lost == 0U);
    for (size_t i = 0; i < 3U; i++) {
      assert(rig->delivered_gids[i] == gids[i]);
      media_assert_delivered(rig, i, recs[i], sizeof(recs[i]));
    }

    rig->filter = NULL;
    media_rig_destroy(rig);
  }

  /* group 1 datagram arriving before any group 0 packet or control frame */
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    moq_track_id_t track;
    uint64_t alias = 0;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19692 + mode), 1472, 0, true, rateless, false,
        MOQ_TRACK_DATA, rateless ? "sd-prectrl-g0-rl" : "sd-prectrl-g0-fx",
        &track, &alias);

    uint8_t rec0[140], rec1[140];
    media_fill_pattern(rec0, sizeof(rec0), 1750U);
    media_fill_pattern(rec1, sizeof(rec1), 1751U);

    uint16_t wlen1 = (uint16_t)(QLINQ_WIRE_SYMBOL_FRAME_SIZE + sizeof(rec1));
    media_inject_framed_symbol(rig->ep[1].conn, alias, 1U, 0U, 0U, 1U, 1U,
                               wlen1, false, true, QLINQ_WIRE_SYM_WHOLE, rec1,
                               (uint16_t)sizeof(rec1));
    assert(rig->delivered_count == 0U);

    media_pub(rig->ep[0].transport, track, 0U, 0, rec0, sizeof(rec0));
    sd_flush_all(rig, &track);
    media_pub(rig->ep[0].transport, track, 1U, 0, rec1, sizeof(rec1));
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 20, &track);

    assert(rig->delivered_count == 2U && rig->reorder_lost == 0U);
    assert(rig->delivered_gids[0] == 0U && rig->delivered_gids[1] == 1U);
    media_assert_delivered(rig, 0, rec0, sizeof(rec0));
    media_assert_delivered(rig, 1, rec1, sizeof(rec1));

    media_rig_destroy(rig);
  }

  /* ordered track whose first publication has group_id > 0 settles cleanly */
  for (unsigned mode = 0; mode < 2U; mode++) {
    bool rateless = (mode == 1U);
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19686 + mode), 1472, 0, true, rateless, false,
        MOQ_TRACK_DATA, rateless ? "sd-start-g17-rl" : "sd-start-g17-fx",
        &track, NULL);

    uint8_t rec[180];
    media_fill_pattern(rec, sizeof(rec), 1799U);
    media_pub(rig->ep[0].transport, track, 17U, 0, rec, sizeof(rec));
    media_rig_step_ms_track(rig, 20, &track);

    assert(rig->delivered_count == 1U && rig->delivered_gids[0] == 17U &&
           rig->reorder_lost == 0U);
    media_assert_delivered(rig, 0, rec, sizeof(rec));

    media_rig_destroy(rig);
  }
}

/* 18. video subblock sizing reserves room for proactive parity in 64-slot path
 * datagram queues */
static void test_video_subblock_parity_headroom(void) {
  for (unsigned lossy = 0; lossy < 2U; lossy++) {
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19688 + lossy), 1200, 0, false, false, false,
        MOQ_TRACK_VIDEO, lossy ? "sd-vid-parity-20" : "sd-vid-parity-0", &track,
        NULL);
    rig->ep[0].transport->subblock_max_source_symbols =
        lossy ? QLINQ_DEFAULT_SUBBLOCK_MAX_SYMBOLS : 64U;
    media_set_max_fec_bytes(rig, 90000U);
    assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0,
                                     lossy ? 0.20 : 0.0));

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    size_t frame_len = lossy ? 62000U : 64U * sym_cap;
    uint8_t *frame = NULL;
    moq_object_t obj =
        sd_alloc_keyframe(track, 0, 0, frame_len, 1800U + lossy, &frame);
    assert(sd_retry_publish(rig, &obj, &track, 10U) == QLINQ_SEND_SENT);
    media_rig_step_ms_track(rig, 30, &track);

    assert(rig->delivered_count == 1U);
    media_assert_delivered(rig, 0, frame, frame_len);

    free(frame);
    media_rig_destroy(rig);
  }
}

/* 19. assembler replacement preserves partial delivery history across high
 * symbol indices (>= 8), remembered frontiers, and subsequent growth */
typedef struct {
  bool drop_obj0_sym0, hold_evictors, has_saved_sym0;
  media_saved_dgram_t saved_obj0_sym0;
} replace_hist_ctx_t;

static bool filter_replace_history(media_sim_rig_t *rig,
                                   const qlinq_wire_fec_header_t *h,
                                   ptls_iovec_t payload) {
  replace_hist_ctx_t *ctx = rig->filter_ctx;
  if (h->group_id == 0U && h->object_id == 0U && ctx->drop_obj0_sym0) {
    if (media_fec_is_parity(h))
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
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19690, 1320, 2U, false, true, false, MOQ_TRACK_DATA,
                     "sd-replace-partial-hist", &track, NULL);

  replace_hist_ctx_t rctx = {.drop_obj0_sym0 = true, .hold_evictors = true};
  rig->filter_ctx = &rctx;
  rig->filter = filter_replace_history;

  uint8_t recs[4][4200];
  for (size_t i = 0; i < 4U; i++) {
    media_fill_pattern(recs[i], sizeof(recs[i]), (uint32_t)(1900U + i));
    media_pub(rig->ep[0].transport, track, 0, 0, recs[i], sizeof(recs[i]));
  }
  media_rig_step_ms_track(rig, 4, &track);
  assert(rctx.has_saved_sym0 && rig->delivered_count == 3U);

  for (uint64_t e = 0; e < 2U; e++) {
    uint8_t ev_rec[2000];
    media_fill_pattern(ev_rec, sizeof(ev_rec), (uint32_t)(1950U + e));
    media_pub(rig->ep[0].transport, track, 0, 0, ev_rec, sizeof(ev_rec));
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 2, &track);
  }
  assert(rig->lost_events >= 1U);

  qlinq_wire_fec_header_t shdr;
  assert(qlinq_wire_decode_fec_header(rctx.saved_obj0_sym0.bytes,
                                      rctx.saved_obj0_sym0.len,
                                      &shdr) == QLINQ_WIRE_OK);
  assert((shdr.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0);
  transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
      &rig->ep[1].conn->receive_subscriptions, shdr.sub_id);
  assert(sub_st != NULL);
  assert(transport_dedup_lookup_frontier(&sub_st->dedup, 0U, 0U) >= 12U &&
         transport_dedup_partial_span(&sub_st->dedup, 0U, 0U) >= 12U);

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
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19692 + mode), 1472, 0, true, rateless, !rateless,
        MOQ_TRACK_DATA, rateless ? "sd-bind-close-rl" : "sd-bind-close-fx",
        &track, NULL);

    wire_id_log_t log = {0};
    rig->filter_ctx = &log;
    rig->filter = filter_log_wire_ids;

    uint8_t rec0[180], rec1[180], late0[180];
    media_fill_pattern(rec0, sizeof(rec0), 2001U);
    media_fill_pattern(rec1, sizeof(rec1), 2002U);
    media_fill_pattern(late0, sizeof(late0), 2003U);

    media_pub(rig->ep[0].transport, track, 0, 0, rec0, sizeof(rec0));
    media_pub(rig->ep[0].transport, track, 1, 0, rec1, sizeof(rec1));
    assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, late0,
                        sizeof(late0)) == QLINQ_SEND_INVALID);
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 15, &track);

    /* A reliable frontier can overtake its DATAGRAM and elicit a repair.
     * Once those sends drain, a rejected publication must add no symbols. */
    size_t wire_after_g1 = log.seen_count;
    assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, late0,
                        sizeof(late0)) == QLINQ_SEND_INVALID);
    media_rig_step_ms_track(rig, 10, &track);
    assert(log.seen_count == wire_after_g1);

    assert(rig->delivered_count == 2U && rig->reorder_lost == 0U);
    assert(rig->delivered_gids[0] == 0U && rig->delivered_gids[1] == 1U);
    media_assert_delivered(rig, 0, rec0, sizeof(rec0));
    media_assert_delivered(rig, 1, rec1, sizeof(rec1));

    rig->filter = NULL;
    media_rig_destroy(rig);
  }

  for (int mode = 0; mode < 2; mode++) {
    bool rateless = (mode == 1);
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19694 + mode), 1472, 0, true, rateless, false,
        MOQ_TRACK_DATA, rateless ? "sd-unseen-past-rl" : "sd-unseen-past-fx",
        &track, NULL);

    uint8_t rec0[160], rec1[160], rec2[160];
    media_fill_pattern(rec0, sizeof(rec0), 2010U);
    media_fill_pattern(rec1, sizeof(rec1), 2011U);
    media_fill_pattern(rec2, sizeof(rec2), 2012U);

    media_pub(rig->ep[0].transport, track, 0U, 0, rec0, sizeof(rec0));
    media_pub(rig->ep[0].transport, track, 2U, 0, rec2, sizeof(rec2));
    assert(media_pub_ex(rig->ep[0].transport, track, 1U, 0, rec1,
                        sizeof(rec1)) == QLINQ_SEND_INVALID);
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 20, &track);
    assert(media_pub_ex(rig->ep[0].transport, track, 1U, 0, rec1,
                        sizeof(rec1)) == QLINQ_SEND_INVALID);

    assert(rig->delivered_count == 2U && rig->reorder_lost == 0U);
    assert(rig->delivered_gids[0] == 0U && rig->delivered_gids[1] == 2U);
    media_assert_delivered(rig, 0, rec0, sizeof(rec0));
    media_assert_delivered(rig, 1, rec2, sizeof(rec2));

    moq_track_id_t track_hi = transport_test_track(
        MOQ_TRACK_DATA,
        rateless ? MOQ_TRACK_FLAG_FEC_RATELESS : MOQ_TRACK_FLAG_FEC_ENABLED,
        rateless ? "sd-unseen-start1-rl" : "sd-unseen-start1-fx");
    sd_subscribe(rig, track_hi);
    media_pub(rig->ep[0].transport, track_hi, 1U, 0, rec1, sizeof(rec1));
    assert(media_pub_ex(rig->ep[0].transport, track_hi, 0U, 0, rec0,
                        sizeof(rec0)) == QLINQ_SEND_INVALID);
    sd_flush_all(rig, &track_hi);
    media_rig_step_ms_track(rig, 15, &track_hi);
    assert(media_pub_ex(rig->ep[0].transport, track_hi, 0U, 0, rec0,
                        sizeof(rec0)) == QLINQ_SEND_INVALID);

    media_rig_destroy(rig);
  }
}

/* 21. video retries remain sendable when path loss estimate increases */
static void test_video_retry_sendable_on_loss_change(void) {
  for (unsigned fixed_repair = 0; fixed_repair < 2U; fixed_repair++) {
    moq_track_id_t track;
    media_sim_rig_t *rig = sd_setup_track(
        (uint16_t)(19696U + fixed_repair), 1200, 0, false, false,
        fixed_repair != 0U, MOQ_TRACK_VIDEO,
        fixed_repair ? "sd-vid-fixed-retry" : "sd-vid-loss-resume", &track,
        NULL);
    media_set_max_fec_bytes(rig, 120000U);
    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

    size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
    assert(sym_cap > 900U);
    if (fixed_repair) {
      uint8_t dummy = 0xff;
      ptls_iovec_t dvec = ptls_iovec_init(&dummy, 1);
      for (size_t i = 0; i < 40U; i++)
        quicly_send_datagram_frames_path(rig->ep[0].conn->quic, 0, &dvec, 1);
    }

    size_t frame_len =
        fixed_repair ? 50U * sym_cap
                     : 96U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
    uint8_t *frame = NULL;
    moq_object_t obj =
        sd_alloc_keyframe(track, 0, 0, frame_len, 2101U + fixed_repair, &frame);
    assert(transport_publish_ex(rig->ep[0].transport, &obj) ==
           QLINQ_SEND_WOULD_BLOCK);

    assert(
        transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.35));
    assert(sd_retry_publish(rig, &obj, &track, fixed_repair ? 25U : 20U) ==
           QLINQ_SEND_SENT);
    media_rig_step_ms_track(rig, 30, &track);
    assert(rig->delivered_count == 1U);
    media_assert_delivered(rig, 0, frame, frame_len);
    free(frame);

    if (fixed_repair) {
      assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0,
                                       0.95));
      size_t big_len = 72U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
      uint8_t *big = NULL;
      moq_object_t big_obj =
          sd_alloc_keyframe(track, 1, 0, big_len, 2103U, &big);
      assert(sd_retry_publish(rig, &big_obj, &track, 80U) == QLINQ_SEND_SENT);
      media_rig_step_ms_track(rig, 40, &track);
      assert(rig->delivered_count == 2U);
      media_assert_delivered(rig, 1, big, big_len);
      free(big);
    }
    media_rig_destroy(rig);
  }
}

/* 22. group lifetime checks at UINT64_MAX do not wrap uint64_t arithmetic */
static void test_group_lifetime_uint64_max_no_overflow(void) {
  moq_track_id_t dtrack;
  media_sim_rig_t *rig =
      sd_setup_track(19698, 1472, 0, false, false, false, MOQ_TRACK_DATA,
                     "sd-u64max-data", &dtrack, NULL);
  moq_track_id_t vtrack = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "sd-u64max-vid");
  sd_subscribe(rig, vtrack);

  uint8_t d0[128], d1[128], v0[300], v1[300];
  media_fill_pattern(d0, sizeof(d0), 2201U);
  media_fill_pattern(d1, sizeof(d1), 2202U);
  media_fill_pattern(v0, sizeof(v0), 2203U);
  media_fill_pattern(v1, sizeof(v1), 2204U);

  const uint64_t max_id = QLINQ_WIRE_MAX_VARINT;
  assert(media_pub_ex(rig->ep[0].transport, dtrack, max_id + 1U, 0, d0,
                      sizeof(d0)) == QLINQ_SEND_INVALID);
  media_pub(rig->ep[0].transport, dtrack, max_id - 1U, 0, d0, sizeof(d0));
  media_pub(rig->ep[0].transport, dtrack, max_id, 0, d1, sizeof(d1));
  media_pub(rig->ep[0].transport, dtrack, max_id, 0, d1, sizeof(d1));
  sd_flush_all(rig, &dtrack);
  media_rig_step_ms_track(rig, 3, &dtrack);
  assert(media_pub_ex(rig->ep[0].transport, dtrack, max_id - 2U, 0, d0,
                      sizeof(d0)) == QLINQ_SEND_INVALID);

  assert(media_pub_ex(rig->ep[0].transport, vtrack, max_id, 0, v0,
                      sizeof(v0)) == QLINQ_SEND_SENT);
  assert(media_pub_ex(rig->ep[0].transport, vtrack, max_id - 1U, 0, v1,
                      sizeof(v1)) == QLINQ_SEND_SENT);
  assert(media_pub_ex(rig->ep[0].transport, vtrack, max_id - 2U, 0, v0,
                      sizeof(v0)) == QLINQ_SEND_INVALID);

  media_rig_step_ms_track(rig, 20, &dtrack);
  assert(rig->delivered_count == 5U);

  /* subblocked video frame whose subblock IDs exceed QLINQ_WIRE_MAX_VARINT
   * must fail atomically before queueing any datagrams */
  moq_track_id_t sb_track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "sd-u64max-subblock");
  sd_subscribe(rig, sb_track);
  media_set_max_fec_bytes(rig, 200000U);
  uint8_t *big_vid = malloc(150000U);
  assert(big_vid != NULL);
  media_fill_pattern(big_vid, 150000U, 2205U);
  transport_t *tx = rig->ep[0].transport;
  transport_stats_t st_before, st_after;
  assert(transport_get_stats(tx, &st_before));
  assert(media_pub_ex(tx, sb_track, 1, max_id - 1U, big_vid, 150000U) ==
         QLINQ_SEND_INVALID);
  assert(transport_get_stats(tx, &st_after));
  assert(st_after.ep.proactive_source_symbols_sent ==
         st_before.ep.proactive_source_symbols_sent);
  assert(st_after.ep.datagram_framing_bytes_sent ==
         st_before.ep.datagram_framing_bytes_sent);
  free(big_vid);

  media_rig_destroy(rig);
}

/* 23. in-progress subblocked video frame remains sendable when a smaller-MTU
 * subscriber joins mid-frame, and subsequent frames adapt to smaller MTU */
static void test_in_progress_video_frame_smaller_mtu_subscriber_join(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19699, 1500, 0, false, false, false, MOQ_TRACK_VIDEO,
                     "sd-vid-small-mtu-join", &track, NULL);
  media_set_max_fec_bytes(rig, 200000U);
  for (unsigned i = 0; i < 2000U && transport_connection_datagram_symbol_size(
                                        rig->ep[0].conn) < 1350U;
       i++)
    media_rig_step_ms_track(rig, 5, &track);
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 200000, 10.0, 0.0));

  size_t sym_cap = transport_connection_datagram_symbol_size(rig->ep[0].conn);
  assert(sym_cap >= 1350U);
  size_t frame0_len = 124U * (sym_cap - QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE);
  uint8_t *frame0 = NULL;
  moq_object_t obj0 =
      sd_alloc_keyframe(track, 0, 0, frame0_len, 2301U, &frame0);
  assert(transport_publish_ex(rig->ep[0].transport, &obj0) ==
         QLINQ_SEND_WOULD_BLOCK);

  fixture_endpoint_t *sub2 =
      media_rig_add_client(rig, "127.0.0.3", 1200U, &track);
  size_t subs_before = rig->ep[0].subscriptions;
  assert(transport_subscribe(sub2->transport, track));
  for (unsigned i = 0; i < 500U && rig->ep[0].subscriptions <= subs_before; i++)
    media_rig_step_ms_track(rig, 1, &track);
  assert(rig->ep[0].subscriptions == subs_before + 1U);

  assert(sd_retry_publish(rig, &obj0, &track, 20U) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 30, &track);

  assert(rig->delivered_count == 1U && sub2->objects == 0U);
  media_assert_delivered(rig, 0, frame0, frame0_len);

  size_t frame1_len = 50000U;
  uint8_t *frame1 = NULL;
  moq_object_t obj1 =
      sd_alloc_keyframe(track, 0, 1, frame1_len, 2302U, &frame1);
  assert(sd_retry_publish(rig, &obj1, &track, 30U) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 40, &track);

  assert(rig->delivered_count == 2U && sub2->objects == 1U);
  media_assert_delivered(rig, 1, frame1, frame1_len);
  assert(rig->client2_last_size == frame1_len &&
         memcmp(rig->client2_last_copy, frame1, frame1_len) == 0);

  free(frame1);
  free(frame0);
  media_rig_destroy(rig);
}

/* A subscriber joining group 1 can receive its next object while group 0's
 * withheld tail is still recoverable for the original subscriber. */
static void test_late_join_with_previous_tail_in_flight(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19919, 1472, 0, false, true, true, MOQ_TRACK_DATA,
                     "join-after-rollover", &track, NULL);
  transport_t *tx = rig->ep[0].transport;
  fixture_endpoint_t *late =
      media_rig_add_client(rig, "127.0.0.3", 1472, &track);
  media_drop_target_filter_t drop = {
      .active = true, .match_group = true, .target_gid = 0U, .target_oid = 1U};
  rig->filter_ctx = &drop;
  rig->filter = media_filter_drop_target;

  uint8_t record[96];
  for (size_t i = 0; i < 3U; i++) {
    media_fill_pattern(record, sizeof(record), (uint32_t)i);
    media_pub(tx, track, i == 2U, 0, record, sizeof(record));
    sd_flush_all(rig, &track);
    media_rig_step_ms(rig, 5U);
  }
  assert(drop.dropped > 0U);
  assert(media_count_delivered_id(rig, 0U, 1U) == 0U);
  assert(media_count_delivered_id(rig, 1U, 0U) == 1U);

  assert(transport_subscribe_conn(late->transport, late->conn, track));
  for (unsigned i = 0; i < 300U && rig->ep[0].subscriptions != 2U; i++)
    media_rig_step_ms(rig, 1U);
  assert(rig->ep[0].subscriptions == 2U);
  drop.active = false;
  media_fill_pattern(record, sizeof(record), 3U);
  media_pub(tx, track, 1U, 0U, record, sizeof(record));
  sd_flush_all(rig, &track);
  for (unsigned i = 0;
       i < 2000U && (rig->delivered_count < 4 || !late->objects); i++)
    media_rig_step_ms(rig, 1U);

  assert(rig->delivered_count == 4U && rig->lost_events == 0U);
  assert(media_count_delivered_id(rig, 0U, 1U) == 1U);
  assert(media_count_delivered_id(rig, 1U, 1U) == 1U);
  assert(!late->failed && late->objects == 1U);
  assert(rig->client2_last_size == sizeof(record));
  assert(memcmp(rig->client2_last_copy, record, sizeof(record)) == 0);

  const track_subscription_t *sub =
      transport_subscriptions_find(&late->conn->receive_subscriptions, &track);
  assert(sub);
  const transport_object_gap_state_t *gap =
      transport_object_gap(late->conn, sub->sub_id);
  bool saw_current = false;
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    const transport_group_checkpoint_t *checkpoint = &gap->group_checkpoints[i];
    if (checkpoint->active) {
      assert(checkpoint->group_id == 1U && checkpoint->last_object_id == 1U);
      saw_current = true;
    }
  }
  assert(saw_current);
  media_rig_destroy(rig);
}

/* A terminal frontier can cover the entire 64-bit object space on a sparse
 * track. A retirement event has already charged its own object as lost. */
static void test_sparse_max_frontier(void) {
  moq_track_id_t track;
  uint64_t alias;
  media_sim_rig_t *rig =
      sd_setup_track(19691, 1472, 0, true, false, false, MOQ_TRACK_DATA,
                     "sd-sparse-frontier", &track, &alias);
  qlinq_reorder_t *r = &rig->reorder_storage;
  transport_t *t = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[1].conn;
  transport_subscription_state_t *st =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  assert(st);
  uint8_t rec = 0x31;
  sd_inject_whole(conn, alias, 0, 0, &rec, 1);
  transport_event_t retired = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                               .object = {.group_id = 0, .object_id = 2},
                               .loss_terminal = true};
  assert(qlinq_reorder_object_lost(r, t, conn, &track, &retired) ==
         QLINQ_REORDER_OK);
  sd_inject_whole(conn, alias, 0, 3, &rec, 1);
  assert(rig->delivered_count == 1);

  transport_dedup_note_control_group(&st->dedup, 0, UINT64_MAX, true);
  sd_inject_whole(conn, alias, 1, 0, &rec, 1);
  assert(qlinq_reorder_advance_fixedrate(r, t, conn, &track,
                                         transport_now_ms(t), true));
  assert(rig->delivered_count == 3 && rig->delivered_gids[1] == 0 &&
         rig->delivered_oids[1] == 3 && rig->delivered_gids[2] == 1);
  assert(rig->reorder_lost == UINT64_MAX - 1U);

  /* Serve the highest ID in the next group; its retransmission and frontier
   * must neither reopen the group nor wrap the accumulated loss count. */
  transport_event_t max_ev = {.type = TRANSPORT_EVENT_OBJECT,
                              .conn = conn,
                              .track_id = track,
                              .object = {.track_id = track,
                                         .group_id = 1,
                                         .object_id = UINT64_MAX,
                                         .data = &rec,
                                         .size = 1}};
  assert(qlinq_reorder_receive(r, t, conn, &track, &max_ev) ==
         QLINQ_REORDER_OK);
  assert(qlinq_reorder_advance_fixedrate(r, t, conn, &track,
                                         transport_now_ms(t) + 60000, false));
  assert(rig->delivered_count == 4 && rig->delivered_oids[3] == UINT64_MAX);
  assert(qlinq_reorder_group_past(qlinq_reorder_head(r), UINT64_MAX));
  transport_event_t duplicate = {
      .type = TRANSPORT_EVENT_OBJECT,
      .object = {
          .group_id = 1, .object_id = UINT64_MAX, .data = &rec, .size = 1}};
  assert(qlinq_reorder_receive(r, t, conn, &track, &duplicate) ==
         QLINQ_REORDER_OK);
  transport_dedup_note_control_group(&st->dedup, 1, UINT64_MAX, true);
  sd_inject_whole(conn, alias, 2, 0, &rec, 1);
  assert(rig->delivered_count == 5 && rig->delivered_gids[4] == 2);
  assert(rig->reorder_lost == UINT64_MAX && r->bytes == 0);
  media_rig_destroy(rig);
}

static void test_partial_object_timeout(void) {
  moq_track_id_t track;
  uint64_t alias;
  uint8_t rec = 0x31;
  media_sim_rig_t *rig =
      sd_setup_track(19693, 1472, 0, true, false, false, MOQ_TRACK_DATA,
                     "sd-partial-timeout", &track, &alias);
  transport_conn_t *conn = rig->ep[1].conn;
  conn->transport->fec_assembler_timeout_ms = 50;

  /* The first record can be delivered before the second symbol times out. */
  media_inject_framed_symbol(conn, alias, 0, 0, 0, 2, 2, 64, false, false,
                             QLINQ_WIRE_SYM_WHOLE, &rec, 1);
  assert(rig->delivered_count == 1 && rig->reorder_lost == 0);
  media_rig_step_ms_track(rig, 100, &track);
  assert(rig->lost_events == 1 && rig->last_loss_terminal);
  sd_inject_whole(conn, alias, 0, 1, &rec, 1);
  assert(rig->delivered_count == 2 && rig->delivered_oids[1] == 1);
  assert(rig->reorder_lost == 1);
  media_rig_destroy(rig);
}

static void test_loss_between_buffered_groups(bool gap, bool late,
                                              uint64_t lost_id) {
  moq_track_id_t track;
  uint64_t alias;
  uint8_t rec = 0x31;
  media_sim_rig_t *rig =
      sd_setup_track(19694, 1472, 0, true, false, false, MOQ_TRACK_DATA,
                     "sd-between-groups", &track, &alias);
  transport_conn_t *conn = rig->ep[1].conn;
  conn->transport->fec_assembler_timeout_ms = 50;

  /* At timeout group 1 either falls between two buffered groups or has
   * already been passed, depending on whether group 0 still has a gap. */
  media_inject_framed_symbol(conn, alias, 1, lost_id, 1, 2, 2, 64, false, true,
                             QLINQ_WIRE_SYM_FRAG_END, &rec, 1);
  media_rig_step_ms_track(rig, 20, &track);
  sd_inject_whole(conn, alias, 0, 0, &rec, 1);
  if (gap)
    sd_inject_whole(conn, alias, 0, 2, &rec, 1);
  sd_inject_whole(conn, alias, 2, 0, &rec, 1);
  media_rig_step_ms_track(rig, 40, &track);
  assert(rig->lost_events == 1 && rig->last_loss_terminal);
  assert(rig->delivered_count == (gap ? 1U : 2U) && rig->reorder_lost == 1);

  /* Late records expose the already counted loss at 1:1 as a gap. */
  if (late) {
    sd_inject_whole(conn, alias, 1, 0, &rec, 1);
    sd_inject_whole(conn, alias, 1, 2, &rec, 1);
  }
  media_rig_step_ms_track(rig, 100, &track);
  assert(rig->reorder_lost == (gap ? 2U : 1U));
  assert(rig->delivered_count == (gap ? (late ? 5U : 3U) : 2U));
  if (gap) {
    assert(rig->delivered_gids[1] == 0 && rig->delivered_oids[1] == 2);
    if (late) {
      assert(rig->delivered_gids[2] == 1 && rig->delivered_oids[2] == 0);
      assert(rig->delivered_gids[3] == 1 && rig->delivered_oids[3] == 2);
    }
  }
  size_t last = rig->delivered_count - 1;
  assert(rig->delivered_gids[last] == 2 && rig->delivered_oids[last] == 0);
  media_rig_destroy(rig);
}

/* A terminal loss beyond the staged window must preserve buffered records
 * while making room for a deduplicated retirement marker. */
static void test_staged_far_terminal_loss(void) {
  moq_track_id_t track;
  uint64_t alias;
  media_sim_rig_t *rig =
      sd_setup_track(19692, 1472, 0, true, false, false, MOQ_TRACK_DATA,
                     "sd-staged-retirement", &track, &alias);
  qlinq_reorder_t *r = &rig->reorder_storage;
  transport_t *t = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[1].conn;
  uint8_t rec = 0x31;
  sd_inject_whole(conn, alias, 0, 0, &rec, 1);
  sd_inject_whole(conn, alias, 0, 2, &rec, 1);
  sd_inject_whole(conn, alias, 1, 0, &rec, 1);
  assert(qlinq_reorder_staged_const(r)->initialized);
  transport_event_t retired = {.type = TRANSPORT_EVENT_OBJECT_LOST,
                               .object = {.group_id = 1, .object_id = 4097},
                               .loss_terminal = true};
  for (unsigned i = 0; i < 2; i++)
    assert(qlinq_reorder_object_lost(r, t, conn, &track, &retired) ==
           QLINQ_REORDER_OK);
  sd_inject_whole(conn, alias, 1, 4098, &rec, 1);
  assert(qlinq_reorder_advance_fixedrate(r, t, conn, &track,
                                         transport_now_ms(t) + 60000, false));
  assert(rig->delivered_count == 4 && rig->reorder_lost == 4098);
  assert(rig->delivered_gids[1] == 0 && rig->delivered_oids[1] == 2);
  assert(rig->delivered_gids[2] == 1 && rig->delivered_oids[2] == 0);
  assert(rig->delivered_gids[3] == 1 && rig->delivered_oids[3] == 4098);
  media_rig_destroy(rig);
}

static void sd_checkpoint(transport_conn_t *conn, uint64_t alias,
                          uint64_t group_id, uint64_t last) {
  qlinq_wire_track_checkpoint_t checkpoint = {
      .sub_id = alias, .group_id = group_id, .final_object_id = last};
  assert(transport_recovery_checkpoint(conn, &checkpoint) == NULL);
}

/* Group 1 has no slot when its retirement arrives between groups 0 and 2.
 * Checkpointed streams have no gap timer to unblock the reopened group. */
static void test_reopened_retired_group(bool count_losses,
                                        const unsigned order[5]) {
  moq_track_id_t track;
  uint64_t alias;
  uint8_t rec = 0x25;
  media_sim_rig_t *rig =
      sd_setup_track(19325, 1472, 0, true, true, false, MOQ_TRACK_DATA,
                     "sd-reopened-retirement", &track, &alias);
  transport_conn_t *conn = rig->ep[1].conn;
  qlinq_reorder_t *r = rig->reorder;
  if (!count_losses) {
    qlinq_reorder_destroy(r);
    assert(qlinq_reorder_init(r, 256, 8U * 1024U * 1024U, true, false, true,
                              media_on_reorder_emit, rig, NULL));
  }
  sd_inject_whole(conn, alias, 0, 0, &rec, 1);
  sd_checkpoint(conn, alias, 0, 1);
  sd_checkpoint(conn, alias, 1, 2);
  static const struct {
    bool retire;
    uint64_t group_id, object_id;
  } events[] = {
      {true, 0, 1}, {true, 1, 1}, {false, 1, 0}, {false, 1, 2}, {false, 2, 0}};
  for (size_t i = 0; i < 5; i++) {
    unsigned e = order[i];
    if (events[e].retire)
      assert(transport_recovery_retire(conn, alias, events[e].group_id,
                                       events[e].object_id));
    else
      sd_inject_whole(conn, alias, events[e].group_id, events[e].object_id,
                      &rec, 1);
    assert(qlinq_reorder_sync_baseline(r, conn, &track));
  }
  sd_checkpoint(conn, alias, 2, 0);
  qlinq_wire_track_end_t end = {
      .sub_id = alias, .group_id = 2, .final_object_id = 0};
  assert(transport_recovery_finish(conn, &end) == NULL);
  assert(qlinq_reorder_sync_baseline(r, conn, &track));

  assert(transport_rx_history_settled_through(conn->transport, conn, &track, 2,
                                              0));
  assert(rig->lost_events == 2 &&
         rig->reorder_lost == (count_losses ? 2U : 0U));
  assert(qlinq_reorder_pending_records(r) == 0);
  assert(rig->delivered_count == 4);
  assert(rig->delivered_gids[0] == 0 && rig->delivered_oids[0] == 0);
  assert(rig->delivered_gids[1] == 1 && rig->delivered_oids[1] == 0);
  assert(rig->delivered_gids[2] == 1 && rig->delivered_oids[2] == 2);
  assert(rig->delivered_gids[3] == 2 && rig->delivered_oids[3] == 0);
  media_rig_destroy(rig);
}

static void test_rateless_proactive_parity_credit(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19720, 1460, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-rl-credit", &track, &alias);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = rig->ep[0].conn;
  qlinq_repair_policy_t pol;
  qlinq_repair_policy_init(&pol);
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                QLINQ_REPAIR_MAX_INITIAL_EXTRA;
  pol.proactive_confidence = 95.0;
  pol.reactive_repair = true;
  pol.max_initial_extra_percent = 15U;
  assert(transport_set_track_repair_policy(tx, &track, &pol));
  assert(transport_set_track_repair_policy(rig->ep[1].transport, &track, &pol));

  uint8_t rec[1100];
  /* clean link (0% loss): 0 proactive parity across 10 small K=3 blocks */
  transport_stats_t st0, st1;
  assert(transport_get_stats(tx, &st0));
  for (uint64_t blk = 0; blk < 10U; blk++) {
    for (uint64_t s = 0; s < 3U; s++) {
      media_fill_pattern(rec, sizeof(rec), (unsigned)(blk * 10U + s));
      qlinq_send_result_t r =
          media_pub_ex(tx, track, 0, blk * 3U + s, rec, sizeof(rec));
      assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    }
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 15, &track);
  }
  assert(transport_get_stats(tx, &st1));
  assert(st1.ep.proactive_parity_symbols_sent ==
         st0.ep.proactive_parity_symbols_sent);

  /* tiny sporadic loss (0.1% < 0.5% threshold): still 0 proactive parity */
  assert(transport_mock_native_path_state(tx, tx_conn, 0, 50000, 20, 0.001));
  assert(transport_get_stats(tx, &st0));
  for (uint64_t blk = 10U; blk < 20U; blk++) {
    for (uint64_t s = 0; s < 3U; s++) {
      media_fill_pattern(rec, sizeof(rec), (unsigned)(blk * 10U + s));
      qlinq_send_result_t r =
          media_pub_ex(tx, track, 0, blk * 3U + s, rec, sizeof(rec));
      assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    }
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 15, &track);
  }
  assert(transport_get_stats(tx, &st1));
  assert(st1.ep.proactive_parity_symbols_sent ==
         st0.ep.proactive_parity_symbols_sent);

  /* 1% WAN loss on small K=3 blocks: cross-object credit emits proactive parity
   */
  assert(transport_mock_native_path_state(tx, tx_conn, 0, 50000, 20, 0.01));
  assert(tx_conn->native_paths[0].state.p_ewma > 0);
  assert(transport_get_stats(tx, &st0));
  for (uint64_t blk = 20U; blk < 35U; blk++) {
    for (uint64_t s = 0; s < 3U; s++) {
      media_fill_pattern(rec, sizeof(rec), (unsigned)(blk * 10U + s));
      qlinq_send_result_t r =
          media_pub_ex(tx, track, 0, blk * 3U + s, rec, sizeof(rec));
      assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
    }
    sd_flush_all(rig, &track);
    media_rig_step_ms_track(rig, 15, &track);
  }
  assert(transport_get_stats(tx, &st1));
  assert(st1.ep.proactive_parity_symbols_sent >
         st0.ep.proactive_parity_symbols_sent);
  media_rig_destroy(rig);
}

static void test_group_mtu_under_backpressure(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19721, 1472, 0, true, false, false, MOQ_TRACK_DATA,
                     "sd-mtu-bp", &track, &alias);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = rig->ep[0].conn;
  /* fill datagram stage to 64/64 so transport_publication_symbol_size() == 0 */
  const uint8_t filler = 0;
  for (size_t i = 0; i < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; i++)
    assert(transport_queue_datagram(tx_conn, 0, ptls_iovec_init(&filler, 1)));
  qlinq_route_policy_t route = {0};
  assert(transport_publication_symbol_size(tx_conn, &route,
                                           TRANSPORT_DGRAM_STANDARD) == 0);
  /* publishing a 1228 B record must read real path MTU (> 1237), not 1200 */
  uint8_t rec[1228];
  media_fill_pattern(rec, sizeof(rec), 42U);
  qlinq_send_result_t r = media_pub_ex(tx, track, 1, 0, rec, sizeof(rec));
  assert(r == QLINQ_SEND_BUFFERED);
  bool found = false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (tx->pending_groups[b].size != 0) {
      found = true;
      assert(tx->pending_groups[b].row_stride >
             sizeof(rec) + QLINQ_WIRE_SYMBOL_FRAME_SIZE);
      assert(tx->pending_groups[b].symbol_count == 1U);
    }
  }
  assert(found);
  media_rig_destroy(rig);
}

static void test_fec_gso_no_fate_sharing(void) {
  /* fixedrate proactive FEC disables UDP_SEGMENT GSO (gso == 1) */
  moq_track_id_t fr_track;
  uint64_t alias = 0;
  media_sim_rig_t *fr =
      sd_setup_track(19722, 1460, 0, true, false, false, MOQ_TRACK_DATA,
                     "sd-fr-gso", &fr_track, &alias);
  transport_t *tx = fr->ep[0].transport;
  transport_conn_t *tx_conn = fr->ep[0].conn;
  uint8_t rec[1100];
  media_fill_pattern(rec, sizeof(rec), 1U);
  for (uint64_t i = 0; i < 3U; i++) {
    qlinq_send_result_t r = media_pub_ex(tx, fr_track, 1, i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  assert(transport_publish_flush(tx));
  assert(tx_conn->dgram_stage_count > 0);
  for (size_t i = 0; i < tx_conn->dgram_stage_count; i++) {
    size_t idx = (tx_conn->dgram_stage_head + i) % QLINQ_DGRAM_STAGE_CAPACITY;
    assert(tx_conn->dgram_stage[idx].no_gso);
  }
  media_rig_destroy(fr);

  /* rateless keeps GSO on clean links (0% loss) and disables GSO once loss is
   * observed */
  moq_track_id_t rl_track;
  media_sim_rig_t *rl =
      sd_setup_track(19723, 1460, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-rl-gso", &rl_track, &alias);
  tx = rl->ep[0].transport;
  tx_conn = rl->ep[0].conn;
  for (uint64_t i = 0; i < 3U; i++) {
    qlinq_send_result_t r = media_pub_ex(tx, rl_track, 1, i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  assert(transport_publish_flush(tx));
  assert(tx_conn->dgram_stage_count > 0);
  for (size_t i = 0; i < tx_conn->dgram_stage_count; i++) {
    size_t idx = (tx_conn->dgram_stage_head + i) % QLINQ_DGRAM_STAGE_CAPACITY;
    assert(!tx_conn->dgram_stage[idx].no_gso);
  }
  media_rig_step_ms_track(rl, 15, &rl_track);

  assert(transport_mock_native_path_state(tx, tx_conn, 0, 50000, 20, 0.01));
  for (uint64_t i = 3U; i < 6U; i++) {
    qlinq_send_result_t r = media_pub_ex(tx, rl_track, 1, i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  assert(transport_publish_flush(tx));
  assert(tx_conn->dgram_stage_count > 0);
  for (size_t i = 0; i < tx_conn->dgram_stage_count; i++) {
    size_t idx = (tx_conn->dgram_stage_head + i) % QLINQ_DGRAM_STAGE_CAPACITY;
    assert(tx_conn->dgram_stage[idx].no_gso);
  }
  media_rig_destroy(rl);
}

static void test_single_path_pto_suspect_retains_repairs(void) {
  moq_track_id_t track;
  uint64_t alias = 0;
  media_sim_rig_t *rig =
      sd_setup_track(19724, 1460, 0, false, true, false, MOQ_TRACK_DATA,
                     "sd-sp-pto", &track, &alias);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = rig->ep[0].conn;
  transport_conn_t *rx_conn = rig->ep[1].conn;
  rig->fwd_delay_ns = 20ULL * MEDIA_MS;
  rig->rev_delay_ns = 20ULL * MEDIA_MS;

  uint8_t rec[1100];
  for (uint64_t i = 0; i < 6U; i++) {
    media_fill_pattern(rec, sizeof(rec), (unsigned)(100U + i));
    qlinq_send_result_t r = media_pub_ex(tx, track, 0, i, rec, sizeof(rec));
    assert(r == QLINQ_SEND_BUFFERED || r == QLINQ_SEND_SENT);
  }
  sd_flush_all(rig, &track);
  media_rig_step_ms_track(rig, 80, &track);
  assert(rig->delivered_count == 6U);

  /* induce transient outage until sole path reaches pto_count >= 2 */
  uint64_t outage_end_ns = rig->net.now_ns + 800ULL * MEDIA_MS;
  rig->nodes[0].drop_until_ns = outage_end_ns;
  rig->nodes[1].drop_until_ns = outage_end_ns;
  media_fill_pattern(rec, sizeof(rec), 200U);
  assert(media_pub_ex(tx, track, 0, 6U, rec, sizeof(rec)) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(tx));
  quicly_path_stats_t pst = {0};
  while (rig->net.now_ns < outage_end_ns) {
    media_rig_step_ms_track(rig, 10, &track);
    if (quicly_get_path_stats(tx_conn->quic, 0, &pst) == 0 &&
        pst.pto_count >= TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD)
      break;
  }
  assert(pst.pto_count >= TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD);

  /* single-path connection must NOT treat its sole path as suspect or discard
   * staged datagrams/repairs */
  assert(!transport_conn_path_is_suspect(tx_conn, &pst));
  /* stale scheduler_paths with an unavailable second bit must not treat the
   * lone live path as suspect before tq_refresh_scheduler_paths() runs */
  transport_path_mask_t saved_paths = tx_conn->scheduler_paths;
  transport_path_mask_set(&tx_conn->scheduler_paths, 1U);
  assert(!transport_conn_path_is_suspect(tx_conn, &pst));
  tx_conn->scheduler_paths = saved_paths;
  size_t avail = 0;
  assert(transport_datagram_payload_limit_for_class(
             tx_conn, 0, TRANSPORT_DGRAM_URGENT_REPAIR, &avail) > 0 &&
         avail > 0);
  /* fill stage to 64/64 while pto_count >= 2: tq_refresh_scheduler_paths()
   * must keep all staged datagrams, and NACKs must defer cleanly (0 qfail) */
  const uint8_t filler = 0;
  size_t before_fill = quicly_get_num_datagram_frames_path(tx_conn->quic, 0);
  for (size_t i = before_fill; i < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; i++)
    assert(transport_queue_datagram(tx_conn, 0, ptls_iovec_init(&filler, 1)));
  assert(quicly_get_num_datagram_frames_path(tx_conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  tq_refresh_scheduler_paths(tx_conn);
  assert(quicly_get_num_datagram_frames_path(tx_conn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);

  /* restore link, clear filler, verify object 6 recovers with 0 qfail */
  quicly_discard_datagram_frames(tx_conn->quic, 0);
  rig->nodes[0].drop_until_ns = 0;
  rig->nodes[1].drop_until_ns = 0;
  assert(transport_recovery_send_nack(rx_conn, alias, 0, 2U, NULL, 1U, true));
  media_rig_step_ms_track(rig, 400, &track);
  assert(rig->delivered_count == 7U);
  assert(tx->stats.ep.repair_queue_failures == 0U);
  media_rig_destroy(rig);
}

/* Exercise all arrival orders with and without a statistics counter. */
static void test_reopened_retired_permutations(unsigned order[5], size_t depth,
                                               unsigned used) {
  if (depth == 5) {
    test_reopened_retired_group(true, order);
    test_reopened_retired_group(false, order);
    return;
  }
  for (unsigned e = 0; e < 5; e++) {
    if (used & (1U << e))
      continue;
    order[depth] = e;
    test_reopened_retired_permutations(order, depth + 1, used | (1U << e));
  }
}
#ifdef __linux__
static bool fail_delivery_realloc;
void *__real_realloc(void *, size_t);
void *__wrap_realloc(void *ptr, size_t size) {
  if (fail_delivery_realloc && size == 4096U)
    return NULL;
  return __real_realloc(ptr, size);
}

static bool fail_group_copy;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t size) {
  if (fail_group_copy && size == 124U)
    return NULL;
  return __real_malloc(size);
}

static void test_group_copy_allocation_retry(void) {
  moq_track_id_t track;
  uint64_t alias;
  media_sim_rig_t *rig =
      sd_setup_track(19894, 1472, 0, false, true, false, MOQ_TRACK_DATA,
                     "group-copy-retry", &track, &alias);
  uint8_t data[124] = {0, 60};
  memset(data + 2, 0x31, 60);
  data[62] = 0;
  data[63] = 60;
  memset(data + 64, 0x32, 60);
  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 64] = {0};
  qlinq_wire_fec_header_t hdr = {.sub_id = alias,
                                 .flags = 0,
                                 .group_id = 1,
                                 .object_id = 0,
                                 .total_symbols = 2,
                                 .data_symbols = 2,
                                 .symbol_size = 64,
                                 .original_size = sizeof(data),
                                 .wire_payload_size = 0};
  size_t hlen = qlinq_wire_fec_header_size(&hdr);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(packet, sizeof(packet),
                                                  &hdr) == QLINQ_WIRE_OK);
  memcpy(packet + hlen, data, 64);
  transport_protocol_receive_datagram(
      rig->ep[1].conn, ptls_iovec_init(packet, hlen + 64), false, 0);
  hdr.symbol_index = 1;
  hdr.wire_payload_size = 0;
  hlen = qlinq_wire_fec_header_size(&hdr);
  assert(hlen > 0 && qlinq_wire_encode_fec_header(packet, sizeof(packet),
                                                  &hdr) == QLINQ_WIRE_OK);
  memcpy(packet + hlen, data + 64, 60);
  fail_group_copy = true;
  transport_protocol_receive_datagram(
      rig->ep[1].conn, ptls_iovec_init(packet, hlen + 60), false, 0);
  assert(rig->delivered_count == 0);
  assert(transport_find_assembler(rig->ep[1].conn, alias, 1, 0));
  assert(!transport_rx_history_is_terminal(
      transport_subscriptions_get_state(&rig->ep[1].conn->receive_subscriptions,
                                        alias),
      true, 1, 0));
  fail_group_copy = false;
  media_rig_step_ms_track(rig, 15, &track);
  assert(rig->delivered_count == 2);
  media_assert_delivered(rig, 0, data + 2, 60);
  media_assert_delivered(rig, 1, data + 64, 60);
  media_rig_destroy(rig);
}

static void test_delivery_allocation_retry(void) {
  for (unsigned fragmented = 0; fragmented < 2; fragmented++) {
    moq_track_id_t track;
    uint64_t alias;
    media_sim_rig_t *rig =
        sd_setup_track(19891, 1472, 0, false, true, false, MOQ_TRACK_DATA,
                       "allocation-retry", &track, &alias);
    const uint8_t record[] = "retained until dispatch";
    transport_t *rx = rig->ep[1].transport;
    free(rx->delivery_buffer);
    rx->delivery_buffer = NULL;
    rx->delivery_buffer_capacity = 0;
    fail_delivery_realloc = true;
    if (fragmented) {
      media_inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 0, 2, 2, 64,
                                 false, false, QLINQ_WIRE_SYM_FRAG_START,
                                 record, 10);
      media_inject_framed_symbol(rig->ep[1].conn, alias, 1, 0, 1, 2, 2, 64,
                                 false, true, QLINQ_WIRE_SYM_FRAG_END,
                                 record + 10, sizeof(record) - 10);
    } else {
      sd_inject_whole(rig->ep[1].conn, alias, 1, 0, record, sizeof(record));
    }
    assert(rig->delivered_count == 0);
    assert(transport_find_assembler(rig->ep[1].conn, alias, 1, 0) != NULL);
    assert(!transport_rx_history_is_terminal(
        transport_subscriptions_get_state(
            &rig->ep[1].conn->receive_subscriptions, alias),
        true, 1, 0));
    fail_delivery_realloc = false;
    media_rig_step_ms_track(rig, 15, &track);
    assert(rig->delivered_count == 1);
    media_assert_delivered(rig, 0, record, sizeof(record));
    media_rig_destroy(rig);
  }
}

#endif

static void test_close_backpressure_retry(void) {
  media_sim_rig_t *rig = media_rig_create(19892, 1472, 0, false, false);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "close-retry");
  sd_subscribe(rig, track);
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[1].conn;
  size_t limit = rx->limits.max_stream_egress_bytes;
  rx->limits.max_stream_egress_bytes = 0;
  assert(!transport_unsubscribe(rx, track));
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->receive_subscriptions, &track);
  assert(sub && !sub->pending_unsubscribe);
  media_rig_step_ms_track(rig, 10, &track);
  assert(
      transport_subscriptions_find_const(&conn->receive_subscriptions, &track));
  transport_unsubscribe_deferred(rx, track);
  assert(sub->pending_unsubscribe &&
         conn->receive_subscriptions.pending_unsubscribe_count == 1);
  moq_track_id_t replacement = track;
  replacement.flags = 0;
  assert(!transport_subscribe(rx, replacement));
  rx->limits.max_stream_egress_bytes = limit;
  media_rig_step_ms_track(rig, 10, &track);
  assert(!transport_subscriptions_find_const(&conn->receive_subscriptions,
                                             &track));
  assert(conn->receive_subscriptions.pending_unsubscribe_count == 0);
  assert(transport_subscribe(rx, replacement));
  media_rig_destroy(rig);
}

static void test_subblock_memory_expiration(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      sd_setup_track(19893, 1472, 0, false, false, false, MOQ_TRACK_VIDEO,
                     "subblock-expiration", &track, NULL);
  rig->ep[0].transport->subblock_max_source_symbols = 4;
  subblock_capture_t cap = {0};
  rig->filter_ctx = &cap;
  rig->filter = filter_capture_subblocks;
  uint8_t frame[12000];
  media_fill_pattern(frame, sizeof(frame), 4242);
  moq_object_t obj = media_make_obj(track, 7, 55, frame, sizeof(frame));
  obj.is_keyframe = true;
  assert(transport_publish_ex(rig->ep[0].transport, &obj) == QLINQ_SEND_SENT);
  media_rig_step_ms_track(rig, 10, &track);
  rig->filter = NULL;
  replay_subblock(rig, &cap, 0);
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[1].conn;
  size_t retained = 0;
  for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++)
    retained += conn->receive->subblock_frames[i].total_bytes;
  assert(retained > 0 && rx->assembler_memory_bytes >= retained);
  /* idle decoder storage can make room for the next slice without discarding
   * slices already retained for this frame */
  size_t available =
      rx->limits.max_receive_memory_bytes - rx->assembler_memory_bytes;
  assert(rx->assembler_pool_bytes > 0);
  assert(transport_make_receive_room(rx, NULL, available));
  assert(rx->assembler_pool_bytes == 0);
  int64_t deadline = transport_subblock_deadline(conn);
  assert(deadline != INT64_MAX);
  size_t before = rx->assembler_memory_bytes;
  transport_expire_subblock_frames(rx, conn, deadline);
  assert(rx->assembler_memory_bytes == before - retained);
  assert(transport_subblock_deadline(conn) == INT64_MAX);
  replay_subblock(rig, &cap, 1);
  replay_subblock(rig, &cap, 2);
  assert(rig->delivered_count == 0);
  media_rig_destroy(rig);
}

int main(void) {
#ifdef __linux__
  test_delivery_allocation_retry();
  test_group_copy_allocation_retry();
#endif
  test_close_backpressure_retry();
  test_subblock_memory_expiration();
  unsigned order[5];
  test_reopened_retired_permutations(order, 0, 0);
  test_partial_object_timeout();
  test_loss_between_buffered_groups(true, false, 0);
  test_loss_between_buffered_groups(true, false, 1);
  test_loss_between_buffered_groups(true, true, 1);
  test_loss_between_buffered_groups(false, false, 1);
  test_loss_between_buffered_groups(false, true, 1);
  test_staged_far_terminal_loss();
  test_sparse_max_frontier();
  test_late_join_with_previous_tail_in_flight();
  test_early_systematic_and_ordering();
  test_compact_voice_open_rows();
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
  test_prearrival_frontier_defers_fixedrate_nack();
  test_rateless_harq_sack_and_ir_escalation();
  test_rateless_harq_sack_ir_crossover();
  test_raptorq_rank_deficiency_recovery();
  test_congestion_proactive_parity_clamp();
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
  test_rateless_proactive_parity_credit();
  test_group_mtu_under_backpressure();
  test_fec_gso_no_fate_sharing();
  test_single_path_pto_suspect_retains_repairs();
  puts("===SYSTEMATIC DELIVERY OK===");
  return 0;
}
