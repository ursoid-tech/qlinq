/* phase 3 gate tests: stage-specific deadlines, asymmetric OWD, regime switch,
 * mixed-deadline coalescing, fast gap NACKs, BDP limiters, and EDF staging */
#include "media_sim_fixture.h"

#include <stdio.h>

static void p3_subscribe(media_sim_rig_t *rig, moq_track_id_t track) {
  media_rig_subscribe_ex(rig, track, 80U);
}

static void p3_set_reactive_max_age_policy(media_sim_rig_t *rig,
                                           uint32_t max_age_ms) {
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                          QLINQ_REPAIR_MAX_AGE |
                                          QLINQ_REPAIR_CONFIDENCE,
                               .reactive_repair = true,
                               .max_object_age_ms = max_age_ms,
                               .proactive_confidence = 0};
  media_set_policy_pair(rig, &pol);
}

static void p3_set_zero_confidence_policy(media_sim_rig_t *rig) {
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  media_set_policy_pair(rig, &pol);
}

static void p3_saturate_128_windows_missing_oid0(
    media_sim_rig_t *rig, moq_track_id_t track,
    media_drop_target_filter_t *dctx, uint8_t fill_tag,
    qlinq_deadline_mode_t mode, uint64_t budget_us, unsigned step_each_ms) {
  *dctx = (media_drop_target_filter_t){
      .active = true, .match_group = true, .target_gid = 0U, .target_oid = 0U};
  rig->filter_ctx = dctx;
  rig->filter = media_filter_drop_target;

  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x7c00U);
  for (unsigned i = 0; i < 128U; i++) {
    msg[0] = fill_tag ? fill_tag : (uint8_t)(i & 0xffU);
    media_pub(rig->ep[0].transport, track, 0U, 0U, msg, sizeof(msg), mode,
              budget_us);
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms(rig, step_each_ms);
  }
}

static void p3_run_70_record_blackout(media_sim_rig_t *rig,
                                      moq_track_id_t track,
                                      qlinq_deadline_mode_t mode,
                                      uint64_t budget_us, bool flush_grouped,
                                      bool flush_end, unsigned step_each_ms,
                                      bool verify_tags) {
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x7600U);

  uint64_t outage_end_ns = rig->net.now_ns + 240ULL * MEDIA_MS;
  rig->nodes[0].drop_until_ns = outage_end_ns;
  rig->nodes[1].drop_until_ns = outage_end_ns;
  for (unsigned i = 0; i < 70U; i++) {
    msg[0] = (uint8_t)i;
    qlinq_send_result_t sr =
        media_pub_ex(tx, track, 0U, 0U, msg, sizeof(msg), mode, budget_us);
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    if (flush_grouped)
      assert(transport_publish_flush_grouped(tx));
    media_rig_step_ms(rig, step_each_ms);
  }
  if (flush_end)
    assert(transport_publish_flush(tx));
  while (rig->net.now_ns < outage_end_ns)
    media_rig_step_ms(rig, 5);

  for (unsigned step = 0; step < 1200U && rig->delivered_count < 70U; step++)
    media_rig_step_ms(rig, 5);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(rig->lost_events == 0U);
  assert(rx_st.ep.fec_objects_lost == 0U);
  assert(rig->delivered_count == 70U);

  if (verify_tags) {
    bool seen[70] = {false};
    for (size_t i = 0; i < rig->delivered_count; i++) {
      uint8_t tag = rig->delivered_copy[i][0];
      assert(tag < 70U);
      seen[tag] = true;
    }
    for (unsigned i = 0; i < 70U; i++)
      assert(seen[i]);
  }
}

static media_sim_rig_t *p3_create_conservative_owd_rig(uint16_t port,
                                                       uint64_t leg_ns,
                                                       double mock_owd_ms,
                                                       const char *track_name,
                                                       moq_track_id_t *out_tr) {
  media_sim_rig_t *rig = media_rig_create_p3(port, leg_ns, leg_ns, 0);
  qlinq_repair_policy_t cpol = {.present = QLINQ_REPAIR_OWD_MODE |
                                           QLINQ_REPAIR_CONFIDENCE,
                                .owd_deduction_mode = 1U,
                                .proactive_confidence = 0};
  media_set_policy_pair(rig, &cpol);
  *out_tr = transport_test_track(MOQ_TRACK_AUDIO, 0, track_name);
  p3_subscribe(rig, *out_tr);
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 2000, mock_owd_ms, 0));
  return rig;
}

/* 1. playable arrival when 0 < B_rx_remaining < OWD_fwd, Gate 1 head-drop,
 * Gate 3 playout drop under forward queue spike, and NONE override */
static void test_playable_below_owd_and_gates1_3(void) {
  media_sim_rig_t *rig = media_rig_create_p3(
      19701, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 3700LL * (int64_t)MEDIA_MS);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-gate1-3");
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_AGE,
                               .max_object_age_ms = 20};
  media_set_policy_pair(rig, &pol);
  p3_subscribe(rig, track);

  uint8_t warm[256], playable[400], tight[400], late[400], unlim[400];
  media_fill_pattern(warm, sizeof(warm), 1U);
  media_fill_pattern(playable, sizeof(playable), 2U);
  media_fill_pattern(tight, sizeof(tight), 3U);
  media_fill_pattern(late, sizeof(late), 4U);
  media_fill_pattern(unlim, sizeof(unlim), 5U);

  media_warm_owd(rig, track, warm, sizeof(warm), 25U, false);

  /* 1a. 20 ms default budget across 15 ms OWD -> ~5 ms remaining plays out */
  media_pub(rig->ep[0].transport, track, 0, 1, playable, sizeof(playable),
            QLINQ_DEADLINE_INHERIT, 0);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], playable, sizeof(playable)) == 0);
  media_rig_clear_deliveries(rig);

  /* 1b. per-record 12 ms override (< 15 ms OWD + margin) -> Gate 1 head-drop */
  transport_stats_t tx_before, tx_after;
  assert(transport_get_stats(rig->ep[0].transport, &tx_before));
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 2, tight, sizeof(tight),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(12)) == QLINQ_SEND_WOULD_BLOCK);
  assert(transport_get_stats(rig->ep[0].transport, &tx_after));
  assert(tx_after.ep.publish_expired_before_wire >
         tx_before.ep.publish_expired_before_wire);
  assert(tx_after.ep.proactive_source_symbols_sent ==
         tx_before.ep.proactive_source_symbols_sent);

  /* 1c. 20 ms budget encountering +9 ms forward queue spike -> Gate 3 drop */
  rig->extra_fwd_queue_ns = 9ULL * MEDIA_MS;
  media_pub(rig->ep[0].transport, track, 0, 3, late, sizeof(late),
            QLINQ_DEADLINE_INHERIT, 0);
  media_rig_step_ms(rig, 35);
  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rig->delivered_count == 0U);
  assert(rx_st.ep.records_expired_at_playout >= 1U);

  /* 1d. QLINQ_DEADLINE_NONE override plays out across +30 ms spike */
  rig->extra_fwd_queue_ns = 30ULL * MEDIA_MS;
  media_pub(rig->ep[0].transport, track, 0, 4, unlim, sizeof(unlim),
            QLINQ_DEADLINE_NONE, 0);
  media_rig_step_ms(rig, 60);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], unlim, sizeof(unlim)) == 0);

  media_rig_destroy(rig);
}

/* 2. asymmetric OWD accuracy bound (25 ms forward / 5 ms reverse) */
static void test_asymmetric_owd_accuracy(void) {
  {
    int64_t min_delta = 0;
    bool init = false;
    uint64_t rel_us = 999U;
    const uint64_t rtt_min_us = 30000ULL;
    const int64_t skew_ns = 1250000000LL;
    uint64_t send0 = 1000000000ULL;
    uint64_t recv0 = (uint64_t)((int64_t)(send0 + 25ULL * MEDIA_MS) + skew_ns);
    uint64_t nom0 =
        transport_rx_owd_deduct_us(&min_delta, &init, send0, recv0, rtt_min_us,
                                   QLINQ_OWD_DEDUCT_NOMINAL, &rel_us);
    assert(init && rel_us == 0U && nom0 == 15000ULL);
    int64_t err_us = (int64_t)25000 - (int64_t)nom0;
    assert(err_us == 10000 && (uint64_t)err_us <= rtt_min_us / 2ULL);

    uint64_t send1 = send0 + 10ULL * MEDIA_MS;
    uint64_t recv1 =
        (uint64_t)((int64_t)(send1 + (25ULL + 12ULL) * MEDIA_MS) + skew_ns);
    uint64_t nom1 =
        transport_rx_owd_deduct_us(&min_delta, &init, send1, recv1, rtt_min_us,
                                   QLINQ_OWD_DEDUCT_NOMINAL, &rel_us);
    assert(rel_us == 12000ULL && nom1 == 27000ULL);

    uint64_t cons1 =
        transport_rx_owd_deduct_us(&min_delta, &init, send1, recv1, rtt_min_us,
                                   QLINQ_OWD_DEDUCT_CONSERVATIVE, &rel_us);
    assert(cons1 == 42000ULL && cons1 >= 37000ULL);
  }

  media_sim_rig_t *rig = media_rig_create_p3(
      19705, 25ULL * MEDIA_MS, 5ULL * MEDIA_MS, -850LL * (int64_t)MEDIA_MS);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-asym");
  p3_subscribe(rig, track);

  uint8_t payload[300];
  media_fill_pattern(payload, sizeof(payload), 10U);
  media_warm_owd(rig, track, payload, sizeof(payload), 35U, false);

  media_pub(rig->ep[0].transport, track, 0, 1, payload, sizeof(payload),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(24));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);
  media_rig_clear_deliveries(rig);

  qlinq_repair_policy_t cons_pol = {.present = QLINQ_REPAIR_OWD_MODE,
                                    .owd_deduction_mode =
                                        QLINQ_OWD_DEDUCT_CONSERVATIVE};
  assert(transport_set_repair_policy(rig->ep[1].transport, &cons_pol));

  transport_stats_t rx_before, rx_after;
  assert(transport_get_stats(rig->ep[1].transport, &rx_before));
  media_pub(rig->ep[0].transport, track, 0, 2, payload, sizeof(payload),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(28));
  media_rig_step_ms(rig, 35);
  assert(transport_get_stats(rig->ep[1].transport, &rx_after));
  assert(rig->delivered_count == 0U);
  assert(rx_after.ep.records_expired_at_playout ==
         rx_before.ep.records_expired_at_playout + 1U);

  media_pub(rig->ep[0].transport, track, 0, 3, payload, sizeof(payload),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(36));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);

  media_rig_destroy(rig);
}

/* 3. mixed-deadline MULTI_RECORD coalescing & OPEN_BLOCK deadline extension */
typedef struct {
  bool drop_sym0_once;
  bool dropped;
  uint64_t seen_outer_budget;
} coal_filter_t;

static bool filter_coalesced(media_sim_rig_t *rig,
                             const qlinq_wire_fec_header_t *hdr,
                             ptls_iovec_t payload) {
  (void)payload;
  coal_filter_t *ctx = rig->filter_ctx;
  if (hdr->symbol_index == 0) {
    ctx->seen_outer_budget = hdr->remaining_budget_us;
    if (ctx->drop_sym0_once && !ctx->dropped) {
      ctx->dropped = true;
      return false;
    }
  }
  return true;
}

static void test_mixed_deadline_coalescing(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19709, 20ULL * MEDIA_MS, 20ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-coalesce");
  qlinq_repair_policy_t tx_pol = {.present = QLINQ_REPAIR_MIN_INITIAL,
                                  .min_initial_parity_symbols = 1};
  assert(transport_set_repair_policy(rig->ep[0].transport, &tx_pol));
  p3_subscribe(rig, track);

  uint8_t r_tight[48], r_loose[56], r_unlim[64], r_second_row[600];
  media_fill_pattern(r_tight, sizeof(r_tight), 301U);
  media_fill_pattern(r_loose, sizeof(r_loose), 302U);
  media_fill_pattern(r_unlim, sizeof(r_unlim), 303U);
  media_fill_pattern(r_second_row, sizeof(r_second_row), 304U);

  coal_filter_t fctx = {.drop_sym0_once = false};
  rig->filter_ctx = &fctx;
  rig->filter = filter_coalesced;

  media_warm_owd(rig, track, r_unlim, sizeof(r_unlim), 30U, true);
  rig->extra_fwd_queue_ns = 12ULL * MEDIA_MS;

  /* case a: direct systematic MULTI_RECORD arrival */
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_tight,
                      sizeof(r_tight), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(26)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_loose,
                      sizeof(r_loose), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(95)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_unlim,
                      sizeof(r_unlim), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 45);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen_outer_budget == QLINQ_WIRE_BUDGET_EXPLICIT_NONE);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[0] == sizeof(r_loose) &&
         memcmp(rig->delivered_copy[0], r_loose, sizeof(r_loose)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(r_unlim) &&
         memcmp(rig->delivered_copy[1], r_unlim, sizeof(r_unlim)) == 0);
  media_rig_clear_deliveries(rig);

  /* case b: erased systematic symbol 0 reconstructed from proactive parity */
  fctx = (coal_filter_t){.drop_sym0_once = true};
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_tight,
                      sizeof(r_tight), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(26)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_loose,
                      sizeof(r_loose), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(95)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_unlim,
                      sizeof(r_unlim), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  media_rig_advance_ns(rig, MEDIA_MS);
  qlinq_send_result_t sr4 = media_pub_ex(
      rig->ep[0].transport, track, 0, 0, r_second_row, sizeof(r_second_row),
      QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(95));
  assert(sr4 == QLINQ_SEND_BUFFERED || sr4 == QLINQ_SEND_SENT);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 45);

  assert(fctx.dropped);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.fec_objects_recovered >= 1U);
  assert(rx_st.ep.records_expired_at_playout == 2U);
  assert(rig->delivered_count == 3U);
  for (size_t i = 0; i < rig->delivered_count; i++)
    assert(rig->delivered_sizes[i] != sizeof(r_tight));
  media_rig_clear_deliveries(rig);

  /* case c: OPEN_BLOCK deadline-extension close invariant */
  rig->filter = NULL;
  rig->extra_fwd_queue_ns = 0;
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_second_row,
                      sizeof(r_second_row), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(60)) == QLINQ_SEND_BUFFERED);
  media_rig_advance_ns(rig, MEDIA_MS);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_unlim,
                      sizeof(r_unlim), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 30);
  assert(rig->delivered_count == 2U);

  media_rig_destroy(rig);
}

/* 4. Gate 4 futile NACK suppression vs fast gap-triggered NACK recovery */
static void test_gate4_nack_suppression_and_fast_gap(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19713, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-gate4");
  p3_subscribe(rig, track);

  uint8_t big_frame[3000];
  media_fill_pattern(big_frame, sizeof(big_frame), 401U);

  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.0f));
  media_drop_sym0_filter_t fctx = {.drop_first_sym0 = true,
                                   .drop_parity = true};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_sym0_once;

  media_pub(rig->ep[0].transport, track, 1, 0, big_frame, sizeof(big_frame),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(34));
  media_rig_step_ms(rig, 60);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped);
  assert(rx_st.ep.repair_requests_sent == 0U);
  assert(rx_st.ep.nacks_suppressed_by_deadline >= 1U);
  assert(rig->delivered_count == 0U);

  /* loose 90 ms budget with 12% loss -> 0 initial parity + fast gap NACK */
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.12f));
  transport_stats_t tx_before, tx_after;
  assert(transport_get_stats(rig->ep[0].transport, &tx_before));
  fctx = (media_drop_sym0_filter_t){.drop_first_sym0 = true};
  uint64_t pub_at_ns = rig->net.now_ns;

  media_pub(rig->ep[0].transport, track, 1, 1, big_frame, sizeof(big_frame),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(90));
  assert(transport_get_stats(rig->ep[0].transport, &tx_after));
  assert(tx_after.ep.proactive_parity_symbols_sent ==
         tx_before.ep.proactive_parity_symbols_sent);

  media_rig_step_ms(rig, 21);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.repair_requests_sent >= 1U);

  media_rig_step_ms(rig, 45);
  assert(rig->delivered_count == 1U);
  uint64_t recovery_e2e_ms = (rig->delivered_at_ns[0] - pub_at_ns) / MEDIA_MS;
  assert(recovery_e2e_ms < 60ULL);
  assert(memcmp(rig->delivered_copy[0], big_frame, sizeof(big_frame)) == 0);

  media_rig_destroy(rig);
}

/* 5. loose-deadline fixedrate keeps proactive parity; tight rateless adds it */
static void test_regime_switch_fixedrate_and_tight_rateless(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19717, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 0);
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.15f));

  moq_track_id_t fixed_trk = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-fixed-loose");
  p3_subscribe(rig, fixed_trk);

  uint8_t frame[3000];
  media_fill_pattern(frame, sizeof(frame), 501U);
  media_drop_sym0_filter_t fctx = {.drop_first_sym0 = true};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_sym0_once;

  transport_stats_t tx_b, tx_a, rx_st;
  assert(transport_get_stats(rig->ep[0].transport, &tx_b));
  media_pub(rig->ep[0].transport, fixed_trk, 0, 0, frame, sizeof(frame),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(250));
  assert(transport_get_stats(rig->ep[0].transport, &tx_a));
  assert(tx_a.ep.proactive_parity_symbols_sent >
         tx_b.ep.proactive_parity_symbols_sent);

  media_rig_step_ms(rig, 30);
  assert(fctx.dropped);
  assert(rig->delivered_count == 1U);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.repair_requests_sent == 0U);
  assert(rx_st.ep.fec_objects_recovered >= 1U);
  media_rig_clear_deliveries(rig);

  moq_track_id_t rl_trk = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-rl-tight");
  p3_subscribe(rig, rl_trk);

  fctx = (media_drop_sym0_filter_t){.drop_first_sym0 = true};
  assert(transport_get_stats(rig->ep[0].transport, &tx_b));
  media_pub(rig->ep[0].transport, rl_trk, 0, 0, frame, sizeof(frame),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(28));
  assert(transport_get_stats(rig->ep[0].transport, &tx_a));
  assert(tx_a.ep.proactive_parity_symbols_sent >
         tx_b.ep.proactive_parity_symbols_sent);

  media_rig_step_ms(rig, 25);
  assert(fctx.dropped);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], frame, sizeof(frame)) == 0);

  media_rig_destroy(rig);
}

/* 6. bulk loose-deadline rateless load (> 128 checkpoint windows) + Gate 5 */
typedef struct {
  unsigned drop_mod;
  unsigned seen;
} bulk_loss_filter_t;

static bool filter_periodic_loss(media_sim_rig_t *rig,
                                 const qlinq_wire_fec_header_t *hdr,
                                 ptls_iovec_t payload) {
  (void)hdr;
  (void)payload;
  bulk_loss_filter_t *ctx = rig->filter_ctx;
  ctx->seen++;
  return !(ctx->drop_mod != 0 && (ctx->seen % ctx->drop_mod) == 0);
}

static void test_bulk_loose_deadline_no_stalls_bdp_and_gate5(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19721, 5ULL * MEDIA_MS, 5ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-bulk-rl");
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_AGE,
                               .max_object_age_ms = 80};
  media_set_policy_pair(rig, &pol);
  p3_subscribe(rig, track);

  bulk_loss_filter_t fctx = {.drop_mod = 13U};
  rig->filter_ctx = &fctx;
  rig->filter = filter_periodic_loss;

  uint8_t pkt[320];
  size_t published = 0;
  uint64_t start_ns = rig->net.now_ns;
  while (published < 4352U) {
    for (unsigned burst = 0; burst < 2U && published < 4352U; burst++) {
      media_fill_pattern(pkt, sizeof(pkt), (uint32_t)published);
      qlinq_send_result_t sr =
          media_pub_ex(rig->ep[0].transport, track, 0, published, pkt,
                       sizeof(pkt), QLINQ_DEADLINE_INHERIT, 0);
      if (sr == QLINQ_SEND_WOULD_BLOCK)
        break;
      assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
      if (rig->ep[0].transport->pending_group.size != 0 &&
          !transport_publish_flush_grouped(rig->ep[0].transport)) {
        published++;
        break;
      }
      published++;
    }
    media_rig_advance_ns(rig, 500ULL * MEDIA_US);
    assert(rig->net.now_ns - start_ns < 8000ULL * MEDIA_MS);
  }
  media_rig_step_ms(rig, 120);

  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(rig->ep[0].transport, &tx_st));
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(tx_st.ep.recovery_cache_backpressure == 0U);
  size_t scaled_peer = transport_effective_repair_limit(
      rig->ep[1].transport, rig->ep[1].conn, QLINQ_LIMITER_PEER_REPAIR);
  assert(scaled_peer > 64U);
  assert(rx_st.ep.repair_requests_sent > 50U);
  assert(rig->delivered_count > 4200U);

  media_drop_sym0_filter_t drop_g5 = {.drop_first_sym0 = true};
  rig->filter_ctx = &drop_g5;
  rig->filter = media_filter_drop_sym0_once;
  media_fill_pattern(pkt, sizeof(pkt), 9999U);
  uint64_t g5_oid = transport_fec_track_active_group_const(
                        &rig->ep[0].transport->fec_tracks[0])
                        ->next_object_id;
  media_pub(rig->ep[0].transport, track, 0, g5_oid, pkt, sizeof(pkt),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(10));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 2);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);
  assert(transport_recovery_send_nack(rig->ep[1].conn, alias, 0, g5_oid, NULL,
                                      0, true));
  media_rig_step_ms(rig, 8);
  assert(transport_get_stats(rig->ep[0].transport, &tx_st));
  assert(tx_st.ep.repairs_suppressed_by_deadline >= 1U);

  media_rig_destroy(rig);
}

/* 7. DMTP staging dequeue Gate 1 head-drop, restamp, EDF, & public API */
static void test_dmtp_staging_edf_and_public_api(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19725, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-stage-edf");
  p3_subscribe(rig, track);

  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(&conn->send_subscriptions, &track,
                                            &alias) == 0);
  size_t limit = transport_datagram_payload_limit(conn, 0);
  assert(limit > QLINQ_WIRE_FEC_HEADER_SIZE + 64U);

  uint64_t t0_ns = transport_now_ns(tx);
  const uint64_t oids[3] = {100U, 101U, 102U};
  const uint64_t exps[3] = {0U, t0_ns + 6ULL * MEDIA_MS,
                            t0_ns + 40ULL * MEDIA_MS};
  const uint64_t init_budgets[3] = {0U, 6000U, 40000U};
  for (size_t i = 0; i < 3; i++) {
    uint8_t buf[256] = {0};
    uint8_t rec[16];
    media_fill_pattern(rec, sizeof(rec), (uint32_t)oids[i]);
    size_t sf_len = 0;
    qlinq_wire_symbol_frame_t sf = {.kind = QLINQ_WIRE_SYM_WHOLE,
                                    .content_len = sizeof(rec)};
    assert(
        qlinq_wire_encode_symbol_frame(buf + QLINQ_WIRE_FEC_HEADER_SIZE,
                                       sizeof(buf) - QLINQ_WIRE_FEC_HEADER_SIZE,
                                       &sf, &sf_len) == QLINQ_WIRE_OK);
    memcpy(buf + QLINQ_WIRE_FEC_HEADER_SIZE + sf_len, rec, sizeof(rec));
    uint16_t wlen = (uint16_t)(sf_len + sizeof(rec));
    qlinq_wire_fec_header_t hdr = {.alias = alias,
                                   .flags = QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                                            QLINQ_WIRE_FEC_FLAG_EOB,
                                   .group_id = 0,
                                   .object_id = oids[i],
                                   .symbol_index = 0,
                                   .total_symbols = 1,
                                   .data_symbols = 1,
                                   .symbol_size = wlen,
                                   .original_size = wlen,
                                   .wire_payload_size = wlen,
                                   .send_time_ns = t0_ns,
                                   .remaining_budget_us = init_budgets[i]};
    assert(qlinq_wire_encode_fec_header(buf, QLINQ_WIRE_FEC_HEADER_SIZE + wlen,
                                        &hdr) == QLINQ_WIRE_OK);
    assert(transport_stage_datagram_on_quic_path(
        conn, 0, limit, ptls_iovec_init(buf, QLINQ_WIRE_FEC_HEADER_SIZE + wlen),
        exps[i]));
  }
  assert(conn->dgram_stage_count == 3U);

  tx->drive_now_ns = rig->net.now_ns += 8ULL * MEDIA_MS;
  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  transport_flush_staged_datagrams(tx, conn);
  assert(transport_get_stats(tx, &tx_a));
  assert(conn->dgram_stage_count == 0U);
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);

  media_rig_step_ms(rig, 15);
  assert(obs.count == 2U);
  assert(obs.seen_oids[0] == 102U && obs.seen_oids[1] == 100U);
  assert(obs.seen_send_ns[0] >= t0_ns + 8ULL * MEDIA_MS);
  assert(obs.seen_budgets[0] <= 32500U && obs.seen_budgets[0] >= 31000U);
  assert(obs.seen_budgets[1] == QLINQ_WIRE_BUDGET_NONE);
  media_rig_destroy(rig);

  /* public qlinq_stream_send per-record deadline override smoke test */
  {
    qlinq_context_t *ctx = qlinq_context_create(NULL);
    assert(ctx != NULL);
    qlinq_endpoint_config_t scfg =
        qlinq_test_endpoint_config(true, 19729, "p3-secret");
    qlinq_endpoint_config_t ccfg =
        qlinq_test_endpoint_config(false, 19729, "p3-secret");
    scfg.repair_policy.present = QLINQ_REPAIR_MAX_AGE;
    scfg.repair_policy.max_object_age_ms = 50;
    qlinq_endpoint_t *server = qlinq_listen(ctx, &scfg);
    qlinq_endpoint_t *client = qlinq_connect(ctx, &ccfg);
    assert(server != NULL && client != NULL);

    qlinq_stream_config_t desc = qlinq_test_stream_config(
        QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_FIXEDRATE, "pub-dl");
    qlinq_stream_t *pub = qlinq_publish(server, &desc);
    qlinq_stream_t *sub = qlinq_subscribe(client, &desc);
    assert(pub != NULL && sub != NULL);
    assert(qlinq_test_wait_joined(ctx, pub, 200U, 5));

    uint8_t msg[128];
    media_fill_pattern(msg, sizeof(msg), 777U);
    qlinq_record_t expired_rec = {.data = msg,
                                  .size = sizeof(msg),
                                  .deadline_mode = QLINQ_DEADLINE_FINITE,
                                  .deadline_budget_us = 1U};
    assert(qlinq_stream_send(pub, &expired_rec) == QLINQ_SEND_WOULD_BLOCK);
    qlinq_endpoint_stats_t sstats = {0};
    assert(qlinq_endpoint_get_stats(server, &sstats));
    assert(sstats.publish_expired_before_wire >= 1U);

    qlinq_record_t valid_rec = {.data = msg,
                                .size = sizeof(msg),
                                .deadline_mode = QLINQ_DEADLINE_FINITE,
                                .deadline_budget_us = QLINQ_DEADLINE_MS(80)};
    assert(qlinq_stream_send(pub, &valid_rec) == QLINQ_SEND_SENT);
    uint8_t rx_buf[256] = {0};
    size_t rx_off = 0, rx_cnt = 0;
    for (int i = 0; i < 60 && rx_cnt == 0; i++) {
      assert(qlinq_service(ctx, 5) >= QLINQ_STATUS_OK);
      rx_cnt +=
          qlinq_test_drain_records(ctx, sub, rx_buf, sizeof(rx_buf), &rx_off);
    }
    assert(rx_cnt == 1U && rx_off == sizeof(msg) &&
           memcmp(rx_buf, msg, sizeof(msg)) == 0);

    qlinq_context_destroy(ctx);
  }
}

/* 8. repro 1: native QUIC queue hold head-drops expired & restamps live */
static void test_repro1_native_quic_queue_restamp_and_drop(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19733, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro1-native");
  p3_subscribe(rig, track);

  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t t0_ns = transport_now_ns(tx);

  uint8_t msg30[256], msg150[256];
  media_fill_pattern(msg30, sizeof(msg30), 801U);
  media_fill_pattern(msg150, sizeof(msg150), 802U);

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  assert(media_pub_ex(tx, track, 0, 0, msg30, sizeof(msg30),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(30)) == QLINQ_SEND_SENT);
  assert(media_pub_ex(tx, track, 0, 1, msg150, sizeof(msg150),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(150)) == QLINQ_SEND_SENT);
  assert(conn->dgram_stage_count == 0U);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) >= 2U);

  rig->net.now_ns += 100ULL * MEDIA_MS;
  assert(transport_drive_time(tx, media_rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rx, media_rig_node_time_ns(rig, 1)));
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);

  media_rig_step_ms(rig, 10);
  assert(obs.count == 1U && obs.seen_oids[0] == 1U);
  assert(obs.seen_send_ns[0] >= t0_ns + 100ULL * MEDIA_MS);
  assert(obs.seen_budgets[0] <= 51000ULL && obs.seen_budgets[0] >= 48000ULL);
  assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 1U);

  media_rig_destroy(rig);
}

/* 9. repro 2: late repair of a mixed row expires 10 ms sibling only */
static void test_repro2_late_repair_of_mixed_row(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19737, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro2-mixed");
  p3_subscribe(rig, track);

  uint8_t r_10ms[44], r_none[60];
  media_fill_pattern(r_10ms, sizeof(r_10ms), 811U);
  media_fill_pattern(r_none, sizeof(r_none), 812U);
  media_warm_owd(rig, track, r_none, sizeof(r_none), 15U, true);

  media_drop_target_filter_t fctx = {
      .active = true, .target_oid = 1U, .max_drops = 1U};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_target;

  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_10ms, sizeof(r_10ms),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(10)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_none, sizeof(r_none),
                      QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  media_rig_step_ms(rig, 50);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped == 1U);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(r_none) &&
         memcmp(rig->delivered_copy[0], r_none, sizeof(r_none)) == 0);

  media_rig_destroy(rig);
}

/* 10. repro 3: ordered playout reorder expiry while buffered behind gap */
static void test_repro3_ordered_playout_reorder_expiry(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19741, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro3-ordered");
  qlinq_reorder_t reorder;
  assert(qlinq_reorder_init(&reorder, 64U, 1024U * 1024U, true, false, true,
                            media_on_reorder_emit, rig, NULL));
  media_rig_attach_reorder(rig, &reorder, track);
  p3_subscribe(rig, track);

  uint8_t pred[700], succ_10ms[680], tail[120];
  media_fill_pattern(pred, sizeof(pred), 821U);
  media_fill_pattern(succ_10ms, sizeof(succ_10ms), 822U);
  media_fill_pattern(tail, sizeof(tail), 823U);
  media_warm_owd(rig, track, tail, sizeof(tail), 15U, true);

  media_drop_sym0_filter_t fctx = {.drop_first_sym0 = true,
                                   .drop_parity = true};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_sym0_once;

  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, pred, sizeof(pred),
                      QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
  media_rig_advance_ns(rig, MEDIA_MS);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, succ_10ms,
                      sizeof(succ_10ms), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(10)) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  media_rig_step_ms(rig, 5);
  assert(qlinq_reorder_pending_records(&reorder) == 1U);
  assert(rig->delivered_count == 0U);

  fctx.drop_parity = false;
  media_rig_step_ms(rig, 25);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(pred) &&
         memcmp(rig->delivered_copy[0], pred, sizeof(pred)) == 0);

  rig->filter = NULL;
  media_pub(rig->ep[0].transport, track, 0, 0, tail, sizeof(tail),
            QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 15);
  assert(rig->delivered_count == 2U && rig->delivered_sizes[1] == sizeof(tail));

  media_rig_attach_reorder(rig, NULL, track);
  qlinq_reorder_destroy(&reorder);
  media_rig_destroy(rig);
}

/* 11. repro 4: recovery when only BLOCK_FRONTIER survives */
static void test_repro4_frontier_only_recovery_override(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19745, 10ULL * MEDIA_MS, 10ULL * MEDIA_MS, 0);
  p3_set_reactive_max_age_policy(rig, 8U);

  uint8_t msg[128];
  media_fill_pattern(msg, sizeof(msg), 841U);

  moq_track_id_t idx_track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro4-idx");
  p3_subscribe(rig, idx_track);

  media_drop_target_filter_t fctx = {
      .active = true, .target_oid = 0U, .max_drops = 1U};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_target;

  media_pub(rig->ep[0].transport, idx_track, 0, 0, msg, sizeof(msg),
            QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 50);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped == 1U);
  assert(rx_st.ep.repair_requests_sent >= 1U);
  assert(rig->delivered_count == 1U &&
         memcmp(rig->delivered_copy[0], msg, sizeof(msg)) == 0);
  media_rig_clear_deliveries(rig);

  moq_track_id_t rl_track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro4-rl");
  p3_subscribe(rig, rl_track);

  uint64_t nacks_before = rx_st.ep.repair_requests_sent;
  fctx = (media_drop_target_filter_t){
      .active = true, .target_oid = 0U, .max_drops = 1U};
  media_pub(rig->ep[0].transport, rl_track, 0, 0, msg, sizeof(msg),
            QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 75);

  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped == 1U);
  assert(rx_st.ep.repair_requests_sent > nacks_before);
  assert(rig->delivered_count == 1U &&
         memcmp(rig->delivered_copy[0], msg, sizeof(msg)) == 0);
  media_rig_clear_deliveries(rig);

  qlinq_repair_policy_t unlim_default = {.present = QLINQ_REPAIR_REACTIVE |
                                                    QLINQ_REPAIR_CONFIDENCE,
                                         .reactive_repair = true,
                                         .proactive_confidence = 0};
  media_set_policy_pair(rig, &unlim_default);

  nacks_before = rx_st.ep.repair_requests_sent;
  uint64_t supp_before = rx_st.ep.nacks_suppressed_by_deadline;
  fctx = (media_drop_target_filter_t){
      .active = true, .target_oid = 1U, .max_drops = 1U};
  media_pub(rig->ep[0].transport, idx_track, 0, 0, msg, sizeof(msg),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(18));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 45);

  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped == 1U);
  assert(rx_st.ep.repair_requests_sent == nacks_before);
  assert(rx_st.ep.nacks_suppressed_by_deadline > supp_before);
  assert(rig->delivered_count == 0U);

  media_rig_destroy(rig);
}

/* 12. repro 5: partially sent video frame returns PARTIAL on expiry */
static void test_repro5_partially_sent_video_terminal_expiry(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19749, 5ULL * MEDIA_MS, 5ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro5-video");
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  tx->subblock_max_source_symbols = 10U;

  uint8_t filler[32] = {0x7f};
  size_t max_q = quicly_get_max_datagram_frames_path(conn->quic, 0);
  assert(max_q >= 64U);
  while (transport_conn_num_datagrams_path(conn, 0) < max_q - 13U) {
    assert(transport_queue_datagram(conn, 0,
                                    ptls_iovec_init(filler, sizeof(filler))));
  }

  uint8_t *frame0 = malloc(60000U);
  uint8_t *frame1 = malloc(60000U);
  assert(frame0 != NULL && frame1 != NULL);
  media_fill_pattern(frame0, 60000U, 851U);
  media_fill_pattern(frame1, 60000U, 852U);

  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = frame0,
                       .size = 60000U,
                       .is_keyframe = true,
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(25)};
  assert(transport_publish_ex(tx, &obj0) == QLINQ_SEND_WOULD_BLOCK);
  assert(tx->fec_tracks[0].subblock_resume.active);
  assert(tx->fec_tracks[0].subblock_resume.next_subblock == 1U);
  assert(tx->fec_tracks[0].subblock_resume.subblock_count == 5U);

  media_rig_step_ms(rig, 35);
  assert(transport_conn_num_datagrams_path(conn, 0) == 0U);

  assert(transport_publish_ex(tx, &obj0) == QLINQ_SEND_PARTIAL);
  assert(!tx->fec_tracks[0].subblock_resume.active);

  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 1,
                       .data = frame1,
                       .size = 60000U,
                       .is_keyframe = true,
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(100)};
  assert(transport_publish_ex(tx, &obj1) == QLINQ_SEND_SENT);
  media_rig_step_ms(rig, 25);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 1U && rig->delivered_sizes[0] == 60000U &&
         memcmp(rig->delivered_copy[0], frame1, 60000U) == 0);

  free(frame0);
  free(frame1);
  media_rig_destroy(rig);
}

/* 13. repro 6: coalescing 1 s and 2-hour (> UINT32_MAX us) finite budgets */
static void test_repro6_long_and_short_finite_budgets(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19753, 32ULL * MEDIA_MS, 32ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro6-64bit");
  p3_subscribe(rig, track);

  coal_filter_t fctx = {0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_coalesced;

  uint8_t r_1s[52], r_2h[68];
  media_fill_pattern(r_1s, sizeof(r_1s), 861U);
  media_fill_pattern(r_2h, sizeof(r_2h), 862U);

  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_1s, sizeof(r_1s),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(1000)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(rig->ep[0].transport, track, 0, 0, r_2h, sizeof(r_2h),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(7200000ULL)) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  media_rig_step_ms(rig, 50);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen_outer_budget > UINT64_C(7000000000));
  assert(rx_st.ep.records_expired_at_playout == 0U);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[0] == sizeof(r_1s) &&
         memcmp(rig->delivered_copy[0], r_1s, sizeof(r_1s)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(r_2h) &&
         memcmp(rig->delivered_copy[1], r_2h, sizeof(r_2h)) == 0);

  media_rig_destroy(rig);
}

/* explicit 2-path multipath rig for ingress path RTT mismatch verification */
typedef struct {
  sim_network_t net;
  sim_node_t nodes[2];
  fixture_endpoint_t ep[2];
  quicly_receive_datagram_frame_t rx_hook;
  quicly_receive_datagram_frame_t *orig_rx_cb;
  bool rewrite_next;
  size_t deliveries;
} p3_mp_rig_t;

static ssize_t p3_mp_sim_send(void *context, const transport_drive_path_t *path,
                              const struct sockaddr *source,
                              const struct sockaddr *destination, socklen_t len,
                              uint32_t ifindex, uint8_t ecn, size_t gso,
                              const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  p3_mp_rig_t *rig =
      (p3_mp_rig_t *)((uint8_t *)node->network - offsetof(p3_mp_rig_t, net));
  bool slow_link = false;
  if (source->sa_family == AF_INET &&
      ntohl(((const struct sockaddr_in *)source)->sin_addr.s_addr) ==
          0x7f000003U)
    slow_link = true;
  if (destination->sa_family == AF_INET &&
      ntohl(((const struct sockaddr_in *)destination)->sin_addr.s_addr) ==
          0x7f000003U)
    slow_link = true;
  rig->net.delay_ns = slow_link ? (40ULL * MEDIA_MS) : (5ULL * MEDIA_MS);
  return sim_send(context, path, source, destination, len, ifindex, ecn, gso,
                  datagrams, count);
}

static void on_mp_event(void *user_data, const transport_event_t *event) {
  fixture_endpoint_t *ep = user_data;
  fixture_event(user_data, event);
  if (!ep->server && event->type == TRANSPORT_EVENT_OBJECT) {
    p3_mp_rig_t *rig =
        (p3_mp_rig_t *)((uint8_t *)ep - offsetof(p3_mp_rig_t, ep[1]));
    rig->deliveries++;
  }
}

static void on_mp_rx_dgram(quicly_receive_datagram_frame_t *self,
                           quicly_conn_t *quic, ptls_iovec_t payload) {
  p3_mp_rig_t *rig =
      (p3_mp_rig_t *)((uint8_t *)self - offsetof(p3_mp_rig_t, rx_hook));
  transport_conn_t *tconn = *quicly_get_data(quic);
  size_t ingress_path =
      (tconn && tconn->active_rx_valid && tconn->active_rx_local &&
       tconn->active_rx_remote)
          ? transport_path_find_by_addresses(quic, tconn->active_rx_local,
                                             tconn->active_rx_remote)
          : SIZE_MAX;
  qlinq_wire_fec_header_t hdr;
  if (rig->rewrite_next && ingress_path == 1U &&
      payload.len >= QLINQ_WIRE_FEC_HEADER_SIZE &&
      qlinq_wire_decode_fec_header(payload.base, payload.len, &hdr) ==
          QLINQ_WIRE_OK) {
    uint8_t copy[MEDIA_MAX_PKT];
    assert(payload.len <= sizeof(copy));
    memcpy(copy, payload.base, payload.len);
    hdr.path_id = 0U;
    hdr.remaining_budget_us = 25000U;
    assert(qlinq_wire_encode_fec_header(copy, payload.len, &hdr) ==
           QLINQ_WIRE_OK);
    rig->rewrite_next = false;
    rig->orig_rx_cb->cb(rig->orig_rx_cb, quic,
                        ptls_iovec_init(copy, payload.len));
    return;
  }
  rig->orig_rx_cb->cb(rig->orig_rx_cb, quic, payload);
}

/* review 2: sample RTT from actual ingress QUIC path instead of echoed id */
static void test_review2_ingress_path_rtt_mismatch(void) {
  p3_mp_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * MEDIA_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[2] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net)};
  hosts[0].send = p3_mp_sim_send;
  hosts[1].send = p3_mp_sim_send;

  transport_config_t srv_cfg = transport_test_multipath_config(
      true, 19731, "127.0.0.1", NULL, NULL, NULL, on_mp_event, &rig->ep[0]);
  srv_cfg.drive_host = &hosts[0];
  rig->nodes[0].transport = rig->ep[0].transport =
      transport_drive_create(&srv_cfg);
  assert(rig->ep[0].transport != NULL);

  transport_config_t cli_cfg = transport_test_multipath_config(
      false, 19731, "127.0.0.2", "127.0.0.3", "127.0.0.1", NULL, on_mp_event,
      &rig->ep[1]);
  cli_cfg.drive_host = &hosts[1];
  rig->nodes[1].transport = rig->ep[1].transport =
      transport_drive_create(&cli_cfg);
  assert(rig->ep[1].transport != NULL);

  rig->rx_hook.cb = on_mp_rx_dgram;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook;

  for (unsigned i = 0; i < 3000 && !rig->ep[1].authenticated; i++)
    sim_advance_ms(&rig->net, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  sim_advance_ms(&rig->net, 400);

  transport_conn_t *rx_conn = rig->ep[1].transport->client_conn;
  assert(rx_conn != NULL && rx_conn->quic != NULL);
  quicly_path_stats_t ps0, ps1;
  assert(quicly_get_path_stats(rx_conn->quic, 0, &ps0) == 0);
  assert(quicly_get_path_stats(rx_conn->quic, 1, &ps1) == 0);
  assert(transport_path_min_rtt_us(&ps0) < 25000U);
  assert(transport_path_min_rtt_us(&ps1) >= 70000U);

  moq_track_id_t track = transport_test_track(MOQ_TRACK_AUDIO, 0, "p3-rev2-mp");
  assert(transport_subscribe(rig->ep[1].transport, track));
  for (unsigned i = 0; i < 1000 && rig->ep[0].subscriptions == 0; i++)
    sim_advance_ms(&rig->net, 1);
  assert(rig->ep[0].subscriptions == 1U);
  sim_advance_ms(&rig->net, 80);

  transport_conn_t *tx_conn = rig->ep[0].transport->conns[0];
  assert(tx_conn != NULL);
  transport_publication_path_t pub_paths[TRANSPORT_POLICY_PATHS];
  for (unsigned i = 0; i < 1000; i++) {
    if (transport_publish_collect_paths(rig->ep[0].transport, tx_conn, 1200, 0,
                                        rig->net.now_ns, pub_paths) == 2U)
      break;
    sim_advance_ms(&rig->net, 2);
  }
  assert(transport_publish_collect_paths(rig->ep[0].transport, tx_conn, 1200, 0,
                                         rig->net.now_ns, pub_paths) == 2U);
  assert(transport_mock_native_path_state(rig->ep[0].transport, tx_conn, 0, 10,
                                          500.0, 0.0));
  assert(transport_mock_native_path_state(rig->ep[0].transport, tx_conn, 1,
                                          2000, 10.0, 0.0));

  rig->rewrite_next = true;
  uint8_t rec[160];
  media_fill_pattern(rec, sizeof(rec), 0x2201U);
  media_pub(rig->ep[0].transport, track, 0, 0, rec, sizeof(rec),
            QLINQ_DEADLINE_FINITE, 60000U);
  sim_advance_ms(&rig->net, 120);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(!rig->rewrite_next);
  assert(rig->deliveries == 0U);
  assert(rx_st.ep.records_expired_at_playout == 1U);

  transport_destroy(rig->ep[1].transport);
  transport_destroy(rig->ep[0].transport);
  free(rig);
}

/* review 3: explicit QLINQ_DEADLINE_NONE records stay recovery_protected */
static void test_review3_preserve_unacked_unlimited_records(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19732, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-rev3-unlim");
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_AGE,
                               .max_object_age_ms = 12};
  media_set_policy_pair(rig, &pol);
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  tx->sent_cache.max_payload_bytes = 8192U;

  media_drop_target_filter_t fctx = {.active = true, .target_oid = 0U};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_target;

  uint8_t unlim_rec[500], fin_rec[400];
  media_fill_pattern(unlim_rec, sizeof(unlim_rec), 0x3300U);
  assert(media_pub_ex(tx, track, 0, 0, unlim_rec, sizeof(unlim_rec),
                      QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(tx));

  sent_object_cache_t *e0 =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(e0 != NULL && e0->recovery_protected);

  for (unsigned i = 1; i <= 72; i++) {
    media_fill_pattern(fin_rec, sizeof(fin_rec), 0x3300U + i);
    assert(media_pub_ex(tx, track, 0, 0, fin_rec, sizeof(fin_rec),
                        QLINQ_DEADLINE_INHERIT, 0) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_flush_grouped(tx));
    media_rig_step_ms(rig, i == 40U ? 41U : 1U);
  }
  assert(transport_publish_flush(tx));

  e0 = transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(e0 != NULL && e0->recovery_protected);

  fctx.active = false;
  media_rig_step_ms(rig, 60);

  bool found_unlim = false;
  for (size_t i = 0; i < rig->delivered_count; i++) {
    if (rig->delivered_sizes[i] == sizeof(unlim_rec) &&
        memcmp(rig->delivered_copy[i], unlim_rec, sizeof(unlim_rec)) == 0) {
      found_unlim = true;
      break;
    }
  }
  assert(found_unlim);

  media_rig_destroy(rig);
}

static bool filter_rev4_drop_g1_initial(media_sim_rig_t *rig,
                                        const qlinq_wire_fec_header_t *hdr,
                                        ptls_iovec_t payload) {
  (void)payload;
  bool *seen = rig->filter_ctx;
  if (hdr->group_id == 1U && hdr->object_id < 2U && !seen[hdr->object_id]) {
    seen[hdr->object_id] = true;
    return false;
  }
  return true;
}

/* review 4: defer row freeze while blocked & separate explicit NONE block */
static void
test_review4_defer_row_freeze_and_explicit_unlimited_open_block(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19733, 10ULL * MEDIA_MS, 10ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-rev4-open");
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = tx->conns[0];
  assert(tx_conn != NULL && tx_conn->stream != NULL);

  uint8_t r0[24], r1[24];
  media_fill_pattern(r0, sizeof(r0), 0x4401U);
  media_fill_pattern(r1, sizeof(r1), 0x4402U);
  assert(media_pub_ex(tx, track, 0, 0, r0, sizeof(r0), QLINQ_DEADLINE_FINITE,
                      60000U) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U &&
         tx->pending_group.sealed_symbols == 0U &&
         !tx->pending_group.row_stamped[0]);

  moq_track_id_t ctrl_probe =
      transport_test_track(MOQ_TRACK_AUDIO, 0, "p3-rev4-ctrl");
  assert(transport_subscribe(tx, ctrl_probe));
  assert(transport_stream_control_pending(tx_conn->stream));
  transport_publish_service_open_blocks(tx);
  assert(!tx->pending_group.open_emitted);
  assert(!tx->pending_group.row_stamped[0]);
  assert(tx->pending_group.sealed_symbols == 0U);

  assert(media_pub_ex(tx, track, 0, 0, r1, sizeof(r1), QLINQ_DEADLINE_FINITE,
                      90000U) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U &&
         tx->pending_group.row_subrecords[0] == 2U &&
         !tx->pending_group.row_stamped[0]);

  media_rig_step_ms(rig, 10);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 2U);
  media_rig_clear_deliveries(rig);

  qlinq_repair_policy_t rx_pol = {.present = QLINQ_REPAIR_MAX_AGE,
                                  .max_object_age_ms = 8};
  assert(transport_set_repair_policy(rig->ep[1].transport, &rx_pol));
  bool dropped_first[2] = {false, false};
  rig->filter_ctx = dropped_first;
  rig->filter = filter_rev4_drop_g1_initial;

  uint8_t ra[300], rb[300];
  media_fill_pattern(ra, sizeof(ra), 0x4410U);
  media_fill_pattern(rb, sizeof(rb), 0x4411U);
  assert(media_pub_ex(tx, track, 1, 0, ra, sizeof(ra), QLINQ_DEADLINE_INHERIT,
                      0) == QLINQ_SEND_BUFFERED);
  transport_publish_service_open_blocks(tx);
  assert(tx->pending_group.open_emitted);
  assert(tx->pending_group.has_unlimited_record &&
         !tx->pending_group.has_explicit_unlimited_record);
  media_rig_step_ms(rig, 1);

  assert(media_pub_ex(tx, track, 1, 0, rb, sizeof(rb), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.has_explicit_unlimited_record &&
         tx->pending_group.record_count == 1U);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 60);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.fec_objects_lost == 1U && rig->lost_events == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rb) &&
         memcmp(rig->delivered_copy[0], rb, sizeof(rb)) == 0);

  media_rig_destroy(rig);
}

/* review 5: flexicast applies Gate 2 stage-specific proactive parity regime */
static void test_review5_flexicast_repair_regime(void) {
#if QUICLY_HAVE_FLEXICAST
  media_sim_rig_t *rig =
      media_rig_create_fc1(19734, 8ULL * MEDIA_MS, 10000000U);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-rev5-fc-rateless");
  media_rig_subscribe_fc1(rig, track);

  transport_t *tx = rig->ep[0].transport;
  assert(transport_mock_path_state(tx, 0, 2000, 8.0, 0.20));

  uint8_t frame_unlim[3600], frame_fin[3600];
  media_fill_pattern(frame_unlim, sizeof(frame_unlim), 0x5501U);
  media_fill_pattern(frame_fin, sizeof(frame_fin), 0x5502U);

  media_pub(tx, track, 0, 0, frame_unlim, sizeof(frame_unlim),
            QLINQ_DEADLINE_NONE, 0);
  media_rig_step_ms(rig, 25);
  assert(rig->delivered_count == 1U);
  sent_object_cache_t *c_unlim =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(c_unlim != NULL && c_unlim->total_symbols == c_unlim->data_symbols);
  media_rig_clear_deliveries(rig);

  rig->nodes[0].drop_next = 1U;
  media_pub(tx, track, 1, 0, frame_fin, sizeof(frame_fin),
            QLINQ_DEADLINE_FINITE, 22000U);
  sent_object_cache_t *c_fin =
      transport_sent_cache_find(&tx->sent_cache, &track, 1, 0);
  assert(c_fin != NULL && c_fin->total_symbols > c_fin->data_symbols);

  media_rig_step_ms(rig, 25);
  transport_stats_t tx_fc_st, rx_fc_st;
  assert(transport_get_stats(tx, &tx_fc_st));
  assert(transport_get_stats(rig->ep[1].transport, &rx_fc_st));
  assert(rx_fc_st.ep.repair_requests_sent == 0U);
  assert(tx_fc_st.ep.repair_symbols_sent == 0U);
  assert(rx_fc_st.ep.fec_objects_decoded >= 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(frame_fin) &&
         memcmp(rig->delivered_copy[0], frame_fin, sizeof(frame_fin)) == 0);

  media_rig_destroy(rig);
#endif
}

/* 18. P1 #1: missing 10 s object 0 across 130+ checkpoints never desyncs */
static void test_p1_checkpoint_window_sync_10s_missing_oid0(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19773, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-p1-ckpt-sync");
  p3_subscribe(rig, track);

  media_drop_target_filter_t dctx = {.active = true, .target_oid = 0U};
  rig->filter_ctx = &dctx;
  rig->filter = media_filter_drop_target;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x6100U);

  for (unsigned i = 0; i <= 128U; i++) {
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(10000));
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, i == 128U ? 20U : 2U);
  }

  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(tx, &tx_st));
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U && tx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(rig->delivered_count == 128U);

  dctx.active = false;
  for (unsigned step = 0; step < 250 && rig->delivered_count < 129U; step++)
    media_rig_step_ms(rig, 4);
  assert(rig->delivered_count == 129U);
  media_rig_step_ms(rig, 6);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 2);

  msg[0] = 129U;
  media_pub(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(10000));
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 20);

  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(rig->delivered_count == 130U);

  /* group 1: permanent loss of expired 40 ms object 0 across 130 checkpoints */
  media_rig_clear_deliveries(rig);
  dctx.active = true;
  for (unsigned i = 0; i < 130U; i++) {
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub(tx, track, 1, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(40));
    while (!transport_publish_flush(tx))
      media_rig_step_ms(rig, 2);
    media_rig_step_ms(rig, 2);
  }
  media_rig_step_ms(rig, 25);
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(rig->delivered_count == 129U);
  assert(rig->lost_events >= 1U);

  media_rig_destroy(rig);
}

/* 19. P1 #2: expired spans advance ordered playout cursor promptly */
static void test_p1_ordered_expired_span_advances_cursor(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19777, 6ULL * MEDIA_MS, 6ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-p1-ordered-span");

  qlinq_reorder_t reorder;
  uint64_t lost_counter = 0;
  assert(qlinq_reorder_init(&reorder, 64U, 1024U * 1024U, true, false, true,
                            media_on_reorder_emit, rig, &lost_counter));
  media_rig_attach_reorder(rig, &reorder, track);
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;

  uint8_t row0[800], row1_exp[800], row2[800], obj1_buf[300], obj2_buf[300];
  media_fill_pattern(row0, sizeof(row0), 0x6200U);
  media_fill_pattern(row1_exp, sizeof(row1_exp), 0x6201U);
  media_fill_pattern(row2, sizeof(row2), 0x6202U);
  media_fill_pattern(obj1_buf, sizeof(obj1_buf), 0x6203U);
  media_fill_pattern(obj2_buf, sizeof(obj2_buf), 0x6204U);

  assert(media_pub_ex(tx, track, 0, 0, row0, sizeof(row0), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(tx, track, 0, 0, row1_exp, sizeof(row1_exp),
                      QLINQ_DEADLINE_FINITE, 1500U) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(tx, track, 0, 0, row2, sizeof(row2), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 2);

  media_pub(tx, track, 0, 0, obj1_buf, sizeof(obj1_buf), QLINQ_DEADLINE_NONE,
            0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 2);
  media_pub(tx, track, 0, 0, obj2_buf, sizeof(obj2_buf), QLINQ_DEADLINE_NONE,
            0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 25);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rig->delivered_count == 4U);
  assert(memcmp(rig->delivered_copy[0], row0, sizeof(row0)) == 0);
  assert(memcmp(rig->delivered_copy[1], row2, sizeof(row2)) == 0);
  assert(memcmp(rig->delivered_copy[2], obj1_buf, sizeof(obj1_buf)) == 0);
  assert(memcmp(rig->delivered_copy[3], obj2_buf, sizeof(obj2_buf)) == 0);
  media_rig_clear_deliveries(rig);

  /* all-expired MULTI_RECORD row + expired 2-symbol FRAG span */
  uint8_t lead_ok[1050], sub_a[64], sub_b[64], big_frag[2200], tail_ok[400];
  media_fill_pattern(lead_ok, sizeof(lead_ok), 0x620fU);
  media_fill_pattern(sub_a, sizeof(sub_a), 0x6210U);
  media_fill_pattern(sub_b, sizeof(sub_b), 0x6211U);
  media_fill_pattern(big_frag, sizeof(big_frag), 0x6212U);
  media_fill_pattern(tail_ok, sizeof(tail_ok), 0x6213U);

  media_pub(tx, track, 0, 0, lead_ok, sizeof(lead_ok), QLINQ_DEADLINE_NONE, 0);
  media_pub(tx, track, 0, 0, sub_a, sizeof(sub_a), QLINQ_DEADLINE_FINITE,
            1500U);
  media_pub(tx, track, 0, 0, sub_b, sizeof(sub_b), QLINQ_DEADLINE_FINITE,
            1500U);
  media_pub(tx, track, 0, 0, big_frag, sizeof(big_frag), QLINQ_DEADLINE_FINITE,
            1500U);
  media_pub(tx, track, 0, 0, tail_ok, sizeof(tail_ok), QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 25);

  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 4U);
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rig->delivered_count == 2U);
  assert(memcmp(rig->delivered_copy[0], lead_ok, sizeof(lead_ok)) == 0);
  assert(memcmp(rig->delivered_copy[1], tail_ok, sizeof(tail_ok)) == 0);
  media_rig_clear_deliveries(rig);

  /* out-of-order expired row 1 arriving while row 0 is missing */
  media_drop_sym0_filter_t gctx = {.drop_first_sym0 = true,
                                   .drop_parity = true};
  rig->filter_ctx = &gctx;
  rig->filter = media_filter_drop_sym0_once;
  assert(media_pub_ex(tx, track, 0, 0, row0, sizeof(row0), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  media_rig_advance_ns(rig, MEDIA_MS);
  assert(media_pub_ex(tx, track, 0, 0, row1_exp, sizeof(row1_exp),
                      QLINQ_DEADLINE_FINITE, 1500U) == QLINQ_SEND_BUFFERED);
  media_rig_advance_ns(rig, MEDIA_MS);
  assert(media_pub_ex(tx, track, 0, 0, row2, sizeof(row2), QLINQ_DEADLINE_NONE,
                      0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 8);
  gctx.drop_parity = false;
  media_rig_step_ms(rig, 35);
  rig->filter = NULL;

  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 5U);
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rig->delivered_count == 2U);
  assert(memcmp(rig->delivered_copy[0], row0, sizeof(row0)) == 0);
  assert(memcmp(rig->delivered_copy[1], row2, sizeof(row2)) == 0);

  media_rig_attach_reorder(rig, NULL, track);
  qlinq_reorder_destroy(&reorder);
  media_rig_destroy(rig);
}

/* 20. repro 7: UDP socket egress backpressure drops expired & restamps live */
static void test_repro7_udp_socket_egress_backpressure(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19781, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro7-egress");
  p3_set_zero_confidence_policy(rig);
  p3_subscribe(rig, track);

  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t t0_ns = transport_now_ns(tx);
  uint8_t msg30[800], msg90[800], msg160[800];
  media_fill_pattern(msg30, sizeof(msg30), 0x7001U);
  media_fill_pattern(msg90, sizeof(msg90), 0x7002U);
  media_fill_pattern(msg160, sizeof(msg160), 0x7003U);

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  rig->nodes[0].blocked = true;
  assert(media_pub_ex(tx, track, 0, 0, msg30, sizeof(msg30),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(30)) == QLINQ_SEND_SENT);
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0U);
  assert(tx->sockets[0].egress.count >= 1U);

  assert(media_pub_ex(tx, track, 0, 1, msg90, sizeof(msg90),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(90)) == QLINQ_SEND_SENT);
  assert(media_pub_ex(tx, track, 0, 2, msg160, sizeof(msg160),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(160)) == QLINQ_SEND_SENT);
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(conn->dgram_stage_count == 2U);

  media_rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  media_rig_step_ms(rig, 12);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 2U);
  assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 2U);
  assert(obs.count == 1U && obs.seen_oids[0] == 2U);
  uint64_t wire_exp_ns =
      obs.seen_send_ns[0] + obs.seen_budgets[0] * UINT64_C(1000);
  assert(wire_exp_ns <= t0_ns + 161ULL * MEDIA_MS &&
         wire_exp_ns >= t0_ns + 159ULL * MEDIA_MS);

  media_rig_destroy(rig);
}

/* 21. repro 8: flexicast group pacer expiry and restamping */
static void test_repro8_flexicast_pacer_expiry_and_restamp(void) {
#if QUICLY_HAVE_FLEXICAST
  media_sim_rig_t *rig = media_rig_create_fc1(19785, 8ULL * MEDIA_MS, 100000U);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_AUDIO, 0, "p3-repro8-fc-pacer");
  media_rig_subscribe_fc1(rig, track);

  transport_t *tx = rig->ep[0].transport;
  assert(transport_mock_path_state(tx, 0, 2000, 8.0, 0.0));

  uint8_t filler[1100], msg22[1100], msg140[1100];
  media_fill_pattern(filler, sizeof(filler), 0x7100U);
  media_fill_pattern(msg22, sizeof(msg22), 0x7101U);
  media_fill_pattern(msg140, sizeof(msg140), 0x7102U);

  for (unsigned k = 0; k < 10U; k++) {
    media_pub(tx, track, 0, k, filler, sizeof(filler), QLINQ_DEADLINE_NONE, 0);
  }

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  media_pub(tx, track, 0, 10U, msg22, sizeof(msg22), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(22));
  media_pub(tx, track, 0, 11U, msg140, sizeof(msg140), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(140));
  media_rig_step_ms(rig, 150);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire >=
         tx_b.ep.publish_expired_before_wire + 1U);
  bool saw22 = false, saw140 = false;
  for (size_t i = 0; i < rig->delivered_count; i++) {
    if (rig->delivered_oids[i] == 10U)
      saw22 = true;
    if (rig->delivered_oids[i] == 11U)
      saw140 = true;
  }
  assert(!saw22 && saw140);

  media_rig_destroy(rig);
#endif
}

/* 22. repro 9: partial video retry with a full native QUIC queue */
static void test_repro9_partial_video_retry_with_full_native_queue(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19789, 5ULL * MEDIA_MS, 5ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro9-video-full");
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  tx->subblock_max_source_symbols = 10U;

  uint8_t filler[32] = {0x7f};
  size_t lim = quicly_get_datagram_payload_limit(conn->quic, 0);
  assert(lim >= sizeof(filler));
  for (unsigned i = 0; i < 50U; i++) {
    assert(transport_queue_datagram_on_quic_path(
        conn, 0, lim, ptls_iovec_init(filler, sizeof(filler))));
  }

  uint8_t frame[60000];
  media_fill_pattern(frame, sizeof(frame), 0x7200U);
  moq_object_t vobj = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = frame,
                       .size = sizeof(frame),
                       .is_keyframe = true,
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(25)};
  assert(transport_publish_ex(tx, &vobj) == QLINQ_SEND_WOULD_BLOCK);
  assert(tx->fec_tracks[0].subblock_resume.active);

  media_rig_step_ms(rig, 2);
  assert(tx->fec_tracks[0].subblock_resume.active);
  while (quicly_get_num_datagram_frames_path(conn->quic, 0) <
         quicly_get_max_datagram_frames_path(conn->quic, 0)) {
    assert(transport_queue_datagram_on_quic_path(
        conn, 0, lim, ptls_iovec_init(filler, sizeof(filler))));
  }
  assert(transport_connection_datagram_symbol_size(conn) == 0U);

  rig->net.now_ns += 30ULL * MEDIA_MS;
  assert(transport_drive_time(tx, media_rig_node_time_ns(rig, 0)));

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  assert(transport_publish_ex(tx, &vobj) == QLINQ_SEND_PARTIAL);
  assert(!tx->fec_tracks[0].subblock_resume.active);
  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);

  media_rig_destroy(rig);
}

/* 23. repro 10: frontier coalescing preserves finite cutoff */
static void test_repro10_frontier_coalescing_preserves_finite_cutoff(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19793, 10ULL * MEDIA_MS, 10ULL * MEDIA_MS, 0);
  qlinq_repair_policy_t unlim_pol = {.present = QLINQ_REPAIR_REACTIVE |
                                                QLINQ_REPAIR_CONFIDENCE,
                                     .reactive_repair = true,
                                     .proactive_confidence = 0};
  media_set_policy_pair(rig, &unlim_pol);

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro10-frontier");
  p3_subscribe(rig, track);

  media_drop_target_filter_t fctx = {
      .active = true, .target_oid = 0U, .max_drops = 4U};
  rig->filter_ctx = &fctx;
  rig->filter = media_filter_drop_target;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t blk0[300], blk1[300];
  media_fill_pattern(blk0, sizeof(blk0), 0x7300U);
  media_fill_pattern(blk1, sizeof(blk1), 0x7301U);

  transport_stats_t tx_b, rx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));
  assert(transport_get_stats(rx, &rx_b));

  media_pub(tx, track, 0, 0, blk0, sizeof(blk0), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(15));
  assert(transport_publish_flush_grouped(tx));
  media_pub(tx, track, 0, 0, blk1, sizeof(blk1), QLINQ_DEADLINE_INHERIT, 0);
  assert(transport_publish_flush(tx));

  media_rig_step_ms(rig, 50);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(fctx.dropped >= 1U);
  assert(rx_a.ep.repair_requests_sent == rx_b.ep.repair_requests_sent);
  assert(rx_a.ep.nacks_suppressed_by_deadline >
         rx_b.ep.nacks_suppressed_by_deadline);
  assert(tx_a.ep.repairs_suppressed_by_deadline ==
         tx_b.ep.repairs_suppressed_by_deadline);
  assert(rig->delivered_count == 1U &&
         memcmp(rig->delivered_copy[0], blk1, sizeof(blk1)) == 0);

  media_rig_destroy(rig);
}

/* 24. repro 11: closing an expired OPEN_BLOCK records sent_cache expiry */
static void test_repro11_expired_open_block_cache_suppresses_nack_repair(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19797, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                          QLINQ_REPAIR_CONFIDENCE,
                               .reactive_repair = true,
                               .proactive_confidence = 0};
  media_set_policy_pair(rig, &pol);

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro11-exp-cache");
  p3_subscribe(rig, track);

  media_stage_obs_t obs = {0};
  media_drop_sym0_filter_t gctx = {.drop_first_sym0 = true};
  rig->filter_ctx = &gctx;
  rig->filter = media_filter_drop_sym0_once;

  transport_t *tx = rig->ep[0].transport;
  uint8_t row_a[900], row_b[900];
  media_fill_pattern(row_a, sizeof(row_a), 0x7400U);
  media_fill_pattern(row_b, sizeof(row_b), 0x7401U);

  assert(media_pub_ex(tx, track, 0, 0, row_a, sizeof(row_a),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(20)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(tx, track, 0, 0, row_b, sizeof(row_b),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(20)) == QLINQ_SEND_BUFFERED);
  transport_publish_service_open_blocks(tx);
  assert(tx->pending_group.open_emitted);
  assert(rig->ep[0].conn->fec_block_symbols_sent == 2U);

  rig->net.now_ns += 22ULL * MEDIA_MS;
  assert(transport_drive_time(tx, media_rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rig->ep[1].transport,
                              media_rig_node_time_ns(rig, 1)));
  assert(transport_publish_flush_grouped(tx));

  sent_object_cache_t *ce =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(ce != NULL && ce->policy_initialized && ce->expires_at_ns != 0U);

  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;
  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  uint16_t missing_sym = 0U;
  uint8_t rx_alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &rx_alias) == 0);
  assert(transport_recovery_send_nack(rig->ep[1].conn, rx_alias, 0, 0,
                                      &missing_sym, 1U, false));
  media_rig_step_ms(rig, 15);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.repairs_suppressed_by_deadline >=
         tx_b.ep.repairs_suppressed_by_deadline + 1U);
  assert(tx_a.ep.repair_symbols_sent == tx_b.ep.repair_symbols_sent);
  for (size_t i = 0; i < obs.count; i++)
    assert(obs.seen_budgets[i] != QLINQ_WIRE_BUDGET_NONE);

  media_rig_destroy(rig);
}

/* 25. repro 12: +100 ppm receiver clock drift over 60 s vs +10 ms spike */
static void test_repro12_receiver_clock_drift_100ppm(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19801, 4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_AUDIO, 0, "p3-repro12-drift");
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[160];
  media_fill_pattern(msg, sizeof(msg), 0x7500U);

  media_pub(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(8));
  media_rig_step_ms(rig, 10);
  assert(rig->delivered_count == 1U);
  media_rig_clear_deliveries(rig);

  for (unsigned pkt = 0; pkt < 3000U; pkt++) {
    rig->rx_clock_skew_ns += 2000LL;
    media_pub(tx, track, 0, 1U + pkt, msg, sizeof(msg), QLINQ_DEADLINE_NONE, 0);
    for (unsigned step = 0; step < 5U; step++)
      media_rig_advance_ns(rig, 4ULL * MEDIA_MS);
    if (rig->delivered_count >= 128U)
      media_rig_clear_deliveries(rig);
  }
  media_rig_clear_deliveries(rig);

  transport_stats_t rx_b, rx_a;
  assert(transport_get_stats(rx, &rx_b));

  media_pub(tx, track, 0, 4000U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(8));
  media_rig_step_ms(rig, 10);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout);
  assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 4000U);
  media_rig_clear_deliveries(rig);

  rig->extra_fwd_queue_ns = 10ULL * MEDIA_MS;
  media_pub(tx, track, 0, 4001U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(8));
  media_rig_step_ms(rig, 20);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout + 1U);
  assert(rig->delivered_count == 0U);

  media_rig_destroy(rig);
}

/* 26. repro 13: 70 NONE records crossing a 240 ms outage wrap frontiers[64] */
static void test_repro13_unlimited_override_survives_frontier_wrap(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19805, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 0);
  p3_set_reactive_max_age_policy(rig, 20U);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro13-unlim-70");
  p3_subscribe(rig, track);

  p3_run_70_record_blackout(rig, track, QLINQ_DEADLINE_NONE, 0U, true, true, 1U,
                            true);
  media_rig_destroy(rig);
}

/* 27. repro 14: missing 10 s record 0 never stalls fresh media past 4,300 */
static void test_repro14_missing_record0_never_stalls_fresh_media(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19809, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro14-no-ckpt-stall");
  p3_subscribe(rig, track);

  media_drop_target_filter_t dctx = {.active = true, .target_oid = 0U};
  rig->filter_ctx = &dctx;
  rig->filter = media_filter_drop_target;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[80];
  media_fill_pattern(msg, sizeof(msg), 0x7700U);

  for (unsigned i = 0; i < 300U; i++) {
    assert(transport_publish_recovery_ready(tx, &track));
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(10000));
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 4);
  }
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 299U);

  size_t total_delivered = rig->delivered_count;
  media_rig_clear_deliveries(rig);
  for (unsigned i = 300U; i < 4300U; i++) {
    assert(transport_publish_recovery_ready(tx, &track));
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(10000));
    assert(transport_publish_flush_grouped(tx));
    if (i % 8U == 7U)
      media_rig_advance_ns(rig, 500ULL * MEDIA_US);
    if (rig->delivered_count >= 512U) {
      total_delivered += rig->delivered_count;
      media_rig_clear_deliveries(rig);
    }
  }
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 30);
  total_delivered += rig->delivered_count;

  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(tx, &tx_st));
  assert(transport_get_stats(rx, &rx_st));
  assert(tx_st.ep.publish_blocked_sent_cache == 0U);
  assert(rx_st.ep.protocol_errors == 0U && tx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(total_delivered == 4299U);

  media_rig_destroy(rig);
}

/* 28. repro 15: 30 ms and unlimited packet siblings do not share fate */
static void
test_repro15_finite_and_unlimited_packet_siblings_backpressure(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19813, 5ULL * MEDIA_MS, 5ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro15-siblings");
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg_fin[200], msg_unlim[200];
  media_fill_pattern(msg_fin, sizeof(msg_fin), 0x7801U);
  media_fill_pattern(msg_unlim, sizeof(msg_unlim), 0x7802U);

  transport_stats_t tx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));

  for (unsigned order = 0; order < 2U; order++) {
    uint64_t fin_oid = order == 0U ? 0U : 3U;
    uint64_t unl_oid = order == 0U ? 1U : 2U;
    rig->nodes[0].blocked = true;
    if (order == 0U) {
      assert(media_pub_ex(tx, track, 0, fin_oid, msg_fin, sizeof(msg_fin),
                          QLINQ_DEADLINE_FINITE,
                          QLINQ_DEADLINE_MS(30)) == QLINQ_SEND_SENT);
      assert(media_pub_ex(tx, track, 0, unl_oid, msg_unlim, sizeof(msg_unlim),
                          QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_SENT);
    } else {
      assert(media_pub_ex(tx, track, 0, unl_oid, msg_unlim, sizeof(msg_unlim),
                          QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_SENT);
      assert(media_pub_ex(tx, track, 0, fin_oid, msg_fin, sizeof(msg_fin),
                          QLINQ_DEADLINE_FINITE,
                          QLINQ_DEADLINE_MS(30)) == QLINQ_SEND_SENT);
    }
    assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));

    media_rig_step_ms(rig, 100);
    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 12);

    assert(transport_get_stats(tx, &tx_a));
    assert(transport_get_stats(rx, &rx_a));
    assert(tx_a.ep.publish_expired_before_wire ==
           tx_b.ep.publish_expired_before_wire + 1U + order);
    if (order == 0U)
      assert(rx_a.ep.records_expired_at_playout == 0U);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == unl_oid);
    media_rig_clear_deliveries(rig);
  }

  media_rig_destroy(rig);
}

/* 29. repro 16: flexicast per-recipient deadline check on resumed dispatch */
static void test_repro16_flexicast_per_recipient_deadline_on_resume(void) {
#if QUICLY_HAVE_FLEXICAST
  media_fc3_rig_t *rig =
      media_fc3_create(19817, 8ULL * MEDIA_MS, false, 0, false);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_VIDEO, 0, "p3-repro16-fc-resume");
  media_fc3_subscribe_both(rig, track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg22[600], msg_live[600];
  media_fill_pattern(msg22, sizeof(msg22), 0x7901U);
  media_fill_pattern(msg_live, sizeof(msg_live), 0x7902U);

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  rig->block_member_b = true;
  media_pub(tx, track, 0, 0U, msg22, sizeof(msg22), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(22));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_a == 1U && rig->a_oids[0] == 0U);
  assert(rig->delivered_b == 0U);

  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, 25U);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire >=
         tx_b.ep.publish_expired_before_wire + 1U);
  assert(rig->delivered_a == 1U && rig->delivered_b == 0U);

  media_pub(tx, track, 0, 1U, msg_live, sizeof(msg_live), QLINQ_DEADLINE_NONE,
            0);
  sim_advance_ms(&rig->net, 25U);
  assert(rig->delivered_a == 2U && rig->a_oids[1] == 1U);
  assert(rig->delivered_b == 1U && rig->b_oids[0] == 1U);

  media_fc3_destroy(rig);
#endif
}

/* 30. repro 17: sustained +20 ms forward queue delay over >12 s retained */
static void
test_repro17_sustained_forward_delay_retained_with_conservative_mode(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = p3_create_conservative_owd_rig(
      19821, 2500ULL * MEDIA_US, 2.5, "p3-repro17-sustained-owd", &track);
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[160];
  media_fill_pattern(msg, sizeof(msg), 0x7a00U);

  media_warm_owd(rig, track, msg, sizeof(msg), 10U, false);
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] < 1000U);

  rig->extra_fwd_queue_ns = 20ULL * MEDIA_MS;
  media_pub(tx, track, 0, 1U, msg, sizeof(msg), QLINQ_DEADLINE_NONE, 0);
  media_rig_step_ms(rig, 30);
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 18500U &&
         rig->ep[1].conn->rx_latest_rel_owd_us[0] <= 21500U);
  media_rig_clear_deliveries(rig);

  for (unsigned pkt = 0; pkt < 260U; pkt++) {
    media_pub(tx, track, 0, 2U + pkt, msg, sizeof(msg), QLINQ_DEADLINE_NONE, 0);
    for (unsigned s = 0; s < 10U; s++)
      media_rig_advance_ns(rig, 5ULL * MEDIA_MS);
    if (rig->delivered_count >= 64U)
      media_rig_clear_deliveries(rig);
  }
  media_rig_clear_deliveries(rig);
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 18500U);

  transport_stats_t rx_b, rx_a;
  assert(transport_get_stats(rx, &rx_b));

  media_pub(tx, track, 0, 500U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(20));
  media_rig_step_ms(rig, 35);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout + 1U);
  assert(rig->delivered_count == 0U);

  media_pub(tx, track, 0, 501U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(40));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 501U);

  media_rig_destroy(rig);
}

/* 31. repro 18: open-stream uncheckpointed tail and frontier wrap */
static void
test_repro18_open_stream_uncheckpointed_tail_and_frontier_wrap(void) {
  /* part a: open stream (no flush/finish) 70 NONE records across 240 ms */
  {
    media_sim_rig_t *rig =
        media_rig_create_p3(19821, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 0);
    p3_set_reactive_max_age_policy(rig, 20U);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro18-open-tail");
    p3_subscribe(rig, track);

    p3_run_70_record_blackout(rig, track, QLINQ_DEADLINE_NONE, 0U, false, false,
                              3U, true);
    media_rig_destroy(rig);
  }

  /* part b: 128 saturated windows + 70 uncheckpointed 8 s records */
  {
    media_sim_rig_t *rig =
        media_rig_create_p3(19825, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 0);
    p3_set_reactive_max_age_policy(rig, 20U);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro18-unckpt-70");
    p3_subscribe(rig, track);

    media_drop_target_filter_t dctx;
    p3_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xffU,
                                         QLINQ_DEADLINE_NONE, 0U, 1U);
    media_rig_step_ms(rig, 40);
    assert(rig->delivered_count == 127U);
    media_rig_clear_deliveries(rig);

    p3_run_70_record_blackout(rig, track, QLINQ_DEADLINE_FINITE,
                              QLINQ_DEADLINE_MS(8000), true, false, 1U, false);
    media_rig_destroy(rig);
  }
}

/* 32. repro 19: decouple finite-deadline publication from checkpoints */
static void
test_repro19_decouple_finite_publication_from_checkpoint_emission(void) {
  /* part a: unlimited record 0 + 128 windows + 200 fresh 40 ms records */
  {
    media_sim_rig_t *rig =
        media_rig_create_p3(19829, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
    moq_track_id_t track =
        transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                             "p3-repro19-mixed-decouple");
    p3_subscribe(rig, track);

    media_drop_target_filter_t dctx;
    p3_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xeeU,
                                         QLINQ_DEADLINE_NONE, 0U, 2U);
    media_rig_step_ms(rig, 20);
    assert(rig->delivered_count == 127U);
    media_rig_clear_deliveries(rig);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[88];
    media_fill_pattern(msg, sizeof(msg), 0x7d00U);
    for (unsigned i = 0; i < 200U; i++) {
      msg[0] = (uint8_t)i;
      media_pub(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                QLINQ_DEADLINE_MS(40));
      assert(transport_publish_recovery_ready(tx, &track));
      if (!transport_publish_flush_grouped(tx)) {
        media_rig_step_ms(rig, 1);
        assert(transport_publish_flush_grouped(tx));
      }
      media_rig_step_ms(rig, 4);
    }
    media_rig_step_ms(rig, 20);

    transport_stats_t tx_st, rx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.publish_blocked_sent_cache == 0U);
    assert(tx_st.ep.protocol_errors == 0U && rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U && rig->delivered_count == 200U);

    dctx.active = false;
    for (unsigned step = 0; step < 300U && rig->delivered_count < 201U; step++)
      media_rig_step_ms(rig, 4);
    assert(rig->delivered_count == 201U);
    media_rig_step_ms(rig, 20);
    assert(transport_publish_flush(tx));
    assert(transport_finish_track(tx, track));
    media_rig_step_ms(rig, 30);

    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.protocol_errors == 0U && rx_st.ep.protocol_errors == 0U);
    assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);

    media_rig_destroy(rig);
  }

  /* part b (200 groups) and part c (single group 200 10 s records) */
  for (unsigned multi_group = 0; multi_group < 2U; multi_group++) {
    media_sim_rig_t *rig =
        media_rig_create_p3((uint16_t)(19833U + 4U * multi_group),
                            3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
    moq_track_id_t track =
        transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                             multi_group ? "p3-repro19-multigroup-10s"
                                         : "p3-repro19-no-early-retire");
    p3_subscribe(rig, track);

    media_drop_target_filter_t dctx = {.active = true,
                                       .match_group = true,
                                       .target_gid = 0U,
                                       .target_oid = 0U};
    rig->filter_ctx = &dctx;
    rig->filter = media_filter_drop_target;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[88];
    media_fill_pattern(msg, sizeof(msg), 0x7e00U + multi_group);

    for (unsigned i = 0; i < 200U; i++) {
      msg[0] = (uint8_t)i;
      media_pub(tx, track, multi_group ? i : 0U, 0, msg, sizeof(msg),
                QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(10000));
      assert(transport_publish_recovery_ready(tx, &track));
      if (multi_group) {
        if (!transport_publish_flush_grouped(tx)) {
          media_rig_step_ms(rig, 1);
          assert(transport_publish_flush_grouped(tx));
        }
      } else {
        assert(transport_publish_flush(tx));
      }
      media_rig_step_ms(rig, 4);
    }
    media_rig_step_ms(rig, 20);

    transport_stats_t tx_st, rx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.publish_blocked_sent_cache == 0U);
    assert(tx_st.ep.protocol_errors == 0U && rx_st.ep.protocol_errors == 0U);
    assert(rig->delivered_count == 199U);

    if (!multi_group) {
      assert(rig->lost_events == 0U);
      dctx.active = false;
      for (unsigned step = 0; step < 300U && rig->delivered_count < 200U;
           step++)
        media_rig_step_ms(rig, 4);
      assert(rig->lost_events == 0U && rig->delivered_count == 200U);
    }

    media_rig_destroy(rig);
  }
}

/* 33. repro 20: expired buffered record releases slot under full windows */
static void
test_repro20_expired_buffered_record_releases_slot_under_full_windows(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19841, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                           "p3-repro20-deferred-retire");
  p3_subscribe(rig, track);

  media_drop_target_filter_t dctx;
  p3_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xddU,
                                       QLINQ_DEADLINE_NONE, 0U, 2U);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 127U);
  media_rig_clear_deliveries(rig);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[88];
  media_fill_pattern(msg, sizeof(msg), 0x8000U);

  transport_stats_t tx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));

  msg[0] = 0xfeU;
  assert(media_pub_ex(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(2)) == QLINQ_SEND_BUFFERED);

  rig->net.now_ns += 5ULL * MEDIA_MS;
  assert(transport_drive_time(tx, media_rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rx, media_rig_node_time_ns(rig, 1)));
  assert(quicly_get_num_datagram_frames_path(rig->ep[0].conn->quic, 0) == 0U);

  for (unsigned i = 0; i < 200U; i++) {
    msg[0] = (uint8_t)i;
    qlinq_send_result_t sr =
        media_pub_ex(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(40));
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    media_rig_step_ms(rig, 5);
  }
  media_rig_step_ms(rig, 25);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(tx_a.ep.publish_expired_before_wire >=
         tx_b.ep.publish_expired_before_wire + 1U);
  assert(tx_a.ep.protocol_errors == 0U && rx_a.ep.protocol_errors == 0U);
  assert(rig->delivered_count == 200U);

  dctx.active = false;
  for (unsigned step = 0; step < 300U && rig->delivered_count < 201U; step++)
    media_rig_step_ms(rig, 4);
  assert(rig->delivered_count == 201U);
  media_rig_step_ms(rig, 25);
  assert(transport_publish_flush(tx));
  assert(transport_finish_track(tx, track));
  media_rig_step_ms(rig, 30);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(tx_a.ep.protocol_errors == 0U && rx_a.ep.protocol_errors == 0U);

  media_rig_destroy(rig);
}

/* 34. repro 21: group rollover preserves previous group tail recovery */
static void
test_repro21_group_rollover_preserves_previous_group_tail_recovery(void) {
  for (unsigned sat = 0; sat < 2U; sat++) {
    media_sim_rig_t *rig = media_rig_create_p3(
        (uint16_t)(19845U + 4U * sat), 5ULL * MEDIA_MS, 5ULL * MEDIA_MS, 0);
    p3_set_reactive_max_age_policy(rig, 20U);
    moq_track_id_t track = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
        sat ? "p3-repro21-rollover-b" : "p3-repro21-rollover-a");
    p3_subscribe(rig, track);

    media_drop_target_filter_t dctx = {.active = true,
                                       .match_group = true,
                                       .target_gid = 0U,
                                       .target_oid = sat ? 0U : 3U};
    if (sat) {
      p3_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xccU,
                                           QLINQ_DEADLINE_NONE, 0U, 1U);
      media_rig_step_ms(rig, 25);
      assert(rig->delivered_count == 127U);
      media_rig_clear_deliveries(rig);
    } else {
      rig->filter_ctx = &dctx;
      rig->filter = media_filter_drop_target;
    }

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[96];
    media_fill_pattern(msg, sizeof(msg), 0x8100U + sat);

    for (unsigned i = 0; i < 4U; i++) {
      if (sat && i == 3U)
        dctx.target_oid = 131U;
      msg[0] = (uint8_t)((sat ? 128U : 0U) + i);
      media_pub(tx, track, 0U, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                QLINQ_DEADLINE_MS(3500));
      assert(transport_publish_flush_grouped(tx));
      media_rig_step_ms(rig, sat ? 2U : 3U);
    }

    for (unsigned i = 0; i < 4U; i++) {
      msg[0] = (uint8_t)((sat ? 200U : 10U) + i);
      media_pub(tx, track, 1U, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                QLINQ_DEADLINE_MS(3500));
      if (!transport_publish_flush_grouped(tx)) {
        media_rig_step_ms(rig, 1);
        assert(transport_publish_flush_grouped(tx));
      }
      media_rig_step_ms(rig, sat ? 4U : 5U);
    }
    uint64_t tail_oid = sat ? 131U : 3U;
    media_rig_step_ms(rig, sat ? 30U : 40U);
    assert(media_count_delivered_id(rig, 0U, tail_oid) == 0U);
    assert(sat ? (rig->delivered_count >= 7U && rig->delivered_count <= 8U)
               : rig->delivered_count == 7U);

    dctx.active = false;
    size_t exp_total = sat ? 9U : 8U;
    for (unsigned step = 0; step < 300U && rig->delivered_count < exp_total;
         step++)
      media_rig_step_ms(rig, 5);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U && rx_st.ep.fec_objects_lost == 0U);
    assert(media_count_delivered_id(rig, 0U, tail_oid) == 1U);
    if (sat)
      assert(media_count_delivered_id(rig, 0U, 0U) == 1U);
    assert(rig->delivered_count == exp_total);

    media_rig_destroy(rig);
  }
}

/* 35 & 39. shared helper for fresh-path coalesced mixed row (30 ms + NONE)
 * delayed 100 ms in socket->egress (either systematic source or parity) */
static void run_fresh_coalesced_egress_case(uint16_t port, bool parity_path) {
  media_sim_rig_t *rig =
      media_rig_create_p3(port, 5ULL * MEDIA_MS, 5ULL * MEDIA_MS, 0);
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = parity_path ? 99U : 0U};
  media_set_policy_pair(rig, &pol);

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA,
      parity_path ? MOQ_TRACK_FLAG_FEC_ENABLED : MOQ_TRACK_FLAG_FEC_RATELESS,
      parity_path ? "p3-repro26-parity-egress" : "p3-repro22-coalesced-egress");
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  assert(transport_mock_path_state(tx, 0, 2000, 5.0, parity_path ? 0.25 : 0.0));

  uint8_t rec30[80], rec_unlim[80];
  media_fill_pattern(rec30, sizeof(rec30), 0x8301U + parity_path);
  media_fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8302U + parity_path);

  if (parity_path) {
    rig->nodes[0].drop_next = 1U;
    rig->block_fwd_after = 1U;
  } else {
    rig->nodes[0].blocked = true;
  }

  assert(media_pub_ex(tx, track, 0U, 0, rec30, sizeof(rec30),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(30)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(tx, track, 0U, 0, rec_unlim, sizeof(rec_unlim),
                      QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(rig->nodes[0].blocked);
  assert(tx->sockets[0].egress.count >= 1U);

  media_rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  media_rig_step_ms(rig, 12);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  if (parity_path)
    assert(rx_st.ep.fec_objects_decoded >= 1U);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rec_unlim) &&
         memcmp(rig->delivered_copy[0], rec_unlim, sizeof(rec_unlim)) == 0);

  media_rig_destroy(rig);
}

static void
test_repro22_coalesced_mixed_row_backpressure_expires_stale_subrecord(void) {
  run_fresh_coalesced_egress_case(19853, false);
}

/* 36. repro 23: conservative playout under -100 ppm slow clock drift */
static void
test_repro23_conservative_playout_under_slow_clock_drift_and_steady_queue(
    void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = p3_create_conservative_owd_rig(
      19857, 5ULL * MEDIA_MS, 5.0, "p3-repro23-slow-drift-owd", &track);
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[160];
  media_fill_pattern(msg, sizeof(msg), 0x8400U);

  media_warm_owd(rig, track, msg, sizeof(msg), 15U, false);

  rig->extra_fwd_queue_ns = 20ULL * MEDIA_MS;
  for (unsigned pkt = 0; pkt < 1800U; pkt++) {
    rig->rx_clock_skew_ns -= 10000LL;
    media_pub(tx, track, 0U, 1U + pkt, msg, sizeof(msg), QLINQ_DEADLINE_NONE,
              0);
    for (unsigned s = 0; s < 10U; s++)
      media_rig_advance_ns(rig, 10ULL * MEDIA_MS);
    if (rig->delivered_count >= 128U)
      media_rig_clear_deliveries(rig);
  }
  media_rig_clear_deliveries(rig);
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 18000U);

  transport_stats_t rx_b, rx_a;
  assert(transport_get_stats(rx, &rx_b));

  media_pub(tx, track, 0U, 3000U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(20));
  media_rig_step_ms(rig, 35);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout + 1U);
  assert(rig->delivered_count == 0U);

  media_pub(tx, track, 0U, 3001U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(45));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 3001U);

  media_rig_destroy(rig);
}

/* 37. repro 24: flexicast delivery does not depend on recipient order */
static void
test_repro24_flexicast_member_order_independence_when_first_blocked(void) {
#if QUICLY_HAVE_FLEXICAST
  media_fc3_rig_t *rig =
      media_fc3_create(19861, 8ULL * MEDIA_MS, false, 0, false);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_VIDEO, 0, "p3-repro24-fc-order");
  media_fc3_subscribe_both(rig, track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[600];
  media_fill_pattern(msg, sizeof(msg), 0x8501U);

  rig->block_member_a = true;
  media_pub(tx, track, 0U, 0U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(22));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_b == 1U && rig->b_oids[0] == 0U);
  assert(rig->delivered_a == 0U);

  sim_advance_ms(&rig->net, 30U);
  rig->block_member_a = false;
  sim_advance_ms(&rig->net, 15U);
  assert(rig->delivered_a == 0U && rig->delivered_b == 1U);

  rig->block_member_b = true;
  media_pub(tx, track, 0U, 1U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(22));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_a == 1U && rig->a_oids[0] == 1U);
  assert(rig->delivered_b == 1U);

  media_fc3_destroy(rig);
#endif
}

/* 38. repro 25: sole-path recovery across 240 ms outage after 2 PTOs */
static void test_repro25_sole_path_outage_recovery_15ms_leg(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19865, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS, 0);
  p3_set_reactive_max_age_policy(rig, 20U);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro25-sole-1rec");
  p3_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x8600U);

  for (unsigned w = 0; w < 16U; w++) {
    media_pub(tx, track, 0U, 0, msg, sizeof(msg), QLINQ_DEADLINE_NONE, 0);
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 10);
  }
  media_rig_step_ms(rig, 100);
  assert(rig->delivered_count == 16U);
  media_rig_clear_deliveries(rig);

  uint64_t outage_end_ns = rig->net.now_ns + 240ULL * MEDIA_MS;
  rig->nodes[0].drop_until_ns = outage_end_ns;
  rig->nodes[1].drop_until_ns = outage_end_ns;

  msg[0] = 0xa5U;
  media_pub(tx, track, 0U, 0, msg, sizeof(msg), QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));

  while (rig->net.now_ns < outage_end_ns)
    media_rig_step_ms(rig, 5);

  quicly_path_stats_t pst = {0};
  assert(quicly_get_path_stats(rig->ep[0].conn->quic, 0, &pst) == 0);
  assert(pst.pto_count >= 2);

  for (unsigned step = 0; step < 600U && rig->delivered_count < 1U; step++)
    media_rig_step_ms(rig, 5);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(rig->lost_events == 0U && rig->delivered_count == 1U);

  media_rig_destroy(rig);
}

/* 39. repro 26: parity packet waiting in socket->egress expires stale subrec */
static void
test_repro26_parity_backpressure_expires_stale_coalesced_subrecord(void) {
  run_fresh_coalesced_egress_case(19869, true);
}

/* 40. repro 27: sub-microsecond socket retries preserve exact elapsed age */
static void
test_repro27_submicrosecond_socket_retries_preserve_exact_elapsed_age(void) {
  for (unsigned single_vid = 0; single_vid < 2U; single_vid++) {
    media_sim_rig_t *rig =
        media_rig_create_p3((uint16_t)(19873U + 4U * single_vid),
                            4ULL * MEDIA_MS, 4ULL * MEDIA_MS, 0);
    p3_set_zero_confidence_policy(rig);
    moq_track_id_t track = transport_test_track(
        single_vid ? MOQ_TRACK_VIDEO : MOQ_TRACK_DATA,
        single_vid ? MOQ_TRACK_FLAG_FEC_ENABLED : MOQ_TRACK_FLAG_FEC_RATELESS,
        single_vid ? "p3-repro27-retry-single" : "p3-repro27-retry-mixed");
    p3_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t warm_buf[320], rec1036[320], rec_unlim[80];
    media_fill_pattern(warm_buf, sizeof(warm_buf), 0x8800U);
    media_fill_pattern(rec1036, sizeof(rec1036), 0x8801U);
    media_fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8802U);

    media_warm_owd(rig, track, warm_buf, single_vid ? 320U : 80U, 25U,
                   !single_vid);

    if (single_vid)
      assert(transport_mock_path_state(tx, 0, 2000, 0.0, 0.0));
    rig->nodes[0].blocked = true;
    if (single_vid) {
      media_pub(tx, track, 0U, 1U, rec1036, 320U, QLINQ_DEADLINE_FINITE,
                103600U);
    } else {
      assert(media_pub_ex(tx, track, 0U, 0, rec1036, 80U, QLINQ_DEADLINE_FINITE,
                          103600U) == QLINQ_SEND_BUFFERED);
      assert(media_pub_ex(tx, track, 0U, 0, rec_unlim, sizeof(rec_unlim),
                          QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
      assert(tx->pending_group.symbol_count == 1U);
      assert(transport_publish_flush_grouped(tx));
    }
    assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
    assert(tx->sockets[0].egress.count >= 1U);

    for (unsigned r = 0; r < 991U; r++)
      media_rig_advance_ns(rig, 100900ULL);
    media_rig_advance_ns(rig, 8100ULL);
    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 10);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.records_expired_at_playout == 1U);
    if (single_vid) {
      assert(rig->delivered_count == 0U);
    } else {
      assert(rig->delivered_count == 1U);
      assert(rig->delivered_sizes[0] == sizeof(rec_unlim) &&
             memcmp(rig->delivered_copy[0], rec_unlim, sizeof(rec_unlim)) == 0);
    }

    media_rig_destroy(rig);
  }
}

/* 41. repro 28: flexicast mixed row expires stale subrecord for stalled peer */
static void
test_repro28_flexicast_mixed_row_stalled_member_expires_stale_subrecord(void) {
#if QUICLY_HAVE_FLEXICAST
  media_fc3_rig_t *rig =
      media_fc3_create(19881, 8ULL * MEDIA_MS, false, 0, true);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p3-repro28-fc-mixed-row");
  media_fc3_subscribe_both(rig, track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t rec22[80], rec_unlim[80];
  media_fill_pattern(rec22, sizeof(rec22), 0x8901U);
  media_fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8902U);
  rec22[0] = 0x22U;
  rec_unlim[0] = 0xeeU;

  rig->block_member_b = true;
  assert(media_pub_ex(tx, track, 0U, 0, rec22, sizeof(rec22),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(22)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(tx, track, 0U, 0, rec_unlim, sizeof(rec_unlim),
                      QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_a == 2U);
  assert(rig->a_tags[0] == 0x22U && rig->a_tags[1] == 0xeeU);
  assert(rig->delivered_b == 0U);

  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, 25U);

  transport_stats_t st_a = {0}, st_b = {0};
  assert(transport_get_stats(rig->ep[1].transport, &st_a));
  assert(transport_get_stats(rig->ep[2].transport, &st_b));
  assert(st_a.ep.records_expired_at_playout == 0U && rig->delivered_a == 2U);
  assert(st_b.ep.records_expired_at_playout == 1U && rig->delivered_b == 1U);
  assert(rig->b_tags[0] == 0xeeU);

  media_fc3_destroy(rig);
#endif
}

/* 42. repro 29: stalled flexicast member never blocks subsequent records */
static void
test_repro29_flexicast_stalled_member_does_not_block_next_record(void) {
#if QUICLY_HAVE_FLEXICAST
  media_fc3_rig_t *rig =
      media_fc3_create(19885, 8ULL * MEDIA_MS, false, 0, false);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_VIDEO, 0, "p3-repro29-fc-head-hol");
  media_fc3_subscribe_both(rig, track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[600];
  media_fill_pattern(msg, sizeof(msg), 0x8a01U);

  rig->block_member_a = true;
  media_pub(tx, track, 0U, 0U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(22));

  sim_advance_ms(&rig->net, 1U);
  media_pub(tx, track, 0U, 1U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(22));
  media_pub(tx, track, 0U, 2U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(120));

  sim_advance_ms(&rig->net, 9U);
  assert(rig->delivered_b == 3U);
  assert(rig->b_oids[0] == 0U && rig->b_oids[1] == 1U && rig->b_oids[2] == 2U);
  assert(rig->delivered_a == 0U);

  sim_advance_ms(&rig->net, 30U);
  rig->block_member_a = false;
  sim_advance_ms(&rig->net, 25U);

  assert(rig->delivered_a == 1U && rig->a_oids[0] == 2U);
  assert(rig->delivered_b == 3U);

  media_fc3_destroy(rig);
#endif
}

/* 43. repro 30: conservative OWD under sparse 12 s samples & varying rev */
static void
test_repro30_conservative_owd_sparse_12s_samples_and_varying_reverse_delay(
    void) {
  /* part a: sparse samples 12 seconds apart over 180 seconds */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig = p3_create_conservative_owd_rig(
        19889, 5ULL * MEDIA_MS, 5.0, "p3-repro30-sparse-12s-owd", &track);
    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[160];
    media_fill_pattern(msg, sizeof(msg), 0x8b01U);

    media_warm_owd(rig, track, msg, sizeof(msg), 15U, false);

    rig->extra_fwd_queue_ns = 20ULL * MEDIA_MS;
    for (unsigned s_idx = 0; s_idx < 15U; s_idx++) {
      media_pub(tx, track, 0U, 1U + s_idx, msg, sizeof(msg),
                QLINQ_DEADLINE_NONE, 0);
      for (unsigned m = 0; m < 1200U; m++) {
        rig->rx_clock_skew_ns -= 1000LL;
        media_rig_advance_ns(rig, 10ULL * MEDIA_MS);
      }
    }
    media_rig_clear_deliveries(rig);

    transport_stats_t rx_b, rx_a;
    assert(transport_get_stats(rx, &rx_b));

    media_pub(tx, track, 0U, 100U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(20));
    media_rig_step_ms(rig, 35);
    assert(transport_get_stats(rx, &rx_a));
    assert(rx_a.ep.records_expired_at_playout ==
           rx_b.ep.records_expired_at_playout + 1U);
    assert(rig->delivered_count == 0U);

    media_pub(tx, track, 0U, 101U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(45));
    media_rig_step_ms(rig, 35);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 101U);

    media_rig_destroy(rig);
  }

  /* part b: frequent samples + oscillating reverse delay across buckets */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig = p3_create_conservative_owd_rig(
        19893, 2500ULL * MEDIA_US, 2.5, "p3-repro30-var-rev-owd", &track);
    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[160];
    media_fill_pattern(msg, sizeof(msg), 0x8b02U);

    media_warm_owd(rig, track, msg, sizeof(msg), 15U, false);

    static const uint64_t rev_extra_ms[8] = {15, 11, 7, 3, 0, 12, 6, 1};
    rig->extra_fwd_queue_ns = 22500ULL * MEDIA_US;
    for (unsigned pkt = 0; pkt < 1800U; pkt++) {
      rig->rev_delay_ns =
          2500ULL * MEDIA_US + rev_extra_ms[(pkt / 25U) % 8U] * MEDIA_MS;
      rig->rx_clock_skew_ns -= 10000LL;
      media_pub(tx, track, 0U, 1U + pkt, msg, sizeof(msg), QLINQ_DEADLINE_NONE,
                0);
      for (unsigned s = 0; s < 10U; s++)
        media_rig_advance_ns(rig, 10ULL * MEDIA_MS);
      if (rig->delivered_count >= 128U)
        media_rig_clear_deliveries(rig);
    }
    rig->rev_delay_ns = 2500ULL * MEDIA_US;
    media_rig_clear_deliveries(rig);
    assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 20500U);

    transport_stats_t rx_b, rx_a;
    assert(transport_get_stats(rx, &rx_b));

    media_pub(tx, track, 0U, 3000U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(23));
    media_rig_step_ms(rig, 35);
    assert(transport_get_stats(rx, &rx_a));
    assert(rx_a.ep.records_expired_at_playout ==
           rx_b.ep.records_expired_at_playout + 1U);
    assert(rig->delivered_count == 0U);

    media_pub(tx, track, 0U, 3001U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(45));
    media_rig_step_ms(rig, 35);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 3001U);

    media_rig_destroy(rig);
  }
}

/* 44. repro 31: newer flexicast expiry preserves older unlimited record */
static void
test_repro31_flexicast_newer_expiry_preserves_older_unlimited_record(void) {
#if QUICLY_HAVE_FLEXICAST
  media_fc3_rig_t *rig =
      media_fc3_create(19897, 8ULL * MEDIA_MS, false, 0, false);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_VIDEO, 0, "p3-repro31-fc-unlim-survives");
  media_fc3_subscribe_both(rig, track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg_unlim[600], msg_22ms[600];
  media_fill_pattern(msg_unlim, sizeof(msg_unlim), 0x8c01U);
  media_fill_pattern(msg_22ms, sizeof(msg_22ms), 0x8c02U);
  msg_unlim[0] = 0xa0U;
  msg_22ms[0] = 0xb1U;

  rig->block_member_b = true;
  media_pub(tx, track, 0U, 0U, msg_unlim, sizeof(msg_unlim),
            QLINQ_DEADLINE_NONE, 0);

  sim_advance_ms(&rig->net, 1U);
  media_pub(tx, track, 0U, 1U, msg_22ms, sizeof(msg_22ms),
            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(22));

  sim_advance_ms(&rig->net, 9U);
  assert(rig->delivered_a == 2U && rig->a_oids[0] == 0U &&
         rig->a_oids[1] == 1U);
  assert(rig->delivered_b == 0U);

  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, 20U);

  assert(rig->delivered_a == 2U && rig->delivered_b == 1U);
  assert(rig->b_oids[0] == 0U && rig->b_tags[0] == 0xa0U);

  media_fc3_destroy(rig);
#endif
}

/* 45. repro 32: native multicast retry restamps and re-protects mixed row */
static void
test_repro32_native_multicast_socket_retry_expires_stale_subrecord(void) {
#if QUICLY_HAVE_FLEXICAST
  media_fc3_rig_t *rig =
      media_fc3_create(19901, 13ULL * MEDIA_MS, true, 19902U, true);
  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED,
                           "p3-repro32-native-mcast-retry");
  media_fc3_subscribe_both(rig, track);

  transport_t *tx = rig->ep[0].transport;
  assert(tx->flexicast_native_source);
  uint8_t rec22[80], rec_unlim[80];
  media_fill_pattern(rec22, sizeof(rec22), 0x8d01U);
  media_fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8d02U);
  rec22[0] = 0x22U;
  rec_unlim[0] = 0xeeU;

  rig->block_multicast = true;
  assert(media_pub_ex(tx, track, 0U, 0, rec22, sizeof(rec22),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(22)) == QLINQ_SEND_BUFFERED);
  assert(media_pub_ex(tx, track, 0U, 0, rec_unlim, sizeof(rec_unlim),
                      QLINQ_DEADLINE_NONE, 0) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));

  sim_advance_ms(&rig->net, 25U);
  assert(rig->delivered_a == 0U && rig->delivered_b == 0U);

  rig->block_multicast = false;
  sim_advance_ms(&rig->net, 25U);

  transport_stats_t srv_st = {0}, st_a = {0}, st_b = {0};
  assert(transport_get_stats(tx, &srv_st));
  assert(srv_st.ep.group_native_packets_sent >= 1U);
  assert(srv_st.ep.group_fallbacks == 0U);

  assert(transport_get_stats(rig->ep[1].transport, &st_a));
  assert(transport_get_stats(rig->ep[2].transport, &st_b));
  assert(st_a.ep.records_expired_at_playout == 1U);
  assert(st_b.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_a == 1U && rig->a_tags[0] == 0xeeU);
  assert(rig->delivered_b == 1U && rig->b_tags[0] == 0xeeU);

  media_fc3_destroy(rig);
#endif
}

static const transport_group_checkpoint_t *
p3_find_receiver_group_checkpoint(transport_conn_t *conn, moq_track_id_t track,
                                  uint64_t group_id) {
  const track_subscription_t *sub =
      transport_subscriptions_find(&conn->receive_subscriptions, &track);
  assert(sub != NULL);
  const transport_object_gap_state_t *gap =
      transport_object_gap(conn, sub->alias);
  assert(gap != NULL);
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    if (gap->group_checkpoints[i].active &&
        gap->group_checkpoints[i].group_id == group_id)
      return &gap->group_checkpoints[i];
  }
  return NULL;
}

/* 45. repro 33: late subscriber joining in group 1 survives deferred group 0
 * checkpoint catchup */
static void test_repro33_late_subscriber_join_after_group_rollover(void) {
  const uint16_t port = 19919U;
  media_sim_rig_t *rig =
      media_rig_create_p3(port, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro33-late-rollover");
  p3_subscribe(rig, track);

  sim_node_t late_node = {0};
  fixture_endpoint_t late = {0};
  transport_drive_host_t host = sim_host(&late_node, &rig->net);
  host.send = media_sim_send;
  transport_config_t cfg = transport_test_multipath_config(
      false, port, "127.0.0.3", NULL, "127.0.0.1", NULL, fixture_event, &late);
  cfg.drive_host = &host;
  late_node.transport = late.transport = transport_drive_create(&cfg);
  assert(late.transport);
  for (unsigned i = 0; i < 3000U && !late.authenticated; i++)
    media_rig_step_ms(rig, 1);
  assert(late.authenticated);

  media_drop_target_filter_t drop = {
      .active = true, .match_group = true, .target_gid = 0U, .target_oid = 0U};
  p3_saturate_128_windows_missing_oid0(rig, track, &drop, 0x11U,
                                       QLINQ_DEADLINE_NONE, 0U, 2U);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 127U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t bytes[88] = {0x44U};
  media_pub(tx, track, 0U, 0, bytes, sizeof(bytes), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(3500));
  assert(transport_publish_flush_grouped(tx));
  media_rig_step_ms(rig, 1);

  bytes[0] = 0x55U;
  media_pub(tx, track, 1U, 0, bytes, sizeof(bytes), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(3500));
  assert(transport_publish_flush_grouped(tx));
  media_rig_step_ms(rig, 25);

  assert(transport_subscribe_conn(late.transport, late.conn, track));
  media_rig_step_ms(rig, 100);
  assert(rig->ep[0].subscriptions == 2U);

  drop.active = false;
  media_rig_step_ms(rig, 2000);

  bytes[0] = 0x66U;
  media_pub(tx, track, 1U, 0, bytes, sizeof(bytes), QLINQ_DEADLINE_FINITE,
            QLINQ_DEADLINE_MS(3500));
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 500);

  assert(!late.failed && late.objects == 1U);
  assert(transport_connection_count(tx) == 2U);
  assert(rig->delivered_count == 131U);

  const transport_group_checkpoint_t *orig_gc0 =
      p3_find_receiver_group_checkpoint(rig->ep[1].conn, track, 0U);
  const transport_group_checkpoint_t *orig_gc1 =
      p3_find_receiver_group_checkpoint(rig->ep[1].conn, track, 1U);
  assert(orig_gc0 && orig_gc0->last_object_id == 128U &&
         orig_gc0->acked_initialized && orig_gc0->acked_object_id == 128U);
  assert(orig_gc1 && orig_gc1->last_object_id == 1U);

  const transport_group_checkpoint_t *late_gc0 =
      p3_find_receiver_group_checkpoint(late.conn, track, 0U);
  const transport_group_checkpoint_t *late_gc1 =
      p3_find_receiver_group_checkpoint(late.conn, track, 1U);
  assert(late_gc0 == NULL);
  assert(late_gc1 && late_gc1->last_object_id == 1U);

  transport_destroy(late.transport);
  media_rig_destroy(rig);
}

/* 46. repro 34: deferred retirement drains cleanly across two group rollovers
 */
static void test_repro34_deferred_retire_across_two_group_rollovers(void) {
  media_sim_rig_t *rig =
      media_rig_create_p3(19925U, 3ULL * MEDIA_MS, 3ULL * MEDIA_MS, 0);
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "p3-repro34-two-rollovers");
  p3_subscribe(rig, track);

  media_drop_target_filter_t drop;
  p3_saturate_128_windows_missing_oid0(rig, track, &drop, 0xddU,
                                       QLINQ_DEADLINE_NONE, 0U, 2U);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 127U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t record[88] = {0};
  assert(media_pub_ex(tx, track, 0U, 0, record, sizeof(record),
                      QLINQ_DEADLINE_FINITE,
                      QLINQ_DEADLINE_MS(2)) == QLINQ_SEND_BUFFERED);
  rig->net.now_ns += 5ULL * MEDIA_MS;
  assert(transport_drive_time(tx, media_rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rig->ep[1].transport,
                              media_rig_node_time_ns(rig, 1)));

  for (uint64_t group = 1U; group <= 2U; group++) {
    media_pub(tx, track, group, 0, record, sizeof(record),
              QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(4000));
    media_rig_step_ms(rig, 5);
  }
  media_rig_step_ms(rig, 25);

  drop.active = false;
  media_rig_step_ms(rig, 5000);
  assert(transport_publish_flush(tx));
  assert(transport_finish_track(tx, track));

  media_rig_step_ms(rig, 6000);
  assert(transport_publish_flush(tx));
  assert(transport_finish_track(tx, track));
  assert(transport_connection_count(tx) == 1U);

  media_rig_destroy(rig);
}

int main(void) {
  test_playable_below_owd_and_gates1_3();
  test_asymmetric_owd_accuracy();
  test_mixed_deadline_coalescing();
  test_gate4_nack_suppression_and_fast_gap();
  test_regime_switch_fixedrate_and_tight_rateless();
  test_bulk_loose_deadline_no_stalls_bdp_and_gate5();
  test_dmtp_staging_edf_and_public_api();
  test_repro1_native_quic_queue_restamp_and_drop();
  test_repro2_late_repair_of_mixed_row();
  test_repro3_ordered_playout_reorder_expiry();
  test_repro4_frontier_only_recovery_override();
  test_repro5_partially_sent_video_terminal_expiry();
  test_repro6_long_and_short_finite_budgets();
  test_review2_ingress_path_rtt_mismatch();
  test_review3_preserve_unacked_unlimited_records();
  test_review4_defer_row_freeze_and_explicit_unlimited_open_block();
  test_review5_flexicast_repair_regime();
  test_p1_checkpoint_window_sync_10s_missing_oid0();
  test_p1_ordered_expired_span_advances_cursor();
  test_repro7_udp_socket_egress_backpressure();
  test_repro8_flexicast_pacer_expiry_and_restamp();
  test_repro9_partial_video_retry_with_full_native_queue();
  test_repro10_frontier_coalescing_preserves_finite_cutoff();
  test_repro11_expired_open_block_cache_suppresses_nack_repair();
  test_repro12_receiver_clock_drift_100ppm();
  test_repro13_unlimited_override_survives_frontier_wrap();
  test_repro14_missing_record0_never_stalls_fresh_media();
  test_repro15_finite_and_unlimited_packet_siblings_backpressure();
  test_repro16_flexicast_per_recipient_deadline_on_resume();
  test_repro17_sustained_forward_delay_retained_with_conservative_mode();
  test_repro18_open_stream_uncheckpointed_tail_and_frontier_wrap();
  test_repro19_decouple_finite_publication_from_checkpoint_emission();
  test_repro20_expired_buffered_record_releases_slot_under_full_windows();
  test_repro21_group_rollover_preserves_previous_group_tail_recovery();
  test_repro22_coalesced_mixed_row_backpressure_expires_stale_subrecord();
  test_repro23_conservative_playout_under_slow_clock_drift_and_steady_queue();
  test_repro24_flexicast_member_order_independence_when_first_blocked();
  test_repro25_sole_path_outage_recovery_15ms_leg();
  test_repro26_parity_backpressure_expires_stale_coalesced_subrecord();
  test_repro27_submicrosecond_socket_retries_preserve_exact_elapsed_age();
  test_repro28_flexicast_mixed_row_stalled_member_expires_stale_subrecord();
  test_repro29_flexicast_stalled_member_does_not_block_next_record();
  test_repro30_conservative_owd_sparse_12s_samples_and_varying_reverse_delay();
  test_repro31_flexicast_newer_expiry_preserves_older_unlimited_record();
  test_repro32_native_multicast_socket_retry_expires_stale_subrecord();
  test_repro33_late_subscriber_join_after_group_rollover();
  test_repro34_deferred_retire_across_two_group_rollovers();
  puts("===PHASE 3 DEADLINES OK===");
  return 0;
}
