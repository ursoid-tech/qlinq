/* media deadline tests: stage-specific deadlines, asymmetric OWD, regime
 * switch, mixed-deadline coalescing, fast gap NACKs, BDP limiters, and EDF
 * staging */
#include "media_sim_fixture.h"
#include "transport_quicly_internal.h"

#include <stdio.h>

static const qlinq_repair_policy_t DL_POL_ZERO_CONF = {
    .present = QLINQ_REPAIR_CONFIDENCE, .proactive_confidence = 0};
static const qlinq_repair_policy_t DL_POL_CONS_ZERO_CONF = {
    .present = QLINQ_REPAIR_OWD_MODE | QLINQ_REPAIR_CONFIDENCE,
    .owd_deduction_mode = 1U,
    .proactive_confidence = 0};
static const qlinq_repair_policy_t DL_POL_REACTIVE_UNLIM = {
    .present = QLINQ_REPAIR_REACTIVE | QLINQ_REPAIR_CONFIDENCE,
    .reactive_repair = true,
    .proactive_confidence = 0};
static const qlinq_repair_policy_t DL_POL_REACTIVE_AGE8 = {
    .present =
        QLINQ_REPAIR_REACTIVE | QLINQ_REPAIR_MAX_AGE | QLINQ_REPAIR_CONFIDENCE,
    .reactive_repair = true,
    .max_object_age_ms = 8U,
    .proactive_confidence = 0};
static const qlinq_repair_policy_t DL_POL_REACTIVE_AGE20 = {
    .present =
        QLINQ_REPAIR_REACTIVE | QLINQ_REPAIR_MAX_AGE | QLINQ_REPAIR_CONFIDENCE,
    .reactive_repair = true,
    .max_object_age_ms = 20U,
    .proactive_confidence = 0};

static qlinq_repair_policy_t dl_pol_age(uint32_t ms) {
  return (qlinq_repair_policy_t){.present = QLINQ_REPAIR_MAX_AGE,
                                 .max_object_age_ms = ms};
}

static void dl_subscribe(media_sim_rig_t *rig, moq_track_id_t track) {
  media_rig_subscribe_ex(rig, track, 80U);
}

static media_sim_rig_t *dl_setup_track_ex(uint16_t port, uint64_t fwd_ns,
                                          uint64_t rev_ns, int64_t skew_ns,
                                          const qlinq_repair_policy_t *pol,
                                          moq_track_type_t type, uint8_t flags,
                                          const char *name,
                                          moq_track_id_t *out_trk) {
  media_sim_rig_t *rig = media_rig_create_p3(port, fwd_ns, rev_ns, skew_ns);
  if (pol)
    media_set_policy_pair(rig, pol);
  *out_trk = transport_test_track(type, flags, name);
  dl_subscribe(rig, *out_trk);
  return rig;
}

static media_sim_rig_t *dl_setup_track(uint16_t port, uint64_t leg_ms,
                                       const qlinq_repair_policy_t *pol,
                                       moq_track_type_t type, uint8_t flags,
                                       const char *name,
                                       moq_track_id_t *out_trk) {
  return dl_setup_track_ex(port, leg_ms * MEDIA_MS, leg_ms * MEDIA_MS, 0, pol,
                           type, flags, name, out_trk);
}

static media_sim_rig_t *dl_setup_ordered_rateless_track(
    uint16_t port, uint64_t leg_ms, const char *name, qlinq_reorder_t *reorder,
    uint64_t *lost_counter, moq_track_id_t *out_trk) {
  media_sim_rig_t *rig =
      media_rig_create_p3(port, leg_ms * MEDIA_MS, leg_ms * MEDIA_MS, 0);
  *out_trk =
      transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, name);
  assert(qlinq_reorder_init(reorder, 64U, 1024U * 1024U, true, false, true,
                            media_on_reorder_emit, rig, lost_counter));
  media_rig_attach_reorder(rig, reorder, *out_trk);
  dl_subscribe(rig, *out_trk);
  return rig;
}

static void dl_destroy_ordered_rig(media_sim_rig_t *rig,
                                   qlinq_reorder_t *reorder,
                                   moq_track_id_t track) {
  media_rig_attach_reorder(rig, NULL, track);
  qlinq_reorder_destroy(reorder);
  media_rig_destroy(rig);
}

static void dl_arm_drop_target(media_sim_rig_t *rig,
                               media_drop_target_filter_t *dctx, bool match_grp,
                               uint64_t gid, uint64_t oid, unsigned max_drops) {
  *dctx = (media_drop_target_filter_t){.active = true,
                                       .match_group = match_grp,
                                       .target_gid = gid,
                                       .target_oid = oid,
                                       .max_drops = max_drops};
  rig->filter_ctx = dctx;
  rig->filter = media_filter_drop_target;
}

static void dl_arm_drop_sym0(media_sim_rig_t *rig, media_drop_sym_filter_t *ctx,
                             bool drop_sym0, bool drop_parity) {
  *ctx = (media_drop_sym_filter_t){.drop_sym = drop_sym0,
                                   .drop_once = drop_sym0,
                                   .drop_parity = drop_parity};
  rig->filter_ctx = ctx;
  rig->filter = media_filter_drop_sym;
}

static void dl_pub_buf(transport_t *tx, moq_track_id_t track, uint64_t gid,
                       const uint8_t *data, size_t len,
                       qlinq_deadline_mode_t mode, uint64_t budget_us) {
  assert(media_pub_ex_deadline(tx, track, gid, 0U, data, len, mode,
                               budget_us) == QLINQ_SEND_BUFFERED);
}

static void dl_pub_sent(transport_t *tx, moq_track_id_t track, uint64_t gid,
                        uint64_t oid, const uint8_t *data, size_t len,
                        qlinq_deadline_mode_t mode, uint64_t budget_us) {
  assert(media_pub_ex_deadline(tx, track, gid, oid, data, len, mode,
                               budget_us) == QLINQ_SEND_SENT);
}

static void dl_send_rx_nack(media_sim_rig_t *rig, moq_track_id_t track,
                            uint64_t gid, uint64_t oid, const uint16_t *missing,
                            size_t count, bool full_object) {
  uint64_t alias = 0;
  assert(transport_subscriptions_find_id(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);
  assert(transport_recovery_send_nack(rig->ep[1].conn, alias, gid, oid, missing,
                                      count, full_object));
}

static uint64_t dl_ep_expired_count(const fixture_endpoint_t *ep) {
  transport_stats_t st;
  assert(transport_get_stats(ep->transport, &st));
  return st.ep.records_expired_at_playout;
}

static uint64_t dl_rx_expired_count(const media_sim_rig_t *rig) {
  return dl_ep_expired_count(&rig->ep[1]);
}

static uint64_t dl_tx_wire_expired_count(transport_t *tx) {
  transport_stats_t st;
  assert(transport_get_stats(tx, &st));
  return st.ep.publish_expired_before_wire;
}

static void dl_assert_clean_link(const media_sim_rig_t *rig,
                                 transport_stats_t *out_tx,
                                 transport_stats_t *out_rx) {
  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(rig->ep[0].transport, &tx_st));
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(tx_st.ep.protocol_errors == 0U && rx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  if (out_tx)
    *out_tx = tx_st;
  if (out_rx)
    *out_rx = rx_st;
}

static void dl_wait_deliveries(media_sim_rig_t *rig, size_t target,
                               unsigned max_steps, unsigned step_ms) {
  for (unsigned s = 0; s < max_steps && rig->delivered_count < target; s++)
    media_rig_step_ms(rig, step_ms);
}

static void dl_flush_grouped_retry(media_sim_rig_t *rig) {
  if (!transport_publish_flush_grouped(rig->ep[0].transport)) {
    media_rig_step_ms(rig, 1);
    assert(transport_publish_flush_grouped(rig->ep[0].transport));
  }
}

static void dl_advance_time_pair(media_sim_rig_t *rig, uint64_t delta_ns) {
  rig->net.now_ns += delta_ns;
  assert(transport_drive_time(rig->ep[0].transport,
                              media_rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rig->ep[1].transport,
                              media_rig_node_time_ns(rig, 1)));
}

static void dl_publish_tagged_burst(media_sim_rig_t *rig, moq_track_id_t trk,
                                    size_t rec_len, uint32_t seed,
                                    unsigned count, bool per_group,
                                    uint64_t budget_us, bool flush_grouped,
                                    unsigned step_ms) {
  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[128];
  assert(rec_len <= sizeof(msg));
  media_fill_pattern(msg, rec_len, seed);
  for (unsigned i = 0; i < count; i++) {
    assert(transport_publish_recovery_ready(tx, &trk));
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub_deadline(tx, trk, per_group ? i : 0U, 0U, msg, rec_len,
                       QLINQ_DEADLINE_FINITE, budget_us);
    if (flush_grouped)
      dl_flush_grouped_retry(rig);
    else
      assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, step_ms);
  }
}

static void
dl_saturate_128_windows_missing_oid0(media_sim_rig_t *rig, moq_track_id_t track,
                                     media_drop_target_filter_t *dctx,
                                     uint8_t fill_tag, unsigned step_each_ms,
                                     unsigned settle_ms, bool clear_after) {
  dl_arm_drop_target(rig, dctx, true, 0U, 0U, 0U);
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x7c00U);
  msg[0] = fill_tag;
  for (unsigned i = 0; i < 128U; i++) {
    media_pub_deadline(rig->ep[0].transport, track, 0U, 0U, msg, sizeof(msg),
                       QLINQ_DEADLINE_NONE, 0U);
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms(rig, step_each_ms);
  }
  media_rig_step_ms(rig, settle_ms);
  assert(rig->delivered_count == 127U);
  if (clear_after)
    media_rig_clear_deliveries(rig);
}

static media_sim_rig_t *dl_setup_saturated_expired_buf_rig(
    uint16_t port, const char *name, bool clear_sat,
    media_drop_target_filter_t *dctx, moq_track_id_t *out_trk,
    uint64_t *out_wire_exp_before) {
  media_sim_rig_t *rig =
      dl_setup_track(port, 3U, NULL, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, name, out_trk);
  dl_saturate_128_windows_missing_oid0(rig, *out_trk, dctx, 0xddU, 2U, 20U,
                                       clear_sat);
  if (out_wire_exp_before)
    *out_wire_exp_before = dl_tx_wire_expired_count(rig->ep[0].transport);
  uint8_t rec[88] = {0xfeU};
  dl_pub_buf(rig->ep[0].transport, *out_trk, 0U, rec, sizeof(rec),
             QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(2));
  dl_advance_time_pair(rig, 5ULL * MEDIA_MS);
  return rig;
}

static void dl_drain_oid0_and_finish(media_sim_rig_t *rig, moq_track_id_t track,
                                     media_drop_target_filter_t *dctx,
                                     size_t target, unsigned post_ms) {
  transport_t *tx = rig->ep[0].transport;
  dctx->active = false;
  dl_wait_deliveries(rig, target, 300U, 4U);
  assert(rig->delivered_count == target);
  media_rig_step_ms(rig, post_ms);
  assert(transport_publish_flush(tx));
  assert(transport_finish_track(tx, track));
  media_rig_step_ms(rig, 30);
  dl_assert_clean_link(rig, NULL, NULL);
}

static void dl_run_70_record_blackout_case(
    uint16_t port, const char *name, bool saturate_128,
    qlinq_deadline_mode_t mode, uint64_t budget_us, bool flush_grouped,
    bool flush_end, unsigned step_each_ms, bool verify_tags) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(port, 15U, &DL_POL_REACTIVE_AGE20, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, name, &track);
  media_drop_target_filter_t dctx;
  if (saturate_128)
    dl_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xffU, 1U, 40U,
                                         true);
  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x7600U);

  uint64_t outage_end_ns = rig->net.now_ns + 240ULL * MEDIA_MS;
  rig->nodes[0].drop_until_ns = outage_end_ns;
  rig->nodes[1].drop_until_ns = outage_end_ns;
  for (unsigned i = 0; i < 70U; i++) {
    msg[0] = (uint8_t)i;
    qlinq_send_result_t sr = media_pub_ex_deadline(
        tx, track, 0U, 0U, msg, sizeof(msg), mode, budget_us);
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    if (flush_grouped)
      assert(transport_publish_flush_grouped(tx));
    media_rig_step_ms(rig, step_each_ms);
  }
  if (flush_end)
    assert(transport_publish_flush(tx));
  while (rig->net.now_ns < outage_end_ns)
    media_rig_step_ms(rig, 5);

  dl_wait_deliveries(rig, 70U, 1200U, 5U);

  transport_stats_t rx_st;
  dl_assert_clean_link(rig, NULL, &rx_st);
  assert(rig->lost_events == 0U && rx_st.ep.fec_objects_lost == 0U);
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
  media_rig_destroy(rig);
}

typedef struct {
  uint16_t port;
  uint64_t leg_ns, extra_fwd_queue_ns, step_ns;
  double mock_owd_ms;
  const char *track_name;
  uint32_t pattern_id, min_rel_owd_us;
  unsigned warm_ms, pkt_count, steps_per_pkt, clear_thresh;
  int64_t skew_per_pkt_ns, skew_per_step_ns;
  uint64_t probe_oid, exp_budget_ms, ok_budget_ms;
  bool check_initial_spike, oscillate_rev_delay;
} dl_cons_owd_case_t;

static const dl_cons_owd_case_t DL_CONS_OWD_CASES[4] = {
    {19821, 2500ULL * MEDIA_US, 20ULL * MEDIA_MS, 5ULL * MEDIA_MS, 2.5,
     "dl-repro17-sustained-owd", 0x7a00U, 18500U, 10U, 260U, 10U, 64U, 0, 0,
     500U, 20U, 40U, true, false},
    {19857, 5ULL * MEDIA_MS, 20ULL * MEDIA_MS, 10ULL * MEDIA_MS, 5.0,
     "dl-repro23-slow-drift-owd", 0x8400U, 18000U, 15U, 1800U, 10U, 128U,
     -10000LL, 0, 3000U, 20U, 45U, false, false},
    {19889, 5ULL * MEDIA_MS, 20ULL * MEDIA_MS, 10ULL * MEDIA_MS, 5.0,
     "dl-repro30-sparse-12s-owd", 0x8b01U, 0U, 15U, 15U, 1200U, 0U, 0, -1000LL,
     100U, 20U, 45U, false, false},
    {19893, 2500ULL * MEDIA_US, 22500ULL * MEDIA_US, 10ULL * MEDIA_MS, 2.5,
     "dl-repro30-var-rev-owd", 0x8b02U, 20500U, 15U, 1800U, 10U, 128U, -10000LL,
     0, 3000U, 23U, 45U, false, true},
};

static void dl_run_conservative_owd_case(const dl_cons_owd_case_t *c) {
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track_ex(
      c->port, c->leg_ns, c->leg_ns, 0, &DL_POL_CONS_ZERO_CONF, MOQ_TRACK_AUDIO,
      0, c->track_name, &track);
  transport_t *tx = rig->ep[0].transport;
  assert(transport_mock_path_state(tx, 0, 2000, c->mock_owd_ms, 0));

  uint8_t msg[160];
  media_fill_pattern(msg, sizeof(msg), c->pattern_id);
  media_warm_owd(rig, track, msg, sizeof(msg), c->warm_ms, false);

  uint64_t base_oid = 1U;
  if (c->check_initial_spike) {
    assert(rig->ep[1].conn->rx_telemetry[0].latest_rel_owd_us < 1000U);
    rig->extra_fwd_queue_ns = c->extra_fwd_queue_ns;
    media_pub_deadline(tx, track, 0U, 1U, msg, sizeof(msg), QLINQ_DEADLINE_NONE,
                       0);
    media_rig_step_ms(rig, 30);
    assert(rig->ep[1].conn->rx_telemetry[0].latest_rel_owd_us >= 18500U &&
           rig->ep[1].conn->rx_telemetry[0].latest_rel_owd_us <= 21500U);
    media_rig_clear_deliveries(rig);
    base_oid = 2U;
  } else {
    rig->extra_fwd_queue_ns = c->extra_fwd_queue_ns;
  }

  static const uint64_t rev_extra_ms[8] = {15, 11, 7, 3, 0, 12, 6, 1};
  for (unsigned pkt = 0; pkt < c->pkt_count; pkt++) {
    if (c->oscillate_rev_delay)
      rig->rev_delay_ns = c->leg_ns + rev_extra_ms[(pkt / 25U) % 8U] * MEDIA_MS;
    rig->rx_clock_skew_ns += c->skew_per_pkt_ns;
    media_pub_deadline(tx, track, 0U, base_oid + pkt, msg, sizeof(msg),
                       QLINQ_DEADLINE_NONE, 0);
    for (unsigned s = 0; s < c->steps_per_pkt; s++) {
      rig->rx_clock_skew_ns += c->skew_per_step_ns;
      media_rig_advance_ns(rig, c->step_ns);
    }
    if (c->clear_thresh != 0U && rig->delivered_count >= c->clear_thresh)
      media_rig_clear_deliveries(rig);
  }
  if (c->oscillate_rev_delay)
    rig->rev_delay_ns = c->leg_ns;
  media_rig_clear_deliveries(rig);
  if (c->min_rel_owd_us != 0U)
    assert(rig->ep[1].conn->rx_telemetry[0].latest_rel_owd_us >=
           c->min_rel_owd_us);

  uint64_t exp_b = dl_rx_expired_count(rig);
  media_pub_deadline(tx, track, 0U, c->probe_oid, msg, sizeof(msg),
                     QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(c->exp_budget_ms));
  media_rig_step_ms(rig, 35);
  assert(dl_rx_expired_count(rig) == exp_b + 1U && rig->delivered_count == 0U);

  media_pub_deadline(tx, track, 0U, c->probe_oid + 1U, msg, sizeof(msg),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(c->ok_budget_ms));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U &&
         rig->delivered_oids[0] == c->probe_oid + 1U);

  media_rig_destroy(rig);
}

static void dl_run_partial_video_expiry_case(uint16_t port, const char *name,
                                             bool full_queue_on_retry) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(port, 5U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, name, &track);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  tx->subblock_max_source_symbols = 10U;

  uint8_t filler[32] = {0x7f};
  size_t lim = quicly_get_datagram_payload_limit(conn->quic, 0);
  size_t max_q = quicly_get_max_datagram_frames_path(conn->quic, 0);
  assert(lim >= sizeof(filler) && max_q >= 64U);
  size_t prefill = full_queue_on_retry ? 50U : (max_q - 13U);
  for (size_t i = 0; i < prefill; i++) {
    assert(transport_queue_datagram_on_quic_path(
        conn, 0, lim, ptls_iovec_init(filler, sizeof(filler))));
  }

  uint8_t *frame0 = malloc(60000U);
  assert(frame0 != NULL);
  media_fill_pattern(frame0, 60000U, full_queue_on_retry ? 0x7200U : 851U);
  moq_object_t obj0 =
      media_make_obj_deadline(track, 0, 0, frame0, 60000U,
                              QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(25));
  obj0.is_keyframe = true;
  assert(transport_publish_ex(tx, &obj0) == QLINQ_SEND_WOULD_BLOCK);
  assert(tx->fec_tracks[0].subblock_resume.active);

  if (full_queue_on_retry) {
    media_rig_step_ms(rig, 2);
    assert(tx->fec_tracks[0].subblock_resume.active);
    while (quicly_get_num_datagram_frames_path(conn->quic, 0) < max_q) {
      assert(transport_queue_datagram_on_quic_path(
          conn, 0, lim, ptls_iovec_init(filler, sizeof(filler))));
    }
    assert(transport_connection_datagram_symbol_size(conn) == 0U);
    rig->net.now_ns += 30ULL * MEDIA_MS;
    assert(transport_drive_time(tx, media_rig_node_time_ns(rig, 0)));

    uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);
    assert(transport_publish_ex(tx, &obj0) == QLINQ_SEND_PARTIAL);
    assert(!tx->fec_tracks[0].subblock_resume.active);
    assert(dl_tx_wire_expired_count(rig->ep[0].transport) == exp_b + 1U);
  } else {
    assert(tx->fec_tracks[0].subblock_resume.next_subblock == 1U &&
           tx->fec_tracks[0].subblock_resume.subblock_count == 5U);
    media_rig_step_ms(rig, 35);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0U);
    assert(transport_publish_ex(tx, &obj0) == QLINQ_SEND_PARTIAL);
    assert(!tx->fec_tracks[0].subblock_resume.active);

    uint8_t *frame1 = malloc(60000U);
    assert(frame1 != NULL);
    media_fill_pattern(frame1, 60000U, 852U);
    moq_object_t obj1 =
        media_make_obj_deadline(track, 0, 1, frame1, 60000U,
                                QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(100));
    obj1.is_keyframe = true;
    assert(transport_publish_ex(tx, &obj1) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 25);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 1U);
    media_assert_delivered(rig, 0, frame1, 60000U);
    free(frame1);
  }

  free(frame0);
  media_rig_destroy(rig);
}

#if QUICLY_HAVE_FLEXICAST
static media_sim_rig_t *dl_setup_fc1_track(uint16_t port, uint64_t rate_bps,
                                           double loss, moq_track_type_t type,
                                           uint8_t flags, const char *name,
                                           moq_track_id_t *out_trk) {
  media_sim_rig_t *rig = media_rig_create_fc1(port, 8ULL * MEDIA_MS, rate_bps);
  *out_trk = transport_test_track(type, flags, name);
  media_rig_subscribe_fc1(rig, *out_trk);
  assert(transport_mock_path_state(rig->ep[0].transport, 0, 2000, 8.0, loss));
  return rig;
}

static media_fc3_rig_t *dl_setup_fc3_video(uint16_t port, const char *name,
                                           moq_track_id_t *out_trk) {
  return media_fc3_setup_track(port, 8ULL * MEDIA_MS, false, 0, false,
                               MOQ_TRACK_VIDEO, 0, name, out_trk);
}

static void dl_run_fc_blocked_b_case(bool unlim_first) {
  moq_track_id_t track;
  media_fc3_rig_t *rig = dl_setup_fc3_video(
      unlim_first ? 19897U : 19817U,
      unlim_first ? "dl-repro31-fc-unlim-survives" : "dl-repro16-fc-resume",
      &track);
  transport_t *tx = rig->ep[0].transport;
  uint8_t msg_a[600], msg_b[600];
  media_fill_pattern(msg_a, sizeof(msg_a), unlim_first ? 0x8c01U : 0x7901U);
  media_fill_pattern(msg_b, sizeof(msg_b), unlim_first ? 0x8c02U : 0x7902U);
  if (unlim_first) {
    msg_a[0] = 0xa0U;
    msg_b[0] = 0xb1U;
  }

  uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);
  rig->block_member_b = true;
  if (unlim_first) {
    media_pub_deadline(tx, track, 0U, 0U, msg_a, sizeof(msg_a),
                       QLINQ_DEADLINE_NONE, 0);
    sim_advance_ms(&rig->net, 1U);
    media_pub_deadline(tx, track, 0U, 1U, msg_b, sizeof(msg_b),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(22));
    sim_advance_ms(&rig->net, 9U);
    assert(rig->delivered_a == 2U && rig->a_oids[0] == 0U &&
           rig->a_oids[1] == 1U && rig->delivered_b == 0U);
  } else {
    media_pub_deadline(tx, track, 0U, 0U, msg_a, sizeof(msg_a),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(22));
    sim_advance_ms(&rig->net, 10U);
    assert(rig->delivered_a == 1U && rig->a_oids[0] == 0U &&
           rig->delivered_b == 0U);
  }

  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, unlim_first ? 20U : 25U);

  if (unlim_first) {
    assert(rig->delivered_a == 2U && rig->delivered_b == 1U);
    assert(rig->b_oids[0] == 0U && rig->b_tags[0] == 0xa0U);
  } else {
    assert(dl_tx_wire_expired_count(rig->ep[0].transport) >= exp_b + 1U &&
           rig->delivered_a == 1U && rig->delivered_b == 0U);
    media_pub_deadline(tx, track, 0U, 1U, msg_b, sizeof(msg_b),
                       QLINQ_DEADLINE_NONE, 0);
    sim_advance_ms(&rig->net, 25U);
    assert(rig->delivered_a == 2U && rig->a_oids[1] == 1U &&
           rig->delivered_b == 1U && rig->b_oids[0] == 1U);
  }
  media_fc3_destroy(rig);
}

static void dl_run_fc_blocked_a_case(bool multi_pub) {
  moq_track_id_t track;
  media_fc3_rig_t *rig = dl_setup_fc3_video(
      multi_pub ? 19885U : 19861U,
      multi_pub ? "dl-repro29-fc-head-hol" : "dl-repro24-fc-order", &track);
  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[600];
  media_fill_pattern(msg, sizeof(msg), multi_pub ? 0x8a01U : 0x8501U);

  rig->block_member_a = true;
  media_pub_deadline(tx, track, 0U, 0U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(22));
  if (multi_pub) {
    sim_advance_ms(&rig->net, 1U);
    media_pub_deadline(tx, track, 0U, 1U, msg, sizeof(msg),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(22));
    media_pub_deadline(tx, track, 0U, 2U, msg, sizeof(msg),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(120));
    sim_advance_ms(&rig->net, 9U);
    assert(rig->delivered_b == 3U && rig->delivered_a == 0U);
    assert(rig->b_oids[0] == 0U && rig->b_oids[1] == 1U &&
           rig->b_oids[2] == 2U);
  } else {
    sim_advance_ms(&rig->net, 10U);
    assert(rig->delivered_b == 1U && rig->b_oids[0] == 0U &&
           rig->delivered_a == 0U);
  }

  sim_advance_ms(&rig->net, 30U);
  rig->block_member_a = false;
  sim_advance_ms(&rig->net, multi_pub ? 25U : 15U);

  if (multi_pub) {
    assert(rig->delivered_a == 1U && rig->a_oids[0] == 2U &&
           rig->delivered_b == 3U);
  } else {
    assert(rig->delivered_a == 0U && rig->delivered_b == 1U);
    rig->block_member_b = true;
    media_pub_deadline(tx, track, 0U, 1U, msg, sizeof(msg),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(22));
    sim_advance_ms(&rig->net, 10U);
    assert(rig->delivered_a == 1U && rig->a_oids[0] == 1U &&
           rig->delivered_b == 1U);
  }
  media_fc3_destroy(rig);
}

static void dl_run_fc_mixed_row_case(bool native_mcast) {
  moq_track_id_t track;
  media_fc3_rig_t *rig = media_fc3_setup_track(
      native_mcast ? 19901U : 19881U, (native_mcast ? 13ULL : 8ULL) * MEDIA_MS,
      native_mcast, native_mcast ? 19902U : 0U, true, MOQ_TRACK_DATA,
      MOQ_TRACK_FLAG_FEC_ENABLED,
      native_mcast ? "dl-repro32-native-mcast-retry"
                   : "dl-repro28-fc-mixed-row",
      &track);
  transport_t *tx = rig->ep[0].transport;
  if (native_mcast) {
    assert(tx->flexicast_native_source);
    rig->block_multicast = true;
  } else {
    rig->block_member_b = true;
  }

  uint8_t rec22[80], rec_unlim[80];
  media_fill_pattern(rec22, sizeof(rec22), native_mcast ? 0x8d01U : 0x8901U);
  media_fill_pattern(rec_unlim, sizeof(rec_unlim),
                     native_mcast ? 0x8d02U : 0x8902U);
  rec22[0] = 0x22U;
  rec_unlim[0] = 0xeeU;

  dl_pub_buf(tx, track, 0U, rec22, sizeof(rec22), QLINQ_DEADLINE_FINITE,
             QLINQ_DEADLINE_MS(22));
  dl_pub_buf(tx, track, 0U, rec_unlim, sizeof(rec_unlim), QLINQ_DEADLINE_NONE,
             0U);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));

  if (native_mcast) {
    sim_advance_ms(&rig->net, 25U);
    assert(rig->delivered_a == 0U && rig->delivered_b == 0U);
    rig->block_multicast = false;
    sim_advance_ms(&rig->net, 25U);

    transport_stats_t srv_st = {0};
    assert(transport_get_stats(tx, &srv_st));
    assert(srv_st.ep.group_native_packets_sent >= 1U &&
           srv_st.ep.group_fallbacks == 0U);
  } else {
    sim_advance_ms(&rig->net, 10U);
    assert(rig->delivered_a == 2U && rig->a_tags[0] == 0x22U &&
           rig->a_tags[1] == 0xeeU && rig->delivered_b == 0U);
    sim_advance_ms(&rig->net, 60U);
    rig->block_member_b = false;
    sim_advance_ms(&rig->net, 25U);
  }

  assert(dl_ep_expired_count(&rig->ep[1]) == (native_mcast ? 1U : 0U));
  assert(rig->delivered_a == (native_mcast ? 1U : 2U));
  if (native_mcast)
    assert(rig->a_tags[0] == 0xeeU);
  assert(dl_ep_expired_count(&rig->ep[2]) == 1U && rig->delivered_b == 1U);
  assert(rig->b_tags[0] == 0xeeU);

  media_fc3_destroy(rig);
}
#endif

/* 1. playable arrival when 0 < B_rx_remaining < OWD_fwd, Gate 1 head-drop,
 * Gate 3 playout drop under forward queue spike, and NONE override */
static void test_playable_below_owd_and_gates1_3(void) {
  moq_track_id_t track;
  qlinq_repair_policy_t pol20 = dl_pol_age(20U);
  media_sim_rig_t *rig =
      dl_setup_track_ex(19701, 15ULL * MEDIA_MS, 15ULL * MEDIA_MS,
                        3700LL * (int64_t)MEDIA_MS, &pol20, MOQ_TRACK_VIDEO,
                        MOQ_TRACK_FLAG_FEC_ENABLED, "dl-gate1-3", &track);

  uint8_t warm[256], playable[400], tight[400], late[400], unlim[400];
  media_fill_pattern(warm, sizeof(warm), 1U);
  media_fill_pattern(playable, sizeof(playable), 2U);
  media_fill_pattern(tight, sizeof(tight), 3U);
  media_fill_pattern(late, sizeof(late), 4U);
  media_fill_pattern(unlim, sizeof(unlim), 5U);
  media_warm_owd(rig, track, warm, sizeof(warm), 25U, false);

  media_pub_deadline(rig->ep[0].transport, track, 0, 1, playable,
                     sizeof(playable), QLINQ_DEADLINE_INHERIT, 0);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, playable, sizeof(playable));
  media_rig_clear_deliveries(rig);

  transport_stats_t tx_before, tx_after;
  assert(transport_get_stats(rig->ep[0].transport, &tx_before));
  assert(media_pub_ex_deadline(rig->ep[0].transport, track, 0, 2, tight,
                               sizeof(tight), QLINQ_DEADLINE_FINITE,
                               QLINQ_DEADLINE_MS(12)) ==
         QLINQ_SEND_WOULD_BLOCK);
  assert(transport_get_stats(rig->ep[0].transport, &tx_after));
  assert(tx_after.ep.publish_expired_before_wire >
         tx_before.ep.publish_expired_before_wire);
  assert(tx_after.ep.proactive_source_symbols_sent ==
         tx_before.ep.proactive_source_symbols_sent);

  rig->extra_fwd_queue_ns = 9ULL * MEDIA_MS;
  media_pub_deadline(rig->ep[0].transport, track, 0, 3, late, sizeof(late),
                     QLINQ_DEADLINE_INHERIT, 0);
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 0U && dl_rx_expired_count(rig) >= 1U);

  rig->extra_fwd_queue_ns = 30ULL * MEDIA_MS;
  media_pub_deadline(rig->ep[0].transport, track, 0, 4, unlim, sizeof(unlim),
                     QLINQ_DEADLINE_NONE, 0);
  media_rig_step_ms(rig, 60);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, unlim, sizeof(unlim));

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

  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track_ex(
      19705, 25ULL * MEDIA_MS, 5ULL * MEDIA_MS, -850LL * (int64_t)MEDIA_MS,
      NULL, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "dl-asym", &track);

  uint8_t payload[300];
  media_fill_pattern(payload, sizeof(payload), 10U);
  media_warm_owd(rig, track, payload, sizeof(payload), 35U, false);

  media_pub_deadline(rig->ep[0].transport, track, 0, 1, payload,
                     sizeof(payload), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(24));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);
  media_rig_clear_deliveries(rig);

  qlinq_repair_policy_t cons_pol = {.present = QLINQ_REPAIR_OWD_MODE,
                                    .owd_deduction_mode =
                                        QLINQ_OWD_DEDUCT_CONSERVATIVE};
  assert(transport_set_repair_policy(rig->ep[1].transport, &cons_pol));
  uint64_t exp_b = dl_rx_expired_count(rig);
  media_pub_deadline(rig->ep[0].transport, track, 0, 2, payload,
                     sizeof(payload), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(28));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 0U && dl_rx_expired_count(rig) == exp_b + 1U);

  media_pub_deadline(rig->ep[0].transport, track, 0, 3, payload,
                     sizeof(payload), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(36));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);

  media_rig_destroy(rig);
}

/* 3. mixed-deadline MULTI_RECORD coalescing & OPEN_BLOCK deadline extension */
static void dl_pub_mixed_trio(transport_t *tx, moq_track_id_t track,
                              const uint8_t *r_tight, size_t tight_len,
                              const uint8_t *r_loose, size_t loose_len,
                              const uint8_t *r_unlim, size_t unlim_len) {
  dl_pub_buf(tx, track, 0, r_tight, tight_len, QLINQ_DEADLINE_FINITE,
             QLINQ_DEADLINE_MS(26));
  dl_pub_buf(tx, track, 0, r_loose, loose_len, QLINQ_DEADLINE_FINITE,
             QLINQ_DEADLINE_MS(95));
  dl_pub_buf(tx, track, 0, r_unlim, unlim_len, QLINQ_DEADLINE_NONE, 0);
}

static void test_mixed_deadline_coalescing(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19709, 20U, NULL, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-coalesce", &track);
  transport_t *tx = rig->ep[0].transport;
  qlinq_repair_policy_t min1_pol = {.present = QLINQ_REPAIR_MIN_INITIAL,
                                    .min_initial_parity_symbols = 1};
  assert(transport_set_repair_policy(tx, &min1_pol));

  uint8_t r_tight[48], r_loose[56], r_unlim[64], r_second_row[600];
  media_fill_pattern(r_tight, sizeof(r_tight), 301U);
  media_fill_pattern(r_loose, sizeof(r_loose), 302U);
  media_fill_pattern(r_unlim, sizeof(r_unlim), 303U);
  media_fill_pattern(r_second_row, sizeof(r_second_row), 304U);

  media_drop_sym_filter_t fctx;
  dl_arm_drop_sym0(rig, &fctx, false, false);
  media_warm_owd(rig, track, r_unlim, sizeof(r_unlim), 30U, true);
  rig->extra_fwd_queue_ns = 12ULL * MEDIA_MS;

  dl_pub_mixed_trio(tx, track, r_tight, sizeof(r_tight), r_loose,
                    sizeof(r_loose), r_unlim, sizeof(r_unlim));
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 45);

  assert(fctx.seen_sym0_budget == QLINQ_WIRE_BUDGET_EXPLICIT_NONE);
  assert(dl_rx_expired_count(rig) == 1U && rig->expired_events == 1U &&
         rig->delivered_count == 2U);
  media_assert_delivered(rig, 0, r_loose, sizeof(r_loose));
  media_assert_delivered(rig, 1, r_unlim, sizeof(r_unlim));
  media_rig_clear_deliveries(rig);

  dl_arm_drop_sym0(rig, &fctx, true, false);
  dl_pub_mixed_trio(tx, track, r_tight, sizeof(r_tight), r_loose,
                    sizeof(r_loose), r_unlim, sizeof(r_unlim));
  media_rig_advance_ns(rig, MEDIA_MS);
  qlinq_send_result_t sr4 =
      media_pub_ex_deadline(tx, track, 0, 0, r_second_row, sizeof(r_second_row),
                            QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(95));
  assert(sr4 == QLINQ_SEND_BUFFERED || sr4 == QLINQ_SEND_SENT);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 45);

  transport_stats_t rx_st;
  assert(fctx.dropped && transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.fec_objects_recovered >= 1U);
  assert(rx_st.ep.records_expired_at_playout == 2U &&
         rig->expired_events == 2U && rig->delivered_count == 3U);
  for (size_t i = 0; i < rig->delivered_count; i++)
    assert(rig->delivered_sizes[i] != sizeof(r_tight));
  media_rig_clear_deliveries(rig);

  rig->filter = NULL;
  rig->extra_fwd_queue_ns = 0;
  dl_pub_buf(tx, track, 0, r_second_row, sizeof(r_second_row),
             QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(60));
  media_rig_advance_ns(rig, MEDIA_MS);
  dl_pub_buf(tx, track, 0, r_unlim, sizeof(r_unlim), QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 30);
  assert(rig->delivered_count == 2U);

  media_rig_destroy(rig);
}

/* 4. Gate 4 futile NACK suppression vs fast gap-triggered NACK recovery */
static void test_gate4_nack_suppression_and_fast_gap(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19713, 15U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-gate4", &track);

  uint8_t big_frame[3000];
  media_fill_pattern(big_frame, sizeof(big_frame), 401U);

  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.0f));
  media_drop_sym_filter_t fctx;
  dl_arm_drop_sym0(rig, &fctx, true, true);

  media_pub_deadline(rig->ep[0].transport, track, 1, 0, big_frame,
                     sizeof(big_frame), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(34));
  media_rig_step_ms(rig, 60);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped && rx_st.ep.repair_requests_sent == 0U);
  assert(rx_st.ep.nacks_suppressed_by_deadline >= 1U &&
         rig->delivered_count == 0U);

  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.12f));
  transport_stats_t tx_before, tx_after;
  assert(transport_get_stats(rig->ep[0].transport, &tx_before));
  dl_arm_drop_sym0(rig, &fctx, true, false);
  uint64_t pub_at_ns = rig->net.now_ns;

  media_pub_deadline(rig->ep[0].transport, track, 1, 1, big_frame,
                     sizeof(big_frame), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(90));
  assert(transport_get_stats(rig->ep[0].transport, &tx_after));
  assert(tx_after.ep.proactive_parity_symbols_sent ==
         tx_before.ep.proactive_parity_symbols_sent);

  media_rig_step_ms(rig, 21);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.repair_requests_sent >= 1U);

  media_rig_step_ms(rig, 45);
  assert(rig->delivered_count == 1U);
  assert((rig->delivered_at_ns[0] - pub_at_ns) / MEDIA_MS < 60ULL);
  media_assert_delivered(rig, 0, big_frame, sizeof(big_frame));

  media_rig_destroy(rig);
}

/* 5. loose-deadline fixedrate keeps proactive parity; tight rateless adds it */
static void test_regime_switch_fixedrate_and_tight_rateless(void) {
  moq_track_id_t trks[2];
  media_sim_rig_t *rig =
      dl_setup_track(19717, 15U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-fixed-loose", &trks[0]);
  trks[1] = transport_test_track(MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS,
                                 "dl-rl-tight");
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.15f));

  uint8_t frame[3000];
  media_fill_pattern(frame, sizeof(frame), 501U);
  media_drop_sym_filter_t fctx;
  transport_stats_t tx_b, tx_a, rx_st;

  for (unsigned rl = 0; rl < 2U; rl++) {
    if (rl)
      dl_subscribe(rig, trks[1]);
    dl_arm_drop_sym0(rig, &fctx, true, false);
    assert(transport_get_stats(rig->ep[0].transport, &tx_b));
    media_pub_deadline(rig->ep[0].transport, trks[rl], 0, 0, frame,
                       sizeof(frame), QLINQ_DEADLINE_FINITE,
                       QLINQ_DEADLINE_MS(rl ? 28 : 250));
    assert(transport_get_stats(rig->ep[0].transport, &tx_a));
    assert(tx_a.ep.proactive_parity_symbols_sent >
           tx_b.ep.proactive_parity_symbols_sent);
    media_rig_step_ms(rig, rl ? 25U : 30U);
    assert(fctx.dropped && rig->delivered_count == 1U);
    if (!rl) {
      assert(transport_get_stats(rig->ep[1].transport, &rx_st));
      assert(rx_st.ep.repair_requests_sent == 0U &&
             rx_st.ep.fec_objects_recovered >= 1U);
      media_rig_clear_deliveries(rig);
    } else {
      media_assert_delivered(rig, 0, frame, sizeof(frame));
    }
  }
  media_rig_destroy(rig);
}

/* 6. bulk loose-deadline rateless load (> 128 checkpoint windows) + Gate 5 */
typedef struct {
  unsigned drop_mod, seen;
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
  moq_track_id_t track;
  qlinq_repair_policy_t pol80 = dl_pol_age(80U);
  media_sim_rig_t *rig =
      dl_setup_track(19721, 5U, &pol80, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-bulk-rl", &track);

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
          media_pub_ex_deadline(rig->ep[0].transport, track, 0, published, pkt,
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
  assert(transport_effective_repair_limit(rig->ep[1].transport, rig->ep[1].conn,
                                          QLINQ_LIMITER_PEER_REPAIR) > 64U);
  assert(rx_st.ep.repair_requests_sent > 50U && rig->delivered_count > 4200U);

  media_drop_sym_filter_t drop_g5;
  dl_arm_drop_sym0(rig, &drop_g5, true, false);
  media_fill_pattern(pkt, sizeof(pkt), 9999U);
  uint64_t g5_oid = transport_fec_track_active_group_const(
                        &rig->ep[0].transport->fec_tracks[0])
                        ->next_object_id;
  media_pub_deadline(rig->ep[0].transport, track, 0, g5_oid, pkt, sizeof(pkt),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(10));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 2);
  dl_send_rx_nack(rig, track, 0, g5_oid, NULL, 0, true);
  media_rig_step_ms(rig, 8);
  assert(transport_get_stats(rig->ep[0].transport, &tx_st));
  assert(tx_st.ep.repairs_suppressed_by_deadline >= 1U);

  media_rig_destroy(rig);
}

/* 7. DMTP staging dequeue Gate 1 head-drop, restamp, EDF, & public API */
static void test_dmtp_staging_edf_and_public_api(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19725, 4U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-stage-edf", &track);

  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t alias = 0;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &alias) == 0);
  size_t limit = transport_datagram_payload_limit(conn, 0);
  assert(limit > QLINQ_WIRE_FEC_HEADER_SIZE + 64U);

  uint64_t t0_ns = transport_now_ns(tx);
  const uint64_t oids[3] = {100U, 101U, 102U};
  const uint64_t exps[3] = {0U, t0_ns + 6ULL * MEDIA_MS,
                            t0_ns + 40ULL * MEDIA_MS};
  const uint64_t init_budgets[3] = {0U, 6000U, 40000U};
  for (size_t i = 0; i < 3; i++) {
    uint8_t buf[QLINQ_WIRE_FEC_HEADER_SIZE + 24U];
    media_encode_fec_dgram(buf, sizeof(buf), alias, 0U, oids[i], 0U, 1U, false,
                           0U, t0_ns, init_budgets[i]);
    assert(transport_queue_datagram_on_quic_path_deadline(
        conn, 0, limit, ptls_iovec_init(buf, sizeof(buf)), 0,
        QLINQ_SCHEDULER_REASON_INITIAL, NULL,
        (transport_deadline_meta_t){.expires_at_ns = exps[i]}));
  }
  assert(conn->dgram_stage_count == 3U);

  dl_advance_time_pair(rig, 8ULL * MEDIA_MS);
  uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);
  transport_flush_staged_datagrams(tx, conn);
  assert(conn->dgram_stage_count == 2U &&
         dl_tx_wire_expired_count(rig->ep[0].transport) == exp_b + 1U);

  media_rig_step_ms(rig, 15);
  assert(obs.count == 2U && obs.seen_oids[0] == 102U &&
         obs.seen_oids[1] == 100U);
  assert(obs.seen_send_ns[0] >= t0_ns + 8ULL * MEDIA_MS);
  assert(obs.seen_budgets[0] <= 32500U && obs.seen_budgets[0] >= 31000U);
  assert(obs.seen_budgets[1] == QLINQ_WIRE_BUDGET_NONE);
  media_rig_destroy(rig);

  /* public qlinq_stream_send per-record deadline override smoke test */
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx != NULL);
  qlinq_endpoint_config_t scfg =
      qlinq_test_endpoint_config(true, 19729, "dl-secret");
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 19729, "dl-secret");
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
  assert(qlinq_endpoint_get_stats(server, &sstats) &&
         sstats.publish_expired_before_wire >= 1U);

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

/* 8. repro 1: native QUIC queue hold head-drops expired & restamps live */
static void test_repro1_native_quic_queue_restamp_and_drop(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19733, 4U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro1-native", &track);

  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t t0_ns = transport_now_ns(tx);

  uint8_t msg[256];
  media_fill_pattern(msg, sizeof(msg), 801U);

  uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);
  dl_pub_sent(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(30));
  dl_pub_sent(tx, track, 0, 1, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(150));
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) >= 2U);

  dl_advance_time_pair(rig, 100ULL * MEDIA_MS);
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(dl_tx_wire_expired_count(rig->ep[0].transport) == exp_b + 1U);

  media_rig_step_ms(rig, 10);
  assert(obs.count == 1U && obs.seen_oids[0] == 1U);
  assert(obs.seen_send_ns[0] >= t0_ns + 100ULL * MEDIA_MS);
  assert(obs.seen_budgets[0] <= 51000ULL && obs.seen_budgets[0] >= 48000ULL);
  assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 1U);

  media_rig_destroy(rig);
}

/* 9. repro 2: late repair of a mixed row expires 10 ms sibling only */
static void test_repro2_late_repair_of_mixed_row(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19737, 3U, NULL, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-repro2-mixed", &track);

  uint8_t r_10ms[44], r_none[60];
  media_fill_pattern(r_10ms, sizeof(r_10ms), 811U);
  media_fill_pattern(r_none, sizeof(r_none), 812U);
  media_warm_owd(rig, track, r_none, sizeof(r_none), 15U, true);

  media_drop_target_filter_t fctx;
  dl_arm_drop_target(rig, &fctx, false, 0U, 1U, 1U);

  dl_pub_buf(rig->ep[0].transport, track, 0, r_10ms, sizeof(r_10ms),
             QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(10));
  dl_pub_buf(rig->ep[0].transport, track, 0, r_none, sizeof(r_none),
             QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 50);

  assert(fctx.dropped == 1U && dl_rx_expired_count(rig) == 1U &&
         rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, r_none, sizeof(r_none));

  media_rig_destroy(rig);
}

/* 10. repro 3: ordered playout reorder expiry while buffered behind gap */
static void test_repro3_ordered_playout_reorder_expiry(void) {
  qlinq_reorder_t reorder;
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_ordered_rateless_track(
      19741, 4U, "dl-repro3-ordered", &reorder, NULL, &track);

  uint8_t pred[700], succ_10ms[680], tail[120];
  media_fill_pattern(pred, sizeof(pred), 821U);
  media_fill_pattern(succ_10ms, sizeof(succ_10ms), 822U);
  media_fill_pattern(tail, sizeof(tail), 823U);
  media_warm_owd(rig, track, tail, sizeof(tail), 15U, true);

  media_drop_sym_filter_t fctx;
  dl_arm_drop_sym0(rig, &fctx, true, true);

  dl_pub_buf(rig->ep[0].transport, track, 0, pred, sizeof(pred),
             QLINQ_DEADLINE_NONE, 0);
  media_rig_advance_ns(rig, MEDIA_MS);
  dl_pub_buf(rig->ep[0].transport, track, 0, succ_10ms, sizeof(succ_10ms),
             QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(10));
  assert(transport_publish_flush(rig->ep[0].transport));

  media_rig_step_ms(rig, 5);
  assert(qlinq_reorder_pending_records(&reorder) == 1U &&
         rig->delivered_count == 0U);

  fctx.drop_parity = false;
  media_rig_step_ms(rig, 25);

  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(dl_rx_expired_count(rig) == 1U && rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, pred, sizeof(pred));

  rig->filter = NULL;
  media_pub_deadline(rig->ep[0].transport, track, 0, 0, tail, sizeof(tail),
                     QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 15);
  assert(rig->delivered_count == 2U && rig->delivered_sizes[1] == sizeof(tail));

  dl_destroy_ordered_rig(rig, &reorder, track);
}

/* 11. repro 4: recovery when only BLOCK_FRONTIER survives */
static void test_repro4_frontier_only_recovery_override(void) {
  moq_track_id_t tracks[2];
  media_sim_rig_t *rig =
      dl_setup_track(19745, 10U, &DL_POL_REACTIVE_AGE8, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro4-idx", &tracks[0]);
  tracks[1] = transport_test_track(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                                   "dl-repro4-rl");

  uint8_t msg[128];
  media_fill_pattern(msg, sizeof(msg), 841U);
  media_drop_target_filter_t fctx;
  transport_stats_t rx_st = {0};

  for (unsigned rl = 0; rl < 2U; rl++) {
    if (rl)
      dl_subscribe(rig, tracks[1]);
    uint64_t nacks_before = rx_st.ep.repair_requests_sent;
    dl_arm_drop_target(rig, &fctx, false, 0U, 0U, 1U);
    media_pub_deadline(rig->ep[0].transport, tracks[rl], 0, 0, msg, sizeof(msg),
                       QLINQ_DEADLINE_NONE, 0);
    assert(transport_publish_flush(rig->ep[0].transport));
    media_rig_step_ms(rig, rl ? 75U : 50U);

    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    assert(fctx.dropped == 1U && rx_st.ep.repair_requests_sent > nacks_before);
    assert(rig->delivered_count == 1U);
    media_assert_delivered(rig, 0, msg, sizeof(msg));
    media_rig_clear_deliveries(rig);
  }

  media_set_policy_pair(rig, &DL_POL_REACTIVE_UNLIM);
  uint64_t nacks_before = rx_st.ep.repair_requests_sent;
  uint64_t supp_before = rx_st.ep.nacks_suppressed_by_deadline;
  dl_arm_drop_target(rig, &fctx, false, 0U, 1U, 1U);
  media_pub_deadline(rig->ep[0].transport, tracks[0], 0, 0, msg, sizeof(msg),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(18));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 45);

  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped == 1U && rx_st.ep.repair_requests_sent == nacks_before);
  assert(rx_st.ep.nacks_suppressed_by_deadline > supp_before &&
         rig->delivered_count == 0U);

  media_rig_destroy(rig);
}

/* 12. repro 5: partially sent video frame returns PARTIAL on expiry */
static void test_repro5_partially_sent_video_terminal_expiry(void) {
  dl_run_partial_video_expiry_case(19749, "dl-repro5-video", false);
}

/* 13. repro 6: coalescing 1 s and 2-hour (> UINT32_MAX us) finite budgets */
static void test_repro6_long_and_short_finite_budgets(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19753, 32U, NULL, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro6-64bit", &track);

  media_drop_sym_filter_t fctx;
  dl_arm_drop_sym0(rig, &fctx, false, false);

  uint8_t r_1s[52], r_2h[68];
  media_fill_pattern(r_1s, sizeof(r_1s), 861U);
  media_fill_pattern(r_2h, sizeof(r_2h), 862U);

  dl_pub_buf(rig->ep[0].transport, track, 0, r_1s, sizeof(r_1s),
             QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(1000));
  dl_pub_buf(rig->ep[0].transport, track, 0, r_2h, sizeof(r_2h),
             QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(7200000ULL));
  assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, 50);

  assert(fctx.seen_sym0_budget > UINT64_C(7000000000));
  assert(dl_rx_expired_count(rig) == 0U && rig->delivered_count == 2U);
  media_assert_delivered(rig, 0, r_1s, sizeof(r_1s));
  media_assert_delivered(rig, 1, r_2h, sizeof(r_2h));

  media_rig_destroy(rig);
}

/* review 2: sample RTT from actual ingress QUIC path instead of echoed id */
static bool filter_rev2_rewrite_path1(media_sim_rig_t *rig,
                                      const qlinq_wire_fec_header_t *hdr,
                                      ptls_iovec_t payload) {
  bool *rewrite_next = rig->filter_ctx;
  transport_conn_t *tconn = rig->ep[1].conn;
  size_t ingress_path =
      (tconn && tconn->active_rx_valid && tconn->active_rx_local &&
       tconn->active_rx_remote)
          ? transport_path_find_by_addresses(
                tconn->quic, tconn->active_rx_local, tconn->active_rx_remote)
          : SIZE_MAX;
  if (!*rewrite_next || ingress_path != 1U)
    return true;
  uint8_t copy[MEDIA_MAX_PKT];
  assert(payload.len <= sizeof(copy));
  memcpy(copy, payload.base, payload.len);
  qlinq_wire_fec_header_t mod = *hdr;
  mod.path_id = 0U;
  mod.remaining_budget_us = 25000U;
  assert(qlinq_wire_encode_fec_header(copy, payload.len, &mod) ==
         QLINQ_WIRE_OK);
  *rewrite_next = false;
  rig->orig_rx_cb->cb(rig->orig_rx_cb, tconn->quic,
                      ptls_iovec_init(copy, payload.len));
  return false;
}

static void test_review2_ingress_path_rtt_mismatch(void) {
  media_sim_rig_t *rig = media_rig_create_opts(
      &(media_sim_opts_t){.port = 19731,
                          .second_client_ip = "127.0.0.3",
                          .fwd_delay_ns = 5ULL * MEDIA_MS,
                          .rev_delay_ns = 5ULL * MEDIA_MS,
                          .second_path_delay_ns = 40ULL * MEDIA_MS,
                          .post_auth_ms = 400U});

  transport_conn_t *rx_conn = rig->ep[1].transport->client_conn;
  assert(rx_conn != NULL && rx_conn->quic != NULL);
  quicly_path_stats_t ps0, ps1;
  assert(quicly_get_path_stats(rx_conn->quic, 0, &ps0) == 0);
  assert(quicly_get_path_stats(rx_conn->quic, 1, &ps1) == 0);
  assert(transport_path_min_rtt_us(&ps0) < 25000U &&
         transport_path_min_rtt_us(&ps1) >= 70000U);

  moq_track_id_t track = transport_test_track(MOQ_TRACK_AUDIO, 0, "dl-rev2-mp");
  dl_subscribe(rig, track);

  transport_conn_t *tx_conn = rig->ep[0].transport->conns[0];
  assert(tx_conn != NULL);
  transport_publication_path_t pub_paths[TRANSPORT_POLICY_PATHS];
  for (unsigned i = 0; i < 1000; i++) {
    if (transport_publish_collect_paths(rig->ep[0].transport, tx_conn, 1200, 0,
                                        rig->net.now_ns, pub_paths) == 2U)
      break;
    media_rig_step_ms(rig, 2);
  }
  assert(transport_publish_collect_paths(rig->ep[0].transport, tx_conn, 1200, 0,
                                         rig->net.now_ns, pub_paths) == 2U);
  assert(transport_mock_native_path_state(rig->ep[0].transport, tx_conn, 0, 10,
                                          500.0, 0.0));
  assert(transport_mock_native_path_state(rig->ep[0].transport, tx_conn, 1,
                                          2000, 10.0, 0.0));

  bool rewrite_next = true;
  rig->filter_ctx = &rewrite_next;
  rig->filter = filter_rev2_rewrite_path1;
  uint8_t rec[160];
  media_fill_pattern(rec, sizeof(rec), 0x2201U);
  media_pub_deadline(rig->ep[0].transport, track, 0, 0, rec, sizeof(rec),
                     QLINQ_DEADLINE_FINITE, 60000U);
  media_rig_step_ms(rig, 120);

  assert(!rewrite_next && rig->delivered_count == 0U &&
         dl_rx_expired_count(rig) == 1U);

  media_rig_destroy(rig);
}

/* review 3: explicit QLINQ_DEADLINE_NONE records stay recovery_protected */
static void test_review3_preserve_unacked_unlimited_records(void) {
  moq_track_id_t track;
  qlinq_repair_policy_t pol12 = dl_pol_age(12U);
  media_sim_rig_t *rig =
      dl_setup_track(19732, 4U, &pol12, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-rev3-unlim", &track);

  transport_t *tx = rig->ep[0].transport;
  tx->sent_cache.max_payload_bytes = 8192U;

  media_drop_target_filter_t fctx;
  dl_arm_drop_target(rig, &fctx, false, 0U, 0U, 0U);

  uint8_t unlim_rec[500], fin_rec[400];
  media_fill_pattern(unlim_rec, sizeof(unlim_rec), 0x3300U);
  dl_pub_buf(tx, track, 0, unlim_rec, sizeof(unlim_rec), QLINQ_DEADLINE_NONE,
             0);
  assert(transport_publish_flush_grouped(tx));

  sent_object_cache_t *e0 =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(e0 != NULL && e0->recovery_protected);

  for (unsigned i = 1; i <= 72; i++) {
    media_fill_pattern(fin_rec, sizeof(fin_rec), 0x3300U + i);
    dl_pub_buf(tx, track, 0, fin_rec, sizeof(fin_rec), QLINQ_DEADLINE_INHERIT,
               0);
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
        memcmp(rig->delivered_copy[i], unlim_rec, sizeof(unlim_rec)) == 0)
      found_unlim = true;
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
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19733, 10U, NULL, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-rev4-open", &track);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = tx->conns[0];
  assert(tx_conn != NULL && tx_conn->stream != NULL);

  uint8_t r0[24], r1[24];
  media_fill_pattern(r0, sizeof(r0), 0x4401U);
  media_fill_pattern(r1, sizeof(r1), 0x4402U);
  dl_pub_buf(tx, track, 0, r0, sizeof(r0), QLINQ_DEADLINE_FINITE, 60000U);
  assert(tx->pending_group.symbol_count == 1U &&
         tx->pending_group.sealed_symbols == 0U &&
         !tx->pending_group.rows[0].stamped);

  moq_track_id_t ctrl_probe =
      transport_test_track(MOQ_TRACK_AUDIO, 0, "dl-rev4-ctrl");
  assert(transport_subscribe(tx, ctrl_probe));
  assert(transport_stream_control_pending(tx_conn->stream));
  transport_publish_service_open_blocks(tx);
  assert(!tx->pending_group.open_emitted &&
         !tx->pending_group.rows[0].stamped &&
         tx->pending_group.sealed_symbols == 0U);

  dl_pub_buf(tx, track, 0, r1, sizeof(r1), QLINQ_DEADLINE_FINITE, 90000U);
  assert(tx->pending_group.symbol_count == 1U &&
         tx->pending_group.rows[0].subrecords == 2U &&
         !tx->pending_group.rows[0].stamped);

  media_rig_step_ms(rig, 10);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 35);
  assert(rig->delivered_count == 2U);
  media_rig_clear_deliveries(rig);

  qlinq_repair_policy_t pol8 = dl_pol_age(8U);
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol8));
  bool dropped_first[2] = {false, false};
  rig->filter_ctx = dropped_first;
  rig->filter = filter_rev4_drop_g1_initial;

  uint8_t ra[300], rb[300];
  media_fill_pattern(ra, sizeof(ra), 0x4410U);
  media_fill_pattern(rb, sizeof(rb), 0x4411U);
  dl_pub_buf(tx, track, 1, ra, sizeof(ra), QLINQ_DEADLINE_INHERIT, 0);
  transport_publish_service_open_blocks(tx);
  assert(tx->pending_group.open_emitted &&
         tx->pending_group.has_unlimited_record &&
         !tx->pending_group.has_explicit_unlimited_record);
  media_rig_step_ms(rig, 1);

  dl_pub_buf(tx, track, 1, rb, sizeof(rb), QLINQ_DEADLINE_NONE, 0);
  assert(tx->pending_group.has_explicit_unlimited_record &&
         tx->pending_group.record_count == 1U);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 60);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.fec_objects_lost == 1U && rig->lost_events == 1U);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, rb, sizeof(rb));

  media_rig_destroy(rig);
}

/* review 5: flexicast applies Gate 2 stage-specific proactive parity regime */
static void test_review5_flexicast_repair_regime(void) {
#if QUICLY_HAVE_FLEXICAST
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_fc1_track(
      19734, 10000000U, 0.20, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS,
      "dl-rev5-fc-rateless", &track);
  transport_t *tx = rig->ep[0].transport;

  uint8_t frame_unlim[3600], frame_fin[3600];
  media_fill_pattern(frame_unlim, sizeof(frame_unlim), 0x5501U);
  media_fill_pattern(frame_fin, sizeof(frame_fin), 0x5502U);

  media_pub_deadline(tx, track, 0, 0, frame_unlim, sizeof(frame_unlim),
                     QLINQ_DEADLINE_NONE, 0);
  media_rig_step_ms(rig, 25);
  assert(rig->delivered_count == 1U);
  sent_object_cache_t *c_unlim =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(c_unlim != NULL && c_unlim->total_symbols == c_unlim->data_symbols);
  media_rig_clear_deliveries(rig);

  rig->nodes[0].drop_next = 1U;
  media_pub_deadline(tx, track, 1, 0, frame_fin, sizeof(frame_fin),
                     QLINQ_DEADLINE_FINITE, 22000U);
  sent_object_cache_t *c_fin =
      transport_sent_cache_find(&tx->sent_cache, &track, 1, 0);
  assert(c_fin != NULL && c_fin->total_symbols > c_fin->data_symbols);

  media_rig_step_ms(rig, 25);
  transport_stats_t tx_fc_st, rx_fc_st;
  assert(transport_get_stats(tx, &tx_fc_st));
  assert(transport_get_stats(rig->ep[1].transport, &rx_fc_st));
  assert(rx_fc_st.ep.repair_requests_sent == 0U &&
         tx_fc_st.ep.repair_symbols_sent == 0U);
  assert(rx_fc_st.ep.fec_objects_decoded >= 1U && rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, frame_fin, sizeof(frame_fin));

  media_rig_destroy(rig);
#endif
}

/* 18. P1 #1: missing 10 s object 0 across 130+ checkpoints never desyncs */
static void test_p1_checkpoint_window_sync_10s_missing_oid0(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19773, 3U, NULL, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-p1-ckpt-sync", &track);

  media_drop_target_filter_t dctx;
  dl_arm_drop_target(rig, &dctx, false, 0U, 0U, 0U);
  dl_publish_tagged_burst(rig, track, 96U, 0x6100U, 129U, false,
                          QLINQ_DEADLINE_MS(10000), false, 2U);
  media_rig_step_ms(rig, 18);
  dl_assert_clean_link(rig, NULL, NULL);
  assert(rig->delivered_count == 128U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x6100U);

  dctx.active = false;
  dl_wait_deliveries(rig, 129U, 250U, 4U);
  assert(rig->delivered_count == 129U);
  media_rig_step_ms(rig, 6);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 2);

  msg[0] = 129U;
  media_pub_deadline(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(10000));
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 20);
  dl_assert_clean_link(rig, NULL, NULL);
  assert(rig->delivered_count == 130U);

  media_rig_clear_deliveries(rig);
  dctx.active = true;
  for (unsigned i = 0; i < 130U; i++) {
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub_deadline(tx, track, 1, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                       QLINQ_DEADLINE_MS(40));
    while (!transport_publish_flush(tx))
      media_rig_step_ms(rig, 2);
    media_rig_step_ms(rig, 2);
  }
  media_rig_step_ms(rig, 25);
  dl_assert_clean_link(rig, NULL, NULL);
  assert(rig->delivered_count == 129U && rig->lost_events >= 1U);

  media_rig_destroy(rig);
}

/* 19. P1 #2: expired spans advance ordered playout cursor promptly */
static void dl_pub_ordered_trio(media_sim_rig_t *rig, moq_track_id_t track,
                                const uint8_t *r0, const uint8_t *r1_exp,
                                const uint8_t *r2, bool space_1ms) {
  transport_t *tx = rig->ep[0].transport;
  dl_pub_buf(tx, track, 0, r0, 800U, QLINQ_DEADLINE_NONE, 0);
  if (space_1ms)
    media_rig_advance_ns(rig, MEDIA_MS);
  dl_pub_buf(tx, track, 0, r1_exp, 800U, QLINQ_DEADLINE_FINITE, 1500U);
  if (space_1ms)
    media_rig_advance_ns(rig, MEDIA_MS);
  dl_pub_buf(tx, track, 0, r2, 800U, QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));
}

static void test_p1_ordered_expired_span_advances_cursor(void) {
  qlinq_reorder_t reorder;
  uint64_t lost_counter = 0;
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_ordered_rateless_track(
      19777, 6U, "dl-p1-ordered-span", &reorder, &lost_counter, &track);
  transport_t *tx = rig->ep[0].transport;

  uint8_t row0[800], row1_exp[800], row2[800], obj1_buf[300], obj2_buf[300];
  media_fill_pattern(row0, sizeof(row0), 0x6200U);
  media_fill_pattern(row1_exp, sizeof(row1_exp), 0x6201U);
  media_fill_pattern(row2, sizeof(row2), 0x6202U);
  media_fill_pattern(obj1_buf, sizeof(obj1_buf), 0x6203U);
  media_fill_pattern(obj2_buf, sizeof(obj2_buf), 0x6204U);

  dl_pub_ordered_trio(rig, track, row0, row1_exp, row2, false);
  media_rig_step_ms(rig, 2);
  media_pub_deadline(tx, track, 0, 0, obj1_buf, sizeof(obj1_buf),
                     QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 2);
  media_pub_deadline(tx, track, 0, 0, obj2_buf, sizeof(obj2_buf),
                     QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 25);

  assert(dl_rx_expired_count(rig) == 1U &&
         qlinq_reorder_pending_records(&reorder) == 0U &&
         rig->delivered_count == 4U);
  media_assert_delivered(rig, 0, row0, sizeof(row0));
  media_assert_delivered(rig, 1, row2, sizeof(row2));
  media_assert_delivered(rig, 2, obj1_buf, sizeof(obj1_buf));
  media_assert_delivered(rig, 3, obj2_buf, sizeof(obj2_buf));
  media_rig_clear_deliveries(rig);

  uint8_t lead_ok[1050], sub[64], big_frag[2200], tail_ok[400];
  media_fill_pattern(lead_ok, sizeof(lead_ok), 0x620fU);
  media_fill_pattern(sub, sizeof(sub), 0x6210U);
  media_fill_pattern(big_frag, sizeof(big_frag), 0x6212U);
  media_fill_pattern(tail_ok, sizeof(tail_ok), 0x6213U);

  media_pub_deadline(tx, track, 0, 0, lead_ok, sizeof(lead_ok),
                     QLINQ_DEADLINE_NONE, 0);
  media_pub_deadline(tx, track, 0, 0, sub, sizeof(sub), QLINQ_DEADLINE_FINITE,
                     1500U);
  media_pub_deadline(tx, track, 0, 0, sub, sizeof(sub), QLINQ_DEADLINE_FINITE,
                     1500U);
  media_pub_deadline(tx, track, 0, 0, big_frag, sizeof(big_frag),
                     QLINQ_DEADLINE_FINITE, 1500U);
  media_pub_deadline(tx, track, 0, 0, tail_ok, sizeof(tail_ok),
                     QLINQ_DEADLINE_NONE, 0);
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 25);

  assert(dl_rx_expired_count(rig) == 4U &&
         qlinq_reorder_pending_records(&reorder) == 0U &&
         rig->delivered_count == 2U);
  media_assert_delivered(rig, 0, lead_ok, sizeof(lead_ok));
  media_assert_delivered(rig, 1, tail_ok, sizeof(tail_ok));
  media_rig_clear_deliveries(rig);

  media_drop_sym_filter_t gctx;
  dl_arm_drop_sym0(rig, &gctx, true, true);
  dl_pub_ordered_trio(rig, track, row0, row1_exp, row2, true);
  media_rig_step_ms(rig, 8);
  gctx.drop_parity = false;
  media_rig_step_ms(rig, 35);
  rig->filter = NULL;

  assert(dl_rx_expired_count(rig) == 5U &&
         qlinq_reorder_pending_records(&reorder) == 0U &&
         rig->delivered_count == 2U);
  media_assert_delivered(rig, 0, row0, sizeof(row0));
  media_assert_delivered(rig, 1, row2, sizeof(row2));

  dl_destroy_ordered_rig(rig, &reorder, track);
}

/* 20. repro 7: UDP socket egress backpressure drops expired & restamps live */
static void test_repro7_udp_socket_egress_backpressure(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19781, 4U, &DL_POL_ZERO_CONF, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro7-egress", &track);

  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t t0_ns = transport_now_ns(tx);
  uint8_t msg[800];
  media_fill_pattern(msg, sizeof(msg), 0x7001U);

  uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);
  rig->nodes[0].blocked = true;
  const uint64_t budgets_ms[3] = {30U, 90U, 160U};
  for (uint64_t i = 0; i < 3U; i++) {
    dl_pub_sent(tx, track, 0, i, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                QLINQ_DEADLINE_MS(budgets_ms[i]));
    if (i == 0U) {
      assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
      assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0U &&
             tx->sockets[0].egress.count >= 1U);
    }
  }
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(conn->dgram_stage_count == 2U);

  media_rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  media_rig_step_ms(rig, 12);

  assert(dl_tx_wire_expired_count(rig->ep[0].transport) == exp_b + 2U);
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
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_fc1_track(
      19785, 100000U, 0.0, MOQ_TRACK_AUDIO, 0, "dl-repro8-fc-pacer", &track);
  transport_t *tx = rig->ep[0].transport;

  uint8_t msg[1100];
  media_fill_pattern(msg, sizeof(msg), 0x7100U);
  for (unsigned k = 0; k < 10U; k++)
    media_pub_deadline(tx, track, 0, k, msg, sizeof(msg), QLINQ_DEADLINE_NONE,
                       0);

  uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);
  media_pub_deadline(tx, track, 0, 10U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(22));
  media_pub_deadline(tx, track, 0, 11U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(140));
  media_rig_step_ms(rig, 150);

  assert(dl_tx_wire_expired_count(rig->ep[0].transport) >= exp_b + 1U);
  assert(media_count_delivered_id(rig, 0U, 10U) == 0U &&
         media_count_delivered_id(rig, 0U, 11U) > 0U);

  media_rig_destroy(rig);
#endif
}

/* 22. repro 9: partial video retry with a full native QUIC queue */
static void test_repro9_partial_video_retry_with_full_native_queue(void) {
  dl_run_partial_video_expiry_case(19789, "dl-repro9-video-full", true);
}

/* 23. repro 10: frontier coalescing preserves finite cutoff */
static void test_repro10_frontier_coalescing_preserves_finite_cutoff(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19793, 10U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_DATA,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro10-frontier", &track);

  media_drop_target_filter_t fctx;
  dl_arm_drop_target(rig, &fctx, false, 0U, 0U, 4U);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t blk0[300], blk1[300];
  media_fill_pattern(blk0, sizeof(blk0), 0x7300U);
  media_fill_pattern(blk1, sizeof(blk1), 0x7301U);

  transport_stats_t tx_b, rx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));
  assert(transport_get_stats(rx, &rx_b));

  media_pub_deadline(tx, track, 0, 0, blk0, sizeof(blk0), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(15));
  assert(transport_publish_flush_grouped(tx));
  media_pub_deadline(tx, track, 0, 0, blk1, sizeof(blk1),
                     QLINQ_DEADLINE_INHERIT, 0);
  assert(transport_publish_flush(tx));
  /* the unlimited sibling's frontier can overtake its source; check the
   * exact request for the dropped finite object throughout its ACK window */
  uint64_t alias = 0;
  uint8_t expired_nack[QLINQ_WIRE_NACK_HEADER_MAX_SIZE];
  size_t size = 0;
  transport_conn_t *receiver = rig->ep[1].conn;
  assert(transport_subscriptions_find_id(&receiver->receive_subscriptions,
                                         &track, &alias) == 0);
  assert(qlinq_wire_encode_nack(expired_nack, sizeof(expired_nack), alias,
                                QLINQ_WIRE_NACK_WHOLE_OBJECT, 0, 0, NULL, 0,
                                &size) == QLINQ_WIRE_OK);
  for (unsigned ms = 0; ms < 50; ms++) {
    media_rig_step_ms(rig, 1);
    assert(!transport_stream_has_retained_frame(
        receiver->stream, QLINQ_WIRE_NACK, expired_nack, size));
  }

  assert(transport_get_stats(tx, &tx_a) && transport_get_stats(rx, &rx_a));
  assert(fctx.dropped >= 1U);
  assert(rx_a.ep.nacks_suppressed_by_deadline >
         rx_b.ep.nacks_suppressed_by_deadline);
  assert(tx_a.ep.repairs_suppressed_by_deadline ==
         tx_b.ep.repairs_suppressed_by_deadline);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, blk1, sizeof(blk1));

  media_rig_destroy(rig);
}

/* 24. repro 11: closing an expired OPEN_BLOCK records sent_cache expiry */
static void test_repro11_expired_open_block_cache_suppresses_nack_repair(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(
      19797, 4U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_DATA,
      MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro11-exp-cache", &track);

  media_stage_obs_t obs = {0};
  media_drop_sym_filter_t gctx;
  dl_arm_drop_sym0(rig, &gctx, true, false);

  transport_t *tx = rig->ep[0].transport;
  uint8_t row[900];
  media_fill_pattern(row, sizeof(row), 0x7400U);
  dl_pub_buf(tx, track, 0, row, sizeof(row), QLINQ_DEADLINE_FINITE,
             QLINQ_DEADLINE_MS(20));
  dl_pub_buf(tx, track, 0, row, sizeof(row), QLINQ_DEADLINE_FINITE,
             QLINQ_DEADLINE_MS(20));
  transport_publish_service_open_blocks(tx);
  assert(tx->pending_group.open_emitted &&
         rig->ep[0].conn->fec_block_symbols_sent == 2U);

  dl_advance_time_pair(rig, 22ULL * MEDIA_MS);
  assert(transport_publish_flush_grouped(tx));

  sent_object_cache_t *ce =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(ce != NULL && ce->policy_initialized && ce->expires_at_ns != 0U);

  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;
  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  uint16_t missing_sym = 0U;
  dl_send_rx_nack(rig, track, 0, 0, &missing_sym, 1U, false);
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
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(19801, 4U, NULL, MOQ_TRACK_AUDIO, 0,
                                        "dl-repro12-drift", &track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[160];
  media_fill_pattern(msg, sizeof(msg), 0x7500U);

  media_pub_deadline(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                     QLINQ_DEADLINE_MS(8));
  media_rig_step_ms(rig, 10);
  assert(rig->delivered_count == 1U);
  media_rig_clear_deliveries(rig);

  for (unsigned pkt = 0; pkt < 3000U; pkt++) {
    rig->rx_clock_skew_ns += 2000LL;
    media_pub_deadline(tx, track, 0, 1U + pkt, msg, sizeof(msg),
                       QLINQ_DEADLINE_NONE, 0);
    for (unsigned step = 0; step < 5U; step++)
      media_rig_advance_ns(rig, 4ULL * MEDIA_MS);
    if (rig->delivered_count >= 128U)
      media_rig_clear_deliveries(rig);
  }
  media_rig_clear_deliveries(rig);

  uint64_t exp_b = dl_rx_expired_count(rig);
  media_pub_deadline(tx, track, 0, 4000U, msg, sizeof(msg),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(8));
  media_rig_step_ms(rig, 10);
  assert(dl_rx_expired_count(rig) == exp_b && rig->delivered_count == 1U &&
         rig->delivered_oids[0] == 4000U);
  media_rig_clear_deliveries(rig);

  rig->extra_fwd_queue_ns = 10ULL * MEDIA_MS;
  media_pub_deadline(tx, track, 0, 4001U, msg, sizeof(msg),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(8));
  media_rig_step_ms(rig, 20);
  assert(dl_rx_expired_count(rig) == exp_b + 1U && rig->delivered_count == 0U);

  media_rig_destroy(rig);
}

/* 26. repro 13: 70 NONE records crossing a 240 ms outage wrap frontiers[64] */
static void test_repro13_unlimited_override_survives_frontier_wrap(void) {
  dl_run_70_record_blackout_case(19805, "dl-repro13-unlim-70", false,
                                 QLINQ_DEADLINE_NONE, 0U, true, true, 1U, true);
}

/* 27. repro 14: missing 10 s record 0 never stalls fresh media past 4,300 */
static void test_repro14_missing_record0_never_stalls_fresh_media(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(19809, 3U, NULL, MOQ_TRACK_DATA,
                                        MOQ_TRACK_FLAG_FEC_RATELESS,
                                        "dl-repro14-no-ckpt-stall", &track);

  media_drop_target_filter_t dctx;
  dl_arm_drop_target(rig, &dctx, false, 0U, 0U, 0U);
  dl_publish_tagged_burst(rig, track, 80U, 0x7700U, 300U, false,
                          QLINQ_DEADLINE_MS(10000), false, 4U);
  media_rig_step_ms(rig, 20);
  assert(rig->delivered_count == 299U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[80];
  media_fill_pattern(msg, sizeof(msg), 0x7700U);
  size_t total_delivered = rig->delivered_count;
  media_rig_clear_deliveries(rig);
  for (unsigned i = 300U; i < 4300U; i++) {
    assert(transport_publish_recovery_ready(tx, &track));
    msg[0] = (uint8_t)(i & 0xffU);
    media_pub_deadline(tx, track, 0, 0, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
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

  transport_stats_t tx_st;
  dl_assert_clean_link(rig, &tx_st, NULL);
  assert(tx_st.ep.publish_blocked_sent_cache == 0U && total_delivered == 4299U);

  media_rig_destroy(rig);
}

/* 28. repro 15: 30 ms and unlimited packet siblings do not share fate */
static void
test_repro15_finite_and_unlimited_packet_siblings_backpressure(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19813, 5U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-repro15-siblings", &track);
  assert(transport_set_repair_policy(rig->ep[0].transport, &DL_POL_ZERO_CONF));

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[200];
  media_fill_pattern(msg, sizeof(msg), 0x7801U);
  uint64_t exp_b = dl_tx_wire_expired_count(rig->ep[0].transport);

  for (unsigned order = 0; order < 2U; order++) {
    uint64_t fin_oid = order == 0U ? 0U : 3U;
    uint64_t unl_oid = order == 0U ? 1U : 2U;
    rig->nodes[0].blocked = true;
    for (unsigned step = 0; step < 2U; step++) {
      bool fin = (step == order);
      dl_pub_sent(tx, track, 0, fin ? fin_oid : unl_oid, msg, sizeof(msg),
                  fin ? QLINQ_DEADLINE_FINITE : QLINQ_DEADLINE_NONE,
                  fin ? QLINQ_DEADLINE_MS(30) : 0U);
    }
    assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));

    media_rig_step_ms(rig, 100);
    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 12);

    assert(dl_tx_wire_expired_count(rig->ep[0].transport) ==
           exp_b + 1U + order);
    if (order == 0U)
      assert(dl_rx_expired_count(rig) == 0U);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == unl_oid);
    media_rig_clear_deliveries(rig);
  }

  media_rig_destroy(rig);
}

/* 29. repro 16: flexicast per-recipient deadline check on resumed dispatch */
static void test_repro16_flexicast_per_recipient_deadline_on_resume(void) {
#if QUICLY_HAVE_FLEXICAST
  dl_run_fc_blocked_b_case(false);
#endif
}

/* 30. repro 17: sustained +20 ms forward queue delay over >12 s retained */
static void
test_repro17_sustained_forward_delay_retained_with_conservative_mode(void) {
  dl_run_conservative_owd_case(&DL_CONS_OWD_CASES[0]);
}

/* 31. repro 18: open-stream uncheckpointed tail and frontier wrap */
static void
test_repro18_open_stream_uncheckpointed_tail_and_frontier_wrap(void) {
  dl_run_70_record_blackout_case(19821, "dl-repro18-open-tail", false,
                                 QLINQ_DEADLINE_NONE, 0U, false, false, 3U,
                                 true);
  dl_run_70_record_blackout_case(19825, "dl-repro18-unckpt-70", true,
                                 QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(8000),
                                 true, false, 1U, false);
}

/* 32. repro 19: decouple finite-deadline publication from checkpoints */
static void
test_repro19_decouple_finite_publication_from_checkpoint_emission(void) {
  {
    moq_track_id_t track;
    media_sim_rig_t *rig = dl_setup_track(19829, 3U, NULL, MOQ_TRACK_DATA,
                                          MOQ_TRACK_FLAG_FEC_RATELESS,
                                          "dl-repro19-mixed-decouple", &track);
    media_drop_target_filter_t dctx;
    dl_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xeeU, 2U, 20U,
                                         true);
    dl_publish_tagged_burst(rig, track, 88U, 0x7d00U, 200U, false,
                            QLINQ_DEADLINE_MS(40), true, 4U);
    media_rig_step_ms(rig, 20);

    transport_stats_t tx_st;
    dl_assert_clean_link(rig, &tx_st, NULL);
    assert(tx_st.ep.publish_blocked_sent_cache == 0U);
    assert(rig->lost_events == 0U && rig->delivered_count == 200U);

    dl_drain_oid0_and_finish(rig, track, &dctx, 201U, 20U);
    media_rig_destroy(rig);
  }

  for (unsigned multi_group = 0; multi_group < 2U; multi_group++) {
    moq_track_id_t track;
    media_sim_rig_t *rig =
        dl_setup_track((uint16_t)(19833U + 4U * multi_group), 3U, NULL,
                       MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
                       multi_group ? "dl-repro19-multigroup-10s"
                                   : "dl-repro19-no-early-retire",
                       &track);

    media_drop_target_filter_t dctx;
    dl_arm_drop_target(rig, &dctx, true, 0U, 0U, 0U);
    dl_publish_tagged_burst(rig, track, 88U, 0x7e00U + multi_group, 200U,
                            multi_group != 0U, QLINQ_DEADLINE_MS(10000),
                            multi_group != 0U, 4U);
    media_rig_step_ms(rig, 20);

    transport_stats_t tx_st;
    dl_assert_clean_link(rig, &tx_st, NULL);
    assert(tx_st.ep.publish_blocked_sent_cache == 0U &&
           rig->delivered_count == 199U);

    if (!multi_group) {
      assert(rig->lost_events == 0U);
      dctx.active = false;
      dl_wait_deliveries(rig, 200U, 300U, 4U);
      assert(rig->lost_events == 0U && rig->delivered_count == 200U);
    }

    media_rig_destroy(rig);
  }
}

/* 33. repro 20: expired buffered record releases slot under full windows */
static void
test_repro20_expired_buffered_record_releases_slot_under_full_windows(void) {
  moq_track_id_t track;
  media_drop_target_filter_t dctx;
  uint64_t exp_b = 0;
  media_sim_rig_t *rig = dl_setup_saturated_expired_buf_rig(
      19841, "dl-repro20-deferred-retire", true, &dctx, &track, &exp_b);
  assert(quicly_get_num_datagram_frames_path(rig->ep[0].conn->quic, 0) == 0U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[88];
  media_fill_pattern(msg, sizeof(msg), 0x8000U);
  for (unsigned i = 0; i < 200U; i++) {
    msg[0] = (uint8_t)i;
    qlinq_send_result_t sr =
        media_pub_ex_deadline(tx, track, 0, 0, msg, sizeof(msg),
                              QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(40));
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    media_rig_step_ms(rig, 5);
  }
  media_rig_step_ms(rig, 25);

  dl_assert_clean_link(rig, NULL, NULL);
  assert(dl_tx_wire_expired_count(rig->ep[0].transport) >= exp_b + 1U &&
         rig->delivered_count == 200U);

  dl_drain_oid0_and_finish(rig, track, &dctx, 201U, 25U);
  media_rig_destroy(rig);
}

/* 34. repro 21: group rollover preserves previous group tail recovery */
static void
test_repro21_group_rollover_preserves_previous_group_tail_recovery(void) {
  for (unsigned sat = 0; sat < 2U; sat++) {
    moq_track_id_t track;
    media_sim_rig_t *rig = dl_setup_track(
        (uint16_t)(19845U + 4U * sat), 5U, &DL_POL_REACTIVE_AGE20,
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS,
        sat ? "dl-repro21-rollover-b" : "dl-repro21-rollover-a", &track);

    media_drop_target_filter_t dctx;
    if (sat)
      dl_saturate_128_windows_missing_oid0(rig, track, &dctx, 0xccU, 1U, 25U,
                                           true);
    else
      dl_arm_drop_target(rig, &dctx, true, 0U, 3U, 0U);

    transport_t *tx = rig->ep[0].transport;
    uint8_t msg[96];
    media_fill_pattern(msg, sizeof(msg), 0x8100U + sat);

    for (uint64_t g = 0; g < 2U; g++) {
      for (unsigned i = 0; i < 4U; i++) {
        if (sat && g == 0U && i == 3U)
          dctx.target_oid = 131U;
        msg[0] = (uint8_t)((g ? (sat ? 200U : 10U) : (sat ? 128U : 0U)) + i);
        media_pub_deadline(tx, track, g, 0, msg, sizeof(msg),
                           QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(3500));
        dl_flush_grouped_retry(rig);
        media_rig_step_ms(rig, g ? (sat ? 4U : 5U) : (sat ? 2U : 3U));
      }
    }
    uint64_t tail_oid = sat ? 131U : 3U;
    media_rig_step_ms(rig, sat ? 30U : 40U);
    assert(media_count_delivered_id(rig, 0U, tail_oid) == 0U);
    assert(sat ? (rig->delivered_count >= 7U && rig->delivered_count <= 8U)
               : rig->delivered_count == 7U);

    dctx.active = false;
    size_t exp_total = sat ? 9U : 8U;
    dl_wait_deliveries(rig, exp_total, 300U, 5U);

    transport_stats_t rx_st;
    dl_assert_clean_link(rig, NULL, &rx_st);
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
  static const qlinq_repair_policy_t pol99 = {
      .present = QLINQ_REPAIR_CONFIDENCE, .proactive_confidence = 99U};
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(
      port, 5U, parity_path ? &pol99 : &DL_POL_ZERO_CONF, MOQ_TRACK_DATA,
      parity_path ? MOQ_TRACK_FLAG_FEC_ENABLED : MOQ_TRACK_FLAG_FEC_RATELESS,
      parity_path ? "dl-repro26-parity-egress" : "dl-repro22-coalesced-egress",
      &track);

  transport_t *tx = rig->ep[0].transport;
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

  dl_pub_buf(tx, track, 0U, rec30, sizeof(rec30), QLINQ_DEADLINE_FINITE,
             QLINQ_DEADLINE_MS(30));
  dl_pub_buf(tx, track, 0U, rec_unlim, sizeof(rec_unlim), QLINQ_DEADLINE_NONE,
             0);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  assert(rig->nodes[0].blocked && tx->sockets[0].egress.count >= 1U);

  media_rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  media_rig_step_ms(rig, 12);

  if (parity_path) {
    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st) &&
           rx_st.ep.fec_objects_decoded >= 1U);
  }
  assert(dl_rx_expired_count(rig) == 1U && rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, rec_unlim, sizeof(rec_unlim));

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
  dl_run_conservative_owd_case(&DL_CONS_OWD_CASES[1]);
}

/* 37. repro 24: flexicast delivery does not depend on recipient order */
static void
test_repro24_flexicast_member_order_independence_when_first_blocked(void) {
#if QUICLY_HAVE_FLEXICAST
  dl_run_fc_blocked_a_case(false);
#endif
}

/* 38. repro 25: sole-path recovery across 240 ms outage after 2 PTOs */
static void test_repro25_sole_path_outage_recovery_15ms_leg(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(
      19865, 15U, &DL_POL_REACTIVE_AGE20, MOQ_TRACK_DATA,
      MOQ_TRACK_FLAG_FEC_RATELESS, "dl-repro25-sole-1rec", &track);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[96];
  media_fill_pattern(msg, sizeof(msg), 0x8600U);

  for (unsigned w = 0; w < 16U; w++) {
    media_pub_deadline(tx, track, 0U, 0, msg, sizeof(msg), QLINQ_DEADLINE_NONE,
                       0);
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
  media_pub_deadline(tx, track, 0U, 0, msg, sizeof(msg), QLINQ_DEADLINE_NONE,
                     0);
  assert(transport_publish_flush(tx));

  while (rig->net.now_ns < outage_end_ns)
    media_rig_step_ms(rig, 5);

  quicly_path_stats_t pst = {0};
  assert(quicly_get_path_stats(rig->ep[0].conn->quic, 0, &pst) == 0 &&
         pst.pto_count >= 2);

  dl_wait_deliveries(rig, 1U, 600U, 5U);
  dl_assert_clean_link(rig, NULL, NULL);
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
    moq_track_id_t track;
    media_sim_rig_t *rig = dl_setup_track(
        (uint16_t)(19873U + 4U * single_vid), 4U, &DL_POL_ZERO_CONF,
        single_vid ? MOQ_TRACK_VIDEO : MOQ_TRACK_DATA,
        single_vid ? MOQ_TRACK_FLAG_FEC_ENABLED : MOQ_TRACK_FLAG_FEC_RATELESS,
        single_vid ? "dl-repro27-retry-single" : "dl-repro27-retry-mixed",
        &track);

    transport_t *tx = rig->ep[0].transport;
    uint8_t rec1036[320], rec_unlim[80];
    media_fill_pattern(rec1036, sizeof(rec1036), 0x8801U);
    media_fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8802U);
    media_warm_owd(rig, track, rec1036, single_vid ? 320U : 80U, 25U,
                   !single_vid);

    if (single_vid)
      assert(transport_mock_path_state(tx, 0, 2000, 0.0, 0.0));
    rig->nodes[0].blocked = true;
    if (single_vid) {
      media_pub_deadline(tx, track, 0U, 1U, rec1036, 320U,
                         QLINQ_DEADLINE_FINITE, 103600U);
    } else {
      dl_pub_buf(tx, track, 0U, rec1036, 80U, QLINQ_DEADLINE_FINITE, 103600U);
      dl_pub_buf(tx, track, 0U, rec_unlim, sizeof(rec_unlim),
                 QLINQ_DEADLINE_NONE, 0);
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

    assert(dl_rx_expired_count(rig) == 1U);
    if (single_vid) {
      assert(rig->delivered_count == 0U);
    } else {
      assert(rig->delivered_count == 1U);
      media_assert_delivered(rig, 0, rec_unlim, sizeof(rec_unlim));
    }

    media_rig_destroy(rig);
  }
}

/* 41. repro 28: flexicast mixed row expires stale subrecord for stalled peer */
static void
test_repro28_flexicast_mixed_row_stalled_member_expires_stale_subrecord(void) {
#if QUICLY_HAVE_FLEXICAST
  dl_run_fc_mixed_row_case(false);
#endif
}

/* 42. repro 29: stalled flexicast member never blocks subsequent records */
static void
test_repro29_flexicast_stalled_member_does_not_block_next_record(void) {
#if QUICLY_HAVE_FLEXICAST
  dl_run_fc_blocked_a_case(true);
#endif
}

/* 43. repro 30: conservative OWD under sparse 12 s samples & varying rev */
static void
test_repro30_conservative_owd_sparse_12s_samples_and_varying_reverse_delay(
    void) {
  dl_run_conservative_owd_case(&DL_CONS_OWD_CASES[2]);
  dl_run_conservative_owd_case(&DL_CONS_OWD_CASES[3]);
}

/* 44. repro 31: newer flexicast expiry preserves older unlimited record */
static void
test_repro31_flexicast_newer_expiry_preserves_older_unlimited_record(void) {
#if QUICLY_HAVE_FLEXICAST
  dl_run_fc_blocked_b_case(true);
#endif
}

/* 45. repro 32: native multicast retry restamps and re-protects mixed row */
static void
test_repro32_native_multicast_socket_retry_expires_stale_subrecord(void) {
#if QUICLY_HAVE_FLEXICAST
  dl_run_fc_mixed_row_case(true);
#endif
}

static const transport_group_checkpoint_t *
dl_find_receiver_group_checkpoint(transport_conn_t *conn, moq_track_id_t track,
                                  uint64_t group_id) {
  const track_subscription_t *sub =
      transport_subscriptions_find(&conn->receive_subscriptions, &track);
  assert(sub != NULL);
  const transport_object_gap_state_t *gap =
      transport_object_gap(conn, sub->sub_id);
  assert(gap != NULL);
  for (size_t i = 0; i < QLINQ_CHECKPOINT_GROUP_HISTORY; i++) {
    if (gap->group_checkpoints[i].active &&
        gap->group_checkpoints[i].group_id == group_id)
      return &gap->group_checkpoints[i];
  }
  return NULL;
}

static void dl_assert_rx_group_ckpt(transport_conn_t *conn, moq_track_id_t trk,
                                    uint64_t gid, bool present,
                                    uint64_t last_oid, bool check_acked) {
  const transport_group_checkpoint_t *gc =
      dl_find_receiver_group_checkpoint(conn, trk, gid);
  if (!present) {
    assert(gc == NULL);
    return;
  }
  assert(gc != NULL && gc->last_object_id == last_oid);
  if (check_acked)
    assert(gc->acked_initialized && gc->acked_object_id == last_oid);
}

/* 46. repro 33: late subscriber joining in group 1 survives deferred group 0
 * checkpoint catchup */
static void test_repro33_late_subscriber_join_after_group_rollover(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(19919U, 3U, NULL, MOQ_TRACK_DATA,
                                        MOQ_TRACK_FLAG_FEC_RATELESS,
                                        "dl-repro33-late-rollover", &track);
  fixture_endpoint_t *late = media_rig_add_client(rig, "127.0.0.3", 0U, NULL);

  media_drop_target_filter_t drop;
  dl_saturate_128_windows_missing_oid0(rig, track, &drop, 0x11U, 2U, 20U,
                                       false);

  transport_t *tx = rig->ep[0].transport;
  uint8_t bytes[88] = {0x44U};
  media_pub_deadline(tx, track, 0U, 0, bytes, sizeof(bytes),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(3500));
  assert(transport_publish_flush_grouped(tx));
  media_rig_step_ms(rig, 1);

  bytes[0] = 0x55U;
  media_pub_deadline(tx, track, 1U, 0, bytes, sizeof(bytes),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(3500));
  assert(transport_publish_flush_grouped(tx));
  media_rig_step_ms(rig, 25);

  assert(transport_subscribe_conn(late->transport, late->conn, track));
  media_rig_step_ms(rig, 100);
  assert(rig->ep[0].subscriptions == 2U);

  drop.active = false;
  media_rig_step_ms(rig, 2000);

  bytes[0] = 0x66U;
  media_pub_deadline(tx, track, 1U, 0, bytes, sizeof(bytes),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(3500));
  assert(transport_publish_flush(tx));
  media_rig_step_ms(rig, 500);

  assert(!late->failed && late->objects == 1U);
  assert(transport_connection_count(tx) == 2U && rig->delivered_count == 131U);

  dl_assert_rx_group_ckpt(rig->ep[1].conn, track, 0U, true, 128U, true);
  dl_assert_rx_group_ckpt(rig->ep[1].conn, track, 1U, true, 1U, false);
  dl_assert_rx_group_ckpt(late->conn, track, 0U, false, 0U, false);
  dl_assert_rx_group_ckpt(late->conn, track, 1U, true, 1U, false);

  media_rig_destroy(rig);
}

/* 47. repro 34: deferred retirement drains cleanly across two group rollovers
 */
static void test_repro34_deferred_retire_across_two_group_rollovers(void) {
  moq_track_id_t track;
  media_drop_target_filter_t drop;
  media_sim_rig_t *rig = dl_setup_saturated_expired_buf_rig(
      19925U, "dl-repro34-two-rollovers", false, &drop, &track, NULL);
  transport_t *tx = rig->ep[0].transport;
  uint8_t record[88] = {0};

  for (uint64_t group = 1U; group <= 2U; group++) {
    media_pub_deadline(tx, track, group, 0, record, sizeof(record),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(4000));
    media_rig_step_ms(rig, 5);
  }
  media_rig_step_ms(rig, 25);

  drop.active = false;
  for (unsigned pass = 0; pass < 2U; pass++) {
    media_rig_step_ms(rig, pass ? 6000U : 5000U);
    assert(transport_publish_flush(tx));
    assert(transport_finish_track(tx, track));
  }
  assert(transport_connection_count(tx) == 1U);

  media_rig_destroy(rig);
}

static void dl_seed_refill_gap(transport_conn_t *rx_conn, uint64_t alias,
                               transport_subscription_state_t *sub_st,
                               int64_t now_ms, uint64_t deadline_ns) {
  transport_object_gap_state_t *gap = &sub_st->object_gap;
  transport_recovery_observe_at(gap, now_ms, 0U, 1U);
  transport_recovery_observe_frontier(gap, now_ms, 0U, 40U, false);
  for (uint64_t oid = 1U; oid <= 40U; oid++) {
    if (oid == 5U || oid == 33U || oid == 39U)
      continue;
    transport_recovery_delivered(rx_conn, alias, 0U, oid);
  }
  transport_recovery_refill_frontier_gaps(rx_conn, alias, now_ms);
  /* late arrival of oid 0 leaves pending_base == 0 with only bit 5 set while
   * oids 33 (bit 0) and 39 (bit 6) wait behind frontier_scan_next == 32 */
  transport_recovery_delivered(rx_conn, alias, 0U, 0U);
  transport_recovery_note_object_deadline(sub_st, 0U, 5U, false, deadline_ns);
  transport_recovery_note_object_deadline(sub_st, 0U, 33U, false, deadline_ns);
  transport_recovery_note_object_deadline(sub_st, 0U, 39U, false, deadline_ns);
  transport_recovery_sync_gap_deadlines(sub_st);
}

/* 48. review 6: gap refill restarts retirement/NACK scans, preserves first
 * known frontier deadline, and drops staged datagrams on unavailable paths */
static void test_review6_recovery_refill_frontier_and_unavailable_stage(void) {
  /* part 1a: retirement scan restarts from bit 0 when gap refills mid-loop */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig =
        dl_setup_track(19929U, 3U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_DATA,
                       MOQ_TRACK_FLAG_FEC_RATELESS, "dl-rev6-retire", &track);
    transport_t *rx = rig->ep[1].transport;
    transport_conn_t *rx_conn = rig->ep[1].conn;

    uint64_t alias = 0;
    assert(transport_subscriptions_find_id(&rx_conn->receive_subscriptions,
                                           &track, &alias) == 0);
    transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
        &rx_conn->receive_subscriptions, alias);
    assert(sub_st != NULL);

    dl_seed_refill_gap(rx_conn, alias, sub_st, transport_now_ms(rx),
                       transport_now_ns(rx) + 5ULL * MEDIA_MS);
    transport_group_gap_slot_t *gslot =
        transport_gap_find_slot(&sub_st->object_gap, 0U);
    assert(gslot != NULL && gslot->pending_base == 0U &&
           gslot->pending.mask == (UINT32_C(1) << 5));

    /* advance past 5 ms deadline and run one tick: retiring oid 5 (bit 5)
     * refills gslot to base 33 (oids 33 at bit 0 and 39 at bit 6); both 33 and
     * 39 must retire in the same tick and delivered oid 6 (old_base + 6) must
     * never be retired */
    dl_advance_time_pair(rig, 10ULL * MEDIA_MS);
    transport_recovery_tick(rx, transport_now_ms(rx));

    assert(rig->lost_events == 3U);
    assert(transport_recovery_was_retired(&sub_st->object_gap, 5U));
    assert(transport_recovery_was_retired(&sub_st->object_gap, 33U));
    assert(transport_recovery_was_retired(&sub_st->object_gap, 39U));
    assert(!transport_recovery_was_retired(&sub_st->object_gap, 6U));
    assert(transport_recovery_was_delivered(&sub_st->object_gap, 6U));
    assert(gslot->pending.mask == 0U);

    /* part 2: preserve first known frontier deadline across later updates */
    bool unlim = true;
    uint64_t exp_ns = 0;
    transport_recovery_note_object_deadline(sub_st, 7U, 11U, false,
                                            123456000ULL);
    assert(transport_dedup_remember_frontier_ex(
        &sub_st->dedup, 7U, 11U, 4U, false, true, false, 999999000ULL));
    assert(transport_dedup_remember_frontier_ex(&sub_st->dedup, 7U, 11U, 4U,
                                                false, true, true, 0ULL));
    assert(transport_dedup_lookup_frontier(&sub_st->dedup, 7U, 11U) == 4U);
    assert(transport_dedup_lookup_frontier_deadline(&sub_st->dedup, 7U, 11U,
                                                    &unlim, &exp_ns) &&
           !unlim && exp_ns == 123456000ULL);

    assert(transport_dedup_remember_frontier_ex(&sub_st->dedup, 7U, 12U, 3U,
                                                false, true, true, 0ULL));
    assert(transport_dedup_remember_frontier_ex(
        &sub_st->dedup, 7U, 12U, 3U, false, true, false, 555000000ULL));
    assert(transport_dedup_lookup_frontier_deadline(&sub_st->dedup, 7U, 12U,
                                                    &unlim, &exp_ns) &&
           unlim && exp_ns == 0ULL);

    assert(
        transport_dedup_remember_frontier(&sub_st->dedup, 7U, 13U, 2U, false));
    assert(transport_dedup_remember_frontier_ex(
        &sub_st->dedup, 7U, 13U, 2U, false, true, false, 777000000ULL));
    assert(transport_dedup_lookup_frontier_deadline(&sub_st->dedup, 7U, 13U,
                                                    &unlim, &exp_ns) &&
           !unlim && exp_ns == 777000000ULL);

    media_rig_destroy(rig);
  }

  /* part 1b: NACK scan handles dedup-triggered retirement refill cleanly */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig = dl_setup_track(
        19933U, 3U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_DATA,
        MOQ_TRACK_FLAG_FEC_RATELESS, "dl-rev6-nack-refill", &track);
    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    transport_conn_t *rx_conn = rig->ep[1].conn;

    uint64_t alias = 0;
    assert(transport_subscriptions_find_id(&rx_conn->receive_subscriptions,
                                           &track, &alias) == 0);
    transport_subscription_state_t *sub_st = transport_subscriptions_get_state(
        &rx_conn->receive_subscriptions, alias);
    assert(sub_st != NULL);

    dl_seed_refill_gap(rx_conn, alias, sub_st, transport_now_ms(rx),
                       transport_now_ns(rx) + 5000ULL * MEDIA_MS);
    transport_group_gap_slot_t *gslot =
        transport_gap_find_slot(&sub_st->object_gap, 0U);
    assert(gslot != NULL && gslot->pending_base == 0U &&
           gslot->pending.mask == (UINT32_C(1) << 5));

    /* seed only oids 33 and 39 in sender cache so only exact NACKs for 33 and
     * 39 (not stale old_base + 6 == 6) can produce repairs */
    uint8_t p33[64], p39[64];
    media_fill_pattern(p33, sizeof(p33), 0x9233U);
    media_fill_pattern(p39, sizeof(p39), 0x9239U);
    const uint64_t cache_oids[2] = {33U, 39U};
    const uint8_t *cache_bufs[2] = {p33, p39};
    for (size_t k = 0; k < 2U; k++) {
      moq_object_t obj = {.track_id = track,
                          .group_id = 0U,
                          .object_id = cache_oids[k],
                          .data = cache_bufs[k],
                          .size = sizeof(p33)};
      assert(transport_sent_cache_store(&tx->sent_cache, &obj, 1U, 1U,
                                        (uint16_t)sizeof(p33), true));
      sent_object_cache_t *ce =
          transport_sent_cache_find(&tx->sent_cache, &track, 0U, cache_oids[k]);
      assert(ce != NULL);
      ce->remaining_repair_symbols = 8U;
      assert(transport_sent_recipient_store(ce, rig->ep[0].conn->id, 1U));
    }

    /* mark oid 5 terminal in dedup so retire_due_objects skips it (5 s budget)
     * and missing_set32_send_nacks retires oid 5, refills gslot to [33..40],
     * and NACKs both oid 33 (bit 0) and oid 39 (bit 6) in the same tick */
    transport_dedup_mark_terminal(&sub_st->dedup, 0U, 5U);
    transport_stats_t tx_b, tx_a, rx_b, rx_a;
    assert(transport_get_stats(tx, &tx_b) && transport_get_stats(rx, &rx_b));
    dl_advance_time_pair(rig, 30ULL * MEDIA_MS);
    transport_recovery_tick(rx, transport_now_ms(rx));
    assert(transport_get_stats(rx, &rx_a));
    assert(rx_a.ep.repair_requests_sent == rx_b.ep.repair_requests_sent + 2U);
    assert(gslot->pending_base == 33U && gslot->pending.cursor == 7U);
    assert(!transport_recovery_was_retired(&sub_st->object_gap, 6U));

    media_rig_step_ms(rig, 15);
    assert(transport_get_stats(tx, &tx_a));
    assert(tx_a.ep.repair_rateless_requests_received ==
           tx_b.ep.repair_rateless_requests_received + 2U);
    assert(tx_a.ep.repair_cache_misses == tx_b.ep.repair_cache_misses);
    dl_assert_clean_link(rig, NULL, NULL);

    media_rig_destroy(rig);
  }

  /* part 3: drop staged datagrams on unavailable paths before OWD read */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig = dl_setup_track(
        19937U, 4U, &DL_POL_ZERO_CONF, MOQ_TRACK_VIDEO,
        MOQ_TRACK_FLAG_FEC_ENABLED, "dl-rev6-unavail-stage", &track);
    transport_t *tx = rig->ep[0].transport;
    transport_conn_t *conn = rig->ep[0].conn;

    uint8_t msg[600];
    media_fill_pattern(msg, sizeof(msg), 0x9300U);
    rig->nodes[0].blocked = true;
    dl_pub_sent(tx, track, 0U, 0U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                QLINQ_DEADLINE_MS(120));
    assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
    dl_pub_sent(tx, track, 0U, 1U, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
                QLINQ_DEADLINE_MS(120));
    assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
    assert(conn->dgram_stage_count == 1U);

    size_t slot = conn->dgram_stage_head;
    assert(conn->dgram_stage[slot].quic_path == 0U &&
           conn->dgram_stage[slot].deadline.expires_at_ns != 0U);
    assert(!quicly_is_path_available(conn->quic, 1U));
    conn->dgram_stage_path_counts[0]--;
    conn->dgram_stage_path_counts[1]++;
    conn->dgram_stage[slot].quic_path = 1U;

    uint64_t exp_before = dl_tx_wire_expired_count(rig->ep[0].transport);
    transport_flush_staged_datagrams(tx, conn);
    assert(conn->dgram_stage_count == 0U &&
           conn->dgram_stage_path_counts[1] == 0U);
    assert(dl_tx_wire_expired_count(rig->ep[0].transport) == exp_before);

    media_rig_destroy(rig);
  }
}

typedef struct {
  quicly_receive_datagram_frame_t super;
  quicly_receive_datagram_frame_t *orig;
  unsigned push_received;
  uint8_t expected_tag;
} rev7_dgram_tap_t;

static void rev7_on_dgram(quicly_receive_datagram_frame_t *self,
                          quicly_conn_t *conn, ptls_iovec_t payload) {
  rev7_dgram_tap_t *tap = (rev7_dgram_tap_t *)self;
  if (payload.len == 64U && payload.base[0] == 0xfeU &&
      payload.base[1] == tap->expected_tag) {
    tap->push_received++;
    return;
  }
  tap->orig->cb(tap->orig, conn, payload);
}

/* mixed quicly push-API DATAGRAM and 30 ms qlinq FEC record isolate on wire */
static void test_review7_mixed_push_and_pulled_fec_packet_isolation(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19941U, 5U, &DL_POL_ZERO_CONF, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "dl-rev7-push-pull", &track);
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[0].conn;

  rev7_dgram_tap_t tap = {.super = {rev7_on_dgram},
                          .orig = rx->quic_ctx.receive_datagram_frame};
  rx->quic_ctx.receive_datagram_frame = &tap.super;

  uint8_t msg[180];
  media_fill_pattern(msg, sizeof(msg), 0x9401U);

  for (unsigned use_conn_queue = 0; use_conn_queue < 2U; use_conn_queue++) {
    uint8_t raw_push[64];
    memset(raw_push, 0xa5, sizeof(raw_push));
    raw_push[0] = 0xfeU;
    raw_push[1] = (uint8_t)(0x10U + use_conn_queue);
    tap.expected_tag = raw_push[1];
    tap.push_received = 0;
    ptls_iovec_t push_vec = ptls_iovec_init(raw_push, sizeof(raw_push));

    uint64_t exp_before = dl_tx_wire_expired_count(rig->ep[0].transport);
    rig->nodes[0].blocked = true;
    if (use_conn_queue == 0U)
      quicly_send_datagram_frames_path(conn->quic, 0U, &push_vec, 1U);
    else
      quicly_send_datagram_frames(conn->quic, &push_vec, 1U);
    dl_pub_sent(tx, track, 0U, 10U + use_conn_queue, msg, sizeof(msg),
                QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(30));
    assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
    assert(tx->sockets[0].egress.count == 1U && conn->dgram_stage_count == 1U);

    media_rig_step_ms(rig, 90U);
    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 15U);

    assert(dl_tx_wire_expired_count(rig->ep[0].transport) == exp_before + 1U);
    assert(rig->delivered_count == 0U && tap.push_received == 1U);
  }

  rx->quic_ctx.receive_datagram_frame = tap.orig;
  media_rig_destroy(rig);
}

/* The entire audio datagram fits in less than one legacy header. A blocked
 * socket must retire its first RACK token and restamp the retry in place. */
static void test_compact_audio_socket_retry(void) {
  qlinq_repair_policy_t policy = DL_POL_REACTIVE_UNLIM;
  policy.present |= QLINQ_REPAIR_RACK;
  policy.rack_repair = true;
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19953, 4U, &policy, MOQ_TRACK_AUDIO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "compact-retry", &track);
  media_stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = media_filter_observe_staged;
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  const uint8_t msg[] = {1, 2, 3};
  uint64_t origin = transport_now_ns(tx);
  rig->nodes[0].blocked = true;
  dl_pub_sent(tx, track, 0, 7, msg, sizeof(msg), QLINQ_DEADLINE_FINITE,
              QLINQ_DEADLINE_MS(40));
  assert(conn->dgram_stage_count == 1);
  const transport_staged_dgram_t *row =
      &conn->dgram_stage[conn->dgram_stage_head];
  assert(row->len < QLINQ_WIRE_FEC_HEADER_SIZE && row->is_fec &&
         row->has_sub_generation);
  /* Inconsistent metadata would remove the optional budget during stamping. */
  assert(!transport_queue_datagram_on_quic_path_deadline(
      conn, 0, transport_datagram_payload_limit(conn, 0),
      ptls_iovec_init(row->data, row->len), 0, QLINQ_SCHEDULER_REASON_INITIAL,
      NULL, (transport_deadline_meta_t){.has_finite_record = true}));

  size_t slot = (size_t)(row->token & (TRANSPORT_RACK_RING_CAP - 1U));
  assert(transport_drive_tick(tx, origin));
  assert(conn->rack_ring[slot].active && conn->rack_ring[slot].object_id == 7);
  media_rig_step_ms(rig, 7);
  rig->nodes[0].blocked = false;
  media_rig_step_ms(rig, 10);
  assert(!conn->rack_ring[slot].active && conn->rack_ring_active_count == 0);
  assert(obs.count == 1 && obs.seen_send_ns[0] >= origin + 7U * MEDIA_MS);
  assert(obs.seen_send_ns[0] + obs.seen_budgets[0] * MEDIA_US ==
         origin + 40U * MEDIA_MS);
  assert(rig->delivered_count == 1);
  media_assert_delivered(rig, 0, msg, sizeof(msg));
  media_rig_destroy(rig);
}

/* a retained finite row must never migrate to a new incarnation of the same
 * physical socket when backpressure clears */
static void test_retained_deadline_socket_incarnation(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig = dl_setup_track(
      19949, 4U, &DL_POL_ZERO_CONF, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
      "retained-incarnation", &track);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  tx->drive_host.supports_egress_confinement = true;
  transport_local_path_t *socket = &tx->sockets[0];
  socket->uplink_id = 0;
  socket->egress_confined = true;
  qlinq_route_policy_t route = {
      .enabled = true, .allowed_uplinks = 1, .tag = 38};
  uint64_t alias;
  assert(transport_subscriptions_find_id(&conn->send_subscriptions, &track,
                                         &alias) == 0);
  uint8_t packet[QLINQ_WIRE_FEC_HEADER_SIZE + 24U];
  uint64_t origin = transport_now_ns(tx);
  media_encode_fec_dgram(packet, sizeof(packet), alias, 9, 0, 0, 1, false, 0,
                         origin, 200000);
  rig->nodes[0].blocked = true;
  size_t limit = transport_datagram_payload_limit(conn, 0);
  assert(transport_queue_datagram_on_quic_path_deadline(
      conn, 0, limit, ptls_iovec_init(packet, sizeof(packet)), 38,
      QLINQ_SCHEDULER_REASON_INITIAL, &route,
      (transport_deadline_meta_t){.origin_time_ns = origin,
                                  .expires_at_ns = origin + 200U * MEDIA_MS}));
  assert(transport_drive_tick(tx, media_rig_node_time_ns(rig, 0)));
  bool held = false;
  for (size_t i = 0; i < socket->egress.count; i++) {
    size_t slot = (socket->egress.head + i) % socket->egress.capacity;
    const transport_egress_meta_t *meta = &socket->egress.packets[slot].meta;
    if (meta->work_id == 38) {
      assert(meta->fec_size == sizeof(packet) &&
             meta->route_policy.tag == route.tag &&
             meta->socket_incarnation == socket->incarnation &&
             meta->uplink_id == 0);
      held = true;
    }
  }
  assert(held);
  uint64_t dropped = socket->egress.packets_dropped;
  socket->incarnation++;
  rig->nodes[0].blocked = false;
  media_rig_step_ms(rig, 20);
  assert(socket->egress.packets_dropped == dropped + 1U);
  assert(conn->dgram_stage_count == 0 && rig->delivered_count == 0);
  socket->incarnation--;
  media_rig_destroy(rig);
}

static unsigned collection_reads;

static uint64_t fec_collection_clock(void *p) {
  sim_node_t *node = p;
  /* The sixth clock read falls inside path collection for this FEC frame. */
  if (++collection_reads == 6)
    node->network->now_ns += MEDIA_MS;
  return node->network->now_ns;
}

static qlinq_scheduler_result_t
delayed_use_default(void *ctx, qlinq_endpoint_t *e,
                    const qlinq_scheduler_datagram_input_t *in,
                    qlinq_scheduler_datagram_plan_t *out) {
  (void)e;
  (void)out;
  assert(in->remaining_budget_us == 47000);
  ((media_sim_rig_t *)ctx)->net.now_ns += MEDIA_MS;
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

static void test_fec_deadline_after_delay(bool scheduler_delay) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19717, 15U, NULL, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "rl-tight", &track);
  transport_t *t = rig->ep[0].transport;
  assert(transport_mock_path_state(t, 0, 200000, 15.0f, 0.15f));
  uint8_t frame[3000];
  media_fill_pattern(frame, sizeof(frame), 501U);
  media_drop_sym_filter_t fctx;
  dl_arm_drop_sym0(rig, &fctx, true, false);
  collection_reads = 0;
  /* At 46 ms remaining, a repair round trip would miss the deadline. */
  uint64_t start = rig->net.now_ns;
  if (scheduler_delay) {
    t->scheduler_ops =
        (qlinq_scheduler_ops_t){.version = QLINQ_SCHEDULER_OPS_VERSION,
                                .struct_size = sizeof(qlinq_scheduler_ops_t),
                                .name = "fallback",
                                .capabilities = QLINQ_SCHEDULER_CAP_RATELESS,
                                .plan_datagram = delayed_use_default};
    t->has_scheduler_ops = true;
    t->scheduler_user_data = rig;
    t->drive_host.monotonic_ns = media_sim_now_ns;
  } else {
    t->drive_host.monotonic_ns = fec_collection_clock;
  }
  int rc = media_pub_ex_deadline(t, track, 0, 0, frame, sizeof(frame),
                                 QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(47));
  t->drive_host.monotonic_ns = NULL;
  transport_stats_t tx;
  assert(transport_get_stats(t, &tx));
  assert(rc == QLINQ_SEND_SENT);
  assert(rig->net.now_ns == start + MEDIA_MS);
  assert(tx.ep.proactive_parity_symbols_sent >= 1);
  media_rig_step_ms(rig, 46);
  assert(rig->delivered_count == 1 && fctx.dropped);
  media_rig_destroy(rig);
}

typedef struct {
  uint32_t rng;
  unsigned drop_per_thousand;
  unsigned dropped;
  bool drop_next_sym0;
  uint64_t drop_target_oid;
} jitter_loss_filter_t;

static bool jitter_loss_filter(media_sim_rig_t *rig,
                               const qlinq_wire_fec_header_t *hdr,
                               ptls_iovec_t payload) {
  (void)payload;
  jitter_loss_filter_t *ctx = rig->filter_ctx;
  if (ctx->drop_next_sym0 && hdr->object_id == ctx->drop_target_oid &&
      hdr->symbol_index == 0U &&
      (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) == 0U) {
    ctx->drop_next_sym0 = false;
    ctx->dropped++;
    return false;
  }
  if (ctx->drop_per_thousand > 0U &&
      (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) == 0U) {
    uint32_t x = ctx->rng ? ctx->rng : 0x9e3779b9U;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    ctx->rng = x;
    if ((x % 1000U) < ctx->drop_per_thousand) {
      ctx->dropped++;
      return false;
    }
  }
  return true;
}

static void test_rateless_jitter_reordering_and_recovery(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19791, 22U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-jitter-repro", &track);
  rig->fwd_delay_ns = 22U * MEDIA_MS;
  rig->rev_delay_ns = 22U * MEDIA_MS;
  rig->fwd_jitter_ns = 4U * MEDIA_MS;
  rig->rev_jitter_ns = 4U * MEDIA_MS;
  rig->jitter_rng = 0x13579bdfU;

  uint8_t frame[12000];
  media_fill_pattern(frame, sizeof(frame), 777U);

  /* 1. zero-loss jitter (22 ms OWD +/- 4 ms): adaptive reordering grace
   * eliminates spurious NACK storms */
  transport_stats_t rx0, rx1, tx0, tx1;
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  assert(transport_get_stats(rig->ep[0].transport, &tx0));

  for (uint64_t f = 0; f < 40U; f++) {
    media_pub_deadline(rig->ep[0].transport, track, 1, f, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(150));
    media_rig_step_ms(rig, 50);
  }
  media_rig_step_ms(rig, 150);

  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  uint64_t nacks = rx1.ep.repair_requests_sent - rx0.ep.repair_requests_sent;
  uint64_t repair_bytes =
      tx1.ep.reactive_repair_bytes_sent - tx0.ep.reactive_repair_bytes_sent;
  int64_t learned_ms =
      transport_recovery_fast_gap_delay_ms(rig->ep[1].conn, 0U);
  assert(rig->delivered_count == 40U);
  assert(nacks <= 1U && repair_bytes <= 4096U);
  assert(learned_ms >= 8 && learned_ms <= 20);

  /* 2. jitter + 1% real packet drops: recover all frames with low overhead */
  media_rig_clear_deliveries(rig);
  jitter_loss_filter_t lctx = {.rng = 0x51a7c3d1U, .drop_per_thousand = 10U};
  rig->filter = jitter_loss_filter;
  rig->filter_ctx = &lctx;
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  assert(transport_get_stats(rig->ep[0].transport, &tx0));

  for (uint64_t f = 40U; f < 80U; f++) {
    media_pub_deadline(rig->ep[0].transport, track, 1, f, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(150));
    media_rig_step_ms(rig, 50);
  }
  media_rig_step_ms(rig, 150);

  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  uint64_t loss_nacks =
      rx1.ep.repair_requests_sent - rx0.ep.repair_requests_sent;
  uint64_t loss_repair_bytes =
      tx1.ep.reactive_repair_bytes_sent - tx0.ep.reactive_repair_bytes_sent;
  uint64_t loss_source_bytes =
      tx1.ep.proactive_source_bytes_sent - tx0.ep.proactive_source_bytes_sent;
  assert(lctx.dropped >= 2U);
  assert(rig->delivered_count == 40U);
  assert(loss_nacks >= 1U && loss_nacks <= lctx.dropped + 4U);
  assert(loss_repair_bytes * 10U < loss_source_bytes);

  /* 3. tight-but-viable deadline (74 ms on 44 ms RTT): clamp learned grace so
   * a dropped symbol still triggers repair before viability runs out */
  media_rig_clear_deliveries(rig);
  lctx.drop_per_thousand = 0U;
  lctx.drop_next_sym0 = true;
  lctx.drop_target_oid = 80U;
  rig->fwd_jitter_ns = 0U;
  rig->rev_jitter_ns = 0U;
  /* learned_ms is still ~10 ms; 74 ms budget - 22 ms OWD = 52 ms rem (~7 ms
   * slack above 44 ms RTT), so waiting the full 10 ms would miss the window */
  assert(transport_recovery_fast_gap_delay_ms(rig->ep[1].conn, 0U) >= 8);
  media_pub_deadline(rig->ep[0].transport, track, 1, 80U, frame, sizeof(frame),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(74));
  media_rig_step_ms(rig, 90);
  assert(!lctx.drop_next_sym0);
  assert(rig->delivered_count == 1U);

  /* 4. once jitter stops, learned reordering grace decays back to 1..4 ms */
  rig->filter = NULL;
  rig->filter_ctx = NULL;
  media_rig_step_ms(rig, 5500);
  int64_t decayed_ms =
      transport_recovery_fast_gap_delay_ms(rig->ep[1].conn, 0U);
  assert(decayed_ms >= 1 && decayed_ms <= 4);

  media_rig_destroy(rig);
}

static void test_rateless_nack_and_rack_dedup(void) {
  qlinq_repair_policy_t pol = DL_POL_REACTIVE_UNLIM;
  pol.present |= QLINQ_REPAIR_RACK;
  pol.rack_repair = true;
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19793, 25U, &pol, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-rl-dedup", &track);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = rig->ep[0].conn;
  transport_conn_t *rx_conn = rig->ep[1].conn;
  uint64_t alias = 0;
  assert(transport_subscriptions_find_id(&tx_conn->send_subscriptions, &track,
                                         &alias) == 0);
  const transport_subscription_state_t *sub =
      transport_subscriptions_get_state(&tx_conn->send_subscriptions, alias);
  assert(sub != NULL);

  uint8_t frame[8000];
  media_fill_pattern(frame, sizeof(frame), 901U);

  /* 1. duplicate rateless NACK and RACK within dedup window (~50 ms RTT) are
   * suppressed */
  media_pub_deadline(tx, track, 1, 0, frame, sizeof(frame),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(400));
  media_rig_step_ms(rig, 60);
  uint64_t base_rl = tx->stats.ep.repair_rateless_symbols_sent;
  assert(transport_recovery_send_nack(rx_conn, alias, 1, 0, NULL, 3U, false));
  media_rig_step_ms(rig, 28);
  assert(tx->stats.ep.repair_rateless_symbols_sent == base_rl + 3U);

  uint64_t before_rack = tx->stats.ep.repair_symbols_sent;
  transport_protocol_on_rack_loss(tx_conn, alias, sub->generation, 1, 0, 0,
                                  false);
  assert(tx->stats.ep.repair_symbols_sent == before_rack);

  assert(transport_recovery_send_nack(rx_conn, alias, 1, 0, NULL, 3U, false));
  media_rig_step_ms(rig, 28);
  assert(tx->stats.ep.repair_rateless_symbols_sent == base_rl + 3U);

  /* 2. incremental rateless NACK within dedup window sends only the delta */
  media_pub_deadline(tx, track, 1, 1, frame, sizeof(frame),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(400));
  media_rig_step_ms(rig, 60);
  uint64_t base_rl1 = tx->stats.ep.repair_rateless_symbols_sent;
  uint64_t base_all1 = tx->stats.ep.repair_symbols_sent;
  assert(transport_recovery_send_nack(rx_conn, alias, 1, 1, NULL, 3U, false));
  media_rig_step_ms(rig, 28);
  assert(tx->stats.ep.repair_rateless_symbols_sent == base_rl1 + 3U);
  assert(transport_recovery_send_nack(rx_conn, alias, 1, 1, NULL, 5U, false));
  media_rig_step_ms(rig, 28);
  assert(tx->stats.ep.repair_rateless_symbols_sent == base_rl1 + 5U);
  assert(tx->stats.ep.repair_symbols_sent == base_all1 + 5U);

  /* 3. RACK fires first on object 2 -> rateless NACK deducts RACK count */
  media_pub_deadline(tx, track, 1, 2, frame, sizeof(frame),
                     QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(400));
  media_rig_step_ms(rig, 60);
  uint64_t base_rl2 = tx->stats.ep.repair_rateless_symbols_sent;
  uint64_t base_all2 = tx->stats.ep.repair_symbols_sent;
  transport_protocol_on_rack_loss(tx_conn, alias, sub->generation, 1, 2, 0,
                                  false);
  assert(tx->stats.ep.repair_symbols_sent == base_all2 + 1U);
  assert(transport_recovery_send_nack(rx_conn, alias, 1, 2, NULL, 3U, false));
  media_rig_step_ms(rig, 28);
  assert(tx->stats.ep.repair_rateless_symbols_sent == base_rl2 + 2U);

  /* 4. after dedup window elapses, a fresh rateless NACK sends normally */
  media_rig_step_ms(rig, 60);
  assert(transport_recovery_send_nack(rx_conn, alias, 1, 2, NULL, 2U, false));
  media_rig_step_ms(rig, 28);
  assert(tx->stats.ep.repair_rateless_symbols_sent == base_rl2 + 4U);

  media_rig_destroy(rig);
}

static void test_rx_reorder_poll_stall_guard(void) {
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19795, 10U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_VIDEO,
                     MOQ_TRACK_FLAG_FEC_RATELESS, "dl-poll-stall", &track);
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *rx_conn = rig->ep[1].conn;
  uint64_t now_ns = transport_now_ns(rx);
  /* direct helper verification */
  rx->rx_stall_ns = 25U * MEDIA_MS;
  assert(transport_rx_reorder_obs_ns(rx, now_ns + 25U * MEDIA_MS) == now_ns);
  rx->rx_stall_ns = 0;
  assert(transport_rx_reorder_obs_ns(rx, now_ns + 25U * MEDIA_MS) ==
         now_ns + 25U * MEDIA_MS);

  /* send a reordered frame with rx_stall_ns simulating a 25 ms host stall:
   * delay <= stall must not inflate learned reordering grace */
  rig->fwd_delay_ns = 10U * MEDIA_MS;
  rig->rev_delay_ns = 10U * MEDIA_MS;
  rig->fwd_jitter_ns = 4U * MEDIA_MS;
  rig->jitter_rng = 0x2468ace1U;
  rx->rx_stall_ns = 25U * MEDIA_MS;

  uint8_t frame[12000];
  media_fill_pattern(frame, sizeof(frame), 515U);
  for (uint64_t f = 0; f < 10U; f++) {
    media_pub_deadline(rig->ep[0].transport, track, 1, f, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(150));
    media_rig_step_ms(rig, 30);
  }
  media_rig_step_ms(rig, 80);
  assert(transport_rx_reorder_window_us(&rx_conn->rx_telemetry[0],
                                        transport_now_ns(rx)) == 0U);

  /* clear stall: real network jitter is learned normally */
  rx->rx_stall_ns = 0;
  for (uint64_t f = 10U; f < 25U; f++) {
    media_pub_deadline(rig->ep[0].transport, track, 1, f, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(150));
    media_rig_step_ms(rig, 30);
  }
  media_rig_step_ms(rig, 80);
  assert(transport_rx_reorder_window_us(&rx_conn->rx_telemetry[0],
                                        transport_now_ns(rx)) >= 4000U);

  media_rig_destroy(rig);
}

typedef struct {
  uint64_t target_oid;
  bool drop_sym0;
  bool drop_last_sym;
  unsigned dropped;
} prefix_tail_drop_ctx_t;

static bool prefix_tail_drop_filter(media_sim_rig_t *rig,
                                    const qlinq_wire_fec_header_t *hdr,
                                    ptls_iovec_t payload) {
  (void)payload;
  prefix_tail_drop_ctx_t *ctx = rig->filter_ctx;
  if (hdr->object_id != ctx->target_oid ||
      (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0)
    return true;
  if (ctx->drop_sym0 && hdr->symbol_index == 0U) {
    ctx->drop_sym0 = false;
    ctx->dropped++;
    return false;
  }
  if (ctx->drop_last_sym && hdr->data_symbols > 0U &&
      hdr->symbol_index + 1U == hdr->data_symbols) {
    ctx->drop_last_sym = false;
    ctx->dropped++;
    return false;
  }
  return true;
}

static void test_rack_retransmit_and_tail_nack_edge_cases(void) {
  /* 1. restamped RACK systematic retransmit must not poison reorder grace */
  {
    qlinq_repair_policy_t pol = DL_POL_REACTIVE_UNLIM;
    pol.present |= QLINQ_REPAIR_RACK;
    pol.rack_repair = true;
    moq_track_id_t track;
    media_sim_rig_t *rig =
        dl_setup_track(19797, 15U, &pol, MOQ_TRACK_VIDEO,
                       MOQ_TRACK_FLAG_FEC_RATELESS, "dl-rack-nopoison", &track);
    prefix_tail_drop_ctx_t dctx = {.target_oid = 0U, .drop_sym0 = true};
    rig->filter = prefix_tail_drop_filter;
    rig->filter_ctx = &dctx;

    uint8_t frame[10000];
    media_fill_pattern(frame, sizeof(frame), 601U);
    media_pub_deadline(rig->ep[0].transport, track, 1, 0, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(200));
    media_rig_step_ms(rig, 80);
    assert(dctx.dropped == 1U && rig->delivered_count == 1U);
    assert(transport_rx_reorder_window_us(
               &rig->ep[1].conn->rx_telemetry[0],
               transport_now_ns(rig->ep[1].transport)) == 0U);
    media_rig_destroy(rig);
  }

  /* 2. prefix-only NACK must not stall an un-NACKed tail symbol for a full
   * retry_nack_delay_ms (80 ms RTT) on a non-framed video block */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig =
        dl_setup_track(19798, 40U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_VIDEO,
                       MOQ_TRACK_FLAG_FEC_RATELESS, "dl-prefix-tail", &track);
    prefix_tail_drop_ctx_t dctx = {
        .target_oid = 0U, .drop_sym0 = true, .drop_last_sym = true};
    rig->filter = prefix_tail_drop_filter;
    rig->filter_ctx = &dctx;

    uint8_t frame[10000];
    media_fill_pattern(frame, sizeof(frame), 602U);
    /* 40 ms OWD + 20 ms tail NACK + 80 ms RTT = 140 ms; waiting a full 80 ms
     * retry after the 4 ms prefix NACK would take 204 ms and miss 170 ms */
    media_pub_deadline(rig->ep[0].transport, track, 1, 0, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(170));
    media_rig_step_ms(rig, 175);
    assert(dctx.dropped == 2U && rig->delivered_count == 1U);
    media_rig_destroy(rig);
  }

  /* 3. pure tail loss (!gap_opened) clamps learned reordering grace against a
   * tight playout deadline */
  {
    moq_track_id_t track;
    media_sim_rig_t *rig =
        dl_setup_track(19799, 20U, &DL_POL_REACTIVE_UNLIM, MOQ_TRACK_VIDEO,
                       MOQ_TRACK_FLAG_FEC_RATELESS, "dl-tail-clamp", &track);
    transport_rx_reorder_observe(&rig->ep[1].conn->rx_telemetry[0], 40000U,
                                 transport_now_ns(rig->ep[1].transport));
    assert(transport_recovery_fast_gap_delay_ms(rig->ep[1].conn, 0U) == 50);

    prefix_tail_drop_ctx_t dctx = {.target_oid = 0U, .drop_last_sym = true};
    rig->filter = prefix_tail_drop_filter;
    rig->filter_ctx = &dctx;

    uint8_t frame[10000];
    media_fill_pattern(frame, sizeof(frame), 603U);
    /* 20 ms OWD + 20 ms base tail wait + 40 ms RTT = 80 ms <= 95 ms; waiting
     * the unclamped 50 ms reorder grace would take 110 ms and miss 95 ms */
    media_pub_deadline(rig->ep[0].transport, track, 1, 0, frame, sizeof(frame),
                       QLINQ_DEADLINE_FINITE, QLINQ_DEADLINE_MS(95));
    media_rig_step_ms(rig, 100);
    assert(dctx.dropped == 1U && rig->delivered_count == 1U);
    media_rig_destroy(rig);
  }
}

static uint64_t fanout_clock(void *context) {
  return sim_node_time_ns(context);
}

static qlinq_scheduler_result_t
fanout_default_plan(void *user_data, qlinq_endpoint_t *endpoint,
                    const qlinq_scheduler_datagram_input_t *input,
                    qlinq_scheduler_datagram_plan_t *plan) {
  (void)user_data;
  (void)endpoint;
  (void)input;
  (void)plan;
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

static void delay_fanout_commit(void *user_data, qlinq_endpoint_t *endpoint,
                                const qlinq_scheduler_outcome_t *outcome) {
  (void)endpoint;
  media_sim_rig_t *rig = *(media_sim_rig_t **)user_data;
  if (rig && outcome->kind == QLINQ_SCHEDULER_OUTCOME_COMMITTED)
    rig->net.now_ns += 30U * MEDIA_MS;
}

static void test_expiry_between_subscribers(void) {
  media_sim_rig_t *rig = NULL;
  qlinq_scheduler_ops_t ops = {.version = QLINQ_SCHEDULER_OPS_VERSION,
                               .struct_size = sizeof(ops),
                               .name = "delayed commit",
                               .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM,
                               .plan_datagram = fanout_default_plan,
                               .on_outcome = delay_fanout_commit};
  rig = media_rig_create_path(19939, 1472, 0, false, false, 0, 0, &ops, &rig);
  moq_track_id_t track = transport_test_track(MOQ_TRACK_VIDEO, 0, "fanout");
  dl_subscribe(rig, track);
  fixture_endpoint_t *second =
      media_rig_add_client(rig, "127.0.0.3", 1472, &track);
  assert(transport_subscribe(second->transport, track));
  media_rig_step_ms(rig, 100);
  assert(rig->ep[0].subscriptions == 2);

  transport_t *tx = rig->ep[0].transport;
  tx->drive_host.monotonic_ns = fanout_clock;
  const uint8_t record[80] = {0};
  uint64_t start = rig->net.now_ns;
  uint64_t expired = tx->stats.ep.publish_expired_before_wire;
  assert(media_pub_ex_deadline(tx, track, 1, 1, record, sizeof(record),
                               QLINQ_DEADLINE_FINITE,
                               QLINQ_DEADLINE_MS(20)) == QLINQ_SEND_PARTIAL);
  assert(rig->net.now_ns == start + 30U * MEDIA_MS);
  assert(tx->stats.ep.publish_expired_before_wire == expired + 1U);
  media_rig_destroy(rig);
}

/* simulate 250 us spent admitting the first subscriber */
static uint64_t clock_after_first_peer(void *context) {
  const sim_node_t *node = context;
  return node->network->now_ns +
         (node->transport->conns[0]->dgram_stage_count ? 250 * MEDIA_US : 0);
}

static void test_unlimited_rate_fanout(void) {
  sim_network_t net = {.now_ns = 1000 * MEDIA_MS};
  sim_node_t nodes[3] = {0};
  fixture_endpoint_t ep[3] = {{.server = true}};
  const char *server[] = {"127.0.0.1", "127.0.0.4"};
  const char *local[] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  moq_track_id_t track = transport_test_track(MOQ_TRACK_VIDEO, 0, "rate");
  for (int i = 0; i < 3; i++) {
    transport_drive_host_t host = sim_host(&nodes[i], &net);
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19939, local[i], i == 0 ? server[1] : NULL,
        i == 0 ? NULL : server[i - 1], NULL, fixture_event, &ep[i]);
    cfg.drive_host = &host;
    cfg.ep.limits.max_udp_payload_bytes = 1472;
    nodes[i].transport = ep[i].transport = transport_drive_create(&cfg);
    assert(ep[i].transport);
    if (i == 0)
      continue;
    for (int j = 0; j < 1000 && !ep[i].authenticated; j++)
      sim_advance(&net, MEDIA_MS);
    assert(ep[i].authenticated && transport_subscribe(ep[i].transport, track));
    for (int j = 0; j < 100; j++)
      sim_advance(&net, MEDIA_MS);
    assert(ep[0].subscriptions == (size_t)i);
  }
  transport_t *tx = ep[0].transport;
  assert(tx->socket_count == 2 && !tx->has_scheduler_ops);
  assert(!tx->conns[0]->dgram_stage_count && !tx->conns[1]->dgram_stage_count);
  uint8_t uplink = tx->sockets[1].uplink_id;
  assert(uplink != tx->sockets[0].uplink_id && uplink < TRANSPORT_MAX_PATHS);
  tx->uplink_policies[uplink].max_bytes_per_second = 8000000;
  transport_egress_t *egress = &tx->sockets[1].egress;
  transport_egress_set_rate_limit(egress, 8000000, 2048);
  assert(transport_rate_bucket_can_send(egress->rate_bucket, net.now_ns, 2048));
  transport_rate_bucket_consume(egress->rate_bucket, 2048);
  tx->drive_host.monotonic_ns = clock_after_first_peer;
  const uint8_t record[80] = {0};
  qlinq_send_result_t result = media_pub_ex_deadline(
      tx, track, 1, 1, record, sizeof(record), QLINQ_DEADLINE_NONE, 0);
  assert(result == QLINQ_SEND_SENT);
  assert(tx->conns[0]->dgram_stage_count == 1);
  assert(tx->conns[1]->dgram_stage_count == 1);
  assert(tx->conns[1]->admission_retry_at_ns == 0);
  tx->drive_host.monotonic_ns = NULL;
  for (int i = 2; i >= 0; i--)
    transport_destroy(ep[i].transport);
}

/* exercise insertion and ACK lookup through the native scheduler callbacks */
static void rack_test_insert(media_sim_rig_t *rig, moq_track_id_t track,
                             uint64_t token) {
  transport_conn_t *conn = rig->ep[0].conn;
  const uint8_t msg[] = {1, 2, 3};
  dl_pub_sent(rig->ep[0].transport, track, 0, token, msg, sizeof(msg),
              QLINQ_DEADLINE_NONE, 0);
  assert(conn->dgram_stage_count == 1);
  transport_staged_dgram_t *d = &conn->dgram_stage[conn->dgram_stage_head];
  assert(d->is_fec && d->has_sub_generation);
  d->token = token;
  d->in_flight_pkt = true;
  quicly_datagram_packetized_t record = {.token = token};
  tq_datagram_scheduler.commit(&tq_datagram_scheduler, conn->quic, 0, &record,
                               1);
  assert(conn->dgram_stage_count == 0);
}

static void rack_test_ack(transport_conn_t *conn, uint64_t token) {
  size_t before = conn->rack_ring_active_count;
  tq_datagram_scheduler.on_acked(&tq_datagram_scheduler, conn->quic, 0, token,
                                 QUICLY_SENTMAP_EVENT_ACKED);
  assert(conn->rack_ring_active_count == before - 1);
}

static void test_rack_hash_deletion(void) {
  qlinq_repair_policy_t policy = DL_POL_REACTIVE_UNLIM;
  policy.present |= QLINQ_REPAIR_RACK;
  policy.rack_repair = true;
  moq_track_id_t track;
  media_sim_rig_t *rig =
      dl_setup_track(19938, 4U, &policy, MOQ_TRACK_AUDIO,
                     MOQ_TRACK_FLAG_FEC_ENABLED, "rack-hash", &track);
  transport_conn_t *conn = rig->ep[0].conn;
  const size_t cap = TRANSPORT_RACK_RING_CAP;
  for (size_t i = 1; i <= cap; i++)
    rack_test_insert(rig, track, i);
  assert(conn->rack_ring_active_count == cap);
  assert(conn->rack_ring_displaced_count == 0);
  for (size_t i = 1; i <= cap; i++) {
    rack_test_ack(conn, i);
    assert(conn->rack_ring_displaced_count == 0);
  }
  /* wrapped collisions and duplicate replacement */
  rack_test_insert(rig, track, cap - 1);
  rack_test_insert(rig, track, 2 * cap - 1);
  rack_test_insert(rig, track, 3 * cap - 1);
  rack_test_insert(rig, track, 2 * cap - 1);
  assert(conn->rack_ring_active_count == 3);
  assert(conn->rack_ring_displaced_count == 2);
  rack_test_ack(conn, cap - 1);
  assert(conn->rack_ring_displaced_count == 1);
  rack_test_ack(conn, 3 * cap - 1);
  assert(conn->rack_ring_displaced_count == 0);
  rack_test_ack(conn, 2 * cap - 1);
  rack_test_insert(rig, track, 7);
  rack_test_insert(rig, track, cap + 7);
  assert(conn->rack_ring_displaced_count == 1);
  tq_datagram_scheduler.discard_path(&tq_datagram_scheduler, conn->quic,
                                     SIZE_MAX);
  assert(conn->rack_ring_active_count == 0);
  assert(conn->rack_ring_displaced_count == 0);
  media_rig_destroy(rig);
}

int main(void) {
  test_rack_hash_deletion();
  test_unlimited_rate_fanout();
  test_expiry_between_subscribers();
  test_fec_deadline_after_delay(false);
  test_fec_deadline_after_delay(true);
  test_compact_audio_socket_retry();
  test_retained_deadline_socket_incarnation();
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
  test_review6_recovery_refill_frontier_and_unavailable_stage();
  test_review7_mixed_push_and_pulled_fec_packet_isolation();
  test_rateless_jitter_reordering_and_recovery();
  test_rateless_nack_and_rack_dedup();
  test_rx_reorder_poll_stall_guard();
  test_rack_retransmit_and_tail_nack_edge_cases();
  puts("===MEDIA DEADLINES OK===");
  return 0;
}
