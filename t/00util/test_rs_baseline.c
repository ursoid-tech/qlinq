/* baseline measurement and verification for RS media path */
#include "media_sim_fixture.h"

#include <inttypes.h>
#include <stdio.h>

static const qlinq_repair_policy_t RSB_POL_CAP10 = {
    .present = QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_CONFIDENCE,
    .max_initial_extra_percent = 10U,
    .proactive_confidence = 95U};

static const qlinq_repair_policy_t RSB_POL_MIN1 = {
    .present = QLINQ_REPAIR_MIN_INITIAL | QLINQ_REPAIR_MAX_INITIAL_EXTRA,
    .min_initial_parity_symbols = 1U,
    .max_initial_extra_percent = 100U};

static const qlinq_repair_policy_t RSB_POL_MIN1_CONF95 = {
    .present = QLINQ_REPAIR_MIN_INITIAL | QLINQ_REPAIR_MAX_INITIAL_EXTRA |
               QLINQ_REPAIR_CONFIDENCE,
    .min_initial_parity_symbols = 1U,
    .max_initial_extra_percent = 100U,
    .proactive_confidence = 95U};

static const qlinq_repair_policy_t RSB_POL_REACTIVE_ONLY = {
    .present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_MAX_EXTRA |
               QLINQ_REPAIR_REACTIVE,
    .proactive_confidence = 0U,
    .max_extra_percent = 100U,
    .reactive_repair = true};

static const qlinq_repair_policy_t RSB_POL_REACTIVE_CAP10 = {
    .present = QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA |
               QLINQ_REPAIR_REACTIVE,
    .max_initial_extra_percent = 10U,
    .max_extra_percent = 100U,
    .reactive_repair = true};

static const qlinq_repair_policy_t RSB_POL_UNCODED = {
    .present = QLINQ_REPAIR_CONFIDENCE, .proactive_confidence = 0U};

static media_sim_rig_t *rsb_create_rig_cc(uint16_t port, uint64_t owd_ns,
                                          uint32_t initial_cwnd_pkts,
                                          qlinq_congestion_control_t cc) {
  media_sim_opts_t opts = {.port = port,
                           .fwd_delay_ns = owd_ns,
                           .rev_delay_ns = owd_ns,
                           .max_udp_payload = 1472U,
                           .max_fec_record_bytes =
                               TRANSPORT_MAX_FEC_OBJECT_SIZE,
                           .repair_limits_high = true,
                           .initial_cwnd_packets = initial_cwnd_pkts,
                           .congestion_control = cc,
                           .loss_rng = 0x13572468U,
                           .wire_obs = true,
                           .rx_fec_obs = true,
                           .skip_delivery_log = true,
                           .post_auth_ms = 80U};
  return media_rig_create_opts(&opts);
}

static media_sim_rig_t *
rsb_setup_track(uint16_t port, uint64_t owd_ns, uint32_t cwnd,
                const qlinq_repair_policy_t *pol, moq_track_type_t type,
                const char *name, unsigned settle_ms, moq_track_id_t *out_trk) {
  media_sim_rig_t *rig =
      rsb_create_rig_cc(port, owd_ns, cwnd, QLINQ_CC_DEFAULT);
  if (pol)
    media_set_policy_pair(rig, pol);
  *out_trk = transport_test_track(type, MOQ_TRACK_FLAG_FEC_ENABLED, name);
  media_rig_subscribe_ex(rig, *out_trk, settle_ms);
  return rig;
}

static qlinq_send_result_t
rsb_pub_stamped(media_sim_rig_t *rig, moq_track_id_t trk, uint64_t gid,
                uint64_t oid, uint32_t seq, uint8_t *buf, size_t len,
                qlinq_deadline_mode_t mode, uint64_t budget_us) {
  media_stamp_payload(buf, len, seq, rig->net.now_ns,
                      mode == QLINQ_DEADLINE_FINITE ? budget_us * MEDIA_US
                                                    : 0U);
  return media_pub_ex(rig->ep[0].transport, trk, gid, oid, buf, len, mode,
                      budget_us);
}

static void rsb_publish_warmup_burst(media_sim_rig_t *rig, moq_track_id_t trk,
                                     size_t rec_len, unsigned count,
                                     uint64_t budget_us, unsigned step_ms,
                                     unsigned settle_ms, int expected_res) {
  uint8_t *buf = malloc(rec_len);
  assert(buf != NULL);
  for (unsigned w = 0U; w < count; w++) {
    qlinq_send_result_t sr = rsb_pub_stamped(rig, trk, 0U, w, w, buf, rec_len,
                                             QLINQ_DEADLINE_FINITE, budget_us);
    if (expected_res >= 0)
      assert(sr == (qlinq_send_result_t)expected_res);
    media_rig_step_ms(rig, step_ms);
  }
  if (settle_ms > 0U)
    media_rig_step_ms(rig, settle_ms);
  media_reset_rx_tracks(rig);
  free(buf);
}

/* verify 0 ms systematic hold, finite-deadline open-block coalescing, and
 * deadline-clamped T_block */
static void test_immediate_systematic_emission(void) {
  printf("\n=== 1. IMMEDIATE SYSTEMATIC EMISSION & BLOCK TIMING ===\n");
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19100, 10ULL * MEDIA_MS, 64U, NULL, MOQ_TRACK_DATA,
                        "rs-open-sparse", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_stats_t s0, s1, s2, rx_s;
    assert(transport_get_stats(tx, &s0));

    uint8_t rec[200];
    rig->measure_active = true;
    media_arm_hold_timer(rig, 0U, rig->net.now_ns);
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(transport_get_stats(tx, &s1));

    assert(rig->obs.emitted_sys_syms == 1U && rig->obs.emitted_par_syms == 0U);
    assert(rig->obs.max_sys_hold_ns == 0U && !rig->obs.awaiting_first_wire);
    assert(tx->pending_group.size > 0U);

    media_rig_step_ms(rig, 3U);
    assert(transport_get_stats(tx, &s2));
    assert(tx->pending_group.size == 0U);

    media_rig_step_ms(rig, 7U);
    assert(transport_get_stats(rig->ep[1].transport, &rx_s));
    assert(rig->rx_tracks[0].on_time == 1U &&
           rx_s.ep.early_records_delivered == 1U);
    assert(rig->rx_tracks[0].max_lat_ns == 10ULL * MEDIA_MS);
    printf("  grouped sparse 200B: hold=0.000ms open_at_0ms=1 closed_at_3ms=1 "
           "rx_lat=10.00ms early=1\n");
    media_rig_destroy(rig);
  }

  /* staggered 3x600B finite-deadline records coalesce into one K=3 block */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19102, 10ULL * MEDIA_MS, 64U, &RSB_POL_MIN1,
                        MOQ_TRACK_DATA, "rs-open-stagger", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_stats_t s0, s_mid, s_end;
    assert(transport_get_stats(tx, &s0));
    rig->measure_active = true;

    uint8_t rec[600];
    uint64_t common_dl_ns = rig->net.now_ns + 40ULL * MEDIA_MS;
    for (unsigned i = 0; i < 3U; i++) {
      uint64_t rem_us = (common_dl_ns - rig->net.now_ns) / MEDIA_US;
      media_arm_hold_timer(rig, i, rig->net.now_ns);
      assert(rsb_pub_stamped(rig, trk, 0U, i, i, rec, sizeof(rec),
                             QLINQ_DEADLINE_FINITE,
                             rem_us) == QLINQ_SEND_BUFFERED);
      media_rig_advance_ns(rig, 0U);
      assert(!rig->obs.awaiting_first_wire);
      if (i < 2U)
        media_rig_step_ms(rig, 1U);
    }
    assert(transport_get_stats(tx, &s_mid));
    assert(rig->obs.emitted_sys_syms == 3U && rig->obs.emitted_par_syms == 0U &&
           tx->pending_group.size > 0U);
    assert(rig->obs.max_sys_hold_ns == 0U);

    media_rig_step_ms(rig, 2U);
    assert(transport_get_stats(tx, &s_end));
    uint64_t par_bytes = s_end.ep.proactive_parity_bytes_sent -
                         s0.ep.proactive_parity_bytes_sent;
    assert(rig->obs.emitted_par_syms == 1U &&
           par_bytes == 600U + QLINQ_WIRE_SYMBOL_FRAME_SIZE);
    media_rig_step_ms(rig, 12U);
    assert(rig->rx_tracks[0].on_time == 3U);
    (void)s_mid;
    printf("  staggered 3x600B shared 40ms deadline: hold=0.000ms par_at_2ms=0 "
           "par_at_3ms=1 par_payload=%" PRIu64 "B on_time=3/3\n",
           par_bytes);
    media_rig_destroy(rig);
  }

  /* tight 21.8ms deadline on 10ms/10ms (20ms RTT) clamps close timer to 1ms */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19104, 10ULL * MEDIA_MS, 64U, &RSB_POL_MIN1,
                        MOQ_TRACK_DATA, "rs-open-clamp", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    uint8_t rec[200];
    rig->measure_active = true;
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           21800U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(tx->pending_group.size > 0U);
    media_rig_step_ms(rig, 1U);
    assert(tx->pending_group.size == 0U);
    printf(
        "  tight 21.8ms budget on 20ms RTT: clamped T_block closed at 1ms\n");
    media_rig_destroy(rig);
  }
}

/* measure 80-source-symbol single frame over 64-slot datagram queue */
static void run_single_80sym_case(uint16_t port, uint64_t budget_us,
                                  const qlinq_repair_policy_t *pol,
                                  media_loss_mode_t loss, bool expect_delivered,
                                  const char *label) {
  moq_track_id_t trk;
  media_sim_rig_t *rig =
      rsb_setup_track(port, 10ULL * MEDIA_MS, 0U, pol, MOQ_TRACK_VIDEO,
                      "rs-video-80", 60U, &trk);
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *conn = transport_connection_at(tx, 0);
  size_t qcap = quicly_get_max_datagram_frames_path(conn->quic, 0);
  size_t sym_size = transport_get_datagram_symbol_size(tx);
  assert(qcap == 64U && sym_size > 1200U);

  size_t frame_bytes = 80U * sym_size;
  uint8_t *frame = malloc(frame_bytes);
  assert(frame != NULL);

  transport_stats_t s0, s1, r1;
  assert(transport_get_stats(tx, &s0));
  uint64_t t0 = rig->net.now_ns;
  media_stamp_payload(frame, frame_bytes, 0U, t0, budget_us * MEDIA_US);
  rig->loss_mode = loss;
  rig->measure_active = true;
  media_arm_hold_timer(rig, 0U, t0);

  unsigned calls = 0U, would_blocks = 0U, partials = 0U;
  qlinq_deadline_mode_t dmode =
      budget_us > 0U ? QLINQ_DEADLINE_FINITE : QLINQ_DEADLINE_NONE;
  for (unsigned step = 0; step < 64U; step++) {
    calls++;
    qlinq_send_result_t sr =
        media_pub_ex(tx, trk, 0U, 0U, frame, frame_bytes, dmode, budget_us);
    media_sample_queue_peak(rig);
    if (sr == QLINQ_SEND_SENT) {
      media_rig_advance_ns(rig, 0U);
      break;
    }
    if (sr == QLINQ_SEND_PARTIAL) {
      partials++;
      media_rig_advance_ns(rig, 0U);
      break;
    }
    assert(sr == QLINQ_SEND_WOULD_BLOCK);
    would_blocks++;
    if (step == 0U)
      media_rig_advance_ns(rig, 0U);
    else
      media_rig_step_ms(rig, 1U);
    media_sample_queue_peak(rig);
  }
  media_rig_step_ms(rig, 40U);

  assert(transport_get_stats(tx, &s1));
  assert(transport_get_stats(rx, &r1));
  assert(rig->obs.peak_quic_dgram_queue <= qcap);
  assert(s1.ep.codec_peak_memory_bytes <= 16384U);
  assert(r1.ep.codec_peak_memory_bytes <= 16384U);
  if (expect_delivered)
    assert(rig->rx_tracks[0].on_time == 1U && partials == 0U);
  assert(rig->obs.max_sys_hold_ns == 0U && !rig->obs.awaiting_first_wire);

  uint64_t sys_wire = rig->obs.emitted_sys_wire_bytes;
  uint64_t par_wire = rig->obs.emitted_par_wire_bytes;
  double par_pct = sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0;
  (void)s0;
  printf("  %-34s | q=%zu/%zu calls=%u wb=%u part=%u | sub=%u(%u+%u,%u+%u) | "
         "par_wire=%.2f%% | on_time=%" PRIu64 " lat=%.1fms | codec tx=%zuB "
         "rx=%zuB\n",
         label, rig->obs.peak_quic_dgram_queue, qcap, calls, would_blocks,
         partials, rig->obs.max_subblock_count_seen, rig->obs.first_subblock_k,
         rig->obs.first_subblock_m, rig->obs.second_subblock_k,
         rig->obs.second_subblock_m, par_pct, rig->rx_tracks[0].on_time,
         (double)rig->rx_tracks[0].max_lat_ns / 1e6,
         s1.ep.codec_peak_memory_bytes, r1.ep.codec_peak_memory_bytes);

  free(frame);
  media_rig_destroy(rig);
}

static void test_single_80sym_frame(void) {
  printf("\n=== 2. SINGLE 80-SYMBOL FRAME OVER 64-SLOT PATH ===\n");
  static const struct {
    uint64_t budget_us;
    media_loss_mode_t loss;
    const char *label;
  } cases[] = {
      {0U, MEDIA_LOSS_NONE, "unlimited, 10% cap, clean"},
      {0U, MEDIA_LOSS_RANDOM_2PCT, "unlimited, 10% cap, rand 2%"},
      {50000U, MEDIA_LOSS_NONE, "50ms finite, 10% cap, clean"},
      {50000U, MEDIA_LOSS_RANDOM_2PCT, "50ms finite, 10% cap, rand 2%"}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    run_single_80sym_case((uint16_t)(19110U + i * 2U), cases[i].budget_us,
                          &RSB_POL_CAP10, cases[i].loss, true, cases[i].label);
  }
}

/* measure sustained 30 fps video */
static void run_video_case(uint16_t port, size_t key_k, size_t delta_k,
                           const qlinq_repair_policy_t *pol,
                           media_loss_mode_t loss, bool fec_only_loss,
                           bool check_5_12_target, uint64_t min_on_time,
                           const char *label) {
  moq_track_id_t trk;
  media_sim_rig_t *rig =
      rsb_setup_track(port, 10ULL * MEDIA_MS, 128U, pol, MOQ_TRACK_VIDEO,
                      "rs-sustained-vid", 60U, &trk);
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  size_t sym_size = transport_get_datagram_symbol_size(tx);
  uint8_t *buf = malloc(key_k * sym_size);
  assert(buf != NULL);

  transport_stats_t s0, s1, r1;
  assert(transport_get_stats(tx, &s0));
  rig->loss_mode = loss;
  rig->loss_at_rx_fec_only = fec_only_loss;
  rig->measure_active = true;

  const unsigned total_frames = 300U;
  const uint64_t budget_us = 50000U;
  uint64_t offered_bytes = 0U;
  unsigned tx_drop = 0U;

  for (unsigned f = 0; f < total_frames; f++) {
    bool is_key = (f % 30U == 0U);
    size_t f_bytes = (is_key ? key_k : delta_k) * sym_size;
    offered_bytes += f_bytes;
    uint64_t pub_ns = rig->net.now_ns;
    media_stamp_payload(buf, f_bytes, f, pub_ns, budget_us * MEDIA_US);
    media_arm_hold_timer(rig, f, pub_ns);

    unsigned interval_ms = (f % 3U == 2U) ? 34U : 33U;
    unsigned spent_ms = 0U;
    for (;;) {
      uint64_t rem_us = budget_us > (uint64_t)spent_ms * 1000U
                            ? budget_us - (uint64_t)spent_ms * 1000U
                            : 1000U;
      moq_object_t obj = media_make_obj(trk, f / 30U, f % 30U, buf, f_bytes,
                                        QLINQ_DEADLINE_FINITE, rem_us);
      obj.is_keyframe = is_key;
      obj.priority = is_key ? 2U : 1U;
      qlinq_send_result_t sr = transport_publish_ex(tx, &obj);
      media_sample_queue_peak(rig);
      if (sr == QLINQ_SEND_SENT) {
        media_rig_advance_ns(rig, 0U);
        break;
      }
      if (sr != QLINQ_SEND_WOULD_BLOCK || spent_ms >= interval_ms) {
        tx_drop++;
        break;
      }
      media_rig_step_ms(rig, 1U);
      spent_ms++;
    }
    if (spent_ms < interval_ms)
      media_rig_step_ms(rig, interval_ms - spent_ms);
  }
  media_rig_step_ms(rig, 80U);

  assert(transport_get_stats(tx, &s1));
  assert(transport_get_stats(rx, &r1));
  assert(rig->rx_tracks[0].late == 0U && rig->rx_tracks[0].duplicates == 0U);
  assert(s1.ep.codec_peak_memory_bytes <= 65536U);
  assert(r1.ep.codec_peak_memory_bytes <= 65536U);

  uint64_t sys_wire = rig->obs.emitted_sys_wire_bytes;
  uint64_t par_wire = rig->obs.emitted_par_wire_bytes;
  double par_pct = sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0;
  (void)s0;
  double tot_ovh =
      offered_bytes
          ? (100.0 * ((double)rig->obs.fwd_udp_bytes - (double)offered_bytes) /
             (double)offered_bytes)
          : 0.0;

  printf("  %-28s | %-10s | par_wire=%5.2f%% tot_ovh=%6.2f%% | "
         "on_time=%3" PRIu64 "/%u (%5.1f%%) tx_drop=%u | codec tx=%zuB "
         "rx=%zuB cache=%zuB\n",
         label, media_loss_name(loss), par_pct, tot_ovh,
         rig->rx_tracks[0].on_time, total_frames,
         100.0 * (double)rig->rx_tracks[0].on_time / (double)total_frames,
         tx_drop, s1.ep.codec_peak_memory_bytes, r1.ep.codec_peak_memory_bytes,
         s1.ep.recovery_cache_peak_payload_bytes);
  if (check_5_12_target)
    assert(par_pct >= 5.0 && par_pct <= 12.0);
  assert(rig->rx_tracks[0].on_time >= min_on_time);

  free(buf);
  media_rig_destroy(rig);
}

static void test_sustained_video(void) {
  printf("\n=== 3. SUSTAINED VIDEO (300 FRAMES @ 30 FPS, 50 MS BUDGET) ===\n");
  static const struct {
    size_t key_k, delta_k;
    const qlinq_repair_policy_t *pol;
    media_loss_mode_t loss;
    bool fec_only, check_5_12;
    uint64_t min_on_time;
    const char *label;
  } cases[] = {
      {48U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_NONE, true, true, 300U,
       "V1b(K=48/12) 10% erasure"},
      {48U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_RANDOM_2PCT, true, true, 280U,
       "V1b(K=48/12) 10% erasure"},
      {48U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_RANDOM_5PCT, true, true, 235U,
       "V1b(K=48/12) 10% erasure"},
      {48U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_BURST2_3PCT, true, true, 235U,
       "V1b(K=48/12) 10% erasure"},
      {48U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_BURST4_4PCT, true, true, 245U,
       "V1b(K=48/12) 10% erasure"},
      {48U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_RANDOM_2PCT, false, true, 180U,
       "V1b(K=48/12) 10% quic-wire"},
      {80U, 12U, &RSB_POL_CAP10, MEDIA_LOSS_NONE, true, true, 300U,
       "V1(K=80/12)  10% clean"},
      {40U, 6U, NULL, MEDIA_LOSS_RANDOM_2PCT, true, false, 290U,
       "V2(K=40/6)   def erasure"},
      {40U, 6U, &RSB_POL_CAP10, MEDIA_LOSS_RANDOM_2PCT, true, true, 278U,
       "V2(K=40/6)   10% erasure"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    run_video_case((uint16_t)(19200U + i * 2U), cases[i].key_k,
                   cases[i].delta_k, cases[i].pol, cases[i].loss,
                   cases[i].fec_only, cases[i].check_5_12, cases[i].min_on_time,
                   cases[i].label);
  }
}

/* measure sparse 20 ms audio */
static void run_audio_case(uint16_t port, moq_track_type_t track_type,
                           const qlinq_repair_policy_t *pol,
                           media_loss_mode_t loss, double min_par_pct,
                           double max_par_pct, const char *label) {
  moq_track_id_t trk;
  media_sim_rig_t *rig = rsb_setup_track(
      port, 10ULL * MEDIA_MS, 64U, pol, track_type, "rs-sparse-aud", 60U, &trk);
  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;

  transport_stats_t s0, s1, r1;
  assert(transport_get_stats(tx, &s0));
  rig->loss_mode = loss;
  rig->loss_at_rx_fec_only = true;
  rig->measure_active = true;

  const unsigned total_pkts = 500U;
  const uint64_t budget_us = 40000U;
  uint64_t offered_bytes = (uint64_t)total_pkts * 200U;
  uint8_t buf[200];

  for (unsigned i = 0; i < total_pkts; i++) {
    media_arm_hold_timer(rig, i, rig->net.now_ns);
    qlinq_send_result_t sr = rsb_pub_stamped(
        rig, trk, 0U, i, i, buf, sizeof(buf), QLINQ_DEADLINE_FINITE, budget_us);
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(!rig->obs.awaiting_first_wire);
    media_rig_step_ms(rig, 20U);
  }
  media_rig_step_ms(rig, 60U);

  assert(transport_get_stats(tx, &s1));
  assert(transport_get_stats(rx, &r1));
  assert(rig->rx_tracks[0].late == 0U && rig->rx_tracks[0].duplicates == 0U);
  assert(rig->obs.max_sys_hold_ns == 0U);
  assert(s1.ep.codec_peak_memory_bytes <= 16384U);

  uint64_t sys_wire = rig->obs.emitted_sys_wire_bytes;
  uint64_t par_wire = rig->obs.emitted_par_wire_bytes;
  double par_pct = sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0;
  (void)s0;
  double tot_ovh = 100.0 *
                   ((double)rig->obs.fwd_udp_bytes - (double)offered_bytes) /
                   (double)offered_bytes;

  printf("  %-28s | %-10s | par_wire=%5.1f%% tot_ovh=%5.1f%% | hold=%.2fms | "
         "on_time=%3" PRIu64 "/%u (%5.1f%%) | codec tx=%zuB rx=%zuB\n",
         label, media_loss_name(loss), par_pct, tot_ovh,
         (double)rig->obs.max_sys_hold_ns / 1e6, rig->rx_tracks[0].on_time,
         total_pkts, 100.0 * (double)rig->rx_tracks[0].on_time / total_pkts,
         s1.ep.codec_peak_memory_bytes, r1.ep.codec_peak_memory_bytes);
  assert(par_pct >= min_par_pct && par_pct <= max_par_pct);

  media_rig_destroy(rig);
}

static void test_sparse_audio(void) {
  printf("\n=== 4. SPARSE AUDIO (500 X 200B @ 20 MS, 40 MS BUDGET) ===\n");
  static const struct {
    moq_track_type_t type;
    const qlinq_repair_policy_t *pol;
    media_loss_mode_t loss;
    double min_pct, max_pct;
    const char *label;
  } cases[] = {
      {MOQ_TRACK_AUDIO, NULL, MEDIA_LOSS_RANDOM_2PCT, 0.0, 0.1,
       "AUDIO(ungrouped) default"},
      {MOQ_TRACK_AUDIO, &RSB_POL_CAP10, MEDIA_LOSS_RANDOM_2PCT, 5.0, 12.0,
       "AUDIO(ungrouped) 10% cap"},
      {MOQ_TRACK_AUDIO, &RSB_POL_MIN1_CONF95, MEDIA_LOSS_RANDOM_2PCT, 99.0,
       101.0, "AUDIO(ungrouped) min_par=1"},
      {MOQ_TRACK_AUDIO, &RSB_POL_MIN1_CONF95, MEDIA_LOSS_BURST2_3PCT, 99.0,
       101.0, "AUDIO(ungrouped) min_par=1"},
      {MOQ_TRACK_DATA, &RSB_POL_CAP10, MEDIA_LOSS_RANDOM_2PCT, 5.0, 12.0,
       "DATA(grouped 3ms) 10% cap"},
      {MOQ_TRACK_DATA, &RSB_POL_MIN1_CONF95, MEDIA_LOSS_RANDOM_2PCT, 99.0,
       105.0, "DATA(grouped 3ms) min_par=1"},
  };
  uint16_t port = 19300;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    run_audio_case((uint16_t)(port + i * 2U), cases[i].type, cases[i].pol,
                   cases[i].loss, cases[i].min_pct, cases[i].max_pct,
                   cases[i].label);
  }

  /* sustained 1 ms packet stream (500 x 400B, 40 ms finite budget, 10% cap):
   * verifies K=10 open-block coalescing + cross-block credit + RS recovery */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(port + 12U, 10ULL * MEDIA_MS, 64U, &RSB_POL_CAP10,
                        MOQ_TRACK_DATA, "rs-sustained-data", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    transport_stats_t s0, s1, r1;
    assert(transport_get_stats(tx, &s0));
    rig->loss_mode = MEDIA_LOSS_RANDOM_2PCT;
    rig->loss_at_rx_fec_only = true;
    rig->measure_active = true;

    uint8_t pkt[400];
    uint64_t grp_dl_ns = 0U;
    for (unsigned i = 0; i < 500U; i++) {
      uint64_t pub_ns = rig->net.now_ns;
      if (tx->pending_group.size == 0U || grp_dl_ns <= pub_ns + MEDIA_MS)
        grp_dl_ns = pub_ns + 40ULL * MEDIA_MS;
      uint64_t rem_us = (grp_dl_ns - pub_ns) / MEDIA_US;
      media_arm_hold_timer(rig, i, pub_ns);
      qlinq_send_result_t sr = rsb_pub_stamped(
          rig, trk, 0U, i, i, pkt, sizeof(pkt), QLINQ_DEADLINE_FINITE, rem_us);
      assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
      media_rig_advance_ns(rig, 0U);
      assert(!rig->obs.awaiting_first_wire);
      media_rig_step_ms(rig, 1U);
    }
    media_rig_step_ms(rig, 40U);
    assert(transport_get_stats(tx, &s1));
    assert(transport_get_stats(rx, &r1));
    assert(rig->rx_tracks[0].late == 0U && rig->rx_tracks[0].duplicates == 0U);
    assert(rig->obs.max_sys_hold_ns == 0U);

    uint64_t sys_wire = rig->obs.emitted_sys_wire_bytes;
    uint64_t par_wire = rig->obs.emitted_par_wire_bytes;
    double par_pct =
        sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0.0;
    (void)s0;
    printf("  %-28s | %-10s | par_wire=%5.1f%% rec_recov=%" PRIu64
           " | hold=%.2fms | on_time=%3" PRIu64 "/500 (%5.1f%%)\n",
           "DATA(1ms pkt) 10% cap", "rand 2%", par_pct,
           r1.ep.fec_objects_recovered, (double)rig->obs.max_sys_hold_ns / 1e6,
           rig->rx_tracks[0].on_time,
           100.0 * (double)rig->rx_tracks[0].on_time / 500.0);
    fflush(stdout);
    assert(par_pct >= 5.0 && par_pct <= 12.0);
    assert(r1.ep.fec_objects_recovered >= 1U &&
           rig->rx_tracks[0].on_time >= 490U);
    media_rig_destroy(rig);
  }
}

static unsigned rsb_run_vbr_gop_trial(uint16_t port, uint64_t owd_ms,
                                      media_loss_mode_t loss, int mode,
                                      uint32_t seed, unsigned *out_playable,
                                      double *out_fec_pct) {
  media_sim_rig_t *rig =
      rsb_create_rig_cc(port, owd_ms * MEDIA_MS, 0U, QLINQ_CC_BBR);
  moq_track_id_t trk = transport_test_track(
      MOQ_TRACK_VIDEO, mode == 0 ? 0U : MOQ_TRACK_FLAG_FEC_ENABLED, "rs-vbr");
  if (mode == 2 || mode == 3) {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 25U,
                                 .reactive_repair = (mode == 3)};
    media_set_policy_pair(rig, &pol);
  }
  media_rig_subscribe_ex(rig, trk, (unsigned)(owd_ms * 3U + 15U));
  size_t sym = transport_connection_datagram_symbol_size(rig->ep[0].conn);
  if (sym == 0U || sym > 1200U)
    sym = 1200U;
  uint8_t *buf = malloc(40U * sym);
  assert(buf != NULL);

  /* warm BBR cwnd before enabling full QUIC-wire loss */
  rsb_publish_warmup_burst(rig, trk, 12U * sym, 6U, 100000U, 15U,
                           (unsigned)(owd_ms * 2U + 20U), -1);

  transport_stats_t s0, s1;
  assert(transport_get_stats(rig->ep[0].transport, &s0));
  rig->loss_mode = loss;
  rig->loss_at_rx_fec_only = false;
  rig->loss_rng = seed;
  rig->measure_active = true;

  const unsigned n_frames = 150U;
  const unsigned gop_len = 30U;
  for (unsigned f = 0U; f < n_frames; f++) {
    bool kf = (f % gop_len) == 0U;
    size_t k = kf ? 36U : (10U + (f % 5U));
    uint64_t pub_ns = rig->net.now_ns;
    media_stamp_payload(buf, k * sym, f, pub_ns, 50ULL * MEDIA_MS);
    moq_object_t obj = media_make_obj(trk, 1U + f / gop_len, f % gop_len, buf,
                                      k * sym, QLINQ_DEADLINE_FINITE, 50000U);
    obj.is_keyframe = kf;
    obj.priority = kf ? 2U : 1U;
    for (unsigned ms = 0U; ms < 33U; ms++) {
      uint64_t el_us = (rig->net.now_ns - pub_ns) / MEDIA_US;
      if (el_us < 50000ULL) {
        obj.deadline_budget_us = 50000ULL - el_us;
        if (transport_publish_ex(rig->ep[0].transport, &obj) ==
            QLINQ_SEND_SENT) {
          media_rig_step_ms(rig, 33U - ms);
          break;
        }
      } else {
        media_rig_step_ms(rig, 33U - ms);
        break;
      }
      media_rig_step_ms(rig, 1U);
    }
    if ((f % 3U) != 2U)
      media_rig_step_ms(rig, 1U);
  }
  media_rig_step_ms(rig, (unsigned)(owd_ms * 3U + 60U));
  assert(rig->rx_tracks[0].late == 0U && rig->rx_tracks[0].duplicates == 0U);

  unsigned playable = 0U;
  for (unsigned g = 0U; g < n_frames / gop_len; g++) {
    bool ok = true;
    for (unsigned j = 0U; j < gop_len; j++) {
      if (!rig->rx_tracks[0].seen[g * gop_len + j])
        ok = false;
      if (ok)
        playable++;
    }
  }
  assert(transport_get_stats(rig->ep[0].transport, &s1));
  if (out_playable)
    *out_playable = playable;
  if (out_fec_pct) {
    uint64_t rep_wire =
        rig->obs.emitted_par_wire_bytes + rig->obs.emitted_retx_wire_bytes;
    *out_fec_pct =
        rig->obs.emitted_sys_wire_bytes
            ? 100.0 * (double)rep_wire / (double)rig->obs.emitted_sys_wire_bytes
            : 0.0;
  }
  (void)s0;
  unsigned on_time = (unsigned)rig->rx_tracks[0].on_time;
  free(buf);
  media_rig_destroy(rig);
  return on_time;
}

static void rsb_run_3seed_vbr_ab(uint16_t base_port, uint64_t owd_ms,
                                 int coded_mode, unsigned *unc_fr,
                                 unsigned *unc_play, unsigned *cod_fr,
                                 unsigned *cod_play, double *cod_fec) {
  static const uint32_t seeds[3] = {0x10203040U, 0x55667788U, 0x99aabbccU};
  *unc_fr = *unc_play = *cod_fr = *cod_play = 0U;
  double fec_sum = 0.0;
  for (unsigned s = 0U; s < 3U; s++) {
    unsigned up = 0U, cp = 0U;
    double uf = 0.0, cf = 0.0;
    *unc_fr +=
        rsb_run_vbr_gop_trial((uint16_t)(base_port + s * 4U), owd_ms,
                              MEDIA_LOSS_RANDOM_2PCT, 0, seeds[s], &up, &uf);
    *cod_fr += rsb_run_vbr_gop_trial((uint16_t)(base_port + 2U + s * 4U),
                                     owd_ms, MEDIA_LOSS_RANDOM_2PCT, coded_mode,
                                     seeds[s], &cp, &cf);
    *unc_play += up;
    *cod_play += cp;
    fec_sum += cf;
  }
  *cod_fec = fec_sum / 3.0;
}

static void test_added_value_and_stress(void) {
  printf("\n=== 5. END-TO-END ADDED VALUE & STRESS GATES ===\n");

  /* 5a. 35ms OWD (70ms RTT > 50ms budget: NACK impossible) VBR GOP video */
  unsigned unc_fr, rs_fr, unc_play, rs_play;
  double rs_fec;
  rsb_run_3seed_vbr_ab(19400U, 35U, 2, &unc_fr, &unc_play, &rs_fr, &rs_play,
                       &rs_fec);
  printf("  35ms OWD VBR 2%% QUIC loss (3 seeds): uncoded=%u/450 (GOP %u/450)"
         " -> RS-10%%=%u/450 (GOP %u/450, fec=%.2f%%)\n",
         unc_fr, unc_play, rs_fr, rs_play, rs_fec);
  assert(rs_fec >= 5.0 && rs_fec <= 12.0);
  assert(rs_fr >= 425U && rs_fr > unc_fr + 45U);
  assert(rs_play >= 270U && rs_play >= unc_play * 3U);

  /* 5b. 10ms OWD hybrid gate-2 + NACK vs uncoded across 3 seeds */
  unsigned unc10_fr, hyb_fr, unc10_play, hyb_play;
  double hyb_fec;
  rsb_run_3seed_vbr_ab(19420U, 10U, 3, &unc10_fr, &unc10_play, &hyb_fr,
                       &hyb_play, &hyb_fec);
  printf("  10ms OWD VBR 2%% QUIC loss (3 seeds): uncoded=%u/450 (GOP %u/450)"
         " -> Hybrid=%u/450 (GOP %u/450, fec=%.2f%%)\n",
         unc10_fr, unc10_play, hyb_fr, hyb_play, hyb_fec);
  assert(hyb_fr >= 425U && hyb_fr > unc10_fr + 45U);
  assert(hyb_play >= 255U && hyb_play >= unc10_play * 3U && hyb_fec <= 8.0);

  /* 5c. mid-stream MTU oscillation (1472 <-> 1200) under 2% QUIC-wire loss */
  {
    media_sim_rig_t *rig =
        rsb_create_rig_cc(19440, 10ULL * MEDIA_MS, 0U, QLINQ_CC_BBR);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 50U,
                                 .reactive_repair = true};
    media_set_policy_pair(rig, &pol);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "rs-mtu-osc");
    media_rig_subscribe_ex(rig, trk, 40U);
    rig->loss_mode = MEDIA_LOSS_RANDOM_2PCT;
    rig->loss_at_rx_fec_only = false;
    rig->measure_active = true;

    uint8_t pay[900];
    for (unsigned i = 0U; i < 200U; i++) {
      if (i % 15U == 7U) {
        size_t mtu = ((i / 15U) % 2U == 0U) ? 1200U : 1472U;
        assert(quicly_set_max_udp_payload_size(rig->ep[0].conn->quic, mtu) ==
               0);
      }
      size_t sz = 250U + (i * 53U) % 600U;
      media_stamp_payload(pay, sz, i, rig->net.now_ns, 45ULL * MEDIA_MS);
      for (unsigned r = 0U; r < 5U; r++) {
        qlinq_send_result_t sr =
            media_pub_ex(rig->ep[0].transport, trk, 0U, i, pay, sz,
                         QLINQ_DEADLINE_FINITE, 45000U);
        if (sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED)
          break;
        media_rig_step_ms(rig, 1U);
      }
      media_rig_step_ms(rig, 1U);
    }
    assert(quicly_set_max_udp_payload_size(rig->ep[0].conn->quic, 1472U) == 0);
    for (unsigned r = 0U; r < 40U; r++) {
      if (transport_publish_flush(rig->ep[0].transport))
        break;
      media_rig_step_ms(rig, 1U);
    }
    media_rig_step_ms(rig, 60U);
    transport_stats_t rx_st;
    assert(transport_get_stats(rig->ep[1].transport, &rx_st));
    printf("  MTU oscillation (1472<->1200, 2%% loss): on_time=%" PRIu64
           "/200 late=%" PRIu64 " dup=%" PRIu64 " malformed=%" PRIu64 "\n",
           rig->rx_tracks[0].on_time, rig->rx_tracks[0].late,
           rig->rx_tracks[0].duplicates, rx_st.ep.malformed_datagrams);
    assert(rig->rx_tracks[0].late == 0U && rig->rx_tracks[0].duplicates == 0U &&
           rx_st.ep.malformed_datagrams == 0U &&
           rig->rx_tracks[0].on_time >= 194U);
    media_rig_destroy(rig);
  }

#if QUICLY_HAVE_FLEXICAST
  /* 5d. native multicast 2-subscriber 10% parity credit */
  {
    media_fc3_rig_t *fc =
        media_fc3_create(19442, 8ULL * MEDIA_MS, true, 44298, false);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_AUDIO, MOQ_TRACK_FLAG_FEC_ENABLED, "rs-mcast-credit");
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 100U};
    for (size_t i = 0U; i < 3U; i++)
      assert(
          transport_set_track_repair_policy(fc->ep[i].transport, &trk, &pol));
    media_fc3_subscribe_both(fc, trk);
    transport_stats_t st0, st1;
    assert(transport_get_stats(fc->ep[0].transport, &st0));
    uint8_t pay[200];
    for (unsigned i = 0U; i < 100U; i++) {
      assert(rsb_pub_stamped(fc, trk, 0U, i, i, pay, sizeof(pay),
                             QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(fc, 10U);
    }
    media_rig_step_ms(fc, 40U);
    assert(transport_get_stats(fc->ep[0].transport, &st1));
    uint64_t src_s = st1.ep.proactive_source_symbols_sent -
                     st0.ep.proactive_source_symbols_sent;
    uint64_t par_s = st1.ep.proactive_parity_symbols_sent -
                     st0.ep.proactive_parity_symbols_sent;
    printf("  Native multicast 2-sub 10%% credit: rx=%zu,%zu/100 "
           "src_syms=%" PRIu64 " par_syms=%" PRIu64 "\n",
           fc->delivered_a, fc->delivered_b, src_s, par_s);
    assert(fc->delivered_a == 100U && fc->delivered_b == 100U);
    assert(src_s == 100U && par_s == 10U);
    media_fc3_destroy(fc);
  }
#endif
}

static void test_review_regressions(void) {
  printf("\n=== 6. RS BASELINE REGRESSION SUITE ===\n");

  /* 6a (P1 #1): short-lived record cannot retire a later record in block */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19500, 10ULL * MEDIA_MS, 64U, &RSB_POL_MIN1,
                        MOQ_TRACK_DATA, "rs-reg-open-retire", 60U, &trk);
    transport_t *rx = rig->ep[1].transport;
    rig->measure_active = true;
    rig->obs.drop_specific_seq_once = true;
    rig->obs.drop_target_seq = 1U;

    uint8_t r_short[600], r_long[600];
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, r_short, sizeof(r_short),
                           QLINQ_DEADLINE_FINITE,
                           11500U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    media_rig_step_ms(rig, 1U);

    qlinq_send_result_t sr1 =
        rsb_pub_stamped(rig, trk, 0U, 1U, 1U, r_long, sizeof(r_long),
                        QLINQ_DEADLINE_FINITE, 45000U);
    assert(sr1 == QLINQ_SEND_BUFFERED || sr1 == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 25U);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rig->obs.dropped_specific_seq);
    assert(rig->rx_tracks[0].seen[1] && rig->rx_tracks[0].late == 0U);
    assert(rx_st.ep.fec_objects_recovered >= 1U);
    printf("  6a. short-lived open-block isolation: seq1_recovered=%d "
           "late=%" PRIu64 "\n",
           rig->rx_tracks[0].seen[1] ? 1 : 0, rig->rx_tracks[0].late);
    media_rig_destroy(rig);
  }

  /* 6b (P1 #2): extra parity trimmed against horizon so next frame fits */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19502, 15ULL * MEDIA_MS, 64U, &RSB_POL_CAP10,
                        MOQ_TRACK_AUDIO, "rs-reg-crowd", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    rsb_publish_warmup_burst(rig, trk, 1100U, 9U, 80000U, 10U, 40U,
                             QLINQ_SEND_SENT);
    assert(transport_mock_path_state(tx, 0, 150U, 15.0f, 0.05f));

    rig->obs.emitted_sys_syms = 0U;
    rig->obs.emitted_par_syms = 0U;
    rig->measure_active = true;

    uint8_t frm[1100];
    assert(rsb_pub_stamped(rig, trk, 0U, 100U, 100U, frm, sizeof(frm),
                           QLINQ_DEADLINE_FINITE, 24000U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(rig, 0U);
    assert(rig->obs.emitted_sys_syms == 1U && rig->obs.emitted_par_syms == 0U);

    assert(rsb_pub_stamped(rig, trk, 0U, 101U, 101U, frm, sizeof(frm),
                           QLINQ_DEADLINE_FINITE, 24000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 30U);
    assert(rig->rx_tracks[0].seen[100] && rig->rx_tracks[0].seen[101] &&
           rig->rx_tracks[0].late == 0U);
    printf("  6b. horizon parity trim avoids crowding: par_emitted=%" PRIu64
           " frames_on_time=%" PRIu64 "/2\n",
           rig->obs.emitted_par_syms, rig->rx_tracks[0].on_time);
    media_rig_destroy(rig);
  }

  /* 6c (P2 #1): trimmed parity gated on QLINQ_WIRE_CAP_TRIMMED_PARITY */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19504, 10ULL * MEDIA_MS, 64U, &RSB_POL_MIN1,
                        MOQ_TRACK_DATA, "rs-reg-cap", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    transport_conn_t *tx_conn = transport_connection_at(tx, 0);
    assert((tx_conn->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY) != 0U);

    rig->measure_active = true;
    uint8_t rec[200];
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(transport_publish_flush(tx));
    media_rig_advance_ns(rig, 0U);
    uint16_t trimmed_wlen = rig->obs.last_emitted_par_wire_payload;
    assert(trimmed_wlen == 200U + QLINQ_WIRE_SYMBOL_FRAME_SIZE);

    tx_conn->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
    assert(rsb_pub_stamped(rig, trk, 0U, 1U, 1U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 20U);
    uint16_t legacy_wlen = rig->obs.last_emitted_par_wire_payload;
    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(legacy_wlen == 0U && rx_st.ep.malformed_datagrams == 0U);
    assert(rig->rx_tracks[0].on_time == 2U);
    printf("  6c. capability-gated parity: v4_cap_wlen=%u legacy_peer_wlen=%u "
           "malformed=%" PRIu64 "\n",
           trimmed_wlen, legacy_wlen, rx_st.ep.malformed_datagrams);
    media_rig_destroy(rig);
  }

  /* 6d (P2 #2): reverse-path congestion suppresses futile NACKs at gate 4 */
  {
    media_sim_rig_t *rig =
        rsb_create_rig_cc(19506, 10ULL * MEDIA_MS, 64U, QLINQ_CC_DEFAULT);
    rig->fwd_delay_ns = 10ULL * MEDIA_MS;
    rig->rev_delay_ns = 45ULL * MEDIA_MS;
    media_set_policy_pair(rig, &RSB_POL_REACTIVE_ONLY);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "rs-reg-rev-nack");
    media_rig_subscribe_ex(rig, trk, 120U);
    transport_t *rx = rig->ep[1].transport;

    rsb_publish_warmup_burst(rig, trk, 400U, 20U, 200000U, 20U, 80U,
                             QLINQ_SEND_SENT);

    transport_stats_t rx0, rx1;
    assert(transport_get_stats(rx, &rx0));
    rig->measure_active = true;
    rig->obs.drop_specific_seq_once = true;
    rig->obs.drop_target_seq = 50U;

    uint8_t big[2800];
    assert(rsb_pub_stamped(rig, trk, 1U, 0U, 50U, big, sizeof(big),
                           QLINQ_DEADLINE_FINITE, 50000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 80U);
    assert(transport_get_stats(rx, &rx1));
    uint64_t nacks_sent =
        rx1.ep.repair_requests_sent - rx0.ep.repair_requests_sent;
    uint64_t nacks_supp = rx1.ep.nacks_suppressed_by_deadline -
                          rx0.ep.nacks_suppressed_by_deadline;
    assert(rig->obs.dropped_specific_seq);
    assert(nacks_sent == 0U && nacks_supp >= 1U);
    printf("  6d. reverse-congestion Gate-4 NACK suppression: nacks=%" PRIu64
           " suppressed=%" PRIu64 "\n",
           nacks_sent, nacks_supp);
    media_rig_destroy(rig);
  }

  /* 6e (P2 #3): parity credit respects gate-2 reactive-repair suppression */
  {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .proactive_confidence = 95U,
                                 .reactive_repair = true};
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19508, 10ULL * MEDIA_MS, 64U, &pol, MOQ_TRACK_AUDIO,
                        "rs-reg-gate2-credit", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    rig->measure_active = true;

    uint8_t pkt[200];
    for (unsigned i = 0U; i < 30U; i++) {
      assert(rsb_pub_stamped(rig, trk, 0U, i, i, pkt, sizeof(pkt),
                             QLINQ_DEADLINE_FINITE,
                             250000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 10U);
    }
    media_rig_step_ms(rig, 40U);
    transport_stats_t tx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(rig->obs.emitted_sys_syms == 30U && rig->obs.emitted_par_syms == 0U);
    assert(tx_st.ep.proactive_parity_symbols_sent == 0U);
    assert(rig->rx_tracks[0].on_time == 30U);
    printf("  6e. Gate-2 reactive-viable suppresses credit parity: "
           "sys=%" PRIu64 " proactive_par=%" PRIu64 "\n",
           rig->obs.emitted_sys_syms, rig->obs.emitted_par_syms);
    media_rig_destroy(rig);
  }

  /* 6f (P2 #4): variable-size records hit 5-12% actual wire-byte target */
  for (unsigned rev = 0U; rev < 2U; rev++) {
    moq_track_id_t trk;
    media_sim_rig_t *rig = rsb_setup_track(
        (uint16_t)(19510U + 2U * rev), 10ULL * MEDIA_MS, 64U, &RSB_POL_CAP10,
        MOQ_TRACK_AUDIO, "rs-reg-varsize", 60U, &trk);
    rig->measure_active = true;

    uint8_t buf[1150];
    for (unsigned i = 0U; i < 200U; i++) {
      size_t sz =
          (rev == 0U ? ((i % 10U) == 9U) : ((i % 10U) == 0U)) ? 1150U : 60U;
      assert(rsb_pub_stamped(rig, trk, 0U, i, i, buf, sz, QLINQ_DEADLINE_FINITE,
                             40000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 5U);
    }
    media_rig_step_ms(rig, 40U);
    double pct = 100.0 * (double)rig->obs.emitted_par_wire_bytes /
                 (double)rig->obs.emitted_sys_wire_bytes;
    printf("  6f. variable-size 9x60B+1x1150B (%s): par_wire=%.2f%% "
           "(%" PRIu64 "/%" PRIu64 " B)\n",
           rev == 0U ? "small-first" : "large-first", pct,
           rig->obs.emitted_par_wire_bytes, rig->obs.emitted_sys_wire_bytes);
    assert(pct >= 8.0 && pct <= 11.5 && rig->rx_tracks[0].on_time == 200U);
    media_rig_destroy(rig);
  }

  /* 6g (P2 #5 & #6): 3ms close timer preserved under 10% policy, clamped early
   * on asymmetric 25ms fwd / 5ms rev link */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19514, 10ULL * MEDIA_MS, 64U, &RSB_POL_CAP10,
                        MOQ_TRACK_DATA, "rs-reg-3ms-cap", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    uint8_t rec[200];
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           60000U) == QLINQ_SEND_BUFFERED);
    media_rig_step_ms(rig, 2U);
    assert(tx->pending_group.size > 0U);
    media_rig_step_ms(rig, 1U);
    assert(tx->pending_group.size == 0U);
    media_rig_destroy(rig);
  }
  {
    media_sim_rig_t *rig =
        rsb_create_rig_cc(19516, 15ULL * MEDIA_MS, 64U, QLINQ_CC_DEFAULT);
    rig->fwd_delay_ns = 25ULL * MEDIA_MS;
    rig->rev_delay_ns = 5ULL * MEDIA_MS;
    media_set_policy_pair(rig, &RSB_POL_MIN1);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "rs-reg-asym-close");
    media_rig_subscribe_ex(rig, trk, 90U);
    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;

    rsb_publish_warmup_burst(rig, trk, 200U, 12U, 90000U, 15U, 60U,
                             QLINQ_SEND_BUFFERED);
    rig->measure_active = true;
    rig->obs.drop_specific_seq_once = true;
    rig->obs.drop_target_seq = 99U;

    uint8_t rec[200];
    assert(rsb_pub_stamped(rig, trk, 1U, 0U, 99U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           27000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(tx->pending_group.size == 0U);
    media_rig_step_ms(rig, 27U);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rig->obs.dropped_specific_seq);
    assert(rig->rx_tracks[0].seen[99] && rig->rx_tracks[0].on_time == 1U &&
           rig->rx_tracks[0].late == 0U);
    assert(rx_st.ep.fec_objects_recovered >= 1U);
    printf("  6g. 3ms T_block cap + asymmetric 25/5ms early close: "
           "recovered_on_time=%" PRIu64 " late=%" PRIu64 "\n",
           rig->rx_tracks[0].on_time, rig->rx_tracks[0].late);
    media_rig_destroy(rig);
  }

  /* 6h (sign-off): hold timer ignores earlier records/control packets and
   * par_wire excludes symbols expired before wire emission */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19518, 10ULL * MEDIA_MS, 64U, &RSB_POL_MIN1,
                        MOQ_TRACK_DATA, "rs-reg-signoff", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    rig->measure_active = true;

    uint8_t rec[200];
    media_arm_hold_timer(rig, 77U, rig->net.now_ns);
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           40000U) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 5U);
    assert(rig->obs.fwd_udp_pkts >= 2U && rig->obs.awaiting_first_wire);

    assert(rsb_pub_stamped(rig, trk, 0U, 1U, 77U, rec, sizeof(rec),
                           QLINQ_DEADLINE_FINITE,
                           40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(rig, 0U);
    assert(!rig->obs.awaiting_first_wire &&
           rig->obs.max_sys_hold_ns == 5ULL * MEDIA_MS);

    uint64_t par_before = rig->obs.emitted_par_syms;
    rig->nodes[0].blocked = true;
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 45U);
    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 10U);
    transport_stats_t tx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(tx_st.ep.publish_expired_before_wire >= 1U);
    assert(rig->obs.emitted_par_syms == par_before);
    printf("  6h. sign-off specific-record hold & pre-wire expiry exclusion: "
           "expired_pre_wire=%" PRIu64 " extra_par_counted=%" PRIu64 "\n",
           tx_st.ep.publish_expired_before_wire,
           rig->obs.emitted_par_syms - par_before);
    media_rig_destroy(rig);
  }

  /* 6i (P1 #1): proactive parity before first ACK does not exhaust initial
   * CWND or queue CWND-blocked parity ahead of the next frame */
  {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 6U,
                                 .max_initial_extra_percent = 100U};
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19520, 15ULL * MEDIA_MS, 10U, &pol, MOQ_TRACK_VIDEO,
                        "rs-reg-preack", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    size_t row_cap =
        transport_get_datagram_symbol_size(tx) - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    uint8_t *f0 = malloc(6U * row_cap);
    uint8_t *f1 = malloc(2U * row_cap);
    assert(f0 && f1);
    rig->measure_active = true;

    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, f0, 6U * row_cap,
                           QLINQ_DEADLINE_FINITE, 24000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 2U);
    assert(rig->obs.emitted_sys_syms == 6U && rig->obs.emitted_par_syms >= 1U &&
           rig->obs.emitted_par_syms < 6U);

    assert(rsb_pub_stamped(rig, trk, 0U, 1U, 1U, f1, 2U * row_cap,
                           QLINQ_DEADLINE_FINITE, 24000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 24U);
    assert(rig->rx_tracks[0].seen[0] && rig->rx_tracks[0].seen[1]);
    assert(rig->rx_tracks[0].on_time == 2U && rig->rx_tracks[0].late == 0U);
    printf("  6i. pre-first-ACK parity trim preserves next frame: "
           "f0_par=%" PRIu64 " on_time=%" PRIu64 "/2\n",
           rig->obs.emitted_par_syms, rig->rx_tracks[0].on_time);
    free(f0);
    free(f1);
    media_rig_destroy(rig);
  }
  {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 3U,
                                 .max_initial_extra_percent = 100U};
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19521, 15ULL * MEDIA_MS, 10U, &pol, MOQ_TRACK_VIDEO,
                        "rs-reg-preack-full", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_conn_t *conn = transport_connection_at(tx, 0);
    quicly_path_stats_t qst;
    assert(quicly_get_path_stats(conn->quic, 0, &qst) == 0);
    size_t sym = transport_get_datagram_symbol_size(tx);
    size_t row_cap = sym - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t k_full = (size_t)((qst.cwnd - qst.bytes_in_flight) /
                             (sym + QLINQ_WIRE_FEC_HEADER_SIZE +
                              QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES));
    uint8_t *f0 = malloc(k_full * row_cap);
    assert(f0 != NULL && k_full >= 9U);
    rig->measure_active = true;

    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, f0, k_full * row_cap,
                           QLINQ_DEADLINE_FINITE, 44000U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(rig, 0U);
    assert(transport_conn_num_datagrams_path(conn, 0) == 0U);
    assert(rig->obs.emitted_par_syms == 0U);

    media_rig_step_ms(rig, 20U);
    assert(rsb_pub_stamped(rig, trk, 0U, 1U, 1U, f0, 9U * row_cap,
                           QLINQ_DEADLINE_FINITE, 30000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 30U);
    assert(rig->rx_tracks[0].seen[0] && rig->rx_tracks[0].seen[1] &&
           rig->rx_tracks[0].late == 0U);
    free(f0);
    media_rig_destroy(rig);
  }

  /* 6j (P1 #2): stale telemetry RTT after spike clears does not suppress an
   * on-time NACK repair (both active traffic recovery and idle TTL expiry) */
  for (unsigned mode = 0U; mode < 2U; mode++) {
    moq_track_id_t trk;
    media_sim_rig_t *rig = rsb_setup_track(
        (uint16_t)(19522U + 2U * mode), 10ULL * MEDIA_MS, 64U,
        &RSB_POL_REACTIVE_ONLY, MOQ_TRACK_VIDEO, "rs-reg-stale-rtt", 60U, &trk);
    transport_t *rx = rig->ep[1].transport;
    transport_conn_t *rx_conn = transport_connection_at(rx, 0);

    rig->fwd_delay_ns = 10ULL * MEDIA_MS;
    rig->rev_delay_ns = 90ULL * MEDIA_MS;
    rsb_publish_warmup_burst(rig, trk, 400U, 8U, 300000U, 30U, 110U,
                             QLINQ_SEND_SENT);
    assert(rx_conn->rx_telemetry[0].true_rtt_us >= 70000U);

    rig->rev_delay_ns = 10ULL * MEDIA_MS;
    if (mode == 0U) {
      uint8_t warm[400];
      assert(rsb_pub_stamped(rig, trk, 0U, 9U, 9U, warm, sizeof(warm),
                             QLINQ_DEADLINE_FINITE,
                             200000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 35U);
    } else {
      media_rig_step_ms(rig, 300U);
    }

    transport_stats_t rx0, rx1;
    assert(transport_get_stats(rx, &rx0));
    media_reset_rx_tracks(rig);
    rig->measure_active = true;
    rig->obs.drop_specific_seq_once = true;
    rig->obs.drop_target_seq = 50U;

    uint8_t big[2800];
    assert(rsb_pub_stamped(rig, trk, 1U, 0U, 50U, big, sizeof(big),
                           QLINQ_DEADLINE_FINITE, 55000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 60U);
    assert(transport_get_stats(rx, &rx1));
    uint64_t nacks_sent =
        rx1.ep.repair_requests_sent - rx0.ep.repair_requests_sent;
    assert(rig->obs.dropped_specific_seq);
    assert(nacks_sent >= 1U);
    assert(rig->rx_tracks[0].seen[50] && rig->rx_tracks[0].on_time == 1U &&
           rig->rx_tracks[0].late == 0U);
    printf("  6j. stale telemetry RTT cleared (%s): nacks=%" PRIu64
           " recovered_on_time=%" PRIu64 "\n",
           mode == 0U ? "fast-drop" : "ttl-expiry", nacks_sent,
           rig->rx_tracks[0].on_time);
    media_rig_destroy(rig);
  }

  /* 6k (P2 #1): mixed-capability subscribers on the same track accrue and spend
   * parity credit independently without starving either peer */
  {
    media_sim_opts_t opts = {.port = 19526,
                             .num_clients = 2U,
                             .fwd_delay_ns = 10ULL * MEDIA_MS,
                             .rev_delay_ns = 10ULL * MEDIA_MS,
                             .max_udp_payload = 1472U,
                             .wire_obs = true,
                             .wire_obs_active = true,
                             .skip_delivery_log = true};
    media_sim_rig_t *mp = media_rig_create_opts(&opts);
    media_set_policy_pair(mp, &RSB_POL_CAP10);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "rs-reg-mixed-cap");
    assert(transport_subscribe(mp->ep[1].transport, trk));
    assert(transport_subscribe(mp->ep[2].transport, trk));
    media_rig_step_ms(mp, 60U);

    transport_t *tx = mp->ep[0].transport;
    assert(transport_connection_count(tx) == 2U);
    transport_conn_t *ca = transport_connection_at(tx, 0);
    transport_conn_t *cb = transport_connection_at(tx, 1);
    ca->peer_capabilities |= QLINQ_WIRE_CAP_TRIMMED_PARITY;
    cb->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;

    uint8_t rec[60];
    for (unsigned i = 0; i < 120U; i++) {
      assert(rsb_pub_stamped(mp, trk, 0U, i, i, rec, sizeof(rec),
                             QLINQ_DEADLINE_FINITE,
                             40000U) == QLINQ_SEND_BUFFERED);
      sim_advance(&mp->net, 0U);
      assert(transport_publish_flush(tx));
      sim_advance(&mp->net, 4ULL * MEDIA_MS);
    }
    media_rig_step_ms(mp, 40U);

    media_conn_wire_t *wa = media_wire_conn_slot(&mp->obs, ca->id);
    media_conn_wire_t *wb = media_wire_conn_slot(&mp->obs, cb->id);
    assert(wa && wb);
    double pct_a = 100.0 * (double)wa->par_bytes / (double)wa->sys_bytes;
    double pct_b = 100.0 * (double)wb->par_bytes / (double)wb->sys_bytes;
    transport_stats_t sa, sb;
    assert(transport_get_stats(mp->ep[1].transport, &sa));
    assert(transport_get_stats(mp->ep[2].transport, &sb));
    assert(mp->delivered_a == 120U && mp->delivered_b == 120U);
    assert(sa.ep.malformed_datagrams == 0U && sb.ep.malformed_datagrams == 0U);
    assert(wa->par_syms >= 10U && wb->par_syms >= 1U &&
           wa->par_syms > wb->par_syms * 4U);
    assert(pct_a >= 7.5 && pct_a <= 12.5);
    assert(pct_b >= 6.5 && pct_b <= 12.0);
    printf("  6k. mixed-capability per-peer credit: trimmed_peer=%.2f%% "
           "(%" PRIu64 " syms) legacy_peer=%.2f%% (%" PRIu64 " syms)\n",
           pct_a, wa->par_syms, pct_b, wb->par_syms);
    media_rig_destroy(mp);
  }

  /* 6l (P2 #2): carried credit never exceeds explicit QLINQ_REPAIR_MAX_EXTRA */
  {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 15U,
                                 .proactive_confidence = 95U};
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19528, 10ULL * MEDIA_MS, 64U, &pol, MOQ_TRACK_VIDEO,
                        "rs-reg-max-extra", 60U, &trk);
    size_t sym = transport_get_datagram_symbol_size(rig->ep[0].transport);
    uint8_t *frm = malloc(12U * sym);
    assert(frm != NULL);
    rig->measure_active = true;

    uint64_t max_par_one_frame = 0U;
    for (unsigned i = 0U; i < 20U; i++) {
      uint64_t par_before = rig->obs.emitted_par_syms;
      assert(rsb_pub_stamped(rig, trk, 0U, i, i, frm, 12U * sym,
                             QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 15U);
      uint64_t par_this = rig->obs.emitted_par_syms - par_before;
      if (par_this > max_par_one_frame)
        max_par_one_frame = par_this;
    }
    media_rig_step_ms(rig, 30U);
    assert(max_par_one_frame == 1U && rig->obs.emitted_par_syms == 20U);

    /* K=1 with explicit MAX_EXTRA=10% allows floor(1*10/100)=0 extra symbols */
    qlinq_repair_policy_t pol_k1 = pol;
    pol_k1.max_extra_percent = 10U;
    media_set_policy_pair(rig, &pol_k1);
    uint64_t par_k1_before = rig->obs.emitted_par_syms;
    for (unsigned i = 0U; i < 20U; i++) {
      assert(rsb_pub_stamped(rig, trk, 1U, i, 100U + i, frm, 200U,
                             QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 5U);
    }
    media_rig_step_ms(rig, 30U);
    assert(rig->obs.emitted_par_syms == par_k1_before);
    printf("  6l. explicit MAX_EXTRA ceiling on carried credit: "
           "K=12_max_par=%" PRIu64 " K=1_extra_par=%" PRIu64 "\n",
           max_par_one_frame, rig->obs.emitted_par_syms - par_k1_before);
    free(frm);
    media_rig_destroy(rig);
  }

  /* 6m (P2 #3): deferred multi-packet / unlimited-deadline batches blocked at
   * socket egress are captured in wire measurements when flushed */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19530, 10ULL * MEDIA_MS, 64U, &RSB_POL_CAP10,
                        MOQ_TRACK_VIDEO, "rs-reg-deferred-batch", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    size_t sym = transport_get_datagram_symbol_size(tx);
    uint8_t *frm = malloc(10U * sym);
    assert(frm != NULL);
    rig->measure_active = true;

    rig->nodes[0].blocked = true;
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, frm, 10U * sym,
                           QLINQ_DEADLINE_NONE, 0U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(rig, 0U);
    assert(tx->sockets[0].egress.count == 11U);
    assert(rig->obs.emitted_sys_syms == 0U && rig->obs.emitted_par_syms == 0U);

    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 25U);
    assert(tx->sockets[0].egress.count == 0U);
    assert(rig->obs.emitted_sys_syms == 10U && rig->obs.emitted_par_syms == 1U);
    assert(rig->obs.emitted_sys_wire_bytes > 10U * sym &&
           rig->obs.emitted_par_wire_bytes > sym);
    assert(rig->rx_tracks[0].on_time == 1U);
    printf("  6m. deferred multi-packet egress batch wire accounting: "
           "flushed_sys=%" PRIu64 " flushed_par=%" PRIu64 "\n",
           rig->obs.emitted_sys_syms, rig->obs.emitted_par_syms);
    free(frm);
    media_rig_destroy(rig);
  }

  /* 6n (P2 #4): systematic reactive retransmissions count in repair overhead */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19532, 10ULL * MEDIA_MS, 64U, &RSB_POL_REACTIVE_CAP10,
                        MOQ_TRACK_VIDEO, "rs-reg-sys-retx", 60U, &trk);
    rig->measure_active = true;
    rig->obs.drop_specific_seq_once = true;
    rig->obs.drop_target_seq = 0U;

    uint8_t frm[2400];
    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, frm, sizeof(frm),
                           QLINQ_DEADLINE_FINITE, 60000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 60U);

    assert(rig->obs.dropped_specific_seq);
    assert(rig->rx_tracks[0].seen[0] && rig->rx_tracks[0].on_time == 1U &&
           rig->rx_tracks[0].late == 0U);
    assert(rig->obs.emitted_sys_syms == 2U && rig->obs.emitted_par_syms == 0U &&
           rig->obs.emitted_retx_syms == 1U);
    uint64_t rep_wire =
        rig->obs.emitted_par_wire_bytes + rig->obs.emitted_retx_wire_bytes;
    double rep_pct =
        100.0 * (double)rep_wire / (double)rig->obs.emitted_sys_wire_bytes;
    assert(rep_pct >= 45.0 && rep_pct <= 60.0);
    printf("  6n. systematic reactive retransmission counted in repair wire: "
           "sys=%" PRIu64 " retx=%" PRIu64 " repair_ovh=%.2f%%\n",
           rig->obs.emitted_sys_syms, rig->obs.emitted_retx_syms, rep_pct);
    media_rig_destroy(rig);
  }

  /* 6o (P1 #1 & P1 #2): both sides of CWND parity cap */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19534, 10ULL * MEDIA_MS, 10U, &RSB_POL_CAP10,
                        MOQ_TRACK_VIDEO, "rs-reg-warm-cwnd", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_conn_t *conn = transport_connection_at(tx, 0);
    size_t sym = transport_get_datagram_symbol_size(tx);

    rsb_publish_warmup_burst(rig, trk, 100U, 4U, 80000U, 25U, 0U,
                             QLINQ_SEND_SENT);
    uint8_t small[100];
    assert(rsb_pub_stamped(rig, trk, 0U, 4U, 4U, small, sizeof(small),
                           QLINQ_DEADLINE_FINITE, 80000U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(rig, 0U);

    quicly_path_stats_t qst;
    assert(quicly_get_path_stats(conn->quic, 0, &qst) == 0);
    assert(qst.bytes_acked > 0U && qst.bytes_in_flight > 0U);

    size_t k_fill = (size_t)((qst.cwnd - qst.bytes_in_flight) /
                             (sym + QLINQ_WIRE_FEC_HEADER_SIZE +
                              QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES));
    size_t row_cap = sym - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    uint8_t *big = malloc(k_fill * row_cap);
    assert(big != NULL);
    media_reset_rx_tracks(rig);
    rig->measure_active = true;

    assert(rsb_pub_stamped(rig, trk, 1U, 0U, 10U, big, k_fill * row_cap,
                           QLINQ_DEADLINE_FINITE, 15000U) == QLINQ_SEND_SENT);
    assert(rsb_pub_stamped(rig, trk, 1U, 1U, 11U, small, sizeof(small),
                           QLINQ_DEADLINE_FINITE, 15000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 20U);

    assert(rig->obs.emitted_par_syms == 0U);
    assert(rig->rx_tracks[0].seen[4] && rig->rx_tracks[0].seen[10] &&
           rig->rx_tracks[0].seen[11]);
    assert(rig->rx_tracks[0].on_time == 3U && rig->rx_tracks[0].late == 0U);
    free(big);
    media_rig_destroy(rig);
  }
  {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_REACTIVE,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U,
                                 .reactive_repair = false};
    unsigned cold_cases = 0U;
    for (unsigned k = 1U; k <= 4U; k++) {
      for (uint32_t bud_us = 12000U; bud_us <= 20000U; bud_us += 4000U) {
        moq_track_id_t trk;
        media_sim_rig_t *rig = rsb_setup_track(
            (uint16_t)(19536U + cold_cases * 2U), 10ULL * MEDIA_MS, 10U, &pol,
            MOQ_TRACK_VIDEO, "rs-reg-cold-cwnd", 60U, &trk);
        size_t row_cap =
            transport_get_datagram_symbol_size(rig->ep[0].transport) -
            QLINQ_WIRE_SYMBOL_FRAME_SIZE;
        uint8_t *f0 = malloc((size_t)k * row_cap);
        uint8_t f1[100];
        assert(f0 != NULL);

        rig->measure_active = true;
        rig->obs.drop_specific_seq_once = true;
        rig->obs.drop_target_seq = 0U;

        assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, f0, (size_t)k * row_cap,
                               QLINQ_DEADLINE_FINITE,
                               bud_us) == QLINQ_SEND_SENT);
        assert(rsb_pub_stamped(rig, trk, 0U, 1U, 1U, f1, sizeof(f1),
                               QLINQ_DEADLINE_FINITE,
                               bud_us) == QLINQ_SEND_SENT);
        media_rig_step_ms(rig, 25U);

        assert(rig->obs.dropped_specific_seq);
        assert(rig->obs.emitted_par_syms >= 1U);
        assert(rig->rx_tracks[0].seen[0] && rig->rx_tracks[0].seen[1]);
        assert(rig->rx_tracks[0].on_time == 2U && rig->rx_tracks[0].late == 0U);
        free(f0);
        media_rig_destroy(rig);
        cold_cases++;
      }
    }
    printf("  6o. warm CWND headroom + cold empty-window parity (%u cases): "
           "100%% on-time\n",
           cold_cases);
  }

  /* 6p (P2 #1): newer, higher QUIC RTT sample within 250ms telemetry TTL
   * overrides older lower rx_true_rtt_us and suppresses futile NACK */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19562, 5ULL * MEDIA_MS, 64U, &RSB_POL_REACTIVE_ONLY,
                        MOQ_TRACK_VIDEO, "rs-reg-newer-high-rtt", 60U, &trk);
    transport_t *rx = rig->ep[1].transport;
    transport_conn_t *rx_conn = transport_connection_at(rx, 0);

    rsb_publish_warmup_burst(rig, trk, 400U, 12U, 200000U, 20U, 0U,
                             QLINQ_SEND_SENT);
    assert(rx_conn->rx_telemetry[0].true_rtt_us <= 12000U);

    rig->rev_delay_ns = 40ULL * MEDIA_MS;
    for (unsigned p = 0U; p < 3U; p++) {
      assert(quicly_request_path_probe(rx_conn->quic, 0) == 0);
      media_rig_step_ms(rig, 55U);
    }
    quicly_path_stats_t qst;
    assert(quicly_get_path_stats(rx_conn->quic, 0, &qst) == 0);
    assert(rig->net.now_ns - rx_conn->rx_telemetry[0].true_rtt_at_ns <
           QLINQ_TRUE_RTT_MAX_AGE_NS);
    assert(qst.acked > rx_conn->rx_telemetry[0].true_rtt_acked);
    assert(transport_path_smoothed_rtt_us(&qst) >
           rx_conn->rx_telemetry[0].true_rtt_us);

    transport_stats_t rx0, rx1;
    assert(transport_get_stats(rx, &rx0));
    rig->measure_active = true;
    rig->obs.drop_specific_seq_once = true;
    rig->obs.drop_target_seq = 88U;

    uint8_t big[2800];
    assert(rsb_pub_stamped(rig, trk, 1U, 0U, 88U, big, sizeof(big),
                           QLINQ_DEADLINE_FINITE, 30000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 80U);
    assert(transport_get_stats(rx, &rx1));
    uint64_t nacks_sent =
        rx1.ep.repair_requests_sent - rx0.ep.repair_requests_sent;
    uint64_t nacks_supp = rx1.ep.nacks_suppressed_by_deadline -
                          rx0.ep.nacks_suppressed_by_deadline;
    assert(rig->obs.dropped_specific_seq);
    assert(nacks_sent == 0U && nacks_supp >= 1U);
    printf("  6p. newer higher QUIC RTT overrides older telemetry RTT: "
           "nacks=%" PRIu64 " suppressed=%" PRIu64 "\n",
           nacks_sent, nacks_supp);
    media_rig_destroy(rig);
  }

  /* 6q (P2 #2): small blocks with floor(K*max_extra/100)==0 emit 0 parity on
   * themselves while accruing credit for a later eligible K>=4 block */
  {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 25U,
                                 .proactive_confidence = 95U};
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19564, 10ULL * MEDIA_MS, 64U, &pol, MOQ_TRACK_VIDEO,
                        "rs-reg-small-accrual", 60U, &trk);
    size_t row_cap = transport_get_datagram_symbol_size(rig->ep[0].transport) -
                     QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    uint8_t *big = malloc(4U * row_cap);
    assert(big != NULL);
    rig->measure_active = true;

    for (unsigned i = 0U; i < 16U; i++) {
      assert(rsb_pub_stamped(rig, trk, 0U, i, i, big, row_cap,
                             QLINQ_DEADLINE_FINITE, 45000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 5U);
    }
    assert(rig->obs.emitted_par_syms == 0U);

    assert(rsb_pub_stamped(rig, trk, 0U, 20U, 20U, big, 4U * row_cap,
                           QLINQ_DEADLINE_FINITE, 45000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 25U);
    assert(rig->obs.emitted_par_syms == 1U && rig->rx_tracks[0].on_time == 17U);
    printf("  6q. small K=1 blocks accrue credit for eligible K=4 block: "
           "k4_par=%" PRIu64 "\n",
           rig->obs.emitted_par_syms);
    free(big);
    media_rig_destroy(rig);
  }

  /* 6r (P2 #3): MTU reduction causing quicly_send to discard an oversized
   * queued datagram does not report the discarded source in wire traces */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19566, 10ULL * MEDIA_MS, 10U, &RSB_POL_UNCODED,
                        MOQ_TRACK_VIDEO, "rs-reg-mtu-discard", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    transport_conn_t *conn = transport_connection_at(tx, 0);
    size_t row_cap =
        transport_get_datagram_symbol_size(tx) - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    uint8_t *fill = malloc(12U * row_cap);
    uint8_t over[1220], fits[200];
    assert(fill != NULL);

    assert(rsb_pub_stamped(rig, trk, 0U, 0U, 0U, fill, 12U * row_cap,
                           QLINQ_DEADLINE_NONE, 0U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(rig, 0U);

    rig->measure_active = true;
    assert(rsb_pub_stamped(rig, trk, 0U, 1U, 1U, over, sizeof(over),
                           QLINQ_DEADLINE_NONE, 0U) == QLINQ_SEND_SENT);
    assert(rsb_pub_stamped(rig, trk, 0U, 2U, 2U, fits, sizeof(fits),
                           QLINQ_DEADLINE_NONE, 0U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(rig, 0U);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) >= 2U);
    assert(rig->obs.emitted_sys_syms == 0U);

    assert(quicly_set_max_udp_payload_size(conn->quic, 1200U) == 0);
    media_rig_step_ms(rig, 35U);
    assert(!rig->rx_tracks[0].seen[1] && rig->rx_tracks[0].seen[2]);
    assert(rig->obs.emitted_sys_syms == 1U);
    printf("  6r. MTU-discarded source excluded from wire observer: "
           "emitted_sys=%" PRIu64 "\n",
           rig->obs.emitted_sys_syms);
    free(fill);
    media_rig_destroy(rig);
  }

  /* 6s (P3 #1): blocked socket send attempts do not inflate total UDP counter
   */
  {
    moq_track_id_t trk;
    media_sim_rig_t *rig =
        rsb_setup_track(19568, 10ULL * MEDIA_MS, 64U, &RSB_POL_UNCODED,
                        MOQ_TRACK_VIDEO, "rs-reg-udp-blocked", 60U, &trk);
    transport_t *tx = rig->ep[0].transport;
    uint64_t pkts0 = tx->sockets[0].egress.packets_sent;
    uint64_t bytes0 = tx->sockets[0].egress.bytes_sent;
    rig->measure_active = true;

    rig->nodes[0].blocked = true;
    uint8_t pkt[500];
    for (unsigned i = 0U; i < 3U; i++) {
      assert(rsb_pub_stamped(rig, trk, 0U, i, i, pkt, sizeof(pkt),
                             QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(rig, 1U);
    }
    media_rig_step_ms(rig, 2U);
    assert(tx->sockets[0].egress.would_block >= 1U);
    assert(rig->obs.fwd_udp_pkts == 0U && rig->obs.fwd_udp_bytes == 0U);

    rig->nodes[0].blocked = false;
    media_rig_step_ms(rig, 25U);
    uint64_t eg_pkts = tx->sockets[0].egress.packets_sent - pkts0;
    uint64_t eg_bytes = tx->sockets[0].egress.bytes_sent - bytes0;
    assert(rig->obs.fwd_udp_pkts == eg_pkts &&
           rig->obs.fwd_udp_bytes == eg_bytes);
    assert(rig->rx_tracks[0].on_time == 3U);
    printf("  6s. blocked UDP retries excluded from wire counter: "
           "pkts=%" PRIu64 " bytes=%" PRIu64 "\n",
           rig->obs.fwd_udp_pkts, rig->obs.fwd_udp_bytes);
    media_rig_destroy(rig);
  }
}

int main(void) {
  test_immediate_systematic_emission();
  test_single_80sym_frame();
  test_sustained_video();
  test_sparse_audio();
  test_added_value_and_stress();
  test_review_regressions();
  printf("\n===RS BASELINE OK===\n");
  return 0;
}
