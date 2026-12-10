/* phase 5 cross-track scheduling and adaptive multipath acceptance suite */
#include "media_sim_fixture.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P5_MAX_LINKS 4U
#define P5_MAX_TRACK_RECS 2048U
#define P5_WIRE_LOG_CAP 4096U
#define P5_MAGIC 0x50355343U

typedef struct {
  uint32_t magic;
  uint32_t track_tag;
  uint32_t seq;
  uint64_t pub_ns;
  uint64_t budget_ns;
} p5_rec_hdr_t;

typedef struct {
  uint64_t prop_delay_ns;
  uint64_t rev_delay_ns;
  uint64_t rate_bps;
  uint64_t max_queue_ns;
  uint64_t free_at_ns;
  uint32_t loss_per_mille;
  bool blackhole_fwd;
  bool blackhole_rev;
  uint64_t fwd_pkts;
  uint64_t fwd_bytes;
  uint64_t tail_drops;
  uint64_t max_standing_q_ns;
} p5_bottleneck_t;

typedef struct {
  uint8_t alias;
  uint8_t path_id;
  uint8_t priority;
  bool is_keyframe;
  bool is_parity;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t symbol_index;
  uint64_t emit_ns;
} p5_wire_ev_t;

typedef struct {
  uint64_t delivered;
  uint64_t on_time;
  uint64_t late;
  uint64_t lat_ns[P5_MAX_TRACK_RECS];
  size_t lat_count;
  bool seen[P5_MAX_TRACK_RECS];
} p5_track_rx_t;

typedef struct {
  sim_network_t net;
  sim_node_t nodes[2];
  fixture_endpoint_t ep[2];
  transport_drive_host_t hosts[2];

  /* map client path index (0..3) to physical bottleneck index (0..3) */
  struct sockaddr_storage client_addrs[P5_MAX_LINKS];
  size_t client_addr_count;
  size_t path_to_bottleneck[P5_MAX_LINKS];
  p5_bottleneck_t bottlenecks[P5_MAX_LINKS];
  uint32_t loss_rng;

  p5_track_rx_t rx_tracks[4];
  p5_wire_ev_t wire_log[P5_WIRE_LOG_CAP];
  size_t wire_log_count;
  uint64_t path_fec_syms[TRANSPORT_MAX_SEND_PATHS];
} p5_rig_t;

static uint32_t p5_rng_next(uint32_t *st) {
  uint32_t x = *st ? *st : 0x51a5e501U;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *st = x;
  return x;
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t va = *(const uint64_t *)a;
  uint64_t vb = *(const uint64_t *)b;
  return (va > vb) - (va < vb);
}

static uint64_t p5_offered_percentile_ns(const p5_track_rx_t *rx,
                                         size_t offered_count, unsigned pct) {
  if (!rx || offered_count == 0)
    return 0;
  uint64_t *copy = malloc(offered_count * sizeof(*copy));
  assert(copy != NULL);
  size_t filled = rx->lat_count < offered_count ? rx->lat_count : offered_count;
  if (filled > 0)
    memcpy(copy, rx->lat_ns, filled * sizeof(*copy));
  for (size_t i = filled; i < offered_count; i++)
    copy[i] = UINT64_MAX;
  qsort(copy, offered_count, sizeof(*copy), cmp_u64);
  size_t idx = ((offered_count - 1U) * pct) / 100U;
  uint64_t res = copy[idx];
  free(copy);
  return res;
}

static uint64_t p5_percentile_ns(const p5_track_rx_t *rx, unsigned pct) {
  return rx ? p5_offered_percentile_ns(rx, rx->lat_count, pct) : 0;
}

static size_t p5_match_client_link(const p5_rig_t *rig,
                                   const struct sockaddr *addr) {
  for (size_t i = 0; i < rig->client_addr_count; i++) {
    if (transport_address_equal(addr,
                                (const struct sockaddr *)&rig->client_addrs[i]))
      return i;
  }
  return 0;
}

static void p5_on_fec_wire_emit(void *user_data, uint32_t conn_id,
                                const qlinq_wire_fec_header_t *hdr,
                                const uint8_t *fec_plain, size_t fec_len,
                                size_t fec_wire_bytes, uint64_t now_ns) {
  (void)conn_id;
  (void)fec_plain;
  (void)fec_len;
  (void)fec_wire_bytes;
  p5_rig_t *rig = user_data;
  if (!rig || !hdr)
    return;
  if (hdr->path_id < TRANSPORT_MAX_SEND_PATHS)
    rig->path_fec_syms[hdr->path_id]++;
  if (rig->wire_log_count < P5_WIRE_LOG_CAP) {
    bool is_par =
        (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
        ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0 &&
         hdr->data_symbols > 0 && hdr->symbol_index >= hdr->data_symbols);
    rig->wire_log[rig->wire_log_count++] =
        (p5_wire_ev_t){.alias = hdr->alias,
                       .path_id = hdr->path_id,
                       .priority = hdr->priority,
                       .is_keyframe = hdr->is_keyframe,
                       .is_parity = is_par,
                       .group_id = hdr->group_id,
                       .object_id = hdr->object_id,
                       .symbol_index = hdr->symbol_index,
                       .emit_ns = now_ns};
  }
}

static void p5_on_event(void *user_data, const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  p5_rig_t *rig =
      (p5_rig_t *)((uint8_t *)ep - (ep->server ? offsetof(p5_rig_t, ep[0])
                                               : offsetof(p5_rig_t, ep[1])));
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (ev->object.size >= sizeof(p5_rec_hdr_t)) {
      p5_rec_hdr_t rh;
      memcpy(&rh, ev->object.data, sizeof(rh));
      if (rh.magic == P5_MAGIC && rh.track_tag < 4U &&
          rh.seq < P5_MAX_TRACK_RECS) {
        p5_track_rx_t *trk = &rig->rx_tracks[rh.track_tag];
        if (!trk->seen[rh.seq]) {
          trk->seen[rh.seq] = true;
          trk->delivered++;
          uint64_t lat =
              rig->net.now_ns >= rh.pub_ns ? rig->net.now_ns - rh.pub_ns : 0U;
          if (trk->lat_count < P5_MAX_TRACK_RECS)
            trk->lat_ns[trk->lat_count++] = lat;
          if (rh.budget_ns == 0 || lat <= rh.budget_ns)
            trk->on_time++;
          else
            trk->late++;
        }
      }
    }
    return;
  }
  if (!ep->server && (ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED ||
                      ev->type == TRANSPORT_EVENT_OBJECT_LOST))
    return;
  fixture_event(ep, ev);
}

static ssize_t p5_sim_send(void *context, const transport_drive_path_t *path,
                           const struct sockaddr *source,
                           const struct sockaddr *destination, socklen_t len,
                           uint32_t ifindex, uint8_t ecn, size_t gso,
                           const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  p5_rig_t *rig =
      (p5_rig_t *)((uint8_t *)node->network - offsetof(p5_rig_t, net));
  bool is_fwd = (node == &rig->nodes[0]);
  const struct sockaddr *client_ep = is_fwd ? destination : source;
  size_t link_idx = p5_match_client_link(rig, client_ep);
  size_t b_idx =
      link_idx < P5_MAX_LINKS ? rig->path_to_bottleneck[link_idx] : 0;
  p5_bottleneck_t *bn = &rig->bottlenecks[b_idx];

  ssize_t accepted = 0;
  for (size_t i = 0; i < count; i++) {
    if ((is_fwd && bn->blackhole_fwd) || (!is_fwd && bn->blackhole_rev)) {
      accepted++;
      continue;
    }
    if (is_fwd && bn->loss_per_mille > 0 &&
        (p5_rng_next(&rig->loss_rng) % 1000U) < bn->loss_per_mille) {
      accepted++;
      continue;
    }
    uint64_t wire_bytes = (uint64_t)datagrams[i].iov_len + 28ULL;
    uint64_t q_delay_ns = 0;
    if (is_fwd && bn->rate_bps > 0) {
      uint64_t tx_ns = (wire_bytes * UINT64_C(8000000000)) / bn->rate_bps;
      uint64_t start_ns =
          bn->free_at_ns > rig->net.now_ns ? bn->free_at_ns : rig->net.now_ns;
      uint64_t standing_ns = start_ns - rig->net.now_ns;
      if (bn->max_queue_ns > 0 && standing_ns > bn->max_queue_ns) {
        bn->tail_drops++;
        accepted++;
        continue;
      }
      bn->free_at_ns = start_ns + tx_ns;
      q_delay_ns = (bn->free_at_ns - rig->net.now_ns);
      if (standing_ns > bn->max_standing_q_ns)
        bn->max_standing_q_ns = standing_ns;
    }
    if (is_fwd) {
      bn->fwd_pkts++;
      bn->fwd_bytes += datagrams[i].iov_len;
      rig->net.delay_ns = bn->prop_delay_ns + q_delay_ns;
    } else {
      rig->net.delay_ns = bn->rev_delay_ns;
    }
    ssize_t one = sim_send(context, path, source, destination, len, ifindex,
                           ecn, gso, &datagrams[i], 1U);
    if (one <= 0)
      break;
    accepted += one;
  }
  return accepted;
}

static uint32_t g_p5_det_jitter_rng = 0x5035cafeU;

static void p5_det_random_bytes(void *buf, size_t len) {
  uint8_t *dst = buf;
  for (size_t i = 0; i < len; i++) {
    if ((i & 3U) == 0U)
      (void)p5_rng_next(&g_p5_det_jitter_rng);
    dst[i] = (uint8_t)((g_p5_det_jitter_rng >> ((i & 3U) * 8U)) & 0xffU);
  }
}

static void p5_advance_ms(p5_rig_t *rig, unsigned ms) {
  for (unsigned i = 0; i < ms; i++)
    sim_advance(&rig->net, MEDIA_MS);
}

static void p5_setup_rig(p5_rig_t *rig, uint16_t port, const char *server_ip,
                         const char *const *client_ips, size_t num_client_ips,
                         uint8_t max_active_paths, uint32_t init_cwnd_pkts,
                         uint32_t probe_interval_ms) {
  memset(rig, 0, sizeof(*rig));
  rig->net.now_ns = UINT64_C(1000000000);
  rig->loss_rng = 0x50350001U;
  rig->ep[0].server = true;
  for (size_t i = 0; i < P5_MAX_LINKS; i++) {
    rig->path_to_bottleneck[i] = i;
    rig->bottlenecks[i].prop_delay_ns = 10U * MEDIA_MS;
    rig->bottlenecks[i].rev_delay_ns = 10U * MEDIA_MS;
  }
  rig->hosts[0] = sim_host(&rig->nodes[0], &rig->net);
  rig->hosts[1] = sim_host(&rig->nodes[1], &rig->net);
  rig->hosts[0].send = p5_sim_send;
  rig->hosts[1].send = p5_sim_send;

  transport_config_t scfg = transport_test_multipath_config(
      true, port, server_ip, NULL, NULL, NULL, p5_on_event, &rig->ep[0]);
  scfg.drive_host = &rig->hosts[0];
  scfg.ep.initial_cwnd_packets = init_cwnd_pkts;
  scfg.ep.max_active_paths = max_active_paths;
  scfg.ep.path_probe_interval_ms = probe_interval_ms;
  scfg.ep.limits.max_udp_payload_bytes = 1280U;
  scfg.ep.limits.max_fec_record_bytes = TRANSPORT_MAX_FEC_OBJECT_SIZE;

  transport_config_t ccfg = transport_test_multipath_config(
      false, port, client_ips[0], num_client_ips > 1 ? client_ips[1] : NULL,
      server_ip, NULL, p5_on_event, &rig->ep[1]);
  for (size_t i = 2; i < num_client_ips; i++)
    ccfg.ep.bind_addresses[ccfg.ep.bind_address_count++] = client_ips[i];
  ccfg.drive_host = &rig->hosts[1];
  ccfg.ep.initial_cwnd_packets = init_cwnd_pkts;
  ccfg.ep.max_active_paths = max_active_paths;
  ccfg.ep.path_probe_interval_ms = probe_interval_ms;
  ccfg.ep.limits.max_udp_payload_bytes = 1280U;
  ccfg.ep.limits.max_fec_record_bytes = TRANSPORT_MAX_FEC_OBJECT_SIZE;

  rig->nodes[0].transport = rig->ep[0].transport =
      transport_drive_create(&scfg);
  rig->nodes[1].transport = rig->ep[1].transport =
      transport_drive_create(&ccfg);
  assert(rig->ep[0].transport && rig->ep[1].transport);
  g_p5_det_jitter_rng = 0x5035cafeU;
  rig->ep[0].transport->tls_ctx.random_bytes = p5_det_random_bytes;
  rig->ep[1].transport->tls_ctx.random_bytes = p5_det_random_bytes;
  rig->ep[0].transport->quic_ctx.egress[0].enable_pmtud = 0;
  rig->ep[1].transport->quic_ctx.egress[0].enable_pmtud = 0;
  rig->ep[0].transport->fec_wire_emit_cb = p5_on_fec_wire_emit;
  rig->ep[0].transport->fec_wire_emit_user_data = rig;

  rig->client_addr_count = rig->nodes[1].path_count;
  for (size_t i = 0; i < rig->client_addr_count && i < P5_MAX_LINKS; i++)
    rig->client_addrs[i] = rig->nodes[1].paths[i].local;

  for (unsigned ms = 0; ms < 800U; ms++) {
    p5_advance_ms(rig, 1U);
    if (rig->ep[0].authenticated && rig->ep[1].authenticated) {
      size_t validated = 0;
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        quicly_path_stats_t st;
        if (quicly_get_path_stats(rig->ep[0].conn->quic, p, &st) == 0 &&
            st.validated && !st.abandoned &&
            quicly_is_path_available(rig->ep[0].conn->quic, p))
          validated++;
      }
      if (validated >= num_client_ips)
        break;
    }
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  p5_advance_ms(rig, 60U);
  rig->wire_log_count = 0;
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
}

static void p5_destroy_rig(p5_rig_t *rig) {
  transport_destroy(rig->ep[1].transport);
  transport_destroy(rig->ep[0].transport);
}

static void p5_subscribe(p5_rig_t *rig, moq_track_id_t track) {
  size_t prev_subs = rig->ep[0].subscriptions;
  assert(
      transport_subscribe_conn(rig->ep[1].transport, rig->ep[1].conn, track));
  for (unsigned ms = 0; ms < 200U && rig->ep[0].subscriptions == prev_subs;
       ms++)
    p5_advance_ms(rig, 1U);
  assert(rig->ep[0].subscriptions > prev_subs);
}

static qlinq_send_result_t p5_publish_rec(p5_rig_t *rig, moq_track_id_t track,
                                          uint32_t track_tag, uint64_t gid,
                                          uint32_t seq, size_t payload_len,
                                          bool is_kf, uint8_t prio,
                                          uint64_t budget_us) {
  assert(payload_len >= sizeof(p5_rec_hdr_t) && payload_len <= 262144U);
  uint8_t *buf = malloc(payload_len);
  assert(buf != NULL);
  memset(buf, (int)(0x30U + (seq & 0x3fU)), payload_len);
  p5_rec_hdr_t hdr = {.magic = P5_MAGIC,
                      .track_tag = track_tag,
                      .seq = seq,
                      .pub_ns = rig->net.now_ns,
                      .budget_ns = budget_us * MEDIA_US};
  memcpy(buf, &hdr, sizeof(hdr));
  moq_object_t obj = {.track_id = track,
                      .group_id = gid,
                      .object_id = seq,
                      .data = buf,
                      .size = payload_len,
                      .is_keyframe = is_kf,
                      .priority = prio,
                      .deadline_mode = budget_us != 0 ? QLINQ_DEADLINE_FINITE
                                                      : QLINQ_DEADLINE_NONE,
                      .deadline_budget_us = budget_us};
  qlinq_send_result_t res = transport_publish_ex(rig->ep[0].transport, &obj);
  free(buf);
  return res;
}

/* 1. cross-track importance hierarchy, obsolete-repair eviction & starvation */
static void test_section1_cross_track_importance(void) {
  printf("\n=== 1. CROSS-TRACK IMPORTANCE, EVICTION & STARVATION GUARD ===\n");
  const char *c_ips[1] = {"127.95.10.2"};
  p5_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  p5_setup_rig(rig, 20501, "127.95.10.1", c_ips, 1U, 0U, 16U, 0U);

  moq_track_id_t delta_trk = {.type = MOQ_TRACK_VIDEO,
                              .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                              .name = "p5-vid-delta"};
  moq_track_id_t kf_trk = {.type = MOQ_TRACK_VIDEO,
                           .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                           .name = "p5-vid-kf"};
  moq_track_id_t aud_trk = {.type = MOQ_TRACK_AUDIO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-audio"};
  moq_track_id_t rel_trk = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_RELIABLE,
                            .name = "p5-rel-cfg"};
  qlinq_repair_policy_t uncoded_pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                                  QLINQ_REPAIR_REACTIVE,
                                       .proactive_confidence = 0,
                                       .reactive_repair = false};
  qlinq_repair_policy_t reactive_pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                                   QLINQ_REPAIR_REACTIVE |
                                                   QLINQ_REPAIR_MAX_EXTRA,
                                        .proactive_confidence = 0,
                                        .reactive_repair = true,
                                        .max_extra_percent = 100};
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &delta_trk,
                                           &uncoded_pol));
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &aud_trk,
                                           &uncoded_pol));
  assert(transport_set_track_repair_policy(rig->ep[0].transport, &kf_trk,
                                           &reactive_pol));
  p5_subscribe(rig, delta_trk);
  p5_subscribe(rig, kf_trk);
  p5_subscribe(rig, aud_trk);
  p5_subscribe(rig, rel_trk);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *sconn = rig->ep[0].conn;
  uint8_t delta_alias = 0, kf_alias = 0, aud_alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions,
                                            &delta_trk, &delta_alias) == 0);
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions, &kf_trk,
                                            &kf_alias) == 0);
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions,
                                            &aud_trk, &aud_alias) == 0);

  /* seed one cached keyframe object (group 1, object 0) for reactive repair */
  assert(p5_publish_rec(rig, kf_trk, 1U, 1U, 0U, 900U, true, 2U, 80000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig, 25U);
  assert(rig->rx_tracks[1].on_time == 1U);

  /* 1a. saturate all 64 slots of native queue with disposable delta frames */
  rig->wire_log_count = 0;
  for (uint32_t s = 0; s < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; s++) {
    assert(p5_publish_rec(rig, delta_trk, 0U, 1U, s, 900U, false, 0U,
                          250000U) == QLINQ_SEND_SENT);
  }
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  /* another disposable delta must block when queue is full of equal class */
  assert(p5_publish_rec(rig, delta_trk, 0U, 1U, 99U, 900U, false, 0U,
                        250000U) == QLINQ_SEND_WOULD_BLOCK);

  /* inject fresh keyframe (45ms budget), tighter audio (22ms budget), and
   * urgent NACK repair while the queue is 64/64 full! */
  assert(p5_publish_rec(rig, kf_trk, 1U, 2U, 1U, 900U, true, 2U, 45000U) ==
         QLINQ_SEND_SENT);
  assert(p5_publish_rec(rig, aud_trk, 2U, 1U, 0U, 240U, false, 1U, 22000U) ==
         QLINQ_SEND_SENT);

  uint8_t nack_buf[64], frame_buf[96];
  size_t nack_len = 0;
  uint16_t miss0 = 0;
  assert(qlinq_wire_encode_nack(nack_buf, sizeof(nack_buf), kf_alias, 0, 1U, 0U,
                                &miss0, 1U, &nack_len) == QLINQ_WIRE_OK);
  assert(qlinq_wire_encode_frame_header(
             frame_buf, sizeof(frame_buf), QLINQ_WIRE_NACK, nack_len,
             TRANSPORT_WIRE_MAX_STREAM_PAYLOAD) == QLINQ_WIRE_OK);
  memcpy(frame_buf + QLINQ_WIRE_FRAME_HEADER_SIZE, nack_buf, nack_len);
  size_t total_flen = QLINQ_WIRE_FRAME_HEADER_SIZE + nack_len;
  size_t off = transport_stream_ingress_get(sconn->stream).len;
  size_t recvd = total_flen;
  uint64_t abs_off = sconn->stream->recvstate.data_off + off;
  assert(quicly_recvstate_update(&sconn->stream->recvstate, &abs_off, &recvd, 0,
                                 UINT64_MAX) == 0);
  sconn->stream->callbacks->on_receive(sconn->stream, off, frame_buf,
                                       total_flen);

  transport_stats_t st_after_preempt;
  assert(transport_get_stats(tx, &st_after_preempt));
  assert(st_after_preempt.ep.dgrams_preempted_by_importance >= 3U);

  p5_advance_ms(rig, 30U);
  assert(rig->wire_log_count >= 4U);
  /* verify strict wire departure hierarchy:
   * slot 0 = urgent repair (kf_alias, group 1, object 0)
   * slot 1 = audio (aud_alias, 22ms tighter deadline within class 2)
   * slot 2 = keyframe (kf_alias, group 2, object 1, 45ms deadline)
   * slot 3 = disposable delta (delta_alias) */
  assert(rig->wire_log[0].alias == kf_alias &&
         rig->wire_log[0].group_id == 1U && rig->wire_log[0].object_id == 0U);
  assert(rig->wire_log[1].alias == aud_alias);
  assert(rig->wire_log[2].alias == kf_alias &&
         rig->wire_log[2].group_id == 2U && rig->wire_log[2].object_id == 1U);
  assert(rig->wire_log[3].alias == delta_alias);
  assert(rig->rx_tracks[2].on_time == 1U && rig->rx_tracks[1].on_time == 2U);
  printf(
      "  1a. full-queue preemption & wire hierarchy: preempted=%" PRIu64
      " order=[repair,audio,keyframe,delta] audio_lat=%.2fms kf_lat=%.2fms\n",
      st_after_preempt.ep.dgrams_preempted_by_importance,
      (double)rig->rx_tracks[2].lat_ns[0] / 1e6,
      (double)rig->rx_tracks[1].lat_ns[1] / 1e6);

  /* drain remaining queue */
  p5_advance_ms(rig, 250U);

  /* 1b. obsolete-repair eviction on cumulative ACK vs. cache eviction keeping
   * an already-built keyframe repair */
  assert(p5_publish_rec(rig, kf_trk, 1U, 3U, 2U, 900U, true, 2U, 90000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig, 25U);
  assert(transport_sent_cache_find(&tx->sent_cache, &kf_trk, 3U, 2U) != NULL);

  rig->wire_log_count = 0;
  assert(qlinq_wire_encode_nack(nack_buf, sizeof(nack_buf), kf_alias, 0, 3U, 2U,
                                &miss0, 1U, &nack_len) == QLINQ_WIRE_OK);
  assert(qlinq_wire_encode_frame_header(
             frame_buf, sizeof(frame_buf), QLINQ_WIRE_NACK, nack_len,
             TRANSPORT_WIRE_MAX_STREAM_PAYLOAD) == QLINQ_WIRE_OK);
  memcpy(frame_buf + QLINQ_WIRE_FRAME_HEADER_SIZE, nack_buf, nack_len);
  off = transport_stream_ingress_get(sconn->stream).len;
  recvd = total_flen;
  abs_off = sconn->stream->recvstate.data_off + off;
  assert(quicly_recvstate_update(&sconn->stream->recvstate, &abs_off, &recvd, 0,
                                 UINT64_MAX) == 0);
  sconn->stream->callbacks->on_receive(sconn->stream, off, frame_buf,
                                       total_flen);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) == 1U);

  /* cumulative checkpoint ACK advancing past (3, 2) marks repair obsolete */
  transport_checkpoint_ack_state_t *ck_ack =
      transport_checkpoint_ack(sconn, kf_alias);
  assert(ck_ack != NULL);
  ck_ack->acked_initialized = true;
  ck_ack->acked_group_id = 3U;
  ck_ack->acked_object_id = 2U;

  p5_advance_ms(rig, 10U);
  transport_stats_t st_obs;
  assert(transport_get_stats(tx, &st_obs));
  assert(st_obs.ep.obsolete_repairs_dropped >= 1U);
  assert(rig->wire_log_count == 0U);

  /* now publish (3, 5), queue its repair, and evict (3, 5) from sent_cache ->
   * already-built live keyframe repair must STILL emit on the wire! */
  uint64_t obs_before_cache_evict = st_obs.ep.obsolete_repairs_dropped;
  assert(p5_publish_rec(rig, kf_trk, 1U, 3U, 5U, 900U, true, 2U, 90000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig, 25U);
  rig->wire_log_count = 0;
  assert(qlinq_wire_encode_nack(nack_buf, sizeof(nack_buf), kf_alias, 0, 3U, 5U,
                                &miss0, 1U, &nack_len) == QLINQ_WIRE_OK);
  assert(qlinq_wire_encode_frame_header(
             frame_buf, sizeof(frame_buf), QLINQ_WIRE_NACK, nack_len,
             TRANSPORT_WIRE_MAX_STREAM_PAYLOAD) == QLINQ_WIRE_OK);
  memcpy(frame_buf + QLINQ_WIRE_FRAME_HEADER_SIZE, nack_buf, nack_len);
  off = transport_stream_ingress_get(sconn->stream).len;
  recvd = total_flen;
  abs_off = sconn->stream->recvstate.data_off + off;
  assert(quicly_recvstate_update(&sconn->stream->recvstate, &abs_off, &recvd, 0,
                                 UINT64_MAX) == 0);
  sconn->stream->callbacks->on_receive(sconn->stream, off, frame_buf,
                                       total_flen);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) == 1U);
  (void)transport_sent_cache_release_object(&tx->sent_cache, &kf_trk, 3U, 5U);
  p5_advance_ms(rig, 10U);
  transport_stats_t st_obs2;
  assert(transport_get_stats(tx, &st_obs2));
  assert(st_obs2.ep.obsolete_repairs_dropped == obs_before_cache_evict);
  assert(rig->wire_log_count == 1U);
  printf("  1b. obsolete-repair eviction & cache-evict survival: "
         "ack_dropped=%" PRIu64 " cache_evict_emitted=%zu\n",
         st_obs.ep.obsolete_repairs_dropped, rig->wire_log_count);

  /* 1c. anti-starvation guard under continuous high-importance injection +
   * sustained multi-track contention benchmark */
  rig->wire_log_count = 0;
  for (uint32_t d = 0; d < 12U; d++) {
    assert(p5_publish_rec(rig, delta_trk, 0U, 4U, 100U + d, 600U, false, 0U,
                          200000U) == QLINQ_SEND_SENT);
  }
  for (uint32_t a = 0; a < 20U; a++) {
    assert(p5_publish_rec(rig, aud_trk, 2U, 4U, 10U + a, 200U, false, 1U,
                          150000U) == QLINQ_SEND_SENT);
  }
  p5_advance_ms(rig, 5U);
  size_t early_delta_emitted = 0;
  size_t check_window = rig->wire_log_count < 18U ? rig->wire_log_count : 18U;
  assert(check_window >= 10U);
  for (size_t i = 0; i < check_window; i++) {
    if (rig->wire_log[i].alias == delta_alias)
      early_delta_emitted++;
  }
  assert(early_delta_emitted >= 1U);
  p5_advance_ms(rig, 120U);

  /* sustained 1.5s contention over 4 Mbps bottleneck with 1.5% loss */
  qlinq_repair_policy_t aud_live_pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                                   QLINQ_REPAIR_MIN_INITIAL,
                                        .proactive_confidence = 95,
                                        .min_initial_parity_symbols = 1};
  assert(transport_set_track_repair_policy(tx, &aud_trk, &aud_live_pol));
  memset(rig->rx_tracks, 0, sizeof(rig->rx_tracks));
  rig->loss_rng = 0x50351c01U;
  rig->bottlenecks[0].rate_bps = UINT64_C(4000000);
  rig->bottlenecks[0].max_queue_ns = 14U * MEDIA_MS;
  rig->bottlenecks[0].loss_per_mille = 15U;
  uint32_t d_seq = 0, k_seq = 0, a_seq = 0;
  for (unsigned ms = 0; ms < 1500U; ms++) {
    if (ms % 20U == 0U) {
      (void)p5_publish_rec(rig, aud_trk, 2U, 10U, a_seq++, 220U, false, 1U,
                           32000U);
    }
    if (ms % 60U == 0U) {
      (void)p5_publish_rec(rig, kf_trk, 1U, 10U + k_seq, k_seq, 1800U, true, 2U,
                           68000U);
      k_seq++;
    }
    if (ms % 3U == 0U) {
      (void)p5_publish_rec(rig, delta_trk, 0U, 10U, d_seq++, 1100U, false, 0U,
                           55000U);
    }
    p5_advance_ms(rig, 1U);
  }
  p5_advance_ms(rig, 80U);
  uint64_t aud_p99_ns = p5_percentile_ns(&rig->rx_tracks[2], 99U);
  printf("  1c. sustained contention (4 Mbps, 1.5%% loss): audio=%" PRIu64
         "/%u (p99=%.2fms) kf=%" PRIu64 "/%u delta_live=%" PRIu64
         "/%u early_guard=%zu\n",
         rig->rx_tracks[2].on_time, a_seq, (double)aud_p99_ns / 1e6,
         rig->rx_tracks[1].on_time, k_seq, rig->rx_tracks[0].on_time, d_seq,
         early_delta_emitted);
  assert(rig->rx_tracks[2].on_time * 100U >= (uint64_t)a_seq * 94U);
  assert(aud_p99_ns <= 28U * MEDIA_MS);
  assert(rig->rx_tracks[1].on_time * 100U >= (uint64_t)k_seq * 90U);
  assert(rig->rx_tracks[0].on_time >= 100U);

  /* 1d. staged DRR queue importance ordering alongside reliable stream data */
  rig->bottlenecks[0].loss_per_mille = 0U;
  rig->bottlenecks[0].max_queue_ns = 0U;
  rig->bottlenecks[0].free_at_ns = 0U;
  rig->bottlenecks[0].rate_bps = UINT64_C(20000000);
  p5_advance_ms(rig, 100U);
  assert(p5_publish_rec(rig, rel_trk, 3U, 20U, 0U, 8192U, false, 2U, 0U) ==
         QLINQ_SEND_SENT);
  sconn->dgram_drr_initialized = true;
  sconn->dgram_drr_deficit = 0;
  uint8_t dummy_delta[128] = {0}, dummy_aud[128] = {0}, dummy_rep[128] = {0};
  qlinq_wire_fec_header_t wh = {.alias = delta_alias,
                                .group_id = 30U,
                                .object_id = 1U,
                                .total_symbols = 1U,
                                .data_symbols = 1U,
                                .symbol_size = 64U,
                                .original_size = 64U};
  assert(qlinq_wire_encode_fec_header(dummy_delta, sizeof(dummy_delta), &wh) ==
         QLINQ_WIRE_OK);
  wh.alias = aud_alias;
  wh.priority = 2U;
  assert(qlinq_wire_encode_fec_header(dummy_aud, sizeof(dummy_aud), &wh) ==
         QLINQ_WIRE_OK);
  wh.alias = kf_alias;
  wh.group_id = 3U;
  wh.object_id = 99U;
  assert(qlinq_wire_encode_fec_header(dummy_rep, sizeof(dummy_rep), &wh) ==
         QLINQ_WIRE_OK);
  size_t st_lim = transport_datagram_payload_limit(sconn, 0);
  assert(st_lim > 200U);
  transport_deadline_meta_t dl_d = {
      .importance_class = TRANSPORT_DGRAM_DISPOSABLE_DELTA, .evictable = true};
  transport_deadline_meta_t dl_a = {
      .importance_class = TRANSPORT_DGRAM_KEYFRAME_AUDIO, .evictable = false};
  transport_deadline_meta_t dl_r = {
      .importance_class = TRANSPORT_DGRAM_URGENT_REPAIR, .evictable = false};
  assert(transport_stage_datagram_on_quic_path_meta(
      sconn, 0, st_lim, ptls_iovec_init(dummy_delta, 122U), dl_d));
  assert(transport_stage_datagram_on_quic_path_meta(
      sconn, 0, st_lim, ptls_iovec_init(dummy_aud, 122U), dl_a));
  assert(transport_stage_datagram_on_quic_path_meta(
      sconn, 0, st_lim, ptls_iovec_init(dummy_rep, 122U), dl_r));
  assert(sconn->dgram_stage_count == 3U);
  sconn->dgram_drr_deficit = 4500;
  rig->wire_log_count = 0;
  transport_flush_staged_datagrams(tx, sconn);
  assert(sconn->dgram_stage_count == 0U);
  p5_advance_ms(rig, 25U);
  assert(rig->wire_log_count >= 3U);
  assert(rig->wire_log[0].alias == kf_alias &&
         rig->wire_log[1].alias == aud_alias &&
         rig->wire_log[2].alias == delta_alias);
  printf("  1d. DRR staged queue importance alongside reliable stream:"
         " order=[repair,audio,delta] ok\n");

  p5_destroy_rig(rig);
  free(rig);
}

/* 2. workload-aware path pinning vs. goodput-weighted multi-path striping */
static void test_section2_pinning_vs_striping(void) {
  printf("\n=== 2. WORKLOAD-AWARE PATH PINNING VS. GOODPUT STRIPING ===\n");
  const char *c_ips[2] = {"127.96.1.2", "127.96.2.2"};
  p5_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  p5_setup_rig(rig, 20502, "127.96.0.1", c_ips, 2U, 0U, 64U, 0U);

  /* path 0: fast 7 ms OWD; path 1: slow 36 ms OWD */
  rig->bottlenecks[0].prop_delay_ns = 7U * MEDIA_MS;
  rig->bottlenecks[0].rev_delay_ns = 7U * MEDIA_MS;
  rig->bottlenecks[0].rate_bps = UINT64_C(12000000);
  rig->bottlenecks[1].prop_delay_ns = 36U * MEDIA_MS;
  rig->bottlenecks[1].rev_delay_ns = 36U * MEDIA_MS;
  rig->bottlenecks[1].rate_bps = UINT64_C(12000000);

  moq_track_id_t aud_trk = {.type = MOQ_TRACK_AUDIO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-mp-audio"};
  moq_track_id_t vid_trk = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-mp-video"};
  p5_subscribe(rig, aud_trk);
  p5_subscribe(rig, vid_trk);

  /* warm both paths' RTT measurements so scheduler sees 14ms vs 72ms RTT */
  for (int w = 0; w < 6; w++) {
    (void)quicly_request_path_probe(rig->ep[0].conn->quic, 0);
    (void)quicly_request_path_probe(rig->ep[0].conn->quic, 1);
    p5_advance_ms(rig, 80U);
  }
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  memset(rig->rx_tracks, 0, sizeof(rig->rx_tracks));

  /* 2a. 30 audio blocks (K=1..2, 24ms budget) + 30 small video blocks (K=3,
   * 30ms budget) must pin 100% to fast path 0 (zero cross-path skew) */
  for (uint32_t i = 0; i < 30U; i++) {
    assert(p5_publish_rec(rig, aud_trk, 0U, 1U, i, 1500U, false, 1U, 24000U) ==
           QLINQ_SEND_SENT);
    assert(p5_publish_rec(rig, vid_trk, 1U, 1U, i, 3000U, false, 1U, 30000U) ==
           QLINQ_SEND_SENT);
    p5_advance_ms(rig, 15U);
  }
  p5_advance_ms(rig, 80U);
  transport_stats_t st_pin;
  assert(transport_get_stats(rig->ep[0].transport, &st_pin));
  uint64_t p0_pin_syms = rig->path_fec_syms[0];
  uint64_t p1_pin_syms = rig->path_fec_syms[1];
  assert(p0_pin_syms >= 120U && p1_pin_syms == 0U);
  assert(rig->rx_tracks[0].on_time == 30U && rig->rx_tracks[1].on_time == 30U);
  assert(st_pin.ep.multipath_pinned_blocks >= 60U);
  printf("  2a. small-block & audio pinning (7ms vs 36ms): path0_syms=%" PRIu64
         " path1_syms=%" PRIu64 " audio_on_time=%" PRIu64
         "/30 small_vid_on_time=%" PRIu64 "/30 pinned_blocks=%" PRIu64 "\n",
         p0_pin_syms, p1_pin_syms, rig->rx_tracks[0].on_time,
         rig->rx_tracks[1].on_time, st_pin.ep.multipath_pinned_blocks);

  /* 2b. large K=14 video block with tight 28ms budget must exclude 36ms path */
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  assert(p5_publish_rec(rig, vid_trk, 2U, 2U, 0U, 15500U, true, 2U, 28000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig, 60U);
  assert(rig->path_fec_syms[0] >= 14U && rig->path_fec_syms[1] == 0U);
  assert(rig->rx_tracks[2].on_time == 1U);
  printf(
      "  2b. deadline-viable filter on K=14 (28ms budget): path0_syms=%" PRIu64
      " path1_syms=%" PRIu64 " on_time=%" PRIu64 "/1\n",
      rig->path_fec_syms[0], rig->path_fec_syms[1], rig->rx_tracks[2].on_time);

  /* 2c. make both disjoint paths deadline-viable (10ms @ 10Mbps + 14ms @ 8Mbps)
   * and send 20 large K=24 (27KB) video frames with 80ms budget -> must stripe
   * across both paths proportionally */
  rig->bottlenecks[0].prop_delay_ns = 10U * MEDIA_MS;
  rig->bottlenecks[0].rev_delay_ns = 10U * MEDIA_MS;
  rig->bottlenecks[0].rate_bps = UINT64_C(10000000);
  rig->bottlenecks[1].prop_delay_ns = 14U * MEDIA_MS;
  rig->bottlenecks[1].rev_delay_ns = 14U * MEDIA_MS;
  rig->bottlenecks[1].rate_bps = UINT64_C(8000000);
  for (int w = 0; w < 6; w++) {
    (void)quicly_request_path_probe(rig->ep[0].conn->quic, 0);
    (void)quicly_request_path_probe(rig->ep[0].conn->quic, 1);
    p5_advance_ms(rig, 60U);
  }
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  for (uint32_t f = 0; f < 20U; f++) {
    assert(p5_publish_rec(rig, vid_trk, 3U, 3U, f, 27000U, f == 0U, 1U,
                          85000U) == QLINQ_SEND_SENT);
    p5_advance_ms(rig, 25U);
  }
  p5_advance_ms(rig, 120U);
  transport_stats_t st_str;
  assert(transport_get_stats(rig->ep[0].transport, &st_str));
  printf("  2c. large-block striping (10ms+14ms disjoint): path0_syms=%" PRIu64
         " path1_syms=%" PRIu64 " striped_blocks=%" PRIu64 " on_time=%" PRIu64
         "/20\n",
         rig->path_fec_syms[0], rig->path_fec_syms[1],
         st_str.ep.multipath_striped_blocks, rig->rx_tracks[3].on_time);
  assert(rig->path_fec_syms[0] > 100U && rig->path_fec_syms[1] > 50U);
  assert(st_str.ep.multipath_striped_blocks >= 10U);
  assert(rig->rx_tracks[3].on_time == 20U);

  /* 2d. open-block grouped DATA (K<=4) pins to fast path, and small block
   * spills cleanly onto path 1 when fast path 0 queue saturates */
  rig->bottlenecks[0].prop_delay_ns = 7U * MEDIA_MS;
  rig->bottlenecks[0].rev_delay_ns = 7U * MEDIA_MS;
  rig->bottlenecks[1].prop_delay_ns = 36U * MEDIA_MS;
  rig->bottlenecks[1].rev_delay_ns = 36U * MEDIA_MS;
  for (int w = 0; w < 5; w++) {
    (void)quicly_request_path_probe(rig->ep[0].conn->quic, 0);
    (void)quicly_request_path_probe(rig->ep[0].conn->quic, 1);
    p5_advance_ms(rig, 60U);
  }
  moq_track_id_t grp_trk = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-open-grp"};
  p5_subscribe(rig, grp_trk);
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  for (uint32_t g = 0; g < 3U; g++) {
    qlinq_send_result_t gr =
        p5_publish_rec(rig, grp_trk, 0U, 5U, 100U + g, 700U, false, 1U, 30000U);
    assert(gr == QLINQ_SEND_BUFFERED || gr == QLINQ_SEND_SENT);
  }
  assert(transport_publish_flush_grouped(rig->ep[0].transport));
  p5_advance_ms(rig, 40U);
  assert(rig->path_fec_syms[0] >= 2U && rig->path_fec_syms[1] == 0U);

  /* saturate path 0 queue to 63/64 with dummy frames -> K=3 block spills */
  uint8_t pad = 0xff;
  while (quicly_get_num_datagram_frames_path(rig->ep[0].conn->quic, 0) <
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1U) {
    assert(transport_queue_datagram(rig->ep[0].conn, 0,
                                    ptls_iovec_init(&pad, 1U)));
  }
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  assert(p5_publish_rec(rig, vid_trk, 1U, 6U, 99U, 3000U, false, 1U, 95000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig, 90U);
  assert(rig->path_fec_syms[1] >= 2U);
  printf("  2d. open-block grouped pinning & full-queue spillover:"
         " spill_path1_syms=%" PRIu64 " ok\n",
         rig->path_fec_syms[1]);

  p5_destroy_rig(rig);
  free(rig);
}

/* 3. shared-bottleneck detection (SBD), A/B gate & instant leader failover */
typedef struct {
  uint64_t on_time;
  uint64_t p95_ns;
  uint64_t p99_ns;
  uint64_t offered_p95_ns;
  uint64_t offered_p99_ns;
  uint64_t tail_drops;
  uint64_t max_q_ns;
  uint64_t sbd_demotions;
} p5_sbd_result_t;

static p5_sbd_result_t run_shared_bottleneck_experiment(bool force_uncoupled,
                                                        bool shared_subnet,
                                                        uint16_t port) {
  const char *same_sub[2] = {"127.97.5.2", "127.97.5.3"};
  const char *diff_sub[2] = {"127.71.1.2", "127.72.2.2"};
  const char *const *ips = shared_subnet ? same_sub : diff_sub;
  p5_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  p5_setup_rig(rig, port, "127.97.0.1", ips, 2U, 0U, 24U, 0U);

  /* route both QUIC paths through physical bottleneck 0 (shared uplink) */
  rig->path_to_bottleneck[0] = 0U;
  rig->path_to_bottleneck[1] = 0U;
  rig->bottlenecks[0].prop_delay_ns = 10U * MEDIA_MS;
  rig->bottlenecks[0].rev_delay_ns = 10U * MEDIA_MS;
  rig->bottlenecks[0].rate_bps = UINT64_C(4600000);
  rig->bottlenecks[0].max_queue_ns = 46U * MEDIA_MS;

  /* toggle only SBD demotion while keeping identical live path estimation */
  rig->ep[0].transport->sbd_disabled = force_uncoupled;

  moq_track_id_t vid_trk = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-sbd-video"};
  moq_track_id_t enh_trk = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-sbd-enh"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                          QLINQ_REPAIR_MAX_EXTRA |
                                          QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                               .proactive_confidence = 95,
                               .max_extra_percent = 12,
                               .max_initial_extra_percent = 12};
  assert(
      transport_set_track_repair_policy(rig->ep[0].transport, &vid_trk, &pol));
  assert(
      transport_set_track_repair_policy(rig->ep[0].transport, &enh_trk, &pol));
  p5_subscribe(rig, vid_trk);
  p5_subscribe(rig, enh_trk);
  rig->loss_rng = 0x50353a01U;

  /* 90 frames @ 50 fps (20 ms interval): 7.2 KB base video (prio 1, 52 ms
   * budget) + 5.5 KB disposable enhancement layer (prio 0, 44 ms budget)
   * competing across a 4.6 Mbps shared physical uplink with 46 ms buffer */
  uint32_t sent_frames = 0;
  uint32_t enh_frames = 0;
  for (unsigned f = 0; f < 90U; f++) {
    (void)p5_publish_rec(rig, vid_trk, 0U, 1U, sent_frames++, 7200U,
                         (f % 30U) == 0U, 1U, 52000U);
    (void)p5_publish_rec(rig, enh_trk, 1U, 1U, enh_frames++, 5500U, false, 0U,
                         44000U);
    p5_advance_ms(rig, 20U);
  }
  p5_advance_ms(rig, 150U);
  transport_stats_t st;
  assert(transport_get_stats(rig->ep[0].transport, &st));
  p5_sbd_result_t out = {
      .on_time = rig->rx_tracks[0].on_time,
      .p95_ns = p5_percentile_ns(&rig->rx_tracks[0], 95U),
      .p99_ns = p5_percentile_ns(&rig->rx_tracks[0], 99U),
      .offered_p95_ns = p5_offered_percentile_ns(&rig->rx_tracks[0], 90U, 95U),
      .offered_p99_ns = p5_offered_percentile_ns(&rig->rx_tracks[0], 90U, 99U),
      .tail_drops = rig->bottlenecks[0].tail_drops,
      .max_q_ns = rig->bottlenecks[0].max_standing_q_ns,
      .sbd_demotions = st.ep.sbd_demotions};
  p5_destroy_rig(rig);
  free(rig);
  return out;
}

static void test_section3_shared_bottleneck_detection(void) {
  printf("\n=== 3. SHARED-BOTTLENECK DETECTION (SBD) & FAILOVER ===\n");
  p5_sbd_result_t uncoupled =
      run_shared_bottleneck_experiment(true, true, 20503);
  p5_sbd_result_t sbd_topo =
      run_shared_bottleneck_experiment(false, true, 20504);
  p5_sbd_result_t sbd_tunnel =
      run_shared_bottleneck_experiment(false, false, 20505);

  printf("  3a. shared uplink A/B (90 base frames, 52ms budget):\n");
  printf("      uncoupled 2-path : on_time=%" PRIu64
         "/90 p95=%.2fms p99=%.2fms offered_p95=%s%.2fms offered_p99=%s%.2fms"
         " tail_drops=%" PRIu64 " demotions=%" PRIu64 "\n",
         uncoupled.on_time, (double)uncoupled.p95_ns / 1e6,
         (double)uncoupled.p99_ns / 1e6,
         uncoupled.offered_p95_ns == UINT64_MAX ? ">" : "",
         uncoupled.offered_p95_ns == UINT64_MAX
             ? 52.0
             : (double)uncoupled.offered_p95_ns / 1e6,
         uncoupled.offered_p99_ns == UINT64_MAX ? ">" : "",
         uncoupled.offered_p99_ns == UINT64_MAX
             ? 52.0
             : (double)uncoupled.offered_p99_ns / 1e6,
         uncoupled.tail_drops, uncoupled.sbd_demotions);
  printf("      SBD (/24 hint)   : on_time=%" PRIu64
         "/90 p95=%.2fms p99=%.2fms offered_p95=%s%.2fms offered_p99=%s%.2fms"
         " tail_drops=%" PRIu64 " demotions=%" PRIu64 "\n",
         sbd_topo.on_time, (double)sbd_topo.p95_ns / 1e6,
         (double)sbd_topo.p99_ns / 1e6,
         sbd_topo.offered_p95_ns == UINT64_MAX ? ">" : "",
         sbd_topo.offered_p95_ns == UINT64_MAX
             ? 52.0
             : (double)sbd_topo.offered_p95_ns / 1e6,
         sbd_topo.offered_p99_ns == UINT64_MAX ? ">" : "",
         sbd_topo.offered_p99_ns == UINT64_MAX
             ? 52.0
             : (double)sbd_topo.offered_p99_ns / 1e6,
         sbd_topo.tail_drops, sbd_topo.sbd_demotions);
  printf("      SBD (2 tunnels)  : on_time=%" PRIu64
         "/90 p95=%.2fms p99=%.2fms offered_p95=%s%.2fms offered_p99=%s%.2fms"
         " tail_drops=%" PRIu64 " demotions=%" PRIu64 "\n",
         sbd_tunnel.on_time, (double)sbd_tunnel.p95_ns / 1e6,
         (double)sbd_tunnel.p99_ns / 1e6,
         sbd_tunnel.offered_p95_ns == UINT64_MAX ? ">" : "",
         sbd_tunnel.offered_p95_ns == UINT64_MAX
             ? 52.0
             : (double)sbd_tunnel.offered_p95_ns / 1e6,
         sbd_tunnel.offered_p99_ns == UINT64_MAX ? ">" : "",
         sbd_tunnel.offered_p99_ns == UINT64_MAX
             ? 52.0
             : (double)sbd_tunnel.offered_p99_ns / 1e6,
         sbd_tunnel.tail_drops, sbd_tunnel.sbd_demotions);

  assert(sbd_topo.sbd_demotions >= 1U);
  assert(sbd_tunnel.sbd_demotions >= 1U);
  assert(sbd_topo.on_time > uncoupled.on_time);
  assert(sbd_tunnel.on_time > uncoupled.on_time);
  assert(sbd_topo.p95_ns < uncoupled.p95_ns);
  assert(sbd_tunnel.p95_ns < uncoupled.p95_ns);
  assert(sbd_topo.offered_p95_ns < uncoupled.offered_p95_ns);
  assert(sbd_tunnel.offered_p95_ns < uncoupled.offered_p95_ns);
  assert(sbd_topo.offered_p99_ns <= 52U * MEDIA_MS);
  assert(sbd_tunnel.offered_p99_ns <= 52U * MEDIA_MS);
  assert(sbd_topo.offered_p99_ns < uncoupled.offered_p99_ns);
  assert(sbd_tunnel.offered_p99_ns < uncoupled.offered_p99_ns);

  /* 3c. disjoint bottlenecks negative test + 3d. instant failover from SBD
   * cooldown when leader path blackholes */
  const char *disjoint_ips[2] = {"127.73.1.2", "127.74.2.2"};
  p5_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  p5_setup_rig(rig, 20506, "127.73.0.1", disjoint_ips, 2U, 0U, 24U, 0U);
  /* path 0 congested (tight rate + loss), path 1 completely clean & disjoint */
  rig->path_to_bottleneck[0] = 0U;
  rig->path_to_bottleneck[1] = 1U;
  rig->bottlenecks[0].rate_bps = UINT64_C(2500000);
  rig->bottlenecks[0].max_queue_ns = 25U * MEDIA_MS;
  rig->bottlenecks[0].loss_per_mille = 30U;
  rig->bottlenecks[1].rate_bps = UINT64_C(20000000);
  rig->bottlenecks[1].loss_per_mille = 0U;

  moq_track_id_t trk = {.type = MOQ_TRACK_VIDEO,
                        .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                        .name = "p5-disjoint"};
  p5_subscribe(rig, trk);
  for (uint32_t f = 0; f < 30U; f++) {
    (void)p5_publish_rec(rig, trk, 0U, 1U, f, 14000U, f == 0U, 1U, 70000U);
    p5_advance_ms(rig, 25U);
  }
  transport_stats_t st_dis;
  assert(transport_get_stats(rig->ep[0].transport, &st_dis));
  assert(st_dis.ep.sbd_demotions == 0U);
  printf("  3c. disjoint bottlenecks negative check: false_demotions=%" PRIu64
         "\n",
         st_dis.ep.sbd_demotions);

  /* now switch both paths onto bottleneck 0 to trigger SBD cooldown on one
   * sibling, then blackhole the active leader and assert 0ms cooldown release
   */
  rig->path_to_bottleneck[1] = 0U;
  rig->bottlenecks[0].rate_bps = UINT64_C(4000000);
  rig->bottlenecks[0].max_queue_ns = 22U * MEDIA_MS;
  rig->bottlenecks[0].loss_per_mille = 20U;
  size_t cooled_path = SIZE_MAX, leader_path = SIZE_MAX;
  for (uint32_t f = 30U; f < 100U; f++) {
    if (f % 8U == 0U) {
      if (rig->bottlenecks[0].free_at_ns < rig->net.now_ns)
        rig->bottlenecks[0].free_at_ns = rig->net.now_ns;
      rig->bottlenecks[0].free_at_ns += 12U * MEDIA_MS;
    }
    (void)p5_publish_rec(rig, trk, 0U, 2U, f, 13000U, false, 1U, 60000U);
    p5_advance_ms(rig, 25U);
    uint64_t now_ms = (uint64_t)transport_now_ms(rig->ep[0].transport);
    for (size_t p = 0; p < 2U; p++) {
      if (transport_phase5_path_is_sbd_cooled(rig->ep[0].conn, p, now_ms)) {
        cooled_path = p;
        leader_path = 1U - p;
        break;
      }
    }
    if (cooled_path != SIZE_MAX)
      break;
  }
  assert(cooled_path != SIZE_MAX && leader_path != SIZE_MAX);
  /* route cooled sibling back to clean bottleneck 1 and blackhole leader */
  rig->path_to_bottleneck[leader_path] = 0U;
  rig->path_to_bottleneck[cooled_path] = 1U;
  rig->bottlenecks[0].blackhole_fwd = true;
  rig->bottlenecks[0].blackhole_rev = true;

  uint64_t before_failover_rx = rig->rx_tracks[0].on_time;
  bool cooldown_cleared = false;
  for (uint32_t step = 0; step < 30U; step++) {
    (void)p5_publish_rec(rig, trk, 0U, 3U, 200U + step, 3000U, false, 1U,
                         55000U);
    p5_advance_ms(rig, 20U);
    uint64_t now_ms = (uint64_t)transport_now_ms(rig->ep[0].transport);
    quicly_path_stats_t lst;
    if (quicly_get_path_stats(rig->ep[0].conn->quic, leader_path, &lst) == 0 &&
        transport_path_is_suspect(&lst)) {
      assert(!transport_phase5_path_is_sbd_cooled(rig->ep[0].conn, cooled_path,
                                                  now_ms));
      assert(transport_phase5_path_is_schedulable(rig->ep[0].conn, cooled_path,
                                                  now_ms));
      cooldown_cleared = true;
    }
  }
  transport_stats_t st_fo;
  assert(transport_get_stats(rig->ep[0].transport, &st_fo));
  assert(cooldown_cleared);
  assert(st_fo.ep.active_path_promotions >= 1U);
  assert(rig->rx_tracks[0].on_time > before_failover_rx + 10U);
  printf("  3d. SBD leader PTO failover: cooled_path=%zu promoted immediately,"
         " post_failover_on_time=%" PRIu64 "\n",
         cooled_path, rig->rx_tracks[0].on_time - before_failover_rx);

  p5_destroy_rig(rig);
  free(rig);
}

/* 4. bounded active set (K=2 of N=4), 20% hysteresis & +/-20% timer jitter */
static size_t count_mask_bits(const transport_path_mask_t *m) {
  size_t c = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (transport_path_mask_test(m, p))
      c++;
  }
  return c;
}

static void test_section4_active_set_hysteresis_and_jitter(void) {
  printf(
      "\n=== 4. BOUNDED ACTIVE SET (K=2/4), HYSTERESIS & +/-20%% JITTER ===\n");

  /* 4a. verify +/-20% jitter distribution and exact antithetic pair mean */
  bool pend = false;
  uint32_t next_ms = 0;
  uint32_t rng = 0x12345678U;
  uint32_t min_j = UINT32_MAX, max_j = 0;
  uint64_t sum_pairs = 0;
  for (unsigned i = 0; i < 200U; i++) {
    uint32_t r1 = p5_rng_next(&rng);
    uint32_t v1 = transport_jitter_interval_ms(100U, r1, &pend, &next_ms);
    assert(pend && v1 >= 80U && v1 <= 120U);
    uint32_t v2 = transport_jitter_interval_ms(100U, 0U, &pend, &next_ms);
    assert(!pend && v2 >= 80U && v2 <= 120U && v1 + v2 == 200U);
    if (v1 < min_j)
      min_j = v1;
    if (v1 > max_j)
      max_j = v1;
    if (v2 < min_j)
      min_j = v2;
    if (v2 > max_j)
      max_j = v2;
    sum_pairs += (uint64_t)v1 + (uint64_t)v2;

    uint32_t cd =
        transport_jitter_interval_ms(500U, p5_rng_next(&rng), NULL, NULL);
    assert(cd >= 400U && cd <= 600U);
  }
  assert(min_j <= 84U && max_j >= 116U && sum_pairs == 200ULL * 200ULL);
  for (unsigned i = 0; i < 64U; i++) {
    uint32_t r_max = (i == 0U) ? UINT32_MAX : p5_rng_next(&rng);
    uint32_t j_one =
        transport_jitter_interval_ms(UINT32_MAX, r_max, NULL, NULL);
    assert(j_one >= UINT32_MAX - (UINT32_MAX / 5U));
    bool mp = false;
    uint32_t mn = 0;
    uint32_t jp1 = transport_jitter_interval_ms(UINT32_MAX, r_max, &mp, &mn);
    uint32_t jp2 = transport_jitter_interval_ms(UINT32_MAX, 0U, &mp, &mn);
    assert(jp1 >= UINT32_MAX - (UINT32_MAX / 5U));
    assert(jp2 >= UINT32_MAX - (UINT32_MAX / 5U));
  }
  printf("  4a. +/-20%% timer jitter verified: range=[%u, %u]ms "
         "pair_mean=100.0ms\n",
         min_j, max_j);

  /* 4b. K=2 active out of N=4 paths, single-standby rotation probing,
   * <20% anti-flapping hysteresis, >20% promotion, and PTO instant promotion */
  const char *c_ips[4] = {"127.98.1.2", "127.98.2.2", "127.98.3.2",
                          "127.98.4.2"};
  p5_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  p5_setup_rig(rig, 20507, "127.98.0.1", c_ips, 4U, 2U, 32U, 0U);

  /* initial forward OWDs: path0=8ms, path1=16ms, path2=30ms, path3=40ms;
   * uniform 8ms reverse delay isolates forward-path ranking from cross-path
   * MPQUIC ACK return selection */
  const uint64_t init_owds_ms[4] = {8U, 16U, 30U, 40U};
  for (size_t i = 0; i < 4U; i++) {
    rig->bottlenecks[i].prop_delay_ns = init_owds_ms[i] * MEDIA_MS;
    rig->bottlenecks[i].rev_delay_ns = 8U * MEDIA_MS;
    rig->bottlenecks[i].rate_bps = UINT64_C(15000000);
  }

  transport_conn_t *sconn = rig->ep[0].conn;
  /* warm RTT measurements on all 4 paths and converge active set to {0, 1} */
  for (int w = 0; w < 8; w++) {
    for (size_t p = 0; p < 4U; p++)
      (void)quicly_request_path_probe(sconn->quic, p);
    p5_advance_ms(rig, 90U);
  }
  assert(count_mask_bits(&sconn->active_path_mask) == 2U);
  assert(count_mask_bits(&sconn->standby_path_mask) == 2U);
  assert(transport_path_mask_test(&sconn->active_path_mask, 0U) &&
         transport_path_mask_test(&sconn->active_path_mask, 1U));
  assert(transport_path_mask_test(&sconn->standby_path_mask, 2U) &&
         transport_path_mask_test(&sconn->standby_path_mask, 3U));

  moq_track_id_t vid_trk = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p5-k2-n4"};
  p5_subscribe(rig, vid_trk);
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));

  /* record standby acked packets before 900ms run (path_probe_interval_ms==0,
   * so ONLY automatic single-standby background probing probes paths 2 & 3!) */
  quicly_path_stats_t st2_before, st3_before;
  assert(quicly_get_path_stats(sconn->quic, 2U, &st2_before) == 0);
  assert(quicly_get_path_stats(sconn->quic, 3U, &st3_before) == 0);

  for (uint32_t f = 0; f < 18U; f++) {
    assert(p5_publish_rec(rig, vid_trk, 0U, 1U, f, 16000U, f == 0U, 1U,
                          80000U) == QLINQ_SEND_SENT);
    p5_advance_ms(rig, 50U);
  }
  quicly_path_stats_t st2_after, st3_after;
  assert(quicly_get_path_stats(sconn->quic, 2U, &st2_after) == 0);
  assert(quicly_get_path_stats(sconn->quic, 3U, &st3_after) == 0);

  /* zero FEC data symbols leaked onto standby paths 2 & 3, while background
   * single-standby rotation probed BOTH standby paths! */
  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);
  assert(rig->path_fec_syms[2] == 0U && rig->path_fec_syms[3] == 0U);
  uint64_t stby_probes_2 = st2_after.acked - st2_before.acked;
  uint64_t stby_probes_3 = st3_after.acked - st3_before.acked;
  assert(stby_probes_2 >= 1U && stby_probes_3 >= 1U &&
         stby_probes_2 + stby_probes_3 <= 10U);
  printf("  4b. K=2 of N=4 active cap & 1-standby probe: active_syms=[%" PRIu64
         ",%" PRIu64 "] standby_syms=[%" PRIu64 ",%" PRIu64
         "] standby_probes=[%" PRIu64 ",%" PRIu64 "]\n",
         rig->path_fec_syms[0], rig->path_fec_syms[1], rig->path_fec_syms[2],
         rig->path_fec_syms[3], stby_probes_2, stby_probes_3);

  /* 4c. hysteresis anti-flapping: give standby path 2 a ~9% RTT advantage over
   * active path 1 (14ms vs 16ms fwd OWD -> 22ms vs 24ms RTT, < 20% margin) */
  transport_stats_t st_h0;
  assert(transport_get_stats(rig->ep[0].transport, &st_h0));
  rig->bottlenecks[2].prop_delay_ns = 14U * MEDIA_MS;
  for (uint32_t step = 0; step < 24U; step++) {
    assert(p5_publish_rec(rig, vid_trk, 0U, 2U, step, 14000U, false, 1U,
                          80000U) == QLINQ_SEND_SENT);
    p5_advance_ms(rig, 50U);
  }
  transport_stats_t st_h1;
  assert(transport_get_stats(rig->ep[0].transport, &st_h1));
  assert(st_h1.ep.active_path_promotions == st_h0.ep.active_path_promotions);
  assert(st_h1.ep.hysteresis_suppressed_switches >
         st_h0.ep.hysteresis_suppressed_switches);
  assert(transport_path_mask_test(&sconn->active_path_mask, 1U) &&
         !transport_path_mask_test(&sconn->active_path_mask, 2U));
  printf("  4c. <20%% RTT oscillation anti-flapping: promotions_delta=%" PRIu64
         " suppressed_switches=%" PRIu64 "\n",
         st_h1.ep.active_path_promotions - st_h0.ep.active_path_promotions,
         st_h1.ep.hysteresis_suppressed_switches -
             st_h0.ep.hysteresis_suppressed_switches);

  /* 4d. genuine >20% improvement: standby path 2 improves to 8ms fwd while
   * active path 1 degrades to 28ms fwd -> standby path 2 promotes cleanly! */
  rig->bottlenecks[1].prop_delay_ns = 28U * MEDIA_MS;
  rig->bottlenecks[2].prop_delay_ns = 8U * MEDIA_MS;
  for (uint32_t step = 0; step < 20U; step++) {
    assert(p5_publish_rec(rig, vid_trk, 0U, 3U, step, 14000U, false, 1U,
                          80000U) == QLINQ_SEND_SENT);
    p5_advance_ms(rig, 50U);
    if (transport_path_mask_test(&sconn->active_path_mask, 2U))
      break;
  }
  transport_stats_t st_h2;
  assert(transport_get_stats(rig->ep[0].transport, &st_h2));
  assert(transport_path_mask_test(&sconn->active_path_mask, 0U) &&
         transport_path_mask_test(&sconn->active_path_mask, 2U) &&
         !transport_path_mask_test(&sconn->active_path_mask, 1U));
  assert(st_h2.ep.active_path_promotions ==
         st_h1.ep.active_path_promotions + 1U);
  printf("  4d. >20%% sustained improvement promotion: active_set={0,2}"
         " promotions_delta=%" PRIu64 "\n",
         st_h2.ep.active_path_promotions - st_h1.ep.active_path_promotions);

  /* 4e. blackhole active path 0 -> immediate standby promotion on PTO suspect
   */
  rig->ep[1].transport->path_probe_interval_ms = 100U;
  rig->bottlenecks[0].blackhole_fwd = true;
  bool promoted_on_pto = false;
  for (uint32_t step = 0; step < 30U; step++) {
    (void)p5_publish_rec(rig, vid_trk, 0U, 4U, step, 14000U, false, 1U, 80000U);
    p5_advance_ms(rig, 25U);
    quicly_path_stats_t p0_st;
    if (quicly_get_path_stats(sconn->quic, 0U, &p0_st) == 0 &&
        transport_path_is_suspect(&p0_st)) {
      assert(!transport_path_mask_test(&sconn->active_path_mask, 0U));
      assert(count_mask_bits(&sconn->active_path_mask) == 2U);
      promoted_on_pto = true;
      break;
    }
  }
  transport_stats_t st_h3;
  assert(transport_get_stats(rig->ep[0].transport, &st_h3));
  assert(promoted_on_pto);
  assert(st_h3.ep.active_path_promotions > st_h2.ep.active_path_promotions);
  printf("  4e. immediate standby promotion on PTO failover: active_count=%zu"
         " promotions_total=%" PRIu64 "\n",
         count_mask_bits(&sconn->active_path_mask),
         st_h3.ep.active_path_promotions);

  p5_destroy_rig(rig);
  free(rig);
}

static void make_synth_fec_dgram(uint8_t *buf, size_t total_len, uint8_t alias,
                                 uint64_t gid, uint64_t oid, uint16_t sym_idx,
                                 uint16_t k, bool is_kf, uint8_t prio,
                                 uint64_t origin_ns, uint64_t budget_us) {
  assert(total_len >= QLINQ_WIRE_FEC_HEADER_SIZE);
  size_t pay_len = total_len - QLINQ_WIRE_FEC_HEADER_SIZE;
  memset(buf, 0x5a, total_len);
  qlinq_wire_fec_header_t h = {.alias = alias,
                               .flags = QLINQ_WIRE_FEC_FLAG_EOB,
                               .group_id = gid,
                               .object_id = oid,
                               .symbol_index = sym_idx,
                               .total_symbols = k,
                               .data_symbols = k,
                               .symbol_size = (uint16_t)pay_len,
                               .original_size = (uint32_t)pay_len,
                               .wire_payload_size = (uint16_t)pay_len,
                               .is_keyframe = is_kf,
                               .priority = prio,
                               .send_time_ns = origin_ns,
                               .origin_time_ns = origin_ns,
                               .remaining_budget_us = budget_us};
  assert(qlinq_wire_encode_fec_header(buf, total_len, &h) == QLINQ_WIRE_OK);
}

static void test_section5_review_regressions(void) {
  printf("\n=== 5. REVIEW REGRESSION COVERAGE ===\n");

  /* 5a-5e: single-path staged transfer, middle-class & same-class guards,
   * MTU-reduction rollback, and grouped high-priority early OPEN_BLOCK */
  const char *c1_ip[1] = {"127.99.1.2"};
  p5_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  p5_setup_rig(rig, 20508, "127.99.0.1", c1_ip, 1U, 0U, 64U, 0U);
  rig->bottlenecks[0].prop_delay_ns = 8U * MEDIA_MS;
  rig->bottlenecks[0].rev_delay_ns = 8U * MEDIA_MS;
  rig->bottlenecks[0].rate_bps = UINT64_C(20000000);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *sconn = rig->ep[0].conn;
  moq_track_id_t delta_trk = {.type = MOQ_TRACK_VIDEO,
                              .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                              .name = "p5-r-delta"};
  moq_track_id_t aud_grp_trk = {.type = MOQ_TRACK_DATA,
                                .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                                .name = "p5-r-hi-grp"};
  p5_subscribe(rig, delta_trk);
  p5_subscribe(rig, aud_grp_trk);

  uint8_t delta_alias = 0, aud_alias = 0;
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions,
                                            &delta_trk, &delta_alias) == 0);
  assert(transport_subscriptions_find_alias(&sconn->send_subscriptions,
                                            &aud_grp_trk, &aud_alias) == 0);

  /* 5a. full 64-slot combined native (20) + staged (44) transfers 100% of
   * accepted staged symbols without losing any symbol */
  size_t lim0 = quicly_get_datagram_payload_limit(sconn->quic, 0U);
  assert(lim0 > 400U);
  uint8_t raw[1300];
  for (uint16_t i = 0; i < 20U; i++) {
    make_synth_fec_dgram(raw, 200U, delta_alias, 10U, i, 0U, 1U, false, 0U,
                         rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    transport_deadline_meta_t dl = {.origin_time_ns = rig->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                    .evictable = true};
    assert(transport_queue_datagram_on_quic_path_meta(
        sconn, 0U, lim0, ptls_iovec_init(raw, 200U), dl));
  }
  for (uint16_t i = 0; i < 44U; i++) {
    make_synth_fec_dgram(raw, 200U, delta_alias, 11U, i, 0U, 1U, false, 0U,
                         rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    transport_deadline_meta_t dl = {.origin_time_ns = rig->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                    .evictable = true};
    assert(transport_stage_datagram_on_quic_path_meta(
        sconn, 0U, lim0, ptls_iovec_init(raw, 200U), dl));
  }
  assert(transport_conn_num_datagrams_path(sconn, 0U) == 64U);
  transport_flush_staged_datagrams(tx, sconn);
  assert(sconn->dgram_stage_count == 0U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 64U);
  p5_advance_ms(rig, 150U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 0U);
  printf(
      "  5a. full 64-slot staged->native transfer preserved 64/64 symbols\n");

  /* 5b. staged 3-class fairness guard drains middle STANDARD class */
  rig->wire_log_count = 0;
  make_synth_fec_dgram(raw, 180U, delta_alias, 12U, 1U, 0U, 1U, false, 1U,
                       rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_stage_datagram_on_quic_path_meta(
      sconn, 0U, lim0, ptls_iovec_init(raw, 180U),
      (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                  .importance_class = TRANSPORT_DGRAM_STANDARD,
                                  .evictable = true}));
  make_synth_fec_dgram(raw, 180U, delta_alias, 12U, 2U, 0U, 1U, false, 0U,
                       rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_stage_datagram_on_quic_path_meta(
      sconn, 0U, lim0, ptls_iovec_init(raw, 180U),
      (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                  .evictable = true}));
  for (uint16_t i = 0; i < 12U; i++) {
    make_synth_fec_dgram(raw, 180U, aud_alias, 12U, 100U + i, 0U, 1U, false, 2U,
                         rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_stage_datagram_on_quic_path_meta(
        sconn, 0U, lim0, ptls_iovec_init(raw, 180U),
        (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_KEYFRAME_AUDIO,
                                    .evictable = false}));
  }
  sconn->dgram_drr_initialized = false;
  transport_flush_staged_datagrams(tx, sconn);
  p5_advance_ms(rig, 60U);
  int std_pos = -1, low_pos = -1;
  for (size_t i = 0; i < rig->wire_log_count; i++) {
    if (rig->wire_log[i].group_id == 12U && rig->wire_log[i].object_id == 1U)
      std_pos = (int)i;
    if (rig->wire_log[i].group_id == 12U && rig->wire_log[i].object_id == 2U)
      low_pos = (int)i;
  }
  assert(std_pos >= 0 && std_pos <= 9 && low_pos > std_pos);
  printf("  5b. staged 3-class fairness guard: standard_pos=%d delta_pos=%d\n",
         std_pos, low_pos);

  /* 5c. native same-class tight-deadline audio cannot indefinitely bypass
   * unbounded keyframe */
  rig->wire_log_count = 0;
  make_synth_fec_dgram(raw, 220U, delta_alias, 13U, 999U, 0U, 1U, true, 2U,
                       rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_meta(
      sconn, 0U, lim0, ptls_iovec_init(raw, 220U),
      (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_KEYFRAME_AUDIO,
                                  .evictable = false}));
  for (uint16_t i = 0; i < 16U; i++) {
    uint64_t exp = rig->net.now_ns + 35U * MEDIA_MS;
    make_synth_fec_dgram(raw, 160U, aud_alias, 13U, i, 0U, 1U, false, 2U,
                         rig->net.now_ns, 35000U);
    assert(transport_queue_datagram_on_quic_path_meta(
        sconn, 0U, lim0, ptls_iovec_init(raw, 160U),
        (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                    .expires_at_ns = exp,
                                    .has_finite_record = true,
                                    .importance_class =
                                        TRANSPORT_DGRAM_KEYFRAME_AUDIO,
                                    .evictable = false}));
  }
  p5_advance_ms(rig, 60U);
  int kf_same_pos = -1;
  for (size_t i = 0; i < rig->wire_log_count; i++) {
    if (rig->wire_log[i].group_id == 13U && rig->wire_log[i].object_id == 999U)
      kf_same_pos = (int)i;
  }
  assert(kf_same_pos >= 0 && kf_same_pos <= 9);
  printf("  5c. native same-class keyframe protected at wire_pos=%d (<=9)\n",
         kf_same_pos);

  /* 5d. MTU reduction on 64/64 full queue fails oversize publish without
   * evicting any queued frame; 5e. grouped AUDIO emits early OPEN_BLOCK over
   * 64/64 full DISPOSABLE_DELTA queue */
  for (uint16_t i = 0; i < 64U; i++) {
    make_synth_fec_dgram(raw, 200U, delta_alias, 14U, i, 0U, 1U, false, 0U,
                         rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sconn, 0U, lim0, ptls_iovec_init(raw, 200U),
        (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                    .evictable = true}));
  }
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 64U);
  transport_stats_t st_mtu0, st_mtu1;
  assert(transport_get_stats(tx, &st_mtu0));
  assert(quicly_set_max_udp_payload_size(sconn->quic, 1200U) == 0);
  make_synth_fec_dgram(raw, 1210U, aud_alias, 14U, 500U, 0U, 1U, true, 2U,
                       rig->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(!transport_queue_datagram_on_quic_path_meta(
      sconn, 0U, lim0, ptls_iovec_init(raw, 1210U),
      (transport_deadline_meta_t){.origin_time_ns = rig->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_KEYFRAME_AUDIO,
                                  .evictable = false}));
  assert(transport_get_stats(tx, &st_mtu1));
  assert(st_mtu1.ep.dgrams_preempted_by_importance ==
         st_mtu0.ep.dgrams_preempted_by_importance);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 64U);
  printf(
      "  5d. MTU-reduced oversize publish rolled back cleanly (64/64 kept)\n");

  /* 5e. while queue is STILL 64/64 full of delta frames, publish 1200B grouped
   * AUDIO record (sealed_symbols >= 1 before group flush) -> early OPEN_BLOCK
   * systematic symbol preempts immediately without waiting for T_block! */
  assert(p5_publish_rec(rig, aud_grp_trk, 2U, 15U, 0U, 1150U, false, 2U,
                        60000U) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.open_emitted);
  assert(sconn->fec_block_symbols_sent >= 1U);
  p5_advance_ms(rig, 150U);
  printf("  5e. high-priority grouped OPEN_BLOCK preempted full delta queue\n");
  p5_destroy_rig(rig);
  free(rig);

  /* 5f. open-block pinning picks faster completion when lower-OWD / previously
   * pinned path has queued backlog */
  const char *c2_ips[2] = {"127.99.2.2", "127.99.3.2"};
  p5_rig_t *rig2 = calloc(1, sizeof(*rig2));
  assert(rig2 != NULL);
  p5_setup_rig(rig2, 20509, "127.99.0.1", c2_ips, 2U, 0U, 32U, 0U);
  rig2->bottlenecks[0].prop_delay_ns = 7U * MEDIA_MS;
  rig2->bottlenecks[0].rev_delay_ns = 7U * MEDIA_MS;
  rig2->bottlenecks[1].prop_delay_ns = 12U * MEDIA_MS;
  rig2->bottlenecks[1].rev_delay_ns = 7U * MEDIA_MS;
  for (int w = 0; w < 6; w++) {
    (void)quicly_request_path_probe(rig2->ep[0].conn->quic, 0U);
    (void)quicly_request_path_probe(rig2->ep[0].conn->quic, 1U);
    p5_advance_ms(rig2, 60U);
  }
  moq_track_id_t open_trk = {.type = MOQ_TRACK_DATA,
                             .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                             .name = "p5-r-open-pin"};
  p5_subscribe(rig2, open_trk);
  transport_conn_t *sc2 = rig2->ep[0].conn;
  sc2->has_pinned_open_path = true;
  sc2->pinned_open_quic_path = 0U;
  /* load path 0 with 40 queued frames so path 0 completion is much slower than
   * path 1's 12ms empty queue */
  uint8_t o_alias = 0;
  assert(transport_subscriptions_find_alias(&sc2->send_subscriptions, &open_trk,
                                            &o_alias) == 0);
  size_t lim2_0 = quicly_get_datagram_payload_limit(sc2->quic, 0U);
  for (uint16_t i = 0; i < 40U; i++) {
    make_synth_fec_dgram(raw, 900U, o_alias, 90U, i, 0U, 1U, false, 1U,
                         rig2->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc2, 0U, lim2_0, ptls_iovec_init(raw, 900U),
        (transport_deadline_meta_t){.origin_time_ns = rig2->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_STANDARD,
                                    .evictable = false}));
  }
  memset(rig2->path_fec_syms, 0, sizeof(rig2->path_fec_syms));
  assert(p5_publish_rec(rig2, open_trk, 0U, 1U, 0U, 1150U, false, 1U, 60000U) ==
         QLINQ_SEND_BUFFERED);
  assert(sc2->has_pinned_open_path && sc2->pinned_open_quic_path == 1U);
  printf("  5f. open-block pinning switched from backlogged 7ms path0 to faster"
         " 12ms path1\n");
  p5_destroy_rig(rig2);
  free(rig2);

  /* 5g. K=1 of N=3: subblock sizing preserves configured parity, writable API
   * ignores standby paths, and traffic on standby 1 still probes standby 2 */
  const char *c3_ips[3] = {"127.99.4.2", "127.99.5.2", "127.99.6.2"};
  p5_rig_t *rig3 = calloc(1, sizeof(*rig3));
  assert(rig3 != NULL);
  p5_setup_rig(rig3, 20510, "127.99.0.1", c3_ips, 3U, 1U, 64U, 0U);
  rig3->bottlenecks[0].prop_delay_ns = 7U * MEDIA_MS;
  rig3->bottlenecks[1].prop_delay_ns = 18U * MEDIA_MS;
  rig3->bottlenecks[2].prop_delay_ns = 26U * MEDIA_MS;
  for (size_t i = 0; i < 3U; i++) {
    rig3->bottlenecks[i].rev_delay_ns = 7U * MEDIA_MS;
    rig3->bottlenecks[i].rate_bps = UINT64_C(30000000);
  }
  transport_conn_t *sc3 = rig3->ep[0].conn;
  for (int w = 0; w < 6; w++) {
    for (size_t p = 0; p < 3U; p++)
      (void)quicly_request_path_probe(sc3->quic, p);
    p5_advance_ms(rig3, 70U);
  }
  assert(transport_path_mask_test(&sc3->active_path_mask, 0U));
  assert(transport_path_mask_test(&sc3->standby_path_mask, 1U) &&
         transport_path_mask_test(&sc3->standby_path_mask, 2U));

  moq_track_id_t sb_trk = {.type = MOQ_TRACK_VIDEO,
                           .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                           .name = "p5-r-subblock"};
  qlinq_repair_policy_t sb_pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                             QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                             QLINQ_REPAIR_MAX_EXTRA,
                                  .min_initial_parity_symbols = 6,
                                  .max_initial_extra_percent = 30,
                                  .max_extra_percent = 30};
  assert(transport_set_track_repair_policy(rig3->ep[0].transport, &sb_trk,
                                           &sb_pol));
  p5_subscribe(rig3, sb_trk);

  /* publish 72 KB frame (K=62, +6 parity = 68 > 64) -> without standby
   * exclusion, subblock sizing saw 3*64 slots, kept 1 block, and lost 4 of 6
   * parity symbols; with standby exclusion, splits into 2 subblocks preserving
   * >=6 parity symbols on each subblock (>=12 total)! */
  rig3->wire_log_count = 0;
  qlinq_send_result_t sb_r0 =
      p5_publish_rec(rig3, sb_trk, 0U, 1U, 0U, 72000U, true, 2U, 150000U);
  assert(sb_r0 == QLINQ_SEND_WOULD_BLOCK);
  p5_advance_ms(rig3, 40U);
  assert(p5_publish_rec(rig3, sb_trk, 0U, 1U, 0U, 72000U, true, 2U, 150000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig3, 80U);
  size_t sb_par_emitted = 0;
  for (size_t i = 0; i < rig3->wire_log_count; i++) {
    if (rig3->wire_log[i].is_parity)
      sb_par_emitted++;
  }
  assert(sb_par_emitted >= 12U);

  /* fill active path 0 to 52/64 (>= 75% threshold) while standbys 1 & 2 are
   * completely empty -> transport_is_track_ready must return false! */
  uint8_t sb_alias = 0;
  assert(transport_subscriptions_find_alias(&sc3->send_subscriptions, &sb_trk,
                                            &sb_alias) == 0);
  size_t lim3_0 = quicly_get_datagram_payload_limit(sc3->quic, 0U);
  for (uint16_t i = 0; i < 52U; i++) {
    make_synth_fec_dgram(raw, 200U, sb_alias, 50U, i, 0U, 1U, false, 0U,
                         rig3->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc3, 0U, lim3_0, ptls_iovec_init(raw, 200U),
        (transport_deadline_meta_t){.origin_time_ns = rig3->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                    .evictable = true}));
  }
  assert(!transport_is_track_ready(rig3->ep[0].transport, &sb_trk));
  p5_advance_ms(rig3, 80U);

  /* inject traffic on standby path 1 every 60ms -> standby path 2 must STILL
   * receive background probes on schedule! */
  sc3->standby_probe_cursor = 1U;
  quicly_path_stats_t p2_b0, p2_b1;
  assert(quicly_get_path_stats(sc3->quic, 2U, &p2_b0) == 0);
  for (int step = 0; step < 10; step++) {
    (void)quicly_request_path_probe(sc3->quic, 1U);
    p5_advance_ms(rig3, 60U);
  }
  assert(quicly_get_path_stats(sc3->quic, 2U, &p2_b1) == 0);
  assert(p2_b1.acked > p2_b0.acked);
  printf("  5g. K=1/3 subblock parity=%zu (>=8), writable=false on standby, "
         "standby2_probes=%" PRIu64 "\n",
         sb_par_emitted, p2_b1.acked - p2_b0.acked);

  /* 5h. single delay spike on path 0 (then idle) + later spike on disjoint
   * path 1 must NOT demote independent paths */
  p5_destroy_rig(rig3);
  free(rig3);
  const char *c4_ips[2] = {"127.95.1.2", "127.96.2.2"};
  p5_rig_t *rig4 = calloc(1, sizeof(*rig4));
  assert(rig4 != NULL);
  p5_setup_rig(rig4, 20511, "127.95.0.1", c4_ips, 2U, 0U, 32U, 0U);
  rig4->path_to_bottleneck[0] = 0U;
  rig4->path_to_bottleneck[1] = 1U;
  for (size_t i = 0; i < 2U; i++) {
    rig4->bottlenecks[i].prop_delay_ns = 10U * MEDIA_MS;
    rig4->bottlenecks[i].rev_delay_ns = 10U * MEDIA_MS;
    rig4->bottlenecks[i].rate_bps = UINT64_C(10000000);
  }
  moq_track_id_t s_trk = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p5-r-spike"};
  p5_subscribe(rig4, s_trk);
  /* cause one isolated 25ms spike on bottleneck 0 only */
  rig4->bottlenecks[0].free_at_ns = rig4->net.now_ns + 25U * MEDIA_MS;
  assert(p5_publish_rec(rig4, s_trk, 0U, 1U, 0U, 10000U, true, 1U, 90000U) ==
         QLINQ_SEND_SENT);
  p5_advance_ms(rig4, 250U);
  /* now cause isolated spikes on bottleneck 1 while path 0 is slower/pinned off
   * or idle across multiple periodic ticks */
  rig4->bottlenecks[0].prop_delay_ns = 22U * MEDIA_MS;
  for (uint32_t f = 1U; f <= 8U; f++) {
    rig4->bottlenecks[1].free_at_ns = rig4->net.now_ns + 22U * MEDIA_MS;
    assert(p5_publish_rec(rig4, s_trk, 0U, 1U, f, 2000U, false, 1U, 90000U) ==
           QLINQ_SEND_SENT);
    p5_advance_ms(rig4, 60U);
  }
  transport_stats_t st_sp;
  assert(transport_get_stats(rig4->ep[0].transport, &st_sp));
  assert(st_sp.ep.sbd_demotions == 0U);
  printf(
      "  5h. isolated stale spike + independent path spikes: demotions=%" PRIu64
      "\n",
      st_sp.ep.sbd_demotions);
  p5_destroy_rig(rig4);
  free(rig4);

  /* 5i-5l: alias-reuse obsolete repair guard, interleaved isolate_finite
   * same-class starvation guard, and fairness-protected prefix accounting */
  const char *c5_ip[1] = {"127.99.7.2"};
  p5_rig_t *rig5 = calloc(1, sizeof(*rig5));
  assert(rig5 != NULL);
  p5_setup_rig(rig5, 20512, "127.99.0.1", c5_ip, 1U, 0U, 64U, 0U);
  rig5->bottlenecks[0].prop_delay_ns = 8U * MEDIA_MS;
  rig5->bottlenecks[0].rev_delay_ns = 8U * MEDIA_MS;
  rig5->bottlenecks[0].rate_bps = UINT64_C(20000000);
  transport_t *tx5 = rig5->ep[0].transport;
  transport_conn_t *sc5 = rig5->ep[0].conn;

  moq_track_id_t trk_a = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p5-r-alias-a"};
  moq_track_id_t trk_b = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p5-r-alias-b"};
  p5_subscribe(rig5, trk_a);
  uint8_t reused_alias = 0;
  assert(transport_subscriptions_find_alias(&sc5->send_subscriptions, &trk_a,
                                            &reused_alias) == 0);
  const transport_subscription_state_t *st_a =
      transport_subscriptions_get_state(&sc5->send_subscriptions, reused_alias);
  assert(st_a != NULL && st_a->generation != 0U);
  uint64_t gen_a = st_a->generation;

  size_t lim5 = quicly_get_datagram_payload_limit(sc5->quic, 0U);
  make_synth_fec_dgram(raw, 220U, reused_alias, 0U, 0U, 0U, 1U, false, 2U,
                       rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_meta(
      sc5, 0U, lim5, ptls_iovec_init(raw, 220U),
      (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_URGENT_REPAIR,
                                  .is_repair = true,
                                  .repair_alias = reused_alias,
                                  .repair_sub_generation = gen_a,
                                  .repair_group_id = 0U,
                                  .repair_object_id = 0U}));
  /* peer unsubscribes track A and subscribes track B reusing the exact same
   * wire alias before the queued repair leaves the sender */
  transport_subscriptions_remove(&sc5->send_subscriptions, trk_a.type,
                                 trk_a.name);
  assert(transport_subscriptions_add(&sc5->send_subscriptions, trk_b.type,
                                     trk_b.flags, trk_b.name, reused_alias));
  const transport_subscription_state_t *st_b =
      transport_subscriptions_get_state(&sc5->send_subscriptions, reused_alias);
  assert(st_b != NULL && st_b->generation != gen_a);

  transport_stats_t obs0, obs1;
  assert(transport_get_stats(tx5, &obs0));
  rig5->wire_log_count = 0;
  p5_advance_ms(rig5, 25U);
  assert(transport_get_stats(tx5, &obs1));
  assert(obs1.ep.obsolete_repairs_dropped ==
         obs0.ep.obsolete_repairs_dropped + 1U);
  assert(rig5->wire_log_count == 0U);
  printf("  5i. queued repair dropped on alias reuse (gen %" PRIu64
         " -> %" PRIu64 ")\n",
         gen_a, st_b->generation);

  /* 5k. interleaved isolate_finite send: warm 270ms RTT (260ms fwd + 10ms rev),
   * enter congestion avoidance, and launch 1120B filler packets spaced 28ms
   * (>25ms max_ack_delay) apart before the first filler reaches the client at
   * +260ms. That creates a 1-ACK-every-28ms conveyor belt freeing EXACTLY ONE
   * 1120B CWND slot per step, forcing isolate_finite -> q_count==0 -> reattach
   * on every step; streak must persist and emit keyframe at wire_pos == 8! */
  rig5->bottlenecks[0].rate_bps = UINT64_C(20000000);
  rig5->bottlenecks[0].prop_delay_ns = 260U * MEDIA_MS;
  rig5->bottlenecks[0].rev_delay_ns = 10U * MEDIA_MS;
  for (int w = 0; w < 5; w++) {
    (void)quicly_request_path_probe(sc5->quic, 0U);
    p5_advance_ms(rig5, 300U);
  }
  rig5->bottlenecks[0].loss_per_mille = 1000U;
  make_synth_fec_dgram(raw, 1120U, reused_alias, 75U, 0U, 0U, 1U, false, 1U,
                       rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_meta(
      sc5, 0U, lim5, ptls_iovec_init(raw, 1120U),
      (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                  .importance_class = TRANSPORT_DGRAM_STANDARD,
                                  .evictable = false}));
  p5_advance_ms(rig5, 5U);
  rig5->bottlenecks[0].loss_per_mille = 0U;
  for (uint16_t p = 1U; p <= 4U; p++) {
    make_synth_fec_dgram(raw, 1120U, reused_alias, 75U, p, 0U, 1U, false, 1U,
                         rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc5, 0U, lim5, ptls_iovec_init(raw, 1120U),
        (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_STANDARD,
                                    .evictable = false}));
    p5_advance_ms(rig5, 5U);
  }
  p5_advance_ms(rig5, 400U);
  rig5->bottlenecks[0].rate_bps = UINT64_C(360000);
  for (uint16_t fill = 0; fill < 256U; fill++) {
    make_synth_fec_dgram(raw, 1120U, reused_alias, 76U, fill, 0U, 1U, false, 1U,
                         rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc5, 0U, lim5, ptls_iovec_init(raw, 1120U),
        (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_STANDARD,
                                    .evictable = false}));
    p5_advance_ms(rig5, 1U);
    quicly_path_stats_t cst;
    assert(quicly_get_path_stats(sc5->quic, 0U, &cst) == 0);
    if (cst.bytes_in_flight + 1180U > cst.cwnd ||
        quicly_get_num_datagram_frames_path(sc5->quic, 0U) > 0U)
      break;
  }
  quicly_discard_datagram_frames(sc5->quic, 0U);
  transport_discard_staged_datagrams_path(sc5, 0U);
  rig5->wire_log_count = 0;
  make_synth_fec_dgram(raw, 1120U, reused_alias, 77U, 999U, 0U, 1U, true, 2U,
                       rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_meta(
      sc5, 0U, lim5, ptls_iovec_init(raw, 1120U),
      (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_KEYFRAME_AUDIO,
                                  .evictable = false}));
  for (uint16_t step = 0; step < 11U; step++) {
    uint64_t exp = rig5->net.now_ns + 900U * MEDIA_MS;
    make_synth_fec_dgram(raw, 1120U, reused_alias, 77U, step, 0U, 1U, false, 2U,
                         rig5->net.now_ns, 900000U);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc5, 0U, lim5, ptls_iovec_init(raw, 1120U),
        (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                    .expires_at_ns = exp,
                                    .has_finite_record = true,
                                    .importance_class =
                                        TRANSPORT_DGRAM_KEYFRAME_AUDIO,
                                    .evictable = false}));
    size_t prev_emitted = rig5->wire_log_count;
    for (unsigned ms = 0; ms < 350U && rig5->wire_log_count == prev_emitted;
         ms++)
      p5_advance_ms(rig5, 1U);
  }
  p5_advance_ms(rig5, 500U);
  int kf_iso_pos = -1;
  for (size_t i = 0; i < rig5->wire_log_count; i++) {
    if (rig5->wire_log[i].group_id == 77U &&
        rig5->wire_log[i].object_id == 999U) {
      kf_iso_pos = (int)i;
      break;
    }
  }
  assert(kf_iso_pos == 8);
  printf("  5k. interleaved isolate_finite keyframe protected at wire_pos=%d"
         " (==8)\n",
         kf_iso_pos);

  /* 5l. fairness-protected prefix counted in queued_ahead_for_class even for
   * URGENT_REPAIR after streak resets to 0 */
  rig5->bottlenecks[0].prop_delay_ns = 8U * MEDIA_MS;
  rig5->bottlenecks[0].rev_delay_ns = 8U * MEDIA_MS;
  rig5->bottlenecks[0].rate_bps = UINT64_C(20000000);
  p5_advance_ms(rig5, 500U);
  assert(quicly_get_num_datagram_frames_path(sc5->quic, 0U) == 0U);
  for (uint16_t i = 0; i < 2U; i++) {
    make_synth_fec_dgram(raw, 180U, reused_alias, 80U, i, 0U, 1U, false, 0U,
                         rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc5, 0U, lim5, ptls_iovec_init(raw, 180U),
        (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                    .evictable = true}));
  }
  make_synth_fec_dgram(raw, 180U, reused_alias, 80U, 2U, 0U, 1U, false, 1U,
                       rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_meta(
      sc5, 0U, lim5, ptls_iovec_init(raw, 180U),
      (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                  .importance_class = TRANSPORT_DGRAM_STANDARD,
                                  .evictable = false}));
  /* stamp slot 2 as fairness_protected with streak reset to 0, followed by an
   * unprotected delta at slot 3 -> prefix [0..2] (3 packets) sits ahead of
   * URGENT_REPAIR! */
  assert(sc5->native_dgram_mirror != NULL &&
         sc5->native_dgram_mirror[0].count == 3U);
  sc5->native_dgram_mirror[0]
      .entries[(sc5->native_dgram_mirror[0].head + 2U) %
               QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY]
      .fairness_protected = true;
  sc5->native_preempt_streak[0] = 0;
  make_synth_fec_dgram(raw, 180U, reused_alias, 80U, 3U, 0U, 1U, false, 0U,
                       rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_meta(
      sc5, 0U, lim5, ptls_iovec_init(raw, 180U),
      (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_DISPOSABLE_DELTA,
                                  .evictable = true}));
  size_t repair_ahead = transport_conn_queued_ahead_for_class(
      sc5, 0U, TRANSPORT_DGRAM_URGENT_REPAIR);
  assert(repair_ahead == 3U);
  printf("  5l. fairness-protected prefix queued_ahead_for_repair=%zu (==3)\n",
         repair_ahead);
  p5_destroy_rig(rig5);
  free(rig5);

  /* 5j & 5n: 2-path asymmetric subblock sizing (deadline viability + capacity
   * parity preservation) and multi-row open-block pinning */
  const char *c6_ips[2] = {"127.98.1.2", "127.98.2.2"};
  p5_rig_t *rig6 = calloc(1, sizeof(*rig6));
  assert(rig6 != NULL);
  p5_setup_rig(rig6, 20513, "127.98.0.1", c6_ips, 2U, 0U, 128U, 0U);
  rig6->path_to_bottleneck[0] = 0U;
  rig6->path_to_bottleneck[1] = 1U;
  rig6->bottlenecks[0].prop_delay_ns = 8U * MEDIA_MS;
  rig6->bottlenecks[0].rev_delay_ns = 8U * MEDIA_MS;
  rig6->bottlenecks[0].rate_bps = UINT64_C(50000000);
  rig6->bottlenecks[1].prop_delay_ns = 55U * MEDIA_MS;
  rig6->bottlenecks[1].rev_delay_ns = 8U * MEDIA_MS;
  rig6->bottlenecks[1].rate_bps = UINT64_C(50000000);
  transport_conn_t *sc6 = rig6->ep[0].conn;
  for (int w = 0; w < 6; w++) {
    (void)quicly_request_path_probe(sc6->quic, 0U);
    (void)quicly_request_path_probe(sc6->quic, 1U);
    p5_advance_ms(rig6, 70U);
  }
  moq_track_id_t def_dl_trk = {.type = MOQ_TRACK_VIDEO,
                               .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                               .name = "p5-r-def-dl"};
  qlinq_repair_policy_t def_pol = {
      .present = QLINQ_REPAIR_MAX_AGE | QLINQ_REPAIR_MIN_INITIAL |
                 QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA,
      .max_object_age_ms = 40,
      .min_initial_parity_symbols = 4,
      .max_initial_extra_percent = 25,
      .max_extra_percent = 25};
  assert(transport_set_track_repair_policy(rig6->ep[0].transport, &def_dl_trk,
                                           &def_pol));
  p5_subscribe(rig6, def_dl_trk);
  /* warm CWND on path 0 so 2 subblocks of an 84 KB frame (K=72 > 64 single-path
   * queue, with QLINQ_DEADLINE_DEFAULT -> 40ms policy max_object_age_ms, so
   * path 1 at 55ms OWD is pruned) do not stall and preserve >=8 parity symbols
   */
  for (uint32_t w = 0; w < 4U; w++) {
    (void)p5_publish_rec(rig6, def_dl_trk, 0U, 1U, w, 30000U, true, 1U, 0U);
    p5_advance_ms(rig6, 35U);
  }
  rig6->wire_log_count = 0;
  uint8_t big_buf[84000];
  memset(big_buf, 0x42, sizeof(big_buf));
  moq_object_t big_def_obj = {.track_id = def_dl_trk,
                              .group_id = 2U,
                              .object_id = 0U,
                              .data = big_buf,
                              .size = sizeof(big_buf),
                              .is_keyframe = true,
                              .priority = 2U};
  qlinq_send_result_t def_res =
      transport_publish_ex(rig6->ep[0].transport, &big_def_obj);
  if (def_res == QLINQ_SEND_PARTIAL) {
    p5_advance_ms(rig6, 6U);
    def_res = transport_publish_ex(rig6->ep[0].transport, &big_def_obj);
  }
  assert(def_res == QLINQ_SEND_SENT);
  p5_advance_ms(rig6, 40U);
  size_t def_par = 0;
  for (size_t i = 0; i < rig6->wire_log_count; i++) {
    if (rig6->wire_log[i].group_id == 2U && rig6->wire_log[i].is_parity)
      def_par++;
  }
  assert(def_par >= 8U);

  /* also test 2 viable unlimited paths [64, 64] with 144 KB (K=124 + parity >
   * 128) -> must split into 2 subblocks preserving >= 8 parity symbols rather
   * than trimming parity to 0 via CAPACITY_TRIMMED */
  moq_track_id_t unl_sb_trk = {.type = MOQ_TRACK_VIDEO,
                               .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                               .name = "p5-r-unl-sb"};
  qlinq_repair_policy_t unl_pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                              QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                              QLINQ_REPAIR_MAX_EXTRA,
                                   .proactive_confidence = 95,
                                   .max_initial_extra_percent = 20,
                                   .max_extra_percent = 20};
  assert(transport_set_track_repair_policy(rig6->ep[0].transport, &unl_sb_trk,
                                           &unl_pol));
  p5_subscribe(rig6, unl_sb_trk);
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 0U, 4000U,
                                          10.0, 0.05));
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 1U, 4000U,
                                          10.0, 0.05));
  rig6->wire_log_count = 0;
  uint8_t huge_buf[144000];
  memset(huge_buf, 0x37, sizeof(huge_buf));
  moq_object_t huge_unl_obj = {.track_id = unl_sb_trk,
                               .group_id = 3U,
                               .object_id = 0U,
                               .data = huge_buf,
                               .size = sizeof(huge_buf),
                               .is_keyframe = true,
                               .priority = 2U,
                               .deadline_mode = QLINQ_DEADLINE_NONE};
  qlinq_send_result_t unl_res =
      transport_publish_ex(rig6->ep[0].transport, &huge_unl_obj);
  for (int tries = 0; tries < 10 && (unl_res == QLINQ_SEND_PARTIAL ||
                                     unl_res == QLINQ_SEND_WOULD_BLOCK);
       tries++) {
    p5_advance_ms(rig6, 20U);
    unl_res = transport_publish_ex(rig6->ep[0].transport, &huge_unl_obj);
  }
  assert(unl_res == QLINQ_SEND_SENT);
  p5_advance_ms(rig6, 60U);
  size_t unl_par = 0;
  for (size_t i = 0; i < rig6->wire_log_count; i++) {
    if (rig6->wire_log[i].group_id == 3U && rig6->wire_log[i].is_parity)
      unl_par++;
  }
  assert(unl_par >= 8U);

  /* also test 2 deadline-viable paths where path 0 is fast (8ms, 4000 sym/s,
   * queue-capped at 64) and path 1 is viable for 1-2 symbols (33ms, 300 sym/s)
   * under a 40ms finite deadline: K=72 (> 64+2) must NOT stall and K=64 (+par
   * > 66) must NOT discard affordable parity! */
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 0U, 4000U,
                                          8.0, 0.05));
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 1U, 300U,
                                          33.0, 0.05));
  rig6->wire_log_count = 0;
  moq_object_t asym_stall_obj = {.track_id = unl_sb_trk,
                                 .group_id = 4U,
                                 .object_id = 0U,
                                 .data = big_buf,
                                 .size = sizeof(big_buf),
                                 .is_keyframe = true,
                                 .priority = 2U,
                                 .deadline_mode = QLINQ_DEADLINE_FINITE,
                                 .deadline_budget_us = 40000U};
  qlinq_send_result_t asym_res =
      transport_publish_ex(rig6->ep[0].transport, &asym_stall_obj);
  for (int tries = 0; tries < 6 && (asym_res == QLINQ_SEND_PARTIAL ||
                                    asym_res == QLINQ_SEND_WOULD_BLOCK);
       tries++) {
    p5_advance_ms(rig6, 5U);
    asym_res = transport_publish_ex(rig6->ep[0].transport, &asym_stall_obj);
  }
  assert(asym_res == QLINQ_SEND_SENT);
  p5_advance_ms(rig6, 45U);
  size_t asym_par = 0;
  for (size_t i = 0; i < rig6->wire_log_count; i++) {
    if (rig6->wire_log[i].group_id == 4U && rig6->wire_log[i].is_parity)
      asym_par++;
  }
  assert(asym_par >= 6U);
  printf("  5j. subblock sizing: default-dl parity=%zu, 2-path cap parity=%zu,"
         " asym-horizon parity=%zu\n",
         def_par, unl_par, asym_par);

  /* 5n. multi-row open block (K=3): path 0 has lower OWD (7ms) but slower rate
   * (167 sym/s -> 1 sym=13ms, 3 syms=25ms), path 1 has 12ms OWD and fast rate
   * (1000 sym/s -> 2 syms=14ms, 3 syms=15ms > 14ms multi-split); must pin to
   * faster path 1 (15ms), NEVER slower near_min path 0 (25ms)! */
  moq_track_id_t mr_open_trk = {.type = MOQ_TRACK_DATA,
                                .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                                .name = "p5-r-mrow-open"};
  p5_subscribe(rig6, mr_open_trk);
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 0U, 167U,
                                          7.0, 0.0));
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 1U, 1000U,
                                          12.0, 0.0));
  sc6->has_pinned_open_path = false;
  memset(rig6->path_fec_syms, 0, sizeof(rig6->path_fec_syms));
  assert(p5_publish_rec(rig6, mr_open_trk, 0U, 9U, 0U, 3000U, false, 1U,
                        60000U) == QLINQ_SEND_BUFFERED);
  p5_advance_ms(rig6, 2U);
  assert(sc6->has_pinned_open_path && sc6->pinned_open_quic_path == 1U);
  assert(rig6->path_fec_syms[0] == 0U && rig6->path_fec_syms[1] == 3U);
  printf("  5n. multi-row open block (K=3) pinned to faster 15ms path1 instead"
         " of 25ms near-min path0\n");
  p5_destroy_rig(rig6);
  free(rig6);

  /* 5m, 5o, 5p: failover readiness/publication path-cost parity, blocked
   * standby socket probe rotation, and consecutive standby promotion wins */
  const char *c7_ips[3] = {"127.94.1.2", "127.94.2.2", "127.94.3.2"};
  p5_rig_t *rig7 = calloc(1, sizeof(*rig7));
  assert(rig7 != NULL);
  p5_setup_rig(rig7, 20514, "127.94.0.1", c7_ips, 3U, 1U, 64U, 0U);
  rig7->path_to_bottleneck[0] = 0U;
  rig7->path_to_bottleneck[1] = 1U;
  rig7->path_to_bottleneck[2] = 2U;
  rig7->bottlenecks[0].prop_delay_ns = 10U * MEDIA_MS;
  rig7->bottlenecks[1].prop_delay_ns = 14U * MEDIA_MS;
  rig7->bottlenecks[2].prop_delay_ns = 18U * MEDIA_MS;
  for (size_t i = 0; i < 3U; i++) {
    rig7->bottlenecks[i].rev_delay_ns = 8U * MEDIA_MS;
    rig7->bottlenecks[i].rate_bps = UINT64_C(25000000);
  }
  transport_t *tx7 = rig7->ep[0].transport;
  transport_conn_t *sc7 = rig7->ep[0].conn;
  for (int w = 0; w < 6; w++) {
    for (size_t p = 0; p < 3U; p++)
      (void)quicly_request_path_probe(sc7->quic, p);
    p5_advance_ms(rig7, 70U);
  }
  moq_track_id_t fo_trk = {.type = MOQ_TRACK_VIDEO,
                           .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                           .name = "p5-r-failover"};
  p5_subscribe(rig7, fo_trk);
  uint8_t fo_alias = 0;
  assert(transport_subscriptions_find_alias(&sc7->send_subscriptions, &fo_trk,
                                            &fo_alias) == 0);

  /* 5o. on the 3-socket client (each standby owns its own local socket), block
   * standby path 1's local socket egress -> probe rotation must skip blocked
   * standby 1 and probe healthy standby 2 without stalling! */
  transport_t *ctx7 = rig7->ep[1].transport;
  transport_conn_t *cc7 = rig7->ep[1].conn;
  assert(ctx7->socket_count == 3U);
  transport_phase5_refresh_paths(ctx7, cc7, transport_now_ms(ctx7), false);
  assert(transport_path_mask_test(&cc7->standby_path_mask, 1U) &&
         transport_path_mask_test(&cc7->standby_path_mask, 2U));
  size_t stby1_sock = SIZE_MAX;
  quicly_path_stats_t p1_st, p2_pre, p2_post;
  assert(quicly_get_path_stats(cc7->quic, 1U, &p1_st) == 0);
  for (size_t s = 0; s < ctx7->socket_count; s++) {
    if (transport_path_matches_local(&p1_st, &ctx7->sockets[s].local_addr)) {
      stby1_sock = s;
      break;
    }
  }
  assert(stby1_sock < ctx7->socket_count);
  size_t saved_egress_cap = ctx7->sockets[stby1_sock].egress.capacity;
  ctx7->sockets[stby1_sock].egress.capacity = 32U; /* < 64U probe headroom */
  cc7->standby_probe_cursor = 1U;
  assert(quicly_get_path_stats(cc7->quic, 2U, &p2_pre) == 0);
  for (int step = 0; step < 5; step++)
    p5_advance_ms(rig7, 100U);
  ctx7->sockets[stby1_sock].egress.capacity = saved_egress_cap;
  assert(quicly_get_path_stats(cc7->quic, 2U, &p2_post) == 0);
  assert(p2_post.acked > p2_pre.acked);
  printf(
      "  5o. blocked standby1 socket rotated probes to standby2 (acked+%" PRIu64
      ")\n",
      p2_post.acked - p2_pre.acked);

  /* 5p. standby promotion requires consecutive periodic wins: standby 1 wins
   * one periodic window (>=20%), then standby 2 briefly leads without 20%
   * margin, then standby 1 wins ONE window -> must NOT promote until standby 1
   * wins a second consecutive periodic window! */
  assert(transport_mock_native_path_state(tx7, sc7, 0U, 1000U, 20.0, 0.0));
  assert(transport_mock_native_path_state(tx7, sc7, 1U, 1000U, 12.0, 0.0));
  assert(transport_mock_native_path_state(tx7, sc7, 2U, 1000U, 25.0, 0.0));
  transport_phase5_refresh_paths(tx7, sc7, transport_now_ms(tx7), true);
  assert(transport_path_mask_test(&sc7->active_path_mask, 0U));
  assert(sc7->phase5_paths[1].hysteresis_win_streak == 1U);
  /* window 2: standby 2 becomes best_stby (18ms < 22ms) without beating 20ms
   * active path 0 by 20% -> standby 1's streak must reset to 0! */
  assert(transport_mock_native_path_state(tx7, sc7, 1U, 1000U, 22.0, 0.0));
  assert(transport_mock_native_path_state(tx7, sc7, 2U, 1000U, 18.0, 0.0));
  transport_phase5_refresh_paths(tx7, sc7, transport_now_ms(tx7) + 200U, true);
  assert(sc7->phase5_paths[1].hysteresis_win_streak == 0U);
  /* window 3: standby 1 wins again (12ms) -> nonconsecutive win #2 only gives
   * streak=1, NOT promotion! */
  assert(transport_mock_native_path_state(tx7, sc7, 1U, 1000U, 12.0, 0.0));
  transport_phase5_refresh_paths(tx7, sc7, transport_now_ms(tx7) + 400U, true);
  assert(transport_path_mask_test(&sc7->active_path_mask, 0U));
  assert(!transport_path_mask_test(&sc7->active_path_mask, 1U));
  assert(sc7->phase5_paths[1].hysteresis_win_streak == 1U);
  /* window 4: second consecutive win promotes standby 1! */
  transport_phase5_refresh_paths(tx7, sc7, transport_now_ms(tx7) + 600U, true);
  assert(transport_path_mask_test(&sc7->active_path_mask, 1U));
  printf("  5p. standby promotion rejected nonconsecutive win and promoted on"
         " 2nd consecutive win\n");

  /* 5m. failover readiness vs publication alignment: active path 1 becomes
   * suspect; standby 0 has lower RTT (14ms) but high 60% loss (high intrinsic
   * cost) and empty queue, while standby 2 has 18ms RTT, 0% loss (lower
   * intrinsic cost) and 56/64 full queue (>=75%) -> readiness must select
   * standby 2 (matching publication) and return false, then true once standby 2
   * drains! */
  assert(transport_mock_native_path_state(tx7, sc7, 0U, 500U, 7.0, 0.60));
  assert(transport_mock_native_path_state(tx7, sc7, 2U, 1500U, 9.0, 0.0));
  size_t lim7_2 = quicly_get_datagram_payload_limit(sc7->quic, 2U);
  for (uint16_t i = 0; i < 56U; i++) {
    make_synth_fec_dgram(raw, 200U, fo_alias, 91U, i, 0U, 1U, false, 1U,
                         rig7->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc7, 2U, lim7_2, ptls_iovec_init(raw, 200U),
        (transport_deadline_meta_t){.origin_time_ns = rig7->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_STANDARD,
                                    .evictable = false}));
  }
  /* blackhole active path 1 in both directions and arm 1 probe so native PTO
   * marks path 1 suspect */
  rig7->bottlenecks[1].blackhole_fwd = true;
  rig7->bottlenecks[1].blackhole_rev = true;
  (void)quicly_request_path_probe(sc7->quic, 1U);
  for (int step = 0; step < 50; step++) {
    p5_advance_ms(rig7, 40U);
    quicly_path_stats_t chk1;
    if (quicly_get_path_stats(sc7->quic, 1U, &chk1) == 0 &&
        transport_path_is_suspect(&chk1))
      break;
  }
  quicly_path_stats_t chk1;
  assert(quicly_get_path_stats(sc7->quic, 1U, &chk1) == 0 &&
         transport_path_is_suspect(&chk1));
  /* force pre-refresh failover state (active_path_mask still holds suspect
   * path 1, standbys {0, 2}) so transport_is_track_ready exercises
   * transport_phase5_path_is_schedulable_query's failover ranking directly! */
  sc7->active_path_mask = (transport_path_mask_t){0};
  transport_path_mask_set(&sc7->active_path_mask, 1U);
  sc7->standby_path_mask = (transport_path_mask_t){0};
  transport_path_mask_set(&sc7->standby_path_mask, 0U);
  transport_path_mask_set(&sc7->standby_path_mask, 2U);
  sc7->active_set_initialized = true;
  /* re-fill standby 2 to 56/64 if any frames drained before path 1 became
   * suspect -> readiness must inspect standby 2 (not high-loss standby 0!) */
  while (quicly_get_num_datagram_frames_path(sc7->quic, 2U) < 56U) {
    make_synth_fec_dgram(raw, 200U, fo_alias, 92U, 0U, 0U, 1U, false, 1U,
                         rig7->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
    assert(transport_queue_datagram_on_quic_path_meta(
        sc7, 2U, lim7_2, ptls_iovec_init(raw, 200U),
        (transport_deadline_meta_t){.origin_time_ns = rig7->net.now_ns,
                                    .importance_class =
                                        TRANSPORT_DGRAM_STANDARD,
                                    .evictable = false}));
  }
  assert(!transport_is_track_ready(tx7, &fo_trk));
  quicly_discard_datagram_frames(sc7->quic, 2U);
  transport_discard_staged_datagrams_path(sc7, 2U);
  assert(transport_is_track_ready(tx7, &fo_trk));
  assert(p5_publish_rec(rig7, fo_trk, 0U, 93U, 0U, 1200U, false, 1U, 60000U) ==
         QLINQ_SEND_SENT);
  assert(transport_path_mask_test(&sc7->active_path_mask, 2U) &&
         !transport_path_mask_test(&sc7->active_path_mask, 0U));
  printf("  5m. failover readiness and publication both selected lower-cost"
         " standby2 over lower-RTT lossy standby0\n");
  p5_destroy_rig(rig7);
  free(rig7);
}

int main(void) {
  test_section1_cross_track_importance();
  test_section2_pinning_vs_striping();
  test_section3_shared_bottleneck_detection();
  test_section4_active_set_hysteresis_and_jitter();
  test_section5_review_regressions();
  puts("\n===PHASE 5 SCHEDULING OK===");
  return 0;
}
