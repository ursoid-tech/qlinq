/* deterministic multipath scheduling tests */
#include "media_sim_fixture.h"
#include "transport_publish.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MS_MAX_LINKS 4U
#define MS_MAX_TRACK_RECS 2048U
#define MS_WIRE_LOG_CAP 4096U
#define MS_MAGIC 0x50355343U

typedef struct {
  uint32_t magic;
  uint32_t track_tag;
  uint32_t seq;
  uint64_t pub_ns;
  uint64_t budget_ns;
} ms_rec_hdr_t;

typedef struct {
  uint64_t prop_delay_ns;
  uint64_t rev_delay_ns;
  uint64_t rate_bps;
  uint64_t max_queue_ns;
  uint64_t free_at_ns;
  uint32_t loss_per_mille;
  bool blackhole_fwd;
  bool blackhole_rev;
  uint64_t tail_drops;
} ms_bottleneck_t;

typedef struct {
  uint8_t alias;
  uint8_t path;
  bool open;
  bool is_parity;
  uint64_t group_id;
  uint64_t object_id;
} ms_wire_ev_t;

typedef struct {
  uint64_t on_time;
  uint64_t lat_ns[MS_MAX_TRACK_RECS];
  size_t lat_count;
  bool seen[MS_MAX_TRACK_RECS];
} ms_track_rx_t;

typedef struct {
  quicly_datagram_scheduler_t observer;
  quicly_datagram_scheduler_t *scheduler;
  sim_network_t net;
  sim_node_t nodes[2];
  fixture_endpoint_t ep[2];

  /* map client path index (0..3) to physical bottleneck index (0..3) */
  size_t path_to_bottleneck[MS_MAX_LINKS];
  ms_bottleneck_t bottlenecks[MS_MAX_LINKS];
  uint32_t loss_rng;

  ms_track_rx_t rx_tracks[4];
  ms_wire_ev_t wire_log[MS_WIRE_LOG_CAP];
  size_t wire_log_count;
  uint64_t path_fec_syms[TRANSPORT_MAX_SEND_PATHS];
} ms_rig_t;

static uint32_t ms_rng_next(uint32_t *st) {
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

static uint64_t ms_offered_percentile_ns(const ms_track_rx_t *rx,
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

static uint64_t ms_percentile_ns(const ms_track_rx_t *rx, unsigned pct) {
  return rx ? ms_offered_percentile_ns(rx, rx->lat_count, pct) : 0;
}

static size_t ms_match_client_link(const ms_rig_t *rig,
                                   const struct sockaddr *addr) {
  const sim_node_t *client = &rig->nodes[1];
  for (size_t i = 0; i < client->path_count; i++) {
    if (transport_address_equal(
            addr, (const struct sockaddr *)&client->paths[i].local))
      return i;
  }
  return 0;
}

static const transport_staged_dgram_t *
ms_staged_dgram_at(const transport_conn_t *conn, size_t idx) {
  return &conn->dgram_stage[(conn->dgram_stage_head + idx) %
                            QLINQ_DGRAM_STAGE_CAPACITY];
}

/* observe packetized FEC in native commit order before the transport frees
 * the staging records; the simulator separately checks receiver delivery */
static void ms_observe_commit(quicly_datagram_scheduler_t *self,
                              quicly_conn_t *quic, size_t path,
                              const quicly_datagram_packetized_t *records,
                              size_t count) {
  ms_rig_t *rig = (ms_rig_t *)((char *)self - offsetof(ms_rig_t, observer));
  transport_conn_t *conn = *quicly_get_data(quic);
  assert(path < TRANSPORT_MAX_SEND_PATHS);
  for (size_t i = 0; i < count; ++i) {
    for (size_t j = 0; j < conn->dgram_stage_count; ++j) {
      const transport_staged_dgram_t *d = ms_staged_dgram_at(conn, j);
      if (d->token != records[i].token)
        continue;
      qlinq_wire_fec_header_t hdr;
      if (d->is_fec && qlinq_wire_decode_fec_header(d->data, d->len, &hdr) ==
                           QLINQ_WIRE_OK) {
        rig->path_fec_syms[path]++;
        if (rig->wire_log_count < MS_WIRE_LOG_CAP)
          rig->wire_log[rig->wire_log_count++] = (ms_wire_ev_t){
              .alias = hdr.alias,
              .path = (uint8_t)path,
              .open = (hdr.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0,
              .is_parity = media_fec_is_parity(&hdr),
              .group_id = hdr.group_id,
              .object_id = hdr.object_id};
      }
      break;
    }
  }
  rig->scheduler->commit(rig->scheduler, quic, path, records, count);
}

static void ms_on_event(void *user_data, const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  ms_rig_t *rig =
      (ms_rig_t *)((uint8_t *)ep - (ep->server ? offsetof(ms_rig_t, ep[0])
                                               : offsetof(ms_rig_t, ep[1])));
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (ev->object.size >= sizeof(ms_rec_hdr_t)) {
      ms_rec_hdr_t rh;
      memcpy(&rh, ev->object.data, sizeof(rh));
      if (rh.magic == MS_MAGIC && rh.track_tag < 4U &&
          rh.seq < MS_MAX_TRACK_RECS) {
        ms_track_rx_t *trk = &rig->rx_tracks[rh.track_tag];
        if (!trk->seen[rh.seq]) {
          trk->seen[rh.seq] = true;
          uint64_t lat =
              rig->net.now_ns >= rh.pub_ns ? rig->net.now_ns - rh.pub_ns : 0U;
          if (trk->lat_count < MS_MAX_TRACK_RECS)
            trk->lat_ns[trk->lat_count++] = lat;
          if (rh.budget_ns == 0 || lat <= rh.budget_ns)
            trk->on_time++;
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

static ssize_t ms_sim_send(void *context, const transport_drive_path_t *path,
                           const struct sockaddr *source,
                           const struct sockaddr *destination, socklen_t len,
                           uint32_t ifindex, uint8_t ecn, size_t gso,
                           const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  if (node->blocked)
    return 0;
  ms_rig_t *rig =
      (ms_rig_t *)((uint8_t *)node->network - offsetof(ms_rig_t, net));
  bool is_fwd = (node == &rig->nodes[0]);
  const struct sockaddr *client_ep = is_fwd ? destination : source;
  size_t link_idx = ms_match_client_link(rig, client_ep);
  size_t b_idx =
      link_idx < MS_MAX_LINKS ? rig->path_to_bottleneck[link_idx] : 0;
  ms_bottleneck_t *bn = &rig->bottlenecks[b_idx];

  ssize_t accepted = 0;
  for (size_t i = 0; i < count; i++) {
    if ((is_fwd && bn->blackhole_fwd) || (!is_fwd && bn->blackhole_rev)) {
      accepted++;
      continue;
    }
    if (is_fwd && bn->loss_per_mille > 0 &&
        (ms_rng_next(&rig->loss_rng) % 1000U) < bn->loss_per_mille) {
      accepted++;
      continue;
    }
    uint64_t wire_bytes = (uint64_t)datagrams[i].iov_len + 28ULL;
    uint64_t q_delay_ns = 0;
    uint64_t next_free_ns = bn->free_at_ns;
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
      next_free_ns = start_ns + tx_ns;
      q_delay_ns = next_free_ns - rig->net.now_ns;
    }
    if (is_fwd) {
      rig->net.delay_ns = bn->prop_delay_ns + q_delay_ns;
    } else {
      rig->net.delay_ns = bn->rev_delay_ns;
    }
    ssize_t one = sim_send(context, path, source, destination, len, ifindex,
                           ecn, gso, &datagrams[i], 1U);
    if (one <= 0)
      break;
    if (is_fwd && bn->rate_bps > 0)
      bn->free_at_ns = next_free_ns;
    accepted += one;
  }
  return accepted;
}

static uint32_t g_ms_det_jitter_rng = 0x5035cafeU;

static void ms_det_random_bytes(void *buf, size_t len) {
  uint8_t *dst = buf;
  for (size_t i = 0; i < len; i++) {
    if ((i & 3U) == 0U)
      (void)ms_rng_next(&g_ms_det_jitter_rng);
    dst[i] = (uint8_t)((g_ms_det_jitter_rng >> ((i & 3U) * 8U)) & 0xffU);
  }
}

static void ms_advance_ms(ms_rig_t *rig, unsigned ms) {
  sim_advance_ms(&rig->net, ms);
}

static ms_rig_t *ms_create_rig(uint16_t port, const char *server_ip,
                               const char *const *client_ips,
                               size_t num_client_ips, uint8_t max_active_paths,
                               uint32_t init_cwnd_pkts,
                               uint32_t probe_interval_ms) {
  ms_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig);
  rig->net.now_ns = UINT64_C(1000000000);
  rig->loss_rng = 0x50350001U;
  rig->ep[0].server = true;
  for (size_t i = 0; i < MS_MAX_LINKS; i++) {
    rig->path_to_bottleneck[i] = i;
    rig->bottlenecks[i].prop_delay_ns = 10U * MEDIA_MS;
    rig->bottlenecks[i].rev_delay_ns = 10U * MEDIA_MS;
  }
  assert(num_client_ips > 0 && num_client_ips <= MS_MAX_LINKS);
  g_ms_det_jitter_rng = 0x5035cafeU;
  for (size_t i = 0; i < 2; i++) {
    fixture_endpoint_t *ep = &rig->ep[i];
    transport_drive_host_t host = sim_host(&rig->nodes[i], &rig->net);
    host.send = ms_sim_send;
    transport_config_t cfg = transport_test_multipath_config(
        ep->server, port, ep->server ? server_ip : client_ips[0], NULL,
        ep->server ? NULL : server_ip, NULL, ms_on_event, ep);
    if (!ep->server) {
      for (size_t path = 1; path < num_client_ips; path++)
        cfg.ep.bind_addresses[cfg.ep.bind_address_count++] = client_ips[path];
    }
    cfg.drive_host = &host;
    cfg.ep.initial_cwnd_packets = init_cwnd_pkts;
    cfg.ep.max_active_paths = max_active_paths;
    cfg.ep.path_probe_interval_ms = probe_interval_ms;
    cfg.ep.limits.max_udp_payload_bytes = 1280U;
    cfg.ep.limits.max_fec_record_bytes = TRANSPORT_MAX_FEC_OBJECT_SIZE;
    rig->nodes[i].transport = ep->transport = transport_drive_create(&cfg);
    assert(ep->transport);
    ep->transport->tls_ctx.random_bytes = ms_det_random_bytes;
    ep->transport->quic_ctx.egress[0].enable_pmtud = 0;
  }
  rig->scheduler = rig->ep[0].transport->quic_ctx.datagram_scheduler;
  rig->observer = *rig->scheduler;
  rig->observer.commit = ms_observe_commit;
  rig->ep[0].transport->quic_ctx.datagram_scheduler = &rig->observer;

  size_t validated = 0;
  for (unsigned ms = 0; ms < 800U; ms++) {
    ms_advance_ms(rig, 1U);
    if (rig->ep[0].authenticated && rig->ep[1].authenticated) {
      validated = 0;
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
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         validated >= num_client_ips);
  ms_advance_ms(rig, 60U);
  rig->wire_log_count = 0;
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  return rig;
}

static void ms_destroy_rig(ms_rig_t *rig) {
  transport_destroy(rig->ep[1].transport);
  transport_destroy(rig->ep[0].transport);
  free(rig);
}

static void ms_subscribe(ms_rig_t *rig, moq_track_id_t track) {
  size_t prev_subs = rig->ep[0].subscriptions;
  assert(
      transport_subscribe_conn(rig->ep[1].transport, rig->ep[1].conn, track));
  for (unsigned ms = 0; ms < 200U && rig->ep[0].subscriptions == prev_subs;
       ms++)
    ms_advance_ms(rig, 1U);
  assert(rig->ep[0].subscriptions > prev_subs);
}

static qlinq_send_result_t ms_publish_rec(ms_rig_t *rig, moq_track_id_t track,
                                          uint32_t track_tag, uint64_t gid,
                                          uint32_t seq, size_t payload_len,
                                          bool is_kf, uint8_t prio,
                                          uint64_t budget_us) {
  assert(payload_len >= sizeof(ms_rec_hdr_t) && payload_len <= 262144U);
  uint8_t *buf = malloc(payload_len);
  assert(buf != NULL);
  memset(buf, (int)(0x30U + (seq & 0x3fU)), payload_len);
  ms_rec_hdr_t hdr = {.magic = MS_MAGIC,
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

static bool ms_path_is_suspect(const transport_conn_t *conn, size_t path) {
  quicly_path_stats_t st;
  return quicly_get_path_stats(conn->quic, path, &st) == 0 &&
         transport_path_is_suspect(&st);
}

static void ms_warm_multipath_probes(ms_rig_t *rig, size_t path_count,
                                     unsigned rounds, unsigned step_ms) {
  for (unsigned r = 0; r < rounds; r++) {
    for (size_t p = 0; p < path_count; p++)
      (void)quicly_request_path_probe(rig->ep[0].conn->quic, p);
    ms_advance_ms(rig, step_ms);
  }
}

static moq_track_id_t ms_sub_track(ms_rig_t *rig, moq_track_type_t type,
                                   uint8_t flags, const char *name,
                                   const qlinq_repair_policy_t *pol,
                                   uint8_t *out_alias) {
  moq_track_id_t trk = transport_test_track(type, flags, name);
  if (pol)
    assert(transport_set_track_repair_policy(rig->ep[0].transport, &trk, pol));
  ms_subscribe(rig, trk);
  if (out_alias) {
    assert(transport_subscriptions_find_alias(
               &rig->ep[0].conn->send_subscriptions, &trk, out_alias) == 0);
  }
  return trk;
}

static void ms_set_link(ms_rig_t *rig, size_t idx, uint64_t fwd_ms,
                        uint64_t rev_ms, uint64_t rate_bps) {
  rig->bottlenecks[idx].prop_delay_ns = fwd_ms * MEDIA_MS;
  rig->bottlenecks[idx].rev_delay_ns = rev_ms * MEDIA_MS;
  rig->bottlenecks[idx].rate_bps = rate_bps;
}

static bool ms_push_synth_one(ms_rig_t *rig, transport_conn_t *conn,
                              size_t qpath, size_t lim, size_t dgram_len,
                              uint8_t alias, uint64_t gid, uint64_t oid,
                              bool is_kf, uint8_t prio,
                              transport_dgram_class_t cls, bool evictable,
                              uint64_t budget_us) {
  uint8_t raw[1400];
  assert(dgram_len <= sizeof(raw));
  uint64_t now = rig->net.now_ns;
  uint64_t wire_bud = budget_us ? budget_us : QLINQ_WIRE_BUDGET_NONE;
  media_encode_fec_dgram(raw, dgram_len, alias, gid, oid, 0U, 1U, is_kf, prio,
                         now, wire_bud);
  transport_deadline_meta_t dl = {
      .origin_time_ns = now,
      .expires_at_ns = budget_us ? (now + budget_us * MEDIA_US) : 0U,
      .has_finite_record = (budget_us != 0U),
      .importance_class = cls,
      .evictable = evictable};
  return transport_queue_datagram_on_quic_path_deadline(
      conn, qpath, lim, ptls_iovec_init(raw, dgram_len), 0,
      QLINQ_SCHEDULER_REASON_INITIAL, NULL, dl);
}

static void ms_queue_synth_burst(ms_rig_t *rig, transport_conn_t *conn,
                                 size_t qpath, size_t lim, uint16_t count,
                                 size_t dgram_len, uint8_t alias, uint64_t gid,
                                 uint64_t base_oid, bool is_kf, uint8_t prio,
                                 transport_dgram_class_t cls, bool evictable,
                                 uint64_t budget_us) {
  for (uint16_t i = 0; i < count; i++) {
    assert(ms_push_synth_one(rig, conn, qpath, lim, dgram_len, alias, gid,
                             base_oid + i, is_kf, prio, cls, evictable,
                             budget_us));
  }
}

static int ms_wire_pos_for_object(const ms_rig_t *rig, uint64_t gid,
                                  uint64_t oid) {
  for (size_t i = 0; i < rig->wire_log_count; i++) {
    if (rig->wire_log[i].group_id == gid && rig->wire_log[i].object_id == oid)
      return (int)i;
  }
  return -1;
}

static size_t ms_count_group_parity(const ms_rig_t *rig, uint64_t gid) {
  size_t par = 0;
  for (size_t i = 0; i < rig->wire_log_count; i++) {
    if ((gid == UINT64_MAX || rig->wire_log[i].group_id == gid) &&
        rig->wire_log[i].is_parity)
      par++;
  }
  return par;
}

static qlinq_send_result_t ms_publish_retry(ms_rig_t *rig,
                                            const moq_object_t *obj,
                                            unsigned max_tries,
                                            unsigned step_ms) {
  qlinq_send_result_t res = transport_publish_ex(rig->ep[0].transport, obj);
  for (unsigned t = 0; t < max_tries && (res == QLINQ_SEND_PARTIAL ||
                                         res == QLINQ_SEND_WOULD_BLOCK);
       t++) {
    ms_advance_ms(rig, step_ms);
    res = transport_publish_ex(rig->ep[0].transport, obj);
  }
  return res;
}

/* 1. cross-track importance hierarchy, obsolete-repair eviction & starvation */
static void test_section1_cross_track_importance(void) {
  const char *c_ips[1] = {"127.95.10.2"};
  ms_rig_t *rig = ms_create_rig(20501, "127.95.10.1", c_ips, 1U, 0U, 16U, 0U);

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
  uint8_t delta_alias = 0, kf_alias = 0, aud_alias = 0;
  moq_track_id_t delta_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-vid-delta", &uncoded_pol, &delta_alias);
  moq_track_id_t kf_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS,
                   "ms-vid-kf", &reactive_pol, &kf_alias);
  moq_track_id_t aud_trk =
      ms_sub_track(rig, MOQ_TRACK_AUDIO, MOQ_TRACK_FLAG_FEC_ENABLED, "ms-audio",
                   &uncoded_pol, &aud_alias);
  moq_track_id_t rel_trk = ms_sub_track(
      rig, MOQ_TRACK_DATA, MOQ_TRACK_FLAG_RELIABLE, "ms-rel-cfg", NULL, NULL);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *sconn = rig->ep[0].conn;

  /* seed one cached keyframe object (group 1, object 0) for reactive repair */
  assert(ms_publish_rec(rig, kf_trk, 1U, 1U, 0U, 900U, true, 2U, 80000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 25U);
  assert(rig->rx_tracks[1].on_time == 1U);

  /* 1a. saturate all 64 slots of native queue with disposable delta frames */
  rig->wire_log_count = 0;
  for (uint32_t s = 0; s < QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY; s++) {
    assert(ms_publish_rec(rig, delta_trk, 0U, 1U, s, 900U, false, 0U,
                          250000U) == QLINQ_SEND_SENT);
  }
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) ==
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);
  assert(ms_publish_rec(rig, delta_trk, 0U, 1U, 99U, 900U, false, 0U,
                        250000U) == QLINQ_SEND_WOULD_BLOCK);

  /* inject fresh keyframe (45ms budget), tighter audio (22ms budget), and
   * urgent NACK repair while the queue is 64/64 full */
  assert(ms_publish_rec(rig, kf_trk, 1U, 2U, 1U, 900U, true, 2U, 45000U) ==
         QLINQ_SEND_SENT);
  assert(ms_publish_rec(rig, aud_trk, 2U, 1U, 0U, 240U, false, 1U, 22000U) ==
         QLINQ_SEND_SENT);

  uint16_t miss0 = 0;
  fixture_inject_nack(sconn->stream, kf_alias, 0U, 1U, 0U, &miss0, 1U);

  transport_stats_t st_after_preempt;
  assert(transport_get_stats(tx, &st_after_preempt));
  assert(st_after_preempt.ep.dgrams_preempted_by_importance >= 3U);

  ms_advance_ms(rig, 30U);
  assert(rig->wire_log_count >= 4U);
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

  ms_advance_ms(rig, 250U);

  /* 1b. obsolete-repair eviction on cumulative ACK vs. cache eviction keeping
   * an already-built keyframe repair */
  assert(ms_publish_rec(rig, kf_trk, 1U, 3U, 2U, 900U, true, 2U, 90000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 25U);
  assert(transport_sent_cache_find(&tx->sent_cache, &kf_trk, 3U, 2U) != NULL);

  rig->wire_log_count = 0;
  fixture_inject_nack(sconn->stream, kf_alias, 0U, 3U, 2U, &miss0, 1U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) == 1U);

  transport_checkpoint_ack_state_t *ck_ack =
      transport_checkpoint_ack(sconn, kf_alias);
  assert(ck_ack != NULL);
  ck_ack->acked_initialized = true;
  ck_ack->acked_group_id = 3U;
  ck_ack->acked_object_id = 2U;

  ms_advance_ms(rig, 10U);
  transport_stats_t st_obs;
  assert(transport_get_stats(tx, &st_obs));
  assert(st_obs.ep.obsolete_repairs_dropped >= 1U);
  assert(rig->wire_log_count == 0U);

  uint64_t obs_before_cache_evict = st_obs.ep.obsolete_repairs_dropped;
  assert(ms_publish_rec(rig, kf_trk, 1U, 3U, 5U, 900U, true, 2U, 90000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 25U);
  rig->wire_log_count = 0;
  fixture_inject_nack(sconn->stream, kf_alias, 0U, 3U, 5U, &miss0, 1U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0) == 1U);
  (void)transport_sent_cache_release_object(&tx->sent_cache, &kf_trk, 3U, 5U);
  ms_advance_ms(rig, 10U);
  transport_stats_t st_obs2;
  assert(transport_get_stats(tx, &st_obs2));
  assert(st_obs2.ep.obsolete_repairs_dropped == obs_before_cache_evict);
  assert(rig->wire_log_count == 1U);

  /* 1c. anti-starvation guard under continuous high-importance injection +
   * sustained multi-track contention benchmark */
  rig->wire_log_count = 0;
  for (uint32_t d = 0; d < 12U; d++) {
    assert(ms_publish_rec(rig, delta_trk, 0U, 4U, 100U + d, 600U, false, 0U,
                          200000U) == QLINQ_SEND_SENT);
  }
  for (uint32_t a = 0; a < 20U; a++) {
    assert(ms_publish_rec(rig, aud_trk, 2U, 4U, 10U + a, 200U, false, 1U,
                          150000U) == QLINQ_SEND_SENT);
  }
  ms_advance_ms(rig, 5U);
  size_t early_delta_emitted = 0;
  size_t check_window = rig->wire_log_count < 18U ? rig->wire_log_count : 18U;
  assert(check_window >= 10U);
  for (size_t i = 0; i < check_window; i++) {
    if (rig->wire_log[i].alias == delta_alias)
      early_delta_emitted++;
  }
  assert(early_delta_emitted >= 1U);
  ms_advance_ms(rig, 120U);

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
      (void)ms_publish_rec(rig, aud_trk, 2U, 10U, a_seq++, 220U, false, 1U,
                           32000U);
    }
    if (ms % 60U == 0U) {
      (void)ms_publish_rec(rig, kf_trk, 1U, 10U + k_seq, k_seq, 1800U, true, 2U,
                           68000U);
      k_seq++;
    }
    if (ms % 3U == 0U) {
      (void)ms_publish_rec(rig, delta_trk, 0U, 10U, d_seq++, 1100U, false, 0U,
                           55000U);
    }
    ms_advance_ms(rig, 1U);
  }
  ms_advance_ms(rig, 80U);
  uint64_t aud_p99_ns = ms_percentile_ns(&rig->rx_tracks[2], 99U);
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
  ms_advance_ms(rig, 100U);
  assert(ms_publish_rec(rig, rel_trk, 3U, 20U, 0U, 8192U, false, 2U, 0U) ==
         QLINQ_SEND_SENT);
  sconn->dgram_drr_deficit = 0;
  size_t st_lim = transport_datagram_payload_limit(sconn, 0);
  assert(st_lim > 200U);
  ms_queue_synth_burst(rig, sconn, 0U, st_lim, 1U, 122U, delta_alias, 30U, 1U,
                       false, 0U, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0U);
  ms_queue_synth_burst(rig, sconn, 0U, st_lim, 1U, 122U, aud_alias, 30U, 1U,
                       false, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false, 0U);
  ms_queue_synth_burst(rig, sconn, 0U, st_lim, 1U, 122U, kf_alias, 3U, 99U,
                       false, 2U, TRANSPORT_DGRAM_URGENT_REPAIR, false, 0U);
  assert(sconn->dgram_stage_count == 3U);
  sconn->dgram_drr_deficit = 4500;
  rig->wire_log_count = 0;
  ms_advance_ms(rig, 25U);
  assert(sconn->dgram_stage_count == 0U);
  assert(rig->wire_log_count >= 3U);
  assert(rig->wire_log[0].alias == kf_alias &&
         rig->wire_log[1].alias == aud_alias &&
         rig->wire_log[2].alias == delta_alias);

  ms_destroy_rig(rig);
}

/* 2. workload-aware path pinning vs. goodput-weighted multi-path striping */
static void test_section2_pinning_vs_striping(void) {
  const char *c_ips[2] = {"127.96.1.2", "127.96.2.2"};
  ms_rig_t *rig = ms_create_rig(20502, "127.96.0.1", c_ips, 2U, 0U, 64U, 0U);

  /* The empty shorter path wins first. With a partial backlog the same
   * workload should emit its open rows on the alternate path. */
  ms_set_link(rig, 0U, 7U, 7U, UINT64_C(10000000));
  ms_set_link(rig, 1U, 12U, 7U, UINT64_C(10000000));
  ms_warm_multipath_probes(rig, 2U, 6U, 60U);
  uint8_t group_alias;
  moq_track_id_t grp_trk =
      ms_sub_track(rig, MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-open-grp", NULL, &group_alias);
  transport_conn_t *conn = rig->ep[0].conn;
  size_t limit = quicly_get_datagram_payload_limit(conn->quic, 0);
  for (size_t expected = 0; expected < 2; expected++) {
    uint16_t backlog = expected == 0 ? 0 : 40;
    uint64_t group = expected + 1;
    assert(backlog < quicly_get_max_datagram_frames_path(conn->quic, 0));
    ms_queue_synth_burst(rig, conn, 0, limit, backlog, 900, group_alias, 90, 0,
                         false, 1, TRANSPORT_DGRAM_STANDARD, false, 0);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == backlog);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 1) == 0);
    rig->wire_log_count = 0;
    assert(ms_publish_rec(rig, grp_trk, 0, group, (uint32_t)expected, 1150,
                          false, 1, 60000) == QLINQ_SEND_BUFFERED);
    ms_advance_ms(rig, 60);
    size_t open_rows = 0;
    for (size_t i = 0; i < rig->wire_log_count; i++) {
      const ms_wire_ev_t *row = &rig->wire_log[i];
      if (row->alias == group_alias && row->group_id == group && row->open) {
        assert(row->path == expected);
        open_rows++;
      }
    }
    assert(open_rows != 0);
  }

  ms_set_link(rig, 0U, 7U, 7U, UINT64_C(12000000));
  ms_set_link(rig, 1U, 36U, 36U, UINT64_C(12000000));

  moq_track_id_t aud_trk =
      ms_sub_track(rig, MOQ_TRACK_AUDIO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-mp-audio", NULL, NULL);
  moq_track_id_t vid_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-mp-video", NULL, NULL);

  ms_warm_multipath_probes(rig, 2U, 6U, 80U);
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  memset(rig->rx_tracks, 0, sizeof(rig->rx_tracks));

  /* 2a. 30 audio blocks + 30 small video blocks pin 100% to fast path 0 */
  for (uint32_t i = 0; i < 30U; i++) {
    assert(ms_publish_rec(rig, aud_trk, 0U, 1U, i, 1500U, false, 1U, 24000U) ==
           QLINQ_SEND_SENT);
    assert(ms_publish_rec(rig, vid_trk, 1U, 1U, i, 3000U, false, 1U, 30000U) ==
           QLINQ_SEND_SENT);
    ms_advance_ms(rig, 15U);
  }
  ms_advance_ms(rig, 80U);
  transport_stats_t st_pin;
  assert(transport_get_stats(rig->ep[0].transport, &st_pin));
  uint64_t p0_pin_syms = rig->path_fec_syms[0];
  uint64_t p1_pin_syms = rig->path_fec_syms[1];
  assert(p0_pin_syms >= 120U && p1_pin_syms == 0U);
  assert(rig->rx_tracks[0].on_time == 30U && rig->rx_tracks[1].on_time == 30U);
  assert(st_pin.ep.multipath_pinned_blocks >= 60U);

  /* 2b. large K=14 video block with tight 28ms budget excludes 36ms path */
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  assert(ms_publish_rec(rig, vid_trk, 2U, 2U, 0U, 15500U, true, 2U, 28000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 60U);
  assert(rig->path_fec_syms[0] >= 14U && rig->path_fec_syms[1] == 0U);
  assert(rig->rx_tracks[2].on_time == 1U);

  /* 2c. two deadline-viable disjoint paths stripe K=24 video proportionally */
  ms_set_link(rig, 0U, 10U, 10U, UINT64_C(10000000));
  ms_set_link(rig, 1U, 14U, 14U, UINT64_C(8000000));
  ms_warm_multipath_probes(rig, 2U, 6U, 60U);
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  for (uint32_t f = 0; f < 20U; f++) {
    assert(ms_publish_rec(rig, vid_trk, 3U, 3U, f, 27000U, f == 0U, 1U,
                          85000U) == QLINQ_SEND_SENT);
    ms_advance_ms(rig, 25U);
  }
  ms_advance_ms(rig, 120U);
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

  /* 2d. open-block grouped DATA pins to fast path, spills on full queue */
  ms_set_link(rig, 0U, 7U, 7U, UINT64_C(10000000));
  ms_set_link(rig, 1U, 36U, 36U, UINT64_C(8000000));
  ms_warm_multipath_probes(rig, 2U, 5U, 60U);
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  for (uint32_t g = 0; g < 3U; g++) {
    qlinq_send_result_t gr =
        ms_publish_rec(rig, grp_trk, 0U, 5U, 100U + g, 700U, false, 1U, 30000U);
    assert(gr == QLINQ_SEND_BUFFERED || gr == QLINQ_SEND_SENT);
  }
  assert(transport_publish_flush_grouped(rig->ep[0].transport));
  ms_advance_ms(rig, 40U);
  assert(rig->path_fec_syms[0] >= 2U && rig->path_fec_syms[1] == 0U);

  uint8_t pad = 0xff;
  while (quicly_get_num_datagram_frames_path(rig->ep[0].conn->quic, 0) <
         QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1U) {
    assert(transport_queue_datagram(rig->ep[0].conn, 0,
                                    ptls_iovec_init(&pad, 1U)));
  }
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  assert(ms_publish_rec(rig, vid_trk, 1U, 6U, 99U, 3000U, false, 1U, 95000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 90U);
  assert(rig->path_fec_syms[1] >= 2U);

  ms_destroy_rig(rig);
}

/* 3. shared-bottleneck detection (SBD), A/B gate & instant leader failover */
typedef struct {
  uint64_t on_time;
  uint64_t p95_ns;
  uint64_t p99_ns;
  uint64_t offered_p95_ns;
  uint64_t offered_p99_ns;
  uint64_t tail_drops;
  uint64_t sbd_demotions;
} ms_sbd_result_t;

typedef struct {
  bool disable_sbd, shared_subnet, compact;
  uint16_t port;
  uint64_t rate_bps;
  ms_sbd_result_t result;
} ms_sbd_trial_t;

static void *run_sbd_trial(void *arg) {
  ms_sbd_trial_t *trial = arg;
  const char *same_sub[2] = {"127.97.5.2", "127.97.5.3"};
  const char *diff_sub[2] = {"127.71.1.2", "127.72.2.2"};
  ms_rig_t *rig = ms_create_rig(trial->port, "127.97.0.1",
                                trial->shared_subnet ? same_sub : diff_sub, 2U,
                                0U, 24U, 0U);

  rig->path_to_bottleneck[0] = 0U;
  rig->path_to_bottleneck[1] = 0U;
  ms_set_link(rig, 0U, 10U, 10U, trial->rate_bps);
  rig->bottlenecks[0].max_queue_ns = 46U * MEDIA_MS;
  rig->ep[0].transport->sbd_disabled = trial->disable_sbd;
  if (!trial->compact) {
    for (size_t i = 0; i < 2; ++i)
      rig->ep[i].conn->peer_capabilities &= ~QLINQ_WIRE_CAP_COMPACT_FEC;
  }

  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                          QLINQ_REPAIR_MAX_EXTRA |
                                          QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                               .proactive_confidence = 95,
                               .max_extra_percent = 12,
                               .max_initial_extra_percent = 12};
  moq_track_id_t vid_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-sbd-video", &pol, NULL);
  moq_track_id_t enh_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-sbd-enh", &pol, NULL);
  rig->loss_rng = 0x50353a01U;

  for (unsigned f = 0; f < 90U; f++) {
    (void)ms_publish_rec(rig, vid_trk, 0U, 1U, f, 7200U, (f % 30U) == 0U, 1U,
                         52000U);
    (void)ms_publish_rec(rig, enh_trk, 1U, 1U, f, 5500U, false, 0U, 44000U);
    ms_advance_ms(rig, 20U);
  }
  ms_advance_ms(rig, 150U);
  transport_stats_t st;
  assert(transport_get_stats(rig->ep[0].transport, &st));
  ms_sbd_result_t out = {
      .on_time = rig->rx_tracks[0].on_time,
      .p95_ns = ms_percentile_ns(&rig->rx_tracks[0], 95U),
      .p99_ns = ms_percentile_ns(&rig->rx_tracks[0], 99U),
      .offered_p95_ns = ms_offered_percentile_ns(&rig->rx_tracks[0], 90U, 95U),
      .offered_p99_ns = ms_offered_percentile_ns(&rig->rx_tracks[0], 90U, 99U),
      .tail_drops = rig->bottlenecks[0].tail_drops,
      .sbd_demotions = st.ep.sbd_demotions};
  ms_destroy_rig(rig);
  trial->result = out;
  return NULL;
}

/* quicly caches packet-number and greasing randomness per thread. Start every
 * comparison with empty caches as well as the same simulated clock and seed. */
static ms_sbd_result_t run_shared_bottleneck_experiment(bool disable_sbd,
                                                        bool shared_subnet,
                                                        uint16_t port,
                                                        uint64_t rate_bps,
                                                        bool compact) {
  ms_sbd_trial_t trial = {.disable_sbd = disable_sbd,
                          .shared_subnet = shared_subnet,
                          .compact = compact,
                          .port = port,
                          .rate_bps = rate_bps};
  pthread_t worker;
  assert(pthread_create(&worker, NULL, run_sbd_trial, &trial) == 0);
  assert(pthread_join(worker, NULL) == 0);
  return trial.result;
}

static void ms_print_sbd_row(const char *label, const ms_sbd_result_t *r) {
  printf(
      "      %-16s : on_time=%" PRIu64
      "/90 p95=%.2fms p99=%.2fms offered_p95=%s%.2fms offered_p99=%s%.2fms"
      " tail_drops=%" PRIu64 " demotions=%" PRIu64 "\n",
      label, r->on_time, (double)r->p95_ns / 1e6, (double)r->p99_ns / 1e6,
      r->offered_p95_ns == UINT64_MAX ? ">" : "",
      r->offered_p95_ns == UINT64_MAX ? 52.0 : (double)r->offered_p95_ns / 1e6,
      r->offered_p99_ns == UINT64_MAX ? ">" : "",
      r->offered_p99_ns == UINT64_MAX ? 52.0 : (double)r->offered_p99_ns / 1e6,
      r->tail_drops, r->sbd_demotions);
}

/* Feed a pair the same demotion score while varying which other pairs share a
 * path. Only previous demotions of that exact pair can extend its cooldown. */
static void test_sbd_pair_cooldowns(void) {
  const char *ips[] = {"127.73.1.2", "127.74.2.2", "127.75.3.2"};
  ms_rig_t *rig = ms_create_rig(20522, "127.73.0.1", ips, 3, 0, 24, 0);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t now = transport_now_ms(tx);
  const struct {
    size_t a, b;
    unsigned multiplier;
  } rounds[] = {{0, 1, 1}, {0, 1, 2}, {1, 2, 1},
                {0, 1, 4}, {0, 1, 4}, {0, 2, 1}};
  for (size_t i = 0; i < sizeof(rounds) / sizeof(rounds[0]); i++) {
    now += QLINQ_SBD_MAX_COOLDOWN_MS * 2;
    transport_sched_refresh_paths(tx, conn, now, false);
    size_t a = rounds[i].a, b = rounds[i].b;
    transport_sbd_pair(conn, a, b)->score = QLINQ_SBD_SCORE_THRESHOLD;
    transport_sched_refresh_paths(tx, conn, now, true);
    size_t loser = transport_sched_path_is_sbd_cooled(conn, a, now) ? a : b;
    assert(transport_sched_path_is_sbd_cooled(conn, loser, now));
    assert(conn->sched_paths[loser].sbd_leader == (loser == a ? b : a));
    uint64_t cooldown = conn->sched_paths[loser].sbd_cooldown_until_ms - now;
    uint64_t base_ms = QLINQ_SBD_BASE_COOLDOWN_MS * rounds[i].multiplier;
    assert(cooldown >= base_ms * 4 / 5 && cooldown <= base_ms * 6 / 5);
  }
  /* A new incarnation of path 1 clears both incident pairs and preserves 0/2.
   */
  conn->sched_paths[1].path_id = QUICLY_MAX_MP_PATH_ID;
  transport_sched_refresh_paths(tx, conn, now, false);
  assert(transport_sbd_pair(conn, 0, 1)->demote_streak == 0);
  assert(transport_sbd_pair(conn, 1, 2)->demote_streak == 0);
  assert(transport_sbd_pair(conn, 0, 2)->demote_streak == 1);
  ms_destroy_rig(rig);
}

static void run_sbd_suite(uint64_t rate_bps, uint16_t base_port, bool compact,
                          const char *header, ms_sbd_result_t *uncoupled,
                          ms_sbd_result_t *sbd_topo,
                          ms_sbd_result_t *sbd_tunnel) {
  *uncoupled = run_shared_bottleneck_experiment(true, true, base_port, rate_bps,
                                                compact);
  *sbd_topo = run_shared_bottleneck_experiment(
      false, true, (uint16_t)(base_port + 1U), rate_bps, compact);
  *sbd_tunnel = run_shared_bottleneck_experiment(
      false, false, (uint16_t)(base_port + 2U), rate_bps, compact);
  printf("  %s %.1f Mbps uplink (%s FEC, 90 base frames, 52ms budget)\n",
         header, (double)rate_bps / 1e6, compact ? "compact" : "full");
  ms_print_sbd_row("uncoupled 2-path", uncoupled);
  ms_print_sbd_row("SBD (/24 hint)", sbd_topo);
  ms_print_sbd_row("SBD (2 tunnels)", sbd_tunnel);
  assert(sbd_topo->sbd_demotions >= 1U && sbd_tunnel->sbd_demotions >= 1U);
}

static void test_sbd_wire_load(bool compact) {
  ms_sbd_result_t uncoupled, sbd_topo, sbd_tunnel;
  /* Keep the full-header calibration. The two tracks offer 12 source
   * packets every 20 ms. Saving 25-26 bytes each removes 0.123 Mbps,
   * or 0.1 Mbps at the resolution of these link profiles. */
  uint64_t savings = compact ? 100000 : 0;
  run_sbd_suite(4600000 - savings, 20503, compact, "3a. overloaded", &uncoupled,
                &sbd_topo, &sbd_tunnel);
  assert(sbd_topo.on_time > uncoupled.on_time &&
         sbd_tunnel.on_time > uncoupled.on_time);
  assert(sbd_topo.p95_ns < uncoupled.p95_ns &&
         sbd_tunnel.p95_ns < uncoupled.p95_ns);
  assert(sbd_topo.offered_p95_ns < uncoupled.offered_p95_ns &&
         sbd_tunnel.offered_p95_ns < uncoupled.offered_p95_ns);
  /* payload alone offers 5.08 Mbps before framing and repair; exercise offered
   * p99 deadline separately with room for that overhead, counting every miss */
  run_sbd_suite(5600000 - savings, 20523, compact, "3b. shared", &uncoupled,
                &sbd_topo, &sbd_tunnel);
  assert(uncoupled.sbd_demotions == 0);
  assert(sbd_topo.offered_p99_ns <= 52U * MEDIA_MS &&
         sbd_tunnel.offered_p99_ns <= 52U * MEDIA_MS);
  assert(sbd_topo.offered_p99_ns < uncoupled.offered_p99_ns &&
         sbd_tunnel.offered_p99_ns < uncoupled.offered_p99_ns);
}

static void test_section3_shared_bottleneck_detection(void) {
  test_sbd_wire_load(false);
  test_sbd_wire_load(true);

  /* 3c. disjoint bottlenecks negative test + 3d. instant failover from SBD */
  const char *disjoint_ips[2] = {"127.73.1.2", "127.74.2.2"};
  ms_rig_t *rig =
      ms_create_rig(20506, "127.73.0.1", disjoint_ips, 2U, 0U, 24U, 0U);
  rig->bottlenecks[0].rate_bps = UINT64_C(2500000);
  rig->bottlenecks[0].max_queue_ns = 25U * MEDIA_MS;
  rig->bottlenecks[0].loss_per_mille = 30U;
  rig->bottlenecks[1].rate_bps = UINT64_C(20000000);
  rig->bottlenecks[1].loss_per_mille = 0U;

  moq_track_id_t trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-disjoint", NULL, NULL);
  for (uint32_t f = 0; f < 30U; f++) {
    (void)ms_publish_rec(rig, trk, 0U, 1U, f, 14000U, f == 0U, 1U, 70000U);
    ms_advance_ms(rig, 25U);
  }
  transport_stats_t st_dis;
  assert(transport_get_stats(rig->ep[0].transport, &st_dis));
  assert(st_dis.ep.sbd_demotions == 0U);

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
    (void)ms_publish_rec(rig, trk, 0U, 2U, f, 13000U, false, 1U, 60000U);
    ms_advance_ms(rig, 25U);
    uint64_t now_ms = (uint64_t)transport_now_ms(rig->ep[0].transport);
    for (size_t p = 0; p < 2U; p++) {
      if (transport_sched_path_is_sbd_cooled(rig->ep[0].conn, p, now_ms)) {
        cooled_path = p;
        leader_path = 1U - p;
        break;
      }
    }
    if (cooled_path != SIZE_MAX)
      break;
  }
  assert(cooled_path != SIZE_MAX && leader_path != SIZE_MAX);
  rig->path_to_bottleneck[leader_path] = 0U;
  rig->path_to_bottleneck[cooled_path] = 1U;
  rig->bottlenecks[0].blackhole_fwd = true;
  rig->bottlenecks[0].blackhole_rev = true;

  uint64_t before_failover_rx = rig->rx_tracks[0].on_time;
  bool cooldown_cleared = false;
  for (uint32_t step = 0; step < 30U; step++) {
    (void)ms_publish_rec(rig, trk, 0U, 3U, 200U + step, 3000U, false, 1U,
                         55000U);
    ms_advance_ms(rig, 20U);
    uint64_t now_ms = (uint64_t)transport_now_ms(rig->ep[0].transport);
    if (ms_path_is_suspect(rig->ep[0].conn, leader_path)) {
      assert(!transport_sched_path_is_sbd_cooled(rig->ep[0].conn, cooled_path,
                                                 now_ms));
      assert(transport_sched_path_is_schedulable(rig->ep[0].conn, cooled_path,
                                                 now_ms));
      cooldown_cleared = true;
    }
  }
  transport_stats_t st_fo;
  assert(transport_get_stats(rig->ep[0].transport, &st_fo));
  assert(cooldown_cleared);
  assert(st_fo.ep.active_path_promotions >= 1U);
  assert(rig->rx_tracks[0].on_time > before_failover_rx + 10U);

  ms_destroy_rig(rig);
  test_sbd_pair_cooldowns();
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

  /* 4a. verify +/-20% jitter distribution and exact antithetic pair mean */
  bool pend = false;
  uint32_t next_ms = 0, rng = 0x12345678U, min_j = UINT32_MAX, max_j = 0;
  uint64_t sum_pairs = 0;
  for (unsigned i = 0; i < 200U; i++) {
    uint32_t v1 =
        transport_jitter_interval_ms(100U, ms_rng_next(&rng), &pend, &next_ms);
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
        transport_jitter_interval_ms(500U, ms_rng_next(&rng), NULL, NULL);
    assert(cd >= 400U && cd <= 600U);
  }
  assert(min_j <= 84U && max_j >= 116U && sum_pairs == 200ULL * 200ULL);
  for (unsigned i = 0; i < 64U; i++) {
    uint32_t r_max = (i == 0U) ? UINT32_MAX : ms_rng_next(&rng);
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

  /* 4b. K=2 active out of N=4 paths, standby rotation, hysteresis & PTO */
  const char *c_ips[4] = {"127.98.1.2", "127.98.2.2", "127.98.3.2",
                          "127.98.4.2"};
  ms_rig_t *rig = ms_create_rig(20507, "127.98.0.1", c_ips, 4U, 2U, 32U, 0U);

  const uint64_t init_owds_ms[4] = {8U, 16U, 30U, 40U};
  for (size_t i = 0; i < 4U; i++)
    ms_set_link(rig, i, init_owds_ms[i], 8U, UINT64_C(15000000));

  transport_conn_t *sconn = rig->ep[0].conn;
  ms_warm_multipath_probes(rig, 4U, 8U, 90U);
  assert(count_mask_bits(&sconn->active_path_mask) == 2U);
  assert(count_mask_bits(&sconn->standby_path_mask) == 2U);
  assert(transport_path_mask_test(&sconn->active_path_mask, 0U) &&
         transport_path_mask_test(&sconn->active_path_mask, 1U));
  assert(transport_path_mask_test(&sconn->standby_path_mask, 2U) &&
         transport_path_mask_test(&sconn->standby_path_mask, 3U));

  moq_track_id_t vid_trk = ms_sub_track(
      rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "ms-k2-n4", NULL, NULL);
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));

  quicly_path_stats_t st2_before, st3_before, st2_after, st3_after;
  assert(quicly_get_path_stats(sconn->quic, 2U, &st2_before) == 0);
  assert(quicly_get_path_stats(sconn->quic, 3U, &st3_before) == 0);

  for (uint32_t f = 0; f < 18U; f++) {
    assert(ms_publish_rec(rig, vid_trk, 0U, 1U, f, 16000U, f == 0U, 1U,
                          80000U) == QLINQ_SEND_SENT);
    ms_advance_ms(rig, 50U);
  }
  assert(quicly_get_path_stats(sconn->quic, 2U, &st2_after) == 0);
  assert(quicly_get_path_stats(sconn->quic, 3U, &st3_after) == 0);

  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);
  assert(rig->path_fec_syms[2] == 0U && rig->path_fec_syms[3] == 0U);
  uint64_t stby_probes_2 = st2_after.acked - st2_before.acked;
  uint64_t stby_probes_3 = st3_after.acked - st3_before.acked;
  assert(stby_probes_2 >= 1U && stby_probes_3 >= 1U &&
         stby_probes_2 + stby_probes_3 <= 10U);

  /* 4c. hysteresis anti-flapping (<20% RTT margin) */
  transport_stats_t st_h0, st_h1, st_h2, st_h3;
  assert(transport_get_stats(rig->ep[0].transport, &st_h0));
  rig->bottlenecks[2].prop_delay_ns = 14U * MEDIA_MS;
  for (uint32_t step = 0; step < 24U; step++) {
    assert(ms_publish_rec(rig, vid_trk, 0U, 2U, step, 14000U, false, 1U,
                          80000U) == QLINQ_SEND_SENT);
    ms_advance_ms(rig, 50U);
  }
  assert(transport_get_stats(rig->ep[0].transport, &st_h1));
  assert(st_h1.ep.active_path_promotions == st_h0.ep.active_path_promotions);
  assert(st_h1.ep.hysteresis_suppressed_switches >
         st_h0.ep.hysteresis_suppressed_switches);
  assert(transport_path_mask_test(&sconn->active_path_mask, 1U) &&
         !transport_path_mask_test(&sconn->active_path_mask, 2U));

  /* 4d. genuine >20% sustained improvement promotes path 2 */
  rig->bottlenecks[1].prop_delay_ns = 28U * MEDIA_MS;
  rig->bottlenecks[2].prop_delay_ns = 8U * MEDIA_MS;
  for (uint32_t step = 0; step < 20U; step++) {
    assert(ms_publish_rec(rig, vid_trk, 0U, 3U, step, 14000U, false, 1U,
                          80000U) == QLINQ_SEND_SENT);
    ms_advance_ms(rig, 50U);
    if (transport_path_mask_test(&sconn->active_path_mask, 2U))
      break;
  }
  assert(transport_get_stats(rig->ep[0].transport, &st_h2));
  assert(transport_path_mask_test(&sconn->active_path_mask, 0U) &&
         transport_path_mask_test(&sconn->active_path_mask, 2U) &&
         !transport_path_mask_test(&sconn->active_path_mask, 1U));
  assert(st_h2.ep.active_path_promotions ==
         st_h1.ep.active_path_promotions + 1U);

  /* 4e. blackhole active path 0 -> immediate standby promotion on PTO */
  rig->ep[1].transport->path_probe_interval_ms = 100U;
  rig->bottlenecks[0].blackhole_fwd = true;
  bool promoted_on_pto = false;
  for (uint32_t step = 0; step < 30U; step++) {
    (void)ms_publish_rec(rig, vid_trk, 0U, 4U, step, 14000U, false, 1U, 80000U);
    ms_advance_ms(rig, 25U);
    if (ms_path_is_suspect(sconn, 0U)) {
      assert(!transport_path_mask_test(&sconn->active_path_mask, 0U));
      assert(count_mask_bits(&sconn->active_path_mask) == 2U);
      promoted_on_pto = true;
      break;
    }
  }
  assert(transport_get_stats(rig->ep[0].transport, &st_h3));
  assert(promoted_on_pto);
  assert(st_h3.ep.active_path_promotions > st_h2.ep.active_path_promotions);

  ms_destroy_rig(rig);
}

static void test_queue_regressions(void) {

  /* 5a-5e: single-path staged transfer, middle-class & same-class guards,
   * MTU-reduction rollback, and grouped high-priority early OPEN_BLOCK */
  const char *c1_ip[1] = {"127.99.1.2"};
  ms_rig_t *rig = ms_create_rig(20508, "127.99.0.1", c1_ip, 1U, 0U, 64U, 0U);
  ms_set_link(rig, 0U, 8U, 8U, UINT64_C(20000000));

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *sconn = rig->ep[0].conn;
  uint8_t delta_alias = 0, aud_alias = 0;
  (void)ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                     "ms-r-delta", NULL, &delta_alias);
  moq_track_id_t aud_grp_trk =
      ms_sub_track(rig, MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-hi-grp", NULL, &aud_alias);

  /* Stage all 64 frames and verify the native pull scheduler drains them. */
  size_t lim0 = quicly_get_datagram_payload_limit(sconn->quic, 0U);
  assert(lim0 > 400U);
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 20U, 200U, delta_alias, 10U, 0U,
                       false, 0U, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0U);
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 44U, 200U, delta_alias, 11U, 0U,
                       false, 0U, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 64U);
  assert(sconn->dgram_stage_count == 64U);
  rig->wire_log_count = 0;
  ms_advance_ms(rig, 150U);
  assert(sconn->dgram_stage_count == 0U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 0U);
  assert(rig->wire_log_count == 64);

  /* 5b. staged 3-class fairness guard drains middle STANDARD class */
  rig->wire_log_count = 0;
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 1U, 180U, delta_alias, 12U, 1U,
                       false, 1U, TRANSPORT_DGRAM_STANDARD, true, 0U);
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 1U, 180U, delta_alias, 12U, 2U,
                       false, 0U, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0U);
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 12U, 180U, aud_alias, 12U, 100U,
                       false, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false, 0U);
  ms_advance_ms(rig, 60U);
  int std_pos = ms_wire_pos_for_object(rig, 12U, 1U);
  int low_pos = ms_wire_pos_for_object(rig, 12U, 2U);
  assert(std_pos >= 0 && std_pos <= 9 && low_pos > std_pos);

  /* 5c. native same-class tight-deadline audio cannot indefinitely bypass
   * unbounded keyframe */
  rig->wire_log_count = 0;
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 1U, 220U, delta_alias, 13U, 999U,
                       true, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false, 0U);
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 16U, 160U, aud_alias, 13U, 0U,
                       false, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false,
                       35000U);
  ms_advance_ms(rig, 60U);
  int kf_same_pos = ms_wire_pos_for_object(rig, 13U, 999U);
  assert(kf_same_pos >= 0 && kf_same_pos <= 9);

  /* Class fairness and EDF can be due on the same turn. A waiting
   * unbounded keyframe must survive the delta's intervening service. */
  rig->wire_log_count = 0;
  ms_queue_synth_burst(rig, sconn, 0, lim0, 3, 200, delta_alias, 131, 0, false,
                       0, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0);
  ms_queue_synth_burst(rig, sconn, 0, lim0, 1, 200, aud_alias, 132, 0, true, 2,
                       TRANSPORT_DGRAM_KEYFRAME_AUDIO, false, 0);
  ms_queue_synth_burst(rig, sconn, 0, lim0, 24, 200, aud_alias, 133, 0, false,
                       2, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false, 120000);
  ms_advance_ms(rig, 150);
  assert(ms_wire_pos_for_object(rig, 131, 0) == 8);
  assert(ms_wire_pos_for_object(rig, 132, 0) == 9);

  /* A finite repair retained by a blocked socket reserves its path slot.
   * A cumulative ACK can retire it before the fresh-packet retry. */
  uint8_t raw_repair[200];
  uint64_t now = rig->net.now_ns;
  media_encode_fec_dgram(raw_repair, sizeof(raw_repair), delta_alias, 134, 1, 0,
                         1, false, 2, now, 200000);
  transport_subscription_state_t *sub = transport_subscriptions_get_state(
      &sconn->send_subscriptions, delta_alias);
  assert(sub);
  transport_deadline_meta_t repair = {.origin_time_ns = now,
                                      .expires_at_ns = now + 200 * MEDIA_MS,
                                      .is_repair = true,
                                      .repair_alias = delta_alias,
                                      .repair_sub_generation = sub->generation,
                                      .repair_group_id = 134,
                                      .repair_object_id = 1};
  rig->nodes[0].blocked = true;
  assert(transport_queue_datagram_on_quic_path_deadline(
      sconn, 0, lim0, ptls_iovec_init(raw_repair, sizeof(raw_repair)), 0,
      QLINQ_SCHEDULER_REASON_REPAIR, NULL, repair));
  ms_advance_ms(rig, 1);
  assert(tx->sockets[0].egress.count && !sconn->dgram_stage_count);
  size_t available = 0;
  assert(transport_datagram_payload_limit_for_class(
      sconn, 0, TRANSPORT_DGRAM_KEYFRAME_AUDIO, &available));
  assert(available == QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY - 1);
  uint64_t obsolete = tx->stats.ep.obsolete_repairs_dropped;
  sub->checkpoint_ack.acked_initialized = true;
  sub->checkpoint_ack.acked_group_id = 134;
  sub->checkpoint_ack.acked_object_id = 1;
  rig->nodes[0].blocked = false;
  rig->wire_log_count = 0;
  ms_advance_ms(rig, 10);
  assert(tx->stats.ep.obsolete_repairs_dropped == obsolete + 1);
  assert(!tx->sockets[0].egress.count && !sconn->dgram_stage_count);
  assert(ms_wire_pos_for_object(rig, 134, 1) == -1);
  assert(transport_datagram_payload_limit_for_class(
      sconn, 0, TRANSPORT_DGRAM_KEYFRAME_AUDIO, &available));
  assert(available == QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY);

  /* 5d. MTU reduction on 64/64 full queue fails oversize publish cleanly */
  ms_queue_synth_burst(rig, sconn, 0U, lim0, 64U, 200U, delta_alias, 14U, 0U,
                       false, 0U, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0U);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 64U);
  transport_stats_t st_mtu0, st_mtu1;
  assert(transport_get_stats(tx, &st_mtu0));
  assert(quicly_set_max_udp_payload_size(sconn->quic, 1200U) == 0);
  assert(!ms_push_synth_one(rig, sconn, 0U, lim0, 1210U, aud_alias, 14U, 500U,
                            true, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false,
                            0U));
  assert(transport_get_stats(tx, &st_mtu1));
  assert(st_mtu1.ep.dgrams_preempted_by_importance ==
         st_mtu0.ep.dgrams_preempted_by_importance);
  assert(quicly_get_num_datagram_frames_path(sconn->quic, 0U) == 64U);

  /* 5e. grouped AUDIO emits early OPEN_BLOCK over 64/64 full delta queue */
  assert(ms_publish_rec(rig, aud_grp_trk, 2U, 15U, 0U, 1150U, false, 2U,
                        60000U) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.open_emitted);
  assert(sconn->fec_block_symbols_sent >= 1U);
  ms_advance_ms(rig, 150U);
  ms_destroy_rig(rig);
}

static void test_standby_regressions(void) {
  /* 5g. K=1 of N=3: subblock parity, standby readiness & probe rotation */
  const char *c3_ips[3] = {"127.99.4.2", "127.99.5.2", "127.99.6.2"};
  ms_rig_t *rig3 = ms_create_rig(20510, "127.99.0.1", c3_ips, 3U, 1U, 64U, 0U);
  const uint64_t r3_owds[3] = {7U, 18U, 26U};
  for (size_t i = 0; i < 3U; i++)
    ms_set_link(rig3, i, r3_owds[i], 7U, UINT64_C(30000000));
  transport_conn_t *sc3 = rig3->ep[0].conn;
  ms_warm_multipath_probes(rig3, 3U, 6U, 70U);
  assert(transport_path_mask_test(&sc3->active_path_mask, 0U));
  assert(transport_path_mask_test(&sc3->standby_path_mask, 1U) &&
         transport_path_mask_test(&sc3->standby_path_mask, 2U));

  qlinq_repair_policy_t sb_pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                             QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                             QLINQ_REPAIR_MAX_EXTRA,
                                  .min_initial_parity_symbols = 6,
                                  .max_initial_extra_percent = 30,
                                  .max_extra_percent = 30};
  uint8_t sb_alias = 0;
  moq_track_id_t sb_trk =
      ms_sub_track(rig3, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-subblock", &sb_pol, &sb_alias);

  rig3->wire_log_count = 0;
  assert(ms_publish_rec(rig3, sb_trk, 0U, 1U, 0U, 72000U, true, 2U, 150000U) ==
         QLINQ_SEND_WOULD_BLOCK);
  ms_advance_ms(rig3, 40U);
  assert(ms_publish_rec(rig3, sb_trk, 0U, 1U, 0U, 72000U, true, 2U, 150000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig3, 80U);
  size_t sb_par_emitted = ms_count_group_parity(rig3, UINT64_MAX);
  assert(sb_par_emitted >= 12U);

  size_t lim3_0 = quicly_get_datagram_payload_limit(sc3->quic, 0U);
  ms_queue_synth_burst(rig3, sc3, 0U, lim3_0, 52U, 200U, sb_alias, 50U, 0U,
                       false, 0U, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0U);
  assert(!transport_is_track_ready(rig3->ep[0].transport, &sb_trk));
  ms_advance_ms(rig3, 80U);

  sc3->standby_probe_cursor = 1U;
  quicly_path_stats_t p2_b0, p2_b1;
  assert(quicly_get_path_stats(sc3->quic, 2U, &p2_b0) == 0);
  for (int step = 0; step < 10; step++) {
    (void)quicly_request_path_probe(sc3->quic, 1U);
    ms_advance_ms(rig3, 60U);
  }
  assert(quicly_get_path_stats(sc3->quic, 2U, &p2_b1) == 0);
  assert(p2_b1.acked > p2_b0.acked);
  ms_destroy_rig(rig3);
}

static void test_sbd_regressions(void) {
  /* 5h. isolated stale spike + independent path spikes do not demote */
  const char *c4_ips[2] = {"127.95.1.2", "127.96.2.2"};
  ms_rig_t *rig4 = ms_create_rig(20511, "127.95.0.1", c4_ips, 2U, 0U, 32U, 0U);
  rig4->path_to_bottleneck[0] = 0U;
  rig4->path_to_bottleneck[1] = 1U;
  ms_set_link(rig4, 0U, 10U, 10U, UINT64_C(10000000));
  ms_set_link(rig4, 1U, 10U, 10U, UINT64_C(10000000));
  moq_track_id_t s_trk =
      ms_sub_track(rig4, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-spike", NULL, NULL);
  rig4->bottlenecks[0].free_at_ns = rig4->net.now_ns + 25U * MEDIA_MS;
  assert(ms_publish_rec(rig4, s_trk, 0U, 1U, 0U, 10000U, true, 1U, 90000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig4, 250U);
  rig4->bottlenecks[0].prop_delay_ns = 22U * MEDIA_MS;
  for (uint32_t f = 1U; f <= 8U; f++) {
    rig4->bottlenecks[1].free_at_ns = rig4->net.now_ns + 22U * MEDIA_MS;
    assert(ms_publish_rec(rig4, s_trk, 0U, 1U, f, 2000U, false, 1U, 90000U) ==
           QLINQ_SEND_SENT);
    ms_advance_ms(rig4, 60U);
  }
  transport_stats_t st_sp;
  assert(transport_get_stats(rig4->ep[0].transport, &st_sp));
  assert(st_sp.ep.sbd_demotions == 0U);
  ms_destroy_rig(rig4);
}

static void test_repair_and_fairness(void) {
  /* 5i-5l: alias-reuse obsolete repair guard, interleaved isolate_finite
   * same-class starvation guard, and fairness-protected prefix accounting */
  const char *c5_ip[1] = {"127.99.7.2"};
  ms_rig_t *rig5 = ms_create_rig(20512, "127.99.0.1", c5_ip, 1U, 0U, 64U, 0U);
  ms_set_link(rig5, 0U, 8U, 8U, UINT64_C(20000000));
  transport_t *tx5 = rig5->ep[0].transport;
  transport_conn_t *sc5 = rig5->ep[0].conn;

  uint8_t reused_alias = 0;
  moq_track_id_t trk_a =
      ms_sub_track(rig5, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-alias-a", NULL, &reused_alias);
  moq_track_id_t trk_b = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "ms-r-alias-b");
  const transport_subscription_state_t *st_a =
      transport_subscriptions_get_state(&sc5->send_subscriptions, reused_alias);
  assert(st_a != NULL && st_a->generation != 0U);
  uint64_t gen_a = st_a->generation;

  uint8_t raw[1300];
  size_t lim5 = quicly_get_datagram_payload_limit(sc5->quic, 0U);
  media_encode_fec_dgram(raw, 220U, reused_alias, 0U, 0U, 0U, 1U, false, 2U,
                         rig5->net.now_ns, QLINQ_WIRE_BUDGET_NONE);
  assert(transport_queue_datagram_on_quic_path_deadline(
      sc5, 0U, lim5, ptls_iovec_init(raw, 220U), 0,
      QLINQ_SCHEDULER_REASON_REPAIR, NULL,
      (transport_deadline_meta_t){.origin_time_ns = rig5->net.now_ns,
                                  .importance_class =
                                      TRANSPORT_DGRAM_URGENT_REPAIR,
                                  .is_repair = true,
                                  .repair_alias = reused_alias,
                                  .repair_sub_generation = gen_a,
                                  .repair_group_id = 0U,
                                  .repair_object_id = 0U}));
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
  ms_advance_ms(rig5, 25U);
  assert(transport_get_stats(tx5, &obs1));
  assert(obs1.ep.obsolete_repairs_dropped ==
         obs0.ep.obsolete_repairs_dropped + 1U);
  assert(rig5->wire_log_count == 0U);

  /* 5k. interleaved isolate_finite send preserves same-class streak at pos 8 */
  ms_set_link(rig5, 0U, 260U, 10U, UINT64_C(20000000));
  ms_warm_multipath_probes(rig5, 1U, 5U, 300U);
  rig5->bottlenecks[0].loss_per_mille = 1000U;
  ms_queue_synth_burst(rig5, sc5, 0U, lim5, 1U, 1120U, reused_alias, 75U, 0U,
                       false, 1U, TRANSPORT_DGRAM_STANDARD, false, 0U);
  ms_advance_ms(rig5, 5U);
  rig5->bottlenecks[0].loss_per_mille = 0U;
  for (uint16_t p = 1U; p <= 4U; p++) {
    ms_queue_synth_burst(rig5, sc5, 0U, lim5, 1U, 1120U, reused_alias, 75U, p,
                         false, 1U, TRANSPORT_DGRAM_STANDARD, false, 0U);
    ms_advance_ms(rig5, 5U);
  }
  ms_advance_ms(rig5, 400U);
  rig5->bottlenecks[0].rate_bps = UINT64_C(360000);
  for (uint16_t fill = 0; fill < 256U; fill++) {
    ms_queue_synth_burst(rig5, sc5, 0U, lim5, 1U, 1120U, reused_alias, 76U,
                         fill, false, 1U, TRANSPORT_DGRAM_STANDARD, false, 0U);
    ms_advance_ms(rig5, 1U);
    quicly_path_stats_t cst;
    assert(quicly_get_path_stats(sc5->quic, 0U, &cst) == 0);
    if (cst.bytes_in_flight + 1180U > cst.cwnd ||
        quicly_get_num_datagram_frames_path(sc5->quic, 0U) > 0U)
      break;
  }
  quicly_discard_datagram_frames(sc5->quic, 0U);
  rig5->wire_log_count = 0;
  ms_queue_synth_burst(rig5, sc5, 0U, lim5, 1U, 1120U, reused_alias, 77U, 999U,
                       true, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false, 0U);
  for (uint16_t step = 0; step < 11U; step++) {
    ms_queue_synth_burst(rig5, sc5, 0U, lim5, 1U, 1120U, reused_alias, 77U,
                         step, false, 2U, TRANSPORT_DGRAM_KEYFRAME_AUDIO, false,
                         900000U);
    size_t prev_emitted = rig5->wire_log_count;
    for (unsigned ms = 0; ms < 350U && rig5->wire_log_count == prev_emitted;
         ms++)
      ms_advance_ms(rig5, 1U);
  }
  ms_advance_ms(rig5, 500U);
  int kf_iso_pos = ms_wire_pos_for_object(rig5, 77U, 999U);
  assert(kf_iso_pos == 8);

  /* Hold four writes in a packet. Its next turn belongs to the oldest
   * delta; abandoning the packet must refund all four priority turns. */
  quicly_discard_datagram_frames(sc5->quic, 0);
  ms_queue_synth_burst(rig5, sc5, 0, lim5, 2, 200, reused_alias, 78, 0, false,
                       0, TRANSPORT_DGRAM_DISPOSABLE_DELTA, true, 0);
  ms_queue_synth_burst(rig5, sc5, 0, lim5, 62, 200, reused_alias, 79, 0, false,
                       2, TRANSPORT_DGRAM_URGENT_REPAIR, false, 0);
  quicly_datagram_scheduler_t *sched = rig5->scheduler;
  quicly_datagram_packetized_t records[4] = {0};
  uint8_t encoded[200];
  for (size_t i = 0; i < 4; ++i) {
    size_t len;
    int isolate;
    assert(sched->peek(sched, sc5->quic, 0, sizeof(encoded), &len,
                       &records[i].token, &isolate));
    assert(len == sizeof(encoded));
    assert(!sched->write(sched, sc5->quic, 0, records[i].token, encoded, len));
    qlinq_wire_fec_header_t hdr;
    assert(qlinq_wire_decode_fec_header(encoded, len, &hdr) == QLINQ_WIRE_OK);
    assert(hdr.group_id == 79 && hdr.object_id == i);
  }
  assert(transport_conn_queued_ahead_for_class(
             sc5, 0, TRANSPORT_DGRAM_URGENT_REPAIR) == 63);
  size_t slots = 0;
  assert(transport_datagram_payload_limit_for_class(
             sc5, 0, TRANSPORT_DGRAM_URGENT_REPAIR, &slots) &&
         slots == 1);
  assert(ms_push_synth_one(rig5, sc5, 0, lim5, 200, reused_alias, 79, 62, false,
                           2, TRANSPORT_DGRAM_URGENT_REPAIR, false, 0));
  assert(!ms_push_synth_one(rig5, sc5, 0, lim5, 200, reused_alias, 79, 63,
                            false, 2, TRANSPORT_DGRAM_URGENT_REPAIR, false, 0));
  assert(sc5->dgram_stage_count == 64);
  size_t len;
  uint64_t token;
  int isolate;
  assert(sched->peek(sched, sc5->quic, 0, sizeof(encoded), &len, &token,
                     &isolate));
  assert(token == sc5->dgram_stage[sc5->dgram_stage_head].token);
  sched->abandon(sched, sc5->quic, 0, records, 4);
  assert(sc5->dgram_stage_imp_streak[0] == 0);
  assert(sched->peek(sched, sc5->quic, 0, sizeof(encoded), &len, &token,
                     &isolate));
  assert(token == records[0].token);
  rig5->wire_log_count = 0;
  ms_advance_ms(rig5, 2500);
  assert(ms_wire_pos_for_object(rig5, 78, 0) == 4);
  assert(ms_wire_pos_for_object(rig5, 78, 1) == -1);
  ms_destroy_rig(rig5);
}

static void test_subblock_regressions(void) {
  /* 5j & 5n: 2-path asymmetric subblock sizing and multi-row open pinning */
  const char *c6_ips[2] = {"127.98.1.2", "127.98.2.2"};
  ms_rig_t *rig6 = ms_create_rig(20513, "127.98.0.1", c6_ips, 2U, 0U, 128U, 0U);
  rig6->path_to_bottleneck[0] = 0U;
  rig6->path_to_bottleneck[1] = 1U;
  ms_set_link(rig6, 0U, 8U, 8U, UINT64_C(50000000));
  ms_set_link(rig6, 1U, 55U, 8U, UINT64_C(50000000));
  transport_conn_t *sc6 = rig6->ep[0].conn;
  ms_warm_multipath_probes(rig6, 2U, 6U, 70U);

  qlinq_repair_policy_t def_pol = {
      .present = QLINQ_REPAIR_MAX_AGE | QLINQ_REPAIR_MIN_INITIAL |
                 QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA,
      .max_object_age_ms = 40,
      .min_initial_parity_symbols = 4,
      .max_initial_extra_percent = 25,
      .max_extra_percent = 25};
  moq_track_id_t def_dl_trk =
      ms_sub_track(rig6, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-def-dl", &def_pol, NULL);
  for (uint32_t w = 0; w < 4U; w++) {
    (void)ms_publish_rec(rig6, def_dl_trk, 0U, 1U, w, 30000U, true, 1U, 0U);
    ms_advance_ms(rig6, 35U);
  }
  rig6->wire_log_count = 0;
  const size_t big_size = 84000U;
  uint8_t *big_buf = malloc(big_size);
  assert(big_buf);
  memset(big_buf, 0x42, big_size);
  moq_object_t big_def_obj = {.track_id = def_dl_trk,
                              .group_id = 2U,
                              .object_id = 0U,
                              .data = big_buf,
                              .size = big_size,
                              .is_keyframe = true,
                              .priority = 2U};
  assert(ms_publish_retry(rig6, &big_def_obj, 1U, 6U) == QLINQ_SEND_SENT);
  ms_advance_ms(rig6, 40U);
  size_t def_par = ms_count_group_parity(rig6, 2U);
  assert(def_par >= 8U);

  qlinq_repair_policy_t unl_pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                              QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                              QLINQ_REPAIR_MAX_EXTRA,
                                   .proactive_confidence = 95,
                                   .max_initial_extra_percent = 20,
                                   .max_extra_percent = 20};
  moq_track_id_t unl_sb_trk =
      ms_sub_track(rig6, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-unl-sb", &unl_pol, NULL);
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 0U, 4000U,
                                          10.0, 0.05));
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 1U, 4000U,
                                          10.0, 0.05));
  rig6->wire_log_count = 0;
  const size_t huge_size = 144000U;
  uint8_t *huge_buf = malloc(huge_size);
  assert(huge_buf);
  memset(huge_buf, 0x37, huge_size);
  moq_object_t huge_unl_obj = {.track_id = unl_sb_trk,
                               .group_id = 3U,
                               .object_id = 0U,
                               .data = huge_buf,
                               .size = huge_size,
                               .is_keyframe = true,
                               .priority = 2U,
                               .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(ms_publish_retry(rig6, &huge_unl_obj, 10U, 20U) == QLINQ_SEND_SENT);
  free(huge_buf);
  ms_advance_ms(rig6, 60U);
  size_t unl_par = ms_count_group_parity(rig6, 3U);
  assert(unl_par >= 8U);

  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 0U, 4000U,
                                          8.0, 0.05));
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 1U, 300U,
                                          33.0, 0.05));
  rig6->wire_log_count = 0;
  moq_object_t asym_stall_obj = {.track_id = unl_sb_trk,
                                 .group_id = 4U,
                                 .object_id = 0U,
                                 .data = big_buf,
                                 .size = big_size,
                                 .is_keyframe = true,
                                 .priority = 2U,
                                 .deadline_mode = QLINQ_DEADLINE_FINITE,
                                 .deadline_budget_us = 40000U};
  assert(ms_publish_retry(rig6, &asym_stall_obj, 6U, 5U) == QLINQ_SEND_SENT);
  free(big_buf);
  ms_advance_ms(rig6, 45U);
  size_t asym_par = ms_count_group_parity(rig6, 4U);
  assert(asym_par >= 6U);

  /* 5n. multi-row open block (K=3) pins to faster completion path 1 */
  moq_track_id_t mr_open_trk =
      ms_sub_track(rig6, MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-mrow-open", NULL, NULL);
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 0U, 167U,
                                          7.0, 0.0));
  assert(transport_mock_native_path_state(rig6->ep[0].transport, sc6, 1U, 1000U,
                                          12.0, 0.0));
  memset(rig6->path_fec_syms, 0, sizeof(rig6->path_fec_syms));
  assert(ms_publish_rec(rig6, mr_open_trk, 0U, 9U, 0U, 3000U, false, 1U,
                        60000U) == QLINQ_SEND_BUFFERED);
  ms_advance_ms(rig6, 2U);
  assert(rig6->path_fec_syms[0] == 0U && rig6->path_fec_syms[1] == 3U);
  ms_destroy_rig(rig6);
}

static void test_failover_regressions(void) {
  /* 5m, 5o, 5p: failover readiness/publication path-cost parity, blocked
   * standby socket probe rotation, and consecutive standby promotion wins */
  const char *c7_ips[3] = {"127.94.1.2", "127.94.2.2", "127.94.3.2"};
  ms_rig_t *rig7 = ms_create_rig(20514, "127.94.0.1", c7_ips, 3U, 1U, 64U, 0U);
  const uint64_t r7_owds[3] = {10U, 14U, 18U};
  for (size_t i = 0; i < 3U; i++) {
    rig7->path_to_bottleneck[i] = i;
    ms_set_link(rig7, i, r7_owds[i], 8U, UINT64_C(25000000));
  }
  transport_t *tx7 = rig7->ep[0].transport;
  transport_conn_t *sc7 = rig7->ep[0].conn;
  ms_warm_multipath_probes(rig7, 3U, 6U, 70U);
  uint8_t fo_alias = 0;
  moq_track_id_t fo_trk =
      ms_sub_track(rig7, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-r-failover", NULL, &fo_alias);

  /* 5o. blocked standby1 socket rotates probes to healthy standby2 */
  transport_t *ctx7 = rig7->ep[1].transport;
  transport_conn_t *cc7 = rig7->ep[1].conn;
  assert(ctx7->socket_count == 3U);
  transport_sched_refresh_paths(ctx7, cc7, transport_now_ms(ctx7), false);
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
  ms_advance_ms(rig7, 500U);
  ctx7->sockets[stby1_sock].egress.capacity = saved_egress_cap;
  assert(quicly_get_path_stats(cc7->quic, 2U, &p2_post) == 0);
  assert(p2_post.acked > p2_pre.acked);

  /* 5p. standby promotion requires two consecutive periodic wins */
  assert(transport_mock_native_path_state(tx7, sc7, 0U, 1000U, 20.0, 0.0));
  assert(transport_mock_native_path_state(tx7, sc7, 1U, 1000U, 12.0, 0.0));
  assert(transport_mock_native_path_state(tx7, sc7, 2U, 1000U, 25.0, 0.0));
  transport_sched_refresh_paths(tx7, sc7, transport_now_ms(tx7), true);
  assert(transport_path_mask_test(&sc7->active_path_mask, 0U));
  assert(sc7->sched_paths[1].hysteresis_win_streak == 1U);

  assert(transport_mock_native_path_state(tx7, sc7, 1U, 1000U, 22.0, 0.0));
  assert(transport_mock_native_path_state(tx7, sc7, 2U, 1000U, 18.0, 0.0));
  transport_sched_refresh_paths(tx7, sc7, transport_now_ms(tx7) + 200U, true);
  assert(sc7->sched_paths[1].hysteresis_win_streak == 0U);

  assert(transport_mock_native_path_state(tx7, sc7, 1U, 1000U, 12.0, 0.0));
  transport_sched_refresh_paths(tx7, sc7, transport_now_ms(tx7) + 400U, true);
  assert(transport_path_mask_test(&sc7->active_path_mask, 0U));
  assert(!transport_path_mask_test(&sc7->active_path_mask, 1U));
  assert(sc7->sched_paths[1].hysteresis_win_streak == 1U);

  transport_sched_refresh_paths(tx7, sc7, transport_now_ms(tx7) + 600U, true);
  assert(transport_path_mask_test(&sc7->active_path_mask, 1U));

  /* 5m. failover readiness vs publication alignment */
  assert(transport_mock_native_path_state(tx7, sc7, 0U, 500U, 7.0, 0.60));
  assert(transport_mock_native_path_state(tx7, sc7, 2U, 1500U, 9.0, 0.0));
  size_t lim7_2 = quicly_get_datagram_payload_limit(sc7->quic, 2U);
  rig7->bottlenecks[1].blackhole_fwd = true;
  rig7->bottlenecks[1].blackhole_rev = true;
  (void)quicly_request_path_probe(sc7->quic, 1U);
  for (int step = 0; step < 50; step++) {
    ms_advance_ms(rig7, 40U);
    if (ms_path_is_suspect(sc7, 1U))
      break;
  }
  assert(ms_path_is_suspect(sc7, 1U));
  sc7->active_path_mask = (transport_path_mask_t){0};
  transport_path_mask_set(&sc7->active_path_mask, 1U);
  sc7->standby_path_mask = (transport_path_mask_t){0};
  transport_path_mask_set(&sc7->standby_path_mask, 0U);
  transport_path_mask_set(&sc7->standby_path_mask, 2U);
  sc7->active_set_initialized = true;
  while (quicly_get_num_datagram_frames_path(sc7->quic, 2U) < 56U) {
    ms_queue_synth_burst(rig7, sc7, 2U, lim7_2, 1U, 200U, fo_alias, 92U, 0U,
                         false, 1U, TRANSPORT_DGRAM_STANDARD, false, 0U);
  }
  assert(!transport_is_track_ready(tx7, &fo_trk));
  quicly_discard_datagram_frames(sc7->quic, 2U);
  assert(transport_is_track_ready(tx7, &fo_trk));
  assert(ms_publish_rec(rig7, fo_trk, 0U, 93U, 0U, 1200U, false, 1U, 60000U) ==
         QLINQ_SEND_SENT);
  assert(transport_path_mask_test(&sc7->active_path_mask, 2U) &&
         !transport_path_mask_test(&sc7->active_path_mask, 0U));
  ms_destroy_rig(rig7);
}

/* asymmetric multipath striping widens gap NACK delay by active RX skew */
static void test_asymmetric_multipath_gap_nack_timing(void) {
  const char *c_ips[2] = {"127.97.1.2", "127.97.2.2"};
  ms_rig_t *rig = ms_create_rig(20590, "127.97.0.1", c_ips, 2U, 0U, 12U, 0U);
  /* 6 ms vs 20 ms OWD -> 14 ms one-way arrival skew */
  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(8000000));
  ms_set_link(rig, 1U, 20U, 20U, UINT64_C(16000000));

  qlinq_repair_policy_t pol;
  qlinq_repair_policy_init(&pol);
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE;
  pol.proactive_confidence = 0.0;
  pol.reactive_repair = true;
  uint8_t vid_alias = 0, aud_alias = 0;
  moq_track_id_t vid_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS,
                   "ms-asym-gap", &pol, &vid_alias);
  moq_track_id_t aud_trk =
      ms_sub_track(rig, MOQ_TRACK_AUDIO, MOQ_TRACK_FLAG_FEC_RATELESS,
                   "ms-asym-aud-pin", &pol, &aud_alias);

  ms_warm_multipath_probes(rig, 2U, 8U, 100U);
  transport_conn_t *rx_conn = rig->ep[1].conn;
  assert(rx_conn != NULL);

  /* before FEC traffic arrives on both paths, gap delay stays in 1..4 ms */
  int64_t cold_delay = transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  assert(cold_delay >= 1 && cold_delay <= 4);

  /* warm one striped video block and one fast-path pinned audio block */
  assert(ms_publish_rec(rig, vid_trk, 0U, 1U, 0U, 28000U, true, 1U, 200000U) ==
         QLINQ_SEND_SENT);
  assert(ms_publish_rec(rig, aud_trk, 1U, 1U, 0U, 900U, false, 0U, 40000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 140U);
  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);

  /* striped video sees 14 ms skew; pinned audio stays in 1..4 ms */
  int64_t skew_delay = transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  int64_t aud_delay = transport_recovery_fast_gap_delay_ms(rx_conn, aud_alias);
  assert(skew_delay >= 14 && skew_delay <= 40);
  assert(aud_delay >= 1 && aud_delay <= 4);

  /* incoming FEC on a locally standby receiver path still counts for RX skew */
  transport_path_mask_t saved_standby = rx_conn->standby_path_mask;
  transport_path_mask_set(&rx_conn->standby_path_mask, 1U);
  int64_t standby_delay =
      transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  assert(standby_delay >= 14 && standby_delay <= 40);
  rx_conn->standby_path_mask = saved_standby;

  /* 8 lossless asymmetric striped blocks must complete with zero premature
   * NACKs */
  transport_stats_t rx0, rx1, tx0, tx1;
  assert(transport_get_stats(rig->ep[1].transport, &rx0));
  assert(transport_get_stats(rig->ep[0].transport, &tx0));
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  memset(rig->rx_tracks, 0, sizeof(rig->rx_tracks));
  for (uint32_t f = 0; f < 8U; f++) {
    assert(ms_publish_rec(rig, vid_trk, 0U, 2U, f, 28000U, f == 0U, 1U,
                          200000U) == QLINQ_SEND_SENT);
    ms_advance_ms(rig, 70U);
  }
  ms_advance_ms(rig, 140U);
  assert(transport_get_stats(rig->ep[1].transport, &rx1));
  assert(transport_get_stats(rig->ep[0].transport, &tx1));
  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);
  assert(tx1.ep.multipath_striped_blocks > tx0.ep.multipath_striped_blocks);
  assert(rig->rx_tracks[0].on_time == 8U);
  assert(rx1.ep.repair_requests_sent == rx0.ep.repair_requests_sent);

  /* forward-only asymmetry (6/6 ms vs 30/6 ms -> 24 ms forward skew, while
   * RTT/2 diff is only 12 ms) uses receive timestamps to capture full 24 ms */
  transport_conn_t *tx_conn = rig->ep[0].conn;
  size_t lim0 = transport_datagram_payload_limit_for_class(
      tx_conn, 0U, TRANSPORT_DGRAM_STANDARD, NULL);
  size_t lim1 = transport_datagram_payload_limit_for_class(
      tx_conn, 1U, TRANSPORT_DGRAM_STANDARD, NULL);
  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(40000000));
  ms_set_link(rig, 1U, 30U, 6U, UINT64_C(40000000));
  ms_warm_multipath_probes(rig, 2U, 4U, 80U);
  /* reset OWD min-filters so 30/6 and 6/30 measurements reflect the new link
   * propagation delays cleanly */
  memset(&rx_conn->rx_telemetry[0].owd_filter, 0,
         sizeof(rx_conn->rx_telemetry[0].owd_filter));
  memset(&rx_conn->rx_telemetry[1].owd_filter, 0,
         sizeof(rx_conn->rx_telemetry[1].owd_filter));
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  uint8_t raw_fec[300];
  memset(raw_fec, 0x42, sizeof(raw_fec));
  uint16_t pay_len = (uint16_t)(sizeof(raw_fec) - QLINQ_WIRE_FEC_HEADER_SIZE);
  for (size_t p = 0; p < 2U; p++) {
    qlinq_wire_fec_header_t h = {.alias = vid_alias,
                                 .flags = 0U,
                                 .group_id = 3U,
                                 .object_id = p,
                                 .symbol_index = 0U,
                                 .total_symbols = 1U,
                                 .data_symbols = 1U,
                                 .symbol_size = pay_len,
                                 .original_size = pay_len,
                                 .wire_payload_size = 0U,
                                 .priority = 1U,
                                 .send_time_ns = rig->net.now_ns,
                                 .origin_time_ns = rig->net.now_ns,
                                 .remaining_budget_us = 250000U};
    assert(qlinq_wire_encode_fec_header(raw_fec, sizeof(raw_fec), &h) ==
           QLINQ_WIRE_OK);
    assert(transport_queue_datagram_on_quic_path_deadline(
        tx_conn, p, p == 0U ? lim0 : lim1,
        ptls_iovec_init(raw_fec, sizeof(raw_fec)), 0,
        QLINQ_SCHEDULER_REASON_INITIAL, NULL,
        (transport_deadline_meta_t){
            .origin_time_ns = rig->net.now_ns,
            .expires_at_ns = rig->net.now_ns + 250000U * MEDIA_US,
            .has_finite_record = true,
            .importance_class = TRANSPORT_DGRAM_STANDARD}));
  }
  ms_advance_ms(rig, 100U);
  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);
  assert(rx_conn->malformed_datagrams == 0U);
  int64_t fwd_asym_delay =
      transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  assert(fwd_asym_delay >= 24 && fwd_asym_delay <= 32);

  /* reverse-only asymmetry (6/6 ms vs 6/30 ms -> 0 ms forward skew, while
   * RTT/2 diff is 12 ms) must not falsely inflate forward gap delay */
  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(40000000));
  ms_set_link(rig, 1U, 6U, 30U, UINT64_C(40000000));
  ms_warm_multipath_probes(rig, 2U, 4U, 80U);
  memset(&rx_conn->rx_telemetry[0].owd_filter, 0,
         sizeof(rx_conn->rx_telemetry[0].owd_filter));
  memset(&rx_conn->rx_telemetry[1].owd_filter, 0,
         sizeof(rx_conn->rx_telemetry[1].owd_filter));
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  for (size_t p = 0; p < 2U; p++) {
    qlinq_wire_fec_header_t h = {.alias = vid_alias,
                                 .flags = 0U,
                                 .group_id = 4U,
                                 .object_id = p,
                                 .symbol_index = 0U,
                                 .total_symbols = 1U,
                                 .data_symbols = 1U,
                                 .symbol_size = pay_len,
                                 .original_size = pay_len,
                                 .wire_payload_size = 0U,
                                 .priority = 1U,
                                 .send_time_ns = rig->net.now_ns,
                                 .origin_time_ns = rig->net.now_ns,
                                 .remaining_budget_us = 250000U};
    assert(qlinq_wire_encode_fec_header(raw_fec, sizeof(raw_fec), &h) ==
           QLINQ_WIRE_OK);
    assert(transport_queue_datagram_on_quic_path_deadline(
        tx_conn, p, p == 0U ? lim0 : lim1,
        ptls_iovec_init(raw_fec, sizeof(raw_fec)), 0,
        QLINQ_SCHEDULER_REASON_INITIAL, NULL,
        (transport_deadline_meta_t){
            .origin_time_ns = rig->net.now_ns,
            .expires_at_ns = rig->net.now_ns + 250000U * MEDIA_US,
            .has_finite_record = true,
            .importance_class = TRANSPORT_DGRAM_STANDARD}));
  }
  ms_advance_ms(rig, 100U);
  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);
  assert(rx_conn->malformed_datagrams == 0U);
  int64_t rev_asym_delay =
      transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  assert(rev_asym_delay >= 1 && rev_asym_delay <= 5);

  /* shared latency increase (+25 ms on BOTH paths while retaining 6 ms
   * baselines) must not be misattributed as cross-path skew */
  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(40000000));
  ms_set_link(rig, 1U, 6U, 6U, UINT64_C(40000000));
  ms_warm_multipath_probes(rig, 2U, 2U, 60U);
  memset(&rx_conn->rx_telemetry[0].owd_filter, 0,
         sizeof(rx_conn->rx_telemetry[0].owd_filter));
  memset(&rx_conn->rx_telemetry[1].owd_filter, 0,
         sizeof(rx_conn->rx_telemetry[1].owd_filter));
  for (size_t p = 0; p < 2U; p++) {
    qlinq_wire_fec_header_t h = {.alias = vid_alias,
                                 .flags = 0U,
                                 .group_id = 5U,
                                 .object_id = p,
                                 .symbol_index = 0U,
                                 .total_symbols = 1U,
                                 .data_symbols = 1U,
                                 .symbol_size = pay_len,
                                 .original_size = pay_len,
                                 .wire_payload_size = 0U,
                                 .priority = 1U,
                                 .send_time_ns = rig->net.now_ns,
                                 .origin_time_ns = rig->net.now_ns,
                                 .remaining_budget_us = 250000U};
    assert(qlinq_wire_encode_fec_header(raw_fec, sizeof(raw_fec), &h) ==
           QLINQ_WIRE_OK);
    assert(transport_queue_datagram_on_quic_path_deadline(
        tx_conn, p, p == 0U ? lim0 : lim1,
        ptls_iovec_init(raw_fec, sizeof(raw_fec)), 0,
        QLINQ_SCHEDULER_REASON_INITIAL, NULL,
        (transport_deadline_meta_t){
            .origin_time_ns = rig->net.now_ns,
            .expires_at_ns = rig->net.now_ns + 250000U * MEDIA_US,
            .has_finite_record = true,
            .importance_class = TRANSPORT_DGRAM_STANDARD}));
  }
  ms_advance_ms(rig, 60U);
  /* now raise BOTH paths by +25 ms without resetting owd_filter baselines */
  ms_set_link(rig, 0U, 31U, 6U, UINT64_C(40000000));
  ms_set_link(rig, 1U, 31U, 6U, UINT64_C(40000000));
  memset(rig->path_fec_syms, 0, sizeof(rig->path_fec_syms));
  for (size_t p = 0; p < 2U; p++) {
    qlinq_wire_fec_header_t h = {.alias = vid_alias,
                                 .flags = 0U,
                                 .group_id = 6U,
                                 .object_id = p,
                                 .symbol_index = 0U,
                                 .total_symbols = 1U,
                                 .data_symbols = 1U,
                                 .symbol_size = pay_len,
                                 .original_size = pay_len,
                                 .wire_payload_size = 0U,
                                 .priority = 1U,
                                 .send_time_ns = rig->net.now_ns,
                                 .origin_time_ns = rig->net.now_ns,
                                 .remaining_budget_us = 250000U};
    assert(qlinq_wire_encode_fec_header(raw_fec, sizeof(raw_fec), &h) ==
           QLINQ_WIRE_OK);
    assert(transport_queue_datagram_on_quic_path_deadline(
        tx_conn, p, p == 0U ? lim0 : lim1,
        ptls_iovec_init(raw_fec, sizeof(raw_fec)), 0,
        QLINQ_SCHEDULER_REASON_INITIAL, NULL,
        (transport_deadline_meta_t){
            .origin_time_ns = rig->net.now_ns,
            .expires_at_ns = rig->net.now_ns + 250000U * MEDIA_US,
            .has_finite_record = true,
            .importance_class = TRANSPORT_DGRAM_STANDARD}));
  }
  ms_advance_ms(rig, 80U);
  assert(rig->path_fec_syms[0] > 0U && rig->path_fec_syms[1] > 0U);
  int64_t shared_inc_delay =
      transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  assert(shared_inc_delay >= 1 && shared_inc_delay <= 5);

  /* once slow path stops carrying FEC traffic, gap delay decays back to 1..4 ms
   */
  ms_advance_ms(rig, 600U);
  int64_t decayed_delay =
      transport_recovery_fast_gap_delay_ms(rx_conn, vid_alias);
  assert(decayed_delay >= 1 && decayed_delay <= 4);

  ms_destroy_rig(rig);
}

/* multipath ECN attribution avoids blaming clean sibling paths, and congestion
 * clamping weights emitted parity rows rather than scheduler x - m */
static void test_multipath_ecn_and_parity_row_congestion(void) {
  const char *c_ips[2] = {"127.97.11.2", "127.97.12.2"};
  ms_rig_t *rig = ms_create_rig(20591, "127.97.10.1", c_ips, 2U, 0U, 12U, 0U);
  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(8000000));
  ms_set_link(rig, 1U, 6U, 6U, UINT64_C(8000000));

  qlinq_repair_policy_t pol;
  qlinq_repair_policy_init(&pol);
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA;
  pol.proactive_confidence = 95.0;
  pol.reactive_repair = false;
  pol.max_initial_extra_percent = 50U;
  pol.max_extra_percent = 50U;
  uint8_t vid_alias = 0;
  moq_track_id_t vid_trk =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "ms-ecn-parity", &pol, &vid_alias);

  ms_warm_multipath_probes(rig, 2U, 6U, 80U);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *sconn = rig->ep[0].conn;
  assert(sconn != NULL);

  /* ensure both native paths have initialized, non-overridden measurements */
  transport_conn_path_t *slot0 = transport_conn_slot_for_native(sconn, 0, 0);
  transport_conn_path_t *slot1 = transport_conn_slot_for_native(sconn, 0, 1);
  assert(slot0 && slot1 && !slot0->state_overridden &&
         !slot1->state_overridden);
  assert(slot0->measurement.initialized && slot1->measurement.initialized);

  /* part 1: ECN-CE attribution scopes to the single path with ACK progress */
  uint64_t now_ms = (uint64_t)transport_now_ms(tx);
  slot0->measurement.ecn_cong_level = 0.0;
  slot0->measurement.ecn_alpha = 0.0;
  slot0->measurement.delay_cong_level = 0.0;
  slot1->measurement.ecn_cong_level = 0.0;
  slot1->measurement.ecn_alpha = 0.0;
  slot1->measurement.delay_cong_level = 0.0;

  /* probe only path 1 so only path 1 advances stats.acked */
  quicly_path_stats_t p0_before, p1_before, p0_after, p1_after;
  assert(quicly_get_path_stats(sconn->quic, 0U, &p0_before) == 0);
  assert(quicly_get_path_stats(sconn->quic, 1U, &p1_before) == 0);
  assert(quicly_request_path_probe(sconn->quic, 1U) == 0);
  ms_advance_ms(rig, 40U);
  assert(quicly_get_path_stats(sconn->quic, 0U, &p0_after) == 0);
  assert(quicly_get_path_stats(sconn->quic, 1U, &p1_after) == 0);
  assert(p0_after.acked == p0_before.acked && p1_after.acked > p1_before.acked);

  /* present the ECN-CE delta across the interval where only path 1 acked */
  now_ms = (uint64_t)transport_now_ms(tx);
  sconn->ecn_baseline_init = true;
  sconn->last_ecn_total = 100U;
  sconn->last_ecn_ce = 0U;
  sconn->ecn_prev_acked[0] = p0_before.acked;
  sconn->ecn_prev_acked[1] = p1_before.acked;
  sconn->ecn_prev_live[0] = true;
  sconn->ecn_prev_live[1] = true;
  transport_conn_observe_ecn_sample(tx, sconn, 120U, 16U, now_ms);
  assert(transport_path_congestion_level(&slot1->measurement) > 0.0);
  assert(transport_path_congestion_level(&slot0->measurement) == 0.0);

  /* ambiguous multipath CE when both paths advance ACKs must not poison p0 */
  assert(quicly_get_path_stats(sconn->quic, 0U, &p0_before) == 0);
  assert(quicly_get_path_stats(sconn->quic, 1U, &p1_before) == 0);
  assert(quicly_request_path_probe(sconn->quic, 0U) == 0);
  assert(quicly_request_path_probe(sconn->quic, 1U) == 0);
  ms_advance_ms(rig, 40U);
  assert(quicly_get_path_stats(sconn->quic, 0U, &p0_after) == 0);
  assert(quicly_get_path_stats(sconn->quic, 1U, &p1_after) == 0);
  assert(p0_after.acked > p0_before.acked && p1_after.acked > p1_before.acked);
  now_ms = (uint64_t)transport_now_ms(tx);
  sconn->ecn_baseline_init = true;
  sconn->last_ecn_total = 120U;
  sconn->last_ecn_ce = 16U;
  sconn->ecn_prev_acked[0] = p0_before.acked;
  sconn->ecn_prev_acked[1] = p1_before.acked;
  sconn->ecn_prev_live[0] = true;
  sconn->ecn_prev_live[1] = true;
  transport_conn_observe_ecn_sample(tx, sconn, 140U, 32U, now_ms);
  assert(transport_path_congestion_level(&slot0->measurement) == 0.0);

  /* once ECN feedback stops, path 1's ECN clamp expires back to 0 */
  transport_conn_observe_ecn_sample(tx, sconn, 140U, 32U, now_ms + 3000U);
  assert(transport_path_congestion_level(&slot1->measurement) == 0.0);

  /* part 2: emitted parity rows [data_symbols, total) govern congestion clamp
   * (including under credit->account). Make both paths report 10% recent loss
   * and publish a large striped video frame whose tail parity rows land on p1.
   */
  slot0->measurement.loss_sampled = true;
  slot0->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot1->measurement.loss_sampled = true;
  slot1->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot0->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot1->state.p_ewma = FP_FROM_FLOAT(0.10f);

  /* case 2a: path 0 congested (carries sources), path 1 clean (carries parity)
   * -> proactive parity MUST still be emitted on clean path 1 */
  slot0->measurement.delay_cong_level = 0.80;
  slot1->measurement.delay_cong_level = 0.0;
  rig->wire_log_count = 0;
  assert(ms_publish_rec(rig, vid_trk, 0U, 10U, 0U, 24000U, true, 1U, 250000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 80U);
  size_t par_p0_cong_p0 = 0, par_p0_cong_p1 = 0;
  for (size_t i = 0; i < rig->wire_log_count; i++) {
    if (rig->wire_log[i].group_id == 10U && rig->wire_log[i].is_parity) {
      if (rig->wire_log[i].path == 0U)
        par_p0_cong_p0++;
      else if (rig->wire_log[i].path == 1U)
        par_p0_cong_p1++;
    }
  }
  assert(par_p0_cong_p1 > 0U && par_p0_cong_p0 == 0U);

  /* case 2b: path 0 clean (carries sources), path 1 congested (carries parity)
   * -> proactive parity MUST be clamped to 0 */
  slot0->measurement.loss_sampled = true;
  slot0->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot1->measurement.loss_sampled = true;
  slot1->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot0->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot1->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot0->measurement.delay_cong_level = 0.0;
  slot1->measurement.delay_cong_level = 0.80;
  rig->wire_log_count = 0;
  assert(ms_publish_rec(rig, vid_trk, 0U, 11U, 0U, 24000U, true, 1U, 250000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 80U);
  assert(ms_count_group_parity(rig, 11U) == 0U);

  /* case 2c: same check with !credit->account (max_initial_extra_percent = 100)
   */
  pol.max_initial_extra_percent = 100U;
  pol.max_extra_percent = 100U;
  assert(transport_set_track_repair_policy(tx, &vid_trk, &pol));
  slot0->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot1->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot0->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot1->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot0->measurement.delay_cong_level = 0.80;
  slot1->measurement.delay_cong_level = 0.0;
  rig->wire_log_count = 0;
  assert(ms_publish_rec(rig, vid_trk, 0U, 12U, 0U, 24000U, true, 1U, 250000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 80U);
  assert(ms_count_group_parity(rig, 12U) > 0U);

  slot0->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot1->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot0->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot1->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot0->measurement.delay_cong_level = 0.0;
  slot1->measurement.delay_cong_level = 0.80;
  rig->wire_log_count = 0;
  assert(ms_publish_rec(rig, vid_trk, 0U, 13U, 0U, 24000U, true, 1U, 250000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 80U);
  assert(ms_count_group_parity(rig, 13U) == 0U);

  /* part 3: Gate 2 uses forward-timestamp gap delay so under the same 40 ms
   * budget and 12 ms vs 36 ms RTTs, forward-only asymmetry (6/6 vs 30/6 ms ->
   * 24 ms forward skew) preserves proactive parity while reverse-only asymmetry
   * (6/6 vs 6/30 ms -> 0 ms forward skew) suppresses it */
  pol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA;
  pol.proactive_confidence = 95.0;
  pol.reactive_repair = true;
  pol.max_initial_extra_percent = 100U;
  pol.max_extra_percent = 100U;
  assert(transport_set_track_repair_policy(tx, &vid_trk, &pol));
  slot0->measurement.delay_cong_level = 0.0;
  slot1->measurement.delay_cong_level = 0.0;
  slot0->measurement.ecn_cong_level = 0.0;
  slot1->measurement.ecn_cong_level = 0.0;

  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(40000000));
  ms_set_link(rig, 1U, 30U, 6U, UINT64_C(40000000));
  ms_warm_multipath_probes(rig, 2U, 4U, 80U);
  slot0->owd_initialized = true;
  slot0->telemetry_path = 0U;
  slot0->min_owd_ns = 6 * MEDIA_MS;
  slot0->latest_owd_delta_ns = 6 * MEDIA_MS;
  slot0->latest_owd_fp = 0;
  slot0->owd_at_ns = rig->net.now_ns;
  slot0->last_telemetry_s_ns = rig->net.now_ns;
  slot1->owd_initialized = true;
  slot1->telemetry_path = 1U;
  slot1->min_owd_ns = 30 * MEDIA_MS;
  slot1->latest_owd_delta_ns = 30 * MEDIA_MS;
  slot1->latest_owd_fp = 0;
  slot1->owd_at_ns = rig->net.now_ns;
  slot1->last_telemetry_s_ns = rig->net.now_ns;
  slot0->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot1->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot0->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot1->state.p_ewma = FP_FROM_FLOAT(0.10f);
  rig->wire_log_count = 0;
  assert(ms_publish_rec(rig, vid_trk, 0U, 14U, 0U, 6000U, true, 1U, 40000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 80U);
  assert(ms_count_group_parity(rig, 14U) > 0U);

  ms_set_link(rig, 0U, 6U, 6U, UINT64_C(40000000));
  ms_set_link(rig, 1U, 6U, 30U, UINT64_C(40000000));
  ms_warm_multipath_probes(rig, 2U, 4U, 80U);
  slot0->owd_initialized = true;
  slot0->telemetry_path = 0U;
  slot0->min_owd_ns = 6 * MEDIA_MS;
  slot0->latest_owd_delta_ns = 6 * MEDIA_MS;
  slot0->latest_owd_fp = 0;
  slot0->owd_at_ns = rig->net.now_ns;
  slot0->last_telemetry_s_ns = rig->net.now_ns;
  slot1->owd_initialized = true;
  slot1->telemetry_path = 1U;
  slot1->min_owd_ns = 6 * MEDIA_MS;
  slot1->latest_owd_delta_ns = 6 * MEDIA_MS;
  slot1->latest_owd_fp = 0;
  slot1->owd_at_ns = rig->net.now_ns;
  slot1->last_telemetry_s_ns = rig->net.now_ns;
  slot0->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot1->measurement.recent_loss = FP_FROM_FLOAT(0.10f);
  slot0->state.p_ewma = FP_FROM_FLOAT(0.10f);
  slot1->state.p_ewma = FP_FROM_FLOAT(0.10f);
  rig->wire_log_count = 0;
  assert(ms_publish_rec(rig, vid_trk, 0U, 15U, 0U, 6000U, true, 1U, 40000U) ==
         QLINQ_SEND_SENT);
  ms_advance_ms(rig, 80U);
  assert(ms_count_group_parity(rig, 15U) == 0U);

  /* part 4: discarding ambiguous ECN deltas across path abandonment prevents
   * blaming surviving path 0, while subsequent single-path CE is attributed */
  slot0->measurement.ecn_cong_level = 0.0;
  slot0->measurement.ecn_alpha = 0.0;
  slot0->measurement.delay_cong_level = 0.0;
  assert(quicly_get_path_stats(sconn->quic, 0U, &p0_before) == 0);
  assert(quicly_get_path_stats(sconn->quic, 1U, &p1_before) == 0);
  assert(quicly_abandon_path(sconn->quic, p1_before.path_id, 0) == 0);
  now_ms = (uint64_t)transport_now_ms(tx);
  sconn->ecn_baseline_init = true;
  sconn->last_ecn_total = 200U;
  sconn->last_ecn_ce = 40U;
  sconn->ecn_prev_acked[0] = p0_before.acked;
  sconn->ecn_prev_acked[1] = p1_before.acked;
  sconn->ecn_prev_live[0] = true;
  sconn->ecn_prev_live[1] = true;
  /* abandonment transition: delta must be discarded even though only p0 is live
   */
  transport_conn_observe_ecn_sample(tx, sconn, 220U, 56U, now_ms);
  assert(transport_path_congestion_level(&slot0->measurement) == 0.0);
  /* next observation on steady single-path p0 attributes fresh CE cleanly */
  transport_conn_observe_ecn_sample(tx, sconn, 240U, 72U, now_ms + 25U);
  assert(transport_path_congestion_level(&slot0->measurement) > 0.0);

  ms_destroy_rig(rig);
}

static struct {
  unsigned clock_reads;
  uint64_t collection_delay_ns;
  uint64_t scheduler_budget_us;
} retry_clock;

static uint64_t admission_collection_clock(void *data) {
  sim_node_t *node = data;
  /* The fourth sample occurs during path collection, after admission time
   * and path budget timestamps have already been captured. */
  if (++retry_clock.clock_reads == 4)
    node->network->now_ns += retry_clock.collection_delay_ns;
  return node->network->now_ns;
}

static ms_rig_t *ms_scheduler_rig(size_t paths) {
  const char *c_ips[2] = {"127.96.1.2", "127.96.2.2"};
  ms_rig_t *rig = ms_create_rig(20502, "127.96.0.1", c_ips, paths, 0U, 64U, 0U);
  ms_set_link(rig, 0U, 7U, 7U, UINT64_C(10000000));
  if (paths > 1)
    ms_set_link(rig, 1U, 12U, 7U, UINT64_C(10000000));
  ms_warm_multipath_probes(rig, paths, 6U, 60U);
  return rig;
}

static ms_rig_t *ms_retry_rig(moq_track_id_t *track) {
  ms_rig_t *rig = ms_scheduler_rig(2);
  *track = ms_sub_track(rig, MOQ_TRACK_VIDEO, 0, "retry", NULL, NULL);
  return rig;
}

static size_t
seed_path_debt(ms_rig_t *rig, uint64_t start, uint64_t stale_by_ns,
               transport_publication_path_t paths[TRANSPORT_POLICY_PATHS]) {
  transport_t *t = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  size_t n = transport_publish_collect_paths(t, conn, 1200, 0, start, paths);
  assert(n == 2);
  for (size_t i = 0; i < n; i++) {
    transport_conn_path_t *slot =
        transport_conn_slot_for_native(conn, paths[i].physical, paths[i].quic);
    slot->budget =
        (transport_path_budget_t){.debt = FP_FROM_INT(stale_by_ns ? 50 : 64),
                                  .rate = FP_FROM_INT(1000),
                                  .at_ns = start + stale_by_ns};
  }
  return n;
}

static void test_collection_retry(uint64_t collection_delay_ns,
                                  uint64_t stale_by_ns) {
  moq_track_id_t track;
  ms_rig_t *rig = ms_retry_rig(&track);
  transport_conn_t *conn = rig->ep[0].conn;
  transport_t *t = rig->ep[0].transport;
  transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
  uint64_t start = transport_now_ns(t);
  size_t n = seed_path_debt(rig, start, stale_by_ns, paths);
  uint8_t bytes[100] = {1};
  moq_object_t obj = {.track_id = track,
                      .data = bytes,
                      .size = sizeof(bytes),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = 2000000};
  retry_clock.clock_reads = 0;
  retry_clock.collection_delay_ns = collection_delay_ns;
  t->drive_host.monotonic_ns = admission_collection_clock;
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_WOULD_BLOCK);

  /* A stale sample preserves the newer timestamp and its outstanding debt.
   * In both cases the wait starts at the budget timestamp. */
  uint64_t expected_retry_ns = UINT64_MAX;
  for (size_t i = 0; i < n; i++) {
    const transport_path_budget_t *budget =
        &transport_conn_slot_for_native(conn, paths[i].physical, paths[i].quic)
             ->budget;
    assert(budget->at_ns == start + stale_by_ns);
    size_t burst = transport_path_budget_burst(budget->rate);
    uint64_t due_ns =
        budget->at_ns + transport_path_budget_wait(budget, burst, 1);
    if (due_ns < expected_retry_ns)
      expected_retry_ns = due_ns;
  }
  assert(conn->admission_retry_at_ns == expected_retry_ns);
  assert(expected_retry_ns > start);
  bool budget_ready = expected_retry_ns <= rig->net.now_ns;
  assert(budget_ready == (collection_delay_ns != 0 && !stale_by_ns));
  assert(transport_is_track_ready(t, &track) == budget_ready);
  assert(transport_publish_ex(t, &obj) ==
         (budget_ready ? QLINQ_SEND_SENT : QLINQ_SEND_WOULD_BLOCK));
  if (stale_by_ns) {
    assert(expected_retry_ns == start + stale_by_ns + MEDIA_MS);
    rig->net.now_ns = expected_retry_ns;
    assert(transport_is_track_ready(t, &track));
    assert(transport_publish_ex(t, &obj) == QLINQ_SEND_SENT);
  }
  t->drive_host.monotonic_ns = NULL;
  ms_destroy_rig(rig);
}

static qlinq_scheduler_result_t
defer_publication(void *ctx, qlinq_endpoint_t *e,
                  const qlinq_scheduler_datagram_input_t *in,
                  qlinq_scheduler_datagram_plan_t *out) {
  (void)ctx;
  (void)e;
  retry_clock.scheduler_budget_us = in->remaining_budget_us;
  out->retry_after_ms = 1;
  return QLINQ_SCHEDULER_DEFER;
}

static void test_scheduler_collection_time(uint64_t delay_ns, bool finite,
                                           bool path_debt) {
  moq_track_id_t track;
  ms_rig_t *rig = ms_retry_rig(&track);
  transport_conn_t *conn = rig->ep[0].conn;
  transport_t *t = rig->ep[0].transport;
  if (path_debt) {
    /* Both paths suggest retries sooner than the scheduler's delay. */
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
    seed_path_debt(rig, rig->net.now_ns, 0, paths);
  }
  t->scheduler_ops =
      (qlinq_scheduler_ops_t){.version = QLINQ_SCHEDULER_OPS_VERSION,
                              .struct_size = sizeof(qlinq_scheduler_ops_t),
                              .name = "defer",
                              .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM,
                              .plan_datagram = defer_publication};
  t->has_scheduler_ops = true;
  uint8_t bytes[100] = {1};
  moq_object_t obj = {.track_id = track,
                      .data = bytes,
                      .size = sizeof(bytes),
                      .deadline_mode =
                          finite ? QLINQ_DEADLINE_FINITE : QLINQ_DEADLINE_NONE,
                      .deadline_budget_us = 50000};
  retry_clock.clock_reads = 0;
  retry_clock.collection_delay_ns = delay_ns;
  t->drive_host.monotonic_ns = admission_collection_clock;
  uint64_t start = rig->net.now_ns;
  retry_clock.scheduler_budget_us = UINT64_MAX;
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_WOULD_BLOCK);
  assert(rig->net.now_ns == start + delay_ns);
  assert(retry_clock.scheduler_budget_us ==
         (finite ? 50000 - delay_ns / 1000 : 0));
  assert(transport_subscriptions_find(&conn->send_subscriptions, &track)
             ->scheduler_defer_until_ns == rig->net.now_ns + MEDIA_MS);
  assert(!transport_is_track_ready(t, &track));
  rig->net.now_ns += MEDIA_MS;
  assert(transport_is_track_ready(t, &track));
  t->drive_host.monotonic_ns = NULL;
  ms_destroy_rig(rig);
}

typedef struct {
  ms_rig_t *rig;
  bool fallback;
  bool grouped;
  unsigned calls;
} slow_scheduler_t;

static qlinq_scheduler_result_t
slow_publication(void *ctx, qlinq_endpoint_t *endpoint,
                 const qlinq_scheduler_datagram_input_t *in,
                 qlinq_scheduler_datagram_plan_t *out) {
  (void)endpoint;
  slow_scheduler_t *scheduler = ctx;
  scheduler->calls++;
  assert(in->remaining_budget_us == (scheduler->grouped ? 40000 : 50000));
  /* Leave less than one path latency for COMMIT, and expire completely
   * before falling back to the built-in planner. */
  scheduler->rig->net.now_ns += (scheduler->fallback ? 51 : 49) * MEDIA_MS;
  out->source_symbols[0] = in->data_symbols;
  out->path_tokens[0] = in->paths[0].path_token;
  out->topology_generation = in->topology_generation;
  return scheduler->fallback ? QLINQ_SCHEDULER_USE_DEFAULT
                             : QLINQ_SCHEDULER_COMMIT;
}

static void test_scheduler_consumes_deadline(bool fallback, bool grouped) {
  ms_rig_t *rig = ms_scheduler_rig(grouped ? 1 : 2);
  moq_track_id_t track = ms_sub_track(
      rig, grouped ? MOQ_TRACK_DATA : MOQ_TRACK_VIDEO,
      grouped ? MOQ_TRACK_FLAG_FEC_ENABLED : 0, "slow", NULL, NULL);
  transport_t *t = rig->ep[0].transport;
  t->scheduler_ops =
      (qlinq_scheduler_ops_t){.version = QLINQ_SCHEDULER_OPS_VERSION,
                              .struct_size = sizeof(qlinq_scheduler_ops_t),
                              .name = "slow",
                              .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM |
                                              QLINQ_SCHEDULER_CAP_FIXEDRATE,
                              .plan_datagram = slow_publication};
  t->has_scheduler_ops = true;
  slow_scheduler_t scheduler = {
      .rig = rig, .fallback = fallback, .grouped = grouped};
  t->scheduler_user_data = &scheduler;
  t->drive_host.monotonic_ns = media_sim_now_ns;
  int rc = ms_publish_rec(rig, track, 0, 0, 0, 100, false, 1, 50000);
  if (grouped) {
    assert(rc == QLINQ_SEND_BUFFERED);
    rig->net.now_ns += 10 * MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  } else {
    assert(rc == QLINQ_SEND_WOULD_BLOCK);
  }
  assert(scheduler.calls == 1);
  assert(t->stats.ep.scheduler_commits == 0);
  assert(t->stats.ep.proactive_source_symbols_sent == 0);
  assert(rig->ep[0].conn->dgram_stage_count == 0);
  t->drive_host.monotonic_ns = NULL;
  ms_destroy_rig(rig);
}

typedef struct {
  unsigned calls;
  unsigned delay_ms;
} defer_once_t;

static qlinq_scheduler_result_t
defer_first_attempt(void *ctx, qlinq_endpoint_t *endpoint,
                    const qlinq_scheduler_datagram_input_t *in,
                    qlinq_scheduler_datagram_plan_t *out) {
  (void)endpoint;
  defer_once_t *scheduler = ctx;
  if (!strcmp(in->stream_name, "retry") && ++scheduler->calls == 1) {
    out->retry_after_ms = scheduler->delay_ms;
    return QLINQ_SCHEDULER_DEFER;
  }
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

static void test_scheduler_defer(size_t paths, bool grouped,
                                 unsigned delay_ms) {
  ms_rig_t *rig = ms_scheduler_rig(paths);
  moq_track_id_t track = ms_sub_track(
      rig, grouped ? MOQ_TRACK_DATA : MOQ_TRACK_VIDEO,
      grouped ? MOQ_TRACK_FLAG_FEC_ENABLED : 0, "retry", NULL, NULL);
  moq_track_id_t audio =
      ms_sub_track(rig, MOQ_TRACK_AUDIO, 0, "audio", NULL, NULL);
  moq_track_id_t other_group = {0};
  if (grouped)
    other_group = ms_sub_track(rig, MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED,
                               "other", NULL, NULL);
  transport_t *t = rig->ep[0].transport;
  defer_once_t scheduler = {.delay_ms = delay_ms};
  t->scheduler_ops =
      (qlinq_scheduler_ops_t){.version = QLINQ_SCHEDULER_OPS_VERSION,
                              .struct_size = sizeof(qlinq_scheduler_ops_t),
                              .name = "defer-once",
                              .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM |
                                              QLINQ_SCHEDULER_CAP_FIXEDRATE,
                              .plan_datagram = defer_first_attempt};
  t->has_scheduler_ops = true;
  t->scheduler_user_data = &scheduler;
  t->drive_host.monotonic_ns = media_sim_now_ns;
  if (paths > 1) {
    transport_publication_path_t candidates[TRANSPORT_POLICY_PATHS];
    seed_path_debt(rig, rig->net.now_ns, 0, candidates);
  }

  uint64_t start = rig->net.now_ns;
  int rc = ms_publish_rec(rig, track, 0, 0, 0, 100, false, 1,
                          grouped ? 50000 : 500000);
  if (grouped) {
    assert(rc == QLINQ_SEND_BUFFERED);
    rig->net.now_ns += 10 * MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  } else {
    assert(rc == QLINQ_SEND_WOULD_BLOCK);
  }
  uint64_t retry = rig->net.now_ns + delay_ms * MEDIA_MS;
  assert(scheduler.calls == 1);
  assert(!transport_is_track_ready(t, &track));
  rig->net.now_ns += 5 * MEDIA_MS;
  assert(transport_is_track_ready(t, &audio));
  assert(ms_publish_rec(rig, audio, 1, 0, 0, 100, false, 1, 50000) ==
         QLINQ_SEND_SENT);
  assert(!transport_is_track_ready(t, &track));
  if (grouped) {
    assert(transport_drive_tick(t, rig->net.now_ns));
    assert(scheduler.calls == 1 && t->pending_groups[0].size);
    /* deferred open groups must not spin on zero timeouts */
    assert(transport_get_first_timeout(t) > transport_now_ms(t));
    /* A different grouped track must first flush this same policy bucket. */
    assert(!transport_is_track_ready(t, &other_group));
    if (retry > start + 50 * MEDIA_MS) {
      /* A long defer must not keep expired records buffered. */
      rig->net.now_ns = start + 50 * MEDIA_MS;
      assert(transport_drive_tick(t, rig->net.now_ns));
      assert(scheduler.calls == 1 && !t->pending_groups[0].size);
      assert(transport_is_track_ready(t, &other_group));
    }
  } else {
    assert(ms_publish_rec(rig, track, 0, 0, 0, 100, false, 1, 500000) ==
           QLINQ_SEND_WOULD_BLOCK);
    assert(scheduler.calls == 1);
  }
  if (!grouped && paths == 1) {
    /* explicit scheduler wakeup clears per-subscription datagram deferrals */
    assert(transport_wake_scheduler(t));
    assert(transport_is_track_ready(t, &track));
    assert(ms_publish_rec(rig, track, 0, 0, 0, 100, false, 1, 500000) ==
           QLINQ_SEND_SENT);
    assert(scheduler.calls == 2);
    t->drive_host.monotonic_ns = NULL;
    ms_destroy_rig(rig);
    return;
  }
  rig->net.now_ns = retry - 1;
  assert(!transport_is_track_ready(t, &track));
  rig->net.now_ns = retry;
  assert(transport_get_first_timeout(t) <= transport_now_ms(t));
  assert(transport_is_track_ready(t, &track));
  if (grouped) {
    assert(transport_drive_tick(t, rig->net.now_ns));
    assert(!t->pending_groups[0].size);
    assert(scheduler.calls == (retry > start + 50 * MEDIA_MS ? 1 : 2));
  } else {
    assert(ms_publish_rec(rig, track, 0, 0, 0, 100, false, 1, 500000) ==
           QLINQ_SEND_SENT);
    assert(scheduler.calls == 2);
  }
  t->drive_host.monotonic_ns = NULL;
  ms_destroy_rig(rig);
}

typedef struct {
  unsigned calls;
  unsigned defer_calls;
  unsigned retry_after_ms;
  unsigned post_defer_advance_ms;
  unsigned clock_arm;
} subblock_defer_sched_t;

static subblock_defer_sched_t *active_subblock_defer_sched;

static uint64_t subblock_defer_clock_ns(void *data) {
  sim_node_t *node = data;
  subblock_defer_sched_t *st = active_subblock_defer_sched;
  if (st && st->clock_arm == 1) {
    st->clock_arm = 2;
  } else if (st && st->clock_arm == 2) {
    st->clock_arm = 0;
    node->network->now_ns += st->post_defer_advance_ms * MEDIA_MS;
  }
  return node->network->now_ns;
}

static qlinq_scheduler_result_t
defer_subblock_resume(void *ctx, qlinq_endpoint_t *endpoint,
                      const qlinq_scheduler_datagram_input_t *in,
                      qlinq_scheduler_datagram_plan_t *out) {
  (void)endpoint;
  (void)in;
  subblock_defer_sched_t *st = ctx;
  st->calls++;
  if (st->calls == 2 || st->calls == 3) {
    st->defer_calls++;
    out->retry_after_ms = st->retry_after_ms;
    if (st->calls == 3 && st->post_defer_advance_ms > 0)
      st->clock_arm = 1;
    return QLINQ_SCHEDULER_DEFER;
  }
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

static void
test_scheduler_defer_preserves_subblock_resume(unsigned retry_after_ms,
                                               unsigned post_defer_advance_ms) {
  ms_rig_t *rig = ms_scheduler_rig(1);
  moq_track_id_t track = ms_sub_track(
      rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "sb-defer", NULL, NULL);
  transport_t *t = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  subblock_defer_sched_t sched = {.retry_after_ms = retry_after_ms,
                                  .post_defer_advance_ms =
                                      post_defer_advance_ms};
  active_subblock_defer_sched = &sched;
  t->scheduler_ops =
      (qlinq_scheduler_ops_t){.version = QLINQ_SCHEDULER_OPS_VERSION,
                              .struct_size = sizeof(qlinq_scheduler_ops_t),
                              .name = "sb-defer",
                              .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM |
                                              QLINQ_SCHEDULER_CAP_FIXEDRATE,
                              .plan_datagram = defer_subblock_resume};
  t->has_scheduler_ops = true;
  t->scheduler_user_data = &sched;
  t->drive_host.monotonic_ns = subblock_defer_clock_ns;

  const size_t big_size = 84000U;
  uint8_t *buf = malloc(big_size);
  assert(buf != NULL);
  memset(buf, 0x5a, big_size);
  moq_object_t obj = {.track_id = track,
                      .group_id = 1U,
                      .object_id = 0U,
                      .data = buf,
                      .size = big_size,
                      .is_keyframe = true,
                      .priority = 2U,
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = 500000U};

  /* first subblock transmits; second subblock is deferred by 25 ms */
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_WOULD_BLOCK);
  assert(sched.calls == 2 && sched.defer_calls == 1);

  /* drain first subblock out of stage and quicly queues over the 25 ms wait */
  for (unsigned step = 0; step < 25U; step++) {
    rig->net.now_ns += MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  }
  assert(conn->dgram_stage_count == 0 && conn->admission_retry_at_ns == 0);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0);

  /* second deferral with ~475 ms left must keep resume state intact */
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_WOULD_BLOCK);
  assert(sched.calls == 3 && sched.defer_calls == 2);
  const track_subscription_t *sub =
      transport_subscriptions_find_const(&conn->send_subscriptions, &track);
  assert(sub != NULL);
  if (retry_after_ms == 0)
    assert(sub->scheduler_defer_until_ns == 0);
  if (post_defer_advance_ms > retry_after_ms)
    assert(sub->scheduler_defer_until_ns > 0 &&
           sub->scheduler_defer_until_ns < rig->net.now_ns);

  /* finish remaining subblocks after the second deferral expires */
  for (unsigned step = 0; step < 25U; step++) {
    rig->net.now_ns += MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  }
  qlinq_send_result_t rc = QLINQ_SEND_WOULD_BLOCK;
  for (unsigned attempt = 0; attempt < 20U; attempt++) {
    rc = transport_publish_ex(t, &obj);
    if (rc == QLINQ_SEND_SENT)
      break;
    assert(rc == QLINQ_SEND_WOULD_BLOCK);
    rig->net.now_ns += 5 * MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  }
  assert(rc == QLINQ_SEND_SENT);

  free(buf);
  active_subblock_defer_sched = NULL;
  t->drive_host.monotonic_ns = NULL;
  ms_destroy_rig(rig);
}

typedef struct {
  ms_rig_t *rig;
  unsigned calls;
} slow_default_sched_t;

static qlinq_scheduler_result_t
slow_default_after_rate_limit(void *ctx, qlinq_endpoint_t *endpoint,
                              const qlinq_scheduler_datagram_input_t *in,
                              qlinq_scheduler_datagram_plan_t *out) {
  (void)endpoint;
  (void)in;
  slow_default_sched_t *st = ctx;
  st->calls++;
  if (st->calls == 2) {
    out->retry_after_ms = 25;
    return QLINQ_SCHEDULER_DEFER;
  }
  if (st->calls == 3) {
    /* advance past the sub-millisecond uplink rate-limit retry timestamp */
    st->rig->net.now_ns += MEDIA_MS;
    return QLINQ_SCHEDULER_USE_DEFAULT;
  }
  return QLINQ_SCHEDULER_USE_DEFAULT;
}

static void test_elapsed_admission_retry_preserves_subblock_resume(void) {
  ms_rig_t *rig = ms_scheduler_rig(1);
  moq_track_id_t track = ms_sub_track(
      rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "sb-rate", NULL, NULL);
  transport_t *t = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  slow_default_sched_t sched = {.rig = rig};
  t->scheduler_ops =
      (qlinq_scheduler_ops_t){.version = QLINQ_SCHEDULER_OPS_VERSION,
                              .struct_size = sizeof(qlinq_scheduler_ops_t),
                              .name = "sb-rate",
                              .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM |
                                              QLINQ_SCHEDULER_CAP_FIXEDRATE,
                              .plan_datagram = slow_default_after_rate_limit};
  t->has_scheduler_ops = true;
  t->scheduler_user_data = &sched;
  t->drive_host.monotonic_ns = media_sim_now_ns;

  const size_t big_size = 84000U;
  uint8_t *buf = malloc(big_size);
  assert(buf != NULL);
  memset(buf, 0x61, big_size);
  moq_object_t obj = {.track_id = track,
                      .group_id = 1U,
                      .object_id = 0U,
                      .data = buf,
                      .size = big_size,
                      .is_keyframe = true,
                      .priority = 2U,
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = 500000U};

  /* send subblock 1, defer subblock 2, and drain subblock 1 completely */
  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_WOULD_BLOCK);
  assert(sched.calls == 2);
  for (unsigned step = 0; step < 25U; step++) {
    rig->net.now_ns += MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  }
  assert(conn->dgram_stage_count == 0 && conn->admission_retry_at_ns == 0);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0);

  /* enforce a short (~150 us) uplink rate-limit delay that expires during the
   * 1 ms scheduler callback on attempt 3 */
  uint8_t uplink_id = t->sockets[0].uplink_id;
  t->uplink_policies[uplink_id] =
      (qlinq_uplink_policy_t){.max_bytes_per_second = 8000000ULL};
  transport_egress_set_rate_limit(&t->sockets[0].egress, 8000000ULL, 2048U);
  assert(t->sockets[0].egress.rate_bucket != NULL);
  assert(transport_rate_bucket_can_send(t->sockets[0].egress.rate_bucket,
                                        rig->net.now_ns, 2048U));
  transport_rate_bucket_consume(t->sockets[0].egress.rate_bucket, 2048U);

  assert(transport_publish_ex(t, &obj) == QLINQ_SEND_WOULD_BLOCK);
  assert(sched.calls == 3);
  assert(conn->admission_retry_at_ns > 0 &&
         conn->admission_retry_at_ns < rig->net.now_ns);

  /* lift the rate cap and verify resume finishes the frame cleanly */
  t->uplink_policies[uplink_id] = (qlinq_uplink_policy_t){0};
  transport_egress_set_rate_limit(&t->sockets[0].egress, 0, 0);
  qlinq_send_result_t rc = QLINQ_SEND_WOULD_BLOCK;
  for (unsigned attempt = 0; attempt < 20U; attempt++) {
    rc = transport_publish_ex(t, &obj);
    if (rc == QLINQ_SEND_SENT)
      break;
    assert(rc == QLINQ_SEND_WOULD_BLOCK);
    rig->net.now_ns += 5 * MEDIA_MS;
    assert(transport_drive_tick(t, rig->net.now_ns));
  }
  assert(rc == QLINQ_SEND_SENT);

  free(buf);
  t->drive_host.monotonic_ns = NULL;
  ms_destroy_rig(rig);
}

/* a full fast path is transient pressure even when the idle alternate is
 * too slow. the active-path cap must also leave usable alternates available */
static void test_full_fast_path_deadline(bool usable_alternate) {
  const char *ips[] = {"127.96.1.2", "127.96.2.2"};
  ms_rig_t *rig = ms_create_rig(23501, "127.96.0.1", ips, 2U,
                                usable_alternate ? 1U : 0U, 64U, 0U);
  ms_set_link(rig, 0U, 2U, 2U, UINT64_C(12000000));
  ms_set_link(rig, 1U, usable_alternate ? 8U : 45U, usable_alternate ? 8U : 45U,
              UINT64_C(12000000));
  moq_track_id_t track =
      ms_sub_track(rig, MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED,
                   "full-fast-path", NULL, NULL);
  ms_warm_multipath_probes(rig, 2U, 6U, 100U);
  transport_t *t = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  size_t capacity = quicly_get_max_datagram_frames_path(conn->quic, 0);
  uint8_t filler = 0xff;
  ptls_iovec_t frame = ptls_iovec_init(&filler, 1);
  for (size_t i = quicly_get_num_datagram_frames_path(conn->quic, 0);
       i < capacity; i++) {
    quicly_send_datagram_frames_path(conn->quic, 0, &frame, 1);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == i + 1);
  }
  ms_rec_hdr_t payload = {
      .magic = MS_MAGIC, .pub_ns = rig->net.now_ns, .budget_ns = 30 * MEDIA_MS};
  moq_object_t object = {.track_id = track,
                         .data = (uint8_t *)&payload,
                         .size = sizeof(payload),
                         .priority = 1};
  transport_publication_attempt_t attempt = {.cutoff_ns = transport_now_ns(t) +
                                                          30 * MEDIA_MS};
  t->publication_attempt = &attempt;
  qlinq_send_result_t result = transport_publish_ex(t, &object);
  t->publication_attempt = NULL;
  if (usable_alternate) {
    assert(result == QLINQ_SEND_SENT);
    assert(quicly_get_num_datagram_frames_path(conn->quic, 1) > 0);
  } else {
    assert(result == QLINQ_SEND_WOULD_BLOCK && !attempt.terminal);
    ms_advance_ms(rig, 4);
    t->publication_attempt = &attempt;
    result = transport_publish_ex(t, &object);
    t->publication_attempt = NULL;
    assert(result == QLINQ_SEND_SENT);
  }
  ms_advance_ms(rig, 20);
  assert(rig->rx_tracks[0].on_time == 1);
  assert(rig->rx_tracks[0].lat_count == 1);
  ms_destroy_rig(rig);
}

int main(int argc, char **argv) {
  const char *group = argc == 2 ? argv[1] : NULL;
  bool importance = !group || !strcmp(group, "importance");
  bool paths = !group || !strcmp(group, "paths");
  bool publication = !group || !strcmp(group, "publication");
  if (argc > 2 || !(importance || paths || publication)) {
    fprintf(stderr, "usage: %s [importance|paths|publication]\n", argv[0]);
    return 2;
  }
  if (importance) {
    test_section1_cross_track_importance();
    test_queue_regressions();
    test_repair_and_fairness();
  }
  if (publication) {
    test_full_fast_path_deadline(false);
    test_full_fast_path_deadline(true);
    test_scheduler_consumes_deadline(false, false);
    test_scheduler_consumes_deadline(true, false);
    test_scheduler_consumes_deadline(false, true);
    test_scheduler_consumes_deadline(true, true);
    test_scheduler_defer(1, false, 25);
    test_scheduler_defer(2, false, 250);
    test_scheduler_defer(1, true, 25);
    test_scheduler_defer(1, true, 250);
    test_scheduler_defer_preserves_subblock_resume(25, 0);
    test_scheduler_defer_preserves_subblock_resume(0, 0);
    test_scheduler_defer_preserves_subblock_resume(1, 2);
    test_elapsed_admission_retry_preserves_subblock_resume();
    test_collection_retry(0, 0);
    test_collection_retry(MEDIA_MS, 0);
    test_collection_retry(0, 5 * MEDIA_MS);
    test_collection_retry(2 * MEDIA_MS, 5 * MEDIA_MS);
    test_scheduler_collection_time(2 * MEDIA_MS, true, false);
    test_scheduler_collection_time(2 * MEDIA_MS, false, false);
    test_scheduler_collection_time(2 * MEDIA_MS, true, true);
    test_scheduler_collection_time(2 * MEDIA_MS, false, true);
    test_section2_pinning_vs_striping();
    test_subblock_regressions();
    test_asymmetric_multipath_gap_nack_timing();
    test_multipath_ecn_and_parity_row_congestion();
  }
  if (paths) {
    test_section3_shared_bottleneck_detection();
    test_section4_active_set_hysteresis_and_jitter();
    test_standby_regressions();
    test_sbd_regressions();
    test_failover_regressions();
  }
  puts("\n===MEDIA SCHEDULING OK===");
  return 0;
}
