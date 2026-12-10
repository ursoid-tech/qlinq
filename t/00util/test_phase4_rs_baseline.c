/* phase 4 milestone 1 baseline measurement and verification for RS path */
#include "media_sim_fixture.h"

#include <inttypes.h>
#include <stdio.h>

#define P4_MAX_FRAMES 2048U
#define P4_HDR_MAGIC 0x50345253U

typedef enum {
  P4_LOSS_NONE = 0,
  P4_LOSS_RANDOM_2PCT,
  P4_LOSS_RANDOM_5PCT,
  P4_LOSS_BURST2_3PCT,
  P4_LOSS_BURST4_4PCT
} p4_loss_mode_t;

typedef struct {
  media_sim_rig_t base;
  bool measure_active;
  bool loss_at_rx_fec_only;
  p4_loss_mode_t loss_mode;
  uint32_t loss_rng;
  unsigned burst_remaining;

  uint64_t fwd_udp_pkts;
  uint64_t fwd_udp_bytes;
  uint64_t fwd_udp_dropped_pkts;
  uint64_t fwd_udp_dropped_bytes;

  uint64_t last_pub_ns;
  uint32_t awaiting_seq;
  bool awaiting_first_wire;
  uint64_t max_sys_hold_ns;
  size_t peak_quic_dgram_queue;

  uint64_t emitted_sys_syms;
  uint64_t emitted_par_syms;
  uint64_t emitted_sys_wire_bytes;
  uint64_t emitted_par_wire_bytes;
  uint16_t last_emitted_par_wire_payload;
  bool drop_specific_seq_once;
  uint32_t drop_target_seq;
  bool dropped_specific_seq;

  uint64_t rx_fec_sys_pkts;
  uint64_t rx_fec_par_pkts;
  uint64_t rx_fec_open_pkts;
  uint8_t max_subblock_count_seen;
  uint16_t first_subblock_k;
  uint16_t first_subblock_m;
  uint16_t second_subblock_k;
  uint16_t second_subblock_m;

  bool seen_seq[P4_MAX_FRAMES];
  uint64_t on_time_count;
  uint64_t late_count;
  uint64_t duplicate_count;
  uint64_t max_delivery_lat_ns;
} p4_rig_t;

static uint32_t p4_next_rng(uint32_t *state) {
  uint32_t x = *state ? *state : 0x9e3779b9U;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *state = x;
  return x;
}

static bool p4_should_drop_pkt(p4_rig_t *pr) {
  if (!pr->measure_active || pr->loss_mode == P4_LOSS_NONE)
    return false;
  if (pr->burst_remaining > 0U) {
    pr->burst_remaining--;
    return true;
  }
  uint32_t r = p4_next_rng(&pr->loss_rng) % 10000U;
  switch (pr->loss_mode) {
  case P4_LOSS_NONE:
    return false;
  case P4_LOSS_RANDOM_2PCT:
    return r < 200U;
  case P4_LOSS_RANDOM_5PCT:
    return r < 500U;
  case P4_LOSS_BURST2_3PCT:
    if (r < 150U) {
      pr->burst_remaining = 1U;
      return true;
    }
    return false;
  case P4_LOSS_BURST4_4PCT:
    if (r < 100U) {
      pr->burst_remaining = 3U;
      return true;
    }
    return false;
  }
  return false;
}

static void p4_sample_queue_peak(p4_rig_t *pr) {
  transport_t *tx = pr->base.ep[0].transport;
  if (!tx || transport_connection_count(tx) == 0U)
    return;
  transport_conn_t *conn = transport_connection_at(tx, 0);
  if (!conn || !conn->quic)
    return;
  size_t q = transport_conn_num_datagrams_path(conn, 0);
  if (q > pr->peak_quic_dgram_queue)
    pr->peak_quic_dgram_queue = q;
}

static ssize_t p4_sim_send(void *context, const transport_drive_path_t *path,
                           const struct sockaddr *source,
                           const struct sockaddr *destination, socklen_t len,
                           uint32_t ifindex, uint8_t ecn, size_t gso,
                           const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  p4_rig_t *pr =
      (p4_rig_t *)((uint8_t *)node->network - offsetof(p4_rig_t, base.net));
  bool is_fwd = (node == &pr->base.nodes[0]);
  pr->base.net.delay_ns =
      is_fwd ? pr->base.fwd_delay_ns : pr->base.rev_delay_ns;

  if (!is_fwd)
    return sim_send(context, path, source, destination, len, ifindex, ecn, gso,
                    datagrams, count);

  ssize_t total_accepted = 0;
  for (size_t i = 0; i < count; i++) {
    if (pr->measure_active) {
      pr->fwd_udp_pkts++;
      pr->fwd_udp_bytes += datagrams[i].iov_len;
    }
    if (!pr->loss_at_rx_fec_only && p4_should_drop_pkt(pr)) {
      node->drop_next = 1U;
      pr->fwd_udp_dropped_pkts++;
      pr->fwd_udp_dropped_bytes += datagrams[i].iov_len;
    }
    ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                          0U, &datagrams[i], 1U);
    if (rc <= 0)
      break;
    total_accepted += rc;
  }
  return total_accepted;
}

static void p4_write_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void p4_write_u64(uint8_t *p, uint64_t v) {
  p4_write_u32(p, (uint32_t)(v >> 32));
  p4_write_u32(p + 4, (uint32_t)(v & 0xffffffffU));
}

static uint32_t p4_read_u32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t p4_read_u64(const uint8_t *p) {
  return ((uint64_t)p4_read_u32(p) << 32) | (uint64_t)p4_read_u32(p + 4);
}

static void p4_arm_hold_timer(p4_rig_t *pr, uint32_t seq, uint64_t pub_ns) {
  pr->awaiting_seq = seq;
  pr->last_pub_ns = pub_ns;
  pr->awaiting_first_wire = true;
}

static bool p4_fec_sys_contains_seq(const qlinq_wire_fec_header_t *hdr,
                                    const uint8_t *body, size_t body_len,
                                    uint32_t target_seq) {
  if ((hdr->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) == 0) {
    return hdr->symbol_index == 0U && body_len >= 24U &&
           p4_read_u32(body) == P4_HDR_MAGIC &&
           p4_read_u32(body + 4) == target_seq;
  }
  qlinq_wire_symbol_frame_t sf;
  const uint8_t *content = NULL;
  size_t sf_hdr = 0;
  if (qlinq_wire_decode_symbol_frame(body, body_len, &sf, &content, &sf_hdr) !=
      QLINQ_WIRE_OK)
    return false;
  if (sf.kind == QLINQ_WIRE_SYM_WHOLE || sf.kind == QLINQ_WIRE_SYM_FRAG_START) {
    if (sf.subblock && sf.subblock_index != 0U)
      return false;
    return sf.content_len >= 24U && p4_read_u32(content) == P4_HDR_MAGIC &&
           p4_read_u32(content + 4) == target_seq;
  }
  if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
    qlinq_wire_cursor_t cur = {.data = content, .remaining = sf.content_len};
    const uint8_t *sub = NULL;
    size_t sub_len = 0;
    uint64_t delta = 0;
    while (qlinq_wire_next_subrecord(&cur, &sub, &sub_len, &delta)) {
      if (sub_len >= 24U && p4_read_u32(sub) == P4_HDR_MAGIC &&
          p4_read_u32(sub + 4) == target_seq)
        return true;
    }
  }
  return false;
}

static void p4_on_fec_wire_emit(void *user_data,
                                const qlinq_wire_fec_header_t *hdr,
                                const uint8_t *fec_plain, size_t fec_len,
                                size_t fec_wire_bytes, uint64_t now_ns) {
  p4_rig_t *pr = user_data;
  if (!pr || !pr->measure_active || !hdr || !fec_plain ||
      fec_len < QLINQ_WIRE_FEC_HEADER_SIZE)
    return;
  bool is_parity =
      (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
      ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0 &&
       hdr->data_symbols > 0 && hdr->symbol_index >= hdr->data_symbols);
  if (!is_parity) {
    pr->emitted_sys_syms++;
    pr->emitted_sys_wire_bytes += fec_wire_bytes;
    if (pr->awaiting_first_wire &&
        p4_fec_sys_contains_seq(hdr, fec_plain + QLINQ_WIRE_FEC_HEADER_SIZE,
                                fec_len - QLINQ_WIRE_FEC_HEADER_SIZE,
                                pr->awaiting_seq)) {
      uint64_t hold = now_ns >= pr->last_pub_ns ? now_ns - pr->last_pub_ns : 0U;
      if (hold > pr->max_sys_hold_ns)
        pr->max_sys_hold_ns = hold;
      pr->awaiting_first_wire = false;
    }
  } else {
    pr->emitted_par_syms++;
    pr->emitted_par_wire_bytes += fec_wire_bytes;
    pr->last_emitted_par_wire_payload = hdr->wire_payload_size;
  }
}

static void p4_stamp_payload(uint8_t *buf, size_t len, uint32_t seq,
                             uint64_t pub_ns, uint64_t deadline_ns) {
  assert(len >= 24U);
  p4_write_u32(buf, P4_HDR_MAGIC);
  p4_write_u32(buf + 4, seq);
  p4_write_u64(buf + 8, pub_ns);
  p4_write_u64(buf + 16, deadline_ns);
  for (size_t i = 24; i < len; i++)
    buf[i] = (uint8_t)((i * 31U + seq * 17U) & 0xffU);
}

static void p4_note_record(p4_rig_t *pr, const uint8_t *data, size_t size) {
  if (!pr->measure_active || size < 24U || p4_read_u32(data) != P4_HDR_MAGIC)
    return;
  uint32_t seq = p4_read_u32(data + 4);
  uint64_t pub_ns = p4_read_u64(data + 8);
  uint64_t deadline_ns = p4_read_u64(data + 16);
  assert(seq < P4_MAX_FRAMES);
  for (size_t i = 24; i < size; i += 64U)
    assert(data[i] == (uint8_t)((i * 31U + seq * 17U) & 0xffU));
  if (pr->seen_seq[seq]) {
    pr->duplicate_count++;
    return;
  }
  pr->seen_seq[seq] = true;
  uint64_t now_ns = pr->base.net.now_ns;
  uint64_t lat_ns = now_ns >= pub_ns ? now_ns - pub_ns : 0U;
  if (lat_ns > pr->max_delivery_lat_ns)
    pr->max_delivery_lat_ns = lat_ns;
  if (deadline_ns == 0U || now_ns <= deadline_ns)
    pr->on_time_count++;
  else
    pr->late_count++;
}

static void p4_on_event(void *user_data, const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  p4_rig_t *pr = (p4_rig_t *)((uint8_t *)ep -
                              (ep->server ? offsetof(p4_rig_t, base.ep[0])
                                          : offsetof(p4_rig_t, base.ep[1])));
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT)
    p4_note_record(pr, ev->object.data, ev->object.size);
  media_on_rig_event(user_data, ev);
}

static bool p4_rx_fec_observer(media_sim_rig_t *rig,
                               const qlinq_wire_fec_header_t *hdr,
                               ptls_iovec_t payload) {
  p4_rig_t *pr = (p4_rig_t *)rig;
  if (!pr->measure_active)
    return true;
  bool is_parity =
      (hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
      ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0 &&
       hdr->data_symbols > 0 && hdr->symbol_index >= hdr->data_symbols);
  if (!is_parity && pr->drop_specific_seq_once && !pr->dropped_specific_seq &&
      payload.len > QLINQ_WIRE_FEC_HEADER_SIZE &&
      p4_fec_sys_contains_seq(hdr, payload.base + QLINQ_WIRE_FEC_HEADER_SIZE,
                              payload.len - QLINQ_WIRE_FEC_HEADER_SIZE,
                              pr->drop_target_seq)) {
    pr->dropped_specific_seq = true;
    pr->fwd_udp_dropped_pkts++;
    pr->fwd_udp_dropped_bytes += payload.len;
    return false;
  }
  if (pr->loss_at_rx_fec_only && p4_should_drop_pkt(pr)) {
    pr->fwd_udp_dropped_pkts++;
    pr->fwd_udp_dropped_bytes += payload.len;
    return false;
  }
  if ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0) {
    pr->rx_fec_open_pkts++;
    pr->rx_fec_sys_pkts++;
  } else if (!is_parity) {
    pr->rx_fec_sys_pkts++;
  } else {
    pr->rx_fec_par_pkts++;
  }
  if (!is_parity && (hdr->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0 &&
      payload.len > QLINQ_WIRE_FEC_HEADER_SIZE) {
    qlinq_wire_symbol_frame_t sf;
    const uint8_t *content = NULL;
    size_t sf_hdr = 0;
    if (qlinq_wire_decode_symbol_frame(
            payload.base + QLINQ_WIRE_FEC_HEADER_SIZE,
            payload.len - QLINQ_WIRE_FEC_HEADER_SIZE, &sf, &content,
            &sf_hdr) == QLINQ_WIRE_OK &&
        sf.subblock) {
      if (sf.subblock_count > pr->max_subblock_count_seen)
        pr->max_subblock_count_seen = sf.subblock_count;
      if (sf.subblock_index == 0U && pr->first_subblock_k == 0U &&
          hdr->data_symbols > 0) {
        pr->first_subblock_k = hdr->data_symbols;
        pr->first_subblock_m = hdr->total_symbols - hdr->data_symbols;
      } else if (sf.subblock_index == 1U && pr->second_subblock_k == 0U &&
                 hdr->data_symbols > 0) {
        pr->second_subblock_k = hdr->data_symbols;
        pr->second_subblock_m = hdr->total_symbols - hdr->data_symbols;
      }
    }
  }
  return true;
}

static p4_rig_t *p4_create_rig_cc(uint16_t port, uint64_t owd_ns,
                                  uint32_t initial_cwnd_pkts,
                                  qlinq_congestion_control_t cc) {
  p4_rig_t *pr = calloc(1, sizeof(*pr));
  assert(pr != NULL);
  media_sim_rig_t *rig = &pr->base;
  rig->net.now_ns = 1000ULL * MEDIA_MS;
  rig->fwd_delay_ns = owd_ns;
  rig->rev_delay_ns = owd_ns;
  rig->ep[0].server = true;
  pr->loss_rng = 0x13572468U;

  rig->hosts[0] = sim_host(&rig->nodes[0], &rig->net);
  rig->hosts[1] = sim_host(&rig->nodes[1], &rig->net);
  rig->hosts[0].send = p4_sim_send;
  rig->hosts[1].send = p4_sim_send;

  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, port, i == 0 ? "127.0.0.1" : "127.0.0.2", NULL,
        i == 0 ? NULL : "127.0.0.1", NULL, p4_on_event, &rig->ep[i]);
    cfg.drive_host = &rig->hosts[i];
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = TRANSPORT_MAX_FEC_OBJECT_SIZE;
    cfg.ep.limits.max_active_receive_objects_per_peer = 512U;
    cfg.ep.limits.max_repair_requests_per_second = 128U;
    cfg.ep.limits.max_aggregate_repair_requests_per_second = 256U;
    cfg.ep.limits.max_aggregate_nack_requests_per_second = 128U;
    cfg.ep.congestion_control = cc;
    if (cc == QLINQ_CC_BBR)
      cfg.ep.pacing = QLINQ_PACING_ENABLED;
    if (initial_cwnd_pkts > 0U)
      cfg.ep.initial_cwnd_packets = initial_cwnd_pkts;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  rig->rx_hook.cb.cb = media_on_intercept_datagram;
  rig->rx_hook.rig = rig;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook.cb;
  rig->filter = p4_rx_fec_observer;
  rig->ep[0].transport->fec_wire_emit_cb = p4_on_fec_wire_emit;
  rig->ep[0].transport->fec_wire_emit_user_data = pr;

  for (unsigned i = 0; i < 3000U && !rig->ep[1].authenticated; i++)
    media_rig_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  media_rig_step_ms(rig, 80U);
  return pr;
}

static p4_rig_t *p4_create_rig(uint16_t port, uint64_t owd_ns,
                               uint32_t initial_cwnd_pkts) {
  return p4_create_rig_cc(port, owd_ns, initial_cwnd_pkts, QLINQ_CC_DEFAULT);
}

static void p4_destroy_rig(p4_rig_t *pr) {
  if (!pr)
    return;
  media_rig_destroy(&pr->base);
}

static const char *p4_loss_name(p4_loss_mode_t m) {
  switch (m) {
  case P4_LOSS_NONE:
    return "clean 0%";
  case P4_LOSS_RANDOM_2PCT:
    return "rand 2%";
  case P4_LOSS_RANDOM_5PCT:
    return "rand 5%";
  case P4_LOSS_BURST2_3PCT:
    return "burst2 ~3%";
  case P4_LOSS_BURST4_4PCT:
    return "burst4 ~4%";
  }
  return "?";
}

/* verify 0 ms systematic hold, finite-deadline open-block coalescing, and
 * deadline-clamped T_block */
static void test_immediate_systematic_emission(void) {
  printf("\n=== 1. IMMEDIATE SYSTEMATIC EMISSION & BLOCK TIMING ===\n");
  {
    p4_rig_t *pr = p4_create_rig(19100, 10ULL * MEDIA_MS, 64U);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-open-sparse"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_stats_t s0, s1, s2, rx_s;
    assert(transport_get_stats(tx, &s0));

    uint8_t rec[200];
    uint64_t t0 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 0U, t0, t0 + 40ULL * MEDIA_MS);
    pr->measure_active = true;
    p4_arm_hold_timer(pr, 0U, t0);

    assert(media_pub_ex(tx, trk, 0U, 0U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(transport_get_stats(tx, &s1));

    assert(pr->emitted_sys_syms == 1U && pr->emitted_par_syms == 0U);
    assert(pr->max_sys_hold_ns == 0U && !pr->awaiting_first_wire);
    assert(tx->pending_group.size > 0U);

    media_rig_step_ms(&pr->base, 3U);
    assert(transport_get_stats(tx, &s2));
    assert(tx->pending_group.size == 0U);

    media_rig_step_ms(&pr->base, 7U);
    assert(transport_get_stats(pr->base.ep[1].transport, &rx_s));
    assert(pr->on_time_count == 1U && rx_s.ep.early_records_delivered == 1U);
    assert(pr->max_delivery_lat_ns == 10ULL * MEDIA_MS);
    printf("  grouped sparse 200B: hold=0.000ms open_at_0ms=1 closed_at_3ms=1 "
           "rx_lat=10.00ms early=1\n");
    p4_destroy_rig(pr);
  }

  /* staggered 3x600B finite-deadline records coalesce into one K=3 block */
  {
    p4_rig_t *pr = p4_create_rig(19102, 10ULL * MEDIA_MS, 64U);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-open-stagger"};
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U};
    media_set_policy_pair(&pr->base, &pol);
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_stats_t s0, s_mid, s_end;
    assert(transport_get_stats(tx, &s0));
    pr->measure_active = true;

    uint8_t rec[600];
    uint64_t common_dl_ns = pr->base.net.now_ns + 40ULL * MEDIA_MS;
    for (unsigned i = 0; i < 3U; i++) {
      uint64_t now = pr->base.net.now_ns;
      uint64_t rem_us = (common_dl_ns - now) / MEDIA_US;
      p4_stamp_payload(rec, sizeof(rec), i, now, common_dl_ns);
      p4_arm_hold_timer(pr, i, now);
      assert(media_pub_ex(tx, trk, 0U, i, rec, sizeof(rec),
                          QLINQ_DEADLINE_FINITE,
                          rem_us) == QLINQ_SEND_BUFFERED);
      media_rig_advance_ns(&pr->base, 0U);
      assert(!pr->awaiting_first_wire);
      if (i < 2U)
        media_rig_step_ms(&pr->base, 1U);
    }
    assert(transport_get_stats(tx, &s_mid));
    assert(pr->emitted_sys_syms == 3U && pr->emitted_par_syms == 0U &&
           tx->pending_group.size > 0U);
    assert(pr->max_sys_hold_ns == 0U);

    media_rig_step_ms(&pr->base, 2U);
    assert(transport_get_stats(tx, &s_end));
    uint64_t par_bytes = s_end.ep.proactive_parity_bytes_sent -
                         s0.ep.proactive_parity_bytes_sent;
    assert(pr->emitted_par_syms == 1U &&
           par_bytes == 600U + QLINQ_WIRE_SYMBOL_FRAME_SIZE);
    media_rig_step_ms(&pr->base, 12U);
    assert(pr->on_time_count == 3U);
    (void)s_mid;
    printf("  staggered 3x600B shared 40ms deadline: hold=0.000ms par_at_2ms=0 "
           "par_at_3ms=1 par_payload=%" PRIu64 "B on_time=3/3\n",
           par_bytes);
    p4_destroy_rig(pr);
  }

  /* tight 21.8ms deadline on 10ms/10ms (20ms RTT) clamps close timer to 1ms */
  {
    p4_rig_t *pr = p4_create_rig(19104, 10ULL * MEDIA_MS, 64U);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-open-clamp"};
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U};
    media_set_policy_pair(&pr->base, &pol);
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    uint8_t rec[200];
    uint64_t t0 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 0U, t0, t0 + 21800ULL * MEDIA_US);
    pr->measure_active = true;
    assert(media_pub_ex(tx, trk, 0U, 0U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 21800U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(tx->pending_group.size > 0U);
    media_rig_step_ms(&pr->base, 1U);
    assert(tx->pending_group.size == 0U);
    printf(
        "  tight 21.8ms budget on 20ms RTT: clamped T_block closed at 1ms\n");
    p4_destroy_rig(pr);
  }
}

/* measure 80-source-symbol single frame over 64-slot datagram queue */
static void run_single_80sym_case(uint16_t port, uint64_t budget_us,
                                  const qlinq_repair_policy_t *pol,
                                  p4_loss_mode_t loss, bool expect_delivered,
                                  const char *label) {
  p4_rig_t *pr = p4_create_rig(port, 10ULL * MEDIA_MS, 0U);
  if (pol)
    media_set_policy_pair(&pr->base, pol);
  moq_track_id_t trk = {.type = MOQ_TRACK_VIDEO,
                        .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                        .name = "p4-video-80"};
  media_rig_subscribe_ex(&pr->base, trk, 60U);
  transport_t *tx = pr->base.ep[0].transport;
  transport_t *rx = pr->base.ep[1].transport;
  transport_conn_t *conn = transport_connection_at(tx, 0);
  size_t qcap = quicly_get_max_datagram_frames_path(conn->quic, 0);
  size_t sym_size = transport_get_datagram_symbol_size(tx);
  assert(qcap == 64U && sym_size > 1200U);

  size_t frame_bytes = 80U * sym_size;
  uint8_t *frame = malloc(frame_bytes);
  assert(frame != NULL);

  transport_stats_t s0, s1, r1;
  assert(transport_get_stats(tx, &s0));
  uint64_t t0 = pr->base.net.now_ns;
  p4_stamp_payload(frame, frame_bytes, 0U, t0,
                   budget_us ? (t0 + budget_us * MEDIA_US) : 0U);
  pr->loss_mode = loss;
  pr->measure_active = true;
  p4_arm_hold_timer(pr, 0U, t0);

  unsigned calls = 0U, would_blocks = 0U, partials = 0U;
  qlinq_deadline_mode_t dmode =
      budget_us > 0U ? QLINQ_DEADLINE_FINITE : QLINQ_DEADLINE_NONE;
  for (unsigned step = 0; step < 64U; step++) {
    calls++;
    qlinq_send_result_t sr =
        media_pub_ex(tx, trk, 0U, 0U, frame, frame_bytes, dmode, budget_us);
    p4_sample_queue_peak(pr);
    if (sr == QLINQ_SEND_SENT) {
      media_rig_advance_ns(&pr->base, 0U);
      break;
    }
    if (sr == QLINQ_SEND_PARTIAL) {
      partials++;
      media_rig_advance_ns(&pr->base, 0U);
      break;
    }
    assert(sr == QLINQ_SEND_WOULD_BLOCK);
    would_blocks++;
    if (step == 0U)
      media_rig_advance_ns(&pr->base, 0U);
    else
      media_rig_step_ms(&pr->base, 1U);
    p4_sample_queue_peak(pr);
  }
  media_rig_step_ms(&pr->base, 40U);

  assert(transport_get_stats(tx, &s1));
  assert(transport_get_stats(rx, &r1));
  assert(pr->peak_quic_dgram_queue <= qcap);
  assert(s1.ep.codec_peak_memory_bytes <= 16384U);
  assert(r1.ep.codec_peak_memory_bytes <= 16384U);
  if (expect_delivered)
    assert(pr->on_time_count == 1U && partials == 0U);

  assert(pr->max_sys_hold_ns == 0U && !pr->awaiting_first_wire);
  uint64_t sys_wire = pr->emitted_sys_wire_bytes;
  uint64_t par_wire = pr->emitted_par_wire_bytes;
  double par_pct = sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0;
  (void)s0;

  printf("  %-34s | q=%zu/%zu calls=%u wb=%u part=%u | sub=%u(%u+%u,%u+%u) | "
         "par_wire=%.2f%% | on_time=%" PRIu64 " lat=%.1fms | codec tx=%zuB "
         "rx=%zuB\n",
         label, pr->peak_quic_dgram_queue, qcap, calls, would_blocks, partials,
         pr->max_subblock_count_seen, pr->first_subblock_k,
         pr->first_subblock_m, pr->second_subblock_k, pr->second_subblock_m,
         par_pct, pr->on_time_count, (double)pr->max_delivery_lat_ns / 1e6,
         s1.ep.codec_peak_memory_bytes, r1.ep.codec_peak_memory_bytes);

  free(frame);
  p4_destroy_rig(pr);
}

static void test_single_80sym_frame(void) {
  printf("\n=== 2. SINGLE 80-SYMBOL FRAME OVER 64-SLOT PATH ===\n");
  qlinq_repair_policy_t pol10 = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .max_initial_extra_percent = 10U,
                                 .proactive_confidence = 95U};
  run_single_80sym_case(19110, 0U, &pol10, P4_LOSS_NONE, true,
                        "unlimited, 10% cap, clean");
  run_single_80sym_case(19112, 0U, &pol10, P4_LOSS_RANDOM_2PCT, true,
                        "unlimited, 10% cap, rand 2%");
  run_single_80sym_case(19114, 50000U, &pol10, P4_LOSS_NONE, true,
                        "50ms finite, 10% cap, clean");
  run_single_80sym_case(19116, 50000U, &pol10, P4_LOSS_RANDOM_2PCT, true,
                        "50ms finite, 10% cap, rand 2%");
}

/* measure sustained 30 fps video */
static void run_video_case(uint16_t port, size_t key_k, size_t delta_k,
                           const qlinq_repair_policy_t *pol,
                           p4_loss_mode_t loss, bool fec_only_loss,
                           bool check_5_12_target, uint64_t min_on_time,
                           const char *label) {
  p4_rig_t *pr = p4_create_rig(port, 10ULL * MEDIA_MS, 128U);
  if (pol)
    media_set_policy_pair(&pr->base, pol);
  moq_track_id_t trk = {.type = MOQ_TRACK_VIDEO,
                        .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                        .name = "p4-sustained-vid"};
  media_rig_subscribe_ex(&pr->base, trk, 60U);
  transport_t *tx = pr->base.ep[0].transport;
  transport_t *rx = pr->base.ep[1].transport;
  size_t sym_size = transport_get_datagram_symbol_size(tx);
  uint8_t *buf = malloc(key_k * sym_size);
  assert(buf != NULL);

  transport_stats_t s0, s1, r1;
  assert(transport_get_stats(tx, &s0));
  pr->loss_mode = loss;
  pr->loss_at_rx_fec_only = fec_only_loss;
  pr->measure_active = true;

  const unsigned total_frames = 300U;
  const uint64_t budget_us = 50000U;
  uint64_t offered_bytes = 0U;
  unsigned tx_drop = 0U;

  for (unsigned f = 0; f < total_frames; f++) {
    bool is_key = (f % 30U == 0U);
    size_t f_bytes = (is_key ? key_k : delta_k) * sym_size;
    offered_bytes += f_bytes;
    uint64_t pub_ns = pr->base.net.now_ns;
    p4_stamp_payload(buf, f_bytes, f, pub_ns, pub_ns + budget_us * MEDIA_US);
    p4_arm_hold_timer(pr, f, pub_ns);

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
      p4_sample_queue_peak(pr);
      if (sr == QLINQ_SEND_SENT) {
        media_rig_advance_ns(&pr->base, 0U);
        break;
      }
      if (sr != QLINQ_SEND_WOULD_BLOCK || spent_ms >= interval_ms) {
        tx_drop++;
        break;
      }
      media_rig_step_ms(&pr->base, 1U);
      spent_ms++;
    }
    if (spent_ms < interval_ms)
      media_rig_step_ms(&pr->base, interval_ms - spent_ms);
  }
  media_rig_step_ms(&pr->base, 80U);

  assert(transport_get_stats(tx, &s1));
  assert(transport_get_stats(rx, &r1));
  assert(pr->late_count == 0U && pr->duplicate_count == 0U);
  assert(s1.ep.codec_peak_memory_bytes <= 65536U);
  assert(r1.ep.codec_peak_memory_bytes <= 65536U);

  uint64_t sys_wire = pr->emitted_sys_wire_bytes;
  uint64_t par_wire = pr->emitted_par_wire_bytes;
  double par_pct = sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0;
  (void)s0;
  double tot_ovh =
      offered_bytes
          ? (100.0 * ((double)pr->fwd_udp_bytes - (double)offered_bytes) /
             (double)offered_bytes)
          : 0.0;

  printf("  %-28s | %-10s | par_wire=%5.2f%% tot_ovh=%6.2f%% | "
         "on_time=%3" PRIu64 "/%u (%5.1f%%) tx_drop=%u | codec tx=%zuB "
         "rx=%zuB cache=%zuB\n",
         label, p4_loss_name(loss), par_pct, tot_ovh, pr->on_time_count,
         total_frames, 100.0 * (double)pr->on_time_count / (double)total_frames,
         tx_drop, s1.ep.codec_peak_memory_bytes, r1.ep.codec_peak_memory_bytes,
         s1.ep.recovery_cache_peak_payload_bytes);
  if (check_5_12_target)
    assert(par_pct >= 5.0 && par_pct <= 12.0);
  assert(pr->on_time_count >= min_on_time);

  free(buf);
  p4_destroy_rig(pr);
}

static void test_sustained_video(void) {
  printf("\n=== 3. SUSTAINED VIDEO (300 FRAMES @ 30 FPS, 50 MS BUDGET) ===\n");
  qlinq_repair_policy_t pol10 = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .max_initial_extra_percent = 10U,
                                 .proactive_confidence = 95U};
  p4_loss_mode_t modes[] = {P4_LOSS_NONE, P4_LOSS_RANDOM_2PCT,
                            P4_LOSS_RANDOM_5PCT, P4_LOSS_BURST2_3PCT,
                            P4_LOSS_BURST4_4PCT};
  uint16_t port = 19200;
  const uint64_t min_v1b[5] = {300U, 280U, 235U, 235U, 245U};
  for (size_t i = 0; i < 5U; i++, port += 2U)
    run_video_case(port, 48U, 12U, &pol10, modes[i], true, true, min_v1b[i],
                   "V1b(K=48/12) 10% erasure");
  run_video_case(port, 48U, 12U, &pol10, P4_LOSS_RANDOM_2PCT, false, true, 180U,
                 "V1b(K=48/12) 10% quic-wire");
  port += 2U;
  run_video_case(port, 80U, 12U, &pol10, P4_LOSS_NONE, true, true, 300U,
                 "V1(K=80/12)  10% clean");
  port += 2U;
  run_video_case(port, 40U, 6U, NULL, P4_LOSS_RANDOM_2PCT, true, false, 290U,
                 "V2(K=40/6)   def erasure");
  port += 2U;
  run_video_case(port, 40U, 6U, &pol10, P4_LOSS_RANDOM_2PCT, true, true, 278U,
                 "V2(K=40/6)   10% erasure");
}

/* measure sparse 20 ms audio */
static void run_audio_case(uint16_t port, moq_track_type_t track_type,
                           const qlinq_repair_policy_t *pol,
                           p4_loss_mode_t loss, double min_par_pct,
                           double max_par_pct, const char *label) {
  p4_rig_t *pr = p4_create_rig(port, 10ULL * MEDIA_MS, 64U);
  if (pol)
    media_set_policy_pair(&pr->base, pol);
  moq_track_id_t trk = {.type = track_type,
                        .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                        .name = "p4-sparse-aud"};
  media_rig_subscribe_ex(&pr->base, trk, 60U);
  transport_t *tx = pr->base.ep[0].transport;
  transport_t *rx = pr->base.ep[1].transport;

  transport_stats_t s0, s1, r1;
  assert(transport_get_stats(tx, &s0));
  pr->loss_mode = loss;
  pr->loss_at_rx_fec_only = true;
  pr->measure_active = true;

  const unsigned total_pkts = 500U;
  const uint64_t budget_us = 40000U;
  uint64_t offered_bytes = (uint64_t)total_pkts * 200U;
  uint8_t buf[200];

  for (unsigned i = 0; i < total_pkts; i++) {
    uint64_t pub_ns = pr->base.net.now_ns;
    p4_stamp_payload(buf, sizeof(buf), i, pub_ns,
                     pub_ns + budget_us * MEDIA_US);
    p4_arm_hold_timer(pr, i, pub_ns);
    qlinq_send_result_t sr = media_pub_ex(tx, trk, 0U, i, buf, sizeof(buf),
                                          QLINQ_DEADLINE_FINITE, budget_us);
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(!pr->awaiting_first_wire);
    media_rig_step_ms(&pr->base, 20U);
  }
  media_rig_step_ms(&pr->base, 60U);

  assert(transport_get_stats(tx, &s1));
  assert(transport_get_stats(rx, &r1));
  assert(pr->late_count == 0U && pr->duplicate_count == 0U);
  assert(pr->max_sys_hold_ns == 0U);
  assert(s1.ep.codec_peak_memory_bytes <= 16384U);

  uint64_t sys_wire = pr->emitted_sys_wire_bytes;
  uint64_t par_wire = pr->emitted_par_wire_bytes;
  double par_pct = sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0;
  (void)s0;
  double tot_ovh = 100.0 * ((double)pr->fwd_udp_bytes - (double)offered_bytes) /
                   (double)offered_bytes;

  printf("  %-28s | %-10s | par_wire=%5.1f%% tot_ovh=%5.1f%% | hold=%.2fms | "
         "on_time=%3" PRIu64 "/%u (%5.1f%%) | codec tx=%zuB rx=%zuB\n",
         label, p4_loss_name(loss), par_pct, tot_ovh,
         (double)pr->max_sys_hold_ns / 1e6, pr->on_time_count, total_pkts,
         100.0 * (double)pr->on_time_count / (double)total_pkts,
         s1.ep.codec_peak_memory_bytes, r1.ep.codec_peak_memory_bytes);
  assert(par_pct >= min_par_pct && par_pct <= max_par_pct);

  p4_destroy_rig(pr);
}

static void test_sparse_audio(void) {
  printf("\n=== 4. SPARSE AUDIO (500 X 200B @ 20 MS, 40 MS BUDGET) ===\n");
  qlinq_repair_policy_t pol10 = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .max_initial_extra_percent = 10U,
                                 .proactive_confidence = 95U};
  qlinq_repair_policy_t pol_min1 = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                               QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                               QLINQ_REPAIR_CONFIDENCE,
                                    .min_initial_parity_symbols = 1U,
                                    .max_initial_extra_percent = 100U,
                                    .proactive_confidence = 95U};
  uint16_t port = 19300;
  run_audio_case(port, MOQ_TRACK_AUDIO, NULL, P4_LOSS_RANDOM_2PCT, 0.0, 0.1,
                 "AUDIO(ungrouped) default");
  run_audio_case(port + 2U, MOQ_TRACK_AUDIO, &pol10, P4_LOSS_RANDOM_2PCT, 5.0,
                 12.0, "AUDIO(ungrouped) 10% cap");
  run_audio_case(port + 4U, MOQ_TRACK_AUDIO, &pol_min1, P4_LOSS_RANDOM_2PCT,
                 99.0, 101.0, "AUDIO(ungrouped) min_par=1");
  run_audio_case(port + 6U, MOQ_TRACK_AUDIO, &pol_min1, P4_LOSS_BURST2_3PCT,
                 99.0, 101.0, "AUDIO(ungrouped) min_par=1");
  run_audio_case(port + 8U, MOQ_TRACK_DATA, &pol10, P4_LOSS_RANDOM_2PCT, 5.0,
                 12.0, "DATA(grouped 3ms) 10% cap");
  run_audio_case(port + 10U, MOQ_TRACK_DATA, &pol_min1, P4_LOSS_RANDOM_2PCT,
                 99.0, 105.0, "DATA(grouped 3ms) min_par=1");

  /* sustained 1 ms packet stream (500 x 400B, 40 ms finite budget, 10% cap):
   * verifies K=10 open-block coalescing + cross-block credit + RS recovery */
  {
    p4_rig_t *pr = p4_create_rig(port + 12U, 10ULL * MEDIA_MS, 64U);
    media_set_policy_pair(&pr->base, &pol10);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-sustained-data"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_t *rx = pr->base.ep[1].transport;
    transport_stats_t s0, s1, r1;
    assert(transport_get_stats(tx, &s0));
    pr->loss_mode = P4_LOSS_RANDOM_2PCT;
    pr->loss_at_rx_fec_only = true;
    pr->measure_active = true;

    uint8_t pkt[400];
    uint64_t grp_dl_ns = 0U;
    for (unsigned i = 0; i < 500U; i++) {
      uint64_t pub_ns = pr->base.net.now_ns;
      if (tx->pending_group.size == 0U || grp_dl_ns <= pub_ns + MEDIA_MS)
        grp_dl_ns = pub_ns + 40ULL * MEDIA_MS;
      uint64_t rem_us = (grp_dl_ns - pub_ns) / MEDIA_US;
      p4_stamp_payload(pkt, sizeof(pkt), i, pub_ns, grp_dl_ns);
      p4_arm_hold_timer(pr, i, pub_ns);
      qlinq_send_result_t sr = media_pub_ex(tx, trk, 0U, i, pkt, sizeof(pkt),
                                            QLINQ_DEADLINE_FINITE, rem_us);
      assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
      media_rig_advance_ns(&pr->base, 0U);
      assert(!pr->awaiting_first_wire);
      media_rig_step_ms(&pr->base, 1U);
    }
    media_rig_step_ms(&pr->base, 40U);
    assert(transport_get_stats(tx, &s1));
    assert(transport_get_stats(rx, &r1));
    assert(pr->late_count == 0U && pr->duplicate_count == 0U);
    assert(pr->max_sys_hold_ns == 0U);

    uint64_t sys_wire = pr->emitted_sys_wire_bytes;
    uint64_t par_wire = pr->emitted_par_wire_bytes;
    double par_pct =
        sys_wire ? (100.0 * (double)par_wire / (double)sys_wire) : 0.0;
    (void)s0;
    printf("  %-28s | %-10s | par_wire=%5.1f%% rec_recov=%" PRIu64
           " | hold=%.2fms | on_time=%3" PRIu64 "/500 (%5.1f%%)\n",
           "DATA(1ms pkt) 10% cap", "rand 2%", par_pct,
           r1.ep.fec_objects_recovered, (double)pr->max_sys_hold_ns / 1e6,
           pr->on_time_count, 100.0 * (double)pr->on_time_count / 500.0);
    fflush(stdout);
    assert(par_pct >= 5.0 && par_pct <= 12.0);
    assert(r1.ep.fec_objects_recovered >= 1U && pr->on_time_count >= 490U);
    p4_destroy_rig(pr);
  }
}

static unsigned p4_run_vbr_gop_trial(uint16_t port, uint64_t owd_ms,
                                     p4_loss_mode_t loss, int mode,
                                     uint32_t seed, unsigned *out_playable,
                                     double *out_fec_pct) {
  p4_rig_t *pr = p4_create_rig_cc(port, owd_ms * MEDIA_MS, 0U, QLINQ_CC_BBR);
  moq_track_id_t trk = transport_test_track(
      MOQ_TRACK_VIDEO, mode == 0 ? 0U : MOQ_TRACK_FLAG_FEC_ENABLED, "p4-vbr");
  if (mode == 2) {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 25U,
                                 .reactive_repair = false};
    media_set_policy_pair(&pr->base, &pol);
  } else if (mode == 3) {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 25U,
                                 .reactive_repair = true};
    media_set_policy_pair(&pr->base, &pol);
  }
  media_rig_subscribe_ex(&pr->base, trk, (unsigned)(owd_ms * 3U + 15U));
  size_t sym = transport_connection_datagram_symbol_size(pr->base.ep[0].conn);
  if (sym == 0U || sym > 1200U)
    sym = 1200U;
  uint8_t *buf = malloc(40U * sym);
  assert(buf != NULL);

  /* warm BBR cwnd before enabling full QUIC-wire loss */
  for (unsigned w = 0U; w < 6U; w++) {
    p4_stamp_payload(buf, 12U * sym, 0U, pr->base.net.now_ns,
                     pr->base.net.now_ns + 100ULL * MEDIA_MS);
    (void)media_pub_ex(pr->base.ep[0].transport, trk, 0U, w, buf, 12U * sym,
                       QLINQ_DEADLINE_FINITE, 100000U);
    media_rig_step_ms(&pr->base, 15U);
  }
  media_rig_step_ms(&pr->base, (unsigned)(owd_ms * 2U + 20U));
  memset(pr->seen_seq, 0, sizeof(pr->seen_seq));
  pr->on_time_count = 0U;
  pr->late_count = 0U;
  pr->duplicate_count = 0U;

  transport_stats_t s0, s1;
  assert(transport_get_stats(pr->base.ep[0].transport, &s0));
  pr->loss_mode = loss;
  pr->loss_at_rx_fec_only = false;
  pr->loss_rng = seed;
  pr->measure_active = true;

  const unsigned n_frames = 150U;
  const unsigned gop_len = 30U;
  for (unsigned f = 0U; f < n_frames; f++) {
    bool kf = (f % gop_len) == 0U;
    size_t k = kf ? 36U : (10U + (f % 5U));
    uint64_t pub_ns = pr->base.net.now_ns;
    p4_stamp_payload(buf, k * sym, f, pub_ns, pub_ns + 50ULL * MEDIA_MS);
    moq_object_t obj = media_make_obj(trk, 1U + f / gop_len, f % gop_len, buf,
                                      k * sym, QLINQ_DEADLINE_FINITE, 50000U);
    obj.is_keyframe = kf;
    obj.priority = kf ? 2U : 1U;
    for (unsigned ms = 0U; ms < 33U; ms++) {
      uint64_t el_us = (pr->base.net.now_ns - pub_ns) / MEDIA_US;
      if (el_us < 50000ULL) {
        obj.deadline_budget_us = 50000ULL - el_us;
        if (transport_publish_ex(pr->base.ep[0].transport, &obj) ==
            QLINQ_SEND_SENT) {
          media_rig_step_ms(&pr->base, 33U - ms);
          break;
        }
      } else {
        media_rig_step_ms(&pr->base, 33U - ms);
        break;
      }
      media_rig_step_ms(&pr->base, 1U);
    }
    if ((f % 3U) != 2U)
      media_rig_step_ms(&pr->base, 1U);
  }
  media_rig_step_ms(&pr->base, (unsigned)(owd_ms * 3U + 60U));
  assert(pr->late_count == 0U && pr->duplicate_count == 0U);

  unsigned playable = 0U;
  for (unsigned g = 0U; g < n_frames / gop_len; g++) {
    bool ok = true;
    for (unsigned j = 0U; j < gop_len; j++) {
      if (!pr->seen_seq[g * gop_len + j])
        ok = false;
      if (ok)
        playable++;
    }
  }
  assert(transport_get_stats(pr->base.ep[0].transport, &s1));
  if (out_playable)
    *out_playable = playable;
  if (out_fec_pct) {
    *out_fec_pct = pr->emitted_sys_wire_bytes
                       ? 100.0 * (double)pr->emitted_par_wire_bytes /
                             (double)pr->emitted_sys_wire_bytes
                       : 0.0;
  }
  (void)s0;
  unsigned on_time = (unsigned)pr->on_time_count;
  free(buf);
  p4_destroy_rig(pr);
  return on_time;
}

static void test_added_value_and_stress(void) {
  printf("\n=== 5. END-TO-END ADDED VALUE & STRESS GATES ===\n");

  /* 5a. 35ms OWD (70ms RTT > 50ms budget: NACK impossible) VBR GOP video
   * aggregated across 3 deterministic seeds (450 frames = 15 GOPs) */
  const uint32_t seeds[3] = {0x10203040U, 0x55667788U, 0x99aabbccU};
  unsigned unc_fr = 0U, rs_fr = 0U, unc_play = 0U, rs_play = 0U;
  double rs_fec_sum = 0.0;
  for (unsigned s = 0U; s < 3U; s++) {
    unsigned up = 0U, rp = 0U;
    double uf = 0.0, rf = 0.0;
    unc_fr += p4_run_vbr_gop_trial((uint16_t)(19400U + s * 4U), 35U,
                                   P4_LOSS_RANDOM_2PCT, 0, seeds[s], &up, &uf);
    rs_fr += p4_run_vbr_gop_trial((uint16_t)(19402U + s * 4U), 35U,
                                  P4_LOSS_RANDOM_2PCT, 2, seeds[s], &rp, &rf);
    unc_play += up;
    rs_play += rp;
    rs_fec_sum += rf;
  }
  double rs_fec = rs_fec_sum / 3.0;
  printf("  35ms OWD VBR 2%% QUIC loss (3 seeds): uncoded=%u/450 (GOP %u/450)"
         " -> RS-10%%=%u/450 (GOP %u/450, fec=%.2f%%)\n",
         unc_fr, unc_play, rs_fr, rs_play, rs_fec);
  assert(rs_fec >= 5.0 && rs_fec <= 12.0);
  assert(rs_fr >= 425U && rs_fr > unc_fr + 45U);
  assert(rs_play >= 270U && rs_play >= unc_play * 3U);

  /* 5b. 10ms OWD hybrid gate-2 + NACK vs uncoded across 3 seeds (450 frames) */
  unsigned unc10_fr = 0U, hyb_fr = 0U, unc10_play = 0U, hyb_play = 0U;
  double hyb_fec_sum = 0.0;
  for (unsigned s = 0U; s < 3U; s++) {
    unsigned up = 0U, hp = 0U;
    double uf = 0.0, hf = 0.0;
    unc10_fr +=
        p4_run_vbr_gop_trial((uint16_t)(19420U + s * 4U), 10U,
                             P4_LOSS_RANDOM_2PCT, 0, seeds[s], &up, &uf);
    hyb_fr += p4_run_vbr_gop_trial((uint16_t)(19422U + s * 4U), 10U,
                                   P4_LOSS_RANDOM_2PCT, 3, seeds[s], &hp, &hf);
    unc10_play += up;
    hyb_play += hp;
    hyb_fec_sum += hf;
  }
  double hyb_fec = hyb_fec_sum / 3.0;
  printf("  10ms OWD VBR 2%% QUIC loss (3 seeds): uncoded=%u/450 (GOP %u/450)"
         " -> Hybrid=%u/450 (GOP %u/450, fec=%.2f%%)\n",
         unc10_fr, unc10_play, hyb_fr, hyb_play, hyb_fec);
  assert(hyb_fr >= 425U && hyb_fr > unc10_fr + 45U);
  assert(hyb_play >= 255U && hyb_play >= unc10_play * 3U && hyb_fec <= 8.0);

  /* 5c. mid-stream MTU oscillation (1472 <-> 1200) under 2% QUIC-wire loss */
  {
    p4_rig_t *pr = p4_create_rig_cc(19440, 10ULL * MEDIA_MS, 0U, QLINQ_CC_BBR);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_MAX_EXTRA |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .max_extra_percent = 50U,
                                 .reactive_repair = true};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "p4-mtu-osc");
    media_rig_subscribe_ex(&pr->base, trk, 40U);
    pr->loss_mode = P4_LOSS_RANDOM_2PCT;
    pr->loss_at_rx_fec_only = false;
    pr->measure_active = true;

    uint8_t pay[900];
    for (unsigned i = 0U; i < 200U; i++) {
      if (i % 15U == 7U) {
        size_t mtu = ((i / 15U) % 2U == 0U) ? 1200U : 1472U;
        assert(quicly_set_max_udp_payload_size(pr->base.ep[0].conn->quic,
                                               mtu) == 0);
      }
      size_t sz = 250U + (i * 53U) % 600U;
      uint64_t pns = pr->base.net.now_ns;
      p4_stamp_payload(pay, sz, i, pns, pns + 45ULL * MEDIA_MS);
      for (unsigned r = 0U; r < 5U; r++) {
        qlinq_send_result_t sr =
            media_pub_ex(pr->base.ep[0].transport, trk, 0U, i, pay, sz,
                         QLINQ_DEADLINE_FINITE, 45000U);
        if (sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED)
          break;
        media_rig_step_ms(&pr->base, 1U);
      }
      media_rig_step_ms(&pr->base, 1U);
    }
    assert(quicly_set_max_udp_payload_size(pr->base.ep[0].conn->quic, 1472U) ==
           0);
    for (unsigned r = 0U; r < 40U; r++) {
      if (transport_publish_flush(pr->base.ep[0].transport))
        break;
      media_rig_step_ms(&pr->base, 1U);
    }
    media_rig_step_ms(&pr->base, 60U);
    transport_stats_t rx_st;
    assert(transport_get_stats(pr->base.ep[1].transport, &rx_st));
    printf("  MTU oscillation (1472<->1200, 2%% loss): on_time=%" PRIu64
           "/200 late=%" PRIu64 " dup=%" PRIu64 " malformed=%" PRIu64 "\n",
           pr->on_time_count, pr->late_count, pr->duplicate_count,
           rx_st.ep.malformed_datagrams);
    assert(pr->late_count == 0U && pr->duplicate_count == 0U &&
           rx_st.ep.malformed_datagrams == 0U && pr->on_time_count >= 194U);
    p4_destroy_rig(pr);
  }

#if QUICLY_HAVE_FLEXICAST
  /* 5d. native multicast 2-subscriber 10% parity credit */
  {
    media_fc3_rig_t *fc =
        media_fc3_create(19442, 8ULL * MEDIA_MS, true, 44298, false);
    moq_track_id_t trk = transport_test_track(
        MOQ_TRACK_AUDIO, MOQ_TRACK_FLAG_FEC_ENABLED, "p4-mcast-credit");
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
      p4_stamp_payload(pay, sizeof(pay), i, fc->net.now_ns,
                       fc->net.now_ns + 40ULL * MEDIA_MS);
      moq_object_t obj = media_make_obj(trk, 0U, i, pay, sizeof(pay),
                                        QLINQ_DEADLINE_FINITE, 40000U);
      assert(transport_publish_ex(fc->ep[0].transport, &obj) ==
             QLINQ_SEND_SENT);
      for (unsigned m = 0U; m < 10U; m++)
        sim_advance(&fc->net, MEDIA_MS);
    }
    for (unsigned m = 0U; m < 40U; m++)
      sim_advance(&fc->net, MEDIA_MS);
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
  printf("\n=== 6. PHASE 4 REVIEW REGRESSION SUITE ===\n");

  /* 6a (P1 #1): short-lived record cannot retire a later record in block */
  {
    p4_rig_t *pr = p4_create_rig(19500, 10ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-open-retire"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_t *rx = pr->base.ep[1].transport;
    pr->measure_active = true;
    pr->drop_specific_seq_once = true;
    pr->drop_target_seq = 1U;

    uint8_t r_short[600], r_long[600];
    uint64_t t0 = pr->base.net.now_ns;
    p4_stamp_payload(r_short, sizeof(r_short), 0U, t0,
                     t0 + 11500ULL * MEDIA_US);
    assert(media_pub_ex(tx, trk, 0U, 0U, r_short, sizeof(r_short),
                        QLINQ_DEADLINE_FINITE, 11500U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    media_rig_step_ms(&pr->base, 1U);

    uint64_t t1 = pr->base.net.now_ns;
    p4_stamp_payload(r_long, sizeof(r_long), 1U, t1, t1 + 45ULL * MEDIA_MS);
    qlinq_send_result_t sr1 = media_pub_ex(
        tx, trk, 0U, 1U, r_long, sizeof(r_long), QLINQ_DEADLINE_FINITE, 45000U);
    assert(sr1 == QLINQ_SEND_BUFFERED || sr1 == QLINQ_SEND_SENT);
    media_rig_step_ms(&pr->base, 25U);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(pr->dropped_specific_seq);
    assert(pr->seen_seq[1] && pr->late_count == 0U);
    assert(rx_st.ep.fec_objects_recovered >= 1U);
    printf("  6a. short-lived open-block isolation: seq1_recovered=%d "
           "late=%" PRIu64 "\n",
           pr->seen_seq[1] ? 1 : 0, pr->late_count);
    p4_destroy_rig(pr);
  }

  /* 6b (P1 #2): extra parity trimmed against horizon so next frame fits */
  {
    p4_rig_t *pr = p4_create_rig(19502, 15ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol10 = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                              QLINQ_REPAIR_CONFIDENCE,
                                   .max_initial_extra_percent = 10U,
                                   .proactive_confidence = 95U};
    media_set_policy_pair(&pr->base, &pol10);
    moq_track_id_t trk = {.type = MOQ_TRACK_AUDIO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-crowd"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    uint8_t frm[1100];
    for (unsigned w = 0U; w < 9U; w++) {
      uint64_t tw = pr->base.net.now_ns;
      p4_stamp_payload(frm, sizeof(frm), w, tw, tw + 80ULL * MEDIA_MS);
      assert(media_pub_ex(tx, trk, 0U, w, frm, sizeof(frm),
                          QLINQ_DEADLINE_FINITE, 80000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(&pr->base, 10U);
    }
    media_rig_step_ms(&pr->base, 40U);
    assert(transport_mock_path_state(tx, 0, 150U, 15.0f, 0.05f));

    memset(pr->seen_seq, 0, sizeof(pr->seen_seq));
    pr->on_time_count = 0U;
    pr->late_count = 0U;
    pr->emitted_sys_syms = 0U;
    pr->emitted_par_syms = 0U;
    pr->measure_active = true;

    uint64_t ta = pr->base.net.now_ns;
    p4_stamp_payload(frm, sizeof(frm), 100U, ta, ta + 24ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 100U, frm, sizeof(frm),
                        QLINQ_DEADLINE_FINITE, 24000U) == QLINQ_SEND_SENT);
    media_rig_advance_ns(&pr->base, 0U);
    assert(pr->emitted_sys_syms == 1U && pr->emitted_par_syms == 0U);

    uint64_t tb = pr->base.net.now_ns;
    p4_stamp_payload(frm, sizeof(frm), 101U, tb, tb + 24ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 101U, frm, sizeof(frm),
                        QLINQ_DEADLINE_FINITE, 24000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(&pr->base, 30U);
    assert(pr->seen_seq[100] && pr->seen_seq[101] && pr->late_count == 0U);
    printf("  6b. horizon parity trim avoids crowding: par_emitted=%" PRIu64
           " frames_on_time=%" PRIu64 "/2\n",
           pr->emitted_par_syms, pr->on_time_count);
    p4_destroy_rig(pr);
  }

  /* 6c (P2 #1): trimmed parity gated on QLINQ_WIRE_CAP_TRIMMED_PARITY */
  {
    p4_rig_t *pr = p4_create_rig(19504, 10ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-cap"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_t *rx = pr->base.ep[1].transport;
    transport_conn_t *tx_conn = transport_connection_at(tx, 0);
    assert((tx_conn->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY) != 0U);

    pr->measure_active = true;
    uint8_t rec[200];
    uint64_t t0 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 0U, t0, t0 + 40ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 0U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(transport_publish_flush(tx));
    media_rig_advance_ns(&pr->base, 0U);
    uint16_t trimmed_wlen = pr->last_emitted_par_wire_payload;
    assert(trimmed_wlen == 200U + QLINQ_WIRE_SYMBOL_FRAME_SIZE);

    tx_conn->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
    t0 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 1U, t0, t0 + 40ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 1U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(transport_publish_flush(tx));
    media_rig_step_ms(&pr->base, 20U);
    uint16_t legacy_wlen = pr->last_emitted_par_wire_payload;
    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(legacy_wlen == 0U && rx_st.ep.malformed_datagrams == 0U);
    assert(pr->on_time_count == 2U);
    printf("  6c. capability-gated parity: v4_cap_wlen=%u legacy_peer_wlen=%u "
           "malformed=%" PRIu64 "\n",
           trimmed_wlen, legacy_wlen, rx_st.ep.malformed_datagrams);
    p4_destroy_rig(pr);
  }

  /* 6d (P2 #2): reverse-path congestion suppresses futile NACKs at gate 4 */
  {
    p4_rig_t *pr = p4_create_rig(19506, 10ULL * MEDIA_MS, 64U);
    pr->base.fwd_delay_ns = 10ULL * MEDIA_MS;
    pr->base.rev_delay_ns = 45ULL * MEDIA_MS;
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE |
                                            QLINQ_REPAIR_REACTIVE,
                                 .proactive_confidence = 0U,
                                 .reactive_repair = true};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-rev-nack"};
    media_rig_subscribe_ex(&pr->base, trk, 120U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_t *rx = pr->base.ep[1].transport;

    uint8_t warm[400];
    for (unsigned w = 0U; w < 20U; w++) {
      uint64_t tw = pr->base.net.now_ns;
      p4_stamp_payload(warm, sizeof(warm), w, tw, tw + 200ULL * MEDIA_MS);
      assert(media_pub_ex(tx, trk, 0U, w, warm, sizeof(warm),
                          QLINQ_DEADLINE_FINITE, 200000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(&pr->base, 20U);
    }
    media_rig_step_ms(&pr->base, 80U);

    transport_stats_t rx0, rx1;
    assert(transport_get_stats(rx, &rx0));
    pr->measure_active = true;
    pr->drop_specific_seq_once = true;
    pr->drop_target_seq = 50U;

    uint8_t big[2800];
    uint64_t tp = pr->base.net.now_ns;
    p4_stamp_payload(big, sizeof(big), 50U, tp, tp + 50ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 1U, 0U, big, sizeof(big),
                        QLINQ_DEADLINE_FINITE, 50000U) == QLINQ_SEND_SENT);
    media_rig_step_ms(&pr->base, 80U);
    assert(transport_get_stats(rx, &rx1));
    uint64_t nacks_sent =
        rx1.ep.repair_requests_sent - rx0.ep.repair_requests_sent;
    uint64_t nacks_supp = rx1.ep.nacks_suppressed_by_deadline -
                          rx0.ep.nacks_suppressed_by_deadline;
    assert(pr->dropped_specific_seq);
    assert(nacks_sent == 0U && nacks_supp >= 1U);
    printf("  6d. reverse-congestion Gate-4 NACK suppression: nacks=%" PRIu64
           " suppressed=%" PRIu64 "\n",
           nacks_sent, nacks_supp);
    p4_destroy_rig(pr);
  }

  /* 6e (P2 #3): parity credit respects gate-2 reactive-repair suppression */
  {
    p4_rig_t *pr = p4_create_rig(19508, 10ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                            QLINQ_REPAIR_CONFIDENCE |
                                            QLINQ_REPAIR_REACTIVE,
                                 .max_initial_extra_percent = 10U,
                                 .proactive_confidence = 95U,
                                 .reactive_repair = true};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = {.type = MOQ_TRACK_AUDIO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-gate2-credit"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    pr->measure_active = true;

    uint8_t pkt[200];
    for (unsigned i = 0U; i < 30U; i++) {
      uint64_t tp = pr->base.net.now_ns;
      p4_stamp_payload(pkt, sizeof(pkt), i, tp, tp + 250ULL * MEDIA_MS);
      assert(media_pub_ex(tx, trk, 0U, i, pkt, sizeof(pkt),
                          QLINQ_DEADLINE_FINITE, 250000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(&pr->base, 10U);
    }
    media_rig_step_ms(&pr->base, 40U);
    transport_stats_t tx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(pr->emitted_sys_syms == 30U && pr->emitted_par_syms == 0U);
    assert(tx_st.ep.proactive_parity_symbols_sent == 0U);
    assert(pr->on_time_count == 30U);
    printf("  6e. Gate-2 reactive-viable suppresses credit parity: "
           "sys=%" PRIu64 " proactive_par=%" PRIu64 "\n",
           pr->emitted_sys_syms, pr->emitted_par_syms);
    p4_destroy_rig(pr);
  }

  /* 6f (P2 #4): variable-size records hit 5-12% actual wire-byte target */
  for (unsigned rev = 0U; rev < 2U; rev++) {
    p4_rig_t *pr =
        p4_create_rig((uint16_t)(19510U + 2U * rev), 10ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol10 = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                              QLINQ_REPAIR_CONFIDENCE,
                                   .max_initial_extra_percent = 10U,
                                   .proactive_confidence = 95U};
    media_set_policy_pair(&pr->base, &pol10);
    moq_track_id_t trk = {.type = MOQ_TRACK_AUDIO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-varsize"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    pr->measure_active = true;

    uint8_t buf[1150];
    for (unsigned i = 0U; i < 200U; i++) {
      bool big = rev == 0U ? ((i % 10U) == 9U) : ((i % 10U) == 0U);
      size_t sz = big ? 1150U : 60U;
      uint64_t tp = pr->base.net.now_ns;
      p4_stamp_payload(buf, sz, i, tp, tp + 40ULL * MEDIA_MS);
      assert(media_pub_ex(tx, trk, 0U, i, buf, sz, QLINQ_DEADLINE_FINITE,
                          40000U) == QLINQ_SEND_SENT);
      media_rig_step_ms(&pr->base, 5U);
    }
    media_rig_step_ms(&pr->base, 40U);
    double pct = 100.0 * (double)pr->emitted_par_wire_bytes /
                 (double)pr->emitted_sys_wire_bytes;
    printf("  6f. variable-size 9x60B+1x1150B (%s): par_wire=%.2f%% "
           "(%" PRIu64 "/%" PRIu64 " B)\n",
           rev == 0U ? "small-first" : "large-first", pct,
           pr->emitted_par_wire_bytes, pr->emitted_sys_wire_bytes);
    assert(pct >= 8.0 && pct <= 11.5 && pr->on_time_count == 200U);
    p4_destroy_rig(pr);
  }

  /* 6g (P2 #5 & #6): 3ms close timer preserved under 10% policy, clamped early
   * on asymmetric 25ms fwd / 5ms rev link */
  {
    p4_rig_t *pr = p4_create_rig(19514, 10ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol10 = {.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA |
                                              QLINQ_REPAIR_CONFIDENCE,
                                   .max_initial_extra_percent = 10U,
                                   .proactive_confidence = 95U};
    media_set_policy_pair(&pr->base, &pol10);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-3ms-cap"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    uint8_t rec[200];
    uint64_t t0 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 0U, t0, t0 + 60ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 0U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 60000U) == QLINQ_SEND_BUFFERED);
    media_rig_step_ms(&pr->base, 2U);
    assert(tx->pending_group.size > 0U);
    media_rig_step_ms(&pr->base, 1U);
    assert(tx->pending_group.size == 0U);
    p4_destroy_rig(pr);
  }
  {
    p4_rig_t *pr = p4_create_rig(19516, 15ULL * MEDIA_MS, 64U);
    pr->base.fwd_delay_ns = 25ULL * MEDIA_MS;
    pr->base.rev_delay_ns = 5ULL * MEDIA_MS;
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-asym-close"};
    media_rig_subscribe_ex(&pr->base, trk, 90U);
    transport_t *tx = pr->base.ep[0].transport;
    transport_t *rx = pr->base.ep[1].transport;

    uint8_t rec[200];
    for (unsigned w = 0U; w < 12U; w++) {
      uint64_t tw = pr->base.net.now_ns;
      p4_stamp_payload(rec, sizeof(rec), w, tw, tw + 90ULL * MEDIA_MS);
      assert(media_pub_ex(tx, trk, 0U, w, rec, sizeof(rec),
                          QLINQ_DEADLINE_FINITE,
                          90000U) == QLINQ_SEND_BUFFERED);
      media_rig_step_ms(&pr->base, 15U);
    }
    media_rig_step_ms(&pr->base, 60U);

    memset(pr->seen_seq, 0, sizeof(pr->seen_seq));
    pr->on_time_count = 0U;
    pr->late_count = 0U;
    pr->measure_active = true;
    pr->drop_specific_seq_once = true;
    pr->drop_target_seq = 99U;

    uint64_t t0 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 99U, t0, t0 + 27ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 1U, 0U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 27000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(tx->pending_group.size == 0U);
    media_rig_step_ms(&pr->base, 27U);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(pr->dropped_specific_seq);
    assert(pr->seen_seq[99] && pr->on_time_count == 1U && pr->late_count == 0U);
    assert(rx_st.ep.fec_objects_recovered >= 1U);
    printf("  6g. 3ms T_block cap + asymmetric 25/5ms early close: "
           "recovered_on_time=%" PRIu64 " late=%" PRIu64 "\n",
           pr->on_time_count, pr->late_count);
    p4_destroy_rig(pr);
  }

  /* 6h (sign-off): hold timer ignores earlier records/control packets and
   * par_wire excludes symbols expired before wire emission */
  {
    p4_rig_t *pr = p4_create_rig(19518, 10ULL * MEDIA_MS, 64U);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                            QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                 .min_initial_parity_symbols = 1U,
                                 .max_initial_extra_percent = 100U};
    media_set_policy_pair(&pr->base, &pol);
    moq_track_id_t trk = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p4-reg-signoff"};
    media_rig_subscribe_ex(&pr->base, trk, 60U);
    transport_t *tx = pr->base.ep[0].transport;
    pr->measure_active = true;

    /* arm hold timer for future seq=77, then emit seq=0 + BLOCK_FRONTIER +
     * parity; timer must NOT stop on seq=0 or control UDP packets */
    uint8_t rec[200];
    uint64_t t0 = pr->base.net.now_ns;
    p4_arm_hold_timer(pr, 77U, t0);
    p4_stamp_payload(rec, sizeof(rec), 0U, t0, t0 + 40ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 0U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_flush(tx));
    media_rig_step_ms(&pr->base, 5U);
    assert(pr->fwd_udp_pkts >= 2U && pr->awaiting_first_wire);

    /* now publish seq=77; timer stops only when seq=77's first sys departs */
    uint64_t t77 = pr->base.net.now_ns;
    p4_stamp_payload(rec, sizeof(rec), 77U, t77, t77 + 40ULL * MEDIA_MS);
    assert(media_pub_ex(tx, trk, 0U, 1U, rec, sizeof(rec),
                        QLINQ_DEADLINE_FINITE, 40000U) == QLINQ_SEND_BUFFERED);
    media_rig_advance_ns(&pr->base, 0U);
    assert(!pr->awaiting_first_wire && pr->max_sys_hold_ns == 5ULL * MEDIA_MS);

    /* block socket until seq=77's deferred parity expires before wire */
    uint64_t par_before = pr->emitted_par_syms;
    pr->base.nodes[0].blocked = true;
    assert(transport_publish_flush(tx));
    media_rig_step_ms(&pr->base, 45U);
    pr->base.nodes[0].blocked = false;
    media_rig_step_ms(&pr->base, 10U);
    transport_stats_t tx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(tx_st.ep.publish_expired_before_wire >= 1U);
    assert(pr->emitted_par_syms == par_before);
    printf("  6h. sign-off specific-record hold & pre-wire expiry exclusion: "
           "expired_pre_wire=%" PRIu64 " extra_par_counted=%" PRIu64 "\n",
           tx_st.ep.publish_expired_before_wire,
           pr->emitted_par_syms - par_before);
    p4_destroy_rig(pr);
  }
}

int main(void) {
  test_immediate_systematic_emission();
  test_single_80sym_frame();
  test_sustained_video();
  test_sparse_audio();
  test_added_value_and_stress();
  test_review_regressions();
  printf("\n===PHASE 4 RS BASELINE OK===\n");
  return 0;
}
