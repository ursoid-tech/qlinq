/* phase 3 gate tests: stage-specific deadlines, asymmetric OWD, regime switch,
 * mixed-deadline coalescing, fast gap NACKs, BDP limiters, and EDF staging */
#include "qlinq_fixture.h"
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

#define P3_MS UINT64_C(1000000)
#define P3_US UINT64_C(1000)
#define P3_MAX_RECORDS 5000U
#define P3_MAX_PKT 2048U

typedef struct p3_capture p3_capture_t;
typedef struct p3_rig p3_rig_t;

typedef bool (*p3_filter_fn)(p3_rig_t *rig, const qlinq_wire_fec_header_t *hdr,
                             ptls_iovec_t payload);

struct p3_capture {
  quicly_receive_datagram_frame_t cb;
  p3_rig_t *rig;
};

typedef struct {
  uint8_t bytes[P3_MAX_PKT];
  size_t len;
} p3_saved_dgram_t;

struct p3_rig {
  sim_network_t net;
  sim_node_t nodes[2];
  fixture_endpoint_t ep[2];
  p3_capture_t rx_hook;
  quicly_receive_datagram_frame_t *orig_rx_cb;
  p3_filter_fn filter;
  void *filter_ctx;

  uint64_t fwd_delay_ns;
  uint64_t rev_delay_ns;
  uint64_t extra_fwd_queue_ns;
  int64_t rx_clock_skew_ns;

  size_t delivered_count;
  size_t delivered_sizes[P3_MAX_RECORDS];
  uint8_t *delivered_copy[P3_MAX_RECORDS];
  uint64_t delivered_oids[P3_MAX_RECORDS];
  uint64_t delivered_gids[P3_MAX_RECORDS];
  uint64_t delivered_at_ns[P3_MAX_RECORDS];
  size_t lost_events;
};

static uint64_t rig_node_time_ns(const p3_rig_t *rig, size_t node_idx) {
  if (node_idx == 1 && rig->rx_clock_skew_ns != 0)
    return (uint64_t)((int64_t)rig->net.now_ns + rig->rx_clock_skew_ns);
  return rig->net.now_ns;
}

static ssize_t p3_sim_send(void *context, const transport_drive_path_t *path,
                           const struct sockaddr *source,
                           const struct sockaddr *destination, socklen_t len,
                           uint32_t ifindex, uint8_t ecn, size_t gso,
                           const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  p3_rig_t *rig =
      (p3_rig_t *)((uint8_t *)node -
                   (node == &((p3_rig_t *)((uint8_t *)node -
                                           offsetof(p3_rig_t, nodes[0])))
                                 ->nodes[0]
                        ? 0
                        : 0));
  /* recover rig pointer cleanly from network->nodes[0] */
  rig = (p3_rig_t *)((uint8_t *)node->network - offsetof(p3_rig_t, net));
  bool is_fwd = (node == &rig->nodes[0]);
  rig->net.delay_ns = is_fwd ? (rig->fwd_delay_ns + rig->extra_fwd_queue_ns)
                             : rig->rev_delay_ns;

  /* sim_send asserts transport_drive_time with net->now_ns; align node clock
   * temporarily if skewed so sim_send's reentrancy assertion holds */
  uint64_t saved_now = rig->net.now_ns;
  if (!is_fwd && rig->rx_clock_skew_ns != 0) {
    /* shift due_ns back after sim_send so wire transit time uses net.now_ns */
    size_t prev_seq = rig->net.sequence;
    rig->net.now_ns = rig_node_time_ns(rig, 1);
    ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                          gso, datagrams, count);
    rig->net.now_ns = saved_now;
    for (size_t i = 0; i < SIM_PACKETS; i++) {
      if (rig->net.packets[i].active &&
          rig->net.packets[i].sequence > prev_seq) {
        rig->net.packets[i].due_ns =
            (uint64_t)((int64_t)rig->net.packets[i].due_ns -
                       rig->rx_clock_skew_ns);
      }
    }
    return rc;
  }
  return sim_send(context, path, source, destination, len, ifindex, ecn, gso,
                  datagrams, count);
}

static void rig_advance_ns(p3_rig_t *rig, uint64_t delta_ns) {
  sim_network_t *net = &rig->net;
  net->now_ns += delta_ns;
  for (size_t n = 0; n < net->nodes_count; n++) {
    if (net->nodes[n]->transport)
      assert(transport_drive_time(net->nodes[n]->transport,
                                  rig_node_time_ns(rig, n)));
  }
  for (size_t serviced = 0; serviced < SIM_PACKETS; serviced++) {
    size_t slot = SIM_PACKETS;
    uint64_t order = net->reorder ? 0 : UINT64_MAX;
    for (size_t i = 0; i < SIM_PACKETS; i++) {
      if (net->packets[i].active && net->packets[i].due_ns <= net->now_ns) {
        uint64_t seq = net->packets[i].sequence;
        if ((net->reorder && seq > order) || (!net->reorder && seq < order)) {
          slot = i;
          order = seq;
        }
      }
    }
    if (slot == SIM_PACKETS)
      break;
    sim_packet_t *p = &net->packets[slot];
    bool accepted =
        p->target->transport &&
        transport_drive_receive(p->target->transport, p->path_id, p->data,
                                p->size, &p->source, &p->destination,
                                p->interface_index, p->ecn);
    if (accepted)
      net->delivered++;
    else
      net->dropped++;
    net->count--;
    net->bytes -= p->size;
    memset(p, 0, sizeof(*p));
  }
  for (size_t n = 0; n < net->nodes_count; n++) {
    if (net->nodes[n]->transport)
      assert(transport_drive_tick(net->nodes[n]->transport,
                                  rig_node_time_ns(rig, n)));
  }
}

static void rig_step_ms(p3_rig_t *rig, unsigned ms) {
  for (unsigned i = 0; i < ms; i++)
    rig_advance_ns(rig, P3_MS);
}

static void record_delivery(p3_rig_t *rig, uint64_t group_id,
                            uint64_t object_id, const uint8_t *data,
                            size_t size) {
  assert(rig->delivered_count < P3_MAX_RECORDS);
  size_t idx = rig->delivered_count++;
  rig->delivered_gids[idx] = group_id;
  rig->delivered_oids[idx] = object_id;
  rig->delivered_sizes[idx] = size;
  rig->delivered_at_ns[idx] = rig->net.now_ns;
  if (idx < 256U) {
    rig->delivered_copy[idx] = malloc(size ? size : 1U);
    assert(rig->delivered_copy[idx] != NULL);
    if (size > 0)
      memcpy(rig->delivered_copy[idx], data, size);
  }
}

static void on_rig_event(void *user_data, const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  p3_rig_t *rig =
      (p3_rig_t *)((uint8_t *)ep - (ep->server ? offsetof(p3_rig_t, ep[0])
                                               : offsetof(p3_rig_t, ep[1])));
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    record_delivery(rig, ev->object.group_id, ev->object.object_id,
                    ev->object.data, ev->object.size);
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    rig->lost_events++;
    return;
  }
  fixture_event(ep, ev);
}

static void on_intercept_datagram(quicly_receive_datagram_frame_t *self,
                                  quicly_conn_t *quic, ptls_iovec_t payload) {
  p3_capture_t *cap = (p3_capture_t *)self;
  p3_rig_t *rig = cap->rig;
  qlinq_wire_fec_header_t hdr;
  if (rig->filter && qlinq_wire_decode_fec_header(payload.base, payload.len,
                                                  &hdr) == QLINQ_WIRE_OK) {
    if (!rig->filter(rig, &hdr, payload))
      return;
  }
  rig->orig_rx_cb->cb(rig->orig_rx_cb, quic, payload);
}

static p3_rig_t *rig_create(uint16_t port, uint64_t fwd_delay_ns,
                            uint64_t rev_delay_ns, int64_t rx_clock_skew_ns) {
  p3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->fwd_delay_ns = fwd_delay_ns;
  rig->rev_delay_ns = rev_delay_ns;
  rig->rx_clock_skew_ns = rx_clock_skew_ns;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[2] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net)};
  hosts[0].send = p3_sim_send;
  hosts[1].send = p3_sim_send;
  hosts[1].initial_time_ns = rig_node_time_ns(rig, 1);

  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, port, i == 0 ? "127.0.0.1" : "127.0.0.2", NULL,
        i == 0 ? NULL : "127.0.0.1", NULL, on_rig_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    /* leave repair request limits at 0 so BDP auto-scaling is active */
    cfg.ep.limits.max_repair_requests_per_second = 0;
    cfg.ep.limits.max_aggregate_nack_requests_per_second = 0;
    cfg.ep.limits.max_aggregate_repair_requests_per_second = 0;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  rig->rx_hook.cb.cb = on_intercept_datagram;
  rig->rx_hook.rig = rig;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook.cb;

  for (unsigned i = 0; i < 3000 && !rig->ep[1].authenticated; i++)
    rig_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  rig_step_ms(rig, 120);
  return rig;
}

static void rig_subscribe(p3_rig_t *rig, moq_track_id_t track) {
  size_t before = rig->ep[0].subscriptions;
  assert(transport_subscribe(rig->ep[1].transport, track));
  for (unsigned i = 0; i < 1000 && rig->ep[0].subscriptions <= before; i++)
    rig_step_ms(rig, 1);
  assert(rig->ep[0].subscriptions == before + 1U);
  rig_step_ms(rig, 80);
}

static void rig_clear_deliveries(p3_rig_t *rig) {
  for (size_t i = 0; i < rig->delivered_count && i < 256U; i++) {
    free(rig->delivered_copy[i]);
    rig->delivered_copy[i] = NULL;
  }
  rig->delivered_count = 0;
}

static void rig_destroy(p3_rig_t *rig) {
  if (!rig)
    return;
  rig_clear_deliveries(rig);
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
    buf[i] = (uint8_t)((i * 29U + id * 13U) & 0xffU);
}

/* 1. playable arrival when 0 < B_rx_remaining < OWD_fwd (20 ms budget across
 * 15 ms OWD -> ~5 ms remaining plays out), Gate 1 head-drop, Gate 3 playout
 * drop under forward queue spike, and QLINQ_DEADLINE_NONE override */
static void test_playable_below_owd_and_gates1_3(void) {
  /* +3.7 s receiver clock skew verifies unsynchronized OWD filter */
  p3_rig_t *rig =
      rig_create(19701, 15ULL * P3_MS, 15ULL * P3_MS, 3700LL * (int64_t)P3_MS);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-gate1-3"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_AGE,
                               .max_object_age_ms = 20};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));
  rig_subscribe(rig, track);

  /* warm baseline min-OWD filter with an unlimited packet at clean 15 ms OWD */
  uint8_t warm[256];
  fill_pattern(warm, sizeof(warm), 1U);
  moq_object_t warm_obj = {.track_id = track,
                           .group_id = 0,
                           .object_id = 0,
                           .data = warm,
                           .size = sizeof(warm),
                           .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &warm_obj));
  rig_step_ms(rig, 25);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* 1a. 20 ms default budget across 15 ms OWD -> B_rx_remaining ~ 5 ms (< 15 ms
   * OWD!) MUST be accepted and delivered at Gate 3 */
  uint8_t playable[400];
  fill_pattern(playable, sizeof(playable), 2U);
  moq_object_t ok_obj = {.track_id = track,
                         .group_id = 0,
                         .object_id = 1,
                         .data = playable,
                         .size = sizeof(playable)};
  assert(transport_publish(rig->ep[0].transport, &ok_obj));
  rig_step_ms(rig, 20);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], playable, sizeof(playable)) == 0);
  rig_clear_deliveries(rig);

  /* 1b. per-record 12 ms override (< 15 ms OWD + margin) -> Gate 1 head-drop */
  transport_stats_t tx_before, tx_after;
  assert(transport_get_stats(rig->ep[0].transport, &tx_before));
  uint8_t tight[400];
  fill_pattern(tight, sizeof(tight), 3U);
  moq_object_t tight_obj = {.track_id = track,
                            .group_id = 0,
                            .object_id = 2,
                            .data = tight,
                            .size = sizeof(tight),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(12)};
  qlinq_send_result_t sr =
      transport_publish_ex(rig->ep[0].transport, &tight_obj);
  assert(sr == QLINQ_SEND_WOULD_BLOCK);
  assert(transport_get_stats(rig->ep[0].transport, &tx_after));
  assert(tx_after.ep.publish_expired_before_wire >
         tx_before.ep.publish_expired_before_wire);
  assert(tx_after.ep.proactive_source_symbols_sent ==
         tx_before.ep.proactive_source_symbols_sent);

  /* 1c. 20 ms budget encountering +9 ms forward queuing spike (24 ms transit):
   * sender admits at 15 ms base OWD, receiver relative_owd_fwd detects +9 ms
   * (15 + 9 = 24 ms >= 20 ms) and Gate 3 drops at playout */
  rig->extra_fwd_queue_ns = 9ULL * P3_MS;
  uint8_t late[400];
  fill_pattern(late, sizeof(late), 4U);
  moq_object_t late_obj = {.track_id = track,
                           .group_id = 0,
                           .object_id = 3,
                           .data = late,
                           .size = sizeof(late)};
  assert(transport_publish(rig->ep[0].transport, &late_obj));
  rig_step_ms(rig, 35);
  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rig->delivered_count == 0U);
  assert(rx_st.ep.records_expired_at_playout >= 1U);

  /* 1d. QLINQ_DEADLINE_NONE per-record override plays out across +30 ms spike
   */
  rig->extra_fwd_queue_ns = 30ULL * P3_MS;
  uint8_t unlim[400];
  fill_pattern(unlim, sizeof(unlim), 5U);
  moq_object_t unlim_obj = {.track_id = track,
                            .group_id = 0,
                            .object_id = 4,
                            .data = unlim,
                            .size = sizeof(unlim),
                            .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &unlim_obj));
  rig_step_ms(rig, 60);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], unlim, sizeof(unlim)) == 0);

  rig_destroy(rig);
}

/* 2. asymmetric OWD accuracy bound (25 ms forward / 5 ms reverse, RTT_min =
 * 30 ms): nominal RTT_min/2 + rel_owd vs conservative RTT_min + rel_owd */
static void test_asymmetric_owd_accuracy(void) {
  /* 2a. direct unit verification of transport_rx_owd_deduct_us accuracy bound
   */
  {
    int64_t min_delta = 0;
    bool init = false;
    uint64_t rel_us = 999U;
    const uint64_t rtt_min_us = 30000ULL; /* 25 ms fwd + 5 ms rev */
    const int64_t skew_ns = 1250000000LL; /* +1.25 s receiver clock offset */
    uint64_t send0 = 1000000000ULL;
    uint64_t recv0 = (uint64_t)((int64_t)(send0 + 25ULL * P3_MS) + skew_ns);
    uint64_t nom0 =
        transport_rx_owd_deduct_us(&min_delta, &init, send0, recv0, rtt_min_us,
                                   QLINQ_OWD_DEDUCT_NOMINAL, &rel_us);
    /* nominal deducts RTT_min/2 = 15 ms; true fwd OWD is 25 ms -> error 10 ms
     * <= RTT_min/2 (15 ms) */
    assert(init && rel_us == 0U && nom0 == 15000ULL);
    int64_t err_us = (int64_t)25000 - (int64_t)nom0;
    assert(err_us == 10000 && (uint64_t)err_us <= rtt_min_us / 2ULL);

    /* +12 ms forward queue inflation is tracked exactly regardless of skew */
    uint64_t send1 = send0 + 10ULL * P3_MS;
    uint64_t recv1 =
        (uint64_t)((int64_t)(send1 + (25ULL + 12ULL) * P3_MS) + skew_ns);
    uint64_t nom1 =
        transport_rx_owd_deduct_us(&min_delta, &init, send1, recv1, rtt_min_us,
                                   QLINQ_OWD_DEDUCT_NOMINAL, &rel_us);
    assert(rel_us == 12000ULL && nom1 == 27000ULL);

    uint64_t cons1 =
        transport_rx_owd_deduct_us(&min_delta, &init, send1, recv1, rtt_min_us,
                                   QLINQ_OWD_DEDUCT_CONSERVATIVE, &rel_us);
    /* conservative deducts RTT_min + rel_owd = 42 ms >= true 37 ms fwd delay */
    assert(cons1 == 42000ULL && cons1 >= 37000ULL);
  }

  /* 2b. end-to-end wire test across 25 ms forward / 5 ms reverse link */
  p3_rig_t *rig =
      rig_create(19705, 25ULL * P3_MS, 5ULL * P3_MS, -850LL * (int64_t)P3_MS);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-asym"};
  rig_subscribe(rig, track);

  /* warm min-delta filter */
  uint8_t payload[300];
  fill_pattern(payload, sizeof(payload), 10U);
  moq_object_t warm = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = payload,
                       .size = sizeof(payload),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &warm));
  rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* nominal mode (default): 24 ms budget (> RTT_min/2 = 15 ms, though < true
   * 25 ms fwd OWD) is accepted under nominal uncertainty bound */
  moq_object_t nom_obj = {.track_id = track,
                          .group_id = 0,
                          .object_id = 1,
                          .data = payload,
                          .size = sizeof(payload),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(24)};
  assert(transport_publish(rig->ep[0].transport, &nom_obj));
  rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* switch receiver to conservative deduction (RTT_min + rel_owd = 30 ms):
   * 28 ms budget (< 30 ms conservative bound) is rejected (zero late delivery),
   * while 36 ms budget (> 30 ms conservative bound) delivers cleanly */
  qlinq_repair_policy_t cons_pol = {.present = QLINQ_REPAIR_OWD_MODE,
                                    .owd_deduction_mode =
                                        QLINQ_OWD_DEDUCT_CONSERVATIVE};
  assert(transport_set_repair_policy(rig->ep[1].transport, &cons_pol));

  transport_stats_t rx_before, rx_after;
  assert(transport_get_stats(rig->ep[1].transport, &rx_before));
  moq_object_t reject_28 = {.track_id = track,
                            .group_id = 0,
                            .object_id = 2,
                            .data = payload,
                            .size = sizeof(payload),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(28)};
  assert(transport_publish(rig->ep[0].transport, &reject_28));
  rig_step_ms(rig, 35);
  assert(transport_get_stats(rig->ep[1].transport, &rx_after));
  assert(rig->delivered_count == 0U);
  assert(rx_after.ep.records_expired_at_playout ==
         rx_before.ep.records_expired_at_playout + 1U);

  moq_object_t accept_36 = {.track_id = track,
                            .group_id = 0,
                            .object_id = 3,
                            .data = payload,
                            .size = sizeof(payload),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(36)};
  assert(transport_publish(rig->ep[0].transport, &accept_36));
  rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);

  rig_destroy(rig);
}

/* 3. mixed-deadline MULTI_RECORD coalescing (both systematic arrival and
 * erased-then-FEC-decoded recovery) + OPEN_BLOCK deadline-extension close */
typedef struct {
  bool drop_sym0_once;
  bool dropped;
  uint32_t seen_outer_budget;
} coal_filter_t;

static bool filter_coalesced(p3_rig_t *rig, const qlinq_wire_fec_header_t *hdr,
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
  p3_rig_t *rig = rig_create(19709, 20ULL * P3_MS, 20ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-coalesce"};
  /* ensure proactive parity is emitted on block close for Case B */
  qlinq_repair_policy_t tx_pol = {.present = QLINQ_REPAIR_MIN_INITIAL,
                                  .min_initial_parity_symbols = 1};
  assert(transport_set_repair_policy(rig->ep[0].transport, &tx_pol));
  rig_subscribe(rig, track);

  uint8_t r_tight[48], r_loose[56], r_unlim[64], r_second_row[600];
  fill_pattern(r_tight, sizeof(r_tight), 301U);
  fill_pattern(r_loose, sizeof(r_loose), 302U);
  fill_pattern(r_unlim, sizeof(r_unlim), 303U);
  fill_pattern(r_second_row, sizeof(r_second_row), 304U);

  /* Case A: direct systematic MULTI_RECORD arrival across 20 ms OWD:
   * - r_tight (14 ms, arrives after 3 ms group flush + 20 ms OWD = 23 ms)
   *   expires at Gate 3!
   * - r_loose (90 ms) and r_unlim (NONE) play out intact! */
  coal_filter_t fctx = {.drop_sym0_once = false};
  rig->filter_ctx = &fctx;
  rig->filter = filter_coalesced;

  /* add +6 ms forward queue inflation on these flights so even if sender
   * queued r_tight with 11 ms remaining (after 3 ms group timer), receiver
   * deducts 20 + 6 = 26 ms > 11 ms and filters r_tight at Gate 3 */
  /* first warm min-OWD at clean 20 ms */
  moq_object_t warm = {.track_id = track,
                       .group_id = 0,
                       .data = r_unlim,
                       .size = sizeof(r_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &warm));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 30);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  rig->extra_fwd_queue_ns = 12ULL * P3_MS; /* 32 ms total fwd OWD */

  moq_object_t o1 = {.track_id = track,
                     .group_id = 0,
                     .data = r_tight,
                     .size = sizeof(r_tight),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(26)};
  moq_object_t o2 = {.track_id = track,
                     .group_id = 0,
                     .data = r_loose,
                     .size = sizeof(r_loose),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(95)};
  moq_object_t o3 = {.track_id = track,
                     .group_id = 0,
                     .data = r_unlim,
                     .size = sizeof(r_unlim),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(rig->ep[0].transport, &o1) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(rig->ep[0].transport, &o2) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(rig->ep[0].transport, &o3) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 45);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  /* outer header carries QLINQ_WIRE_BUDGET_NONE because o3 is unlimited */
  assert(fctx.seen_outer_budget == QLINQ_WIRE_BUDGET_NONE);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[0] == sizeof(r_loose) &&
         memcmp(rig->delivered_copy[0], r_loose, sizeof(r_loose)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(r_unlim) &&
         memcmp(rig->delivered_copy[1], r_unlim, sizeof(r_unlim)) == 0);
  rig_clear_deliveries(rig);

  /* Case B: erase systematic symbol 0 (containing the MULTI_RECORD), deliver
   * symbol 1 + proactive parity symbol -> parity decode reconstructs the
   * 6-byte sub-record budget_delta_us headers and still filters ONLY o1! */
  fctx = (coal_filter_t){.drop_sym0_once = true};
  moq_object_t o4 = {.track_id = track,
                     .group_id = 0,
                     .data = r_second_row,
                     .size = sizeof(r_second_row),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(95)};
  assert(transport_publish_ex(rig->ep[0].transport, &o1) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(rig->ep[0].transport, &o2) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(rig->ep[0].transport, &o3) ==
         QLINQ_SEND_BUFFERED);
  /* advance 1 ms to seal row 0, then append 4th record (auto-flushes at
   * QLINQ_MAX_PENDING_GROUP_RECORDS = 4) so K=2, M=1 */
  rig_advance_ns(rig, P3_MS);
  qlinq_send_result_t sr4 = transport_publish_ex(rig->ep[0].transport, &o4);
  assert(sr4 == QLINQ_SEND_BUFFERED || sr4 == QLINQ_SEND_SENT);
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 45);

  assert(fctx.dropped);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.fec_objects_recovered >= 1U);
  assert(rx_st.ep.records_expired_at_playout == 2U);
  assert(rig->delivered_count == 3U); /* o4 early + o2 & o3 from parity */
  for (size_t i = 0; i < rig->delivered_count; i++)
    assert(rig->delivered_sizes[i] != sizeof(r_tight));
  rig_clear_deliveries(rig);

  /* Case C: OPEN_BLOCK deadline-extension invariant (emitting an OPEN_BLOCK
   * row with finite 60 ms deadline, then publishing an unlimited record closes
   * the finite block first rather than stranding the unlimited record under a
   * finite outer header) */
  rig->filter = NULL;
  rig->extra_fwd_queue_ns = 0;
  moq_object_t open_fin = {.track_id = track,
                           .group_id = 0,
                           .data = r_second_row,
                           .size = sizeof(r_second_row),
                           .deadline_mode = QLINQ_DEADLINE_FINITE,
                           .deadline_budget_us = QLINQ_DEADLINE_MS(60)};
  assert(transport_publish_ex(rig->ep[0].transport, &open_fin) ==
         QLINQ_SEND_BUFFERED);
  rig_advance_ns(rig, P3_MS); /* seals & emits OPEN_BLOCK symbol 0 */
  assert(transport_publish_ex(rig->ep[0].transport, &o3) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 30);
  assert(rig->delivered_count == 2U);

  rig_destroy(rig);
}

/* 4. Gate 4 zero futile NACKs when B_rx_remaining <= RTT + margin, vs fast
 * gap-triggered NACK (1-4 ms instead of static 25 ms) recovering within a
 * loose deadline where Gate 2 emitted 0 initial proactive parity */
typedef struct {
  bool drop_first_sym0;
  bool drop_parity;
  bool dropped;
} gap_nack_filter_t;

static bool filter_drop_sym0_once(p3_rig_t *rig,
                                  const qlinq_wire_fec_header_t *hdr,
                                  ptls_iovec_t payload) {
  (void)payload;
  gap_nack_filter_t *ctx = rig->filter_ctx;
  if (ctx->drop_parity && hdr->data_symbols > 0 &&
      hdr->symbol_index >= hdr->data_symbols)
    return false;
  if (ctx->drop_first_sym0 && !ctx->dropped && hdr->symbol_index == 0) {
    ctx->dropped = true;
    return false;
  }
  return true;
}

static void test_gate4_nack_suppression_and_fast_gap(void) {
  /* 15 ms symmetric OWD -> RTT = 30 ms */
  p3_rig_t *rig = rig_create(19713, 15ULL * P3_MS, 15ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-gate4"};
  rig_subscribe(rig, track);

  uint8_t big_frame[3000]; /* 3 source symbols */
  fill_pattern(big_frame, sizeof(big_frame), 401U);

  /* 4a. tight 34 ms budget on a zero-loss-estimate path (0 initial parity),
   * drop symbol 0; symbols 1 & 2 arrive at +15 ms with B_rx_remaining = 19 ms
   * <= RTT (30 ms) + 0.5 ms -> Gate 4 suppresses futile NACK! */
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.0f));
  gap_nack_filter_t fctx = {.drop_first_sym0 = true, .drop_parity = true};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym0_once;

  moq_object_t tight_obj = {.track_id = track,
                            .group_id = 1,
                            .object_id = 0,
                            .data = big_frame,
                            .size = sizeof(big_frame),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(34)};
  assert(transport_publish(rig->ep[0].transport, &tight_obj));
  rig_step_ms(rig, 60);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.dropped);
  assert(rx_st.ep.repair_requests_sent == 0U);
  assert(rx_st.ep.nacks_suppressed_by_deadline >= 1U);
  assert(rig->delivered_count == 0U);

  /* 4b. loose 90 ms budget WITH non-zero 12% loss estimate on path:
   * - Gate 2 sees 90 ms >= OWD (15) + fast_detect (1..4) + RTT (30) + 0.5
   *   and emits ZERO initial proactive parity!
   * - Dropping symbol 0 while symbols 1 & 2 arrive opens a symbol gap that
   *   fires a fast gap NACK in <= 5 ms (vs legacy 25 ms!) and recovers the
   *   3000 B frame at ~48 ms (well inside 90 ms; legacy 25 ms wait would take
   *   15 + 25 + 30 = 70 ms!) */
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.12f));
  transport_stats_t tx_before, tx_after;
  assert(transport_get_stats(rig->ep[0].transport, &tx_before));
  fctx = (gap_nack_filter_t){.drop_first_sym0 = true};
  uint64_t pub_at_ns = rig->net.now_ns;

  moq_object_t loose_obj = {.track_id = track,
                            .group_id = 1,
                            .object_id = 1,
                            .data = big_frame,
                            .size = sizeof(big_frame),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(90)};
  assert(transport_publish(rig->ep[0].transport, &loose_obj));
  assert(transport_get_stats(rig->ep[0].transport, &tx_after));
  /* Gate 2 reactive regime emitted 0 initial proactive parity symbols */
  assert(tx_after.ep.proactive_parity_symbols_sent ==
         tx_before.ep.proactive_parity_symbols_sent);

  /* step 21 ms (15 ms OWD + <= 6 ms fast gap NACK): NACK MUST already be sent
   * well before legacy 25 ms delay! */
  rig_step_ms(rig, 21);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.repair_requests_sent >= 1U);

  rig_step_ms(rig, 45);
  assert(rig->delivered_count == 1U);
  uint64_t recovery_e2e_ms = (rig->delivered_at_ns[0] - pub_at_ns) / P3_MS;
  assert(recovery_e2e_ms < 60ULL); /* faster than 15 + 25 + 30 = 70 ms! */
  assert(memcmp(rig->delivered_copy[0], big_frame, sizeof(big_frame)) == 0);

  rig_destroy(rig);
}

/* 5. loose-deadline fixedrate (reactive_repair == false) NEVER drops proactive
 * parity and recovers 1 lost source symbol with 0 NACKs, while tight-deadline
 * rateless automatically shifts into proactive parity */
static void test_regime_switch_fixedrate_and_tight_rateless(void) {
  p3_rig_t *rig = rig_create(19717, 15ULL * P3_MS, 15ULL * P3_MS, 0);
  assert(
      transport_mock_path_state(rig->ep[0].transport, 0, 200000, 15.0f, 0.15f));

  /* 5a. fixedrate track with loose 250 ms budget */
  moq_track_id_t fixed_trk = {.type = MOQ_TRACK_VIDEO,
                              .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                              .name = "p3-fixed-loose"};
  rig_subscribe(rig, fixed_trk);

  uint8_t frame[3000];
  fill_pattern(frame, sizeof(frame), 501U);
  gap_nack_filter_t fctx = {.drop_first_sym0 = true, .drop_parity = false};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym0_once;

  transport_stats_t tx_b, tx_a, rx_st;
  assert(transport_get_stats(rig->ep[0].transport, &tx_b));
  moq_object_t fixed_obj = {.track_id = fixed_trk,
                            .group_id = 0,
                            .object_id = 0,
                            .data = frame,
                            .size = sizeof(frame),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(250)};
  assert(transport_publish(rig->ep[0].transport, &fixed_obj));
  assert(transport_get_stats(rig->ep[0].transport, &tx_a));
  assert(tx_a.ep.proactive_parity_symbols_sent >
         tx_b.ep.proactive_parity_symbols_sent);

  rig_step_ms(rig, 30);
  assert(fctx.dropped);
  assert(rig->delivered_count == 1U);
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.repair_requests_sent == 0U);
  assert(rx_st.ep.fec_objects_recovered >= 1U);
  rig_clear_deliveries(rig);

  /* 5b. rateless track with tight 28 ms budget (< OWD 15 + detect + RTT 30):
   * Gate 2 shifts into proactive parity and recovers 1 lost source symbol in
   * one forward trip! */
  moq_track_id_t rl_trk = {.type = MOQ_TRACK_VIDEO,
                           .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                           .name = "p3-rl-tight"};
  rig_subscribe(rig, rl_trk);

  fctx = (gap_nack_filter_t){.drop_first_sym0 = true};
  assert(transport_get_stats(rig->ep[0].transport, &tx_b));
  moq_object_t rl_obj = {.track_id = rl_trk,
                         .group_id = 0,
                         .object_id = 0,
                         .data = frame,
                         .size = sizeof(frame),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(28)};
  assert(transport_publish(rig->ep[0].transport, &rl_obj));
  assert(transport_get_stats(rig->ep[0].transport, &tx_a));
  assert(tx_a.ep.proactive_parity_symbols_sent >
         tx_b.ep.proactive_parity_symbols_sent);

  rig_step_ms(rig, 25);
  assert(fctx.dropped);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], frame, sizeof(frame)) == 0);

  rig_destroy(rig);
}

/* 6. bulk loose-deadline rateless load (> 4,300 objects / > 128 checkpoint
 * windows) under loss: zero recovery_cache_backpressure stalls, BDP-scaled
 * NACK rate (> legacy 16 req/s), and Gate 5 repairs_suppressed_by_deadline */
typedef struct {
  unsigned drop_mod;
  unsigned seen;
} bulk_loss_filter_t;

static bool filter_periodic_loss(p3_rig_t *rig,
                                 const qlinq_wire_fec_header_t *hdr,
                                 ptls_iovec_t payload) {
  (void)hdr;
  (void)payload;
  bulk_loss_filter_t *ctx = rig->filter_ctx;
  ctx->seen++;
  if (ctx->drop_mod != 0 && (ctx->seen % ctx->drop_mod) == 0)
    return false;
  return true;
}

static void test_bulk_loose_deadline_no_stalls_bdp_and_gate5(void) {
  p3_rig_t *rig = rig_create(19721, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  /* use MOQ_TRACK_DATA | MOQ_TRACK_FLAG_FEC_RATELESS (checkpoint_recovery ==
   * true) and flush each object so 4,352 coding objects span 136 32-object
   * TRACK_CHECKPOINT windows (> QLINQ_RECOVERY_MAX_WINDOWS = 128) */
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-bulk-rl"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_AGE,
                               .max_object_age_ms = 80};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));
  rig_subscribe(rig, track);

  bulk_loss_filter_t fctx = {.drop_mod = 13U};
  rig->filter_ctx = &fctx;
  rig->filter = filter_periodic_loss;

  uint8_t pkt[320];
  size_t published = 0;
  uint64_t start_ns = rig->net.now_ns;
  /* 4,352 objects = 136 checkpoint windows (> QLINQ_RECOVERY_MAX_WINDOWS 128)
   */
  while (published < 4352U) {
    for (unsigned burst = 0; burst < 2U && published < 4352U; burst++) {
      fill_pattern(pkt, sizeof(pkt), (uint32_t)published);
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .object_id = published,
                          .data = pkt,
                          .size = sizeof(pkt)};
      qlinq_send_result_t sr = transport_publish_ex(rig->ep[0].transport, &obj);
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
    rig_advance_ns(rig, 500ULL * P3_US); /* 0.5 ms step */
    /* guard against any stall */
    assert(rig->net.now_ns - start_ns < 8000ULL * P3_MS);
  }
  rig_step_ms(rig, 120);

  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(rig->ep[0].transport, &tx_st));
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  /* zero recovery-cache / 128-window admission stalls across 136 windows! */
  assert(tx_st.ep.recovery_cache_backpressure == 0U);
  /* BDP-scaled reactive NACK limiter admitted well above flat 16 req/s
   * (~270 ms total stream duration; 16 req/s could admit at most ~20 NACKs
   * including initial burst, whereas BDP scaling admits > 100 NACKs) */
  size_t scaled_peer = transport_effective_repair_limit(
      rig->ep[1].transport, rig->ep[1].conn, QLINQ_LIMITER_PEER_REPAIR);
  assert(scaled_peer > 64U);
  assert(rx_st.ep.repair_requests_sent > 50U);
  assert(rig->delivered_count > 4200U);

  /* Gate 5 check: drop g5_obj on wire so receiver does not ACK its checkpoint,
   * then send a NACK at +2 ms that arrives at sender at +7 ms with 3 ms budget
   * remaining (< 5 ms forward OWD + 0.5 ms margin) -> suppressed at Gate 5! */
  gap_nack_filter_t drop_g5 = {.drop_first_sym0 = true};
  rig->filter_ctx = &drop_g5;
  rig->filter = filter_drop_sym0_once;
  fill_pattern(pkt, sizeof(pkt), 9999U);
  uint64_t g5_oid = rig->ep[0].transport->fec_tracks[0].next_object_id;
  moq_object_t g5_obj = {.track_id = track,
                         .group_id = 0,
                         .object_id = g5_oid,
                         .data = pkt,
                         .size = sizeof(pkt),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(10)};
  assert(transport_publish(rig->ep[0].transport, &g5_obj));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 2);
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &alias) == 0);
  assert(transport_recovery_send_nack(rig->ep[1].conn, alias, 0, g5_oid, NULL,
                                      0, true));
  rig_step_ms(rig, 8);
  assert(transport_get_stats(rig->ep[0].transport, &tx_st));
  assert(tx_st.ep.repairs_suppressed_by_deadline >= 1U);

  rig_destroy(rig);
}

/* 7. DMTP staging dequeue Gate 1 head-drop, in-place send_time_ns &
 * remaining_budget_us restamp, EDF drain ordering ahead of unbounded staged
 * datagrams, and public qlinq_stream_send per-record deadline overrides */
typedef struct {
  uint64_t seen_oids[16];
  uint32_t seen_budgets[16];
  uint64_t seen_send_ns[16];
  size_t count;
} stage_obs_t;

static bool filter_observe_staged(p3_rig_t *rig,
                                  const qlinq_wire_fec_header_t *hdr,
                                  ptls_iovec_t payload) {
  (void)payload;
  stage_obs_t *obs = rig->filter_ctx;
  if (obs->count < 16U) {
    obs->seen_oids[obs->count] = hdr->object_id;
    obs->seen_budgets[obs->count] = hdr->remaining_budget_us;
    obs->seen_send_ns[obs->count] = hdr->send_time_ns;
    obs->count++;
  }
  return true;
}

static void test_dmtp_staging_edf_and_public_api(void) {
  p3_rig_t *rig = rig_create(19725, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-stage-edf"};
  rig_subscribe(rig, track);

  stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint8_t alias = 0;
  assert(transport_subscriptions_find_alias(&conn->send_subscriptions, &track,
                                            &alias) == 0);
  size_t limit = transport_datagram_payload_limit(conn, 0);
  assert(limit > QLINQ_WIRE_FEC_HEADER_SIZE + 64U);

  uint64_t t0_ns = transport_now_ns(tx);
  /* build 3 synthetic framed datagrams and stage them directly into
   * conn->dgram_stage in FIFO order:
   *  [0] oid=100 unbounded (expires_at_ns = 0)
   *  [1] oid=101 tight 6 ms (expires_at_ns = t0 + 6 ms -> expires during 8 ms
   *      staging hold!)
   *  [2] oid=102 finite 40 ms (expires_at_ns = t0 + 40 ms -> must drain FIRST
   *      via EDF with restamped budget ~32 ms and send_time_ns = t0 + 8 ms!) */
  const uint64_t oids[3] = {100U, 101U, 102U};
  const uint64_t exps[3] = {0U, t0_ns + 6ULL * P3_MS, t0_ns + 40ULL * P3_MS};
  const uint32_t init_budgets[3] = {0U, 6000U, 40000U};
  for (size_t i = 0; i < 3; i++) {
    uint8_t buf[256] = {0};
    uint8_t rec[16];
    fill_pattern(rec, sizeof(rec), (uint32_t)oids[i]);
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

  /* hold staged packets for 8 ms without draining */
  tx->drive_now_ns = rig->net.now_ns += 8ULL * P3_MS;
  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  transport_flush_staged_datagrams(tx, conn);
  assert(transport_get_stats(tx, &tx_a));
  assert(conn->dgram_stage_count == 0U);
  /* oid=101 (6 ms) was head-dropped at Gate 1 on dequeue */
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);

  rig_step_ms(rig, 15);
  assert(obs.count == 2U);
  /* EDF drained finite-deadline oid=102 BEFORE unbounded oid=100! */
  assert(obs.seen_oids[0] == 102U && obs.seen_oids[1] == 100U);
  /* restamped in place: send_time_ns advanced by 8 ms and remaining_budget_us
   * decreased from 40000 us to ~32000 us! */
  assert(obs.seen_send_ns[0] >= t0_ns + 8ULL * P3_MS);
  assert(obs.seen_budgets[0] <= 32500U && obs.seen_budgets[0] >= 31000U);
  assert(obs.seen_budgets[1] == QLINQ_WIRE_BUDGET_NONE);
  rig_destroy(rig);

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
    fill_pattern(msg, sizeof(msg), 777U);
    /* 1 us deadline override -> immediate Gate 1 head-drop -> WOULD_BLOCK */
    qlinq_record_t expired_rec = {.data = msg,
                                  .size = sizeof(msg),
                                  .deadline_mode = QLINQ_DEADLINE_FINITE,
                                  .deadline_budget_us = 1U};
    assert(qlinq_stream_send(pub, &expired_rec) == QLINQ_SEND_WOULD_BLOCK);
    qlinq_endpoint_stats_t sstats = {0};
    assert(qlinq_endpoint_get_stats(server, &sstats));
    assert(sstats.publish_expired_before_wire >= 1U);

    /* normal finite override -> delivered cleanly */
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

int main(void) {
  test_playable_below_owd_and_gates1_3();
  test_asymmetric_owd_accuracy();
  test_mixed_deadline_coalescing();
  test_gate4_nack_suppression_and_fast_gap();
  test_regime_switch_fixedrate_and_tight_rateless();
  test_bulk_loose_deadline_no_stalls_bdp_and_gate5();
  test_dmtp_staging_edf_and_public_api();
  puts("===PHASE 3 DEADLINES OK===");
  return 0;
}
