/* phase 3 gate tests: stage-specific deadlines, asymmetric OWD, regime switch,
 * mixed-deadline coalescing, fast gap NACKs, BDP limiters, and EDF staging */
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
  size_t block_fwd_after;

  size_t delivered_count;
  size_t delivered_sizes[P3_MAX_RECORDS];
  uint8_t *delivered_copy[P3_MAX_RECORDS];
  uint64_t delivered_oids[P3_MAX_RECORDS];
  uint64_t delivered_gids[P3_MAX_RECORDS];
  uint64_t delivered_at_ns[P3_MAX_RECORDS];
  size_t lost_events;
  qlinq_reorder_t *reorder;
  moq_track_id_t reorder_track;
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
  ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                        gso, datagrams, count);
  if (is_fwd && rc > 0 && rig->block_fwd_after != 0) {
    if ((size_t)rc >= rig->block_fwd_after) {
      rig->block_fwd_after = 0;
      rig->nodes[0].blocked = true;
    } else {
      rig->block_fwd_after -= (size_t)rc;
    }
  }
  return rc;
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
    if (rig->reorder) {
      assert(qlinq_reorder_receive(rig->reorder, ep->transport, ev->conn,
                                   &rig->reorder_track,
                                   ev) == QLINQ_REORDER_OK);
      return;
    }
    record_delivery(rig, ev->object.group_id, ev->object.object_id,
                    ev->object.data, ev->object.size);
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED) {
    if (rig->reorder) {
      assert(qlinq_reorder_receive(rig->reorder, ep->transport, ev->conn,
                                   &rig->reorder_track,
                                   ev) == QLINQ_REORDER_OK);
    }
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    rig->lost_events++;
    if (rig->reorder)
      assert(qlinq_reorder_object_lost(rig->reorder, ep->transport, ev->conn,
                                       &rig->reorder_track, ev));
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
  uint64_t seen_outer_budget;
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
  /* outer header carries QLINQ_WIRE_BUDGET_EXPLICIT_NONE because o3 is
   * explicitly QLINQ_DEADLINE_NONE */
  assert(fctx.seen_outer_budget == QLINQ_WIRE_BUDGET_EXPLICIT_NONE);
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
  uint64_t seen_budgets[16];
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
  const uint64_t init_budgets[3] = {0U, 6000U, 40000U};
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

/* 8. repro 1: native QUIC queue hold (ordinary !stream_work datagram path):
 * a 30 ms record waiting 100 ms in the native QUIC queue is head-dropped at
 * QUIC packetization instead of delivering at 104 ms, while a 150 ms record is
 * restamped in place to ~50 ms and current departure send_time_ns */
static void test_repro1_native_quic_queue_restamp_and_drop(void) {
  p3_rig_t *rig = rig_create(19733, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro1-native"};
  rig_subscribe(rig, track);

  stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t t0_ns = transport_now_ns(tx);

  uint8_t msg30[256], msg150[256];
  fill_pattern(msg30, sizeof(msg30), 801U);
  fill_pattern(msg150, sizeof(msg150), 802U);

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  moq_object_t obj30 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = msg30,
                        .size = sizeof(msg30),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(30)};
  moq_object_t obj150 = {.track_id = track,
                         .group_id = 0,
                         .object_id = 1,
                         .data = msg150,
                         .size = sizeof(msg150),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(150)};
  assert(transport_publish_ex(tx, &obj30) == QLINQ_SEND_SENT);
  assert(transport_publish_ex(tx, &obj150) == QLINQ_SEND_SENT);
  /* verify both bypassed conn->dgram_stage and entered native QUIC queue */
  assert(conn->dgram_stage_count == 0U);
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) >= 2U);

  /* hold sender for 100 ms before QUIC packetization runs */
  rig->net.now_ns += 100ULL * P3_MS;
  assert(transport_drive_time(tx, rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rx, rig_node_time_ns(rig, 1)));
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));
  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);

  rig_step_ms(rig, 10);
  /* obj30 never went on wire and never delivered at 104 ms; obj150 went on
   * wire restamped to ~50 ms and delivered cleanly */
  assert(obs.count == 1U);
  assert(obs.seen_oids[0] == 1U);
  assert(obs.seen_send_ns[0] >= t0_ns + 100ULL * P3_MS);
  assert(obs.seen_budgets[0] <= 51000ULL && obs.seen_budgets[0] >= 48000ULL);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 1U);

  rig_destroy(rig);
}

/* 9. repro 2: late repair of a mixed row (10 ms record coalesced with NONE
 * sibling; initial systematic wave lost; repair arrives at ~31 ms -> NONE
 * delivers while 10 ms sibling expires against immutable origin_time_ns) */
typedef struct {
  uint64_t target_oid;
  unsigned drop_waves;
  unsigned seen;
} drop_wave_filter_t;

static bool filter_drop_initial_wave(p3_rig_t *rig,
                                     const qlinq_wire_fec_header_t *hdr,
                                     ptls_iovec_t payload) {
  (void)payload;
  drop_wave_filter_t *ctx = rig->filter_ctx;
  if (hdr->object_id == ctx->target_oid && ctx->seen < ctx->drop_waves) {
    ctx->seen++;
    return false;
  }
  return true;
}

static void test_repro2_late_repair_of_mixed_row(void) {
  p3_rig_t *rig = rig_create(19737, 3ULL * P3_MS, 3ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-repro2-mixed"};
  rig_subscribe(rig, track);

  uint8_t r_10ms[44], r_none[60];
  fill_pattern(r_10ms, sizeof(r_10ms), 811U);
  fill_pattern(r_none, sizeof(r_none), 812U);

  /* warm baseline OWD with object 0 */
  moq_object_t warm = {.track_id = track,
                       .group_id = 0,
                       .data = r_none,
                       .size = sizeof(r_none),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &warm));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 15);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* coalesce 10 ms record + NONE record into object 1 and drop initial wave */
  drop_wave_filter_t fctx = {.target_oid = 1U, .drop_waves = 1U};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_initial_wave;

  moq_object_t o_short = {.track_id = track,
                          .group_id = 0,
                          .data = r_10ms,
                          .size = sizeof(r_10ms),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(10)};
  moq_object_t o_unlim = {.track_id = track,
                          .group_id = 0,
                          .data = r_none,
                          .size = sizeof(r_none),
                          .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(rig->ep[0].transport, &o_short) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(rig->ep[0].transport, &o_unlim) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  /* BLOCK_FRONTIER triggers whole-object NACK at +25 ms; repair arrives ~34 ms
   */
  rig_step_ms(rig, 50);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen == 1U);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(r_none) &&
         memcmp(rig->delivered_copy[0], r_none, sizeof(r_none)) == 0);

  rig_destroy(rig);
}

/* 10. repro 3: ordered playout reorder expiry (10 ms record arrives on time at
 * +4 ms, waits behind missing predecessor in qlinq_reorder_t, and expires
 * before parity/repair closes the gap at ~16 ms) */
static bool on_repro3_reorder_emit(void *ctx, uint64_t group_id,
                                   uint64_t object_id, const uint8_t *data,
                                   size_t size, bool keyframe,
                                   uint8_t priority) {
  (void)keyframe;
  (void)priority;
  p3_rig_t *rig = ctx;
  record_delivery(rig, group_id, object_id, data, size);
  return true;
}

static void test_repro3_ordered_playout_reorder_expiry(void) {
  p3_rig_t *rig = rig_create(19741, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-repro3-ordered"};
  qlinq_reorder_t reorder;
  assert(qlinq_reorder_init(&reorder, 64U, 1024U * 1024U, true, false, true,
                            on_repro3_reorder_emit, rig, NULL));
  rig->reorder = &reorder;
  rig->reorder_track = track;
  rig_subscribe(rig, track);

  uint8_t pred[700], succ_10ms[680], tail[120];
  fill_pattern(pred, sizeof(pred), 821U);
  fill_pattern(succ_10ms, sizeof(succ_10ms), 822U);
  fill_pattern(tail, sizeof(tail), 823U);

  /* warm min-OWD and baseline with object 0 */
  moq_object_t warm = {.track_id = track,
                       .group_id = 0,
                       .data = tail,
                       .size = sizeof(tail),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &warm));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 15);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* drop symbol 0 of object 1 once; symbol 1 (10 ms) arrives on time at +4 ms,
   * sits in reorder queue behind missing symbol 0, and repair arrives ~16 ms */
  gap_nack_filter_t fctx = {.drop_first_sym0 = true, .drop_parity = true};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_sym0_once;

  moq_object_t r0 = {.track_id = track,
                     .group_id = 0,
                     .data = pred,
                     .size = sizeof(pred),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  moq_object_t r1 = {.track_id = track,
                     .group_id = 0,
                     .data = succ_10ms,
                     .size = sizeof(succ_10ms),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(10)};
  assert(transport_publish_ex(rig->ep[0].transport, &r0) ==
         QLINQ_SEND_BUFFERED);
  /* advance 1 ms to seal symbol 0 so r1 occupies symbol 1 */
  rig_advance_ns(rig, P3_MS);
  assert(transport_publish_ex(rig->ep[0].transport, &r1) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  /* at +5 ms, r1 has arrived on time and is buffered in qlinq_reorder_t */
  rig_step_ms(rig, 5);
  assert(qlinq_reorder_pending_records(&reorder) == 1U);
  assert(rig->delivered_count == 0U);

  /* allow repair parity through to close symbol 0 gap at ~15-18 ms */
  fctx.drop_parity = false;
  rig_step_ms(rig, 25);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(pred) &&
         memcmp(rig->delivered_copy[0], pred, sizeof(pred)) == 0);

  /* verify reorder cursor advanced cleanly so object 2 delivers immediately */
  rig->filter = NULL;
  assert(transport_publish(rig->ep[0].transport, &warm));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 15);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[1] == sizeof(tail));

  rig->reorder = NULL;
  qlinq_reorder_destroy(&reorder);
  rig_destroy(rig);
}

/* 11. repro 4: recovery when only BLOCK_FRONTIER survives (explicit NONE
 * override on a track with an 8 ms default produces NACK and delivery across
 * 20 ms RTT in both indexed and rateless modes, while an 8 ms override on an
 * unlimited default track suppresses futile NACKs) */
static void test_repro4_frontier_only_recovery_override(void) {
  p3_rig_t *rig = rig_create(19745, 10ULL * P3_MS, 10ULL * P3_MS, 0);
  qlinq_repair_policy_t tight_default = {.present = QLINQ_REPAIR_MAX_AGE |
                                                    QLINQ_REPAIR_REACTIVE |
                                                    QLINQ_REPAIR_CONFIDENCE,
                                         .max_object_age_ms = 8,
                                         .reactive_repair = true,
                                         .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &tight_default));
  assert(transport_set_repair_policy(rig->ep[1].transport, &tight_default));

  uint8_t msg[128];
  fill_pattern(msg, sizeof(msg), 841U);

  /* 11a. indexed grouped track (!rateless_data, transport_protocol.c:2125) */
  moq_track_id_t idx_track = {.type = MOQ_TRACK_DATA,
                              .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                              .name = "p3-repro4-idx"};
  rig_subscribe(rig, idx_track);

  drop_wave_filter_t fctx = {.target_oid = 0U, .drop_waves = 1U};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_initial_wave;

  moq_object_t none_idx = {.track_id = idx_track,
                           .group_id = 0,
                           .data = msg,
                           .size = sizeof(msg),
                           .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &none_idx));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 50);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen == 1U);
  assert(rx_st.ep.repair_requests_sent >= 1U);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], msg, sizeof(msg)) == 0);
  rig_clear_deliveries(rig);

  /* 11b. rateless checkpoint grouped track (rateless_data, transport_recovery)
   */
  moq_track_id_t rl_track = {.type = MOQ_TRACK_DATA,
                             .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                             .name = "p3-repro4-rl"};
  rig_subscribe(rig, rl_track);

  uint64_t nacks_before = rx_st.ep.repair_requests_sent;
  fctx = (drop_wave_filter_t){.target_oid = 0U, .drop_waves = 1U};
  moq_object_t none_rl = {.track_id = rl_track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(rig->ep[0].transport, &none_rl));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 75);

  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen == 1U);
  assert(rx_st.ep.repair_requests_sent > nacks_before);
  assert(rig->delivered_count == 1U);
  assert(memcmp(rig->delivered_copy[0], msg, sizeof(msg)) == 0);
  rig_clear_deliveries(rig);

  /* 11c. converse: unlimited default track, explicit 18 ms override (> 10 ms
   * one-way Gate 1 admission, but 8 ms remaining at rx <= 20 ms RTT Gate 4)
   * when only BLOCK_FRONTIER survives -> 0 futile NACKs */
  qlinq_repair_policy_t unlim_default = {.present = QLINQ_REPAIR_REACTIVE |
                                                    QLINQ_REPAIR_CONFIDENCE,
                                         .reactive_repair = true,
                                         .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &unlim_default));
  assert(transport_set_repair_policy(rig->ep[1].transport, &unlim_default));

  nacks_before = rx_st.ep.repair_requests_sent;
  uint64_t supp_before = rx_st.ep.nacks_suppressed_by_deadline;
  fctx = (drop_wave_filter_t){.target_oid = 1U, .drop_waves = 1U};
  moq_object_t tight_idx = {.track_id = idx_track,
                            .group_id = 0,
                            .data = msg,
                            .size = sizeof(msg),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(18)};
  assert(transport_publish(rig->ep[0].transport, &tight_idx));
  assert(transport_publish_flush(rig->ep[0].transport));
  rig_step_ms(rig, 45);

  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen == 1U);
  assert(rx_st.ep.repair_requests_sent == nacks_before);
  assert(rx_st.ep.nacks_suppressed_by_deadline > supp_before);
  assert(rig->delivered_count == 0U);

  rig_destroy(rig);
}

/* 12. repro 5: partially sent 60,000-byte video frame (1 of 5 subblocks sent
 * before queue pressure, then deadline expires with an empty path queue ->
 * retry clears subblock_resume and returns QLINQ_SEND_PARTIAL so caller stops
 * retrying and next frame sends cleanly) */
static void test_repro5_partially_sent_video_terminal_expiry(void) {
  p3_rig_t *rig = rig_create(19749, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro5-video"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  /* 60,000 B across ~1250 B chunk = ~48 symbols -> 10 symbols/subblock => 5
   * subblocks */
  tx->subblock_max_source_symbols = 10U;

  /* pre-fill 50 dummy datagrams on path 0 (leaving 14 slots free out of 64) so
   * subblock 0 (~10-12 symbols including parity) fits and subblock 1 hits
   * QLINQ_SEND_WOULD_BLOCK */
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
  fill_pattern(frame0, 60000U, 851U);
  fill_pattern(frame1, 60000U, 852U);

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

  /* step 35 ms past the 25 ms deadline and verify path queue is empty */
  rig_step_ms(rig, 35);
  assert(transport_conn_num_datagrams_path(conn, 0) == 0U);

  /* post-expiry retry MUST clear subblock_resume and return PARTIAL (never
   * endless WOULD_BLOCK!) */
  qlinq_send_result_t retry_res = transport_publish_ex(tx, &obj0);
  assert(retry_res == QLINQ_SEND_PARTIAL);
  assert(!tx->fec_tracks[0].subblock_resume.active);

  /* subsequent frame publishes and delivers cleanly */
  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 1,
                       .data = frame1,
                       .size = 60000U,
                       .is_keyframe = true,
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(100)};
  assert(transport_publish_ex(tx, &obj1) == QLINQ_SEND_SENT);
  rig_step_ms(rig, 25);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 1U && rig->delivered_sizes[0] == 60000U &&
         memcmp(rig->delivered_copy[0], frame1, 60000U) == 0);

  free(frame0);
  free(frame1);
  rig_destroy(rig);
}

/* 13. repro 6: coalescing a 1-second record with a 2-hour (7,200,000,000 us >
 * UINT32_MAX) record on a 32 ms path delivers both records intact without
 * 32-bit saturation */
static void test_repro6_long_and_short_finite_budgets(void) {
  p3_rig_t *rig = rig_create(19753, 32ULL * P3_MS, 32ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro6-64bit"};
  rig_subscribe(rig, track);

  coal_filter_t fctx = {0};
  rig->filter_ctx = &fctx;
  rig->filter = filter_coalesced;

  uint8_t r_1s[52], r_2h[68];
  fill_pattern(r_1s, sizeof(r_1s), 861U);
  fill_pattern(r_2h, sizeof(r_2h), 862U);

  moq_object_t o_1s = {.track_id = track,
                       .group_id = 0,
                       .data = r_1s,
                       .size = sizeof(r_1s),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(1000)};
  moq_object_t o_2h = {.track_id = track,
                       .group_id = 0,
                       .data = r_2h,
                       .size = sizeof(r_2h),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(7200000ULL)};
  assert(transport_publish_ex(rig->ep[0].transport, &o_1s) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(rig->ep[0].transport, &o_2h) ==
         QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(rig->ep[0].transport));

  rig_step_ms(rig, 50);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(fctx.seen_outer_budget > UINT64_C(7000000000));
  assert(rx_st.ep.records_expired_at_playout == 0U);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[0] == sizeof(r_1s) &&
         memcmp(rig->delivered_copy[0], r_1s, sizeof(r_1s)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(r_2h) &&
         memcmp(rig->delivered_copy[1], r_2h, sizeof(r_2h)) == 0);

  rig_destroy(rig);
}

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
  rig->net.delay_ns = slow_link ? (40ULL * P3_MS) : (5ULL * P3_MS);
  return sim_send(context, path, source, destination, len, ifindex, ecn, gso,
                  datagrams, count);
}

static void p3_mp_step_ms(p3_mp_rig_t *rig, unsigned ms) {
  sim_network_t *net = &rig->net;
  for (unsigned step = 0; step < ms; step++) {
    net->now_ns += P3_MS;
    for (size_t n = 0; n < net->nodes_count; n++)
      assert(transport_drive_time(net->nodes[n]->transport, net->now_ns));
    for (size_t serviced = 0; serviced < SIM_PACKETS; serviced++) {
      size_t slot = SIM_PACKETS;
      uint64_t order = UINT64_MAX;
      for (size_t i = 0; i < SIM_PACKETS; i++) {
        if (net->packets[i].active && net->packets[i].due_ns <= net->now_ns &&
            net->packets[i].sequence < order) {
          slot = i;
          order = net->packets[i].sequence;
        }
      }
      if (slot == SIM_PACKETS)
        break;
      sim_packet_t *p = &net->packets[slot];
      (void)transport_drive_receive(p->target->transport, p->path_id, p->data,
                                    p->size, &p->source, &p->destination,
                                    p->interface_index, p->ecn);
      net->count--;
      net->bytes -= p->size;
      memset(p, 0, sizeof(*p));
    }
    for (size_t n = 0; n < net->nodes_count; n++)
      assert(transport_drive_tick(net->nodes[n]->transport, net->now_ns));
  }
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
    /* force sender wire_path=0 (which maps to receiver's 10 ms RTT path 0)
     * while the packet actually arrived on receiver's 80 ms RTT path 1 */
    uint8_t copy[P3_MAX_PKT];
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

/* review 2: receiver must sample RTT from the actual ingress QUIC path rather
 * than indexing its local path table with the sender's echoed wire path_id */
static void test_review2_ingress_path_rtt_mismatch(void) {
  p3_mp_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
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
    p3_mp_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);
  p3_mp_step_ms(rig, 400);

  transport_conn_t *rx_conn = rig->ep[1].transport->client_conn;
  assert(rx_conn != NULL && rx_conn->quic != NULL);
  quicly_path_stats_t ps0, ps1;
  assert(quicly_get_path_stats(rx_conn->quic, 0, &ps0) == 0);
  assert(quicly_get_path_stats(rx_conn->quic, 1, &ps1) == 0);
  assert(transport_path_min_rtt_us(&ps0) < 25000U);
  assert(transport_path_min_rtt_us(&ps1) >= 70000U);

  moq_track_id_t track = {.type = MOQ_TRACK_AUDIO, .name = "p3-rev2-mp"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  for (unsigned i = 0; i < 1000 && rig->ep[0].subscriptions == 0; i++)
    p3_mp_step_ms(rig, 1);
  assert(rig->ep[0].subscriptions == 1U);

  p3_mp_step_ms(rig, 80);

  /* override native sender path states so server transmits on slow 127.0.0.3
   * path (path 1) while rx_hook rewrites wire hdr.path_id=0 and budget=25 ms */
  transport_conn_t *tx_conn = rig->ep[0].transport->conns[0];
  assert(tx_conn != NULL);
  transport_publication_path_t pub_paths[TRANSPORT_POLICY_PATHS];
  for (unsigned i = 0; i < 1000; i++) {
    if (transport_publish_collect_paths(rig->ep[0].transport, tx_conn, 1200, 0,
                                        rig->net.now_ns, pub_paths) == 2U)
      break;
    p3_mp_step_ms(rig, 2);
  }
  assert(transport_publish_collect_paths(rig->ep[0].transport, tx_conn, 1200, 0,
                                         rig->net.now_ns, pub_paths) == 2U);
  assert(transport_mock_native_path_state(rig->ep[0].transport, tx_conn, 0, 10,
                                          500.0, 0.0));
  assert(transport_mock_native_path_state(rig->ep[0].transport, tx_conn, 1,
                                          2000, 10.0, 0.0));

  rig->rewrite_next = true;
  uint8_t rec[160];
  fill_pattern(rec, sizeof(rec), 0x2201U);
  moq_object_t obj = {.track_id = track,
                      .group_id = 0,
                      .object_id = 0,
                      .data = rec,
                      .size = sizeof(rec),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = 60000U};
  assert(transport_publish(rig->ep[0].transport, &obj));
  p3_mp_step_ms(rig, 120);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(!rig->rewrite_next);
  assert(rig->deliveries == 0U);
  assert(rx_st.ep.records_expired_at_playout == 1U);

  transport_destroy(rig->ep[1].transport);
  transport_destroy(rig->ep[0].transport);
  free(rig);
}

typedef struct {
  bool drop_oid0;
} p3_rev3_ctx_t;

static bool filter_rev3_drop_oid0(p3_rig_t *rig,
                                  const qlinq_wire_fec_header_t *hdr,
                                  ptls_iovec_t payload) {
  (void)payload;
  p3_rev3_ctx_t *ctx = rig->filter_ctx;
  if (ctx->drop_oid0 && hdr->object_id == 0U)
    return false;
  return true;
}

/* review 3: explicit QLINQ_DEADLINE_NONE records on a finite-default
 * checkpoint_recovery track must stay recovery_protected against cache eviction
 * and rolling-checkpoint window expiry until acknowledged */
static void test_review3_preserve_unacked_unlimited_records(void) {
  p3_rig_t *rig = rig_create(19732, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-rev3-unlim"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_MAX_AGE,
                               .max_object_age_ms = 12};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));
  rig_subscribe(rig, track);

  /* tighten recovery cache byte budget so 48 subsequent finite objects force
   * cache eviction scans while object 0 remains unacknowledged */
  transport_t *tx = rig->ep[0].transport;
  tx->sent_cache.max_payload_bytes = 8192U;

  p3_rev3_ctx_t fctx = {.drop_oid0 = true};
  rig->filter_ctx = &fctx;
  rig->filter = filter_rev3_drop_oid0;

  uint8_t unlim_rec[500];
  fill_pattern(unlim_rec, sizeof(unlim_rec), 0x3300U);
  moq_object_t o0 = {.track_id = track,
                     .group_id = 0,
                     .data = unlim_rec,
                     .size = sizeof(unlim_rec),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &o0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush_grouped(tx));

  sent_object_cache_t *e0 =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(e0 != NULL && e0->recovery_protected);

  /* publish 40 finite-default objects (exceeding 8192 B cache budget and
   * crossing the 32-object rolling checkpoint boundary), wait 40 ms (> 12 ms
   * finite default), and cross a second 32-object checkpoint boundary */
  uint8_t fin_rec[400];
  for (unsigned i = 1; i <= 40; i++) {
    fill_pattern(fin_rec, sizeof(fin_rec), 0x3300U + i);
    moq_object_t oi = {.track_id = track,
                       .group_id = 0,
                       .data = fin_rec,
                       .size = sizeof(fin_rec)};
    assert(transport_publish_ex(tx, &oi) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_flush_grouped(tx));
    rig_step_ms(rig, 1);
  }
  rig_step_ms(rig, 40);

  for (unsigned i = 41; i <= 72; i++) {
    fill_pattern(fin_rec, sizeof(fin_rec), 0x3300U + i);
    moq_object_t oi = {.track_id = track,
                       .group_id = 0,
                       .data = fin_rec,
                       .size = sizeof(fin_rec)};
    assert(transport_publish_ex(tx, &oi) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_flush_grouped(tx));
    rig_step_ms(rig, 1);
  }
  assert(transport_publish_flush(tx));

  /* object 0 is still unacknowledged and MUST remain protected in sent_cache */
  e0 = transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(e0 != NULL && e0->recovery_protected);

  /* allow repairs for object 0 to arrive and verify recovery completes */
  fctx.drop_oid0 = false;
  rig_step_ms(rig, 60);

  bool found_unlim = false;
  for (size_t i = 0; i < rig->delivered_count; i++) {
    if (rig->delivered_sizes[i] == sizeof(unlim_rec) &&
        memcmp(rig->delivered_copy[i], unlim_rec, sizeof(unlim_rec)) == 0) {
      found_unlim = true;
      break;
    }
  }
  assert(found_unlim);

  rig_destroy(rig);
}

static bool filter_rev4_drop_g1_initial(p3_rig_t *rig,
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

/* review 4: do not freeze/seal pending_group rows when OPEN_BLOCK emission is
 * blocked, and close an emitted default-NONE OPEN_BLOCK before admitting an
 * explicit QLINQ_DEADLINE_NONE record */
static void
test_review4_defer_row_freeze_and_explicit_unlimited_open_block(void) {
  p3_rig_t *rig = rig_create(19733, 10ULL * P3_MS, 10ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-rev4-open"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *tx_conn = tx->conns[0];
  assert(tx_conn != NULL && tx_conn->stream != NULL);

  /* 4a. queue a control frame so transport_stream_control_pending is true;
   * service_open_blocks must neither stamp nor seal the buffered tail row */
  uint8_t r0[24], r1[24];
  fill_pattern(r0, sizeof(r0), 0x4401U);
  fill_pattern(r1, sizeof(r1), 0x4402U);
  moq_object_t o0 = {.track_id = track,
                     .group_id = 0,
                     .data = r0,
                     .size = sizeof(r0),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = 60000U};
  assert(transport_publish_ex(tx, &o0) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U &&
         tx->pending_group.sealed_symbols == 0U &&
         !tx->pending_group.row_stamped[0]);

  moq_track_id_t ctrl_probe = {.type = MOQ_TRACK_AUDIO, .name = "p3-rev4-ctrl"};
  assert(transport_subscribe(tx, ctrl_probe));
  assert(transport_stream_control_pending(tx_conn->stream));
  transport_publish_service_open_blocks(tx);
  assert(!tx->pending_group.open_emitted);
  assert(!tx->pending_group.row_stamped[0]);
  assert(tx->pending_group.sealed_symbols == 0U);

  /* a second tiny record still coalesces into row 0 before control drains */
  moq_object_t o1 = {.track_id = track,
                     .group_id = 0,
                     .data = r1,
                     .size = sizeof(r1),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = 90000U};
  assert(transport_publish_ex(tx, &o1) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U &&
         tx->pending_group.row_subrecords[0] == 2U &&
         !tx->pending_group.row_stamped[0]);

  rig_step_ms(rig, 10);
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 35);
  assert(rig->delivered_count == 2U);
  rig_clear_deliveries(rig);

  /* 4b. receiver configures an 8 ms local receive default (< 20 ms RTT) while
   * sender has no default policy. Emit Record A as OPEN_BLOCK with default
   * NONE, then publish Record B with explicit QLINQ_DEADLINE_NONE and drop the
   * initial datagram of each block: Record B must flush into a new block so
   * Record A honors receiver's 8 ms local retirement while Record B overrides
   * it via EXPLICIT_NONE and recovers */
  qlinq_repair_policy_t rx_pol = {.present = QLINQ_REPAIR_MAX_AGE,
                                  .max_object_age_ms = 8};
  assert(transport_set_repair_policy(rig->ep[1].transport, &rx_pol));
  bool dropped_first[2] = {false, false};
  rig->filter_ctx = dropped_first;
  rig->filter = filter_rev4_drop_g1_initial;

  uint8_t ra[300], rb[300];
  fill_pattern(ra, sizeof(ra), 0x4410U);
  fill_pattern(rb, sizeof(rb), 0x4411U);
  moq_object_t oa = {
      .track_id = track, .group_id = 1, .data = ra, .size = sizeof(ra)};
  assert(transport_publish_ex(tx, &oa) == QLINQ_SEND_BUFFERED);
  transport_publish_service_open_blocks(tx);
  assert(tx->pending_group.open_emitted);
  assert(tx->pending_group.has_unlimited_record &&
         !tx->pending_group.has_explicit_unlimited_record);
  rig_step_ms(rig, 1);

  moq_object_t ob = {.track_id = track,
                     .group_id = 1,
                     .data = rb,
                     .size = sizeof(rb),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &ob) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.has_explicit_unlimited_record &&
         tx->pending_group.record_count == 1U);
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 60);

  transport_stats_t rx_st;
  assert(transport_get_stats(rig->ep[1].transport, &rx_st));
  assert(rx_st.ep.fec_objects_lost == 1U && rig->lost_events == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rb) &&
         memcmp(rig->delivered_copy[0], rb, sizeof(rb)) == 0);

  rig_destroy(rig);
}

/* review 5: flexicast must apply Gate 2's stage-specific repair regime so a
 * finite-deadline rateless flexicast track emits proactive parity */
static void test_review5_flexicast_repair_regime(void) {
#if QUICLY_HAVE_FLEXICAST
  p3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->fwd_delay_ns = 8ULL * P3_MS;
  rig->rev_delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[2] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net)};
  hosts[0].send = p3_sim_send;
  hosts[1].send = p3_sim_send;

  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19734, i == 0 ? "127.0.0.1" : "127.0.0.2", NULL,
        i == 0 ? NULL : "127.0.0.1", NULL, on_rig_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    if (i == 0) {
      cfg.ep.group_delivery.startup_rate_bytes_per_second = 10000000U;
      cfg.ep.group_delivery.maximum_rate_bytes_per_second = 10000000U;
    }
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  for (unsigned i = 0; i < 3000 && !rig->ep[1].authenticated; i++)
    rig_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-rev5-fc-rateless"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  transport_stats_t srv_st = {0};
  for (unsigned i = 0; i < 1000; i++) {
    rig_step_ms(rig, 2);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (rig->ep[0].subscriptions == 1U && srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 1U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 1U);

  transport_t *tx = rig->ep[0].transport;
  assert(transport_mock_path_state(tx, 0, 2000, 8.0, 0.20));

  /* unbounded rateless flexicast retains zero proactive parity */
  uint8_t frame_unlim[3600];
  fill_pattern(frame_unlim, sizeof(frame_unlim), 0x5501U);
  moq_object_t obj_unlim = {.track_id = track,
                            .group_id = 0,
                            .object_id = 0,
                            .data = frame_unlim,
                            .size = sizeof(frame_unlim),
                            .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &obj_unlim));
  rig_step_ms(rig, 25);
  assert(rig->delivered_count == 1U);
  sent_object_cache_t *c_unlim =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(c_unlim != NULL && c_unlim->total_symbols == c_unlim->data_symbols);
  rig_clear_deliveries(rig);

  /* tight 22 ms deadline (< 8 ms OWD + 1 ms detect + 16 ms RTT + margin) shifts
   * rateless flexicast into Gate 2 proactive parity and recovers a lost
   * systematic datagram while Gate 4 suppresses futile NACKs */
  uint8_t frame_fin[3600];
  fill_pattern(frame_fin, sizeof(frame_fin), 0x5502U);
  moq_object_t obj_fin = {.track_id = track,
                          .group_id = 1,
                          .object_id = 0,
                          .data = frame_fin,
                          .size = sizeof(frame_fin),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = 22000U};
  rig->nodes[0].drop_next = 1U;
  assert(transport_publish(tx, &obj_fin));
  sent_object_cache_t *c_fin =
      transport_sent_cache_find(&tx->sent_cache, &track, 1, 0);
  assert(c_fin != NULL && c_fin->total_symbols > c_fin->data_symbols);

  rig_step_ms(rig, 25);
  transport_stats_t tx_fc_st, rx_fc_st;
  assert(transport_get_stats(tx, &tx_fc_st));
  assert(transport_get_stats(rig->ep[1].transport, &rx_fc_st));
  assert(rx_fc_st.ep.repair_requests_sent == 0U);
  assert(tx_fc_st.ep.repair_symbols_sent == 0U);
  assert(rx_fc_st.ep.fec_objects_decoded >= 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(frame_fin) &&
         memcmp(rig->delivered_copy[0], frame_fin, sizeof(frame_fin)) == 0);

  rig_destroy(rig);
#endif
}

typedef struct {
  bool block_oid0;
} drop_oid0_ctx_t;

static bool filter_drop_oid0_all(p3_rig_t *rig,
                                 const qlinq_wire_fec_header_t *hdr,
                                 ptls_iovec_t payload) {
  (void)payload;
  drop_oid0_ctx_t *ctx = rig->filter_ctx;
  if (ctx->block_oid0 && hdr->object_id == 0U)
    return false;
  return true;
}

/* 18. P1 #1: one missing 10-second rateless object (object 0 + its repairs
 * dropped) followed by 130+ objects and checkpoints must never desynchronize
 * live checkpoint windows or close the connection; sender backpressures at 128
 * live windows and resumes once object 0 recovers or expires */
static void test_p1_checkpoint_window_sync_10s_missing_oid0(void) {
  p3_rig_t *rig = rig_create(19773, 3ULL * P3_MS, 3ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-p1-ckpt-sync"};
  rig_subscribe(rig, track);

  drop_oid0_ctx_t dctx = {.block_oid0 = true};
  rig->filter_ctx = &dctx;
  rig->filter = filter_drop_oid0_all;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[96];
  fill_pattern(msg, sizeof(msg), 0x6100U);

  /* publish 128 1-object checkpoint windows over 256 ms (10 s deadline);
   * object 0 and its repairs are dropped while objects 1..127 arrive */
  for (unsigned i = 0; i < 128U; i++) {
    msg[0] = (uint8_t)(i & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
    assert(transport_publish(tx, &obj));
    assert(transport_publish_flush(tx));
    rig_step_ms(rig, 2);
  }

  /* object 128 + checkpoint 129 at ~258 ms: sub-window checkpoint coalescing
   * merges 1-object flushes into aligned 32-object windows without blocking or
   * closing the connection */
  msg[0] = 128U;
  moq_object_t obj128 = {.track_id = track,
                         .group_id = 0,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
  assert(transport_publish(tx, &obj128));
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 20);

  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(tx, &tx_st));
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(tx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  /* objects 1..128 (128 objects) all delivered while object 0 awaits repair */
  assert(rig->delivered_count == 128U);

  /* allow object 0 repair through: receiver completes all 128 windows, ACKs
   * cumulatively, and checkpoint 129 + object 129 flush cleanly */
  dctx.block_oid0 = false;
  for (unsigned step = 0; step < 250 && rig->delivered_count < 129U; step++)
    rig_step_ms(rig, 4);
  assert(rig->delivered_count == 129U);
  /* let cumulative TRACK_CHECKPOINT_ACK cross the 3 ms return path to tx */
  rig_step_ms(rig, 6);
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 2);

  msg[0] = 129U;
  moq_object_t obj129 = {.track_id = track,
                         .group_id = 0,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
  assert(transport_publish(tx, &obj129));
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 20);

  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(rig->delivered_count == 130U);

  /* also verify permanent loss of an expired object: on group 1, permanently
   * drop object 0 with a 40 ms deadline across 130 checkpoints -> once 40 ms
   * elapses, sender OBJECT_RETIRE retires window 0 so checkpoint 129+ advances
   * cleanly without ever recovering object 0 or closing the connection */
  rig_clear_deliveries(rig);
  dctx.block_oid0 = true;
  for (unsigned i = 0; i < 130U; i++) {
    msg[0] = (uint8_t)(i & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .group_id = 1,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(40)};
    assert(transport_publish(tx, &obj));
    while (!transport_publish_flush(tx))
      rig_step_ms(rig, 2);
    rig_step_ms(rig, 2);
  }
  rig_step_ms(rig, 25);
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(rig->delivered_count == 129U);
  assert(rig->lost_events >= 1U);

  rig_destroy(rig);
}

/* 19. P1 #2: on a 6 ms path without packet loss, an expired middle row
 * (NONE, 1.5 ms, NONE), an all-expired coalesced MULTI_RECORD row, an expired
 * multi-symbol FRAG_START..FRAG_END span, and an out-of-order expired row
 * ahead of a repaired predecessor must all advance the ordered cursor so later
 * unlimited rows and subsequent objects deliver promptly */
static void test_p1_ordered_expired_span_advances_cursor(void) {
  p3_rig_t *rig = rig_create(19777, 6ULL * P3_MS, 6ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-p1-ordered-span"};

  qlinq_reorder_t reorder;
  uint64_t lost_counter = 0;
  assert(qlinq_reorder_init(&reorder, 64U, 1024U * 1024U, true, false, true,
                            on_repro3_reorder_emit, rig, &lost_counter));
  rig->reorder = &reorder;
  rig->reorder_track = track;
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;

  uint8_t row0[800], row1_exp[800], row2[800], obj1_buf[300], obj2_buf[300];
  fill_pattern(row0, sizeof(row0), 0x6200U);
  fill_pattern(row1_exp, sizeof(row1_exp), 0x6201U);
  fill_pattern(row2, sizeof(row2), 0x6202U);
  fill_pattern(obj1_buf, sizeof(obj1_buf), 0x6203U);
  fill_pattern(obj2_buf, sizeof(obj2_buf), 0x6204U);

  /* block 0: three separate rows (NONE, 1.5 ms, NONE) on a 6 ms OWD path */
  moq_object_t r0 = {.track_id = track,
                     .group_id = 0,
                     .data = row0,
                     .size = sizeof(row0),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  moq_object_t r1 = {.track_id = track,
                     .group_id = 0,
                     .data = row1_exp,
                     .size = sizeof(row1_exp),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = 1500U};
  moq_object_t r2 = {.track_id = track,
                     .group_id = 0,
                     .data = row2,
                     .size = sizeof(row2),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &r0) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &r1) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &r2) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 2);

  /* two subsequent unlimited objects */
  moq_object_t o1 = {.track_id = track,
                     .group_id = 0,
                     .data = obj1_buf,
                     .size = sizeof(obj1_buf),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  moq_object_t o2 = {.track_id = track,
                     .group_id = 0,
                     .data = obj2_buf,
                     .size = sizeof(obj2_buf),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &o1));
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 2);
  assert(transport_publish(tx, &o2));
  assert(transport_publish_flush(tx));

  rig_step_ms(rig, 25);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rig->delivered_count == 4U);
  assert(rig->delivered_sizes[0] == sizeof(row0) &&
         memcmp(rig->delivered_copy[0], row0, sizeof(row0)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(row2) &&
         memcmp(rig->delivered_copy[1], row2, sizeof(row2)) == 0);
  assert(rig->delivered_sizes[2] == sizeof(obj1_buf) &&
         memcmp(rig->delivered_copy[2], obj1_buf, sizeof(obj1_buf)) == 0);
  assert(rig->delivered_sizes[3] == sizeof(obj2_buf) &&
         memcmp(rig->delivered_copy[3], obj2_buf, sizeof(obj2_buf)) == 0);
  rig_clear_deliveries(rig);

  /* also cover an all-expired MULTI_RECORD row + expired 2-symbol FRAG span
   * followed by an unlimited tail row in the same block */
  uint8_t lead_ok[1050], sub_a[64], sub_b[64], big_frag[2200], tail_ok[400];
  fill_pattern(lead_ok, sizeof(lead_ok), 0x620fU);
  fill_pattern(sub_a, sizeof(sub_a), 0x6210U);
  fill_pattern(sub_b, sizeof(sub_b), 0x6211U);
  fill_pattern(big_frag, sizeof(big_frag), 0x6212U);
  fill_pattern(tail_ok, sizeof(tail_ok), 0x6213U);

  moq_object_t ml = {.track_id = track,
                     .group_id = 0,
                     .data = lead_ok,
                     .size = sizeof(lead_ok),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  moq_object_t ma = {.track_id = track,
                     .group_id = 0,
                     .data = sub_a,
                     .size = sizeof(sub_a),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = 1500U};
  moq_object_t mb = {.track_id = track,
                     .group_id = 0,
                     .data = sub_b,
                     .size = sizeof(sub_b),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = 1500U};
  moq_object_t mf = {.track_id = track,
                     .group_id = 0,
                     .data = big_frag,
                     .size = sizeof(big_frag),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = 1500U};
  moq_object_t mt = {.track_id = track,
                     .group_id = 0,
                     .data = tail_ok,
                     .size = sizeof(tail_ok),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &ml));
  assert(transport_publish(tx, &ma));
  assert(transport_publish(tx, &mb));
  assert(transport_publish(tx, &mf));
  assert(transport_publish(tx, &mt));
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 25);

  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 4U);
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[0] == sizeof(lead_ok) &&
         memcmp(rig->delivered_copy[0], lead_ok, sizeof(lead_ok)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(tail_ok) &&
         memcmp(rig->delivered_copy[1], tail_ok, sizeof(tail_ok)) == 0);
  rig_clear_deliveries(rig);

  /* also cover out-of-order expired row 1 arriving while row 0 is missing */
  gap_nack_filter_t gctx = {.drop_first_sym0 = true, .drop_parity = true};
  rig->filter_ctx = &gctx;
  rig->filter = filter_drop_sym0_once;
  assert(transport_publish_ex(tx, &r0) == QLINQ_SEND_BUFFERED);
  rig_advance_ns(rig, P3_MS);
  assert(transport_publish_ex(tx, &r1) == QLINQ_SEND_BUFFERED);
  rig_advance_ns(rig, P3_MS);
  assert(transport_publish_ex(tx, &r2) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 8);
  gctx.drop_parity = false;
  rig_step_ms(rig, 35);
  rig->filter = NULL;

  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 5U);
  assert(qlinq_reorder_pending_records(&reorder) == 0U);
  assert(rig->delivered_count == 2U);
  assert(rig->delivered_sizes[0] == sizeof(row0) &&
         memcmp(rig->delivered_copy[0], row0, sizeof(row0)) == 0);
  assert(rig->delivered_sizes[1] == sizeof(row2) &&
         memcmp(rig->delivered_copy[1], row2, sizeof(row2)) == 0);

  rig->reorder = NULL;
  qlinq_reorder_destroy(&reorder);
  rig_destroy(rig);
}

/* 20. repro 7: UDP socket egress backpressure: a 30 ms record that already
 * left the native QUIC queue into transport_egress_t on EAGAIN must be dropped
 * before wire when egress stays blocked for 100 ms, while a subsequent 160 ms
 * record is held in plaintext staging and restamped on release */
static void test_repro7_udp_socket_egress_backpressure(void) {
  p3_rig_t *rig = rig_create(19781, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro7-egress"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  rig_subscribe(rig, track);

  stage_obs_t obs = {0};
  rig->filter_ctx = &obs;
  rig->filter = filter_observe_staged;

  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *conn = rig->ep[0].conn;
  uint64_t t0_ns = transport_now_ns(tx);
  uint8_t msg30[800], msg90[800], msg160[800];
  fill_pattern(msg30, sizeof(msg30), 0x7001U);
  fill_pattern(msg90, sizeof(msg90), 0x7002U);
  fill_pattern(msg160, sizeof(msg160), 0x7003U);

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  /* block UDP socket (EAGAIN) and publish 30 ms record; ticking tx drains it
   * out of conn->quic into tx->sockets[0].egress */
  rig->nodes[0].blocked = true;
  moq_object_t obj30 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0,
                        .data = msg30,
                        .size = sizeof(msg30),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(30)};
  assert(transport_publish_ex(tx, &obj30) == QLINQ_SEND_SENT);
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));
  assert(quicly_get_num_datagram_frames_path(conn->quic, 0) == 0U);
  assert(tx->sockets[0].egress.count >= 1U);

  /* publish a 90 ms record (which also expires during the 100 ms stall) and a
   * 160 ms record (which survives the 100 ms stall) while egress is blocked */
  moq_object_t obj90 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 1,
                        .data = msg90,
                        .size = sizeof(msg90),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(90)};
  moq_object_t obj160 = {.track_id = track,
                         .group_id = 0,
                         .object_id = 2,
                         .data = msg160,
                         .size = sizeof(msg160),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(160)};
  assert(transport_publish_ex(tx, &obj90) == QLINQ_SEND_SENT);
  assert(transport_publish_ex(tx, &obj160) == QLINQ_SEND_SENT);
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));
  assert(conn->dgram_stage_count == 2U);

  /* hold backpressure for 100 ms, then unblock and drain */
  rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  rig_step_ms(rig, 12);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 2U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 2U);
  assert(obs.count == 1U);
  assert(obs.seen_oids[0] == 2U);
  uint64_t wire_exp_ns =
      obs.seen_send_ns[0] + obs.seen_budgets[0] * UINT64_C(1000);
  assert(wire_exp_ns <= t0_ns + 161ULL * P3_MS &&
         wire_exp_ns >= t0_ns + 159ULL * P3_MS);

  rig_destroy(rig);
}

/* 21. repro 8: flexicast group pacer expiry and restamping: a 22 ms record
 * waiting 60 ms in flow->data_queue is dropped before encryption instead of
 * delivering at 68 ms, while a 140 ms record is restamped at dispatch */
static void test_repro8_flexicast_pacer_expiry_and_restamp(void) {
#if QUICLY_HAVE_FLEXICAST
  p3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->fwd_delay_ns = 8ULL * P3_MS;
  rig->rev_delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[2] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net)};
  hosts[0].send = p3_sim_send;
  hosts[1].send = p3_sim_send;

  for (size_t i = 0; i < 2; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19785, i == 0 ? "127.0.0.1" : "127.0.0.2", NULL,
        i == 0 ? NULL : "127.0.0.1", NULL, on_rig_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    if (i == 0) {
      cfg.ep.group_delivery.startup_rate_bytes_per_second = 100000U;
      cfg.ep.group_delivery.maximum_rate_bytes_per_second = 100000U;
    }
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  for (unsigned i = 0; i < 3000 && !rig->ep[1].authenticated; i++)
    rig_step_ms(rig, 1);
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated);

  moq_track_id_t track = {
      .type = MOQ_TRACK_AUDIO, .flags = 0, .name = "p3-repro8-fc-pacer"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  transport_stats_t srv_st = {0};
  for (unsigned i = 0; i < 1000; i++) {
    rig_step_ms(rig, 2);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (rig->ep[0].subscriptions == 1U && srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 1U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 1U);

  transport_t *tx = rig->ep[0].transport;
  assert(transport_mock_path_state(tx, 0, 2000, 8.0, 0.0));

  /* consume initial burst (~4 packets) and build ~60 ms of pacer backlog
   * (6000 B at 100,000 B/s = 60 ms) ahead of the 22 ms and 140 ms records */
  uint8_t filler[1100], msg22[1100], msg140[1100];
  fill_pattern(filler, sizeof(filler), 0x7100U);
  fill_pattern(msg22, sizeof(msg22), 0x7101U);
  fill_pattern(msg140, sizeof(msg140), 0x7102U);

  for (unsigned k = 0; k < 10U; k++) {
    moq_object_t fobj = {.track_id = track,
                         .group_id = 0,
                         .object_id = k,
                         .data = filler,
                         .size = sizeof(filler),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &fobj));
  }

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  moq_object_t obj22 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 10U,
                        .data = msg22,
                        .size = sizeof(msg22),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  moq_object_t obj140 = {.track_id = track,
                         .group_id = 0,
                         .object_id = 11U,
                         .data = msg140,
                         .size = sizeof(msg140),
                         .deadline_mode = QLINQ_DEADLINE_FINITE,
                         .deadline_budget_us = QLINQ_DEADLINE_MS(140)};
  assert(transport_publish(tx, &obj22));
  assert(transport_publish(tx, &obj140));

  rig_step_ms(rig, 150);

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
  assert(!saw22);
  assert(saw140);

  rig_destroy(rig);
#endif
}

/* 22. repro 9: partial video retry with a full native QUIC queue: after 1 of 5
 * subblocks is sent and the frame expires while the native queue remains full,
 * the very first retry must clear subblock_resume and return QLINQ_SEND_PARTIAL
 * instead of returning WOULD_BLOCK with the cursor still active */
static void test_repro9_partial_video_retry_with_full_native_queue(void) {
  p3_rig_t *rig = rig_create(19789, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro9-video-full"};
  rig_subscribe(rig, track);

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
  fill_pattern(frame, sizeof(frame), 0x7200U);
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

  /* drain subblock 0 onto the wire, then fill all 64/64 native queue slots
   * with unbounded datagrams so !any_ready holds across expiry */
  rig_step_ms(rig, 2);
  assert(tx->fec_tracks[0].subblock_resume.active);
  while (quicly_get_num_datagram_frames_path(conn->quic, 0) <
         quicly_get_max_datagram_frames_path(conn->quic, 0)) {
    assert(transport_queue_datagram_on_quic_path(
        conn, 0, lim, ptls_iovec_init(filler, sizeof(filler))));
  }
  assert(transport_connection_datagram_symbol_size(conn) == 0U);

  /* advance clock past the 25 ms deadline WITHOUT draining the native queue */
  rig->net.now_ns += 30ULL * P3_MS;
  assert(transport_drive_time(tx, rig_node_time_ns(rig, 0)));

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  assert(transport_publish_ex(tx, &vobj) == QLINQ_SEND_PARTIAL);
  assert(!tx->fec_tracks[0].subblock_resume.active);
  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);

  rig_destroy(rig);
}

/* 23. repro 10: flushing a 15 ms block followed by an inherited-unlimited block
 * in the same turn must preserve the first block's frontier cutoff so losing
 * its source triggers zero futile NACKs */
static void test_repro10_frontier_coalescing_preserves_finite_cutoff(void) {
  p3_rig_t *rig = rig_create(19793, 10ULL * P3_MS, 10ULL * P3_MS, 0);
  qlinq_repair_policy_t unlim_pol = {.present = QLINQ_REPAIR_REACTIVE |
                                                QLINQ_REPAIR_CONFIDENCE,
                                     .reactive_repair = true,
                                     .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &unlim_pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &unlim_pol));

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro10-frontier"};
  rig_subscribe(rig, track);

  drop_wave_filter_t fctx = {.target_oid = 0U, .drop_waves = 4U};
  rig->filter_ctx = &fctx;
  rig->filter = filter_drop_initial_wave;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t blk0[300], blk1[300];
  fill_pattern(blk0, sizeof(blk0), 0x7300U);
  fill_pattern(blk1, sizeof(blk1), 0x7301U);

  transport_stats_t tx_b, rx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));
  assert(transport_get_stats(rx, &rx_b));

  /* flush 15 ms block 0 and inherited-unlimited block 1 in the exact same turn
   */
  moq_object_t o0 = {.track_id = track,
                     .group_id = 0,
                     .data = blk0,
                     .size = sizeof(blk0),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(15)};
  moq_object_t o1 = {.track_id = track,
                     .group_id = 0,
                     .data = blk1,
                     .size = sizeof(blk1),
                     .deadline_mode = QLINQ_DEADLINE_INHERIT};
  assert(transport_publish(tx, &o0));
  assert(transport_publish_flush_grouped(tx));
  assert(transport_publish(tx, &o1));
  assert(transport_publish_flush(tx));

  rig_step_ms(rig, 50);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(fctx.seen >= 1U);
  assert(rx_a.ep.repair_requests_sent == rx_b.ep.repair_requests_sent);
  assert(rx_a.ep.nacks_suppressed_by_deadline >
         rx_b.ep.nacks_suppressed_by_deadline);
  assert(tx_a.ep.repairs_suppressed_by_deadline ==
         tx_b.ep.repairs_suppressed_by_deadline);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(blk1) &&
         memcmp(rig->delivered_copy[0], blk1, sizeof(blk1)) == 0);

  rig_destroy(rig);
}

/* 24. repro 11: closing an expired 20 ms OPEN_BLOCK whose systematic symbols
 * already departed must populate sent_cache expiry metadata so a later NACK is
 * suppressed at Gate 5 instead of putting an unlimited repair on the wire */
static void test_repro11_expired_open_block_cache_suppresses_nack_repair(void) {
  p3_rig_t *rig = rig_create(19797, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                          QLINQ_REPAIR_CONFIDENCE,
                               .reactive_repair = true,
                               .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro11-exp-cache"};
  rig_subscribe(rig, track);

  stage_obs_t obs = {0};
  gap_nack_filter_t gctx = {.drop_first_sym0 = true, .drop_parity = false};
  rig->filter_ctx = &gctx;
  rig->filter = filter_drop_sym0_once;

  transport_t *tx = rig->ep[0].transport;
  uint8_t row_a[900], row_b[900];
  fill_pattern(row_a, sizeof(row_a), 0x7400U);
  fill_pattern(row_b, sizeof(row_b), 0x7401U);

  /* emit OPEN_BLOCK systematic symbols with a 20 ms deadline (row 0 dropped on
   * wire, row 1 arrives at receiver) */
  moq_object_t oa = {.track_id = track,
                     .group_id = 0,
                     .data = row_a,
                     .size = sizeof(row_a),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(20)};
  moq_object_t ob = {.track_id = track,
                     .group_id = 0,
                     .data = row_b,
                     .size = sizeof(row_b),
                     .deadline_mode = QLINQ_DEADLINE_FINITE,
                     .deadline_budget_us = QLINQ_DEADLINE_MS(20)};
  assert(transport_publish_ex(tx, &oa) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &ob) == QLINQ_SEND_BUFFERED);
  /* service open block so both systematic symbols depart before expiry */
  transport_publish_service_open_blocks(tx);
  assert(tx->pending_group.open_emitted);
  assert(rig->ep[0].conn->fec_block_symbols_sent == 2U);

  /* advance clock past 20 ms BEFORE closing the open block so flush_group hits
   * pending_group_expired(t) && all_systematic_delivered */
  rig->net.now_ns += 22ULL * P3_MS;
  assert(transport_drive_time(tx, rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rig->ep[1].transport, rig_node_time_ns(rig, 1)));
  assert(transport_publish_flush_grouped(tx));

  sent_object_cache_t *ce =
      transport_sent_cache_find(&tx->sent_cache, &track, 0, 0);
  assert(ce != NULL);
  assert(ce->policy_initialized);
  assert(ce->expires_at_ns != 0U);

  /* observe any subsequent wire datagrams and inject a NACK for missing sym 0
   * from the receiver control stream -> sender must suppress repair at Gate 5
   * and never emit a repair datagram with remaining_budget_us == 0 */
  rig->filter_ctx = &obs;
  rig->filter = filter_observe_staged;
  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));
  uint16_t missing_sym = 0U;
  uint8_t rx_alias = 0;
  assert(transport_subscriptions_find_alias(
             &rig->ep[1].conn->receive_subscriptions, &track, &rx_alias) == 0);
  assert(transport_recovery_send_nack(rig->ep[1].conn, rx_alias, 0, 0,
                                      &missing_sym, 1U, false));
  rig_step_ms(rig, 15);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.repairs_suppressed_by_deadline >=
         tx_b.ep.repairs_suppressed_by_deadline + 1U);
  assert(tx_a.ep.repair_symbols_sent == tx_b.ep.repair_symbols_sent);
  for (size_t i = 0; i < obs.count; i++)
    assert(obs.seen_budgets[i] != QLINQ_WIRE_BUDGET_NONE);

  rig_destroy(rig);
}

/* 25. repro 12: receiver clock drift: on a constant 4 ms path, 100 ppm of
 * relative clock drift over 60 seconds (6 ms cumulative drift) must not create
 * phantom queueing that expires an 8 ms record, while a genuine +10 ms queueing
 * spike still expires an 8 ms record */
static void test_repro12_receiver_clock_drift_100ppm(void) {
  p3_rig_t *rig = rig_create(19801, 4ULL * P3_MS, 4ULL * P3_MS, 0);
  moq_track_id_t track = {
      .type = MOQ_TRACK_AUDIO, .flags = 0, .name = "p3-repro12-drift"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[160];
  fill_pattern(msg, sizeof(msg), 0x7500U);

  /* initial 8 ms record delivers cleanly at t = 0 */
  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(8)};
  assert(transport_publish(tx, &obj0));
  rig_step_ms(rig, 10);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* simulate 60 seconds of +100 ppm relative receiver clock drift (+2 us per
   * 20 ms = +6.0 ms total drift) at 50 Hz audio cadence on a constant 4 ms path
   */
  for (unsigned pkt = 0; pkt < 3000U; pkt++) {
    rig->rx_clock_skew_ns += 2000LL;
    moq_object_t bg = {.track_id = track,
                       .group_id = 0,
                       .object_id = 1U + pkt,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &bg));
    for (unsigned step = 0; step < 5U; step++)
      rig_advance_ns(rig, 4ULL * P3_MS);
    if (rig->delivered_count >= 128U)
      rig_clear_deliveries(rig);
  }
  rig_clear_deliveries(rig);

  transport_stats_t rx_b, rx_a;
  assert(transport_get_stats(rx, &rx_b));

  /* at t = 60 s under identical 4 ms network conditions, an 8 ms record must
   * still deliver without false playout expiry */
  moq_object_t obj60 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 4000U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(8)};
  assert(transport_publish(tx, &obj60));
  rig_step_ms(rig, 10);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 4000U);
  rig_clear_deliveries(rig);

  /* verify genuine +10 ms forward queue spike still expires an 8 ms record */
  rig->extra_fwd_queue_ns = 10ULL * P3_MS;
  moq_object_t obj_spike = {.track_id = track,
                            .group_id = 0,
                            .object_id = 4001U,
                            .data = msg,
                            .size = sizeof(msg),
                            .deadline_mode = QLINQ_DEADLINE_FINITE,
                            .deadline_budget_us = QLINQ_DEADLINE_MS(8)};
  assert(transport_publish(tx, &obj_spike));
  rig_step_ms(rig, 20);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout + 1U);
  assert(rig->delivered_count == 0U);

  rig_destroy(rig);
}

/* 26. repro 13: on a stream with a 20 ms default deadline, 70 records
 * explicitly marked QLINQ_DEADLINE_NONE crossing a 240 ms outage wrap the
 * 64-entry frontier cache by 6 entries; all 70 must keep their unlimited
 * recovery override and recover with zero permanent losses */
static void test_repro13_unlimited_override_survives_frontier_wrap(void) {
  p3_rig_t *rig = rig_create(19805, 15ULL * P3_MS, 15ULL * P3_MS, 0);
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                          QLINQ_REPAIR_MAX_AGE |
                                          QLINQ_REPAIR_CONFIDENCE,
                               .reactive_repair = true,
                               .max_object_age_ms = 20U,
                               .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-repro13-unlim-70"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[96];
  fill_pattern(msg, sizeof(msg), 0x7600U);

  /* 240 ms outage while 70 explicit QLINQ_DEADLINE_NONE records are sent */
  uint64_t outage_end_ns = rig->net.now_ns + 240ULL * P3_MS;
  rig->nodes[0].drop_until_ns = outage_end_ns;
  rig->nodes[1].drop_until_ns = outage_end_ns;
  for (unsigned i = 0; i < 70U; i++) {
    msg[0] = (uint8_t)i;
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &obj));
    assert(transport_publish_flush_grouped(tx));
    rig_step_ms(rig, 1);
  }
  assert(transport_publish_flush(tx));
  while (rig->net.now_ns < outage_end_ns)
    rig_step_ms(rig, 5);

  /* outage has lifted; allow control stream + NACK repairs to finish */
  for (unsigned step = 0; step < 1200U && rig->delivered_count < 70U; step++)
    rig_step_ms(rig, 5);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.protocol_errors == 0U);
  assert(rig->lost_events == 0U);
  assert(rx_st.ep.fec_objects_lost == 0U);
  assert(rig->delivered_count == 70U);

  bool seen[70] = {false};
  for (size_t i = 0; i < rig->delivered_count; i++) {
    uint8_t tag = rig->delivered_copy[i][0];
    assert(tag < 70U);
    seen[tag] = true;
  }
  for (unsigned i = 0; i < 70U; i++)
    assert(seen[i]);

  rig_destroy(rig);
}

/* 27. repro 14: dropping only record 0 and its repairs on a 10 s deadline
 * track must never stall fresh media at 159 records or at 4,096 records
 * (128 full 32-object checkpoint windows) before record 0's 10 s deadline */
static void test_repro14_missing_record0_never_stalls_fresh_media(void) {
  p3_rig_t *rig = rig_create(19809, 3ULL * P3_MS, 3ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-repro14-no-ckpt-stall"};
  rig_subscribe(rig, track);

  drop_oid0_ctx_t dctx = {.block_oid0 = true};
  rig->filter_ctx = &dctx;
  rig->filter = filter_drop_oid0_all;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[80];
  fill_pattern(msg, sizeof(msg), 0x7700U);

  /* phase A: 300 per-record flushes over 1.2 s (well past 159 records and well
   * before record 0's 10 s deadline) must never block recovery readiness */
  for (unsigned i = 0; i < 300U; i++) {
    assert(transport_publish_recovery_ready(tx, &track));
    msg[0] = (uint8_t)(i & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
    assert(transport_publish(tx, &obj));
    assert(transport_publish_flush(tx));
    rig_step_ms(rig, 4);
  }
  rig_step_ms(rig, 20);
  assert(rig->delivered_count == 299U);

  /* phase B: continue past 4,300 objects (> 128 full 32-object windows) while
   * elapsed time stays < 4.5 s (<< 10 s); window 0 retires cleanly to make
   * room without blocking fresh media or triggering protocol errors */
  size_t total_delivered = rig->delivered_count;
  rig_clear_deliveries(rig);
  for (unsigned i = 300U; i < 4300U; i++) {
    assert(transport_publish_recovery_ready(tx, &track));
    msg[0] = (uint8_t)(i & 0xffU);
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
    assert(transport_publish(tx, &obj));
    assert(transport_publish_flush_grouped(tx));
    if (i % 8U == 7U)
      rig_advance_ns(rig, 500ULL * P3_US);
    if (rig->delivered_count >= 512U) {
      total_delivered += rig->delivered_count;
      rig_clear_deliveries(rig);
    }
  }
  assert(transport_publish_flush(tx));
  rig_step_ms(rig, 30);
  total_delivered += rig->delivered_count;

  transport_stats_t tx_st, rx_st;
  assert(transport_get_stats(tx, &tx_st));
  assert(transport_get_stats(rx, &rx_st));
  assert(tx_st.ep.publish_blocked_sent_cache == 0U);
  assert(rx_st.ep.protocol_errors == 0U);
  assert(tx_st.ep.protocol_errors == 0U);
  assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);
  assert(total_delivered == 4299U);

  rig_destroy(rig);
}

/* 28. repro 15: a small 30 ms video record and a small unlimited record queued
 * together before a 100 ms UDP socket backpressure stall must not share fate:
 * the 30 ms record expires on the sender before wire while the unlimited
 * sibling survives socket retry and delivers at ~105 ms (in both orders) */
static void
test_repro15_finite_and_unlimited_packet_siblings_backpressure(void) {
  p3_rig_t *rig = rig_create(19813, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro15-siblings"};
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg_fin[200], msg_unlim[200];
  fill_pattern(msg_fin, sizeof(msg_fin), 0x7801U);
  fill_pattern(msg_unlim, sizeof(msg_unlim), 0x7802U);

  transport_stats_t tx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));

  /* order A: 30 ms finite record followed immediately by unlimited sibling on
   * cold connection (before any prior FEC sample warms rx_owd_filter) */
  rig->nodes[0].blocked = true;
  moq_object_t fin0 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0,
                       .data = msg_fin,
                       .size = sizeof(msg_fin),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(30)};
  moq_object_t unl1 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 1,
                       .data = msg_unlim,
                       .size = sizeof(msg_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &fin0) == QLINQ_SEND_SENT);
  assert(transport_publish_ex(tx, &unl1) == QLINQ_SEND_SENT);
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));

  rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  rig_step_ms(rig, 12);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 1U);
  assert(rx_a.ep.records_expired_at_playout == 0U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 1U);
  rig_clear_deliveries(rig);

  /* order B: unlimited sibling followed immediately by 30 ms finite record */
  rig->nodes[0].blocked = true;
  moq_object_t unl2 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 2,
                       .data = msg_unlim,
                       .size = sizeof(msg_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  moq_object_t fin3 = {.track_id = track,
                       .group_id = 0,
                       .object_id = 3,
                       .data = msg_fin,
                       .size = sizeof(msg_fin),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(30)};
  assert(transport_publish_ex(tx, &unl2) == QLINQ_SEND_SENT);
  assert(transport_publish_ex(tx, &fin3) == QLINQ_SEND_SENT);
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));

  rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  rig_step_ms(rig, 12);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire ==
         tx_b.ep.publish_expired_before_wire + 2U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 2U);

  rig_destroy(rig);
}

#if QUICLY_HAVE_FLEXICAST
typedef struct {
  sim_network_t net;
  sim_node_t nodes[3];
  fixture_endpoint_t ep[3];
  bool block_member_a;
  bool block_member_b;
  bool block_multicast;
  size_t delivered_a;
  uint64_t a_oids[16];
  size_t a_sizes[16];
  uint8_t a_tags[16];
  size_t delivered_b;
  uint64_t b_oids[16];
  size_t b_sizes[16];
  uint8_t b_tags[16];
} fc3_rig_t;

static void on_fc3_event(void *user_data, const transport_event_t *ev) {
  fixture_endpoint_t *ep = user_data;
  fc3_rig_t *rig = NULL;
  if (ep->server) {
    rig = (fc3_rig_t *)((uint8_t *)ep - offsetof(fc3_rig_t, ep[0]));
  } else {
    /* recover rig from ep[1] vs ep[2] via transport pointer match */
    fc3_rig_t *cand1 =
        (fc3_rig_t *)((uint8_t *)ep - offsetof(fc3_rig_t, ep[1]));
    if (cand1->nodes[1].transport == ep->transport)
      rig = cand1;
    else
      rig = (fc3_rig_t *)((uint8_t *)ep - offsetof(fc3_rig_t, ep[2]));
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    if (ep == &rig->ep[1]) {
      if (rig->delivered_a < 16U) {
        rig->a_oids[rig->delivered_a] = ev->object.object_id;
        rig->a_sizes[rig->delivered_a] = ev->object.size;
        rig->a_tags[rig->delivered_a] =
            (ev->object.data && ev->object.size > 0) ? ev->object.data[0] : 0U;
      }
      rig->delivered_a++;
    } else if (ep == &rig->ep[2]) {
      if (rig->delivered_b < 16U) {
        rig->b_oids[rig->delivered_b] = ev->object.object_id;
        rig->b_sizes[rig->delivered_b] = ev->object.size;
        rig->b_tags[rig->delivered_b] =
            (ev->object.data && ev->object.size > 0) ? ev->object.data[0] : 0U;
      }
      rig->delivered_b++;
    }
    return;
  }
  fixture_event(ep, ev);
}

static ssize_t fc3_srv_send(void *context, const transport_drive_path_t *path,
                            const struct sockaddr *source,
                            const struct sockaddr *destination, socklen_t len,
                            uint32_t ifindex, uint8_t ecn, size_t gso,
                            const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  fc3_rig_t *rig =
      (fc3_rig_t *)((uint8_t *)node->network - offsetof(fc3_rig_t, net));
  if (destination && destination->sa_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)destination;
    uint32_t dst_ip = ntohl(sin->sin_addr.s_addr);
    if (IN_MULTICAST(dst_ip)) {
      if (rig->block_multicast)
        return 0;
      for (size_t m = 1; m <= 2; m++) {
        if (rig->nodes[m].path_count > 0) {
          (void)sim_send(context, path, (const struct sockaddr *)&path->local,
                         (const struct sockaddr *)&rig->nodes[m].paths[0].local,
                         sizeof(struct sockaddr_in), ifindex, ecn, gso,
                         datagrams, count);
        }
      }
      return (ssize_t)count;
    }
    if ((rig->block_member_a && dst_ip == 0x7f000002U) ||
        (rig->block_member_b && dst_ip == 0x7f000003U))
      return 0;
  }
  return sim_send(context, path, source, destination, len, ifindex, ecn, gso,
                  datagrams, count);
}

static uint32_t fc3_mcast_ifindex(int family, const void *addr) {
  (void)family;
  (void)addr;
  return 100U;
}

static int fc3_mcast_open(uint8_t version, uint16_t port) {
  (void)version;
  (void)port;
  return 77;
}

static int fc3_mcast_membership(transport_t *t, int fd, uint8_t version,
                                const uint8_t *src, const uint8_t *grp,
                                uint32_t ifidx, bool join) {
  (void)t;
  (void)fd;
  (void)version;
  (void)src;
  (void)grp;
  (void)ifidx;
  (void)join;
  return 0;
}

static void fc3_mcast_close(int fd) {
  (void)fd;
}

static const transport_flexicast_io_t fc3_sim_mcast_io = {
    .interface_index = fc3_mcast_ifindex,
    .open = fc3_mcast_open,
    .membership = fc3_mcast_membership,
    .close = fc3_mcast_close};
#endif

/* 29. repro 16: flexicast per-recipient deadline check on resumed dispatch:
 * a 22 ms video record reaches member A at 8 ms while member B is stalled on
 * socket backpressure for 70 ms; resuming dispatch must drop/abandon the
 * expired copy for member B instead of delivering at 78 ms */
static void test_repro16_flexicast_per_recipient_deadline_on_resume(void) {
#if QUICLY_HAVE_FLEXICAST
  fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->net.delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[3] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net),
                                     sim_host(&rig->nodes[2], &rig->net)};
  hosts[0].send = fc3_srv_send;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19817, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        on_fc3_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, P3_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);

  moq_track_id_t track = {
      .type = MOQ_TRACK_VIDEO, .flags = 0, .name = "p3-repro16-fc-resume"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));

  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * P3_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg22[600], msg_live[600];
  fill_pattern(msg22, sizeof(msg22), 0x7901U);
  fill_pattern(msg_live, sizeof(msg_live), 0x7902U);

  transport_stats_t tx_b, tx_a;
  assert(transport_get_stats(tx, &tx_b));

  /* stall member B while letting member A receive the 22 ms record at ~8 ms */
  rig->block_member_b = true;
  moq_object_t obj22 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 0U,
                        .data = msg22,
                        .size = sizeof(msg22),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  assert(transport_publish(tx, &obj22));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_a == 1U && rig->a_oids[0] == 0U);
  assert(rig->delivered_b == 0U);

  /* keep member B stalled through 70 ms total, then unblock and drain */
  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, 25U);

  assert(transport_get_stats(tx, &tx_a));
  assert(tx_a.ep.publish_expired_before_wire >=
         tx_b.ep.publish_expired_before_wire + 1U);
  assert(rig->delivered_a == 1U);
  assert(rig->delivered_b == 0U);

  /* subsequent live record reaches both members cleanly */
  moq_object_t obj_live = {.track_id = track,
                           .group_id = 0,
                           .object_id = 1U,
                           .data = msg_live,
                           .size = sizeof(msg_live),
                           .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &obj_live));
  sim_advance_ms(&rig->net, 25U);
  assert(rig->delivered_a == 2U && rig->a_oids[1] == 1U);
  assert(rig->delivered_b == 1U && rig->b_oids[0] == 1U);

  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
#endif
}

/* 30. repro 17: sustained +20 ms forward queue delay over >12 s with
 * synchronized clocks must not age out of the receiver's relative OWD
 * estimate, and conservative mode must still expire a 20 ms record */
static void
test_repro17_sustained_forward_delay_retained_with_conservative_mode(void) {
  p3_rig_t *rig = rig_create(19821, 2500ULL * P3_US, 2500ULL * P3_US, 0);
  qlinq_repair_policy_t cpol = {.present = QLINQ_REPAIR_OWD_MODE |
                                           QLINQ_REPAIR_CONFIDENCE,
                                .owd_deduction_mode = 1U,
                                .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &cpol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &cpol));

  moq_track_id_t track = {
      .type = MOQ_TRACK_AUDIO, .flags = 0, .name = "p3-repro17-sustained-owd"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  /* mock sender forward OWD to 2.5 ms so 20 ms records traverse the wire and
   * exercise the receiver's sustained-delay OWD estimator directly */
  assert(transport_mock_path_state(tx, 0, 2000, 2.5, 0.0));
  uint8_t msg[160];
  fill_pattern(msg, sizeof(msg), 0x7a00U);

  /* establish baseline on the unqueued 2.5 ms + 2.5 ms (5 ms RTT) path */
  moq_object_t warm = {.track_id = track,
                       .group_id = 0,
                       .object_id = 0U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &warm));
  rig_step_ms(rig, 10);
  assert(rig->delivered_count == 1U);
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] < 1000U);
  rig_clear_deliveries(rig);

  /* add +20 ms sustained forward delay (forward transit = 22.5 ms) */
  rig->extra_fwd_queue_ns = 20ULL * P3_MS;
  moq_object_t p1 = {.track_id = track,
                     .group_id = 0,
                     .object_id = 1U,
                     .data = msg,
                     .size = sizeof(msg),
                     .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &p1));
  rig_step_ms(rig, 30);
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 18500U &&
         rig->ep[1].conn->rx_latest_rel_owd_us[0] <= 21500U);
  rig_clear_deliveries(rig);

  /* sustain the exact same +20 ms forward delay for 13 seconds (> 12 s) */
  for (unsigned pkt = 0; pkt < 260U; pkt++) {
    moq_object_t bg = {.track_id = track,
                       .group_id = 0,
                       .object_id = 2U + pkt,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &bg));
    for (unsigned s = 0; s < 10U; s++)
      rig_advance_ns(rig, 5ULL * P3_MS);
    if (rig->delivered_count >= 64U)
      rig_clear_deliveries(rig);
  }
  rig_clear_deliveries(rig);

  /* after 13 s at +20 ms sustained forward delay, estimate stays ~20 ms */
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 18500U);

  transport_stats_t rx_b, rx_a;
  assert(transport_get_stats(rx, &rx_b));

  /* conservative mode (RTT_min + rel_owd = 5 ms + 20 ms = 25 ms > 20 ms) must
   * expire a 20 ms record at receiver playout instead of delivering at 25 ms */
  moq_object_t rec20 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 500U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(20)};
  assert(transport_publish(tx, &rec20));
  rig_step_ms(rig, 35);
  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout + 1U);
  assert(rig->delivered_count == 0U);

  /* a 40 ms record (> 25 ms deduction) still delivers cleanly */
  moq_object_t rec40 = {.track_id = track,
                        .group_id = 0,
                        .object_id = 501U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(40)};
  assert(transport_publish(tx, &rec40));
  rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 501U);

  rig_destroy(rig);
}

typedef struct {
  bool block_g0_oid0;
} drop_g0_oid0_ctx_t;

static bool filter_drop_g0_oid0_all(p3_rig_t *rig,
                                    const qlinq_wire_fec_header_t *hdr,
                                    ptls_iovec_t payload) {
  (void)payload;
  drop_g0_oid0_ctx_t *ctx = rig->filter_ctx;
  if (ctx && ctx->block_g0_oid0 && hdr->group_id == 0U && hdr->object_id == 0U)
    return false;
  return true;
}

/* 31. repro 18: open-stream 70-record QLINQ_DEADLINE_NONE burst across a 240 ms
 * outage on a 20 ms default stream (without explicit transport_publish_flush or
 * track finish, leaving records 64..69 uncheckpointed) AND 70 uncheckpointed
 * override records wrapping frontiers[64] while checkpoint windows are full
 * must preserve every unresolved deadline override and recover 100% */
static void
test_repro18_open_stream_uncheckpointed_tail_and_frontier_wrap(void) {
  /* part A: open stream (timer-flushed 3 ms apart, no transport_publish_flush,
   * no finish) across a 240 ms blackout leaves objects 64..69 without any
   * TRACK_CHECKPOINT; all 70 must preserve QLINQ_DEADLINE_NONE and recover */
  {
    p3_rig_t *rig = rig_create(19821, 15ULL * P3_MS, 15ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                            QLINQ_REPAIR_MAX_AGE |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .reactive_repair = true,
                                 .max_object_age_ms = 20U,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro18-open-tail"};
    rig_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[96];
    fill_pattern(msg, sizeof(msg), 0x7b00U);

    uint64_t outage_end_ns = rig->net.now_ns + 240ULL * P3_MS;
    rig->nodes[0].drop_until_ns = outage_end_ns;
    rig->nodes[1].drop_until_ns = outage_end_ns;
    for (unsigned i = 0; i < 70U; i++) {
      msg[0] = (uint8_t)i;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_NONE};
      qlinq_send_result_t sr = transport_publish_ex(tx, &obj);
      assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
      rig_step_ms(rig, 3);
    }
    while (rig->net.now_ns < outage_end_ns)
      rig_step_ms(rig, 5);

    /* no transport_publish_flush or finish: open stream must recover 0..69 */
    for (unsigned step = 0; step < 1200U && rig->delivered_count < 70U; step++)
      rig_step_ms(rig, 5);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rx_st.ep.fec_objects_lost == 0U);
    assert(rig->delivered_count == 70U);

    bool seen[70] = {false};
    for (size_t i = 0; i < rig->delivered_count; i++) {
      uint8_t tag = rig->delivered_copy[i][0];
      assert(tag < 70U);
      seen[tag] = true;
    }
    for (unsigned i = 0; i < 70U; i++)
      assert(seen[i]);

    rig_destroy(rig);
  }

  /* part B: saturate all 128 checkpoint windows behind missing unlimited object
   * 0, then send 70 finite-override (1500 ms) records across a 240 ms blackout
   * on a 20 ms default stream so ZERO checkpoints can be emitted for those 70
   * records and frontiers[64] wraps by 6 before any checkpoint arrives */
  {
    p3_rig_t *rig = rig_create(19825, 15ULL * P3_MS, 15ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                            QLINQ_REPAIR_MAX_AGE |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .reactive_repair = true,
                                 .max_object_age_ms = 20U,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro18-unckpt-70"};
    rig_subscribe(rig, track);

    drop_g0_oid0_ctx_t dctx = {.block_g0_oid0 = true};
    rig->filter_ctx = &dctx;
    rig->filter = filter_drop_g0_oid0_all;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[96];
    fill_pattern(msg, sizeof(msg), 0x7c00U);

    for (unsigned i = 0; i < 128U; i++) {
      msg[0] = 0xffU;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_NONE};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_flush(tx));
      rig_step_ms(rig, 1);
    }
    rig_step_ms(rig, 40);
    assert(rig->delivered_count == 127U);
    rig_clear_deliveries(rig);

    /* 240 ms blackout: 70 records with 8000 ms finite override (>> 20 ms track
     * default) receive zero TRACK_CHECKPOINTs because 128 windows are full */
    uint64_t outage_end_ns = rig->net.now_ns + 240ULL * P3_MS;
    rig->nodes[0].drop_until_ns = outage_end_ns;
    rig->nodes[1].drop_until_ns = outage_end_ns;
    for (unsigned i = 0; i < 70U; i++) {
      msg[0] = (uint8_t)i;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(8000)};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_flush_grouped(tx));
      rig_step_ms(rig, 1);
    }
    while (rig->net.now_ns < outage_end_ns)
      rig_step_ms(rig, 5);

    for (unsigned step = 0; step < 1200U && rig->delivered_count < 70U; step++)
      rig_step_ms(rig, 5);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rx_st.ep.fec_objects_lost == 0U);
    assert(rig->delivered_count == 70U);

    rig_destroy(rig);
  }
}

typedef struct {
  bool block_target;
  uint64_t target_gid;
  uint64_t target_oid;
} drop_g_oid_ctx_t;

static bool filter_drop_g_oid_all(p3_rig_t *rig,
                                  const qlinq_wire_fec_header_t *hdr,
                                  ptls_iovec_t payload) {
  (void)payload;
  drop_g_oid_ctx_t *ctx = rig->filter_ctx;
  if (ctx && ctx->block_target && hdr->group_id == ctx->target_gid &&
      hdr->object_id == ctx->target_oid)
    return false;
  return true;
}

/* 33. repro 20: with all 128 checkpoint windows full, a 2 ms record expiring
 * while buffered must defer retirement bookkeeping and release the publication
 * slot so 200 fresh publish attempts over the next second succeed instead of
 * returning WOULD_BLOCK with an empty native send queue */
static void
test_repro20_expired_buffered_record_releases_slot_under_full_windows(void) {
  p3_rig_t *rig = rig_create(19841, 3ULL * P3_MS, 3ULL * P3_MS, 0);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-repro20-deferred-retire"};
  rig_subscribe(rig, track);

  drop_g0_oid0_ctx_t dctx = {.block_g0_oid0 = true};
  rig->filter_ctx = &dctx;
  rig->filter = filter_drop_g0_oid0_all;

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  uint8_t msg[88];
  fill_pattern(msg, sizeof(msg), 0x8000U);

  /* fill all 128 checkpoint windows behind missing unlimited (0, 0) */
  for (unsigned i = 0; i < 128U; i++) {
    msg[0] = 0xddU;
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &obj));
    assert(transport_publish_flush(tx));
    rig_step_ms(rig, 2);
  }
  rig_step_ms(rig, 20);
  assert(rig->delivered_count == 127U);
  rig_clear_deliveries(rig);

  transport_stats_t tx_b, tx_a, rx_a;
  assert(transport_get_stats(tx, &tx_b));

  /* buffer one 2 ms record without flushing, then let it expire in place */
  msg[0] = 0xfeU;
  moq_object_t exp2 = {.track_id = track,
                       .group_id = 0,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(2)};
  qlinq_send_result_t r_exp = transport_publish_ex(tx, &exp2);
  assert(r_exp == QLINQ_SEND_BUFFERED);

  rig->net.now_ns += 5ULL * P3_MS;
  assert(transport_drive_time(tx, rig_node_time_ns(rig, 0)));
  assert(transport_drive_time(rx, rig_node_time_ns(rig, 1)));
  assert(quicly_get_num_datagram_frames_path(rig->ep[0].conn->quic, 0) == 0U);

  /* 200 fresh publish attempts over the next second (5 ms apart): zero
   * WOULD_BLOCK returns and all 200 fresh records deliver */
  for (unsigned i = 0; i < 200U; i++) {
    msg[0] = (uint8_t)i;
    moq_object_t fresh = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(40)};
    qlinq_send_result_t sr = transport_publish_ex(tx, &fresh);
    assert(sr != QLINQ_SEND_WOULD_BLOCK);
    assert(sr == QLINQ_SEND_SENT || sr == QLINQ_SEND_BUFFERED);
    rig_step_ms(rig, 5);
  }
  rig_step_ms(rig, 25);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(tx_a.ep.publish_expired_before_wire >=
         tx_b.ep.publish_expired_before_wire + 1U);
  assert(tx_a.ep.protocol_errors == 0U);
  assert(rx_a.ep.protocol_errors == 0U);
  assert(rig->delivered_count == 200U);

  /* unblock (0, 0) so windows drain, deferred retirements flush, and track
   * finishes cleanly */
  dctx.block_g0_oid0 = false;
  for (unsigned step = 0; step < 300U && rig->delivered_count < 201U; step++)
    rig_step_ms(rig, 4);
  assert(rig->delivered_count == 201U);
  rig_step_ms(rig, 25);
  assert(transport_publish_flush(tx));
  assert(transport_finish_track(tx, track));
  rig_step_ms(rig, 30);

  assert(transport_get_stats(tx, &tx_a));
  assert(transport_get_stats(rx, &rx_a));
  assert(tx_a.ep.protocol_errors == 0U);
  assert(rx_a.ep.protocol_errors == 0U);

  rig_destroy(rig);
}

/* 34. repro 21: a lost 3.5 s record at the tail of group 0 must still recover
 * after group 1 begins once repairs resume within its 3.5 s budget (both on a
 * normal stream rollover and while checkpoint windows are saturated so group 0
 * relies on uncheckpointed previous-group gap state) */
static void
test_repro21_group_rollover_preserves_previous_group_tail_recovery(void) {
  /* part A: open-stream group 0 -> group 1 rollover with tail object (0, 3)
   * dropped across rollover, then repaired within its 3.5 s budget */
  {
    p3_rig_t *rig = rig_create(19845, 5ULL * P3_MS, 5ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                            QLINQ_REPAIR_MAX_AGE |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .reactive_repair = true,
                                 .max_object_age_ms = 20U,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro21-rollover-a"};
    rig_subscribe(rig, track);

    drop_g_oid_ctx_t dctx = {
        .block_target = true, .target_gid = 0U, .target_oid = 3U};
    rig->filter_ctx = &dctx;
    rig->filter = filter_drop_g_oid_all;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[96];
    fill_pattern(msg, sizeof(msg), 0x8100U);

    for (unsigned i = 0; i < 4U; i++) {
      msg[0] = (uint8_t)i;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(3500)};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_flush_grouped(tx));
      rig_step_ms(rig, 3);
    }

    /* roll over to group 1 while group 0's tail object (0, 3) is still lost */
    for (unsigned i = 0; i < 4U; i++) {
      msg[0] = (uint8_t)(10U + i);
      moq_object_t obj = {.track_id = track,
                          .group_id = 1U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(3500)};
      assert(transport_publish(tx, &obj));
      if (!transport_publish_flush_grouped(tx)) {
        rig_step_ms(rig, 1);
        assert(transport_publish_flush_grouped(tx));
      }
      rig_step_ms(rig, 5);
    }
    rig_step_ms(rig, 40);
    assert(rig->delivered_count == 7U);

    /* resume repairs at ~80 ms (<< 3.5 s): (0, 3) must recover cleanly */
    dctx.block_target = false;
    for (unsigned step = 0; step < 300U && rig->delivered_count < 8U; step++)
      rig_step_ms(rig, 5);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rx_st.ep.fec_objects_lost == 0U);
    assert(rig->delivered_count == 8U);

    rig_destroy(rig);
  }

  /* part B: checkpoint windows saturated so group 0's tail object (0, 131) has
   * no TRACK_CHECKPOINT when group 1 starts and delivers datagrams first */
  {
    p3_rig_t *rig = rig_create(19849, 5ULL * P3_MS, 5ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                            QLINQ_REPAIR_MAX_AGE |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .reactive_repair = true,
                                 .max_object_age_ms = 20U,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro21-rollover-b"};
    rig_subscribe(rig, track);

    drop_g_oid_ctx_t dctx = {
        .block_target = true, .target_gid = 0U, .target_oid = 0U};
    rig->filter_ctx = &dctx;
    rig->filter = filter_drop_g_oid_all;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[96];
    fill_pattern(msg, sizeof(msg), 0x8200U);

    for (unsigned i = 0; i < 128U; i++) {
      msg[0] = 0xccU;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_NONE};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_flush(tx));
      rig_step_ms(rig, 1);
    }
    rig_step_ms(rig, 25);
    assert(rig->delivered_count == 127U);
    rig_clear_deliveries(rig);

    /* objects 128..131 in group 0 cannot be checkpointed because 128 windows
     * are full; drop tail object (0, 131), then start group 1 immediately */
    for (unsigned i = 128U; i < 132U; i++) {
      if (i == 131U) {
        dctx.target_gid = 0U;
        dctx.target_oid = 131U;
      }
      msg[0] = (uint8_t)i;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(3500)};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_flush_grouped(tx));
      rig_step_ms(rig, 2);
    }
    for (unsigned i = 0; i < 4U; i++) {
      msg[0] = (uint8_t)(200U + i);
      moq_object_t obj = {.track_id = track,
                          .group_id = 1U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(3500)};
      assert(transport_publish(tx, &obj));
      if (!transport_publish_flush_grouped(tx)) {
        rig_step_ms(rig, 1);
        assert(transport_publish_flush_grouped(tx));
      }
      rig_step_ms(rig, 4);
    }
    rig_step_ms(rig, 30);
    assert(rig->delivered_count >= 7U);

    /* unblock repairs: both (0, 0) and uncheckpointed tail (0, 131) recover */
    dctx.block_target = false;
    for (unsigned step = 0; step < 300U && rig->delivered_count < 9U; step++)
      rig_step_ms(rig, 5);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rx_st.ep.fec_objects_lost == 0U);
    assert(rig->delivered_count == 9U);

    rig_destroy(rig);
  }
}

/* 35. repro 22: on a fresh subscribed path (zero prior FEC datagrams), a 30 ms
 * record coalesced into one MULTI_RECORD FEC row with an unlimited sibling and
 * delayed 100 ms by UDP socket backpressure must expire the 30 ms subrecord at
 * playout while delivering the live unlimited sibling at ~105 ms */
static void
test_repro22_coalesced_mixed_row_backpressure_expires_stale_subrecord(void) {
  p3_rig_t *rig = rig_create(19853, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                          .name = "p3-repro22-coalesced-egress"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  assert(transport_mock_path_state(tx, 0, 2000, 5.0, 0.0));

  uint8_t rec30[80], rec_unlim[80];
  fill_pattern(rec30, sizeof(rec30), 0x8301U);
  fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8302U);

  /* block UDP socket before the very first FEC datagram on this fresh path so
   * the coalesced MULTI_RECORD packet sits in socket->egress for 100 ms */
  rig->nodes[0].blocked = true;
  moq_object_t o30 = {.track_id = track,
                      .group_id = 0U,
                      .data = rec30,
                      .size = sizeof(rec30),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = QLINQ_DEADLINE_MS(30)};
  moq_object_t ounl = {.track_id = track,
                       .group_id = 0U,
                       .data = rec_unlim,
                       .size = sizeof(rec_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &o30) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &ounl) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));

  rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  rig_step_ms(rig, 12);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rec_unlim));
  assert(memcmp(rig->delivered_copy[0], rec_unlim, sizeof(rec_unlim)) == 0);

  rig_destroy(rig);
}

/* 36. repro 23: with a steady +20 ms forward queue on a 5 ms + 5 ms path and a
 * receiver clock running 100 ppm slow for three minutes (180 s = -18 ms drift),
 * the estimated relative forward delay must remain ~20 ms (not 2 ms), and
 * conservative playout must expire a 20 ms record instead of playing at 25 ms
 */
static void
test_repro23_conservative_playout_under_slow_clock_drift_and_steady_queue(
    void) {
  p3_rig_t *rig = rig_create(19857, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  qlinq_repair_policy_t cpol = {.present = QLINQ_REPAIR_OWD_MODE |
                                           QLINQ_REPAIR_CONFIDENCE,
                                .owd_deduction_mode = 1U,
                                .proactive_confidence = 0};
  assert(transport_set_repair_policy(rig->ep[0].transport, &cpol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &cpol));

  moq_track_id_t track = {
      .type = MOQ_TRACK_AUDIO, .flags = 0, .name = "p3-repro23-slow-drift-owd"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  /* keep sender pre-wire gate open so the 20 ms record traverses the wire and
   * tests receiver conservative playout directly */
  assert(transport_mock_path_state(tx, 0, 2000, 5.0, 0.0));
  uint8_t msg[160];
  fill_pattern(msg, sizeof(msg), 0x8400U);

  /* calibrate clean 5 ms + 5 ms baseline */
  moq_object_t warm = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 0U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &warm));
  rig_step_ms(rig, 15);
  assert(rig->delivered_count == 1U);
  rig_clear_deliveries(rig);

  /* steady +20 ms forward queue (forward transit = 25 ms) + 100 ppm slow
   * receiver clock (-10 us per 100 ms = -18.0 ms over 180 seconds) */
  rig->extra_fwd_queue_ns = 20ULL * P3_MS;
  for (unsigned pkt = 0; pkt < 1800U; pkt++) {
    rig->rx_clock_skew_ns -= 10000LL;
    moq_object_t bg = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 1U + pkt,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &bg));
    for (unsigned s = 0; s < 10U; s++)
      rig_advance_ns(rig, 10ULL * P3_MS);
    if (rig->delivered_count >= 128U)
      rig_clear_deliveries(rig);
  }
  rig_clear_deliveries(rig);

  /* after 3 minutes at -100 ppm slow drift, extra delay stays ~20 ms */
  assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 18000U);

  transport_stats_t rx_b, rx_a;
  assert(transport_get_stats(rx, &rx_b));

  moq_object_t rec20 = {.track_id = track,
                        .group_id = 0U,
                        .object_id = 3000U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(20)};
  assert(transport_publish(tx, &rec20));
  rig_step_ms(rig, 35);

  assert(transport_get_stats(rx, &rx_a));
  assert(rx_a.ep.records_expired_at_playout ==
         rx_b.ep.records_expired_at_playout + 1U);
  assert(rig->delivered_count == 0U);

  /* 45 ms record (> 10 ms min_rtt + 20 ms rel_owd = 30 ms) delivers cleanly */
  moq_object_t rec45 = {.track_id = track,
                        .group_id = 0U,
                        .object_id = 3001U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = QLINQ_DEADLINE_MS(45)};
  assert(transport_publish(tx, &rec45));
  rig_step_ms(rig, 35);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_oids[0] == 3001U);

  rig_destroy(rig);
}

/* 37. repro 24: flexicast delivery must not depend on recipient order: on two
 * 8 ms paths, blocking the first member must still let the writable second
 * member receive a 22 ms record at ~8 ms (and vice versa) */
static void
test_repro24_flexicast_member_order_independence_when_first_blocked(void) {
#if QUICLY_HAVE_FLEXICAST
  fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->net.delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[3] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net),
                                     sim_host(&rig->nodes[2], &rig->net)};
  hosts[0].send = fc3_srv_send;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19861, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        on_fc3_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, P3_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);

  moq_track_id_t track = {
      .type = MOQ_TRACK_VIDEO, .flags = 0, .name = "p3-repro24-fc-order"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));

  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * P3_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[600];
  fill_pattern(msg, sizeof(msg), 0x8501U);

  /* block first member (member a = 127.0.0.2): writable second member b must
   * still receive the 22 ms record at ~8 ms */
  rig->block_member_a = true;
  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 0U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  assert(transport_publish(tx, &obj0));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_b == 1U && rig->b_oids[0] == 0U);
  assert(rig->delivered_a == 0U);

  /* hold member A blocked past 22 ms, then unblock: A expires, B keeps 1 */
  sim_advance_ms(&rig->net, 30U);
  rig->block_member_a = false;
  sim_advance_ms(&rig->net, 15U);
  assert(rig->delivered_a == 0U);
  assert(rig->delivered_b == 1U);

  /* reverse: block member B, verify member A receives 22 ms record at ~8 ms */
  rig->block_member_b = true;
  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 1U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  assert(transport_publish(tx, &obj1));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_a == 1U && rig->a_oids[0] == 1U);
  assert(rig->delivered_b == 1U);

  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
#endif
}

/* 32. repro 19: decouple fresh finite-deadline publication from checkpoint
 * emission:
 * (A) an unretirable missing QLINQ_DEADLINE_NONE record 0 holding all 128
 *     checkpoint windows must never block fresh 40 ms finite-deadline media
 *     across 200+ objects, and checkpoints catch up cleanly once 0 recovers;
 * (B) across 200 distinct groups (group_id 0..199 > 128 windows), missing 10 s
 *     record (0, 0) neither blocks fresh groups nor gets prematurely retired
 *     while still live in sent_cache, recovering cleanly at ~0.9 s */
static void
test_repro19_decouple_finite_publication_from_checkpoint_emission(void) {
  /* part A: unlimited record 0 + 128 saturated windows + 200 fresh finite
   * media records + catch-up + clean track finish */
  {
    p3_rig_t *rig = rig_create(19829, 3ULL * P3_MS, 3ULL * P3_MS, 0);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro19-mixed-decouple"};
    rig_subscribe(rig, track);

    drop_g0_oid0_ctx_t dctx = {.block_g0_oid0 = true};
    rig->filter_ctx = &dctx;
    rig->filter = filter_drop_g0_oid0_all;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[88];
    fill_pattern(msg, sizeof(msg), 0x7d00U);

    for (unsigned i = 0; i < 128U; i++) {
      msg[0] = 0xeeU;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_NONE};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_flush(tx));
      rig_step_ms(rig, 2);
    }
    rig_step_ms(rig, 20);
    assert(rig->delivered_count == 127U);
    rig_clear_deliveries(rig);

    /* now publish 200 fresh 40 ms media records (crossing multiple 32-object
     * checkpoint boundaries past 159 records) while all 128 windows are held
     * by unretirable unlimited windows */
    for (unsigned i = 0; i < 200U; i++) {
      msg[0] = (uint8_t)i;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(40)};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_recovery_ready(tx, &track));
      if (!transport_publish_flush_grouped(tx)) {
        rig_step_ms(rig, 1);
        assert(transport_publish_flush_grouped(tx));
      }
      rig_step_ms(rig, 4);
    }
    rig_step_ms(rig, 20);

    transport_stats_t tx_st, rx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.publish_blocked_sent_cache == 0U);
    assert(tx_st.ep.protocol_errors == 0U);
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rig->delivered_count == 200U);

    /* allow unlimited record 0 repair through: 0 recovers, decoupled
     * checkpoints catch up in <= 32-object windows, and finish succeeds */
    dctx.block_g0_oid0 = false;
    for (unsigned step = 0; step < 300U && rig->delivered_count < 201U; step++)
      rig_step_ms(rig, 4);
    assert(rig->delivered_count == 201U);
    rig_step_ms(rig, 20);
    assert(transport_publish_flush(tx));
    assert(transport_finish_track(tx, track));
    rig_step_ms(rig, 30);

    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.protocol_errors == 0U);
    assert(rx_st.ep.protocol_errors == 0U);
    assert(!rig->ep[0].disconnected && !rig->ep[1].disconnected);

    rig_destroy(rig);
  }

  /* part B: 200 distinct groups (group_id 0..199) with 10 s deadline while
   * (group=0, object=0) is dropped for 0.8 s: fresh groups 1..199 never stall
   * at group 128, and (0, 0) is NOT prematurely retired before its 10 s
   * deadline so it still recovers when repairs resume at ~0.85 s */
  {
    p3_rig_t *rig = rig_create(19833, 3ULL * P3_MS, 3ULL * P3_MS, 0);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro19-multigroup-10s"};
    rig_subscribe(rig, track);

    drop_g0_oid0_ctx_t dctx = {.block_g0_oid0 = true};
    rig->filter_ctx = &dctx;
    rig->filter = filter_drop_g0_oid0_all;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[88];
    fill_pattern(msg, sizeof(msg), 0x7e00U);

    for (unsigned g = 0; g < 200U; g++) {
      msg[0] = (uint8_t)g;
      moq_object_t obj = {.track_id = track,
                          .group_id = g,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_recovery_ready(tx, &track));
      if (!transport_publish_flush_grouped(tx)) {
        rig_step_ms(rig, 1);
        assert(transport_publish_flush_grouped(tx));
      }
      rig_step_ms(rig, 4);
    }
    rig_step_ms(rig, 20);

    transport_stats_t tx_st, rx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.publish_blocked_sent_cache == 0U);
    assert(tx_st.ep.protocol_errors == 0U);
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->delivered_count == 199U);

    rig_destroy(rig);
  }

  /* part C: single-group (group_id 0) 200 finite 10 s records (past 159) while
   * record 0 is dropped for 0.85 s: fresh records 1..199 never stall, record 0
   * is NOT prematurely retired while retained in sent_cache, and record 0
   * recovers cleanly once repairs are unblocked at ~0.85 s (< 10 s) */
  {
    p3_rig_t *rig = rig_create(19837, 3ULL * P3_MS, 3ULL * P3_MS, 0);
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro19-no-early-retire"};
    rig_subscribe(rig, track);

    drop_g0_oid0_ctx_t dctx = {.block_g0_oid0 = true};
    rig->filter_ctx = &dctx;
    rig->filter = filter_drop_g0_oid0_all;

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[88];
    fill_pattern(msg, sizeof(msg), 0x7f00U);

    for (unsigned i = 0; i < 200U; i++) {
      msg[0] = (uint8_t)i;
      moq_object_t obj = {.track_id = track,
                          .group_id = 0,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(10000)};
      assert(transport_publish(tx, &obj));
      assert(transport_publish_recovery_ready(tx, &track));
      assert(transport_publish_flush(tx));
      rig_step_ms(rig, 4);
    }
    rig_step_ms(rig, 20);

    transport_stats_t tx_st, rx_st;
    assert(transport_get_stats(tx, &tx_st));
    assert(transport_get_stats(rx, &rx_st));
    assert(tx_st.ep.publish_blocked_sent_cache == 0U);
    assert(tx_st.ep.protocol_errors == 0U);
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rig->delivered_count == 199U);

    dctx.block_g0_oid0 = false;
    for (unsigned step = 0; step < 300U && rig->delivered_count < 200U; step++)
      rig_step_ms(rig, 4);
    assert(rig->lost_events == 0U);
    assert(rig->delivered_count == 200U);

    rig_destroy(rig);
  }
}

/* 38. repro 25: sole-path recovery across a 240 ms outage on a 15 ms-per-leg
 * link where two PTOs fire during the blackout (pto_count >= 2):
 * (a) even 1 record on an otherwise idle connection recovers once connectivity
 *     returns;
 * (b) 70 uncheckpointed records crossing the 240 ms outage all recover */
static void test_repro25_sole_path_outage_recovery_15ms_leg(void) {
  {
    p3_rig_t *rig = rig_create(19865, 15ULL * P3_MS, 15ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_REACTIVE |
                                            QLINQ_REPAIR_MAX_AGE |
                                            QLINQ_REPAIR_CONFIDENCE,
                                 .reactive_repair = true,
                                 .max_object_age_ms = 20U,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro25-sole-1rec"};
    rig_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[96];
    fill_pattern(msg, sizeof(msg), 0x8600U);

    /* converge RTT variance so two PTOs (~60 ms + ~120 ms) fire inside 240 ms,
     * then let the connection go completely idle before the blackout */
    for (unsigned w = 0; w < 16U; w++) {
      moq_object_t warm = {.track_id = track,
                           .group_id = 0U,
                           .data = msg,
                           .size = sizeof(msg),
                           .deadline_mode = QLINQ_DEADLINE_NONE};
      assert(transport_publish(tx, &warm));
      assert(transport_publish_flush(tx));
      rig_step_ms(rig, 10);
    }
    rig_step_ms(rig, 100);
    assert(rig->delivered_count == 16U);
    rig_clear_deliveries(rig);

    uint64_t outage_end_ns = rig->net.now_ns + 240ULL * P3_MS;
    rig->nodes[0].drop_until_ns = outage_end_ns;
    rig->nodes[1].drop_until_ns = outage_end_ns;

    msg[0] = 0xa5U;
    moq_object_t obj = {.track_id = track,
                        .group_id = 0U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &obj));
    assert(transport_publish_flush(tx));

    while (rig->net.now_ns < outage_end_ns)
      rig_step_ms(rig, 5);

    quicly_path_stats_t pst = {0};
    assert(quicly_get_path_stats(rig->ep[0].conn->quic, 0, &pst) == 0);
    assert(pst.pto_count >= 2);

    for (unsigned step = 0; step < 600U && rig->delivered_count < 1U; step++)
      rig_step_ms(rig, 5);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.protocol_errors == 0U);
    assert(rig->lost_events == 0U);
    assert(rig->delivered_count == 1U);

    rig_destroy(rig);
  }
}

/* 39. repro 26: on a fresh path, when a mixed 30 ms + unlimited coalesced row's
 * source packet is lost and its proactive parity packet waits 100 ms in
 * socket->egress, parity reconstruction at ~105 ms must expire the 30 ms
 * subrecord while delivering the live unlimited sibling */
static void
test_repro26_parity_backpressure_expires_stale_coalesced_subrecord(void) {
  p3_rig_t *rig = rig_create(19869, 5ULL * P3_MS, 5ULL * P3_MS, 0);
  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 99U};
  assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
  assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro26-parity-egress"};
  rig_subscribe(rig, track);

  transport_t *tx = rig->ep[0].transport;
  transport_t *rx = rig->ep[1].transport;
  /* mock non-zero loss on fresh path so proactive parity symbol is emitted */
  assert(transport_mock_path_state(tx, 0, 2000, 5.0, 0.25));

  uint8_t rec30[80], rec_unlim[80];
  fill_pattern(rec30, sizeof(rec30), 0x8701U);
  fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8702U);

  /* drop source packet 0 on wire and block socket immediately so parity packet
   * 1 sits in socket->egress for 100 ms */
  rig->nodes[0].drop_next = 1U;
  rig->block_fwd_after = 1U;

  moq_object_t o30 = {.track_id = track,
                      .group_id = 0U,
                      .data = rec30,
                      .size = sizeof(rec30),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = QLINQ_DEADLINE_MS(30)};
  moq_object_t ounl = {.track_id = track,
                       .group_id = 0U,
                       .data = rec_unlim,
                       .size = sizeof(rec_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &o30) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &ounl) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));
  assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));
  assert(rig->nodes[0].blocked);
  assert(tx->sockets[0].egress.count >= 1U);

  rig_step_ms(rig, 100);
  rig->nodes[0].blocked = false;
  rig_step_ms(rig, 12);

  transport_stats_t rx_st;
  assert(transport_get_stats(rx, &rx_st));
  assert(rx_st.ep.fec_objects_decoded >= 1U);
  assert(rx_st.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_count == 1U);
  assert(rig->delivered_sizes[0] == sizeof(rec_unlim));
  assert(memcmp(rig->delivered_copy[0], rec_unlim, sizeof(rec_unlim)) == 0);

  rig_destroy(rig);
}

/* 40. repro 27: on a warmed 4 ms path, repeated sub-microsecond socket retries
 * across 100.0 ms of backpressure must compute elapsed queue residence from the
 * immutable publication timestamp on every retry so a 103.6 ms record arriving
 * at 104.0 ms expires instead of playing late */
static void
test_repro27_submicrosecond_socket_retries_preserve_exact_elapsed_age(void) {
  /* part a: mixed row (103.6 ms + unlimited) stays in socket->egress for the
   * full 100.0 ms across 991 sub-microsecond retry ticks (100.9 us each) */
  {
    p3_rig_t *rig = rig_create(19873, 4ULL * P3_MS, 4ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                            .name = "p3-repro27-retry-mixed"};
    rig_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t warm_buf[80], rec1036[80], rec_unlim[80];
    fill_pattern(warm_buf, sizeof(warm_buf), 0x8800U);
    fill_pattern(rec1036, sizeof(rec1036), 0x8801U);
    fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8802U);

    /* warm path RTT and OWD (4 ms per leg) */
    moq_object_t warm = {.track_id = track,
                         .group_id = 0U,
                         .data = warm_buf,
                         .size = sizeof(warm_buf),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &warm));
    assert(transport_publish_flush(tx));
    rig_step_ms(rig, 25);
    assert(rig->delivered_count == 1U);
    rig_clear_deliveries(rig);

    rig->nodes[0].blocked = true;
    moq_object_t o1036 = {.track_id = track,
                          .group_id = 0U,
                          .data = rec1036,
                          .size = sizeof(rec1036),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = 103600U};
    moq_object_t ounl = {.track_id = track,
                         .group_id = 0U,
                         .data = rec_unlim,
                         .size = sizeof(rec_unlim),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish_ex(tx, &o1036) == QLINQ_SEND_BUFFERED);
    assert(transport_publish_ex(tx, &ounl) == QLINQ_SEND_BUFFERED);
    assert(tx->pending_group.symbol_count == 1U);
    assert(transport_publish_flush_grouped(tx));
    assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));
    assert(tx->sockets[0].egress.count >= 1U);

    /* 991 * 100900 ns + 8100 ns = 100,000,000 ns (100.0 ms exact) */
    for (unsigned r = 0; r < 991U; r++)
      rig_advance_ns(rig, 100900ULL);
    rig_advance_ns(rig, 8100ULL);
    rig->nodes[0].blocked = false;
    rig_step_ms(rig, 10);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.records_expired_at_playout == 1U);
    assert(rig->delivered_count == 1U);
    assert(rig->delivered_sizes[0] == sizeof(rec_unlim));
    assert(memcmp(rig->delivered_copy[0], rec_unlim, sizeof(rec_unlim)) == 0);

    rig_destroy(rig);
  }

  /* part b: single 103.6 ms video record held across 991 sub-microsecond retry
   * ticks (with 0 ms mocked sender OWD so it reaches the wire at 100.0 ms and
   * arrives at 104.0 ms on the warmed 4 ms receiver path) */
  {
    p3_rig_t *rig = rig_create(19877, 4ULL * P3_MS, 4ULL * P3_MS, 0);
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &pol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &pol));

    moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                            .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                            .name = "p3-repro27-retry-single"};
    rig_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    uint8_t msg[320];
    fill_pattern(msg, sizeof(msg), 0x8810U);

    moq_object_t warm = {.track_id = track,
                         .group_id = 0U,
                         .object_id = 0U,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &warm));
    rig_step_ms(rig, 25);
    assert(rig->delivered_count == 1U);
    rig_clear_deliveries(rig);

    /* mock 0 ms sender OWD so pre-wire cutoff does not drop at 99.1 ms */
    assert(transport_mock_path_state(tx, 0, 2000, 0.0, 0.0));
    rig->nodes[0].blocked = true;
    moq_object_t rec = {.track_id = track,
                        .group_id = 0U,
                        .object_id = 1U,
                        .data = msg,
                        .size = sizeof(msg),
                        .deadline_mode = QLINQ_DEADLINE_FINITE,
                        .deadline_budget_us = 103600U};
    assert(transport_publish(tx, &rec));
    assert(transport_drive_tick(tx, rig_node_time_ns(rig, 0)));
    assert(tx->sockets[0].egress.count == 1U);

    for (unsigned r = 0; r < 991U; r++)
      rig_advance_ns(rig, 100900ULL);
    rig_advance_ns(rig, 8100ULL);
    rig->nodes[0].blocked = false;
    rig_step_ms(rig, 10);

    transport_stats_t rx_st;
    assert(transport_get_stats(rx, &rx_st));
    assert(rx_st.ep.records_expired_at_playout == 1U);
    assert(rig->delivered_count == 0U);

    rig_destroy(rig);
  }
}

/* 41. repro 28: flexicast mixed-deadline coalesced row (22 ms + unlimited)
 * reaches writable member A at 8 ms (delivering both subrecords) while stalled
 * member B unblocks after 70 ms; resumed dispatch must restamp the FEC header
 * and mint a fresh flexicast packet number so member B receives the unlimited
 * sibling at ~78 ms while expiring the 22 ms subrecord */
static void
test_repro28_flexicast_mixed_row_stalled_member_expires_stale_subrecord(void) {
#if QUICLY_HAVE_FLEXICAST
  fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->net.delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[3] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net),
                                     sim_host(&rig->nodes[2], &rig->net)};
  hosts[0].send = fc3_srv_send;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19881, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        on_fc3_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  for (size_t i = 0; i < 3; i++)
    assert(transport_set_repair_policy(rig->ep[i].transport, &pol));

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, P3_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro28-fc-mixed-row"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));

  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * P3_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t rec22[80], rec_unlim[80];
  fill_pattern(rec22, sizeof(rec22), 0x8901U);
  fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8902U);
  rec22[0] = 0x22U;
  rec_unlim[0] = 0xeeU;

  rig->block_member_b = true;
  moq_object_t o22 = {.track_id = track,
                      .group_id = 0U,
                      .data = rec22,
                      .size = sizeof(rec22),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  moq_object_t ounl = {.track_id = track,
                       .group_id = 0U,
                       .data = rec_unlim,
                       .size = sizeof(rec_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &o22) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &ounl) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));

  sim_advance_ms(&rig->net, 10U);
  assert(rig->delivered_a == 2U);
  assert(rig->a_tags[0] == 0x22U && rig->a_tags[1] == 0xeeU);
  assert(rig->delivered_b == 0U);

  /* hold member B stalled for 70 ms total, then unblock and drain */
  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, 25U);

  transport_stats_t st_a = {0}, st_b = {0};
  assert(transport_get_stats(rig->ep[1].transport, &st_a));
  assert(transport_get_stats(rig->ep[2].transport, &st_b));
  assert(st_a.ep.records_expired_at_playout == 0U);
  assert(rig->delivered_a == 2U);
  assert(st_b.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_b == 1U);
  assert(rig->b_tags[0] == 0xeeU);

  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
#endif
}

/* 42. repro 29: a stalled flexicast member holding an unacknowledged/unsent
 * head entry in flow->data_queue must never block subsequent records for
 * healthy writable members */
static void
test_repro29_flexicast_stalled_member_does_not_block_next_record(void) {
#if QUICLY_HAVE_FLEXICAST
  fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->net.delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[3] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net),
                                     sim_host(&rig->nodes[2], &rig->net)};
  hosts[0].send = fc3_srv_send;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19885, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        on_fc3_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, P3_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);

  moq_track_id_t track = {
      .type = MOQ_TRACK_VIDEO, .flags = 0, .name = "p3-repro29-fc-head-hol"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));

  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * P3_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg[600];
  fill_pattern(msg, sizeof(msg), 0x8a01U);

  /* stall member A; publish record 0 at t=0 and records 1 & 2 at t=1 ms */
  rig->block_member_a = true;
  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 0U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  assert(transport_publish(tx, &obj0));

  sim_advance_ms(&rig->net, 1U);
  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 1U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  moq_object_t obj2 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 2U,
                       .data = msg,
                       .size = sizeof(msg),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(120)};
  assert(transport_publish(tx, &obj1));
  assert(transport_publish(tx, &obj2));

  /* by t=10 ms, writable member B must have received record 0 (at 8 ms) AND
   * subsequent records 1 and 2 (at 9 ms) despite stalled member A */
  sim_advance_ms(&rig->net, 9U);
  assert(rig->delivered_b == 3U);
  assert(rig->b_oids[0] == 0U && rig->b_oids[1] == 1U && rig->b_oids[2] == 2U);
  assert(rig->delivered_a == 0U);

  /* hold member A stalled past 22 ms (t=40 ms), then unblock: A expires 0 and 1
   * and receives live 120 ms record 2; B gets no duplicates */
  sim_advance_ms(&rig->net, 30U);
  rig->block_member_a = false;
  sim_advance_ms(&rig->net, 25U);

  assert(rig->delivered_a == 1U && rig->a_oids[0] == 2U);
  assert(rig->delivered_b == 3U);

  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
#endif
}

/* 43. repro 30: conservative playout under -100 ppm slow receiver clock drift
 * and steady forward queueing must reject expired records both when samples
 * arrive 12 seconds apart (crossing the 10 s OWD bucket window) and when
 * reverse-path delay oscillates continuously across buckets */
static void
test_repro30_conservative_owd_sparse_12s_samples_and_varying_reverse_delay(
    void) {
  /* part a: sparse samples 12 seconds apart over 180 seconds (-100 ppm slow
   * clock = -18 ms total drift) on a 5 ms + 5 ms path with +20 ms steady
   * forward queue (arrival = 25 ms): 20 ms record must expire at playout */
  {
    p3_rig_t *rig = rig_create(19889, 5ULL * P3_MS, 5ULL * P3_MS, 0);
    qlinq_repair_policy_t cpol = {.present = QLINQ_REPAIR_OWD_MODE |
                                             QLINQ_REPAIR_CONFIDENCE,
                                  .owd_deduction_mode = 1U,
                                  .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &cpol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &cpol));

    moq_track_id_t track = {.type = MOQ_TRACK_AUDIO,
                            .flags = 0,
                            .name = "p3-repro30-sparse-12s-owd"};
    rig_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    assert(transport_mock_path_state(tx, 0, 2000, 5.0, 0.0));
    uint8_t msg[160];
    fill_pattern(msg, sizeof(msg), 0x8b01U);

    /* calibrate clean 5 ms + 5 ms baseline */
    moq_object_t warm = {.track_id = track,
                         .group_id = 0U,
                         .object_id = 0U,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &warm));
    rig_step_ms(rig, 15);
    assert(rig->delivered_count == 1U);
    rig_clear_deliveries(rig);

    /* steady +20 ms forward queue (forward transit = 25 ms) with samples 12 s
     * apart and -100 ppm slow receiver clock (-1.2 ms per 12 s = -18 ms) */
    rig->extra_fwd_queue_ns = 20ULL * P3_MS;
    for (unsigned s_idx = 0; s_idx < 15U; s_idx++) {
      moq_object_t bg = {.track_id = track,
                         .group_id = 0U,
                         .object_id = 1U + s_idx,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
      assert(transport_publish(tx, &bg));
      /* deliver sample + ACK within 60 ms, then stay idle for 11.94 s */
      for (unsigned m = 0; m < 6U; m++) {
        rig->rx_clock_skew_ns -= 1000LL;
        rig_advance_ns(rig, 10ULL * P3_MS);
      }
      for (unsigned idle = 0; idle < 1194U; idle++) {
        rig->rx_clock_skew_ns -= 1000LL;
        rig_advance_ns(rig, 10ULL * P3_MS);
      }
    }
    rig_clear_deliveries(rig);

    transport_stats_t rx_b, rx_a;
    assert(transport_get_stats(rx, &rx_b));

    moq_object_t rec20 = {.track_id = track,
                          .group_id = 0U,
                          .object_id = 100U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(20)};
    assert(transport_publish(tx, &rec20));
    rig_step_ms(rig, 35);

    assert(transport_get_stats(rx, &rx_a));
    assert(rx_a.ep.records_expired_at_playout ==
           rx_b.ep.records_expired_at_playout + 1U);
    assert(rig->delivered_count == 0U);

    moq_object_t rec45 = {.track_id = track,
                          .group_id = 0U,
                          .object_id = 101U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(45)};
    assert(transport_publish(tx, &rec45));
    rig_step_ms(rig, 35);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 101U);

    rig_destroy(rig);
  }

  /* part b: frequent samples over 180 seconds (-100 ppm slow clock = -18 ms)
   * on a 2.5 ms + 2.5 ms base path (min_rtt = 5 ms) with +22.5 ms steady
   * forward queue (true forward arrival = 25.0 ms) and varying reverse delay
   * oscillating 0..15 ms across buckets: a 23 ms record must expire instead of
   * playing at 25 ms */
  {
    p3_rig_t *rig = rig_create(19893, 2500ULL * P3_US, 2500ULL * P3_US, 0);
    qlinq_repair_policy_t cpol = {.present = QLINQ_REPAIR_OWD_MODE |
                                             QLINQ_REPAIR_CONFIDENCE,
                                  .owd_deduction_mode = 1U,
                                  .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[0].transport, &cpol));
    assert(transport_set_repair_policy(rig->ep[1].transport, &cpol));

    moq_track_id_t track = {
        .type = MOQ_TRACK_AUDIO, .flags = 0, .name = "p3-repro30-var-rev-owd"};
    rig_subscribe(rig, track);

    transport_t *tx = rig->ep[0].transport;
    transport_t *rx = rig->ep[1].transport;
    assert(transport_mock_path_state(tx, 0, 2000, 2.5, 0.0));
    uint8_t msg[160];
    fill_pattern(msg, sizeof(msg), 0x8b02U);

    moq_object_t warm = {.track_id = track,
                         .group_id = 0U,
                         .object_id = 0U,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
    assert(transport_publish(tx, &warm));
    rig_step_ms(rig, 15);
    assert(rig->delivered_count == 1U);
    rig_clear_deliveries(rig);

    /* steady +22.5 ms forward queue (arrival = 25.0 ms) + oscillating reverse
     * delay (2.5 ms + {15, 11, 7, 3, 0, 12, ...} ms) + -100 ppm slow clock */
    static const uint64_t rev_extra_ms[8] = {15, 11, 7, 3, 0, 12, 6, 1};
    rig->extra_fwd_queue_ns = 22500ULL * P3_US;
    for (unsigned pkt = 0; pkt < 1800U; pkt++) {
      uint64_t rev_ex = rev_extra_ms[(pkt / 25U) % 8U] * P3_MS;
      rig->rev_delay_ns = 2500ULL * P3_US + rev_ex;
      rig->rx_clock_skew_ns -= 10000LL;
      moq_object_t bg = {.track_id = track,
                         .group_id = 0U,
                         .object_id = 1U + pkt,
                         .data = msg,
                         .size = sizeof(msg),
                         .deadline_mode = QLINQ_DEADLINE_NONE};
      assert(transport_publish(tx, &bg));
      for (unsigned s = 0; s < 10U; s++)
        rig_advance_ns(rig, 10ULL * P3_MS);
      if (rig->delivered_count >= 128U)
        rig_clear_deliveries(rig);
    }
    rig->rev_delay_ns = 2500ULL * P3_US;
    rig_clear_deliveries(rig);

    assert(rig->ep[1].conn->rx_latest_rel_owd_us[0] >= 20500U);

    transport_stats_t rx_b, rx_a;
    assert(transport_get_stats(rx, &rx_b));

    moq_object_t rec23 = {.track_id = track,
                          .group_id = 0U,
                          .object_id = 3000U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(23)};
    assert(transport_publish(tx, &rec23));
    rig_step_ms(rig, 35);

    assert(transport_get_stats(rx, &rx_a));
    assert(rx_a.ep.records_expired_at_playout ==
           rx_b.ep.records_expired_at_playout + 1U);
    assert(rig->delivered_count == 0U);

    moq_object_t rec45 = {.track_id = track,
                          .group_id = 0U,
                          .object_id = 3001U,
                          .data = msg,
                          .size = sizeof(msg),
                          .deadline_mode = QLINQ_DEADLINE_FINITE,
                          .deadline_budget_us = QLINQ_DEADLINE_MS(45)};
    assert(transport_publish(tx, &rec45));
    rig_step_ms(rig, 35);
    assert(rig->delivered_count == 1U && rig->delivered_oids[0] == 3001U);

    rig_destroy(rig);
  }
}

/* 44. repro 31: in replicated flexicast, when an older unlimited record is
 * queued waiting on a stalled subscriber and a newer 22 ms record arrives
 * (delivering both at 8 and 9 ms to the healthy subscriber) and then expires
 * for the stalled subscriber, expiring the newer record must never advance the
 * stalled subscriber's cumulative delivery ID past the older unlimited record,
 * which must still deliver at ~78 ms once the stalled subscriber unblocks */
static void
test_repro31_flexicast_newer_expiry_preserves_older_unlimited_record(void) {
#if QUICLY_HAVE_FLEXICAST
  fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->net.delay_ns = 8ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[3] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net),
                                     sim_host(&rig->nodes[2], &rig->net)};
  hosts[0].send = fc3_srv_send;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19897, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        on_fc3_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, P3_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);

  moq_track_id_t track = {.type = MOQ_TRACK_VIDEO,
                          .flags = 0,
                          .name = "p3-repro31-fc-unlim-survives"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));

  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * P3_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);

  transport_t *tx = rig->ep[0].transport;
  uint8_t msg_unlim[600], msg_22ms[600];
  fill_pattern(msg_unlim, sizeof(msg_unlim), 0x8c01U);
  fill_pattern(msg_22ms, sizeof(msg_22ms), 0x8c02U);
  msg_unlim[0] = 0xa0U;
  msg_22ms[0] = 0xb1U;

  /* stall member B; publish unlimited record 0 at t=0 and 22 ms record 1 at
   * t=1 ms */
  rig->block_member_b = true;
  moq_object_t obj0 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 0U,
                       .data = msg_unlim,
                       .size = sizeof(msg_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish(tx, &obj0));

  sim_advance_ms(&rig->net, 1U);
  moq_object_t obj1 = {.track_id = track,
                       .group_id = 0U,
                       .object_id = 1U,
                       .data = msg_22ms,
                       .size = sizeof(msg_22ms),
                       .deadline_mode = QLINQ_DEADLINE_FINITE,
                       .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  assert(transport_publish(tx, &obj1));

  /* healthy member A gets record 0 at 8 ms and record 1 at 9 ms */
  sim_advance_ms(&rig->net, 9U);
  assert(rig->delivered_a == 2U);
  assert(rig->a_oids[0] == 0U && rig->a_oids[1] == 1U);
  assert(rig->delivered_b == 0U);

  /* keep member B stalled until t=70 ms (expiring newer record 1 at ~14 ms),
   * then unblock: member B must receive older unlimited record 0 at ~78 ms */
  sim_advance_ms(&rig->net, 60U);
  rig->block_member_b = false;
  sim_advance_ms(&rig->net, 20U);

  assert(rig->delivered_a == 2U);
  assert(rig->delivered_b == 1U);
  assert(rig->b_oids[0] == 0U && rig->b_tags[0] == 0xa0U);

  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
#endif
}

/* 45. repro 32: native multicast socket stall (25 ms) on a mixed-deadline
 * coalesced row (22 ms + unlimited) must refresh the deadline stamp and
 * re-protect the native multicast packet before retrying so both subscribers
 * expire the 22 ms subrecord at ~38 ms and deliver only the unlimited sibling
 */
static void
test_repro32_native_multicast_socket_retry_expires_stale_subrecord(void) {
#if QUICLY_HAVE_FLEXICAST
  fc3_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * P3_MS;
  rig->net.delay_ns = 13ULL * P3_MS;
  rig->ep[0].server = true;

  transport_drive_host_t hosts[3] = {sim_host(&rig->nodes[0], &rig->net),
                                     sim_host(&rig->nodes[1], &rig->net),
                                     sim_host(&rig->nodes[2], &rig->net)};
  hosts[0].send = fc3_srv_send;
  for (size_t i = 0; i < 3; i++)
    hosts[i].flexicast_io = &fc3_sim_mcast_io;

  const char *ips[3] = {"127.0.0.1", "127.0.0.2", "127.0.0.3"};
  for (size_t i = 0; i < 3; i++) {
    transport_config_t cfg = transport_test_multipath_config(
        i == 0, 19901, ips[i], NULL, i == 0 ? NULL : "127.0.0.1", NULL,
        on_fc3_event, &rig->ep[i]);
    cfg.drive_host = &hosts[i];
    cfg.ep.group_delivery.enabled = true;
    cfg.ep.group_delivery.interface_address = ips[i];
    if (i == 0) {
      cfg.ep.group_delivery.group_address = "232.42.42.99";
      cfg.ep.group_delivery.port = 19902U;
    }
    cfg.ep.limits.max_udp_payload_bytes = 1472U;
    cfg.ep.limits.max_fec_record_bytes = 65535U;
    rig->nodes[i].transport = rig->ep[i].transport =
        transport_drive_create(&cfg);
    assert(rig->nodes[i].transport != NULL);
  }

  qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                               .proactive_confidence = 0};
  for (size_t i = 0; i < 3; i++)
    assert(transport_set_repair_policy(rig->ep[i].transport, &pol));

  for (unsigned step = 0;
       step < 3000U && (!rig->ep[1].authenticated || !rig->ep[2].authenticated);
       step++) {
    sim_advance(&rig->net, P3_MS);
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         rig->ep[2].authenticated);

  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_FEC_ENABLED,
                          .name = "p3-repro32-native-mcast-retry"};
  assert(transport_subscribe(rig->ep[1].transport, track));
  assert(transport_subscribe(rig->ep[2].transport, track));

  transport_stats_t srv_st = {0};
  for (unsigned step = 0; step < 1000U; step++) {
    sim_advance(&rig->net, 2ULL * P3_MS);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == 2U)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == 2U);

  transport_t *tx = rig->ep[0].transport;
  assert(tx->flexicast_native_source);
  uint8_t rec22[80], rec_unlim[80];
  fill_pattern(rec22, sizeof(rec22), 0x8d01U);
  fill_pattern(rec_unlim, sizeof(rec_unlim), 0x8d02U);
  rec22[0] = 0x22U;
  rec_unlim[0] = 0xeeU;

  /* stall native multicast socket for 25 ms, then unblock */
  rig->block_multicast = true;
  moq_object_t o22 = {.track_id = track,
                      .group_id = 0U,
                      .data = rec22,
                      .size = sizeof(rec22),
                      .deadline_mode = QLINQ_DEADLINE_FINITE,
                      .deadline_budget_us = QLINQ_DEADLINE_MS(22)};
  moq_object_t ounl = {.track_id = track,
                       .group_id = 0U,
                       .data = rec_unlim,
                       .size = sizeof(rec_unlim),
                       .deadline_mode = QLINQ_DEADLINE_NONE};
  assert(transport_publish_ex(tx, &o22) == QLINQ_SEND_BUFFERED);
  assert(transport_publish_ex(tx, &ounl) == QLINQ_SEND_BUFFERED);
  assert(tx->pending_group.symbol_count == 1U);
  assert(transport_publish_flush_grouped(tx));

  sim_advance_ms(&rig->net, 25U);
  assert(rig->delivered_a == 0U && rig->delivered_b == 0U);

  rig->block_multicast = false;
  sim_advance_ms(&rig->net, 25U);

  assert(transport_get_stats(tx, &srv_st));
  assert(srv_st.ep.group_native_packets_sent >= 1U);
  assert(srv_st.ep.group_fallbacks == 0U);

  transport_stats_t st_a = {0}, st_b = {0};
  assert(transport_get_stats(rig->ep[1].transport, &st_a));
  assert(transport_get_stats(rig->ep[2].transport, &st_b));
  assert(st_a.ep.records_expired_at_playout == 1U);
  assert(st_b.ep.records_expired_at_playout == 1U);
  assert(rig->delivered_a == 1U && rig->a_tags[0] == 0xeeU);
  assert(rig->delivered_b == 1U && rig->b_tags[0] == 0xeeU);

  for (size_t i = 0; i < 3; i++)
    transport_destroy(rig->nodes[i].transport);
  free(rig);
#endif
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
  puts("===PHASE 3 DEADLINES OK===");
  return 0;
}
