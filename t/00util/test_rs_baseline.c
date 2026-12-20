/* Reed-Solomon framing, recovery, and parity budgets over simulated QUIC. */
#include "media_sim_fixture.h"

#include <stdio.h>

static const qlinq_repair_policy_t one_parity = {
    .present = QLINQ_REPAIR_MIN_INITIAL | QLINQ_REPAIR_MAX_INITIAL_EXTRA,
    .min_initial_parity_symbols = 1U,
    .max_initial_extra_percent = 100U};

static const qlinq_repair_policy_t ten_percent = {
    .present = QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_CONFIDENCE,
    .max_initial_extra_percent = 10U,
    .proactive_confidence = 95U};

/* Count the plaintext DATAGRAM bytes that each receiver actually gets. */
typedef struct {
  quicly_receive_datagram_frame_t cb;
  quicly_receive_datagram_frame_t *next;
  size_t sources, source_bytes, parity, parity_bytes, max_k, max_n;
  qlinq_wire_fec_header_t last_source, last_parity;
  media_saved_dgram_t source_packet, parity_packet;
} rs_capture_t;

static void observe_datagram(quicly_receive_datagram_frame_t *self,
                             quicly_conn_t *quic, ptls_iovec_t payload) {
  rs_capture_t *c = (rs_capture_t *)self;
  qlinq_wire_fec_header_t h;
  if (qlinq_wire_decode_fec_header(payload.base, payload.len, &h) ==
      QLINQ_WIRE_OK) {
    if (h.data_symbols > c->max_k)
      c->max_k = h.data_symbols;
    if (h.total_symbols > c->max_n)
      c->max_n = h.total_symbols;
    bool parity = media_fec_is_parity(&h);
    media_saved_dgram_t *packet =
        parity ? &c->parity_packet : &c->source_packet;
    assert(payload.len <= sizeof(packet->bytes));
    memcpy(packet->bytes, payload.base, payload.len);
    packet->len = payload.len;
    if (parity) {
      c->parity++;
      c->parity_bytes += payload.len;
      c->last_parity = h;
    } else {
      c->sources++;
      c->source_bytes += payload.len;
      c->last_source = h;
    }
  }
  c->next->cb(c->next, quic, payload);
}

static void observe(fixture_endpoint_t *ep, rs_capture_t *capture) {
  capture->cb.cb = observe_datagram;
  capture->next = ep->transport->quic_ctx.receive_datagram_frame;
  ep->transport->quic_ctx.receive_datagram_frame = &capture->cb;
}

static moq_track_id_t subscribe_rs(media_sim_rig_t *rig, moq_track_type_t type,
                                   const char *name,
                                   const qlinq_repair_policy_t *policy) {
  moq_track_id_t track =
      transport_test_track(type, MOQ_TRACK_FLAG_FEC_ENABLED, name);
  assert(
      transport_set_track_repair_policy(rig->ep[0].transport, &track, policy));
  assert(
      transport_set_track_repair_policy(rig->ep[1].transport, &track, policy));
  media_rig_subscribe_ex(rig, track, 20U);
  return track;
}

static void assert_rejected_row(transport_conn_t *rx,
                                media_saved_dgram_t *packet) {
  size_t assemblers = rx->receive->assembler_count;
  size_t memory = rx->transport->assembler_memory_bytes;
  uint64_t malformed = rx->transport->stats.ep.malformed_datagrams;
  transport_protocol_receive_datagram(
      rx, ptls_iovec_init(packet->bytes, packet->len), false);
  assert(rx->transport->stats.ep.malformed_datagrams == malformed + 1U);
  assert(rx->receive->assembler_count == assemblers);
  assert(rx->transport->assembler_memory_bytes == memory);
}

static void test_per_peer_audio_headers(void) {
  media_sim_rig_t *rig = media_rig_create(19112, 1472, 0, false, false);
  transport_t *tx = rig->ep[0].transport;
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_AUDIO, MOQ_TRACK_FLAG_FEC_ENABLED, "audio");
  media_rig_subscribe_ex(rig, track, 20U);
  assert(!ptls_get_negotiated_protocol(quicly_get_tls(rig->ep[1].conn->quic)));
  assert(tx->conns[0]->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC);
  assert(rig->ep[1].conn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC);

  fixture_endpoint_t *second =
      media_rig_add_client(rig, "127.0.0.3", 1472U, &track);
  assert(transport_subscribe(second->transport, track));
  media_rig_step_ms(rig, 20U);
  assert(tx->conn_count == 2U && rig->ep[0].subscriptions == 2U);
  /* Simulate HELLOs without the compact bit on the second connection. */
  tx->conns[1]->peer_capabilities &= ~QLINQ_WIRE_CAP_COMPACT_FEC;
  second->conn->peer_capabilities &= ~QLINQ_WIRE_CAP_COMPACT_FEC;

  rs_capture_t capable = {0}, full = {0};
  observe(&rig->ep[1], &capable);
  observe(second, &full);
  const struct {
    uint64_t group, object;
    size_t size, header;
  } cases[] = {
      {0, 1, 80, 23},
      {0, 63, 20, 23}, /* Entire datagram shorter than the full header. */
      {0, 64, 80, 24},
      {0, 16383, 80, 24},
      {0, 16384, 80, 26},
      {0, (UINT64_C(1) << 30) - 1, 80, 26},
      {0, UINT64_C(1) << 30, 80, 58},
      {UINT64_C(0x100000001), 1, 80, 58},
  };
  uint8_t audio[80];
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    size_t size = cases[i].size;
    size_t header = cases[i].header;
    bool compact = header < QLINQ_WIRE_FEC_HEADER_SIZE;
    uint64_t framing = tx->stats.ep.datagram_framing_bytes_sent;
    media_fill_pattern(audio, size, (uint32_t)i);
    assert(media_pub_ex(tx, track, cases[i].group, cases[i].object, audio,
                        size) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 20U);
    assert(capable.sources == i + 1 && full.sources == i + 1);
    assert(capable.max_n == 1 && full.max_n == 1);
    assert(!capable.parity && !full.parity);
    assert(capable.source_packet.len == header + size);
    assert(full.source_packet.len == QLINQ_WIRE_FEC_HEADER_SIZE + size);
    assert(
        capable.source_packet.bytes[3] ==
        (compact ? QLINQ_WIRE_DATAGRAM_FEC_COMPACT : QLINQ_WIRE_DATAGRAM_FEC));
    assert(full.source_packet.bytes[3] == QLINQ_WIRE_DATAGRAM_FEC);
    assert(tx->stats.ep.datagram_framing_bytes_sent - framing ==
           header + QLINQ_WIRE_FEC_HEADER_SIZE);
    assert(rig->delivered_count == i + 1 && second->objects == i + 1);
    assert(rig->delivered_gids[i] == cases[i].group);
    assert(rig->delivered_oids[i] == cases[i].object);
    media_assert_delivered(rig, i, audio, size);
    assert(rig->client2_last_size == size &&
           memcmp(rig->client2_last_copy, audio, size) == 0);
    if (compact)
      assert_rejected_row(second->conn, &capable.source_packet);
  }
  media_rig_destroy(rig);
}

static void test_open_block_and_trimmed_recovery(void) {
  media_sim_rig_t *rig = media_rig_create(19100, 1472, 0, false, false);
  moq_track_id_t track =
      subscribe_rs(rig, MOQ_TRACK_DATA, "rs/open", &one_parity);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *rx = rig->ep[1].conn;
  assert(tx->conns[0]->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY);
  assert(rx->peer_capabilities & QLINQ_WIRE_CAP_TRIMMED_PARITY);
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  media_drop_sym_filter_t loss = {.target_sym = 1U,
                                  .drop_sym = true,
                                  .drop_once = true,
                                  .require_open_block = true};
  rig->filter = media_filter_drop_sym;
  rig->filter_ctx = &loss;

  uint8_t small[200], large[800];
  media_fill_pattern(small, sizeof(small), 1U);
  media_fill_pattern(large, sizeof(large), 2U);
  assert(media_pub_ex(tx, track, 0, 0, small, sizeof(small)) ==
         QLINQ_SEND_BUFFERED);
  sim_advance(&rig->net, 0);
  assert(tx->pending_group.open_emitted);
  media_rig_step_ms(rig, 1U);
  assert(cap.sources == 1U && cap.parity == 0U);
  media_assert_delivered(rig, 0, small, sizeof(small));
  assert(media_pub_ex(tx, track, 0, 1, large, sizeof(large)) ==
         QLINQ_SEND_BUFFERED);
  sim_advance(&rig->net, 0);
  media_rig_step_ms(rig, 1U);
  assert(loss.dropped && rig->delivered_count == 1U);
  assert(tx->pending_group.size > 0 && cap.parity == 0U);
  media_rig_step_ms(rig, 1U);
  assert(tx->pending_group.size == 0);
  media_rig_step_ms(rig, 5U);
  size_t row = sizeof(large) + QLINQ_WIRE_SYMBOL_FRAME_SIZE;
  assert(cap.parity == 1U && cap.last_parity.data_symbols == 2U);
  assert(cap.last_parity.wire_payload_size == row &&
         row < cap.last_parity.symbol_size);
  size_t width = qlinq_wire_fec_header_size(&cap.last_parity);
  assert(cap.last_parity.compact && cap.parity_packet.len == width + row);
  assert(rig->delivered_count == 2U);
  media_assert_delivered(rig, 1, large, sizeof(large));

  qlinq_wire_fec_header_t header = cap.last_parity;
  header.group_id++; /* Keep the packet distinct from the completed block. */
  /* A nonzero group expands the header. Preserve the entire parity row. */
  media_saved_dgram_t packet;
  packet.len =
      qlinq_wire_write_fec_symbol(packet.bytes, sizeof(packet.bytes), header,
                                  cap.parity_packet.bytes + width);
  assert(packet.len == cap.parity_packet.len + 1);
  rx->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
  assert_rejected_row(rx, &packet);
  rx->peer_capabilities |= QLINQ_WIRE_CAP_TRIMMED_PARITY;

  moq_track_id_t rateless = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "rs/rateless");
  media_rig_subscribe_ex(rig, rateless, 5U);
  assert(transport_subscriptions_find_alias(&rx->receive_subscriptions,
                                            &rateless, &header.alias) == 0);
  assert(qlinq_wire_encode_fec_header(packet.bytes, packet.len, &header) ==
         QLINQ_WIRE_OK);
  assert_rejected_row(rx, &packet);

  tx->conns[0]->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
  rx->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
  loss.target_sym = 0;
  loss.dropped = false;
  assert(media_pub_ex(tx, track, 1, 0, small, sizeof(small)) ==
         QLINQ_SEND_BUFFERED);
  sim_advance(&rig->net, 0);
  media_rig_step_ms(rig, 10U);
  assert(loss.dropped && cap.parity == 2U);
  width = qlinq_wire_fec_header_size(&cap.last_parity);
  assert(cap.parity_packet.len == width + cap.last_parity.symbol_size);
  assert(rig->delivered_count == 3U);
  media_assert_delivered(rig, 2, small, sizeof(small));
  media_rig_destroy(rig);
}

static void test_per_peer_credit_under_backpressure(void) {
  media_sim_rig_t *rig = media_rig_create(19102, 1472, 0, false, false);
  moq_track_id_t track =
      subscribe_rs(rig, MOQ_TRACK_DATA, "rs/mixed", &ten_percent);
  fixture_endpoint_t *second =
      media_rig_add_client(rig, "127.0.0.3", 1472U, &track);
  assert(transport_subscribe(second->transport, track));
  media_rig_step_ms(rig, 20U);
  transport_t *tx = rig->ep[0].transport;
  assert(tx->conn_count == 2U);
  transport_conn_t *blocked = tx->conns[1];
  blocked->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
  second->conn->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
  rs_capture_t trimmed = {0}, full = {0};
  observe(&rig->ep[1], &trimmed);
  observe(second, &full);

  uint8_t pad[QLINQ_WIRE_TELEMETRY_SIZE], rec[60];
  qlinq_wire_telemetry_t telemetry = {.send_time_ns = 1, .recv_time_ns = 2};
  assert(qlinq_wire_encode_telemetry(pad, sizeof(pad), &telemetry) ==
         QLINQ_WIRE_OK);
  for (unsigned i = 0; i < 120U; i++) {
    media_fill_pattern(rec, sizeof(rec), i);
    assert(media_pub_ex(tx, track, 0, i, rec, sizeof(rec)) ==
           QLINQ_SEND_BUFFERED);
    if (i < 4U || i == 115U) {
      /* Block the full-size peer during early accrual, then the trimmed
       * peer at a later close, when its eleventh parity row is due. */
      transport_conn_t *stalled = i < 4U ? blocked : tx->conns[0];
      if (i == 115U)
        sim_advance(&rig->net, 0);
      media_fill_quic_queues(stalled->quic, pad, sizeof(pad), 0U);
      transport_publish_service_open_blocks(tx);
      if (i < 4U) {
        for (unsigned retry = 0; retry < 3; retry++)
          assert(!transport_publish_flush(tx));
      } else {
        /* When all source rows are out, admission can defer optional parity. */
        (void)transport_publish_flush(tx);
      }
      /* Only the filler could have entered this peer's full queue. */
      for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++)
        if (quicly_is_path_available(stalled->quic, path))
          quicly_discard_datagram_frames(stalled->quic, path);
    } else {
      sim_advance(&rig->net, 0);
    }
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 5U);
  }
  media_rig_step_ms(rig, 20U);
  assert(rig->delivered_count == 120U && second->objects == 120U);
  assert(trimmed.sources == 120U && full.sources == 120U);
  double pct_trimmed = 100.0 * trimmed.parity_bytes / trimmed.source_bytes;
  double pct_full = 100.0 * full.parity_bytes / full.source_bytes;
  printf("120 records per subscriber, application DATAGRAM bytes including "
         "the FEC header: trimmed %zu/%zu parity/source (%.2f%%), "
         "full %zu/%zu (%.2f%%), %zu and %zu parity rows\n",
         trimmed.parity_bytes, trimmed.source_bytes, pct_trimmed,
         full.parity_bytes, full.source_bytes, pct_full, trimmed.parity,
         full.parity);
  /* A trimmed parity row carries six more bytes of geometry than the
   * first open source. Charge that difference against the 10% balance. */
  size_t quic = QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
  size_t credit = (trimmed.source_bytes + trimmed.sources * quic) / 10;
  size_t spent = trimmed.parity_bytes + trimmed.parity * quic;
  assert(trimmed.parity == 11U && full.parity == 1U);
  assert(spent <= credit && credit - spent < trimmed.parity_packet.len + quic);
  assert(pct_trimmed >= 7.5 && pct_trimmed <= 12.5);
  assert(pct_full >= 6.5 && pct_full <= 12.0);
  assert(rig->ep[1].transport->stats.ep.malformed_datagrams == 0U);
  assert(second->transport->stats.ep.malformed_datagrams == 0U);
  media_rig_destroy(rig);
}

typedef struct {
  qlinq_route_policy_t route;
  uint32_t peer;
  bool rateless;
  size_t requested, wire_size, symbol_size, calls;
  uint64_t work_id;
  qlinq_scheduler_outcome_t committed;
} repair_probe_t;

static qlinq_scheduler_result_t
plan_one_repair(void *data, qlinq_endpoint_t *endpoint,
                const qlinq_scheduler_datagram_input_t *input,
                qlinq_scheduler_datagram_plan_t *plan) {
  (void)endpoint;
  repair_probe_t *probe = data;
  assert(input->reason == QLINQ_SCHEDULER_REASON_REPAIR);
  assert(input->peer_id == probe->peer && input->work_id != 0 &&
         input->work_id != probe->work_id);
  assert(qlinq_route_policy_equal(&input->route_policy, &probe->route));
  assert(input->repair_symbol_count == probe->requested &&
         input->wire_symbol_size == probe->wire_size &&
         input->symbol_size == probe->symbol_size &&
         input->rateless_repair == probe->rateless);
  assert(input->path_count == 1 && input->paths[0].policy_allowed &&
         input->paths[0].egress_confined && input->paths[0].uplink_id == 0);
  probe->work_id = input->work_id;
  probe->calls++;
  plan->repair_symbols_by_path[0] = 1;
  plan->path_tokens[0] = input->paths[0].path_token;
  plan->topology_generation = input->topology_generation;
  return QLINQ_SCHEDULER_COMMIT;
}

static void record_repair(void *data, qlinq_endpoint_t *endpoint,
                          const qlinq_scheduler_outcome_t *outcome) {
  (void)endpoint;
  repair_probe_t *probe = data;
  if (outcome->kind == QLINQ_SCHEDULER_OUTCOME_COMMITTED &&
      outcome->work_id == probe->work_id)
    probe->committed = *outcome;
}

static media_sim_rig_t *create_repair_rig(uint16_t port,
                                          repair_probe_t *probe) {
  const qlinq_scheduler_ops_t ops = {.version = QLINQ_SCHEDULER_OPS_VERSION,
                                     .struct_size =
                                         sizeof(qlinq_scheduler_ops_t),
                                     .name = "one-repair",
                                     .capabilities = QLINQ_SCHEDULER_CAP_REPAIR,
                                     .plan_datagram = plan_one_repair,
                                     .on_outcome = record_repair};
  media_sim_rig_t *rig =
      media_rig_create_path(port, 1472, 0, false, false, 0, 0, &ops, probe);
  transport_t *tx = rig->ep[0].transport;
  tx->drive_host.supports_egress_confinement = true;
  tx->sockets[0].egress_confined = true;
  tx->sockets[0].uplink_id = 0;
  probe->peer = tx->conns[0]->id;
  probe->route =
      (qlinq_route_policy_t){.enabled = true, .allowed_uplinks = 1, .tag = 32};
  return rig;
}

static void assert_repair_outcome(const repair_probe_t *probe, size_t bytes) {
  assert(probe->committed.work_id == probe->work_id &&
         probe->committed.peer_id == probe->peer &&
         probe->committed.tag == probe->route.tag &&
         probe->committed.uplink_mask == probe->route.allowed_uplinks &&
         probe->committed.symbols == 1 && probe->committed.bytes == bytes);
}

static void test_indexed_parity_repairs(void) {
  repair_probe_t probe = {0};
  media_sim_rig_t *rig = create_repair_rig(19120, &probe);
  qlinq_repair_policy_t policy = one_parity;
  policy.present |= QLINQ_REPAIR_REACTIVE;
  policy.reactive_repair = true;
  moq_track_id_t track =
      subscribe_rs(rig, MOQ_TRACK_DATA, "rs/repair", &policy);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *rx = rig->ep[1].conn;
  assert(transport_set_track_route_policy(tx, &track, &probe.route));
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  uint8_t record[80];
  media_fill_pattern(record, sizeof(record), 1U);
  for (uint64_t group = 0; group < 2; group++) {
    if (group == 1) {
      tx->conns[0]->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
      rx->peer_capabilities &= ~QLINQ_WIRE_CAP_TRIMMED_PARITY;
    }
    size_t parity_before = cap.parity;
    assert(media_pub_ex(tx, track, group, 0, record, sizeof(record)) ==
           QLINQ_SEND_BUFFERED);
    sim_advance(&rig->net, 0);
    bool open = false;
    for (size_t i = 0; i < TRANSPORT_MAX_GROUP_BUCKETS; i++)
      if (qlinq_route_policy_equal(&tx->pending_groups[i].route_policy,
                                   &probe.route))
        open |= tx->pending_groups[i].open_emitted;
    assert(open);
    assert(transport_publish_flush(tx));
    media_rig_step_ms(rig, 20U);
    assert(cap.parity == parity_before + 1U);
    qlinq_wire_fec_header_t h = cap.last_parity;
    size_t source_len = sizeof(record) + QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t parity_len = group == 0 ? source_len : h.symbol_size;
    assert(source_len < h.symbol_size && h.group_id == group);
    size_t initial_width = qlinq_wire_fec_header_size(&h);
    assert(h.compact && cap.parity_packet.len == initial_width + parity_len);
    media_saved_dgram_t original = cap.parity_packet;
    uint16_t missing[] = {0, h.symbol_index};
    uint64_t bytes_before = tx->stats.ep.reactive_repair_bytes_sent;
    sent_object_cache_t *cached = transport_sent_cache_find(
        &tx->sent_cache, &track, h.group_id, h.object_id);
    assert(cached);
    cached->remaining_repair_symbols = 3;
    probe.requested = 2;
    probe.wire_size = parity_len;
    probe.symbol_size = h.symbol_size;
    size_t sources_before = cap.sources;
    assert(transport_recovery_send_nack(rx, h.alias, h.group_id, h.object_id,
                                        missing, 2, false));
    media_rig_step_ms(rig, 20U);
    assert(probe.calls == group * 2 + 1 &&
           cached->remaining_repair_symbols == 2);
    assert(cap.sources == sources_before + 1 &&
           cap.parity == parity_before + 1U);
    size_t source_width = qlinq_wire_fec_header_size(&cap.last_source);
    assert(cap.last_source.compact &&
           cap.source_packet.len == source_width + source_len);
    assert_repair_outcome(&probe, cap.source_packet.len);
    probe.requested = 1;
    assert(transport_recovery_send_nack(rx, h.alias, h.group_id, h.object_id,
                                        missing + 1, 1, false));
    media_rig_step_ms(rig, 20U);
    assert(probe.calls == group * 2 + 2 &&
           cached->remaining_repair_symbols == 1);
    size_t repair_width = qlinq_wire_fec_header_size(&cap.last_parity);
    assert_repair_outcome(&probe, cap.parity_packet.len);
    assert(cap.parity == parity_before + 2U &&
           cap.last_parity.total_symbols == h.total_symbols &&
           cap.last_parity.compact &&
           cap.parity_packet.len == repair_width + parity_len);
    assert(memcmp(cap.parity_packet.bytes + repair_width,
                  original.bytes + initial_width, parity_len) == 0);
    assert(tx->stats.ep.reactive_repair_bytes_sent - bytes_before ==
           source_len + parity_len);
  }
  media_rig_destroy(rig);
}

static void test_partial_rateless_repairs(void) {
  repair_probe_t probe = {.rateless = true, .requested = 2};
  media_sim_rig_t *rig = create_repair_rig(19121, &probe);
  transport_t *tx = rig->ep[0].transport;
  transport_conn_t *rx = rig->ep[1].conn;
  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_RATELESS, "rateless/partial");
  qlinq_repair_policy_t policy = {.present = QLINQ_REPAIR_REACTIVE,
                                  .reactive_repair = true};
  assert(transport_set_track_repair_policy(tx, &track, &policy));
  assert(transport_set_track_repair_policy(rx->transport, &track, &policy));
  media_rig_subscribe_ex(rig, track, 20U);
  assert(transport_set_track_route_policy(tx, &track, &probe.route));
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  uint8_t frame[3000];
  media_fill_pattern(frame, sizeof(frame), 1U);
  assert(media_pub_ex(tx, track, 1, 0, frame, sizeof(frame)) ==
         QLINQ_SEND_SENT);
  media_rig_step_ms(rig, 40);
  sent_object_cache_t *cached =
      transport_sent_cache_find(&tx->sent_cache, &track, 1, 0);
  assert(cached && cached->next_repair_symbol >= cached->data_symbols);
  cached->remaining_repair_symbols = 3;
  probe.wire_size = probe.symbol_size = cached->symbol_size;
  uint16_t first_index = cached->next_repair_symbol;
  uint8_t alias;
  assert(transport_subscriptions_find_alias(&rx->receive_subscriptions, &track,
                                            &alias) == 0);
  for (size_t i = 0; i < 2; i++) {
    size_t previous_parity = cap.parity;
    assert(transport_recovery_send_nack(rx, alias, 1, 0, NULL, 2, false));
    media_rig_step_ms(rig, 100);
    assert(probe.calls == i + 1 && cap.parity == previous_parity + 1);
    assert(cap.last_parity.symbol_index == first_index + i);
    assert(cap.last_parity.compact &&
           cap.parity_packet.len ==
               qlinq_wire_fec_header_size(&cap.last_parity) +
                   cached->symbol_size);
    assert(cached->next_repair_symbol == first_index + i + 1 &&
           cached->remaining_repair_symbols == 2 - i);
    assert_repair_outcome(&probe, cap.parity_packet.len);
  }
  media_rig_destroy(rig);
}

static void test_credit_hard_cap(void) {
  media_sim_rig_t *rig = media_rig_create(19104, 1472, 0, false, false);
  qlinq_repair_policy_t policy = ten_percent;
  policy.present |= QLINQ_REPAIR_MAX_EXTRA;
  policy.max_extra_percent = 25U;
  moq_track_id_t track = subscribe_rs(rig, MOQ_TRACK_VIDEO, "rs/cap", &policy);
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  transport_t *tx = rig->ep[0].transport;
  size_t row =
      transport_get_datagram_symbol_size(tx) - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
  uint8_t *frame = malloc(4U * row);
  assert(frame);
  for (unsigned i = 0; i < 16; i++) {
    media_fill_pattern(frame, row, i);
    assert(media_pub_ex(tx, track, 0, i, frame, row) == QLINQ_SEND_SENT);
    media_rig_step_ms(rig, 5U);
  }
  assert(cap.sources == 16U && cap.parity == 0U);
  media_fill_pattern(frame, 4U * row, 20U);
  assert(media_pub_ex(tx, track, 0, 20, frame, 4U * row) == QLINQ_SEND_SENT);
  media_rig_step_ms(rig, 25U);
  assert(cap.sources == 20U && cap.parity == 1U);
  assert(rig->delivered_count == 17U);
  media_assert_delivered(rig, 16, frame, 4U * row);
  free(frame);
  media_rig_destroy(rig);
}

/* A sub-RTT send horizon leaves capacity for a second frame before any
 * ACK for the first frame returns. */
static void test_pre_ack_window(void) {
  media_sim_rig_t *rig = media_rig_create_path(19108, 1472, 0, false, false,
                                               15U * MEDIA_MS, 10U, NULL, NULL);
  qlinq_repair_policy_t policy = one_parity;
  policy.present |= QLINQ_REPAIR_MAX_AGE;
  policy.min_initial_parity_symbols = 6U;
  policy.max_object_age_ms = 24U;
  moq_track_id_t track =
      subscribe_rs(rig, MOQ_TRACK_VIDEO, "rs/preack", &policy);
  transport_t *tx = rig->ep[0].transport;
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  size_t row =
      transport_get_datagram_symbol_size(tx) - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
  uint8_t *frame = malloc(6U * row);
  assert(frame);
  media_fill_pattern(frame, 6U * row, 1U);
  uint64_t parity = tx->stats.ep.proactive_parity_symbols_sent;
  assert(media_pub_ex(tx, track, 0, 0, frame, 6U * row) == QLINQ_SEND_SENT);
  media_rig_step_ms(rig, 2U);
  uint64_t sent = tx->stats.ep.proactive_parity_symbols_sent - parity;
  assert(sent >= 1U && sent < 6U);
  assert(media_pub_ex(tx, track, 0, 1, frame, 2U * row) == QLINQ_SEND_SENT);
  media_rig_step_ms(rig, 24U);
  assert(rig->delivered_count == 2U && cap.sources == 8U);
  media_assert_delivered(rig, 0, frame, 6U * row);
  media_assert_delivered(rig, 1, frame, 2U * row);
  free(frame);
  media_rig_destroy(rig);
}

/* A single DATA record can still occupy more than the 48-row open-block
 * target if its closed block fits the negotiated record limit. */
static void test_large_grouped_record(void) {
  media_sim_rig_t *rig = media_rig_create(19110, 1472, 0, false, false);
  moq_track_id_t track =
      subscribe_rs(rig, MOQ_TRACK_DATA, "rs/large-data", &one_parity);
  transport_t *tx = rig->ep[0].transport;
  size_t symbol = transport_get_datagram_symbol_size(tx);
  size_t rows = rig->max_fec_record_bytes / symbol;
  assert(rows > 48U && rows < 64U);
  size_t len = rows * (symbol - QLINQ_WIRE_SYMBOL_FRAME_SIZE);
  uint8_t *record = malloc(len);
  assert(record);
  media_fill_pattern(record, len, 123U);
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  assert(media_pub_ex(tx, track, 0, 0, record, len) == QLINQ_SEND_SENT);
  media_rig_step_ms(rig, 80U);
  assert(cap.sources == rows && cap.max_k == rows);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, record, len);
  free(record);
  media_rig_destroy(rig);
}

static void assert_staged_frame_policy(const transport_conn_t *conn,
                                       const qlinq_route_policy_t *policy) {
  size_t rows = 0;
  for (size_t i = 0; i < conn->dgram_stage_count; i++) {
    const transport_staged_dgram_t *d =
        &conn->dgram_stage[(conn->dgram_stage_head + i) %
                           QLINQ_DGRAM_STAGE_CAPACITY];
    qlinq_wire_fec_header_t h;
    if (qlinq_wire_decode_fec_header(d->data, d->len, &h) != QLINQ_WIRE_OK)
      continue;
    assert(qlinq_route_policy_equal(&d->meta.route_policy, policy));
    rows++;
  }
  assert(rows > 0);
}

static void test_large_frame_resume(void) {
  media_sim_rig_t *rig = media_rig_create(19106, 1472, 0, false, false);
  media_set_max_fec_bytes(rig, 200000U);
  moq_track_id_t track =
      subscribe_rs(rig, MOQ_TRACK_VIDEO, "rs/large", &one_parity);
  transport_t *tx = rig->ep[0].transport;
  tx->drive_host.supports_egress_confinement = true;
  tx->sockets[0].uplink_id = 0;
  tx->sockets[0].egress_confined = true;
  qlinq_route_policy_t first = {
      .enabled = true, .allowed_uplinks = 1, .tag = 17};
  assert(transport_set_track_route_policy(tx, &track, &first));
  quicly_conn_t *quic = tx->conns[0]->quic;
  const size_t slots = quicly_get_max_datagram_frames_path(quic, 0);
  assert(slots == 64U);
  size_t row = transport_get_datagram_symbol_size(tx) -
               QLINQ_WIRE_SYMBOL_SUBBLOCK_FRAME_SIZE;
  size_t len = 80U * row;
  uint8_t *frame = malloc(len);
  assert(frame);
  media_fill_pattern(frame, len, 100U);
  rs_capture_t cap = {0};
  observe(&rig->ep[1], &cap);
  moq_object_t obj = media_make_obj(track, 0, 0, frame, len);
  assert(transport_publish_ex(tx, &obj) == QLINQ_SEND_WOULD_BLOCK);
  size_t queued = quicly_get_num_datagram_frames_path(quic, 0);
  assert(queued > 0 && queued <= slots);
  assert_staged_frame_policy(tx->conns[0], &first);
  /* The next frame inherits this edit. The remainder of the accepted frame
   * keeps its original policy across the backpressure retry. */
  qlinq_route_policy_t next = {
      .enabled = true, .allowed_uplinks = 2, .tag = 18};
  assert(transport_set_track_route_policy(tx, &track, &next));
  moq_object_t changed = obj;
  changed.route_policy = next;
  assert(transport_publish_ex(tx, &changed) == QLINQ_SEND_INVALID);
  assert(quicly_get_num_datagram_frames_path(quic, 0) == queued);
  qlinq_send_result_t result = QLINQ_SEND_WOULD_BLOCK;
  for (unsigned i = 0; i < 200U && result == QLINQ_SEND_WOULD_BLOCK; i++) {
    media_rig_step_ms(rig, 1U);
    result = transport_publish_ex(tx, &obj);
    assert(quicly_get_num_datagram_frames_path(quic, 0) <= slots);
  }
  assert(result == QLINQ_SEND_SENT);
  assert_staged_frame_policy(tx->conns[0], &first);
  media_rig_step_ms(rig, 80U);
  assert(cap.sources == 80U && cap.parity >= 2U);
  assert(cap.max_k <= 48U && cap.max_n <= slots);
  assert(rig->delivered_count == 1U);
  media_assert_delivered(rig, 0, frame, len);
  free(frame);
  media_rig_destroy(rig);
}

int main(void) {
  test_per_peer_audio_headers();
  test_open_block_and_trimmed_recovery();
  test_per_peer_credit_under_backpressure();
  test_indexed_parity_repairs();
  test_partial_rateless_repairs();
  test_credit_hard_cap();
  test_large_grouped_record();
  test_large_frame_resume();
  test_pre_ack_window();
  puts("===RS BASELINE OK===");
  return 0;
}
