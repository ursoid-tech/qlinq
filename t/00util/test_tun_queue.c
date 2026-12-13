/* test direct tun receive and queue backpressure ordering */
#include "../../src/host/linux/tun_direct.c"
#include <assert.h>
#include "tun_tcp_fixture.h"
static bool blocked, fail_write;
static unsigned writes, expected, calls, interrupts;
static bool short_write;
static const void *last_data;

bool __real_qlinq_stream_is_writable(qlinq_stream_t *stream);
qlinq_send_result_t __real_qlinq_stream_send(qlinq_stream_t *stream,
                                             const qlinq_record_t *record);
static bool wired_blocked;
static size_t policy_sends;
static bool capture_media;
static qlinq_record_t media_record;

bool __wrap_qlinq_stream_is_writable(qlinq_stream_t *stream) {
  return stream ? __real_qlinq_stream_is_writable(stream) : true;
}

qlinq_send_result_t __wrap_qlinq_stream_send(qlinq_stream_t *stream,
                                             const qlinq_record_t *record) {
  if (stream)
    return __real_qlinq_stream_send(stream, record);
  if (record->route_policy.tag == 1 && wired_blocked)
    return QLINQ_SEND_WOULD_BLOCK;
  if (capture_media) {
    media_record = *record;
    return QLINQ_SEND_SENT;
  }
  assert(record->route_policy.enabled && record->size == 1);
  uint8_t payload = *(const uint8_t *)record->data;
  if (policy_sends == 0) {
    assert(payload == 22 && record->route_policy.allowed_uplinks == 2 &&
           record->route_policy.tag == 2 && record->priority == 9);
  } else {
    assert(policy_sends == 1 && payload == 11 &&
           record->route_policy.allowed_uplinks == 1 &&
           record->route_policy.tag == 1 && record->priority == 7);
  }
  policy_sends++;
  assert(record->sequence == policy_sends);
  return QLINQ_SEND_SENT;
}

static void classified_transmit_backpressure(void) {
  tunnel_output_t out = {0};
  tun_policy_decision_t wired = {
      .class_index = 0, .priority = 7, .route_policy = {true, 1, 1}};
  tun_policy_decision_t other = {
      .class_index = 1, .priority = 9, .route_policy = {true, 2, 2}};
  uint8_t packet = 11;
  wired_blocked = true;
  assert(submit_tun_packet(&out, NULL, 3, &wired, &packet, 1, 10, 10) ==
         TUN_SEND_DONE);
  packet = 33;
  assert(submit_tun_packet(&out, NULL, 3, &wired, &packet, 1, 11, 11) ==
         TUN_SEND_DONE);
  packet = 22;
  assert(submit_tun_packet(&out, NULL, 3, &other, &packet, 1, 12, 12) ==
         TUN_SEND_DONE);
  assert(out.sent == 1 && out.policy.classes[0].dropped_queue_full == 1);
  /* Reuse the ingress buffer and decision before the first class can send. */
  packet = 99;
  wired.priority = 1;
  assert(retry_tun_classes(&out, NULL, 3, 2, 13, 100));
  assert(out.sent == 1);
  wired_blocked = false;
  assert(retry_tun_classes(&out, NULL, 3, 2, 14, 100));
  assert(out.sent == 2 && out.policy.classes[0].sent_packets == 1);

  wired_blocked = true;
  assert(submit_tun_packet(&out, NULL, 3, &wired, &packet, 1, 20, 20) ==
         TUN_SEND_DONE);
  assert(retry_tun_classes(&out, NULL, 3, 2, 120, 100));
  assert(out.policy.classes[0].dropped_queue_age == 1);
  assert(submit_tun_packet(&out, NULL, 3, &wired, &packet, 1, 121, 121) ==
         TUN_SEND_DONE);
  assert(retry_tun_classes(&out, NULL, 2, 2, 122, 100));
  assert(out.policy.classes[0].dropped_no_allowed_path == 1);
  wired_blocked = false;
  assert(retry_tun_classes(&out, NULL, 3, 2, 123, 100));
  assert(out.sent == 2 && out.dropped == 3);

  wired_blocked = true;
  assert(submit_tun_packet(&out, NULL, 3, &wired, &packet, 1, 124, 124) ==
         TUN_SEND_DONE);
  cancel_tun_classes(&out, 2);
  wired_blocked = false;
  assert(retry_tun_classes(&out, NULL, 3, 2, 125, 100));
  assert(out.sent == 2 && out.dropped == 4);
}

/* A classified UDP packet can wait in the TUN worker before the transport
 * accepts it. Its original arrival bounds the budget across every retry. */
static void detected_packet_deadline(void) {
  tun_policy_t policy;
  tun_policy_init(&policy);
  policy.enabled = policy.media_detection = true;
  policy.class_count = 1;
  strcpy(policy.default_class, "wired");
  strcpy(policy.classes[0].name, "wired");
  policy.classes[0].has_allowed_uplinks = true;
  policy.classes[0].uplink_name_count = 1;
  strcpy(policy.classes[0].uplink_names[0], "eth0");
  const char uplinks[][16] = {"eth0", "eth1"};
  char error[128];
  assert(tun_policy_resolve(&policy, uplinks, 2, error, sizeof(error)));
  tun_policy_cache_t cache;
  tun_policy_cache_init(&cache, TUN_POLICY_CACHE_DEFAULT_TTL_MS);
  uint8_t packet[64] = {0x45,        46U << 2,    0,           64,
                        [8] = 64,    [9] = 17,    [12] = 10,   [15] = 1,
                        [16] = 10,   [19] = 2,    [20] = 0x12, [21] = 0x34,
                        [22] = 0x45, [23] = 0x67, [25] = 44};
  uint64_t arrival = 1000000;
  tun_policy_decision_t d = tun_policy_classify_packet(&policy, &cache, packet,
                                                       sizeof(packet), arrival);
  assert(d.media_class == TUN_MEDIA_VOICE &&
         d.route_policy.allowed_uplinks == 1);
  tunnel_output_t out = {0};
  capture_media = wired_blocked = true;
  assert(submit_tun_packet(&out, NULL, 3, &d, packet, sizeof(packet), arrival,
                           arrival + 7000) == TUN_SEND_DONE);
  assert(out.sent == 0);
  wired_blocked = false;
  assert(retry_tun_classes(&out, NULL, 3, TUN_HOLD_SLOTS, arrival + 12000,
                           100000));
  assert(out.sent == 1 && media_record.priority == 2 &&
         media_record.deadline_mode == QLINQ_DEADLINE_FINITE &&
         media_record.deadline_budget_us == 28000 &&
         media_record.fec_bucket_class == TUN_MEDIA_VOICE &&
         media_record.flush_fec_block && media_record.route_policy.enabled &&
         media_record.route_policy.allowed_uplinks == 1);
  wired_blocked = true;
  assert(submit_tun_packet(&out, NULL, 3, &d, packet, sizeof(packet), arrival,
                           arrival) == TUN_SEND_DONE);
  wired_blocked = false;
  assert(retry_tun_classes(&out, NULL, 3, TUN_HOLD_SLOTS, arrival + 40000,
                           100000));
  assert(out.dropped == 1 && out.sent == 1);
  assert(submit_tun_packet(&out, NULL, 2, &d, packet, sizeof(packet), arrival,
                           arrival) == TUN_SEND_DONE);
  assert(out.dropped == 2 && out.policy.no_allowed_path_drops == 1);
  out.reliable = true;
  memset(&media_record, 0, sizeof(media_record));
  assert(submit_tun_packet(&out, NULL, 3, &d, packet, sizeof(packet), arrival,
                           arrival) == TUN_SEND_DONE);
  assert(out.sent == 2 &&
         media_record.deadline_mode == QLINQ_DEADLINE_INHERIT &&
         media_record.route_policy.allowed_uplinks == 1);
  capture_media = false;
}

ssize_t __wrap_tun_write(int fd, const void *data, size_t size) {
  (void)fd;
  calls++;
  last_data = data;
  if (interrupts) {
    interrupts--;
    errno = EINTR;
    return -1;
  }
  if (short_write)
    return (ssize_t)size - 1;
  if (fail_write) {
    errno = EIO;
    return -1;
  }
  if (blocked) {
    errno = EAGAIN;
    return -1;
  }
  uint32_t sequence;
  memcpy(&sequence, (const uint8_t *)data + 20, sizeof(sequence));
  assert(sequence == expected++);
  writes++;
  return (ssize_t)size;
}
static bool checking_coalesce;
static unsigned accepted_coalesce, offload_attempts;
static size_t coalesce_expected_sizes[4] = {141, 141, 141, 141};
static uint8_t coalesce_records[4][160];
ssize_t __wrap_tun_write_vnet(int fd, const void *data, size_t size) {
  if (!checking_coalesce)
    return __wrap_tun_write(fd, data, size);
  calls++;
  if (blocked) {
    errno = EAGAIN;
    return -1;
  }
  assert(accepted_coalesce < 4 &&
         size == coalesce_expected_sizes[accepted_coalesce]);
  assert(!memcmp(data, coalesce_records[accepted_coalesce++], size));
  return size;
}
ssize_t __wrap_tun_write_offload(int fd, const void *data, size_t size,
                                 const tun_offload_t *metadata) {
  (void)fd;
  assert(checking_coalesce);
  calls++;
  offload_attempts++;
  if (interrupts) {
    interrupts--;
    errno = EINTR;
    return -1;
  }
  if (blocked) {
    errno = EAGAIN;
    return -1;
  }
  if (short_write)
    return size - 1;
  if (fail_write) {
    errno = EIO;
    return -1;
  }
  tun_segment_t plan;
  tun_packet_config_t config = {1400, 2048};
  tun_packet_input_t input = {
      .data = data, .size = size, .origin = TUN_PACKET_FROM_DEVICE};
  assert(tun_segment_prepare(&plan, &config, &input, metadata));
  while (plan.pending) {
    uint8_t packet[2048];
    tun_packet_output_t o;
    assert(tun_segment_next(&plan, packet, sizeof(packet), &o).status ==
           TUN_PACKET_OK);
    assert(accepted_coalesce < 4 &&
           o.packet.size == coalesce_expected_sizes[accepted_coalesce]);
    assert(!memcmp(packet, coalesce_records[accepted_coalesce],
                   coalesce_expected_sizes[accepted_coalesce]));
    accepted_coalesce++;
  }
  return size;
}
ssize_t __wrap_tun_write_offload_iov(int fd, const struct iovec *iov,
                                     size_t iov_count, size_t total_size,
                                     const tun_offload_t *metadata) {
  uint8_t combined[4096];
  size_t total = 0;
  for (size_t i = 0; i < iov_count; i++) {
    assert(total + iov[i].iov_len <= sizeof(combined));
    memcpy(combined + total, iov[i].iov_base, iov[i].iov_len);
    total += iov[i].iov_len;
  }
  assert(total == total_size);
  return __wrap_tun_write_offload(fd, combined, total, metadata);
}
static void receive_coalescing(void) {
  tun_rx_batch_t queue;
  tun_rx_limits_t limits = {64, 64 * 1400, 1000};
  assert(tun_rx_batch_init(&queue, &limits));
  tunnel_receiver_t rx = {
      .queue = &queue, .fd = 7, .mtu = 1400, .vnet = true, .coalesce = true};
  checking_coalesce = true;
  for (unsigned i = 0; i < 4; i++)
    fixture_packet(coalesce_records[i], 4, 101, 5000 + i * 101, 100 + i, 0x10,
                   false);
  begin_receive_batch(&rx);
  /* use direct owned intake for deterministic flush-deadline tests */
  for (unsigned i = 0; i < 4; i++) {
    tun_packet_view_t packet = {.data = coalesce_records[i],
                                .size = 141,
                                .version = 4,
                                .header_size = 20};
    assert(tun_rx_batch_push(&queue, &packet, monotonic_ms()));
  }
  blocked = true;
  unsigned before = calls;
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(calls == before + 1 && queue.count == 4 && !accepted_coalesce);
  assert(flush_packets(&rx, monotonic_ms()) && calls == before + 1);
  /* EAGAIN and EINTR leave all original records owned in FIFO order */
  blocked = false;
  interrupts = 2;
  begin_receive_batch(&rx);
  assert(flush_packets(&rx, monotonic_ms()));
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(!queue.count && accepted_coalesce == 4 && rx.aggregates == 1);
  assert(rx.written_packets == 4 && rx.coalesced_packets == 4);
  accepted_coalesce = 0;
  begin_receive_batch(&rx);
  for (unsigned i = 0; i < 4; i++) {
    uint8_t borrowed[160];
    memcpy(borrowed, coalesce_records[i], 141);
    qlinq_event_t event = {.record = {.data = borrowed, .size = 141}};
    assert(receive_packet(&rx, &event));
    memset(borrowed, 0xee, sizeof(borrowed));
  }
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(accepted_coalesce == 4 && !queue.count);
  /* a new service batch cannot merge with the blocked previous batch */
  accepted_coalesce = 0;
  blocked = true;
  begin_receive_batch(&rx);
  for (unsigned i = 0; i < 2; i++) {
    qlinq_event_t e = {.record = {.data = coalesce_records[i], .size = 141}};
    assert(receive_packet(&rx, &e));
  }
  assert(end_receive_batch(&rx, monotonic_ms()));
  begin_receive_batch(&rx);
  for (unsigned i = 2; i < 4; i++) {
    qlinq_event_t e = {.record = {.data = coalesce_records[i], .size = 141}};
    assert(receive_packet(&rx, &e));
  }
  assert(end_receive_batch(&rx, monotonic_ms()));
  blocked = false;
  unsigned ag = rx.aggregates;
  begin_receive_batch(&rx);
  assert(flush_packets(&rx, monotonic_ms()));
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(accepted_coalesce == 4 && rx.aggregates == ag + 2);
  /* a new batch with smaller segments coalesces via open_head while an older
   * larger batch remains blocked on EAGAIN */
  accepted_coalesce = 0;
  coalesce_expected_sizes[2] = 100;
  coalesce_expected_sizes[3] = 100;
  fixture_packet(coalesce_records[2], 4, 60, 5202, 102, 0x10, false);
  fixture_packet(coalesce_records[3], 4, 60, 5262, 103, 0x10, false);
  blocked = true;
  begin_receive_batch(&rx);
  for (unsigned i = 0; i < 2; i++) {
    qlinq_event_t e = {.record = {.data = coalesce_records[i], .size = 141}};
    assert(receive_packet(&rx, &e));
  }
  assert(end_receive_batch(&rx, monotonic_ms()));
  begin_receive_batch(&rx);
  for (unsigned i = 2; i < 4; i++) {
    qlinq_event_t e = {.record = {.data = coalesce_records[i], .size = 100}};
    assert(receive_packet(&rx, &e));
  }
  assert(end_receive_batch(&rx, monotonic_ms()));
  blocked = false;
  ag = rx.aggregates;
  begin_receive_batch(&rx);
  assert(flush_packets(&rx, monotonic_ms()));
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(accepted_coalesce == 4 && rx.aggregates == ag + 2 && !queue.count);
  coalesce_expected_sizes[2] = 141;
  coalesce_expected_sizes[3] = 141;
  for (unsigned i = 2; i < 4; i++)
    fixture_packet(coalesce_records[i], 4, 101, 5000 + i * 101, 100 + i, 0x10,
                   false);
  /* an incompatible arrival flushes the prior prefix during its callback */
  accepted_coalesce = 0;
  coalesce_records[1][20 + 14]++;
  fixture_checksum(coalesce_records[1], 141);
  begin_receive_batch(&rx);
  for (unsigned i = 0; i < 2; i++) {
    qlinq_event_t e = {.record = {.data = coalesce_records[i], .size = 141}};
    assert(receive_packet(&rx, &e));
  }
  assert(accepted_coalesce >= 1);
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(accepted_coalesce == 2 && !queue.count);
  fixture_packet(coalesce_records[1], 4, 101, 5101, 101, 0x10, false);
  /* short writes latch failure without accepting or consuming any prefix */
  accepted_coalesce = 0;
  begin_receive_batch(&rx);
  for (unsigned i = 0; i < 2; i++) {
    tun_packet_view_t p = {.data = coalesce_records[i],
                           .size = 141,
                           .version = 4,
                           .header_size = 20};
    assert(tun_rx_batch_push(&queue, &p, monotonic_ms()));
  }
  short_write = true;
  assert(!end_receive_batch(&rx, monotonic_ms()));
  short_write = false;
  assert(queue.count == 2 && !accepted_coalesce && rx.failed);
  tun_rx_batch_cancel(&queue);
  rx.failed = false;
  /* expiry removes stale data before materialization; cancellation is final */
  begin_receive_batch(&rx);
  tun_packet_view_t p = {.data = coalesce_records[0],
                         .size = 141,
                         .version = 4,
                         .header_size = 20};
  assert(tun_rx_batch_push(&queue, &p, monotonic_ms() - 1000));
  before = calls;
  assert(end_receive_batch(&rx, monotonic_ms()));
  assert(!queue.count && calls == before);
  begin_receive_batch(&rx);
  assert(tun_rx_batch_push(&queue, &p, monotonic_ms()));
  tun_rx_batch_cancel(&queue);
  rx.stopped = true;
  qlinq_event_t e = {.record = {.data = coalesce_records[0], .size = 141}};
  assert(receive_packet(&rx, &e));
  assert(!queue.count);
  rx.stopped = false;
  accepted_coalesce = 0;
  fixture_packet(coalesce_records[0], 4, 101, 5000, 100, 0x19, false);
  begin_receive_batch(&rx);
  qlinq_event_t final = {.record = {.data = coalesce_records[0], .size = 141}};
  unsigned aggregates = rx.aggregates;
  assert(receive_packet(&rx, &final));
  assert(!queue.count && accepted_coalesce == 1 && rx.aggregates == aggregates);
  assert(end_receive_batch(&rx, monotonic_ms()));

  /* A voice datagram flushes the pending TCP prefix in this service turn. */
  accepted_coalesce = 0;
  fixture_packet(coalesce_records[0], 4, 101, 5000, 100, 0x10, false);
  uint8_t udp[64] = {0x45, 46U << 2, 0, 64, [8] = 64, [9] = 17, [25] = 44};
  memcpy(coalesce_records[1], udp, sizeof(udp));
  coalesce_expected_sizes[1] = sizeof(udp);
  begin_receive_batch(&rx);
  assert(receive_packet(&rx, &e));
  assert(queue.count == 1 && accepted_coalesce == 0);
  qlinq_event_t voice = {.record = {.data = udp, .size = sizeof(udp)}};
  assert(receive_packet(&rx, &voice));
  assert(!queue.count && accepted_coalesce == 2 && rx.aggregates == aggregates);
  assert(end_receive_batch(&rx, monotonic_ms()));
  checking_coalesce = false;
}

static unsigned input_reads;
static bool bad_input, plain_input, csum_valid_input;
ssize_t __wrap_tun_read_vnet(int fd, void *data, size_t capacity,
                             tun_offload_t *metadata) {
  (void)fd;
  assert(capacity >= 104);
  uint8_t *p = data;
  memset(p, 0, 104);
  p[0] = 0x45;
  p[3] = 104;
  p[9] = 6;
  p[20 + 12] = 0x50;
  p[20 + 13] = 0x10;
  p[20 + 17] = 90; /* TCP pseudo-header seed: protocol + upper-layer length */
  for (unsigned i = 0; i < 64; i++)
    p[40 + i] = i;
  if (plain_input || csum_valid_input) {
    *metadata = (tun_offload_t){.flags = csum_valid_input ? TUN_CSUM_VALID : 0};
    input_reads++;
    return 104;
  }
  *metadata = (tun_offload_t){.flags = bad_input ? 4 : TUN_CSUM_PARTIAL,
                              .gso_type = TUN_GSO_TCP4,
                              .header_length = 40,
                              .gso_size = 16,
                              .checksum_start = 20,
                              .checksum_offset = 16};
  input_reads++;
  return 104;
}

static void transmit_lifetimes(void) {
  tunnel_transmitter_t tx = {.vnet = true, .offload = true};
  uint8_t frame[TUN_TX_FRAME_CAPACITY + 1], saved[56];
  packet_t packet;
  tun_packet_output_t output;
  tun_packet_config_t config = {.mtu = 1400,
                                .max_packet_size = PACKET_CAPACITY};
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 100) == 56);
  assert(input_reads == 1 && output.packet.data == packet.bytes);
  assert(tun_segment_remaining(&tx.plan) == 3 && packet.queued_us == 100);
  memcpy(saved, packet.bytes, sizeof(saved));
  /* blocked publication keeps its own bounded record while pending */
  expire_transmit(&tx, 109, 10);
  assert(tun_segment_remaining(&tx.plan) == 3);
  assert(!memcmp(saved, output.packet.data, sizeof(saved)) && input_reads == 1);
  expire_transmit(&tx, 110, 10);
  assert(!tx.plan.pending && tx.dropped == 3);
  assert(!memcmp(saved, output.packet.data, sizeof(saved)));
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 111) == 56);
  assert(input_reads == 2 && packet.queued_us == 111);
  tx.dropped += tun_segment_cancel(&tx.plan);
  assert(tx.dropped ==
         6); /* disconnect discards the whole unmaterialized tail */
  bad_input = true;
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 112) == -1);
  assert(errno == EBADMSG && !tx.plan.pending && tx.dropped == 7);
  bad_input = false;
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 113) == 56);
  assert(input_reads == 4); /* invalid metadata does not poison the next read */
  assert(tun_segment_cancel(&tx.plan) == 3);
  plain_input = true;
  tx = (tunnel_transmitter_t){.vnet = true};
  memset(frame, 0xa5, sizeof(frame));
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 114) == 104);
  assert(input_reads == 5 && !tx.plan.pending && tx.frames == 1);
  assert(packet.queued_us == 114 && packet.bytes[0] == 0x45 &&
         frame[0] == 0xa5);
  tun_packet_input_t ordinary = {
      .data = packet.bytes, .size = 104, .origin = TUN_PACKET_FROM_DEVICE};
  assert(tun_packet_process(&config, &ordinary, &output, 1).status ==
         TUN_PACKET_OK);
  assert(output.packet.data == packet.bytes);
  plain_input = false;
  csum_valid_input = true;
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 115) == 104);
  assert(tx.dropped == 0 && tx.frames == 2);
  csum_valid_input = false;
  assert(read_transmit(&tx, 7, frame, &packet, &output, &config, 116) == -1);
  assert(errno == EBADMSG && tx.dropped == 1 && !tx.plan.pending);
}

/* verify QUIC control traffic progresses while TUN stays unwritable */
static void pressure_transport(bool coalesce) {
  tun_rx_batch_t queue;
  tun_rx_limits_t limits = {.packets = 4, .bytes = 256, .max_age_ms = 20};
  assert(tun_rx_batch_init(&queue, &limits));
  tunnel_receiver_t receiver = {.queue = &queue,
                                .fd = 7,
                                .mtu = 1400,
                                .vnet = coalesce,
                                .coalesce = coalesce};
  qlinq_context_config_t cc = {.record_callback = receive_packet,
                               .record_user_data = &receiver};
  qlinq_context_t *context = qlinq_context_create(&cc);
  assert(context);
  qlinq_endpoint_config_t config = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = 19959,
      .security = {.shared_secret = "rx-pressure",
                   .shared_secret_size = 11,
                   .certificate_file = "t/assets/server.crt",
                   .private_key_file = "t/assets/server.key",
                   .allow_insecure_peer = true}};
  qlinq_endpoint_t *server = qlinq_listen(context, &config);
  config.security.certificate_file = config.security.private_key_file = NULL;
  config.remote_addresses[0] = "127.0.0.1";
  config.remote_address_count = 1;
  qlinq_endpoint_t *client = qlinq_connect(context, &config);
  assert(server && client);
  qlinq_stream_config_t sc = {.content_type = QLINQ_CONTENT_DATA,
                              .delivery = QLINQ_DELIVERY_RELIABLE,
                              .name = "rx-pressure"};
  qlinq_stream_t *publisher = qlinq_publish(server, &sc);
  receiver.subscriber = qlinq_subscribe(client, &sc);
  assert(publisher && receiver.subscriber);
  bool joined = false, closing = false, closed = false;
  uint8_t bytes[64] = {0x45, 0, 0, 64};
  qlinq_record_t record = {.data = bytes, .size = sizeof(bytes), .priority = 1};
  blocked = true;
  unsigned before_writes = writes;
  for (unsigned turn = 0; turn < 1000 && !closed; turn++) {
    begin_receive_batch(&receiver);
    unsigned before_calls = calls;
    assert(qlinq_service(context, 1) == QLINQ_STATUS_OK);
    qlinq_event_t event;
    while (qlinq_next_event(context, &event)) {
      if (event.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
        joined = true;
      if (event.type == QLINQ_EVENT_PEER_DISCONNECTED)
        closed = true;
      qlinq_event_release(&event);
    }
    assert(end_receive_batch(&receiver, monotonic_ms()));
    assert(calls <= before_calls + 1);
    assert(queue.count <= limits.packets && queue.bytes <= limits.bytes);
    if (joined && !closing) {
      for (unsigned n = 0; n < 16; n++) {
        record.sequence++;
        qlinq_send_result_t sent = qlinq_stream_send(publisher, &record);
        assert(sent != QLINQ_SEND_INVALID && sent != QLINQ_SEND_FAILED);
      }
    }
    if (receiver.received >= 100 && !closing) {
      assert(queue.dropped > 0);
      assert(qlinq_endpoint_shutdown(server, "pressure control probe") ==
             QLINQ_STATUS_OK);
      closing = true;
    }
  }
  assert(closed && closing && receiver.received >= 100);
  assert(writes == before_writes);
  receiver.stopped = true;
  tun_rx_batch_cancel(&queue);
  assert(!queue.count && !queue.bytes);
  qlinq_context_destroy(context);
}

int main(void) {
  classified_transmit_backpressure();
  detected_packet_deadline();
  tun_rx_batch_t queue;
  tun_rx_limits_t limits = {.packets = TUN_RX_BATCH_CAPACITY,
                            .bytes = TUN_RX_BATCH_CAPACITY * 1400,
                            .max_age_ms = 1000};
  assert(tun_rx_batch_init(&queue, &limits));
  tunnel_receiver_t receiver = {.queue = &queue, .fd = 7, .mtu = 1400};
  uint8_t packet[64] = {0x45, 0, 0, 64};
  qlinq_event_t event = {.record = {.data = packet, .size = sizeof(packet)}};
  begin_receive_batch(&receiver);
  for (uint32_t i = 0; i < 2048; i++) {
    memcpy(packet + 20, &i, sizeof(i));
    assert(receive_packet(&receiver, &event));
  }
  assert(writes == 2048 && queue.count == 0 && queue.dropped == 0);
  assert(last_data == packet); /* no copy on the immediate path */
  assert(end_receive_batch(&receiver, monotonic_ms()));
  begin_receive_batch(&receiver);
  blocked = true;
  for (uint32_t i = 2048; i < 2050; i++) {
    memcpy(packet + 20, &i, sizeof(i));
    assert(receive_packet(&receiver, &event));
  }
  assert(queue.count == 2 && queue.dropped == 0);
  unsigned blocked_calls = calls;
  assert(end_receive_batch(&receiver, monotonic_ms()));
  assert(calls == blocked_calls); /* EAGAIN is not retried within the turn */
  blocked = false;
  begin_receive_batch(&receiver);
  assert(flush_packets(&receiver, monotonic_ms()));
  assert(writes == 2050 && queue.count == 0);
  event.record.size = 1;
  assert(receive_packet(&receiver, &event));
  assert(queue.dropped == 1);
  uint8_t oversized[1401] = {0x45, 0, 5, 121};
  event.record.data = oversized;
  event.record.size = sizeof(oversized);
  assert(receive_packet(&receiver, &event));
  assert(queue.dropped == 2 && writes == 2050);
  /* IPv6 follows the same borrowed fast path and MTU policy */
  memset(packet, 0, sizeof(packet));
  packet[0] = 0x60;
  packet[5] = sizeof(packet) - 40;
  uint32_t sequence = 2050;
  memcpy(packet + 20, &sequence, sizeof(sequence));
  event.record.data = packet;
  event.record.size = sizeof(packet);
  assert(receive_packet(&receiver, &event));
  assert(writes == 2051 && queue.count == 0 && queue.dropped == 2);
  assert(end_receive_batch(&receiver, monotonic_ms()));
  begin_receive_batch(&receiver);
  fail_write = true;
  assert(!receive_packet(&receiver, &event));
  fail_write = false;
  assert(!end_receive_batch(&receiver, monotonic_ms()));
  receiver.failed = false;
  begin_receive_batch(&receiver);
  short_write = true;
  assert(!receive_packet(&receiver, &event));
  short_write = false;
  assert(!end_receive_batch(&receiver, monotonic_ms()));
  receiver.failed = false;

  /* a permanent EINTR storm yields to timers and control after one budget */
  begin_receive_batch(&receiver);
  interrupts = RECEIVE_WRITE_BUDGET + 1;
  unsigned before_calls = calls;
  memcpy(packet + 20, &expected, sizeof(expected));
  assert(receive_packet(&receiver, &event));
  assert(calls - before_calls == RECEIVE_WRITE_BUDGET && queue.count == 1);
  assert(receiver.write_budget == 0);
  assert(end_receive_batch(&receiver, monotonic_ms()));
  begin_receive_batch(&receiver);
  assert(flush_packets(&receiver, monotonic_ms()));
  assert(queue.count == 0 && interrupts == 0);
  assert(end_receive_batch(&receiver, monotonic_ms()));

  blocked = true;
  begin_receive_batch(&receiver);
  unsigned prefix = expected;
  uint64_t drops = queue.dropped;
  before_calls = calls;
  for (uint32_t i = 0; i < TUN_RX_BATCH_CAPACITY + 6; i++) {
    uint32_t n = prefix + i;
    memcpy(packet + 20, &n, sizeof(n));
    assert(receive_packet(&receiver, &event));
  }
  assert(calls == before_calls + 1);
  assert(queue.count == TUN_RX_BATCH_CAPACITY && queue.bytes == 64 * 64);
  assert(queue.dropped == drops + 6);
  assert(end_receive_batch(&receiver, monotonic_ms()));
  uint64_t queued = queue.slots[queue.head].queued_ms;
  assert(receive_poll_timeout(&receiver, 50, queued + 997) == 3);
  assert(receive_poll_timeout(&receiver, 50, queued + 1000) == 0);
  blocked = false;
  begin_receive_batch(&receiver);
  assert(flush_packets(
      &receiver,
      monotonic_ms())); /* deep copies preserve the accepted prefix */
  assert(queue.count == 0 && queue.bytes == 0);
  assert(end_receive_batch(&receiver, monotonic_ms()));

  blocked = true;
  begin_receive_batch(&receiver);
  assert(receive_packet(&receiver, &event));
  drops = queue.dropped;
  tun_rx_batch_cancel(&queue); /* disconnect discards all retained data */
  assert(queue.dropped == drops + 1 && !queue.count);
  receiver.stopped = true;
  assert(receive_packet(&receiver, &event));
  assert(queue.count == 0); /* shutdown/drain callbacks cannot replay data */
  receiver.stopped = false;
  begin_receive_batch(&receiver);
  tun_packet_view_t owned = {
      .data = packet, .size = sizeof(packet), .version = 6, .header_size = 40};
  assert(tun_rx_batch_push(&queue, &owned, monotonic_ms()));
  blocked = false;
  fail_write = true;
  assert(!end_receive_batch(&receiver, monotonic_ms()));
  assert(queue.count == 1 &&
         receiver.failed); /* no false acceptance on error */
  before_calls = calls;
  assert(!receive_packet(&receiver, &event));
  assert(calls == before_calls);
  receiver.stopped = true;
  tun_rx_batch_cancel(&queue);
  fail_write = false;
  transmit_lifetimes();
  receive_coalescing();
  pressure_transport(false);
  pressure_transport(true);
  puts("===TUN DIRECT RECEIVE OK===");
  return 0;
}
