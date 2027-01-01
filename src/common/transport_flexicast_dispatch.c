#include "transport_flexicast.h"

#include "portable_sockets.h"
#include "transport_group_cc.h"
#include "transport_internal.h"
#include "transport_publish.h"

#include "quicly/defaults.h"

#include <net/if.h>
#include <stdlib.h>
#include <string.h>

static inline bool
fc_tag_test(const uint64_t words[TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS],
            uint8_t tag) {
  return (words[tag / 64U] & (UINT64_C(1) << (tag % 64U))) != 0;
}

static inline void
fc_tag_set(uint64_t words[TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS], uint8_t tag) {
  words[tag / 64U] |= UINT64_C(1) << (tag % 64U);
}

static inline void
fc_tag_clear(uint64_t words[TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS], uint8_t tag) {
  words[tag / 64U] &= ~(UINT64_C(1) << (tag % 64U));
}

static bool alloc_flow_queue_tag(transport_flexicast_flow_t *flow,
                                 uint8_t *out_tag) {
  if (!flow || !out_tag)
    return false;
  for (size_t w = 0; w < TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS; w++) {
    uint64_t free_bits = ~flow->active_queue_tags[w];
    if (free_bits == 0)
      continue;
    size_t idx = w * 64U + (size_t)__builtin_ctzll(free_bits);
    if (idx >= TRANSPORT_FLEXICAST_QUEUE_CAPACITY)
      break;
    uint8_t tag = (uint8_t)idx;
    fc_tag_set(flow->active_queue_tags, tag);
    *out_tag = tag;
    return true;
  }
  return false;
}

/* Each live payload keeps a unique tag even if an earlier ring entry is
 * removed. Resolving a later payload leaves all older deliveries independent.
 */
static bool
member_payload_pending(const transport_flexicast_member_t *member,
                       const transport_flexicast_queued_payload_t *queued) {
  return fc_tag_test(member->pending_queue_tags, queued->queue_tag);
}

static transport_flexicast_queued_payload_t *
queue_front(transport_flexicast_queue_t *queue) {
  if (!queue || queue->count == 0 || !queue->entries)
    return NULL;
  return &queue->entries[queue->head % queue->capacity];
}

bool tf_reserve_queue_slots(transport_flexicast_flow_t *flow, size_t count,
                            size_t slot_bytes) {
  if (!flow || slot_bytes == 0)
    return false;
  transport_flexicast_queue_t *queue = &flow->data_queue;
  if (queue->capacity == 0 || queue->count > queue->capacity ||
      count > queue->capacity - queue->count)
    return false;
  if (!queue->entries) {
    if (queue->capacity > SIZE_MAX / sizeof(*queue->entries))
      return false;
    queue->entries = calloc(queue->capacity, sizeof(*queue->entries));
    if (!queue->entries)
      return false;
  }
  for (size_t i = 0; i < count; i++) {
    size_t idx = (queue->head + queue->count + i) % queue->capacity;
    transport_flexicast_queued_payload_t *slot = &queue->entries[idx];
    if (slot->storage_capacity < slot_bytes) {
      uint8_t *grown = realloc(slot->storage, slot_bytes);
      if (!grown)
        return false;
      slot->storage = grown;
      slot->storage_capacity = slot_bytes;
    }
  }
  return true;
}

static bool
member_may_hold_current_key(const transport_flexicast_member_t *member) {
  return member->listening || (member->joined && member->key_sent);
}

/* Snapshot the original recipients by tag. An earlier entry can be removed
 * while this one is still waiting for a retry or a new key. */
static void snapshot_recipients(transport_t *t,
                                transport_flexicast_flow_t *flow,
                                transport_flexicast_queued_payload_t *queued) {
  queued->recipient_epoch = flow->cc_membership_epoch;
  for (size_t i = 0; i < flow->member_count; ++i) {
    transport_flexicast_member_t *member = &flow->members[i];
    if (member->listening && transport_publish_recipient_eligible(
                                 t, member->conn, &flow->track_id)) {
      fc_tag_set(member->pending_queue_tags, queued->queue_tag);
      queued->recipient_count++;
    } else {
      fc_tag_clear(member->pending_queue_tags, queued->queue_tag);
      if (member_may_hold_current_key(member))
        queued->replicated = true;
    }
  }
}

static bool queue_push_slot(transport_t *t, transport_flexicast_flow_t *flow,
                            ptls_iovec_t payload, size_t packet_capacity,
                            transport_deadline_meta_t deadline,
                            uint64_t min_transit_us) {
  if (!flow || !payload.base || payload.len > SIZE_MAX - packet_capacity)
    return false;
  size_t needed = payload.len + packet_capacity;
  transport_flexicast_queue_t *queue = &flow->data_queue;
  if (queue->count >= queue->capacity ||
      payload.len > SIZE_MAX - queue->bytes ||
      !tf_reserve_queue_slots(flow, 1, needed))
    return false;
  size_t tail = (queue->head + queue->count) % queue->capacity;
  transport_flexicast_queued_payload_t *slot = &queue->entries[tail];
  uint8_t *storage = slot->storage;
  size_t storage_capacity = slot->storage_capacity;
  uint8_t tag;
  if (!alloc_flow_queue_tag(flow, &tag))
    return false;
  memcpy(storage, payload.base, payload.len);
  *slot = (transport_flexicast_queued_payload_t){
      .storage = storage,
      .storage_capacity = storage_capacity,
      .data = storage,
      .size = payload.len,
      .packet = storage + payload.len,
      .packet_capacity = packet_capacity,
      .deadline = deadline,
      .min_transit_us = min_transit_us,
      .queue_tag = tag};
  snapshot_recipients(t, flow, slot);
  queue->count++;
  queue->bytes += payload.len;
  return true;
}

static void queue_pop(transport_flexicast_flow_t *flow) {
  if (!flow)
    return;
  transport_flexicast_queue_t *queue = &flow->data_queue;
  transport_flexicast_queued_payload_t *payload = queue_front(queue);
  if (!payload)
    return;
  fc_tag_clear(flow->active_queue_tags, payload->queue_tag);
  queue->bytes =
      payload->size <= queue->bytes ? queue->bytes - payload->size : 0;
  uint8_t *storage = payload->storage;
  size_t storage_capacity = payload->storage_capacity;
  memset(payload, 0, sizeof(*payload));
  payload->storage = storage;
  payload->storage_capacity = storage_capacity;
  queue->head = (queue->head + 1U) % queue->capacity;
  queue->count--;
}

static void queue_remove_at(transport_flexicast_flow_t *flow, size_t offset) {
  if (!flow)
    return;
  transport_flexicast_queue_t *queue = &flow->data_queue;
  if (offset >= queue->count || !queue->entries)
    return;
  if (offset == 0) {
    queue_pop(flow);
    return;
  }
  size_t cap = queue->capacity;
  size_t head = queue->head;
  transport_flexicast_queued_payload_t *victim =
      &queue->entries[(head + offset) % cap];
  fc_tag_clear(flow->active_queue_tags, victim->queue_tag);
  queue->bytes = victim->size <= queue->bytes ? queue->bytes - victim->size : 0;
  uint8_t *saved_storage = victim->storage;
  size_t saved_cap = victim->storage_capacity;
  for (size_t i = offset; i + 1U < queue->count; i++) {
    queue->entries[(head + i) % cap] = queue->entries[(head + i + 1U) % cap];
  }
  transport_flexicast_queued_payload_t *tail =
      &queue->entries[(head + queue->count - 1U) % cap];
  memset(tail, 0, sizeof(*tail));
  tail->storage = saved_storage;
  tail->storage_capacity = saved_cap;
  queue->count--;
}

size_t tf_clear_flow_queue(transport_flexicast_flow_t *flow) {
  if (!flow)
    return 0;
  size_t cleared = flow->data_queue.count;
  while (flow->data_queue.count != 0)
    queue_pop(flow);
  flow->data_queue.head = 0;
  memset(flow->active_queue_tags, 0, sizeof(flow->active_queue_tags));
  for (size_t m = 0; m < flow->member_count; m++)
    memset(flow->members[m].pending_queue_tags, 0,
           sizeof(flow->members[m].pending_queue_tags));
  return cleared;
}

void tf_queue_dispose(transport_flexicast_queue_t *queue) {
  if (!queue)
    return;
  if (queue->entries) {
    for (size_t i = 0; i < queue->capacity; i++)
      free(queue->entries[i].storage);
    free(queue->entries);
  }
  memset(queue, 0, sizeof(*queue));
}

static struct sockaddr_storage multicast_source_address(const transport_t *t) {
  struct sockaddr_storage source = {0};
  source.ss_family = t->flexicast_group_addr.ss_family;
  if (source.ss_family == AF_INET) {
    ((struct sockaddr_in *)&source)->sin_addr = t->flexicast_interface_v4;
  } else if (source.ss_family == AF_INET6) {
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&source;
    v6->sin6_addr = t->flexicast_interface_v6;
    if (IN6_IS_ADDR_LINKLOCAL(&v6->sin6_addr))
      v6->sin6_scope_id = t->flexicast_interface_index;
  }
  return source;
}

static uint64_t member_delivery_rate(const transport_flexicast_member_t *member,
                                     size_t packet_size) {
  if (!member || !member->conn || !member->conn->quic)
    return 0;
  quicly_stats_t stats;
  if (quicly_get_stats(member->conn->quic, &stats) != 0)
    return 0;
  uint64_t rate = stats.delivery_rate.smoothed != 0
                      ? stats.delivery_rate.smoothed
                      : stats.delivery_rate.latest;
  if (rate == 0) {
    uint64_t rtt = stats.rtt.smoothed != 0 ? stats.rtt.smoothed : 100;
    uint64_t cwnd = stats.cc.cwnd >= packet_size ? stats.cc.cwnd : packet_size;
    rate = cwnd > UINT64_MAX / 1000U ? UINT64_MAX : cwnd * 1000U / rtt;
  }
  return rate;
}

static bool active_sender(const transport_flexicast_flow_t *flow, int64_t now,
                          int64_t window) {
  return flow->data_queue.count != 0 ||
         (flow->last_payload_sent_ms != 0 &&
          now - flow->last_payload_sent_ms <= window);
}

static int compare_rates(const void *lhs, const void *rhs) {
  uint64_t a = *(const uint64_t *)lhs, b = *(const uint64_t *)rhs;
  return (a > b) - (a < b);
}

/* rates and activity can change during a pacing tick; only reuse snapshot
 * for active senders since an idle sender's hypothetical share is private */
static size_t update_controller_hints(transport_t *t,
                                      transport_flexicast_flow_t *flow,
                                      int64_t now) {
  uint64_t aggregate = t->flexicast_cc_aggregate_rate_limit;
  transport_flexicast_registry_t *registry = &t->flexicast;
  int64_t active_window =
      2 * (int64_t)(t->flexicast_cc_feedback_timeout_ms != 0
                        ? t->flexicast_cc_feedback_timeout_ms
                        : 1000U);
  bool active = active_sender(flow, now, active_window);
  size_t count = registry->cohort_count;
  if (!active || count == 0 || registry->cohort_at_ms != now) {
    uint64_t rates[TRANSPORT_FLEXICAST_MAX_FLOWS];
    count = 0;
    for (size_t i = 0; i < registry->capacity; i++) {
      const transport_flexicast_flow_t *candidate = &registry->flows[i];
      if (!candidate->active || !candidate->source || !candidate->cc ||
          candidate->listening_count == 0 ||
          (candidate != flow && !active_sender(candidate, now, active_window)))
        continue;
      rates[count++] = candidate->cc->output.rate_bytes_per_second;
    }
    if (count == 0)
      return 1;
    qsort(rates, count, sizeof(*rates), compare_rates);
    registry->cohort_median_rate = rates[count / 2];
    registry->cohort_count = active ? count : 0;
    registry->cohort_at_ms = now;
  }
  transport_group_cc_hints_t hints = {
      .active_senders = (uint32_t)count,
      .aggregate_rate_limit_bytes_per_second =
          aggregate / count + (aggregate % count != 0),
      .median_sender_rate_bytes_per_second = registry->cohort_median_rate};
  uint64_t previous = flow->cc->output.rate_bytes_per_second;
  transport_group_cc_mcbbr_set_hints(flow->cc, &hints, now);
  if (flow->cc->output.rate_bytes_per_second != previous)
    registry->cohort_count = 0;
  return count;
}

static const quicly_flexicast_pacer_t *
aggregate_pacer_const(const transport_t *t) {
  return t->flexicast_cc_aggregate_rate_limit != 0
             ? &t->flexicast.aggregate_pacer
             : NULL;
}

static uint64_t mcbbr_pacing_burst(const transport_t *t, uint64_t rate,
                                   uint64_t suggested) {
  uint64_t minimum = t->limits.max_udp_payload_bytes * 2U;
  uint64_t burst = suggested < minimum ? minimum : suggested;
  uint64_t traditional_maximum = t->limits.max_udp_payload_bytes * 10U;
  if (burst > traditional_maximum)
    burst = traditional_maximum;
  uint64_t millisecond = rate / 1000U + (rate % 1000U != 0);
  if (burst < millisecond)
    burst = millisecond;
  uint64_t maximum = t->limits.max_egress_bytes_per_socket;
  if (maximum < t->limits.max_udp_payload_bytes)
    maximum = t->limits.max_udp_payload_bytes;
  return burst > maximum ? maximum : burst;
}

static void update_aggregate_pacer(transport_t *t, int64_t now) {
  uint64_t rate = t->flexicast_cc_aggregate_rate_limit;
  uint64_t burst = quicly_flexicast_pacer_calc_burst(
      rate, 0, t->limits.max_udp_payload_bytes,
      t->limits.max_egress_bytes_per_socket);
  quicly_flexicast_pacer_update(&t->flexicast.aggregate_pacer, rate, 1, burst,
                                now);
}

static void refresh_pacer_at(transport_t *t, transport_flexicast_flow_t *flow,
                             int64_t now) {
  size_t active = update_controller_hints(t, flow, now);
  uint64_t aggregate = t->flexicast_cc_aggregate_rate_limit;
  quicly_flexicast_cc_output_t cc_output;
  quicly_flexicast_cc_get_flow_output(flow->crypto, &cc_output);
  if (flow->listening_count == 0)
    return;
  uint64_t rate = cc_output.rate_bytes_per_second;
  if (rate == 0) {
    uint64_t slowest = UINT64_MAX;
    for (size_t i = 0; i < flow->member_count; i++) {
      transport_flexicast_member_t *member = &flow->members[i];
      if (!member->conn || !member->listening)
        continue;
      uint64_t member_rate =
          member_delivery_rate(member, t->limits.max_udp_payload_bytes);
      if (member_rate != 0 && member_rate < slowest)
        slowest = member_rate;
    }
    if (slowest == UINT64_MAX)
      slowest = 64U * 1024U;
    rate = slowest / 5U * 4U;
  }
  uint64_t numerator = rate;
  uint32_t divisor = 1;
  if (aggregate != 0 && rate > aggregate / active) {
    numerator = aggregate;
    divisor = (uint32_t)active;
    rate = numerator / divisor + (numerator % divisor != 0);
  }
  uint64_t burst = mcbbr_pacing_burst(
      t, rate, transport_group_cc_mcbbr_burst_bytes(flow->cc));
  quicly_flexicast_pacer_update(&flow->pacer, numerator, divisor, burst, now);
  if (aggregate != 0)
    update_aggregate_pacer(t, now);
}

static uint64_t pacing_available(const transport_t *t,
                                 const transport_flexicast_flow_t *flow) {
  return quicly_flexicast_pacer_available(&flow->pacer,
                                          aggregate_pacer_const(t));
}

static int64_t pacing_ready_at(const transport_t *t,
                               const transport_flexicast_flow_t *flow,
                               size_t cost, int64_t now) {
  if (flow->pacer.rate_divisor == 0)
    return now;
  int64_t ready = quicly_flexicast_pacer_ready_at(
      &flow->pacer, aggregate_pacer_const(t), cost, now);
  return ready < flow->dispatch_retry_at_ms ? flow->dispatch_retry_at_ms
                                            : ready;
}

/* empty queue is app-limited only after leaving send credit unused;
 * remember when another full-size datagram could have been sent */
static void record_mcbbr_idle(const transport_t *t,
                              transport_flexicast_flow_t *flow, int64_t now) {
  flow->cc_idle_ready_at_ms =
      pacing_ready_at(t, flow, t->limits.max_udp_payload_bytes, now);
}

/* keep an elapsed credit opportunity, including unlimited shared credit (0) */
static int64_t revised_credit_deadline(int64_t previous, int64_t ready,
                                       int64_t now) {
  return previous <= now && ready <= now ? previous : ready;
}

void tf_refresh_aggregate_pacer(transport_t *t, int64_t now) {
  transport_flexicast_registry_t *registry = &t->flexicast;
  uint64_t rate = t->flexicast_cc_aggregate_rate_limit;
  if (rate == 0) {
    memset(&registry->aggregate_pacer, 0, sizeof(registry->aggregate_pacer));
    registry->shared_credit_ready_at_ms = 0;
    return;
  }
  update_aggregate_pacer(t, now);
  int64_t ready = quicly_flexicast_pacer_ready_at(
      &registry->aggregate_pacer, NULL, t->limits.max_udp_payload_bytes, now);
  registry->shared_credit_ready_at_ms =
      revised_credit_deadline(registry->shared_credit_ready_at_ms, ready, now);
}

/* policy changes alter the credit opportunity recorded for an empty queue;
 * keep historical idle intervals intact when the effective pacing is unchanged
 */
void tf_refresh_pacer(transport_t *t, transport_flexicast_flow_t *flow,
                      int64_t now, bool aggregate_changed) {
  quicly_flexicast_pacer_t previous = flow->pacer;
  refresh_pacer_at(t, flow, now);
  bool rate_changed = previous.rate_numerator != flow->pacer.rate_numerator ||
                      previous.rate_divisor != flow->pacer.rate_divisor ||
                      previous.burst_bytes != flow->pacer.burst_bytes;
  if ((rate_changed || aggregate_changed) && flow->cc_idle_ready_at_ms != 0) {
    int64_t ready =
        pacing_ready_at(t, flow, t->limits.max_udp_payload_bytes, now);
    flow->cc_idle_ready_at_ms =
        revised_credit_deadline(flow->cc_idle_ready_at_ms, ready, now);
  }
}

static size_t pacing_cost(const transport_flexicast_flow_t *flow,
                          size_t payload_size) {
  return quicly_flexicast_datagram_size(flow->crypto, payload_size);
}

typedef enum {
  FLEXICAST_DISPATCH_OK,
  FLEXICAST_DISPATCH_BLOCKED,
  FLEXICAST_DISPATCH_WAIT_CREDIT,
  FLEXICAST_DISPATCH_FAILED,
} flexicast_dispatch_result_t;

static uint8_t flow_ecn_mark(const transport_t *t,
                             const transport_conn_t *conn) {
  uint8_t mode = t->quic_ctx.egress[0].ecn;
  if (mode == QUICLY_ECN_MODE_OFF)
    return 0;
  if (conn) {
    quicly_stats_t qstats;
    if (!conn->quic || quicly_get_stats(conn->quic, &qstats) != 0 ||
        qstats.num_paths.ecn_validated == 0 || qstats.num_paths.ecn_failed != 0)
      return 0;
  }
  return mode == QUICLY_ECN_MODE_L4S ? 1U : 2U;
}

static transport_rate_bucket_t *flexicast_rate_bucket(transport_t *t,
                                                      size_t socket_index,
                                                      bool native_multicast,
                                                      uint32_t ifindex) {
  if (native_multicast && ifindex != 0) {
    for (size_t i = 0; i < t->socket_count; i++) {
      if (t->sockets[i].interface_index == ifindex)
        return t->sockets[i].egress.rate_bucket;
    }
    char ifname[IF_NAMESIZE];
    if (if_indextoname(ifindex, ifname) != NULL) {
      uint8_t uid = transport_resolve_uplink_id(t, ifname);
      if (uid < TRANSPORT_MAX_PATHS)
        return &t->uplink_rate_buckets[uid];
    }
    return NULL;
  }
  return t->sockets[socket_index].egress.rate_bucket;
}

static int submit_protected_packet(
    transport_t *t, size_t socket_index, const struct sockaddr *destination,
    const struct sockaddr *source, bool native_multicast, uint8_t ecn,
    const transport_flexicast_queued_payload_t *queued,
    int64_t *retry_delay_ms) {
  if (retry_delay_ms)
    *retry_delay_ms = 10;
  if (socket_index == SIZE_MAX || socket_index >= t->socket_count ||
      t->sockets[socket_index].egress_id < 0)
    return -1;
  transport_egress_t *egress = &t->sockets[socket_index].egress;
  if (egress->count != 0)
    return 0;
  struct iovec vec = {.iov_base = queued->packet,
                      .iov_len = queued->packet_size};
  transport_drive_path_t path =
      transport_local_path_info(&t->sockets[socket_index]);
  socklen_t destination_len = destination->sa_family == AF_INET
                                  ? sizeof(struct sockaddr_in)
                                  : sizeof(struct sockaddr_in6);
  uint32_t ifindex = native_multicast && t->flexicast_interface_index
                         ? t->flexicast_interface_index
                         : path.interface_index;
  transport_rate_bucket_t *rb =
      flexicast_rate_bucket(t, socket_index, native_multicast, ifindex);
  uint64_t now_ns = transport_now_ns(t);
  if (rb && !transport_rate_bucket_can_send(rb, now_ns, queued->packet_size)) {
    egress->rate_throttled_packets++;
    if (retry_delay_ms) {
      uint64_t wait_at =
          transport_rate_bucket_wait_ns(rb, now_ns, queued->packet_size);
      if (wait_at > now_ns) {
        uint64_t d = wait_at - now_ns;
        *retry_delay_ms = (int64_t)(d / 1000000U + (d % 1000000U != 0));
      } else {
        *retry_delay_ms = 1;
      }
    }
    return 0;
  }
  t->host_callback_active = true;
  ssize_t sent = t->drive_host.send(
      t->drive_host.context, &path,
      source ? source : (const struct sockaddr *)&path.local, destination,
      destination_len, ifindex, ecn, 0, &vec, 1);
  t->host_callback_active = false;
  if (sent > 0) {
    transport_rate_bucket_consume(rb, queued->packet_size);
    egress->packets_sent++;
    egress->bytes_sent += queued->packet_size;
    return 1;
  }
  if (sent == 0) {
    egress->would_block++;
    return 0;
  }
  egress->send_errors++;
  return -1;
}

static void
account_protected_packet(transport_t *t, transport_flexicast_flow_t *flow,
                         transport_flexicast_queued_payload_t *queued,
                         transport_flexicast_member_t *recipient,
                         uint32_t physical_fanout) {
  int64_t now = transport_now_ms(t);
  uint32_t flags = QUICLY_FLEXICAST_SAMPLE_VALID | queued->cc_sample_flags;
  if ((flags & QUICLY_FLEXICAST_SAMPLE_MIXED) != 0)
    flags &= ~QUICLY_FLEXICAST_SAMPLE_VALID;
  quicly_flexicast_send_context_t ctx = {
      .pacing_rate_bytes_per_second = flow->pacer.rate_bytes_per_second,
      .physical_fanout = physical_fanout != 0 ? physical_fanout : 1U,
      .flags = flags};
  (void)quicly_flexicast_mark_submitted(flow->crypto,
                                        recipient ? recipient->conn->id : 0,
                                        queued->packet_number, now, &ctx);
  transport_group_cc_mcbbr_on_packet_submitted(flow->cc, queued->packet_number,
                                               ctx.pacing_rate_bytes_per_second,
                                               ctx.physical_fanout, now);
  tf_record_delivery_submission(t, flow, recipient, !queued->counted);
  quicly_flexicast_pacer_consume(&flow->pacer, queued->packet_size);
  if (t->flexicast_cc_aggregate_rate_limit != 0) {
    transport_flexicast_registry_t *registry = &t->flexicast;
    quicly_flexicast_pacer_consume(&registry->aggregate_pacer,
                                   queued->packet_size);
    size_t size = t->limits.max_udp_payload_bytes;
    if (registry->aggregate_pacer.tokens < size) {
      /* other flows can use spare credit during an idle interval; only
       * postpone readiness when less than a full datagram remains */
      registry->shared_credit_ready_at_ms = quicly_flexicast_pacer_ready_at(
          &registry->aggregate_pacer, NULL, size,
          registry->aggregate_pacer.last_refill_at);
    }
  }
  if (!queued->counted) {
    t->stats.ep.group_packets_sent++;
    t->stats.flexicast_paced_packets++;
    queued->counted = true;
  }
  if (!recipient)
    t->stats.ep.group_native_packets_sent++;
  flow->last_payload_sent_ms = now;
}

static uint64_t flexicast_member_min_transit_us(
    const transport_t *t, const transport_flexicast_member_t *member,
    const struct sockaddr_storage *local_addrs, uint64_t fallback_us) {
  quicly_path_stats_t stats;
  size_t native;
  size_t socket = transport_path_select_peer_egress(
      member->conn->quic, local_addrs, t->socket_count, &stats, &native);
  if (socket == SIZE_MAX)
    return fallback_us;
  uint64_t owd_us;
  transport_conn_path_latency_us(t, member->conn, socket, native, &stats,
                                 &owd_us, NULL, NULL);
  return owd_us > UINT64_MAX - QLINQ_DEADLINE_DECODE_MARGIN_US
             ? UINT64_MAX
             : owd_us + QLINQ_DEADLINE_DECODE_MARGIN_US;
}

static void
abandon_member_datagram(transport_flexicast_flow_t *flow,
                        const transport_flexicast_member_t *member,
                        const transport_flexicast_queued_payload_t *queued) {
  int complete;
  (void)quicly_flexicast_abandon_datagram(flow->crypto, member->conn->id,
                                          queued->packet_number, &complete);
}

static void abandon_unsent_flexicast_members(
    transport_flexicast_flow_t *flow,
    const transport_flexicast_queued_payload_t *queued) {
  if (!flow || !queued || !queued->packet_ready)
    return;
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_flexicast_member_t *member = &flow->members[i];
    if (member->conn && member_payload_pending(member, queued))
      abandon_member_datagram(flow, member, queued);
  }
}

static void
recheck_queued_recipients(transport_t *t, transport_flexicast_flow_t *flow,
                          transport_flexicast_queued_payload_t *queued,
                          uint64_t now_ns, bool *out_any_remaining,
                          bool *out_any_runnable, int64_t now_ms) {
  if (queued->packet_ready && queued->packet_epoch != flow->key_epoch) {
    queued->packet_ready = false;
    queued->packet_size = 0;
    queued->cc_sample_flags |= QUICLY_FLEXICAST_SAMPLE_MIXED;
  }
  if (queued->recipient_epoch != flow->cc_membership_epoch) {
    queued->cc_sample_flags |= QUICLY_FLEXICAST_SAMPLE_MIXED;
    if (queued->packet_ready)
      queued->replicated = true;
    queued->recipient_epoch = flow->cc_membership_epoch;
  }
  queued->waiting_for_members = false;
  bool any_rem = false;
  bool any_run = false;
  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  if (queued->deadline.expires_at_ns) {
    for (size_t i = 0; i < t->socket_count; i++)
      local_addrs[i] = t->sockets[i].local_addr;
  }
  uint64_t rem_us = 0;
  bool check_exp = (queued->deadline.expires_at_ns != 0);
  if (check_exp) {
    rem_us = queued->deadline.expires_at_ns > now_ns
                 ? (queued->deadline.expires_at_ns - now_ns) / UINT64_C(1000)
                 : 0U;
  }
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_flexicast_member_t *member = &flow->members[i];
    if (!member_payload_pending(member, queued)) {
      /* A joiner may already hold the key before LISTEN arrives. */
      if (member_may_hold_current_key(member))
        queued->replicated = true;
      continue;
    }
    bool eligible =
        transport_publish_recipient_eligible(t, member->conn, &flow->track_id);
    bool expired =
        eligible && check_exp &&
        rem_us <= flexicast_member_min_transit_us(t, member, local_addrs,
                                                  queued->min_transit_us);
    if (!eligible || expired) {
      if (queued->packet_ready)
        abandon_member_datagram(flow, member, queued);
      if (expired)
        t->stats.ep.publish_expired_before_wire++;
      fc_tag_clear(member->pending_queue_tags, queued->queue_tag);
      queued->cc_sample_flags |= QUICLY_FLEXICAST_SAMPLE_MIXED;
      queued->replicated = true;
      continue;
    }
    /* quicly captures ACK obligations when it encrypts the datagram. */
    queued->waiting_for_members |= !member->listening;
    any_rem = true;
    if (now_ms >= member->dispatch_retry_at_ms)
      any_run = true;
  }
  if (out_any_remaining)
    *out_any_remaining = any_rem;
  if (out_any_runnable)
    *out_any_runnable = any_run && !queued->waiting_for_members;
}

static flexicast_dispatch_result_t
dispatch_payload(transport_t *t, transport_flexicast_flow_t *flow,
                 transport_flexicast_queued_payload_t *queued,
                 bool recipients_checked) {
  if (flow->listening_count == 0)
    return FLEXICAST_DISPATCH_BLOCKED;
  int64_t now = transport_now_ms(t);
  if (now < flow->dispatch_retry_at_ms)
    return FLEXICAST_DISPATCH_BLOCKED;
  uint64_t fc_now_ns = transport_now_ns(t);
  if (!recipients_checked) {
    bool any_remaining = false;
    bool any_runnable = false;
    recheck_queued_recipients(t, flow, queued, fc_now_ns, &any_remaining,
                              &any_runnable, now);
    if (!any_remaining)
      return queued->counted ? FLEXICAST_DISPATCH_OK
                             : FLEXICAST_DISPATCH_FAILED;
    if (!any_runnable)
      return FLEXICAST_DISPATCH_BLOCKED;
  }

  if (queued->packet_ready && fc_now_ns > queued->packet_stamped_ns) {
    abandon_unsent_flexicast_members(flow, queued);
    queued->packet_ready = false;
    queued->packet_size = 0;
  }
  if (!queued->packet_ready) {
    size_t size = pacing_cost(flow, queued->size);
    if (size == 0 || size > t->limits.max_udp_payload_bytes ||
        size > queued->packet_capacity)
      return FLEXICAST_DISPATCH_FAILED;
    if (size > pacing_available(t, flow))
      return FLEXICAST_DISPATCH_WAIT_CREDIT;
    if (queued->size >= QLINQ_WIRE_FEC_HEADER_BASE_SIZE) {
      (void)qlinq_wire_stamp_fec_deadline(
          queued->data, queued->size, queued->deadline.origin_time_ns,
          queued->deadline.expires_at_ns, queued->deadline.explicit_unlimited,
          fc_now_ns);
    }
    int result = quicly_flexicast_send_datagram(
        flow->crypto, ptls_iovec_init(queued->data, queued->size),
        queued->packet, size, &queued->packet_size, &queued->packet_number,
        now);
    if (result != QUICLY_FLEXICAST_OK) {
      if (result == QUICLY_FLEXICAST_ERROR_KEY_UPDATE_REQUIRED) {
        if (!tf_rotate_source_flow(t, flow))
          return FLEXICAST_DISPATCH_FAILED;
        return FLEXICAST_DISPATCH_BLOCKED;
      }
      if (result == QUICLY_FLEXICAST_ERROR_SEND_WINDOW ||
          result == QUICLY_FLEXICAST_ERROR_NO_MEMBERS) {
        flow->dispatch_retry_at_ms = now + 10;
        return FLEXICAST_DISPATCH_BLOCKED;
      }
      return FLEXICAST_DISPATCH_FAILED;
    }
    queued->packet_ready = true;
    queued->packet_epoch = flow->key_epoch;
    queued->packet_stamped_ns = fc_now_ns;
    for (size_t i = 0; i < flow->member_count; i++) {
      transport_flexicast_member_t *member = &flow->members[i];
      if (!member_payload_pending(member, queued))
        abandon_member_datagram(flow, member, queued);
    }
  }

  struct sockaddr_storage local_addrs[TRANSPORT_MAX_PATHS];
  for (size_t i = 0; i < t->socket_count; i++)
    local_addrs[i] = t->sockets[i].local_addr;
  if (!queued->replicated && flow->native_multicast &&
      t->flexicast_native_source && !t->flexicast_interface_down) {
    if (queued->deadline.expires_at_ns != 0) {
      uint64_t m_now_ns = transport_now_ns(t);
      uint64_t m_rem_us =
          queued->deadline.expires_at_ns > m_now_ns
              ? (queued->deadline.expires_at_ns - m_now_ns) / UINT64_C(1000)
              : 0U;
      if (m_rem_us <= queued->min_transit_us) {
        abandon_unsent_flexicast_members(flow, queued);
        t->stats.ep.publish_expired_before_wire++;
        return FLEXICAST_DISPATCH_FAILED;
      }
    }
    struct sockaddr *group = (struct sockaddr *)&t->flexicast_group_addr;
    struct sockaddr_storage source = multicast_source_address(t);
    size_t fd_index = transport_path_socket_for_source(
        local_addrs, t->socket_count, (struct sockaddr *)&source);
    int64_t retry_ms = 10;
    int result = submit_protected_packet(
        t, fd_index, group, (struct sockaddr *)&source, true,
        flow_ecn_mark(t, NULL), queued, &retry_ms);
    if (result > 0) {
      for (size_t i = 0; i < flow->member_count; i++) {
        if (flow->members[i].listening &&
            member_payload_pending(&flow->members[i], queued))
          fc_tag_clear(flow->members[i].pending_queue_tags, queued->queue_tag);
      }
      account_protected_packet(t, flow, queued, NULL, 1U);
      return FLEXICAST_DISPATCH_OK;
    }
    if (result == 0) {
      queued->cc_sample_flags |= QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED;
      flow->dispatch_retry_at_ms = now + retry_ms;
      return FLEXICAST_DISPATCH_BLOCKED;
    }
    t->stats.ep.group_fallbacks++;
  }
  queued->replicated = true;
  bool any_blocked = false;
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_flexicast_member_t *member = &flow->members[i];
    if (!member_payload_pending(member, queued))
      continue;
    if (now < member->dispatch_retry_at_ms) {
      any_blocked = true;
      continue;
    }
    if (queued->packet_size > pacing_available(t, flow))
      return FLEXICAST_DISPATCH_WAIT_CREDIT;
    quicly_path_stats_t stats;
    size_t native;
    size_t fd_index = transport_path_select_peer_egress(
        member->conn->quic, local_addrs, t->socket_count, &stats, &native);
    int64_t retry_ms = 10;
    int result = fd_index == SIZE_MAX
                     ? -1
                     : submit_protected_packet(t, fd_index, &stats.remote.sa,
                                               &stats.local.sa, false,
                                               flow_ecn_mark(t, member->conn),
                                               queued, &retry_ms);
    if (result == 0) {
      queued->cc_sample_flags |= QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED;
      member->dispatch_retry_at_ms = now + retry_ms;
      any_blocked = true;
      continue;
    }
    member->dispatch_retry_at_ms = 0;
    if (result > 0) {
      account_protected_packet(t, flow, queued, member,
                               queued->recipient_count);
    } else {
      queued->cc_sample_flags |= QUICLY_FLEXICAST_SAMPLE_MIXED;
      abandon_member_datagram(flow, member, queued);
      t->stats.ep.group_fallbacks++;
      t->stats.flexicast_pacing_dropped++;
    }
    fc_tag_clear(member->pending_queue_tags, queued->queue_tag);
  }
  if (any_blocked)
    return FLEXICAST_DISPATCH_BLOCKED;
  /* rescan once in case member removal swapped a survivor into an earlier slot
   */
  for (size_t i = 0; i < flow->member_count; i++) {
    transport_flexicast_member_t *member = &flow->members[i];
    if (member_payload_pending(member, queued)) {
      member->dispatch_retry_at_ms = now + 10;
      return FLEXICAST_DISPATCH_BLOCKED;
    }
  }
  if (!queued->counted)
    return FLEXICAST_DISPATCH_FAILED;
  return FLEXICAST_DISPATCH_OK;
}

bool transport_flexicast_can_queue(const transport_t *t,
                                   const transport_flexicast_flow_t *flow,
                                   size_t packets, size_t bytes) {
  if (!t || !flow || packets > TRANSPORT_FLEXICAST_QUEUE_CAPACITY ||
      flow->data_queue.count > TRANSPORT_FLEXICAST_QUEUE_CAPACITY ||
      packets > TRANSPORT_FLEXICAST_QUEUE_CAPACITY - flow->data_queue.count ||
      bytes > t->limits.max_egress_bytes_per_socket ||
      flow->data_queue.bytes > t->limits.max_egress_bytes_per_socket ||
      bytes > t->limits.max_egress_bytes_per_socket - flow->data_queue.bytes)
    return false;
  return true;
}

bool tf_enqueue_payload_deadline(transport_t *t,
                                 transport_flexicast_flow_t *flow,
                                 ptls_iovec_t payload,
                                 transport_deadline_meta_t deadline,
                                 uint64_t min_transit_us) {
  if (!t || !flow || !flow->source || !flow->crypto || !payload.base ||
      flow->listening_count == 0)
    return false;
  size_t cost = pacing_cost(flow, payload.len);
  if (cost == 0 || cost > t->limits.max_udp_payload_bytes)
    return false;
  bool direct = flow->data_queue.count == 0;
  if (!transport_flexicast_can_queue(t, flow, 1, payload.len) ||
      !queue_push_slot(t, flow, payload, cost, deadline, min_transit_us)) {
    t->stats.flexicast_pacing_backpressure++;
    return false;
  }
  if (!direct)
    return true;
  t->flexicast.cohort_count = 0;
  int64_t now = transport_now_ms(t);
  transport_flexicast_queued_payload_t *queued = queue_front(&flow->data_queue);
  if (flow->cc_idle_ready_at_ms > 0 && flow->cc_idle_ready_at_ms < now &&
      t->flexicast.shared_credit_ready_at_ms < now)
    queued->cc_sample_flags = QUICLY_FLEXICAST_SAMPLE_APP_LIMITED;
  flow->cc_idle_ready_at_ms = 0;
  refresh_pacer_at(t, flow, now);
  if (cost > pacing_available(t, flow))
    return true;
  flexicast_dispatch_result_t result = dispatch_payload(t, flow, queued, false);
  if (result == FLEXICAST_DISPATCH_BLOCKED ||
      result == FLEXICAST_DISPATCH_WAIT_CREDIT)
    return true;
  queue_pop(flow);
  if (result == FLEXICAST_DISPATCH_OK)
    record_mcbbr_idle(t, flow, transport_now_ms(t));
  if (result == FLEXICAST_DISPATCH_FAILED)
    t->stats.flexicast_pacing_dropped++;
  return result == FLEXICAST_DISPATCH_OK;
}

void tf_drain_paced_payloads(transport_t *t, transport_flexicast_flow_t *flow) {
  if (flow->data_queue.count == 0)
    return;
  if (transport_flexicast_listening_members(flow) == 0) {
    bool awaiting_rekey_ready = false;
    for (size_t i = 0; i < flow->member_count; i++)
      awaiting_rekey_ready |= flow->members[i].conn && flow->members[i].joined;
    if (!awaiting_rekey_ready)
      t->stats.flexicast_pacing_dropped += tf_clear_flow_queue(flow);
    return;
  }
  refresh_pacer_at(t, flow, transport_now_ms(t));
  size_t idx = 0;
  while (idx < flow->data_queue.count) {
    size_t slot = (flow->data_queue.head + idx) % flow->data_queue.capacity;
    transport_flexicast_queued_payload_t *queued =
        &flow->data_queue.entries[slot];
    if (!queued || !queued->data)
      break;
    uint64_t now_ns = transport_now_ns(t);
    int64_t now_ms = transport_now_ms(t);
    bool any_rem = false, any_run = false;
    recheck_queued_recipients(t, flow, queued, now_ns, &any_rem, &any_run,
                              now_ms);
    if (!any_rem) {
      if (!queued->counted)
        t->stats.flexicast_pacing_dropped++;
      queue_remove_at(flow, idx);
      continue;
    }
    if (!any_run) {
      idx++;
      continue;
    }
    size_t cost = pacing_cost(flow, queued->size);
    if (cost > pacing_available(t, flow))
      break;
    flexicast_dispatch_result_t result =
        dispatch_payload(t, flow, queued, true);
    /* all queued records share pacing credit; backoff is per listener */
    if (result == FLEXICAST_DISPATCH_WAIT_CREDIT)
      break;
    if (result == FLEXICAST_DISPATCH_BLOCKED) {
      if (now_ms < flow->dispatch_retry_at_ms)
        break;
      idx++;
      continue;
    }
    if (result == FLEXICAST_DISPATCH_FAILED && !queued->counted)
      t->stats.flexicast_pacing_dropped++;
    queue_remove_at(flow, idx);
  }
  if (flow->data_queue.count == 0)
    record_mcbbr_idle(t, flow, transport_now_ms(t));
}

bool transport_flexicast_track_ready(transport_t *t,
                                     const moq_track_id_t *track) {
  if (!t || !track)
    return false;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!tf_publishes_track(flow, track))
      continue;
    refresh_pacer_at(t, flow, transport_now_ms(t));
    if (flow->data_queue.count >=
            TRANSPORT_FLEXICAST_QUEUE_CAPACITY * 3U / 4U ||
        flow->data_queue.bytes >=
            t->limits.max_egress_bytes_per_socket * 3U / 4U ||
        (flow->data_queue.count != 0 &&
         pacing_available(t, flow) < t->limits.max_udp_payload_bytes))
      return false;
  }
  return true;
}

int64_t transport_flexicast_get_first_timeout(transport_t *t) {
  if (!t || !t->flexicast_enabled)
    return INT64_MAX;
  int64_t now = transport_now_ms(t);
  int64_t first_timeout = INT64_MAX;
  if (!t->is_server && t->client_conn && t->client_conn->fc_receiver) {
    int64_t rto = quicly_flexicast_receiver_get_first_timeout(
        t->client_conn->fc_receiver, now);
    if (rto < first_timeout)
      first_timeout = rto;
  }
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active || flow->source)
      continue;
    if (flow->binding_received && flow->announcement_received &&
        !flow->join_sent && !flow->remote_leave &&
        !flow->multicast_unavailable && !flow->join_credit_expired &&
        !tf_receiver_subscription_closing(flow) && flow->policy.enabled) {
      int64_t retry = now > INT64_MAX - 10 ? INT64_MAX : now + 10;
      if (flow->ack_path_wait_started && flow->ack_path_wait_deadline_ms != 0 &&
          flow->ack_path_wait_deadline_ms < retry)
        retry = flow->ack_path_wait_deadline_ms;
      if (retry < first_timeout)
        first_timeout = retry;
    }
  }
  if (!t->is_server)
    return first_timeout;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active || !flow->source || !flow->source_session ||
        !flow->crypto)
      continue;
    int64_t sto =
        quicly_flexicast_source_get_first_timeout(flow->source_session, now);
    if (sto < first_timeout)
      first_timeout = sto;
    for (size_t member_index = 0; member_index < flow->member_count;
         member_index++) {
      const transport_flexicast_member_t *member = &flow->members[member_index];
      int64_t feedback_deadline = tf_member_feedback_deadline(flow, member);
      if (feedback_deadline < first_timeout)
        first_timeout = feedback_deadline;
      if (flow->policy.enabled && member->offer_bind_pending) {
        int64_t retry = now > INT64_MAX - 10 ? INT64_MAX : now + 10;
        if (retry < first_timeout)
          first_timeout = retry;
      }
    }
    int64_t cc_deadline = tf_cc_deadline(flow);
    if (cc_deadline < first_timeout)
      first_timeout = cc_deadline;
    if (flow->data_queue.count == 0 ||
        transport_flexicast_listening_members(flow) == 0)
      continue;
    for (size_t qi = 0; qi < flow->data_queue.count; qi++) {
      const transport_flexicast_queued_payload_t *qp =
          &flow->data_queue.entries[(flow->data_queue.head + qi) %
                                    flow->data_queue.capacity];
      if (qp->waiting_for_members)
        continue;
      /* only a pending recipient can use the next pacing credit; a blocked
       * replica must not suppress the wakeup for a later runnable entry */
      int64_t retry = INT64_MAX;
      for (size_t mi = 0; mi < flow->member_count; mi++) {
        const transport_flexicast_member_t *m = &flow->members[mi];
        if (m->listening && member_payload_pending(m, qp) &&
            m->dispatch_retry_at_ms < retry) {
          retry = m->dispatch_retry_at_ms;
          if (retry <= now)
            break;
        }
      }
      int64_t timeout =
          pacing_ready_at(t, flow, pacing_cost(flow, qp->size), now);
      if (timeout < retry)
        timeout = retry;
      if (timeout < first_timeout)
        first_timeout = timeout;
      if (retry <= now)
        break;
    }
  }
  return first_timeout;
}
