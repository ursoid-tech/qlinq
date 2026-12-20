#include "transport_egress.h"

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#define TRANSPORT_EGRESS_BATCH 64U
#define TRANSPORT_EGRESS_MIN_BURST_BYTES (2U * 1500U)
#define TRANSPORT_EGRESS_MAX_BURST_BYTES (64U * 1024U)

static transport_rate_bucket_t *egress_bucket(transport_egress_t *egress) {
  if (!egress)
    return NULL;
  return egress->rate_bucket ? egress->rate_bucket : &egress->local_rate_bucket;
}

static void bucket_refill(transport_rate_bucket_t *rb, uint64_t now_ns) {
  if (!rb || rb->rate_limit_bps == 0)
    return;
  if (!rb->initialized) {
    rb->initialized = true;
    rb->last_ns = now_ns;
    rb->tokens_bytes = rb->burst_bytes;
    rb->tokens_rem_ns = 0;
    return;
  }
  if (now_ns <= rb->last_ns)
    return;
  uint64_t dt = now_ns - rb->last_ns;
  rb->last_ns = now_ns;
  __uint128_t num = (__uint128_t)dt * (__uint128_t)rb->rate_limit_bps +
                    (__uint128_t)rb->tokens_rem_ns;
  uint64_t add = (uint64_t)(num / UINT64_C(1000000000));
  rb->tokens_rem_ns = (uint64_t)(num % UINT64_C(1000000000));
  if (add >= rb->burst_bytes - rb->tokens_bytes) {
    rb->tokens_bytes = rb->burst_bytes;
    rb->tokens_rem_ns = 0;
  } else {
    rb->tokens_bytes += add;
  }
}

void transport_rate_bucket_set(transport_rate_bucket_t *rb,
                               uint64_t max_bytes_per_second,
                               uint64_t burst_bytes) {
  if (!rb)
    return;
  if (max_bytes_per_second == 0) {
    rb->rate_limit_bps = 0;
    rb->burst_bytes = 0;
    rb->tokens_bytes = 0;
    rb->tokens_rem_ns = 0;
    rb->initialized = false;
    return;
  }
  if (burst_bytes == 0) {
    burst_bytes = max_bytes_per_second / 50U;
    if (burst_bytes < TRANSPORT_EGRESS_MIN_BURST_BYTES)
      burst_bytes = TRANSPORT_EGRESS_MIN_BURST_BYTES;
    if (burst_bytes > TRANSPORT_EGRESS_MAX_BURST_BYTES)
      burst_bytes = TRANSPORT_EGRESS_MAX_BURST_BYTES;
  }
  rb->rate_limit_bps = max_bytes_per_second;
  rb->burst_bytes = burst_bytes;
  if (!rb->initialized) {
    rb->tokens_bytes = burst_bytes;
    rb->tokens_rem_ns = 0;
  } else if (rb->tokens_bytes > burst_bytes) {
    rb->tokens_bytes = burst_bytes;
  }
}

bool transport_rate_bucket_can_send(transport_rate_bucket_t *rb,
                                    uint64_t now_ns, size_t bytes) {
  if (!rb || rb->rate_limit_bps == 0)
    return true;
  bucket_refill(rb, now_ns);
  uint64_t len = (uint64_t)bytes;
  if (len <= rb->tokens_bytes)
    return true;
  if (len > rb->burst_bytes && rb->tokens_bytes >= rb->burst_bytes)
    return true;
  rb->throttled_packets++;
  return false;
}

void transport_rate_bucket_consume(transport_rate_bucket_t *rb, size_t bytes) {
  if (!rb || rb->rate_limit_bps == 0)
    return;
  uint64_t len = (uint64_t)bytes;
  if (len >= rb->tokens_bytes)
    rb->tokens_bytes = 0;
  else
    rb->tokens_bytes -= len;
}

static size_t rate_allowed_count(transport_egress_t *egress,
                                 const struct iovec *datagrams, size_t count) {
  transport_rate_bucket_t *rb = egress_bucket(egress);
  if (!rb || rb->rate_limit_bps == 0 || !egress->now_ns)
    return count;
  bucket_refill(rb, egress->now_ns(egress->sender_context));
  size_t allowed = 0;
  uint64_t used = 0;
  for (size_t i = 0; i < count; i++) {
    uint64_t len = (uint64_t)datagrams[i].iov_len;
    if (used + len <= rb->tokens_bytes) {
      used += len;
      allowed++;
    } else if (i == 0 && len > rb->burst_bytes &&
               rb->tokens_bytes >= rb->burst_bytes) {
      allowed = 1;
      break;
    } else {
      break;
    }
  }
  return allowed;
}

static void rate_consume(transport_egress_t *egress,
                         const struct iovec *datagrams, size_t sent) {
  transport_rate_bucket_t *rb = egress_bucket(egress);
  if (!rb || rb->rate_limit_bps == 0 || !egress->now_ns)
    return;
  uint64_t bytes = 0;
  for (size_t i = 0; i < sent; i++)
    bytes += (uint64_t)datagrams[i].iov_len;
  if (bytes >= rb->tokens_bytes)
    rb->tokens_bytes = 0;
  else
    rb->tokens_bytes -= bytes;
}

void transport_egress_set_rate_limit(transport_egress_t *egress,
                                     uint64_t max_bytes_per_second,
                                     uint64_t burst_bytes) {
  transport_rate_bucket_set(egress_bucket(egress), max_bytes_per_second,
                            burst_bytes);
}

size_t transport_egress_rate_available(transport_egress_t *egress,
                                       uint64_t now_ns) {
  transport_rate_bucket_t *rb = egress_bucket(egress);
  if (!rb || rb->rate_limit_bps == 0)
    return SIZE_MAX;
  bucket_refill(rb, now_ns);
  if (rb->tokens_bytes <= (uint64_t)egress->bytes)
    return 0;
  uint64_t avail = rb->tokens_bytes - (uint64_t)egress->bytes;
  return avail > SIZE_MAX ? SIZE_MAX : (size_t)avail;
}

static uint64_t bucket_wait_ns(transport_rate_bucket_t *rb, uint64_t now_ns,
                               uint64_t need) {
  if (!rb || rb->rate_limit_bps == 0)
    return 0;
  bucket_refill(rb, now_ns);
  if (need > rb->burst_bytes)
    need = rb->burst_bytes;
  if (rb->tokens_bytes >= need)
    return now_ns;
  uint64_t deficit = need - rb->tokens_bytes;
  __uint128_t num = (__uint128_t)deficit * UINT64_C(1000000000);
  if (num > rb->tokens_rem_ns)
    num -= rb->tokens_rem_ns;
  else
    num = 0;
  uint64_t wait_ns =
      (uint64_t)((num + rb->rate_limit_bps - 1U) / rb->rate_limit_bps);
  if (wait_ns == 0)
    wait_ns = 1;
  return now_ns > UINT64_MAX - wait_ns ? UINT64_MAX : now_ns + wait_ns;
}

uint64_t transport_rate_bucket_wait_ns(transport_rate_bucket_t *rb,
                                       uint64_t now_ns, size_t bytes) {
  return bucket_wait_ns(rb, now_ns, (uint64_t)bytes);
}

uint64_t transport_egress_wait_for_bytes_ns(transport_egress_t *egress,
                                            uint64_t now_ns, size_t bytes) {
  transport_rate_bucket_t *rb = egress_bucket(egress);
  if (!rb || rb->rate_limit_bps == 0)
    return 0;
  uint64_t wait_at =
      bucket_wait_ns(rb, now_ns, (uint64_t)bytes + (uint64_t)egress->bytes);
  /* when tokens are already full, wait for socket writability instead of an
   * immediate timer */
  return wait_at > now_ns ? wait_at : 0;
}

uint64_t transport_egress_next_send_ns(transport_egress_t *egress,
                                       uint64_t now_ns) {
  transport_rate_bucket_t *rb = egress_bucket(egress);
  if (!rb || rb->rate_limit_bps == 0 || egress->count == 0)
    return 0;
  return bucket_wait_ns(rb, now_ns,
                        (uint64_t)egress->packets[egress->head].size);
}

bool transport_egress_ready_to_send(transport_egress_t *egress,
                                    uint64_t now_ns) {
  uint64_t next_ns = transport_egress_next_send_ns(egress, now_ns);
  return next_ns == 0 || next_ns <= now_ns;
}

bool transport_egress_init(transport_egress_t *egress, size_t max_packets,
                           size_t max_bytes) {
  if (!egress || max_packets == 0 || max_bytes == 0)
    return false;
  memset(egress, 0, sizeof(*egress));
  egress->packets = calloc(max_packets, sizeof(*egress->packets));
  if (!egress->packets)
    return false;
  egress->capacity = max_packets;
  egress->max_bytes = max_bytes;
  egress->rate_bucket = &egress->local_rate_bucket;
  return true;
}

void transport_egress_destroy(transport_egress_t *egress) {
  if (!egress)
    return;
  for (size_t i = 0; i < egress->count; i++) {
    size_t slot = (egress->head + i) % egress->capacity;
    if (egress->outcome && egress->packets[slot].meta.has_app_payload)
      egress->outcome(egress->sender_context, -1, &egress->packets[slot].meta,
                      1, egress->packets[slot].size, false);
    free(egress->packets[slot].data);
  }
  egress->packets_dropped += egress->count;
  free(egress->packets);
  memset(egress, 0, sizeof(*egress));
}

bool transport_egress_can_accept(const transport_egress_t *egress,
                                 size_t packets, size_t bytes) {
  return egress && packets <= egress->capacity - egress->count &&
         bytes <= egress->max_bytes - egress->bytes;
}

static void emit_outcomes(transport_egress_t *egress, int path_token,
                          const struct iovec *datagrams,
                          const transport_egress_meta_t *meta, size_t first,
                          size_t count, bool sent) {
  if (!egress || !egress->outcome || !meta)
    return;
  for (size_t i = first; i < count; i++)
    if (meta[i].has_app_payload)
      egress->outcome(egress->sender_context, path_token, &meta[i], 1,
                      datagrams ? datagrams[i].iov_len : 0, sent);
}

static bool queue_remaining(transport_egress_t *egress, int path_token,
                            const struct sockaddr *destination,
                            socklen_t destination_len,
                            const struct sockaddr *source, uint32_t ifindex,
                            const struct iovec *datagrams,
                            const transport_egress_meta_t *meta, size_t first,
                            size_t count, uint8_t max_gso_segments,
                            uint8_t ecn) {
  size_t bytes = 0;
  for (size_t i = first; i < count; i++) {
    if (datagrams[i].iov_len > SIZE_MAX - bytes) {
      emit_outcomes(egress, path_token, datagrams, meta, first, count, false);
      return false;
    }
    bytes += datagrams[i].iov_len;
  }
  if (!transport_egress_can_accept(egress, count - first, bytes)) {
    egress->packets_dropped += count - first;
    emit_outcomes(egress, path_token, datagrams, meta, first, count, false);
    return false;
  }

  uint64_t prev_earliest = egress->earliest_cutoff_ns;
  size_t queued = 0;
  for (size_t i = first; i < count; i++) {
    uint8_t *copy = malloc(datagrams[i].iov_len);
    if (!copy) {
      while (queued > 0) {
        size_t tail = (egress->head + egress->count - 1U) % egress->capacity;
        egress->bytes -= egress->packets[tail].size;
        free(egress->packets[tail].data);
        memset(&egress->packets[tail], 0, sizeof(egress->packets[tail]));
        egress->count--;
        queued--;
      }
      egress->earliest_cutoff_ns = prev_earliest;
      egress->packets_dropped += count - first;
      emit_outcomes(egress, path_token, datagrams, meta, first, count, false);
      return false;
    }

    size_t tail = (egress->head + egress->count) % egress->capacity;
    transport_egress_packet_t *packet = &egress->packets[tail];
    packet->destination_len = destination_len;
    packet->max_gso_segments = max_gso_segments;
    packet->ecn = ecn;
    packet->meta = meta ? meta[i] : (transport_egress_meta_t){0};
    if (packet->meta.fec_size) {
      /* original ciphertext was not accepted; retain plaintext for fresh retry
       */
      memcpy(copy, packet->meta.fec_data, packet->meta.fec_size);
      packet->meta.fec_data = copy;
    } else {
      memcpy(copy, datagrams[i].iov_base, datagrams[i].iov_len);
    }
    memcpy(&packet->destination, destination, destination_len);
    if (source && source->sa_family != AF_UNSPEC) {
      memcpy(&packet->source, source,
             source->sa_family == AF_INET ? sizeof(struct sockaddr_in)
                                          : sizeof(struct sockaddr_in6));
    } else {
      memset(&packet->source, 0, sizeof(packet->source));
    }
    packet->ifindex = ifindex;
    packet->data = copy;
    packet->size = datagrams[i].iov_len;
    egress->count++;
    if (packet->meta.cutoff_ns &&
        (!egress->earliest_cutoff_ns ||
         packet->meta.cutoff_ns < egress->earliest_cutoff_ns))
      egress->earliest_cutoff_ns = packet->meta.cutoff_ns;
    egress->bytes += packet->size;
    queued++;
  }
  egress->packets_queued += queued;
  egress->bytes_queued += bytes;
  if (egress->count > egress->peak_count)
    egress->peak_count = egress->count;
  if (egress->bytes > egress->peak_bytes)
    egress->peak_bytes = egress->bytes;
  return true;
}

static ssize_t send_batch(transport_egress_t *egress, int path_token,
                          const struct sockaddr *destination,
                          socklen_t destination_len,
                          const struct sockaddr *source, uint32_t ifindex,
                          const struct iovec *datagrams, size_t count,
                          size_t gso, uint8_t ecn) {
  ssize_t sent;
  if (egress->sender)
    sent = egress->sender(egress->sender_context, path_token, destination,
                          destination_len, source, ifindex, datagrams, count,
                          gso, ecn);
  else
    sent = -1; /* every host must supply its output effect explicitly */
  /* broken host must not read past the vector or consume unaccepted data */
  return sent > (ssize_t)count ? -1 : sent;
}

static bool
submit_validated_batch(transport_egress_t *egress, int path_token,
                       const struct sockaddr *destination,
                       socklen_t destination_len, const struct sockaddr *source,
                       uint32_t ifindex, const struct iovec *datagrams,
                       const transport_egress_meta_t *meta, size_t count,
                       size_t max_gso_segments, uint8_t ecn) {
  size_t first = 0;
  if (egress->count == 0) {
    size_t allowed = rate_allowed_count(egress, datagrams, count);
    if (allowed == 0) {
      egress->rate_throttled_packets += count;
    } else {
      ssize_t sent =
          send_batch(egress, path_token, destination, destination_len, source,
                     ifindex, datagrams, allowed, max_gso_segments, ecn);
      if (sent < 0) {
        egress->send_errors++;
        emit_outcomes(egress, path_token, datagrams, meta, 0, count, false);
        return false;
      } else {
        first = (size_t)sent;
        rate_consume(egress, datagrams, first);
        for (size_t i = 0; i < first; i++) {
          egress->packets_sent++;
          egress->bytes_sent += datagrams[i].iov_len;
        }
        emit_outcomes(egress, path_token, datagrams, meta, 0, first, true);
        if (first < allowed)
          egress->would_block++;
        if (allowed < count)
          egress->rate_throttled_packets += count - allowed;
      }
    }
  }
  return first == count ||
         queue_remaining(egress, path_token, destination, destination_len,
                         source, ifindex, datagrams, meta, first, count,
                         (uint8_t)max_gso_segments, ecn);
}

bool transport_egress_submit_pktinfo_meta(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, const transport_egress_meta_t *meta,
    size_t count, size_t max_gso_segments, uint8_t ecn) {
  if (!egress || path_token < 0 || !destination || (!datagrams && count > 0) ||
      destination_len > sizeof(struct sockaddr_storage) ||
      max_gso_segments > TRANSPORT_EGRESS_BATCH || ecn > 3) {
    emit_outcomes(egress, path_token, datagrams, meta, 0, count, false);
    return false;
  }
  if (count == 0)
    return true;

  for (size_t i = 0; meta && i < count; i++) {
    if (meta[i].fec_size && (!egress->retry_fec || !meta[i].fec_data ||
                             meta[i].fec_size > datagrams[i].iov_len)) {
      emit_outcomes(egress, path_token, datagrams, meta, 0, count, false);
      return false;
    }
  }

  bool success = true;
  for (size_t first = 0; first < count;) {
    size_t end = first;
    while (end < count && (!egress->validator ||
                           egress->validator(egress->sender_context, path_token,
                                             meta ? &meta[end] : NULL)))
      end++;
    if (end > first &&
        !submit_validated_batch(egress, path_token, destination,
                                destination_len, source, ifindex,
                                datagrams + first, meta ? meta + first : NULL,
                                end - first, max_gso_segments, ecn))
      success = false;
    if (end < count) {
      egress->packets_dropped++;
      emit_outcomes(egress, path_token, datagrams, meta, end, end + 1U, false);
      success = false;
      end++;
    }
    first = end;
  }
  return success;
}

bool transport_egress_submit_pktinfo(transport_egress_t *egress, int path_token,
                                     const struct sockaddr *destination,
                                     socklen_t destination_len,
                                     const struct sockaddr *source,
                                     uint32_t ifindex,
                                     const struct iovec *datagrams,
                                     size_t count, size_t max_gso_segments,
                                     uint8_t ecn) {
  return transport_egress_submit_pktinfo_meta(
      egress, path_token, destination, destination_len, source, ifindex,
      datagrams, NULL, count, max_gso_segments, ecn);
}

bool transport_egress_submit_ecn(transport_egress_t *egress, int path_token,
                                 const struct sockaddr *destination,
                                 socklen_t destination_len,
                                 const struct iovec *datagrams, size_t count,
                                 size_t max_gso_segments, uint8_t ecn) {
  return transport_egress_submit_pktinfo(egress, path_token, destination,
                                         destination_len, NULL, 0, datagrams,
                                         count, max_gso_segments, ecn);
}

bool transport_egress_submit(transport_egress_t *egress, int path_token,
                             const struct sockaddr *destination,
                             socklen_t destination_len,
                             const struct iovec *datagrams, size_t count,
                             size_t max_gso_segments) {
  return transport_egress_submit_ecn(egress, path_token, destination,
                                     destination_len, datagrams, count,
                                     max_gso_segments, 0);
}

static void release_head(transport_egress_t *egress) {
  transport_egress_packet_t *packet = &egress->packets[egress->head];
  egress->bytes -= packet->size;
  free(packet->data);
  memset(packet, 0, sizeof(*packet));
  egress->head = (egress->head + 1U) % egress->capacity;
  if (--egress->count == 0)
    egress->earliest_cutoff_ns = 0;
}

static void pop_head_packet(transport_egress_t *egress, int path_token,
                            bool sent) {
  transport_egress_packet_t *packet = &egress->packets[egress->head];
  if (sent) {
    egress->packets_sent++;
    egress->bytes_sent += packet->size;
  } else {
    egress->packets_dropped++;
  }
  if (egress->outcome && packet->meta.has_app_payload)
    egress->outcome(egress->sender_context, path_token, &packet->meta, 1,
                    packet->size, sent);
  release_head(egress);
}

/* An unbounded head can remain blocked after a later packet's useful life.
 * Compact the ring only when its next recorded cutoff has arrived. */
void transport_egress_expire(transport_egress_t *egress, int path_token,
                             uint64_t now_ns) {
  if (!egress || !egress->earliest_cutoff_ns ||
      now_ns < egress->earliest_cutoff_ns)
    return;
  size_t kept = 0;
  egress->earliest_cutoff_ns = 0;
  for (size_t i = 0; i < egress->count; i++) {
    transport_egress_packet_t *packet =
        &egress->packets[(egress->head + i) % egress->capacity];
    uint64_t cutoff = packet->meta.cutoff_ns;
    if (cutoff && now_ns >= cutoff) {
      if (egress->outcome && packet->meta.has_app_payload)
        egress->outcome(egress->sender_context, path_token, &packet->meta, 1,
                        packet->size, false);
      egress->packets_dropped++;
      egress->bytes -= packet->size;
      free(packet->data);
      memset(packet, 0, sizeof(*packet));
      continue;
    }
    if (cutoff &&
        (!egress->earliest_cutoff_ns || cutoff < egress->earliest_cutoff_ns))
      egress->earliest_cutoff_ns = cutoff;
    if (kept != i) {
      egress->packets[(egress->head + kept) % egress->capacity] = *packet;
      memset(packet, 0, sizeof(*packet));
    }
    kept++;
  }
  egress->count = kept;
}

bool transport_egress_flush(transport_egress_t *egress, int path_token) {
  if (!egress || path_token < 0)
    return false;
  bool success = true;
  size_t budget = TRANSPORT_EGRESS_BATCH;
  while (egress->count > 0 && budget > 0) {
    struct iovec datagrams[TRANSPORT_EGRESS_BATCH];
    size_t batch = egress->count < budget ? egress->count : budget;
    transport_egress_packet_t *first = &egress->packets[egress->head];
    if (egress->validator &&
        !egress->validator(egress->sender_context, path_token, &first->meta)) {
      pop_head_packet(egress, path_token, false);
      budget--;
      success = false;
      continue;
    }
    if (first->meta.fec_size) {
      if (egress->now_ns &&
          !transport_egress_ready_to_send(
              egress, egress->now_ns(egress->sender_context))) {
        egress->rate_throttled_packets++;
        return success;
      }
      int retried = egress->retry_fec(egress->sender_context, &first->meta);
      if (!retried)
        return success;
      if (retried > 0) {
        release_head(egress);
      } else {
        pop_head_packet(egress, path_token, false);
        success = false;
      }
      budget--;
      continue;
    }
    datagrams[0].iov_base = first->data;
    datagrams[0].iov_len = first->size;
    size_t compatible = 1;
    while (compatible < batch) {
      size_t slot = (egress->head + compatible) % egress->capacity;
      transport_egress_packet_t *packet = &egress->packets[slot];
      if (packet->meta.fec_size)
        break;
      if (egress->validator &&
          !egress->validator(egress->sender_context, path_token, &packet->meta))
        break;
      if (packet->ecn != first->ecn ||
          packet->max_gso_segments != first->max_gso_segments ||
          packet->destination_len != first->destination_len ||
          memcmp(&packet->destination, &first->destination,
                 first->destination_len) != 0 ||
          packet->source.ss_family != first->source.ss_family ||
          memcmp(&packet->source, &first->source, sizeof(first->source)) != 0 ||
          packet->ifindex != first->ifindex)
        break;
      datagrams[compatible].iov_base = packet->data;
      datagrams[compatible].iov_len = packet->size;
      compatible++;
    }

    size_t allowed = rate_allowed_count(egress, datagrams, compatible);
    if (allowed == 0) {
      egress->rate_throttled_packets++;
      return success;
    }

    ssize_t sent = send_batch(
        egress, path_token, (const struct sockaddr *)&first->destination,
        first->destination_len, (const struct sockaddr *)&first->source,
        first->ifindex, datagrams, allowed, first->max_gso_segments,
        first->ecn);
    if (sent < 0) {
      egress->send_errors++;
      /* a hard error drops the first unsent datagram so unrelated connections
       * on this socket are not blocked; QUIC/FEC owns retransmission */
      pop_head_packet(egress, path_token, false);
      budget--;
      success = false;
      continue;
    }
    if (sent == 0) {
      egress->would_block++;
      return success;
    }
    rate_consume(egress, datagrams, (size_t)sent);
    for (size_t i = 0; i < (size_t)sent; i++) {
      pop_head_packet(egress, path_token, true);
      budget--;
    }
    if ((size_t)sent < allowed) {
      egress->would_block++;
      return success;
    }
    if (allowed < compatible) {
      egress->rate_throttled_packets++;
      return success;
    }
  }
  return success;
}
