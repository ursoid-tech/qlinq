#include "transport_egress.h"

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#define TRANSPORT_EGRESS_BATCH 64U

static void free_fec_traces_range(transport_egress_fec_trace_t *traces,
                                  size_t from, size_t to) {
  if (!traces)
    return;
  for (size_t i = from; i < to; i++) {
    free(traces[i].data);
    memset(&traces[i], 0, sizeof(traces[i]));
  }
}

static void emit_fec_trace(const transport_egress_t *egress,
                           const transport_egress_fec_trace_t *trace) {
  if (!egress || !egress->fec_emit_fn || !trace || !trace->data ||
      trace->count == 0)
    return;
  size_t off = 0;
  for (uint16_t k = 0; k < trace->count; k++) {
    if (off + 4U > trace->size)
      break;
    uint16_t flen = 0, wb = 0;
    memcpy(&flen, trace->data + off, 2U);
    memcpy(&wb, trace->data + off + 2U, 2U);
    off += 4U;
    if (off + flen > trace->size)
      break;
    egress->fec_emit_fn(egress->now_ns_context, trace->conn_id,
                        trace->data + off, flen, wb);
    off += flen;
  }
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
  return true;
}

void transport_egress_destroy(transport_egress_t *egress) {
  if (!egress)
    return;
  for (size_t i = 0; i < egress->count; i++) {
    size_t slot = (egress->head + i) % egress->capacity;
    free(egress->packets[slot].data);
    free(egress->packets[slot].raw_1rtt);
    free(egress->packets[slot].fec_trace.data);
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

static bool queue_remaining(transport_egress_t *egress,
                            const struct sockaddr *destination,
                            socklen_t destination_len,
                            const struct sockaddr *source, uint32_t ifindex,
                            const struct iovec *datagrams, size_t first,
                            size_t count, uint8_t max_gso_segments, uint8_t ecn,
                            const uint64_t *cutoffs_ns,
                            const transport_egress_fec_meta_t *fec_meta,
                            transport_egress_fec_trace_t *fec_traces) {
  uint64_t now_ns = ((cutoffs_ns || fec_meta) && egress->now_ns_fn)
                        ? egress->now_ns_fn(egress->now_ns_context)
                        : 0U;
  size_t bytes = 0;
  size_t live_count = 0;
  for (size_t i = first; i < count; i++) {
    if (cutoffs_ns && cutoffs_ns[i] != 0 && now_ns >= cutoffs_ns[i])
      continue;
    if (datagrams[i].iov_len > SIZE_MAX - bytes) {
      free_fec_traces_range(fec_traces, first, count);
      return false;
    }
    bytes += datagrams[i].iov_len;
    live_count++;
  }
  if (!transport_egress_can_accept(egress, live_count, bytes)) {
    free_fec_traces_range(fec_traces, first, count);
    egress->packets_dropped += count - first;
    return false;
  }

  size_t queued = 0;
  for (size_t i = first; i < count; i++) {
    if (cutoffs_ns && cutoffs_ns[i] != 0 && now_ns >= cutoffs_ns[i]) {
      if (fec_traces) {
        free(fec_traces[i].data);
        memset(&fec_traces[i], 0, sizeof(fec_traces[i]));
      }
      egress->packets_dropped++;
      if (egress->expired_counter)
        (*egress->expired_counter)++;
      continue;
    }
    uint8_t *copy = malloc(datagrams[i].iov_len);
    uint8_t *raw_copy = NULL;
    if (copy && fec_meta && count == 1U && i == 0U && fec_meta->raw_1rtt &&
        fec_meta->raw_len == datagrams[i].iov_len) {
      raw_copy = malloc(fec_meta->raw_len);
      if (raw_copy)
        memcpy(raw_copy, fec_meta->raw_1rtt, fec_meta->raw_len);
    }
    if (!copy) {
      while (queued > 0) {
        size_t tail = (egress->head + egress->count - 1U) % egress->capacity;
        egress->bytes -= egress->packets[tail].size;
        free(egress->packets[tail].data);
        free(egress->packets[tail].raw_1rtt);
        free(egress->packets[tail].fec_trace.data);
        memset(&egress->packets[tail], 0, sizeof(egress->packets[tail]));
        egress->count--;
        queued--;
      }
      free_fec_traces_range(fec_traces, i, count);
      egress->packets_dropped += count - first;
      return false;
    }
    memcpy(copy, datagrams[i].iov_base, datagrams[i].iov_len);
    size_t tail = (egress->head + egress->count) % egress->capacity;
    transport_egress_packet_t *packet = &egress->packets[tail];
    memset(packet, 0, sizeof(*packet));
    packet->destination_len = destination_len;
    packet->max_gso_segments = max_gso_segments;
    packet->ecn = ecn;
    memcpy(&packet->destination, destination, destination_len);
    if (source && source->sa_family != AF_UNSPEC) {
      memcpy(&packet->source, source,
             source->sa_family == AF_INET ? sizeof(struct sockaddr_in)
                                          : sizeof(struct sockaddr_in6));
    } else {
      memset(&packet->source, 0, sizeof(packet->source));
    }
    packet->ifindex = ifindex;
    packet->cutoff_ns = cutoffs_ns ? cutoffs_ns[i] : 0U;
    packet->data = copy;
    packet->size = datagrams[i].iov_len;
    if (raw_copy) {
      packet->raw_1rtt = raw_copy;
      packet->payload_from = fec_meta->payload_from;
      packet->fec_offset = fec_meta->fec_offset;
      packet->fec_len = fec_meta->fec_len;
      packet->packet_number = fec_meta->packet_number;
      packet->conn_id = fec_meta->conn_id;
      packet->cipher_gen = fec_meta->cipher_gen;
      packet->quic_path = fec_meta->quic_path;
      packet->hp_ctx = fec_meta->hp_ctx;
      packet->aead_ctx = fec_meta->aead_ctx;
      packet->deadline = fec_meta->deadline;
      packet->queued_at_ns =
          fec_meta->queued_at_ns != 0 ? fec_meta->queued_at_ns : now_ns;
      packet->last_stamped_ns = packet->queued_at_ns;
    }
    if (fec_traces) {
      packet->fec_trace = fec_traces[i];
      memset(&fec_traces[i], 0, sizeof(fec_traces[i]));
    }
    egress->count++;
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

bool transport_egress_submit_pktinfo_fec(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, size_t count, size_t max_gso_segments,
    uint8_t ecn, const uint64_t *cutoffs_ns,
    const transport_egress_fec_meta_t *fec_meta,
    transport_egress_fec_trace_t *fec_traces) {
  if (!egress || path_token < 0 || !destination || (!datagrams && count > 0) ||
      destination_len > sizeof(struct sockaddr_storage) ||
      max_gso_segments > TRANSPORT_EGRESS_BATCH || ecn > 3) {
    free_fec_traces_range(fec_traces, 0, count);
    return false;
  }
  if (count == 0)
    return true;

  size_t first = 0;
  if (egress->count == 0) {
    ssize_t sent =
        send_batch(egress, path_token, destination, destination_len, source,
                   ifindex, datagrams, count, max_gso_segments, ecn);
    if (sent < 0) {
      free_fec_traces_range(fec_traces, 0, count);
      egress->send_errors++;
      return false;
    } else {
      first = (size_t)sent;
      for (size_t i = 0; i < first; i++) {
        if (fec_traces) {
          emit_fec_trace(egress, &fec_traces[i]);
          free(fec_traces[i].data);
          memset(&fec_traces[i], 0, sizeof(fec_traces[i]));
        }
        egress->packets_sent++;
        egress->bytes_sent += datagrams[i].iov_len;
      }
      if (first < count)
        egress->would_block++;
    }
  }
  return first == count ||
         queue_remaining(egress, destination, destination_len, source, ifindex,
                         datagrams, first, count, (uint8_t)max_gso_segments,
                         ecn, cutoffs_ns, fec_meta, fec_traces);
}

bool transport_egress_submit_pktinfo_ex(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, size_t count, size_t max_gso_segments,
    uint8_t ecn, const uint64_t *cutoffs_ns) {
  return transport_egress_submit_pktinfo_fec(
      egress, path_token, destination, destination_len, source, ifindex,
      datagrams, count, max_gso_segments, ecn, cutoffs_ns, NULL, NULL);
}

bool transport_egress_submit_pktinfo(transport_egress_t *egress, int path_token,
                                     const struct sockaddr *destination,
                                     socklen_t destination_len,
                                     const struct sockaddr *source,
                                     uint32_t ifindex,
                                     const struct iovec *datagrams,
                                     size_t count, size_t max_gso_segments,
                                     uint8_t ecn) {
  return transport_egress_submit_pktinfo_ex(
      egress, path_token, destination, destination_len, source, ifindex,
      datagrams, count, max_gso_segments, ecn, NULL);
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

static void reap_expired_egress_packets(transport_egress_t *egress) {
  if (!egress || egress->count == 0 || !egress->now_ns_fn)
    return;
  uint64_t now_ns = egress->now_ns_fn(egress->now_ns_context);
  size_t kept = 0;
  size_t orig = egress->count;
  for (size_t i = 0; i < orig; i++) {
    size_t slot = (egress->head + i) % egress->capacity;
    transport_egress_packet_t pkt = egress->packets[slot];
    if (pkt.cutoff_ns != 0 && now_ns >= pkt.cutoff_ns) {
      egress->bytes -= pkt.size;
      free(pkt.data);
      free(pkt.raw_1rtt);
      free(pkt.fec_trace.data);
      egress->packets_dropped++;
      if (egress->expired_counter)
        (*egress->expired_counter)++;
    } else {
      size_t dst = (egress->head + kept) % egress->capacity;
      egress->packets[dst] = pkt;
      kept++;
    }
  }
  if (kept < orig) {
    for (size_t i = kept; i < orig; i++) {
      size_t slot = (egress->head + i) % egress->capacity;
      memset(&egress->packets[slot], 0, sizeof(egress->packets[slot]));
    }
    egress->count = kept;
    if (kept == 0)
      egress->head = 0;
  }
}

bool transport_egress_flush(transport_egress_t *egress, int path_token) {
  if (!egress || path_token < 0)
    return false;
  reap_expired_egress_packets(egress);
  uint64_t flush_now_ns =
      egress->now_ns_fn ? egress->now_ns_fn(egress->now_ns_context) : 0U;
  bool success = true;
  size_t budget = TRANSPORT_EGRESS_BATCH;
  while (egress->count > 0 && budget > 0) {
    struct iovec datagrams[TRANSPORT_EGRESS_BATCH];
    size_t batch = egress->count < budget ? egress->count : budget;
    transport_egress_packet_t *first = &egress->packets[egress->head];
    size_t compatible = 0;
    while (compatible < batch) {
      size_t slot = (egress->head + compatible) % egress->capacity;
      transport_egress_packet_t *packet = &egress->packets[slot];
      if (packet->ecn != first->ecn ||
          packet->max_gso_segments != first->max_gso_segments ||
          packet->destination_len != first->destination_len ||
          memcmp(&packet->destination, &first->destination,
                 first->destination_len) != 0 ||
          packet->source.ss_family != first->source.ss_family ||
          memcmp(&packet->source, &first->source, sizeof(first->source)) != 0 ||
          packet->ifindex != first->ifindex)
        break;
      if (packet->raw_1rtt && egress->restamp_fn)
        egress->restamp_fn(egress->now_ns_context, packet, flush_now_ns);
      datagrams[compatible].iov_base = packet->data;
      datagrams[compatible].iov_len = packet->size;
      compatible++;
    }

    ssize_t sent = send_batch(
        egress, path_token, (const struct sockaddr *)&first->destination,
        first->destination_len, (const struct sockaddr *)&first->source,
        first->ifindex, datagrams, compatible, first->max_gso_segments,
        first->ecn);
    if (sent < 0) {
      egress->send_errors++;
      /* A hard error applies to the first unsent datagram. Retaining it
       * forever would block unrelated connections sharing this socket.
       * QUIC/FEC recovery owns retransmission of the dropped datagram. */
      egress->packets_dropped++;
      egress->bytes -= first->size;
      free(first->data);
      free(first->raw_1rtt);
      free(first->fec_trace.data);
      memset(first, 0, sizeof(*first));
      egress->head = (egress->head + 1U) % egress->capacity;
      egress->count--;
      budget--;
      success = false;
      continue;
    }
    if (sent == 0) {
      egress->would_block++;
      return success;
    }
    for (size_t i = 0; i < (size_t)sent; i++) {
      transport_egress_packet_t *packet = &egress->packets[egress->head];
      if (egress->fec_emit_fn && packet->raw_1rtt && packet->fec_len > 0 &&
          (size_t)packet->fec_offset + (size_t)packet->fec_len <=
              packet->size) {
        size_t fec_len = packet->fec_len;
        size_t dg_hdr = 1U + (fec_len < 64U ? 1U : 2U);
        size_t wire_b = (size_t)packet->payload_from + dg_hdr + fec_len + 16U;
        if (wire_b > packet->size)
          wire_b = packet->size;
        egress->fec_emit_fn(egress->now_ns_context, (uint32_t)packet->conn_id,
                            packet->raw_1rtt + packet->fec_offset, fec_len,
                            wire_b);
      } else if (packet->fec_trace.count > 0) {
        emit_fec_trace(egress, &packet->fec_trace);
      }
      egress->packets_sent++;
      egress->bytes_sent += packet->size;
      egress->bytes -= packet->size;
      free(packet->data);
      free(packet->raw_1rtt);
      free(packet->fec_trace.data);
      memset(packet, 0, sizeof(*packet));
      egress->head = (egress->head + 1U) % egress->capacity;
      egress->count--;
      budget--;
    }
    if ((size_t)sent < compatible) {
      egress->would_block++;
      return success;
    }
  }
  return success;
}
