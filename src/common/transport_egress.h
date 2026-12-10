#ifndef QLINQ_TRANSPORT_EGRESS_H
#define QLINQ_TRANSPORT_EGRESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/uio.h>

typedef enum {
  TRANSPORT_DGRAM_DISPOSABLE_DELTA = 0,
  TRANSPORT_DGRAM_STANDARD = 1,
  TRANSPORT_DGRAM_KEYFRAME_AUDIO = 2,
  TRANSPORT_DGRAM_URGENT_REPAIR = 3,
  TRANSPORT_DGRAM_CRITICAL_CONTROL = 4
} transport_dgram_class_t;

typedef struct {
  uint64_t origin_time_ns;
  uint64_t expires_at_ns;
  uint64_t repair_group_id;
  uint64_t repair_object_id;
  uint64_t repair_sub_generation;
  uint8_t importance_class;
  uint8_t repair_alias;
  bool has_finite_record;
  bool explicit_unlimited;
  bool is_repair;
  bool is_parity;
  bool evictable;
} transport_deadline_meta_t;

typedef struct {
  uint8_t *data;
  uint32_t size;
  uint32_t conn_id;
  uint16_t count;
} transport_egress_fec_trace_t;

typedef struct {
  const uint8_t *raw_1rtt;
  uint16_t raw_len;
  uint16_t payload_from;
  uint16_t fec_offset;
  uint16_t fec_len;
  uint64_t packet_number;
  uint64_t conn_id;
  uint64_t cipher_gen;
  uint8_t quic_path;
  void *hp_ctx;
  void *aead_ctx;
  transport_deadline_meta_t deadline;
  uint64_t queued_at_ns;
} transport_egress_fec_meta_t;

typedef struct {
  struct sockaddr_storage destination;
  socklen_t destination_len;
  struct sockaddr_storage source;
  uint32_t ifindex;
  uint8_t ecn;
  uint8_t max_gso_segments; /* 0 keeps the UDP adapter's default grouping. */
  uint64_t cutoff_ns;
  uint8_t *data;
  size_t size;
  uint8_t *raw_1rtt;
  uint16_t payload_from;
  uint16_t fec_offset;
  uint16_t fec_len;
  uint64_t packet_number;
  uint64_t conn_id;
  uint64_t cipher_gen;
  uint8_t quic_path;
  void *hp_ctx;
  void *aead_ctx;
  transport_deadline_meta_t deadline;
  uint64_t queued_at_ns;
  uint64_t last_stamped_ns;
  transport_egress_fec_trace_t fec_trace;
} transport_egress_packet_t;

typedef ssize_t (*transport_egress_sender_t)(void *, int,
                                             const struct sockaddr *, socklen_t,
                                             const struct sockaddr *, uint32_t,
                                             const struct iovec *, size_t,
                                             size_t, uint8_t);

typedef struct {
  transport_egress_sender_t sender;
  void *sender_context;
  uint64_t (*now_ns_fn)(void *);
  void *now_ns_context;
  void (*restamp_fn)(void *, transport_egress_packet_t *, uint64_t);
  void (*fec_emit_fn)(void *, uint32_t, const uint8_t *, size_t, size_t);
  uint64_t *expired_counter;
  transport_egress_packet_t *packets;
  size_t capacity;
  size_t max_bytes;
  size_t head;
  size_t count;
  size_t bytes;
  size_t peak_count;
  size_t peak_bytes;
  uint64_t packets_sent;
  uint64_t bytes_sent;
  uint64_t would_block;
  uint64_t send_errors;
  uint64_t packets_queued;
  uint64_t bytes_queued;
  uint64_t packets_dropped;
} transport_egress_t;

bool transport_egress_init(transport_egress_t *egress, size_t max_packets,
                           size_t max_bytes);
void transport_egress_destroy(transport_egress_t *egress);
bool transport_egress_can_accept(const transport_egress_t *egress,
                                 size_t packets, size_t bytes);
/* Preserve the UDP grouping limit (0=default, 1..64=bounded) with retained
 * packets, including across partial sends and later submissions. */
bool transport_egress_submit(transport_egress_t *egress, int path_token,
                             const struct sockaddr *destination,
                             socklen_t destination_len,
                             const struct iovec *datagrams, size_t count,
                             size_t max_gso_segments);
bool transport_egress_submit_ecn(transport_egress_t *egress, int path_token,
                                 const struct sockaddr *destination,
                                 socklen_t destination_len,
                                 const struct iovec *datagrams, size_t count,
                                 size_t max_gso_segments, uint8_t ecn);
bool transport_egress_submit_pktinfo(transport_egress_t *egress, int path_token,
                                     const struct sockaddr *destination,
                                     socklen_t destination_len,
                                     const struct sockaddr *source,
                                     uint32_t ifindex,
                                     const struct iovec *datagrams,
                                     size_t count, size_t max_gso_segments,
                                     uint8_t ecn);
bool transport_egress_submit_pktinfo_ex(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, size_t count, size_t max_gso_segments,
    uint8_t ecn, const uint64_t *cutoffs_ns);
bool transport_egress_submit_pktinfo_fec(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, size_t count, size_t max_gso_segments,
    uint8_t ecn, const uint64_t *cutoffs_ns,
    const transport_egress_fec_meta_t *fec_meta,
    transport_egress_fec_trace_t *fec_traces);
bool transport_egress_flush(transport_egress_t *egress, int path_token);

#endif
