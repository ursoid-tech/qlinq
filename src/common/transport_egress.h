#ifndef QLINQ_TRANSPORT_EGRESS_H
#define QLINQ_TRANSPORT_EGRESS_H

#include "repair_policy.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/uio.h>

typedef struct {
  uint64_t origin_time_ns;
  uint64_t expires_at_ns;
  uint64_t repair_group_id;
  uint64_t repair_object_id;
  uint64_t repair_sub_generation;
  uint64_t repair_sub_id;
  bool has_finite_record;
  bool explicit_unlimited;
  bool is_repair;
  uint8_t importance_class;
  bool is_parity;
  bool evictable;
} transport_deadline_meta_t;

typedef struct {
  transport_deadline_meta_t deadline;
  uint64_t cutoff_ns;
  uint8_t *fec_data;
  size_t fec_size;
  size_t quic_path;
  uint64_t work_id;
  uint32_t peer_id;
  uint8_t uplink_id;
  uint8_t reason;
  uint16_t symbols;
  uint32_t bytes;
  qlinq_route_policy_t route_policy;
  uint64_t socket_incarnation;
  bool has_app_payload;
} transport_egress_meta_t;

typedef struct {
  struct sockaddr_storage destination;
  socklen_t destination_len;
  struct sockaddr_storage source;
  uint32_t ifindex;
  uint8_t ecn;
  uint8_t max_gso_segments; /* 0 keeps the UDP adapter's default grouping. */
  transport_egress_meta_t meta;
  uint8_t *data;
  size_t size;
} transport_egress_packet_t;

typedef ssize_t (*transport_egress_sender_t)(void *, int,
                                             const struct sockaddr *, socklen_t,
                                             const struct sockaddr *, uint32_t,
                                             const struct iovec *, size_t,
                                             size_t, uint8_t);
typedef bool (*transport_egress_validator_t)(void *, int,
                                             const transport_egress_meta_t *);
typedef void (*transport_egress_outcome_t)(void *, int,
                                           const transport_egress_meta_t *,
                                           size_t, size_t, bool);

typedef struct {
  uint64_t rate_limit_bps;
  uint64_t burst_bytes;
  uint64_t tokens_bytes;
  uint64_t tokens_rem_ns;
  uint64_t last_ns;
  bool initialized;
  uint64_t throttled_packets;
} transport_rate_bucket_t;

typedef struct {
  transport_egress_sender_t sender;
  void *sender_context;
  transport_egress_validator_t validator;
  transport_egress_outcome_t outcome;
  /* Positive transfers a retained FEC record to its native DATAGRAM lane.
   * Zero defers the retry, negative cancels. */
  int (*retry_fec)(void *, const transport_egress_meta_t *);
  uint64_t (*now_ns)(void *);
  transport_egress_packet_t *packets;
  size_t capacity;
  size_t max_bytes;
  size_t head;
  size_t count;
  size_t bytes;
  size_t peak_count;
  size_t peak_bytes;
  uint64_t earliest_cutoff_ns;
  uint64_t packets_sent;
  uint64_t bytes_sent;
  uint64_t would_block;
  uint64_t send_errors;
  uint64_t packets_queued;
  uint64_t bytes_queued;
  uint64_t packets_dropped;
  transport_rate_bucket_t local_rate_bucket;
  transport_rate_bucket_t *rate_bucket;
  uint64_t rate_throttled_packets;
} transport_egress_t;

bool transport_egress_init(transport_egress_t *egress, size_t max_packets,
                           size_t max_bytes);
void transport_egress_destroy(transport_egress_t *egress);
bool transport_egress_can_accept(const transport_egress_t *egress,
                                 size_t packets, size_t bytes);
/* meta is NULL or has one ownership record per encrypted UDP datagram */
bool transport_egress_submit_pktinfo_meta(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct sockaddr *source, uint32_t ifindex,
    const struct iovec *datagrams, const transport_egress_meta_t *meta,
    size_t count, size_t max_gso_segments, uint8_t ecn);

static inline bool
transport_egress_submit_pktinfo(transport_egress_t *egress, int path_token,
                                const struct sockaddr *destination,
                                socklen_t destination_len,
                                const struct sockaddr *source, uint32_t ifindex,
                                const struct iovec *datagrams, size_t count,
                                size_t max_gso_segments, uint8_t ecn) {
  return transport_egress_submit_pktinfo_meta(
      egress, path_token, destination, destination_len, source, ifindex,
      datagrams, NULL, count, max_gso_segments, ecn);
}

static inline bool
transport_egress_submit_ecn(transport_egress_t *egress, int path_token,
                            const struct sockaddr *destination,
                            socklen_t destination_len,
                            const struct iovec *datagrams, size_t count,
                            size_t max_gso_segments, uint8_t ecn) {
  return transport_egress_submit_pktinfo(egress, path_token, destination,
                                         destination_len, NULL, 0, datagrams,
                                         count, max_gso_segments, ecn);
}

static inline bool transport_egress_submit(
    transport_egress_t *egress, int path_token,
    const struct sockaddr *destination, socklen_t destination_len,
    const struct iovec *datagrams, size_t count, size_t max_gso_segments) {
  return transport_egress_submit_ecn(egress, path_token, destination,
                                     destination_len, datagrams, count,
                                     max_gso_segments, 0);
}
void transport_egress_expire(transport_egress_t *egress, int path_token,
                             uint64_t now_ns);
bool transport_egress_flush(transport_egress_t *egress, int path_token);
void transport_rate_bucket_set(transport_rate_bucket_t *rb,
                               uint64_t max_bytes_per_second,
                               uint64_t burst_bytes);
bool transport_rate_bucket_can_send(transport_rate_bucket_t *rb,
                                    uint64_t now_ns, size_t bytes);
void transport_rate_bucket_consume(transport_rate_bucket_t *rb, size_t bytes);
uint64_t transport_rate_bucket_wait_ns(transport_rate_bucket_t *rb,
                                       uint64_t now_ns, size_t bytes);
void transport_egress_set_rate_limit(transport_egress_t *egress,
                                     uint64_t max_bytes_per_second,
                                     uint64_t burst_bytes);
size_t transport_egress_rate_available(transport_egress_t *egress,
                                       uint64_t now_ns);
bool transport_egress_ready_to_send(transport_egress_t *egress,
                                    uint64_t now_ns);
uint64_t transport_egress_next_send_ns(transport_egress_t *egress,
                                       uint64_t now_ns);
uint64_t transport_egress_wait_for_bytes_ns(transport_egress_t *egress,
                                            uint64_t now_ns, size_t bytes);

#endif
