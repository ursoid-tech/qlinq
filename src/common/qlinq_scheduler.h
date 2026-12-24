#ifndef QLINQ_SCHEDULER_H
#define QLINQ_SCHEDULER_H

#ifndef QLINQ_H
#error "include qlinq.h instead of qlinq_scheduler.h"
#endif

/* pluggable external scheduler SPI; included by qlinq.h */

typedef enum {
  QLINQ_SCHEDULER_CAP_DATAGRAM = (1U << 0),
  QLINQ_SCHEDULER_CAP_FIXEDRATE = (1U << 1),
  QLINQ_SCHEDULER_CAP_RATELESS = (1U << 2),
  QLINQ_SCHEDULER_CAP_REPAIR = (1U << 3),
  QLINQ_SCHEDULER_CAP_RELIABLE = (1U << 4),
  QLINQ_SCHEDULER_CAP_REPLICATION = (1U << 5),
  QLINQ_SCHEDULER_CAP_FLEXICAST = (1U << 6)
} qlinq_scheduler_capability_t;

typedef enum {
  QLINQ_SCHEDULER_COMMIT = 0,
  QLINQ_SCHEDULER_DEFER = 1,
  QLINQ_SCHEDULER_USE_DEFAULT = 2,
  QLINQ_SCHEDULER_ERROR = -1
} qlinq_scheduler_result_t;

typedef enum {
  QLINQ_SCHEDULER_REASON_INITIAL = 0,
  QLINQ_SCHEDULER_REASON_REPAIR = 1,
  QLINQ_SCHEDULER_REASON_RELIABLE = 2,
  QLINQ_SCHEDULER_REASON_RETRY = 3
} qlinq_scheduler_reason_t;

typedef enum {
  QLINQ_SCHEDULER_OUTCOME_COMMITTED = 0,
  QLINQ_SCHEDULER_OUTCOME_SENT = 1,
  QLINQ_SCHEDULER_OUTCOME_CANCELED = 2
} qlinq_scheduler_outcome_kind_t;

typedef enum {
  QLINQ_IMPORTANCE_DISPOSABLE_DELTA = 0,
  QLINQ_IMPORTANCE_STANDARD,
  QLINQ_IMPORTANCE_KEYFRAME_AUDIO,
  QLINQ_IMPORTANCE_URGENT_REPAIR
} qlinq_importance_class_t;

typedef struct {
  uint64_t path_token;
  uint8_t uplink_id;
  bool active;
  bool egress_confined;
  bool policy_allowed;
  bool suspect;
  bool local_backup;
  bool peer_backup;
  bool rate_known;
  uint64_t incarnation;
  size_t datagram_payload_limit;
  size_t queue_available;
  size_t capacity;
  size_t queued_datagrams;
  size_t queued_egress_bytes;
  /* remaining packet and byte capacity shared by paths on one socket */
  size_t egress_packets_available;
  size_t egress_bytes_available;
  uint32_t smoothed_rtt_ms;
  uint32_t cwnd_bytes;
  uint32_t bytes_in_flight;
  double delivery_rate_pps;
  double latency_ms;
  double loss_rate;
  size_t queue_symbols;
  char interface_name[64];
  /* estimated one-way delay and current connection-wide scheduler state */
  uint64_t owd_us;
  bool standby;
  bool sbd_cooled;
} qlinq_scheduler_path_t;

typedef struct {
  uint64_t work_id;
  uint32_t peer_id;
  uint64_t topology_generation;
  qlinq_scheduler_reason_t reason;
  qlinq_content_type_t content_type;
  qlinq_delivery_t delivery;
  char stream_name[QLINQ_STREAM_NAME_CAPACITY];
  uint64_t group_id;
  uint64_t sequence;
  size_t object_bytes;
  size_t symbol_size;
  /* largest encoded row payload for this batch; zero uses symbol_size */
  size_t wire_symbol_size;
  size_t data_symbols;
  size_t min_parity_symbols;
  size_t default_parity_symbols;
  size_t max_parity_symbols;
  size_t repair_symbol_count;
  uint8_t priority;
  bool keyframe;
  bool rateless_repair;
  /* remaining delivery budget in microseconds; zero means unlimited */
  uint64_t remaining_budget_us;
  size_t block_k;
  qlinq_importance_class_t importance_class;
  qlinq_route_policy_t route_policy;
  qlinq_effective_repair_policy_t repair_policy;
  const qlinq_scheduler_path_t *paths;
  size_t path_count;
} qlinq_scheduler_datagram_input_t;

typedef struct {
  size_t source_symbols[QLINQ_MAX_QUIC_PATHS];
  size_t parity_symbols;
  size_t parity_symbols_by_path[QLINQ_MAX_QUIC_PATHS];
  size_t repair_symbols_by_path[QLINQ_MAX_QUIC_PATHS];
  uint64_t path_tokens[QLINQ_MAX_QUIC_PATHS];
  uint64_t topology_generation;
  uint32_t retry_after_ms;
} qlinq_scheduler_datagram_plan_t;

typedef struct {
  uint64_t work_id;
  qlinq_content_type_t content_type;
  char stream_name[QLINQ_STREAM_NAME_CAPACITY];
  uint8_t priority;
  size_t unsent_bytes;
  size_t inflight_bytes;
  qlinq_route_policy_t route_policy;
  uint32_t allowed_path_mask;
} qlinq_scheduler_reliable_work_t;

typedef struct {
  uint32_t peer_id;
  uint64_t topology_generation;
  const qlinq_scheduler_reliable_work_t *work;
  size_t work_count;
  const qlinq_scheduler_path_t *paths;
  size_t path_count;
} qlinq_scheduler_reliable_input_t;

typedef struct {
  uint64_t work_id;
  uint64_t path_token;
  uint64_t topology_generation;
  uint32_t retry_after_ms;
} qlinq_scheduler_reliable_plan_t;

typedef struct {
  qlinq_scheduler_outcome_kind_t kind;
  uint64_t work_id;
  uint32_t peer_id;
  uint32_t uplink_mask;
  uint64_t tag;
  size_t symbols;
  size_t bytes;
} qlinq_scheduler_outcome_t;

typedef struct {
  uint32_t version;
  size_t struct_size;
  const char *name;
  uint32_t capabilities;
  /* callbacks borrow inputs for one synchronous owner-thread call; endpoint is
   * NULL for a bridge leg or standalone transport; a missing hook uses default
   * scheduling */
  qlinq_scheduler_result_t (*plan_datagram)(
      void *user_data, qlinq_endpoint_t *endpoint,
      const qlinq_scheduler_datagram_input_t *input,
      qlinq_scheduler_datagram_plan_t *plan);
  qlinq_scheduler_result_t (*select_reliable)(
      void *user_data, qlinq_endpoint_t *endpoint,
      const qlinq_scheduler_reliable_input_t *input,
      qlinq_scheduler_reliable_plan_t *plan);
  void (*on_outcome)(void *user_data, qlinq_endpoint_t *endpoint,
                     const qlinq_scheduler_outcome_t *outcome);
  void (*on_destroy)(void *user_data, qlinq_endpoint_t *endpoint);
} qlinq_scheduler_ops_t;

#endif /* QLINQ_SCHEDULER_H */
