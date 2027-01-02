#ifndef QLINQ_TRANSPORT_INTERNAL_H
#define QLINQ_TRANSPORT_INTERNAL_H

#include "transport.h"
#include "transport_drive.h"
#include "transport_egress.h"
#include "transport_fec_state.h"
#include "transport_flexicast.h"
#include "transport_memory.h"
#include "transport_paths.h"
#include "transport_protocol_ops.h"
#include "transport_repair.h"
#include "transport_repair_policy.h"
#include "transport_subscriptions.h"
#include "transport_tracks.h"

#include "picotls.h"
#include "picotls/openssl.h"
#include "quicly.h"

#include <math.h>
#include <pthread.h>
#include <string.h>
#include <stdatomic.h>

typedef struct {
  quicly_address_t local, remote;
  uint64_t bytes_acked;
  int64_t next_at_ms;
  uint32_t path_id;
  uint32_t scheduled_interval_ms;
  uint32_t antithetic_next_ms;
  bool antithetic_pending;
  bool active;
} transport_probe_state_t;

typedef struct {
  quicly_address_t local, remote;
  uint32_t path_id;
  uint32_t prev_cwnd;
  uint64_t prev_sent;
  uint64_t prev_acked;
  uint64_t sbd_prev_acked;
  uint64_t sbd_prev_owd_seq;
  uint64_t prev_lost;
  uint64_t probe_rtt_us;
  uint64_t probe_rtt_at_ns;
  uint64_t last_owd_spike_ms;
  uint64_t last_cong_drop_ms;
  uint64_t sbd_cooldown_until_ms;
  uint64_t hysteresis_last_suppressed_ms;
  uint8_t sbd_leader;
  uint8_t hysteresis_win_streak;
  bool initialized;
} transport_sched_path_t;

#define QLINQ_STANDBY_PROBE_INTERVAL_MS 200U
#define QLINQ_SBD_BASE_COOLDOWN_MS 500U
#define QLINQ_SBD_MAX_COOLDOWN_MS 2000U
#define QLINQ_SBD_SCORE_THRESHOLD 4U
#define QLINQ_HYSTERESIS_WINDOW_STREAK 2U

#define QLINQ_FEC_ASSEMBLER_TIMEOUT_MS 2000
#define QLINQ_FEC_ASSEMBLER_MAX_AGE_FACTOR 4U
#define QLINQ_FEC_NACK_DELAY_MS 25
#define QLINQ_CONNECTION_CACHE_SLOTS 256U
#define QLINQ_MIXED_DRR_QUANTUM_BYTES 1500
#define QLINQ_MIXED_DRR_MAX_DEFICIT_BYTES (2 * QLINQ_MIXED_DRR_QUANTUM_BYTES)
/* Explicit native queue policy; read actual capacity through Quicly's API. */
#define QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY 64U
#define QLINQ_DGRAM_STAGE_CAPACITY                                             \
  (TRANSPORT_MAX_SEND_PATHS * QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY)
#define QLINQ_ASSEMBLER_BUCKETS 2048U
#define QLINQ_MIN_ASSEMBLER_WINDOW 8U
#define QLINQ_MAX_PENDING_GROUP_SYMBOLS 64U
#define QLINQ_MAX_PENDING_GROUP_RECORDS 4U
#define QLINQ_COALESCE_TINY_MAX_BYTES 160U
#define QLINQ_MAX_SUBBLOCKS_PER_FRAME 64U
#define QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES 8U
#define QLINQ_DEFAULT_SUBBLOCK_MAX_SYMBOLS 64U
#define QLINQ_RS_SUBBLOCK_MAX_SYMBOLS 48U
#define QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES 36U
#define QLINQ_DEFERRED_RETIRE_SLOTS 64U
#define QLINQ_DEFERRED_REPAIRS_INITIAL 64U
#define QLINQ_MAX_DEFERRED_REPAIRS 512U
#define QLINQ_MAX_COALESCED_SUBRECORDS 16U
#define QLINQ_PENDING_FRONTIER_SLOTS 64U
#define QLINQ_TRACK_GROUP_HISTORY 2U
#define QLINQ_GROUP_FLUSH_MS 3U
#define QLINQ_DEADLINE_DECODE_MARGIN_US UINT64_C(500)
#define QLINQ_FEC_FAST_NACK_MIN_DELAY_US UINT64_C(1000)
#define QLINQ_FEC_FAST_NACK_MAX_DELAY_US UINT64_C(4000)
#define QLINQ_FEC_REORDER_MAX_DELAY_US UINT64_C(50000)
#define QLINQ_FEC_REORDER_WINDOW_NS UINT64_C(2500000000)
#define QLINQ_FEC_MULTIPATH_SKEW_MAX_DELAY_US UINT64_C(100000)
#define QLINQ_LIMITER_PEER_REPAIR 0U
#define QLINQ_LIMITER_AGGREGATE_NACK 1U
#define QLINQ_LIMITER_AGGREGATE_REPAIR 2U

typedef struct {
  uint64_t group_id;
  uint64_t object_id;
  uint16_t final_k;
  bool group_end;
  bool open_block;
  bool explicit_unlimited;
  uint64_t expires_at_ns;
} transport_pending_frontier_t;
#define TRANSPORT_MAX_GROUP_BUCKETS 8U

typedef struct {
  uint64_t group_id;
  uint64_t first_object_id;
  uint64_t final_object_id;
} transport_deferred_retire_range_t;

typedef struct {
  bool active;
  bool has_objects;
  uint64_t group_id;
  uint64_t next_object_id;
  bool checkpoint_initialized;
  uint64_t last_checkpoint_object_id;
  bool window_deadline_tracked;
  bool window_has_unlimited;
  uint64_t window_max_expires_ns;
  bool has_closed_block;
  uint64_t last_closed_object_id;
  uint16_t last_closed_k;
  bool last_closed_explicit_unlimited;
  uint64_t last_closed_expires_ns;
  bool group_closed;
  bool subblocked_group;
} transport_track_group_slot_t;

typedef struct {
  moq_track_id_t track_id;
  bool active;
  bool finished;
  transport_track_group_slot_t groups[QLINQ_TRACK_GROUP_HISTORY];
  uint8_t active_group_slot;
  uint64_t max_seen_group_id;
  bool max_group_initialized;
  bool idle_frontier_pending;
  int64_t idle_frontier_due_ms;
  transport_pending_frontier_t pending_frontiers[QLINQ_PENDING_FRONTIER_SLOTS];
  uint8_t pending_frontier_head;
  uint8_t pending_frontier_count;
  transport_deferred_retire_range_t
      deferred_retires[QLINQ_DEFERRED_RETIRE_SLOTS];
  uint8_t deferred_retire_head;
  uint8_t deferred_retire_count;
  struct {
    bool active;
    uint64_t group_id;
    uint64_t frame_id;
    uint64_t cohort_id;
    qlinq_route_policy_t route_policy;
    size_t frame_size;
    size_t symbol_size;
    uint8_t subblock_count;
    uint8_t next_subblock;
    bool had_partial;
    bool explicit_unlimited;
    uint64_t origin_time_ns;
    uint64_t expires_at_ns;
  } subblock_resume;
} transport_fec_track_state_t;

static inline transport_track_group_slot_t *
transport_fec_track_active_group(transport_fec_track_state_t *ts) {
  return &ts->groups[ts->active_group_slot % QLINQ_TRACK_GROUP_HISTORY];
}

static inline const transport_track_group_slot_t *
transport_fec_track_active_group_const(const transport_fec_track_state_t *ts) {
  return &ts->groups[ts->active_group_slot % QLINQ_TRACK_GROUP_HISTORY];
}

static inline transport_track_group_slot_t *
transport_fec_track_find_group(transport_fec_track_state_t *ts,
                               uint64_t group_id) {
  if (!ts)
    return NULL;
  transport_track_group_slot_t *s =
      &ts->groups[group_id % QLINQ_TRACK_GROUP_HISTORY];
  return (s->active && s->group_id == group_id) ? s : NULL;
}

static inline const transport_track_group_slot_t *
transport_fec_track_find_group_const(const transport_fec_track_state_t *ts,
                                     uint64_t group_id) {
  if (!ts)
    return NULL;
  const transport_track_group_slot_t *s =
      &ts->groups[group_id % QLINQ_TRACK_GROUP_HISTORY];
  return (s->active && s->group_id == group_id) ? s : NULL;
}

typedef struct {
  size_t offset;
  size_t length;
  uint64_t expires_ns;
  bool explicit_unlimited;
} transport_pending_raw_record_t;

typedef struct {
  uint16_t len;
  uint8_t subrecords;
  uint8_t first_record;
  bool has_unlimited;
  bool explicit_unlimited;
  bool stamped;
  uint64_t expires_ns;
} transport_pending_group_row_t;

typedef struct {
  uint8_t *data;
  size_t size, capacity;
  uint8_t *raw_data;
  size_t raw_size, raw_capacity;
  transport_pending_raw_record_t raw_records[QLINQ_MAX_PENDING_GROUP_RECORDS];
  transport_pending_group_row_t rows[QLINQ_MAX_PENDING_GROUP_SYMBOLS];
  uint16_t symbol_count;
  uint16_t sealed_symbols;
  size_t row_stride;
  uint64_t group_id;
  uint64_t started_at_ms;
  uint64_t started_at_ns;
  uint64_t origin_time_ns;
  uint64_t min_expires_ns;
  uint64_t max_expires_ns;
  bool has_unlimited_record;
  bool has_explicit_unlimited_record;
  bool has_deadline_override;
  bool deadline_resolved;
  /* only timer-driven retries back off; explicit publication remains eager */
  int64_t flush_retry_at_ms;
  uint64_t flush_retry_cache_releases;
  moq_track_id_t track_id;
  qlinq_route_policy_t route_policy;
  uint8_t fec_bucket_class;
  uint64_t object_id;
  bool object_id_assigned;
  uint32_t record_count;
  size_t symbol_size; /* frozen once any recipient accepts this group */
  uint8_t priority;
  bool is_keyframe;
  bool open_emitted;
  bool pending;  /* Attempted bytes and identity stay fixed until completion. */
  bool retiring; /* Deadline expiry remains terminal across control retries. */
} transport_pending_group_t;

static inline bool
transport_group_matches_bucket(const transport_pending_group_t *group,
                               const qlinq_route_policy_t *policy,
                               uint8_t fec_bucket_class) {
  return group->fec_bucket_class == fec_bucket_class &&
         qlinq_route_policy_equal(&group->route_policy, policy);
}

typedef struct {
  moq_track_id_t track_id;
  qlinq_repair_policy_t config;
  qlinq_effective_repair_policy_t effective;
  qlinq_route_policy_t route_config;
  qlinq_route_policy_t route_effective;
  qlinq_group_policy_t group_config;
  qlinq_effective_group_policy_t group_effective;
  bool repair_active;
  bool route_active;
  bool group_active;
  bool active;
} transport_track_policy_t;

typedef enum {
  TRANSPORT_TRACK_SEND,
  TRANSPORT_TRACK_RECEIVE,
  TRANSPORT_TRACK_DIRECTIONS
} transport_track_direction_t;

/* logical local paths are shared by all peers; QUIC path IDs may differ */
typedef struct {
  int egress_id; /* bounded opaque incarnation used by retained egress */
  uint64_t drive_id;
  uint64_t incarnation;
  uint8_t uplink_id;
  bool restrict_egress;
  bool egress_confined;
  transport_t *owner;
  struct sockaddr_storage local_addr;
  socklen_t local_addr_len;
  uint32_t interface_index;
  char interface_name[64];
  uint64_t bytes_received;
  transport_egress_t egress;
  size_t remote_index;
  size_t configured_slot; /* slot + 1, zero for discovered paths */
  bool open_pending;
  uint64_t open_retry_at_ms;
} transport_local_path_t;

static inline transport_drive_path_t
transport_local_path_info(const transport_local_path_t *path) {
  transport_drive_path_t info = {.id = path->drive_id,
                                 .local = path->local_addr,
                                 .local_len = path->local_addr_len,
                                 .interface_index = path->interface_index,
                                 .uplink_id = path->uplink_id,
                                 .incarnation = path->incarnation,
                                 .restrict_egress = path->restrict_egress,
                                 .egress_confined = path->egress_confined};
  memcpy(info.interface_name, path->interface_name,
         sizeof(info.interface_name));
  return info;
}

typedef struct {
  path_state_t state;
  transport_path_measurement_t measurement;
  transport_path_budget_t budget;
  transport_owd_min_filter_t owd_filter;
  int64_t min_owd_ns;
  int64_t latest_owd_delta_ns;
  bool owd_initialized;
  size_t telemetry_path;
  fp_t latest_owd_fp;
  uint64_t owd_at_ns;
  uint64_t owd_sample_seq;
  uint64_t last_telemetry_s_ns;
  uint64_t next_telemetry_pong_ns;
  uint64_t true_rtt_us;
  uint64_t true_rtt_at_ns;
  uint64_t true_rtt_acked;
  uint64_t true_rtt_base_srtt_us;
  bool state_overridden;
} transport_conn_path_t;

#define TRANSPORT_RACK_RING_CAP 1024U

typedef struct {
  bool active;
  bool is_parity;
  uint64_t sub_id;
  uint16_t symbol_index;
  uint64_t token;
  uint64_t sub_generation;
  uint64_t group_id;
  uint64_t object_id;
} transport_rack_inflight_t;

/* Full fixed-capacity receive metadata, allocated on the first accepted data
 * datagram and retained until disconnect to preserve duplicate history. */
typedef struct {
  frame_assembler_t assemblers[TRANSPORT_HARD_MAX_ASSEMBLERS];
  size_t assembler_index;
  size_t assembler_limit;
  size_t assembler_count;
  uint64_t assembler_rx_rate;
  uint64_t assembler_rx_window_started_ms;
  size_t assembler_rx_window_bytes;
  uint64_t active_assemblers[(TRANSPORT_HARD_MAX_ASSEMBLERS + 63U) / 64U];
  uint16_t assembler_buckets[QLINQ_ASSEMBLER_BUCKETS];
  struct {
    bool active;
    uint64_t sub_id;
    uint64_t generation;
    uint64_t group_id;
    uint64_t frame_id;
    uint8_t subblock_count;
    uint8_t received_subblocks;
    uint8_t priority;
    bool is_keyframe;
    bool has_playout_deadline;
    uint64_t playout_expires_ns;
    int64_t last_activity_ms;
    size_t total_bytes;
    uint8_t *slices[QLINQ_MAX_SUBBLOCKS_PER_FRAME];
    size_t slice_lens[QLINQ_MAX_SUBBLOCKS_PER_FRAME];
  } subblock_frames[QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES];
  struct {
    bool active;
    uint64_t sub_id;
    uint64_t generation;
    uint64_t group_id;
    uint64_t frame_id;
  } completed_frames[64];
  size_t completed_frame_cursor;
} transport_receive_state_t;

struct transport_t {
  /* only internal bridge sends install an attempt for the duration of a call */
  transport_publication_attempt_t *publication_attempt;
  transport_drive_host_t drive_host;
  bool host_callback_active, turn_active;
  void *host_context; /* optional owner of the public polling wrapper */
  void (*host_dispose)(void *);
  uint64_t drive_now_ns, next_drive_id, last_egress_flush_ns;
  uint64_t rx_last_drain_ns, rx_poll_enter_ns, rx_poll_return_ns, rx_stall_ns;
  quicly_now_t driver_quic_now;
  ptls_get_time_t driver_tls_now;
  transport_callback_t callback;
  void *user_data;
  qlinq_log_callback_t log_callback;
  void *log_user_data;
  transport_interface_callback_t interface_callback;
  void *interface_user_data;
  transport_track_admission_callback_t track_admission_callback;
  void *track_admission_user_data;
  bool has_scheduler_ops;
  qlinq_scheduler_ops_t scheduler_ops;
  char scheduler_name[64];
  void *scheduler_user_data;
  qlinq_endpoint_t *scheduler_endpoint;
  bool *scheduler_external_active;
  bool scheduler_callback_active;
  uint64_t next_work_id;
  bool is_server;
  bool shutting_down;
  bool reconnect_enabled;
  bool reconnect_in_progress;
  uint32_t reconnect_initial_delay_ms;
  uint32_t reconnect_max_delay_ms;
  uint32_t reconnect_current_delay_ms;
  int64_t reconnect_at_ms;
  char server_name[256];
  transport_local_path_t sockets[TRANSPORT_MAX_PATHS];
  size_t socket_count;
  uint16_t bind_port; /* Stable while all local interfaces are unavailable. */
  struct sockaddr_storage configured_bind_addrs[TRANSPORT_MAX_PATHS];
  size_t num_configured_bind_addrs;
  char configured_bind_interface_names[TRANSPORT_MAX_PATHS][64];
  char path_interface_names[TRANSPORT_MAX_PATHS][64];
  size_t num_path_interface_names;
  uint64_t topology_generation;
  qlinq_limits_t limits;
  bool auto_repair_request_limit;
  bool auto_aggregate_nack_limit;
  bool auto_aggregate_repair_limit;
  size_t configured_repair_request_limit;
  size_t configured_aggregate_nack_limit;
  size_t configured_aggregate_repair_limit;
  transport_stats_t stats;
  atomic_uint_fast64_t cross_thread_violations;
  pthread_t owner_thread;
  bool tick_active;
  bool log_callback_active;
  bool interface_callback_active;
  bool track_admission_callback_active;
  bool send_backlog;
  size_t callback_depth;

  struct sockaddr_storage remote_addrs[TRANSPORT_MAX_PATHS];
  size_t num_remote_addrs;
  quicly_context_t quic_ctx;
  ptls_context_t tls_ctx;
  const transport_protocol_ops_t *protocol_ops;
  char moq_session_path[256];
  moq_track_id_t pub_tracks[TRANSPORT_HARD_MAX_SUBSCRIPTIONS];
  size_t pub_track_count;
  bool lite_pending_track_info;
  struct {
    bool active;
    char name[64];
    uint64_t group_id;
    uint64_t next_frame_index;
    uint64_t last_timestamp;
  } lite_track_pos[TRANSPORT_HARD_MAX_SUBSCRIPTIONS];
  struct {
    bool active;
    char *prefix;
    size_t prefix_len;
  } lite_watch_prefixes[32];
  size_t lite_watch_prefix_count;
  ptls_on_client_hello_t alpn_client_hello;
  ptls_iovec_t offered_alpn;
  qlinq_tls_group_policy_t tls_group_policy;
  bool tls_hybrid_available;
  const char *tls_hybrid_reason; /* static, never a secret */
  ptls_key_exchange_algorithm_t *tls_key_exchanges[3];
  ptls_openssl_sign_certificate_t sign_cert;
  quicly_cid_plaintext_t next_cid;

  uint64_t last_pathflow_update;
  uint32_t path_probe_interval_ms;
  uint8_t max_active_paths;
  bool sbd_disabled;
  transport_conn_t **conns;
  size_t conn_count;
  uint32_t next_conn_id;
  transport_conn_t *client_conn;
  transport_conn_t *connection_cache[QLINQ_CONNECTION_CACHE_SLOTS];

  quicly_stream_open_t stream_open;
  struct {
    ptls_openssl_override_verify_certificate_t callback;
    uint8_t digest[32];
    bool has_pin;
  } peer_pin;
  ptls_openssl_verify_certificate_t verifier;
  bool verifier_initialized;
  quicly_receive_datagram_frame_t receive_datagram;
#if QUICLY_HAVE_FLEXICAST
  quicly_receive_flexicast_frame_t receive_flexicast;
  quicly_receive_flexicast_ack_t receive_flexicast_ack;
#endif

  transport_sent_cache_t sent_cache;
  qlinq_repair_mode_t repair_mode;
  qlinq_repair_policy_t repair_policy_config;
  qlinq_effective_repair_policy_t repair_policy;
  qlinq_group_delivery_config_t group_policy_legacy;
  qlinq_group_policy_t group_policy_configured;
  qlinq_group_policy_t group_policy_config;
  qlinq_effective_group_policy_t group_policy;
  qlinq_route_policy_t route_policy;
  qlinq_uplink_policy_t uplink_policies[TRANSPORT_MAX_PATHS];
  transport_rate_bucket_t uplink_rate_buckets[TRANSPORT_MAX_PATHS];
  transport_track_policy_t track_policies[TRANSPORT_TRACK_DIRECTIONS]
                                         [TRANSPORT_HARD_MAX_SUBSCRIPTIONS];
  transport_repair_limiter_t aggregate_repair_limiter;
  transport_repair_limiter_t aggregate_nack_limiter;
  int64_t aggregate_nack_retry_at_ms;
  size_t recovery_conn_cursor;
  uint32_t fec_assembler_timeout_ms;
  uint16_t subblock_max_source_symbols;
  uint16_t fec_track_high_water;
  uint64_t next_subblock_cohort_id;
  uint8_t simulated_loss_rate;
  uint8_t simulated_flexicast_feedback_loss_rate;
  uint16_t track_policy_count[TRANSPORT_TRACK_DIRECTIONS];
  arena_t arena;
  transport_slab_pool_t dgram_pool;
  uint8_t send_buffer[64 * 1500];

  union {
    transport_pending_group_t pending_group;
    transport_pending_group_t pending_groups[TRANSPORT_MAX_GROUP_BUCKETS];
  };
  transport_fec_track_state_t fec_tracks[TRANSPORT_HARD_MAX_SUBSCRIPTIONS];

  transport_fec_cache_t fec_cache;
  size_t assembler_memory_bytes;
  size_t assembler_peak_memory_bytes;
  size_t assembler_pool_bytes;
  uint8_t *delivery_buffer;
  size_t delivery_buffer_capacity;
  uint64_t interface_generation;
  transport_flexicast_registry_t flexicast;
  bool flexicast_enabled;
  uint64_t flexicast_cc_startup_rate;
  uint64_t flexicast_cc_minimum_rate;
  uint64_t flexicast_cc_maximum_rate;
  uint64_t flexicast_cc_aggregate_rate_limit;
  uint32_t flexicast_cc_feedback_timeout_ms;
  bool flexicast_native_source;
  bool flexicast_interface_down;
  int flexicast_fds[2]; /* IPv4, IPv6 */
  uint16_t flexicast_receive_ports[2];
  struct sockaddr_storage flexicast_group_addr;
  int flexicast_interface_family;
  struct in_addr flexicast_interface_v4;
  struct in6_addr flexicast_interface_v6;
  uint32_t flexicast_interface_index;
  bool flexicast_interface_set;
};

static inline qlinq_uplink_policy_t
transport_socket_uplink_policy(const transport_t *t,
                               const transport_local_path_t *socket) {
  if (!t || !socket || socket->uplink_id >= TRANSPORT_MAX_PATHS)
    return (qlinq_uplink_policy_t){0};
  return t->uplink_policies[socket->uplink_id];
}

typedef struct {
  uint64_t work_id;
  uint64_t socket_incarnation;
  uint8_t uplink_id;
  qlinq_scheduler_reason_t reason;
  size_t bytes;
  qlinq_route_policy_t route_policy;
  bool active;
} transport_queued_datagram_meta_t;

typedef enum {
  TRANSPORT_DGRAM_DISPOSABLE_DELTA = QLINQ_IMPORTANCE_DISPOSABLE_DELTA,
  TRANSPORT_DGRAM_STANDARD = QLINQ_IMPORTANCE_STANDARD,
  TRANSPORT_DGRAM_KEYFRAME_AUDIO = QLINQ_IMPORTANCE_KEYFRAME_AUDIO,
  TRANSPORT_DGRAM_URGENT_REPAIR = QLINQ_IMPORTANCE_URGENT_REPAIR,
  TRANSPORT_DGRAM_CRITICAL_CONTROL,
} transport_dgram_class_t;

/* entries stay owned by qlinq until quicly commits the packet */
typedef struct {
  transport_queued_datagram_meta_t meta;
  transport_deadline_meta_t deadline;
  uint64_t token;
  uint64_t sub_generation;
  uint8_t *data;
  size_t quic_path;
  int64_t drr_charge;
  uint16_t len;
  uint8_t imp_streak, edf_streak; /* next on peek, previous while in flight */
  bool in_flight_pkt;
  bool is_fec;
  bool has_sub_generation;
  bool no_gso;
} transport_staged_dgram_t;

typedef struct {
  bool rateless;
  bool whole_object;
  bool from_rack;
  bool exhausted_counted;
  uint64_t sub_id;
  uint64_t sub_generation;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t missing_count;
  uint16_t missing[TRANSPORT_REPAIR_MAX_SYMBOLS];
} transport_deferred_repair_t;

typedef struct {
  transport_owd_min_filter_t owd_filter;
  uint64_t reply_at_ns;
  int64_t latest_rx_delta_ns;
  uint64_t latest_rx_delta_at_ns;
  uint64_t latest_rel_owd_us;
  uint64_t owd_rtt_probe_ns;
  uint64_t true_rtt_us;
  uint64_t true_rtt_at_ns;
  uint64_t true_rtt_acked;
  uint64_t true_rtt_base_srtt_us;
  /* per-path reordering delay tracker (2-bucket windowed max) */
  uint64_t reorder_max_send_ns;
  uint64_t reorder_max_send_recv_ns;
  uint64_t reorder_cur_peak_us;
  uint64_t reorder_prev_peak_us;
  uint64_t reorder_window_start_ns;
} transport_rx_path_telemetry_t;

static inline uint64_t transport_rx_reorder_obs_ns(const transport_t *t,
                                                   uint64_t now_ns) {
  if (!t || t->rx_stall_ns == 0)
    return now_ns;
  return now_ns > t->rx_stall_ns ? now_ns - t->rx_stall_ns : 0;
}

static inline void
transport_rx_reorder_observe(transport_rx_path_telemetry_t *rx,
                             uint64_t delay_us, uint64_t now_ns) {
  if (!rx || delay_us == 0 || now_ns == 0)
    return;
  if (delay_us > QLINQ_FEC_REORDER_MAX_DELAY_US)
    delay_us = QLINQ_FEC_REORDER_MAX_DELAY_US;
  if (rx->reorder_window_start_ns == 0 ||
      now_ns < rx->reorder_window_start_ns) {
    rx->reorder_window_start_ns = now_ns;
    rx->reorder_prev_peak_us = 0;
    rx->reorder_cur_peak_us = delay_us;
    return;
  }
  uint64_t elapsed = now_ns - rx->reorder_window_start_ns;
  if (elapsed >= QLINQ_FEC_REORDER_WINDOW_NS * 2U) {
    rx->reorder_window_start_ns = now_ns;
    rx->reorder_prev_peak_us = 0;
    rx->reorder_cur_peak_us = delay_us;
    return;
  }
  if (elapsed >= QLINQ_FEC_REORDER_WINDOW_NS) {
    rx->reorder_window_start_ns = now_ns;
    rx->reorder_prev_peak_us = rx->reorder_cur_peak_us;
    rx->reorder_cur_peak_us = delay_us;
    return;
  }
  if (delay_us > rx->reorder_cur_peak_us)
    rx->reorder_cur_peak_us = delay_us;
}

static inline uint64_t
transport_rx_reorder_window_us(const transport_rx_path_telemetry_t *rx,
                               uint64_t now_ns) {
  if (!rx || rx->reorder_window_start_ns == 0 ||
      now_ns < rx->reorder_window_start_ns)
    return 0;
  uint64_t elapsed = now_ns - rx->reorder_window_start_ns;
  if (elapsed >= QLINQ_FEC_REORDER_WINDOW_NS * 2U)
    return 0;
  if (elapsed >= QLINQ_FEC_REORDER_WINDOW_NS)
    return rx->reorder_cur_peak_us;
  return rx->reorder_cur_peak_us > rx->reorder_prev_peak_us
             ? rx->reorder_cur_peak_us
             : rx->reorder_prev_peak_us;
}

static inline uint64_t
transport_rx_reorder_grace_us(const transport_rx_path_telemetry_t *rx,
                              uint64_t now_ns) {
  uint64_t peak = transport_rx_reorder_window_us(rx, now_ns);
  if (peak == 0)
    return 0;
  uint64_t grace = peak + peak / 4U + UINT64_C(1000);
  return grace > QLINQ_FEC_REORDER_MAX_DELAY_US ? QLINQ_FEC_REORDER_MAX_DELAY_US
                                                : grace;
}

typedef struct {
  uint64_t last_ms;
  uint64_t consumed_low_ms, consumed_high_ms;
  uint8_t score;
  uint8_t demote_streak;
} transport_sbd_pair_t;

#define TRANSPORT_SBD_PAIR_COUNT                                               \
  (TRANSPORT_MAX_SEND_PATHS * (TRANSPORT_MAX_SEND_PATHS - 1) / 2)

struct transport_conn_t {
  transport_t *transport;
  quicly_conn_t *quic;
  uint32_t id;
  transport_subscription_table_t send_subscriptions;
  transport_subscription_table_t receive_subscriptions;
  bool quic_ready;
  bool handshake_confirmed;
  bool hello_sent;
  bool hello_received;
  bool protocol_ready;
  bool connected_emitted;
  bool authenticated;
  qlinq_tls_info_t tls;
  bool tls_logged;
  bool tls_deferred;
  quicly_stream_t *tls_deferred_head;
  size_t tls_deferred_bytes;
  bool has_pinned_open_paths[TRANSPORT_MAX_GROUP_BUCKETS];
  uint8_t pinned_open_quic_paths[TRANSPORT_MAX_GROUP_BUCKETS];
  union {
    bool fec_group_delivered; /* peer accepted current grouped object */
    bool fec_groups_delivered[TRANSPORT_MAX_GROUP_BUCKETS];
  };
  union {
    uint16_t fec_block_symbols_sent;
    uint16_t fec_blocks_symbols_sent[TRANSPORT_MAX_GROUP_BUCKETS];
  };
  union {
    uint16_t fec_block_total_planned;
    uint16_t fec_blocks_total_planned[TRANSPORT_MAX_GROUP_BUCKETS];
  };
  uint32_t peer_capabilities;
  qlinq_limits_t negotiated_limits;
  uint64_t stream_frames_received;
  uint64_t datagrams_received;
  uint64_t malformed_datagrams;
  transport_rx_path_telemetry_t rx_telemetry[TRANSPORT_MAX_QUIC_PATHS];
  transport_owd_min_filter_t rx_flexicast_owd_filter;
  bool active_rx_valid;
  size_t active_rx_quic_path;
  const struct sockaddr *active_rx_local;
  const struct sockaddr *active_rx_remote;

  quicly_stream_t *stream;
  quicly_stream_t *control_streams;
  void *proto_state;
  transport_receive_state_t *receive;
  transport_conn_path_t paths[TRANSPORT_MAX_PATHS];
  transport_conn_path_t native_paths[TRANSPORT_MAX_SEND_PATHS];
  transport_path_mask_t active_path_mask;
  transport_path_mask_t standby_path_mask;
  bool active_set_initialized;
  uint8_t standby_probe_cursor;
  transport_sched_path_t sched_paths[TRANSPORT_MAX_SEND_PATHS];
  transport_sbd_pair_t
      sbd_pairs[TRANSPORT_SBD_PAIR_COUNT ? TRANSPORT_SBD_PAIR_COUNT : 1];
  transport_probe_state_t path_probes[TRANSPORT_MAX_QUIC_PATHS];
  uint64_t admission_retry_at_ns;
  uint64_t rate_retry_at_ns;
  uint64_t abandoned_interface_generation;
  size_t round_robin_path;
  size_t feedback_path;
  /* owned QUIC slots refreshed once per service pass, not per packet batch */
  transport_path_mask_t scheduler_paths;
  uint8_t scheduler_sockets[TRANSPORT_MAX_QUIC_PATHS];
  int64_t scheduler_retry_at_ms;
  bool scheduler_retry_pending;
  bool current_send_in_progress;
  size_t current_send_path;
  uint8_t current_send_uplink_id;
  bool current_send_egress_confined;
  bool current_send_allow_app_streams;
  quicly_stream_t *current_send_selected_stream;
  transport_egress_meta_t pending_send_meta;
  transport_egress_meta_t *packet_meta;
  size_t packet_meta_count;
  struct {
    struct sockaddr_storage addr;
    uint32_t ifindex;
  } local_ifindex_cache[TRANSPORT_MAX_PATHS];
  transport_repair_limiter_t repair_request_limiter;
  transport_repair_limiter_t nack_request_limiter;
  bool cc_state_initialized;
  bool was_cc_limited;
  bool ecn_baseline_init;
  uint64_t last_ecn_total;
  uint64_t last_ecn_ce;
  uint64_t ecn_prev_acked[TRANSPORT_MAX_SEND_PATHS];
  bool ecn_prev_live[TRANSPORT_MAX_SEND_PATHS];
  /* positive bytes let DATAGRAM run alongside a writable STREAM */
  int64_t dgram_drr_deficit;
  transport_staged_dgram_t *dgram_stage;
  size_t dgram_stage_head;
  size_t dgram_stage_count;
  size_t dgram_stage_last_peek;
  size_t dgram_finite_count;
  uint16_t dgram_stage_path_counts[TRANSPORT_MAX_QUIC_PATHS];
  uint16_t dgram_stage_class_counts[TRANSPORT_MAX_QUIC_PATHS][5];
  uint8_t dgram_stage_imp_streak[TRANSPORT_MAX_QUIC_PATHS];
  uint8_t dgram_stage_edf_streak[TRANSPORT_MAX_QUIC_PATHS];
  uint64_t next_dgram_token;
  transport_rack_inflight_t rack_ring[TRANSPORT_RACK_RING_CAP];
  uint16_t rack_ring_active_count;
  /* entries away from their hash slot; zero permits constant-time erase */
  uint16_t rack_ring_displaced_count;
  transport_deferred_repair_t *deferred_repairs;
  size_t deferred_repair_head;
  size_t deferred_repair_count;
  size_t deferred_repair_capacity;
  bool batch_disable_gso;
#if QUICLY_HAVE_FLEXICAST
  quicly_flexicast_receiver_t *fc_receiver;
#endif
};

_Static_assert(TRANSPORT_MAX_PATHS <= UINT8_MAX,
               "scheduler socket index must fit uint8_t");
_Static_assert((TRANSPORT_RACK_RING_CAP & (TRANSPORT_RACK_RING_CAP - 1U)) == 0,
               "rack ring capacity must be a power of two");
_Static_assert(TRANSPORT_RACK_RING_CAP <= UINT16_MAX,
               "rack ring capacity must fit uint16_t");

/* each distinct pair appears once, grouped by its higher native path index */
static inline transport_sbd_pair_t *transport_sbd_pair(transport_conn_t *conn,
                                                       size_t a, size_t b) {
  size_t high = a > b ? a : b;
  size_t low = a < b ? a : b;
  return &conn->sbd_pairs[high * (high - 1) / 2 + low];
}

static inline size_t
transport_conn_slot_owner(const transport_conn_path_t *slot) {
  if (slot->measurement.initialized)
    return slot->measurement.quic_path;
  if (slot->owd_initialized)
    return slot->telemetry_path;
  return SIZE_MAX;
}

static inline size_t transport_socket_for_source(const transport_t *t,
                                                 const struct sockaddr *src) {
  return (!t || t->socket_count == 0)
             ? SIZE_MAX
             : transport_path_socket_for_source_strided(
                   &t->sockets[0].local_addr, t->socket_count,
                   sizeof(t->sockets[0]), src);
}

static inline bool
transport_conn_has_multiple_paths(const transport_conn_t *conn) {
  if (!conn || !conn->quic)
    return false;
  if (transport_path_mask_has_multiple(&conn->scheduler_paths)) {
    size_t live = 0;
    for (size_t p = transport_path_mask_next(&conn->scheduler_paths, 0);
         p != SIZE_MAX;
         p = transport_path_mask_next(&conn->scheduler_paths, p + 1U)) {
      if (quicly_is_path_available(conn->quic, p) && ++live > 1U)
        return true;
    }
    return false;
  }
  if (!transport_path_mask_empty(&conn->scheduler_paths) ||
      !quicly_is_multipath(conn->quic))
    return false;
  size_t avail = 0;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    if (quicly_is_path_available(conn->quic, p) && ++avail > 1U)
      return true;
  }
  return false;
}

/* failover suspect avoidance only applies when multiple paths exist */
static inline bool
transport_conn_path_is_suspect(const transport_conn_t *conn,
                               const quicly_path_stats_t *stats) {
  return transport_path_is_suspect(stats) &&
         transport_conn_has_multiple_paths(conn);
}

static inline bool transport_conn_resolve_quic_path(
    const transport_t *t, const transport_conn_t *conn, size_t quic_path,
    bool require_healthy, quicly_path_stats_t *out_stats,
    size_t *out_physical) {
  if (!t || !conn || !conn->quic)
    return false;
  if (require_healthy && !quicly_is_path_available(conn->quic, quic_path))
    return false;
  quicly_path_stats_t stats;
  if (quicly_get_path_stats(conn->quic, quic_path, &stats) != 0 ||
      stats.abandoned ||
      (require_healthy && transport_conn_path_is_suspect(conn, &stats)))
    return false;
  size_t phys = transport_socket_for_source(t, &stats.local.sa);
  if (phys >= t->socket_count)
    return false;
  if (out_stats)
    *out_stats = stats;
  if (out_physical)
    *out_physical = phys;
  return true;
}

#define QLINQ_TELEMETRY_MIN_AGE_NS UINT64_C(250000000)
#define QLINQ_TELEMETRY_MAX_AGE_NS UINT64_C(1000000000)

static inline uint64_t
transport_telemetry_max_age_ns(const quicly_path_stats_t *stats) {
  uint64_t base_us = stats ? transport_path_min_rtt_us(stats) : 0U;
  if (base_us == 0U && stats)
    base_us = transport_path_smoothed_rtt_us(stats);
  uint64_t scaled_ns = base_us > UINT64_MAX / UINT64_C(4000)
                           ? QLINQ_TELEMETRY_MAX_AGE_NS
                           : base_us * UINT64_C(4000);
  if (scaled_ns < QLINQ_TELEMETRY_MIN_AGE_NS)
    return QLINQ_TELEMETRY_MIN_AGE_NS;
  if (scaled_ns > QLINQ_TELEMETRY_MAX_AGE_NS)
    return QLINQ_TELEMETRY_MAX_AGE_NS;
  return scaled_ns;
}

static inline fp_t
transport_slot_relative_owd_fp(const transport_conn_path_t *slot,
                               size_t quic_path, uint64_t now_ns,
                               const quicly_path_stats_t *stats) {
  if (!slot || !slot->owd_initialized || slot->telemetry_path != quic_path ||
      slot->owd_at_ns == 0 || now_ns < slot->owd_at_ns ||
      now_ns - slot->owd_at_ns > transport_telemetry_max_age_ns(stats))
    return 0;
  return slot->latest_owd_fp;
}

static inline transport_conn_path_t *
transport_conn_slot_for_native(transport_conn_t *conn, size_t physical,
                               size_t native) {
  /* migration candidates have no application scheduling history */
  if (native >= TRANSPORT_MAX_SEND_PATHS)
    return NULL;
  if (conn->native_paths[native].state_overridden)
    return &conn->native_paths[native];
  transport_conn_path_t *primary = &conn->paths[physical];
  if (primary->state_overridden)
    return primary;
  size_t owner = SIZE_MAX;
  for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
    size_t owner_phys;
    if (transport_conn_resolve_quic_path(conn->transport, conn, p, true, NULL,
                                         &owner_phys) &&
        owner_phys == physical) {
      owner = p;
      break;
    }
  }
  if (owner == SIZE_MAX) {
    size_t current = transport_conn_slot_owner(primary);
    if (current == native ||
        (current == SIZE_MAX &&
         transport_conn_slot_owner(&conn->native_paths[native]) != native))
      return primary;
    return &conn->native_paths[native];
  }
  /* preserve both siblings' independent history across shared-socket failover
   */
  size_t prev = transport_conn_slot_owner(primary);
  if (prev != SIZE_MAX && prev != owner) {
    if (prev < TRANSPORT_MAX_SEND_PATHS &&
        !conn->native_paths[prev].state_overridden &&
        transport_conn_slot_owner(&conn->native_paths[prev]) == SIZE_MAX) {
      size_t prev_phys;
      if (transport_conn_resolve_quic_path(conn->transport, conn, prev, false,
                                           NULL, &prev_phys) &&
          prev_phys == physical)
        conn->native_paths[prev] = *primary;
    }
    *primary = (transport_conn_path_t){0};
  }
  if (owner < TRANSPORT_MAX_SEND_PATHS &&
      !conn->native_paths[owner].state_overridden &&
      transport_conn_slot_owner(&conn->native_paths[owner]) == owner) {
    *primary = conn->native_paths[owner];
    conn->native_paths[owner] = (transport_conn_path_t){0};
  }
  return owner == native ? primary : &conn->native_paths[native];
}

static inline size_t transport_connection_count(const transport_t *t) {
  return t->is_server ? t->conn_count : (t->client_conn ? 1U : 0U);
}

static inline transport_conn_t *transport_connection_at(const transport_t *t,
                                                        size_t index) {
  return t->is_server ? t->conns[index] : t->client_conn;
}

/* Master identity is stable across path changes and CID rotation. A cache hit
 * is only a routing hint: the caller must still call quicly_is_destination and
 * quicly_receive. Never use these unauthenticated fields as peer identity. */
static inline transport_conn_t *
transport_connection_cache_find(transport_t *t,
                                const quicly_cid_plaintext_t *cid) {
  transport_conn_t *conn =
      t->connection_cache[cid->master_id % QLINQ_CONNECTION_CACHE_SLOTS];
  if (!conn)
    return NULL;
  const quicly_cid_plaintext_t *master = quicly_get_master_id(conn->quic);
  return master->master_id == cid->master_id &&
                 master->thread_id == cid->thread_id &&
                 master->node_id == cid->node_id
             ? conn
             : NULL;
}

static inline void transport_connection_cache_remember(transport_t *t,
                                                       transport_conn_t *conn) {
  const quicly_cid_plaintext_t *cid = quicly_get_master_id(conn->quic);
  t->connection_cache[cid->master_id % QLINQ_CONNECTION_CACHE_SLOTS] = conn;
}

static inline void transport_connection_cache_forget(transport_t *t,
                                                     transport_conn_t *conn) {
  const quicly_cid_plaintext_t *cid = quicly_get_master_id(conn->quic);
  size_t slot = cid->master_id % QLINQ_CONNECTION_CACHE_SLOTS;
  if (t->connection_cache[slot] == conn)
    t->connection_cache[slot] = NULL;
}

/* state exists only while its subscription id is active */
static inline transport_object_gap_state_t *
transport_object_gap(const transport_conn_t *conn, uint64_t sub_id) {
  transport_subscription_state_t *state =
      transport_subscriptions_get_state(&conn->receive_subscriptions, sub_id);
  return state ? &state->object_gap : NULL;
}

static inline transport_checkpoint_ack_state_t *
transport_checkpoint_ack(const transport_conn_t *conn, uint64_t sub_id) {
  transport_subscription_state_t *state =
      transport_subscriptions_get_state(&conn->send_subscriptions, sub_id);
  return state ? &state->checkpoint_ack : NULL;
}

static inline uint64_t
transport_update_true_rtt_ewma(uint64_t prev_us, uint64_t prev_at_ns,
                               uint64_t sample_us, uint64_t now_ns,
                               const quicly_path_stats_t *stats) {
  if (prev_us == 0 || prev_at_ns == 0 || now_ns < prev_at_ns ||
      now_ns - prev_at_ns > transport_telemetry_max_age_ns(stats))
    return sample_us;
  if (sample_us * 4U <= prev_us * 3U)
    return sample_us;
  if (sample_us < prev_us)
    return (prev_us + sample_us) / 2U;
  return (prev_us * 3U + sample_us) / 4U;
}

static inline uint64_t
transport_effective_true_rtt_us(uint64_t true_rtt_us, uint64_t true_rtt_at_ns,
                                uint64_t true_rtt_acked,
                                uint64_t true_rtt_base_srtt_us, uint64_t now_ns,
                                const quicly_path_stats_t *stats) {
  uint64_t quic_srtt_us = stats ? transport_path_smoothed_rtt_us(stats) : 0U;
  if (true_rtt_us == 0 || true_rtt_at_ns == 0 || now_ns < true_rtt_at_ns ||
      now_ns - true_rtt_at_ns > transport_telemetry_max_age_ns(stats))
    return quic_srtt_us;
  if (stats && stats->acked > true_rtt_acked && quic_srtt_us > 0) {
    if (quic_srtt_us < true_rtt_us)
      return quic_srtt_us;
    uint64_t min_us = transport_path_min_rtt_us(stats);
    uint64_t latest_us =
        (isfinite(stats->rtt.latest) && stats->rtt.latest > 0.0f)
            ? (uint64_t)((double)stats->rtt.latest * 1000.0 + 0.5)
            : 0U;
    if (true_rtt_base_srtt_us > 0 && quic_srtt_us > true_rtt_base_srtt_us) {
      uint64_t delta_us = quic_srtt_us - true_rtt_base_srtt_us;
      uint64_t adj_us = delta_us > UINT64_MAX - true_rtt_us
                            ? UINT64_MAX
                            : true_rtt_us + delta_us;
      return (latest_us > min_us + UINT64_C(25000) && quic_srtt_us > adj_us)
                 ? quic_srtt_us
                 : adj_us;
    }
    if (latest_us > min_us + UINT64_C(25000) && quic_srtt_us > true_rtt_us)
      return quic_srtt_us;
  } else if (quic_srtt_us > 0 && quic_srtt_us < true_rtt_us) {
    return quic_srtt_us;
  }
  return true_rtt_us;
}

static inline uint64_t
transport_effective_rx_true_rtt_us(const transport_rx_path_telemetry_t *rx,
                                   uint64_t now_ns,
                                   const quicly_path_stats_t *stats) {
  if (!rx)
    return stats ? transport_path_smoothed_rtt_us(stats) : 0U;
  return transport_effective_true_rtt_us(
      rx->true_rtt_us, rx->true_rtt_at_ns, rx->true_rtt_acked,
      rx->true_rtt_base_srtt_us, now_ns, stats);
}

static inline uint64_t
transport_effective_tx_true_rtt_us(const transport_conn_path_t *slot,
                                   uint64_t now_ns,
                                   const quicly_path_stats_t *stats) {
  if (!slot)
    return stats ? transport_path_smoothed_rtt_us(stats) : 0U;
  return transport_effective_true_rtt_us(
      slot->true_rtt_us, slot->true_rtt_at_ns, slot->true_rtt_acked,
      slot->true_rtt_base_srtt_us, now_ns, stats);
}

static inline bool transport_simulated_loss(transport_t *t, uint8_t rate) {
  if (rate == 0)
    return false;
  uint32_t sample = 0;
  t->tls_ctx.random_bytes(&sample, sizeof(sample));
  return (sample % 100U) < rate;
}

typedef struct {
  uint32_t index;
  char name[64];
  struct sockaddr_storage addr;
  socklen_t addr_len;
  int is_added;
} transport_interface_event_t;
bool transport_is_configured_address(const transport_t *,
                                     const struct sockaddr_storage *);
uint8_t transport_resolve_uplink_id(const transport_t *t, const char *name);
uint32_t transport_configured_uplink_mask(const transport_t *t);
uint32_t transport_active_uplink_mask(const transport_t *t);
const char *transport_engine_open_path(transport_t *, transport_local_path_t *);
bool transport_drive_input_pending(transport_t *t);
bool transport_engine_begin_turn(transport_t *t);
void transport_engine_end_turn(transport_t *t);
bool transport_pump_tx(transport_t *t);
uint64_t transport_now_ns(const transport_t *t);
uint64_t transport_sample_now_ns(const transport_t *t);
int64_t transport_now_ms(const transport_t *t);
static inline void transport_conn_path_latency_us(
    const transport_t *t, transport_conn_t *conn, size_t physical,
    size_t quic_path, const quicly_path_stats_t *stats, uint64_t *out_owd_us,
    uint64_t *out_srtt_us, uint64_t *out_rttvar_us) {
  const transport_conn_path_t *slot =
      (t && conn && physical < t->socket_count &&
       quic_path < TRANSPORT_MAX_SEND_PATHS)
          ? transport_conn_slot_for_native(conn, physical, quic_path)
          : NULL;
  uint64_t owd_us = 0, srtt_us = 0, rttvar_us = 0;
  if (slot && slot->state_overridden) {
    owd_us = fp_to_us(slot->state.l_ewma);
    srtt_us = owd_us * 2U;
    rttvar_us = QLINQ_FEC_FAST_NACK_MIN_DELAY_US;
  } else if (stats) {
    uint64_t now_ns = t ? transport_now_ns(t) : 0U;
    bool has_owd =
        slot && slot->owd_initialized && slot->telemetry_path == quic_path;
    srtt_us = (has_owd && t)
                  ? transport_effective_tx_true_rtt_us(slot, now_ns, stats)
                  : transport_path_smoothed_rtt_us(stats);
    fp_t rel_owd_fp =
        t ? transport_slot_relative_owd_fp(slot, quic_path, now_ns, stats) : 0;
    uint64_t rel_owd_us = fp_to_us(rel_owd_fp);
    uint64_t min_rtt_us = transport_path_min_rtt_us(stats);
    uint64_t base_rtt_us =
        (min_rtt_us > 0U && min_rtt_us < srtt_us) ? min_rtt_us : srtt_us;
    uint64_t half_base_us = base_rtt_us / 2U;
    uint64_t base_owd_us = rel_owd_us > UINT64_MAX - half_base_us
                               ? UINT64_MAX
                               : half_base_us + rel_owd_us;
    uint64_t half_srtt_us = srtt_us / 2U;
    owd_us = base_owd_us > half_srtt_us ? base_owd_us : half_srtt_us;
    rttvar_us = transport_path_rtt_var_us(stats);
  }
  if (out_owd_us)
    *out_owd_us = owd_us;
  if (out_srtt_us)
    *out_srtt_us = srtt_us;
  if (out_rttvar_us)
    *out_rttvar_us = rttvar_us;
}
void transport_retire_incomplete_assembler(transport_conn_t *conn,
                                           frame_assembler_t *asm_slot,
                                           bool allow_wire_retire,
                                           bool playout_expired, int64_t now_ms,
                                           bool release_buffers);
size_t transport_effective_repair_limit(const transport_t *t,
                                        const transport_conn_t *conn,
                                        uint8_t kind);
void transport_drive_setup_clocks(transport_t *t);
uint64_t transport_get_monotonic_ns(void);
bool transport_owner_ok(transport_t *t);
bool transport_authorize_track_subscription(transport_t *t,
                                            transport_conn_t *conn,
                                            const moq_track_id_t *track_id);
void transport_receive_subscription_cleanup(
    transport_t *t, transport_conn_t *conn, uint64_t sub_id,
    const moq_track_id_t *subscribed_track);
void transport_emit_event(transport_t *t, const transport_event_t *event);
void transport_log(transport_t *t, qlinq_log_level_t level,
                   const char *component, uint32_t connection_id,
                   size_t path_index, const char *format, ...);
size_t transport_next_assembler(const transport_conn_t *conn, size_t first);
size_t transport_receive_bucket(uint64_t sub_id, uint64_t group,
                                uint64_t object);
frame_assembler_t *transport_find_assembler(transport_conn_t *conn,
                                            uint64_t sub_id, uint64_t group_id,
                                            uint64_t object_id);
void transport_index_assembler(transport_conn_t *conn, frame_assembler_t *a);
void transport_unindex_assembler(frame_assembler_t *a);
size_t transport_assembler_window(transport_conn_t *conn,
                                  uint16_t total_symbols, uint16_t symbol_size);
void transport_assembler_observe_receive(transport_conn_t *conn,
                                         size_t payload_bytes);
void transport_release_assembler(transport_t *t, frame_assembler_t *assembler);
void transport_reset_assembler(transport_t *t, frame_assembler_t *assembler);
bool transport_make_receive_room(transport_t *t, const frame_assembler_t *keep,
                                 size_t bytes);
bool transport_grow_assembler(transport_t *t, frame_assembler_t *assembler,
                              uint16_t symbols, uint16_t symbol_size);
void transport_conn_observe_ecn(transport_t *t, transport_conn_t *conn,
                                uint64_t now_ms);
void transport_conn_observe_ecn_sample(transport_t *t, transport_conn_t *conn,
                                       uint64_t ecn_tot, uint64_t ecn_ce,
                                       uint64_t now_ms);
void transport_sched_refresh_paths(transport_t *t, transport_conn_t *conn,
                                   uint64_t now_ms, bool periodic_sample);
bool transport_sched_path_is_schedulable(const transport_conn_t *conn,
                                         size_t quic_path, uint64_t now_ms);
bool transport_sched_path_is_sbd_cooled(const transport_conn_t *conn,
                                        size_t quic_path, uint64_t now_ms);
/* Rank healthy candidates after applying the caller's route and size limits. */
transport_path_mask_t
transport_sched_select_paths(const transport_t *t, const transport_conn_t *conn,
                             const transport_path_mask_t *eligible,
                             uint64_t now_ms);
size_t transport_select_datagram_path_for_size(transport_conn_t *conn,
                                               size_t payload_size);
/* zero means unavailable (including a full queue), not a zero path MTU */
size_t transport_datagram_payload_limit(transport_conn_t *conn,
                                        size_t path_index);
static inline bool
transport_track_is_interactive(const moq_track_id_t *track_id) {
  return track_id && (track_id->type == MOQ_TRACK_AUDIO ||
                      track_id->type == MOQ_TRACK_INPUT ||
                      track_id->type == MOQ_TRACK_TEXT ||
                      track_id->type == MOQ_TRACK_TELEMETRY);
}

uint8_t transport_classify_object_importance(const moq_track_id_t *track_id,
                                             bool is_keyframe, uint8_t priority,
                                             bool checkpoint_recovery,
                                             uint64_t expires_at_ns,
                                             bool *out_source_evictable);
size_t transport_datagram_payload_limit_for_class(transport_conn_t *conn,
                                                  size_t path_index,
                                                  uint8_t incoming_class,
                                                  size_t *out_available);
size_t transport_conn_queued_ahead_for_class(const transport_conn_t *conn,
                                             size_t path_index,
                                             uint8_t incoming_class);
size_t transport_connection_datagram_symbol_size(transport_conn_t *conn);
bool transport_queue_datagram_on_quic_path(transport_conn_t *conn,
                                           size_t path_index,
                                           size_t payload_limit,
                                           ptls_iovec_t datagram);
bool transport_queue_datagram(transport_conn_t *conn, size_t path_index,
                              ptls_iovec_t datagram);
void transport_flush_staged_datagrams(transport_t *t, transport_conn_t *conn);
bool transport_queue_datagram_on_quic_path_deadline(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, uint64_t work_id, qlinq_scheduler_reason_t reason,
    const qlinq_route_policy_t *policy, transport_deadline_meta_t deadline);
bool transport_queue_datagram_on_quic_path_meta(
    transport_conn_t *conn, size_t path_index, size_t payload_limit,
    ptls_iovec_t datagram, uint64_t work_id, qlinq_scheduler_reason_t reason,
    const qlinq_route_policy_t *route_policy);
static inline uint64_t transport_next_work_id(transport_t *t) {
  if (++t->next_work_id == 0)
    ++t->next_work_id;
  return t->next_work_id;
}
bool transport_queue_datagram_meta(transport_conn_t *conn, size_t path_index,
                                   ptls_iovec_t datagram, uint64_t work_id,
                                   qlinq_scheduler_reason_t reason,
                                   const qlinq_route_policy_t *route_policy);
void transport_scheduler_emit_outcome(transport_t *t,
                                      const qlinq_scheduler_outcome_t *outcome);
qlinq_scheduler_result_t transport_scheduler_invoke_plan_datagram(
    transport_t *t, const qlinq_scheduler_datagram_input_t *input,
    qlinq_scheduler_datagram_plan_t *plan);
qlinq_scheduler_result_t transport_scheduler_invoke_select_reliable(
    transport_t *t, const qlinq_scheduler_reliable_input_t *input,
    qlinq_scheduler_reliable_plan_t *plan);
transport_track_profile_t
transport_get_track_profile(const transport_t *t,
                            const moq_track_id_t *track_id);
transport_track_profile_t
transport_get_receive_track_profile(const transport_t *t,
                                    const moq_track_id_t *track_id);
bool transport_set_directional_track_repair_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_repair_policy_t *policy, transport_track_direction_t direction);
void transport_clear_directional_track_repair_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction);
bool transport_get_directional_track_repair_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_repair_policy_t *effective,
    transport_track_direction_t direction);
bool transport_reload_credentials_pair(
    transport_t *first, const char *first_cert, const char *first_key,
    transport_t *second, const char *second_cert, const char *second_key);

bool transport_endpoint_config_valid(const qlinq_endpoint_config_t *ep,
                                     bool allow_raw_cuback);
bool transport_limits_resolve(const qlinq_limits_t *configured,
                              qlinq_limits_t *resolved, char *error,
                              size_t error_capacity);
void transport_probe_tick(transport_conn_t *conn, int64_t now_ms);
bool transport_handshake_confirmed(transport_conn_t *conn);
int64_t transport_probe_deadline(transport_conn_t *conn, int64_t now_ms);
void transport_protocol_resume_deferred(transport_conn_t *conn);
void transport_protocol_drain_deferred_repairs(transport_conn_t *conn);
void transport_protocol_receive_datagram(transport_conn_t *conn,
                                         ptls_iovec_t datagram,
                                         bool received_via_flexicast,
                                         uint64_t flexicast_sub_id);
void transport_protocol_on_rack_loss(transport_conn_t *conn, uint64_t sub_id,
                                     uint64_t sub_generation, uint64_t group_id,
                                     uint64_t object_id, uint16_t symbol_index,
                                     bool is_parity);
void transport_protocol_setup(transport_t *t);
bool transport_protocol_send_hello(transport_conn_t *conn);
void transport_protocol_emit_connected(transport_conn_t *conn);
void transport_protocol_maybe_emit_connected(transport_conn_t *conn);
bool transport_protocol_close_error(transport_conn_t *conn, const char *reason);
bool transport_protocol_receive_block_frontier(transport_t *t,
                                               transport_conn_t *conn,
                                               ptls_iovec_t input);
bool transport_set_directional_track_route_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_route_policy_t *policy, transport_track_direction_t direction);
void transport_clear_directional_track_route_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction);
bool transport_get_directional_track_route_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_route_policy_t *effective, transport_track_direction_t direction);
bool transport_group_policy_allowed_for_direction(
    const qlinq_group_policy_t *policy, transport_track_direction_t direction);
bool transport_resolve_group_policy(const qlinq_group_policy_t *endpoint,
                                    const qlinq_group_policy_t *stream,
                                    qlinq_effective_group_policy_t *effective,
                                    char *error, size_t capacity);

qlinq_group_policy_t
transport_merge_group_policy(const qlinq_group_delivery_config_t *legacy,
                             const qlinq_group_policy_t *policy);
bool transport_set_directional_track_group_policy(
    transport_t *t, const moq_track_id_t *track_id,
    const qlinq_group_policy_t *policy, transport_track_direction_t direction);
void transport_clear_directional_track_group_policy(
    transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction);
bool transport_get_directional_track_group_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_group_policy_t *effective,
    transport_track_direction_t direction);
qlinq_effective_group_policy_t transport_effective_group_policy_for_track(
    const transport_t *t, const moq_track_id_t *track_id,
    transport_track_direction_t direction);

static inline size_t transport_fec_track_scan_limit(const transport_t *t) {
  if (t->fec_track_high_water != 0)
    return t->fec_track_high_water;
  return t->fec_tracks[0].active ? TRANSPORT_HARD_MAX_SUBSCRIPTIONS : 0;
}

#define TRANSPORT_ALPN "qlinq-2"
void transport_retry_pending_delivery(transport_t *, transport_conn_t *,
                                      int64_t);
void transport_unsubscribe_deferred(transport_t *, moq_track_id_t);
void transport_retry_unsubscribes(transport_t *t);
void transport_clear_subblock_frame(transport_t *, transport_conn_t *, size_t);
int64_t transport_subblock_deadline(const transport_conn_t *);
void transport_expire_subblock_frames(transport_t *, transport_conn_t *,
                                      int64_t);

#endif
