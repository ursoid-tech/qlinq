#ifndef QLINQ_TRANSPORT_FLEXICAST_H
#define QLINQ_TRANSPORT_FLEXICAST_H

#include "transport.h"
#include "transport_egress.h"
#include "transport_recovery_state.h"
#include "transport_tracks.h"
#include "transport_wire.h"

#if QUICLY_HAVE_FLEXICAST
#include "quicly/flexicast.h"
#include "quicly/flexicast_session.h"
#endif

#define TRANSPORT_FLEXICAST_MAX_FLOWS 256U
#define TRANSPORT_FLEXICAST_FLOW_ID_SIZE 8U
#define TRANSPORT_FLEXICAST_MISSED_FEEDBACK_WINDOWS 3U
#define TRANSPORT_FLEXICAST_QUEUE_CAPACITY 256U
#define TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS                                    \
  ((TRANSPORT_FLEXICAST_QUEUE_CAPACITY + 63U) / 64U)
_Static_assert(TRANSPORT_FLEXICAST_QUEUE_CAPACITY <= 256U,
               "flexicast queue tags must fit uint8_t");
#define TRANSPORT_FLEXICAST_MEMBER_TRANSITIONS_PER_SECOND 16U
#define TRANSPORT_FLEXICAST_REKEY_HOLDOFF_MS 250

typedef struct transport_flexicast_io {
  uint32_t (*interface_index)(int family, const void *address);
  int (*open)(uint8_t version, uint16_t port);
  int (*membership)(transport_t *, int, uint8_t, const uint8_t *,
                    const uint8_t *, uint32_t, bool);
  void (*close)(int);
  ssize_t (*receive)(transport_t *, size_t, uint8_t *, size_t,
                     transport_conn_t **, ptls_iovec_t *, uint64_t *);
} transport_flexicast_io_t;

#if QUICLY_HAVE_FLEXICAST

typedef struct transport_flexicast_member_t {
  transport_conn_t *conn;
  bool joined;
  bool listening;
  bool key_sent;
  bool rejoining;
  bool offer_bind_pending;
  uint64_t sub_id; /* subscriber-local subscription id used in binding */
  uint32_t ack_path_id;
  uint32_t offer_epoch;
  bool recovery_baseline_pending;
  uint64_t acknowledged_delivery_epoch;
  int64_t first_unacknowledged_ms; /* zero when no active delivery debt */
  int64_t slow_since_ms;           /* zero when not violating slow thresholds */
  bool slow_floor_continuous;      /* floor evidence covers the whole timer */
  /* Stable queue tags still owed to this member, including across rekeys. */
  uint64_t pending_queue_tags[TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS];
  int64_t dispatch_retry_at_ms;
} transport_flexicast_member_t;

typedef struct transport_flexicast_member_map_entry_t {
  const transport_conn_t *conn;
  size_t slot;
  uint8_t state;
} transport_flexicast_member_map_entry_t;

typedef struct transport_flexicast_queued_payload_t {
  uint8_t *storage;
  size_t storage_capacity;
  uint8_t *data;
  size_t size;
  /* retain plaintext so unfinished fanout can resume after rekeying */
  uint8_t *packet;
  size_t packet_capacity;
  size_t packet_size;
  uint64_t packet_number;
  uint32_t packet_epoch;
  uint64_t packet_stamped_ns;
  transport_deadline_meta_t deadline;
  uint64_t min_transit_us;
  uint8_t queue_tag;
  bool packet_ready;
  bool replicated;
  bool counted;
  bool waiting_for_members;
  uint32_t cc_sample_flags;
  uint32_t recipient_count;
  uint64_t recipient_epoch;
} transport_flexicast_queued_payload_t;

typedef struct transport_flexicast_queue_t {
  transport_flexicast_queued_payload_t *entries;
  size_t capacity;
  size_t head;
  size_t count;
  size_t bytes;
} transport_flexicast_queue_t;

typedef struct transport_flexicast_flow_t {
  bool active;
  bool source;
  bool withdrawing;
  bool native_multicast;
  bool binding_received;
  bool announcement_received;
  bool join_sent;
  bool remote_leave; /* dormant until re-enabled or a new offer arrives */
  bool multicast_unavailable;
  bool join_credit_expired;
  bool membership_acquired;
  uint8_t ip_version;
  uint64_t sub_id;
  uint32_t ack_path_id;
  uint32_t key_epoch;
  uint32_t bind_generation;
  uint32_t next_bind_epoch;
  int64_t ack_path_wait_deadline_ms;
  int64_t ack_path_wait_start_ms;
  bool ack_path_wait_started;
  uint64_t flow_id;
  moq_track_id_t track_id;
  transport_t *owner;
  quicly_flexicast_source_t *source_session;
  quicly_flexicast_cc_t *cc;
  quicly_flexicast_flow_t *crypto; /* non-owning view from source/receiver */
  transport_conn_t *control_conn;
  quicly_flexicast_announce_frame_t announce;
  uint8_t source_ip[16];
  uint8_t group_ip[16];
  uint16_t udp_port;
  uint32_t ack_delay_msec;
  uint32_t interface_index;
  transport_flexicast_queue_t data_queue;
  quicly_flexicast_pacer_t pacer;
  int64_t dispatch_retry_at_ms;
  uint64_t active_queue_tags[TRANSPORT_FLEXICAST_QUEUE_TAG_WORDS];
  int64_t last_payload_sent_ms;
  uint64_t drain_cursor;
  qlinq_effective_group_policy_t policy;
  quicly_flexicast_cc_config_t cc_config;
  uint64_t cc_membership_epoch;
  uint64_t slow_delivery_version;
  int64_t cc_idle_ready_at_ms;
  transport_flexicast_member_t *members;
  transport_flexicast_member_map_entry_t *member_map;
  size_t member_count;
  size_t listening_count;
  size_t feedback_outstanding_count;
  size_t member_capacity;
  size_t member_map_capacity;
  uint64_t delivery_epoch;
  transport_parity_credit_t parity_credit;
  struct transport_flexicast_flow_t *hash_next;
} transport_flexicast_flow_t;

/* a disabled flow can still have listeners while draining its send queue */
static inline bool tf_publishes_track(const transport_flexicast_flow_t *flow,
                                      const moq_track_id_t *track) {
  return flow->active && flow->source && flow->policy.enabled &&
         flow->listening_count != 0 &&
         transport_track_id_equal(&flow->track_id, track);
}

typedef struct transport_flexicast_membership_t {
  bool active;
  uint8_t ip_version;
  uint8_t source_ip[16];
  uint8_t group_ip[16];
  uint16_t udp_port;
  uint32_t interface_index;
  size_t references;
} transport_flexicast_membership_t;

typedef struct {
  uint64_t id;
  uint64_t withdrawal_sequence;
  uint32_t bind_generation;
  bool withdrawn;
  bool awaiting_retired_bind;
} transport_flexicast_retired_flow_t;

typedef struct transport_flexicast_retired_t {
  transport_flexicast_retired_flow_t flows[TRANSPORT_FLEXICAST_MAX_FLOWS];
  size_t count;
  size_t next;
} transport_flexicast_retired_t;

typedef struct transport_flexicast_registry_t {
  transport_flexicast_flow_t *flows;
  transport_flexicast_flow_t **flow_buckets;
  transport_flexicast_membership_t *memberships;
  transport_flexicast_retired_t *retired;
  size_t capacity;
  size_t active_count;
  size_t member_capacity;
  quicly_flexicast_pacer_t aggregate_pacer;
  int64_t shared_credit_ready_at_ms;
  int64_t cohort_at_ms;
  size_t cohort_count;
  uint64_t cohort_median_rate;
} transport_flexicast_registry_t;

bool transport_flexicast_registry_init(transport_flexicast_registry_t *registry,
                                       size_t capacity, size_t member_capacity);
void transport_flexicast_dispose(transport_t *t);
bool transport_flexicast_configure(transport_t *t, const char *group,
                                   uint16_t port, const char *interface);

bool transport_flexicast_offer(transport_t *t, transport_conn_t *conn,
                               const moq_track_id_t *track, uint64_t sub_id);
void transport_flexicast_remove_member(transport_t *t, transport_conn_t *conn,
                                       const moq_track_id_t *track);
void transport_flexicast_unsubscribe(transport_t *t, transport_conn_t *conn,
                                     const moq_track_id_t *track);
void transport_flexicast_remove_connection(transport_t *t,
                                           transport_conn_t *conn);
void transport_flexicast_on_policy_updated(transport_t *t,
                                           const moq_track_id_t *track);
void transport_flexicast_interface_removed(transport_t *t, uint8_t ip_version,
                                           const uint8_t *address,
                                           uint32_t interface_index);
void transport_flexicast_interface_added(transport_t *t, uint8_t ip_version,
                                         const uint8_t *address,
                                         uint32_t interface_index);

bool transport_flexicast_receive_bind(transport_t *t, transport_conn_t *conn,
                                      const qlinq_wire_flexicast_bind_t *bind);
bool transport_flexicast_receive_path_ack(
    transport_t *t, transport_conn_t *conn,
    const quicly_flexicast_flow_id_t *flow_id, const quicly_ack_frame_t *ack);
bool transport_flexicast_receive_quic_frame(
    transport_t *t, transport_conn_t *conn,
    const quicly_flexicast_frame_t *frame);

/* kernel-provided native ingress metadata */
typedef struct {
  uint8_t ip_version;
  uint8_t source_ip[16], group_ip[16];
  uint16_t destination_port;
  uint32_t interface_index;
  bool truncated;
} transport_flexicast_ingress_t;

bool transport_flexicast_native_packet_valid(
    transport_t *, const uint8_t *, size_t,
    const transport_flexicast_ingress_t *);
ssize_t transport_flexicast_receive_native(transport_t *, size_t, uint8_t *,
                                           size_t, transport_conn_t **,
                                           ptls_iovec_t *, uint64_t *);
bool transport_flexicast_receive_unicast_ecn(transport_t *, uint8_t *, size_t,
                                             const struct sockaddr *,
                                             transport_conn_t **,
                                             ptls_iovec_t *, uint64_t *,
                                             uint8_t);
bool transport_flexicast_receive_packet_ecn(transport_t *, uint8_t *, size_t,
                                            transport_conn_t **, ptls_iovec_t *,
                                            uint64_t *, uint8_t);

size_t
transport_flexicast_listening_members(const transport_flexicast_flow_t *flow);
bool transport_flexicast_member_is_listening(
    const transport_flexicast_flow_t *flow, const transport_conn_t *conn);
bool transport_flexicast_can_queue(const transport_t *t,
                                   const transport_flexicast_flow_t *flow,
                                   size_t packets, size_t bytes);
void transport_flexicast_tick(transport_t *t);
int64_t transport_flexicast_get_first_timeout(transport_t *t);
bool transport_flexicast_track_ready(transport_t *t,
                                     const moq_track_id_t *track);
void transport_flexicast_close_socket(transport_t *, int);

void tf_record_delivery_submission(transport_t *, transport_flexicast_flow_t *,
                                   transport_flexicast_member_t *,
                                   bool first_submission);
int64_t tf_member_feedback_deadline(const transport_flexicast_flow_t *,
                                    const transport_flexicast_member_t *);
int64_t tf_cc_deadline(const transport_flexicast_flow_t *flow);
void tf_evaluate_slow_members(transport_t *, transport_flexicast_flow_t *,
                              int64_t now);
size_t tf_clear_flow_queue(transport_flexicast_flow_t *flow);
void tf_queue_dispose(transport_flexicast_queue_t *queue);
bool tf_reserve_queue_slots(transport_flexicast_flow_t *flow, size_t count,
                            size_t slot_bytes);
bool tf_rotate_source_flow(transport_t *t, transport_flexicast_flow_t *flow);
bool tf_enqueue_payload_deadline(transport_t *, transport_flexicast_flow_t *,
                                 ptls_iovec_t,
                                 transport_deadline_meta_t deadline,
                                 uint64_t min_transit_us);
void tf_drain_paced_payloads(transport_t *t, transport_flexicast_flow_t *flow);
bool tf_receiver_subscription_closing(const transport_flexicast_flow_t *flow);
void tf_refresh_aggregate_pacer(transport_t *t, int64_t now);
void tf_refresh_pacer(transport_t *t, transport_flexicast_flow_t *flow,
                      int64_t now, bool pacing_changed, bool aggregate_changed);

#else /* !QUICLY_HAVE_FLEXICAST */

typedef struct transport_flexicast_flow_t transport_flexicast_flow_t;
typedef struct transport_flexicast_registry_t {
  uint8_t unused;
} transport_flexicast_registry_t;

#endif /* QUICLY_HAVE_FLEXICAST */

/* optional flexicast module vtable registered by libqlinq_flexicast.a */
typedef struct {
  bool (*registry_init)(transport_flexicast_registry_t *registry,
                        size_t capacity, size_t member_capacity);
  void (*dispose)(transport_t *t);
  bool (*configure)(transport_t *t, const char *group, uint16_t port,
                    const char *interface);
  bool (*offer)(transport_t *t, transport_conn_t *conn,
                const moq_track_id_t *track, uint64_t sub_id);
  void (*remove_member)(transport_t *t, transport_conn_t *conn,
                        const moq_track_id_t *track);
  void (*unsubscribe)(transport_t *t, transport_conn_t *conn,
                      const moq_track_id_t *track);
  void (*remove_connection)(transport_t *t, transport_conn_t *conn);
  void (*on_policy_updated)(transport_t *t, const moq_track_id_t *track);
  void (*interface_added)(transport_t *t, uint8_t ip_version,
                          const uint8_t *address, uint32_t interface_index);
  void (*interface_removed)(transport_t *t, uint8_t ip_version,
                            const uint8_t *address, uint32_t interface_index);
  bool (*receive_bind)(transport_t *t, transport_conn_t *conn,
                       const qlinq_wire_flexicast_bind_t *bind);
#if QUICLY_HAVE_FLEXICAST
  bool (*receive_quic_frame)(transport_t *t, transport_conn_t *conn,
                             const quicly_flexicast_frame_t *frame);
  bool (*receive_path_ack)(transport_t *t, transport_conn_t *conn,
                           const quicly_flexicast_flow_id_t *flow_id,
                           const quicly_ack_frame_t *ack);
#endif
  ssize_t (*receive_native)(transport_t *, size_t, uint8_t *, size_t,
                            transport_conn_t **, ptls_iovec_t *, uint64_t *);
  bool (*receive_unicast_ecn)(transport_t *, uint8_t *, size_t,
                              const struct sockaddr *, transport_conn_t **,
                              ptls_iovec_t *, uint64_t *, uint8_t);
  bool (*member_is_listening)(const transport_flexicast_flow_t *flow,
                              const transport_conn_t *conn);
  bool (*can_queue)(const transport_t *t,
                    const transport_flexicast_flow_t *flow, size_t packets,
                    size_t bytes);
  size_t (*datagram_size)(const transport_flexicast_flow_t *flow,
                          size_t payload_size);
  int32_t (*member_loss_fp)(const transport_flexicast_flow_t *flow,
                            uint32_t member_id);
  bool (*reserve_queue_slots)(transport_flexicast_flow_t *flow, size_t count,
                              size_t slot_bytes);
  bool (*enqueue_payload_deadline)(transport_t *t,
                                   transport_flexicast_flow_t *flow,
                                   ptls_iovec_t payload,
                                   transport_deadline_meta_t deadline,
                                   uint64_t min_transit_us);
  void (*drain_paced_payloads)(transport_t *t,
                               transport_flexicast_flow_t *flow);
  void (*tick)(transport_t *t);
  int64_t (*get_first_timeout)(transport_t *t);
  bool (*track_ready)(transport_t *t, const moq_track_id_t *track);
  void (*close_socket)(transport_t *t, int fd);
  void (*collect_stats)(transport_t *t, transport_stats_t *stats);
} qlinq_fc_ops_t;

#if QUICLY_HAVE_FLEXICAST
const qlinq_fc_ops_t *qlinq_fc_get_ops(void);
const transport_flexicast_io_t *qlinq_fc_get_poll_io(void);
#else
static inline const qlinq_fc_ops_t *qlinq_fc_get_ops(void) {
  return NULL;
}
static inline const transport_flexicast_io_t *qlinq_fc_get_poll_io(void) {
  return NULL;
}
#endif

#endif
