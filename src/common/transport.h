/* transport.h
 *
 * design philosophy:
 * this interface uses media over quic (MoQ) and flexicast concepts as
 * architectural design blueprints rather than fully compliant protocols.
 * by adopting pub/sub decoupling, stateless loss recovery, and single-publish
 * track fan-out, we keep the codebase clean, lightweight, and simple while
 * retaining low-latency multi-client capabilities.
 */

/* Internal transport engine interface. External callers should use qlinq.h. */
#ifndef TRANSPORT_H
#define TRANSPORT_H

#include "quicly/constants.h"
#include "qlinq.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* opaque handles for transport state and connections */
typedef struct transport_t transport_t;
typedef struct {
  uint64_t cutoff_ns;
  bool terminal, retryable, recipient_terminal;
} transport_publication_attempt_t;
typedef struct transport_conn_t transport_conn_t;

typedef enum {
  MOQ_TRACK_VIDEO = 0,
  MOQ_TRACK_AUDIO = 1,
  MOQ_TRACK_INPUT = 2,
  MOQ_TRACK_TEXT = 3, /* subtitles, chat, or performance statistics */
  MOQ_TRACK_DATA = 4, /* generic raw data tunnel (e.g. TUN network packets) */
  MOQ_TRACK_TELEMETRY = 6, /* one-way delay / network telemetry */
} moq_track_type_t;

#define MOQ_TRACK_FLAG_RELIABLE (1 << 0)
#define MOQ_TRACK_FLAG_FEC_ENABLED (1 << 1)
#define MOQ_TRACK_FLAG_FEC_RATELESS (1 << 2)

typedef struct {
  moq_track_type_t type;
  uint8_t flags;
  char name[64];
  /* Local Lite publication metadata, outside the native track descriptor. */
  uint64_t moq_timescale;
} moq_track_id_t;

/* represents an object (e.g. video frame or audio chunk) */
typedef struct {
  moq_track_id_t track_id;
  uint64_t group_id;  /* gop index or time group */
  uint64_t object_id; /* frame/packet sequence number */
  const uint8_t *data;
  size_t size;
  bool is_keyframe;        /* true if object starts a new group */
  uint8_t priority;        /* 0 = low, 1 = medium, 2 = high */
  uint32_t target_peer_id; /* local reliable publication only, zero fans out */
  qlinq_route_policy_t route_policy;
  uint8_t deadline_mode;       /* qlinq_deadline_mode_t, defaults to INHERIT */
  uint64_t deadline_budget_us; /* relative lifetime for FINITE */
  uint8_t fec_bucket_class;
  bool flush_fec_block;
  uint64_t moq_timestamp;
} moq_object_t;

typedef enum {
  TRANSPORT_EVENT_CONNECTED,
  TRANSPORT_EVENT_DISCONNECTED,
  TRANSPORT_EVENT_SUBSCRIBE,     /* client subscribed to a track */
  TRANSPORT_EVENT_UNSUBSCRIBE,   /* client unsubscribed from a track */
  TRANSPORT_EVENT_OBJECT,        /* received a track object */
  TRANSPORT_EVENT_AUTH,          /* server received authentication token */
  TRANSPORT_EVENT_AUTH_COMPLETE, /* client received authentication response */
  TRANSPORT_EVENT_KEYFRAME_REQUEST, /* client requested a video keyframe */
  TRANSPORT_EVENT_OBJECT_LOST,      /* packet group failed FEC recovery and was
                                       evicted */
  TRANSPORT_EVENT_TRACK_END,        /* publisher announced final track object */
  TRANSPORT_EVENT_OBJECT_EXPIRED,
  TRANSPORT_EVENT_SUBSCRIBE_FAILED, /* peer rejected local subscription */
  TRANSPORT_EVENT_ANNOUNCE /* peer broadcast announce start/update/end */
} transport_event_type_t;

typedef struct {
  qlinq_disconnect_t info;
  bool quic_error; /* error_code is a QUIC transport or application code */
} transport_disconnect_t;

typedef struct {
  transport_event_type_t type;
  transport_conn_t *conn;
  moq_track_id_t track_id; /* valid for subscribe / unsubscribe / object */
  moq_object_t object;     /* valid for object events */
  uint16_t block_symbol_index;
  uint16_t block_symbol_span;
  uint16_t block_data_symbols;
  bool block_symbol_framed;
  bool has_playout_deadline;
  uint64_t playout_expires_ns;
  bool loss_terminal; /* valid for TRANSPORT_EVENT_OBJECT_LOST */
  struct {
    const uint8_t *token;
    size_t token_len;
    bool success;
  } auth; /* valid for auth events */
  struct {
    bool active;
    bool updated;
    bool lost;
    bool minted;
    uint64_t announce_id;
    uint64_t epoch;
    uint64_t cost;
    uint8_t priority;
    const char *broadcast_path;
    size_t broadcast_path_len;
    const char *identity;
    size_t identity_len;
  } announce;                        /* valid for announce events */
  transport_disconnect_t disconnect; /* valid for disconnected events */
} transport_event_t;

/* Pointers inside an event, including object.data and auth.token, are borrowed
 * and remain valid only for the duration of the callback.
 *
 * Threading contract:
 * - A transport is bound to the thread that calls transport_create(). Every
 *   public operation on that transport must be called by that owner thread.
 * - Callbacks execute synchronously on the owner thread from transport_tick().
 * - A callback may publish, subscribe, authenticate, close a connection, and
 *   call query functions. It must not call transport_tick() recursively or
 *   destroy the transport. Rejected contract violations are counted in
 *   transport_stats_t.
 * - Log callbacks are observational: they must not call transport operations.
 * - qlinq performs no application callbacks from its interface-monitor thread.
 */

/* callback for receiving transport events */
typedef void (*transport_callback_t)(void *user_data,
                                     const transport_event_t *event);

/* synchronous owner-thread filter for candidate interfaces; return true to bind
 * and open a path, or false to ignore it. observational: must not call
 * transport operations. explicit bind addresses bypass the filter, including
 * when they return after an interface change. */
typedef bool (*transport_interface_callback_t)(
    void *user_data, const qlinq_interface_info_t *iface);
typedef bool (*transport_socket_callback_t)(void *user_data,
                                            const qlinq_socket_info_t *sock,
                                            bool *egress_confined_out);
typedef bool (*transport_track_admission_callback_t)(
    void *user_data, transport_conn_t *conn, const moq_track_id_t *track_id);

#define TRANSPORT_MAX_PATHS QLINQ_MAX_PATHS
#define TRANSPORT_MAX_POLL_FDS (TRANSPORT_MAX_PATHS + 3U)
#define TRANSPORT_CC_CUBACK 4U

/* Zero-valued limit fields select these defaults. Limits are deliberately
 * transport-level bounds, not application schemas or track hierarchies. */
#define TRANSPORT_DEFAULT_MAX_CONNECTIONS 32U
#define TRANSPORT_DEFAULT_MAX_SUBSCRIPTIONS 32U
/* This is a per-peer cap. The live receive window starts small and grows from
 * measured path BDP; it does not reserve or scan this many objects. */
#define TRANSPORT_DEFAULT_MAX_ASSEMBLERS 1024U
#define TRANSPORT_DEFAULT_MAX_REPAIR_REQUESTS_PER_SECOND 16U
#define TRANSPORT_DEFAULT_MAX_AGGREGATE_REPAIR_REQUESTS_PER_SECOND 256U
#define TRANSPORT_DEFAULT_MAX_AGGREGATE_NACK_REQUESTS_PER_SECOND 16U
#define TRANSPORT_DEFAULT_MAX_EGRESS_PACKETS 1024U
#define TRANSPORT_DEFAULT_MAX_EGRESS_BYTES (2U * 1024U * 1024U)
#define TRANSPORT_RECOVERY_WINDOW_OBJECTS 32U
#define TRANSPORT_RECOVERY_MAX_WINDOWS 128U
#define TRANSPORT_RECOVERY_MAX_OBJECTS                                         \
  (TRANSPORT_RECOVERY_WINDOW_OBJECTS * TRANSPORT_RECOVERY_MAX_WINDOWS)
#define TRANSPORT_DEFAULT_STREAM_EGRESS_BYTES (2U * 1024U * 1024U)
#define TRANSPORT_DEFAULT_TOTAL_STREAM_EGRESS_BYTES (16U * 1024U * 1024U)
#define TRANSPORT_DEFAULT_RECOVERY_CACHE_BYTES (16U * 1024U * 1024U)
#define TRANSPORT_DEFAULT_ASSEMBLER_MEMORY_BUDGET (64U * 1024U * 1024U)
#define TRANSPORT_DEFAULT_CODEC_MEMORY_BUDGET (64U * 1024U * 1024U)
#define TRANSPORT_DEFAULT_MAX_PACKETS_PER_TICK 1024U
#define TRANSPORT_DEFAULT_RECONNECT_INITIAL_DELAY_MS 250U
#define TRANSPORT_DEFAULT_RECONNECT_MAX_DELAY_MS 30000U

#define TRANSPORT_HARD_MAX_CONNECTIONS 1024U
#define TRANSPORT_HARD_MAX_SUBSCRIPTIONS 256U
#define TRANSPORT_HARD_MAX_ASSEMBLERS 1024U
#define TRANSPORT_HARD_MAX_EGRESS_PACKETS 65536U

/* Wire and flow-control limits enforced by the transport. */
#define TRANSPORT_MAX_RELIABLE_OBJECT_SIZE ((1024U * 1024U) - 16U)
#define TRANSPORT_MAX_FEC_OBJECT_SIZE (1024U * 1024U)
#define TRANSPORT_MAX_FEC_RECORD_SIZE UINT16_MAX
#define TRANSPORT_MAX_FEC_GROUP_SIZE (32U * 1024U)
#define TRANSPORT_MAX_INITIAL_CWND_PACKETS 65535U

/* protocol close codes stay in < 0x40 (aligned with moq-lite), leaving
 * 0x40..2^62-1 for opaque application error codes */
#define TRANSPORT_APP_ERROR_AUTHENTICATION                                     \
  QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0x02U)
#define TRANSPORT_APP_ERROR_PROTOCOL                                           \
  QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0x03U)
#define TRANSPORT_APP_ERROR_RESOURCE_LIMIT                                     \
  QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0x04U)
#define TRANSPORT_APP_ERROR_TLS_POLICY                                         \
  QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0x31U)

typedef struct {
  qlinq_endpoint_config_t ep;
  transport_callback_t callback;
  void *user_data;
  /* optional structured diagnostics; when omitted, WARNING and ERROR records
   * are written to stderr; event and message are callback-borrowed */
  qlinq_log_callback_t log_callback;
  void *log_user_data;
  /* optional filter callback for candidate interfaces; overrides default
   * virtual/loopback exclusion when set */
  transport_interface_callback_t interface_callback;
  void *interface_user_data;
  /* optional hook invoked after socket() and before bind() on each UDP path */
  transport_socket_callback_t socket_callback;
  void *socket_user_data;
  /* optional veto invoked before installing an incoming peer subscription */
  transport_track_admission_callback_t track_admission_callback;
  void *track_admission_user_data;
  /* optional scheduler extension callbacks */
  qlinq_endpoint_t *scheduler_endpoint;
  bool *scheduler_external_active;
  /* optional externally driven internal host; NULL keeps the polling host */
  const struct transport_drive_host *drive_host;
  /* percentage of flexicast PATH_ACK attempts to drop in tests */
  uint8_t simulated_flexicast_feedback_loss_rate;
} transport_config_t;

/* create and destroy transport instances */
transport_t *transport_create(const transport_config_t *config);
void transport_destroy(transport_t *t);

/* drive the event loop and process timers */
void transport_tick(transport_t *t);
bool transport_wake_scheduler(transport_t *t);

/* Detailed publication result. PARTIAL means at least one eligible peer was
 * queued successfully and at least one failed. */
qlinq_send_result_t transport_publish_ex(transport_t *t,
                                         const moq_object_t *obj);

qlinq_send_result_t transport_publish_independent(transport_t *t,
                                                  const moq_object_t *obj);

/* Compatibility wrapper: true only when the object was delivered, buffered,
 * or had no eligible recipients. */
bool transport_publish(transport_t *t, const moq_object_t *obj);

/* Flush pending grouped datagram records. For rateless DATA, reliably
 * checkpoint the short tail so it can recover while the track stays open.
 * Retry on false before relying on that boundary. */
bool transport_publish_flush(transport_t *t);

/* Flush buffered rateless data and reliably announce the last internal FEC
 * object, allowing receivers to discover a wholly unseen tail. */
bool transport_finish_track(transport_t *t, moq_track_id_t track_id);

/* subscribe to a media track (client-side) */
bool transport_subscribe(transport_t *t, moq_track_id_t track_id);

/* Subscribe one authenticated connection. The compatibility wrapper above
 * broadcasts to every eligible server connection. */
bool transport_subscribe_conn(transport_t *t, transport_conn_t *conn,
                              moq_track_id_t track_id);

/* Queue an unsubscribe frame and release the matching local subscription. */
bool transport_unsubscribe(transport_t *t, moq_track_id_t track_id);

/* Revoke one peer's incoming subscription on this transport. */
bool transport_revoke_subscriber(transport_t *t, transport_conn_t *conn,
                                 const moq_track_id_t *track_id);

/* moq-lite-07 only: watch or unwatch peer broadcast announcement prefixes. */
bool transport_watch_announces(transport_t *t, const char *prefix, bool watch);

/* request a video keyframe from the publisher (client-side) */
bool transport_request_keyframe(transport_t *t, moq_track_id_t track_id);

/* initiate session authentication (client-side) */
bool transport_send_auth(transport_t *t, transport_conn_t *conn,
                         const uint8_t *token, size_t token_len);

/* respond to connection authentication challenge (server-side) */
bool transport_respond_auth(transport_t *t, transport_conn_t *conn,
                            bool success);

/* connect to a unix domain socket and stream quicly debug events (qlog) */
int transport_enable_qlog(const char *socket_path);

/* close an active connection */
void transport_close_conn(transport_t *t, transport_conn_t *conn);
/* error is zero or a QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE value.
 * Unknown connections, invalid errors and already-closing peers are ignored. */
void transport_close_conn_with_error(transport_t *t, transport_conn_t *conn,
                                     int64_t error, const char *reason);

/* Close every connection and suppress automatic reconnect. Call tick until
 * transport_is_drained() or the application's drain deadline expires. */
void transport_shutdown(transport_t *t, const char *reason);
bool transport_is_drained(transport_t *t);

/* Atomically replace the identity used by future handshakes. Existing
 * connections are unaffected. On failure, the current identity is retained. */
bool transport_reload_credentials(transport_t *t, const char *cert_file,
                                  const char *key_file);

typedef qlinq_path_info_t transport_path_stats_t;

typedef struct {
  qlinq_endpoint_stats_t ep;
  uint64_t protocol_handshakes_completed;
  uint64_t fec_duplicate_objects_suppressed;
  uint64_t flexicast_acks_received;
  uint64_t flexicast_feedback_fallbacks;
  uint64_t flexicast_slow_member_fallbacks;
  uint64_t flexicast_control_frames_throttled;
  uint64_t flexicast_paced_packets;
  uint64_t flexicast_pacing_delays;
  uint64_t flexicast_pacing_backpressure;
  uint64_t flexicast_pacing_dropped;
  uint64_t flexicast_pacing_rate_bytes_per_second;
  size_t flexicast_queued_packets;
  uint64_t flexicast_membership_joins;
  uint64_t flexicast_membership_leaves;
  uint64_t flexicast_interface_fallbacks;
  uint64_t flexicast_interface_rejoins;
  size_t flexicast_active_memberships;
  uint64_t events_emitted;
  uint64_t api_thread_violations;
  uint64_t recursive_tick_rejections;
  uint64_t callback_destroy_rejections;
  uint64_t udp_packets_sent;
  uint64_t udp_bytes_sent;
  uint64_t egress_packets_queued;
  uint64_t egress_bytes_queued;
  size_t codec_peak_memory_bytes;
  uint64_t codec_memory_refusals;
} transport_stats_t;

typedef struct {
  qlinq_peer_info_t peer;
  size_t subscriptions; /* active send plus receive subscriptions */
  uint32_t peer_capabilities;
  qlinq_limits_t negotiated_limits;
  uint64_t stream_frames_received;
  uint64_t datagrams_received;
  uint64_t malformed_datagrams;
  uint64_t quic_paths_created;
  bool multipath_negotiated; /* peer negotiated QUIC multipath */
} transport_conn_stats_t;

/* Snapshot aggregate or per-connection observability. These functions follow
 * the same owner-thread rule as the rest of the API. */
bool transport_get_stats(transport_t *t, transport_stats_t *stats);
bool transport_get_conn_stats(transport_t *t, transport_conn_t *conn,
                              transport_conn_stats_t *stats);
/* inspect closing or draining outgoing connection, including before
 * TRANSPORT_EVENT_CONNECTED; returns false for listeners or open connections;
 * info->reason is borrowed until the current callback returns, or outside a
 * callback until the next transport call or destruction */
bool transport_get_client_close(transport_t *t, transport_disconnect_t *info);
uint32_t transport_get_conn_id(transport_t *t, transport_conn_t *conn);

qlinq_repair_mode_t
transport_get_effective_repair_mode(transport_t *t, transport_conn_t *conn,
                                    const moq_track_id_t *track_id);
bool transport_set_repair_policy(transport_t *t,
                                 const qlinq_repair_policy_t *policy);
/* Applies to both send and receive directions atomically. A zero presence
 * mask removes the track override and restores endpoint inheritance. */
bool transport_set_track_repair_policy(transport_t *t,
                                       const moq_track_id_t *track_id,
                                       const qlinq_repair_policy_t *policy);
/* Returns the applied send profile, including delivery-mode defaults. */
bool transport_get_track_repair_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_repair_policy_t *effective);
bool transport_set_route_policy(transport_t *t,
                                const qlinq_route_policy_t *policy);
bool transport_get_route_policy(const transport_t *t,
                                qlinq_route_policy_t *policy);
bool transport_set_track_route_policy(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      const qlinq_route_policy_t *policy);
bool transport_get_track_route_policy(const transport_t *t,
                                      const moq_track_id_t *track_id,
                                      qlinq_route_policy_t *effective);
bool transport_set_group_policy(transport_t *t,
                                const qlinq_group_policy_t *policy);
bool transport_get_group_policy(const transport_t *t,
                                qlinq_group_policy_t *policy);
bool transport_set_track_group_policy(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      const qlinq_group_policy_t *policy);
bool transport_get_track_group_policy(
    const transport_t *t, const moq_track_id_t *track_id,
    qlinq_effective_group_policy_t *effective);

typedef struct {
  size_t subscribers;
} transport_track_stats_t;
bool transport_get_track_stats(transport_t *t, const moq_track_id_t *track,
                               transport_track_stats_t *stats);

/* Snapshot the physical interface corresponding to a Pathflow input slot.
 * Returns false when path_idx is not currently active. */
bool transport_get_path_stats(transport_t *t, size_t path_idx,
                              transport_path_stats_t *stats);
/* Snapshot the physical interface paired with a specific peer connection. */
bool transport_get_conn_path_stats(transport_t *t, transport_conn_t *conn,
                                   size_t path_idx,
                                   transport_path_stats_t *stats);

/* mock a local IP interface addition for testing multipath */
void transport_mock_iface_add(transport_t *t, const char *ip_addr);
void transport_mock_iface_remove(transport_t *t, const char *ip_addr);

/* Deterministic path controls for integration tests. The override remains in
 * effect for the lifetime of the current connections. */
bool transport_mock_path_state(transport_t *t, size_t path_idx,
                               uint32_t packets_per_second, double latency_ms,
                               double loss_rate);
bool transport_mock_native_path_state(transport_t *t, transport_conn_t *conn,
                                      size_t quic_path,
                                      uint32_t packets_per_second,
                                      double latency_ms, double loss_rate);

/* Current common FEC symbol capacity of usable native paths. Zero means no
 * path can presently accept a DATAGRAM (including queue backpressure). */
size_t transport_get_datagram_symbol_size(const transport_t *t);

/* check if a track is ready for more data (application-layer backpressure) */
bool transport_is_track_ready(transport_t *t, const moq_track_id_t *track_id);

/* Current CLOCK_MONOTONIC time in milliseconds (not a Unix timestamp). */
int64_t transport_get_time_ms(void);

/* Earliest timeout in the same monotonic milliseconds as transport_get_time_ms.
 */
int64_t transport_get_first_timeout(transport_t *t);

struct pollfd;

/* collect socket file descriptors for polling */
/* includes interface monitor and multicast sockets; reserve
 * TRANSPORT_MAX_POLL_FDS entries */
size_t transport_get_poll_fds(transport_t *t, struct pollfd *fds,
                              size_t max_fds);

/* Internal post-poll service entry: maintenance and output still run, while
 * UDP and interface-monitor reads use this tick's borrowed poll results.
 * Buffered GRO datagrams remain serviceable without socket readiness. NULL
 * retains transport_tick's full scan. Interface messages arriving after the
 * snapshot stay readable for the next poll; consuming any update invalidates
 * UDP readiness and forces a full scan. The caller must not retain or reuse
 * readiness on a later tick. */
void transport_tick_ready(transport_t *t, const struct pollfd *fds,
                          size_t count);

#endif /* TRANSPORT_H */
