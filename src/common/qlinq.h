/* qlinq.h
 *
 * Native application API for named, independently configured streams.
 *
 * A context owns endpoints and an event queue. An endpoint either listens for
 * peers or connects to one peer over one or more network paths. Applications
 * publish or subscribe to named streams on an endpoint. No stream operation
 * starts a private worker thread; the creating thread drives progress with
 * qlinq_service(). All context/endpoint/stream operations use the creating
 * thread. Logging and experimental record callbacks must not call the API.
 * Closed endpoint and stream handles remain valid until context destruction.
 */

#ifndef QLINQ_H
#define QLINQ_H

#include "group_policy.h"
#include "repair_policy.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef QLINQ_MAX_PATHS
#define QLINQ_MAX_PATHS 4U
#endif
#define QLINQ_MAX_CONNECTIONS 1024U
#define QLINQ_MAX_FEC_OBJECT_BYTES (1024U * 1024U)
#define QLINQ_MAX_FEC_RECORD_BYTES UINT16_MAX
#define QLINQ_MAX_QUIC_PATHS 16U
#define QLINQ_MAX_RELIABLE_WORK 16U
#define QLINQ_MAX_REPAIR_BATCH_SYMBOLS 64U
#define QLINQ_STREAM_NAME_CAPACITY 64U
#define QLINQ_MAX_INITIAL_CWND_PACKETS 65535U
#define QLINQ_SCHEDULER_OPS_VERSION 2U

typedef struct qlinq_context qlinq_context_t;
typedef struct qlinq_endpoint qlinq_endpoint_t;
typedef struct qlinq_stream qlinq_stream_t;
typedef struct qlinq_event qlinq_event_t;
struct pollfd;

typedef enum {
  QLINQ_STATUS_OK = 0,
  QLINQ_STATUS_AGAIN = 1,
  QLINQ_STATUS_INVALID = -1,
  QLINQ_STATUS_STATE = -2,
  QLINQ_STATUS_NO_MEMORY = -3,
  QLINQ_STATUS_IO = -4,
  QLINQ_STATUS_RESOURCE_LIMIT = -5
} qlinq_status_t;

typedef enum {
  QLINQ_CONTENT_VIDEO = 0,
  QLINQ_CONTENT_AUDIO = 1,
  QLINQ_CONTENT_INPUT = 2,
  QLINQ_CONTENT_TEXT = 3,
  QLINQ_CONTENT_DATA = 4,
  QLINQ_CONTENT_TELEMETRY = 6
} qlinq_content_type_t;

typedef enum {
  QLINQ_DELIVERY_DATAGRAM = 0,
  QLINQ_DELIVERY_RELIABLE = 1,
  QLINQ_DELIVERY_FIXEDRATE = 2,
  QLINQ_DELIVERY_RATELESS = 3
} qlinq_delivery_t;

typedef enum {
  QLINQ_PROTOCOL_V2 = 0,
  QLINQ_PROTOCOL_MOQ_LITE_07 = 1
} qlinq_protocol_t;

typedef enum {
  QLINQ_STREAM_OPEN = 0,
  QLINQ_STREAM_CLOSED
} qlinq_stream_state_t;

typedef enum {
  QLINQ_REPAIR_AUTO = 0,
  QLINQ_REPAIR_INDEXED = 1,
  QLINQ_REPAIR_RATELESS = 2
} qlinq_repair_mode_t;

typedef enum {
  QLINQ_CC_DEFAULT = 0,
  QLINQ_CC_RENO,
  QLINQ_CC_PICO,
  QLINQ_CC_CUBIC,
  /* Value 4 is reserved for the transport's internal Cuback policy. */
  QLINQ_CC_BBR = 5
} qlinq_congestion_control_t;
typedef enum {
  QLINQ_PACING_DEFAULT = 0,
  QLINQ_PACING_DISABLED,
  QLINQ_PACING_ENABLED
} qlinq_pacing_t;

typedef enum {
  QLINQ_LOG_DEBUG = 0,
  QLINQ_LOG_INFO,
  QLINQ_LOG_WARNING,
  QLINQ_LOG_ERROR
} qlinq_log_level_t;

typedef struct {
  qlinq_log_level_t level;
  const char *component;
  uint32_t peer_id;
  size_t path_index;
  const char *message;
} qlinq_log_event_t;

typedef void (*qlinq_log_callback_t)(void *user_data,
                                     const qlinq_log_event_t *event);

/* Experimental synchronous record delivery. The event and its record payload
 * are borrowed and valid only for this call. The callback must consume or copy
 * them before returning, must not release the event, and must not call QLINQ.
 * The context owner thread invokes the callback from qlinq_service(). Return
 * true after consuming the record; false applies the normal resource-limit
 * rejection policy for the delivery mode. */
typedef bool (*qlinq_record_callback_t)(void *user_data,
                                        const qlinq_event_t *event);

/* Optional synchronous control and lifecycle event delivery. When set,
 * non-record events are delivered synchronously on the owner thread in causal
 * order before any subsequent record_callback invocation instead of being
 * queued for qlinq_next_event(). The event and borrowed strings are valid only
 * for this call; the callback must not release the event and must not call
 * QLINQ. */
typedef void (*qlinq_event_callback_t)(void *user_data,
                                       const qlinq_event_t *event);

typedef struct {
  /* Zero selects the documented transport default for every limit. */
  size_t max_connections;
  size_t max_subscriptions_per_peer; /* independently in each publishing
                                        direction */
  /* Hard cap for live FEC receive objects. qlinq derives a smaller active
   * window from observed receive rate and path RTT, then grows up to this
   * cap when the BDP requires it. */
  size_t max_active_receive_objects_per_peer;
  size_t max_repair_requests_per_second;
  size_t max_aggregate_repair_requests_per_second;
  size_t max_aggregate_nack_requests_per_second;
  size_t max_egress_packets_per_socket;
  size_t max_egress_bytes_per_socket;
  size_t max_receive_memory_bytes;
  size_t max_codec_memory_bytes;
  size_t max_recovery_cache_bytes;
  size_t max_stream_egress_bytes;
  size_t max_total_stream_egress_bytes;
  size_t max_reliable_record_bytes;
  size_t max_fec_record_bytes;
  /* UDP send/receive ceiling (default 1280, range 1200..1500); native path
   * discovery starts at 1200 and currently probes up to at most 1472 bytes. */
  size_t max_udp_payload_bytes;
  size_t max_packets_per_service;
  /* Pause data-stream admission when unsent bytes reach this threshold.
   * One accepted frame can cross it. Zero disables the threshold. */
  size_t max_stream_unsent_bytes;
} qlinq_limits_t;

/* TLS key agreement only; authentication is configured independently.
 * Zero preserves the existing P-256 default. */
typedef enum {
  QLINQ_TLS_GROUP_CLASSICAL = 0,
  QLINQ_TLS_GROUP_PREFER_HYBRID,
  QLINQ_TLS_GROUP_REQUIRE_HYBRID
} qlinq_tls_group_policy_t;

typedef enum {
  QLINQ_TLS_EXCHANGE_PENDING = 0,
  QLINQ_TLS_EXCHANGE_CLASSICAL,
  QLINQ_TLS_EXCHANGE_HYBRID,
  QLINQ_TLS_EXCHANGE_REJECTED
} qlinq_tls_exchange_t;
typedef enum {
  QLINQ_TLS_HANDSHAKE_PENDING = 0,
  QLINQ_TLS_HANDSHAKE_FULL,
  QLINQ_TLS_HANDSHAKE_PSK
} qlinq_tls_handshake_t;
typedef enum {
  QLINQ_TLS_HYBRID_NOT_PROBED = 0, /* classical policy */
  QLINQ_TLS_HYBRID_AVAILABLE,
  QLINQ_TLS_HYBRID_UNAVAILABLE
} qlinq_tls_hybrid_capability_t;
typedef struct {
  qlinq_tls_group_policy_t configured_policy;
  qlinq_tls_hybrid_capability_t local_hybrid_capability;
  char local_hybrid_reason[64];
  bool complete;
  uint16_t selected_group; /* zero explicitly means unknown/no key share */
  char selected_group_name[32];
  qlinq_tls_exchange_t exchange;
  bool policy_accepted;
  qlinq_tls_handshake_t handshake;
  bool verify_peer;
  char rejection_reason[64];
} qlinq_tls_info_t;

/* Strict spellings: classical, prefer-hybrid, require-hybrid. */
const char *qlinq_tls_group_policy_name(qlinq_tls_group_policy_t policy);
bool qlinq_tls_group_policy_parse(const char *text,
                                  qlinq_tls_group_policy_t *policy);

typedef struct {
  const uint8_t *data;
  size_t size;
} qlinq_bytes_t;

typedef struct {
  /* qlinq copies the secret. An empty secret is valid but is intended only for
   * isolated deployments. */
  const void *shared_secret;
  size_t shared_secret_size;
  const char *certificate_file;
  const char *private_key_file;
  const char *trust_store_file;
  bool verify_peer;
  bool allow_insecure_peer;
  qlinq_tls_group_policy_t tls_group_policy;
  /* creation consumes bytes synchronously; absent buffer is {NULL, 0}; supply
   * either file pair or PEM pair (leaf-first chain and unencrypted key); trust
   * may come from file, PEM bundle, or default system store */
  qlinq_bytes_t certificate_pem, private_key_pem, trust_store_pem;
  /* optional 32-byte SHA-256 digest of leaf DER SPKI; layered on peer cert and
   * name verification */
  qlinq_bytes_t peer_spki_sha256;
  /* client TLS identity/SNI, defaulting to first remote address */
  const char *tls_server_name;
} qlinq_security_config_t;

typedef struct {
  bool enabled;
  /* source sets group_address, port, and interface_address; receiver may set
   * only interface_address */
  const char *group_address;
  uint16_t port;
  const char *interface_address;
  uint64_t startup_rate_bytes_per_second;
  uint64_t minimum_rate_bytes_per_second;
  uint64_t maximum_rate_bytes_per_second;
  uint64_t aggregate_rate_bytes_per_second;
  uint32_t feedback_timeout_ms;
} qlinq_group_delivery_config_t;

typedef struct {
  uint32_t interface_index;
  const char *interface_name;
  const char *local_address;
  int address_family;
} qlinq_interface_info_t;

/* synchronous owner-thread filter for newly discovered or multihome interfaces.
 * strings in iface are borrowed and valid only during the callback. return true
 * to bind and open a path for this interface/address, or false to ignore it.
 * explicit bind addresses bypass this filter, including when they return.
 * the callback must not call QLINQ through the delivering context. */
typedef bool (*qlinq_interface_callback_t)(void *user_data,
                                           qlinq_endpoint_t *endpoint,
                                           const qlinq_interface_info_t *iface);

typedef struct {
  int fd;
  int address_family;
  uint32_t interface_index;
  const char *interface_name; /* may be "" for wildcard primary */
  bool is_primary;
} qlinq_socket_info_t;

typedef struct {
  uint32_t peer_id;
  qlinq_content_type_t content_type;
  qlinq_delivery_t delivery;
  const char *stream_name;
} qlinq_track_admission_info_t;

/* synchronous owner-thread veto invoked before installing an incoming peer
 * subscription or offering Flexicast membership. strings in info are borrowed
 * for this call; callback must not call QLINQ. return true to allow, false to
 * reject. */
typedef bool (*qlinq_track_admission_callback_t)(
    void *user_data, qlinq_endpoint_t *endpoint,
    const qlinq_track_admission_info_t *info);

/* synchronous owner-thread hook invoked after socket() and before bind().
 * return true to continue opening the path, or false to abort it.
 * if the callback already confined the socket to the target interface (e.g.
 * Android android_setsocknetwork), set *egress_confined_out = true so the
 * poll host skips SO_BINDTODEVICE/IP_BOUND_IF.
 * the callback must not call QLINQ through the delivering context. */
typedef bool (*qlinq_socket_callback_t)(void *user_data,
                                        qlinq_endpoint_t *endpoint,
                                        const qlinq_socket_info_t *sock,
                                        bool *egress_confined_out);

#include "qlinq_scheduler.h"

typedef struct {
  /* lower priority value is preferred (0 = highest priority) */
  uint32_t priority;
  /* hard egress cap in bytes per second (0 = unlimited) */
  uint64_t max_bytes_per_second;
} qlinq_uplink_policy_t;

typedef struct {
  const char *bind_addresses[QLINQ_MAX_PATHS];
  size_t bind_address_count;
  const char *remote_addresses[QLINQ_MAX_PATHS];
  size_t remote_address_count;
  uint16_t port;
  uint64_t idle_timeout_ms;
  /* Idle active-path probe interval. Zero disables active-path probes.
   * Standby paths use a jittered recovery probe interval. */
  uint32_t path_probe_interval_ms;
  /* Incomplete FEC object idle timeout; zero selects 2,000 ms. Increase for
   * slow TDMA links so repair traffic can arrive before assembly expires. */
  uint32_t receive_object_timeout_ms;
  /* QUIC handshake deadline as a multiple of smoothed RTT. Zero keeps the
   * Quicly default (400); lossy, scheduled links may need a larger budget. */
  uint32_t handshake_timeout_rtt_multiplier;
  /* Initial QUIC RTT estimate in milliseconds. Zero keeps Quicly's default. */
  uint32_t initial_rtt_ms;
  bool reconnect_enabled;
  uint32_t reconnect_initial_delay_ms;
  uint32_t reconnect_max_delay_ms;
  qlinq_security_config_t security;
  qlinq_group_delivery_config_t group_delivery;
  qlinq_repair_mode_t repair_mode;
  qlinq_congestion_control_t congestion_control;
  /* BBR enables pacing by default and rejects QLINQ_PACING_DISABLED. */
  qlinq_pacing_t pacing;
  qlinq_limits_t limits;
  /* exact interface allowlist for paths discovered after startup. initial
   * bind addresses are restored independently of this allowlist. */
  const char *path_interface_names[QLINQ_MAX_PATHS];
  size_t path_interface_count;
  /* per-uplink priority and bandwidth cap, indexed by uplink_id */
  qlinq_uplink_policy_t uplink_policies[QLINQ_MAX_PATHS];
  /* Initial congestion window per QUIC path. Zero preserves the default of
   * 100 packets; explicit values are 1..QLINQ_MAX_INITIAL_CWND_PACKETS.
   * Quicly applies a two-packet minimum and also uses this window as the
   * temporary flight cap during path recovery. Fixed at endpoint creation. */
  uint32_t initial_cwnd_packets;
  /* number of packets to jumpstart CWND upon first RTT measurement */
  uint32_t default_jumpstart_packets;
  /* maximum jumpstart packets permitted for resumed sessions */
  uint32_t max_jumpstart_packets;
  /* discover existing interfaces at startup using the configured filters */
  bool multihome;
  /* optional filter callback for discovered interfaces; overrides default
   * virtual/loopback exclusion when set */
  qlinq_interface_callback_t interface_callback;
  void *interface_user_data;
  /* optional hook invoked after socket() and before bind() on each UDP path */
  qlinq_socket_callback_t socket_callback;
  void *socket_user_data;
  /* default repair policy for FEC streams on this endpoint */
  qlinq_repair_policy_t repair_policy;
  /* test-only packet loss simulation percentage (0..100; 0 disables) */
  uint8_t simulated_loss_rate;
  /* opt into the experimental internal Cuback congestion controller */
  bool experimental_cuback;
  /* default route policy for streams on this endpoint */
  qlinq_route_policy_t route_policy;
  /* MoQ Lite datagram publishers do not support plan_datagram. Opening
   * such a publisher with the hook configured returns QLINQ_STATUS_INVALID. */
  const qlinq_scheduler_ops_t *scheduler_ops;
  void *scheduler_user_data;
  /* Maximum concurrently scheduled native paths. Zero selects four. */
  uint8_t max_active_paths;
  /* optional interface for each explicit bind address; when set, initial
   * binding and subsequent restoration both require the specified interface */
  const char *bind_interface_names[QLINQ_MAX_PATHS];
  /* wire protocol selection; zero selects QLINQ_PROTOCOL_V2 */
  qlinq_protocol_t protocol;
  /* optional RFC 3986 path-abempty (with optional ?query) sent in client
   * moq-lite-07 SETUP parameter 0x2 (Path); NULL or empty uses default path */
  const char *moq_session_path;
  /* default group delivery policy for Flexicast streams on this endpoint */
  qlinq_group_policy_t group_policy;
  /* optional veto invoked before installing an incoming peer subscription or
   * offering Flexicast membership */
  qlinq_track_admission_callback_t track_admission_callback;
  void *track_admission_user_data;
} qlinq_endpoint_config_t;

typedef struct {
  /* Zero values select 1,024 events and 64 MiB of event allocations (metadata,
   * copied payloads and strings). */
  size_t max_queued_events;
  size_t max_queued_event_bytes;
  /* Log strings are borrowed and valid only during the callback. */
  qlinq_log_callback_t log_callback;
  void *log_user_data;
  /* Experimental opt-in alternative to queued QLINQ_EVENT_RECORD events. */
  qlinq_record_callback_t record_callback;
  void *record_user_data;
  /* Optional opt-in synchronous alternative to queued non-record events. */
  qlinq_event_callback_t event_callback;
  void *event_user_data;
} qlinq_context_config_t;

typedef struct {
  qlinq_content_type_t content_type;
  qlinq_delivery_t delivery;
  const char *name;
  /* optional per-stream repair policy override */
  qlinq_repair_policy_t repair_policy;
  /* reorder FEC coding objects before delivery on subscribed DATA streams */
  bool ordered_delivery;
  /* subscribe only one ready peer at a time; fail over on disconnect */
  bool single_publisher;
  /* optional per-stream route policy override */
  qlinq_route_policy_t route_policy;
  /* Lite publications only: timestamp ticks per second. Zero is scale-less. */
  uint64_t moq_timescale;
  /* optional per-stream group policy override */
  qlinq_group_policy_t group_policy;
} qlinq_stream_config_t;

/* Payload bytes retain transport.h wire compatibility. FEC DATA records are
 * grouped by the transport: received group_id/sequence identify that coding
 * object, not each original record. Other delivery modes retain object IDs. */
typedef struct {
  uint64_t group_id;
  uint64_t sequence;
  const void *data;
  size_t size;
  bool keyframe;
  uint8_t priority;
  qlinq_route_policy_t route_policy;
  uint8_t deadline_mode;       /* qlinq_deadline_mode_t, defaults to INHERIT */
  uint64_t deadline_budget_us; /* relative lifetime for FINITE */
  /* local to grouped FEC sends; equal classes may share a block */
  uint8_t fec_bucket_class;
  bool flush_fec_block; /* close this class's block after this record */
  /* populated on received QLINQ_EVENT_RECORD when a playout deadline exists */
  bool has_playout_deadline;
  uint64_t playout_expires_ns; /* CLOCK_MONOTONIC nanoseconds */
  /* Timed MoQ Lite publication: group_id is the first frame's timestamp.
   * Subsequent frame timestamps are nondecreasing and precede the next group.
   * Datagram timestamps are independent of sequence. Zero is a valid tick. */
  uint64_t moq_timestamp;
  /* Receive only: decoded track timescale; zero for native/scale-less tracks.
   */
  uint64_t moq_timescale;
} qlinq_record_t;

typedef enum {
  QLINQ_SEND_SENT = 0,
  QLINQ_SEND_BUFFERED,
  QLINQ_SEND_NO_SUBSCRIBERS,
  QLINQ_SEND_PARTIAL,
  QLINQ_SEND_WOULD_BLOCK,
  QLINQ_SEND_INVALID,
  QLINQ_SEND_FAILED
} qlinq_send_result_t;

typedef enum {
  QLINQ_EVENT_PEER_READY,
  QLINQ_EVENT_PEER_REJECTED,
  QLINQ_EVENT_PEER_DISCONNECTED,
  QLINQ_EVENT_SUBSCRIBER_JOINED,
  QLINQ_EVENT_SUBSCRIBER_LEFT,
  QLINQ_EVENT_RECORD,
  QLINQ_EVENT_RECORD_LOST,
  QLINQ_EVENT_KEYFRAME_REQUESTED,
  QLINQ_EVENT_STREAM_WRITABLE,
  QLINQ_EVENT_ERROR,
  QLINQ_EVENT_RECORD_EXPIRED,
  QLINQ_EVENT_ANNOUNCE
} qlinq_event_type_t;

typedef struct {
  bool active;  /* true on announce start or update, false on end */
  bool updated; /* true on claim update for an active broadcast */
  bool lost;    /* true on end when peer reported source/route loss */
  bool minted;  /* true when the peer minted this broadcast identity */
  uint64_t announce_id;
  uint64_t epoch;
  uint64_t cost;
  uint8_t priority;
  /* Owned by the event and valid until qlinq_event_release(). Both buffers
   * are NUL-terminated; explicit lengths preserve any embedded NUL bytes. */
  const char *broadcast_path;
  size_t broadcast_path_len;
  const char *identity;
  size_t identity_len;
} qlinq_announce_t;

typedef struct {
  uint64_t error_code;
  int64_t raw_error;
  bool application_error;
  bool quic_error;
  uint64_t offending_frame_type;
  bool remote;
  /* Connection state captured before teardown. was_ready means authenticated
   * application readiness was reached, not merely that QUIC connected. */
  bool was_ready;
  bool outgoing;
  /* Owned by the event and valid until qlinq_event_release(). */
  const char *reason;
} qlinq_disconnect_t;

struct qlinq_event {
  qlinq_event_type_t type;
  qlinq_endpoint_t *endpoint;
  qlinq_stream_t *stream;
  uint32_t peer_id;
  qlinq_content_type_t content_type;
  qlinq_delivery_t delivery;
  char stream_name[QLINQ_STREAM_NAME_CAPACITY];
  qlinq_record_t record;
  qlinq_disconnect_t disconnect;
  qlinq_announce_t announce;
  qlinq_status_t status;
  const char *message;
  /* Private ownership token used by qlinq_event_release(). */
  void *_private;
};

typedef struct {
  uint64_t connections_accepted;
  uint64_t connections_rejected;
  uint64_t connections_closed;
  uint64_t reconnect_attempts;
  uint64_t reconnect_succeeded;
  uint64_t reconnect_failed;
  uint64_t protocol_errors;
  uint64_t records_received;
  /* Public receive-bridge totals. queued/copy fields count successful queued
   * records only; callback fields count synchronous record callbacks only. */
  uint64_t record_events_queued;
  uint64_t record_payload_bytes_copied;
  uint64_t record_callbacks_accepted;
  uint64_t record_callbacks_rejected;
  /* All completed datagram objects, including those needing no FEC decode. */
  uint64_t fec_objects_recovered;
  uint64_t fec_objects_lost;
  uint64_t repair_requests_sent;
  uint64_t repair_requests_coalesced;
  uint64_t repair_requests_deferred;
  uint64_t repair_requests_received;
  /* Symbols admitted to the QUIC datagram queue, not delivery confirmations. */
  uint64_t repair_symbols_sent;
  /* Retained source payload allocations; excludes the fixed inline table. */
  size_t recovery_cache_payload_bytes;
  size_t recovery_cache_peak_payload_bytes;
  size_t recovery_cache_entries;
  size_t recovery_cache_peak_entries;
  /* Reliable output allocations, including frame headers and vector capacity.
   * These are separate from datagram/socket queued_bytes below. */
  size_t stream_egress_bytes;
  size_t stream_egress_peak_bytes;
  size_t stream_egress_frames;
  size_t stream_egress_peak_frames;
  size_t stream_egress_vector_capacity;
  size_t stream_egress_peak_vectors;
  uint64_t stream_egress_blocked;
  uint64_t stream_control_failures;
  uint64_t group_packets_sent;
  uint64_t group_packets_received;
  uint64_t group_native_packets_sent;
  uint64_t group_fallbacks;
  uint64_t group_rekeys;
  size_t active_group_flows;
  size_t active_group_members;
  size_t active_connections;
  size_t queued_packets;
  size_t queued_bytes;

  /* Repair request modes. Received mode counts exclude requests rejected by
   * the per-peer limiter or lacking a known subscription. Whole-object
   * requests are a subset of sent indexed/rateless requests. */
  uint64_t repair_indexed_requests_sent;
  uint64_t repair_indexed_requests_received;
  uint64_t repair_rateless_requests_sent;
  uint64_t repair_rateless_requests_received;
  uint64_t repair_whole_object_requests_sent;
  uint64_t repair_rateless_symbols_sent;
  /* Incoming requests refused by per-peer or endpoint-wide rate limits. */
  uint64_t repair_requests_throttled;
  uint64_t repair_requests_aggregate_throttled;
  /* Requests exhausting fresh parity IDs; systematic fallback may succeed. */
  uint64_t repair_rateless_exhausted;
  /* Requests for a known track whose source object is no longer cached. */
  uint64_t repair_cache_misses;
  /* Requests whose repair batch could not be built, including invalid symbol
   * selections and failure of any systematic fallback. */
  uint64_t repair_build_failures;
  /* Requests whose response could not be fully queued, including a full queue
   * before generation or partial admission. Counts requests, not symbols. */
  uint64_t repair_queue_failures;
  /* Subset of fec_objects_recovered that required successful FEC decoding. */
  uint64_t fec_objects_decoded;

  uint64_t recovery_checkpoints_sent;
  uint64_t recovery_checkpoints_received;
  uint64_t recovery_checkpoint_acks_sent;
  uint64_t recovery_checkpoint_acks_received;
  /* Released source objects, including releases when subscribers leave. */
  uint64_t recovery_cache_releases;
  /* Publish attempts blocked because their source object could not be cached.
   */
  uint64_t recovery_cache_backpressure;
  /* Connection/track states awaiting checkpoint ACK progress, not frames. */
  size_t recovery_checkpoints_pending;
  /* Maximum pending age in milliseconds, reset by partial ACK progress. */
  uint64_t recovery_oldest_checkpoint_age_ms;

  uint64_t udp_would_block;
  uint64_t udp_send_errors;
  uint64_t egress_packets_dropped;
  /* Maximum individual socket queue peaks, not aggregate endpoint peaks. */
  size_t egress_peak_packets;
  size_t egress_peak_bytes;
  /* Transport publication results; excludes public API prevalidation failures
   * and later group flushes. Delivered means accepted for sending to every
   * eligible recipient, not acknowledged application delivery. */
  uint64_t publish_delivered;
  uint64_t publish_buffered;
  uint64_t publish_no_recipients;
  uint64_t publish_partial;
  uint64_t publish_backpressure;
  uint64_t publish_invalid;
  uint64_t publish_errors;

  size_t assembler_memory_bytes;
  size_t codec_memory_bytes;
  uint64_t resource_limit_errors;
  uint64_t malformed_datagrams;
  uint64_t datagrams_received;
  uint64_t stream_frames_received;
  uint64_t track_ends_sent;
  uint64_t track_ends_received;
  size_t assembler_peak_memory_bytes;
  size_t codec_peak_memory_bytes;
  /* UDP datagrams and payload bytes successfully handed to the socket. */
  uint64_t udp_packets_sent;
  uint64_t udp_bytes_sent;
  /* Application payload and qlinq framing bytes counted at send admission.
   * Each unicast copy counts separately. A shared group copy counts once. */
  uint64_t proactive_source_symbols_sent;
  uint64_t proactive_source_bytes_sent;
  uint64_t proactive_parity_symbols_sent;
  uint64_t proactive_parity_bytes_sent;
  uint64_t reactive_repair_bytes_sent;
  uint64_t datagram_framing_bytes_sent;
  uint64_t reliable_payload_bytes_sent;
  uint64_t reliable_framing_bytes_sent;
  /* First observed primary-path congestion state and subsequent transitions,
   * summed over connections. */
  uint64_t quic_cc_limited_entries;
  uint64_t quic_app_limited_entries;
  /* Admission obstacles observed during individual publication attempts and
   * grouped flushes. A full congestion window can coincide with a queue block.
   */
  uint64_t publish_blocked_path_budget;
  uint64_t publish_blocked_quic_datagram_queue;
  uint64_t publish_blocked_cwnd;
  uint64_t publish_blocked_sent_cache;
  uint64_t publish_blocked_stream_sendbuf;
  uint64_t publish_blocked_control_pending;
  /* Records delivered from systematic symbols before block completion. */
  uint64_t early_records_delivered;
  /* changes when local paths or connection bindings change */
  uint64_t topology_generation;
  /* bits identify configured uplinks; active means an open local path */
  uint32_t configured_uplink_mask;
  uint32_t active_uplink_mask;
  uint64_t scheduler_invocations;
  uint64_t scheduler_commits;
  uint64_t scheduler_defers;
  uint64_t scheduler_validation_errors;
  uint64_t publish_expired_before_wire;
  uint64_t records_expired_at_playout;
  uint64_t nacks_suppressed_by_deadline;
  uint64_t repairs_suppressed_by_deadline;
  uint64_t obsolete_repairs_dropped;
  uint64_t dgrams_preempted_by_importance;
  uint64_t multipath_pinned_blocks;
  uint64_t multipath_striped_blocks;
  uint64_t sbd_demotions;
  uint64_t active_path_promotions;
  uint64_t hysteresis_suppressed_switches;
  /* positive finite admission estimates, counted per path evaluation, not
   * distinct blocked objects; maximum is a requested delay, not elapsed wait */
  uint64_t datagram_admission_waits;
  uint64_t datagram_admission_wait_max_ns;
  /* active partial objects and oldest age since first received symbol;
   * entirely missing objects are tracked by recovery checkpoints instead */
  size_t fec_pending_objects;
  uint64_t fec_oldest_pending_age_ms;
  /* time from first received symbol to completion across all completed
   * datagram objects, including systematic replay and no-loss assembly;
   * not end-to-end recovery latency; wholly missing prefixes are excluded */
  uint64_t fec_assembly_ms_total;
  uint64_t fec_assembly_ms_max;

  /* breakdown of group_fallbacks by policy trigger */
  uint64_t group_feedback_fallbacks;
  uint64_t group_slow_member_fallbacks;
} qlinq_endpoint_stats_t;

typedef struct {
  qlinq_stream_state_t state;
  uint64_t records_sent;
  uint64_t records_received;
  uint64_t objects_lost;
  size_t subscribers;
  bool writable;
} qlinq_stream_stats_t;

qlinq_context_t *qlinq_context_create(const qlinq_context_config_t *config);
void qlinq_context_destroy(qlinq_context_t *context);

/* listen() requires no remote addresses. connect() requires at least one.
 * The port is the listener's control port in both cases. */
qlinq_endpoint_t *qlinq_listen(qlinq_context_t *context,
                               const qlinq_endpoint_config_t *config);
/* listener-only opt-in policy for the private authentication request;
 * called on the owner thread before accepting auth or activating subscriptions.
 * credential is borrowed for this call; callback must not call QLINQ.
 * replaces shared-secret comparison on this listener. */
typedef bool (*qlinq_admission_callback_t)(void *user_data, uint32_t peer_id,
                                           qlinq_bytes_t credential);
qlinq_endpoint_t *qlinq_listen_with_admission(
    qlinq_context_t *context, const qlinq_endpoint_config_t *config,
    qlinq_admission_callback_t callback, void *user_data);

qlinq_endpoint_t *qlinq_connect(qlinq_context_t *context,
                                const qlinq_endpoint_config_t *config);

typedef struct {
  uint32_t peer_id;
  bool outgoing;
  bool ready;
  bool closing;
  /* Setup observations; ready remains the authenticated application barrier. */
  bool quic_ready;
  bool multipath_negotiated;
  bool protocol_ready;
  bool authenticated;
  qlinq_tls_info_t tls;
  /* Alternate-path validation events; the initial handshake path is excluded.
   */
  uint64_t paths_validated;
  uint64_t paths_validation_failed;
  char congestion_control[24];
  uint64_t jumpstart_applicable;
  uint32_t primary_jumpstart_cwnd;
  uint64_t quic_packets_sent;
  uint64_t quic_packets_lost;
  uint64_t quic_packets_lost_time_threshold;
  uint64_t quic_packets_late_acked;
  uint64_t quic_send_permitted;
  uint64_t quic_stream_bytes_sent;
  uint64_t quic_data_blocked_frames;
  uint64_t quic_stream_data_blocked_frames;
  uint64_t track_unsent_bytes;
  uint64_t track_retained_bytes;
  size_t track_streams;
  size_t track_flow_limited_streams;
  /* Negotiated ceilings after HELLO, zero until protocol_ready. The
   * subscription limit applies separately in each direction. */
  size_t max_reliable_record_bytes;
  size_t max_subscriptions_per_peer;
} qlinq_peer_info_t;

bool qlinq_endpoint_get_peer(qlinq_endpoint_t *endpoint, uint32_t peer_id,
                             qlinq_peer_info_t *info);

typedef enum {
  QLINQ_PATH_DISCOVERED,
  QLINQ_PATH_OPENING,
  QLINQ_PATH_VALIDATING,
  QLINQ_PATH_ACTIVE,
  QLINQ_PATH_DRAINING,
  QLINQ_PATH_FAILED
} qlinq_path_state_t;

/* Physical socket wire counters plus a connection snapshot. On listeners,
 * connection fields describe the first connected peer. Path indexes are
 * physical socket slots and can move after interface removal. Congestion-window
 * and in-flight values are QUIC packet bytes; timing fields are milliseconds.
 */
typedef struct {
  char interface_name[64];
  char local_address[64];
  uint16_t local_port;
  qlinq_path_state_t state;
  uint64_t bytes_sent;
  uint64_t bytes_received;
  uint64_t packets_sent;
  uint64_t packets_acked;
  uint64_t packets_lost;
  uint64_t bytes_acked;
  uint32_t smoothed_rtt_ms;
  uint32_t congestion_window_bytes;
  uint32_t bytes_in_flight;
  double relative_one_way_delay_ms;
  double ewma_latency_ms;
  /* index in path_interface_names or bind_addresses; UINT8_MAX if unmatched */
  uint8_t uplink_id;
  bool egress_confined;
  /* stable for this socket's lifetime, including after slot compaction */
  uint64_t incarnation;
} qlinq_path_info_t;

bool qlinq_endpoint_get_path(qlinq_endpoint_t *endpoint, size_t path_index,
                             qlinq_path_info_t *info);
/* Like qlinq_endpoint_get_path(), but populates connection-specific QUIC path
 * metrics for the specified peer_id rather than defaulting to the first
 * connected peer on a listener. */
bool qlinq_endpoint_get_peer_path(qlinq_endpoint_t *endpoint, uint32_t peer_id,
                                  size_t path_index, qlinq_path_info_t *info);
/* Frees closed stream handles on this endpoint that have no queued events
 * pending in the context. Callers must not dereference event.stream from
 * previously popped events targeting those closed streams afterward. Returns
 * the number of reclaimed stream handles. */
size_t qlinq_endpoint_reclaim_closed_streams(qlinq_endpoint_t *endpoint);
/* moq-lite-07 only: watch or unwatch peer broadcast announcements matching
 * prefix (empty string "" watches all broadcasts). Rejects invalid or
 * overlapping prefixes per draft-lcurley-moq-lite-07 section 8.5. */
qlinq_status_t qlinq_endpoint_watch_announces(qlinq_endpoint_t *endpoint,
                                              const char *prefix);
qlinq_status_t qlinq_endpoint_unwatch_announces(qlinq_endpoint_t *endpoint,
                                                const char *prefix);
/* current common datagram/FEC symbol payload capacity across usable native
 * paths; returns 0 when no path can currently accept a datagram */
size_t qlinq_endpoint_get_datagram_symbol_size(qlinq_endpoint_t *endpoint);
/* flushes buffered grouped records and pending recovery checkpoints */
qlinq_status_t qlinq_endpoint_flush(qlinq_endpoint_t *endpoint);
/* lightweight TX-only egress pump: advances clock, flushes egress and due
 * groups, and drives QUIC sends without poll(), recvmmsg(), or recovery NACK
 * timers */
qlinq_status_t qlinq_endpoint_pump_tx(qlinq_endpoint_t *endpoint);
/* Starts an orderly close while leaving the endpoint serviceable until its
 * QUIC close packets and socket queues drain. Automatic reconnect is stopped.
 */
qlinq_status_t qlinq_endpoint_shutdown(qlinq_endpoint_t *endpoint,
                                       const char *reason);
bool qlinq_endpoint_is_drained(qlinq_endpoint_t *endpoint);
/* stop one peer's delivery and begin closing its connection; other peers and
 * the listener stay active while callers continue servicing the context */
qlinq_status_t qlinq_endpoint_disconnect_peer(qlinq_endpoint_t *endpoint,
                                              uint32_t peer_id,
                                              const char *reason);
/* protocol close codes stay below QLINQ_APP_ERROR_MIN (0x40); callers may
 * pass 0 (NO_ERROR) or QLINQ_APP_ERROR_MIN..((1ULL << 62) - 1) */
#define QLINQ_APP_ERROR_MIN UINT64_C(0x40)

/* like qlinq_endpoint_disconnect_peer(), but sends a caller-defined QUIC
 * application error code (0 or QLINQ_APP_ERROR_MIN..((1ULL << 62) - 1)) */
qlinq_status_t qlinq_endpoint_disconnect_peer_with_error(
    qlinq_endpoint_t *endpoint, uint32_t peer_id, uint64_t app_error_code,
    const char *reason);
/* inspect a closing/draining outgoing connection, including failures before
 * QLINQ_EVENT_PEER_READY; pass reason_buf != NULL with reason_cap > 0 to copy
 * reason, or NULL with 0 for a pointer valid until the next QLINQ call */
bool qlinq_endpoint_get_client_close(qlinq_endpoint_t *endpoint,
                                     qlinq_disconnect_t *info, char *reason_buf,
                                     size_t reason_cap);
/* Replaces the identity used for future handshakes. Existing sessions retain
 * their current TLS state. Failure leaves the previous identity installed. */
qlinq_status_t qlinq_endpoint_reload_credentials(qlinq_endpoint_t *endpoint,
                                                 const char *certificate_file,
                                                 const char *private_key_file);
void qlinq_endpoint_close(qlinq_endpoint_t *endpoint);
qlinq_status_t qlinq_endpoint_wake_scheduler(qlinq_endpoint_t *endpoint);

/* A publishing stream accepts records from the application. A subscribed
 * stream produces QLINQ_EVENT_RECORD events. Subscriptions created before
 * authentication are remembered and activated when a peer becomes ready. */
/* One active stream per endpoint, direction, content type and name.
 * Delivery mode is immutable; conflicting opens return NULL with STATE status.
 * Publishers and subscribers for the same track must select the same mode. */
qlinq_stream_t *qlinq_publish(qlinq_endpoint_t *endpoint,
                              const qlinq_stream_config_t *config);
qlinq_stream_t *qlinq_subscribe(qlinq_endpoint_t *endpoint,
                                const qlinq_stream_config_t *config);
void qlinq_stream_close(qlinq_stream_t *stream);

bool qlinq_stream_is_writable(qlinq_stream_t *stream);
bool qlinq_endpoint_get_repair_policy(qlinq_endpoint_t *endpoint,
                                      qlinq_repair_policy_t *configured);
qlinq_status_t
qlinq_endpoint_set_repair_policy(qlinq_endpoint_t *endpoint,
                                 const qlinq_repair_policy_t *policy);
qlinq_status_t
qlinq_stream_set_repair_policy(qlinq_stream_t *stream,
                               const qlinq_repair_policy_t *policy);
bool qlinq_stream_get_repair_policy(qlinq_stream_t *stream,
                                    qlinq_repair_policy_t *configured,
                                    qlinq_effective_repair_policy_t *effective);
bool qlinq_endpoint_get_route_policy(qlinq_endpoint_t *endpoint,
                                     qlinq_route_policy_t *configured);
qlinq_status_t
qlinq_endpoint_set_route_policy(qlinq_endpoint_t *endpoint,
                                const qlinq_route_policy_t *policy);
qlinq_status_t
qlinq_stream_set_route_policy(qlinq_stream_t *stream,
                              const qlinq_route_policy_t *policy);
bool qlinq_stream_get_route_policy(qlinq_stream_t *stream,
                                   qlinq_route_policy_t *configured,
                                   qlinq_route_policy_t *effective);
bool qlinq_endpoint_get_group_policy(qlinq_endpoint_t *endpoint,
                                     qlinq_group_policy_t *configured);
qlinq_status_t
qlinq_endpoint_set_group_policy(qlinq_endpoint_t *endpoint,
                                const qlinq_group_policy_t *policy);
qlinq_status_t
qlinq_stream_set_group_policy(qlinq_stream_t *stream,
                              const qlinq_group_policy_t *policy);
bool qlinq_stream_get_group_policy(qlinq_stream_t *stream,
                                   qlinq_group_policy_t *configured,
                                   qlinq_effective_group_policy_t *effective);
typedef struct {
  bool expired;   /* true when the cutoff elapsed or became unsendable */
  bool retryable; /* true when a retry before cutoff_ns may succeed */
} qlinq_send_disposition_t;

qlinq_send_result_t qlinq_stream_send(qlinq_stream_t *stream,
                                      const qlinq_record_t *record);
/* Send a datagram or FEC record with an absolute CLOCK_MONOTONIC nanosecond
 * cutoff (matching record.playout_expires_ns and qlinq_monotonic_ns()).
 * Rejects cutoff_ns == 0, QLINQ_DEADLINE_NONE, reliable streams, and
 * moq-lite-07 endpoints with QLINQ_SEND_INVALID. */
qlinq_send_result_t
qlinq_stream_send_until(qlinq_stream_t *stream, const qlinq_record_t *record,
                        uint64_t cutoff_ns,
                        qlinq_send_disposition_t *disposition);
/* Revoke peer_id's subscription on this publishing stream, removing unicast
 * and Flexicast membership and resetting any MoQ Lite subscribe stream with
 * UNAUTHORIZED. */
qlinq_status_t qlinq_stream_revoke_peer(qlinq_stream_t *stream,
                                        uint32_t peer_id);
/* reliable records only; skips subscribers with full queues so PARTIAL means
 * some subscribers received the record. note: qlinq_stream_is_writable() and
 * QLINQ_EVENT_STREAM_WRITABLE still track all-subscriber readiness. */
qlinq_send_result_t qlinq_stream_send_independent(qlinq_stream_t *stream,
                                                  const qlinq_record_t *record);
/* Reliable publication to one subscribed peer on the stream's endpoint.
 * Zero peer_id or non-reliable delivery returns INVALID. A missing, closing
 * or unmatched peer returns NO_SUBSCRIBERS. Never broadcasts or returns
 * PARTIAL. On WOULD_BLOCK schedule a retry for this peer, since writable
 * events describe the whole stream. */
qlinq_send_result_t qlinq_stream_send_peer(qlinq_stream_t *stream,
                                           uint32_t peer_id,
                                           const qlinq_record_t *record);
/* flushes grouped records and emits end-of-track checkpoint metadata */
qlinq_status_t qlinq_stream_finish(qlinq_stream_t *stream);

/* Drives network and timer progress for at most timeout_ms. A negative timeout
 * waits until network/timer activity. Pending events and synchronous record
 * callbacks make this return immediately. No application callback is made from
 * another thread. */
qlinq_status_t qlinq_service(qlinq_context_t *context, int timeout_ms);

/* wake for one application fd (poll event bits). the fd is borrowed;
 * readiness is reported without reading/writing it. pending API events can
 * cause an immediate return with zero revents. pass fd=-1 to omit it. */
qlinq_status_t qlinq_service_fd(qlinq_context_t *context, int timeout_ms,
                                int fd, short events, short *revents);

/* like qlinq_service_fd(), but polls an arbitrary array of caller pollfds
 * alongside qlinq's internal sockets and interface monitor; caller reads
 * revents directly from fds[0..nfds-1]. */
qlinq_status_t qlinq_service_fds(qlinq_context_t *context, int timeout_ms,
                                 struct pollfd *fds, size_t nfds);

/* Pops one event, transferring its allocation to the caller and releasing
 * queue capacity. Record bytes and strings survive context destruction until
 * release; endpoint/stream handles survive only until context destruction.
 * Release each popped event exactly once. Do not release a copied event twice.
 */
bool qlinq_next_event(qlinq_context_t *context, qlinq_event_t *event);
void qlinq_event_release(qlinq_event_t *event);

qlinq_status_t qlinq_context_last_status(const qlinq_context_t *context);
/* Copies a snapshot without resetting counters. Call on the creating thread
 * before endpoint close. Counters last for the endpoint's lifetime; occupancy
 * and pending fields are gauges. The caller owns the copied values. */
bool qlinq_endpoint_get_stats(qlinq_endpoint_t *endpoint,
                              qlinq_endpoint_stats_t *stats);
bool qlinq_stream_get_stats(qlinq_stream_t *stream,
                            qlinq_stream_stats_t *stats);
/* current CLOCK_MONOTONIC time in milliseconds */
int64_t qlinq_monotonic_ms(void);
/* current CLOCK_MONOTONIC time in nanoseconds (matches playout_expires_ns) */
uint64_t qlinq_monotonic_ns(void);

#ifdef __cplusplus
}
#endif

#endif /* QLINQ_H */
