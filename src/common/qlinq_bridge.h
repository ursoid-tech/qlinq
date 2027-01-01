#ifndef QLINQ_BRIDGE_H
#define QLINQ_BRIDGE_H

#include "qlinq.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct qlinq_bridge qlinq_bridge_t;

typedef struct {
  /* true: listen for peers; false: connect to remote peer(s) */
  bool listen;
  qlinq_endpoint_config_t endpoint;
  qlinq_stream_config_t stream;
} qlinq_bridge_leg_config_t;

/* Metadata for an unchanged record on a timed MoQ Lite track. A GROUP's
 * group_id is its first frame's timestamp, in downstream moq_timescale units.
 */
typedef struct {
  uint64_t timestamp;
  uint64_t group_id;
} qlinq_bridge_timing_t;

/* Called on ingress, before queuing. subscription_start also marks a
 * publisher change. OK forwards, AGAIN skips the record, errors stop the
 * bridge. The event/payload is borrowed for the duration of the call. */
typedef qlinq_status_t (*qlinq_bridge_timing_callback_t)(
    void *user_data, const qlinq_event_t *event, bool subscription_start,
    qlinq_bridge_timing_t *timing);

/* Another track pair carried by the same two endpoint connections. */
typedef struct {
  qlinq_stream_config_t upstream;
  qlinq_stream_config_t downstream;
  qlinq_bridge_timing_callback_t timing_callback;
  void *timing_user_data;
} qlinq_bridge_track_config_t;

typedef struct {
  qlinq_bridge_leg_config_t upstream;
  qlinq_bridge_leg_config_t downstream;
  /* subscribe upstream once downstream subscribers reach threshold (0: 1) */
  size_t min_downstream_subscribers;
  bool eager_subscribe;
  /* reorder upstream FEC DATA coding objects before unpacking records */
  bool ordered_fec_data;
  /* finish downstream after upstream track end and recovery drain */
  bool propagate_track_end;
  /* optional forwarding cap; 0 means unlimited */
  uint64_t record_limit;
  /* bounded forwarding FIFO; 0 selects 4096 records and 64 MiB */
  size_t max_queued_records;
  size_t max_queued_bytes;
  qlinq_log_callback_t log_callback;
  void *log_user_data;
  /* optional received-record cap; 0 means unlimited */
  uint64_t receive_record_limit;
  qlinq_bridge_timing_callback_t timing_callback;
  void *timing_user_data;
  /* Track pairs share endpoint settings. Limits and demand are per track.
   * The array is read only during open; timing_user_data must outlive the
   * bridge. */
  const qlinq_bridge_track_config_t *additional_tracks;
  size_t additional_track_count;
} qlinq_bridge_config_t;

typedef struct {
  uint64_t records_received;
  uint64_t bytes_received;
  uint64_t records_forwarded;
  uint64_t bytes_forwarded;
  uint64_t records_partial;
  uint64_t records_dropped;
  uint64_t records_expired;
  uint64_t upstream_objects_lost;
  uint64_t downstream_backpressure;
  uint64_t upstream_subscriptions;
  uint64_t upstream_unsubscriptions;
  uint64_t track_ends_received;
  uint64_t track_ends_forwarded;
  size_t queued_records;
  size_t queued_bytes;
  size_t peak_queued_records;
  size_t peak_queued_bytes;
  size_t upstream_connections;
  size_t downstream_connections;
  size_t downstream_subscribers;
  bool upstream_subscribed;
  bool completed;
  qlinq_endpoint_stats_t upstream;
  qlinq_endpoint_stats_t downstream;
} qlinq_bridge_stats_t;

qlinq_bridge_t *qlinq_bridge_open(const qlinq_bridge_config_t *config);
qlinq_status_t qlinq_bridge_service(qlinq_bridge_t *bridge, int timeout_ms);
qlinq_status_t qlinq_bridge_flush(qlinq_bridge_t *bridge);
/* reloads requested leg identities atomically; retains existing identities if
 * either fails */
qlinq_status_t qlinq_bridge_reload_credentials(qlinq_bridge_t *bridge,
                                               const char *upstream_cert_file,
                                               const char *upstream_key_file,
                                               const char *downstream_cert_file,
                                               const char *downstream_key_file);
qlinq_status_t qlinq_bridge_shutdown(qlinq_bridge_t *bridge,
                                     const char *reason);
bool qlinq_bridge_is_drained(const qlinq_bridge_t *bridge);
bool qlinq_bridge_get_stats(qlinq_bridge_t *bridge,
                            qlinq_bridge_stats_t *stats);
void qlinq_bridge_close(qlinq_bridge_t *bridge);

#ifdef __cplusplus
}
#endif

#endif
