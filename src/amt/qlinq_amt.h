#ifndef QLINQ_AMT_H
#define QLINQ_AMT_H

#include "qlinq.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct qlinq_amt qlinq_amt_t;

typedef enum {
  QLINQ_AMT_TO_QLINQ = 0, /* AMT gateway -> qlinq publisher */
  QLINQ_QLINQ_TO_AMT = 1  /* qlinq subscriber -> AMT relay */
} qlinq_amt_direction_t;

typedef struct {
  /* multicast SSM tuple carried across AMT: numeric IPv4 or IPv6 strings */
  const char *source_address;
  const char *group_address;
  uint16_t udp_port;
  uint16_t source_port; /* synthetic inner UDP source port; 0 selects 10000 */
} qlinq_amt_channel_t;

typedef struct {
  qlinq_amt_direction_t direction;
  /* qlinq leg: true listens for peers, false connects to remote peer(s) */
  bool qlinq_listen;
  qlinq_endpoint_config_t qlinq_endpoint;
  qlinq_stream_config_t qlinq_stream;

  /* AMT leg: remote relay IP (AMT_TO_QLINQ) or local bind IP (QLINQ_TO_AMT,
   * NULL selects 0.0.0.0 or ::); amt_port 0 selects 2268 */
  const char *amt_address;
  uint16_t amt_port;
  qlinq_amt_channel_t channel;

  /* QLINQ_TO_AMT relay options */
  uint32_t amt_path_mtu;         /* 0: 1500, range 576..65535 */
  unsigned max_amt_clients;      /* 0: 64, range 1..1024 */
  unsigned linux_gateway_family; /* 0: RFC 7450, or 4/6 Linux compatibility */

  /* demand gating: subscribe/join upstream when downstream reaches threshold
   * (0 selects 1 when !eager_subscribe) */
  size_t min_subscribers;
  bool eager_subscribe;

  /* optional forwarding cap and queue bounds (0: 4096 records / 64 MiB) */
  uint64_t record_limit;
  size_t max_queued_records;
  size_t max_queued_bytes;
  qlinq_log_callback_t log_callback;
  void *log_user_data;
} qlinq_amt_config_t;

typedef struct {
  uint64_t records_received;
  uint64_t bytes_received;
  uint64_t records_forwarded;
  uint64_t bytes_forwarded;
  uint64_t records_dropped;
  uint64_t amt_packets_rejected;
  uint64_t amt_send_errors;
  uint64_t amt_mtu_drops;
  uint64_t backpressure_events;
  uint64_t upstream_joins;
  uint64_t upstream_leaves;
  size_t queued_records;
  size_t queued_bytes;
  size_t amt_clients;
  size_t qlinq_subscribers;
  bool upstream_joined;
  bool completed;
  qlinq_endpoint_stats_t qlinq;
} qlinq_amt_stats_t;

qlinq_amt_t *qlinq_amt_open(const qlinq_amt_config_t *config);
qlinq_status_t qlinq_amt_service(qlinq_amt_t *bridge, int timeout_ms);
qlinq_status_t qlinq_amt_flush(qlinq_amt_t *bridge);
qlinq_status_t qlinq_amt_reload_credentials(qlinq_amt_t *bridge,
                                            const char *cert_file,
                                            const char *key_file);
qlinq_status_t qlinq_amt_shutdown(qlinq_amt_t *bridge, const char *reason);
bool qlinq_amt_is_drained(qlinq_amt_t *bridge);
bool qlinq_amt_get_stats(qlinq_amt_t *bridge, qlinq_amt_stats_t *stats);
void qlinq_amt_close(qlinq_amt_t *bridge);

#ifdef __cplusplus
}
#endif

#endif
