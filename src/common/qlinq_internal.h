#ifndef QLINQ_INTERNAL_H
#define QLINQ_INTERNAL_H

#include "qlinq.h"
#include "transport.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
  uint8_t *bytes;
  size_t size;
} qlinq_secret_t;

bool qlinq_delivery_valid(qlinq_delivery_t delivery);
uint8_t qlinq_delivery_flags(qlinq_delivery_t delivery);
bool qlinq_secret_copy(qlinq_secret_t *dst, const void *src, size_t size);
void qlinq_secret_clear(qlinq_secret_t *secret);
bool qlinq_secret_equal(const qlinq_secret_t *secret, const uint8_t *token,
                        size_t len);
bool qlinq_auth_respond(transport_t *transport, transport_conn_t *conn,
                        bool listener, const qlinq_secret_t *secret,
                        const uint8_t *token, size_t token_len,
                        bool *accepted_out);
void qlinq_dispatch_log(qlinq_log_callback_t callback, void *user_data,
                        bool *reentry_guard, const qlinq_log_event_t *event);
bool qlinq_dispatch_interface(qlinq_interface_callback_t callback,
                              void *user_data, qlinq_endpoint_t *endpoint,
                              bool *reentry_guard,
                              const qlinq_interface_info_t *info,
                              bool default_allow);
bool qlinq_validate_endpoint_config(const qlinq_endpoint_config_t *config,
                                    bool listener);
bool qlinq_validate_stream_config(const qlinq_stream_config_t *config,
                                  const qlinq_repair_policy_t *endpoint_policy,
                                  const qlinq_group_policy_t *endpoint_group,
                                  bool publish);
void qlinq_stream_to_track(const qlinq_stream_config_t *config,
                           moq_track_id_t *out);
void qlinq_populate_transport_config(const qlinq_endpoint_config_t *config,
                                     transport_config_t *out);

typedef void (*qlinq_track_end_cb_t)(void *user_data, uint64_t group_id,
                                     uint64_t object_id, uint32_t peer_id);
typedef void (*qlinq_pre_disconnect_cb_t)(void *user_data, uint32_t peer_id);
typedef void (*qlinq_bridge_control_cb_t)(void *user_data,
                                          const qlinq_event_t *event);

transport_t *qlinq_endpoint_transport(const qlinq_endpoint_t *endpoint);
bool qlinq_endpoint_has_ready_peer(const qlinq_endpoint_t *endpoint);
bool qlinq_context_in_callback(const qlinq_context_t *context);
void qlinq_stream_set_bridge_hooks(qlinq_stream_t *stream,
                                   qlinq_track_end_cb_t track_end_cb,
                                   qlinq_pre_disconnect_cb_t pre_disconnect_cb,
                                   void *user_data);
void qlinq_stream_set_end_bound(qlinq_stream_t *stream, uint64_t group_id,
                                uint64_t object_id);
uint64_t qlinq_stream_reorder_records_dropped(const qlinq_stream_t *stream);
bool qlinq_stream_recovery_settled(const qlinq_stream_t *stream,
                                   uint32_t peer_id, uint64_t group_id,
                                   uint64_t object_id);
void qlinq_stream_stop_subscription(qlinq_stream_t *stream);
bool qlinq_stream_has_active_publisher(const qlinq_stream_t *stream);
void qlinq_endpoint_reclaim_closed_streams(qlinq_endpoint_t *endpoint);
qlinq_endpoint_t *qlinq_open_bridge_endpoint(
    qlinq_context_t *context, const qlinq_endpoint_config_t *config,
    bool listener, qlinq_bridge_control_cb_t control_callback, void *user_data);

qlinq_send_result_t
qlinq_stream_send_cutoff(qlinq_stream_t *stream, const qlinq_record_t *record,
                         uint64_t cutoff_ns,
                         transport_publication_attempt_t *attempt);

#endif
