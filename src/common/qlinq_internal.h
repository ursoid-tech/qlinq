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
                                  const qlinq_repair_policy_t *endpoint_policy);
void qlinq_stream_to_track(const qlinq_stream_config_t *config,
                           moq_track_id_t *out);
void qlinq_populate_transport_config(const qlinq_endpoint_config_t *config,
                                     transport_config_t *out);
void qlinq_map_endpoint_stats(const transport_stats_t *ts, uint64_t rx_records,
                              qlinq_endpoint_stats_t *out);

#endif
