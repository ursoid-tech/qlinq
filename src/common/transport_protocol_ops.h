#ifndef QLINQ_TRANSPORT_PROTOCOL_OPS_H
#define QLINQ_TRANSPORT_PROTOCOL_OPS_H

#include "qlinq.h"
#include "transport.h"

#include "quicly.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct transport_protocol_ops {
  qlinq_protocol_t protocol;
  const char *alpn;
  size_t alpn_len;
  /* connection lifecycle hooks:
   * - on_connection_open cleans up its own partial state if it returns false;
   *   on_connection_close is only called for connections that opened cleanly.
   * - on_connection_close runs after quicly_free() has destroyed all streams,
   *   so on_stream_destroy can safely access conn->proto_state. */
  bool (*on_connection_open)(transport_t *t, transport_conn_t *conn,
                             bool is_client);
  void (*on_connection_service)(transport_t *t, transport_conn_t *conn);
  void (*on_connection_close)(transport_t *t, transport_conn_t *conn);
  /* Optional absolute service deadline in transport milliseconds. */
  int64_t (*connection_deadline)(const transport_conn_t *conn);
  /* stream lifecycle hooks (invoked after TLS barrier passes for receive) */
  quicly_error_t (*on_stream_open)(transport_t *t, transport_conn_t *conn,
                                   quicly_stream_t *stream);
  void (*on_stream_receive)(transport_t *t, transport_conn_t *conn,
                            quicly_stream_t *stream);
  void (*on_stream_stop_sending)(transport_t *t, transport_conn_t *conn,
                                 quicly_stream_t *stream, quicly_error_t err);
  void (*on_stream_reset)(transport_t *t, transport_conn_t *conn,
                          quicly_stream_t *stream, quicly_error_t err);
  void (*on_stream_destroy)(transport_t *t, transport_conn_t *conn,
                            quicly_stream_t *stream, quicly_error_t err);
  /* datagram receive hook */
  void (*on_datagram)(transport_t *t, transport_conn_t *conn,
                      ptls_iovec_t payload);
  /* per-protocol transport parameters, framing overhead and body ceilings */
  uint64_t (*max_streams_bidi)(const transport_t *t);
  size_t (*datagram_overhead)(const transport_t *t,
                              const transport_conn_t *conn);
  size_t (*datagram_body_cap)(const transport_t *t,
                              const transport_conn_t *conn);
  size_t (*max_stream_frame_bytes)(const transport_t *t);
  /* optional outbound protocol hooks (NULL selects default v2 path) */
  bool (*send_auth)(transport_t *t, transport_conn_t *conn,
                    const uint8_t *token, size_t token_len);
  bool (*respond_auth)(transport_t *t, transport_conn_t *conn, bool success);
  bool (*subscribe)(transport_t *t, transport_conn_t *conn,
                    const moq_track_id_t *track_id);
  bool (*unsubscribe)(transport_t *t, transport_conn_t *conn,
                      const moq_track_id_t *track_id);
  qlinq_send_result_t (*publish)(transport_t *t, const moq_object_t *obj,
                                 bool independent);
  bool (*finish_track)(transport_t *t, const moq_track_id_t *track_id);
  bool (*is_track_ready)(transport_t *t, const moq_track_id_t *track_id);
  bool (*is_track_settled)(const transport_t *t, const transport_conn_t *conn,
                           const moq_track_id_t *track_id, uint64_t group_id,
                           uint64_t object_id);
  size_t (*count_track_subscribers)(transport_t *t, transport_conn_t *conn,
                                    const moq_track_id_t *track_id);
  void (*on_publish_track)(transport_t *t, const moq_track_id_t *track_id,
                           bool active);
  bool (*revoke_subscriber)(transport_t *t, transport_conn_t *conn,
                            const moq_track_id_t *track_id);
  bool (*watch_announces)(transport_t *t, const char *prefix, bool watch);
  /* returns true if the protocol scheduled a deferred graceful close */
  bool (*on_shutdown)(transport_t *t, transport_conn_t *conn,
                      const char *reason);
} transport_protocol_ops_t;

extern const transport_protocol_ops_t qlinq_protocol_v2_ops;
extern const transport_protocol_ops_t qlinq_protocol_moq_lite_07_ops;

const transport_protocol_ops_t *
transport_protocol_ops_for(qlinq_protocol_t protocol);

size_t transport_protocol_datagram_overhead(const transport_t *t,
                                            const transport_conn_t *conn);
size_t transport_protocol_datagram_body_cap(const transport_t *t,
                                            const transport_conn_t *conn);
size_t transport_protocol_usable_datagram_payload(transport_conn_t *conn,
                                                  size_t path_index);

#endif
