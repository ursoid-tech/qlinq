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
} transport_protocol_ops_t;

extern const transport_protocol_ops_t qlinq_protocol_v2_ops;

const transport_protocol_ops_t *
transport_protocol_ops_for(qlinq_protocol_t protocol);

size_t transport_protocol_datagram_overhead(const transport_t *t,
                                            const transport_conn_t *conn);
size_t transport_protocol_datagram_body_cap(const transport_t *t,
                                            const transport_conn_t *conn);
size_t transport_protocol_usable_datagram_payload(transport_conn_t *conn,
                                                  size_t path_index);

#endif
