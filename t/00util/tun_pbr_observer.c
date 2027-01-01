/* FEC identifiers are local to a connection; include the original QUIC
 * destination CID so both peers identify the same block across reconnects */
#include "transport_internal.h"
#include "transport_wire.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const char *connection_id(quicly_conn_t *conn, char *hex) {
  const quicly_cid_t *cid = quicly_get_original_dcid(conn);
  return ptls_hexdump(hex, cid->cid, cid->len);
}

bool __real_transport_queue_datagram_on_quic_path_deadline(
    transport_conn_t *, size_t, size_t, ptls_iovec_t, uint64_t,
    qlinq_scheduler_reason_t, const qlinq_route_policy_t *,
    transport_deadline_meta_t);

bool __wrap_transport_queue_datagram_on_quic_path_deadline(
    transport_conn_t *conn, size_t path, size_t limit, ptls_iovec_t datagram,
    uint64_t work_id, qlinq_scheduler_reason_t reason,
    const qlinq_route_policy_t *policy, transport_deadline_meta_t deadline) {
  bool staged = __real_transport_queue_datagram_on_quic_path_deadline(
      conn, path, limit, datagram, work_id, reason, policy, deadline);
  qlinq_wire_fec_header_t fec;
  if (staged && quicly_is_client(conn->quic) &&
      qlinq_wire_decode_fec_header(datagram.base, datagram.len, &fec) ==
          QLINQ_WIRE_OK &&
      !(fec.flags & QLINQ_WIRE_FEC_FLAG_PARITY)) {
    size_t header_size = qlinq_wire_fec_header_size(&fec);
    const uint8_t *row = datagram.base + header_size;
    size_t size = datagram.len - header_size;
    static const char prefix[] = "PBR_PROBE_VETH_";
    const uint8_t *end = row + size;
    while ((row = memmem(row, end - row, prefix, sizeof(prefix) - 1))) {
      row += sizeof(prefix) - 1;
      if (end - row < 2)
        break;
      if ((row[0] == 'B' || row[0] == 'C') && row[1] >= 'A' && row[1] <= 'Z') {
        char hex[QUICLY_MAX_CID_LEN_V1 * 2 + 1];
        fprintf(stderr,
                "pbr-expect %s %" PRIu64 " %" PRIu64 " %" PRIu64 " %c %c\n",
                connection_id(conn->quic, hex), fec.sub_id, fec.group_id,
                fec.object_id, row[0], row[1]);
      }
    }
  }
  return staged;
}

typedef struct {
  quicly_receive_datagram_frame_t super;
  quicly_receive_datagram_frame_t *original;
  char source[INET_ADDRSTRLEN];
} row_observer_t;

static void observe_row(quicly_receive_datagram_frame_t *self,
                        quicly_conn_t *conn, ptls_iovec_t data) {
  row_observer_t *observer = (row_observer_t *)self;
  qlinq_wire_fec_header_t fec;
  if (qlinq_wire_decode_fec_header(data.base, data.len, &fec) ==
      QLINQ_WIRE_OK) {
    char hex[QUICLY_MAX_CID_LEN_V1 * 2 + 1];
    fprintf(stderr, "pbr-row %s %" PRIu64 " %" PRIu64 " %" PRIu64 " %s %u %u\n",
            connection_id(conn, hex), fec.sub_id, fec.group_id, fec.object_id,
            observer->source, fec.symbol_index,
            !!(fec.flags & QLINQ_WIRE_FEC_FLAG_PARITY));
  }
  observer->original->cb(observer->original, conn, data);
}

quicly_error_t __real_quicly_receive(quicly_conn_t *, struct sockaddr *,
                                     struct sockaddr *,
                                     quicly_decoded_packet_t *);

quicly_error_t __wrap_quicly_receive(quicly_conn_t *conn, struct sockaddr *dst,
                                     struct sockaddr *src,
                                     quicly_decoded_packet_t *packet) {
  quicly_context_t *ctx = quicly_get_context(conn);
  if (quicly_is_client(conn) || !src || src->sa_family != AF_INET ||
      !ctx->receive_datagram_frame)
    return __real_quicly_receive(conn, dst, src, packet);

  /* runs synchronously after authentication, prior to FEC deduplication;
   * source is the UDP peer observed by the receive socket */
  row_observer_t observer = {.super.cb = observe_row,
                             .original = ctx->receive_datagram_frame};
  if (!inet_ntop(AF_INET, &((const struct sockaddr_in *)src)->sin_addr,
                 observer.source, sizeof(observer.source)))
    return __real_quicly_receive(conn, dst, src, packet);
  ctx->receive_datagram_frame = &observer.super;
  quicly_error_t ret = __real_quicly_receive(conn, dst, src, packet);
  ctx->receive_datagram_frame = observer.original;
  return ret;
}
