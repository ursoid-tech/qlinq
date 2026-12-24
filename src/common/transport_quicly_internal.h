/* transport_quicly_internal.h */

#ifndef QLINQ_TRANSPORT_QUICLY_INTERNAL_H
#define QLINQ_TRANSPORT_QUICLY_INTERNAL_H

#include "fec.h"
#include "portable_sockets.h"
#include "transport.h"
#include "transport_egress.h"
#include "transport_fec_state.h"
#include "transport_internal.h"
#include "transport_memory.h"
#include "transport_paths.h"
#include "transport_publish.h"
#include "transport_recovery.h"
#include "transport_repair.h"
#include "transport_scheduler.h"
#include "transport_stream.h"
#include "transport_subscriptions.h"
#include "transport_tls.h"
#include "transport_tracks.h"
#include "transport_wire.h"
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "picotls.h"
#include "picotls/openssl.h"
#include "quicly.h"
#include "quicly/defaults.h"
#include "quicly/sendstate.h"
#include "quicly/streambuf.h"

#define QLINQ_STREAM_MULTIPATH_SEND_BATCH 32U
#define QLINQ_STREAM_MULTIPATH_GSO_SEGMENTS 6U
#define QLINQ_STREAM_GSO_SEGMENTS 32U
#define QLINQ_PATHFLOW_UPDATE_MS 25U
#define QLINQ_GROUP_FLUSH_RETRY_MS 1U

typedef struct {
  bool callback_active;
  bool external_active;
} tq_scheduler_callback_guard_t;

static inline tq_scheduler_callback_guard_t
tq_enter_scheduler_callback(transport_t *t) {
  tq_scheduler_callback_guard_t prev = {
      .callback_active = t->scheduler_callback_active,
      .external_active =
          t->scheduler_external_active ? *t->scheduler_external_active : false};
  t->scheduler_callback_active = true;
  if (t->scheduler_external_active)
    *t->scheduler_external_active = true;
  return prev;
}

static inline void
tq_leave_scheduler_callback(transport_t *t,
                            tq_scheduler_callback_guard_t prev) {
  if (t->scheduler_external_active)
    *t->scheduler_external_active = prev.external_active;
  t->scheduler_callback_active = prev.callback_active;
}

static inline transport_staged_dgram_t *
tq_staged_at(const transport_conn_t *conn, size_t offset) {
  return &conn->dgram_stage[(conn->dgram_stage_head + offset) %
                            QLINQ_DGRAM_STAGE_CAPACITY];
}

static inline void tq_copy_interface_name(char destination[64],
                                          const char *name) {
  if (!destination || !name)
    return;
  snprintf(destination, 64, "%s", name);
}

/* transport_quicly_dgram.c */
extern quicly_datagram_scheduler_t tq_datagram_scheduler;
const transport_local_path_t *
tq_native_path_socket_stats(const transport_conn_t *conn, size_t path,
                            quicly_path_stats_t *out_stats);
const transport_local_path_t *
tq_native_path_socket(const transport_conn_t *conn, size_t path);
void tq_emit_scheduler_outcome(transport_t *t,
                               qlinq_scheduler_outcome_kind_t kind,
                               uint64_t work_id, uint32_t peer_id,
                               uint8_t uplink_id, uint64_t tag, size_t symbols,
                               size_t bytes);
void tq_cancel_staged_datagram(transport_conn_t *conn, size_t offset);
void tq_rack_ring_erase_at(transport_conn_t *conn, size_t hole);
uint64_t tq_departure_cutoff(uint64_t expires_ns, uint64_t owd_us);
bool tq_obsolete_repair(const transport_conn_t *conn,
                        const transport_deadline_meta_t *deadline);
void tq_count_deadline_drop(transport_t *t, bool expired, bool repair);
transport_staged_dgram_t *tq_next_staged_datagram(transport_conn_t *conn,
                                                  size_t path, size_t max_len);
bool tq_stage_datagram(transport_conn_t *conn, size_t path_index,
                       size_t payload_limit, ptls_iovec_t datagram,
                       uint64_t work_id, qlinq_scheduler_reason_t reason,
                       const qlinq_route_policy_t *policy,
                       transport_deadline_meta_t deadline, bool retry);

/* transport_quicly_sched.c */
extern quicly_stream_scheduler_t tq_stream_scheduler;
extern quicly_path_scheduler_t tq_path_scheduler;
bool tq_conn_has_stream_work(const transport_conn_t *conn);
void tq_wake_deferred_schedulers_on_state_change(transport_t *t);
void tq_abandon_removed_paths(transport_conn_t *conn);
void tq_refresh_scheduler_paths(transport_conn_t *conn);
bool tq_has_scoped_stream_work(const transport_conn_t *conn);
quicly_error_t tq_path_scheduler_send(quicly_path_scheduler_t *scheduler,
                                      quicly_conn_t *quic,
                                      quicly_send_context_t *send_context);
void tq_update_path_measurements(transport_t *t, uint64_t now);

/* transport_quicly.c */
void tq_accumulate_egress_stats(transport_stats_t *stats,
                                const transport_egress_t *egress,
                                bool dropping_pending);
void tq_dispose_tls_identity(ptls_context_t *tls,
                             ptls_openssl_sign_certificate_t *signer);
int64_t tq_group_flush_deadline(const transport_t *t);

/* transport_quicly_api.c */
bool tq_has_connection(const transport_t *t, const transport_conn_t *conn);

#endif
