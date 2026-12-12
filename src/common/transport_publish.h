#ifndef QLINQ_TRANSPORT_PUBLISH_H
#define QLINQ_TRANSPORT_PUBLISH_H

#include "transport_internal.h"
#include "transport_policy_scheduler.h"
#include "transport_wire.h"

/* shared native measurements and physical path budget for initial/repair work
 */
typedef struct {
  size_t physical, quic, available, payload_limit;
  path_state_t state;
  path_t sample;
  bool rate_known;
} transport_publication_path_t;

qlinq_scheduler_path_t transport_scheduler_datagram_path(
    transport_conn_t *conn, const transport_publication_path_t *path,
    const qlinq_route_policy_t *route, size_t capacity, fp_t rate, fp_t latency,
    fp_t loss, size_t queue);

static inline uint32_t transport_scheduler_horizon_ms(fp_t horizon) {
  if (horizon == FP_MAX || horizon <= 0)
    return 0;
  uint64_t ms = (uint64_t)(((fp_wide_t)horizon * 1000) / FP_ONE);
  return ms == 0 ? 1U : (ms > UINT32_MAX ? UINT32_MAX : (uint32_t)ms);
}

size_t transport_publish_collect_paths(
    transport_t *t, transport_conn_t *conn, size_t symbol_bytes,
    size_t payload_bytes, uint64_t now_ns,
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS]);
/* include every eligible native path, including siblings on one local socket;
 * sibling paths keep independent EWMA, telemetry, and admission state unless
 * overridden on their shared physical socket */
size_t transport_publish_collect_native_paths(
    transport_t *t, transport_conn_t *conn, size_t symbol_bytes,
    size_t payload_bytes, uint64_t now_ns,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]);
size_t transport_publish_path_capacity(transport_conn_t *conn,
                                       const transport_publication_path_t *path,
                                       uint64_t now_ns);

bool transport_publish_recipient_eligible(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track);

bool transport_publish_recovery_ready(transport_t *t,
                                      const moq_track_id_t *track_id);

bool transport_publish_flush_grouped(transport_t *t);
int64_t transport_publish_idle_frontier_deadline(const transport_t *t);
void transport_publish_flush_idle_frontiers(transport_t *t, int64_t now_ms);
bool transport_publish_frontier_ready(transport_t *t,
                                      const transport_fec_track_state_t *track);
void transport_publish_service_open_blocks(transport_t *t);
bool transport_publish_flush_group_bucket(transport_t *t, size_t bucket_index);
bool transport_publish_finish_grouped(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      uint64_t *final_object_id,
                                      bool *has_objects);
void transport_publish_checkpoint_member_added(transport_t *t,
                                               transport_conn_t *conn,
                                               const moq_track_id_t *track_id,
                                               uint8_t alias);
void transport_publish_checkpoint_member_removed(transport_t *t,
                                                 transport_conn_t *conn,
                                                 const moq_track_id_t *track_id,
                                                 uint8_t alias);
void transport_publish_checkpoint_connection_removed(transport_t *t,
                                                     transport_conn_t *conn);
bool transport_publish_checkpoint_acked(
    transport_t *t, transport_conn_t *conn,
    const qlinq_wire_track_checkpoint_ack_t *ack,
    const moq_track_id_t *track_id);

#endif
