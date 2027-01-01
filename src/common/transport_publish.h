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
  fp_t physical_b;
  bool rate_known, selected;
} transport_publication_path_t;

qlinq_scheduler_path_t transport_scheduler_reliable_path(transport_conn_t *conn,
                                                         size_t physical,
                                                         size_t native,
                                                         const path_t *sample);
qlinq_scheduler_path_t transport_scheduler_datagram_path(
    transport_conn_t *conn, const transport_publication_path_t *path,
    const qlinq_route_policy_t *route, size_t capacity, const path_t *sample);

static inline uint64_t transport_scheduler_budget_us(uint64_t expires_at_ns,
                                                     uint64_t now_ns) {
  if (!expires_at_ns)
    return 0;
  uint64_t remaining =
      expires_at_ns > now_ns ? (expires_at_ns - now_ns) / 1000U : 0;
  return remaining ? remaining : 1;
}

/* Geometry uses an empty queue when testing whether a frozen slice can ever
 * fit. Live admission uses the slots reclaimable for this object's class. */
typedef struct {
  size_t physical, mtu;
  quicly_path_stats_t stats;
} transport_publication_geometry_path_t;

transport_path_mask_t transport_publication_geometry_paths(
    transport_conn_t *conn, const qlinq_route_policy_t *route,
    uint8_t importance_class, bool empty_queue, size_t min_mtu,
    transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS]);
size_t transport_publication_symbol_size(transport_conn_t *conn,
                                         const qlinq_route_policy_t *route,
                                         uint8_t importance_class);
size_t transport_publish_collect_paths(
    transport_t *t, transport_conn_t *conn, size_t symbol_bytes,
    size_t payload_bytes, uint64_t now_ns,
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS]);
/* include every eligible native path, including siblings on one local socket;
 * sibling paths keep independent EWMA, telemetry, and admission state unless
 * overridden on their shared physical socket */
size_t transport_publish_collect_native_paths(
    transport_t *t, transport_conn_t *conn, size_t symbol_bytes,
    size_t payload_bytes, uint64_t now_ns, uint8_t importance_class,
    transport_publication_path_t paths[TRANSPORT_MAX_SEND_PATHS]);
size_t transport_publish_path_capacity(transport_conn_t *conn,
                                       const transport_publication_path_t *path,
                                       uint64_t now_ns);

bool transport_publish_recipient_eligible(const transport_t *t,
                                          const transport_conn_t *conn,
                                          const moq_track_id_t *track);

bool transport_publish_recovery_ready(transport_t *t,
                                      const moq_track_id_t *track_id);
bool transport_track_has_checkpoint_subscribers(transport_t *t,
                                                moq_track_id_t track_id);

bool transport_publish_retire_frame(transport_t *t, const moq_track_id_t *track,
                                    uint64_t group_id, uint64_t frame_id);

bool transport_publish_flush_grouped(transport_t *t);
int64_t transport_publish_idle_frontier_deadline(const transport_t *t);
void transport_publish_flush_idle_frontiers(transport_t *t, int64_t now_ms);
bool transport_publish_frontier_ready(transport_t *t,
                                      const transport_fec_track_state_t *track);
bool transport_publish_group_defers_open_emit(
    const transport_t *t, const transport_pending_group_t *group);
void transport_publish_service_open_blocks(transport_t *t);
bool transport_publish_flush_group_bucket(transport_t *t, size_t bucket_index);
bool transport_publish_finish_grouped(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      uint64_t *final_object_id,
                                      bool *has_objects);
void transport_publish_checkpoint_member_added(transport_t *t,
                                               transport_conn_t *conn,
                                               const moq_track_id_t *track_id,
                                               uint64_t sub_id);
void transport_publish_checkpoint_member_removed(transport_t *t,
                                                 transport_conn_t *conn,
                                                 const moq_track_id_t *track_id,
                                                 uint64_t sub_id);
void transport_publish_checkpoint_connection_removed(transport_t *t,
                                                     transport_conn_t *conn);
bool transport_publish_checkpoint_acked(
    transport_t *t, transport_conn_t *conn,
    const qlinq_wire_track_checkpoint_ack_t *ack,
    const moq_track_id_t *track_id);

#endif
