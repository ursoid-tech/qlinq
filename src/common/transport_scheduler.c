#include "transport_scheduler.h"
#include "transport_internal.h"
#include "transport_paths.h"
#include "transport_publish.h"
#include "transport_repair_policy.h"
#include "transport_wire.h"

#include <stdio.h>

_Static_assert(TRANSPORT_MAX_SEND_PATHS <= QLINQ_MAX_QUIC_PATHS,
               "scheduler plans must fit all send paths");

uint64_t transport_scheduler_path_token(size_t physical_slot,
                                        size_t native_path_id) {
  if (physical_slot >= TRANSPORT_MAX_PATHS ||
      native_path_id >= TRANSPORT_MAX_QUIC_PATHS)
    return 0;
  return UINT64_C(0x514c0000) | ((uint64_t)physical_slot << 8) |
         (uint64_t)native_path_id;
}

static qlinq_scheduler_path_t
scheduler_path_snapshot(transport_conn_t *conn, size_t physical, size_t native,
                        const quicly_path_stats_t *stats,
                        const path_t *sample) {
  const transport_local_path_t *socket = &conn->transport->sockets[physical];
  uint64_t token = transport_scheduler_path_token(physical, native);
  qlinq_scheduler_path_t view = {
      .path_token = token ? (token | (socket->incarnation << 32)) : 0,
      .uplink_id = socket->uplink_id,
      .active = true,
      .egress_confined = socket->egress_confined,
      .incarnation = socket->incarnation,
      .queued_datagrams =
          quicly_get_num_datagram_frames_path(conn->quic, native),
      .queued_egress_bytes = socket->egress.bytes,
      .egress_packets_available =
          socket->egress.capacity > socket->egress.count
              ? socket->egress.capacity - socket->egress.count
              : 0,
      .egress_bytes_available =
          socket->egress.max_bytes > socket->egress.bytes
              ? socket->egress.max_bytes - socket->egress.bytes
              : 0,
      .smoothed_rtt_ms = transport_path_rtt_ms(stats),
      .cwnd_bytes = stats->cwnd,
      .bytes_in_flight = stats->bytes_in_flight,
      .delivery_rate_pps = FP_TO_FLOAT(sample->b),
      .latency_ms = FP_TO_FLOAT(sample->l) * 1000.0,
      .loss_rate = FP_TO_FLOAT(sample->p),
      .queue_symbols = sample->q,
      .standby = transport_path_mask_test(&conn->standby_path_mask, native),
      .suspect = transport_path_is_suspect(stats),
      .peer_backup = stats->peer_is_backup,
      .sbd_cooled = transport_sched_path_is_sbd_cooled(
          conn, native, (uint64_t)transport_now_ms(conn->transport))};
  transport_conn_path_latency_us(conn->transport, conn, physical, native, stats,
                                 &view.owd_us, NULL, NULL);
  snprintf(view.interface_name, sizeof(view.interface_name), "%s",
           socket->interface_name);
  return view;
}

qlinq_scheduler_path_t transport_scheduler_reliable_path(transport_conn_t *conn,
                                                         size_t physical,
                                                         size_t native,
                                                         const path_t *sample) {
  quicly_path_stats_t stats = {0};
  (void)quicly_get_path_stats(conn->quic, native, &stats);
  qlinq_scheduler_path_t view =
      scheduler_path_snapshot(conn, physical, native, &stats, sample);
  size_t limit = quicly_get_max_datagram_frames_path(conn->quic, native);
  view.queue_available =
      limit > view.queued_datagrams ? limit - view.queued_datagrams : 0;
  view.capacity = view.queue_available;
  view.datagram_payload_limit =
      quicly_get_datagram_payload_limit(conn->quic, native);
  view.policy_allowed = true; /* each reliable work item carries its own mask */
  return view;
}

qlinq_scheduler_path_t transport_scheduler_datagram_path(
    transport_conn_t *conn, const transport_publication_path_t *path,
    const qlinq_route_policy_t *route, size_t capacity, const path_t *sample) {
  quicly_path_stats_t stats = {0};
  (void)quicly_get_path_stats(conn->quic, path->quic, &stats);
  qlinq_scheduler_path_t view =
      scheduler_path_snapshot(conn, path->physical, path->quic, &stats, sample);
  view.policy_allowed = qlinq_route_policy_allows_uplink(route, view.uplink_id,
                                                         view.egress_confined);
  view.rate_known = path->rate_known;
  view.datagram_payload_limit = path->payload_limit;
  view.queue_available = path->available;
  view.capacity = capacity;
  return view;
}

bool transport_scheduler_ops_valid(const qlinq_scheduler_ops_t *ops) {
  if (!ops)
    return false;
  if (ops->version != QLINQ_SCHEDULER_OPS_VERSION ||
      ops->struct_size != sizeof(*ops) || !ops->name || !ops->name[0])
    return false;
  uint32_t valid_caps =
      QLINQ_SCHEDULER_CAP_DATAGRAM | QLINQ_SCHEDULER_CAP_FIXEDRATE |
      QLINQ_SCHEDULER_CAP_RATELESS | QLINQ_SCHEDULER_CAP_REPAIR |
      QLINQ_SCHEDULER_CAP_RELIABLE;
  if ((ops->capabilities & ~valid_caps) != 0)
    return false;
  if (!ops->plan_datagram && !ops->select_reliable)
    return false;
  uint32_t dgram_caps =
      QLINQ_SCHEDULER_CAP_DATAGRAM | QLINQ_SCHEDULER_CAP_FIXEDRATE |
      QLINQ_SCHEDULER_CAP_RATELESS | QLINQ_SCHEDULER_CAP_REPAIR;
  if ((ops->plan_datagram != NULL) != ((ops->capabilities & dgram_caps) != 0))
    return false;
  return (ops->select_reliable != NULL) ==
         ((ops->capabilities & QLINQ_SCHEDULER_CAP_RELIABLE) != 0);
}

bool transport_scheduler_supports_track(const qlinq_scheduler_ops_t *ops,
                                        qlinq_delivery_t delivery) {
  if (!ops)
    return false;
  switch (delivery) {
  case QLINQ_DELIVERY_RELIABLE:
    return ops->select_reliable != NULL &&
           (ops->capabilities & QLINQ_SCHEDULER_CAP_RELIABLE) != 0;
  case QLINQ_DELIVERY_DATAGRAM:
    return ops->plan_datagram != NULL &&
           (ops->capabilities & QLINQ_SCHEDULER_CAP_DATAGRAM) != 0;
  case QLINQ_DELIVERY_FIXEDRATE:
    return ops->plan_datagram != NULL &&
           (ops->capabilities & QLINQ_SCHEDULER_CAP_FIXEDRATE) != 0;
  case QLINQ_DELIVERY_RATELESS:
    return ops->plan_datagram != NULL &&
           (ops->capabilities & QLINQ_SCHEDULER_CAP_RATELESS) != 0;
  }
  return false;
}

bool transport_scheduler_allows_delivery(const qlinq_scheduler_ops_t *ops,
                                         qlinq_delivery_t delivery) {
  if (!ops)
    return true;
  if (delivery == QLINQ_DELIVERY_RELIABLE) {
    return !ops->select_reliable ||
           (ops->capabilities & QLINQ_SCHEDULER_CAP_RELIABLE) != 0;
  }
  uint32_t initial = QLINQ_SCHEDULER_CAP_DATAGRAM |
                     QLINQ_SCHEDULER_CAP_FIXEDRATE |
                     QLINQ_SCHEDULER_CAP_RATELESS;
  if ((ops->capabilities & initial) == 0)
    return true;
  return transport_scheduler_supports_track(ops, delivery);
}

/* sibling native QUIC paths share one retained socket queue; charge shared
 * headroom once across all paths on the same socket incarnation */
static bool scheduler_path_fits(const qlinq_scheduler_datagram_input_t *input,
                                const qlinq_scheduler_datagram_plan_t *plan,
                                size_t index, size_t count) {
  const qlinq_scheduler_path_t *path = &input->paths[index];
  size_t row =
      input->wire_symbol_size ? input->wire_symbol_size : input->symbol_size;
  if (row > SIZE_MAX - QLINQ_WIRE_FEC_HEADER_SIZE -
                QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES)
    return false;
  size_t frame = QLINQ_WIRE_FEC_HEADER_SIZE + row;
  if (path->path_token == 0 || !path->active || !path->policy_allowed ||
      !qlinq_route_policy_allows_uplink(&input->route_policy, path->uplink_id,
                                        path->egress_confined) ||
      path->datagram_payload_limit < frame || count > path->queue_available ||
      count > path->capacity)
    return false;
  if (path->incarnation != 0) {
    for (size_t i = 0; i < index; ++i) {
      if (input->paths[i].incarnation != path->incarnation)
        continue;
      /* earlier entries already passed overflow and capacity checks */
      size_t previous = plan->source_symbols[i] +
                        plan->parity_symbols_by_path[i] +
                        plan->repair_symbols_by_path[i];
      if (previous > SIZE_MAX - count)
        return false;
      count += previous;
    }
    if (count > path->egress_packets_available ||
        count > path->egress_bytes_available /
                    (frame + QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES))
      return false;
  }
  return true;
}

static bool
validate_datagram_plan_common(const qlinq_scheduler_datagram_input_t *input,
                              const qlinq_scheduler_datagram_plan_t *plan) {
  if (!input->paths || input->path_count == 0 ||
      input->path_count > QLINQ_MAX_QUIC_PATHS || input->symbol_size == 0 ||
      !qlinq_route_policy_valid(&input->route_policy))
    return false;
  if (plan->topology_generation != 0 &&
      plan->topology_generation != input->topology_generation)
    return false;
  for (size_t i = input->path_count; i < QLINQ_MAX_QUIC_PATHS; i++) {
    if (plan->source_symbols[i] != 0 || plan->parity_symbols_by_path[i] != 0 ||
        plan->repair_symbols_by_path[i] != 0 || plan->path_tokens[i] != 0)
      return false;
  }
  for (size_t i = 0; i < input->path_count; i++) {
    if (plan->path_tokens[i] != 0 &&
        plan->path_tokens[i] != input->paths[i].path_token)
      return false;
  }
  return true;
}

bool transport_scheduler_validate_datagram_plan(
    const qlinq_scheduler_ops_t *ops,
    const qlinq_scheduler_datagram_input_t *input,
    const qlinq_scheduler_datagram_plan_t *plan) {
  if (!ops || !input || !plan || !ops->plan_datagram)
    return false;
  if ((input->reason != QLINQ_SCHEDULER_REASON_INITIAL &&
       input->reason != QLINQ_SCHEDULER_REASON_RETRY) ||
      input->data_symbols == 0 ||
      !transport_scheduler_supports_track(ops, input->delivery) ||
      !validate_datagram_plan_common(input, plan))
    return false;

  size_t total_source = 0;
  size_t total_parity = 0;
  for (size_t i = 0; i < input->path_count; i++) {
    if (plan->repair_symbols_by_path[i] != 0)
      return false;
    size_t src = plan->source_symbols[i];
    size_t par = plan->parity_symbols_by_path[i];
    if (src == 0 && par == 0)
      continue;
    if (src > SIZE_MAX - par)
      return false;
    size_t sym = src + par;
    if (!scheduler_path_fits(input, plan, i, sym))
      return false;
    if (src > SIZE_MAX - total_source || par > SIZE_MAX - total_parity)
      return false;
    total_source += src;
    total_parity += par;
  }

  if (total_source != input->data_symbols)
    return false;
  if (total_parity != plan->parity_symbols)
    return false;
  if (total_parity > input->max_parity_symbols)
    return false;
  if (input->remaining_budget_us == 0 &&
      total_parity < input->min_parity_symbols)
    return false;
  if (total_source > SIZE_MAX - total_parity)
    return false;
  size_t total_symbols = total_source + total_parity;
  if (total_symbols > QLINQ_FEC_MAX_TOTAL_SYMBOLS || total_symbols > UINT16_MAX)
    return false;
  return true;
}

bool transport_scheduler_validate_repair_plan(
    const qlinq_scheduler_ops_t *ops,
    const qlinq_scheduler_datagram_input_t *input,
    const qlinq_scheduler_datagram_plan_t *plan) {
  if (!ops || !input || !plan || !ops->plan_datagram ||
      (ops->capabilities & QLINQ_SCHEDULER_CAP_REPAIR) == 0)
    return false;
  if (input->reason != QLINQ_SCHEDULER_REASON_REPAIR ||
      input->repair_symbol_count == 0 || plan->parity_symbols != 0 ||
      !validate_datagram_plan_common(input, plan))
    return false;

  size_t total_repair = 0;
  for (size_t i = 0; i < input->path_count; i++) {
    if (plan->source_symbols[i] != 0 || plan->parity_symbols_by_path[i] != 0)
      return false;
    size_t rep = plan->repair_symbols_by_path[i];
    if (rep == 0)
      continue;
    if (!scheduler_path_fits(input, plan, i, rep))
      return false;
    if (rep > SIZE_MAX - total_repair)
      return false;
    total_repair += rep;
  }
  return total_repair > 0 && total_repair <= input->repair_symbol_count;
}

bool transport_scheduler_validate_reliable_plan(
    const qlinq_scheduler_ops_t *ops,
    const qlinq_scheduler_reliable_input_t *input,
    const qlinq_scheduler_reliable_plan_t *plan) {
  if (!ops || !input || !plan || !ops->select_reliable ||
      (ops->capabilities & QLINQ_SCHEDULER_CAP_RELIABLE) == 0)
    return false;
  if (!input->work || input->work_count == 0 || !input->paths ||
      input->path_count == 0 || input->path_count > QLINQ_MAX_QUIC_PATHS ||
      plan->work_id == 0 || plan->path_token == 0)
    return false;
  if (plan->topology_generation != 0 &&
      plan->topology_generation != input->topology_generation)
    return false;

  size_t work_idx = SIZE_MAX;
  for (size_t w = 0; w < input->work_count; w++) {
    if (input->work[w].work_id == plan->work_id) {
      work_idx = w;
      break;
    }
  }
  if (work_idx == SIZE_MAX)
    return false;

  size_t path_idx = SIZE_MAX;
  for (size_t p = 0; p < input->path_count; p++) {
    if (input->paths[p].path_token == plan->path_token) {
      path_idx = p;
      break;
    }
  }
  if (path_idx == SIZE_MAX)
    return false;

  const qlinq_scheduler_reliable_work_t *work = &input->work[work_idx];
  const qlinq_scheduler_path_t *path = &input->paths[path_idx];
  if (!qlinq_route_policy_valid(&work->route_policy) || !path->active ||
      !path->policy_allowed ||
      (work->allowed_path_mask & (UINT32_C(1) << path_idx)) == 0 ||
      !qlinq_route_policy_allows_uplink(&work->route_policy, path->uplink_id,
                                        path->egress_confined))
    return false;
  return true;
}
