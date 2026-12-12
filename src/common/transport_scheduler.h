#ifndef QLINQ_TRANSPORT_SCHEDULER_H
#define QLINQ_TRANSPORT_SCHEDULER_H

#include "qlinq.h"

uint64_t transport_scheduler_path_token(size_t physical_slot,
                                        size_t native_path_id);
bool transport_scheduler_ops_valid(const qlinq_scheduler_ops_t *ops);
bool transport_scheduler_supports_track(const qlinq_scheduler_ops_t *ops,
                                        qlinq_delivery_t delivery);
bool transport_scheduler_allows_delivery(const qlinq_scheduler_ops_t *ops,
                                         qlinq_delivery_t delivery);
bool transport_scheduler_validate_datagram_plan(
    const qlinq_scheduler_ops_t *ops,
    const qlinq_scheduler_datagram_input_t *input,
    const qlinq_scheduler_datagram_plan_t *plan);
bool transport_scheduler_validate_repair_plan(
    const qlinq_scheduler_ops_t *ops,
    const qlinq_scheduler_datagram_input_t *input,
    const qlinq_scheduler_datagram_plan_t *plan);
bool transport_scheduler_validate_reliable_plan(
    const qlinq_scheduler_ops_t *ops,
    const qlinq_scheduler_reliable_input_t *input,
    const qlinq_scheduler_reliable_plan_t *plan);

#endif
