#ifndef QLINQ_INTERNAL_H
#define QLINQ_INTERNAL_H

#include "qlinq.h"
#include "transport.h"
#include <stdbool.h>
#include <stdint.h>

bool qlinq_delivery_valid(qlinq_delivery_t delivery);
uint8_t qlinq_delivery_flags(qlinq_delivery_t delivery);
transport_repair_mode_t qlinq_map_repair_mode(qlinq_repair_mode_t mode);
void qlinq_map_limits(const qlinq_limits_t *input, transport_limits_t *output);
bool qlinq_validate_endpoint_config(const qlinq_endpoint_config_t *config,
                                    bool listener);
void qlinq_populate_transport_config(const qlinq_endpoint_config_t *config,
                                     transport_config_t *out);
void qlinq_map_endpoint_stats(const transport_stats_t *ts, uint64_t rx_records,
                              qlinq_endpoint_stats_t *out);

#endif
