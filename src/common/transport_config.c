#include "moq_lite_wire.h"
#include "transport_internal.h"
#include "transport_stream.h"
#include "transport_scheduler.h"

#include <stdio.h>
#include <string.h>

#define QLINQ_MIN_EGRESS_PACKETS 64U
#define QLINQ_MIN_EGRESS_BYTES (64U * 1500U)

static size_t value_or_default(size_t value, size_t fallback) {
  return value == 0 ? fallback : value;
}

static bool fail(char *error, size_t capacity, const char *message) {
  if (error && capacity > 0)
    snprintf(error, capacity, "%s", message);
  return false;
}

bool transport_endpoint_config_valid(const qlinq_endpoint_config_t *ep,
                                     bool allow_raw_cuback) {
  if (!ep || ep->port == 0 || ep->bind_address_count == 0 ||
      ep->bind_address_count > TRANSPORT_MAX_PATHS ||
      ep->remote_address_count > TRANSPORT_MAX_PATHS ||
      ep->path_interface_count > TRANSPORT_MAX_PATHS ||
      !qlinq_route_policy_valid(&ep->route_policy) ||
      (ep->group_delivery.enabled &&
       (ep->route_policy.enabled || ep->scheduler_ops)) ||
      (ep->scheduler_ops &&
       !transport_scheduler_ops_valid(ep->scheduler_ops)) ||
      ep->simulated_loss_rate > 100 ||
      ep->max_active_paths > TRANSPORT_MAX_SEND_PATHS ||
      ep->initial_cwnd_packets > TRANSPORT_MAX_INITIAL_CWND_PACKETS ||
      !qlinq_tls_group_policy_name(ep->security.tls_group_policy) ||
      (unsigned)ep->congestion_control > QLINQ_CC_BBR ||
      (!allow_raw_cuback &&
       (unsigned)ep->congestion_control == TRANSPORT_CC_CUBACK) ||
      (ep->experimental_cuback && ep->congestion_control != QLINQ_CC_DEFAULT) ||
      (unsigned)ep->pacing > QLINQ_PACING_ENABLED ||
      (ep->congestion_control == QLINQ_CC_BBR &&
       ep->pacing == QLINQ_PACING_DISABLED) ||
      (ep->repair_mode != QLINQ_REPAIR_AUTO &&
       ep->repair_mode != QLINQ_REPAIR_INDEXED &&
       ep->repair_mode != QLINQ_REPAIR_RATELESS) ||
      (ep->protocol != QLINQ_PROTOCOL_V2 &&
       ep->protocol != QLINQ_PROTOCOL_MOQ_LITE_07))
    return false;
  qlinq_group_policy_t merged =
      transport_merge_group_policy(&ep->group_delivery, &ep->group_policy);
  qlinq_effective_group_policy_t resolved;
  if (!transport_resolve_group_policy(&merged, NULL, &resolved, NULL, 0))
    return false;
  if (ep->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
      (ep->group_delivery.enabled || ep->group_policy.present != 0 ||
       ep->repair_policy.present != 0 || ep->repair_mode != QLINQ_REPAIR_AUTO ||
       ep->security.shared_secret_size > MOQ_LITE_MAX_AUTH_TOKEN_BYTES))
    return false;
  if (ep->moq_session_path && ep->moq_session_path[0]) {
    size_t plen = strlen(ep->moq_session_path);
    if (ep->protocol != QLINQ_PROTOCOL_MOQ_LITE_07 ||
        ep->remote_address_count == 0 || plen >= 256U ||
        ep->moq_session_path[0] != '/' ||
        !moq_lite_utf8_valid((const uint8_t *)ep->moq_session_path, plen))
      return false;
  }
  for (size_t i = 0; i < ep->bind_address_count; i++) {
    if (ep->bind_interface_names[i] &&
        (!ep->bind_interface_names[i][0] ||
         strlen(ep->bind_interface_names[i]) >= 64))
      return false;
    if (!ep->bind_addresses[i])
      return false;
  }
  for (size_t i = 0; i < ep->remote_address_count; i++) {
    if (!ep->remote_addresses[i])
      return false;
  }
  for (size_t i = 0; i < ep->path_interface_count; i++) {
    if (!ep->path_interface_names[i] || !ep->path_interface_names[i][0] ||
        strlen(ep->path_interface_names[i]) >=
            sizeof(((transport_t *)0)->path_interface_names[0]))
      return false;
    for (size_t j = 0; j < i; j++)
      if (strcmp(ep->path_interface_names[i], ep->path_interface_names[j]) == 0)
        return false;
  }
  return true;
}

bool transport_limits_resolve(const qlinq_limits_t *configured,
                              qlinq_limits_t *resolved, char *error,
                              size_t error_capacity) {
  if (!configured || !resolved)
    return fail(error, error_capacity, "missing transport limits");

  memset(resolved, 0, sizeof(*resolved));
  resolved->max_connections = value_or_default(
      configured->max_connections, TRANSPORT_DEFAULT_MAX_CONNECTIONS);
  resolved->max_subscriptions_per_peer =
      value_or_default(configured->max_subscriptions_per_peer,
                       TRANSPORT_DEFAULT_MAX_SUBSCRIPTIONS);
  resolved->max_active_receive_objects_per_peer =
      value_or_default(configured->max_active_receive_objects_per_peer,
                       TRANSPORT_DEFAULT_MAX_ASSEMBLERS);
  resolved->max_repair_requests_per_second =
      value_or_default(configured->max_repair_requests_per_second,
                       TRANSPORT_DEFAULT_MAX_REPAIR_REQUESTS_PER_SECOND);
  resolved->max_aggregate_repair_requests_per_second = value_or_default(
      configured->max_aggregate_repair_requests_per_second,
      TRANSPORT_DEFAULT_MAX_AGGREGATE_REPAIR_REQUESTS_PER_SECOND);
  resolved->max_aggregate_nack_requests_per_second = value_or_default(
      configured->max_aggregate_nack_requests_per_second,
      TRANSPORT_DEFAULT_MAX_AGGREGATE_NACK_REQUESTS_PER_SECOND);
  resolved->max_egress_packets_per_socket =
      value_or_default(configured->max_egress_packets_per_socket,
                       TRANSPORT_DEFAULT_MAX_EGRESS_PACKETS);
  resolved->max_egress_bytes_per_socket =
      value_or_default(configured->max_egress_bytes_per_socket,
                       TRANSPORT_DEFAULT_MAX_EGRESS_BYTES);
  resolved->max_receive_memory_bytes =
      value_or_default(configured->max_receive_memory_bytes,
                       TRANSPORT_DEFAULT_ASSEMBLER_MEMORY_BUDGET);
  resolved->max_codec_memory_bytes =
      value_or_default(configured->max_codec_memory_bytes,
                       TRANSPORT_DEFAULT_CODEC_MEMORY_BUDGET);
  resolved->max_stream_egress_bytes =
      value_or_default(configured->max_stream_egress_bytes,
                       TRANSPORT_DEFAULT_STREAM_EGRESS_BYTES);
  resolved->max_total_stream_egress_bytes =
      value_or_default(configured->max_total_stream_egress_bytes,
                       TRANSPORT_DEFAULT_TOTAL_STREAM_EGRESS_BYTES);
  resolved->max_stream_unsent_bytes = configured->max_stream_unsent_bytes;
  resolved->max_recovery_cache_bytes =
      value_or_default(configured->max_recovery_cache_bytes,
                       TRANSPORT_DEFAULT_RECOVERY_CACHE_BYTES);
  resolved->max_reliable_record_bytes =
      value_or_default(configured->max_reliable_record_bytes,
                       TRANSPORT_MAX_RELIABLE_OBJECT_SIZE);
  resolved->max_fec_record_bytes = value_or_default(
      configured->max_fec_record_bytes, TRANSPORT_MAX_FEC_OBJECT_SIZE);
  resolved->max_udp_payload_bytes =
      value_or_default(configured->max_udp_payload_bytes, 1280U);
  resolved->max_packets_per_service =
      value_or_default(configured->max_packets_per_service,
                       TRANSPORT_DEFAULT_MAX_PACKETS_PER_TICK);

  if (resolved->max_connections > TRANSPORT_HARD_MAX_CONNECTIONS)
    return fail(error, error_capacity, "max_connections exceeds hard limit");
  if (resolved->max_subscriptions_per_peer > TRANSPORT_HARD_MAX_SUBSCRIPTIONS)
    return fail(error, error_capacity,
                "max_subscriptions_per_peer exceeds alias space");
  if (resolved->max_active_receive_objects_per_peer >
      TRANSPORT_HARD_MAX_ASSEMBLERS)
    return fail(error, error_capacity,
                "max_active_receive_objects_per_peer exceeds hard limit");
  if (resolved->max_repair_requests_per_second > UINT16_MAX)
    return fail(error, error_capacity,
                "max_repair_requests_per_second exceeds hard limit");
  if (resolved->max_aggregate_repair_requests_per_second > UINT16_MAX)
    return fail(error, error_capacity,
                "max_aggregate_repair_requests_per_second exceeds hard limit");
  if (resolved->max_aggregate_nack_requests_per_second > UINT16_MAX)
    return fail(error, error_capacity,
                "max_aggregate_nack_requests_per_second exceeds hard limit");
  if (resolved->max_egress_packets_per_socket < QLINQ_MIN_EGRESS_PACKETS ||
      resolved->max_egress_packets_per_socket >
          TRANSPORT_HARD_MAX_EGRESS_PACKETS)
    return fail(error, error_capacity,
                "max_egress_packets_per_socket is outside supported range");
  if (resolved->max_egress_bytes_per_socket < QLINQ_MIN_EGRESS_BYTES)
    return fail(error, error_capacity,
                "max_egress_bytes_per_socket cannot hold one send batch");
  if (resolved->max_receive_memory_bytes < 1024U * 1024U)
    return fail(error, error_capacity,
                "max_receive_memory_bytes must be at least 1 MiB");
  if (resolved->max_codec_memory_bytes < 1024U * 1024U)
    return fail(error, error_capacity,
                "max_codec_memory_bytes must be at least 1 MiB");
  if (resolved->max_reliable_record_bytes > TRANSPORT_MAX_RELIABLE_OBJECT_SIZE)
    return fail(error, error_capacity,
                "max_reliable_object_size exceeds wire implementation");
  if (resolved->max_fec_record_bytes > TRANSPORT_MAX_FEC_OBJECT_SIZE)
    return fail(error, error_capacity,
                "max_fec_object_size exceeds wire implementation");
  /* One active track must reach its rolling checkpoint before the cache
   * fills. Grouped records have a two-byte prefix and a 16-bit length. */
  size_t grouped_max =
      resolved->max_fec_record_bytes < TRANSPORT_MAX_FEC_RECORD_SIZE + 2U
          ? resolved->max_fec_record_bytes
          : TRANSPORT_MAX_FEC_RECORD_SIZE + 2U;
  size_t minimum_cache = TRANSPORT_RECOVERY_WINDOW_OBJECTS * grouped_max;
  if (minimum_cache < resolved->max_fec_record_bytes)
    minimum_cache = resolved->max_fec_record_bytes;
  if (resolved->max_recovery_cache_bytes < minimum_cache)
    return fail(error, error_capacity,
                "recovery cache must hold one recovery window");
  if (resolved->max_stream_egress_bytes <
      resolved->max_reliable_record_bytes + 1024U +
          TRANSPORT_STREAM_CONTROL_BYTE_RESERVE)
    return fail(error, error_capacity,
                "stream budget must hold a maximum object and control reserve");
  if (resolved->max_stream_egress_bytes >
          SIZE_MAX - TRANSPORT_STREAM_ENDPOINT_CONTROL_BYTE_RESERVE ||
      resolved->max_total_stream_egress_bytes <
          resolved->max_stream_egress_bytes +
              TRANSPORT_STREAM_ENDPOINT_CONTROL_BYTE_RESERVE)
    return fail(error, error_capacity,
                "total stream budget must hold a stream and control reserve");
  if (resolved->max_udp_payload_bytes < 1200U ||
      resolved->max_udp_payload_bytes > 1500U)
    return fail(error, error_capacity,
                "max_udp_payload_size is outside supported range");
  if (resolved->max_packets_per_service > 65536U)
    return fail(error, error_capacity,
                "max_packets_per_service exceeds hard limit");
  return true;
}

qlinq_group_policy_t
transport_merge_group_policy(const qlinq_group_delivery_config_t *grp,
                             const qlinq_group_policy_t *policy) {
  qlinq_group_policy_t merged = *policy;
#define INHERIT(bit, field)                                                    \
  if (!(merged.present & (bit)) && grp->field != 0) {                          \
    merged.present |= (bit);                                                   \
    merged.field = grp->field;                                                 \
  }
  INHERIT(QLINQ_GROUP_MIN_RATE, minimum_rate_bytes_per_second)
  INHERIT(QLINQ_GROUP_MAX_RATE, maximum_rate_bytes_per_second)
  INHERIT(QLINQ_GROUP_AGGREGATE_RATE, aggregate_rate_bytes_per_second)
  INHERIT(QLINQ_GROUP_FEEDBACK_TIMEOUT, feedback_timeout_ms)
#undef INHERIT
  /* only the legacy input can supply an implicit startup; keep its raw
   * value until the resolver has applied the stream bounds */
  if (!(policy->present & QLINQ_GROUP_STARTUP_RATE))
    merged.startup_rate_bytes_per_second = grp->startup_rate_bytes_per_second;
  return merged;
}
