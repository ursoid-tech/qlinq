#include "qlinq_bridge.h"

#include "portable_sockets.h"
#include "transport.h"
#include "transport_internal.h"
#include "transport_publish.h"
#include "transport_tracks.h"
#include "transport_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BRIDGE_DEFAULT_QUEUE_RECORDS 4096U
#define BRIDGE_DEFAULT_QUEUE_BYTES (64U * 1024U * 1024U)
#define BRIDGE_SEND_BATCH 64U
#define BRIDGE_REORDER_OBJECTS 4096U
#define BRIDGE_REORDER_MAX_BYTES (64U * 1024U * 1024U)

typedef struct bridge_record {
  struct bridge_record *next;
  uint64_t group_id;
  size_t size;
  bool keyframe;
  uint8_t priority;
  uint8_t data[];
} bridge_record_t;

typedef struct {
  uint8_t *data;
  size_t size;
  uint64_t object_id;
  bool active;
  bool retired;
  bool keyframe;
  uint8_t priority;
} bridge_reorder_slot_t;

typedef struct {
  struct qlinq_bridge *bridge;
  bool is_upstream;
  bool listen;
  uint8_t *secret;
  size_t secret_size;
  qlinq_interface_callback_t interface_callback;
  void *interface_user_data;
} bridge_leg_ctx_t;

struct qlinq_bridge {
  pthread_t owner_thread;
  bool in_callback;
  bool failed;
  qlinq_status_t failure_status;

  transport_t *upstream;
  transport_t *downstream;
  bridge_leg_ctx_t upstream_ctx;
  bridge_leg_ctx_t downstream_ctx;

  moq_track_id_t upstream_track;
  moq_track_id_t downstream_track;
  qlinq_delivery_t upstream_delivery;
  qlinq_delivery_t downstream_delivery;
  bool upstream_grouped_data;
  bool downstream_grouped_data;

  size_t subscriber_threshold;
  bool eager_subscribe;
  bool ordered_fec_data;
  bool propagate_track_end;
  uint64_t record_limit;
  size_t max_queued_records;
  size_t max_queued_bytes;

  qlinq_log_callback_t log_callback;
  void *log_user_data;

  bridge_record_t *queue_head;
  bridge_record_t *queue_tail;
  size_t queued_records;
  size_t queued_bytes;
  size_t peak_queued_records;
  size_t peak_queued_bytes;

  bridge_reorder_slot_t *reorder;
  bool reorder_initialized;
  uint64_t reorder_group_id;
  uint64_t reorder_next_object_id;
  size_t reorder_bytes;

  bool upstream_subscribed;
  bool upstream_end_received;
  bool downstream_finish_sent;
  bool completed;
  bool service_pending;
  transport_conn_t *upstream_end_conn;
  uint64_t upstream_end_group_id;
  uint64_t upstream_end_object_id;
  uint64_t next_downstream_object_id;

  uint64_t upstream_transport_objects;
  uint64_t records_received;
  uint64_t bytes_received;
  uint64_t records_forwarded;
  uint64_t bytes_forwarded;
  uint64_t records_dropped;
  uint64_t upstream_objects_lost;
  uint64_t downstream_backpressure;
  uint64_t upstream_subscriptions;
  uint64_t upstream_unsubscriptions;
  uint64_t track_ends_received;
  uint64_t track_ends_forwarded;
};

static bool bridge_access(const qlinq_bridge_t *bridge) {
  return bridge && pthread_equal(bridge->owner_thread, pthread_self()) &&
         !bridge->in_callback;
}

static bool delivery_valid(qlinq_delivery_t delivery) {
  return delivery == QLINQ_DELIVERY_DATAGRAM ||
         delivery == QLINQ_DELIVERY_RELIABLE ||
         delivery == QLINQ_DELIVERY_FIXEDRATE ||
         delivery == QLINQ_DELIVERY_RATELESS;
}

static uint8_t delivery_flags(qlinq_delivery_t delivery) {
  switch (delivery) {
  case QLINQ_DELIVERY_RELIABLE:
    return MOQ_TRACK_FLAG_RELIABLE;
  case QLINQ_DELIVERY_FIXEDRATE:
    return MOQ_TRACK_FLAG_FEC_ENABLED;
  case QLINQ_DELIVERY_RATELESS:
    return MOQ_TRACK_FLAG_FEC_RATELESS;
  case QLINQ_DELIVERY_DATAGRAM:
    return 0;
  }
  return 0;
}

static transport_repair_mode_t map_repair_mode(qlinq_repair_mode_t mode) {
  switch (mode) {
  case QLINQ_REPAIR_INDEXED:
    return TRANSPORT_REPAIR_MODE_INDEXED;
  case QLINQ_REPAIR_RATELESS:
    return TRANSPORT_REPAIR_MODE_RATELESS;
  case QLINQ_REPAIR_AUTO:
    return TRANSPORT_REPAIR_MODE_AUTO;
  }
  return TRANSPORT_REPAIR_MODE_AUTO;
}

static void map_limits(const qlinq_limits_t *input,
                       transport_limits_t *output) {
  output->max_connections = input->max_connections;
  output->max_subscriptions_per_connection = input->max_subscriptions_per_peer;
  output->max_assemblers_per_connection =
      input->max_active_receive_objects_per_peer;
  output->max_repair_requests_per_second =
      input->max_repair_requests_per_second;
  output->max_aggregate_repair_requests_per_second =
      input->max_aggregate_repair_requests_per_second;
  output->max_aggregate_nack_requests_per_second =
      input->max_aggregate_nack_requests_per_second;
  output->max_egress_packets_per_socket = input->max_egress_packets_per_socket;
  output->max_egress_bytes_per_socket = input->max_egress_bytes_per_socket;
  output->max_assembler_memory_bytes = input->max_receive_memory_bytes;
  output->max_codec_memory_bytes = input->max_codec_memory_bytes;
  output->max_recovery_cache_bytes = input->max_recovery_cache_bytes;
  output->max_stream_egress_bytes = input->max_stream_egress_bytes;
  output->max_total_stream_egress_bytes = input->max_total_stream_egress_bytes;
  output->max_reliable_object_size = input->max_reliable_record_bytes;
  output->max_fec_object_size = input->max_fec_record_bytes;
  output->max_udp_payload_size = input->max_udp_payload_bytes;
  output->max_packets_per_tick = input->max_packets_per_service;
}

static bool validate_leg(const qlinq_bridge_leg_config_t *leg,
                         bool is_upstream) {
  if (!leg)
    return false;
  const qlinq_endpoint_config_t *ep = &leg->endpoint;
  const qlinq_stream_config_t *st = &leg->stream;

  if (ep->port == 0 || ep->bind_address_count == 0 ||
      ep->bind_address_count > QLINQ_MAX_PATHS ||
      ep->remote_address_count > QLINQ_MAX_PATHS ||
      ep->path_interface_count > QLINQ_MAX_PATHS ||
      (leg->listen && ep->remote_address_count != 0) ||
      (!leg->listen && ep->remote_address_count == 0) ||
      (leg->listen &&
       (!ep->security.certificate_file || !ep->security.private_key_file)) ||
      ((ep->security.certificate_file == NULL) !=
       (ep->security.private_key_file == NULL)) ||
      (ep->security.shared_secret_size != 0 && !ep->security.shared_secret) ||
      ep->security.shared_secret_size > UINT16_MAX ||
      !qlinq_tls_group_policy_name(ep->security.tls_group_policy) ||
      ((unsigned)ep->congestion_control > QLINQ_CC_CUBIC &&
       ep->congestion_control != QLINQ_CC_BBR) ||
      (unsigned)ep->pacing > QLINQ_PACING_ENABLED ||
      (ep->congestion_control == QLINQ_CC_BBR &&
       ep->pacing == QLINQ_PACING_DISABLED) ||
      ep->initial_cwnd_packets > QLINQ_MAX_INITIAL_CWND_PACKETS ||
      (ep->repair_mode != QLINQ_REPAIR_AUTO &&
       ep->repair_mode != QLINQ_REPAIR_INDEXED &&
       ep->repair_mode != QLINQ_REPAIR_RATELESS))
    return false;

  for (size_t i = 0; i < ep->bind_address_count; i++) {
    if (!ep->bind_addresses[i])
      return false;
  }
  for (size_t i = 0; i < ep->remote_address_count; i++) {
    if (!ep->remote_addresses[i])
      return false;
  }
  for (size_t i = 0; i < ep->path_interface_count; i++) {
    if (!ep->path_interface_names[i] || !ep->path_interface_names[i][0] ||
        strlen(ep->path_interface_names[i]) >= 64)
      return false;
  }

  if (!st->name || st->name[0] == '\0' ||
      strlen(st->name) >= QLINQ_STREAM_NAME_CAPACITY ||
      (unsigned)st->content_type > UINT8_MAX ||
      !transport_track_type_valid((uint8_t)st->content_type) ||
      !delivery_valid(st->delivery) ||
      (st->repair_policy.present != 0 &&
       (st->delivery == QLINQ_DELIVERY_DATAGRAM ||
        st->delivery == QLINQ_DELIVERY_RELIABLE)))
    return false;

  qlinq_effective_repair_policy_t effective;
  if (!qlinq_repair_policy_resolve(&ep->repair_policy, &st->repair_policy,
                                   &effective, NULL, 0))
    return false;

  if (ep->group_delivery.enabled) {
    if (st->delivery == QLINQ_DELIVERY_RELIABLE)
      return false;
    if (is_upstream) {
      /* upstream flexicast leg subscribes to a remote flexicast source */
      if (leg->listen || ep->group_delivery.group_address != NULL ||
          ep->group_delivery.port != 0)
        return false;
    } else {
      /* downstream flexicast leg originates an SSM group */
      if (!leg->listen || !ep->group_delivery.group_address ||
          ep->group_delivery.port == 0 || !ep->group_delivery.interface_address)
        return false;
    }
  } else if (ep->group_delivery.group_address != NULL ||
             ep->group_delivery.port != 0 ||
             ep->group_delivery.interface_address != NULL) {
    return false;
  }

  return true;
}

static bool secret_matches(const bridge_leg_ctx_t *ctx, const uint8_t *token,
                           size_t len) {
  if (len != ctx->secret_size)
    return false;
  if (len == 0)
    return true;
  return token && CRYPTO_memcmp(token, ctx->secret, len) == 0;
}

static void clear_reorder(qlinq_bridge_t *bridge) {
  if (!bridge->reorder)
    return;
  for (size_t i = 0; i < BRIDGE_REORDER_OBJECTS; i++) {
    free(bridge->reorder[i].data);
    memset(&bridge->reorder[i], 0, sizeof(bridge->reorder[i]));
  }
  bridge->reorder_bytes = 0;
  bridge->reorder_initialized = false;
  bridge->reorder_group_id = 0;
  bridge->reorder_next_object_id = 0;
}

static bool has_pending_reorder(const qlinq_bridge_t *bridge) {
  if (!bridge->reorder || !bridge->reorder_initialized)
    return false;
  if (bridge->reorder_bytes != 0)
    return true;
  for (size_t i = 0; i < BRIDGE_REORDER_OBJECTS; i++) {
    if (bridge->reorder[i].active && !bridge->reorder[i].retired)
      return true;
  }
  return false;
}

static void clear_queue(qlinq_bridge_t *bridge) {
  while (bridge->queue_head) {
    bridge_record_t *node = bridge->queue_head;
    bridge->queue_head = node->next;
    free(node);
  }
  bridge->queue_tail = NULL;
  bridge->queued_records = 0;
  bridge->queued_bytes = 0;
}

static bool enqueue_record(qlinq_bridge_t *bridge, uint64_t group_id,
                           const uint8_t *data, size_t size, bool keyframe,
                           uint8_t priority) {
  if (bridge->record_limit != 0 &&
      bridge->records_received >= bridge->record_limit)
    return true;

  if (bridge->downstream_grouped_data && size > TRANSPORT_MAX_FEC_RECORD_SIZE) {
    bridge->failed = true;
    bridge->failure_status = QLINQ_STATUS_INVALID;
    return false;
  }

  size_t alloc_size = sizeof(bridge_record_t) + size;
  if (size > SIZE_MAX - sizeof(bridge_record_t) ||
      bridge->queued_records >= bridge->max_queued_records ||
      size > bridge->max_queued_bytes - bridge->queued_bytes) {
    if (bridge->upstream_delivery == QLINQ_DELIVERY_DATAGRAM) {
      bridge->records_dropped++;
      return true;
    }
    return false;
  }

  bridge_record_t *node = malloc(alloc_size);
  if (!node) {
    if (bridge->upstream_delivery == QLINQ_DELIVERY_DATAGRAM) {
      bridge->records_dropped++;
      return true;
    }
    bridge->failed = true;
    bridge->failure_status = QLINQ_STATUS_NO_MEMORY;
    return false;
  }

  node->next = NULL;
  node->group_id = group_id;
  node->size = size;
  node->keyframe = keyframe;
  node->priority = priority;
  if (size != 0)
    memcpy(node->data, data, size);

  if (bridge->queue_tail)
    bridge->queue_tail->next = node;
  else
    bridge->queue_head = node;
  bridge->queue_tail = node;

  bridge->queued_records++;
  bridge->queued_bytes += size;
  if (bridge->queued_records > bridge->peak_queued_records)
    bridge->peak_queued_records = bridge->queued_records;
  if (bridge->queued_bytes > bridge->peak_queued_bytes)
    bridge->peak_queued_bytes = bridge->queued_bytes;

  bridge->records_received++;
  bridge->bytes_received += size;
  bridge->service_pending = true;
  return true;
}

static bool unpack_and_enqueue(qlinq_bridge_t *bridge, uint64_t group_id,
                               const uint8_t *data, size_t size, bool keyframe,
                               uint8_t priority) {
  if (!bridge->upstream_grouped_data)
    return enqueue_record(bridge, group_id, data, size, keyframe, priority);

  qlinq_wire_cursor_t cursor = {data, size};
  while (cursor.remaining != 0) {
    const uint8_t *record;
    size_t record_size;
    if (!qlinq_wire_next_record(&cursor, &record, &record_size) ||
        record_size == 0) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_INVALID;
      return false;
    }
    if (!enqueue_record(bridge, group_id, record, record_size, keyframe,
                        priority))
      return false;
  }
  return true;
}

static bool drain_reorder(qlinq_bridge_t *bridge) {
  while (bridge->reorder_initialized) {
    size_t slot =
        (size_t)(bridge->reorder_next_object_id % BRIDGE_REORDER_OBJECTS);
    bridge_reorder_slot_t *entry = &bridge->reorder[slot];
    if (!entry->active || entry->object_id != bridge->reorder_next_object_id)
      break;
    if (!entry->retired) {
      bool ok =
          unpack_and_enqueue(bridge, bridge->reorder_group_id, entry->data,
                             entry->size, entry->keyframe, entry->priority);
      bridge->reorder_bytes -= entry->size;
      free(entry->data);
      memset(entry, 0, sizeof(*entry));
      bridge->reorder_next_object_id++;
      if (!ok)
        return false;
    } else {
      memset(entry, 0, sizeof(*entry));
      bridge->reorder_next_object_id++;
    }
  }
  return true;
}

static bool receive_upstream_object(qlinq_bridge_t *bridge,
                                    const transport_event_t *ev) {
  bridge->upstream_transport_objects++;
  if (!bridge->ordered_fec_data || !bridge->upstream_grouped_data) {
    return unpack_and_enqueue(bridge, ev->object.group_id, ev->object.data,
                              ev->object.size, ev->object.is_keyframe,
                              ev->object.priority);
  }

  if (!bridge->reorder_initialized) {
    bridge->reorder_initialized = true;
    bridge->reorder_group_id = ev->object.group_id;
    bridge->reorder_next_object_id = 0;
  }
  if (ev->object.group_id > bridge->reorder_group_id) {
    /* flush any completed entries before advancing to newer group */
    for (size_t i = 0; i < BRIDGE_REORDER_OBJECTS; i++) {
      free(bridge->reorder[i].data);
      memset(&bridge->reorder[i], 0, sizeof(bridge->reorder[i]));
    }
    bridge->reorder_bytes = 0;
    bridge->reorder_group_id = ev->object.group_id;
    bridge->reorder_next_object_id = 0;
  } else if (ev->object.group_id < bridge->reorder_group_id ||
             ev->object.object_id < bridge->reorder_next_object_id) {
    return true;
  }

  uint64_t distance = ev->object.object_id - bridge->reorder_next_object_id;
  if (distance >= BRIDGE_REORDER_OBJECTS ||
      ev->object.size > BRIDGE_REORDER_MAX_BYTES - bridge->reorder_bytes)
    return false;

  size_t slot = (size_t)(ev->object.object_id % BRIDGE_REORDER_OBJECTS);
  bridge_reorder_slot_t *entry = &bridge->reorder[slot];
  if (entry->active)
    return entry->object_id == ev->object.object_id;

  if (ev->object.size != 0) {
    entry->data = malloc(ev->object.size);
    if (!entry->data) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_NO_MEMORY;
      return false;
    }
    memcpy(entry->data, ev->object.data, ev->object.size);
  }
  entry->size = ev->object.size;
  entry->object_id = ev->object.object_id;
  entry->active = true;
  entry->retired = false;
  entry->keyframe = ev->object.is_keyframe;
  entry->priority = ev->object.priority;
  bridge->reorder_bytes += entry->size;

  return drain_reorder(bridge);
}

static void handle_upstream_object_lost(qlinq_bridge_t *bridge,
                                        const transport_event_t *ev) {
  bridge->upstream_objects_lost++;
  if (!bridge->ordered_fec_data || !bridge->upstream_grouped_data ||
      !bridge->reorder_initialized ||
      ev->object.group_id != bridge->reorder_group_id ||
      ev->object.object_id < bridge->reorder_next_object_id)
    return;

  uint64_t distance = ev->object.object_id - bridge->reorder_next_object_id;
  if (distance >= BRIDGE_REORDER_OBJECTS)
    return;

  size_t slot = (size_t)(ev->object.object_id % BRIDGE_REORDER_OBJECTS);
  bridge_reorder_slot_t *entry = &bridge->reorder[slot];
  if (!entry->active) {
    entry->object_id = ev->object.object_id;
    entry->active = true;
    entry->retired = true;
  }
  if (!drain_reorder(bridge) && !bridge->failed) {
    transport_close_conn_with_error(bridge->upstream, ev->conn,
                                    TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                                    "bridge queue limit exceeded");
  }
}

static size_t downstream_subscriber_count(const qlinq_bridge_t *bridge) {
  transport_track_stats_t stats = {0};
  if (!bridge->downstream ||
      !transport_get_track_stats(bridge->downstream, &bridge->downstream_track,
                                 &stats))
    return 0;
  return stats.subscribers;
}

static size_t authenticated_peer_count(const transport_t *t) {
  if (!t)
    return 0;
  size_t ready = 0;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->authenticated && conn->quic &&
        quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING)
      ready++;
  }
  return ready;
}

static void reconcile_subscriptions(qlinq_bridge_t *bridge) {
  if (!bridge->upstream || !bridge->downstream || bridge->completed)
    return;

  size_t upstream_ready = authenticated_peer_count(bridge->upstream);
  if (upstream_ready == 0) {
    if (bridge->upstream_subscribed) {
      bridge->upstream_subscribed = false;
      clear_reorder(bridge);
    }
    return;
  }

  if (bridge->eager_subscribe) {
    if (!bridge->upstream_subscribed &&
        transport_subscribe(bridge->upstream, bridge->upstream_track)) {
      bridge->upstream_subscribed = true;
      bridge->upstream_subscriptions++;
      bridge->service_pending = true;
    }
    return;
  }

  size_t subs = downstream_subscriber_count(bridge);
  if (!bridge->upstream_subscribed && subs >= bridge->subscriber_threshold) {
    clear_reorder(bridge);
    bridge->upstream_end_received = false;
    bridge->upstream_end_conn = NULL;
    if (transport_subscribe(bridge->upstream, bridge->upstream_track)) {
      bridge->upstream_subscribed = true;
      bridge->upstream_subscriptions++;
      bridge->service_pending = true;
    }
  } else if (bridge->upstream_subscribed && subs == 0 &&
             !bridge->upstream_end_received) {
    if (transport_unsubscribe(bridge->upstream, bridge->upstream_track)) {
      bridge->upstream_subscribed = false;
      bridge->upstream_unsubscriptions++;
      clear_reorder(bridge);
      bridge->service_pending = true;
    }
  }
}

static void on_transport_event(void *user_data, const transport_event_t *ev) {
  bridge_leg_ctx_t *leg = user_data;
  qlinq_bridge_t *bridge = leg ? leg->bridge : NULL;
  if (!bridge)
    return;

  switch (ev->type) {
  case TRANSPORT_EVENT_CONNECTED:
    if (!leg->listen &&
        !transport_send_auth(leg->is_upstream ? bridge->upstream
                                              : bridge->downstream,
                             ev->conn, leg->secret, leg->secret_size)) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_STATE;
    }
    break;
  case TRANSPORT_EVENT_AUTH: {
    transport_t *tp = leg->is_upstream ? bridge->upstream : bridge->downstream;
    bool accepted =
        leg->listen && secret_matches(leg, ev->auth.token, ev->auth.token_len);
    if (!transport_respond_auth(tp, ev->conn, accepted)) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_STATE;
      break;
    }
    if (accepted && leg->is_upstream)
      reconcile_subscriptions(bridge);
    break;
  }
  case TRANSPORT_EVENT_AUTH_COMPLETE:
    if (!ev->auth.success) {
      if (!leg->listen) {
        bridge->failed = true;
        bridge->failure_status = QLINQ_STATUS_STATE;
      }
      break;
    }
    if (leg->is_upstream)
      reconcile_subscriptions(bridge);
    break;
  case TRANSPORT_EVENT_SUBSCRIBE:
  case TRANSPORT_EVENT_UNSUBSCRIBE:
    if (!leg->is_upstream)
      reconcile_subscriptions(bridge);
    break;
  case TRANSPORT_EVENT_DISCONNECTED:
    if (leg->is_upstream && ev->conn == bridge->upstream_end_conn)
      bridge->upstream_end_conn = NULL;
    reconcile_subscriptions(bridge);
    break;
  case TRANSPORT_EVENT_OBJECT:
    if (leg->is_upstream &&
        transport_track_id_equal(&ev->track_id, &bridge->upstream_track)) {
      if (!receive_upstream_object(bridge, ev) && !bridge->failed) {
        transport_close_conn_with_error(bridge->upstream, ev->conn,
                                        TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                                        "bridge queue limit exceeded");
      }
    }
    break;
  case TRANSPORT_EVENT_OBJECT_LOST:
    if (leg->is_upstream &&
        transport_track_id_equal(&ev->track_id, &bridge->upstream_track))
      handle_upstream_object_lost(bridge, ev);
    break;
  case TRANSPORT_EVENT_TRACK_END:
    if (leg->is_upstream &&
        transport_track_id_equal(&ev->track_id, &bridge->upstream_track)) {
      bridge->track_ends_received++;
      bridge->upstream_end_received = true;
      bridge->upstream_end_conn = ev->conn;
      bridge->upstream_end_group_id = ev->object.group_id;
      bridge->upstream_end_object_id = ev->object.object_id;
      bridge->service_pending = true;
    }
    break;
  case TRANSPORT_EVENT_KEYFRAME_REQUEST:
    if (!leg->is_upstream && bridge->upstream_subscribed)
      (void)transport_request_keyframe(bridge->upstream,
                                       bridge->upstream_track);
    break;
  }
}

static void on_transport_log(void *user_data,
                             const transport_log_event_t *source) {
  bridge_leg_ctx_t *leg = user_data;
  qlinq_bridge_t *bridge = leg ? leg->bridge : NULL;
  if (!bridge || !bridge->log_callback || bridge->in_callback)
    return;

  qlinq_log_event_t event = {.level = (qlinq_log_level_t)source->level,
                             .component = source->component,
                             .peer_id = source->connection_id,
                             .path_index = source->path_index,
                             .message = source->message};
  bridge->in_callback = true;
  bridge->log_callback(bridge->log_user_data, &event);
  bridge->in_callback = false;
}

static bool on_transport_interface(void *user_data,
                                   const transport_interface_info_t *source) {
  bridge_leg_ctx_t *leg = user_data;
  qlinq_bridge_t *bridge = leg ? leg->bridge : NULL;
  if (!bridge || !leg->interface_callback || !source || bridge->in_callback)
    return false;

  qlinq_interface_info_t info = {.interface_index = source->interface_index,
                                 .interface_name = source->interface_name,
                                 .local_address = source->local_address,
                                 .address_family = source->address_family};
  bridge->in_callback = true;
  bool admit = leg->interface_callback(leg->interface_user_data, NULL, &info);
  bridge->in_callback = false;
  return admit;
}

static transport_t *create_leg_transport(qlinq_bridge_t *bridge,
                                         const qlinq_bridge_leg_config_t *leg,
                                         bridge_leg_ctx_t *ctx,
                                         const moq_track_id_t *track) {
  const qlinq_endpoint_config_t *ep = &leg->endpoint;
  ctx->bridge = bridge;
  ctx->listen = leg->listen;
  ctx->interface_callback = ep->interface_callback;
  ctx->interface_user_data = ep->interface_user_data;

  if (ep->security.shared_secret_size != 0) {
    ctx->secret = malloc(ep->security.shared_secret_size);
    if (!ctx->secret)
      return NULL;
    memcpy(ctx->secret, ep->security.shared_secret,
           ep->security.shared_secret_size);
    ctx->secret_size = ep->security.shared_secret_size;
  }

  transport_config_t tc = {0};
  for (size_t i = 0; i < ep->bind_address_count; i++)
    tc.bind_hosts[tc.num_bind_hosts++] = ep->bind_addresses[i];
  for (size_t i = 0; i < ep->remote_address_count; i++)
    tc.remote_hosts[tc.num_remote_hosts++] = ep->remote_addresses[i];
  for (size_t i = 0; i < ep->path_interface_count; i++)
    tc.path_interface_names[tc.num_path_interface_names++] =
        ep->path_interface_names[i];

  tc.port = ep->port;
  tc.quic_idle_timeout_ms = ep->idle_timeout_ms;
  tc.path_probe_interval_ms = ep->path_probe_interval_ms;
  tc.fec_assembler_timeout_ms = ep->receive_object_timeout_ms;
  tc.handshake_timeout_rtt_multiplier = ep->handshake_timeout_rtt_multiplier;
  tc.initial_rtt_ms = ep->initial_rtt_ms;
  tc.reconnect_enabled = !leg->listen && ep->reconnect_enabled;
  tc.reconnect_initial_delay_ms = ep->reconnect_initial_delay_ms;
  tc.reconnect_max_delay_ms = ep->reconnect_max_delay_ms;
  tc.tls_group_policy = ep->security.tls_group_policy;
  tc.cert_file = ep->security.certificate_file;
  tc.key_file = ep->security.private_key_file;
  tc.ca_file = ep->security.trust_store_file;
  tc.allow_insecure_peer = ep->security.allow_insecure_peer;
  tc.verify_peer =
      ep->security.verify_peer || !ep->security.allow_insecure_peer;
  tc.enable_flexicast = ep->group_delivery.enabled;
  tc.flexicast_group = ep->group_delivery.group_address;
  tc.flexicast_group_port = ep->group_delivery.port;
  tc.flexicast_interface = ep->group_delivery.interface_address;
  tc.flexicast_cc_startup_rate =
      ep->group_delivery.startup_rate_bytes_per_second;
  tc.flexicast_cc_minimum_rate =
      ep->group_delivery.minimum_rate_bytes_per_second;
  tc.flexicast_cc_maximum_rate =
      ep->group_delivery.maximum_rate_bytes_per_second;
  tc.flexicast_cc_aggregate_rate_limit =
      ep->group_delivery.aggregate_rate_bytes_per_second;
  tc.flexicast_cc_feedback_timeout_ms = ep->group_delivery.feedback_timeout_ms;
  tc.repair_mode = map_repair_mode(ep->repair_mode);
  tc.repair_policy = ep->repair_policy;
  tc.congestion_control = ep->congestion_control;
  tc.pacing = ep->pacing;
  tc.initial_cwnd_packets = ep->initial_cwnd_packets;
  tc.default_jumpstart_packets = ep->default_jumpstart_packets;
  tc.max_jumpstart_packets = ep->max_jumpstart_packets;
  tc.multihome = ep->multihome;
  map_limits(&ep->limits, &tc.limits);
  /* default upstream listener to one publisher to avoid sequence collisions */
  if (ctx->is_upstream && leg->listen && tc.limits.max_connections == 0)
    tc.limits.max_connections = 1;

  tc.callback = on_transport_event;
  tc.user_data = ctx;
  tc.log_callback = bridge->log_callback ? on_transport_log : NULL;
  tc.log_user_data = ctx;
  tc.interface_callback =
      ep->interface_callback ? on_transport_interface : NULL;
  tc.interface_user_data = ctx;

  transport_t *tp = transport_create(&tc);
  if (!tp)
    return NULL;

  if ((leg->stream.delivery == QLINQ_DELIVERY_FIXEDRATE ||
       leg->stream.delivery == QLINQ_DELIVERY_RATELESS) &&
      leg->stream.repair_policy.present != 0 &&
      !transport_set_directional_track_repair_policy(
          tp, track, &leg->stream.repair_policy,
          ctx->is_upstream ? TRANSPORT_TRACK_RECEIVE : TRANSPORT_TRACK_SEND)) {
    transport_destroy(tp);
    return NULL;
  }

  return tp;
}

static bool upstream_recovery_settled(const qlinq_bridge_t *bridge) {
  if (!bridge->upstream_end_received)
    return false;
  if (has_pending_reorder(bridge))
    return false;
  if (bridge->ordered_fec_data && bridge->upstream_grouped_data &&
      bridge->reorder_initialized &&
      bridge->reorder_group_id == bridge->upstream_end_group_id &&
      bridge->reorder_next_object_id <= bridge->upstream_end_object_id)
    return false;

  if (!bridge->upstream_end_conn)
    return false;

  size_t count = transport_connection_count(bridge->upstream);
  bool found = false;
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at(bridge->upstream, i);
    if (conn != bridge->upstream_end_conn)
      continue;
    found = true;
    const track_subscription_t *sub = transport_subscriptions_find_const(
        &conn->receive_subscriptions, &bridge->upstream_track);
    if (!sub)
      break;
    const transport_subscription_state_t *st =
        transport_subscriptions_get_state(&conn->receive_subscriptions,
                                          sub->alias);
    if (!st)
      break;
    if (st->object_gap.pending_mask != 0)
      return false;
    for (size_t w = 0; w < QLINQ_RECOVERY_MAX_WINDOWS; w++) {
      if (st->object_gap.recovery_windows[w].active &&
          st->object_gap.recovery_windows[w].missing_mask != 0)
        return false;
    }
    break;
  }
  return found;
}

static void drain_forwarding_queue(qlinq_bridge_t *bridge) {
  if (!bridge->downstream || bridge->failed)
    return;

  if (bridge->queued_records != 0 && downstream_subscriber_count(bridge) == 0)
    return;

  for (size_t sent = 0; sent < BRIDGE_SEND_BATCH && bridge->queue_head;
       sent++) {
    bridge_record_t *node = bridge->queue_head;
    moq_object_t obj = {.track_id = bridge->downstream_track,
                        .group_id = node->group_id,
                        .object_id = bridge->next_downstream_object_id,
                        .data = node->data,
                        .size = node->size,
                        .is_keyframe = node->keyframe,
                        .priority = node->priority};
    transport_publish_result_t res =
        transport_publish_ex(bridge->downstream, &obj);
    if (res == TRANSPORT_PUBLISH_BACKPRESSURE ||
        res == TRANSPORT_PUBLISH_NO_RECIPIENTS) {
      if (res == TRANSPORT_PUBLISH_BACKPRESSURE)
        bridge->downstream_backpressure++;
      break;
    }
    if (res != TRANSPORT_PUBLISH_DELIVERED &&
        res != TRANSPORT_PUBLISH_BUFFERED && res != TRANSPORT_PUBLISH_PARTIAL) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_IO;
      return;
    }

    bridge->next_downstream_object_id++;
    bridge->records_forwarded++;
    bridge->bytes_forwarded += node->size;
    bridge->queue_head = node->next;
    if (!bridge->queue_head)
      bridge->queue_tail = NULL;
    bridge->queued_records--;
    bridge->queued_bytes -= node->size;
    free(node);
    bridge->service_pending = true;
  }
}

static void maybe_complete_downstream(qlinq_bridge_t *bridge) {
  if (bridge->completed || bridge->downstream_finish_sent ||
      bridge->queued_records != 0 || !bridge->downstream)
    return;

  bool limit_reached = bridge->record_limit != 0 &&
                       bridge->records_forwarded >= bridge->record_limit;
  bool end_settled =
      bridge->propagate_track_end && upstream_recovery_settled(bridge);
  if (!limit_reached && !end_settled)
    return;

  bool ok = true;
  if (bridge->downstream_delivery == QLINQ_DELIVERY_RATELESS) {
    ok = transport_finish_track(bridge->downstream, bridge->downstream_track);
    if (ok)
      bridge->track_ends_forwarded++;
  } else if (bridge->downstream_grouped_data) {
    uint64_t final_obj = 0;
    bool has_objs = false;
    ok = transport_publish_finish_grouped(
        bridge->downstream, &bridge->downstream_track, &final_obj, &has_objs);
  } else {
    ok = transport_publish_flush(bridge->downstream);
  }

  if (!ok)
    return;

  bridge->downstream_finish_sent = true;
  bridge->completed = true;
  bridge->service_pending = true;
}

qlinq_bridge_t *qlinq_bridge_open(const qlinq_bridge_config_t *config) {
  if (!config || !validate_leg(&config->upstream, true) ||
      !validate_leg(&config->downstream, false)) {
    errno = EINVAL;
    return NULL;
  }

  if (portable_socket_init() != 0)
    return NULL;

  qlinq_bridge_t *bridge = calloc(1, sizeof(*bridge));
  if (!bridge) {
    portable_socket_cleanup();
    return NULL;
  }

  bridge->owner_thread = pthread_self();
  bridge->upstream_ctx.is_upstream = true;
  bridge->downstream_ctx.is_upstream = false;
  bridge->upstream_delivery = config->upstream.stream.delivery;
  bridge->downstream_delivery = config->downstream.stream.delivery;

  bridge->upstream_track.type =
      (moq_track_type_t)config->upstream.stream.content_type;
  bridge->upstream_track.flags =
      delivery_flags(config->upstream.stream.delivery);
  strcpy(bridge->upstream_track.name, config->upstream.stream.name);

  bridge->downstream_track.type =
      (moq_track_type_t)config->downstream.stream.content_type;
  bridge->downstream_track.flags =
      delivery_flags(config->downstream.stream.delivery);
  strcpy(bridge->downstream_track.name, config->downstream.stream.name);

  bridge->upstream_grouped_data =
      transport_track_profile(&bridge->upstream_track).grouped_records;
  bridge->downstream_grouped_data =
      transport_track_profile(&bridge->downstream_track).grouped_records;

  bridge->eager_subscribe = config->eager_subscribe;
  bridge->subscriber_threshold = config->min_downstream_subscribers
                                     ? config->min_downstream_subscribers
                                     : 1U;
  bridge->ordered_fec_data = config->ordered_fec_data;
  bridge->propagate_track_end = config->propagate_track_end;
  bridge->record_limit = config->record_limit;
  bridge->max_queued_records = config->max_queued_records
                                   ? config->max_queued_records
                                   : BRIDGE_DEFAULT_QUEUE_RECORDS;
  bridge->max_queued_bytes = config->max_queued_bytes
                                 ? config->max_queued_bytes
                                 : BRIDGE_DEFAULT_QUEUE_BYTES;
  bridge->log_callback = config->log_callback;
  bridge->log_user_data = config->log_user_data;

  if (bridge->ordered_fec_data && bridge->upstream_grouped_data) {
    bridge->reorder = calloc(BRIDGE_REORDER_OBJECTS, sizeof(*bridge->reorder));
    if (!bridge->reorder)
      goto fail;
  }

  bridge->downstream =
      create_leg_transport(bridge, &config->downstream, &bridge->downstream_ctx,
                           &bridge->downstream_track);
  if (!bridge->downstream)
    goto fail;

  bridge->upstream =
      create_leg_transport(bridge, &config->upstream, &bridge->upstream_ctx,
                           &bridge->upstream_track);
  if (!bridge->upstream)
    goto fail;

  bridge->service_pending = true;
  return bridge;

fail:
  qlinq_bridge_close(bridge);
  return NULL;
}

qlinq_status_t qlinq_bridge_service(qlinq_bridge_t *bridge, int timeout_ms) {
  if (!bridge_access(bridge))
    return QLINQ_STATUS_STATE;
  if (timeout_ms < -1)
    return QLINQ_STATUS_INVALID;
  if (!bridge->upstream || !bridge->downstream)
    return QLINQ_STATUS_STATE;
  if (bridge->failed)
    return bridge->failure_status;

  reconcile_subscriptions(bridge);
  drain_forwarding_queue(bridge);
  maybe_complete_downstream(bridge);
  if (bridge->failed)
    return bridge->failure_status;

  struct pollfd fds[2U * TRANSPORT_MAX_POLL_FDS];
  size_t up_count =
      transport_get_poll_fds(bridge->upstream, fds, TRANSPORT_MAX_POLL_FDS);
  size_t down_count = transport_get_poll_fds(bridge->downstream, fds + up_count,
                                             TRANSPORT_MAX_POLL_FDS);
  size_t total_fds = up_count + down_count;

  int wait_ms = timeout_ms;
  if (bridge->service_pending ||
      (bridge->queued_records != 0 &&
       downstream_subscriber_count(bridge) != 0 &&
       transport_is_track_ready(bridge->downstream,
                                &bridge->downstream_track))) {
    wait_ms = 0;
  }

  int64_t now_up = transport_now_ms(bridge->upstream);
  int64_t dl_up = transport_get_first_timeout(bridge->upstream);
  if (dl_up >= 0 && dl_up != INT64_MAX) {
    int64_t rem = dl_up <= now_up ? 0 : dl_up - now_up;
    int t_wait = rem > INT_MAX ? INT_MAX : (int)rem;
    if (wait_ms < 0 || t_wait < wait_ms)
      wait_ms = t_wait;
  }

  int64_t now_down = transport_now_ms(bridge->downstream);
  int64_t dl_down = transport_get_first_timeout(bridge->downstream);
  if (dl_down >= 0 && dl_down != INT64_MAX) {
    int64_t rem = dl_down <= now_down ? 0 : dl_down - now_down;
    int t_wait = rem > INT_MAX ? INT_MAX : (int)rem;
    if (wait_ms < 0 || t_wait < wait_ms)
      wait_ms = t_wait;
  }

  bridge->service_pending = false;
  int rc = poll(fds, total_fds, wait_ms);
  if (rc < 0) {
    if (SOCKET_ERROR_CODE == SOCKET_EINTR)
      return QLINQ_STATUS_AGAIN;
    return QLINQ_STATUS_IO;
  }

  transport_tick_ready(bridge->upstream, fds, up_count);
  transport_tick_ready(bridge->downstream, fds + up_count, down_count);

  reconcile_subscriptions(bridge);
  drain_forwarding_queue(bridge);
  maybe_complete_downstream(bridge);

  if (bridge->service_pending) {
    transport_tick(bridge->upstream);
    transport_tick(bridge->downstream);
    bridge->service_pending = false;
  }

  return bridge->failed ? bridge->failure_status : QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_flush(qlinq_bridge_t *bridge) {
  if (!bridge_access(bridge) || !bridge->downstream)
    return QLINQ_STATUS_STATE;
  drain_forwarding_queue(bridge);
  if (bridge->failed)
    return bridge->failure_status;
  if (bridge->queued_records != 0 ||
      !transport_publish_flush(bridge->downstream))
    return QLINQ_STATUS_AGAIN;
  bridge->service_pending = true;
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_reload_credentials(
    qlinq_bridge_t *bridge, const char *upstream_cert_file,
    const char *upstream_key_file, const char *downstream_cert_file,
    const char *downstream_key_file) {
  if (!bridge_access(bridge) || !bridge->upstream || !bridge->downstream)
    return QLINQ_STATUS_STATE;
  if ((upstream_cert_file == NULL) != (upstream_key_file == NULL) ||
      (downstream_cert_file == NULL) != (downstream_key_file == NULL) ||
      (!upstream_cert_file && !downstream_cert_file))
    return QLINQ_STATUS_INVALID;

  if (upstream_cert_file &&
      !transport_reload_credentials(bridge->upstream, upstream_cert_file,
                                    upstream_key_file))
    return QLINQ_STATUS_IO;
  if (downstream_cert_file &&
      !transport_reload_credentials(bridge->downstream, downstream_cert_file,
                                    downstream_key_file))
    return QLINQ_STATUS_IO;
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_shutdown(qlinq_bridge_t *bridge,
                                     const char *reason) {
  if (!bridge_access(bridge) || !bridge->upstream || !bridge->downstream)
    return QLINQ_STATUS_STATE;
  transport_shutdown(bridge->upstream, reason);
  transport_shutdown(bridge->downstream, reason);
  bridge->service_pending = true;
  return QLINQ_STATUS_OK;
}

bool qlinq_bridge_is_drained(const qlinq_bridge_t *bridge) {
  if (!bridge_access(bridge) || !bridge->upstream || !bridge->downstream)
    return false;
  return transport_is_drained(bridge->upstream) &&
         transport_is_drained(bridge->downstream);
}

static void map_endpoint_stats(const transport_stats_t *ts, uint64_t rx_records,
                               qlinq_endpoint_stats_t *out) {
  *out = (qlinq_endpoint_stats_t){
      .connections_accepted = ts->connections_accepted,
      .connections_rejected = ts->connections_rejected,
      .connections_closed = ts->connections_closed,
      .reconnect_attempts = ts->reconnect_attempts,
      .reconnect_succeeded = ts->reconnect_succeeded,
      .reconnect_failed = ts->reconnect_failed,
      .protocol_errors = ts->protocol_errors,
      .records_received = rx_records,
      .fec_objects_recovered = ts->fec_objects_recovered,
      .fec_objects_lost = ts->fec_objects_lost,
      .repair_requests_sent = ts->repair_requests_sent,
      .repair_requests_coalesced = ts->repair_requests_coalesced,
      .repair_requests_deferred = ts->repair_requests_deferred,
      .repair_requests_received = ts->repair_requests_received,
      .repair_symbols_sent = ts->repair_symbols_sent,
      .recovery_cache_payload_bytes = ts->recovery_cache_payload_bytes,
      .recovery_cache_peak_payload_bytes =
          ts->recovery_cache_peak_payload_bytes,
      .recovery_cache_entries = ts->recovery_cache_entries,
      .recovery_cache_peak_entries = ts->recovery_cache_peak_entries,
      .stream_egress_bytes = ts->stream_egress_bytes,
      .stream_egress_peak_bytes = ts->stream_egress_peak_bytes,
      .stream_egress_frames = ts->stream_egress_frames,
      .stream_egress_peak_frames = ts->stream_egress_peak_frames,
      .stream_egress_vector_capacity = ts->stream_egress_vector_capacity,
      .stream_egress_peak_vectors = ts->stream_egress_peak_vectors,
      .stream_egress_blocked = ts->stream_egress_blocked,
      .stream_control_failures = ts->stream_control_failures,
      .group_packets_sent = ts->flexicast_packets_sent,
      .group_packets_received = ts->flexicast_packets_received,
      .group_native_packets_sent = ts->flexicast_native_packets_sent,
      .group_fallbacks = ts->flexicast_fallbacks,
      .group_rekeys = ts->flexicast_rekeys,
      .active_group_flows = ts->flexicast_active_flows,
      .active_group_members = ts->flexicast_active_members,
      .active_connections = ts->active_connections,
      .queued_packets = ts->egress_current_packets,
      .queued_bytes = ts->egress_current_bytes,
      .repair_indexed_requests_sent = ts->repair_indexed_requests_sent,
      .repair_indexed_requests_received = ts->repair_indexed_requests_received,
      .repair_rateless_requests_sent = ts->repair_rateless_requests_sent,
      .repair_rateless_requests_received =
          ts->repair_rateless_requests_received,
      .repair_whole_object_requests_sent =
          ts->repair_whole_object_requests_sent,
      .repair_rateless_symbols_sent = ts->repair_rateless_symbols_sent,
      .repair_requests_throttled = ts->repair_requests_throttled,
      .repair_requests_aggregate_throttled =
          ts->repair_requests_aggregate_throttled,
      .repair_rateless_exhausted = ts->repair_rateless_exhausted,
      .repair_cache_misses = ts->repair_cache_misses,
      .repair_build_failures = ts->repair_build_failures,
      .repair_queue_failures = ts->repair_queue_failures,
      .fec_objects_decoded = ts->fec_objects_decoded,
      .recovery_checkpoints_sent = ts->recovery_checkpoints_sent,
      .recovery_checkpoints_received = ts->recovery_checkpoints_received,
      .recovery_checkpoint_acks_sent = ts->recovery_checkpoint_acks_sent,
      .recovery_checkpoint_acks_received =
          ts->recovery_checkpoint_acks_received,
      .recovery_cache_releases = ts->recovery_cache_releases,
      .recovery_cache_backpressure = ts->recovery_cache_backpressure,
      .recovery_checkpoints_pending = ts->recovery_checkpoints_pending,
      .recovery_oldest_checkpoint_age_ms =
          ts->recovery_oldest_checkpoint_age_ms,
      .udp_would_block = ts->udp_would_block,
      .udp_send_errors = ts->udp_send_errors,
      .egress_packets_dropped = ts->egress_packets_dropped,
      .egress_peak_packets = ts->egress_peak_packets,
      .egress_peak_bytes = ts->egress_peak_bytes,
      .publish_delivered = ts->publish_delivered,
      .publish_buffered = ts->publish_buffered,
      .publish_no_recipients = ts->publish_no_recipients,
      .publish_partial = ts->publish_partial,
      .publish_backpressure = ts->publish_backpressure,
      .publish_invalid = ts->publish_invalid,
      .publish_errors = ts->publish_errors,
      .assembler_memory_bytes = ts->assembler_memory_bytes,
      .codec_memory_bytes = ts->codec_memory_bytes,
      .resource_limit_errors = ts->resource_limit_errors,
      .malformed_datagrams = ts->malformed_datagrams,
      .datagrams_received = ts->datagrams_received,
      .stream_frames_received = ts->stream_frames_received};
}

bool qlinq_bridge_get_stats(qlinq_bridge_t *bridge,
                            qlinq_bridge_stats_t *stats) {
  if (!bridge_access(bridge) || !stats || !bridge->upstream ||
      !bridge->downstream)
    return false;

  transport_stats_t up_ts = {0};
  transport_stats_t down_ts = {0};
  if (!transport_get_stats(bridge->upstream, &up_ts) ||
      !transport_get_stats(bridge->downstream, &down_ts))
    return false;

  memset(stats, 0, sizeof(*stats));
  stats->records_received = bridge->records_received;
  stats->bytes_received = bridge->bytes_received;
  stats->records_forwarded = bridge->records_forwarded;
  stats->bytes_forwarded = bridge->bytes_forwarded;
  stats->records_dropped = bridge->records_dropped;
  stats->upstream_objects_lost = bridge->upstream_objects_lost;
  stats->downstream_backpressure = bridge->downstream_backpressure;
  stats->upstream_subscriptions = bridge->upstream_subscriptions;
  stats->upstream_unsubscriptions = bridge->upstream_unsubscriptions;
  stats->track_ends_received = bridge->track_ends_received;
  stats->track_ends_forwarded = bridge->track_ends_forwarded;
  stats->queued_records = bridge->queued_records;
  stats->queued_bytes = bridge->queued_bytes;
  stats->peak_queued_records = bridge->peak_queued_records;
  stats->peak_queued_bytes = bridge->peak_queued_bytes;
  stats->upstream_connections = up_ts.active_connections;
  stats->downstream_connections = down_ts.active_connections;
  stats->downstream_subscribers = downstream_subscriber_count(bridge);
  stats->upstream_subscribed = bridge->upstream_subscribed;
  stats->completed = bridge->completed;

  map_endpoint_stats(&up_ts, bridge->records_received, &stats->upstream);
  map_endpoint_stats(&down_ts, 0, &stats->downstream);
  return true;
}

void qlinq_bridge_close(qlinq_bridge_t *bridge) {
  if (!bridge)
    return;
  if (!pthread_equal(bridge->owner_thread, pthread_self()) ||
      bridge->in_callback)
    return;

  if (bridge->upstream)
    transport_destroy(bridge->upstream);
  if (bridge->downstream)
    transport_destroy(bridge->downstream);

  if (bridge->upstream_ctx.secret) {
    OPENSSL_cleanse(bridge->upstream_ctx.secret,
                    bridge->upstream_ctx.secret_size);
    free(bridge->upstream_ctx.secret);
  }
  if (bridge->downstream_ctx.secret) {
    OPENSSL_cleanse(bridge->downstream_ctx.secret,
                    bridge->downstream_ctx.secret_size);
    free(bridge->downstream_ctx.secret);
  }

  clear_queue(bridge);
  clear_reorder(bridge);
  free(bridge->reorder);
  portable_socket_cleanup();
  free(bridge);
}
