#include "qlinq_bridge.h"
#include "qlinq_internal.h"
#include "qlinq_reorder.h"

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
  bool upstream_checkpoint_recovery;
  bool downstream_checkpoint_recovery;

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

  qlinq_reorder_t reorder;

  bool upstream_subscribed;
  bool upstream_end_received;
  bool upstream_end_settled;
  bool downstream_finish_sent;
  bool downstream_blocked;
  bool completed;
  bool shutting_down;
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
  uint64_t records_partial;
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

static bool validate_leg(const qlinq_bridge_leg_config_t *leg,
                         bool is_upstream) {
  if (!leg)
    return false;
  const qlinq_endpoint_config_t *ep = &leg->endpoint;
  const qlinq_stream_config_t *st = &leg->stream;

  if (!qlinq_validate_endpoint_config(ep, leg->listen) ||
      ((ep->security.certificate_file == NULL) !=
       (ep->security.private_key_file == NULL)))
    return false;

  if ((is_upstream && leg->listen && ep->limits.max_connections > 1) ||
      !st->name || st->name[0] == '\0' ||
      strlen(st->name) >= QLINQ_STREAM_NAME_CAPACITY ||
      (unsigned)st->content_type > UINT8_MAX ||
      !transport_track_type_valid((uint8_t)st->content_type) ||
      !qlinq_delivery_valid(st->delivery) ||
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

static uint64_t count_payload_records(const qlinq_bridge_t *bridge,
                                      const uint8_t *data, size_t size) {
  if (!bridge->upstream_grouped_data)
    return 1U;
  uint64_t count = 0;
  qlinq_wire_cursor_t cursor = {data, size};
  while (cursor.remaining != 0) {
    const uint8_t *record = NULL;
    size_t record_size = 0;
    if (!qlinq_wire_next_record(&cursor, &record, &record_size) ||
        record_size == 0)
      break;
    count++;
  }
  return count;
}

static void fail_upstream_resource_limit(qlinq_bridge_t *bridge,
                                         transport_conn_t *conn) {
  if (bridge->reorder.slots && bridge->reorder.initialized) {
    for (size_t i = 0; i < bridge->reorder.capacity; i++) {
      const qlinq_reorder_slot_t *slot = &bridge->reorder.slots[i];
      if (slot->active && !slot->retired)
        bridge->records_dropped +=
            count_payload_records(bridge, slot->data, slot->size);
    }
    qlinq_reorder_reset(&bridge->reorder);
  }
  bridge->failed = true;
  bridge->failure_status = QLINQ_STATUS_RESOURCE_LIMIT;
  if (conn) {
    transport_close_conn_with_error(bridge->upstream, conn,
                                    TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                                    "bridge queue limit exceeded");
    return;
  }
  size_t count = transport_connection_count(bridge->upstream);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *c = transport_connection_at(bridge->upstream, i);
    if (c && c->quic && quicly_get_state(c->quic) < QUICLY_STATE_CLOSING)
      transport_close_conn_with_error(bridge->upstream, c,
                                      TRANSPORT_APP_ERROR_RESOURCE_LIMIT,
                                      "bridge queue limit exceeded");
  }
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
    bridge->records_dropped++;
    if (bridge->upstream_delivery == QLINQ_DELIVERY_DATAGRAM)
      return true;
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

  qlinq_wire_cursor_t check = {data, size};
  while (check.remaining != 0) {
    const uint8_t *record;
    size_t record_size;
    if (!qlinq_wire_next_record(&check, &record, &record_size) ||
        record_size == 0 ||
        (bridge->downstream_grouped_data &&
         record_size > TRANSPORT_MAX_FEC_RECORD_SIZE)) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_INVALID;
      return false;
    }
  }

  qlinq_wire_cursor_t cursor = {data, size};
  while (cursor.remaining != 0) {
    const uint8_t *record;
    size_t record_size;
    (void)qlinq_wire_next_record(&cursor, &record, &record_size);
    if (!enqueue_record(bridge, group_id, record, record_size, keyframe,
                        priority)) {
      if (!bridge->failed) {
        while (cursor.remaining != 0 &&
               qlinq_wire_next_record(&cursor, &record, &record_size))
          bridge->records_dropped++;
      }
      return false;
    }
  }
  return true;
}

static bool bridge_emit_reordered(void *ctx, uint64_t group_id,
                                  const uint8_t *data, size_t size,
                                  bool keyframe, uint8_t priority) {
  return unpack_and_enqueue(ctx, group_id, data, size, keyframe, priority);
}

static transport_conn_t *active_upstream_conn(const qlinq_bridge_t *bridge) {
  if (!bridge->upstream)
    return NULL;
  size_t count = transport_connection_count(bridge->upstream);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(bridge->upstream, i);
    if (conn && conn->authenticated && conn->protocol_ready && conn->quic &&
        quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING)
      return conn;
  }
  return NULL;
}

static bool sync_reorder_baseline(qlinq_bridge_t *bridge) {
  if (bridge->failed)
    return true;
  transport_conn_t *conn = active_upstream_conn(bridge);
  if (!qlinq_reorder_sync_baseline(&bridge->reorder, conn,
                                   &bridge->upstream_track)) {
    if (!bridge->failed)
      fail_upstream_resource_limit(bridge, conn);
    return false;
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
  qlinq_reorder_result_t rc = qlinq_reorder_receive(
      &bridge->reorder, bridge->upstream, active_upstream_conn(bridge),
      &bridge->upstream_track, ev);
  if (rc == QLINQ_REORDER_OK)
    return true;
  if (rc == QLINQ_REORDER_NO_MEMORY) {
    bridge->failed = true;
    bridge->failure_status = QLINQ_STATUS_NO_MEMORY;
    return false;
  }
  if (rc == QLINQ_REORDER_LIMIT) {
    bridge->records_dropped +=
        count_payload_records(bridge, ev->object.data, ev->object.size);
  }
  return false;
}

static void handle_upstream_object_lost(qlinq_bridge_t *bridge,
                                        const transport_event_t *ev) {
  if (!ev->loss_terminal)
    return;
  bridge->upstream_objects_lost++;
  if (!bridge->ordered_fec_data || !bridge->upstream_grouped_data)
    return;
  if (!qlinq_reorder_object_lost(&bridge->reorder, bridge->upstream,
                                 active_upstream_conn(bridge),
                                 &bridge->upstream_track, ev) &&
      !bridge->failed)
    fail_upstream_resource_limit(bridge, ev->conn);
}

static size_t downstream_subscriber_count(const qlinq_bridge_t *bridge) {
  transport_track_stats_t stats = {0};
  if (!bridge->downstream ||
      !transport_get_track_stats(bridge->downstream, &bridge->downstream_track,
                                 &stats))
    return 0;
  return stats.subscribers;
}

static bool upstream_recovery_settled(const qlinq_bridge_t *bridge);

static void maybe_latch_upstream_end(qlinq_bridge_t *bridge) {
  if (!bridge->upstream_end_settled && upstream_recovery_settled(bridge))
    bridge->upstream_end_settled = true;
}

static void reconcile_subscriptions(qlinq_bridge_t *bridge) {
  if (!bridge->upstream || !bridge->downstream || bridge->completed ||
      bridge->shutting_down)
    return;

  transport_conn_t *conn = active_upstream_conn(bridge);
  if (!conn) {
    if (bridge->upstream_subscribed ||
        qlinq_reorder_has_pending(&bridge->reorder)) {
      bridge->upstream_subscribed = false;
      if (!qlinq_reorder_flush(&bridge->reorder) && !bridge->failed)
        fail_upstream_resource_limit(bridge, NULL);
    }
    return;
  }

  bool conn_subscribed = transport_subscriptions_contains(
      &conn->receive_subscriptions, &bridge->upstream_track);
  bool settling_end = bridge->propagate_track_end &&
                      bridge->upstream_end_received &&
                      !bridge->upstream_end_settled;
  bool finished_one_shot =
      bridge->propagate_track_end && bridge->upstream_end_settled;

  if (bridge->eager_subscribe) {
    if (finished_one_shot) {
      if (conn_subscribed &&
          transport_unsubscribe(bridge->upstream, bridge->upstream_track)) {
        bridge->upstream_subscribed = false;
        bridge->upstream_unsubscriptions++;
        qlinq_reorder_reset(&bridge->reorder);
        bridge->service_pending = true;
      } else if (!conn_subscribed) {
        bridge->upstream_subscribed = false;
      }
      return;
    }
    if (!conn_subscribed) {
      if (!qlinq_reorder_flush(&bridge->reorder)) {
        if (!bridge->failed)
          fail_upstream_resource_limit(bridge, NULL);
        return;
      }
      if (transport_subscribe_conn(bridge->upstream, conn,
                                   bridge->upstream_track)) {
        bridge->upstream_subscribed = true;
        bridge->upstream_subscriptions++;
        bridge->service_pending = true;
      } else {
        bridge->upstream_subscribed = false;
      }
    } else {
      bridge->upstream_subscribed = true;
    }
    return;
  }

  size_t subs = downstream_subscriber_count(bridge);

  if (!conn_subscribed && !finished_one_shot &&
      subs >= bridge->subscriber_threshold) {
    if (!qlinq_reorder_flush(&bridge->reorder)) {
      if (!bridge->failed)
        fail_upstream_resource_limit(bridge, NULL);
      return;
    }
    bridge->upstream_end_received = false;
    bridge->upstream_end_settled = false;
    bridge->upstream_end_conn = NULL;
    if (transport_subscribe_conn(bridge->upstream, conn,
                                 bridge->upstream_track)) {
      bridge->upstream_subscribed = true;
      bridge->upstream_subscriptions++;
      bridge->service_pending = true;
    } else {
      bridge->upstream_subscribed = false;
    }
  } else if (conn_subscribed && subs == 0 && !settling_end) {
    if (transport_unsubscribe(bridge->upstream, bridge->upstream_track)) {
      bridge->upstream_subscribed = false;
      bridge->upstream_unsubscriptions++;
      qlinq_reorder_reset(&bridge->reorder);
      if (!bridge->propagate_track_end) {
        bridge->upstream_end_received = false;
        bridge->upstream_end_settled = false;
        bridge->upstream_end_conn = NULL;
      }
      bridge->service_pending = true;
    }
  } else {
    bridge->upstream_subscribed = conn_subscribed;
  }
}

static bool ignored_after_one_shot_end(const qlinq_bridge_t *bridge,
                                       uint64_t group_id, uint64_t object_id) {
  if (!bridge->propagate_track_end)
    return false;
  if (bridge->upstream_end_settled)
    return true;
  if (!bridge->upstream_end_received)
    return false;
  return group_id > bridge->upstream_end_group_id ||
         (group_id == bridge->upstream_end_group_id &&
          object_id > bridge->upstream_end_object_id);
}

static void on_transport_event(void *user_data, const transport_event_t *ev) {
  bridge_leg_ctx_t *leg = user_data;
  qlinq_bridge_t *bridge = leg ? leg->bridge : NULL;
  if (!bridge || bridge->shutting_down)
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
    if (leg->is_upstream) {
      maybe_latch_upstream_end(bridge);
      if (ev->conn == bridge->upstream_end_conn) {
        bridge->upstream_end_conn = NULL;
        if (bridge->propagate_track_end && bridge->upstream_end_received &&
            !bridge->upstream_end_settled && !bridge->failed) {
          bridge->failed = true;
          bridge->failure_status = QLINQ_STATUS_IO;
          bridge->upstream_subscribed = false;
          qlinq_reorder_reset(&bridge->reorder);
          break;
        }
      }
    }
    reconcile_subscriptions(bridge);
    break;
  case TRANSPORT_EVENT_OBJECT:
    if (leg->is_upstream &&
        transport_track_id_equal(&ev->track_id, &bridge->upstream_track)) {
      if (ignored_after_one_shot_end(bridge, ev->object.group_id,
                                     ev->object.object_id))
        break;
      if (!receive_upstream_object(bridge, ev)) {
        if (!bridge->failed)
          fail_upstream_resource_limit(bridge, ev->conn);
      } else {
        maybe_latch_upstream_end(bridge);
      }
    }
    break;
  case TRANSPORT_EVENT_OBJECT_LOST:
    if (leg->is_upstream &&
        transport_track_id_equal(&ev->track_id, &bridge->upstream_track)) {
      if (ignored_after_one_shot_end(bridge, ev->object.group_id,
                                     ev->object.object_id))
        break;
      handle_upstream_object_lost(bridge, ev);
      if (!bridge->failed)
        maybe_latch_upstream_end(bridge);
    }
    break;
  case TRANSPORT_EVENT_TRACK_END:
    if (leg->is_upstream &&
        transport_track_id_equal(&ev->track_id, &bridge->upstream_track)) {
      if (bridge->propagate_track_end &&
          (bridge->upstream_end_received || bridge->upstream_end_settled))
        break;
      bridge->track_ends_received++;
      bridge->upstream_end_received = true;
      bridge->upstream_end_conn = ev->conn;
      bridge->upstream_end_group_id = ev->object.group_id;
      bridge->upstream_end_object_id = ev->object.object_id;
      (void)sync_reorder_baseline(bridge);
      if (!bridge->failed)
        maybe_latch_upstream_end(bridge);
      bridge->service_pending = true;
    }
    break;
  case TRANSPORT_EVENT_KEYFRAME_REQUEST:
    if (!leg->is_upstream && bridge->upstream_subscribed && ev->conn &&
        ev->track_id.type == bridge->downstream_track.type &&
        strcmp(ev->track_id.name, bridge->downstream_track.name) == 0 &&
        (ev->track_id.flags == 0 ||
         ev->track_id.flags == bridge->downstream_track.flags) &&
        transport_subscriptions_contains(&ev->conn->send_subscriptions,
                                         &bridge->downstream_track)) {
      if (transport_request_keyframe(bridge->upstream, bridge->upstream_track))
        bridge->service_pending = true;
    }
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

  transport_config_t tc;
  qlinq_populate_transport_config(ep, &tc);
  tc.reconnect_enabled = !leg->listen && ep->reconnect_enabled;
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
  if (bridge->upstream_end_settled)
    return true;
  if (!bridge->upstream_end_received)
    return false;
  if (qlinq_reorder_has_pending(&bridge->reorder) ||
      bridge->reorder.awaiting_baseline)
    return false;
  if (bridge->ordered_fec_data && bridge->upstream_grouped_data &&
      bridge->reorder.initialized &&
      bridge->reorder.group_id == bridge->upstream_end_group_id &&
      bridge->reorder.next_object_id <= bridge->upstream_end_object_id)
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
      return false;
    const transport_subscription_state_t *st =
        transport_subscriptions_get_state(&conn->receive_subscriptions,
                                          sub->alias);
    if (!st)
      return false;
    if (st->object_gap.pending_mask != 0)
      return false;
    for (size_t w = 0; w < QLINQ_RECOVERY_MAX_WINDOWS; w++) {
      if (st->object_gap.recovery_windows[w].active &&
          st->object_gap.recovery_windows[w].missing_mask != 0)
        return false;
    }
    for (size_t a = transport_next_assembler(conn, 0);
         a < bridge->upstream->limits.max_assemblers_per_connection;
         a = transport_next_assembler(conn, a + 1U)) {
      const frame_assembler_t *slot = &conn->receive->assemblers[a];
      if (slot->total_symbols != 0 && slot->track_id == sub->alias &&
          slot->group_id == bridge->upstream_end_group_id &&
          slot->object_id <= bridge->upstream_end_object_id)
        return false;
    }
    break;
  }
  return found;
}

static void drain_forwarding_queue(qlinq_bridge_t *bridge) {
  bridge->downstream_blocked = false;
  if (!bridge->downstream || bridge->failed)
    return;

  if (bridge->queued_records != 0 && downstream_subscriber_count(bridge) == 0) {
    bridge->downstream_blocked = true;
    return;
  }

  bool lossless_downstream =
      bridge->downstream_delivery == QLINQ_DELIVERY_RELIABLE ||
      bridge->downstream_checkpoint_recovery;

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
      bridge->downstream_blocked = true;
      break;
    }
    if ((res == TRANSPORT_PUBLISH_PARTIAL && lossless_downstream) ||
        (res != TRANSPORT_PUBLISH_DELIVERED &&
         res != TRANSPORT_PUBLISH_BUFFERED &&
         res != TRANSPORT_PUBLISH_PARTIAL)) {
      bridge->failed = true;
      bridge->failure_status = QLINQ_STATUS_IO;
      return;
    }
    if (res == TRANSPORT_PUBLISH_PARTIAL)
      bridge->records_partial++;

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
  if (bridge->failed || bridge->completed || bridge->downstream_finish_sent ||
      bridge->queued_records != 0 || !bridge->downstream)
    return;

  maybe_latch_upstream_end(bridge);
  bool limit_reached = bridge->record_limit != 0 &&
                       bridge->records_forwarded >= bridge->record_limit;
  bool end_settled =
      bridge->propagate_track_end && bridge->upstream_end_settled;
  if (!limit_reached && !end_settled)
    return;

  transport_track_profile_t profile = transport_get_track_profile(
      bridge->downstream, &bridge->downstream_track);
  bool ok = true;
  if (profile.checkpoint_recovery) {
    if (end_settled && !limit_reached && bridge->records_forwarded == 0 &&
        downstream_subscriber_count(bridge) == 0)
      return;
    ok = transport_finish_track(bridge->downstream, bridge->downstream_track);
    if (ok)
      bridge->track_ends_forwarded++;
  } else if (profile.grouped_records) {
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
      qlinq_delivery_flags(config->upstream.stream.delivery);
  strcpy(bridge->upstream_track.name, config->upstream.stream.name);

  bridge->downstream_track.type =
      (moq_track_type_t)config->downstream.stream.content_type;
  bridge->downstream_track.flags =
      qlinq_delivery_flags(config->downstream.stream.delivery);
  strcpy(bridge->downstream_track.name, config->downstream.stream.name);

  transport_track_profile_t up_prof =
      transport_track_profile(&bridge->upstream_track);
  transport_track_profile_t down_prof =
      transport_track_profile(&bridge->downstream_track);
  bridge->upstream_grouped_data = up_prof.grouped_records;
  bridge->downstream_grouped_data = down_prof.grouped_records;
  bridge->upstream_checkpoint_recovery = up_prof.checkpoint_recovery;
  bridge->downstream_checkpoint_recovery = down_prof.checkpoint_recovery;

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
    if (!qlinq_reorder_init(
            &bridge->reorder, BRIDGE_REORDER_OBJECTS, BRIDGE_REORDER_MAX_BYTES,
            bridge->upstream_checkpoint_recovery,
            !bridge->upstream_checkpoint_recovery, true, bridge_emit_reordered,
            bridge, &bridge->upstream_objects_lost))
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
  if (bridge->failed && !bridge->shutting_down)
    return bridge->failure_status;

  if (!bridge->shutting_down) {
    reconcile_subscriptions(bridge);
    (void)sync_reorder_baseline(bridge);
    if (!qlinq_reorder_advance_fixedrate(
            &bridge->reorder, bridge->upstream, active_upstream_conn(bridge),
            &bridge->upstream_track, transport_now_ms(bridge->upstream),
            false) &&
        !bridge->failed)
      fail_upstream_resource_limit(bridge, NULL);
    drain_forwarding_queue(bridge);
    maybe_complete_downstream(bridge);
    if (bridge->failed)
      return bridge->failure_status;
  }

  struct pollfd fds[2U * TRANSPORT_MAX_POLL_FDS];
  size_t up_count =
      transport_get_poll_fds(bridge->upstream, fds, TRANSPORT_MAX_POLL_FDS);
  size_t down_count = transport_get_poll_fds(bridge->downstream, fds + up_count,
                                             TRANSPORT_MAX_POLL_FDS);
  size_t total_fds = up_count + down_count;

  int wait_ms = timeout_ms;
  if (bridge->service_pending ||
      (!bridge->shutting_down && !bridge->downstream_blocked &&
       bridge->queued_records != 0 &&
       downstream_subscriber_count(bridge) != 0 &&
       transport_is_track_ready(bridge->downstream,
                                &bridge->downstream_track))) {
    wait_ms = 0;
  }

  int64_t now_up = transport_now_ms(bridge->upstream);
  int64_t dl_up = transport_get_first_timeout(bridge->upstream);
  if (!bridge->shutting_down) {
    int64_t dl_gap = qlinq_reorder_deadline_ms(
        &bridge->reorder, bridge->upstream, active_upstream_conn(bridge),
        &bridge->upstream_track);
    if (dl_gap < dl_up)
      dl_up = dl_gap;
  }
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

  if (!bridge->shutting_down) {
    (void)sync_reorder_baseline(bridge);
    if (!qlinq_reorder_advance_fixedrate(
            &bridge->reorder, bridge->upstream, active_upstream_conn(bridge),
            &bridge->upstream_track, transport_now_ms(bridge->upstream),
            false) &&
        !bridge->failed)
      fail_upstream_resource_limit(bridge, NULL);
    reconcile_subscriptions(bridge);
    drain_forwarding_queue(bridge);
    maybe_complete_downstream(bridge);
  }

  if (bridge->service_pending) {
    transport_tick(bridge->upstream);
    transport_tick(bridge->downstream);
    bridge->service_pending = false;
  }

  return (bridge->failed && !bridge->shutting_down) ? bridge->failure_status
                                                    : QLINQ_STATUS_OK;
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

  if (!transport_reload_credentials_pair(
          bridge->upstream, upstream_cert_file, upstream_key_file,
          bridge->downstream, downstream_cert_file, downstream_key_file))
    return QLINQ_STATUS_IO;
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_shutdown(qlinq_bridge_t *bridge,
                                     const char *reason) {
  if (!bridge_access(bridge) || !bridge->upstream || !bridge->downstream)
    return QLINQ_STATUS_STATE;
  bridge->shutting_down = true;
  transport_shutdown(bridge->upstream, reason);
  transport_shutdown(bridge->downstream, reason);
  transport_tick(bridge->upstream);
  transport_tick(bridge->downstream);
  bridge->service_pending = true;
  return QLINQ_STATUS_OK;
}

bool qlinq_bridge_is_drained(const qlinq_bridge_t *bridge) {
  if (!bridge_access(bridge) || !bridge->upstream || !bridge->downstream)
    return false;
  return transport_is_drained(bridge->upstream) &&
         transport_is_drained(bridge->downstream);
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
  stats->records_partial = bridge->records_partial;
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

  qlinq_map_endpoint_stats(&up_ts, bridge->records_received, &stats->upstream);
  qlinq_map_endpoint_stats(&down_ts, 0, &stats->downstream);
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
  qlinq_reorder_destroy(&bridge->reorder);
  portable_socket_cleanup();
  free(bridge);
}
