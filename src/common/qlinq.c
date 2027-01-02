#include "qlinq.h"
#include "moq_lite_wire.h"
#include "qlinq_internal.h"
#include "qlinq_reorder.h"

#include "portable_sockets.h"
#include "transport.h"
#include "transport_internal.h"
#include "transport_publish.h"
#include "transport_recovery.h"
#include "transport_tls.h"
#include "transport_scheduler.h"
#include "transport_tracks.h"
#include "transport_wire.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define QLINQ_DEFAULT_EVENT_COUNT 1024U
#define QLINQ_DEFAULT_EVENT_BYTES (64U * 1024U * 1024U)
typedef enum {
  QLINQ_STREAM_PUBLISH,
  QLINQ_STREAM_SUBSCRIBE
} qlinq_stream_direction_t;

typedef struct qlinq_event_node {
  struct qlinq_event_node *next;
  size_t allocation_size;
  qlinq_event_t event;
  uint8_t storage[];
} qlinq_event_node_t;

typedef struct qlinq_peer_state {
  struct qlinq_peer_state *next;
  transport_conn_t *connection;
  uint32_t id;
  bool ready;
} qlinq_peer_state_t;

typedef struct qlinq_stream_reorder {
  struct qlinq_stream_reorder *next;
  qlinq_stream_t *stream;
  transport_conn_t *conn;
  qlinq_reorder_t reorder;
} qlinq_stream_reorder_t;

struct qlinq_stream {
  struct qlinq_stream *next;
  qlinq_endpoint_t *endpoint;
  moq_track_id_t track;
  qlinq_repair_policy_t repair_policy;
  qlinq_group_policy_t group_policy;
  qlinq_route_policy_t route_policy;
  qlinq_stream_direction_t direction;
  qlinq_stream_state_t state;
  size_t queued_event_refs;
  uint64_t records_sent;
  uint64_t records_received;
  uint64_t objects_lost;
  uint64_t reorder_records_dropped;
  bool writable_announced;
  bool ordered;
  bool ordered_checkpoint_recovery;
  bool single_publisher;
  bool subscription_stopped;
  bool subscription_activation_pending;
  bool has_end_bound;
  uint64_t end_group_id;
  uint64_t end_object_id;
  transport_conn_t *active_sub_conn;
  transport_conn_t *rejected_sub_conns[TRANSPORT_HARD_MAX_CONNECTIONS];
  size_t rejected_sub_conn_count;
  qlinq_stream_reorder_t *reorders;
  qlinq_track_end_cb_t track_end_callback;
  qlinq_pre_disconnect_cb_t pre_disconnect_callback;
  void *bridge_hook_user_data;
};

struct qlinq_endpoint {
  struct qlinq_endpoint *next;
  qlinq_context_t *context;
  transport_t *transport;
  qlinq_stream_t *streams;
  qlinq_stream_t *closed_streams;
  qlinq_peer_state_t *peers;
  qlinq_secret_t secret;
  qlinq_admission_callback_t admission_callback;
  void *admission_user_data;
  qlinq_repair_policy_t repair_policy;
  qlinq_group_policy_t group_policy;
  qlinq_route_policy_t route_policy;
  uint64_t records_received;
  uint64_t record_events_queued;
  uint64_t record_payload_bytes_copied;
  uint64_t record_callbacks_accepted;
  uint64_t record_callbacks_rejected;
  qlinq_interface_callback_t interface_callback;
  void *interface_user_data;
  qlinq_socket_callback_t socket_callback;
  void *socket_user_data;
  qlinq_track_admission_callback_t track_admission_callback;
  void *track_admission_user_data;
  bool service_pending;
  bool listener;
  bool bridge_leg;
  qlinq_bridge_control_cb_t bridge_control_callback;
  void *bridge_control_user_data;
  bool active;
};

typedef struct {
  qlinq_endpoint_t *endpoint;
  size_t first, count;
  int64_t deadline;
} qlinq_endpoint_poll_t;

struct qlinq_context {
  pthread_t owner_thread;
  bool in_log;
  bool in_record_callback;
  bool in_event_callback;
  bool in_admission_callback;
  bool in_interface_callback;
  bool in_socket_callback;
  bool in_track_admission_callback;
  bool writable_pending;
  bool in_scheduler_callback;
  qlinq_endpoint_t *endpoints;
  qlinq_endpoint_t *closed_endpoints;
  qlinq_event_node_t *event_head;
  qlinq_event_node_t *event_tail;
  size_t queued_events;
  size_t queued_event_bytes;
  size_t max_queued_events;
  size_t max_queued_event_bytes;
  qlinq_log_callback_t log_callback;
  void *log_user_data;
  qlinq_record_callback_t record_callback;
  void *record_user_data;
  qlinq_event_callback_t event_callback;
  void *event_user_data;
  qlinq_status_t last_status;
  qlinq_status_t service_status;
  struct pollfd *poll_fds;
  qlinq_endpoint_poll_t *endpoint_polls;
  size_t poll_endpoint_capacity;
  size_t poll_fd_capacity;
};

_Static_assert(TRANSPORT_MAX_PATHS == QLINQ_MAX_PATHS,
               "public and transport local path limits must match");

static bool context_access(const qlinq_context_t *context) {
  return context && pthread_equal(context->owner_thread, pthread_self()) &&
         !context->in_log && !context->in_record_callback &&
         !context->in_event_callback && !context->in_admission_callback &&
         !context->in_interface_callback && !context->in_socket_callback &&
         !context->in_track_admission_callback &&
         !context->in_scheduler_callback;
}

static bool endpoint_access(const qlinq_endpoint_t *endpoint) {
  return endpoint && context_access(endpoint->context);
}

static bool stream_access(const qlinq_stream_t *stream) {
  return stream && endpoint_access(stream->endpoint);
}

static bool content_type_valid(qlinq_content_type_t type) {
  return (unsigned int)type <= UINT8_MAX &&
         transport_track_type_valid((uint8_t)type);
}

bool qlinq_delivery_valid(qlinq_delivery_t delivery) {
  return delivery == QLINQ_DELIVERY_DATAGRAM ||
         delivery == QLINQ_DELIVERY_RELIABLE ||
         delivery == QLINQ_DELIVERY_FIXEDRATE ||
         delivery == QLINQ_DELIVERY_RATELESS;
}

uint8_t qlinq_delivery_flags(qlinq_delivery_t delivery) {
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

static bool endpoint_is_moq_lite(const qlinq_endpoint_t *endpoint) {
  return endpoint && endpoint->transport && endpoint->transport->protocol_ops &&
         endpoint->transport->protocol_ops->protocol ==
             QLINQ_PROTOCOL_MOQ_LITE_07;
}

static bool stream_matches(const qlinq_stream_t *stream,
                           const moq_track_id_t *track) {
  if (!stream || !track)
    return false;
  if (!endpoint_is_moq_lite(stream->endpoint) &&
      stream->track.type != track->type)
    return false;
  return transport_track_delivery(stream->track.flags) ==
             transport_track_delivery(track->flags) &&
         strcmp(stream->track.name, track->name) == 0;
}

static qlinq_stream_t *find_stream(qlinq_endpoint_t *endpoint,
                                   const moq_track_id_t *track,
                                   qlinq_stream_direction_t direction) {
  for (qlinq_stream_t *stream = endpoint->streams; stream;
       stream = stream->next) {
    if (stream->state == QLINQ_STREAM_OPEN && stream->direction == direction &&
        stream_matches(stream, track))
      return stream;
  }
  return NULL;
}

static void set_status(qlinq_context_t *context, qlinq_status_t status) {
  if (context)
    context->last_status = status;
}

static void increment_counter(uint64_t *counter) {
  if (*counter != UINT64_MAX)
    (*counter)++;
}

static void add_counter(uint64_t *counter, size_t value) {
  if (value > UINT64_MAX - *counter)
    *counter = UINT64_MAX;
  else
    *counter += value;
}

void qlinq_dispatch_log(qlinq_log_callback_t callback, void *user_data,
                        bool *reentry_guard, const qlinq_log_event_t *event) {
  if (!callback || !event || (reentry_guard && *reentry_guard))
    return;
  if (reentry_guard)
    *reentry_guard = true;
  callback(user_data, event);
  if (reentry_guard)
    *reentry_guard = false;
}

bool qlinq_dispatch_interface(qlinq_interface_callback_t callback,
                              void *user_data, qlinq_endpoint_t *endpoint,
                              bool *reentry_guard,
                              const qlinq_interface_info_t *info,
                              bool default_allow) {
  if (!callback || !info || (reentry_guard && *reentry_guard))
    return default_allow;
  if (reentry_guard)
    *reentry_guard = true;
  bool allowed = callback(user_data, endpoint, info);
  if (reentry_guard)
    *reentry_guard = false;
  return allowed;
}

static void on_transport_log(void *user_data, const qlinq_log_event_t *source) {
  qlinq_endpoint_t *endpoint = user_data;
  if (!endpoint || !endpoint->context)
    return;
  qlinq_dispatch_log(endpoint->context->log_callback,
                     endpoint->context->log_user_data,
                     &endpoint->context->in_log, source);
}

static bool on_transport_interface(void *user_data,
                                   const qlinq_interface_info_t *source) {
  qlinq_endpoint_t *endpoint = user_data;
  if (!endpoint || !endpoint->context)
    return true;
  return qlinq_dispatch_interface(
      endpoint->interface_callback, endpoint->interface_user_data,
      endpoint->bridge_leg ? NULL : endpoint,
      &endpoint->context->in_interface_callback, source, !endpoint->bridge_leg);
}

static bool on_transport_socket(void *user_data,
                                const qlinq_socket_info_t *source,
                                bool *egress_confined_out) {
  qlinq_endpoint_t *endpoint = user_data;
  if (!endpoint || !endpoint->context || !endpoint->socket_callback || !source)
    return true;
  bool ignored_confined = false;
  bool *confined_out =
      egress_confined_out ? egress_confined_out : &ignored_confined;
  qlinq_context_t *context = endpoint->context;
  context->in_socket_callback = true;
  bool allowed = endpoint->socket_callback(
      endpoint->socket_user_data, endpoint->bridge_leg ? NULL : endpoint,
      source, confined_out);
  context->in_socket_callback = false;
  return allowed;
}

static uint32_t peer_id(qlinq_endpoint_t *endpoint,
                        transport_conn_t *connection);

static bool on_transport_track_admission(void *user_data,
                                         transport_conn_t *conn,
                                         const moq_track_id_t *track_id) {
  qlinq_endpoint_t *endpoint = user_data;
  if (!endpoint || !endpoint->context || !endpoint->track_admission_callback ||
      !conn || !track_id)
    return true;
  qlinq_track_admission_info_t info = {
      .peer_id = peer_id(endpoint, conn),
      .content_type = (qlinq_content_type_t)track_id->type,
      .delivery = transport_track_delivery(track_id->flags),
      .stream_name = track_id->name,
  };
  qlinq_context_t *context = endpoint->context;
  context->in_track_admission_callback = true;
  bool allowed = endpoint->track_admission_callback(
      endpoint->track_admission_user_data,
      endpoint->bridge_leg ? NULL : endpoint, &info);
  context->in_track_admission_callback = false;
  return allowed;
}

static bool queue_event(qlinq_context_t *context, const qlinq_event_t *source,
                        const void *payload, size_t payload_size,
                        const char *message) {
  if (!context || !source) {
    set_status(context, QLINQ_STATUS_INVALID);
    return false;
  }
  if (context->event_callback && source->type != QLINQ_EVENT_RECORD) {
    qlinq_event_t delivered = *source;
    delivered._private = NULL;
    delivered.record.data = NULL;
    delivered.message = message;
    if (delivered.type == QLINQ_EVENT_PEER_DISCONNECTED)
      delivered.disconnect.reason = message;
    bool prev = context->in_event_callback;
    context->in_event_callback = true;
    context->event_callback(context->event_user_data, &delivered);
    context->in_event_callback = prev;
    return true;
  }
  size_t message_size = 0;
  if (message) {
    size_t message_length = strlen(message);
    if (message_length == SIZE_MAX) {
      set_status(context, QLINQ_STATUS_INVALID);
      return false;
    }
    message_size = message_length + 1U;
  }
  size_t announce_path_size = 0;
  size_t announce_identity_size = 0;
  if (source->type == QLINQ_EVENT_ANNOUNCE) {
    if (source->announce.broadcast_path) {
      size_t len = source->announce.broadcast_path_len;
      if (len == SIZE_MAX) {
        set_status(context, QLINQ_STATUS_INVALID);
        return false;
      }
      announce_path_size = len + 1U;
    }
    if (source->announce.identity) {
      size_t len = source->announce.identity_len;
      if (len == SIZE_MAX) {
        set_status(context, QLINQ_STATUS_INVALID);
        return false;
      }
      announce_identity_size = len + 1U;
    }
  }
  if (!context || !source ||
      payload_size > SIZE_MAX - sizeof(qlinq_event_node_t) ||
      message_size > SIZE_MAX - sizeof(qlinq_event_node_t) - payload_size ||
      announce_path_size >
          SIZE_MAX - sizeof(qlinq_event_node_t) - payload_size - message_size ||
      announce_identity_size > SIZE_MAX - sizeof(qlinq_event_node_t) -
                                   payload_size - message_size -
                                   announce_path_size) {
    set_status(context, QLINQ_STATUS_INVALID);
    return false;
  }
  size_t allocation_size = sizeof(qlinq_event_node_t) + payload_size +
                           message_size + announce_path_size +
                           announce_identity_size;
  if (context->queued_events >= context->max_queued_events ||
      context->queued_event_bytes > context->max_queued_event_bytes ||
      allocation_size >
          context->max_queued_event_bytes - context->queued_event_bytes) {
    context->service_status = QLINQ_STATUS_RESOURCE_LIMIT;
    set_status(context, QLINQ_STATUS_RESOURCE_LIMIT);
    return false;
  }

  /* Payload and message storage are fully overwritten below. */
  qlinq_event_node_t *node = malloc(allocation_size);
  if (!node) {
    context->service_status = QLINQ_STATUS_NO_MEMORY;
    set_status(context, QLINQ_STATUS_NO_MEMORY);
    return false;
  }
  node->next = NULL;
  node->allocation_size = allocation_size;
  node->event = *source;
  node->event._private = node;
  node->event.record.data = NULL;
  node->event.message = NULL;
  node->event.disconnect.reason = NULL;
  node->event.announce.broadcast_path = NULL;
  node->event.announce.identity = NULL;
  uint8_t *cursor = node->storage;
  if (payload_size != 0) {
    memcpy(cursor, payload, payload_size);
    node->event.record.data = cursor;
    cursor += payload_size;
  }
  if (message_size != 0) {
    memcpy(cursor, message, message_size);
    node->event.message = (const char *)cursor;
    if (node->event.type == QLINQ_EVENT_PEER_DISCONNECTED)
      node->event.disconnect.reason = (const char *)cursor;
    cursor += message_size;
  }
  if (announce_path_size != 0) {
    if (source->announce.broadcast_path_len != 0)
      memcpy(cursor, source->announce.broadcast_path,
             source->announce.broadcast_path_len);
    cursor[source->announce.broadcast_path_len] = '\0';
    node->event.announce.broadcast_path = (const char *)cursor;
    cursor += announce_path_size;
  }
  if (announce_identity_size != 0) {
    if (source->announce.identity_len != 0)
      memcpy(cursor, source->announce.identity, source->announce.identity_len);
    cursor[source->announce.identity_len] = '\0';
    node->event.announce.identity = (const char *)cursor;
  }

  if (context->event_tail)
    context->event_tail->next = node;
  else
    context->event_head = node;
  context->event_tail = node;
  context->queued_events++;
  context->queued_event_bytes += allocation_size;
  if (node->event.stream)
    node->event.stream->queued_event_refs++;
  return true;
}

static void queue_error(qlinq_endpoint_t *endpoint, qlinq_status_t status,
                        const char *message) {
  if (!endpoint || !endpoint->context)
    return;
  set_status(endpoint->context, status);
  qlinq_event_t event = {
      .type = QLINQ_EVENT_ERROR, .endpoint = endpoint, .status = status};
  (void)queue_event(endpoint->context, &event, NULL, 0, message);
}

static qlinq_peer_state_t *find_peer(qlinq_endpoint_t *endpoint,
                                     transport_conn_t *connection) {
  for (qlinq_peer_state_t *peer = endpoint->peers; peer; peer = peer->next)
    if (peer->connection == connection)
      return peer;
  return NULL;
}

static qlinq_peer_state_t *add_peer(qlinq_endpoint_t *endpoint,
                                    transport_conn_t *connection) {
  qlinq_peer_state_t *peer = find_peer(endpoint, connection);
  if (peer)
    return peer;
  peer = calloc(1, sizeof(*peer));
  if (!peer) {
    queue_error(endpoint, QLINQ_STATUS_NO_MEMORY,
                "unable to retain connected peer state");
    return NULL;
  }
  peer->connection = connection;
  peer->id = transport_get_conn_id(endpoint->transport, connection);
  peer->next = endpoint->peers;
  endpoint->peers = peer;
  return peer;
}

static uint32_t peer_id(qlinq_endpoint_t *endpoint,
                        transport_conn_t *connection) {
  qlinq_peer_state_t *peer = find_peer(endpoint, connection);
  if (peer)
    return peer->id;
  return transport_get_conn_id(endpoint->transport, connection);
}

static void remove_peer(qlinq_endpoint_t *endpoint,
                        transport_conn_t *connection) {
  qlinq_peer_state_t **cursor = &endpoint->peers;
  while (*cursor) {
    qlinq_peer_state_t *peer = *cursor;
    if (peer->connection == connection) {
      *cursor = peer->next;
      free(peer);
      return;
    }
    cursor = &peer->next;
  }
}

bool qlinq_secret_copy(qlinq_secret_t *dst, const void *src, size_t size) {
  *dst = (qlinq_secret_t){0};
  if (size == 0)
    return true;
  dst->bytes = malloc(size);
  if (!dst->bytes)
    return false;
  memcpy(dst->bytes, src, size);
  dst->size = size;
  return true;
}

void qlinq_secret_clear(qlinq_secret_t *secret) {
  if (!secret || !secret->bytes)
    return;
  OPENSSL_cleanse(secret->bytes, secret->size);
  free(secret->bytes);
  *secret = (qlinq_secret_t){0};
}

bool qlinq_secret_equal(const qlinq_secret_t *secret, const uint8_t *token,
                        size_t len) {
  if (!secret || len != secret->size)
    return false;
  if (len == 0)
    return true;
  return token && CRYPTO_memcmp(secret->bytes, token, len) == 0;
}

bool qlinq_auth_respond(transport_t *transport, transport_conn_t *conn,
                        bool listener, const qlinq_secret_t *secret,
                        const uint8_t *token, size_t token_len,
                        bool *accepted_out) {
  bool accepted = listener && qlinq_secret_equal(secret, token, token_len);
  if (accepted_out)
    *accepted_out = accepted;
  return transport_respond_auth(transport, conn, accepted);
}

static void fill_event_stream(qlinq_event_t *event, const moq_track_id_t *track,
                              qlinq_stream_t *stream) {
  event->stream = stream;
  event->content_type = (qlinq_content_type_t)track->type;
  event->delivery = transport_track_delivery(track->flags);
  memcpy(event->stream_name, track->name, sizeof(event->stream_name));
  event->stream_name[sizeof(event->stream_name) - 1U] = '\0';
}

static bool stream_past_end_bound(const qlinq_stream_t *stream,
                                  uint64_t group_id, uint64_t object_id) {
  return stream && stream->has_end_bound &&
         (group_id > stream->end_group_id ||
          (group_id == stream->end_group_id &&
           object_id > stream->end_object_id));
}

static void queue_expired_record(qlinq_endpoint_t *endpoint,
                                 transport_conn_t *conn,
                                 const moq_track_id_t *track, uint64_t group_id,
                                 uint64_t object_id) {
  if (endpoint->bridge_leg)
    return;
  qlinq_stream_t *stream = find_stream(endpoint, track, QLINQ_STREAM_SUBSCRIBE);
  if (!stream)
    return;
  qlinq_event_t event = {
      .type = QLINQ_EVENT_RECORD_EXPIRED,
      .endpoint = endpoint,
      .peer_id = peer_id(endpoint, conn),
      .record = {.group_id = group_id, .sequence = object_id},
      .status = QLINQ_STATUS_OK};
  fill_event_stream(&event, track, stream);
  (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
}

static bool deliver_record(qlinq_endpoint_t *endpoint, transport_conn_t *conn,
                           const moq_track_id_t *track,
                           const moq_object_t *object, const uint8_t *data,
                           size_t size, bool has_playout_deadline,
                           uint64_t expires_ns) {
  qlinq_stream_t *stream = find_stream(endpoint, track, QLINQ_STREAM_SUBSCRIBE);
  if (!stream)
    return true;
  qlinq_event_t event = {
      .type = QLINQ_EVENT_RECORD,
      .endpoint = endpoint,
      .peer_id = peer_id(endpoint, conn),
      .record = {.group_id = object->group_id,
                 .sequence = object->object_id,
                 .moq_timestamp = object->moq_timestamp,
                 .moq_timescale = object->track_id.moq_timescale,
                 .data = data,
                 .size = size,
                 .keyframe = object->is_keyframe,
                 .priority = object->priority,
                 .has_playout_deadline = has_playout_deadline,
                 .playout_expires_ns = has_playout_deadline ? expires_ns : 0},
      .status = QLINQ_STATUS_OK};
  fill_event_stream(&event, track, stream);

  qlinq_context_t *context = endpoint->context;
  if (context->record_callback) {
    context->in_record_callback = true;
    bool accepted = context->record_callback(context->record_user_data, &event);
    context->in_record_callback = false;
    if (!accepted) {
      increment_counter(&endpoint->record_callbacks_rejected);
      return false;
    }
    increment_counter(&endpoint->record_callbacks_accepted);
  } else {
    if (!queue_event(context, &event, event.record.data, event.record.size,
                     NULL))
      return false;
    increment_counter(&endpoint->record_events_queued);
    add_counter(&endpoint->record_payload_bytes_copied, event.record.size);
  }
  increment_counter(&endpoint->records_received);
  increment_counter(&stream->records_received);
  return true;
}

static void reject_stream_record(qlinq_endpoint_t *endpoint,
                                 transport_conn_t *conn,
                                 const moq_track_id_t *track,
                                 qlinq_status_t status, const char *reason) {
  queue_error(endpoint, status, reason);
  /* error-event admission can fail under the same pressure; the receiver's
   * rejection remains observable through this service call either way */
  endpoint->context->service_status = status;
  set_status(endpoint->context, status);
  if ((track->flags & (MOQ_TRACK_FLAG_RELIABLE | MOQ_TRACK_FLAG_FEC_ENABLED |
                       MOQ_TRACK_FLAG_FEC_RATELESS)) != 0) {
    /* the transport callback is synchronous: closing here prevents queued
     * recovery receipts from reaching the publisher for an application record
     * we could not retain */
    transport_close_conn_with_error(endpoint->transport, conn,
                                    TRANSPORT_APP_ERROR_RESOURCE_LIMIT, reason);
  }
}

static void reject_received_record(qlinq_endpoint_t *endpoint,
                                   const transport_event_t *source,
                                   qlinq_status_t status, const char *reason) {
  reject_stream_record(endpoint, source->conn, &source->track_id, status,
                       reason);
}

static void drop_bridge_reorder_pending(qlinq_stream_t *stream,
                                        qlinq_reorder_t *reorder,
                                        uint64_t extra_records) {
  if (!stream || !stream->endpoint || !stream->endpoint->bridge_leg || !reorder)
    return;
  stream->reorder_records_dropped +=
      qlinq_reorder_pending_data_records(reorder) + extra_records;
  qlinq_reorder_reset(reorder);
}

static bool
deliver_grouped_payload(qlinq_endpoint_t *endpoint, transport_conn_t *conn,
                        const moq_track_id_t *track, const moq_object_t *object,
                        const uint8_t *data, size_t size,
                        const transport_event_t *source,
                        bool has_playout_deadline, uint64_t expires_ns) {
  if (size == 0) {
    queue_error(endpoint, QLINQ_STATUS_INVALID,
                "malformed grouped record length");
    return false;
  }
  if (!deliver_record(endpoint, conn, track, object, data, size,
                      has_playout_deadline, expires_ns)) {
    if (source)
      reject_received_record(endpoint, source, QLINQ_STATUS_RESOURCE_LIMIT,
                             endpoint->context->record_callback
                                 ? "record callback rejected recovered record"
                                 : "unable to queue recovered record");
    return false;
  }
  return true;
}

static bool on_stream_reordered(void *ctx, uint64_t group_id,
                                uint64_t object_id, const uint8_t *data,
                                size_t size, bool keyframe, uint8_t priority) {
  qlinq_stream_reorder_t *entry = ctx;
  qlinq_stream_t *stream = entry->stream;
  if (stream_past_end_bound(stream, group_id, object_id))
    return true;
  moq_object_t object = {.track_id = stream->track,
                         .group_id = group_id,
                         .object_id = object_id,
                         .data = data,
                         .size = size,
                         .is_keyframe = keyframe,
                         .priority = priority};
  return deliver_grouped_payload(stream->endpoint, entry->conn, &stream->track,
                                 &object, data, size, NULL,
                                 entry->reorder.emitting_has_playout_deadline,
                                 entry->reorder.emitting_expires_ns);
}

static void on_stream_expired(void *ctx, uint64_t group_id,
                              uint64_t object_id) {
  qlinq_stream_reorder_t *entry = ctx;
  if (stream_past_end_bound(entry->stream, group_id, object_id))
    return;
  queue_expired_record(entry->stream->endpoint, entry->conn,
                       &entry->stream->track, group_id, object_id);
}

static qlinq_stream_reorder_t *find_stream_reorder(qlinq_stream_t *stream,
                                                   transport_conn_t *conn) {
  for (qlinq_stream_reorder_t *entry = stream->reorders; entry;
       entry = entry->next) {
    if (entry->conn == conn)
      return entry;
  }
  return NULL;
}

static qlinq_stream_reorder_t *
get_or_create_stream_reorder(qlinq_stream_t *stream, transport_conn_t *conn) {
  qlinq_stream_reorder_t *entry = find_stream_reorder(stream, conn);
  if (entry)
    return entry;
  entry = calloc(1, sizeof(*entry));
  if (!entry)
    return NULL;
  entry->stream = stream;
  entry->conn = conn;
  if (!qlinq_reorder_init(&entry->reorder, 4096U, 64U * 1024U * 1024U,
                          stream->ordered_checkpoint_recovery,
                          !stream->ordered_checkpoint_recovery, true,
                          on_stream_reordered, entry, &stream->objects_lost)) {
    free(entry);
    return NULL;
  }
  entry->reorder.expired = on_stream_expired;
  if (stream->has_end_bound)
    qlinq_reorder_truncate_after(&entry->reorder, stream->end_group_id,
                                 stream->end_object_id);
  entry->next = stream->reorders;
  stream->reorders = entry;
  return entry;
}

static bool remove_stream_reorder(qlinq_stream_t *stream,
                                  transport_conn_t *conn, bool flush) {
  qlinq_stream_reorder_t *entry = find_stream_reorder(stream, conn);
  if (!entry)
    return true;
  /* keep entry linked while flushing so settlement checks see pending records
   */
  bool ok =
      !flush || qlinq_reorder_flush(&entry->reorder, conn, &stream->track);
  if (!ok)
    drop_bridge_reorder_pending(stream, &entry->reorder, 0);
  qlinq_stream_reorder_t **cursor = &stream->reorders;
  while (*cursor) {
    if (*cursor == entry) {
      *cursor = entry->next;
      break;
    }
    cursor = &(*cursor)->next;
  }
  qlinq_reorder_destroy(&entry->reorder);
  free(entry);
  return ok;
}

static void destroy_stream_reorders(qlinq_stream_t *stream) {
  while (stream->reorders) {
    qlinq_stream_reorder_t *entry = stream->reorders;
    stream->reorders = entry->next;
    qlinq_reorder_destroy(&entry->reorder);
    free(entry);
  }
}

static void queue_received_object(qlinq_endpoint_t *endpoint,
                                  const transport_event_t *source) {
  qlinq_stream_t *stream =
      find_stream(endpoint, &source->track_id, QLINQ_STREAM_SUBSCRIBE);
  if (stream_past_end_bound(stream, source->object.group_id,
                            source->object.object_id))
    return;
  bool grouped_data = transport_get_receive_track_profile(endpoint->transport,
                                                          &source->track_id)
                          .grouped_records;
  bool expired = source->type == TRANSPORT_EVENT_OBJECT_EXPIRED;
  bool has_playout_deadline = source->has_playout_deadline;
  uint64_t expires_ns = has_playout_deadline ? source->playout_expires_ns : 0;
  if (!grouped_data) {
    if (expired) {
      queue_expired_record(endpoint, source->conn, &source->track_id,
                           source->object.group_id, source->object.object_id);
      return;
    }
    if (!deliver_record(endpoint, source->conn, &source->track_id,
                        &source->object, source->object.data,
                        source->object.size, has_playout_deadline, expires_ns))
      reject_received_record(endpoint, source, QLINQ_STATUS_RESOURCE_LIMIT,
                             endpoint->context->record_callback
                                 ? "record callback rejected received record"
                                 : "unable to queue received record");
    return;
  }

  if (stream && stream->ordered) {
    qlinq_stream_reorder_t *entry =
        get_or_create_stream_reorder(stream, source->conn);
    if (!entry) {
      reject_received_record(endpoint, source, QLINQ_STATUS_NO_MEMORY,
                             "unable to allocate ordered receive buffer");
      return;
    }
    qlinq_reorder_result_t rc =
        qlinq_reorder_receive(&entry->reorder, endpoint->transport, entry->conn,
                              &stream->track, source);
    if (rc != QLINQ_REORDER_OK) {
      if (rc == QLINQ_REORDER_LIMIT ||
          rc == QLINQ_REORDER_PRE_ADMIT_EMIT_FAILED) {
        drop_bridge_reorder_pending(stream, &entry->reorder, expired ? 0U : 1U);
      } else if (rc == QLINQ_REORDER_EMIT_FAILED) {
        drop_bridge_reorder_pending(stream, &entry->reorder, 0);
      }
      qlinq_status_t err_status = rc == QLINQ_REORDER_NO_MEMORY
                                      ? QLINQ_STATUS_NO_MEMORY
                                      : QLINQ_STATUS_RESOURCE_LIMIT;
      const char *err_reason =
          rc == QLINQ_REORDER_LIMIT
              ? "ordered receive buffer limit exceeded"
              : (rc == QLINQ_REORDER_NO_MEMORY
                     ? "unable to allocate ordered receive buffer"
                     : "unable to deliver reordered record");
      reject_received_record(endpoint, source, err_status, err_reason);
    }
    return;
  }

  if (expired) {
    queue_expired_record(endpoint, source->conn, &source->track_id,
                         source->object.group_id, source->object.object_id);
    return;
  }
  (void)deliver_grouped_payload(endpoint, source->conn, &source->track_id,
                                &source->object, source->object.data,
                                source->object.size, source,
                                has_playout_deadline, expires_ns);
}

static bool conn_is_open(const transport_conn_t *conn) {
  return conn && conn->quic &&
         quicly_get_state(conn->quic) < QUICLY_STATE_CLOSING;
}

static bool activate_stream_for_peer(qlinq_endpoint_t *endpoint,
                                     qlinq_stream_t *stream,
                                     transport_conn_t *connection,
                                     bool report_error) {
  if (stream->single_publisher) {
    if (conn_is_open(stream->active_sub_conn))
      return true;
    stream->active_sub_conn = connection;
  }
  if (!transport_subscribe_conn(endpoint->transport, connection,
                                stream->track)) {
    stream->subscription_activation_pending = true;
    if (stream->single_publisher && stream->active_sub_conn == connection)
      stream->active_sub_conn = NULL;
    if (report_error)
      queue_error(endpoint, QLINQ_STATUS_STATE,
                  "unable to activate stream subscription");
    return false;
  }
  return true;
}

static bool stream_end_bound_can_settle_on_disconnect(qlinq_stream_t *stream,
                                                      transport_conn_t *conn) {
  if (!stream || !stream->has_end_bound || !stream->endpoint ||
      !stream->endpoint->transport || !conn)
    return true;
  if (!transport_rx_history_settled_through(
          stream->endpoint->transport, conn, &stream->track,
          stream->end_group_id, stream->end_object_id))
    return false;
  if (!stream->ordered)
    return true;
  const qlinq_stream_reorder_t *entry = find_stream_reorder(stream, conn);
  return !entry || qlinq_reorder_can_settle_flush(
                       &entry->reorder, conn, &stream->track,
                       stream->end_group_id, stream->end_object_id);
}

static bool stream_conn_rejected(const qlinq_stream_t *stream,
                                 const transport_conn_t *conn) {
  if (!stream || !conn)
    return false;
  for (size_t i = 0; i < stream->rejected_sub_conn_count; i++) {
    if (stream->rejected_sub_conns[i] == conn)
      return true;
  }
  return false;
}

static void stream_mark_conn_rejected(qlinq_stream_t *stream,
                                      transport_conn_t *conn) {
  if (!stream || !conn || stream_conn_rejected(stream, conn))
    return;
  if (stream->rejected_sub_conn_count < TRANSPORT_HARD_MAX_CONNECTIONS)
    stream->rejected_sub_conns[stream->rejected_sub_conn_count++] = conn;
}

static void stream_clear_conn_rejected(qlinq_stream_t *stream,
                                       const transport_conn_t *conn) {
  if (!stream || !conn)
    return;
  for (size_t i = 0; i < stream->rejected_sub_conn_count; i++) {
    if (stream->rejected_sub_conns[i] == conn) {
      stream->rejected_sub_conns[i] =
          stream->rejected_sub_conns[--stream->rejected_sub_conn_count];
      return;
    }
  }
}

static void failover_single_publisher(qlinq_endpoint_t *endpoint,
                                      qlinq_stream_t *stream,
                                      bool report_error) {
  if (stream->subscription_stopped || !stream->single_publisher ||
      stream->state != QLINQ_STREAM_OPEN ||
      stream->direction != QLINQ_STREAM_SUBSCRIBE ||
      conn_is_open(stream->active_sub_conn))
    return;
  transport_conn_t *old_conn = stream->active_sub_conn;
  stream->active_sub_conn = NULL;
  uint32_t old_peer_id = old_conn ? peer_id(endpoint, old_conn) : 0;
  /* defer unsettled end-bound reorder teardown until disconnect finishes */
  bool defer_unsettled_end =
      old_conn && old_peer_id != 0 && stream->has_end_bound &&
      !stream_end_bound_can_settle_on_disconnect(stream, old_conn);
  if (old_conn && stream->ordered && !defer_unsettled_end &&
      !remove_stream_reorder(stream, old_conn, true)) {
    reject_stream_record(endpoint, old_conn, &stream->track,
                         QLINQ_STATUS_RESOURCE_LIMIT,
                         endpoint->context->record_callback
                             ? "record callback rejected final record"
                             : "unable to queue final record");
  }
  if (old_conn && stream->pre_disconnect_callback && old_peer_id != 0 &&
      !defer_unsettled_end)
    stream->pre_disconnect_callback(stream->bridge_hook_user_data, old_peer_id);
  bool tried = false;
  for (qlinq_peer_state_t *peer = endpoint->peers; peer; peer = peer->next) {
    if (peer->ready && conn_is_open(peer->connection) &&
        !stream_conn_rejected(stream, peer->connection)) {
      tried = true;
      if (activate_stream_for_peer(endpoint, stream, peer->connection, false))
        return;
    }
  }
  /* Bridge subscriptions stay pending until a service tick admits SUBSCRIBE. */
  if (tried && report_error && !endpoint->bridge_leg)
    queue_error(endpoint, QLINQ_STATUS_STATE,
                "unable to activate stream subscription");
}

static void activate_subscriptions(qlinq_endpoint_t *endpoint,
                                   transport_conn_t *connection) {
  for (qlinq_stream_t *stream = endpoint->streams; stream;
       stream = stream->next) {
    if (stream->state != QLINQ_STREAM_OPEN ||
        stream->direction != QLINQ_STREAM_SUBSCRIBE)
      continue;
    if (stream->single_publisher)
      failover_single_publisher(endpoint, stream, true);
    else
      (void)activate_stream_for_peer(endpoint, stream, connection, true);
  }
}

static void mark_peer_ready(qlinq_endpoint_t *endpoint,
                            transport_conn_t *connection) {
  qlinq_peer_state_t *peer = add_peer(endpoint, connection);
  if (!peer || peer->ready)
    return;
  peer->ready = true;
  activate_subscriptions(endpoint, connection);
  qlinq_event_t event = {.type = QLINQ_EVENT_PEER_READY,
                         .endpoint = endpoint,
                         .peer_id = peer->id,
                         .status = QLINQ_STATUS_OK};
  (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
}

static void on_transport_event(void *user_data,
                               const transport_event_t *source) {
  qlinq_endpoint_t *endpoint = user_data;
  if (!endpoint || !endpoint->active)
    return;

  switch (source->type) {
  case TRANSPORT_EVENT_CONNECTED:
    (void)add_peer(endpoint, source->conn);
    if (!endpoint->listener &&
        !transport_send_auth(endpoint->transport, source->conn,
                             endpoint->secret.bytes, endpoint->secret.size))
      queue_error(endpoint, QLINQ_STATUS_STATE,
                  "unable to authenticate connected peer");
    break;
  case TRANSPORT_EVENT_AUTH: {
    bool accepted = false;
    bool responded;
    if (endpoint->admission_callback) {
      qlinq_peer_state_t *peer = find_peer(endpoint, source->conn);
      if (peer && peer->ready)
        break;
      if (peer) {
        endpoint->context->in_admission_callback = true;
        accepted = endpoint->admission_callback(
            endpoint->admission_user_data, peer->id,
            (qlinq_bytes_t){source->auth.token, source->auth.token_len});
        endpoint->context->in_admission_callback = false;
      }
      responded =
          transport_respond_auth(endpoint->transport, source->conn, accepted);
    } else {
      responded = qlinq_auth_respond(endpoint->transport, source->conn,
                                     endpoint->listener, &endpoint->secret,
                                     source->auth.token, source->auth.token_len,
                                     &accepted);
    }
    if (!responded) {
      queue_error(endpoint, QLINQ_STATUS_STATE,
                  "unable to send authentication response");
      break;
    }
    if (accepted) {
      mark_peer_ready(endpoint, source->conn);
    } else {
      qlinq_event_t event = {.type = QLINQ_EVENT_PEER_REJECTED,
                             .endpoint = endpoint,
                             .peer_id = peer_id(endpoint, source->conn),
                             .status = QLINQ_STATUS_STATE};
      (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
    }
    break;
  }
  case TRANSPORT_EVENT_AUTH_COMPLETE:
    if (source->auth.success) {
      mark_peer_ready(endpoint, source->conn);
    } else {
      qlinq_event_t event = {.type = QLINQ_EVENT_PEER_REJECTED,
                             .endpoint = endpoint,
                             .peer_id = peer_id(endpoint, source->conn),
                             .status = QLINQ_STATUS_STATE};
      (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
    }
    break;
  case TRANSPORT_EVENT_DISCONNECTED: {
    const qlinq_peer_state_t *peer = find_peer(endpoint, source->conn);
    qlinq_event_t event = {.type = QLINQ_EVENT_PEER_DISCONNECTED,
                           .endpoint = endpoint,
                           .peer_id = peer_id(endpoint, source->conn),
                           .disconnect = source->disconnect.info,
                           .status = QLINQ_STATUS_OK};
    event.disconnect.was_ready = peer && peer->ready;
    event.disconnect.outgoing = !endpoint->listener;
    const char *reason = source->disconnect.info.reason &&
                                 source->disconnect.info.reason[0] != '\0'
                             ? source->disconnect.info.reason
                             : "unspecified";
    for (qlinq_stream_t *stream = endpoint->streams; stream;
         stream = stream->next) {
      bool can_settle =
          stream_end_bound_can_settle_on_disconnect(stream, source->conn);
      if (can_settle) {
        if (stream->ordered &&
            !remove_stream_reorder(stream, source->conn, true))
          reject_stream_record(endpoint, source->conn, &stream->track,
                               QLINQ_STATUS_RESOURCE_LIMIT,
                               endpoint->context->record_callback
                                   ? "record callback rejected final record"
                                   : "unable to queue final record");
        if (stream->pre_disconnect_callback)
          stream->pre_disconnect_callback(stream->bridge_hook_user_data,
                                          event.peer_id);
      } else {
        if (stream->pre_disconnect_callback)
          stream->pre_disconnect_callback(stream->bridge_hook_user_data,
                                          event.peer_id);
        if (stream->ordered)
          (void)remove_stream_reorder(stream, source->conn, false);
      }
    }
    (void)queue_event(endpoint->context, &event, NULL, 0, reason);
    remove_peer(endpoint, source->conn);
    for (qlinq_stream_t *stream = endpoint->streams; stream;
         stream = stream->next) {
      stream_clear_conn_rejected(stream, source->conn);
      if (stream->active_sub_conn == source->conn) {
        stream->active_sub_conn = NULL;
        failover_single_publisher(endpoint, stream, true);
      }
    }
    break;
  }
  case TRANSPORT_EVENT_SUBSCRIBE:
  case TRANSPORT_EVENT_UNSUBSCRIBE:
  case TRANSPORT_EVENT_KEYFRAME_REQUEST: {
    const moq_track_id_t *published_track = &source->track_id;
    if (source->type == TRANSPORT_EVENT_KEYFRAME_REQUEST &&
        endpoint->bridge_control_callback) {
      const track_subscription_t *sub = transport_subscriptions_find_const(
          &source->conn->send_subscriptions, published_track);
      if (!sub || (published_track->flags != 0 &&
                   published_track->flags != sub->track_id.flags))
        break;
      /* A request may omit its delivery flags. Resolve the peer's current
       * subscription before later commands in the same tick can change it. */
      published_track = &sub->track_id;
    }
    qlinq_stream_t *stream =
        find_stream(endpoint, published_track, QLINQ_STREAM_PUBLISH);
    qlinq_event_t event = {.type = source->type == TRANSPORT_EVENT_SUBSCRIBE
                                       ? QLINQ_EVENT_SUBSCRIBER_JOINED
                                   : source->type == TRANSPORT_EVENT_UNSUBSCRIBE
                                       ? QLINQ_EVENT_SUBSCRIBER_LEFT
                                       : QLINQ_EVENT_KEYFRAME_REQUESTED,
                           .endpoint = endpoint,
                           .peer_id = peer_id(endpoint, source->conn),
                           .status = QLINQ_STATUS_OK};
    fill_event_stream(&event, &source->track_id, stream);
    if (endpoint->bridge_control_callback)
      endpoint->bridge_control_callback(endpoint->bridge_control_user_data,
                                        &event);
    else if (!endpoint->bridge_leg)
      (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
    break;
  }
  case TRANSPORT_EVENT_SUBSCRIBE_FAILED: {
    qlinq_stream_t *stream =
        find_stream(endpoint, &source->track_id, QLINQ_STREAM_SUBSCRIBE);
    if (!stream)
      break;
    /* suppress retries only on the rejecting peer so failover still works */
    stream_mark_conn_rejected(stream, source->conn);
    if (stream->single_publisher && stream->active_sub_conn == source->conn) {
      stream->active_sub_conn = NULL;
      failover_single_publisher(endpoint, stream, false);
    }
    qlinq_event_t event = {.type = QLINQ_EVENT_ERROR,
                           .endpoint = endpoint,
                           .peer_id = peer_id(endpoint, source->conn),
                           .status = QLINQ_STATUS_STATE};
    fill_event_stream(&event, &source->track_id, stream);
    set_status(endpoint->context, event.status);
    (void)queue_event(endpoint->context, &event, NULL, 0,
                      "subscription rejected by peer");
    break;
  }
  case TRANSPORT_EVENT_OBJECT:
  case TRANSPORT_EVENT_OBJECT_EXPIRED:
    queue_received_object(endpoint, source);
    break;
  case TRANSPORT_EVENT_OBJECT_LOST: {
    qlinq_stream_t *stream =
        find_stream(endpoint, &source->track_id, QLINQ_STREAM_SUBSCRIBE);
    if (stream_past_end_bound(stream, source->object.group_id,
                              source->object.object_id))
      break;
    if (stream && source->loss_terminal) {
      if (stream->ordered) {
        qlinq_stream_reorder_t *entry =
            get_or_create_stream_reorder(stream, source->conn);
        if (!entry) {
          qlinq_reorder_count_loss(&stream->objects_lost, 1);
          reject_stream_record(endpoint, source->conn, &stream->track,
                               QLINQ_STATUS_NO_MEMORY,
                               "unable to allocate ordered receive buffer");
        } else {
          qlinq_reorder_result_t rc =
              qlinq_reorder_object_lost(&entry->reorder, endpoint->transport,
                                        entry->conn, &stream->track, source);
          if (rc != QLINQ_REORDER_OK) {
            if (rc == QLINQ_REORDER_NO_MEMORY) {
              reject_stream_record(endpoint, source->conn, &stream->track,
                                   QLINQ_STATUS_NO_MEMORY,
                                   "unable to allocate ordered receive buffer");
            } else {
              drop_bridge_reorder_pending(stream, &entry->reorder, 0);
              reject_stream_record(endpoint, source->conn, &stream->track,
                                   QLINQ_STATUS_RESOURCE_LIMIT,
                                   "unable to deliver reordered record");
            }
          }
        }
      } else {
        qlinq_reorder_count_loss(&stream->objects_lost, 1);
      }
    }
    /* Bridges read loss counters and end settlement directly. Enqueuing
     * every loss could exhaust their private queue in a single turn. */
    if (endpoint->bridge_leg)
      break;
    qlinq_event_t event = {.type = QLINQ_EVENT_RECORD_LOST,
                           .endpoint = endpoint,
                           .peer_id = peer_id(endpoint, source->conn),
                           .record = {.group_id = source->object.group_id,
                                      .sequence = source->object.object_id},
                           .status = QLINQ_STATUS_OK};
    fill_event_stream(&event, &source->track_id, stream);
    (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
    break;
  }
  case TRANSPORT_EVENT_TRACK_END: {
    qlinq_stream_t *stream =
        find_stream(endpoint, &source->track_id, QLINQ_STREAM_SUBSCRIBE);
    uint32_t pid = peer_id(endpoint, source->conn);
    /* apply end boundary before syncing baseline so post-end records never
     * drain */
    if (stream && stream->track_end_callback)
      stream->track_end_callback(stream->bridge_hook_user_data,
                                 source->object.group_id,
                                 source->object.object_id, pid);
    if (stream && stream->ordered) {
      qlinq_stream_reorder_t *entry = find_stream_reorder(stream, source->conn);
      if (entry && !qlinq_reorder_sync_baseline(&entry->reorder, entry->conn,
                                                &stream->track)) {
        drop_bridge_reorder_pending(stream, &entry->reorder, 0);
        reject_stream_record(endpoint, source->conn, &stream->track,
                             QLINQ_STATUS_RESOURCE_LIMIT,
                             "unable to deliver reordered record");
      }
    }
    if (stream && stream->pre_disconnect_callback)
      stream->pre_disconnect_callback(stream->bridge_hook_user_data, pid);
    break;
  }
  case TRANSPORT_EVENT_ANNOUNCE: {
    if (endpoint->bridge_leg)
      break;
    qlinq_event_t event = {
        .type = QLINQ_EVENT_ANNOUNCE,
        .endpoint = endpoint,
        .peer_id = peer_id(endpoint, source->conn),
        .announce = {.active = source->announce.active,
                     .updated = source->announce.updated,
                     .lost = source->announce.lost,
                     .minted = source->announce.minted,
                     .announce_id = source->announce.announce_id,
                     .epoch = source->announce.epoch,
                     .cost = source->announce.cost,
                     .priority = source->announce.priority,
                     .broadcast_path = source->announce.broadcast_path,
                     .broadcast_path_len = source->announce.broadcast_path_len,
                     .identity = source->announce.identity,
                     .identity_len = source->announce.identity_len},
        .status = QLINQ_STATUS_OK,
    };
    (void)queue_event(endpoint->context, &event, NULL, 0, NULL);
    break;
  }
  }
}

bool qlinq_validate_endpoint_config(const qlinq_endpoint_config_t *config,
                                    bool listener) {
  if (!transport_endpoint_config_valid(config, false) ||
      (listener && config->remote_address_count != 0) ||
      (!listener && config->remote_address_count == 0) ||
      (config->security.shared_secret_size != 0 &&
       !config->security.shared_secret) ||
      config->security.shared_secret_size > UINT16_MAX)
    return false;
  return true;
}

void qlinq_populate_transport_config(const qlinq_endpoint_config_t *config,
                                     transport_config_t *out) {
  *out = (transport_config_t){.ep = *config};
  out->ep.security.verify_peer =
      config->security.verify_peer || !config->security.allow_insecure_peer;
}

static qlinq_endpoint_t *
open_endpoint_internal(qlinq_context_t *context,
                       const qlinq_endpoint_config_t *config, bool listener,
                       bool bridge_leg,
                       qlinq_bridge_control_cb_t bridge_control_callback,
                       void *bridge_control_user_data) {
  if (!context_access(context))
    return NULL;

  qlinq_effective_repair_policy_t effective_policy;
  if (!qlinq_validate_endpoint_config(config, listener) ||
      !qlinq_repair_policy_resolve(&config->repair_policy, NULL,
                                   &effective_policy, NULL, 0)) {
    set_status(context, QLINQ_STATUS_INVALID);
    return NULL;
  }

  transport_config_t transport_config;
  qlinq_populate_transport_config(config, &transport_config);
  if (!transport_tls_credentials_valid(&transport_config.ep)) {
    set_status(context, QLINQ_STATUS_INVALID);
    return NULL;
  }

  qlinq_endpoint_t *endpoint = calloc(1, sizeof(*endpoint));
  if (!endpoint) {
    set_status(context, QLINQ_STATUS_NO_MEMORY);
    return NULL;
  }
  endpoint->context = context;
  endpoint->listener = listener;
  endpoint->bridge_leg = bridge_leg;
  endpoint->bridge_control_callback = bridge_control_callback;
  endpoint->bridge_control_user_data = bridge_control_user_data;
  endpoint->active = true;
  endpoint->repair_policy = config->repair_policy;
  endpoint->group_policy = config->group_policy;
  endpoint->route_policy = config->route_policy;
  endpoint->interface_callback = config->interface_callback;
  endpoint->interface_user_data = config->interface_user_data;
  endpoint->socket_callback = config->socket_callback;
  endpoint->socket_user_data = config->socket_user_data;
  endpoint->track_admission_callback = config->track_admission_callback;
  endpoint->track_admission_user_data = config->track_admission_user_data;
  if (!qlinq_secret_copy(&endpoint->secret, config->security.shared_secret,
                         config->security.shared_secret_size)) {
    free(endpoint);
    set_status(context, QLINQ_STATUS_NO_MEMORY);
    return NULL;
  }

  transport_config.callback = on_transport_event;
  transport_config.user_data = endpoint;
  /* leave logging disabled at the transport too: otherwise hot paths format
   * per-object diagnostics only for the bridge to discard them */
  transport_config.log_callback =
      endpoint->context->log_callback ? on_transport_log : NULL;
  transport_config.log_user_data = endpoint;
  transport_config.interface_callback =
      config->interface_callback ? on_transport_interface : NULL;
  transport_config.interface_user_data = endpoint;
  transport_config.socket_callback =
      config->socket_callback ? on_transport_socket : NULL;
  transport_config.socket_user_data = endpoint;
  transport_config.track_admission_callback =
      config->track_admission_callback ? on_transport_track_admission : NULL;
  transport_config.track_admission_user_data = endpoint;
  transport_config.scheduler_endpoint = bridge_leg ? NULL : endpoint;
  transport_config.scheduler_external_active = &context->in_scheduler_callback;

  endpoint->transport = transport_create(&transport_config);
  if (!endpoint->transport) {
    qlinq_secret_clear(&endpoint->secret);
    free(endpoint);
    set_status(context, QLINQ_STATUS_IO);
    return NULL;
  }
  endpoint->next = context->endpoints;
  context->endpoints = endpoint;
  endpoint->service_pending = true;
  set_status(context, QLINQ_STATUS_OK);
  return endpoint;
}

static qlinq_endpoint_t *open_endpoint(qlinq_context_t *context,
                                       const qlinq_endpoint_config_t *config,
                                       bool listener) {
  return open_endpoint_internal(context, config, listener, false, NULL, NULL);
}

qlinq_context_t *qlinq_context_create(const qlinq_context_config_t *config) {
  qlinq_context_t *context = calloc(1, sizeof(*context));
  if (!context)
    return NULL;
  context->max_queued_events = config && config->max_queued_events != 0
                                   ? config->max_queued_events
                                   : QLINQ_DEFAULT_EVENT_COUNT;
  context->max_queued_event_bytes =
      config && config->max_queued_event_bytes != 0
          ? config->max_queued_event_bytes
          : QLINQ_DEFAULT_EVENT_BYTES;
  context->log_callback = config ? config->log_callback : NULL;
  context->log_user_data = config ? config->log_user_data : NULL;
  context->record_callback = config ? config->record_callback : NULL;
  context->record_user_data = config ? config->record_user_data : NULL;
  context->event_callback = config ? config->event_callback : NULL;
  context->event_user_data = config ? config->event_user_data : NULL;
  if (context->max_queued_events == 0 ||
      context->max_queued_event_bytes < sizeof(qlinq_event_node_t) ||
      portable_socket_init() != 0) {
    free(context);
    return NULL;
  }
  context->owner_thread = pthread_self();
  context->last_status = QLINQ_STATUS_OK;
  return context;
}

static void free_endpoint(qlinq_endpoint_t *endpoint) {
  if (endpoint->transport)
    transport_destroy(endpoint->transport);
  while (endpoint->streams) {
    qlinq_stream_t *stream = endpoint->streams;
    endpoint->streams = stream->next;
    destroy_stream_reorders(stream);
    free(stream);
  }
  while (endpoint->closed_streams) {
    qlinq_stream_t *stream = endpoint->closed_streams;
    endpoint->closed_streams = stream->next;
    destroy_stream_reorders(stream);
    free(stream);
  }
  while (endpoint->peers) {
    qlinq_peer_state_t *peer = endpoint->peers;
    endpoint->peers = peer->next;
    free(peer);
  }
  qlinq_secret_clear(&endpoint->secret);
  free(endpoint);
}

void qlinq_context_destroy(qlinq_context_t *context) {
  if (!context_access(context))
    return;

  while (context->endpoints) {
    qlinq_endpoint_t *endpoint = context->endpoints;
    context->endpoints = endpoint->next;
    free_endpoint(endpoint);
  }
  while (context->closed_endpoints) {
    qlinq_endpoint_t *endpoint = context->closed_endpoints;
    context->closed_endpoints = endpoint->next;
    free_endpoint(endpoint);
  }
  while (context->event_head) {
    qlinq_event_node_t *event = context->event_head;
    context->event_head = event->next;
    free(event);
  }
  portable_socket_cleanup();
  free(context->poll_fds);
  free(context->endpoint_polls);
  free(context);
}

qlinq_endpoint_t *qlinq_listen(qlinq_context_t *context,
                               const qlinq_endpoint_config_t *config) {
  return open_endpoint(context, config, true);
}

qlinq_endpoint_t *qlinq_listen_with_admission(
    qlinq_context_t *context, const qlinq_endpoint_config_t *config,
    qlinq_admission_callback_t callback, void *user_data) {
  if (!context_access(context))
    return NULL;
  if (!callback) {
    set_status(context, QLINQ_STATUS_INVALID);
    return NULL;
  }
  qlinq_endpoint_t *endpoint = qlinq_listen(context, config);
  if (endpoint) {
    qlinq_secret_clear(&endpoint->secret);
    endpoint->admission_callback = callback;
    endpoint->admission_user_data = user_data;
  }
  return endpoint;
}

qlinq_endpoint_t *qlinq_connect(qlinq_context_t *context,
                                const qlinq_endpoint_config_t *config) {
  return open_endpoint(context, config, false);
}

bool qlinq_endpoint_get_peer(qlinq_endpoint_t *endpoint, uint32_t id,
                             qlinq_peer_info_t *info) {
  if (!endpoint_access(endpoint))
    return false;

  if (!endpoint->active || !endpoint->transport || !info || id == 0)
    return false;
  for (qlinq_peer_state_t *peer = endpoint->peers; peer; peer = peer->next) {
    if (peer->id != id)
      continue;
    transport_conn_stats_t stats;
    if (!transport_get_conn_stats(endpoint->transport, peer->connection,
                                  &stats))
      return false;
    *info = stats.peer;
    info->ready = peer->ready;
    return true;
  }
  return false;
}

bool qlinq_endpoint_get_path(qlinq_endpoint_t *endpoint, size_t path_index,
                             qlinq_path_info_t *info) {
  return endpoint_access(endpoint) && endpoint->active && endpoint->transport &&
         info &&
         transport_get_path_stats(endpoint->transport, path_index, info);
}

bool qlinq_endpoint_get_peer_path(qlinq_endpoint_t *endpoint, uint32_t id,
                                  size_t path_index, qlinq_path_info_t *info) {
  if (!endpoint_access(endpoint) || !endpoint->active || !endpoint->transport ||
      !info || id == 0)
    return false;
  for (qlinq_peer_state_t *peer = endpoint->peers; peer; peer = peer->next) {
    if (peer->id != id)
      continue;
    return transport_get_conn_path_stats(endpoint->transport, peer->connection,
                                         path_index, info);
  }
  return false;
}

qlinq_status_t qlinq_endpoint_watch_announces(qlinq_endpoint_t *endpoint,
                                              const char *prefix) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport || !prefix ||
      !endpoint_is_moq_lite(endpoint)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  if (!transport_watch_announces(endpoint->transport, prefix, true)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  endpoint->service_pending = true;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_endpoint_unwatch_announces(qlinq_endpoint_t *endpoint,
                                                const char *prefix) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport || !prefix ||
      !endpoint_is_moq_lite(endpoint)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  if (!transport_watch_announces(endpoint->transport, prefix, false)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  endpoint->service_pending = true;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

size_t qlinq_endpoint_get_datagram_symbol_size(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint) || !endpoint->active || !endpoint->transport)
    return 0;
  return transport_get_datagram_symbol_size(endpoint->transport);
}

qlinq_status_t qlinq_endpoint_flush(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;

  if (!endpoint->active || !endpoint->transport) {
    set_status(endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  endpoint->service_pending = true;
  if (!transport_publish_flush(endpoint->transport)) {
    set_status(endpoint->context, QLINQ_STATUS_AGAIN);
    return QLINQ_STATUS_AGAIN;
  }
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_endpoint_pump_tx(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;

  if (!endpoint->active || !endpoint->transport) {
    set_status(endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  transport_t *t = endpoint->transport;
  bool needs_reconnect_turn = !t->is_server && !t->client_conn &&
                              t->reconnect_enabled && !t->shutting_down;
  if (!transport_pump_tx(t)) {
    set_status(endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  if (!needs_reconnect_turn)
    endpoint->service_pending = false;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_endpoint_shutdown(qlinq_endpoint_t *endpoint,
                                       const char *reason) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;

  if (!endpoint->active || !endpoint->transport)
    return QLINQ_STATUS_STATE;
  endpoint->service_pending = true;
  transport_shutdown(endpoint->transport, reason);
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t
qlinq_endpoint_disconnect_peer_with_error(qlinq_endpoint_t *endpoint,
                                          uint32_t id, uint64_t app_error_code,
                                          const char *reason) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport) {
    set_status(endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  if (id == 0 || app_error_code > ((UINT64_C(1) << 62) - 1U) ||
      (app_error_code != 0 && app_error_code < QLINQ_APP_ERROR_MIN)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  for (qlinq_peer_state_t *peer = endpoint->peers; peer; peer = peer->next) {
    if (peer->id != id)
      continue;
    if (!conn_is_open(peer->connection)) {
      set_status(endpoint->context, QLINQ_STATUS_STATE);
      return QLINQ_STATUS_STATE;
    }
    quicly_error_t err =
        app_error_code == 0
            ? 0
            : QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(app_error_code);
    transport_close_conn_with_error(endpoint->transport, peer->connection, err,
                                    reason);
    endpoint->service_pending = true;
    set_status(endpoint->context, QLINQ_STATUS_OK);
    return QLINQ_STATUS_OK;
  }
  set_status(endpoint->context, QLINQ_STATUS_INVALID);
  return QLINQ_STATUS_INVALID;
}

qlinq_status_t qlinq_endpoint_disconnect_peer(qlinq_endpoint_t *endpoint,
                                              uint32_t id, const char *reason) {
  return qlinq_endpoint_disconnect_peer_with_error(endpoint, id, 0, reason);
}

bool qlinq_endpoint_get_client_close(qlinq_endpoint_t *endpoint,
                                     qlinq_disconnect_t *info, char *reason_buf,
                                     size_t reason_cap) {
  if (!endpoint_access(endpoint) || !endpoint->active || !endpoint->transport ||
      !info || (reason_buf == NULL) != (reason_cap == 0))
    return false;
  if (reason_buf)
    reason_buf[0] = '\0';
  transport_disconnect_t td = {0};
  if (!transport_get_client_close(endpoint->transport, &td))
    return false;
  *info = td.info;
  qlinq_peer_state_t *peer =
      find_peer(endpoint, endpoint->transport->client_conn);
  info->was_ready = peer && peer->ready;
  info->outgoing = !endpoint->listener;
  const char *reason = td.info.reason ? td.info.reason : "";
  if (reason_buf) {
    snprintf(reason_buf, reason_cap, "%s", reason);
    info->reason = reason_buf;
  } else {
    info->reason = reason;
  }
  return true;
}

bool qlinq_endpoint_is_drained(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint))
    return false;

  return endpoint->active && endpoint->transport &&
         transport_is_drained(endpoint->transport);
}

qlinq_status_t qlinq_endpoint_reload_credentials(qlinq_endpoint_t *endpoint,
                                                 const char *certificate_file,
                                                 const char *private_key_file) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;

  if (!endpoint->active || !endpoint->transport || !certificate_file ||
      !private_key_file) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  endpoint->service_pending = true;
  if (!transport_reload_credentials(endpoint->transport, certificate_file,
                                    private_key_file)) {
    set_status(endpoint->context, QLINQ_STATUS_IO);
    return QLINQ_STATUS_IO;
  }
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

void qlinq_endpoint_close(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint))
    return;

  if (!endpoint->active)
    return;
  endpoint->active = false;
  while (endpoint->streams) {
    qlinq_stream_t *stream = endpoint->streams;
    endpoint->streams = stream->next;
    destroy_stream_reorders(stream);
    stream->state = QLINQ_STREAM_CLOSED;
    stream->next = endpoint->closed_streams;
    endpoint->closed_streams = stream;
  }
  if (endpoint->transport) {
    transport_destroy(endpoint->transport);
    endpoint->transport = NULL;
  }
  while (endpoint->peers) {
    qlinq_peer_state_t *peer = endpoint->peers;
    endpoint->peers = peer->next;
    free(peer);
  }
  qlinq_secret_clear(&endpoint->secret);
  qlinq_endpoint_t **cursor = &endpoint->context->endpoints;
  while (*cursor) {
    if (*cursor == endpoint) {
      *cursor = endpoint->next;
      endpoint->next = endpoint->context->closed_endpoints;
      endpoint->context->closed_endpoints = endpoint;
      break;
    }
    cursor = &(*cursor)->next;
  }
}

bool qlinq_validate_stream_config(const qlinq_stream_config_t *config,
                                  const qlinq_repair_policy_t *endpoint_policy,
                                  const qlinq_group_policy_t *endpoint_group,
                                  bool publish) {
  if (!config || !config->name || config->name[0] == '\0' ||
      strlen(config->name) >= QLINQ_STREAM_NAME_CAPACITY ||
      !content_type_valid(config->content_type) ||
      !qlinq_delivery_valid(config->delivery) ||
      !qlinq_route_policy_valid(&config->route_policy) ||
      !transport_group_policy_allowed_for_direction(
          &config->group_policy,
          publish ? TRANSPORT_TRACK_SEND : TRANSPORT_TRACK_RECEIVE) ||
      (config->group_policy.present != 0 &&
       config->delivery == QLINQ_DELIVERY_RELIABLE) ||
      (config->repair_policy.present != 0 &&
       (config->delivery == QLINQ_DELIVERY_DATAGRAM ||
        config->delivery == QLINQ_DELIVERY_RELIABLE)))
    return false;
  qlinq_effective_repair_policy_t effective_policy;
  qlinq_effective_group_policy_t effective_group;
  return qlinq_repair_policy_resolve(endpoint_policy, &config->repair_policy,
                                     &effective_policy, NULL, 0) &&
         transport_resolve_group_policy(endpoint_group, &config->group_policy,
                                        &effective_group, NULL, 0);
}

void qlinq_stream_to_track(const qlinq_stream_config_t *config,
                           moq_track_id_t *out) {
  *out = (moq_track_id_t){.type = (moq_track_type_t)config->content_type,
                          .flags = qlinq_delivery_flags(config->delivery),
                          .moq_timescale = config->moq_timescale};
  memcpy(out->name, config->name, strlen(config->name) + 1U);
}

qlinq_status_t qlinq_endpoint_wake_scheduler(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport) {
    set_status(endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  if (!transport_wake_scheduler(endpoint->transport)) {
    set_status(endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  endpoint->service_pending = true;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

static qlinq_stream_t *open_stream(qlinq_endpoint_t *endpoint,
                                   const qlinq_stream_config_t *config,
                                   qlinq_stream_direction_t direction) {
  if (!endpoint_access(endpoint))
    return NULL;

  bool is_lite = endpoint_is_moq_lite(endpoint);
  if (!endpoint->active || !endpoint->transport ||
      !qlinq_validate_stream_config(config, &endpoint->repair_policy,
                                    &endpoint->transport->group_policy_config,
                                    direction == QLINQ_STREAM_PUBLISH) ||
      (config->moq_timescale &&
       (!is_lite || direction != QLINQ_STREAM_PUBLISH ||
        config->moq_timescale > MOQ_LITE_MAX_TIMESCALE)) ||
      (is_lite && ((config->delivery != QLINQ_DELIVERY_RELIABLE &&
                    config->delivery != QLINQ_DELIVERY_DATAGRAM) ||
                   (direction == QLINQ_STREAM_PUBLISH &&
                    config->delivery == QLINQ_DELIVERY_DATAGRAM &&
                    endpoint->transport->has_scheduler_ops &&
                    endpoint->transport->scheduler_ops.plan_datagram) ||
                   config->repair_policy.present != 0 ||
                   config->group_policy.present != 0 ||
                   !moq_lite_split_stream_name(config->name, NULL, NULL))) ||
      (config->route_policy.enabled &&
       (endpoint->transport->flexicast_enabled ||
        !endpoint->transport->drive_host.supports_egress_confinement)) ||
      (direction == QLINQ_STREAM_PUBLISH &&
       endpoint->transport->has_scheduler_ops &&
       !transport_scheduler_allows_delivery(&endpoint->transport->scheduler_ops,
                                            config->delivery))) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return NULL;
  }

  moq_track_id_t track;
  qlinq_stream_to_track(config, &track);
  for (qlinq_stream_t *existing = endpoint->streams; existing;
       existing = existing->next) {
    bool same_identity =
        is_lite ? (transport_track_delivery(existing->track.flags) ==
                       transport_track_delivery(track.flags) &&
                   strcmp(existing->track.name, track.name) == 0)
                : (existing->track.type == track.type &&
                   strcmp(existing->track.name, track.name) == 0);
    if (existing->state == QLINQ_STREAM_OPEN &&
        existing->direction == direction && same_identity) {
      set_status(endpoint->context, QLINQ_STATUS_STATE);
      return NULL;
    }
  }

  qlinq_stream_t *stream = calloc(1, sizeof(*stream));
  if (!stream) {
    set_status(endpoint->context, QLINQ_STATUS_NO_MEMORY);
    return NULL;
  }
  transport_track_direction_t policy_dir = direction == QLINQ_STREAM_PUBLISH
                                               ? TRANSPORT_TRACK_SEND
                                               : TRANSPORT_TRACK_RECEIVE;
  if ((config->delivery == QLINQ_DELIVERY_FIXEDRATE ||
       config->delivery == QLINQ_DELIVERY_RATELESS) &&
      !transport_set_directional_track_repair_policy(
          endpoint->transport, &track, &config->repair_policy, policy_dir)) {
    free(stream);
    set_status(endpoint->context, QLINQ_STATUS_RESOURCE_LIMIT);
    return NULL;
  }
  if (!transport_set_directional_track_route_policy(
          endpoint->transport, &track, &config->route_policy, policy_dir)) {
    if (config->delivery == QLINQ_DELIVERY_FIXEDRATE ||
        config->delivery == QLINQ_DELIVERY_RATELESS)
      transport_clear_directional_track_repair_policy(endpoint->transport,
                                                      &track, policy_dir);
    free(stream);
    set_status(endpoint->context, QLINQ_STATUS_RESOURCE_LIMIT);
    return NULL;
  }
  if (!transport_set_directional_track_group_policy(
          endpoint->transport, &track, &config->group_policy, policy_dir)) {
    if (config->delivery == QLINQ_DELIVERY_FIXEDRATE ||
        config->delivery == QLINQ_DELIVERY_RATELESS)
      transport_clear_directional_track_repair_policy(endpoint->transport,
                                                      &track, policy_dir);
    transport_clear_directional_track_route_policy(endpoint->transport, &track,
                                                   policy_dir);
    free(stream);
    set_status(endpoint->context, QLINQ_STATUS_RESOURCE_LIMIT);
    return NULL;
  }
  stream->endpoint = endpoint;
  stream->track = track;
  stream->repair_policy = config->repair_policy;
  stream->group_policy = config->group_policy;
  stream->route_policy = config->route_policy;
  stream->direction = direction;
  stream->state = QLINQ_STREAM_OPEN;
  if (direction == QLINQ_STREAM_SUBSCRIBE) {
    stream->single_publisher = config->single_publisher;
    if (config->ordered_delivery) {
      transport_track_profile_t prof = transport_track_profile(&track);
      if (prof.grouped_records) {
        stream->ordered = true;
        stream->ordered_checkpoint_recovery = prof.checkpoint_recovery;
      }
    }
  }
  stream->next = endpoint->streams;
  endpoint->streams = stream;
  endpoint->service_pending = true;
  if (direction == QLINQ_STREAM_PUBLISH) {
    endpoint->context->writable_pending = true;
    if (endpoint->transport && endpoint->transport->protocol_ops &&
        endpoint->transport->protocol_ops->on_publish_track)
      endpoint->transport->protocol_ops->on_publish_track(endpoint->transport,
                                                          &track, true);
  }

  bool activation_failed = false;
  if (direction == QLINQ_STREAM_SUBSCRIBE) {
    for (qlinq_peer_state_t *peer = endpoint->peers; peer; peer = peer->next) {
      if (peer->ready && conn_is_open(peer->connection)) {
        if (!activate_stream_for_peer(endpoint, stream, peer->connection,
                                      !stream->single_publisher))
          activation_failed = true;
        if (stream->single_publisher && stream->active_sub_conn) {
          activation_failed = false;
          break;
        }
      }
    }
  }
  if (!activation_failed || endpoint->bridge_leg)
    set_status(endpoint->context, QLINQ_STATUS_OK);
  else if (stream->single_publisher)
    queue_error(endpoint, QLINQ_STATUS_STATE,
                "unable to activate stream subscription");
  return stream;
}

qlinq_stream_t *qlinq_publish(qlinq_endpoint_t *endpoint,
                              const qlinq_stream_config_t *config) {
  return open_stream(endpoint, config, QLINQ_STREAM_PUBLISH);
}

qlinq_stream_t *qlinq_subscribe(qlinq_endpoint_t *endpoint,
                                const qlinq_stream_config_t *config) {
  return open_stream(endpoint, config, QLINQ_STREAM_SUBSCRIBE);
}

void qlinq_stream_stop_subscription(qlinq_stream_t *stream) {
  if (stream_access(stream))
    stream->subscription_stopped = true;
}

void qlinq_stream_close(qlinq_stream_t *stream) {
  if (!stream_access(stream))
    return;

  if (stream->state == QLINQ_STREAM_CLOSED)
    return;
  stream->endpoint->service_pending = true;
  if (stream->direction == QLINQ_STREAM_SUBSCRIBE &&
      stream->endpoint->transport)
    transport_unsubscribe_deferred(stream->endpoint->transport, stream->track);
  if (stream->direction == QLINQ_STREAM_PUBLISH &&
      stream->endpoint->transport &&
      stream->endpoint->transport->protocol_ops &&
      stream->endpoint->transport->protocol_ops->on_publish_track)
    stream->endpoint->transport->protocol_ops->on_publish_track(
        stream->endpoint->transport, &stream->track, false);
  if (stream->endpoint->transport) {
    transport_track_direction_t policy_dir =
        stream->direction == QLINQ_STREAM_PUBLISH ? TRANSPORT_TRACK_SEND
                                                  : TRANSPORT_TRACK_RECEIVE;
    transport_clear_directional_track_repair_policy(stream->endpoint->transport,
                                                    &stream->track, policy_dir);
    transport_clear_directional_track_route_policy(stream->endpoint->transport,
                                                   &stream->track, policy_dir);
    transport_clear_directional_track_group_policy(stream->endpoint->transport,
                                                   &stream->track, policy_dir);
  }
  destroy_stream_reorders(stream);
  stream->active_sub_conn = NULL;
  stream->state = QLINQ_STREAM_CLOSED;
  qlinq_stream_t **cursor = &stream->endpoint->streams;
  while (*cursor) {
    if (*cursor == stream) {
      *cursor = stream->next;
      stream->next = stream->endpoint->closed_streams;
      stream->endpoint->closed_streams = stream;
      break;
    }
    cursor = &(*cursor)->next;
  }
}

bool qlinq_stream_is_writable(qlinq_stream_t *stream) {
  if (!stream_access(stream))
    return false;

  return stream->state == QLINQ_STREAM_OPEN &&
         stream->direction == QLINQ_STREAM_PUBLISH &&
         stream->endpoint->transport &&
         transport_is_track_ready(stream->endpoint->transport, &stream->track);
}

static qlinq_send_result_t stream_send(qlinq_stream_t *stream,
                                       const qlinq_record_t *record,
                                       bool independent, uint32_t peer_id) {
  if (!stream_access(stream))
    return QLINQ_SEND_INVALID;

  if (!record || stream->state != QLINQ_STREAM_OPEN ||
      stream->direction != QLINQ_STREAM_PUBLISH ||
      !stream->endpoint->transport || (record->size != 0 && !record->data) ||
      record->deadline_mode > QLINQ_DEADLINE_NONE ||
      (endpoint_is_moq_lite(stream->endpoint) &&
       (peer_id != 0 || record->deadline_mode == QLINQ_DEADLINE_FINITE)) ||
      !qlinq_route_policy_valid(&record->route_policy) ||
      (stream->endpoint->transport->flexicast_enabled &&
       record->route_policy.enabled))
    return QLINQ_SEND_INVALID;

  if (transport_track_delivery(stream->track.flags) ==
          QLINQ_DELIVERY_RELIABLE &&
      (record->route_policy.enabled || record->route_policy.tag != 0)) {
    qlinq_route_policy_t effective = {0};
    qlinq_route_policy_t resolved = {0};
    if (!transport_get_directional_track_route_policy(
            stream->endpoint->transport, &stream->track, &effective,
            TRANSPORT_TRACK_SEND) ||
        !qlinq_route_policy_resolve(&effective, &record->route_policy,
                                    &resolved) ||
        !qlinq_route_policy_equal(&resolved, &effective))
      return QLINQ_SEND_INVALID;
  }

  moq_object_t object = {.track_id = stream->track,
                         .group_id = record->group_id,
                         .object_id = record->sequence,
                         .moq_timestamp = record->moq_timestamp,
                         .data = record->data,
                         .size = record->size,
                         .is_keyframe = record->keyframe,
                         .priority = record->priority,
                         .target_peer_id = peer_id,
                         .route_policy = record->route_policy,
                         .deadline_mode = record->deadline_mode,
                         .deadline_budget_us = record->deadline_budget_us,
                         .fec_bucket_class = record->fec_bucket_class,
                         .flush_fec_block = record->flush_fec_block};
  qlinq_send_result_t result =
      independent
          ? transport_publish_independent(stream->endpoint->transport, &object)
          : transport_publish_ex(stream->endpoint->transport, &object);
  if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_BUFFERED ||
      result == QLINQ_SEND_PARTIAL) {
    stream->endpoint->service_pending = true;
    stream->records_sent++;
  } else if (result == QLINQ_SEND_WOULD_BLOCK) {
    stream->writable_announced = false;
    if (transport_is_track_ready(stream->endpoint->transport, &stream->track))
      stream->endpoint->context->writable_pending = true;
  }
  return result;
}

qlinq_send_result_t
qlinq_stream_send_cutoff(qlinq_stream_t *stream, const qlinq_record_t *record,
                         uint64_t cutoff_ns,
                         transport_publication_attempt_t *attempt) {
  if (!stream_access(stream))
    return QLINQ_SEND_INVALID;
  transport_t *t = stream->endpoint->transport;
  if (!t)
    return QLINQ_SEND_INVALID;
  transport_publication_attempt_t local = {.cutoff_ns = cutoff_ns};
  if (!attempt)
    attempt = &local;
  *attempt = local;
  transport_publication_attempt_t *saved = t->publication_attempt;
  t->publication_attempt = attempt;
  qlinq_send_result_t result = stream_send(stream, record, false, 0);
  t->publication_attempt = saved;
  return result;
}

qlinq_send_result_t qlinq_stream_send(qlinq_stream_t *stream,
                                      const qlinq_record_t *record) {
  return stream_send(stream, record, false, 0);
}

qlinq_send_result_t
qlinq_stream_send_until(qlinq_stream_t *stream, const qlinq_record_t *record,
                        uint64_t cutoff_ns,
                        qlinq_send_disposition_t *disposition) {
  if (disposition)
    memset(disposition, 0, sizeof(*disposition));
  if (!stream_access(stream) || !record || cutoff_ns == 0 ||
      record->deadline_mode == QLINQ_DEADLINE_NONE ||
      transport_track_delivery(stream->track.flags) ==
          QLINQ_DELIVERY_RELIABLE ||
      endpoint_is_moq_lite(stream->endpoint))
    return QLINQ_SEND_INVALID;
  qlinq_record_t rec = *record;
  rec.deadline_mode = QLINQ_DEADLINE_FINITE;
  rec.deadline_budget_us = 1;
  transport_publication_attempt_t attempt = {0};
  qlinq_send_result_t result =
      qlinq_stream_send_cutoff(stream, &rec, cutoff_ns, &attempt);
  if (disposition) {
    disposition->expired = attempt.terminal && !attempt.retryable;
    disposition->retryable =
        result == QLINQ_SEND_WOULD_BLOCK && !disposition->expired;
  }
  return result;
}

qlinq_status_t qlinq_stream_revoke_peer(qlinq_stream_t *stream, uint32_t id) {
  if (!stream_access(stream))
    return QLINQ_STATUS_STATE;
  if (id == 0) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  if (stream->state != QLINQ_STREAM_OPEN ||
      stream->direction != QLINQ_STREAM_PUBLISH || !stream->endpoint->active ||
      !stream->endpoint->transport) {
    set_status(stream->endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  for (qlinq_peer_state_t *peer = stream->endpoint->peers; peer;
       peer = peer->next) {
    if (peer->id != id)
      continue;
    if (transport_revoke_subscriber(stream->endpoint->transport,
                                    peer->connection, &stream->track))
      stream->endpoint->service_pending = true;
    break;
  }
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_send_result_t
qlinq_stream_send_independent(qlinq_stream_t *stream,
                              const qlinq_record_t *record) {
  return stream_send(stream, record, true, 0);
}

qlinq_send_result_t qlinq_stream_send_peer(qlinq_stream_t *stream,
                                           uint32_t peer_id,
                                           const qlinq_record_t *record) {
  if (!peer_id)
    return QLINQ_SEND_INVALID;
  return stream_send(stream, record, false, peer_id);
}

qlinq_status_t qlinq_stream_finish(qlinq_stream_t *stream) {
  if (!stream_access(stream))
    return QLINQ_STATUS_STATE;

  if (stream->state != QLINQ_STREAM_OPEN ||
      stream->direction != QLINQ_STREAM_PUBLISH || !stream->endpoint->active ||
      !stream->endpoint->transport) {
    set_status(stream->endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  transport_track_profile_t profile =
      transport_get_track_profile(stream->endpoint->transport, &stream->track);
  bool ok = true;
  if (stream->endpoint->transport->protocol_ops &&
      stream->endpoint->transport->protocol_ops->finish_track) {
    ok = transport_finish_track(stream->endpoint->transport, stream->track);
  } else if (profile.checkpoint_recovery) {
    ok = transport_finish_track(stream->endpoint->transport, stream->track);
  } else if (profile.grouped_records) {
    uint64_t final_object_id = 0;
    bool has_objects = false;
    ok = transport_publish_finish_grouped(stream->endpoint->transport,
                                          &stream->track, &final_object_id,
                                          &has_objects);
  }
  if (!ok) {
    stream->writable_announced = false;
    if (transport_is_track_ready(stream->endpoint->transport, &stream->track))
      stream->endpoint->context->writable_pending = true;
    set_status(stream->endpoint->context, QLINQ_STATUS_AGAIN);
    return QLINQ_STATUS_AGAIN;
  }
  stream->endpoint->service_pending = true;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

static void refresh_writable_events(qlinq_context_t *context) {
  bool pending = false;
  for (qlinq_endpoint_t *endpoint = context->endpoints; endpoint;
       endpoint = endpoint->next) {
    if (!endpoint->active || !endpoint->transport)
      continue;
    for (qlinq_stream_t *stream = endpoint->streams; stream;
         stream = stream->next) {
      if (stream->state != QLINQ_STREAM_OPEN ||
          stream->direction != QLINQ_STREAM_PUBLISH)
        continue;
      bool writable =
          transport_is_track_ready(endpoint->transport, &stream->track);
      if (!writable)
        stream->writable_announced = false;
      if (!writable || stream->writable_announced)
        continue;
      qlinq_event_t event = {.type = QLINQ_EVENT_STREAM_WRITABLE,
                             .endpoint = endpoint,
                             .status = QLINQ_STATUS_OK};
      fill_event_stream(&event, &stream->track, stream);
      stream->writable_announced = queue_event(context, &event, NULL, 0, NULL);
      if (!stream->writable_announced)
        pending = true;
    }
  }
  context->writable_pending = pending;
}

static void service_endpoint(qlinq_endpoint_t *endpoint,
                             const struct pollfd *fds, size_t count) {
  /* Clear before servicing so any API work submitted during the tick can
   * request another service tick. */
  endpoint->service_pending = false;
  transport_tick_ready(endpoint->transport, fds, count);
  int64_t now = transport_now_ms(endpoint->transport);
  for (qlinq_stream_t *stream = endpoint->streams; stream;
       stream = stream->next) {
    if (stream->single_publisher && !conn_is_open(stream->active_sub_conn))
      failover_single_publisher(endpoint, stream,
                                stream->active_sub_conn != NULL);
    if (stream->state == QLINQ_STREAM_OPEN &&
        stream->direction == QLINQ_STREAM_SUBSCRIBE &&
        !stream->single_publisher && !stream->subscription_stopped &&
        !endpoint->bridge_leg && stream->subscription_activation_pending) {
      stream->subscription_activation_pending = false;
      for (qlinq_peer_state_t *peer = endpoint->peers; peer;
           peer = peer->next) {
        if (!peer->ready || !conn_is_open(peer->connection) ||
            stream_conn_rejected(stream, peer->connection))
          continue;
        const track_subscription_t *sub = transport_subscriptions_find_const(
            &peer->connection->receive_subscriptions, &stream->track);
        if (!sub || sub->pending_unsubscribe ||
            sub->track_id.flags != stream->track.flags)
          (void)activate_stream_for_peer(endpoint, stream, peer->connection,
                                         false);
      }
    }
    if (!stream->ordered)
      continue;
    for (qlinq_stream_reorder_t *entry = stream->reorders; entry;) {
      qlinq_stream_reorder_t *next = entry->next;
      if (!qlinq_reorder_sync_baseline(&entry->reorder, entry->conn,
                                       &stream->track) ||
          !qlinq_reorder_advance_fixedrate(&entry->reorder, endpoint->transport,
                                           entry->conn, &stream->track, now,
                                           false)) {
        drop_bridge_reorder_pending(stream, &entry->reorder, 0);
        reject_stream_record(endpoint, entry->conn, &stream->track,
                             QLINQ_STATUS_RESOURCE_LIMIT,
                             endpoint->context->record_callback
                                 ? "record callback rejected deferred record"
                                 : "unable to queue deferred record");
      }
      entry = next;
    }
  }
}

static size_t count_active_endpoints(qlinq_context_t *context) {
  size_t endpoint_count = 0;
  for (qlinq_endpoint_t *endpoint = context->endpoints; endpoint;
       endpoint = endpoint->next) {
    if (endpoint->active && endpoint->transport)
      endpoint_count++;
  }
  return endpoint_count;
}

static qlinq_status_t poll_endpoints(qlinq_context_t *context,
                                     size_t endpoint_count, int timeout_ms,
                                     struct pollfd *app_fds, size_t app_nfds) {
  if (endpoint_count > SIZE_MAX / sizeof(qlinq_endpoint_poll_t) ||
      endpoint_count > SIZE_MAX / TRANSPORT_MAX_POLL_FDS) {
    set_status(context, QLINQ_STATUS_RESOURCE_LIMIT);
    return QLINQ_STATUS_RESOURCE_LIMIT;
  }
  size_t transport_cap = endpoint_count * TRANSPORT_MAX_POLL_FDS;
  size_t app_cap = app_nfds > 0 ? app_nfds : 1U;
  if (app_cap > SIZE_MAX - transport_cap ||
      transport_cap + app_cap > SIZE_MAX / sizeof(struct pollfd) ||
      transport_cap + app_cap > (size_t)INT_MAX) {
    set_status(context, QLINQ_STATUS_RESOURCE_LIMIT);
    return QLINQ_STATUS_RESOURCE_LIMIT;
  }
  size_t fd_capacity = transport_cap + app_cap;
  if (endpoint_count > context->poll_endpoint_capacity) {
    qlinq_endpoint_poll_t *polls = calloc(endpoint_count, sizeof(*polls));
    if (!polls) {
      set_status(context, QLINQ_STATUS_NO_MEMORY);
      return QLINQ_STATUS_NO_MEMORY;
    }
    free(context->endpoint_polls);
    context->endpoint_polls = polls;
    context->poll_endpoint_capacity = endpoint_count;
  }
  if (fd_capacity > context->poll_fd_capacity) {
    struct pollfd *fds = calloc(fd_capacity, sizeof(*fds));
    if (!fds) {
      set_status(context, QLINQ_STATUS_NO_MEMORY);
      return QLINQ_STATUS_NO_MEMORY;
    }
    free(context->poll_fds);
    context->poll_fds = fds;
    context->poll_fd_capacity = fd_capacity;
  }
  struct pollfd *fds = context->poll_fds;
  qlinq_endpoint_poll_t *polls = context->endpoint_polls;
  size_t count = 0;
  size_t poll_count = 0;
  int wait_ms = timeout_ms;
  for (qlinq_endpoint_t *endpoint = context->endpoints; endpoint;
       endpoint = endpoint->next) {
    if (!endpoint->active || !endpoint->transport)
      continue;
    qlinq_endpoint_poll_t *entry = &polls[poll_count++];
    entry->endpoint = endpoint;
    entry->first = count;
    entry->count = transport_get_poll_fds(endpoint->transport, fds + count,
                                          transport_cap - count);
    count += entry->count;
    /* API mutations require a tick even without readable transport fds. Poll
     * once without waiting so the same tick can consume any queued replies.
     * This endpoint will be serviced regardless of its deadline. Other
     * endpoints still need their timers checked, even when wait_ms is zero. */
    if (endpoint->service_pending) {
      wait_ms = 0;
      entry->deadline = -1;
      continue;
    }
    int64_t deadline = transport_get_first_timeout(endpoint->transport);
    for (qlinq_stream_t *stream = endpoint->streams; stream;
         stream = stream->next) {
      if (!stream->ordered)
        continue;
      for (qlinq_stream_reorder_t *r = stream->reorders; r; r = r->next) {
        int64_t rdead = qlinq_reorder_deadline_ms(
            &r->reorder, endpoint->transport, r->conn, &stream->track);
        if (rdead >= 0 && (deadline < 0 || rdead < deadline))
          deadline = rdead;
      }
    }
    entry->deadline = deadline;
    if (deadline >= 0) {
      int64_t now = transport_now_ms(endpoint->transport);
      int64_t remaining = deadline <= now ? 0 : deadline - now;
      int timer_wait = remaining > INT_MAX ? INT_MAX : (int)remaining;
      if (wait_ms < 0 || timer_wait < wait_ms)
        wait_ms = timer_wait;
    }
  }

  size_t app_index = count;
  for (size_t i = 0; i < app_nfds; i++)
    fds[count++] =
        (struct pollfd){.fd = app_fds[i].fd, .events = app_fds[i].events};
  int result = poll(fds, count, wait_ms);
  uint64_t poll_done_ns = transport_get_monotonic_ns();
  if (result >= 0) {
    for (size_t i = 0; i < app_nfds; i++)
      app_fds[i].revents = fds[app_index + i].revents;
  }
  if (result < 0 && SOCKET_ERROR_CODE != SOCKET_EINTR) {
    set_status(context, QLINQ_STATUS_IO);
    return QLINQ_STATUS_IO;
  }
  if (result < 0) {
    set_status(context, QLINQ_STATUS_AGAIN);
    return QLINQ_STATUS_AGAIN;
  }
  for (size_t i = 0; i < poll_count; i++) {
    qlinq_endpoint_poll_t *entry = &polls[i];
    if (entry->endpoint->active && entry->endpoint->transport)
      entry->endpoint->transport->rx_poll_return_ns = poll_done_ns;
  }
  /* One radio packet should not make every unrelated endpoint perform a
   * second complete service sweep. After poll, service ready sockets, due
   * timers, and timeout wakes that drive periodic maintenance. */
  for (size_t i = 0; i < poll_count; i++) {
    qlinq_endpoint_poll_t *entry = &polls[i];
    int64_t now = transport_now_ms(entry->endpoint->transport);
    bool ready = entry->endpoint->service_pending || result == 0 ||
                 (entry->deadline >= 0 && entry->deadline <= now);
    for (size_t fd = entry->first; !ready && fd < entry->first + entry->count;
         fd++)
      ready = fds[fd].revents != 0;
    if (ready && entry->endpoint->active && entry->endpoint->transport)
      service_endpoint(entry->endpoint, fds + entry->first, entry->count);
  }
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_service(qlinq_context_t *context, int timeout_ms) {
  return qlinq_service_fds(context, timeout_ms, NULL, 0);
}

qlinq_status_t qlinq_service_fd(qlinq_context_t *context, int timeout_ms,
                                int fd, short events, short *revents) {
  if (revents)
    *revents = 0;
  if (fd < 0)
    return qlinq_service_fds(context, timeout_ms, NULL, 0);
  struct pollfd app = {.fd = fd, .events = events, .revents = 0};
  qlinq_status_t status = qlinq_service_fds(context, timeout_ms, &app, 1);
  if (revents)
    *revents = app.revents;
  return status;
}

qlinq_status_t qlinq_service_fds(qlinq_context_t *context, int timeout_ms,
                                 struct pollfd *fds, size_t nfds) {
  if (fds) {
    for (size_t i = 0; i < nfds; i++)
      fds[i].revents = 0;
  }
  if (!context_access(context))
    return QLINQ_STATUS_STATE;

  if (timeout_ms < -1 || (nfds > 0 && !fds)) {
    set_status(context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  if (context->event_head) {
    set_status(context, context->service_status);
    return context->service_status;
  }
  context->service_status = QLINQ_STATUS_OK;
  set_status(context, QLINQ_STATUS_OK);

  size_t endpoint_count = count_active_endpoints(context);
  if (endpoint_count == 0) {
    set_status(context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }

  /* Enqueue writable notifications only after input is serviced so a writable
   * event never occupies the last slot ahead of an incoming record. */
  qlinq_status_t status =
      poll_endpoints(context, endpoint_count,
                     context->writable_pending ? 0 : timeout_ms, fds, nfds);
  if (status != QLINQ_STATUS_OK)
    return status;
  refresh_writable_events(context);
  if (context->last_status < 0)
    return context->last_status;
  set_status(context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

bool qlinq_next_event(qlinq_context_t *context, qlinq_event_t *event) {
  if (!context_access(context))
    return false;

  if (!event || !context->event_head)
    return false;
  qlinq_event_node_t *node = context->event_head;
  context->event_head = node->next;
  if (!context->event_head)
    context->event_tail = NULL;
  context->queued_events--;
  context->queued_event_bytes -= node->allocation_size;
  context->service_status = QLINQ_STATUS_OK;
  node->next = NULL;
  *event = node->event;
  if (event->stream && event->stream->queued_event_refs > 0)
    event->stream->queued_event_refs--;
  if (event->type == QLINQ_EVENT_RECORD && event->record.has_playout_deadline) {
    transport_t *transport =
        event->endpoint ? event->endpoint->transport : NULL;
    if (transport &&
        transport_now_ns(transport) >= event->record.playout_expires_ns) {
      event->type = QLINQ_EVENT_RECORD_EXPIRED;
      event->record.data = NULL;
      event->record.size = 0;
      if (event->endpoint->records_received > 0)
        event->endpoint->records_received--;
      if (event->stream && event->stream->records_received > 0)
        event->stream->records_received--;
      increment_counter(&transport->stats.ep.records_expired_at_playout);
    }
  }
  return true;
}

void qlinq_event_release(qlinq_event_t *event) {
  if (!event)
    return;
  free(event->_private);
  memset(event, 0, sizeof(*event));
}

qlinq_status_t qlinq_context_last_status(const qlinq_context_t *context) {
  if (!context_access(context))
    return QLINQ_STATUS_INVALID;

  return context->last_status;
}

bool qlinq_endpoint_get_stats(qlinq_endpoint_t *endpoint,
                              qlinq_endpoint_stats_t *stats) {
  if (!endpoint_access(endpoint))
    return false;

  if (!endpoint->active || !endpoint->transport || !stats)
    return false;
  transport_stats_t transport_stats;
  if (!transport_get_stats(endpoint->transport, &transport_stats))
    return false;
  *stats = transport_stats.ep;
  stats->records_received = endpoint->records_received;
  stats->record_events_queued = endpoint->record_events_queued;
  stats->record_payload_bytes_copied = endpoint->record_payload_bytes_copied;
  stats->record_callbacks_accepted = endpoint->record_callbacks_accepted;
  stats->record_callbacks_rejected = endpoint->record_callbacks_rejected;
  return true;
}

bool qlinq_stream_get_stats(qlinq_stream_t *stream,
                            qlinq_stream_stats_t *stats) {
  if (!stream_access(stream))
    return false;

  if (!stats)
    return false;
  memset(stats, 0, sizeof(*stats));
  stats->state = stream->state;
  stats->records_sent = stream->records_sent;
  stats->records_received = stream->records_received;
  stats->objects_lost = stream->objects_lost;
  stats->writable = qlinq_stream_is_writable(stream);
  if (stream->state == QLINQ_STREAM_CLOSED || !stream->endpoint->active ||
      !stream->endpoint->transport)
    return true;
  transport_track_stats_t transport_stats;
  if (!transport_get_track_stats(stream->endpoint->transport, &stream->track,
                                 &transport_stats))
    return false;
  stats->subscribers = transport_stats.subscribers;
  return true;
}

static transport_track_direction_t
stream_track_direction(const qlinq_stream_t *stream) {
  return stream->direction == QLINQ_STREAM_PUBLISH ? TRANSPORT_TRACK_SEND
                                                   : TRANSPORT_TRACK_RECEIVE;
}

static qlinq_status_t check_stream_policy_call(qlinq_stream_t *stream,
                                               bool has_arg) {
  if (!stream_access(stream))
    return QLINQ_STATUS_STATE;
  if (!has_arg) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  if (stream->state != QLINQ_STREAM_OPEN || !stream->endpoint->active ||
      !stream->endpoint->transport) {
    set_status(stream->endpoint->context, QLINQ_STATUS_STATE);
    return QLINQ_STATUS_STATE;
  }
  return QLINQ_STATUS_OK;
}

static bool endpoint_policy_ready(qlinq_endpoint_t *endpoint, bool has_arg) {
  if (!endpoint_access(endpoint))
    return false;
  if (!endpoint->active || !endpoint->transport || !has_arg) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return false;
  }
  return true;
}

bool qlinq_endpoint_get_repair_policy(qlinq_endpoint_t *endpoint,
                                      qlinq_repair_policy_t *configured) {
  if (!endpoint_policy_ready(endpoint, configured != NULL))
    return false;
  *configured = endpoint->repair_policy;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return true;
}

qlinq_status_t
qlinq_endpoint_set_repair_policy(qlinq_endpoint_t *endpoint,
                                 const qlinq_repair_policy_t *policy) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport || !policy ||
      !transport_set_repair_policy(endpoint->transport, policy)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  endpoint->repair_policy = *policy;
  endpoint->service_pending = true;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t
qlinq_stream_set_repair_policy(qlinq_stream_t *stream,
                               const qlinq_repair_policy_t *policy) {
  qlinq_status_t st = check_stream_policy_call(stream, policy != NULL);
  if (st != QLINQ_STATUS_OK)
    return st;
  qlinq_delivery_t delivery = transport_track_delivery(stream->track.flags);
  if (policy->present != 0 && (delivery == QLINQ_DELIVERY_DATAGRAM ||
                               delivery == QLINQ_DELIVERY_RELIABLE)) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  if ((delivery == QLINQ_DELIVERY_FIXEDRATE ||
       delivery == QLINQ_DELIVERY_RATELESS) &&
      !transport_set_directional_track_repair_policy(
          stream->endpoint->transport, &stream->track, policy,
          stream_track_direction(stream))) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  stream->repair_policy = *policy;
  stream->endpoint->service_pending = true;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

bool qlinq_stream_get_repair_policy(
    qlinq_stream_t *stream, qlinq_repair_policy_t *configured,
    qlinq_effective_repair_policy_t *effective) {
  if (check_stream_policy_call(stream, configured || effective) !=
      QLINQ_STATUS_OK)
    return false;
  if (effective && !transport_get_directional_track_repair_policy(
                       stream->endpoint->transport, &stream->track, effective,
                       stream_track_direction(stream))) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return false;
  }
  if (configured)
    *configured = stream->repair_policy;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return true;
}

int64_t qlinq_monotonic_ms(void) {
  return transport_get_time_ms();
}

uint64_t qlinq_monotonic_ns(void) {
  return transport_get_monotonic_ns();
}

bool qlinq_endpoint_get_route_policy(qlinq_endpoint_t *endpoint,
                                     qlinq_route_policy_t *configured) {
  if (!endpoint_policy_ready(endpoint, configured != NULL))
    return false;
  *configured = endpoint->route_policy;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return true;
}

qlinq_status_t
qlinq_endpoint_set_route_policy(qlinq_endpoint_t *endpoint,
                                const qlinq_route_policy_t *policy) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport || !policy ||
      !transport_set_route_policy(endpoint->transport, policy)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  endpoint->route_policy = *policy;
  endpoint->context->writable_pending = true;
  for (qlinq_stream_t *s = endpoint->streams; s; s = s->next) {
    if (s->state == QLINQ_STREAM_OPEN && s->direction == QLINQ_STREAM_PUBLISH &&
        !transport_is_track_ready(endpoint->transport, &s->track))
      s->writable_announced = false;
  }
  endpoint->service_pending = true;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t
qlinq_stream_set_route_policy(qlinq_stream_t *stream,
                              const qlinq_route_policy_t *policy) {
  qlinq_status_t st = check_stream_policy_call(stream, policy != NULL);
  if (st != QLINQ_STATUS_OK)
    return st;
  if (!transport_set_directional_track_route_policy(
          stream->endpoint->transport, &stream->track, policy,
          stream_track_direction(stream))) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  stream->route_policy = *policy;
  stream->endpoint->context->writable_pending = true;
  if (stream->direction == QLINQ_STREAM_PUBLISH &&
      !transport_is_track_ready(stream->endpoint->transport, &stream->track))
    stream->writable_announced = false;
  stream->endpoint->service_pending = true;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

bool qlinq_stream_get_route_policy(qlinq_stream_t *stream,
                                   qlinq_route_policy_t *configured,
                                   qlinq_route_policy_t *effective) {
  if (check_stream_policy_call(stream, configured || effective) !=
      QLINQ_STATUS_OK)
    return false;
  if (effective && !transport_get_directional_track_route_policy(
                       stream->endpoint->transport, &stream->track, effective,
                       stream_track_direction(stream))) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return false;
  }
  if (configured)
    *configured = stream->route_policy;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return true;
}

bool qlinq_endpoint_get_group_policy(qlinq_endpoint_t *endpoint,
                                     qlinq_group_policy_t *configured) {
  if (!endpoint_policy_ready(endpoint, configured != NULL))
    return false;
  *configured = endpoint->group_policy;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return true;
}

qlinq_status_t
qlinq_endpoint_set_group_policy(qlinq_endpoint_t *endpoint,
                                const qlinq_group_policy_t *policy) {
  if (!endpoint_access(endpoint))
    return QLINQ_STATUS_STATE;
  if (!endpoint->active || !endpoint->transport || !policy ||
      (endpoint_is_moq_lite(endpoint) && policy->present != 0) ||
      !transport_set_group_policy(endpoint->transport, policy)) {
    set_status(endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  endpoint->group_policy = *policy;
  endpoint->context->writable_pending = true;
  for (qlinq_stream_t *s = endpoint->streams; s; s = s->next) {
    if (s->state == QLINQ_STREAM_OPEN && s->direction == QLINQ_STREAM_PUBLISH &&
        !transport_is_track_ready(endpoint->transport, &s->track))
      s->writable_announced = false;
  }
  endpoint->service_pending = true;
  set_status(endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

qlinq_status_t
qlinq_stream_set_group_policy(qlinq_stream_t *stream,
                              const qlinq_group_policy_t *policy) {
  qlinq_status_t st = check_stream_policy_call(stream, policy != NULL);
  if (st != QLINQ_STATUS_OK)
    return st;
  if ((endpoint_is_moq_lite(stream->endpoint) && policy->present != 0) ||
      !transport_set_directional_track_group_policy(
          stream->endpoint->transport, &stream->track, policy,
          stream_track_direction(stream))) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return QLINQ_STATUS_INVALID;
  }
  stream->group_policy = *policy;
  stream->endpoint->context->writable_pending = true;
  if (stream->direction == QLINQ_STREAM_PUBLISH &&
      !transport_is_track_ready(stream->endpoint->transport, &stream->track))
    stream->writable_announced = false;
  stream->endpoint->service_pending = true;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return QLINQ_STATUS_OK;
}

bool qlinq_stream_get_group_policy(qlinq_stream_t *stream,
                                   qlinq_group_policy_t *configured,
                                   qlinq_effective_group_policy_t *effective) {
  if (check_stream_policy_call(stream, configured || effective) !=
      QLINQ_STATUS_OK)
    return false;
  if (effective && !transport_get_directional_track_group_policy(
                       stream->endpoint->transport, &stream->track, effective,
                       stream_track_direction(stream))) {
    set_status(stream->endpoint->context, QLINQ_STATUS_INVALID);
    return false;
  }
  if (configured)
    *configured = stream->group_policy;
  set_status(stream->endpoint->context, QLINQ_STATUS_OK);
  return true;
}

transport_t *qlinq_endpoint_transport(const qlinq_endpoint_t *endpoint) {
  return endpoint ? endpoint->transport : NULL;
}

bool qlinq_endpoint_has_ready_peer(const qlinq_endpoint_t *endpoint) {
  if (!endpoint || !endpoint->active)
    return false;
  for (const qlinq_peer_state_t *peer = endpoint->peers; peer;
       peer = peer->next) {
    if (peer->ready && conn_is_open(peer->connection))
      return true;
  }
  return false;
}

bool qlinq_context_in_callback(const qlinq_context_t *context) {
  return context &&
         (context->in_log || context->in_record_callback ||
          context->in_event_callback || context->in_admission_callback ||
          context->in_interface_callback || context->in_socket_callback ||
          context->in_track_admission_callback ||
          context->in_scheduler_callback);
}

void qlinq_stream_set_bridge_hooks(qlinq_stream_t *stream,
                                   qlinq_track_end_cb_t track_end_cb,
                                   qlinq_pre_disconnect_cb_t pre_disconnect_cb,
                                   void *user_data) {
  if (!stream)
    return;
  stream->track_end_callback = track_end_cb;
  stream->pre_disconnect_callback = pre_disconnect_cb;
  stream->bridge_hook_user_data = user_data;
}

bool qlinq_stream_recovery_settled(const qlinq_stream_t *stream,
                                   uint32_t peer_id_val, uint64_t group_id,
                                   uint64_t object_id) {
  if (!stream || !stream->endpoint || !stream->endpoint->transport)
    return false;
  const transport_t *tp = stream->endpoint->transport;
  const transport_conn_t *conn = NULL;
  for (const qlinq_peer_state_t *peer = stream->endpoint->peers; peer;
       peer = peer->next) {
    if (peer->id == peer_id_val) {
      conn = peer->connection;
      break;
    }
  }
  if (!conn)
    return false;
  if (tp->protocol_ops && tp->protocol_ops->is_track_settled)
    return tp->protocol_ops->is_track_settled(tp, conn, &stream->track,
                                              group_id, object_id);
  if (stream->ordered) {
    const qlinq_stream_reorder_t *entry =
        find_stream_reorder((qlinq_stream_t *)stream, (transport_conn_t *)conn);
    if (entry) {
      if (qlinq_reorder_has_pending_through(&entry->reorder, group_id,
                                            object_id) ||
          entry->reorder.awaiting_baseline)
        return false;
      const qlinq_reorder_group_t *head =
          qlinq_reorder_head_const(&entry->reorder);
      if (head->initialized && (head->group_id < group_id ||
                                (head->group_id == group_id &&
                                 !qlinq_reorder_group_past(head, object_id))))
        return false;
    }
  }
  return transport_rx_history_settled_through(tp, conn, &stream->track,
                                              group_id, object_id);
}

bool qlinq_stream_has_active_publisher(const qlinq_stream_t *stream) {
  return stream && conn_is_open(stream->active_sub_conn);
}

size_t qlinq_endpoint_reclaim_closed_streams(qlinq_endpoint_t *endpoint) {
  if (!endpoint_access(endpoint))
    return 0;
  size_t reclaimed = 0;
  qlinq_stream_t **cursor = &endpoint->closed_streams;
  while (*cursor) {
    qlinq_stream_t *s = *cursor;
    if (s->queued_event_refs == 0) {
      *cursor = s->next;
      destroy_stream_reorders(s);
      free(s);
      reclaimed++;
    } else {
      cursor = &s->next;
    }
  }
  return reclaimed;
}

void qlinq_stream_set_end_bound(qlinq_stream_t *stream, uint64_t group_id,
                                uint64_t object_id) {
  if (!stream)
    return;
  stream->has_end_bound = true;
  stream->end_group_id = group_id;
  stream->end_object_id = object_id;
  for (qlinq_stream_reorder_t *entry = stream->reorders; entry;
       entry = entry->next)
    qlinq_reorder_truncate_after(&entry->reorder, group_id, object_id);
}

uint64_t qlinq_stream_reorder_records_dropped(const qlinq_stream_t *stream) {
  return stream ? stream->reorder_records_dropped : 0;
}

qlinq_endpoint_t *
qlinq_open_bridge_endpoint(qlinq_context_t *context,
                           const qlinq_endpoint_config_t *config, bool listener,
                           qlinq_bridge_control_cb_t control_callback,
                           void *user_data) {
  return open_endpoint_internal(context, config, listener, true,
                                control_callback, user_data);
}
