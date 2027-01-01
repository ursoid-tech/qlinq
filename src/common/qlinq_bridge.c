#include "qlinq_bridge.h"
#include "qlinq_internal.h"

#include "transport_publish.h"
#include "transport_scheduler.h"
#include "transport_tracks.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define BRIDGE_DEFAULT_QUEUE_RECORDS 4096U
#define BRIDGE_DEFAULT_QUEUE_BYTES (64U * 1024U * 1024U)
#define BRIDGE_SEND_BATCH 64U

typedef struct bridge_record {
  struct bridge_record *next;
  uint64_t group_id;
  uint64_t timestamp;
  uint64_t playout_expires_ns;
  size_t size;
  bool keyframe;
  bool has_playout_deadline;
  uint8_t priority;
  uint8_t data[];
} bridge_record_t;

typedef struct {
  qlinq_bridge_t *session;

  qlinq_stream_t *upstream_stream;
  qlinq_stream_t *downstream_stream;

  qlinq_stream_config_t upstream_stream_cfg;
  moq_track_id_t upstream_track;
  moq_track_id_t downstream_track;
  qlinq_delivery_t upstream_delivery;
  qlinq_delivery_t downstream_delivery;
  bool upstream_grouped_data;
  bool downstream_grouped_data;
  bool downstream_checkpoint_recovery;
  bool upstream_moq_lite;
  bool downstream_moq_lite;
  uint64_t min_downstream_group_id;
  uint64_t downstream_timescale;
  qlinq_bridge_timing_callback_t timing_callback;
  void *timing_user_data;
  bool subscription_start;
  uint32_t timing_peer_id;

  size_t subscriber_threshold;
  bool eager_subscribe;
  bool propagate_track_end;
  uint64_t record_limit;
  uint64_t receive_record_limit;
  size_t max_queued_records;
  size_t max_queued_bytes;

  bridge_record_t *queue_head;
  bridge_record_t *queue_tail;
  /* conservative minimum: removals may leave an earlier cutoff until the
   * next sweep, but never postpone expiry or scan unlimited full queues */
  uint64_t earliest_expiry_ns;
  size_t queued_records;
  size_t queued_bytes;

  bool upstream_subscribed;
  bool upstream_end_received;
  bool upstream_end_settled;
  bool downstream_finish_sent;
  bool downstream_blocked;
  bool downstream_group_used;
  bool completed;
  uint32_t upstream_end_peer_id;
  uint64_t upstream_end_group_id;
  uint64_t upstream_end_object_id;
  uint64_t next_downstream_object_id;

  size_t queued_unlimited_records;
  uint64_t records_received;
  uint64_t bytes_received;
  uint64_t records_forwarded;
  uint64_t bytes_forwarded;
  uint64_t records_partial;
  uint64_t records_dropped;
  uint64_t records_expired;
  uint64_t upstream_objects_lost;
  uint64_t downstream_backpressure;
  uint64_t upstream_subscriptions;
  uint64_t upstream_unsubscriptions;
  uint64_t track_ends_received;
  uint64_t track_ends_forwarded;
} bridge_track_t;

struct qlinq_bridge {
  pthread_t owner_thread;
  bool failed;
  qlinq_status_t failure_status;
  qlinq_context_t *ctx;
  qlinq_endpoint_t *upstream_ep;
  qlinq_endpoint_t *downstream_ep;
  bool upstream_listen;
  bool downstream_listen;
  bool shutting_down;
  bool service_pending;
  size_t queued_records;
  size_t queued_bytes;
  size_t peak_queued_records;
  size_t peak_queued_bytes;
  size_t track_count;
  bridge_track_t tracks[];
};

static uint64_t add_saturated_u64(uint64_t base, uint64_t delta) {
  return delta > UINT64_MAX - base ? UINT64_MAX : base + delta;
}

static bool bridge_access(const qlinq_bridge_t *bridge) {
  return bridge && pthread_equal(bridge->owner_thread, pthread_self()) &&
         !qlinq_context_in_callback(bridge->ctx);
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

  qlinq_group_policy_t group =
      transport_merge_group_policy(&ep->group_delivery, &ep->group_policy);
  if ((is_upstream && leg->listen && ep->limits.max_connections > 1) ||
      !qlinq_validate_stream_config(st, &ep->repair_policy, &group,
                                    !is_upstream) ||
      (ep->protocol == QLINQ_PROTOCOL_MOQ_LITE_07 &&
       ((st->delivery != QLINQ_DELIVERY_RELIABLE &&
         st->delivery != QLINQ_DELIVERY_DATAGRAM) ||
        st->group_policy.present != 0)) ||
      (st->route_policy.enabled && ep->group_delivery.enabled) ||
      (!is_upstream &&
       !transport_scheduler_allows_delivery(ep->scheduler_ops, st->delivery)))
    return false;

  if (ep->group_delivery.enabled) {
    if (st->delivery == QLINQ_DELIVERY_RELIABLE)
      return false;
    if (is_upstream) {
      if (leg->listen || ep->group_delivery.group_address != NULL ||
          ep->group_delivery.port != 0)
        return false;
    } else {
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

static void clear_queue(bridge_track_t *bridge) {
  while (bridge->queue_head) {
    bridge_record_t *node = bridge->queue_head;
    bridge->queue_head = node->next;
    free(node);
  }
  bridge->queue_tail = NULL;
  bridge->session->queued_records -= bridge->queued_records;
  bridge->session->queued_bytes -= bridge->queued_bytes;
  bridge->queued_records = 0;
  bridge->queued_unlimited_records = 0;
  bridge->queued_bytes = 0;
  bridge->earliest_expiry_ns = 0;
}

static uint64_t bridge_now_ns(const bridge_track_t *bridge) {
  transport_t *down_tp =
      qlinq_endpoint_transport(bridge->session->downstream_ep);
  return down_tp ? transport_now_ns(down_tp) : transport_get_monotonic_ns();
}

static void pop_queue_head(bridge_track_t *bridge) {
  bridge_record_t *node = bridge->queue_head;
  bridge->queue_head = node->next;
  if (!bridge->queue_head) {
    bridge->queue_tail = NULL;
    bridge->earliest_expiry_ns = 0;
  }
  bridge->queued_records--;
  bridge->session->queued_records--;
  if (!node->has_playout_deadline)
    bridge->queued_unlimited_records--;
  bridge->queued_bytes -= node->size;
  bridge->session->queued_bytes -= node->size;
  free(node);
}

static void expire_queue_head(bridge_track_t *bridge) {
  transport_t *tp = qlinq_endpoint_transport(bridge->session->downstream_ep);
  if (tp && transport_publish_retire_frame(tp, &bridge->downstream_track,
                                           bridge->queue_head->group_id,
                                           bridge->next_downstream_object_id))
    bridge->next_downstream_object_id++;
  pop_queue_head(bridge);
  bridge->records_expired++;
  bridge->session->service_pending = true;
}

static size_t sweep_expired_queue(bridge_track_t *bridge, uint64_t now_ns) {
  if (!bridge->earliest_expiry_ns || now_ns < bridge->earliest_expiry_ns)
    return 0;
  bridge->earliest_expiry_ns = 0;
  size_t swept = 0;
  bridge_record_t **cursor = &bridge->queue_head;
  bridge_record_t *prev = NULL;
  while (*cursor) {
    bridge_record_t *node = *cursor;
    if (node->has_playout_deadline && now_ns >= node->playout_expires_ns) {
      if (node == bridge->queue_head) {
        transport_t *tp =
            qlinq_endpoint_transport(bridge->session->downstream_ep);
        if (tp && transport_publish_retire_frame(
                      tp, &bridge->downstream_track, node->group_id,
                      bridge->next_downstream_object_id))
          bridge->next_downstream_object_id++;
      }
      *cursor = node->next;
      bridge->queued_records--;
      bridge->session->queued_records--;
      bridge->queued_bytes -= node->size;
      bridge->session->queued_bytes -= node->size;
      bridge->records_expired++;
      free(node);
      swept++;
      continue;
    }
    if (node->has_playout_deadline &&
        (!bridge->earliest_expiry_ns ||
         node->playout_expires_ns < bridge->earliest_expiry_ns))
      bridge->earliest_expiry_ns = node->playout_expires_ns;
    prev = node;
    cursor = &node->next;
  }
  bridge->queue_tail = prev;
  return swept;
}

static size_t downstream_subscriber_count(const bridge_track_t *bridge) {
  transport_t *tp = qlinq_endpoint_transport(bridge->session->downstream_ep);
  transport_track_stats_t stats = {0};
  if (!tp || !transport_get_track_stats(tp, &bridge->downstream_track, &stats))
    return 0;
  return stats.subscribers;
}

static bool ignored_after_one_shot_end(const bridge_track_t *bridge,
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

static void maybe_latch_upstream_end(bridge_track_t *bridge) {
  if (bridge->upstream_end_settled || !bridge->upstream_end_received ||
      !bridge->upstream_stream)
    return;
  if (qlinq_stream_recovery_settled(
          bridge->upstream_stream, bridge->upstream_end_peer_id,
          bridge->upstream_end_group_id, bridge->upstream_end_object_id))
    bridge->upstream_end_settled = true;
}

static bool enqueue_record(bridge_track_t *bridge, uint64_t group_id,
                           uint64_t timestamp, const uint8_t *data, size_t size,
                           bool keyframe, uint8_t priority,
                           bool has_playout_deadline,
                           uint64_t playout_expires_ns) {
  /* queued records without an upstream deadline can still expire under the
   * downstream repair policy. keep replacements for those records */
  if (bridge->record_limit &&
      bridge->queued_unlimited_records >=
          bridge->record_limit - bridge->records_forwarded) {
    transport_t *tp = qlinq_endpoint_transport(bridge->session->downstream_ep);
    transport_track_profile_t profile =
        transport_get_track_profile(tp, &bridge->downstream_track);
    if (!profile.policy.enabled || !profile.policy.max_object_age_ms)
      return true;
  }

  if ((bridge->upstream_grouped_data && size == 0) ||
      (bridge->downstream_grouped_data &&
       size > TRANSPORT_MAX_FEC_RECORD_SIZE)) {
    bridge->session->failed = true;
    bridge->session->failure_status = QLINQ_STATUS_INVALID;
    return false;
  }

  transport_t *up_tp = qlinq_endpoint_transport(bridge->session->upstream_ep);
  uint64_t now_ns =
      up_tp ? transport_now_ns(up_tp) : transport_get_monotonic_ns();
  if (has_playout_deadline && now_ns >= playout_expires_ns) {
    bridge->records_received++;
    bridge->bytes_received += size;
    bridge->records_expired++;
    bridge->session->service_pending = true;
    return true;
  }

  if (bridge->queued_records >= bridge->max_queued_records ||
      size > bridge->max_queued_bytes - bridge->queued_bytes)
    (void)sweep_expired_queue(bridge, now_ns);

  size_t alloc_size = sizeof(bridge_record_t) + size;
  if (size > SIZE_MAX - sizeof(bridge_record_t) ||
      bridge->queued_records >= bridge->max_queued_records ||
      size > bridge->max_queued_bytes - bridge->queued_bytes) {
    bridge->records_dropped++;
    if (bridge->upstream_delivery == QLINQ_DELIVERY_DATAGRAM)
      return true;
    bridge->session->failed = true;
    bridge->session->failure_status = QLINQ_STATUS_RESOURCE_LIMIT;
    return false;
  }

  bridge_record_t *node = malloc(alloc_size);
  if (!node) {
    if (bridge->upstream_delivery == QLINQ_DELIVERY_DATAGRAM) {
      bridge->records_dropped++;
      return true;
    }
    bridge->session->failed = true;
    bridge->session->failure_status = QLINQ_STATUS_NO_MEMORY;
    return false;
  }

  node->next = NULL;
  node->group_id = group_id;
  node->timestamp = timestamp;
  node->playout_expires_ns = has_playout_deadline ? playout_expires_ns : 0;
  node->size = size;
  node->keyframe = keyframe;
  node->has_playout_deadline = has_playout_deadline;
  node->priority = priority;
  if (size != 0)
    memcpy(node->data, data, size);

  if (bridge->queue_tail)
    bridge->queue_tail->next = node;
  else
    bridge->queue_head = node;
  bridge->queue_tail = node;
  if (has_playout_deadline && (!bridge->earliest_expiry_ns ||
                               playout_expires_ns < bridge->earliest_expiry_ns))
    bridge->earliest_expiry_ns = playout_expires_ns;

  bridge->queued_records++;
  if (!node->has_playout_deadline)
    bridge->queued_unlimited_records++;
  bridge->queued_bytes += size;
  qlinq_bridge_t *session = bridge->session;
  session->queued_records++;
  session->queued_bytes += size;
  if (session->queued_records > session->peak_queued_records)
    session->peak_queued_records = session->queued_records;
  if (session->queued_bytes > session->peak_queued_bytes)
    session->peak_queued_bytes = session->queued_bytes;

  bridge->records_received++;
  bridge->bytes_received += size;
  bridge->session->service_pending = true;
  return true;
}

static bridge_track_t *find_bridge_track(qlinq_bridge_t *session,
                                         const qlinq_event_t *event) {
  if (!event->stream)
    return NULL;
  bool upstream = event->endpoint == session->upstream_ep;
  for (size_t i = 0; i < session->track_count; ++i) {
    bridge_track_t *track = &session->tracks[i];
    if (event->stream ==
        (upstream ? track->upstream_stream : track->downstream_stream))
      return track;
  }
  return NULL;
}

static bool bridge_on_record(void *user_data, const qlinq_event_t *ev) {
  qlinq_bridge_t *session = user_data;
  if (session->failed || session->shutting_down)
    return true;
  bridge_track_t *track = find_bridge_track(session, ev);
  if (!track)
    return true;
  if ((track->record_limit != 0 &&
       track->records_forwarded >= track->record_limit) ||
      (track->receive_record_limit != 0 &&
       track->records_received >= track->receive_record_limit))
    return true;

  if (ignored_after_one_shot_end(track, ev->record.group_id,
                                 ev->record.sequence))
    return true;
  qlinq_bridge_timing_t timing = {.group_id = ev->record.group_id};
  if (track->downstream_timescale) {
    if (track->timing_callback) {
      bool start =
          track->subscription_start || ev->peer_id != track->timing_peer_id;
      track->subscription_start = false;
      track->timing_peer_id = ev->peer_id;
      qlinq_status_t rc =
          track->timing_callback(track->timing_user_data, ev, start, &timing);
      if (rc == QLINQ_STATUS_AGAIN) {
        track->records_received++;
        track->bytes_received += ev->record.size;
        track->records_dropped++;
        track->session->service_pending = true;
        return true;
      }
      if (rc != QLINQ_STATUS_OK) {
        track->session->failed = true;
        track->session->failure_status = rc;
        return false;
      }
    } else if (ev->record.moq_timescale == track->downstream_timescale) {
      timing.timestamp = ev->record.moq_timestamp;
    } else {
      track->session->failed = true;
      track->session->failure_status = QLINQ_STATUS_INVALID;
      return false;
    }
  }
  if (!enqueue_record(track, timing.group_id, timing.timestamp, ev->record.data,
                      ev->record.size, ev->record.keyframe, ev->record.priority,
                      ev->record.has_playout_deadline,
                      ev->record.playout_expires_ns))
    return false;
  maybe_latch_upstream_end(track);
  return true;
}

static void bridge_on_track_end(void *user_data, uint64_t group_id,
                                uint64_t object_id, uint32_t peer_id) {
  bridge_track_t *bridge = user_data;
  if (!bridge || bridge->session->shutting_down)
    return;
  if (bridge->propagate_track_end &&
      (bridge->upstream_end_received || bridge->upstream_end_settled))
    return;
  bridge->track_ends_received++;
  bridge->upstream_end_received = true;
  bridge->upstream_end_peer_id = peer_id;
  bridge->upstream_end_group_id = group_id;
  bridge->upstream_end_object_id = object_id;
  if (bridge->propagate_track_end && bridge->upstream_stream)
    qlinq_stream_set_end_bound(bridge->upstream_stream, group_id, object_id);
  if (!bridge->session->failed)
    maybe_latch_upstream_end(bridge);
  bridge->session->service_pending = true;
}

static void bridge_on_pre_disconnect(void *user_data, uint32_t peer_id) {
  (void)peer_id;
  bridge_track_t *bridge = user_data;
  if (bridge && !bridge->session->shutting_down && !bridge->session->failed)
    maybe_latch_upstream_end(bridge);
}

static void refresh_upstream_subscription(bridge_track_t *bridge) {
  bool subscribed = qlinq_stream_has_active_publisher(bridge->upstream_stream);
  if (subscribed && !bridge->upstream_subscribed) {
    bridge->upstream_subscriptions++;
    bridge->session->service_pending = true;
  }
  bridge->upstream_subscribed = subscribed;
}

static bool close_upstream_stream(bridge_track_t *bridge, bool count_unsub) {
  if (!bridge->upstream_stream)
    return true;
  /* A retry may have admitted SUBSCRIBE since the last reconciliation. */
  refresh_upstream_subscription(bridge);
  /* Terminal streams must not fail over while UNSUBSCRIBE waits for admission.
   */
  if (bridge->completed ||
      (bridge->propagate_track_end && bridge->upstream_end_settled))
    qlinq_stream_stop_subscription(bridge->upstream_stream);
  count_unsub = count_unsub && bridge->upstream_subscribed;
  if (count_unsub) {
    transport_t *up = qlinq_endpoint_transport(bridge->session->upstream_ep);
    if (up && !transport_unsubscribe(up, bridge->upstream_track))
      return false;
  }
  qlinq_stream_stats_t st = {0};
  if (qlinq_stream_get_stats(bridge->upstream_stream, &st))
    bridge->upstream_objects_lost =
        add_saturated_u64(bridge->upstream_objects_lost, st.objects_lost);
  bridge->records_dropped +=
      qlinq_stream_reorder_records_dropped(bridge->upstream_stream);
  qlinq_stream_set_bridge_hooks(bridge->upstream_stream, NULL, NULL, NULL);
  qlinq_stream_close(bridge->upstream_stream);
  bridge->upstream_stream = NULL;
  bridge->upstream_subscribed = false;
  if (count_unsub)
    bridge->upstream_unsubscriptions++;
  bridge->session->service_pending = true;
  return true;
}

static void open_upstream_stream(bridge_track_t *bridge) {
  bridge->subscription_start = true;
  bridge->upstream_stream = qlinq_subscribe(bridge->session->upstream_ep,
                                            &bridge->upstream_stream_cfg);
  /* Wire backpressure leaves a live stream with a pending subscription. */
  if (!bridge->upstream_stream) {
    bridge->session->failed = true;
    bridge->session->failure_status =
        qlinq_context_last_status(bridge->session->ctx);
    return;
  }
  qlinq_stream_set_bridge_hooks(bridge->upstream_stream, bridge_on_track_end,
                                bridge_on_pre_disconnect, bridge);
}

static void reconcile_subscriptions(bridge_track_t *bridge) {
  if (!bridge->session->upstream_ep || !bridge->session->downstream_ep ||
      bridge->session->shutting_down || bridge->session->failed)
    return;

  if (bridge->completed) {
    close_upstream_stream(bridge, true);
    return;
  }

  if (!qlinq_endpoint_has_ready_peer(bridge->session->upstream_ep)) {
    maybe_latch_upstream_end(bridge);
    if (bridge->propagate_track_end && bridge->upstream_end_received &&
        !bridge->upstream_end_settled && bridge->upstream_end_peer_id != 0)
      return;
    close_upstream_stream(bridge, false);
    return;
  }

  bool settling_end = bridge->propagate_track_end &&
                      bridge->upstream_end_received &&
                      !bridge->upstream_end_settled;
  bool finished_one_shot =
      bridge->propagate_track_end && bridge->upstream_end_settled;

  if (bridge->eager_subscribe) {
    if (finished_one_shot) {
      close_upstream_stream(bridge, true);
    } else if (!bridge->upstream_stream) {
      open_upstream_stream(bridge);
    }
  } else {
    size_t subs = downstream_subscriber_count(bridge);
    if (!bridge->upstream_stream && !finished_one_shot &&
        subs >= bridge->subscriber_threshold) {
      bridge->upstream_end_received = false;
      bridge->upstream_end_settled = false;
      bridge->upstream_end_peer_id = 0;
      open_upstream_stream(bridge);
    } else if (bridge->upstream_stream && !settling_end &&
               (finished_one_shot || subs == 0 ||
                (!qlinq_stream_has_active_publisher(bridge->upstream_stream) &&
                 subs < bridge->subscriber_threshold))) {
      if (close_upstream_stream(bridge, true) && !bridge->propagate_track_end) {
        bridge->upstream_end_received = false;
        bridge->upstream_end_settled = false;
        bridge->upstream_end_peer_id = 0;
      }
    }
  }

  refresh_upstream_subscription(bridge);
}

static void bridge_on_downstream_control(void *user_data,
                                         const qlinq_event_t *event) {
  qlinq_bridge_t *session = user_data;
  if (session->shutting_down)
    return;
  bridge_track_t *track = find_bridge_track(session, event);
  if (!track)
    return;
  if (event->type == QLINQ_EVENT_KEYFRAME_REQUESTED) {
    if (qlinq_stream_has_active_publisher(track->upstream_stream) &&
        transport_request_keyframe(
            qlinq_endpoint_transport(track->session->upstream_ep),
            track->upstream_track))
      track->session->service_pending = true;
  } else {
    if ((event->type == QLINQ_EVENT_SUBSCRIBER_JOINED ||
         event->type == QLINQ_EVENT_SUBSCRIBER_LEFT) &&
        track->downstream_moq_lite &&
        track->downstream_delivery == QLINQ_DELIVERY_RELIABLE &&
        track->downstream_group_used &&
        (!track->downstream_timescale ||
         downstream_subscriber_count(track) == 0)) {
      track->min_downstream_group_id++;
      track->downstream_group_used = false;
    }
    if (event->type == QLINQ_EVENT_SUBSCRIBER_JOINED &&
        track->queued_records != 0 && downstream_subscriber_count(track) != 0) {
      track->downstream_blocked = false;
      track->session->service_pending = true;
    }
    reconcile_subscriptions(track);
  }
}

static void process_track_event(bridge_track_t *bridge,
                                const qlinq_event_t *ev) {
  switch (ev->type) {
  case QLINQ_EVENT_PEER_READY:
    reconcile_subscriptions(bridge);
    break;
  case QLINQ_EVENT_PEER_REJECTED:
    if ((ev->endpoint == bridge->session->upstream_ep &&
         !bridge->session->upstream_listen) ||
        (ev->endpoint == bridge->session->downstream_ep &&
         !bridge->session->downstream_listen)) {
      bridge->session->failed = true;
      bridge->session->failure_status = QLINQ_STATUS_STATE;
    }
    break;
  case QLINQ_EVENT_PEER_DISCONNECTED:
    if (ev->endpoint == bridge->session->upstream_ep) {
      maybe_latch_upstream_end(bridge);
      if (ev->peer_id != 0 && ev->peer_id == bridge->upstream_end_peer_id) {
        bridge->upstream_end_peer_id = 0;
        if (bridge->propagate_track_end && bridge->upstream_end_received &&
            !bridge->upstream_end_settled && !bridge->completed &&
            !bridge->session->failed) {
          bridge->session->failed = true;
          bridge->session->failure_status = QLINQ_STATUS_IO;
          close_upstream_stream(bridge, false);
          break;
        }
      }
    } else if (ev->endpoint == bridge->session->downstream_ep &&
               bridge->downstream_moq_lite &&
               bridge->downstream_delivery == QLINQ_DELIVERY_RELIABLE &&
               bridge->downstream_group_used &&
               (!bridge->downstream_timescale ||
                downstream_subscriber_count(bridge) == 0)) {
      bridge->min_downstream_group_id++;
      bridge->downstream_group_used = false;
    }
    reconcile_subscriptions(bridge);
    break;
  case QLINQ_EVENT_ERROR:
    if (!bridge->session->failed) {
      bridge->session->failed = true;
      bridge->session->failure_status =
          ev->status != QLINQ_STATUS_OK ? ev->status : QLINQ_STATUS_STATE;
    }
    break;
  default:
    break;
  }
}

static void process_events(qlinq_bridge_t *session) {
  qlinq_event_t ev;
  while (qlinq_next_event(session->ctx, &ev)) {
    if (!session->shutting_down)
      for (size_t i = 0; i < session->track_count; ++i)
        process_track_event(&session->tracks[i], &ev);
    qlinq_event_release(&ev);
  }
  qlinq_endpoint_reclaim_closed_streams(session->upstream_ep);
}

static void drain_forwarding_queue(bridge_track_t *bridge) {
  bridge->downstream_blocked = false;
  if (!bridge->downstream_stream || bridge->session->failed)
    return;

  transport_t *down_tp =
      qlinq_endpoint_transport(bridge->session->downstream_ep);
  uint64_t now_ns =
      down_tp ? transport_now_ns(down_tp) : transport_get_monotonic_ns();
  while (bridge->queue_head && bridge->queue_head->has_playout_deadline &&
         now_ns >= bridge->queue_head->playout_expires_ns) {
    expire_queue_head(bridge);
  }

  if (bridge->queued_records == 0)
    return;

  if (downstream_subscriber_count(bridge) == 0) {
    bridge->downstream_blocked = true;
    return;
  }

  uint64_t down_max_age_us = 0;
  if (down_tp && bridge->downstream_delivery != QLINQ_DELIVERY_RELIABLE) {
    transport_track_profile_t down_profile =
        transport_get_track_profile(down_tp, &bridge->downstream_track);
    if (down_profile.policy.enabled &&
        down_profile.policy.max_object_age_ms != 0)
      down_max_age_us =
          (uint64_t)down_profile.policy.max_object_age_ms * UINT64_C(1000);
  }

  for (size_t sent = 0; sent < BRIDGE_SEND_BATCH && bridge->queue_head;
       sent++) {
    bridge_record_t *node = bridge->queue_head;
    if (node->has_playout_deadline) {
      now_ns =
          down_tp ? transport_now_ns(down_tp) : transport_get_monotonic_ns();
      if (now_ns >= node->playout_expires_ns) {
        expire_queue_head(bridge);
        continue;
      }
    }

    uint64_t send_group_id = node->group_id;
    if (bridge->downstream_moq_lite &&
        bridge->downstream_delivery == QLINQ_DELIVERY_RELIABLE) {
      if (bridge->downstream_timescale) {
        /* A subscriber that missed a group's start must wait for a real
         * boundary. Never rewrite a timestamp to manufacture a new group. */
        if (send_group_id < bridge->min_downstream_group_id ||
            ((!bridge->downstream_group_used ||
              send_group_id != bridge->min_downstream_group_id) &&
             node->timestamp != send_group_id)) {
          pop_queue_head(bridge);
          bridge->records_dropped++;
          continue;
        }
      } else if (send_group_id < bridge->min_downstream_group_id) {
        send_group_id = bridge->min_downstream_group_id;
      }
    }
    /* Lite groups arrive independently. v2 FEC streams require monotonically
     * non-decreasing group IDs across all content types. */
    if (bridge->upstream_moq_lite && !bridge->downstream_moq_lite &&
        (bridge->downstream_grouped_data ||
         bridge->downstream_delivery == QLINQ_DELIVERY_RATELESS ||
         bridge->downstream_delivery == QLINQ_DELIVERY_FIXEDRATE))
      send_group_id = bridge->next_downstream_object_id;
    qlinq_record_t rec = {.group_id = send_group_id,
                          .moq_timestamp = node->timestamp,
                          .sequence = bridge->next_downstream_object_id,
                          .data = node->data,
                          .size = node->size,
                          .keyframe = node->keyframe,
                          .priority = node->priority};
    uint64_t cutoff_ns =
        node->has_playout_deadline ? node->playout_expires_ns : 0;
    if (node->has_playout_deadline && !bridge->downstream_moq_lite &&
        bridge->downstream_delivery != QLINQ_DELIVERY_RELIABLE) {
      if (down_max_age_us) {
        uint64_t local_cutoff =
            add_saturated_u64(now_ns, down_max_age_us * UINT64_C(1000));
        if (local_cutoff < cutoff_ns)
          cutoff_ns = local_cutoff;
      }
      rec.deadline_mode = QLINQ_DEADLINE_FINITE;
      /* FINITE marks the override; internal admission uses cutoff_ns directly
       */
      rec.deadline_budget_us = 1;
    }

    transport_publication_attempt_t attempt = {0};
    qlinq_send_result_t res = qlinq_stream_send_cutoff(
        bridge->downstream_stream, &rec, cutoff_ns, &attempt);

    if (res == QLINQ_SEND_WOULD_BLOCK && attempt.terminal &&
        !attempt.retryable) {
      expire_queue_head(bridge);
      continue;
    }
    if (res == QLINQ_SEND_NO_SUBSCRIBERS &&
        downstream_subscriber_count(bridge) > 0) {
      /* active subscribers filtered this position; do not stall later groups */
      pop_queue_head(bridge);
      bridge->records_dropped++;
      bridge->session->service_pending = true;
      continue;
    }
    if (res == QLINQ_SEND_WOULD_BLOCK || res == QLINQ_SEND_NO_SUBSCRIBERS) {
      if (res == QLINQ_SEND_WOULD_BLOCK)
        bridge->downstream_backpressure++;
      bridge->downstream_blocked = true;
      bridge->session->service_pending = true;
      break;
    }
    /* expired grouped blocks and aborted subblock frames retire with PARTIAL */
    if (res == QLINQ_SEND_PARTIAL && attempt.terminal) {
      if (!bridge->downstream_grouped_data)
        bridge->next_downstream_object_id++;
      expire_queue_head(bridge);
      continue;
    }
    bool lossless_downstream =
        bridge->downstream_delivery == QLINQ_DELIVERY_RELIABLE ||
        (bridge->downstream_checkpoint_recovery &&
         !node->has_playout_deadline && down_max_age_us == 0);
    if ((res == QLINQ_SEND_PARTIAL && lossless_downstream) ||
        (res != QLINQ_SEND_SENT && res != QLINQ_SEND_BUFFERED &&
         res != QLINQ_SEND_PARTIAL)) {
      bridge->session->failed = true;
      bridge->session->failure_status = QLINQ_STATUS_IO;
      return;
    }
    if (res == QLINQ_SEND_PARTIAL)
      bridge->records_partial++;

    if (bridge->downstream_moq_lite &&
        bridge->downstream_delivery == QLINQ_DELIVERY_RELIABLE) {
      if (rec.group_id > bridge->min_downstream_group_id)
        bridge->min_downstream_group_id = rec.group_id;
      bridge->downstream_group_used = true;
    }
    bridge->next_downstream_object_id++;
    bridge->records_forwarded++;
    bridge->bytes_forwarded += node->size;
    pop_queue_head(bridge);
    bridge->session->service_pending = true;
    if (bridge->record_limit &&
        bridge->records_forwarded >= bridge->record_limit) {
      bridge->records_dropped += bridge->queued_records;
      clear_queue(bridge);
      break;
    }
  }
}

static void maybe_complete_downstream(bridge_track_t *bridge) {
  if (bridge->session->failed || bridge->completed ||
      bridge->downstream_finish_sent || bridge->queued_records != 0 ||
      !bridge->downstream_stream)
    return;

  maybe_latch_upstream_end(bridge);
  bool limit_reached = bridge->record_limit != 0 &&
                       bridge->records_forwarded >= bridge->record_limit;
  limit_reached |= bridge->receive_record_limit != 0 &&
                   bridge->records_received >= bridge->receive_record_limit;
  bool end_settled =
      bridge->propagate_track_end && bridge->upstream_end_settled;
  if (!limit_reached && !end_settled)
    return;

  transport_t *down_tp =
      qlinq_endpoint_transport(bridge->session->downstream_ep);
  transport_track_profile_t profile =
      transport_get_track_profile(down_tp, &bridge->downstream_track);
  bool ok = true;
  if (profile.checkpoint_recovery || bridge->downstream_moq_lite) {
    if (profile.checkpoint_recovery && bridge->propagate_track_end &&
        bridge->records_forwarded == 0 &&
        !transport_track_has_checkpoint_subscribers(down_tp,
                                                    bridge->downstream_track))
      return;
    ok = transport_finish_track(down_tp, bridge->downstream_track);
    if (ok)
      bridge->track_ends_forwarded++;
  } else if (profile.grouped_records) {
    uint64_t final_obj = 0;
    bool has_objs = false;
    ok = transport_publish_finish_grouped(down_tp, &bridge->downstream_track,
                                          &final_obj, &has_objs);
  } else {
    ok =
        qlinq_endpoint_flush(bridge->session->downstream_ep) == QLINQ_STATUS_OK;
  }

  if (!ok)
    return;

  bridge->downstream_finish_sent = true;
  bridge->completed = true;
  close_upstream_stream(bridge, true);
  bridge->session->service_pending = true;
}

static bool configure_track(bridge_track_t *track, qlinq_bridge_t *session,
                            const qlinq_bridge_config_t *config) {
  if (!validate_leg(&config->upstream, true) ||
      !validate_leg(&config->downstream, false) ||
      (config->timing_callback && !config->downstream.stream.moq_timescale) ||
      (config->downstream.stream.moq_timescale &&
       (config->downstream.endpoint.protocol != QLINQ_PROTOCOL_MOQ_LITE_07 ||
        (!config->timing_callback &&
         config->upstream.endpoint.protocol != QLINQ_PROTOCOL_MOQ_LITE_07)))) {
    return false;
  }
  track->session = session;
  track->upstream_moq_lite =
      config->upstream.endpoint.protocol == QLINQ_PROTOCOL_MOQ_LITE_07;
  track->downstream_moq_lite =
      config->downstream.endpoint.protocol == QLINQ_PROTOCOL_MOQ_LITE_07;
  track->upstream_delivery = config->upstream.stream.delivery;
  track->downstream_delivery = config->downstream.stream.delivery;
  track->upstream_stream_cfg = config->upstream.stream;
  track->upstream_stream_cfg.ordered_delivery =
      !track->upstream_moq_lite && config->ordered_fec_data;
  track->upstream_stream_cfg.single_publisher = true;

  qlinq_stream_to_track(&config->upstream.stream, &track->upstream_track);
  track->upstream_stream_cfg.name = track->upstream_track.name;
  qlinq_stream_to_track(&config->downstream.stream, &track->downstream_track);
  track->upstream_grouped_data =
      transport_track_profile(&track->upstream_track).grouped_records;
  transport_track_profile_t down_prof =
      transport_track_profile(&track->downstream_track);
  track->downstream_grouped_data = down_prof.grouped_records;
  track->downstream_checkpoint_recovery = down_prof.checkpoint_recovery;

  track->downstream_timescale = config->downstream.stream.moq_timescale;
  track->timing_callback = config->timing_callback;
  track->timing_user_data = config->timing_user_data;
  track->eager_subscribe = config->eager_subscribe;
  track->subscriber_threshold = config->min_downstream_subscribers
                                    ? config->min_downstream_subscribers
                                    : 1U;
  track->propagate_track_end = config->propagate_track_end;
  track->record_limit = config->record_limit;
  track->receive_record_limit = config->receive_record_limit;
  track->max_queued_records = config->max_queued_records
                                  ? config->max_queued_records
                                  : BRIDGE_DEFAULT_QUEUE_RECORDS;
  track->max_queued_bytes = config->max_queued_bytes
                                ? config->max_queued_bytes
                                : BRIDGE_DEFAULT_QUEUE_BYTES;

  return true;
}

qlinq_bridge_t *qlinq_bridge_open(const qlinq_bridge_config_t *config) {
  if (!config ||
      (config->additional_track_count && !config->additional_tracks) ||
      config->additional_track_count >= TRANSPORT_HARD_MAX_SUBSCRIPTIONS) {
    errno = EINVAL;
    return NULL;
  }
  size_t count = 1 + config->additional_track_count;
  qlinq_bridge_t *bridge =
      calloc(1, sizeof(*bridge) + count * sizeof(bridge_track_t));
  if (!bridge)
    return NULL;
  bridge->owner_thread = pthread_self();
  bridge->track_count = count;
  bridge->upstream_listen = config->upstream.listen;
  bridge->downstream_listen = config->downstream.listen;
  qlinq_bridge_config_t route = *config;
  for (size_t i = 0; i < count; ++i) {
    if (i) {
      const qlinq_bridge_track_config_t *extra =
          &config->additional_tracks[i - 1];
      route.upstream.stream = extra->upstream;
      route.downstream.stream = extra->downstream;
      route.timing_callback = extra->timing_callback;
      route.timing_user_data = extra->timing_user_data;
    }
    if (!configure_track(&bridge->tracks[i], bridge, &route)) {
      errno = EINVAL;
      goto fail;
    }
    for (size_t j = 0; j < i; ++j) {
      const bridge_track_t *other = &bridge->tracks[j];
      if (!strcmp(route.upstream.stream.name, other->upstream_track.name) ||
          !strcmp(route.downstream.stream.name, other->downstream_track.name)) {
        errno = EINVAL;
        goto fail;
      }
    }
  }

  qlinq_context_config_t qcfg = {.log_callback = config->log_callback,
                                 .log_user_data = config->log_user_data,
                                 .record_callback = bridge_on_record,
                                 .record_user_data = bridge};
  bridge->ctx = qlinq_context_create(&qcfg);
  if (!bridge->ctx)
    goto fail;

  qlinq_endpoint_config_t down_cfg = config->downstream.endpoint;
  down_cfg.reconnect_enabled =
      !config->downstream.listen && down_cfg.reconnect_enabled;
  bridge->downstream_ep = qlinq_open_bridge_endpoint(
      bridge->ctx, &down_cfg, config->downstream.listen,
      bridge_on_downstream_control, bridge);
  if (!bridge->downstream_ep)
    goto fail;

  for (size_t i = 0; i < count; ++i) {
    const qlinq_stream_config_t *stream =
        i ? &config->additional_tracks[i - 1].downstream
          : &config->downstream.stream;
    bridge->tracks[i].downstream_stream =
        qlinq_publish(bridge->downstream_ep, stream);
    if (!bridge->tracks[i].downstream_stream)
      goto fail;
  }

  qlinq_endpoint_config_t up_cfg = config->upstream.endpoint;
  up_cfg.reconnect_enabled =
      !config->upstream.listen && up_cfg.reconnect_enabled;
  if (config->upstream.listen && up_cfg.limits.max_connections == 0)
    up_cfg.limits.max_connections = 1;
  bridge->upstream_ep = qlinq_open_bridge_endpoint(
      bridge->ctx, &up_cfg, config->upstream.listen, NULL, NULL);
  if (!bridge->upstream_ep)
    goto fail;

  bridge->service_pending = true;
  return bridge;

fail:
  qlinq_bridge_close(bridge);
  return NULL;
}

/* A failed poll or allocation prevents progress even during shutdown. */
static bool service_poll_failed(qlinq_status_t status) {
  return status == QLINQ_STATUS_IO || status == QLINQ_STATUS_NO_MEMORY;
}

/* Work is bounded per track so a busy video track cannot starve audio. */
static void advance_tracks(qlinq_bridge_t *bridge, bool retry_blocked) {
  for (size_t i = 0; i < bridge->track_count && !bridge->failed; ++i) {
    bridge_track_t *track = &bridge->tracks[i];
    maybe_latch_upstream_end(track);
    reconcile_subscriptions(track);
    uint64_t now = bridge_now_ns(track);
    while (track->queue_head && track->queue_head->has_playout_deadline &&
           now >= track->queue_head->playout_expires_ns)
      expire_queue_head(track);
    if (!track->downstream_blocked || retry_blocked)
      drain_forwarding_queue(track);
    maybe_complete_downstream(track);
  }
}

static int service_wait(qlinq_bridge_t *bridge, int wait_ms) {
  if (bridge->service_pending)
    return 0;
  if (bridge->shutting_down)
    return wait_ms;
  for (size_t i = 0; i < bridge->track_count; ++i) {
    bridge_track_t *track = &bridge->tracks[i];
    if (!track->downstream_blocked && track->queued_records &&
        downstream_subscriber_count(track) &&
        qlinq_stream_is_writable(track->downstream_stream))
      return 0;
    if (!track->queue_head || !track->queue_head->has_playout_deadline)
      continue;
    uint64_t now = bridge_now_ns(track);
    uint64_t expiry = track->queue_head->playout_expires_ns;
    uint64_t remaining = expiry > now ? expiry - now : 0;
    uint64_t ms = remaining / 1000000 + (remaining % 1000000 != 0);
    int expiry_wait_ms = ms > INT_MAX ? INT_MAX : (int)ms;
    if (wait_ms < 0 || expiry_wait_ms < wait_ms)
      wait_ms = expiry_wait_ms;
  }
  return wait_ms;
}

qlinq_status_t qlinq_bridge_service(qlinq_bridge_t *bridge, int timeout_ms) {
  if (!bridge_access(bridge))
    return QLINQ_STATUS_STATE;
  if (timeout_ms < -1)
    return QLINQ_STATUS_INVALID;
  if (!bridge->upstream_ep || !bridge->downstream_ep)
    return QLINQ_STATUS_STATE;
  if (bridge->failed && !bridge->shutting_down)
    return bridge->failure_status;

  process_events(bridge);
  if (!bridge->shutting_down) {
    advance_tracks(bridge, false);
    if (bridge->failed)
      return bridge->failure_status;
  }

  int wait_ms = service_wait(bridge, timeout_ms);
  bridge->service_pending = false;

  qlinq_status_t rc = qlinq_service(bridge->ctx, wait_ms);
  process_events(bridge);
  if (bridge->failed && !bridge->shutting_down)
    return bridge->failure_status;
  if (rc != QLINQ_STATUS_OK &&
      (!bridge->shutting_down || service_poll_failed(rc)))
    return rc;
  if (!bridge->shutting_down)
    advance_tracks(bridge, true);
  if (bridge->service_pending) {
    bridge->service_pending = false;
    qlinq_status_t rc2 = qlinq_service(bridge->ctx, 0);
    process_events(bridge);
    if (bridge->failed && !bridge->shutting_down)
      return bridge->failure_status;
    if (rc2 != QLINQ_STATUS_OK &&
        (!bridge->shutting_down || service_poll_failed(rc2)))
      return rc2;
    if (!bridge->shutting_down) {
      for (size_t i = 0; i < bridge->track_count; ++i) {
        bridge_track_t *track = &bridge->tracks[i];
        if (!track->downstream_blocked && track->queued_records &&
            downstream_subscriber_count(track)) {
          drain_forwarding_queue(track);
          maybe_complete_downstream(track);
        }
      }
    }
  }

  return (bridge->failed && !bridge->shutting_down) ? bridge->failure_status
                                                    : QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_flush(qlinq_bridge_t *bridge) {
  if (!bridge_access(bridge) || !bridge->downstream_ep)
    return QLINQ_STATUS_STATE;
  for (size_t i = 0; i < bridge->track_count; ++i)
    drain_forwarding_queue(&bridge->tracks[i]);
  if (bridge->failed)
    return bridge->failure_status;
  if (bridge->queued_records != 0 ||
      qlinq_endpoint_flush(bridge->downstream_ep) != QLINQ_STATUS_OK)
    return QLINQ_STATUS_AGAIN;
  bridge->service_pending = true;
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_reload_credentials(
    qlinq_bridge_t *bridge, const char *upstream_cert_file,
    const char *upstream_key_file, const char *downstream_cert_file,
    const char *downstream_key_file) {
  if (!bridge_access(bridge) || !bridge->upstream_ep || !bridge->downstream_ep)
    return QLINQ_STATUS_STATE;
  if ((upstream_cert_file == NULL) != (upstream_key_file == NULL) ||
      (downstream_cert_file == NULL) != (downstream_key_file == NULL) ||
      (!upstream_cert_file && !downstream_cert_file))
    return QLINQ_STATUS_INVALID;

  if (!transport_reload_credentials_pair(
          qlinq_endpoint_transport(bridge->upstream_ep), upstream_cert_file,
          upstream_key_file, qlinq_endpoint_transport(bridge->downstream_ep),
          downstream_cert_file, downstream_key_file))
    return QLINQ_STATUS_IO;
  return QLINQ_STATUS_OK;
}

qlinq_status_t qlinq_bridge_shutdown(qlinq_bridge_t *bridge,
                                     const char *reason) {
  if (!bridge_access(bridge) || !bridge->upstream_ep || !bridge->downstream_ep)
    return QLINQ_STATUS_STATE;
  bridge->shutting_down = true;
  (void)qlinq_endpoint_shutdown(bridge->upstream_ep, reason);
  (void)qlinq_endpoint_shutdown(bridge->downstream_ep, reason);
  process_events(bridge);
  qlinq_status_t rc = qlinq_service(bridge->ctx, 0);
  process_events(bridge);
  bridge->service_pending = true;
  return service_poll_failed(rc) ? rc : QLINQ_STATUS_OK;
}

bool qlinq_bridge_is_drained(const qlinq_bridge_t *bridge) {
  if (!bridge_access(bridge) || !bridge->upstream_ep || !bridge->downstream_ep)
    return false;
  return qlinq_endpoint_is_drained(bridge->upstream_ep) &&
         qlinq_endpoint_is_drained(bridge->downstream_ep);
}

bool qlinq_bridge_get_stats(qlinq_bridge_t *bridge,
                            qlinq_bridge_stats_t *stats) {
  if (!bridge_access(bridge) || !stats || !bridge->upstream_ep ||
      !bridge->downstream_ep)
    return false;

  qlinq_endpoint_stats_t up_ep = {0};
  qlinq_endpoint_stats_t down_ep = {0};
  if (!qlinq_endpoint_get_stats(bridge->upstream_ep, &up_ep) ||
      !qlinq_endpoint_get_stats(bridge->downstream_ep, &down_ep))
    return false;

  memset(stats, 0, sizeof(*stats));
  stats->completed = true;
  for (size_t i = 0; i < bridge->track_count; ++i) {
    bridge_track_t *track = &bridge->tracks[i];
    stats->records_received += track->records_received;
    stats->bytes_received += track->bytes_received;
    stats->records_forwarded += track->records_forwarded;
    stats->bytes_forwarded += track->bytes_forwarded;
    stats->records_partial += track->records_partial;
    stats->records_dropped +=
        track->records_dropped +
        qlinq_stream_reorder_records_dropped(track->upstream_stream);
    stats->records_expired += track->records_expired;
    uint64_t live_lost = 0;
    if (track->upstream_stream) {
      qlinq_stream_stats_t up_st = {0};
      if (qlinq_stream_get_stats(track->upstream_stream, &up_st))
        live_lost = up_st.objects_lost;
    }
    stats->upstream_objects_lost = add_saturated_u64(
        stats->upstream_objects_lost,
        add_saturated_u64(track->upstream_objects_lost, live_lost));
    stats->downstream_backpressure += track->downstream_backpressure;
    stats->upstream_subscriptions += track->upstream_subscriptions;
    stats->upstream_unsubscriptions += track->upstream_unsubscriptions;
    stats->track_ends_received += track->track_ends_received;
    stats->track_ends_forwarded += track->track_ends_forwarded;
    stats->downstream_subscribers += downstream_subscriber_count(track);
    stats->upstream_subscribed |= track->upstream_subscribed;
    stats->completed &= track->completed;
  }
  stats->queued_records = bridge->queued_records;
  stats->queued_bytes = bridge->queued_bytes;
  stats->peak_queued_records = bridge->peak_queued_records;
  stats->peak_queued_bytes = bridge->peak_queued_bytes;
  stats->upstream_connections = up_ep.active_connections;
  stats->downstream_connections = down_ep.active_connections;
  stats->upstream = up_ep;
  stats->upstream.records_received = stats->records_received;
  stats->downstream = down_ep;
  return true;
}

void qlinq_bridge_close(qlinq_bridge_t *bridge) {
  if (!bridge)
    return;
  if (!pthread_equal(bridge->owner_thread, pthread_self()) ||
      qlinq_context_in_callback(bridge->ctx))
    return;

  bridge->shutting_down = true;
  for (size_t i = 0; i < bridge->track_count; ++i) {
    bridge_track_t *track = &bridge->tracks[i];
    if (track->upstream_stream)
      qlinq_stream_set_bridge_hooks(track->upstream_stream, NULL, NULL, NULL);
    if (track->session)
      clear_queue(track);
  }
  if (bridge->ctx)
    qlinq_context_destroy(bridge->ctx);
  free(bridge);
}
