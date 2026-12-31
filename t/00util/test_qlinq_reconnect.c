#include "qlinq_fixture.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition, message)                                              \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "qlinq reconnect test failed: %s\n", message);           \
      goto Cleanup;                                                            \
    }                                                                          \
  } while (0)

static int run_reconnect(qlinq_protocol_t protocol, uint16_t port) {
  static const char secret[] = "qlinq-reconnect-secret";
  qlinq_context_t *context = qlinq_context_create(NULL);
  qlinq_endpoint_t *listener = NULL, *replacement = NULL, *client = NULL;
  qlinq_stream_t *publisher = NULL, *replacement_publisher = NULL;
  qlinq_stream_t *subscription = NULL;
  int result = 1;
  CHECK(context, "create context");

  qlinq_endpoint_config_t listener_config =
      qlinq_test_endpoint_config(true, port, secret);
  listener_config.idle_timeout_ms = 500;
  qlinq_endpoint_config_t client_config =
      qlinq_test_endpoint_config(false, port, secret);
  client_config.protocol = listener_config.protocol = protocol;
  client_config.idle_timeout_ms = 500;
  client_config.reconnect_enabled = true;
  client_config.reconnect_initial_delay_ms = 10;
  client_config.reconnect_max_delay_ms = 50;
  listener = qlinq_listen(context, &listener_config);
  client = qlinq_connect(context, &client_config);
  CHECK(listener && client, "create initial endpoints");

  qlinq_stream_config_t stream_config = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA,
      protocol == QLINQ_PROTOCOL_MOQ_LITE_07 ? QLINQ_DELIVERY_RELIABLE
                                             : QLINQ_DELIVERY_FIXEDRATE,
      "api/reconnect");
  publisher = qlinq_publish(listener, &stream_config);
  subscription = qlinq_subscribe(client, &stream_config);
  CHECK(publisher && subscription, "create initial streams");

  bool joined = false, peer_ready = false;
  qlinq_endpoint_stats_t endpoint_stats = {0};
  for (size_t attempt = 0; attempt < 500 && !(joined && peer_ready);
       attempt++) {
    CHECK(qlinq_service(context, 10) >= QLINQ_STATUS_OK,
          "service initial connection");
    qlinq_event_t event;
    while (qlinq_next_event(context, &event)) {
      if (event.type == QLINQ_EVENT_SUBSCRIBER_JOINED &&
          event.stream == publisher)
        joined = true;
      qlinq_event_release(&event);
    }
    if (qlinq_endpoint_get_stats(listener, &endpoint_stats))
      peer_ready = endpoint_stats.active_connections == 1;
  }
  CHECK(joined && peer_ready, "initial peer is ready");

  qlinq_endpoint_close(listener);
  listener = NULL;
  replacement = qlinq_listen(context, &listener_config);
  CHECK(replacement, "restart listener");
  replacement_publisher = qlinq_publish(replacement, &stream_config);
  CHECK(replacement_publisher, "recreate publishing stream");

  bool disconnected_with_reason = false, rejoined = false;
  peer_ready = false;
  for (size_t attempt = 0; attempt < 1000 && !(rejoined && peer_ready);
       attempt++) {
    CHECK(qlinq_service(context, 10) >= QLINQ_STATUS_OK, "service reconnect");
    qlinq_event_t event;
    while (qlinq_next_event(context, &event)) {
      if (event.type == QLINQ_EVENT_PEER_DISCONNECTED &&
          event.endpoint == client && event.disconnect.reason &&
          event.disconnect.reason[0] != '\0')
        disconnected_with_reason = true;
      if (event.type == QLINQ_EVENT_SUBSCRIBER_JOINED &&
          event.stream == replacement_publisher)
        rejoined = true;
      qlinq_event_release(&event);
    }
    if (qlinq_endpoint_get_stats(replacement, &endpoint_stats))
      peer_ready = endpoint_stats.active_connections == 1;
  }
  CHECK(rejoined && disconnected_with_reason,
        "client reconnects and exposes the disconnect cause");
  CHECK(qlinq_endpoint_get_stats(client, &endpoint_stats) &&
            endpoint_stats.reconnect_attempts != 0 &&
            endpoint_stats.reconnect_succeeded != 0,
        "reconnect counters are observable");
  CHECK(peer_ready, "subscription reactivates on the new peer");

  static const char payload[] = "record after reconnect";
  qlinq_record_t record = {.group_id = 7,
                           .sequence = 9,
                           .data = payload,
                           .size = sizeof(payload) - 1U};
  qlinq_send_result_t sent = qlinq_stream_send(replacement_publisher, &record);
  CHECK(qlinq_test_send_ok(sent), "publish after reconnect");
  bool received = false;
  for (size_t attempt = 0; attempt < 500 && !received; attempt++) {
    CHECK(qlinq_service(context, 10) >= QLINQ_STATUS_OK,
          "service post-reconnect record");
    qlinq_event_t event;
    while (qlinq_next_event(context, &event)) {
      if (event.type == QLINQ_EVENT_RECORD && event.stream == subscription &&
          event.record.size == record.size &&
          memcmp(event.record.data, payload, record.size) == 0)
        received = true;
      qlinq_event_release(&event);
    }
  }
  CHECK(received, "exact delivery continues after reconnect");

  result = 0;

Cleanup:
  qlinq_context_destroy(context);
  return result;
}

int main(void) {
  if (run_reconnect(QLINQ_PROTOCOL_V2, 18992) ||
      run_reconnect(QLINQ_PROTOCOL_MOQ_LITE_07, 29482))
    return 1;
  puts("===QLINQ RECONNECT OK===");
  return 0;
}
