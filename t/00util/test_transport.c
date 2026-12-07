/* test_transport.c */

#include "transport_fixture.h"
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  bool connected;
  bool subscribed;
  bool object_received;
  uint8_t received_data[100];
  size_t received_size;
  transport_t *transport;
  int data_subscriptions;
  bool data_a_received;
  bool data_b_received;
  bool checkpoint_subscribed;
  bool checkpoint_unsubscribed;
  size_t checkpoint_objects_received;
  uint64_t catalog_group_id;
  uint64_t catalog_object_id;
  uint8_t catalog_priority;
  uint64_t video_group_id;
  uint64_t video_object_id;
  bool protocol_ready_observed;
  uint32_t connection_id;
  bool disconnected;
  bool disconnect_remote;
  uint64_t disconnect_error;
  char disconnect_reason[128];
  uint64_t log_records;
  uint64_t insecure_warnings;
} test_state_t;

static void record_disconnect(test_state_t *state,
                              const transport_event_t *event) {
  state->disconnected = true;
  state->disconnect_remote = event->disconnect.info.remote;
  state->disconnect_error = event->disconnect.info.error_code;
  snprintf(state->disconnect_reason, sizeof(state->disconnect_reason), "%s",
           event->disconnect.info.reason ? event->disconnect.info.reason : "");
}

static void on_log(void *user_data, const qlinq_log_event_t *event) {
  test_state_t *state = user_data;
  state->log_records++;
  if (event->level == QLINQ_LOG_WARNING &&
      strcmp(event->component, "tls") == 0 &&
      strstr(event->message, "verification is disabled"))
    state->insecure_warnings++;
}

static void record_connection(test_state_t *state, transport_conn_t *conn) {
  transport_conn_stats_t stats;
  if (transport_get_conn_stats(state->transport, conn, &stats)) {
    state->protocol_ready_observed = stats.peer.protocol_ready;
    state->connection_id = transport_get_conn_id(state->transport, conn);
  }
}

static void on_server_event(void *user_data, const transport_event_t *event) {
  test_state_t *state = user_data;
  switch (event->type) {
  case TRANSPORT_EVENT_CONNECTED:
    state->connected = true;
    record_connection(state, event->conn);
    break;
  case TRANSPORT_EVENT_SUBSCRIBE:
    if (event->track_id.type == MOQ_TRACK_TEXT &&
        strcmp(event->track_id.name, "catalog") == 0) {
      /* serialize catalog manifest */
      const char *manifest = "video:fec:video_track\ndata:fec:data_track\n";
      moq_object_t cat_obj = {.track_id = event->track_id,
                              .group_id = UINT64_C(0x12345678abcdef01),
                              .object_id = UINT64_C(0xfedcba9876543210),
                              .data = (const uint8_t *)manifest,
                              .size = strlen(manifest),
                              .is_keyframe = true,
                              .priority = 2};
      transport_publish(state->transport, &cat_obj);
    } else if (event->track_id.type == MOQ_TRACK_VIDEO &&
               strcmp(event->track_id.name, "video_track") == 0) {
      state->subscribed = true;
    } else if ((event->track_id.type == MOQ_TRACK_DATA &&
                (strcmp(event->track_id.name, "data-a") == 0 ||
                 strcmp(event->track_id.name, "data-b") == 0)) ||
               (event->track_id.type == MOQ_TRACK_AUDIO &&
                strcmp(event->track_id.name, "queue-limit") == 0)) {
      state->data_subscriptions++;
    } else if (event->track_id.type == MOQ_TRACK_DATA &&
               strcmp(event->track_id.name, "checkpoint-data") == 0) {
      state->checkpoint_subscribed = true;
    }
    break;
  case TRANSPORT_EVENT_AUTH:
    transport_respond_auth(state->transport, event->conn, true);
    break;
  case TRANSPORT_EVENT_DISCONNECTED:
    record_disconnect(state, event);
    break;
  case TRANSPORT_EVENT_UNSUBSCRIBE:
    if (event->track_id.type == MOQ_TRACK_DATA &&
        strcmp(event->track_id.name, "checkpoint-data") == 0)
      state->checkpoint_unsubscribed = true;
    break;
  default:
    break;
  }
}

static void on_client_event(void *user_data, const transport_event_t *event) {
  test_state_t *state = user_data;
  switch (event->type) {
  case TRANSPORT_EVENT_CONNECTED:
    record_connection(state, event->conn);
    transport_send_auth(state->transport, event->conn,
                        (const uint8_t *)"secret_token_123",
                        strlen("secret_token_123"));
    break;
  case TRANSPORT_EVENT_AUTH_COMPLETE:
    if (event->auth.success) {
      state->connected = true;
    }
    break;
  case TRANSPORT_EVENT_OBJECT:
    if (event->track_id.type == MOQ_TRACK_TEXT &&
        strcmp(event->track_id.name, "catalog") == 0) {
      state->catalog_group_id = event->object.group_id;
      state->catalog_object_id = event->object.object_id;
      state->catalog_priority = event->object.priority;
      char manifest[256];
      if (event->object.size < sizeof(manifest)) {
        memcpy(manifest, event->object.data, event->object.size);
        manifest[event->object.size] = '\0';

        char *line = manifest;
        while (*line) {
          size_t line_len = strcspn(line, "\n");
          if (line_len > 0) {
            char saved_char = line[line_len];
            line[line_len] = '\0';

            char *type_str = line;
            size_t type_len = strcspn(type_str, ":");
            if (type_str[type_len] == ':') {
              type_str[type_len] = '\0';

              char *flags_str = type_str + type_len + 1;
              size_t flags_len = strcspn(flags_str, ":");
              if (flags_str[flags_len] == ':') {
                flags_str[flags_len] = '\0';

                char *name_str = flags_str + flags_len + 1;

                moq_track_id_t disc_track = {0};
                if (strcmp(type_str, "video") == 0) {
                  disc_track.type = MOQ_TRACK_VIDEO;
                } else if (strcmp(type_str, "data") == 0) {
                  disc_track.type = MOQ_TRACK_DATA;
                } else if (strcmp(type_str, "text") == 0) {
                  disc_track.type = MOQ_TRACK_TEXT;
                }

                if (strcmp(flags_str, "fec") == 0) {
                  disc_track.flags = MOQ_TRACK_FLAG_FEC_ENABLED;
                } else if (strcmp(flags_str, "reliable") == 0) {
                  disc_track.flags = MOQ_TRACK_FLAG_RELIABLE;
                }

                strcpy(disc_track.name, name_str);
                printf("client parsed discovered track: type=%s, name=%s\n",
                       type_str, name_str);
                transport_subscribe(state->transport, disc_track);
              }
            }
            line[line_len] = saved_char;
          }
          line += line_len;
          if (*line == '\n') {
            line++;
          }
        }
      }
    } else if (event->track_id.type == MOQ_TRACK_VIDEO &&
               strcmp(event->track_id.name, "video_track") == 0) {
      state->object_received = true;
      state->video_group_id = event->object.group_id;
      state->video_object_id = event->object.object_id;
      state->received_size = event->object.size;
      if (event->object.size < sizeof(state->received_data)) {
        memcpy(state->received_data, event->object.data, event->object.size);
        state->received_data[event->object.size] = '\0';
      }
    } else if (event->track_id.type == MOQ_TRACK_DATA &&
               strcmp(event->track_id.name, "data-a") == 0) {
      state->data_a_received = true;
    } else if (event->track_id.type == MOQ_TRACK_DATA &&
               strcmp(event->track_id.name, "data-b") == 0) {
      state->data_b_received = true;
    } else if (event->track_id.type == MOQ_TRACK_DATA &&
               strcmp(event->track_id.name, "checkpoint-data") == 0) {
      state->checkpoint_objects_received++;
    }
    break;
  case TRANSPORT_EVENT_DISCONNECTED:
    record_disconnect(state, event);
    break;
  default:
    break;
  }
}

int main(void) {
  test_state_t server_state = {0};
  test_state_t client_state = {0};

  transport_config_t rejected_cfg = {0};
  rejected_cfg.ep.bind_addresses[0] = "127.0.0.1";
  rejected_cfg.ep.bind_address_count = 1;
  rejected_cfg.ep.port = 9998;
  rejected_cfg.ep.security.certificate_file = "t/assets/server.crt";
  rejected_cfg.ep.security.private_key_file = "t/assets/server.key";
  rejected_cfg.callback = on_server_event;
  if (transport_create(&rejected_cfg) != NULL) {
    fprintf(stderr,
            "insecure transport was accepted without explicit opt-in\n");
    return 1;
  }
  rejected_cfg.ep.security.allow_insecure_peer = true;
  rejected_cfg.ep.remote_addresses[0] = "127.0.0.1";
  rejected_cfg.ep.remote_address_count = 1;
  rejected_cfg.ep.reconnect_enabled = true;
  rejected_cfg.ep.reconnect_initial_delay_ms =
      TRANSPORT_DEFAULT_RECONNECT_MAX_DELAY_MS + 1U;
  if (transport_create(&rejected_cfg) != NULL) {
    fprintf(stderr, "invalid reconnect backoff configuration was accepted\n");
    return 1;
  }
  rejected_cfg.ep.remote_address_count = 0;
  rejected_cfg.ep.reconnect_enabled = false;
  rejected_cfg.ep.reconnect_initial_delay_ms = 0;
  rejected_cfg.ep.bind_address_count = TRANSPORT_MAX_PATHS + 1;
  if (transport_create(&rejected_cfg) != NULL) {
    fprintf(stderr, "oversized path configuration was accepted\n");
    return 1;
  }

  /* create server and client transport configs */
  transport_config_t server_cfg = transport_test_loopback_config(
      true, 9999, on_server_event, &server_state);
  server_cfg.log_callback = on_log;
  server_cfg.log_user_data = &server_state;

  transport_config_t client_cfg = transport_test_loopback_config(
      false, 9999, on_client_event, &client_state);
  client_cfg.log_callback = on_log;
  client_cfg.log_user_data = &client_state;

  printf("creating server and client transports...\n");
  transport_t *server = transport_create(&server_cfg);
  transport_t *client = NULL;
  int rc = 1;
#define FAIL_IF(cond, msg)                                                     \
  do {                                                                         \
    if (cond) {                                                                \
      fprintf(stderr, "%s\n", (msg));                                          \
      goto cleanup;                                                            \
    }                                                                          \
  } while (0)
  FAIL_IF(!server, "failed to create server transport");
  server_state.transport = server;

  const uint8_t no_peer_data[] = {0};
  moq_object_t no_peer_object = {
      .track_id = transport_test_track(MOQ_TRACK_TEXT, MOQ_TRACK_FLAG_RELIABLE,
                                       "no-peer"),
      .data = no_peer_data,
      .size = sizeof(no_peer_data)};
  FAIL_IF(transport_publish_ex(server, &no_peer_object) !=
              QLINQ_SEND_NO_SUBSCRIBERS,
          "no-recipient publication result was not explicit");

  client = transport_create(&client_cfg);
  FAIL_IF(!client, "failed to create client transport");
  client_state.transport = client;

  /* wait for connection */
  printf("connecting...\n");
  TRANSPORT_TICK_PAIR_UNTIL(server, client,
                            server_state.connected && client_state.connected,
                            100, 10 * 1000);
  FAIL_IF(!server_state.connected || !client_state.connected,
          "failed to establish connection");
  FAIL_IF(!client_state.protocol_ready_observed ||
              !server_state.protocol_ready_observed ||
              client_state.connection_id == 0 ||
              server_state.connection_id == 0,
          "protocol handshake was not observable at connect time");
  transport_path_stats_t connected_path = {0};
  FAIL_IF(!transport_get_path_stats(client, 0, &connected_path) ||
              connected_path.state != QLINQ_PATH_ACTIVE,
          "connected primary path was not reported active");

  /* client subscribes to the catalog track */
  printf("subscribing to catalog track...\n");
  moq_track_id_t t_catalog =
      transport_test_track(MOQ_TRACK_TEXT, MOQ_TRACK_FLAG_RELIABLE, "catalog");
  FAIL_IF(!transport_subscribe(client, t_catalog),
          "failed to subscribe to catalog");

  /* wait for client to receive catalog, parse it, and subscribe to video */
  TRANSPORT_TICK_PAIR_UNTIL(server, client, server_state.subscribed, 200,
                            10 * 1000);
  FAIL_IF(!server_state.subscribed,
          "server did not receive dynamic video_track subscribe event");
  FAIL_IF(client_state.catalog_group_id != UINT64_C(0x12345678abcdef01) ||
              client_state.catalog_object_id != UINT64_C(0xfedcba9876543210) ||
              client_state.catalog_priority != 2,
          "reliable object metadata was not preserved");

  /* server publishes test media frame on the dynamically discovered track */
  printf("publishing video frame on dynamically discovered track...\n");
  const char *payload = "hello sleepy bishop!";
  moq_object_t obj = {
      .track_id = transport_test_track(
          MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "video_track"),
      .group_id = UINT64_C(0x10000002a),
      .object_id = UINT64_C(0x100000001),
      .data = (const uint8_t *)payload,
      .size = strlen(payload),
      .is_keyframe = true};
  FAIL_IF(!transport_publish(server, &obj), "failed to publish object");
  TRANSPORT_TICK_PAIR_UNTIL(server, client, client_state.object_received, 100,
                            10 * 1000);
  FAIL_IF(!client_state.object_received,
          "client did not receive published object on dynamic track");
  FAIL_IF(strcmp((char *)client_state.received_data, payload) != 0,
          "payload verification failed");
  FAIL_IF(client_state.video_group_id != UINT64_C(0x10000002a) ||
              client_state.video_object_id != UINT64_C(0x100000001),
          "datagram object IDs were truncated");

  moq_track_id_t data_a = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "data-a");
  moq_track_id_t data_b = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "data-b");
  moq_track_id_t queue_track =
      transport_test_track(MOQ_TRACK_AUDIO, 0, "queue-limit");
  FAIL_IF(!transport_subscribe(client, data_a) ||
              !transport_subscribe(client, data_b) ||
              !transport_subscribe(client, queue_track),
          "edge-case subscriptions failed");
  TRANSPORT_TICK_PAIR_UNTIL(
      server, client, server_state.data_subscriptions >= 3, 100, 10 * 1000);

  const uint8_t packet_a[] = "A";
  const uint8_t packet_b[] = "B";
  moq_object_t obj_a = {.track_id = data_a,
                        .object_id = 10,
                        .data = packet_a,
                        .size = sizeof(packet_a)};
  moq_object_t obj_b = {.track_id = data_b,
                        .object_id = 11,
                        .data = packet_b,
                        .size = sizeof(packet_b)};
  FAIL_IF(!transport_publish(server, &obj_a) ||
              !transport_publish(server, &obj_b),
          "mixed-track publication failed");
  TRANSPORT_TICK_PAIR_UNTIL(server, client,
                            client_state.data_a_received &&
                                client_state.data_b_received,
                            100, 10 * 1000);
  FAIL_IF(!client_state.data_a_received || !client_state.data_b_received,
          "mixed FEC tracks were not delivered independently");

  /* indexed FEC uses grouped objects but rolling checkpoints are rateless-only
   */
  for (uint64_t i = 0; i < 132; i++) {
    moq_object_t indexed_record = {.track_id = data_a,
                                   .object_id = 100 + i,
                                   .data = packet_a,
                                   .size = sizeof(packet_a),
                                   .priority = 1};
    FAIL_IF(!transport_publish(server, &indexed_record),
            "indexed FEC checkpoint-boundary publication failed");
  }
  for (int i = 0; i < 100; i++)
    transport_test_tick_pair(server, client, 5 * 1000);
  transport_stats_t indexed_source_stats = {0}, indexed_receiver_stats = {0};
  FAIL_IF(!transport_get_stats(server, &indexed_source_stats) ||
              !transport_get_stats(client, &indexed_receiver_stats) ||
              indexed_source_stats.ep.active_connections != 1 ||
              indexed_receiver_stats.ep.active_connections != 1 ||
              indexed_source_stats.ep.recovery_checkpoints_sent != 0 ||
              indexed_receiver_stats.ep.recovery_checkpoints_received != 0 ||
              indexed_source_stats.ep.protocol_errors != 0 ||
              indexed_receiver_stats.ep.protocol_errors != 0,
          "indexed FEC incorrectly entered checkpoint recovery");

  moq_track_id_t checkpoint_track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "checkpoint-data");
  FAIL_IF(!transport_subscribe(client, checkpoint_track),
          "checkpoint subscription failed");
  TRANSPORT_TICK_PAIR_UNTIL(server, client, server_state.checkpoint_subscribed,
                            200, 10 * 1000);
  FAIL_IF(!server_state.checkpoint_subscribed,
          "checkpoint subscription was not observed");

  const uint8_t checkpoint_record[] = "checkpoint-record";
  for (uint64_t i = 0; i < 260; i++) {
    moq_object_t record = {.track_id = checkpoint_track,
                           .object_id = i,
                           .data = checkpoint_record,
                           .size = sizeof(checkpoint_record),
                           .priority = 1};
    qlinq_send_result_t result = QLINQ_SEND_WOULD_BLOCK;
    for (unsigned retry = 0; retry < 500; retry++) {
      result = transport_publish_ex(server, &record);
      if (result != QLINQ_SEND_WOULD_BLOCK)
        break;
      transport_test_tick_pair(server, client, 1000);
    }
    FAIL_IF(result != QLINQ_SEND_SENT && result != QLINQ_SEND_BUFFERED,
            "rolling checkpoint publication failed");
  }
  bool finished = false;
  for (int retries = 500; retries > 0; retries--) {
    if (transport_finish_track(server, checkpoint_track)) {
      finished = true;
      break;
    }
    transport_test_tick_pair(server, client, 1000);
  }
  FAIL_IF(!finished, "checkpoint track completion failed");
  transport_stats_t cp_src = {0}, cp_rx = {0};
  for (int retries = 500; retries > 0; retries--) {
    transport_test_tick_pair(server, client, 0);
    (void)transport_get_stats(server, &cp_src);
    (void)transport_get_stats(client, &cp_rx);
    if (client_state.checkpoint_objects_received == 260 &&
        cp_src.ep.recovery_checkpoint_acks_received >= 3 &&
        cp_src.ep.recovery_cache_releases >= 65)
      break;
    usleep(10 * 1000);
  }
  FAIL_IF(client_state.checkpoint_objects_received != 260 ||
              cp_src.ep.recovery_checkpoints_sent != 2 ||
              cp_rx.ep.recovery_checkpoints_received != 2 ||
              cp_src.ep.recovery_checkpoint_acks_received < 3 ||
              cp_rx.ep.recovery_checkpoint_acks_sent < 3 ||
              cp_src.ep.recovery_cache_releases < 65 ||
              cp_src.ep.track_ends_sent != 1 ||
              cp_rx.ep.track_ends_received != 1,
          "rolling checkpoint lifecycle failed");
  FAIL_IF(!transport_unsubscribe(client, checkpoint_track),
          "checkpoint unsubscribe failed");
  TRANSPORT_TICK_PAIR_UNTIL(
      server, client, server_state.checkpoint_unsubscribed, 100, 10 * 1000);
  FAIL_IF(!server_state.checkpoint_unsubscribed,
          "targeted unsubscribe was not observed");

  size_t too_large_size = TRANSPORT_MAX_RELIABLE_OBJECT_SIZE + 1U;
  uint8_t *too_large = malloc(too_large_size);
  moq_object_t large_reliable = {
      .track_id = t_catalog, .data = too_large, .size = too_large_size};
  bool bad_large = !too_large || transport_publish(server, &large_reliable);
  free(too_large);
  FAIL_IF(bad_large, "oversized reliable object was accepted");

  size_t queue_size = 500000;
  uint8_t *queue_payload = malloc(queue_size);
  moq_object_t queue_obj = {
      .track_id = queue_track, .data = queue_payload, .size = queue_size};
  bool bad_queue = !queue_payload || transport_publish(server, &queue_obj);
  free(queue_payload);
  FAIL_IF(bad_queue, "object exceeding datagram queue capacity was accepted");

  transport_stats_t client_stats, server_stats;
  FAIL_IF(!transport_get_stats(client, &client_stats) ||
              !transport_get_stats(server, &server_stats) ||
              client_stats.protocol_handshakes_completed != 1 ||
              server_stats.protocol_handshakes_completed != 1 ||
              client_stats.ep.stream_frames_received == 0 ||
              server_stats.ep.stream_frames_received == 0 ||
              client_stats.ep.active_connections != 1 ||
              server_stats.ep.active_connections != 1 ||
              server_stats.ep.publish_no_recipients == 0 ||
              server_stats.ep.publish_delivered == 0 ||
              server_stats.ep.publish_invalid == 0 ||
              server_stats.ep.publish_backpressure == 0 ||
              client_state.insecure_warnings != 1 ||
              server_state.insecure_warnings != 1,
          "transport observability snapshot was incomplete");

  transport_shutdown(client, "test shutdown");
  TRANSPORT_TICK_PAIR_UNTIL(client, server,
                            transport_is_drained(client) &&
                                transport_is_drained(server),
                            500, 10 * 1000);
  FAIL_IF(!transport_is_drained(client) || !transport_is_drained(server) ||
              !client_state.disconnected || !server_state.disconnected ||
              client_state.disconnect_remote ||
              !server_state.disconnect_remote ||
              client_state.disconnect_error != 0 ||
              server_state.disconnect_error != 0 ||
              strcmp(client_state.disconnect_reason, "test shutdown") != 0 ||
              strcmp(server_state.disconnect_reason, "test shutdown") != 0,
          "graceful shutdown or disconnect diagnostics were incomplete");

  printf("===TRANSPORT OK===\n");
  rc = 0;

cleanup:
#undef FAIL_IF
  if (client)
    transport_destroy(client);
  if (server)
    transport_destroy(server);
  return rc;
}
