#ifndef TEST_TRANSPORT_FIXTURE_H
#define TEST_TRANSPORT_FIXTURE_H

#include "transport_internal.h"
#include "transport_stream.h"
#include "transport_wire.h"
#include <assert.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

#define TRANSPORT_TEST_CERT "t/assets/server.crt"
#define TRANSPORT_TEST_KEY "t/assets/server.key"
#define TRANSPORT_TEST_VERIFIED_CERT "t/assets/verified.crt"
#define TRANSPORT_TEST_VERIFIED_KEY "t/assets/verified.key"
#define TRANSPORT_TEST_VERIFIED_V6_CERT "t/assets/verified-v6.crt"
#define TRANSPORT_TEST_VERIFIED_V6_KEY "t/assets/verified-v6.key"
#define TRANSPORT_TEST_UNTRUSTED_CERT "t/assets/untrusted.crt"
#define TRANSPORT_TEST_UNTRUSTED_KEY "t/assets/untrusted.key"
#define TRANSPORT_TEST_UNSAFE_KEY "t/assets/unsafe.key"

static inline void transport_test_ignore_event(void *data,
                                               const transport_event_t *event) {
  (void)data;
  (void)event;
}

static inline moq_track_id_t
transport_test_track(moq_track_type_t type, uint8_t flags, const char *name) {
  moq_track_id_t track = {.type = type, .flags = flags};
  if (name) {
    size_t len = strlen(name);
    if (len >= sizeof(track.name))
      len = sizeof(track.name) - 1;
    memcpy(track.name, name, len);
  }
  return track;
}

static inline transport_config_t
transport_test_loopback_config(bool listen, uint16_t port,
                               transport_callback_t cb, void *user_data) {
  transport_config_t cfg = {.ep = {.bind_addresses = {"127.0.0.1"},
                                   .bind_address_count = 1,
                                   .port = port,
                                   .security = {.allow_insecure_peer = true}},
                            .callback = cb,
                            .user_data = user_data};
  if (listen) {
    cfg.ep.security.certificate_file = TRANSPORT_TEST_CERT;
    cfg.ep.security.private_key_file = TRANSPORT_TEST_KEY;
  } else {
    cfg.ep.remote_addresses[0] = "127.0.0.1";
    cfg.ep.remote_address_count = 1;
  }
  return cfg;
}

static inline transport_config_t
transport_test_multipath_config(bool listen, uint16_t port, const char *bind0,
                                const char *bind1, const char *rem0,
                                const char *rem1, transport_callback_t cb,
                                void *user_data) {
  transport_config_t cfg = {
      .ep = {.port = port, .security = {.allow_insecure_peer = true}},
      .callback = cb,
      .user_data = user_data};
  if (bind0)
    cfg.ep.bind_addresses[cfg.ep.bind_address_count++] = bind0;
  if (bind1)
    cfg.ep.bind_addresses[cfg.ep.bind_address_count++] = bind1;
  if (listen) {
    cfg.ep.security.certificate_file = TRANSPORT_TEST_CERT;
    cfg.ep.security.private_key_file = TRANSPORT_TEST_KEY;
  } else {
    if (rem0)
      cfg.ep.remote_addresses[cfg.ep.remote_address_count++] = rem0;
    if (rem1)
      cfg.ep.remote_addresses[cfg.ep.remote_address_count++] = rem1;
  }
  return cfg;
}

static inline void transport_test_tick_pair(transport_t *a, transport_t *b,
                                            useconds_t sleep_us) {
  transport_tick(a);
  transport_tick(b);
  if (sleep_us)
    usleep(sleep_us);
}

static inline void transport_test_poll_pair(transport_t *a, transport_t *b,
                                            int max_timeout_ms) {
  transport_tick(a);
  transport_tick(b);
  struct pollfd fds[2 * TRANSPORT_MAX_POLL_FDS];
  size_t nfds = transport_get_poll_fds(a, fds, TRANSPORT_MAX_POLL_FDS);
  nfds += transport_get_poll_fds(b, fds + nfds, TRANSPORT_MAX_POLL_FDS);
  int64_t now_ms = transport_get_time_ms();
  int64_t to_a = transport_get_first_timeout(a);
  int64_t to_b = transport_get_first_timeout(b);
  int64_t earliest = to_a < to_b ? to_a : to_b;
  int timeout_ms = 1;
  if (earliest != INT64_MAX) {
    int delta = (int)(earliest - now_ms);
    timeout_ms =
        delta < 0 ? 0 : (delta < max_timeout_ms ? delta : max_timeout_ms);
  }
  if (nfds > 0)
    poll(fds, nfds, timeout_ms);
}

#define TRANSPORT_TICK_PAIR_UNTIL(a, b, cond, max_iters, sleep_us)             \
  do {                                                                         \
    for (size_t _tp_i = 0; _tp_i < (max_iters) && !(cond); _tp_i++)            \
      transport_test_tick_pair((a), (b), (sleep_us));                          \
  } while (0)

typedef struct fixture_endpoint fixture_endpoint_t;

struct fixture_endpoint {
  transport_t *transport;
  transport_conn_t *conn;
  bool server, connected, authenticated, failed;
  bool allow_disconnect, skip_payload_copy;
  const char *auth_token;
  size_t subscriptions, objects, lost, track_ends, disconnected, total_bytes;
  moq_track_id_t last_track;
  uint8_t payload[8192];
  size_t payload_size;
  uint64_t disconnect_error;
  bool disconnect_remote;
  char disconnect_reason[128];
  void (*on_event)(fixture_endpoint_t *endpoint,
                   const transport_event_t *event);
};

typedef struct {
  fixture_endpoint_t server, client;
} transport_fixture_t;

static inline void fixture_event(void *data, const transport_event_t *event) {
  fixture_endpoint_t *endpoint = data;
  endpoint->conn = event->conn;
  switch (event->type) {
  case TRANSPORT_EVENT_CONNECTED:
    endpoint->connected = true;
    if (!endpoint->server) {
      const char *tok = endpoint->auth_token ? endpoint->auth_token : "test";
      endpoint->failed |= !transport_send_auth(
          endpoint->transport, event->conn, (const uint8_t *)tok, strlen(tok));
    }
    break;
  case TRANSPORT_EVENT_AUTH:
    endpoint->failed |=
        !transport_respond_auth(endpoint->transport, event->conn, true);
    endpoint->authenticated = !endpoint->failed;
    break;
  case TRANSPORT_EVENT_AUTH_COMPLETE:
    endpoint->authenticated = event->auth.success;
    endpoint->failed |= !event->auth.success;
    break;
  case TRANSPORT_EVENT_SUBSCRIBE:
    endpoint->subscriptions++;
    break;
  case TRANSPORT_EVENT_OBJECT:
    endpoint->objects++;
    endpoint->last_track = event->track_id;
    endpoint->payload_size = event->object.size;
    endpoint->total_bytes += event->object.size;
    if (!endpoint->skip_payload_copy) {
      if (event->object.size <= sizeof(endpoint->payload))
        memcpy(endpoint->payload, event->object.data, event->object.size);
      else
        endpoint->failed = true;
    }
    break;
  case TRANSPORT_EVENT_OBJECT_LOST:
    endpoint->lost++;
    break;
  case TRANSPORT_EVENT_TRACK_END:
    endpoint->track_ends++;
    break;
  case TRANSPORT_EVENT_DISCONNECTED:
    endpoint->disconnected++;
    endpoint->disconnect_remote = event->disconnect.info.remote;
    endpoint->disconnect_error = event->disconnect.info.error_code;
    if (event->disconnect.info.reason) {
      size_t len = strlen(event->disconnect.info.reason);
      if (len >= sizeof(endpoint->disconnect_reason))
        len = sizeof(endpoint->disconnect_reason) - 1;
      memcpy(endpoint->disconnect_reason, event->disconnect.info.reason, len);
      endpoint->disconnect_reason[len] = '\0';
    }
    if (!endpoint->allow_disconnect)
      endpoint->failed = true;
    break;
  default:
    break;
  }
  if (endpoint->on_event)
    endpoint->on_event(endpoint, event);
}

static inline void fixture_tick(transport_fixture_t *fixture) {
  transport_test_tick_pair(fixture->server.transport, fixture->client.transport,
                           0);
  assert(!fixture->server.failed && !fixture->client.failed);
  usleep(1000);
}

#define FIXTURE_PUMP_UNTIL(fixture_ptr, cond, max_iters)                       \
  do {                                                                         \
    for (size_t _fx_i = 0; _fx_i < (max_iters) && !(cond); _fx_i++)            \
      fixture_tick(fixture_ptr);                                               \
  } while (0)

static inline void
fixture_create_configs(transport_fixture_t *fixture,
                       const transport_config_t *server_cfg,
                       const transport_config_t *client_cfg) {
  fixture->server.server = true;
  fixture->server.transport = transport_create(server_cfg);
  assert(fixture->server.transport);
  fixture->client.transport = transport_create(client_cfg);
  assert(fixture->client.transport);
  FIXTURE_PUMP_UNTIL(
      fixture, fixture->client.authenticated && fixture->server.authenticated,
      2000);
  assert(fixture->client.authenticated && fixture->server.authenticated);
}

static inline void fixture_create(transport_fixture_t *fixture, uint16_t port,
                                  const qlinq_limits_t *server_limits,
                                  const qlinq_limits_t *client_limits) {
  memset(fixture, 0, sizeof(*fixture));
  transport_config_t server_cfg = transport_test_loopback_config(
      true, port, fixture_event, &fixture->server);
  if (server_limits)
    server_cfg.ep.limits = *server_limits;
  transport_config_t client_cfg = transport_test_loopback_config(
      false, port, fixture_event, &fixture->client);
  client_cfg.ep.security.certificate_file = TRANSPORT_TEST_CERT;
  client_cfg.ep.security.private_key_file = TRANSPORT_TEST_KEY;
  client_cfg.ep.limits = client_limits ? *client_limits : (qlinq_limits_t){0};
  fixture_create_configs(fixture, &server_cfg, &client_cfg);
}

static inline void fixture_create_multipath(transport_fixture_t *fixture,
                                            uint16_t port, const char *s0,
                                            const char *s1, const char *c0,
                                            const char *c1) {
  memset(fixture, 0, sizeof(*fixture));
  transport_config_t server_cfg = transport_test_multipath_config(
      true, port, s0, s1, NULL, NULL, fixture_event, &fixture->server);
  transport_config_t client_cfg = transport_test_multipath_config(
      false, port, c0, c1, s0, s1, fixture_event, &fixture->client);
  fixture_create_configs(fixture, &server_cfg, &client_cfg);
}

static inline void fixture_subscribe(transport_fixture_t *fixture,
                                     fixture_endpoint_t *receiver,
                                     moq_track_id_t track) {
  fixture_endpoint_t *source =
      receiver->server ? &fixture->client : &fixture->server;
  size_t expected = source->subscriptions + 1;
  assert(transport_subscribe_conn(receiver->transport, receiver->conn, track));
  for (size_t i = 0; i < 2000 && source->subscriptions < expected; i++)
    fixture_tick(fixture);
  assert(source->subscriptions == expected);
}

static inline void fixture_receive(transport_fixture_t *fixture,
                                   fixture_endpoint_t *receiver,
                                   size_t expected) {
  for (size_t i = 0; i < 2000 && receiver->objects < expected; i++)
    fixture_tick(fixture);
  assert(receiver->objects == expected);
}

static inline void fixture_inject_nack(quicly_stream_t *stream, uint8_t alias,
                                       uint8_t flags, uint64_t group_id,
                                       uint64_t object_id,
                                       const uint16_t *missing,
                                       uint16_t count) {
  uint8_t frame[128];
  size_t nack_len = 0;
  assert(qlinq_wire_encode_nack(frame + QLINQ_WIRE_FRAME_HEADER_SIZE,
                                sizeof(frame) - QLINQ_WIRE_FRAME_HEADER_SIZE,
                                alias, flags, group_id, object_id, missing,
                                count, &nack_len) == QLINQ_WIRE_OK);
  assert(qlinq_wire_encode_frame_header(
             frame, sizeof(frame), QLINQ_WIRE_NACK, nack_len,
             TRANSPORT_WIRE_MAX_STREAM_PAYLOAD) == QLINQ_WIRE_OK);
  size_t total_len = QLINQ_WIRE_FRAME_HEADER_SIZE + nack_len;
  size_t offset = transport_stream_ingress_get(stream).len;
  size_t received = total_len;
  uint64_t abs_off = stream->recvstate.data_off + offset;
  assert(quicly_recvstate_update(&stream->recvstate, &abs_off, &received, 0,
                                 UINT64_MAX) == 0 &&
         received == total_len);
  stream->callbacks->on_receive(stream, offset, frame, total_len);
}

static inline void fixture_destroy(transport_fixture_t *fixture) {
  transport_destroy(fixture->client.transport);
  transport_destroy(fixture->server.transport);
}

#endif
