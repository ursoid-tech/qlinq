/* operational lifecycle integration test */

#include "transport_fixture.h"

#include <inttypes.h>
#include <stdio.h>

#define TEST_PORT 10001
#define STEP_US 5000

typedef struct {
  fixture_endpoint_t base;
  uint32_t connected_count;
  uint32_t authenticated_count;
  uint32_t last_connection_id;
  uint64_t log_count;
} lifecycle_state_t;

static void on_log(void *user_data, const qlinq_log_event_t *event) {
  lifecycle_state_t *state = user_data;
  if (event && event->component && event->message)
    state->log_count++;
}

static void on_lifecycle_event(fixture_endpoint_t *ep,
                               const transport_event_t *event) {
  lifecycle_state_t *state = (lifecycle_state_t *)ep;
  if (event->type == TRANSPORT_EVENT_CONNECTED) {
    state->connected_count++;
    state->last_connection_id =
        transport_get_conn_id(ep->transport, event->conn);
  } else if ((event->type == TRANSPORT_EVENT_AUTH && ep->server) ||
             (event->type == TRANSPORT_EVENT_AUTH_COMPLETE &&
              event->auth.success)) {
    state->authenticated_count++;
  }
}

static transport_t *create_endpoint(lifecycle_state_t *state, bool server) {
  state->base.server = server;
  state->base.allow_disconnect = true;
  state->base.auth_token = "operational-test";
  state->base.on_event = on_lifecycle_event;
  transport_config_t config = transport_test_loopback_config(
      server, TEST_PORT, fixture_event, &state->base);
  config.log_callback = on_log;
  config.log_user_data = state;
  if (!server) {
    config.ep.reconnect_enabled = true;
    config.ep.reconnect_initial_delay_ms = 25;
    config.ep.reconnect_max_delay_ms = 100;
  }
  state->base.transport = transport_create(&config);
  return state->base.transport;
}

int main(void) {
  lifecycle_state_t server_state = {0}, replacement_state = {0},
                    client_state = {0};
  transport_t *server = create_endpoint(&server_state, true);
  transport_t *replacement = NULL;
  transport_t *client = NULL;
  int rc = 1;

  if (!server ||
      transport_reload_credentials(server, TRANSPORT_TEST_CERT,
                                   "t/assets/does-not-exist.key") ||
      transport_reload_credentials(server, TRANSPORT_TEST_VERIFIED_CERT,
                                   TRANSPORT_TEST_UNSAFE_KEY) ||
      !transport_reload_credentials(server, TRANSPORT_TEST_CERT,
                                    TRANSPORT_TEST_KEY)) {
    fprintf(stderr,
            "credential reload atomicity or private-key policy failed\n");
    goto cleanup;
  }
  client = create_endpoint(&client_state, false);
  if (!client) {
    fprintf(stderr, "unable to create operational-test transports\n");
    goto cleanup;
  }

  TRANSPORT_TICK_PAIR_UNTIL(server, client,
                            server_state.authenticated_count >= 1 &&
                                client_state.authenticated_count >= 1,
                            400, STEP_US);
  if (server_state.authenticated_count < 1 ||
      client_state.authenticated_count < 1) {
    fprintf(stderr, "initial connection did not authenticate\n");
    goto cleanup;
  }
  uint32_t initial_connection_id = client_state.last_connection_id;
  transport_path_stats_t path = {0};
  if (initial_connection_id == 0 ||
      !transport_get_path_stats(client, 0, &path) ||
      path.state != QLINQ_PATH_ACTIVE) {
    fprintf(stderr, "initial connection path never became active\n");
    goto cleanup;
  }

  transport_shutdown(server, "planned peer restart");
  TRANSPORT_TICK_PAIR_UNTIL(server, client,
                            server_state.base.disconnected > 0 &&
                                client_state.base.disconnected > 0,
                            600, STEP_US);
  if (server_state.base.disconnected != 1 ||
      client_state.base.disconnected != 1 ||
      server_state.base.disconnect_remote ||
      !client_state.base.disconnect_remote ||
      server_state.base.disconnect_error != 0 ||
      client_state.base.disconnect_error != 0 ||
      strcmp(server_state.base.disconnect_reason, "planned peer restart") !=
          0 ||
      strcmp(client_state.base.disconnect_reason, "planned peer restart") !=
          0) {
    fprintf(stderr, "planned restart close diagnostics were incorrect\n");
    goto cleanup;
  }
  transport_destroy(server);
  server = NULL;

  /* let client create replacement connection while peer is down */
  for (int i = 0; i < 20; i++) {
    transport_tick(client);
    usleep(STEP_US);
  }
  replacement = create_endpoint(&replacement_state, true);
  if (replacement)
    TRANSPORT_TICK_PAIR_UNTIL(replacement, client,
                              replacement_state.authenticated_count >= 1 &&
                                  client_state.authenticated_count >= 2,
                              800, STEP_US);
  if (!replacement || replacement_state.authenticated_count < 1 ||
      client_state.authenticated_count < 2) {
    fprintf(stderr, "client did not reconnect after peer restart\n");
    goto cleanup;
  }

  transport_stats_t stats = {0};
  if (!transport_get_stats(client, &stats) ||
      stats.ep.reconnect_attempts == 0 || stats.ep.reconnect_succeeded != 1 ||
      stats.ep.reconnect_failed != 0 || client_state.last_connection_id == 0 ||
      client_state.last_connection_id == initial_connection_id) {
    fprintf(stderr, "reconnect observability failed\n");
    goto cleanup;
  }

  transport_shutdown(client, "test complete");
  TRANSPORT_TICK_PAIR_UNTIL(client, replacement,
                            transport_is_drained(client) &&
                                transport_is_drained(replacement),
                            600, STEP_US);
  if (!transport_is_drained(client) || !transport_is_drained(replacement)) {
    fprintf(stderr, "replacement connection did not drain\n");
    goto cleanup;
  }

  printf("===OPERATIONAL OK===\n");
  rc = 0;

cleanup:
  if (replacement)
    transport_destroy(replacement);
  if (client)
    transport_destroy(client);
  if (server)
    transport_destroy(server);
  return rc;
}
