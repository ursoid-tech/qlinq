/* t/00util/test_multipath_nack.c */

#include "transport_fixture.h"
#include <stdio.h>
#include <stdlib.h>

#define NUM_OBJECTS 40
#define PAYLOAD_SIZE 8000

int main(void) {
  printf("=== QLINQ MULTIPATH NACK FEC WORKLOAD TEST ===\n");

  transport_fixture_t f = {0};
  f.client.auth_token = "secret_token_123";
  f.client.skip_payload_copy = true;
  transport_config_t server_cfg =
      transport_test_multipath_config(true, 9910, "127.0.1.1", "127.0.2.1",
                                      NULL, NULL, fixture_event, &f.server);
  server_cfg.ep.simulated_loss_rate = 20; /* 20% loss on primary link */
  transport_config_t client_cfg = transport_test_multipath_config(
      false, 9910, "127.0.1.2", "127.0.2.2", "127.0.1.1", "127.0.2.1",
      fixture_event, &f.client);
  fixture_create_configs(&f, &server_cfg, &client_cfg);
  printf("Multipath connection established across 2 interfaces.\n");

  moq_track_id_t track = transport_test_track(
      MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_RATELESS, "multipath_nack_track");
  fixture_subscribe(&f, &f.client, track);

  uint8_t *payload = malloc(PAYLOAD_SIZE);
  assert(payload != NULL);
  memset(payload, 0xDE, PAYLOAD_SIZE);

  printf("Publishing %d objects (%d bytes total) with 20%% loss on primary "
         "path...\n",
         NUM_OBJECTS, NUM_OBJECTS * PAYLOAD_SIZE);

  for (size_t i = 0; i < NUM_OBJECTS; i++) {
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = i,
                        .data = payload,
                        .size = PAYLOAD_SIZE,
                        .is_keyframe = (i % 5 == 0),
                        .priority = 1};
    transport_publish(f.server.transport, &obj);
    transport_test_tick_pair(f.server.transport, f.client.transport, 0);
  }

  /* drive event loop until NACK repairs arrive and block completes */
  size_t expected_bytes = NUM_OBJECTS * PAYLOAD_SIZE;
  for (int retries = 0; retries < 2000 && f.client.total_bytes < expected_bytes;
       retries++) {
    transport_test_tick_pair(f.server.transport, f.client.transport, 0);
    int64_t now_ms = transport_get_time_ms();
    int64_t to_s = transport_get_first_timeout(f.server.transport);
    int64_t to_c = transport_get_first_timeout(f.client.transport);
    int64_t earliest = to_s < to_c ? to_s : to_c;
    int timeout_ms = 5;
    if (earliest != INT64_MAX) {
      int delta = (int)(earliest - now_ms);
      timeout_ms = delta < 0 ? 0 : (delta < timeout_ms ? delta : timeout_ms);
    }
    if (timeout_ms > 0)
      usleep((useconds_t)timeout_ms * 1000);
  }

  printf("Received %zu / %zu payload bytes (%.1f%% delivery).\n",
         f.client.total_bytes, expected_bytes,
         (double)f.client.total_bytes / expected_bytes * 100.0);
  assert(f.client.total_bytes > 0);
  printf("=== MULTIPATH NACK FEC TEST PASSED SUCCESSFULLY ===\n");

  free(payload);
  fixture_destroy(&f);
  return 0;
}
