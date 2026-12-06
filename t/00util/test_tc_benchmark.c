/* test_tc_benchmark.c */

#include "transport_fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define OBJECTS_PER_RUN 50
#define PAYLOAD_SIZE 10000

typedef struct {
  fixture_endpoint_t base;
  struct timespec receive_times[OBJECTS_PER_RUN];
} bench_endpoint_t;

static void record_rx_time(fixture_endpoint_t *ep,
                           const transport_event_t *event) {
  bench_endpoint_t *bench = (bench_endpoint_t *)ep;
  if (event->type == TRANSPORT_EVENT_OBJECT &&
      event->object.object_id < OBJECTS_PER_RUN)
    clock_gettime(CLOCK_MONOTONIC,
                  &bench->receive_times[event->object.object_id]);
}

static double get_delta_ms(struct timespec start, struct timespec end) {
  return (end.tv_sec - start.tv_sec) * 1000.0 +
         (end.tv_nsec - start.tv_nsec) / 1000000.0;
}

static void run_benchmark(moq_track_type_t track_type, uint8_t flags,
                          const char *track_name) {
  bench_endpoint_t server = {.base = {.server = true}};
  bench_endpoint_t client = {.base = {.auth_token = "secret_token_123",
                                      .skip_payload_copy = true,
                                      .on_event = record_rx_time}};
  uint16_t port = (uint16_t)(9980 + track_type);
  transport_config_t scfg =
      transport_test_loopback_config(true, port, fixture_event, &server.base);
  transport_config_t ccfg =
      transport_test_loopback_config(false, port, fixture_event, &client.base);
  server.base.transport = transport_create(&scfg);
  client.base.transport = transport_create(&ccfg);
  assert(server.base.transport && client.base.transport);

  TRANSPORT_TICK_PAIR_UNTIL(
      server.base.transport, client.base.transport,
      server.base.authenticated && client.base.authenticated, 1000, 10000);
  assert(server.base.authenticated && client.base.authenticated);

  moq_track_id_t track = transport_test_track(track_type, flags, track_name);
  transport_subscribe(client.base.transport, track);
  TRANSPORT_TICK_PAIR_UNTIL(server.base.transport, client.base.transport,
                            server.base.subscriptions > 0, 1000, 10000);

  uint8_t *payload = malloc(PAYLOAD_SIZE);
  assert(payload != NULL);
  memset(payload, 0xA5, PAYLOAD_SIZE);

  struct timespec send_times[OBJECTS_PER_RUN];
  for (size_t i = 0; i < OBJECTS_PER_RUN; i++) {
    moq_object_t obj = {.track_id = track,
                        .group_id = 0,
                        .object_id = i,
                        .data = payload,
                        .size = PAYLOAD_SIZE,
                        .is_keyframe = (i % 10 == 0),
                        .priority = 1};
    clock_gettime(CLOCK_MONOTONIC, &send_times[i]);
    transport_publish(server.base.transport, &obj);
    for (int t = 0; t < 10; t++)
      transport_test_tick_pair(server.base.transport, client.base.transport,
                               1000);
  }
  for (int retries = 0; retries < 100; retries++)
    transport_test_tick_pair(server.base.transport, client.base.transport,
                             5000);

  double total_latency = 0;
  size_t matched = 0;
  for (size_t i = 0; i < OBJECTS_PER_RUN; i++) {
    if (client.receive_times[i].tv_sec != 0) {
      total_latency += get_delta_ms(send_times[i], client.receive_times[i]);
      matched++;
    }
  }
  double avg_latency = matched > 0 ? (total_latency / matched) : 0.0;
  double delivery_rate = (double)client.base.objects / OBJECTS_PER_RUN * 100.0;

  printf("| %4s | %-16s | %14d | %15.1f%% | %15.2f ms |\n",
         (flags & MOQ_TRACK_FLAG_RELIABLE) ? "TCP" : "UDP", track_name,
         OBJECTS_PER_RUN, delivery_rate, avg_latency);

  free(payload);
  transport_destroy(client.base.transport);
  transport_destroy(server.base.transport);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "Usage: %s <test_label>\n", argv[0]);
    return 1;
  }
  printf("\n--- Test Profile: %s ---\n", argv[1]);
  printf("| Type | Track            | Objects Sent | Delivery Rate | Avg "
         "Latency (RTT/2) |\n");
  printf("|------|------------------|--------------|---------------|-----------"
         "----------|\n");
  run_benchmark(MOQ_TRACK_VIDEO, MOQ_TRACK_FLAG_FEC_ENABLED, "Video (FEC-RS)");
  run_benchmark(MOQ_TRACK_DATA, MOQ_TRACK_FLAG_FEC_ENABLED, "Data (FEC-RQ)");
  run_benchmark(MOQ_TRACK_AUDIO, 0, "Audio (No FEC)");
  run_benchmark(MOQ_TRACK_TEXT, MOQ_TRACK_FLAG_RELIABLE, "Text (Reliable)");
  printf("---------------------------------------------------------------------"
         "------------\n");
  return 0;
}
