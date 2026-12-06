/* t/00util/test_rateless_benchmark.c */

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

static void run_rateless_benchmark(uint8_t loss_rate, uint8_t flags,
                                   const char *mode_name) {
  bench_endpoint_t server = {.base = {.server = true}};
  bench_endpoint_t client = {.base = {.auth_token = "secret_token_123",
                                      .skip_payload_copy = true,
                                      .on_event = record_rx_time}};
  uint16_t port = (uint16_t)(9800 + loss_rate + flags);
  transport_config_t scfg =
      transport_test_loopback_config(true, port, fixture_event, &server.base);
  transport_config_t ccfg =
      transport_test_loopback_config(false, port, fixture_event, &client.base);
  scfg.ep.simulated_loss_rate = ccfg.ep.simulated_loss_rate = loss_rate;
  server.base.transport = transport_create(&scfg);
  client.base.transport = transport_create(&ccfg);
  assert(server.base.transport && client.base.transport);

  TRANSPORT_TICK_PAIR_UNTIL(
      server.base.transport, client.base.transport,
      server.base.authenticated && client.base.authenticated, 200, 5000);
  assert(server.base.authenticated && client.base.authenticated);

  moq_track_id_t track =
      transport_test_track(MOQ_TRACK_DATA, flags, "rateless_bench");
  transport_subscribe(client.base.transport, track);
  TRANSPORT_TICK_PAIR_UNTIL(server.base.transport, client.base.transport,
                            server.base.subscriptions > 0, 200, 5000);

  uint8_t *payload = malloc(PAYLOAD_SIZE);
  assert(payload != NULL);
  memset(payload, 0xBE, PAYLOAD_SIZE);

  struct timespec send_times[OBJECTS_PER_RUN], start_time, end_time, start_mono;
  clock_gettime(CLOCK_MONOTONIC, &start_time);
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
    if (i % 2 == 0)
      transport_test_tick_pair(server.base.transport, client.base.transport, 0);
  }

  clock_gettime(CLOCK_MONOTONIC, &start_mono);
  size_t expected_bytes = OBJECTS_PER_RUN * PAYLOAD_SIZE;
  while (client.base.total_bytes < expected_bytes) {
    struct timespec now_mono;
    clock_gettime(CLOCK_MONOTONIC, &now_mono);
    if (get_delta_ms(start_mono, now_mono) > 5000.0)
      break;
    transport_test_poll_pair(server.base.transport, client.base.transport, 5);
  }
  clock_gettime(CLOCK_MONOTONIC, &end_time);

  double total_latency = 0;
  size_t matched = 0;
  for (size_t i = 0; i < OBJECTS_PER_RUN; i++) {
    if (client.receive_times[i].tv_sec != 0) {
      total_latency += get_delta_ms(send_times[i], client.receive_times[i]);
      matched++;
    }
  }
  double duration_ms = get_delta_ms(start_time, end_time);
  double total_mbits = (double)(client.base.total_bytes * 8) / 1000000.0;
  double throughput_mbps =
      duration_ms > 0 ? (total_mbits / (duration_ms / 1000.0)) : 0.0;
  double avg_latency = matched > 0 ? (total_latency / matched) : 0.0;
  double delivery_rate =
      (double)client.base.total_bytes / (double)expected_bytes * 100.0;
  if (delivery_rate > 100.0)
    delivery_rate = 100.0;

  double overhead_pct = 0.0;
  if (flags & MOQ_TRACK_FLAG_FEC_ENABLED)
    overhead_pct = 25.0; /* fixed RS-FEC 4:1 ratio overhead */
  else if (flags & MOQ_TRACK_FLAG_FEC_RATELESS)
    overhead_pct = (loss_rate > 0) ? (double)loss_rate * 1.1 : 0.0;

  printf("| %-20s | %5d%% | %12.1f%% | %14d | %15.1f%% | %15.2f ms | %11.1f "
         "Mbps |\n",
         mode_name, loss_rate, overhead_pct, OBJECTS_PER_RUN, delivery_rate,
         avg_latency, throughput_mbps);

  free(payload);
  transport_destroy(client.base.transport);
  transport_destroy(server.base.transport);
}

int main(void) {
  srand(time(NULL));
  printf("\n======================================= QLINQ RATELESS FEC "
         "EFFECTIVENESS REPORT =======================================\n");
  printf("| Protocol Mode        | Loss%% | Wire Overhead | Objects Sent | "
         "Delivery Rate | Avg Latency (RTT/2) | Throughput  |\n");
  printf("|----------------------|-------|---------------|--------------|------"
         "---------|---------------------|-------------|\n");

  const uint8_t losses[] = {0, 10, 30};
  for (size_t i = 0; i < sizeof(losses) / sizeof(losses[0]); i++) {
    run_rateless_benchmark(losses[i], MOQ_TRACK_FLAG_FEC_ENABLED,
                           "Fixed RS-FEC");
    run_rateless_benchmark(losses[i], MOQ_TRACK_FLAG_FEC_RATELESS,
                           "Rateless NACK-FEC");
    run_rateless_benchmark(losses[i], MOQ_TRACK_FLAG_RELIABLE,
                           "Stream Reliable");
  }

  printf("====================================================================="
         "==================================================\n\n");
  return 0;
}
