#include "transport_fixture.h"

#include <inttypes.h>
#include <stdio.h>

#define EXCHANGES 220U

static const moq_track_id_t reliable_track = {
    .type = MOQ_TRACK_DATA,
    .flags = MOQ_TRACK_FLAG_RELIABLE,
    .name = "bidirectional-reliable",
};

static void check_exchange_object(fixture_endpoint_t *ep,
                                  const transport_event_t *event) {
  if (event->type != TRANSPORT_EVENT_OBJECT)
    return;
  if (event->track_id.type != reliable_track.type ||
      strcmp(event->track_id.name, reliable_track.name) != 0)
    return;
  uint64_t payload = UINT64_MAX;
  uint64_t expected =
      ep->server ? (ep->objects - 1U) * 2U + 1U : (ep->objects - 1U) * 2U;
  if (event->object.size == sizeof(payload))
    memcpy(&payload, event->object.data, sizeof(payload));
  if (event->object.object_id != expected || payload != expected)
    ep->failed = true;
}

int main(void) {
  transport_fixture_t f = {0};
  f.client.auth_token = "bidirectional-reliable-test";
  f.server.on_event = check_exchange_object;
  f.client.on_event = check_exchange_object;
  transport_config_t scfg =
      transport_test_loopback_config(true, 19927, fixture_event, &f.server);
  transport_config_t ccfg =
      transport_test_loopback_config(false, 19927, fixture_event, &f.client);
  fixture_create_configs(&f, &scfg, &ccfg);

  fixture_subscribe(&f, &f.client, reliable_track);
  fixture_subscribe(&f, &f.server, reliable_track);

  for (uint64_t sequence = 0; sequence < EXCHANGES; sequence++) {
    fixture_endpoint_t *publisher = sequence % 2U == 0 ? &f.server : &f.client;
    fixture_endpoint_t *receiver = sequence % 2U == 0 ? &f.client : &f.server;
    moq_object_t object = {
        .track_id = reliable_track,
        .group_id = 1,
        .object_id = sequence,
        .data = (const uint8_t *)&sequence,
        .size = sizeof(sequence),
    };
    assert(transport_publish(publisher->transport, &object));
    fixture_receive(&f, receiver, receiver->objects + 1U);
  }

  assert(f.server.objects == EXCHANGES / 2U &&
         f.client.objects == EXCHANGES / 2U);
  puts("===RELIABLE BIDIRECTIONAL OK===");
  fixture_destroy(&f);
  return 0;
}
