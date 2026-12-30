#include "transport_fixture.h"
#include <stdio.h>

static void run_mode(uint8_t flags) {
  transport_fixture_t fixture;
  qlinq_limits_t limits = {.max_subscriptions_per_peer = 2};
  fixture_create(&fixture, 19932, &limits, &limits);
  assert(!fixture.server.conn->receive && !fixture.client.conn->receive);
  moq_track_id_t tracks[2] = {
      {.type = MOQ_TRACK_DATA, .flags = flags, .name = "alpha"},
      {.type = MOQ_TRACK_DATA, .flags = flags, .name = "beta"}};
  /* Alias 8 names alpha in one direction and beta in the other. */
  fixture_subscribe(&fixture, &fixture.client, tracks[0]);
  fixture_subscribe(&fixture, &fixture.client, tracks[1]);
  fixture_subscribe(&fixture, &fixture.server, tracks[1]);
  fixture_subscribe(&fixture, &fixture.server, tracks[0]);
  assert(!fixture.server.conn->receive && !fixture.client.conn->receive);
  for (size_t round = 0; round < 3; round++) {
    for (size_t side = 0; side < 2; side++) {
      fixture_endpoint_t *source = side ? &fixture.client : &fixture.server;
      fixture_endpoint_t *receiver = side ? &fixture.server : &fixture.client;
      for (size_t track = 0; track < 2; track++) {
        uint8_t payload = (uint8_t)(10 * side + 2 * round + track);
        moq_object_t object = {.track_id = tracks[track],
                               .data = &payload,
                               .size = 1,
                               .object_id = round};
        size_t expected = receiver->objects + 1;
        assert(transport_publish(source->transport, &object));
        /* Sending alone needs no receive table. */
        if (round == 0 && side == 0 && track == 0)
          assert(!source->conn->receive);
        fixture_receive(&fixture, receiver, expected);
        if (flags & MOQ_TRACK_FLAG_RELIABLE)
          assert(!source->conn->receive && !receiver->conn->receive);
        else
          assert(receiver->conn->receive);
        assert(strcmp(receiver->last_track.name, tracks[track].name) == 0);
        assert(receiver->last_track.flags == flags);
        assert(receiver->payload_size == 1 && receiver->payload[0] == payload);
      }
    }
  }
  assert(transport_unsubscribe(fixture.client.transport, tracks[0]));
  for (size_t i = 0; i < 30; i++)
    fixture_tick(&fixture);
  /* Removing a receive mapping must leave the reverse publisher intact. */
  uint8_t payload = 99;
  moq_object_t object = {
      .track_id = tracks[0], .data = &payload, .size = 1, .object_id = 99};
  size_t expected = fixture.server.objects + 1;
  assert(transport_publish(fixture.client.transport, &object));
  fixture_receive(&fixture, &fixture.server, expected);
  assert(strcmp(fixture.server.last_track.name, "alpha") == 0);
  fixture_subscribe(&fixture, &fixture.client, tracks[0]);
  fixture_destroy(&fixture);
}

static void reliable_alias_reclamation(void) {
  transport_fixture_t f;
  fixture_create(&f, 19933, NULL, NULL);
  assert(transport_reliable_fences(f.client.conn));
  assert(transport_reliable_fences(f.server.conn));
  for (size_t round = 0; round < 300; round++) {
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_RELIABLE};
    snprintf(track.name, sizeof(track.name), "round-%zu", round);
    fixture_subscribe(&f, &f.client, track);
    if (round % 100 == 0) {
      uint8_t payload = 9;
      moq_object_t object = {.track_id = track, .data = &payload, .size = 1};
      size_t expected = f.client.objects + 1;
      assert(transport_publish(f.server.transport, &object));
      fixture_receive(&f, &f.client, expected);
      assert(f.server.conn->reliable_stream_high_water > 0);
    }
    uint8_t alias;
    assert(transport_subscriptions_find_alias(
               &f.client.conn->receive_subscriptions, &track, &alias) == 0);
    assert(transport_unsubscribe(f.client.transport, track));
    FIXTURE_PUMP_UNTIL(
        &f, !f.client.conn->receive_subscriptions.retired_alias[alias], 100);
    assert(!f.client.conn->receive_subscriptions.retired_alias[alias]);
  }
  /* unnamed reliable tracks reclaim their preferred default alias too */
  moq_track_id_t unnamed = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_RELIABLE};
  for (size_t round = 0; round < 3; round++) {
    fixture_subscribe(&f, &f.client, unnamed);
    uint8_t alias;
    assert(transport_subscriptions_find_alias(
               &f.client.conn->receive_subscriptions, &unnamed, &alias) == 0);
    assert(alias == MOQ_TRACK_DATA);
    assert(transport_unsubscribe(f.client.transport, unnamed));
    assert(f.client.conn->receive_subscriptions.retired_alias[alias]);
    FIXTURE_PUMP_UNTIL(
        &f, !f.client.conn->receive_subscriptions.retired_alias[alias], 100);
    assert(!f.client.conn->receive_subscriptions.retired_alias[alias]);
  }
  fixture_destroy(&f);
}

static void delayed_reliable_streams(uint8_t replacement_flags) {
  transport_fixture_t f;
  fixture_create(&f, 19934, NULL, NULL);
  moq_track_id_t old = {
      .type = MOQ_TRACK_DATA, .flags = MOQ_TRACK_FLAG_RELIABLE, .name = "old"};
  fixture_subscribe(&f, &f.client, old);
  uint8_t alias;
  assert(transport_subscriptions_find_alias(
             &f.client.conn->receive_subscriptions, &old, &alias) == 0);
  quicly_stream_t *seen, *unseen;
  assert(quicly_open_stream(f.server.conn->quic, &seen, 1) == 0);
  assert(quicly_open_stream(f.server.conn->quic, &unseen, 1) == 0);
  /* keep streams writable to inject delayed bytes after the fence ACK;
   * production records this watermark when opening a publication stream */
  f.server.conn->reliable_stream_high_water = (uint64_t)unseen->stream_id + 1;
  uint8_t payload = 42;
  moq_object_t object = {.track_id = old, .data = &payload, .size = 1};
  assert(transport_stream_write_object_frame(seen, alias, &object));
  fixture_receive(&f, &f.client, 1);
  size_t egress_limit = f.server.transport->limits.max_stream_egress_bytes;
  f.server.transport->limits.max_stream_egress_bytes = 0;
  assert(transport_unsubscribe(f.client.transport, old));
  assert(f.client.conn->receive_subscriptions.retired_alias[alias]);
  for (size_t i = 0; i < 20; i++)
    fixture_tick(&f);
  assert(f.server.conn->reliable_fence_pending_count == 1);
  assert(f.client.conn->receive_subscriptions.retired_alias[alias]);
  f.server.transport->limits.max_stream_egress_bytes = egress_limit;
  f.client.conn->receive_subscriptions.next_dynamic_alias = alias;
  assert(transport_subscriptions_allocate_alias(
             &f.client.conn->receive_subscriptions, 8) != alias);
  FIXTURE_PUMP_UNTIL(
      &f, !f.client.conn->receive_subscriptions.retired_alias[alias], 100);
  assert(f.client.conn->reliable_alias_cutoff[alias] ==
         (uint64_t)unseen->stream_id + 1);
  f.client.conn->receive_subscriptions.next_dynamic_alias = alias;
  moq_track_id_t replacement = {.type = MOQ_TRACK_DATA,
                                .flags = replacement_flags,
                                .name = "replacement"};
  fixture_subscribe(&f, &f.client, replacement);
  uint8_t replacement_alias;
  assert(transport_subscriptions_find_alias(
             &f.client.conn->receive_subscriptions, &replacement,
             &replacement_alias) == 0);
  assert(replacement_alias == alias);
  assert(transport_stream_write_object_frame(seen, alias, &object));
  assert(transport_stream_write_object_frame(unseen, alias, &object));
  for (size_t i = 0; i < 30; i++)
    fixture_tick(&f);
  assert(f.client.objects == 1);
  object.track_id = replacement;
  assert(transport_publish(f.server.transport, &object));
  fixture_receive(&f, &f.client, 2);
  assert(strcmp(f.client.last_track.name, "replacement") == 0);
  fixture_destroy(&f);
}

static void legacy_reliable_aliases(void) {
  transport_fixture_t f = {0};
  transport_config_t server =
      transport_test_loopback_config(true, 19935, fixture_event, &f.server);
  f.server.server = true;
  f.server.transport = transport_create(&server);
  assert(f.server.transport);
  /* legacy servers ignore offered ALPN and select no protocol */
  f.server.transport->tls_ctx.on_client_hello = NULL;
  transport_config_t client =
      transport_test_loopback_config(false, 19935, fixture_event, &f.client);
  client.ep.security.certificate_file = TRANSPORT_TEST_CERT;
  client.ep.security.private_key_file = TRANSPORT_TEST_KEY;
  f.client.transport = transport_create(&client);
  assert(f.client.transport);
  FIXTURE_PUMP_UNTIL(&f, f.client.authenticated && f.server.authenticated,
                     2000);
  assert(f.client.authenticated && !transport_reliable_fences(f.client.conn));
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_RELIABLE,
                          .name = "legacy"};
  fixture_subscribe(&f, &f.client, track);
  uint8_t alias;
  assert(transport_subscriptions_find_alias(
             &f.client.conn->receive_subscriptions, &track, &alias) == 0);
  assert(transport_unsubscribe(f.client.transport, track));
  for (size_t i = 0; i < 30; i++)
    fixture_tick(&f);
  assert(f.client.conn->receive_subscriptions.retired_alias[alias]);
  fixture_subscribe(&f, &f.client, track);
  uint8_t next;
  assert(transport_subscriptions_find_alias(
             &f.client.conn->receive_subscriptions, &track, &next) == 0 &&
         next != alias);
  fixture_destroy(&f);
}

int main(void) {
  reliable_alias_reclamation();
  delayed_reliable_streams(MOQ_TRACK_FLAG_RELIABLE);
  delayed_reliable_streams(0);
  legacy_reliable_aliases();
  run_mode(MOQ_TRACK_FLAG_RELIABLE);
  run_mode(0);
  run_mode(MOQ_TRACK_FLAG_FEC_ENABLED);
  run_mode(MOQ_TRACK_FLAG_FEC_RATELESS);
  puts("===DIRECTIONAL SUBSCRIPTIONS OK===");
  return 0;
}
