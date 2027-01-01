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
  /* sub_id 1 names alpha in one direction and beta in the other */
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
        /* sending alone needs no receive table */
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
  /* removing a receive mapping must leave the reverse publisher intact */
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

static void monotonic_subscription_ids(void) {
  transport_fixture_t f;
  fixture_create(&f, 19933, NULL, NULL);
  uint64_t prev_id = 0;
  for (size_t round = 0; round < 300; round++) {
    moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_RELIABLE};
    snprintf(track.name, sizeof(track.name), "round-%zu", round);
    fixture_subscribe(&f, &f.client, track);
    uint64_t sub_id = 0;
    assert(transport_subscriptions_find_id(
               &f.client.conn->receive_subscriptions, &track, &sub_id) == 0);
    assert(sub_id > prev_id);
    prev_id = sub_id;
    if (round % 100 == 0) {
      uint8_t payload = 9;
      moq_object_t object = {.track_id = track, .data = &payload, .size = 1};
      size_t expected = f.client.objects + 1;
      assert(transport_publish(f.server.transport, &object));
      fixture_receive(&f, &f.client, expected);
    }
    assert(transport_unsubscribe(f.client.transport, track));
    for (size_t i = 0; i < 4; i++)
      fixture_tick(&f);
  }
  /* unnamed reliable tracks also get strictly increasing monotonic ids */
  moq_track_id_t unnamed = {.type = MOQ_TRACK_DATA,
                            .flags = MOQ_TRACK_FLAG_RELIABLE};
  for (size_t round = 0; round < 3; round++) {
    fixture_subscribe(&f, &f.client, unnamed);
    uint64_t sub_id = 0;
    assert(transport_subscriptions_find_id(
               &f.client.conn->receive_subscriptions, &unnamed, &sub_id) == 0);
    assert(sub_id > prev_id);
    prev_id = sub_id;
    assert(transport_unsubscribe(f.client.transport, unnamed));
    for (size_t i = 0; i < 4; i++)
      fixture_tick(&f);
  }
  fixture_destroy(&f);
}

static void delayed_reliable_streams(uint8_t replacement_flags) {
  transport_fixture_t f;
  fixture_create(&f, 19934, NULL, NULL);
  moq_track_id_t old = {
      .type = MOQ_TRACK_DATA, .flags = MOQ_TRACK_FLAG_RELIABLE, .name = "old"};
  fixture_subscribe(&f, &f.client, old);
  uint64_t old_id = 0;
  assert(transport_subscriptions_find_id(&f.client.conn->receive_subscriptions,
                                         &old, &old_id) == 0);
  quicly_stream_t *seen, *unseen;
  assert(quicly_open_stream(f.server.conn->quic, &seen, 1) == 0);
  assert(quicly_open_stream(f.server.conn->quic, &unseen, 1) == 0);
  uint8_t payload = 42;
  moq_object_t object = {.track_id = old, .data = &payload, .size = 1};
  assert(transport_stream_write_object_frame(seen, old_id, &object, NULL));
  fixture_receive(&f, &f.client, 1);
  assert(transport_unsubscribe(f.client.transport, old));
  for (size_t i = 0; i < 20; i++)
    fixture_tick(&f);
  moq_track_id_t replacement = {.type = MOQ_TRACK_DATA,
                                .flags = replacement_flags,
                                .name = "replacement"};
  fixture_subscribe(&f, &f.client, replacement);
  uint64_t replacement_id = 0;
  assert(transport_subscriptions_find_id(&f.client.conn->receive_subscriptions,
                                         &replacement, &replacement_id) == 0);
  assert(replacement_id > old_id);
  /* late frames on both seen and previously unseen streams for old_id are
   * silently ignored because sub_id is never reused */
  assert(transport_stream_write_object_frame(seen, old_id, &object, NULL));
  assert(transport_stream_write_object_frame(unseen, old_id, &object, NULL));
  for (size_t i = 0; i < 30; i++)
    fixture_tick(&f);
  assert(f.client.objects == 1);
  object.track_id = replacement;
  assert(transport_publish(f.server.transport, &object));
  fixture_receive(&f, &f.client, 2);
  assert(strcmp(f.client.last_track.name, "replacement") == 0);
  fixture_destroy(&f);
}

static void strict_alpn_rejection(void) {
  transport_fixture_t f = {0};
  transport_config_t server =
      transport_test_loopback_config(true, 19935, fixture_event, &f.server);
  f.server.server = true;
  f.server.allow_disconnect = true;
  f.client.allow_disconnect = true;
  f.server.transport = transport_create(&server);
  assert(f.server.transport);
  /* server ignores offered ALPN and selects no application protocol */
  f.server.transport->tls_ctx.on_client_hello = NULL;
  transport_config_t client =
      transport_test_loopback_config(false, 19935, fixture_event, &f.client);
  client.ep.security.certificate_file = TRANSPORT_TEST_CERT;
  client.ep.security.private_key_file = TRANSPORT_TEST_KEY;
  f.client.transport = transport_create(&client);
  assert(f.client.transport);
  FIXTURE_PUMP_UNTIL(&f, f.client.disconnected || f.client.authenticated, 2000);
  assert(!f.client.authenticated && !f.server.authenticated);
  assert(f.client.disconnected);
  fixture_destroy(&f);
}

static void retired_checkpoint_after_churn(void) {
  transport_fixture_t f;
  fixture_create(&f, 19936, NULL, NULL);
  moq_track_id_t ckpt = {.type = MOQ_TRACK_DATA,
                         .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                         .name = "ckpt"};
  fixture_subscribe(&f, &f.client, ckpt);
  uint64_t ckpt_id = 0;
  assert(transport_subscriptions_find_id(&f.client.conn->receive_subscriptions,
                                         &ckpt, &ckpt_id) == 0);
  assert(transport_unsubscribe(f.client.transport, ckpt));
  for (size_t i = 0; i < 8; i++)
    fixture_tick(&f);
  /* churn 65 unrelated subscriptions so ckpt_id ages out of the 64-entry ring
   */
  for (unsigned n = 0; n < TRANSPORT_SUBSCRIPTION_RETIRED_RING + 1U; n++) {
    moq_track_id_t tmp = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_RELIABLE};
    snprintf(tmp.name, sizeof(tmp.name), "churn-%u", n);
    fixture_subscribe(&f, &f.client, tmp);
    assert(transport_unsubscribe(f.client.transport, tmp));
    for (size_t i = 0; i < 4; i++)
      fixture_tick(&f);
  }
  /* delayed checkpoint for the evicted ckpt_id must not disconnect peers */
  assert(transport_stream_write_track_checkpoint_frame(f.server.conn->stream,
                                                       ckpt_id, 0, 0, 0, true));
  for (size_t i = 0; i < 20; i++)
    fixture_tick(&f);
  assert(!f.client.disconnected && !f.server.disconnected);
  fixture_destroy(&f);
}

static void reliable_remap_reopens_stream(void) {
  transport_fixture_t f;
  fixture_create(&f, 19937, NULL, NULL);
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_RELIABLE,
                          .name = "remap"};
  fixture_subscribe(&f, &f.client, track);
  uint8_t first = 11, second = 22;
  moq_object_t obj = {.track_id = track, .data = &first, .size = 1};
  assert(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
  fixture_receive(&f, &f.client, 1);
  /* remap subscription to a new sub_id on both sides without unsubscribing */
  uint64_t new_id = transport_subscriptions_allocate_id(
      &f.client.conn->receive_subscriptions);
  assert(transport_subscriptions_add(&f.client.conn->receive_subscriptions,
                                     track.type, track.flags, track.name,
                                     new_id));
  assert(transport_subscriptions_add(&f.server.conn->send_subscriptions,
                                     track.type, track.flags, track.name,
                                     new_id));
  obj.object_id = 1;
  obj.data = &second;
  assert(transport_publish_ex(f.server.transport, &obj) == QLINQ_SEND_SENT);
  fixture_receive(&f, &f.client, 2);
  assert(!f.client.disconnected && !f.server.disconnected);
  fixture_destroy(&f);
}

static void unknown_reliable_preface_rejected(void) {
  transport_fixture_t f;
  fixture_create(&f, 19938, NULL, NULL);
  f.client.allow_disconnect = true;
  f.server.allow_disconnect = true;
  quicly_stream_t *bogus = NULL;
  assert(quicly_open_stream(f.server.conn->quic, &bogus, 1) == 0);
  uint8_t payload = 7;
  moq_object_t obj = {.data = &payload, .size = 1};
  assert(transport_stream_write_object_frame(bogus, 999, &obj, NULL));
  FIXTURE_PUMP_UNTIL(&f, f.client.disconnected, 2000);
  assert(f.client.disconnected);
  fixture_destroy(&f);
}

int main(void) {
  monotonic_subscription_ids();
  delayed_reliable_streams(MOQ_TRACK_FLAG_RELIABLE);
  delayed_reliable_streams(0);
  retired_checkpoint_after_churn();
  reliable_remap_reopens_stream();
  unknown_reliable_preface_rejected();
  strict_alpn_rejection();
  run_mode(MOQ_TRACK_FLAG_RELIABLE);
  run_mode(0);
  run_mode(MOQ_TRACK_FLAG_FEC_ENABLED);
  run_mode(MOQ_TRACK_FLAG_FEC_RATELESS);
  puts("===DIRECTIONAL SUBSCRIPTIONS OK===");
  return 0;
}
