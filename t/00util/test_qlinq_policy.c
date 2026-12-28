/* Inspect effective native configuration through the real public bridge. */
#include "../../src/common/qlinq.c"
#include "qlinq_fixture.h"
#include "transport_internal.h"
#include "transport_recovery.h"
#include "transport_stream.h"
#include "transport_publish.h"
#include "quicly/defaults.h"
#include <assert.h>
#include <stdio.h>

static void ignore_transport_event(void *data, const transport_event_t *event) {
  (void)data;
  (void)event;
}

typedef struct {
  qlinq_context_t *context;
  qlinq_endpoint_t *expected_endpoint;
  size_t calls;
  bool allow;
  bool valid;
  uint32_t last_index;
  char last_name[64];
  char last_address[64];
  int last_family;
} iface_filter_state_t;

static bool filter_interface(void *user_data, qlinq_endpoint_t *endpoint,
                             const qlinq_interface_info_t *iface) {
  iface_filter_state_t *state = user_data;
  state->calls++;
  state->valid &= endpoint == state->expected_endpoint && iface != NULL &&
                  iface->interface_name != NULL && iface->local_address != NULL;
  /* re-entrant API calls must be rejected while the callback is active */
  state->valid &=
      qlinq_service(state->context, 0) == QLINQ_STATUS_STATE &&
      qlinq_context_last_status(state->context) == QLINQ_STATUS_INVALID;
  if (iface) {
    state->last_index = iface->interface_index;
    snprintf(state->last_name, sizeof(state->last_name), "%s",
             iface->interface_name);
    snprintf(state->last_address, sizeof(state->last_address), "%s",
             iface->local_address);
    state->last_family = iface->address_family;
  }
  return state->allow;
}

static void test_stream_policy_lifecycle(void) {
  qlinq_context_t *context = qlinq_context_create(NULL);
  assert(context);
  qlinq_endpoint_config_t config =
      qlinq_test_endpoint_config(false, 19938, NULL);
  qlinq_endpoint_t *endpoint = qlinq_connect(context, &config);
  assert(endpoint);
  qlinq_stream_config_t stream_config = {
      .name = "duplex-policy",
      .content_type = QLINQ_CONTENT_VIDEO,
      .delivery = QLINQ_DELIVERY_RATELESS,
      .repair_policy = {.present = QLINQ_REPAIR_MAX_EXTRA,
                        .max_extra_percent = 25}};
  qlinq_stream_t *publisher = qlinq_publish(endpoint, &stream_config);
  assert(publisher);
  stream_config.repair_policy.max_extra_percent = 75;
  qlinq_stream_t *subscriber = qlinq_subscribe(endpoint, &stream_config);
  assert(subscriber);
  qlinq_repair_policy_t configured;
  qlinq_effective_repair_policy_t effective;
  assert(qlinq_stream_get_repair_policy(publisher, &configured, &effective));
  assert(configured.max_extra_percent == 25 &&
         effective.max_extra_percent == 25);
  assert(effective.present == QLINQ_REPAIR_MAX_EXTRA &&
         effective.proactive_confidence == 0 &&
         effective.max_object_age_ms == 0 && effective.reactive_repair);
  assert(qlinq_stream_get_repair_policy(subscriber, &configured, &effective));
  assert(configured.max_extra_percent == 75 &&
         effective.max_extra_percent == 75);

  stream_config.repair_policy.max_extra_percent = 10;
  assert(qlinq_stream_set_repair_policy(
             publisher, &stream_config.repair_policy) == QLINQ_STATUS_OK);
  qlinq_repair_policy_t endpoint_policy = {.present = QLINQ_REPAIR_MAX_AGE,
                                           .max_object_age_ms = 90};
  assert(qlinq_endpoint_set_repair_policy(endpoint, &endpoint_policy) ==
         QLINQ_STATUS_OK);
  assert(qlinq_stream_get_repair_policy(publisher, NULL, &effective));
  assert(effective.max_extra_percent == 10 &&
         effective.max_object_age_ms == 90);
  assert(qlinq_stream_get_repair_policy(subscriber, NULL, &effective));
  assert(effective.max_extra_percent == 75 &&
         effective.max_object_age_ms == 90);

  qlinq_stream_close(publisher);
  assert(qlinq_stream_get_repair_policy(subscriber, NULL, &effective));
  assert(effective.max_extra_percent == 75);
  stream_config.repair_policy = (qlinq_repair_policy_t){0};
  publisher = qlinq_publish(endpoint, &stream_config);
  assert(publisher &&
         qlinq_stream_get_repair_policy(publisher, NULL, &effective));
  assert(effective.present == QLINQ_REPAIR_MAX_AGE &&
         effective.max_object_age_ms == 90);
  qlinq_stream_close(subscriber);
  qlinq_stream_close(publisher);

  /* Closed streams, with or without explicit overrides, consume no slots and
   * no longer constrain subsequent endpoint policy changes. */
  for (unsigned explicit_policy = 0; explicit_policy < 2; explicit_policy++) {
    stream_config.repair_policy =
        explicit_policy
            ? (qlinq_repair_policy_t){.present = QLINQ_REPAIR_MAX_INITIAL_EXTRA,
                                      .max_initial_extra_percent = 80}
            : (qlinq_repair_policy_t){0};
    for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS + 10; i++) {
      char name[64];
      snprintf(name, sizeof(name), "lifetime-%u-%zu", explicit_policy, i);
      stream_config.name = name;
      publisher = qlinq_publish(endpoint, &stream_config);
      subscriber = qlinq_subscribe(endpoint, &stream_config);
      assert(publisher && subscriber);
      qlinq_stream_close(publisher);
      qlinq_stream_close(subscriber);
    }
  }
  endpoint_policy = (qlinq_repair_policy_t){.present = QLINQ_REPAIR_MAX_EXTRA,
                                            .max_extra_percent = 50};
  assert(qlinq_endpoint_set_repair_policy(endpoint, &endpoint_policy) ==
         QLINQ_STATUS_OK);

  /* Legacy transport setters must reserve both directions atomically. */
  moq_track_id_t target = {.type = MOQ_TRACK_VIDEO,
                           .flags = MOQ_TRACK_FLAG_FEC_RATELESS,
                           .name = "atomic-policy"};
  qlinq_repair_policy_t policy = {.present = QLINQ_REPAIR_MAX_EXTRA,
                                  .max_extra_percent = 25};
  assert(transport_set_directional_track_repair_policy(
      endpoint->transport, &target, &policy, TRANSPORT_TRACK_SEND));
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    moq_track_id_t track = target;
    snprintf(track.name, sizeof(track.name), "receive-limit-%zu", i);
    assert(transport_set_directional_track_repair_policy(
        endpoint->transport, &track, &policy, TRANSPORT_TRACK_RECEIVE));
  }
  policy.max_extra_percent = 75;
  assert(!transport_set_track_repair_policy(endpoint->transport, &target,
                                            &policy));
  assert(transport_get_track_repair_policy(endpoint->transport, &target,
                                           &effective));
  assert(effective.max_extra_percent == 25);
  for (size_t i = 0; i < TRANSPORT_HARD_MAX_SUBSCRIPTIONS; i++) {
    moq_track_id_t track = target;
    snprintf(track.name, sizeof(track.name), "receive-limit-%zu", i);
    transport_clear_directional_track_repair_policy(endpoint->transport, &track,
                                                    TRANSPORT_TRACK_RECEIVE);
  }
  transport_clear_directional_track_repair_policy(endpoint->transport, &target,
                                                  TRANSPORT_TRACK_SEND);

  /* Endpoint and stream route policy lifecycle, send/receive independence, and
   * coexistence with repair policy on the same stream. */
  qlinq_route_policy_t ep_route = {
      .enabled = true, .allowed_uplinks = 0x3U, .tag = 7};
  qlinq_route_policy_t got_route = {0}, eff_route = {0};
  assert(qlinq_endpoint_set_route_policy(endpoint, &ep_route) ==
         QLINQ_STATUS_OK);
  assert(qlinq_endpoint_get_route_policy(endpoint, &got_route));
  assert(qlinq_route_policy_equal(&got_route, &ep_route));

  qlinq_stream_config_t route_stream_cfg = {
      .name = "duplex-route",
      .content_type = QLINQ_CONTENT_VIDEO,
      .delivery = QLINQ_DELIVERY_RATELESS,
      .repair_policy = {.present = QLINQ_REPAIR_MAX_EXTRA,
                        .max_extra_percent = 30},
      .route_policy = {.enabled = true, .allowed_uplinks = 0x1U, .tag = 11}};
  qlinq_stream_t *rpub = qlinq_publish(endpoint, &route_stream_cfg);
  assert(rpub);
  route_stream_cfg.repair_policy.max_extra_percent = 60;
  route_stream_cfg.route_policy = (qlinq_route_policy_t){
      .enabled = true, .allowed_uplinks = 0x2U, .tag = 22};
  qlinq_stream_t *rsub = qlinq_subscribe(endpoint, &route_stream_cfg);
  assert(rsub);

  assert(qlinq_stream_get_route_policy(rpub, &got_route, &eff_route));
  assert(got_route.allowed_uplinks == 0x1U &&
         eff_route.allowed_uplinks == 0x1U && eff_route.tag == 11);
  assert(qlinq_stream_get_repair_policy(rpub, &configured, &effective));
  assert(effective.max_extra_percent == 30);

  assert(qlinq_stream_get_route_policy(rsub, &got_route, &eff_route));
  assert(got_route.allowed_uplinks == 0x2U &&
         eff_route.allowed_uplinks == 0x2U && eff_route.tag == 22);
  assert(qlinq_stream_get_repair_policy(rsub, &configured, &effective));
  assert(effective.max_extra_percent == 60);

  /* Clearing stream route policy falls back to endpoint route policy while
   * preserving the stream's repair policy. */
  qlinq_route_policy_t clear_route = {0};
  assert(qlinq_stream_set_route_policy(rpub, &clear_route) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_route_policy(rpub, &got_route, &eff_route));
  assert(!got_route.enabled && qlinq_route_policy_equal(&eff_route, &ep_route));
  assert(qlinq_stream_get_repair_policy(rpub, NULL, &effective));
  assert(effective.max_extra_percent == 30);

  qlinq_stream_close(rpub);
  qlinq_stream_close(rsub);

  /* Flexicast group_delivery + route_policy.enabled is rejected. */
  qlinq_endpoint_config_t fc_bad = config;
  fc_bad.port = 19940;
  fc_bad.group_delivery.enabled = true;
  fc_bad.group_delivery.group_address = "239.0.0.1";
  fc_bad.group_delivery.port = 19941;
  fc_bad.route_policy = ep_route;
  assert(!qlinq_connect(context, &fc_bad));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);

  qlinq_context_destroy(context);
}

static void test_group_policy_lifecycle(void) {
  /* standalone validation and resolution */
  qlinq_group_policy_t gp;
  qlinq_effective_group_policy_t eff;
  char err[128];
  qlinq_group_policy_init(&gp);
  assert(qlinq_group_policy_validate(&gp, err, sizeof(err)));
  assert(qlinq_group_policy_resolve(&gp, NULL, &eff, err, sizeof(err)));
  assert(eff.enabled && eff.mode == QLINQ_GROUP_MODE_ALLOW);
  assert(eff.startup_rate_bytes_per_second ==
         QLINQ_GROUP_DEFAULT_STARTUP_RATE_BPS);
  assert(eff.minimum_rate_bytes_per_second == QLINQ_GROUP_DEFAULT_MIN_RATE_BPS);
  assert(eff.maximum_rate_bytes_per_second == QLINQ_GROUP_DEFAULT_MAX_RATE_BPS);
  assert(eff.feedback_timeout_ms == QLINQ_GROUP_DEFAULT_FEEDBACK_TIMEOUT_MS);
  assert(eff.missed_feedback_windows ==
         QLINQ_GROUP_DEFAULT_MISSED_FEEDBACK_WINDOWS);
  assert(eff.ready_timeout_ms == 3U * QLINQ_GROUP_DEFAULT_FEEDBACK_TIMEOUT_MS);
  assert(eff.rekey_holdoff_ms == QLINQ_GROUP_DEFAULT_REKEY_HOLDOFF_MS);
  assert(eff.max_transitions_per_sec ==
         QLINQ_GROUP_DEFAULT_MAX_TRANSITIONS_PER_SEC);
  assert(eff.receiver_join_wait_ms ==
         QLINQ_GROUP_DEFAULT_RECEIVER_JOIN_WAIT_MS);
  assert(eff.slow_member_min_rate_bytes_per_second == 0 &&
         eff.slow_member_ratio_percent == 0 &&
         eff.slow_member_sustain_ms ==
             3U * QLINQ_GROUP_DEFAULT_FEEDBACK_TIMEOUT_MS);

  /* invalid values rejected */
  qlinq_group_policy_t bad = {.present = (1U << 30)};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_MODE, .mode = 2};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_STARTUP_RATE,
                               .startup_rate_bytes_per_second = 0};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_MIN_RATE,
                               .minimum_rate_bytes_per_second = 0};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_MAX_RATE,
                               .maximum_rate_bytes_per_second = 0};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_FEEDBACK_TIMEOUT,
                               .feedback_timeout_ms = 0};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_SLOW_MEMBER_RATIO,
                               .slow_member_ratio_percent = 100};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_SLOW_MEMBER_SUSTAIN,
                               .slow_member_sustain_ms = 0};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present =
                                   QLINQ_GROUP_MIN_RATE | QLINQ_GROUP_MAX_RATE,
                               .minimum_rate_bytes_per_second = 20000,
                               .maximum_rate_bytes_per_second = 10000};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));
  bad = (qlinq_group_policy_t){.present = QLINQ_GROUP_SLOW_MEMBER_MIN_RATE |
                                          QLINQ_GROUP_MAX_RATE,
                               .slow_member_min_rate_bytes_per_second = 50000,
                               .maximum_rate_bytes_per_second = 40000};
  assert(!qlinq_group_policy_validate(&bad, err, sizeof(err)));

  /* explicit zero disables optional eviction/churn/wait limits */
  qlinq_group_policy_t disable_all = {
      .present =
          QLINQ_GROUP_AGGREGATE_RATE | QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS |
          QLINQ_GROUP_READY_TIMEOUT | QLINQ_GROUP_REKEY_HOLDOFF |
          QLINQ_GROUP_MAX_TRANSITIONS_PER_SEC | QLINQ_GROUP_RECEIVER_JOIN_WAIT |
          QLINQ_GROUP_SLOW_MEMBER_MIN_RATE | QLINQ_GROUP_SLOW_MEMBER_RATIO};
  assert(
      qlinq_group_policy_resolve(&disable_all, NULL, &eff, err, sizeof(err)));
  assert(eff.missed_feedback_windows == 0 && eff.ready_timeout_ms == 0 &&
         eff.rekey_holdoff_ms == 0 && eff.max_transitions_per_sec == 0 &&
         eff.receiver_join_wait_ms == 0 &&
         eff.slow_member_min_rate_bytes_per_second == 0 &&
         eff.slow_member_ratio_percent == 0);

  /* unset startup clamps cleanly when only max or min is narrowed */
  qlinq_group_policy_t narrow = {.present = QLINQ_GROUP_MAX_RATE |
                                            QLINQ_GROUP_FEEDBACK_TIMEOUT,
                                 .maximum_rate_bytes_per_second = 16000,
                                 .feedback_timeout_ms = 400};
  assert(qlinq_group_policy_resolve(&narrow, NULL, &eff, err, sizeof(err)));
  assert(eff.startup_rate_bytes_per_second == 16000 &&
         eff.ready_timeout_ms == 1200 && eff.slow_member_sustain_ms == 1200);

  /* storage in an absent public field must not become an override */
  qlinq_group_policy_t absent_startup = {.startup_rate_bytes_per_second = 1000};
  assert(qlinq_group_policy_resolve(&absent_startup, NULL, &eff, err,
                                    sizeof(err)));
  assert(eff.startup_rate_bytes_per_second ==
         QLINQ_GROUP_DEFAULT_STARTUP_RATE_BPS);

  /* endpoint + stream API lifecycle, legacy fallback, and direction rules */
  qlinq_context_t *context = qlinq_context_create(NULL);
  assert(context);
  qlinq_endpoint_config_t config =
      qlinq_test_endpoint_config(true, 19942, NULL);
  config.group_delivery.enabled = true;
  config.group_delivery.minimum_rate_bytes_per_second = 12000;
  config.group_delivery.feedback_timeout_ms = 500;
  config.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_MAX_RATE | QLINQ_GROUP_MISSED_FEEDBACK_WINDOWS,
      .maximum_rate_bytes_per_second = 250000,
      .missed_feedback_windows = 5};
  qlinq_endpoint_t *endpoint = qlinq_listen(context, &config);
  if (!QUICLY_HAVE_FLEXICAST) {
    assert(!endpoint);
    qlinq_context_destroy(context);
    return;
  }
  assert(endpoint);

  qlinq_group_policy_t got_ep;
  assert(qlinq_endpoint_get_group_policy(endpoint, &got_ep));
  assert(got_ep.present == config.group_policy.present &&
         got_ep.missed_feedback_windows == 5);

  /* publish stream inherits legacy group_delivery + endpoint group_policy */
  qlinq_stream_config_t pub_cfg = {
      .name = "group-pub",
      .content_type = QLINQ_CONTENT_VIDEO,
      .delivery = QLINQ_DELIVERY_RATELESS,
      .repair_policy = {.present = QLINQ_REPAIR_MAX_EXTRA,
                        .max_extra_percent = 40},
      .group_policy = {.present = QLINQ_GROUP_SLOW_MEMBER_RATIO |
                                  QLINQ_GROUP_SLOW_MEMBER_SUSTAIN,
                       .slow_member_ratio_percent = 45,
                       .slow_member_sustain_ms = 900}};
  qlinq_stream_t *pub = qlinq_publish(endpoint, &pub_cfg);
  assert(pub);
  qlinq_group_policy_t got_st;
  assert(qlinq_stream_get_group_policy(pub, &got_st, &eff));
  assert(eff.enabled && eff.minimum_rate_bytes_per_second == 12000 &&
         eff.maximum_rate_bytes_per_second == 250000 &&
         eff.feedback_timeout_ms == 500 && eff.missed_feedback_windows == 5 &&
         eff.slow_member_ratio_percent == 45 &&
         eff.slow_member_sustain_ms == 900);

  /* an unchanged update and clearing an override retain legacy defaults */
  qlinq_group_policy_t got_tp;
  assert(transport_get_group_policy(endpoint->transport, &got_tp));
  assert(got_tp.present == config.group_policy.present &&
         got_tp.missed_feedback_windows == 5);
  assert(qlinq_endpoint_set_group_policy(endpoint, &got_ep) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_group_policy(pub, NULL, &eff));
  assert(eff.minimum_rate_bytes_per_second == 12000 &&
         eff.feedback_timeout_ms == 500);
  qlinq_group_policy_t override = got_ep;
  override.present |= QLINQ_GROUP_MIN_RATE;
  override.minimum_rate_bytes_per_second = 16000;
  assert(qlinq_endpoint_set_group_policy(endpoint, &override) ==
         QLINQ_STATUS_OK);
  assert(qlinq_stream_get_group_policy(pub, NULL, &eff));
  assert(eff.minimum_rate_bytes_per_second == 16000);
  assert(qlinq_endpoint_set_group_policy(endpoint, &got_ep) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_group_policy(pub, NULL, &eff));
  assert(eff.minimum_rate_bytes_per_second == 12000);

  override = got_ep;
  override.present |= QLINQ_GROUP_MAX_RATE;
  override.maximum_rate_bytes_per_second = 10000;
  assert(qlinq_endpoint_set_group_policy(endpoint, &override) ==
         QLINQ_STATUS_INVALID);

  /* reliable streams reject non-zero group policy */
  qlinq_stream_config_t rel_cfg = {.name = "group-rel",
                                   .content_type = QLINQ_CONTENT_DATA,
                                   .delivery = QLINQ_DELIVERY_RELIABLE,
                                   .group_policy = pub_cfg.group_policy};
  assert(!qlinq_publish(endpoint, &rel_cfg));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  rel_cfg.group_policy = (qlinq_group_policy_t){0};
  qlinq_stream_t *rel = qlinq_publish(endpoint, &rel_cfg);
  assert(rel);
  assert(qlinq_stream_set_group_policy(rel, &pub_cfg.group_policy) ==
         QLINQ_STATUS_INVALID);
  assert(qlinq_stream_get_group_policy(rel, NULL, &eff) && !eff.enabled);
  qlinq_stream_close(rel);

  /* aggregate_rate and receiver_join_wait rejected on publish stream */
  qlinq_group_policy_t agg_only = {.present = QLINQ_GROUP_AGGREGATE_RATE,
                                   .aggregate_rate_bytes_per_second = 100000};
  assert(!qlinq_group_policy_resolve(NULL, &agg_only, &eff, NULL, 0));
  assert(qlinq_stream_set_group_policy(pub, &agg_only) == QLINQ_STATUS_INVALID);
  qlinq_group_policy_t join_wait = {.present = QLINQ_GROUP_RECEIVER_JOIN_WAIT,
                                    .receiver_join_wait_ms = 1234};
  assert(qlinq_stream_set_group_policy(pub, &join_wait) ==
         QLINQ_STATUS_INVALID);

  /* subscribe stream allows mode + receiver_join_wait, rejects source knobs */
  qlinq_stream_config_t sub_cfg = {.name = "group-sub",
                                   .content_type = QLINQ_CONTENT_VIDEO,
                                   .delivery = QLINQ_DELIVERY_DATAGRAM,
                                   .group_policy = join_wait};
  qlinq_stream_t *sub = qlinq_subscribe(endpoint, &sub_cfg);
  assert(sub && qlinq_stream_get_group_policy(sub, &got_st, &eff));
  assert(eff.receiver_join_wait_ms == 1234);
  qlinq_group_policy_t src_only = {.present = QLINQ_GROUP_MIN_RATE,
                                   .minimum_rate_bytes_per_second = 8000};
  assert(qlinq_stream_set_group_policy(sub, &src_only) == QLINQ_STATUS_INVALID);
  qlinq_group_policy_t sub_uni = {.present = QLINQ_GROUP_MODE,
                                  .mode = QLINQ_GROUP_MODE_UNICAST_ONLY};
  assert(qlinq_stream_set_group_policy(sub, &sub_uni) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_group_policy(sub, NULL, &eff) && !eff.enabled &&
         eff.mode == QLINQ_GROUP_MODE_UNICAST_ONLY);

  /* clearing stream group policy preserves coexisting repair policy */
  qlinq_group_policy_t clear_gp = {0};
  qlinq_effective_repair_policy_t rep_eff;
  assert(qlinq_stream_set_group_policy(pub, &clear_gp) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_repair_policy(pub, NULL, &rep_eff) &&
         rep_eff.max_extra_percent == 40);

  /* live endpoint update rejects conflict with stream min > new endpoint max */
  qlinq_group_policy_t pub_hi_min = {.present = QLINQ_GROUP_MIN_RATE,
                                     .minimum_rate_bytes_per_second = 50000};
  assert(qlinq_stream_set_group_policy(pub, &pub_hi_min) == QLINQ_STATUS_OK);
  qlinq_group_policy_t ep_low_max = {.present = QLINQ_GROUP_MAX_RATE,
                                     .maximum_rate_bytes_per_second = 30000};
  assert(qlinq_endpoint_set_group_policy(endpoint, &ep_low_max) ==
         QLINQ_STATUS_INVALID);
  qlinq_group_policy_t ep_ok = {.present = QLINQ_GROUP_MAX_RATE |
                                           QLINQ_GROUP_AGGREGATE_RATE,
                                .maximum_rate_bytes_per_second = 200000,
                                .aggregate_rate_bytes_per_second = 150000};
  assert(qlinq_endpoint_set_group_policy(endpoint, &ep_ok) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_group_policy(pub, NULL, &eff));
  assert(eff.minimum_rate_bytes_per_second == 50000 &&
         eff.maximum_rate_bytes_per_second == 200000 &&
         eff.aggregate_rate_bytes_per_second == 150000);

  qlinq_stream_close(pub);
  qlinq_stream_close(sub);
  qlinq_context_destroy(context);
}

typedef struct {
  qlinq_context_t *ctx;
  uint8_t preferred_uplink;
  bool defer_reliable;
  bool force_bad_datagram;
  uint64_t split_work_id;
  uint8_t source_uplink, parity_uplink;
  uint32_t retry_after_ms;
  size_t datagram_calls;
  size_t repair_calls;
  size_t reliable_calls;
  size_t outcomes;
  size_t destroy_calls;
  uint32_t last_outcome_uplinks;
  uint64_t last_outcome_tag;
  bool reentrant_rejected;
  bool used_standby_datagram;
  bool used_standby_reliable;
  uint64_t last_budget_us;
} custom_sched_t;

static qlinq_scheduler_result_t
custom_plan_dgram_cb(void *user_data, qlinq_endpoint_t *ep,
                     const qlinq_scheduler_datagram_input_t *in,
                     qlinq_scheduler_datagram_plan_t *plan) {
  custom_sched_t *st = user_data;
  assert(ep != NULL && in != NULL && plan != NULL);
  st->reentrant_rejected &=
      qlinq_service(st->ctx, 0) == QLINQ_STATUS_STATE &&
      qlinq_context_last_status(st->ctx) == QLINQ_STATUS_INVALID;
  assert(in->block_k > 0);
  st->last_budget_us = in->remaining_budget_us;
  for (size_t i = 0; i < in->path_count; i++) {
    const qlinq_scheduler_path_t *path = &in->paths[i];
    assert(path->owd_us > 0);
    if (in->route_policy.enabled &&
        !(in->route_policy.allowed_uplinks & (UINT32_C(1) << path->uplink_id)))
      assert(!path->policy_allowed && path->capacity == 0);
  }
  if (in->reason == QLINQ_SCHEDULER_REASON_REPAIR) {
    assert(in->importance_class == QLINQ_IMPORTANCE_URGENT_REPAIR);
    st->repair_calls++;
    for (size_t i = 0; i < in->path_count; i++) {
      if (in->paths[i].policy_allowed &&
          in->paths[i].uplink_id == st->preferred_uplink &&
          in->paths[i].capacity >= in->repair_symbol_count) {
        plan->repair_symbols_by_path[i] = in->repair_symbol_count;
        return QLINQ_SCHEDULER_COMMIT;
      }
    }
    for (size_t i = 0; i < in->path_count; i++) {
      if (in->paths[i].policy_allowed &&
          in->paths[i].capacity >= in->repair_symbol_count) {
        plan->repair_symbols_by_path[i] = in->repair_symbol_count;
        return QLINQ_SCHEDULER_COMMIT;
      }
    }
    return QLINQ_SCHEDULER_DEFER;
  }
  assert(in->block_k == in->data_symbols);
  if (in->keyframe)
    assert(in->importance_class == QLINQ_IMPORTANCE_KEYFRAME_AUDIO);
  st->datagram_calls++;
  if (st->force_bad_datagram) {
    /* incomplete initial coverage must fail validation */
    plan->source_symbols[0] = 0;
    return QLINQ_SCHEDULER_COMMIT;
  }
  if (in->delivery == QLINQ_DELIVERY_FIXEDRATE) {
    /* Put parity on an earlier path than the sources. Total rows per path
     * alone cannot identify which FEC symbols belong on each uplink. */
    assert(in->path_count >= 2 && in->default_parity_symbols == 1);
    size_t source = 1;
    while (source < in->path_count &&
           in->paths[source].uplink_id == in->paths[0].uplink_id)
      ++source;
    assert(source < in->path_count);
    plan->source_symbols[source] = in->data_symbols;
    plan->parity_symbols = plan->parity_symbols_by_path[0] = 1;
    st->split_work_id = in->work_id;
    st->source_uplink = in->paths[source].uplink_id;
    st->parity_uplink = in->paths[0].uplink_id;
    return QLINQ_SCHEDULER_COMMIT;
  }
  size_t chosen = SIZE_MAX;
  for (size_t i = 0; i < in->path_count; i++) {
    if (in->paths[i].policy_allowed &&
        in->paths[i].uplink_id == st->preferred_uplink) {
      chosen = i;
      break;
    }
  }
  if (chosen == SIZE_MAX) {
    for (size_t i = 0; i < in->path_count; i++) {
      if (in->paths[i].policy_allowed) {
        chosen = i;
        break;
      }
    }
  }
  if (chosen == SIZE_MAX)
    return QLINQ_SCHEDULER_DEFER;
  st->used_standby_datagram |= in->paths[chosen].standby;
  plan->source_symbols[chosen] = in->data_symbols;
  plan->parity_symbols = in->default_parity_symbols;
  plan->parity_symbols_by_path[chosen] = in->default_parity_symbols;
  plan->path_tokens[chosen] = in->paths[chosen].path_token;
  plan->topology_generation = in->topology_generation;
  return QLINQ_SCHEDULER_COMMIT;
}

static qlinq_scheduler_result_t
custom_select_rel_cb(void *user_data, qlinq_endpoint_t *ep,
                     const qlinq_scheduler_reliable_input_t *in,
                     qlinq_scheduler_reliable_plan_t *plan) {
  custom_sched_t *st = user_data;
  assert(ep != NULL && in != NULL && plan != NULL);
  st->reliable_calls++;
  st->reentrant_rejected &=
      qlinq_service(st->ctx, 0) == QLINQ_STATUS_STATE &&
      qlinq_context_last_status(st->ctx) == QLINQ_STATUS_INVALID;
  if (st->defer_reliable) {
    plan->retry_after_ms = st->retry_after_ms;
    return QLINQ_SCHEDULER_DEFER;
  }
  for (size_t w = 0; w < in->work_count; w++) {
    uint32_t mask = in->work[w].allowed_path_mask;
    if (mask == 0)
      continue;
    size_t chosen = (size_t)__builtin_ctz(mask);
    for (size_t p = 0; p < in->path_count; p++) {
      if ((mask & (UINT32_C(1) << p)) != 0 &&
          in->paths[p].uplink_id == st->preferred_uplink) {
        chosen = p;
        break;
      }
    }
    assert(in->paths[chosen].owd_us > 0);
    st->used_standby_reliable |= in->paths[chosen].standby;
    plan->work_id = in->work[w].work_id;
    plan->path_token = in->paths[chosen].path_token;
    plan->topology_generation = in->topology_generation;
    return QLINQ_SCHEDULER_COMMIT;
  }
  return QLINQ_SCHEDULER_DEFER;
}

static void custom_outcome_cb(void *user_data, qlinq_endpoint_t *ep,
                              const qlinq_scheduler_outcome_t *out) {
  custom_sched_t *st = user_data;
  assert(ep != NULL && out != NULL);
  st->outcomes++;
  st->last_outcome_uplinks = out->uplink_mask;
  st->last_outcome_tag = out->tag;
}

static void custom_destroy_cb(void *user_data, qlinq_endpoint_t *ep) {
  custom_sched_t *st = user_data;
  assert(ep != NULL);
  st->destroy_calls++;
}

static const transport_staged_dgram_t *
staged_dgram_at(const transport_conn_t *conn, size_t idx) {
  return &conn->dgram_stage[(conn->dgram_stage_head + idx) %
                            QLINQ_DGRAM_STAGE_CAPACITY];
}

static uint8_t first_mask_uplink(transport_t *tx, transport_conn_t *conn,
                                 const transport_path_mask_t *mask) {
  size_t path = transport_path_mask_next(mask, 0);
  size_t physical = 0;
  assert(path != SIZE_MAX && transport_conn_resolve_quic_path(
                                 tx, conn, path, true, NULL, &physical));
  return tx->sockets[physical].uplink_id;
}

/* leave control pending while the only allowed application uplink is standby;
 * service one packet at a time to observe the mixed batch */
static void test_mixed_control_standby(qlinq_context_t *ctx, transport_t *tx,
                                       qlinq_stream_t *pub_a,
                                       qlinq_stream_t *pub_b,
                                       custom_sched_t *outcomes) {
  transport_conn_t *conn = tx->conns[0];
  uint32_t uplink_mask =
      UINT32_C(1) << first_mask_uplink(tx, conn, &conn->standby_path_mask);
  outcomes->last_outcome_uplinks = 0;
  outcomes->last_outcome_tag = 0;
  qlinq_stream_t *pub =
      pub_a->route_policy.allowed_uplinks == uplink_mask ? pub_a : pub_b;
  assert(pub->route_policy.allowed_uplinks == uplink_mask);
  const track_subscription_t *sub = transport_subscriptions_find_const(
      &conn->send_subscriptions, &pub->track);
  assert(sub && sub->stream);
  const transport_stream_ctx_t *app = sub->stream->data;
  size_t emitted = app->emitted_bytes;
  size_t packet_budget = tx->limits.max_packets_per_service;
  qlinq_scheduler_ops_t saved_ops = tx->scheduler_ops;
  tx->scheduler_ops.select_reliable = NULL;
  tx->scheduler_ops.capabilities &= ~QLINQ_SCHEDULER_CAP_RELIABLE;
  tx->limits.max_packets_per_service = 1;

  qlinq_record_t rec = {.group_id = 3,
                        .sequence = 1,
                        .data = (const uint8_t *)"standby",
                        .size = 7};
  assert(qlinq_stream_send(pub, &rec) == QLINQ_SEND_SENT);
  for (size_t i = 0; i < 200; i++)
    assert(transport_stream_write_track_frame(
        conn->stream, QLINQ_WIRE_KEYFRAME_REQUEST, sub->alias, &pub->track));
  assert(transport_stream_control_pending(conn->stream));
  for (size_t i = 0; i < 100 && app->emitted_bytes == emitted &&
                     transport_stream_control_pending(conn->stream);
       i++)
    assert(qlinq_test_service_drain(ctx, 1) == QLINQ_STATUS_OK);
  assert(app->emitted_bytes > emitted &&
         transport_stream_control_pending(conn->stream));
  assert(outcomes->last_outcome_uplinks == uplink_mask);
  assert(outcomes->last_outcome_tag == pub->route_policy.tag);
  tx->limits.max_packets_per_service = packet_budget;
  tx->scheduler_ops = saved_ops;
}

static void test_scheduler_contract_and_enforcement(void) {
  qlinq_context_t *sctx = qlinq_context_create(NULL);
  assert(sctx);

  qlinq_scheduler_ops_t valid_ops = {
      .version = QLINQ_SCHEDULER_OPS_VERSION,
      .struct_size = sizeof(qlinq_scheduler_ops_t),
      .name = "custom-test",
      .capabilities = QLINQ_SCHEDULER_CAP_DATAGRAM |
                      QLINQ_SCHEDULER_CAP_FIXEDRATE |
                      QLINQ_SCHEDULER_CAP_RATELESS |
                      QLINQ_SCHEDULER_CAP_REPAIR | QLINQ_SCHEDULER_CAP_RELIABLE,
      .plan_datagram = custom_plan_dgram_cb,
      .select_reliable = custom_select_rel_cb,
      .on_outcome = custom_outcome_cb,
      .on_destroy = custom_destroy_cb};
  assert(transport_scheduler_ops_valid(&valid_ops));

  assert(transport_scheduler_budget_us(0, 9000) == 0);
  assert(transport_scheduler_budget_us(9001, 9000) == 1);
  assert(transport_scheduler_budget_us(752999, 9000) == 743);

  /* verify registration validation */
  qlinq_scheduler_ops_t bad_ops = valid_ops;
  bad_ops.version = 1;
  assert(!transport_scheduler_ops_valid(&bad_ops));
  bad_ops = valid_ops;
  bad_ops.struct_size = sizeof(qlinq_scheduler_ops_t) - 1;
  assert(!transport_scheduler_ops_valid(&bad_ops));
  bad_ops = valid_ops;
  bad_ops.name = "";
  assert(!transport_scheduler_ops_valid(&bad_ops));
  bad_ops = valid_ops;
  bad_ops.capabilities |= QLINQ_SCHEDULER_CAP_REPLICATION;
  assert(!transport_scheduler_ops_valid(&bad_ops));
  bad_ops = valid_ops;
  bad_ops.capabilities |= QLINQ_SCHEDULER_CAP_FLEXICAST;
  assert(!transport_scheduler_ops_valid(&bad_ops));

  /* verify direct validator rejection of stale tokens, forbidden paths,
   * incomplete coverage, replication, and exceeded capacity */
  qlinq_scheduler_path_t vpaths[2] = {{.path_token = 0x101,
                                       .uplink_id = 0,
                                       .active = true,
                                       .egress_confined = true,
                                       .policy_allowed = true,
                                       .datagram_payload_limit = 1200,
                                       .queue_available = 10,
                                       .capacity = 4},
                                      {.path_token = 0x102,
                                       .uplink_id = 1,
                                       .active = true,
                                       .egress_confined = true,
                                       .policy_allowed = false,
                                       .datagram_payload_limit = 1200,
                                       .queue_available = 10,
                                       .capacity = 4}};
  qlinq_scheduler_datagram_input_t vin = {
      .work_id = 1,
      .peer_id = 1,
      .topology_generation = 7,
      .reason = QLINQ_SCHEDULER_REASON_INITIAL,
      .delivery = QLINQ_DELIVERY_FIXEDRATE,
      .symbol_size = 512,
      .data_symbols = 2,
      .min_parity_symbols = 1,
      .default_parity_symbols = 1,
      .max_parity_symbols = 2,
      .route_policy = {.enabled = true, .allowed_uplinks = 0x1U},
      .paths = vpaths,
      .path_count = 2};
  qlinq_scheduler_datagram_plan_t vplan = {.source_symbols = {2, 0},
                                           .parity_symbols = 1,
                                           .parity_symbols_by_path = {1, 0},
                                           .path_tokens = {0x101, 0},
                                           .topology_generation = 7};
  assert(transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vplan.parity_symbols = vplan.parity_symbols_by_path[0] = 0;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vin.remaining_budget_us = 731;
  assert(transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vin.remaining_budget_us = 0;
  vplan.parity_symbols = vplan.parity_symbols_by_path[0] = 1;
  /* stale token */
  vplan.path_tokens[0] = 0x999;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vplan.path_tokens[0] = 0x101;
  /* stale topology_generation */
  vplan.topology_generation = 6;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vplan.topology_generation = 7;
  /* forbidden path (uplink 1 disallowed) */
  vplan.source_symbols[0] = 1;
  vplan.source_symbols[1] = 1;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  /* incomplete initial coverage */
  vplan.source_symbols[0] = 1;
  vplan.source_symbols[1] = 0;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  /* unsupported replication (3 > 2 data_symbols) */
  vplan.source_symbols[0] = 3;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  /* One native path cannot fit two sources and three parity rows. */
  vin.max_parity_symbols = 4;
  vplan.source_symbols[0] = 2;
  vplan.parity_symbols = 3;
  vplan.parity_symbols_by_path[0] = 3;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));

  /* Each native path fits in isolation, but both draw on the same socket.
   * Test the packet and byte limits independently at their exact boundaries. */
  vpaths[1].uplink_id = 0;
  vpaths[1].policy_allowed = true;
  size_t packet_bytes = vin.symbol_size + QLINQ_WIRE_FEC_HEADER_SIZE +
                        QLINQ_DATAGRAM_QUIC_OVERHEAD_BYTES;
  for (size_t i = 0; i < 2; i++) {
    vpaths[i].incarnation = 17;
    vpaths[i].egress_packets_available = 3;
    vpaths[i].egress_bytes_available = 3 * packet_bytes;
  }
  vplan = (qlinq_scheduler_datagram_plan_t){.source_symbols = {1, 1},
                                            .parity_symbols = 1,
                                            .parity_symbols_by_path = {1, 0},
                                            .path_tokens = {0x101, 0x102},
                                            .topology_generation = 7};
  assert(transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vpaths[0].egress_packets_available = vpaths[1].egress_packets_available = 2;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));
  vpaths[0].egress_packets_available = vpaths[1].egress_packets_available = 3;
  vpaths[0].egress_bytes_available = vpaths[1].egress_bytes_available =
      3 * packet_bytes - 1;
  assert(!transport_scheduler_validate_datagram_plan(&valid_ops, &vin, &vplan));

  /* live two-path session with custom scheduler */
  custom_sched_t sched_state = {
      .ctx = sctx, .preferred_uplink = 1, .reentrant_rejected = true};
  qlinq_endpoint_config_t srv_cfg = {
      .bind_addresses = {"127.0.0.1", "127.0.0.2"},
      .bind_address_count = 2,
      .path_interface_names = {"lo"},
      .path_interface_count = 1,
      .port = 20249,
      .security = {.certificate_file = "t/assets/verified.crt",
                   .private_key_file = "t/assets/verified.key",
                   .allow_insecure_peer = true},
      .scheduler_ops = &valid_ops,
      .scheduler_user_data = &sched_state};
  qlinq_endpoint_config_t bad_limit = srv_cfg;
  bad_limit.max_active_paths = TRANSPORT_MAX_SEND_PATHS + 1;
  assert(!transport_endpoint_config_valid(&bad_limit, false));
  qlinq_endpoint_t *srv = qlinq_listen(sctx, &srv_cfg);
  assert(srv);
  /* manual distinct uplink IDs on loopback sockets to test uplink steering */
  srv->transport->sockets[0].uplink_id = 0;
  srv->transport->sockets[0].egress_confined = true;
  srv->transport->sockets[1].uplink_id = 1;
  srv->transport->sockets[1].egress_confined = true;

  qlinq_endpoint_config_t cli_cfg = {
      .bind_addresses = {"127.0.0.1", "127.0.0.2"},
      .bind_address_count = 2,
      .remote_addresses = {"127.0.0.1", "127.0.0.2"},
      .remote_address_count = 2,
      .path_interface_names = {"lo"},
      .path_interface_count = 1,
      .port = 20249,
      .security = {.allow_insecure_peer = true}};
  qlinq_endpoint_t *cli = qlinq_connect(sctx, &cli_cfg);
  assert(cli);

  qlinq_stream_config_t dgram_cfg = {.name = "sched-dgram",
                                     .content_type = QLINQ_CONTENT_DATA,
                                     .delivery = QLINQ_DELIVERY_DATAGRAM};
  qlinq_stream_config_t rel_a_cfg = {.name = "sched-rel-a",
                                     .content_type = QLINQ_CONTENT_DATA,
                                     .delivery = QLINQ_DELIVERY_RELIABLE};
  qlinq_stream_config_t rel_b_cfg = {.name = "sched-rel-b",
                                     .content_type = QLINQ_CONTENT_DATA,
                                     .delivery = QLINQ_DELIVERY_RELIABLE};
  qlinq_stream_t *pub_dgram = qlinq_publish(srv, &dgram_cfg);
  qlinq_stream_t *sub_dgram = qlinq_subscribe(cli, &dgram_cfg);
  qlinq_stream_t *pub_rel_a = qlinq_publish(srv, &rel_a_cfg);
  qlinq_stream_t *sub_rel_a = qlinq_subscribe(cli, &rel_a_cfg);
  qlinq_stream_t *pub_rel_b = qlinq_publish(srv, &rel_b_cfg);
  qlinq_stream_t *sub_rel_b = qlinq_subscribe(cli, &rel_b_cfg);
  assert(pub_dgram && sub_dgram && pub_rel_a && sub_rel_a && pub_rel_b &&
         sub_rel_b);

  qlinq_stream_config_t coded_cfg = {.name = "split-rows",
                                     .content_type = QLINQ_CONTENT_VIDEO,
                                     .delivery = QLINQ_DELIVERY_FIXEDRATE};
  qlinq_stream_t *coded = qlinq_publish(srv, &coded_cfg);
  assert(coded && qlinq_subscribe(cli, &coded_cfg));

  size_t joined = 0;
  size_t validated_paths = 0;
  for (int i = 0; i < 2000; i++) {
    assert(qlinq_service(sctx, 1) == QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED)
        joined++;
      qlinq_event_release(&ev);
    }
    qlinq_peer_info_t pinfo = {0};
    if (cli->peers && qlinq_endpoint_get_peer(cli, cli->peers->id, &pinfo))
      validated_paths = pinfo.paths_validated;
    if (joined >= 4 && validated_paths >= 1)
      break;
  }
  assert(joined >= 4 && validated_paths >= 1);

  uint8_t coded_payload[1800] = {0};
  qlinq_record_t coded_record = {.group_id = 1,
                                 .sequence = 1,
                                 .keyframe = true,
                                 .data = coded_payload,
                                 .size = sizeof(coded_payload)};
  assert(qlinq_stream_send(coded, &coded_record) == QLINQ_SEND_SENT);
  transport_conn_t *sender = transport_connection_at(srv->transport, 0);
  size_t sources = 0, parity = 0;
  assert(sched_state.split_work_id);
  for (size_t i = 0; i < sender->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *row = staged_dgram_at(sender, i);
    if (row->meta.work_id != sched_state.split_work_id)
      continue;
    qlinq_wire_fec_header_t header;
    assert(qlinq_wire_decode_fec_header(row->data, row->len, &header) ==
           QLINQ_WIRE_OK);
    bool is_parity = header.symbol_index >= header.data_symbols;
    assert(row->deadline.is_parity == is_parity);
    assert(row->meta.uplink_id ==
           (is_parity ? sched_state.parity_uplink : sched_state.source_uplink));
    if (is_parity)
      ++parity;
    else
      ++sources;
  }
  assert(sources == 2 && parity == 1);

  /* 1. Custom scheduler steers datagram to preferred_uplink = 1 */
  uint8_t payload[256];
  memset(payload, 0x33, sizeof(payload));
  qlinq_record_t rec = {
      .group_id = 1, .sequence = 1, .data = payload, .size = sizeof(payload)};
  sched_state.preferred_uplink = 1;
  assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_SENT);
  assert(sched_state.datagram_calls >= 1);
  assert(sched_state.last_budget_us == 0);
  assert(sched_state.last_outcome_uplinks == (1U << 1));
  assert(sched_state.reentrant_rejected);

  /* 2. Switch preferred_uplink = 0: generic resolver imposes no preference */
  sched_state.preferred_uplink = 0;
  rec.sequence = 2;
  assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_SENT);
  assert(sched_state.last_outcome_uplinks == (1U << 0));

  /* 3. Rejected proposal sends no partial object and increments
   * scheduler_validation_errors */
  sched_state.force_bad_datagram = true;
  rec.sequence = 3;
  assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_WOULD_BLOCK);
  sched_state.force_bad_datagram = false;
  qlinq_endpoint_stats_t estats = {0};
  assert(qlinq_endpoint_get_stats(srv, &estats));
  assert(estats.scheduler_validation_errors >= 1);

  /* 4. Defer reliable stream while datagrams continue to progress */
  sched_state.defer_reliable = true;
  sched_state.retry_after_ms = 0;
  qlinq_record_t rel_rec = {
      .group_id = 1, .sequence = 1, .data = "rel-deferred", .size = 12};
  assert(qlinq_stream_send(pub_rel_a, &rel_rec) == QLINQ_SEND_SENT);
  rec.sequence = 4;
  assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_SENT);

  bool dgram_4_received = false;
  bool rel_received_while_deferred = false;
  for (int i = 0; i < 100; i++) {
    assert(qlinq_service(sctx, 1) == QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.stream == sub_dgram && ev.record.sequence == 4)
          dgram_4_received = true;
        if (ev.stream == sub_rel_a)
          rel_received_while_deferred = true;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(dgram_4_received);
  assert(!rel_received_while_deferred);
  assert(qlinq_endpoint_get_stats(srv, &estats));
  assert(estats.scheduler_defers >= 1);

  /* 5. Wake scheduler and deliver deferred reliable record */
  sched_state.defer_reliable = false;
  assert(qlinq_endpoint_wake_scheduler(srv) == QLINQ_STATUS_OK);
  bool rel_received_after_wake = false;
  for (int i = 0; i < 200 && !rel_received_after_wake; i++) {
    assert(qlinq_service(sctx, 1) == QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub_rel_a)
        rel_received_after_wake = true;
      qlinq_event_release(&ev);
    }
  }
  assert(rel_received_after_wake);

  /* 6. Disjoint reliable stream route_policy masks and policy transition
   * drain enforcement */
  qlinq_route_policy_t pol_a = {
      .enabled = true, .allowed_uplinks = 0x1U, .tag = 100};
  qlinq_route_policy_t pol_b = {
      .enabled = true, .allowed_uplinks = 0x2U, .tag = 200};
  /* Per-record route_policy on a reliable stream that differs from the
   * stream's effective route policy is rejected with QLINQ_SEND_INVALID. */
  qlinq_record_t rec_a = {.group_id = 2,
                          .sequence = 1,
                          .data = (const uint8_t *)"uplink-zero",
                          .size = 11,
                          .route_policy = pol_a};
  assert(qlinq_stream_send(pub_rel_a, &rec_a) == QLINQ_SEND_INVALID);

  /* Limit the connection to one active path. Both singleton route masks
   * must still send, including the one that permits only a standby uplink. */
  transport_t *tx = srv->transport;
  tx->max_active_paths = 1;
  assert(tx->conn_count == 1);
  transport_sched_refresh_paths(tx, tx->conns[0], transport_now_ms(tx), true);
  for (size_t uplink = 0; uplink < 2; ++uplink) {
    rec.sequence++;
    rec.route_policy = uplink == 0 ? pol_a : pol_b;
    rec.deadline_mode = QLINQ_DEADLINE_FINITE;
    rec.deadline_budget_us = 50321;
    rec.keyframe = true;
    assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_SENT);
    assert(sched_state.last_outcome_uplinks == (UINT32_C(1) << uplink));
    assert(sched_state.last_budget_us > 0 &&
           sched_state.last_budget_us <= 50321);
  }
  assert(sched_state.used_standby_datagram);

  assert(qlinq_stream_set_route_policy(pub_rel_a, &pol_a) == QLINQ_STATUS_OK);
  assert(qlinq_stream_set_route_policy(pub_rel_b, &pol_b) == QLINQ_STATUS_OK);

  /* Matching per-record route_policy or zero-initialized route_policy is
   * accepted once any earlier stream bytes under the old policy have drained.
   */
  rec_a.route_policy = (qlinq_route_policy_t){0};
  qlinq_send_result_t res_a = qlinq_stream_send(pub_rel_a, &rec_a);
  if (res_a == QLINQ_SEND_WOULD_BLOCK) {
    assert(!qlinq_stream_is_writable(pub_rel_a));
    for (int i = 0; i < 200 && !qlinq_stream_is_writable(pub_rel_a); i++) {
      assert(qlinq_service(sctx, 2) == QLINQ_STATUS_OK);
      qlinq_event_t ev;
      while (qlinq_next_event(sctx, &ev))
        qlinq_event_release(&ev);
    }
    assert(qlinq_stream_is_writable(pub_rel_a));
    res_a = qlinq_stream_send(pub_rel_a, &rec_a);
  }
  assert(res_a == QLINQ_SEND_SENT);

  qlinq_record_t rec_b = {.group_id = 2,
                          .sequence = 1,
                          .data = (const uint8_t *)"uplink-one",
                          .size = 10,
                          .route_policy = pol_b};
  assert(qlinq_stream_send(pub_rel_b, &rec_b) == QLINQ_SEND_SENT);

  bool got_a = false, got_b = false;
  for (int i = 0; i < 300 && (!got_a || !got_b); i++) {
    assert(qlinq_service(sctx, 1) == QLINQ_STATUS_OK);
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD) {
        if (ev.stream == sub_rel_a && ev.record.group_id == 2)
          got_a = true;
        if (ev.stream == sub_rel_b && ev.record.group_id == 2)
          got_b = true;
      }
      qlinq_event_release(&ev);
    }
  }
  assert(got_a && got_b);
  assert(sched_state.used_standby_reliable);

  /* the built-in planner must also reach an exclusively permitted standby;
   * check the staged row's native path before servicing either endpoint */
  tx->scheduler_ops.capabilities = QLINQ_SCHEDULER_CAP_RELIABLE;
  transport_conn_t *conn = tx->conns[0];
  uint8_t standby_uplink =
      first_mask_uplink(tx, conn, &conn->standby_path_mask);
  rec.route_policy = (qlinq_route_policy_t){
      .enabled = true,
      .allowed_uplinks = UINT32_C(1) << standby_uplink,
      .tag = 331,
  };
  rec.sequence++;
  assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_SENT);
  size_t staged = 0;
  for (size_t i = 0; i < conn->dgram_stage_count; ++i) {
    const transport_staged_dgram_t *row = staged_dgram_at(conn, i);
    if (row->meta.route_policy.tag == rec.route_policy.tag) {
      assert(row->meta.uplink_id == standby_uplink);
      assert(
          transport_path_mask_test(&conn->standby_path_mask, row->quic_path));
      staged++;
    }
  }
  assert(staged > 0);
  rec.route_policy.allowed_uplinks = 0;
  rec.sequence++;
  assert(qlinq_stream_send(pub_dgram, &rec) == QLINQ_SEND_WOULD_BLOCK);
  tx->scheduler_ops.capabilities = valid_ops.capabilities;

  test_mixed_control_standby(sctx, tx, pub_rel_a, pub_rel_b, &sched_state);

  qlinq_context_destroy(sctx);
  assert(sched_state.destroy_calls == 1);
}

int main(void) {
  test_stream_policy_lifecycle();
  test_group_policy_lifecycle();
  test_scheduler_contract_and_enforcement();
  qlinq_context_t *context = qlinq_context_create(NULL);
  assert(context);
  qlinq_endpoint_config_t config =
      qlinq_test_endpoint_config(false, 19938, NULL);
  for (unsigned cc = QLINQ_CC_DEFAULT; cc <= QLINQ_CC_CUBIC; cc++) {
    for (unsigned pacing = QLINQ_PACING_DEFAULT; pacing <= QLINQ_PACING_ENABLED;
         pacing++) {
      config.congestion_control = (qlinq_congestion_control_t)cc;
      config.pacing = (qlinq_pacing_t)pacing;
      qlinq_endpoint_t *endpoint = qlinq_connect(context, &config);
      assert(endpoint);
      quicly_init_cc_t *expected = cc == QLINQ_CC_PICO ? &quicly_cc_pico_init
                                   : cc == QLINQ_CC_CUBIC
                                       ? &quicly_cc_cubic_init
                                       : &quicly_cc_reno_init;
      assert(endpoint->transport->quic_ctx.egress[0].cc.init_cc == expected);
      assert(endpoint->transport->quic_ctx.egress[0].pacing ==
             (pacing == QLINQ_PACING_ENABLED));
      assert(endpoint->transport->quic_ctx.egress[0].cc.initcwnd_packets ==
             100);
      qlinq_endpoint_close(endpoint);
    }
  }
  const uint32_t probe_intervals[] = {0, 250, UINT32_MAX};
  for (size_t i = 0; i < sizeof(probe_intervals) / sizeof(probe_intervals[0]);
       i++) {
    config.path_probe_interval_ms = probe_intervals[i];
    qlinq_endpoint_t *endpoint = qlinq_connect(context, &config);
    assert(endpoint &&
           endpoint->transport->path_probe_interval_ms == probe_intervals[i]);
    qlinq_endpoint_close(endpoint);
  }
  config.path_probe_interval_ms = 0;
  /* Exercise the actual native connection: BBR cannot allocate a path unless
   * the public policy enabled its required pacer. */
  config.congestion_control = QLINQ_CC_BBR;
  for (unsigned pacing = QLINQ_PACING_DEFAULT; pacing <= QLINQ_PACING_ENABLED;
       pacing++) {
    config.pacing = (qlinq_pacing_t)pacing;
    qlinq_endpoint_t *endpoint = qlinq_connect(context, &config);
    if (pacing == QLINQ_PACING_DISABLED) {
      assert(!endpoint);
      assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
      continue;
    }
    assert(endpoint && endpoint->transport->client_conn);
    assert(endpoint->transport->quic_ctx.egress[0].pacing == 1);
    assert(endpoint->transport->quic_ctx.egress[0].ecn ==
           QUICLY_ECN_MODE_CLASSIC);
    quicly_stats_t stats;
    assert(quicly_get_stats(endpoint->transport->client_conn->quic, &stats) ==
           0);
    assert(stats.cc.type == &quicly_cc_type_bbr);
    assert(stats.cc.type->cc_get_pacing != NULL);
    assert(stats.cc.cwnd != 0);
    qlinq_endpoint_close(endpoint);
  }
  config.congestion_control = QLINQ_CC_CUBIC;
  const uint32_t initial_windows[] = {0, 1, 10, 100,
                                      QLINQ_MAX_INITIAL_CWND_PACKETS};
  for (size_t i = 0; i < sizeof(initial_windows) / sizeof(initial_windows[0]);
       i++) {
    config.initial_cwnd_packets = initial_windows[i];
    qlinq_endpoint_t *endpoint = qlinq_connect(context, &config);
    assert(endpoint);
    uint32_t expected = initial_windows[i] != 0 ? initial_windows[i] : 100;
    transport_t *transport = endpoint->transport;
    assert(transport->quic_ctx.egress[0].cc.initcwnd_packets == expected);
    /* Inspect the created native path too: one requested packet is floored
     * to two, while zero must retain QLINQ's 100-packet default. */
    assert(transport->client_conn && transport->client_conn->quic);
    quicly_path_stats_t stats;
    assert(quicly_get_path_stats(transport->client_conn->quic, 0, &stats) == 0);
    uint32_t mtu = transport->quic_ctx.transport_params.max_udp_payload_size;
    if (mtu > 1472)
      mtu = 1472;
    assert(stats.cwnd == (expected < 2 ? 2 : expected) * mtu);
    qlinq_endpoint_close(endpoint);
  }
  const uint32_t invalid_windows[] = {QLINQ_MAX_INITIAL_CWND_PACKETS + 1U,
                                      (uint32_t)-1};
  for (size_t i = 0; i < sizeof(invalid_windows) / sizeof(invalid_windows[0]);
       i++) {
    config.initial_cwnd_packets = invalid_windows[i];
    assert(!qlinq_connect(context, &config));
    assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  }
  config.initial_cwnd_packets = 0;

  /* test jumpstart configuration */
  config.default_jumpstart_packets = 256;
  config.max_jumpstart_packets = 1024;
  qlinq_endpoint_t *js_endpoint = qlinq_connect(context, &config);
  assert(js_endpoint);
  assert(js_endpoint->transport->quic_ctx.egress[0].default_jumpstart_packets ==
         256);
  assert(js_endpoint->transport->quic_ctx.egress[0].max_jumpstart_packets ==
         1024);
  assert(js_endpoint->transport->quic_ctx.egress[0].pacing == 1);
  assert(js_endpoint->transport->quic_ctx.egress[0].cc.rapid_start == 1);
  qlinq_endpoint_close(js_endpoint);
  config.default_jumpstart_packets = 0;
  config.max_jumpstart_packets = 0;

  /* Internal callers bypass the public bridge and require the same bound. */
  transport_config_t native_config = {.ep.bind_addresses = {"127.0.0.1"},
                                      .ep.bind_address_count = 1,
                                      .ep.remote_addresses = {"127.0.0.1"},
                                      .ep.remote_address_count = 1,
                                      .ep.port = 19939,
                                      .ep.security.allow_insecure_peer = true,
                                      .callback = ignore_transport_event};
  transport_t *native = transport_create(&native_config);
  assert(native);
  assert(native->quic_ctx.egress[0].cc.initcwnd_packets == 100);
  transport_destroy(native);
  for (size_t i = 0; i < sizeof(invalid_windows) / sizeof(invalid_windows[0]);
       i++) {
    native_config.ep.initial_cwnd_packets = invalid_windows[i];
    assert(!transport_create(&native_config));
  }
  native_config.ep.initial_cwnd_packets = 0;
  native_config.ep.congestion_control = QLINQ_CC_BBR;
  native = transport_create(&native_config);
  assert(native && native->client_conn);
  quicly_stats_t native_stats;
  assert(quicly_get_stats(native->client_conn->quic, &native_stats) == 0);
  assert(native_stats.cc.type == &quicly_cc_type_bbr);
  assert(native->quic_ctx.egress[0].pacing == 1);
  transport_destroy(native);
  native_config.ep.pacing = QLINQ_PACING_DISABLED;
  native_config.ep.default_jumpstart_packets = 256;
  assert(!transport_create(&native_config));
  config.congestion_control = (qlinq_congestion_control_t)-1;
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  config.congestion_control = (qlinq_congestion_control_t)(QLINQ_CC_CUBIC + 1);
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  config.congestion_control = (qlinq_congestion_control_t)(QLINQ_CC_BBR + 1);
  assert(!qlinq_connect(context, &config));
  config.congestion_control = QLINQ_CC_BBR;
  config.pacing = QLINQ_PACING_DISABLED;
  config.default_jumpstart_packets = 256;
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  config.default_jumpstart_packets = 0;
  config.congestion_control = QLINQ_CC_DEFAULT;
  config.pacing = (qlinq_pacing_t)-1;
  assert(!qlinq_connect(context, &config));
  config.pacing = (qlinq_pacing_t)(QLINQ_PACING_ENABLED + 1);
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  config.initial_cwnd_packets = 0;
  config.congestion_control = QLINQ_CC_DEFAULT;
  config.pacing = QLINQ_PACING_DEFAULT;
  config.group_delivery.enabled = true;
  config.group_delivery.startup_rate_bytes_per_second = 1000;
  qlinq_endpoint_t *group_endpoint = qlinq_connect(context, &config);
#if QUICLY_HAVE_FLEXICAST
  assert(group_endpoint != NULL);
  assert(
      group_endpoint->transport->group_policy.startup_rate_bytes_per_second ==
      QLINQ_GROUP_DEFAULT_MIN_RATE_BPS);
  qlinq_stream_config_t layered = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_DATAGRAM, "layered");
  layered.group_policy = (qlinq_group_policy_t){
      .present = QLINQ_GROUP_MIN_RATE | QLINQ_GROUP_MAX_RATE,
      .minimum_rate_bytes_per_second = 500,
      .maximum_rate_bytes_per_second = 2000};
  qlinq_stream_t *layered_pub = qlinq_publish(group_endpoint, &layered);
  assert(layered_pub);
  qlinq_effective_group_policy_t layered_effective;
  assert(qlinq_stream_get_group_policy(layered_pub, NULL, &layered_effective));
  assert(layered_effective.startup_rate_bytes_per_second == 1000);
  assert(qlinq_endpoint_set_group_policy(
             group_endpoint, &(qlinq_group_policy_t){0}) == QLINQ_STATUS_OK);
  assert(qlinq_stream_get_group_policy(layered_pub, NULL, &layered_effective));
  assert(layered_effective.startup_rate_bytes_per_second == 1000);
  qlinq_endpoint_close(group_endpoint);
  config.group_delivery.minimum_rate_bytes_per_second = 12000;
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
#else
  assert(!group_endpoint);
#endif
  config.group_delivery = (qlinq_group_delivery_config_t){0};
  for (int policy = 0; policy <= QLINQ_TLS_GROUP_REQUIRE_HYBRID; policy++) {
    config.security.tls_group_policy = policy;
    qlinq_endpoint_t *endpoint = qlinq_connect(context, &config);
    if (!endpoint) {
      assert(policy == QLINQ_TLS_GROUP_REQUIRE_HYBRID);
      continue;
    }
    assert(endpoint->transport->tls_group_policy ==
           config.security.tls_group_policy);
    config.security.tls_group_policy = QLINQ_TLS_GROUP_CLASSICAL;
    assert(endpoint->transport->tls_group_policy ==
           (qlinq_tls_group_policy_t)policy);
    qlinq_endpoint_close(endpoint);
  }
  config.security.tls_group_policy = -1;
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  config.security.tls_group_policy = 3;
  assert(!qlinq_connect(context, &config));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);
  /* Verify the public peer snapshot carries the actual verified TLS result. */
  qlinq_endpoint_config_t server_config =
      qlinq_test_endpoint_config(true, 20203, NULL);
  qlinq_test_set_verified_tls(&server_config);
  server_config.security.tls_group_policy = QLINQ_TLS_GROUP_PREFER_HYBRID;
  qlinq_endpoint_t *server = qlinq_listen(context, &server_config);
  assert(server);
  qlinq_endpoint_config_t client_config = server_config;
  client_config.remote_addresses[0] = "127.0.0.1";
  client_config.remote_address_count = 1;
  qlinq_endpoint_t *client = qlinq_connect(context, &client_config);
  assert(client);
  for (int i = 0; i < 3000; i++) {
    assert(qlinq_service(context, 1) == QLINQ_STATUS_OK);
    qlinq_test_drain_events(context);
    if (server->peers && client->peers && server->peers->ready &&
        client->peers->ready)
      break;
  }
  assert(server->peers && client->peers);
  assert(server->transport->quic_ctx.transport_params.initial_max_path_id ==
         TRANSPORT_INITIAL_MAX_PATH_ID);
  assert(!client->transport->quic_ctx.transport_params.enable_multipath);
  assert(client->transport->quic_ctx.transport_params.initial_max_path_id == 0);
  assert(!quicly_is_multipath(server->peers->connection->quic));
  assert(!quicly_is_multipath(client->peers->connection->quic));
  qlinq_peer_info_t server_info, client_info;
  assert(qlinq_endpoint_get_peer(server, server->peers->id, &server_info));
  assert(qlinq_endpoint_get_peer(client, client->peers->id, &client_info));
  assert(server_info.ready && client_info.ready);
  assert(server_info.tls.complete && client_info.tls.complete);
  assert(server_info.tls.policy_accepted && client_info.tls.policy_accepted);
  assert(server_info.tls.verify_peer && client_info.tls.verify_peer);
  assert(server_info.tls.selected_group == client_info.tls.selected_group);
  assert(server_info.tls.selected_group ==
         (server->transport->tls_hybrid_available ? PTLS_GROUP_X25519MLKEM768
                                                  : PTLS_GROUP_SECP256R1));

  /* duplicate path_interface_names are rejected with QLINQ_STATUS_INVALID */
  qlinq_endpoint_config_t dup_iface_cfg = client_config;
  dup_iface_cfg.port = 20205;
  dup_iface_cfg.path_interface_names[0] = "eth0";
  dup_iface_cfg.path_interface_names[1] = "eth0";
  dup_iface_cfg.path_interface_count = 2;
  assert(!qlinq_connect(context, &dup_iface_cfg));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);

  /* missing first uplink at startup preserves uplink IDs and masks */
  transport_drive_path_t loopback;
  assert(transport_drive_paths(client->transport, &loopback, 1) == 1);
  assert(loopback.interface_name[0] && loopback.interface_index != 0);
  qlinq_endpoint_config_t uplink_cfg = client_config;
  uplink_cfg.port = 20206;
  uplink_cfg.bind_addresses[0] = "127.0.0.1";
  uplink_cfg.bind_address_count = 1;
  uplink_cfg.path_interface_names[0] = "qlinq-missing99";
  uplink_cfg.path_interface_names[1] = loopback.interface_name;
  uplink_cfg.path_interface_count = 2;
  qlinq_endpoint_t *uplink_ep = qlinq_connect(context, &uplink_cfg);
  assert(uplink_ep);
  qlinq_endpoint_stats_t ep_stats = {0};
  assert(qlinq_endpoint_get_stats(uplink_ep, &ep_stats));
  assert(ep_stats.configured_uplink_mask == 0x3U);
  assert(ep_stats.active_uplink_mask == (1U << 1));
  uint64_t initial_gen = ep_stats.topology_generation;
  assert(initial_gen >= 1U);

  qlinq_path_info_t lo_pinfo = {0};
  assert(qlinq_endpoint_get_path(uplink_ep, 0, &lo_pinfo));
  assert(lo_pinfo.uplink_id == 1U);
  assert(lo_pinfo.incarnation > 0U && lo_pinfo.egress_confined);

  struct sockaddr_storage lo2_addr = {0};
  struct sockaddr_in *lo2_sin = (struct sockaddr_in *)&lo2_addr;
  lo2_sin->sin_family = AF_INET;
  assert(inet_pton(AF_INET, "127.0.0.3", &lo2_sin->sin_addr) == 1);
  assert(transport_drive_interface(uplink_ep->transport, true, &lo2_addr,
                                   loopback.interface_index,
                                   loopback.interface_name));
  assert(qlinq_endpoint_get_stats(uplink_ep, &ep_stats));
  assert(ep_stats.active_uplink_mask == (1U << 1));
  assert(ep_stats.topology_generation > initial_gen);
  qlinq_path_info_t lo2_pinfo = {0};
  assert(qlinq_endpoint_get_path(uplink_ep, 1, &lo2_pinfo));
  assert(lo2_pinfo.uplink_id == 1U && lo2_pinfo.egress_confined);
  assert(lo2_pinfo.incarnation > lo_pinfo.incarnation);
  qlinq_endpoint_close(uplink_ep);

  /* test synchronous interface filter callback on hot-added interfaces */
  iface_filter_state_t filter_state = {.context = context, .valid = true};
  qlinq_endpoint_config_t filter_config = client_config;
  filter_config.port = 20204;
  filter_config.interface_callback = filter_interface;
  filter_config.interface_user_data = &filter_state;
  qlinq_endpoint_t *filtered = qlinq_connect(context, &filter_config);
  assert(filtered);
  assert(filtered->transport->quic_ctx.transport_params.enable_multipath);
  assert(filtered->transport->quic_ctx.transport_params.initial_max_path_id ==
         TRANSPORT_INITIAL_MAX_PATH_ID);
  filter_state.expected_endpoint = filtered;

  struct sockaddr_storage cand = {0};
  struct sockaddr_in *sin = (struct sockaddr_in *)&cand;
  sin->sin_family = AF_INET;
  assert(inet_pton(AF_INET, "127.0.0.2", &sin->sin_addr) == 1);

  /* reject candidate interface first */
  filter_state.allow = false;
  assert(
      transport_drive_interface(filtered->transport, true, &cand, 42, "tun0"));
  assert(filter_state.valid && filter_state.calls == 1);
  assert(filter_state.last_index == 42 &&
         strcmp(filter_state.last_name, "tun0") == 0 &&
         strcmp(filter_state.last_address, "127.0.0.2") == 0 &&
         filter_state.last_family == AF_INET);
  assert(filtered->transport->socket_count == 1);

  /* accept candidate interface (even virtual tun0 that default filter hides) */
  filter_state.allow = true;
  assert(
      transport_drive_interface(filtered->transport, true, &cand, 42, "tun0"));
  assert(filter_state.valid && filter_state.calls == 2);
  assert(filtered->transport->socket_count == 2);
  qlinq_path_info_t path_info = {0};
  assert(qlinq_endpoint_get_path(filtered, 1, &path_info));
  assert(strcmp(path_info.interface_name, "tun0") == 0);
  assert(strcmp(path_info.local_address, "127.0.0.2") == 0);
  qlinq_endpoint_close(filtered);

  /* test endpoint and stream repair policy configuration and inheritance */
  qlinq_repair_policy_t ep_policy = {.present = QLINQ_REPAIR_MAX_EXTRA,
                                     .max_extra_percent = 50};
  qlinq_repair_policy_t retrieved_ep = {0};
  assert(qlinq_endpoint_set_repair_policy(server, &ep_policy) ==
         QLINQ_STATUS_OK);
  assert(qlinq_endpoint_get_repair_policy(server, &retrieved_ep));
  assert(retrieved_ep.present == QLINQ_REPAIR_MAX_EXTRA &&
         retrieved_ep.max_extra_percent == 50);

  /* non-FEC streams reject nonzero repair policies */
  qlinq_stream_config_t bad_rel = {.name = "rel-bad",
                                   .content_type = QLINQ_CONTENT_VIDEO,
                                   .delivery = QLINQ_DELIVERY_RELIABLE,
                                   .repair_policy = ep_policy};
  assert(!qlinq_publish(server, &bad_rel));
  assert(qlinq_context_last_status(context) == QLINQ_STATUS_INVALID);

  /* rateless video stream inherits endpoint policy and supports NACK + cache */
  qlinq_stream_config_t vid_cfg = {.name = "video-rateless",
                                   .content_type = QLINQ_CONTENT_VIDEO,
                                   .delivery = QLINQ_DELIVERY_RATELESS};
  qlinq_stream_t *vid_pub = qlinq_publish(server, &vid_cfg);
  qlinq_stream_t *vid_sub = qlinq_subscribe(client, &vid_cfg);
  assert(vid_pub && vid_sub);
  qlinq_effective_repair_policy_t vid_eff = {0};
  assert(qlinq_stream_get_repair_policy(vid_pub, NULL, &vid_eff));
  assert(vid_eff.enabled && vid_eff.max_extra_percent == 50);

  /* override stream repair policy with min_initial_parity_symbols = 2 */
  qlinq_repair_policy_t stream_override = {.present = QLINQ_REPAIR_MIN_INITIAL |
                                                      QLINQ_REPAIR_MAX_EXTRA,
                                           .min_initial_parity_symbols = 2,
                                           .max_extra_percent = 100};
  assert(qlinq_stream_set_repair_policy(vid_pub, &stream_override) ==
         QLINQ_STATUS_OK);
  assert(qlinq_stream_get_repair_policy(vid_pub, NULL, &vid_eff));
  assert(vid_eff.enabled && vid_eff.min_initial_parity_symbols == 2 &&
         vid_eff.max_extra_percent == 100);

  assert(qlinq_test_wait_joined(context, NULL, 1000, 2));

  uint8_t frame_buf[2400];
  memset(frame_buf, 0x5a, sizeof(frame_buf));
  qlinq_record_t vid_rec = {.group_id = 1,
                            .sequence = 1,
                            .data = frame_buf,
                            .size = sizeof(frame_buf)};
  assert(qlinq_stream_send(vid_pub, &vid_rec) == QLINQ_SEND_SENT);
  /* verify rateless video object was cached on sender and included 2 initial
   * parity symbols */
  sent_object_cache_t *cached_vid = transport_sent_cache_find(
      &server->transport->sent_cache, &vid_pub->track, 1, 1);
  assert(cached_vid != NULL);
  assert(cached_vid->total_symbols == cached_vid->data_symbols + 2);
  assert(cached_vid->remaining_repair_symbols ==
         (uint32_t)(cached_vid->data_symbols - 2));

  /* test reactive repair on FIXEDRATE video stream and max_extra_percent cap */
  qlinq_repair_policy_t fixed_reactive = {.present = QLINQ_REPAIR_CONFIDENCE |
                                                     QLINQ_REPAIR_REACTIVE |
                                                     QLINQ_REPAIR_MAX_EXTRA,
                                          .proactive_confidence = 0,
                                          .reactive_repair = true,
                                          .max_extra_percent = 50};
  qlinq_stream_config_t fixed_cfg = {.name = "video-fixed-reactive",
                                     .content_type = QLINQ_CONTENT_VIDEO,
                                     .delivery = QLINQ_DELIVERY_FIXEDRATE,
                                     .repair_policy = fixed_reactive};
  qlinq_stream_t *fixed_pub = qlinq_publish(server, &fixed_cfg);
  qlinq_stream_t *fixed_sub = qlinq_subscribe(client, &fixed_cfg);
  assert(fixed_pub && fixed_sub);
  assert(qlinq_test_wait_joined(context, fixed_pub, 1000, 2));

  qlinq_record_t fixed_rec = {.group_id = 2,
                              .sequence = 10,
                              .data = frame_buf,
                              .size = sizeof(frame_buf)};
  assert(qlinq_stream_send(fixed_pub, &fixed_rec) == QLINQ_SEND_SENT);
  sent_object_cache_t *cached_fixed = transport_sent_cache_find(
      &server->transport->sent_cache, &fixed_pub->track, 2, 10);
  assert(cached_fixed != NULL);
  assert(cached_fixed->total_symbols == cached_fixed->data_symbols);
  assert(cached_fixed->remaining_repair_symbols == 1);

  uint8_t fixed_alias = 0;
  assert(transport_subscriptions_find_alias(
             &client->transport->client_conn->receive_subscriptions,
             &fixed_sub->track, &fixed_alias) == 0);
  uint64_t prev_sent = server->transport->stats.ep.repair_symbols_sent;
  uint64_t prev_misses = server->transport->stats.ep.repair_cache_misses;
  uint16_t missing_sym = 0;
  assert(transport_recovery_send_nack(client->transport->client_conn,
                                      fixed_alias, 2, 10, &missing_sym, 1,
                                      false));
  for (int i = 0; i < 200; i++) {
    assert(qlinq_test_service_drain(context, 2) == QLINQ_STATUS_OK);
    if (server->transport->stats.ep.repair_symbols_sent > prev_sent)
      break;
  }
  assert(server->transport->stats.ep.repair_symbols_sent == prev_sent + 1);
  assert(server->transport->stats.ep.repair_cache_misses == prev_misses);
  assert(cached_fixed->remaining_repair_symbols == 0);

  /* second repair request exceeds max_extra_percent budget and is rejected */
  missing_sym = 1;
  assert(transport_recovery_send_nack(client->transport->client_conn,
                                      fixed_alias, 2, 10, &missing_sym, 1,
                                      false));
  for (int i = 0; i < 200; i++) {
    assert(qlinq_test_service_drain(context, 2) == QLINQ_STATUS_OK);
    if (server->transport->stats.ep.repair_cache_misses > prev_misses)
      break;
  }
  assert(server->transport->stats.ep.repair_cache_misses == prev_misses + 1);
  assert(server->transport->stats.ep.repair_symbols_sent == prev_sent + 1);

  qlinq_context_destroy(context);
  puts("===QLINQ POLICY OK===");
  return 0;
}
