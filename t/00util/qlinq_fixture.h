#ifndef TEST_QLINQ_FIXTURE_H
#define TEST_QLINQ_FIXTURE_H

#include "qlinq.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

#define QLINQ_TEST_CERT "t/assets/server.crt"
#define QLINQ_TEST_KEY "t/assets/server.key"
#define QLINQ_TEST_VERIFIED_CERT "t/assets/verified.crt"
#define QLINQ_TEST_VERIFIED_KEY "t/assets/verified.key"

static inline int64_t qlinq_test_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static inline qlinq_endpoint_config_t
qlinq_test_endpoint_config(bool listen, uint16_t port, const char *secret) {
  qlinq_endpoint_config_t ep = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = port,
      .security = {.shared_secret = secret,
                   .shared_secret_size = secret ? strlen(secret) : 0,
                   .allow_insecure_peer = true}};
  if (listen) {
    ep.security.certificate_file = QLINQ_TEST_CERT;
    ep.security.private_key_file = QLINQ_TEST_KEY;
  } else {
    ep.remote_addresses[0] = "127.0.0.1";
    ep.remote_address_count = 1;
  }
  return ep;
}

static inline void qlinq_test_set_verified_tls(qlinq_endpoint_config_t *ep) {
  ep->security.certificate_file = QLINQ_TEST_VERIFIED_CERT;
  ep->security.private_key_file = QLINQ_TEST_VERIFIED_KEY;
  ep->security.trust_store_file = QLINQ_TEST_VERIFIED_CERT;
  ep->security.verify_peer = true;
  ep->security.allow_insecure_peer = false;
}

static inline qlinq_stream_config_t
qlinq_test_stream_config(qlinq_content_type_t type, qlinq_delivery_t delivery,
                         const char *name) {
  return (qlinq_stream_config_t){
      .content_type = type, .delivery = delivery, .name = name};
}

static inline void qlinq_test_drain_events(qlinq_context_t *ctx) {
  qlinq_event_t ev;
  while (qlinq_next_event(ctx, &ev))
    qlinq_event_release(&ev);
}

#endif
