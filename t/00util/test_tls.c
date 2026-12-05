/* Mutual-TLS acceptance and rejection integration test. */

#include "transport.h"
#include "transport_tls.h"

#include <assert.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  transport_t *transport;
  bool server;
  uint32_t connected;
  uint32_t authenticated;
  uint32_t disconnected;
  uint64_t disconnect_error;
} tls_state_t;

static void on_event(void *user_data, const transport_event_t *event) {
  tls_state_t *state = user_data;
  switch (event->type) {
  case TRANSPORT_EVENT_CONNECTED:
    state->connected++;
    if (!state->server)
      (void)transport_send_auth(state->transport, event->conn,
                                (const uint8_t *)"tls-test", 8);
    break;
  case TRANSPORT_EVENT_AUTH:
    if (state->server) {
      state->authenticated++;
      (void)transport_respond_auth(state->transport, event->conn, true);
    }
    break;
  case TRANSPORT_EVENT_AUTH_COMPLETE:
    if (event->auth.success)
      state->authenticated++;
    break;
  case TRANSPORT_EVENT_DISCONNECTED:
    state->disconnected++;
    state->disconnect_error = event->disconnect.error_code;
    break;
  default:
    break;
  }
}

static transport_t *create_endpoint(tls_state_t *state, uint16_t port,
                                    const char *host, const char *identity_file,
                                    const char *key_file,
                                    const char *trust_file) {
  transport_config_t config = {0};
  config.bind_hosts[0] = host;
  config.num_bind_hosts = 1;
  if (!state->server) {
    config.remote_hosts[0] = host;
    config.num_remote_hosts = 1;
  }
  config.port = port;
  config.cert_file = identity_file;
  config.key_file = key_file;
  config.ca_file = trust_file;
  config.verify_peer = true;
  config.quic_idle_timeout_ms = 500;
  config.callback = on_event;
  config.user_data = state;
  state->transport = transport_create(&config);
  return state->transport;
}

static bool drive(tls_state_t *server_state, tls_state_t *client_state,
                  int iterations) {
  while (iterations-- > 0) {
    transport_tick(server_state->transport);
    transport_tick(client_state->transport);
    if (server_state->authenticated && client_state->authenticated)
      return true;
    usleep(5000);
  }
  return false;
}

static void drain_and_destroy(tls_state_t *server_state,
                              tls_state_t *client_state) {
  transport_shutdown(client_state->transport, "TLS test complete");
  for (int i = 0; i < 400; i++) {
    transport_tick(client_state->transport);
    transport_tick(server_state->transport);
    if (transport_is_drained(client_state->transport) &&
        transport_is_drained(server_state->transport))
      break;
    usleep(5000);
  }
  transport_destroy(client_state->transport);
  transport_destroy(server_state->transport);
}

/* v6 fixture names localhost, not the dialed IPv4 address, verifying that
 * tls_server_name reaches TLS verification */
enum pin_case { PIN_OK, BAD_CLIENT_PIN, BAD_SERVER_PIN, BAD_NAME, BAD_TRUST };

static size_t fixture_bytes(const char *path, uint8_t *buffer,
                            size_t capacity) {
  FILE *fp = fopen(path, "rb");
  assert(fp);
  size_t n = fread(buffer, 1, capacity, fp);
  assert(n > 0 && n < capacity && feof(fp));
  fclose(fp);
  return n;
}

static void test_pem_handshake(enum pin_case scenario) {
  uint8_t cert[8192], key[8192], trust[16384], digest[32];
  size_t cert_len =
      fixture_bytes("t/assets/verified-v6.crt", cert, sizeof(cert));
  size_t key_len = fixture_bytes("t/assets/verified-v6.key", key, sizeof(key));
  size_t other_ca_len =
      fixture_bytes("t/assets/untrusted.crt", trust, sizeof(trust));
  assert(other_ca_len + cert_len < sizeof(trust));
  memcpy(trust + other_ca_len, cert, cert_len);
  BIO *bio = BIO_new_mem_buf(cert, (int)cert_len);
  assert(bio);
  X509 *leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  assert(leaf);
  unsigned char *der = NULL;
  int der_len = i2d_PUBKEY(X509_get0_pubkey(leaf), &der);
  assert(der_len > 0 && SHA256(der, (size_t)der_len, digest));
  OPENSSL_free(der);
  X509_free(leaf);
  BIO_free(bio);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  assert(ctx);
  qlinq_endpoint_config_t cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = (uint16_t)(10931 + scenario),
      .security = {.certificate_pem = {cert, cert_len},
                   .private_key_pem = {key, key_len},
                   .trust_store_pem = {trust, other_ca_len + cert_len},
                   .peer_spki_sha256 = {digest, sizeof(digest)}}};
  if (scenario == PIN_OK) {
    qlinq_endpoint_config_t invalid = cfg;
    invalid.security.certificate_file = "t/assets/verified-v6.crt";
    assert(!qlinq_listen(ctx, &invalid) &&
           qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID);
    invalid = cfg;
    invalid.security.trust_store_file = "t/assets/verified.crt";
    assert(!qlinq_listen(ctx, &invalid));
    invalid = cfg;
    --invalid.security.peer_spki_sha256.size;
    assert(!qlinq_listen(ctx, &invalid));
    invalid = cfg;
    invalid.security.private_key_pem = (qlinq_bytes_t){0};
    assert(!qlinq_listen(ctx, &invalid));
    invalid = cfg;
    invalid.security.allow_insecure_peer = true;
    invalid.security.trust_store_pem = (qlinq_bytes_t){0};
    assert(!qlinq_listen(ctx, &invalid));
    invalid = cfg;
    trust[other_ca_len + cert_len] = '!';
    ++invalid.security.trust_store_pem.size;
    assert(!qlinq_listen(ctx, &invalid));
    invalid = cfg;
    uint8_t other_key[8192];
    invalid.security.private_key_pem =
        (qlinq_bytes_t){other_key, fixture_bytes("t/assets/untrusted.key",
                                                 other_key, sizeof(other_key))};
    assert(!qlinq_listen(ctx, &invalid));
  }

  if (scenario == BAD_SERVER_PIN)
    digest[0] ^= 1;
  qlinq_endpoint_t *server = qlinq_listen(ctx, &cfg);
  assert(server);
  if (scenario == BAD_CLIENT_PIN || scenario == BAD_SERVER_PIN)
    digest[0] ^= 1;
  if (scenario == BAD_TRUST)
    cfg.security.trust_store_pem.size = other_ca_len;
  char name[32] = "localhost";
  if (scenario == BAD_NAME)
    strcpy(name, "other.invalid");
  cfg.security.tls_server_name = name;
  cfg.remote_addresses[0] = "127.0.0.1";
  cfg.remote_address_count = 1;
  qlinq_endpoint_t *client = qlinq_connect(ctx, &cfg);
  assert(client);
  /* no configuration input is borrowed by the handshake */
  memset(cert, 0, sizeof(cert));
  OPENSSL_cleanse(key, sizeof(key));
  memset(trust, 0, sizeof(trust));
  memset(digest, 0, sizeof(digest));
  memset(name, 0, sizeof(name));

  bool server_ready = false, client_ready = false, disconnected = false;
  for (unsigned i = 0;
       i < 1500 && !(server_ready && client_ready) && !disconnected; ++i) {
    assert(qlinq_service(ctx, 0) >= QLINQ_STATUS_OK);
    qlinq_event_t event;
    while (qlinq_next_event(ctx, &event)) {
      if (event.type == QLINQ_EVENT_PEER_READY) {
        if (event.endpoint == server)
          server_ready = true;
        if (event.endpoint == client)
          client_ready = true;
      }
      if (event.type == QLINQ_EVENT_PEER_DISCONNECTED)
        disconnected = true;
      qlinq_event_release(&event);
    }
    usleep(2000);
  }
  if (scenario == PIN_OK)
    assert(server_ready && client_ready);
  else
    assert(disconnected && !server_ready && !client_ready);
  qlinq_context_destroy(ctx);
}

int main(void) {
  tls_state_t trusted_server = {.server = true};
  tls_state_t trusted_client = {0};
  if (!create_endpoint(&trusted_server, 10002, "127.0.0.1",
                       "t/assets/verified.crt", "t/assets/verified.key",
                       "t/assets/verified.crt") ||
      transport_reload_credentials(trusted_server.transport,
                                   "t/assets/verified.crt",
                                   "t/assets/untrusted.key") ||
      !create_endpoint(&trusted_client, 10002, "127.0.0.1",
                       "t/assets/verified.crt", "t/assets/verified.key",
                       "t/assets/verified.crt") ||
      !drive(&trusted_server, &trusted_client, 500)) {
    fprintf(stderr, "trusted mutual-TLS session did not authenticate\n");
    if (trusted_client.transport)
      transport_destroy(trusted_client.transport);
    if (trusted_server.transport)
      transport_destroy(trusted_server.transport);
    return 1;
  }
  drain_and_destroy(&trusted_server, &trusted_client);

  tls_state_t ipv6_server = {.server = true};
  tls_state_t ipv6_client = {0};
  if (!create_endpoint(&ipv6_server, 10004, "::1", "t/assets/verified-v6.crt",
                       "t/assets/verified-v6.key",
                       "t/assets/verified-v6.crt") ||
      !create_endpoint(&ipv6_client, 10004, "::1", "t/assets/verified-v6.crt",
                       "t/assets/verified-v6.key",
                       "t/assets/verified-v6.crt") ||
      !drive(&ipv6_server, &ipv6_client, 500)) {
    fprintf(stderr, "IPv6 mutual-TLS session did not authenticate\n");
    if (ipv6_client.transport)
      transport_destroy(ipv6_client.transport);
    if (ipv6_server.transport)
      transport_destroy(ipv6_server.transport);
    return 1;
  }
  drain_and_destroy(&ipv6_server, &ipv6_client);

  tls_state_t rejected_server = {.server = true};
  tls_state_t rejected_client = {0};
  if (!create_endpoint(&rejected_server, 10003, "127.0.0.1",
                       "t/assets/verified.crt", "t/assets/verified.key",
                       "t/assets/verified.crt") ||
      !create_endpoint(&rejected_client, 10003, "127.0.0.1",
                       "t/assets/verified.crt", "t/assets/verified.key",
                       "t/assets/untrusted.crt")) {
    fprintf(stderr, "unable to create rejected TLS test endpoints\n");
    if (rejected_client.transport)
      transport_destroy(rejected_client.transport);
    if (rejected_server.transport)
      transport_destroy(rejected_server.transport);
    return 1;
  }
  (void)drive(&rejected_server, &rejected_client, 500);
  transport_stats_t rejected_stats = {0};
  (void)transport_get_stats(rejected_client.transport, &rejected_stats);
  if (rejected_client.connected != 0 || rejected_client.authenticated != 0 ||
      rejected_stats.protocol_handshakes_completed != 0) {
    fprintf(stderr, "untrusted server certificate was accepted\n");
    transport_destroy(rejected_client.transport);
    transport_destroy(rejected_server.transport);
    return 1;
  }
  transport_destroy(rejected_client.transport);
  transport_destroy(rejected_server.transport);

  /* verify allow_insecure_peer proves key possession and rejects bad sigs */
  ptls_context_t tmp_tls = {0};
  ptls_openssl_sign_certificate_t tmp_signer = {0};
  if (transport_tls_load_certificate_and_key(&tmp_tls, &tmp_signer,
                                             "t/assets/verified.crt",
                                             "t/assets/untrusted.key") == 0 ||
      tmp_tls.certificates.list != NULL || tmp_tls.certificates.count != 0) {
    fprintf(stderr, "mismatched key leaked loaded certificates\n");
    return 1;
  }
  if (transport_tls_load_certificate_and_key(&tmp_tls, &tmp_signer,
                                             "t/assets/untrusted.crt",
                                             "t/assets/untrusted.key") != 0 ||
      tmp_tls.certificates.count == 0) {
    fprintf(stderr, "unable to load valid untrusted certificate pair\n");
    return 1;
  }
  ptls_openssl_verify_certificate_t insecure_verifier = {0};
  transport_tls_init_insecure_verifier(&insecure_verifier);
  int (*verify_sign)(void *, uint16_t, ptls_iovec_t, ptls_iovec_t) = NULL;
  void *verify_data = NULL;
  uint8_t bad_sig[64] = {0xde, 0xad, 0xbe, 0xef};
  uint8_t msg_bytes[32] = {1, 2, 3, 4};
  if (insecure_verifier.super.cb(&insecure_verifier.super, NULL, "localhost",
                                 &verify_sign, &verify_data,
                                 tmp_tls.certificates.list,
                                 tmp_tls.certificates.count) != 0 ||
      !verify_sign || !verify_data ||
      verify_sign(verify_data, PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
                  ptls_iovec_init(msg_bytes, sizeof(msg_bytes)),
                  ptls_iovec_init(bad_sig, sizeof(bad_sig))) == 0) {
    fprintf(stderr, "insecure verifier accepted a forged signature\n");
    return 1;
  }
  ptls_openssl_dispose_sign_certificate(&tmp_signer);
  for (size_t i = 0; i < tmp_tls.certificates.count; i++)
    free(tmp_tls.certificates.list[i].base);
  free(tmp_tls.certificates.list);

  tls_state_t insecure_server = {.server = true};
  tls_state_t insecure_client = {0};
  transport_config_t srv_cfg = {.bind_hosts = {"127.0.0.1"},
                                .num_bind_hosts = 1,
                                .port = 10005,
                                .cert_file = "t/assets/untrusted.crt",
                                .key_file = "t/assets/untrusted.key",
                                .verify_peer = false,
                                .allow_insecure_peer = true,
                                .quic_idle_timeout_ms = 500,
                                .callback = on_event,
                                .user_data = &insecure_server};
  transport_config_t cli_cfg = srv_cfg;
  cli_cfg.remote_hosts[0] = "127.0.0.1";
  cli_cfg.num_remote_hosts = 1;
  cli_cfg.cert_file = NULL;
  cli_cfg.key_file = NULL;
  cli_cfg.user_data = &insecure_client;
  insecure_server.transport = transport_create(&srv_cfg);
  insecure_client.transport = transport_create(&cli_cfg);
  if (!insecure_server.transport || !insecure_client.transport ||
      !drive(&insecure_server, &insecure_client, 500)) {
    fprintf(stderr, "allow_insecure_peer session did not authenticate\n");
    if (insecure_client.transport)
      transport_destroy(insecure_client.transport);
    if (insecure_server.transport)
      transport_destroy(insecure_server.transport);
    return 1;
  }
  drain_and_destroy(&insecure_server, &insecure_client);

  for (enum pin_case scenario = PIN_OK; scenario <= BAD_TRUST; ++scenario)
    test_pem_handshake(scenario);

  printf("===TLS OK===\n");
  return 0;
}
