/* Mutual-TLS acceptance and rejection integration test. */

#include "transport_fixture.h"
#include "transport_tls.h"

#include <locale.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509_vfy.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "tls test failed at line %d: %s\n", __LINE__,            \
              #condition);                                                     \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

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
    transport_test_tick_pair(server_state->transport, client_state->transport,
                             0);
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
 * tls_server_name reaches TLS verification; server and client use distinct
 * keypairs so direction/own-cert pin bugs are caught */
enum pin_case {
  PIN_OK,
  BAD_CLIENT_PIN,
  BAD_SERVER_PIN,
  BAD_NAME,
  BAD_TRUST,
  BAD_AUX_REJECT
};

static size_t fixture_bytes(const char *path, uint8_t *buffer,
                            size_t capacity) {
  FILE *fp = fopen(path, "rb");
  CHECK(fp != NULL);
  size_t n = fread(buffer, 1, capacity, fp);
  int at_eof = feof(fp);
  fclose(fp);
  CHECK(n > 0 && n < capacity && at_eof);
  return n;
}

static void spki_digest(const uint8_t *cert_pem, size_t cert_len,
                        uint8_t digest[32]) {
  BIO *bio = BIO_new_mem_buf(cert_pem, (int)cert_len);
  CHECK(bio != NULL);
  X509 *leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  CHECK(leaf != NULL);
  unsigned char *der = NULL;
  int der_len = i2d_PUBKEY(X509_get0_pubkey(leaf), &der);
  CHECK(der_len > 0);
  unsigned char *hashed = SHA256(der, (size_t)der_len, digest);
  CHECK(hashed != NULL);
  OPENSSL_free(der);
  X509_free(leaf);
  BIO_free(bio);
}

static size_t append_span(uint8_t *dst, size_t offset, size_t cap,
                          const void *src, size_t len) {
  CHECK(offset + len < cap);
  memcpy(dst + offset, src, len);
  return offset + len;
}

static size_t encode_trusted_ca(const uint8_t *cert_pem, size_t cert_len,
                                bool reject_server_auth, uint8_t *out,
                                size_t cap) {
  BIO *in = BIO_new_mem_buf(cert_pem, (int)cert_len);
  BIO *mem = BIO_new(BIO_s_mem());
  CHECK(in != NULL && mem != NULL);
  X509 *cert = PEM_read_bio_X509(in, NULL, NULL, NULL);
  CHECK(cert != NULL);
  ASN1_OBJECT *purpose = OBJ_nid2obj(NID_server_auth);
  CHECK(purpose != NULL);
  if (reject_server_auth)
    CHECK(X509_add1_reject_object(cert, purpose) == 1);
  else
    CHECK(X509_add1_trust_object(cert, purpose) == 1);
  CHECK(PEM_write_bio_X509_AUX(mem, cert) == 1);
  char *data = NULL;
  long len = BIO_get_mem_data(mem, &data);
  CHECK(len > 0 && (size_t)len < cap);
  memcpy(out, data, (size_t)len);
  X509_free(cert);
  BIO_free(mem);
  BIO_free(in);
  return (size_t)len;
}

static size_t encode_openssl_cert_export(const uint8_t *cert_pem,
                                         size_t cert_len, uint8_t *out,
                                         size_t cap) {
  static const char bag[] =
      "Bag Attributes\n    friendlyName: client\n----------\n";
  BIO *in = BIO_new_mem_buf(cert_pem, (int)cert_len);
  BIO *mem = BIO_new(BIO_s_mem());
  CHECK(in != NULL && mem != NULL);
  X509 *cert = PEM_read_bio_X509(in, NULL, NULL, NULL);
  CHECK(cert != NULL);
  CHECK(BIO_write(mem, bag, (int)(sizeof(bag) - 1)) == (int)(sizeof(bag) - 1));
  CHECK(X509_print(mem, cert) == 1);
  CHECK(PEM_write_bio_X509(mem, cert) == 1);
  char *data = NULL;
  long len = BIO_get_mem_data(mem, &data);
  CHECK(len > 0 && (size_t)len < cap);
  memcpy(out, data, (size_t)len);
  X509_free(cert);
  BIO_free(mem);
  BIO_free(in);
  return (size_t)len;
}

static void fill_dns_name(char *buf, size_t total_len) {
  size_t pos = 0;
  while (pos < total_len) {
    size_t rem = total_len - pos;
    size_t label = rem > 64 ? 63 : rem;
    if (rem == 64)
      label = 32;
    memset(buf + pos, 'a', label);
    pos += label;
    if (pos < total_len)
      buf[pos++] = '.';
  }
  buf[total_len] = '\0';
}

static void test_pem_handshake(enum pin_case scenario) {
  uint8_t srv_cert[8192], srv_key[8192], cli_raw[8192], cli_cert[24576];
  uint8_t cli_key_raw[8192], cli_key[8192];
  uint8_t other_ca[8192], srv_trusted[8192], trust[32768];
  uint8_t srv_digest[32], cli_digest[32];
  size_t srv_cert_len =
      fixture_bytes("t/assets/verified-v6.crt", srv_cert, sizeof(srv_cert));
  size_t srv_key_len =
      fixture_bytes("t/assets/verified-v6.key", srv_key, sizeof(srv_key));
  size_t cli_raw_len =
      fixture_bytes("t/assets/verified.crt", cli_raw, sizeof(cli_raw));
  size_t cli_cert_len = encode_openssl_cert_export(cli_raw, cli_raw_len,
                                                   cli_cert, sizeof(cli_cert));
  size_t cli_key_raw_len =
      fixture_bytes("t/assets/verified.key", cli_key_raw, sizeof(cli_key_raw));
  static const char key_bag[] = "Bag Attributes\n    localKeyID: 01\n";
  static const char key_tail[] = "# trailing key comment\n";
  size_t cli_key_len = 0;
  cli_key_len = append_span(cli_key, cli_key_len, sizeof(cli_key), key_bag,
                            sizeof(key_bag) - 1);
  cli_key_len = append_span(cli_key, cli_key_len, sizeof(cli_key), cli_key_raw,
                            cli_key_raw_len);
  cli_key_len = append_span(cli_key, cli_key_len, sizeof(cli_key), key_tail,
                            sizeof(key_tail) - 1);
  OPENSSL_cleanse(cli_key_raw, sizeof(cli_key_raw));
  size_t other_ca_len =
      fixture_bytes("t/assets/untrusted.crt", other_ca, sizeof(other_ca));
  size_t srv_trusted_len =
      encode_trusted_ca(srv_cert, srv_cert_len, scenario == BAD_AUX_REJECT,
                        srv_trusted, sizeof(srv_trusted));
  spki_digest(srv_cert, srv_cert_len, srv_digest);
  spki_digest(cli_raw, cli_raw_len, cli_digest);
  CHECK(memcmp(srv_digest, cli_digest, sizeof(srv_digest)) != 0);

  static const char hdr1[] = "# bundle comment\nuntrusted ca\n------------\n";
  static const char hdr2[] = "# client ca (duplicated verbatim below)\n";
  static const char hdr3[] = "# server trusted ca\n";
  static const char tail_comment[] = "  # trailing comment\n";
  size_t trust_len = 0;
  trust_len =
      append_span(trust, trust_len, sizeof(trust), hdr1, sizeof(hdr1) - 1);
  trust_len =
      append_span(trust, trust_len, sizeof(trust), other_ca, other_ca_len);
  size_t untrusted_only_len = trust_len;
  trust_len =
      append_span(trust, trust_len, sizeof(trust), hdr2, sizeof(hdr2) - 1);
  trust_len =
      append_span(trust, trust_len, sizeof(trust), cli_raw, cli_raw_len);
  trust_len =
      append_span(trust, trust_len, sizeof(trust), cli_raw, cli_raw_len);
  trust_len =
      append_span(trust, trust_len, sizeof(trust), hdr3, sizeof(hdr3) - 1);
  trust_len = append_span(trust, trust_len, sizeof(trust), srv_trusted,
                          srv_trusted_len);
  trust_len = append_span(trust, trust_len, sizeof(trust), tail_comment,
                          sizeof(tail_comment) - 1);

  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL);
  qlinq_endpoint_config_t srv_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .port = (uint16_t)(10931 + scenario),
      .security = {.certificate_pem = {srv_cert, srv_cert_len},
                   .private_key_pem = {srv_key, srv_key_len},
                   .trust_store_pem = {trust, trust_len},
                   .peer_spki_sha256 = {cli_digest, sizeof(cli_digest)}}};
  if (scenario == PIN_OK) {
    qlinq_endpoint_config_t invalid = srv_cfg;
    invalid.security.certificate_file = "t/assets/verified-v6.crt";
    CHECK(!qlinq_listen(ctx, &invalid) &&
          qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID);
    invalid = srv_cfg;
    invalid.security.trust_store_file = "t/assets/verified.crt";
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    --invalid.security.peer_spki_sha256.size;
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    invalid.security.private_key_pem = (qlinq_bytes_t){0};
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    invalid.security.allow_insecure_peer = true;
    invalid.security.trust_store_pem = (qlinq_bytes_t){0};
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    trust[trust_len] = '!';
    ++invalid.security.trust_store_pem.size;
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    invalid.security.certificate_pem =
        (qlinq_bytes_t){srv_trusted, srv_trusted_len};
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    uint8_t srv_reject[8192], conflict[16384];
    size_t srv_reject_len = encode_trusted_ca(srv_cert, srv_cert_len, true,
                                              srv_reject, sizeof(srv_reject));
    size_t conflict_len =
        append_span(conflict, 0, sizeof(conflict), srv_cert, srv_cert_len);
    conflict_len = append_span(conflict, conflict_len, sizeof(conflict),
                               srv_reject, srv_reject_len);
    invalid.security.trust_store_pem = (qlinq_bytes_t){conflict, conflict_len};
    CHECK(!qlinq_listen(ctx, &invalid));
    conflict_len =
        append_span(conflict, 0, sizeof(conflict), srv_reject, srv_reject_len);
    conflict_len = append_span(conflict, conflict_len, sizeof(conflict),
                               srv_cert, srv_cert_len);
    invalid.security.trust_store_pem = (qlinq_bytes_t){conflict, conflict_len};
    CHECK(!qlinq_listen(ctx, &invalid));
    invalid = srv_cfg;
    uint8_t other_key[8192];
    invalid.security.private_key_pem =
        (qlinq_bytes_t){other_key, fixture_bytes("t/assets/untrusted.key",
                                                 other_key, sizeof(other_key))};
    CHECK(!qlinq_listen(ctx, &invalid));

    char dns_253[256], dns_254[256];
    fill_dns_name(dns_253, 253);
    fill_dns_name(dns_254, 254);
    (void)setlocale(LC_CTYPE, "en_US.ISO-8859-1");
    qlinq_endpoint_config_t bad_sni = srv_cfg;
    bad_sni.remote_addresses[0] = "127.0.0.1";
    bad_sni.remote_address_count = 1;
    const char *bad_names[] = {
        ".localhost",   "localhost.",       "*.localhost",
        "bad..host",    "-bad.host",        "bad-.host",
        "loc\xe9lhost", "loc\xc3\xa4lhost", dns_254};
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); ++i) {
      bad_sni.security.tls_server_name = bad_names[i];
      CHECK(!qlinq_connect(ctx, &bad_sni) &&
            qlinq_context_last_status(ctx) == QLINQ_STATUS_INVALID);
    }
    (void)setlocale(LC_CTYPE, "C");
    transport_config_t ok_253 = {.bind_hosts = {"127.0.0.1"},
                                 .num_bind_hosts = 1,
                                 .remote_hosts = {"127.0.0.1"},
                                 .num_remote_hosts = 1,
                                 .port = srv_cfg.port,
                                 .verify_peer = true,
                                 .tls_server_name = dns_253};
    CHECK(transport_tls_credentials_valid(&ok_253));
  }

  if (scenario == BAD_SERVER_PIN)
    cli_digest[0] ^= 1;
  qlinq_endpoint_t *server = qlinq_listen(ctx, &srv_cfg);
  CHECK(server != NULL);

  if (scenario == BAD_CLIENT_PIN)
    srv_digest[0] ^= 1;
  char name[32] = "localhost";
  if (scenario == BAD_NAME)
    strcpy(name, "other.invalid");
  qlinq_endpoint_config_t cli_cfg = {
      .bind_addresses = {"127.0.0.1"},
      .bind_address_count = 1,
      .remote_addresses = {"127.0.0.1"},
      .remote_address_count = 1,
      .port = srv_cfg.port,
      .security = {.certificate_pem = {cli_cert, cli_cert_len},
                   .private_key_pem = {cli_key, cli_key_len},
                   .trust_store_pem = {trust, scenario == BAD_TRUST
                                                  ? untrusted_only_len
                                                  : trust_len},
                   .peer_spki_sha256 = {srv_digest, sizeof(srv_digest)},
                   .tls_server_name = name}};
  qlinq_endpoint_t *client = qlinq_connect(ctx, &cli_cfg);
  CHECK(client != NULL);
  /* no credential or server-name input is borrowed after creation */
  memset(srv_cert, 0, sizeof(srv_cert));
  OPENSSL_cleanse(srv_key, sizeof(srv_key));
  memset(cli_cert, 0, sizeof(cli_cert));
  OPENSSL_cleanse(cli_key, sizeof(cli_key));
  memset(trust, 0, sizeof(trust));
  memset(srv_digest, 0, sizeof(srv_digest));
  memset(cli_digest, 0, sizeof(cli_digest));
  memset(name, 0, sizeof(name));

  bool server_ready = false, client_ready = false, disconnected = false;
  for (unsigned i = 0;
       i < 1500 && !(server_ready && client_ready) && !disconnected; ++i) {
    qlinq_status_t svc = qlinq_service(ctx, 0);
    CHECK(svc >= QLINQ_STATUS_OK);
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
    CHECK(server_ready && client_ready);
  else
    CHECK(disconnected && !server_ready && !client_ready);
  qlinq_context_destroy(ctx);
}

static void test_peer_alert_close_diagnostics(void) {
  tls_state_t srv = {.server = true}, cli = {0};
  CHECK(create_endpoint(&srv, 10940, "127.0.0.1", "t/assets/verified.crt",
                        "t/assets/verified.key",
                        "t/assets/verified.crt") != NULL);
  CHECK(create_endpoint(&cli, 10940, "127.0.0.1", "t/assets/untrusted.crt",
                        "t/assets/untrusted.key",
                        "t/assets/verified.crt") != NULL);
  transport_disconnect_t close = {0};
  bool observed = false;
  for (int i = 0; i < 500 && !observed; ++i) {
    transport_tick(srv.transport);
    transport_tick(cli.transport);
    if (transport_get_client_close(cli.transport, &close))
      observed = true;
    usleep(2000);
  }
  CHECK(observed);
  CHECK(close.remote && close.quic_error && !close.application_error);
  CHECK(close.error_code == 0x100U + PTLS_ALERT_CERTIFICATE_UNKNOWN);
  CHECK(close.raw_error ==
        PTLS_ALERT_TO_PEER_ERROR(PTLS_ALERT_CERTIFICATE_UNKNOWN));
  transport_destroy(cli.transport);
  transport_destroy(srv.transport);

  /* server.crt has CN=localhost without a DNS SAN; client must reject CN
   * fallback and report the local alert as a QUIC CRYPTO_ERROR */
  tls_state_t cn_srv = {.server = true}, cn_cli = {0};
  CHECK(create_endpoint(&cn_srv, 10941, "127.0.0.1", "t/assets/server.crt",
                        "t/assets/server.key",
                        "t/assets/verified.crt") != NULL);
  transport_config_t cn_cli_cfg = {.bind_hosts = {"127.0.0.1"},
                                   .num_bind_hosts = 1,
                                   .remote_hosts = {"127.0.0.1"},
                                   .num_remote_hosts = 1,
                                   .port = 10941,
                                   .cert_file = "t/assets/verified.crt",
                                   .key_file = "t/assets/verified.key",
                                   .ca_file = "t/assets/server.crt",
                                   .tls_server_name = "localhost",
                                   .verify_peer = true,
                                   .quic_idle_timeout_ms = 500,
                                   .callback = on_event,
                                   .user_data = &cn_cli};
  cn_cli.transport = transport_create(&cn_cli_cfg);
  CHECK(cn_cli.transport != NULL);
  close = (transport_disconnect_t){0};
  observed = false;
  for (int i = 0; i < 500 && !observed; ++i) {
    transport_tick(cn_srv.transport);
    transport_tick(cn_cli.transport);
    if (transport_get_client_close(cn_cli.transport, &close))
      observed = true;
    usleep(2000);
  }
  CHECK(observed && cn_cli.connected == 0);
  CHECK(!close.remote && close.quic_error && !close.application_error);
  CHECK(close.error_code == 0x100U + PTLS_ALERT_BAD_CERTIFICATE);
  CHECK(close.raw_error ==
        PTLS_ALERT_TO_SELF_ERROR(PTLS_ALERT_BAD_CERTIFICATE));
  transport_destroy(cn_cli.transport);
  transport_destroy(cn_srv.transport);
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

  for (enum pin_case scenario = PIN_OK; scenario <= BAD_AUX_REJECT; ++scenario)
    test_pem_handshake(scenario);
  test_peer_alert_close_diagnostics();

  printf("===TLS OK===\n");
  return 0;
}
