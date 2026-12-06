#include "transport_tls.h"
#include "transport_internal.h"
#include "quicly/defaults.h"

#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#if QLINQ_WITH_FUSION
#include "picotls/fusion.h"
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if QLINQ_WITH_FUSION
static pthread_once_t fusion_cpu_once = PTHREAD_ONCE_INIT;
static bool fusion_cpu_supported;

static void detect_fusion_cpu(void) {
  /* This generic translation unit guards every ISA enabled for fusion.o.
   * The AVX2 builtin also checks OS support for saving the vector state. */
  if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("aes") &&
      __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("vaes") &&
      __builtin_cpu_supports("vpclmulqdq"))
    fusion_cpu_supported = ptls_fusion_is_supported_by_cpu() != 0;
}

static ptls_cipher_suite_t fusion_aes128 = {
    .id = PTLS_CIPHER_SUITE_AES_128_GCM_SHA256,
    .aead = &ptls_fusion_aes128gcm,
    .hash = &ptls_openssl_sha256,
    .name = PTLS_CIPHER_SUITE_NAME_AES_128_GCM_SHA256};
static ptls_cipher_suite_t fusion_aes256 = {
    .id = PTLS_CIPHER_SUITE_AES_256_GCM_SHA384,
    .aead = &ptls_fusion_aes256gcm,
    .hash = &ptls_openssl_sha384,
    .name = PTLS_CIPHER_SUITE_NAME_AES_256_GCM_SHA384};
/* Preserve the pinned OpenSSL cipher order. These Fusion engines implement
 * QUIC packet AEAD, not incremental TLS record encryption. */
static ptls_cipher_suite_t *fusion_cipher_suites[] = {
    &fusion_aes256, &fusion_aes128,
#if PTLS_OPENSSL_HAVE_CHACHA20_POLY1305
    &ptls_openssl_chacha20poly1305sha256,
#endif
    NULL};
#endif

bool transport_tls_configure_crypto_backend(transport_t *t) {
  const char *requested = getenv("QLINQ_CRYPTO_BACKEND");
  const char *selected = "openssl";
  const char *fallback = NULL;
  t->tls_ctx.cipher_suites = ptls_openssl_cipher_suites;
  if (!requested || !*requested)
    requested = "openssl";
  if (strcmp(requested, "fusion") == 0) {
#if QLINQ_WITH_FUSION
    pthread_once(&fusion_cpu_once, detect_fusion_cpu);
    if (fusion_cpu_supported) {
      t->tls_ctx.cipher_suites = fusion_cipher_suites;
      selected = "fusion";
    } else {
      fallback = "cpu-unsupported";
    }
#else
    fallback = "not-built";
#endif
  } else if (strcmp(requested, "openssl") != 0) {
    transport_log(
        t, QLINQ_LOG_ERROR, "crypto", 0, SIZE_MAX,
        "invalid QLINQ_CRYPTO_BACKEND=%s (expected openssl or fusion)",
        requested);
    return false;
  }
  transport_log(
      t, fallback ? QLINQ_LOG_WARNING : QLINQ_LOG_INFO, "crypto", 0, SIZE_MAX,
      "backend=%s requested=%s fallback=%s aes_preference=AES-256-GCM",
      selected, requested, fallback ? fallback : "none");
  return true;
}

ptls_cipher_algorithm_t *transport_tls_cid_cipher(const transport_t *t) {
#if QLINQ_WITH_FUSION
  /* Use the configured choice, which already passed the runtime CPU guard.
   * Later environment changes must not alter an existing endpoint's policy. */
  if (t->tls_ctx.cipher_suites == fusion_cipher_suites)
    return &ptls_fusion_quiclb;
#endif
  (void)t;
  return &ptls_openssl_quiclb;
}

enum { CID_CACHE_ENTRIES = 8, CID_CACHE_MAX_SIZE = 16 };

typedef struct {
  quicly_cid_encryptor_t super;
  quicly_cid_encryptor_t *delegate;
  size_t cid_size, count, next;
  struct {
    uint8_t encrypted[CID_CACHE_MAX_SIZE];
    quicly_cid_plaintext_t plaintext;
  } entries[CID_CACHE_ENTRIES];
} cached_cid_encryptor_t;

static void cached_encrypt_cid(quicly_cid_encryptor_t *self,
                               quicly_cid_t *encrypted, void *reset_token,
                               const quicly_cid_plaintext_t *plaintext) {
  cached_cid_encryptor_t *cache = (cached_cid_encryptor_t *)self;
  cache->delegate->encrypt_cid(cache->delegate, encrypted, reset_token,
                               plaintext);
}

static size_t cached_decrypt_cid(quicly_cid_encryptor_t *self,
                                 quicly_cid_plaintext_t *plaintext,
                                 const void *encrypted, size_t len) {
  cached_cid_encryptor_t *cache = (cached_cid_encryptor_t *)self;
  /* Match the native long-header check before reading any ciphertext. Short
   * headers pass zero and use this endpoint's immutable cipher block size. */
  if (len != 0 && len != cache->cid_size)
    return SIZE_MAX;
  for (size_t i = 0; i < cache->count; i++) {
    if (memcmp(cache->entries[i].encrypted, encrypted, cache->cid_size) == 0) {
      *plaintext = cache->entries[i].plaintext;
      return cache->cid_size;
    }
  }
  /* The native decoder permits the input to overlap the output. Preserve the
   * ciphertext before delegation overwrites any such shared storage. */
  uint8_t cache_key[CID_CACHE_MAX_SIZE];
  memcpy(cache_key, encrypted, cache->cid_size);
  size_t result =
      cache->delegate->decrypt_cid(cache->delegate, plaintext, encrypted, len);
  if (result == cache->cid_size) {
    memcpy(cache->entries[cache->next].encrypted, cache_key, cache->cid_size);
    cache->entries[cache->next].plaintext = *plaintext;
    cache->next = (cache->next + 1) % CID_CACHE_ENTRIES;
    if (cache->count < CID_CACHE_ENTRIES)
      cache->count++;
  }
  return result;
}

static int cached_generate_reset_token(quicly_cid_encryptor_t *self,
                                       void *token, const void *cid) {
  cached_cid_encryptor_t *cache = (cached_cid_encryptor_t *)self;
  return cache->delegate->generate_stateless_reset_token(cache->delegate, token,
                                                         cid);
}

quicly_cid_encryptor_t *transport_tls_new_cid_encryptor(const transport_t *t,
                                                        ptls_iovec_t key) {
  ptls_cipher_algorithm_t *cipher = transport_tls_cid_cipher(t);
  quicly_cid_encryptor_t *delegate = quicly_new_default_cid_encryptor(
      cipher, &ptls_openssl_aes128ecb, &ptls_openssl_sha256, key);
  if (!delegate)
    return NULL;
  cached_cid_encryptor_t *cache = malloc(sizeof(*cache));
  if (!cache)
    return delegate;
  cache->super = (quicly_cid_encryptor_t){.encrypt_cid = cached_encrypt_cid,
                                          .decrypt_cid = cached_decrypt_cid,
                                          .generate_stateless_reset_token =
                                              cached_generate_reset_token};
  cache->delegate = delegate;
  cache->cid_size = cipher->block_size;
  cache->count = cache->next = 0;
  /* The cache belongs to this endpoint/key, just like the native contexts.
   * It caches only the deterministic CID transform: hits still undergo normal
   * destination checks and packet authentication in quicly_receive. */
  return &cache->super;
}

void transport_tls_free_cid_encryptor(quicly_cid_encryptor_t *encryptor) {
  if (!encryptor)
    return;
  if (encryptor->decrypt_cid == cached_decrypt_cid) {
    cached_cid_encryptor_t *cache = (cached_cid_encryptor_t *)encryptor;
    quicly_free_default_cid_encryptor(cache->delegate);
    ptls_clear_memory(cache, sizeof(*cache));
    free(cache);
  } else {
    /* Wrapper allocation failed; the original native ownership is intact. */
    quicly_free_default_cid_encryptor(encryptor);
  }
}

static const uint16_t insecure_verify_algorithms[] = {
#if PTLS_OPENSSL_HAVE_ED25519
    PTLS_SIGNATURE_ED25519,
#endif
    PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
#ifdef NID_secp384r1
    PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384,
#endif
#ifdef NID_secp521r1
    PTLS_SIGNATURE_ECDSA_SECP521R1_SHA512,
#endif
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384,
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA512,
    PTLS_SIGNATURE_RSA_PKCS1_SHA256,
    UINT16_MAX};

static int verify_peer_signature(void *verify_ctx, uint16_t algo,
                                 ptls_iovec_t data, ptls_iovec_t signature) {
  EVP_PKEY *key = verify_ctx;
  EVP_MD_CTX *ctx = NULL;
  EVP_PKEY_CTX *pkey_ctx = NULL;
  int ret = 0;

  if (!data.base)
    goto Exit;

  const ptls_openssl_signature_scheme_t *scheme =
      ptls_openssl_lookup_signature_schemes(key);
  if (!scheme) {
    ret = PTLS_ERROR_LIBRARY;
    goto Exit;
  }
  for (; scheme->scheme_id != UINT16_MAX; ++scheme) {
    if (scheme->scheme_id == algo)
      break;
  }
  if (scheme->scheme_id == UINT16_MAX) {
    ret = PTLS_ALERT_ILLEGAL_PARAMETER;
    goto Exit;
  }
  ctx = EVP_MD_CTX_create();
  if (!ctx) {
    ret = PTLS_ERROR_NO_MEMORY;
    goto Exit;
  }
#if PTLS_OPENSSL_HAVE_ED25519
  if (EVP_PKEY_id(key) == EVP_PKEY_ED25519) {
    if (EVP_DigestVerifyInit(ctx, &pkey_ctx, NULL, NULL, key) != 1 ||
        EVP_DigestVerify(ctx, signature.base, signature.len, data.base,
                         data.len) != 1) {
      ret = PTLS_ALERT_DECRYPT_ERROR;
      goto Exit;
    }
  } else
#endif
  {
    if (EVP_DigestVerifyInit(ctx, &pkey_ctx, scheme->scheme_md(), NULL, key) !=
        1) {
      ret = PTLS_ERROR_LIBRARY;
      goto Exit;
    }
    if (EVP_PKEY_id(key) == EVP_PKEY_RSA) {
      if (EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, RSA_PKCS1_PSS_PADDING) != 1 ||
          EVP_PKEY_CTX_set_rsa_pss_saltlen(pkey_ctx, -1) != 1 ||
          EVP_PKEY_CTX_set_rsa_mgf1_md(pkey_ctx, scheme->scheme_md()) != 1) {
        ret = PTLS_ERROR_LIBRARY;
        goto Exit;
      }
    }
    if (EVP_DigestVerifyUpdate(ctx, data.base, data.len) != 1) {
      ret = PTLS_ERROR_LIBRARY;
      goto Exit;
    }
    if (EVP_DigestVerifyFinal(ctx, signature.base, signature.len) != 1) {
      ret = PTLS_ALERT_DECRYPT_ERROR;
      goto Exit;
    }
  }

Exit:
  if (ret != 0)
    ERR_clear_error();
  if (ctx)
    EVP_MD_CTX_destroy(ctx);
  EVP_PKEY_free(key);
  return ret;
}

/* verify proof-of-possession on presented certificates without CA trust */
static int verify_any_certificate(
    ptls_verify_certificate_t *self, ptls_t *tls, const char *server_name,
    int (**verify_sign)(void *verify_ctx, uint16_t algorithm, ptls_iovec_t data,
                        ptls_iovec_t signature),
    void **verify_data, ptls_iovec_t *certificates, size_t certificate_count) {
  (void)self;
  (void)server_name;
  if (certificate_count == 0)
    return ptls_is_server(tls) ? 0 : PTLS_ALERT_CERTIFICATE_REQUIRED;
  const unsigned char *der = certificates[0].base;
  X509 *cert = d2i_X509(NULL, &der, (long)certificates[0].len);
  if (!cert || der != certificates[0].base + certificates[0].len) {
    X509_free(cert);
    ERR_clear_error();
    return PTLS_ALERT_BAD_CERTIFICATE;
  }
  EVP_PKEY *pubkey = X509_get_pubkey(cert);
  X509_free(cert);
  if (!pubkey) {
    ERR_clear_error();
    return PTLS_ALERT_BAD_CERTIFICATE;
  }
  *verify_data = pubkey;
  *verify_sign = verify_peer_signature;
  return 0;
}

static void free_loaded_certificates(ptls_context_t *tls) {
  for (size_t i = 0; i < tls->certificates.count; i++)
    free(tls->certificates.list[i].base);
  free(tls->certificates.list);
  tls->certificates.list = NULL;
  tls->certificates.count = 0;
}

static FILE *open_credential_file(const char *path, bool private_key) {
#ifndef _WIN32
  int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  int fd = open(path, flags);
  if (fd < 0)
    return NULL;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      (private_key && (st.st_mode & (S_IWGRP | S_IXGRP | S_IRWXO)) != 0)) {
    close(fd);
    return NULL;
  }
  FILE *fp = fdopen(fd, "r");
  if (!fp)
    close(fd);
  return fp;
#else
  (void)private_key;
  return fopen(path, "rb");
#endif
}

static int load_certificate_chain_fp(ptls_context_t *tls, FILE *fp) {
  X509 *leaf = PEM_read_X509(fp, NULL, NULL, NULL);
  if (!leaf) {
    ERR_clear_error();
    return -1;
  }
  STACK_OF(X509) *chain = sk_X509_new_null();
  if (!chain) {
    X509_free(leaf);
    return -1;
  }
  X509 *cert = NULL;
  while ((cert = PEM_read_X509(fp, NULL, NULL, NULL)) != NULL) {
    if (!sk_X509_push(chain, cert)) {
      X509_free(cert);
      sk_X509_pop_free(chain, X509_free);
      X509_free(leaf);
      return -1;
    }
  }
  ERR_clear_error();
  int rc = ptls_openssl_load_certificates(tls, leaf, chain);
  sk_X509_pop_free(chain, X509_free);
  X509_free(leaf);
  return rc == 0 ? 0 : -1;
}

/* takes ownership of key; on failure caller may reuse the TLS context */
static int install_signing_key(ptls_context_t *tls,
                               ptls_openssl_sign_certificate_t *signer,
                               EVP_PKEY *key) {
  if (!key) {
    ERR_clear_error();
    free_loaded_certificates(tls);
    return -1;
  }
  const unsigned char *der =
      tls->certificates.count != 0 ? tls->certificates.list[0].base : NULL;
  X509 *leaf = der ? d2i_X509(NULL, &der, tls->certificates.list[0].len) : NULL;
  bool matches = leaf && X509_check_private_key(leaf, key) == 1;
  X509_free(leaf);
  if (!matches) {
    ERR_clear_error();
    EVP_PKEY_free(key);
    free_loaded_certificates(tls);
    return -1;
  }
  if (ptls_openssl_init_sign_certificate(signer, key) != 0) {
    ERR_clear_error();
    EVP_PKEY_free(key);
    free_loaded_certificates(tls);
    return -1;
  }
  EVP_PKEY_free(key);
  tls->sign_certificate = &signer->super;
  return 0;
}

int transport_tls_load_certificate_and_key(
    ptls_context_t *tls, ptls_openssl_sign_certificate_t *signer,
    const char *certificate_file, const char *key_file) {
  if (!tls || !signer || !certificate_file || !key_file)
    return -1;

  FILE *cert_fp = open_credential_file(certificate_file, false);
  if (!cert_fp)
    return -1;
  int cert_rc = load_certificate_chain_fp(tls, cert_fp);
  fclose(cert_fp);
  if (cert_rc != 0)
    return -1;

  FILE *key_fp = open_credential_file(key_file, true);
  if (!key_fp) {
    free_loaded_certificates(tls);
    return -1;
  }
  EVP_PKEY *key = PEM_read_PrivateKey(key_fp, NULL, NULL, NULL);
  fclose(key_fp);
  return install_signing_key(tls, signer, key);
}

static bool valid_span(qlinq_bytes_t bytes) {
  return (bytes.data != NULL) == (bytes.size != 0) && bytes.size <= INT_MAX;
}

static bool ascii_alnum(unsigned char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9');
}

static bool ascii_space(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

/* accept IP literals or strict ASCII DNS hostnames (<= 253 bytes); reject
 * leading/trailing dots and wildcards so OpenSSL never suffix-matches */
static bool valid_tls_server_name(const char *name) {
  if (!name || !*name)
    return false;
  size_t len = strlen(name);
  if (len >= sizeof(((transport_t *)0)->server_name))
    return false;
  if (ptls_server_name_is_ipaddr(name))
    return true;
  if (len > 253 || name[0] == '.' || name[len - 1] == '.')
    return false;
  size_t label_len = 0;
  for (size_t i = 0; i < len; ++i) {
    unsigned char c = (unsigned char)name[i];
    if (c == '.') {
      if (label_len == 0 || name[i - 1] == '-')
        return false;
      label_len = 0;
      continue;
    }
    if (!(ascii_alnum(c) || (c == '-' && label_len != 0)) || ++label_len > 63)
      return false;
  }
  return label_len != 0 && name[len - 1] != '-';
}

bool transport_tls_credentials_valid(const qlinq_endpoint_config_t *ep) {
  const qlinq_security_config_t *sec = &ep->security;
  if (!valid_span(sec->certificate_pem) || !valid_span(sec->private_key_pem) ||
      !valid_span(sec->trust_store_pem) || !valid_span(sec->peer_spki_sha256))
    return false;
  bool pem_identity = sec->certificate_pem.data != NULL;
  if (pem_identity != (sec->private_key_pem.data != NULL) ||
      (pem_identity && (sec->certificate_file || sec->private_key_file)) ||
      ((sec->certificate_file != NULL) != (sec->private_key_file != NULL)) ||
      (ep->remote_address_count == 0 && !pem_identity &&
       !sec->certificate_file))
    return false;
  if (sec->trust_store_pem.data && (sec->trust_store_file || !sec->verify_peer))
    return false;
  if (sec->peer_spki_sha256.data &&
      (sec->peer_spki_sha256.size != 32 || !sec->verify_peer))
    return false;
  return !sec->tls_server_name ||
         (ep->remote_address_count && sec->verify_peer &&
          valid_tls_server_name(sec->tls_server_name));
}

static int reject_password(char *buf, int size, int rwflag, void *data) {
  (void)buf;
  (void)size;
  (void)rwflag;
  (void)data;
  return -1;
}

static qlinq_bytes_t skip_pem_space(qlinq_bytes_t input, bool allow_comments) {
  while (input.size) {
    if (ascii_space(*input.data)) {
      ++input.data;
      --input.size;
      continue;
    }
    if (allow_comments && *input.data == '#') {
      while (input.size && *input.data != '\n') {
        if (*input.data == '\0')
          return input;
        ++input.data;
        --input.size;
      }
      continue;
    }
    break;
  }
  return input;
}

static bool has_pem_armor_prefix(qlinq_bytes_t input) {
  static const char begin_prefix[] = "-----BEGIN ";
  static const char end_prefix[] = "-----END ";
  return (input.size >= sizeof(begin_prefix) - 1 &&
          memcmp(input.data, begin_prefix, sizeof(begin_prefix) - 1) == 0) ||
         (input.size >= sizeof(end_prefix) - 1 &&
          memcmp(input.data, end_prefix, sizeof(end_prefix) - 1) == 0);
}

/* consume bounded PEM input and fail on truncated or trailing material */
static STACK_OF(X509) *
    read_pem_certificates(qlinq_bytes_t input, bool trust_bundle) {
  static const char begin_cert[] = "-----BEGIN CERTIFICATE-----";
  static const char begin_trusted[] = "-----BEGIN TRUSTED CERTIFICATE-----";
  STACK_OF(X509) *certs = sk_X509_new_null();
  if (!certs)
    return NULL;
  for (input = skip_pem_space(input, true); input.size;
       input = skip_pem_space(input, true)) {
    while (input.size && !has_pem_armor_prefix(input)) {
      while (input.size && *input.data != '\n') {
        if (*input.data == '\0')
          goto Fail;
        ++input.data;
        --input.size;
      }
      input = skip_pem_space(input, true);
    }
    bool is_cert = input.size >= sizeof(begin_cert) - 1 &&
                   memcmp(input.data, begin_cert, sizeof(begin_cert) - 1) == 0;
    bool is_trusted =
        trust_bundle && input.size >= sizeof(begin_trusted) - 1 &&
        memcmp(input.data, begin_trusted, sizeof(begin_trusted) - 1) == 0;
    if (!is_cert && !is_trusted)
      goto Fail;
    BIO *bio = BIO_new_mem_buf(input.data, (int)input.size);
    if (!bio)
      goto Fail;
    X509 *cert = trust_bundle
                     ? PEM_read_bio_X509_AUX(bio, NULL, reject_password, NULL)
                     : PEM_read_bio_X509(bio, NULL, reject_password, NULL);
    size_t remaining = BIO_ctrl_pending(bio);
    BIO_free(bio);
    if (!cert || !sk_X509_push(certs, cert)) {
      X509_free(cert);
      goto Fail;
    }
    input.data += input.size - remaining;
    input.size = remaining;
  }
  if (sk_X509_num(certs))
    return certs;
Fail:
  sk_X509_pop_free(certs, X509_free);
  ERR_clear_error();
  return NULL;
}

int transport_tls_load_pem_identity(ptls_context_t *tls,
                                    ptls_openssl_sign_certificate_t *signer,
                                    qlinq_bytes_t cert, qlinq_bytes_t key) {
  STACK_OF(X509) *chain = read_pem_certificates(cert, false);
  if (!chain)
    return -1;
  X509 *leaf = sk_X509_shift(chain);
  int rc = ptls_openssl_load_certificates(tls, leaf, chain);
  X509_free(leaf);
  sk_X509_pop_free(chain, X509_free);
  if (rc != 0) {
    ERR_clear_error();
    return -1;
  }

  BIO *bio = memchr(key.data, '\0', key.size)
                 ? NULL
                 : BIO_new_mem_buf(key.data, (int)key.size);
  EVP_PKEY *sign_key =
      bio ? PEM_read_bio_PrivateKey(bio, NULL, reject_password, NULL) : NULL;
  if (sign_key) {
    size_t remaining = BIO_ctrl_pending(bio);
    qlinq_bytes_t tail = {key.data + key.size - remaining, remaining};
    if (skip_pem_space(tail, true).size) {
      EVP_PKEY_free(sign_key);
      sign_key = NULL;
    }
  }
  BIO_free(bio);
  return install_signing_key(tls, signer, sign_key);
}

static bool same_x509_aux(X509 *a, X509 *b) {
  unsigned char *der_a = NULL, *der_b = NULL;
  int len_a = i2d_X509_AUX(a, &der_a);
  int len_b = i2d_X509_AUX(b, &der_b);
  bool same =
      len_a > 0 && len_a == len_b && memcmp(der_a, der_b, (size_t)len_a) == 0;
  OPENSSL_free(der_a);
  OPENSSL_free(der_b);
  return same;
}

X509_STORE *transport_tls_load_pem_trust(qlinq_bytes_t pem) {
  STACK_OF(X509) *certs = read_pem_certificates(pem, true);
  if (!certs)
    return NULL;
  X509_STORE *store = X509_STORE_new();
  for (int i = 0; store && i < sk_X509_num(certs); ++i) {
    X509 *cert = sk_X509_value(certs, i);
    bool skip_dup = false;
    for (int j = 0; j < i; ++j) {
      if (X509_cmp(sk_X509_value(certs, j), cert) == 0) {
        if (!same_x509_aux(sk_X509_value(certs, j), cert)) {
          X509_STORE_free(store);
          store = NULL;
        }
        skip_dup = true;
        break;
      }
    }
    if (!store || skip_dup)
      continue;
    if (X509_STORE_add_cert(store, cert) != 1) {
      X509_STORE_free(store);
      store = NULL;
    }
  }
  if (!store)
    ERR_clear_error();
  sk_X509_pop_free(certs, X509_free);
  return store;
}

static int check_peer_pin(ptls_openssl_override_verify_certificate_t *self,
                          ptls_t *tls, int ret, int verify_error, X509 *cert,
                          STACK_OF(X509) * chain) {
  (void)tls;
  (void)verify_error;
  (void)chain;
  if (ret != 0)
    return ret;
  transport_t *t =
      (transport_t *)((char *)self - offsetof(transport_t, peer_pin.callback));
  if (!cert)
    return PTLS_ALERT_BAD_CERTIFICATE;
  /* require a dNSName SAN for DNS identities; never fall back to subject CN */
  if (!t->is_server && t->server_name[0] &&
      !ptls_server_name_is_ipaddr(t->server_name) &&
      X509_check_host(cert, t->server_name, strlen(t->server_name),
                      X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                          X509_CHECK_FLAG_NEVER_CHECK_SUBJECT,
                      NULL) != 1) {
    ERR_clear_error();
    return PTLS_ALERT_BAD_CERTIFICATE;
  }
  if (!t->peer_pin.has_pin)
    return 0;
  X509_PUBKEY *spki = X509_get_X509_PUBKEY(cert);
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (!spki ||
      !ASN1_item_digest(ASN1_ITEM_rptr(X509_PUBKEY), EVP_sha256(), spki, digest,
                        &len) ||
      len != sizeof(t->peer_pin.digest) ||
      CRYPTO_memcmp(t->peer_pin.digest, digest, len) != 0) {
    ERR_clear_error();
    return PTLS_ALERT_BAD_CERTIFICATE;
  }
  return 0;
}

void transport_tls_set_peer_pin(transport_t *t, qlinq_bytes_t pin) {
  t->peer_pin.has_pin = pin.data != NULL;
  if (pin.data)
    memcpy(t->peer_pin.digest, pin.data, sizeof(t->peer_pin.digest));
  t->peer_pin.callback.cb = check_peer_pin;
  t->verifier.override_callback = &t->peer_pin.callback;
}

void transport_tls_init_insecure_verifier(
    ptls_openssl_verify_certificate_t *verifier) {
  if (!verifier)
    return;
  verifier->super.cb = verify_any_certificate;
  verifier->super.algos = insecure_verify_algorithms;
}
