/* test_fec.c */

#include "fec.h"
#include "oblas_common.h"
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int check_row_swap(unsigned a, unsigned b, unsigned count) {
  uint8_t actual[4096], expected[4096];
  for (unsigned i = 0; i < sizeof(actual); i++)
    actual[i] = (uint8_t)(i * 37U + i / 13U);
  memcpy(expected, actual, sizeof(actual));
  for (unsigned i = 0; i < count; i++) {
    uint8_t value = expected[a + i];
    expected[a + i] = expected[b + i];
    expected[b + i] = value;
  }
  obl_swap(actual + a, actual + b, count);
  if (memcmp(actual, expected, sizeof(actual)) != 0) {
    fprintf(stderr, "row swap mismatch: a=%u b=%u bytes=%u\n", a, b, count);
    return 1;
  }
  return 0;
}

static int test_row_swaps(void) {
  for (unsigned count = 0; count <= 1536; count++) {
    for (unsigned offset = 0; offset < 8; offset++) {
      if (check_row_swap(offset, 2055 - offset, count) ||
          check_row_swap(2055 - offset, offset, count) ||
          check_row_swap(offset, offset, count))
        return 1;
    }
  }
  for (unsigned count = 0; count <= 256; count++) {
    for (unsigned gap = 0; gap < 192; gap++) {
      unsigned next = 7 + count + gap;
      if (check_row_swap(7, next, count) || check_row_swap(next, 7, count))
        return 1;
    }
  }
  obl_swap(NULL, NULL, 0);
  puts("FEC row swaps: disjoint, adjacent, identical and unaligned OK");
  return 0;
}

static int run_test(fec_type_t type, const char *name) {
  size_t data_symbols = 4;
  size_t parity_symbols = 2;
  size_t symbol_size = 100;
  size_t total_symbols = data_symbols + parity_symbols;
  int result = 1;
  fec_t *f = NULL;
  bool *missing = NULL;

  /* create data and parity buffers */
  uint8_t **data = calloc(data_symbols, sizeof(uint8_t *));
  uint8_t **parity = calloc(parity_symbols, sizeof(uint8_t *));
  uint8_t **blocks = calloc(total_symbols, sizeof(uint8_t *));
  uint8_t **orig_data = calloc(data_symbols, sizeof(uint8_t *));
  if (!data || !parity || !blocks || !orig_data) {
    fprintf(stderr, "failed to allocate FEC pointer arrays for %s\n", name);
    goto cleanup;
  }

  for (size_t i = 0; i < data_symbols; i++) {
    data[i] = malloc(symbol_size);
    orig_data[i] = malloc(symbol_size);
    blocks[i] = malloc(symbol_size);
    if (!data[i] || !orig_data[i] || !blocks[i]) {
      fprintf(stderr, "failed to allocate FEC data blocks for %s\n", name);
      goto cleanup;
    }
    /* populate with deterministic test patterns */
    for (size_t j = 0; j < symbol_size; j++) {
      data[i][j] = (uint8_t)(i * 17 + j * 3);
    }
    memcpy(orig_data[i], data[i], symbol_size);
    memcpy(blocks[i], data[i], symbol_size);
  }

  for (size_t i = 0; i < parity_symbols; i++) {
    parity[i] = malloc(symbol_size);
    blocks[data_symbols + i] = malloc(symbol_size);
    if (!parity[i] || !blocks[data_symbols + i]) {
      fprintf(stderr, "failed to allocate FEC parity blocks for %s\n", name);
      goto cleanup;
    }
  }

  /* create fec context and encode */
  f = fec_create_ex(type, data_symbols, parity_symbols, symbol_size);
  if (!f) {
    fprintf(stderr, "failed to create fec context for %s\n", name);
    goto cleanup;
  }

  if (!fec_encode(f, (const uint8_t *const *)data, parity)) {
    fprintf(stderr, "fec encoding failed for %s\n", name);
    goto cleanup;
  }

  /* copy parity symbols into blocks array */
  for (size_t i = 0; i < parity_symbols; i++) {
    memcpy(blocks[data_symbols + i], parity[i], symbol_size);
  }

  /* simulate packet loss: erase block 1 (data) and block 4 (parity) */
  missing = calloc(total_symbols, sizeof(bool));
  if (!missing) {
    fprintf(stderr, "failed to allocate FEC missing mask for %s\n", name);
    goto cleanup;
  }
  missing[1] = true;
  missing[data_symbols] = true; /* first parity symbol */

  memset(blocks[1], 0, symbol_size);
  memset(blocks[data_symbols], 0, symbol_size);

  /* decode to recover missing blocks */
  if (!fec_decode(f, blocks, missing)) {
    fprintf(stderr, "fec decoding failed for %s\n", name);
    goto cleanup;
  }

  /* verify recovered data */
  if (memcmp(blocks[1], orig_data[1], symbol_size) != 0) {
    fprintf(
        stderr,
        "fec validation failed for %s: block 1 data not recovered correctly\n",
        name);
    goto cleanup;
  }

  printf("%s validation OK\n", name);
  result = 0;

cleanup:
  fec_destroy(f);
  free(missing);
  for (size_t i = 0; i < data_symbols; i++) {
    free(data ? data[i] : NULL);
    free(orig_data ? orig_data[i] : NULL);
    free(blocks ? blocks[i] : NULL);
  }
  for (size_t i = 0; i < parity_symbols; i++) {
    free(parity ? parity[i] : NULL);
    free(blocks ? blocks[data_symbols + i] : NULL);
  }
  free(data);
  free(parity);
  free(blocks);
  free(orig_data);

  return result;
}

static int test_raptorq_extra_equations(void) {
  enum { K = 32, P = 8, T = 100 };
  uint8_t original[K + P][T], received[K + P][T];
  uint8_t *data[K + P], *blocks[K + P];
  bool missing[K + P] = {false};
  fec_memory_budget_t budget = {.limit = 16U * 1024U * 1024U};
  fec_t *f = fec_create_bounded(FEC_RAPTORQ, K, P, T, &budget);
  if (!f)
    return 1;
  for (size_t i = 0; i < K + P; ++i) {
    data[i] = original[i];
    blocks[i] = received[i];
    for (size_t j = 0; j < T; ++j)
      original[i][j] = (uint8_t)(i * 17 + j * 3);
  }
  int result = 1;
  if (!fec_encode(f, (const uint8_t *const *)data, data + K))
    goto cleanup;
  memcpy(received, original, sizeof(received));
  missing[0] = missing[5] = missing[22] = true;
  memset(received[0], 0, T);
  memset(received[5], 0, T);
  memset(received[22], 0, T);
  for (size_t i = K + 3; i < K + P; ++i)
    missing[i] = true;
  /* These three repair equations are rank deficient for this erasure pattern.
   * New equations must participate in subsequent attempts, including the
   * extra rows beyond RaptorQ's padded K-prime source block. */
  if (fec_decode(f, blocks, missing)) {
    fprintf(stderr, "rank-deficient RaptorQ subset unexpectedly decoded\n");
    goto cleanup;
  }
  for (size_t i = K + 3; i < K + P; ++i)
    missing[i] = false;
  budget.limit = budget.current;
  if (fec_decode(f, blocks, missing) || !budget.refusals ||
      budget.current > budget.limit)
    goto cleanup;
  budget.limit = 16U * 1024U * 1024U;
  if (!fec_decode(f, blocks, missing) ||
      memcmp(received, original, K * T) != 0) {
    fprintf(stderr, "additional RaptorQ repairs did not recover all data\n");
    goto cleanup;
  }
  /* Reuse the expanded workspace for encoding and a smaller decode. */
  if (!fec_encode(f, (const uint8_t *const *)blocks, blocks + K) ||
      memcmp(received + K, original + K, P * T) != 0)
    goto cleanup;
  memset(missing, 0, sizeof(missing));
  missing[1] = true;
  for (size_t i = K + 1; i < K + P; ++i)
    missing[i] = true;
  memset(received[1], 0, T);
  if (!fec_decode(f, blocks, missing) || memcmp(received, original, K * T) != 0)
    goto cleanup;
  result = 0;
  printf("RaptorQ additional equations and workspace reuse OK\n");
cleanup:
  fec_destroy(f);
  if (budget.current || budget.peak > budget.limit)
    return 1;
  return result;
}

static int test_short_symbols(void) {
  const size_t sizes[] = {1, 3, 31, 257, 999, 1000, 1199, 1200};
  for (size_t type = 0; type < 2; type++) {
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
      size_t size = sizes[i];
      fec_t *fec =
          fec_create_ex(type == 0 ? FEC_REED_SOLOMON : FEC_RAPTORQ, 1, 4, size);
      uint8_t *blocks[5] = {0};
      uint8_t *original = malloc(size);
      bool missing[5] = {true, false, false, false, false};
      int failed = fec == NULL || original == NULL;
      for (size_t j = 0; j < 5; j++) {
        blocks[j] = malloc(size);
        failed |= blocks[j] == NULL;
      }
      if (!failed) {
        for (size_t j = 0; j < size; j++)
          original[j] = blocks[0][j] = (uint8_t)(j * 17 + 91);
        failed = !fec_encode(fec, (const uint8_t *const *)blocks, blocks + 1);
        memset(blocks[0], 0, size);
        failed |= !fec_decode(fec, blocks, missing);
        failed |= memcmp(blocks[0], original, size) != 0;
      }
      fec_destroy(fec);
      free(original);
      for (size_t j = 0; j < 5; j++)
        free(blocks[j]);
      if (failed) {
        fprintf(stderr, "short FEC recovery failed: type=%zu size=%zu\n", type,
                size);
        return 1;
      }
    }
  }
  puts("Short unaligned single-symbol FEC recovery OK");
  return 0;
}

static int test_selective_symbols(void) {
  const size_t sizes[] = {1, 3, 257, 1200};
  for (unsigned type = 0; type < 2; type++) {
    size_t k = 32, n = type == 0 ? 255 : 1024, parity = n - k;
    for (size_t z = 0; z < sizeof(sizes) / sizeof(sizes[0]); z++) {
      size_t bytes = sizes[z];
      fec_t *f = fec_create_ex((fec_type_t)type, k, parity, bytes);
      uint8_t **blocks = calloc(n, sizeof(*blocks));
      bool *missing = calloc(n, sizeof(*missing));
      uint8_t *storage = calloc(n, bytes);
      uint8_t *selected = malloc(4 * bytes);
      uint8_t *original = malloc(bytes);
      if (!f || !blocks || !missing || !storage || !selected || !original)
        return 1;
      for (size_t i = 0; i < n; i++) {
        blocks[i] = storage + i * bytes;
        for (size_t j = 0; j < bytes && i < k; j++)
          blocks[i][j] = (uint8_t)(i * 17 + j * 3 + 91);
        missing[i] = i >= k;
      }
      memcpy(original, blocks[0], bytes);
      uint32_t ids[] = {(uint32_t)n - 1, (uint32_t)k, (uint32_t)n - 2,
                        (uint32_t)n - 3};
      uint8_t *outputs[] = {selected, selected + bytes, selected + 2 * bytes,
                            selected + 3 * bytes};
      /* only four output buffers, including the highest reserved ID */
      if (!fec_encode_symbols(f, NULL, NULL, 0, NULL) ||
          !fec_encode_symbols(f, (const uint8_t *const *)blocks, ids, 4,
                              outputs) ||
          !fec_encode(f, (const uint8_t *const *)blocks, blocks + k))
        return 1;
      for (size_t i = 0; i < 4; i++) {
        if (memcmp(outputs[i], blocks[ids[i]], bytes))
          return 1;
        missing[ids[i]] = false;
      }
      uint32_t invalid = (uint32_t)n;
      if (fec_encode_symbols(f, (const uint8_t *const *)blocks, &invalid, 1,
                             outputs))
        return 1;
      invalid = (uint32_t)k - 1;
      if (fec_encode_symbols(f, (const uint8_t *const *)blocks, &invalid, 1,
                             outputs))
        return 1;
      memset(blocks[0], 0, bytes);
      missing[0] = true;
      if (!fec_decode(f, blocks, missing) || memcmp(original, blocks[0], bytes))
        return 1;
      fec_destroy(f);
      free(blocks);
      free(missing);
      free(storage);
      free(selected);
      free(original);
    }
  }
  puts("Selective high-ID parity matches full encoding and recovers fixed "
       "geometry");
  return 0;
}

static int test_memory_budget(void) {
  fec_t *probe = fec_create_ex(FEC_REED_SOLOMON, 32, 8, 100);
  assert(probe);
  size_t base = fec_memory_usage(probe);
  assert(base);
  fec_destroy(probe);
  fec_memory_budget_t budget = {.limit = base - 1};
  assert(!fec_create_bounded(FEC_REED_SOLOMON, 32, 8, 100, &budget));
  assert(!budget.current && budget.refusals == 1 && !budget.peak);
  budget.limit = base;
  probe = fec_create_bounded(FEC_REED_SOLOMON, 32, 8, 100, &budget);
  assert(probe && budget.current == base && budget.peak == base);
  assert(!fec_create_bounded(FEC_REED_SOLOMON, 32, 8, 100, &budget));
  assert(budget.current == base);
  fec_destroy(probe);
  assert(!budget.current);
  budget.limit = 1024U * 1024U;
  probe = fec_create_bounded(FEC_RAPTORQ, 32, 8, 100, &budget);
  assert(probe);
  base = fec_memory_usage(probe);
  budget.limit = base;
  uint8_t source[32][100], output[100];
  const uint8_t *blocks[32];
  for (size_t i = 0; i < 32; i++) {
    memset(source[i], (int)i, 100);
    blocks[i] = source[i];
  }
  uint8_t *outputs[] = {output};
  uint32_t id = 32;
  assert(fec_encode_symbols(probe, NULL, NULL, 0, NULL));
  assert(budget.current == base); /* geometry alone does not prepare RaptorQ */
  uint64_t refused = budget.refusals;
  assert(!fec_encode_symbols(probe, blocks, &id, 1, outputs));
  assert(budget.current == base && budget.refusals == refused + 1);
  budget.limit = 16U * 1024U * 1024U;
  assert(fec_encode_symbols(probe, blocks, &id, 1, outputs));
  assert(budget.current > base && budget.current == fec_memory_usage(probe) &&
         budget.peak <= budget.limit);
  size_t prepared = budget.current;
  assert(fec_encode_symbols(probe, blocks, &id, 1, outputs));
  assert(budget.current == prepared);
  fec_destroy(probe);
  assert(!budget.current);
  puts("Aggregate FEC memory bounds, lazy preparation and release OK");
  return 0;
}

static int test_parity_resize_budget(void) {
  fec_memory_budget_t budget = {0};
  fec_t *f = fec_create_bounded(FEC_RAPTORQ, 2, 2, 4, &budget);
  assert(f);
  const uint8_t source[2][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}};
  const uint8_t *blocks[] = {source[0], source[1]};
  uint8_t expected[4], actual[4];
  uint8_t *outputs[] = {expected};
  uint32_t old_id = 3, new_id = 4;
  assert(fec_encode_symbols(f, blocks, &old_id, 1, outputs));
  size_t prepared = budget.current;
  size_t previous_bytes = 2U * sizeof(uint32_t);
  size_t replacement_bytes = 3U * sizeof(uint32_t);

  /* The final allocation would fit, but keeping the old array until success
   * requires enough room for the entire replacement at the same time. */
  budget.limit = prepared + replacement_bytes - previous_bytes;
  uint64_t refused = budget.refusals;
  assert(!fec_set_parity_symbols(f, 3));
  assert(budget.current == prepared && fec_memory_usage(f) == prepared &&
         budget.refusals == refused + 1 && budget.peak <= budget.limit);
  outputs[0] = actual;
  assert(!fec_encode_symbols(f, blocks, &new_id, 1, outputs));
  assert(fec_encode_symbols(f, blocks, &old_id, 1, outputs) &&
         memcmp(actual, expected, sizeof(actual)) == 0);

  budget.limit = prepared + replacement_bytes;
  assert(fec_set_parity_symbols(f, 3));
  assert(budget.current == prepared + replacement_bytes - previous_bytes &&
         fec_memory_usage(f) == budget.current && budget.peak == budget.limit);
  assert(fec_encode_symbols(f, blocks, &new_id, 1, outputs));
  size_t grown = budget.current;
  budget.limit = grown;
  assert(fec_set_parity_symbols(f, 2) && fec_set_parity_symbols(f, 3) &&
         budget.current == grown);
  assert(fec_encode_symbols(f, blocks, &old_id, 1, outputs) &&
         memcmp(actual, expected, sizeof(actual)) == 0);
  fec_destroy(f);
  assert(!budget.current);
  puts("Parity growth reserves temporary memory and preserves failed geometry "
       "OK");
  return 0;
}

static int test_raptorq_decode_status(void) {
  /* K=8, missing={4,7}, repairs={10,14} is rank-deficient; ESI 15 completes */
  enum { K = 8, P = 8, N = K + P, SYM = 64 };
  uint8_t src[K][SYM];
  uint8_t par[P][SYM];
  uint8_t dst[K][SYM];
  const uint8_t *src_ptrs[K];
  uint8_t *par_ptrs[P];
  uint8_t *blocks[N];
  for (size_t i = 0; i < K; i++) {
    for (size_t j = 0; j < SYM; j++)
      src[i][j] = (uint8_t)(i * 29U + j * 7U + 3U);
    src_ptrs[i] = src[i];
  }
  for (size_t i = 0; i < P; i++)
    par_ptrs[i] = par[i];

  fec_t *enc = fec_create_ex(FEC_RAPTORQ, K, P, SYM);
  assert(enc != NULL);
  assert(fec_encode(enc, src_ptrs, par_ptrs));
  fec_destroy(enc);

  /* 1. rank deficiency returns FEC_DECODE_RANK_DEFICIENT */
  fec_memory_budget_t budget = {0};
  fec_t *dec = fec_create_bounded(FEC_RAPTORQ, K, P, SYM, &budget);
  assert(dec != NULL);
  bool missing[N];
  for (size_t i = 0; i < N; i++)
    missing[i] = true;
  for (size_t i = 0; i < K; i++) {
    memcpy(dst[i], src[i], SYM);
    blocks[i] = dst[i];
    if (i != 4 && i != 7)
      missing[i] = false;
  }
  memset(dst[4], 0, SYM);
  memset(dst[7], 0, SYM);
  for (size_t i = 0; i < P; i++)
    blocks[K + i] = par[i];
  missing[10] = false;
  missing[14] = false;
  assert(fec_decode_ex(dec, blocks, missing) == FEC_DECODE_RANK_DEFICIENT);

  /* 2. adding ESI 15 succeeds with FEC_DECODE_OK */
  missing[15] = false;
  assert(fec_decode_ex(dec, blocks, missing) == FEC_DECODE_OK);
  assert(memcmp(dst[4], src[4], SYM) == 0 && memcmp(dst[7], src[7], SYM) == 0);
  fec_destroy(dec);

  /* 3. workspace memory budget refusal returns FEC_DECODE_ERROR */
  fec_memory_budget_t tight = {0};
  fec_t *dec_tight = fec_create_bounded(FEC_RAPTORQ, K, P, SYM, &tight);
  assert(dec_tight != NULL);
  tight.limit = tight.current + 1U;
  memset(dst[4], 0, SYM);
  memset(dst[7], 0, SYM);
  assert(fec_decode_ex(dec_tight, blocks, missing) == FEC_DECODE_ERROR);
  assert(tight.refusals > 0U);
  fec_destroy(dec_tight);
  assert(tight.current == 0U);
  puts("RaptorQ decode status distinguishes rank deficiency from OOM OK");
  return 0;
}

int main(void) {
  printf("running FEC test suite...\n");
  if (test_memory_budget() != 0 || test_parity_resize_budget() != 0)
    return 1;
  if (test_selective_symbols() != 0)
    return 1;
  if (test_row_swaps() != 0)
    return 1;
  if (fec_create_ex((fec_type_t)99, 4, 2, 1024) != NULL ||
      fec_create_ex(FEC_REED_SOLOMON, 0, 2, 1024) != NULL ||
      fec_create_ex(FEC_RAPTORQ, 60000, 1, 1) != NULL ||
      fec_create_ex(FEC_REED_SOLOMON, 250, 10, 1024) != NULL) {
    fprintf(stderr, "invalid FEC parameters were accepted\n");
    return 1;
  }
  if (run_test(FEC_REED_SOLOMON, "Reed-Solomon") != 0)
    return 1;
  if (run_test(FEC_RAPTORQ, "RaptorQ") != 0)
    return 1;
  if (test_raptorq_extra_equations() != 0)
    return 1;
  if (test_raptorq_decode_status() != 0)
    return 1;
  if (test_short_symbols() != 0)
    return 1;
  printf("===FEC OK===\n");
  return 0;
}
