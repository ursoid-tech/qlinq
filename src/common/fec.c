/* fec.c */

#include "fec.h"
#include "rs.h"
#include <limits.h>
#include <nanorq_core.h>
#include <nanorq_ops.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

struct fec_t {
  fec_memory_budget_t *budget;
  size_t memory_bytes;
  fec_type_t type;
  reed_solomon *rs;
  size_t data_symbols;
  size_t parity_symbols;
  size_t symbol_size;
  uint8_t **shards;
  uint8_t *marks;

  /* raptorq workspace and cached encoder precode state */
  uint32_t rq_stride;
  nanorq_core rq_enc;
  schedule rq_enc_sched;
  bool rq_enc_cached;
  uint8_t *rq_prep_mem;
  uint8_t *rq_work_mem;
  sched_op *rq_ops;
  uint8_t *rq_D;
  uint32_t *rq_dropped_esi;
  uint32_t *rq_repair_esi;
  size_t rq_repair_capacity;
  struct nanorq_core_mem_reqs rq_capacity;
};

#ifdef _WIN32
static INIT_ONCE fec_runtime_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK fec_runtime_init_win32(PINIT_ONCE once, PVOID param,
                                            PVOID *ctx) {
  (void)once;
  (void)param;
  (void)ctx;
  reed_solomon_init();
  nanorq_core_init();
  return TRUE;
}

static void ensure_fec_runtime_initialized(void) {
  InitOnceExecuteOnce(&fec_runtime_once, fec_runtime_init_win32, NULL, NULL);
}
#else
static pthread_once_t fec_runtime_once = PTHREAD_ONCE_INIT;

static void fec_runtime_init_posix(void) {
  reed_solomon_init();
  nanorq_core_init();
}

static void ensure_fec_runtime_initialized(void) {
  pthread_once(&fec_runtime_once, fec_runtime_init_posix);
}
#endif

fec_type_t fec_select_type(bool rateless, size_t total_symbols) {
  return rateless || total_symbols > 255 ? FEC_RAPTORQ : FEC_REED_SOLOMON;
}

static bool memory_take(fec_memory_budget_t *budget, size_t bytes,
                        const fec_t *active) {
  if (!budget)
    return true;
  size_t limit = budget->limit ? budget->limit : SIZE_MAX;
  if (budget->current > limit || bytes > limit - budget->current) {
    if (budget->reclaim)
      (void)budget->reclaim(budget->context, bytes, active);
    if (budget->current > limit || bytes > limit - budget->current) {
      budget->refusals++;
      return false;
    }
  }
  budget->current += bytes;
  if (budget->current > budget->peak)
    budget->peak = budget->current;
  return true;
}

static void memory_return(fec_memory_budget_t *budget, size_t bytes) {
  if (budget)
    budget->current -= bytes;
}

size_t fec_memory_usage(const fec_t *f) {
  return f ? f->memory_bytes : 0;
}

static bool workspace_bytes(const struct nanorq_core_mem_reqs *reqs,
                            size_t *bytes) {
  size_t parts[] = {reqs->prepare_bytes, reqs->work_bytes, reqs->schedule_bytes,
                    reqs->matrix_bytes};
  *bytes = 0;
  for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
    if (parts[i] > SIZE_MAX - *bytes)
      return false;
    *bytes += parts[i];
  }
  return true;
}

static bool reserve_raptorq_workspace(fec_t *f, uint32_t overhead,
                                      struct nanorq_core_mem_reqs *reqs) {
  nanorq_core_get_memory_reqs((uint32_t)f->data_symbols, overhead, f->rq_stride,
                              reqs);
  /* extra equations also generate schedule operations */
  reqs->schedule_bytes =
      ops_estimate_schedule_bytes((uint32_t)f->data_symbols + overhead);
  if (!reqs->prepare_bytes || !reqs->work_bytes || !reqs->matrix_bytes ||
      !reqs->schedule_bytes)
    return false;
  if (f->rq_stride != f->symbol_size) {
    if (f->rq_stride > SIZE_MAX - reqs->matrix_bytes)
      return false;
    reqs->matrix_bytes += f->rq_stride;
  }
  if (reqs->prepare_bytes <= f->rq_capacity.prepare_bytes &&
      reqs->work_bytes <= f->rq_capacity.work_bytes &&
      reqs->matrix_bytes <= f->rq_capacity.matrix_bytes &&
      reqs->schedule_bytes <= f->rq_capacity.schedule_bytes)
    return true;

  size_t bytes, previous;
  if (!workspace_bytes(reqs, &bytes) ||
      !workspace_bytes(&f->rq_capacity, &previous))
    return false;
  /* drop the old capacity before growth so temporary replacement allocations
   * also obey the cap */
  free(f->rq_prep_mem);
  free(f->rq_work_mem);
  free(f->rq_ops);
  free(f->rq_D);
  f->rq_prep_mem = f->rq_work_mem = f->rq_D = NULL;
  f->rq_ops = NULL;
  f->rq_enc_cached = false;
  memset(&f->rq_capacity, 0, sizeof(f->rq_capacity));
  f->memory_bytes -= previous;
  memory_return(f->budget, previous);
  if (!memory_take(f->budget, bytes, f))
    return false;

  uint8_t *prep = malloc(reqs->prepare_bytes);
  uint8_t *work = malloc(reqs->work_bytes);
  sched_op *ops = malloc(reqs->schedule_bytes);
  uint8_t *matrix = malloc(reqs->matrix_bytes);
  if (!prep || !work || !ops || !matrix) {
    free(prep);
    free(work);
    free(ops);
    free(matrix);
    if (f->budget)
      f->budget->refusals++;
    memory_return(f->budget, bytes);
    return false;
  }
  f->memory_bytes += bytes;
  f->rq_prep_mem = prep;
  f->rq_work_mem = work;
  f->rq_ops = ops;
  f->rq_D = matrix;
  f->rq_capacity = *reqs;
  return true;
}

static void mix_symbol(fec_t *f, nanorq_core *rq, uint8_t *D, uint32_t esi,
                       uint8_t *dst) {
  if (f->rq_stride == f->symbol_size) {
    ops_mix(rq, D, f->rq_stride, esi, dst);
    return;
  }
  uint8_t *scratch = D + f->rq_capacity.matrix_bytes - f->rq_stride;
  ops_mix(rq, D, f->rq_stride, esi, scratch);
  memcpy(dst, scratch, f->symbol_size);
}

fec_t *fec_create_bounded(fec_type_t type, size_t data_symbols,
                          size_t parity_symbols, size_t symbol_size,
                          fec_memory_budget_t *budget) {
  if ((type != FEC_REED_SOLOMON && type != FEC_RAPTORQ) || data_symbols == 0 ||
      parity_symbols == 0 || symbol_size == 0 ||
      data_symbols > SIZE_MAX - parity_symbols ||
      data_symbols + parity_symbols > UINT32_MAX ||
      data_symbols > SIZE_MAX / symbol_size ||
      parity_symbols > SIZE_MAX / symbol_size ||
      data_symbols > SIZE_MAX / sizeof(uint32_t) ||
      parity_symbols > SIZE_MAX / sizeof(uint32_t) ||
      data_symbols > UINT32_MAX || parity_symbols > UINT32_MAX ||
      symbol_size > UINT32_MAX ||
      (type == FEC_REED_SOLOMON && symbol_size > INT_MAX) ||
      (type == FEC_REED_SOLOMON && data_symbols + parity_symbols > 255))
    return NULL;

  ensure_fec_runtime_initialized();

  size_t total = data_symbols + parity_symbols;
  size_t base = sizeof(fec_t);
  if (type == FEC_REED_SOLOMON) {
    base += (size_t)reed_solomon_padded_size(
        (int)reed_solomon_bufsize(data_symbols, parity_symbols));
    base += total * (sizeof(uint8_t *) + sizeof(uint8_t));
  } else {
    if (total > (SIZE_MAX - base) / sizeof(uint32_t))
      return NULL;
    base += total * sizeof(uint32_t);
  }
  if (!memory_take(budget, base, NULL))
    return NULL;
  fec_t *f = calloc(1, sizeof(fec_t));
  if (!f) {
    if (budget)
      budget->refusals++;
    memory_return(budget, base);
    return NULL;
  }
  f->budget = budget;
  f->memory_bytes = base;
  f->type = type;
  f->data_symbols = data_symbols;
  f->parity_symbols = parity_symbols;
  f->symbol_size = symbol_size;

  if (type == FEC_REED_SOLOMON) {
    f->rs = reed_solomon_new(data_symbols, parity_symbols);
    if (!f->rs) {
      if (budget)
        budget->refusals++;
      fec_destroy(f);
      return NULL;
    }
    size_t total_symbols = data_symbols + parity_symbols;
    f->shards = calloc(total_symbols, sizeof(uint8_t *));
    f->marks = calloc(total_symbols, sizeof(uint8_t));
    if (!f->shards || !f->marks) {
      if (budget)
        budget->refusals++;
      fec_destroy(f);
      return NULL;
    }
  } else if (type == FEC_RAPTORQ) {
    /* validate codec limits without allocating/preparing its workspace */
    nanorq_core encoder;
    if (!nanorq_core_encoder_new((uint32_t)data_symbols, 0, &encoder)) {
      fec_destroy(f);
      return NULL;
    }
    f->rq_stride = nanorq_core_recommended_stride((uint32_t)symbol_size);
    if (f->rq_stride < symbol_size)
      f->rq_stride = (uint32_t)symbol_size;
    f->rq_dropped_esi = malloc(data_symbols * sizeof(uint32_t));
    f->rq_repair_esi = malloc(parity_symbols * sizeof(uint32_t));
    f->rq_repair_capacity = parity_symbols;

    if (!f->rq_dropped_esi || !f->rq_repair_esi) {
      if (budget)
        budget->refusals++;
      fec_destroy(f);
      return NULL;
    }
  }

  return f;
}

bool fec_set_parity_symbols(fec_t *f, size_t parity_symbols) {
  if (!f || f->type != FEC_RAPTORQ || parity_symbols == 0 ||
      f->data_symbols > SIZE_MAX - parity_symbols ||
      f->data_symbols + parity_symbols > UINT32_MAX ||
      parity_symbols > SIZE_MAX / f->symbol_size ||
      parity_symbols > SIZE_MAX / sizeof(uint32_t) ||
      parity_symbols > UINT32_MAX)
    return false;
  if (parity_symbols <= f->rq_repair_capacity) {
    f->parity_symbols = parity_symbols;
    return true;
  }
  size_t previous_bytes = f->rq_repair_capacity * sizeof(uint32_t);
  size_t replacement_bytes = parity_symbols * sizeof(uint32_t);
  /* Keep the old geometry usable if growth fails, while accounting for both
   * repair arrays during replacement. */
  if (!memory_take(f->budget, replacement_bytes, f))
    return false;
  uint32_t *repairs = malloc(replacement_bytes);
  if (!repairs) {
    if (f->budget)
      f->budget->refusals++;
    memory_return(f->budget, replacement_bytes);
    return false;
  }
  free(f->rq_repair_esi);
  memory_return(f->budget, previous_bytes);
  f->rq_repair_esi = repairs;
  f->rq_repair_capacity = parity_symbols;
  f->parity_symbols = parity_symbols;
  f->memory_bytes += replacement_bytes - previous_bytes;
  return true;
}

fec_t *fec_create_ex(fec_type_t type, size_t data_symbols,
                     size_t parity_symbols, size_t symbol_size) {
  return fec_create_bounded(type, data_symbols, parity_symbols, symbol_size,
                            NULL);
}

void fec_destroy(fec_t *f) {
  if (f) {
    if (f->rs)
      reed_solomon_release(f->rs);
    free(f->shards);
    free(f->marks);

    free(f->rq_prep_mem);
    free(f->rq_work_mem);
    free(f->rq_ops);
    free(f->rq_D);
    free(f->rq_dropped_esi);
    free(f->rq_repair_esi);
    memory_return(f->budget, f->memory_bytes);
    free(f);
  }
}

bool fec_encode_symbols(fec_t *f, const uint8_t *const *data_blocks,
                        const uint32_t *symbol_ids, size_t count,
                        uint8_t *const *outputs) {
  if (!f)
    return false;
  if (count == 0)
    return true;
  if (!data_blocks || !symbol_ids || !outputs || count > f->parity_symbols)
    return false;
  for (size_t i = 0; i < f->data_symbols; i++)
    if (!data_blocks[i])
      return false;
  for (size_t i = 0; i < count; i++)
    if (!outputs[i] || symbol_ids[i] < f->data_symbols ||
        symbol_ids[i] - f->data_symbols >= f->parity_symbols)
      return false;

  if (f->type == FEC_REED_SOLOMON) {
    /* nanors exposes immutable coefficient rows and its selected GF kernels.
     * evaluate just these rows, retaining the reserved ps in the equations. */
    for (size_t i = 0; i < count; i++) {
      const uint8_t *row =
          f->rs->p + (symbol_ids[i] - f->data_symbols) * f->data_symbols;
      memset(outputs[i], 0, f->symbol_size);
      for (size_t j = 0; j < f->data_symbols; j++) {
        if (row[j] != 0)
          f->rs->axpy(outputs[i], (uint8_t *)data_blocks[j], row[j],
                      (unsigned)f->symbol_size);
      }
    }
    return true;
  } else if (f->type == FEC_RAPTORQ) {
    /* reuse cached precode matrix and inversion schedule across encodes */
    struct nanorq_core_mem_reqs reqs;
    if (!reserve_raptorq_workspace(f, 0, &reqs))
      return false;

    if (!f->rq_enc_cached) {
      if (!nanorq_core_encoder_new((uint32_t)f->data_symbols, 0, &f->rq_enc) ||
          !nanorq_core_prepare(&f->rq_enc, f->rq_prep_mem,
                               f->rq_capacity.prepare_bytes))
        return false;

      memset(&f->rq_enc_sched, 0, sizeof(f->rq_enc_sched));
      f->rq_enc_sched.ops.a = f->rq_ops;
      f->rq_enc_sched.ops.m = f->rq_capacity.schedule_bytes / sizeof(sched_op);
      nanorq_core_set_op_callback(&f->rq_enc, &f->rq_enc_sched, ops_push);

      if (!nanorq_core_precalculate(&f->rq_enc, f->rq_work_mem,
                                    f->rq_capacity.work_bytes) ||
          f->rq_enc_sched.overflowed || f->rq_enc_sched.cpidx != 2)
        return false;
      f->rq_enc_cached = true;
    }

    uint8_t *D = f->rq_D;
    nanorq_core_init_matrix(&f->rq_enc, D, f->rq_stride);
    for (size_t i = 0; i < f->data_symbols; i++) {
      nanorq_core_place_symbol(&f->rq_enc, D, f->rq_stride, (uint32_t)i,
                               data_blocks[i], (uint32_t)f->symbol_size);
    }

    ops_run(&f->rq_enc, D, f->rq_stride, &f->rq_enc_sched);

    for (size_t i = 0; i < count; i++) {
      mix_symbol(f, &f->rq_enc, D, symbol_ids[i], outputs[i]);
    }
    return true;
  }

  return false;
}

bool fec_encode(fec_t *f, const uint8_t *const *data_blocks,
                uint8_t *const *parity_blocks) {
  if (!f || !data_blocks || !parity_blocks)
    return false;
  /* keep the bulk API, including nanors' optimized multi-row implementation */
  for (size_t i = 0; i < f->data_symbols; i++)
    if (!data_blocks[i])
      return false;
  for (size_t i = 0; i < f->parity_symbols; i++)
    if (!parity_blocks[i])
      return false;
  if (f->type == FEC_REED_SOLOMON) {
    for (size_t i = 0; i < f->data_symbols; i++)
      f->shards[i] = (uint8_t *)data_blocks[i];
    for (size_t i = 0; i < f->parity_symbols; i++)
      f->shards[f->data_symbols + i] = parity_blocks[i];
    return reed_solomon_encode(f->rs, f->shards,
                               (int)(f->data_symbols + f->parity_symbols),
                               (int)f->symbol_size) == 0;
  }
  uint32_t *ids = f->rq_repair_esi;
  for (size_t i = 0; i < f->parity_symbols; i++)
    ids[i] = (uint32_t)(f->data_symbols + i);
  return fec_encode_symbols(f, data_blocks, ids, f->parity_symbols,
                            parity_blocks);
}

fec_decode_status_t fec_decode_ex(fec_t *f, uint8_t *const *blocks,
                                  const bool *missing_mask) {
  if (!f || !blocks || !missing_mask)
    return FEC_DECODE_ERROR;

  size_t total_symbols = f->data_symbols + f->parity_symbols;
  for (size_t i = 0; i < total_symbols; i++) {
    /* missing parity carries no payload. only source destinations and the
     * actually received parity symbols require buffers. */
    if (!blocks[i] && (i < f->data_symbols || !missing_mask[i]))
      return FEC_DECODE_ERROR;
  }

  if (f->type == FEC_REED_SOLOMON) {
    /* populate shards and erasure marks */
    for (size_t i = 0; i < total_symbols; i++) {
      f->shards[i] = blocks[i];
      f->marks[i] = missing_mask[i] ? 1 : 0;
    }
    int res = reed_solomon_decode(f->rs, f->shards, f->marks, total_symbols,
                                  f->symbol_size);
    return res == 0 ? FEC_DECODE_OK : FEC_DECODE_ERROR;
  } else if (f->type == FEC_RAPTORQ) {
    /* dynamic raptorq core decoding using preallocated context buffers */
    size_t drops = 0;
    uint32_t *dropped_esi = f->rq_dropped_esi;
    for (size_t i = 0; i < f->data_symbols; i++) {
      if (missing_mask[i]) {
        dropped_esi[drops++] = i;
      }
    }

    size_t available_repairs = 0;
    uint32_t *repair_esi = f->rq_repair_esi;
    for (size_t i = 0; i < f->parity_symbols; i++) {
      if (!missing_mask[f->data_symbols + i]) {
        repair_esi[available_repairs++] = f->data_symbols + i;
      }
    }

    if (drops > available_repairs) {
      return FEC_DECODE_RANK_DEFICIENT;
    }

    if (drops == 0) {
      return FEC_DECODE_OK;
    }

    uint32_t overhead = available_repairs - drops;
    nanorq_core dec;
    if (!nanorq_core_encoder_new(f->data_symbols, overhead, &dec)) {
      return FEC_DECODE_ERROR;
    }

    struct nanorq_core_mem_reqs reqs;
    if (!reserve_raptorq_workspace(f, overhead, &reqs))
      return FEC_DECODE_ERROR;

    /* decoding reuses prep and schedule buffers, invalidating cached encoder */
    f->rq_enc_cached = false;

    if (!nanorq_core_prepare(&dec, f->rq_prep_mem,
                             f->rq_capacity.prepare_bytes)) {
      return FEC_DECODE_ERROR;
    }

    for (size_t i = 0; i < drops; i++) {
      nanorq_core_replace_symbol(&dec, dropped_esi[i], repair_esi[i]);
    }
    for (size_t i = 0; i < overhead; ++i)
      nanorq_core_replace_symbol(&dec, dec.P.Kprime + i, repair_esi[drops + i]);
    if (!nanorq_core_patch_matrix(&dec))
      return FEC_DECODE_ERROR;

    schedule S_dec = {0};
    S_dec.ops.a = f->rq_ops;
    S_dec.ops.m = f->rq_capacity.schedule_bytes / sizeof(sched_op);

    nanorq_core_set_op_callback(&dec, &S_dec, ops_push);

    bool precalc_ok = nanorq_core_precalculate(&dec, f->rq_work_mem,
                                               f->rq_capacity.work_bytes);
    if (S_dec.overflowed) {
      return FEC_DECODE_ERROR;
    }
    if (!precalc_ok || S_dec.cpidx != 2) {
      return FEC_DECODE_RANK_DEFICIENT;
    }

    uint8_t *D = f->rq_D;
    nanorq_core_init_matrix(&dec, D, f->rq_stride);

    for (size_t i = 0; i < f->data_symbols; i++) {
      if (!missing_mask[i]) {
        nanorq_core_place_symbol(&dec, D, f->rq_stride, (uint32_t)i, blocks[i],
                                 (uint32_t)f->symbol_size);
      }
    }
    for (size_t i = 0; i < drops; i++) {
      uint32_t src_esi = dropped_esi[i];
      uint32_t rep_esi = repair_esi[i];
      nanorq_core_place_symbol(&dec, D, f->rq_stride, src_esi, blocks[rep_esi],
                               (uint32_t)f->symbol_size);
    }
    for (size_t i = 0; i < overhead; ++i) {
      nanorq_core_place_symbol(&dec, D, f->rq_stride, dec.P.Kprime + i,
                               blocks[repair_esi[drops + i]],
                               (uint32_t)f->symbol_size);
    }

    ops_run(&dec, D, f->rq_stride, &S_dec);

    for (size_t i = 0; i < drops; i++) {
      uint32_t src_esi = dropped_esi[i];
      mix_symbol(f, &dec, D, src_esi, blocks[src_esi]);
    }

    return FEC_DECODE_OK;
  }

  return FEC_DECODE_ERROR;
}

bool fec_decode(fec_t *f, uint8_t *const *blocks, const bool *missing_mask) {
  return fec_decode_ex(f, blocks, missing_mask) == FEC_DECODE_OK;
}
