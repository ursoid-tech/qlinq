#ifndef QLINQ_TRANSPORT_FP_H
#define QLINQ_TRANSPORT_FP_H

#include "transport_math.h"

#include <stddef.h>
#include <stdint.h>

typedef int64_t fp_t;

/* q46.17 fixed-point representation for path rates, latencies and probabilities
 */
#define FP_FRAC_BITS 17
#define FP_ONE ((fp_t)(INT64_C(1) << FP_FRAC_BITS))
#define FP_MAX INT64_MAX
#define FP_MAX_WHOLE ((uint64_t)(INT64_MAX >> FP_FRAC_BITS))
#define FP_SAFE_WHOLE ((size_t)(INT64_MAX >> (2 * FP_FRAC_BITS)))

#define FP_FROM_INT(x) ((fp_t)((int64_t)(x) * (INT64_C(1) << FP_FRAC_BITS)))
#define FP_TO_INT(x) ((x) >> FP_FRAC_BITS)
#define FP_FROM_FLOAT(x) ((fp_t)((x) * (float)FP_ONE))
#define FP_TO_FLOAT(x) ((float)(x) / (float)FP_ONE)

static inline fp_t fp_mul(fp_t a, fp_t b) {
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  __extension__ __int128 v = ((__extension__(__int128) a) * b) / FP_ONE;
  if (v > INT64_MAX)
    return INT64_MAX;
  if (v < INT64_MIN)
    return INT64_MIN;
  return (fp_t)v;
#else
  bool neg = (a < 0) != (b < 0);
  uint64_t ua = a < 0 ? UINT64_C(0) - (uint64_t)a : (uint64_t)a;
  uint64_t ub = b < 0 ? UINT64_C(0) - (uint64_t)b : (uint64_t)b;
  qlinq_u128_t p = qlinq_u128_mul(ua, ub);
  if (p.hi >= (UINT64_C(1) << FP_FRAC_BITS))
    return neg ? INT64_MIN : INT64_MAX;
  uint64_t q = (p.hi << (64 - FP_FRAC_BITS)) | (p.lo >> FP_FRAC_BITS);
  if (neg)
    return q >= (uint64_t)INT64_MAX + 1U ? INT64_MIN : -(int64_t)q;
  return q > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)q;
#endif
}

static inline fp_t fp_add(fp_t a, fp_t b) {
  if (b > 0 && a > INT64_MAX - b)
    return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b)
    return INT64_MIN;
  return a + b;
}

static inline fp_t fp_sub(fp_t a, fp_t b) {
  if (b < 0 && a > INT64_MAX + b)
    return INT64_MAX;
  if (b > 0 && a < INT64_MIN + b)
    return INT64_MIN;
  return a - b;
}

static inline fp_t fp_div(fp_t a, fp_t b) {
  if (b == 0)
    return a < 0 ? INT64_MIN : INT64_MAX;
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  __extension__ __int128 v = ((__extension__(__int128) a) * FP_ONE) / b;
  if (v > INT64_MAX)
    return INT64_MAX;
  if (v < INT64_MIN)
    return INT64_MIN;
  return (fp_t)v;
#else
  bool neg = (a < 0) != (b < 0);
  uint64_t ua = a < 0 ? UINT64_C(0) - (uint64_t)a : (uint64_t)a;
  uint64_t ub = b < 0 ? UINT64_C(0) - (uint64_t)b : (uint64_t)b;
  qlinq_u128_t num = {.hi = ua >> (64 - FP_FRAC_BITS),
                      .lo = ua << FP_FRAC_BITS};
  uint64_t q = qlinq_u128_divmod_u64(num, ub, NULL);
  if (neg)
    return q >= (uint64_t)INT64_MAX + 1U ? INT64_MIN : -(int64_t)q;
  return q > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)q;
#endif
}

#define FP_MUL(a, b) fp_mul((a), (b))
#define FP_ADD(a, b) fp_add((a), (b))
#define FP_SUB(a, b) fp_sub((a), (b))
#define FP_DIV(a, b) fp_div((a), (b))

static inline fp_t fp_abs(fp_t a) {
  if (a == INT64_MIN)
    return INT64_MAX;
  return a < 0 ? -a : a;
}

static inline fp_t fp_floor(fp_t a) {
  return a & ~(FP_ONE - 1);
}

static inline fp_t fp_ceil(fp_t a) {
  return fp_add(a, FP_ONE - 1) & ~(FP_ONE - 1);
}

static inline fp_t fp_round(fp_t a) {
  return fp_add(a, FP_ONE >> 1) & ~(FP_ONE - 1);
}

/* integer square root adapted for fixed-point values */
static inline fp_t fp_sqrt(fp_t val) {
  if (val <= 0)
    return 0;
  uint64_t uval = (uint64_t)val;
  int top_bit = 63 - __builtin_clzll(uval) + FP_FRAC_BITS;
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  __extension__ unsigned __int128 scaled =
      (__extension__(unsigned __int128) uval) << FP_FRAC_BITS;
  __extension__ unsigned __int128 res = 0;
  __extension__ unsigned __int128 bit = (__extension__(unsigned __int128) 1)
                                        << (top_bit & ~1);
  while (bit != 0) {
    if (scaled >= res + bit) {
      scaled -= res + bit;
      res = (res >> 1) + bit;
    } else {
      res >>= 1;
    }
    bit >>= 2;
  }
  return (fp_t)res;
#else
  if (uval <= (UINT64_MAX >> FP_FRAC_BITS)) {
    uint64_t scaled = uval << FP_FRAC_BITS;
    uint64_t res = 0;
    uint64_t bit = UINT64_C(1) << (top_bit & ~1);
    while (bit != 0) {
      if (scaled >= res + bit) {
        scaled -= res + bit;
        res = (res >> 1) + bit;
      } else {
        res >>= 1;
      }
      bit >>= 2;
    }
    return (fp_t)res;
  }
  qlinq_u128_t scaled = {.hi = uval >> (64 - FP_FRAC_BITS),
                         .lo = uval << FP_FRAC_BITS};
  qlinq_u128_t res = {0, 0};
  unsigned shift = (unsigned)(top_bit & ~1);
  qlinq_u128_t bit =
      shift >= 64 ? (qlinq_u128_t){.hi = UINT64_C(1) << (shift - 64), .lo = 0}
                  : (qlinq_u128_t){.hi = 0, .lo = UINT64_C(1) << shift};
  while (bit.hi != 0 || bit.lo != 0) {
    qlinq_u128_t sum = {.hi = res.hi + bit.hi, .lo = res.lo + bit.lo};
    sum.hi += sum.lo < res.lo;
    if (qlinq_u128_cmp(scaled, sum) >= 0) {
      uint64_t borrow = scaled.lo < sum.lo;
      scaled.lo -= sum.lo;
      scaled.hi -= sum.hi + borrow;
      res.lo = (res.lo >> 1) | (res.hi << 63);
      res.hi >>= 1;
      uint64_t prev = res.lo;
      res.lo += bit.lo;
      res.hi += bit.hi + (res.lo < prev);
    } else {
      res.lo = (res.lo >> 1) | (res.hi << 63);
      res.hi >>= 1;
    }
    bit.lo = (bit.lo >> 2) | (bit.hi << 62);
    bit.hi >>= 2;
  }
  return (fp_t)res.lo;
#endif
}

#endif
