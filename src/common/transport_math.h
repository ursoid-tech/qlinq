#ifndef QLINQ_TRANSPORT_MATH_H
#define QLINQ_TRANSPORT_MATH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* portable 64-bit arithmetic helpers with 128-bit intermediate precision */

typedef struct {
  uint64_t hi;
  uint64_t lo;
} qlinq_u128_t;

static inline qlinq_u128_t qlinq_u128_mul(uint64_t a, uint64_t b) {
  uint64_t lo = (uint64_t)(uint32_t)a * (uint32_t)b;
  uint64_t c1 = (a >> 32) * (uint32_t)b;
  uint64_t c2 = (uint32_t)a * (b >> 32);
  uint64_t hi = (a >> 32) * (b >> 32) + (c1 >> 32) + (c2 >> 32);
  uint64_t prev = lo;
  lo += c1 << 32;
  hi += lo < prev;
  prev = lo;
  lo += c2 << 32;
  hi += lo < prev;
  return (qlinq_u128_t){.hi = hi, .lo = lo};
}

static inline qlinq_u128_t qlinq_u128_add_u64(qlinq_u128_t v, uint64_t add) {
  uint64_t lo = v.lo + add;
  return (qlinq_u128_t){.hi = v.hi + (lo < v.lo), .lo = lo};
}

static inline qlinq_u128_t qlinq_u128_sub_u64(qlinq_u128_t v, uint64_t sub) {
  uint64_t borrow = v.lo < sub;
  return (qlinq_u128_t){.hi = v.hi - borrow, .lo = v.lo - sub};
}

static inline int qlinq_u128_cmp(qlinq_u128_t a, qlinq_u128_t b) {
  if (a.hi != b.hi)
    return a.hi < b.hi ? -1 : 1;
  return a.lo < b.lo ? -1 : (a.lo > b.lo ? 1 : 0);
}

/* saturating floor(n / d); sets *rem to 0 on saturation or d == 0 */
static inline uint64_t qlinq_u128_divmod_u64(qlinq_u128_t n, uint64_t d,
                                             uint64_t *rem) {
  if (d == 0 || n.hi >= d) {
    if (rem)
      *rem = 0;
    return UINT64_MAX;
  }
  if (n.hi == 0) {
    if (rem)
      *rem = n.lo % d;
    return n.lo / d;
  }
  uint64_t q = 0;
  uint64_t r = n.hi;
  for (unsigned bit = 64; bit-- != 0;) {
    int carry = (r >> 63) != 0;
    r = (r << 1) | ((n.lo >> bit) & 1U);
    if (carry || r >= d) {
      r -= d;
      q |= UINT64_C(1) << bit;
    }
  }
  if (rem)
    *rem = r;
  return q;
}

static inline uint64_t qlinq_mul_sat_u64(uint64_t a, uint64_t b) {
  if (a != 0 && b > UINT64_MAX / a)
    return UINT64_MAX;
  return a * b;
}

/* saturating floor((a * b + add) / d); sets *rem to 0 on saturation or d == 0
 */
static inline uint64_t qlinq_mul_add_divmod_u64(uint64_t a, uint64_t b,
                                                uint64_t add, uint64_t d,
                                                uint64_t *rem) {
  if (d == 0) {
    if (rem)
      *rem = 0;
    return UINT64_MAX;
  }
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  __extension__ unsigned __int128 n =
      (__extension__(unsigned __int128) a) * b + add;
  __extension__ unsigned __int128 q = n / d;
  if (q > UINT64_MAX) {
    if (rem)
      *rem = 0;
    return UINT64_MAX;
  }
  if (rem)
    *rem = (uint64_t)(n % d);
  return (uint64_t)q;
#else
  return qlinq_u128_divmod_u64(qlinq_u128_add_u64(qlinq_u128_mul(a, b), add), d,
                               rem);
#endif
}

/* saturating floor((a * b) / d) */
static inline uint64_t qlinq_mul_div_u64(uint64_t a, uint64_t b, uint64_t d) {
  return qlinq_mul_add_divmod_u64(a, b, 0U, d, NULL);
}

/* saturating ceil((a * b - sub) / d), returning 0 when a * b <= sub */
static inline uint64_t qlinq_mul_sub_div_ceil_u64(uint64_t a, uint64_t b,
                                                  uint64_t sub, uint64_t d) {
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  __extension__ unsigned __int128 prod =
      (__extension__(unsigned __int128) a) * b;
  if (prod <= sub)
    return 0;
  if (d == 0)
    return UINT64_MAX;
  __extension__ unsigned __int128 q = (prod - sub - 1U) / d;
  return q >= UINT64_MAX ? UINT64_MAX : (uint64_t)q + 1U;
#else
  qlinq_u128_t prod = qlinq_u128_mul(a, b);
  if (prod.hi == 0 && prod.lo <= sub)
    return 0;
  if (d == 0)
    return UINT64_MAX;
  qlinq_u128_t num = qlinq_u128_sub_u64(prod, sub);
  num = qlinq_u128_sub_u64(num, 1U);
  uint64_t q = qlinq_u128_divmod_u64(num, d, NULL);
  return q == UINT64_MAX ? UINT64_MAX : q + 1U;
#endif
}

/* exact overflow-safe a * b < c */
static inline bool qlinq_mul_lt_u64(uint64_t a, uint64_t b, uint64_t c) {
  return c > 0 && (a == 0 || b <= (c - 1U) / a);
}

/* exact overflow-safe x < a * b */
static inline bool qlinq_u64_lt_mul(uint64_t x, uint64_t a, uint64_t b) {
  return a != 0 && b > x / a;
}

/* exact overflow-safe a * b <= c * d */
static inline bool qlinq_mul_le_mul_u64(uint64_t a, uint64_t b, uint64_t c,
                                        uint64_t d) {
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  return (__extension__(unsigned __int128) a) * b <=
         (__extension__(unsigned __int128) c) * d;
#else
  return qlinq_u128_cmp(qlinq_u128_mul(a, b), qlinq_u128_mul(c, d)) <= 0;
#endif
}

/* exact comparison of x against floor((y * num) / den); den must be nonzero */
static inline int qlinq_u64_cmp_mul_div(uint64_t x, uint64_t y, uint64_t num,
                                        uint64_t den) {
#if defined(__SIZEOF_INT128__) && !defined(QLINQ_FORCE_PORTABLE_MATH)
  __extension__ unsigned __int128 rhs =
      (__extension__(unsigned __int128) y) * num / den;
  return x < rhs ? -1 : (x > rhs ? 1 : 0);
#else
  qlinq_u128_t prod = qlinq_u128_mul(y, num);
  if (prod.hi >= den)
    return -1;
  uint64_t rhs = qlinq_u128_divmod_u64(prod, den, NULL);
  return x < rhs ? -1 : (x > rhs ? 1 : 0);
#endif
}

#endif
