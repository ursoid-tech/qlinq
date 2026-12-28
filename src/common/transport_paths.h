#ifndef QLINQ_TRANSPORT_PATHS_H
#define QLINQ_TRANSPORT_PATHS_H

#include "transport_fp.h"

#include "quicly.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

typedef struct {
  fp_t b;
  fp_t l;
  fp_t p;
  size_t q;
  size_t m;
  size_t x;
  fp_t t;
} path_t;

typedef struct {
  fp_t b_ewma;
  fp_t l_ewma;
  fp_t p_ewma;
  size_t q_ewma;
  int initialized;
} path_state_t;

static inline uint64_t fp_to_us(fp_t v) {
  return v > 0 ? qlinq_mul_div_u64((uint64_t)v, UINT64_C(1000000),
                                   (uint64_t)FP_ONE)
               : 0U;
}

static inline fp_t fp_from_us(uint64_t us) {
  uint64_t max_us = (uint64_t)FP_SAFE_WHOLE * UINT64_C(1000000);
  if (us >= max_us)
    return FP_FROM_INT(FP_SAFE_WHOLE);
  return (fp_t)qlinq_mul_div_u64(us, (uint64_t)FP_ONE, UINT64_C(1000000));
}

static inline path_t transport_path_default_sample(void) {
  return (path_t){.b = FP_FROM_INT(100),
                  .l = FP_FROM_FLOAT(0.050f),
                  .p = FP_FROM_FLOAT(0.01f)};
}

/* active path spaces occupy flat indices below QUICLY_MAX_PATHS; higher slots
 * hold migration candidates that promote into this range once validated */
#define TRANSPORT_MAX_SEND_PATHS ((size_t)QUICLY_MAX_PATHS)
/* derive flat QUIC path table bounds directly from quicly */
#define TRANSPORT_MAX_QUIC_PATHS                                               \
  (TRANSPORT_MAX_SEND_PATHS * (size_t)QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT)
#define TRANSPORT_INITIAL_MAX_PATH_ID                                          \
  ((uint32_t)QUICLY_MAX_PATHS - 1U <= (uint32_t)QUICLY_MAX_PATH_ID             \
       ? (uint32_t)QUICLY_MAX_PATHS - 1U                                       \
       : (uint32_t)QUICLY_MAX_PATH_ID)
_Static_assert(TRANSPORT_MAX_SEND_PATHS > 0 &&
                   TRANSPORT_MAX_SEND_PATHS <= TRANSPORT_MAX_QUIC_PATHS,
               "invalid QUIC path limit");

#define TRANSPORT_PATH_MASK_WORDS ((TRANSPORT_MAX_QUIC_PATHS + 63U) / 64U)

typedef struct {
  uint64_t words[TRANSPORT_PATH_MASK_WORDS];
} transport_path_mask_t;

static inline void transport_path_mask_set(transport_path_mask_t *mask,
                                           size_t path) {
  if (path < TRANSPORT_MAX_QUIC_PATHS)
    mask->words[path / 64U] |= UINT64_C(1) << (path % 64U);
}

static inline void transport_path_mask_clear(transport_path_mask_t *mask,
                                             size_t path) {
  if (path < TRANSPORT_MAX_QUIC_PATHS)
    mask->words[path / 64U] &= ~(UINT64_C(1) << (path % 64U));
}

static inline bool
transport_path_mask_empty(const transport_path_mask_t *mask) {
  for (size_t w = 0; w < TRANSPORT_PATH_MASK_WORDS; w++) {
    if (mask->words[w] != 0)
      return false;
  }
  return true;
}

static inline bool transport_path_mask_test(const transport_path_mask_t *mask,
                                            size_t path) {
  return path < TRANSPORT_MAX_QUIC_PATHS &&
         (mask->words[path / 64U] & (UINT64_C(1) << (path % 64U))) != 0;
}

static inline void transport_path_mask_fill(transport_path_mask_t *mask) {
  for (size_t w = 0; w < TRANSPORT_PATH_MASK_WORDS; w++)
    mask->words[w] = UINT64_MAX;
  size_t rem = TRANSPORT_MAX_QUIC_PATHS % 64U;
  if (rem != 0)
    mask->words[TRANSPORT_PATH_MASK_WORDS - 1U] = (UINT64_C(1) << rem) - 1U;
}

static inline bool transport_path_mask_equal(const transport_path_mask_t *a,
                                             const transport_path_mask_t *b) {
  return memcmp(a->words, b->words, sizeof(a->words)) == 0;
}

static inline bool
transport_path_mask_has_multiple(const transport_path_mask_t *mask) {
  bool seen = false;
  for (size_t w = 0; w < TRANSPORT_PATH_MASK_WORDS; w++) {
    uint64_t bits = mask->words[w];
    if (bits == 0)
      continue;
    if (seen || (bits & (bits - 1U)) != 0)
      return true;
    seen = true;
  }
  return false;
}

static inline size_t transport_path_mask_next(const transport_path_mask_t *mask,
                                              size_t from) {
  for (size_t w = from / 64U; w < TRANSPORT_PATH_MASK_WORDS; w++) {
    uint64_t bits = mask->words[w];
    if (w == from / 64U)
      bits &= UINT64_MAX << (from % 64U);
    if (bits != 0) {
      size_t idx = w * 64U + (size_t)__builtin_ctzll(bits);
      return idx < TRANSPORT_MAX_QUIC_PATHS ? idx : SIZE_MAX;
    }
  }
  return SIZE_MAX;
}

#define TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD 2
#ifndef TRANSPORT_PATH_BURST_MAX
#define TRANSPORT_PATH_BURST_MAX 64U
#endif

/* true once repeated PTOs indicate a stalled multipath path */
static inline bool transport_path_is_suspect(const quicly_path_stats_t *stats) {
  return stats && stats->pto_count >= TRANSPORT_PATH_FAILOVER_PTO_THRESHOLD;
}

/* Counter windows belong to one QUIC path, rather than its physical socket.
 * They provide recent loss and a per-path ACK-rate lower bound for probing. */
typedef struct {
  quicly_path_stats_t baseline;
  uint64_t started_ms;
  size_t quic_path;
  uint64_t probe_rates[4], probe_times[4];
  size_t probe_cursor;
  uint32_t minimum_rtt;
  fp_t recent_loss;
  double loss_ewma;
  double ecn_alpha;
  double ecn_cong_level;
  double delay_cong_level;
  uint64_t cong_updated_ms;
  uint64_t ecn_updated_ms;
  uint64_t baseline_ecn_total;
  uint64_t baseline_ecn_ce;
  bool initialized, busy, loss_sampled, ecn_initialized;
} transport_path_measurement_t;

bool transport_path_measure(transport_path_measurement_t *measurement,
                            const quicly_path_stats_t *stats, size_t quic_path,
                            size_t queued_datagrams, uint64_t now_ms);
/* cold-start rtt is not a measured propagation baseline */
bool transport_path_measure_on_path(transport_path_measurement_t *measurement,
                                    quicly_conn_t *quic,
                                    const quicly_path_stats_t *stats,
                                    size_t quic_path, size_t queued_datagrams,
                                    uint64_t now_ms);
/* A recent ACK rate is demand-limited on an underused path. It caps the
 * cwnd/RTT estimate only while a busy path has RTT inflation; an absent,
 * stale, or clean-RTT sample deliberately leaves that estimate alone. */
fp_t transport_path_recent_loss(
    const transport_path_measurement_t *measurement);
fp_t transport_path_ewma_loss(const transport_path_measurement_t *measurement);
void transport_path_observe_ecn(transport_path_measurement_t *measurement,
                                uint64_t acked_ecn_total, uint64_t acked_ecn_ce,
                                uint64_t now_ms);
void transport_path_observe_ecn_delta(transport_path_measurement_t *measurement,
                                      uint64_t delta_ecn_total,
                                      uint64_t delta_ecn_ce, uint64_t now_ms);
void transport_path_decay_ecn(transport_path_measurement_t *measurement,
                              uint64_t now_ms);
double transport_path_congestion_level(
    const transport_path_measurement_t *measurement);
fp_t transport_path_probe_cap(const transport_path_measurement_t *measurement,
                              const quicly_path_stats_t *stats,
                              size_t symbol_size, uint64_t now_ms);

typedef struct {
  fp_t debt, rate;
  uint64_t at_ns, drain_remainder;
} transport_path_budget_t;

/* Limit a path to about 50 ms of scheduler-visible work, while retaining a
 * small cold-start burst and never exceeding the QUIC path queue boundary. */
size_t transport_path_budget_burst(fp_t rate);
/* provide headroom for native paced sender up to measured ceiling */
fp_t transport_path_admission_rate(fp_t estimate, fp_t ceiling);
size_t transport_path_budget_update(transport_path_budget_t *budget, fp_t rate,
                                    uint64_t now_ns);
void transport_path_budget_charge(transport_path_budget_t *budget);
uint64_t transport_path_budget_wait(const transport_path_budget_t *budget,
                                    size_t burst, size_t symbols);

/* clamp smoothed float RTT in milliseconds into uint32_t */
uint32_t transport_path_rtt_ms(const quicly_path_stats_t *stats);

uint64_t transport_path_min_rtt_us(const quicly_path_stats_t *stats);
uint64_t transport_path_smoothed_rtt_us(const quicly_path_stats_t *stats);
uint64_t transport_path_rtt_var_us(const quicly_path_stats_t *stats);
uint64_t transport_path_rtt_inflation_ns(const quicly_path_stats_t *stats);

#define QLINQ_OWD_MIN_BUCKETS 4U
#define QLINQ_OWD_MIN_BUCKET_NS UINT64_C(2500000000)
#define QLINQ_OWD_MIN_WINDOW_NS                                                \
  (QLINQ_OWD_MIN_BUCKET_NS * (uint64_t)QLINQ_OWD_MIN_BUCKETS)
/* 200 ppm physical oscillator drift bound (1 ns per 5000 ns) */
#define QLINQ_OWD_DRIFT_SLEW_INV_PPM UINT64_C(5000)

typedef struct {
  int64_t delta_ns[QLINQ_OWD_MIN_BUCKETS];
  uint64_t rtt_inf_ns[QLINQ_OWD_MIN_BUCKETS];
  uint64_t epoch[QLINQ_OWD_MIN_BUCKETS];
  bool valid[QLINQ_OWD_MIN_BUCKETS];
  int64_t ref_delta_ns;
  uint64_t ref_rtt_inf_ns;
  uint64_t ref_epoch;
  bool ref_valid;
  int64_t base_ns;
  uint64_t base_time_ns;
  uint64_t uncertainty_ns;
  uint64_t uncertainty_time_ns;
  bool base_initialized;
} transport_owd_min_filter_t;

int64_t transport_owd_min_filter_observe(transport_owd_min_filter_t *filter,
                                         int64_t delta_ns,
                                         uint64_t sample_time_ns);
int64_t transport_owd_min_filter_observe_ex(transport_owd_min_filter_t *filter,
                                            int64_t delta_ns,
                                            uint64_t sample_time_ns,
                                            uint64_t rtt_inflation_ns);
bool transport_owd_min_filter_current(const transport_owd_min_filter_t *filter,
                                      uint64_t now_ns, int64_t *out_min_ns);

/* update per-path receiver clock-offset/min-OWD filter and compute forward OWD
 * deduction in microseconds (0 = nominal RTT_min/2 + rel_owd, 1 = conservative
 * RTT_min + rel_owd) */
uint64_t transport_rx_owd_deduct_us(int64_t *min_delta_ns, bool *initialized,
                                    uint64_t send_time_ns,
                                    uint64_t recv_time_ns, uint64_t rtt_min_us,
                                    uint8_t owd_deduction_mode,
                                    uint64_t *out_relative_owd_us);
uint64_t transport_rx_owd_filter_deduct_ex_us(
    transport_owd_min_filter_t *filter, uint64_t send_time_ns,
    uint64_t recv_time_ns, uint64_t rtt_min_us, uint64_t rtt_inflation_ns,
    uint8_t owd_deduction_mode, uint64_t *out_relative_owd_us);

/* Rates are symbol-equivalents/second, latency is seconds, and q counts
 * unsent symbol-equivalents. Missing measurements use independent defaults.
 * The physical egress backlog is shared by all peers using that socket. */
path_t transport_path_estimate(const quicly_path_stats_t *stats,
                               size_t queued_datagrams, size_t egress_bytes,
                               size_t symbol_size, fp_t relative_owd);
/* Smooth rate, latency and loss only on periodic samples. Queue occupancy is
 * always current, including between ticks when another object is published. */
void transport_path_update_state(path_state_t *state, const path_t *sample,
                                 bool periodic);

/* Address identity includes IPv6 scope. Endpoint identity also includes the
 * UDP port; ports do not identify a physical link. */
bool transport_address_equal(const struct sockaddr *a,
                             const struct sockaddr *b);
bool transport_endpoint_equal(const struct sockaddr *a,
                              const struct sockaddr *b);
bool transport_address_is_wildcard(const struct sockaddr *sa);

/* Match the same interface identity as link lookup (IPv6 scope included;
 * transport ports do not identify a physical link). */
bool transport_path_matches_local(const quicly_path_stats_t *stats,
                                  const struct sockaddr_storage *local);

/* Both lookup helpers return SIZE_MAX when no QUIC path matches. */
size_t transport_path_find_by_addresses(quicly_conn_t *quic,
                                        const struct sockaddr *local,
                                        const struct sockaddr *remote);
size_t transport_path_find_by_local(quicly_conn_t *quic,
                                    const struct sockaddr_storage *local);
/* Return the matching path and the statistics already read during lookup.
 * Statistics are valid only when the return value is not SIZE_MAX. */
size_t transport_path_get_stats_by_local(quicly_conn_t *quic,
                                         const struct sockaddr_storage *local,
                                         quicly_path_stats_t *stats);
/* Snapshot an available, non-suspect path belonging to this local address.
 * Returns SIZE_MAX when it is ineligible for new application traffic. */
size_t
transport_path_get_eligible_by_local(quicly_conn_t *quic,
                                     const struct sockaddr_storage *local,
                                     quicly_path_stats_t *stats);

/* SIZE_MAX means the symbol has no allocation; never fall back to path zero. */
size_t transport_path_select_physical(const path_t *paths, size_t num_paths,
                                      size_t packet_index);
/* prefer exact local source endpoint, then wildcard socket on matching port */
size_t transport_path_socket_for_source_strided(const void *local_addrs,
                                                size_t num_local_addrs,
                                                size_t local_stride,
                                                const struct sockaddr *source);
size_t
transport_path_socket_for_source(const struct sockaddr_storage *local_addrs,
                                 size_t num_local_addrs,
                                 const struct sockaddr *source);
/* resolve usable QUIC path to its physical socket and remote endpoint */
size_t transport_path_select_peer_egress(
    quicly_conn_t *quic, const struct sockaddr_storage *local_addrs,
    size_t num_local_addrs, quicly_path_stats_t *selected_stats,
    size_t *selected_path);
/* select send path with earliest expected completion time without parity */
size_t
transport_stream_select_path(const path_t *paths, size_t num_paths,
                             const transport_path_mask_t *excluded_paths);

/* +/-20% interval jitter; optional antithetic pairing bounds multi-interval
 * drift while keeping every single interval distributed across [80%, 120%] */
uint32_t transport_jitter_interval_ms(uint32_t base_ms, uint32_t rand_u32,
                                      bool *antithetic_pending,
                                      uint32_t *antithetic_next_ms);

/* detect topological shared-bottleneck hints (shared interface or IPv4 /24 /
 * IPv6 /48 prefix across distinct local or remote endpoints) */
bool transport_paths_share_topology_hint(
    const struct sockaddr *local_a, uint32_t ifindex_a, const char *ifname_a,
    const struct sockaddr *remote_a, const struct sockaddr *local_b,
    uint32_t ifindex_b, const char *ifname_b, const struct sockaddr *remote_b);

/* unloaded single-symbol completion cost for active-set and SBD ranking */
fp_t transport_path_intrinsic_cost(const path_state_t *state);

#endif
