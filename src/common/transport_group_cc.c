/* unified BBRv3-inspired MCBBR multicast congestion controller */
#include "transport_group_cc.h"
#include "transport_math.h"
#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define PPM 1000000U
#define DELAY_POINTS 4
/* preserve response horizon when feedback spans rounds */
#define FEEDBACK_ENTRIES_PER_ROUND 16U
#define MCBBR_SENT_RING 2048U

typedef struct {
  uint32_t rtt;
  int64_t at;
} delay_point_t;

typedef struct {
  uint64_t pn;
  uint64_t pacing_rate;
  int64_t sent_at;
  uint32_t fanout;
  bool valid;
  bool submitted;
} mcbbr_sent_t;

typedef struct {
  int64_t sent_start, sent_end, ack_start, ack_end, next_sent;
  uint64_t pacing_rate, acked, lost;
  uint32_t fanout;
  bool valid, has_bytes, mixed;
} mcbbr_bucket_t;

typedef enum {
  BBR_STARTUP,
  BBR_CRUISE,
  BBR_REFILL,
  BBR_UP,
} bbr_phase_t;

typedef enum {
  DRAIN_IDLE,
  DRAIN_OBSERVING,
  DRAIN_ACTIVE,
} drain_phase_t;

typedef struct {
  drain_phase_t phase;
  uint64_t member_id, target, ceiling;
  int64_t started_at, deadline, confirm_after;
  bool ended, needs_growth;
} mcbbr_drain_t;

typedef struct {
  uint64_t id;
  uint32_t slot;
} mcbbr_map_entry_t;

typedef struct {
  uint64_t id, feedback_epoch, rtt_epoch, delivery_epoch, suspended_seq;
  uint64_t feedback_acked, feedback_lost;
  int64_t feedback_at, rtt_at, stable_at, flat_loss_valid_until;
  int64_t delivery_at, delivery_since;
  uint64_t delivery_low, delivery_high;
  uint32_t rtt, raw_rtt, flight_rtt, minimum_rtt, reference, stable_rtt, rising;
  uint32_t recent_ratio, supports_streak;
  uint64_t recent_delivery, ceiling;
  delay_point_t win_min[3], points[DELAY_POINTS];
  unsigned point_count, point_next;
  uint32_t clean_ratio, candidate_ratio, candidate_count, degraded;
  uint32_t loss_baseline, loss_candidate, loss_epochs;
  uint64_t loss_probe_delivery, loss_probe_rate, policer_rate;
  uint32_t loss_probe_samples, radio_ratio, policer_clear_samples;
  mcbbr_bucket_t cur_bucket, pub_bucket;
  bool active, feedback_seen, window_stable, bloated_last;
} mcbbr_peer_t;

typedef struct {
  quicly_flexicast_cc_t super;
  quicly_flexicast_cc_config_t config;
  transport_group_cc_hints_t hints;
  mcbbr_peer_t *peers;
  mcbbr_map_entry_t *peer_map;
  mcbbr_sent_t *sent;
  size_t active, occupied, peer_capacity, peer_map_cap;
  uint64_t suspend_seq, next_pn, ecn_recovery_pn, rng, delivery_version;
  uint64_t rate, bw_hi, leader_id, startup_bw_anchor, burst_bytes;
  int64_t last_cut, last_growth, blocked_until, next_timeout, last_timeout;
  int64_t phase_at, startup_round_at, service_sample_at, service_round;
  uint64_t service_rate, service_peak;
  uint32_t service_fraction, peak_fraction, probe_jitter_pct;
  uint32_t unanswered, startup_probes, startup_flat_rounds;
  bbr_phase_t bbr_phase;
  mcbbr_drain_t drain;
  bool cut_seen, congestion_seen, last_cut_was_timeout, growth_seen,
      send_started, delivery_outstanding, ecn_recovery_active;
} group_mcbbr_t;

typedef struct {
  int64_t rtt_at, sample_sent_at;
  int64_t sample_sent_start, sample_sent_end, sample_ack_start, sample_ack_end;
  uint32_t latest_rtt, raw_rtt, flight_rtt, current_loss, sample_fanout;
  uint64_t pacing_rate, group_flight, flight, flat_loss_rate, service_limit;
  uint64_t sample_pacing_rate, sample_acked, sample_lost;
  bool fresh_rtt, ack_delay_inconsistent, growing, bloated, corroborated,
      queued, rtt_calm;
  bool fresh_delivery, measured, usable, supports, capacity_drop, new_loss;
  bool due, post_cut, delivery_post_cut, rf_loss_only, cohort_saturated;
} feedback_ctx_t;

static int64_t after(int64_t now, uint64_t delta) {
  if (now < 0)
    now = 0;
  return delta > (uint64_t)(INT64_MAX - now) ? INT64_MAX : now + (int64_t)delta;
}

static uint64_t scale(uint64_t n, uint32_t a, uint32_t b) {
  return n / b * a + n % b * a / b; /* a <= b */
}

static uint32_t ratio(uint64_t n, uint64_t d) {
  if (!d || !n)
    return 0;
  if (n >= d)
    return PPM;
  while (n > UINT64_MAX / PPM) {
    n >>= 1;
    d >>= 1;
  }
  return (uint32_t)(n * PPM / d);
}

static uint64_t add_sat(uint64_t a, uint64_t b) {
  return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

static uint64_t clamp_u64(uint64_t v, uint64_t lo, uint64_t hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

static uint32_t active_senders(const group_mcbbr_t *s) {
  return s->hints.active_senders ? s->hints.active_senders : 1;
}

static uint64_t datagram_size(const group_mcbbr_t *s) {
  return s->config.maximum_datagram_size ? s->config.maximum_datagram_size
                                         : 1200;
}

static uint32_t peer_flight_rtt(const mcbbr_peer_t *m) {
  return m->flight_rtt ? m->flight_rtt : m->raw_rtt;
}

static uint32_t delivery_freshness_ms(const group_mcbbr_t *s,
                                      const mcbbr_peer_t *m) {
  uint32_t rtt = peer_flight_rtt(m);
  return rtt > s->config.feedback_timeout_msec
             ? rtt
             : s->config.feedback_timeout_msec;
}

static int64_t rtt_sent_at(int64_t rtt_at, uint32_t raw_rtt) {
  return rtt_at - (int64_t)raw_rtt;
}

static bool sent_post_cut(const group_mcbbr_t *s, int64_t sent_at) {
  return !s->cut_seen || sent_at >= s->last_cut;
}

static uint64_t interval(const group_mcbbr_t *s) {
  uint64_t n = s->config.feedback_timeout_msec / 4;
  return n < 25 ? 25 : n;
}

static void extend_hold(group_mcbbr_t *s, int64_t until) {
  if (until > s->blocked_until)
    s->blocked_until = until;
}

static uint32_t mcbbr_rand_n(uint64_t *state, uint32_t n) {
  uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return (uint32_t)(((uint64_t)(uint32_t)(z ^ (z >> 31)) * n) >> 32);
}

static void enter_cruise(group_mcbbr_t *s, int64_t now) {
  s->bbr_phase = BBR_CRUISE;
  s->phase_at = now;
  s->probe_jitter_pct = mcbbr_rand_n(&s->rng, 51U);
}

static size_t peer_hash(uint64_t id) {
  id ^= id >> 30;
  id *= UINT64_C(0xbf58476d1ce4e5b9);
  id ^= id >> 27;
  id *= UINT64_C(0x94d049bb133111eb);
  id ^= id >> 31;
  return (size_t)id;
}

static bool peer_map_reserve(group_mcbbr_t *s, size_t min_entries) {
  size_t need = 16;
  while (need < min_entries * 2U)
    need *= 2U;
  if (need <= s->peer_map_cap)
    return true;
  mcbbr_map_entry_t *map = calloc(need, sizeof(*map));
  if (!map)
    return false;
  size_t mask = need - 1U;
  for (size_t i = 0; i < s->occupied; i++) {
    size_t pos = peer_hash(s->peers[i].id) & mask;
    while (map[pos].id != 0)
      pos = (pos + 1U) & mask;
    map[pos] = (mcbbr_map_entry_t){.id = s->peers[i].id, .slot = (uint32_t)i};
  }
  free(s->peer_map);
  s->peer_map = map;
  s->peer_map_cap = need;
  return true;
}

static void peer_map_set(group_mcbbr_t *s, uint64_t id, size_t slot) {
  size_t mask = s->peer_map_cap - 1U;
  size_t pos = peer_hash(id) & mask;
  while (s->peer_map[pos].id != 0 && s->peer_map[pos].id != id)
    pos = (pos + 1U) & mask;
  s->peer_map[pos] = (mcbbr_map_entry_t){.id = id, .slot = (uint32_t)slot};
}

static void peer_map_remove(group_mcbbr_t *s, uint64_t id) {
  if (!s->peer_map_cap)
    return;
  size_t mask = s->peer_map_cap - 1U;
  size_t pos = peer_hash(id) & mask;
  while (s->peer_map[pos].id != 0 && s->peer_map[pos].id != id)
    pos = (pos + 1U) & mask;
  if (s->peer_map[pos].id == 0)
    return;
  /* backward-shift deletion avoids tombstones */
  size_t hole = pos;
  for (;;) {
    pos = (pos + 1U) & mask;
    if (s->peer_map[pos].id == 0)
      break;
    size_t home = peer_hash(s->peer_map[pos].id) & mask;
    if (((pos - home) & mask) >= ((pos - hole) & mask)) {
      s->peer_map[hole] = s->peer_map[pos];
      hole = pos;
    }
  }
  s->peer_map[hole] = (mcbbr_map_entry_t){0};
}

static void swap_peers(group_mcbbr_t *s, size_t a, size_t b) {
  if (a == b)
    return;
  mcbbr_peer_t temp = s->peers[a];
  s->peers[a] = s->peers[b];
  s->peers[b] = temp;
  peer_map_set(s, s->peers[a].id, a);
  peer_map_set(s, s->peers[b].id, b);
}

static void remove_inactive_slot(group_mcbbr_t *s, size_t slot) {
  peer_map_remove(s, s->peers[slot].id);
  size_t last = --s->occupied;
  if (slot != last) {
    s->peers[slot] = s->peers[last];
    peer_map_set(s, s->peers[slot].id, slot);
  }
}

static mcbbr_peer_t *find(group_mcbbr_t *s, uint64_t id) {
  if (!id || !s->peer_map_cap)
    return NULL;
  size_t mask = s->peer_map_cap - 1U;
  size_t pos = peer_hash(id) & mask;
  while (s->peer_map[pos].id != 0) {
    if (s->peer_map[pos].id == id)
      return &s->peers[s->peer_map[pos].slot];
    pos = (pos + 1U) & mask;
  }
  return NULL;
}

static bool peer_rtt_fresh(const group_mcbbr_t *s, const mcbbr_peer_t *m,
                           int64_t now, uint32_t frtt) {
  return m->rtt_at > 0 && now >= m->rtt_at &&
         (uint64_t)(now - m->rtt_at) <=
             6 * (uint64_t)frtt + s->config.feedback_timeout_msec;
}

/* sender-wide cuts use the slowest active member's response horizon */
static uint64_t control_flight(const group_mcbbr_t *s, int64_t now) {
  uint32_t senders = active_senders(s);
  uint64_t drr_span =
      senders > FEEDBACK_ENTRIES_PER_ROUND
          ? (((uint64_t)senders + FEEDBACK_ENTRIES_PER_ROUND - 1U) /
             FEEDBACK_ENTRIES_PER_ROUND) *
                interval(s)
          : 0;
  uint64_t flight = s->config.feedback_timeout_msec + drr_span;
  for (size_t i = 0; i < s->active; i++) {
    uint32_t frtt = peer_flight_rtt(&s->peers[i]);
    if (peer_rtt_fresh(s, &s->peers[i], now, frtt) && frtt > flight)
      flight = frtt;
  }
  return flight;
}

/* shared-medium 1/N channel share replacing 1/sqrt(N) heuristics */
static uint64_t channel_share_rate(const group_mcbbr_t *s) {
  if (s->hints.aggregate_rate_limit_bytes_per_second)
    return s->hints.aggregate_rate_limit_bytes_per_second;
  uint64_t divisor = active_senders(s) + 19ULL;
  uint64_t startup = s->config.startup_rate_bytes_per_second;
  uint64_t base = startup / divisor * 20U + startup % divisor * 20U / divisor;
  return base ? base : s->config.minimum_rate_bytes_per_second;
}

static bool any_other_rising(const group_mcbbr_t *s, const mcbbr_peer_t *self,
                             int64_t now) {
  size_t count = 0, need = s->active >= 16 ? 3 : (s->active >= 6 ? 2 : 1);
  for (size_t i = 0; i < s->active; i++) {
    const mcbbr_peer_t *m = &s->peers[i];
    if (m != self && peer_rtt_fresh(s, m, now, peer_flight_rtt(m)) &&
        m->rising > 0 && ++count >= need)
      return true;
  }
  return false;
}

/* sticky representative bottleneck member with hysteresis */
static void update_ack_leader(group_mcbbr_t *s, const mcbbr_peer_t *cand,
                              int64_t now, uint64_t group_flight) {
  const mcbbr_peer_t *leader = find(s, s->leader_id);
  if (leader && (!leader->active || leader->feedback_at <= 0 ||
                 (now > leader->feedback_at &&
                  (uint64_t)(now - leader->feedback_at) > 2 * group_flight))) {
    leader = NULL;
    s->leader_id = 0;
  }
  if (!leader) {
    s->leader_id = cand->id;
    return;
  }
  if (leader->id == cand->id)
    return;
  bool worse_cap = (cand->degraded >= 2 && leader->degraded == 0) ||
                   (cand->ceiling && leader->ceiling &&
                    cand->ceiling < scale(leader->ceiling, 9, 10));
  bool worse_delay =
      cand->bloated_last && !leader->bloated_last && leader->rising == 0;
  if (worse_cap || worse_delay)
    s->leader_id = cand->id;
}

static uint64_t bound_config(const group_mcbbr_t *s, uint64_t rate) {
  uint64_t hi = s->config.maximum_rate_bytes_per_second
                    ? s->config.maximum_rate_bytes_per_second
                    : UINT64_MAX;
  return clamp_u64(rate, s->config.minimum_rate_bytes_per_second, hi);
}

static uint64_t bound(const group_mcbbr_t *s, uint64_t rate) {
  rate = bound_config(s, rate);
  if (s->hints.aggregate_rate_limit_bytes_per_second &&
      rate > s->hints.aggregate_rate_limit_bytes_per_second)
    rate = s->hints.aggregate_rate_limit_bytes_per_second;
  return rate;
}

static void end_drain(group_mcbbr_t *s) {
  s->drain.phase = DRAIN_IDLE;
  s->drain.ended = true;
}

static void expire_drain(group_mcbbr_t *s, int64_t now) {
  if (s->drain.phase != DRAIN_IDLE && now >= s->drain.deadline) {
    end_drain(s);
    s->drain.needs_growth = true;
  }
}

static void output_timeout(group_mcbbr_t *s) {
  int64_t deadline = s->delivery_outstanding ? s->next_timeout : INT64_MAX;
  if (s->drain.phase != DRAIN_IDLE && deadline > s->drain.deadline)
    deadline = s->drain.deadline;
  s->super.output.next_timeout = deadline;
}

static void output(group_mcbbr_t *s, uint64_t member, uint32_t reason) {
  quicly_flexicast_cc_output_t *o = &s->super.output;
  s->rate = bound_config(s, s->rate);
  uint64_t bounded = bound(s, s->rate);
  uint64_t mss = datagram_size(s);
  uint64_t low = active_senders(s) >= 16 ? mss * 2 : mss * 4;
  o->rate_bytes_per_second = bounded;
  o->burst_bytes = s->burst_bytes = clamp_u64(bounded / 20, low, mss * 10);
  o->inflight_bytes = o->burst_bytes;
  uint64_t lim_id = (s->active > 1 && s->leader_id) ? s->leader_id : member;
  o->limiting_member_id = s->active ? (lim_id ? lim_id : s->leader_id) : 0;
  output_timeout(s);
  o->reason = reason;
}

/* active peers occupy the prefix of the occupied peers */
static int added(quicly_flexicast_cc_t *cc, uint64_t id, int64_t now) {
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  expire_drain(s, now);
  mcbbr_peer_t *m = find(s, id);
  if (!m) {
    if (!id)
      return -1;
    if (s->occupied == s->config.maximum_members) {
      /* evict oldest suspended member (FIFO) when full */
      if (s->active == s->occupied)
        return -1;
      size_t oldest = s->active;
      for (size_t i = s->active + 1; i < s->occupied; i++) {
        if (s->peers[i].suspended_seq < s->peers[oldest].suspended_seq)
          oldest = i;
      }
      remove_inactive_slot(s, oldest);
    } else if (s->occupied == s->peer_capacity) {
      size_t cap = s->peer_capacity ? s->peer_capacity * 2 : 8;
      if (cap > s->config.maximum_members)
        cap = s->config.maximum_members;
      if (!peer_map_reserve(s, cap))
        return -1;
      mcbbr_peer_t *peers = realloc(s->peers, cap * sizeof(*peers));
      if (!peers)
        return -1;
      s->peers = peers;
      s->peer_capacity = cap;
    }
    size_t slot = s->occupied++;
    s->peers[slot] = (mcbbr_peer_t){.id = id};
    peer_map_set(s, id, slot);
    m = &s->peers[slot];
  }
  if (!m->active) {
    size_t slot = (size_t)(m - s->peers);
    s->service_sample_at = 0;
    m->active = true;
    m->suspended_seq = 0;
    swap_peers(s, s->active++, slot);
  }
  output(s, id, 0);
  return 0;
}

static void suspended(quicly_flexicast_cc_t *cc, uint64_t id, int64_t now) {
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  expire_drain(s, now);
  if (s->leader_id == id)
    s->leader_id = 0;
  if (s->drain.phase != DRAIN_IDLE && s->drain.member_id == id)
    end_drain(s);
  mcbbr_peer_t *m = find(s, id);
  if (m && m->active) {
    size_t slot = (size_t)(m - s->peers);
    s->service_sample_at = 0;
    m->active = false;
    m->suspended_seq = ++s->suspend_seq;
    m->delivery_at = m->delivery_since = 0;
    s->delivery_version++;
    m->feedback_acked = m->feedback_lost = 0;
    m->cur_bucket = (mcbbr_bucket_t){0};
    m->pub_bucket = (mcbbr_bucket_t){0};
    m->stable_at = 0;
    m->point_count = 0;
    m->window_stable = m->bloated_last = false;
    swap_peers(s, --s->active, slot);
  }
  if (!s->active) {
    s->delivery_outstanding = false;
    s->unanswered = 0;
    s->leader_id = 0;
  } else if (!s->leader_id) {
    uint32_t worst_rtt = 0;
    for (size_t i = 0; i < s->active; i++) {
      if (s->peers[i].rtt >= worst_rtt) {
        worst_rtt = s->peers[i].rtt;
        s->leader_id = s->peers[i].id;
      }
    }
  }
  output(s, s->leader_id, 0);
}

static void removed(quicly_flexicast_cc_t *cc, uint64_t id, int64_t now) {
  suspended(cc, id, now);
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  mcbbr_peer_t *m = find(s, id);
  if (m)
    remove_inactive_slot(s, (size_t)(m - s->peers));
}

static void epoch_reset(quicly_flexicast_cc_t *cc, int64_t now) {
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  for (size_t i = 0; i < s->occupied; i++) {
    mcbbr_peer_t *m = &s->peers[i];
    uint64_t id = m->id, suspended_seq = m->suspended_seq;
    bool active = m->active;
    uint32_t clean = m->clean_ratio, loss = m->loss_baseline;
    *m = (mcbbr_peer_t){.id = id,
                        .suspended_seq = suspended_seq,
                        .active = active,
                        .clean_ratio = clean,
                        .loss_baseline = loss};
  }
  if (s->sent)
    memset(s->sent, 0, MCBBR_SENT_RING * sizeof(*s->sent));
  s->next_pn = s->ecn_recovery_pn = 0;
  s->delivery_version++;
  s->last_cut = s->last_growth = s->blocked_until = s->service_sample_at = 0;
  s->leader_id = 0;
  s->drain = (mcbbr_drain_t){0};
  s->startup_bw_anchor = s->bw_hi;
  s->startup_round_at = s->phase_at = now;
  s->startup_flat_rounds = s->unanswered = 0;
  if (s->bw_hi)
    enter_cruise(s, now);
  else
    s->bbr_phase = BBR_STARTUP;
  s->startup_probes = s->bw_hi ? 5 : 0;
  s->cut_seen = s->congestion_seen = s->last_cut_was_timeout = s->growth_seen =
      s->delivery_outstanding = s->ecn_recovery_active = false;
  output(s, 0, 0);
}

static void apply_cut_peers(group_mcbbr_t *s) {
  for (size_t i = 0; i < s->occupied; i++) {
    mcbbr_peer_t *m = &s->peers[i];
    if (m->rtt > m->reference)
      m->reference = m->rtt;
    m->rising = m->supports_streak = 0;
  }
}

/* congestion cut updates the bandwidth estimate and exits startup */
static void congestion_cut(group_mcbbr_t *s, uint64_t member_id, uint64_t next,
                           uint64_t ceiling_hint, int64_t now,
                           uint64_t flight) {
  s->startup_probes = 5;
  uint64_t pacing_rate = bound(s, s->rate);
  next = bound(s, next);
  if (flight < interval(s))
    flight = interval(s);
  if (next >= pacing_rate) {
    extend_hold(s, after(now, interval(s)));
    return;
  }
  uint64_t hold_mult = (s->hints.active_senders >= 8 || s->active >= 8) ? 1 : 2;
  extend_hold(s, after(now, hold_mult * flight));
  if (member_id)
    s->leader_id = member_id;
  uint64_t hi =
      ceiling_hint && ceiling_hint < pacing_rate ? ceiling_hint : pacing_rate;
  s->bw_hi = hi < next ? next : hi;
  s->rate = next;
  enter_cruise(s, now);
  s->last_cut_was_timeout = false;
  s->last_cut = now;
  s->cut_seen = s->congestion_seen = true;
  apply_cut_peers(s);
}

/* silence cut backs off rate without overwriting proven bandwidth ceiling */
static void timeout_cut(group_mcbbr_t *s, int64_t now) {
  s->startup_probes = 5;
  uint64_t pacing_rate = bound(s, s->rate);
  uint64_t next = bound(s, pacing_rate / 2);
  if (next >= pacing_rate)
    return;
  extend_hold(s, after(now, interval(s)));
  s->rate = next;
  if (s->bw_hi)
    enter_cruise(s, now);
  s->last_cut = now;
  s->cut_seen = s->last_cut_was_timeout = true;
  apply_cut_peers(s);
}

static mcbbr_sent_t *ensure_sent_ring(group_mcbbr_t *s) {
  if (!s->sent)
    s->sent = calloc(MCBBR_SENT_RING, sizeof(*s->sent));
  return s->sent;
}

static const mcbbr_sent_t *find_sent(const group_mcbbr_t *s, uint64_t pn) {
  if (!s->sent)
    return NULL;
  const mcbbr_sent_t *entry = &s->sent[pn & (MCBBR_SENT_RING - 1U)];
  return entry->valid && entry->pn == pn ? entry : NULL;
}

static void packet_sent(quicly_flexicast_cc_t *cc, uint64_t pn, size_t size,
                        int64_t now) {
  (void)size;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  if (pn < UINT64_MAX && pn + 1U > s->next_pn)
    s->next_pn = pn + 1U;
  s->send_started = true;
  mcbbr_sent_t *ring = ensure_sent_ring(s);
  if (!ring)
    return;
  mcbbr_sent_t *entry = &ring[pn & (MCBBR_SENT_RING - 1U)];
  *entry = (mcbbr_sent_t){.pn = pn,
                          .pacing_rate = bound(s, s->rate),
                          .sent_at = now,
                          .fanout = 1,
                          .valid = true,
                          .submitted = false};
}

static void member_pending_updated(quicly_flexicast_cc_t *cc,
                                   uint64_t member_id, int has_pending,
                                   uint64_t oldest_pending_pn,
                                   int64_t oldest_sent_at, int64_t now) {
  (void)now;
  if (member_id != 0 || !has_pending || oldest_sent_at <= 0)
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  if (!s->sent)
    return;
  mcbbr_sent_t *entry = &s->sent[oldest_pending_pn & (MCBBR_SENT_RING - 1U)];
  if (entry->valid && entry->pn == oldest_pending_pn)
    entry->sent_at = oldest_sent_at;
}

/* extract path wire RTT, recovering samples with unsubtracted min_rtt */
static bool extract_rtt(const group_mcbbr_t *s,
                        const quicly_flexicast_feedback_t *f,
                        const mcbbr_sent_t *sent, uint32_t *wire_out,
                        uint32_t *raw_out, uint32_t *flight_out,
                        bool *inconsistent_out) {
  *inconsistent_out = false;
  if (f->rtt_sample_status == QUICLY_FLEXICAST_RTT_STALE || f->now <= 0)
    return false;
  if (f->rtt_sample_status == QUICLY_FLEXICAST_RTT_UNSPECIFIED &&
      f->latest_rtt_msec == 0)
    return false;
  uint32_t wire = f->latest_rtt_msec ? f->latest_rtt_msec : 1;
  uint32_t raw;
  if (sent && sent->sent_at > 0 && f->now >= sent->sent_at) {
    uint64_t obs = (uint64_t)(f->now - sent->sent_at);
    uint32_t obs_raw = obs > UINT32_MAX ? UINT32_MAX : (uint32_t)obs;
    if (f->ack_delay_msec > 0 && f->latest_rtt_msec == obs_raw &&
        obs_raw >= f->ack_delay_msec &&
        (uint64_t)obs_raw < (uint64_t)f->minimum_rtt_msec + f->ack_delay_msec) {
      *inconsistent_out = true;
      raw = obs_raw ? obs_raw : 1;
      wire = obs_raw - f->ack_delay_msec;
      if (!wire)
        wire = 1;
    } else {
      raw = (uint64_t)wire + f->ack_delay_msec > UINT32_MAX
                ? UINT32_MAX
                : wire + f->ack_delay_msec;
    }
  } else {
    raw = (uint64_t)wire + f->ack_delay_msec > UINT32_MAX
              ? UINT32_MAX
              : wire + f->ack_delay_msec;
  }
  if (f->now < raw)
    return false;
  if (raw < wire)
    raw = wire;
  uint32_t ack_part = raw - wire;
  if (ack_part > s->config.feedback_timeout_msec)
    ack_part = s->config.feedback_timeout_msec;
  *wire_out = wire;
  *raw_out = raw;
  *flight_out = wire + ack_part;
  return true;
}

static bool delivery_sample(const group_mcbbr_t *s, const mcbbr_peer_t *m,
                            const quicly_flexicast_feedback_t *f,
                            const feedback_ctx_t *ctx) {
  uint32_t rtt = ctx->fresh_rtt ? ctx->raw_rtt : peer_flight_rtt(m);
  uint64_t horizon = s->config.feedback_timeout_msec + 6 * (uint64_t)rtt;
  return (f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_VALID) != 0 &&
         !(f->delivery_sample_flags & (QUICLY_FLEXICAST_SAMPLE_APP_LIMITED |
                                       QUICLY_FLEXICAST_SAMPLE_MIXED)) &&
         (!m->pub_bucket.valid || !m->pub_bucket.mixed) &&
         f->delivery_rate_sample_epoch != 0 && ctx->sample_fanout != 0 &&
         ctx->sample_pacing_rate != 0 &&
         f->delivery_rate_bytes_per_second != 0 &&
         ctx->sample_sent_start >= 0 &&
         ctx->sample_sent_end >= ctx->sample_sent_start &&
         ctx->sample_ack_start >= 0 &&
         ctx->sample_ack_end > ctx->sample_ack_start &&
         ctx->sample_sent_end <= ctx->sample_ack_end &&
         ctx->sample_ack_end <= f->now &&
         (uint64_t)(f->now - ctx->sample_ack_end) <= horizon;
}

/* flat RTT with poor delivery ratio cannot separate RF loss from a shallow
 * unmarked bottleneck; probe with a small cut to test whether ratio improves */
static uint64_t observe_flat_loss(mcbbr_peer_t *m, uint64_t ref,
                                  uint32_t delivery_ratio, uint32_t loss) {
  uint64_t delivered = scale(ref, delivery_ratio, PPM);
  if (m->policer_rate) {
    if (loss < PPM / 10 && delivery_ratio >= PPM * 9 / 10) {
      if (++m->policer_clear_samples >= 3)
        m->policer_rate = m->policer_clear_samples = 0;
    } else {
      m->policer_clear_samples = 0;
    }
    return m->policer_rate;
  }
  if (m->loss_probe_rate) {
    if (ref > scale(m->loss_probe_rate, 9, 10))
      return 0;
    uint32_t prev_ratio = ratio(m->loss_probe_delivery, m->loss_probe_rate);
    m->loss_probe_rate = 0;
    if (delivered >= scale(m->loss_probe_delivery, 19, 20) &&
        delivery_ratio >= prev_ratio + prev_ratio / 8) {
      uint64_t headroom = delivered / 8;
      m->policer_rate =
          delivered + (headroom < ref - delivered ? headroom : ref - delivered);
      return m->policer_rate;
    }
    m->radio_ratio = delivery_ratio;
  }
  uint32_t gap = delivery_ratio > m->radio_ratio
                     ? delivery_ratio - m->radio_ratio
                     : m->radio_ratio - delivery_ratio;
  uint32_t accounted = delivery_ratio + loss;
  if (loss < PPM / 2 || delivery_ratio > PPM / 2 ||
      accounted < PPM * 85 / 100 || accounted > PPM * 115 / 100 ||
      (m->radio_ratio && gap <= m->radio_ratio / 8)) {
    m->loss_probe_samples = 0;
    return 0;
  }
  if (++m->loss_probe_samples < 3)
    return 0;
  m->loss_probe_samples = 0;
  m->loss_probe_rate = ref;
  m->loss_probe_delivery = delivered;
  return scale(ref, 85, 100);
}

/* three-slot windowed min-RTT filter */
static void update_win_min(const group_mcbbr_t *s, mcbbr_peer_t *m,
                           uint32_t rtt, uint32_t flight_rtt, int64_t rtt_at) {
  uint32_t senders = active_senders(s);
  uint64_t win_len = 10 * (uint64_t)s->config.feedback_timeout_msec;
  uint64_t span = 8 * (uint64_t)(senders >= 4 ? rtt : flight_rtt);
  uint64_t cap = 26000ULL + 120000ULL / (senders + 3ULL);
  if (senders >= 4 && span > cap)
    span = cap;
  if (win_len < span)
    win_len = span;
  if (win_len < 2000)
    win_len = 2000;
  delay_point_t cur = {rtt, rtt_at};
  if (!m->win_min[0].rtt || rtt <= m->win_min[0].rtt ||
      rtt_at < m->win_min[0].at) {
    m->win_min[0] = m->win_min[1] = m->win_min[2] = cur;
    return;
  }
  if (rtt <= m->win_min[1].rtt)
    m->win_min[1] = m->win_min[2] = cur;
  else if (rtt <= m->win_min[2].rtt)
    m->win_min[2] = cur;
  uint64_t dt = (uint64_t)(rtt_at - m->win_min[0].at);
  if (dt > win_len) {
    for (int k = 0; k < 3 && (uint64_t)(rtt_at - m->win_min[0].at) > win_len;
         k++) {
      m->win_min[0] = m->win_min[1];
      m->win_min[1] = m->win_min[2];
      m->win_min[2] = cur;
    }
  } else if (m->win_min[1].at == m->win_min[0].at && dt > win_len / 4) {
    m->win_min[1] = m->win_min[2] = cur;
  } else if (m->win_min[2].at == m->win_min[1].at &&
             (uint64_t)(rtt_at - m->win_min[1].at) > win_len / 2) {
    m->win_min[2] = cur;
  }
}

static uint64_t sched_quantum(const group_mcbbr_t *s, uint64_t rtt) {
  uint64_t iv = interval(s);
  return (rtt && iv) ? (rtt * iv) / (rtt + iv) : 0;
}

/* four-sample stability window for baseline RTT adaptation */
static bool observe_window(group_mcbbr_t *s, mcbbr_peer_t *m,
                           uint32_t latest_rtt, uint32_t flight_rtt,
                           int64_t rtt_at, bool growing, bool bloated) {
  if (m->point_count) {
    delay_point_t *last =
        &m->points[(m->point_next + DELAY_POINTS - 1) % DELAY_POINTS];
    uint64_t min_step = (uint64_t)latest_rtt * 2 / 3;
    uint64_t dt = (uint64_t)(rtt_at - last->at);
    if (dt > 8 * (uint64_t)flight_rtt +
                 4 * (uint64_t)s->config.feedback_timeout_msec)
      m->point_count = m->point_next = 0;
    else if (dt < (min_step ? min_step : 1))
      return bloated;
  }
  m->points[m->point_next] = (delay_point_t){latest_rtt, rtt_at};
  m->point_next = (m->point_next + 1) % DELAY_POINTS;
  if (m->point_count < DELAY_POINTS && ++m->point_count < DELAY_POINTS) {
    m->window_stable = false;
    return bloated;
  }
  uint32_t p[DELAY_POINTS], low = UINT32_MAX, high = 0;
  for (unsigned i = 0; i < DELAY_POINTS; i++) {
    p[i] = m->points[(m->point_next + i) % DELAY_POINTS].rtt;
    if (p[i] < low)
      low = p[i];
    if (p[i] > high)
      high = p[i];
  }
  uint64_t early = (uint64_t)p[0] + p[1], late = (uint64_t)p[2] + p[3];
  uint64_t q = sched_quantum(s, low);
  uint64_t plateau_tol = (uint64_t)low / 5 + 4;
  uint64_t drift_tol = early / 16 + 4;
  if (q > plateau_tol)
    plateau_tol = q;
  if (q * 2U > drift_tol)
    drift_tol = q * 2U;
  bool spanned =
      !(p[0] < p[1] && p[1] < p[2] && p[2] < p[3]) &&
      (uint64_t)(rtt_at - m->points[m->point_next].at) >= 2 * (uint64_t)low;
  bool flat_plateau = !growing && spanned &&
                      (uint64_t)high <= low + plateau_tol &&
                      late <= early + drift_tol;
  /* re-anchor baseline RTT after a propagation-delay step-up */
  bool step_up = (s->hints.active_senders > 1 || s->active > 1) && spanned &&
                 (uint64_t)high <= (uint64_t)low * 2;
  if ((flat_plateau || step_up) && bloated && m->win_min[0].rtt > 0 &&
      low > m->win_min[0].rtt * 2) {
    m->win_min[0] = m->win_min[1] = m->win_min[2] =
        (delay_point_t){low, rtt_at};
    bloated = false;
  }
  m->window_stable = flat_plateau && !bloated;
  if (m->window_stable) {
    m->rising = 0;
    if ((uint64_t)high + high / 20 < m->reference)
      m->reference = high;
  }
  return bloated;
}

static bool step_up_pending(const mcbbr_peer_t *m, uint32_t latest_rtt) {
  if (!m->win_min[0].rtt || latest_rtt <= m->win_min[0].rtt * 2 || m->degraded)
    return false;
  if (m->point_count < DELAY_POINTS)
    return true;
  for (unsigned i = 0; i < DELAY_POINTS; i++)
    if ((uint64_t)m->points[i].rtt * 2 < latest_rtt)
      return true;
  return false;
}

/* avoid deep cuts on lossy peers when sender queue share is under 4 MSS */
static bool small_lossy_queue(const group_mcbbr_t *s, const mcbbr_peer_t *m,
                              uint32_t rtt) {
  uint32_t min_rtt = m->win_min[0].rtt;
  return s->active > 2 && m->loss_baseline >= PPM / 50 && min_rtt &&
         rtt > min_rtt &&
         qlinq_mul_lt_u64((uint64_t)(rtt - min_rtt), bound(s, s->rate),
                          4 * datagram_size(s) * 1000);
}

static uint64_t severe_bloat_slack(const group_mcbbr_t *s, uint32_t base_rtt) {
  uint64_t iv_slack = interval(s) * 2U;
  return base_rtt > iv_slack ? base_rtt : iv_slack;
}

static bool cohort_severe_bloat(const group_mcbbr_t *s, int64_t now) {
  size_t seen = 0, bloated = 0;
  uint64_t iv_lim = interval(s) * 10U;
  for (size_t i = 0; i < s->active; i++) {
    const mcbbr_peer_t *p = &s->peers[i];
    uint64_t fresh_lim = (uint64_t)p->win_min[0].rtt * 8U;
    if (fresh_lim < iv_lim)
      fresh_lim = iv_lim;
    if (p->rtt_at <= 0 || now < p->rtt_at ||
        (uint64_t)(now - p->rtt_at) > fresh_lim || !p->win_min[0].rtt ||
        step_up_pending(p, p->rtt))
      continue;
    ++seen;
    if ((uint64_t)p->rtt >
        (uint64_t)p->win_min[0].rtt + severe_bloat_slack(s, p->win_min[0].rtt))
      ++bloated;
  }
  return seen > 0 &&
         bloated * (s->hints.aggregate_rate_limit_bytes_per_second ? 2U : 3U) >=
             seen;
}

static bool is_slotted_schedule(const group_mcbbr_t *s, const mcbbr_peer_t *m,
                                uint32_t mult) {
  return !s->hints.aggregate_rate_limit_bytes_per_second &&
         m->win_min[0].rtt > 0 &&
         interval(s) > (uint64_t)m->win_min[0].rtt * mult;
}

static void observe(group_mcbbr_t *s, mcbbr_peer_t *m,
                    const quicly_flexicast_feedback_t *f, feedback_ctx_t *ctx,
                    bool other_up) {
  int64_t rtt_at = ctx->rtt_at;
  uint32_t latest_rtt = ctx->latest_rtt, flight_rtt = ctx->flight_rtt;
  update_win_min(s, m, latest_rtt, flight_rtt, rtt_at);
  bool shared_sched =
      active_senders(s) > 1U ||
      (f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0;
  uint64_t q = sched_quantum(s, m->win_min[0].rtt);
  uint32_t margin = shared_sched ? m->reference / 10U : m->reference / 20U;
  if (shared_sched && q > margin)
    margin = (uint32_t)q;
  if (margin < 5)
    margin = 5;
  bool within_slot =
      shared_sched && is_slotted_schedule(s, m, 4U) &&
      (uint64_t)latest_rtt <= (uint64_t)m->win_min[0].rtt + interval(s);
  bool growing = !within_slot && m->reference &&
                 (uint64_t)latest_rtt > (uint64_t)m->reference + margin;
  uint32_t jitter_tol = m->win_min[0].rtt / 4;
  if (shared_sched &&
      (s->hints.aggregate_rate_limit_bytes_per_second ? q > jitter_tol : q > 0))
    jitter_tol = (uint32_t)q;
  bool bloated = m->win_min[0].rtt > 0 &&
                 (uint64_t)latest_rtt >
                     (uint64_t)m->win_min[0].rtt + jitter_tol + interval(s);
  if (!m->reference || (growing && ctx->post_cut)) {
    m->reference = latest_rtt;
    if (growing && m->rising < 2)
      ++m->rising;
  } else if (!growing && bloated && !step_up_pending(m, latest_rtt) &&
             ctx->post_cut && m->rising < 2) {
    ++m->rising;
  } else if (!bloated && (uint64_t)latest_rtt + margin < m->reference) {
    m->rising = 0;
  }
  bool isolated_outlier =
      s->active > 2 && !other_up && !bloated && !m->degraded;
  if (!growing && !bloated) {
    uint32_t band = m->stable_rtt / 8 + 4;
    if (shared_sched && q > band)
      band = (uint32_t)q;
    if (!m->stable_at ||
        (uint64_t)latest_rtt > (uint64_t)m->stable_rtt + band ||
        (uint64_t)latest_rtt + band < m->stable_rtt) {
      m->stable_at = rtt_at;
      m->stable_rtt = latest_rtt;
    }
  } else if (!isolated_outlier &&
             (!s->hints.aggregate_rate_limit_bytes_per_second || bloated ||
              m->degraded)) {
    m->stable_at = 0;
    uint64_t flight = flight_rtt < interval(s) ? interval(s) : flight_rtt;
    uint64_t wait;
    if (s->hints.aggregate_rate_limit_bytes_per_second > 0) {
      wait = cohort_severe_bloat(s, f->now) ? flight : interval(s);
    } else {
      wait = ((s->active <= 2 && m->rising >= 2) || other_up)
                 ? control_flight(s, f->now)
             : (s->active > 2 && !bloated) ? interval(s)
                                           : flight;
      if ((s->active <= 2 || other_up || bloated) && wait < flight)
        wait = flight;
    }
    if (ctx->post_cut && !small_lossy_queue(s, m, latest_rtt))
      extend_hold(s, after(f->now, wait));
  } else if (!m->stable_at) {
    m->stable_at = rtt_at;
    m->stable_rtt = latest_rtt;
  }
  bloated =
      observe_window(s, m, latest_rtt, flight_rtt, rtt_at, growing, bloated);
  if (!growing && !bloated && !m->stable_at) {
    m->stable_at = rtt_at;
    m->stable_rtt = latest_rtt;
  }
  m->rtt = latest_rtt;
  m->raw_rtt = ctx->raw_rtt;
  m->flight_rtt = flight_rtt;
  m->minimum_rtt =
      f->minimum_rtt_msec ? f->minimum_rtt_msec : m->win_min[0].rtt;
  m->rtt_at = rtt_at;
  m->rtt_epoch++;
  m->bloated_last = bloated;
  ctx->bloated = bloated;
  ctx->growing = growing;
}

/* use best service rate and offer fraction across two half-flights;
 * separate peaks allow a fully served lower offer to clear pressure */
static uint64_t group_service_limit(group_mcbbr_t *s,
                                    const quicly_flexicast_feedback_t *f,
                                    const feedback_ctx_t *ctx) {
  if (s->active < 2)
    return 0;
  uint64_t flight = ctx->group_flight;
  bool recent = s->service_sample_at > 0 && f->now >= s->service_sample_at &&
                (uint64_t)(f->now - s->service_sample_at) <= 6 * flight;
  uint64_t acked = ctx->sample_acked, lost = ctx->sample_lost;
  if (ctx->measured && acked && add_sat(acked, lost) >= 4 &&
      ctx->sample_sent_end > ctx->sample_sent_start) {
    uint64_t offered = ctx->sample_pacing_rate;
    uint32_t fanout = ctx->sample_fanout;
    uint64_t send_span =
        (uint64_t)(ctx->sample_sent_end - ctx->sample_sent_start);
    uint64_t ack_span = (uint64_t)(ctx->sample_ack_end - ctx->sample_ack_start);
    uint64_t delivered =
        qlinq_mul_sat_u64(f->delivery_rate_bytes_per_second, fanout);
    /* use packet send timing when ACK spacing stretches the bucket */
    if (delivered < offered && ack_span > send_span)
      delivered = qlinq_mul_div_u64(delivered, ack_span, send_span);
    /* copies sent separately can lose packets along independent paths */
    if (delivered < offered && fanout > 1)
      delivered = add_sat(delivered, qlinq_mul_div_u64(delivered, lost, acked));
    uint64_t target = delivered < offered ? delivered : offered;
    uint32_t fraction = ratio(target, offered);
    if (!recent || f->now >= after(s->service_round, flight / 2)) {
      s->service_rate = recent ? s->service_peak : 0;
      s->service_fraction = recent ? s->peak_fraction : 0;
      s->service_peak = s->peak_fraction = 0;
      s->service_round = f->now;
    }
    if (target > s->service_peak)
      s->service_peak = target;
    if (fraction > s->peak_fraction)
      s->peak_fraction = fraction;
    s->service_sample_at = f->now;
    recent = true;
  }
  uint64_t best =
      s->service_peak > s->service_rate ? s->service_peak : s->service_rate;
  return recent && s->peak_fraction < PPM * 96 / 100 &&
                 s->service_fraction < PPM * 96 / 100 &&
                 best < scale(ctx->pacing_rate, 31, 32)
             ? best
             : 0;
}

static void evaluate_delivery(group_mcbbr_t *s, mcbbr_peer_t *m,
                              const quicly_flexicast_feedback_t *f,
                              feedback_ctx_t *ctx) {
  m->ceiling = 0;
  if (!ctx->usable) {
    if (ctx->fresh_delivery)
      m->supports_streak = 0;
    return;
  }
  uint64_t ref = ctx->sample_pacing_rate;
  uint64_t fan = ctx->sample_fanout;
  uint32_t r = f->delivery_rate_bytes_per_second >= ref / fan + (ref % fan != 0)
                   ? PPM
                   : ratio(f->delivery_rate_bytes_per_second * fan, ref);
  ctx->delivery_post_cut = sent_post_cut(s, ctx->sample_sent_start);
  if (m->flat_loss_valid_until && f->now >= m->flat_loss_valid_until) {
    m->flat_loss_valid_until = 0;
    m->loss_probe_rate = m->policer_rate = 0;
    m->loss_probe_samples = m->radio_ratio = m->policer_clear_samples = 0;
  }
  if (ctx->delivery_post_cut && ctx->fresh_rtt && !ctx->queued &&
      m->rising == 0 && !f->ecn_ce_count &&
      ctx->pacing_rate > s->super.config.minimum_rate_bytes_per_second &&
      (!s->cut_seen || f->now >= after(s->last_cut, ctx->group_flight)) &&
      ref >= scale(ctx->pacing_rate, 15, 16) &&
      ctx->pacing_rate >= scale(ref, 15, 16)) {
    ctx->flat_loss_rate = observe_flat_loss(m, ref, r, ctx->current_loss);
    m->flat_loss_valid_until = after(f->now, 6 * ctx->group_flight);
  }
  if (m->clean_ratio)
    m->ceiling = r < m->clean_ratio ? scale(ref, r, m->clean_ratio) : ref;
  else if (ctx->queued && r < (PPM * 3) / 4)
    m->ceiling = scale(ref, r, (PPM * 85) / 100);
  if (!ctx->delivery_post_cut) {
    m->supports_streak = 0;
    return;
  }
  ctx->supports =
      ref >= ctx->pacing_rate &&
      (m->clean_ratio ? (uint64_t)r + m->clean_ratio / 10 >= m->clean_ratio
                      : r >= (PPM * 9) / 10);
  if (ctx->supports && !ctx->queued && !f->ecn_ce_count && !ctx->new_loss) {
    if (m->supports_streak < 4)
      ++m->supports_streak;
    uint64_t proven = m->ceiling ? m->ceiling : ref;
    if (proven > s->bw_hi)
      s->bw_hi = proven;
  } else {
    m->supports_streak = 0;
  }
  uint32_t senders = active_senders(s);
  uint64_t med = s->hints.median_sender_rate_bytes_per_second;
  bool cohort_over =
      !is_slotted_schedule(s, m, 8U) && senders >= 4 &&
      ((med > 0 && qlinq_u64_cmp_mul_div(ctx->pacing_rate, med, 7U, 4U) > 0 &&
        r < (PPM * 3) / 4) ||
       (ctx->pacing_rate > channel_share_rate(s) && r < 250000));
  bool drop_ratio = m->clean_ratio
                        ? (uint64_t)r + m->clean_ratio / 10 < m->clean_ratio
                        : ((ctx->queued || cohort_over) && r < (PPM * 3) / 4);
  if (drop_ratio) {
    if (m->degraded < 2)
      ++m->degraded;
    if (!m->ceiling && cohort_over)
      m->ceiling = scale(ref, r, (PPM * 85) / 100);
    ctx->capacity_drop =
        m->degraded >= 2 && m->ceiling && m->ceiling < ctx->pacing_rate;
  } else {
    m->degraded = 0;
  }
  /* exit startup after 3 non-growing rounds */
  bool ext_capped =
      s->hints.aggregate_rate_limit_bytes_per_second &&
      ctx->pacing_rate >= s->hints.aggregate_rate_limit_bytes_per_second;
  if (s->bbr_phase == BBR_STARTUP && s->bw_hi > 0 && !ext_capped) {
    uint64_t rf =
        ctx->flight_rtt ? ctx->flight_rtt : s->config.feedback_timeout_msec;
    if (rf < interval(s))
      rf = interval(s);
    if (!s->startup_bw_anchor) {
      s->startup_bw_anchor = s->bw_hi;
      s->startup_round_at = f->now;
    } else if (f->now >= after(s->startup_round_at, rf)) {
      s->startup_round_at = f->now;
      if (qlinq_u64_cmp_mul_div(s->bw_hi, s->startup_bw_anchor, 5U, 4U) >= 0) {
        s->startup_bw_anchor = s->bw_hi;
        s->startup_flat_rounds = 0;
      } else if (++s->startup_flat_rounds >= 3) {
        enter_cruise(s, f->now);
      }
    }
  }
  m->recent_ratio = r;
  m->recent_delivery = f->delivery_rate_bytes_per_second;
  /* only usable post-cut samples reach here; silence breaks the sustained
   * delivery interval even if no service tick ran during the gap */
  if (!m->delivery_at ||
      ctx->sample_ack_end - m->delivery_at > delivery_freshness_ms(s, m)) {
    m->delivery_since = ctx->sample_ack_end;
    m->delivery_low = m->delivery_high = m->recent_delivery;
  }
  m->delivery_at = ctx->sample_ack_end;
  if (m->delivery_low > m->recent_delivery)
    m->delivery_low = m->recent_delivery;
  if (m->delivery_high < m->recent_delivery)
    m->delivery_high = m->recent_delivery;
  s->delivery_version++;
  bool baseline_ready = ctx->rtt_calm && m->window_stable;
  bool first_calm = ctx->post_cut && m->rising == 0;
  if ((baseline_ready || (!m->clean_ratio && (ctx->rtt_calm || first_calm))) &&
      !ctx->queued && !f->ecn_ce_count && r && (senders < 8 || r >= 350000)) {
    uint32_t delta = m->candidate_ratio > r ? m->candidate_ratio - r
                                            : r - m->candidate_ratio;
    if (!m->candidate_count || delta > m->candidate_ratio / 5 + 25000) {
      m->candidate_ratio = r;
      m->candidate_count = 1;
      if (m->clean_ratio > r)
        m->clean_ratio = (m->clean_ratio * 7 + r) / 8;
    } else if (m->candidate_count < 4) {
      ++m->candidate_count;
    }
    if (m->candidate_count >= 3)
      m->clean_ratio = (m->candidate_ratio + r) / 2;
  }
}

/* observe twice before cutting, then keep confirmed measurement during drain */
static bool update_drain(group_mcbbr_t *s, const mcbbr_peer_t *m,
                         const quicly_flexicast_feedback_t *f,
                         const feedback_ctx_t *ctx) {
  mcbbr_drain_t *d = &s->drain;
  if (!ctx->fresh_rtt || f->ecn_ce_count)
    return false;
  if (!ctx->queued) {
    if (d->phase != DRAIN_IDLE && d->member_id == m->id &&
        ctx->rtt_at >= d->started_at &&
        (d->phase == DRAIN_OBSERVING || f->now >= s->blocked_until))
      end_drain(s);
    return false;
  }
  uint64_t median = s->hints.median_sender_rate_bytes_per_second;
  if (d->phase == DRAIN_ACTIVE || d->needs_growth || !ctx->usable ||
      !m->degraded || !m->ceiling || m->ceiling >= ctx->pacing_rate ||
      (active_senders(s) >= 8 && median &&
       ctx->pacing_rate <= scale(median, 4, 5)) ||
      (d->ended && ctx->rtt_at < s->last_growth))
    return false;
  if (d->phase == DRAIN_IDLE) {
    d->phase = DRAIN_OBSERVING;
    d->confirm_after = 0;
  } else {
    if (d->member_id != m->id || f->now < after(d->started_at, interval(s)) ||
        (s->cut_seen && f->now < after(s->last_cut, interval(s))))
      return false;
    if (ctx->sample_sent_start < d->confirm_after)
      return false;
    uint64_t target = bound(s, scale(m->ceiling, 4, 5));
    if (target >= ctx->pacing_rate)
      return false;
    d->target = target;
    d->ceiling = m->ceiling;
    d->phase = DRAIN_ACTIVE;
  }
  d->member_id = m->id;
  d->started_at = f->now;
  d->deadline = after(f->now, 2 * ctx->group_flight);
  return d->phase == DRAIN_ACTIVE;
}

static bool apply_congestion_cut(group_mcbbr_t *s, mcbbr_peer_t *m,
                                 const quicly_flexicast_feedback_t *f,
                                 const feedback_ctx_t *ctx, bool drain_entered,
                                 uint32_t *reason) {
  uint32_t senders = active_senders(s);
  bool multi_sender = senders > 1U;
  uint64_t pacing_rate = ctx->pacing_rate;
  uint64_t cohort_med = s->hints.median_sender_rate_bytes_per_second;
  uint64_t cohort_floor = scale(cohort_med, 4, 5);
  bool below_cohort =
      multi_sender && cohort_med > 0 && pacing_rate <= cohort_floor;
  bool small_queue = small_lossy_queue(s, m, m->rtt);
  if (f->ecn_ce_count) {
    *reason |= QUICLY_FLEXICAST_CC_REASON_ECN;
    /* bound ECN cuts to one per flight of ECN-marked packets */
    bool pre_cut = (s->ecn_recovery_active && s->next_pn > 0 &&
                    f->largest_acknowledged < s->ecn_recovery_pn) ||
                   (s->cut_seen && ctx->fresh_rtt && !ctx->post_cut);
    if (!pre_cut &&
        (!s->cut_seen || f->now >= after(s->last_cut, interval(s)))) {
      congestion_cut(s, m->id, scale(pacing_rate, 85, 100), 0, f->now,
                     ctx->flight);
      s->ecn_recovery_pn = s->next_pn;
      s->ecn_recovery_active = true;
      /* ECN cut is independent of pending delivery measurement */
      if (s->drain.phase == DRAIN_OBSERVING && s->rate < pacing_rate)
        s->drain.confirm_after = f->now;
    }
    return true;
  }
  if (s->ecn_recovery_active &&
      (s->next_pn > 0 ? f->largest_acknowledged >= s->ecn_recovery_pn
                      : (!ctx->fresh_rtt || ctx->post_cut)))
    s->ecn_recovery_active = false;
  if (ctx->service_limit && f->lost_packets && ctx->due && ctx->post_cut &&
      pacing_rate > s->super.config.minimum_rate_bytes_per_second) {
    uint64_t low_rtt = m->win_min[0].rtt;
    bool standing_queue = low_rtt && m->rtt > low_rtt + low_rtt / 10 + 5 &&
                          !step_up_pending(m, m->rtt);
    uint64_t next = standing_queue ? scale(ctx->service_limit, 3, 4)
                                   : scale(ctx->service_limit, 31, 32);
    /* keep queue-draining gain while limiting cut and hold on small lossy queue
     */
    uint64_t floor = scale(pacing_rate, 7, 8);
    bool long_hold = standing_queue && !small_queue;
    if (!long_hold && next < floor)
      next = floor;
    congestion_cut(s, m->id, next < pacing_rate / 2 ? pacing_rate / 2 : next, 0,
                   f->now, ctx->flight);
    extend_hold(s, after(f->now, (long_hold ? 5 : 2) * ctx->flight));
    *reason |= QUICLY_FLEXICAST_CC_REASON_LOSS;
    return true;
  }
  if (ctx->flat_loss_rate && ctx->flat_loss_rate < pacing_rate && ctx->due) {
    uint64_t half = pacing_rate / 2;
    congestion_cut(s, m->id,
                   ctx->flat_loss_rate < half ? half : ctx->flat_loss_rate,
                   m->policer_rate, f->now, ctx->flight);
    *reason |= QUICLY_FLEXICAST_CC_REASON_LOSS;
    return true;
  }
  const mcbbr_drain_t *d = &s->drain;
  if (d->phase == DRAIN_ACTIVE && pacing_rate > d->target &&
      (drain_entered || !s->cut_seen ||
       f->now >= after(s->last_cut, ctx->group_flight))) {
    uint64_t next = clamp_u64(d->target, scale(pacing_rate, 1, 2),
                              scale(pacing_rate, 9, 10));
    congestion_cut(s, d->member_id, next, d->ceiling, f->now, ctx->flight);
    *reason |= QUICLY_FLEXICAST_CC_REASON_RTT | QUICLY_FLEXICAST_CC_REASON_LOSS;
    return true;
  }
  if (ctx->capacity_drop && !ctx->rf_loss_only &&
      (ctx->queued || ctx->cohort_saturated) && ctx->due && !small_queue &&
      (ctx->corroborated || m->id == s->leader_id || ctx->bloated) &&
      !below_cohort) {
    uint64_t low = scale(pacing_rate, 1, 2), high = scale(pacing_rate, 9, 10);
    if (multi_sender && cohort_med > 0 && cohort_floor > low &&
        cohort_floor < high)
      low = cohort_floor;
    congestion_cut(s, m->id, clamp_u64(m->ceiling, low, high), m->ceiling,
                   f->now, ctx->flight);
    *reason |= QUICLY_FLEXICAST_CC_REASON_RTT | QUICLY_FLEXICAST_CC_REASON_LOSS;
    return true;
  }
  if (ctx->queued && m->rising >= 2 && ctx->post_cut && ctx->due &&
      (ctx->corroborated || ctx->bloated || m->id == s->leader_id) &&
      !((f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) &&
        multi_sender && !ctx->bloated && !m->degraded)) {
    bool severe_bloat =
        (multi_sender || s->active > 2)
            ? cohort_severe_bloat(s, f->now)
            : (m->win_min[0].rtt > 0 && !step_up_pending(m, m->rtt) &&
               (uint64_t)m->rtt > (uint64_t)m->win_min[0].rtt +
                                      severe_bloat_slack(s, m->win_min[0].rtt));
    if (below_cohort && !severe_bloat)
      return false;
    bool app_lim =
        (f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) != 0;
    bool harsh = ctx->bloated && multi_sender &&
                 (ctx->growing || (!ctx->usable && !app_lim) || m->degraded);
    uint32_t cut_num = harsh ? 80U + (10U * (senders - 1U)) / (senders + 3U)
                             : 90U + (4U * (senders - 1U)) / (senders + 3U);
    uint64_t next = scale(pacing_rate, cut_num, 100);
    if (multi_sender && !severe_bloat) {
      uint64_t floor =
          cohort_med > 0 ? cohort_floor : scale(channel_share_rate(s), 3, 4);
      if (next < floor)
        next = floor < pacing_rate ? floor : pacing_rate;
    }
    congestion_cut(s, m->id, next, 0, f->now, ctx->flight);
    *reason |= QUICLY_FLEXICAST_CC_REASON_RTT;
    return true;
  }
  return false;
}

static void try_ack_growth(group_mcbbr_t *s, mcbbr_peer_t *m,
                           const quicly_flexicast_feedback_t *f,
                           const feedback_ctx_t *ctx, uint32_t *reason) {
  *reason |= QUICLY_FLEXICAST_CC_REASON_ACK;
  uint32_t senders = active_senders(s);
  bool multi_sender = senders > 1U;
  uint64_t pacing_rate = ctx->pacing_rate, fair_share = channel_share_rate(s);
  uint64_t cohort_med = s->hints.median_sender_rate_bytes_per_second;
  uint64_t mss = datagram_size(s);
  bool sev_bloat = multi_sender && cohort_severe_bloat(s, f->now);
  bool eff_loss = ctx->new_loss && !ctx->rf_loss_only;
  bool clear = f->now >= s->blocked_until && !ctx->queued && !f->ecn_ce_count &&
               !eff_loss;
  bool inconsistent_proof =
      ctx->ack_delay_inconsistent && m->rtt_at == 0 && m->supports_streak >= 2;
  bool proof = ctx->supports &&
               (inconsistent_proof ||
                (m->rtt_at > 0 && f->now >= m->rtt_at &&
                 (uint64_t)(f->now - m->rtt_at) <= ctx->group_flight &&
                 sent_post_cut(s, rtt_sent_at(m->rtt_at, m->raw_rtt)) &&
                 (m->window_stable || (m->clean_ratio && m->stable_at > 0 &&
                                       (uint64_t)(m->rtt_at - m->stable_at) >=
                                           2 * (uint64_t)m->rtt))));
  uint64_t fair_startup = s->config.startup_rate_bytes_per_second;
  if (s->hints.aggregate_rate_limit_bytes_per_second &&
      fair_startup > s->hints.aggregate_rate_limit_bytes_per_second)
    fair_startup = s->hints.aggregate_rate_limit_bytes_per_second;
  if (multi_sender && qlinq_mul_lt_u64(fair_share, 2U, fair_startup))
    fair_startup = fair_share * 2;
  uint64_t app_cap = s->bw_hi ? scale(s->bw_hi, 85, 100) : 0;
  if (m->recent_delivery > app_cap)
    app_cap = m->recent_delivery;
  if (cohort_med > app_cap)
    app_cap = cohort_med;
  if (multi_sender &&
      (!s->congestion_seen || s->last_cut_was_timeout ||
       (clear && !ctx->capacity_drop)) &&
      fair_startup > app_cap)
    app_cap = fair_startup;
  bool no_del_ok =
      !ctx->usable &&
      !(f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED) &&
      (!(f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_APP_LIMITED) ||
       !m->recent_delivery || pacing_rate < app_cap);
  bool del_ok =
      ctx->delivery_post_cut &&
      (m->clean_ratio
           ? (uint64_t)m->recent_ratio + m->clean_ratio / 8 >= m->clean_ratio
           : m->recent_ratio >= (PPM * 3) / 4);
  bool post_timeout_recover =
      s->cut_seen &&
      (s->last_cut_was_timeout || !s->congestion_seen ||
       pacing_rate <= fair_startup / 2 ||
       (multi_sender && clear && !ctx->capacity_drop)) &&
      pacing_rate < fair_startup;
  uint64_t catchup_target = scale(cohort_med, 17, 20);
  bool near_cohort =
      multi_sender && cohort_med > 0 && pacing_rate >= catchup_target;
  bool lagging_cohort =
      multi_sender && cohort_med > 0 && !near_cohort && ctx->post_cut &&
      ((!ctx->queued && m->rising == 0) ||
       (!sev_bloat &&
        (!ctx->bloated || pacing_rate < scale(cohort_med, 3, 5))));
  /* allow lagging sender to probe during residual hold on clear flight */
  bool clear_catchup =
      !f->ecn_ce_count && !sev_bloat &&
      (f->now >= s->blocked_until ||
       (lagging_cohort && s->congestion_seen && !s->last_cut_was_timeout &&
        !ctx->queued && m->rising == 0 && !ctx->capacity_drop && !eff_loss &&
        f->now >= after(s->last_cut, ctx->group_flight) &&
        (!s->growth_seen || ctx->sample_sent_at >= s->last_growth)));
  bool probe =
      !proof && !ctx->capacity_drop &&
      pacing_rate < s->config.startup_rate_bytes_per_second &&
      ((no_del_ok && !eff_loss &&
        ((ctx->rtt_calm && m->window_stable) ||
         (multi_sender && ctx->rtt_calm &&
          qlinq_u64_lt_mul(pacing_rate, fair_startup, 2U)) ||
         (cohort_med > pacing_rate && ctx->rtt_calm) ||
         (post_timeout_recover && ctx->fresh_rtt && !ctx->queued &&
          m->rising == 0 && (s->last_cut_was_timeout || ctx->post_cut)))) ||
       (del_ok && !eff_loss && ctx->rtt_calm) || lagging_cohort);
  bool startup_probe = s->bbr_phase == BBR_STARTUP && !proof && !probe &&
                       !s->cut_seen && s->startup_probes < 5 && !ctx->usable &&
                       !ctx->capacity_drop &&
                       f->delivery_rate_sample_epoch == 0 && ctx->fresh_rtt;
  /* roll back probe above bw_hi if post-probe feedback shows queueing,
   * using a rate-scaled burst + serialization guard on non-slotted paths */
  bool probe_rtt_guard = false;
  if (s->bbr_phase == BBR_UP && s->congestion_seen && s->bw_hi &&
      pacing_rate > s->bw_hi && ctx->fresh_rtt &&
      ctx->sample_sent_at >= s->phase_at && ctx->corroborated &&
      !is_slotted_schedule(s, m, 4U) && m->win_min[0].rtt > 0 &&
      !step_up_pending(m, ctx->latest_rtt)) {
    uint64_t pkt_ms = (mss * 1000U + pacing_rate - 1U) / pacing_rate;
    uint64_t probe_tol = (pkt_ms < 1U ? 1U : 0U) + pkt_ms / 4U +
                         (uint64_t)m->win_min[0].rtt / 10U + 2U;
    probe_rtt_guard =
        (uint64_t)ctx->latest_rtt > (uint64_t)m->win_min[0].rtt + probe_tol;
  }
  bool probe_queued = (ctx->queued || probe_rtt_guard) && ctx->fresh_rtt &&
                      ctx->sample_sent_at >= s->phase_at;
  if (s->bbr_phase == BBR_UP &&
      (probe_queued ||
       (!ctx->supports && s->bw_hi &&
        qlinq_u64_cmp_mul_div(pacing_rate, s->bw_hi, 5U, 4U) >= 0 &&
        f->now >= after(s->phase_at, 2 * ctx->group_flight)))) {
    enter_cruise(s, f->now);
    if (probe_queued && !small_lossy_queue(s, m, m->rtt) &&
        s->congestion_seen && s->bw_hi && pacing_rate > s->bw_hi)
      s->rate = pacing_rate = bound(s, s->bw_hi);
  }
  uint64_t half_flight =
      ctx->flight / 2 > interval(s) ? ctx->flight / 2 : interval(s);
  uint64_t pace =
      (proof || startup_probe || post_timeout_recover || lagging_cohort)
          ? interval(s)
          : (multi_sender && ctx->rtt_calm ? half_flight : ctx->flight);
  if (s->drain.phase == DRAIN_ACTIVE || ctx->service_limit ||
      !((clear && (proof || probe || startup_probe)) ||
        (clear_catchup && lagging_cohort &&
         pacing_rate < s->config.startup_rate_bytes_per_second)) ||
      (s->growth_seen && f->now < after(s->last_growth, pace)))
    return;
  /* wait for feedback from last increase before another unsupported probe */
  if (s->growth_seen && s->congestion_seen && s->active > 2 && !proof &&
      ctx->fresh_rtt && ctx->sample_sent_at < s->last_growth &&
      ((!multi_sender &&
        !qlinq_mul_lt_u64(pacing_rate, ctx->latest_rtt, 16 * mss * 1000)) ||
       (pacing_rate < 4 * mss && near_cohort)))
    return;
  uint64_t headroom = s->bw_hi ? scale(s->bw_hi, 85, 100) : 0;
  uint64_t cruise_wait =
      ctx->group_flight * (200U + s->probe_jitter_pct) / 100U;
  if (s->bbr_phase == BBR_CRUISE &&
      ((headroom && pacing_rate >= headroom) ||
       f->now >= after(s->phase_at, cruise_wait))) {
    s->bbr_phase = BBR_REFILL;
    s->phase_at = f->now;
  }
  if (s->bbr_phase == BBR_REFILL &&
      ((s->bw_hi && pacing_rate >= s->bw_hi) ||
       f->now >= after(s->phase_at, ctx->flight))) {
    s->bbr_phase = BBR_UP;
    s->phase_at = f->now;
  }
  uint64_t div = 16;
  if (s->bbr_phase == BBR_STARTUP || startup_probe || post_timeout_recover ||
      cohort_med > pacing_rate ||
      (multi_sender && ctx->rtt_calm && pacing_rate < fair_startup))
    div = 8;
  else if (headroom && pacing_rate < headroom)
    div = 12;
  else if (s->bbr_phase == BBR_UP && s->cut_seen)
    div = 20;
  double scale_n = sqrt((double)senders);
  uint64_t inc = (uint64_t)((double)pacing_rate / (div * scale_n));
  uint64_t floor_inc = (uint64_t)((double)mss / scale_n);
  if (pacing_rate < 4 * mss && !near_cohort && floor_inc < mss / 2)
    floor_inc = mss / 2;
  if (s->congestion_seen && s->active > 2 && pacing_rate > 4 * mss &&
      floor_inc > mss / 2)
    floor_inc = mss / 2;
  if (!floor_inc)
    floor_inc = 1;
  if (inc < floor_inc)
    inc = floor_inc;
  if (lagging_cohort && (catchup_target - pacing_rate) / 2 > inc)
    inc = (catchup_target - pacing_rate) / 2;
  if (cohort_med > pacing_rate && inc > cohort_med - pacing_rate)
    inc = cohort_med - pacing_rate;
  uint64_t next = add_sat(pacing_rate, inc);
  if (!proof && !startup_probe &&
      next > s->config.startup_rate_bytes_per_second)
    next = s->config.startup_rate_bytes_per_second;
  for (size_t i = 0; i < s->active; i++) {
    const mcbbr_peer_t *peer = &s->peers[i];
    if (peer->policer_rate && f->now < peer->flat_loss_valid_until &&
        next > peer->policer_rate)
      next = peer->policer_rate;
  }
  next = bound(s, next);
  if (next > pacing_rate) {
    if (s->drain.phase == DRAIN_OBSERVING)
      end_drain(s);
    s->drain.needs_growth = false;
    s->rate = next;
    s->last_growth = f->now;
    s->growth_seen = true;
    if (startup_probe)
      ++s->startup_probes;
  }
}

static void update_loss_baseline(mcbbr_peer_t *m,
                                 const quicly_flexicast_feedback_t *f,
                                 const feedback_ctx_t *ctx, uint32_t *reason) {
  if (f->lost_packets) {
    *reason |= QUICLY_FLEXICAST_CC_REASON_LOSS;
    bool loss_calm = ctx->post_cut && m->rising == 0;
    if ((ctx->usable ||
         (f->delivery_sample_flags & QUICLY_FLEXICAST_SAMPLE_MIXED)) &&
        (ctx->rtt_calm || loss_calm) && !ctx->queued && !f->ecn_ce_count &&
        ctx->current_loss <= (PPM * 3U) / 4U) {
      if (ctx->new_loss) {
        m->loss_candidate =
            (uint32_t)(((uint64_t)m->loss_candidate * m->loss_epochs +
                        ctx->current_loss) /
                       (m->loss_epochs + 1));
        if (++m->loss_epochs >= 3) {
          m->loss_baseline = m->loss_candidate;
          m->loss_epochs = 0;
        }
      } else {
        m->loss_baseline = (m->loss_baseline * 7 + ctx->current_loss) / 8;
        m->loss_epochs = 0;
      }
    }
  } else if (ctx->usable && m->loss_baseline) {
    m->loss_baseline = m->loss_baseline * 15 / 16;
  }
}

static void update_shadow_bucket(mcbbr_peer_t *m,
                                 const quicly_flexicast_feedback_t *f,
                                 const mcbbr_sent_t *sent) {
  if (f->acked_bytes == 0 || f->now <= 0)
    return;
  if (f->delivery_rate_sample_epoch == 0 && m->delivery_epoch != 0) {
    m->cur_bucket = (mcbbr_bucket_t){0};
    m->pub_bucket = (mcbbr_bucket_t){0};
  }
  int64_t obs_sent = sent && sent->sent_at > 0 ? sent->sent_at : 0;
  if (!m->cur_bucket.valid || f->now < m->cur_bucket.ack_end) {
    m->cur_bucket = (mcbbr_bucket_t){.ack_start = f->now,
                                     .ack_end = f->now,
                                     .sent_start = obs_sent,
                                     .sent_end = obs_sent,
                                     .next_sent = obs_sent,
                                     .valid = true};
    return;
  }
  if (f->now > m->cur_bucket.ack_end) {
    if (m->cur_bucket.has_bytes &&
        m->cur_bucket.ack_end > m->cur_bucket.ack_start)
      m->pub_bucket = m->cur_bucket;
    int64_t next_start = m->cur_bucket.next_sent;
    m->cur_bucket = (mcbbr_bucket_t){.ack_start = m->cur_bucket.ack_end,
                                     .ack_end = f->now,
                                     .sent_start = next_start,
                                     .sent_end = next_start,
                                     .next_sent = next_start,
                                     .valid = true};
  }
  if (sent) {
    if (!m->cur_bucket.has_bytes) {
      m->cur_bucket.pacing_rate = sent->pacing_rate;
      m->cur_bucket.fanout = sent->fanout;
    } else if (m->cur_bucket.pacing_rate != sent->pacing_rate ||
               m->cur_bucket.fanout != sent->fanout) {
      m->cur_bucket.mixed = true;
    }
    if (obs_sent > 0 &&
        (m->cur_bucket.sent_start == 0 || obs_sent < m->cur_bucket.sent_start))
      m->cur_bucket.sent_start = obs_sent;
    if (obs_sent > m->cur_bucket.sent_end)
      m->cur_bucket.sent_end = obs_sent;
    if (obs_sent > m->cur_bucket.next_sent)
      m->cur_bucket.next_sent = obs_sent;
  }
  m->cur_bucket.acked = add_sat(m->cur_bucket.acked, f->acked_packets);
  m->cur_bucket.lost = add_sat(m->cur_bucket.lost, f->lost_packets);
  m->cur_bucket.has_bytes = true;
}

static void feedback_received(quicly_flexicast_cc_t *cc,
                              const quicly_flexicast_feedback_t *f) {
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  uint32_t reason = 0;
  expire_drain(s, f->now);
  mcbbr_peer_t *m = find(s, f->member_id);
  if (!m || !m->active || f->now < 0 || f->now < m->feedback_at ||
      ((f->epoch && f->epoch <= m->feedback_epoch) ||
       (!f->epoch && m->feedback_seen && f->now <= m->feedback_at))) {
    output(s, 0, reason);
    return;
  }
  const mcbbr_sent_t *sent = find_sent(s, f->largest_acknowledged);
  uint64_t prev_acked = 0, prev_lost = 0;
  int64_t prev_at = 0;
  if (m->feedback_seen && m->feedback_at < f->now) {
    prev_acked = m->feedback_acked;
    prev_lost = m->feedback_lost;
    prev_at = m->feedback_at;
  }
  if (!m->feedback_seen || m->feedback_at != f->now)
    m->feedback_acked = m->feedback_lost = 0;
  m->feedback_acked = add_sat(m->feedback_acked, f->acked_packets);
  m->feedback_lost = add_sat(m->feedback_lost, f->lost_packets);
  if (f->epoch)
    m->feedback_epoch = f->epoch;
  m->feedback_at = f->now;
  m->feedback_seen = true;
  s->last_timeout = f->now;
  s->unanswered = 0;
  if (s->sent)
    update_shadow_bucket(m, f, sent);

  feedback_ctx_t ctx = {.rtt_at = f->now, .pacing_rate = bound(s, s->rate)};
  bool rtt_valid = extract_rtt(s, f, sent, &ctx.latest_rtt, &ctx.raw_rtt,
                               &ctx.flight_rtt, &ctx.ack_delay_inconsistent);
  ctx.fresh_rtt = rtt_valid && ctx.rtt_at >= m->rtt_at;
  if (ctx.fresh_rtt) {
    ctx.sample_sent_at = rtt_sent_at(ctx.rtt_at, ctx.raw_rtt);
    ctx.post_cut = sent_post_cut(s, ctx.sample_sent_at);
  }
  /* observe only changes this member, which corroboration scan excludes */
  bool other_up =
      (ctx.fresh_rtt || s->active > 2) && any_other_rising(s, m, f->now);
  if (ctx.fresh_rtt)
    observe(s, m, f, &ctx, other_up);
  ctx.corroborated = s->active <= 2 || other_up;
  bool session_unbloated = s->hints.aggregate_rate_limit_bytes_per_second > 0 &&
                           !ctx.bloated && !m->degraded;
  bool isolated_jitter =
      s->active > 2 && !ctx.corroborated && !ctx.bloated && !m->degraded;
  ctx.queued =
      !session_unbloated && !isolated_jitter && (ctx.growing || ctx.bloated);
  /* capture flight after observe has installed the fresh RTT */
  ctx.group_flight = control_flight(s, f->now);
  if (s->delivery_outstanding)
    s->next_timeout = after(f->now, ctx.group_flight);
  ctx.rtt_calm = ctx.post_cut && !ctx.queued && m->stable_at > 0 &&
                 (uint64_t)(ctx.rtt_at - m->stable_at) >= ctx.latest_rtt;

  ctx.fresh_delivery = f->delivery_rate_sample_epoch > m->delivery_epoch;
  if (ctx.fresh_delivery)
    m->delivery_epoch = f->delivery_rate_sample_epoch;
  if (m->pub_bucket.valid) {
    ctx.sample_pacing_rate = m->pub_bucket.pacing_rate;
    ctx.sample_fanout = m->pub_bucket.fanout;
    ctx.sample_sent_start = m->pub_bucket.sent_start;
    ctx.sample_sent_end = m->pub_bucket.sent_end;
    ctx.sample_ack_start = m->pub_bucket.ack_start;
    ctx.sample_ack_end = m->pub_bucket.ack_end;
    ctx.sample_acked = m->pub_bucket.acked;
    ctx.sample_lost = m->pub_bucket.lost;
  } else {
    uint32_t rtt = ctx.fresh_rtt ? ctx.raw_rtt : peer_flight_rtt(m);
    ctx.sample_pacing_rate = ctx.pacing_rate;
    ctx.sample_fanout = 1U;
    ctx.sample_ack_end = f->now;
    ctx.sample_ack_start = f->now > 0 ? f->now - 1 : 0;
    ctx.sample_sent_end = f->now > rtt ? f->now - (int64_t)rtt : 0;
    ctx.sample_sent_start =
        ctx.sample_sent_end > 0 ? ctx.sample_sent_end - 1 : 0;
    ctx.sample_acked = prev_at > 0 ? prev_acked : f->acked_packets;
    ctx.sample_lost = prev_at > 0 ? prev_lost : f->lost_packets;
  }
  ctx.measured = ctx.fresh_delivery && delivery_sample(s, m, f, &ctx);
  ctx.usable = ctx.measured && !(f->delivery_sample_flags &
                                 QUICLY_FLEXICAST_SAMPLE_HOST_LIMITED);

  uint64_t total = add_sat(f->lost_packets, f->acked_packets);
  ctx.current_loss = ratio(f->lost_packets, total);
  ctx.new_loss = f->lost_packets &&
                 (!ctx.usable || f->lost_packets >= 2 || total >= 8) &&
                 (uint64_t)ctx.current_loss >
                     (uint64_t)m->loss_baseline + 20000 + m->loss_baseline / 3;

  evaluate_delivery(s, m, f, &ctx);

  ctx.flight = ctx.fresh_rtt ? ctx.flight_rtt : peer_flight_rtt(m);
  if (ctx.flight < ctx.group_flight)
    ctx.flight = ctx.group_flight;
  update_ack_leader(s, m, f->now, ctx.group_flight);
  ctx.due = !s->cut_seen || f->now >= after(s->last_cut, ctx.flight);
  bool drain_entered = update_drain(s, m, f, &ctx);

  bool multi_sender = active_senders(s) > 1U;
  uint64_t cohort_med = s->hints.median_sender_rate_bytes_per_second;
  ctx.rf_loss_only = ctx.fresh_rtt && !ctx.queued && !ctx.bloated &&
                     m->rising == 0 && !f->ecn_ce_count &&
                     ctx.current_loss <= (PPM * 3U) / 4U &&
                     (m->loss_baseline > 0 || s->active > 2);
  ctx.cohort_saturated =
      !is_slotted_schedule(s, m, 8U) && multi_sender &&
      ((cohort_med > 0 &&
        qlinq_u64_cmp_mul_div(ctx.pacing_rate, cohort_med, 7U, 4U) > 0) ||
       (ctx.pacing_rate > channel_share_rate(s) && ctx.usable &&
        m->recent_ratio < PPM / 4U));
  ctx.service_limit = group_service_limit(s, f, &ctx);

  if (!apply_congestion_cut(s, m, f, &ctx, drain_entered, &reason) &&
      f->acked_packets)
    try_ack_growth(s, m, f, &ctx, &reason);
  update_loss_baseline(m, f, &ctx, &reason);
  output(s, f->member_id, reason);
}

static void timed_out(quicly_flexicast_cc_t *cc, int64_t now) {
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  uint32_t reason = 0;
  expire_drain(s, now);
  if (s->delivery_outstanding && now >= s->next_timeout &&
      now > s->last_timeout) {
    s->last_timeout = now;
    reason |= QUICLY_FLEXICAST_CC_REASON_TIMEOUT;
    if (++s->unanswered >= 3) {
      timeout_cut(s, now);
      s->unanswered = 0;
    }
    s->next_timeout = after(now, control_flight(s, now));
  }
  output(s, 0, reason);
}

quicly_flexicast_cc_type_t transport_group_cc_mcbbr = {
    .name = "mcbbr",
    .on_member_added = added,
    .on_member_removed = removed,
    .on_member_suspended = suspended,
    .on_epoch_reset = epoch_reset,
    .on_packet_sent = packet_sent,
    .on_feedback = feedback_received,
    .on_timeout = timed_out,
    .on_member_pending_updated = member_pending_updated};

bool transport_group_cc_mcbbr_is(const quicly_flexicast_cc_t *cc) {
  return cc != NULL && cc->type == &transport_group_cc_mcbbr;
}

void transport_group_cc_mcbbr_on_packet_submitted(quicly_flexicast_cc_t *cc,
                                                  uint64_t packet_number,
                                                  uint64_t pacing_rate,
                                                  uint32_t physical_fanout,
                                                  int64_t now) {
  if (!transport_group_cc_mcbbr_is(cc))
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  if (packet_number < UINT64_MAX && packet_number + 1U > s->next_pn)
    s->next_pn = packet_number + 1U;
  s->send_started = true;
  mcbbr_sent_t *ring = ensure_sent_ring(s);
  if (!ring)
    return;
  mcbbr_sent_t *entry = &ring[packet_number & (MCBBR_SENT_RING - 1U)];
  if (!entry->valid || entry->pn != packet_number || !entry->submitted) {
    *entry = (mcbbr_sent_t){.pn = packet_number,
                            .pacing_rate = pacing_rate,
                            .sent_at = now,
                            .fanout = physical_fanout,
                            .valid = true,
                            .submitted = true};
  }
}

void transport_group_cc_mcbbr_on_submitted(quicly_flexicast_cc_t *cc,
                                           int64_t now) {
  if (!transport_group_cc_mcbbr_is(cc))
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  if (!s->active)
    return;
  s->send_started = true;
  s->delivery_outstanding = true;
  s->unanswered = 0;
  s->last_timeout = now;
  s->next_timeout = after(now, control_flight(s, now));
  output_timeout(s);
}

void transport_group_cc_mcbbr_on_delivery_clear(quicly_flexicast_cc_t *cc) {
  if (!transport_group_cc_mcbbr_is(cc))
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  s->delivery_outstanding = false;
  s->unanswered = 0;
  output_timeout(s);
}

uint64_t transport_group_cc_mcbbr_burst_bytes(const quicly_flexicast_cc_t *cc) {
  return transport_group_cc_mcbbr_is(cc)
             ? ((const group_mcbbr_t *)cc)->burst_bytes
             : 0;
}

quicly_flexicast_cc_t *
transport_group_cc_mcbbr_new(const quicly_flexicast_cc_config_t *config,
                             int64_t now) {
  if (!config)
    return NULL;
  group_mcbbr_t *s = calloc(1, sizeof(*s));
  if (!s)
    return NULL;
  if (quicly_flexicast_cc_init(&s->super, &transport_group_cc_mcbbr, config) !=
      0) {
    free(s);
    return NULL;
  }
  static uint64_t rng_seq = 0;
  s->config = s->super.config;
  s->rng = ((uint64_t)now ^ (s->config.startup_rate_bytes_per_second << 16)) +
           ++rng_seq * UINT64_C(0x9e3779b97f4a7c15);
  s->rate = s->config.startup_rate_bytes_per_second;
  s->bbr_phase = BBR_STARTUP;
  s->last_timeout = s->phase_at = now;
  output(s, 0, 0);
  quicly_flexicast_cc_normalize_output(&s->super);
  return &s->super;
}

void transport_group_cc_mcbbr_free(quicly_flexicast_cc_t *cc) {
  if (!transport_group_cc_mcbbr_is(cc))
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  free(s->sent);
  free(s->peer_map);
  free(s->peers);
  free(s);
}

void transport_group_cc_mcbbr_set_hints(quicly_flexicast_cc_t *cc,
                                        const transport_group_cc_hints_t *h,
                                        int64_t now) {
  if (!transport_group_cc_mcbbr_is(cc) || !h)
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  expire_drain(s, now);
  s->hints = *h;
  if (!s->growth_seen && !s->cut_seen && s->bbr_phase == BBR_STARTUP &&
      h->active_senders >= 2 && !h->aggregate_rate_limit_bytes_per_second &&
      s->config.startup_rate_bytes_per_second > 2000) {
    uint64_t share = channel_share_rate(s);
    if (share < s->rate)
      s->rate = bound_config(s, share);
  }
  s->super.config.minimum_rate_bytes_per_second =
      (h->aggregate_rate_limit_bytes_per_second &&
       h->aggregate_rate_limit_bytes_per_second <
           s->config.minimum_rate_bytes_per_second)
          ? h->aggregate_rate_limit_bytes_per_second
          : s->config.minimum_rate_bytes_per_second;
  output(s, 0, 0);
  quicly_flexicast_cc_normalize_output(&s->super);
}

void transport_group_cc_mcbbr_update_config(
    quicly_flexicast_cc_t *cc, const quicly_flexicast_cc_config_t *config,
    int64_t now) {
  if (!transport_group_cc_mcbbr_is(cc) || !config)
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  if (!s->send_started && config->startup_rate_bytes_per_second != 0 &&
      config->startup_rate_bytes_per_second !=
          s->config.startup_rate_bytes_per_second) {
    s->config.startup_rate_bytes_per_second =
        config->startup_rate_bytes_per_second;
    /* packet numbers reset on rekey; the startup window does not reopen */
    if (!s->growth_seen && !s->cut_seen)
      s->rate = config->startup_rate_bytes_per_second;
  }
  if (config->minimum_rate_bytes_per_second != 0)
    s->config.minimum_rate_bytes_per_second =
        config->minimum_rate_bytes_per_second;
  if (config->maximum_rate_bytes_per_second != 0)
    s->config.maximum_rate_bytes_per_second =
        config->maximum_rate_bytes_per_second;
  if (config->feedback_timeout_msec != 0)
    s->config.feedback_timeout_msec = config->feedback_timeout_msec;
  s->super.config.startup_rate_bytes_per_second =
      s->config.startup_rate_bytes_per_second;
  s->super.config.maximum_rate_bytes_per_second =
      s->config.maximum_rate_bytes_per_second;
  s->super.config.feedback_timeout_msec = s->config.feedback_timeout_msec;
  s->super.config.minimum_rate_bytes_per_second =
      (s->hints.aggregate_rate_limit_bytes_per_second &&
       s->hints.aggregate_rate_limit_bytes_per_second <
           s->config.minimum_rate_bytes_per_second)
          ? s->hints.aggregate_rate_limit_bytes_per_second
          : s->config.minimum_rate_bytes_per_second;
  s->rate = bound_config(s, s->rate);
  if (s->bw_hi != 0)
    s->bw_hi = bound_config(s, s->bw_hi);
  if (s->delivery_outstanding)
    s->next_timeout = after(s->last_timeout, control_flight(s, now));
  output(s, s->leader_id, 0);
  quicly_flexicast_cc_normalize_output(&s->super);
}

bool transport_group_cc_mcbbr_get_cohort_info(
    const quicly_flexicast_cc_t *cc, transport_group_cc_cohort_info_t *info) {
  if (!transport_group_cc_mcbbr_is(cc) || !info)
    return false;
  const group_mcbbr_t *s = (const group_mcbbr_t *)cc;
  *info = (transport_group_cc_cohort_info_t){.bw_hi = s->bw_hi,
                                             .limiting_member_id = s->leader_id,
                                             .delivery_version =
                                                 s->delivery_version};
  return true;
}

bool transport_group_cc_mcbbr_get_member_info(
    const quicly_flexicast_cc_t *cc, uint64_t member_id,
    transport_group_cc_member_info_t *info) {
  if (!transport_group_cc_mcbbr_is(cc) || !info)
    return false;
  memset(info, 0, sizeof(*info));
  const group_mcbbr_t *s = (const group_mcbbr_t *)cc;
  const mcbbr_peer_t *m = find((group_mcbbr_t *)s, member_id);
  if (!m)
    return true;
  *info = (transport_group_cc_member_info_t){
      .active = m->active,
      .feedback_seen = m->feedback_seen,
      .recent_delivery = m->recent_delivery,
      .delivery_at = m->delivery_at,
      .delivery_since = m->delivery_since,
      .delivery_low = m->delivery_low,
      .delivery_high = m->delivery_high,
      .freshness_ms = delivery_freshness_ms(s, m)};
  return true;
}

bool transport_group_cc_mcbbr_get_trace_state(
    const quicly_flexicast_cc_t *cc, uint64_t id,
    transport_group_cc_trace_state_t *t) {
  if (!transport_group_cc_mcbbr_is(cc) || !t)
    return false;
  const group_mcbbr_t *s = (const group_mcbbr_t *)cc;
  *t = (transport_group_cc_trace_state_t){.growth_blocked_until =
                                              s->blocked_until};
  const mcbbr_peer_t *m = find((group_mcbbr_t *)s, id);
  if (m) {
    t->member_present = 1;
    t->last_rtt_sample_epoch = m->rtt_epoch;
    t->last_delivery_sample_epoch = m->delivery_epoch;
    t->previous_rtt = m->rtt;
    t->minimum_rtt = m->minimum_rtt;
    t->baseline_delivery_ratio_ppm = m->clean_ratio;
    t->recent_delivery_ratio_ppm = m->recent_ratio;
  }
  return true;
}

void transport_group_cc_mcbbr_reset_delivery_ranges(quicly_flexicast_cc_t *cc) {
  if (!transport_group_cc_mcbbr_is(cc))
    return;
  group_mcbbr_t *s = (group_mcbbr_t *)cc;
  for (size_t i = 0; i < s->occupied; ++i) {
    mcbbr_peer_t *m = &s->peers[i];
    m->delivery_low = m->delivery_high = m->recent_delivery;
  }
}
