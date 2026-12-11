#ifndef TEST_MEDIA_SIM_FIXTURE_H
#define TEST_MEDIA_SIM_FIXTURE_H

#include "qlinq_fixture.h"
#include "qlinq_reorder.h"
#include "transport_fixture.h"
#include "transport_internal.h"
#include "transport_publish.h"
#include "transport_recovery.h"
#include "transport_sim_host.h"
#include "transport_stream.h"
#include "transport_wire.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define MEDIA_MS UINT64_C(1000000)
#define MEDIA_US UINT64_C(1000)
#define MEDIA_MAX_NODES 3U
#define MEDIA_MAX_LINKS 4U
#define MEDIA_MAX_RECORDS 5000U
#define MEDIA_COPY_RECORDS 1024U
#define MEDIA_MAX_PKT 2048U
#define MEDIA_STAMP_MAGIC 0x4d535450U
#define MEDIA_STAMP_HDR_SIZE 24U
#define MEDIA_MAX_STAMP_TRACKS 4U
#define MEDIA_MAX_STAMP_SEQ 2048U
#define MEDIA_WIRE_LOG_CAP 4096U
#define MEDIA_SYS_TUPLE_SLOTS 8192U

typedef struct media_capture media_capture_t;
typedef struct media_sim_rig media_sim_rig_t;
typedef bool (*media_filter_fn)(media_sim_rig_t *rig,
                                const qlinq_wire_fec_header_t *hdr,
                                ptls_iovec_t payload);

struct media_capture {
  quicly_receive_datagram_frame_t cb;
  media_sim_rig_t *rig;
};

typedef struct {
  media_sim_rig_t *rig;
  size_t idx;
} media_node_ctx_t;

typedef struct {
  uint8_t bytes[MEDIA_MAX_PKT];
  size_t len;
} media_saved_dgram_t;

typedef enum {
  MEDIA_LOSS_NONE = 0,
  MEDIA_LOSS_RANDOM_2PCT,
  MEDIA_LOSS_RANDOM_5PCT,
  MEDIA_LOSS_BURST2_3PCT,
  MEDIA_LOSS_BURST4_4PCT
} media_loss_mode_t;

typedef struct {
  uint64_t prop_delay_ns, rev_delay_ns, rate_bps, max_queue_ns, free_at_ns;
  uint64_t fwd_pkts, fwd_bytes, tail_drops, max_standing_q_ns;
  uint32_t loss_per_mille;
  bool blackhole_fwd, blackhole_rev;
} media_bottleneck_t;

typedef struct {
  uint64_t group_id, object_id;
  uint32_t conn_id;
  uint16_t symbol_index;
  uint8_t alias;
  bool used;
} media_sys_tuple_t;

typedef struct {
  uint64_t group_id, object_id, emit_ns;
  uint16_t symbol_index;
  uint8_t alias, path_id, priority;
  bool is_keyframe, is_parity;
} media_wire_ev_t;

typedef struct {
  uint64_t sys_bytes, par_bytes, par_syms;
  uint32_t conn_id;
  bool used;
} media_conn_wire_t;

typedef struct {
  uint64_t fwd_udp_pkts, fwd_udp_bytes;
  uint64_t fwd_udp_dropped_pkts, fwd_udp_dropped_bytes;
  uint64_t last_pub_ns, max_sys_hold_ns;
  size_t peak_quic_dgram_queue;
  uint32_t awaiting_seq, drop_target_seq;
  bool awaiting_first_wire, drop_specific_seq_once, dropped_specific_seq;

  uint64_t emitted_sys_syms, emitted_par_syms, emitted_retx_syms;
  uint64_t emitted_sys_wire_bytes, emitted_par_wire_bytes;
  uint64_t emitted_retx_wire_bytes;
  uint16_t last_emitted_par_wire_payload;
  media_sys_tuple_t emitted_sys_tuples[MEDIA_SYS_TUPLE_SLOTS];
  media_conn_wire_t by_conn[4];

  uint64_t rx_fec_sys_pkts, rx_fec_par_pkts, rx_fec_open_pkts;
  uint16_t first_subblock_k, first_subblock_m;
  uint16_t second_subblock_k, second_subblock_m;
  uint8_t max_subblock_count_seen;

  media_wire_ev_t wire_log[MEDIA_WIRE_LOG_CAP];
  size_t wire_log_count;
  uint64_t path_fec_syms[TRANSPORT_MAX_SEND_PATHS];
} media_wire_observer_t;

typedef struct {
  uint64_t delivered, on_time, late, duplicates, max_lat_ns;
  uint64_t lat_ns[MEDIA_MAX_STAMP_SEQ];
  size_t lat_count;
  bool seen[MEDIA_MAX_STAMP_SEQ];
} media_track_rx_t;

struct media_sim_rig {
  sim_network_t net;
  sim_node_t nodes[MEDIA_MAX_NODES];
  fixture_endpoint_t ep[MEDIA_MAX_NODES];
  transport_drive_host_t hosts[MEDIA_MAX_NODES];
  media_node_ctx_t node_ctx[MEDIA_MAX_NODES];
  size_t node_count, max_fec_record_bytes;
  const char *server_ip;
  uint16_t port;

  media_capture_t rx_hook;
  quicly_receive_datagram_frame_t *orig_rx_cb;
  media_filter_fn filter;
  void *filter_ctx;

  uint64_t fwd_delay_ns, rev_delay_ns, extra_fwd_queue_ns;
  int64_t rx_clock_skew_ns;
  size_t block_fwd_after;

  bool use_bottlenecks;
  struct sockaddr_storage client_addrs[MEDIA_MAX_LINKS];
  size_t client_addr_count, path_to_bottleneck[MEDIA_MAX_LINKS];
  media_bottleneck_t bottlenecks[MEDIA_MAX_LINKS];

  bool measure_active, wire_obs_enabled, rx_fec_obs_enabled;
  bool skip_delivery_log, loss_at_rx_fec_only;
  media_loss_mode_t loss_mode;
  uint32_t loss_rng;
  unsigned burst_remaining;
  media_wire_observer_t obs;
  media_track_rx_t rx_tracks[MEDIA_MAX_STAMP_TRACKS];

  bool use_reorder, has_reorder_track;
  qlinq_reorder_t reorder_storage, *reorder;
  uint64_t reorder_lost;
  moq_track_id_t reorder_track;

  size_t delivered_count, delivered_sizes[MEDIA_MAX_RECORDS];
  uint8_t *delivered_copy[MEDIA_COPY_RECORDS];
  uint64_t delivered_oids[MEDIA_MAX_RECORDS], delivered_gids[MEDIA_MAX_RECORDS];
  uint64_t delivered_at_ns[MEDIA_MAX_RECORDS];
  size_t lost_events;
  bool last_loss_terminal;

  bool block_member_a, block_member_b, block_multicast;
  size_t delivered_a, delivered_b, client2_last_size;
  uint64_t a_oids[16], b_oids[16];
  uint8_t a_tags[16], b_tags[16], *client2_last_copy;
};

typedef struct {
  const char *server_ip, *client_ips[MEDIA_MAX_LINKS];
  size_t num_client_ips, num_clients;
  uint64_t fwd_delay_ns, rev_delay_ns, group_rate_bps;
  int64_t rx_clock_skew_ns;
  size_t max_udp_payload, max_fec_record_bytes, max_assemblers;
  uint32_t initial_cwnd_packets, path_probe_interval_ms, loss_rng;
  qlinq_congestion_control_t congestion_control;
  media_bottleneck_t bottlenecks[MEDIA_MAX_LINKS];
  unsigned post_auth_ms;
  uint16_t port, mcast_port;
  uint8_t max_active_paths;
  bool repair_limits_high, det_random, disable_pmtud;
  bool use_bottlenecks, has_custom_bottlenecks;
  bool wire_obs, wire_obs_active, rx_fec_obs, skip_delivery_log;
  bool ordered, checkpoint_recovery, group_delivery;
  bool native_multicast, zero_proactive_conf;
} media_sim_opts_t;

static inline bool media_fec_is_parity(const qlinq_wire_fec_header_t *hdr) {
  return hdr != NULL &&
         ((hdr->flags & QLINQ_WIRE_FEC_FLAG_PARITY) != 0 ||
          ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0 &&
           hdr->data_symbols > 0 && hdr->symbol_index >= hdr->data_symbols));
}

static inline uint32_t media_rng_next(uint32_t *state) {
  uint32_t x = *state ? *state : 0x9e3779b9U;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return *state = x;
}

static inline const char *media_loss_name(media_loss_mode_t m) {
  static const char *const names[] = {"clean 0%", "rand 2%", "rand 5%",
                                      "burst2 ~3%", "burst4 ~4%"};
  return (unsigned)m < 5U ? names[m] : "?";
}

static inline bool media_should_drop_pkt(media_sim_rig_t *rig) {
  static const uint16_t thresh[5] = {0U, 200U, 500U, 150U, 100U};
  static const uint8_t burst[5] = {0U, 0U, 0U, 1U, 3U};
  if (!rig->measure_active || rig->loss_mode == MEDIA_LOSS_NONE)
    return false;
  if (rig->burst_remaining > 0U) {
    rig->burst_remaining--;
    return true;
  }
  if ((media_rng_next(&rig->loss_rng) % 10000U) >= thresh[rig->loss_mode])
    return false;
  rig->burst_remaining = burst[rig->loss_mode];
  return true;
}

static inline void media_write_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static inline void media_write_be64(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)(v >> 56);
  p[1] = (uint8_t)(v >> 48);
  p[2] = (uint8_t)(v >> 40);
  p[3] = (uint8_t)(v >> 32);
  p[4] = (uint8_t)(v >> 24);
  p[5] = (uint8_t)(v >> 16);
  p[6] = (uint8_t)(v >> 8);
  p[7] = (uint8_t)v;
}

static inline uint32_t media_read_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t media_read_be64(const uint8_t *p) {
  return ((uint64_t)media_read_be32(p) << 32) |
         (uint64_t)media_read_be32(p + 4);
}

static inline void media_stamp_payload_track(uint8_t *buf, size_t len,
                                             uint32_t track_tag, uint32_t seq,
                                             uint64_t pub_ns,
                                             uint64_t budget_ns) {
  assert(len >= MEDIA_STAMP_HDR_SIZE && track_tag < MEDIA_MAX_STAMP_TRACKS);
  media_write_be32(buf, MEDIA_STAMP_MAGIC);
  media_write_be32(buf + 4, (track_tag << 24) | (seq & 0x00ffffffU));
  media_write_be64(buf + 8, pub_ns);
  media_write_be64(buf + 16, budget_ns);
  for (size_t i = MEDIA_STAMP_HDR_SIZE; i < len; i++)
    buf[i] = (uint8_t)((i * 31U + seq * 17U) & 0xffU);
}

static inline void media_stamp_payload(uint8_t *buf, size_t len, uint32_t seq,
                                       uint64_t pub_ns, uint64_t budget_ns) {
  media_stamp_payload_track(buf, len, 0U, seq, pub_ns, budget_ns);
}

static inline void media_reset_rx_tracks(media_sim_rig_t *rig) {
  memset(rig->rx_tracks, 0, sizeof(rig->rx_tracks));
}

static inline int media_cmp_u64(const void *a, const void *b) {
  uint64_t va = *(const uint64_t *)a, vb = *(const uint64_t *)b;
  return (va > vb) - (va < vb);
}

static inline uint64_t
media_rx_offered_percentile_ns(const media_track_rx_t *rx, size_t offered_count,
                               unsigned pct) {
  if (!rx || offered_count == 0U)
    return 0U;
  uint64_t *copy = malloc(offered_count * sizeof(*copy));
  assert(copy != NULL);
  size_t filled = rx->lat_count < offered_count ? rx->lat_count : offered_count;
  if (filled > 0U)
    memcpy(copy, rx->lat_ns, filled * sizeof(*copy));
  for (size_t i = filled; i < offered_count; i++)
    copy[i] = UINT64_MAX;
  qsort(copy, offered_count, sizeof(*copy), media_cmp_u64);
  uint64_t res = copy[((offered_count - 1U) * pct) / 100U];
  free(copy);
  return res;
}

static inline uint64_t media_rx_percentile_ns(const media_track_rx_t *rx,
                                              unsigned pct) {
  return rx ? media_rx_offered_percentile_ns(rx, rx->lat_count, pct) : 0U;
}

static inline void media_arm_hold_timer(media_sim_rig_t *rig, uint32_t seq,
                                        uint64_t pub_ns) {
  rig->obs.awaiting_seq = seq;
  rig->obs.last_pub_ns = pub_ns;
  rig->obs.awaiting_first_wire = true;
}

static inline void media_sample_queue_peak(media_sim_rig_t *rig) {
  transport_t *tx = rig->ep[0].transport;
  if (!tx || transport_connection_count(tx) == 0U)
    return;
  transport_conn_t *conn = transport_connection_at(tx, 0);
  if (!conn || !conn->quic)
    return;
  size_t q = transport_conn_num_datagrams_path(conn, 0);
  if (q > rig->obs.peak_quic_dgram_queue)
    rig->obs.peak_quic_dgram_queue = q;
}

static inline bool media_buf_has_seq(const uint8_t *p, size_t len,
                                     uint32_t seq) {
  return len >= MEDIA_STAMP_HDR_SIZE &&
         media_read_be32(p) == MEDIA_STAMP_MAGIC &&
         (media_read_be32(p + 4) & 0x00ffffffU) == seq;
}

static inline bool
media_fec_sys_contains_seq(const qlinq_wire_fec_header_t *hdr,
                           const uint8_t *body, size_t body_len,
                           uint32_t target_seq) {
  if ((hdr->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) == 0)
    return hdr->symbol_index == 0U &&
           media_buf_has_seq(body, body_len, target_seq);
  qlinq_wire_symbol_frame_t sf;
  const uint8_t *content = NULL;
  size_t sf_hdr = 0;
  if (qlinq_wire_decode_symbol_frame(body, body_len, &sf, &content, &sf_hdr) !=
      QLINQ_WIRE_OK)
    return false;
  if (sf.kind == QLINQ_WIRE_SYM_WHOLE || sf.kind == QLINQ_WIRE_SYM_FRAG_START)
    return (!sf.subblock || sf.subblock_index == 0U) &&
           media_buf_has_seq(content, sf.content_len, target_seq);
  if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
    qlinq_wire_cursor_t cur = {.data = content, .remaining = sf.content_len};
    const uint8_t *sub = NULL;
    size_t sub_len = 0;
    uint64_t delta = 0;
    while (qlinq_wire_next_subrecord(&cur, &sub, &sub_len, &delta)) {
      if (media_buf_has_seq(sub, sub_len, target_seq))
        return true;
    }
  }
  return false;
}

static inline bool
media_note_sys_tuple_is_retx(media_wire_observer_t *obs, uint32_t conn_id,
                             const qlinq_wire_fec_header_t *hdr) {
  uint64_t h = hdr->group_id * UINT64_C(0x9e3779b97f4a7c15) ^
               (hdr->object_id * UINT64_C(0xbf58476d1ce4e5b9)) ^
               ((uint64_t)conn_id << 24) ^ ((uint64_t)hdr->symbol_index << 8) ^
               (uint64_t)hdr->alias;
  size_t mask = MEDIA_SYS_TUPLE_SLOTS - 1U;
  size_t idx = (size_t)(h ^ (h >> 32)) & mask;
  for (size_t step = 0; step < MEDIA_SYS_TUPLE_SLOTS; step++) {
    media_sys_tuple_t *e = &obs->emitted_sys_tuples[(idx + step) & mask];
    if (!e->used) {
      *e = (media_sys_tuple_t){.group_id = hdr->group_id,
                               .object_id = hdr->object_id,
                               .conn_id = conn_id,
                               .symbol_index = hdr->symbol_index,
                               .alias = hdr->alias,
                               .used = true};
      return false;
    }
    if (e->conn_id == conn_id && e->alias == hdr->alias &&
        e->group_id == hdr->group_id && e->object_id == hdr->object_id &&
        e->symbol_index == hdr->symbol_index)
      return true;
  }
  return false;
}

static inline media_conn_wire_t *
media_wire_conn_slot(media_wire_observer_t *obs, uint32_t conn_id) {
  for (size_t i = 0; i < 4U; i++) {
    if (!obs->by_conn[i].used) {
      obs->by_conn[i].used = true;
      obs->by_conn[i].conn_id = conn_id;
    }
    if (obs->by_conn[i].conn_id == conn_id)
      return &obs->by_conn[i];
  }
  return NULL;
}

static inline void media_on_fec_wire_emit(void *user_data, uint32_t conn_id,
                                          const qlinq_wire_fec_header_t *hdr,
                                          const uint8_t *fec_plain,
                                          size_t fec_len, size_t fec_wire_bytes,
                                          uint64_t now_ns) {
  media_sim_rig_t *rig = user_data;
  if (!rig || !rig->measure_active || !hdr)
    return;
  media_wire_observer_t *obs = &rig->obs;
  bool is_parity = media_fec_is_parity(hdr);
  if (hdr->path_id < TRANSPORT_MAX_SEND_PATHS)
    obs->path_fec_syms[hdr->path_id]++;
  if (obs->wire_log_count < MEDIA_WIRE_LOG_CAP) {
    obs->wire_log[obs->wire_log_count++] =
        (media_wire_ev_t){.group_id = hdr->group_id,
                          .object_id = hdr->object_id,
                          .emit_ns = now_ns,
                          .symbol_index = hdr->symbol_index,
                          .alias = hdr->alias,
                          .path_id = hdr->path_id,
                          .priority = hdr->priority,
                          .is_keyframe = hdr->is_keyframe,
                          .is_parity = is_parity};
  }
  media_conn_wire_t *cw = media_wire_conn_slot(obs, conn_id);
  if (cw) {
    if (is_parity) {
      cw->par_syms++;
      cw->par_bytes += fec_wire_bytes;
    } else {
      cw->sys_bytes += fec_wire_bytes;
    }
  }
  if (!fec_plain || fec_len < QLINQ_WIRE_FEC_HEADER_SIZE)
    return;
  if (is_parity) {
    obs->emitted_par_syms++;
    obs->emitted_par_wire_bytes += fec_wire_bytes;
    obs->last_emitted_par_wire_payload = hdr->wire_payload_size;
    return;
  }
  if (media_note_sys_tuple_is_retx(obs, conn_id, hdr) &&
      (hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) == 0) {
    obs->emitted_retx_syms++;
    obs->emitted_retx_wire_bytes += fec_wire_bytes;
    return;
  }
  obs->emitted_sys_syms++;
  obs->emitted_sys_wire_bytes += fec_wire_bytes;
  if (obs->awaiting_first_wire &&
      media_fec_sys_contains_seq(hdr, fec_plain + QLINQ_WIRE_FEC_HEADER_SIZE,
                                 fec_len - QLINQ_WIRE_FEC_HEADER_SIZE,
                                 obs->awaiting_seq)) {
    uint64_t hold = now_ns >= obs->last_pub_ns ? now_ns - obs->last_pub_ns : 0U;
    if (hold > obs->max_sys_hold_ns)
      obs->max_sys_hold_ns = hold;
    obs->awaiting_first_wire = false;
  }
}

static inline bool media_rx_fec_observer(media_sim_rig_t *rig,
                                         const qlinq_wire_fec_header_t *hdr,
                                         ptls_iovec_t payload) {
  if (!rig->measure_active)
    return true;
  media_wire_observer_t *obs = &rig->obs;
  bool is_parity = media_fec_is_parity(hdr);
  const uint8_t *body = payload.base + QLINQ_WIRE_FEC_HEADER_SIZE;
  size_t body_len = payload.len > QLINQ_WIRE_FEC_HEADER_SIZE
                        ? payload.len - QLINQ_WIRE_FEC_HEADER_SIZE
                        : 0U;
  if (!is_parity && obs->drop_specific_seq_once && !obs->dropped_specific_seq &&
      body_len > 0U &&
      media_fec_sys_contains_seq(hdr, body, body_len, obs->drop_target_seq)) {
    obs->dropped_specific_seq = true;
    obs->fwd_udp_dropped_pkts++;
    obs->fwd_udp_dropped_bytes += payload.len;
    return false;
  }
  if (rig->loss_at_rx_fec_only && media_should_drop_pkt(rig)) {
    obs->fwd_udp_dropped_pkts++;
    obs->fwd_udp_dropped_bytes += payload.len;
    return false;
  }
  if ((hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0)
    obs->rx_fec_open_pkts++;
  if (is_parity)
    obs->rx_fec_par_pkts++;
  else
    obs->rx_fec_sys_pkts++;
  qlinq_wire_symbol_frame_t sf;
  const uint8_t *content = NULL;
  size_t sf_hdr = 0;
  if (!is_parity && (hdr->flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0 &&
      body_len > 0U &&
      qlinq_wire_decode_symbol_frame(body, body_len, &sf, &content, &sf_hdr) ==
          QLINQ_WIRE_OK &&
      sf.subblock) {
    if (sf.subblock_count > obs->max_subblock_count_seen)
      obs->max_subblock_count_seen = sf.subblock_count;
    if (sf.subblock_index == 0U && obs->first_subblock_k == 0U &&
        hdr->data_symbols > 0) {
      obs->first_subblock_k = hdr->data_symbols;
      obs->first_subblock_m = hdr->total_symbols - hdr->data_symbols;
    } else if (sf.subblock_index == 1U && obs->second_subblock_k == 0U &&
               hdr->data_symbols > 0) {
      obs->second_subblock_k = hdr->data_symbols;
      obs->second_subblock_m = hdr->total_symbols - hdr->data_symbols;
    }
  }
  return true;
}

static inline void media_note_stamped_delivery(media_sim_rig_t *rig,
                                               const uint8_t *data,
                                               size_t size) {
  if (!rig->measure_active || !data || size < MEDIA_STAMP_HDR_SIZE ||
      media_read_be32(data) != MEDIA_STAMP_MAGIC)
    return;
  uint32_t tag_seq = media_read_be32(data + 4);
  uint32_t track_tag = tag_seq >> 24, seq = tag_seq & 0x00ffffffU;
  uint64_t pub_ns = media_read_be64(data + 8);
  uint64_t budget_ns = media_read_be64(data + 16);
  assert(track_tag < MEDIA_MAX_STAMP_TRACKS && seq < MEDIA_MAX_STAMP_SEQ);
  for (size_t i = MEDIA_STAMP_HDR_SIZE; i < size; i += 64U)
    assert(data[i] == (uint8_t)((i * 31U + seq * 17U) & 0xffU));
  media_track_rx_t *trk = &rig->rx_tracks[track_tag];
  if (trk->seen[seq]) {
    trk->duplicates++;
    return;
  }
  trk->seen[seq] = true;
  trk->delivered++;
  uint64_t lat_ns = rig->net.now_ns >= pub_ns ? rig->net.now_ns - pub_ns : 0U;
  if (lat_ns > trk->max_lat_ns)
    trk->max_lat_ns = lat_ns;
  if (trk->lat_count < MEDIA_MAX_STAMP_SEQ)
    trk->lat_ns[trk->lat_count++] = lat_ns;
  if (budget_ns == 0U || lat_ns <= budget_ns)
    trk->on_time++;
  else
    trk->late++;
}

static inline uint64_t media_rig_node_time_ns(const media_sim_rig_t *rig,
                                              size_t node_idx) {
  if (node_idx == 1U && rig->rx_clock_skew_ns != 0)
    return (uint64_t)((int64_t)rig->net.now_ns + rig->rx_clock_skew_ns);
  return rig->net.now_ns;
}

static inline void media_record_member_tag(uint64_t *oids, uint8_t *tags,
                                           size_t *count, uint64_t oid,
                                           const uint8_t *data, size_t size) {
  if (*count < 16U) {
    oids[*count] = oid;
    tags[*count] = (data && size > 0U) ? data[0] : 0U;
  }
  (*count)++;
}

static inline void media_record_delivery(media_sim_rig_t *rig,
                                         uint64_t group_id, uint64_t object_id,
                                         const uint8_t *data, size_t size) {
  media_record_member_tag(rig->a_oids, rig->a_tags, &rig->delivered_a,
                          object_id, data, size);
  if (rig->skip_delivery_log) {
    rig->delivered_count++;
    return;
  }
  assert(rig->delivered_count < MEDIA_MAX_RECORDS);
  size_t idx = rig->delivered_count++;
  rig->delivered_gids[idx] = group_id;
  rig->delivered_oids[idx] = object_id;
  rig->delivered_sizes[idx] = size;
  rig->delivered_at_ns[idx] = rig->net.now_ns;
  if (idx < MEDIA_COPY_RECORDS) {
    rig->delivered_copy[idx] = malloc(size ? size : 1U);
    assert(rig->delivered_copy[idx] != NULL);
    if (size > 0U)
      memcpy(rig->delivered_copy[idx], data, size);
  }
}

static inline bool media_on_reorder_emit(void *ctx, uint64_t group_id,
                                         uint64_t object_id,
                                         const uint8_t *data, size_t size,
                                         bool keyframe, uint8_t priority) {
  (void)keyframe;
  (void)priority;
  media_record_delivery(ctx, group_id, object_id, data, size);
  return true;
}

static inline void media_on_rig_event(void *user_data,
                                      const transport_event_t *ev) {
  media_node_ctx_t *nctx = user_data;
  media_sim_rig_t *rig = nctx->rig;
  fixture_endpoint_t *ep = &rig->ep[nctx->idx];
  if (nctx->idx == 2U) {
    if (ev->type == TRANSPORT_EVENT_OBJECT) {
      media_record_member_tag(rig->b_oids, rig->b_tags, &rig->delivered_b,
                              ev->object.object_id, ev->object.data,
                              ev->object.size);
      free(rig->client2_last_copy);
      rig->client2_last_copy = malloc(ev->object.size ? ev->object.size : 1U);
      assert(rig->client2_last_copy != NULL);
      if (ev->object.size > 0U)
        memcpy(rig->client2_last_copy, ev->object.data, ev->object.size);
      rig->client2_last_size = ev->object.size;
      ep->skip_payload_copy = true;
    } else if (ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED ||
               ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
      return;
    }
    fixture_event(ep, ev);
    return;
  }

  const moq_track_id_t *trk =
      rig->has_reorder_track ? &rig->reorder_track : &ev->track_id;
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT) {
    media_note_stamped_delivery(rig, ev->object.data, ev->object.size);
    if (rig->reorder)
      assert(qlinq_reorder_receive(rig->reorder, ep->transport, ev->conn, trk,
                                   ev) == QLINQ_REORDER_OK);
    else
      media_record_delivery(rig, ev->object.group_id, ev->object.object_id,
                            ev->object.data, ev->object.size);
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_EXPIRED) {
    if (rig->reorder)
      assert(qlinq_reorder_receive(rig->reorder, ep->transport, ev->conn, trk,
                                   ev) == QLINQ_REORDER_OK);
    return;
  }
  if (!ep->server && ev->type == TRANSPORT_EVENT_OBJECT_LOST) {
    rig->lost_events++;
    rig->last_loss_terminal = ev->loss_terminal;
    if (rig->reorder && (!rig->use_reorder || ev->loss_terminal))
      assert(qlinq_reorder_object_lost(rig->reorder, ep->transport, ev->conn,
                                       trk, ev));
    return;
  }
  fixture_event(ep, ev);
}

static inline void
media_on_intercept_datagram(quicly_receive_datagram_frame_t *self,
                            quicly_conn_t *quic, ptls_iovec_t payload) {
  media_sim_rig_t *rig = ((media_capture_t *)self)->rig;
  qlinq_wire_fec_header_t hdr;
  if ((rig->rx_fec_obs_enabled || rig->filter) &&
      qlinq_wire_decode_fec_header(payload.base, payload.len, &hdr) ==
          QLINQ_WIRE_OK) {
    if ((rig->rx_fec_obs_enabled &&
         !media_rx_fec_observer(rig, &hdr, payload)) ||
        (rig->filter && !rig->filter(rig, &hdr, payload)))
      return;
  }
  rig->orig_rx_cb->cb(rig->orig_rx_cb, quic, payload);
}

static inline void media_apply_fwd_block(media_sim_rig_t *rig, ssize_t sent) {
  if (sent <= 0 || rig->block_fwd_after == 0U)
    return;
  if ((size_t)sent >= rig->block_fwd_after) {
    rig->block_fwd_after = 0U;
    rig->nodes[0].blocked = true;
  } else {
    rig->block_fwd_after -= (size_t)sent;
  }
}

static inline ssize_t
media_sim_send(void *context, const transport_drive_path_t *path,
               const struct sockaddr *source,
               const struct sockaddr *destination, socklen_t len,
               uint32_t ifindex, uint8_t ecn, size_t gso,
               const struct iovec *datagrams, size_t count) {
  sim_node_t *node = context;
  media_sim_rig_t *rig = (media_sim_rig_t *)((uint8_t *)node->network -
                                             offsetof(media_sim_rig_t, net));
  bool is_fwd = (node == &rig->nodes[0]);

  if (is_fwd && destination && destination->sa_family == AF_INET) {
    uint32_t dst_ip =
        ntohl(((const struct sockaddr_in *)destination)->sin_addr.s_addr);
    if (IN_MULTICAST(dst_ip)) {
      if (rig->block_multicast)
        return 0;
      for (size_t m = 1; m < rig->node_count; m++) {
        if (rig->nodes[m].path_count > 0U)
          (void)sim_send(context, path, (const struct sockaddr *)&path->local,
                         (const struct sockaddr *)&rig->nodes[m].paths[0].local,
                         sizeof(struct sockaddr_in), ifindex, ecn, gso,
                         datagrams, count);
      }
      return (ssize_t)count;
    }
    if ((rig->block_member_a && dst_ip == 0x7f000002U) ||
        (rig->block_member_b && dst_ip == 0x7f000003U))
      return 0;
  }

  if (rig->use_bottlenecks) {
    const struct sockaddr *cep = is_fwd ? destination : source;
    size_t link_idx = 0U;
    for (size_t i = 0; i < rig->client_addr_count; i++) {
      if (transport_address_equal(
              cep, (const struct sockaddr *)&rig->client_addrs[i])) {
        link_idx = i;
        break;
      }
    }
    media_bottleneck_t *bn =
        &rig->bottlenecks[rig->path_to_bottleneck[link_idx]];
    ssize_t accepted = 0;
    for (size_t i = 0; i < count; i++) {
      if ((is_fwd && bn->blackhole_fwd) || (!is_fwd && bn->blackhole_rev) ||
          (is_fwd && bn->loss_per_mille > 0U &&
           (media_rng_next(&rig->loss_rng) % 1000U) < bn->loss_per_mille)) {
        accepted++;
        continue;
      }
      uint64_t q_delay_ns = 0U;
      if (is_fwd && bn->rate_bps > 0U) {
        uint64_t tx_ns =
            (((uint64_t)datagrams[i].iov_len + 28ULL) * UINT64_C(8000000000)) /
            bn->rate_bps;
        uint64_t start_ns =
            bn->free_at_ns > rig->net.now_ns ? bn->free_at_ns : rig->net.now_ns;
        uint64_t standing_ns = start_ns - rig->net.now_ns;
        if (bn->max_queue_ns > 0U && standing_ns > bn->max_queue_ns) {
          bn->tail_drops++;
          accepted++;
          continue;
        }
        bn->free_at_ns = start_ns + tx_ns;
        q_delay_ns = bn->free_at_ns - rig->net.now_ns;
        if (standing_ns > bn->max_standing_q_ns)
          bn->max_standing_q_ns = standing_ns;
      }
      if (is_fwd) {
        bn->fwd_pkts++;
        bn->fwd_bytes += datagrams[i].iov_len;
        rig->net.delay_ns = bn->prop_delay_ns + q_delay_ns;
      } else {
        rig->net.delay_ns = bn->rev_delay_ns;
      }
      ssize_t one = sim_send(context, path, source, destination, len, ifindex,
                             ecn, gso, &datagrams[i], 1U);
      if (one <= 0)
        break;
      accepted += one;
    }
    return accepted;
  }

  if (rig->fwd_delay_ns || rig->rev_delay_ns || rig->extra_fwd_queue_ns) {
    rig->net.delay_ns = is_fwd ? (rig->fwd_delay_ns + rig->extra_fwd_queue_ns)
                               : rig->rev_delay_ns;
  }

  if (!is_fwd && node == &rig->nodes[1] && rig->rx_clock_skew_ns != 0) {
    uint64_t saved_now = rig->net.now_ns;
    size_t prev_seq = rig->net.sequence;
    rig->net.now_ns = media_rig_node_time_ns(rig, 1);
    ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                          gso, datagrams, count);
    rig->net.now_ns = saved_now;
    for (size_t i = 0; i < SIM_PACKETS; i++) {
      if (rig->net.packets[i].active &&
          rig->net.packets[i].sequence > prev_seq) {
        rig->net.packets[i].due_ns =
            (uint64_t)((int64_t)rig->net.packets[i].due_ns -
                       rig->rx_clock_skew_ns);
      }
    }
    return rc;
  }

  if (is_fwd && (rig->wire_obs_enabled || rig->loss_mode != MEDIA_LOSS_NONE)) {
    ssize_t total = 0;
    for (size_t i = 0; i < count && !node->blocked; i++) {
      bool drop_wire = !rig->loss_at_rx_fec_only && media_should_drop_pkt(rig);
      if (drop_wire)
        node->drop_next = 1U;
      ssize_t rc = sim_send(context, path, source, destination, len, ifindex,
                            ecn, 0U, &datagrams[i], 1U);
      if (rc <= 0) {
        node->drop_next = 0U;
        break;
      }
      if (rig->measure_active) {
        rig->obs.fwd_udp_pkts++;
        rig->obs.fwd_udp_bytes += datagrams[i].iov_len;
        if (drop_wire) {
          rig->obs.fwd_udp_dropped_pkts++;
          rig->obs.fwd_udp_dropped_bytes += datagrams[i].iov_len;
        }
      }
      total += rc;
    }
    media_apply_fwd_block(rig, total);
    return total;
  }

  ssize_t rc = sim_send(context, path, source, destination, len, ifindex, ecn,
                        gso, datagrams, count);
  if (is_fwd)
    media_apply_fwd_block(rig, rc);
  return rc;
}

static inline void media_rig_advance_ns(media_sim_rig_t *rig,
                                        uint64_t delta_ns) {
  if (rig->rx_clock_skew_ns == 0) {
    sim_advance(&rig->net, delta_ns);
    return;
  }
  sim_network_t *net = &rig->net;
  net->now_ns += delta_ns;
  for (size_t n = 0; n < net->nodes_count; n++) {
    if (net->nodes[n]->transport)
      assert(transport_drive_time(net->nodes[n]->transport,
                                  media_rig_node_time_ns(rig, n)));
  }
  for (size_t serviced = 0; serviced < SIM_PACKETS; serviced++) {
    size_t slot = SIM_PACKETS;
    uint64_t order = net->reorder ? 0 : UINT64_MAX;
    for (size_t i = 0; i < SIM_PACKETS; i++) {
      if (net->packets[i].active && net->packets[i].due_ns <= net->now_ns) {
        uint64_t seq = net->packets[i].sequence;
        if ((net->reorder && seq > order) || (!net->reorder && seq < order)) {
          slot = i;
          order = seq;
        }
      }
    }
    if (slot == SIM_PACKETS)
      break;
    sim_packet_t *p = &net->packets[slot];
    if (p->target->transport &&
        transport_drive_receive(p->target->transport, p->path_id, p->data,
                                p->size, &p->source, &p->destination,
                                p->interface_index, p->ecn))
      net->delivered++;
    else
      net->dropped++;
    net->count--;
    net->bytes -= p->size;
    memset(p, 0, sizeof(*p));
  }
  for (size_t n = 0; n < net->nodes_count; n++) {
    if (net->nodes[n]->transport)
      assert(transport_drive_tick(net->nodes[n]->transport,
                                  media_rig_node_time_ns(rig, n)));
  }
}

static inline void media_rig_step_ms_track(media_sim_rig_t *rig, unsigned ms,
                                           const moq_track_id_t *trk) {
  for (unsigned i = 0; i < ms; i++) {
    media_rig_advance_ns(rig, MEDIA_MS);
    if (rig->use_reorder && trk && rig->ep[1].conn) {
      assert(qlinq_reorder_advance_fixedrate(
          &rig->reorder_storage, rig->ep[1].transport, rig->ep[1].conn, trk,
          transport_now_ms(rig->ep[1].transport), false));
    }
  }
}

static inline void media_rig_step_ms(media_sim_rig_t *rig, unsigned ms) {
  media_rig_step_ms_track(rig, ms, NULL);
}

static uint32_t g_media_det_jitter_rng = 0x5035cafeU;

static inline void media_det_random_bytes(void *buf, size_t len) {
  uint8_t *dst = buf;
  for (size_t i = 0; i < len; i++) {
    if ((i & 3U) == 0U)
      (void)media_rng_next(&g_media_det_jitter_rng);
    dst[i] = (uint8_t)((g_media_det_jitter_rng >> ((i & 3U) * 8U)) & 0xffU);
  }
}

#if QUICLY_HAVE_FLEXICAST
static inline uint32_t media_fc3_mcast_ifindex(int family, const void *addr) {
  (void)family;
  (void)addr;
  return 100U;
}
static inline int media_fc3_mcast_open(uint8_t version, uint16_t port) {
  (void)version;
  (void)port;
  return 77;
}
static inline int media_fc3_mcast_membership(transport_t *t, int fd, uint8_t v,
                                             const uint8_t *s, const uint8_t *g,
                                             uint32_t ifidx, bool join) {
  (void)t, (void)fd, (void)v, (void)s, (void)g, (void)ifidx, (void)join;
  return 0;
}
static inline void media_fc3_mcast_close(int fd) {
  (void)fd;
}
static const transport_flexicast_io_t media_fc3_sim_mcast_io = {
    .interface_index = media_fc3_mcast_ifindex,
    .open = media_fc3_mcast_open,
    .membership = media_fc3_mcast_membership,
    .close = media_fc3_mcast_close};
#endif

static inline void media_rig_spawn_node(media_sim_rig_t *rig, size_t idx,
                                        const media_sim_opts_t *opts,
                                        const char *const *bind_ips,
                                        size_t num_bind_ips,
                                        size_t max_udp_payload) {
  assert(idx < MEDIA_MAX_NODES);
  rig->node_ctx[idx] = (media_node_ctx_t){.rig = rig, .idx = idx};
  rig->hosts[idx] = sim_host(&rig->nodes[idx], &rig->net);
  rig->hosts[idx].send = media_sim_send;
  if (idx == 1U)
    rig->hosts[idx].initial_time_ns = media_rig_node_time_ns(rig, 1);
#if QUICLY_HAVE_FLEXICAST
  if (opts && opts->native_multicast)
    rig->hosts[idx].flexicast_io = &media_fc3_sim_mcast_io;
#endif

  bool listen = (idx == 0U);
  transport_config_t cfg = transport_test_multipath_config(
      listen, rig->port, bind_ips[0], num_bind_ips > 1U ? bind_ips[1] : NULL,
      listen ? NULL : rig->server_ip, NULL, media_on_rig_event,
      &rig->node_ctx[idx]);
  for (size_t b = 2U; !listen && b < num_bind_ips; b++)
    cfg.ep.bind_addresses[cfg.ep.bind_address_count++] = bind_ips[b];
  cfg.drive_host = &rig->hosts[idx];
  cfg.ep.limits.max_udp_payload_bytes =
      max_udp_payload ? max_udp_payload : 1472U;
  cfg.ep.limits.max_fec_record_bytes = rig->max_fec_record_bytes;
  if (opts) {
    if (opts->repair_limits_high) {
      cfg.ep.limits.max_active_receive_objects_per_peer = 512U;
      cfg.ep.limits.max_repair_requests_per_second = 128U;
      cfg.ep.limits.max_aggregate_repair_requests_per_second = 256U;
      cfg.ep.limits.max_aggregate_nack_requests_per_second = 128U;
    }
    if (idx == 1U && opts->max_assemblers != 0U)
      cfg.ep.limits.max_active_receive_objects_per_peer = opts->max_assemblers;
    cfg.ep.congestion_control = opts->congestion_control;
    if (opts->congestion_control == QLINQ_CC_BBR)
      cfg.ep.pacing = QLINQ_PACING_ENABLED;
    if (opts->initial_cwnd_packets > 0U)
      cfg.ep.initial_cwnd_packets = opts->initial_cwnd_packets;
    cfg.ep.max_active_paths = opts->max_active_paths;
    cfg.ep.path_probe_interval_ms = opts->path_probe_interval_ms;
    if (opts->group_delivery) {
      cfg.ep.group_delivery.enabled = true;
      if (listen && opts->group_rate_bps != 0U) {
        cfg.ep.group_delivery.startup_rate_bytes_per_second =
            opts->group_rate_bps;
        cfg.ep.group_delivery.maximum_rate_bytes_per_second =
            opts->group_rate_bps;
      }
      if (opts->native_multicast) {
        cfg.ep.group_delivery.interface_address = bind_ips[0];
        if (listen) {
          cfg.ep.group_delivery.group_address = "232.42.42.99";
          cfg.ep.group_delivery.port = opts->mcast_port;
        }
      }
    }
  }
  rig->nodes[idx].transport = rig->ep[idx].transport =
      transport_drive_create(&cfg);
  assert(rig->nodes[idx].transport != NULL);
  if (opts && opts->zero_proactive_conf) {
    qlinq_repair_policy_t pol = {.present = QLINQ_REPAIR_CONFIDENCE,
                                 .proactive_confidence = 0};
    assert(transport_set_repair_policy(rig->ep[idx].transport, &pol));
  }
  if (idx + 1U > rig->node_count)
    rig->node_count = idx + 1U;
}

static inline media_sim_rig_t *
media_rig_create_opts(const media_sim_opts_t *opts) {
  media_sim_rig_t *rig = calloc(1, sizeof(*rig));
  assert(rig != NULL);
  rig->net.now_ns = 1000ULL * MEDIA_MS;
  rig->net.delay_ns = rig->fwd_delay_ns = opts->fwd_delay_ns;
  rig->rev_delay_ns = opts->rev_delay_ns;
  rig->rx_clock_skew_ns = opts->rx_clock_skew_ns;
  rig->port = opts->port;
  rig->server_ip = opts->server_ip ? opts->server_ip : "127.0.0.1";
  rig->max_fec_record_bytes =
      opts->max_fec_record_bytes ? opts->max_fec_record_bytes : 65535U;
  rig->use_bottlenecks = opts->use_bottlenecks;
  rig->wire_obs_enabled = opts->wire_obs;
  rig->rx_fec_obs_enabled = opts->rx_fec_obs;
  rig->measure_active = opts->wire_obs_active;
  rig->skip_delivery_log = opts->skip_delivery_log;
  rig->loss_rng = opts->loss_rng ? opts->loss_rng : 0x13572468U;
  rig->ep[0].server = true;

  for (size_t i = 0; i < MEDIA_MAX_LINKS; i++) {
    rig->path_to_bottleneck[i] = i;
    rig->bottlenecks[i] =
        opts->has_custom_bottlenecks
            ? opts->bottlenecks[i]
            : (media_bottleneck_t){
                  .prop_delay_ns = opts->fwd_delay_ns ? opts->fwd_delay_ns
                                                      : (10ULL * MEDIA_MS),
                  .rev_delay_ns = opts->rev_delay_ns ? opts->rev_delay_ns
                                                     : (10ULL * MEDIA_MS)};
  }

  const char *srv_ips[1] = {rig->server_ip};
  const char *def_c1[1] = {"127.0.0.2"}, *def_c2[1] = {"127.0.0.3"};
  size_t num_c1_ips = opts->num_client_ips ? opts->num_client_ips : 1U;
  const char *const *c1_ips = opts->num_client_ips ? opts->client_ips : def_c1;
  size_t num_clients = opts->num_clients ? opts->num_clients : 1U;
  assert(num_clients >= 1U && num_clients < MEDIA_MAX_NODES);

  media_rig_spawn_node(rig, 0U, opts, srv_ips, 1U, opts->max_udp_payload);
  media_rig_spawn_node(rig, 1U, opts, c1_ips, num_c1_ips,
                       opts->max_udp_payload);
  if (num_clients >= 2U) {
    const char *c2_ip[1] = {opts->client_ips[1] && opts->num_client_ips == 0U
                                ? opts->client_ips[1]
                                : def_c2[0]};
    media_rig_spawn_node(rig, 2U, opts, c2_ip, 1U, opts->max_udp_payload);
  }

  if (opts->det_random) {
    g_media_det_jitter_rng = 0x5035cafeU;
    for (size_t i = 0; i < rig->node_count; i++)
      rig->ep[i].transport->tls_ctx.random_bytes = media_det_random_bytes;
  }
  if (opts->disable_pmtud) {
    for (size_t i = 0; i < rig->node_count; i++)
      rig->ep[i].transport->quic_ctx.egress[0].enable_pmtud = 0;
  }
  if (opts->wire_obs) {
    rig->ep[0].transport->fec_wire_emit_cb = media_on_fec_wire_emit;
    rig->ep[0].transport->fec_wire_emit_user_data = rig;
  }

  rig->client_addr_count = rig->nodes[1].path_count;
  for (size_t i = 0; i < rig->client_addr_count && i < MEDIA_MAX_LINKS; i++)
    rig->client_addrs[i] = rig->nodes[1].paths[i].local;

  rig->rx_hook.cb.cb = media_on_intercept_datagram;
  rig->rx_hook.rig = rig;
  rig->orig_rx_cb = rig->ep[1].transport->quic_ctx.receive_datagram_frame;
  rig->ep[1].transport->quic_ctx.receive_datagram_frame = &rig->rx_hook.cb;

  if (opts->ordered) {
    rig->use_reorder = true;
    assert(qlinq_reorder_init(&rig->reorder_storage, 256U, 8U * 1024U * 1024U,
                              opts->checkpoint_recovery,
                              !opts->checkpoint_recovery, true,
                              media_on_reorder_emit, rig, &rig->reorder_lost));
    rig->reorder = &rig->reorder_storage;
  }

  unsigned max_auth_steps = num_c1_ips > 1U ? 800U : 3000U;
  for (unsigned i = 0; i < max_auth_steps; i++) {
    bool all_auth = rig->ep[0].authenticated && rig->ep[1].authenticated &&
                    (num_clients < 2U || rig->ep[2].authenticated);
    if (all_auth && num_c1_ips <= 1U)
      break;
    media_rig_step_ms(rig, 1);
    if (rig->ep[0].authenticated && rig->ep[1].authenticated &&
        (num_clients < 2U || rig->ep[2].authenticated) && num_c1_ips > 1U) {
      size_t validated = 0;
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        quicly_path_stats_t st;
        if (quicly_get_path_stats(rig->ep[0].conn->quic, p, &st) == 0 &&
            st.validated && !st.abandoned &&
            quicly_is_path_available(rig->ep[0].conn->quic, p))
          validated++;
      }
      if (validated >= num_c1_ips)
        break;
    }
  }
  assert(rig->ep[0].authenticated && rig->ep[1].authenticated &&
         (num_clients < 2U || rig->ep[2].authenticated));
  if (opts->post_auth_ms > 0U)
    media_rig_step_ms(rig, opts->post_auth_ms);
  rig->obs.wire_log_count = 0U;
  memset(rig->obs.path_fec_syms, 0, sizeof(rig->obs.path_fec_syms));
  return rig;
}

static inline fixture_endpoint_t *
media_rig_add_client(media_sim_rig_t *rig, const char *bind_ip,
                     size_t max_udp_payload, const moq_track_id_t *step_track) {
  assert(rig->node_count == 2U);
  const char *ips[1] = {bind_ip ? bind_ip : "127.0.0.3"};
  media_rig_spawn_node(rig, 2U, NULL, ips, 1U, max_udp_payload);
  for (unsigned i = 0; i < 3000U && !rig->ep[2].authenticated; i++)
    media_rig_step_ms_track(rig, 1, step_track);
  assert(rig->ep[2].authenticated);
  return &rig->ep[2];
}

static inline media_sim_rig_t *media_rig_create_p2(uint16_t port,
                                                   size_t max_udp_payload,
                                                   size_t max_assemblers,
                                                   bool ordered,
                                                   bool checkpoint_recovery) {
  return media_rig_create_opts(
      &(media_sim_opts_t){.port = port,
                          .max_udp_payload = max_udp_payload,
                          .max_assemblers = max_assemblers,
                          .ordered = ordered,
                          .checkpoint_recovery = checkpoint_recovery,
                          .post_auth_ms = 50U});
}

static inline media_sim_rig_t *media_rig_create_p3(uint16_t port,
                                                   uint64_t fwd_delay_ns,
                                                   uint64_t rev_delay_ns,
                                                   int64_t rx_clock_skew_ns) {
  return media_rig_create_opts(
      &(media_sim_opts_t){.port = port,
                          .fwd_delay_ns = fwd_delay_ns,
                          .rev_delay_ns = rev_delay_ns,
                          .rx_clock_skew_ns = rx_clock_skew_ns,
                          .max_udp_payload = 1472U,
                          .post_auth_ms = 120U});
}

static inline media_sim_rig_t *
media_rig_create_fc1(uint16_t port, uint64_t delay_ns, uint64_t rate_bps) {
  return media_rig_create_opts(&(media_sim_opts_t){.port = port,
                                                   .fwd_delay_ns = delay_ns,
                                                   .rev_delay_ns = delay_ns,
                                                   .max_udp_payload = 1472U,
                                                   .group_delivery = true,
                                                   .group_rate_bps = rate_bps});
}

static inline void media_rig_attach_reorder(media_sim_rig_t *rig,
                                            qlinq_reorder_t *reorder,
                                            moq_track_id_t track) {
  rig->reorder = reorder;
  rig->reorder_track = track;
  rig->has_reorder_track = (reorder != NULL);
}

static inline void media_rig_subscribe_ex(media_sim_rig_t *rig,
                                          moq_track_id_t track,
                                          unsigned settle_ms) {
  size_t before = rig->ep[0].subscriptions;
  assert(transport_subscribe(rig->ep[1].transport, track));
  for (unsigned i = 0; i < 1000U && rig->ep[0].subscriptions <= before; i++)
    media_rig_step_ms_track(rig, 1, &track);
  assert(rig->ep[0].subscriptions == before + 1U);
  if (settle_ms > 0U)
    media_rig_step_ms_track(rig, settle_ms, &track);
}

static inline void media_rig_subscribe_group_members(media_sim_rig_t *rig,
                                                     moq_track_id_t track,
                                                     size_t members) {
  for (size_t m = 1U; m <= members; m++)
    assert(transport_subscribe(rig->ep[m].transport, track));
  transport_stats_t srv_st = {0};
  for (unsigned i = 0; i < 1000U; i++) {
    media_rig_step_ms(rig, 2);
    assert(transport_get_stats(rig->ep[0].transport, &srv_st));
    if (rig->ep[0].subscriptions >= members &&
        srv_st.ep.active_group_flows == 1U &&
        srv_st.ep.active_group_members == members)
      break;
  }
  assert(srv_st.ep.active_group_flows == 1U &&
         srv_st.ep.active_group_members == members);
}

static inline void media_rig_subscribe_fc1(media_sim_rig_t *rig,
                                           moq_track_id_t track) {
  media_rig_subscribe_group_members(rig, track, 1U);
}

static inline void media_rig_clear_deliveries(media_sim_rig_t *rig) {
  for (size_t i = 0; i < rig->delivered_count && i < MEDIA_COPY_RECORDS; i++) {
    free(rig->delivered_copy[i]);
    rig->delivered_copy[i] = NULL;
  }
  rig->delivered_count = 0;
}

static inline size_t media_count_delivered_id(const media_sim_rig_t *rig,
                                              uint64_t gid, uint64_t oid) {
  size_t hits = 0;
  for (size_t i = 0; rig && i < rig->delivered_count; i++)
    hits += (rig->delivered_gids[i] == gid && rig->delivered_oids[i] == oid);
  return hits;
}

static inline void media_assert_delivered(const media_sim_rig_t *rig,
                                          size_t idx, const void *expected,
                                          size_t expected_len) {
  assert(rig && idx < rig->delivered_count);
  assert(rig->delivered_sizes[idx] == expected_len);
  if (expected_len > 0U)
    assert(memcmp(rig->delivered_copy[idx], expected, expected_len) == 0);
}

static inline void media_rig_destroy(media_sim_rig_t *rig) {
  if (!rig)
    return;
  media_rig_clear_deliveries(rig);
  free(rig->client2_last_copy);
  if (rig->use_reorder)
    qlinq_reorder_destroy(&rig->reorder_storage);
  for (size_t i = rig->node_count; i > 0U; i--)
    transport_destroy(rig->ep[i - 1U].transport);
  free(rig);
}

static inline void media_fill_pattern(uint8_t *buf, size_t len, uint32_t id) {
  assert(len >= 4U);
  media_write_be32(buf, id);
  for (size_t i = 4; i < len; i++)
    buf[i] = (uint8_t)((i * 31U + id * 17U) & 0xffU);
}

static inline moq_object_t media_make_obj(moq_track_id_t track, uint64_t gid,
                                          uint64_t oid, const uint8_t *data,
                                          size_t size,
                                          qlinq_deadline_mode_t mode,
                                          uint64_t budget_us) {
  return (moq_object_t){.track_id = track,
                        .group_id = gid,
                        .object_id = oid,
                        .data = data,
                        .size = size,
                        .deadline_mode = mode,
                        .deadline_budget_us = budget_us};
}

static inline void media_pub(transport_t *tx, moq_track_id_t track,
                             uint64_t gid, uint64_t oid, const uint8_t *data,
                             size_t size, qlinq_deadline_mode_t mode,
                             uint64_t budget_us) {
  moq_object_t obj =
      media_make_obj(track, gid, oid, data, size, mode, budget_us);
  assert(transport_publish(tx, &obj));
}

static inline qlinq_send_result_t
media_pub_ex(transport_t *tx, moq_track_id_t track, uint64_t gid, uint64_t oid,
             const uint8_t *data, size_t size, qlinq_deadline_mode_t mode,
             uint64_t budget_us) {
  moq_object_t obj =
      media_make_obj(track, gid, oid, data, size, mode, budget_us);
  return transport_publish_ex(tx, &obj);
}

static inline qlinq_send_result_t
media_publish_stamped(media_sim_rig_t *rig, moq_track_id_t track,
                      uint32_t track_tag, uint64_t gid, uint32_t seq,
                      size_t payload_len, bool is_kf, uint8_t prio,
                      uint64_t budget_us) {
  assert(payload_len >= MEDIA_STAMP_HDR_SIZE && payload_len <= 262144U);
  uint8_t *buf = malloc(payload_len);
  assert(buf != NULL);
  media_stamp_payload_track(buf, payload_len, track_tag, seq, rig->net.now_ns,
                            budget_us * MEDIA_US);
  moq_object_t obj = media_make_obj(
      track, gid, seq, buf, payload_len,
      budget_us != 0U ? QLINQ_DEADLINE_FINITE : QLINQ_DEADLINE_NONE, budget_us);
  obj.is_keyframe = is_kf;
  obj.priority = prio;
  qlinq_send_result_t res = transport_publish_ex(rig->ep[0].transport, &obj);
  free(buf);
  return res;
}

static inline void media_warm_owd(media_sim_rig_t *rig, moq_track_id_t track,
                                  const uint8_t *buf, size_t len,
                                  unsigned step_ms, bool flush) {
  media_pub(rig->ep[0].transport, track, 0U, 0U, buf, len, QLINQ_DEADLINE_NONE,
            0U);
  if (flush)
    assert(transport_publish_flush(rig->ep[0].transport));
  media_rig_step_ms(rig, step_ms);
  assert(rig->delivered_count == 1U);
  media_rig_clear_deliveries(rig);
}

static inline void media_set_policy_pair(media_sim_rig_t *rig,
                                         const qlinq_repair_policy_t *pol) {
  for (size_t i = 0; i < rig->node_count; i++)
    assert(transport_set_repair_policy(rig->ep[i].transport, pol));
}

static inline void media_warm_multipath_probes(media_sim_rig_t *rig,
                                               size_t path_count,
                                               unsigned rounds,
                                               unsigned step_ms) {
  for (unsigned r = 0; r < rounds; r++) {
    for (size_t p = 0; p < path_count; p++)
      (void)quicly_request_path_probe(rig->ep[0].conn->quic, p);
    media_rig_step_ms(rig, step_ms);
  }
}

static inline void media_encode_fec_dgram(uint8_t *buf, size_t total_len,
                                          uint8_t alias, uint64_t gid,
                                          uint64_t oid, uint16_t sym_idx,
                                          uint16_t k, bool is_kf, uint8_t prio,
                                          uint64_t origin_ns,
                                          uint64_t budget_us) {
  assert(total_len >= QLINQ_WIRE_FEC_HEADER_SIZE);
  uint16_t pay_len = (uint16_t)(total_len - QLINQ_WIRE_FEC_HEADER_SIZE);
  memset(buf, 0x5a, total_len);
  qlinq_wire_fec_header_t h = {.alias = alias,
                               .flags = QLINQ_WIRE_FEC_FLAG_EOB,
                               .group_id = gid,
                               .object_id = oid,
                               .symbol_index = sym_idx,
                               .total_symbols = k,
                               .data_symbols = k,
                               .symbol_size = pay_len,
                               .original_size = pay_len,
                               .wire_payload_size = pay_len,
                               .is_keyframe = is_kf,
                               .priority = prio,
                               .send_time_ns = origin_ns,
                               .origin_time_ns = origin_ns,
                               .remaining_budget_us = budget_us};
  assert(qlinq_wire_encode_fec_header(buf, total_len, &h) == QLINQ_WIRE_OK);
}

static inline void media_inject_framed_symbol(
    transport_conn_t *conn, uint8_t alias, uint64_t group_id,
    uint64_t object_id, uint16_t sym_idx, uint16_t data_syms,
    uint16_t total_syms, uint16_t sym_size, bool open_block, bool eob,
    uint8_t kind, const uint8_t *rec, uint16_t rec_len) {
  uint8_t pkt[QLINQ_WIRE_FEC_HEADER_SIZE + 512] = {0};
  assert(sym_size <= 512U);
  size_t hlen = 0;
  qlinq_wire_symbol_frame_t sf = {.kind = kind, .content_len = rec_len};
  assert(qlinq_wire_encode_symbol_frame(pkt + QLINQ_WIRE_FEC_HEADER_SIZE,
                                        sym_size, &sf, &hlen) == QLINQ_WIRE_OK);
  memcpy(pkt + QLINQ_WIRE_FEC_HEADER_SIZE + hlen, rec, rec_len);
  uint16_t wire_len = (uint16_t)(hlen + rec_len);
  qlinq_wire_fec_header_t hdr = {
      .alias = alias,
      .flags = (uint8_t)(QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                         (open_block ? QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK : 0U) |
                         (eob ? QLINQ_WIRE_FEC_FLAG_EOB : 0U)),
      .group_id = group_id,
      .object_id = object_id,
      .symbol_index = sym_idx,
      .total_symbols = open_block ? 0 : total_syms,
      .data_symbols = open_block ? 0 : data_syms,
      .symbol_size = sym_size,
      .original_size = open_block ? 0 : (uint32_t)(data_syms * sym_size),
      .wire_payload_size = wire_len};
  size_t tot = QLINQ_WIRE_FEC_HEADER_SIZE + wire_len;
  assert(qlinq_wire_encode_fec_header(pkt, tot, &hdr) == QLINQ_WIRE_OK);
  transport_protocol_receive_datagram(conn, ptls_iovec_init(pkt, tot), false);
}

static inline void media_inject_stream_nack(transport_conn_t *sconn,
                                            uint8_t alias, uint8_t reason,
                                            uint64_t gid, uint64_t oid,
                                            const uint16_t *missing,
                                            size_t missing_count) {
  uint8_t frame_buf[96];
  size_t nack_len = 0;
  assert(qlinq_wire_encode_nack(
             frame_buf + QLINQ_WIRE_FRAME_HEADER_SIZE,
             sizeof(frame_buf) - QLINQ_WIRE_FRAME_HEADER_SIZE, alias, reason,
             gid, oid, missing, missing_count, &nack_len) == QLINQ_WIRE_OK);
  assert(qlinq_wire_encode_frame_header(
             frame_buf, sizeof(frame_buf), QLINQ_WIRE_NACK, nack_len,
             TRANSPORT_WIRE_MAX_STREAM_PAYLOAD) == QLINQ_WIRE_OK);
  size_t total_flen = QLINQ_WIRE_FRAME_HEADER_SIZE + nack_len;
  size_t off = transport_stream_ingress_get(sconn->stream).len;
  size_t recvd = total_flen;
  uint64_t abs_off = sconn->stream->recvstate.data_off + off;
  assert(quicly_recvstate_update(&sconn->stream->recvstate, &abs_off, &recvd, 0,
                                 UINT64_MAX) == 0);
  sconn->stream->callbacks->on_receive(sconn->stream, off, frame_buf,
                                       total_flen);
}

static inline void media_fill_quic_queues(quicly_conn_t *quic,
                                          const uint8_t *pad_pkt,
                                          size_t pad_len,
                                          size_t leave_free_path0) {
  ptls_iovec_t iov = ptls_iovec_init(pad_pkt, pad_len);
  for (size_t qp = 0; qp < TRANSPORT_MAX_SEND_PATHS; qp++) {
    if (!quicly_is_path_available(quic, qp))
      continue;
    size_t pcap = quicly_get_max_datagram_frames_path(quic, qp);
    size_t keep = (qp == 0U) ? leave_free_path0 : 0U;
    while (quicly_get_num_datagram_frames_path(quic, qp) + keep < pcap)
      quicly_send_datagram_frames_path(quic, qp, &iov, 1);
  }
}

/* shared packet-filter contexts */
typedef struct {
  uint64_t seen_sym0_budget;
  size_t max_symbol_size_seen;
  uint16_t target_sym;
  bool drop_sym, drop_once, drop_parity;
  bool require_open_block, dropped;
} media_drop_sym_filter_t;

static inline bool media_filter_drop_sym(media_sim_rig_t *rig,
                                         const qlinq_wire_fec_header_t *hdr,
                                         ptls_iovec_t payload) {
  (void)payload;
  media_drop_sym_filter_t *ctx = rig->filter_ctx;
  if (hdr->symbol_size > ctx->max_symbol_size_seen)
    ctx->max_symbol_size_seen = hdr->symbol_size;
  bool is_parity = media_fec_is_parity(hdr);
  if (!is_parity && hdr->symbol_index == 0U)
    ctx->seen_sym0_budget = hdr->remaining_budget_us;
  if (ctx->drop_parity && is_parity)
    return false;
  if (ctx->drop_sym && !is_parity && (!ctx->drop_once || !ctx->dropped) &&
      (!ctx->require_open_block ||
       (hdr->flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0) &&
      hdr->symbol_index == ctx->target_sym) {
    ctx->dropped = true;
    return false;
  }
  return true;
}

typedef struct {
  uint64_t target_gid, target_oid;
  unsigned max_drops, dropped;
  bool active, match_group;
} media_drop_target_filter_t;

static inline bool media_filter_drop_target(media_sim_rig_t *rig,
                                            const qlinq_wire_fec_header_t *hdr,
                                            ptls_iovec_t payload) {
  (void)payload;
  media_drop_target_filter_t *ctx = rig->filter_ctx;
  if (!ctx || !ctx->active ||
      (ctx->match_group && hdr->group_id != ctx->target_gid) ||
      hdr->object_id != ctx->target_oid ||
      (ctx->max_drops != 0U && ctx->dropped >= ctx->max_drops))
    return true;
  ctx->dropped++;
  return false;
}

typedef struct {
  uint64_t target_gid, target_oid;
  media_saved_dgram_t held[32];
  size_t held_count;
  bool active, match_group, match_oid, parity_only;
} media_hold_dgrams_filter_t;

static inline bool media_filter_hold_dgrams(media_sim_rig_t *rig,
                                            const qlinq_wire_fec_header_t *hdr,
                                            ptls_iovec_t payload) {
  media_hold_dgrams_filter_t *ctx = rig->filter_ctx;
  if (!ctx || !ctx->active || (ctx->parity_only && !media_fec_is_parity(hdr)) ||
      (ctx->match_group && hdr->group_id != ctx->target_gid) ||
      (ctx->match_oid && hdr->object_id != ctx->target_oid))
    return true;
  assert(ctx->held_count < 32U && payload.len <= MEDIA_MAX_PKT);
  memcpy(ctx->held[ctx->held_count].bytes, payload.base, payload.len);
  ctx->held[ctx->held_count++].len = payload.len;
  return false;
}

static inline void media_replay_held_dgrams(transport_conn_t *conn,
                                            media_hold_dgrams_filter_t *ctx) {
  for (size_t i = 0; ctx && i < ctx->held_count; i++)
    transport_protocol_receive_datagram(
        conn, ptls_iovec_init(ctx->held[i].bytes, ctx->held[i].len), false);
  if (ctx)
    ctx->held_count = 0U;
}

typedef struct {
  uint64_t seen_oids[16], seen_budgets[16], seen_send_ns[16];
  size_t count;
} media_stage_obs_t;

static inline bool
media_filter_observe_staged(media_sim_rig_t *rig,
                            const qlinq_wire_fec_header_t *hdr,
                            ptls_iovec_t payload) {
  (void)payload;
  media_stage_obs_t *obs = rig->filter_ctx;
  if (obs->count < 16U) {
    obs->seen_oids[obs->count] = hdr->object_id;
    obs->seen_budgets[obs->count] = hdr->remaining_budget_us;
    obs->seen_send_ns[obs->count++] = hdr->send_time_ns;
  }
  return true;
}

#if QUICLY_HAVE_FLEXICAST
typedef media_sim_rig_t media_fc3_rig_t;

static inline media_fc3_rig_t *
media_fc3_create(uint16_t port, uint64_t delay_ns, bool native_multicast,
                 uint16_t mcast_port, bool zero_proactive_conf) {
  return media_rig_create_opts(
      &(media_sim_opts_t){.port = port,
                          .num_clients = 2U,
                          .fwd_delay_ns = delay_ns,
                          .rev_delay_ns = delay_ns,
                          .max_udp_payload = 1472U,
                          .group_delivery = true,
                          .native_multicast = native_multicast,
                          .mcast_port = mcast_port,
                          .zero_proactive_conf = zero_proactive_conf});
}

static inline void media_fc3_subscribe_both(media_fc3_rig_t *rig,
                                            moq_track_id_t track) {
  media_rig_subscribe_group_members(rig, track, 2U);
}

static inline media_fc3_rig_t *
media_fc3_setup_track(uint16_t port, uint64_t delay_ns, bool native_multicast,
                      uint16_t mcast_port, bool zero_proactive_conf,
                      moq_track_type_t type, uint8_t flags, const char *name,
                      moq_track_id_t *out_track) {
  media_fc3_rig_t *rig = media_fc3_create(port, delay_ns, native_multicast,
                                          mcast_port, zero_proactive_conf);
  *out_track = transport_test_track(type, flags, name);
  media_fc3_subscribe_both(rig, *out_track);
  return rig;
}

static inline void media_fc3_destroy(media_fc3_rig_t *rig) {
  media_rig_destroy(rig);
}
#endif

#endif
