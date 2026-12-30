#include "transport_internal.h"
#include "transport_recovery.h"

#include "fec.h"
#include "transport_policy_scheduler.h"
#include "transport_publish.h"
#include "transport_repair.h"
#include "transport_scheduler.h"
#include "transport_stream.h"
#include "transport_tracks.h"
#include "transport_tls.h"
#include "transport_wire.h"

#include "quicly/sendstate.h"
#include "quicly/streambuf.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t conn_rx_ingress_quic_path(const transport_conn_t *tconn) {
  if (!tconn || !tconn->quic || !tconn->active_rx_valid)
    return SIZE_MAX;
  if (tconn->active_rx_quic_path < TRANSPORT_MAX_QUIC_PATHS)
    return tconn->active_rx_quic_path;
  if (tconn->active_rx_local && tconn->active_rx_remote)
    return transport_path_find_by_addresses(tconn->quic, tconn->active_rx_local,
                                            tconn->active_rx_remote);
  return SIZE_MAX;
}

static void conn_rx_rtt_min_and_inflation(const transport_conn_t *tconn,
                                          size_t rx_quic_path,
                                          uint64_t *out_min_us,
                                          uint64_t *out_inf_ns) {
  uint64_t best_min = UINT64_MAX;
  uint64_t best_inf = UINT64_MAX;
  bool have_rx_inf = false;
  if (tconn && tconn->quic) {
    if (rx_quic_path < TRANSPORT_MAX_QUIC_PATHS) {
      quicly_path_stats_t ws;
      if (quicly_get_path_stats(tconn->quic, rx_quic_path, &ws) == 0 &&
          !ws.abandoned) {
        uint64_t m = transport_path_min_rtt_us(&ws);
        if (m > 0)
          best_min = m;
        best_inf = transport_path_rtt_inflation_ns(&ws);
        have_rx_inf = true;
      }
    }
    if (best_min == UINT64_MAX || (out_inf_ns && !have_rx_inf)) {
      for (size_t p = 0; p < TRANSPORT_MAX_SEND_PATHS; p++) {
        quicly_path_stats_t ps;
        if (!quicly_is_path_available(tconn->quic, p) ||
            quicly_get_path_stats(tconn->quic, p, &ps) != 0)
          continue;
        uint64_t m = transport_path_min_rtt_us(&ps);
        if (m > 0 && m < best_min)
          best_min = m;
        if (out_inf_ns && !have_rx_inf && m > 0) {
          uint64_t inf = transport_path_rtt_inflation_ns(&ps);
          if (inf < best_inf)
            best_inf = inf;
        }
      }
    }
  }
  if (out_min_us)
    *out_min_us = best_min == UINT64_MAX ? 0U : best_min;
  if (out_inf_ns)
    *out_inf_ns = best_inf == UINT64_MAX ? 0U : best_inf;
}

static bool receive_subscription_alive(transport_conn_t *conn, uint8_t alias,
                                       uint64_t generation) {
  if (!conn || !conn->quic ||
      quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
    return false;
  transport_subscription_state_t *st =
      transport_subscriptions_get_state(&conn->receive_subscriptions, alias);
  uint16_t entry = conn->receive_subscriptions.alias_entry[alias];
  return st && st->generation == generation && entry &&
         !conn->receive_subscriptions.entries[entry - 1U].pending_unsubscribe;
}

static bool framed_assembler_live(transport_conn_t *conn,
                                  const frame_assembler_t *asm_slot,
                                  uint8_t alias, uint64_t generation,
                                  uint64_t group_id, uint64_t object_id) {
  return receive_subscription_alive(conn, alias, generation) &&
         asm_slot->total_symbols != 0 && asm_slot->track_id == alias &&
         asm_slot->group_id == group_id && asm_slot->object_id == object_id;
}

static void emit_object_expired_event(transport_t *t, transport_conn_t *conn,
                                      const moq_track_id_t *track,
                                      uint64_t group_id, uint64_t object_id,
                                      uint16_t sym_index, uint16_t sym_span,
                                      uint16_t data_symbols,
                                      bool symbol_framed) {
  t->stats.ep.records_expired_at_playout++;
  transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT_EXPIRED,
                          .conn = conn,
                          .track_id = *track,
                          .block_symbol_index = sym_index,
                          .block_symbol_span = sym_span,
                          .block_data_symbols = data_symbols,
                          .block_symbol_framed = symbol_framed,
                          .object = {.track_id = *track,
                                     .group_id = group_id,
                                     .object_id = object_id}};
  transport_emit_event(t, &ev);
}

static void emit_object_record_event(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track,
    uint64_t group_id, uint64_t object_id, const uint8_t *data, size_t size,
    bool is_keyframe, uint8_t priority, uint16_t sym_index, uint16_t sym_span,
    uint16_t data_symbols, bool symbol_framed, bool has_deadline,
    uint64_t expires_ns, bool early_pass) {
  if (early_pass)
    t->stats.ep.early_records_delivered++;
  transport_event_t ev = {.type = TRANSPORT_EVENT_OBJECT,
                          .conn = conn,
                          .track_id = *track,
                          .block_symbol_index = sym_index,
                          .block_symbol_span = sym_span,
                          .block_data_symbols = data_symbols,
                          .block_symbol_framed = symbol_framed,
                          .has_playout_deadline = has_deadline,
                          .playout_expires_ns = expires_ns,
                          .object = {.track_id = *track,
                                     .group_id = group_id,
                                     .object_id = object_id,
                                     .data = data,
                                     .size = size,
                                     .is_keyframe = is_keyframe,
                                     .priority = priority}};
  transport_emit_event(t, &ev);
}

static void emit_fec_record_or_expired(
    transport_t *t, transport_conn_t *conn, const moq_track_id_t *track,
    uint64_t group_id, uint64_t object_id, const uint8_t *data, size_t size,
    bool is_keyframe, uint8_t priority, uint16_t sym_index, uint16_t sym_span,
    uint16_t data_symbols, bool symbol_framed, bool has_deadline,
    uint64_t expires_ns, bool early_pass) {
  if (has_deadline && transport_now_ns(t) >= expires_ns) {
    emit_object_expired_event(t, conn, track, group_id, object_id, sym_index,
                              sym_span, data_symbols, symbol_framed);
    return;
  }
  emit_object_record_event(t, conn, track, group_id, object_id, data, size,
                           is_keyframe, priority, sym_index, sym_span,
                           data_symbols, symbol_framed, has_deadline,
                           expires_ns, early_pass);
}

static bool decode_wire_playout_deadline(uint64_t wire_budget_us,
                                         uint64_t owd_deduct_us,
                                         uint64_t now_ns, bool *out_unlimited,
                                         uint64_t *out_expires_ns) {
  *out_unlimited = false;
  *out_expires_ns = 0U;
  if (wire_budget_us == QLINQ_WIRE_BUDGET_NONE)
    return false;
  if (wire_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE) {
    *out_unlimited = true;
    return true;
  }
  if (wire_budget_us == QLINQ_WIRE_BUDGET_EXPIRED ||
      wire_budget_us <= owd_deduct_us) {
    *out_expires_ns = 1U;
    return true;
  }
  uint64_t rem_us = wire_budget_us - owd_deduct_us;
  uint64_t rem_ns = rem_us > UINT64_MAX / UINT64_C(1000)
                        ? UINT64_MAX
                        : rem_us * UINT64_C(1000);
  *out_expires_ns = now_ns > UINT64_MAX - rem_ns ? UINT64_MAX : now_ns + rem_ns;
  return true;
}

static uint64_t symbol_origin_elapsed_ns(uint64_t origin_time_ns,
                                         uint64_t send_time_ns,
                                         uint64_t owd_deduct_us) {
  uint64_t tx_res_ns = origin_time_ns != 0 && send_time_ns > origin_time_ns
                           ? send_time_ns - origin_time_ns
                           : 0U;
  uint64_t owd_ns = owd_deduct_us > UINT64_MAX / UINT64_C(1000)
                        ? UINT64_MAX
                        : owd_deduct_us * UINT64_C(1000);
  return tx_res_ns > UINT64_MAX - owd_ns ? UINT64_MAX : tx_res_ns + owd_ns;
}

static bool ensure_delivery_buffer(transport_t *t, size_t needed) {
  if (needed <= t->delivery_buffer_capacity)
    return true;
  size_t next_cap =
      t->delivery_buffer_capacity ? t->delivery_buffer_capacity : 4096U;
  while (next_cap < needed) {
    if (next_cap > SIZE_MAX / 2U) {
      next_cap = needed;
      break;
    }
    next_cap *= 2U;
  }
  uint8_t *grown = realloc(t->delivery_buffer, next_cap);
  if (!grown)
    return false;
  t->delivery_buffer = grown;
  t->delivery_buffer_capacity = next_cap;
  return true;
}

static bool completed_frame_contains(const transport_conn_t *conn,
                                     uint8_t alias, uint64_t generation,
                                     uint64_t group_id, uint64_t frame_id) {
  if (!conn->receive)
    return false;
  for (size_t i = 0; i < 64U; i++) {
    if (conn->receive->completed_frames[i].active &&
        conn->receive->completed_frames[i].alias == alias &&
        conn->receive->completed_frames[i].generation == generation &&
        conn->receive->completed_frames[i].group_id == group_id &&
        conn->receive->completed_frames[i].frame_id == frame_id)
      return true;
  }
  return false;
}

static void completed_frame_remember(transport_conn_t *conn, uint8_t alias,
                                     uint64_t generation, uint64_t group_id,
                                     uint64_t frame_id) {
  if (!conn->receive)
    return;
  size_t idx = conn->receive->completed_frame_cursor % 64U;
  conn->receive->completed_frame_cursor = (idx + 1U) % 64U;
  conn->receive->completed_frames[idx].active = true;
  conn->receive->completed_frames[idx].alias = alias;
  conn->receive->completed_frames[idx].generation = generation;
  conn->receive->completed_frames[idx].group_id = group_id;
  conn->receive->completed_frames[idx].frame_id = frame_id;
}

static void emit_subblock_lost(transport_t *t, transport_conn_t *conn,
                               const moq_track_id_t *track, uint64_t group,
                               uint64_t frame) {
  transport_event_t event = {
      .type = TRANSPORT_EVENT_OBJECT_LOST,
      .conn = conn,
      .track_id = *track,
      .loss_terminal = true,
      .object = {.track_id = *track, .group_id = group, .object_id = frame}};
  t->stats.ep.fec_objects_lost++;
  transport_emit_event(t, &event);
}

void transport_clear_subblock_frame(transport_t *t, transport_conn_t *conn,
                                    size_t slot) {
  if (!conn->receive)
    return;
  t->assembler_memory_bytes -= conn->receive->subblock_frames[slot].total_bytes;
  for (size_t j = 0; j < QLINQ_MAX_SUBBLOCKS_PER_FRAME; j++)
    free(conn->receive->subblock_frames[slot].slices[j]);
  memset(&conn->receive->subblock_frames[slot], 0,
         sizeof(conn->receive->subblock_frames[slot]));
}

int64_t transport_subblock_deadline(const transport_conn_t *conn) {
  int64_t due = INT64_MAX;
  if (!conn->receive)
    return due;
  for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
    if (!conn->receive->subblock_frames[i].active)
      continue;
    int64_t last = conn->receive->subblock_frames[i].last_activity_ms;
    int64_t timeout = conn->transport->fec_assembler_timeout_ms;
    int64_t expires = last > INT64_MAX - timeout ? INT64_MAX : last + timeout;
    if (conn->receive->subblock_frames[i].has_playout_deadline) {
      uint64_t ns = conn->receive->subblock_frames[i].playout_expires_ns;
      uint64_t ms = ns / UINT64_C(1000000) + (ns % UINT64_C(1000000) != 0);
      if (ms < (uint64_t)expires)
        expires = (int64_t)ms;
    }
    if (expires < due)
      due = expires;
  }
  return due;
}

void transport_expire_subblock_frames(transport_t *t, transport_conn_t *conn,
                                      int64_t now) {
  if (!conn->receive)
    return;
  for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
    if (!conn->receive->subblock_frames[i].active)
      continue;
    if (now - conn->receive->subblock_frames[i].last_activity_ms <
            t->fec_assembler_timeout_ms &&
        (!conn->receive->subblock_frames[i].has_playout_deadline ||
         transport_now_ns(t) <
             conn->receive->subblock_frames[i].playout_expires_ns))
      continue;
    completed_frame_remember(conn, conn->receive->subblock_frames[i].alias,
                             conn->receive->subblock_frames[i].generation,
                             conn->receive->subblock_frames[i].group_id,
                             conn->receive->subblock_frames[i].frame_id);
    moq_track_id_t track;
    uint8_t alias = conn->receive->subblock_frames[i].alias;
    uint64_t group = conn->receive->subblock_frames[i].group_id;
    uint64_t frame = conn->receive->subblock_frames[i].frame_id;
    bool mapped = transport_subscriptions_find_by_alias(
                      &conn->receive_subscriptions, alias, &track) == 0;
    transport_clear_subblock_frame(t, conn, i);
    if (mapped) {
      emit_subblock_lost(t, conn, &track, group, frame);
      if (!conn->receive || !conn->quic ||
          quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
        return;
    }
  }
}

static void deliver_subblock_slice(
    transport_t *t, transport_conn_t *tconn,
    const moq_track_id_t *resolved_track, uint8_t alias, uint64_t generation,
    uint64_t group_id, uint64_t frame_id, uint8_t sub_idx, uint8_t sub_cnt,
    uint8_t *slice_buf, size_t slice_len, bool is_keyframe, uint8_t priority,
    bool has_playout_deadline, uint64_t playout_expires_ns) {
  if (completed_frame_contains(tconn, alias, generation, group_id, frame_id)) {
    free(slice_buf);
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }
  size_t slot = SIZE_MAX;
  size_t lru = 0;
  for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++) {
    if (tconn->receive->subblock_frames[i].active &&
        tconn->receive->subblock_frames[i].alias == alias &&
        tconn->receive->subblock_frames[i].generation == generation &&
        tconn->receive->subblock_frames[i].group_id == group_id &&
        tconn->receive->subblock_frames[i].frame_id == frame_id) {
      slot = i;
      break;
    }
    if (slot == SIZE_MAX && !tconn->receive->subblock_frames[i].active)
      slot = i;
    if (tconn->receive->subblock_frames[i].active &&
        tconn->receive->subblock_frames[i].last_activity_ms <
            tconn->receive->subblock_frames[lru].last_activity_ms)
      lru = i;
  }
  if (slot == SIZE_MAX) {
    slot = lru;
    /* terminal eviction of stalled multi-subblock frame prevents duplicates */
    completed_frame_remember(tconn, tconn->receive->subblock_frames[slot].alias,
                             tconn->receive->subblock_frames[slot].generation,
                             tconn->receive->subblock_frames[slot].group_id,
                             tconn->receive->subblock_frames[slot].frame_id);
    transport_clear_subblock_frame(t, tconn, slot);
  }
  if (!tconn->receive->subblock_frames[slot].active) {
    tconn->receive->subblock_frames[slot].active = true;
    tconn->receive->subblock_frames[slot].alias = alias;
    tconn->receive->subblock_frames[slot].generation = generation;
    tconn->receive->subblock_frames[slot].group_id = group_id;
    tconn->receive->subblock_frames[slot].frame_id = frame_id;
    tconn->receive->subblock_frames[slot].subblock_count = sub_cnt;
    tconn->receive->subblock_frames[slot].priority = priority;
    tconn->receive->subblock_frames[slot].is_keyframe = is_keyframe;
    tconn->receive->subblock_frames[slot].has_playout_deadline =
        has_playout_deadline;
    tconn->receive->subblock_frames[slot].playout_expires_ns =
        playout_expires_ns;
  } else if (tconn->receive->subblock_frames[slot].subblock_count != sub_cnt) {
    free(slice_buf);
    t->stats.ep.malformed_datagrams++;
    tconn->malformed_datagrams++;
    return;
  } else if (has_playout_deadline &&
             (!tconn->receive->subblock_frames[slot].has_playout_deadline ||
              playout_expires_ns <
                  tconn->receive->subblock_frames[slot].playout_expires_ns)) {
    tconn->receive->subblock_frames[slot].has_playout_deadline = true;
    tconn->receive->subblock_frames[slot].playout_expires_ns =
        playout_expires_ns;
  }
  if (tconn->receive->subblock_frames[slot].slices[sub_idx] != NULL) {
    free(slice_buf);
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }
  if (slice_len > tconn->negotiated_limits.max_fec_record_bytes -
                      tconn->receive->subblock_frames[slot].total_bytes) {
    free(slice_buf);
    transport_clear_subblock_frame(t, tconn, slot);
    t->stats.ep.malformed_datagrams++;
    tconn->malformed_datagrams++;
    return;
  }
  t->assembler_memory_bytes += slice_len;
  if (t->assembler_memory_bytes > t->assembler_peak_memory_bytes)
    t->assembler_peak_memory_bytes = t->assembler_memory_bytes;
  tconn->receive->subblock_frames[slot].slices[sub_idx] = slice_buf;
  tconn->receive->subblock_frames[slot].slice_lens[sub_idx] = slice_len;
  tconn->receive->subblock_frames[slot].total_bytes += slice_len;
  tconn->receive->subblock_frames[slot].received_subblocks++;
  tconn->receive->subblock_frames[slot].last_activity_ms = transport_now_ms(t);
  if (is_keyframe)
    tconn->receive->subblock_frames[slot].is_keyframe = true;

  if (tconn->receive->subblock_frames[slot].received_subblocks < sub_cnt)
    return;

  size_t total_len = tconn->receive->subblock_frames[slot].total_bytes;
  if (total_len == 0 || !ensure_delivery_buffer(t, total_len)) {
    transport_clear_subblock_frame(t, tconn, slot);
    completed_frame_remember(tconn, alias, generation, group_id, frame_id);
    emit_subblock_lost(t, tconn, resolved_track, group_id, frame_id);
    return;
  }
  size_t off = 0;
  for (uint8_t j = 0; j < sub_cnt; j++) {
    size_t slen = tconn->receive->subblock_frames[slot].slice_lens[j];
    if (slen > 0)
      memcpy(t->delivery_buffer + off,
             tconn->receive->subblock_frames[slot].slices[j], slen);
    off += slen;
  }
  bool kf = tconn->receive->subblock_frames[slot].is_keyframe;
  uint8_t prio = tconn->receive->subblock_frames[slot].priority;
  bool sb_has_dl = tconn->receive->subblock_frames[slot].has_playout_deadline;
  uint64_t sb_exp_ns = tconn->receive->subblock_frames[slot].playout_expires_ns;
  transport_clear_subblock_frame(t, tconn, slot);
  completed_frame_remember(tconn, alias, generation, group_id, frame_id);

  emit_fec_record_or_expired(t, tconn, resolved_track, group_id, frame_id,
                             t->delivery_buffer, total_len, kf, prio, 0, 1U, 1U,
                             false, sb_has_dl, sb_exp_ns, false);
}

static void resolve_origin_budget_playout_ns(const frame_assembler_t *asm_slot,
                                             uint64_t origin_budget_us,
                                             bool fallback_has_deadline,
                                             uint64_t fallback_expires_ns,
                                             bool *out_has_deadline,
                                             uint64_t *out_expires_ns) {
  if (origin_budget_us == QLINQ_WIRE_BUDGET_EXPLICIT_NONE) {
    *out_has_deadline = false;
    *out_expires_ns = 0U;
    return;
  }
  if (origin_budget_us == QLINQ_WIRE_BUDGET_NONE) {
    *out_has_deadline = fallback_has_deadline;
    *out_expires_ns = fallback_has_deadline ? fallback_expires_ns : 0U;
    return;
  }
  *out_has_deadline = true;
  if (origin_budget_us == QLINQ_WIRE_BUDGET_EXPIRED) {
    *out_expires_ns = 1U;
    return;
  }
  uint64_t budget_ns = origin_budget_us > UINT64_MAX / UINT64_C(1000)
                           ? UINT64_MAX
                           : origin_budget_us * UINT64_C(1000);
  if (budget_ns <= asm_slot->origin_elapsed_ns) {
    *out_expires_ns = 1U;
    return;
  }
  uint64_t rem_ns = budget_ns - asm_slot->origin_elapsed_ns;
  *out_expires_ns = asm_slot->first_symbol_time_ns > UINT64_MAX - rem_ns
                        ? UINT64_MAX
                        : asm_slot->first_symbol_time_ns + rem_ns;
}

static void resolve_symbol_playout_ns(const frame_assembler_t *asm_slot,
                                      uint64_t sym_budget_us,
                                      bool *out_has_deadline,
                                      uint64_t *out_expires_ns) {
  resolve_origin_budget_playout_ns(
      asm_slot, sym_budget_us, asm_slot->has_playout_deadline,
      asm_slot->playout_expires_ns, out_has_deadline, out_expires_ns);
}

typedef enum {
  FEC_SCAN_MALFORMED,
  FEC_SCAN_OK,
  FEC_SCAN_RETRY
} fec_scan_result_t;

static fec_scan_result_t scan_and_deliver_framed_symbols(
    transport_t *t, transport_conn_t *tconn, frame_assembler_t *asm_slot,
    const moq_track_id_t *resolved_track, uint8_t alias, uint64_t generation,
    bool early_pass) {
  uint64_t group_id = asm_slot->group_id;
  uint64_t object_id = asm_slot->object_id;
  uint16_t scan_limit =
      asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;

  /* check if this block is a sub-block of a multi-subblock frame */
  for (uint16_t s = 0; s < scan_limit; s++) {
    if (!asm_slot->received_mask[s])
      continue;
    qlinq_wire_symbol_frame_t probe;
    if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[s],
                                       asm_slot->symbol_size, &probe, NULL,
                                       NULL) != QLINQ_WIRE_OK)
      return FEC_SCAN_MALFORMED;
    if (probe.subblock) {
      if (early_pass || !asm_slot->k_known)
        return FEC_SCAN_OK;
      size_t total_slice = 0;
      for (uint16_t j = 0; j < asm_slot->data_symbols; j++) {
        qlinq_wire_symbol_frame_t sf;
        if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[j],
                                           asm_slot->symbol_size, &sf, NULL,
                                           NULL) != QLINQ_WIRE_OK ||
            !sf.subblock || sf.frame_id != probe.frame_id ||
            sf.subblock_index != probe.subblock_index ||
            sf.subblock_count != probe.subblock_count)
          return FEC_SCAN_MALFORMED;
        total_slice += sf.content_len;
      }
      if (total_slice == 0 ||
          total_slice > tconn->negotiated_limits.max_fec_record_bytes)
        return FEC_SCAN_MALFORMED;
      if (!transport_make_receive_room(t, asm_slot, total_slice))
        return FEC_SCAN_RETRY;
      uint8_t *slice_buf = malloc(total_slice);
      if (!slice_buf)
        return FEC_SCAN_RETRY;
      size_t off = 0;
      for (uint16_t j = 0; j < asm_slot->data_symbols; j++) {
        qlinq_wire_symbol_frame_t sf;
        const uint8_t *content = NULL;
        (void)qlinq_wire_decode_symbol_frame(
            asm_slot->buffers[j], asm_slot->symbol_size, &sf, &content, NULL);
        if (sf.content_len > 0)
          memcpy(slice_buf + off, content, sf.content_len);
        off += sf.content_len;
        asm_slot->delivered_mask[j] = true;
      }
      bool kf = asm_slot->is_keyframe;
      uint8_t prio = asm_slot->priority;
      bool sb_dl = false;
      uint64_t sb_exp = 0;
      resolve_symbol_playout_ns(asm_slot, probe.budget_delta_us, &sb_dl,
                                &sb_exp);
      transport_reset_assembler(t, asm_slot);
      deliver_subblock_slice(t, tconn, resolved_track, alias, generation,
                             group_id, probe.frame_id, probe.subblock_index,
                             probe.subblock_count, slice_buf, total_slice, kf,
                             prio, sb_dl, sb_exp);
      return FEC_SCAN_OK;
    }
    break;
  }

  uint16_t s = 0;
  while (s < scan_limit) {
    if (!asm_slot->received_mask[s] || asm_slot->delivered_mask[s]) {
      s++;
      continue;
    }
    qlinq_wire_symbol_frame_t sf;
    const uint8_t *content = NULL;
    if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[s],
                                       asm_slot->symbol_size, &sf, &content,
                                       NULL) != QLINQ_WIRE_OK ||
        sf.subblock)
      return FEC_SCAN_MALFORMED;

    if (sf.kind == QLINQ_WIRE_SYM_WHOLE) {
      if (sf.content_len == 0 ||
          sf.content_len > tconn->negotiated_limits.max_fec_record_bytes)
        return FEC_SCAN_MALFORMED;
      bool sym_has_dl = false;
      uint64_t sym_exp_ns = 0;
      resolve_symbol_playout_ns(asm_slot, sf.budget_delta_us, &sym_has_dl,
                                &sym_exp_ns);
      bool expired = sym_has_dl && transport_now_ns(t) >= sym_exp_ns;
      if (!expired) {
        if (!ensure_delivery_buffer(t, sf.content_len))
          return FEC_SCAN_RETRY;
        memcpy(t->delivery_buffer, content, sf.content_len);
      }
      asm_slot->delivered_mask[s] = true;
      uint16_t known_k = asm_slot->k_known ? asm_slot->data_symbols : 0;
      if (expired) {
        emit_object_expired_event(t, tconn, resolved_track, group_id, object_id,
                                  s, 1U, known_k, true);
      } else {
        emit_object_record_event(
            t, tconn, resolved_track, group_id, object_id, t->delivery_buffer,
            sf.content_len, asm_slot->is_keyframe, asm_slot->priority, s, 1U,
            known_k, true, sym_has_dl, sym_exp_ns, early_pass);
      }
      if (!framed_assembler_live(tconn, asm_slot, alias, generation, group_id,
                                 object_id))
        return FEC_SCAN_OK;
      scan_limit =
          asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;
      s++;
      continue;
    }

    if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
      if (sf.content_len < QLINQ_WIRE_SUBRECORD_HEADER_SIZE ||
          sf.content_len > QLINQ_FEC_MAX_SYMBOL_SIZE)
        return FEC_SCAN_MALFORMED;
      qlinq_wire_cursor_t check = {content, sf.content_len};
      uint64_t expires[QLINQ_MAX_COALESCED_SUBRECORDS];
      bool has_deadline[QLINQ_MAX_COALESCED_SUBRECORDS];
      size_t sub_count = 0;
      while (check.remaining != 0) {
        const uint8_t *rec = NULL;
        size_t rlen = 0;
        uint64_t sdelta = 0;
        if (!qlinq_wire_next_subrecord(&check, &rec, &rlen, &sdelta) ||
            rlen == 0 || rlen > tconn->negotiated_limits.max_fec_record_bytes ||
            sub_count >= QLINQ_MAX_COALESCED_SUBRECORDS)
          return FEC_SCAN_MALFORMED;
        resolve_symbol_playout_ns(asm_slot, sdelta, &has_deadline[sub_count],
                                  &expires[sub_count]);
        sub_count++;
      }
      if (sub_count == 0)
        return FEC_SCAN_MALFORMED;
      /* the application can reenter receive and recycle the assembler */
      uint8_t multi_copy[QLINQ_FEC_MAX_SYMBOL_SIZE];
      memcpy(multi_copy, content, sf.content_len);
      asm_slot->delivered_mask[s] = true;
      uint16_t known_k = asm_slot->k_known ? asm_slot->data_symbols : 0;
      bool kf = asm_slot->is_keyframe;
      uint8_t prio = asm_slot->priority;
      qlinq_wire_cursor_t cur = {multi_copy, sf.content_len};
      for (size_t idx = 0; idx < sub_count; idx++) {
        const uint8_t *rec = NULL;
        size_t rlen = 0;
        (void)qlinq_wire_next_subrecord(&cur, &rec, &rlen, NULL);
        emit_fec_record_or_expired(
            t, tconn, resolved_track, group_id, object_id, rec, rlen, kf, prio,
            s, idx + 1U == sub_count ? 1U : 0U, known_k, true,
            has_deadline[idx], expires[idx], early_pass);
        if (!receive_subscription_alive(tconn, alias, generation))
          return FEC_SCAN_OK;
      }
      if (!framed_assembler_live(tconn, asm_slot, alias, generation, group_id,
                                 object_id))
        return FEC_SCAN_OK;
      scan_limit =
          asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;
      s++;
      continue;
    }

    if (sf.kind == QLINQ_WIRE_SYM_FRAG_START) {
      if (sf.content_len == 0)
        return FEC_SCAN_MALFORMED;
      size_t total_frag = sf.content_len;
      uint16_t end_s = 0;
      bool found_end = false;
      bool missing_mid = false;
      for (uint16_t e = (uint16_t)(s + 1U); e < scan_limit; e++) {
        if (!asm_slot->received_mask[e]) {
          missing_mid = true;
          s = (uint16_t)(e + 1U);
          break;
        }
        qlinq_wire_symbol_frame_t sfe;
        if (qlinq_wire_decode_symbol_frame(asm_slot->buffers[e],
                                           asm_slot->symbol_size, &sfe, NULL,
                                           NULL) != QLINQ_WIRE_OK ||
            sfe.subblock || sfe.content_len == 0 ||
            (sfe.kind != QLINQ_WIRE_SYM_FRAG_CONT &&
             sfe.kind != QLINQ_WIRE_SYM_FRAG_END))
          return FEC_SCAN_MALFORMED;
        if (sfe.content_len >
            tconn->negotiated_limits.max_fec_record_bytes - total_frag)
          return FEC_SCAN_MALFORMED;
        total_frag += sfe.content_len;
        if (sfe.kind == QLINQ_WIRE_SYM_FRAG_END) {
          end_s = e;
          found_end = true;
          break;
        }
      }
      if (missing_mid)
        continue;
      if (!found_end) {
        if (!early_pass && asm_slot->k_known)
          return FEC_SCAN_MALFORMED;
        break;
      }
      bool frag_has_dl = false;
      uint64_t frag_exp_ns = 0;
      resolve_symbol_playout_ns(asm_slot, sf.budget_delta_us, &frag_has_dl,
                                &frag_exp_ns);
      bool expired = frag_has_dl && transport_now_ns(t) >= frag_exp_ns;
      if (!expired) {
        if (!ensure_delivery_buffer(t, total_frag))
          return FEC_SCAN_RETRY;
        size_t off = 0;
        for (uint16_t j = s; j <= end_s; j++) {
          qlinq_wire_symbol_frame_t sfj;
          const uint8_t *cj = NULL;
          (void)qlinq_wire_decode_symbol_frame(
              asm_slot->buffers[j], asm_slot->symbol_size, &sfj, &cj, NULL);
          memcpy(t->delivery_buffer + off, cj, sfj.content_len);
          off += sfj.content_len;
        }
      }
      for (uint16_t j = s; j <= end_s; j++)
        asm_slot->delivered_mask[j] = true;
      uint16_t span = (uint16_t)(end_s - s + 1U);
      uint16_t known_k = asm_slot->k_known ? asm_slot->data_symbols : 0;
      if (expired) {
        emit_object_expired_event(t, tconn, resolved_track, group_id, object_id,
                                  s, span, known_k, true);
      } else {
        emit_object_record_event(
            t, tconn, resolved_track, group_id, object_id, t->delivery_buffer,
            total_frag, asm_slot->is_keyframe, asm_slot->priority, s, span,
            known_k, true, frag_has_dl, frag_exp_ns, early_pass);
      }
      if (!framed_assembler_live(tconn, asm_slot, alias, generation, group_id,
                                 object_id))
        return FEC_SCAN_OK;
      scan_limit =
          asm_slot->k_known ? asm_slot->data_symbols : asm_slot->total_symbols;
      s = (uint16_t)(end_s + 1U);
      continue;
    }

    /* FRAG_CONT or FRAG_END waiting for an earlier missing FRAG_START */
    if (!early_pass && asm_slot->k_known)
      return FEC_SCAN_MALFORMED;
    s++;
  }
  return FEC_SCAN_OK;
}

static inline void assembler_open_gap(frame_assembler_t *asm_slot,
                                      int64_t now_ms, uint64_t now_ns,
                                      uint64_t send_ns, size_t rx_path,
                                      bool forced) {
  if (forced)
    asm_slot->gap_forced = true;
  if (!asm_slot->gap_opened) {
    asm_slot->gap_opened = true;
    asm_slot->gap_opened_at_ms = now_ms;
    asm_slot->gap_opened_at_ns = now_ns;
    asm_slot->gap_opened_send_ns = send_ns;
    asm_slot->gap_opened_path =
        rx_path < TRANSPORT_MAX_QUIC_PATHS ? (uint8_t)rx_path : UINT8_MAX;
  }
}

static void record_fec_object_completed(transport_t *t, bool got_all_data,
                                        int64_t first_symbol_time_ms) {
  int64_t completed_ms = transport_now_ms(t);
  uint64_t elapsed_ms = completed_ms > first_symbol_time_ms
                            ? (uint64_t)(completed_ms - first_symbol_time_ms)
                            : 0;
  t->stats.ep.fec_assembly_ms_total += elapsed_ms;
  if (elapsed_ms > t->stats.ep.fec_assembly_ms_max)
    t->stats.ep.fec_assembly_ms_max = elapsed_ms;
  t->stats.ep.fec_objects_recovered++;
  if (!got_all_data)
    t->stats.ep.fec_objects_decoded++;
}

/* attempt block completion once final K is known and >= K symbols exist */
static bool try_complete_assembler(transport_t *t, transport_conn_t *tconn,
                                   frame_assembler_t *asm_slot,
                                   const moq_track_id_t *resolved_track,
                                   uint8_t track_id, uint64_t generation,
                                   bool rateless, bool rateless_data,
                                   bool grouped) {
  if (!asm_slot || asm_slot->completion_dispatching ||
      asm_slot->total_symbols == 0 || !asm_slot->k_known ||
      asm_slot->data_symbols == 0 ||
      asm_slot->received_count < asm_slot->data_symbols)
    return true;

  asm_slot->delivery_retry_at_ms = 0;
  uint16_t data_symbols = asm_slot->data_symbols;
  uint16_t total_symbols = asm_slot->total_symbols;
  uint16_t symbol_size = asm_slot->symbol_size;
  uint32_t original_size = asm_slot->original_size;
  uint64_t group_id = asm_slot->group_id;
  uint64_t object_id = asm_slot->object_id;

  bool got_all_data = true;
  for (size_t i = 0; i < data_symbols; i++) {
    if (!asm_slot->received_mask[i]) {
      got_all_data = false;
      break;
    }
  }

  bool success = false;
  bool rank_deficient_rq = false;
  if (got_all_data) {
    success = true;
  } else {
    size_t parity_symbols = total_symbols - data_symbols;
    if (parity_symbols > 0) {
      fec_type_t fec_type = fec_select_type(rateless, total_symbols);
      fec_t *fec = transport_fec_cache_get(
          &t->fec_cache, fec_type, data_symbols, parity_symbols, symbol_size);
      if (fec) {
        for (size_t i = 0; i < total_symbols; i++)
          asm_slot->missing_mask[i] = !asm_slot->received_mask[i];
        fec_decode_status_t status =
            fec_decode_ex(fec, asm_slot->buffers, asm_slot->missing_mask);
        success = (status == FEC_DECODE_OK);
        rank_deficient_rq =
            (fec_type == FEC_RAPTORQ && status == FEC_DECODE_RANK_DEFICIENT);
        if (success) {
          for (size_t i = 0; i < data_symbols; i++)
            asm_slot->received_mask[i] = true;
          asm_slot->received_count = data_symbols;
          asm_slot->fec_decoded = true;
        }
      }
    }
  }

  if (!success) {
    if (rank_deficient_rq) {
      /* raptorq rank deficiency: request additional IR slack beyond received */
      uint16_t extra = asm_slot->received_count > data_symbols
                           ? (uint16_t)(asm_slot->received_count - data_symbols)
                           : 0U;
      uint16_t needed =
          extra < QLINQ_FEC_MAX_TOTAL_SYMBOLS - QLINQ_HARQ_IR_SLACK
              ? (uint16_t)(extra + QLINQ_HARQ_IR_SLACK)
              : QLINQ_FEC_MAX_TOTAL_SYMBOLS;
      if (needed > asm_slot->ir_slack)
        asm_slot->ir_slack = needed;
      assembler_open_gap(asm_slot, transport_now_ms(t), transport_now_ns(t), 0,
                         SIZE_MAX, true);
    }
    return true;
  }

  bool systematic = got_all_data && !asm_slot->fec_decoded;
  int64_t first_symbol_time_ms = asm_slot->first_symbol_time_ms;
  transport_subscription_state_t *sub_state = transport_subscriptions_get_state(
      &tconn->receive_subscriptions, track_id);
  if (asm_slot->symbol_framed) {
    asm_slot->completion_dispatching = true;
    fec_scan_result_t ok = scan_and_deliver_framed_symbols(
        t, tconn, asm_slot, resolved_track, track_id, generation, false);
    if (ok == FEC_SCAN_RETRY) {
      asm_slot->completion_dispatching = false;
      asm_slot->delivery_retry_at_ms = transport_now_ms(t) + 10;
      return true;
    }
    if (ok == FEC_SCAN_OK &&
        receive_subscription_alive(tconn, track_id, generation))
      transport_rx_history_mark_terminal(sub_state, group_id, object_id);
    if (framed_assembler_live(tconn, asm_slot, track_id, generation, group_id,
                              object_id)) {
      transport_reset_assembler(t, asm_slot);
    }
    if (ok == FEC_SCAN_MALFORMED)
      return false;
    if (receive_subscription_alive(tconn, track_id, generation))
      transport_rx_history_complete(tconn, track_id, rateless_data, group_id,
                                    object_id);
    record_fec_object_completed(t, systematic, first_symbol_time_ms);
    return true;
  }

  if (!ensure_delivery_buffer(t, original_size)) {
    asm_slot->delivery_retry_at_ms = transport_now_ms(t) + 10;
    return true;
  }
  uint8_t *full_data = t->delivery_buffer;
  size_t bytes_left = original_size;
  for (size_t i = 0; i < data_symbols; i++) {
    size_t chunk = (bytes_left < symbol_size) ? bytes_left : symbol_size;
    if (chunk > 0) {
      memcpy(full_data + i * symbol_size, asm_slot->buffers[i], chunk);
      bytes_left -= chunk;
    }
  }
  bool kf = asm_slot->is_keyframe;
  uint8_t completed_priority = asm_slot->priority;
  bool unframed_has_dl = asm_slot->has_playout_deadline;
  uint64_t unframed_exp_ns = asm_slot->playout_expires_ns;

  if (grouped) {
    qlinq_wire_cursor_t check = {full_data, original_size};
    size_t rec_count = 0;
    while (check.remaining != 0) {
      const uint8_t *rec = NULL;
      size_t rlen = 0;
      if (!qlinq_wire_next_record(&check, &rec, &rlen) || rlen == 0 ||
          rlen > tconn->negotiated_limits.max_fec_record_bytes) {
        transport_reset_assembler(t, asm_slot);
        return false;
      }
      rec_count++;
    }
    if (rec_count == 0) {
      transport_reset_assembler(t, asm_slot);
      return false;
    }
    uint8_t *owned_copy = NULL;
    const uint8_t *walk_buf = full_data;
    if (rec_count > 1U) {
      owned_copy = malloc(original_size);
      if (!owned_copy) {
        asm_slot->delivery_retry_at_ms = transport_now_ms(t) + 10;
        return true;
      }
      memcpy(owned_copy, full_data, original_size);
      walk_buf = owned_copy;
    }
    transport_rx_history_mark_terminal(sub_state, group_id, object_id);
    transport_reset_assembler(t, asm_slot);
    qlinq_wire_cursor_t cur = {walk_buf, original_size};
    for (size_t idx = 0; idx < rec_count; idx++) {
      const uint8_t *rec = NULL;
      size_t rlen = 0;
      (void)qlinq_wire_next_record(&cur, &rec, &rlen);
      emit_fec_record_or_expired(t, tconn, resolved_track, group_id, object_id,
                                 rec, rlen, kf, completed_priority, 0,
                                 (idx + 1U == rec_count) ? 1U : 0U, 1U, true,
                                 unframed_has_dl, unframed_exp_ns, false);
      if (!receive_subscription_alive(tconn, track_id, generation))
        break;
    }
    free(owned_copy);
    if (receive_subscription_alive(tconn, track_id, generation))
      transport_rx_history_complete(tconn, track_id, rateless_data, group_id,
                                    object_id);
    record_fec_object_completed(t, systematic, first_symbol_time_ms);
    return true;
  }

  transport_reset_assembler(t, asm_slot);
  transport_rx_history_complete(tconn, track_id, rateless_data, group_id,
                                object_id);
  record_fec_object_completed(t, systematic, first_symbol_time_ms);
  emit_fec_record_or_expired(t, tconn, resolved_track, group_id, object_id,
                             full_data, original_size, kf, completed_priority,
                             0, 1U, 1U, false, unframed_has_dl, unframed_exp_ns,
                             false);
  return true;
}

void transport_retry_pending_delivery(transport_t *t, transport_conn_t *conn,
                                      int64_t now) {
  for (size_t i = transport_next_assembler(conn, 0);
       i < t->limits.max_active_receive_objects_per_peer;
       i = transport_next_assembler(conn, i + 1)) {
    frame_assembler_t *slot = &conn->receive->assemblers[i];
    if (!slot->delivery_retry_at_ms || now < slot->delivery_retry_at_ms)
      continue;
    moq_track_id_t track;
    if (transport_subscriptions_find_by_alias(&conn->receive_subscriptions,
                                              slot->track_id, &track))
      continue;
    transport_subscription_state_t *state = transport_subscriptions_get_state(
        &conn->receive_subscriptions, slot->track_id);
    if (!state ||
        !receive_subscription_alive(conn, slot->track_id, state->generation))
      continue;
    transport_track_profile_t profile =
        transport_get_receive_track_profile(t, &track);
    if (!try_complete_assembler(t, conn, slot, &track, slot->track_id,
                                state->generation, profile.fec_rateless,
                                profile.checkpoint_recovery,
                                profile.grouped_records)) {
      t->stats.ep.malformed_datagrams++;
      conn->malformed_datagrams++;
    }
  }
}

bool transport_protocol_receive_block_frontier(transport_t *t,
                                               transport_conn_t *conn,
                                               ptls_iovec_t input) {
  qlinq_wire_block_frontier_t frontier;
  if (!conn->authenticated ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_BLOCK_FRONTIER) == 0 ||
      qlinq_wire_decode_block_frontier(input.base, input.len, &frontier) !=
          QLINQ_WIRE_OK)
    return transport_protocol_close_error(
        conn, "protocol error: invalid block frontier");

  moq_track_id_t resolved_track;
  if (transport_subscriptions_find_by_alias(
          &conn->receive_subscriptions, frontier.alias, &resolved_track) != 0) {
    if (transport_subscriptions_find_retired_by_alias(
            &conn->receive_subscriptions, frontier.alias, &resolved_track) ==
            0 &&
        (resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) == 0)
      return true;
    return transport_protocol_close_error(
        conn, "protocol error: unknown frontier alias");
  }
  if ((resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0)
    return transport_protocol_close_error(
        conn, "protocol error: frontier on reliable track");

  transport_subscriptions_confirm_peer_sync(&conn->receive_subscriptions,
                                            frontier.alias);
  transport_subscription_state_t *sub_state = transport_subscriptions_get_state(
      &conn->receive_subscriptions, frontier.alias);
  if (!sub_state)
    return true;
  if (!conn->receive) {
    conn->receive = calloc(1, sizeof(*conn->receive));
    if (!conn->receive) {
      t->stats.ep.resource_limit_errors++;
      return true;
    }
  }
  uint64_t generation = sub_state->generation;
  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, &resolved_track);
  bool rateless = profile.fec_rateless;
  bool rateless_data = profile.checkpoint_recovery;

  uint64_t f_now_ns = transport_now_ns(t);
  size_t f_rx_path = conn_rx_ingress_quic_path(conn);
  uint64_t f_rtt_min_us = 0;
  uint64_t f_rtt_inf_ns = 0;
  bool need_f_inf =
      frontier.send_time_ns != 0 && f_rx_path < TRANSPORT_MAX_QUIC_PATHS;
  conn_rx_rtt_min_and_inflation(conn, f_rx_path, &f_rtt_min_us,
                                need_f_inf ? &f_rtt_inf_ns : NULL);
  uint8_t f_owd_mode =
      profile.policy.enabled ? profile.policy.owd_deduction_mode : 0U;
  uint64_t f_owd_us = 0;
  if (need_f_inf) {
    f_owd_us = transport_rx_owd_filter_deduct_ex_us(
        &conn->rx_telemetry[f_rx_path].owd_filter, frontier.send_time_ns,
        f_now_ns, f_rtt_min_us, f_rtt_inf_ns, f_owd_mode, NULL);
  } else {
    int64_t f_min_delta = 0;
    bool f_delta_init = false;
    for (size_t p = 0; p < TRANSPORT_MAX_QUIC_PATHS; p++) {
      int64_t cand = 0;
      if (transport_owd_min_filter_current(&conn->rx_telemetry[p].owd_filter,
                                           f_now_ns, &cand) &&
          (!f_delta_init || cand < f_min_delta)) {
        f_min_delta = cand;
        f_delta_init = true;
      }
    }
    f_owd_us = frontier.send_time_ns != 0
                   ? transport_rx_owd_deduct_us(&f_min_delta, &f_delta_init,
                                                frontier.send_time_ns, f_now_ns,
                                                f_rtt_min_us, f_owd_mode, NULL)
                   : (f_owd_mode != 0 ? f_rtt_min_us : (f_rtt_min_us / 2U));
  }
  bool f_unlimited = false;
  uint64_t f_expires_ns = 0;
  bool f_has_dl_info =
      decode_wire_playout_deadline(frontier.remaining_budget_us, f_owd_us,
                                   f_now_ns, &f_unlimited, &f_expires_ns);

  if (!transport_rx_history_note_frontier(
          sub_state, frontier.group_id, frontier.object_id, frontier.final_k,
          frontier.group_end, f_has_dl_info, f_unlimited, f_expires_ns))
    return transport_protocol_close_error(
        conn, "protocol error: conflicting block frontier");

  if (transport_rx_history_is_terminal(sub_state, rateless_data,
                                       frontier.group_id, frontier.object_id))
    return true;

  frame_assembler_t *asm_slot = transport_find_assembler(
      conn, frontier.alias, frontier.group_id, frontier.object_id);
  if (asm_slot) {
    if (!asm_slot->symbol_framed ||
        (asm_slot->k_known && asm_slot->data_symbols != frontier.final_k))
      return transport_protocol_close_error(
          conn, "protocol error: conflicting block frontier");
    if (!asm_slot->k_known) {
      for (uint16_t s = frontier.final_k; s < asm_slot->total_symbols; s++) {
        if (asm_slot->received_mask[s])
          return transport_protocol_close_error(
              conn, "protocol error: block frontier below received source");
      }
      if (frontier.final_k > asm_slot->total_symbols) {
        if (!transport_grow_assembler(t, asm_slot, frontier.final_k,
                                      asm_slot->symbol_size))
          return true;
        asm_slot->total_symbols = frontier.final_k;
        (void)transport_rx_history_load_partial(
            sub_state, frontier.group_id, frontier.object_id,
            asm_slot->delivered_mask, asm_slot->capacity_symbols);
      }
      asm_slot->k_known = true;
      asm_slot->data_symbols = frontier.final_k;
    }
    if (f_has_dl_info && !asm_slot->playout_unlimited &&
        !asm_slot->has_playout_deadline) {
      asm_slot->playout_unlimited = f_unlimited;
      asm_slot->has_playout_deadline = !f_unlimited;
      asm_slot->playout_expires_ns = f_unlimited ? 0U : f_expires_ns;
    }
    if (!try_complete_assembler(t, conn, asm_slot, &resolved_track,
                                frontier.alias, generation, rateless,
                                rateless_data, profile.grouped_records)) {
      t->stats.ep.malformed_datagrams++;
      conn->malformed_datagrams++;
    }
    if (!receive_subscription_alive(conn, frontier.alias, generation))
      return true;
    sub_state = transport_subscriptions_get_state(&conn->receive_subscriptions,
                                                  frontier.alias);
    asm_slot = transport_find_assembler(conn, frontier.alias, frontier.group_id,
                                        frontier.object_id);
    if (asm_slot && asm_slot->total_symbols > 0 && asm_slot->k_known &&
        asm_slot->received_count < asm_slot->data_symbols)
      assembler_open_gap(asm_slot, transport_now_ms(t), f_now_ns,
                         frontier.send_time_ns, f_rx_path, true);
  }

  bool terminal_now = transport_rx_history_is_terminal(
      sub_state, rateless_data, frontier.group_id, frontier.object_id);
  if (!terminal_now && profile.reactive_repair) {
    if (rateless_data) {
      int64_t f_now_ms = transport_now_ms(t);
      transport_recovery_observe_frontier(&sub_state->object_gap, f_now_ms,
                                          frontier.group_id, frontier.object_id,
                                          asm_slot != NULL);
      transport_recovery_sync_gap_deadlines(sub_state);
      transport_recovery_refill_frontier_gaps(conn, frontier.alias, f_now_ms);
    } else if (!asm_slot) {
      /* defer whole-object NACK so in-flight datagrams can arrive first */
      transport_recovery_defer_frontier_nack(
          sub_state, transport_now_ms(t), frontier.group_id, frontier.object_id,
          f_has_dl_info, f_unlimited, f_expires_ns);
    } else {
      transport_recovery_cancel_frontier_nack(sub_state, frontier.group_id,
                                              frontier.object_id);
    }
  } else if (terminal_now) {
    transport_recovery_cancel_frontier_nack(sub_state, frontier.group_id,
                                            frontier.object_id);
  }
  return true;
}

static bool
grow_assembler_and_load_partial(transport_t *t, frame_assembler_t *asm_slot,
                                const transport_subscription_state_t *sub_state,
                                uint64_t group_id, uint64_t object_id,
                                uint16_t needed_symbols, uint16_t symbol_size,
                                bool grow_only_if_needed) {
  if ((!grow_only_if_needed || needed_symbols > asm_slot->capacity_symbols) &&
      !transport_grow_assembler(t, asm_slot, needed_symbols, symbol_size))
    return false;
  asm_slot->total_symbols = needed_symbols;
  if (asm_slot->symbol_framed)
    (void)transport_rx_history_load_partial(sub_state, group_id, object_id,
                                            asm_slot->delivered_mask,
                                            asm_slot->capacity_symbols);
  return true;
}

static bool receive_telemetry_datagram(transport_t *t, transport_conn_t *tconn,
                                       ptls_iovec_t payload,
                                       bool allow_telemetry) {
  if (!allow_telemetry)
    return true;
  qlinq_wire_telemetry_t telemetry;
  if (qlinq_wire_decode_telemetry(payload.base, payload.len, &telemetry) !=
      QLINQ_WIRE_OK)
    return false;
  uint64_t tel_now_ns = transport_now_ns(t);
  if (telemetry.recv_time_ns == 0) {
    size_t rx_p = conn_rx_ingress_quic_path(tconn);
    if (rx_p >= TRANSPORT_MAX_QUIC_PATHS)
      rx_p = telemetry.path_id;
    if (telemetry.send_time_ns > 0 && tel_now_ns >= telemetry.send_time_ns &&
        tel_now_ns - telemetry.send_time_ns < QLINQ_OWD_MIN_WINDOW_NS &&
        rx_p < TRANSPORT_MAX_QUIC_PATHS) {
      uint64_t sample_us =
          (tel_now_ns - telemetry.send_time_ns) / UINT64_C(1000);
      if (sample_us == 0)
        sample_us = 1U;
      transport_rx_path_telemetry_t *rx_tel = &tconn->rx_telemetry[rx_p];
      quicly_path_stats_t rx_ws;
      bool have_rx_ws =
          tconn->quic && quicly_get_path_stats(tconn->quic, rx_p, &rx_ws) == 0;
      rx_tel->true_rtt_us = transport_update_true_rtt_ewma(
          rx_tel->true_rtt_us, rx_tel->true_rtt_at_ns, sample_us, tel_now_ns,
          have_rx_ws ? &rx_ws : NULL);
      rx_tel->true_rtt_at_ns = tel_now_ns;
      if (have_rx_ws) {
        rx_tel->true_rtt_acked = rx_ws.acked;
        rx_tel->true_rtt_base_srtt_us = transport_path_smoothed_rtt_us(&rx_ws);
      }
    }
    return true;
  }
  /* the wire carries a QUIC path index, while scheduling state follows
   * physical sockets (which can be compacted after interface removal) */
  size_t pid = SIZE_MAX;
  size_t telemetry_path = telemetry.path_id;
  quicly_path_stats_t path;
  if (telemetry_path < TRANSPORT_MAX_SEND_PATHS &&
      quicly_get_path_stats(tconn->quic, telemetry_path, &path) == 0 &&
      quicly_is_path_available(tconn->quic, telemetry_path))
    pid = transport_socket_for_source(t, &path.local.sa);
  if (pid == SIZE_MAX)
    return true; /* delayed reply for a retired path */
  uint64_t s_ns = telemetry.send_time_ns, r_ns = telemetry.recv_time_ns;
  if (s_ns > INT64_MAX || r_ns > INT64_MAX)
    return false;
  transport_conn_path_t *physical =
      transport_conn_slot_for_native(tconn, pid, telemetry_path);
  if (physical->owd_initialized &&
      physical->telemetry_path == telemetry.path_id &&
      s_ns <= physical->last_telemetry_s_ns)
    return true; /* do not let reordered replies move a newer baseline */

  /* both operands are nonnegative signed values, so their difference fits;
   * subtract the baseline as unsigned to represent the full possible span */
  int64_t current = (int64_t)r_ns - (int64_t)s_ns;
  if (!physical->owd_initialized ||
      physical->telemetry_path != telemetry.path_id)
    memset(&physical->owd_filter, 0, sizeof(physical->owd_filter));
  uint64_t tx_rtt_inf_ns = transport_path_rtt_inflation_ns(&path);
  int64_t base_owd = transport_owd_min_filter_observe_ex(
      &physical->owd_filter, current, r_ns, tx_rtt_inf_ns);
  uint64_t relative = 0;
  if (current > base_owd) {
    relative = (uint64_t)current - (uint64_t)base_owd;
    /* beyond ten seconds treat as a clock discontinuity and reset baseline */
    if (relative > QLINQ_OWD_MIN_WINDOW_NS) {
      memset(&physical->owd_filter, 0, sizeof(physical->owd_filter));
      base_owd = transport_owd_min_filter_observe_ex(
          &physical->owd_filter, current, r_ns, tx_rtt_inf_ns);
      relative = 0;
    }
  }
  physical->min_owd_ns = base_owd;
  physical->latest_owd_delta_ns = current;
  physical->owd_initialized = true;
  physical->telemetry_path = telemetry.path_id;
  physical->latest_owd_fp = FP_FROM_INT(relative / 1000U) / 1000000;
  physical->owd_at_ns = tel_now_ns;
  ++physical->owd_sample_seq;
  physical->last_telemetry_s_ns = s_ns;
  bool rtt_changed_sharply = false;
  if (s_ns >= UINT64_C(1000000) && tel_now_ns >= s_ns &&
      tel_now_ns - s_ns < QLINQ_OWD_MIN_WINDOW_NS) {
    uint64_t tx_rtt_us = (tel_now_ns - s_ns) / UINT64_C(1000);
    if (tx_rtt_us == 0)
      tx_rtt_us = 1U;
    if (physical->true_rtt_us > 0 &&
        (tx_rtt_us * 4U <= physical->true_rtt_us * 3U ||
         tx_rtt_us * 3U >= physical->true_rtt_us * 4U))
      rtt_changed_sharply = true;
    physical->true_rtt_us = transport_update_true_rtt_ewma(
        physical->true_rtt_us, physical->true_rtt_at_ns, tx_rtt_us, tel_now_ns,
        &path);
    physical->true_rtt_at_ns = tel_now_ns;
    physical->true_rtt_acked = path.acked;
    physical->true_rtt_base_srtt_us = transport_path_smoothed_rtt_us(&path);
  }
  if (r_ns >= UINT64_C(1000000) &&
      (rtt_changed_sharply || tel_now_ns >= physical->next_telemetry_pong_ns) &&
      quicly_get_num_datagram_frames_path(tconn->quic, telemetry_path) <
          quicly_get_max_datagram_frames_path(tconn->quic, telemetry_path) /
              2U) {
    uint8_t pong[QLINQ_WIRE_TELEMETRY_SIZE];
    qlinq_wire_telemetry_t echo = {
        .path_id = telemetry.path_id, .send_time_ns = r_ns, .recv_time_ns = 0};
    if (qlinq_wire_encode_telemetry(pong, sizeof(pong), &echo) ==
            QLINQ_WIRE_OK &&
        transport_queue_datagram(tconn, telemetry_path,
                                 ptls_iovec_init(pong, sizeof(pong)))) {
      physical->next_telemetry_pong_ns =
          tel_now_ns + UINT64_C(100) * UINT64_C(1000000);
    }
  }
  return true;
}

void transport_protocol_receive_datagram(transport_conn_t *tconn,
                                         ptls_iovec_t payload,
                                         bool allow_telemetry) {
  if (!tconn)
    return;

  transport_t *t = tconn->transport;
  t->stats.ep.datagrams_received++;
  tconn->datagrams_received++;
  if (!transport_tls_application_allowed(tconn) || !tconn->authenticated)
    return;

  uint8_t datagram_type;
  qlinq_wire_result_t wire_result = qlinq_wire_decode_datagram_type(
      payload.base, payload.len, &datagram_type);
  if (wire_result != QLINQ_WIRE_OK)
    goto malformed_datagram;

  if (datagram_type == QLINQ_WIRE_DATAGRAM_TELEMETRY) {
    if (!receive_telemetry_datagram(t, tconn, payload, allow_telemetry))
      goto malformed_datagram;
    return;
  }

  if (datagram_type == QLINQ_WIRE_DATAGRAM_FEC_COMPACT &&
      (!tconn->protocol_ready ||
       !(tconn->peer_capabilities & QLINQ_WIRE_CAP_COMPACT_FEC)))
    goto malformed_datagram;
  qlinq_wire_fec_header_t hdr;
  if (qlinq_wire_decode_fec_header(payload.base, payload.len, &hdr) !=
      QLINQ_WIRE_OK)
    goto malformed_datagram;

  uint8_t track_id = hdr.alias;
  moq_track_id_t resolved_track;
  if (transport_subscriptions_find_by_alias(&tconn->receive_subscriptions,
                                            track_id, &resolved_track) != 0) {
    return;
  }

  uint16_t receiving = tconn->receive_subscriptions.alias_entry[track_id];
  if (receiving &&
      tconn->receive_subscriptions.entries[receiving - 1U].pending_unsubscribe)
    return;
  if ((resolved_track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0) {
    (void)transport_protocol_close_error(
        tconn, "protocol error: datagram on reliable track");
    return;
  }

  bool symbol_framed = (hdr.flags & QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED) != 0;
  bool open_block = (hdr.flags & QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK) != 0;
  uint8_t is_keyframe = hdr.is_keyframe;
  uint64_t group_id = hdr.group_id;
  uint64_t object_id = hdr.object_id;
  uint16_t symbol_index = hdr.symbol_index;
  uint16_t total_symbols = hdr.total_symbols;
  uint16_t data_symbols = hdr.data_symbols;
  uint16_t symbol_size = hdr.symbol_size;
  uint32_t original_size = hdr.original_size;

  size_t header_size = qlinq_wire_fec_header_size(&hdr);
  size_t payload_size = qlinq_wire_fec_payload_size(&hdr);
  if (payload_size == 0 || symbol_index >= QLINQ_FEC_MAX_TOTAL_SYMBOLS ||
      total_symbols > QLINQ_FEC_MAX_TOTAL_SYMBOLS ||
      symbol_size > QLINQ_FEC_MAX_SYMBOL_SIZE ||
      (!symbol_framed &&
       original_size > tconn->negotiated_limits.max_fec_record_bytes) ||
      (symbol_framed &&
       symbol_size > tconn->negotiated_limits.max_fec_record_bytes) ||
      payload.len != header_size + payload_size)
    goto malformed_datagram;

  if (symbol_framed && !open_block && symbol_index >= data_symbols &&
      payload_size < symbol_size &&
      !transport_can_trim_rs_parity(tconn->peer_capabilities, &resolved_track,
                                    total_symbols))
    goto malformed_datagram;

  /* validate systematic symbol framing prefix before mutating state */
  if (symbol_framed && (open_block || symbol_index < data_symbols)) {
    qlinq_wire_symbol_frame_t check_sf;
    const uint8_t *check_content = NULL;
    size_t check_hdr = 0;
    if (qlinq_wire_decode_symbol_frame(payload.base + header_size, payload_size,
                                       &check_sf, &check_content,
                                       &check_hdr) != QLINQ_WIRE_OK ||
        check_hdr + check_sf.content_len != payload_size ||
        check_sf.content_len == 0 ||
        check_sf.content_len > tconn->negotiated_limits.max_fec_record_bytes)
      goto malformed_datagram;
    if (check_sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
      qlinq_wire_cursor_t mc = {check_content, check_sf.content_len};
      size_t mcnt = 0;
      while (mc.remaining != 0) {
        const uint8_t *mr = NULL;
        size_t mlen = 0;
        uint64_t mdelta = 0;
        if (!qlinq_wire_next_subrecord(&mc, &mr, &mlen, &mdelta) || mlen == 0 ||
            mlen > tconn->negotiated_limits.max_fec_record_bytes ||
            mcnt >= QLINQ_MAX_COALESCED_SUBRECORDS)
          goto malformed_datagram;
        mcnt++;
      }
      if (mcnt == 0)
        goto malformed_datagram;
    }
  }

  /* The echoed ID belongs to the sender, never to our local path table.
   * Bound feedback per wire path, and reserve queue space for application data.
   */
  uint64_t now_ns = transport_now_ns(t);
  size_t wire_path = hdr.path_id;
  if (allow_telemetry && wire_path < TRANSPORT_MAX_QUIC_PATHS &&
      now_ns >= tconn->rx_telemetry[wire_path].reply_at_ns) {
    tconn->rx_telemetry[wire_path].reply_at_ns = now_ns + 10000000U;
    size_t reply_path = transport_select_datagram_path_for_size(
        tconn, QLINQ_WIRE_TELEMETRY_SIZE);
    if (reply_path != SIZE_MAX &&
        quicly_get_num_datagram_frames_path(tconn->quic, reply_path) <
            quicly_get_max_datagram_frames_path(tconn->quic, reply_path) / 2) {
      uint8_t reply[QLINQ_WIRE_TELEMETRY_SIZE];
      qlinq_wire_telemetry_t telemetry = {.path_id = hdr.path_id,
                                          .send_time_ns = hdr.send_time_ns,
                                          .recv_time_ns = now_ns};
      if (qlinq_wire_encode_telemetry(reply, sizeof(reply), &telemetry) ==
          QLINQ_WIRE_OK)
        (void)transport_queue_datagram(tconn, reply_path,
                                       ptls_iovec_init(reply, sizeof(reply)));
    }
  }

  transport_track_profile_t profile =
      transport_get_receive_track_profile(t, &resolved_track);
  bool rateless = profile.fec_rateless;
  bool rateless_data = profile.checkpoint_recovery;
  uint64_t rx_rtt_min_us = 0;
  size_t rx_path = conn_rx_ingress_quic_path(tconn);
  if (hdr.send_time_ns != 0 && rx_path < TRANSPORT_MAX_QUIC_PATHS &&
      now_ns >= tconn->rx_telemetry[rx_path].owd_rtt_probe_ns) {
    quicly_path_stats_t probe_st;
    if (quicly_is_path_available(tconn->quic, rx_path) &&
        quicly_get_path_stats(tconn->quic, rx_path, &probe_st) == 0 &&
        probe_st.validated && !probe_st.probe_only && !probe_st.abandoned &&
        probe_st.bytes_in_flight == 0 && probe_st.pto_count == 0) {
      (void)quicly_request_path_probe(tconn->quic, rx_path);
    }
    tconn->rx_telemetry[rx_path].owd_rtt_probe_ns =
        now_ns + UINT64_C(250) * UINT64_C(1000000);
  }
  uint64_t rx_rtt_inf_ns = 0;
  conn_rx_rtt_min_and_inflation(tconn, rx_path, &rx_rtt_min_us, &rx_rtt_inf_ns);
  uint8_t owd_mode =
      profile.policy.enabled ? profile.policy.owd_deduction_mode : 0U;
  uint64_t rx_rel_owd_us = 0;
  transport_owd_min_filter_t *owd_filter =
      rx_path < TRANSPORT_MAX_QUIC_PATHS
          ? &tconn->rx_telemetry[rx_path].owd_filter
          : &tconn->rx_flexicast_owd_filter;
  uint64_t rx_owd_deduct_us = transport_rx_owd_filter_deduct_ex_us(
      owd_filter, hdr.send_time_ns, now_ns, rx_rtt_min_us, rx_rtt_inf_ns,
      owd_mode, &rx_rel_owd_us);
  if (rx_path < TRANSPORT_MAX_QUIC_PATHS) {
    transport_rx_path_telemetry_t *rx_tel = &tconn->rx_telemetry[rx_path];
    rx_tel->latest_rel_owd_us = rx_rel_owd_us;
    if (hdr.send_time_ns != 0 && now_ns != 0) {
      rx_tel->latest_rx_delta_ns = (int64_t)(now_ns - hdr.send_time_ns);
      rx_tel->latest_rx_delta_at_ns = now_ns;
      /* learn single-path reordering from out-of-order send timestamps */
      if (hdr.send_time_ns > rx_tel->reorder_max_send_ns) {
        rx_tel->reorder_max_send_ns = hdr.send_time_ns;
        rx_tel->reorder_max_send_recv_ns = now_ns;
      } else if (hdr.send_time_ns < rx_tel->reorder_max_send_ns) {
        uint64_t obs_ns = transport_rx_reorder_obs_ns(t, now_ns);
        if (obs_ns > rx_tel->reorder_max_send_recv_ns) {
          uint64_t delay_us =
              (obs_ns - rx_tel->reorder_max_send_recv_ns) / UINT64_C(1000);
          if (delay_us <= QLINQ_FEC_REORDER_MAX_DELAY_US)
            transport_rx_reorder_observe(rx_tel, delay_us, now_ns);
        }
      }
    }
  }
  transport_subscription_state_t *subscription_state =
      transport_subscriptions_get_state(&tconn->receive_subscriptions,
                                        track_id);
  if (!subscription_state)
    return;
  if (rx_path < TRANSPORT_MAX_QUIC_PATHS)
    subscription_state->path_fec_rx_ns[rx_path] = now_ns ? now_ns : 1U;
  /* Only validated data for a live subscription needs receive metadata.
   * Leave recovery and completion state untouched if allocation fails so a
   * later symbol or repair can retry the object. */
  if (!tconn->receive) {
    tconn->receive = calloc(1, sizeof(*tconn->receive));
    if (!tconn->receive) {
      t->stats.ep.resource_limit_errors++;
      return;
    }
  }
  uint64_t generation = subscription_state->generation;
  transport_assembler_observe_receive(tconn, symbol_size);
  if (transport_rx_history_is_terminal(subscription_state, rateless_data,
                                       group_id, object_id)) {
    t->stats.fec_duplicate_objects_suppressed++;
    return;
  }

  /* close preceding open block when prev_block_k arrives on block g + 1 */
  if (symbol_framed && hdr.prev_block_k > 0 &&
      hdr.prev_block_k <= QLINQ_FEC_MAX_TOTAL_SYMBOLS && object_id > 0) {
    frame_assembler_t *prev_asm =
        transport_find_assembler(tconn, track_id, group_id, object_id - 1U);
    if (prev_asm && prev_asm->symbol_framed && !prev_asm->k_known) {
      bool valid_prev = true;
      for (uint16_t s = hdr.prev_block_k; s < prev_asm->total_symbols; s++) {
        if (prev_asm->received_mask[s]) {
          valid_prev = false;
          break;
        }
      }
      if (valid_prev) {
        if (hdr.prev_block_k > prev_asm->total_symbols &&
            transport_grow_assembler(t, prev_asm, hdr.prev_block_k,
                                     prev_asm->symbol_size)) {
          prev_asm->total_symbols = hdr.prev_block_k;
        }
        if (prev_asm->total_symbols >= hdr.prev_block_k) {
          prev_asm->k_known = true;
          prev_asm->data_symbols = hdr.prev_block_k;
          (void)try_complete_assembler(t, tconn, prev_asm, &resolved_track,
                                       track_id, generation, rateless,
                                       rateless_data, profile.grouped_records);
          if (!receive_subscription_alive(tconn, track_id, generation))
            return;
          subscription_state = transport_subscriptions_get_state(
              &tconn->receive_subscriptions, track_id);
        }
      }
    } else if (!prev_asm) {
      (void)transport_rx_history_remember_frontier(
          subscription_state, group_id, object_id - 1U, hdr.prev_block_k);
    }
  }

  /* mark earlier incomplete assemblers on this track as gap-opened immediately
   */
  int64_t rx_now_ms = transport_now_ms(t);
  for (size_t ai = transport_next_assembler(tconn, 0);
       ai < t->limits.max_active_receive_objects_per_peer;
       ai = transport_next_assembler(tconn, ai + 1U)) {
    frame_assembler_t *older = &tconn->receive->assemblers[ai];
    if (older->total_symbols != 0 && older->track_id == track_id &&
        (older->group_id < group_id ||
         (older->group_id == group_id && older->object_id < object_id))) {
      assembler_open_gap(older, rx_now_ms, now_ns, hdr.send_time_ns, rx_path,
                         true);
    }
  }

  transport_rx_history_observe(subscription_state, rateless_data, rx_now_ms,
                               group_id, object_id);

  frame_assembler_t *asm_slot =
      transport_find_assembler(tconn, track_id, group_id, object_id);
  if (asm_slot) {
    if (asm_slot->symbol_framed != symbol_framed ||
        asm_slot->symbol_size != symbol_size)
      goto malformed_datagram;
    if (!symbol_framed) {
      if (asm_slot->data_symbols != data_symbols ||
          asm_slot->original_size != original_size ||
          (!rateless && asm_slot->total_symbols != total_symbols))
        goto malformed_datagram;
    } else if (open_block) {
      if (asm_slot->k_known && symbol_index >= asm_slot->data_symbols)
        goto malformed_datagram;
    } else if (asm_slot->k_known) {
      if (asm_slot->data_symbols != data_symbols ||
          (asm_slot->total_known && !rateless &&
           asm_slot->total_symbols != total_symbols) ||
          (!rateless && total_symbols < asm_slot->total_symbols))
        goto malformed_datagram;
    } else {
      for (uint16_t s = data_symbols; s < asm_slot->total_symbols; s++) {
        if (asm_slot->received_mask[s])
          goto malformed_datagram;
      }
    }
  }

  if (!asm_slot) {
    uint16_t remembered_k = transport_rx_history_lookup_frontier(
        subscription_state, group_id, object_id);
    uint16_t partial_span = transport_rx_history_partial_span(
        subscription_state, group_id, object_id);
    if (remembered_k > 0) {
      if (!symbol_framed)
        goto malformed_datagram;
      if (open_block && symbol_index >= remembered_k)
        goto malformed_datagram;
      if (!open_block &&
          (data_symbols != remembered_k || total_symbols < remembered_k))
        goto malformed_datagram;
    }
    if (partial_span > 0 && !open_block && partial_span > data_symbols)
      goto malformed_datagram;
    uint16_t init_total =
        open_block
            ? (remembered_k > 0 ? remembered_k : (uint16_t)(symbol_index + 1U))
            : total_symbols;
    if (open_block && remembered_k == 0 && partial_span > init_total)
      init_total = partial_span;
    uint16_t alloc_total = open_block && init_total < 8U ? 8U : init_total;
    if (partial_span > alloc_total)
      alloc_total = partial_span;
    size_t assembler_limit =
        transport_assembler_window(tconn, alloc_total, symbol_size);
    size_t selected = tconn->receive->assembler_index % assembler_limit;
    for (size_t offset = 0; offset < assembler_limit; offset++) {
      size_t index =
          (tconn->receive->assembler_index + offset) % assembler_limit;
      if (tconn->receive->assemblers[index].total_symbols == 0) {
        selected = index;
        break;
      }
      if (tconn->receive->assemblers[index].last_activity_time_ms <
          tconn->receive->assemblers[selected].last_activity_time_ms)
        selected = index;
    }
    tconn->receive->assembler_index = selected;
    asm_slot = &tconn->receive->assemblers[tconn->receive->assembler_index];
    tconn->receive->assembler_index =
        (tconn->receive->assembler_index + 1) % assembler_limit;

    if (asm_slot->total_symbols > 0) {
      transport_retire_incomplete_assembler(tconn, asm_slot, false, false, 0,
                                            false);
      if (!receive_subscription_alive(tconn, track_id, generation)) {
        transport_release_assembler(t, asm_slot);
        return;
      }
      subscription_state = transport_subscriptions_get_state(
          &tconn->receive_subscriptions, track_id);
      if (transport_rx_history_is_terminal(subscription_state, rateless_data,
                                           group_id, object_id)) {
        transport_release_assembler(t, asm_slot);
        t->stats.fec_duplicate_objects_suppressed++;
        return;
      }
      rx_now_ms = transport_now_ms(t);
      remembered_k = transport_rx_history_lookup_frontier(subscription_state,
                                                          group_id, object_id);
      partial_span = transport_rx_history_partial_span(subscription_state,
                                                       group_id, object_id);
    } else {
      transport_unindex_assembler(asm_slot);
    }

    if (open_block && remembered_k > init_total)
      init_total = remembered_k;
    if (open_block && remembered_k == 0 && partial_span > init_total)
      init_total = partial_span;
    if (init_total > alloc_total)
      alloc_total = init_total;
    if (partial_span > alloc_total)
      alloc_total = partial_span;

    if (!asm_slot->buffers || asm_slot->capacity_symbols < alloc_total ||
        asm_slot->capacity_symbol_size < symbol_size)
      transport_release_assembler(t, asm_slot);
    if (!transport_grow_assembler(t, asm_slot, alloc_total, symbol_size)) {
      transport_release_assembler(t, asm_slot);
      return;
    }

    memset(asm_slot->received_mask, 0,
           asm_slot->capacity_symbols * sizeof(bool));
    memset(asm_slot->delivered_mask, 0,
           asm_slot->capacity_symbols * sizeof(bool));
    asm_slot->track_id = track_id;
    asm_slot->group_id = group_id;
    asm_slot->object_id = object_id;
    asm_slot->total_symbols = init_total;
    asm_slot->data_symbols =
        open_block ? (remembered_k > 0 ? remembered_k : 0) : data_symbols;
    asm_slot->k_known = !open_block || remembered_k > 0;
    asm_slot->total_known = !open_block;
    asm_slot->symbol_framed = symbol_framed;
    asm_slot->symbol_size = symbol_size;
    asm_slot->original_size = original_size;
    asm_slot->priority = hdr.priority;
    asm_slot->is_keyframe = (is_keyframe != 0);
    asm_slot->received_count = 0;
    asm_slot->max_received_symbol = 0;
    asm_slot->ir_slack = 0;
    asm_slot->nack_sent = false;
    asm_slot->prefix_nack_only = false;
    asm_slot->gap_opened = false;
    asm_slot->gap_forced = false;
    asm_slot->gap_opened_path = UINT8_MAX;
    asm_slot->gap_opened_at_ms = 0;
    asm_slot->gap_opened_at_ns = 0;
    asm_slot->gap_opened_send_ns = 0;
    asm_slot->last_nack_time_ms = 0;
    asm_slot->last_nack_time_ns = 0;
    asm_slot->nack_deadline_suppressed = false;
    asm_slot->first_symbol_time_ms = rx_now_ms;
    asm_slot->first_symbol_time_ns = now_ns;
    asm_slot->last_activity_time_ms = rx_now_ms;
    asm_slot->owd_deduct_us = rx_owd_deduct_us;
    asm_slot->origin_elapsed_ns = symbol_origin_elapsed_ns(
        hdr.origin_time_ns, hdr.send_time_ns, rx_owd_deduct_us);
    bool dl_unlim = false;
    uint64_t dl_exp_ns = 0;
    if (decode_wire_playout_deadline(hdr.remaining_budget_us, rx_owd_deduct_us,
                                     now_ns, &dl_unlim, &dl_exp_ns) ||
        transport_rx_history_lookup_frontier_deadline(
            subscription_state, group_id, object_id, &dl_unlim, &dl_exp_ns)) {
      asm_slot->playout_unlimited = dl_unlim;
      asm_slot->has_playout_deadline = !dl_unlim;
      asm_slot->playout_expires_ns = dl_unlim ? 0U : dl_exp_ns;
    } else {
      asm_slot->playout_unlimited = false;
      asm_slot->has_playout_deadline = false;
      asm_slot->playout_expires_ns = 0U;
    }
    if (asm_slot->playout_unlimited || asm_slot->has_playout_deadline) {
      transport_recovery_note_object_deadline(
          subscription_state, group_id, object_id, asm_slot->playout_unlimited,
          asm_slot->playout_expires_ns);
    }
    if (symbol_framed)
      (void)transport_rx_history_load_partial(
          subscription_state, group_id, object_id, asm_slot->delivered_mask,
          asm_slot->capacity_symbols);
    transport_index_assembler(tconn, asm_slot);
  } else {
    uint64_t sym_elapsed_ns = symbol_origin_elapsed_ns(
        hdr.origin_time_ns, hdr.send_time_ns, rx_owd_deduct_us);
    if (now_ns >= asm_slot->first_symbol_time_ns) {
      uint64_t since_first_ns = now_ns - asm_slot->first_symbol_time_ns;
      if (sym_elapsed_ns > since_first_ns) {
        uint64_t inferred_first_elapsed = sym_elapsed_ns - since_first_ns;
        if (inferred_first_elapsed > asm_slot->origin_elapsed_ns)
          asm_slot->origin_elapsed_ns = inferred_first_elapsed;
      }
    }
    if (is_keyframe != 0)
      asm_slot->is_keyframe = true;
    if (!asm_slot->playout_unlimited && !asm_slot->has_playout_deadline) {
      bool dl_unlim = false;
      uint64_t dl_exp_ns = 0;
      if (decode_wire_playout_deadline(hdr.remaining_budget_us,
                                       rx_owd_deduct_us, now_ns, &dl_unlim,
                                       &dl_exp_ns)) {
        asm_slot->playout_unlimited = dl_unlim;
        asm_slot->has_playout_deadline = !dl_unlim;
        asm_slot->playout_expires_ns = dl_exp_ns;
        transport_recovery_note_object_deadline(subscription_state, group_id,
                                                object_id, dl_unlim, dl_exp_ns);
      }
    }
    if (open_block) {
      if (!asm_slot->k_known && symbol_index + 1U > asm_slot->total_symbols &&
          !grow_assembler_and_load_partial(
              t, asm_slot, subscription_state, group_id, object_id,
              (uint16_t)(symbol_index + 1U), symbol_size, false))
        return;
    } else if (!asm_slot->total_known) {
      if (!grow_assembler_and_load_partial(t, asm_slot, subscription_state,
                                           group_id, object_id, total_symbols,
                                           symbol_size, true))
        return;
      asm_slot->k_known = true;
      asm_slot->total_known = true;
      asm_slot->data_symbols = data_symbols;
      asm_slot->original_size = original_size;
    } else if (rateless && total_symbols > asm_slot->total_symbols) {
      if (!grow_assembler_and_load_partial(t, asm_slot, subscription_state,
                                           group_id, object_id, total_symbols,
                                           symbol_size, false))
        return;
    }
  }

  if (symbol_index >= asm_slot->total_symbols)
    return;

  if (!asm_slot->received_mask[symbol_index]) {
    /* learn within-block reordering on the same path, including identical
     * send_time_ns bursts and original symbols arriving before a NACK reply */
    bool is_orig_sym =
        (hdr.flags & QLINQ_WIRE_FEC_FLAG_PARITY) == 0 &&
        (!asm_slot->k_known || symbol_index < asm_slot->data_symbols);
    if (is_orig_sym && asm_slot->gap_opened && asm_slot->received_count > 0 &&
        symbol_index < asm_slot->max_received_symbol &&
        rx_path < TRANSPORT_MAX_QUIC_PATHS &&
        rx_path == asm_slot->gap_opened_path &&
        now_ns > asm_slot->gap_opened_at_ns) {
      bool before_repair;
      if (hdr.send_time_ns != 0 && asm_slot->gap_opened_send_ns != 0) {
        before_repair = hdr.send_time_ns <=
                        asm_slot->gap_opened_send_ns + UINT64_C(2000000);
      } else {
        before_repair =
            !asm_slot->nack_sent ||
            (rx_rtt_min_us > 0 && now_ns >= asm_slot->last_nack_time_ns &&
             now_ns - asm_slot->last_nack_time_ns <
                 rx_rtt_min_us * UINT64_C(500));
      }
      uint64_t obs_ns = transport_rx_reorder_obs_ns(t, now_ns);
      if (before_repair && obs_ns > asm_slot->gap_opened_at_ns) {
        uint64_t delay_us =
            (obs_ns - asm_slot->gap_opened_at_ns) / UINT64_C(1000);
        if (delay_us <= QLINQ_FEC_REORDER_MAX_DELAY_US)
          transport_rx_reorder_observe(&tconn->rx_telemetry[rx_path], delay_us,
                                       now_ns);
      }
    }
    memcpy(asm_slot->buffers[symbol_index], payload.base + header_size,
           payload_size);
    /* zero any omitted source tail before FEC decoding */
    if (payload_size < asm_slot->symbol_size)
      memset(asm_slot->buffers[symbol_index] + payload_size, 0,
             asm_slot->symbol_size - payload_size);
    asm_slot->received_mask[symbol_index] = true;
    if (is_orig_sym && (asm_slot->received_count == 0 ||
                        symbol_index > asm_slot->max_received_symbol))
      asm_slot->max_received_symbol = symbol_index;
    if (asm_slot->prefix_nack_only && asm_slot->k_known &&
        asm_slot->max_received_symbol + 1U >= asm_slot->data_symbols)
      asm_slot->prefix_nack_only = false;
    asm_slot->received_count++;
    asm_slot->last_activity_time_ms = rx_now_ms;
    uint16_t check_hi = asm_slot->max_received_symbol;
    if (asm_slot->k_known && check_hi > asm_slot->data_symbols)
      check_hi = asm_slot->data_symbols;
    bool has_prefix_hole = false;
    for (uint16_t gs = 0; gs < check_hi; gs++) {
      if (!asm_slot->received_mask[gs]) {
        has_prefix_hole = true;
        break;
      }
    }
    if (has_prefix_hole) {
      assembler_open_gap(asm_slot, asm_slot->last_activity_time_ms, now_ns,
                         hdr.send_time_ns, rx_path, false);
    } else if (asm_slot->gap_opened && !asm_slot->gap_forced) {
      /* prefix hole closed before EOB; clear stale gap timer */
      asm_slot->gap_opened = false;
      asm_slot->gap_opened_at_ms = 0;
      asm_slot->gap_opened_at_ns = 0;
      asm_slot->gap_opened_send_ns = 0;
      asm_slot->gap_opened_path = UINT8_MAX;
    }
    if (asm_slot->k_known &&
        ((hdr.flags & (QLINQ_WIRE_FEC_FLAG_EOB | QLINQ_WIRE_FEC_FLAG_PARITY)) !=
             0 ||
         symbol_index >= asm_slot->data_symbols) &&
        asm_slot->received_count < asm_slot->data_symbols) {
      assembler_open_gap(asm_slot, asm_slot->last_activity_time_ms, now_ns,
                         hdr.send_time_ns, rx_path, true);
    }
  }

  if (asm_slot->k_known && asm_slot->received_count >= asm_slot->data_symbols) {
    if (!try_complete_assembler(t, tconn, asm_slot, &resolved_track, track_id,
                                generation, rateless, rateless_data,
                                profile.grouped_records))
      goto malformed_datagram;
    if (!symbol_framed ||
        !receive_subscription_alive(tconn, track_id, generation))
      return;
    asm_slot = transport_find_assembler(tconn, track_id, group_id, object_id);
  }

  /* emit intact systematic records immediately without waiting for block decode
   */
  if (asm_slot && asm_slot->total_symbols != 0 && asm_slot->symbol_framed &&
      (!asm_slot->k_known || symbol_index < asm_slot->data_symbols)) {
    if (!scan_and_deliver_framed_symbols(t, tconn, asm_slot, &resolved_track,
                                         track_id, generation, true))
      goto malformed_datagram;
  }
  return;

malformed_datagram:
  t->stats.ep.malformed_datagrams++;
  tconn->malformed_datagrams++;
}
