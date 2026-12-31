#include "transport_publish_internal.h"

static void reset_pending_group(transport_pending_group_t *group) {
  uint8_t *data = group->data, *raw_data = group->raw_data;
  size_t cap = group->capacity, raw_cap = group->raw_capacity;
  memset(group, 0, sizeof(*group));
  group->data = data;
  group->capacity = cap;
  group->raw_data = raw_data;
  group->raw_capacity = raw_cap;
}

static bool ensure_byte_buffer_capacity(uint8_t **buf, size_t *cap,
                                        size_t needed) {
  if (needed <= *cap)
    return true;
  size_t new_cap = *cap == 0 ? 4096U : *cap * 2U;
  if (new_cap < *cap)
    return false;
  while (new_cap < needed) {
    if (new_cap > SIZE_MAX / 2U)
      return false;
    new_cap *= 2U;
  }
  uint8_t *new_buf = realloc(*buf, new_cap);
  if (!new_buf)
    return false;
  *buf = new_buf;
  *cap = new_cap;
  return true;
}

static bool ensure_group_data_capacity(transport_pending_group_t *group,
                                       size_t needed) {
  return ensure_byte_buffer_capacity(&group->data, &group->capacity, needed);
}

static bool ensure_group_raw_capacity(transport_pending_group_t *group,
                                      size_t needed) {
  return ensure_byte_buffer_capacity(&group->raw_data, &group->raw_capacity,
                                     needed);
}

transport_path_mask_t transport_publication_geometry_paths(
    transport_conn_t *conn, const qlinq_route_policy_t *route,
    uint8_t importance_class, bool empty_queue, size_t min_mtu,
    transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS]) {
  transport_path_mask_t eligible = {0};
  if (!conn || !conn->quic)
    return eligible;
  transport_t *t = conn->transport;
  for (size_t n = 0; n < TRANSPORT_MAX_SEND_PATHS; ++n) {
    transport_publication_geometry_path_t *path = &paths[n];
    if (!transport_conn_resolve_quic_path(t, conn, n, true, &path->stats,
                                          &path->physical))
      continue;
    const transport_local_path_t *sock = &t->sockets[path->physical];
    if (!qlinq_route_policy_allows_uplink(route, sock->uplink_id,
                                          sock->egress_confined))
      continue;
    path->mtu = empty_queue ? quicly_get_datagram_frame_mtu(conn->quic, n)
                            : transport_datagram_payload_limit_for_class(
                                  conn, n, importance_class, NULL);
    if (path->mtu >= min_mtu &&
        quicly_get_max_datagram_frames_path(conn->quic, n))
      transport_path_mask_set(&eligible, n);
  }
  return transport_sched_select_paths(t, conn, &eligible, transport_now_ms(t));
}

static size_t publication_symbol_size_mode(transport_conn_t *conn,
                                           const qlinq_route_policy_t *route,
                                           uint8_t importance_class,
                                           bool empty_queue) {
  if (!conn || !conn->quic)
    return 0;
  transport_publication_geometry_path_t paths[TRANSPORT_MAX_SEND_PATHS];
  transport_path_mask_t selected = transport_publication_geometry_paths(
      conn, route, importance_class, empty_queue,
      QLINQ_WIRE_FEC_HEADER_SIZE + 1U, paths);
  size_t smallest = 0;
  for (size_t n = 0; n < TRANSPORT_MAX_SEND_PATHS; ++n) {
    if (!transport_path_mask_test(&selected, n))
      continue;
    size_t size = paths[n].mtu - QLINQ_WIRE_FEC_HEADER_SIZE;
    if (!smallest || size < smallest)
      smallest = size;
  }
  return smallest > QLINQ_FEC_MAX_SYMBOL_SIZE ? QLINQ_FEC_MAX_SYMBOL_SIZE
                                              : smallest;
}

size_t transport_publication_symbol_size(transport_conn_t *conn,
                                         const qlinq_route_policy_t *route,
                                         uint8_t importance_class) {
  return publication_symbol_size_mode(conn, route, importance_class, false);
}

static size_t resolve_group_symbol_capacity(transport_t *t,
                                            const moq_track_id_t *track_id,
                                            const qlinq_route_policy_t *route,
                                            uint8_t importance_class,
                                            size_t group_limit,
                                            bool *all_peers_ready) {
  size_t min_limit = 0;
  bool ready_all = true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!transport_publish_recipient_eligible(t, conn, track_id))
      continue;
    size_t limit =
        transport_publication_symbol_size(conn, route, importance_class);
    if (limit == 0) {
      ready_all = false;
      /* read real path MTU under momentary queue backpressure before falling
       * back to 1200 */
      limit = publication_symbol_size_mode(conn, route, importance_class, true);
      if (limit == 0)
        continue;
    }
    if (min_limit == 0 || limit < min_limit)
      min_limit = limit;
  }
  if (all_peers_ready)
    *all_peers_ready = ready_all;
  if (min_limit == 0)
    min_limit = 1200U;
  if (min_limit > group_limit)
    min_limit = group_limit;
  if (min_limit > QLINQ_FEC_MAX_SYMBOL_SIZE)
    min_limit = QLINQ_FEC_MAX_SYMBOL_SIZE;
  return min_limit;
}

/* Converting a WHOLE row adds a subrecord header to its existing record
 * as well as the incoming record. */
static size_t coalesced_record_growth(const transport_pending_group_t *group,
                                      size_t rec_size) {
  if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
      rec_size > group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE ||
      group->sealed_symbols >= group->symbol_count)
    return 0;
  const transport_pending_group_row_t *row =
      &group->rows[group->symbol_count - 1U];
  if (row->subrecords < 1U || row->subrecords >= QLINQ_MAX_COALESCED_SUBRECORDS)
    return 0;
  size_t extra =
      (row->subrecords == 1U ? 2U : 1U) * QLINQ_WIRE_SUBRECORD_HEADER_SIZE +
      rec_size;
  size_t limit = group->row_stride < 1100U ? group->row_stride : 1100U;
  return row->len + extra <= limit ? extra : 0;
}

static bool
pack_record_into_group_rows(transport_pending_group_t *group, uint8_t raw_index,
                            const uint8_t *rec_data, size_t rec_size,
                            uint64_t rec_expires_ns,
                            bool rec_explicit_unlimited, bool allow_coalesce) {
  if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE || rec_size == 0)
    return false;
  size_t max_payload = group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE;

  /* coalesce whole records within the same turn so QUIC never packs two
   * distinct FEC symbols of one block into the same outer UDP datagram */
  size_t extra = allow_coalesce ? coalesced_record_growth(group, rec_size) : 0;
  if (extra > 0) {
    uint16_t s = (uint16_t)(group->symbol_count - 1U);
    transport_pending_group_row_t *r = &group->rows[s];
    uint8_t subs = r->subrecords;
    size_t cur_len = r->len;
    uint8_t *row = group->data + (size_t)s * group->row_stride;
    uint16_t total_content;
    if (subs == 1U) {
      size_t first_len = cur_len - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
      memmove(row + QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                  QLINQ_WIRE_SUBRECORD_HEADER_SIZE,
              row + QLINQ_WIRE_SYMBOL_FRAME_SIZE, first_len);
      qlinq_wire_write_subrecord_header(row + QLINQ_WIRE_SYMBOL_FRAME_SIZE,
                                        (uint16_t)first_len, 0U);
      size_t off = QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                   QLINQ_WIRE_SUBRECORD_HEADER_SIZE + first_len;
      qlinq_wire_write_subrecord_header(row + off, (uint16_t)rec_size, 0U);
      memcpy(row + off + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, rec_data, rec_size);
      total_content = (uint16_t)(2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE +
                                 first_len + rec_size);
    } else {
      qlinq_wire_write_subrecord_header(row + cur_len, (uint16_t)rec_size, 0U);
      memcpy(row + cur_len + QLINQ_WIRE_SUBRECORD_HEADER_SIZE, rec_data,
             rec_size);
      total_content = (uint16_t)(cur_len - QLINQ_WIRE_SYMBOL_FRAME_SIZE +
                                 QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rec_size);
    }
    qlinq_wire_symbol_frame_t sf = {.kind = QLINQ_WIRE_SYM_MULTI_RECORD,
                                    .content_len = total_content};
    size_t hdr_written = 0;
    (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf,
                                         &hdr_written);
    r->len = (uint16_t)(QLINQ_WIRE_SYMBOL_FRAME_SIZE + total_content);
    if (rec_expires_ns == 0) {
      r->has_unlimited = true;
      if (rec_explicit_unlimited)
        r->explicit_unlimited = true;
    } else if (rec_expires_ns > r->expires_ns) {
      r->expires_ns = rec_expires_ns;
    }
    r->stamped = false;
    r->subrecords++;
    group->size += extra;
    return true;
  }

  /* seal any open coalescing symbol before starting fresh symbol(s) */
  group->sealed_symbols = group->symbol_count;
  size_t frags = (rec_size + max_payload - 1U) / max_payload;
  if (frags == 0 ||
      group->symbol_count + frags > QLINQ_MAX_PENDING_GROUP_SYMBOLS)
    return false;
  size_t total_rows_bytes =
      (size_t)(group->symbol_count + frags) * group->row_stride;
  if (!ensure_group_data_capacity(group, total_rows_bytes))
    return false;

  bool balance_base_mtu =
      frags > 1U &&
      (rec_size + frags - 1U) / frags + QLINQ_WIRE_SYMBOL_FRAME_SIZE <= 1100U;
  size_t offset = 0;
  for (size_t j = 0; j < frags; j++) {
    uint16_t s = group->symbol_count++;
    size_t rem = rec_size - offset;
    size_t frags_left = frags - j;
    size_t chunk = balance_base_mtu ? (rem + frags_left - 1U) / frags_left
                                    : (rem > max_payload ? max_payload : rem);
    if (chunk > max_payload)
      chunk = max_payload;
    uint8_t kind = frags == 1U      ? QLINQ_WIRE_SYM_WHOLE
                   : j == 0U        ? QLINQ_WIRE_SYM_FRAG_START
                   : j + 1 == frags ? QLINQ_WIRE_SYM_FRAG_END
                                    : QLINQ_WIRE_SYM_FRAG_CONT;
    uint8_t *row = group->data + (size_t)s * group->row_stride;
    memset(row, 0, group->row_stride);
    qlinq_wire_symbol_frame_t sf = {.kind = kind,
                                    .content_len = (uint16_t)chunk};
    size_t hdr_written = 0;
    if (qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf,
                                       &hdr_written) != QLINQ_WIRE_OK)
      return false;
    memcpy(row + hdr_written, rec_data + offset, chunk);
    transport_pending_group_row_t *r = &group->rows[s];
    memset(r, 0, sizeof(*r));
    r->len = (uint16_t)(hdr_written + chunk);
    r->subrecords = frags == 1U ? 1U : 0U;
    r->first_record = raw_index;
    r->expires_ns = rec_expires_ns;
    r->has_unlimited = (rec_expires_ns == 0);
    r->explicit_unlimited = rec_explicit_unlimited;
    group->size += hdr_written + chunk;
    offset += chunk;
  }
  if (!allow_coalesce || frags > 1U ||
      group->rows[group->symbol_count - 1U].len +
              2U * QLINQ_WIRE_SUBRECORD_HEADER_SIZE >
          group->row_stride)
    group->sealed_symbols = group->symbol_count;
  return true;
}

static void stamp_pending_group_row(transport_pending_group_t *group,
                                    uint16_t s, uint64_t now_ns,
                                    bool mark_frozen) {
  if (!group || !group->deadline_resolved || group->row_stride == 0 ||
      s >= group->symbol_count)
    return;
  if (group->origin_time_ns == 0)
    group->origin_time_ns =
        group->started_at_ns != 0 ? group->started_at_ns : now_ns;
  transport_pending_group_row_t *r = &group->rows[s];
  if (r->stamped)
    return;
  uint8_t *row = group->data + (size_t)s * group->row_stride;
  qlinq_wire_symbol_frame_t sf;
  size_t hdr_len = 0;
  if (qlinq_wire_decode_symbol_frame(row, r->len, &sf, NULL, &hdr_len) !=
      QLINQ_WIRE_OK)
    return;
  bool row_unlim = r->has_unlimited;
  uint64_t row_exp = row_unlim ? 0U : r->expires_ns;
  sf.budget_delta_us = tp_compute_origin_budget_us(
      group->origin_time_ns, row_exp, row_unlim && r->explicit_unlimited);
  size_t written = 0;
  (void)qlinq_wire_encode_symbol_frame(row, group->row_stride, &sf, &written);
  if (sf.kind == QLINQ_WIRE_SYM_MULTI_RECORD) {
    size_t off = hdr_len;
    for (uint8_t idx = 0; idx < r->subrecords; idx++) {
      if (off + QLINQ_WIRE_SUBRECORD_HEADER_SIZE > r->len ||
          (size_t)r->first_record + idx >= QLINQ_MAX_PENDING_GROUP_RECORDS)
        break;
      const transport_pending_raw_record_t *raw =
          &group->raw_records[r->first_record + idx];
      uint16_t rlen = (uint16_t)(((uint16_t)row[off] << 8) | row[off + 1U]);
      uint64_t sub_budget = tp_compute_origin_budget_us(
          group->origin_time_ns, raw->expires_ns, raw->explicit_unlimited);
      qlinq_wire_write_subrecord_header(row + off, rlen, sub_budget);
      off += QLINQ_WIRE_SUBRECORD_HEADER_SIZE + rlen;
    }
  }
  if (mark_frozen)
    r->stamped = true;
}

static void freeze_pending_group_row_deltas(transport_pending_group_t *group,
                                            uint16_t up_to_symbols,
                                            uint64_t now_ns) {
  if (!group || !group->deadline_resolved || group->row_stride == 0)
    return;
  for (uint16_t s = 0; s < up_to_symbols && s < group->symbol_count; s++)
    stamp_pending_group_row(group, s, now_ns, true);
}

static bool repack_pending_group_rows(transport_pending_group_t *group,
                                      size_t new_stride) {
  if (group->open_emitted || new_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return false;
  if (new_stride == group->row_stride)
    return true;
  if (new_stride < group->row_stride) {
    bool needs_split = false;
    for (uint16_t s = 0; s < group->symbol_count; s++) {
      if (group->rows[s].len > new_stride) {
        needs_split = true;
        break;
      }
    }
    if (!needs_split) {
      for (uint16_t s = 1; s < group->symbol_count; s++) {
        memmove(group->data + (size_t)s * new_stride,
                group->data + (size_t)s * group->row_stride, new_stride);
      }
      group->row_stride = new_stride;
      return true;
    }
  }
  uint32_t saved_records = group->record_count;
  group->symbol_count = 0;
  group->sealed_symbols = 0;
  group->size = 0;
  group->row_stride = new_stride;
  memset(group->rows, 0, sizeof(group->rows));
  for (uint32_t r = 0; r < saved_records; r++) {
    const transport_pending_raw_record_t *rec = &group->raw_records[r];
    if (!pack_record_into_group_rows(
            group, (uint8_t)r, group->raw_data + rec->offset, rec->length,
            rec->expires_ns, rec->explicit_unlimited, true))
      return false;
  }
  group->sealed_symbols = group->symbol_count;
  return true;
}

bool tp_track_has_listening_flexicast(const transport_t *t,
                                      const moq_track_id_t *track_id) {
#if QUICLY_HAVE_FLEXICAST
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled && t->is_server && fc) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      const transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (flow->active && flow->source &&
          transport_track_id_equal(&flow->track_id, track_id) &&
          fc->listening_members(flow) != 0)
        return true;
    }
  }
#else
  (void)t;
  (void)track_id;
#endif
  return false;
}

bool transport_publish_group_defers_open_emit(
    const transport_t *t, const transport_pending_group_t *group) {
  if (!t || !group)
    return false;
  if (t->has_scheduler_ops &&
      transport_scheduler_supports_track(
          &t->scheduler_ops, transport_track_delivery(group->track_id.flags)))
    return true;
  if (!group->route_policy.enabled &&
      tp_track_has_listening_flexicast(t, &group->track_id))
    return true;
  return false;
}

/* emit sealed systematic symbols immediately as OPEN_BLOCK datagrams */
static void emit_open_systematic_symbols(transport_t *t,
                                         transport_pending_group_t *group) {
  if (group->size == 0 || group->sealed_symbols == 0 || group->pending ||
      group->retiring || transport_publish_group_defers_open_emit(t, group))
    return;

  transport_fec_track_state_t *track_state =
      tp_find_fec_track_state(t, &group->track_id, true);
  if (!track_state || !tp_sync_fec_track_group(t, track_state, group))
    return;
  transport_track_group_slot_t *cur =
      transport_fec_track_active_group(track_state);
  uint64_t object_id =
      tp_pending_group_bucket_object_id(t, group - t->pending_groups, cur);
  if (!tp_group_checkpoint_ready(t, track_state, object_id))
    return;

  transport_track_profile_t profile =
      transport_get_track_profile(t, &group->track_id);
  size_t fec_limit = tp_publication_fec_limit(t, &group->track_id);
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  bool all_ready = false;
  transport_deadline_meta_t deadline = tp_group_deadline(group, &profile);
  size_t cap = resolve_group_symbol_capacity(
      t, &group->track_id, &group->route_policy, deadline.importance_class,
      group_limit, &all_ready);
  if (!group->open_emitted) {
    if (!all_ready)
      return;
    if (cap != group->row_stride && !repack_pending_group_rows(group, cap))
      return;
  }
  if (profile.fec_enabled && !profile.fec_rateless &&
      group->symbol_count > QLINQ_RS_SUBBLOCK_MAX_SYMBOLS)
    return;
  size_t sym_size = group->symbol_size ? group->symbol_size : group->row_stride;
  if (profile.checkpoint_recovery) {
    tp_reap_expired_sent_cache(t, transport_now_ns(t));
    bool protect = !deadline.expires_at_ns &&
                   tp_checkpoint_cache_is_protected(t, &group->track_id);
    moq_object_t probe = {.track_id = group->track_id,
                          .group_id = group->group_id,
                          .object_id = object_id,
                          .data = group->data,
                          .size = (size_t)group->symbol_count * sym_size};
    if (!transport_sent_cache_can_store(&t->sent_cache, &probe, !protect))
      return;
  }
  fp_t horizon = transport_policy_remaining_horizon_ns(
      deadline.expires_at_ns, transport_now_ns(t),
      QLINQ_DEADLINE_DECODE_MARGIN_US);
  if (horizon <= 0)
    return;

  uint16_t prev_k =
      (cur->has_closed_block && cur->group_id == group->group_id &&
       object_id > 0 && cur->last_closed_object_id + 1U == object_id)
          ? cur->last_closed_k
          : 0;

  uint8_t pkt_buf[QLINQ_WIRE_FEC_HEADER_SIZE + QLINQ_FEC_MAX_SYMBOL_SIZE];
  size_t active_conns = transport_connection_count(t);
  for (size_t c = 0; c < active_conns; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!transport_publish_recipient_eligible(t, conn, &group->track_id))
      continue;
    if (conn->fec_blocks_symbols_sent[group - t->pending_groups] >=
        group->sealed_symbols)
      continue;
    uint64_t sub_id = 0;
    if (transport_subscriptions_find_id(&conn->send_subscriptions,
                                        &group->track_id, &sub_id) != 0)
      continue;
    if (transport_stream_control_pending(conn->stream))
      continue;
    uint16_t max_open_row = 0;
    for (uint16_t s = conn->fec_blocks_symbols_sent[group - t->pending_groups];
         s < group->sealed_symbols; s++) {
      if (group->rows[s].len > max_open_row)
        max_open_row = group->rows[s].len;
    }
    size_t open_wire =
        QLINQ_WIRE_FEC_HEADER_SIZE + (max_open_row ? max_open_row : sym_size);
    transport_publication_path_t paths[TRANSPORT_POLICY_PATHS];
    uint64_t admission_now = transport_now_ns(t);
    size_t path_count = transport_publish_collect_native_paths(
        t, conn, sym_size, open_wire, admission_now, deadline.importance_class,
        paths);
    size_t viable =
        tp_filter_deadline_viable_paths(conn, paths, path_count, horizon);
    tp_scope_publication_paths(t, conn, &group->route_policy, paths, viable);
    path_count = tp_keep_selected_paths(paths, viable);
    if (path_count == 0)
      continue;

    size_t count = group->sealed_symbols -
                   conn->fec_blocks_symbols_sent[group - t->pending_groups];
    bool has_prio =
        path_count > 1U && tp_sort_paths_by_priority(t, paths, path_count);
    size_t total_paths = path_count;
    size_t try_paths = path_count;
    if (has_prio) {
      uint32_t first_prio = tp_publication_path_priority(t, &paths[0]);
      try_paths = 1U;
      while (try_paths < total_paths &&
             tp_publication_path_priority(t, &paths[try_paths]) == first_prio)
        try_paths++;
    }
    transport_schedule_t sched;
    size_t rr = conn->round_robin_path;
    path_state_t states[TRANSPORT_POLICY_PATHS];
    size_t capacities[TRANSPORT_POLICY_PATHS];
    bool multipath_budget = false;
    bool scheduled = false;
    for (;;) {
      multipath_budget = try_paths > 1U;
      tp_build_path_states_and_caps(conn, paths, try_paths, horizon,
                                    admission_now, multipath_budget, states,
                                    capacities, NULL);
      transport_track_profile_t uncoded_prof = profile;
      uncoded_prof.proactive_fec = false;
      rr = conn->round_robin_path;
      bool built = transport_policy_build_schedule(
          &uncoded_prof, states, capacities, try_paths, count,
          QLINQ_FEC_MAX_TOTAL_SYMBOLS, group->priority, horizon, &rr, &sched);
      if (built) {
        if (has_prio && try_paths > 1U)
          tp_shift_schedule_to_preferred(t, paths, capacities, try_paths,
                                         horizon, &sched);
        if (tp_schedule_within_caps(&sched, capacities, try_paths, horizon,
                                    count)) {
          path_count = try_paths;
          scheduled = true;
          break;
        }
      }
      if (!has_prio || try_paths >= total_paths)
        break;
      uint32_t next_prio = tp_publication_path_priority(t, &paths[try_paths]);
      while (try_paths < total_paths &&
             tp_publication_path_priority(t, &paths[try_paths]) == next_prio)
        try_paths++;
    }
    if (!scheduled)
      continue;

    size_t bucket = (size_t)(group - t->pending_groups);
    size_t pinned = SIZE_MAX;
    size_t incumbent = conn->has_pinned_open_paths[bucket]
                           ? conn->pinned_open_quic_paths[bucket]
                           : SIZE_MAX;
    if (tp_publication_pin_eligible(&group->track_id, &profile,
                                    group->sealed_symbols, incumbent))
      pinned = tp_pin_open_schedule(conn, paths, path_count, &sched, capacities,
                                    count, incumbent, horizon);
    size_t start_s = conn->fec_blocks_symbols_sent[bucket];
    bool ok_all = true;
    uint64_t send_now_ns = transport_now_ns(t);
    for (size_t s = start_s; s < group->sealed_symbols; s++) {
      size_t scheduled =
          transport_path_select_physical(sched.paths, path_count, s - start_s);
      if (scheduled >= path_count || paths[scheduled].quic > UINT8_MAX) {
        ok_all = false;
        break;
      }
      size_t mapped = paths[scheduled].quic;
      uint16_t wire_len = group->rows[s].len;
      qlinq_wire_fec_header_t hdr = {.sub_id = sub_id,
                                     .is_keyframe = group->is_keyframe,
                                     .flags =
                                         QLINQ_WIRE_FEC_FLAG_SYMBOL_FRAMED |
                                         QLINQ_WIRE_FEC_FLAG_OPEN_BLOCK,
                                     .priority = group->priority,
                                     .path_id = (uint8_t)mapped,
                                     .group_id = group->group_id,
                                     .object_id = object_id,
                                     .symbol_index = (uint16_t)s,
                                     .total_symbols = 0,
                                     .data_symbols = 0,
                                     .symbol_size = (uint16_t)sym_size,
                                     .original_size = 0,
                                     .send_time_ns = send_now_ns,
                                     .wire_payload_size = wire_len,
                                     .prev_block_k = prev_k};
      stamp_pending_group_row(group, (uint16_t)s, hdr.send_time_ns, false);
      qlinq_wire_set_fec_deadline(
          &hdr, deadline.origin_time_ns, deadline.expires_at_ns,
          deadline.explicit_unlimited, hdr.send_time_ns);
      size_t pkt_len = qlinq_wire_write_fec_symbol(
          pkt_buf, sizeof(pkt_buf), hdr, group->data + s * group->row_stride);
      if (!pkt_len ||
          !tp_queue_fec_symbol(t, conn, &paths[scheduled], pkt_buf, pkt_len, 0,
                               &group->route_policy, deadline, true, wire_len,
                               multipath_budget)) {
        ok_all = false;
        break;
      }
      conn->has_pinned_open_paths[bucket] = pinned != SIZE_MAX;
      conn->pinned_open_quic_paths[bucket] = (uint8_t)mapped;
      group->rows[s].stamped = true;
      conn->fec_blocks_symbols_sent[group - t->pending_groups] =
          (uint16_t)(s + 1U);
      group->object_id = object_id;
      group->object_id_assigned = true;
      group->symbol_size = sym_size;
      group->open_emitted = true;
    }
    if (ok_all)
      conn->round_robin_path = rr;
  }
}

int64_t transport_publish_idle_frontier_deadline(const transport_t *t) {
  if (!t)
    return INT64_MAX;
  int64_t best = INT64_MAX;
  for (size_t i = 0; i < transport_fec_track_scan_limit(t); i++) {
    const transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *slot =
        transport_fec_track_active_group_const(ts);
    if (ts->active && ts->idle_frontier_pending && slot->has_closed_block &&
        slot->last_closed_k > 0 && ts->idle_frontier_due_ms < best)
      best = ts->idle_frontier_due_ms;
  }
  return best;
}

static bool enqueue_idle_frontier(transport_t *t,
                                  transport_fec_track_state_t *ts,
                                  const transport_track_group_slot_t *slot) {
  return tp_enqueue_block_frontier(
      t, ts, slot->group_id, slot->last_closed_object_id, slot->last_closed_k,
      false, false, slot->last_closed_expires_ns,
      slot->last_closed_explicit_unlimited);
}

void transport_publish_flush_idle_frontiers(transport_t *t, int64_t now_ms) {
  if (!t)
    return;
  for (size_t i = 0; i < transport_fec_track_scan_limit(t); i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *slot =
        transport_fec_track_active_group_const(ts);
    if (!ts->active || !ts->idle_frontier_pending)
      continue;
    if (!slot->has_closed_block || slot->last_closed_k == 0) {
      ts->idle_frontier_pending = false;
      continue;
    }
    if (now_ms < ts->idle_frontier_due_ms)
      continue;
    if (enqueue_idle_frontier(t, ts, slot))
      ts->idle_frontier_pending = false;
  }
}

void transport_publish_service_open_blocks(transport_t *t) {
  if (!t)
    return;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    transport_pending_group_t *group = &t->pending_groups[b];
    if (group->size && !group->pending && !group->retiring) {
      uint16_t prev_sealed = group->sealed_symbols;
      group->sealed_symbols = group->symbol_count;
      emit_open_systematic_symbols(t, group);
      if (group->sealed_symbols > prev_sealed) {
        bool emitted = false;
        for (size_t c = 0; c < transport_connection_count(t); c++) {
          if (transport_connection_at(t, c)->fec_blocks_symbols_sent[b] >
              prev_sealed) {
            emitted = true;
            break;
          }
        }
        if (!emitted)
          group->sealed_symbols = prev_sealed;
      }
    }
  }
  for (size_t i = 0; i < transport_fec_track_scan_limit(t); i++) {
    if (t->fec_tracks[i].active && t->fec_tracks[i].pending_frontier_count != 0)
      (void)tp_drain_pending_frontiers(t, &t->fec_tracks[i]);
  }
  uint64_t now_ns = transport_now_ns(t);
  size_t active_count = transport_connection_count(t);
  for (size_t i = 0; i < active_count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!tp_conn_control_stream_ready(conn))
      continue;
    for (size_t s = 0; s < conn->send_subscriptions.capacity; s++) {
      const track_subscription_t *sub = &conn->send_subscriptions.entries[s];
      if (!sub->active)
        continue;
      transport_checkpoint_ack_state_t *ack =
          transport_checkpoint_ack(conn, sub->sub_id);
      if (ack && ack->pending_window_count > 0)
        tp_service_expired_pending_windows(t, conn, &sub->track_id, sub->sub_id,
                                           ack, now_ns);
    }
  }
  for (size_t i = 0; i < transport_fec_track_scan_limit(t); i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    if (!ts->active)
      continue;
    if (ts->pending_frontier_count == 0 &&
        (tp_track_has_uncheckpointed_closed_group(ts) ||
         tp_track_uncheckpointed_objects(ts) > QLINQ_RECOVERY_WINDOW_OBJECTS ||
         (ts->deferred_retire_count != 0 &&
          tp_track_uncheckpointed_objects(ts) > 0)))
      (void)tp_flush_recovery_checkpoint(t, ts);
    if (ts->deferred_retire_count != 0)
      (void)tp_drain_deferred_retires(t, ts);
  }
}

static bool
pending_group_has_wire_progress(const transport_t *t,
                                const transport_pending_group_t *group) {
  if (group->open_emitted)
    return true;
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    const transport_conn_t *conn = transport_connection_at((transport_t *)t, i);
    if (conn && (conn->fec_groups_delivered[group - t->pending_groups] ||
                 conn->fec_blocks_symbols_sent[group - t->pending_groups] > 0))
      return true;
  }
  return false;
}

void tp_populate_sent_cache_deadline(sent_object_cache_t *ce,
                                     const transport_deadline_meta_t *dl) {
  ce->origin_time_ns = dl->origin_time_ns;
  ce->expires_at_ns = dl->expires_at_ns;
  ce->has_finite_record = dl->has_finite_record;
  ce->explicit_unlimited = dl->explicit_unlimited;
}

static void store_expired_group_cache(transport_t *t, const moq_object_t *obj,
                                      const transport_pending_group_t *group,
                                      const publication_frame_meta_t *meta,
                                      uint16_t prev_k, bool protect) {
  if (!transport_sent_cache_store(&t->sent_cache, obj, group->symbol_count,
                                  group->symbol_count,
                                  (uint16_t)group->row_stride, !protect))
    return;
  sent_object_cache_t *ce = transport_sent_cache_find(
      &t->sent_cache, &obj->track_id, obj->group_id, obj->object_id);
  if (!ce)
    return;
  ce->symbol_framed = true;
  ce->policy_initialized = true;
  tp_populate_sent_cache_deadline(ce, &meta->deadline);
  ce->max_framed_row_len = tp_longest_row(meta, 0, group->symbol_count);
  ce->prev_block_k = prev_k;
}

static qlinq_send_result_t handle_expired_pending_group(
    transport_t *t, transport_fec_track_state_t *track_state,
    transport_track_group_slot_t *cur, transport_pending_group_t *group,
    const transport_track_profile_t *group_profile, const moq_object_t *obj,
    const publication_frame_meta_t *meta, uint64_t object_id, uint16_t prev_k,
    bool had_open_emitted, bool admitting_record, bool *expired) {
  bool all_systematic_delivered = had_open_emitted;
  if (all_systematic_delivered) {
    size_t active_conns = transport_connection_count(t);
    bool any_eligible = false;
    for (size_t c = 0; c < active_conns; c++) {
      transport_conn_t *conn = transport_connection_at(t, c);
      if (!transport_publish_recipient_eligible(t, conn, &group->track_id))
        continue;
      any_eligible = true;
      if (conn->fec_blocks_symbols_sent[group - t->pending_groups] <
          group->symbol_count) {
        all_systematic_delivered = false;
        break;
      }
    }
    if (!any_eligible)
      all_systematic_delivered = false;
  }
  if (all_systematic_delivered && !group->retiring) {
    /* all source symbols already departed before deadline; close block with
     * zero late parity rather than retiring an already-transmitted block */
    if (group_profile->reactive_repair || group_profile->checkpoint_recovery) {
      bool protect = group_profile->checkpoint_recovery &&
                     tp_checkpoint_cache_is_protected(t, &group->track_id);
      store_expired_group_cache(t, obj, group, meta, prev_k, protect);
    }
    return QLINQ_SEND_SENT;
  }
  group->retiring = true;
  if (had_open_emitted && group_profile->checkpoint_recovery &&
      !transport_sent_cache_find(&t->sent_cache, &obj->track_id, obj->group_id,
                                 obj->object_id)) {
    bool protect = tp_checkpoint_cache_is_protected(t, &group->track_id);
    store_expired_group_cache(t, obj, group, meta, prev_k, protect);
  }
  tp_note_group_window_expiry(cur, meta->deadline.expires_at_ns);
  if (!tp_retire_pending_group(t, track_state, object_id)) {
    if (!tp_checkpoint_blocks_retirement(t, track_state) && !admitting_record)
      return QLINQ_SEND_WOULD_BLOCK;
    if (group_profile->checkpoint_recovery)
      tp_enqueue_deferred_retire(track_state, cur->group_id, object_id);
    (void)tp_enqueue_block_frontier(t, track_state, cur->group_id, object_id,
                                    group->symbol_count, false, true,
                                    meta->deadline.expires_at_ns, false);
  }
  if (!had_open_emitted)
    t->stats.ep.publish_expired_before_wire += group->record_count;
  if (expired)
    *expired = true;
  return QLINQ_SEND_SENT;
}

static void update_closed_block_frontier(
    transport_t *t, transport_fec_track_state_t *track_state,
    transport_track_group_slot_t *cur, const transport_pending_group_t *group,
    const transport_track_profile_t *group_profile,
    const publication_frame_meta_t *meta, uint64_t object_id, uint16_t closed_k,
    bool had_open_emitted, bool emit_frontier) {
  if (cur->has_closed_block && cur->last_closed_object_id > object_id) {
    (void)tp_enqueue_block_frontier(t, track_state, cur->group_id, object_id,
                                    closed_k, false, had_open_emitted,
                                    meta->deadline.expires_at_ns,
                                    meta->deadline.explicit_unlimited);
    return;
  }
  if (cur->has_closed_block && track_state->idle_frontier_pending &&
      (group->has_deadline_override || cur->last_closed_explicit_unlimited ||
       (cur->last_closed_expires_ns == 0) !=
           (meta->deadline.expires_at_ns == 0)))
    (void)tp_enqueue_block_frontier(
        t, track_state, cur->group_id, cur->last_closed_object_id,
        cur->last_closed_k, false, true, cur->last_closed_expires_ns,
        cur->last_closed_explicit_unlimited);
  cur->last_closed_expires_ns = meta->deadline.expires_at_ns;
  cur->last_closed_explicit_unlimited = meta->deadline.explicit_unlimited;
  cur->has_closed_block = true;
  cur->last_closed_object_id = object_id;
  cur->last_closed_k = closed_k;
  uint64_t default_age =
      group_profile->policy.enabled
          ? (uint64_t)group_profile->policy.max_object_age_ms *
                UINT64_C(1000000)
          : 0;
  bool overrides_default =
      group->has_deadline_override || meta->deadline.explicit_unlimited ||
      (default_age &&
       (!meta->deadline.expires_at_ns ||
        (meta->deadline.expires_at_ns >= meta->deadline.origin_time_ns &&
         meta->deadline.expires_at_ns - meta->deadline.origin_time_ns >
             default_age)));
  if (had_open_emitted || emit_frontier || overrides_default) {
    track_state->idle_frontier_pending = false;
    (void)tp_enqueue_block_frontier(
        t, track_state, cur->group_id, object_id, closed_k, false,
        had_open_emitted || overrides_default, meta->deadline.expires_at_ns,
        meta->deadline.explicit_unlimited);
  } else {
    int64_t now_ms = transport_now_ms(t);
    track_state->idle_frontier_pending = true;
    track_state->idle_frontier_due_ms =
        now_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS
            ? INT64_MAX
            : now_ms + QLINQ_GROUP_FLUSH_MS;
  }
}

static qlinq_send_result_t flush_group(transport_t *t,
                                       transport_pending_group_t *group,
                                       bool *expired, bool emit_frontier,
                                       bool admitting_record) {
  if (expired)
    *expired = false;
  if (group->size == 0)
    return QLINQ_SEND_SENT;
  transport_fec_track_state_t *track_state =
      tp_find_fec_track_state(t, &group->track_id, true);
  if (!track_state) {
    reset_pending_group(group);
    return QLINQ_SEND_FAILED;
  }
  if ((track_state->max_group_initialized &&
       group->group_id < track_state->max_seen_group_id) ||
      tp_track_is_group_closed(track_state, group->group_id)) {
    reset_pending_group(group);
    return QLINQ_SEND_INVALID;
  }
  if (!tp_sync_fec_track_group(t, track_state, group)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  if (track_state->pending_frontier_count >= QLINQ_PENDING_FRONTIER_SLOTS &&
      !tp_drain_pending_frontiers(t, track_state)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  /* A failed rolling checkpoint must be retried before admitting another
   * window. Otherwise a control-stream allocation failure can leave a gap
   * larger than the receiver's bounded recovery history. */
  transport_track_group_slot_t *cur =
      transport_fec_track_active_group(track_state);
  uint64_t object_id =
      tp_pending_group_bucket_object_id(t, group - t->pending_groups, cur);
  transport_track_profile_t group_profile =
      transport_get_track_profile(t, &group->track_id);
  transport_deadline_meta_t deadline = tp_group_deadline(group, &group_profile);
  if (!tp_group_checkpoint_ready(t, track_state, object_id) &&
      (!deadline.expires_at_ns ||
       tp_first_pending_object_id(t, &group->track_id, cur->group_id) <
           object_id)) {
    t->stats.ep.publish_blocked_sent_cache++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  group->sealed_symbols = group->symbol_count;
  size_t fec_limit = tp_publication_fec_limit(t, &group->track_id);
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!pending_group_has_wire_progress(t, group)) {
    bool all_ready = false;
    size_t peer_cap = resolve_group_symbol_capacity(
        t, &group->track_id, &group->route_policy, deadline.importance_class,
        group_limit, &all_ready);
    if (all_ready && peer_cap > QLINQ_WIRE_SYMBOL_FRAME_SIZE &&
        peer_cap < group->row_stride) {
      if (!repack_pending_group_rows(group, peer_cap)) {
        reset_pending_group(group);
        return QLINQ_SEND_FAILED;
      }
    }
    uint16_t max_row = 0;
    for (uint16_t s = 0; s < group->symbol_count; s++) {
      if (group->rows[s].len > max_row)
        max_row = group->rows[s].len;
    }
    if (max_row > QLINQ_WIRE_SYMBOL_FRAME_SIZE && max_row < group->row_stride)
      (void)repack_pending_group_rows(group, max_row);
    group->symbol_size = group->row_stride;
  } else if (group->symbol_size == 0) {
    group->symbol_size = group->row_stride;
  }

  group->object_id = object_id;
  group->object_id_assigned = true;
  uint16_t prev_k = (cur->has_closed_block && object_id > 0 &&
                     cur->last_closed_object_id + 1U == object_id)
                        ? cur->last_closed_k
                        : 0;
  moq_object_t obj = {.track_id = group->track_id,
                      .route_policy = group->route_policy,
                      .group_id = cur->group_id,
                      .object_id = object_id,
                      .data = group->data,
                      .size = (size_t)group->symbol_count * group->row_stride,
                      .is_keyframe = group->is_keyframe,
                      .priority = group->priority};
  freeze_pending_group_row_deltas(group, group->symbol_count,
                                  transport_now_ns(t));
  deadline.origin_time_ns = group->origin_time_ns;
  uint16_t row_lens[QLINQ_MAX_PENDING_GROUP_SYMBOLS];
  for (size_t i = 0; i < group->symbol_count; i++)
    row_lens[i] = group->rows[i].len;
  publication_frame_meta_t meta = {.symbol_framed = true,
                                   .deadline = deadline,
                                   .row_lens = row_lens,
                                   .prev_block_k = prev_k};
  bool was_pending = group->pending;
  bool had_open_emitted = group->open_emitted;
  group->pending = true;
  if (tp_pending_group_expired(t, group - t->pending_groups)) {
    qlinq_send_result_t exp_res = handle_expired_pending_group(
        t, track_state, cur, group, &group_profile, &obj, &meta, object_id,
        prev_k, had_open_emitted, admitting_record, expired);
    if (exp_res != QLINQ_SEND_SENT)
      return exp_res;
  } else {
    if (!tp_publication_valid(t, &obj)) {
      if (was_pending || had_open_emitted) {
        if (cur->next_object_id <= object_id)
          cur->next_object_id = object_id + 1U;
        cur->has_objects = true;
      }
      reset_pending_group(group);
      return QLINQ_SEND_INVALID;
    }
    qlinq_send_result_t result =
        tp_publish_object_ex(t, &obj, fec_limit, &meta, group);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL)
      return result;
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS) {
      if (was_pending || had_open_emitted) {
        if (cur->next_object_id <= object_id)
          cur->next_object_id = object_id + 1U;
        cur->has_objects = true;
      }
      reset_pending_group(group);
      return result;
    }
  }
  uint16_t closed_k = group->symbol_count;
  bool retired_block = group->retiring;
  if (!retired_block)
    tp_note_group_window_expiry(cur, meta.deadline.expires_at_ns);
  if (cur->next_object_id <= object_id)
    cur->next_object_id = object_id + 1U;
  cur->has_objects = true;
  track_state->finished = false;
  if (!retired_block && closed_k > 0)
    update_closed_block_frontier(t, track_state, cur, group, &group_profile,
                                 &meta, object_id, closed_k, had_open_emitted,
                                 emit_frontier);
  reset_pending_group(group);
  if (transport_get_track_profile(t, &track_state->track_id)
          .checkpoint_recovery &&
      cur->next_object_id % QLINQ_RECOVERY_WINDOW_OBJECTS == 0) {
    (void)tp_flush_recovery_checkpoint(t, track_state);
  }
  return QLINQ_SEND_SENT;
}

bool transport_publish_flush_group_bucket(transport_t *t, size_t bucket_index) {
  if (!t || bucket_index >= TRANSPORT_MAX_GROUP_BUCKETS)
    return false;
  qlinq_send_result_t result =
      flush_group(t, &t->pending_groups[bucket_index], NULL, true, false);
  return result == QLINQ_SEND_SENT || result == QLINQ_SEND_NO_SUBSCRIBERS;
}

bool transport_publish_flush_grouped(transport_t *t) {
  if (!t)
    return false;
  bool all_flushed = true;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size == 0)
      continue;
    if (!transport_publish_flush_group_bucket(t, b))
      all_flushed = false;
  }
  return all_flushed;
}

bool transport_publish_flush(transport_t *t) {
  if (!transport_owner_ok(t) || !transport_publish_flush_grouped(t))
    return false;
  bool succeeded = true;
  for (size_t i = 0; i < transport_fec_track_scan_limit(t); i++) {
    transport_fec_track_state_t *ts = &t->fec_tracks[i];
    const transport_track_group_slot_t *slot =
        transport_fec_track_active_group_const(ts);
    if (ts->active && ts->idle_frontier_pending && slot->has_closed_block &&
        slot->last_closed_k > 0) {
      if (!enqueue_idle_frontier(t, ts, slot))
        succeeded = false;
    }
    if (ts->active && !tp_drain_pending_frontiers(t, ts))
      succeeded = false;
    if (!tp_flush_recovery_checkpoint(t, ts) ||
        !tp_drain_deferred_retires(t, ts))
      succeeded = false;
  }
  return succeeded;
}

bool transport_publish_finish_grouped(transport_t *t,
                                      const moq_track_id_t *track_id,
                                      uint64_t *final_object_id,
                                      bool *has_objects) {
  if (!t || !track_id || !final_object_id || !has_objects)
    return false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size > 0 &&
        transport_track_id_equal(&t->pending_groups[b].track_id, track_id) &&
        !transport_publish_flush_group_bucket(t, b))
      return false;
  }
  transport_fec_track_state_t *state =
      tp_find_fec_track_state(t, track_id, false);
  const transport_track_group_slot_t *slot =
      state ? transport_fec_track_active_group_const(state) : NULL;
  if (state && state->idle_frontier_pending && slot->has_closed_block &&
      slot->last_closed_k > 0 &&
      !tp_enqueue_block_frontier(
          t, state, slot->group_id, slot->last_closed_object_id,
          slot->last_closed_k, false, false, slot->last_closed_expires_ns,
          slot->last_closed_explicit_unlimited))
    return false;
  if (state && !tp_drain_pending_frontiers(t, state))
    return false;
  *has_objects = slot && slot->has_objects && slot->next_object_id > 0;
  *final_object_id = *has_objects ? slot->next_object_id - 1U : 0;
  return true;
}

bool tp_publication_needs_group(transport_t *t, const moq_object_t *obj) {
  size_t count = transport_connection_count(t);
  for (size_t i = 0; i < count; i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (transport_publish_recipient_eligible(t, conn, &obj->track_id))
      return true;
  }
  return false;
}

bool tp_record_fits_fec_limit(size_t rec_size, size_t fec_limit) {
  if (rec_size == 0 || rec_size > TRANSPORT_MAX_FEC_RECORD_SIZE ||
      fec_limit <= QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return false;
  size_t max_stride = fec_limit < QLINQ_FEC_MAX_SYMBOL_SIZE
                          ? fec_limit
                          : QLINQ_FEC_MAX_SYMBOL_SIZE;
  size_t max_payload = max_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE;
  size_t frags = (rec_size + max_payload - 1U) / max_payload;
  if (frags == 0 || frags > QLINQ_MAX_PENDING_GROUP_SYMBOLS)
    return false;
  if (frags > (SIZE_MAX - rec_size) / QLINQ_WIRE_SYMBOL_FRAME_SIZE)
    return false;
  return rec_size + frags * QLINQ_WIRE_SYMBOL_FRAME_SIZE <= fec_limit;
}

static qlinq_send_result_t select_group_bucket(transport_t *t,
                                               const moq_object_t *obj,
                                               size_t *out_bucket) {
  bool default_bucket = !obj->route_policy.enabled &&
                        obj->route_policy.tag == 0 &&
                        obj->fec_bucket_class == 0;
  if (default_bucket && (t->pending_groups[0].size == 0 ||
                         transport_group_matches_bucket(
                             &t->pending_groups[0], &obj->route_policy, 0))) {
    *out_bucket = 0;
    return QLINQ_SEND_SENT;
  }
  size_t matching = SIZE_MAX;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    const transport_pending_group_t *g = &t->pending_groups[b];
    if (!g->size || !transport_group_matches_bucket(g, &obj->route_policy,
                                                    obj->fec_bucket_class))
      continue;
    if (transport_track_id_equal(&g->track_id, &obj->track_id) &&
        g->priority == obj->priority) {
      matching = b;
      break;
    }
    if (matching == SIZE_MAX)
      matching = b;
  }
  if (matching != SIZE_MAX) {
    *out_bucket = matching;
    return QLINQ_SEND_SENT;
  }
  for (size_t i = 0; i < TRANSPORT_MAX_GROUP_BUCKETS; i++) {
    size_t b = default_bucket ? i : (i + 1U) % TRANSPORT_MAX_GROUP_BUCKETS;
    if (t->pending_groups[b].size == 0) {
      *out_bucket = b;
      return QLINQ_SEND_SENT;
    }
  }
  for (size_t i = 0; i < TRANSPORT_MAX_GROUP_BUCKETS; i++) {
    size_t b = (i + 1U) % TRANSPORT_MAX_GROUP_BUCKETS;
    qlinq_send_result_t res =
        flush_group(t, &t->pending_groups[b], NULL, true, false);
    if (res == QLINQ_SEND_SENT || res == QLINQ_SEND_NO_SUBSCRIBERS) {
      *out_bucket = b;
      return QLINQ_SEND_SENT;
    }
    if (res != QLINQ_SEND_WOULD_BLOCK && res != QLINQ_SEND_PARTIAL)
      return QLINQ_SEND_FAILED;
  }
  return QLINQ_SEND_WOULD_BLOCK;
}

qlinq_send_result_t tp_group_record(transport_t *t, const moq_object_t *obj,
                                    size_t fec_limit) {
  size_t group_limit = fec_limit < TRANSPORT_MAX_FEC_GROUP_SIZE
                           ? fec_limit
                           : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!tp_record_fits_fec_limit(obj->size, fec_limit) ||
      !tp_track_group_within_lifetime(t, &obj->track_id, obj->group_id))
    return QLINQ_SEND_INVALID;
  size_t bucket_index;
  transport_publication_attempt_t *attempt = t->publication_attempt;
  t->publication_attempt = NULL;
  qlinq_send_result_t selection = select_group_bucket(t, obj, &bucket_index);
  t->publication_attempt = attempt;
  if (selection != QLINQ_SEND_SENT) {
    if (selection == QLINQ_SEND_WOULD_BLOCK && attempt)
      attempt->retryable = true;
    return selection;
  }
  transport_pending_group_t *group = &t->pending_groups[bucket_index];

  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; ++b) {
    transport_pending_group_t *other = &t->pending_groups[b];
    if (other != group && other->size && other->group_id < obj->group_id &&
        transport_track_id_equal(&other->track_id, &obj->track_id)) {
      t->publication_attempt = NULL;
      bool flushed = transport_publish_flush_group_bucket(t, b);
      t->publication_attempt = attempt;
      if (flushed)
        continue;
      if (attempt)
        attempt->retryable = true;
      return QLINQ_SEND_WOULD_BLOCK;
    }
  }
  transport_track_profile_t rec_profile =
      transport_get_track_profile(t, &obj->track_id);
  uint64_t rec_now_ns = transport_now_ns(t);
  uint64_t rec_expires_ns = 0;
  if (attempt && attempt->cutoff_ns) {
    rec_expires_ns = attempt->cutoff_ns;
  } else if (!transport_repair_policy_record_expiry_ns(
                 &rec_profile.policy, obj->deadline_mode,
                 obj->deadline_budget_us, rec_now_ns, &rec_expires_ns)) {
    return QLINQ_SEND_INVALID;
  }

  bool must_flush = false;
  if (group->size > 0) {
    size_t max_payload = group->row_stride > QLINQ_WIRE_SYMBOL_FRAME_SIZE
                             ? group->row_stride - QLINQ_WIRE_SYMBOL_FRAME_SIZE
                             : 1U;
    size_t frags = (obj->size + max_payload - 1U) / max_payload;
    size_t framed_add = obj->size + frags * QLINQ_WIRE_SYMBOL_FRAME_SIZE;
    size_t growth = coalesced_record_growth(group, obj->size);
    if (growth != 0) {
      frags = 0;
      framed_add = growth;
    }
    /* A single large DATA record still uses the PR3 closed-block limit.
     * Bound only growth of the open systematic window. */
    size_t window_limit =
        (obj->track_id.flags & MOQ_TRACK_FLAG_FEC_ENABLED) &&
                !(obj->track_id.flags & MOQ_TRACK_FLAG_FEC_RATELESS)
            ? QLINQ_RS_SUBBLOCK_MAX_SYMBOLS
            : QLINQ_MAX_PENDING_GROUP_SYMBOLS;
    bool rec_is_explicit_unlim =
        rec_expires_ns == 0 && obj->deadline_mode == QLINQ_DEADLINE_NONE;
    bool min_member_expired =
        group->min_expires_ns != 0 && transport_policy_remaining_horizon_ns(
                                          group->min_expires_ns, rec_now_ns,
                                          QLINQ_DEADLINE_DECODE_MARGIN_US) <= 0;
    bool extends_open_deadline =
        group->open_emitted && group->deadline_resolved &&
        ((!group->has_unlimited_record &&
          (rec_expires_ns == 0 || rec_expires_ns > group->max_expires_ns)) ||
         (group->has_unlimited_record &&
          !group->has_explicit_unlimited_record && rec_is_explicit_unlim));
    must_flush =
        min_member_expired || extends_open_deadline || group->pending ||
        tp_pending_group_expired(t, group - t->pending_groups) ||
        !transport_track_id_equal(&group->track_id, &obj->track_id) ||
        group->group_id != obj->group_id || group->priority != obj->priority ||
        !transport_group_matches_bucket(group, &obj->route_policy,
                                        obj->fec_bucket_class) ||
        group->record_count >= QLINQ_MAX_PENDING_GROUP_RECORDS ||
        group->symbol_count + frags > window_limit ||
        framed_add > group_limit || group->size > group_limit - framed_add;
  }

  if (must_flush) {
    bool switching_track =
        !transport_track_id_equal(&group->track_id, &obj->track_id);
    t->publication_attempt = NULL;
    qlinq_send_result_t result =
        flush_group(t, group, NULL, switching_track, true);
    t->publication_attempt = attempt;
    /* This record has not been admitted while an earlier group is pending,
     * even when that group has already reached some recipients. */
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL) {
      if (attempt)
        attempt->retryable = true;
      return QLINQ_SEND_WOULD_BLOCK;
    }
    if (result != QLINQ_SEND_SENT && result != QLINQ_SEND_NO_SUBSCRIBERS)
      return QLINQ_SEND_FAILED;
    if (!tp_track_group_within_lifetime(t, &obj->track_id, obj->group_id))
      return QLINQ_SEND_INVALID;
  }

  if (attempt && attempt->cutoff_ns &&
      transport_sample_now_ns(t) >= attempt->cutoff_ns) {
    attempt->terminal = true;
    t->stats.ep.publish_expired_before_wire++;
    return QLINQ_SEND_WOULD_BLOCK;
  }
  uint64_t now = transport_now_ms(t);
  if (group->size == 0) {
    size_t count = transport_connection_count(t);
    for (size_t i = 0; i < count; i++) {
      transport_conn_t *peer = transport_connection_at(t, i);
      peer->fec_groups_delivered[group - t->pending_groups] = false;
      peer->has_pinned_open_paths[group - t->pending_groups] = false;
      peer->fec_blocks_symbols_sent[group - t->pending_groups] = 0;
      peer->fec_blocks_total_planned[group - t->pending_groups] = 0;
    }
    group->started_at_ms = now;
    group->origin_time_ns = group->started_at_ns = rec_now_ns;
    group->flush_retry_at_ms = 0;
    group->flush_retry_cache_releases = 0;
    group->track_id = obj->track_id;
    group->group_id = obj->group_id;
    group->priority = obj->priority;
    group->is_keyframe = obj->is_keyframe;
    group->route_policy = obj->route_policy;
    group->fec_bucket_class = obj->fec_bucket_class;
    group->object_id = 0;
    group->object_id_assigned = false;
    group->symbol_size = 0;
    group->symbol_count = 0;
    group->sealed_symbols = 0;
    group->raw_size = 0;
    group->record_count = 0;
    group->open_emitted = false;
    group->retiring = false;
    uint8_t importance_class = transport_classify_object_importance(
        &obj->track_id, obj->is_keyframe, obj->priority,
        rec_profile.checkpoint_recovery, rec_expires_ns, NULL);
    group->row_stride =
        resolve_group_symbol_capacity(t, &obj->track_id, &obj->route_policy,
                                      importance_class, group_limit, NULL);
    if (group->row_stride <= QLINQ_WIRE_SYMBOL_FRAME_SIZE)
      return QLINQ_SEND_INVALID;
  } else if (obj->is_keyframe) {
    group->is_keyframe = true;
  }

  if (obj->size > SIZE_MAX - group->raw_size ||
      !ensure_group_raw_capacity(group, group->raw_size + obj->size))
    return QLINQ_SEND_FAILED;
  bool rec_exp_unlim =
      rec_expires_ns == 0 && obj->deadline_mode == QLINQ_DEADLINE_NONE;
  group->raw_records[group->record_count] =
      (transport_pending_raw_record_t){.offset = group->raw_size,
                                       .length = obj->size,
                                       .expires_ns = rec_expires_ns,
                                       .explicit_unlimited = rec_exp_unlim};
  memcpy(group->raw_data + group->raw_size, obj->data, obj->size);
  group->raw_size += obj->size;
  group->deadline_resolved = true;
  if (obj->deadline_mode != QLINQ_DEADLINE_INHERIT)
    group->has_deadline_override = true;
  if (rec_expires_ns == 0) {
    group->has_unlimited_record = true;
    if (rec_exp_unlim)
      group->has_explicit_unlimited_record = true;
  } else {
    if (group->min_expires_ns == 0 || rec_expires_ns < group->min_expires_ns)
      group->min_expires_ns = rec_expires_ns;
    if (rec_expires_ns > group->max_expires_ns)
      group->max_expires_ns = rec_expires_ns;
  }

  if (!pack_record_into_group_rows(group, (uint8_t)group->record_count,
                                   obj->data, obj->size, rec_expires_ns,
                                   rec_exp_unlim, true)) {
    if (group->record_count == 0)
      reset_pending_group(group);
    return QLINQ_SEND_FAILED;
  }
  group->record_count++;

  if (obj->flush_fec_block ||
      group->record_count >= QLINQ_MAX_PENDING_GROUP_RECORDS ||
      group->size >= group_limit || group->symbol_count >= 32U) {
    bool expired;
    qlinq_send_result_t result = flush_group(t, group, &expired, false, false);
    if (result == QLINQ_SEND_WOULD_BLOCK || result == QLINQ_SEND_PARTIAL) {
      if (obj->flush_fec_block)
        group->pending = true;
      return QLINQ_SEND_BUFFERED;
    }
    /* an expired block's object id is retired; the caller must not retry it */
    if (result == QLINQ_SEND_SENT && expired) {
      if (attempt)
        attempt->terminal = true;
      return QLINQ_SEND_PARTIAL;
    }
    return result == QLINQ_SEND_SENT && !expired ? QLINQ_SEND_SENT
                                                 : QLINQ_SEND_FAILED;
  }
  if (group->sealed_symbols > 0)
    emit_open_systematic_symbols(t, group);
  return QLINQ_SEND_BUFFERED;
}
