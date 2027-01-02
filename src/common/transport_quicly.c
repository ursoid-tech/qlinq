/* transport_quicly.c */

#include "transport_quicly_internal.h"

bool transport_owner_ok(transport_t *t) {
  if (!t)
    return false;
  if (pthread_equal(t->owner_thread, pthread_self()))
    return !t->log_callback_active && !t->interface_callback_active &&
           !t->track_admission_callback_active && !t->host_callback_active &&
           !t->scheduler_callback_active;
  atomic_fetch_add_explicit(&t->cross_thread_violations, 1,
                            memory_order_relaxed);
  return false;
}

bool transport_authorize_track_subscription(transport_t *t,
                                            transport_conn_t *conn,
                                            const moq_track_id_t *track_id) {
  if (!t || !conn || !track_id)
    return false;
  if (!t->track_admission_callback)
    return true;
  bool prev = t->track_admission_callback_active;
  t->track_admission_callback_active = true;
  bool allowed =
      t->track_admission_callback(t->track_admission_user_data, conn, track_id);
  t->track_admission_callback_active = prev;
  return allowed;
}

void transport_emit_event(transport_t *t, const transport_event_t *event) {
  if (!t || !event)
    return;
  if (event->conn && event->type != TRANSPORT_EVENT_DISCONNECTED &&
      !transport_tls_application_allowed(event->conn))
    return;
  t->callback_depth++;
  t->stats.events_emitted++;
  t->callback(t->user_data, event);
  t->callback_depth--;
}

void transport_log(transport_t *t, qlinq_log_level_t level,
                   const char *component, uint32_t connection_id,
                   size_t path_index, const char *format, ...) {
  if (!t || !component || !format)
    return;
  char message[512];
  va_list args;
  va_start(args, format);
  (void)vsnprintf(message, sizeof(message), format, args);
  va_end(args);
  qlinq_log_event_t event = {.level = level,
                             .component = component,
                             .peer_id = connection_id,
                             .path_index = path_index,
                             .message = message};
  if (t->log_callback) {
    t->log_callback_active = true;
    t->log_callback(t->log_user_data, &event);
    t->log_callback_active = false;
  }
}

static void log_config_error(const transport_config_t *config,
                             const char *component, const char *format, ...) {
  if (!config || !config->log_callback || !component || !format)
    return;
  char message[512];
  va_list args;
  va_start(args, format);
  (void)vsnprintf(message, sizeof(message), format, args);
  va_end(args);
  qlinq_log_event_t event = {.level = QLINQ_LOG_ERROR,
                             .component = component,
                             .peer_id = 0,
                             .path_index = SIZE_MAX,
                             .message = message};
  config->log_callback(config->log_user_data, &event);
}

void tq_accumulate_egress_stats(transport_stats_t *stats,
                                const transport_egress_t *egress,
                                bool dropping_pending) {
  stats->udp_packets_sent += egress->packets_sent;
  stats->udp_bytes_sent += egress->bytes_sent;
  stats->ep.udp_would_block += egress->would_block;
  stats->ep.udp_send_errors += egress->send_errors;
  stats->egress_packets_queued += egress->packets_queued;
  stats->egress_bytes_queued += egress->bytes_queued;
  stats->ep.egress_packets_dropped +=
      egress->packets_dropped + (dropping_pending ? egress->count : 0U);
  if (egress->peak_count > stats->ep.egress_peak_packets)
    stats->ep.egress_peak_packets = egress->peak_count;
  if (egress->peak_bytes > stats->ep.egress_peak_bytes)
    stats->ep.egress_peak_bytes = egress->peak_bytes;
}

static void set_address_port(struct sockaddr_storage *address, uint16_t port) {
  if (address->ss_family == AF_INET)
    ((struct sockaddr_in *)address)->sin_port = htons(port);
  else
    ((struct sockaddr_in6 *)address)->sin6_port = htons(port);
}

static bool parse_address(const char *host, uint16_t port,
                          struct sockaddr_storage *address, socklen_t *length) {
  memset(address, 0, sizeof(*address));
  void *ip;
  if (strchr(host, ':')) {
    address->ss_family = AF_INET6;
    ip = &((struct sockaddr_in6 *)address)->sin6_addr;
    *length = sizeof(struct sockaddr_in6);
  } else {
    address->ss_family = AF_INET;
    ip = &((struct sockaddr_in *)address)->sin_addr;
    *length = sizeof(struct sockaddr_in);
  }
  set_address_port(address, port);
  return inet_pton(address->ss_family, host, ip) == 1;
}

static void close_local_path(transport_local_path_t *socket) {
  if (socket->owner && socket->drive_id) {
    transport_t *t = socket->owner;
    transport_drive_path_t path = transport_local_path_info(socket);
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
  }
  transport_egress_destroy(&socket->egress);
  *socket = (transport_local_path_t){
      .egress_id = -1, .uplink_id = UINT8_MAX, .remote_index = SIZE_MAX};
}

static ssize_t submit_to_host(void *context, int fd,
                              const struct sockaddr *destination,
                              socklen_t destination_len,
                              const struct sockaddr *source, uint32_t ifindex,
                              const struct iovec *datagrams, size_t count,
                              size_t gso, uint8_t ecn) {
  transport_t *t = context;
  for (size_t i = 0; i < t->socket_count; i++)
    if (t->sockets[i].egress_id == fd) {
      const transport_local_path_t *socket = &t->sockets[i];
      transport_drive_path_t path = transport_local_path_info(socket);
      if (!source || source->sa_family == AF_UNSPEC)
        source = (const struct sockaddr *)&path.local;
      if (ifindex == 0)
        ifindex = path.interface_index;
      if (path.restrict_egress &&
          (!path.egress_confined || ifindex == 0 ||
           (path.interface_index != 0 && ifindex != path.interface_index) ||
           transport_address_is_wildcard(source))) {
        errno = ENETUNREACH;
        return -1;
      }
      t->host_callback_active = true;
      ssize_t n = t->drive_host.send(t->drive_host.context, &path, source,
                                     destination, destination_len, ifindex, ecn,
                                     gso, datagrams, count);
      t->host_callback_active = false;
      return n;
    }
  errno = ENODEV;
  return -1;
}

static transport_conn_t *egress_connection(transport_t *t, uint32_t id) {
  for (size_t i = 0; i < transport_connection_count(t); i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->id == id)
      return conn;
  }
  return NULL;
}

static int restage_retained_fec(void *context,
                                const transport_egress_meta_t *meta) {
  transport_t *t = context;
  transport_conn_t *conn = egress_connection(t, meta->peer_id);
  if (!conn || !conn->quic)
    return -1;
  quicly_path_stats_t stats;
  const transport_local_path_t *socket =
      tq_native_path_socket_stats(conn, meta->quic_path, &stats);
  if (!socket || socket->incarnation != meta->socket_incarnation ||
      !quicly_is_path_available(conn->quic, meta->quic_path) ||
      transport_conn_path_is_suspect(conn, &stats))
    return -1;
  if (t->drive_host.writable) {
    transport_drive_path_t path = transport_local_path_info(socket);
    t->host_callback_active = true;
    bool writable = t->drive_host.writable(t->drive_host.context, &path);
    t->host_callback_active = false;
    if (!writable)
      return 0;
  }
  if (conn->rack_ring_active_count != 0 && meta->fec_data) {
    qlinq_wire_fec_header_t hdr;
    if (qlinq_wire_decode_fec_header(meta->fec_data, meta->fec_size, &hdr) ==
        QLINQ_WIRE_OK) {
      /* retire original EAGAIN-dropped token so loss is not double-counted */
      for (size_t k = 0; k < TRANSPORT_RACK_RING_CAP; k++) {
        transport_rack_inflight_t *slot = &conn->rack_ring[k];
        if (slot->active && slot->sub_id == hdr.sub_id &&
            slot->group_id == hdr.group_id &&
            slot->object_id == hdr.object_id &&
            slot->symbol_index == hdr.symbol_index) {
          tq_rack_ring_erase_at(conn, k);
          break;
        }
      }
    }
  }
  size_t limit = quicly_get_datagram_frame_mtu(conn->quic, meta->quic_path);
  return tq_stage_datagram(conn, meta->quic_path, limit,
                           ptls_iovec_init(meta->fec_data, meta->fec_size),
                           meta->work_id, meta->reason, &meta->route_policy,
                           meta->deadline, true)
             ? 1
             : -1;
}

static bool validate_socket_egress_packet(void *context, int fd,
                                          const transport_egress_meta_t *meta) {
  if (!meta || !meta->has_app_payload)
    return true;
  transport_t *t = context;
  if (!t)
    return false;
  if (meta->cutoff_ns && transport_now_ns(t) >= meta->cutoff_ns)
    return false;
  if (meta->deadline.is_repair) {
    transport_conn_t *conn = egress_connection(t, meta->peer_id);
    if (!conn || tq_obsolete_repair(conn, &meta->deadline))
      return false;
  }
  for (size_t i = 0; i < t->socket_count; i++) {
    const transport_local_path_t *socket = &t->sockets[i];
    if (socket->egress_id != fd)
      continue;
    if (meta->socket_incarnation != 0 &&
        socket->incarnation != meta->socket_incarnation)
      return false;
    if (meta->uplink_id != UINT8_MAX && socket->uplink_id != meta->uplink_id)
      return false;
    if (!qlinq_route_policy_allows_uplink(
            &meta->route_policy, socket->uplink_id, socket->egress_confined))
      return false;
    return true;
  }
  return false;
}

static void record_socket_egress_outcome(void *context, int fd,
                                         const transport_egress_meta_t *meta,
                                         size_t packets, size_t bytes,
                                         bool sent) {
  (void)fd;
  if (!meta || !meta->has_app_payload)
    return;
  transport_t *t = context;
  if (!sent) {
    bool expired = meta->cutoff_ns && transport_now_ns(t) >= meta->cutoff_ns;
    transport_conn_t *conn =
        meta->deadline.is_repair ? egress_connection(t, meta->peer_id) : NULL;
    bool obsolete = conn && tq_obsolete_repair(conn, &meta->deadline);
    if (expired || obsolete)
      tq_count_deadline_drop(t, expired, meta->deadline.is_repair);
  }
  tq_emit_scheduler_outcome(context,
                            sent ? QLINQ_SCHEDULER_OUTCOME_SENT
                                 : QLINQ_SCHEDULER_OUTCOME_CANCELED,
                            meta->work_id, meta->peer_id, meta->uplink_id,
                            meta->route_policy.tag, packets, bytes);
}

static size_t configured_address_index(const transport_t *t,
                                       const struct sockaddr_storage *address) {
  for (size_t i = 0; i < t->num_configured_bind_addrs; i++) {
    const struct sockaddr *configured =
        (const struct sockaddr *)&t->configured_bind_addrs[i];
    if (!transport_address_is_wildcard(configured) &&
        transport_address_equal(configured, (const struct sockaddr *)address))
      return i;
  }
  return SIZE_MAX;
}

uint8_t transport_resolve_uplink_id(const transport_t *t, const char *name) {
  if (!t || !name || !name[0])
    return UINT8_MAX;
  for (size_t i = 0; i < t->num_path_interface_names; i++) {
    if (strcmp(t->path_interface_names[i], name) == 0)
      return (uint8_t)i;
  }
  return UINT8_MAX;
}

uint32_t transport_configured_uplink_mask(const transport_t *t) {
  if (!t)
    return 0;
  if (t->num_path_interface_names > 0)
    return (uint32_t)((UINT64_C(1) << t->num_path_interface_names) - 1U);
  uint32_t mask = 0;
  for (size_t i = 0; i < t->num_configured_bind_addrs && i < 32U; i++) {
    if (!transport_address_is_wildcard(
            (const struct sockaddr *)&t->configured_bind_addrs[i]))
      mask |= UINT32_C(1) << i;
  }
  return mask;
}

uint32_t transport_active_uplink_mask(const transport_t *t) {
  if (!t)
    return 0;
  uint32_t mask = 0;
  for (size_t i = 0; i < t->socket_count; i++) {
    if (t->sockets[i].uplink_id < TRANSPORT_MAX_PATHS)
      mask |= UINT32_C(1) << t->sockets[i].uplink_id;
  }
  return mask;
}

/* install logical path after host open and egress allocation succeed */
static uint64_t egress_now_ns(void *context) {
  return transport_now_ns((const transport_t *)context);
}

static uint8_t resolve_socket_uplink_id(const transport_t *t,
                                        const char *interface_name,
                                        const struct sockaddr_storage *addr) {
  uint8_t uplink_id = transport_resolve_uplink_id(t, interface_name);
  if (uplink_id == UINT8_MAX && t->num_path_interface_names == 0) {
    size_t cfg_idx = configured_address_index(t, addr);
    if (cfg_idx < TRANSPORT_MAX_PATHS)
      uplink_id = (uint8_t)cfg_idx;
    else if (t->num_configured_bind_addrs == 1 &&
             transport_address_is_wildcard(
                 (const struct sockaddr *)&t->configured_bind_addrs[0]) &&
             transport_address_is_wildcard((const struct sockaddr *)addr))
      uplink_id = 0;
  }
  return uplink_id;
}

bool transport_drive_update_path_interface(
    transport_t *t, uint64_t path_id, const char *interface_name,
    const qlinq_uplink_policy_t *single_path_policy) {
  if (!transport_owner_ok(t) || !interface_name)
    return false;
  for (size_t i = 0; i < t->socket_count; i++) {
    transport_local_path_t *socket = &t->sockets[i];
    if (socket->drive_id != path_id)
      continue;
    tq_copy_interface_name(socket->interface_name, interface_name);
    uint8_t uplink_id = resolve_socket_uplink_id(t, socket->interface_name,
                                                 &socket->local_addr);
    bool changed = (socket->uplink_id != uplink_id);
    if (changed) {
      socket->uplink_id = uplink_id;
      t->topology_generation++;
    }
    if (single_path_policy && t->num_path_interface_names == 0 &&
        uplink_id < TRANSPORT_MAX_PATHS) {
      if (t->uplink_policies[uplink_id].priority !=
              single_path_policy->priority ||
          t->uplink_policies[uplink_id].max_bytes_per_second !=
              single_path_policy->max_bytes_per_second) {
        t->uplink_policies[uplink_id] = *single_path_policy;
        transport_rate_bucket_set(&t->uplink_rate_buckets[uplink_id],
                                  single_path_policy->max_bytes_per_second, 0);
        changed = true;
      }
    }
    socket->egress.rate_bucket = uplink_id < TRANSPORT_MAX_PATHS
                                     ? &t->uplink_rate_buckets[uplink_id]
                                     : &socket->egress.local_rate_bucket;
    if (changed) {
      size_t conns = transport_connection_count(t);
      for (size_t c = 0; c < conns; c++) {
        transport_conn_t *conn = transport_connection_at(t, c);
        if (conn) {
          conn->admission_retry_at_ns = 0;
          conn->rate_retry_at_ns = 0;
          conn->scheduler_retry_pending = false;
          conn->scheduler_retry_at_ms = 0;
        }
      }
    }
    return true;
  }
  return false;
}

const char *transport_engine_open_path(transport_t *t,
                                       transport_local_path_t *socket) {
  const char *error = "host path creation failed";
  socket->owner = t;
  if (t->next_drive_id >= INT_MAX)
    return "path identity space exhausted";
  uint64_t identity = ++t->next_drive_id;
  uint8_t uplink_id =
      resolve_socket_uplink_id(t, socket->interface_name, &socket->local_addr);
  bool restrict_egress = socket->restrict_egress ||
                         (t->num_path_interface_names > 0 &&
                          t->drive_host.supports_egress_confinement &&
                          !transport_address_is_wildcard(
                              (const struct sockaddr *)&socket->local_addr));
  transport_drive_path_t path = {.id = identity,
                                 .local = socket->local_addr,
                                 .local_len = socket->local_addr_len,
                                 .interface_index = socket->interface_index,
                                 .uplink_id = uplink_id,
                                 .incarnation = identity,
                                 .restrict_egress = restrict_egress};
  tq_copy_interface_name(path.interface_name, socket->interface_name);
  t->host_callback_active = true;
  sa_family_t family = path.local.ss_family;
  bool opened = t->drive_host.open(t->drive_host.context, &path);
  t->host_callback_active = false;
  if (!opened)
    return error;
  if (path.id != identity || path.incarnation != identity ||
      path.local.ss_family != family ||
      path.local_len != (family == AF_INET ? sizeof(struct sockaddr_in)
                                           : sizeof(struct sockaddr_in6)) ||
      !memchr(path.interface_name, 0, sizeof(path.interface_name))) {
    path.id = path.incarnation = identity;
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
    return "invalid host path metadata";
  }
  uplink_id = resolve_socket_uplink_id(t, path.interface_name, &path.local);
  if (restrict_egress &&
      (!t->drive_host.supports_egress_confinement || !path.egress_confined ||
       path.interface_index == 0 || !path.interface_name[0] ||
       (socket->restrict_egress && socket->interface_name[0] &&
        strcmp(socket->interface_name, path.interface_name) != 0))) {
    t->host_callback_active = true;
    t->drive_host.close(t->drive_host.context, &path);
    t->host_callback_active = false;
    return "restricted host path is not confined";
  }
  socket->drive_id = identity;
  socket->incarnation = identity;
  socket->uplink_id = uplink_id;
  socket->restrict_egress = restrict_egress;
  socket->egress_confined =
      path.egress_confined && t->drive_host.supports_egress_confinement;
  socket->egress_id =
      (int)path.id; /* opaque incarnation; never a real descriptor */
  socket->local_addr = path.local;
  socket->local_addr_len = path.local_len;
  socket->interface_index = path.interface_index;
  tq_copy_interface_name(socket->interface_name, path.interface_name);
  if (!transport_egress_init(&socket->egress,
                             t->limits.max_egress_packets_per_socket,
                             t->limits.max_egress_bytes_per_socket)) {
    close_local_path(socket);
    return "failed to allocate path egress queue";
  }
  socket->egress.sender = submit_to_host;
  socket->egress.sender_context = t;
  socket->egress.validator = validate_socket_egress_packet;
  socket->egress.outcome = record_socket_egress_outcome;
  socket->egress.retry_fec = restage_retained_fec;
  socket->egress.now_ns = egress_now_ns;
  if (socket->uplink_id < TRANSPORT_MAX_PATHS)
    socket->egress.rate_bucket = &t->uplink_rate_buckets[socket->uplink_id];
  return NULL;
}

#define QLINQ_PATH_OPEN_RETRY_MS 100U

static bool path_endpoint_families_match(const transport_t *t,
                                         size_t local_index,
                                         size_t remote_index) {
  return local_index < t->socket_count && remote_index < t->num_remote_addrs &&
         t->sockets[local_index].local_addr.ss_family ==
             t->remote_addrs[remote_index].ss_family;
}

static bool path_interface_allowed(const transport_t *t, const char *name) {
  if (t->num_path_interface_names == 0)
    return true;
  for (size_t i = 0; i < t->num_path_interface_names; i++) {
    if (strcmp(t->path_interface_names[i], name) == 0)
      return true;
  }
  return false;
}

bool transport_is_configured_address(const transport_t *t,
                                     const struct sockaddr_storage *address) {
  return configured_address_index(t, address) != SIZE_MAX;
}

static void remove_connection_physical_slot(transport_t *t,
                                            size_t removed_index) {
  size_t count = transport_connection_count(t);
  for (size_t c = 0; c < count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn)
      continue;
    for (size_t i = removed_index; i + 1 < t->socket_count; i++)
      conn->paths[i] = conn->paths[i + 1];
    conn->paths[t->socket_count - 1U] = (transport_conn_path_t){0};
    conn->admission_retry_at_ns = 0;
  }
}

static size_t select_remote_for_added_local(const transport_t *t,
                                            size_t local_index) {
  if (t->num_remote_addrs == 0)
    return SIZE_MAX;
  if (t->num_remote_addrs == 1)
    return path_endpoint_families_match(t, local_index, 0) ? 0 : SIZE_MAX;

  for (size_t remote_index = 0; remote_index < t->num_remote_addrs;
       remote_index++) {
    if (remote_index < t->num_configured_bind_addrs &&
        !transport_address_is_wildcard(
            (const struct sockaddr *)&t->configured_bind_addrs[remote_index]))
      continue;
    if (!path_endpoint_families_match(t, local_index, remote_index))
      continue;
    bool assigned = false;
    for (size_t i = 0; i < t->socket_count; i++) {
      if (i != local_index && t->sockets[i].remote_index == remote_index) {
        assigned = true;
        break;
      }
    }
    if (!assigned)
      return remote_index;
  }
  return SIZE_MAX;
}

static void try_open_pending_paths(transport_t *t, transport_conn_t *conn,
                                   uint64_t now) {
  if (!t || !conn || t->is_server || !conn->quic_ready)
    return;
  if (!quicly_is_multipath(conn->quic)) {
    for (size_t i = 0; i < t->socket_count; i++)
      t->sockets[i].open_pending = false;
    return;
  }

  for (size_t local_index = 0; local_index < t->socket_count; local_index++) {
    if (!t->sockets[local_index].open_pending ||
        now < t->sockets[local_index].open_retry_at_ms)
      continue;
    /* early probes may be discarded before the peer receives ClientFinished */
    if (!transport_handshake_confirmed(conn))
      return;
    size_t remote_index = t->sockets[local_index].remote_index;
    if (!path_endpoint_families_match(t, local_index, remote_index)) {
      t->sockets[local_index].open_pending = false;
      continue;
    }

    struct sockaddr_storage local_address = t->sockets[local_index].local_addr;
    if (remote_index == t->sockets[0].remote_index &&
        transport_address_is_wildcard(
            (const struct sockaddr *)&local_address)) {
      for (size_t k = 0; k < TRANSPORT_MAX_PATHS; k++) {
        const struct sockaddr_storage *observed =
            &conn->local_ifindex_cache[k].addr;
        if (observed->ss_family != local_address.ss_family ||
            transport_address_is_wildcard((const struct sockaddr *)observed))
          continue;
        /* PATH_RESPONSE validation compares concrete endpoints. Packet info
         * from the established route supplies the IP, not this stripe's port.
         */
        uint16_t port =
            local_address.ss_family == AF_INET
                ? ((struct sockaddr_in *)&local_address)->sin_port
                : ((struct sockaddr_in6 *)&local_address)->sin6_port;
        local_address = *observed;
        set_address_port(&local_address, ntohs(port));
        break;
      }
    }
    struct sockaddr *local = (struct sockaddr *)&local_address;
    struct sockaddr *remote = (struct sockaddr *)&t->remote_addrs[remote_index];
    if (transport_path_find_by_addresses(conn->quic, local, remote) !=
        SIZE_MAX) {
      t->sockets[local_index].open_pending = false;
      continue;
    }

    quicly_error_t ret = quicly_open_path(conn->quic, remote, local);
    if (ret == 0) {
      t->sockets[local_index].open_pending = false;
      t->topology_generation++;
      tq_wake_deferred_schedulers_on_state_change(t);
    } else if (ret == QUICLY_ERROR_PACKET_IGNORED) {
      /* The peer may not have supplied a path ID or CID yet. */
      t->sockets[local_index].open_retry_at_ms = now + QLINQ_PATH_OPEN_RETRY_MS;
    } else {
      transport_log(t, QLINQ_LOG_ERROR, "path", conn->id, local_index,
                    "unable to open QUIC path: %" PRId64, (int64_t)ret);
      t->sockets[local_index].open_pending = false;
    }
  }
}

static void destroy_connection_subscriptions(transport_conn_t *conn) {
  transport_subscriptions_destroy(&conn->send_subscriptions);
  transport_subscriptions_destroy(&conn->receive_subscriptions);
}

static bool init_connection_subscriptions(transport_conn_t *conn,
                                          size_t capacity) {
  if (transport_subscriptions_init(&conn->send_subscriptions, capacity) &&
      transport_subscriptions_init(&conn->receive_subscriptions, capacity))
    return true;
  destroy_connection_subscriptions(conn);
  return false;
}

static bool start_client_connection(transport_t *t) {
  if (!t || t->is_server || t->num_remote_addrs == 0 || t->socket_count == 0 ||
      t->client_conn)
    return false;

  /* interfaces can return in a different order after an outage */
  size_t remote_index = t->sockets[0].remote_index;
  if (!path_endpoint_families_match(t, 0, remote_index))
    return false;

  transport_conn_t *conn = calloc(1, sizeof(*conn));
  if (!conn)
    return false;
  conn->transport = t;
  conn->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
  conn->id = t->next_conn_id++;
  if (!init_connection_subscriptions(conn,
                                     t->limits.max_subscriptions_per_peer)) {
    free(conn);
    return false;
  }

  ptls_handshake_properties_t handshake = {0};
  handshake.client.negotiated_protocols.list = &t->offered_alpn;
  handshake.client.negotiated_protocols.count = 1;
  int ret =
      quicly_connect(&conn->quic, &t->quic_ctx, t->server_name,
                     (struct sockaddr *)&t->remote_addrs[remote_index],
                     (struct sockaddr *)&t->sockets[0].local_addr, &t->next_cid,
                     ptls_iovec_init(NULL, 0), &handshake, NULL, NULL);
  if (ret != 0 || !conn->quic) {
    destroy_connection_subscriptions(conn);
    free(conn);
    return false;
  }
  /* Never reuse the client master CID. Reuse would let delayed packets from a
   * prior session authenticate against a replacement connection after a peer
   * restart. */
  t->next_cid.master_id++;
  *quicly_get_data(conn->quic) = conn;
  if (t->protocol_ops && t->protocol_ops->on_connection_open &&
      !t->protocol_ops->on_connection_open(t, conn, true)) {
    quicly_free(conn->quic);
    destroy_connection_subscriptions(conn);
    free(conn);
    return false;
  }

  t->client_conn = conn;
  t->topology_generation++;
  for (size_t i = 0; i < t->socket_count; i++) {
    t->sockets[i].open_pending = i != 0;
    t->sockets[i].open_retry_at_ms = 0;
  }
  return true;
}

static void schedule_client_reconnect(transport_t *t, int64_t now_ms) {
  if (!t || t->is_server || !t->reconnect_enabled || t->shutting_down)
    return;
  t->reconnect_at_ms = now_ms + t->reconnect_current_delay_ms;
  if (t->reconnect_current_delay_ms < t->reconnect_max_delay_ms) {
    uint64_t next = (uint64_t)t->reconnect_current_delay_ms * 2U;
    t->reconnect_current_delay_ms = next > t->reconnect_max_delay_ms
                                        ? t->reconnect_max_delay_ms
                                        : (uint32_t)next;
  }
}

static bool validate_drive_config(const transport_config_t *config,
                                  qlinq_limits_t *limits) {
  if (!config)
    return false;
  const qlinq_endpoint_config_t *ep = &config->ep;
  const qlinq_security_config_t *sec = &ep->security;
  if (!qlinq_tls_group_policy_name(sec->tls_group_policy)) {
    fprintf(stderr, "transport: invalid TLS group policy\n");
    return false;
  }
  if (ep->congestion_control == QLINQ_CC_BBR &&
      ep->pacing == QLINQ_PACING_DISABLED) {
    fprintf(stderr, "transport: BBR requires pacing\n");
    return false;
  }
  if (!config->drive_host || !config->callback ||
      (ep->route_policy.enabled &&
       !config->drive_host->supports_egress_confinement) ||
      !transport_endpoint_config_valid(ep, true) ||
      (ep->remote_address_count != 0 &&
       (ep->reconnect_initial_delay_ms != 0
            ? ep->reconnect_initial_delay_ms
            : TRANSPORT_DEFAULT_RECONNECT_INITIAL_DELAY_MS) >
           (ep->reconnect_max_delay_ms != 0
                ? ep->reconnect_max_delay_ms
                : TRANSPORT_DEFAULT_RECONNECT_MAX_DELAY_MS)) ||
      config->simulated_flexicast_feedback_loss_rate > 100 ||
      (!sec->verify_peer && !sec->allow_insecure_peer)) {
    if (config->callback && transport_endpoint_config_valid(ep, true) &&
        config->simulated_flexicast_feedback_loss_rate <= 100 &&
        !sec->verify_peer && !sec->allow_insecure_peer)
      log_config_error(config, "tls",
                       "peer verification requires verify_peer or explicit "
                       "allow_insecure_peer");
    return false;
  }
  if (!transport_tls_credentials_valid(ep)) {
    log_config_error(config, "tls",
                     "invalid TLS credential sources, peer pin or server name");
    return false;
  }

  char limits_error[160];
  if (!transport_limits_resolve(&ep->limits, limits, limits_error,
                                sizeof(limits_error))) {
    log_config_error(config, "config", "invalid limits: %s", limits_error);
    return false;
  }
  return true;
}

static int select_alpn(ptls_on_client_hello_t *self, ptls_t *tls,
                       ptls_on_client_hello_parameters_t *params) {
  transport_t *t =
      (transport_t *)((char *)self - offsetof(transport_t, alpn_client_hello));
  const char *expected =
      (t && t->protocol_ops) ? t->protocol_ops->alpn : TRANSPORT_ALPN;
  size_t expected_len = (t && t->protocol_ops) ? t->protocol_ops->alpn_len
                                               : sizeof(TRANSPORT_ALPN) - 1U;
  for (size_t i = 0; i < params->negotiated_protocols.count; i++) {
    ptls_iovec_t protocol = params->negotiated_protocols.list[i];
    if (protocol.len == expected_len &&
        memcmp(protocol.base, expected, expected_len) == 0)
      return ptls_set_negotiated_protocol(tls, expected, expected_len);
  }
  return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
}

static bool init_drive_quic_context(transport_t *t,
                                    const transport_config_t *config) {
  const qlinq_endpoint_config_t *ep = &config->ep;
  const qlinq_security_config_t *sec = &ep->security;

  t->protocol_ops = transport_protocol_ops_for(ep->protocol);
  if (!t->protocol_ops)
    return false;
  if (ep->moq_session_path && ep->moq_session_path[0])
    snprintf(t->moq_session_path, sizeof(t->moq_session_path), "%s",
             ep->moq_session_path);
  t->offered_alpn =
      ptls_iovec_init(t->protocol_ops->alpn, t->protocol_ops->alpn_len);
  /* setup cryptographic context */
  t->tls_ctx.random_bytes = ptls_openssl_random_bytes;
  t->tls_ctx.get_time = &ptls_get_time;
  t->alpn_client_hello.cb = select_alpn;
  t->tls_ctx.on_client_hello = &t->alpn_client_hello;
  if (!transport_tls_configure_groups(t, sec->tls_group_policy))
    return false;
  if (!transport_tls_configure_crypto_backend(t))
    return false;

  transport_protocol_setup(t);
  t->verifier_initialized = false;

  t->quic_ctx = quicly_spec_context;
  transport_drive_setup_clocks(t);
  /* use quicly's native adaptive requester and its supported receive delay */
  t->quic_ctx.transport_params.min_ack_delay_usec =
      QUICLY_LOCAL_MAX_ACK_DELAY * 1000u;
  t->quic_ctx.ack_frequency = 128;
  unsigned cc = ep->experimental_cuback ? TRANSPORT_CC_CUBACK
                                        : (unsigned)ep->congestion_control;
  if (cc == QLINQ_CC_RENO)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_reno_init;
  else if (cc == QLINQ_CC_PICO)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_pico_init;
  else if (cc == QLINQ_CC_CUBIC)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_cubic_init;
  else if (cc == TRANSPORT_CC_CUBACK)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_cuback_init;
  else if (cc == QLINQ_CC_BBR)
    t->quic_ctx.egress[0].cc.init_cc = &quicly_cc_bbr_init;
  if (ep->pacing != QLINQ_PACING_DEFAULT)
    t->quic_ctx.egress[0].pacing = ep->pacing == QLINQ_PACING_ENABLED;
  if (cc == QLINQ_CC_BBR) {
    /* native BBR owns its pacing rate and supports classic ECN, not L4S */
    if (t->quic_ctx.egress[0].ecn == QUICLY_ECN_MODE_L4S)
      return false;
    t->quic_ctx.egress[0].pacing = 1;
  }
  if (ep->default_jumpstart_packets != 0 || ep->max_jumpstart_packets != 0) {
    t->quic_ctx.egress[0].default_jumpstart_packets =
        ep->default_jumpstart_packets;
    t->quic_ctx.egress[0].max_jumpstart_packets = ep->max_jumpstart_packets;
    /* jumpstart requires pacing and benefits from rapid start */
    if (ep->pacing != QLINQ_PACING_DISABLED)
      t->quic_ctx.egress[0].pacing = 1;
    t->quic_ctx.egress[0].cc.rapid_start = 1;
  }
  if (ep->initial_rtt_ms != 0)
    t->quic_ctx.egress[0].loss.default_initial_rtt = ep->initial_rtt_ms;
  if (ep->handshake_timeout_rtt_multiplier != 0)
    t->quic_ctx.handshake_timeout_rtt_multiplier =
        ep->handshake_timeout_rtt_multiplier;

  /* setup CID encryptor to support active connection migration */
  char cid_key[16];
  t->tls_ctx.random_bytes(cid_key, sizeof(cid_key));
  t->quic_ctx.cid_encryptor = transport_tls_new_cid_encryptor(
      t, ptls_iovec_init(cid_key, sizeof(cid_key)));
  ptls_clear_memory(cid_key, sizeof(cid_key));
  if (!t->quic_ctx.cid_encryptor)
    return false;

  t->quic_ctx.tls = &t->tls_ctx;
  quicly_amend_ptls_context(t->quic_ctx.tls);
  t->quic_ctx.stream_open = &t->stream_open;
  t->quic_ctx.receive_datagram_frame = &t->receive_datagram;
#if QUICLY_HAVE_FLEXICAST
  t->quic_ctx.receive_flexicast_frame = &t->receive_flexicast;
  t->quic_ctx.receive_flexicast_ack = &t->receive_flexicast_ack;
#endif

  /* never select a validated QUIC path after its owning physical socket has
   * been removed; datagram scheduling applies the same invariant */
  t->quic_ctx.path_scheduler = &tq_path_scheduler;
  t->quic_ctx.datagram_scheduler = &tq_datagram_scheduler;
  t->path_probe_interval_ms = ep->path_probe_interval_ms;
  t->max_active_paths = ep->max_active_paths;
  t->quic_ctx.stream_scheduler = &tq_stream_scheduler;

  t->quic_ctx.egress[0].cc.initcwnd_packets =
      ep->initial_cwnd_packets != 0 ? ep->initial_cwnd_packets : 100;
  /* start at QUIC's minimum and let native per-path probes grow or reduce
   * packet sizes; the configured ceiling applies to probes as well as data */
  t->quic_ctx.egress[0].enable_pmtud = 1;
  t->quic_ctx.egress[0].max_udp_payload_size = t->limits.max_udp_payload_bytes;
  t->quic_ctx.initial_egress_max_udp_payload_size = 1200;
  t->quic_ctx.transport_params.max_udp_payload_size =
      t->limits.max_udp_payload_bytes;
  t->quic_ctx.transport_params.max_datagram_frame_size =
      t->limits.max_udp_payload_bytes;
  t->quic_ctx.max_datagram_frame_payloads = QLINQ_PATH_DATAGRAM_QUEUE_CAPACITY;
  /* avoid padding variable-size datagrams solely for GSO */
  t->quic_ctx.allow_variable_datagram_sizes = 1;
  if (ep->idle_timeout_ms != 0)
    t->quic_ctx.transport_params.max_idle_timeout = ep->idle_timeout_ms;
  /* reliable tracks are long-lived unidirectional streams; size flow-control
   * window from configured stream budget while keeping the object minimum */
  uint64_t reliable_stream_window = t->limits.max_stream_egress_bytes;
  uint64_t reliable_object_window =
      (uint64_t)t->limits.max_reliable_record_bytes +
      QLINQ_WIRE_STREAM_PREFACE_MAX_SIZE +
      QLINQ_WIRE_RELIABLE_RECORD_HEADER_MAX_SIZE;
  if (reliable_stream_window < reliable_object_window)
    reliable_stream_window = reliable_object_window;
  t->quic_ctx.transport_params.max_stream_data.uni = reliable_stream_window;
  if (t->quic_ctx.transport_params.max_stream_data.bidi_local <
      reliable_stream_window)
    t->quic_ctx.transport_params.max_stream_data.bidi_local =
        reliable_stream_window;
  if (t->quic_ctx.transport_params.max_stream_data.bidi_remote <
      reliable_stream_window)
    t->quic_ctx.transport_params.max_stream_data.bidi_remote =
        reliable_stream_window;
  if (t->quic_ctx.transport_params.max_data <
      t->limits.max_total_stream_egress_bytes)
    t->quic_ctx.transport_params.max_data =
        t->limits.max_total_stream_egress_bytes;
  t->quic_ctx.transport_params.max_streams_uni =
      TRANSPORT_HARD_MAX_SUBSCRIPTIONS;
  t->quic_ctx.transport_params.max_streams_bidi =
      (t->protocol_ops && t->protocol_ops->max_streams_bidi)
          ? t->protocol_ops->max_streams_bidi(t)
          : 1U;

  t->quic_ctx.transport_params.active_connection_id_limit =
      QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT;
  /* advertise MPQUIC only when secondary paths or flexicast are configured */
  bool multipath_capable =
      t->is_server || ep->multihome || ep->bind_address_count > 1 ||
      ep->remote_address_count > 1 || ep->path_interface_count > 0 ||
      config->interface_callback != NULL;
  t->quic_ctx.transport_params.enable_multipath =
      multipath_capable || t->flexicast_enabled;
  t->quic_ctx.transport_params.initial_max_path_id =
      multipath_capable ? TRANSPORT_INITIAL_MAX_PATH_ID : 0;
#if QUICLY_HAVE_FLEXICAST
  t->quic_ctx.transport_params.flexicast_support.ipv4 = t->flexicast_enabled;
  t->quic_ctx.transport_params.flexicast_support.ipv6 = t->flexicast_enabled;
#endif
  return true;
}

static bool init_drive_tls_identity(transport_t *t,
                                    const qlinq_security_config_t *sec) {
  int identity_rc = 0;
  if (sec->certificate_pem.data)
    identity_rc = transport_tls_load_pem_identity(
        &t->tls_ctx, &t->sign_cert, sec->certificate_pem, sec->private_key_pem);
  else if (sec->certificate_file)
    identity_rc = transport_tls_load_certificate_and_key(
        &t->tls_ctx, &t->sign_cert, sec->certificate_file,
        sec->private_key_file);
  if (identity_rc != 0) {
    transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                  "failed to load TLS identity");
    return false;
  }

  if (sec->verify_peer) {
    X509_STORE *store = NULL;
    if (sec->trust_store_pem.data) {
      store = transport_tls_load_pem_trust(sec->trust_store_pem);
      if (!store) {
        transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                      "failed to load in-memory TLS trust store");
        return false;
      }
    } else if (sec->trust_store_file) {
      store = X509_STORE_new();
      if (!store ||
          X509_STORE_load_locations(store, sec->trust_store_file, NULL) != 1) {
        transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                      "failed to load CA certificates from %s",
                      sec->trust_store_file);
        if (store)
          X509_STORE_free(store);
        return false;
      }
    }

    /* ptls_openssl_init_verify_certificate takes its own store reference or
     * loads system defaults when store is NULL */
    if (ptls_openssl_init_verify_certificate(&t->verifier, store) != 0) {
      transport_log(t, QLINQ_LOG_ERROR, "tls", 0, SIZE_MAX,
                    "failed to initialize certificate verifier");
      if (store)
        X509_STORE_free(store);
      return false;
    }
    if (store)
      X509_STORE_free(store); /* drop local reference */
    /* align X509_AUX trust check with picotls SSL client/server purpose */
    if (X509_STORE_set_trust(t->verifier.cert_store,
                             t->is_server ? X509_TRUST_SSL_CLIENT
                                          : X509_TRUST_SSL_SERVER) != 1) {
      ptls_openssl_dispose_verify_certificate(&t->verifier);
      return false;
    }

    t->tls_ctx.verify_certificate = &t->verifier.super;
    t->verifier_initialized = true;
    transport_tls_set_peer_pin(t, sec->peer_spki_sha256);

    if (t->is_server)
      t->tls_ctx.require_client_authentication = 1;
  } else {
    transport_tls_init_insecure_verifier(&t->verifier);
    t->tls_ctx.verify_certificate = &t->verifier.super;
    t->verifier_initialized = false;
  }
  return true;
}

static bool init_drive_client_remotes(transport_t *t,
                                      const qlinq_endpoint_config_t *ep) {
  const qlinq_security_config_t *sec = &ep->security;
  const char *name =
      sec->tls_server_name ? sec->tls_server_name : ep->remote_addresses[0];
  if (strlen(name) >= sizeof(t->server_name)) {
    transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                  "remote host name exceeds implementation limit");
    return false;
  }
  strcpy(t->server_name, name);
  for (size_t i = 0; i < t->num_remote_addrs; i++) {
    socklen_t length;
    if (!parse_address(ep->remote_addresses[i], ep->port, &t->remote_addrs[i],
                       &length)) {
      transport_log(t, QLINQ_LOG_ERROR, "config", 0, i,
                    "invalid IPv%d remote address: %s",
                    t->remote_addrs[i].ss_family == AF_INET6 ? 6 : 4,
                    ep->remote_addresses[i]);
      return false;
    }
  }

  if (t->num_remote_addrs > 1 && t->socket_count > t->num_remote_addrs) {
    transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                  "multiple remote hosts require at least one remote for "
                  "each configured bind host");
    return false;
  }
  for (size_t i = 0; i < t->socket_count; i++) {
    size_t remote_index = t->num_remote_addrs == 1 ? 0 : i;
    if (!path_endpoint_families_match(t, i, remote_index)) {
      transport_log(t, QLINQ_LOG_ERROR, "config", 0, i,
                    "remote host %zu uses a different address family",
                    remote_index);
      return false;
    }
    t->sockets[i].remote_index = remote_index;
  }

  if (!start_client_connection(t)) {
    transport_log(t, QLINQ_LOG_ERROR, "connection", 0, SIZE_MAX,
                  "failed to create initial client connection");
    return false;
  }
  return true;
}

transport_t *transport_drive_create(const transport_config_t *config) {
  qlinq_limits_t limits;
  if (!validate_drive_config(config, &limits))
    return NULL;
  const qlinq_endpoint_config_t *ep = &config->ep;
  const qlinq_security_config_t *sec = &ep->security;
  const qlinq_group_delivery_config_t *grp = &ep->group_delivery;

  transport_t *t = calloc(1, sizeof(transport_t));
  if (!t) {
    log_config_error(config, "memory", "failed to allocate transport state");
    return NULL;
  }

  t->callback = config->callback;
  t->user_data = config->user_data;
  t->log_callback = config->log_callback;
  t->log_user_data = config->log_user_data;
  t->interface_callback = config->interface_callback;
  t->interface_user_data = config->interface_user_data;
  t->track_admission_callback = config->track_admission_callback;
  t->track_admission_user_data = config->track_admission_user_data;
  t->interface_generation = 1U;

  for (size_t i = 0; i < TRANSPORT_MAX_PATHS; i++) {
    t->sockets[i].egress_id = -1;
    t->sockets[i].uplink_id = UINT8_MAX;
    t->sockets[i].remote_index = SIZE_MAX;
  }
  t->topology_generation = 1;
  for (size_t i = 0; i < 2; i++)
    t->flexicast_fds[i] = -1;
  t->owner_thread = pthread_self();
  if (!config->drive_host->open || !config->drive_host->close ||
      !config->drive_host->send ||
      config->drive_host->initial_time_ns < 1000000U) {
    free(t);
    return NULL;
  }
  t->drive_host = *config->drive_host;
  t->drive_now_ns = t->drive_host.initial_time_ns;
  atomic_init(&t->cross_thread_violations, 0);
  t->limits = limits;
  t->auto_repair_request_limit =
      (ep->limits.max_repair_requests_per_second == 0);
  t->auto_aggregate_nack_limit =
      (ep->limits.max_aggregate_nack_requests_per_second == 0);
  t->auto_aggregate_repair_limit =
      (ep->limits.max_aggregate_repair_requests_per_second == 0);
  t->configured_repair_request_limit = limits.max_repair_requests_per_second;
  t->configured_aggregate_nack_limit =
      limits.max_aggregate_nack_requests_per_second;
  t->configured_aggregate_repair_limit =
      limits.max_aggregate_repair_requests_per_second;
  t->fec_cache.memory.limit = limits.max_codec_memory_bytes;
  size_t recovery_object_bytes =
      limits.max_fec_record_bytes < TRANSPORT_MAX_FEC_GROUP_SIZE
          ? limits.max_fec_record_bytes
          : TRANSPORT_MAX_FEC_GROUP_SIZE;
  if (!transport_sent_cache_init(&t->sent_cache,
                                 limits.max_recovery_cache_bytes,
                                 recovery_object_bytes))
    goto Fail;

  t->flexicast_enabled = grp->enabled;
  t->repair_mode = ep->repair_mode;
  char repair_policy_error[160];
  if (!qlinq_repair_policy_resolve(&ep->repair_policy, NULL, &t->repair_policy,
                                   repair_policy_error,
                                   sizeof(repair_policy_error))) {
    transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                  "invalid repair policy: %s", repair_policy_error);
    goto Fail;
  }
  t->route_policy = ep->route_policy;
  memcpy(t->uplink_policies, ep->uplink_policies, sizeof(t->uplink_policies));
  for (size_t i = 0; i < TRANSPORT_MAX_PATHS; i++)
    transport_rate_bucket_set(&t->uplink_rate_buckets[i],
                              t->uplink_policies[i].max_bytes_per_second, 0);
  t->repair_policy_config = ep->repair_policy;
  t->group_policy_legacy = (qlinq_group_delivery_config_t){
      .startup_rate_bytes_per_second = grp->startup_rate_bytes_per_second,
      .minimum_rate_bytes_per_second = grp->minimum_rate_bytes_per_second,
      .maximum_rate_bytes_per_second = grp->maximum_rate_bytes_per_second,
      .aggregate_rate_bytes_per_second = grp->aggregate_rate_bytes_per_second,
      .feedback_timeout_ms = grp->feedback_timeout_ms};
  qlinq_group_policy_t merged_group_policy =
      transport_merge_group_policy(&t->group_policy_legacy, &ep->group_policy);
  char group_policy_error[128];
  if (!transport_resolve_group_policy(&merged_group_policy, NULL,
                                      &t->group_policy, group_policy_error,
                                      sizeof(group_policy_error))) {
    transport_log(t, QLINQ_LOG_ERROR, "config", 0, SIZE_MAX,
                  "invalid group policy: %s", group_policy_error);
    goto Fail;
  }
  t->group_policy_configured = ep->group_policy;
  t->group_policy_config = merged_group_policy;
  t->group_policy.enabled =
      t->flexicast_enabled && t->group_policy.mode == QLINQ_GROUP_MODE_ALLOW;
  t->flexicast_cc_startup_rate = t->group_policy.startup_rate_bytes_per_second;
  t->flexicast_cc_minimum_rate = t->group_policy.minimum_rate_bytes_per_second;
  t->flexicast_cc_maximum_rate = t->group_policy.maximum_rate_bytes_per_second;
  t->flexicast_cc_aggregate_rate_limit =
      t->group_policy.aggregate_rate_bytes_per_second;
  t->flexicast_cc_feedback_timeout_ms = t->group_policy.feedback_timeout_ms;
  t->next_conn_id = 1;
  t->subblock_max_source_symbols = QLINQ_DEFAULT_SUBBLOCK_MAX_SYMBOLS;

  t->conns = calloc(t->limits.max_connections, sizeof(*t->conns));
  if (!t->conns)
    goto Fail;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (t->flexicast_enabled &&
      (!fc || !fc->registry_init(&t->flexicast, TRANSPORT_FLEXICAST_MAX_FLOWS,
                                 t->limits.max_connections)))
    goto Fail;
  size_t arena_capacity =
      t->limits.max_fec_record_bytes > (SIZE_MAX - 65536U) / 2U
          ? 16U * 1024U * 1024U
          : 2U * t->limits.max_fec_record_bytes + 65536U;
  if (arena_capacity < 128U * 1024U)
    arena_capacity = 128U * 1024U;
  if (arena_capacity > 16U * 1024U * 1024U)
    arena_capacity = 16U * 1024U * 1024U;
  if (!transport_arena_init(&t->arena, arena_capacity)) {
    transport_log(t, QLINQ_LOG_ERROR, "memory", 0, SIZE_MAX,
                  "failed to initialize packet arena");
    goto Fail;
  }
  transport_slab_pool_init(&t->dgram_pool, TRANSPORT_DGRAM_POOL_SLOTS,
                           TRANSPORT_DGRAM_POOL_SLOT_SIZE);

  t->is_server = (ep->remote_address_count == 0);
  t->bind_port = t->is_server ? ep->port : 0;
  t->reconnect_enabled = !t->is_server && ep->reconnect_enabled;
  t->reconnect_initial_delay_ms =
      ep->reconnect_initial_delay_ms != 0
          ? ep->reconnect_initial_delay_ms
          : TRANSPORT_DEFAULT_RECONNECT_INITIAL_DELAY_MS;
  t->reconnect_max_delay_ms = ep->reconnect_max_delay_ms != 0
                                  ? ep->reconnect_max_delay_ms
                                  : TRANSPORT_DEFAULT_RECONNECT_MAX_DELAY_MS;
  t->reconnect_current_delay_ms = t->reconnect_initial_delay_ms;
  t->fec_assembler_timeout_ms = ep->receive_object_timeout_ms != 0
                                    ? ep->receive_object_timeout_ms
                                    : QLINQ_FEC_ASSEMBLER_TIMEOUT_MS;
  t->simulated_loss_rate = ep->simulated_loss_rate;
  t->num_path_interface_names = ep->path_interface_count;
  for (size_t i = 0; i < t->num_path_interface_names; i++)
    tq_copy_interface_name(t->path_interface_names[i],
                           ep->path_interface_names[i]);
  if (sec->allow_insecure_peer)
    transport_log(t, QLINQ_LOG_WARNING, "tls", 0, SIZE_MAX,
                  "peer certificate verification is disabled");
  if (ep->simulated_loss_rate != 0)
    transport_log(t, QLINQ_LOG_WARNING, "simulation", 0, SIZE_MAX,
                  "simulated packet loss is enabled");
  t->simulated_flexicast_feedback_loss_rate =
      config->simulated_flexicast_feedback_loss_rate;

  t->last_pathflow_update = transport_now_ms(t);

  if (!init_drive_quic_context(t, config))
    goto Fail;

  t->num_remote_addrs = ep->remote_address_count;
  for (size_t i = 0; i < ep->bind_address_count; i++) {
    transport_local_path_t *socket = &t->sockets[i];
    if (!parse_address(ep->bind_addresses[i], t->bind_port, &socket->local_addr,
                       &socket->local_addr_len)) {
      transport_log(t, QLINQ_LOG_ERROR, "config", 0, i,
                    "invalid IPv%d bind address: %s",
                    socket->local_addr.ss_family == AF_INET6 ? 6 : 4,
                    ep->bind_addresses[i]);
      goto Fail;
    }
    t->configured_bind_addrs[t->num_configured_bind_addrs++] =
        socket->local_addr;
    socket->configured_slot = i + 1;
    if (ep->bind_interface_names[i]) {
      socket->restrict_egress = true;
      tq_copy_interface_name(t->configured_bind_interface_names[i],
                             ep->bind_interface_names[i]);
      tq_copy_interface_name(socket->interface_name,
                             ep->bind_interface_names[i]);
    }
    const char *error = transport_engine_open_path(t, socket);
    if (error) {
      transport_log(t, QLINQ_LOG_ERROR, "udp", 0, i, "%s for %s:%u: %s", error,
                    ep->bind_addresses[i], ep->port, strerror(errno));
      goto Fail;
    }
    t->socket_count++;
    t->interface_generation++;
  }

  if (fc) {
    if (!fc->configure(t, grp->group_address, grp->port,
                       grp->interface_address))
      goto Fail;
  } else if (grp->group_address || grp->port != 0 || grp->interface_address) {
    goto Fail;
  }

  if (!init_drive_tls_identity(t, sec))
    goto Fail;
  if (!t->is_server && !init_drive_client_remotes(t, ep))
    goto Fail;

  if (ep->scheduler_ops) {
    t->has_scheduler_ops = true;
    t->scheduler_ops = *ep->scheduler_ops;
    snprintf(t->scheduler_name, sizeof(t->scheduler_name), "%s",
             ep->scheduler_ops->name);
    t->scheduler_ops.name = t->scheduler_name;
    t->scheduler_user_data = ep->scheduler_user_data;
    t->scheduler_endpoint = config->scheduler_endpoint;
    t->scheduler_external_active = config->scheduler_external_active;
  }

  return t;

Fail:
  transport_destroy(t);
  return NULL;
}

static void destroy_connection(transport_conn_t *conn) {
  transport_t *t = conn->transport;
  quicly_free(conn->quic);
  conn->quic = NULL;
  if (t && t->protocol_ops && t->protocol_ops->on_connection_close)
    t->protocol_ops->on_connection_close(t, conn);
  if (conn->receive) {
    for (size_t i = 0; i < t->limits.max_active_receive_objects_per_peer; i++)
      transport_release_assembler(t, &conn->receive->assemblers[i]);
    for (size_t i = 0; i < QLINQ_MAX_ACTIVE_SUBBLOCK_FRAMES; i++)
      transport_clear_subblock_frame(t, conn, i);
    free(conn->receive);
  }
  destroy_connection_subscriptions(conn);
  free(conn->deferred_repairs);
  free(conn);
}

void tq_dispose_tls_identity(ptls_context_t *tls,
                             ptls_openssl_sign_certificate_t *signer) {
  if (!tls || !signer)
    return;
  if (tls->sign_certificate)
    ptls_openssl_dispose_sign_certificate(signer);
  for (size_t i = 0; i < tls->certificates.count; i++)
    free(tls->certificates.list[i].base);
  free(tls->certificates.list);
  tls->certificates.list = NULL;
  tls->certificates.count = 0;
  tls->sign_certificate = NULL;
}

void transport_destroy(transport_t *t) {
  if (!t)
    return;
  if (!transport_owner_ok(t))
    return;
  if (t->callback_depth != 0 || t->turn_active) {
    t->stats.callback_destroy_rejections++;
    return;
  }

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc) {
    fc->dispose(t);
    for (size_t i = 0; i < 2; i++)
      if (t->flexicast_fds[i] >= 0)
        fc->close_socket(t, t->flexicast_fds[i]);
  }
  for (size_t i = 0; i < TRANSPORT_MAX_PATHS; i++)
    close_local_path(&t->sockets[i]);
  t->socket_count = 0;

  while (transport_connection_count(t) != 0) {
    transport_conn_t *conn;
    if (t->is_server) {
      conn = t->conns[--t->conn_count];
      t->conns[t->conn_count] = NULL;
    } else {
      conn = t->client_conn;
      t->client_conn = NULL;
    }
    /* retirement callbacks and maintenance scans can inspect the remaining
     * peers. remove the dying connection before any such scan or free. */
    transport_connection_cache_forget(t, conn);
    destroy_connection(conn);
  }

  transport_sent_cache_destroy(&t->sent_cache);
  transport_fec_cache_destroy(&t->fec_cache);

  transport_arena_destroy(&t->arena);
  transport_slab_pool_destroy(&t->dgram_pool);

  if (t->quic_ctx.cid_encryptor != NULL) {
    transport_tls_free_cid_encryptor(t->quic_ctx.cid_encryptor);
  }

  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    free(t->pending_groups[b].data);
    free(t->pending_groups[b].raw_data);
  }
  free(t->delivery_buffer);

  if (t->verifier_initialized) {
    ptls_openssl_dispose_verify_certificate(&t->verifier);
  }

  tq_dispose_tls_identity(&t->tls_ctx, &t->sign_cert);

  if (t->has_scheduler_ops && t->scheduler_ops.on_destroy) {
    tq_scheduler_callback_guard_t prev = tq_enter_scheduler_callback(t);
    t->scheduler_ops.on_destroy(t->scheduler_user_data, t->scheduler_endpoint);
    tq_leave_scheduler_callback(t, prev);
  }

  for (size_t i = 0; i < 32U; i++) {
    free(t->lite_watch_prefixes[i].prefix);
    t->lite_watch_prefixes[i].prefix = NULL;
    t->lite_watch_prefixes[i].active = false;
  }
  t->lite_watch_prefix_count = 0;

  free(t->conns);
  if (t->host_dispose)
    t->host_dispose(t->host_context);
  free(t);
}

static void add_interface_slot(transport_t *t,
                               const transport_interface_event_t *msg,
                               size_t configured_index) {
  bool configured = configured_index != SIZE_MAX;
  if ((!configured && !path_interface_allowed(t, msg->name)) ||
      t->socket_count >= TRANSPORT_MAX_PATHS)
    return;
  if (!configured && !t->interface_callback &&
      msg->addr.ss_family == AF_INET6 &&
      IN6_IS_ADDR_LINKLOCAL(
          &((const struct sockaddr_in6 *)&msg->addr)->sin6_addr))
    return;
  if (configured && t->configured_bind_interface_names[configured_index][0] &&
      strcmp(t->configured_bind_interface_names[configured_index], msg->name))
    return;
  for (size_t i = 0; i < t->socket_count; i++)
    if (configured ? t->sockets[i].configured_slot == configured_index + 1
                   : transport_address_equal(
                         (const struct sockaddr *)&t->sockets[i].local_addr,
                         (const struct sockaddr *)&msg->addr))
      return;

  char ip_str[64] = {0};
  const void *address =
      msg->addr.ss_family == AF_INET
          ? (const void *)&((const struct sockaddr_in *)&msg->addr)->sin_addr
          : (const void *)&((const struct sockaddr_in6 *)&msg->addr)->sin6_addr;
  inet_ntop(msg->addr.ss_family, address, ip_str, sizeof(ip_str));

  if (!configured && t->interface_callback) {
    qlinq_interface_info_t info = {.interface_index = msg->index,
                                   .interface_name = msg->name,
                                   .local_address = ip_str,
                                   .address_family = msg->addr.ss_family};
    t->interface_callback_active = true;
    bool allowed = t->interface_callback(t->interface_user_data, &info);
    t->interface_callback_active = false;
    if (!allowed)
      return;
  }

  size_t local_index = t->socket_count;
  transport_local_path_t *socket = &t->sockets[local_index];
  socket->configured_slot = configured ? configured_index + 1 : 0;
  socket->restrict_egress =
      configured && t->configured_bind_interface_names[configured_index][0];
  socket->local_addr = msg->addr;
  socket->local_addr_len = msg->addr_len;
  socket->interface_index = msg->index;
  tq_copy_interface_name(socket->interface_name, msg->name);
  set_address_port(&socket->local_addr, t->bind_port);
  if (transport_engine_open_path(t, socket))
    return;
  t->socket_count++;
  t->interface_generation++;

  if (!t->is_server) {
    socket->remote_index =
        configured ? (t->num_remote_addrs == 1 ? 0 : configured_index)
                   : select_remote_for_added_local(t, local_index);
    if (socket->remote_index == SIZE_MAX) {
      close_local_path(socket);
      t->socket_count--;
      t->interface_generation++;
      return;
    }
    socket->open_pending = true;
  }
  t->topology_generation++;
  tq_wake_deferred_schedulers_on_state_change(t);

  transport_log(t, QLINQ_LOG_INFO, "ifmon", 0, local_index,
                "opened socket for local IP %s", ip_str);
}

static void add_interface(transport_t *t,
                          const transport_interface_event_t *msg) {
  bool configured = false;
  for (size_t i = 0; i < t->num_configured_bind_addrs; i++) {
    if (!transport_address_equal(
            (const struct sockaddr *)&t->configured_bind_addrs[i],
            (const struct sockaddr *)&msg->addr))
      continue;
    configured = true;
    add_interface_slot(t, msg, i);
  }
  if (!configured)
    add_interface_slot(t, msg, SIZE_MAX);
}

static void discard_connection(transport_conn_t *conn, quicly_error_t error,
                               const char *failure_reason);

static void remove_interface(transport_t *t,
                             const transport_interface_event_t *msg) {
  for (size_t i = 0; i < t->socket_count;) {
    bool match = msg->addr.ss_family == AF_UNSPEC
                     ? t->sockets[i].interface_index == msg->index
                     : transport_address_equal(
                           (const struct sockaddr *)&t->sockets[i].local_addr,
                           (const struct sockaddr *)&msg->addr);
    if (!match || (msg->index && t->sockets[i].interface_index &&
                   t->sockets[i].interface_index != msg->index)) {
      i++;
      continue;
    }
    tq_accumulate_egress_stats(&t->stats, &t->sockets[i].egress, true);
    close_local_path(&t->sockets[i]);
    remove_connection_physical_slot(t, i);
    for (size_t j = i; j + 1 < t->socket_count; j++)
      t->sockets[j] = t->sockets[j + 1];
    t->sockets[--t->socket_count] = (transport_local_path_t){
        .egress_id = -1, .uplink_id = UINT8_MAX, .remote_index = SIZE_MAX};
    t->interface_generation++;
    t->topology_generation++;
    tq_wake_deferred_schedulers_on_state_change(t);
    transport_log(t, QLINQ_LOG_INFO, "ifmon", 0, i,
                  "removed socket for local IP");
    /* A returning client socket gets a new ephemeral port. With no surviving
     * local endpoint, the old QUIC paths cannot carry a migration handshake.
     * Retire that connection and let the configured reconnect policy establish
     * a fresh session when an interface returns. */
    if (t->socket_count == 0 && t->client_conn && t->reconnect_enabled)
      discard_connection(t->client_conn, QUICLY_TRANSPORT_ERROR_NO_VIABLE_PATH,
                         "all local interfaces removed");
  }
}

void transport_drive_interface_event(transport_t *t, bool added,
                                     const struct sockaddr_storage *address,
                                     uint32_t index, const char *name) {
  transport_interface_event_t msg = {
      .addr = *address, .index = index, .is_added = added};
  msg.addr_len = address->ss_family == AF_INET    ? sizeof(struct sockaddr_in)
                 : address->ss_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                  : 0;
  tq_copy_interface_name(msg.name, name);
  uint8_t version = address->ss_family == AF_INET    ? 4U
                    : address->ss_family == AF_INET6 ? 6U
                                                     : 0U;
  const uint8_t *bytes =
      address->ss_family == AF_INET
          ? (const uint8_t *)&((const struct sockaddr_in *)address)->sin_addr
      : address->ss_family == AF_INET6
          ? (const uint8_t *)&((const struct sockaddr_in6 *)address)->sin6_addr
          : NULL;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc) {
    if (added)
      fc->interface_added(t, version, bytes, index);
    else
      fc->interface_removed(t, version, bytes, index);
  }
  if (added)
    add_interface(t, &msg);
  else
    remove_interface(t, &msg);
}

static transport_disconnect_t describe_disconnect(transport_conn_t *conn,
                                                  quicly_error_t error,
                                                  const char *reason) {
  uint64_t frame_type = UINT64_MAX;
  int remote = 0;
  if (error == QUICLY_ERROR_FREE_CONNECTION)
    error = quicly_get_close_reason(conn->quic, &frame_type, &reason, &remote);
  bool quic = QUICLY_ERROR_IS_QUIC(error);
  /* quicly stores local and peer QUIC CRYPTO_ERROR (0x100..0x1ff) as picotls
   * alert codes */
  bool tls_alert =
      (remote == 0 && error > 0 &&
       PTLS_ERROR_GET_CLASS(error) == PTLS_ERROR_CLASS_SELF_ALERT) ||
      (remote != 0 &&
       PTLS_ERROR_GET_CLASS(error) == PTLS_ERROR_CLASS_PEER_ALERT);
  uint64_t code = quic        ? QUICLY_ERROR_GET_ERROR_CODE(error)
                  : tls_alert ? 0x100U + (uint64_t)PTLS_ERROR_TO_ALERT(error)
                              : (uint64_t)error;
  return (transport_disconnect_t){
      .info = {.error_code = code,
               .raw_error = (int64_t)error,
               .application_error = QUICLY_ERROR_IS_QUIC_APPLICATION(error),
               .quic_error = quic || tls_alert,
               .offending_frame_type = frame_type,
               .remote = remote != 0,
               .outgoing = !conn->transport->is_server,
               .reason = reason ? reason : ""},
      .quic_error = quic || tls_alert};
}

bool transport_get_client_close(transport_t *t, transport_disconnect_t *info) {
  if (!transport_owner_ok(t) || !info || t->is_server || !t->client_conn ||
      !t->client_conn->quic ||
      quicly_get_state(t->client_conn->quic) < QUICLY_STATE_CLOSING)
    return false;
  *info =
      describe_disconnect(t->client_conn, QUICLY_ERROR_FREE_CONNECTION, NULL);
  return true;
}

/* discard connection without CONNECTION_CLOSE on fatal error */
static void discard_connection(transport_conn_t *conn, quicly_error_t error,
                               const char *failure_reason) {
  transport_t *t = conn->transport;
  transport_tls_note_failure(conn);
  size_t index = 0;
  if (t->is_server) {
    while (index < t->conn_count && t->conns[index] != conn)
      index++;
    assert(index < t->conn_count);
  }
  transport_event_t ev = {.type = TRANSPORT_EVENT_DISCONNECTED,
                          .conn = conn,
                          .disconnect =
                              describe_disconnect(conn, error, failure_reason)};
  const transport_disconnect_t *close = &ev.disconnect;
  transport_log(t, QLINQ_LOG_INFO, "connection", conn->id, SIZE_MAX,
                "closed origin=%s class=%s error=%" PRIu64 " raw=%" PRId64
                " reason=%s",
                close->info.remote ? "remote" : "local",
                close->info.application_error
                    ? "application"
                    : (close->quic_error ? "transport" : "internal"),
                close->info.error_code, close->info.raw_error,
                close->info.reason[0] ? close->info.reason : "none");
  transport_emit_event(t, &ev);
  t->stats.ep.connections_closed++;

  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->remove_connection(t, conn);
  transport_publish_checkpoint_connection_removed(t, conn);
  transport_connection_cache_forget(t, conn);
  destroy_connection(conn);
  t->topology_generation++;

  if (t->is_server) {
    memmove(t->conns + index, t->conns + index + 1,
            sizeof(t->conns[0]) * (t->conn_count - index - 1));
    t->conns[--t->conn_count] = NULL;
  } else {
    t->client_conn = NULL;
    schedule_client_reconnect(t, transport_now_ms(t));
  }
}

static void observe_quic_cc_state(transport_conn_t *conn,
                                  const quicly_stats_t *stats) {
  bool cc_limited;
  if (stats->cc.type == &quicly_cc_type_cubic) {
    cc_limited = stats->cc.state.pico.cubic.cc_limited != 0;
  } else {
    quicly_path_stats_t path;
    if (quicly_get_path_stats(conn->quic, 0, &path) != 0 || path.cwnd == 0)
      return;
    cc_limited = path.cc_limited != 0 || path.bytes_in_flight >= path.cwnd;
  }
  if (conn->cc_state_initialized && cc_limited == conn->was_cc_limited)
    return;
  conn->cc_state_initialized = true;
  conn->was_cc_limited = cc_limited;
  if (cc_limited)
    conn->transport->stats.ep.quic_cc_limited_entries++;
  else
    conn->transport->stats.ep.quic_app_limited_entries++;
}

static struct sockaddr *begin_active_rx(const transport_t *t,
                                        transport_conn_t *conn, size_t fd_idx,
                                        struct sockaddr *dest,
                                        const struct sockaddr *peer) {
  if (!t->is_server &&
      transport_address_is_wildcard(
          (const struct sockaddr *)&t->sockets[fd_idx].local_addr) &&
      transport_path_find_by_addresses(
          conn->quic, (const struct sockaddr *)&t->sockets[fd_idx].local_addr,
          peer) != SIZE_MAX)
    dest = (struct sockaddr *)&t->sockets[fd_idx].local_addr;
  conn->active_rx_valid = true;
  conn->active_rx_quic_path =
      transport_path_find_by_addresses(conn->quic, dest, peer);
  conn->active_rx_local = dest;
  conn->active_rx_remote = peer;
  return dest;
}

static void end_active_rx(transport_conn_t *conn) {
  conn->active_rx_valid = false;
  conn->active_rx_quic_path = SIZE_MAX;
  conn->active_rx_local = NULL;
  conn->active_rx_remote = NULL;
}

void transport_drive_dispatch(transport_t *t, size_t fd_idx, uint8_t *buf,
                              size_t len, struct sockaddr_storage *source,
                              const struct sockaddr_storage *destination,
                              uint32_t ifindex, uint8_t ecn) {
  t->sockets[fd_idx].bytes_received += len;

  struct sockaddr *psa = (struct sockaddr *)source;

  struct sockaddr_storage effective_dest = t->sockets[fd_idx].local_addr;
  if (transport_address_is_wildcard(
          (const struct sockaddr *)&t->sockets[fd_idx].local_addr) &&
      destination && destination->ss_family != AF_UNSPEC) {
    effective_dest = *destination;
    uint16_t port =
        t->sockets[fd_idx].local_addr.ss_family == AF_INET
            ? ((const struct sockaddr_in *)&t->sockets[fd_idx].local_addr)
                  ->sin_port
            : ((const struct sockaddr_in6 *)&t->sockets[fd_idx].local_addr)
                  ->sin6_port;
    if (effective_dest.ss_family == AF_INET)
      ((struct sockaddr_in *)&effective_dest)->sin_port = port;
    else if (effective_dest.ss_family == AF_INET6)
      ((struct sockaddr_in6 *)&effective_dest)->sin6_port = port;
  }

  transport_conn_t *flexicast_source = NULL;
  ptls_iovec_t flexicast_payload = ptls_iovec_init(NULL, 0);
  uint64_t flexicast_sub_id = 0;
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc &&
      fc->receive_unicast_ecn(t, buf, len, psa, &flexicast_source,
                              &flexicast_payload, &flexicast_sub_id, ecn)) {
    if (flexicast_source && flexicast_payload.base &&
        !(flexicast_source->authenticated &&
          transport_simulated_loss(t, t->simulated_loss_rate))) {
      struct sockaddr *fc_dest = begin_active_rx(
          t, flexicast_source, fd_idx, (struct sockaddr *)&effective_dest, psa);
      (void)fc_dest;
      transport_protocol_receive_datagram(flexicast_source, flexicast_payload,
                                          false, flexicast_sub_id);
      end_active_rx(flexicast_source);
    }
    return;
  }

  quicly_decoded_packet_t decoded;
  size_t off = 0;
  while (off < len) {
    if (quicly_decode_packet(&t->quic_ctx, &decoded, buf, len, &off) ==
        SIZE_MAX)
      break;

    decoded.ecn = ecn;
    transport_conn_t *target = NULL;
    if (t->is_server) {
      /* Ordinary short-header traffic carries our stable master CID.
       * Avoid testing every earlier peer's reset tokens for each packet.
       * Initials, unknown CIDs and cache collisions retain the full path.
       */
      if (t->quic_ctx.cid_encryptor != NULL &&
          !QUICLY_PACKET_IS_LONG_HEADER(decoded.octets.base[0])) {
        transport_conn_t *hint =
            transport_connection_cache_find(t, &decoded.cid.dest.plaintext);
        if (hint && quicly_is_destination(hint->quic,
                                          (struct sockaddr *)&effective_dest,
                                          psa, &decoded))
          target = hint;
      }
      for (size_t i = 0; !target && i < t->conn_count; ++i) {
        if (quicly_is_destination(t->conns[i]->quic,
                                  (struct sockaddr *)&effective_dest, psa,
                                  &decoded)) {
          target = t->conns[i];
          transport_connection_cache_remember(t, target);
          break;
        }
      }
      if (!target && !t->shutting_down &&
          t->conn_count < t->limits.max_connections) {
        quicly_conn_t *new_quic = NULL;
        quicly_cid_plaintext_t connection_cid = t->next_cid;
        int accept_res = quicly_accept(
            &new_quic, &t->quic_ctx, (struct sockaddr *)&effective_dest, psa,
            &decoded, NULL, &connection_cid, NULL, NULL);
        if (accept_res == 0 && new_quic) {
          t->next_cid.master_id++;
          target = calloc(1, sizeof(transport_conn_t));
          if (!target) {
            quicly_free(new_quic);
            t->stats.ep.connections_rejected++;
            continue;
          }
          target->transport = t;
          target->dgram_drr_deficit = QLINQ_MIXED_DRR_QUANTUM_BYTES;
          target->quic = new_quic;
          target->id = t->next_conn_id++;
          if (!init_connection_subscriptions(
                  target, t->limits.max_subscriptions_per_peer)) {
            quicly_free(new_quic);
            free(target);
            target = NULL;
            t->stats.ep.connections_rejected++;
            continue;
          }
          *quicly_get_data(new_quic) = target;
          if (t->protocol_ops && t->protocol_ops->on_connection_open &&
              !t->protocol_ops->on_connection_open(t, target, false)) {
            quicly_free(new_quic);
            destroy_connection_subscriptions(target);
            free(target);
            target = NULL;
            t->stats.ep.connections_rejected++;
            continue;
          }
          t->conns[t->conn_count++] = target;
          t->topology_generation++;
          tq_wake_deferred_schedulers_on_state_change(t);
          transport_connection_cache_remember(t, target);
          t->stats.ep.connections_accepted++;
        }
      } else if (!target && !t->shutting_down) {
        t->stats.ep.connections_rejected++;
      }
    } else {
      target = t->client_conn;
    }

    if (target && ifindex != 0) {
      for (size_t k = 0; k < TRANSPORT_MAX_PATHS; k++) {
        if (transport_address_equal(
                (const struct sockaddr *)&target->local_ifindex_cache[k].addr,
                (const struct sockaddr *)&effective_dest) ||
            target->local_ifindex_cache[k].addr.ss_family == AF_UNSPEC) {
          target->local_ifindex_cache[k].addr = effective_dest;
          target->local_ifindex_cache[k].ifindex = ifindex;
          break;
        }
      }
    }

    if (target && target->authenticated &&
        transport_simulated_loss(t, t->simulated_loss_rate))
      continue;

    if (target) {
      /* keep wildcard client tuple stable when path uses unbound source IP */
      struct sockaddr *receive_dest = begin_active_rx(
          t, target, fd_idx, (struct sockaddr *)&effective_dest, psa);
      quicly_error_t ret =
          quicly_receive(target->quic, receive_dest, psa, &decoded);
      end_active_rx(target);
      if (target->scheduler_retry_pending &&
          target->scheduler_retry_at_ms == INT64_MAX) {
        target->scheduler_retry_pending = false;
        target->scheduler_retry_at_ms = 0;
      }
      transport_tls_observe(target);
      if (ret != 0 && ret != QUICLY_ERROR_PACKET_IGNORED &&
          (ret != QUICLY_ERROR_STATE_EXHAUSTION ||
           quicly_close(target->quic, ret, "receive failure") != 0)) {
        discard_connection(target, ret, "receive failure");
        break;
      }
      quicly_stats_t stats;
      if (target->quic_ready && quicly_get_stats(target->quic, &stats) == 0)
        observe_quic_cc_state(target, &stats);
    }
  }
}

static void flush_socket_egress(transport_t *t, uint64_t now_ns) {
  for (size_t i = 0; i < t->socket_count; i++) {
    transport_local_path_t *socket = &t->sockets[i];
    if (socket->egress.count == 0)
      continue;
    transport_egress_expire(&socket->egress, socket->egress_id, now_ns);
    (void)transport_egress_flush(&socket->egress, socket->egress_id);
  }
  t->last_egress_flush_ns = now_ns;
}

static void service_connections(transport_t *t, uint64_t now) {
  uint64_t now_ns = transport_now_ns(t);
  if (now_ns > t->last_egress_flush_ns)
    flush_socket_egress(t, now_ns);
  size_t active_count = transport_connection_count(t);
  t->send_backlog = false;
  size_t quantum =
      active_count == 0
          ? 0
          : t->limits.max_packets_per_service / active_count +
                (t->limits.max_packets_per_service % active_count != 0);
  for (size_t i = 0; i < active_count; ++i) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->deferred_repair_count != 0)
      transport_protocol_drain_deferred_repairs(conn);
  }
  transport_publish_service_open_blocks(t);
  for (size_t i = 0; i < active_count; ++i) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (!conn)
      continue;

    if (!conn->quic_ready && quicly_connection_is_ready(conn->quic)) {
      conn->quic_ready = true;
    }
    transport_tls_observe(conn);
    transport_protocol_resume_deferred(conn);
    transport_protocol_drain_deferred_repairs(conn);
    if (conn->abandoned_interface_generation != t->interface_generation) {
      tq_abandon_removed_paths(conn);
      conn->abandoned_interface_generation = t->interface_generation;
    }
    try_open_pending_paths(t, conn, now);
    if (t->protocol_ops && t->protocol_ops->on_connection_service) {
      t->protocol_ops->on_connection_service(t, conn);
    } else {
      if (conn->quic_ready)
        (void)transport_protocol_send_hello(conn);
      transport_protocol_maybe_emit_connected(conn);
    }
    tq_refresh_scheduler_paths(conn);
    transport_sched_refresh_paths(t, conn, now, false);
    transport_probe_tick(conn, (int64_t)now);

    /* Return to ACK reception and the application after a bounded send turn.
     * A fast path must not drain an entire stream window in this loop. */
    bool conn_alive = true;
    size_t remaining = quantum;
    while (remaining != 0) {
      bool egress_has_room = t->socket_count == 0;
      for (size_t p = 0; p < t->socket_count; p++) {
        if (transport_egress_can_accept(&t->sockets[p].egress, 64U,
                                        64U * 1500U)) {
          egress_has_room = true;
          break;
        }
      }
      if (!egress_has_room)
        break;

      quicly_address_t dest, src;
      struct iovec dgrams[64];
      size_t num_dgrams = 64;
      transport_egress_meta_t packet_meta[64] = {0};
      /* tq_path_scheduler_send chooses one path for each native batch.
       * Quicly may consume the whole output batch on that path, so bound
       * stream-only multipath batches to keep a single decision from steering
       * 64 packets. Datagram publication retains its 64-packet queue batch. */
      bool stream_only_multipath =
          transport_path_mask_has_multiple(&conn->scheduler_paths) &&
          !quicly_has_datagram_frames(conn->quic);
      if (stream_only_multipath)
        num_dgrams = QLINQ_STREAM_MULTIPATH_SEND_BATCH;
      /* account STREAM bytes after each short mixed batch */
      bool mixed = conn->dgram_stage_count && tq_conn_has_stream_work(conn);
      quicly_stats_t stats;
      uint64_t stream_bytes_before = 0;
      if (mixed) {
        if (num_dgrams > 2U)
          num_dgrams = 2U;
        mixed = quicly_get_stats(conn->quic, &stats) == 0;
        if (mixed)
          stream_bytes_before = stats.num_bytes.stream_data_sent;
      }
      /* A rejected native packet counts toward QUIC congestion control. Bound
       * speculative timed output to one packet before testing UDP acceptance.
       */
      if (conn->dgram_finite_count || tq_has_scoped_stream_work(conn))
        num_dgrams = 1;
      if (num_dgrams > remaining)
        num_dgrams = remaining;
      /* Save this classification: quicly_send may drain queued DATAGRAMs.
       * Stream-only output uses smaller UDP aggregates independently of the
       * native batch size; retained egress must carry the same limit. */
      conn->pending_send_meta = (transport_egress_meta_t){
          .peer_id = conn->id, .uplink_id = UINT8_MAX};
      conn->batch_disable_gso = false;
      conn->packet_meta = packet_meta;
      conn->packet_meta_count = num_dgrams;
      quicly_error_t send_res =
          quicly_send(conn->quic, &dest, &src, dgrams, &num_dgrams,
                      t->send_buffer, sizeof(t->send_buffer));
      conn->packet_meta = NULL;
      conn->packet_meta_count = 0;
      if (send_res == 0) {
        if (conn->pending_send_meta.has_app_payload && num_dgrams) {
          assert(num_dgrams == 1 && !packet_meta[0].has_app_payload);
          packet_meta[0] = conn->pending_send_meta;
        }
        if (conn->quic_ready && quicly_get_stats(conn->quic, &stats) == 0) {
          observe_quic_cc_state(conn, &stats);
          if (mixed && num_dgrams != 0) {
            uint64_t stream_bytes =
                stats.num_bytes.stream_data_sent - stream_bytes_before;
            int64_t room =
                QLINQ_MIXED_DRR_MAX_DEFICIT_BYTES - conn->dgram_drr_deficit;
            conn->dgram_drr_deficit +=
                stream_bytes < (uint64_t)room ? (int64_t)stream_bytes : room;
          }
        }
        if (num_dgrams == 0)
          break;
        remaining -= num_dgrams;
        if (remaining == 0)
          t->send_backlog = true;

        size_t out_fd_index = SIZE_MAX;
        for (size_t k = 0; k < t->socket_count; k++) {
          if (transport_endpoint_equal(
                  (const struct sockaddr *)&t->sockets[k].local_addr,
                  &src.sa)) {
            out_fd_index = k;
            break;
          }
        }
        if (out_fd_index == SIZE_MAX) {
          /* A validated wildcard-bound path learns a concrete local IP.
           * Preserve its ephemeral port when choosing among striped sockets;
           * address-only wildcard fallback otherwise sends its replies through
           * the first socket and prevents the alternate path validating. */
          quicly_path_stats_t source_stats = {.local = src};
          for (size_t k = 0; k < t->socket_count; k++) {
            if (transport_path_matches_local(&source_stats,
                                             &t->sockets[k].local_addr)) {
              out_fd_index = k;
              break;
            }
          }
        }

        if (out_fd_index == SIZE_MAX) {
          t->stats.ep.udp_send_errors += num_dgrams;
          for (size_t k = 0; k < num_dgrams; k++)
            record_socket_egress_outcome(t, -1, &packet_meta[k], 1,
                                         dgrams[k].iov_len, false);
          transport_log(t, QLINQ_LOG_ERROR, "udp", conn->id, SIZE_MAX,
                        "no socket matches QUIC source address");
          for (size_t k = 0; k < num_dgrams; k++)
            transport_slab_pool_free(&t->dgram_pool, packet_meta[k].fec_data);
          continue;
        }

        uint8_t gso_segments =
            conn->batch_disable_gso
                ? 1U
                : (stream_only_multipath ? QLINQ_STREAM_MULTIPATH_GSO_SEGMENTS
                                         : (quicly_is_multipath(conn->quic)
                                                ? 0
                                                : QLINQ_STREAM_GSO_SEGMENTS));

        const struct sockaddr *egress_source = NULL;
        uint32_t egress_ifindex = 0;
        if (transport_address_is_wildcard(
                (const struct sockaddr *)&t->sockets[out_fd_index]
                    .local_addr)) {
          egress_source = (const struct sockaddr *)&src.sa;
          for (size_t idx = 0; idx < TRANSPORT_MAX_PATHS; idx++) {
            if (transport_address_equal(
                    (const struct sockaddr *)&conn->local_ifindex_cache[idx]
                        .addr,
                    &src.sa)) {
              egress_ifindex = conn->local_ifindex_cache[idx].ifindex;
              break;
            }
          }
          if (egress_ifindex == 0)
            egress_ifindex = t->sockets[out_fd_index].interface_index;
        } else if (t->sockets[out_fd_index].restrict_egress) {
          egress_source =
              (const struct sockaddr *)&t->sockets[out_fd_index].local_addr;
          egress_ifindex = t->sockets[out_fd_index].interface_index;
        }

        if (!transport_egress_submit_pktinfo_meta(
                &t->sockets[out_fd_index].egress,
                t->sockets[out_fd_index].egress_id, &dest.sa,
                quicly_get_socklen(&dest.sa), egress_source, egress_ifindex,
                dgrams, packet_meta, num_dgrams, gso_segments,
                quicly_send_get_ecn_bits(conn->quic)))
          transport_log(t, QLINQ_LOG_WARNING, "udp", conn->id, out_fd_index,
                        "egress queue exhausted");
        for (size_t k = 0; k < num_dgrams; k++)
          transport_slab_pool_free(&t->dgram_pool, packet_meta[k].fec_data);
        /* refill freed datagram slots with deferred repairs in the same turn */
        if (conn->deferred_repair_count != 0)
          transport_protocol_drain_deferred_repairs(conn);
      } else {
        for (size_t k = 0; k < 64U; k++)
          transport_slab_pool_free(&t->dgram_pool, packet_meta[k].fec_data);
        for (size_t k = 0; k < num_dgrams; k++)
          record_socket_egress_outcome(t, -1, &packet_meta[k], 1,
                                       dgrams[k].iov_len, false);
        if (send_res == QUICLY_ERROR_FREE_CONNECTION) {
          conn_alive = false;
          discard_connection(conn, send_res, NULL);
          if (t->is_server)
            i--;
          active_count = transport_connection_count(t);
          break;
        }
        if (send_res != QUICLY_ERROR_STATE_EXHAUSTION ||
            quicly_close(conn->quic, send_res, "send failure") != 0) {
          conn_alive = false;
          discard_connection(conn, send_res, "send failure");
          if (t->is_server)
            i--;
          active_count = transport_connection_count(t);
        }
        break;
      }
    }
    if (conn_alive && conn->quic) {
      transport_protocol_drain_deferred_repairs(conn);
      transport_sched_refresh_paths(t, conn, now, false);
    }
  }
}

static int64_t group_bucket_flush_deadline(const transport_t *t,
                                           size_t bucket_index) {
  const transport_pending_group_t *group = &t->pending_groups[bucket_index];
  if (group->size == 0 ||
      group->started_at_ms > INT64_MAX - QLINQ_GROUP_FLUSH_MS)
    return INT64_MAX;
  int64_t deadline = (int64_t)group->started_at_ms + QLINQ_GROUP_FLUSH_MS;
  if (group->min_expires_ns) {
    uint64_t slowest_owd_us = 0;
    for (size_t i = 0; i < transport_connection_count(t); i++) {
      transport_conn_t *conn = transport_connection_at((transport_t *)t, i);
      if (!conn || !conn->quic || conn->fec_groups_delivered[bucket_index] ||
          !transport_publish_recipient_eligible(t, conn, &group->track_id))
        continue;
      for (size_t path = 0; path < TRANSPORT_MAX_SEND_PATHS; path++) {
        quicly_path_stats_t stats;
        if (!quicly_is_path_available(conn->quic, path) ||
            quicly_get_path_stats(conn->quic, path, &stats) ||
            transport_conn_path_is_suspect(conn, &stats))
          continue;
        const transport_local_path_t *socket =
            tq_native_path_socket(conn, path);
        if (!socket || !qlinq_route_policy_allows_uplink(
                           &group->route_policy, socket->uplink_id,
                           socket->egress_confined))
          continue;
        uint64_t owd_us;
        transport_conn_path_latency_us(t, conn, (size_t)(socket - t->sockets),
                                       path, &stats, &owd_us, NULL, NULL);
        if (owd_us > slowest_owd_us)
          slowest_owd_us = owd_us;
      }
    }
    int64_t latest =
        (int64_t)(tq_departure_cutoff(group->min_expires_ns, slowest_owd_us) /
                  UINT64_C(1000000));
    if (latest < (int64_t)group->started_at_ms)
      latest = (int64_t)group->started_at_ms;
    if (latest < deadline)
      deadline = latest;
  }
  /* a checkpoint ACK can make room before the retry timer; only actual cache
   * releases bypass backoff, not repeated readiness or timeout queries */
  if (group->flush_retry_cache_releases ==
          t->stats.ep.recovery_cache_releases &&
      group->flush_retry_at_ms > deadline)
    deadline = group->flush_retry_at_ms;
  /* A deferred recipient cannot delay an eligible peer. Bound scheduler
   * delays by expiry so a finite group can still retire. Keep the ordinary
   * resource backoff above if retirement itself needs to retry. */
  if (t->has_scheduler_ops && !group->retiring) {
    bool has_recipient = false;
    uint64_t earliest = UINT64_MAX;
    for (size_t i = 0; i < transport_connection_count(t); i++) {
      const transport_conn_t *conn =
          transport_connection_at((transport_t *)t, i);
      if (!transport_publish_recipient_eligible(t, conn, &group->track_id) ||
          conn->fec_groups_delivered[bucket_index])
        continue;
      const track_subscription_t *sub = transport_subscriptions_find_const(
          &conn->send_subscriptions, &group->track_id);
      has_recipient = true;
      if (sub->scheduler_defer_until_ns < earliest)
        earliest = sub->scheduler_defer_until_ns;
      if (!earliest)
        break;
    }
    if (has_recipient) {
      if (!group->has_unlimited_record && group->max_expires_ns &&
          group->max_expires_ns < earliest)
        earliest = group->max_expires_ns;
      int64_t due =
          earliest / 1000000U + (earliest % 1000000U != 0) > (uint64_t)INT64_MAX
              ? INT64_MAX
              : (int64_t)(earliest / 1000000U + (earliest % 1000000U != 0));
      if (due > deadline)
        deadline = due;
    }
  }
  return deadline;
}

int64_t tq_group_flush_deadline(const transport_t *t) {
  int64_t earliest = INT64_MAX;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    int64_t deadline = group_bucket_flush_deadline(t, b);
    if (deadline < earliest)
      earliest = deadline;
  }
  return earliest;
}

static void flush_group_on_timer(transport_t *t) {
  int64_t now = transport_now_ms(t);
  transport_publish_flush_idle_frontiers(t, now);
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    int64_t deadline = group_bucket_flush_deadline(t, b);
    if (deadline == INT64_MAX || now < deadline)
      continue;
    if (transport_publish_flush_group_bucket(t, b))
      continue;
    /* preserve the group's original age and frozen identity after failure;
     * explicit publish/flush/finish calls do not consult this timer deadline */
    int64_t retry_now = transport_now_ms(t);
    t->pending_groups[b].flush_retry_at_ms =
        retry_now > INT64_MAX - QLINQ_GROUP_FLUSH_RETRY_MS
            ? INT64_MAX
            : retry_now + QLINQ_GROUP_FLUSH_RETRY_MS;
    t->pending_groups[b].flush_retry_cache_releases =
        t->stats.ep.recovery_cache_releases;
  }
}

bool transport_engine_begin_turn(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  if (t->tick_active || t->turn_active || t->callback_depth) {
    t->stats.recursive_tick_rejections++;
    return false;
  }
  t->turn_active = t->tick_active = true;
  flush_socket_egress(t, transport_now_ns(t));

  int64_t now_nack_ms = transport_now_ms(t);
  if (!t->is_server && !t->client_conn && t->reconnect_enabled &&
      !t->shutting_down && now_nack_ms >= t->reconnect_at_ms) {
    t->stats.ep.reconnect_attempts++;
    t->reconnect_in_progress = true;
    if (!start_client_connection(t)) {
      t->stats.ep.reconnect_failed++;
      t->reconnect_in_progress = false;
      schedule_client_reconnect(t, now_nack_ms);
      transport_log(t, QLINQ_LOG_WARNING, "connection", 0, SIZE_MAX,
                    "reconnect attempt failed; retry scheduled");
    }
  }

  flush_group_on_timer(t);

  t->tick_active = false;
  return true;
}
void transport_engine_end_turn(transport_t *t) {
  if (!transport_owner_ok(t) || !t->turn_active || t->tick_active)
    return;
  t->tick_active = true;
  bool should_retry_group = false;
  for (size_t b = 0; b < TRANSPORT_MAX_GROUP_BUCKETS; b++) {
    if (t->pending_groups[b].size != 0 &&
        t->pending_groups[b].flush_retry_at_ms != 0 &&
        t->pending_groups[b].flush_retry_cache_releases !=
            t->stats.ep.recovery_cache_releases) {
      should_retry_group = true;
      break;
    }
  }
  if (should_retry_group)
    flush_group_on_timer(t);
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->tick(t);
  uint64_t now = transport_now_ms(t);
  tq_update_path_measurements(t, now);
  transport_retry_unsubscribes(t);
  transport_recovery_tick(t, (int64_t)now);
  service_connections(t, now);
  t->tick_active = false;
  t->turn_active = false;
}

bool transport_pump_tx(transport_t *t) {
  if (!transport_owner_ok(t))
    return false;
  if (t->tick_active || t->turn_active || t->callback_depth) {
    t->stats.recursive_tick_rejections++;
    return false;
  }
  uint64_t now_ns = transport_sample_now_ns(t);
  if (now_ns > t->drive_now_ns)
    t->drive_now_ns = now_ns;
  t->turn_active = t->tick_active = true;
  flush_socket_egress(t, transport_now_ns(t));
  for (size_t i = 0; i < transport_connection_count(t); i++) {
    transport_conn_t *conn = transport_connection_at(t, i);
    if (conn && conn->deferred_repair_count != 0)
      transport_protocol_drain_deferred_repairs(conn);
  }
  flush_group_on_timer(t);
  const qlinq_fc_ops_t *fc = qlinq_fc_get_ops();
  if (fc)
    fc->tick(t);
  uint64_t now = transport_now_ms(t);
  tq_update_path_measurements(t, now);
  service_connections(t, now);
  t->tick_active = false;
  t->turn_active = false;
  return true;
}
