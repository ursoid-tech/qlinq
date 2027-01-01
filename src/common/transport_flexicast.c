#include "transport_flexicast.h"

#include "portable_sockets.h"
#include "transport_group_cc.h"
#include "transport_internal.h"
#include "transport_math.h"
#include "transport_publish.h"
#include "transport_stream.h"

#include "picotls/openssl.h"
#include "quicly/defaults.h"
#include "quicly/sendstate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t find_interface_index(transport_t *t, int family,
                                     const void *address) {
  const transport_flexicast_io_t *io = t->drive_host.flexicast_io;
  if (!io || !io->interface_index)
    return 0;
  bool active = t->host_callback_active;
  t->host_callback_active = true;
  uint32_t index = io->interface_index(family, address);
  t->host_callback_active = active;
  return index;
}

static int change_source_group(transport_t *t, int fd, uint8_t version,
                               const uint8_t *source, const uint8_t *group,
                               uint32_t index, bool join) {
  const transport_flexicast_io_t *io = t->drive_host.flexicast_io;
  if (!io || !io->membership)
    return -1;
  bool active = t->host_callback_active;
  t->host_callback_active = true;
  int result = io->membership(t, fd, version, source, group, index, join);
  t->host_callback_active = active;
  return result;
}

static int open_receive_socket(transport_t *t, uint8_t version, uint16_t port) {
  const transport_flexicast_io_t *io = t->drive_host.flexicast_io;
  if (!io || !io->open)
    return -1;
  bool active = t->host_callback_active;
  t->host_callback_active = true;
  int fd = io->open(version, port);
  t->host_callback_active = active;
  return fd;
}

void transport_flexicast_close_socket(transport_t *t, int fd) {
  const transport_flexicast_io_t *io = t->drive_host.flexicast_io;
  if (fd >= 0 && io && io->close) {
    bool active = t->host_callback_active;
    t->host_callback_active = true;
    io->close(fd);
    t->host_callback_active = active;
  }
}

ssize_t transport_flexicast_receive_native(transport_t *t, size_t slot,
                                           uint8_t *packet, size_t capacity,
                                           transport_conn_t **source,
                                           ptls_iovec_t *payload,
                                           uint64_t *sub_id) {
  if (!t || !t->drive_host.flexicast_io ||
      !t->drive_host.flexicast_io->receive) {
    errno = ENOTSUP;
    return -1;
  }
  bool active = t->host_callback_active;
  t->host_callback_active = true;
  ssize_t received = t->drive_host.flexicast_io->receive(
      t, slot, packet, capacity, source, payload, sub_id);
  t->host_callback_active = active;
  return received;
}

static size_t ip_address_size(uint8_t ip_version) {
  return ip_version == 4 ? 4U : ip_version == 6 ? 16U : 0U;
}

static size_t ip_version_slot(uint8_t ip_version) {
  return ip_version == 4 ? 0U : ip_version == 6 ? 1U : SIZE_MAX;
}

static size_t flow_bucket_index(uint64_t flow_id) {
  uint64_t h = flow_id ^ (flow_id >> 32);
  h *= UINT64_C(0x9e3779b97f4a7c15);
  return (size_t)((h >> 56) & (TRANSPORT_FLEXICAST_MAX_FLOWS - 1U));
}

static void index_flow(transport_t *t, transport_flexicast_flow_t *flow,
                       uint64_t flow_id) {
  flow->flow_id = flow_id;
  if (!t->flexicast.flow_buckets)
    return;
  size_t bucket = flow_bucket_index(flow_id);
  flow->hash_next = t->flexicast.flow_buckets[bucket];
  t->flexicast.flow_buckets[bucket] = flow;
}

static void unindex_flow(transport_t *t, transport_flexicast_flow_t *flow) {
  if (!t || !flow || flow->flow_id == 0 || !t->flexicast.flow_buckets)
    return;
  size_t bucket = flow_bucket_index(flow->flow_id);
  transport_flexicast_flow_t **cursor = &t->flexicast.flow_buckets[bucket];
  while (*cursor) {
    if (*cursor == flow) {
      *cursor = flow->hash_next;
      flow->hash_next = NULL;
      return;
    }
    cursor = &(*cursor)->hash_next;
  }
}

static transport_flexicast_flow_t *find_flow(transport_t *t, uint64_t flow_id) {
  if (!t || flow_id == 0 || t->flexicast.active_count == 0 ||
      !t->flexicast.flow_buckets)
    return NULL;
  for (transport_flexicast_flow_t *flow =
           t->flexicast.flow_buckets[flow_bucket_index(flow_id)];
       flow; flow = flow->hash_next) {
    if (flow->active && flow->flow_id == flow_id)
      return flow;
  }
  return NULL;
}

static transport_flexicast_flow_t *alloc_flow(transport_t *t) {
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active) {
      memset(flow, 0, sizeof(*flow));
      flow->active = true;
      flow->member_capacity = t->flexicast.member_capacity;
      flow->data_queue.capacity = TRANSPORT_FLEXICAST_QUEUE_CAPACITY;
      t->flexicast.active_count++;
      return flow;
    }
  }
  return NULL;
}

static transport_flexicast_retired_flow_t *find_retired_flow(transport_t *t,
                                                             uint64_t id) {
  transport_flexicast_retired_t *r = t->flexicast.retired;
  for (size_t i = 0; r && i < r->count; i++)
    if (r->flows[i].id == id)
      return &r->flows[i];
  return NULL;
}

static transport_flexicast_retired_flow_t *
retire_flow_id(transport_t *t, uint64_t id, uint32_t epoch) {
  transport_flexicast_retired_t *r = t->flexicast.retired;
  if (!r)
    return NULL;
  transport_flexicast_retired_flow_t *entry = find_retired_flow(t, id);
  if (!entry) {
    entry = &r->flows[r->next];
    *entry = (transport_flexicast_retired_flow_t){.id = id};
    r->next = (r->next + 1U) % TRANSPORT_FLEXICAST_MAX_FLOWS;
    if (r->count < TRANSPORT_FLEXICAST_MAX_FLOWS)
      r->count++;
  }
  if (epoch > entry->bind_generation)
    entry->bind_generation = epoch;
  return entry;
}

static quicly_flexicast_flow_id_t flexicast_wire_id(uint64_t flow_id);

static void dispose_flow(transport_flexicast_flow_t *flow) {
  if (!flow)
    return;
  (void)tf_clear_flow_queue(flow);
  tf_queue_dispose(&flow->data_queue);
  if (flow->source) {
    quicly_flexicast_source_free(flow->source_session);
    transport_group_cc_mcbbr_free(flow->cc);
  }
  free(flow->members);
  free(flow->member_map);
  memset(flow, 0, sizeof(*flow));
}

bool transport_flexicast_registry_init(transport_flexicast_registry_t *registry,
                                       size_t capacity,
                                       size_t member_capacity) {
  if (!registry || capacity == 0 || capacity > TRANSPORT_FLEXICAST_MAX_FLOWS ||
      member_capacity == 0 ||
      member_capacity > QUICLY_FLEXICAST_HARD_MAX_MEMBERS)
    return false;
  memset(registry, 0, sizeof(*registry));
  registry->flows = calloc(capacity, sizeof(*registry->flows));
  registry->flow_buckets =
      calloc(TRANSPORT_FLEXICAST_MAX_FLOWS, sizeof(*registry->flow_buckets));
  registry->memberships = calloc(capacity, sizeof(*registry->memberships));
  registry->retired = calloc(1, sizeof(*registry->retired));
  if (!registry->flows || !registry->flow_buckets || !registry->memberships ||
      !registry->retired) {
    free(registry->flows);
    free(registry->flow_buckets);
    free(registry->memberships);
    free(registry->retired);
    memset(registry, 0, sizeof(*registry));
    return false;
  }
  registry->capacity = capacity;
  registry->member_capacity = member_capacity;
  return true;
}

static void registry_destroy(transport_flexicast_registry_t *registry) {
  if (!registry)
    return;
  for (size_t i = 0; i < registry->capacity; i++)
    dispose_flow(&registry->flows[i]);
  free(registry->flows);
  free(registry->flow_buckets);
  free(registry->memberships);
  free(registry->retired);
  memset(registry, 0, sizeof(*registry));
}

bool transport_flexicast_configure(transport_t *t, const char *group,
                                   uint16_t port, const char *interface) {
  if (!t)
    return false;
  if (!t->flexicast_enabled)
    return !group && port == 0 && !interface;

  if (interface) {
    if (inet_pton(AF_INET, interface, &t->flexicast_interface_v4) == 1) {
      t->flexicast_interface_family = AF_INET;
      t->flexicast_interface_index =
          find_interface_index(t, AF_INET, &t->flexicast_interface_v4);
    } else if (inet_pton(AF_INET6, interface, &t->flexicast_interface_v6) ==
               1) {
      t->flexicast_interface_family = AF_INET6;
      t->flexicast_interface_index =
          find_interface_index(t, AF_INET6, &t->flexicast_interface_v6);
    } else {
      fprintf(stderr, "transport: invalid Flexicast interface address: %s\n",
              interface);
      return false;
    }
    t->flexicast_interface_set = true;
  }

  if (!group && port == 0)
    return true;
  if (!t->is_server || !group || port == 0 || !interface) {
    fprintf(stderr,
            "transport: native Flexicast sources require group, port, and "
            "interface\n");
    return false;
  }

  int family;
  if (strchr(group, ':')) {
    struct sockaddr_in6 *destination =
        (struct sockaddr_in6 *)&t->flexicast_group_addr;
    destination->sin6_family = AF_INET6;
    destination->sin6_port = htons(port);
    if (inet_pton(AF_INET6, group, &destination->sin6_addr) != 1 ||
        !quicly_flexicast_addr_is_ssm(6, destination->sin6_addr.s6_addr)) {
      fprintf(stderr, "transport: invalid IPv6 SSM group: %s\n", group);
      return false;
    }
    destination->sin6_scope_id = t->flexicast_interface_index;
    family = AF_INET6;
  } else {
    struct sockaddr_in *destination =
        (struct sockaddr_in *)&t->flexicast_group_addr;
    destination->sin_family = AF_INET;
    destination->sin_port = htons(port);
    if (inet_pton(AF_INET, group, &destination->sin_addr) != 1 ||
        !quicly_flexicast_addr_is_ssm(
            4, (const uint8_t *)&destination->sin_addr.s_addr)) {
      fprintf(stderr, "transport: invalid IPv4 SSM group: %s\n", group);
      return false;
    }
    family = AF_INET;
  }
  if (family != t->flexicast_interface_family ||
      (family == AF_INET &&
       t->flexicast_interface_v4.s_addr == htonl(INADDR_ANY)) ||
      (family == AF_INET6 &&
       (IN6_IS_ADDR_UNSPECIFIED(&t->flexicast_interface_v6) ||
        IN6_IS_ADDR_MULTICAST(&t->flexicast_interface_v6) ||
        t->flexicast_interface_index == 0))) {
    fprintf(stderr,
            "transport: a native Flexicast source needs a concrete local "
            "interface address matching the group family\n");
    return false;
  }
  bool usable_socket = false;
  for (size_t i = 0; i < t->socket_count; i++) {
    if (t->sockets[i].local_addr.ss_family != family)
      continue;
    bool matches;
    if (family == AF_INET) {
      const struct sockaddr_in *local =
          (const struct sockaddr_in *)&t->sockets[i].local_addr;
      matches = local->sin_addr.s_addr == htonl(INADDR_ANY) ||
                local->sin_addr.s_addr == t->flexicast_interface_v4.s_addr;
    } else {
      const struct sockaddr_in6 *local =
          (const struct sockaddr_in6 *)&t->sockets[i].local_addr;
      matches = IN6_IS_ADDR_UNSPECIFIED(&local->sin6_addr) ||
                memcmp(&local->sin6_addr, &t->flexicast_interface_v6,
                       sizeof(local->sin6_addr)) == 0;
    }
    if (matches) {
      usable_socket = true;
      /* concrete bind matching multicast interface shares physical index */
      bool concrete =
          family == AF_INET
              ? ((const struct sockaddr_in *)&t->sockets[i].local_addr)
                        ->sin_addr.s_addr != htonl(INADDR_ANY)
              : !IN6_IS_ADDR_UNSPECIFIED(
                    &((const struct sockaddr_in6 *)&t->sockets[i].local_addr)
                         ->sin6_addr);
      if (concrete && t->flexicast_interface_index != 0)
        t->sockets[i].interface_index = t->flexicast_interface_index;
      break;
    }
  }
  if (!usable_socket) {
    fprintf(stderr,
            "transport: no UDP socket matching the Flexicast address family "
            "can use the configured interface\n");
    return false;
  }
  t->flexicast_native_source = true;
  return true;
}

static transport_flexicast_membership_t *
find_membership(transport_t *t, uint8_t ip_version, const uint8_t *source,
                const uint8_t *group, uint16_t port, uint32_t interface_index) {
  size_t address_len = ip_address_size(ip_version);
  if (address_len == 0)
    return NULL;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_membership_t *membership = &t->flexicast.memberships[i];
    if (membership->active && membership->ip_version == ip_version &&
        membership->udp_port == port &&
        membership->interface_index == interface_index &&
        memcmp(membership->source_ip, source, address_len) == 0 &&
        memcmp(membership->group_ip, group, address_len) == 0)
      return membership;
  }
  return NULL;
}

static transport_flexicast_membership_t *
allocate_membership(transport_t *t, const uint8_t *source, const uint8_t *group,
                    uint8_t ip_version, uint16_t port,
                    uint32_t interface_index) {
  size_t address_len = ip_address_size(ip_version);
  if (address_len == 0)
    return NULL;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_membership_t *membership = &t->flexicast.memberships[i];
    if (!membership->active) {
      membership->active = true;
      membership->ip_version = ip_version;
      memcpy(membership->source_ip, source, address_len);
      memcpy(membership->group_ip, group, address_len);
      membership->udp_port = port;
      membership->interface_index = interface_index;
      membership->references = 1;
      return membership;
    }
  }
  return NULL;
}

static bool any_memberships(const transport_t *t, uint8_t ip_version) {
  for (size_t i = 0; i < t->flexicast.capacity; i++)
    if (t->flexicast.memberships[i].active &&
        t->flexicast.memberships[i].ip_version == ip_version)
      return true;
  return false;
}

static void release_membership(transport_t *t,
                               transport_flexicast_flow_t *flow) {
  if (!t || !flow || !flow->membership_acquired)
    return;
  transport_flexicast_membership_t *membership =
      find_membership(t, flow->ip_version, flow->source_ip, flow->group_ip,
                      flow->udp_port, flow->interface_index);
  flow->membership_acquired = false;
  flow->native_multicast = false;
  if (!membership || membership->references == 0)
    return;
  if (--membership->references != 0)
    return;

  size_t slot = ip_version_slot(membership->ip_version);
  int fd = slot != SIZE_MAX ? t->flexicast_fds[slot] : -1;
  int result =
      fd >= 0 ? change_source_group(t, fd, membership->ip_version,
                                    membership->source_ip, membership->group_ip,
                                    membership->interface_index, false)
              : -1;
  if (fd >= 0) {
    if (result != 0)
      fprintf(stderr, "transport: unable to leave Flexicast group: %s\n",
              strerror(SOCKET_ERROR_CODE));
    else
      t->stats.flexicast_membership_leaves++;
  }
  uint8_t ip_version = membership->ip_version;
  memset(membership, 0, sizeof(*membership));
  if (slot != SIZE_MAX && t->flexicast_fds[slot] >= 0 &&
      !any_memberships(t, ip_version)) {
    transport_flexicast_close_socket(t, t->flexicast_fds[slot]);
    t->flexicast_fds[slot] = -1;
    t->flexicast_receive_ports[slot] = 0;
  }
}

static void release_flow(transport_t *t, transport_flexicast_flow_t *flow) {
  unindex_flow(t, flow);
  if (t && flow && flow->active && t->flexicast.active_count > 0) {
    t->flexicast.active_count--;
    t->flexicast.cohort_count = 0;
  }
  release_membership(t, flow);
  dispose_flow(flow);
}

void transport_flexicast_dispose(transport_t *t) {
  if (!t)
    return;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (flow->active)
      release_flow(t, flow);
  }
  if (t->client_conn && t->client_conn->fc_receiver) {
    quicly_flexicast_receiver_free(t->client_conn->fc_receiver);
    t->client_conn->fc_receiver = NULL;
  }
  for (size_t i = 0; i < t->conn_count; i++) {
    if (t->conns[i] && t->conns[i]->fc_receiver) {
      quicly_flexicast_receiver_free(t->conns[i]->fc_receiver);
      t->conns[i]->fc_receiver = NULL;
    }
  }
  registry_destroy(&t->flexicast);
}

static bool
join_announced_group(transport_t *t, transport_flexicast_flow_t *flow,
                     const quicly_flexicast_announce_frame_t *announce) {
  size_t address_len = ip_address_size(announce->ip_version);
  if (address_len == 0 || announce->udp_port == 0)
    return false;
  uint32_t interface_index =
      t->flexicast_interface_set &&
              ((announce->ip_version == 4 &&
                t->flexicast_interface_family == AF_INET) ||
               (announce->ip_version == 6 &&
                t->flexicast_interface_family == AF_INET6))
          ? t->flexicast_interface_index
          : 0;
  if (flow->membership_acquired && flow->ip_version == announce->ip_version &&
      flow->udp_port == announce->udp_port &&
      flow->interface_index == interface_index &&
      memcmp(flow->source_ip, announce->source_ip, address_len) == 0 &&
      memcmp(flow->group_ip, announce->group_ip, address_len) == 0)
    return true;
  release_membership(t, flow);
  flow->native_multicast = false;
  flow->ip_version = announce->ip_version;
  flow->interface_index = interface_index;
  memcpy(flow->source_ip, announce->source_ip, address_len);
  memcpy(flow->group_ip, announce->group_ip, address_len);
  flow->udp_port = announce->udp_port;

  quicly_flexicast_announce_kind_t kind =
      quicly_flexicast_classify_announce(announce);
  if (kind == QUICLY_FLEXICAST_ANNOUNCE_UNICAST)
    return true; /* replicated-unicast profile */
  if (kind != QUICLY_FLEXICAST_ANNOUNCE_SSM) {
    fprintf(stderr, "transport: invalid or non-SSM Flexicast announcement\n");
    return false;
  }

  /* reject when configured interface is missing or family-mismatched */
  if (t->flexicast_interface_set &&
      (interface_index == 0 ||
       t->flexicast_interface_family !=
           (announce->ip_version == 4 ? AF_INET : AF_INET6)))
    return false;
  size_t slot = ip_version_slot(announce->ip_version);
  if (slot >= 2)
    return false;
  bool created = false;
  if (t->flexicast_fds[slot] < 0) {
    int fd = open_receive_socket(t, announce->ip_version, announce->udp_port);
    if (fd < 0)
      return false;
    t->flexicast_fds[slot] = fd;
    t->flexicast_receive_ports[slot] = announce->udp_port;
    created = true;
  } else if (t->flexicast_receive_ports[slot] != announce->udp_port) {
    fprintf(stderr,
            "transport: one address family cannot join Flexicast groups on "
            "different UDP ports\n");
    return false;
  }

  transport_flexicast_membership_t *existing =
      find_membership(t, announce->ip_version, announce->source_ip,
                      announce->group_ip, announce->udp_port, interface_index);
  if (!existing) {
    if (change_source_group(t, t->flexicast_fds[slot], announce->ip_version,
                            announce->source_ip, announce->group_ip,
                            interface_index, true) != 0) {
      fprintf(stderr, "transport: unable to join Flexicast group: %s\n",
              strerror(SOCKET_ERROR_CODE));
      if (created) {
        transport_flexicast_close_socket(t, t->flexicast_fds[slot]);
        t->flexicast_fds[slot] = -1;
        t->flexicast_receive_ports[slot] = 0;
      }
      return false;
    }
    t->stats.flexicast_membership_joins++;
    if (!allocate_membership(t, announce->source_ip, announce->group_ip,
                             announce->ip_version, announce->udp_port,
                             interface_index)) {
      (void)change_source_group(t, t->flexicast_fds[slot], announce->ip_version,
                                announce->source_ip, announce->group_ip,
                                interface_index, false);
      if (created) {
        transport_flexicast_close_socket(t, t->flexicast_fds[slot]);
        t->flexicast_fds[slot] = -1;
        t->flexicast_receive_ports[slot] = 0;
      }
      return false;
    }
  } else {
    existing->references++;
  }
  flow->membership_acquired = true;
  flow->native_multicast = true;
  return true;
}

#define FLEXICAST_MEMBER_MAP_EMPTY 0U
#define FLEXICAST_MEMBER_MAP_OCCUPIED 1U

static uintptr_t member_pointer_hash(const transport_conn_t *conn) {
  uintptr_t value = (uintptr_t)conn;
  value ^= value >> 17;
  value *= (uintptr_t)UINT64_C(0xed5ad4bb);
  return value ^ (value >> 11);
}

static bool member_table_init(transport_flexicast_flow_t *flow) {
  if (flow->members)
    return true;
  if (flow->member_capacity == 0 || flow->member_capacity > SIZE_MAX / 2U)
    return false;
  size_t map_capacity = 2;
  size_t required_capacity = flow->member_capacity * 2U;
  while (map_capacity < required_capacity) {
    if (map_capacity > SIZE_MAX / 2U)
      return false;
    map_capacity *= 2U;
  }
  flow->members = calloc(flow->member_capacity, sizeof(*flow->members));
  flow->member_map = calloc(map_capacity, sizeof(*flow->member_map));
  if (!flow->members || !flow->member_map) {
    free(flow->members);
    free(flow->member_map);
    flow->members = NULL;
    flow->member_map = NULL;
    return false;
  }
  flow->member_map_capacity = map_capacity;
  return true;
}

static transport_flexicast_member_map_entry_t *
member_map_probe(const transport_flexicast_flow_t *flow,
                 const transport_conn_t *conn) {
  if (!flow->member_map)
    return NULL;
  size_t mask = flow->member_map_capacity - 1U;
  size_t index = member_pointer_hash(conn) & mask;
  for (size_t probe = 0; probe < flow->member_map_capacity; probe++) {
    transport_flexicast_member_map_entry_t *entry = &flow->member_map[index];
    if (entry->state == FLEXICAST_MEMBER_MAP_EMPTY || entry->conn == conn)
      return entry;
    index = (index + 1U) & mask;
  }
  return NULL;
}

static bool member_map_find(const transport_flexicast_flow_t *flow,
                            const transport_conn_t *conn, size_t *slot) {
  const transport_flexicast_member_map_entry_t *entry =
      member_map_probe(flow, conn);
  if (!entry || entry->state != FLEXICAST_MEMBER_MAP_OCCUPIED)
    return false;
  *slot = entry->slot;
  return true;
}

static bool member_map_insert(transport_flexicast_flow_t *flow,
                              const transport_conn_t *conn, size_t slot) {
  transport_flexicast_member_map_entry_t *entry = member_map_probe(flow, conn);
  if (!entry || entry->state != FLEXICAST_MEMBER_MAP_EMPTY)
    return false;
  *entry = (transport_flexicast_member_map_entry_t){
      .conn = conn, .slot = slot, .state = FLEXICAST_MEMBER_MAP_OCCUPIED};
  return true;
}

static void member_map_remove(transport_flexicast_flow_t *flow,
                              const transport_conn_t *conn) {
  size_t mask = flow->member_map_capacity - 1U;
  size_t hole = member_pointer_hash(conn) & mask;
  for (size_t probe = 0; probe < flow->member_map_capacity; probe++) {
    if (flow->member_map[hole].state == FLEXICAST_MEMBER_MAP_EMPTY)
      return;
    if (flow->member_map[hole].conn == conn) {
      /* close probe chain without leaving tombstones */
      size_t index = (hole + 1U) & mask;
      for (size_t moved = 0; moved + 1U < flow->member_map_capacity; moved++) {
        if (flow->member_map[index].state == FLEXICAST_MEMBER_MAP_EMPTY)
          break;
        size_t home = member_pointer_hash(flow->member_map[index].conn) & mask;
        if (((hole - home) & mask) < ((index - home) & mask)) {
          flow->member_map[hole] = flow->member_map[index];
          hole = index;
        }
        index = (index + 1U) & mask;
      }
      flow->member_map[hole] = (transport_flexicast_member_map_entry_t){0};
      return;
    }
    hole = (hole + 1U) & mask;
  }
}

static void member_map_update(transport_flexicast_flow_t *flow,
                              const transport_conn_t *conn, size_t slot) {
  transport_flexicast_member_map_entry_t *entry = member_map_probe(flow, conn);
  if (entry && entry->state == FLEXICAST_MEMBER_MAP_OCCUPIED)
    entry->slot = slot;
}

static transport_flexicast_member_t *
member_find(transport_flexicast_flow_t *flow, const transport_conn_t *conn) {
  size_t slot;
  return flow && conn && member_map_find(flow, conn, &slot)
             ? &flow->members[slot]
             : NULL;
}

static transport_flexicast_member_t *
member_add(transport_flexicast_flow_t *flow, transport_conn_t *conn) {
  transport_flexicast_member_t *member = member_find(flow, conn);
  if (member)
    return member;
  if (!flow || !conn || flow->member_count == flow->member_capacity ||
      !member_table_init(flow) ||
      !member_map_insert(flow, conn, flow->member_count))
    return NULL;
  member = &flow->members[flow->member_count++];
  member->conn = conn;
  return member;
}

static void recount_member_feedback(transport_flexicast_flow_t *flow) {
  flow->listening_count = 0;
  flow->feedback_outstanding_count = 0;
  for (size_t i = 0; i < flow->member_count; i++) {
    const transport_flexicast_member_t *member = &flow->members[i];
    if (!member->listening)
      continue;
    flow->listening_count++;
    if (member->acknowledged_delivery_epoch < flow->delivery_epoch)
      flow->feedback_outstanding_count++;
  }
}

static void set_member_listening(transport_flexicast_flow_t *flow,
                                 transport_flexicast_member_t *member,
                                 bool listening) {
  /* key rotation temporarily clears listening while member stays joined;
   * LEAVE, demotion, and unsubscribe cancel queued copies */
  if (!listening && !member->joined)
    memset(member->pending_queue_tags, 0, sizeof(member->pending_queue_tags));
  /* last owed LISTEN or departure can expose a pacing deadline even
   * without enough credit to dispatch on this tick */
  if (member->listening != listening || !member->joined) {
    transport_flexicast_queue_t *queue = &flow->data_queue;
    for (size_t i = 0; i < queue->count; ++i)
      queue->entries[(queue->head + i) % queue->capacity].waiting_for_members =
          false;
  }
  if (member->listening == listening)
    return;
  bool had_outstanding = flow->feedback_outstanding_count != 0;
  bool inconsistent = false;
  if (listening) {
    flow->listening_count++;
    member->acknowledged_delivery_epoch = flow->delivery_epoch;
    member->first_unacknowledged_ms = 0;
    member->slow_since_ms = 0;
    member->dispatch_retry_at_ms = 0;
  } else {
    if (flow->listening_count == 0)
      inconsistent = true;
    else
      flow->listening_count--;
    if (member->acknowledged_delivery_epoch < flow->delivery_epoch) {
      if (flow->feedback_outstanding_count == 0)
        inconsistent = true;
      else
        flow->feedback_outstanding_count--;
    }
    member->acknowledged_delivery_epoch = flow->delivery_epoch;
    member->first_unacknowledged_ms = 0;
    member->slow_since_ms = 0;
  }
  member->listening = listening;
  member->conn->transport->flexicast.cohort_count = 0;
  flow->cc_membership_epoch++;
  flow->cc_idle_ready_at_ms = 0;
  if (inconsistent)
    recount_member_feedback(flow);
  if (had_outstanding && flow->feedback_outstanding_count == 0)
    transport_group_cc_mcbbr_on_delivery_clear(flow->cc);
}

static void record_member_submission(transport_flexicast_flow_t *flow,
                                     transport_flexicast_member_t *member,
                                     int64_t now) {
  if (!member->listening)
    return;
  if (member->acknowledged_delivery_epoch == flow->delivery_epoch) {
    member->acknowledged_delivery_epoch = flow->delivery_epoch - 1U;
    member->first_unacknowledged_ms = now;
    flow->feedback_outstanding_count++;
  }
}

void tf_record_delivery_submission(transport_t *t,
                                   transport_flexicast_flow_t *flow,
                                   transport_flexicast_member_t *recipient,
                                   bool first_submission) {
  bool had_outstanding = flow->feedback_outstanding_count != 0;
  if (first_submission) {
    uint64_t previous = flow->delivery_epoch;
    flow->delivery_epoch = previous == UINT64_MAX ? 1 : previous + 1U;
    for (size_t i = 0; i < flow->member_count; ++i) {
      transport_flexicast_member_t *member = &flow->members[i];
      if (!member->listening)
        continue;
      /* preserve older delivery debt for replicas awaiting submission */
      if (member->acknowledged_delivery_epoch == previous)
        member->acknowledged_delivery_epoch = flow->delivery_epoch;
      else if (previous == UINT64_MAX)
        member->acknowledged_delivery_epoch = 0;
    }
  }
  int64_t now = transport_now_ms(t);
  if (recipient) {
    record_member_submission(flow, recipient, now);
  } else {
    for (size_t i = 0; i < flow->member_count; ++i)
      record_member_submission(flow, &flow->members[i], now);
  }
  if (!had_outstanding && flow->feedback_outstanding_count != 0)
    transport_group_cc_mcbbr_on_submitted(flow->cc, now);
}

static uint64_t
member_delivery_debt(const transport_flexicast_flow_t *flow,
                     const transport_flexicast_member_t *member) {
  return member->listening &&
                 member->acknowledged_delivery_epoch <= flow->delivery_epoch
             ? flow->delivery_epoch - member->acknowledged_delivery_epoch
             : 0;
}

static uint64_t feedback_window_ms(const transport_flexicast_flow_t *flow) {
  uint64_t feedback_interval = flow->policy.feedback_timeout_ms != 0
                                   ? flow->policy.feedback_timeout_ms
                                   : QLINQ_GROUP_DEFAULT_FEEDBACK_TIMEOUT_MS;
  uint64_t ack_interval = flow->ack_delay_msec != 0
                              ? flow->ack_delay_msec
                              : QUICLY_DEFAULT_MAX_ACK_DELAY;
  return feedback_interval > ack_interval ? feedback_interval : ack_interval;
}

static int64_t source_drain_deadline(const transport_flexicast_flow_t *flow) {
  if (flow->policy.enabled || flow->withdrawing || flow->data_queue.count)
    return INT64_MAX;
  /* bound the wait even when missed-feedback eviction is disabled */
  uint64_t window = feedback_window_ms(flow);
  return flow->last_payload_sent_ms > INT64_MAX - (int64_t)window
             ? INT64_MAX
             : flow->last_payload_sent_ms + (int64_t)window;
}

int64_t
tf_member_feedback_deadline(const transport_flexicast_flow_t *flow,
                            const transport_flexicast_member_t *member) {
  if ((!flow->policy.enabled && !flow->data_queue.count) ||
      !member_delivery_debt(flow, member) ||
      member->first_unacknowledged_ms <= 0)
    return INT64_MAX;
  uint64_t interval =
      feedback_window_ms(flow) * flow->policy.missed_feedback_windows;
  if (interval == 0)
    return INT64_MAX;
  return interval > (uint64_t)(INT64_MAX - member->first_unacknowledged_ms)
             ? INT64_MAX
             : member->first_unacknowledged_ms + (int64_t)interval;
}

static bool slow_eviction_active(const transport_flexicast_flow_t *flow) {
  return flow && (flow->policy.slow_member_min_rate_bytes_per_second != 0 ||
                  (flow->policy.slow_member_ratio_percent != 0 &&
                   flow->listening_count >= 2));
}

int64_t tf_cc_deadline(const transport_flexicast_flow_t *flow) {
  int64_t cc = flow->cc ? flow->cc->output.next_timeout : INT64_MAX;
  int64_t drain = source_drain_deadline(flow);
  return cc < drain ? cc : drain;
}

static bool member_remove(transport_flexicast_flow_t *flow,
                          transport_flexicast_member_t *member) {
  if (!flow || !flow->members || !member || flow->member_count == 0)
    return false;
  size_t slot = (size_t)(member - flow->members);
  if (slot >= flow->member_count)
    return false;
  size_t last = flow->member_count - 1U;
  member->joined = false;
  set_member_listening(flow, member, false);
  member_map_remove(flow, member->conn);
  if (slot != last) {
    flow->members[slot] = flow->members[last];
    member_map_update(flow, flow->members[slot].conn, slot);
  }
  memset(&flow->members[last], 0, sizeof(flow->members[last]));
  flow->member_count--;
  return true;
}

static bool send_control(transport_conn_t *conn, uint8_t type,
                         const uint8_t *payload, size_t payload_len) {
  return conn && conn->stream &&
         quicly_sendstate_is_open(&conn->stream->sendstate) &&
         transport_stream_write_frame(conn->stream, type, payload, payload_len);
}

static quicly_flexicast_flow_id_t flexicast_wire_id(uint64_t flow_id) {
  quicly_flexicast_flow_id_t wire = {.len = TRANSPORT_FLEXICAST_FLOW_ID_SIZE};
  quicly_encode64(wire.bytes, flow_id);
  return wire;
}

static bool flexicast_host_id(const quicly_flexicast_flow_id_t *wire,
                              uint64_t *flow_id) {
  if (!wire || !flow_id || wire->len != TRANSPORT_FLEXICAST_FLOW_ID_SIZE)
    return false;
  const uint8_t *src = wire->bytes;
  *flow_id = quicly_decode64(&src);
  return *flow_id != 0;
}

static bool send_pending_bind(transport_flexicast_flow_t *flow,
                              transport_flexicast_member_t *member) {
  if (!flow || !member || !member->conn || !member->offer_bind_pending)
    return flow && member && !member->offer_bind_pending;
  qlinq_wire_flexicast_bind_t bind = {.sub_id = member->sub_id,
                                      .flow_id = flow->flow_id,
                                      .key_epoch = member->offer_epoch,
                                      .ack_path_id = member->ack_path_id};
  uint8_t bind_buf[QLINQ_WIRE_FLEXICAST_BIND_MAX_SIZE];
  size_t bind_len = 0;
  if (qlinq_wire_encode_flexicast_bind(bind_buf, sizeof(bind_buf), &bind,
                                       &bind_len) != QLINQ_WIRE_OK ||
      !send_control(member->conn, QLINQ_WIRE_FLEXICAST_BIND, bind_buf,
                    bind_len))
    return false;
  member->offer_bind_pending = false;
  return true;
}

static bool fill_source_announce_endpoints(
    const transport_t *t, bool use_native, const struct sockaddr *peer,
    const struct sockaddr *local, quicly_flexicast_announce_frame_t *announce) {
  if (use_native) {
    struct sockaddr_storage src = {0};
    src.ss_family = t->flexicast_group_addr.ss_family;
    if (src.ss_family == AF_INET)
      ((struct sockaddr_in *)&src)->sin_addr = t->flexicast_interface_v4;
    else
      ((struct sockaddr_in6 *)&src)->sin6_addr = t->flexicast_interface_v6;
    return quicly_flexicast_fill_announce_endpoints(
               announce, (const struct sockaddr *)&t->flexicast_group_addr,
               (const struct sockaddr *)&src) == QUICLY_FLEXICAST_OK;
  }
  return quicly_flexicast_fill_announce_endpoints(announce, peer, local) ==
         QUICLY_FLEXICAST_OK;
}

static void on_source_member_state(quicly_flexicast_source_t *source,
                                   quicly_conn_t *qconn, uint64_t member_id,
                                   quicly_flexicast_member_state_t old_state,
                                   quicly_flexicast_member_state_t new_state,
                                   quicly_flexicast_member_event_t reason,
                                   void *cb_ctx) {
  (void)source;
  (void)member_id;
  (void)old_state;
  transport_flexicast_flow_t *flow = cb_ctx;
  if (!flow || !flow->owner || !qconn)
    return;
  transport_t *t = flow->owner;
  transport_conn_t *conn = *quicly_get_data(qconn);
  transport_flexicast_member_t *member = member_find(flow, conn);
  if (reason == QUICLY_FLEXICAST_MEMBER_EVENT_THROTTLED)
    t->stats.flexicast_control_frames_throttled++;
  else if (reason == QUICLY_FLEXICAST_MEMBER_EVENT_READY_TIMEOUT) {
    t->stats.ep.group_fallbacks++;
    t->stats.ep.group_feedback_fallbacks++;
    t->stats.flexicast_feedback_fallbacks++;
  } else if (reason == QUICLY_FLEXICAST_MEMBER_EVENT_REKEY_FAILED) {
    t->stats.ep.group_fallbacks++;
  }
  if (!member)
    return;
  if (new_state == QUICLY_FLEXICAST_MEMBER_OFFERED) {
    member->joined = false;
    member->key_sent = false;
    member->recovery_baseline_pending = false;
    set_member_listening(flow, member, false);
  } else if (new_state == QUICLY_FLEXICAST_MEMBER_JOINED) {
    member->joined = true;
    if (reason == QUICLY_FLEXICAST_MEMBER_EVENT_JOINED) {
      member->key_sent = false;
      member->recovery_baseline_pending = !member->rejoining;
    }
    set_member_listening(flow, member, false);
  } else if (new_state == QUICLY_FLEXICAST_MEMBER_LISTENING) {
    member->joined = true;
    member->key_sent = true;
    set_member_listening(flow, member, true);
    member->rejoining = false;
    if (member->recovery_baseline_pending) {
      uint64_t sub_id = 0;
      if (transport_subscriptions_find_id(&conn->send_subscriptions,
                                          &flow->track_id, &sub_id) == 0 &&
          !transport_checkpoint_ack(conn, sub_id)->participating)
        transport_publish_checkpoint_member_added(t, conn, &flow->track_id,
                                                  sub_id);
      member->recovery_baseline_pending = false;
    }
  }
}

static void on_source_rekey(quicly_flexicast_source_t *source,
                            uint64_t key_sequence, uint64_t first_packet_number,
                            void *cb_ctx) {
  (void)source;
  (void)first_packet_number;
  transport_flexicast_flow_t *flow = cb_ctx;
  if (!flow || !flow->owner)
    return;
  flow->key_epoch = (uint32_t)(key_sequence + 1U);
  for (size_t i = 0; i < flow->member_count; i++) {
    if (flow->members[i].joined)
      flow->members[i].key_sent = true;
    set_member_listening(flow, &flow->members[i], false);
  }
  flow->owner->stats.ep.group_rekeys++;
}

static bool create_source_session(transport_t *t,
                                  transport_flexicast_flow_t *flow) {
  int64_t now = transport_now_ms(t);
  quicly_flexicast_cc_t *cc =
      transport_group_cc_mcbbr_new(&flow->cc_config, now);
  if (!cc)
    return false;
  quicly_flexicast_source_config_t cfg = {
      .flow_id = flexicast_wire_id(flow->flow_id),
      .first_packet_number = 0,
      .cipher_suite = &ptls_openssl_aes128gcmsha256,
      .crypto_engine = &quicly_default_crypto_engine,
      .random_bytes = t->tls_ctx.random_bytes,
      .max_members = flow->member_capacity,
      .cc = cc,
      .max_packet_size = flow->cc_config.maximum_datagram_size != 0
                             ? flow->cc_config.maximum_datagram_size
                             : QUICLY_FLEXICAST_MAX_PACKET_SIZE,
      .packet_reordering_threshold = 3,
      .now = now,
      .policy = {.rekey_holdoff_msec = flow->policy.rekey_holdoff_ms,
                 .rekey_on_join = 1,
                 .ready_timeout_msec = flow->policy.ready_timeout_ms,
                 .max_transitions_per_sec =
                     flow->policy.max_transitions_per_sec},
      .callbacks = {.on_member_state = on_source_member_state,
                    .on_rekey = on_source_rekey},
      .cb_ctx = flow};
  if (quicly_flexicast_source_create(&flow->source_session, &cfg) !=
      QUICLY_FLEXICAST_OK) {
    transport_group_cc_mcbbr_free(cc);
    return false;
  }
  flow->cc = cc;
  flow->crypto = quicly_flexicast_source_get_flow(flow->source_session);
  return true;
}

/* prepare or retry an offer without changing membership */
static bool prepare_source_offer(transport_t *t,
                                 transport_flexicast_flow_t *flow,
                                 transport_flexicast_member_t *member) {
  transport_conn_t *conn = member->conn;
  if (!conn || !conn->quic || !flow->source_session ||
      flow->next_bind_epoch == 0)
    return false;
  struct sockaddr *peer = quicly_get_peername(conn->quic);
  struct sockaddr *local = quicly_get_sockname(conn->quic);
  bool use_native = t->flexicast_native_source && !t->flexicast_interface_down;
  if (!peer || !local || (!use_native && peer->sa_family != local->sa_family))
    return false;

  quicly_flexicast_announce_frame_t fc_announce = {
      .flow_id = flexicast_wire_id(flow->flow_id),
      .ack_delay_msec = QUICLY_DEFAULT_MAX_ACK_DELAY,
  };
  if (!fill_source_announce_endpoints(t, use_native, peer, local, &fc_announce))
    return false;
  if (!quicly_flexicast_supports_ip_version(conn->quic, fc_announce.ip_version))
    return false;

  uint64_t ack_path_id = 0;
  if (quicly_flexicast_source_offer(flow->source_session, conn->quic, conn->id,
                                    &fc_announce,
                                    &ack_path_id) != QUICLY_FLEXICAST_OK ||
      ack_path_id == 0 || ack_path_id > UINT32_MAX)
    return false;
  member->ack_path_id = (uint32_t)ack_path_id;
  flow->native_multicast = use_native;
  if (use_native) {
    flow->ip_version = fc_announce.ip_version;
    flow->interface_index = t->flexicast_interface_index;
    size_t address_len = ip_address_size(fc_announce.ip_version);
    memcpy(flow->source_ip, fc_announce.source_ip, address_len);
    memcpy(flow->group_ip, fc_announce.group_ip, address_len);
    flow->udp_port = fc_announce.udp_port;
  }
  member->offer_epoch = flow->next_bind_epoch++;
  member->offer_bind_pending = true;
  (void)send_pending_bind(flow, member);
  return true;
}

bool tf_rotate_source_flow(transport_t *t, transport_flexicast_flow_t *flow) {
  if (!t || !flow || !flow->source || !flow->source_session)
    return false;
  if (quicly_flexicast_source_rotate_key(
          flow->source_session, transport_now_ms(t)) == QUICLY_FLEXICAST_OK)
    return true;
  t->stats.flexicast_pacing_dropped += tf_clear_flow_queue(flow);
  return false;
}

bool tf_receiver_subscription_closing(const transport_flexicast_flow_t *flow) {
  if (!flow->binding_received || !flow->control_conn)
    return false;
  const track_subscription_t *sub = transport_subscriptions_find_entry_by_id(
      &flow->control_conn->receive_subscriptions, flow->sub_id);
  return !sub || sub->pending_unsubscribe;
}

static bool acquire_receiver_membership(transport_t *t,
                                        transport_flexicast_flow_t *flow) {
  if (!flow->binding_received || flow->remote_leave ||
      tf_receiver_subscription_closing(flow))
    return false;
  if (t->flexicast_interface_down &&
      quicly_flexicast_classify_announce(&flow->announce) ==
          QUICLY_FLEXICAST_ANNOUNCE_SSM) {
    flow->multicast_unavailable = true;
    return false;
  }
  bool ok = join_announced_group(t, flow, &flow->announce);
  if (!ok && !flow->multicast_unavailable)
    t->stats.ep.group_fallbacks++;
  flow->multicast_unavailable = !ok;
  return ok;
}

static bool maybe_join_receiver_flow(transport_t *t,
                                     transport_flexicast_flow_t *flow) {
  if (!t || !flow)
    return false;
  /* withhold JOIN on local group-join failure to stay on unicast */
  if (tf_receiver_subscription_closing(flow) || flow->remote_leave ||
      flow->multicast_unavailable || flow->join_credit_expired)
    return true;
  if (flow->source || flow->join_sent || !flow->binding_received ||
      !flow->announcement_received || !flow->control_conn ||
      !flow->control_conn->fc_receiver)
    return flow->join_sent;
  if (!flow->policy.enabled)
    return true;
  if (flow->ack_path_id == 0)
    return false;
  quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(flow->flow_id);
  int ret = quicly_flexicast_receiver_join(flow->control_conn->fc_receiver,
                                           &wire_id, flow->ack_path_id, 1);
  if (ret == QUICLY_FLEXICAST_OK) {
    flow->join_sent = true;
    flow->ack_path_wait_deadline_ms = 0;
    flow->ack_path_wait_started = false;
    return true;
  }
  if (ret == QUICLY_FLEXICAST_ERROR_SEND_WINDOW) {
    int64_t wait_ms = flow->policy.receiver_join_wait_ms;
    int64_t now = transport_now_ms(t);
    if (!flow->ack_path_wait_started) {
      flow->ack_path_wait_started = true;
      flow->ack_path_wait_start_ms = now;
    }
    if (wait_ms == 0)
      return true;
    if (flow->ack_path_wait_deadline_ms == 0)
      flow->ack_path_wait_deadline_ms =
          flow->ack_path_wait_start_ms > INT64_MAX - wait_ms
              ? INT64_MAX
              : flow->ack_path_wait_start_ms + wait_ms;
    if (now >= flow->ack_path_wait_deadline_ms) {
      flow->join_credit_expired = true;
      t->stats.ep.group_fallbacks++;
      return true;
    }
    return true; /* wait for peer MAX_PATH_ID before binding and joining */
  }
  return false;
}

static ptls_cipher_suite_t *const fc_receiver_cipher_suites[] = {
    &ptls_openssl_aes128gcmsha256, NULL};

static void
on_receiver_announce(quicly_flexicast_receiver_t *receiver,
                     const quicly_flexicast_receiver_flow_info_t *info,
                     int is_update, void *cb_ctx) {
  (void)is_update;
  transport_conn_t *conn = cb_ctx;
  uint64_t flow_id;
  if (!conn || !conn->transport || !info ||
      !flexicast_host_id(&info->flow_id, &flow_id))
    return;
  transport_t *t = conn->transport;
  transport_flexicast_flow_t *flow = find_flow(t, flow_id);
  if (!flow) {
    flow = alloc_flow(t);
    if (!flow)
      return;
    flow->source = false;
    flow->owner = t;
    flow->control_conn = conn;
    index_flow(t, flow, flow_id);
  } else if (flow->source || flow->control_conn != conn) {
    return;
  }
  flow->announce = info->announce;
  flow->ack_delay_msec = info->announce.ack_delay_msec > UINT32_MAX
                             ? UINT32_MAX
                             : (uint32_t)info->announce.ack_delay_msec;
  flow->announcement_received = true;
  if (!flow->binding_received)
    flow->policy = t->group_policy;
  if (!flow->policy.enabled || !flow->binding_received || flow->remote_leave)
    return;
  if (!acquire_receiver_membership(t, flow)) {
    if (flow->join_sent)
      (void)quicly_flexicast_receiver_leave(receiver, &info->flow_id);
    return;
  }
  flow->ack_path_wait_deadline_ms = 0;
  flow->ack_path_wait_started = false;
  flow->join_credit_expired = false;
  flow->multicast_unavailable = false;
  if (flow->binding_received && !flow->join_sent &&
      !maybe_join_receiver_flow(t, flow)) {
    release_membership(t, flow);
    flow->multicast_unavailable = true;
    t->stats.ep.group_fallbacks++;
  }
}

static void on_receiver_key(quicly_flexicast_receiver_t *receiver,
                            const quicly_flexicast_receiver_flow_info_t *info,
                            int is_rekey, void *cb_ctx) {
  (void)receiver;
  (void)is_rekey;
  transport_conn_t *conn = cb_ctx;
  uint64_t flow_id;
  if (!conn || !conn->transport || !info ||
      !flexicast_host_id(&info->flow_id, &flow_id))
    return;
  transport_flexicast_flow_t *flow = find_flow(conn->transport, flow_id);
  if (!flow || flow->source || flow->control_conn != conn)
    return;
  flow->crypto = info->flow;
  flow->key_epoch = (uint32_t)(info->highest_key_sequence + 1U);
}

static void on_receiver_leave(quicly_flexicast_receiver_t *receiver,
                              const quicly_flexicast_flow_id_t *wire_flow_id,
                              quicly_flexicast_receiver_leave_reason_t reason,
                              void *cb_ctx) {
  (void)receiver;
  transport_conn_t *conn = cb_ctx;
  uint64_t flow_id;
  if (!conn || !conn->transport || !wire_flow_id ||
      !flexicast_host_id(wire_flow_id, &flow_id))
    return;
  transport_t *t = conn->transport;
  transport_flexicast_flow_t *flow = find_flow(t, flow_id);
  if (!flow || flow->source || flow->control_conn != conn)
    return;
  flow->crypto = NULL;
  flow->join_sent = false;
  if (reason != QUICLY_FLEXICAST_LEAVE_LOCAL) {
    if (reason == QUICLY_FLEXICAST_LEAVE_UNSUPPORTED_SUITE) {
      t->stats.ep.group_fallbacks++;
      retire_flow_id(t, flow->flow_id, UINT32_MAX);
      release_flow(t, flow);
      return;
    }
    flow->remote_leave = true;
    release_membership(t, flow);
  }
}

static bool ensure_receiver_session(transport_t *t, transport_conn_t *conn) {
  if (!t || !conn || !conn->quic)
    return false;
  if (conn->fc_receiver)
    return true;
  quicly_flexicast_receiver_config_t cfg = {
      .conn = conn->quic,
      .cipher_suites = fc_receiver_cipher_suites,
      .crypto_engine = &quicly_default_crypto_engine,
      .max_flows = t->flexicast.capacity,
      .callbacks = {.on_announce = on_receiver_announce,
                    .on_key = on_receiver_key,
                    .on_leave = on_receiver_leave},
      .cb_ctx = conn};
  return quicly_flexicast_receiver_create(&conn->fc_receiver, &cfg) ==
         QUICLY_FLEXICAST_OK;
}

static bool configured_interface_matches(const transport_t *t,
                                         uint8_t ip_version,
                                         const uint8_t *address,
                                         uint32_t interface_index) {
  int family = ip_version == 4 ? AF_INET : ip_version == 6 ? AF_INET6 : 0;
  if (!t || !address || family == 0 || t->flexicast_interface_family != family)
    return false;
  size_t address_size = ip_version == 4 ? 4U : 16U;
  const void *configured = ip_version == 4
                               ? (const void *)&t->flexicast_interface_v4
                               : (const void *)&t->flexicast_interface_v6;
  if (memcmp(configured, address, address_size) != 0)
    return false;
  return interface_index == 0 || t->flexicast_interface_index == 0 ||
         interface_index == t->flexicast_interface_index;
}

void transport_flexicast_interface_removed(transport_t *t, uint8_t ip_version,
                                           const uint8_t *address,
                                           uint32_t interface_index) {
  bool whole_interface = t && ip_version == 0 && !address &&
                         interface_index != 0 &&
                         t->flexicast_interface_index == interface_index;
  if (!whole_interface &&
      !configured_interface_matches(t, ip_version, address, interface_index))
    return;
  t->flexicast_interface_down = true;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active || flow->withdrawing ||
        (!whole_interface && flow->ip_version != ip_version))
      continue;
    if (flow->source) {
      if (flow->native_multicast) {
        flow->native_multicast = false;
        t->stats.flexicast_interface_fallbacks++;
      }
      continue;
    }
    if (!flow->membership_acquired ||
        (flow->interface_index != interface_index && interface_index != 0))
      continue;
    release_membership(t, flow);
    flow->multicast_unavailable = true;
    if (flow->join_sent && flow->control_conn &&
        flow->control_conn->fc_receiver) {
      quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(flow->flow_id);
      (void)quicly_flexicast_receiver_leave(flow->control_conn->fc_receiver,
                                            &wire_id);
    }
    t->stats.flexicast_interface_fallbacks++;
  }
}

void transport_flexicast_interface_added(transport_t *t, uint8_t ip_version,
                                         const uint8_t *address,
                                         uint32_t interface_index) {
  if (!configured_interface_matches(t, ip_version, address, 0))
    return;
  t->flexicast_interface_index = interface_index;
  t->flexicast_interface_down = false;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active || flow->withdrawing ||
        (flow->source ? flow->ip_version : flow->announce.ip_version) !=
            ip_version)
      continue;
    if (flow->source) {
      if (t->flexicast_native_source && !flow->native_multicast) {
        flow->native_multicast = true;
        t->stats.flexicast_interface_rejoins++;
      }
      continue;
    }
    if (!flow->announcement_received || flow->membership_acquired ||
        !flow->policy.enabled || !flow->binding_received ||
        flow->remote_leave ||
        quicly_flexicast_classify_announce(&flow->announce) !=
            QUICLY_FLEXICAST_ANNOUNCE_SSM)
      continue;
    flow->ack_path_wait_deadline_ms = 0;
    flow->ack_path_wait_started = false;
    flow->join_credit_expired = false;
    flow->multicast_unavailable = false;
    if (acquire_receiver_membership(t, flow) &&
        maybe_join_receiver_flow(t, flow)) {
      t->stats.flexicast_interface_rejoins++;
    } else {
      release_membership(t, flow);
      flow->multicast_unavailable = true;
    }
  }
}

static transport_flexicast_flow_t *
find_source_cohort(transport_t *t, const moq_track_id_t *track) {
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (flow->active && flow->source && !flow->withdrawing &&
        transport_track_id_equal(&flow->track_id, track))
      return flow;
  }
  return NULL;
}

bool transport_flexicast_offer(transport_t *t, transport_conn_t *conn,
                               const moq_track_id_t *track, uint64_t sub_id) {
  if (!t || !conn || !track || !t->flexicast_enabled || !t->is_server ||
      (conn->peer_capabilities & QLINQ_WIRE_CAP_FLEXICAST) == 0 ||
      !quicly_flexicast_is_negotiated(conn->quic) ||
      (track->flags & MOQ_TRACK_FLAG_RELIABLE) != 0)
    return false;
  qlinq_effective_group_policy_t pol =
      transport_effective_group_policy_for_track(t, track,
                                                 TRANSPORT_TRACK_SEND);
  if (!pol.enabled)
    return false;

  transport_flexicast_flow_t *flow = find_source_cohort(t, track);
  bool created_flow = false;
  if (!flow) {
    flow = alloc_flow(t);
    if (!flow)
      return false;
    created_flow = true;
    flow->source = true;
    flow->owner = t;
    flow->key_epoch = 1;
    flow->next_bind_epoch = 1;
    flow->track_id = *track;
    flow->policy = pol;
    flow->cc_config.maximum_members = flow->member_capacity;
    flow->cc_config.startup_rate_bytes_per_second =
        pol.startup_rate_bytes_per_second;
    flow->cc_config.minimum_rate_bytes_per_second =
        pol.minimum_rate_bytes_per_second;
    flow->cc_config.maximum_rate_bytes_per_second =
        pol.maximum_rate_bytes_per_second;
    flow->cc_config.maximum_datagram_size =
        (uint32_t)t->limits.max_udp_payload_bytes;
    flow->cc_config.feedback_timeout_msec = pol.feedback_timeout_ms;
    uint64_t candidate_id = 0;
    do {
      t->tls_ctx.random_bytes(&candidate_id, sizeof(candidate_id));
    } while (candidate_id == 0 || find_flow(t, candidate_id) != NULL);
    index_flow(t, flow, candidate_id);
    if (!create_source_session(t, flow)) {
      release_flow(t, flow);
      return false;
    }
  }
  transport_flexicast_member_t *member = member_add(flow, conn);
  if (!member) {
    if (created_flow)
      release_flow(t, flow);
    return false;
  }
  if ((member->joined || member->listening) && member->sub_id == sub_id)
    return true;
  if (member->joined || member->listening) {
    member->rejoining = true;
    (void)quicly_flexicast_source_evict(flow->source_session, conn->quic,
                                        transport_now_ms(t));
  }
  member->sub_id = sub_id;
  if (!prepare_source_offer(t, flow, member)) {
    transport_flexicast_remove_member(t, conn, track);
    return false;
  }
  return true;
}

static void withdraw_source_flow(transport_t *t,
                                 transport_flexicast_flow_t *flow,
                                 int64_t now) {
  while (flow->member_count > 0)
    (void)member_remove(flow, &flow->members[flow->member_count - 1U]);
  if (flow->source_session)
    quicly_flexicast_source_withdraw(flow->source_session, now);
  retire_flow_id(t, flow->flow_id, flow->next_bind_epoch);
  if (flow->source_session && quicly_flexicast_source_get_first_timeout(
                                  flow->source_session, now) != INT64_MAX) {
    /* keep the session alive for backpressured withdrawal retries */
    flow->withdrawing = true;
    flow->native_multicast = false;
    (void)tf_clear_flow_queue(flow);
  } else {
    release_flow(t, flow);
  }
}

static void maybe_withdraw_source_flow(transport_t *t,
                                       transport_flexicast_flow_t *flow,
                                       int64_t now) {
  if (flow->policy.enabled || flow->withdrawing || flow->data_queue.count)
    return;
  /* a receiver may process WITHDRAW before the rest of a native burst;
   * a partial ACK clears feedback debt, so check the actual sent window;
   * completed packet numbers need never be revisited */
  if (flow->crypto && flow->listening_count &&
      now < source_drain_deadline(flow)) {
    uint64_t next = quicly_flexicast_get_next_packet_number(flow->crypto);
    if (next > QUICLY_FLEXICAST_SENT_WINDOW &&
        flow->drain_cursor < next - QUICLY_FLEXICAST_SENT_WINDOW)
      flow->drain_cursor = next - QUICLY_FLEXICAST_SENT_WINDOW;
    while (flow->drain_cursor < next) {
      size_t pending;
      if (quicly_flexicast_get_pending_members(flow->crypto, flow->drain_cursor,
                                               &pending) ==
              QUICLY_FLEXICAST_OK &&
          pending)
        return;
      ++flow->drain_cursor;
    }
  }
  withdraw_source_flow(t, flow, now);
}

static void remove_source_member(transport_t *t,
                                 transport_flexicast_flow_t *flow,
                                 transport_conn_t *conn, bool conn_closing) {
  int64_t now = transport_now_ms(t);
  transport_flexicast_member_t *member = member_find(flow, conn);
  if (conn_closing) {
    if (flow->source_session && conn->quic)
      (void)quicly_flexicast_source_remove_member(flow->source_session,
                                                  conn->quic, now);
    if (!member) {
      if (flow->withdrawing && flow->source_session &&
          quicly_flexicast_source_get_first_timeout(flow->source_session,
                                                    now) == INT64_MAX)
        release_flow(t, flow);
      return;
    }
    (void)member_remove(flow, member);
  } else {
    if (!member)
      return;
    (void)member_remove(flow, member);
    if (flow->member_count > 0 && flow->source_session && conn->quic)
      (void)quicly_flexicast_source_evict(flow->source_session, conn->quic,
                                          now);
  }
  if (flow->member_count == 0 && !flow->withdrawing)
    withdraw_source_flow(t, flow, now);
}

void transport_flexicast_remove_member(transport_t *t, transport_conn_t *conn,
                                       const moq_track_id_t *track) {
  if (!t || !conn)
    return;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active || !flow->source || flow->withdrawing ||
        (track && !transport_track_id_equal(&flow->track_id, track)))
      continue;
    remove_source_member(t, flow, conn, false);
  }
}

void transport_flexicast_unsubscribe(transport_t *t, transport_conn_t *conn,
                                     const moq_track_id_t *track) {
  if (!t || !conn || !track)
    return;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active || flow->source || flow->control_conn != conn ||
        !transport_track_id_equal(&flow->track_id, track))
      continue;
    if (flow->join_sent && conn->fc_receiver) {
      quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(flow->flow_id);
      (void)quicly_flexicast_receiver_leave(conn->fc_receiver, &wire_id);
    }
    retire_flow_id(t, flow->flow_id, flow->bind_generation);
    release_flow(t, flow);
  }
}

void transport_flexicast_remove_connection(transport_t *t,
                                           transport_conn_t *conn) {
  if (!t || !conn)
    return;
  for (size_t i = 0; i < t->flexicast.capacity; i++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[i];
    if (!flow->active)
      continue;
    if (flow->source) {
      remove_source_member(t, flow, conn, true);
    } else if (flow->control_conn == conn) {
      release_flow(t, flow);
    }
  }
  if (conn->fc_receiver) {
    quicly_flexicast_receiver_free(conn->fc_receiver);
    conn->fc_receiver = NULL;
  }
}

bool transport_flexicast_receive_bind(transport_t *t, transport_conn_t *conn,
                                      const qlinq_wire_flexicast_bind_t *bind) {
  if (!t || !conn || !bind || !t->flexicast_enabled || t->is_server ||
      bind->ack_path_id == 0)
    return false;
  /* BINDs are reliable and ordered; consume the cancelled offer's delayed
   * generation before accepting a subsequent offer on this flow ID */
  transport_flexicast_retired_flow_t *retired =
      find_retired_flow(t, bind->flow_id);
  if (retired) {
    if (bind->key_epoch <= retired->bind_generation)
      return true;
    if (retired->awaiting_retired_bind) {
      retired->awaiting_retired_bind = false;
      retired->bind_generation = bind->key_epoch;
      return true;
    }
  }
  const track_subscription_t *sub = transport_subscriptions_find_entry_by_id(
      &conn->receive_subscriptions, bind->sub_id);
  if (sub && (sub->track_id.flags & MOQ_TRACK_FLAG_RELIABLE) != 0)
    return false;
  if (!sub || sub->pending_unsubscribe) {
    if (!sub && !transport_subscriptions_is_retired(
                    &conn->receive_subscriptions, bind->sub_id,
                    TRANSPORT_SUB_RETIRED_DATAGRAM))
      return false;
    transport_flexicast_flow_t *stale = find_flow(t, bind->flow_id);
    if (stale) {
      if (stale->source || stale->control_conn != conn ||
          (stale->binding_received && stale->sub_id != bind->sub_id))
        return false;
      if (stale->join_sent && conn->fc_receiver) {
        quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(stale->flow_id);
        (void)quicly_flexicast_receiver_leave(conn->fc_receiver, &wire_id);
      }
      uint32_t gen = stale->bind_generation > bind->key_epoch
                         ? stale->bind_generation
                         : bind->key_epoch;
      retire_flow_id(t, bind->flow_id, gen);
      release_flow(t, stale);
    } else {
      retire_flow_id(t, bind->flow_id, bind->key_epoch);
    }
    return true;
  }
  moq_track_id_t track = sub->track_id;
  if ((track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0)
    return false;
  if (!ensure_receiver_session(t, conn))
    return false;
  transport_flexicast_flow_t *flow = find_flow(t, bind->flow_id);
  if (!flow) {
    flow = alloc_flow(t);
    if (!flow)
      return false;
    flow->source = false;
    flow->owner = t;
    index_flow(t, flow, bind->flow_id);
    flow->control_conn = conn;
  } else if (flow->source || flow->control_conn != conn) {
    return false;
  }
  if (flow->binding_received) {
    if (bind->key_epoch < flow->bind_generation)
      return true;
    if (flow->sub_id != bind->sub_id)
      return false;
    if (bind->key_epoch == flow->bind_generation &&
        flow->ack_path_id != bind->ack_path_id)
      return false;
  }
  bool fresh_offer =
      !flow->binding_received || bind->key_epoch > flow->bind_generation;
  if (bind->key_epoch > flow->bind_generation && flow->join_sent &&
      conn->fc_receiver) {
    quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(flow->flow_id);
    (void)quicly_flexicast_receiver_leave(conn->fc_receiver, &wire_id);
  }
  flow->sub_id = bind->sub_id;
  flow->ack_path_id = bind->ack_path_id;
  flow->bind_generation = bind->key_epoch;
  flow->track_id = track;
  flow->binding_received = true;
  flow->policy = transport_effective_group_policy_for_track(
      t, &track, TRANSPORT_TRACK_RECEIVE);
  if (!flow->policy.enabled) {
    release_membership(t, flow);
    flow->join_sent = false;
    return true;
  }
  if (fresh_offer) {
    flow->remote_leave = false;
    flow->multicast_unavailable = false;
    flow->ack_path_wait_deadline_ms = 0;
    flow->ack_path_wait_started = false;
    flow->join_credit_expired = false;
  }
  if (flow->announcement_received && !flow->membership_acquired)
    (void)acquire_receiver_membership(t, flow);
  if (!flow->announcement_received || flow->join_sent)
    return true;
  if (!maybe_join_receiver_flow(t, flow)) {
    release_membership(t, flow);
    flow->multicast_unavailable = true;
    t->stats.ep.group_fallbacks++;
  }
  return true;
}

bool transport_flexicast_receive_path_ack(
    transport_t *t, transport_conn_t *conn,
    const quicly_flexicast_flow_id_t *wire_flow_id,
    const quicly_ack_frame_t *ack) {
  uint64_t flow_id;
  if (!t || !conn || !ack || !t->is_server ||
      !flexicast_host_id(wire_flow_id, &flow_id))
    return false;
  transport_flexicast_flow_t *flow = find_flow(t, flow_id);
  /* ignore stale feedback for abandoned or demoted flows */
  if (!flow)
    return true;
  if (!flow->source || !flow->source_session)
    return false;
  size_t num_acked = 0, num_completed = 0, num_lost = 0;
  uint64_t previous_rate = flow->cc->output.rate_bytes_per_second;
  int ret = quicly_flexicast_source_on_path_ack(
      flow->source_session, conn->quic, ack, 0, &num_acked, &num_lost,
      &num_completed, transport_now_ms(t));
  if (previous_rate != flow->cc->output.rate_bytes_per_second)
    t->flexicast.cohort_count = 0;
  (void)num_lost;
  (void)num_completed;
  if (ret != QUICLY_FLEXICAST_OK)
    return false;
  t->stats.flexicast_acks_received += num_acked;
  if (num_acked > 0) {
    transport_flexicast_member_t *member = member_find(flow, conn);
    if (member) {
      bool had_outstanding = flow->feedback_outstanding_count != 0;
      bool recount = false;
      if (member_delivery_debt(flow, member) != 0) {
        if (flow->feedback_outstanding_count != 0)
          flow->feedback_outstanding_count--;
        else
          recount = true;
      }
      member->acknowledged_delivery_epoch = flow->delivery_epoch;
      member->first_unacknowledged_ms = 0;
      if (recount || flow->feedback_outstanding_count > flow->listening_count)
        recount_member_feedback(flow);
      if (had_outstanding && flow->feedback_outstanding_count == 0)
        transport_group_cc_mcbbr_on_delivery_clear(flow->cc);
    }
  }
  return true;
}

bool transport_flexicast_receive_quic_frame(
    transport_t *t, transport_conn_t *conn,
    const quicly_flexicast_frame_t *frame) {
  if (!t || !conn || !conn->quic || !frame || !t->flexicast_enabled ||
      !quicly_flexicast_is_negotiated(conn->quic))
    return false;
  const quicly_flexicast_flow_id_t *wire_id =
      frame->type == QUICLY_FRAME_TYPE_FC_ANNOUNCE
          ? &frame->data.announce.flow_id
      : frame->type == QUICLY_FRAME_TYPE_FC_STATE ? &frame->data.state.flow_id
      : frame->type == QUICLY_FRAME_TYPE_FC_KEY   ? &frame->data.key.flow_id
                                                  : NULL;
  uint64_t flow_id = 0;
  if (!wire_id || !flexicast_host_id(wire_id, &flow_id))
    return false;
  int64_t now = transport_now_ms(t);
  if (!t->is_server) {
    if (!ensure_receiver_session(t, conn))
      return false;
    if (frame->type != QUICLY_FRAME_TYPE_FC_ANNOUNCE ||
        quicly_flexicast_classify_announce(&frame->data.announce) !=
            QUICLY_FLEXICAST_ANNOUNCE_WITHDRAW)
      return quicly_flexicast_receiver_on_frame(conn->fc_receiver, frame,
                                                now) == 0;

    /* BIND and ANNOUNCE travel separately; a replayed withdrawal must not
     * discard a replacement BIND that arrived ahead of its announcement */
    uint64_t sequence = frame->data.announce.sequence;
    transport_flexicast_retired_flow_t *retired = find_retired_flow(t, flow_id);
    transport_flexicast_flow_t *flow = find_flow(t, flow_id);
    if (flow && (flow->source || flow->control_conn != conn))
      flow = NULL;
    if ((retired && retired->withdrawn &&
         sequence <= retired->withdrawal_sequence) ||
        (flow && flow->announcement_received &&
         sequence <= flow->announce.sequence))
      return true;
    if (quicly_flexicast_receiver_on_frame(conn->fc_receiver, frame, now) != 0)
      return false;

    /* quicly has released the receiver's packet state; retire the application
     * binding too, even when the withdrawal preceded the first ANNOUNCE */
    bool bound = flow && flow->binding_received;
    bool was_withdrawn = retired && retired->withdrawn;
    bool had_retired_bind = retired && retired->bind_generation != 0;
    retired = retire_flow_id(t, flow_id, bound ? flow->bind_generation : 0);
    if (retired) {
      retired->withdrawn = true;
      retired->withdrawal_sequence = sequence;
      if (bound)
        retired->awaiting_retired_bind = false;
      else if (flow || (!was_withdrawn && !had_retired_bind))
        retired->awaiting_retired_bind = true;
    }
    if (flow) {
      flow->crypto = NULL;
      release_flow(t, flow);
    }
    return true;
  }
  if (frame->type != QUICLY_FRAME_TYPE_FC_STATE)
    return false;
  transport_flexicast_flow_t *flow = find_flow(t, flow_id);
  if (!flow) {
    /* ignore late LEAVE or state after cohort teardown retired the flow */
    return find_retired_flow(t, flow_id) ||
           frame->data.state.action == QUICLY_FLEXICAST_STATE_LEAVE;
  }
  if (!flow->source || !flow->source_session)
    return false;
  /* ignore late state frames from unsubscribed or withdrawing members */
  if (flow->withdrawing || !member_find(flow, conn))
    return true;
  return quicly_flexicast_source_on_state(flow->source_session, conn->quic,
                                          &frame->data.state, now) == 0;
}

bool transport_flexicast_native_packet_valid(
    transport_t *t, const uint8_t *packet, size_t size,
    const transport_flexicast_ingress_t *ingress) {
  if (!t || !packet || size < 9 || !ingress || !t->flexicast_enabled ||
      t->is_server || t->flexicast.active_count == 0)
    return false;
  const uint8_t *at = packet + 1;
  transport_flexicast_flow_t *flow = find_flow(t, quicly_decode64(&at));
  if (!flow || flow->source || !flow->native_multicast ||
      !flow->membership_acquired || !flow->join_sent ||
      flow->multicast_unavailable || !flow->crypto || !flow->control_conn)
    return false;
  quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(flow->flow_id);
  quicly_flexicast_ingress_meta_t meta = {
      .ip_version = ingress->ip_version,
      .destination_port = ingress->destination_port,
      .interface_index = ingress->interface_index,
      .truncated = ingress->truncated ? 1 : 0};
  memcpy(meta.source_ip, ingress->source_ip, sizeof(meta.source_ip));
  memcpy(meta.group_ip, ingress->group_ip, sizeof(meta.group_ip));
  return quicly_flexicast_validate_native_ingress(&wire_id, &flow->announce,
                                                  flow->interface_index, packet,
                                                  size, &meta) != 0;
}

/* accept replicated ciphertext only from validated control-connection paths */
bool transport_flexicast_receive_unicast_ecn(transport_t *t, uint8_t *packet,
                                             size_t size,
                                             const struct sockaddr *peer,
                                             transport_conn_t **source,
                                             ptls_iovec_t *payload,
                                             uint64_t *sub_id, uint8_t ecn) {
  if (!t || !packet || size < 9 || !source || !payload || !sub_id ||
      !t->flexicast_enabled || t->is_server || t->flexicast.active_count == 0 ||
      (packet[0] & 0xc0U) != 0x40U)
    return false;
  const uint8_t *at = packet + 1;
  transport_flexicast_flow_t *flow = find_flow(t, quicly_decode64(&at));
  if (!flow || flow->source || !flow->crypto)
    return false;
  *source = NULL;
  *payload = ptls_iovec_init(NULL, 0);
  *sub_id = 0;
  if (!peer || !flow->join_sent || flow->multicast_unavailable ||
      !flow->control_conn || !flow->control_conn->quic ||
      !quicly_flexicast_is_validated_unicast_source(flow->control_conn->quic,
                                                    peer))
    return true;
  return transport_flexicast_receive_packet_ecn(t, packet, size, source,
                                                payload, sub_id, ecn);
}

bool transport_flexicast_receive_packet_ecn(transport_t *t, uint8_t *packet,
                                            size_t packet_size,
                                            transport_conn_t **source_conn,
                                            ptls_iovec_t *payload,
                                            uint64_t *sub_id, uint8_t ecn) {
  if (!t || !packet || !source_conn || !payload || !sub_id || packet_size < 9 ||
      !t->flexicast_enabled || t->is_server || t->flexicast.active_count == 0 ||
      (packet[0] & 0xc0U) != 0x40U)
    return false;
  const uint8_t *flow_at = packet + 1;
  uint64_t flow_id = quicly_decode64(&flow_at);
  transport_flexicast_flow_t *flow = find_flow(t, flow_id);
  if (!flow || flow->source || !flow->crypto)
    return false;
  *source_conn = flow->control_conn;
  *payload = ptls_iovec_init(NULL, 0);
  *sub_id = 0;
  uint64_t packet_number = 0;
  int64_t now = transport_now_ms(t);
  int ret = quicly_flexicast_receive_datagram(
      flow->crypto, packet, packet_size, payload, &packet_number, ecn, now);
  if (ret == QUICLY_FLEXICAST_OK) {
    /* shared flexicast datagrams encode sub_id = 0; resolve via flow binding */
    *sub_id = flow->sub_id;
    t->stats.ep.group_packets_received++;
    if (quicly_flexicast_ack_is_due(flow->crypto, now) &&
        !transport_simulated_loss(t, t->simulated_flexicast_feedback_loss_rate))
      (void)quicly_flexicast_send_pending_ack(
          flow->crypto, flow->control_conn->quic, now, false);
  } else if (flow->control_conn && flow->control_conn->quic) {
    (void)quicly_flexicast_handle_receive_error(flow->control_conn->quic, ret);
  }
  return true;
}

size_t
transport_flexicast_listening_members(const transport_flexicast_flow_t *flow) {
  return flow ? flow->listening_count : 0;
}

bool transport_flexicast_member_is_listening(
    const transport_flexicast_flow_t *flow, const transport_conn_t *conn) {
  if (!flow || !conn)
    return false;
  size_t slot;
  return member_map_find(flow, conn, &slot) && flow->members[slot].listening;
}

static int compare_u64_asc(const void *lhs, const void *rhs) {
  uint64_t a = *(const uint64_t *)lhs, b = *(const uint64_t *)rhs;
  return (a > b) - (a < b);
}

static void reset_flow_slow_timers(transport_flexicast_flow_t *flow) {
  for (size_t i = 0; i < flow->member_count; i++)
    flow->members[i].slow_since_ms = 0;
}

static bool fresh_delivery(const transport_flexicast_flow_t *flow,
                           const transport_flexicast_member_t *member,
                           int64_t now,
                           transport_group_cc_member_info_t *info) {
  return member->listening && member->conn &&
         transport_group_cc_mcbbr_get_member_info(flow->cc, member->conn->id,
                                                  info) &&
         info->active && info->recent_delivery && info->delivery_at > 0 &&
         now >= info->delivery_at &&
         now - info->delivery_at <= info->freshness_ms;
}

/* upper median of the other receivers, skipping this member's slot */
static uint64_t peer_median(const uint64_t *sorted, size_t count,
                            uint64_t own_rate) {
  if (count < 2)
    return 0;
  size_t mid = (count - 1) / 2;
  if (own_rate <= sorted[mid])
    mid++;
  return sorted[mid];
}

void tf_evaluate_slow_members(transport_t *t, transport_flexicast_flow_t *flow,
                              int64_t now) {
  if (!slow_eviction_active(flow)) {
    reset_flow_slow_timers(flow);
    return;
  }
  /* only a new measurement can advance a sustain interval */
  transport_group_cc_cohort_info_t cohort;
  if (!transport_group_cc_mcbbr_get_cohort_info(flow->cc, &cohort) ||
      cohort.delivery_version == flow->slow_delivery_version)
    return;
  flow->slow_delivery_version = cohort.delivery_version;

  uint64_t floor = flow->policy.slow_member_min_rate_bytes_per_second;
  uint8_t ratio_pct = flow->policy.slow_member_ratio_percent;
  uint32_t sustain_ms = flow->policy.slow_member_sustain_ms;
  size_t count = flow->member_count;
  if (count > TRANSPORT_HARD_MAX_CONNECTIONS)
    count = TRANSPORT_HARD_MAX_CONNECTIONS;
  /* use per-receiver samples on both sides; the controller's sender rate
   * includes the physical fanout when the same packet is replicated */
  uint64_t rates[TRANSPORT_HARD_MAX_CONNECTIONS];
  uint64_t lows[TRANSPORT_HARD_MAX_CONNECTIONS];
  bool different_lows = false;
  int64_t comparison_since = 0;
  size_t rate_count = 0;
  if (ratio_pct && flow->listening_count >= 2) {
    for (size_t i = 0; i < count; i++) {
      transport_group_cc_member_info_t info;
      if (fresh_delivery(flow, &flow->members[i], now, &info)) {
        if (comparison_since < info.delivery_since)
          comparison_since = info.delivery_since;
        different_lows |= info.delivery_low != info.recent_delivery;
        lows[rate_count] = info.delivery_low;
        rates[rate_count++] = info.recent_delivery;
      }
    }
    qsort(rates, rate_count, sizeof(*rates), compare_u64_asc);
    if (different_lows)
      qsort(lows, rate_count, sizeof(*lows), compare_u64_asc);
  }

  transport_flexicast_member_t *victim = NULL;
  bool victim_is_limiting = false;
  uint64_t victim_rate = UINT64_MAX;
  int64_t victim_since = INT64_MAX;

  for (size_t i = 0; i < count; i++) {
    transport_flexicast_member_t *m = &flow->members[i];
    transport_group_cc_member_info_t info;
    if (!fresh_delivery(flow, m, now, &info)) {
      m->slow_since_ms = 0;
      continue;
    }
    bool is_limiting = m->conn->id == cohort.limiting_member_id;
    uint64_t member_rate = info.recent_delivery;
    bool below_floor = member_rate < floor;
    uint64_t reference = peer_median(rates, rate_count, member_rate);
    bool below_ratio =
        !qlinq_mul_le_mul_u64(reference, ratio_pct, member_rate, 100U);

    if (below_floor || below_ratio) {
      /* a batch can hide either a healthy sample or a dip in peer rates;
       * only extend the timer if the whole range was below threshold */
      uint64_t low_reference =
          different_lows ? peer_median(lows, rate_count, info.delivery_low)
                         : reference;
      bool continuous = info.delivery_high < floor ||
                        !qlinq_mul_le_mul_u64(low_reference, ratio_pct,
                                              info.delivery_high, 100U);
      /* the comparison can first turn true on another receiver's ACK */
      bool floor_continuous = info.delivery_high < floor;
      bool peer_gap = false;
      if (m->slow_since_ms && m->slow_since_ms < comparison_since &&
          !(m->slow_floor_continuous && floor_continuous)) {
        /* only a changed comparison interval needs this extra scan; count
         * peers that supported the upper median throughout the old timer;
         * a newly measured, irrelevant peer must not restart it */
        size_t supporting = 0;
        for (size_t j = 0; j < count; j++) {
          transport_group_cc_member_info_t peer;
          if (j != i && fresh_delivery(flow, &flow->members[j], now, &peer) &&
              peer.delivery_since <= m->slow_since_ms &&
              !qlinq_mul_le_mul_u64(peer.delivery_low, ratio_pct,
                                    info.delivery_high, 100U))
            supporting++;
        }
        peer_gap = rate_count < 2 || supporting < rate_count / 2;
      }
      if (!m->slow_since_ms || m->slow_since_ms < info.delivery_since ||
          !continuous || peer_gap) {
        m->slow_since_ms = now;
        m->slow_floor_continuous = floor_continuous;
      } else {
        m->slow_floor_continuous &= floor_continuous;
      }
      if (info.delivery_at - m->slow_since_ms >= (int64_t)sustain_ms) {
        bool take =
            !victim || (is_limiting && !victim_is_limiting) ||
            (is_limiting == victim_is_limiting &&
             (member_rate < victim_rate ||
              (member_rate == victim_rate && m->slow_since_ms < victim_since)));
        if (take) {
          victim = m;
          victim_is_limiting = is_limiting;
          victim_rate = member_rate;
          victim_since = m->slow_since_ms;
        }
      }
    } else {
      m->slow_since_ms = 0;
    }
  }

  transport_group_cc_mcbbr_reset_delivery_ranges(flow->cc);
  if (victim && victim->conn && victim->conn->quic) {
    (void)quicly_flexicast_source_evict(flow->source_session,
                                        victim->conn->quic, now);
    t->stats.ep.group_fallbacks++;
    t->stats.ep.group_slow_member_fallbacks++;
    t->stats.flexicast_slow_member_fallbacks++;
    /* reset remaining sustain timers so mcbbr can recover before re-judging */
    reset_flow_slow_timers(flow);
  }
}

void transport_flexicast_on_policy_updated(transport_t *t,
                                           const moq_track_id_t *track) {
  if (!t || !t->flexicast_enabled)
    return;
  int64_t now = transport_now_ms(t);
  if (!t->is_server) {
    for (size_t f = 0; f < t->flexicast.capacity; f++) {
      transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
      if (!flow->active || flow->source ||
          tf_receiver_subscription_closing(flow))
        continue;
      if (track && (!flow->binding_received ||
                    !transport_track_id_equal(&flow->track_id, track)))
        continue;
      qlinq_effective_group_policy_t pol =
          flow->binding_received
              ? transport_effective_group_policy_for_track(
                    t, &flow->track_id, TRANSPORT_TRACK_RECEIVE)
              : t->group_policy;
      uint32_t old_wait = flow->policy.receiver_join_wait_ms;
      bool was_enabled = flow->policy.enabled;
      flow->policy = pol;
      if (pol.enabled && was_enabled && old_wait != pol.receiver_join_wait_ms &&
          flow->ack_path_wait_started) {
        int64_t start = flow->ack_path_wait_start_ms;
        int64_t wait = pol.receiver_join_wait_ms;
        flow->ack_path_wait_deadline_ms = wait == 0 ? 0
                                          : start > INT64_MAX - wait
                                              ? INT64_MAX
                                              : start + wait;
        if (wait == 0 || now < flow->ack_path_wait_deadline_ms)
          flow->join_credit_expired = false;
      }
      if (!pol.enabled) {
        if (flow->join_sent && flow->control_conn &&
            flow->control_conn->fc_receiver) {
          quicly_flexicast_flow_id_t wire_id = flexicast_wire_id(flow->flow_id);
          (void)quicly_flexicast_receiver_leave(flow->control_conn->fc_receiver,
                                                &wire_id);
        }
        release_membership(t, flow);
        flow->join_sent = false;
        flow->join_credit_expired = false;
        flow->ack_path_wait_deadline_ms = 0;
        flow->ack_path_wait_started = false;
      } else {
        if (!was_enabled) {
          flow->remote_leave = false;
          flow->multicast_unavailable = false;
          flow->join_credit_expired = false;
          flow->ack_path_wait_deadline_ms = 0;
          flow->ack_path_wait_started = false;
        }
        if (flow->binding_received && flow->announcement_received &&
            !flow->membership_acquired && !flow->remote_leave &&
            (!was_enabled ||
             quicly_flexicast_classify_announce(&flow->announce) ==
                 QUICLY_FLEXICAST_ANNOUNCE_SSM)) {
          (void)acquire_receiver_membership(t, flow);
        }
        if (flow->binding_received && flow->announcement_received &&
            !flow->join_sent && !maybe_join_receiver_flow(t, flow)) {
          release_membership(t, flow);
          flow->multicast_unavailable = true;
          t->stats.ep.group_fallbacks++;
        }
      }
    }
    return;
  }

  bool aggregate_changed = t->flexicast.aggregate_pacer.rate_bytes_per_second !=
                           t->flexicast_cc_aggregate_rate_limit;
  if (aggregate_changed)
    tf_refresh_aggregate_pacer(t, now);
  for (size_t f = 0; f < t->flexicast.capacity; f++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
    if (!flow->active || !flow->source || flow->withdrawing)
      continue;
    if (track && !transport_track_id_equal(&flow->track_id, track))
      continue;
    qlinq_effective_group_policy_t pol =
        transport_effective_group_policy_for_track(t, &flow->track_id,
                                                   TRANSPORT_TRACK_SEND);
    if (pol.slow_member_min_rate_bytes_per_second !=
            flow->policy.slow_member_min_rate_bytes_per_second ||
        pol.slow_member_ratio_percent !=
            flow->policy.slow_member_ratio_percent ||
        pol.enabled != flow->policy.enabled)
      reset_flow_slow_timers(flow);
    bool pacing_changed = aggregate_changed ||
                          pol.startup_rate_bytes_per_second !=
                              flow->policy.startup_rate_bytes_per_second ||
                          pol.minimum_rate_bytes_per_second !=
                              flow->policy.minimum_rate_bytes_per_second ||
                          pol.maximum_rate_bytes_per_second !=
                              flow->policy.maximum_rate_bytes_per_second;
    flow->policy = pol;
    flow->cc_config.startup_rate_bytes_per_second =
        pol.startup_rate_bytes_per_second;
    flow->cc_config.minimum_rate_bytes_per_second =
        pol.minimum_rate_bytes_per_second;
    flow->cc_config.maximum_rate_bytes_per_second =
        pol.maximum_rate_bytes_per_second;
    flow->cc_config.feedback_timeout_msec = pol.feedback_timeout_ms;
    transport_group_cc_mcbbr_update_config(flow->cc, &flow->cc_config, now);
    t->flexicast.cohort_count = 0;
    tf_refresh_pacer(t, flow, now, pacing_changed, aggregate_changed);
    maybe_withdraw_source_flow(t, flow, now);
  }

  /* re-offer flexicast for eligible subscribers on tracks switched to ALLOW */
  size_t conn_count = transport_connection_count(t);
  for (size_t c = 0; c < conn_count; c++) {
    transport_conn_t *conn = transport_connection_at(t, c);
    if (!conn || !conn->quic || !conn->protocol_ready || !conn->authenticated ||
        quicly_get_state(conn->quic) >= QUICLY_STATE_CLOSING)
      continue;
    for (size_t s = 0; s < conn->send_subscriptions.capacity; s++) {
      const track_subscription_t *sub = &conn->send_subscriptions.entries[s];
      if (!sub->active || (sub->track_id.flags & MOQ_TRACK_FLAG_RELIABLE) != 0)
        continue;
      if (track && !transport_track_id_equal(&sub->track_id, track))
        continue;
      qlinq_effective_group_policy_t pol =
          transport_effective_group_policy_for_track(t, &sub->track_id,
                                                     TRANSPORT_TRACK_SEND);
      if (!pol.enabled)
        continue;
      transport_flexicast_flow_t *existing =
          find_source_cohort(t, &sub->track_id);
      if (existing && member_find(existing, conn))
        continue;
      (void)transport_flexicast_offer(t, conn, &sub->track_id, sub->sub_id);
    }
  }
}

void transport_flexicast_tick(transport_t *t) {
  if (!t || !t->flexicast_enabled)
    return;
  int64_t now = transport_now_ms(t);
  for (size_t f = 0; f < t->flexicast.capacity; f++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
    if (!flow->active || flow->source || !flow->control_conn ||
        !flow->control_conn->quic)
      continue;
    if (flow->binding_received && flow->announcement_received &&
        !flow->join_sent && !flow->multicast_unavailable &&
        !maybe_join_receiver_flow(t, flow)) {
      release_membership(t, flow);
      flow->multicast_unavailable = true;
      t->stats.ep.group_fallbacks++;
    }
  }
  if (!t->is_server) {
    transport_conn_t *conn = t->client_conn;
    if (conn && conn->fc_receiver) {
      bool suppress_ack = false;
      if (t->simulated_flexicast_feedback_loss_rate != 0) {
        for (size_t f = 0; f < t->flexicast.capacity; f++) {
          const transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
          if (flow->active && !flow->source && flow->control_conn == conn &&
              flow->crypto && quicly_flexicast_ack_is_due(flow->crypto, now)) {
            suppress_ack = transport_simulated_loss(
                t, t->simulated_flexicast_feedback_loss_rate);
            break;
          }
        }
      }
      if (!suppress_ack)
        quicly_flexicast_receiver_tick(conn->fc_receiver, now);
    }
    return;
  }
  for (size_t f = 0; f < t->flexicast.capacity; f++) {
    transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
    if (!flow->active || !flow->source || !flow->source_session ||
        !flow->crypto)
      continue;
    uint64_t previous_rate = flow->cc->output.rate_bytes_per_second;
    quicly_flexicast_source_tick(flow->source_session, now);
    if (previous_rate != flow->cc->output.rate_bytes_per_second)
      t->flexicast.cohort_count = 0;
    if (flow->withdrawing) {
      if (quicly_flexicast_source_get_first_timeout(flow->source_session,
                                                    now) == INT64_MAX)
        release_flow(t, flow);
      continue;
    }
    if (flow->policy.enabled) {
      for (size_t i = 0; i < flow->member_count; i++) {
        if (flow->members[i].offer_bind_pending)
          (void)send_pending_bind(flow, &flow->members[i]);
      }
    }
    for (size_t i = 0; i < flow->member_count; i++) {
      transport_flexicast_member_t *member = &flow->members[i];
      if (!member->conn || member_delivery_debt(flow, member) == 0 ||
          now < tf_member_feedback_deadline(flow, member))
        continue;
      (void)quicly_flexicast_source_evict(flow->source_session,
                                          member->conn->quic, now);
      t->stats.ep.group_fallbacks++;
      t->stats.ep.group_feedback_fallbacks++;
      t->stats.flexicast_feedback_fallbacks++;
    }
    if (flow->policy.enabled)
      tf_evaluate_slow_members(t, flow, now);
    tf_drain_paced_payloads(t, flow);
    maybe_withdraw_source_flow(t, flow, now);
  }
}

static size_t fc_datagram_size(const transport_flexicast_flow_t *flow,
                               size_t payload_size) {
  return quicly_flexicast_datagram_size(flow->crypto, payload_size);
}

static int32_t fc_member_loss_fp(const transport_flexicast_flow_t *flow,
                                 uint32_t member_id) {
  quicly_flexicast_member_stats_t shared;
  if (quicly_flexicast_get_member_stats(flow->crypto, member_id, &shared) ==
          QUICLY_FLEXICAST_OK &&
      (shared.delivered_packets || shared.lost_packets)) {
    uint64_t delivered = shared.delivered_packets;
    uint64_t lost = shared.lost_packets;
    if (UINT64_MAX - delivered < lost) {
      delivered >>= 1;
      lost >>= 1;
    }
    return (int32_t)qlinq_mul_div_u64(lost, (uint64_t)FP_ONE, delivered + lost);
  }
  return 0;
}

static void fc_collect_stats(transport_t *t, transport_stats_t *stats) {
  for (size_t f = 0; f < t->flexicast.capacity; f++) {
    const transport_flexicast_flow_t *flow = &t->flexicast.flows[f];
    if (!flow->active || flow->withdrawing)
      continue;
    stats->ep.active_group_flows++;
    if (flow->source)
      stats->ep.active_group_members +=
          transport_flexicast_listening_members(flow);
    stats->flexicast_queued_packets += flow->data_queue.count;
    if (flow->pacer.rate_bytes_per_second != 0 &&
        (stats->flexicast_pacing_rate_bytes_per_second == 0 ||
         flow->pacer.rate_bytes_per_second <
             stats->flexicast_pacing_rate_bytes_per_second))
      stats->flexicast_pacing_rate_bytes_per_second =
          flow->pacer.rate_bytes_per_second;
  }
  for (size_t m = 0; m < t->flexicast.capacity; m++)
    stats->flexicast_active_memberships += t->flexicast.memberships[m].active;
}

static const qlinq_fc_ops_t fc_ops = {
    .registry_init = transport_flexicast_registry_init,
    .dispose = transport_flexicast_dispose,
    .configure = transport_flexicast_configure,
    .offer = transport_flexicast_offer,
    .remove_member = transport_flexicast_remove_member,
    .unsubscribe = transport_flexicast_unsubscribe,
    .remove_connection = transport_flexicast_remove_connection,
    .on_policy_updated = transport_flexicast_on_policy_updated,
    .interface_added = transport_flexicast_interface_added,
    .interface_removed = transport_flexicast_interface_removed,
    .receive_bind = transport_flexicast_receive_bind,
    .receive_quic_frame = transport_flexicast_receive_quic_frame,
    .receive_path_ack = transport_flexicast_receive_path_ack,
    .receive_native = transport_flexicast_receive_native,
    .receive_unicast_ecn = transport_flexicast_receive_unicast_ecn,
    .member_is_listening = transport_flexicast_member_is_listening,
    .can_queue = transport_flexicast_can_queue,
    .datagram_size = fc_datagram_size,
    .member_loss_fp = fc_member_loss_fp,
    .reserve_queue_slots = tf_reserve_queue_slots,
    .enqueue_payload_deadline = tf_enqueue_payload_deadline,
    .drain_paced_payloads = tf_drain_paced_payloads,
    .tick = transport_flexicast_tick,
    .get_first_timeout = transport_flexicast_get_first_timeout,
    .track_ready = transport_flexicast_track_ready,
    .close_socket = transport_flexicast_close_socket,
    .collect_stats = fc_collect_stats};

const qlinq_fc_ops_t *qlinq_fc_get_ops(void) {
  return &fc_ops;
}
