#include "portable_sockets.h"
#include "transport_fixture.h"
#include "transport_poll_host.h"

#include <errno.h>
#include <stdio.h>

#define CLIENTS 64

static void ignore_log(void *data, const qlinq_log_event_t *event) {
  (void)data;
  (void)event;
}

/* A small deterministic socket-policy check plus a live ephemeral-port cohort.
 * Looking only for a random collision would make this regression flaky. */
static unsigned exclusive_port(transport_t *transport, int family) {
  struct pollfd fds[TRANSPORT_MAX_PATHS + 2];
  size_t count =
      transport_get_poll_fds(transport, fds, sizeof(fds) / sizeof(fds[0]));
  for (size_t i = 0; i < count; i++) {
    struct sockaddr_storage address;
    socklen_t length = sizeof(address);
    if (getsockname(fds[i].fd, (struct sockaddr *)&address, &length) ||
        address.ss_family != family)
      continue;
    int reuse = -1;
    length = sizeof(reuse);
    if (getsockopt(fds[i].fd, SOL_SOCKET, SO_REUSEADDR, &reuse, &length) ||
        reuse)
      return 0;
    return family == AF_INET
               ? ntohs(((struct sockaddr_in *)&address)->sin_port)
               : ntohs(((struct sockaddr_in6 *)&address)->sin6_port);
  }
  return 0;
}

static int run_family(const char *host, int family) {
  transport_config_t config = transport_test_multipath_config(
      true, 19865, host, NULL, NULL, NULL, transport_test_ignore_event, NULL);
  config.log_callback = ignore_log;
  config.ep.limits.max_connections = CLIENTS;
  transport_t *listener = NULL, *duplicate = NULL, *clients[CLIENTS] = {0};
  unsigned ports[CLIENTS] = {0};
  int result = 1;
  listener = transport_create(&config);
  if (!listener || exclusive_port(listener, family) != config.ep.port)
    goto Exit;
  duplicate = transport_create(&config);
  if (duplicate)
    goto Exit;
  if (family == AF_INET) {
    /* A returning last interface must keep the listener's configured port. */
    for (size_t turn = 0; turn < 2; turn++) {
      transport_mock_iface_remove(listener, host);
      transport_tick(listener);
      if (exclusive_port(listener, family) != 0)
        goto Exit;
      transport_mock_iface_add(listener, host);
      transport_tick(listener);
      if (exclusive_port(listener, family) != config.ep.port)
        goto Exit;
    }
  }
  config.ep.remote_addresses[0] = host;
  config.ep.remote_address_count = 1;
  config.ep.limits.max_connections = 1;
  for (size_t i = 0; i < CLIENTS; i++) {
    clients[i] = transport_create(&config);
    if (!clients[i] || !(ports[i] = exclusive_port(clients[i], family)) ||
        ports[i] == config.ep.port)
      goto Exit;
    for (size_t j = 0; j < i; j++)
      if (ports[j] == ports[i])
        goto Exit;
  }
  result = 0;
Exit:
  for (size_t i = 0; i < CLIENTS; i++)
    if (clients[i])
      transport_destroy(clients[i]);
  if (duplicate)
    transport_destroy(duplicate);
  if (listener)
    transport_destroy(listener);
  if (result)
    fprintf(stderr, "exclusive unicast binding failed for %s\n", host);
  return result;
}

typedef struct {
  transport_t *transport;
  transport_conn_t *conn;
  unsigned authenticated;
  bool is_client;
  bool disconnected;
  bool received;
} recovery_state_t;

static void recovery_event(void *data, const transport_event_t *event) {
  recovery_state_t *state = data;
  switch (event->type) {
  case TRANSPORT_EVENT_CONNECTED:
    state->conn = event->conn;
    if (state->is_client)
      transport_send_auth(state->transport, event->conn,
                          (const uint8_t *)"recovery", 8);
    break;
  case TRANSPORT_EVENT_AUTH:
    transport_respond_auth(state->transport, event->conn, true);
    break;
  case TRANSPORT_EVENT_AUTH_COMPLETE:
    if (event->auth.success)
      state->authenticated++;
    break;
  case TRANSPORT_EVENT_DISCONNECTED:
    state->conn = NULL;
    state->disconnected = !event->disconnect.info.remote &&
                          event->disconnect.info.error_code == 0x10;
    break;
  case TRANSPORT_EVENT_OBJECT:
    state->received = event->object.size == 8 &&
                      memcmp(event->object.data, "returned", 8) == 0;
    break;
  default:
    break;
  }
}

static int run_last_interface_recovery(void) {
  recovery_state_t server = {0}, client = {.is_client = true};
  transport_config_t config =
      transport_test_loopback_config(true, 19869, recovery_event, &server);
  config.log_callback = ignore_log;
  config.ep.limits.max_connections = 4;
  int result = 1;
  server.transport = transport_create(&config);
  config.ep.remote_addresses[0] = "127.0.0.1";
  config.ep.remote_address_count = 1;
  config.ep.reconnect_enabled = true;
  config.ep.reconnect_initial_delay_ms = 10;
  config.ep.reconnect_max_delay_ms = 50;
  config.user_data = &client;
  client.transport = transport_create(&config);
  if (!server.transport || !client.transport)
    goto Exit;
  moq_track_id_t ret_track = {.type = MOQ_TRACK_DATA,
                              .flags = MOQ_TRACK_FLAG_RELIABLE,
                              .name = "returned"};
  for (unsigned session = 1; session <= 3; session++) {
    int64_t deadline = transport_get_time_ms() + 3000;
    while (client.authenticated < session &&
           transport_get_time_ms() < deadline) {
      transport_tick(server.transport);
      transport_tick(client.transport);
      usleep(1000);
    }
    if (client.authenticated != session || !client.conn || !server.conn ||
        !transport_subscribe_conn(server.transport, server.conn, ret_track))
      goto Exit;
    deadline = transport_get_time_ms() + 3000;
    while (!transport_subscriptions_find_const(&client.conn->send_subscriptions,
                                               &ret_track) &&
           transport_get_time_ms() < deadline) {
      transport_tick(server.transport);
      transport_tick(client.transport);
      usleep(1000);
    }
    moq_object_t obj = {.track_id = ret_track,
                        .group_id = session,
                        .object_id = 0,
                        .data = (const uint8_t *)"returned",
                        .size = 8};
    if (transport_publish_ex(client.transport, &obj) != QLINQ_SEND_SENT)
      goto Exit;
    server.received = false;
    deadline = transport_get_time_ms() + 3000;
    while (!server.received && transport_get_time_ms() < deadline) {
      transport_tick(client.transport);
      transport_tick(server.transport);
      usleep(1000);
    }
    if (!server.received)
      goto Exit;
    if (session == 3)
      break;
    client.disconnected = false;
    transport_mock_iface_remove(client.transport, "127.0.0.1");
    transport_tick(client.transport);
    if (!client.disconnected || exclusive_port(client.transport, AF_INET) != 0)
      goto Exit;
    transport_mock_iface_add(client.transport, "127.0.0.1");
    transport_tick(client.transport);
  }
  result = 0;
Exit:
  transport_destroy(client.transport);
  transport_destroy(server.transport);
  if (result)
    fprintf(stderr,
            "last client interface did not reconnect and deliver data\n");
  return result;
}

static int run_dual_wildcard(void) {
  const char *hosts[] = {"0.0.0.0", "::"};
  for (size_t order = 0; order < 2; order++) {
    transport_config_t config = transport_test_multipath_config(
        true, 19866, hosts[order], hosts[1 - order], NULL, NULL,
        transport_test_ignore_event, NULL);
    config.log_callback = ignore_log;
    transport_t *listener = transport_create(&config);
    if (!listener)
      return 1;
    bool valid = exclusive_port(listener, AF_INET) == config.ep.port &&
                 exclusive_port(listener, AF_INET6) == config.ep.port;
    transport_destroy(listener);
    if (!valid)
      return 1;
  }
  return 0;
}

static int run_partial_bind_failure(const char *host, int family) {
  const char *second_hosts[] = {"invalid-address", host};
  for (size_t i = 0; i < sizeof(second_hosts) / sizeof(*second_hosts); i++) {
    transport_config_t config = transport_test_multipath_config(
        true, 19867, host, second_hosts[i], NULL, NULL,
        transport_test_ignore_event, NULL);
    config.log_callback = ignore_log;
    transport_t *transport = transport_create(&config);
    if (transport) {
      transport_destroy(transport);
      return 1;
    }
    /* A parse or bind failure on the second socket must release the first. */
    config.ep.bind_address_count = 1;
    transport = transport_create(&config);
    bool valid =
        transport && exclusive_port(transport, family) == config.ep.port;
    transport_destroy(transport);
    if (!valid)
      return 1;
  }
  return 0;
}

static int run_wildcard_stripes(const char *wildcard, const char *peer) {
  transport_config_t config =
      transport_test_multipath_config(true, 19868, wildcard, NULL, NULL, NULL,
                                      transport_test_ignore_event, NULL);
  config.log_callback = ignore_log;
  transport_t *listener = transport_create(&config);
  config.ep.security.certificate_file = config.ep.security.private_key_file =
      NULL;
  config.ep.remote_addresses[0] = peer;
  config.ep.remote_address_count = 1;
  config.ep.bind_addresses[1] = config.ep.bind_addresses[2] = wildcard;
  config.ep.bind_address_count = 3;
  transport_t *client = transport_create(&config);
  bool all_active = false;
  if (listener && client) {
    int64_t deadline = transport_get_time_ms() + 3000;
    while (transport_get_time_ms() < deadline) {
      transport_tick(listener);
      transport_tick(client);
      all_active = true;
      for (size_t i = 0; i < 3; i++) {
        transport_path_stats_t stats;
        if (!transport_get_path_stats(client, i, &stats) ||
            stats.state != QLINQ_PATH_ACTIVE)
          all_active = false;
      }
      if (all_active)
        break;
      usleep(1000);
    }
  }
  if (!all_active && client) {
    for (size_t i = 0; i < 3; i++) {
      transport_path_stats_t stats;
      if (transport_get_path_stats(client, i, &stats))
        fprintf(stderr, "stripe %zu state=%d tx=%llu rx=%llu rtt=%u\n", i,
                stats.state, (unsigned long long)stats.bytes_sent,
                (unsigned long long)stats.bytes_received,
                stats.smoothed_rtt_ms);
    }
  }
  transport_destroy(client);
  transport_destroy(listener);
  if (!all_active)
    fprintf(stderr,
            "wildcard stripes did not all validate on distinct ports\n");
  return !all_active;
}

static int run_egress_confinement_checks(void) {
  transport_config_t config = transport_test_loopback_config(
      true, 19870, transport_test_ignore_event, NULL);
  config.log_callback = ignore_log;
  transport_t *listener = transport_create(&config);
  if (!listener)
    return 1;
  transport_drive_path_t path = {0};
  if (transport_drive_paths(listener, &path, 1) != 1 ||
      path.interface_index == 0 || !path.interface_name[0] ||
      !path.egress_confined || path.uplink_id != 0 || path.incarnation == 0) {
    transport_destroy(listener);
    return 1;
  }

  /* configured uplink matching the resolved loopback device gets uplink_id 0
   * and restricted egress confinement */
  char lo_name[64];
  snprintf(lo_name, sizeof(lo_name), "%s", path.interface_name);
  transport_destroy(listener);

  config.ep.path_interface_names[0] = lo_name;
  config.ep.path_interface_count = 1;
  listener = transport_create(&config);
  if (!listener)
    return 1;
  if (transport_drive_paths(listener, &path, 1) != 1 || path.uplink_id != 0 ||
      !path.restrict_egress || !path.egress_confined) {
    transport_destroy(listener);
    return 1;
  }

  /* host_send must reject stale incarnations and mismatched interface indices
   * on a restricted path instead of falling back to an unconfined send */
  uint8_t payload[16] = {0};
  struct iovec iov = {.iov_base = payload, .iov_len = sizeof(payload)};
  struct sockaddr_in dest = {.sin_family = AF_INET,
                             .sin_port = htons(19871),
                             .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  transport_drive_path_t stale = path;
  stale.incarnation = path.incarnation + 99U;
  errno = 0;
  if (listener->drive_host.send(listener->drive_host.context, &stale,
                                (const struct sockaddr *)&path.local,
                                (const struct sockaddr *)&dest, sizeof(dest),
                                path.interface_index, 0, 1, &iov, 1) >= 0 ||
      errno != ESTALE) {
    transport_destroy(listener);
    return 1;
  }
  errno = 0;
  if (listener->drive_host.send(
          listener->drive_host.context, &path,
          (const struct sockaddr *)&path.local, (const struct sockaddr *)&dest,
          sizeof(dest), path.interface_index + 77U, 0, 1, &iov, 1) >= 0 ||
      errno != ENETUNREACH) {
    transport_destroy(listener);
    return 1;
  }
  /* valid restricted send with matching source and interface index succeeds */
  if (listener->drive_host.send(listener->drive_host.context, &path,
                                (const struct sockaddr *)&path.local,
                                (const struct sockaddr *)&dest, sizeof(dest),
                                path.interface_index, 0, 1, &iov, 1) != 1) {
    transport_destroy(listener);
    return 1;
  }
  /* receive on a confined path rejects packets arriving on a different ifindex
   */
  struct sockaddr_storage peer_ss = {0};
  memcpy(&peer_ss, &dest, sizeof(dest));
  if (transport_drive_receive(listener, path.id, payload, sizeof(payload),
                              &peer_ss, &path.local, path.interface_index + 1U,
                              0)) {
    transport_destroy(listener);
    return 1;
  }

  /* restricted open on a nonexistent interface name must fail closed */
  transport_drive_path_t bad_open = path;
  bad_open.id = path.id + 500U;
  ((struct sockaddr_in *)&bad_open.local)->sin_port = 0;
  snprintf(bad_open.interface_name, sizeof(bad_open.interface_name),
           "qlinq-noiface99");
  bad_open.interface_index = 0;
  bad_open.restrict_egress = true;
  if (listener->drive_host.open(listener->drive_host.context, &bad_open)) {
    listener->drive_host.close(listener->drive_host.context, &bad_open);
    transport_destroy(listener);
    return 1;
  }
  /* when callback_confined is set on a concrete bind, device_bound is true */
  transport_poll_host_t *host = transport_poll_host(listener);
  if (!host || host->socket_count != 1) {
    transport_destroy(listener);
    return 1;
  }
  if (host->sockets[0].device_bound &&
      listener->drive_host.send(listener->drive_host.context, &path,
                                (const struct sockaddr *)&path.local,
                                (const struct sockaddr *)&dest, sizeof(dest),
                                path.interface_index, 0, 1, &iov, 1) != 1) {
    transport_destroy(listener);
    return 1;
  }
  transport_destroy(listener);
  return 0;
}

int main(void) {
  if (portable_socket_init())
    return 1;
  int result =
      run_family("127.0.0.1", AF_INET) || run_family("::1", AF_INET6) ||
      run_last_interface_recovery() || run_dual_wildcard() ||
      run_partial_bind_failure("127.0.0.1", AF_INET) ||
      run_partial_bind_failure("::1", AF_INET6) ||
      run_wildcard_stripes("0.0.0.0", "127.0.0.1") ||
      run_wildcard_stripes("::", "::1") || run_egress_confinement_checks();
  portable_socket_cleanup();
  if (!result)
    puts("===UNICAST BIND OWNERSHIP OK===");
  return result;
}
