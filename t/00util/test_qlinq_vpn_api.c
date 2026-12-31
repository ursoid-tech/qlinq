#include "portable_sockets.h"
#include "qlinq_fixture.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition, message)                                              \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "qlinq vpn api test failed: %s\n", message);             \
      return 1;                                                                \
    }                                                                          \
  } while (0)

typedef struct {
  qlinq_context_t *ctx;
  size_t calls;
  bool reject;
  bool confine;
  bool saw_unbound;
  bool saw_primary;
  bool saw_df;
  bool saw_iface;
  bool saw_empty_iface;
  bool reentry_blocked;
  bool sockopt_ok;
} socket_cb_state_t;

static bool test_socket_cb(void *user_data, qlinq_endpoint_t *endpoint,
                           const qlinq_socket_info_t *sock,
                           bool *egress_confined_out) {
  socket_cb_state_t *st = user_data;
  st->calls++;
  if (!sock || sock->fd < 0 || !endpoint)
    return false;
  if (sock->is_primary)
    st->saw_primary = true;
  if (sock->interface_name && sock->interface_name[0] != '\0' &&
      sock->interface_index != 0)
    st->saw_iface = true;
  if (sock->interface_name && sock->interface_name[0] == '\0')
    st->saw_empty_iface = true;

  /* verify callback runs before bind() */
  struct sockaddr_storage ss;
  socklen_t slen = sizeof(ss);
  memset(&ss, 0, sizeof(ss));
  if (getsockname(sock->fd, (struct sockaddr *)&ss, &slen) == 0) {
    uint16_t port = ss.ss_family == AF_INET
                        ? ntohs(((struct sockaddr_in *)&ss)->sin_port)
                        : (ss.ss_family == AF_INET6
                               ? ntohs(((struct sockaddr_in6 *)&ss)->sin6_port)
                               : 0);
    if (port == 0)
      st->saw_unbound = true;
  } else {
    st->saw_unbound = true;
  }

  /* verify DF/PMTU socket option was applied */
  if (sock->address_family == AF_INET) {
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)
    int val = 0;
    socklen_t vlen = sizeof(val);
    if (getsockopt(sock->fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, &vlen) == 0 &&
        val == IP_PMTUDISC_DO)
      st->saw_df = true;
#elif defined(IP_DONTFRAG)
    int val = 0;
    socklen_t vlen = sizeof(val);
    if (getsockopt(sock->fd, IPPROTO_IP, IP_DONTFRAG, &val, &vlen) == 0 &&
        val != 0)
      st->saw_df = true;
#else
    st->saw_df = true;
#endif
  } else if (sock->address_family == AF_INET6) {
#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DO)
    int val = 0;
    socklen_t vlen = sizeof(val);
    if (getsockopt(sock->fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &val, &vlen) ==
            0 &&
        val == IPV6_PMTUDISC_DO)
      st->saw_df = true;
#elif defined(IPV6_DONTFRAG)
    int val = 0;
    socklen_t vlen = sizeof(val);
    if (getsockopt(sock->fd, IPPROTO_IPV6, IPV6_DONTFRAG, &val, &vlen) == 0 &&
        val != 0)
      st->saw_df = true;
#else
    st->saw_df = true;
#endif
  }

  /* verify unprivileged setsockopt works on the fd */
  int tos = 0;
  if (sock->address_family == AF_INET &&
      setsockopt(sock->fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos)) == 0)
    st->sockopt_ok = true;
  else if (sock->address_family == AF_INET6)
    st->sockopt_ok = true;

  /* verify QLINQ re-entry is rejected inside socket_callback */
  if (st->ctx && qlinq_service(st->ctx, 0) == QLINQ_STATUS_STATE)
    st->reentry_blocked = true;

  if (st->confine && egress_confined_out)
    *egress_confined_out = true;
  return !st->reject;
}

static int test_socket_callback_and_df(void) {
  static const char secret[] = "vpn-api-sock-cb";
  const uint16_t port = 19140;
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for socket callback");

  /* rejecting callback aborts endpoint creation */
  socket_cb_state_t rej = {.ctx = ctx, .reject = true};
  qlinq_endpoint_config_t lcfg = qlinq_test_endpoint_config(true, port, secret);
  lcfg.socket_callback = test_socket_cb;
  lcfg.socket_user_data = &rej;
  qlinq_endpoint_t *failed = qlinq_listen(ctx, &lcfg);
  CHECK(failed == NULL, "rejecting socket_callback fails open");
  CHECK(rej.calls == 1 && rej.saw_unbound && rej.saw_primary && rej.saw_df &&
            rej.reentry_blocked && rej.sockopt_ok,
        "rejecting socket_callback observed pre-bind fd, DF, and re-entry "
        "guard");

  /* accepting callback on loopback listener */
  socket_cb_state_t lst = {.ctx = ctx};
  lcfg.socket_user_data = &lst;
  qlinq_endpoint_t *listener = qlinq_listen(ctx, &lcfg);
  CHECK(listener != NULL, "listener with socket_callback opens");
  CHECK(lst.calls == 1 && lst.saw_unbound && lst.saw_primary && lst.saw_df &&
            lst.saw_iface && lst.reentry_blocked && lst.sockopt_ok,
        "listener socket_callback observed interface and pre-bind fd");

  /* wildcard primary client with callback-declared egress confinement */
  socket_cb_state_t cst = {.ctx = ctx, .confine = true};
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, port, secret);
  ccfg.bind_addresses[0] = "0.0.0.0";
  ccfg.socket_callback = test_socket_cb;
  ccfg.socket_user_data = &cst;
  qlinq_endpoint_t *client = qlinq_connect(ctx, &ccfg);
  CHECK(client != NULL, "wildcard client with callback confinement opens");
  CHECK(cst.calls == 1 && cst.saw_unbound && cst.saw_primary && cst.saw_df &&
            cst.saw_empty_iface && cst.reentry_blocked,
        "wildcard client socket_callback observed empty interface name");

  qlinq_path_info_t cpath = {0};
  CHECK(qlinq_endpoint_get_path(client, 0, &cpath), "get client path info");
  CHECK(cpath.egress_confined,
        "callback-confined wildcard path sets egress_confined");
  CHECK(cpath.local_port != 0 && cpath.local_port != port,
        "client path exposes ephemeral local_port");

  /* verify callback-confined wildcard socket can handshake and send data */
  qlinq_stream_config_t scfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "vpn/sockcb");
  qlinq_stream_t *pub = qlinq_publish(listener, &scfg);
  qlinq_stream_t *sub = qlinq_subscribe(client, &scfg);
  CHECK(pub && sub, "open streams on callback-confined wildcard client");
  CHECK(qlinq_test_wait_joined(ctx, pub, 500, 10),
        "callback-confined wildcard client connects and subscribes");

  static const uint8_t payload[] = "confined-wildcard-ok";
  qlinq_record_t rec = {
      .group_id = 1, .sequence = 1, .data = payload, .size = sizeof(payload)};
  CHECK(qlinq_test_send_ok(qlinq_stream_send(pub, &rec)),
        "send record to callback-confined wildcard client");
  bool got_record = false;
  for (size_t i = 0; i < 300 && !got_record; i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK,
          "service callback-confined delivery");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub &&
          ev.record.size == sizeof(payload) &&
          memcmp(ev.record.data, payload, sizeof(payload)) == 0)
        got_record = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(got_record, "callback-confined wildcard client received record");

  /* wildcard listener with callback-declared egress confinement must still
   * reply using peer-learned egress interface index */
  const uint16_t wport = 19146;
  socket_cb_state_t wlst = {.ctx = ctx, .confine = true};
  qlinq_endpoint_config_t wlcfg =
      qlinq_test_endpoint_config(true, wport, secret);
  wlcfg.bind_addresses[0] = "0.0.0.0";
  wlcfg.socket_callback = test_socket_cb;
  wlcfg.socket_user_data = &wlst;
  qlinq_endpoint_t *wlistener = qlinq_listen(ctx, &wlcfg);
  CHECK(wlistener != NULL && wlst.calls == 1 && wlst.saw_empty_iface,
        "callback-confined wildcard listener opens");
  qlinq_endpoint_config_t wccfg =
      qlinq_test_endpoint_config(false, wport, secret);
  qlinq_endpoint_t *wclient = qlinq_connect(ctx, &wccfg);
  CHECK(wclient != NULL, "connect to callback-confined wildcard listener");
  qlinq_stream_config_t wscfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_DATAGRAM, "vpn/wlistener");
  qlinq_stream_t *wpub = qlinq_publish(wlistener, &wscfg);
  qlinq_stream_t *wsub = qlinq_subscribe(wclient, &wscfg);
  CHECK(wpub && wsub, "open streams on callback-confined wildcard listener");
  CHECK(qlinq_test_wait_joined(ctx, wpub, 500, 10),
        "client connects and subscribes to callback-confined wildcard "
        "listener");
  CHECK(qlinq_test_send_ok(qlinq_stream_send(wpub, &rec)),
        "send record from callback-confined wildcard listener");
  bool got_wrecord = false;
  for (size_t i = 0; i < 300 && !got_wrecord; i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK,
          "service wildcard listener delivery");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == wsub &&
          ev.record.size == sizeof(payload) &&
          memcmp(ev.record.data, payload, sizeof(payload)) == 0)
        got_wrecord = true;
      qlinq_event_release(&ev);
    }
  }
  CHECK(got_wrecord, "callback-confined wildcard listener delivered record");

  /* IPv6 DF/PMTU + local_port check */
  const uint16_t v6port = 19147;
  socket_cb_state_t v6st = {.ctx = ctx};
  qlinq_endpoint_config_t v6cfg =
      qlinq_test_endpoint_config(true, v6port, secret);
  v6cfg.bind_addresses[0] = "::1";
  v6cfg.socket_callback = test_socket_cb;
  v6cfg.socket_user_data = &v6st;
  qlinq_endpoint_t *v6listener = qlinq_listen(ctx, &v6cfg);
  if (v6listener) {
    qlinq_path_info_t v6path = {0};
    CHECK(v6st.calls == 1 && v6st.saw_unbound && v6st.saw_df,
          "IPv6 socket_callback observed pre-bind fd and DF");
    CHECK(qlinq_endpoint_get_path(v6listener, 0, &v6path) &&
              v6path.local_port == v6port,
          "IPv6 path reports bound local_port");
  }

  qlinq_context_destroy(ctx);
  return 0;
}

static int test_service_fds(void) {
  static const char secret[] = "vpn-api-fds";
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for service_fds");

  qlinq_endpoint_config_t lcfg =
      qlinq_test_endpoint_config(true, 19141, secret);
  qlinq_endpoint_t *listener = qlinq_listen(ctx, &lcfg);
  CHECK(listener != NULL, "listen for service_fds");

  int p1[2] = {-1, -1}, p2[2] = {-1, -1};
  CHECK(pipe(p1) == 0 && pipe(p2) == 0, "create wake pipes");
  CHECK(portable_socket_set_nonblocking(p1[0]) &&
            portable_socket_set_nonblocking(p2[0]),
        "set pipes nonblocking");

  /* invalid arguments */
  struct pollfd fds[2] = {
      {.fd = p1[0], .events = POLLIN, .revents = POLLIN},
      {.fd = p2[0], .events = POLLIN, .revents = POLLOUT},
  };
  CHECK(qlinq_service_fds(ctx, 0, NULL, 1) == QLINQ_STATUS_INVALID,
        "reject NULL fds with nfds > 0");
  CHECK(qlinq_service_fds(ctx, -2, fds, 2) == QLINQ_STATUS_INVALID,
        "reject timeout_ms < -1");
  CHECK(fds[0].revents == 0 && fds[1].revents == 0,
        "revents cleared on invalid call");

  /* idle poll clears revents and returns OK */
  fds[0].revents = POLLIN;
  fds[1].revents = POLLIN;
  CHECK(qlinq_service_fds(ctx, 0, fds, 2) == QLINQ_STATUS_OK,
        "idle service_fds");
  CHECK(fds[0].revents == 0 && fds[1].revents == 0,
        "idle service_fds reports zero revents");

  /* wake on first fd only */
  uint8_t byte = 1;
  CHECK(write(p1[1], &byte, 1) == 1, "write pipe 1");
  CHECK(qlinq_service_fds(ctx, 500, fds, 2) == QLINQ_STATUS_OK,
        "wake on pipe 1");
  CHECK((fds[0].revents & POLLIN) != 0 && fds[1].revents == 0,
        "pipe 1 ready, pipe 2 idle");
  CHECK(read(p1[0], &byte, 1) == 1, "drain pipe 1");

  /* wake on second fd only */
  CHECK(write(p2[1], &byte, 1) == 1, "write pipe 2");
  CHECK(qlinq_service_fds(ctx, 500, fds, 2) == QLINQ_STATUS_OK,
        "wake on pipe 2");
  CHECK(fds[0].revents == 0 && (fds[1].revents & POLLIN) != 0,
        "pipe 2 ready, pipe 1 idle");

  /* wake on both fds simultaneously */
  CHECK(write(p1[1], &byte, 1) == 1, "write pipe 1 for dual wake");
  CHECK(qlinq_service_fds(ctx, 500, fds, 2) == QLINQ_STATUS_OK,
        "wake on both pipes");
  CHECK((fds[0].revents & POLLIN) != 0 && (fds[1].revents & POLLIN) != 0,
        "both pipes ready");

  /* negative fd entry ignored alongside live wake fd */
  struct pollfd mixed[2] = {
      {.fd = -1, .events = POLLIN, .revents = POLLERR},
      {.fd = p2[0], .events = POLLIN, .revents = 0},
  };
  CHECK(qlinq_service_fds(ctx, 100, mixed, 2) == QLINQ_STATUS_OK,
        "service_fds with negative fd entry");
  CHECK(mixed[0].revents == 0 && (mixed[1].revents & POLLIN) != 0,
        "negative fd ignored while live fd wakes");

  /* growing pollfd array beyond initial capacity */
  struct pollfd many[8];
  for (size_t i = 0; i < 8; i++)
    many[i] = (struct pollfd){.fd = (i & 1U) ? p2[0] : p1[0], .events = POLLIN};
  CHECK(qlinq_service_fds(ctx, 100, many, 8) == QLINQ_STATUS_OK,
        "service_fds with grown array");
  for (size_t i = 0; i < 8; i++)
    CHECK((many[i].revents & POLLIN) != 0, "all grown pollfds report POLLIN");

  close(p1[0]);
  close(p1[1]);
  close(p2[0]);
  close(p2[1]);
  qlinq_context_destroy(ctx);
  return 0;
}

static int test_symbol_size_info_and_disconnect_error(void) {
  static const char secret[] = "vpn-api-disc";
  const uint16_t port = 19142;
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for disconnect/info test");

  CHECK(qlinq_endpoint_get_datagram_symbol_size(NULL) == 0,
        "NULL endpoint symbol size is 0");

  qlinq_endpoint_config_t lcfg = qlinq_test_endpoint_config(true, port, secret);
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, port, secret);
  qlinq_endpoint_t *listener = qlinq_listen(ctx, &lcfg);
  qlinq_endpoint_t *client = qlinq_connect(ctx, &ccfg);
  CHECK(listener && client, "create listener and client");

  /* path local_port checks */
  qlinq_path_info_t lpath = {0}, cpath = {0};
  CHECK(qlinq_endpoint_get_path(listener, 0, &lpath) &&
            lpath.local_port == port,
        "listener path reports bound port");
  CHECK(qlinq_endpoint_get_path(client, 0, &cpath) && cpath.local_port != 0 &&
            cpath.local_port != port,
        "client path reports ephemeral local_port");

  /* wait for both peers ready */
  uint32_t server_peer_id = 0, client_peer_id = 0;
  for (size_t i = 0; i < 500 && !(server_peer_id && client_peer_id); i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK, "service handshake");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == listener)
          server_peer_id = ev.peer_id;
        else if (ev.endpoint == client)
          client_peer_id = ev.peer_id;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(server_peer_id != 0 && client_peer_id != 0, "peers became ready");

  /* datagram symbol size query */
  size_t lsym = qlinq_endpoint_get_datagram_symbol_size(listener);
  size_t csym = qlinq_endpoint_get_datagram_symbol_size(client);
  CHECK(lsym > 0 && csym > 0,
        "connected endpoints report positive symbol size");

  /* healthy connected client has no client close; mismatched args rejected */
  qlinq_disconnect_t no_close = {0};
  char dummy_buf[16];
  CHECK(!qlinq_endpoint_get_client_close(client, &no_close, dummy_buf,
                                         sizeof(dummy_buf)),
        "healthy client reports no client close");
  CHECK(!qlinq_endpoint_get_client_close(client, &no_close, NULL, 16),
        "reject NULL reason_buf with nonzero reason_cap");
  CHECK(!qlinq_endpoint_get_client_close(client, &no_close, dummy_buf, 0),
        "reject non-NULL reason_buf with zero reason_cap");

  /* multipath_negotiated on qlinq_peer_info_t: false on single-path client */
  qlinq_peer_info_t pinfo = {0};
  CHECK(qlinq_endpoint_get_peer(client, client_peer_id, &pinfo) &&
            pinfo.ready && !pinfo.multipath_negotiated,
        "single-path client peer info reports multipath_negotiated=false");

  /* second client with two bind addresses negotiates MPQUIC */
  qlinq_endpoint_config_t mcfg =
      qlinq_test_endpoint_config(false, port, secret);
  mcfg.bind_addresses[0] = "0.0.0.0";
  mcfg.bind_addresses[1] = "0.0.0.0";
  mcfg.bind_address_count = 2;
  qlinq_endpoint_t *mp_client = qlinq_connect(ctx, &mcfg);
  CHECK(mp_client != NULL, "create multipath client");
  uint32_t mp_client_peer_id = 0, mp_server_peer_id = 0;
  for (size_t i = 0; i < 500 && !(mp_client_peer_id && mp_server_peer_id);
       i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK, "service mp handshake");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == mp_client)
          mp_client_peer_id = ev.peer_id;
        else if (ev.endpoint == listener && ev.peer_id != server_peer_id)
          mp_server_peer_id = ev.peer_id;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(mp_client_peer_id != 0 && mp_server_peer_id != 0,
        "multipath client became ready");
  qlinq_peer_info_t mp_info = {0};
  CHECK(qlinq_endpoint_get_peer(mp_client, mp_client_peer_id, &mp_info) &&
            mp_info.ready && mp_info.multipath_negotiated,
        "multipath client peer info reports multipath_negotiated=true");
  qlinq_path_info_t mp_p0 = {0}, mp_p1 = {0};
  CHECK(qlinq_endpoint_get_path(mp_client, 0, &mp_p0) &&
            qlinq_endpoint_get_path(mp_client, 1, &mp_p1) &&
            mp_p0.local_port != 0 && mp_p1.local_port != 0 &&
            mp_p0.local_port != mp_p1.local_port,
        "multipath client paths report distinct local ports");

  /* reserved protocol (< 0x40) and out-of-range (>= 2^62) error codes rejected
   */
  CHECK(qlinq_endpoint_disconnect_peer_with_error(listener, server_peer_id, 1,
                                                  "reserved low") ==
            QLINQ_STATUS_INVALID,
        "reject reserved protocol error code 1");
  CHECK(qlinq_endpoint_disconnect_peer_with_error(
            listener, server_peer_id, QLINQ_APP_ERROR_MIN - 1U,
            "reserved max") == QLINQ_STATUS_INVALID,
        "reject reserved protocol error code 0x3f");
  CHECK(qlinq_endpoint_disconnect_peer_with_error(
            listener, server_peer_id, UINT64_C(1) << 62, "overflow") ==
            QLINQ_STATUS_INVALID,
        "reject error code >= 2^62");

  /* custom application error code disconnect (0x104, 0, and max 62-bit) */
  static const char reason[] = "replaced by newer client";
  const uint64_t max_app_err = (UINT64_C(1) << 62) - 1U;
  qlinq_endpoint_t *max_client = qlinq_connect(ctx, &ccfg);
  CHECK(max_client != NULL, "create third client for max error code");
  uint32_t max_server_peer_id = 0, max_client_peer_id = 0;
  for (size_t i = 0; i < 500 && !(max_server_peer_id && max_client_peer_id);
       i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK, "service third handshake");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY) {
        if (ev.endpoint == max_client)
          max_client_peer_id = ev.peer_id;
        else if (ev.endpoint == listener && ev.peer_id != server_peer_id &&
                 ev.peer_id != mp_server_peer_id)
          max_server_peer_id = ev.peer_id;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(max_server_peer_id != 0 && max_client_peer_id != 0,
        "third client became ready");

  CHECK(qlinq_endpoint_disconnect_peer_with_error(
            listener, server_peer_id, 0x104, reason) == QLINQ_STATUS_OK,
        "disconnect peer with app error 0x104");
  CHECK(qlinq_endpoint_disconnect_peer_with_error(
            listener, mp_server_peer_id, 0, "normal close") == QLINQ_STATUS_OK,
        "disconnect mp peer with error 0");
  CHECK(qlinq_endpoint_disconnect_peer_with_error(listener, max_server_peer_id,
                                                  max_app_err, "max code") ==
            QLINQ_STATUS_OK,
        "disconnect third peer with max 62-bit app error code");

  bool client_disconnected = false, mp_disconnected = false,
       max_disconnected = false;
  qlinq_disconnect_t observed = {0}, mp_observed = {0}, max_observed = {0};
  char observed_reason[128] = {0};
  for (size_t i = 0;
       i < 500 && !(client_disconnected && mp_disconnected && max_disconnected);
       i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK, "service disconnect");
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED && ev.endpoint == client) {
        client_disconnected = true;
        observed = ev.disconnect;
        if (ev.disconnect.reason)
          snprintf(observed_reason, sizeof(observed_reason), "%s",
                   ev.disconnect.reason);
      } else if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED &&
                 ev.endpoint == mp_client) {
        mp_disconnected = true;
        mp_observed = ev.disconnect;
      } else if (ev.type == QLINQ_EVENT_PEER_DISCONNECTED &&
                 ev.endpoint == max_client) {
        max_disconnected = true;
        max_observed = ev.disconnect;
      }
      qlinq_event_release(&ev);
    }
  }
  CHECK(client_disconnected && mp_disconnected && max_disconnected,
        "all clients observed peer disconnect");
  CHECK(observed.application_error && observed.error_code == 0x104 &&
            observed.remote && observed.was_ready && observed.outgoing &&
            strcmp(observed_reason, reason) == 0,
        "client observed app error code 0x104 and reason");
  CHECK(!mp_observed.application_error && mp_observed.error_code == 0 &&
            mp_observed.remote && mp_observed.was_ready,
        "error code 0 sent QUIC NO_ERROR close");
  CHECK(max_observed.application_error &&
            max_observed.error_code == max_app_err && max_observed.remote &&
            max_observed.was_ready,
        "max 62-bit QUIC app error code round-tripped");

  qlinq_context_destroy(ctx);
  return 0;
}

static int test_client_close_pre_ready_tls(void) {
  static const char secret[] = "vpn-api-tls-fail";
  const uint16_t port = 19143;
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for client close test");

  /* listener presents untrusted cert; client requires verified CA */
  qlinq_endpoint_config_t lcfg = qlinq_test_endpoint_config(true, port, secret);
  lcfg.security.certificate_file = QLINQ_TEST_UNTRUSTED_CERT;
  lcfg.security.private_key_file = QLINQ_TEST_UNTRUSTED_KEY;
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, port, secret);
  ccfg.security.trust_store_file = QLINQ_TEST_VERIFIED_CERT;
  ccfg.security.verify_peer = true;
  ccfg.security.allow_insecure_peer = false;
  ccfg.reconnect_enabled = true;
  ccfg.reconnect_initial_delay_ms = 200;
  ccfg.reconnect_max_delay_ms = 500;

  qlinq_endpoint_t *listener = qlinq_listen(ctx, &lcfg);
  qlinq_endpoint_t *client = qlinq_connect(ctx, &ccfg);
  CHECK(listener && client, "create TLS mismatch endpoints");

  qlinq_disconnect_t info = {0};
  char reason_buf[128] = "stale";
  CHECK(!qlinq_endpoint_get_client_close(listener, &info, reason_buf,
                                         sizeof(reason_buf)),
        "listener never reports client close");
  CHECK(reason_buf[0] == '\0', "reason_buf cleared when returning false");

  bool saw_client_close = false;
  bool saw_borrowed_close = false;
  qlinq_disconnect_t close_info = {0};
  for (size_t i = 0; i < 500 && !saw_client_close; i++) {
    CHECK(qlinq_service(ctx, 10) >= QLINQ_STATUS_OK, "service TLS failure");
    qlinq_test_drain_events(ctx);
    if (qlinq_endpoint_get_client_close(client, &close_info, reason_buf,
                                        sizeof(reason_buf))) {
      saw_client_close = true;
      qlinq_disconnect_t borrowed = {0};
      if (qlinq_endpoint_get_client_close(client, &borrowed, NULL, 0) &&
          borrowed.reason != NULL)
        saw_borrowed_close = true;
    }
  }
  CHECK(saw_client_close && saw_borrowed_close,
        "client observed pre-ready TLS close via get_client_close");
  CHECK(!close_info.was_ready && close_info.outgoing && close_info.quic_error &&
            close_info.reason == reason_buf,
        "pre-ready TLS close metadata matches");

  qlinq_context_destroy(ctx);
  return 0;
}

typedef struct {
  bool got_finite;
  bool got_unlimited;
  uint64_t finite_expires_ns;
  bool unlimited_has_deadline;
  uint64_t unlimited_expires_ns;
} deadline_cb_state_t;

static bool on_deadline_record(void *user_data, const qlinq_event_t *event) {
  deadline_cb_state_t *st = user_data;
  if (event->type != QLINQ_EVENT_RECORD)
    return true;
  if (event->record.sequence == 1) {
    st->got_finite = event->record.has_playout_deadline;
    st->finite_expires_ns = event->record.playout_expires_ns;
  } else if (event->record.sequence == 2) {
    st->got_unlimited = true;
    st->unlimited_has_deadline = event->record.has_playout_deadline;
    st->unlimited_expires_ns = event->record.playout_expires_ns;
  }
  return true;
}

static int run_playout_deadline_case(bool use_callback, uint16_t port) {
  static const char secret[] = "vpn-api-deadline";
  deadline_cb_state_t cb_state = {0};
  qlinq_context_config_t cctx_cfg = {0};
  if (use_callback) {
    cctx_cfg.record_callback = on_deadline_record;
    cctx_cfg.record_user_data = &cb_state;
  }
  qlinq_context_t *sctx = qlinq_context_create(NULL);
  qlinq_context_t *cctx = qlinq_context_create(&cctx_cfg);
  CHECK(sctx && cctx, "create contexts for playout deadline test");

  qlinq_endpoint_config_t lcfg = qlinq_test_endpoint_config(true, port, secret);
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, port, secret);
  qlinq_endpoint_t *listener = qlinq_listen(sctx, &lcfg);
  qlinq_endpoint_t *client = qlinq_connect(cctx, &ccfg);
  CHECK(listener && client, "create endpoints for playout deadline test");

  qlinq_stream_config_t scfg = qlinq_test_stream_config(
      QLINQ_CONTENT_VIDEO, QLINQ_DELIVERY_DATAGRAM, "vpn/deadline");
  qlinq_stream_t *pub = qlinq_publish(listener, &scfg);
  qlinq_stream_t *sub = qlinq_subscribe(client, &scfg);
  CHECK(pub && sub, "create deadline streams");

  bool joined = false;
  for (size_t i = 0; i < 500 && !joined; i++) {
    CHECK(qlinq_service(sctx, 5) >= QLINQ_STATUS_OK &&
              qlinq_service(cctx, 5) >= QLINQ_STATUS_OK,
          "service deadline handshake");
    qlinq_event_t ev;
    while (qlinq_next_event(sctx, &ev)) {
      if (ev.type == QLINQ_EVENT_SUBSCRIBER_JOINED && ev.stream == pub)
        joined = true;
      qlinq_event_release(&ev);
    }
    qlinq_test_drain_events(cctx);
  }
  CHECK(joined, "deadline subscriber joined");

  static const uint8_t payload[] = "timed-media-frame";
  qlinq_record_t finite_rec = {
      .group_id = 1,
      .sequence = 1,
      .data = payload,
      .size = sizeof(payload),
      .deadline_mode = QLINQ_DEADLINE_FINITE,
      .deadline_budget_us = 2000000U,
  };
  qlinq_record_t unlimited_rec = {
      .group_id = 1,
      .sequence = 2,
      .data = payload,
      .size = sizeof(payload),
      .deadline_mode = QLINQ_DEADLINE_NONE,
  };
  CHECK(qlinq_test_send_ok(qlinq_stream_send(pub, &finite_rec)) &&
            qlinq_test_send_ok(qlinq_stream_send(pub, &unlimited_rec)),
        "send finite and unlimited records");

  bool got_finite = false, got_unlimited = false;
  uint64_t finite_expires_ns = 0;
  bool unlimited_has_deadline = true;
  uint64_t unlimited_expires_ns = 1;
  for (size_t i = 0; i < 500; i++) {
    CHECK(qlinq_service(sctx, 5) >= QLINQ_STATUS_OK &&
              qlinq_service(cctx, 5) >= QLINQ_STATUS_OK,
          "service deadline records");
    qlinq_test_drain_events(sctx);
    qlinq_event_t ev;
    while (qlinq_next_event(cctx, &ev)) {
      if (ev.type == QLINQ_EVENT_RECORD && ev.stream == sub) {
        if (ev.record.sequence == 1) {
          got_finite = ev.record.has_playout_deadline;
          finite_expires_ns = ev.record.playout_expires_ns;
        } else if (ev.record.sequence == 2) {
          got_unlimited = true;
          unlimited_has_deadline = ev.record.has_playout_deadline;
          unlimited_expires_ns = ev.record.playout_expires_ns;
        }
      }
      qlinq_event_release(&ev);
    }
    if (use_callback ? (cb_state.got_finite && cb_state.got_unlimited)
                     : (got_finite && got_unlimited))
      break;
  }

  if (use_callback) {
    CHECK(cb_state.got_finite && cb_state.finite_expires_ns > 0,
          "record_callback exposed finite playout deadline");
    CHECK(cb_state.got_unlimited && !cb_state.unlimited_has_deadline &&
              cb_state.unlimited_expires_ns == 0,
          "record_callback cleared deadline for unlimited record");
  } else {
    CHECK(got_finite && finite_expires_ns > 0,
          "queued record exposed finite playout deadline");
    CHECK(got_unlimited && !unlimited_has_deadline && unlimited_expires_ns == 0,
          "queued record cleared deadline for unlimited record");
  }

  qlinq_context_destroy(cctx);
  qlinq_context_destroy(sctx);
  return 0;
}

typedef struct {
  bool peer_ready;
  bool subscriber_joined;
  bool record_before_ready;
  bool record_before_joined;
  bool reentrant_rejected;
  size_t event_count;
  size_t record_count;
  qlinq_endpoint_t *endpoint;
} sync_order_state_t;

static void on_sync_control_event(void *user_data, const qlinq_event_t *event) {
  sync_order_state_t *st = user_data;
  st->event_count++;
  if (event->type == QLINQ_EVENT_PEER_READY)
    st->peer_ready = true;
  else if (event->type == QLINQ_EVENT_SUBSCRIBER_JOINED)
    st->subscriber_joined = true;
  /* re-entrant QLINQ calls inside event_callback must fail closed */
  if (st->endpoint &&
      qlinq_endpoint_pump_tx(st->endpoint) == QLINQ_STATUS_STATE)
    st->reentrant_rejected = true;
}

static bool on_sync_record_event(void *user_data, const qlinq_event_t *event) {
  sync_order_state_t *st = user_data;
  if (event->type == QLINQ_EVENT_RECORD) {
    if (!st->peer_ready)
      st->record_before_ready = true;
    if (!st->subscriber_joined)
      st->record_before_joined = true;
    st->record_count++;
  }
  return true;
}

static int test_pump_tx_and_event_callback(void) {
  static const char secret[] = "vpn-api-pump-cb";
  const uint16_t port = 19146;
  sync_order_state_t srv_st = {0};
  sync_order_state_t cli_st = {0};
  qlinq_context_config_t sctx_cfg = {.record_callback = on_sync_record_event,
                                     .record_user_data = &srv_st,
                                     .event_callback = on_sync_control_event,
                                     .event_user_data = &srv_st};
  qlinq_context_config_t cctx_cfg = {.record_callback = on_sync_record_event,
                                     .record_user_data = &cli_st,
                                     .event_callback = on_sync_control_event,
                                     .event_user_data = &cli_st};
  qlinq_context_t *sctx = qlinq_context_create(&sctx_cfg);
  qlinq_context_t *cctx = qlinq_context_create(&cctx_cfg);
  CHECK(sctx && cctx, "create contexts for pump_tx and event_callback");

  qlinq_endpoint_config_t lcfg = qlinq_test_endpoint_config(true, port, secret);
  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, port, secret);
  qlinq_endpoint_t *listener = qlinq_listen(sctx, &lcfg);
  qlinq_endpoint_t *client = qlinq_connect(cctx, &ccfg);
  CHECK(listener && client, "create endpoints for pump_tx and event_callback");
  srv_st.endpoint = listener;
  cli_st.endpoint = client;

  qlinq_stream_config_t scfg = qlinq_test_stream_config(
      QLINQ_CONTENT_DATA, QLINQ_DELIVERY_RELIABLE, "vpn/sync");
  qlinq_stream_t *spub = qlinq_publish(listener, &scfg);
  qlinq_stream_t *ssub = qlinq_subscribe(listener, &scfg);
  qlinq_stream_t *cpub = qlinq_publish(client, &scfg);
  qlinq_stream_t *csub = qlinq_subscribe(client, &scfg);
  CHECK(spub && ssub && cpub && csub, "create bidirectional streams");

  /* handshake completes with synchronous event_callback delivering readiness */
  for (size_t i = 0;
       i < 500 && !(srv_st.peer_ready && cli_st.peer_ready &&
                    srv_st.subscriber_joined && cli_st.subscriber_joined);
       i++) {
    CHECK(qlinq_service(sctx, 5) >= QLINQ_STATUS_OK &&
              qlinq_service(cctx, 5) >= QLINQ_STATUS_OK,
          "service sync callback handshake");
  }
  CHECK(srv_st.peer_ready && srv_st.subscriber_joined &&
            srv_st.reentrant_rejected,
        "server received synchronous PEER_READY and SUBSCRIBER_JOINED");
  CHECK(cli_st.peer_ready && cli_st.subscriber_joined &&
            cli_st.reentrant_rejected,
        "client received synchronous PEER_READY and SUBSCRIBER_JOINED");
  qlinq_event_t ev;
  CHECK(!qlinq_next_event(sctx, &ev) && !qlinq_next_event(cctx, &ev),
        "event_callback does not duplicate events into queue");

  /* send from client using only qlinq_endpoint_pump_tx() on client side */
  static const uint8_t payload[] = "pumped-tx-payload";
  qlinq_record_t rec = {
      .group_id = 1, .sequence = 1, .data = payload, .size = sizeof(payload)};
  CHECK(qlinq_test_send_ok(qlinq_stream_send(cpub, &rec)),
        "send record for pump_tx");
  CHECK(qlinq_endpoint_pump_tx(client) == QLINQ_STATUS_OK,
        "qlinq_endpoint_pump_tx flushes TX without poll()");

  for (size_t i = 0; i < 200 && srv_st.record_count == 0; i++) {
    CHECK(qlinq_service(sctx, 5) >= QLINQ_STATUS_OK,
          "service server to receive pumped TX record");
    CHECK(qlinq_endpoint_pump_tx(client) == QLINQ_STATUS_OK,
          "repeat pump_tx on client");
  }
  CHECK(srv_st.record_count == 1 && !srv_st.record_before_ready &&
            !srv_st.record_before_joined,
        "pumped record arrived strictly after sync PEER_READY and "
        "SUBSCRIBER_JOINED");

  qlinq_endpoint_close(client);
  CHECK(qlinq_endpoint_pump_tx(client) == QLINQ_STATUS_STATE,
        "pump_tx rejects closed endpoint");
  qlinq_context_destroy(cctx);
  qlinq_context_destroy(sctx);
  return 0;
}

static int test_protocol_selector_validation(void) {
  static const char secret[] = "proto-sel";
  qlinq_context_t *ctx = qlinq_context_create(NULL);
  CHECK(ctx != NULL, "create context for protocol selector test");

  qlinq_endpoint_config_t lcfg =
      qlinq_test_endpoint_config(true, 19146, secret);
  CHECK(lcfg.protocol == QLINQ_PROTOCOL_V2,
        "zero-initialized endpoint config defaults to QLINQ_PROTOCOL_V2");

  lcfg.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  lcfg.group_delivery.enabled = true;
  CHECK(qlinq_listen(ctx, &lcfg) == NULL,
        "Flexicast on QLINQ_PROTOCOL_MOQ_LITE_07 listener fails fast");
  lcfg.group_delivery.enabled = false;

  lcfg.protocol = (qlinq_protocol_t)99;
  CHECK(qlinq_listen(ctx, &lcfg) == NULL,
        "invalid protocol enum fails fast on listen");

  qlinq_endpoint_config_t ccfg =
      qlinq_test_endpoint_config(false, 19146, secret);
  ccfg.protocol = (qlinq_protocol_t)99;
  CHECK(qlinq_connect(ctx, &ccfg) == NULL,
        "invalid protocol enum fails fast on connect");

  qlinq_context_destroy(ctx);
  return 0;
}

int main(void) {
  if (portable_socket_init() != 0)
    return 1;
  int rc = test_socket_callback_and_df() || test_service_fds() ||
           test_symbol_size_info_and_disconnect_error() ||
           test_client_close_pre_ready_tls() ||
           run_playout_deadline_case(false, 19144) ||
           run_playout_deadline_case(true, 19145) ||
           test_pump_tx_and_event_callback() ||
           test_protocol_selector_validation();
  portable_socket_cleanup();
  if (!rc)
    printf("===QLINQ VPN API OK===\n");
  return rc;
}
