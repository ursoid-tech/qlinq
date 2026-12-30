#include "tun_control.h"
#include "cli_parse.h"
#include "fd_cloexec.h"
#include "tun_metrics.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested;
static void stop_handler(int number) {
  (void)number;
  stop_requested = 1;
}

static void help(void) {
  puts(
      "Usage: qlinq-tun [--config-dir DIR] COMMAND NAME [options]\n"
      "  init NAME --listen IPV4[:PORT] --uplink IFACE [--uplink IFACE ...]\n"
      "  init NAME --invite FILE --uplink IFACE [--uplink IFACE ...]\n"
      "    [--interface NAME] [--local-ip IP] [--peer-ip IP]\n"
      "    [--tls-group-policy classical|prefer-hybrid|require-hybrid]\n"
      "    [--run-as USER] [--route CIDR ...] [--media-detect]\n"
      "  pair NAME PEER.json       Trust the client's public identity\n"
      "  up NAME [--mock] [--tx-gso] [--rx-gro] [--media-detect]  Start in the "
      "background\n"
      "  run NAME [--mock] [--tx-gso] [--rx-gro] [--media-detect] Run in "
      "foreground "
      "(for systemd)\n"
      "  down NAME                 Stop the tunnel\n"
      "  status NAME [--json]      Show live health\n"
      "  metrics NAME [--output /PATH/FILE.prom] [--interval SECONDS]\n"
      "                            Export Prometheus text (interval requires "
      "output)\n"
      "  diag NAME [--json] [--mock] Check configuration and prerequisites\n"
      "  diagnose NAME             Print a redacted JSON diagnostic report\n"
      "Default config directory: /etc/qlinq/tunnels\n"
      "Advanced transport flags remain supported: qlinq-tun --peer ... or "
      "--listen ...");
}

static bool parse(int argc, char **argv, tc_args *a) {
  *a = (tc_args){.root = "/etc/qlinq/tunnels",
                 .local_ip = "10.88.0.1",
                 .peer_ip = "10.88.0.2",
                 .run_as = "qlinq"};
  int i = 1;
  if (i < argc && !strcmp(argv[i], "--config-dir")) {
    if (++i == argc)
      return false;
    a->root = argv[i++];
  }
  if (i == argc)
    return false;
  a->action = argv[i++];
  const char *actions[] = {"init",   "pair", "up",       "run",    "down",
                           "status", "diag", "diagnose", "metrics"};
  bool known = false;
  for (unsigned j = 0; j < sizeof(actions) / sizeof(actions[0]); j++)
    if (!strcmp(a->action, actions[j]))
      known = true;
  if (!known || i == argc)
    return false;
  a->name = argv[i++];
  bool init = !strcmp(a->action, "init");
  bool runtime = !strcmp(a->action, "up") || !strcmp(a->action, "run");
  bool diag = !strcmp(a->action, "diag");
  if (!strcmp(a->action, "pair")) {
    if (i == argc)
      return false;
    a->identity = argv[i++];
  }
  for (; i < argc; i++) {
    const char *option = argv[i];
    if (!strcmp(option, "--media-detect") && (init || runtime)) {
      a->media_detection = true;
      continue;
    }
    if (!strcmp(option, "--rx-gro") && runtime) {
      a->rx_gro = true;
      continue;
    } else if (!strcmp(option, "--tx-gso") && runtime) {
      a->tx_gso = true;
      continue;
    }
    if (!strcmp(option, "--mock") && (runtime || diag)) {
      a->mock = true;
      continue;
    }
    if (!strcmp(option, "--json") && (diag || !strcmp(a->action, "status"))) {
      a->json = true;
      continue;
    }
    if (!strcmp(a->action, "metrics")) {
      if (++i == argc)
        return false;
      if (!strcmp(option, "--output") && !a->metrics_output) {
        const char *path = argv[i];
        size_t length = strlen(path);
        if (path[0] != '/' || length < 6 || length >= PATH_MAX - 7 ||
            strcmp(path + length - 5, ".prom"))
          return false;
        a->metrics_output = path;
      } else if (!strcmp(option, "--interval") && !a->metrics_interval) {
        uint64_t seconds;
        if (!cli_parse_u64(argv[i], 3600, &seconds) || seconds == 0)
          return false;
        a->metrics_interval = (unsigned)seconds;
      } else
        return false;
      continue;
    }
    if (!init || ++i == argc)
      return false;
    const char *v = argv[i];
    if (!strcmp(option, "--listen") && !a->listen)
      a->listen = v;
    else if (!strcmp(option, "--invite") && !a->invite)
      a->invite = v;
    else if (!strcmp(option, "--interface") && !a->interface)
      a->interface = v;
    else if (!strcmp(option, "--local-ip"))
      a->local_ip = v;
    else if (!strcmp(option, "--peer-ip"))
      a->peer_ip = v;
    else if (!strcmp(option, "--tls-group-policy") && !a->tls_group_policy) {
      qlinq_tls_group_policy_t policy;
      if (!qlinq_tls_group_policy_parse(v, &policy))
        return false;
      a->tls_group_policy = v;
    } else if (!strcmp(option, "--run-as"))
      a->run_as = v;
    else if (!strcmp(option, "--uplink") && a->uplink_count < 4)
      a->uplinks[a->uplink_count++] = v;
    else if (!strcmp(option, "--route") && a->route_count < 16)
      a->routes[a->route_count++] = v;
    else
      return false;
  }
  if (a->metrics_interval && !a->metrics_output)
    return false;
  return !init || ((!!a->listen != !!a->invite) && a->uplink_count);
}

static bool socket_address(const char *dir, struct sockaddr_un *addr) {
  memset(addr, 0, sizeof(*addr));
  addr->sun_family = AF_UNIX;
  int n = snprintf(addr->sun_path, sizeof(addr->sun_path),
                   "%s/run/control.sock", dir);
  return n > 0 && (size_t)n < sizeof(addr->sun_path);
}

static bool send_all(int fd, const char *data, size_t size) {
  while (size) {
    ssize_t n = send(fd, data, size, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      struct pollfd p = {.fd = fd, .events = POLLOUT};
      if (poll(&p, 1, 200) > 0)
        continue;
      return false;
    }
    if (n <= 0)
      return false;
    data += n;
    size -= n;
  }
  return true;
}

/* 0: stopped, 1: reply, -1: real control error (never mistake it for stopped)
 */
static int control(const char *dir, const char *request,
                   char reply[TJ_MAX_BYTES + 1], tj_doc *doc,
                   bool quiet_disconnect) {
  struct sockaddr_un addr;
  if (!socket_address(dir, &addr)) {
    tc_error("profile path is too long for a control socket");
    return -1;
  }
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  struct timeval timeout = {.tv_sec = 2};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
    int error = errno;
    close(fd);
    if (error == ENOENT || error == ECONNREFUSED)
      return 0;
    tc_error("control connection failed: %s", strerror(error));
    return -1;
  }
  char message[128];
  int length = snprintf(message, sizeof(message), "%s\n", request);
  if (length <= 0 || (size_t)length >= sizeof(message) ||
      !send_all(fd, message, (size_t)length)) {
    int error = errno;
    close(fd);
    if (quiet_disconnect && (error == EPIPE || error == ECONNRESET))
      return 0;
    tc_error("control request failed: %s", strerror(error));
    return -1;
  }
  size_t used = 0;
  for (;;) {
    ssize_t n = recv(fd, reply + used, TJ_MAX_BYTES - used, 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 || used == TJ_MAX_BYTES) {
      int error = errno;
      close(fd);
      if (quiet_disconnect && n < 0 && error == ECONNRESET)
        return 0;
      tc_error("control reply failed or too large");
      return -1;
    }
    if (!n)
      break;
    used += n;
  }
  close(fd);
  reply[used] = 0;
  if (quiet_disconnect && used == 0)
    return 0;
  bool ok = doc && tj_parse(doc, reply) && doc->nodes[0].type == TJ_OBJECT;
  if (!ok) {
    tc_error("invalid control reply");
    return -1;
  }
  return 1;
}

/* separate foreground exporter reports stopped tunnels without touching
 * transport state */
static int export_metrics(const tc_args *a, const char *dir, char *reply,
                          tj_doc *doc) {
  signal(SIGTERM, stop_handler);
  signal(SIGINT, stop_handler);
  do {
    int status = control(dir, "status", reply, doc, false);
    if (stop_requested)
      return 0;
    if (status < 0)
      return 1;
    if (!status && !tj_parse(doc, "{\"state\":\"stopped\"}"))
      return 1;
    size_t size = 0;
    char *text = tm_format(a->name, doc, &size);
    if (!text) {
      tc_error("cannot format metrics from tunnel status");
      return 1;
    }
    bool ok = a->metrics_output
                  ? tm_write_file(a->metrics_output, text, size)
                  : fwrite(text, 1, size, stdout) == size && !fflush(stdout);
    free(text);
    if (!ok) {
      tc_error("metrics export failed: %s", strerror(errno));
      return 1;
    }
    if (!a->metrics_interval)
      break;
    uint64_t until = tc_now_ms() + (uint64_t)a->metrics_interval * 1000;
    while (!stop_requested) {
      uint64_t now = tc_now_ms();
      if (now >= until)
        break;
      uint64_t remaining = until - now;
      poll(NULL, 0, (int)(remaining > 200 ? 200 : remaining));
    }
  } while (!stop_requested);
  return 0;
}

static int open_log(const char *dir, const char *name, int flags) {
  char path[PATH_MAX];
  if (!tc_path(path, dir, name))
    return -1;
  return open(path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | flags, 0600);
}

static void log_line(const char *runtime, const char *line, const char *token) {
  char path[PATH_MAX], one[PATH_MAX], two[PATH_MAX];
  tc_path(path, runtime, "tunnel.log");
  tc_path(one, runtime, "tunnel.log.1");
  tc_path(two, runtime, "tunnel.log.2");
  struct stat st;
  if (!lstat(path, &st) && st.st_size >= 1024 * 1024) {
    rename(one, two);
    rename(path, one);
  }
  int fd = open_log(runtime, "tunnel.log", O_APPEND);
  if (fd < 0)
    return;
  FILE *f = fdopen(fd, "a");
  if (!f) {
    close(fd);
    return;
  }
  const char *match;
  while (token && token[0] && (match = strstr(line, token))) {
    fwrite(line, 1, match - line, f);
    fputs("[redacted]", f);
    line = match + strlen(token);
  }
  fprintf(f, "%s\n", line);
  fclose(f);
}

static int worker(const tc_args *a, const char *dir, const tc_config *c,
                  pid_t parent, int shutdown_fd) {
  char cert[PATH_MAX], key[PATH_MAX], ca[PATH_MAX], track[64];
  if (!tc_path(cert, dir, "identity.crt") ||
      !tc_path(key, dir, "identity.key") || !tc_path(ca, dir, "peer.crt"))
    return 1;
  snprintf(track, sizeof(track), "tun/%s", c->id);
  qlinq_delivery_t delivery = QLINQ_DELIVERY_FIXEDRATE;
  if (!cli_parse_delivery(c->mode, &delivery))
    return 1;
  tun_worker_config_t wcfg = {.listen = !strcmp(c->role, "listen"),
                              .mock = a->mock,
                              .tx_gso = a->tx_gso,
                              .rx_gro = a->rx_gro,
                              .interface_name = c->interface,
                              .ip = c->local_ip,
                              .peer_ip = c->peer_ip,
                              .track = track,
                              .token = c->token,
                              .cert = cert,
                              .key = key,
                              .ca = ca,
                              .peer = c->endpoint,
                              .port = (uint16_t)c->port,
                              .mtu = c->mtu,
                              .stats_ms = 500,
                              .queue_ms = c->queue_ms,
                              .parent_pid = (uint64_t)parent,
                              .shutdown_fd = shutdown_fd,
                              .delivery = delivery,
                              .policy = &c->policy,
                              .reliable_route_policy = c->reliable_route_policy,
                              .tls_group_policy = c->tls_group_policy};
  char addresses[4][INET6_ADDRSTRLEN];
  bool found[4];
  if (!a->mock || c->policy.enabled) {
    for (unsigned i = 0; i < c->uplink_count; i++)
      wcfg.uplinks[wcfg.uplink_count++] = c->uplinks[i];
  } else {
    wcfg.uplinks[wcfg.uplink_count++] = "lo";
  }
  if (a->mock) {
    wcfg.binds[wcfg.bind_count++] = "127.0.0.1";
  } else {
    unsigned count = tc_addresses(c, AF_INET, addresses, found);
    if (!count) {
      tc_error("all selected uplinks disappeared during startup");
      return 1;
    }
    for (unsigned i = 0; i < c->uplink_count; i++) {
      if (!found[i])
        continue;
      wcfg.bind_interfaces[wcfg.bind_count] = c->uplinks[i];
      wcfg.binds[wcfg.bind_count] = addresses[wcfg.bind_count];
      wcfg.bind_count++;
    }
    for (unsigned i = 0; i < c->route_count; i++)
      wcfg.routes[wcfg.route_count++] = c->routes[i];
    wcfg.run_as = c->run_as;
  }
  return tun_worker_run(&wcfg);
}

static uint64_t counter(const tj_doc *d, const char *name) {
  uint64_t v = 0;
  tj_u64(tj_get(d, &d->nodes[0], name), &v);
  return v;
}

static void drain_worker_output(int *output, char *pending, size_t *used,
                                size_t capacity, char *snapshot,
                                size_t snapshot_size, uint64_t *updated,
                                const char *runtime, const char *token,
                                tj_doc *doc) {
  while (*output >= 0) {
    ssize_t n = read(*output, pending + *used, capacity - 1 - *used);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (n == 0) {
      if (*used > 0) {
        pending[*used] = 0;
        log_line(runtime, pending, token);
        *used = 0;
      }
      close(*output);
      *output = -1;
      break;
    }
    *used += (size_t)n;
    pending[*used] = 0;
    char *line = pending, *end;
    while ((end = strchr(line, '\n'))) {
      *end = 0;
      if (!strncmp(line, "QLINQ_STATUS ", 13)) {
        const char *text = line + 13;
        size_t len = (size_t)(end - text);
        if (len < snapshot_size && tj_parse(doc, text) && doc->count > 0 &&
            doc->nodes[0].type == TJ_OBJECT &&
            tj_string(doc, &doc->nodes[0], "state") != NULL) {
          *updated = tc_now_ms();
          memcpy(snapshot, text, len + 1);
        }
      } else {
        log_line(runtime, line, token);
      }
      line = end + 1;
    }
    *used -= (size_t)(line - pending);
    memmove(pending, line, *used);
    if (*used == capacity - 1)
      *used = 0;
  }
}

static int serve(const tc_args *a, const char *dir, const tc_config *c) {
  int lock = -1, server = -1, output = -1, child_status = 0, result = 1;
  int shutdown_pipe[2] = {-1, -1};
  pid_t child = -1;
  bool bound = false, reaped = false;
  tj_doc *doc = NULL;
  char runtime[PATH_MAX], path[PATH_MAX];
  struct sockaddr_un address;
  if (!tc_path(runtime, dir, "run") || !tc_secure_dir(runtime, true) ||
      !socket_address(dir, &address)) {
    tc_error("cannot prepare runtime directory/control socket");
    return 1;
  }
  tc_path(path, runtime, "lock");
  lock = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB)) {
    tc_error("tunnel is already running or lock is inaccessible");
    goto done;
  }
  tc_report report;
  tc_check(dir, c, a->mock, false, &report);
  if (report.error_count) {
    for (unsigned i = 0; i < report.error_count; i++)
      tc_error("%s", report.errors[i]);
    goto done;
  }
  unlink(address.sun_path);
  server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (server < 0 || bind(server, (struct sockaddr *)&address, sizeof(address)))
    goto done;
  bound = true;
  if (chmod(address.sun_path, 0600) || listen(server, 8))
    goto done;
  int pipes[2];
  if (qlinq_pipe_cloexec(pipes))
    goto done;
  if (qlinq_pipe_cloexec(shutdown_pipe)) {
    close(pipes[0]);
    close(pipes[1]);
    goto done;
  }
  fflush(NULL);
  pid_t supervisor = getpid();
  child = fork();
  if (child < 0) {
    close(pipes[0]);
    close(pipes[1]);
    goto done;
  }
  if (child == 0) {
    close(shutdown_pipe[1]);
    close(server);
    close(lock);
    close(pipes[0]);
    if (dup2(pipes[1], STDOUT_FILENO) < 0 || dup2(pipes[1], STDERR_FILENO) < 0)
      _exit(1);
    if (pipes[1] > STDERR_FILENO)
      close(pipes[1]);
    int code = worker(a, dir, c, supervisor, shutdown_pipe[0]);
    fflush(NULL);
    _exit(code);
  }
  close(shutdown_pipe[0]);
  shutdown_pipe[0] = -1;
  close(pipes[1]);
  output = pipes[0];
  if (fcntl(output, F_SETFL, O_NONBLOCK) < 0)
    goto done;
  signal(SIGTERM, stop_handler);
  signal(SIGINT, stop_handler);
  signal(SIGPIPE, SIG_IGN);
  bool signalled = false;
  uint64_t stopped_at = 0, updated = tc_now_ms();
  char snapshot[16384];
  snprintf(snapshot, sizeof(snapshot),
           "{\"state\":\"starting\",\"tls_group_policy\":\"%s\","
           "\"tx_mbps\":0.000,\"rx_mbps\":0.000,\"paths\":[]}",
           qlinq_tls_group_policy_name(c->tls_group_policy));
  doc = malloc(sizeof(*doc));
  if (!doc)
    goto done;
  char pending[65536];
  size_t used = 0;
  for (;;) {
    pid_t waited = waitpid(child, &child_status, WNOHANG);
    if (waited == child) {
      reaped = true;
      drain_worker_output(&output, pending, &used, sizeof(pending), snapshot,
                          sizeof(snapshot), &updated, runtime, c->token, doc);
      break;
    }
    if (waited < 0 && errno != EINTR)
      goto done;
    if (stop_requested && !signalled) {
      /* EOF on a dedicated pipe survives the worker's UID change */
      close(shutdown_pipe[1]);
      shutdown_pipe[1] = -1;
      signalled = true;
      stopped_at = tc_now_ms();
    }
    if (signalled && tc_now_ms() - stopped_at > 5000) {
      if (kill(child, SIGKILL) != 0 && errno != ESRCH) {
        tc_error("cannot stop transport worker: %s", strerror(errno));
        goto done;
      }
    }
    struct pollfd fds[2] = {{.fd = server, .events = POLLIN},
                            {.fd = output, .events = POLLIN}};
    int ready = poll(fds, 2, 200);
    if (ready < 0 && errno != EINTR)
      goto done;
    if (ready <= 0)
      continue;
    if (output >= 0 && (fds[1].revents & (POLLIN | POLLHUP))) {
      drain_worker_output(&output, pending, &used, sizeof(pending), snapshot,
                          sizeof(snapshot), &updated, runtime, c->token, doc);
    }
    if (fds[0].revents & POLLIN) {
#ifdef __linux__
      int fd = accept4(server, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
      int fd = accept(server, NULL, NULL);
      if (fd >= 0) {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0)
          (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int fdfl = fcntl(fd, F_GETFD);
        if (fdfl >= 0)
          (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
      }
#endif
      if (fd < 0)
        continue;
      char request[128];
      struct pollfd client_poll = {.fd = fd, .events = POLLIN};
      ssize_t length = -1;
      if (poll(&client_poll, 1, 200) > 0)
        length = recv(fd, request, sizeof(request) - 1, 0);
      if (length > 0) {
        request[length] = 0;
        request[strcspn(request, "\r\n")] = 0;
        if (!strcmp(request, "down")) {
          stop_requested = 1;
          send_all(fd, "{\"state\":\"stopping\"}", 20);
        } else if (!strcmp(request, "status")) {
          char *reply = NULL;
          size_t size;
          FILE *f = open_memstream(&reply, &size);
          if (f) {
            fputs("{\"name\":", f);
            tj_quote(f, a->name);
            fputs(",\"interface\":", f);
            tj_quote(f, c->interface);
            fprintf(
                f,
                ",\"supervisor_pid\":%ld,\"mock\":%s,\"snapshot_age_ms\":%llu,"
                "%s",
                (long)getpid(), a->mock ? "true" : "false",
                (unsigned long long)(tc_now_ms() - updated), snapshot + 1);
            fclose(f);
            send_all(fd, reply, size);
            free(reply);
          }
        } else
          send_all(fd, "{\"error\":\"unknown command\"}", 27);
      }
      close(fd);
    }
  }
  result = stop_requested ||
                   (WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0)
               ? 0
               : 1;
  if (result)
    tc_error("transport exited; see %s/tunnel.log", runtime);
done:
  if (shutdown_pipe[0] >= 0)
    close(shutdown_pipe[0]);
  if (shutdown_pipe[1] >= 0)
    close(shutdown_pipe[1]);
  if (child > 0 && !reaped) {
    if (kill(child, SIGTERM) != 0 && errno != ESRCH)
      tc_error("cannot signal transport worker: %s", strerror(errno));
    uint64_t until = tc_now_ms() + 5000;
    bool killed = false;
    while (waitpid(child, &child_status, WNOHANG) == 0) {
      if (tc_now_ms() >= until) {
        if (killed)
          break;
        if (kill(child, SIGKILL) != 0 && errno != ESRCH) {
          tc_error("cannot kill transport worker: %s", strerror(errno));
          break;
        }
        killed = true;
        until = tc_now_ms() + 1000;
      }
      usleep(10000);
    }
  }
  if (output >= 0)
    close(output);
  if (server >= 0)
    close(server);
  if (bound)
    unlink(address.sun_path);
  if (lock >= 0)
    close(lock);
  free(doc);
  return result;
}

static int start(const tc_args *a, const char *dir, const tc_config *c,
                 char *reply, tj_doc *d) {
  int existing = control(dir, "status", reply, d, false);
  if (existing < 0)
    return 1;
  if (existing) {
    printf("%s: already running\n", a->name);
    return 0;
  }
  char runtime[PATH_MAX];
  if (!tc_path(runtime, dir, "run") || !tc_secure_dir(runtime, true))
    return 1;
  int log = open_log(runtime, "startup.log", O_TRUNC);
  if (log < 0)
    return 1;
  fflush(NULL);
  pid_t child = fork();
  if (child < 0) {
    close(log);
    return 1;
  }
  if (!child) {
    if (setsid() < 0)
      _exit(1);
    int null = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null >= 0) {
      if (dup2(null, STDIN_FILENO) < 0)
        _exit(1);
      if (null > STDERR_FILENO)
        close(null);
    }
    if (dup2(log, STDOUT_FILENO) < 0 || dup2(log, STDERR_FILENO) < 0)
      _exit(1);
    if (log > STDERR_FILENO)
      close(log);
    free(d);
    int code = serve(a, dir, c);
    fflush(NULL);
    _exit(code);
  }
  close(log);
  int status;
  for (unsigned i = 0; d && i < 100; i++) {
    if (waitpid(child, &status, WNOHANG) == child) {
      tc_error("startup failed; see %s/startup.log and tunnel.log", runtime);
      return 1;
    }
    if (control(dir, "status", reply, d, false) == 1) {
      const char *state = tj_string(d, &d->nodes[0], "state");
      if (state && strcmp(state, "starting")) {
        printf("%s: %s; use status to check peer connectivity\n", a->name,
               state);
        return 0;
      }
    }
    usleep(50000);
  }
  if (kill(child, SIGTERM) != 0 && errno != ESRCH)
    tc_error("cannot signal supervisor: %s", strerror(errno));
  uint64_t until = tc_now_ms() + 7000;
  bool killed = false;
  while (waitpid(child, &status, WNOHANG) == 0) {
    if (tc_now_ms() >= until) {
      if (killed)
        break;
      if (kill(child, SIGKILL) != 0 && errno != ESRCH) {
        tc_error("cannot kill supervisor: %s", strerror(errno));
        break;
      }
      killed = true;
      until = tc_now_ms() + 1000;
    }
    usleep(10000);
  }
  tc_error("startup timed out; see %s/tunnel.log", runtime);
  return 1;
}

static void print_status(const char *name, const tj_doc *d) {
  if (!d || d->nodes[0].type != TJ_OBJECT)
    return;
  const char *state = tj_string(d, &d->nodes[0], "state");
  printf("%s: %s\n", name, state ? state : "unknown");
  const char *policy = tj_string(d, &d->nodes[0], "tls_group_policy");
  if (policy)
    printf("TLS group policy: %s\n", policy);
  const tj_node *tls = tj_get(d, &d->nodes[0], "tls");
  const char *group = tls ? tj_string(d, tls, "selected_group_name") : NULL;
  if (group)
    printf("Peer TLS group: %s\n", group);
  if (counter(d, "snapshot_age_ms") > 3000)
    puts("WARNING: transport health snapshot is stale");
  const tj_node *tx = tj_get(d, &d->nodes[0], "tx_mbps"),
                *rx = tj_get(d, &d->nodes[0], "rx_mbps");
  if (tx && rx)
    printf("TX %s Mbps / RX %s Mbps; recovered %llu FEC objects; dropped %llu "
           "packets\n",
           tx->text, rx->text, (unsigned long long)counter(d, "fec_recovered"),
           (unsigned long long)counter(d, "dropped"));
  const tj_node *paths = tj_get(d, &d->nodes[0], "paths");
  if (paths && paths->type == TJ_ARRAY) {
    for (int i = paths->child; i >= 0; i = d->nodes[i].next) {
      const tj_node *p = &d->nodes[i], *active = tj_get(d, p, "active");
      const char *iface = tj_string(d, p, "interface"),
                 *address = tj_string(d, p, "address");
      uint64_t rtt = 0, sent = 0, received = 0;
      tj_u64(tj_get(d, p, "rtt_ms"), &rtt);
      tj_u64(tj_get(d, p, "tx_bytes"), &sent);
      tj_u64(tj_get(d, p, "rx_bytes"), &received);
      printf("  %s %s (%s): RTT %llu ms, wire TX %llu / RX %llu bytes\n",
             iface ? iface : "?", address ? address : "?",
             active && active->text && !strcmp(active->text, "true")
                 ? "active"
                 : "not validated",
             (unsigned long long)rtt, (unsigned long long)sent,
             (unsigned long long)received);
    }
  }
}

int tun_control_main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  umask(077);
  for (int i = 1; i < argc; i++)
    if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
      help();
      return 0;
    }
  tc_args a;
  if (!parse(argc, argv, &a)) {
    help();
    return 1;
  }
  char dir[PATH_MAX];
  bool init = !strcmp(a.action, "init");
  if (!tc_profile_dir(&a, dir, init))
    return 1;
  if (init)
    return tc_init(&a, dir);
  tc_config config = {0};
  bool live_only = !strcmp(a.action, "status") || !strcmp(a.action, "down") ||
                   !strcmp(a.action, "metrics");
  if (!live_only) {
    if (!tc_load(dir, &config))
      return 1;
    config.policy.media_detection |= a.media_detection;
  }
  if (!strcmp(a.action, "run"))
    return serve(&a, dir, &config);
  char *reply = calloc(TJ_MAX_BYTES + 1, 1);
  tj_doc *doc = calloc(1, sizeof(*doc));
  if (!reply || !doc) {
    free(reply);
    free(doc);
    return 1;
  }
  int result = 0;
  if (!strcmp(a.action, "metrics"))
    result = export_metrics(&a, dir, reply, doc);
  else if (!strcmp(a.action, "up"))
    result = start(&a, dir, &config, reply, doc);
  else {
    bool down = !strcmp(a.action, "down");
    int status = control(dir, down ? "down" : "status", reply, doc, down);
    if (status < 0) {
      free(doc);
      free(reply);
      return 1;
    }
    if (!status) {
      if (live_only && !strcmp(a.action, "status") && !tc_load(dir, &config)) {
        free(doc);
        free(reply);
        return 1;
      }
      sprintf(reply, "{\"state\":\"stopped\",\"tls_group_policy\":\"%s\"}",
              qlinq_tls_group_policy_name(config.tls_group_policy));
      (void)tj_parse(doc, reply);
    }
    if (!strcmp(a.action, "pair")) {
      if (status) {
        tc_error("stop the tunnel before changing its trusted peer");
        result = 1;
      } else
        result = tc_pair(&a, dir, &config);
    } else if (down) {
      for (unsigned i = 0; status > 0 && i < 150; i++) {
        usleep(50000);
        status = control(dir, "status", reply, doc, true);
      }
      if (status != 0) {
        if (status > 0)
          tc_error("shutdown failed or is taking too long");
        result = 1;
      } else
        printf("%s: stopped\n", a.name);
    } else if (!strcmp(a.action, "status")) {
      if (a.json)
        puts(reply);
      else
        print_status(a.name, doc);
    } else if (!strcmp(a.action, "diagnose")) {
      fputs("{\"config\":", stdout);
      tc_write(stdout, &config, true);
      printf(",\"status\":%s}\n", reply);
    } else if (!strcmp(a.action, "diag")) {
      tc_report report;
      tc_check(dir, &config, a.mock, status == 1, &report);
      result = report.error_count ? 1 : 0;
      if (a.json) {
        printf("{\"ok\":%s,\"errors\":[", result ? "false" : "true");
        for (unsigned i = 0; i < report.error_count; i++) {
          if (i)
            putchar(',');
          tj_quote(stdout, report.errors[i]);
        }
        fputs("],\"warnings\":[", stdout);
        for (unsigned i = 0; i < report.warning_count; i++) {
          if (i)
            putchar(',');
          tj_quote(stdout, report.warnings[i]);
        }
        printf("],\"status\":%s}\n", reply);
      } else {
        for (unsigned i = 0; i < report.error_count; i++)
          printf("ERROR: %s\n", report.errors[i]);
        for (unsigned i = 0; i < report.warning_count; i++)
          printf("WARNING: %s\n", report.warnings[i]);
        if (!result)
          puts("Local checks passed. Peer reachability is confirmed only by "
               "connected status.");
      }
    }
  }
  free(doc);
  free(reply);
  return result;
}

int main(int argc, char **argv) {
  if (argc > 1 && argv[1][0] == '-' && strcmp(argv[1], "--config-dir") &&
      strcmp(argv[1], "--help") && strcmp(argv[1], "-h"))
    return tun_worker_main(argc, argv);
  return tun_control_main(argc, argv);
}
