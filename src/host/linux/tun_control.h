#ifndef QLINQ_TUN_CONTROL_H
#define QLINQ_TUN_CONTROL_H

#include "tun_json.h"
#include "qlinq.h"
#include "tun_policy.h"
#include <arpa/inet.h>
#include <limits.h>
#include <stddef.h>

typedef struct {
  char id[33], role[8], endpoint[16], local_ip[16], peer_ip[16];
  char interface[16], uplinks[4][16], routes[16][32], mode[16], run_as[33];
  char token[65];
  qlinq_tls_group_policy_t tls_group_policy;
  unsigned port, mtu, queue_ms, uplink_count, route_count;
  tun_policy_t policy;
  qlinq_route_policy_t reliable_route_policy;
} tc_config;

typedef struct {
  const char *root, *action, *name, *identity, *invite, *listen;
  const char *interface, *local_ip, *peer_ip, *run_as, *metrics_output;
  const char *tls_group_policy;
  const char *uplinks[4], *routes[16];
  unsigned uplink_count, route_count, metrics_interval;
  bool mock, json, tx_gso, rx_gro, media_detection;
} tc_args;

typedef struct {
  char errors[32][192], warnings[8][192];
  unsigned error_count, warning_count;
} tc_report;

typedef struct {
  bool listen;
  bool mock;
  bool tx_gso;
  bool rx_gro;
  const char *interface_name;
  const char *ip;
  const char *peer_ip;
  const char *track;
  const char *token;
  const char *cert;
  const char *key;
  const char *ca;
  const char *run_as;
  const char *peer;
  uint16_t port;
  uint64_t mtu;
  uint64_t stats_ms;
  uint64_t queue_ms;
  uint64_t parent_pid;
  int shutdown_fd; /* managed worker pipe; enabled when parent_pid is set */
  const char *binds[QLINQ_MAX_PATHS];
  const char *bind_interfaces[QLINQ_MAX_PATHS];
  size_t bind_count;
  const char *uplinks[QLINQ_MAX_PATHS];
  size_t uplink_count;
  const char *routes[16];
  size_t route_count;
  qlinq_delivery_t delivery;
  qlinq_tls_group_policy_t tls_group_policy;
  const tun_policy_t *policy;
  qlinq_route_policy_t reliable_route_policy;
} tun_worker_config_t;

bool tc_error(const char *format, ...);
bool tc_path(char out[PATH_MAX], const char *dir, const char *name);
bool tc_secure_dir(const char *path, bool create);
bool tc_profile_dir(const tc_args *args, char directory[PATH_MAX],
                    bool create_root);
bool tc_validate(tc_config *c);
bool tc_decode(const tj_doc *doc, const tj_node *obj, tc_config *config);
bool tc_load(const char *directory, tc_config *config);
void tc_write(FILE *out, const tc_config *config, bool redacted);
int tc_init(const tc_args *args, const char *dir);
int tc_pair(const tc_args *args, const char *dir, const tc_config *config);
unsigned tc_addresses(const tc_config *config, int family,
                      char addresses[4][INET6_ADDRSTRLEN], bool found[4]);
void tc_check(const char *directory, const tc_config *config, bool mock,
              bool running, tc_report *report);
uint64_t tc_now_ms(void);
int tun_worker_run(const tun_worker_config_t *config);
int tun_worker_main(int argc, char **argv);
int tun_control_main(int argc, char **argv);

#endif
