#include "cli_parse.h"
#include "qlinq.h"
#include "tun_control.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

bool tc_error(const char *format, ...) {
  va_list ap;
  va_start(ap, format);
  fputs("qlinq-tun: ", stderr);
  vfprintf(stderr, format, ap);
  fputc('\n', stderr);
  va_end(ap);
  return false;
}

uint64_t tc_now_ms(void) {
  return (uint64_t)qlinq_monotonic_ms();
}

bool tc_path(char out[PATH_MAX], const char *dir, const char *name) {
  int n = snprintf(out, PATH_MAX, "%s/%s", dir, name);
  return n > 0 && n < PATH_MAX;
}

static bool name_ok(const char *s, size_t max) {
  if (!s || !*s || strlen(s) > max || !isalnum((unsigned char)*s))
    return false;
  for (; *s; s++)
    if (!isalnum((unsigned char)*s) && !strchr("_.-", *s))
      return false;
  return true;
}

static bool mkdir_parents(const char *path) {
  char buffer[PATH_MAX];
  if (strlen(path) >= sizeof(buffer))
    return false;
  strcpy(buffer, path);
  for (char *p = buffer + 1;; p++) {
    if (*p == '/' || !*p) {
      char saved = *p;
      *p = 0;
      if (mkdir(buffer, 0700) != 0 && errno != EEXIST)
        return false;
      *p = saved;
      if (!saved)
        break;
    }
  }
  return true;
}

bool tc_secure_dir(const char *path, bool create) {
  struct stat st;
  if (create && !mkdir_parents(path))
    return tc_error("cannot create %s: %s", path, strerror(errno));
  if (lstat(path, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077))
    return tc_error(
        "%s must be a private directory owned by the current user (mode 700)",
        path);
  return true;
}

bool tc_profile_dir(const tc_args *a, char dir[PATH_MAX], bool create_root) {
  char root[PATH_MAX];
  if (!name_ok(a->name, 32))
    return tc_error(
        "invalid tunnel name (use 1..32 letters, digits, '.', '_' or '-')");
  if (!tc_secure_dir(a->root, create_root) || !realpath(a->root, root) ||
      !tc_path(dir, root, a->name))
    return false;
  return create_root || tc_secure_dir(dir, false);
}

static bool ipv4(const char *s, uint32_t *out) {
  struct in_addr address;
  if (inet_pton(AF_INET, s, &address) != 1)
    return false;
  *out = ntohl(address.s_addr);
  return (*out >> 24) != 0 && (*out & 0xe0000000U) != 0xe0000000U;
}

static bool hex_string(const char *s, size_t n) {
  return strlen(s) == n && strspn(s, "0123456789abcdef") == n;
}

bool tc_validate(tc_config *c) {
  uint32_t endpoint, local, peer;
  if (!qlinq_tls_group_policy_name(c->tls_group_policy))
    return tc_error("invalid TLS group policy");
  if (!hex_string(c->id, 32) || !hex_string(c->token, 64) ||
      (strcmp(c->role, "listen") && strcmp(c->role, "connect")) ||
      !ipv4(c->endpoint, &endpoint) || !ipv4(c->local_ip, &local) ||
      !ipv4(c->peer_ip, &peer) || local == peer || endpoint == local ||
      endpoint == peer)
    return tc_error("invalid tunnel identity or endpoint addresses");
  if (!c->port || c->port > 65535 || c->mtu < 1280 || c->mtu > 2000 ||
      !c->queue_ms || c->queue_ms > 60000 || !name_ok(c->interface, 15) ||
      !name_ok(c->run_as, 32) || !c->uplink_count || c->uplink_count > 4 ||
      c->route_count > 16)
    return tc_error(
        "invalid port, MTU, queue limit, interface or service account");
  if (strcmp(c->mode, "fixedrate") && strcmp(c->mode, "rateless") &&
      strcmp(c->mode, "datagram") && strcmp(c->mode, "reliable"))
    return tc_error("invalid delivery mode");
  for (unsigned i = 0; i < c->uplink_count; i++) {
    if (!name_ok(c->uplinks[i], 15) || !strcmp(c->uplinks[i], c->interface))
      return tc_error("invalid uplink or tunnel included in uplinks");
    for (unsigned j = 0; j < i; j++)
      if (!strcmp(c->uplinks[i], c->uplinks[j]))
        return tc_error("duplicate uplink");
  }
  for (unsigned i = 0; i < c->route_count; i++) {
    uint32_t ip, mask;
    if (!cli_parse_ipv4_cidr(c->routes[i], &ip, &mask) ||
        (endpoint & mask) == ip || (local & mask) == ip || (peer & mask) == ip)
      return tc_error("invalid/default route or route overlaps an endpoint");
    for (unsigned j = 0; j < i; j++) {
      uint32_t other, other_mask;
      if (!cli_parse_ipv4_cidr(c->routes[j], &other, &other_mask) ||
          (ip & other_mask) == other || (other & mask) == ip)
        return tc_error("configured routes overlap");
    }
  }
  char err[192] = {0};
  if (!tun_policy_resolve(&c->policy, c->uplinks, c->uplink_count, err,
                          sizeof(err)))
    return tc_error("%s", err[0] ? err : "invalid routing policy");
  c->reliable_route_policy = (qlinq_route_policy_t){0};
  if (c->policy.enabled && strcmp(c->mode, "reliable") == 0) {
    /* a reliable track keeps the same tag and mask through retransmission; only
     * classes that can send consume the track's policy */
    int sending_class = -1;
    int targets[TUN_POLICY_MAX_RULES + 2] = {c->policy.default_class_index,
                                             c->policy.fragment_class_index};
    for (size_t i = 0; i < c->policy.rule_count; i++)
      targets[i + 2] = c->policy.rules[i].class_index;
    for (size_t i = 0; i < c->policy.rule_count + 2; i++) {
      int index = targets[i];
      if (index < 0 || !c->policy.classes[index].allowed_uplinks)
        continue;
      if (sending_class >= 0 && sending_class != index)
        return tc_error(
            "a reliable tunnel supports one transmitting routing class");
      sending_class = index;
    }
    if (sending_class >= 0)
      c->reliable_route_policy =
          tun_policy_class_route(&c->policy, sending_class);
  }
  return true;
}

static bool copy_string(char *out, size_t size, const char *s) {
  if (!s || strlen(s) >= size)
    return false;
  strcpy(out, s);
  return true;
}

static unsigned count_object_fields(const tj_doc *d, const tj_node *obj) {
  unsigned fields = 0;
  for (int i = obj->child; i >= 0; i = d->nodes[d->nodes[i].next].next)
    fields++;
  return fields;
}

static bool decode_port_range(const tj_node *node, const char *field,
                              tun_policy_port_range_t *out) {
  uint64_t port_num = 0;
  if (node->type == TJ_STRING) {
    if (!tun_policy_parse_port_range(node->text, out))
      return tc_error("invalid rule %s", field);
    return true;
  }
  if (tj_u64(node, &port_num) && port_num <= 65535) {
    out->enabled = true;
    out->low = out->high = (uint16_t)port_num;
    return true;
  }
  return tc_error("invalid rule %s", field);
}

static bool decode_policy(const tj_doc *d, const tj_node *sched_node,
                          const tj_node *def_class_node,
                          const tj_node *frag_class_node,
                          const tj_node *classes_node,
                          const tj_node *rules_node, tun_policy_t *p) {
  tun_policy_init(p);
  if (sched_node) {
    if (sched_node->type != TJ_STRING ||
        !copy_string(p->scheduler, sizeof(p->scheduler), sched_node->text))
      return tc_error("invalid scheduler name");
  }
  if (!def_class_node && !frag_class_node && !classes_node && !rules_node)
    return true;
  p->enabled = true;
  if (!def_class_node || def_class_node->type != TJ_STRING ||
      !copy_string(p->default_class, sizeof(p->default_class),
                   def_class_node->text))
    return tc_error("invalid or missing default_class");
  if (frag_class_node) {
    if (frag_class_node->type != TJ_STRING ||
        !copy_string(p->fragment_class, sizeof(p->fragment_class),
                     frag_class_node->text))
      return tc_error("invalid fragment_class");
    p->has_fragment_class = true;
  }
  if (!classes_node || classes_node->type != TJ_ARRAY)
    return tc_error("classes must be an array");
  for (int i = classes_node->child; i >= 0; i = d->nodes[i].next) {
    if (p->class_count == TUN_POLICY_MAX_CLASSES ||
        d->nodes[i].type != TJ_OBJECT)
      return tc_error("invalid class entry");
    const tj_node *cnode = &d->nodes[i];
    tun_policy_class_t *cls = &p->classes[p->class_count++];
    cls->priority = 1;
    const tj_node *name_node = tj_get(d, cnode, "name");
    const tj_node *up_node = tj_get(d, cnode, "allowed_uplinks");
    const tj_node *prio_node = tj_get(d, cnode, "priority");
    unsigned expected = 1U + (up_node ? 1U : 0U) + (prio_node ? 1U : 0U);
    if (!name_node || name_node->type != TJ_STRING ||
        count_object_fields(d, cnode) != expected ||
        !copy_string(cls->name, sizeof(cls->name), name_node->text))
      return tc_error("invalid class definition");
    if (prio_node) {
      uint64_t prio = 0;
      if (!tj_u64(prio_node, &prio) || prio > 255)
        return tc_error("invalid class priority");
      cls->priority = (uint8_t)prio;
    }
    if (up_node) {
      if (up_node->type != TJ_ARRAY)
        return tc_error("allowed_uplinks must be an array");
      cls->has_allowed_uplinks = true;
      for (int u = up_node->child; u >= 0; u = d->nodes[u].next) {
        if (cls->uplink_name_count == QLINQ_MAX_PATHS ||
            d->nodes[u].type != TJ_STRING ||
            !copy_string(cls->uplink_names[cls->uplink_name_count++], 16,
                         d->nodes[u].text))
          return tc_error("invalid allowed_uplinks list");
      }
    }
  }
  if (rules_node) {
    if (rules_node->type != TJ_ARRAY)
      return tc_error("rules must be an array");
    for (int i = rules_node->child; i >= 0; i = d->nodes[i].next) {
      if (p->rule_count == TUN_POLICY_MAX_RULES ||
          d->nodes[i].type != TJ_OBJECT)
        return tc_error("invalid rule entry");
      const tj_node *rnode = &d->nodes[i];
      tun_policy_rule_t *rule = &p->rules[p->rule_count++];
      rule->class_index = -1;
      const tj_node *pref_node = tj_get(d, rnode, "pref");
      const tj_node *fam_node = tj_get(d, rnode, "family");
      const tj_node *src_node = tj_get(d, rnode, "src");
      const tj_node *dst_node = tj_get(d, rnode, "dst");
      const tj_node *proto_node = tj_get(d, rnode, "proto");
      const tj_node *sport_node = tj_get(d, rnode, "sport");
      const tj_node *dport_node = tj_get(d, rnode, "dport");
      const tj_node *dscp_node = tj_get(d, rnode, "dscp");
      const tj_node *class_node = tj_get(d, rnode, "class");
      const tj_node *action_node = tj_get(d, rnode, "action");
      unsigned expected = 1U + (fam_node ? 1U : 0U) + (src_node ? 1U : 0U) +
                          (dst_node ? 1U : 0U) + (proto_node ? 1U : 0U) +
                          (sport_node ? 1U : 0U) + (dport_node ? 1U : 0U) +
                          (dscp_node ? 1U : 0U) + (class_node ? 1U : 0U) +
                          (action_node ? 1U : 0U);
      uint64_t pref = 0;
      if (!pref_node || !tj_u64(pref_node, &pref) || pref == 0 ||
          pref > UINT32_MAX || (!class_node && !action_node) ||
          count_object_fields(d, rnode) != expected)
        return tc_error("invalid rule definition");
      rule->pref = (uint32_t)pref;
      if (fam_node) {
        uint64_t fam_num = 0;
        if (fam_node->type == TJ_STRING) {
          if (!strcmp(fam_node->text, "ipv4") ||
              !strcmp(fam_node->text, "inet"))
            rule->family = 4;
          else if (!strcmp(fam_node->text, "ipv6") ||
                   !strcmp(fam_node->text, "inet6"))
            rule->family = 6;
          else
            return tc_error("invalid rule family");
        } else if (tj_u64(fam_node, &fam_num) &&
                   (fam_num == 4 || fam_num == 6)) {
          rule->family = (uint8_t)fam_num;
        } else {
          return tc_error("invalid rule family");
        }
      }
      if (src_node) {
        if (src_node->type != TJ_STRING ||
            !tun_policy_parse_cidr(src_node->text, &rule->src))
          return tc_error("invalid rule src CIDR");
        rule->has_src = true;
      }
      if (dst_node) {
        if (dst_node->type != TJ_STRING ||
            !tun_policy_parse_cidr(dst_node->text, &rule->dst))
          return tc_error("invalid rule dst CIDR");
        rule->has_dst = true;
      }
      if (proto_node) {
        uint8_t fam_hint = 0;
        uint64_t pnum = 0;
        if (proto_node->type == TJ_STRING) {
          if (!tun_policy_parse_proto(proto_node->text, &rule->proto,
                                      &fam_hint))
            return tc_error("invalid rule proto");
        } else if (tj_u64(proto_node, &pnum) && pnum >= 1 && pnum <= 255) {
          rule->proto = (uint8_t)pnum;
          if (pnum == 1)
            fam_hint = 4;
          else if (pnum == 58)
            fam_hint = 6;
        } else {
          return tc_error("invalid rule proto");
        }
        if (fam_hint != 0 && rule->family != 0 && rule->family != fam_hint)
          return tc_error("rule proto/family mismatch");
        if (rule->family == 0)
          rule->family = fam_hint;
        rule->has_proto = true;
      }
      if (sport_node && !decode_port_range(sport_node, "sport", &rule->sport))
        return false;
      if (dport_node && !decode_port_range(dport_node, "dport", &rule->dport))
        return false;
      if (dscp_node) {
        uint64_t dscp = 0;
        if (!tj_u64(dscp_node, &dscp) || dscp > 63)
          return tc_error("invalid rule dscp");
        rule->has_dscp = true;
        rule->dscp = (uint8_t)dscp;
      }
      if (class_node) {
        if (class_node->type != TJ_STRING || !class_node->text[0] ||
            !copy_string(rule->class_name, sizeof(rule->class_name),
                         class_node->text))
          return tc_error("invalid rule class");
      }
      if (action_node) {
        if (action_node->type != TJ_STRING)
          return tc_error("invalid rule action");
        if (!strcmp(action_node->text, "drop"))
          rule->action = TUN_POLICY_ACTION_DROP;
        else if (!strcmp(action_node->text, "pass") &&
                 strcmp(rule->class_name, "drop"))
          rule->action = TUN_POLICY_ACTION_PASS;
        else
          return tc_error("invalid rule action");
      }
    }
  }
  return true;
}

bool tc_decode(const tj_doc *d, const tj_node *obj, tc_config *c) {
  if (!obj || obj->type != TJ_OBJECT)
    return tc_error("expected a configuration object");
  memset(c, 0, sizeof(*c));
  unsigned fields = count_object_fields(d, obj);
  uint64_t v;
  const tj_node *policy = tj_get(d, obj, "tls_group_policy");
  const tj_node *media = tj_get(d, obj, "media_detection");
  const tj_node *sched_node = tj_get(d, obj, "scheduler");
  const tj_node *def_class_node = tj_get(d, obj, "default_class");
  const tj_node *frag_class_node = tj_get(d, obj, "fragment_class");
  const tj_node *classes_node = tj_get(d, obj, "classes");
  const tj_node *rules_node = tj_get(d, obj, "rules");
  unsigned expected_fields =
      15U + (policy ? 1U : 0U) + (sched_node ? 1U : 0U) +
      (def_class_node ? 1U : 0U) + (frag_class_node ? 1U : 0U) +
      (classes_node ? 1U : 0U) + (rules_node ? 1U : 0U) + (media ? 1U : 0U);
  if (fields != expected_fields || !tj_u64(tj_get(d, obj, "schema"), &v) ||
      v != 1)
    return tc_error("unsupported or incomplete profile schema");
  if (policy &&
      (policy->type != TJ_STRING ||
       !qlinq_tls_group_policy_parse(policy->text, &c->tls_group_policy)))
    return tc_error("invalid stored TLS group policy");
#define FIELD(key)                                                             \
  if (!copy_string(c->key, sizeof(c->key), tj_string(d, obj, #key)))           \
  return tc_error("invalid field: " #key)
  FIELD(id);
  FIELD(role);
  FIELD(endpoint);
  FIELD(local_ip);
  FIELD(peer_ip);
  FIELD(interface);
  FIELD(mode);
  FIELD(run_as);
  FIELD(token);
#undef FIELD
#define NUMBER(key)                                                            \
  if (!tj_u64(tj_get(d, obj, #key), &v) || v > UINT32_MAX)                     \
    return tc_error("invalid integer: " #key);                                 \
  c->key = (unsigned)v
  NUMBER(port);
  NUMBER(mtu);
  NUMBER(queue_ms);
#undef NUMBER
  const tj_node *array = tj_get(d, obj, "uplinks");
  if (!array || array->type != TJ_ARRAY)
    return tc_error("uplinks must be an array");
  for (int i = array->child; i >= 0; i = d->nodes[i].next) {
    if (c->uplink_count == 4 || d->nodes[i].type != TJ_STRING ||
        !copy_string(c->uplinks[c->uplink_count++], 16, d->nodes[i].text))
      return tc_error("invalid uplink list");
  }
  array = tj_get(d, obj, "routes");
  if (!array || array->type != TJ_ARRAY)
    return tc_error("routes must be an array");
  for (int i = array->child; i >= 0; i = d->nodes[i].next) {
    if (c->route_count == 16 || d->nodes[i].type != TJ_STRING ||
        !copy_string(c->routes[c->route_count++], 32, d->nodes[i].text))
      return tc_error("invalid route list");
  }
  if (!decode_policy(d, sched_node, def_class_node, frag_class_node,
                     classes_node, rules_node, &c->policy))
    return false;
  if (media) {
    if (media->type != TJ_LITERAL ||
        (strcmp(media->text, "true") && strcmp(media->text, "false")))
      return tc_error("media_detection must be a boolean");
    c->policy.media_detection = !strcmp(media->text, "true");
  }
  return tc_validate(c);
}

bool tc_load(const char *directory, tc_config *config) {
  char path[PATH_MAX];
  tj_doc *d = calloc(1, sizeof(*d));
  bool ok = d && tc_path(path, directory, "config.json") && tj_load(d, path);
  if (!ok)
    tc_error("cannot read a valid config.json");
  else
    ok = tc_decode(d, &d->nodes[0], config);
  free(d);
  return ok;
}

static void write_cidr(FILE *f, const tun_policy_cidr_t *cidr) {
  char ip_str[INET6_ADDRSTRLEN] = {0};
  inet_ntop(cidr->family == 6 ? AF_INET6 : AF_INET, cidr->addr, ip_str,
            sizeof(ip_str));
  char full[96];
  snprintf(full, sizeof(full), "%s/%u", ip_str, (unsigned)cidr->prefix_len);
  tj_quote(f, full);
}

static void write_port_range(FILE *f, const tun_policy_port_range_t *pr) {
  char buf[32];
  if (pr->low == pr->high)
    snprintf(buf, sizeof(buf), "%u", (unsigned)pr->low);
  else
    snprintf(buf, sizeof(buf), "%u-%u", (unsigned)pr->low, (unsigned)pr->high);
  tj_quote(f, buf);
}

void tc_write(FILE *f, const tc_config *c, bool redacted) {
  fprintf(f, "{\"schema\":1,\"port\":%u,\"mtu\":%u,\"queue_ms\":%u", c->port,
          c->mtu, c->queue_ms);
#define FIELD(key)                                                             \
  fputs(",\"" #key "\":", f);                                                  \
  tj_quote(f, c->key)
  FIELD(role);
  FIELD(endpoint);
  FIELD(local_ip);
  FIELD(peer_ip);
  FIELD(interface);
  FIELD(mode);
  fputs(",\"tls_group_policy\":", f);
  tj_quote(f, qlinq_tls_group_policy_name(c->tls_group_policy));
  if (c->policy.media_detection)
    fputs(",\"media_detection\":true", f);
  if (!redacted) {
    FIELD(id);
    FIELD(run_as);
    FIELD(token);
  }
#undef FIELD
  fputs(",\"uplinks\":[", f);
  for (unsigned i = 0; i < c->uplink_count; i++) {
    if (i)
      fputc(',', f);
    tj_quote(f, c->uplinks[i]);
  }
  fputs("],\"routes\":[", f);
  for (unsigned i = 0; i < c->route_count; i++) {
    if (i)
      fputc(',', f);
    tj_quote(f, c->routes[i]);
  }
  fputc(']', f);
  if (c->policy.enabled) {
    fputs(",\"scheduler\":", f);
    tj_quote(f, c->policy.scheduler[0] ? c->policy.scheduler : "default");
    fputs(",\"default_class\":", f);
    tj_quote(f, c->policy.default_class);
    if (c->policy.has_fragment_class) {
      fputs(",\"fragment_class\":", f);
      tj_quote(f, c->policy.fragment_class);
    }
    fputs(",\"classes\":[", f);
    for (size_t i = 0; i < c->policy.class_count; i++) {
      const tun_policy_class_t *cls = &c->policy.classes[i];
      if (i)
        fputc(',', f);
      fputs("{\"name\":", f);
      tj_quote(f, cls->name);
      if (cls->has_allowed_uplinks) {
        fputs(",\"allowed_uplinks\":[", f);
        for (size_t u = 0; u < cls->uplink_name_count; u++) {
          if (u)
            fputc(',', f);
          tj_quote(f, cls->uplink_names[u]);
        }
        fputc(']', f);
      }
      fprintf(f, ",\"priority\":%u}", (unsigned)cls->priority);
    }
    fputs("],\"rules\":[", f);
    for (size_t i = 0; i < c->policy.rule_count; i++) {
      const tun_policy_rule_t *r = &c->policy.rules[i];
      if (i)
        fputc(',', f);
      fprintf(f, "{\"pref\":%u", (unsigned)r->pref);
      if (r->family == 4)
        fputs(",\"family\":\"ipv4\"", f);
      else if (r->family == 6)
        fputs(",\"family\":\"ipv6\"", f);
      if (r->has_src) {
        fputs(",\"src\":", f);
        write_cidr(f, &r->src);
      }
      if (r->has_dst) {
        fputs(",\"dst\":", f);
        write_cidr(f, &r->dst);
      }
      if (r->has_proto) {
        if (r->proto == 6)
          fputs(",\"proto\":\"tcp\"", f);
        else if (r->proto == 17)
          fputs(",\"proto\":\"udp\"", f);
        else if (r->proto == 1)
          fputs(",\"proto\":\"icmp\"", f);
        else if (r->proto == 58)
          fputs(",\"proto\":\"icmpv6\"", f);
        else
          fprintf(f, ",\"proto\":%u", (unsigned)r->proto);
      }
      if (r->sport.enabled) {
        fputs(",\"sport\":", f);
        write_port_range(f, &r->sport);
      }
      if (r->dport.enabled) {
        fputs(",\"dport\":", f);
        write_port_range(f, &r->dport);
      }
      if (r->has_dscp)
        fprintf(f, ",\"dscp\":%u", (unsigned)r->dscp);
      fputs(",\"class\":", f);
      tj_quote(f, r->action == TUN_POLICY_ACTION_DROP ? "drop" : r->class_name);
      fputc('}', f);
    }
    fputc(']', f);
  }
  fputc('}', f);
}

static FILE *new_file(const char *dir, const char *name) {
  char path[PATH_MAX];
  if (!tc_path(path, dir, name))
    return NULL;
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0)
    return NULL;
  FILE *f = fdopen(fd, "w");
  if (!f)
    close(fd);
  return f;
}

static bool finish(FILE *f) {
  bool ok = !ferror(f);
  return fclose(f) == 0 && ok;
}

static BIO *open_regular_bio(const char *path, bool private_mode,
                             bool *mode_ok) {
  if (mode_ok)
    *mode_ok = false;
  int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  int fd = open(path, flags);
  if (fd < 0)
    return NULL;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      (private_mode && (st.st_mode & 077) != 0)) {
    close(fd);
    return NULL;
  }
  if (mode_ok)
    *mode_ok = true;
  int current = fcntl(fd, F_GETFL);
  if (current >= 0)
    (void)fcntl(fd, F_SETFL, current & ~O_NONBLOCK);
  FILE *fp = fdopen(fd, "r");
  if (!fp) {
    close(fd);
    return NULL;
  }
  BIO *b = BIO_new_fp(fp, BIO_CLOSE);
  if (!b)
    fclose(fp);
  return b;
}

static X509 *parse_cert(const char *text) {
  if (!text || strlen(text) > 16384)
    return NULL;
  BIO *b = BIO_new_mem_buf(text, -1);
  X509 *x = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
  BIO_free(b);
  if (x && (X509_cmp_current_time(X509_get0_notAfter(x)) != 1 ||
            X509_cmp_current_time(X509_get0_notBefore(x)) != -1)) {
    X509_free(x);
    x = NULL;
  }
  return x;
}

static void fingerprint(X509 *x) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned n;
  if (X509_digest(x, EVP_sha256(), digest, &n) != 1)
    return;
  fputs("SHA256 Fingerprint=", stdout);
  for (unsigned i = 0; i < n; i++)
    printf("%s%02X", i ? ":" : "", digest[i]);
  putchar('\n');
}

static bool random_hex(char *out, unsigned bytes) {
  unsigned char buffer[32];
  if (bytes > sizeof(buffer) || RAND_bytes(buffer, bytes) != 1)
    return false;
  for (unsigned i = 0; i < bytes; i++)
    sprintf(out + i * 2, "%02x", buffer[i]);
  return true;
}

static bool extension(X509 *x, int nid, const char *value) {
  X509V3_CTX ctx;
  X509V3_set_ctx(&ctx, x, x, NULL, NULL, 0);
  X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char *)value);
  bool ok = ext && X509_add_ext(x, ext, -1) == 1;
  X509_EXTENSION_free(ext);
  return ok;
}

static char *new_identity(const char *dir, const tc_config *c) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
  EVP_PKEY *key = NULL;
  X509 *x = X509_new();
  BIO *pem = NULL;
  char *result = NULL, cn[64], san[64];
  unsigned char serial[16];
  BIGNUM *bn = NULL;
  if (!ctx || !x || EVP_PKEY_keygen_init(ctx) <= 0 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0 ||
      EVP_PKEY_keygen(ctx, &key) <= 0 ||
      RAND_bytes(serial, sizeof(serial)) != 1)
    goto done;
  bn = BN_bin2bn(serial, sizeof(serial), NULL);
  if (!bn || !BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) ||
      !X509_set_version(x, 2) || !X509_set_pubkey(x, key) ||
      !X509_gmtime_adj(X509_getm_notBefore(x), -60) ||
      !X509_gmtime_adj(X509_getm_notAfter(x), 365L * 86400))
    goto done;
  snprintf(cn, sizeof(cn), "qlinq-%s", c->id);
  snprintf(san, sizeof(san), "IP:%s", c->endpoint);
  X509_NAME *name = X509_get_subject_name(x);
  if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)cn,
                                  -1, -1, 0) ||
      !X509_set_issuer_name(x, name) ||
      !extension(x, NID_subject_alt_name, san) ||
      !extension(x, NID_basic_constraints, "critical,CA:TRUE") ||
      !extension(x, NID_key_usage, "critical,digitalSignature,keyCertSign") ||
      !extension(x, NID_ext_key_usage, "serverAuth,clientAuth") ||
      !X509_sign(x, key, EVP_sha256()))
    goto done;
  FILE *f = new_file(dir, "identity.key");
  if (!f)
    goto done;
  bool written = PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL) == 1;
  if (!finish(f) || !written)
    goto done;
  f = new_file(dir, "identity.crt");
  if (!f)
    goto done;
  written = PEM_write_X509(f, x) == 1;
  if (!finish(f) || !written)
    goto done;
  pem = BIO_new(BIO_s_mem());
  if (pem && PEM_write_bio_X509(pem, x) == 1) {
    char *data;
    long size = BIO_get_mem_data(pem, &data);
    result = strndup(data, size);
  }
done:
  BIO_free(pem);
  BN_free(bn);
  X509_free(x);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
  return result;
}

int tc_init(const tc_args *a, const char *dir) {
  tc_config c = {.port = 8888, .mtu = 1400, .queue_ms = 100};
  tj_doc *invite = NULL;
  X509 *peer = NULL, *own = NULL;
  char *own_pem = NULL;
  const char *peer_pem = NULL;
  bool created = false;
  int result = 1;
  if (a->invite) {
    invite = calloc(1, sizeof(*invite));
    uint64_t schema;
    if (!invite || !tj_load(invite, a->invite) ||
        !tj_u64(tj_get(invite, &invite->nodes[0], "schema"), &schema) ||
        schema != 1 || !tj_string(invite, &invite->nodes[0], "kind") ||
        strcmp(tj_string(invite, &invite->nodes[0], "kind"), "qlinq-invite") ||
        !tc_decode(invite, tj_get(invite, &invite->nodes[0], "config"), &c) ||
        strcmp(c.role, "listen")) {
      tc_error("invalid invitation");
      goto done;
    }
    peer_pem = tj_string(invite, &invite->nodes[0], "certificate");
    peer = parse_cert(peer_pem);
    if (!peer) {
      tc_error("invalid or expired listener certificate");
      goto done;
    }
    strcpy(c.role, "connect");
    char swap[16];
    strcpy(swap, c.peer_ip);
    strcpy(c.peer_ip, c.local_ip);
    strcpy(c.local_ip, swap);
  } else {
    uint16_t port = 8888;
    if (!cli_parse_endpoint(a->listen, c.endpoint, sizeof(c.endpoint), &port,
                            NULL) ||
        !random_hex(c.id, 16) || !random_hex(c.token, 32)) {
      tc_error("invalid listener address or random generator failure");
      goto done;
    }
    c.port = port;
    strcpy(c.role, "listen");
    strcpy(c.mode, "fixedrate");
    if (!copy_string(c.local_ip, sizeof(c.local_ip), a->local_ip) ||
        !copy_string(c.peer_ip, sizeof(c.peer_ip), a->peer_ip))
      goto invalid;
  }
  if (a->interface) {
    if (!copy_string(c.interface, sizeof(c.interface), a->interface))
      goto invalid;
  } else {
    unsigned char digest[32];
    unsigned length;
    if (!EVP_Digest(a->name, strlen(a->name), digest, &length, EVP_sha256(),
                    NULL))
      goto invalid;
    strcpy(c.interface, "ql");
    for (unsigned i = 0; i < 5; i++)
      sprintf(c.interface + 2 + i * 2, "%02x", digest[i]);
  }
  if (a->tls_group_policy &&
      !qlinq_tls_group_policy_parse(a->tls_group_policy, &c.tls_group_policy))
    goto invalid;
  if (!copy_string(c.run_as, sizeof(c.run_as), a->run_as))
    goto invalid;
  tun_policy_init(&c.policy);
  c.policy.media_detection = a->media_detection;
  c.uplink_count = a->uplink_count;
  c.route_count = a->route_count;
  for (unsigned i = 0; i < c.uplink_count; i++)
    if (!copy_string(c.uplinks[i], sizeof(c.uplinks[i]), a->uplinks[i]))
      goto invalid;
  for (unsigned i = 0; i < c.route_count; i++)
    if (!copy_string(c.routes[i], sizeof(c.routes[i]), a->routes[i]))
      goto invalid;
  if (!tc_validate(&c))
    goto done;
  if (mkdir(dir, 0700)) {
    tc_error("cannot create profile (already exists or inaccessible)");
    goto done;
  }
  created = true;
  own_pem = new_identity(dir, &c);
  if (!own_pem)
    goto io_failure;
  FILE *f = new_file(dir, "config.json");
  if (!f)
    goto io_failure;
  tc_write(f, &c, false);
  if (!finish(f))
    goto io_failure;
  if (peer_pem) {
    f = new_file(dir, "peer.crt");
    if (!f)
      goto io_failure;
    fputs(peer_pem, f);
    if (!finish(f))
      goto io_failure;
  }
  f = new_file(dir, peer_pem ? "peer.json" : "invite.json");
  if (!f)
    goto io_failure;
  if (peer_pem) {
    fprintf(f, "{\"schema\":1,\"kind\":\"qlinq-peer\",\"id\":\"%s\",", c.id);
  } else {
    fputs("{\"schema\":1,\"kind\":\"qlinq-invite\",\"config\":", f);
    tc_write(f, &c, false);
    fputc(',', f);
  }
  fputs("\"certificate\":", f);
  tj_quote(f, own_pem);
  fputs("}\n", f);
  if (!finish(f))
    goto io_failure;
  printf("Created %s. %s %s/%s to the %s.\n", a->name,
         peer_pem ? "Send" : "Securely transfer", dir,
         peer_pem ? "peer.json" : "invite.json",
         peer_pem ? "listener" : "client");
  if (!peer_pem)
    puts("The invitation contains a secret; private identity keys stay on this "
         "machine.");
  if (peer) {
    fputs("Listener ", stdout);
    fingerprint(peer);
  }
  own = parse_cert(own_pem);
  if (own) {
    fputs("Local ", stdout);
    fingerprint(own);
  }
  result = 0;
  goto done;
invalid:
  tc_error("invalid configuration argument");
  goto done;
io_failure:
  tc_error("failed to create identity/profile: %s", strerror(errno));
done:
  if (created && result) {
    const char *files[] = {"identity.key", "identity.crt", "config.json",
                           "peer.crt",     "peer.json",    "invite.json"};
    char path[PATH_MAX];
    for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); i++)
      if (tc_path(path, dir, files[i]))
        unlink(path);
    rmdir(dir);
  }
  X509_free(own);
  X509_free(peer);
  free(own_pem);
  free(invite);
  return result;
}

int tc_pair(const tc_args *a, const char *dir, const tc_config *c) {
  tj_doc *d = calloc(1, sizeof(*d));
  X509 *x = NULL;
  int result = 1;
  uint64_t schema;
  if (strcmp(c->role, "listen") || !d || !tj_load(d, a->identity) ||
      !tj_u64(tj_get(d, &d->nodes[0], "schema"), &schema) || schema != 1 ||
      !tj_string(d, &d->nodes[0], "kind") ||
      strcmp(tj_string(d, &d->nodes[0], "kind"), "qlinq-peer") ||
      !tj_string(d, &d->nodes[0], "id") ||
      strcmp(tj_string(d, &d->nodes[0], "id"), c->id)) {
    tc_error("peer identity does not belong to this listener invitation");
    goto done;
  }
  const char *cert = tj_string(d, &d->nodes[0], "certificate");
  x = parse_cert(cert);
  if (!x) {
    tc_error("invalid or expired peer certificate");
    goto done;
  }
  FILE *f = new_file(dir, "peer.crt");
  if (!f) {
    char path[PATH_MAX];
    tc_path(path, dir, "peer.crt");
    BIO *b = open_regular_bio(path, false, NULL);
    X509 *old = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    if (old && X509_cmp(old, x) == 0) {
      puts("This peer is already paired.");
      result = 0;
    } else
      tc_error(
          "a different peer is already paired or peer.crt cannot be created");
    X509_free(old);
    BIO_free(b);
    goto done;
  }
  fputs(cert, f);
  if (!finish(f)) {
    tc_error("failed writing peer.crt");
    goto done;
  }
  puts("Paired. Verify this fingerprint with the client over your trusted "
       "channel:");
  fingerprint(x);
  result = 0;
done:
  X509_free(x);
  free(d);
  return result;
}

unsigned tc_addresses(const tc_config *c, int family,
                      char addresses[4][INET6_ADDRSTRLEN], bool found[4]) {
  struct ifaddrs *list;
  memset(found, 0, 4 * sizeof(bool));
  unsigned count = 0;
  if (getifaddrs(&list))
    return 0;
  for (unsigned i = 0; i < c->uplink_count; i++) {
    for (struct ifaddrs *p = list; p; p = p->ifa_next) {
      if (!p->ifa_addr || p->ifa_addr->sa_family != family ||
          !(p->ifa_flags & IFF_UP) || strcmp(p->ifa_name, c->uplinks[i]))
        continue;
      const void *addr;
      if (family == AF_INET6) {
        const struct in6_addr *v6 =
            &((const struct sockaddr_in6 *)p->ifa_addr)->sin6_addr;
        if (IN6_IS_ADDR_LINKLOCAL(v6))
          continue;
        addr = v6;
      } else {
        addr = &((const struct sockaddr_in *)p->ifa_addr)->sin_addr;
      }
      if (inet_ntop(family, addr, addresses[count], sizeof(addresses[count]))) {
        count++;
        found[i] = true;
        break;
      }
    }
  }
  freeifaddrs(list);
  return count;
}

static int no_password(char *buffer, int size, int rwflag, void *ctx) {
  (void)buffer;
  (void)size;
  (void)rwflag;
  (void)ctx;
  return 0;
}

static bool route_check(const tc_config *c) {
  int pipes[2];
  if (pipe(pipes))
    return false;
  pid_t pid = fork();
  if (pid < 0) {
    close(pipes[0]);
    close(pipes[1]);
    return false;
  }
  if (!pid) {
    close(pipes[0]);
    if (dup2(pipes[1], STDOUT_FILENO) < 0 || dup2(pipes[1], STDERR_FILENO) < 0)
      _exit(127);
    if (pipes[1] > STDERR_FILENO)
      close(pipes[1]);
    execlp("ip", "ip", "-j", "route", "get", c->endpoint, (char *)NULL);
    _exit(127);
  }
  close(pipes[1]);
  char buffer[4096];
  size_t used = 0;
  int status = 0;
  uint64_t until = tc_now_ms() + 2000;
  while (used < sizeof(buffer) - 1 && tc_now_ms() < until) {
    struct pollfd p = {.fd = pipes[0], .events = POLLIN};
    if (poll(&p, 1, 100) > 0) {
      ssize_t n = read(pipes[0], buffer + used, sizeof(buffer) - 1 - used);
      if (n <= 0)
        break;
      used += n;
    }
  }
  close(pipes[0]);
  pid_t waited = waitpid(pid, &status, WNOHANG);
  if (waited != pid) {
    /* bounded wait even when an external ip executable misbehaves */
    for (unsigned i = 0; i < 20; i++) {
      waited = waitpid(pid, &status, WNOHANG);
      if (waited == pid)
        goto collected;
      if (waited < 0 && errno != EINTR)
        return false;
      usleep(10000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return false;
  }
collected:
  buffer[used] = 0;
  tj_doc *d = calloc(1, sizeof(*d));
  bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0 && d &&
            tj_parse(d, buffer) && d->nodes[0].type == TJ_ARRAY &&
            d->nodes[0].child >= 0;
  if (ok) {
    const char *dev = tj_string(d, &d->nodes[d->nodes[0].child], "dev");
    ok = dev && strcmp(dev, c->interface);
  }
  free(d);
  return ok;
}

void tc_check(const char *dir, const tc_config *c, bool mock, bool running,
              tc_report *r) {
  memset(r, 0, sizeof(*r));
#define ERROR(...)                                                             \
  do {                                                                         \
    if (r->error_count < 32)                                                   \
      snprintf(r->errors[r->error_count++], 192, __VA_ARGS__);                 \
  } while (0)
#define WARN(...)                                                              \
  do {                                                                         \
    if (r->warning_count < 8)                                                  \
      snprintf(r->warnings[r->warning_count++], 192, __VA_ARGS__);             \
  } while (0)
  char path[PATH_MAX];
  X509 *identity = NULL;
  const char *names[] = {"identity.crt", "peer.crt"};
  for (unsigned i = 0; i < 2; i++) {
    tc_path(path, dir, names[i]);
    BIO *b = open_regular_bio(path, false, NULL);
    X509 *x = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!x || X509_cmp_current_time(X509_get0_notAfter(x)) != 1 ||
        X509_cmp_current_time(X509_get0_notBefore(x)) != -1)
      ERROR("missing, invalid or expired %s; complete init/pair first",
            names[i]);
    if (i == 0)
      identity = x;
    else
      X509_free(x);
  }
  tc_path(path, dir, "identity.key");
  bool key_mode_ok = false;
  BIO *b = open_regular_bio(path, true, &key_mode_ok);
  if (!key_mode_ok)
    ERROR("identity.key must be a regular private file (mode 600)");
  EVP_PKEY *key =
      b ? PEM_read_bio_PrivateKey(b, NULL, no_password, NULL) : NULL;
  if (!key || !identity || X509_check_private_key(identity, key) != 1)
    ERROR(
        "identity certificate and private key are unreadable or do not match");
  BIO_free(b);
  EVP_PKEY_free(key);
  X509_free(identity);
  if (mock) {
    if (c->policy.enabled) {
      bool have_loopback = false;
      for (unsigned i = 0; i < c->uplink_count; i++)
        have_loopback |= strcmp(c->uplinks[i], "lo") == 0;
      if (!have_loopback)
        ERROR("mock routing policy requires lo in the configured uplinks");
    }
    return;
  }
  if (geteuid())
    ERROR("real TUN setup requires root; use sudo");
  if (access("/dev/net/tun", F_OK))
    ERROR("/dev/net/tun missing; enable the Linux tun driver");
  struct passwd *account = getpwnam(c->run_as);
  if (!account || account->pw_uid == 0)
    ERROR("run_as must name an existing unprivileged account");
  char addresses[4][INET6_ADDRSTRLEN];
  bool found[4];
  unsigned count = tc_addresses(c, AF_INET, addresses, found);
  if (!count)
    ERROR("no selected uplink has an active IPv4 address");
  for (unsigned i = 0; i < c->uplink_count; i++)
    if (!found[i])
      WARN("unavailable uplink: %s", c->uplinks[i]);
  if (!running && if_nametoindex(c->interface))
    ERROR("tunnel interface already exists; refusing to modify it");
  for (unsigned i = 0; i < count; i++) {
    uint32_t address;
    if (!ipv4(addresses[i], &address)) {
      ERROR("invalid uplink IPv4 address");
      continue;
    }
    for (unsigned j = 0; j < c->route_count; j++) {
      uint32_t ip, mask;
      if (cli_parse_ipv4_cidr(c->routes[j], &ip, &mask) &&
          (address & mask) == ip)
        ERROR("route %s overlaps an uplink address", c->routes[j]);
    }
  }
  if (!strcmp(c->role, "connect") && !route_check(c))
    ERROR("no route to transport endpoint, or endpoint routes into the tunnel");
#undef ERROR
#undef WARN
}
