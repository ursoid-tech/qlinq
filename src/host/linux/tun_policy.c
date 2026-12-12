#include "tun_policy.h"
#include "cli_parse.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool set_err(char *err, size_t err_size, const char *fmt, ...) {
  if (err && err_size > 0) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
  }
  return false;
}

static bool policy_name_ok(const char *s) {
  if (!s || !*s || strlen(s) >= TUN_POLICY_NAME_MAX ||
      !isalnum((unsigned char)*s))
    return false;
  for (; *s; s++) {
    if (!isalnum((unsigned char)*s) && !strchr("_.-", *s))
      return false;
  }
  return true;
}

void tun_policy_init(tun_policy_t *policy) {
  if (!policy)
    return;
  memset(policy, 0, sizeof(*policy));
  strcpy(policy->scheduler, "default");
  policy->default_class_index = -1;
  policy->fragment_class_index = -1;
  policy->fragment_action = TUN_POLICY_ACTION_DROP;
  policy->generation = 1U;
}

static bool cidr_host_bits_zero(const uint8_t *addr, size_t addr_bytes,
                                uint8_t prefix_len) {
  size_t full_bytes = prefix_len / 8U;
  uint8_t rem_bits = prefix_len % 8U;
  if (full_bytes < addr_bytes && rem_bits > 0) {
    uint8_t mask = (uint8_t)(0xffU << (8U - rem_bits));
    if ((addr[full_bytes] & ~mask) != 0)
      return false;
    full_bytes++;
  }
  for (size_t i = full_bytes; i < addr_bytes; i++) {
    if (addr[i] != 0)
      return false;
  }
  return true;
}

static bool cidr_match(const tun_policy_cidr_t *cidr, uint8_t family,
                       const uint8_t *ip) {
  if (cidr->family != family)
    return false;
  size_t addr_bytes = (family == 4) ? 4U : 16U;
  if (cidr->prefix_len > addr_bytes * 8U)
    return false;
  size_t full_bytes = cidr->prefix_len / 8U;
  uint8_t rem_bits = cidr->prefix_len % 8U;
  if (full_bytes > 0 && memcmp(cidr->addr, ip, full_bytes) != 0)
    return false;
  if (rem_bits > 0) {
    uint8_t mask = (uint8_t)(0xffU << (8U - rem_bits));
    if ((cidr->addr[full_bytes] & mask) != (ip[full_bytes] & mask))
      return false;
  }
  return true;
}

bool tun_policy_parse_cidr(const char *text, tun_policy_cidr_t *out) {
  if (!text || !out)
    return false;
  memset(out, 0, sizeof(*out));
  char copy[128];
  if (strlen(text) >= sizeof(copy))
    return false;
  strcpy(copy, text);
  char *slash = strchr(copy, '/');
  if (!slash || strchr(slash + 1, '/'))
    return false;
  *slash++ = 0;
  uint64_t prefix = 0;
  if (strchr(copy, ':')) {
    if (!cli_parse_u64(slash, 128, &prefix) ||
        inet_pton(AF_INET6, copy, out->addr) != 1 ||
        !cidr_host_bits_zero(out->addr, 16, (uint8_t)prefix))
      return false;
    out->family = 6;
    out->prefix_len = (uint8_t)prefix;
    return true;
  }
  if (!cli_parse_u64(slash, 32, &prefix) ||
      inet_pton(AF_INET, copy, out->addr) != 1 ||
      !cidr_host_bits_zero(out->addr, 4, (uint8_t)prefix))
    return false;
  out->family = 4;
  out->prefix_len = (uint8_t)prefix;
  return true;
}

bool tun_policy_parse_proto(const char *text, uint8_t *proto_out,
                            uint8_t *family_hint_out) {
  if (!text || !*text || !proto_out)
    return false;
  if (family_hint_out)
    *family_hint_out = 0;
  if (strcmp(text, "tcp") == 0) {
    *proto_out = 6;
    return true;
  }
  if (strcmp(text, "udp") == 0) {
    *proto_out = 17;
    return true;
  }
  if (strcmp(text, "icmp") == 0) {
    *proto_out = 1;
    if (family_hint_out)
      *family_hint_out = 4;
    return true;
  }
  if (strcmp(text, "icmpv6") == 0) {
    *proto_out = 58;
    if (family_hint_out)
      *family_hint_out = 6;
    return true;
  }
  uint64_t v = 0;
  if (!cli_parse_u64(text, 255, &v) || v == 0)
    return false;
  *proto_out = (uint8_t)v;
  if (v == 1 && family_hint_out)
    *family_hint_out = 4;
  else if (v == 58 && family_hint_out)
    *family_hint_out = 6;
  return true;
}

bool tun_policy_parse_port_range(const char *text,
                                 tun_policy_port_range_t *out) {
  if (!text || !*text || !out)
    return false;
  memset(out, 0, sizeof(*out));
  char copy[64];
  if (strlen(text) >= sizeof(copy))
    return false;
  strcpy(copy, text);
  char *dash = strchr(copy, '-');
  uint64_t low = 0, high = 0;
  if (dash) {
    if (strchr(dash + 1, '-'))
      return false;
    *dash++ = 0;
    if (!cli_parse_u64(copy, 65535, &low) ||
        !cli_parse_u64(dash, 65535, &high) || low > high)
      return false;
  } else {
    if (!cli_parse_u64(copy, 65535, &low))
      return false;
    high = low;
  }
  out->enabled = true;
  out->low = (uint16_t)low;
  out->high = (uint16_t)high;
  return true;
}

static int find_class_index(const tun_policy_t *policy, const char *name) {
  if (!name || !*name)
    return -1;
  for (size_t i = 0; i < policy->class_count; i++) {
    if (strcmp(policy->classes[i].name, name) == 0)
      return (int)i;
  }
  return -1;
}

static bool validate_rule_cidr(const tun_policy_cidr_t *cidr, const char *field,
                               uint32_t pref, uint8_t *inferred_family,
                               char *err, size_t err_size) {
  if (cidr->family != 4 && cidr->family != 6)
    return set_err(err, err_size, "invalid %s CIDR in rule %u", field, pref);
  if (cidr->prefix_len > (cidr->family == 4 ? 32U : 128U) ||
      !cidr_host_bits_zero(cidr->addr, cidr->family == 4 ? 4U : 16U,
                           cidr->prefix_len))
    return set_err(err, err_size, "non-canonical %s CIDR in rule %u", field,
                   pref);
  if (*inferred_family != 0 && *inferred_family != cidr->family)
    return set_err(err, err_size, "%s family mismatch in rule %u", field, pref);
  *inferred_family = cidr->family;
  return true;
}

bool tun_policy_resolve(tun_policy_t *policy, const char uplinks[][16],
                        size_t uplink_count, char *err, size_t err_size) {
  if (!policy)
    return set_err(err, err_size, "null policy");
  if (uplink_count > QLINQ_MAX_PATHS)
    return set_err(err, err_size, "too many uplinks");
  if (!policy->scheduler[0])
    strcpy(policy->scheduler, "default");
  if (strcmp(policy->scheduler, "default") != 0)
    return set_err(err, err_size, "unsupported scheduler: %s",
                   policy->scheduler);
  uint32_t all_uplinks_mask = uplink_count > 0 ? ((1U << uplink_count) - 1U)
                                               : ((1U << QLINQ_MAX_PATHS) - 1U);
  if (!policy->enabled) {
    if (policy->generation == 0)
      policy->generation = 1U;
    return true;
  }
  if (policy->class_count == 0 || policy->class_count > TUN_POLICY_MAX_CLASSES)
    return set_err(err, err_size, "policy requires 1..%u classes",
                   TUN_POLICY_MAX_CLASSES);
  if (policy->rule_count > TUN_POLICY_MAX_RULES)
    return set_err(err, err_size, "too many rules");
  for (size_t i = 0; i < policy->class_count; i++) {
    tun_policy_class_t *c = &policy->classes[i];
    if (!policy_name_ok(c->name) || strcmp(c->name, "drop") == 0)
      return set_err(err, err_size, "invalid class name: %s", c->name);
    for (size_t j = 0; j < i; j++) {
      if (strcmp(c->name, policy->classes[j].name) == 0)
        return set_err(err, err_size, "duplicate class name: %s", c->name);
    }
    if (!c->has_allowed_uplinks) {
      c->allowed_uplinks = all_uplinks_mask;
    } else {
      if (c->uplink_name_count > QLINQ_MAX_PATHS)
        return set_err(err, err_size, "too many allowed uplinks in class %s",
                       c->name);
      uint32_t mask = 0;
      for (size_t u = 0; u < c->uplink_name_count; u++) {
        const char *uname = c->uplink_names[u];
        if (!uname[0])
          return set_err(err, err_size, "empty uplink name in class %s",
                         c->name);
        for (size_t prev = 0; prev < u; prev++) {
          if (strcmp(uname, c->uplink_names[prev]) == 0)
            return set_err(err, err_size,
                           "duplicate allowed uplink %s in class %s", uname,
                           c->name);
        }
        bool found = false;
        for (size_t k = 0; k < uplink_count; k++) {
          if (strcmp(uname, uplinks[k]) == 0) {
            mask |= (1U << k);
            found = true;
            break;
          }
        }
        if (!found)
          return set_err(err, err_size, "unknown allowed uplink %s in class %s",
                         uname, c->name);
      }
      c->allowed_uplinks = mask;
    }
  }
  if (!policy->default_class[0])
    return set_err(err, err_size, "missing default_class");
  if (strcmp(policy->default_class, "drop") == 0) {
    policy->default_action = TUN_POLICY_ACTION_DROP;
    policy->default_class_index = -1;
  } else {
    int idx = find_class_index(policy, policy->default_class);
    if (idx < 0)
      return set_err(err, err_size, "unknown default_class: %s",
                     policy->default_class);
    policy->default_action = TUN_POLICY_ACTION_PASS;
    policy->default_class_index = idx;
  }
  if (!policy->has_fragment_class || !policy->fragment_class[0] ||
      strcmp(policy->fragment_class, "drop") == 0) {
    if (policy->has_fragment_class &&
        strcmp(policy->fragment_class, "drop") != 0)
      return set_err(err, err_size, "invalid fragment_class");
    policy->fragment_action = TUN_POLICY_ACTION_DROP;
    policy->fragment_class_index = -1;
  } else {
    int idx = find_class_index(policy, policy->fragment_class);
    if (idx < 0)
      return set_err(err, err_size, "unknown fragment_class: %s",
                     policy->fragment_class);
    policy->fragment_action = TUN_POLICY_ACTION_PASS;
    policy->fragment_class_index = idx;
  }
  for (size_t i = 0; i < policy->rule_count; i++) {
    tun_policy_rule_t *r = &policy->rules[i];
    if (r->pref == 0)
      return set_err(err, err_size, "rule pref must be > 0");
    for (size_t j = 0; j < i; j++) {
      if (policy->rules[j].pref == r->pref)
        return set_err(err, err_size, "duplicate rule pref %u", r->pref);
    }
    if (r->family != 0 && r->family != 4 && r->family != 6)
      return set_err(err, err_size, "invalid rule family %u", r->family);
    uint8_t inferred_family = r->family;
    if (r->has_src && !validate_rule_cidr(&r->src, "src", r->pref,
                                          &inferred_family, err, err_size))
      return false;
    if (r->has_dst && !validate_rule_cidr(&r->dst, "dst", r->pref,
                                          &inferred_family, err, err_size))
      return false;
    if (r->has_proto) {
      if (r->proto == 0)
        return set_err(err, err_size, "invalid proto 0 in rule %u", r->pref);
      if (r->proto == 1) {
        if (inferred_family == 6)
          return set_err(err, err_size, "ICMPv4 selector on IPv6 rule %u",
                         r->pref);
        inferred_family = 4;
      } else if (r->proto == 58) {
        if (inferred_family == 4)
          return set_err(err, err_size, "ICMPv6 selector on IPv4 rule %u",
                         r->pref);
        inferred_family = 6;
      }
    }
    r->family = inferred_family;
    if (r->sport.enabled || r->dport.enabled) {
      if (!r->has_proto || (r->proto != 6 && r->proto != 17))
        return set_err(err, err_size,
                       "port selector requires TCP or UDP in rule %u", r->pref);
      if (r->sport.enabled && r->sport.low > r->sport.high)
        return set_err(err, err_size, "invalid sport range in rule %u",
                       r->pref);
      if (r->dport.enabled && r->dport.low > r->dport.high)
        return set_err(err, err_size, "invalid dport range in rule %u",
                       r->pref);
    }
    if (r->has_dscp && r->dscp > 63)
      return set_err(err, err_size, "invalid DSCP %u in rule %u", r->dscp,
                     r->pref);
    if (r->action == TUN_POLICY_ACTION_DROP ||
        strcmp(r->class_name, "drop") == 0) {
      if (r->action == TUN_POLICY_ACTION_DROP && r->class_name[0] &&
          strcmp(r->class_name, "drop") != 0)
        return set_err(err, err_size, "conflicting drop action and class %s",
                       r->class_name);
      r->action = TUN_POLICY_ACTION_DROP;
      strcpy(r->class_name, "drop");
      r->class_index = -1;
    } else {
      int idx = find_class_index(policy, r->class_name);
      if (idx < 0)
        return set_err(err, err_size, "unknown class %s in rule %u",
                       r->class_name, r->pref);
      r->action = TUN_POLICY_ACTION_PASS;
      r->class_index = idx;
    }
  }
  /* sort rules by ascending pref */
  for (size_t i = 1; i < policy->rule_count; i++) {
    tun_policy_rule_t key = policy->rules[i];
    size_t j = i;
    while (j > 0 && policy->rules[j - 1].pref > key.pref) {
      policy->rules[j] = policy->rules[j - 1];
      j--;
    }
    policy->rules[j] = key;
  }
  if (policy->generation == 0)
    policy->generation = 1U;
  return true;
}

void tun_policy_bump_generation(tun_policy_t *policy,
                                tun_policy_cache_t *cache) {
  if (!policy)
    return;
  uint32_t next = policy->generation + 1U;
  if (next == 0) {
    /* generation wrapped; reset to 1 and flush cache to prevent stale alias */
    next = 1U;
    if (cache)
      tun_policy_cache_clear(cache);
  }
  policy->generation = next;
}

void tun_policy_cache_init(tun_policy_cache_t *cache, uint64_t ttl_ms) {
  if (!cache)
    return;
  memset(cache, 0, sizeof(*cache));
  cache->ttl_ms = ttl_ms ? ttl_ms : TUN_POLICY_CACHE_DEFAULT_TTL_MS;
}

void tun_policy_cache_clear(tun_policy_cache_t *cache) {
  if (!cache)
    return;
  memset(cache->entries, 0, sizeof(cache->entries));
  cache->clock = 0;
}

static uint16_t read_be16(const uint8_t *bytes) {
  return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static tun_policy_parse_status_t extract_l4(const uint8_t *l4, size_t size,
                                            tun_policy_packet_info_t *out) {
  if (!out->first_fragment)
    return TUN_POLICY_PARSE_OK;
  if (out->proto != 6 && out->proto != 17) {
    if (!out->is_fragment && size < 4 &&
        ((out->family == 4 && out->proto == 1) ||
         (out->family == 6 && out->proto == 58)))
      return TUN_POLICY_PARSE_MALFORMED;
    return TUN_POLICY_PARSE_OK;
  }
  if (out->is_fragment) {
    if (size < 4)
      return TUN_POLICY_PARSE_MALFORMED;
  } else if (out->proto == 6) {
    if (size < 20)
      return TUN_POLICY_PARSE_MALFORMED;
    size_t header_size = (size_t)(l4[12] >> 4) * 4U;
    if (header_size < 20 || header_size > size)
      return TUN_POLICY_PARSE_MALFORMED;
  } else {
    if (size < 8)
      return TUN_POLICY_PARSE_MALFORMED;
    size_t udp_len = read_be16(l4 + 4);
    if (udp_len < 8 || udp_len > size)
      return TUN_POLICY_PARSE_MALFORMED;
  }
  out->port_valid = true;
  out->sport = read_be16(l4);
  out->dport = read_be16(l4 + 2);
  return TUN_POLICY_PARSE_OK;
}

static tun_policy_parse_status_t extract_view(const tun_packet_view_t *ip,
                                              tun_policy_packet_info_t *out) {
  memset(out, 0, sizeof(*out));
  if (!ip || !ip->data || ip->header_size > ip->size ||
      (ip->version == 4 ? ip->header_size < 20
                        : ip->version != 6 || ip->header_size != 40))
    return TUN_POLICY_PARSE_MALFORMED;
  const uint8_t *bytes = ip->data;
  size_t size = ip->size, offset = ip->header_size;
  out->family = ip->version;
  out->first_fragment = true;
  if (ip->version == 4) {
    out->dscp = bytes[1] >> 2;
    out->proto = bytes[9];
    memcpy(out->src_ip, bytes + 12, 4);
    memcpy(out->dst_ip, bytes + 16, 4);
    uint16_t fragment = read_be16(bytes + 6);
    out->is_fragment = (fragment & 0x3fffU) != 0;
    out->first_fragment = (fragment & 0x1fffU) == 0;
  } else {
    out->dscp = (uint8_t)(((bytes[0] & 0x0fU) << 2) | (bytes[1] >> 6));
    memcpy(out->src_ip, bytes + 8, 16);
    memcpy(out->dst_ip, bytes + 24, 16);
    out->proto = bytes[6];
    for (unsigned ext = 0;; ext++) {
      uint8_t proto = out->proto;
      if (proto == 50 || proto == 135 || proto == 139 || proto == 140)
        return TUN_POLICY_PARSE_UNSUPPORTED_EXT;
      if (proto != 0 && proto != 43 && proto != 60 && proto != 44 &&
          proto != 51)
        break;
      if (ext == TUN_POLICY_MAX_IPV6_EXT_HEADERS)
        return TUN_POLICY_PARSE_UNSUPPORTED_EXT;
      size_t remaining = size - offset;
      if (remaining < 8)
        return TUN_POLICY_PARSE_MALFORMED;
      out->proto = bytes[offset];
      if (proto == 44) {
        uint16_t fragment = read_be16(bytes + offset + 2);
        out->is_fragment = (fragment & 0xfff9U) != 0;
        out->first_fragment = (fragment >> 3) == 0;
        offset += 8;
        /* All fragments use the explicit fragment action. Headers beyond this
         * boundary may be split across fragments of the same datagram. */
        if (out->is_fragment)
          break;
      } else {
        unsigned len = bytes[offset + 1];
        size_t ext_size = proto == 51 ? (len + 2U) * 4U : (len + 1U) * 8U;
        if (ext_size > remaining || (proto == 51 && ext_size < 12))
          return TUN_POLICY_PARSE_MALFORMED;
        offset += ext_size;
      }
    }
  }
  return extract_l4(bytes + offset, size - offset, out);
}

tun_policy_parse_status_t
tun_policy_extract_packet(const void *data, size_t size,
                          tun_policy_packet_info_t *out) {
  if (!out)
    return TUN_POLICY_PARSE_MALFORMED;
  tun_packet_view_t ip;
  if (!tun_packet_parse(data, size, size, &ip)) {
    memset(out, 0, sizeof(*out));
    return TUN_POLICY_PARSE_MALFORMED;
  }
  return extract_view(&ip, out);
}

static uint32_t hash_cache_key(const tun_policy_cache_key_t *key) {
  const uint8_t *bytes = (const uint8_t *)key;
  uint32_t h = 2166136261U;
  for (size_t i = 0; i < sizeof(*key); i++) {
    h ^= bytes[i];
    h *= 16777619U;
  }
  return h;
}

qlinq_route_policy_t tun_policy_class_route(const tun_policy_t *policy,
                                            int class_index) {
  if (!policy || class_index < 0 || (size_t)class_index >= policy->class_count)
    return (qlinq_route_policy_t){0};
  return (qlinq_route_policy_t){
      .enabled = true,
      .allowed_uplinks = policy->classes[class_index].allowed_uplinks,
      .tag = (uint64_t)class_index + 1U};
}

static tun_policy_decision_t make_class_decision(const tun_policy_t *policy,
                                                 int class_index,
                                                 uint32_t rule_pref) {
  const tun_policy_class_t *c = &policy->classes[class_index];
  return (tun_policy_decision_t){
      .action = TUN_POLICY_ACTION_PASS,
      .drop_reason = TUN_POLICY_DROP_NONE,
      .class_index = class_index,
      .priority = c->priority,
      .route_policy = tun_policy_class_route(policy, class_index),
      .matched_rule_pref = rule_pref,
      .from_cache = false};
}

static bool rule_matches(const tun_policy_rule_t *r,
                         const tun_policy_packet_info_t *info) {
  if (r->family != 0 && r->family != info->family)
    return false;
  if (r->has_proto && r->proto != info->proto)
    return false;
  if (r->has_dscp && r->dscp != info->dscp)
    return false;
  if (r->has_src && !cidr_match(&r->src, info->family, info->src_ip))
    return false;
  if (r->has_dst && !cidr_match(&r->dst, info->family, info->dst_ip))
    return false;
  if (r->sport.enabled) {
    if (!info->port_valid || info->sport < r->sport.low ||
        info->sport > r->sport.high)
      return false;
  }
  if (r->dport.enabled) {
    if (!info->port_valid || info->dport < r->dport.low ||
        info->dport > r->dport.high)
      return false;
  }
  return true;
}

static const tun_policy_decision_t unclassified = {
    .action = TUN_POLICY_ACTION_PASS, .class_index = -1, .priority = 1};
static const tun_policy_decision_t malformed = {
    .action = TUN_POLICY_ACTION_DROP,
    .drop_reason = TUN_POLICY_DROP_MALFORMED,
    .class_index = -1};

tun_policy_decision_t
tun_policy_classify_info(const tun_policy_t *policy, tun_policy_cache_t *cache,
                         const tun_policy_packet_info_t *info,
                         uint64_t now_ms) {
  if (!policy || !policy->enabled)
    return unclassified;
  if (!info)
    return malformed;
  if (info->is_fragment) {
    if (policy->fragment_action == TUN_POLICY_ACTION_PASS &&
        policy->fragment_class_index >= 0)
      return make_class_decision(policy, policy->fragment_class_index, 0);
    return (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                   .drop_reason = TUN_POLICY_DROP_FRAGMENT,
                                   .class_index = -1};
  }
  tun_policy_cache_key_t key = {0};
  key.family = info->family;
  key.proto = info->proto;
  key.dscp = info->dscp;
  key.flags =
      (uint8_t)((info->port_valid ? 1U : 0U) | (info->is_fragment ? 2U : 0U));
  key.sport = info->port_valid ? info->sport : 0;
  key.dport = info->port_valid ? info->dport : 0;
  memcpy(key.src_ip, info->src_ip, sizeof(key.src_ip));
  memcpy(key.dst_ip, info->dst_ip, sizeof(key.dst_ip));
  key.policy_generation = policy->generation;

  uint32_t set_idx = 0;
  if (cache) {
    set_idx = hash_cache_key(&key) % TUN_POLICY_CACHE_SETS;
    for (size_t w = 0; w < TUN_POLICY_CACHE_WAYS; w++) {
      tun_policy_cache_entry_t *e = &cache->entries[set_idx][w];
      if (!e->valid)
        continue;
      if (cache->ttl_ms > 0 && now_ms > e->last_hit_ms &&
          now_ms - e->last_hit_ms > cache->ttl_ms) {
        e->valid = false;
        cache->expirations++;
        continue;
      }
      if (memcmp(&e->key, &key, sizeof(key)) == 0) {
        e->last_hit_ms = now_ms;
        e->lru_clock = ++cache->clock;
        cache->hits++;
        tun_policy_decision_t hit = e->decision;
        hit.from_cache = true;
        return hit;
      }
      cache->collisions++;
    }
    cache->misses++;
  }

  tun_policy_decision_t decision = {0};
  {
    bool matched = false;
    for (size_t i = 0; i < policy->rule_count; i++) {
      const tun_policy_rule_t *r = &policy->rules[i];
      if (rule_matches(r, info)) {
        matched = true;
        if (r->action == TUN_POLICY_ACTION_PASS && r->class_index >= 0) {
          decision = make_class_decision(policy, r->class_index, r->pref);
        } else {
          decision =
              (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                      .drop_reason = TUN_POLICY_DROP_RULE,
                                      .class_index = -1,
                                      .matched_rule_pref = r->pref};
        }
        break;
      }
    }
    if (!matched) {
      if (policy->default_action == TUN_POLICY_ACTION_PASS &&
          policy->default_class_index >= 0) {
        decision = make_class_decision(policy, policy->default_class_index, 0);
      } else {
        decision =
            (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                    .drop_reason = TUN_POLICY_DROP_DEFAULT,
                                    .class_index = -1};
      }
    }
  }

  if (cache) {
    size_t target_way = 0;
    bool found_free = false;
    uint64_t oldest_clock = UINT64_MAX;
    for (size_t w = 0; w < TUN_POLICY_CACHE_WAYS; w++) {
      tun_policy_cache_entry_t *e = &cache->entries[set_idx][w];
      if (!e->valid) {
        target_way = w;
        found_free = true;
        break;
      }
      if (e->lru_clock < oldest_clock) {
        oldest_clock = e->lru_clock;
        target_way = w;
      }
    }
    if (!found_free)
      cache->evictions++;
    tun_policy_cache_entry_t *slot = &cache->entries[set_idx][target_way];
    slot->valid = true;
    slot->key = key;
    slot->decision = decision;
    slot->last_hit_ms = now_ms;
    slot->lru_clock = ++cache->clock;
  }
  return decision;
}

tun_policy_decision_t tun_policy_classify_view(const tun_policy_t *policy,
                                               tun_policy_cache_t *cache,
                                               const tun_packet_view_t *ip,
                                               uint64_t now_ms) {
  /* ordinary TUN path validates the IP envelope; unclassified profiles carry
   * any supported IP packet */
  if (!policy || !policy->enabled)
    return unclassified;
  tun_policy_packet_info_t info;
  tun_policy_parse_status_t st = extract_view(ip, &info);
  if (st == TUN_POLICY_PARSE_MALFORMED)
    return malformed;
  if (st == TUN_POLICY_PARSE_UNSUPPORTED_EXT) {
    return (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                   .drop_reason =
                                       TUN_POLICY_DROP_UNSUPPORTED_EXT,
                                   .class_index = -1};
  }
  return tun_policy_classify_info(policy, cache, &info, now_ms);
}

tun_policy_decision_t tun_policy_classify_packet(const tun_policy_t *policy,
                                                 tun_policy_cache_t *cache,
                                                 const void *data, size_t size,
                                                 uint64_t now_ms) {
  if (!policy || !policy->enabled)
    return unclassified;
  tun_packet_view_t ip;
  if (!tun_packet_parse(data, size, size, &ip))
    return malformed;
  return tun_policy_classify_view(policy, cache, &ip, now_ms);
}
