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

static bool resolve_pass_class(const tun_policy_t *policy, const char *name,
                               tun_policy_action_t *action_out,
                               int *index_out) {
  int idx = find_class_index(policy, name);
  if (idx < 0)
    return false;
  *action_out = TUN_POLICY_ACTION_PASS;
  *index_out = idx;
  return true;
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
  } else if (!resolve_pass_class(policy, policy->default_class,
                                 &policy->default_action,
                                 &policy->default_class_index)) {
    return set_err(err, err_size, "unknown default_class: %s",
                   policy->default_class);
  }
  if (!policy->has_fragment_class || !policy->fragment_class[0] ||
      strcmp(policy->fragment_class, "drop") == 0) {
    if (policy->has_fragment_class &&
        strcmp(policy->fragment_class, "drop") != 0)
      return set_err(err, err_size, "invalid fragment_class");
    policy->fragment_action = TUN_POLICY_ACTION_DROP;
    policy->fragment_class_index = -1;
  } else if (!resolve_pass_class(policy, policy->fragment_class,
                                 &policy->fragment_action,
                                 &policy->fragment_class_index)) {
    return set_err(err, err_size, "unknown fragment_class: %s",
                   policy->fragment_class);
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
    } else if (!resolve_pass_class(policy, r->class_name, &r->action,
                                   &r->class_index)) {
      return set_err(err, err_size, "unknown class %s in rule %u",
                     r->class_name, r->pref);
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

/* static RTP payload types have assigned media kinds; dynamic types (including
 * WebRTC) need flow timing or DSCP because their mapping is negotiated */
static void extract_rtp_hint(const uint8_t *p, size_t len,
                             tun_policy_packet_info_t *out) {
  if (len < 12 || (p[0] >> 6) != 2 || (p[1] >= 192 && p[1] <= 223))
    return;
  size_t header = 12U + 4U * (p[0] & 15U);
  if (p[0] & 0x10U) {
    if (header + 4U > len)
      return;
    header += 4U + 4U * read_be16(p + header + 2U);
  }
  if (header >= len ||
      ((p[0] & 0x20U) && (p[len - 1] == 0 || p[len - 1] >= len - header)))
    return;
  unsigned type = p[1] & 0x7fU;
  if (type == 0 || (type >= 3 && type <= 18))
    out->rtp_class = TUN_MEDIA_VOICE;
  else if (type == 25 || type == 26 || type == 28 || (type >= 31 && type <= 34))
    out->rtp_class = TUN_MEDIA_VIDEO;
  else
    return;
  out->rtp_ssrc = ((uint32_t)read_be16(p + 8U) << 16) | read_be16(p + 10U);
  out->rtp_sequence = read_be16(p + 2U);
}

static tun_policy_parse_status_t extract_l4(const uint8_t *l4, size_t size,
                                            bool media,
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
    if (media) {
      out->udp_payload_len = (uint16_t)(udp_len - 8U);
      extract_rtp_hint(l4 + 8, out->udp_payload_len, out);
    }
  }
  out->port_valid = true;
  out->sport = read_be16(l4);
  out->dport = read_be16(l4 + 2);
  return TUN_POLICY_PARSE_OK;
}

static tun_policy_parse_status_t extract_view(const tun_packet_view_t *ip,
                                              bool media,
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
  return extract_l4(bytes + offset, size - offset, media, out);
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
  return extract_view(&ip, true, out);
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

static tun_policy_decision_t
classify_static(const tun_policy_t *policy,
                const tun_policy_packet_info_t *info) {
  if (!policy->enabled)
    return unclassified;
  for (size_t i = 0; i < policy->rule_count; i++) {
    const tun_policy_rule_t *rule = &policy->rules[i];
    if (!rule_matches(rule, info))
      continue;
    if (rule->action == TUN_POLICY_ACTION_PASS && rule->class_index >= 0)
      return make_class_decision(policy, rule->class_index, rule->pref);
    return (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                   .drop_reason = TUN_POLICY_DROP_RULE,
                                   .class_index = -1,
                                   .matched_rule_pref = rule->pref};
  }
  if (policy->default_action == TUN_POLICY_ACTION_PASS &&
      policy->default_class_index >= 0)
    return make_class_decision(policy, policy->default_class_index, 0);
  return (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                 .drop_reason = TUN_POLICY_DROP_DEFAULT,
                                 .class_index = -1};
}

#define TUN_MEDIA_VIDEO_MIN_BYTES 600U
#define TUN_MEDIA_VIDEO_MAX_BYTES 1400U
#define TUN_MEDIA_MAX_BURST_PACKETS 40U

static bool is_video_size(uint16_t size) {
  return size >= TUN_MEDIA_VIDEO_MIN_BYTES && size <= TUN_MEDIA_VIDEO_MAX_BYTES;
}

/* a 14-36 ms gap after a 2-40 packet burst marks the next frame;
 * boost only after accumulated bytes exceed 3x the recent mean */
static bool observe_burst(tun_media_flow_t *flow, uint64_t gap_us,
                          uint16_t size, bool *spike) {
  bool frame_start = false;
  if (flow->burst_packets && gap_us < 3000) {
    if (flow->burst_packets < UINT8_MAX)
      flow->burst_packets++;
    if (size > flow->burst_peak)
      flow->burst_peak = size;
  } else {
    frame_start = gap_us >= 14000 && gap_us <= 36000 &&
                  flow->burst_packets >= 2 &&
                  flow->burst_packets <= TUN_MEDIA_MAX_BURST_PACKETS &&
                  is_video_size(flow->burst_peak);
    if (frame_start) {
      flow->burst_ewma_bytes =
          flow->baseline_frames
              ? (3U * flow->burst_ewma_bytes + flow->burst_bytes) / 4U
              : flow->burst_bytes;
      if (flow->baseline_frames < 3)
        flow->baseline_frames++;
    } else {
      flow->baseline_frames = 0;
    }
    flow->burst_bytes = 0;
    flow->burst_packets = 1;
    flow->burst_peak = size;
  }
  if (flow->burst_packets <= TUN_MEDIA_MAX_BURST_PACKETS) {
    flow->burst_bytes += size;
    *spike = flow->baseline_frames >= 3 &&
             flow->burst_bytes > 3U * flow->burst_ewma_bytes;
  }
  return frame_start;
}

/* one vote per periodic packet or video frame boundary; packets inside a
 * plausible video burst preserve the previous vote until the next gap */
static tun_media_class_t observe_media(tun_media_flow_t *flow,
                                       const tun_policy_packet_info_t *info,
                                       uint64_t gap_us, bool *burst_spike) {
  if (info->proto != 17 || !info->port_valid)
    return TUN_MEDIA_BULK;
  if (info->dscp == 40 || info->dscp == 46) /* CS5, EF */
    return TUN_MEDIA_VOICE;
  /* CS4, AF41, AF42, AF43 */
  bool marked_video = info->dscp == 32 || info->dscp == 34 ||
                      info->dscp == 36 || info->dscp == 38;
  if (!flow)
    return marked_video ? TUN_MEDIA_VIDEO : TUN_MEDIA_BULK;
  uint16_t size = info->udp_payload_len;
  bool first = flow->detected == TUN_MEDIA_NONE || gap_us >= 1000000U;
  if (first)
    *flow = (tun_media_flow_t){.detected = TUN_MEDIA_BULK, .size_ewma = size};
  bool video_size = is_video_size(size);
  bool rtp = info->rtp_ssrc && info->rtp_ssrc == flow->rtp_ssrc &&
             info->rtp_sequence == (uint16_t)(flow->rtp_sequence + 1U);
  flow->rtp_ssrc = info->rtp_ssrc;
  flow->rtp_sequence = info->rtp_sequence;
  flow->size_ewma = (uint16_t)((3U * flow->size_ewma + size) / 4U);
  bool frame_start = observe_burst(flow, gap_us, size, burst_spike);
  bool burst_video = is_video_size(flow->burst_peak);
  *burst_spike &= burst_video;
  if (marked_video)
    return TUN_MEDIA_VIDEO;
  if (first)
    return TUN_MEDIA_BULK;
  uint32_t interval = flow->iat_ewma_us ? flow->iat_ewma_us : (uint32_t)gap_us;
  bool steady_voice = gap_us >= 10000 && gap_us <= 40000 &&
                      gap_us >= interval - interval / 4U &&
                      gap_us <= interval + interval / 4U;
  flow->iat_ewma_us = (3U * interval + (uint32_t)gap_us) / 4U;
  tun_media_class_t candidate = TUN_MEDIA_BULK;
  if (size > 0 && size <= 320 && flow->size_ewma <= 320 &&
      ((rtp && info->rtp_class == TUN_MEDIA_VOICE) || steady_voice))
    candidate = TUN_MEDIA_VOICE;
  else if (video_size &&
           (frame_start || (rtp && info->rtp_class == TUN_MEDIA_VIDEO)))
    candidate = TUN_MEDIA_VIDEO;
  else if (burst_video && flow->burst_packets > 1 &&
           flow->burst_packets <= TUN_MEDIA_MAX_BURST_PACKETS)
    return flow->detected;
  else if (size > 0 && size <= 250 && flow->size_ewma <= 250 && gap_us > 40000)
    candidate = TUN_MEDIA_INTERACTIVE;

  if (candidate != flow->candidate) {
    flow->candidate = candidate;
    flow->streak = 0;
  }
  if (flow->streak < 3)
    flow->streak++;
  if (flow->streak >= 3)
    flow->detected = candidate;
  return flow->detected;
}

tun_policy_decision_t
tun_policy_classify_info(const tun_policy_t *policy, tun_policy_cache_t *cache,
                         const tun_policy_packet_info_t *info,
                         uint64_t now_us) {
  if (!policy || (!policy->enabled && !policy->media_detection))
    return unclassified;
  if (!info)
    return malformed;
  if (info->is_fragment) {
    if (!policy->enabled)
      return unclassified;
    if (policy->fragment_action == TUN_POLICY_ACTION_PASS &&
        policy->fragment_class_index >= 0)
      return make_class_decision(policy, policy->fragment_class_index, 0);
    return (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                   .drop_reason = TUN_POLICY_DROP_FRAGMENT,
                                   .class_index = -1};
  }

  tun_policy_cache_entry_t *slot = NULL;
  if (cache) {
    tun_policy_cache_key_t key = {.family = info->family,
                                  .proto = info->proto,
                                  .dscp = info->dscp,
                                  .flags = info->port_valid,
                                  .sport = info->port_valid ? info->sport : 0,
                                  .dport = info->port_valid ? info->dport : 0,
                                  .policy_generation = policy->generation};
    memcpy(key.src_ip, info->src_ip, sizeof(key.src_ip));
    memcpy(key.dst_ip, info->dst_ip, sizeof(key.dst_ip));
    uint32_t set = hash_cache_key(&key) % TUN_POLICY_CACHE_SETS;
    tun_policy_cache_entry_t *replace = &cache->entries[set][0];
    for (size_t w = 0; w < TUN_POLICY_CACHE_WAYS; w++) {
      tun_policy_cache_entry_t *e = &cache->entries[set][w];
      if (e->valid && cache->ttl_ms && now_us > e->last_hit_us &&
          (now_us - e->last_hit_us - 1U) / 1000U >= cache->ttl_ms) {
        e->valid = false;
        cache->expirations++;
      }
      if (e->valid) {
        if (memcmp(&e->key, &key, sizeof(key)) == 0) {
          slot = e;
          cache->hits++;
          break;
        }
        cache->collisions++;
      }
      if (replace->valid && (!e->valid || e->lru_clock < replace->lru_clock))
        replace = e;
    }
    if (!slot) {
      cache->misses++;
      cache->evictions += replace->valid;
      slot = replace;
      *slot = (tun_policy_cache_entry_t){
          .valid = true, .key = key, .decision = classify_static(policy, info)};
    }
  }
  tun_policy_decision_t decision =
      slot ? slot->decision : classify_static(policy, info);
  if (slot) {
    decision.from_cache = slot->lru_clock != 0;
    slot->lru_clock = ++cache->clock;
  }
  if (policy->media_detection && decision.action == TUN_POLICY_ACTION_PASS &&
      !decision.matched_rule_pref) {
    uint64_t gap = slot && now_us >= slot->last_hit_us
                       ? now_us - slot->last_hit_us
                       : UINT64_MAX;
    bool spike = false;
    tun_media_class_t media =
        observe_media(slot ? &slot->media : NULL, info, gap, &spike);
    decision.media_class = media;
    bool high_priority =
        media == TUN_MEDIA_VOICE || (media == TUN_MEDIA_VIDEO && spike);
    decision.priority = high_priority ? 2 : 1;
  }
  if (slot)
    slot->last_hit_us = now_us;
  return decision;
}

tun_policy_decision_t tun_policy_classify_view(const tun_policy_t *policy,
                                               tun_policy_cache_t *cache,
                                               const tun_packet_view_t *ip,
                                               uint64_t now_us) {
  /* ordinary TUN path validates the IP envelope; unclassified profiles carry
   * any supported IP packet */
  if (!policy || (!policy->enabled && !policy->media_detection))
    return unclassified;
  tun_policy_packet_info_t info;
  tun_policy_parse_status_t st =
      extract_view(ip, policy->media_detection, &info);
  /* detection alone does not filter an unrecognized inner transport */
  if (st != TUN_POLICY_PARSE_OK && !policy->enabled)
    return unclassified;
  if (st == TUN_POLICY_PARSE_MALFORMED)
    return malformed;
  if (st == TUN_POLICY_PARSE_UNSUPPORTED_EXT) {
    return (tun_policy_decision_t){.action = TUN_POLICY_ACTION_DROP,
                                   .drop_reason =
                                       TUN_POLICY_DROP_UNSUPPORTED_EXT,
                                   .class_index = -1};
  }
  return tun_policy_classify_info(policy, cache, &info, now_us);
}

tun_policy_decision_t tun_policy_classify_packet(const tun_policy_t *policy,
                                                 tun_policy_cache_t *cache,
                                                 const void *data, size_t size,
                                                 uint64_t now_us) {
  if (!policy || (!policy->enabled && !policy->media_detection))
    return unclassified;
  tun_packet_view_t ip;
  if (!tun_packet_parse(data, size, size, &ip))
    return malformed;
  return tun_policy_classify_view(policy, cache, &ip, now_us);
}
