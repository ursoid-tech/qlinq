#include "../../src/host/linux/tun_policy.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t build_ipv4_packet(uint8_t *buf, uint8_t ihl_words, uint8_t dscp,
                                uint8_t proto, uint16_t frag_field,
                                const char *src, const char *dst,
                                uint16_t sport, uint16_t dport,
                                size_t l4_payload_len) {
  size_t ihl_bytes = (size_t)ihl_words * 4U;
  size_t l4_hdr_len =
      (proto == 6) ? 20U : (proto == 17 ? 8U : (proto == 1 ? 8U : 0U));
  if ((frag_field & 0x1fffU) != 0)
    l4_hdr_len = 0;
  size_t total_len = ihl_bytes + l4_hdr_len + l4_payload_len;
  memset(buf, 0, total_len);
  buf[0] = (uint8_t)((4U << 4) | (ihl_words & 0x0fU));
  buf[1] = (uint8_t)((dscp & 0x3fU) << 2);
  buf[2] = (uint8_t)(total_len >> 8);
  buf[3] = (uint8_t)(total_len & 0xffU);
  buf[6] = (uint8_t)(frag_field >> 8);
  buf[7] = (uint8_t)(frag_field & 0xffU);
  buf[8] = 64;
  buf[9] = proto;
  assert(inet_pton(AF_INET, src, buf + 12) == 1);
  assert(inet_pton(AF_INET, dst, buf + 16) == 1);
  if (l4_hdr_len >= 4 && (proto == 6 || proto == 17)) {
    uint8_t *l4 = buf + ihl_bytes;
    l4[0] = (uint8_t)(sport >> 8);
    l4[1] = (uint8_t)(sport & 0xffU);
    l4[2] = (uint8_t)(dport >> 8);
    l4[3] = (uint8_t)(dport & 0xffU);
    if (proto == 6 && l4_hdr_len >= 20) {
      l4[12] = (uint8_t)(5U << 4);
    } else if (proto == 17 && l4_hdr_len >= 8) {
      size_t ulen = l4_hdr_len + l4_payload_len;
      l4[4] = (uint8_t)(ulen >> 8);
      l4[5] = (uint8_t)(ulen & 0xffU);
    }
  }
  return total_len;
}

static size_t build_ipv6_packet(uint8_t *buf, uint8_t dscp, uint8_t next_hdr,
                                const char *src, const char *dst,
                                const uint8_t *ext_bytes, size_t ext_len,
                                uint8_t l4_proto, bool has_ports,
                                uint16_t sport, uint16_t dport,
                                size_t l4_payload_len) {
  size_t l4_hdr_len =
      has_ports ? (l4_proto == 6 ? 20U : 8U) : (l4_proto == 58 ? 8U : 0U);
  size_t payload_len = ext_len + l4_hdr_len + l4_payload_len;
  size_t total_len = 40U + payload_len;
  memset(buf, 0, total_len);
  buf[0] = (uint8_t)(0x60U | ((dscp >> 2) & 0x0fU));
  buf[1] = (uint8_t)((dscp & 0x03U) << 6);
  buf[4] = (uint8_t)(payload_len >> 8);
  buf[5] = (uint8_t)(payload_len & 0xffU);
  buf[6] = next_hdr;
  buf[7] = 64;
  assert(inet_pton(AF_INET6, src, buf + 8) == 1);
  assert(inet_pton(AF_INET6, dst, buf + 24) == 1);
  if (ext_len > 0)
    memcpy(buf + 40, ext_bytes, ext_len);
  if (has_ports) {
    uint8_t *l4 = buf + 40 + ext_len;
    l4[0] = (uint8_t)(sport >> 8);
    l4[1] = (uint8_t)(sport & 0xffU);
    l4[2] = (uint8_t)(dport >> 8);
    l4[3] = (uint8_t)(dport & 0xffU);
    if (l4_proto == 6) {
      l4[12] = (uint8_t)(5U << 4);
    } else if (l4_proto == 17) {
      size_t ulen = l4_hdr_len + l4_payload_len;
      l4[4] = (uint8_t)(ulen >> 8);
      l4[5] = (uint8_t)(ulen & 0xffU);
    }
  }
  return total_len;
}

static void test_packet_extraction(void) {
  uint8_t pkt[512];
  tun_policy_packet_info_t info;

  /* IPv4 with options (IHL=6) and TCP ports */
  size_t len = build_ipv4_packet(pkt, 6, 46, 6, 0, "10.1.2.3", "192.168.50.10",
                                 12345, 22, 16);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.family == 4 && info.proto == 6 && info.dscp == 46);
  assert(!info.is_fragment && info.first_fragment && info.port_valid);
  assert(info.sport == 12345 && info.dport == 22);
  pkt[24 + 12] = 0;
  assert(tun_policy_extract_packet(pkt, len, &info) ==
         TUN_POLICY_PARSE_MALFORMED);

  /* IPv4 UDP with actual port 0 vs ICMP without ports */
  len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "10.0.0.2", 0, 53, 8);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.port_valid && info.sport == 0 && info.dport == 53);
  assert(tun_policy_extract_packet(pkt, len + 1, &info) ==
         TUN_POLICY_PARSE_MALFORMED);
  pkt[24] = pkt[25] = 0;
  assert(tun_policy_extract_packet(pkt, len, &info) ==
         TUN_POLICY_PARSE_MALFORMED);

  len = build_ipv4_packet(pkt, 5, 0, 1, 0, "10.0.0.1", "10.0.0.2", 0, 0, 8);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(!info.port_valid && info.sport == 0 && info.dport == 0);

  /* IPv4 first fragment (MF=1, offset=0) vs non-first fragment (offset=185) */
  len = build_ipv4_packet(pkt, 5, 10, 6, 0x2000U, "10.0.0.1", "10.0.0.2", 4000,
                          443, 8);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.is_fragment && info.first_fragment && info.port_valid);
  assert(info.sport == 4000 && info.dport == 443);

  len = build_ipv4_packet(pkt, 5, 10, 6, 185U, "10.0.0.1", "10.0.0.2", 4000,
                          443, 32);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.is_fragment && !info.first_fragment && !info.port_valid);

  /* Malformed IPv4 packets */
  assert(tun_policy_extract_packet(pkt, 19, &info) ==
         TUN_POLICY_PARSE_MALFORMED);
  len = build_ipv4_packet(pkt, 4, 0, 17, 0, "10.0.0.1", "10.0.0.2", 1, 2, 8);
  assert(tun_policy_extract_packet(pkt, 36, &info) ==
         TUN_POLICY_PARSE_MALFORMED);
  len = build_ipv4_packet(pkt, 5, 0, 6, 0, "10.0.0.1", "10.0.0.2", 1, 2, 0);
  /* truncate TCP header to 12 bytes */
  pkt[3] = 32;
  assert(tun_policy_extract_packet(pkt, 32, &info) ==
         TUN_POLICY_PARSE_MALFORMED);

  /* IPv6 with Hop-by-Hop (0) -> Routing (43) -> Auth (51) -> UDP (17) */
  uint8_t exts[32] = {0};
  /* Hop-by-Hop: next=43, hdr_len=0 (8 bytes) */
  exts[0] = 43;
  exts[1] = 0;
  /* Routing: next=51, hdr_len=0 (8 bytes) */
  exts[8] = 51;
  exts[9] = 0;
  /* Auth (51): next=17, hdr_len=2 ((2+2)*4 = 16 bytes) */
  exts[16] = 17;
  exts[17] = 2;
  len = build_ipv6_packet(pkt, 46, 0, "fd00::1", "fd00::2", exts, 32, 17, true,
                          5060, 5061, 12);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.family == 6 && info.proto == 17 && info.dscp == 46);
  assert(!info.is_fragment && info.port_valid);
  assert(info.sport == 5060 && info.dport == 5061);
  pkt[76] = pkt[77] = 0;
  assert(tun_policy_extract_packet(pkt, len, &info) ==
         TUN_POLICY_PARSE_MALFORMED);

  /* IPv6 Fragment header: first fragment vs non-first fragment */
  uint8_t frag_ext[8] = {6, 0, 0x00, 0x01, 0, 0, 0, 1}; /* offset=0, M=1 */
  len = build_ipv6_packet(pkt, 0, 44, "fd00::1", "fd00::2", frag_ext, 8, 6,
                          true, 8080, 80, 8);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.is_fragment && info.first_fragment && info.port_valid);
  assert(info.sport == 8080 && info.dport == 80);

  uint8_t frag_ext2[8] = {6, 0, 0x00, 0x18, 0, 0, 0, 1}; /* offset=3, M=0 */
  len = build_ipv6_packet(pkt, 0, 44, "fd00::1", "fd00::2", frag_ext2, 8, 6,
                          false, 0, 0, 24);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.is_fragment && !info.first_fragment && !info.port_valid);

  /* IPv6 ESP (50) and excessive extension header chain */
  len = build_ipv6_packet(pkt, 0, 50, "fd00::1", "fd00::2", NULL, 0, 50, false,
                          0, 0, 16);
  assert(tun_policy_extract_packet(pkt, len, &info) ==
         TUN_POLICY_PARSE_UNSUPPORTED_EXT);
  /* An unclassified tunnel carries any ordinary IP packet. */
  tun_policy_t disabled;
  tun_policy_init(&disabled);
  tun_policy_decision_t plain =
      tun_policy_classify_packet(&disabled, NULL, pkt, len, 0);
  assert(plain.action == TUN_POLICY_ACTION_PASS && plain.class_index == -1 &&
         plain.priority == 1 && !plain.route_policy.enabled);

  uint8_t long_exts[8 * (TUN_POLICY_MAX_IPV6_EXT_HEADERS + 1)];
  memset(long_exts, 0, sizeof(long_exts));
  for (unsigned i = 0; i <= TUN_POLICY_MAX_IPV6_EXT_HEADERS; i++) {
    long_exts[i * 8] = (i == TUN_POLICY_MAX_IPV6_EXT_HEADERS) ? 17 : 60;
    long_exts[i * 8 + 1] = 0;
  }
  len = build_ipv6_packet(pkt, 0, 0, "fd00::1", "fd00::2", long_exts,
                          sizeof(long_exts), 17, true, 1000, 2000, 8);
  assert(tun_policy_extract_packet(pkt, len, &info) ==
         TUN_POLICY_PARSE_UNSUPPORTED_EXT);
}

static void setup_sample_policy(tun_policy_t *p) {
  const char uplinks[2][16] = {"eth0", "wwan0"};
  char err[192] = {0};
  tun_policy_init(p);
  p->enabled = true;
  strcpy(p->default_class, "general");
  p->has_fragment_class = true;
  strcpy(p->fragment_class, "general");
  p->class_count = 3;

  strcpy(p->classes[0].name, "ethernet_only");
  p->classes[0].has_allowed_uplinks = true;
  strcpy(p->classes[0].uplink_names[0], "eth0");
  p->classes[0].uplink_name_count = 1;
  p->classes[0].priority = 2;

  strcpy(p->classes[1].name, "general");
  p->classes[1].has_allowed_uplinks = false; /* omitted -> all uplinks */
  p->classes[1].priority = 1;

  strcpy(p->classes[2].name, "blackhole_empty");
  p->classes[2].has_allowed_uplinks = true;
  p->classes[2].uplink_name_count = 0; /* explicit empty -> 0 mask */
  p->classes[2].priority = 3;

  /* Add rules out of order to test pref sorting */
  p->rule_count = 5;
  p->rules[0] =
      (tun_policy_rule_t){.pref = 300,
                          .has_proto = true,
                          .proto = 17,
                          .sport = {.enabled = true, .low = 0, .high = 100},
                          .class_name = "ethernet_only"};
  p->rules[1] = (tun_policy_rule_t){
      .pref = 100, .has_dscp = true, .dscp = 46, .class_name = "ethernet_only"};
  p->rules[2] =
      (tun_policy_rule_t){.pref = 200,
                          .has_proto = true,
                          .proto = 6,
                          .dport = {.enabled = true, .low = 22, .high = 22},
                          .class_name = "ethernet_only"};
  p->rules[3] =
      (tun_policy_rule_t){.pref = 150, .has_dst = true, .class_name = "drop"};
  assert(tun_policy_parse_cidr("192.0.2.0/24", &p->rules[3].dst));
  p->rules[4] = (tun_policy_rule_t){
      .pref = 250, .has_src = true, .class_name = "blackhole_empty"};
  assert(tun_policy_parse_cidr("fd88:1::/32", &p->rules[4].src));

  assert(tun_policy_resolve(p, uplinks, 2, err, sizeof(err)));
  assert(p->classes[0].allowed_uplinks == 0x1U);
  assert(p->classes[1].allowed_uplinks == 0x3U);
  assert(p->classes[2].allowed_uplinks == 0x0U);
  assert(p->rules[0].pref == 100 && p->rules[1].pref == 150 &&
         p->rules[2].pref == 200 && p->rules[3].pref == 250 &&
         p->rules[4].pref == 300);
}

static void test_classification_and_fragments(void) {
  tun_policy_t p;
  setup_sample_policy(&p);
  uint8_t pkt[256];

  /* Precedence: pref 100 (DSCP 46) beats pref 150 (dst 192.0.2.0/24 drop) */
  size_t len = build_ipv4_packet(pkt, 5, 46, 17, 0, "10.0.0.1", "192.0.2.55",
                                 5000, 5000, 16);
  tun_policy_decision_t d = tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d.action == TUN_POLICY_ACTION_PASS && d.class_index == 0);
  assert(d.matched_rule_pref == 100 && d.priority == 2);
  assert(d.route_policy.enabled && d.route_policy.allowed_uplinks == 0x1U &&
         d.route_policy.tag == 1U);
  tun_packet_config_t cfg = {.mtu = 1500, .max_packet_size = sizeof(pkt)};
  tun_packet_input_t in = {
      .origin = TUN_PACKET_FROM_DEVICE, .data = pkt, .size = len};
  tun_packet_output_t out;
  assert(tun_packet_process(&cfg, &in, &out, 1).status == TUN_PACKET_OK);
  tun_policy_decision_t from_view =
      tun_policy_classify_view(&p, NULL, &out.packet, 100);
  assert(from_view.action == d.action &&
         from_view.drop_reason == d.drop_reason &&
         from_view.class_index == d.class_index &&
         from_view.priority == d.priority &&
         from_view.matched_rule_pref == d.matched_rule_pref &&
         qlinq_route_policy_equal(&from_view.route_policy, &d.route_policy));

  /* With DSCP 0, dst 192.0.2.55 hits pref 150 drop rule */
  len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "192.0.2.55", 5000,
                          5000, 16);
  d = tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d.action == TUN_POLICY_ACTION_DROP &&
         d.drop_reason == TUN_POLICY_DROP_RULE && d.matched_rule_pref == 150);

  /* Port 0 on UDP matches sport 0-100 (pref 300), but ICMP does not */
  len =
      build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "10.0.0.2", 0, 9999, 16);
  d = tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d.action == TUN_POLICY_ACTION_PASS && d.class_index == 0 &&
         d.matched_rule_pref == 300);

  len = build_ipv4_packet(pkt, 5, 0, 1, 0, "10.0.0.1", "10.0.0.2", 0, 0, 16);
  d = tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d.action == TUN_POLICY_ACTION_PASS && d.class_index == 1 &&
         d.matched_rule_pref == 0);

  /* IPv6 prefix match (pref 250) -> blackhole_empty class with 0 mask */
  len = build_ipv6_packet(pkt, 0, 17, "fd88:1::abcd", "fd88:2::1", NULL, 0, 17,
                          true, 1000, 2000, 16);
  d = tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d.action == TUN_POLICY_ACTION_PASS && d.class_index == 2);
  assert(d.route_policy.enabled && d.route_policy.allowed_uplinks == 0x0U &&
         d.route_policy.tag == 3U);

  /* Fragmented TCP to port 22: both first and later fragments use
   * fragment_class ("general") consistently */
  len = build_ipv4_packet(pkt, 5, 0, 6, 0x2000U, "10.0.0.1", "10.0.0.2", 40000,
                          22, 16);
  tun_policy_decision_t d_frag1 =
      tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  len = build_ipv4_packet(pkt, 5, 0, 6, 185U, "10.0.0.1", "10.0.0.2", 40000, 22,
                          16);
  tun_policy_decision_t d_frag2 =
      tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d_frag1.action == TUN_POLICY_ACTION_PASS && d_frag1.class_index == 1);
  assert(d_frag2.action == TUN_POLICY_ACTION_PASS && d_frag2.class_index == 1);

  /* Post-fragment headers cannot select a different route for the first
   * IPv6 fragment. Both pieces of this ESP datagram use the fragment class. */
  uint8_t frag_ext[8] = {50, 0, 0, 1, 0, 0, 0, 1};
  for (unsigned part = 0; part < 2; part++) {
    frag_ext[3] = part == 0 ? 1 : 8;
    len = build_ipv6_packet(pkt, 46, 44, "fd00::1", "fd00::2", frag_ext, 8, 50,
                            false, 0, 0, 8);
    d = tun_policy_classify_packet(&p, NULL, pkt, len, 0);
    assert(d.action == TUN_POLICY_ACTION_PASS && d.class_index == 1);
    assert(d.route_policy.enabled && d.route_policy.allowed_uplinks == 3 &&
           d.route_policy.tag == 2);
  }

  /* When fragment_class is omitted or "drop", fragments are dropped */
  p.has_fragment_class = false;
  p.fragment_action = TUN_POLICY_ACTION_DROP;
  p.fragment_class_index = -1;
  d_frag1 = tun_policy_classify_packet(&p, NULL, pkt, len, 100);
  assert(d_frag1.action == TUN_POLICY_ACTION_DROP &&
         d_frag1.drop_reason == TUN_POLICY_DROP_FRAGMENT);
}

static void test_cache_and_dscp_transitions(void) {
  tun_policy_t p;
  setup_sample_policy(&p);
  tun_policy_cache_t cache;
  tun_policy_cache_init(&cache, 1000);
  uint8_t pkt[256];

  /* Same UDP 5-tuple marked DSCP 0 -> 46 -> 0 */
  size_t len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.10.0.1", "10.10.0.2",
                                 5000, 6000, 16);
  tun_policy_decision_t d0 =
      tun_policy_classify_packet(&p, &cache, pkt, len, 100);
  assert(d0.action == TUN_POLICY_ACTION_PASS && d0.class_index == 1 &&
         !d0.from_cache);
  d0 = tun_policy_classify_packet(&p, &cache, pkt, len, 110);
  assert(d0.action == TUN_POLICY_ACTION_PASS && d0.class_index == 1 &&
         d0.from_cache);

  /* Remark same tuple to DSCP 46 */
  pkt[1] = (uint8_t)(46U << 2);
  tun_policy_decision_t d46 =
      tun_policy_classify_packet(&p, &cache, pkt, len, 120);
  assert(d46.action == TUN_POLICY_ACTION_PASS && d46.class_index == 0 &&
         !d46.from_cache);
  d46 = tun_policy_classify_packet(&p, &cache, pkt, len, 130);
  assert(d46.action == TUN_POLICY_ACTION_PASS && d46.class_index == 0 &&
         d46.from_cache);

  /* Remark back to DSCP 0 -> hits cached DSCP 0 entry */
  pkt[1] = 0;
  d0 = tun_policy_classify_packet(&p, &cache, pkt, len, 140);
  assert(d0.action == TUN_POLICY_ACTION_PASS && d0.class_index == 1 &&
         d0.from_cache);

  /* Advance past TTL (1000 ms) -> expires and reclassifies */
  d0 = tun_policy_classify_packet(&p, &cache, pkt, len, 2000000);
  assert(d0.action == TUN_POLICY_ACTION_PASS && d0.class_index == 1 &&
         !d0.from_cache);
  assert(cache.expirations >= 1);

  /* Insert more live flows than the real cache can hold. */
  tun_policy_cache_init(&cache, 5000);
  for (uint16_t port = 1000; port <= 1000 + TUN_POLICY_CACHE_CAPACITY; port++) {
    uint8_t dscp = (port % 2 == 0) ? 46 : 0;
    len = build_ipv4_packet(pkt, 5, dscp, 17, 0, "10.20.0.1", "10.20.0.2", port,
                            7000, 16);
    tun_policy_decision_t d =
        tun_policy_classify_packet(&p, &cache, pkt, len, 2000000U + port);
    assert(d.class_index == (dscp == 46 ? 0 : 1));
  }
  assert(cache.collisions > 0);
  assert(cache.evictions > 0);

  /* Generation bump and UINT32_MAX wrap */
  len = build_ipv4_packet(pkt, 5, 46, 17, 0, "10.30.0.1", "10.30.0.2", 8000,
                          8000, 16);
  d46 = tun_policy_classify_packet(&p, &cache, pkt, len, 3000000U);
  assert(!d46.from_cache);
  d46 = tun_policy_classify_packet(&p, &cache, pkt, len, 3001000U);
  assert(d46.from_cache);

  tun_policy_bump_generation(&p, &cache);
  assert(p.generation == 2U);
  d46 = tun_policy_classify_packet(&p, &cache, pkt, len, 3002000U);
  assert(!d46.from_cache);

  p.generation = UINT32_MAX;
  d46 = tun_policy_classify_packet(&p, &cache, pkt, len, 3003000U);
  assert(!d46.from_cache);
  tun_policy_bump_generation(&p, &cache);
  assert(p.generation == 1U);
  d46 = tun_policy_classify_packet(&p, &cache, pkt, len, 3004000U);
  assert(!d46.from_cache);
}

static void test_cached_port_validity_and_direction(void) {
  tun_policy_t p;
  setup_sample_policy(&p);
  tun_policy_cache_t cache;
  tun_policy_cache_init(&cache, 0);
  tun_policy_packet_info_t flow = {.family = 4, .proto = 17};
  flow.src_ip[3] = 1;
  flow.dst_ip[3] = 2;
  tun_policy_decision_t d = tun_policy_classify_info(&p, &cache, &flow, 1);
  assert(!d.from_cache && d.class_index == 1);
  flow.port_valid = true;
  d = tun_policy_classify_info(&p, &cache, &flow, 2);
  assert(!d.from_cache && d.matched_rule_pref == 300 && d.class_index == 0);
  d = tun_policy_classify_info(&p, &cache, &flow, 3);
  assert(d.from_cache && d.matched_rule_pref == 300);
  flow.src_ip[3] = 2;
  flow.dst_ip[3] = 1;
  d = tun_policy_classify_info(&p, &cache, &flow, 4);
  assert(!d.from_cache && d.class_index == 0);
}

static void test_media_policy_and_signals(void) {
  tun_policy_t policy;
  tun_policy_init(&policy);
  tun_policy_cache_t cache;
  tun_policy_cache_init(&cache, 0);
  uint8_t pkt[1600];
  size_t len = build_ipv4_packet(pkt, 6, 46, 17, 0, "10.0.0.1", "10.0.0.2",
                                 5000, 6000, 160);
  tun_policy_decision_t d =
      tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
  assert(d.media_class == TUN_MEDIA_NONE && d.priority == 1 &&
         !tun_media_budget_us(d.media_class) && !d.route_policy.enabled &&
         !cache.hits && !cache.misses);
  policy.media_detection = true;
  tun_policy_packet_info_t info;
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.sport == 5000 && info.dport == 6000 &&
         info.udp_payload_len == 160);
  d = tun_policy_classify_packet(&policy, NULL, pkt, len, 0);
  assert(d.media_class == TUN_MEDIA_VOICE && d.priority == 2 &&
         tun_media_budget_us(d.media_class) == 40000 &&
         !d.route_policy.enabled);
  uint8_t ext[8] = {17};
  len = build_ipv6_packet(pkt, 36, 60, "fd00::1", "fd00::2", ext, sizeof(ext),
                          17, true, 5000, 6000, 1000);
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.sport == 5000 && info.dport == 6000 &&
         info.udp_payload_len == 1000);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
  assert(d.media_class == TUN_MEDIA_VIDEO && d.priority == 1 &&
         tun_media_budget_us(d.media_class) == 100000);

  /* On a classification-only tunnel, unrelated protocols and IP fragments
   * still pass. An EF mark cannot make TCP or an IP fragment urgent. */
  len = build_ipv4_packet(pkt, 5, 46, 6, 0, "10.0.0.1", "10.0.0.2", 5000, 6000,
                          128);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
  assert(d.media_class == TUN_MEDIA_BULK && d.priority == 1 &&
         !tun_media_budget_us(d.media_class));
  len = build_ipv6_packet(pkt, 46, 50, "fd00::1", "fd00::2", NULL, 0, 50, false,
                          0, 0, 32);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
  assert(d.action == TUN_POLICY_ACTION_PASS && d.media_class == TUN_MEDIA_NONE);
  for (size_t i = 0; i < 2; i++) {
    len = build_ipv4_packet(pkt, 5, 46, 17, i ? 2 : 0x2000, "10.0.0.1",
                            "10.0.0.2", 5000, 6000, 160);
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
    assert(d.action == TUN_POLICY_ACTION_PASS &&
           d.media_class == TUN_MEDIA_NONE);
  }

  setup_sample_policy(&policy);
  policy.media_detection = true;
  tun_policy_cache_clear(&cache);
  len = build_ipv4_packet(pkt, 5, 46, 17, 0, "10.0.0.1", "192.0.2.55", 5000,
                          6000, 160);
  for (size_t i = 0; i < 2; i++) {
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, i);
    assert(d.from_cache == (i != 0) && d.matched_rule_pref == 100 &&
           d.route_policy.allowed_uplinks == 1 &&
           d.media_class == TUN_MEDIA_NONE);
  }
  pkt[1] = 0;
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
  assert(d.action == TUN_POLICY_ACTION_DROP && d.media_class == TUN_MEDIA_NONE);
  policy.classes[1].allowed_uplinks = 2;
  len = build_ipv4_packet(pkt, 5, 34, 17, 0, "10.0.0.1", "10.0.0.2", 5000, 6000,
                          1000);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 0);
  assert(d.route_policy.enabled && d.route_policy.allowed_uplinks == 2 &&
         d.route_policy.tag == 2 && d.media_class == TUN_MEDIA_VIDEO);
  policy.classes[1].allowed_uplinks = 0;
  tun_policy_bump_generation(&policy, &cache);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 1);
  assert(d.route_policy.enabled && d.route_policy.allowed_uplinks == 0 &&
         d.media_class == TUN_MEDIA_VIDEO);
}

static void test_media_cadence_and_cache(void) {
  tun_policy_t policy;
  tun_policy_init(&policy);
  policy.media_detection = true;
  tun_policy_cache_t cache;
  tun_policy_cache_init(&cache, 200);
  uint8_t pkt[1600];
  size_t len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "10.0.0.2", 5000,
                                 6000, 160);
  tun_policy_decision_t d;
  for (unsigned n = 0; n < 4; n++) {
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, n * 20000);
    assert(d.from_cache == (n != 0) &&
           d.media_class == (n == 3 ? TUN_MEDIA_VOICE : TUN_MEDIA_BULK));
  }
  /* A single changed interval leaves the established voice class intact. */
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 145000);
  assert(d.media_class == TUN_MEDIA_VOICE);
  for (unsigned n = 1; n <= 2; n++)
    d = tun_policy_classify_packet(&policy, &cache, pkt, len,
                                   145000 + n * 85000);
  assert(d.media_class == TUN_MEDIA_INTERACTIVE && d.priority == 1 &&
         tun_media_budget_us(d.media_class) == 30000);
  tun_policy_bump_generation(&policy, &cache);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, 315001);
  assert(!d.from_cache && d.media_class == TUN_MEDIA_BULK);

  /* neither an irregular sequence of small packets nor the reverse tuple
   * should acquire a voice classification from the previous flow */
  uint64_t now = 315001;
  for (unsigned n = 0; n < 10; n++) {
    now += n % 2U ? 38000 : 11000;
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
    assert(d.media_class == TUN_MEDIA_BULK);
  }
  for (unsigned n = 0; n < 10; n++) {
    now += 20000;
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
  }
  assert(d.media_class == TUN_MEDIA_VOICE);
  len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.2", "10.0.0.1", 6000, 5000,
                          160);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
  assert(!d.from_cache && d.media_class == TUN_MEDIA_BULK);
  len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "10.0.0.2", 5000, 6000,
                          160);
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, now + 200001U);
  assert(!d.from_cache && cache.expirations && d.media_class == TUN_MEDIA_BULK);

  len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "10.0.0.2", 5000, 6000,
                          1100);
  tun_policy_cache_clear(&cache);
  for (unsigned frame = 0; frame < 4; frame++) {
    for (unsigned row = 0; row < 3; row++) {
      now = frame * 20000U + row * 900U;
      d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
    }
  }
  assert(d.media_class == TUN_MEDIA_VIDEO);
  /* three packets per frame established the size baseline; only the part of
   * this burst beyond 3x that baseline gets high priority */
  for (unsigned row = 0; row < 12; row++) {
    now = 80000U + row * 900U;
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
    assert(d.media_class == TUN_MEDIA_VIDEO);
    assert(d.priority == (row < 9 ? 1 : 2));
  }
  now = 110000;
  d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
  assert(d.media_class == TUN_MEDIA_VIDEO && d.priority == 1);
  for (unsigned n = 0; n < 50; n++)
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, ++now);
  assert(d.media_class == TUN_MEDIA_BULK);

  /* video frames ending with a small remainder packet still classify as video
   */
  uint8_t tail_pkt[512];
  size_t tail_len = build_ipv4_packet(tail_pkt, 5, 0, 17, 0, "10.0.0.1",
                                      "10.0.0.2", 5000, 6000, 300);
  tun_policy_cache_clear(&cache);
  for (unsigned frame = 0; frame < 4; frame++) {
    for (unsigned row = 0; row < 3; row++) {
      now = frame * 20000U + row * 900U;
      d = tun_policy_classify_packet(&policy, &cache, pkt, len, now);
    }
    now = frame * 20000U + 2700U;
    d = tun_policy_classify_packet(&policy, &cache, tail_pkt, tail_len, now);
  }
  assert(d.media_class == TUN_MEDIA_VIDEO);
}

static void test_rtp_hint(void) {
  tun_policy_t policy;
  tun_policy_init(&policy);
  policy.media_detection = true;
  tun_policy_cache_t cache;
  tun_policy_cache_init(&cache, 0);
  uint8_t pkt[256];
  size_t len = build_ipv4_packet(pkt, 5, 0, 17, 0, "10.0.0.1", "10.0.0.2", 5000,
                                 6000, 160);
  uint8_t *rtp = pkt + 28;
  rtp[0] = 0x80;
  rtp[1] = 8;
  rtp[11] = 1;
  tun_policy_decision_t d;
  for (unsigned n = 0; n <= 5; n++) {
    /* one plausible header repeated with no sequence progression */
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, n * 2000);
    assert(d.media_class == TUN_MEDIA_BULK);
  }
  for (unsigned n = 1; n <= 3; n++) {
    rtp[3] = (uint8_t)n;
    d = tun_policy_classify_packet(&policy, &cache, pkt, len, 10000 + n * 2000);
  }
  assert(d.media_class == TUN_MEDIA_VOICE);

  /* IP packet can contain padding beyond the declared UDP payload;
   * neither padding nor a truncated CSRC/extension list supplies a hint */
  tun_policy_packet_info_t info;
  pkt[25] = 18; /* UDP length 18, including its header */
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.udp_payload_len == 10 && info.rtp_ssrc == 0);
  pkt[25] = 24;
  rtp[0] = 0x8f;
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.rtp_ssrc == 0);
  rtp[0] = 0x90;
  rtp[14] = 0xff;
  assert(tun_policy_extract_packet(pkt, len, &info) == TUN_POLICY_PARSE_OK);
  assert(info.rtp_ssrc == 0);

  /* STUN, DTLS and QUIC framing alone gives no evidence of media kind */
  const uint8_t prefixes[][8] = {{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42},
                                 {22, 0xfe, 0xfd},
                                 {0xc0, 0, 0, 0, 1},
                                 {0x40}};
  pkt[25] = 168;
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
    tun_policy_cache_clear(&cache);
    memset(rtp, 0, sizeof(pkt) - 28);
    memcpy(rtp, prefixes[i], sizeof(prefixes[i]));
    for (unsigned n = 0; n < 5; n++) {
      d = tun_policy_classify_packet(&policy, &cache, pkt, len, n * 1000U);
      assert(d.media_class == TUN_MEDIA_BULK && d.priority == 1);
    }
  }
}

static void test_invalid_configs(void) {
  const char uplinks[2][16] = {"eth0", "wwan0"};
  char err[192];
  tun_policy_t p;

  /* Non-canonical CIDR */
  tun_policy_cidr_t cidr;
  assert(!tun_policy_parse_cidr("10.0.0.1/24", &cidr));
  assert(!tun_policy_parse_cidr("fd00::1/64", &cidr));
  assert(tun_policy_parse_cidr("10.0.0.1/32", &cidr));
  assert(tun_policy_parse_cidr("0.0.0.0/0", &cidr));
  assert(tun_policy_parse_cidr("::/0", &cidr));

  /* Inverted port range */
  tun_policy_port_range_t pr;
  assert(!tun_policy_parse_port_range("200-100", &pr));
  assert(!tun_policy_parse_port_range("70000", &pr));

  /* Unknown scheduler */
  setup_sample_policy(&p);
  strcpy(p.scheduler, "nonexistent");
  assert(!tun_policy_resolve(&p, uplinks, 2, err, sizeof(err)));

  /* Unknown uplink in class */
  setup_sample_policy(&p);
  strcpy(p.classes[0].uplink_names[0], "eth99");
  assert(!tun_policy_resolve(&p, uplinks, 2, err, sizeof(err)));

  /* Duplicate rule pref */
  setup_sample_policy(&p);
  p.rules[1].pref = p.rules[0].pref;
  assert(!tun_policy_resolve(&p, uplinks, 2, err, sizeof(err)));

  /* Port selector on ICMP */
  setup_sample_policy(&p);
  p.rules[4].proto = 1;
  assert(!tun_policy_resolve(&p, uplinks, 2, err, sizeof(err)));

  /* Unknown class in rule */
  setup_sample_policy(&p);
  strcpy(p.rules[0].class_name, "missing_class");
  assert(!tun_policy_resolve(&p, uplinks, 2, err, sizeof(err)));

  /* Address family mismatch between src and dst */
  setup_sample_policy(&p);
  p.rules[0].has_src = true;
  assert(tun_policy_parse_cidr("10.0.0.0/8", &p.rules[0].src));
  p.rules[0].has_dst = true;
  assert(tun_policy_parse_cidr("fd00::/64", &p.rules[0].dst));
  assert(!tun_policy_resolve(&p, uplinks, 2, err, sizeof(err)));
}

int main(void) {
  test_packet_extraction();
  test_classification_and_fragments();
  test_cache_and_dscp_transitions();
  test_cached_port_validity_and_direction();
  test_media_policy_and_signals();
  test_media_cadence_and_cache();
  test_rtp_hint();
  test_invalid_configs();
  puts("===TUN POLICY OK===");
  return 0;
}
