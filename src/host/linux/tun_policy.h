#ifndef QLINQ_TUN_POLICY_H
#define QLINQ_TUN_POLICY_H

#include "qlinq.h"
#include "tun_packet.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TUN_POLICY_MAX_CLASSES 16U
#define TUN_POLICY_MAX_RULES 64U
#define TUN_POLICY_NAME_MAX 32U
#define TUN_POLICY_MAX_IPV6_EXT_HEADERS 8U
#define TUN_POLICY_CACHE_SETS 64U
#define TUN_POLICY_CACHE_WAYS 4U
#define TUN_POLICY_CACHE_CAPACITY                                              \
  (TUN_POLICY_CACHE_SETS * TUN_POLICY_CACHE_WAYS)
#define TUN_POLICY_CACHE_DEFAULT_TTL_MS 30000U

typedef enum {
  TUN_POLICY_PARSE_OK = 0,
  TUN_POLICY_PARSE_MALFORMED,
  TUN_POLICY_PARSE_UNSUPPORTED_EXT
} tun_policy_parse_status_t;

typedef enum {
  TUN_MEDIA_NONE = 0, /* static or unclassified delivery */
  TUN_MEDIA_VOICE,
  TUN_MEDIA_VIDEO,
  TUN_MEDIA_INTERACTIVE,
  TUN_MEDIA_BULK
} tun_media_class_t;

/* a zero budget inherits the track's delivery deadline */
static inline uint32_t tun_media_budget_us(tun_media_class_t media) {
  switch (media) {
  case TUN_MEDIA_VOICE:
    return 40000;
  case TUN_MEDIA_VIDEO:
    return 100000;
  case TUN_MEDIA_INTERACTIVE:
    return 30000;
  default:
    return 0;
  }
}

typedef struct {
  uint8_t family;
  uint8_t proto;
  uint8_t dscp;
  bool is_fragment;
  bool first_fragment;
  bool port_valid;
  uint16_t sport;
  uint16_t dport;
  uint8_t src_ip[16];
  uint8_t dst_ip[16];
  uint16_t udp_payload_len;
  uint16_t rtp_sequence;
  uint32_t rtp_ssrc;
  uint8_t rtp_class;
} tun_policy_packet_info_t;

typedef enum {
  TUN_POLICY_ACTION_PASS = 0,
  TUN_POLICY_ACTION_DROP
} tun_policy_action_t;

typedef enum {
  TUN_POLICY_DROP_NONE = 0,
  TUN_POLICY_DROP_MALFORMED,
  TUN_POLICY_DROP_UNSUPPORTED_EXT,
  TUN_POLICY_DROP_FRAGMENT,
  TUN_POLICY_DROP_RULE,
  TUN_POLICY_DROP_DEFAULT
} tun_policy_drop_reason_t;

typedef struct {
  uint8_t family;
  uint8_t prefix_len;
  uint8_t addr[16];
} tun_policy_cidr_t;

typedef struct {
  bool enabled;
  uint16_t low;
  uint16_t high;
} tun_policy_port_range_t;

typedef struct {
  char name[TUN_POLICY_NAME_MAX];
  bool has_allowed_uplinks;
  char uplink_names[QLINQ_MAX_PATHS][16];
  size_t uplink_name_count;
  uint32_t allowed_uplinks;
  uint8_t priority;
} tun_policy_class_t;

typedef struct {
  uint32_t pref;
  uint8_t family;
  bool has_src;
  tun_policy_cidr_t src;
  bool has_dst;
  tun_policy_cidr_t dst;
  bool has_proto;
  uint8_t proto;
  tun_policy_port_range_t sport;
  tun_policy_port_range_t dport;
  bool has_dscp;
  uint8_t dscp;
  tun_policy_action_t action;
  char class_name[TUN_POLICY_NAME_MAX];
  int class_index;
} tun_policy_rule_t;

typedef struct {
  bool enabled;
  bool media_detection;
  char scheduler[TUN_POLICY_NAME_MAX];
  char default_class[TUN_POLICY_NAME_MAX];
  bool has_fragment_class;
  char fragment_class[TUN_POLICY_NAME_MAX];
  tun_policy_action_t default_action;
  int default_class_index;
  tun_policy_action_t fragment_action;
  int fragment_class_index;
  tun_policy_class_t classes[TUN_POLICY_MAX_CLASSES];
  size_t class_count;
  tun_policy_rule_t rules[TUN_POLICY_MAX_RULES];
  size_t rule_count;
  uint32_t generation;
} tun_policy_t;

typedef struct {
  tun_policy_action_t action;
  tun_policy_drop_reason_t drop_reason;
  int class_index;
  uint8_t priority;
  tun_media_class_t media_class;
  qlinq_route_policy_t route_policy;
  uint32_t matched_rule_pref;
  bool from_cache;
} tun_policy_decision_t;

typedef struct {
  uint8_t family;
  uint8_t proto;
  uint8_t dscp;
  uint8_t flags;
  uint16_t sport;
  uint16_t dport;
  uint8_t src_ip[16];
  uint8_t dst_ip[16];
  uint32_t policy_generation;
} tun_policy_cache_key_t;

typedef struct {
  uint32_t iat_ewma_us;
  uint32_t rtp_ssrc;
  uint32_t burst_bytes, burst_ewma_bytes;
  uint16_t rtp_sequence;
  uint16_t size_ewma;
  uint16_t burst_peak;
  uint8_t burst_packets;
  uint8_t baseline_frames;
  uint8_t detected, candidate, streak;
} tun_media_flow_t;

typedef struct {
  bool valid;
  tun_policy_cache_key_t key;
  tun_policy_decision_t decision;
  tun_media_flow_t media;
  uint64_t last_hit_us;
  uint64_t lru_clock;
} tun_policy_cache_entry_t;

typedef struct {
  tun_policy_cache_entry_t entries[TUN_POLICY_CACHE_SETS]
                                  [TUN_POLICY_CACHE_WAYS];
  uint64_t ttl_ms;
  uint64_t clock;
  uint64_t hits;
  uint64_t misses;
  uint64_t evictions;
  uint64_t expirations;
  uint64_t collisions;
} tun_policy_cache_t;

typedef struct {
  uint64_t admitted_packets;
  uint64_t sent_packets;
  uint64_t tx_bytes;
  uint64_t dropped_packets;
  uint64_t dropped_no_allowed_path;
  uint64_t dropped_queue_age;
  uint64_t dropped_queue_full;
  uint64_t deferred_packets;
} tun_policy_class_stats_t;

typedef struct {
  uint64_t malformed_drops;
  uint64_t fragment_drops;
  uint64_t rule_drops;
  uint64_t no_allowed_path_drops;
  uint64_t queue_age_drops;
  tun_policy_class_stats_t classes[TUN_POLICY_MAX_CLASSES];
} tun_policy_stats_t;

void tun_policy_init(tun_policy_t *policy);
bool tun_policy_parse_cidr(const char *text, tun_policy_cidr_t *out);
bool tun_policy_parse_proto(const char *text, uint8_t *proto_out,
                            uint8_t *family_hint_out);
bool tun_policy_parse_port_range(const char *text,
                                 tun_policy_port_range_t *out);
bool tun_policy_resolve(tun_policy_t *policy, const char uplinks[][16],
                        size_t uplink_count, char *err, size_t err_size);
void tun_policy_bump_generation(tun_policy_t *policy,
                                tun_policy_cache_t *cache);

void tun_policy_cache_init(tun_policy_cache_t *cache, uint64_t ttl_ms);
void tun_policy_cache_clear(tun_policy_cache_t *cache);

tun_policy_parse_status_t
tun_policy_extract_packet(const void *data, size_t size,
                          tun_policy_packet_info_t *out);
tun_policy_decision_t
tun_policy_classify_info(const tun_policy_t *policy, tun_policy_cache_t *cache,
                         const tun_policy_packet_info_t *info, uint64_t now_us);
/* return the stream or record route for a resolved class */
qlinq_route_policy_t tun_policy_class_route(const tun_policy_t *policy,
                                            int class_index);
/* borrow an ordinary packet validated by tun_packet_parse or tun_segment_next
 */
tun_policy_decision_t tun_policy_classify_view(const tun_policy_t *policy,
                                               tun_policy_cache_t *cache,
                                               const tun_packet_view_t *packet,
                                               uint64_t now_us);
tun_policy_decision_t tun_policy_classify_packet(const tun_policy_t *policy,
                                                 tun_policy_cache_t *cache,
                                                 const void *data, size_t size,
                                                 uint64_t now_us);

#endif
