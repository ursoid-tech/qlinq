#ifndef QLINQ_MOQ_LITE_WIRE_H
#define QLINQ_MOQ_LITE_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* native QUIC ALPN for draft-lcurley-moq-lite-07 */
#define MOQ_LITE_ALPN "moq-lite-07"
#define MOQ_LITE_ALPN_LEN 11U

/* wire bounds from draft-lcurley-moq-lite-07 */
#define MOQ_LITE_MAX_MESSAGE_BYTES 65535U
/* 65535 - 3-byte leading-ones length prefix for token bytes */
#define MOQ_LITE_MAX_AUTH_TOKEN_BYTES 65532U
#define MOQ_LITE_MAX_DATAGRAM_BYTES 1200U
#define MOQ_LITE_MAX_URI_BYTES 8192U
#define MOQ_LITE_MAX_PATH_BYTES 4096U
#define MOQ_LITE_MAX_PATH_SEGMENTS 32U
#define MOQ_LITE_MAX_IDENTITY_BYTES 256U
#define MOQ_LITE_MAX_REASON_BYTES 8192U
#define MOQ_LITE_MAX_VARINT_LEN 9U
#define MOQ_LITE_MAX_TIMESTAMP ((UINT64_C(1) << 61) - 1U)
#define MOQ_LITE_MAX_TIMESCALE ((UINT64_C(1) << 62) - 1U)
#define MOQ_LITE_MAX_EXPIRES ((UINT64_C(1) << 53) - 1U)
#define MOQ_LITE_RESERVED_GROUP_START UINT64_MAX

/* bidirectional stream types (table 1) */
#define MOQ_LITE_STREAM_BIDI_SUBSCRIBE 0x2U
#define MOQ_LITE_STREAM_BIDI_PROBE 0x4U
#define MOQ_LITE_STREAM_BIDI_GOAWAY 0x5U
#define MOQ_LITE_STREAM_BIDI_TRACK 0x6U
#define MOQ_LITE_STREAM_BIDI_AUTH 0x7U
#define MOQ_LITE_STREAM_BIDI_TRACKS 0x8U
#define MOQ_LITE_STREAM_BIDI_DATAGRAMS 0x9U

/* unidirectional stream types (table 2) */
#define MOQ_LITE_STREAM_UNI_GROUP 0x0U
#define MOQ_LITE_STREAM_UNI_SETUP 0x1U
#define MOQ_LITE_STREAM_UNI_ANNOUNCE 0x3U

/* datagram types (section 5.3) */
#define MOQ_LITE_DGRAM_TYPE_TRACK 0x0U

/* session error codes (section 4.4.1) */
#define MOQ_LITE_SESSION_NO_ERROR 0x0U
#define MOQ_LITE_SESSION_INTERNAL_ERROR 0x1U
#define MOQ_LITE_SESSION_UNAUTHORIZED 0x2U
#define MOQ_LITE_SESSION_PROTOCOL_VIOLATION 0x3U
#define MOQ_LITE_SESSION_TOO_MANY_REQUESTS 0x7U
#define MOQ_LITE_SESSION_GOAWAY_TIMEOUT 0x10U
#define MOQ_LITE_SESSION_CONTROL_MESSAGE_TIMEOUT 0x11U
#define MOQ_LITE_SESSION_VERSION_NEGOTIATION_FAILED 0x15U
#define MOQ_LITE_SESSION_MALFORMED_AUTH_TOKEN 0x16U
#define MOQ_LITE_SESSION_EXPIRED_AUTH_TOKEN 0x18U
#define MOQ_LITE_SESSION_NOT_SUPPORTED 0x30U

/* stream error codes (section 4.4.2) */
#define MOQ_LITE_STREAM_INTERNAL_ERROR 0x0U
#define MOQ_LITE_STREAM_CANCELLED 0x1U
#define MOQ_LITE_STREAM_DELIVERY_TIMEOUT 0x2U
#define MOQ_LITE_STREAM_SESSION_CLOSED 0x3U
#define MOQ_LITE_STREAM_GOING_AWAY 0x4U
#define MOQ_LITE_STREAM_TOO_FAR_BEHIND 0x5U
#define MOQ_LITE_STREAM_MALFORMED_TRACK 0x12U
#define MOQ_LITE_STREAM_NOT_SUPPORTED 0x30U
#define MOQ_LITE_STREAM_CONTROL_TIMEOUT 0x31U
#define MOQ_LITE_STREAM_GROUP_TOO_LARGE 0x32U
#define MOQ_LITE_STREAM_NOT_FOUND 0x33U
#define MOQ_LITE_STREAM_OLD 0x34U
#define MOQ_LITE_STREAM_EVICTED 0x35U
#define MOQ_LITE_STREAM_UNROUTABLE 0x36U
#define MOQ_LITE_STREAM_WRONG_SIZE 0x37U
#define MOQ_LITE_STREAM_FRAME_TOO_LARGE 0x38U
#define MOQ_LITE_STREAM_TIMESTAMP_MISMATCH 0x39U
#define MOQ_LITE_STREAM_SKIP 0x3AU
#define MOQ_LITE_STREAM_UNAUTHORIZED 0x3BU

/* setup parameter IDs (section 8.4.1) */
#define MOQ_LITE_SETUP_PARAM_PROBE 0x1U
#define MOQ_LITE_SETUP_PARAM_PATH 0x2U
#define MOQ_LITE_SETUP_PARAM_ROLE 0x3U
#define MOQ_LITE_SETUP_PARAM_COST 0x4U
#define MOQ_LITE_SETUP_PARAM_NODE_ID 0x5U
#define MOQ_LITE_SETUP_PARAM_IMPLEMENTATION 0x6U
#define MOQ_LITE_SETUP_PARAM_TOKEN 0x7U

/* announce stream message types (section 8.5) */
#define MOQ_LITE_ANNOUNCE_START 0x0U
#define MOQ_LITE_ANNOUNCE_END 0x1U
#define MOQ_LITE_ANNOUNCE_UPDATE 0x2U
#define MOQ_LITE_ANNOUNCE_FLOOR 0x3U
#define MOQ_LITE_ANNOUNCE_SYNCED 0x4U
#define MOQ_LITE_ANNOUNCE_REQUEST 0x5U
#define MOQ_LITE_ANNOUNCE_OK 0x6U
#define MOQ_LITE_ANNOUNCE_ROUTE 0x7U
#define MOQ_LITE_ANNOUNCE_ROUTE_END 0x8U
#define MOQ_LITE_ANNOUNCE_DEAD 0x9U
#define MOQ_LITE_ANNOUNCE_DRAIN 0xAU

/* announce claim flags (section 6.4) */
#define MOQ_LITE_CLAIM_FLAG_UNAVAILABLE 0x01U
#define MOQ_LITE_CLAIM_FLAG_DRAINING 0x02U
#define MOQ_LITE_CLAIM_FLAG_MARKED 0x04U

/* tracks stream message types (section 8.6.4) */
#define MOQ_LITE_TRACKS_ADD 0x0U
#define MOQ_LITE_TRACKS_REMOVE 0x1U
#define MOQ_LITE_TRACKS_FINISH 0x2U
#define MOQ_LITE_TRACKS_SYNCED 0x4U

#define MOQ_LITE_TRACK_KIND_GROUP 0x0U
#define MOQ_LITE_TRACK_KIND_DATAGRAM 0x1U

/* track compression values (section 8.6.3) */
#define MOQ_LITE_COMPRESSION_NONE 0x0U
#define MOQ_LITE_COMPRESSION_DEFLATE 0x1U

/* subscribe server message types (section 8.6.7-8.6.9) */
#define MOQ_LITE_SUBSCRIBE_END 0x1U
#define MOQ_LITE_SUBSCRIBE_DROP 0x2U
#define MOQ_LITE_SUBSCRIBE_SKIP 0x3U
#define MOQ_LITE_SUBSCRIBE_START 0x4U
#define MOQ_LITE_SUBSCRIBE_OLD 0x5U

/* subscribe anchor types (section 8.6.5) */
#define MOQ_LITE_ANCHOR_NONE 0x0U
#define MOQ_LITE_ANCHOR_TIME 0x1U
#define MOQ_LITE_ANCHOR_POSITION 0x2U
#define MOQ_LITE_ANCHOR_LIVE 0x3U
#define MOQ_LITE_ANCHOR_JOINED 0x4U

/* subscribe group order (section 8.6.5) */
#define MOQ_LITE_GROUP_ORDER_DESCENDING 0x0U
#define MOQ_LITE_GROUP_ORDER_ASCENDING 0x1U

/* subscribe_start largest types (section 8.6.7) */
#define MOQ_LITE_LARGEST_UNKNOWN 0x0U
#define MOQ_LITE_LARGEST_EMPTY 0x1U
#define MOQ_LITE_LARGEST_VALUE 0x2U

/* auth response message types (section 8.7.3) */
#define MOQ_LITE_AUTH_OK 0x0U
#define MOQ_LITE_AUTH_ERROR 0x1U

/* bounded decode array capacities */
#define MOQ_LITE_MAX_DECODE_RANGES 32U
#define MOQ_LITE_MAX_DECODE_PREFIXES 32U

typedef enum {
  MOQ_LITE_OK = 0,
  MOQ_LITE_NEED_MORE = 1,
  MOQ_LITE_INVALID = 2,
  MOQ_LITE_TOO_LARGE = 3,
  MOQ_LITE_BUFFER_TOO_SMALL = 4
} moq_lite_result_t;

typedef struct {
  const uint8_t *data;
  size_t len;
} moq_lite_bytes_t;

typedef struct {
  bool present;
  uint64_t value;
} moq_lite_opt_u64_t;

typedef struct {
  uint64_t relay;
  uint8_t marked;
} moq_lite_node_t;

typedef struct {
  moq_lite_bytes_t broadcast_path;
  moq_lite_bytes_t identity;
  uint8_t minted;
  moq_lite_node_t node;
} moq_lite_target_t;

typedef struct {
  bool has_probe;
  uint64_t probe;
  bool has_path;
  moq_lite_bytes_t path;
  bool has_role;
  uint64_t role;
  bool has_cost;
  uint64_t cost;
  bool has_node_id;
  moq_lite_node_t node_id;
  bool has_implementation;
  moq_lite_bytes_t implementation;
  bool has_token;
  moq_lite_bytes_t token;
} moq_lite_setup_t;

typedef struct {
  moq_lite_bytes_t token;
} moq_lite_auth_t;

typedef struct {
  size_t publish_count;
  moq_lite_bytes_t publish_prefixes[MOQ_LITE_MAX_DECODE_PREFIXES];
  size_t subscribe_count;
  moq_lite_bytes_t subscribe_prefixes[MOQ_LITE_MAX_DECODE_PREFIXES];
  uint64_t expires_ms;
} moq_lite_auth_ok_t;

typedef struct {
  uint32_t error_code;
  moq_lite_bytes_t reason;
} moq_lite_auth_error_t;

typedef struct {
  moq_lite_bytes_t new_session_uri;
} moq_lite_goaway_t;

typedef struct {
  uint64_t bitrate;
  uint64_t rtt_ms;
} moq_lite_probe_t;

typedef struct {
  moq_lite_target_t target;
  moq_lite_bytes_t track_name;
} moq_lite_track_req_t;

typedef struct {
  uint8_t publisher_priority;
  moq_lite_opt_u64_t publisher_max_age;
  uint64_t timescale;
  moq_lite_opt_u64_t refresh;
  moq_lite_opt_u64_t refresh_interval;
  uint64_t compression;
} moq_lite_track_info_t;

typedef struct {
  uint8_t publisher_priority;
  uint64_t timescale;
} moq_lite_datagrams_info_t;

typedef struct {
  uint64_t type;
  uint64_t timestamp;
  uint64_t frame;
  moq_lite_opt_u64_t min_age;
  moq_lite_opt_u64_t max_age;
} moq_lite_anchor_t;

typedef struct {
  uint8_t subscriber_priority;
  uint8_t group_order;
  moq_lite_anchor_t start;
  moq_lite_anchor_t end;
} moq_lite_range_t;

typedef struct {
  uint64_t subscribe_id;
  moq_lite_target_t target;
  moq_lite_bytes_t track_name;
  size_t range_count;
  moq_lite_range_t ranges[MOQ_LITE_MAX_DECODE_RANGES];
  uint8_t meta;
} moq_lite_subscribe_t;

typedef struct {
  uint64_t range_id;
  uint8_t subscriber_priority;
  uint8_t group_order;
  moq_lite_opt_u64_t max_age;
} moq_lite_retune_t;

typedef struct {
  size_t remove_count;
  uint64_t remove_ids[MOQ_LITE_MAX_DECODE_RANGES];
  size_t range_count;
  moq_lite_range_t ranges[MOQ_LITE_MAX_DECODE_RANGES];
  size_t retune_count;
  moq_lite_retune_t retunes[MOQ_LITE_MAX_DECODE_RANGES];
  moq_lite_opt_u64_t wanted_start;
} moq_lite_subscribe_update_t;

typedef struct {
  uint64_t range_id;
  moq_lite_opt_u64_t range_start;
  uint8_t largest_type;
  uint64_t largest_group;
  uint64_t largest_frame;
  uint8_t largest_ended;
} moq_lite_subscribe_start_t;

typedef struct {
  uint64_t group_end;
} moq_lite_subscribe_end_t;

typedef struct {
  uint64_t group_start;
  uint64_t group_end;
  uint64_t max_age_ms; /* used only by SUBSCRIBE_OLD */
} moq_lite_subscribe_span_t;

typedef struct {
  uint64_t subscribe_id;
  moq_lite_target_t target;
  moq_lite_bytes_t track_name;
  uint8_t subscriber_priority;
} moq_lite_datagrams_req_t;

typedef struct {
  uint64_t subscribe_id;
  uint64_t group_start;
  uint64_t frame_start;
} moq_lite_group_t;

typedef struct {
  bool is_group_end;
  uint64_t end_delta;
  uint64_t payload_len; /* wire bytes (or inflated len if metadata) */
  bool has_timestamp_delta;
  uint64_t timestamp_delta;
  bool has_inflated_size;
  uint64_t inflated_size;
  size_t header_len;
} moq_lite_frame_header_t;

typedef struct {
  uint64_t type;
  uint64_t subscribe_id;
  uint64_t timestamp;
  moq_lite_bytes_t payload;
} moq_lite_datagram_t;

typedef struct {
  moq_lite_bytes_t prefix;
  uint8_t hidden;
} moq_lite_announce_add_t;

typedef struct {
  uint8_t more;
  size_t remove_count;
  uint64_t remove_ids[MOQ_LITE_MAX_DECODE_PREFIXES];
  size_t add_count;
  moq_lite_announce_add_t adds[MOQ_LITE_MAX_DECODE_PREFIXES];
} moq_lite_announce_request_t;

typedef struct {
  uint64_t cost;
  uint64_t above;
  uint8_t flags;
  uint8_t priority;
  size_t chain_count;
  uint64_t chain[31];
} moq_lite_claim_t;

typedef struct {
  uint64_t path_base;
  uint64_t path_keep;
  moq_lite_bytes_t suffix;
  moq_lite_bytes_t identity;
  uint8_t minted;
  uint64_t epoch;
  moq_lite_claim_t claim;
} moq_lite_announce_start_t;

typedef struct {
  uint64_t announce_id;
  uint8_t lost;
} moq_lite_announce_end_t;

typedef struct {
  uint64_t announce_id;
  uint64_t epoch;
  moq_lite_claim_t claim;
} moq_lite_announce_update_t;

/* leading-ones 64-bit varint codec (section 8.1) */
size_t moq_lite_varint_size(uint64_t value);
moq_lite_result_t moq_lite_encode_varint(uint8_t *buf, size_t cap,
                                         uint64_t value, size_t *written_out);
moq_lite_result_t moq_lite_decode_varint(const uint8_t *buf, size_t len,
                                         uint64_t *value_out,
                                         size_t *consumed_out);

/* opt(i) codec: 0 = absent, value + 1 = present */
moq_lite_result_t moq_lite_opt_size(moq_lite_opt_u64_t opt, size_t *size_out);
moq_lite_result_t moq_lite_encode_opt(uint8_t *buf, size_t cap,
                                      moq_lite_opt_u64_t opt,
                                      size_t *written_out);
moq_lite_result_t moq_lite_decode_opt(const uint8_t *buf, size_t len,
                                      moq_lite_opt_u64_t *opt_out,
                                      size_t *consumed_out);

/* validation helpers (section 3.1) */
bool moq_lite_utf8_valid(const uint8_t *data, size_t len);
bool moq_lite_path_valid(const uint8_t *data, size_t len, size_t *segments_out);
bool moq_lite_path_has_prefix(const uint8_t *path, size_t path_len,
                              const uint8_t *prefix, size_t prefix_len);
bool moq_lite_split_stream_name(const char *stream_name,
                                moq_lite_bytes_t *broadcast_out,
                                moq_lite_bytes_t *track_out);
bool moq_lite_join_stream_name(moq_lite_bytes_t broadcast,
                               moq_lite_bytes_t track, char *out,
                               size_t out_cap);

/* envelope peek for length-prefixed messages (<= 65535 bytes) */
moq_lite_result_t moq_lite_peek_message(const uint8_t *buf, size_t len,
                                        moq_lite_bytes_t *body_out,
                                        size_t *total_consumed_out);
moq_lite_result_t moq_lite_peek_typed_message(const uint8_t *buf, size_t len,
                                              uint64_t *type_out,
                                              moq_lite_bytes_t *body_out,
                                              size_t *total_consumed_out);

/* SETUP (section 8.4.1) */
moq_lite_result_t moq_lite_encode_setup(uint8_t *buf, size_t cap,
                                        const moq_lite_setup_t *msg,
                                        size_t *written_out);
moq_lite_result_t moq_lite_decode_setup(const uint8_t *buf, size_t len,
                                        bool peer_is_client,
                                        moq_lite_setup_t *msg_out,
                                        size_t *consumed_out);

/* AUTH / AUTH_OK / AUTH_ERROR (section 8.7.3) */
moq_lite_result_t moq_lite_encode_auth(uint8_t *buf, size_t cap,
                                       const moq_lite_auth_t *msg,
                                       size_t *written_out);
moq_lite_result_t moq_lite_decode_auth(const uint8_t *buf, size_t len,
                                       moq_lite_auth_t *msg_out,
                                       size_t *consumed_out);
moq_lite_result_t moq_lite_encode_auth_ok(uint8_t *buf, size_t cap,
                                          const moq_lite_auth_ok_t *msg,
                                          size_t *written_out);
moq_lite_result_t moq_lite_decode_auth_ok_body(const uint8_t *body,
                                               size_t body_len,
                                               moq_lite_auth_ok_t *msg_out);
moq_lite_result_t moq_lite_encode_auth_error(uint8_t *buf, size_t cap,
                                             const moq_lite_auth_error_t *msg,
                                             size_t *written_out);
moq_lite_result_t
moq_lite_decode_auth_error_body(const uint8_t *body, size_t body_len,
                                moq_lite_auth_error_t *msg_out);

/* GOAWAY / PROBE (section 8.7.1-8.7.2) */
moq_lite_result_t moq_lite_encode_goaway(uint8_t *buf, size_t cap,
                                         const moq_lite_goaway_t *msg,
                                         size_t *written_out);
moq_lite_result_t moq_lite_decode_goaway(const uint8_t *buf, size_t len,
                                         bool peer_is_client,
                                         moq_lite_goaway_t *msg_out,
                                         size_t *consumed_out);
moq_lite_result_t moq_lite_encode_probe(uint8_t *buf, size_t cap,
                                        const moq_lite_probe_t *msg,
                                        size_t *written_out);
moq_lite_result_t moq_lite_decode_probe(const uint8_t *buf, size_t len,
                                        moq_lite_probe_t *msg_out,
                                        size_t *consumed_out);

/* TRACK / TRACK_INFO / TRACKS (section 8.6.2-8.6.4) */
moq_lite_result_t moq_lite_encode_track_req(uint8_t *buf, size_t cap,
                                            const moq_lite_track_req_t *msg,
                                            size_t *written_out);
moq_lite_result_t moq_lite_decode_track_req(const uint8_t *buf, size_t len,
                                            moq_lite_track_req_t *msg_out,
                                            size_t *consumed_out);
moq_lite_result_t moq_lite_encode_track_info(uint8_t *buf, size_t cap,
                                             const moq_lite_track_info_t *msg,
                                             size_t *written_out);
moq_lite_result_t moq_lite_decode_track_info(const uint8_t *buf, size_t len,
                                             moq_lite_track_info_t *msg_out,
                                             size_t *consumed_out);
moq_lite_result_t moq_lite_encode_tracks_req(uint8_t *buf, size_t cap,
                                             const moq_lite_target_t *target,
                                             size_t *written_out);
moq_lite_result_t moq_lite_decode_tracks_req(const uint8_t *buf, size_t len,
                                             moq_lite_target_t *target_out,
                                             size_t *consumed_out);
moq_lite_result_t moq_lite_encode_tracks_remove(uint8_t *buf, size_t cap,
                                                bool finished, uint64_t kind,
                                                moq_lite_bytes_t track_name,
                                                size_t *written_out);
moq_lite_result_t moq_lite_encode_tracks_add(
    uint8_t *buf, size_t cap, uint64_t kind, moq_lite_bytes_t track_name,
    const moq_lite_track_info_t *group_info,
    const moq_lite_datagrams_info_t *dgram_info, size_t *written_out);
moq_lite_result_t moq_lite_encode_synced(uint8_t *buf, size_t cap,
                                         bool has_prefix_id, uint64_t prefix_id,
                                         size_t *written_out);

/* SUBSCRIBE / SUBSCRIBE_UPDATE / SUBSCRIBE_* responses (section 8.6.5-8.6.9) */
moq_lite_result_t moq_lite_encode_subscribe(uint8_t *buf, size_t cap,
                                            const moq_lite_subscribe_t *msg,
                                            size_t *written_out);
moq_lite_result_t moq_lite_decode_subscribe(const uint8_t *buf, size_t len,
                                            moq_lite_subscribe_t *msg_out,
                                            size_t *consumed_out);
moq_lite_result_t
moq_lite_encode_subscribe_update(uint8_t *buf, size_t cap,
                                 const moq_lite_subscribe_update_t *msg,
                                 size_t *written_out);
moq_lite_result_t
moq_lite_decode_subscribe_update(const uint8_t *buf, size_t len,
                                 moq_lite_subscribe_update_t *msg_out,
                                 size_t *consumed_out);
moq_lite_result_t
moq_lite_encode_subscribe_start(uint8_t *buf, size_t cap,
                                const moq_lite_subscribe_start_t *msg,
                                size_t *written_out);
moq_lite_result_t
moq_lite_decode_subscribe_start_body(const uint8_t *body, size_t body_len,
                                     moq_lite_subscribe_start_t *msg_out);
moq_lite_result_t
moq_lite_encode_subscribe_end(uint8_t *buf, size_t cap,
                              const moq_lite_subscribe_end_t *msg,
                              size_t *written_out);
moq_lite_result_t
moq_lite_decode_subscribe_end_body(const uint8_t *body, size_t body_len,
                                   moq_lite_subscribe_end_t *msg_out);
moq_lite_result_t
moq_lite_encode_subscribe_span(uint8_t *buf, size_t cap, uint64_t type,
                               const moq_lite_subscribe_span_t *msg,
                               size_t *written_out);
moq_lite_result_t
moq_lite_decode_subscribe_span_body(uint64_t type, const uint8_t *body,
                                    size_t body_len,
                                    moq_lite_subscribe_span_t *msg_out);

/* DATAGRAMS / DATAGRAMS_UPDATE / DATAGRAMS_INFO (section 8.6.10) */
moq_lite_result_t
moq_lite_encode_datagrams_req(uint8_t *buf, size_t cap,
                              const moq_lite_datagrams_req_t *msg,
                              size_t *written_out);
moq_lite_result_t
moq_lite_decode_datagrams_req(const uint8_t *buf, size_t len,
                              moq_lite_datagrams_req_t *msg_out,
                              size_t *consumed_out);
moq_lite_result_t moq_lite_encode_datagrams_update(uint8_t *buf, size_t cap,
                                                   uint8_t subscriber_priority,
                                                   size_t *written_out);
moq_lite_result_t
moq_lite_decode_datagrams_update(const uint8_t *buf, size_t len,
                                 uint8_t *subscriber_priority_out,
                                 size_t *consumed_out);
moq_lite_result_t
moq_lite_encode_datagrams_info(uint8_t *buf, size_t cap,
                               const moq_lite_datagrams_info_t *msg,
                               size_t *written_out);
moq_lite_result_t
moq_lite_decode_datagrams_info(const uint8_t *buf, size_t len,
                               moq_lite_datagrams_info_t *msg_out,
                               size_t *consumed_out);

/* ANNOUNCE stream messages (section 8.5) */
moq_lite_result_t
moq_lite_encode_announce_request(uint8_t *buf, size_t cap,
                                 const moq_lite_announce_request_t *msg,
                                 size_t *written_out);
moq_lite_result_t
moq_lite_decode_announce_request_body(const uint8_t *body, size_t body_len,
                                      moq_lite_announce_request_t *msg_out);
moq_lite_result_t moq_lite_encode_announce_ok(uint8_t *buf, size_t cap,
                                              size_t *written_out);
moq_lite_result_t
moq_lite_encode_announce_start(uint8_t *buf, size_t cap,
                               const moq_lite_announce_start_t *msg,
                               size_t *written_out);
moq_lite_result_t
moq_lite_decode_announce_start_body(const uint8_t *body, size_t body_len,
                                    moq_lite_announce_start_t *msg_out);
moq_lite_result_t
moq_lite_encode_announce_end(uint8_t *buf, size_t cap,
                             const moq_lite_announce_end_t *msg,
                             size_t *written_out);
moq_lite_result_t
moq_lite_decode_announce_end_body(const uint8_t *body, size_t body_len,
                                  moq_lite_announce_end_t *msg_out);
moq_lite_result_t
moq_lite_encode_announce_update(uint8_t *buf, size_t cap,
                                const moq_lite_announce_update_t *msg,
                                size_t *written_out);
moq_lite_result_t
moq_lite_decode_announce_update_body(const uint8_t *body, size_t body_len,
                                     moq_lite_announce_update_t *msg_out);

/* GROUP / FRAME / GROUP_END (section 8.8) */
moq_lite_result_t moq_lite_encode_group(uint8_t *buf, size_t cap,
                                        const moq_lite_group_t *msg,
                                        size_t *written_out);
moq_lite_result_t moq_lite_decode_group(const uint8_t *buf, size_t len,
                                        moq_lite_group_t *msg_out,
                                        size_t *consumed_out);
moq_lite_result_t
moq_lite_encode_frame_header(uint8_t *buf, size_t cap, uint64_t payload_len,
                             bool has_timestamp_delta, uint64_t timestamp_delta,
                             bool has_inflated_size, uint64_t inflated_size,
                             size_t *written_out);
moq_lite_result_t moq_lite_encode_group_end(uint8_t *buf, size_t cap,
                                            uint64_t end_delta,
                                            size_t *written_out);
moq_lite_result_t moq_lite_decode_frame_header(
    const uint8_t *buf, size_t len, bool is_frame0, bool has_timescale,
    bool compressed, bool metadata_only, moq_lite_frame_header_t *hdr_out);

/* Track Datagram (section 5.3) */
size_t moq_lite_datagram_header_size(uint64_t subscribe_id, uint64_t timestamp);
size_t moq_lite_datagram_max_payload(size_t quic_datagram_limit,
                                     uint64_t subscribe_id, uint64_t timestamp);
moq_lite_result_t moq_lite_encode_datagram(uint8_t *buf, size_t cap,
                                           size_t body_limit,
                                           const moq_lite_datagram_t *msg,
                                           size_t *written_out);
moq_lite_result_t moq_lite_decode_datagram(const uint8_t *buf, size_t len,
                                           moq_lite_datagram_t *msg_out);

#endif
