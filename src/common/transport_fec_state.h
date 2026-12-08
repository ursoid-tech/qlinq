#ifndef QLINQ_TRANSPORT_FEC_STATE_H
#define QLINQ_TRANSPORT_FEC_STATE_H

#include "fec.h"
#include "transport.h"
#include "transport_egress.h"

#include <stddef.h>
#include <stdint.h>

#define QLINQ_FEC_MAX_TOTAL_SYMBOLS 1024U
#define QLINQ_FEC_MAX_SYMBOL_SIZE 1500U
/* A zero-initialized cache keeps the historical default. Configured endpoint
 * caches derive their slot count from the byte budget and maximum FEC object
 * size, up to this allocation bound. */
#define TRANSPORT_SENT_CACHE_SIZE 2048U
/* Retained objects must not outgrow the peer recovery history. This limit
 * applies even when small objects or a larger byte budget allow more slots. */
#define TRANSPORT_SENT_CACHE_MAX_SIZE TRANSPORT_RECOVERY_MAX_OBJECTS
#define TRANSPORT_FEC_CACHE_SIZE 8U

typedef struct {
  uint32_t connection_id;
  uint16_t total_symbols;
} transport_sent_recipient_t;

typedef struct {
  moq_track_id_t track_id;
  uint64_t group_id;
  uint64_t object_id;
  uint8_t *data;
  size_t size;
  uint8_t priority;
  bool is_keyframe;
  uint16_t total_symbols;
  uint16_t data_symbols;
  uint16_t symbol_size;
  uint16_t prev_block_k;
  bool symbol_framed;
  uint16_t next_repair_symbol;
  uint16_t next_systematic_repair_symbol;
  uint32_t remaining_repair_symbols;
  uint64_t expires_at_ns;
  uint64_t origin_time_ns;
  bool has_finite_record;
  bool explicit_unlimited;
  bool policy_initialized;
  /* Fixed codecs retain the geometry actually sent to each recipient. */
  transport_sent_recipient_t *recipients;
  uint16_t recipient_count, recipient_capacity;
  /* Retain unconfirmed recovery obligations until explicit release. */
  bool recovery_protected;
} sent_object_cache_t;

typedef struct {
  sent_object_cache_t *entries;
  uint32_t *hash_slots;
  size_t capacity;
  size_t hash_capacity;
  size_t hash_tombstones;
  size_t next_entry;
  size_t max_payload_bytes;
  size_t payload_bytes, peak_payload_bytes;
  size_t count, peak_count;
  /* conservative across releases, exact again when the cache becomes empty */
  uint64_t object_id_upper_bound;
} transport_sent_cache_t;

uint16_t transport_sent_recipient_total(const sent_object_cache_t *object,
                                        uint32_t connection_id);
bool transport_sent_recipient_reserve(sent_object_cache_t *object,
                                      size_t capacity);
bool transport_sent_recipient_store(sent_object_cache_t *object,
                                    uint32_t connection_id,
                                    uint16_t total_symbols);

bool transport_sent_cache_init(transport_sent_cache_t *cache,
                               size_t max_payload_bytes,
                               size_t max_object_bytes);

static inline size_t
transport_sent_cache_byte_limit(const transport_sent_cache_t *cache) {
  return cache->max_payload_bytes ? cache->max_payload_bytes
                                  : TRANSPORT_DEFAULT_RECOVERY_CACHE_BYTES;
}

bool transport_sent_cache_can_store(const transport_sent_cache_t *cache,
                                    const moq_object_t *object,
                                    bool allow_evict);

sent_object_cache_t *transport_sent_cache_find(transport_sent_cache_t *cache,
                                               const moq_track_id_t *track,
                                               uint64_t group_id,
                                               uint64_t object_id);
bool transport_sent_cache_store(transport_sent_cache_t *cache,
                                const moq_object_t *object,
                                uint16_t total_symbols, uint16_t data_symbols,
                                uint16_t symbol_size, bool allow_evict);
bool transport_sent_cache_release_object(transport_sent_cache_t *cache,
                                         const moq_track_id_t *track,
                                         uint64_t group_id, uint64_t object_id);
size_t transport_sent_cache_release_through(transport_sent_cache_t *cache,
                                            const moq_track_id_t *track,
                                            uint64_t group_id,
                                            uint64_t object_id);
size_t transport_sent_cache_release_track(transport_sent_cache_t *cache,
                                          const moq_track_id_t *track);
void transport_sent_cache_destroy(transport_sent_cache_t *cache);

typedef struct {
  fec_type_t type;
  size_t data_symbols;
  size_t parity_symbols;
  size_t symbol_size;
  fec_t *fec;
  uint64_t last_used_ns;
} transport_fec_cache_entry_t;

typedef struct {
  transport_fec_cache_entry_t entries[TRANSPORT_FEC_CACHE_SIZE];
  fec_memory_budget_t memory;
  uint64_t (*now_ns)(void *context);
  void *clock_context;
} transport_fec_cache_t;

fec_t *transport_fec_cache_get(transport_fec_cache_t *cache, fec_type_t type,
                               size_t data_symbols, size_t parity_symbols,
                               size_t symbol_size);
void transport_fec_cache_destroy(transport_fec_cache_t *cache);

typedef struct {
  uint8_t alias;
  bool is_keyframe;
  uint8_t priority;
  uint8_t path_id;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t symbol_index;
  uint16_t total_symbols;
  uint16_t data_symbols;
  uint16_t symbol_size;
  uint32_t original_size;
  uint16_t prev_block_k;
  uint16_t framed_row_len;
  bool symbol_framed;
  bool open_block;
  bool decode_framed_len;
  uint64_t send_time_ns;
  uint64_t origin_time_ns;
  uint64_t expires_at_ns;
  bool has_finite_record;
  bool explicit_unlimited;
  const uint8_t *symbol_bytes;
} transport_fec_symbol_spec_t;

static inline uint64_t
transport_sent_cache_expires_ns(const sent_object_cache_t *cached) {
  return cached ? cached->expires_at_ns : 0U;
}
uint64_t transport_fec_wire_budget_us(uint64_t expires_at_ns,
                                      bool explicit_unlimited, uint64_t now_ns);
bool transport_fec_build_symbol_packet(const transport_fec_symbol_spec_t *spec,
                                       uint8_t *dst, size_t dst_cap,
                                       size_t *out_packet_len,
                                       size_t *out_payload_len,
                                       transport_deadline_meta_t *out_deadline);

#endif
