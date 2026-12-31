#ifndef QLINQ_TRANSPORT_MEMORY_H
#define QLINQ_TRANSPORT_MEMORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TRANSPORT_ARENA_MAX_FALLBACKS 1024U

typedef struct {
  uint8_t *buffer;
  size_t capacity;
  size_t offset;
  void *fallbacks[TRANSPORT_ARENA_MAX_FALLBACKS];
  size_t fallback_count;
} arena_t;

bool transport_arena_init(arena_t *arena, size_t capacity);
void transport_arena_destroy(arena_t *arena);
void *transport_arena_alloc(arena_t *arena, size_t size);
void transport_arena_reset(arena_t *arena);

#define TRANSPORT_DGRAM_POOL_SLOTS 256U
#define TRANSPORT_DGRAM_POOL_SLOT_SIZE 1600U

typedef struct {
  uint8_t *storage;
  void *free_head;
  size_t slot_size;
  uint16_t slot_count;
} transport_slab_pool_t;

void transport_slab_pool_init(transport_slab_pool_t *pool, uint16_t slot_count,
                              size_t slot_size);
void transport_slab_pool_destroy(transport_slab_pool_t *pool);
void *transport_slab_pool_alloc(transport_slab_pool_t *pool, size_t size);
bool transport_slab_pool_owns(const transport_slab_pool_t *pool,
                              const void *ptr);
void transport_slab_pool_free(transport_slab_pool_t *pool, void *ptr);

typedef struct {
  /* Set only while indexed in a connection; standalone allocators leave NULL.
   */
  struct transport_conn_t *owner;
  uint16_t hash_next; /* Slot index + 1; zero terminates the bucket chain. */
  uint64_t track_id;
  uint64_t group_id;
  uint64_t object_id;
  uint16_t total_symbols;
  uint16_t data_symbols;
  uint16_t symbol_size;
  uint32_t original_size;
  uint16_t received_count;
  uint16_t max_received_symbol;
  uint16_t ir_slack;
  uint16_t capacity_symbols;
  uint16_t capacity_symbol_size;
  uint8_t **buffers;
  uint8_t *buffer_storage;
  bool *received_mask;
  bool *missing_mask;
  bool *delivered_mask;
  uint16_t *missing_indices;
  uint8_t priority;
  uint8_t gap_opened_path;
  bool is_keyframe;
  bool k_known;
  bool total_known;
  bool symbol_framed;
  bool pooled;
  bool nack_sent;
  bool prefix_nack_only;
  bool gap_opened;
  bool gap_forced;
  bool has_playout_deadline;
  bool playout_unlimited;
  bool nack_deadline_suppressed;
  int64_t first_symbol_time_ms;
  uint64_t first_symbol_time_ns;
  int64_t gap_opened_at_ms;
  uint64_t gap_opened_at_ns;
  uint64_t gap_opened_send_ns;
  int64_t last_activity_time_ms;
  int64_t delivery_retry_at_ms;
  bool completion_dispatching;
  bool fec_decoded;
  int64_t last_nack_time_ms;
  uint64_t last_nack_time_ns;
  uint64_t playout_expires_ns;
  uint64_t owd_deduct_us;
  uint64_t origin_elapsed_ns;
} frame_assembler_t;

void transport_assembler_release(frame_assembler_t *assembler);
bool transport_assembler_grow(frame_assembler_t *assembler, uint16_t symbols,
                              uint16_t symbol_size);
size_t transport_assembler_capacity_bytes(const frame_assembler_t *assembler);
size_t transport_assembler_required_bytes(uint16_t symbols,
                                          uint16_t symbol_size);

#endif
