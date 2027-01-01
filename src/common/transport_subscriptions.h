#ifndef QLINQ_TRANSPORT_SUBSCRIPTIONS_H
#define QLINQ_TRANSPORT_SUBSCRIPTIONS_H

#include "transport.h"
#include "transport_recovery_state.h"

#include "quicly.h"

#define TRANSPORT_SUBSCRIPTION_RETIRED_RING 64U

typedef struct {
  moq_track_id_t track_id;
  uint64_t sub_id;
  bool active;
  bool pending_unsubscribe;
  bool scheduler_deferred;
  uint64_t sub_seq;
  uint64_t subblock_cohort_id;
  uint64_t scheduler_defer_until_ns;
  quicly_stream_t *stream; /* egress stream for publishing */
  transport_subscription_state_t *state;
} track_subscription_t;

typedef struct {
  uint64_t sub_id;
  uint8_t type;
  uint8_t flags;
} transport_retired_sub_t;

typedef enum {
  TRANSPORT_SUB_RETIRED_CHECKPOINT = 1,
  TRANSPORT_SUB_RETIRED_DATAGRAM = 2,
  TRANSPORT_SUB_RETIRED_RELIABLE = 3
} transport_retired_kind_t;

typedef struct {
  track_subscription_t *entries;
  size_t capacity;
  uint16_t *id_buckets; /* entry index plus one; 0 is empty */
  size_t bucket_mask;
  uint64_t next_generation;
  uint64_t next_cmd_seq;
  uint64_t next_sub_id;
  uint16_t active_count;
  uint16_t pending_unsubscribe_count;
  transport_retired_sub_t retired[TRANSPORT_SUBSCRIPTION_RETIRED_RING];
  size_t retired_cursor;
  uint64_t evicted_retired_max_id;
  uint64_t max_retired_checkpoint_sub_id;
  uint64_t max_retired_datagram_sub_id;
  uint64_t max_retired_reliable_sub_id;
} transport_subscription_table_t;

bool transport_subscriptions_init(transport_subscription_table_t *table,
                                  size_t capacity);
void transport_subscriptions_destroy(transport_subscription_table_t *table);
size_t
transport_subscriptions_count(const transport_subscription_table_t *table);

track_subscription_t *transport_subscriptions_find_entry_by_id(
    const transport_subscription_table_t *table, uint64_t sub_id);

static inline transport_subscription_state_t *
transport_subscriptions_get_state(const transport_subscription_table_t *table,
                                  uint64_t sub_id) {
  track_subscription_t *entry =
      transport_subscriptions_find_entry_by_id(table, sub_id);
  return entry ? entry->state : NULL;
}

int transport_subscriptions_find_by_id(
    const transport_subscription_table_t *table, uint64_t sub_id,
    moq_track_id_t *out_track);
int transport_subscriptions_find_retired_by_id(
    const transport_subscription_table_t *table, uint64_t sub_id,
    moq_track_id_t *out_track);
bool transport_subscriptions_is_retired(
    const transport_subscription_table_t *table, uint64_t sub_id,
    transport_retired_kind_t kind);
int transport_subscriptions_find_id(const transport_subscription_table_t *table,
                                    const moq_track_id_t *track,
                                    uint64_t *out_sub_id);
track_subscription_t *
transport_subscriptions_find(transport_subscription_table_t *table,
                             const moq_track_id_t *track);
const track_subscription_t *
transport_subscriptions_find_const(const transport_subscription_table_t *table,
                                   const moq_track_id_t *track);
bool transport_subscriptions_contains(
    const transport_subscription_table_t *table, const moq_track_id_t *track);
bool transport_subscriptions_add(transport_subscription_table_t *table,
                                 moq_track_type_t type, uint8_t flags,
                                 const char *name, uint64_t sub_id);
void transport_subscriptions_retire(transport_subscription_table_t *table,
                                    uint64_t sub_id);
void transport_subscriptions_remove(transport_subscription_table_t *table,
                                    moq_track_type_t type, const char *name);
void transport_subscriptions_clear_stream(transport_subscription_table_t *table,
                                          quicly_stream_t *stream);
uint64_t
transport_subscriptions_allocate_id(transport_subscription_table_t *table);

#endif
