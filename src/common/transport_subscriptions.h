#ifndef QLINQ_TRANSPORT_SUBSCRIPTIONS_H
#define QLINQ_TRANSPORT_SUBSCRIPTIONS_H

#include "transport.h"
#include "transport_recovery_state.h"

#include "quicly.h"

typedef struct {
  moq_track_id_t track_id;
  uint8_t alias;
  bool active;
  uint64_t sub_seq;
  quicly_stream_t *stream; /* egress stream for publishing */
} track_subscription_t;

typedef struct {
  track_subscription_t *entries;
  size_t capacity;
  uint64_t next_generation;
  uint64_t next_cmd_seq;
  uint8_t next_dynamic_alias;
  uint16_t alias_entry[UINT8_MAX + 1U]; /* entry index plus one */
  bool retired_alias[UINT8_MAX + 1U];
  uint8_t retired_type[UINT8_MAX + 1U];
  uint8_t retired_flags[UINT8_MAX + 1U];
  uint64_t retired_seq[UINT8_MAX + 1U];
  uint64_t retired_unsub_end[UINT8_MAX + 1U];
  transport_subscription_state_t *states[UINT8_MAX + 1U];
} transport_subscription_table_t;

static inline transport_subscription_state_t *
transport_subscriptions_get_state(const transport_subscription_table_t *table,
                                  uint8_t alias) {
  return table ? table->states[alias] : NULL;
}

bool transport_subscriptions_init(transport_subscription_table_t *table,
                                  size_t capacity);
void transport_subscriptions_destroy(transport_subscription_table_t *table);
size_t
transport_subscriptions_count(const transport_subscription_table_t *table);

int transport_subscriptions_find_by_alias(
    const transport_subscription_table_t *table, uint8_t alias,
    moq_track_id_t *out_track);
int transport_subscriptions_find_retired_by_alias(
    const transport_subscription_table_t *table, uint8_t alias,
    moq_track_id_t *out_track);
int transport_subscriptions_find_alias(
    const transport_subscription_table_t *table, const moq_track_id_t *track,
    uint8_t *out_alias);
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
                                 const char *name, uint8_t alias);
void transport_subscriptions_retire(transport_subscription_table_t *table,
                                    uint8_t alias);
void transport_subscriptions_retire_stream(
    transport_subscription_table_t *table, uint8_t alias, uint64_t unsub_end);
void transport_subscriptions_confirm_peer_sync(
    transport_subscription_table_t *table, uint8_t alias);
bool transport_subscriptions_reclaim_acked(
    transport_subscription_table_t *table, int first_dynamic_alias,
    uint64_t acked_end);
void transport_subscriptions_remove(transport_subscription_table_t *table,
                                    moq_track_type_t type, const char *name);
void transport_subscriptions_clear_stream(transport_subscription_table_t *table,
                                          quicly_stream_t *stream);
int transport_subscriptions_next_alias(
    const transport_subscription_table_t *table, int first_dynamic_alias);
int transport_subscriptions_allocate_alias(
    const transport_subscription_table_t *table, int first_dynamic_alias);

#endif
