#include "transport_subscriptions.h"

#include "quicly/streambuf.h"

#include <stdlib.h>
#include <string.h>

bool transport_subscriptions_init(transport_subscription_table_t *table,
                                  size_t capacity) {
  if (!table || capacity == 0 || capacity > TRANSPORT_HARD_MAX_SUBSCRIPTIONS)
    return false;
  track_subscription_t *entries = calloc(capacity, sizeof(*entries));
  if (!entries)
    return false;
  transport_subscriptions_destroy(table);
  table->entries = entries;
  table->capacity = capacity;
  return true;
}

void transport_subscriptions_destroy(transport_subscription_table_t *table) {
  if (!table)
    return;
  for (size_t alias = 0; alias <= UINT8_MAX; alias++)
    free(table->states[alias]);
  free(table->entries);
  memset(table, 0, sizeof(*table));
}

size_t
transport_subscriptions_count(const transport_subscription_table_t *table) {
  if (!table)
    return 0;
  size_t count = 0;
  for (size_t i = 0; i < table->capacity; i++)
    count += table->entries[i].active ? 1U : 0U;
  return count;
}

static bool track_matches(const moq_track_id_t *track, moq_track_type_t type,
                          const char *name) {
  return track && name && track->type == type && strcmp(track->name, name) == 0;
}

static size_t find_track_index(const transport_subscription_table_t *table,
                               const moq_track_id_t *track) {
  if (!table || !track)
    return SIZE_MAX;
  for (size_t i = 0; i < table->capacity; i++) {
    const track_subscription_t *entry = &table->entries[i];
    if (entry->active &&
        track_matches(&entry->track_id, track->type, track->name))
      return i;
  }
  return SIZE_MAX;
}

int transport_subscriptions_find_by_alias(
    const transport_subscription_table_t *table, uint8_t alias,
    moq_track_id_t *out_track) {
  if (!table || !out_track)
    return -1;
  memset(out_track, 0, sizeof(*out_track));
  uint16_t slot = table->alias_entry[alias];
  if (slot == 0)
    return -1;
  *out_track = table->entries[slot - 1U].track_id;
  return 0;
}

int transport_subscriptions_find_retired_by_alias(
    const transport_subscription_table_t *table, uint8_t alias,
    moq_track_id_t *out_track) {
  if (!table || !out_track)
    return -1;
  memset(out_track, 0, sizeof(*out_track));
  if (table->alias_entry[alias] != 0 || !table->retired_alias[alias])
    return -1;
  out_track->type = (moq_track_type_t)table->retired_type[alias];
  out_track->flags = table->retired_flags[alias];
  return 0;
}

int transport_subscriptions_find_alias(
    const transport_subscription_table_t *table, const moq_track_id_t *track,
    uint8_t *out_alias) {
  const track_subscription_t *entry =
      transport_subscriptions_find_const(table, track);
  if (!entry || !out_alias)
    return -1;
  *out_alias = entry->alias;
  return 0;
}

track_subscription_t *
transport_subscriptions_find(transport_subscription_table_t *table,
                             const moq_track_id_t *track) {
  size_t index = find_track_index(table, track);
  return index == SIZE_MAX ? NULL : &table->entries[index];
}

const track_subscription_t *
transport_subscriptions_find_const(const transport_subscription_table_t *table,
                                   const moq_track_id_t *track) {
  size_t index = find_track_index(table, track);
  return index == SIZE_MAX ? NULL : &table->entries[index];
}

bool transport_subscriptions_contains(
    const transport_subscription_table_t *table, const moq_track_id_t *track) {
  return transport_subscriptions_find_const(table, track) != NULL;
}

bool transport_subscriptions_add(transport_subscription_table_t *table,
                                 moq_track_type_t type, uint8_t flags,
                                 const char *name, uint8_t alias) {
  if (!table || !table->entries || !name)
    return false;
  size_t name_len = strnlen(name, sizeof(table->entries[0].track_id.name));
  if (name_len >= sizeof(table->entries[0].track_id.name))
    return false;
  for (size_t i = 0; i < table->capacity; i++) {
    const track_subscription_t *entry = &table->entries[i];
    if (entry->active && entry->alias == alias &&
        !track_matches(&entry->track_id, type, name))
      return false;
  }
  for (size_t i = 0; i < table->capacity; i++) {
    track_subscription_t *entry = &table->entries[i];
    if (entry->active && track_matches(&entry->track_id, type, name)) {
      if (entry->track_id.flags != flags)
        return false; /* An active subscription has one immutable mode. */
      if (entry->alias != alias) {
        table->retired_alias[entry->alias] = true;
        table->retired_type[entry->alias] = (uint8_t)entry->track_id.type;
        table->retired_flags[entry->alias] = entry->track_id.flags;
        table->retired_seq[entry->alias] = ++table->next_cmd_seq;
        table->retired_unsub_end[entry->alias] = UINT64_MAX;
        table->states[alias] = table->states[entry->alias];
        table->states[entry->alias] = NULL;
        memset(table->states[alias], 0, sizeof(*table->states[alias]));
        table->states[alias]->generation = ++table->next_generation;
        entry->sub_seq = ++table->next_cmd_seq;
      }
      table->alias_entry[entry->alias] = 0;
      table->alias_entry[alias] = (uint16_t)(i + 1U);
      table->retired_alias[alias] = false;
      entry->alias = alias;
      if (alias >= 8U)
        table->next_dynamic_alias =
            alias == UINT8_MAX ? 8U : (uint8_t)(alias + 1U);
      return true;
    }
  }
  for (size_t i = 0; i < table->capacity; i++) {
    track_subscription_t *entry = &table->entries[i];
    if (!entry->active) {
      transport_subscription_state_t *state = calloc(1, sizeof(*state));
      if (!state)
        return false;
      state->generation = ++table->next_generation;
      table->states[alias] = state;
      memset(entry, 0, sizeof(*entry));
      entry->track_id.type = type;
      entry->track_id.flags = flags;
      memcpy(entry->track_id.name, name, name_len + 1U);
      entry->alias = alias;
      entry->active = true;
      entry->sub_seq = ++table->next_cmd_seq;
      table->alias_entry[alias] = (uint16_t)(i + 1U);
      table->retired_alias[alias] = false;
      if (alias >= 8U)
        table->next_dynamic_alias =
            alias == UINT8_MAX ? 8U : (uint8_t)(alias + 1U);
      return true;
    }
  }
  return false;
}

void transport_subscriptions_retire_stream(
    transport_subscription_table_t *table, uint8_t alias, uint64_t unsub_end) {
  if (!table || table->alias_entry[alias] == 0)
    return;
  const track_subscription_t *entry =
      &table->entries[table->alias_entry[alias] - 1U];
  table->retired_alias[alias] = true;
  table->retired_type[alias] = (uint8_t)entry->track_id.type;
  table->retired_flags[alias] = entry->track_id.flags;
  table->retired_seq[alias] = ++table->next_cmd_seq;
  table->retired_unsub_end[alias] = unsub_end;
}

void transport_subscriptions_retire(transport_subscription_table_t *table,
                                    uint8_t alias) {
  transport_subscriptions_retire_stream(table, alias, UINT64_MAX);
}

/* reclaim retired aliases whose unsubscribe preceded an active peer frame */
void transport_subscriptions_confirm_peer_sync(
    transport_subscription_table_t *table, uint8_t alias) {
  if (!table || table->alias_entry[alias] == 0)
    return;
  uint64_t active_seq = table->entries[table->alias_entry[alias] - 1U].sub_seq;
  for (size_t i = 0; i <= UINT8_MAX; i++) {
    if (table->alias_entry[i] == 0 && table->retired_alias[i] &&
        table->retired_seq[i] < active_seq)
      table->retired_alias[i] = false;
  }
}

/* reclaim oldest retired alias whose UNSUBSCRIBE was ACKed on control stream */
bool transport_subscriptions_reclaim_acked(
    transport_subscription_table_t *table, int first_dynamic_alias,
    uint64_t acked_end) {
  if (!table || first_dynamic_alias < 0 || first_dynamic_alias > UINT8_MAX)
    return false;
  size_t oldest = SIZE_MAX;
  for (size_t i = (size_t)first_dynamic_alias; i <= UINT8_MAX; i++) {
    if (table->alias_entry[i] != 0 || table->states[i] != NULL ||
        !table->retired_alias[i] || table->retired_unsub_end[i] > acked_end)
      continue;
    if (oldest == SIZE_MAX ||
        table->retired_seq[i] < table->retired_seq[oldest])
      oldest = i;
  }
  if (oldest == SIZE_MAX)
    return false;
  uint64_t seq = table->retired_seq[oldest];
  for (size_t i = 0; i <= UINT8_MAX; i++) {
    if (table->alias_entry[i] == 0 && !table->states[i] &&
        table->retired_alias[i] && table->retired_unsub_end[i] <= acked_end &&
        table->retired_seq[i] <= seq)
      table->retired_alias[i] = false;
  }
  return true;
}

void transport_subscriptions_remove(transport_subscription_table_t *table,
                                    moq_track_type_t type, const char *name) {
  if (!table || !name)
    return;
  for (size_t i = 0; i < table->capacity; i++) {
    track_subscription_t *entry = &table->entries[i];
    if (entry->active && track_matches(&entry->track_id, type, name)) {
      entry->active = false;
      table->alias_entry[entry->alias] = 0;
      free(table->states[entry->alias]);
      table->states[entry->alias] = NULL;
      if (entry->stream)
        quicly_streambuf_egress_shutdown(entry->stream);
      entry->stream = NULL;
      return;
    }
  }
}

void transport_subscriptions_clear_stream(transport_subscription_table_t *table,
                                          quicly_stream_t *stream) {
  if (!table || !stream)
    return;
  for (size_t i = 0; i < table->capacity; i++) {
    track_subscription_t *entry = &table->entries[i];
    if (entry->active && entry->stream == stream)
      entry->stream = NULL;
  }
}

int transport_subscriptions_next_alias(
    const transport_subscription_table_t *table, int first_dynamic_alias) {
  if (!table || first_dynamic_alias < 0 || first_dynamic_alias > UINT8_MAX)
    return -1;
  for (int alias = first_dynamic_alias; alias <= UINT8_MAX; alias++) {
    if (!table->states[alias])
      return alias;
  }
  return -1;
}

int transport_subscriptions_allocate_alias(
    const transport_subscription_table_t *table, int first_dynamic_alias) {
  if (!table || first_dynamic_alias < 0 || first_dynamic_alias > UINT8_MAX)
    return -1;
  int span = (UINT8_MAX + 1) - first_dynamic_alias;
  int start = (int)table->next_dynamic_alias >= first_dynamic_alias
                  ? (int)table->next_dynamic_alias
                  : first_dynamic_alias;
  for (int offset = 0; offset < span; offset++) {
    int alias =
        first_dynamic_alias + ((start - first_dynamic_alias + offset) % span);
    if (!table->states[alias] && !table->retired_alias[alias])
      return alias;
  }
  return -1;
}
