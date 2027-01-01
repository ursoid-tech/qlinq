#include "transport_subscriptions.h"

#include "transport_tracks.h"
#include "transport_wire.h"

#include "quicly/streambuf.h"

#include <stdlib.h>
#include <string.h>

static size_t sub_id_hash(uint64_t sub_id) {
  uint64_t h = sub_id * UINT64_C(0x9e3779b97f4a7c15);
  return (size_t)(h ^ (h >> 32U));
}

static size_t bucket_count_for(size_t capacity) {
  size_t count = 16U;
  while (count < capacity * 2U)
    count <<= 1U;
  return count;
}

static void bucket_insert(transport_subscription_table_t *table,
                          uint64_t sub_id, size_t entry_index) {
  size_t mask = table->bucket_mask;
  size_t slot = sub_id_hash(sub_id) & mask;
  while (table->id_buckets[slot] != 0)
    slot = (slot + 1U) & mask;
  table->id_buckets[slot] = (uint16_t)(entry_index + 1U);
}

static void bucket_remove(transport_subscription_table_t *table,
                          uint64_t sub_id) {
  if (!table->id_buckets)
    return;
  size_t mask = table->bucket_mask;
  size_t slot = sub_id_hash(sub_id) & mask;
  while (table->id_buckets[slot] != 0) {
    size_t idx = table->id_buckets[slot] - 1U;
    if (table->entries[idx].sub_id == sub_id)
      break;
    slot = (slot + 1U) & mask;
  }
  if (table->id_buckets[slot] == 0)
    return;
  /* backward-shift deletion keeps probe chains valid without tombstones */
  size_t hole = slot;
  size_t cur = (hole + 1U) & mask;
  while (table->id_buckets[cur] != 0) {
    size_t idx = table->id_buckets[cur] - 1U;
    size_t home = sub_id_hash(table->entries[idx].sub_id) & mask;
    size_t dist_cur = (cur - home) & mask;
    size_t dist_hole = (hole - home) & mask;
    if (dist_hole < dist_cur) {
      table->id_buckets[hole] = table->id_buckets[cur];
      hole = cur;
    }
    cur = (cur + 1U) & mask;
  }
  table->id_buckets[hole] = 0;
}

bool transport_subscriptions_init(transport_subscription_table_t *table,
                                  size_t capacity) {
  if (!table || capacity == 0 || capacity > TRANSPORT_HARD_MAX_SUBSCRIPTIONS)
    return false;
  size_t bcount = bucket_count_for(capacity);
  track_subscription_t *entries = calloc(capacity, sizeof(*entries));
  uint16_t *buckets = calloc(bcount, sizeof(*buckets));
  if (!entries || !buckets) {
    free(entries);
    free(buckets);
    return false;
  }
  transport_subscriptions_destroy(table);
  table->entries = entries;
  table->capacity = capacity;
  table->id_buckets = buckets;
  table->bucket_mask = bcount - 1U;
  table->next_sub_id = 1U;
  return true;
}

void transport_subscriptions_destroy(transport_subscription_table_t *table) {
  if (!table)
    return;
  if (table->entries) {
    for (size_t i = 0; i < table->capacity; i++)
      free(table->entries[i].state);
  }
  free(table->entries);
  free(table->id_buckets);
  memset(table, 0, sizeof(*table));
}

size_t
transport_subscriptions_count(const transport_subscription_table_t *table) {
  return table ? table->active_count : 0;
}

static bool track_matches(const moq_track_id_t *track, moq_track_type_t type,
                          const char *name) {
  return track && name && track->type == type && strcmp(track->name, name) == 0;
}

static size_t find_track_index(const transport_subscription_table_t *table,
                               const moq_track_id_t *track) {
  if (!table || !track || table->active_count == 0)
    return SIZE_MAX;
  for (size_t i = 0; i < table->capacity; i++) {
    const track_subscription_t *entry = &table->entries[i];
    if (entry->active &&
        track_matches(&entry->track_id, track->type, track->name))
      return i;
  }
  return SIZE_MAX;
}

track_subscription_t *transport_subscriptions_find_entry_by_id(
    const transport_subscription_table_t *table, uint64_t sub_id) {
  if (!table || !table->id_buckets || sub_id == 0 || table->active_count == 0)
    return NULL;
  size_t mask = table->bucket_mask;
  size_t slot = sub_id_hash(sub_id) & mask;
  while (table->id_buckets[slot] != 0) {
    track_subscription_t *entry = &table->entries[table->id_buckets[slot] - 1U];
    if (entry->active && entry->sub_id == sub_id)
      return entry;
    slot = (slot + 1U) & mask;
  }
  return NULL;
}

int transport_subscriptions_find_by_id(
    const transport_subscription_table_t *table, uint64_t sub_id,
    moq_track_id_t *out_track) {
  if (!table || !out_track)
    return -1;
  const track_subscription_t *entry =
      transport_subscriptions_find_entry_by_id(table, sub_id);
  if (!entry) {
    memset(out_track, 0, sizeof(*out_track));
    return -1;
  }
  *out_track = entry->track_id;
  return 0;
}

int transport_subscriptions_find_retired_by_id(
    const transport_subscription_table_t *table, uint64_t sub_id,
    moq_track_id_t *out_track) {
  if (!table || !out_track || sub_id == 0)
    return -1;
  memset(out_track, 0, sizeof(*out_track));
  if (transport_subscriptions_find_entry_by_id(table, sub_id) != NULL)
    return -1;
  for (size_t i = 0; i < TRANSPORT_SUBSCRIPTION_RETIRED_RING; i++) {
    if (table->retired[i].sub_id == sub_id) {
      out_track->type = (moq_track_type_t)table->retired[i].type;
      out_track->flags = table->retired[i].flags;
      return 0;
    }
  }
  return -1;
}

bool transport_subscriptions_is_retired(
    const transport_subscription_table_t *table, uint64_t sub_id,
    transport_retired_kind_t kind) {
  if (!table || sub_id == 0 || sub_id > QLINQ_WIRE_MAX_SUB_ID)
    return false;
  if (transport_subscriptions_find_entry_by_id(table, sub_id) != NULL)
    return false;
  for (size_t i = 0; i < TRANSPORT_SUBSCRIPTION_RETIRED_RING; i++) {
    if (table->retired[i].sub_id == sub_id) {
      moq_track_id_t track = {.type = (moq_track_type_t)table->retired[i].type,
                              .flags = table->retired[i].flags};
      if (kind == TRANSPORT_SUB_RETIRED_RELIABLE)
        return (track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0;
      if (kind == TRANSPORT_SUB_RETIRED_DATAGRAM)
        return (track.flags & MOQ_TRACK_FLAG_RELIABLE) == 0;
      return transport_track_profile(&track).checkpoint_recovery;
    }
  }
  if (sub_id > table->evicted_retired_max_id)
    return false;
  if (kind == TRANSPORT_SUB_RETIRED_RELIABLE)
    return sub_id <= table->max_retired_reliable_sub_id;
  if (kind == TRANSPORT_SUB_RETIRED_DATAGRAM)
    return sub_id <= table->max_retired_datagram_sub_id;
  return sub_id <= table->max_retired_checkpoint_sub_id;
}

int transport_subscriptions_find_id(const transport_subscription_table_t *table,
                                    const moq_track_id_t *track,
                                    uint64_t *out_sub_id) {
  const track_subscription_t *entry =
      transport_subscriptions_find_const(table, track);
  if (!entry || !out_sub_id)
    return -1;
  *out_sub_id = entry->sub_id;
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
                                 const char *name, uint64_t sub_id) {
  if (!table || !table->entries || !table->id_buckets || !name || sub_id == 0 ||
      sub_id > QLINQ_WIRE_MAX_SUB_ID)
    return false;
  size_t name_len = strnlen(name, sizeof(table->entries[0].track_id.name));
  if (name_len >= sizeof(table->entries[0].track_id.name))
    return false;

  const track_subscription_t *by_id =
      transport_subscriptions_find_entry_by_id(table, sub_id);
  if (by_id && !track_matches(&by_id->track_id, type, name))
    return false;

  for (size_t i = 0; i < table->capacity; i++) {
    track_subscription_t *entry = &table->entries[i];
    if (entry->active && track_matches(&entry->track_id, type, name)) {
      if (entry->track_id.flags != flags)
        return false; /* an active subscription has one immutable mode */
      if (entry->sub_id != sub_id) {
        transport_subscriptions_retire(table, entry->sub_id);
        bucket_remove(table, entry->sub_id);
        if (entry->stream)
          quicly_streambuf_egress_shutdown(entry->stream);
        entry->stream = NULL;
        memset(entry->state, 0, sizeof(*entry->state));
        entry->state->generation = ++table->next_generation;
        entry->sub_seq = ++table->next_cmd_seq;
        entry->subblock_cohort_id = 0;
        entry->scheduler_deferred = false;
        entry->scheduler_defer_until_ns = 0;
        entry->sub_id = sub_id;
        bucket_insert(table, sub_id, i);
      }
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
      memset(entry, 0, sizeof(*entry));
      entry->track_id.type = type;
      entry->track_id.flags = flags;
      memcpy(entry->track_id.name, name, name_len + 1U);
      entry->sub_id = sub_id;
      entry->active = true;
      entry->state = state;
      entry->sub_seq = ++table->next_cmd_seq;
      table->active_count++;
      bucket_insert(table, sub_id, i);
      return true;
    }
  }
  return false;
}

void transport_subscriptions_retire(transport_subscription_table_t *table,
                                    uint64_t sub_id) {
  if (!table || sub_id == 0)
    return;
  const track_subscription_t *entry =
      transport_subscriptions_find_entry_by_id(table, sub_id);
  if (!entry)
    return;
  transport_retired_sub_t evicted = table->retired[table->retired_cursor];
  if (evicted.sub_id > table->evicted_retired_max_id)
    table->evicted_retired_max_id = evicted.sub_id;
  table->retired[table->retired_cursor] =
      (transport_retired_sub_t){.sub_id = sub_id,
                                .type = (uint8_t)entry->track_id.type,
                                .flags = entry->track_id.flags};
  table->retired_cursor =
      (table->retired_cursor + 1U) % TRANSPORT_SUBSCRIPTION_RETIRED_RING;
  if ((entry->track_id.flags & MOQ_TRACK_FLAG_RELIABLE) != 0) {
    if (sub_id > table->max_retired_reliable_sub_id)
      table->max_retired_reliable_sub_id = sub_id;
  } else {
    if (sub_id > table->max_retired_datagram_sub_id)
      table->max_retired_datagram_sub_id = sub_id;
    if (transport_track_profile(&entry->track_id).checkpoint_recovery &&
        sub_id > table->max_retired_checkpoint_sub_id)
      table->max_retired_checkpoint_sub_id = sub_id;
  }
}

void transport_subscriptions_remove(transport_subscription_table_t *table,
                                    moq_track_type_t type, const char *name) {
  if (!table || !name)
    return;
  for (size_t i = 0; i < table->capacity; i++) {
    track_subscription_t *entry = &table->entries[i];
    if (entry->active && track_matches(&entry->track_id, type, name)) {
      if (entry->pending_unsubscribe && table->pending_unsubscribe_count)
        table->pending_unsubscribe_count--;
      entry->pending_unsubscribe = false;
      entry->active = false;
      if (table->active_count > 0)
        table->active_count--;
      entry->scheduler_deferred = false;
      entry->scheduler_defer_until_ns = 0;
      bucket_remove(table, entry->sub_id);
      entry->sub_id = 0;
      free(entry->state);
      entry->state = NULL;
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

uint64_t
transport_subscriptions_allocate_id(transport_subscription_table_t *table) {
  if (!table || table->next_sub_id == 0 ||
      table->next_sub_id > QLINQ_WIRE_MAX_SUB_ID)
    return 0;
  return table->next_sub_id++;
}
