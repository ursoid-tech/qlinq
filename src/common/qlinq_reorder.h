#ifndef QLINQ_REORDER_H
#define QLINQ_REORDER_H

#include "transport_internal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct qlinq_reorder_record {
  struct qlinq_reorder_record *next;
  size_t size;
  size_t charge;
  uint16_t symbol_index;
  uint16_t symbol_span;
  bool keyframe;
  bool has_playout_deadline;
  bool expired_placeholder;
  uint64_t playout_expires_ns;
  uint8_t priority;
  uint8_t data[];
} qlinq_reorder_record_t;

typedef struct qlinq_reorder_slot {
  qlinq_reorder_record_t *records;
  size_t bytes;
  size_t record_count;
  uint64_t object_id;
  int64_t received_at_ms;
  uint16_t next_symbol;
  uint16_t data_symbols;
  bool active;
  bool retired;
  bool symbol_framed;
} qlinq_reorder_slot_t;

typedef bool (*qlinq_reorder_emit_fn)(void *ctx, uint64_t group_id,
                                      uint64_t object_id, const uint8_t *data,
                                      size_t size, bool keyframe,
                                      uint8_t priority);

typedef enum {
  QLINQ_REORDER_OK = 0,
  QLINQ_REORDER_EMIT_FAILED,
  QLINQ_REORDER_LIMIT,
  QLINQ_REORDER_NO_MEMORY,
} qlinq_reorder_result_t;

#define QLINQ_REORDER_GROUP_SLOTS 2U

typedef struct qlinq_reorder_group {
  qlinq_reorder_slot_t *slots;
  size_t active_count;
  uint64_t group_id;
  uint64_t next_object_id;
  int64_t startup_at_ms;
  int64_t staged_at_ms;
  bool initialized;
  bool startup;
  bool exhausted; /* UINT64_MAX has been consumed in this group. */
} qlinq_reorder_group_t;

static inline bool qlinq_reorder_group_past(const qlinq_reorder_group_t *g,
                                            uint64_t object_id) {
  return g->exhausted || object_id < g->next_object_id;
}

static inline void qlinq_reorder_count_loss(uint64_t *lost, uint64_t count) {
  if (lost)
    *lost = count > UINT64_MAX - *lost ? UINT64_MAX : *lost + count;
}

typedef struct qlinq_reorder {
  qlinq_reorder_group_t groups[QLINQ_REORDER_GROUP_SLOTS];
  uint8_t head_slot;
  size_t capacity;
  size_t max_bytes;
  size_t bytes;
  bool awaiting_baseline;
  bool speculative_head;
  bool head_emitted;
  bool past_first_group;
  bool checkpoint_recovery;
  bool allow_fixedrate_heuristics;
  bool flush_on_group_change;
  qlinq_reorder_emit_fn emit;
  void (*expired)(void *ctx, uint64_t group_id, uint64_t object_id);
  transport_t *last_transport;
  bool emitting_has_playout_deadline;
  uint64_t emitting_expires_ns;
  void *emit_ctx;
  uint64_t *objects_lost;
} qlinq_reorder_t;

static inline qlinq_reorder_group_t *qlinq_reorder_head(qlinq_reorder_t *r) {
  return r ? &r->groups[r->head_slot & 1U] : NULL;
}

static inline const qlinq_reorder_group_t *
qlinq_reorder_head_const(const qlinq_reorder_t *r) {
  return r ? &r->groups[r->head_slot & 1U] : NULL;
}

static inline qlinq_reorder_group_t *qlinq_reorder_staged(qlinq_reorder_t *r) {
  return r ? &r->groups[(r->head_slot ^ 1U) & 1U] : NULL;
}

static inline const qlinq_reorder_group_t *
qlinq_reorder_staged_const(const qlinq_reorder_t *r) {
  return r ? &r->groups[(r->head_slot ^ 1U) & 1U] : NULL;
}

bool qlinq_reorder_init(qlinq_reorder_t *r, size_t capacity, size_t max_bytes,
                        bool checkpoint_recovery,
                        bool allow_fixedrate_heuristics,
                        bool flush_on_group_change, qlinq_reorder_emit_fn emit,
                        void *emit_ctx, uint64_t *objects_lost);

void qlinq_reorder_reset(qlinq_reorder_t *r);
void qlinq_reorder_destroy(qlinq_reorder_t *r);
bool qlinq_reorder_has_pending(const qlinq_reorder_t *r);
bool qlinq_reorder_has_pending_through(const qlinq_reorder_t *r,
                                       uint64_t group_id, uint64_t object_id);
size_t qlinq_reorder_pending_records(const qlinq_reorder_t *r);
size_t qlinq_reorder_pending_data_records(const qlinq_reorder_t *r);

bool qlinq_reorder_sync_baseline(qlinq_reorder_t *r, transport_conn_t *conn,
                                 const moq_track_id_t *track);

int64_t qlinq_reorder_deadline_ms(const qlinq_reorder_t *r,
                                  const transport_t *t, transport_conn_t *conn,
                                  const moq_track_id_t *track);

bool qlinq_reorder_advance_fixedrate(qlinq_reorder_t *r, transport_t *t,
                                     transport_conn_t *conn,
                                     const moq_track_id_t *track,
                                     int64_t now_ms, bool force_step);

bool qlinq_reorder_flush(qlinq_reorder_t *r);

qlinq_reorder_result_t qlinq_reorder_receive(qlinq_reorder_t *r, transport_t *t,
                                             transport_conn_t *conn,
                                             const moq_track_id_t *track,
                                             const transport_event_t *ev);

static inline bool qlinq_reorder_loss_already_counted(const qlinq_reorder_t *r,
                                                      uint64_t group_id,
                                                      uint64_t object_id) {
  if (!r || !r->capacity)
    return false;
  const qlinq_reorder_group_t *head = qlinq_reorder_head_const(r);
  if (head->initialized) {
    if (group_id < head->group_id)
      return true;
    if (group_id == head->group_id) {
      if (qlinq_reorder_group_past(head, object_id))
        return true;
      const qlinq_reorder_slot_t *s = &head->slots[object_id % r->capacity];
      return s->active && s->object_id == object_id && s->retired;
    }
  }
  const qlinq_reorder_group_t *staged = qlinq_reorder_staged_const(r);
  if (staged->initialized && group_id == staged->group_id) {
    if (qlinq_reorder_group_past(staged, object_id))
      return true;
    const qlinq_reorder_slot_t *s = &staged->slots[object_id % r->capacity];
    return s->active && s->object_id == object_id && s->retired;
  }
  return false;
}

bool qlinq_reorder_object_lost(qlinq_reorder_t *r, transport_t *t,
                               transport_conn_t *conn,
                               const moq_track_id_t *track,
                               const transport_event_t *ev);

#endif
