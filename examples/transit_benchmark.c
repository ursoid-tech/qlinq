/* sustained public-API workload using same-host CLOCK_MONOTONIC timestamps */
#include "qlinq.h"
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#define HIST_BINS 10001U     /* 1 ms bins; final bin contains >=10 seconds */
#define US_HIST_BINS 100001U /* 100 us bins; final bin contains >=10 seconds   \
                              */
#define SEEN_SLOTS (1U << 20)
#define SOURCE_SECONDS 3601U /* maximum run plus its final partial second */
#define MAX_LANES 2U
#define DEFAULT_PRODUCER_QUEUE 16384U

typedef enum {
  WORKLOAD_CONTINUOUS = 0,
  WORKLOAD_AUDIO = 1,
  WORKLOAD_VIDEO = 2
} workload_kind_t;

typedef struct {
  uint64_t id;
  uint64_t produced_at_ns;
} scheduled_item_t;

typedef struct {
  const char *name;
  qlinq_delivery_t delivery;
  qlinq_stream_t *stream;
  scheduled_item_t *queue;
  size_t head, count, capacity;
  uint64_t offered, admitted, blocked, expired_unadmitted, send_attempts;
  uint64_t received, bytes, received_late;
  uint64_t blocked_since_ns, max_admit_wait_ns;
  uint64_t last_receive_ns, max_gap_ns;
} lane_state_t;

typedef struct {
  uint64_t offered, admitted, blocked, expired_unadmitted, received, bytes,
      duplicates, corrupt, stale, send_attempts;
  uint64_t hist[HIST_BINS], interval_hist[HIST_BINS];
  uint64_t *us_hist;
  uint64_t *seen, last_receive_ns, max_gap_ns;
  uint64_t deadline_ns, received_late;
  lane_state_t lanes[MAX_LANES];
  size_t lane_count;
  struct {
    uint64_t offered, admitted, expired, received, late;
  } source_cohorts[SOURCE_SECONDS];
} measurements_t;

typedef struct {
  measurements_t *measurements;
  const uint8_t *expected_payload;
  size_t record_bytes;
  const uint64_t *start;
} record_consumer_t;

/* use realtime clock when requested for multi-host synchronization */
static uint64_t now_ns(void) {
  struct timespec ts;
  clockid_t clk = CLOCK_MONOTONIC;
  if (getenv("QLINQ_CLOCK_REALTIME"))
    clk = CLOCK_REALTIME;
  clock_gettime(clk, &ts);
  return (uint64_t)ts.tv_sec * 1000000000U + ts.tv_nsec;
}

static void put64(uint8_t *p, uint64_t value) {
  for (size_t i = 0; i < 8; i++)
    p[7 - i] = value >> (8 * i);
}

static uint64_t get64(const uint8_t *p) {
  uint64_t value = 0;
  for (size_t i = 0; i < 8; i++)
    value = (value << 8) | p[i];
  return value;
}

static void consume_record(record_consumer_t *consumer,
                           const qlinq_record_t *record,
                           qlinq_delivery_t delivery) {
  measurements_t *m = consumer->measurements;
  uint64_t received_at = now_ns();
  const uint8_t *data = record->data;
  size_t record_bytes = consumer->record_bytes;
  uint64_t start = *consumer->start;
  if (record->size != record_bytes ||
      memcmp(data + 16, consumer->expected_payload + 16, record_bytes - 16)) {
    m->corrupt++;
    return;
  }
  uint64_t id = get64(data), produced_at = get64(data + 8);
  bool realtime = getenv("QLINQ_CLOCK_REALTIME") != NULL;
  if (!id || !start ||
      (!realtime && (produced_at < start || produced_at > received_at ||
                     (produced_at - start) / 1000000000U >= SOURCE_SECONDS))) {
    m->corrupt++;
    return;
  }
  lane_state_t *lane = &m->lanes[(id - 1U) % m->lane_count];
  if (lane->delivery != delivery) {
    m->corrupt++;
    return;
  }
  if (m->seen[id % SEEN_SLOTS] == id) {
    m->duplicates++;
    return;
  }
  if (m->seen[id % SEEN_SLOTS] > id) {
    m->stale++;
    return;
  }

  m->seen[id % SEEN_SLOTS] = id;
  m->received++;
  m->bytes += record_bytes;
  size_t cohort =
      produced_at >= start ? (produced_at - start) / 1000000000U : 0;
  if (cohort >= SOURCE_SECONDS)
    cohort = SOURCE_SECONDS - 1;
  m->source_cohorts[cohort].received++;
  bool is_late =
      received_at > produced_at && received_at - produced_at > m->deadline_ns;
  if (is_late) {
    m->received_late++;
    m->source_cohorts[cohort].late++;
  }
  uint64_t lat_ns = received_at > produced_at ? received_at - produced_at : 0;
  size_t bin = lat_ns / 1000000U;
  if (bin >= HIST_BINS)
    bin = HIST_BINS - 1;
  m->hist[bin]++;
  m->interval_hist[bin]++;
  size_t us_bin = lat_ns / 100000U;
  if (us_bin >= US_HIST_BINS)
    us_bin = US_HIST_BINS - 1;
  m->us_hist[us_bin]++;

  uint64_t gap =
      received_at - (m->last_receive_ns ? m->last_receive_ns : start);
  if (gap > m->max_gap_ns)
    m->max_gap_ns = gap;
  m->last_receive_ns = received_at;

  lane->received++;
  lane->bytes += record_bytes;
  if (is_late)
    lane->received_late++;
  uint64_t lgap =
      received_at - (lane->last_receive_ns ? lane->last_receive_ns : start);
  if (lgap > lane->max_gap_ns)
    lane->max_gap_ns = lgap;
  lane->last_receive_ns = received_at;
}

static bool consume_record_callback(void *user_data,
                                    const qlinq_event_t *event) {
  record_consumer_t *consumer = user_data;
  consume_record(consumer, &event->record, event->delivery);
  return true;
}

static double number(const char *s, double lo, double hi) {
  char *end;
  errno = 0;
  double n = strtod(s, &end);
  if (errno || end == s || *end || !isfinite(n) || n < lo || n > hi) {
    fprintf(stderr, "invalid argument: %s\n", s);
    exit(2);
  }
  return n;
}

static uint32_t integer(const char *text, uint32_t minimum, uint32_t maximum) {
  double value = number(text, minimum, maximum);
  if (value != floor(value)) {
    fprintf(stderr, "invalid integer: %s\n", text);
    exit(2);
  }
  return (uint32_t)value;
}

static double hist_percentile_ms(const uint64_t *hist, size_t num_pct) {
  uint64_t total = 0, count = 0;
  for (size_t i = 0; i < HIST_BINS; i++)
    total += hist[i];
  if (!total)
    return -1;
  uint64_t rank = (total * num_pct + 99U) / 100U;
  if (rank == 0)
    rank = 1;
  for (size_t i = 0; i < HIST_BINS; i++) {
    count += hist[i];
    if (count >= rank)
      return i == HIST_BINS - 1 ? 10000 : (double)(i + 1U);
  }
  return -1;
}

static double p99(const uint64_t *hist) {
  uint64_t total = 0, count = 0;
  for (size_t i = 0; i < HIST_BINS; i++)
    total += hist[i];
  if (!total)
    return -1;
  for (size_t i = 0; i < HIST_BINS; i++) {
    count += hist[i];
    if (count >= total - total / 100)
      return i == HIST_BINS - 1 ? 10000 : i + 1;
  }
  return -1;
}

static double us_hist_percentile(const uint64_t *hist, size_t num_pct) {
  uint64_t total = 0, count = 0;
  for (size_t i = 0; i < US_HIST_BINS; i++)
    total += hist[i];
  if (!total)
    return -1;
  uint64_t rank = (total * num_pct + 99U) / 100U;
  if (rank == 0)
    rank = 1;
  for (size_t i = 0; i < US_HIST_BINS; i++) {
    count += hist[i];
    if (count >= rank)
      return i == US_HIST_BINS - 1 ? 10000000.0 : (double)((i + 1U) * 100U);
  }
  return -1;
}

/* compute deterministic scheduled production time for 1-based record id */
static uint64_t scheduled_production_ns(uint64_t start, uint64_t end_ns,
                                        uint64_t id, size_t record_bytes,
                                        double mbps, double step_at,
                                        double step_mbps,
                                        workload_kind_t workload) {
  double bits_per_record = 8.0 * (double)record_bytes / 1e6;
  double megabits = (double)(id - 1U) * bits_per_record;
  double due_s = megabits / mbps;
  if (step_at > 0.0 && due_s > step_at)
    due_s = step_at + (megabits - step_at * mbps) / step_mbps;

  /* A partial final burst contains only the records offered during the run. */
  if ((uint64_t)(due_s * 1e9) >= end_ns - start)
    return end_ns;
  if (workload == WORKLOAD_AUDIO) {
    /* quantize arrivals onto 20 ms audio frame ticks */
    double tick = 0.020;
    due_s = floor(due_s / tick) * tick;
  } else if (workload == WORKLOAD_VIDEO) {
    /* quantize arrivals onto 60 fps (16.6667 ms) frame bursts */
    double tick = 1.0 / 60.0;
    due_s = floor(due_s / tick) * tick;
  }
  return start + (uint64_t)(due_s * 1e9);
}

static size_t total_pending_records(const measurements_t *m) {
  size_t total = 0;
  for (size_t i = 0; i < m->lane_count; i++)
    total += m->lanes[i].count;
  return total;
}

static void note_lane_blocked_wait(lane_state_t *lane, uint64_t now) {
  if (lane->count == 0 || lane->blocked_since_ns == 0 ||
      now <= lane->blocked_since_ns)
    return;
  uint64_t wait = now - lane->blocked_since_ns;
  if (wait > lane->max_admit_wait_ns)
    lane->max_admit_wait_ns = wait;
}

static bool mint_due_records(measurements_t *m, uint64_t start, uint64_t end_ns,
                             uint64_t prod_now, size_t record_bytes,
                             double mbps, double step_at, double step_mbps,
                             workload_kind_t workload) {
  for (;;) {
    uint64_t next_id = m->offered + 1U;
    uint64_t produced_at =
        scheduled_production_ns(start, end_ns, next_id, record_bytes, mbps,
                                step_at, step_mbps, workload);
    if (produced_at >= end_ns || produced_at > prod_now)
      return true;
    size_t cohort = (produced_at - start) / 1000000000U;
    if (cohort >= SOURCE_SECONDS)
      return false;
    m->offered = next_id;
    m->source_cohorts[cohort].offered++;
    lane_state_t *lane = &m->lanes[(next_id - 1U) % m->lane_count];
    lane->offered++;
    if (lane->count == lane->capacity) {
      /* drop oldest queued record on producer ring overflow */
      scheduled_item_t dropped = lane->queue[lane->head];
      size_t dcohort = (dropped.produced_at_ns - start) / 1000000000U;
      if (dcohort < SOURCE_SECONDS)
        m->source_cohorts[dcohort].expired++;
      lane->head = (lane->head + 1U) % lane->capacity;
      lane->count--;
      lane->expired_unadmitted++;
      m->expired_unadmitted++;
    }
    size_t tail = (lane->head + lane->count) % lane->capacity;
    lane->queue[tail] =
        (scheduled_item_t){.id = next_id, .produced_at_ns = produced_at};
    lane->count++;
  }
}

static void retire_pending_records(measurements_t *m, uint64_t start,
                                   uint64_t cutoff_ns) {
  for (size_t i = 0; i < m->lane_count; i++) {
    lane_state_t *lane = &m->lanes[i];
    note_lane_blocked_wait(lane, cutoff_ns);
    lane->blocked_since_ns = 0;
    while (lane->count > 0) {
      scheduled_item_t dropped = lane->queue[lane->head];
      size_t dcohort = (dropped.produced_at_ns - start) / 1000000000U;
      if (dcohort < SOURCE_SECONDS)
        m->source_cohorts[dcohort].expired++;
      lane->head = (lane->head + 1U) % lane->capacity;
      lane->count--;
      lane->expired_unadmitted++;
      m->expired_unadmitted++;
    }
  }
}

static void report(const char *event, const char *role,
                   const char *receive_delivery, measurements_t *m,
                   qlinq_endpoint_t *ep, uint64_t start, uint64_t now,
                   uint64_t previous_bytes, uint64_t previous_ns) {
  for (size_t i = 0; i < m->lane_count; i++)
    note_lane_blocked_wait(&m->lanes[i], now);

  qlinq_endpoint_stats_t stats = {0};
  qlinq_endpoint_get_stats(ep, &stats);
  struct rusage usage;
  getrusage(RUSAGE_SELF, &usage);
  double cpu = usage.ru_utime.tv_sec + usage.ru_utime.tv_usec / 1e6 +
               usage.ru_stime.tv_sec + usage.ru_stime.tv_usec / 1e6;
  uint64_t on_time =
      m->received >= m->received_late ? m->received - m->received_late : 0;
  printf(
      "{\"event\":\"%s\",\"role\":\"%s\","
      "\"receive_delivery\":\"%s\",\"time\":%.6f,"
      "\"offered\":%" PRIu64 ",\"admitted\":%" PRIu64
      ",\"backpressured\":%" PRIu64 ",\"expired_unadmitted\":%" PRIu64 ","
      "\"received\":%" PRIu64 ",\"received_on_time\":%" PRIu64
      ",\"received_bytes\":%" PRIu64 ",\"goodput_mbps\":%.6f,"
      "\"duplicates\":%" PRIu64 ",\"corrupt\":%" PRIu64
      ",\"outside_reorder_window\":%" PRIu64 ","
      "\"p50_ms\":%.0f,\"p95_ms\":%.0f,\"p99_ms\":%.0f,"
      "\"p50_us\":%.0f,\"p95_us\":%.0f,\"p99_us\":%.0f,"
      "\"interval_p99_ms\":%.0f,\"max_completion_gap_ms\":%.3f,"
      "\"queued_bytes\":%zu,\"recovery_bytes\":%zu,\"recovery_peak_bytes\":%zu,"
      "\"assembler_memory_bytes\":%zu,\"assembler_peak_memory_bytes\":%zu,"
      "\"codec_memory_bytes\":%zu,\"codec_peak_memory_bytes\":%zu,"
      "\"repair_symbols\":%" PRIu64 ","
      "\"fec_objects_lost\":%" PRIu64 ",\"fec_objects_recovered\":%" PRIu64 ","
      "\"send_attempts\":%" PRIu64 ",\"source_pending_records\":%zu,"
      "\"cpu_seconds\":%.6f,\"max_rss_kib\":%ld,"
      "\"deadline_ms\":%.3f,\"received_late\":%" PRIu64,
      event, role, receive_delivery, (now - start) / 1e9, m->offered,
      m->admitted, m->blocked, m->expired_unadmitted, m->received, on_time,
      m->bytes,
      now > previous_ns
          ? (m->bytes - previous_bytes) * 8000.0 / (now - previous_ns)
          : 0,
      m->duplicates, m->corrupt, m->stale, hist_percentile_ms(m->hist, 50),
      hist_percentile_ms(m->hist, 95), p99(m->hist),
      us_hist_percentile(m->us_hist, 50), us_hist_percentile(m->us_hist, 95),
      us_hist_percentile(m->us_hist, 99), p99(m->interval_hist),
      m->max_gap_ns / 1e6, stats.queued_bytes,
      stats.recovery_cache_payload_bytes,
      stats.recovery_cache_peak_payload_bytes, stats.assembler_memory_bytes,
      stats.assembler_peak_memory_bytes, stats.codec_memory_bytes,
      stats.codec_peak_memory_bytes, stats.repair_symbols_sent,
      stats.fec_objects_lost, stats.fec_objects_recovered, m->send_attempts,
      total_pending_records(m), cpu, usage.ru_maxrss, m->deadline_ns / 1e6,
      m->received_late);
  printf(",\"repair_requests_sent\":%" PRIu64
         ",\"repair_requests_received\":%" PRIu64
         ",\"repair_requests_deferred\":%" PRIu64
         ",\"repair_requests_coalesced\":%" PRIu64 ",\"recovery_entries\":%zu",
         stats.repair_requests_sent, stats.repair_requests_received,
         stats.repair_requests_deferred, stats.repair_requests_coalesced,
         stats.recovery_cache_entries);
  printf(",\"stream_egress_bytes\":%zu,\"stream_egress_peak_bytes\":%zu,"
         "\"stream_egress_frames\":%zu,\"stream_egress_peak_frames\":%zu",
         stats.stream_egress_bytes, stats.stream_egress_peak_bytes,
         stats.stream_egress_frames, stats.stream_egress_peak_frames);
  printf(",\"stream_egress_blocked\":%" PRIu64
         ",\"stream_control_failures\":%" PRIu64 ",\"queued_packets\":%zu",
         stats.stream_egress_blocked, stats.stream_control_failures,
         stats.queued_packets);
  printf(",\"udp_packets_sent\":%" PRIu64 ",\"udp_bytes_sent\":%" PRIu64
         ",\"proactive_source_symbols_sent\":%" PRIu64
         ",\"proactive_source_bytes_sent\":%" PRIu64
         ",\"proactive_parity_symbols_sent\":%" PRIu64
         ",\"proactive_parity_bytes_sent\":%" PRIu64
         ",\"reactive_repair_bytes_sent\":%" PRIu64
         ",\"datagram_framing_bytes_sent\":%" PRIu64
         ",\"reliable_payload_bytes_sent\":%" PRIu64
         ",\"reliable_framing_bytes_sent\":%" PRIu64
         ",\"early_records_delivered\":%" PRIu64,
         stats.udp_packets_sent, stats.udp_bytes_sent,
         stats.proactive_source_symbols_sent, stats.proactive_source_bytes_sent,
         stats.proactive_parity_symbols_sent, stats.proactive_parity_bytes_sent,
         stats.reactive_repair_bytes_sent, stats.datagram_framing_bytes_sent,
         stats.reliable_payload_bytes_sent, stats.reliable_framing_bytes_sent,
         stats.early_records_delivered);
  printf(",\"quic_cc_limited_entries\":%" PRIu64
         ",\"quic_app_limited_entries\":%" PRIu64
         ",\"publish_blocked_path_budget\":%" PRIu64
         ",\"publish_blocked_quic_datagram_queue\":%" PRIu64
         ",\"publish_blocked_cwnd\":%" PRIu64
         ",\"publish_blocked_sent_cache\":%" PRIu64
         ",\"publish_blocked_stream_sendbuf\":%" PRIu64
         ",\"publish_blocked_control_pending\":%" PRIu64,
         stats.quic_cc_limited_entries, stats.quic_app_limited_entries,
         stats.publish_blocked_path_budget,
         stats.publish_blocked_quic_datagram_queue, stats.publish_blocked_cwnd,
         stats.publish_blocked_sent_cache, stats.publish_blocked_stream_sendbuf,
         stats.publish_blocked_control_pending);
  printf(",\"record_events_queued\":%" PRIu64
         ",\"record_payload_bytes_copied\":%" PRIu64
         ",\"record_callbacks_accepted\":%" PRIu64
         ",\"record_callbacks_rejected\":%" PRIu64,
         stats.record_events_queued, stats.record_payload_bytes_copied,
         stats.record_callbacks_accepted, stats.record_callbacks_rejected);
  printf(",\"lanes\":[");
  for (size_t i = 0; i < m->lane_count; i++) {
    const lane_state_t *l = &m->lanes[i];
    printf("%s{\"lane\":\"%s\",\"offered\":%" PRIu64 ",\"admitted\":%" PRIu64
           ",\"backpressured\":%" PRIu64 ",\"expired_unadmitted\":%" PRIu64
           ",\"received\":%" PRIu64 ",\"received_bytes\":%" PRIu64
           ",\"received_late\":%" PRIu64 ",\"pending_records\":%zu"
           ",\"max_admit_wait_ms\":%.3f,\"max_completion_gap_ms\":%.3f}",
           i ? "," : "", l->name, l->offered, l->admitted, l->blocked,
           l->expired_unadmitted, l->received, l->bytes, l->received_late,
           l->count, l->max_admit_wait_ns / 1e6, l->max_gap_ns / 1e6);
  }
  printf("]");
  printf(",\"path_stats\":[");
  bool first_path = true;
  for (size_t path = 0; path < QLINQ_MAX_PATHS; path++) {
    qlinq_path_info_t path_info;
    if (!qlinq_endpoint_get_path(ep, path, &path_info))
      break;
    printf("%s{\"path\":%zu,\"state\":%u,\"bytes_sent\":%" PRIu64
           ",\"bytes_received\":%" PRIu64 ",\"packets_sent\":%" PRIu64
           ",\"packets_acked\":%" PRIu64 ",\"packets_lost\":%" PRIu64
           ",\"bytes_acked\":%" PRIu64 ",\"rtt_ms\":%u"
           ",\"cwnd_bytes\":%u,\"bytes_in_flight\":%u"
           ",\"relative_owd_ms\":%.6f,\"ewma_latency_ms\":%.6f}",
           first_path ? "" : ",", path, (unsigned)path_info.state,
           path_info.bytes_sent, path_info.bytes_received,
           path_info.packets_sent, path_info.packets_acked,
           path_info.packets_lost, path_info.bytes_acked,
           path_info.smoothed_rtt_ms, path_info.congestion_window_bytes,
           path_info.bytes_in_flight, path_info.relative_one_way_delay_ms,
           path_info.ewma_latency_ms);
    first_path = false;
  }
  printf("]");
  if (!strcmp(event, "sample")) {
    /* sparse interval bins permit record-weighted phase percentiles */
    printf(",\"interval_start\":%.6f,\"latency_histogram_ms\":[",
           (previous_ns - start) / 1e9);
    bool first = true;
    for (size_t i = 0; i < HIST_BINS; i++) {
      if (!m->interval_hist[i])
        continue;
      printf("%s[%zu,%" PRIu64 "]", first ? "" : ",", i, m->interval_hist[i]);
      first = false;
    }
    printf("]");
  }
  if (!strcmp(event, "summary")) {
    printf(",\"source_cohorts\":[");
    bool first = true;
    for (size_t i = 0; i < SOURCE_SECONDS; i++) {
      if (!m->source_cohorts[i].offered && !m->source_cohorts[i].received)
        continue;
      printf("%s{\"second\":%zu,\"offered\":%" PRIu64 ",\"admitted\":%" PRIu64
             ",\"expired\":%" PRIu64 ",\"received\":%" PRIu64
             ",\"late\":%" PRIu64 "}",
             first ? "" : ",", i, m->source_cohorts[i].offered,
             m->source_cohorts[i].admitted, m->source_cohorts[i].expired,
             m->source_cohorts[i].received, m->source_cohorts[i].late);
      first = false;
    }
    printf("]");
  }
  printf("}\n");
  memset(m->interval_hist, 0, sizeof(m->interval_hist));
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  const char *role = NULL, *start_file = NULL, *mode = "fixedrate",
             *receive_delivery = "queue";
  workload_kind_t workload = WORKLOAD_CONTINUOUS;
  bool retry_backpressure = false;
  double seconds = 90, drain = 5, mbps = 1200, deadline_ms = 200;
  int service_wait_ms = 1;
  size_t send_batch = 32;
  size_t producer_queue_cap = DEFAULT_PRODUCER_QUEUE;
  double step_at = 0, step_mbps = 0;
  bool step_announced = false;
  size_t record_bytes = 8000;
  size_t max_queued_events = 8192;
  size_t max_queued_event_bytes = 128U * 1024U * 1024U;
  qlinq_endpoint_config_t cfg = {.port = 19871};
  cfg.security.allow_insecure_peer = true;
  cfg.security.certificate_file = "t/assets/server.crt";
  cfg.security.private_key_file = "t/assets/server.key";
  for (int i = 1; i < argc; i++) {
    if (i + 1 >= argc) {
      fprintf(stderr, "missing value for %s\n", argv[i]);
      return 2;
    }
    const char *key = argv[i], *value = argv[++i];
    if (!strcmp(key, "--role"))
      role = value;
    else if (!strcmp(key, "--start-file"))
      start_file = value;
    else if (!strcmp(key, "--mode"))
      mode = value;
    else if (!strcmp(key, "--workload")) {
      if (!strcmp(value, "continuous"))
        workload = WORKLOAD_CONTINUOUS;
      else if (!strcmp(value, "audio"))
        workload = WORKLOAD_AUDIO;
      else if (!strcmp(value, "video"))
        workload = WORKLOAD_VIDEO;
      else
        return 2;
    } else if (!strcmp(key, "--receive-delivery")) {
      if (strcmp(value, "queue") && strcmp(value, "callback"))
        return 2;
      receive_delivery = value;
    } else if (!strcmp(key, "--congestion-control")) {
      if (!strcmp(value, "default"))
        cfg.congestion_control = QLINQ_CC_DEFAULT;
      else if (!strcmp(value, "reno"))
        cfg.congestion_control = QLINQ_CC_RENO;
      else if (!strcmp(value, "pico"))
        cfg.congestion_control = QLINQ_CC_PICO;
      else if (!strcmp(value, "cubic"))
        cfg.congestion_control = QLINQ_CC_CUBIC;
      else if (!strcmp(value, "bbr"))
        cfg.congestion_control = QLINQ_CC_BBR;
      else
        return 2;
    } else if (!strcmp(key, "--pacing")) {
      if (!strcmp(value, "default"))
        cfg.pacing = QLINQ_PACING_DEFAULT;
      else if (!strcmp(value, "off"))
        cfg.pacing = QLINQ_PACING_DISABLED;
      else if (!strcmp(value, "on"))
        cfg.pacing = QLINQ_PACING_ENABLED;
      else
        return 2;
    } else if (!strcmp(key, "--source-policy")) {
      if (strcmp(value, "discard") && strcmp(value, "retry"))
        return 2;
      retry_backpressure = !strcmp(value, "retry");
    } else if (!strcmp(key, "--producer-queue")) {
      uint32_t n = integer(value, 1, 1048576);
      producer_queue_cap = n;
    } else if (!strcmp(key, "--seconds"))
      seconds = number(value, 1, 3600);
    else if (!strcmp(key, "--drain"))
      drain = number(value, 0.1, 60);
    else if (!strcmp(key, "--deadline-ms"))
      deadline_ms = number(value, 0.1, 60000);
    else if (!strcmp(key, "--service-wait-ms")) {
      uint32_t n = integer(value, 0, 1000);
      service_wait_ms = (int)n;
    } else if (!strcmp(key, "--send-batch")) {
      uint32_t n = integer(value, 1, 4096);
      send_batch = n;
    } else if (!strcmp(key, "--mbps"))
      mbps = number(value, 0.01, 100000);
    else if (!strcmp(key, "--step-at"))
      step_at = number(value, 0.01, 3600);
    else if (!strcmp(key, "--step-mbps"))
      step_mbps = number(value, 0.01, 100000);
    else if (!strcmp(key, "--record-bytes")) {
      uint32_t n = integer(value, 32, 16000);
      record_bytes = n;
    } else if (!strcmp(key, "--event-queue-events") ||
               !strcmp(key, "--event-queue-bytes")) {
      uint32_t n = integer(value, 1, UINT32_MAX);
      if (!strcmp(key, "--event-queue-events"))
        max_queued_events = n;
      else
        max_queued_event_bytes = n;
    } else if (!strcmp(key, "--receive-objects")) {
      uint32_t n = integer(value, 1, 1024);
      cfg.limits.max_active_receive_objects_per_peer = n;
    } else if (!strcmp(key, "--repair-requests-per-second") ||
               !strcmp(key, "--aggregate-repair-requests-per-second") ||
               !strcmp(key, "--aggregate-nack-requests-per-second")) {
      uint32_t n = integer(value, 1, UINT16_MAX);
      if (!strcmp(key, "--repair-requests-per-second"))
        cfg.limits.max_repair_requests_per_second = n;
      else if (!strcmp(key, "--aggregate-repair-requests-per-second"))
        cfg.limits.max_aggregate_repair_requests_per_second = n;
      else
        cfg.limits.max_aggregate_nack_requests_per_second = n;
    } else if (!strcmp(key, "--stream-egress-bytes") ||
               !strcmp(key, "--total-stream-egress-bytes") ||
               !strcmp(key, "--receive-memory-bytes") ||
               !strcmp(key, "--recovery-cache-bytes") ||
               !strcmp(key, "--egress-packets") ||
               !strcmp(key, "--egress-bytes") ||
               !strcmp(key, "--packets-per-service")) {
      uint32_t n = integer(value, 1, UINT32_MAX);
      if (!strcmp(key, "--total-stream-egress-bytes"))
        cfg.limits.max_total_stream_egress_bytes = n;
      else if (!strcmp(key, "--stream-egress-bytes"))
        cfg.limits.max_stream_egress_bytes = n;
      else if (!strcmp(key, "--receive-memory-bytes"))
        cfg.limits.max_receive_memory_bytes = n;
      else if (!strcmp(key, "--recovery-cache-bytes"))
        cfg.limits.max_recovery_cache_bytes = n;
      else if (!strcmp(key, "--egress-packets"))
        cfg.limits.max_egress_packets_per_socket = n;
      else if (!strcmp(key, "--egress-bytes"))
        cfg.limits.max_egress_bytes_per_socket = n;
      else
        cfg.limits.max_packets_per_service = n;
    } else if (!strcmp(key, "--bind") &&
               cfg.bind_address_count < QLINQ_MAX_PATHS)
      cfg.bind_addresses[cfg.bind_address_count++] = value;
    else if (!strcmp(key, "--remote") &&
             cfg.remote_address_count < QLINQ_MAX_PATHS)
      cfg.remote_addresses[cfg.remote_address_count++] = value;
    else {
      fprintf(stderr, "unknown/excess argument: %s\n", key);
      return 2;
    }
  }
  if ((step_at != 0) != (step_mbps != 0) || step_at >= seconds) {
    fprintf(stderr, "step requires --step-at before end and --step-mbps\n");
    return 2;
  }
  if (!role || (strcmp(role, "send") && strcmp(role, "receive")) ||
      !start_file || !cfg.bind_address_count) {
    fprintf(stderr, "requires --role send|receive, --bind, --start-file\n");
    return 2;
  }
  bool sending = !strcmp(role, "send");
  if ((sending && cfg.remote_address_count) ||
      (!sending && cfg.remote_address_count != cfg.bind_address_count))
    return 2;

  measurements_t *m = calloc(1, sizeof(*m));
  uint8_t *payload = malloc(record_bytes);
  if (!m || !payload || !(m->seen = calloc(SEEN_SLOTS, sizeof(*m->seen))) ||
      !(m->us_hist = calloc(US_HIST_BINS, sizeof(*m->us_hist))))
    return 1;
  m->deadline_ns = (uint64_t)(deadline_ms * 1e6);

  if (!strcmp(mode, "auto")) {
    m->lane_count = 2U;
    m->lanes[0].name = "stream";
    m->lanes[0].delivery = QLINQ_DELIVERY_RELIABLE;
    m->lanes[1].name = "datagram";
    m->lanes[1].delivery = QLINQ_DELIVERY_DATAGRAM;
  } else {
    m->lane_count = 1U;
    m->lanes[0].name = mode;
    if (!strcmp(mode, "fixedrate"))
      m->lanes[0].delivery = QLINQ_DELIVERY_FIXEDRATE;
    else if (!strcmp(mode, "rateless"))
      m->lanes[0].delivery = QLINQ_DELIVERY_RATELESS;
    else if (!strcmp(mode, "reliable"))
      m->lanes[0].delivery = QLINQ_DELIVERY_RELIABLE;
    else if (!strcmp(mode, "datagram"))
      m->lanes[0].delivery = QLINQ_DELIVERY_DATAGRAM;
    else {
      fprintf(stderr, "unknown mode\n");
      return 2;
    }
  }
  for (size_t i = 0; i < m->lane_count; i++) {
    m->lanes[i].capacity = producer_queue_cap;
    m->lanes[i].queue = calloc(producer_queue_cap, sizeof(*m->lanes[i].queue));
    if (!m->lanes[i].queue)
      return 1;
  }
  for (size_t i = 0; i < record_bytes; i++)
    payload[i] = (uint8_t)i;

  const char *actual_receive_delivery = !sending ? receive_delivery : "queue";
  record_consumer_t record_consumer = {.measurements = m,
                                       .expected_payload = payload,
                                       .record_bytes = record_bytes};
  qlinq_context_config_t context_cfg = {
      .max_queued_events = max_queued_events,
      .max_queued_event_bytes = max_queued_event_bytes,
      .record_callback = !strcmp(actual_receive_delivery, "callback")
                             ? consume_record_callback
                             : NULL,
      .record_user_data = !strcmp(actual_receive_delivery, "callback")
                              ? &record_consumer
                              : NULL};
  qlinq_context_t *ctx = qlinq_context_create(&context_cfg);
  if (!ctx)
    return 1;
  qlinq_endpoint_t *ep =
      sending ? qlinq_listen(ctx, &cfg) : qlinq_connect(ctx, &cfg);
  if (!ep) {
    fprintf(stderr, "endpoint creation failed\n");
    return 1;
  }
  for (size_t i = 0; i < m->lane_count; i++) {
    const char *sname = m->lane_count > 1U
                            ? (i == 0 ? "transit-stream" : "transit-dgram")
                            : "transit";
    qlinq_stream_config_t scfg = {.content_type = QLINQ_CONTENT_DATA,
                                  .delivery = m->lanes[i].delivery,
                                  .name = sname};
    m->lanes[i].stream =
        sending ? qlinq_publish(ep, &scfg) : qlinq_subscribe(ep, &scfg);
    if (!m->lanes[i].stream) {
      fprintf(stderr, "stream creation failed\n");
      return 1;
    }
  }

  uint64_t start = 0, opened = now_ns(), next_report = 0, previous_ns = 0,
           previous_bytes = 0;
  size_t next_lane_cursor = 0;
  record_consumer.start = &start;
  uint32_t peer = 0;
  bool announced = false, failed = false, window_finalized = false;
  while (!failed) {
    uint64_t now = now_ns();
    if (start && now >= start + (uint64_t)((seconds + drain) * 1e9))
      break;
    int wait_ms = service_wait_ms;
    if (sending && start && now >= start) {
      if (total_pending_records(m) != 0) {
        wait_ms = 0;
      } else if (now < start + (uint64_t)(seconds * 1e9)) {
        uint64_t due = scheduled_production_ns(
            start, start + (uint64_t)(seconds * 1e9), m->offered + 1U,
            record_bytes, mbps, step_at, step_mbps, workload);
        if (due <= now || due - now < 1000000U)
          wait_ms = 0;
      }
    }
    qlinq_status_t status = qlinq_service(ctx, wait_ms);
    if (status < 0) {
      fprintf(stderr, "service failed: %d\n", status);
      failed = true;
      break;
    }
    qlinq_event_t ev;
    while (qlinq_next_event(ctx, &ev)) {
      if (ev.type == QLINQ_EVENT_PEER_READY)
        peer = ev.peer_id;
      bool end_reached =
          start && now_ns() >= start + (uint64_t)((seconds + drain) * 1e9);
      if ((ev.type == QLINQ_EVENT_PEER_DISCONNECTED && !end_reached) ||
          ev.type == QLINQ_EVENT_PEER_REJECTED ||
          ev.type == QLINQ_EVENT_ERROR) {
        fprintf(stderr, "endpoint event failed: %d %s\n", ev.type,
                ev.message ? ev.message : "");
        failed = true;
      }
      if (ev.type == QLINQ_EVENT_RECORD)
        consume_record(&record_consumer, &ev.record, ev.delivery);
      qlinq_event_release(&ev);
    }
    if (!announced && peer) {
      qlinq_peer_info_t info;
      bool streams_ready = true;
      for (size_t i = 0; i < m->lane_count; i++) {
        qlinq_stream_stats_t sstats;
        if (!qlinq_stream_get_stats(m->lanes[i].stream, &sstats) ||
            (sending && !sstats.subscribers))
          streams_ready = false;
      }
      if (qlinq_endpoint_get_peer(ep, peer, &info) && info.ready &&
          info.paths_validated + 1 >= cfg.bind_address_count && streams_ready) {
        printf("{\"event\":\"ready\",\"role\":\"%s\",\"paths\":%zu}\n", role,
               cfg.bind_address_count);
        announced = true;
      }
    }
    if (!start) {
      if (now - opened > UINT64_C(30000000000)) {
        fprintf(stderr, "start/handshake timeout\n");
        failed = true;
        break;
      }
      if (announced) {
        FILE *f = fopen(start_file, "r");
        if (f) {
          if (fscanf(f, "%" SCNu64, &start) != 1 || start <= now) {
            fprintf(stderr, "invalid or late common start\n");
            failed = true;
          }
          fclose(f);
          previous_ns = start;
          next_report = start + 1000000000U;
        }
      }
      continue;
    }
    now = now_ns();
    if (now < start)
      continue;
    if (!sending && now < start + (uint64_t)(seconds * 1e9)) {
      uint64_t last = m->last_receive_ns ? m->last_receive_ns : start;
      if (now > last && now - last > m->max_gap_ns)
        m->max_gap_ns = now - last;
      for (size_t i = 0; i < m->lane_count; i++) {
        uint64_t llast =
            m->lanes[i].last_receive_ns ? m->lanes[i].last_receive_ns : start;
        if (now > llast && now - llast > m->lanes[i].max_gap_ns)
          m->lanes[i].max_gap_ns = now - llast;
      }
    }
    if (sending && !window_finalized) {
      uint64_t end_ns = start + (uint64_t)(seconds * 1e9);
      uint64_t prod_now = now < end_ns ? now : end_ns;
      double elapsed_seconds = (double)(prod_now - start) / 1e9;
      if (step_at && !step_announced && elapsed_seconds >= step_at) {
        printf("{\"event\":\"rate_change\",\"time\":%.6f,\"mbps\":%.6f,"
               "\"scheduled_time\":%.6f}\n",
               elapsed_seconds, step_mbps, step_at);
        step_announced = true;
      }
      /* mint all due scheduled records strictly at their intended timestamps */
      if (!mint_due_records(m, start, end_ns, prod_now, record_bytes, mbps,
                            step_at, step_mbps, workload)) {
        failed = true;
      } else if (now >= end_ns) {
        /* stop admitting into post-run drain and account remaining ring items
         */
        retire_pending_records(m, start, end_ns);
        window_finalized = true;
      } else {
        /* service lanes round-robin up to send_batch per lane */
        for (size_t offset = 0; !failed && offset < m->lane_count; offset++) {
          size_t idx = (next_lane_cursor + offset) % m->lane_count;
          lane_state_t *lane = &m->lanes[idx];
          for (size_t batch = 0; batch < send_batch && lane->count > 0;
               batch++) {
            if (now_ns() >= end_ns)
              break;
            scheduled_item_t item = lane->queue[lane->head];
            put64(payload, item.id);
            put64(payload + 8, item.produced_at_ns);
            qlinq_record_t record = {.sequence = item.id,
                                     .data = payload,
                                     .size = record_bytes,
                                     .priority = 2};
            m->send_attempts++;
            lane->send_attempts++;
            qlinq_send_result_t result =
                qlinq_stream_send(lane->stream, &record);
            uint64_t attempt_now = now_ns();
            if (result == QLINQ_SEND_SENT || result == QLINQ_SEND_BUFFERED) {
              if (lane->blocked_since_ns != 0 &&
                  attempt_now > lane->blocked_since_ns) {
                uint64_t wait = attempt_now - lane->blocked_since_ns;
                if (wait > lane->max_admit_wait_ns)
                  lane->max_admit_wait_ns = wait;
              }
              lane->head = (lane->head + 1U) % lane->capacity;
              lane->count--;
              lane->admitted++;
              m->admitted++;
              size_t cohort = (item.produced_at_ns - start) / 1000000000U;
              m->source_cohorts[cohort].admitted++;
              lane->blocked_since_ns = lane->count > 0 ? attempt_now : 0;
            } else if (result == QLINQ_SEND_WOULD_BLOCK) {
              m->blocked++;
              lane->blocked++;
              if (retry_backpressure) {
                if (lane->blocked_since_ns == 0)
                  lane->blocked_since_ns = attempt_now;
                note_lane_blocked_wait(lane, attempt_now);
                break;
              }
              /* discard mode drops rejected record immediately */
              lane->head = (lane->head + 1U) % lane->capacity;
              lane->count--;
              lane->expired_unadmitted++;
              m->expired_unadmitted++;
              size_t cohort = (item.produced_at_ns - start) / 1000000000U;
              m->source_cohorts[cohort].expired++;
            } else {
              fprintf(stderr, "send failed: %d\n", result);
              failed = true;
              break;
            }
          }
        }
        next_lane_cursor = (next_lane_cursor + 1U) % m->lane_count;
      }
    }
    if (now >= next_report) {
      uint64_t report_at = now_ns();
      report("sample", role, actual_receive_delivery, m, ep, start, report_at,
             previous_bytes, previous_ns);
      previous_bytes = m->bytes;
      previous_ns = report_at;
      next_report = report_at + 1000000000U;
    }
  }
  if (sending && start && !failed && !window_finalized) {
    uint64_t end_ns = start + (uint64_t)(seconds * 1e9);
    if (!mint_due_records(m, start, end_ns, end_ns, record_bytes, mbps, step_at,
                          step_mbps, workload))
      failed = true;
    retire_pending_records(m, start, end_ns);
  }
  uint64_t ended = now_ns();
  if (start)
    report("summary", role, actual_receive_delivery, m, ep, start, ended, 0,
           start);
  qlinq_context_destroy(ctx);
  for (size_t i = 0; i < m->lane_count; i++)
    free(m->lanes[i].queue);
  free(m->us_hist);
  free(m->seen);
  free(m);
  free(payload);
  return failed ? 1 : 0;
}
