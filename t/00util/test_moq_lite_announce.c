#include "moq_lite_wire.h"
#include "transport_fixture.h"
#include "transport_stream.h"
#include <stdio.h>

#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "announce:%d: %s\n", __LINE__, #x);                      \
      failed = 1;                                                              \
      goto cleanup;                                                            \
    }                                                                          \
  } while (0)

typedef struct {
  transport_t *t;
  size_t announce_events;
  bool last_active;
  bool last_updated;
  bool last_lost;
  bool last_minted;
  uint64_t last_id;
  char last_path[128];
  size_t last_path_len;
  char last_identity[128];
  size_t last_identity_len;
  size_t end_events;
} announce_capture_t;

static void auth_event(void *data, const transport_event_t *ev) {
  announce_capture_t *cap = data;
  transport_t *t = cap->t;
  if (ev->type == TRANSPORT_EVENT_CONNECTED && !t->is_server)
    (void)transport_send_auth(t, ev->conn, (const uint8_t *)"test", 4);
  else if (ev->type == TRANSPORT_EVENT_AUTH)
    (void)transport_respond_auth(t, ev->conn, true);
  else if (ev->type == TRANSPORT_EVENT_ANNOUNCE) {
    cap->announce_events++;
    cap->last_active = ev->announce.active;
    cap->last_updated = ev->announce.updated;
    cap->last_lost = ev->announce.lost;
    cap->last_minted = ev->announce.minted;
    cap->last_id = ev->announce.announce_id;
    cap->last_path_len = ev->announce.broadcast_path_len;
    if (ev->announce.broadcast_path &&
        ev->announce.broadcast_path_len < sizeof(cap->last_path)) {
      memcpy(cap->last_path, ev->announce.broadcast_path,
             ev->announce.broadcast_path_len);
      cap->last_path[ev->announce.broadcast_path_len] = '\0';
    } else {
      cap->last_path[0] = '\0';
    }
    cap->last_identity_len = ev->announce.identity_len;
    if (ev->announce.identity &&
        ev->announce.identity_len < sizeof(cap->last_identity)) {
      memcpy(cap->last_identity, ev->announce.identity,
             ev->announce.identity_len);
      cap->last_identity[ev->announce.identity_len] = '\0';
    } else {
      cap->last_identity[0] = '\0';
    }
    if (!ev->announce.active)
      cap->end_events++;
  }
}

static bool receive_bytes(quicly_stream_t *s, const uint8_t *p, size_t n) {
  size_t off = transport_stream_ingress_get(s).len, got = n;
  uint64_t abs = s->recvstate.data_off + off;
  if (quicly_recvstate_update(&s->recvstate, &abs, &got, 0,
                              s->_send_aux.max_stream_data_sender.committed) !=
          0 ||
      got != n)
    return false;
  s->callbacks->on_receive(s, off, p, n);
  return true;
}

static bool request(quicly_stream_t *s, moq_lite_announce_request_t *r,
                    bool first) {
  uint8_t buf[4096];
  size_t h = 0, n = 0;
  if (first &&
      moq_lite_encode_varint(buf, sizeof(buf), MOQ_LITE_STREAM_UNI_ANNOUNCE,
                             &h) != MOQ_LITE_OK)
    return false;
  return moq_lite_encode_announce_request(buf + h, sizeof(buf) - h, r, &n) ==
             MOQ_LITE_OK &&
         receive_bytes(s, buf, h + n);
}

static bool inspect(transport_conn_t *c, unsigned starts, unsigned ends,
                    unsigned synced, unsigned oks) {
  quicly_stream_t *s = quicly_get_stream(c->quic, 7);
  if (!s)
    return starts == 0 && ends == 0 && synced == 0 && oks == 0;
  uint8_t buf[8192];
  size_t len = sizeof(buf);
  int all = 0;
  s->callbacks->on_send_emit(s, 0, buf, &len, &all);
  uint64_t type = 0;
  size_t off = 0;
  if (moq_lite_decode_varint(buf, len, &type, &off) != MOQ_LITE_OK ||
      type != MOQ_LITE_STREAM_UNI_ANNOUNCE)
    return false;
  unsigned a = 0, e = 0, y = 0, o = 0;
  while (off < len) {
    moq_lite_bytes_t body = {0};
    size_t n = 0;
    if (moq_lite_peek_typed_message(buf + off, len - off, &type, &body, &n) !=
        MOQ_LITE_OK)
      return false;
    a += type == MOQ_LITE_ANNOUNCE_START;
    e += type == MOQ_LITE_ANNOUNCE_END;
    y += type == MOQ_LITE_ANNOUNCE_SYNCED;
    o += type == MOQ_LITE_ANNOUNCE_OK;
    off += n;
  }
  return a == starts && e == ends && y == synced && o == oks;
}

static bool inspect_tracks(quicly_stream_t *s, unsigned adds, unsigned removes,
                           unsigned finishes, bool open) {
  uint8_t buf[4096];
  size_t len = sizeof(buf), off = 0;
  int all = 0;
  s->callbacks->on_send_emit(s, 0, buf, &len, &all);
  unsigned a = 0, r = 0, f = 0, synced = 0;
  while (off < len) {
    uint64_t type = 0;
    size_t n = 0;
    moq_lite_bytes_t body = {0};
    if (moq_lite_peek_typed_message(buf + off, len - off, &type, &body, &n) !=
        MOQ_LITE_OK)
      return false;
    a += type == MOQ_LITE_TRACKS_ADD;
    r += type == MOQ_LITE_TRACKS_REMOVE;
    f += type == MOQ_LITE_TRACKS_FINISH;
    synced += type == MOQ_LITE_TRACKS_SYNCED;
    off += n;
  }
  return a == adds && r == removes && f == finishes && synced == 1 &&
         quicly_sendstate_is_open(&s->sendstate) == open;
}

int main(void) {
  int failed = 0;
  announce_capture_t srv_cap = {0}, cli_cap = {0};
  transport_t *server = NULL, *client = NULL;
  transport_config_t sc =
      transport_test_loopback_config(true, 29512, auth_event, &srv_cap);
  transport_config_t cc =
      transport_test_loopback_config(false, 29512, auth_event, &cli_cap);
  sc.ep.protocol = cc.ep.protocol = QLINQ_PROTOCOL_MOQ_LITE_07;
  server = transport_create(&sc);
  client = transport_create(&cc);
  srv_cap.t = server;
  cli_cap.t = client;
  CHECK(server && client);
  for (unsigned i = 0; i < 1000; i++) {
    transport_test_tick_pair(client, server, 0);
    if (server->conn_count && server->conns[0]->protocol_ready &&
        client->client_conn && client->client_conn->protocol_ready)
      break;
    usleep(1000);
  }
  CHECK(server->conn_count && server->conns[0]->protocol_ready);
  transport_conn_t *c = server->conns[0];
  moq_track_id_t track = {.type = MOQ_TRACK_DATA,
                          .flags = MOQ_TRACK_FLAG_RELIABLE,
                          .name = "live/v"};
  server->protocol_ops->on_publish_track(server, &track, true);
  quicly_stream_t *s = NULL;
  CHECK(quicly_get_or_open_stream(c->quic, 34, &s) == 0 && s);
  moq_lite_announce_request_t r = {
      .more = 1,
      .add_count = 1,
      .adds = {{.prefix = {(const uint8_t *)"live", 4}}}};
  CHECK(request(s, &r, true));
  CHECK(inspect(c, 0, 0, 0, 0));
  r.more = 0;
  r.adds[0].prefix = (moq_lite_bytes_t){(const uint8_t *)"other", 5};
  CHECK(request(s, &r, false));
  CHECK(inspect(c, 1, 0, 2, 1));
  /* Replace the matching prefix: old claim retires at OK, new ID starts. */
  r = (moq_lite_announce_request_t){
      .remove_count = 1,
      .remove_ids = {0},
      .add_count = 1,
      .adds = {{.prefix = {(const uint8_t *)"live", 4}}}};
  CHECK(request(s, &r, false));
  CHECK(inspect(c, 2, 0, 3, 2));
  r = (moq_lite_announce_request_t){.remove_count = 1, .remove_ids = {2}};
  CHECK(request(s, &r, false));
  CHECK(inspect(c, 2, 0, 3, 3));
  /* Re-add, then actual withdrawal still sends END. */
  r = (moq_lite_announce_request_t){
      .add_count = 1, .adds = {{.prefix = {(const uint8_t *)"live", 4}}}};
  CHECK(request(s, &r, false));
  CHECK(inspect(c, 3, 0, 4, 4));
  server->protocol_ops->on_publish_track(server, &track, false);
  CHECK(inspect(c, 3, 1, 4, 4));
  CHECK(quicly_get_state(c->quic) < QUICLY_STATE_CLOSING);
  server->protocol_ops->on_publish_track(server, &track, true);
  /* reopening a withdrawn broadcast mints a fresh broadcast identity */
  {
    quicly_stream_t *as = quicly_get_stream(c->quic, 7);
    CHECK(as != NULL);
    uint8_t abuf[8192];
    size_t alen = sizeof(abuf), aoff = 0;
    int aall = 0;
    as->callbacks->on_send_emit(as, 0, abuf, &alen, &aall);
    uint64_t atype = 0;
    CHECK(moq_lite_decode_varint(abuf, alen, &atype, &aoff) == MOQ_LITE_OK);
    char id3[33] = {0}, id4[33] = {0};
    unsigned sidx = 0;
    while (aoff < alen) {
      moq_lite_bytes_t abody = {0};
      size_t an = 0;
      CHECK(moq_lite_peek_typed_message(abuf + aoff, alen - aoff, &atype,
                                        &abody, &an) == MOQ_LITE_OK);
      if (atype == MOQ_LITE_ANNOUNCE_START) {
        moq_lite_announce_start_t st_msg = {0};
        CHECK(moq_lite_decode_announce_start_body(abody.data, abody.len,
                                                  &st_msg) == MOQ_LITE_OK);
        sidx++;
        if (sidx == 3 && st_msg.identity.len == 32)
          memcpy(id3, st_msg.identity.data, 32);
        else if (sidx == 4 && st_msg.identity.len == 32)
          memcpy(id4, st_msg.identity.data, 32);
      }
      aoff += an;
    }
    CHECK(sidx == 4 && id3[0] != '\0' && id4[0] != '\0' &&
          memcmp(id3, id4, 32) != 0);
  }
  quicly_stream_t *listing = NULL;
  CHECK(quicly_get_or_open_stream(c->quic, 28, &listing) == 0 && listing);
  uint8_t wire[256];
  size_t h = 0, n = 0;
  moq_lite_target_t target = {.broadcast_path = {(const uint8_t *)"live", 4}};
  CHECK(moq_lite_encode_varint(wire, sizeof(wire), MOQ_LITE_STREAM_BIDI_TRACKS,
                               &h) == MOQ_LITE_OK);
  CHECK(moq_lite_encode_tracks_req(wire + h, sizeof(wire) - h, &target, &n) ==
        MOQ_LITE_OK);
  CHECK(receive_bytes(listing, wire, h + n));
  CHECK(inspect_tracks(listing, 1, 0, 0, true));
  moq_track_id_t extra = {.type = MOQ_TRACK_DATA, .flags = 0, .name = "live/d"};
  server->protocol_ops->on_publish_track(server, &extra, true);
  CHECK(inspect_tracks(listing, 2, 0, 0, true));
  server->protocol_ops->on_publish_track(server, &extra, false);
  CHECK(inspect_tracks(listing, 2, 1, 0, true));
  CHECK(server->protocol_ops->finish_track(server, &track));
  CHECK(inspect_tracks(listing, 2, 1, 1, false));
  server->protocol_ops->on_publish_track(server, &track, false);
  CHECK(inspect_tracks(listing, 2, 1, 1, false));
  CHECK(server->pub_track_count == 0);
  quicly_stream_t *late_listing = NULL;
  CHECK(quicly_get_or_open_stream(c->quic, 32, &late_listing) == 0 &&
        late_listing);
  CHECK(receive_bytes(late_listing, wire, h + n));
  CHECK(!quicly_sendstate_is_open(&late_listing->sendstate));
  transport_stream_ctx_t *late_ctx = late_listing->data;
  CHECK(late_ctx->retained_frame_bytes == 0);

  /* publishing 33 distinct broadcasts announces all 33 without truncation */
  r = (moq_lite_announce_request_t){
      .add_count = 1, .adds = {{.prefix = {(const uint8_t *)"bcast", 5}}}};
  CHECK(request(s, &r, false));
  for (unsigned b = 0; b < 33; b++) {
    moq_track_id_t bt = {.type = MOQ_TRACK_DATA,
                         .flags = MOQ_TRACK_FLAG_RELIABLE};
    snprintf(bt.name, sizeof(bt.name), "bcast/%02u/t", b);
    server->protocol_ops->on_publish_track(server, &bt, true);
  }
  CHECK(inspect(c, 37, 2, 5, 5));

  /* client-side announce path compression (relative Path Base), escaped '/',
   * Unavailable suppression/transitions, minted/embedded-NUL identity,
   * in-flight unwatch, derived overflow, and unmatched prefix enforcement */
  {
    transport_conn_t *cconn = client->client_conn;
    CHECK(cconn != NULL);
    char long_seg[2500];
    memset(long_seg, 'p', sizeof(long_seg));
    char long_pfx[sizeof(long_seg) + 1U];
    memcpy(long_pfx, long_seg, sizeof(long_seg));
    long_pfx[sizeof(long_seg)] = '\0';

    CHECK(transport_watch_announces(client, "a", true));
    quicly_stream_t *in_s = NULL;
    CHECK(quicly_get_or_open_stream(cconn->quic, 35, &in_s) == 0 && in_s);
    uint8_t msg[5120];
    size_t hdr = 0, mlen = 0;
    CHECK(moq_lite_encode_varint(msg, sizeof(msg), MOQ_LITE_STREAM_UNI_ANNOUNCE,
                                 &hdr) == MOQ_LITE_OK);
    CHECK(moq_lite_encode_announce_ok(msg + hdr, sizeof(msg) - hdr, &mlen) ==
          MOQ_LITE_OK);
    CHECK(receive_bytes(in_s, msg, hdr + mlen));

    /* watch additional prefixes and acknowledge them before testing claims
     * under those prefixes */
    CHECK(transport_watch_announces(client, "x", true));
    CHECK(transport_watch_announces(client, "hall\\/west", true));
    CHECK(transport_watch_announces(client, "u", true));
    CHECK(transport_watch_announces(client, long_pfx, true));
    CHECK(moq_lite_encode_announce_ok(msg, sizeof(msg), &mlen) == MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(moq_lite_encode_announce_ok(msg, sizeof(msg), &mlen) == MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));

    static const uint8_t id_bytes[] = "0123456789abcdef0123456789abcdef";
    /* ID 0: literal "a/b" */
    moq_lite_announce_start_t st0 = {
        .path_base = 0,
        .path_keep = 0,
        .suffix = {(const uint8_t *)"a/b", 3},
        .identity = {id_bytes, 32},
        .epoch = 1,
        .claim = {.priority = 128},
    };
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st0, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 1 && cli_cap.last_active &&
          !cli_cap.last_minted && strcmp(cli_cap.last_path, "a/b") == 0);

    /* ID 1: literal "x/y" with minted=1 and embedded NUL in identity */
    static const uint8_t nul_ident[] = {'i', 'd', '\0', 't', 'a', 'i', 'l'};
    moq_lite_announce_start_t st1 = st0;
    st1.suffix = (moq_lite_bytes_t){(const uint8_t *)"x/y", 3};
    st1.identity = (moq_lite_bytes_t){nul_ident, sizeof(nul_ident)};
    st1.minted = 1;
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st1, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 2 && cli_cap.last_minted &&
          cli_cap.last_identity_len == sizeof(nul_ident) &&
          memcmp(cli_cap.last_identity, nul_ident, sizeof(nul_ident)) == 0 &&
          strcmp(cli_cap.last_path, "x/y") == 0);

    /* ID 2: relative Path Base=1 refers to ID 1 ("x/y"), keep=1 -> "x/z" */
    moq_lite_announce_start_t st2 = st0;
    st2.path_base = 1;
    st2.path_keep = 1;
    st2.suffix = (moq_lite_bytes_t){(const uint8_t *)"z", 1};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st2, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 3 &&
          strcmp(cli_cap.last_path, "x/z") == 0);

    /* ID 3: literal with escaped separator "hall\/west/cam" (2 segments) */
    moq_lite_announce_start_t st3 = st0;
    st3.suffix = (moq_lite_bytes_t){(const uint8_t *)"hall\\/west/cam", 14};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st3, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 4 &&
          strcmp(cli_cap.last_path, "hall\\/west/cam") == 0);

    /* ID 4: Path Base=1, Path Keep=1 preserves escaped separator */
    moq_lite_announce_start_t st4 = st0;
    st4.path_base = 1;
    st4.path_keep = 1;
    st4.suffix = (moq_lite_bytes_t){(const uint8_t *)"mic", 3};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st4, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 5 &&
          strcmp(cli_cap.last_path, "hall\\/west/mic") == 0);

    /* ID 5: Unavailable flag suppresses initial active event until UPDATE
     * clears it, then UPDATE setting Unavailable emits inactive, and END is
     * silent */
    moq_lite_announce_start_t st5 = st0;
    st5.suffix = (moq_lite_bytes_t){(const uint8_t *)"u/cam", 5};
    st5.claim.flags = MOQ_LITE_CLAIM_FLAG_UNAVAILABLE;
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st5, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 5);
    moq_lite_announce_update_t upd5 = {
        .announce_id = 5, .epoch = 2, .claim = {.priority = 128, .flags = 0}};
    CHECK(moq_lite_encode_announce_update(msg, sizeof(msg), &upd5, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 6 && cli_cap.last_active &&
          !cli_cap.last_updated && strcmp(cli_cap.last_path, "u/cam") == 0);
    upd5.claim.flags = MOQ_LITE_CLAIM_FLAG_UNAVAILABLE;
    CHECK(moq_lite_encode_announce_update(msg, sizeof(msg), &upd5, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 7 && !cli_cap.last_active &&
          cli_cap.last_lost);
    moq_lite_announce_end_t end5 = {.announce_id = 5, .lost = 1};
    CHECK(moq_lite_encode_announce_end(msg, sizeof(msg), &end5, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 7);

    /* ID 6 & 7: compressed path exceeding 4096 bytes drops claim while keeping
     * ID (session stays open; UPDATE and derived START referencing live
     * overflowed ID 7 both stay open and drop silently) */
    moq_lite_announce_start_t st6 = st0;
    st6.suffix =
        (moq_lite_bytes_t){(const uint8_t *)long_seg, sizeof(long_seg)};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st6, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(cli_cap.announce_events == 8);
    moq_lite_announce_start_t st7 = st0;
    st7.path_base = 1;
    st7.path_keep = 1;
    st7.suffix =
        (moq_lite_bytes_t){(const uint8_t *)long_seg, sizeof(long_seg)};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st7, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
          cli_cap.announce_events == 8);
    moq_lite_announce_update_t upd7 = {
        .announce_id = 7, .epoch = 2, .claim = {.priority = 100}};
    CHECK(moq_lite_encode_announce_update(msg, sizeof(msg), &upd7, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
          cli_cap.announce_events == 8);

    /* ID 8: referencing live overflowed ID 7 skips Path Keep and drops derived
     * claim without closing the session, retaining ID 8 for END */
    moq_lite_announce_start_t st8_ov = st0;
    st8_ov.path_base = 1;  /* 8 - 1 = ID 7 (live overflowed) */
    st8_ov.path_keep = 99; /* skipped because base is overflowed */
    st8_ov.suffix = (moq_lite_bytes_t){(const uint8_t *)"derived", 7};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st8_ov, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
          cli_cap.announce_events == 8);
    moq_lite_announce_end_t end8 = {.announce_id = 8, .lost = 0};
    CHECK(moq_lite_encode_announce_end(msg, sizeof(msg), &end8, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
          cli_cap.announce_events == 8);

    /* Unwatch "a": keep ID 0 ("a/b") usable as Path Base for in-flight START
     * (ID 9) and retire all uncovered prefix-a claims on ANNOUNCE_OK (including
     * in-flight literal ID 10 under "a/d") */
    size_t ends_before = cli_cap.end_events;
    CHECK(transport_watch_announces(client, "a", false));
    CHECK(cli_cap.end_events == ends_before);
    moq_lite_announce_start_t st9 = st0;
    st9.path_base = 9; /* 9 - 9 = ID 0 ("a/b") */
    st9.path_keep = 1;
    st9.suffix = (moq_lite_bytes_t){(const uint8_t *)"c", 1};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st9, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
          strcmp(cli_cap.last_path, "a/c") == 0);
    moq_lite_announce_start_t st10 = st0;
    st10.suffix = (moq_lite_bytes_t){(const uint8_t *)"a/d", 3};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st10, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(moq_lite_encode_announce_ok(msg, sizeof(msg), &mlen) == MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) < QUICLY_STATE_CLOSING &&
          cli_cap.end_events == ends_before + 3U);

    /* After ANNOUNCE_OK retired "a", an announcement under "a/unmatched" must
     * be rejected with PROTOCOL_VIOLATION */
    moq_lite_announce_start_t st11 = st0;
    st11.suffix = (moq_lite_bytes_t){(const uint8_t *)"a/unmatched", 11};
    CHECK(moq_lite_encode_announce_start(msg, sizeof(msg), &st11, &mlen) ==
              MOQ_LITE_OK &&
          receive_bytes(in_s, msg, mlen));
    CHECK(quicly_get_state(cconn->quic) >= QUICLY_STATE_CLOSING);
  }
cleanup:
  transport_destroy(client);
  transport_destroy(server);
  if (!failed)
    puts("===MOQ LITE ANNOUNCE OK===");
  return failed;
}
