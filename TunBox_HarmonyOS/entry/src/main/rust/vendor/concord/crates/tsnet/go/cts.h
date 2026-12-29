#ifndef CONCORD_TSNET_H
#define CONCORD_TSNET_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define CTS_ABI_VERSION 13

#define CTS_CONTROL_OK 0
#define CTS_CONTROL_FAILED 1
#define CTS_CONTROL_TIMEOUT 2

/* The most packets one cts_send or RX ring batch carries: wireguard-go's conn.IdealBatchSize. */
#define CTS_BATCH 128

/* SPSC RX packet ring (Go -> Rust): 8 lazy chunks * 128 packets = 1024 packets, matching
   txRingSlots and Stack's OUTBOUND_QUEUE regardless of how many packets each wireguard-go Write
   call carries (1-packet batches on Android or 128-packet batches on Linux). The ring header is
   allocated when the node starts; each chunk's slab (128 * 1536 B data + 128 * 4 B lens +
   128 * sizeof(void*) oversized table) is lazily allocated on first use and immutable once
   published, while rare packets longer than CTS_RX_STRIDE use a per-packet C fallback buffer
   freed on slot reuse or ring release. */
#define CTS_RX_SLOTS 8
#define CTS_RX_PACKETS (CTS_RX_SLOTS * CTS_BATCH)
#define CTS_RX_STRIDE 1536

typedef struct cts_rx_slot {
    uint8_t *data;
    uint32_t *lens;
    uint8_t **oversized;
} cts_rx_slot;

/* tail_gen packs (generation << 32) | tail32 (packet cursor mod 2^32, slot = cursor & 1023).
   Even generation = closed; odd generation = open. Rust advances generation on close/open with
   SeqCst CAS, and Go publishes written packets with CAS on the active odd generation so a paused
   writer from an earlier stack generation can never publish stale packets into a reopened ring. */
typedef struct cts_rx_ring {
    uint64_t head;
    uint64_t _pad0[7];
    uint64_t tail_gen;
    uint64_t _pad1[7];
    uint32_t rust_parked;
    uint32_t go_parked;
    uint32_t refcount;
    uint32_t _reserved;
    cts_rx_slot slots[CTS_RX_SLOTS];
} cts_rx_ring;

typedef struct cts_rx_layout {
    uint32_t ring_size;
    uint32_t ring_align;
    uint32_t slot_size;
    uint32_t slot_align;
    uint32_t head_offset;
    uint32_t tail_gen_offset;
    uint32_t rust_parked_offset;
    uint32_t go_parked_offset;
    uint32_t refcount_offset;
    uint32_t slots_offset;
    uint32_t slot_data_offset;
    uint32_t slot_lens_offset;
    uint32_t slot_oversized_offset;
    uint32_t rx_slots;
    uint32_t rx_stride;
    uint32_t batch;
} cts_rx_layout;

_Static_assert(offsetof(cts_rx_ring, head) == 0, "head offset");
_Static_assert(offsetof(cts_rx_ring, tail_gen) == 64, "tail_gen offset");
_Static_assert(offsetof(cts_rx_ring, rust_parked) == 128, "rust_parked offset");
_Static_assert(offsetof(cts_rx_ring, go_parked) == 132, "go_parked offset");
_Static_assert(offsetof(cts_rx_ring, refcount) == 136, "refcount offset");
_Static_assert(offsetof(cts_rx_ring, slots) == 144, "slots offset");
_Static_assert(offsetof(cts_rx_slot, data) == 0, "slot.data offset");
_Static_assert(offsetof(cts_rx_slot, lens) == sizeof(void *), "slot.lens offset");
_Static_assert(offsetof(cts_rx_slot, oversized) == 2 * sizeof(void *), "slot.oversized offset");
_Static_assert(sizeof(cts_rx_slot) == 3 * sizeof(void *), "cts_rx_slot size");
_Static_assert(sizeof(cts_rx_ring) == 144 + CTS_RX_SLOTS * sizeof(cts_rx_slot), "cts_rx_ring size");
_Static_assert(_Alignof(cts_rx_ring) >= 8, "cts_rx_ring alignment");
_Static_assert(_Alignof(cts_rx_slot) >= _Alignof(void *), "cts_rx_slot alignment");

static inline void cts_fill_rx_layout(cts_rx_layout *out) {
    out->ring_size = (uint32_t)sizeof(cts_rx_ring);
    out->ring_align = (uint32_t)_Alignof(cts_rx_ring);
    out->slot_size = (uint32_t)sizeof(cts_rx_slot);
    out->slot_align = (uint32_t)_Alignof(cts_rx_slot);
    out->head_offset = (uint32_t)offsetof(cts_rx_ring, head);
    out->tail_gen_offset = (uint32_t)offsetof(cts_rx_ring, tail_gen);
    out->rust_parked_offset = (uint32_t)offsetof(cts_rx_ring, rust_parked);
    out->go_parked_offset = (uint32_t)offsetof(cts_rx_ring, go_parked);
    out->refcount_offset = (uint32_t)offsetof(cts_rx_ring, refcount);
    out->slots_offset = (uint32_t)offsetof(cts_rx_ring, slots);
    out->slot_data_offset = (uint32_t)offsetof(cts_rx_slot, data);
    out->slot_lens_offset = (uint32_t)offsetof(cts_rx_slot, lens);
    out->slot_oversized_offset = (uint32_t)offsetof(cts_rx_slot, oversized);
    out->rx_slots = CTS_RX_SLOTS;
    out->rx_stride = CTS_RX_STRIDE;
    out->batch = CTS_BATCH;
}

#ifdef CTS_TEST
extern int cts_test_should_fail_malloc(void);
extern int cts_test_should_fail_calloc(void);
#endif

/* Non-aborting C allocator wrappers: cgo special-cases direct C.malloc to abort on NULL, whereas
   calling through C inline helpers returns NULL cleanly so Go can report allocation failures. */
static inline void *cts_malloc(size_t size) {
#ifdef CTS_TEST
    if (cts_test_should_fail_malloc()) {
        return NULL;
    }
#endif
    return malloc(size);
}

static inline void *cts_calloc(size_t count, size_t size) {
#ifdef CTS_TEST
    if (cts_test_should_fail_calloc()) {
        return NULL;
    }
#endif
    return calloc(count, size);
}

#define CTS_EVENT_STATE 1
/* Where a login stands, as JSON (login.go's loginEvent): "state" is "fetching", "ready" with
   "url", "failed" with "error", or "idle" once the node needs none. */
#define CTS_EVENT_LOGIN 2
#define CTS_EVENT_ADDRS 3
#define CTS_EVENT_LOG 4
#define CTS_EVENT_ERROR 5
#define CTS_EVENT_DEBUG 6
/* The node stopped for good: Start, EditPrefs or the IPN bus failed. */
#define CTS_EVENT_FAILED 7
/* The tailnet as the node sees it, as JSON (netmap.go's digest): sent once the node has one and
   again whenever it differs from the last one sent. */
#define CTS_EVENT_NETMAP 8

/* conn_status, conn_read and conn_write results below zero. */
#define CTS_IO_AGAIN -1
#define CTS_IO_FAILED -2
#define CTS_IO_CLOSED -3
/* conn_open flags. */
#define CTS_CONN_DATAGRAM 1
#define CTS_CONN_TAILNET 2
/* The port the node advertises for its PeerAPI (vendor/tailscale/ipn/ipnlocal/peerapi.go's fake
   listener). Concord's stack listens on it and hands what it accepts to cts_serve_peerapi. */
#define CTS_PEERAPI_PORT 1
/* cts_conn_ready directions. */
#define CTS_IO_READ 1
#define CTS_IO_WRITE 2

typedef struct cts_callbacks {
    void *user;
    void (*readable)(void *user);
    void (*writable)(void *user);
    int32_t (*prepare_socket)(void *user, int64_t fd, int32_t family, int32_t datagram,
                              const char *addr, size_t addr_len);
    void (*event)(void *user, int32_t kind, const char *text, size_t len);
    /* An answer, or an error when err_len > 0. */
    void (*dns_answer)(void *user, uint64_t id, const uint8_t *msg, size_t len, const char *err,
                       size_t err_len);
    /* Resolves a control or DERP host the way Concord resolves a proxy server's: writes its
       addresses to out as text, one per line, and returns the length written, or -1. Blocks.
       Family is 4 for IPv4, 6 for IPv6, or 0 for both. */
    int64_t (*lookup)(void *user, const char *host, size_t host_len, int32_t family,
                      char *out, size_t out_cap);
    /* Whether Concord logs at debug now, which is when tsnet's own log is worth sending. */
    int32_t (*verbose)(void *user);
    /* The node's own connections that Concord carries; see via.go. None of these waits: where a
       call cannot go on yet it returns CTS_IO_AGAIN, and Concord calls cts_conn_ready with the
       conn and that direction once it can, which is about once a packet or read while the
       reader keeps up. A conn has at most one caller waiting in each direction. Conn ids are
       unique in the process. */
    /* Starts opening a stream to addr, or a UDP session with CTS_CONN_DATAGRAM, and returns its
       id at once, or 0 when it cannot be opened. With CTS_CONN_TAILNET addr is in the tailnet and
       the connection comes from the node's own addresses; without it the dialer-proxy carries
       it, which takes streams only. Opening gives up after timeout_ms (< 0 for Concord's own limit). */
    int64_t (*conn_open)(void *user, int32_t flags, const char *addr, size_t addr_len,
                         int64_t timeout_ms);
    /* 0 once the conn opened, CTS_IO_AGAIN while it is opening (ready as CTS_IO_WRITE), or why
       it will not. */
    int64_t (*conn_status)(void *user, int64_t conn);
    /* Returns how much it copied; 0 is the end of a stream. A session also writes the sender as
       "ip:port" to from, whose capacity *from_len gives, and sets *from_len. */
    int64_t (*conn_read)(void *user, int64_t conn, uint8_t *buf, size_t cap, char *from,
                         size_t *from_len);
    /* Returns how much it took: part of a stream's bytes, or a whole packet for a session, sent
       to "ip:port" to. */
    int64_t (*conn_write)(void *user, int64_t conn, const uint8_t *buf, size_t len, const char *to,
                          size_t to_len);
    void (*conn_close)(void *user, int64_t conn);
    /* What a cts_control request came to: result is a CTS_CONTROL_*; text is the JSON of an OK
       and the error otherwise, possibly empty. */
    void (*control_reply)(void *user, uint64_t id, int32_t result, const char *text, size_t len);
} cts_callbacks;

/* Every pointer a callback gets is valid for that call only, and no callback runs once cts_stop
   returned; cts_stop waits for the callbacks in flight, so a callback must not call it. The
   exported calls are main.go's: cts_abi_version, cts_rx_ring_layout, cts_start (a refused node
   returns -1 and its reason in the caller's buffer), cts_rx_ring_acquire, cts_rx_ring_release,
   cts_rx_space, cts_send (packets, lens, optional gso_sizes where 0 or NULL means a plain packet
   and >0 is the TCP GSO segment payload size; the caller gives it only where payload > segment),
   cts_query_dns (-1 when the node is gone),
   cts_control (a JSON request of control.go, answered through control_reply; -1 when the node is
   gone), cts_serve_peerapi (a stream a peer opened to the PeerAPI, as a conn id and the two
   "ip:port" ends; the node owns the conn from a 0, and -1 leaves it with the caller),
   cts_conn_ready (a conn of conn_open's or cts_serve_peerapi's can go on in the CTS_IO_*
   directions given; any thread may call it, at any time), cts_link_changed and cts_stop.
   Optional cts_runtime_bytes reports Go memory less released heap, or -1 if unavailable. */

static inline void cts_call_readable(const cts_callbacks *cb) { cb->readable(cb->user); }

static inline void cts_call_writable(const cts_callbacks *cb) { cb->writable(cb->user); }

static inline int32_t cts_call_prepare_socket(const cts_callbacks *cb, int64_t fd, int32_t family,
                                              int32_t datagram, const char *addr,
                                              size_t addr_len) {
    return cb->prepare_socket(cb->user, fd, family, datagram, addr, addr_len);
}

static inline void cts_call_event(const cts_callbacks *cb, int32_t kind, const char *text,
                                  size_t len) {
    cb->event(cb->user, kind, text, len);
}

static inline int64_t cts_call_lookup(const cts_callbacks *cb, const char *host, size_t host_len,
                                      int32_t family, char *out, size_t out_cap) {
    return cb->lookup(cb->user, host, host_len, family, out, out_cap);
}

static inline int32_t cts_call_verbose(const cts_callbacks *cb) { return cb->verbose(cb->user); }

static inline void cts_call_dns_answer(const cts_callbacks *cb, uint64_t id, const uint8_t *msg,
                                       size_t len, const char *err, size_t err_len) {
    cb->dns_answer(cb->user, id, msg, len, err, err_len);
}

static inline int64_t cts_call_conn_open(const cts_callbacks *cb, int32_t flags, const char *addr,
                                         size_t addr_len, int64_t timeout_ms) {
    return cb->conn_open(cb->user, flags, addr, addr_len, timeout_ms);
}

static inline int64_t cts_call_conn_read(const cts_callbacks *cb, int64_t conn, uint8_t *buf,
                                         size_t cap, char *from, size_t *from_len) {
    return cb->conn_read(cb->user, conn, buf, cap, from, from_len);
}

static inline int64_t cts_call_conn_write(const cts_callbacks *cb, int64_t conn,
                                          const uint8_t *buf, size_t len, const char *to,
                                          size_t to_len) {
    return cb->conn_write(cb->user, conn, buf, len, to, to_len);
}

static inline int64_t cts_call_conn_status(const cts_callbacks *cb, int64_t conn) {
    return cb->conn_status(cb->user, conn);
}

static inline void cts_call_conn_close(const cts_callbacks *cb, int64_t conn) {
    cb->conn_close(cb->user, conn);
}

static inline void cts_call_control_reply(const cts_callbacks *cb, uint64_t id, int32_t result,
                                          const char *text, size_t len) {
    cb->control_reply(cb->user, id, result, text, len);
}

#endif
