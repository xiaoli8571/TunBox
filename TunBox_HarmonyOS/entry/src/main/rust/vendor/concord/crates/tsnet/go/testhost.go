//go:build ctstest

package main

/*
#cgo ctstest CFLAGS: -DCTS_TEST
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include "cts.h"

static atomic_int cts_test_fail_malloc_countdown = -1;
static atomic_int cts_test_fail_calloc_countdown = -1;

int cts_test_should_fail_malloc(void) {
    int cur = atomic_load(&cts_test_fail_malloc_countdown);
    while (cur >= 0) {
        if (atomic_compare_exchange_weak(&cts_test_fail_malloc_countdown, &cur, cur - 1)) {
            return cur == 0;
        }
    }
    return 0;
}

int cts_test_should_fail_calloc(void) {
    int cur = atomic_load(&cts_test_fail_calloc_countdown);
    while (cur >= 0) {
        if (atomic_compare_exchange_weak(&cts_test_fail_calloc_countdown, &cur, cur - 1)) {
            return cur == 0;
        }
    }
    return 0;
}

static void cts_test_set_fail_malloc_after(int skip) {
    atomic_store(&cts_test_fail_malloc_countdown, skip);
}

static void cts_test_set_fail_calloc_after(int skip) {
    atomic_store(&cts_test_fail_calloc_countdown, skip);
}

static atomic_long cts_test_calls, cts_test_late, cts_test_failed, cts_test_readables;
static atomic_int cts_test_stopped;
static char cts_test_failure[256];

static void cts_test_note(void) {
    atomic_fetch_add(&cts_test_calls, 1);
    if (atomic_load(&cts_test_stopped)) atomic_fetch_add(&cts_test_late, 1);
}
extern void cts_test_go_readable(void);
static void t_readable(void *u) {
    cts_test_note();
    atomic_fetch_add(&cts_test_readables, 1);
    cts_test_go_readable();
}
static void t_writable(void *u) { cts_test_note(); }
static atomic_int cts_test_peers;
static int cts_test_prepared(void) { return atomic_load(&cts_test_peers); }
extern int32_t cts_test_go_prepare(const char *a, size_t l);
static int32_t t_prepare(void *u, int64_t fd, int32_t f, int32_t d, const char *a, size_t l) {
    cts_test_note();
    if (cts_test_go_prepare(a, l)) return 0;
    if (l >= 10 && !memcmp(a, "127.0.0.2:", 10)) {
        atomic_fetch_or(&cts_test_peers, 1);
        return -1;
    }
    if (l >= 10 && !memcmp(a, "127.0.0.1:", 10)) atomic_fetch_or(&cts_test_peers, 2);
    if (l >= 6 && !memcmp(a, "[::1]:", 6)) atomic_fetch_or(&cts_test_peers, 4);
    return 0;
}
extern void cts_test_go_netmap(const char *t, size_t l);
extern void cts_test_go_login(const char *t, size_t l);
static void t_event(void *u, int32_t kind, const char *t, size_t l) {
    cts_test_note();
    if (kind == CTS_EVENT_FAILED) {
        size_t n = l < sizeof cts_test_failure - 1 ? l : sizeof cts_test_failure - 1;
        memcpy(cts_test_failure, t, n);
        cts_test_failure[n] = 0;
        atomic_fetch_add(&cts_test_failed, 1);
    } else if (kind == CTS_EVENT_NETMAP && t != NULL) {
        cts_test_go_netmap(t, l);
    } else if (kind == CTS_EVENT_LOGIN && t != NULL) {
        cts_test_go_login(t, l);
    }
}
static void t_dns(void *u, uint64_t id, const uint8_t *m, size_t l, const char *e, size_t el) {
    cts_test_note();
}
static atomic_long cts_test_lookups;
static long cts_test_lookup_count(void) { return atomic_load(&cts_test_lookups); }
static int64_t t_lookup(void *u, const char *h, size_t hl, int32_t family, char *o, size_t oc) {
    cts_test_note();
    atomic_fetch_add(&cts_test_lookups, 1);
    const char *reply;
    if ((hl == 9 && !memcmp(h, "localhost", hl)) || (hl == 10 && !memcmp(h, "relay.test", hl))) {
        reply = "127.0.0.2\n::ffff:127.0.0.1\n::1";
    } else if (hl == 10 && !memcmp(h, "order.test", hl)) {
        reply = family == 6 ? "::1\nfe80::1%lo0" : "127.0.0.2\n127.0.0.1";
    } else if (hl == 9 && !memcmp(h, "dual.test", hl) && family == 0) {
        reply = "127.0.0.1";
    } else if (hl == 7 && !memcmp(h, "v4.test", hl)) {
        reply = "::ffff:127.0.0.1";
    } else {
        return -1;
    }
    size_t len = strlen(reply);
    if (len > oc) return -1;
    memcpy(o, reply, len);
    return len;
}
static int32_t t_verbose(void *u) {
    cts_test_note();
    return 1;
}
extern int64_t cts_test_go_via_open(int32_t d, const char *a, size_t l, int64_t t);
extern int64_t cts_test_go_via_status(int64_t c);
extern int64_t cts_test_go_via_read(int64_t c, uint8_t *b, size_t cap, char *f, size_t *fl);
extern int64_t cts_test_go_via_write(int64_t c, const uint8_t *b, size_t l, const char *t, size_t tl);
extern void cts_test_go_via_close(int64_t c);

static int64_t t_open(void *u, int32_t d, const char *a, size_t l, int64_t t) {
    cts_test_note();
    return cts_test_go_via_open(d, a, l, t);
}
static int64_t t_status(void *u, int64_t c) {
    cts_test_note();
    return cts_test_go_via_status(c);
}
static int64_t t_read(void *u, int64_t c, uint8_t *b, size_t cap, char *f, size_t *fl) {
    cts_test_note();
    return cts_test_go_via_read(c, b, cap, f, fl);
}
static int64_t t_write(void *u, int64_t c, const uint8_t *b, size_t l, const char *t, size_t tl) {
    cts_test_note();
    return cts_test_go_via_write(c, b, l, t, tl);
}
static void t_close(void *u, int64_t c) {
    cts_test_note();
    cts_test_go_via_close(c);
}
static atomic_long cts_test_replies;
static atomic_ullong cts_test_reply_id;
static char cts_test_reply[512], cts_test_reply_error[256];

static void cts_test_keep(char *into, size_t cap, const char *from, size_t len) {
    size_t n = len < cap - 1 ? len : cap - 1;
    if (from != NULL) memcpy(into, from, n); else n = 0;
    into[n] = 0;
}
static atomic_int cts_test_reply_result;
static void t_control(void *u, uint64_t id, int32_t result, const char *text, size_t len) {
    cts_test_note();
    atomic_store(&cts_test_reply_result, result);
    int ok = result == CTS_CONTROL_OK;
    cts_test_keep(cts_test_reply, sizeof cts_test_reply, text, ok ? len : 0);
    cts_test_keep(cts_test_reply_error, sizeof cts_test_reply_error, text, ok ? 0 : len);
    atomic_store(&cts_test_reply_id, id);
    atomic_fetch_add(&cts_test_replies, 1);
}
static long cts_test_reply_count(void) { return atomic_load(&cts_test_replies); }
static unsigned long long cts_test_last_reply_id(void) { return atomic_load(&cts_test_reply_id); }
static const char *cts_test_last_reply(void) { return cts_test_reply; }
static const char *cts_test_last_reply_error(void) { return cts_test_reply_error; }
static int cts_test_last_reply_result(void) { return atomic_load(&cts_test_reply_result); }

static cts_callbacks cts_test_cb = {
    0, t_readable, t_writable, t_prepare, t_event, t_dns, t_lookup, t_verbose,
    t_open, t_status, t_read, t_write, t_close, t_control,
};

static cts_callbacks *cts_test_callbacks(void) { return &cts_test_cb; }
static void cts_test_reset(void) {
    atomic_store(&cts_test_peers, 0);
    atomic_store(&cts_test_lookups, 0);
    atomic_store(&cts_test_calls, 0);
    atomic_store(&cts_test_late, 0);
    atomic_store(&cts_test_failed, 0);
    atomic_store(&cts_test_readables, 0);
    atomic_store(&cts_test_stopped, 0);
}
static void cts_test_mark_stopped(void) { atomic_store(&cts_test_stopped, 1); }
static long cts_test_late_calls(void) { return atomic_load(&cts_test_late); }
static long cts_test_failed_events(void) { return atomic_load(&cts_test_failed); }
static const char *cts_test_last_failure(void) { return cts_test_failure; }
static long cts_test_readable_calls(void) { return atomic_load(&cts_test_readables); }
*/
import "C"

import "unsafe"

// A host for the tests, which cannot use cgo themselves: callbacks that count, and count apart
// those that arrive after the test marked its node stopped.

func testReset() {
	testResetNetmaps()
	testResetLogins()
	C.cts_test_reset()
}
func testMarkStopped()         { C.cts_test_mark_stopped() }
func testPrepared() int        { return int(C.cts_test_prepared()) }
func testLookupCount() int64   { return int64(C.cts_test_lookup_count()) }
func testLateCalls() int64     { return int64(C.cts_test_late_calls()) }
func testFailedEvents() int64  { return int64(C.cts_test_failed_events()) }
func testLastFailure() string  { return C.GoString(C.cts_test_last_failure()) }
func testReadableCalls() int64 { return int64(C.cts_test_readable_calls()) }

func testRxRingOpen(pt *packetTun, open bool) {
	r := pt.rxRing
	tailGenA := rxTailGen(r)
	if !open {
		for {
			cur := tailGenA.Load()
			gen := cur >> 32
			if gen&1 == 0 {
				break
			}
			closed := (((gen + 1) & 0xffffffff) << 32) | (cur & 0xffffffff)
			if tailGenA.CompareAndSwap(cur, closed) {
				break
			}
		}
		if rxGoParked(r).Load() != 0 {
			pt.signalRxSpace()
		}
		return
	}
	var frozen uint64
	for {
		cur := tailGenA.Load()
		gen := cur >> 32
		if gen&1 == 0 {
			frozen = cur
			break
		}
		closed := (((gen + 1) & 0xffffffff) << 32) | (cur & 0xffffffff)
		if tailGenA.CompareAndSwap(cur, closed) {
			frozen = closed
			break
		}
	}
	tail := frozen & 0xffffffff
	rxHead(r).Store(tail)
	opened := ((((frozen >> 32) + 1) & 0xffffffff) << 32) | tail
	if !tailGenA.CompareAndSwap(frozen, opened) {
		panic("tail_gen changed while closed in testRxRingOpen")
	}
	if rxGoParked(r).Load() != 0 {
		pt.signalRxSpace()
	}
}

func testRxRingCloseNoWake(pt *packetTun) {
	tailGenA := rxTailGen(pt.rxRing)
	for {
		cur := tailGenA.Load()
		gen := cur >> 32
		if gen&1 == 0 {
			return
		}
		closed := (((gen + 1) & 0xffffffff) << 32) | (cur & 0xffffffff)
		if tailGenA.CompareAndSwap(cur, closed) {
			return
		}
	}
}

func testRxRingTail(pt *packetTun) uint32 {
	return uint32(rxTailGen(pt.rxRing).Load())
}

func testRxRingGen(pt *packetTun) uint32 {
	return uint32(rxTailGen(pt.rxRing).Load() >> 32)
}

func testRxRingChunkState(pt *packetTun, chunkIdx int) (hasData, hasLens, hasOversized bool) {
	slot := &pt.rxRing.slots[chunkIdx&(rxRingSlots-1)]
	return slot.data != nil, slot.lens != nil, slot.oversized != nil
}

func testRxRingPacketOversized(pt *packetTun, pos uint32) bool {
	idx := pos & (rxRingPackets - 1)
	slot := &pt.rxRing.slots[idx/tunBatch]
	if slot.oversized == nil {
		return false
	}
	ptrs := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(slot.oversized)), tunBatch)
	return ptrs[idx%tunBatch] != nil
}

func testRxRingLayout() C.cts_rx_layout {
	var layout C.cts_rx_layout
	cts_rx_ring_layout(&layout)
	return layout
}

func testRxRingAllocatedSlots(pt *packetTun) int {
	n := 0
	for i := range rxRingSlots {
		if pt.rxRing.slots[i].data != nil {
			n++
		}
	}
	return n
}

func testRxRingDrainWithWake(pt *packetTun, wakeSpace bool) (packets [][]byte, batches int) {
	r := pt.rxRing
	head := uint32(rxHead(r).Load())
	tail := uint32(rxTailGen(r).Load())
	for head != tail {
		count := tail - head
		if count > tunBatch {
			count = tunBatch
		}
		for k := range count {
			pos := (head + k) & (rxRingPackets - 1)
			chunk := &r.slots[pos/tunBatch]
			off := int(pos % tunBatch)
			lens := unsafe.Slice((*uint32)(unsafe.Pointer(chunk.lens)), tunBatch)
			ln := int(lens[off])
			cp := make([]byte, ln)
			if ln > rxStride {
				ptrs := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(chunk.oversized)), tunBatch)
				copy(cp, unsafe.Slice((*byte)(unsafe.Pointer(ptrs[off])), ln))
			} else {
				slab := unsafe.Slice((*byte)(unsafe.Pointer(chunk.data)), tunBatch*rxStride)
				copy(cp, slab[off*rxStride:off*rxStride+ln])
			}
			packets = append(packets, cp)
		}
		batches++
		head += count
		rxHead(r).Store(uint64(head))
		if wakeSpace && rxGoParked(r).Load() != 0 {
			pt.signalRxSpace()
		}
	}
	return packets, batches
}

func testRxRingDrain(pt *packetTun) (packets [][]byte, batches int) {
	return testRxRingDrainWithWake(pt, true)
}

func testRxRingSetRustParkedRaw(pt *packetTun, parked bool) {
	if parked {
		rxRustParked(pt.rxRing).Store(1)
	} else {
		rxRustParked(pt.rxRing).Store(0)
	}
}

func testRxRingSetRustParked(pt *packetTun, parked bool) bool {
	r := pt.rxRing
	if parked {
		rxRustParked(r).Store(1)
		if uint32(rxTailGen(r).Load()) != uint32(rxHead(r).Load()) {
			rxRustParked(r).Store(0)
			return true
		}
		return false
	}
	rxRustParked(r).Store(0)
	return false
}

func testRxRingGoParked(pt *packetTun) bool {
	return rxGoParked(pt.rxRing).Load() != 0
}

func testRxRingRustParked(pt *packetTun) bool {
	return rxRustParked(pt.rxRing).Load() != 0
}

func testWithRxCallocFailAfter(skip int, fn func()) {
	C.cts_test_set_fail_calloc_after(C.int(skip))
	defer C.cts_test_set_fail_calloc_after(-1)
	fn()
}

func testWithRxMallocFailAfter(skip int, fn func()) {
	C.cts_test_set_fail_malloc_after(C.int(skip))
	defer C.cts_test_set_fail_malloc_after(-1)
	fn()
}

func testStart(config string) (int64, string) {
	text := C.CString(config)
	defer C.free(unsafe.Pointer(text))
	why := (*C.char)(C.malloc(256))
	defer C.free(unsafe.Pointer(why))
	whyLen := C.size_t(256)
	h := cts_start(text, C.size_t(len(config)), C.cts_test_callbacks(), why, &whyLen)
	return int64(h), C.GoStringN(why, C.int(whyLen))
}

func testStop(h int64) { cts_stop(C.int64_t(h)) }

func testLinkChanged(h int64) { cts_link_changed(C.int64_t(h)) }

func testQuery(h int64, id uint64, msg []byte) int32 {
	raw := C.CBytes(msg)
	defer C.free(raw)
	return int32(cts_query_dns(C.int64_t(h), C.uint64_t(id), (*C.uint8_t)(raw), C.size_t(len(msg))))
}

func testControl(h int64, id uint64, request string) int32 {
	text := C.CString(request)
	defer C.free(unsafe.Pointer(text))
	return int32(cts_control(C.int64_t(h), C.uint64_t(id), text, C.size_t(len(request))))
}

func testNode(h int64) *node { return lookup(C.int64_t(h)) }

func testReplies() int64 { return int64(C.cts_test_reply_count()) }

func testLastReply() (uint64, string, string) {
	return uint64(C.cts_test_last_reply_id()), C.GoString(C.cts_test_last_reply()), C.GoString(C.cts_test_last_reply_error())
}

func testLastReplyTimedOut() bool { return C.cts_test_last_reply_result() == C.CTS_CONTROL_TIMEOUT }

func testTun() *packetTun { return newPacketTun(C.cts_test_callbacks(), newGate(), nil) }

func testABIVersion() int32 { return int32(cts_abi_version()) }

func testSend(h int64, packets [][]byte, gsoSizes []uint16) int {
	n := len(packets)
	if n == 0 {
		return int(cts_send(C.int64_t(h), nil, nil, nil, 0))
	}
	ptrs := (*unsafe.Pointer)(C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(unsafe.Pointer(nil)))))
	lens := (*C.size_t)(C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(C.size_t(0)))))
	defer C.free(unsafe.Pointer(ptrs))
	defer C.free(unsafe.Pointer(lens))
	ptrSlice := unsafe.Slice(ptrs, n)
	lenSlice := unsafe.Slice(lens, n)
	for i, pkt := range packets {
		raw := C.CBytes(pkt)
		defer C.free(raw)
		ptrSlice[i] = raw
		lenSlice[i] = C.size_t(len(pkt))
	}
	var gsoPtr *C.uint16_t
	if gsoSizes != nil {
		gsoPtr = (*C.uint16_t)(C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(C.uint16_t(0)))))
		defer C.free(unsafe.Pointer(gsoPtr))
		gsoSlice := unsafe.Slice(gsoPtr, n)
		for i := range n {
			if i < len(gsoSizes) {
				gsoSlice[i] = C.uint16_t(gsoSizes[i])
			}
		}
	}
	return int(cts_send(C.int64_t(h), ptrs, lens, gsoPtr, C.size_t(n)))
}

func testCallbacks() *C.cts_callbacks { return C.cts_test_callbacks() }

func testVia() *via { return newVia(C.cts_test_callbacks(), newGate()) }
