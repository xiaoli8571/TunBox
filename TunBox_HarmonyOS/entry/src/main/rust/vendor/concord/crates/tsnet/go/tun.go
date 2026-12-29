package main

/*
#cgo ctstest CFLAGS: -DCTS_TEST
#include <stdlib.h>
#include "cts.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/sagernet/wireguard-go/tun"
)

const (
	tunMTU   = 1280
	tunBatch = C.CTS_BATCH
	// txRingSlots * tunBatch = 1024 segments, matching wireguard-go QueueOutboundSize.
	txRingSlots = 8
	// rxRingSlots * tunBatch = 1024 packets, symmetric with txRingSlots and Stack OUTBOUND_QUEUE.
	rxRingSlots       = C.CTS_RX_SLOTS
	rxRingPackets     = C.CTS_RX_PACKETS
	rxStride          = C.CTS_RX_STRIDE
	minIPv4HeaderSize = 20
	ipv6HeaderSize    = 40
	minTCPHeaderSize  = 20
	tcpCsumOffset     = 16
)

// packetTun is the tun.Device wireguard-go reads Concord's packets from and writes the
// tailnet's packets to. Concord's own userspace stack sits on the other side of the C ABI.
//
// Outbound packets are copied (or GSO-split) straight into a waiting Read when the ring is
// empty, or buffered in the lazily allocated txRingSlots outbound ring while wireguard-go is
// busy; only when the ring is full does cts_send return 0 and owe Concord a `writable` wake.
type packetTun struct {
	cb            *C.cts_callbacks
	gate          *gate
	writable      func()
	readable      func()
	onLog         func(string)
	rxAllocErrors atomic.Uint64
	gsoErrors     atomic.Uint64
	events        chan tun.Event
	closed        chan struct{}
	once          sync.Once

	mu      sync.Mutex
	reader  *pendingRead
	starved bool
	read    pendingRead
	ring    [txRingSlots]txBatch
	qHead   int
	qTail   int
	qLen    int
	// views and gsoSizes are cts_send's, which Concord calls from one task at a time.
	views    [tunBatch][]byte
	gsoSizes [tunBatch]uint16

	rxLifeMu   sync.RWMutex
	writeMu    sync.Mutex
	rxRing     *C.cts_rx_ring
	rxAcquired bool
	rxSpace    chan struct{}
}

// pendingRead is wireguard-go's Read while it waits; only one goroutine reads the device.
type pendingRead struct {
	slab    []byte
	packets []tun.ReadPacket
	n       int
	done    chan struct{}
}

// txBatch is one lazily allocated batch slot in packetTun's outbound ring, laid out as a Read
// lays out its slab. next is the first packet no Read has taken yet: a slot of full-size
// packets is larger than the slab wireguard-go reads into.
type txBatch struct {
	slab    []byte
	packets []tun.ReadPacket
	next    int
	n       int
}

func (b *txBatch) ensure() {
	if b.slab != nil {
		return
	}
	b.slab = make([]byte, tun.ReadPacketSpacing+tunBatch*(tunMTU+tun.ReadPacketSpacing))
	b.packets = make([]tun.ReadPacket, tunBatch)
}

// drainInto appends the slot's remaining packets to a Read's slab for as long as they fit.
func (b *txBatch) drainInto(slab []byte, packets []tun.ReadPacket, out, offset int) (int, int) {
	for b.next < b.n && out < len(packets) {
		p := b.packets[b.next]
		if offset+p.Size+tun.ReadPacketSpacing > len(slab) {
			break
		}
		copy(slab[offset:], b.slab[p.Offset:p.Offset+p.Size])
		packets[out] = tun.ReadPacket{Offset: offset, Size: p.Size}
		offset += p.Size + tun.ReadPacketSpacing
		out++
		b.next++
	}
	return out, offset
}

func rxHead(r *C.cts_rx_ring) *atomic.Uint64 {
	return (*atomic.Uint64)(unsafe.Pointer(&r.head))
}

func rxTailGen(r *C.cts_rx_ring) *atomic.Uint64 {
	return (*atomic.Uint64)(unsafe.Pointer(&r.tail_gen))
}

func rxRustParked(r *C.cts_rx_ring) *atomic.Uint32 {
	return (*atomic.Uint32)(unsafe.Pointer(&r.rust_parked))
}

func rxGoParked(r *C.cts_rx_ring) *atomic.Uint32 {
	return (*atomic.Uint32)(unsafe.Pointer(&r.go_parked))
}

func rxRefcount(r *C.cts_rx_ring) *atomic.Uint32 {
	return (*atomic.Uint32)(unsafe.Pointer(&r.refcount))
}

func allocRxRing() *C.cts_rx_ring {
	r := (*C.cts_rx_ring)(C.cts_calloc(1, C.size_t(unsafe.Sizeof(C.cts_rx_ring{}))))
	if r != nil {
		rxRefcount(r).Store(1)
	}
	return r
}

func freeOversizedAt(slot *C.cts_rx_slot, off int) {
	if slot.oversized == nil {
		return
	}
	ptrs := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(slot.oversized)), tunBatch)
	if ptrs[off] != nil {
		C.free(unsafe.Pointer(ptrs[off]))
		ptrs[off] = nil
	}
}

func ensureRxSlot(slot *C.cts_rx_slot) bool {
	if slot.data != nil {
		return true
	}
	data := C.cts_malloc(C.size_t(tunBatch) * C.size_t(rxStride))
	lens := C.cts_malloc(C.size_t(tunBatch) * C.size_t(unsafe.Sizeof(C.uint32_t(0))))
	oversized := C.cts_calloc(C.size_t(tunBatch), C.size_t(unsafe.Sizeof(unsafe.Pointer(nil))))
	if data == nil || lens == nil || oversized == nil {
		if data != nil {
			C.free(data)
		}
		if lens != nil {
			C.free(lens)
		}
		if oversized != nil {
			C.free(oversized)
		}
		return false
	}
	slot.data = (*C.uint8_t)(data)
	slot.lens = (*C.uint32_t)(lens)
	slot.oversized = (**C.uint8_t)(oversized)
	return true
}

func releaseRxRing(r *C.cts_rx_ring) {
	if r == nil {
		return
	}
	if rxRefcount(r).Add(^uint32(0)) != 0 {
		return
	}
	for i := range rxRingSlots {
		slot := &r.slots[i]
		if slot.oversized != nil {
			ptrs := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(slot.oversized)), tunBatch)
			for j := range tunBatch {
				if ptrs[j] != nil {
					C.free(unsafe.Pointer(ptrs[j]))
					ptrs[j] = nil
				}
			}
			C.free(unsafe.Pointer(slot.oversized))
			slot.oversized = nil
		}
		if slot.data != nil {
			C.free(unsafe.Pointer(slot.data))
			slot.data = nil
		}
		if slot.lens != nil {
			C.free(unsafe.Pointer(slot.lens))
			slot.lens = nil
		}
	}
	C.free(unsafe.Pointer(r))
}

func newPacketTun(cb *C.cts_callbacks, g *gate, onLog func(string)) *packetTun {
	t := newTunWithReadable(
		func() {
			if g.enter() {
				C.cts_call_writable(cb)
				g.leave()
			}
		},
		func() {
			if g.enter() {
				C.cts_call_readable(cb)
				g.leave()
			}
		},
	)
	if t == nil {
		return nil
	}
	t.cb, t.gate, t.onLog = cb, g, onLog
	return t
}

func newTun(writable func()) *packetTun {
	return newTunWithReadable(writable, func() {})
}

func newTunWithReadable(writable, readable func()) *packetTun {
	r := allocRxRing()
	if r == nil {
		return nil
	}
	t := &packetTun{
		writable: writable,
		readable: readable,
		events:   make(chan tun.Event, 1),
		closed:   make(chan struct{}),
		read:     pendingRead{done: make(chan struct{}, 1)},
		rxRing:   r,
		rxSpace:  make(chan struct{}, 1),
	}
	t.events <- tun.EventUp
	return t
}

func (t *packetTun) acquireRxRing() *C.cts_rx_ring {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.rxRing == nil || t.rxAcquired {
		return nil
	}
	t.rxAcquired = true
	rxRefcount(t.rxRing).Add(1)
	return t.rxRing
}

func (t *packetTun) signalRxSpace() {
	select {
	case t.rxSpace <- struct{}{}:
	default:
	}
}

func (t *packetTun) wakeRustIfParked(rustParkedA *atomic.Uint32) {
	if rustParkedA.Load() != 0 && rustParkedA.CompareAndSwap(1, 0) {
		t.readable()
	}
}

// bindRxGen snapshots the active ring generation before acquiring writeMu while holding
// rxLifeMu.RLock so free() cannot release the C ring concurrently. An even generation means no
// stack is currently open, so the caller drops without taking writeMu.
func (t *packetTun) bindRxGen() (gen uint64, open bool, alive bool) {
	t.rxLifeMu.RLock()
	r := t.rxRing
	if r == nil {
		t.rxLifeMu.RUnlock()
		return 0, false, false
	}
	gen = rxTailGen(r).Load() >> 32
	t.rxLifeMu.RUnlock()
	return gen, gen&1 != 0, true
}

// publishRxPackets is the single commit contract shared by all three Write publish sites (normal
// batch, oversized packet, and cross-chunk partial-OOM prefix): it CAS-advances tail_gen under
// the call's bound odd generation and, on success, wakes a parked Rust consumer via edge-triggered
// rust_parked.
func (t *packetTun) publishRxPackets(
	tailGenA *atomic.Uint64,
	rustParkedA *atomic.Uint32,
	tg, gen uint64,
	tail, count uint32,
) (uint64, uint32, bool) {
	rxHookBeforePublish()
	nextTail := tail + count
	nextTG := (gen << 32) | uint64(nextTail)
	if !tailGenA.CompareAndSwap(tg, nextTG) {
		return tg, tail, false
	}
	rxHookAfterPublish()
	t.wakeRustIfParked(rustParkedA)
	return nextTG, nextTail, true
}

// send views Concord's packets in place, valid for the call, and pushes them.
func (t *packetTun) send(packets []unsafe.Pointer, lens []C.size_t, gsoSizes []C.uint16_t) int {
	n := min(len(packets), tunBatch)
	for i := range n {
		t.views[i] = unsafe.Slice((*byte)(packets[i]), int(lens[i]))
		if i < len(gsoSizes) {
			t.gsoSizes[i] = uint16(gsoSizes[i])
		} else {
			t.gsoSizes[i] = 0
		}
	}
	took := t.push(t.views[:n], t.gsoSizes[:n])
	clear(t.views[:n])
	clear(t.gsoSizes[:n])
	return took
}

// tcpGSOOptions extracts tun.GSOOptions for a TCPv4/TCPv6 super-packet, matching tailscale's
// net/tstun/wrap.go:stackGSOToTunGSO.
func tcpGSOOptions(pkt []byte, gsoSize uint16) (tun.GSOOptions, error) {
	if len(pkt) < minIPv4HeaderSize {
		return tun.GSOOptions{}, errors.New("short IP packet")
	}
	var l3 int
	var gsoType tun.GSOType
	switch pkt[0] >> 4 {
	case 4:
		l3 = int(pkt[0]&0x0f) * 4
		if l3 < minIPv4HeaderSize {
			return tun.GSOOptions{}, errors.New("short IPv4 header")
		}
		gsoType = tun.GSOTCPv4
	case 6:
		l3 = ipv6HeaderSize
		gsoType = tun.GSOTCPv6
	default:
		return tun.GSOOptions{}, errors.New("unsupported IP version")
	}
	if len(pkt) < l3+minTCPHeaderSize {
		return tun.GSOOptions{}, errors.New("short TCP packet")
	}
	l4 := int(pkt[l3+12]>>4) * 4
	if l4 < minTCPHeaderSize || len(pkt) < l3+l4 {
		return tun.GSOOptions{}, errors.New("short TCP header")
	}
	return tun.GSOOptions{
		GSOType:    gsoType,
		HdrLen:     uint16(l3 + l4),
		CsumStart:  uint16(l3),
		CsumOffset: tcpCsumOffset,
		GSOSize:    gsoSize,
	}, nil
}

func (t *packetTun) reportLog(counter *atomic.Uint64, msg func(uint64) string) {
	n := counter.Add(1)
	if t.onLog != nil && n&(n-1) == 0 {
		t.onLog(msg(n))
	}
}

// fillBatch lays packets, GSO frames split, out in slab as tun.Reader.Read returns them, for as
// long as slab and entries hold them.
func (t *packetTun) fillBatch(packets [][]byte, gsoSizes []uint16, slab []byte, entries []tun.ReadPacket) (taken, out int) {
	offset := tun.ReadPacketSpacing
	for taken < len(packets) && out < len(entries) {
		pkt := packets[taken]
		var gso uint16
		if taken < len(gsoSizes) {
			gso = gsoSizes[taken]
		}
		if gso == 0 {
			if offset+len(pkt)+tun.ReadPacketSpacing > len(slab) {
				if out > 0 {
					break
				}
				t.reportLog(&t.gsoErrors, func(n uint64) string {
					return fmt.Sprintf("packet of %d bytes exceeds the read slab (total=%d)", len(pkt), n)
				})
				taken++
				continue
			}
			entries[out] = tun.ReadPacket{Offset: offset, Size: copy(slab[offset:], pkt)}
			offset += len(pkt) + tun.ReadPacketSpacing
			out++
			taken++
			continue
		}
		opts, err := tcpGSOOptions(pkt, gso)
		if err != nil {
			t.reportLog(&t.gsoErrors, func(n uint64) string {
				return fmt.Sprintf("invalid TCP GSO frame (total=%d): %v", n, err)
			})
			taken++
			continue
		}
		payload := len(pkt) - int(opts.HdrLen)
		if payload <= 0 {
			taken++
			continue
		}
		// GSOSplit copies a frame shorter than one segment as it is, without its checksums.
		opts.GSOSize = uint16(min(int(gso), payload))
		need := (payload + int(opts.GSOSize) - 1) / int(opts.GSOSize)
		base := offset - tun.ReadPacketSpacing
		bytes := need*int(opts.HdrLen) + payload + (need+1)*tun.ReadPacketSpacing
		if out > 0 && (out+need > len(entries) || base+bytes > len(slab)) {
			break
		}
		n, err := tun.GSOSplit(pkt, opts, slab[base:], entries[out:], tun.ReadPacketSpacing)
		if err != nil {
			t.reportLog(&t.gsoErrors, func(total uint64) string {
				return fmt.Sprintf("splitting TCP GSO frame (total=%d): %v", total, err)
			})
		} else {
			for i := out; i < out+n; i++ {
				entries[i].Offset += base
			}
			out += n
			last := entries[out-1]
			offset = last.Offset + last.Size + tun.ReadPacketSpacing
		}
		taken++
	}
	return taken, out
}

// push copies or GSO-splits packets handed over by Concord straight into the waiting Read, or
// into the outbound ring while Read is busy, returning how many input packets it took.
func (t *packetTun) push(packets [][]byte, gsoSizes []uint16) int {
	t.mu.Lock()
	if t.isClosed() {
		t.mu.Unlock()
		return 0
	}
	if t.qLen == 0 && t.reader != nil {
		r := t.reader
		t.reader = nil
		t.mu.Unlock()
		return t.pushDirect(r, packets, gsoSizes)
	}
	if t.qLen == txRingSlots {
		t.starved = true
		t.mu.Unlock()
		return 0
	}
	slot := &t.ring[t.qTail]
	t.mu.Unlock()
	return t.pushRing(slot, packets, gsoSizes)
}

func (t *packetTun) pushDirect(r *pendingRead, packets [][]byte, gsoSizes []uint16) int {
	taken, out := t.fillBatch(packets, gsoSizes, r.slab, r.packets)
	if out == 0 {
		t.mu.Lock()
		if t.isClosed() {
			// Read either already saw taken==true after <-t.closed and is waiting on
			// <-r.done, or has not checked t.reader yet; signaling r.n = 0 wakes it with
			// os.ErrClosed in both orders.
			t.mu.Unlock()
			r.n = 0
			r.done <- struct{}{}
			return taken
		}
		t.reader = r
		t.mu.Unlock()
		return taken
	}
	r.n = out
	r.done <- struct{}{}
	return taken
}

func (t *packetTun) pushRing(slot *txBatch, packets [][]byte, gsoSizes []uint16) int {
	slot.ensure()
	taken, out := t.fillBatch(packets, gsoSizes, slot.slab, slot.packets)
	if out == 0 {
		return taken
	}
	slot.next, slot.n = 0, out
	t.mu.Lock()
	if t.isClosed() {
		t.mu.Unlock()
		return taken
	}
	if t.qLen == 0 && t.reader != nil {
		r := t.reader
		t.reader = nil
		t.mu.Unlock()
		r.n, _ = slot.drainInto(r.slab, r.packets, 0, tun.ReadPacketSpacing)
		if slot.next < slot.n {
			t.mu.Lock()
			t.qTail = (t.qTail + 1) % txRingSlots
			t.qLen++
			t.mu.Unlock()
		}
		r.done <- struct{}{}
		return taken
	}
	t.qTail = (t.qTail + 1) % txRingSlots
	t.qLen++
	t.mu.Unlock()
	return taken
}

func (t *packetTun) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	t.mu.Lock()
	if t.qLen > 0 {
		slot := &t.ring[t.qHead]
		t.mu.Unlock()
		n, _ := slot.drainInto(slab, packets, 0, tun.ReadPacketSpacing)
		if n == 0 {
			return 0, tun.ErrTooManySegments
		}
		if slot.next < slot.n {
			return n, nil
		}
		t.mu.Lock()
		t.qHead = (t.qHead + 1) % txRingSlots
		t.qLen--
		starved := t.starved
		t.starved = false
		closed := t.isClosed()
		t.mu.Unlock()
		if starved && !closed {
			t.writable()
		}
		return n, nil
	}
	r := &t.read
	r.slab, r.packets = slab, packets
	t.reader = r
	starved := t.starved
	t.starved = false
	t.mu.Unlock()
	if starved && !t.isClosed() {
		t.writable()
	}
	select {
	case <-r.done:
		if r.n == 0 {
			return 0, os.ErrClosed
		}
		return r.n, nil
	case <-t.closed:
	}
	t.mu.Lock()
	taken := t.reader != r
	t.reader = nil
	t.mu.Unlock()
	if taken {
		<-r.done
		if r.n == 0 {
			return 0, os.ErrClosed
		}
		return r.n, nil
	}
	return 0, os.ErrClosed
}

// Write copies wireguard-go's decrypted packets into the C-memory SPSC RX ring in pure Go
// (no runtime.Pinner, no CGo memcpy), invoking the readable CGo callback only when Concord's
// stack driver has marked itself parked (edge-triggered via rust_parked CAS). The active odd
// generation is bound via bindRxGen() before acquiring writeMu so a writer queued on writeMu
// across close -> open drops stale packets instead of publishing them into the new stack. Packets
// up to rxStride use the lazily allocated 128-packet chunks; rare packets exceeding rxStride use a
// per-packet C fallback buffer preserving order. All three publish sites share publishRxPackets().
// On C allocation failure, packets already published earlier in the same Write call remain queued
// (cannot be retracted) and wireguard-go does not redeliver the remaining packets of that call.
func (t *packetTun) Write(bufs [][]byte, offset int) (int, error) {
	if t.isClosed() {
		return 0, os.ErrClosed
	}
	gen, open, alive := t.bindRxGen()
	if !alive {
		return 0, os.ErrClosed
	}
	if !open {
		return len(bufs), nil
	}
	rxHookAfterBindGen()
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	r := t.rxRing
	if r == nil || t.isClosed() {
		return 0, os.ErrClosed
	}
	headA := rxHead(r)
	tailGenA := rxTailGen(r)
	rustParkedA := rxRustParked(r)
	goParkedA := rxGoParked(r)

	tg := tailGenA.Load()
	if tg>>32 != gen {
		return len(bufs), nil
	}
	tail := uint32(tg)

	idx := 0
	for idx < len(bufs) {
		for idx < len(bufs) && len(bufs[idx][offset:]) == 0 {
			idx++
		}
		if idx >= len(bufs) {
			break
		}
		var avail uint32
		for {
			used := tail - uint32(headA.Load())
			if used < rxRingPackets {
				avail = rxRingPackets - used
				break
			}
			if t.isClosed() {
				return 0, os.ErrClosed
			}
			if tailGenA.Load()>>32 != gen {
				return len(bufs), nil
			}
			goParkedA.Store(1)
			rxHookAfterGoParked()
			used = tail - uint32(headA.Load())
			if used < rxRingPackets {
				goParkedA.Store(0)
				avail = rxRingPackets - used
				break
			}
			if tailGenA.Load()>>32 != gen {
				goParkedA.Store(0)
				return len(bufs), nil
			}
			t.wakeRustIfParked(rustParkedA)
			select {
			case <-t.rxSpace:
				goParkedA.Store(0)
			case <-t.closed:
				goParkedA.Store(0)
				return 0, os.ErrClosed
			}
		}

		first := bufs[idx][offset:]
		if len(first) > rxStride {
			pos := tail & (rxRingPackets - 1)
			chunk := &r.slots[pos/tunBatch]
			off := int(pos % tunBatch)
			if !ensureRxSlot(chunk) {
				t.reportLog(&t.rxAllocErrors, func(total uint64) string {
					return fmt.Sprintf("allocating RX ring slot failed (total=%d)", total)
				})
				return 0, errors.New("allocating RX ring slot failed")
			}
			freeOversizedAt(chunk, off)
			raw := C.cts_malloc(C.size_t(len(first)))
			if raw == nil {
				t.reportLog(&t.rxAllocErrors, func(total uint64) string {
					return fmt.Sprintf("allocating oversized RX buffer (%d B) failed (total=%d)", len(first), total)
				})
				return 0, errors.New("allocating oversized RX buffer failed")
			}
			copy(unsafe.Slice((*byte)(raw), len(first)), first)
			ptrs := unsafe.Slice((**C.uint8_t)(unsafe.Pointer(chunk.oversized)), tunBatch)
			lens := unsafe.Slice((*uint32)(unsafe.Pointer(chunk.lens)), tunBatch)
			ptrs[off] = (*C.uint8_t)(raw)
			lens[off] = uint32(len(first))
			nextTG, nextTail, ok := t.publishRxPackets(tailGenA, rustParkedA, tg, gen, tail, 1)
			if !ok {
				freeOversizedAt(chunk, off)
				lens[off] = 0
				return len(bufs), nil
			}
			tg, tail = nextTG, nextTail
			idx++
			continue
		}

		n := uint32(0)
		for n < avail && idx < len(bufs) {
			p := bufs[idx][offset:]
			if len(p) == 0 {
				idx++
				continue
			}
			if len(p) > rxStride {
				break
			}
			pos := (tail + n) & (rxRingPackets - 1)
			chunk := &r.slots[pos/tunBatch]
			off := int(pos % tunBatch)
			if !ensureRxSlot(chunk) {
				if n > 0 {
					// Publish already-copied normal packets before reporting the next chunk's OOM.
					if nextTG, nextTail, ok := t.publishRxPackets(tailGenA, rustParkedA, tg, gen, tail, n); ok {
						tg, tail = nextTG, nextTail
					}
				}
				t.reportLog(&t.rxAllocErrors, func(total uint64) string {
					return fmt.Sprintf("allocating RX ring slot failed (total=%d)", total)
				})
				return 0, errors.New("allocating RX ring slot failed")
			}
			freeOversizedAt(chunk, off)
			slab := unsafe.Slice((*byte)(unsafe.Pointer(chunk.data)), tunBatch*rxStride)
			lens := unsafe.Slice((*uint32)(unsafe.Pointer(chunk.lens)), tunBatch)
			copy(slab[off*rxStride:off*rxStride+len(p)], p)
			lens[off] = uint32(len(p))
			n++
			idx++
		}
		if n == 0 {
			continue
		}
		nextTG, nextTail, ok := t.publishRxPackets(tailGenA, rustParkedA, tg, gen, tail, n)
		if !ok {
			return len(bufs), nil
		}
		tg, tail = nextTG, nextTail
	}
	return len(bufs), nil
}

func (t *packetTun) MTU() (int, error)        { return tunMTU, nil }
func (t *packetTun) Name() (string, error)    { return "concord", nil }
func (t *packetTun) Events() <-chan tun.Event { return t.events }
func (t *packetTun) BatchSize() int           { return tunBatch }
func (t *packetTun) File() *os.File           { return nil }

func (t *packetTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *packetTun) isClosed() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}

func (t *packetTun) free() {
	t.writeMu.Lock()
	t.rxLifeMu.Lock()
	r := t.rxRing
	t.rxRing = nil
	t.rxLifeMu.Unlock()
	t.writeMu.Unlock()
	releaseRxRing(r)
}
