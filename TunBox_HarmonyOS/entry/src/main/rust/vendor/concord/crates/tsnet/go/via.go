package main

/*
#include "cts.h"
*/
import "C"

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
	"unsafe"
)

// via carries the node's own connections through Concord: its TCP (control, DERP) when the node
// has a dialer-proxy, and always those to tailnet addresses, which the library has no network
// stack for.
type via struct {
	cb   *C.cts_callbacks
	gate *gate
}

var errViaFailed = errors.New("concord: the connection Concord carries for the node failed")

func newVia(cb *C.cts_callbacks, g *gate) *via {
	return &via{cb: cb, gate: g}
}

// ends finds a conn's end when Concord says it can go on; see cts_conn_ready.
var ends sync.Map // int64 conn id -> *viaEnd

// newEnd is the only way to an end: it is found from the moment it exists, before it makes
// any call that Concord may answer with CTS_IO_AGAIN.
func (v *via) newEnd(id C.int64_t) *viaEnd {
	e := &viaEnd{
		v:        v,
		id:       id,
		readable: make(chan struct{}, 1),
		writable: make(chan struct{}, 1),
		done:     make(chan struct{}),
		rd:       makePipeDeadline(),
		wd:       makePipeDeadline(),
	}
	ends.Store(int64(id), e)
	return e
}

func (v *via) open(ctx context.Context, flags C.int32_t, address string) (*viaEnd, error) {
	timeout := int64(-1)
	if deadline, ok := ctx.Deadline(); ok {
		timeout = max(time.Until(deadline).Milliseconds(), 0)
	}
	if !v.gate.enter() {
		return nil, net.ErrClosed
	}
	p, l := cstr(address)
	id := C.cts_call_conn_open(v.cb, flags, p, l, C.int64_t(timeout))
	v.gate.leave()
	if id <= 0 {
		return nil, errViaFailed
	}
	e := v.newEnd(id)
	got, err := e.wait(e.writable, ctx.Done(), ctx.Err, func() C.int64_t {
		return C.cts_call_conn_status(v.cb, id)
	})
	if err == nil {
		_, err = e.outcome(got)
	}
	if err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
}

func (v *via) dial(ctx context.Context, network, address string) (net.Conn, error) {
	end, err := v.open(ctx, 0, address)
	if err != nil {
		return nil, err
	}
	return &viaConn{viaEnd: end, remote: viaAddr{network, address}}, nil
}

// dialTailnet is tsnet's TailnetDial: a connection to dst from the node's own addresses.
func (v *via) dialTailnet(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	flags := C.int32_t(C.CTS_CONN_TAILNET)
	if network == "udp" {
		flags |= C.CTS_CONN_DATAGRAM
	}
	end, err := v.open(ctx, flags, dst.String())
	if err != nil {
		return nil, err
	}
	if network == "udp" {
		return &viaUDPConn{viaPacketConn{viaEnd: end, local: &net.UDPAddr{}}, dst}, nil
	}
	return &viaConn{viaEnd: end, remote: viaAddr{network, dst.String()}}, nil
}

// viaEnd waits as gonet's connections do (gvisor pkg/tcpip/adapters/gonet): a call Concord
// cannot serve yet parks the goroutine on a channel until Concord says it can go on, the
// deadline passes or the end is closed. readMu and writeMu leave at most one waiter in each
// direction, which is all Concord keeps.
type viaEnd struct {
	v                  *via
	id                 C.int64_t
	readMu, writeMu    sync.Mutex
	readable, writable chan struct{}
	done               chan struct{}
	closeOnce          sync.Once
	rd, wd             pipeDeadline
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

//export cts_conn_ready
func cts_conn_ready(conn C.int64_t, dir C.int32_t) {
	found, ok := ends.Load(int64(conn))
	if !ok {
		return
	}
	e := found.(*viaEnd)
	if dir&C.CTS_IO_READ != 0 {
		signal(e.readable)
	}
	if dir&C.CTS_IO_WRITE != 0 {
		signal(e.writable)
	}
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// wait calls Concord until it answers something other than CTS_IO_AGAIN, parking between tries
// until ready, cancel (whose cause why gives) or Close.
func (e *viaEnd) wait(ready, cancel <-chan struct{}, why func() error, call func() C.int64_t) (C.int64_t, error) {
	for {
		if isClosedChan(e.done) {
			return 0, net.ErrClosed
		}
		if isClosedChan(cancel) {
			return 0, why()
		}
		if !e.v.gate.enter() {
			return 0, net.ErrClosed
		}
		got := call()
		e.v.gate.leave()
		if got != C.CTS_IO_AGAIN {
			return got, nil
		}
		select {
		case <-ready:
		case <-cancel:
		case <-e.done:
		}
	}
}

func deadlineExceeded() error { return os.ErrDeadlineExceeded }

func bytesPtr(p []byte) *C.uint8_t {
	return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(p)))
}

func (e *viaEnd) outcome(got C.int64_t) (int, error) {
	switch {
	case got >= 0:
		return int(got), nil
	case got == C.CTS_IO_CLOSED || isClosedChan(e.done):
		return 0, net.ErrClosed
	default:
		return 0, errViaFailed
	}
}

func (e *viaEnd) read(p []byte, from []byte) (int, int, error) {
	e.readMu.Lock()
	defer e.readMu.Unlock()
	var fromLen C.size_t
	got, err := e.wait(e.readable, e.rd.wait(), deadlineExceeded, func() C.int64_t {
		fromLen = C.size_t(len(from))
		return C.cts_call_conn_read(e.v.cb, e.id, bytesPtr(p), C.size_t(len(p)),
			(*C.char)(unsafe.Pointer(unsafe.SliceData(from))), &fromLen)
	})
	if err != nil {
		return 0, 0, err
	}
	n, err := e.outcome(got)
	return n, int(fromLen), err
}

// write hands Concord all of p, a stream's bytes or one packet to, as one write.
func (e *viaEnd) write(p []byte, to string) (int, error) {
	e.writeMu.Lock()
	defer e.writeMu.Unlock()
	tp, tl := cstr(to)
	done := 0
	for {
		rest := p[done:]
		got, err := e.wait(e.writable, e.wd.wait(), deadlineExceeded, func() C.int64_t {
			return C.cts_call_conn_write(e.v.cb, e.id, bytesPtr(rest), C.size_t(len(rest)), tp, tl)
		})
		if err != nil {
			return done, err
		}
		n, err := e.outcome(got)
		done += n
		if err != nil || done == len(p) {
			return done, err
		}
	}
}

func (e *viaEnd) Close() error {
	first := false
	e.closeOnce.Do(func() {
		first = true
		close(e.done)
		ends.Delete(int64(e.id))
	})
	if !first {
		return net.ErrClosed
	}
	if e.v.gate.enter() {
		C.cts_call_conn_close(e.v.cb, e.id)
		e.v.gate.leave()
	}
	return nil
}

func (e *viaEnd) SetDeadline(t time.Time) error {
	e.rd.set(t)
	e.wd.set(t)
	return nil
}
func (e *viaEnd) SetReadDeadline(t time.Time) error  { e.rd.set(t); return nil }
func (e *viaEnd) SetWriteDeadline(t time.Time) error { e.wd.set(t); return nil }

// pipeDeadline is net/pipe.go's: set arms a timer that closes the channel wait returns.
type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makePipeDeadline() pipeDeadline {
	return pipeDeadline{cancel: make(chan struct{})}
}

func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel
	}
	d.timer = nil
	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		d.timer = time.AfterFunc(dur, func() {
			close(d.cancel)
		})
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *pipeDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

type viaAddr struct{ network, address string }

func (a viaAddr) Network() string { return a.network }
func (a viaAddr) String() string  { return a.address }

type viaConn struct {
	*viaEnd
	remote net.Addr
}

func (c *viaConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, _, err := c.read(p, nil)
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	return n, err
}

func (c *viaConn) Write(p []byte) (int, error) { return c.write(p, "") }

func (c *viaConn) LocalAddr() net.Addr  { return viaAddr{c.remote.Network(), ""} }
func (c *viaConn) RemoteAddr() net.Addr { return c.remote }

// viaPacketConn is a UDP session on Concord's stack, which sends to any address.
type viaPacketConn struct {
	*viaEnd
	local *net.UDPAddr
}

func (c *viaPacketConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	var from [64]byte
	n, l, err := c.read(p, from[:])
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	addr, err := netip.ParseAddrPort(string(from[:l]))
	return n, addr, err
}

func (c *viaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.ReadFromUDPAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(addr), nil
}

func (c *viaPacketConn) WriteToUDPAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	return c.write(p, addr.String())
}

func (c *viaPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.write(p, addr.String())
}

func (c *viaPacketConn) LocalAddr() net.Addr { return c.local }

// viaUDPConn is a session connected to one peer: it hears no one else.
type viaUDPConn struct {
	viaPacketConn
	peer netip.AddrPort
}

func (c *viaUDPConn) Read(p []byte) (int, error) {
	for {
		n, from, err := c.ReadFromUDPAddrPort(p)
		if err != nil || from == c.peer {
			return n, err
		}
	}
}

func (c *viaUDPConn) Write(p []byte) (int, error) { return c.WriteToUDPAddrPort(p, c.peer) }
func (c *viaUDPConn) RemoteAddr() net.Addr        { return net.UDPAddrFromAddrPort(c.peer) }
