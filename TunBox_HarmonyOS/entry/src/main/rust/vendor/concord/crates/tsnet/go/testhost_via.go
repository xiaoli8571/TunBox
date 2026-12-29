//go:build ctstest

package main

/*
#include "cts.h"
*/
import "C"

import (
	"sync"
	"unsafe"
)

const (
	testIoAgain     = int64(C.CTS_IO_AGAIN)
	testIoFailed    = int64(C.CTS_IO_FAILED)
	testIoClosed    = int64(C.CTS_IO_CLOSED)
	testPeerAPIPort = uint16(C.CTS_PEERAPI_PORT)
)

type testViaOps struct {
	prepare  func(addr string) bool
	readable func()
	open     func(flags int32, addr string, timeout int64) int64
	// status answers 0 (open) when nil.
	status func(conn int64) int64
	read   func(conn int64, buf []byte) (n int64, from string)
	write  func(conn int64, data []byte, to string) int64
	close  func(conn int64)
}

var (
	testViaMu    sync.RWMutex
	testViaCur   *testViaOps
	testNetmapMu sync.Mutex
	testNetmaps  []string
	testLogins   []string
)

//export cts_test_go_login
func cts_test_go_login(t *C.char, l C.size_t) {
	msg := C.GoStringN(t, C.int(l))
	testNetmapMu.Lock()
	testLogins = append(testLogins, msg)
	testNetmapMu.Unlock()
}

func testResetLogins() {
	testNetmapMu.Lock()
	testLogins = nil
	testNetmapMu.Unlock()
}

func testLoginEvents() []string {
	testNetmapMu.Lock()
	defer testNetmapMu.Unlock()
	return append([]string(nil), testLogins...)
}

//export cts_test_go_netmap
func cts_test_go_netmap(t *C.char, l C.size_t) {
	msg := C.GoStringN(t, C.int(l))
	testNetmapMu.Lock()
	testNetmaps = append(testNetmaps, msg)
	testNetmapMu.Unlock()
}

func testResetNetmaps() {
	testNetmapMu.Lock()
	testNetmaps = nil
	testNetmapMu.Unlock()
}

func testLastNetmap() string {
	testNetmapMu.Lock()
	defer testNetmapMu.Unlock()
	if len(testNetmaps) == 0 {
		return ""
	}
	return testNetmaps[len(testNetmaps)-1]
}

func testNetmapEvents() []string {
	testNetmapMu.Lock()
	defer testNetmapMu.Unlock()
	return append([]string(nil), testNetmaps...)
}

//export cts_test_go_readable
func cts_test_go_readable() {
	if ops := currentTestViaOps(); ops != nil && ops.readable != nil {
		ops.readable()
	}
}

func testServePeerAPI(h, conn int64, remote, local string) int32 {
	r, rl := cstr(remote)
	l, ll := cstr(local)
	return int32(cts_serve_peerapi(C.int64_t(h), C.int64_t(conn), r, rl, l, ll))
}

func setTestViaOps(ops *testViaOps) {
	testViaMu.Lock()
	testViaCur = ops
	testViaMu.Unlock()
}

func currentTestViaOps() *testViaOps {
	testViaMu.RLock()
	ops := testViaCur
	testViaMu.RUnlock()
	return ops
}

//export cts_test_go_prepare
func cts_test_go_prepare(a *C.char, l C.size_t) C.int32_t {
	if ops := currentTestViaOps(); ops != nil && ops.prepare != nil && ops.prepare(C.GoStringN(a, C.int(l))) {
		return 1
	}
	return 0
}

//export cts_test_go_via_open
func cts_test_go_via_open(d C.int32_t, a *C.char, l C.size_t, t C.int64_t) C.int64_t {
	if ops := currentTestViaOps(); ops != nil && ops.open != nil {
		return C.int64_t(ops.open(int32(d), C.GoStringN(a, C.int(l)), int64(t)))
	}
	return 0
}

//export cts_test_go_via_status
func cts_test_go_via_status(c C.int64_t) C.int64_t {
	if ops := currentTestViaOps(); ops != nil && ops.status != nil {
		return C.int64_t(ops.status(int64(c)))
	}
	return 0
}

func testConnReady(conn int64, read, write bool) {
	dir := C.int32_t(0)
	if read {
		dir |= C.CTS_IO_READ
	}
	if write {
		dir |= C.CTS_IO_WRITE
	}
	cts_conn_ready(C.int64_t(conn), dir)
}

//export cts_test_go_via_read
func cts_test_go_via_read(c C.int64_t, b *C.uint8_t, capLen C.size_t, f *C.char, fl *C.size_t) C.int64_t {
	ops := currentTestViaOps()
	if ops == nil || ops.read == nil {
		return C.CTS_IO_FAILED
	}
	var dst []byte
	if b != nil && capLen > 0 {
		dst = unsafe.Slice((*byte)(unsafe.Pointer(b)), int(capLen))
	}
	n, from := ops.read(int64(c), dst)
	if fl != nil {
		if f != nil && *fl > 0 && len(from) > 0 {
			out := unsafe.Slice((*byte)(unsafe.Pointer(f)), int(*fl))
			copied := copy(out, from)
			*fl = C.size_t(copied)
		} else {
			*fl = 0
		}
	}
	return C.int64_t(n)
}

//export cts_test_go_via_write
func cts_test_go_via_write(c C.int64_t, b *C.uint8_t, l C.size_t, t *C.char, tl C.size_t) C.int64_t {
	ops := currentTestViaOps()
	if ops == nil || ops.write == nil {
		return C.CTS_IO_FAILED
	}
	var data []byte
	if b != nil && l > 0 {
		data = unsafe.Slice((*byte)(unsafe.Pointer(b)), int(l))
	}
	return C.int64_t(ops.write(int64(c), data, C.GoStringN(t, C.int(tl))))
}

//export cts_test_go_via_close
func cts_test_go_via_close(c C.int64_t) {
	if ops := currentTestViaOps(); ops != nil && ops.close != nil {
		ops.close(int64(c))
	}
}
