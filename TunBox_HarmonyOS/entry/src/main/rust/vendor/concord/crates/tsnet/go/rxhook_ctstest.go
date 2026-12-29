//go:build ctstest

package main

import "sync"

var (
	rxHookMu            sync.Mutex
	rxAfterBindGenHook  func()
	rxAfterGoParkedHook func()
	rxBeforePublishHook func()
	rxAfterPublishHook  func()
)

func rxHookAfterBindGen() {
	rxHookMu.Lock()
	fn := rxAfterBindGenHook
	rxHookMu.Unlock()
	if fn != nil {
		fn()
	}
}

func setRxBindGenHook(fn func()) func() {
	rxHookMu.Lock()
	prev := rxAfterBindGenHook
	rxAfterBindGenHook = fn
	rxHookMu.Unlock()
	return func() {
		rxHookMu.Lock()
		rxAfterBindGenHook = prev
		rxHookMu.Unlock()
	}
}

func rxHookAfterGoParked() {
	rxHookMu.Lock()
	fn := rxAfterGoParkedHook
	rxHookMu.Unlock()
	if fn != nil {
		fn()
	}
}

func rxHookBeforePublish() {
	rxHookMu.Lock()
	fn := rxBeforePublishHook
	rxHookMu.Unlock()
	if fn != nil {
		fn()
	}
}

func rxHookAfterPublish() {
	rxHookMu.Lock()
	fn := rxAfterPublishHook
	rxHookMu.Unlock()
	if fn != nil {
		fn()
	}
}

func setRxHooks(afterGoParked, beforePublish, afterPublish func()) func() {
	rxHookMu.Lock()
	prevParked := rxAfterGoParkedHook
	prevBefore := rxBeforePublishHook
	prevAfter := rxAfterPublishHook
	rxAfterGoParkedHook = afterGoParked
	rxBeforePublishHook = beforePublish
	rxAfterPublishHook = afterPublish
	rxHookMu.Unlock()
	return func() {
		rxHookMu.Lock()
		rxAfterGoParkedHook = prevParked
		rxBeforePublishHook = prevBefore
		rxAfterPublishHook = prevAfter
		rxHookMu.Unlock()
	}
}
