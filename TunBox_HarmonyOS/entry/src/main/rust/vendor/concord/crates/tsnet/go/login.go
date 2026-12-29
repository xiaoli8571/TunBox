package main

/*
#include "cts.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/tsconst"
)

// loginTimeout is how long a request may go without a link before it is reported as failed:
// the bound Concord puts on a control call (concord_common::mesh::CONTROL_TIMEOUT).
const loginTimeout = 30 * time.Second

type loginPhase string

const (
	loginIdle     loginPhase = "idle"
	loginFetching loginPhase = "fetching"
	loginReady    loginPhase = "ready"
	loginFailed   loginPhase = "failed"
)

type loginEvent struct {
	Phase loginPhase `json:"state"`
	URL   string     `json:"url,omitempty"`
	Error string     `json:"error,omitempty"`
}

// loginTracker holds a node that needs a login to one rule: it has a link, a request for one is
// running, or it says why there is none. A failed request is not repeated until the host asks.
type loginTracker struct {
	ctx context.Context
	// request asks the control server for a new link, which arrives on the IPN bus. asked
	// says the host asked for it.
	request func(ctx context.Context, asked bool) error
	// lastError is what the control client last said went wrong, empty if nothing did.
	lastError func() string
	publish   func(loginEvent)

	// mu is held across publish, so the host sees the phases in the order they were taken.
	mu      sync.Mutex
	current loginEvent
	// settle cancels the latest request. A refusal or a link must not: either can arrive while the
	// backend is still restarting for it.
	settle context.CancelFunc
	wg     sync.WaitGroup
}

func newLoginTracker(ctx context.Context, request func(context.Context, bool) error, lastError func() string, publish func(loginEvent)) *loginTracker {
	return &loginTracker{
		ctx:       ctx,
		request:   request,
		lastError: lastError,
		publish:   publish,
		current:   loginEvent{Phase: loginIdle},
	}
}

func (t *loginTracker) onState(state ipn.State) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch state {
	case ipn.NeedsLogin:
		if t.current.Phase == loginIdle {
			t.fetchLocked(false)
		}
	case ipn.Starting, ipn.Running, ipn.NeedsMachineAuth, ipn.Stopped:
		if t.current.Phase != loginIdle {
			t.setLocked(loginEvent{Phase: loginIdle})
		}
	}
}

func (t *loginTracker) onURL(url string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.setLocked(loginEvent{Phase: loginReady, URL: url})
}

// onError takes an error the control server worded for the user, such as a refused key.
func (t *loginTracker) onError(why string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current.Phase == loginFetching {
		t.setLocked(loginEvent{Phase: loginFailed, Error: why})
	}
}

var errNoLoginNeeded = errors.New("tailscale node does not need a login")

// login is the host asking to log in: a new link, even when the node already has one, which
// may have expired.
func (t *loginTracker) login() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current.Phase == loginIdle {
		return errNoLoginNeeded
	}
	if t.current.Phase != loginFetching {
		t.fetchLocked(true)
	}
	return nil
}

func (t *loginTracker) setLocked(next loginEvent) {
	if next.Phase == loginIdle {
		t.settleLocked()
	}
	if next == t.current {
		return
	}
	t.current = next
	t.publish(next)
}

func (t *loginTracker) settleLocked() {
	if t.settle != nil {
		t.settle()
		t.settle = nil
	}
}

func (t *loginTracker) fetchLocked(asked bool) {
	t.settleLocked()
	ctx, cancel := context.WithTimeout(t.ctx, loginTimeout)
	t.setLocked(loginEvent{Phase: loginFetching})
	t.settle = cancel
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		defer cancel()
		err := t.request(ctx, asked)
		if err == nil {
			<-ctx.Done()
		}
		var why string
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			if why = t.lastError(); why == "" {
				why = "the control server sent no login link within " + loginTimeout.String()
			}
		} else if err != nil {
			why = err.Error()
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if !errors.Is(ctx.Err(), context.Canceled) && t.current.Phase == loginFetching {
			t.setLocked(loginEvent{Phase: loginFailed, Error: why})
		}
	}()
}

// wait returns once no request is running. Only for after the last call into the tracker.
func (t *loginTracker) wait() {
	t.wg.Wait()
}

func (n *node) newLogins() *loginTracker {
	return newLoginTracker(n.ctx,
		func(ctx context.Context, asked bool) error { return n.backend.login(ctx, asked) },
		func() string { return n.backend.loginError() },
		func(event loginEvent) {
			text, _ := json.Marshal(event)
			n.emit(C.CTS_EVENT_LOGIN, string(text))
		})
}

func (b serverBackend) login(ctx context.Context, asked bool) error {
	n := b.n
	lc, err := n.server.LocalClient()
	if err != nil {
		return err
	}
	current, err := lc.GetPrefs(ctx)
	if err != nil {
		return err
	}
	status, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return err
	}
	if options, restart := n.restartOptions(asked, status.AuthURL, current); restart {
		if err := lc.Start(ctx, options); err != nil {
			return err
		}
		n.signingIn.Store(true)
	}
	return lc.StartLoginInteractive(ctx)
}

// restartOptions says whether the backend is restarted before a link is asked for, and with
// what: when the host asks, so that it gets a link and not another try of a key that was refused;
// when the backend holds a link already, which it would hand out again; and after a logout, which
// wipes the node's settings with the profile, the control server's address among them. Otherwise
// a restart would only cut short the registration an auth key starts. A restart never carries the
// key.
func (n *node) restartOptions(asked bool, heldURL string, current *ipn.Prefs) (ipn.Options, bool) {
	if !asked && heldURL == "" && !current.LoggedOut {
		return ipn.Options{}, false
	}
	prefs := current.Clone()
	prefs.WantRunning = true
	prefs.Hostname = n.server.Hostname
	prefs.ControlURL = n.server.ControlURL
	if current.LoggedOut {
		if mp := n.prefs(); mp != nil {
			prefs.ApplyEdits(mp)
		}
	}
	return ipn.Options{UpdatePrefs: prefs}, true
}

func (b serverBackend) loginError() string {
	tracker, ok := b.n.server.Sys().HealthTracker.GetOK()
	if !ok {
		return ""
	}
	warning := tracker.CurrentState().Warnings[tsconst.HealthWarnableLoginState]
	return warning.Args[health.ArgError]
}
