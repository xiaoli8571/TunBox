//go:build ctstest

package main

/*
#include "cts.h"
*/
import "C"

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/ipn/ipnauth"
	"github.com/sagernet/tailscale/ipn/ipnlocal"
	"github.com/sagernet/tailscale/ipn/ipnstate"
	"github.com/sagernet/tailscale/ipn/store/mem"
	"github.com/sagernet/tailscale/net/dns"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/tsdial"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsd"
	"github.com/sagernet/tailscale/types/dnstype"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/logid"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/types/persist"
	"github.com/sagernet/tailscale/util/eventbus"
	"github.com/sagernet/tailscale/wgengine"
)

func init() {
	testing.Init()
}

type stubControlClient struct {
	obs       controlclient.Observer
	logoutErr error
	logouts   int
}

func (*stubControlClient) Shutdown()                      {}
func (*stubControlClient) Login(controlclient.LoginFlags) {}
func (c *stubControlClient) Logout(context.Context) error {
	c.logouts++
	return c.logoutErr
}
func (*stubControlClient) SetPaused(bool)                     {}
func (*stubControlClient) AuthCantContinue() bool             { return false }
func (*stubControlClient) SetHostinfo(*tailcfg.Hostinfo)      {}
func (*stubControlClient) SetNetInfo(*tailcfg.NetInfo)        {}
func (*stubControlClient) SetTKAHead(string)                  {}
func (*stubControlClient) UpdateEndpoints([]tailcfg.Endpoint) {}
func (*stubControlClient) SetDiscoPublicKey(key.DiscoPublic)  {}
func (*stubControlClient) SetIPForwardingBroken(bool)         {}
func (*stubControlClient) ClientID() int64                    { return 1 }

type liveEngine struct {
	wgengine.Engine
}

func (e *liveEngine) SetStatusCallback(cb wgengine.StatusCallback) {
	e.Engine.SetStatusCallback(func(st *wgengine.Status, err error) {
		if st != nil && st.DERPs == 0 {
			cp := *st
			cp.DERPs = 1
			st = &cp
		}
		cb(st, err)
	})
}

type exitFilterHarness struct {
	lb      *ipnlocal.LocalBackend
	manager *dns.Manager
	control *stubControlClient
	bus     *eventbus.Bus
	close   func()
}

const testExitNodeID = tailcfg.StableNodeID("exit-node-1")

func startExitFilterHarness(dropped, kept, exitDNS string) (*exitFilterHarness, error) {
	logf := func(string, ...any) {}
	sys := tsd.NewSystem()
	bus := sys.Bus.Get()
	netMon, err := netmon.New(bus, logf, netmon.Hooks{})
	if err != nil {
		bus.Close()
		return nil, err
	}
	sys.Set(netMon)
	dialer := tsdial.NewDialer(netMon)
	dialer.SetBus(bus)
	sys.Set(dialer)
	sys.Set(new(mem.Store))
	eng, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
		EventBus:      bus,
		NetMon:        netMon,
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker.Get(),
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		_ = netMon.Close()
		bus.Close()
		return nil, err
	}
	sys.Set(wgengine.Engine(&liveEngine{Engine: eng}))
	lb, err := ipnlocal.NewLocalBackend(logf, logid.PublicID{}, sys, controlclient.LocalBackendStartKeyOSNeutral, nil, false)
	if err != nil {
		eng.Close()
		_ = netMon.Close()
		bus.Close()
		return nil, err
	}
	cleanup := func() {
		lb.Shutdown()
		eng.Close()
		_ = netMon.Close()
		bus.Close()
	}

	var cc *stubControlClient
	lb.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		cc = &stubControlClient{obs: opts.Observer}
		return cc, nil
	})
	selfPriv := key.NewNode()
	selfKey := selfPriv.Public()
	exitKey := key.NewNode().Public()
	prefs := ipn.NewPrefs()
	prefs.WantRunning = true
	prefs.CorpDNS = true
	prefs.Persist = &persist.Persist{PrivateNodeKey: selfPriv}
	if err := lb.Start(ipn.Options{UpdatePrefs: prefs}); err != nil {
		cleanup()
		return nil, err
	}

	nm := &netmap.NetworkMap{
		NodeKey: selfKey,
		SelfNode: (&tailcfg.Node{
			ID:                1,
			StableID:          "self-1",
			Key:               selfKey,
			User:              7,
			MachineAuthorized: true,
			Addresses:         []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:         2,
				StableID:   testExitNodeID,
				Key:        exitKey,
				User:       7,
				Cap:        26,
				Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("0.0.0.0/0")},
			}).View(),
		},
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			7: (&tailcfg.UserProfile{ID: 7, DisplayName: "The Peer"}).View(),
		},
		DNS: tailcfg.DNSConfig{
			Resolvers: []*dnstype.Resolver{{Addr: exitDNS, UseWithExitNode: true}},
			Routes: map[string][]*dnstype.Resolver{
				"corp.example.": {{Addr: dropped, UseWithExitNode: false}},
				"keep.example.": {{Addr: kept, UseWithExitNode: true}},
			},
		},
	}
	lb.SetControlClientStatus(cc, controlclient.Status{
		LoggedIn: true,
		NetMap:   nm,
		Persist:  (&persist.Persist{PrivateNodeKey: selfPriv}).View(),
	})
	eng.RequestStatus()
	deadline := time.Now().Add(2 * time.Second)
	for lb.State() != ipn.Running && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		eng.RequestStatus()
	}

	return &exitFilterHarness{
		lb:      lb,
		manager: sys.DNSManager.Get(),
		control: cc,
		bus:     bus,
		close:   cleanup,
	}, nil
}

type harnessBackend struct{ h *exitFilterHarness }

func (b harnessBackend) status(context.Context) (*ipnstate.Status, error) {
	return b.h.lb.Status(), nil
}

func (b harnessBackend) prefs(context.Context) (*ipn.Prefs, error) {
	return b.h.lb.Prefs().AsStruct(), nil
}

func (b harnessBackend) setExitNode(_ context.Context, exitNode string) error {
	_, err := b.h.lb.EditPrefs(&ipn.MaskedPrefs{
		Prefs:         ipn.Prefs{ExitNodeID: tailcfg.StableNodeID(exitNode)},
		ExitNodeIDSet: true,
	})
	return err
}

func (b harnessBackend) setExitNodeIP(ctx context.Context, exitNode string) error {
	return b.setExitNode(ctx, exitNode)
}

func (b harnessBackend) logout(ctx context.Context) error {
	return b.h.lb.Logout(ctx, ipnauth.Self)
}

func (b harnessBackend) login(ctx context.Context, _ bool) error {
	return b.h.lb.StartLoginInteractive(ctx)
}

func (b harnessBackend) loginError() string { return "" }

func (b harnessBackend) linkChanged() {}

func (b harnessBackend) dnsManager() (*dns.Manager, bool) { return b.h.manager, true }

func (b harnessBackend) close() { b.h.close() }

// fakeBackend answers with the functions a test sets; calling an unset one panics.
type fakeBackend struct {
	readStatus func(context.Context) (*ipnstate.Status, error)
	readPrefs  func(context.Context) (*ipn.Prefs, error)
	edit       func(context.Context, string) error
}

func (b *fakeBackend) status(ctx context.Context) (*ipnstate.Status, error) {
	return b.readStatus(ctx)
}

func (b *fakeBackend) prefs(ctx context.Context) (*ipn.Prefs, error) {
	return b.readPrefs(ctx)
}

func (b *fakeBackend) setExitNode(ctx context.Context, exitNode string) error {
	return b.edit(ctx, exitNode)
}

func (b *fakeBackend) setExitNodeIP(ctx context.Context, exitNode string) error {
	return b.edit(ctx, exitNode)
}

func (b *fakeBackend) logout(context.Context) error { return nil }

func (b *fakeBackend) login(context.Context, bool) error { return nil }

func (b *fakeBackend) loginError() string { return "" }

func (b *fakeBackend) linkChanged() {}

func (b *fakeBackend) dnsManager() (*dns.Manager, bool) { return nil, false }

func (b *fakeBackend) close() {}

func launchNode(n *node) {
	if !strings.HasPrefix(n.cfg.ControlURL, "https://ctstest.invalid/exit-filter?") {
		n.wg.Add(1)
		go n.run()
		return
	}
	u, err := url.Parse(n.cfg.ControlURL)
	if err != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.finishStart(false)
			n.emit(C.CTS_EVENT_FAILED, "bad test control_url: "+err.Error())
		}()
		return
	}
	q := u.Query()
	dropped, kept, exitDNS := q.Get("dropped"), q.Get("kept"), q.Get("exit")
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		if n.ctx.Err() != nil {
			n.finishStart(false)
			return
		}
		h, err := startExitFilterHarness(dropped, kept, exitDNS)
		if err != nil {
			n.finishStart(false)
			n.emit(C.CTS_EVENT_FAILED, "test harness: "+err.Error())
			return
		}
		n.backend = harnessBackend{h}
		n.attachDNSConfigHook(h.manager)
		n.wg.Add(1)
		go n.digestLoop(n.startExit())
		n.finishStart(true)
		n.emit(C.CTS_EVENT_ADDRS, `{"ipv4":"100.64.0.1"}`)
		for _, family := range []string{"6", "4"} {
			network := "tcp" + family
			port := q.Get(network)
			if port == "" {
				continue
			}
			ctx, cancel := context.WithTimeout(n.ctx, 1500*time.Millisecond)
			conn, err := n.server.Dialer.DialContext(ctx, network, M.ParseSocksaddr("relay"+family+".test:"+port))
			cancel()
			if err != nil {
				n.emit(C.CTS_EVENT_FAILED, network+": "+err.Error())
				return
			}
			conn.Close()
		}
	}()
}
