package main

/*
#include <stdlib.h>
#include "cts.h"
*/
import "C"

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/tailscale/envknob"
	"github.com/sagernet/tailscale/hostinfo"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/ipn/ipnstate"
	"github.com/sagernet/tailscale/ipn/store/mem"
	"github.com/sagernet/tailscale/net/dns"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/types/logger"
	"github.com/sagernet/tailscale/types/nettype"
	"github.com/sagernet/tailscale/util/dnsname"
	"github.com/sagernet/tailscale/wgengine/router"
	"golang.org/x/net/dns/dnsmessage"
)

type nodeConfig struct {
	Hostname               string `json:"hostname"`
	AuthKey                string `json:"auth_key"`
	ControlURL             string `json:"control_url"`
	StateDir               string `json:"state_dir"`
	Ephemeral              bool   `json:"ephemeral"`
	StateInMemory          bool   `json:"state_in_memory"`
	AcceptRoutes           *bool  `json:"accept_routes"`
	ExitNode               string `json:"exit_node"`
	ExitNodeAllowLANAccess *bool  `json:"exit_node_allow_lan_access"`
	// ExtraRootCAs are DER certificates Concord trusts beyond the system's, as mihomo passes
	// its custom certificates.
	ExtraRootCAs [][]byte `json:"extra_root_cas"`
	// Via sends the node's own TCP through Concord, which dials it through the node's
	// dialer-proxy. Its UDP sockets stay the device's own.
	Via bool `json:"via"`
}

type node struct {
	cb     *C.cts_callbacks
	gate   *gate
	cfg    nodeConfig
	server *tsnet.Server
	tun    *packetTun
	via    *via
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// startDone closes once Start returned, with started telling whether it succeeded: tsnet's
	// Close must not run before or during Start, nor after a Start that failed early.
	startDone chan struct{}
	started   bool
	// linkMu guards startReady, pendingLinkChange, stopping, and adding to links.
	linkMu            sync.Mutex
	startReady        bool
	pendingLinkChange bool
	stopping          bool
	links             sync.WaitGroup
	// digestDue holds at most one request to read the tailnet again; see netmap.go.
	digestDue chan struct{}
	// effectiveDNS is the last DNS configuration installed on dns.Manager.
	effectiveDNS atomic.Pointer[dns.Config]
	backend      localBackend
	logins       *loginTracker
	exitSet      atomic.Pointer[string]
	// authKey is the key the server was started with, retired or not; see authkey.go.
	authKey string
	// signingIn is set while the backend asks to log in without that key.
	signingIn atomic.Bool
}

var (
	nodesMu sync.Mutex
	nodes   = map[int64]*node{}
	nextID  atomic.Int64
)

func init() {
	envknob.SetNoLogsNoSupport()
	installPlatform()
}

// cstr passes Go memory for the duration of one callback: a C.malloc copy would run on a Go
// thread, and glibc gives each thread that allocates an arena of its own.
func cstr(s string) (*C.char, C.size_t) {
	return (*C.char)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

func (n *node) emit(kind C.int32_t, text string) {
	if !n.gate.enter() {
		return
	}
	defer n.gate.leave()
	p, l := cstr(text)
	C.cts_call_event(n.cb, kind, p, l)
}

func (n *node) verbose() bool {
	if !n.gate.enter() {
		return false
	}
	defer n.gate.leave()
	return C.cts_call_verbose(n.cb) != 0
}

// prepare asks Concord to protect and route a socket the library opened, false once the node
// stopped; address is empty for one tailscale opened through netns, which only needs protecting.
func (n *node) prepare(fd uintptr, family, datagram C.int32_t, address string) (bool, error) {
	if !n.gate.enter() {
		return false, net.ErrClosed
	}
	defer n.gate.leave()
	addr, addrLen := cstr(address)
	if rc := C.cts_call_prepare_socket(n.cb, C.int64_t(fd), family, datagram, addr, addrLen); rc != 0 {
		return true, fmt.Errorf("concord: preparing a socket for %q failed (%d)", address, rc)
	}
	return true, nil
}

// protectAny is the netns hook, which is process-wide: any running node's Concord protects.
func protectAny(fd int) error {
	nodesMu.Lock()
	running := make([]*node, 0, len(nodes))
	for _, n := range nodes {
		running = append(running, n)
	}
	nodesMu.Unlock()
	for _, n := range running {
		if live, err := n.prepare(uintptr(fd), 0, 0, ""); live {
			return err
		}
	}
	return nil
}

func (n *node) control(datagram bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		family := C.int32_t(4)
		if strings.HasSuffix(network, "6") {
			family = 6
		}
		dg := C.int32_t(0)
		if datagram {
			dg = 1
		}
		var prepared error
		err := c.Control(func(fd uintptr) {
			_, prepared = n.prepare(fd, family, dg, address)
		})
		if err != nil {
			return err
		}
		return prepared
	}
}

// socketControl prepares the sockets tailscale opens itself, such as the port mapper's.
func (n *node) socketControl(network, address string, c syscall.RawConn) error {
	return n.control(!strings.HasPrefix(network, "tcp"))(network, address, c)
}

func (n *node) listenPacket(ctx context.Context, network, address string) (nettype.PacketConn, error) {
	lc := net.ListenConfig{Control: n.control(true)}
	pc, err := lc.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// hostDialer is a dial function in the shape tsnet takes its dialer in; tailscale only dials
// TCP through it.
type hostDialer func(ctx context.Context, network, address string) (net.Conn, error)

func (d hostDialer) DialContext(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
	return d(ctx, network, to.String())
}

func (hostDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

func (n *node) prefs() *ipn.MaskedPrefs {
	var mp ipn.MaskedPrefs
	changed := false
	if n.cfg.AcceptRoutes != nil {
		mp.RouteAll = *n.cfg.AcceptRoutes
		mp.RouteAllSet = true
		changed = true
	}
	if exit := n.wantedExitNode(); exit != "" {
		if auto, ok := ipn.ParseAutoExitNodeString(exit); ok {
			mp.AutoExitNode = auto
			mp.AutoExitNodeSet = true
			changed = true
		}
	}
	if n.cfg.ExitNodeAllowLANAccess != nil && !n.exitNodeByIP() {
		mp.ExitNodeAllowLANAccess = *n.cfg.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
		changed = true
	}
	if !changed {
		return nil
	}
	return &mp
}

// wantedExitNode is the last exit node set on the running node, else the configured one.
func (n *node) wantedExitNode() string {
	if set := n.exitSet.Load(); set != nil {
		return *set
	}
	return n.cfg.ExitNode
}

func (n *node) exitNodeByIP() bool {
	exit := n.wantedExitNode()
	if exit == "" {
		return false
	}
	_, auto := ipn.ParseAutoExitNodeString(exit)
	return !auto
}

// localBackend is what a node asks of the tailscale server behind it.
type localBackend interface {
	status(context.Context) (*ipnstate.Status, error)
	prefs(context.Context) (*ipn.Prefs, error)
	setExitNode(context.Context, string) error
	setExitNodeIP(context.Context, string) error
	logout(context.Context) error
	login(ctx context.Context, asked bool) error
	loginError() string
	linkChanged()
	dnsManager() (*dns.Manager, bool)
	close()
}

type serverBackend struct{ n *node }

func (b serverBackend) dnsManager() (*dns.Manager, bool) {
	return b.n.server.Sys().DNSManager.GetOK()
}

func (b serverBackend) linkChanged() {
	sys := b.n.server.Sys()
	if monitor, ok := sys.NetMon.GetOK(); ok {
		monitor.InjectEvent()
	}
	if conn, ok := sys.MagicSock.GetOK(); ok {
		conn.Rebind()
		conn.ReSTUN("concord-link-change")
	}
}

func (b serverBackend) close() {
	if b.n.started {
		_ = b.n.server.Close()
	}
}

func (b serverBackend) setExitNodeIP(ctx context.Context, exitNode string) error {
	n := b.n
	lc, err := n.server.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{ExitNodeIPSet: true}
	if n.cfg.ExitNodeAllowLANAccess != nil {
		mp.ExitNodeAllowLANAccess = *n.cfg.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
	}
	if err := mp.SetExitNodeIP(exitNode, status); err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

// lookupAddrs is mihomo's LookupHook: control and DERP hosts resolve as a proxy server's do.
func (n *node) lookupAddrs(_ context.Context, host string) ([]netip.Addr, error) {
	return n.lookupFamily(host, 0)
}

func (n *node) lookupFamily(host string, family int32) ([]netip.Addr, error) {
	var out [1024]byte
	if !n.gate.enter() {
		return nil, net.ErrClosed
	}
	p, l := cstr(host)
	got := C.cts_call_lookup(n.cb, p, l, C.int32_t(family), (*C.char)(unsafe.Pointer(&out[0])), C.size_t(len(out)))
	n.gate.leave()
	if got < 0 {
		return nil, fmt.Errorf("concord could not resolve %s", host)
	}
	var addrs []netip.Addr
	for _, line := range strings.Split(string(out[:got]), "\n") {
		if addr, err := netip.ParseAddr(line); err == nil {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	return addrs, nil
}

func rootCAs(ders [][]byte) (*x509.CertPool, error) {
	if len(ders) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	for _, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// dnsTimeout is Concord's for a query through the node (proxy::tailscale::tunnel::DNS_TIMEOUT).
const dnsTimeout = 5 * time.Second

type addrsEvent struct {
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

type addrsTracker struct {
	cur  ipn.State
	last addrsEvent
}

// onLoginURL forgets the addresses the host holds: it drops its stack for a login, so the
// same ones have to be sent again.
func (a *addrsTracker) onLoginURL() {
	a.last = addrsEvent{}
}

// onNotify reports whether the node's addresses are worth reading.
func (a *addrsTracker) onNotify(state *ipn.State) bool {
	if state != nil {
		a.cur = *state
		if a.cur != ipn.Running {
			a.last = addrsEvent{}
		}
	}
	return a.cur == ipn.Running
}

func (a *addrsTracker) onAddrs(v4, v6 netip.Addr) (addrsEvent, bool) {
	if a.cur != ipn.Running {
		a.last = addrsEvent{}
		return addrsEvent{}, false
	}
	addrs := addrsEvent{}
	if v4.IsValid() {
		addrs.IPv4 = v4.String()
	}
	if v6.IsValid() {
		addrs.IPv6 = v6.String()
	}
	if addrs == a.last {
		return addrsEvent{}, false
	}
	a.last = addrs
	return addrs, true
}

func (n *node) finishStart(ok bool) {
	n.linkMu.Lock()
	n.started = ok
	n.startReady = true
	pending := ok && n.pendingLinkChange && !n.stopping
	n.pendingLinkChange = false
	if pending {
		n.spawnLinkChangeLocked()
	}
	n.linkMu.Unlock()
	close(n.startDone)
}

func resolveHostname(configured string) string {
	if configured != "" {
		return configured
	}
	if host, err := hostinfo.Hostname(); err == nil {
		if label := dnsname.FirstLabel(host); label != "" {
			return label
		}
	}
	return ""
}

func (n *node) run() {
	defer n.wg.Done()
	if n.ctx.Err() != nil {
		n.finishStart(false)
		return
	}
	err := n.server.Start()
	if err == nil {
		if manager, ok := n.server.Sys().DNSManager.GetOK(); ok {
			n.attachDNSConfigHook(manager)
		}
	}
	n.finishStart(err == nil)
	if err != nil {
		n.emit(C.CTS_EVENT_FAILED, "start: "+err.Error())
		return
	}
	if mp := n.prefs(); mp != nil {
		lc, err := n.server.LocalClient()
		if err == nil {
			ctx, cancel := context.WithTimeout(n.ctx, 30*time.Second)
			_, err = lc.EditPrefs(ctx, mp)
			cancel()
		}
		if err != nil {
			n.emit(C.CTS_EVENT_FAILED, "prefs: "+err.Error())
			return
		}
	}
	lc, err := n.server.LocalClient()
	if err != nil {
		n.emit(C.CTS_EVENT_FAILED, "local client: "+err.Error())
		return
	}
	watcher, err := lc.WatchIPNBus(n.ctx, ipn.NotifyInitialState|ipn.NotifyPeerChanges)
	if err != nil {
		n.emit(C.CTS_EVENT_FAILED, "watch: "+err.Error())
		return
	}
	defer watcher.Close()
	n.wg.Add(1)
	go n.digestLoop(n.startExit())
	var tracker addrsTracker
	for {
		msg, err := watcher.Next()
		if err != nil {
			if n.ctx.Err() == nil {
				n.emit(C.CTS_EVENT_FAILED, "watch: "+err.Error())
			}
			return
		}
		// Before the state: a NeedsLogin that comes with its link must not ask for another.
		if msg.BrowseToURL != nil && *msg.BrowseToURL != "" {
			tracker.onLoginURL()
			n.logins.onURL(*msg.BrowseToURL)
		}
		if msg.ErrMessage != nil {
			n.emit(C.CTS_EVENT_ERROR, *msg.ErrMessage)
			n.logins.onError(*msg.ErrMessage)
		}
		if msg.State != nil {
			n.emit(C.CTS_EVENT_STATE, msg.State.String())
			n.retireAuthKeyOnceIn(*msg.State)
			n.logins.onState(*msg.State)
		}
		if tracker.onNotify(msg.State) {
			v4, v6 := n.server.TailscaleIPs()
			if addrs, emit := tracker.onAddrs(v4, v6); emit {
				n.logins.onState(ipn.Running)
				text, _ := json.Marshal(addrs)
				n.emit(C.CTS_EVENT_ADDRS, string(text))
			}
		}
		n.digestChanged()
	}
}

func lookup(h C.int64_t) *node {
	nodesMu.Lock()
	defer nodesMu.Unlock()
	return nodes[int64(h)]
}

//export cts_runtime_bytes
func cts_runtime_bytes() C.int64_t {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	total, released := samples[0].Value, samples[1].Value
	if total.Kind() != metrics.KindUint64 || released.Kind() != metrics.KindUint64 {
		return -1
	}
	if total.Uint64() < released.Uint64() {
		return -1
	}
	return C.int64_t(total.Uint64() - released.Uint64())
}

//export cts_abi_version
func cts_abi_version() C.int32_t { return C.CTS_ABI_VERSION }

//export cts_rx_ring_layout
func cts_rx_ring_layout(out *C.cts_rx_layout) {
	if out != nil {
		C.cts_fill_rx_layout(out)
	}
}

func refuse(why string, out *C.char, outLen *C.size_t) C.int64_t {
	buf := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(*outLen))
	*outLen = C.size_t(copy(buf, why))
	return -1
}

// cts_start begins bringing a node up and returns at once; progress comes through `event`.
// `cb` must stay valid until cts_stop returns. A refused node returns -1 with the reason in
// err, whose capacity *err_len gives, and *err_len set to its length.
//
//export cts_start
func cts_start(config *C.char, length C.size_t, cb *C.cts_callbacks, why *C.char, whyLen *C.size_t) C.int64_t {
	var cfg nodeConfig
	if err := json.Unmarshal(C.GoBytes(unsafe.Pointer(config), C.int(length)), &cfg); err != nil {
		return refuse("node configuration: "+err.Error(), why, whyLen)
	}
	roots, err := rootCAs(cfg.ExtraRootCAs)
	if err != nil {
		return refuse(err.Error(), why, whyLen)
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := newGate()
	n := &node{cb: cb, gate: g, cfg: cfg, ctx: ctx, cancel: cancel,
		startDone: make(chan struct{}), digestDue: make(chan struct{}, 1)}
	n.tun = newPacketTun(cb, g, func(msg string) {
		n.emit(C.CTS_EVENT_LOG, msg)
	})
	if n.tun == nil {
		cancel()
		return refuse("allocating RX ring failed", why, whyLen)
	}
	n.via = newVia(cb, g)
	dial := n.dial
	var portMapDial func(context.Context, string, string) (net.Conn, error)
	if cfg.Via {
		dial, portMapDial = n.via.dial, n.dial
	}
	n.logins = n.newLogins()
	n.server = &tsnet.Server{
		HostLogin:        true,
		Dir:              cfg.StateDir,
		Hostname:         resolveHostname(cfg.Hostname),
		AuthKey:          cfg.AuthKey,
		ControlURL:       cfg.ControlURL,
		Ephemeral:        cfg.Ephemeral,
		Tun:              n.tun,
		Router:           router.NewFake(logger.Discard),
		Dialer:           hostDialer(dial),
		ControlFunc:      n.socketControl,
		ListenPacketFunc: n.listenPacket,
		PortMapDialer:    portMapDial,
		TailnetDial:      n.via.dialTailnet,
		WithholdAuthKey:  n.withholdAuthKey,
		ExtraRootCAs:     roots,
		LookupHook:       n.lookupAddrs,
		UserLogf: func(format string, args ...any) {
			n.emit(C.CTS_EVENT_LOG, fmt.Sprintf(format, args...))
		},
		Logf: func(format string, args ...any) {
			if n.verbose() {
				n.emit(C.CTS_EVENT_DEBUG, fmt.Sprintf(format, args...))
			}
		},
	}
	if cfg.StateInMemory {
		n.server.Store = new(mem.Store)
	}
	n.backend = serverBackend{n}
	id := nextID.Add(1)
	nodesMu.Lock()
	nodes[id] = n
	nodesMu.Unlock()
	launchNode(n)
	return C.int64_t(id)
}

// cts_rx_ring_acquire acquires a second reference to the node's SPSC RX ring; Concord releases it
// with cts_rx_ring_release when its consumer handle drops.
//
//export cts_rx_ring_acquire
func cts_rx_ring_acquire(h C.int64_t) *C.cts_rx_ring {
	n := lookup(h)
	if n == nil {
		return nil
	}
	return n.tun.acquireRxRing()
}

// cts_rx_ring_release drops one owner's reference to the ring, freeing its lazily allocated C
// slot buffers once both Go and Rust have released it.
//
//export cts_rx_ring_release
func cts_rx_ring_release(ring *C.cts_rx_ring) {
	releaseRxRing(ring)
}

// cts_rx_space wakes a Go Write waiting for space in the RX ring.
//
//export cts_rx_space
func cts_rx_space(h C.int64_t) {
	n := lookup(h)
	if n == nil {
		return
	}
	n.tun.signalRxSpace()
}

// cts_send queues packets from Concord's stack for the tailnet and returns how many input packets
// it took; after a short count it calls `writable` once there is room again. `gsoSizes` may be
// NULL, or hold one TCP GSO segment payload size per packet (0 for a plain packet).
//
//export cts_send
func cts_send(h C.int64_t, packets *unsafe.Pointer, lens *C.size_t, gsoSizes *C.uint16_t, count C.size_t) C.size_t {
	n := lookup(h)
	if n == nil || count == 0 {
		return 0
	}
	var gso []C.uint16_t
	if gsoSizes != nil {
		gso = unsafe.Slice(gsoSizes, int(count))
	}
	return C.size_t(n.tun.send(unsafe.Slice(packets, int(count)), unsafe.Slice(lens, int(count)), gso))
}

// cts_query_dns asks the node's resolver (MagicDNS, then the tailnet's upstreams) and answers
// through `dns_answer` with the same id; it returns -1, and never answers, when the node is gone.
//
//export cts_query_dns
func cts_query_dns(h C.int64_t, id C.uint64_t, query *C.uint8_t, length C.size_t) C.int32_t {
	n := lookup(h)
	if n == nil || !n.gate.enter() {
		return -1
	}
	msg := C.GoBytes(unsafe.Pointer(query), C.int(length))
	go func() {
		defer n.gate.leave()
		answer, err := n.queryDNS(msg)
		if err != nil {
			why, whyLen := cstr(err.Error())
			C.cts_call_dns_answer(n.cb, id, nil, 0, why, whyLen)
			return
		}
		C.cts_call_dns_answer(n.cb, id, (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(answer))), C.size_t(len(answer)), nil, 0)
	}()
	return 0
}

//export cts_serve_peerapi
func cts_serve_peerapi(h C.int64_t, conn C.int64_t, remote *C.char, remoteLen C.size_t, local *C.char, localLen C.size_t) C.int32_t {
	from, fromErr := netip.ParseAddrPort(C.GoStringN(remote, C.int(remoteLen)))
	to, toErr := netip.ParseAddrPort(C.GoStringN(local, C.int(localLen)))
	n := lookup(h)
	if fromErr != nil || toErr != nil || n == nil || !n.gate.enter() {
		return -1
	}
	go func() {
		defer n.gate.leave()
		c := &viaConn{viaEnd: n.via.newEnd(conn), remote: viaAddr{"tcp", from.String()}}
		<-n.startDone
		if !n.started {
			c.Close()
			return
		}
		n.server.ServePeerAPI(from, to, c)
	}()
	return 0
}

type queryFunc func(ctx context.Context, bs []byte, family string, from netip.AddrPort) ([]byte, error)

func (n *node) queryDNS(raw []byte) ([]byte, error) {
	<-n.startDone
	if !n.started {
		return nil, net.ErrClosed
	}
	manager, ok := n.backend.dnsManager()
	if !ok {
		return nil, errors.New("DNS manager not available")
	}
	ctx, cancel := context.WithTimeout(n.ctx, dnsTimeout)
	defer cancel()
	return askResolver(ctx, manager.QueryTailnet, raw)
}

// askResolver forwards raw's first question to queryFn and restores the caller's transaction ID.
func askResolver(ctx context.Context, queryFn queryFunc, raw []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	if _, err := parser.Start(raw); err != nil {
		return nil, err
	}
	q, err := parser.Question()
	if err != nil {
		return nil, errors.New("should have one question at least")
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true, ID: 1})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(q); err != nil {
		return nil, err
	}
	query, err := builder.Finish()
	if err != nil {
		return nil, err
	}
	answer, err := queryFn(ctx, query, "tcp", netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		return nil, err
	}
	if len(answer) < 2 {
		return nil, errors.New("short DNS message")
	}
	copy(answer[:2], raw[:2])
	return answer, nil
}

// cts_link_changed tells a node that the device's network changed under it, as the official
// Android client tells netmon: it rechecks the links, and magicsock opens its UDP sockets again
// (through `prepare_socket`, so they follow the new network) and finds its paths anew. A call
// before Start finishes is remembered and delivered once it succeeds.
//
//export cts_link_changed
func cts_link_changed(h C.int64_t) {
	n := lookup(h)
	if n == nil {
		return
	}
	n.linkMu.Lock()
	defer n.linkMu.Unlock()
	if n.stopping {
		return
	}
	if !n.startReady {
		n.pendingLinkChange = true
		return
	}
	if !n.started {
		return
	}
	n.spawnLinkChangeLocked()
}

func (n *node) spawnLinkChangeLocked() {
	n.links.Add(1)
	go func() {
		defer n.links.Done()
		n.backend.linkChanged()
	}()
}

// cts_stop closes the node and waits for its goroutines; no callback runs after it returns.
//
//export cts_stop
func cts_stop(h C.int64_t) {
	nodesMu.Lock()
	n := nodes[int64(h)]
	delete(nodes, int64(h))
	nodesMu.Unlock()
	if n == nil {
		return
	}
	n.linkMu.Lock()
	n.stopping = true
	n.pendingLinkChange = false
	n.linkMu.Unlock()
	n.cancel()
	<-n.startDone
	n.links.Wait()
	n.backend.close()
	n.tun.Close()
	n.wg.Wait()
	n.gate.close()
	n.logins.wait()
	n.tun.free()
	debug.FreeOSMemory()
}

func main() {}
