package main

/*
#include "cts.h"
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/ipn/ipnstate"
	"github.com/sagernet/tailscale/net/dns"
)

// digest is what Concord keeps of the tailnet: who is in it, which names and addresses are its
// own, and where the node stands. It leaves out what changes with every packet (traffic
// counters, endpoints), so it is sent only when the tailnet itself changed.
type digest struct {
	State          string       `json:"state"`
	Tailnet        string       `json:"tailnet,omitempty"`
	MagicDNSSuffix string       `json:"magic_dns_suffix,omitempty"`
	Self           *digestPeer  `json:"self,omitempty"`
	Peers          []digestPeer `json:"peers"`
	ExitNode       string       `json:"exit_node,omitempty"`
	DNS            digestDNS    `json:"dns"`
}

type digestPeer struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	DNSName    string   `json:"dns_name,omitempty"`
	Addrs      []string `json:"addrs"`
	OS         string   `json:"os,omitempty"`
	Online     bool     `json:"online"`
	ExitOption bool     `json:"exit_option,omitempty"`
	LastSeen   string   `json:"last_seen,omitempty"`
	KeyExpiry  string   `json:"key_expiry,omitempty"`
	// Routes are the subnets the peer routes for this node, present only while the node
	// accepts routes; an exit node's default routes are not among them.
	Routes []string `json:"routes,omitempty"`
}

type digestDNS struct {
	// Search are the tailnet's search domains. Local are the suffixes its resolver answers
	// from its own records alone (MagicDNS), Forward the ones it sends on to the servers the
	// tailnet names for them (split DNS). All three are empty while the node does not take
	// the tailnet's DNS, and the MagicDNS suffix is in Local only while MagicDNS is on, as
	// dnsConfigForNetmap builds the resolver's configuration (ipn/ipnlocal/node_backend.go:1553-1570).
	Search  []string       `json:"search,omitempty"`
	Local   []string       `json:"local,omitempty"`
	Forward []string       `json:"forward,omitempty"`
	Extra   []digestRecord `json:"extra,omitempty"`
}

type digestRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

func peerDigest(peer *ipnstate.PeerStatus, acceptRoutes bool) digestPeer {
	out := digestPeer{
		ID:         string(peer.ID),
		Name:       peer.HostName,
		DNSName:    strings.TrimSuffix(peer.DNSName, "."),
		Addrs:      make([]string, 0, len(peer.TailscaleIPs)),
		OS:         peer.OS,
		Online:     peer.Online,
		ExitOption: peer.ExitNodeOption,
		LastSeen:   stamp(peer.LastSeen),
	}
	for _, addr := range peer.TailscaleIPs {
		out.Addrs = append(out.Addrs, addr.String())
	}
	if peer.KeyExpiry != nil {
		out.KeyExpiry = stamp(*peer.KeyExpiry)
	}
	if acceptRoutes && peer.PrimaryRoutes != nil {
		for _, route := range peer.PrimaryRoutes.All() {
			if route.Bits() > 0 && !ownAddress(route, peer.TailscaleIPs) {
				out.Routes = append(out.Routes, route.Masked().String())
			}
		}
		slices.Sort(out.Routes)
	}
	return out
}

func ownAddress(route netip.Prefix, addrs []netip.Addr) bool {
	return route.IsSingleIP() && slices.Contains(addrs, route.Addr())
}

func buildDigest(status *ipnstate.Status, effDNS *dns.Config, prefs *ipn.Prefs) digest {
	out := digest{
		State:          status.BackendState,
		MagicDNSSuffix: status.MagicDNSSuffix,
		Peers:          make([]digestPeer, 0, len(status.Peer)),
	}
	if status.CurrentTailnet != nil {
		out.Tailnet = status.CurrentTailnet.Name
	}
	acceptRoutes := prefs != nil && prefs.RouteAll
	nodeNames := map[string]struct{}{}
	if status.Self != nil && len(status.Self.TailscaleIPs) > 0 {
		self := peerDigest(status.Self, false)
		out.Self = &self
		if self.DNSName != "" {
			nodeNames[strings.ToLower(self.DNSName)] = struct{}{}
		}
	}
	for _, peer := range status.Peer {
		if peer.ExitNode {
			out.ExitNode = string(peer.ID)
		}
		dp := peerDigest(peer, acceptRoutes)
		if dp.DNSName != "" {
			nodeNames[strings.ToLower(dp.DNSName)] = struct{}{}
		}
		out.Peers = append(out.Peers, dp)
	}
	slices.SortFunc(out.Peers, func(a, b digestPeer) int { return strings.Compare(a.ID, b.ID) })
	if effDNS == nil {
		return out
	}
	for _, domain := range effDNS.SearchDomains {
		if name := domain.WithoutTrailingDot(); name != "" {
			out.DNS.Search = append(out.DNS.Search, name)
		}
	}
	for suffix, resolvers := range effDNS.Routes {
		if suffix == "." {
			continue
		}
		name := suffix.WithoutTrailingDot()
		if name == "" {
			continue
		}
		if len(resolvers) == 0 {
			out.DNS.Local = append(out.DNS.Local, name)
		} else {
			out.DNS.Forward = append(out.DNS.Forward, name)
		}
	}
	for fqdn, ips := range effDNS.Hosts {
		name := fqdn.WithoutTrailingDot()
		if name == "" {
			continue
		}
		if _, isNode := nodeNames[strings.ToLower(name)]; isNode {
			continue
		}
		for _, ip := range ips {
			kind := "A"
			if ip.Is6() {
				kind = "AAAA"
			}
			out.DNS.Extra = append(out.DNS.Extra, digestRecord{
				Name:  name,
				Type:  kind,
				Value: ip.String(),
			})
		}
	}
	slices.Sort(out.DNS.Local)
	out.DNS.Local = slices.Compact(out.DNS.Local)
	slices.Sort(out.DNS.Forward)
	slices.SortFunc(out.DNS.Extra, func(a, b digestRecord) int {
		if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Value, b.Value); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Type, b.Type)
	})
	return out
}

// attachDNSConfigHook records the effective DNS config installed on manager and schedules
// a digest emission whenever it changes.
func (n *node) attachDNSConfigHook(manager *dns.Manager) {
	manager.SetConfigHook(func(cfg dns.Config) {
		n.effectiveDNS.Store(&cfg)
		n.digestChanged()
	})
}

// digestChanged asks for the tailnet to be read again. One request waits at most, so a burst
// of notifications costs one reading after the one in progress.
func (n *node) digestChanged() {
	select {
	case n.digestDue <- struct{}{}:
	default:
	}
}

func (b serverBackend) status(ctx context.Context) (*ipnstate.Status, error) {
	lc, err := b.n.server.LocalClient()
	if err != nil {
		return nil, err
	}
	return lc.Status(ctx)
}

func (b serverBackend) prefs(ctx context.Context) (*ipn.Prefs, error) {
	lc, err := b.n.server.LocalClient()
	if err != nil {
		return nil, err
	}
	return lc.GetPrefs(ctx)
}

// statusAndPrefs reads what a digest is built from.
func (n *node) statusAndPrefs(ctx context.Context) (*ipnstate.Status, *ipn.Prefs, error) {
	status, err := n.backend.status(ctx)
	if err != nil {
		return nil, nil, err
	}
	prefs, err := n.backend.prefs(ctx)
	if err != nil {
		return nil, nil, err
	}
	return status, prefs, nil
}

func (n *node) emitDigestIfChanged(last []byte, status *ipnstate.Status, prefs *ipn.Prefs) ([]byte, error) {
	read, err := checkedDigest(status, n.effectiveDNS.Load(), prefs)
	if err != nil {
		return last, err
	}
	text, err := json.Marshal(read)
	if err != nil {
		return last, err
	}
	if bytes.Equal(text, last) {
		return last, nil
	}
	n.emit(C.CTS_EVENT_NETMAP, string(text))
	return text, nil
}

// checkedDigest refuses a running tailnet whose effective DNS configuration has not been
// installed yet, preventing an empty digest from dropping previously held names.
func checkedDigest(status *ipnstate.Status, effDNS *dns.Config, prefs *ipn.Prefs) (digest, error) {
	if effDNS == nil && status.BackendState == ipn.Running.String() {
		return digest{}, errors.New("DNS configuration not ready")
	}
	return buildDigest(status, effDNS, prefs), nil
}

// startExit applies the wanted exit node IP on its first call and reports whether it did.
func (n *node) startExit() func() bool {
	pending := n.exitNodeByIP()
	return func() bool {
		if !pending {
			return false
		}
		pending = false
		ctx, cancel := context.WithTimeout(n.ctx, 30*time.Second)
		defer cancel()
		err := n.backend.setExitNodeIP(ctx, n.wantedExitNode())
		if err != nil {
			n.emit(C.CTS_EVENT_ERROR, "exit node: "+err.Error())
		}
		return err == nil
	}
}

func (n *node) digestLoop(startExit func() bool) {
	defer n.wg.Done()
	var last []byte
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-n.digestDue:
		}
		status, prefs, err := n.statusAndPrefs(n.ctx)
		// A logout wipes the exit node with the profile.
		if err == nil && prefs != nil && prefs.LoggedOut {
			startExit = n.startExit()
		}
		if err == nil && status.BackendState == ipn.Running.String() && n.effectiveDNS.Load() != nil && startExit() {
			if s2, p2, err2 := n.statusAndPrefs(n.ctx); err2 == nil {
				status, prefs = s2, p2
			}
		}
		if err == nil {
			last, err = n.emitDigestIfChanged(last, status, prefs)
		}
		if err != nil {
			if n.ctx.Err() == nil {
				n.emit(C.CTS_EVENT_DEBUG, "netmap: "+err.Error())
			}
		}
	}
}
