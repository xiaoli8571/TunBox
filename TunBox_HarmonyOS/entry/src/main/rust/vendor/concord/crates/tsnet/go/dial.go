package main

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/tailscale/net/dnscache"
)

func (n *node) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Control: n.control(false)}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, &net.AddrError{Err: "missing host", Addr: address}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, address)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var family int32
	switch network {
	case "tcp4", "udp4":
		family = 4
	case "tcp6", "udp6":
		family = 6
	}
	// LookupIP unmaps addresses and lets cancellation interrupt the blocking lookup wait.
	resolver := dnscache.Resolver{LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return n.lookupFamily(host, family)
	}}
	_, _, ips, err := resolver.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	var firstErr error
	for _, ip := range ips {
		if (family == 4 && !ip.Is4()) || (family == 6 && !ip.Is6()) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = &net.AddrError{Err: "no suitable address", Addr: address}
	}
	return nil, firstErr
}
