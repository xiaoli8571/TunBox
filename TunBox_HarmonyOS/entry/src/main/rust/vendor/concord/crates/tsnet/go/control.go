package main

/*
#include "cts.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/tailcfg"
)

// controlRequest is one thing Concord asks of a running node. Op is "set_exit_node" (ExitNode:
// an IP, a name, "auto:any", or empty for none), "logout", "login" (asks for a new login
// link, which arrives as a CTS_EVENT_LOGIN), "ping" (Addr: a peer's Tailscale IP) or
// "traffic".
type controlRequest struct {
	Op        string `json:"op"`
	ExitNode  string `json:"exit_node"`
	Addr      string `json:"addr"`
	TimeoutMS int64  `json:"timeout_ms"`
}

type pingReply struct {
	LatencyMS float64 `json:"latency_ms"`
	// Endpoint is the peer's address when the path is direct; otherwise DERP names the relay
	// region, or PeerRelay the relaying peer.
	Endpoint  string `json:"endpoint,omitempty"`
	DERP      string `json:"derp,omitempty"`
	PeerRelay string `json:"peer_relay,omitempty"`
}

type trafficReply struct {
	ID string `json:"id"`
	Rx int64  `json:"rx"`
	Tx int64  `json:"tx"`
}

// cts_control runs a request off the calling thread and answers through `control_reply` with
// the same id; it returns -1, and never answers, when the node is gone.
//
//export cts_control
func cts_control(h C.int64_t, id C.uint64_t, request *C.char, length C.size_t) C.int32_t {
	n := lookup(h)
	if n == nil || !n.gate.enter() {
		return -1
	}
	raw := C.GoBytes(unsafe.Pointer(request), C.int(length))
	go func() {
		defer n.gate.leave()
		reply, err := n.request(raw)
		result, final := C.int32_t(C.CTS_CONTROL_OK), string(reply)
		if err != nil {
			result = C.CTS_CONTROL_FAILED
			if timedOut(err) {
				result = C.CTS_CONTROL_TIMEOUT
			}
			final = err.Error()
		}
		text, textLen := cstr(final)
		C.cts_call_control_reply(n.cb, id, result, text, textLen)
	}()
	return 0
}

// timedOut looks through every wrapper: a url.Error asks only its direct cause.
func timedOut(err error) bool {
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		return true
	}
	switch wrapper := err.(type) {
	case interface{ Unwrap() error }:
		return timedOut(wrapper.Unwrap())
	case interface{ Unwrap() []error }:
		return slices.ContainsFunc(wrapper.Unwrap(), timedOut)
	}
	return false
}

func (n *node) request(raw []byte) (_ []byte, err error) {
	var req controlRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	<-n.startDone
	if !n.started {
		return nil, net.ErrClosed
	}
	ctx := n.ctx
	if req.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	// The LocalAPI reports a request that ran out of time as an untyped server error.
	defer func() {
		if err != nil && ctx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("%w: %v", context.DeadlineExceeded, err)
		}
	}()
	switch req.Op {
	case "set_exit_node":
		err := n.backend.setExitNode(ctx, req.ExitNode)
		if err == nil {
			n.exitSet.Store(&req.ExitNode)
		}
		return []byte("{}"), err
	case "logout":
		return []byte("{}"), n.backend.logout(ctx)
	case "login":
		return []byte("{}"), n.logins.login()
	case "ping":
		return n.ping(ctx, req.Addr)
	case "traffic":
		return n.traffic(ctx)
	}
	return nil, errors.New("unknown control request " + req.Op)
}

func (b serverBackend) logout(ctx context.Context) error {
	// First, so a core that dies during the logout does not join again at its next start.
	if err := b.n.retireAuthKey(); err != nil {
		return err
	}
	return b.n.server.Logout(ctx)
}

func (b serverBackend) setExitNode(ctx context.Context, exitNode string) error {
	n := b.n
	auto, isAuto := ipn.ParseAutoExitNodeString(exitNode)
	if exitNode != "" && !isAuto {
		return b.setExitNodeIP(ctx, exitNode)
	}
	lc, err := n.server.LocalClient()
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true, AutoExitNodeSet: true}
	mp.AutoExitNode = auto
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func (n *node) ping(ctx context.Context, addr string) ([]byte, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, err
	}
	lc, err := n.server.LocalClient()
	if err != nil {
		return nil, err
	}
	result, err := lc.Ping(ctx, ip, tailcfg.PingDisco)
	if err != nil {
		return nil, err
	}
	if result.Err != "" {
		return nil, errors.New(result.Err)
	}
	return json.Marshal(pingReply{
		LatencyMS: result.LatencySeconds * 1000,
		Endpoint:  result.Endpoint,
		DERP:      result.DERPRegionCode,
		PeerRelay: result.PeerRelay,
	})
}

func (n *node) traffic(ctx context.Context) ([]byte, error) {
	status, err := n.backend.status(ctx)
	if err != nil {
		return nil, err
	}
	peers := make([]trafficReply, 0, len(status.Peer))
	for _, peer := range status.Peer {
		peers = append(peers, trafficReply{ID: string(peer.ID), Rx: peer.RxBytes, Tx: peer.TxBytes})
	}
	slices.SortFunc(peers, func(a, b trafficReply) int { return strings.Compare(a.ID, b.ID) })
	return json.Marshal(peers)
}
