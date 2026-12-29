package main

/*
#include "cts.h"
*/
import "C"

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/sagernet/tailscale/ipn"
)

// retiredAuthKey holds, with the node's identity, the hash of an auth key the user has taken the
// login over from, by logging the node out or signing it in with a link. It is not sent again.
const retiredAuthKey ipn.StateKey = "_concord/retired-auth-key"

func hashAuthKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

func (n *node) withholdAuthKey(store ipn.StateStore, key string) bool {
	n.authKey = key
	retired, err := store.ReadState(retiredAuthKey)
	return err == nil && bytes.Equal(retired, hashAuthKey(key))
}

func (n *node) retireAuthKey() error {
	if n.authKey != "" {
		if err := ipn.WriteState(n.server.Store, retiredAuthKey, hashAuthKey(n.authKey)); err != nil {
			return fmt.Errorf("retiring the auth key: %w", err)
		}
	}
	n.signingIn.Store(false)
	return nil
}

func (n *node) retireAuthKeyOnceIn(state ipn.State) {
	switch state {
	case ipn.NeedsMachineAuth, ipn.Starting, ipn.Running:
	default:
		return
	}
	if !n.signingIn.Load() {
		return
	}
	if err := n.retireAuthKey(); err != nil {
		n.emit(C.CTS_EVENT_LOG, "tailscale: "+err.Error()+". The next start may send it again")
	}
}
