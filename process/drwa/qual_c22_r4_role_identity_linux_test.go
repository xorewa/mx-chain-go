//go:build linux

package drwa

// C22 round 4, C21 audit of round 3 (AUDIT_84dac58384b5.md) F-1: C21's probe
// TestC21RoleIdentityChangedInFlight, renamed, otherwise unchanged. The peer
// role's listener is replaced (same process, same port, same grant, new
// socket) while the block request is in flight. The re-authorization after
// that request still succeeds, but names another role identity;
// readCurrentRole must refuse (registrationAckLocalSource.go reauthorize:
// current != role, through registrationKeepRefusal(nil)).

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestC22RegackNSRoleIdentityChangedInFlight(t *testing.T) {
	type outcome struct {
		Err      string
		Requests int
		Before   string
		After    string
	}
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		source := &registrationLocalSource{database: f.databases[3]}
		o := f.observers[1]
		var res outcome
		res.Before = o.socketInode(t)
		rest := regackNSAcceptedREST(1)
		rest.DuringBlock = func() {
			old := o.listener
			require.NoError(t, old.Close())
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: o.port})
			require.NoError(t, err)
			o.listener = listener
			o.server = &http.Server{Handler: o, ReadHeaderTimeout: time.Minute}
			go func() { _ = o.server.Serve(listener) }()
		}
		o.reset(rest)
		_, err := source.readCurrentRole(context.Background(), 1, regackNSKey, 4096)
		if err != nil {
			res.Err = err.Error()
		}
		res.Requests = len(o.seen())
		res.After = o.socketInode(t)
		regackNSEmit(res)
		return
	}
	var res outcome
	regackNSSpawn(t, "./node", &res)
	require.NotEqual(t, res.Before, res.After, "the listener identity changed")
	require.Equal(t, ErrRegistrationAckUnavailable.Error(), res.Err)
	require.Equal(t, 3, res.Requests)
}
