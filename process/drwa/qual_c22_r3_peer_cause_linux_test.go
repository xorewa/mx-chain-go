//go:build linux

package drwa

// C22 round 3, Y21 Codex audit M-2 (AUDIT_485ed34fd13d.md): a peer role's
// failed exchange is a refusal that carries its cause
// (registrationPeerRefusal), but readHeldTerminal, the retained terminal
// read, passed it through keepNodeLocalFault, which returns the bare
// refusal for every deterministic cause. The terminal observer
// (registrationAckShardTerminal.go) reads through it.

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestY21C22PeerTransportCauseReachesHeldTerminal is Y21's audit probe
// (y21_audit_peer_cause_test.go.txt), formatted, unchanged otherwise.
func TestY21C22PeerTransportCauseReachesHeldTerminal(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		source := &registrationLocalSource{database: f.databases[1]}
		rest := regackNSAcceptedREST(core.MetachainShardId)
		rest.DropConnection = true
		f.observers[3].reset(rest)
		ref := RegistrationAckReferenceSnapshot{
			Shard: 1, Leg: 1, Effect: make([]byte, 32), Consumer: make([]byte, 32),
			Outcome: make([]byte, 32), Token: []byte("TKN"),
		}
		_, direct := source.readCurrentRole(context.Background(), core.MetachainShardId, adminHistoryEntryKey(ref.Effect), 4096)
		_, held := source.readHeldTerminal(context.Background(), 1, ref, 4096)
		var a, b *url.Error
		regackNSEmit([]bool{errors.As(direct, &a), errors.As(held, &b)})
		return
	}
	var got []bool
	regackNSSpawn(t, "./node", &got)
	require.Equal(t, []bool{true, true}, got)
}

type c22HeldCause struct {
	Name     string
	Err      string
	Class    vm.DRWAErrorClass
	Refusal  bool
	URLError bool
	Absent   bool
	// Unpublished: this node's own grant refusal keeps its sentinel.
	Unpublished bool
}

// TestC22RegackNSHeldTerminalKeepsPeerCause: on the retained terminal read,
// a real loopback transport fault and a peer database directory removed
// while the read is in flight (get's re-authorization) are deterministic
// refusals that keep their causes, as does this node's own grant refusal
// before or after the read; an accepted read before and after.
func TestC22RegackNSHeldTerminalKeepsPeerCause(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		f := regackNSNewRoleFixture(t)
		owning := &registrationLocalSource{database: f.databases[1]}
		ref := regackNSHeldReference(1)
		var got []c22HeldCause
		held := func(name string, rest regackNSREST) {
			f.observers[3].reset(rest)
			_, err := owning.readHeldTerminal(context.Background(), 1, ref, 4096)
			var u *url.Error
			got = append(got, c22HeldCause{Name: name, Err: regackNSErr(err), Class: vm.ClassOfDRWAError(err),
				Refusal: errors.Is(err, ErrRegistrationAckUnavailable), URLError: errors.As(err, &u), Absent: errors.Is(err, unix.ENOENT),
				Unpublished: errors.Is(err, ErrRegistrationAckSourceUnpublished)})
		}
		held("accepted", regackNSAcceptedREST(core.MetachainShardId))
		dropped := regackNSAcceptedREST(core.MetachainShardId)
		dropped.DropConnection = true
		held("peer-connection-dropped", dropped)
		removed := regackNSAcceptedREST(core.MetachainShardId)
		removed.DuringBlock = func() { require.NoError(t, os.RemoveAll(f.databases[3])) }
		held("peer-database-removed-in-flight", removed)
		require.NoError(t, os.MkdirAll(f.databases[3], 0o755))
		f.install(nil, nil)
		// This node's own grant, not yet published before the read, or
		// withdrawn while the read is in flight.
		own := filepath.Join(regackNSStage, "observer1.json")
		require.NoError(t, os.Remove(own))
		held("own-grant-unpublished", regackNSAcceptedREST(core.MetachainShardId))
		f.install(nil, nil)
		withdrawn := regackNSAcceptedREST(core.MetachainShardId)
		withdrawn.DuringBlock = func() { require.NoError(t, os.Remove(own)) }
		held("own-grant-withdrawn-in-flight", withdrawn)
		f.install(nil, nil)
		held("accepted-again", regackNSAcceptedREST(core.MetachainShardId))
		regackNSEmit(got)
		return
	}
	var got []c22HeldCause
	regackNSSpawn(t, "./node", &got)
	require.Equal(t, []c22HeldCause{
		{Name: "accepted", Class: vm.DRWADeterministic},
		{Name: "peer-connection-dropped", Err: "unavailable", Class: vm.DRWADeterministic, Refusal: true, URLError: true},
		{Name: "peer-database-removed-in-flight", Err: "unavailable", Class: vm.DRWADeterministic, Refusal: true, Absent: true},
		{Name: "own-grant-unpublished", Err: "unavailable", Class: vm.DRWADeterministic, Refusal: true, Unpublished: true},
		{Name: "own-grant-withdrawn-in-flight", Err: "unavailable", Class: vm.DRWADeterministic, Refusal: true, Unpublished: true},
		{Name: "accepted-again", Class: vm.DRWADeterministic},
	}, got)
}
