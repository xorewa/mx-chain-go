//go:build linux

package drwa

// C22 round 4, C21 audit of round 3 (AUDIT_84dac58384b5.md) F-2: C21's probe
// TestC21P8SecondHeldReadKeepsPeerCause, renamed, otherwise unchanged. It
// reaches registrationAckShardTerminal.go:219-223, the second held read of
// reconcileTerminalReference (the X23 terminal setup), with a peer transport
// failure, and asserts the peer cause survives (mutant P8).

import (
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestC22RegackNSSecondHeldReadKeepsPeerCause(t *testing.T) {
	if !regackNSInChild(t) {
		var cases int
		regackNSSpawn(t, "./node", &cases)
		require.Equal(t, 2, cases)
		return
	}
	if !regackNSEnter(t) {
		return
	}
	namespace := regackNSNewRoleFixture(t)
	observer := namespace.observers[3]
	for _, drop := range []int{0, 7} {
		w := newClaudeRegackWorld(t)
		x := w.terminal(t)
		c := w.app()
		c.local = &registrationLocalSource{database: namespace.databases[0]}
		retention := &x23TerminalRetention{registrationAckSourceObserver: w.observer}
		c.retention = retention
		retention.refs = []RegistrationAckReferenceSnapshot{claudeRegackCloneRef(w.ref)}
		header := &block.HeaderV3{}
		require.NoError(t, w.mar.Unmarshal(header, x.bRaw))
		result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: x.before.GetHash(), HeaderNonce: header.Nonce, HeaderRound: header.Round,
			HeaderEpoch: header.Epoch, RootHash: x.before.GetRootHash(),
		}}
		raw, err := w.mar.Marshal(result)
		require.NoError(t, err)
		key := string(x.before.GetHash())
		w.source.headers[key], w.source.results[key], w.source.resultEpoch[key] = header, raw, header.Epoch
		w.provider.GetBlockInfoCalled = func() common.BlockInfo { return x.before }
		c.authorize = func() error { return c.local.authorizeOwningShard(0) }
		rest := regackNSAcceptedREST(core.MetachainShardId)
		rest.Height, rest.After, rest.Nonce, rest.BlockNonce = x.actual.nonce, x.actual.nonce, x.actual.nonce, x.actual.nonce
		rest.Value = hex.EncodeToString(x.actual.value)
		rest.Hash, rest.Root = hex.EncodeToString(x.actual.hash), hex.EncodeToString(x.actual.root)
		rest.Main, rest.Data = x23HexProof(x.actual.accountProof), x23HexProof(x.actual.dataProof)
		rest.DropRequest = drop
		observer.reset(rest)
		err = c.reconcileTerminalReference(context.Background(), w.ref)
		if drop == 0 {
			require.NoError(t, err)
			require.Equal(t, 1, retention.releaseCalls)
			require.Equal(t, 12, len(observer.seen()))
			continue
		}
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		var transport *url.Error
		require.True(t, errors.As(err, &transport), "peer cause lost at the second held read: %v", err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Equal(t, 0, retention.releaseCalls)
		require.Equal(t, 7, len(observer.seen()))
	}
	if !t.Failed() {
		regackNSEmit(2)
	}
}
