//go:build linux

package drwa

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

type x23TerminalRetention struct {
	*registrationAckSourceObserver
	releaseErr error
	completed  *RegistrationAckCompletedReference
}

func (r *x23TerminalRetention) ReleaseRegistrationAck(completed *RegistrationAckCompletedReference) error {
	r.releaseCalls++
	r.completed = completed
	if r.releaseErr == nil {
		consumer, _ := completed.Snapshot()
		r.refs = slices.DeleteFunc(r.refs, func(ref RegistrationAckReferenceSnapshot) bool {
			return bytes.Equal(ref.Consumer, consumer)
		})
		r.selected = nil
	}
	return r.releaseErr
}

func TestQualX23RegistrationAckTerminalRechecksHeldReference(t *testing.T) {
	if !regackNSInChild(t) {
		var cases int
		regackNSSpawn(t, "./node", &cases)
		require.Equal(t, 17, cases)
		return
	}
	if !regackNSEnter(t) {
		return
	}
	namespace := regackNSNewRoleFixture(t)
	observer := namespace.observers[3]
	fault := errors.New("synthetic retained journal unavailable")
	type terminalCase struct {
		name      string
		change    func(*regackNSREST, *x23TerminalRetention)
		want      error
		requests  int
		releases  int
		snapshots int
	}
	cases := []terminalCase{
		{name: "source records unavailable", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.recordsErr = fault
		}, want: fault},
		{name: "first observer read unavailable", change: func(rest *regackNSREST, _ *x23TerminalRetention) {
			rest.Height = 0
		}, want: ErrRegistrationAckUnavailable, requests: 1, snapshots: 1},
		{name: "terminal proof inconsistent", change: func(rest *regackNSREST, _ *x23TerminalRetention) {
			rest.Value += "01"
		}, want: ErrRegistrationAckUnavailable, requests: 6, snapshots: 1},
		{name: "second observer read unavailable", change: func(rest *regackNSREST, _ *x23TerminalRetention) {
			x23ChangeSecondTerminalRead(observer, rest, func(next *regackNSREST) { next.FailPath = "/network/status" })
		}, want: ErrRegistrationAckUnavailable, requests: 7, snapshots: 1},
		{name: "observed terminal value changed", change: func(rest *regackNSREST, _ *x23TerminalRetention) {
			x23ChangeSecondTerminalRead(observer, rest, func(next *regackNSREST) { next.Value += "01" })
		}, want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 1},
		{name: "invalid final snapshot", want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "canceled before release", want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "changed final snapshot", want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "expired authority", want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "reference list unavailable", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.refsErr = fault
		}, want: fault, requests: 12, snapshots: 2},
		{name: "reference removed", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.refs = nil
		}, want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "another consumer only", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.refs[0].Consumer[0] ^= 1
		}, want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "same consumer different outcome", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.refs[0].Outcome[0] ^= 1
		}, want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "duplicate consumer", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.refs = append(r.refs, claudeRegackCloneRef(r.refs[0]))
		}, want: ErrRegistrationAckUnavailable, requests: 12, snapshots: 2},
		{name: "release error propagated", change: func(_ *regackNSREST, r *x23TerminalRetention) {
			r.releaseErr = fault
		}, want: fault, requests: 12, snapshots: 2, releases: 1},
		{name: "release exact reference", requests: 12, snapshots: 2, releases: 1},
		{name: "release only the matching consumer", requests: 12, snapshots: 2, releases: 1,
			change: func(_ *regackNSREST, r *x23TerminalRetention) {
				other := claudeRegackCloneRef(r.refs[0])
				other.Consumer[0] ^= 1
				r.refs = append([]RegistrationAckReferenceSnapshot{other}, r.refs...)
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			snapshots := 0
			w.provider.GetBlockInfoCalled = func() common.BlockInfo {
				snapshots++
				if snapshots == 2 {
					switch tc.name {
					case "canceled before release":
						cancel()
					case "invalid final snapshot":
						return nil
					case "changed final snapshot":
						return holders.NewBlockInfo(x.before.GetHash(), x.before.GetNonce()+1, x.before.GetRootHash())
					}
				}
				return x.before
			}
			checks := 0
			c.authorize = func() error {
				checks++
				if checks == 2 && tc.name == "expired authority" {
					return fault
				}
				return c.local.authorizeOwningShard(0)
			}
			rest := regackNSAcceptedREST(core.MetachainShardId)
			rest.Height, rest.After, rest.Nonce, rest.BlockNonce = x.actual.nonce, x.actual.nonce, x.actual.nonce, x.actual.nonce
			rest.Value = hex.EncodeToString(x.actual.value)
			rest.Hash, rest.Root = hex.EncodeToString(x.actual.hash), hex.EncodeToString(x.actual.root)
			rest.Main, rest.Data = x23HexProof(x.actual.accountProof), x23HexProof(x.actual.dataProof)
			if tc.change != nil {
				tc.change(&rest, retention)
			}
			observer.reset(rest)
			root, journal := qualSP224State(t, w.store)
			heldBefore := append([]RegistrationAckReferenceSnapshot(nil), retention.refs...)
			err = c.reconcileTerminalReference(ctx, w.ref)
			if tc.want == nil {
				require.NoError(t, err)
				require.Nil(t, retention.selected)
				expected := slices.DeleteFunc(heldBefore, func(ref RegistrationAckReferenceSnapshot) bool {
					return bytes.Equal(ref.Consumer, w.ref.Consumer)
				})
				require.Equal(t, expected, retention.refs)
			} else {
				require.ErrorIs(t, err, tc.want)
				ref, records := retention.selected.Snapshot()
				require.Equal(t, w.ref, ref)
				require.Equal(t, w.records, records)
				require.Equal(t, heldBefore, retention.refs)
			}
			require.Equal(t, tc.snapshots, snapshots)
			require.Equal(t, tc.releases, retention.releaseCalls)
			if tc.releases == 1 {
				consumer, outcome := retention.completed.Snapshot()
				require.Equal(t, w.ref.Consumer, consumer)
				require.Equal(t, w.ref.Outcome, outcome)
			} else {
				require.Nil(t, retention.completed)
			}
			require.Equal(t, tc.requests, len(observer.seen()))
			after, afterJournal := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	if !t.Failed() {
		regackNSEmit(len(cases))
	}
}

func x23HexProof(nodes [][]byte) []string {
	out := make([]string, len(nodes))
	for i, node := range nodes {
		out[i] = hex.EncodeToString(node)
	}
	return out
}

// Change the complete response only after the first read has validated its
// final tuple, so the second read independently assembles a different tuple.
func x23ChangeSecondTerminalRead(observer *regackNSObserver, rest *regackNSREST, change func(*regackNSREST)) {
	next := *rest
	change(&next)
	rest.DuringLastStatus = func() {
		observer.mu.Lock()
		observer.rest = next
		observer.mu.Unlock()
	}
}
