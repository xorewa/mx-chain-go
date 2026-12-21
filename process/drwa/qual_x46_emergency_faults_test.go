package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

type x46EmergencyLateBlockFailure struct {
	base   ConvergenceBlockSource
	calls  int
	failAt int
}

func (*x46EmergencyLateBlockFailure) IsInterfaceNil() bool { return false }
func (s *x46EmergencyLateBlockFailure) ExecutingBlock() (hash, header []byte, epoch uint32, err error) {
	s.calls++
	if s.calls == s.failAt {
		return nil, nil, 0, ErrEmergencyHead
	}
	return s.base.ExecutingBlock()
}

// TEST ONLY: the native account adapter fails one system-account operation at
// a time. A failed paid original must leave neither a head nor retained gas
// custody; the same original remains usable after the fault is cleared.
func TestX46EmergencyPrecommitAccountFaultsAreAtomic(t *testing.T) {
	all := qualSP227Rosters(t)
	for _, kind := range []string{"load", "read", "write"} {
		t.Run(kind, func(t *testing.T) {
			seed := f1EmergencyNew(t, core.MetachainShardId, nil, all)
			faults := &sp223Faults{qualNativeStore: seed.n.store, at: 1 << 30, kind: kind}
			w := f1EmergencyNewOnStore(t, core.MetachainShardId, nil, all, seed.n.store, faults)
			r := &emergencyReplication{owner: w.o, funding: w.funding}
			require.NoError(t, r.bindHistory())
			token := []byte("RWA-abcdef")
			s := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
			identity := EmergencyFundingIdentity{Payer: bytes.Repeat([]byte{0x46}, len(core.ESDTSCAddress)),
				OriginalHash: w.o.codec.hasher.Compute("TEST ONLY X46 account fault"), GasPrice: 1}
			block := w.n.next(false)
			require.NoError(t, w.n.begin(block))
			// Component boundary only: a retained reserve needs the native
			// account and budget writes before any authoritative head stage.
			componentEffect := w.o.codec.hasher.Compute("TEST ONLY X46 component reserve")
			componentTransition := w.o.codec.hasher.Compute("TEST ONLY X46 component transition")
			componentMark := w.n.store.JournalLen()
			componentRoot := w.n.root()
			faults.calls, faults.at = 0, 1<<30
			_, err := w.funding.AcceptEmergencyReserve(identity, token, componentTransition,
				componentEffect, 1, 3, 1000)
			require.NoError(t, err)
			reserveCalls := faults.calls
			require.NoError(t, w.n.store.RevertToSnapshot(componentMark))
			require.Equal(t, componentRoot, w.n.root())
			reserveRefusals := 0
			for at := 0; at < reserveCalls; at++ {
				faults.calls, faults.at = 0, at
				_, err = w.funding.AcceptEmergencyReserve(identity, token, componentTransition,
					componentEffect, 1, 3, 1000)
				if err != nil {
					reserveRefusals++
				}
				require.NoError(t, w.n.store.RevertToSnapshot(componentMark))
			}
			require.Greater(t, reserveRefusals, 0, "native %s failure must refuse a reserve", kind)
			faults.calls, faults.at = 0, 1<<30
			proposal := w.proposal(s, EmergencyInitialize, 0)
			mark := w.n.store.JournalLen()
			root := w.n.root()
			faults.calls, faults.at = 0, 1<<30
			_, err = r.stageTokenPrepaid(identity, proposal, 1000)
			require.NoError(t, err)
			reads := faults.calls
			require.Greater(t, reads, 0)
			require.NoError(t, w.n.store.RevertToSnapshot(mark))
			require.Equal(t, root, w.n.root())
			refusals := 0
			for at := 0; at < reads; at++ {
				faults.calls, faults.at = 0, at
				_, err = r.stageTokenPrepaid(identity, proposal, 1000)
				if err != nil {
					refusals++
					require.Equal(t, root, w.n.root(), "fault %s at account access %d", kind, at)
					require.Equal(t, mark, w.n.store.JournalLen(), "fault %s at account access %d", kind, at)
				}
				require.NoError(t, w.n.store.RevertToSnapshot(mark))
			}
			require.Greater(t, refusals, 0, "fault type must reach at least one required native account operation")
			faults.calls, faults.at = 0, 1<<30
			_, err = r.stageTokenPrepaid(identity, proposal, 1000)
			require.NoError(t, err, "a refused original does not consume the token head")
			w.finalize(block)
			settlementBlock := w.n.next(false)
			require.NoError(t, w.n.begin(settlementBlock))
			current, _, err := w.o.currentCandidate(s)
			require.NoError(t, err)
			leg, err := r.candidateLeg(current)
			require.NoError(t, err)
			custody, err := w.funding.ReadEmergencyReserve(leg.effect)
			require.NoError(t, err)
			settleMark := w.n.store.JournalLen()
			settleRoot := w.n.root()
			faults.calls, faults.at = 0, 1<<30
			result, err := w.funding.settleEmergencyReserve(leg.effect, 0, custody.LegGas)
			require.NoError(t, err)
			require.True(t, result.Applied)
			settleCalls := faults.calls
			require.NoError(t, w.n.store.RevertToSnapshot(settleMark))
			require.Equal(t, settleRoot, w.n.root())
			settleRefusals := 0
			for at := 0; at < settleCalls; at++ {
				faults.calls, faults.at = 0, at
				_, err = w.funding.settleEmergencyReserve(leg.effect, 0, custody.LegGas)
				if err != nil {
					settleRefusals++
				}
				require.NoError(t, w.n.store.RevertToSnapshot(settleMark))
				if err != nil && kind != "write" {
					// Round 57: a missing trie node at the same position
					// keeps the node-local class and its cause.
					faults.calls, faults.at, faults.failure = 0, at, r57Missing()
					_, err = w.funding.settleEmergencyReserve(leg.effect, 0, custody.LegGas)
					faults.failure = nil
					requireR57NodeLocal(t, err, "emergency settlement %s at %d", kind, at)
					require.NoError(t, w.n.store.RevertToSnapshot(settleMark))
				}
			}
			require.Greater(t, settleRefusals, 0, "native %s failure must refuse a settlement", kind)
			if kind == "load" {
				faults.calls, faults.at = 0, 1<<30
				selectedBlock := w.funding.args.Block
				late := &x46EmergencyLateBlockFailure{base: selectedBlock, failAt: 2}
				w.funding.args.Block = late
				_, err = w.funding.settleEmergencyReserve(leg.effect, 0, custody.LegGas)
				require.ErrorIs(t, err, ErrEmergencyHead,
					"an unavailable epoch after the funding outcome cannot settle gas custody")
				require.Equal(t, 2, late.calls)
				require.NoError(t, w.n.store.RevertToSnapshot(settleMark))
				require.Equal(t, settleRoot, w.n.root())
				w.funding.args.Block = selectedBlock
			}
		})
	}
}
