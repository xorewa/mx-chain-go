package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The existing three-shard synthetic lifecycle through OPEN is used as-is.
// No positive head, profile, authority certificate or fence fact is planted.
func TestQualF5NativeHolderReadbackAtOpen(t *testing.T) {
	f1SetupThroughOpenWithPlan(t, true, []byte("preserve-and-close"), func(o *sp238SOps, shards []*sp238SSetupShard) {
		token := o.i.token
		for _, shard := range shards {
			n := shard.node
			root, journal := qualSP224State(t, n.store)
			require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), n.value(sp238SLifecycleKey(string(token))))
			codec := sp238SCodec(t, n.store)
			reader, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: n.store, Marshaller: codec.marshaller, Hasher: codec.hasher,
				Coordinator: n.coord, RecordBytes: codec.maxBytes, Dependencies: n.gate, Setup: n.withSetup(),
			})
			require.NoError(t, err)
			require.NoError(t, reader.SetHeaderTimeSource(n.hook))
			require.NoError(t, reader.SetFence(n.gate))
			require.ErrorIs(t, n.gate.VerifyHolderDecisionFence(token, 1), ErrHolderDecisionAdmission)
			require.ErrorIs(t, n.gate.VerifyHolderDecisionFence(token, 2), ErrHolderDecisionAdmission)
			require.ErrorIs(t, n.gate.VerifyHolderDecisionFence(token, 0), ErrHolderDecisionAdmission)
			var noGate *LocalDependencyGate
			require.ErrorIs(t, noGate.VerifyHolderDecisionFence(token, 1), ErrHolderDecisionAdmission)
			_, _, err = readRecoveryHead(n.gate.codec, n.gate.current, nil)
			require.ErrorIs(t, err, errRequalification)
			_, _, err = readRequalificationHead(n.gate.codec, n.gate.current, nil)
			require.ErrorIs(t, err, errRequalification)
			holder := sp232Holder(shard.shard, 7)
			foreign := sp232Holder((shard.shard+1)%3, 7)
			for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
				raw, digest, err := reader.ReadLocalFinalHolderHead(class, token, holder)
				require.NoError(t, err)
				require.Empty(t, raw)
				require.Empty(t, digest)
				_, _, err = reader.ReadLocalFinalHolderHead(class, token, foreign)
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
				_, _, err = reader.ReadLocalFinalHolderHead(class, nil, holder)
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
				_, err = reader.Admit(HolderDecisionRequest{Class: class, Token: token, Holder: holder, CEBEpoch: 1})
				require.EqualError(t, err, "DRWA holder decision is not admitted")
			}
			require.ErrorIs(t, reader.VerifyLocalHolderEOA(holder), ErrHolderDecisionAdmission)
			require.ErrorIs(t, reader.VerifyLocalHolderEOA(foreign), ErrHolderDecisionAdmission)
			require.ErrorIs(t, reader.VerifyLocalHolderEOA(core.SystemAccountAddress), ErrHolderDecisionAdmission)
			var none *HolderDecisionAdmission
			_, _, err = none.ReadLocalFinalHolderHead(HolderEligibilityDecision, token, holder)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.ErrorIs(t, none.VerifyLocalHolderEOA(holder), ErrHolderDecisionAdmission)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)

			// A native ordinary EOA may exist without being a regulated holder.
			// Create only that account via AccountsDB; no regulated state is
			// planted. Its B3 success must not turn the admission refusal into
			// an admitted decision.
			account, err := n.store.LoadAccount(holder)
			require.NoError(t, err)
			require.NoError(t, n.store.SaveAccount(account))
			_, err = n.store.Commit()
			require.NoError(t, err)
			eoaRoot, eoaJournal := qualSP224State(t, n.store)
			require.NoError(t, reader.VerifyLocalHolderEOA(holder))
			for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
				_, err = reader.Admit(HolderDecisionRequest{Class: class, Token: token, Holder: holder, CEBEpoch: 1})
				require.EqualError(t, err, "DRWA holder decision is not admitted")
			}
			eoaAfter, eoaAfterJournal := qualSP224State(t, n.store)
			require.Equal(t, eoaRoot, eoaAfter)
			require.Equal(t, eoaJournal, eoaAfterJournal)
		}
	})
}

// Separately exercise the shared read-only fence against the existing
// recovery owner's already established lifecycle fixture. These are actual
// writes by that owner, not new holder policy values or OPEN qualification.
func TestQualF5NativeHolderFenceReadsOwningRecords(t *testing.T) {
	f := newQualRecovery(t, "SETUP", scopedPA)
	token := f.genesis.body.token
	check := func(epoch uint64, inactive bool) {
		t.Helper()
		root, journal := qualSP224State(t, f.node.store)
		err := f.node.gate.VerifyHolderDecisionFence(token, epoch)
		if inactive {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		}
		after, afterJournal := qualSP224State(t, f.node.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	check(1, true)
	f.startRecovery()
	check(1, false)
	for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED"} {
		transition, receipt := f.phaseRecovery(next, false)
		f.advanceRecovery(next, transition, receipt)
	}
	check(1, false)
	check(2, true)
}
