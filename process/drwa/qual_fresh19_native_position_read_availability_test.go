package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Use the original setup/readiness owners and their existing labelled
// synthetic OPEN pipeline. The continuing native holder inputs must still
// be supplied independently before the read can establish local state.
func TestQualFresh19NativeOpenPositionReadNeedsCurrentOwner(t *testing.T) {
	checked := 0
	f1SetupThroughOpenWithPlan(t, true, []byte("preserve-and-close"), func(o *sp238SOps, shards []*sp238SSetupShard) {
		for _, s := range shards {
			n := s.node
			setup := n.withSetup()
			token, ceb := o.i.token, o.m.ceb
			view, err := o.m.origin.view(token, ceb.body.epoch, ceb.hash)
			require.NoError(t, err)
			activation, err := setup.codec.decodeActivationParent(n.value(append([]byte(registrationActivationPrefix), token...)), token)
			require.NoError(t, err)
			require.Equal(t, "Active", string(activation[2]))
			require.Equal(t, sp238SLifecycle(string(token), ceb.body.epoch, "OPEN"), n.value(sp238SLifecycleKey(string(token))))
			view.activation, view.lifecycle = string(activation[2]), "OPEN"
			supply, positions := o.m.sealRecords(s)
			require.NotEmpty(t, positions)
			require.NotNil(t, n.context)
			holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store,
				Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher, Coordinator: n.coord,
				RecordBytes: setup.args.RecordBytes, Dependencies: n.gate, Setup: setup})
			require.NoError(t, err)
			require.NoError(t, holder.SetHeaderTimeSource(n.hook))
			require.NoError(t, holder.SetFence(n.gate))
			reader, err := NewNativeDirectPositionContext(setup, holder)
			require.NoError(t, err)
			root, journal := qualSP224State(t, n.store)
			require.Nil(t, holder.inputs().nativeCurrent)
			require.ErrorIs(t, reader.VerifyLocalSetupState(n.context, view, supply, positions), errSetupLocalState)
			require.ErrorIs(t, reader.VerifyLocalSetupState(nil, view, supply, positions), errSetupLocalState)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			afterSupply, afterPositions := o.m.sealRecords(s)
			require.Equal(t, supply, afterSupply)
			require.Equal(t, positions, afterPositions)
			checked++
		}
	})
	require.Equal(t, 3, checked)
}
