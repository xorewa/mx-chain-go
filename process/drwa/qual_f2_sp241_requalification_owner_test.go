package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Join the actual local-current requalification reader to the actual F07
// lifecycle predicate in the existing labelled synthetic requalification
// world. No authority, account, plane or clearance owner is installed:
// passing this one lifecycle condition cannot admit a holder decision.
func qualF2RequalificationAdmission(t *testing.T, n *sp238SNode, owner HolderDecisionRequalification) *HolderDecisionAdmission {
	t.Helper()
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Coordinator: n.coord, RecordBytes: 4096,
		Dependencies: n.gate, Setup: n.withSetup(),
	})
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(n.hook))
	require.NoError(t, a.SetRequalification(owner))
	require.Same(t, owner, a.inputs().requalify)
	return a
}

func qualF2RequalificationLifecycle(t *testing.T, n *sp238SNode, a *HolderDecisionAdmission, ceb *sp238CEB, current bool) {
	t.Helper()
	root, journal := n.root(), n.store.JournalLen()
	var called bool
	err := n.read(ceb, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
		require.Equal(t, "Active", v.activation)
		require.Equal(t, "REQUALIFYING", v.lifecycle)
		called = true
		err := a.lifecycle(a.inputs(), HolderDecisionView{
			Token: v.token, CEBEpoch: v.cebEpoch, CEBHash: v.cebHash,
			Activation: v.activation, Lifecycle: v.lifecycle,
		}, nil)
		if err != nil {
			return nil, err
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	})
	require.True(t, called, "the actual local lifecycle was read")
	if current {
		require.NoError(t, err)
	} else {
		require.Error(t, err)
	}
	// Even after local currentization, missing independent inputs refuse the
	// complete holder decision. The real native state remains unchanged.
	view, err := a.Admit(HolderDecisionRequest{
		Class: HolderEligibilityDecision, Token: ceb.body.token,
		Holder: sp241SHolder(t, n.shard), CEBEpoch: ceb.body.epoch, Version: 1,
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, view)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
}
