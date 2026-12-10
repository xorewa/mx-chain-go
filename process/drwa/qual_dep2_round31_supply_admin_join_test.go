package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The real, committed initialization can be read without proving that any
// native mint/burn roles were installed. The SP2-58 fixture supplies only
// selected-parent data; the independent competent policy must never be called.
func TestDep2Round31SupplyPolicyInitializedStateWithoutAdminFacts(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			in := a.inputs()
			root, journal := qualSP224State(t, a.args.Accounts)
			retained, err := readNativeRetainedSetupState(h, setup, in.finality.holderPrior, view, binding)
			require.NoError(t, err)
			require.NotEmpty(t, retained.supply)
			require.NotEmpty(t, retained.positions)
			require.Equal(t, binding.PredecessorRoot, retained.prior.root)
			require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, view, retained))
			require.ErrorIs(t, verifyNativeFirstSupplyAdminFacts(setup, view, ceb), ErrSetupAdminState)

			plane := &dep2PlaneReadbackSupplier{t: t, header: h, want: binding.clone()}
			// TEST ONLY read consumer, not installed in any operation.
			readOnly := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source,
				finality: in.finality, nativeCurrent: in.nativeCurrent, plane: plane}
			base := &f6UnavailableSupplyActionPolicy{}
			reader := &nativeInitialSupplyCurrentPolicy{admission: readOnly, setup: setup, base: base}
			policy, err := reader.ReadSupplyAction(h, view, current.hash)
			require.ErrorIs(t, err, ErrSetupAdminState)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 1, plane.calls)
			require.Zero(t, base.calls)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}
