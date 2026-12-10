package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// The real retained SETUP owner supplies the CEB, native predecessor and
// readiness. Neither a changed view nor a missing independent plane can
// turn those data into permission to issue supply.
func TestDep2Round31SupplyPolicyRejectsUnjoinedView(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{
				token: bytes.Clone(ceb.token), cebEpoch: ceb.epoch, cebHash: bytes.Clone(current.hash),
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: bytes.Clone(ceb.supplyOrigin), supplyOriginShard: ceb.supplyOriginShard,
				closurePlan: bytes.Clone(ceb.closurePlan),
			}
			base := &f6UnavailableSupplyActionPolicy{}
			reader := &nativeInitialSupplyCurrentPolicy{admission: a, setup: setup, base: base}
			require.Nil(t, a.inputs().plane)
			root, journal := qualSP224State(t, a.args.Accounts)
			for _, tc := range []struct {
				name   string
				change func(*lifecycleReadView)
			}{
				{"absent epoch", func(v *lifecycleReadView) { v.cebEpoch++ }},
				{"different CEB commitment", func(v *lifecycleReadView) { v.cebHash[0] ^= 1 }},
				{"different supply origin", func(v *lifecycleReadView) { v.supplyOrigin[0] ^= 1 }},
				{"different closure", func(v *lifecycleReadView) { v.closurePlan = []byte("other") }},
				{"different family", func(v *lifecycleReadView) { v.tokenType++ }},
				{"not active", func(v *lifecycleReadView) { v.activation = "Pending" }},
				{"not setup", func(v *lifecycleReadView) { v.lifecycle = "OPEN" }},
				{"current but independent plane absent", func(*lifecycleReadView) {}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					candidate := cloneLifecycleReadView(view)
					tc.change(&candidate)
					policy, e := reader.ReadSupplyAction(h, candidate, current.hash)
					require.ErrorIs(t, e, errSupplyAccounting)
					require.Equal(t, supplyActionPolicy{}, policy)
					require.Zero(t, base.calls)
					observed, afterJournal := qualSP224State(t, a.args.Accounts)
					require.Equal(t, root, observed)
					require.Equal(t, journal, afterJournal)
				})
			}
			require.Equal(t, binding.CEBHash, view.cebHash)
			require.Equal(t, ceb.supplyOrigin, view.supplyOrigin)
			require.Equal(t, ceb.closurePlan, view.closurePlan)
			require.Nil(t, a.inputs().plane)
			policy, err := reader.ReadSupplyAction(h, view, current.hash[:len(current.hash)-1])
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Zero(t, base.calls)
		})
}

// A real selected-parent read can lose native activation after the
// independent plane supplier responds but before retained supply is read.
// No partially read facts may reach the competent policy.
func TestDep2Round31SupplyPolicyRetainedActivationWithdrawn(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			in := a.inputs()
			// Existing labelled SP2-58 data supplier, on a detached read
			// consumer only. There is no supply writer on this specimen.
			plane := &dep2PlaneReadbackSupplier{t: t, header: h, want: binding.clone()}
			detached := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source,
				finality: in.finality, nativeCurrent: in.nativeCurrent, plane: plane}
			base := &f6UnavailableSupplyActionPolicy{}
			reader := &nativeInitialSupplyCurrentPolicy{admission: detached, setup: setup, base: base}
			prior := in.finality.holderPrior
			originalActivation := prior.activation
			defer func() { prior.activation = originalActivation }()
			unavailable := errors.New("test-only retained native activation service unavailable")
			afterPlane := 0
			prior.activation = func(epoch uint32, round uint64) error {
				if plane.calls != 0 {
					afterPlane++
					// The first after-plane call checks the binding itself.
					// The subsequent call opens the retained predecessor.
					if afterPlane == 2 {
						return unavailable
					}
				}
				return originalActivation(epoch, round)
			}
			root, journal := qualSP224State(t, a.args.Accounts)
			policy, err := reader.ReadSupplyAction(h, view, current.hash)
			require.ErrorIs(t, err, unavailable)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 1, plane.calls)
			require.Equal(t, 2, afterPlane)
			require.Zero(t, base.calls)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}
