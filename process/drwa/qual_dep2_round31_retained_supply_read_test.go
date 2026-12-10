package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// The original setup and its committed parent are real local component
// writers. A non-origin shard has no SupplyState; its PositionTrackingState
// still has an independent read budget, and loss of native activation during
// the final recheck must return no partial observation. No issuance runs.
func TestDep2Round31RetainedSetupPositionBudgetAndRecheck(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, false,
		func(a *HolderDecisionAdmission, header *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			prior := a.inputs().finality.holderPrior
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			require.NotEqual(t, view.supplyOriginShard, setup.args.Coordinator.SelfId())
			root, journal := qualSP224State(t, a.args.Accounts)
			first, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
			require.NoError(t, err)
			require.Empty(t, first.supply)
			require.NotEmpty(t, first.positions)

			t.Run("position read budget is independent of local supply", func(t *testing.T) {
				key, err := setup.records.outerKey(positionTrackingPrefix, view.token)
				require.NoError(t, err)
				require.Greater(t, len(first.positions), len(key))
				limit := setup.codec.maxBytes
				setup.codec.maxBytes = len(first.positions) - 1
				defer func() { setup.codec.maxBytes = limit }()
				got, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Equal(t, nativeRetainedSetupState{}, got)
			})

			t.Run("native activation service withdrawn only at final recheck", func(t *testing.T) {
				activation := prior.activation
				defer func() { prior.activation = activation }()
				unavailable := errors.New("test-only native activation service withdrawn")
				var calls int
				prior.activation = func(epoch uint32, round uint64) error {
					calls++
					if calls == 2 {
						return unavailable
					}
					return activation(epoch, round)
				}
				got, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
				require.ErrorIs(t, err, unavailable)
				require.Equal(t, nativeRetainedSetupState{}, got)
				require.Equal(t, 2, calls)
			})

			again, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
			require.NoError(t, err)
			require.Equal(t, first, again)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}
