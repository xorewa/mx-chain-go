package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// P3-073 (nativeInitialSupplyActionPolicy.go:267). On the retained SETUP
// origin fixture (qualF2NativeHolderCurrentControlRetainedSetup) the plane
// is the labelled synthetic SP2-58 observation of
// qual_claude_f09_p3_action_policy_test.go L742-749 and the origin is an
// actual local EOA, so the facts reader reaches the registered F07 pair.
// No F07 decision exists: its refusal is final, and it is not replaced by
// the later, distinct C-N3 emergency refusal.
func TestQualClaudeR31P3FactsKeepHolderFactorRefusal(t *testing.T) {
	reached := false
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash, activation: "Active",
				lifecycle: "SETUP", tokenType: ceb.tokenType, supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard,
				closurePlan: ceb.closurePlan}
			store := a.args.Accounts
			root, journal := qualSP224State(t, store)
			if a.VerifyLocalHolderEOA(view.supplyOrigin) != nil {
				// Labelled synthetic local EOA at the SETUP origin, reverted
				// below; it is not a holder fact or an authority.
				account, e := store.LoadAccount(view.supplyOrigin)
				require.NoError(t, e)
				require.NoError(t, store.SaveAccount(account.(state.UserAccountHandler)))
			}
			defer func() {
				require.NoError(t, store.RevertToSnapshot(journal))
				after, afterJournal := qualSP224State(t, store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
			}()
			require.NoError(t, a.VerifyLocalHolderEOA(view.supplyOrigin), "B3 holds")

			in := a.inputs()
			for _, tc := range []struct {
				name      string
				admission func(HolderDecisionPlane) *HolderDecisionAdmission
			}{
				{"installed F07 owner without decisions", func(plane HolderDecisionPlane) *HolderDecisionAdmission {
					a.mut.Lock()
					a.plane = plane
					a.mut.Unlock()
					return a
				}},
				{"admission without an installed F07 owner", func(plane HolderDecisionPlane) *HolderDecisionAdmission {
					return &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source, finality: in.finality,
						nativeCurrent: in.nativeCurrent, plane: plane}
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					plane := &dep2PlaneReadbackSupplier{t: t, header: h, want: binding.clone()}
					admission := tc.admission(plane)
					defer func() {
						a.mut.Lock()
						a.plane = nil
						a.mut.Unlock()
					}()
					// Each later reader refuses on its own, with distinct errors.
					holderFactors := verifyNativeFirstSupplyHolderFactors(admission, h, view)
					require.Error(t, holderFactors)
					require.ErrorIs(t, holderFactors, ErrHolderDecisionAdmission, "the exact F07 refusal sentinel")
					require.NotErrorIs(t, holderFactors, ErrEmergencyHead)
					emergency := admission.verifyNativeTokenSupplyIncreaseClearance(h, view, current, binding)
					require.ErrorIs(t, emergency, ErrEmergencyHead)
					require.NotErrorIs(t, emergency, holderFactors)

					ingress, e := NewClassifiedNativeInitialSupplyIngress(setup, admission)
					require.NoError(t, e)
					policy, e := ingress.newClassifiedInitialSupplyActionPolicy(nil)
					require.NoError(t, e)
					facts, e := policy.nativeFacts(h, view)
					require.Equal(t, holderFactors, e)
					require.ErrorIs(t, e, ErrHolderDecisionAdmission)
					require.NotErrorIs(t, e, ErrEmergencyHead)
					require.Equal(t, nativeInitialSupplyActionFacts{}, facts)
					require.Equal(t, 1, plane.calls, "the reader reached the facts after the plane")
					reached = true
				})
			}
		})
	require.True(t, reached)
}

// P3-074 (nativeInitialSupplyActionPolicy.go:272). On the synthetic holder
// world with the SETUP origin as the holder of both labelled synthetic FINAL
// F07 decisions (qual_claude_holder_synthetic_test.go bothFinal), the plane
// (labelled synthetic claudeHolderPlane), B3 and the C1/C4/D1 holder factors
// all hold. The world registers no token emergency replica class, so the
// E1 C-N3 reader refuses, and that refusal is final.
func TestQualClaudeR31P3FactsKeepEmergencyRefusal(t *testing.T) {
	origin := sp241SHolder(t, 0)
	c := newClaudeHolderWorldWithOrigin(t, 0, true, bytes.Clone(origin))
	views, ctx := c.bothFinal()
	defer c.clock.End(ctx)
	token, holder := views[HolderEligibilityDecision].Token, views[HolderEligibilityDecision].Holder
	require.Equal(t, origin, holder)
	require.Equal(t, origin, c.w.ceb.body.supplyOrigin)
	self := c.a.args.Coordinator.SelfId()
	require.Equal(t, self, c.w.ceb.body.supplyOriginShard)
	view := lifecycleReadView{token: bytes.Clone(token), cebHash: bytes.Clone(c.w.ceb.hash), cebEpoch: registrationGenesisEpoch,
		activation: "Active", lifecycle: "SETUP", tokenType: c.w.ceb.body.tokenType, supplyOrigin: bytes.Clone(origin),
		supplyOriginShard: self, closurePlan: bytes.Clone(c.w.ceb.body.closurePlan)}
	root, journal := qualSP224State(t, c.n.store)

	// Every earlier factor holds on its own.
	require.NoError(t, c.a.VerifyLocalHolderEOA(origin), "B3")
	before := c.plane.calls
	require.NoError(t, verifyNativeFirstSupplyHolderFactors(c.a, ctx, view), "C1/C4/D1")
	holderFactorPlaneReads := c.plane.calls - before
	_, registered := c.n.imp.args.Classes[EmergencyHeadKeyPrefix]
	require.False(t, registered, "no token emergency replica class is installed")

	ingress, err := NewClassifiedNativeInitialSupplyIngress(c.w.setup, c.a)
	require.NoError(t, err)
	policy, err := ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	planeCalls := c.plane.calls
	facts, err := policy.nativeFacts(ctx, view)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, nativeInitialSupplyActionFacts{}, facts)
	// Its own plane read, then the holder factors' own reads: the reader
	// reached E1 after every earlier factor.
	require.Equal(t, planeCalls+1+holderFactorPlaneReads, c.plane.calls)
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
