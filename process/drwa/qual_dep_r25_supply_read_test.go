package drwa

import (
	"testing"

	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

// Only bounded data are returned by this isolated resource probe. It
// cannot make the original authentication valid or approve supply.
type depR25SupplyResourceData struct {
	header  *HeaderTimeContext
	auth    *nativeValidation.NativeOriginalSourceAuthorization
	lengths [2]int
	data    nativeInitialSupplyResources
	calls   int
	t       *testing.T
}

func (r *depR25SupplyResourceData) IsInterfaceNil() bool { return r == nil }
func (r *depR25SupplyResourceData) InitialSupplyResources(h *HeaderTimeContext, a *nativeValidation.NativeOriginalSourceAuthorization, lengths [2]int) (nativeInitialSupplyResources, error) {
	r.calls++
	require.Same(r.t, r.header, h)
	require.Same(r.t, r.auth, a)
	require.Equal(r.t, r.lengths, lengths)
	return r.data, nil
}

func TestDepR25InitialSupplyResourceReadBounds(t *testing.T) {
	_, _, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher, Coordinator: n.coord, RecordBytes: 4096, Dependencies: n.gate, Setup: setup})
	require.NoError(t, err)
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	ingress.policy = &f6UnavailableSupplyActionPolicy{}
	ingress.programme = &f09ProgrammeOwner{}
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	valid := initialSupplyPhysicalLimits{recordBytes: 100, amountBytes: 10, certificateBytes: 100, members: 3, argumentBytes: 100}
	for _, tc := range []struct {
		name    string
		lengths [2]int
		limits  initialSupplyPhysicalLimits
		gas     uint64
		wantErr error
	}{
		{"invalid resource model", [2]int{20, 30}, initialSupplyPhysicalLimits{}, 10, errSupplyAccounting},
		{"outside shape budget", [2]int{60, 41}, valid, 10, errSupplyAccounting},
		{"no first argument", [2]int{0, 30}, valid, 10, errSupplyAccounting},
		{"no gate charge", [2]int{60, 40}, valid, 0, ErrCarrierUnderfunded},
		{"exact bounded shape", [2]int{60, 40}, valid, 10, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &depR25SupplyResourceData{t: t, header: n.context, auth: auth, lengths: tc.lengths, data: nativeInitialSupplyResources{limits: tc.limits, gateGas: tc.gas}}
			ingress.resources = probe
			root, journal := qualSP224State(t, n.store)
			result, e := ingress.InitialSupplyResources(n.context, auth, tc.lengths)
			if tc.wantErr != nil {
				require.ErrorIs(t, e, tc.wantErr)
				require.Equal(t, nativeInitialSupplyResources{}, result)
			} else {
				require.NoError(t, e)
				require.Equal(t, probe.data, result)
				// Resource data are not native authorization: the empty original and
				// authentication still cannot yield a supply plan.
				plan, e := ingress.VerifiedInitialSupply(n.context, nil, auth, nil, result.limits)
				require.ErrorIs(t, e, errSupplyAccounting)
				require.Equal(t, nativeInitialSupply{}, plan)
			}
			require.Equal(t, 1, probe.calls)
			require.Zero(t, ingress.policy.(*f6UnavailableSupplyActionPolicy).calls)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestDepR25RetainedSupplyRejectsDifferentParent(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash, activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType, supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			root, journal := qualSP224State(t, a.args.Accounts)
			prior := a.inputs().finality.holderPrior
			data, err := readNativeRetainedSetupState(h, setup, prior, view, binding)
			require.NoError(t, err)
			require.NotEmpty(t, data.supply)
			changed := binding.clone()
			changed.PredecessorRoot[0] ^= 1
			missing, err := readNativeRetainedSetupState(h, setup, prior, view, changed)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, nativeRetainedSetupState{}, missing)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

// A current native binding and initialized supply are still insufficient
// for first issuance: the competent policy must not be consulted where
// independent native admin facts are absent.
func TestDepR25CurrentSupplyReadMissingAdminFacts(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash, activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType, supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			in := a.inputs()
			plane := &dep2PlaneReadbackSupplier{t: t, header: h, want: binding.clone()}
			// Detached read consumer, never connected to a supply writer.
			detached := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source, finality: in.finality, nativeCurrent: in.nativeCurrent, plane: plane}
			base := &f6UnavailableSupplyActionPolicy{}
			reader := &nativeInitialSupplyCurrentPolicy{admission: detached, setup: setup, base: base}
			root, journal := qualSP224State(t, a.args.Accounts)
			require.Error(t, verifyNativeFirstSupplyAdminFacts(setup, view, ceb))
			policy, err := reader.ReadSupplyAction(h, view, current.hash)
			require.Error(t, err)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 1, plane.calls)
			require.Zero(t, base.calls)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}
