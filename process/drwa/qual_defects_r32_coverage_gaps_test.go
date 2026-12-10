package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Loss of the native current-control owner after the local lifecycle reader
// is constructed must not publish a source outcome or reach the carrier.
// This is an offline refusal fixture, not a source authorization or removal
// of the production check.
func TestQualDefectsR32DirectSourceCurrentUnavailable(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	_, identity := w.identity(t)
	require.True(t, w.auth.MatchesOriginal(w.tx, w.setup.args.Coordinator.SelfId()))
	current := &claudeDirectFTCurrent{binding: cloneDirectBinding(w.binding)}
	source := &claudeDirectFTSourceOwner{identity: identity, limits: claudeDirectFTLimits, payload: bytes.Clone(w.payload)}
	owner := w.executeOwner(current, source)
	a := w.c.a
	require.NotNil(t, a.inputs().nativeCurrent)
	_, _, reader, err := w.setup.localState(current)
	require.NoError(t, err)
	_, err = a.NativeHolderPolicy().directPolicyForOriginal(reader.current)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)

	a.mut.Lock()
	saved := a.nativeCurrent
	a.nativeCurrent = nil
	a.mut.Unlock()
	defer func() {
		a.mut.Lock()
		a.nativeCurrent = saved
		a.mut.Unlock()
	}()
	out, err := owner.executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), w.auth)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, out)
	require.Equal(t, 1, current.bindings)
	require.Same(t, w.ctx, current.gotHeader)
	require.Equal(t, w.token, current.gotToken)
	require.Zero(t, source.verifyCalls+source.physicalCalls+source.readinessCalls+source.reserveCalls+source.finishCalls+source.readCalls)
	w.absent(t, identity)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Ordinary account role bytes and the retained SETUP records do not supply
// F07 facts. This fixture deliberately has no competent policy or supply
// writer. It asserts the next native independent refusal after admin facts.
func TestQualDefectsR32CurrentSupplyAdminFactsWithoutF07(t *testing.T) {
	origin := bytes.Clone(qualContainmentAddress)
	coord := sp238SCoordinator(t, 0)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType, b.supplyOrigin, b.supplyOriginShard = uint32(core.Fungible), origin, coord.ComputeId(origin)
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{
			core.ESDTRoleLocalBurn: {origin}, core.ESDTRoleLocalMint: {origin},
		}, core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint)
	})
	qualF2NativeHolderCurrentControlRetainedSetupWith(t, true, ceb, func(n *sp238SNode, setup *SetupShard) {
		// Test-only ordinary role provisioning data; no certificate, policy,
		// mint or supplied FINAL outcome.
		sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), ceb.body.token...), []byte{0, 1})
		account, err := n.store.LoadAccount(origin)
		require.NoError(t, err)
		raw, err := setup.codec.marshaller.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleLocalBurn), []byte(core.ESDTRoleLocalMint)}})
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(append([]byte(adminRolesKeyPrefix), ceb.body.token...), raw))
		require.NoError(t, n.store.SaveAccount(account))
	}, func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
		setup := a.args.Setup.(*SetupShard)
		view := lifecycleReadView{token: ceb.body.token, cebEpoch: ceb.body.epoch, cebHash: current.hash,
			activation: "Active", lifecycle: "SETUP", tokenType: ceb.body.tokenType, supplyOrigin: origin,
			supplyOriginShard: ceb.body.supplyOriginShard, closurePlan: ceb.body.closurePlan}
		in := a.inputs()
		root, journal := qualSP224State(t, a.args.Accounts)
		retained, err := readNativeRetainedSetupState(h, setup, in.finality.holderPrior, view, binding)
		require.NoError(t, err)
		require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, view, retained))
		require.NoError(t, verifyNativeFirstSupplyAdminFacts(setup, view, ceb.body))
		plane := &dep2PlaneReadbackSupplier{t: t, header: h, want: binding.clone()}
		readOnly := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source,
			finality: in.finality, nativeCurrent: in.nativeCurrent, plane: plane}
		base := &f6UnavailableSupplyActionPolicy{}
		reader := &nativeInitialSupplyCurrentPolicy{admission: readOnly, setup: setup, base: base}
		require.Nil(t, readOnly.NativeHolderPolicy())
		policy, err := reader.ReadSupplyAction(h, view, current.hash)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		require.Equal(t, supplyActionPolicy{}, policy)
		require.Equal(t, 1, plane.calls)
		require.Zero(t, base.calls)
		after, afterJournal := qualSP224State(t, a.args.Accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	})
}

// A combined existing labelled read-only facts fixture lacks PA/SA material.
// The bound read must propagate that independent failure after facts, not
// return a composed policy. No selected policy or mint path is installed.
func TestQualDefectsR32BoundSupplyFactsWithoutAuthorityMaterial(t *testing.T) {
	f := newClaudeR31P3FullFacts(t)
	f.requireFull(t)
	facts, err := f.reader.nativeFacts(f.ctx, f.view)
	require.NoError(t, err)
	body := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
		token: bytes.Clone(f.view.token), cebHash: bytes.Clone(f.view.cebHash), origin: bytes.Clone(f.view.supplyOrigin),
		epoch: f.view.cebEpoch, family: f.view.tokenType, quantity: big.NewInt(20), validFrom: 1, validUntil: 2,
		evidence: sp226Hash([]byte("TEST ONLY detached read"))}
	input := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: bytes.Clone(body.origin),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(body.origin), CallValue: big.NewInt(0), CallType: vm.DirectCall,
			Arguments: [][]byte{bytes.Clone(body.token), body.quantity.Bytes()}}}
	bound, err := f.reader.bindAuthenticatedOrigin(body.origin, body, input, claudeF09P3Limits())
	require.NoError(t, err)
	require.True(t, bound.matchesView(f.view))
	material, err := readNativeSupplyAuthorityMaterial(facts.current, f.c.a.args.AuthorityMaterialLimits)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeSupplyAuthorityMaterial{}, material)
	require.Nil(t, f.reader.selection)
	policy, err := bound.ReadSupplyAction(f.ctx, f.view, bytes.Clone(bound.digest))
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)
	f.requireUnchanged(t)
}
