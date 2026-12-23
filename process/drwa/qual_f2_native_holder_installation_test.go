package drwa

import (
	"errors"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Actual registered class, native store, local CEB and evaluated execution;
// no current proof, authority, route-material or price owner is installed.
func TestQualF2NativeHolderPolicyRequiresOwningSources(t *testing.T) {
	w := sp241SNewOn(t, 0, "preserve-and-close", "OPEN")
	n := newSP222Node(t, 0, true)
	n.store = w.n.store
	holder := w.holder
	account, err := n.store.LoadAccount(holder)
	require.NoError(t, err)
	require.NoError(t, n.store.SaveAccount(account))
	_, err = n.store.Commit()
	require.NoError(t, err)

	args := n.imp.args
	args.Accounts = n.store
	var activationErr error
	args.Activation = func(uint32, uint64) error { return activationErr } // existing labelled block fixture
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: w.n.coord, RecordBytes: args.MaxRecordBytes, Dependencies: w.n.gate, Setup: w.setup,
	})
	require.NoError(t, err)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, n.store)))
	require.NoError(t, a.SetFence(w.n.gate))
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	classes := writer.FinalityClasses()
	require.Nil(t, a.NativeHolderPolicy())
	// A not-yet-bound local admission is not available to a native consumer.
	unbound := &NativeHolderPolicy{}
	args.Classes = classes
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	// These are existing normal component fixture quantities, not an actual
	// approved/installed gas tariff or live admission.
	require.ErrorIs(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, nil, 32, 19), ErrHolderDecisionAdmission)
	require.Nil(t, a.NativeHolderPolicy())
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 32, 19))
	p := a.NativeHolderPolicy()
	require.NotNil(t, p)
	require.Same(t, writer.profile, classes[holderProfileKeyPrefix])
	require.Same(t, writer.decision, classes[HolderDecisionKeyPrefix])
	require.False(t, p.IsInterfaceNil())
	require.True(t, (*NativeHolderPolicy)(nil).IsInterfaceNil())
	require.Nil(t, (*HolderDecisionAdmission)(nil).NativeHolderPolicy())
	require.ErrorIs(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 32, 19), ErrHolderDecisionAdmission)

	header := n.next(false)
	require.NoError(t, header.SetTimeStamp(20))
	require.NoError(t, n.begin(header))
	defer n.imp.EndBlock(false)
	ctx, err := clock.Begin(header)
	require.NoError(t, err)
	defer clock.End(ctx)
	root, journal := qualSP224State(t, n.store)
	codec, err := newHolderRecordCodec(a.codec, 2048)
	require.NoError(t, err)
	key, err := codec.profileKey(holder)
	require.NoError(t, err)
	profile, err := codec.profileBody(0)
	require.NoError(t, err)
	token := []byte(sp238SToken)
	// The actual unpublished plane binding remains unavailable before
	// either control owner is installed. Nothing substitutes for it.
	incomplete := a.inputs()
	require.Nil(t, incomplete.nativeCurrent)
	require.Nil(t, incomplete.plane)
	require.ErrorIs(t, a.verifyHolderPlane(incomplete, ctx, token, 1, nil, nil, nil), ErrHolderDecisionAdmission)
	_, err = a.verifyNativeHolderPlane(incomplete, ctx, token, 1, nil, nil, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	unavailableRoot, unavailableJournal := qualSP224State(t, n.store)
	require.Equal(t, root, unavailableRoot)
	require.Equal(t, journal, unavailableJournal)
	dk, err := HolderDecisionKey(HolderEligibilityDecision, token, holder)
	require.NoError(t, err)
	body, err := a.codec.frame(token, holder, qualA38U64(1), qualA38U64(1), qualA38U64(0),
		[]byte{1}, []byte{1}, []byte{1}, []byte{0}, []byte{0}, qualA38U64(10), qualA38U64(200),
		sp226Hash([]byte("labelled-case")), qualA38U64(1))
	require.NoError(t, err)
	charge := func(uint64) error { t.Fatal("unadmitted class must not charge"); return nil }
	require.ErrorIs(t, n.imp.Stage(key, 1, nil, profile, charge), ErrHolderDecisionAdmission)
	require.ErrorIs(t, n.imp.Stage(dk, 1, nil, body, charge), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.profile.VerifyPromotion(key, 1, nil, profile), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.decision.VerifyPromotion(dk, 1, nil, body), ErrHolderDecisionAdmission)
	require.Zero(t, writer.profile.FinalizationGas(len(profile), 0))
	require.Zero(t, writer.decision.FinalizationGas(len(body), 0))
	_, err = writer.profile.CurrentHolderFinalProfile(ctx, holder)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = writer.decision.CurrentHolderFinalState(ctx, HolderDecisionView{Class: HolderEligibilityDecision, Token: token, Holder: holder, Key: dk, CEBEpoch: 1})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.decision.VerifyHolderProfileComposition(writer.profile, HolderDecisionView{}, nil, nil, nil, nil, nil), ErrHolderDecisionAdmission)
	binding := positionTransferBinding{token: token, epoch: 1, cebHash: w.ceb.hash}
	require.Error(t, w.n.gate.VerifyCurrentizedTarget(token, 1, w.ceb.hash))
	var unavailableGate *LocalDependencyGate
	require.ErrorIs(t, unavailableGate.VerifyCurrentizedTarget(token, 1, w.ceb.hash), errRequalification)
	read := func() error { return a.VerifyLocalHolderEOA(holder) }
	unbound.admission, err = NewHolderDecisionAdmission(a.args)
	require.NoError(t, err)
	require.ErrorIs(t, unbound.withDirectCurrent(ctx, binding, read), errDirectHolderRoute)
	require.ErrorIs(t, p.withDirectCurrent(nil, binding, read), errDirectHolderRoute)
	activationErr = errors.New("labelled native activation unavailable")
	require.ErrorIs(t, p.withDirectCurrent(ctx, binding, read), activationErr)
	activationErr = nil
	otherEpoch := positionTransferBinding{token: token, epoch: 2, cebHash: w.ceb.hash}
	require.Error(t, p.withDirectCurrent(ctx, otherEpoch, read))
	unselected := positionTransferBinding{token: token, epoch: 1}
	require.ErrorIs(t, p.withDirectCurrent(ctx, unselected, read), errDirectHolderRoute)
	require.Error(t, p.VerifyDirectHolderProfile(ctx, binding, directHolderRouteProfile{}))
	// A current local CEB and ordinary OPEN lifecycle can support the local
	// read boundary, but not the missing programme policy or clearance.
	require.NoError(t, p.withDirectCurrent(ctx, binding, func() error { return a.VerifyLocalHolderEOA(holder) }))
	require.Error(t, p.VerifyDirectHolderProfile(ctx, binding, p.routeProfile))
	// Borrow the actual original current lifecycle reader for the direct
	// route. An inactive original cannot be replaced by a fresh containment.
	in := a.inputs()
	currentHost, err := newSetupCurrentHost(a.codec, in.source, a.args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(a.args.Accounts, a.codec.marshaller, a.codec.hasher, a.codec.maxBytes, a.codec.maxBytes/2, currentHost)
	require.NoError(t, err)
	original := &RollbackContainment{stores: []state.AccountsAdapter{a.args.Accounts}, nativeOwned: true}
	reader, err := newCurrentLifecycleReader(current, original, in.source, a.args.Coordinator)
	require.NoError(t, err)
	_, err = p.directPolicyForOriginal(nil)
	require.ErrorIs(t, err, errDirectHolderRoute)
	borrowed, err := p.directPolicyForOriginal(reader)
	require.NoError(t, err)
	require.False(t, borrowed.IsInterfaceNil())
	// Nil consumers and a detached original reader supply no policy or
	// native authentication. They cannot turn a local CEB into authority.
	require.ErrorIs(t, (*nativeOriginalHolderPolicy)(nil).VerifyDirectHolderProfile(ctx, binding, p.routeProfile), errDirectHolderRoute)
	require.ErrorIs(t, (*nativeOriginalHolderPolicy)(nil).VerifyDirectHolderRestrictions(ctx, binding, holder, holder), errDirectHolderRoute)
	_, e := (*nativeOriginalHolderPolicy)(nil).CurrentDirectHolderFactors(ctx, binding, holder, holder, directHolderHeads{}, directHolderHeads{})
	require.ErrorIs(t, e, errDirectHolderRoute)
	_, e = p.directPolicyForAuthenticatedOriginal(nil, nil, nil)
	require.ErrorIs(t, e, errDirectHolderRoute)
	_, e = p.directPolicyForAuthenticatedOriginal(reader, nil, nil)
	require.ErrorIs(t, e, errDirectHolderRoute)
	require.ErrorIs(t, (*NativeHolderPolicy)(nil).verifyCurrentC01DirectProfile(ctx, binding), errDirectHolderRoute)
	require.ErrorIs(t, unbound.verifyCurrentC01DirectProfile(ctx, binding), errDirectHolderRoute)
	require.Error(t, p.verifyCurrentC01DirectProfile(ctx, otherEpoch))
	require.Error(t, p.verifyCurrentC01DirectProfile(ctx, binding))

	require.True(t, (*nativeOriginalHolderPolicy)(nil).IsInterfaceNil())
	require.Error(t, borrowed.VerifyDirectHolderProfile(ctx, binding, p.routeProfile))
	require.ErrorIs(t, (*nativeOriginalHolderPolicy)(nil).VerifyCurrentDirectSourceHolderFactors(ctx, binding, holder, directHolderHeads{}), errDirectHolderRoute)
	require.ErrorIs(t, (&nativeOriginalHolderPolicy{}).VerifyCurrentDirectSourceHolderFactors(ctx, binding, holder, directHolderHeads{}), errDirectHolderRoute)
	require.Error(t, borrowed.VerifyCurrentDirectSourceHolderFactors(ctx, binding, holder, directHolderHeads{}))
	originalHost := &nativeDirectHolderHost{policy: borrowed, profile: p.routeProfile}
	require.Error(t, original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(original, a.args.Accounts, func() error {
			require.NoError(t, p.withDirectCurrentOn(reader, ctx, binding, read))
			gas, e := originalHost.GateGas(binding, ctx)
			require.Zero(t, gas)
			require.Error(t, e)
			_, e = borrowed.CurrentDirectHolderFactors(ctx, binding, holder, holder, directHolderHeads{}, directHolderHeads{})
			require.Error(t, e)
			require.ErrorIs(t, borrowed.VerifyCurrentDirectSourceHolderFactors(ctx, binding, holder, directHolderHeads{}), ErrHolderDecisionAdmission)
			require.ErrorIs(t, borrowed.VerifyCurrentDirectSourceHolderFactors(ctx, binding, sp241SHolder(t, 1), directHolderHeads{}), ErrHolderDecisionAdmission)
			return borrowed.VerifyDirectHolderRestrictions(ctx, binding, holder, holder)
		})
	}))
	require.False(t, original.running)
	require.Empty(t, original.outputs)
	// The recipient uses the same actual original lifecycle/rollback owner,
	// same leased header and exact carrier CEB and dependency commitments.
	// No actual current holder proof is provisioned here.
	dependency := w.ceb.commitment(t)
	// The concrete recipient restrictions entry is the original route's
	// gate, not another lifecycle owner. Valid local OPEN data cannot
	// supply the unavailable native source effect or competent policy.
	require.ErrorIs(t, p.VerifyNativeRecipientRestrictions(reader, ctx,
		nativeRecipientCurrentBinding{epoch: 1, hash: binding.cebHash, dependencies: dependency, position: binding}, nil), errDirectHolderRoute)
	require.ErrorIs(t, original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(original, a.args.Accounts, func() error {
			gate := &nativeRecipientSettlementGate{selected: nativeValueOriginal{header: ctx, token: token, destination: holder},
				current: nativeRecipientCurrentBinding{epoch: 1, hash: binding.cebHash, dependencies: dependency, position: binding},
				policy:  p, reader: reader}
			require.ErrorIs(t, p.VerifyNativeRecipientRestrictions(reader, ctx, gate.current, nil), errDirectHolderRoute)
			return gate.verifyRestrictions()
		})
	}), errDirectHolderRoute)
	require.False(t, original.running)
	require.Empty(t, original.outputs)
	require.ErrorIs(t, checkOwnedNativeDestinationHolderFactors(nil, reader, ctx, token, 1, binding.cebHash, dependency, holder, nil), errForwardEligibilityFactor)
	require.ErrorIs(t, checkOwnedNativeDestinationHolderFactors(nil, reader, ctx, token, 1, binding.cebHash, dependency, holder, unbound), errForwardEligibilityFactor)
	require.ErrorIs(t, checkOwnedNativeDestinationHolderFactors(nil, nil, ctx, token, 1, binding.cebHash, dependency, holder, p), errForwardEligibilityFactor)
	require.Error(t, checkOwnedNativeDestinationHolderFactors(nil, reader, ctx, token, 1, binding.cebHash, dependency, holder, p))
	for _, tc := range []struct {
		name       string
		header     *HeaderTimeContext
		hash, deps []byte
	}{
		{"selected-current", ctx, binding.cebHash, dependency},
		{"different-ceb", ctx, sp226Hash([]byte("different ordinary CEB")), dependency},
		{"different-dependencies", ctx, binding.cebHash, sp226Hash([]byte("different ordinary dependencies"))},
		{"unavailable-header", nil, binding.cebHash, dependency},
	} {
		t.Run("native-recipient-"+tc.name, func(t *testing.T) {
			before, beforeJournal := qualSP224State(t, n.store)
			err := original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, checkOwnedNativeDestinationHolderFactors(op, reader, tc.header, token, 1, tc.hash, tc.deps, holder, p)
			})
			require.Error(t, err)
			if tc.name == "selected-current" {
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			}
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, beforeJournal, afterJournal)
			require.False(t, original.running)
			require.Empty(t, original.outputs)
		})
	}
	for _, tc := range []struct {
		policy *NativeHolderPolicy
		header *HeaderTimeContext
		hash   []byte
	}{
		{nil, ctx, binding.cebHash},
		{unbound, ctx, binding.cebHash},
		{p, nil, binding.cebHash},
		{p, ctx, nil},
		{p, ctx, binding.cebHash},
	} {
		marked, control, eligibility, crime, err := tc.policy.currentDestinationFactorsForCEB(tc.header, token, holder, 1, tc.hash)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		require.False(t, marked)
		require.Zero(t, control)
		require.Nil(t, eligibility)
		require.Nil(t, crime)
	}
	// The actual native source gate must refuse even when ordinary fixture
	// storage supplies both well-formed FINAL envelopes. They are read-only
	// data, not independent canonical current authority. No effect owner
	// may be reached and the original rollback restores the whole journal.
	uncalled := &f2UncalledNativeSourceEffectOwner{}
	remote := sp241SHolder(t, 1)
	beforeSource, beforeSourceJournal := qualSP224State(t, n.store)
	err = original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(original, a.args.Accounts, func() error {
			for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
				request := HolderDecisionRequest{Class: class, Token: token, Holder: holder, CEBEpoch: 1, Version: 1}
				logical, e := HolderDecisionKey(class, token, holder)
				require.NoError(t, e)
				encoded, e := a.heads.encode(pendingFinalCandidate{key: logical, version: 1,
					body: f2ProfileDecisionBody(t, codec, request, 0, true), origin: n.tipHash})
				require.NoError(t, e)
				physical, e := a.heads.key("final", logical)
				require.NoError(t, e)
				qualRecordPut(t, n.store, physical, encoded)
			}
			gate := &nativeDirectFTSourceGate{owner: uncalled, policy: borrowed, reader: &setupLocalStateReader{current: reader},
				header: ctx, binding: binding, accounting: &nativeValueSourceAccounting{source: holder, destination: remote},
				quantity: big.NewInt(1)}
			parsed := &vmcommon.ParsedESDTTransfers{RcvAddr: remote, ESDTTransfers: []*vmcommon.ESDTTransfer{{
				ESDTTokenName: token, ESDTTokenType: uint32(core.Fungible), ESDTTokenNonce: 0, ESDTValue: big.NewInt(1),
			}}}
			e := gate.CheckTransfer(core.BuiltInFunctionESDTTransfer, holder, parsed, nil)
			require.ErrorIs(t, e, ErrHolderDecisionAdmission)
			require.Nil(t, gate.identity)
			require.Zero(t, uncalled.calls)
			return e
		})
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	afterSource, afterSourceJournal := qualSP224State(t, n.store)
	require.Equal(t, beforeSource, afterSource)
	require.Equal(t, beforeSourceJournal, afterSourceJournal)
	require.Empty(t, original.outputs)

	// Exercise the component-only direct-route host observation of the installed
	// policy. Unresolved CEB profile and price ownership yields no charge or admission.
	host := &nativeDirectHolderHost{policy: p, profile: p.routeProfile}
	gas, err := host.GateGas(binding, ctx)
	require.Error(t, err)
	require.Zero(t, gas)
	require.Error(t, host.VerifyForward(binding, holder, holder, directHolderHeads{}, directHolderHeads{}, ctx))
	foreign := sp241SHolder(t, 1)
	require.ErrorIs(t, p.VerifyDirectHolderRestrictions(ctx, binding, foreign, holder), ErrHolderDecisionAdmission)
	require.ErrorIs(t, p.VerifyDirectHolderRestrictions(ctx, binding, holder, foreign), ErrHolderDecisionAdmission)
	require.Error(t, p.VerifyDirectHolderRestrictions(ctx, binding, holder, holder))
	_, err = p.CurrentDirectHolderFactors(ctx, binding, holder, holder, directHolderHeads{}, directHolderHeads{})
	require.Error(t, err)
	// Closing the evaluated header lease is a normal native lifecycle event;
	// even the same still-active importer origin cannot supply a current read.
	clock.End(ctx)
	require.Error(t, p.withDirectCurrent(ctx, binding, read))
	n.imp.EndBlock(false)
	err = p.withDirectCurrent(ctx, binding, read)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// A normal shard with an EOA but without the protected system account has
// no decision. The native missing-account result is an ordinary typed refusal,
// not a fabricated negative record or a successful empty decision.
func TestQualF2NativeHolderPolicyAbsentSystemAccount(t *testing.T) {
	n := newSP222Node(t, 0, false)
	holder := sp241SHolder(t, 0)
	account, err := n.store.LoadAccount(holder)
	require.NoError(t, err)
	require.NoError(t, n.store.SaveAccount(account))
	_, err = n.store.Commit()
	require.NoError(t, err)
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil } // normal labelled block fixture
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: args.MaxRecordBytes,
		Dependencies: sp238Gate(t, n.store), Setup: &SetupShard{},
	})
	require.NoError(t, err)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, n.store)))
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	args.Classes = writer.FinalityClasses()
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	header := n.next(false)
	require.NoError(t, header.SetTimeStamp(20))
	require.NoError(t, n.begin(header))
	defer n.imp.EndBlock(false)
	ctx, err := clock.Begin(header)
	require.NoError(t, err)
	defer clock.End(ctx)
	before, journal := qualSP224State(t, n.store)
	marked, epoch, e, c, err := a.NativeHolderPolicy().CurrentDestinationHolderFactors([]byte(sp238SToken), holder, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.False(t, marked)
	require.Zero(t, epoch)
	require.Nil(t, e)
	require.Nil(t, c)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

// Before OPEN the current native lifecycle is not a direct transfer route;
// even after OPEN an absent F07 fence owner does not become a clear fence.
// Both cases use the native shard, original importer and real lifecycle reader.
func TestQualF2NativeHolderPolicyLifecycleAndFenceAvailability(t *testing.T) {
	for _, phase := range []string{"SETUP", "OPEN"} {
		t.Run(phase, func(t *testing.T) {
			w := sp241SNewOn(t, 0, "preserve-and-close", phase)
			n := newSP222Node(t, 0, true)
			n.store = w.n.store
			holder := w.holder
			account, err := n.store.LoadAccount(holder)
			require.NoError(t, err)
			require.NoError(t, n.store.SaveAccount(account))
			_, err = n.store.Commit()
			require.NoError(t, err)
			args := n.imp.args
			args.Accounts = n.store
			args.Activation = func(uint32, uint64) error { return nil } // labelled block fixture
			a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
				Coordinator: w.n.coord, RecordBytes: args.MaxRecordBytes, Dependencies: w.n.gate, Setup: w.setup,
			})
			require.NoError(t, err)
			clock, flags := qualHeaderTimeOwnerAndFlags(t)
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
			require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, n.store)))
			writer, err := NewHolderNativeWriter(a)
			require.NoError(t, err)
			args.Classes = writer.FinalityClasses()
			n.imp, err = NewFinalityImport(args)
			require.NoError(t, err)
			require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
			header := n.next(false)
			require.NoError(t, header.SetTimeStamp(20))
			require.NoError(t, n.begin(header))
			defer n.imp.EndBlock(false)
			ctx, err := clock.Begin(header)
			require.NoError(t, err)
			defer clock.End(ctx)
			root, journal := qualSP224State(t, n.store)
			binding := positionTransferBinding{token: []byte(sp238SToken), epoch: 1, cebHash: w.ceb.hash}
			p := a.NativeHolderPolicy()
			require.ErrorIs(t, p.VerifyNativeRecipientRestrictions(nil, ctx, nativeRecipientCurrentBinding{}, nil), errDirectHolderRoute)
			require.ErrorIs(t, p.VerifyDirectHolderRestrictions(ctx, binding, holder, holder), errDirectHolderRoute)
			if phase == "OPEN" {
				require.NoError(t, p.withDirectCurrent(ctx, binding, func() error { return a.VerifyLocalHolderEOA(holder) }))
			} else {
				require.ErrorIs(t, p.withDirectCurrent(ctx, binding, func() error {
					t.Fatal("SETUP did not allow the direct read")
					return nil
				}), errDirectHolderRoute)
			}
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// f2UncalledNativeSourceEffectOwner is a labelled unavailable independent
// participant. It can't supply any effect, reserve or transport authorization.
type f2UncalledNativeSourceEffectOwner struct{ calls int }

func (f *f2UncalledNativeSourceEffectOwner) IsInterfaceNil() bool { return f == nil }
func (f *f2UncalledNativeSourceEffectOwner) VerifyNativeDirectFTSource(*HeaderTimeContext, positionTransferBinding,
	*nativeValidation.NativeOriginalSourceAuthorization, *nativeOriginalHolderPolicy, []byte, *big.Int, directHolderHeads) (valueEffectIdentity, error) {
	f.calls++
	return valueEffectIdentity{}, errDirectHolderRoute
}
func (f *f2UncalledNativeSourceEffectOwner) NativeDirectFTPhysicalContext(*HeaderTimeContext, positionTransferBinding,
	*nativeValidation.NativeOriginalSourceAuthorization) (directFTRecordLimits, []byte, error) {
	f.calls++
	return directFTRecordLimits{}, nil, errDirectHolderRoute
}
func (f *f2UncalledNativeSourceEffectOwner) ReserveNativeDirectFTRecord(*HeaderTimeContext,
	*nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity, []byte, uint64) error {
	f.calls++
	return errDirectHolderRoute
}
func (f *f2UncalledNativeSourceEffectOwner) PersistNativeDirectFTRecord(*HeaderTimeContext,
	*nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity, *registrationRecords, []byte, []byte) error {
	f.calls++
	return errDirectHolderRoute
}
func (f *f2UncalledNativeSourceEffectOwner) VerifyNativeDirectFTTerminalReadiness(*HeaderTimeContext,
	*nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity, CarrierReservation) error {
	f.calls++
	return errDirectHolderRoute
}
func (f *f2UncalledNativeSourceEffectOwner) FinishNativeDirectFTSource(*HeaderTimeContext, *nativeTx.Transaction,
	*nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity, CarrierReservation, uint64) error {
	f.calls++
	return errDirectHolderRoute
}
func (f *f2UncalledNativeSourceEffectOwner) ReadNativeDirectFTSource(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization,
	valueEffectIdentity) (valueEffectIdentity, error) {
	f.calls++
	return valueEffectIdentity{}, errDirectHolderRoute
}
