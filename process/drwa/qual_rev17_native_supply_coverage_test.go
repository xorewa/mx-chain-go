package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	nativeOriginal "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
	"math/big"
)

// Exercise the actual first-supply structural reader using the existing
// test-local signed certificate fixture. This is detached data only: no
// competent policy, native original, admission or mint is installed or run.
func TestQualRev17NativeFirstSupplyPhysicalData(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	limits := initialSupplyPhysicalLimits{
		recordBytes: codec.maxBytes, amountBytes: 32,
		certificateBytes: codec.maxBytes, members: 5, argumentBytes: 2 * codec.maxBytes,
	}
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 7)
	in := w.input(b.function, w.origin, w.origin, b.token, b.quantity.Bytes())
	raw, err := encodeExactSupplyBody(codec, b, in, limits.amountBytes)
	require.NoError(t, err)
	digest, err := exactSupplyBody(codec, b, in, limits.amountBytes)
	require.NoError(t, err)
	p := supplyActionPolicy{domain: []byte("codec-fixture"), scope: []byte("detached-structure"), digest: digest}
	paSet, paKeys := qualF1SupplySet(t, "PA")
	saSet, saKeys := qualF1SupplySet(t, "SA")
	pa := qualF1SupplyProof(t, w, b, p, scopedPA, paSet, paKeys)
	sa := qualF1SupplyProof(t, w, b, p, scopedSA, saSet, saKeys)
	frame := func(cert supplyActionCertificate) []byte {
		t.Helper()
		var fields [][]byte
		for _, index := range cert.indices {
			fields = append(fields, certificateNumber(index))
		}
		indices, e := codec.frameBatch(true, fields...)
		require.NoError(t, e)
		signatures, e := codec.frameBatch(true, cert.signatures...)
		require.NoError(t, e)
		encoded, e := codec.frameBatch(true, cert.raw, indices, signatures)
		require.NoError(t, e)
		return encoded
	}
	paRaw, saRaw := frame(pa), frame(sa)
	pair, err := codec.frameBatch(true, paRaw, saRaw)
	require.NoError(t, err)

	root, journal := qualSP224State(t, w.db)
	for _, tc := range []struct {
		purpose string
		raw     []byte
		want    supplyActionCertificate
	}{
		{scopedPA, paRaw, pa}, {scopedSA, saRaw, sa},
	} {
		got, e := decodeFirstSupplyCertificate(codec, tc.raw, tc.purpose, limits)
		require.NoError(t, e)
		require.Equal(t, tc.want, got)
		require.True(t, samePhysicalSupplyCertificate(tc.want, got))
	}
	decoded, err := decodeFirstSupplyPhysical(codec, [][]byte{raw, pair}, limits)
	require.NoError(t, err)
	require.Equal(t, b, decoded.body)
	require.Equal(t, in.Function, decoded.inner.Function)
	require.Equal(t, in.Arguments, decoded.inner.Arguments)
	require.Equal(t, pa, decoded.pa)
	require.Equal(t, sa, decoded.sa)
	require.Nil(t, decoded.policy)
	require.Nil(t, decoded.programme)
	plan := nativeInitialSupply{body: b, inner: in, pa: pa, sa: sa}
	require.NoError(t, matchFirstSupplyPhysical(codec, raw, decoded, plan, limits))
	// Detached plan not yet supplied by its ordinary reader is unavailable.
	unavailablePlan := plan
	unavailablePlan.inner = nil
	require.ErrorIs(t, matchFirstSupplyPhysical(codec, raw, decoded, unavailablePlan, limits), errSupplyAccounting)
	// A complete valid certificate can be outside a smaller measured
	// roster read allowance; this fixture has no admitted authority role.
	memberBudget := limits
	memberBudget.members = len(pa.indices) - 1
	_, err = decodeFirstSupplyCertificate(codec, paRaw, scopedPA, memberBudget)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.False(t, samePhysicalSupplyCertificate(pa, sa))

	// A valid detached record may exceed a smaller local read budget.
	// The budget is a test fixture value, not an adopted resource tariff.
	certBudget := limits
	certBudget.certificateBytes = len(paRaw) - 1
	_, err = decodeFirstSupplyCertificate(codec, paRaw, scopedPA, certBudget)
	require.ErrorIs(t, err, errSupplyAccounting)
	pairBudget := limits
	pairBudget.argumentBytes = len(raw) + len(pair) - 1
	_, err = decodeFirstSupplyPhysical(codec, [][]byte{raw, pair}, pairBudget)
	require.ErrorIs(t, err, errSupplyAccounting)

	// Interrupt only the existing ordinary serialization service, using the
	// same valid fixture. No modified certificate or permissive verifier.
	rev17RequireReadAvailability(t, codec, func(c *registrationRecords) error {
		_, e := decodeFirstSupplyCertificate(c, paRaw, scopedPA, limits)
		return e
	})
	rev17RequireReadAvailability(t, codec, func(c *registrationRecords) error {
		_, e := decodeFirstSupplyPhysical(c, [][]byte{raw, pair}, limits)
		return e
	})
	rev17RequireReadAvailability(t, codec, func(c *registrationRecords) error {
		return matchFirstSupplyPhysical(c, raw, decoded, plan, limits)
	})

	after, afterJournal := qualSP224State(t, w.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Construct the exact native startup owners without any installed CEB,
// selected policy, resource owner or applied plane. The constructed ingress
// stays unavailable until those independently admitted inputs exist.
func TestQualRev17NativeInitialSupplyConstruction(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	coord := sp238SCoordinator(t, 0)
	setup, err := NewSetupShard(ArgsSetupShard{
		Accounts: store, Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher,
		Coordinator: coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: gate,
		Effects: sp238SEffects2(t, store),
	})
	require.NoError(t, err)
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Coordinator: coord, RecordBytes: 4096,
		Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher, Dependencies: gate, Setup: setup,
	})
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)

	container := builtInFunctions.NewBuiltInFunctionContainer()
	_, err = NativeInitialSupplyIngressOf(container, setup)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.ErrorIs(t, InstallNativeInitialSupplyOriginal(nil, setup), errSupplyAccounting)
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, setup))
	empty, err := NativeInitialSupplyIngressOf(container, setup)
	require.NoError(t, err)
	require.Nil(t, empty)
	missing, err := NewClassifiedNativeInitialSupplyIngress(setup, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, missing)

	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, admission)
	require.NoError(t, err)
	require.False(t, ingress.IsInterfaceNil())
	require.True(t, (*nativeFirstSupplyIngress)(nil).IsInterfaceNil())
	require.NoError(t, BindNativeInitialSupplyIngress(container, setup, ingress))
	got, err := NativeInitialSupplyIngressOf(container, setup)
	require.NoError(t, err)
	require.Same(t, ingress, got)

	resources, err := got.InitialSupplyResources(nil, nil, [2]int{})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupplyResources{}, resources)
	plan, err := got.VerifiedInitialSupply(nil, nil, nil, nil, initialSupplyPhysicalLimits{})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupply{}, plan)
	current := &nativeInitialSupplyCurrentPolicy{admission: admission, setup: setup}
	require.False(t, current.IsInterfaceNil())
	require.True(t, (*nativeInitialSupplyCurrentPolicy)(nil).IsInterfaceNil())
	observed, err := current.ReadSupplyAction(nil, lifecycleReadView{}, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, observed)

	// TEST ONLY downstream SP2-38/40/58 supplier remains unavailable.
	// The descriptor is detached synthetic data, not an installed
	// programme, evaluated header, policy, or actual applied plane.
	// Construction alone must not make the unavailable supplier eligible.
	unavailableBase := &f6UnavailableSupplyActionPolicy{}
	current.base = unavailableBase
	origin := bytes.Repeat([]byte{4}, len(core.SystemAccountAddress))
	require.Equal(t, coord.SelfId(), coord.ComputeId(origin))
	// Select an observation from the local owner; no CEB or state is installed.
	view := lifecycleReadView{activation: "Active", lifecycle: "SETUP", cebEpoch: registrationGenesisEpoch,
		cebHash: make([]byte, admission.codec.hasher.Size()), supplyOrigin: origin, supplyOriginShard: coord.SelfId()}
	detachedContext := &HeaderTimeContext{}
	observed, err = current.ReadSupplyAction(detachedContext, view, make([]byte, admission.codec.hasher.Size()))
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, observed)
	require.Zero(t, unavailableBase.calls)
	require.ErrorIs(t, verifyNativeFirstSupplyHolderFactors(admission, detachedContext, view), ErrHolderDecisionAdmission)

	// Selection only: no executable input, authentication, ingress or source
	// effect. The trusted parser and empty native container cannot classify
	// a detached operation label as installed.
	readCalls := 0
	parser := &testscommon.ArgumentParserMock{ParseCallDataCalled: func(string) (string, [][]byte, error) {
		readCalls++
		return "", nil, errors.New("test-only parser unavailable")
	}}
	selector := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup,
		NativeContainer: builtInFunctions.NewBuiltInFunctionContainer(), Source: nativeValidation.NativeValidationSource{ArgsParser: parser}}}
	descriptor := &nativeOriginal.Transaction{SndAddr: origin, RcvAddr: origin, Value: big.NewInt(0), Data: []byte(NativeInitialSupplyFunctionName)}
	require.False(t, selector.selectInitialSetupSupply(descriptor))
	require.Equal(t, 1, readCalls)
	parser.ParseCallDataCalled = func(string) (string, [][]byte, error) {
		readCalls++
		return NativeInitialSupplyFunctionName, nil, nil
	}
	require.False(t, selector.selectInitialSetupSupply(descriptor))
	require.Equal(t, 2, readCalls)

	// TEST ONLY structural retained-read descriptor. The selected-parent
	// supplier (SP2-58) has no active context and is never given a root.
	// An ordinary locator encoder outage must also return no observation.
	view.token = []byte("TOKEN-abcdef")
	view.closurePlan = []byte("preserve-and-close")
	binding := HolderAppliedPlaneBinding{Token: bytes.Clone(view.token), CEBEpoch: view.cebEpoch,
		CEBHash: bytes.Clone(view.cebHash), Shard: coord.SelfId(), ActivationState: view.activation}
	prior := &holderPriorReader{codec: setup.codec, shard: coord.SelfId()}
	regular := setup.records.codec.marshaller
	for _, failAt := range []int{1, 2} {
		fault := &f2CovMarshalFault{Marshalizer: regular, err: errors.New("test-only locator encoder unavailable"), failAt: failAt}
		setup.records.codec.marshaller = fault
		retained, err := readNativeRetainedSetupState(detachedContext, setup, prior, view, binding)
		setup.records.codec.marshaller = regular
		require.ErrorIs(t, err, errSupplyPositionRecord)
		require.Equal(t, nativeRetainedSetupState{}, retained)
		require.Equal(t, failAt, fault.calls)
	}
	retained, err := readNativeRetainedSetupState(detachedContext, setup, prior, view, binding)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, nativeRetainedSetupState{}, retained)

	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Ordinary persisted data exercises the bounded native trie item reader.
// No emergency head, policy, replica or authorization is manufactured.
func TestQualRev17NativeRetainedItemReadBudget(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	address := bytes.Repeat([]byte{7}, 32)
	key, value := []byte("rev17-ordinary-data"), []byte("ordinary retained observation")
	account, err := store.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(t, store.SaveAccount(account))
	_, err = store.Commit()
	require.NoError(t, err)
	store = qualSP224Reopen(t, store)
	root, journal := qualSP224State(t, store)
	account, err = store.GetExistingAccount(address)
	require.NoError(t, err)
	tracker, ok := account.(vmcommon.UserAccountHandler).AccountDataHandler().(state.DataTrieTracker)
	require.True(t, ok)
	got, err := readRetainedEmergencyItem(tracker, key, len(value))
	require.NoError(t, err)
	require.Equal(t, value, got)
	got[0] = 'X'
	again, err := readRetainedEmergencyItem(tracker, key, len(value))
	require.NoError(t, err)
	require.Equal(t, value, again)
	_, err = readRetainedEmergencyItem(tracker, key, len(value)-1)
	require.ErrorIs(t, err, ErrEmergencyHead)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The established serializer service wrapper passes successful native bytes
// through unchanged, and reports ordinary unavailability at one observed call.
func rev17RequireReadAvailability(t *testing.T, codec *registrationRecords, read func(*registrationRecords) error) {
	t.Helper()
	local := *codec
	sentinel := errors.New("serialization service unavailable")
	counter := &f2CovMarshalFault{Marshalizer: codec.marshaller, err: sentinel}
	local.marshaller = counter
	require.NoError(t, read(&local))
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 128)
	for at := 1; at <= counter.calls; at++ {
		unavailable := &f2CovMarshalFault{Marshalizer: codec.marshaller, err: sentinel, failAt: at}
		local.marshaller = unavailable
		require.Error(t, read(&local), "ordinary serializer availability at call %d", at)
		require.GreaterOrEqual(t, unavailable.calls, at)
	}
}

// Reuse the existing public authority material corpus and native current
// dependency store. Read failures do not establish an appointment or a
// current applied plane; no policy or transaction is exercised.
func TestQualRev17NativeSupplyAuthorityReadAvailability(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	codec := gate.codec
	bounds := &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10}
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	materials := make(map[string][]byte)
	refs := make(map[string]cebAuthority)
	for i, role := range []string{scopedPA, scopedSA} {
		fields, e := codec.unframe(qualB9Bytes(t, []string{"A_body", "C_body"}[i]), 9)
		require.NoError(t, e)
		scope, e := codec.unframe(fields[6], 3)
		require.NoError(t, e)
		scope[0], scope[2] = []byte(role), []byte("programme-1")
		fields[6], e = codec.frame(scope...)
		require.NoError(t, e)
		raw, e := codec.frame(fields...)
		require.NoError(t, e)
		body, e := bodies.decode(raw)
		require.NoError(t, e)
		materials[role], e = codec.frame([]byte(authorityBodyHashTag), raw)
		require.NoError(t, e)
		refs[role] = cebAuthority{purpose: body.role, setID: body.id,
			version: binary.BigEndian.Uint64(body.version), hash: body.hash}
	}
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.authorities = append(b.authorities, refs[scopedPA], refs[scopedSA])
		b.supplyAuthoritySetID = refs[scopedSA].setID
	})
	for i, ref := range ceb.references {
		for role, raw := range materials {
			if string(ref.Kind) == cebAuthorityKind+role {
				ceb.materials[i] = raw
			}
		}
	}
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	current, err := gate.current.resolve(ceb.body.token, ceb.body.epoch, ceb.hash)
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)
	positive, err := readNativeSupplyAuthorityMaterial(current, bounds)
	require.NoError(t, err)
	require.Equal(t, refs[scopedPA].setID, positive.pa.id)
	require.Equal(t, refs[scopedSA].setID, positive.sa.id)

	// No decoder can represent the retained public data without its
	// independently supplied decoding bound. This is a local availability
	// check, not a choice of a smaller production resource bound.
	absentBound := *bounds
	absentBound.RecordBytes = 0
	unavailable, err := readNativeSupplyAuthorityMaterial(current, &absentBound)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	require.Equal(t, nativeSupplyAuthorityMaterial{}, unavailable)

	// Exercise the same native reader with ordinary serializer unavailability.
	regular := current.owner.codec.marshaller
	defer func() { current.owner.codec.marshaller = regular }()
	sentinel := errors.New("authority material serialization unavailable")
	counter := &f2CovMarshalFault{Marshalizer: regular, err: sentinel}
	current.owner.codec.marshaller = counter
	_, err = readNativeSupplyAuthorityMaterial(current, bounds)
	require.NoError(t, err)
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 128)
	for at := 1; at <= counter.calls; at++ {
		unavailable := &f2CovMarshalFault{Marshalizer: regular, err: sentinel, failAt: at}
		current.owner.codec.marshaller = unavailable
		material, e := readNativeSupplyAuthorityMaterial(current, bounds)
		require.Error(t, e)
		require.Equal(t, nativeSupplyAuthorityMaterial{}, material)
		require.GreaterOrEqual(t, unavailable.calls, at)
	}
	current.owner.codec.marshaller = regular
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// A detached selected public row belongs to initial SETUP, not the ordinary
// later OPEN lifecycle. Also observe ordinary serialization unavailability.
func TestQualRev17NativeSupplySelectedCapabilityAvailability(t *testing.T) {
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	body := &cebBody{tokenType: uint32(core.Fungible), closurePlan: []byte("preserve-and-close"),
		transferMode: fields.transferMode, capabilityMatrix: fields.capabilityMatrix, eligibilityPolicy: fields.eligibilityPolicy}
	view := lifecycleReadView{lifecycle: "SETUP", tokenType: uint32(core.Fungible)}
	require.NoError(t, verifyNativeInitialSupplyC01Capability(codec, body, view))
	rev17RequireReadAvailability(t, codec, func(c *registrationRecords) error {
		return verifyNativeInitialSupplyC01Capability(c, body, view)
	})
	view.lifecycle = "OPEN"
	require.ErrorIs(t, verifyNativeInitialSupplyC01Capability(codec, body, view), errSupplyAccounting)
}

// Read the actual initialized records at the original selected execution
// parent for both closure profiles. The local fixture is data only; it has
// no applied plane, competent P05 authority or supply admission.
func TestQualRev17NativeRetainedSetupReadBudget(t *testing.T) {
	for _, plan := range []string{"preserve-and-close", "burn-and-retire"} {
		t.Run(plan, func(t *testing.T) {
			ceb := sp238SCEB(t, plan, qualContainmentAddress)
			activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
			node := sp238SShard(t, ceb.body.supplyOriginShard, ceb, activation)
			setup := node.withSetup()
			ready := sp238SReady(t, ceb)
			_, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(node.shard, string(ceb.body.token), 1, "SETUP_READY_ACK", ready))
			require.NoError(t, err)
			root, err := node.store.Commit()
			require.NoError(t, err)

			setupArgs := setup.args
			node.store = qualSP224Reopen(t, node.store)
			node.gate = sp238Gate(t, node.store)
			setupArgs.Accounts, setupArgs.Dependencies = node.store, node.gate
			setupArgs.Effects = sp238SEffects2(t, node.store)
			setup, err = NewSetupShard(setupArgs)
			require.NoError(t, err)
			clock, flags := qualHeaderTimeOwnerAndFlags(t)
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
			source := qualClockSource(clock, node.store)
			require.NoError(t, setup.SetHeaderTimeSource(source))
			a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: node.store, Coordinator: node.coord, RecordBytes: 4096,
				Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher,
				Dependencies: node.gate, Setup: setup,
			})
			require.NoError(t, err)
			require.NoError(t, a.SetHeaderTimeSource(source))
			n := newSP222Node(t, node.shard, true)
			n.store = node.store
			chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
			require.NoError(t, err)
			chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
				HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
			}})
			writer, err := NewHolderNativeWriter(a)
			require.NoError(t, err)
			im := n.imp.args
			im.Accounts, im.Marshaller, im.Hasher = node.store, setup.args.Marshaller, setup.args.Hasher
			im.Activation = func(uint32, uint64) error { return nil }
			im.HolderPriorChain, im.HolderPriorFlags, im.Classes = chain, flags, writer.FinalityClasses()
			im.RecipientProofTrieDepth = 5
			meta := newSP222Node(t, core.MetachainShardId, true)
			metaRoot, err := meta.store.Commit()
			require.NoError(t, err)
			deployment := f2InitialDeploymentFixture(t, im, &block.MetaBlock{RootHash: metaRoot}, []byte("fixture deployment"))
			im.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
			im.HolderPriorDomain = deployment.Domain
			n.imp, err = NewFinalityImport(im)
			require.NoError(t, err)
			require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
			require.NoError(t, a.BindNativeCurrentControl(setup))
			h := n.next(false)
			require.NoError(t, h.SetTimeStamp(20))
			require.NoError(t, n.begin(h))
			ctx, err := clock.Begin(h)
			require.NoError(t, err)
			t.Cleanup(func() {
				clock.End(ctx)
				n.imp.EndBlock(false)
				require.NoError(t, node.store.RevertToSnapshot(0))
			})
			hash, dependency, err := node.gate.VerifyCurrentEpoch(ceb.body.token, 1)
			require.NoError(t, err)
			current, err := node.gate.current.resolve(ceb.body.token, 1, hash)
			require.NoError(t, err)
			binding, err := a.nativeCurrentBinding(a.inputs(), ctx, current, dependency)
			require.NoError(t, err)
			require.Equal(t, root, binding.PredecessorRoot)
			view := lifecycleReadView{token: ceb.body.token, cebHash: hash, cebEpoch: 1,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.body.tokenType,
				supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard,
				closurePlan: ceb.body.closurePlan}
			before, journal := qualSP224State(t, node.store)
			retained, err := readNativeRetainedSetupState(ctx, setup, n.imp.holderPrior, view, binding)
			require.NoError(t, err)
			require.Equal(t, sp238SSupplyRecord(ceb), retained.supply)
			if plan == "preserve-and-close" {
				require.Equal(t, sp238SPositionRecord(ceb), retained.positions)
			} else {
				require.Empty(t, retained.positions)
			}
			require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, view, retained))
			// Detached caller bytes cannot mutate the genuine committed
			// setup predecessor. No supply operation or authority is used.
			sourceSupply, sourcePositions := bytes.Clone(retained.supply), bytes.Clone(retained.positions)
			retained.supply[0] ^= 1
			if len(retained.positions) != 0 {
				retained.positions[0] ^= 1
			}
			reread, err := readNativeRetainedSetupState(ctx, setup, n.imp.holderPrior, view, binding)
			require.NoError(t, err)
			require.Equal(t, sourceSupply, reread.supply)
			require.Equal(t, sourcePositions, reread.positions)
			require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, view, reread))
			retained = reread
			// A smaller local observation budget cannot accommodate the
			// unchanged valid retained record. No record is rewritten.
			limit := setup.codec.maxBytes
			setup.codec.maxBytes = len(retained.supply) - 1
			short, e := readNativeRetainedSetupState(ctx, setup, n.imp.holderPrior, view, binding)
			setup.codec.maxBytes = limit
			require.ErrorIs(t, e, errSupplyAccounting)
			require.Equal(t, nativeRetainedSetupState{}, short)
			if len(retained.positions) > len(retained.supply) {
				setup.codec.maxBytes = len(retained.positions) - 1
				short, e = readNativeRetainedSetupState(ctx, setup, n.imp.holderPrior, view, binding)
				setup.codec.maxBytes = limit
				require.ErrorIs(t, e, errSupplyAccounting)
				require.Equal(t, nativeRetainedSetupState{}, short)
			}
			after, afterJournal := qualSP224State(t, node.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// The real synchronous read guard resolves one persisted ordinary account.
// No write admission is granted, and no mint or original transaction runs.
func TestQualRev17NativeInitialSupplyOriginRead(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	origin := bytes.Repeat([]byte{7}, 32)
	account, err := store.LoadAccount(origin)
	require.NoError(t, err)
	require.NoError(t, store.SaveAccount(account))
	_, err = store.Commit()
	require.NoError(t, err)
	store = qualSP224Reopen(t, store)
	root, journal := qualSP224State(t, store)

	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTLocalMint, RecipientAddr: origin,
		VMInput: vmcommon.VMInput{CallerAddr: origin}}
	guard, accounts, err := newRouteNativeGuard(store)
	require.NoError(t, err)
	sender, recipient, err := resolveInitialSupplyOrigin(accounts, input)
	require.NoError(t, err)
	require.Same(t, sender, recipient)
	require.Equal(t, origin, sender.AddressBytes())
	require.False(t, guard.admitted)
	require.NoError(t, guard.finish())
	_, _, err = resolveInitialSupplyOrigin(accounts, input)
	require.ErrorIs(t, err, errSupplyAccounting)

	// Naturally absent ordinary account; read failure stays attached to
	// this operation's real guard and neither account is materialized.
	absent := bytes.Repeat([]byte{9}, 32)
	_, wantErr := store.GetExistingAccount(absent)
	require.Error(t, wantErr)
	input.CallerAddr, input.RecipientAddr = absent, absent
	guard, accounts, err = newRouteNativeGuard(store)
	require.NoError(t, err)
	sender, recipient, err = resolveInitialSupplyOrigin(accounts, input)
	require.ErrorIs(t, err, wantErr)
	require.Nil(t, sender)
	require.Nil(t, recipient)
	require.ErrorIs(t, guard.finish(), wantErr)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
