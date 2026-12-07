package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"

	"github.com/stretchr/testify/require"
)

// Test-scoped holderNativeCurrentEnrollmentPolicy and
// holderCurrentC01ScopePolicy supplier: no appointment is established.
type r41UnavailableEnrollmentPolicy struct {
	f1NativeHolderPolicyUnavailable
	reads int
}

func (p *r41UnavailableEnrollmentPolicy) IsInterfaceNil() bool { return p == nil }
func (p *r41UnavailableEnrollmentPolicy) VerifyCurrentHolderEnrollment(_ *HeaderTimeContext, _ holderCurrentEnrollmentBinding) error {
	p.reads++
	return ErrHolderDecisionAdmission
}
func (p *r41UnavailableEnrollmentPolicy) VerifyCurrentC01HolderProfile(_ *HeaderTimeContext, _ holderCurrentEnrollmentBinding) error {
	return ErrHolderDecisionAdmission
}

// The authority DATA uses public inputs from the existing bounded codec
// fixture, not enrolment, a roster/member rule, a key generator or clearance.
// The native dependent store and the CEB decoder perform the actual reads.
func TestQualF2CurrentHolderAuthorityMaterial(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	codec := gate.codec
	bounds := &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10}
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	materials := make(map[string][]byte)
	refs := make(map[string]cebAuthority)
	programme := []byte("programme-1")
	for i, role := range []string{scopedCDA, scopedFCA} {
		name := []string{"A_body", "C_body"}[i]
		fields, err := codec.unframe(qualB9Bytes(t, name), 9)
		require.NoError(t, err)
		scope, err := codec.unframe(fields[6], 3)
		require.NoError(t, err)
		scope[0], scope[2] = []byte(role), programme
		fields[6], err = codec.frame(scope...)
		require.NoError(t, err)
		raw, err := codec.frame(fields...)
		require.NoError(t, err)
		body, err := bodies.decode(raw)
		require.NoError(t, err)
		materials[role], err = codec.frame([]byte(authorityBodyHashTag), raw)
		require.NoError(t, err)
		refs[role] = cebAuthority{purpose: body.role, setID: body.id,
			version: binary.BigEndian.Uint64(body.version), hash: body.hash}
	}
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.authorities = append(b.authorities, refs[scopedCDA], refs[scopedFCA])
		// Labelled opaque material only; this is not a selected policy,
		// competent enrollment, clearance or a supported inner encoding.
		b.holderFactorProfile = []byte("fixture holder profile data")
		b.eligibilityPolicy = []byte("fixture eligibility data")
		b.financialCrimePolicy = []byte("fixture financial crime data")
		b.travelRule = []byte("fixture travel rule data")
	})
	for i, ref := range ceb.references {
		for role, material := range materials {
			if string(ref.Kind) == cebAuthorityKind+role {
				ceb.materials[i] = material
			}
		}
	}
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Marshaller: codec.marshaller, Hasher: codec.hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096, Dependencies: gate,
		Setup: &SetupShard{}, AuthorityMaterialLimits: bounds,
	})
	require.NoError(t, err)
	current, err := gate.current.resolve(ceb.body.token, ceb.body.epoch, ceb.hash)
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	for i, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		role := []string{scopedCDA, scopedFCA}[i]
		body, err := admission.currentHolderAuthorityMaterial(current, ceb.body, class)
		require.NoError(t, err)
		require.True(t, holderAuthorityBodyMatches(body, refs[role]))
		require.False(t, holderAuthorityBodyMatches(body, refs[[]string{scopedFCA, scopedCDA}[i]]))
		require.Len(t, body.members, 5)
		require.EqualValues(t, 3, body.threshold)
	}
	// Scope construction is only detached public DATA. The actual native
	// current control and independent appointment owner are still separate.
	controlBinding := HolderAppliedPlaneBinding{Token: ceb.body.token, CEBEpoch: ceb.body.epoch, CEBHash: ceb.hash,
		NetworkDomain: sp226Hash([]byte("fixture deployment"))}
	scopeData, err := admission.currentEnrollmentBinding(controlBinding, current, ceb.body)
	require.NoError(t, err)
	cda, err := admission.currentHolderAuthorityMaterial(current, ceb.body, HolderEligibilityDecision)
	require.NoError(t, err)
	exactScope, err := codec.frame(controlBinding.NetworkDomain, cda.owner, programme)
	require.NoError(t, err)
	require.Equal(t, exactScope, scopeData.scope)
	require.Equal(t, cda.owner, scopeData.owner)
	require.Equal(t, programme, scopeData.programme)
	require.Equal(t, refs[scopedCDA], scopeData.cda)
	require.Equal(t, refs[scopedFCA], scopeData.fca)
	require.Equal(t, controlBinding, scopeData.control)
	require.Equal(t, ceb.body.holderFactorProfile, scopeData.policy.factorProfile)
	require.Equal(t, ceb.body.eligibilityPolicy, scopeData.policy.eligibilityPolicy)
	require.Equal(t, ceb.body.financialCrimePolicy, scopeData.policy.financialCrimePolicy)
	require.Equal(t, ceb.body.travelRule, scopeData.policy.travelRule)
	// Detached authority material and scope DATA may be unavailable at
	// their actual codec boundary. These are not appointment checks.
	regular := admission.codec.marshaller
	counter := &f2CovMarshalFault{Marshalizer: regular, err: errF2PriorUnavailable}
	admission.codec.marshaller = counter
	_, err = admission.currentEnrollmentBinding(controlBinding, current, ceb.body)
	admission.codec.marshaller = regular
	require.NoError(t, err)
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 128)
	for at := 1; at <= counter.calls; at++ {
		unavailable := &f2CovMarshalFault{Marshalizer: regular, failAt: at, err: errF2PriorUnavailable}
		admission.codec.marshaller = unavailable
		failed, e := admission.currentEnrollmentBinding(controlBinding, current, ceb.body)
		admission.codec.marshaller = regular
		require.Error(t, e)
		require.Empty(t, failed)
		require.GreaterOrEqual(t, unavailable.calls, at)
	}
	// An independent policy participant receives detached bytes. Mutating
	// its returned observation cannot change the original CEB or readback.
	for _, value := range [][]byte{scopeData.policy.factorProfile, scopeData.policy.eligibilityPolicy,
		scopeData.policy.financialCrimePolicy, scopeData.policy.travelRule} {
		value[0] ^= 1
	}
	held, err := admission.currentEnrollmentBinding(controlBinding, current, ceb.body)
	require.NoError(t, err)
	require.Equal(t, ceb.body.holderFactorProfile, held.policy.factorProfile)
	require.Equal(t, ceb.body.eligibilityPolicy, held.policy.eligibilityPolicy)
	require.Equal(t, ceb.body.financialCrimePolicy, held.policy.financialCrimePolicy)
	require.Equal(t, ceb.body.travelRule, held.policy.travelRule)
	// A different, correctly encoded CEB view with the same token/epoch and
	// roster cannot supply its policy fields under the current CEB hash.
	otherPolicy := *ceb.body
	otherPolicy.eligibilityPolicy = bytes.Clone(ceb.body.eligibilityPolicy)
	otherPolicy.eligibilityPolicy[0] ^= 1
	_, err = admission.currentEnrollmentBinding(controlBinding, current, &otherPolicy)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = admission.currentEnrollmentBinding(controlBinding, current, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	badControl := controlBinding.clone()
	badControl.CEBEpoch++
	_, err = admission.currentEnrollmentBinding(badControl, current, ceb.body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = admission.currentEnrollmentBinding(controlBinding, nil, ceb.body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	// The prior owner publicly selected fixture material only. A valid decoded
	// CEB or roster must not become a current holder authority or plane owner.
	require.Nil(t, admission.inputs().authority)
	require.Nil(t, admission.inputs().plane)
	_, err = admission.currentHolderAuthorityMaterial(nil, ceb.body, HolderEligibilityDecision)
	require.Error(t, err)

	// Follow the actual registered native consumer on the same CEB. Known
	// FINAL storage data is deliberately not an independent class proof,
	// and the runtime plane owner is absent; native factor admission denies.
	n := newSP222Node(t, 0, true)
	n.store = store
	holder := sp241SHolder(t, 0)
	account, err := store.LoadAccount(holder)
	require.NoError(t, err)
	require.NoError(t, store.SaveAccount(account))
	holderCodec, err := newHolderRecordCodec(admission.codec, 2048)
	require.NoError(t, err)
	request := HolderDecisionRequest{Class: HolderEligibilityDecision, Token: ceb.body.token, Holder: holder,
		CEBEpoch: 1, Version: 1}
	body := f2ProfileDecisionBody(t, holderCodec, request, 0, true)
	key, err := HolderDecisionKey(request.Class, request.Token, request.Holder)
	require.NoError(t, err)
	known, err := admission.heads.encode(pendingFinalCandidate{key: key, version: 1, body: body, origin: n.tipHash})
	require.NoError(t, err)
	physical, err := admission.heads.key("final", key)
	require.NoError(t, err)
	qualRecordPut(t, store, physical, known)
	root, err := store.Commit()
	require.NoError(t, err)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	require.NoError(t, admission.SetHeaderTimeSource(qualClockSource(clock, store)))
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	require.NoError(t, writer.BindNativeRecordOwners(nil, nil, nil))
	args := n.imp.args
	args.Accounts = store
	args.Marshaller, args.Hasher = admission.args.Marshaller, admission.args.Hasher
	args.Activation = func(uint32, uint64) error { return nil }
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	args.RecipientProofTrieDepth = 5 // actual qualContainmentArgs native trie depth
	args.Classes = writer.FinalityClasses()
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, admission.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	require.ErrorIs(t, admission.verifyCurrentHolderEnrollment(ctx, writer.decision, controlBinding, current, ceb.body), ErrHolderDecisionAdmission)
	require.ErrorIs(t, admission.verifyCurrentHolderEnrollment(ctx, nil, controlBinding, current, ceb.body), ErrHolderDecisionAdmission)
	// Preserve the original absent-policy integration test above. An
	// independent read-only class owner now exercises the available
	// interface with an unavailable enrollment/profile response.
	policy := &r41UnavailableEnrollmentPolicy{}
	policyAdmission, err := NewHolderDecisionAdmission(admission.args)
	require.NoError(t, err)
	policyWriter, err := NewHolderNativeWriter(policyAdmission)
	require.NoError(t, err)
	require.NoError(t, policyWriter.BindNativeRecordOwners(nil, nil, policy))
	require.ErrorIs(t, policyAdmission.verifyCurrentHolderEnrollment(ctx, policyWriter.decision, controlBinding, current, ceb.body), ErrHolderDecisionAdmission)
	require.Equal(t, 1, policy.reads)
	_, err = policyAdmission.readCurrentC01HolderPolicy(ctx, policyWriter.decision, controlBinding, current, ceb.body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	wrong := controlBinding
	wrong.CEBEpoch++
	_, err = admission.currentEnrollmentBinding(wrong, current, ceb.body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, policyAdmission.verifyCurrentHolderEnrollment(ctx, policyWriter.decision, wrong, current, ceb.body), ErrHolderDecisionAdmission)
	require.Equal(t, 1, policy.reads)

	before, journal = qualSP224State(t, store)
	marked, control, eligibility, crime, err := admission.NativeHolderPolicy().CurrentDestinationHolderFactors(request.Token, holder, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.False(t, marked)
	require.Zero(t, control)
	require.Nil(t, eligibility)
	require.Nil(t, crime)
	after, afterJournal = qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	clock.End(ctx)
	n.imp.EndBlock(false)
	require.NoError(t, store.RevertToSnapshot(0))

	// The same installed consumer must refuse if its native prior service
	// temporarily has no committed root, even with retained current data.
	chain.SetLastExecutedBlockHeaderAndRootHash(n.tip, n.tipHash, nil)
	require.NoError(t, n.begin(h))
	ctx, err = clock.Begin(h)
	require.NoError(t, err)
	before, journal = qualSP224State(t, store)
	marked, control, eligibility, crime, err = admission.NativeHolderPolicy().CurrentDestinationHolderFactors(request.Token, holder, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.False(t, marked)
	require.Zero(t, control)
	require.Nil(t, eligibility)
	require.Nil(t, crime)
	after, afterJournal = qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	clock.End(ctx)
	n.imp.EndBlock(false)
	require.NoError(t, store.RevertToSnapshot(0))

	// A later separately installed fixture CEB that has no holder authorities
	// is ordinary unavailable authority material, though its dependencies are
	// valid for the CEB decoder itself.
	without := sp238NewCEB(t, sp238SToken, 2, "preserve-and-close", nil)
	without.install(t, gate, -1)
	current, err = gate.current.resolve(without.body.token, without.body.epoch, without.hash)
	require.NoError(t, err)
	_, err = admission.currentHolderAuthorityMaterial(current, without.body, HolderEligibilityDecision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	// A separately scoped ordinary programme cannot inherit these public
	// bodies just because its CEB sees the same exact material hashes.
	other := sp238NewCEB(t, sp238SToken, 3, "preserve-and-close", func(b *cebBody) {
		b.programID = []byte("different-fixture-programme")
		b.authorities = append(b.authorities, refs[scopedCDA], refs[scopedFCA])
	})
	for i, ref := range other.references {
		for role, material := range materials {
			if string(ref.Kind) == cebAuthorityKind+role {
				other.materials[i] = material
			}
		}
	}
	other.install(t, gate, -1)
	current, err = gate.current.resolve(other.body.token, other.body.epoch, other.hash)
	require.NoError(t, err)
	_, err = admission.currentHolderAuthorityMaterial(current, other.body, HolderEligibilityDecision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	// Earlier generic CEB fixtures have only named opaque role materials.
	// An exact dependency hash there is not a decoded authority body.
	opaque := sp238NewCEB(t, sp238SToken, 4, "preserve-and-close", func(b *cebBody) {
		for _, role := range []string{scopedCDA, scopedFCA} {
			b.authorities = append(b.authorities, cebAuthority{purpose: []byte(role), setID: []byte("opaque-" + role),
				version: 1, hash: sp226Hash([]byte("synthetic material of " + role))})
		}
	})
	opaque.install(t, gate, -1)
	current, err = gate.current.resolve(opaque.body.token, opaque.body.epoch, opaque.hash)
	require.NoError(t, err)
	_, err = admission.currentHolderAuthorityMaterial(current, opaque.body, HolderEligibilityDecision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
}
