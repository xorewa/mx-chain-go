package drwa

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// nativeSupplyAuthorityMaterial is the current CEB's retained public data.
// It does not establish an appointment, purpose member policy, clearance or
// permission to create supply.
type nativeSupplyAuthorityMaterial struct {
	pa, sa *authorityBody
}

// readNativeSupplyAuthorityMaterial reads the actual P05 PA/SA dependency
// pair and binds SA to the CEB's supply-policy set ID. Use the existing native
// authority body decoder and classified startup decoding limits, not a
// caller-selected set, guessed purpose, holder rule, or new storage grammar.
func readNativeSupplyAuthorityMaterial(current *currentLocalView, bounds *InitialProgrammeLimits) (nativeSupplyAuthorityMaterial, error) {
	var none nativeSupplyAuthorityMaterial
	if current == nil || current.owner == nil || current.owner.codec == nil || bounds == nil ||
		len(current.materials) != len(current.references)+2 {
		return none, errSupplyAccounting
	}
	codec := current.owner.codec
	ceb, err := decodeCEB(codec, current.body)
	if err != nil || !bytes.Equal(ceb.token, current.token) || ceb.epoch != current.epoch {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{bounds.RecordBytes, bounds.FieldBytes, bounds.RoleBytes, bounds.Members})
	if err != nil {
		return none, err
	}
	var out nativeSupplyAuthorityMaterial
	for i, ref := range current.references {
		var dst **authorityBody
		switch string(ref.kind) {
		case cebAuthorityKind + scopedPA:
			dst = &out.pa
		case cebAuthorityKind + scopedSA:
			dst = &out.sa
		default:
			continue
		}
		if *dst != nil {
			return none, errSupplyAccounting
		}
		fields, e := codec.unframe(current.materials[i+2], 2)
		if e != nil || !bytes.Equal(fields[0], []byte(authorityBodyHashTag)) {
			return none, keepNodeLocalFault(e, errSupplyAccounting)
		}
		body, e := bodies.decode(fields[1])
		if e != nil || !bytes.Equal(ref.kind, append([]byte(cebAuthorityKind), body.role...)) ||
			!bytes.Equal(ref.id, body.id) || !bytes.Equal(ref.version, body.version) ||
			!bytes.Equal(ref.hash, body.hash) || !bytes.Equal(body.programme, ceb.programID) ||
			!holderFinalAuthorityMatches(ceb, cebAuthority{purpose: body.role, setID: body.id,
				version: binary.BigEndian.Uint64(body.version), hash: body.hash}) {
			return none, keepNodeLocalFault(e, errSupplyAccounting)
		}
		*dst = body
	}
	if out.pa == nil || out.sa == nil || !bytes.Equal(out.sa.id, ceb.supplyAuthoritySetID) ||
		!bytes.Equal(out.pa.owner, out.sa.owner) ||
		validateProgrammeAuthorityIndependentPair(out.pa.id, out.sa.id, out.pa.members, out.sa.members) != nil {
		return none, errSupplyAccounting
	}
	return out, nil
}

func sameNativeSupplyAuthoritySet(a, b scopedAuthoritySet) bool {
	return bytes.Equal(a.id, b.id) && bytes.Equal(a.hash, b.hash) &&
		bytes.Equal(a.predecessor, b.predecessor) && a.version == b.version &&
		a.predecessorVersion == b.predecessorVersion && a.threshold == b.threshold &&
		slices.EqualFunc(a.members, b.members, bytes.Equal)
}

// verifyNativeFirstSupplyAdminFacts reuses the classified native admin
// facts reader before first SETUP issuance. Activation commits the intended
// FT role target, but it does not establish that the actual local roles have
// already been provisioned. This supplies no authority or seal evidence.
func verifyNativeFirstSupplyAdminFacts(setup *SetupShard, view lifecycleReadView, ceb *cebBody) error {
	if setup == nil || setup.codec == nil || ceb == nil ||
		view.activation != "Active" || view.lifecycle != "SETUP" ||
		view.cebEpoch != registrationGenesisEpoch || view.cebEpoch != ceb.epoch ||
		view.tokenType != uint32(core.Fungible) || view.tokenType != ceb.tokenType ||
		!bytes.Equal(view.token, ceb.token) || !bytes.Equal(view.supplyOrigin, ceb.supplyOrigin) ||
		view.supplyOriginShard != ceb.supplyOriginShard ||
		view.supplyOriginShard != setup.args.Coordinator.SelfId() {
		return errSupplyAccounting
	}
	bindings, err := setup.codec.decodeRoleBindings(ceb.tokenAdminRoleBindings)
	if err != nil {
		return err
	}
	var mint, burn bool
	for _, binding := range bindings {
		switch string(binding.role) {
		case core.ESDTRoleLocalMint:
			mint = len(binding.holders) == 1 && bytes.Equal(binding.holders[0], ceb.supplyOrigin)
		case core.ESDTRoleLocalBurn:
			burn = len(binding.holders) == 1 && bytes.Equal(binding.holders[0], ceb.supplyOrigin)
		}
	}
	if !mint || !burn {
		return ErrSetupAdminState
	}
	return setup.VerifyLocalSetupAdminFacts(view.token, view.cebEpoch, view.cebHash)
}

// verifyNativeFirstSupplyHolderFactors observes the existing canonical
// F07 eligibility and financial-crime pair at the exact SETUP origin.
// Owner211 C01 P09 explicitly requires these holding/receipt/window and D1
// observations for the first native FT mint. This is not a transfer or a
// new mint-receipt restriction encoding: the independently admitted
// programme policy, D4, C-N3/holder scope and resource owner remain needed.
func verifyNativeFirstSupplyHolderFactors(a *HolderDecisionAdmission, header *HeaderTimeContext, view lifecycleReadView) error {
	if a == nil || a.codec == nil || header == nil || view.activation != "Active" || view.lifecycle != "SETUP" ||
		view.cebEpoch != registrationGenesisEpoch || len(view.cebHash) != a.codec.hasher.Size() ||
		view.supplyOriginShard != a.args.Coordinator.SelfId() ||
		a.args.Coordinator.ComputeId(view.supplyOrigin) != view.supplyOriginShard {
		return errSupplyAccounting
	}
	policy := a.NativeHolderPolicy()
	in := a.inputs()
	if policy == nil || in.finality == nil {
		return ErrHolderDecisionAdmission
	}
	// Preserve the original production D1 requirement that both registered
	// classes belong to this exact native writer and admission.
	decision, ok := in.finality.args.Classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass)
	profile, profileOK := in.finality.args.Classes[holderProfileKeyPrefix].(*registeredHolderProfileClass)
	if !ok || !profileOK || decision == nil || profile == nil || decision.writer == nil ||
		decision.writer.admission != a || profile.writer != decision.writer ||
		decision.writer.decision != decision || decision.writer.profile != profile {
		return ErrHolderDecisionAdmission
	}
	marked, control, eligibility, crime, err := policy.currentDestinationFactorsForCEB(header,
		view.token, view.supplyOrigin, view.cebEpoch, view.cebHash)
	if err != nil {
		return err
	}
	if !marked {
		return errForwardEligibilityFactor
	}
	at, err := header.Milliseconds()
	if err != nil {
		return err
	}
	expected := holderFactorIdentity{token: view.token, holder: view.supplyOrigin,
		cebEpoch: view.cebEpoch, holderControlEpoch: control}
	if err = checkGatedDirectDestinationEligibility(expected, uint64(at), eligibility); err != nil {
		return err
	}
	return checkGatedDirectFinancialCrime(expected, uint64(at), crime)
}

// verifyNativeInitialSupplyC01Capability consumes the selected public policy
// data for the first origin-only FT issuance. It is only a structural
// prerequisite: the current reader must independently resolve the programme,
// exact lifecycle, origin and competent policy before using this observation.
func verifyNativeInitialSupplyC01Capability(codec *registrationRecords, ceb *cebBody, view lifecycleReadView) error {
	data, err := decodeC01PolicyData(codec, ceb)
	if err != nil {
		return err
	}
	p3 := data.newValue[1]
	if view.lifecycle != p3.phase || view.tokenType != uint32(core.Fungible) ||
		p3.family != core.FungibleESDT || p3.operation != "INITIAL_SUPPLY_INCREASE" ||
		p3.locus != "ORIGIN_ONLY" || p3.scope != "ORIGIN_ONLY_INITIAL_ISSUANCE" {
		return errSupplyAccounting
	}
	return nil
}

// nativeInitialSupplyProfileBinding supplies detached DATA from the same
// current CEB, scope and applied plane already checked by the P3 consumer.
// Neither the opaque manifest material nor this binding selects a profile.
type nativeInitialSupplyProfileBinding struct {
	view            lifecycleReadView
	control         HolderAppliedPlaneBinding
	scope, digest   []byte
	manifestProfile currentManifestProfileData
}

// nativeInitialSupplyC01ProfilePolicy is the selected-profile capability of
// the SAME competent P3 action policy owner. The holder/P1 policy does not
// supply P3 competence, and an ordinary synthetic deployment flag is not a
// selected Programme 2 C01 profile.
type nativeInitialSupplyC01ProfilePolicy interface {
	VerifyCurrentC01SupplyProfile(*HeaderTimeContext, nativeInitialSupplyProfileBinding) error
}

// readNativeInitialSupplyProfileBinding reuses the current field-24
// dependency reader. It never interprets or admits manifest/profile bytes;
// the original reader independently verifies currentness and competence.
func readNativeInitialSupplyProfileBinding(current *currentLocalView, ceb *cebBody, view lifecycleReadView,
	control HolderAppliedPlaneBinding, scope, digest []byte) (nativeInitialSupplyProfileBinding, error) {
	var none nativeInitialSupplyProfileBinding
	if current == nil || !bytes.Equal(current.token, view.token) || current.epoch != view.cebEpoch ||
		!bytes.Equal(current.hash, view.cebHash) || !bytes.Equal(control.Token, current.token) ||
		control.CEBEpoch != current.epoch || !bytes.Equal(control.CEBHash, current.hash) {
		return none, errSupplyAccounting
	}
	manifest, err := readCurrentManifestProfileData(current, ceb)
	if err != nil {
		return none, err
	}
	return nativeInitialSupplyProfileBinding{
		view: cloneLifecycleReadView(view), control: control.clone(),
		scope: bytes.Clone(scope), digest: bytes.Clone(digest), manifestProfile: manifest,
	}, nil
}

// nativeInitialSupplyCurrentPolicy composes the existing P05 competent
// policy reader with the exact native CEB/dependency/activation predecessor
// read from the classified current-control owner. This has no independent
// approval, no wire decoder and no positive default; the actual C-N3,
// appointment, resource and applied-plane owners remain mandatory.
type nativeInitialSupplyCurrentPolicy struct {
	admission *HolderDecisionAdmission
	setup     *SetupShard
	base      supplyActionPolicyReader
}

func (r *nativeInitialSupplyCurrentPolicy) IsInterfaceNil() bool { return r == nil }

func (r *nativeInitialSupplyCurrentPolicy) ReadSupplyAction(header *HeaderTimeContext, view lifecycleReadView, digest []byte) (supplyActionPolicy, error) {
	var none supplyActionPolicy
	if r == nil || r.admission == nil || r.setup == nil || header == nil || check.IfNil(r.base) ||
		r.admission.args.Setup != r.setup || r.admission.args.Dependencies != r.setup.args.Dependencies ||
		view.activation != "Active" || view.lifecycle != "SETUP" ||
		view.supplyOriginShard != r.setup.args.Coordinator.SelfId() {
		return none, errSupplyAccounting
	}
	a := r.admission
	in := a.inputs()
	if in.nativeCurrent == nil || in.nativeCurrent.setup != r.setup || len(digest) != a.codec.hasher.Size() {
		return none, errSupplyAccounting
	}
	// Reuse the actual CEB/dependency view and the classified local applied
	// plane owner, not an independently supplied policy boolean. The INITIAL
	// owner remains closed until its genuine history source proves applicability;
	// a current pointer or absence of a runtime head never substitutes.
	current, dependency, err := a.args.Dependencies.verifiedCurrentEpoch(view.token, view.cebEpoch)
	if err != nil || !bytes.Equal(current.hash, view.cebHash) {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	// Match the actual current CEB's entire supply locus before using its
	// retained state. A special initial supply action cannot choose a
	// different closure plan, origin, family or epoch.
	ceb, err := decodeCEB(a.codec, current.body)
	if err != nil || view.cebEpoch != registrationGenesisEpoch ||
		!bytes.Equal(ceb.token, view.token) || ceb.epoch != view.cebEpoch ||
		ceb.tokenType != view.tokenType || !bytes.Equal(ceb.supplyOrigin, view.supplyOrigin) ||
		ceb.supplyOriginShard != view.supplyOriginShard || !bytes.Equal(ceb.closurePlan, view.closurePlan) {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	binding, err := a.verifyNativeHolderPlane(in, header, view.token, view.cebEpoch, view.cebHash, dependency, current)
	if err != nil || binding.ActivationState != view.activation {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	retained, err := readNativeRetainedSetupState(header, r.setup, in.finality.holderPrior, view, binding)
	if err != nil {
		return none, err
	}
	if err = verifyNativeFirstSupplyPredecessor(r.setup, view, retained); err != nil {
		return none, err
	}
	// The activated CEB's intended FT role pair is not proof that both
	// primitives are installed in the actual native origin state. Reuse
	// the existing exact-current local reader inside this read-only owner.
	if err = verifyNativeFirstSupplyAdminFacts(r.setup, view, ceb); err != nil {
		return none, err
	}
	// C1/C3/C4 and independent D1 are read from the actual registered
	// native F07 pair at the SETUP origin, not a competent policy bit.
	// This does not establish the separate token or holder restriction scope.
	if err = verifyNativeFirstSupplyHolderFactors(a, header, view); err != nil {
		return none, err
	}
	// The independent source-shard C-N3 token restriction is evaluated by
	// the original installed emergency replica owner against this very
	// CEB and native execution parent. Its absence is a denial, not an
	// inactive head or a substitute for the remaining competent policy.
	if err = a.verifyNativeTokenSupplyIncreaseClearance(header, view, current, binding); err != nil {
		return none, err
	}
	material, err := readNativeSupplyAuthorityMaterial(current, a.args.AuthorityMaterialLimits)
	if err != nil {
		return none, err
	}
	scope, err := a.codec.frame(binding.NetworkDomain, material.pa.owner, material.pa.programme)
	if err != nil {
		return none, err
	}
	// This reader is invoked inside the original supply owner's existing
	// read-only policy check. The competent policy must still independently
	// prove the exact action, appointment, C-N3, scope, plane and resources.
	policy, err := r.base.ReadSupplyAction(header, cloneLifecycleReadView(view), bytes.Clone(digest))
	if err != nil {
		return none, err
	}
	// Owner216 selects the exact physical P3 capability as data only. The
	// independent competent reader must still resolve the profile and
	// capability; neither the selected data nor D4 labels grant authority.
	if !policy.profileResolved || !policy.capability {
		return none, errSupplyAccounting
	}
	if err = verifyNativeInitialSupplyC01Capability(a.codec, ceb, view); err != nil {
		return none, err
	}
	pa, sa := activationSet(material.pa), activationSet(material.sa)
	if !bytes.Equal(policy.digest, digest) || !bytes.Equal(policy.domain, binding.NetworkDomain) ||
		!bytes.Equal(policy.scope, scope) || !sameNativeSupplyAuthoritySet(policy.pa, pa) ||
		!sameNativeSupplyAuthoritySet(policy.sa, sa) {
		return none, errSupplyAccounting
	}
	// The same independent P3 policy must resolve the exact selected
	// manifest/profile from the current source. The P1 holder selection,
	// the generic synthetic flag and the structural P3 row cannot supply it.
	selector, ok := r.base.(nativeInitialSupplyC01ProfilePolicy)
	if !ok {
		return none, errSupplyAccounting
	}
	profile, err := readNativeInitialSupplyProfileBinding(current, ceb, view, binding, scope, digest)
	if err != nil {
		return none, err
	}
	if err = selector.VerifyCurrentC01SupplyProfile(header, profile); err != nil {
		return none, err
	}
	if err = current.owner.unchanged(current); err != nil {
		return none, err
	}
	if err = in.nativeCurrent.activationUnchanged(binding); err != nil {
		return none, err
	}
	if _, err = in.nativeCurrent.verifiedNetworkDomain(a.codec.hasher.Size()); err != nil {
		return none, err
	}
	if err = in.finality.holderPrior.recheckNativePrior(header, holderPriorObservation{
		predecessor: binding.Predecessor, root: binding.PredecessorRoot}); err != nil {
		return none, err
	}
	// Use only the exact local CEB data for certificate verification after
	// the independently qualified policy has matched it.
	policy.pa, policy.sa = pa, sa
	policy.domain, policy.scope, policy.digest = bytes.Clone(binding.NetworkDomain), bytes.Clone(scope), bytes.Clone(digest)
	return policy, nil
}
