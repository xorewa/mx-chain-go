package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
)

// holderWriterAuthorityPolicy is the actual independently interpreted current
// native profile, not a choice from the submitted certificate or public
// fixture roster. The policy owner must authenticate appointment, mandatory
// slots/floors against the supplied actual deployment identity before
// returning this typed fact.
type holderWriterAuthorityPolicy struct {
	memberRule                   scopedProgrammeMemberRule
	limits                       scopedAuthorityLimits
	eligibilityCap, clearanceCap uint64
	plane                        string
	reconciliationEnabled        bool
	// An independently decoded current CEB must select gated-direct.
	// Authorization-mediated inception additionally owns the permanent
	// transfer nonce initialization, not yet installed by SP2-78/50.
	gatedDirect bool
}

type holderNativeWriterAuthorityPolicy interface {
	WriterAuthorityPolicy(*HeaderTimeContext, HolderDecisionView, HolderAppliedPlaneBinding, []byte, *authorityBody, *authorityBody) (holderWriterAuthorityPolicy, error)
	VerifyHolderDecisionEvidence(*HeaderTimeContext, HolderDecisionView, holderDecisionRecord) error
}

// nativeHolderVerifiedAuthority is an operation-local read-only observation
// of what the actual writer verified. It is neither an original transaction
// identity nor a retained/canonical fact. It is never encoded or persisted;
// the original journal's class checks it against the exact candidate.
type nativeHolderVerifiedAuthority struct {
	origin, key, predecessor, nonce, requestDigest, certificateHash []byte
	version                                                         uint64
	authority                                                       NativeHolderOriginAuthority
}

func (o *nativeHolderVerifiedAuthority) clone() *nativeHolderVerifiedAuthority {
	if o == nil {
		return nil
	}
	out := *o
	out.origin, out.key, out.predecessor = bytes.Clone(o.origin), bytes.Clone(o.key), bytes.Clone(o.predecessor)
	out.nonce, out.requestDigest, out.certificateHash = bytes.Clone(o.nonce), bytes.Clone(o.requestDigest), bytes.Clone(o.certificateHash)
	out.authority.Purpose, out.authority.SetID, out.authority.Hash = bytes.Clone(o.authority.Purpose), bytes.Clone(o.authority.SetID), bytes.Clone(o.authority.Hash)
	out.authority.CEBHash, out.authority.DependencyHash = bytes.Clone(o.authority.CEBHash), bytes.Clone(o.authority.DependencyHash)
	return &out
}

// matches rebinds only the already-verified operation-local observation to
// the class's actual candidate. It supplies no authority when missing and
// cannot authenticate an original transaction or canonical result.
func (o *nativeHolderVerifiedAuthority) matches(codec *holderRecordCodec, view HolderDecisionView,
	origin, body, certificates []byte) bool {
	if o == nil || codec == nil || view.Version == 0 || len(origin) != 32 ||
		!bytes.Equal(o.origin, origin) || !bytes.Equal(o.key, view.Key) ||
		o.version != view.Version || !bytes.Equal(o.predecessor, view.Predecessor) ||
		!bytes.Equal(o.authority.CEBHash, view.CEBHash) || !bytes.Equal(o.authority.DependencyHash, view.DependencyHash) {
		return false
	}
	role := scopedCDA
	if view.Class == HolderFinancialCrimeDecision {
		role = scopedFCA
	}
	if !bytes.Equal(o.authority.Purpose, []byte(role)) || len(o.authority.SetID) == 0 ||
		len(o.authority.Hash) != 32 || len(o.certificateHash) != 32 || len(certificates) == 0 {
		return false
	}
	record, err := codec.decision(view.Class, body)
	if err != nil || o.authority.Version != record.authority {
		return false
	}
	digest, nonce, err := codec.writerDigest(view, body, view.Version-1)
	if err != nil {
		return false
	}
	return bytes.Equal(digest, o.requestDigest) && bytes.Equal(nonce, o.nonce) &&
		bytes.Equal(codec.native.hasher.Compute(string(certificates)), o.certificateHash)
}

var _ HolderDecisionAuthority = (*HolderNativeWriter)(nil)

// The external policy participant observes detached authority DATA only.
// Preserve the exact current CEB material for the subsequent verifier.
func holderWriterPolicyBody(body *authorityBody) *authorityBody {
	copyBody := *body
	copyBody.raw, copyBody.hash, copyBody.id = bytes.Clone(body.raw), bytes.Clone(body.hash), bytes.Clone(body.id)
	copyBody.version, copyBody.role = bytes.Clone(body.version), bytes.Clone(body.role)
	copyBody.owner, copyBody.programme = bytes.Clone(body.owner), bytes.Clone(body.programme)
	copyBody.predecessorVersion, copyBody.predecessorHash = bytes.Clone(body.predecessorVersion), bytes.Clone(body.predecessorHash)
	copyBody.members = make([][]byte, len(body.members))
	for i, member := range body.members {
		copyBody.members[i] = bytes.Clone(member)
	}
	return &copyBody
}

// VerifyHolderDecisionAuthority is the F07 class certificate participant of
// the sole actual holder writer. It uses the existing reviewed digest, nonce
// and scoped Ed25519 verifier. Missing native first/current history, approved
// SP2-78 nonce registration, actual current policy or confidential evidence
// leaves the actual operation closed; no synthetic authority is installed.
func (w *HolderNativeWriter) VerifyHolderDecisionAuthority(view HolderDecisionView, body, certificates []byte) error {
	return w.verifyHolderDecisionAuthority(view, body, certificates, nil, nil, nil)
}

// verifyHolderDecisionAuthority captures an observation only after every
// actual authority, CEB, predecessor, certificate and native-current check.
func (w *HolderNativeWriter) verifyHolderDecisionAuthority(view HolderDecisionView, body, certificates []byte,
	observed *nativeHolderVerifiedAuthority, checkedHeader *HeaderTimeContext, checkedPlane *HolderAppliedPlaneBinding) error {
	if w == nil || w.admission == nil {
		return ErrHolderDecisionAdmission
	}
	c, ok := w.decision.owner().(*holderNativeClassOwner)
	if !ok || check.IfNil(c) || c.writer != w || check.IfNil(c.inventory) || check.IfNil(c.policy) {
		return ErrHolderDecisionAdmission
	}
	// Use the sole F07 current-control owner's retained deployment identity.
	// It must remain available before and throughout authority verification;
	// neither this class nor its policy installs a second domain supplier.
	a := w.admission
	in := a.inputs()
	domain, err := in.nativeCurrent.verifiedNetworkDomain(a.codec.hasher.Size())
	if err != nil {
		return err
	}
	policyOwner, ok := c.policy.(holderNativeWriterAuthorityPolicy)
	if !ok {
		return ErrHolderDecisionAdmission
	}
	// Entry181 #16b chose the committed predecessor version. The common
	// SP2-78 registry must actually adopt that source; never omit the nonce
	// or substitute the transaction nonce to pass an unregistered class.
	if scopedNonceSources[scopedDecisionWriter] != scopedHolderPredecessorNonce {
		return ErrHolderDecisionAdmission
	}
	if check.IfNil(in.source) {
		return ErrHolderDecisionAdmission
	}
	header, err := holderAuthorityHeader(in.source)
	if err != nil {
		return err
	}
	key, err := HolderDecisionKey(view.Class, view.Token, view.Holder)
	if err != nil || !bytes.Equal(key, view.Key) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	if err != nil {
		return err
	}
	record, err := codec.decision(view.Class, body)
	if err != nil || record.version != view.Version || !record.identity.matches(holderFactorIdentity{
		token: view.Token, holder: view.Holder, cebEpoch: view.CEBEpoch, holderControlEpoch: record.identity.holderControlEpoch,
	}) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	var prior uint64
	if view.Version == 1 {
		if len(view.Predecessor) != 0 {
			return ErrHolderDecisionAdmission
		}
		if err = c.first(header, key); err != nil {
			return err
		}
	} else {
		expected, _, e := c.canonical(header, key)
		if e != nil || !bytes.Equal(expected.commitment, view.Predecessor) {
			return keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		prior = binary.BigEndian.Uint64(expected.version)
		if prior == ^uint64(0) || prior+1 != view.Version {
			return ErrHolderDecisionAdmission
		}
	}
	cebHash, dependencyHash, err := a.args.Dependencies.VerifyCurrentEpoch(view.Token, view.CEBEpoch)
	if err != nil || !bytes.Equal(cebHash, view.CEBHash) || !bytes.Equal(dependencyHash, view.DependencyHash) {
		return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	current, err := a.args.Dependencies.current.resolve(view.Token, view.CEBEpoch, cebHash)
	if err != nil {
		return err
	}
	// Bind the policy participant to F2's actual original native retained
	// CEB/readiness and execution-parent root. A standalone component CEB
	// without the classified F07 control owner cannot authorize a write.
	var binding HolderAppliedPlaneBinding
	if checkedPlane != nil {
		// Only the actual private Admit continuation provides this
		// already-checked native P12 binding. The evaluated header and
		// exact selected native predecessor must still be the same.
		if checkedHeader != header || !bytes.Equal(checkedPlane.DependencyHash, dependencyHash) {
			return ErrHolderDecisionAdmission
		}
		binding = checkedPlane.clone()
		if err = a.recheckNativeHolderBinding(in, header, binding, current); err != nil {
			return err
		}
	} else {
		// A standalone authority call cannot supply a plane premise.
		binding, err = a.verifyNativeHolderPlane(in, header, view.Token, view.CEBEpoch, cebHash, dependencyHash, current)
		if err != nil {
			return err
		}
	}
	if !bytes.Equal(domain, binding.NetworkDomain) {
		return ErrHolderDecisionAdmission
	}
	ceb, err := decodeCEB(a.codec, current.body)
	if err != nil {
		return err
	}
	// The writer and final reader require the same actual competent
	// enrollment for the registered class and evaluated native activation.
	// CEB authority DATA and a writer certificate are not that enrollment.
	if err = a.verifyCurrentHolderEnrollment(header, w.decision, binding, current, ceb); err != nil {
		return err
	}
	// Owner216: consume the sole F07 selected-C01 policy projection
	// after the actual plane and competent enrollment. The new-value
	// P1/P3 rows are not permissions for positive P03 holder writes.
	selectedPolicy, err := a.readCurrentC01HolderPolicy(header, w.decision, binding, current, ceb)
	if err != nil {
		return err
	}
	if selectedPolicy == nil {
		return ErrHolderDecisionAdmission
	}
	cda, err := a.currentHolderAuthorityMaterial(current, ceb, HolderEligibilityDecision)
	if err != nil {
		return err
	}
	fca, err := a.currentHolderAuthorityMaterial(current, ceb, HolderFinancialCrimeDecision)
	if err != nil {
		return err
	}
	// Entry181 #19 selects exactly five members per experimental holder
	// authority set; the generic signature verifier only enforces a minimum.
	// #20 retains the common threshold check and the independently owned
	// current class floor. This is not an appointment or a roster source.
	if len(cda.members) != 5 || len(fca.members) != 5 {
		return ErrHolderDecisionAdmission
	}
	selected := cda
	if view.Class == HolderFinancialCrimeDecision {
		selected = fca
	}
	if len(selected.version) != 8 || binary.BigEndian.Uint64(selected.version) != record.authority {
		return ErrHolderDecisionAdmission
	}
	// The actual policy authenticates the complete class floor, appointment
	// and independent current network identity, not just decoded roster DATA.
	policy, err := policyOwner.WriterAuthorityPolicy(header, view.clone(), binding.clone(), bytes.Clone(domain), holderWriterPolicyBody(cda), holderWriterPolicyBody(fca))
	if err != nil {
		return err
	}
	if len(domain) != 32 || policy.plane != "NORMAL" || policy.memberRule != scopedSyntheticThresholdOnly ||
		!policy.gatedDirect || selectedPolicy.transferMode != c01TransferMode ||
		policy.reconciliationEnabled || policy.limits.members < 5 || policy.limits.proofs != 1 ||
		policy.limits.bytes == 0 || policy.limits.bytes > holderSyntheticRecordBytes || policy.limits.lifetime != 596000 ||
		policy.eligibilityCap != 596000 || policy.clearanceCap != 220000 {
		// The first selected experimental profile has CDA/FCA only. Optional
		// IRA, stronger/unresolved floors, and authorization-mediated nonce
		// inception cannot inherit this writer without their actual owners.
		return ErrHolderDecisionAdmission
	}
	at, err := header.Milliseconds()
	if err != nil {
		return err
	}
	if err = record.validateWriteWindow(uint64(at), policy.eligibilityCap, policy.clearanceCap); err != nil {
		return err
	}
	if err = policyOwner.VerifyHolderDecisionEvidence(header, view.clone(), record); err != nil {
		return err
	}
	// Existing native scope tuple L37; derive from actual CEB set owner and
	// programme, not the native payer or the supplied certificate.
	scope, err := a.codec.frame(domain, selected.owner, selected.programme)
	if err != nil {
		return err
	}
	request, err := codec.writerRequest(view, body, prior, domain, scope, selected.owner, a.args.Coordinator.SelfId())
	if err != nil {
		return err
	}
	raw, err := registrationBoundedFields(a.codec, certificates, 1, 1, holderSyntheticRecordBytes)
	if err != nil {
		return err
	}
	proof, err := decodeScopedAuthorityProof(a.codec, policy.limits, raw[0], scopedAuthorityRequirement{request.purpose, "writer", scopedCurrent})
	if err != nil {
		return err
	}
	authority := scopedAuthorityView{request: request.clone(), time: header,
		current: map[string]scopedAuthoritySet{scopedCDA: activationSet(cda), scopedFCA: activationSet(fca)},
		plane:   policy.plane, activation: view.Activation, lrc: view.Lifecycle, memberRule: policy.memberRule,
		scopeAppointment: &scopedAppointmentContext{owner: bytes.Clone(selected.owner), scope: bytes.Clone(scope), domain: bytes.Clone(domain)},
		writer:           &scopedWriterContext{subject: bytes.Clone(key), digest: bytes.Clone(request.digest), ceb: bytes.Clone(cebHash), currentCEB: bytes.Clone(cebHash)},
	}
	if err = verifyScopedAuthorityAt(header, a.codec, &protectedViewReader{authority}, request, []scopedAuthorityProof{proof}, policy.limits); err != nil {
		return err
	}
	// Preserve the complete dependency re-resolution after the independent
	// policy, evidence and certificate participants. Then use the same F07
	// final binding checkpoint as the native reader: the evaluated header,
	// deployment domain, activation, dependency commitment and selected
	// execution-parent root must all remain the original ones.
	if err = a.args.Dependencies.current.revalidate(current); err != nil {
		return err
	}
	if err = a.recheckNativeHolderBinding(in, header, binding, current); err != nil {
		return err
	}
	if observed != nil {
		origin, shard := header.HeaderIdentity()
		if shard != a.args.Coordinator.SelfId() || len(origin) != a.codec.hasher.Size() {
			return ErrHolderDecisionAdmission
		}
		*observed = nativeHolderVerifiedAuthority{
			origin: bytes.Clone(origin), key: bytes.Clone(key), predecessor: bytes.Clone(view.Predecessor),
			version: view.Version, nonce: bytes.Clone(request.nonce), requestDigest: bytes.Clone(request.digest),
			certificateHash: a.codec.hasher.Compute(string(certificates)),
			authority: NativeHolderOriginAuthority{Purpose: bytes.Clone(selected.role), SetID: bytes.Clone(selected.id),
				Version: record.authority, Hash: bytes.Clone(selected.hash), CEBHash: bytes.Clone(cebHash), DependencyHash: bytes.Clone(dependencyHash)},
		}
	}
	return nil
}

// holderAuthorityHeader repeats the evaluated header context read that
// passed at ingress (holderNativeDecisionIngress.go EvaluatedHeaderTimeContext
// before selection): an inactive or absent context here is this node's own
// execution context changing (S3, error class rules r1 §1.2), never a
// public refusal.
func holderAuthorityHeader(source HeaderTimeSource) (*HeaderTimeContext, error) {
	header, err := source.EvaluatedHeaderTimeContext()
	if err != nil || header == nil {
		return nil, vm.DRWAContextChanged(errors.Join(ErrHolderDecisionAdmission, err))
	}
	return header, nil
}
