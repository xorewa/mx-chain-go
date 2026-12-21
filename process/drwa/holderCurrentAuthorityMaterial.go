package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// currentHolderAuthorityMaterial reads the exact authority DATA already
// retained by the native bootstrap/dependency owner for the complete current
// CEB. The scope, version and hash are checked by the existing authority
// body codec and the CEB reference. This neither selects a mandatory-member
// rule nor supplies appointment, certificate, clearance, or canonicality.
func (a *HolderDecisionAdmission) currentHolderAuthorityMaterial(current *currentLocalView, ceb *cebBody, class HolderDecisionClass) (*authorityBody, error) {
	if a == nil || current == nil || ceb == nil || !knownHolderDecisionClass(class) ||
		a.args.AuthorityMaterialLimits == nil || current.owner != a.args.Dependencies.current ||
		!bytes.Equal(current.token, ceb.token) || current.epoch != ceb.epoch ||
		len(current.materials) != len(current.references)+2 {
		return nil, ErrHolderDecisionAdmission
	}
	limits := a.args.AuthorityMaterialLimits
	codec, err := newAuthorityBodyCodec(a.codec, authorityBodyBounds{limits.RecordBytes, limits.FieldBytes, limits.RoleBytes, limits.Members})
	if err != nil {
		return nil, err
	}
	var cda, fca *authorityBody
	for i, ref := range current.references {
		var dst **authorityBody
		switch string(ref.kind) {
		case cebAuthorityKind + scopedCDA:
			dst = &cda
		case cebAuthorityKind + scopedFCA:
			dst = &fca
		default:
			continue
		}
		if *dst != nil {
			return nil, ErrHolderDecisionAdmission
		}
		material := current.materials[i+2]
		fields, e := a.codec.unframe(material, 2)
		if e != nil || !bytes.Equal(fields[0], []byte(authorityBodyHashTag)) {
			return nil, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		body, e := codec.decode(fields[1])
		if e != nil || !bytes.Equal(ref.kind, append([]byte(cebAuthorityKind), body.role...)) ||
			!bytes.Equal(ref.id, body.id) || !bytes.Equal(ref.version, body.version) ||
			!bytes.Equal(ref.hash, body.hash) || !bytes.Equal(body.programme, ceb.programID) ||
			!holderFinalAuthorityMatches(ceb, cebAuthority{purpose: body.role, setID: body.id,
				version: binary.BigEndian.Uint64(body.version), hash: body.hash}) {
			return nil, keepNodeLocalFault(e, ErrHolderDecisionAdmission)
		}
		*dst = body
	}
	if cda == nil || fca == nil || !bytes.Equal(cda.owner, fca.owner) ||
		validateProgrammeAuthorityIndependentPair(cda.id, fca.id, cda.members, fca.members) != nil {
		return nil, ErrHolderDecisionAdmission
	}
	if class == HolderEligibilityDecision {
		return cda, nil
	}
	return fca, nil
}

func holderAuthorityBodyMatches(body *authorityBody, reference cebAuthority) bool {
	return body != nil && len(body.version) == 8 && bytes.Equal(body.role, reference.purpose) &&
		bytes.Equal(body.id, reference.setID) && binary.BigEndian.Uint64(body.version) == reference.version &&
		bytes.Equal(body.hash, reference.hash)
}

// holderCurrentPolicyMaterial is only the detached existing CEB material
// needed by the competent current holder policy owner. These opaque fields
// are never interpreted, defaulted, or counted as clearance here. In
// particular no fixture or policy proposal establishes a current rule.
type holderCurrentPolicyMaterial struct {
	factorProfile, eligibilityPolicy, financialCrimePolicy, travelRule []byte
}

// holderCurrentEnrollmentBinding names the exact current scope whose
// competence must be independently verified by the registered class policy.
// The public CEB roster and retained activation parent are DATA, not proof of
// appointment, and do not assert an actual current enrollment.
type holderCurrentEnrollmentBinding struct {
	control                 HolderAppliedPlaneBinding
	scope, owner, programme []byte
	cda, fca                cebAuthority
	policy                  holderCurrentPolicyMaterial
	// Detached data from the mandatory manifest dependency, populated for
	// independent C01 profile selection only; not an admitted profile.
	manifestProfile currentManifestProfileData
}

// The existing single native holder class policy must consume the actual F5
// retained competent enrollment/currentization source. Missing this separate
// reader capability is not satisfied by the writer policy or a physical CEB.
type holderNativeCurrentEnrollmentPolicy interface {
	VerifyCurrentHolderEnrollment(*HeaderTimeContext, holderCurrentEnrollmentBinding) error
	IsInterfaceNil() bool
}

func holderEnrollmentReference(body *authorityBody) cebAuthority {
	return cebAuthority{purpose: bytes.Clone(body.role), setID: bytes.Clone(body.id), version: binary.BigEndian.Uint64(body.version), hash: bytes.Clone(body.hash)}
}

// currentEnrollmentBinding uses the existing L37 scope construction and
// current CEB authority decoder. Only the registered F1/F5 current policy
// above can qualify that DATA under the evaluated native execution parent.
func (a *HolderDecisionAdmission) currentEnrollmentBinding(control HolderAppliedPlaneBinding, current *currentLocalView, ceb *cebBody) (holderCurrentEnrollmentBinding, error) {
	var none holderCurrentEnrollmentBinding
	if a == nil || current == nil || len(control.NetworkDomain) != a.codec.hasher.Size() ||
		!bytes.Equal(control.Token, current.token) || control.CEBEpoch != current.epoch || !bytes.Equal(control.CEBHash, current.hash) {
		return none, ErrHolderDecisionAdmission
	}
	// The caller already decoded the current CEB through the original
	// dependency reader. Re-establish that exact complete representation
	// before exposing any policy material to the independent owner, so it
	// cannot consume a separately selected or altered decoded view.
	encoded, err := encodeCEB(a.codec, ceb)
	if err != nil || !bytes.Equal(encoded, current.body) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	cda, err := a.currentHolderAuthorityMaterial(current, ceb, HolderEligibilityDecision)
	if err != nil {
		return none, err
	}
	fca, err := a.currentHolderAuthorityMaterial(current, ceb, HolderFinancialCrimeDecision)
	if err != nil {
		return none, err
	}
	// Same exact experimental holder roster floor as the writer. A stronger
	// or unresolved appointment/member rule still needs its actual owner.
	if len(cda.members) != 5 || len(fca.members) != 5 {
		return none, ErrHolderDecisionAdmission
	}
	scope, err := a.codec.frame(control.NetworkDomain, cda.owner, cda.programme)
	if err != nil {
		return none, err
	}
	return holderCurrentEnrollmentBinding{control: control.clone(), scope: scope, owner: bytes.Clone(cda.owner), programme: bytes.Clone(cda.programme),
		cda: holderEnrollmentReference(cda), fca: holderEnrollmentReference(fca), policy: holderCurrentPolicyMaterial{
			factorProfile: bytes.Clone(ceb.holderFactorProfile), eligibilityPolicy: bytes.Clone(ceb.eligibilityPolicy),
			financialCrimePolicy: bytes.Clone(ceb.financialCrimePolicy), travelRule: bytes.Clone(ceb.travelRule),
		}}, nil
}

// verifyCurrentHolderEnrollment is the production read-side scope gate.
// Eligibility and crime reads both require the actual current competent
// enrollment owner of the registered decision writer. A class without its
// SP2-78 committed nonce registration cannot supply admitted current factors.
func (a *HolderDecisionAdmission) verifyCurrentHolderEnrollment(header *HeaderTimeContext, registered *registeredHolderDecisionClass,
	control HolderAppliedPlaneBinding, current *currentLocalView, ceb *cebBody) error {
	if registered == nil || registered.writer == nil || registered.writer.admission != a {
		return ErrHolderDecisionAdmission
	}
	class, ok := registered.owner().(*holderNativeClassOwner)
	if !ok || class == nil || class.writer != registered.writer || class.profile {
		return ErrHolderDecisionAdmission
	}
	policy, ok := class.policy.(holderNativeCurrentEnrollmentPolicy)
	if !ok || check.IfNil(policy) {
		return ErrHolderDecisionAdmission
	}
	if scopedNonceSources[scopedDecisionWriter] != scopedHolderPredecessorNonce {
		return ErrHolderDecisionAdmission
	}
	binding, err := a.currentEnrollmentBinding(control, current, ceb)
	if err != nil {
		return err
	}
	if err = policy.VerifyCurrentHolderEnrollment(header, binding); err != nil {
		return err
	}
	return a.recheckNativeHolderBinding(a.inputs(), header, control, current)
}
