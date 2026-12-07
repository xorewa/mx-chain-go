package drwa

import "bytes"

// nativeBootstrapIndependentPurposeHeld preserves the existing scoped
// bootstrap owner and legacy role parameters. No role label or possession
// alone supplies a new competent pre-token independent purpose.
func nativeBootstrapIndependentPurposeHeld(role []byte) bool {
	return string(role) == scopedIRA
}

// scopedBootstrapClassRole is the internal role selected by the admitted
// scoped bootstrap class, distinct from the configured body's literal role.
type scopedBootstrapClassRole string

// nativeBootstrapClassRole is the currently admitted native class source
// (owner114). Its legacy role parameters remain valid; the unadmitted
// independent class does not inherit this policy. A later competent class
// owner must supply its own selection, not impersonate this one.
func nativeBootstrapClassRole(bodyRole []byte) (scopedBootstrapClassRole, error) {
	if len(bodyRole) == 0 || nativeBootstrapIndependentPurposeHeld(bodyRole) {
		return "", errInvalidAuthoritySignatures
	}
	// Existing opaque legacy role parameters describe this same class.
	// An explicitly named different programme role cannot be treated as
	// its alias; that role needs its own admitted scoped class source.
	switch string(bodyRole) {
	case scopedIPAA, scopedPA, scopedSA, scopedATA, scopedEA, scopedCDA, scopedFCA:
		return "", errInvalidAuthoritySignatures
	}
	return scopedBootstrapClassRole(scopedPR), nil
}

// scopedBootstrapIndependentBinding carries the selected class requirement
// and its exact resolved current/proposed authority reference. It is a local
// view of existing owner data, not a new record, policy or certificate format.
type scopedBootstrapIndependentBinding struct {
	role                    scopedBootstrapClassRole
	use                     scopedAuthorityUse
	domain, scope, id, hash []byte
	version                 uint64
}

func bootstrapIndependentSource(use scopedAuthorityUse) (int, bool) {
	switch use {
	case scopedScopeAppointment:
		return scopedProposed, true
	case scopedIntent, scopedRegistration, scopedActivation, scopedRegisteredCancellation:
		return scopedCurrent, true
	default:
		return 0, false
	}
}

// newScopedBootstrapIndependentBinding is used by the owning reader only,
// after resolving the selected set from its native appointment/purpose head.
// It cannot select a class on behalf of the owner or substitute a holder
// decision role, admission, PA or further high-impact slot.
func newScopedBootstrapIndependentBinding(r scopedAuthorityRequest, role scopedBootstrapClassRole, set scopedAuthoritySet) (*scopedBootstrapIndependentBinding, error) {
	_, supported := bootstrapIndependentSource(r.use)
	if !supported || r.phase != scopedDirect || len(r.scope) == 0 || len(r.domain) == 0 ||
		role == "" || role == scopedIPAA || role == scopedPA || role == scopedATA || role == scopedCDA || role == scopedFCA ||
		len(set.id) == 0 || len(set.hash) == 0 {
		return nil, errInvalidAuthoritySignatures
	}
	return &scopedBootstrapIndependentBinding{role: role, use: r.use, domain: bytes.Clone(r.domain), scope: bytes.Clone(r.scope),
		id: bytes.Clone(set.id), hash: bytes.Clone(set.hash), version: set.version}, nil
}

// scopedBootstrapIndependentRole uses the exact owner-selected class for its
// own scope and purpose only. The original experimental policy plan without
// an explicit owning binding retains PR, as before; native readers that
// already own a resolved set supply an explicit binding.
func scopedBootstrapIndependentRole(r scopedAuthorityRequest, v scopedAuthorityView) (string, error) {
	b := v.bootstrapIndependent
	if b == nil {
		return scopedPR, nil
	}
	source, ok := bootstrapIndependentSource(r.use)
	if !ok || r.phase != scopedDirect || r.use != b.use || !bytes.Equal(r.domain, b.domain) || !bytes.Equal(r.scope, b.scope) {
		return "", errInvalidAuthoritySignatures
	}
	role := string(b.role)
	set, ok := scopedAuthorityReference(v, scopedAuthorityRequirement{role: role, source: source})
	if !ok || set.version != b.version || !bytes.Equal(set.id, b.id) || !bytes.Equal(set.hash, b.hash) {
		return "", errInvalidAuthoritySignatures
	}
	return role, nil
}

// nativeBootstrapCurrentPurpose is the exact native current independent
// authority and its class selection. The role in the body is the signed
// purpose role, not a substitute for the class role used by the constitution.
type nativeBootstrapCurrentPurpose struct {
	body      *authorityBody
	lineage   []byte
	classRole scopedBootstrapClassRole
}

// readBootstrapIndependentPurpose is the shared owning current read for
// intent, registration and activation. The current purpose reader verifies
// the actual scope, pointer, body and lineage. The admitted class policy
// remains independent of the body's role label (in particular IRA is held).
func (s *scopedAdmissionRecords) readBootstrapIndependentPurpose(context *HeaderTimeContext, owner, programme, expectedRole []byte, bodies *authorityBodyCodec) (nativeBootstrapCurrentPurpose, error) {
	role, err := nativeBootstrapClassRole(expectedRole)
	if err != nil {
		return nativeBootstrapCurrentPurpose{}, err
	}
	// The current reader independently requires the body role to equal this
	// exact expected role; no class result is released without that read.
	body, lineage, err := s.readAuthorityPurposeHead(context, owner, programme, registrationPurposeIndependent, expectedRole, bodies)
	if err != nil {
		return nativeBootstrapCurrentPurpose{}, err
	}
	return nativeBootstrapCurrentPurpose{body: body, lineage: lineage, classRole: role}, nil
}
