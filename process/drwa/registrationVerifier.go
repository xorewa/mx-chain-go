package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// registrationPurposes are the eight checks of a registration, in the order
// the admission asks for them (registrationAdmission.go, bindCreationGuard).
const (
	registrationPurposeIntent      = "CANONICAL_OPEN_INTENT"
	registrationPurposeIssuer      = "ISSUER_TRANSACTION"
	registrationPurposeCurrent     = "CURRENT_ADMISSION"
	registrationPurposeAdmission   = "REGISTER_TOKEN_ADMISSION"
	registrationPurposePossession  = "PROGRAM_ADMINISTRATION"
	registrationPurposeIndependent = "REGISTER_TOKEN"
	registrationPurposeSupport     = "CURRENT_SUPPORT"
	registrationPurposeResources   = "RESOURCE_ADMISSION"
)

// registrationRoles names the two roles whose current sets the node reads
// from its own state for a registration: the programme-scoped admission
// authority and the independent approver. Their assignment is the D01
// constitution's (Part A L2172: "Exact role assignment remains OPEN"); they
// are parameters, and a node without them has no registration verifier.
type registrationRoles struct{ admission, independent []byte }

// registrationCall is what the node itself knows of one registration call
// before any proof is looked at: who called, the creation body, and the
// manager and profile the creation is bound to.
type registrationCall struct {
	caller, creation, manager, profile []byte
}

// registrationCallVerifier is the RegistrationVerifier of one registration
// call. It verifies:
//   - the stored intent: exactly OPEN, the bytes and digest the admission
//     passes (CANONICAL_OPEN_INTENT);
//   - the caller of the native call is the issuer the intent names, and not a
//     contract (ISSUER_TRANSACTION);
//   - the intent's admission decision under the current head of the admission
//     purpose: stored, unexpired, unwithdrawn (CURRENT_ADMISSION);
//   - the three signed certificates over the intent and the creation body: the
//     current admission set and the intent's proposed Program Administration
//     set (REGISTER_TOKEN_ADMISSION, PROGRAM_ADMINISTRATION), and the current
//     independent set (REGISTER_TOKEN). The sets are read from this node's
//     state and from the intent body, never from the caller;
//   - that the node supports the requested family now (CURRENT_SUPPORT);
//   - that the permanent registry has room (RESOURCE_ADMISSION).
//
// The four purposes whose evidence is this node's own state carry no caller
// material: their proof is the purpose's own name, set by the node.
// It reads only; it writes, commits and publishes nothing.
type registrationCallVerifier struct {
	approvals  *registrationApprovalCodec
	admissions *scopedAdmissionRecords
	source     HeaderTimeSource
	roles      registrationRoles
	call       registrationCall
	supports   func(family []byte) bool
	capacity   func() (count, maximum uint64, err error)
}

func newRegistrationCallVerifier(approvals *registrationApprovalCodec, admissions *scopedAdmissionRecords, source HeaderTimeSource,
	roles registrationRoles, call registrationCall, supports func([]byte) bool,
	capacity func() (uint64, uint64, error)) (*registrationCallVerifier, error) {
	if approvals == nil || approvals.source == nil || approvals.codec == nil || admissions == nil || admissions.codec != approvals.source ||
		check.IfNil(source) || len(roles.admission) == 0 || len(roles.independent) == 0 || bytes.Equal(roles.admission, roles.independent) ||
		len(call.caller) != len(core.SystemAccountAddress) || len(call.creation) == 0 || len(call.manager) != len(core.SystemAccountAddress) ||
		len(call.profile) == 0 || supports == nil || capacity == nil {
		return nil, errInvalidRegistrationRecord
	}
	call.caller, call.creation = bytes.Clone(call.caller), bytes.Clone(call.creation)
	call.manager, call.profile = bytes.Clone(call.manager), bytes.Clone(call.profile)
	return &registrationCallVerifier{approvals: approvals, admissions: admissions, source: source,
		roles:    registrationRoles{bytes.Clone(roles.admission), bytes.Clone(roles.independent)},
		call:     call,
		supports: supports, capacity: capacity}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (v *registrationCallVerifier) IsInterfaceNil() bool { return v == nil }

// registrationStateProofs returns the proofs of a registration: the three
// certificates of the call and, for the purposes this node answers from its
// own state, the purpose's name.
func registrationStateProofs(admission, possession, independent []byte) RegistrationProofs {
	return RegistrationProofs{
		CanonicalIntent: []byte(registrationPurposeIntent), Issuer: []byte(registrationPurposeIssuer),
		CurrentAdmission: []byte(registrationPurposeCurrent), Admission: bytes.Clone(admission),
		ProgramAdministration: bytes.Clone(possession), Independent: bytes.Clone(independent),
		Support: []byte(registrationPurposeSupport), Resources: []byte(registrationPurposeResources),
	}
}

// VerifyRegistration is RegistrationVerifier.
func (v *registrationCallVerifier) VerifyRegistration(purpose string, intentID, intentHash, intentBody, creationDigest, proof []byte,
	at HeaderMilliseconds, epoch uint32) error {
	if v == nil || len(proof) == 0 {
		return errInvalidRegistrationRecord
	}
	c := v.approvals
	digest, err := c.hash(v.call.creation)
	if err != nil || !bytes.Equal(digest, creationDigest) {
		return errInvalidRegistrationRecord
	}
	context, err := v.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	time, timeEpoch, err := scopedAdmissionTime(context)
	if err != nil {
		return err
	}
	if time != at || timeEpoch != epoch {
		return ErrInactiveHeaderTime
	}
	intent, err := c.codec.decodeBody(intentBody)
	if err != nil {
		return err
	}
	_, hash, id, err := c.codec.identity(intent)
	if err != nil || !bytes.Equal(hash, intentHash) || !bytes.Equal(id, intentID) {
		return errInvalidRegistrationRecord
	}
	stateOnly := func() error {
		if !bytes.Equal(proof, []byte(purpose)) {
			return errInvalidRegistrationRecord
		}
		return nil
	}
	switch purpose {
	case registrationPurposeIntent:
		if err = stateOnly(); err != nil {
			return err
		}
		stored, readErr := c.source.intent(intentID)
		if readErr != nil {
			return readErr
		}
		if stored == nil || stored.status != "OPEN" || !bytes.Equal(stored.encoded, intentBody) || !bytes.Equal(stored.digest, intentHash) {
			return errInvalidRegistrationRecord
		}
		return nil
	case registrationPurposeIssuer:
		if err = stateOnly(); err != nil {
			return err
		}
		if !bytes.Equal(v.call.caller, intent.issuer) || core.IsSmartContractAddress(v.call.caller) {
			return errInvalidRegistrationRecord
		}
		return nil
	case registrationPurposeSupport:
		if err = stateOnly(); err != nil {
			return err
		}
		if !v.supports(bytes.Clone(intent.requestedTokenFamily)) {
			return errInvalidRegistrationRecord
		}
		return nil
	case registrationPurposeResources:
		if err = stateOnly(); err != nil {
			return err
		}
		count, maximum, capacityErr := v.capacity()
		if capacityErr != nil {
			return capacityErr
		}
		if count >= maximum {
			return errInvalidRegistrationRecord
		}
		return nil
	case registrationPurposeCurrent, registrationPurposeAdmission, registrationPurposePossession, registrationPurposeIndependent:
	default:
		return errInvalidRegistrationRecord
	}

	// The scope owner is the one the intent's own admission decision names;
	// the heads read below exist only for a scope this node's state holds.
	decision, err := c.fields(intent.issuerProgramAdmissionDecision, 6, c.bounds.bytes)
	if err != nil {
		return err
	}
	named, err := c.fields(decision[0], 3, c.bounds.bytes)
	if err != nil {
		return err
	}
	d, scope, err := c.decodeBootstrapAdmissionDecision(v.admissions, intent, named[1])
	if err != nil {
		return err
	}
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	if err != nil {
		return err
	}
	admission, reference, err := v.admissions.readAuthorityPurposeHead(context, d.owner, d.program, registrationAdmissionPurpose, v.roles.admission, bodies)
	if err != nil {
		return err
	}
	if purpose == registrationPurposeCurrent {
		if err = stateOnly(); err != nil {
			return err
		}
		head := scopedAdmissionCurrentHead{context: context, accounts: c.source.state.accounts, scope: scope, version: reference}
		return v.admissions.checkDecisionAt(context, d, &head)
	}
	independent, _, err := v.admissions.readAuthorityPurposeHead(context, d.owner, d.program, registrationPurposeIndependent, v.roles.independent, bodies)
	if err != nil {
		return err
	}
	possession, err := bodies.selectIntentPA(intent, d.owner, d.program)
	if err != nil {
		return err
	}
	set := func(body *authorityBody) registrationApprovalAuthority {
		return registrationApprovalAuthority{role: body.role, scope: scope, setID: body.id, version: body.version, body: body.raw,
			bodyHash: body.hash, threshold: body.threshold, members: body.members}
	}
	approval := &registrationApprovalContext{network: intent.networkDomain, scopeOwner: d.owner, programme: d.program, issuer: intent.issuer,
		intentID: intentID, intentHash: intentHash, intentBody: intentBody, manager: v.call.manager, profile: v.call.profile, at: at,
		admission: set(admission), pa: set(possession), independent: set(independent)}
	if purpose == registrationPurposeIndependent {
		return c.verifyIndependent(proof, v.call.creation, approval)
	}
	return c.verifyAuthorityCertificate(proof, v.call.creation, approval, purpose)
}
