package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/vm"
)

// ProgrammeEnrolmentFunctionName is the operation by which a programme
// scope's owner installs the scope's two authority sets. EXPERIMENTAL name:
// Part B allocates none.
const ProgrammeEnrolmentFunctionName = vm.DRWAProgrammeEnrolmentFunction

// EnrolmentOperation returns the operation that installs the two authority
// sets of one programme scope - the admission set and the independent set -
// from the appointment genesis committed for that owner and programme:
//
//	DRWAEnrolProgrammeAuthorities@programme@appointment@possession_admission@possession_independent
//
// Who may call: the scope's owner, and nobody else - the call's authenticated
// sender must be the owner the appointment names (owner decision 96, the
// authority-role policy A: address-derived, initial synthetic qualification
// only; EXPERIMENTAL, not the D01 constitution). A contract address is
// refused (owner decision 79, answer 4). The appointment must be the one
// genesis committed (owner decision 98: "(a) Genesis-committed
// appointment."); each set proves possession; the pair is installed
// atomically by the existing writer, under the retained budget. A scope
// already appointed - an exact repeat included - is refused: the
// constitution's scope-appointment row requires an unappointed scope (the
// writer keeps its own exact-repeat rule for its direct callers). gas is what
// an enrolment costs, an undecided parameter: a node registers the operation
// only when it is given one.
//
// The constitution's scope-appointment row (scopedScopeAppointment) is called,
// EXPERIMENTAL and for initial synthetic qualification only (owner decision
// 114 item 3): the proposed admission set is the appointment's admission set,
// the proposed Program Recovery Authority its independent set (part 1), and
// the row's evidence is the two install-form possession proofs the writer
// verifies (part 2), so no second signature is asked for. No enrolment exists
// for a programme the genesis did not commit (owner decision 98 (a)).
//
// Every check is made read-only before the operation's first write
// (checkInitialPurposePair), so that a refused enrolment is an ordinary
// denial (owner decision 77, rule A); the write repeats every check.
func (g *RegistrationIngress) EnrolmentOperation(gas uint64) (LeaseOperation, error) {
	if g == nil || gas == 0 {
		return nil, ErrRegistrationIngress
	}
	return func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		refuse := func(err error) (*vmcommon.VMOutput, error) {
			if err == nil {
				return nil, ErrRegistrationIngress
			}
			return nil, errors.Join(ErrRegistrationIngress, err)
		}
		input := call.Input
		if input == nil || input.Function != ProgrammeEnrolmentFunctionName || input.CallType != vmData.DirectCall ||
			!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || input.CallValue == nil || input.CallValue.Sign() != 0 ||
			len(input.ESDTTransfers) != 0 || len(input.Arguments) != 4 || input.GasProvided < gas ||
			call.Operation == nil || call.Context == nil || call.Boundary == nil {
			return refuse(nil)
		}
		domain := bytes.Clone(g.args.Domain())
		if len(domain) == 0 {
			return refuse(nil)
		}
		admissions, err := newScopedAdmissionRecords(call.Accounts, call.Boundary, g.args.Marshaller, g.args.Hasher, domain,
			scopedAdmissionLimits{recordBytes: g.args.RecordBytes, records: g.args.Limits.Records, retainedBytes: g.args.Limits.RetainedBytes,
				newRecordsPerEpoch: g.args.Limits.NewRecordsPerEpoch}, registrationNoMandate{}, call.Headers)
		if err != nil {
			return refuse(err)
		}
		bodies, err := newAuthorityBodyCodec(admissions.codec, authorityBodyBounds{g.args.RecordBytes, g.args.FieldBytes, g.args.RoleBytes, g.args.MaxMembers})
		if err != nil {
			return refuse(err)
		}
		approvals, err := newRegistrationApprovalCodec(admissions.codec, registrationApprovalBounds{bytes: g.args.RecordBytes,
			fieldBytes: g.args.FieldBytes, roleBytes: g.args.RoleBytes, familyBytes: g.args.FamilyBytes, maxMembers: g.args.MaxMembers,
			maxValidity: g.args.MaxValidity})
		if err != nil {
			return refuse(err)
		}
		caller, programme, appointment := bytes.Clone(input.CallerAddr), input.Arguments[0], input.Arguments[1]
		// The mandate of this call: its authenticated caller, as the owner of
		// the scope it names. A contract address is refused here.
		mandate, err := newEnrolmentMandate(admissions, caller, programme)
		if err != nil {
			return refuse(err)
		}
		admissions.mandates = mandate
		// The constitution's scope-appointment row, before the writer.
		if err = g.verifyEnrolmentRow(call.Context, admissions, bodies, approvals, caller, programme, appointment,
			input.Arguments[2], input.Arguments[3]); err != nil {
			return refuse(err)
		}
		arguments := [][]byte{programme, input.Arguments[2], input.Arguments[3]}
		if err = admissions.checkInitialPurposePair(call.Context, caller, appointment, arguments, mandate.evidence(), bodies, approvals,
			g.args.AdmissionRole, g.args.IndependentRole); err != nil {
			return refuse(err)
		}
		if err = admissions.installInitialPurposePairOwned(call.Operation, call.Context, caller, appointment, arguments, mandate.evidence(),
			bodies, approvals, g.args.AdmissionRole, g.args.IndependentRole); err != nil {
			return refuse(err)
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - gas}, nil
	}, nil
}

// verifyEnrolmentRow calls the constitution's scope-appointment row for one
// enrolment (verifyScopedAuthorityAt, scopedScopeAppointment), with this
// operation's reader. The request's subject, action, owner and digest are
// fields no signature binds under the adopted evidence (owner decision 114
// item 3 part 2); each is DERIVED from the committed appointment and none is
// new policy (Claude A's ruling, reported to the owner as an engineering
// choice he may overrule): subject and action the appointment's identity
// (owner, programme), digest the hash of the appointment's body, owner the
// scope's owner.
func (g *RegistrationIngress) verifyEnrolmentRow(context *HeaderTimeContext, admissions *scopedAdmissionRecords,
	bodies *authorityBodyCodec, approvals *registrationApprovalCodec, caller, programme, raw, admissionProof, independentProof []byte) error {
	request, reader, limits, err := g.enrolmentRow(context, admissions, bodies, approvals, caller, programme, raw, admissionProof, independentProof)
	if err != nil {
		return err
	}
	return verifyScopedAuthorityAt(context, admissions.codec, reader, request, nil, limits)
}

// enrolmentRow gives the row's request, this operation's reader and the
// check's limits for one enrolment.
func (g *RegistrationIngress) enrolmentRow(context *HeaderTimeContext, admissions *scopedAdmissionRecords, bodies *authorityBodyCodec,
	approvals *registrationApprovalCodec, caller, programme, raw, admissionProof, independentProof []byte) (scopedAuthorityRequest,
	*enrolmentAuthorityView, scopedAuthorityLimits, error) {
	var request scopedAuthorityRequest
	var limits scopedAuthorityLimits
	// Own only bounded appointment bytes. The authority reader independently
	// binds the exact request body to the native genesis commitment.
	if len(raw) == 0 || len(raw) > bodies.bounds.bytes {
		return request, nil, limits, errInvalidRegistrationRecord
	}
	raw = bytes.Clone(raw)
	appointment, err := bodies.decodeInitial(raw, g.args.AdmissionRole, g.args.IndependentRole)
	if err != nil {
		return request, nil, limits, err
	}
	if !bytes.Equal(appointment.programme, programme) {
		return request, nil, limits, errScopedAdmission
	}
	scope, err := admissions.scope(appointment.owner, appointment.programme)
	if err != nil {
		return request, nil, limits, err
	}
	identity, err := admissions.codec.frame(appointment.owner, appointment.programme)
	if err != nil {
		return request, nil, limits, err
	}
	request = scopedAuthorityRequest{use: scopedScopeAppointment, phase: scopedDirect, locus: core.MetachainShardId,
		targetShard: core.MetachainShardId, domain: bytes.Clone(admissions.domain), scope: scope, subject: identity, action: identity,
		owner: bytes.Clone(appointment.owner), digest: admissions.codec.hasher.Compute(string(raw))}
	limits = scopedAuthorityLimits{members: uint64(g.args.MaxMembers), proofs: 1, bytes: uint64(g.args.RecordBytes),
		lifetime: HeaderMilliseconds(g.args.MaxValidity)}
	reader := &enrolmentAuthorityView{records: admissions, approvals: approvals, context: context, caller: bytes.Clone(caller),
		appointment: appointment, appointmentRaw: raw, proofs: [2][]byte{bytes.Clone(admissionProof), bytes.Clone(independentProof)}}
	return request, reader, limits, nil
}

// enrolmentAuthorityView is the scope-appointment row's reader for one
// enrolment. It presents:
//   - the scope-appointment context: the exact native genesis commitment,
//     its authenticated owner, scope (network, owner, programme), network,
//     and whether the scope is unappointed - neither purpose head exists;
//   - the operation's authenticated caller as the native actor and its
//     authentication (the lease established it);
//   - pre-token as the scope being unappointed - LANE E'S DERIVATION: a scope
//     with no admission head has had no token registered in it;
//   - the genesis plane record in its NORMAL form, read as the withdrawal and
//     the cancellation read it;
//   - the proposed sets: the appointment's admission set as the
//     programme-scoped admission authority, its independent set as the
//     Program Recovery Authority (owner decision 114 item 3 part 1);
//   - the adopted evidence (part 2): for each proposed role, the writer's
//     install-form possession verification of that set's proof.
type enrolmentAuthorityView struct {
	records        *scopedAdmissionRecords
	approvals      *registrationApprovalCodec
	context        *HeaderTimeContext
	caller         []byte
	appointment    *initialAppointment
	appointmentRaw []byte
	proofs         [2][]byte
}

func (v *enrolmentAuthorityView) IsInterfaceNil() bool { return v == nil }

// ReadScopedAuthority is scopedAuthorityReader.
func (v *enrolmentAuthorityView) ReadScopedAuthority(r scopedAuthorityRequest) (scopedAuthorityView, error) {
	var none scopedAuthorityView
	if v == nil || v.appointment == nil || r.use != scopedScopeAppointment || r.phase != scopedDirect ||
		!bytes.Equal(r.domain, v.records.domain) || len(v.caller) == 0 {
		return none, errInvalidAuthoritySignatures
	}
	a := v.appointment
	scope, err := v.records.scope(a.owner, a.programme)
	if err != nil || !bytes.Equal(scope, r.scope) {
		return none, errInvalidAuthoritySignatures
	}
	account, err := v.records.codec.state.systemAccount()
	if err != nil {
		return none, err
	}
	// The scope-appointment reader may present only the exact appointment
	// already committed by the native genesis owner. A supplied body or
	// public roster alone is not a competent appointment. The original
	// scoped writer still independently re-reads and checks the same bytes
	// before retaining either authority purpose.
	identity, err := v.records.codec.frame(a.owner, a.programme)
	if err != nil {
		return none, err
	}
	committed, _, err := account.RetrieveValue(v.records.key("initial", identity))
	if err != nil {
		return none, err
	}
	if len(committed) == 0 || !bytes.Equal(committed, v.appointmentRaw) ||
		!bytes.Equal(v.caller, a.owner) || !bytes.Equal(r.owner, a.owner) ||
		!bytes.Equal(r.subject, identity) || !bytes.Equal(r.action, identity) ||
		!bytes.Equal(r.digest, v.records.codec.hasher.Compute(string(committed))) ||
		r.locus != core.MetachainShardId || r.targetShard != core.MetachainShardId {
		return none, errInvalidAuthoritySignatures
	}
	// The role is read from the already authenticated genesis commitment,
	// not from a fixture identity or an independent role alias.
	classRole, err := nativeBootstrapClassRole(a.independent.role)
	if err != nil {
		return none, err
	}
	plane, _, err := account.RetrieveValue([]byte(genesisPlaneKey))
	// The genesis NORMAL form of the plane record, as activation requires it.
	if err != nil || len(plane) != 46 || !bytes.Equal(plane[:14], append([]byte("NORMAL"), make([]byte, 8)...)) {
		return none, keepNodeLocalFault(err, errInvalidAuthoritySignatures)
	}
	unappointed := true
	for _, purpose := range []string{registrationAdmissionPurpose, registrationPurposeIndependent} {
		key, keyErr := v.records.authorityPurposeKey(scope, purpose)
		if keyErr != nil {
			return none, keyErr
		}
		head, _, readErr := account.RetrieveValue(key)
		if readErr != nil {
			return none, readErr
		}
		if len(head) != 0 {
			unappointed = false
		}
	}
	admission, err := scopedSetOfBody(a.admission)
	if err != nil {
		return none, err
	}
	independent, err := scopedSetOfBody(a.independent)
	if err != nil {
		return none, err
	}
	at, _, err := scopedAdmissionTime(v.context)
	if err != nil {
		return none, err
	}
	binding, err := newScopedBootstrapIndependentBinding(r, classRole, independent)
	if err != nil {
		return none, err
	}
	role := string(classRole)
	domain := bytes.Clone(v.records.domain)
	return scopedAuthorityView{request: r.clone(), time: v.context, plane: "NORMAL", memberRule: scopedSyntheticThresholdOnly,
		preToken: unappointed, nativeAuthentication: bytes.Clone(v.caller), nativeActor: bytes.Clone(v.caller),
		scopeAppointment: &scopedAppointmentContext{owner: bytes.Clone(a.owner), scope: scope, domain: domain, unappointed: unappointed},
		current:          map[string]scopedAuthoritySet{}, bound: map[string]scopedAuthoritySet{},
		proposed:             map[string]scopedAuthoritySet{scopedIPAA: admission, role: independent},
		bootstrapIndependent: binding,
		adoptedPossession: func(role string, set scopedAuthoritySet) error {
			want, proof, independentSet := admission, v.proofs[0], false
			if role == string(classRole) {
				want, proof, independentSet = independent, v.proofs[1], true
			} else if role != scopedIPAA {
				return errInvalidAuthoritySignatures
			}
			if !bytes.Equal(set.id, want.id) || !bytes.Equal(set.hash, want.hash) || set.version != want.version {
				return errInvalidAuthoritySignatures
			}
			return v.approvals.verifyInitialPossession(proof, domain, a, independentSet, at)
		}}, nil
}
