package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/vm"
)

// AdmissionDecisionFunctionName is the lease-bound operation by which an
// issuer records its admission decision in a programme scope. EXPERIMENTAL
// name: Part B allocates none.
const AdmissionDecisionFunctionName = vm.DRWAAdmissionDecisionFunction

// AdmissionOperation returns the operation that records an issuer's admission
// decision on the NEW EXPERIMENTAL ROW of owner decision 114 item 4 ("A new
// experimental row: the programme's current admission set alone certifies the
// decision."; EXPERIMENTAL, initial synthetic qualification only):
//
//		DRWAAdmitIssuer@scope_owner@programme@version@commitment@valid_until@certificate
//
//	  - Who may call: the issuer whose decision it is, and nobody else - the
//	    decision's issuer is the call's authenticated sender (owner decision 102
//	    answer 2, "issuer only, experimental"). A contract address is refused:
//	    DERIVED, not a new rule - "issuer only" together with case 3 of owner
//	    decision 101 (a) needs the caller's key, and a contract address has
//	    none.
//	  - The certifying set: the scope's current admission set, the
//	    REGISTER_TOKEN_ADMISSION purpose head that every consumer of a decision
//	    resolves; the decision's authority is that head's version as this node
//	    reads it, never a caller's value (Claude A's ruling).
//	  - The certificate: one, of kind "admission", of that set, through the
//	    constitution's scopedAdmissionDecisionRecord row. The EXPERIMENTAL ROW'S
//	    BINDING (engineering, ruled by Claude A and reported to the owner):
//	    subject and action the decision's identity H(DECISION, scope, issuer,
//	    version), owner the issuer, digest the records' admission digest of the
//	    decision's body - which itself holds the scope and the current head.
//	  - Denied, as ordinary denials (owner decision 101 (a)): the issuer being
//	    the scope's owner (case 1) and the issuer's key being a member of the
//	    admission set (case 3). This checks key equality and membership only;
//	    it does NOT establish that the persons behind the keys are independent.
//	  - An exact repeat of a decision in force is accepted and writes nothing
//	    (owner decision 102 answer 1 and its addition), its certificate verified
//	    again. NO RE-ADMISSION PATH: after any withdrawal of the issuer in the
//	    scope, no decision of it is recorded (DEFECTS 60; the owner decides).
//	  - valid_until is the caller's, in the signed body: at least the block's
//	    time; no upper bound is set (none is given).
//
// Every check is made read-only before the operation's first write (owner
// decision 77, rule A); the write repeats every check. gas is the operation's
// price and maxValidity the longest certificate window, both undecided
// parameters: a node registers the operation only when given them.
func (g *RegistrationIngress) AdmissionOperation(gas uint64, maxValidity uint64) (LeaseOperation, error) {
	if g == nil || gas == 0 || maxValidity == 0 {
		return nil, ErrRegistrationIngress
	}
	return func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		refuse := func(err error) (*vmcommon.VMOutput, error) {
			if err == nil {
				return nil, ErrRegistrationIngress
			}
			return nil, errors.Join(ErrRegistrationIngress, err)
		}
		// The typed deployment role selection is not independent approval.
		// The existing single-certificate operation cannot authorize the
		// separately scoped IRA class until its competent owner is admitted.
		if nativeBootstrapIndependentPurposeHeld(g.args.IndependentRole) {
			return refuse(errInvalidAuthoritySignatures)
		}
		input := call.Input
		if input == nil || input.Function != AdmissionDecisionFunctionName || input.CallType != vmData.DirectCall ||
			!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || input.CallValue == nil || input.CallValue.Sign() != 0 ||
			len(input.ESDTTransfers) != 0 || len(input.Arguments) != 6 || input.GasProvided < gas ||
			call.Operation == nil || call.Context == nil || call.Boundary == nil {
			return refuse(nil)
		}
		if err := initialQualificationCaller(input.CallerAddr); err != nil {
			return refuse(err)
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
		owner, programme, version, commitment, until, raw := input.Arguments[0], input.Arguments[1], input.Arguments[2],
			input.Arguments[3], input.Arguments[4], input.Arguments[5]
		if len(until) != 8 {
			return refuse(nil)
		}
		issuer := bytes.Clone(input.CallerAddr)
		// The scope's current admission set, as this node reads it.
		_, reference, err := admissions.readAuthorityPurposeHead(call.Context, owner, programme, registrationAdmissionPurpose, g.args.AdmissionRole, bodies)
		if err != nil {
			return refuse(err)
		}
		d := scopedAdmissionDecision{owner: bytes.Clone(owner), program: bytes.Clone(programme), issuer: issuer, version: bytes.Clone(version),
			commitment: bytes.Clone(commitment), authority: reference, validUntil: HeaderMilliseconds(binary.BigEndian.Uint64(until))}
		scope, _, err := admissions.decisionBody(d)
		if err != nil {
			return refuse(err)
		}
		id, err := admissions.decisionID(scope, d)
		if err != nil {
			return refuse(err)
		}
		limits := scopedAuthorityLimits{members: uint64(g.args.MaxMembers), proofs: 1, bytes: uint64(g.args.RecordBytes),
			lifetime: HeaderMilliseconds(maxValidity)}
		proof, err := decodeScopedAuthorityProof(admissions.codec, limits, raw, scopedAuthorityRequirement{scopedIPAA, "admission", scopedCurrent})
		if err != nil {
			return refuse(err)
		}
		admissions.mandates = &admissionDecisionMandate{source: call.Headers, codec: admissions.codec, limits: limits,
			reader: &admissionDecisionView{records: admissions, bodies: bodies, context: call.Context, role: g.args.AdmissionRole, caller: issuer},
			domain: domain, id: id, issuer: issuer, proofs: []scopedAuthorityProof{proof}}
		if err = admissions.checkAdmitUnderPurposeHead(call.Context, d, raw); err != nil {
			return refuse(err)
		}
		if err = admissions.admitUnderPurposeHeadOwned(call.Operation, call.Context, d, raw); err != nil {
			return refuse(err)
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - gas}, nil
	}, nil
}

// admissionDecisionMandate authorises exactly one admission decision through
// the experimental scopedAdmissionDecisionRecord row (owner decision 114 item 4):
// the programme's current admission set signs the certificate of kind
// "admission" over the decision's identity, the issuer and the records'
// admission digest of the decision's body.
type admissionDecisionMandate struct {
	source             HeaderTimeSource
	codec              *registrationRecords
	reader             scopedAuthorityReader
	limits             scopedAuthorityLimits
	domain, id, issuer []byte
	proofs             []scopedAuthorityProof
}

func (m *admissionDecisionMandate) IsInterfaceNil() bool { return m == nil }

func (m *admissionDecisionMandate) Verify(purpose string, scope, _, digest, _ []byte) error {
	if purpose != "ADMISSION" {
		return errScopedAdmission
	}
	request := scopedAuthorityRequest{use: scopedAdmissionDecisionRecord, phase: scopedDirect, locus: core.MetachainShardId,
		targetShard: core.MetachainShardId, domain: bytes.Clone(m.domain), scope: bytes.Clone(scope), subject: bytes.Clone(m.id),
		action: bytes.Clone(m.id), owner: bytes.Clone(m.issuer), digest: bytes.Clone(digest)}
	return verifyScopedAuthority(m.source, m.codec, m.reader, request, m.proofs, m.limits)
}

// admissionDecisionView is the experimental row's reader for one admission
// decision. It presents the scope's appointment (its owner, appointed: the
// admission purpose head exists), the call's authenticated sender as the
// native actor, its authentication, the issuer identity and the issuer's key,
// the genesis plane record in its NORMAL form (read as the withdrawal and the
// cancellation read it), and the scope's current admission set as the current
// and bound programme-scoped admission authority.
type admissionDecisionView struct {
	records *scopedAdmissionRecords
	bodies  *authorityBodyCodec
	context *HeaderTimeContext
	role    []byte
	caller  []byte
}

func (v *admissionDecisionView) IsInterfaceNil() bool { return v == nil }

// ReadScopedAuthority is scopedAuthorityReader.
func (v *admissionDecisionView) ReadScopedAuthority(r scopedAuthorityRequest) (scopedAuthorityView, error) {
	var none scopedAuthorityView
	if v == nil || r.use != scopedAdmissionDecisionRecord || r.phase != scopedDirect || !bytes.Equal(r.domain, v.records.domain) || len(v.caller) == 0 {
		return none, errInvalidAuthoritySignatures
	}
	scope, err := v.records.codec.unframe(r.scope, 3)
	if err != nil || !bytes.Equal(scope[0], v.records.domain) {
		return none, errInvalidAuthoritySignatures
	}
	head, _, err := v.records.readAuthorityPurposeHead(v.context, scope[1], scope[2], registrationAdmissionPurpose, v.role, v.bodies)
	if err != nil {
		return none, err
	}
	set, err := scopedSetOfBody(head)
	if err != nil {
		return none, err
	}
	account, err := v.records.codec.state.systemAccount()
	if err != nil {
		return none, err
	}
	plane, _, err := account.RetrieveValue([]byte(genesisPlaneKey))
	// The genesis NORMAL form of the plane record, as activation requires it.
	if err != nil || len(plane) != 46 || !bytes.Equal(plane[:14], append([]byte("NORMAL"), make([]byte, 8)...)) {
		return none, keepNodeLocalFault(err, errInvalidAuthoritySignatures)
	}
	caller := bytes.Clone(v.caller)
	return scopedAuthorityView{request: r.clone(), time: v.context, plane: "NORMAL", memberRule: scopedSyntheticThresholdOnly,
		nativeAuthentication: caller, nativeActor: caller, issuerIdentity: caller, nativeIssuerKey: caller,
		scopeAppointment: &scopedAppointmentContext{owner: bytes.Clone(scope[1]), scope: bytes.Clone(r.scope), domain: bytes.Clone(v.records.domain)},
		current:          map[string]scopedAuthoritySet{scopedIPAA: set}, bound: map[string]scopedAuthoritySet{scopedIPAA: set}}, nil
}
