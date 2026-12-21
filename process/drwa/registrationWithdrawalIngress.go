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

// AdmissionWithdrawalFunctionName is the lease-bound operation that withdraws
// one admission decision of one issuer in one programme scope. EXPERIMENTAL
// name: Part B allocates none. It must be entered in vm's lease-bound set.
const AdmissionWithdrawalFunctionName = vm.DRWAAdmissionWithdrawalFunction

// withdrawalAuthorityView is the authority view of one admission withdrawal,
// read from this node's state at the evaluated header of the call: the
// current set of the programme scope's admission authority, taken from the
// admission purpose's head (the set that admitted), and the genesis plane.
// It answers the withdrawal use in the direct phase and nothing else.
//
// The member rule it states is the synthetic one the scoped check admits
// today (D01's real member rules are open); a node has this reader only under
// the factory switch of the registration ingress.
type withdrawalAuthorityView struct {
	records *scopedAdmissionRecords
	bodies  *authorityBodyCodec
	context *HeaderTimeContext
	role    []byte
	// intent is set for the cancellation of an unused intent: the identifier
	// of the intent the request must name. The view then states that intent's
	// stored status, and answers that use instead of the withdrawal.
	intent []byte
}

func (v *withdrawalAuthorityView) IsInterfaceNil() bool { return v == nil }

// ReadScopedAuthority is scopedAuthorityReader.
func (v *withdrawalAuthorityView) ReadScopedAuthority(r scopedAuthorityRequest) (scopedAuthorityView, error) {
	var none scopedAuthorityView
	use := scopedAdmissionWithdrawal
	if v != nil && len(v.intent) != 0 {
		use = scopedUnusedIntentCancellation
	}
	if v == nil || r.use != use || r.phase != scopedDirect || !bytes.Equal(r.domain, v.records.domain) {
		return none, errInvalidAuthoritySignatures
	}
	status := ""
	if use == scopedUnusedIntentCancellation {
		if !bytes.Equal(r.subject, v.intent) || !bytes.Equal(r.action, v.intent) {
			return none, errInvalidAuthoritySignatures
		}
		stored, err := v.records.codec.intent(v.intent)
		if err != nil || stored == nil {
			return none, keepNodeLocalFault(err, errInvalidAuthoritySignatures)
		}
		status = stored.status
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
	return scopedAuthorityView{request: r.clone(), time: v.context, plane: "NORMAL", memberRule: scopedSyntheticThresholdOnly, intent: status,
		current: map[string]scopedAuthoritySet{scopedIPAA: set}, bound: map[string]scopedAuthoritySet{scopedIPAA: set}}, nil
}

// scopedSetOfBody gives the scoped check's view of an authority set body: its
// identifier, hash, members and threshold, its version as a number, and its
// predecessor exactly as the body names it (none: an empty predecessor
// version field; owner decision 64, option B).
func scopedSetOfBody(body *authorityBody) (scopedAuthoritySet, error) {
	if body == nil || len(body.version) != 8 || (len(body.predecessorVersion) != 0 && len(body.predecessorVersion) != 8) {
		return scopedAuthoritySet{}, errInvalidAuthoritySignatures
	}
	set := scopedAuthoritySet{id: bytes.Clone(body.id), hash: bytes.Clone(body.hash), version: binary.BigEndian.Uint64(body.version),
		threshold: body.threshold, members: body.members}
	if len(body.predecessorVersion) != 0 {
		set.predecessor, set.predecessorVersion = bytes.Clone(body.predecessorHash), binary.BigEndian.Uint64(body.predecessorVersion)
	}
	return set, nil
}

// WithdrawalOperation returns the lease-bound operation of an admission
// withdrawal for this node (SP2-31's withdrawal; Part A L2179-2187: the
// deny-only admission-revocation route "without issuer consent where lawfully
// authorized"):
//
//	DRWAWithdrawAdmission@scope_owner@programme@issuer@decision_version@certificate
//
// The decision is the one this node's state holds for {scope, issuer,
// version}; nothing of it is taken from the call. The certificate is one
// scoped authority certificate of the scope's current admission set, kind
// "withdrawal" (SP2-27's row; Lane H's frame of a scoped certificate). Anyone
// may submit it: the authority is the certificate. gas is what a withdrawal
// costs; maxValidity bounds the certificate's window. Both are undecided
// parameters. An exact repeat of an effective withdrawal is accepted and
// writes nothing.
func (g *RegistrationIngress) WithdrawalOperation(gas uint64, maxValidity uint64) (LeaseOperation, error) {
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
		input := call.Input
		if input == nil || input.Function != AdmissionWithdrawalFunctionName || input.CallType != vmData.DirectCall ||
			!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || input.CallValue == nil || input.CallValue.Sign() != 0 ||
			len(input.ESDTTransfers) != 0 || len(input.Arguments) != 5 || input.GasProvided < gas ||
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
		owner, programme, issuer, version := input.Arguments[0], input.Arguments[1], input.Arguments[2], input.Arguments[3]
		scope, err := admissions.scope(owner, programme)
		if err != nil || len(issuer) != len(core.SystemAccountAddress) || len(version) == 0 {
			return refuse(err)
		}
		// The decision as this node holds it.
		id, err := admissions.digest("DECISION", scope, issuer, version)
		if err != nil {
			return refuse(err)
		}
		account, err := admissions.codec.state.systemAccount()
		if err != nil {
			return refuse(err)
		}
		stored, _, err := account.RetrieveValue(admissions.key("decision", id))
		if err != nil || len(stored) == 0 {
			return refuse(err)
		}
		fields, err := admissions.codec.unframe(stored, 6)
		if err != nil || !bytes.Equal(fields[0], scope) || !bytes.Equal(fields[1], issuer) || !bytes.Equal(fields[2], version) || len(fields[5]) != 8 {
			return refuse(err)
		}
		decision := scopedAdmissionDecision{owner: bytes.Clone(owner), program: bytes.Clone(programme), issuer: bytes.Clone(issuer),
			version: bytes.Clone(version), commitment: fields[3], authority: fields[4],
			validUntil: HeaderMilliseconds(binary.BigEndian.Uint64(fields[5]))}
		limits := scopedAuthorityLimits{members: uint64(g.args.MaxMembers), proofs: 1, bytes: uint64(g.args.RecordBytes),
			lifetime: HeaderMilliseconds(maxValidity)}
		proof, err := decodeScopedAuthorityProof(admissions.codec, limits, input.Arguments[4],
			scopedAuthorityRequirement{scopedIPAA, "withdrawal", scopedCurrent})
		if err != nil {
			return refuse(err)
		}
		reader := &withdrawalAuthorityView{records: admissions, bodies: bodies, context: call.Context, role: g.args.AdmissionRole}
		outcome, err := admissions.withdrawAuthorizedUnderPurposeHeadOwned(call.Operation, call.Context, decision, []scopedAuthorityProof{proof},
			scopedWithdrawalAuthority{codec: admissions.codec, reader: reader, limits: limits})
		if err != nil || outcome == admissionWithdrawalRefused {
			return refuse(err)
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - gas}, nil
	}, nil
}

// IntentCancellationFunctionName is the lease-bound operation that cancels an
// unused Bootstrap Intent. EXPERIMENTAL name: Part B allocates none.
const IntentCancellationFunctionName = vm.DRWAIntentCancellationFunction

// intentCancellationTag is the domain tag of the commitment a cancellation
// certificate signs. EXPERIMENTAL format.
const intentCancellationTag = "DRWA/BOOTSTRAP_INTENT_CANCEL/experimental1"

// IntentCancellationOperation returns the lease-bound operation that cancels
// an unused Bootstrap Intent (Part A L2179-2191: "While status is OPEN, the
// exact purpose-authorized scoped … authority … may transition that intent
// OPEN -> CANCELLED with an exact predecessor/hash-bound certificate over
// {drwa_network_domain, intent_id, intent_hash}"; "Cancellation creates no
// token/value and is irreversible; CONSUMED or CANCELLED cannot reopen"):
//
//	DRWACancelBootstrapIntent@intent_id@certificate
//
// The intent is the one this node's state holds, exactly OPEN; an expired
// OPEN intent can still be cancelled. The certificate is one scoped authority
// certificate of the intent's programme scope's current admission set, kind
// "cancellation" (SP2-27's row), over the commitment of domain, identifier
// and digest. Anyone may submit it. The write replaces the OPEN record by the
// CANCELLED one, the same immutable body, under the retained budget. gas and
// maxValidity are undecided parameters.
func (g *RegistrationIngress) IntentCancellationOperation(gas uint64, maxValidity uint64) (LeaseOperation, error) {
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
		if input == nil || input.Function != IntentCancellationFunctionName || input.CallType != vmData.DirectCall ||
			!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || input.CallValue == nil || input.CallValue.Sign() != 0 ||
			len(input.ESDTTransfers) != 0 || len(input.Arguments) != 2 || input.GasProvided < gas ||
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
		records := admissions.codec
		bodies, err := newAuthorityBodyCodec(records, authorityBodyBounds{g.args.RecordBytes, g.args.FieldBytes, g.args.RoleBytes, g.args.MaxMembers})
		if err != nil {
			return refuse(err)
		}
		id := bytes.Clone(input.Arguments[0])
		intent, err := records.intent(id)
		if err != nil || intent == nil || intent.status != "OPEN" || !bytes.Equal(intent.body.networkDomain, domain) {
			return refuse(err)
		}
		decision, err := records.unframe(intent.body.issuerProgramAdmissionDecision, 6)
		if err != nil {
			return refuse(err)
		}
		commitment, err := records.frame([]byte(intentCancellationTag), domain, id, intent.digest)
		if err != nil {
			return refuse(err)
		}
		request := scopedAuthorityRequest{use: scopedUnusedIntentCancellation, phase: scopedDirect, locus: core.MetachainShardId,
			targetShard: core.MetachainShardId, domain: domain, scope: decision[0], subject: id, action: id, owner: intent.body.issuer,
			digest: records.hasher.Compute(string(commitment))}
		limits := scopedAuthorityLimits{members: uint64(g.args.MaxMembers), proofs: 1, bytes: uint64(g.args.RecordBytes),
			lifetime: HeaderMilliseconds(maxValidity)}
		proof, err := decodeScopedAuthorityProof(records, limits, input.Arguments[1],
			scopedAuthorityRequirement{scopedIPAA, "cancellation", scopedCurrent})
		if err != nil {
			return refuse(err)
		}
		reader := &withdrawalAuthorityView{records: admissions, bodies: bodies, context: call.Context, role: g.args.AdmissionRole, intent: id}
		if err = verifyScopedAuthorityAt(call.Context, records, reader, request, []scopedAuthorityProof{proof}, limits); err != nil {
			return refuse(err)
		}
		cancelled, err := records.frame(intent.encoded, []byte("CANCELLED"), nil)
		if err != nil {
			return refuse(err)
		}
		key := append([]byte(registrationIntentPrefix), id...)
		open, err := records.frame(intent.encoded, []byte("OPEN"), nil)
		if err != nil {
			return refuse(err)
		}
		// Every check of the write, read-only, before the journal's first
		// write (owner decision 77 item 2, rule A; DEFECTS 49): the budget
		// asked with the same write, so that an integrity failure of the
		// budget record - or anything else the write would refuse - is an
		// ordinary denial and nothing is written. The write repeats it.
		if _, err = withHeaderTime(call.Headers, call.Context, func() (*vmcommon.VMOutput, error) {
			_, epoch, timeErr := scopedAdmissionTime(call.Context)
			if timeErr != nil {
				return nil, timeErr
			}
			account, loadErr := records.state.systemAccount()
			if loadErr != nil {
				return nil, loadErr
			}
			return nil, admissions.admitsRecords(account, epoch, true, scopedAdmissionWrite{key, cancelled})
		}); err != nil {
			return refuse(err)
		}
		err = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
			_, writeErr := withHeaderTime(call.Headers, call.Context, func() (*vmcommon.VMOutput, error) {
				_, epoch, timeErr := scopedAdmissionTime(call.Context)
				if timeErr != nil {
					return nil, timeErr
				}
				account, loadErr := records.state.systemAccount()
				if loadErr != nil {
					return nil, loadErr
				}
				// Exact predecessor: the record is still the OPEN record read above.
				stored, _, loadErr := account.RetrieveValue(key)
				if loadErr != nil {
					return nil, keepNodeLocalFault(loadErr, errInvalidRegistrationRecord)
				} else if !bytes.Equal(stored, open) {
					return nil, errInvalidRegistrationRecord
				}
				return nil, admissions.retainRecords(account, epoch, true, scopedAdmissionWrite{key, cancelled})
			})
			return writeErr
		})
		if err != nil {
			return refuse(err)
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - gas}, nil
	}, nil
}
