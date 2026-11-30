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
// atomically by the existing writer, under the retained budget. An exact
// repeat is accepted and writes nothing; a scope already appointed otherwise
// is refused. gas is what an enrolment costs, an undecided parameter.
//
// NOT INSTALLED. No factory registers this operation and its name is in no
// lease-bound set. The constitution's scope-appointment row
// (scopedScopeAppointment), which this operation must also pass, is not
// called yet: what its two possession certificates bind is undecided. The
// commit that installs the operation adds that call.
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
