package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrRegistrationIngress is returned for a registration call the node does
// not admit.
var ErrRegistrationIngress = errors.New("DRWA registration ingress refused")

// RegistrationCertificateSource gives the three certificates of one
// registration call: the admission authority's, the proposed Program
// Administration's, and the independent approval. The product implementation
// is RegistrationCertificateFrame: the call's third argument (owner decision
// 59, option A).
type RegistrationCertificateSource interface {
	RegistrationCertificates(input *vmcommon.ContractCallInput) (admission, possession, independent []byte, err error)
	IsInterfaceNil() bool
}

// ArgsRegistrationIngress are the parameters of a node's registration
// ingress. None has a default; the node's profile gives every one.
type ArgsRegistrationIngress struct {
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
	// Domain gives the DRWA network domain of the deployment identity the
	// node has open (empty while none is open: every registration is refused);
	// EnableEpoch is the enforcement epoch before which no registration is
	// admitted (Part A L2210).
	Domain      func() []byte
	EnableEpoch uint32
	// Limits bound the retained registration records (D07).
	Limits RegistrationResourceLimits
	// Bounds of certificates and authority bodies.
	FieldBytes, RoleBytes, FamilyBytes, MaxMembers int
	MaxValidity                                    uint64
	// AdmissionRole and IndependentRole name the two roles whose current sets
	// the node reads from its state (D01).
	AdmissionRole, IndependentRole []byte
	Certificates                   RegistrationCertificateSource
	// Supports says whether the node supports a token family at this block.
	Supports func(family []byte) bool
	// IntentGas is the gas a bootstrap intent's retention costs. Zero: this
	// node admits no bootstrap intent (its price is not decided).
	IntentGas uint64
}

// RegistrationIngress derives, for one registration call under its native
// call lease, the request the ESDT system contract runs: the issuer is the
// caller, the manager is the reserved identity the genesis committed, the
// creation fields are those of the call's creation body, the profile is built
// by the node for that manager and family, and the owner verifies the eight
// purposes of the admission (registrationVerifier.go) inside the lease's own
// operation before the token is created.
type RegistrationIngress struct {
	args ArgsRegistrationIngress
	// convergence is the node's convergence host. With it every registration
	// creates, in its own journal, the bootstrap readiness phase of the new
	// token (Part A L2353-2370), which activation later consumes; without it
	// a registration creates no phase and its token can never be activated.
	convergence convergenceHost
	// Installed only when the separately funded and bounded native block
	// receipt journal is available. Account-state registration must not be
	// used as a fallback for the receipt journal.
	nativeLifecycleReceiptJournal NativeLifecycleReceiptJournal
}

// errInitialQualificationCaller refuses a caller that is a smart-contract
// address at an operation the rule below covers.
var errInitialQualificationCaller = errors.New("DRWA initial qualification: a smart-contract address is no caller of this operation")

// initialQualificationCaller is THE RULE OF THE INITIAL SYNTHETIC
// QUALIFICATION for the three operations that are authorised by an authority
// proof and not by who calls them - the admission withdrawal, the
// cancellation of an unused intent and the installation of a programme's
// authority sets: a caller that is a smart-contract address is refused, as
// the registration and the bootstrap intent refuse one for their issuer.
//
// Owner decision 79, answer 4: "Refuse, for initial synthetic qualification
// only". The approved documents are silent on the submitter of these three
// operations; this is NOT a permanent restriction and establishes none. It
// is one function so that the rule can be lifted or replaced in one place.
func initialQualificationCaller(caller []byte) error {
	if core.IsSmartContractAddress(caller) {
		return errInitialQualificationCaller
	}
	return nil
}

// SetConvergenceHost installs, once, the node's convergence host. It must be
// installed only on a node whose host has the bootstrap family's owner: the
// host refuses a family without one, and every registration with it.
func (g *RegistrationIngress) SetConvergenceHost(host *ConvergenceHost) error {
	if g == nil || host == nil || g.convergence != nil {
		return ErrRegistrationIngress
	}
	g.convergence = host
	return nil
}

// NewRegistrationIngress creates the ingress.
func NewRegistrationIngress(args ArgsRegistrationIngress) (*RegistrationIngress, error) {
	if check.IfNil(args.Marshaller) || check.IfNil(args.Hasher) || args.RecordBytes <= 0 || args.Domain == nil ||
		args.Limits.Records == 0 || args.Limits.RetainedBytes == 0 || args.Limits.NewRecordsPerEpoch == 0 ||
		args.FieldBytes <= 0 || args.RoleBytes <= 0 || args.FamilyBytes <= 0 || args.MaxMembers <= 0 || args.MaxValidity == 0 ||
		len(args.AdmissionRole) == 0 || len(args.IndependentRole) == 0 || bytes.Equal(args.AdmissionRole, args.IndependentRole) ||
		check.IfNil(args.Certificates) || args.Supports == nil {
		return nil, ErrRegistrationIngress
	}
	args.AdmissionRole, args.IndependentRole = bytes.Clone(args.AdmissionRole), bytes.Clone(args.IndependentRole)
	return &RegistrationIngress{args: args}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (g *RegistrationIngress) IsInterfaceNil() bool { return g == nil }

// registrationNoMandate is the mandate provider of the ingress's view of the
// scoped admission records: the ingress reads them and enrols, admits and
// withdraws nothing.
type registrationNoMandate struct{}

func (registrationNoMandate) IsInterfaceNil() bool { return false }
func (registrationNoMandate) Verify(string, []byte, []byte, []byte, []byte) error {
	return ErrRegistrationIngress
}

// registrationCreationProfile is the creation profile of a regulated token:
// the fourteen fields creationProperties requires, for the network, the
// manager and the family. Only CanAddSpecialRoles is set, and for every
// family but the fungible one CanTransferNFTCreateRole.
func registrationCreationProfile(records *registrationRecords, domain, manager, family []byte) ([]byte, error) {
	transfer := byte(1)
	if string(family) == core.FungibleESDT {
		transfer = 0
	}
	fields := [][]byte{[]byte("DRWA/CREATION_PROFILE/v2"), domain, manager, family}
	for i := 0; i < 10; i++ {
		flag := byte(0)
		if i == 1 {
			flag = 1
		}
		if i == 9 {
			flag = transfer
		}
		fields = append(fields, []byte{flag})
	}
	return records.frame(fields...)
}

// registrationCallOwner is vm.DRWARegistrationOwner for one call: the
// admission bound to the call's intent, run in the lease's operation at the
// lease's evaluated header time.
type authenticatedCreationAdmission interface {
	registerTokenForAuthenticatedCreationOwned(*rollbackOperation, *HeaderTimeContext,
		[]byte, []byte, []byte, []byte, []byte, []byte, []byte, []byte, uint32,
		func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error)
}

type registrationCallOwner struct {
	admission authenticatedCreationAdmission
	operation *rollbackOperation
	context   *HeaderTimeContext
	// output is the registration's completed output, set once it succeeded.
	output *vmcommon.VMOutput
	// carriers quotes the gas of the registration's carriers.
	carriers func() (uint64, error)
}

// DRWARegistrationOutput is vm.DRWARegistrationOutput.
func (o *registrationCallOwner) DRWARegistrationOutput() *vmcommon.VMOutput {
	if o == nil {
		return nil
	}
	return o.output
}

func (o *registrationCallOwner) IsInterfaceNil() bool { return o == nil }

// DRWARegistrationCarrierGas is vm.DRWARegistrationCarrierGas: the gas the
// registration's carriers take from what the call has left when its creator
// has run, quoted read-only at the node's active price. The endpoint refuses
// a call with less before the creator runs (DEFECTS 24a): the funding owner's
// own refusal inside the journal would be a failed write of the operation.
func (o *registrationCallOwner) DRWARegistrationCarrierGas() (uint64, error) {
	if o == nil || o.carriers == nil {
		return 0, ErrRegistrationIngress
	}
	return o.carriers()
}

func (o *registrationCallOwner) RegisterTokenForAuthenticatedCreation(intentID, creationBody, issuer, manager, family, profile, name, ticker []byte,
	decimals uint32, create func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) error {
	if o.output != nil {
		return ErrRegistrationIngress
	}
	output, err := o.admission.registerTokenForAuthenticatedCreationOwned(o.operation, o.context, intentID, creationBody, issuer, manager, family,
		profile, name, ticker, decimals, create)
	if err != nil {
		return err
	}
	if output == nil {
		return ErrRegistrationIngress
	}
	o.output = output
	return nil
}

// request derives the request of one registration call. Every refusal leaves
// the store as it was: nothing is written here.
func (g *RegistrationIngress) request(l *registrationNativeLease, input *vmcommon.ContractCallInput) (*vm.DRWARegistrationRequest, error) {
	refuse := func(err error) (*vm.DRWARegistrationRequest, error) {
		if err == nil {
			return nil, ErrRegistrationIngress
		}
		return nil, errors.Join(ErrRegistrationIngress, err)
	}
	if g == nil || l == nil || l.candidate == nil || l.candidate.writer == nil || l.candidate.writer.state == nil || l.binding == nil ||
		l.operation == nil || l.context == nil || input == nil || input.Function != vm.DRWARegistrationFunction ||
		input.CallType != vmData.DirectCall || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		len(input.Arguments) != 3 || len(input.CallerAddr) != len(core.SystemAccountAddress) {
		return refuse(nil)
	}
	domain := bytes.Clone(g.args.Domain())
	if len(domain) == 0 {
		return refuse(nil)
	}
	writer := l.candidate.writer
	accounts := writer.state.accounts
	manager, err := CommittedReservedManager(accounts)
	if err != nil {
		return refuse(err)
	}
	admissions, approvals, err := g.records(l, domain)
	if err != nil {
		return refuse(err)
	}
	intentID, creation := bytes.Clone(input.Arguments[0]), bytes.Clone(input.Arguments[1])
	stored, err := admissions.codec.intent(intentID)
	if err != nil || stored == nil {
		return refuse(err)
	}
	body, err := approvals.fields(creation, 6, approvals.bounds.fieldBytes)
	if err != nil || len(body[5]) != 4 {
		return refuse(err)
	}
	family, name, ticker, decimals := body[1], body[3], body[4], binary.BigEndian.Uint32(body[5])
	profile, err := registrationCreationProfile(admissions.codec, domain, manager, family)
	if err != nil {
		return refuse(err)
	}
	// The scope owner the intent's admission decision names.
	decision, err := approvals.fields(stored.body.issuerProgramAdmissionDecision, 6, approvals.bounds.bytes)
	if err != nil {
		return refuse(err)
	}
	scope, err := approvals.fields(decision[0], 3, approvals.bounds.bytes)
	if err != nil {
		return refuse(err)
	}
	admission, possession, independent, err := g.args.Certificates.RegistrationCertificates(input)
	if err != nil {
		return refuse(err)
	}
	verifier, err := newRegistrationCallVerifier(approvals, admissions, l.binding.headers,
		registrationRoles{g.args.AdmissionRole, g.args.IndependentRole},
		registrationCall{caller: input.CallerAddr, creation: creation, manager: manager, profile: profile}, g.args.Supports,
		func() (uint64, uint64, error) {
			system, readErr := writer.state.systemAccount()
			if readErr != nil {
				return 0, 0, readErr
			}
			count, readErr := registrationCount(system)
			return count, writer.maxEver, readErr
		})
	if err != nil {
		return refuse(err)
	}
	owner, err := l.candidate.BindIntent(intentID, stored.digest, manager, g.args.Marshaller, g.args.Hasher, g.args.RecordBytes)
	if err != nil {
		return refuse(err)
	}
	if g.convergence != nil {
		// The bootstrap readiness phase of the token this registration creates:
		// one definition (bootstrapReadinessTransition), from the intent as it
		// is stored before its consumption, the committed manager and the
		// node's execution shards.
		phases, phaseErr := newConvergenceRecords(accounts, writer.boundary, g.args.Marshaller, g.args.Hasher, g.args.RecordBytes,
			int(writer.shards), g.convergence)
		if phaseErr != nil {
			return refuse(phaseErr)
		}
		bodies, phaseErr := newAuthorityBodyCodec(approvals.source, authorityBodyBounds{approvals.bounds.bytes, approvals.bounds.fieldBytes,
			approvals.bounds.roleBytes, approvals.bounds.maxMembers})
		if phaseErr != nil {
			return refuse(phaseErr)
		}
		owner, phaseErr = owner.withConvergence(phases, func(token []byte) (convergenceTransition, error) {
			return bootstrapReadinessTransition(admissions.codec, bodies, token, stored, manager, writer.shards)
		})
		if phaseErr != nil {
			return refuse(phaseErr)
		}
	}
	bound, err := owner.WithRegistrationAdmission(l.binding.headers, domain, g.args.EnableEpoch, g.args.Limits, verifier,
		registrationStateProofs(admission, possession, independent))
	if err != nil {
		return refuse(err)
	}
	if err = bound.WithAdmissionWithdrawal(admissions, approvals, scope[1], g.args.AdmissionRole); err != nil {
		return refuse(err)
	}
	// Every check of the creation guard, read-only, before the creator runs
	// (DEFECTS item 24); the guard repeats them inside the journal.
	if err = bound.checkAuthenticatedCreation(l.context, intentID, creation, manager, ticker); err != nil {
		return refuse(err)
	}
	return &vm.DRWARegistrationRequest{Owner: &registrationCallOwner{admission: bound, operation: l.operation, context: l.context, carriers: writer.carrierGas},
		Issuer: bytes.Clone(input.CallerAddr), Manager: manager, Name: bytes.Clone(name), Ticker: bytes.Clone(ticker),
		Family: bytes.Clone(family), Decimals: decimals, Profile: profile}, nil
}

// records builds the call's view of the scoped admission records and the
// approval codec over the same record codec.
func (g *RegistrationIngress) records(l *registrationNativeLease, domain []byte) (*scopedAdmissionRecords, *registrationApprovalCodec, error) {
	return g.recordsOver(l.candidate.writer, l.binding.headers, domain)
}

func (g *RegistrationIngress) recordsOver(writer *RegistryRegistration, headers HeaderTimeSource, domain []byte) (*scopedAdmissionRecords, *registrationApprovalCodec, error) {
	admissions, err := newScopedAdmissionRecords(writer.state.accounts, writer.boundary, g.args.Marshaller, g.args.Hasher, domain,
		scopedAdmissionLimits{recordBytes: g.args.RecordBytes, records: g.args.Limits.Records, retainedBytes: g.args.Limits.RetainedBytes,
			newRecordsPerEpoch: g.args.Limits.NewRecordsPerEpoch}, registrationNoMandate{}, headers)
	if err != nil {
		return nil, nil, err
	}
	approvals, err := newRegistrationApprovalCodec(admissions.codec, registrationApprovalBounds{bytes: g.args.RecordBytes,
		fieldBytes: g.args.FieldBytes, roleBytes: g.args.RoleBytes, familyBytes: g.args.FamilyBytes, maxMembers: g.args.MaxMembers,
		maxValidity: g.args.MaxValidity})
	if err != nil {
		return nil, nil, err
	}
	return admissions, approvals, nil
}

// registrationNoVerifier is the verifier of an admission that is bound for a
// token whose registration already took place: nothing is left for it to
// verify, and it refuses every purpose, so that the admission can never be
// used to register or to retain an intent.
type registrationNoVerifier struct{}

func (registrationNoVerifier) IsInterfaceNil() bool { return false }
func (registrationNoVerifier) VerifyRegistration(string, []byte, []byte, []byte, []byte, []byte, HeaderMilliseconds, uint32) error {
	return ErrRegistrationIngress
}

// AdmissionFor returns, inside a lease-bound operation, the registration
// admission bound to the consumed intent of a registered token: the owner on
// the lease's own candidate writer, with this node's domain, enforcement
// epoch, limits and the withdrawal binding of the intent's programme scope —
// what activation and the setup operations of that token run on
// (newActivationRecords). The token must be registered here: its association
// names a CONSUMED intent of this network for exactly this token, under the
// reserved manager the genesis committed. The admission cannot register or
// retain anything: its verifier refuses every purpose.
func (g *RegistrationIngress) AdmissionFor(call LeaseOperationCall, tokenID []byte) (*RegistrationAdmission, error) {
	refuse := func(err error) (*RegistrationAdmission, error) {
		if err == nil {
			return nil, ErrRegistrationIngress
		}
		return nil, errors.Join(ErrRegistrationIngress, err)
	}
	if g == nil || call.candidate == nil || call.candidate.writer == nil || call.candidate.writer.state == nil ||
		call.Operation == nil || call.Context == nil || call.Headers == nil {
		return refuse(nil)
	}
	domain := bytes.Clone(g.args.Domain())
	if len(domain) == 0 {
		return refuse(nil)
	}
	writer := call.candidate.writer
	manager, err := CommittedReservedManager(writer.state.accounts)
	if err != nil {
		return refuse(err)
	}
	admissions, approvals, err := g.recordsOver(writer, call.Headers, domain)
	if err != nil {
		return refuse(err)
	}
	intent, associated, err := admissions.codec.registeredToken(tokenID)
	if err != nil || intent == nil || intent.status != "CONSUMED" || !bytes.Equal(intent.tokenID, tokenID) ||
		!bytes.Equal(associated, manager) || !bytes.Equal(intent.body.networkDomain, domain) {
		return refuse(err)
	}
	_, digest, id, err := admissions.codec.identity(intent.body)
	if err != nil || !bytes.Equal(digest, intent.digest) {
		return refuse(err)
	}
	decision, err := approvals.fields(intent.body.issuerProgramAdmissionDecision, 6, approvals.bounds.bytes)
	if err != nil {
		return refuse(err)
	}
	scope, err := approvals.fields(decision[0], 3, approvals.bounds.bytes)
	if err != nil {
		return refuse(err)
	}
	owner, err := call.candidate.BindIntent(id, digest, manager, g.args.Marshaller, g.args.Hasher, g.args.RecordBytes)
	if err != nil {
		return refuse(err)
	}
	owner.records = admissions.codec
	bound, err := owner.WithRegistrationAdmission(call.Headers, domain, g.args.EnableEpoch, g.args.Limits, registrationNoVerifier{},
		registrationStateProofs([]byte(registrationPurposeAdmission), []byte(registrationPurposePossession), []byte(registrationPurposeIndependent)))
	if err != nil {
		return refuse(err)
	}
	if err = bound.WithAdmissionWithdrawal(admissions, approvals, scope[1], g.args.AdmissionRole); err != nil {
		return refuse(err)
	}
	return bound, nil
}
