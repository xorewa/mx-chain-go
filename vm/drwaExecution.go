package vm

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"sort"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrDRWAExecution identifies a DRWA execution failure that must bypass ordinary
// token-policy denial handling. Only retained integrity failures request node
// stop. See Part A 5.1 and P-05.
var ErrDRWAExecution = errors.New("DRWA execution context unavailable")

// ErrDRWANativeWorkPending is lagging native DRWA work that this node
// completes by retrying the same block: a resumable progress cursor of this
// node (the INITIAL history cursor or the selected-meta replay) has not yet
// reached its target. It is a node-local execution failure, so errors.Is(err,
// ErrDRWAExecution) holds and every consumer that fails the block on
// ErrDRWAExecution fails it and never makes it public. Unlike a retained
// integrity failure it is never latched and never requests a node stop.
var ErrDRWANativeWorkPending = fmt.Errorf("%w: DRWA native work pending on this node", ErrDRWAExecution)

// ErrDRWAValidatorSetUnavailable is an unavailable native proof prerequisite,
// not an ordinary refusal. The DRWA caller must first admit the shard and
// signing epoch before classifying a lookup failure this way.
var ErrDRWAValidatorSetUnavailable = errors.New("DRWA validator set unavailable")

type drwaClassificationUnavailable struct{ cause error }

func (e drwaClassificationUnavailable) Error() string {
	return ErrDRWAExecution.Error() + ": " + e.cause.Error()
}

func (e drwaClassificationUnavailable) Unwrap() error { return e.cause }

func (e drwaClassificationUnavailable) Is(target error) bool { return target == ErrDRWAExecution }

// NewDRWAClassificationUnavailable is for the native classifier when it
// cannot take its read dependency and has not called execute. The returned
// error still aborts the current attempt through the native error channel.
func NewDRWAClassificationUnavailable(cause error) error {
	return drwaClassificationUnavailable{cause: cause}
}

// IsDirectDRWAClassificationUnavailable only recognizes the classifier's
// direct result. A wrapped or joined error can carry additional failures.
func IsDirectDRWAClassificationUnavailable(err error) bool {
	_, ok := err.(drwaClassificationUnavailable)
	return ok
}

// DRWATokenClassifier is the DRWA-defined native read dependency on the existing
// BlockLocalRegistryView (Part A 5.1). The owner binds the native account store
// and keeps the classification dependency held throughout execute. This is not
// a caller-provided membership value, ingress authority or a new journal.
// Factory admission must supply the actual candidate owner; nil retains native
// pre-enforcement behavior and cannot authorize DRWA enforcement.
type DRWATokenClassifier interface {
	// ValidateAccounts refuses native user/validator handles outside the same
	// containment owner before a System-SC context is constructed. Identity is
	// not canonical-context admission or proof of exclusive scheduler ownership.
	ValidateAccounts(user, validator state.AccountsAdapter) error
	WithTokenClassification(accounts state.AccountsAdapter, tokenID []byte,
		execute func(regulated bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error)
	IsInterfaceNil() bool
}

// DRWASystemCallContext lets the native System VM hold the same dependency
// before its value/output effects. Older native context implementations retain
// their existing path. A classifier failure is returned without a VM output.
type DRWASystemCallContext interface {
	ExecuteDRWASystemCall(input *vmcommon.ContractCallInput,
		execute func() (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error)
}

// DRWAAccountDeletionGuard retains the actual native VM/current view dependency
// through native deletion. It adds no journal, registry or positive authority.
// Nil constructor dependencies preserve the original native loop.
type DRWAAccountDeletionGuard interface {
	WithDRWAAccountDeletion(state.AccountsAdapter, [][]byte, func() error) error
}

// DRWAAccountProtectionSource is supplied by the SAME installed classifier's
// actual candidate. A store/address match is not canonical/genesis admission.
type DRWAAccountProtectionSource interface {
	WithDRWAAccountProtection(state.AccountsAdapter, func() error) error
}

// DRWANativeCallHandoff is an opaque, operation-local Go handoff (A72 C/D).
// Presence or an implementation of this interface authenticates nothing. Only
// the issuing physical SystemVM accepts its private concrete token. No wire or
// VMInput field, public token constructor or ambient request slot is supplied.
type DRWANativeCallHandoff interface {
	IsInterfaceNil() bool
}

// DRWANativeCallLease belongs to the installed native candidate, not the
// transaction caller. VerifyCall must bind the authenticated original/inner EOA,
// original transaction/parent, complete effective input, programme/domain,
// evaluated header, accounts/containment, physical VM and current lifetime.
// It must refuse stale/replaced/closed, foreign, callback and unproven SCR input.
// Static native validation, a cache hit or input equality alone is insufficient.
type DRWANativeCallLease interface {
	VerifyTransaction(data.TransactionHandler, state.AccountsAdapter, state.UserAccountHandler, state.UserAccountHandler) error
	VerifyCall(*vmcommon.ContractCallInput) error
	IsInterfaceNil() bool
}

// DRWANativeCallSource is an additional duty of the SAME installed native
// candidate. validation is opaque transport of the native validation result;
// its qualified producer/type and immutable bytes must be checked independently.
// The source holds the original all-effect owner/header/store lease throughout
// execute, including native payment/output/rollback. This transport adds no
// journal, signature pass, accepting provider or canonical/funding admission.
type DRWANativeCallSource interface {
	WithDRWANativeCall(data.TransactionHandler, any, state.AccountsAdapter,
		vmcommon.VMExecutionHandler, func(DRWANativeCallLease) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error)
}

// DRWARegistryAcknowledger is the optional service of the classifier's owner
// that reads a shard's acknowledgement of a regulated registry member: the
// native callback of the member's delta, as the metachain processor hands it
// to the ESDT system contract (SP2-22, SP2-38). It returns the completion
// work the acknowledgement costs. An error means the call is not the
// acknowledgement of a member this node holds; nothing was written, and the
// contract answers the call as it answers any other.
type DRWARegistryAcknowledger interface {
	AcknowledgeDRWARegistryDelta(accounts state.AccountsAdapter, input *vmcommon.ContractCallInput) (uint64, error)
}

// DRWAEmergencyRefundMarker is emitted only by a successful installed
// emergency callback. The native processor consumes it before constructing
// the callback's economic refund to the retained original payer.
const DRWAEmergencyRefundMarker = "DRWA/EMERGENCY_CALLBACK_REFUND/v1"

// DRWAForeignAcknowledgment is the optional service of a DRWARegistryAcknowledger
// that tells which of its refusals mean the callback is not a DRWA registry
// acknowledgement this node reads (SP2-21, Part A AR-18 Q04). The contract
// records the cause of every other refusal as a diagnostic; it never changes
// the answer to the callback.
type DRWAForeignAcknowledgment interface {
	ForeignDRWARegistryAcknowledgment(accounts state.AccountsAdapter, err error) bool
	// DRWARefusalSentinel names err when it is, by identity, one of the
	// owner's own DRWA sentinel errors. The diagnostic records these names in
	// place of their text (Q04-R1).
	DRWARefusalSentinel(err error) (string, bool)
}

// DRWARegistrationDriver is the optional service of the classifier's owner
// that runs the driver operations of a registration (SP2-38): direct calls of
// any account to the ESDT system contract that open a registered token's
// readiness, present evidence of an applied protected leg, or send an
// unacknowledged leg or member again. IsDRWARegistrationDriver names them.
// DriveDRWARegistration runs one with the gas units the call has left and
// returns the carrier results it produced and what is left of that gas. An
// error means the operation is refused; the native processor reverts what the
// call wrote.
type DRWARegistrationDriver interface {
	IsDRWARegistrationDriver(function string) bool
	DriveDRWARegistration(accounts state.AccountsAdapter, input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error)
}

// DRWANativeRegistrationLookup checks the atomic native token association
// before its registry projection becomes current. A phase acknowledgement may
// target that registered token while projected membership is still absent.
// The lookup grants no phase credit; the driver verifies the final evidence.
type DRWANativeRegistrationLookup interface {
	HasDRWANativeRegistration(accounts state.AccountsAdapter, tokenID []byte) (bool, error)
}

// DRWAEffectTokenLookup resolves an open admin effect to the token in its
// committed native record. Effect driver calls carry the effect identifier,
// not the token; this read-only lookup precedes token classification and any
// driver effect. An absent effect does not reserve the function name.
type DRWAEffectTokenLookup interface {
	DRWAOpenEffectToken(accounts state.AccountsAdapter, effectID []byte) ([]byte, bool, error)
}

// DRWASelectedTransitionDriverLookup admits a programme-wide root driver by
// its authenticated selected transition, whose first argument is not a token.
// recognized is false for token-scoped drivers, which use token membership.
type DRWASelectedTransitionDriverLookup interface {
	DRWASelectedTransitionDriver(accounts state.AccountsAdapter, function string, transition []byte) (recognized, selected bool, err error)
}

// DRWARegistrationFunction is the wire name of the regulated registration
// (Part B OP-02).
const DRWARegistrationFunction = "DRWARegisterToken"

// DRWABootstrapIntentFunction is the wire name of the bootstrap intent
// (Part B OP-01).
const DRWABootstrapIntentFunction = "DRWARegisterBootstrapIntent"

// drwaLeaseOperations are the functions of the ESDT system contract that run
// only under the lease of their original transaction: their transaction
// carries a native validation receipt, the metachain's classification owner
// must admit them, and the system VM hands them to the lease's node instead of
// the contract's dispatch. The two registration functions have their own
// lease services below; every other one is run by DRWALeaseOperationLease.
//
// TO ADD AN OPERATION: one name constant and one line in this map, and its
// registration on the metachain's classification owner
// (drwa.MetaClassification.SetLeaseOperation). Nothing else in the receipt
// rule, the candidate or the system VM changes.
var drwaLeaseOperations = map[string]struct{}{
	DRWARegistrationFunction:    {},
	DRWABootstrapIntentFunction: {},
	DRWAActivationFunction:      {},
	// The admission withdrawal of SP2-31, registered by SP2-38's ingress.
	DRWAAdmissionWithdrawalFunction: {},
	// The setup seal and the open (SP2-38, the setup half).
	DRWASetupSealFunction: {},
	DRWASetupOpenFunction: {},
	// The cancellation of an unused Bootstrap Intent, registered by SP2-38's ingress.
	DRWAIntentCancellationFunction: {},
	// The enrolment of a programme scope's two authority sets from the
	// genesis-committed appointment (SP2-38; owner decisions 98 (a) and 114
	// item 3; EXPERIMENTAL, initial synthetic qualification only), registered
	// by SP2-38's ingress when the node has an enrolment price.
	DRWAProgrammeEnrolmentFunction: {},
	// The issuer's admission decision on the new experimental row (SP2-38;
	// owner decision 114 item 4; EXPERIMENTAL, initial synthetic
	// qualification only), registered by SP2-38's ingress when the node has
	// an admission price.
	DRWAAdmissionDecisionFunction: {},
}

// DRWALeaseOperationFunctions returns every lease-bound function name, in
// bytewise order.
func DRWALeaseOperationFunctions() []string {
	names := make([]string, 0, len(drwaLeaseOperations))
	for name := range drwaLeaseOperations {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// DRWAIntentCancellationFunction is the experimental name of the call that
// cancels an unused Bootstrap Intent (Part B allocates none).
const DRWAIntentCancellationFunction = "DRWACancelBootstrapIntent"

// DRWASetupSealFunction and DRWASetupOpenFunction are the experimental names
// of the two Program Administration control operations of Part A 4.1 Step 5
// (L1749-1750): the setup seal (SETUP -> SETUP_SEALED) and the open
// (SETUP_SEALED -> OPEN). Part B allocates none. Arguments of each: the token
// identifier and the certificate frame.
const (
	DRWASetupSealFunction = "DRWASealSetup"
	DRWASetupOpenFunction = "DRWAOpenProgram"
)

// DRWAProgrammeEnrolmentFunction is the EXPERIMENTAL name of the call by
// which a programme scope's owner installs the scope's two authority sets
// from the appointment genesis committed (Part B allocates none). It is in
// drwaLeaseOperations: the node's ingress registers the operation when the
// node has an enrolment price.
const DRWAProgrammeEnrolmentFunction = "DRWAEnrolProgrammeAuthorities"

// DRWAAdmissionDecisionFunction is the EXPERIMENTAL name of the call by which
// an issuer records its admission decision in a programme scope, certified by
// the scope's current admission set alone (Part B allocates none).
const DRWAAdmissionDecisionFunction = "DRWAAdmitIssuer"

// DRWAAdmissionWithdrawalFunction is the experimental name of the admission
// withdrawal call (Part B allocates none).
const DRWAAdmissionWithdrawalFunction = "DRWAWithdrawAdmission"

// DRWAActivationFunction is the experimental name of the activation call
// (owner decision 61, H-4: accepted as experimental). Its operation is the
// activation row's, registered through SetLeaseOperation.
const DRWAActivationFunction = "DRWAActivateProgram"

// IsDRWALeaseOperation says whether function is one of the lease-bound
// functions of the ESDT system contract.
func IsDRWALeaseOperation(function string) bool {
	_, bound := drwaLeaseOperations[function]
	return bound
}

// DRWALeaseOperationLease is the optional service of a native call lease that
// runs a registered lease-bound operation inside the lease's operation. The
// node returns the operation's complete output: return code Ok, the gas left
// of the call's gas, and the results it produced. A lease without the
// service, and a node without the operation, refuse the call.
type DRWALeaseOperationLease interface {
	RunDRWALeaseOperation(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error)
}

// DRWABootstrapIntentLease is the optional service of a native call lease
// that admits bootstrap intents: it verifies the call and retains the OPEN
// intent inside the lease's operation, and returns the gas units the
// retention costs. A lease without it, and one whose node has no intent
// ingress, refuse the call.
type DRWABootstrapIntentLease interface {
	RetainDRWABootstrapIntent(input *vmcommon.ContractCallInput) (uint64, error)
}

// DRWARegistrationOwner is the authenticated owner of one registration call:
// it verifies the admission of the registration and runs create inside its
// own operation, with the registry membership, the count and the intent's
// consumption.
type DRWARegistrationOwner interface {
	RegisterTokenForAuthenticatedCreation(intentID, creationBody, issuer, manager, family, profile, name, ticker []byte,
		decimals uint32, create func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) error
	IsInterfaceNil() bool
}

// DRWARegistrationOutput is the service of a registration owner that gives
// the one output of a registration that succeeded: the contract's output as
// the owner completed it — what the registration paid for its carriers is
// taken from the remaining gas, the registry delta to every execution shard
// is in it, and the creator's own native results are not (they are withheld
// until every shard acknowledged the member). The system VM returns this
// output and builds no other; an owner without it fails the call.
type DRWARegistrationOutput interface {
	DRWARegistrationOutput() *vmcommon.VMOutput
}

// DRWARegistrationRequest is what the node itself derived from one
// registration call before the contract is entered: the issuer is the caller
// of the native call, the manager is the committed reserved identity, the
// creation fields are those of the call's creation body, and the profile is
// the one the node builds for that manager and family. Nothing in it is taken
// on a caller's word beyond the creation body the certificates name.
type DRWARegistrationRequest struct {
	Owner                                 DRWARegistrationOwner
	Issuer, Manager, Name, Ticker, Family []byte
	Decimals                              uint32
	Profile                               []byte
}

// DRWARegistrationLease is the optional service of a native call lease that
// admits registrations. A lease without it, and a lease whose node has no
// registration ingress installed, refuse the call.
type DRWARegistrationLease interface {
	DRWARegistration(input *vmcommon.ContractCallInput) (*DRWARegistrationRequest, error)
}

// DRWARegistrationContract is the ESDT system contract's registration entry.
// It is entered instead of Execute, without the native value prelude: the
// entry applies the call value itself, once, inside the registration.
type DRWARegistrationContract interface {
	ExecuteDRWARegistration(input *vmcommon.ContractCallInput, request *DRWARegistrationRequest) vmcommon.ReturnCode
}

// DRWAManagerMutationContext is supplied by the native selected admin owner,
// never decoded from a public System-SC call. Verification is read-only; the
// carrier is opened only after the native ESDT mutation succeeds.
type DRWAManagerMutationContext interface {
	VerifyManagerMutation(tokenID, manager []byte, operation string, arguments [][]byte) error
	CarryManagerEffect(tokenID []byte, operation string, arguments [][]byte) error
	IsInterfaceNil() bool
}

// DRWASelectedRoleContract is the internal native contract entry. No public
// ESDT Execute selector or positive lease admission is implied by this type.
type DRWASelectedRoleContract interface {
	ApplyDRWASelectedRole(DRWAManagerMutationContext, []byte, []byte, []byte) error
	DRWAAccountStore() state.AccountsAdapter
	IsInterfaceNil() bool
}

// DRWANativeCallContext is the physical VM's existing context adaptation. Its
// native factory must bind the qualified source before any positive use.
type DRWANativeCallContext interface {
	DRWANativeCallSource
}

// DRWANativeCallExecutor leaves vmcommon's execution interface unchanged. Its
// private token expires at operation return/error and is usable once, only at
// the physical issuer, after that issuer rechecks the native lease.
type DRWANativeCallExecutor interface {
	DRWANativeCallConfigured() bool
	WithDRWANativeCall(data.TransactionHandler, any, state.AccountsAdapter,
		func(DRWANativeCallHandoff) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error)
	ValidateDRWANativeTransaction(DRWANativeCallHandoff, data.TransactionHandler, state.AccountsAdapter, state.UserAccountHandler, state.UserAccountHandler) error
	RunSmartContractCallWithDRWA(*vmcommon.ContractCallInput, DRWANativeCallHandoff) (*vmcommon.VMOutput, error)
}

// DRWANativeSCExecutor is operation-local execution, not an authentication
// callback or public route. Its native issuer must check exact input and lifetime
// before every first effect; a receipt's presence grants nothing.
type DRWANativeSCExecutor func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error)

type DRWANativeTransactionContext interface {
	WithDRWANativeTransaction(data.TransactionHandler, any, func(DRWANativeSCExecutor) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error)
}

// DRWADeletionTargetsProtectedAccount protects the existing native account that
// retains initial@; no caller-selected namespace/address is introduced.
func DRWADeletionTargetsProtectedAccount(addresses [][]byte) bool {
	for _, address := range addresses {
		if bytes.Equal(address, core.SystemAccountAddress) {
			return true
		}
	}
	return false
}

// DRWANativePreparedCall binds only the effective call emitted by the selected
// native SC processor after prepareExecution. It adds no authentication source.
type DRWANativePreparedCall interface {
	BindDRWANativeCall(DRWANativeCallHandoff, *vmcommon.ContractCallInput) error
}

// DRWANativePreparedCallLease receives that call under the same private handoff.
// VerifyCall must never install its own argument as the expected call.
type DRWANativePreparedCallLease interface {
	BindCall(*vmcommon.ContractCallInput) error
}

// DRWARegistrationCarrierGas is implemented by a registration owner that can
// quote, before the creator runs, the gas its carriers will take from what
// the call has left. The endpoint refuses a call with less as a user error.
type DRWARegistrationCarrierGas interface {
	DRWARegistrationCarrierGas() (uint64, error)
}

// DRWATokenAdminRecord is a token's management record as the metachain's ESDT
// system contract holds it: every fact of it a regulated token's sealing
// compares with its genesis CEB (Part A L2480-2487, L2652-2661). Every slice
// is a copy.
type DRWATokenAdminRecord struct {
	Owner     []byte
	TokenType []byte
	// The manager properties and stop states, in the record's own order.
	Mintable, Burnable, CanPause, CanFreeze, CanWipe, Upgradable, CanChangeOwner, IsPaused bool
	CanAddSpecialRoles, NFTCreateStopped, CanTransferNFTCreateRole, CanCreateMultiShard    bool
	// Roles are the record's special-role assignments, in the record's order.
	Roles []DRWATokenRoleHolder
}

// DRWATokenRoleHolder is one address of a token record with the roles it holds.
type DRWATokenRoleHolder struct {
	Address []byte
	Roles   [][]byte
}
