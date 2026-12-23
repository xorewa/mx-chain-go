package systemSmartContracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ExecuteDRWASystemCall places the native VM's value/output effects inside the
// same classifier read dependency as ESDT dispatch. The constructor or guarded
// handoff dependency must be the admitted native candidate owner. It is not selected by
// transaction arguments, manager identity, token properties or a public flag.
func (host *vmContext) ExecuteDRWASystemCall(input *vmcommon.ContractCallInput,
	execute func() (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	return host.executeDRWASystemCall(input, execute, true)
}

func (host *vmContext) executeDRWASystemCall(input *vmcommon.ContractCallInput,
	execute func() (*vmcommon.VMOutput, error), beforePrelude bool) (*vmcommon.VMOutput, error) {
	// Preserve native disabled/unknown-name behavior. Qualified protected
	// dispatch must consume explicit provenance after the native prelude; no
	// name-only reservation, ambient request or accepting provider is installed.
	if input != nil && bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return host.executeDRWAESDTCallAtEntry(input, execute, beforePrelude)
	}
	return host.executeWithDRWAErrorCheck(execute)
}

func (host *vmContext) executeWithDRWAErrorCheck(execute func() (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	if !host.drwaClassifierConfigured {
		return execute()
	}
	host.mutDRWAClassifier.RLock()
	defer host.mutDRWAClassifier.RUnlock()
	if failure := host.drwaExecutionAvailabilityError(); failure != nil {
		return nil, failure
	}
	output, err := execute()
	// Native callers can ignore a nested error. Such an error cannot become a
	// successful outer result, even when that caller returns native Ok.
	if failure := host.drwaExecutionAvailabilityError(); failure != nil {
		return nil, failure
	}
	return output, err
}

func (host *vmContext) executeDRWAESDTCall(input *vmcommon.ContractCallInput,
	execute func() (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	return host.executeDRWAESDTCallAtEntry(input, execute, false)
}

func (host *vmContext) executeDRWAESDTCallAtEntry(input *vmcommon.ContractCallInput,
	execute func() (*vmcommon.VMOutput, error), beforePrelude bool) (*vmcommon.VMOutput, error) {
	return host.executeWithDRWAErrorCheck(func() (*vmcommon.VMOutput, error) {
		// The physical VM and nested SystemSC calls share this check before
		// either applies value. Invalid input follows native user-error handling.
		if host.drwaClassifierConfigured && input != nil && input.Function == "DRWARegisterBootstrapIntent" &&
			bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) &&
			(input.CallValue == nil || input.CallValue.Sign() != 0 || len(input.ESDTTransfers) != 0) {
			return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRefund: big.NewInt(0),
				ReturnMessage: "DRWA bootstrap intent requires zero attached value"}, nil
		}
		// The acknowledgement of a registry member (SP2-38) is read inside the
		// contract's own execution, after the native prelude set the call's
		// gas, never at the physical VM's entry check. Its work is the retained
		// completion entry, taken from the gas the callback carries.
		if !beforePrelude {
			completion, beneficiary, selected, selectedErr := host.acknowledgeDRWAEmergencyRefund(input)
			if selected && selectedErr != nil {
				return nil, vm.DRWAConfigFault("invariant: executeDRWAESDTCallAtEntry", selectedErr)
			}
			acknowledged := selected
			if !selected {
				var failure error
				completion, acknowledged, failure = host.acknowledgeDRWARegistryDelta(input)
				if failure != nil {
					// REVIEW_RECHECK R-3: a node-local acknowledgement failure
					// fails the block and stops the node (latched); pending
					// work fails the block and is retried (never latched).
					// Only a deterministic refusal falls through to the
					// contract's own answer.
					return nil, host.retainDRWAExecutionError(failure)
				}
			}
			if acknowledged {
				if err := host.UseGas(completion); err != nil {
					return nil, host.retainDRWAExecutionError(err)
				}
				output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRefund: big.NewInt(0)}
				if len(beneficiary) != 0 {
					output.ReturnData = [][]byte{[]byte(vm.DRWAEmergencyRefundMarker), bytes.Clone(beneficiary)}
				}
				return output, nil
			}
			if output, driven, err := host.driveDRWARegistration(input); driven {
				return output, err
			}
		}
		if host.drwaClassifier == nil || input == nil || len(input.Arguments) == 0 || !drwaPublicTokenMutation(input.Function) {
			return execute()
		}
		entered := false
		output, err := host.drwaClassifier.WithTokenClassification(host.userAccountsDB, input.Arguments[0],
			func(regulated bool) (*vmcommon.VMOutput, error) {
				entered = true
				if regulated {
					return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRefund: big.NewInt(0),
						ReturnMessage: "DRWA public operation denied"}, nil
				}
				return execute()
			})
		if err != nil && !entered {
			// The physical VM has not run its prelude or any effects. A
			// missing read dependency still aborts this call. Only this
			// exact classifier result lacks evidence of an integrity fault.
			// Nested and wrapped failures retain the existing barrier.
			if beforePrelude && vm.IsDirectDRWAClassificationUnavailable(err) {
				return nil, vm.NewDRWAPublicError("DRWA system operation refused", err)
			}
			return nil, host.retainDRWAExecutionError(err)
		}
		return output, err
	})
}

// DRWAExecutionError exposes the existing retained failure to the native owner.
// A shared candidate can fail outside this VM, before another classified call.
// Observe that owner's existing status before native effects, then retain it in
// the same latch. This never clears VM state or admits a replacement candidate.
func (host *vmContext) DRWAExecutionError() error {
	if !host.drwaClassifierConfigured {
		return nil
	}
	host.mutDRWAStatus.RLock()
	defer host.mutDRWAStatus.RUnlock()
	failure := host.drwaExecutionError.Load()
	if failure == nil {
		if owner, exists := host.drwaClassifier.(interface{ DRWAExecutionHealthError() error }); exists {
			if err := owner.DRWAExecutionHealthError(); err != nil {
				return host.retainDRWAExecutionError(err)
			}
		} else if owner, exists := host.drwaClassifier.(interface{ DRWAExecutionError() error }); exists {
			if err := owner.DRWAExecutionError(); err != nil {
				return host.retainDRWAExecutionError(err)
			}
		}
		return nil
	}
	return *failure
}

// Caller holds the classifier read dependency through the entire native work.
// A healthy closed owner is not a failure of passive status, but cannot execute.
func (host *vmContext) drwaExecutionAvailabilityError() error {
	if failure := host.drwaExecutionError.Load(); failure != nil {
		return *failure
	}
	if owner, exists := host.drwaClassifier.(interface{ DRWAExecutionError() error }); exists {
		if err := owner.DRWAExecutionError(); err != nil {
			return host.retainDRWAExecutionError(err)
		}
	}
	return nil
}

// ReplaceDRWAClassifier keeps the native context/contracts and their gas
// subscriptions. Only the old private owner can admit the same-lineage handoff;
// an error leaves both the classifier and the existing failure latch unchanged.
func (host *vmContext) ReplaceDRWAClassifier(next vm.DRWATokenClassifier) error {
	if !host.mutDRWAClassifier.TryLock() {
		return vm.DRWAConfigFault("ReplaceDRWAClassifier")
	}
	defer host.mutDRWAClassifier.Unlock()
	// Passive status is not native work. Wait for its observation to finish
	// before checking the latch and changing owners; executing or reentrant
	// native work has already been excluded by the nonblocking guard above.
	host.mutDRWAStatus.Lock()
	defer host.mutDRWAStatus.Unlock()
	if failure := host.drwaExecutionError.Load(); failure != nil {
		return *failure
	}
	if check.IfNil(next) || check.IfNil(host.drwaClassifier) {
		return vm.DRWAConfigFault("ReplaceDRWAClassifier")
	}
	owner, exists := host.drwaClassifier.(interface {
		WithDRWAClassifierReplacement(vm.DRWATokenClassifier, func()) error
	})
	if !exists {
		return vm.DRWAConfigFault("ReplaceDRWAClassifier")
	}
	if err := next.ValidateAccounts(host.userAccountsDB, host.validatorAccountsDB); err != nil {
		return vm.DRWAConfigFault("ReplaceDRWAClassifier", err)
	}
	if err := owner.WithDRWAClassifierReplacement(next, func() { host.drwaClassifier = next }); err != nil {
		return vm.DRWAConfigFault("ReplaceDRWAClassifier", err)
	}
	return nil
}

func (host *vmContext) retainDRWAExecutionError(err error) error {
	failure := vm.NewDRWAPublicError("DRWA system operation refused", vm.DRWAConfigFault("invariant: retainDRWAExecutionError", err))
	if errors.Is(err, vm.ErrDRWANativeWorkPending) {
		// Lagging work of this node: it fails this attempt (the block is
		// retried) but is not an integrity failure, so it is never latched
		// and never requests a node stop. An already latched failure stands.
		if latched := host.drwaExecutionError.Load(); latched != nil {
			return *latched
		}
		return failure
	}
	host.drwaExecutionError.CompareAndSwap(nil, &failure)
	return *host.drwaExecutionError.Load()
}

// Admission reads can find malformed committed content as well as a fault of
// this node's store. Only the latter may enter the node-local failure latch.
func (host *vmContext) drwaDriverAdmissionError(err error) error {
	if vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
		return vm.NewDRWAPublicError("DRWA system operation refused", err)
	}
	return host.retainDRWAExecutionError(err)
}

// RetainDRWAExecutionError is the System VM's lease-operation entry to the
// same latch: a node-local execution failure of a lease operation is retained
// and stops the node through the existing block-entry check; pending native
// work is returned without being latched.
func (host *vmContext) RetainDRWAExecutionError(err error) error {
	return host.retainDRWAExecutionError(err)
}

// All targets below use the native Arguments[0] identifier. This is DS01-04's
// public System-SC surface, not the closed P17 inventory or a protected admin
// authorization path. Private bootstrap creation/normalization does not enter
// public Execute. Receiving shard built-ins retain their separate first-effect
// and protected-provenance obligations; this public selector cannot admit them.
func drwaPublicTokenMutation(function string) bool {
	switch function {
	case "setBurnRoleGlobally", "unsetBurnRoleGlobally",
		"transferOwnership", "controlChanges", "transferNFTCreateRole", "stopNFTCreate",
		"setSpecialRole", "unSetSpecialRole", "sendAllTransferRoleAddresses",
		"freeze", "unFreeze", "wipe", "pause", "unPause",
		"freezeSingleNFT", "unFreezeSingleNFT", "wipeSingleNFT",
		"mint", core.BuiltInFunctionESDTBurn,
		"updateTokenID", "changeSFTToMetaESDT", "changeToDynamic", "changeToMultiShardCreate":
		return true
	default:
		return false
	}
}

func (host *vmContext) WithDRWAAccountDeletion(accounts state.AccountsAdapter, addresses [][]byte, execute func() error) error {
	if execute == nil {
		return vm.DRWAConfigFault("WithDRWAAccountDeletion")
	}
	if !host.drwaClassifierConfigured {
		return execute()
	}
	host.mutDRWAClassifier.RLock()
	defer host.mutDRWAClassifier.RUnlock()
	if failure := host.drwaExecutionAvailabilityError(); failure != nil {
		return failure
	}
	if check.IfNil(host.drwaClassifier) || accounts != host.userAccountsDB {
		return host.retainDRWAExecutionError(vm.DRWAConfigFault("WithDRWAAccountDeletion"))
	}
	if err := host.drwaClassifier.ValidateAccounts(accounts, host.validatorAccountsDB); err != nil {
		return host.retainDRWAExecutionError(err)
	}
	source, ok := host.drwaClassifier.(vm.DRWAAccountProtectionSource)
	if !ok {
		return host.retainDRWAExecutionError(vm.DRWAConfigFault("WithDRWAAccountDeletion"))
	}
	entered := false
	err := source.WithDRWAAccountProtection(accounts, func() error {
		entered = true
		if vm.DRWADeletionTargetsProtectedAccount(addresses) {
			return process.ErrNotAllowedToWriteUnderProtectedKey
		}
		return execute()
	})
	if err != nil && (!entered || errors.Is(err, vm.ErrDRWAExecution)) {
		return host.retainDRWAExecutionError(err)
	}
	if failure := host.drwaExecutionAvailabilityError(); failure != nil {
		return failure
	}
	return err
}

// WithDRWANativeCall uses only the already installed native candidate. No
// caller-supplied source, default authentication or new containment is created.
func (host *vmContext) DRWANativeCallConfigured() bool { return host.drwaClassifierConfigured }

func (host *vmContext) WithDRWANativeCall(tx data.TransactionHandler, validation any, accounts state.AccountsAdapter,
	physical vmcommon.VMExecutionHandler, execute func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error) {
	if execute == nil || !host.drwaClassifierConfigured || check.IfNil(tx) || check.IfNil(physical) {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall")
	}
	host.mutDRWAClassifier.RLock()
	defer host.mutDRWAClassifier.RUnlock()
	if failure := host.drwaExecutionAvailabilityError(); failure != nil {
		return vmcommon.ExecutionFailed, failure
	}
	if check.IfNil(host.drwaClassifier) || accounts != host.userAccountsDB {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall")
	}
	if err := host.drwaClassifier.ValidateAccounts(accounts, host.validatorAccountsDB); err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall", err)
	}
	source, ok := host.drwaClassifier.(vm.DRWANativeCallSource)
	if !ok {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("WithDRWANativeCall")
	}
	code, err := source.WithDRWANativeCall(tx, validation, accounts, physical, execute)
	if failure := host.drwaExecutionAvailabilityError(); failure != nil {
		return vmcommon.ExecutionFailed, failure
	}
	return code, err
}

// acknowledgeDRWARegistryDelta hands a native callback to the ESDT system
// contract to the classifier's owner when that owner reads registry
// acknowledgements. Only a callback is offered: a transaction or a contract
// call that names the callback function is a direct call and is not. Anything
// the owner does not take as the acknowledgement of a member it holds falls
// through to the contract's own answer for that call, as on a node without
// DRWA. That holds for a deterministic refusal only: the third result is the
// owner's error when it is node-local or pending (REVIEW_RECHECK R-3), which
// the caller turns into a block failure instead of the contract's answer.
func (host *vmContext) acknowledgeDRWARegistryDelta(input *vmcommon.ContractCallInput) (uint64, bool, error) {
	if !host.drwaClassifierConfigured || input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != drwaRegistryAcknowledgmentFunction || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return 0, false, nil
	}
	owner, reads := host.drwaClassifier.(vm.DRWARegistryAcknowledger)
	if !reads {
		return 0, false, nil
	}
	completion, err := owner.AcknowledgeDRWARegistryDelta(host.userAccountsDB, input)
	if err != nil {
		host.recordDRWAAcknowledgmentFailure(owner, input, err)
	}
	return completion, err == nil, drwaAcknowledgmentFailure(err)
}

// drwaAcknowledgmentFailure is the class of a refused acknowledgement: nil
// for a deterministic refusal (the same on every node, so the contract's own
// answer), the error itself when it is node-local or pending.
func drwaAcknowledgmentFailure(err error) error {
	if vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
		return nil
	}
	return err
}

// The emergency route is optional. Its installed outcome reader authenticates
// the callback and returns the retained original payer for the native refund.
func (host *vmContext) acknowledgeDRWAEmergencyRefund(input *vmcommon.ContractCallInput) (uint64, []byte, bool, error) {
	if !host.drwaClassifierConfigured || input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != drwaRegistryAcknowledgmentFunction || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return 0, nil, false, nil
	}
	owner, reads := host.drwaClassifier.(vm.DRWARegistryAcknowledger)
	if !reads {
		return 0, nil, false, nil
	}
	selectedOwner, ok := owner.(interface {
		AcknowledgeDRWAEmergencyRefund(state.AccountsAdapter, *vmcommon.ContractCallInput) (uint64, []byte, bool, error)
	})
	if !ok {
		return 0, nil, false, nil
	}
	completion, beneficiary, selected, err := selectedOwner.AcknowledgeDRWAEmergencyRefund(host.userAccountsDB, input)
	if selected && err != nil {
		host.recordDRWAAcknowledgmentFailure(owner, input, err)
	}
	return completion, beneficiary, selected, err
}

// recordDRWAAcknowledgmentFailure keeps the original cause of a refused DRWA
// carrier callback as a node diagnostic (SP2-21, Part A AR-18 Q04): when the
// native processor's undo of this callback then fails, its own path keeps the
// revert cause and this line keeps the original one. The contract's answer,
// gas and output are unchanged. A refusal the owner classifies as foreign -
// the callback is not a DRWA registry acknowledgement this node reads - and
// an owner that does not classify its refusals record nothing.
//
// The line is bounded and carries no free text and no callback argument bytes
// (Q04-R1): the cause as the names of the DRWA sentinels in its chain and, for
// any other part, only its Go type, text length and a hash prefix of its text;
// the caller and the three hashes in hex; the carrier only as its length and a
// hash prefix.
func (host *vmContext) recordDRWAAcknowledgmentFailure(owner vm.DRWARegistryAcknowledger, input *vmcommon.ContractCallInput, err error) {
	classifier, classifies := owner.(vm.DRWAForeignAcknowledgment)
	if !classifies || classifier.ForeignDRWARegistryAcknowledgment(host.userAccountsDB, err) {
		return
	}
	var carrier []byte
	if len(input.Arguments) > 1 {
		carrier = input.Arguments[1]
	}
	carrierHash := sha256.Sum256(carrier)
	log.Debug("drwa-q04: DRWA carrier callback refused", "tag", "drwa-q04",
		"cause", drwaQ04Cause(classifier, err),
		"caller", hex.EncodeToString(input.CallerAddr),
		"carrierBytes", len(carrier), "carrierHash", hex.EncodeToString(carrierHash[:drwaQ04CarrierHashBytes]),
		"txHash", hex.EncodeToString(input.CurrentTxHash), "originalTxHash", hex.EncodeToString(input.OriginalTxHash),
		"prevTxHash", hex.EncodeToString(input.PrevTxHash))
}

const (
	drwaQ04CarrierHashBytes = 8
	drwaQ04TextHashBytes    = 8
	drwaQ04MaxParts         = 8
	drwaQ04CauseBytes       = 640
)

// drwaQ04Cause names each part of err's chain: a DRWA sentinel by its name;
// anything else logs no text at all (Q04-R1), only "other" with its Go dynamic
// type, the length of its text and the first 8 bytes of that text's SHA-256,
// so the same error can be correlated with the node's own logs.
func drwaQ04Cause(classifier vm.DRWAForeignAcknowledgment, err error) string {
	parts := make([]string, 0, drwaQ04MaxParts)
	var walk func(error)
	walk = func(e error) {
		if e == nil || len(parts) == drwaQ04MaxParts {
			return
		}
		if name, known := classifier.DRWARefusalSentinel(e); known {
			parts = append(parts, name)
			return
		}
		switch e {
		case vm.ErrDRWAExecution:
			parts = append(parts, "vm.ErrDRWAExecution")
			return
		case vm.ErrDRWADirectHolderRefused:
			parts = append(parts, "vm.ErrDRWADirectHolderRefused")
			return
		}
		switch wrapped := e.(type) {
		case interface{ Unwrap() []error }:
			for _, inner := range wrapped.Unwrap() {
				walk(inner)
			}
			return
		case interface{ Unwrap() error }:
			walk(wrapped.Unwrap())
			return
		}
		text := e.Error()
		digest := sha256.Sum256([]byte(text))
		parts = append(parts, fmt.Sprintf("other{type=%T len=%d sha256=%s}", e, len(text), hex.EncodeToString(digest[:drwaQ04TextHashBytes])))
	}
	walk(err)
	return drwaQ04Bound(strings.Join(parts, "; "), drwaQ04CauseBytes)
}

func drwaQ04Bound(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return text[:limit-3] + "..."
}

// drwaRegistryAcknowledgmentFunction is the function name under which the
// native processor delivers the callback of an asynchronous call.
const drwaRegistryAcknowledgmentFunction = "callBack"

// driveDRWARegistration runs a driver operation of a registration (SP2-38)
// when the classifier's owner provides them and the call names one. The
// carrier results the operation produced are added to this call's output with
// this context's transfer indices, and their gas, with the operation's work,
// is taken from the gas the call has left: the native processor refuses
// results that carry more gas than the call was given. A refused operation is
// a user error; the native processor reverts what the call wrote. On a node
// without DRWA, or with an owner without the service, the call is not taken
// and the contract answers it as it answers any unknown function.
func (host *vmContext) driveDRWARegistration(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, bool, error) {
	if !host.drwaClassifierConfigured || input == nil || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) {
		return nil, false, nil
	}
	owner, drives := host.drwaClassifier.(vm.DRWARegistrationDriver)
	if !drives || !owner.IsDRWARegistrationDriver(input.Function) {
		return nil, false, nil
	}
	// A selected root transition is programme-wide and carries no token ID.
	// Its installed source authenticates the exact transition before the
	// driver; a different operand retains the upstream unknown-method path.
	selectedRoot := false
	if lookup, available := owner.(vm.DRWASelectedTransitionDriverLookup); available {
		var transition []byte
		if len(input.Arguments) != 0 {
			transition = input.Arguments[0]
		}
		recognized, selected, lookupErr := lookup.DRWASelectedTransitionDriver(host.userAccountsDB, input.Function, transition)
		if lookupErr != nil {
			return nil, true, host.drwaDriverAdmissionError(lookupErr)
		}
		if recognized {
			if !selected {
				return nil, false, nil
			}
			selectedRoot = true
		}
	}
	if !selectedRoot {
		// Every installed driver name must establish token membership before any
		// driver work. Most carry the token first; phase ACK carries it third, and
		// admin-effect calls carry an effect ID whose committed record names it.
		// A missing token or absent association keeps the upstream unknown-method
		// result for an ordinary call, including its gas, refund, logs and state.
		var token []byte
		switch input.Function {
		case "DRWAAcknowledgePhase":
			if len(input.Arguments) < 3 {
				return nil, false, nil
			}
			token = input.Arguments[2]
		case "DRWAAcknowledgeAdminEffect", "DRWARedriveAdminEffect":
			if len(input.Arguments) == 0 {
				return nil, false, nil
			}
			lookup, available := owner.(vm.DRWAEffectTokenLookup)
			if !available {
				return nil, false, nil
			}
			selected, found, lookupErr := lookup.DRWAOpenEffectToken(host.userAccountsDB, input.Arguments[0])
			if lookupErr != nil {
				return nil, true, host.drwaDriverAdmissionError(lookupErr)
			}
			if !found {
				return nil, false, nil
			}
			token = selected
		default:
			if len(input.Arguments) == 0 {
				return nil, false, nil
			}
			token = input.Arguments[0]
		}
		entered, regulated := false, false
		_, classifyErr := host.drwaClassifier.WithTokenClassification(host.userAccountsDB, token,
			func(member bool) (*vmcommon.VMOutput, error) {
				entered, regulated = true, member
				return nil, nil
			})
		if classifyErr != nil {
			return nil, true, host.drwaDriverAdmissionError(classifyErr)
		}
		if !entered {
			return nil, true, vm.DRWAConfigFault("invariant: registration driver classification")
		}
		if !regulated {
			lookup, available := owner.(vm.DRWANativeRegistrationLookup)
			if !available {
				return nil, false, nil
			}
			registered, lookupErr := lookup.HasDRWANativeRegistration(host.userAccountsDB, token)
			if lookupErr != nil {
				return nil, true, host.drwaDriverAdmissionError(lookupErr)
			}
			if !registered {
				return nil, false, nil
			}
		}
	}
	refused := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRefund: big.NewInt(0),
		ReturnMessage: "DRWA registration driver operation refused"}
	available := host.gasRemaining
	produced, remaining, err := owner.DriveDRWARegistration(host.userAccountsDB, input, available)
	if errors.Is(err, vm.ErrDRWAValidatorSetUnavailable) {
		// The enclosing execution boundary observes the latch even if a
		// nested native caller discards its immediate VM error.
		_ = host.retainDRWAExecutionError(err)
		return nil, true, nil
	}
	if errors.Is(err, vm.ErrDRWAExecution) {
		// A node-local failure of the driver is never the public refusal: it
		// fails the call. A genuine fault is latched; pending native work of
		// this node is returned without being latched and is retried.
		return nil, true, host.retainDRWAExecutionError(err)
	}
	if err != nil || produced == nil || remaining > available || host.UseGas(available-remaining) != nil {
		return refused, true, nil
	}
	var transfers []drwaDrivenTransfer
	for _, account := range produced.OutputAccounts {
		if account == nil {
			return refused, true, nil
		}
		for _, transfer := range account.OutputTransfers {
			transfers = append(transfers, drwaDrivenTransfer{account.Address, transfer})
		}
	}
	sort.SliceStable(transfers, func(i, j int) bool { return transfers[i].transfer.Index < transfers[j].transfer.Index })
	for _, driven := range transfers {
		destination, exists := host.outputAccounts[string(driven.destination)]
		if !exists {
			destination = &vmcommon.OutputAccount{Address: bytes.Clone(driven.destination), BalanceDelta: big.NewInt(0)}
			host.outputAccounts[string(driven.destination)] = destination
		}
		transfer := driven.transfer
		transfer.Index = host.NextOutputTransferIndex()
		destination.OutputTransfers = append(destination.OutputTransfers, transfer)
	}
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRefund: big.NewInt(0)}, true, nil
}

type drwaDrivenTransfer struct {
	destination []byte
	transfer    vmcommon.OutputTransfer
}
