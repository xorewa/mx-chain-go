package process

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

type systemVM struct {
	systemEI             vm.ContextHandler
	vmType               []byte
	systemContracts      vm.SystemSCContainer
	asyncCallbackGasLock uint64
	asyncCallStepCost    uint64
	mutGasLock           sync.RWMutex
	criticalSection      sync.Mutex
}

// ArgsNewSystemVM defines the needed arguments to create a new system vm
type ArgsNewSystemVM struct {
	SystemEI        vm.ContextHandler
	SystemContracts vm.SystemSCContainer
	VmType          []byte
	GasSchedule     core.GasScheduleNotifier
}

// NewSystemVM instantiates the system VM which is capable of running in protocol smart contracts
func NewSystemVM(args ArgsNewSystemVM) (*systemVM, error) {
	if check.IfNil(args.SystemEI) {
		return nil, vm.ErrNilSystemEnvironmentInterface
	}
	if check.IfNil(args.SystemContracts) {
		return nil, vm.ErrNilSystemContractsContainer
	}
	if len(args.VmType) == 0 { // no need for nil check, len() for nil returns 0
		return nil, vm.ErrNilVMType
	}
	if check.IfNil(args.GasSchedule) {
		return nil, vm.ErrNilGasSchedule
	}

	apiCosts := args.GasSchedule.LatestGasSchedule()[common.BaseOpsAPICost]
	if apiCosts == nil {
		return nil, vm.ErrNilGasSchedule
	}

	s := &systemVM{
		systemEI:             args.SystemEI,
		systemContracts:      args.SystemContracts,
		vmType:               make([]byte, len(args.VmType)),
		asyncCallStepCost:    apiCosts[common.AsyncCallStepField],
		asyncCallbackGasLock: apiCosts[common.AsyncCallbackGasLockField],
	}
	copy(s.vmType, args.VmType)

	if s.asyncCallStepCost == 0 || s.asyncCallbackGasLock == 0 {
		return nil, vm.ErrNilGasSchedule
	}

	args.GasSchedule.RegisterNotifyHandler(s)

	return s, nil
}

// RunSmartContractCreate creates and saves a new smart contract to the trie
func (s *systemVM) RunSmartContractCreate(input *vmcommon.ContractCreateInput) (*vmcommon.VMOutput, error) {
	s.criticalSection.Lock()
	defer s.criticalSection.Unlock()

	if input == nil {
		return nil, vm.ErrInputArgsIsNil
	}
	if input.CallerAddr == nil {
		return nil, vm.ErrInputCallerAddrIsNil
	}
	if context, ok := s.systemEI.(vm.DRWASystemCallContext); ok {
		return context.ExecuteDRWASystemCall(nil, func() (*vmcommon.VMOutput, error) {
			return s.runSmartContractCreate(input)
		})
	}
	return s.runSmartContractCreate(input)
}

func (s *systemVM) runSmartContractCreate(input *vmcommon.ContractCreateInput) (*vmcommon.VMOutput, error) {

	s.systemEI.CleanCache()
	s.systemEI.SetSCAddress(input.CallerAddr)

	contract, err := s.systemContracts.Get(input.CallerAddr)
	if err != nil {
		return nil, vm.ErrUnknownSystemSmartContract
	}

	deployInput := &vmcommon.ContractCallInput{
		VMInput:       input.VMInput,
		RecipientAddr: input.CallerAddr,
		Function:      core.SCDeployInitFunctionName,
	}

	returnCode := contract.Execute(deployInput)

	s.systemEI.AddCode(input.CallerAddr, input.ContractCode)

	vmOutput := s.systemEI.CreateVMOutput()
	vmOutput.ReturnCode = returnCode

	return vmOutput, nil
}

// RunSmartContractCall executes a smart contract according to the input
func (s *systemVM) RunSmartContractCall(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	s.criticalSection.Lock()
	defer s.criticalSection.Unlock()
	if context, ok := s.systemEI.(vm.DRWASystemCallContext); ok {
		return context.ExecuteDRWASystemCall(input, func() (*vmcommon.VMOutput, error) {
			return s.runSmartContractCall(input)
		})
	}
	// Unconfigured contexts retain native dispatch, including unknown names.
	// Protected operations require their qualified operation-local consumer;
	// a function name or context presence is never an authentication permit.
	return s.runSmartContractCall(input)
}

func (s *systemVM) runSmartContractCall(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {

	s.systemEI.CleanCache()
	s.systemEI.SetSCAddress(input.RecipientAddr)
	s.systemEI.AddTxValueToSmartContract(input.CallValue, input.RecipientAddr)
	s.systemEI.SetGasProvided(input.GasProvided)

	contract, err := s.systemEI.GetContract(input.RecipientAddr)
	if err != nil {
		return nil, vm.ErrUnknownSystemSmartContract
	}

	if input.Function == core.SCDeployInitFunctionName {
		return &vmcommon.VMOutput{
			ReturnCode:    vmcommon.UserError,
			ReturnMessage: "cannot call smart contract init function",
		}, nil
	}

	returnCode := contract.Execute(input)
	var vmOutput *vmcommon.VMOutput
	if returnCode == vmcommon.Ok {
		vmOutput = s.systemEI.CreateVMOutput()
	} else {
		vmOutput = &vmcommon.VMOutput{
			GasRemaining:  0,
			GasRefund:     big.NewInt(0),
			ReturnMessage: s.systemEI.GetReturnMessage(),
		}
	}

	vmOutput.ReturnCode = returnCode

	return vmOutput, nil
}

// ReplaceDRWAClassifier serializes a healthy candidate handoff with the native
// VM's existing execution boundary. It does not rebuild contracts or subscribe
// gas handlers, and never waits when called reentrantly from native execution.
func (s *systemVM) ReplaceDRWAClassifier(next vm.DRWATokenClassifier) error {
	if !s.criticalSection.TryLock() {
		return vm.ErrDRWAExecution
	}
	defer s.criticalSection.Unlock()
	context, exists := s.systemEI.(interface {
		ReplaceDRWAClassifier(vm.DRWATokenClassifier) error
	})
	if !exists {
		return vm.ErrDRWAExecution
	}
	return context.ReplaceDRWAClassifier(next)
}

// DRWAExecutionError forwards the context's retained failure without creating
// another lifecycle latch. Older native contexts retain their unchanged path.
func (s *systemVM) DRWAExecutionError() error {
	if context, ok := s.systemEI.(interface{ DRWAExecutionError() error }); ok {
		return context.DRWAExecutionError()
	}
	return nil
}

// GetVersion returns an empty string, because the system VM is not versioned
func (s *systemVM) GetVersion() string {
	return ""
}

// GasScheduleChange sets the new gas schedule where it is needed
func (s *systemVM) GasScheduleChange(gasSchedule map[string]map[string]uint64) {
	s.mutGasLock.Lock()
	defer s.mutGasLock.Unlock()

	apiCosts := gasSchedule[common.BaseOpsAPICost]
	if apiCosts == nil {
		return
	}

	s.asyncCallStepCost = apiCosts[common.AsyncCallStepField]
	s.asyncCallbackGasLock = apiCosts[common.AsyncCallbackGasLockField]
}

// Close does nothing, only to implement interface
func (s *systemVM) Close() error {
	return nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (s *systemVM) IsInterfaceNil() bool {
	return s == nil
}

// WithDRWAAccountDeletion retains this physical VM/current context without
// invoking another prelude, dispatch, Execute or value/gas/output path.
func (s *systemVM) WithDRWAAccountDeletion(accounts state.AccountsAdapter, addresses [][]byte, execute func() error) error {
	if execute == nil || !s.criticalSection.TryLock() {
		return vm.ErrDRWAExecution
	}
	defer s.criticalSection.Unlock()
	guard, ok := s.systemEI.(vm.DRWAAccountDeletionGuard)
	if !ok {
		return vm.ErrDRWAExecution
	}
	return guard.WithDRWAAccountDeletion(accounts, addresses, execute)
}

// drwaNativeCall is never installed in the VM/context or exposed in VMInput.
// The native source owns exclusivity and the original all-effect lease; this
// object only carries that lease to one call on this exact physical VM.
type drwaNativeCall struct {
	mut          sync.Mutex
	vm           *systemVM
	lease        vm.DRWANativeCallLease
	prepared     *vmcommon.ContractCallInput
	active, used bool
	validated    bool
	failure      error
	misused      atomic.Bool
}

func (c *drwaNativeCall) IsInterfaceNil() bool { return c == nil }

// Configuration is only a native-route observation. It is neither a usable
// source nor permission; configured-but-unavailable owners still fail closed.
func (s *systemVM) DRWANativeCallConfigured() bool {
	if s == nil {
		return false
	}
	context, ok := s.systemEI.(interface{ DRWANativeCallConfigured() bool })
	return ok && context.DRWANativeCallConfigured()
}

func (s *systemVM) ValidateDRWANativeTransaction(handoff vm.DRWANativeCallHandoff,
	tx data.TransactionHandler, accounts state.AccountsAdapter, sender, destination state.UserAccountHandler) error {
	call, ok := handoff.(*drwaNativeCall)
	if !ok || call == nil {
		return vm.ErrDRWAExecution
	}
	if !call.mut.TryLock() {
		call.misused.Store(true)
		return vm.ErrDRWAExecution
	}
	defer call.mut.Unlock()
	if call.failure != nil {
		return call.failure
	}
	if call.misused.Load() {
		call.failure = vm.ErrDRWAExecution
		return call.failure
	}
	if s == nil || call.vm != s || !call.active || call.used || call.validated || check.IfNil(call.lease) || check.IfNil(tx) || check.IfNil(accounts) {
		call.failure = vm.ErrDRWAExecution
		return call.failure
	}
	if err := call.lease.VerifyTransaction(tx, accounts, sender, destination); err != nil {
		call.failure = fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err)
		return call.failure
	}
	call.validated = true
	return nil
}

func (s *systemVM) WithDRWANativeCall(tx data.TransactionHandler, validation any, accounts state.AccountsAdapter,
	execute func(vm.DRWANativeCallHandoff) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error) {
	if s == nil || check.IfNil(tx) || check.IfNil(accounts) || execute == nil {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	source, ok := s.systemEI.(vm.DRWANativeCallContext)
	if !ok {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	var callback sync.Mutex
	var misuse atomic.Bool
	accepting := true
	entered := false
	var childError error
	code, err := source.WithDRWANativeCall(tx, validation, accounts, s, func(lease vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
		if !callback.TryLock() {
			misuse.Store(true)
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		}
		defer callback.Unlock()
		if !accepting || entered || check.IfNil(lease) {
			misuse.Store(true)
			childError = vm.ErrDRWAExecution
			return vmcommon.ExecutionFailed, childError
		}
		entered = true
		call := &drwaNativeCall{vm: s, lease: lease, active: true}
		defer func() {
			call.mut.Lock()
			call.active = false
			call.mut.Unlock()
		}()
		result, failure := execute(call)
		call.mut.Lock()
		if call.misused.Load() {
			failure = vm.ErrDRWAExecution
		} else if call.failure != nil {
			failure = call.failure
		} else if failure == nil && result == vmcommon.Ok && !call.used {
			failure = vm.ErrDRWAExecution
		}
		call.mut.Unlock()
		childError = failure
		return result, failure
	})
	callback.Lock()
	defer callback.Unlock()
	accepting = false
	if misuse.Load() || (!entered && err == nil && code == vmcommon.Ok) {
		return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
	}
	if childError != nil {
		return vmcommon.ExecutionFailed, childError
	}
	return code, err
}

func (s *systemVM) RunSmartContractCallWithDRWA(input *vmcommon.ContractCallInput,
	handoff vm.DRWANativeCallHandoff) (*vmcommon.VMOutput, error) {
	call, ok := handoff.(*drwaNativeCall)
	if !ok || call == nil {
		return nil, vm.ErrDRWAExecution
	}
	if !call.mut.TryLock() {
		call.misused.Store(true)
		return nil, vm.ErrDRWAExecution
	}
	defer call.mut.Unlock()
	if call.failure != nil {
		return nil, call.failure
	}
	if call.misused.Load() {
		call.failure = vm.ErrDRWAExecution
		return nil, call.failure
	}
	if s == nil || input == nil || call.vm != s || !call.active || call.used || !call.validated || call.prepared == nil || !reflect.DeepEqual(call.prepared, input) || check.IfNil(call.lease) {
		if call.active {
			call.failure = vm.ErrDRWAExecution
		}
		return nil, vm.ErrDRWAExecution
	}
	// A failed use cannot be retried with different bytes under this handoff.
	call.used = true
	if !s.criticalSection.TryLock() {
		call.failure = vm.ErrDRWAExecution
		return nil, vm.ErrDRWAExecution
	}
	defer s.criticalSection.Unlock()
	if err := call.lease.VerifyCall(input); err != nil {
		call.failure = fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err)
		return nil, call.failure
	}
	// Reuse the complete native prelude, dispatch and output path exactly once.
	// The outer native source already holds the candidate/all-effect lease.
	// Preserve the same before-prelude classifier/error boundary as ordinary
	// RunSmartContractCall. A native origin lease is not a public-token permit.
	var output *vmcommon.VMOutput
	var err error
	run := func() (*vmcommon.VMOutput, error) { return s.runSmartContractCall(input) }
	if input.Function == vm.DRWARegistrationFunction && bytes.Equal(input.RecipientAddr, vm.ESDTSCAddress) {
		// The regulated registration (SP2-38) never reaches the contract's
		// ordinary dispatch: the lease's node derives the request and the
		// contract's registration entry runs it.
		// A lease without the service fails the call inside the context's own
		// entry check, never before it.
		registrations, admits := call.lease.(vm.DRWARegistrationLease)
		run = func() (*vmcommon.VMOutput, error) {
			if !admits {
				return nil, vm.ErrDRWAExecution
			}
			return s.runDRWARegistration(input, registrations)
		}
	}
	if input.Function == vm.DRWABootstrapIntentFunction && bytes.Equal(input.RecipientAddr, vm.ESDTSCAddress) {
		// The bootstrap intent (SP2-38) creates no token and has no entry in
		// the contract: the lease's node verifies and retains it.
		// The context's entry check (zero attached value) comes first; a
		// lease without the service fails the call after it.
		intents, admits := call.lease.(vm.DRWABootstrapIntentLease)
		run = func() (*vmcommon.VMOutput, error) {
			if !admits {
				return nil, vm.ErrDRWAExecution
			}
			return s.runDRWABootstrapIntent(input, intents)
		}
	}
	if input.Function != vm.DRWARegistrationFunction && input.Function != vm.DRWABootstrapIntentFunction &&
		vm.IsDRWALeaseOperation(input.Function) && bytes.Equal(input.RecipientAddr, vm.ESDTSCAddress) {
		// Any other lease-bound operation (SP2-38): run by the lease's node.
		operations, admits := call.lease.(vm.DRWALeaseOperationLease)
		run = func() (*vmcommon.VMOutput, error) {
			if !admits {
				return nil, vm.ErrDRWAExecution
			}
			return s.runDRWALeaseOperation(input, operations)
		}
	}
	if context, ok := s.systemEI.(vm.DRWASystemCallContext); ok {
		output, err = context.ExecuteDRWASystemCall(input, run)
	} else {
		output, err = run()
	}
	if call.misused.Load() {
		call.failure = vm.ErrDRWAExecution
		return nil, call.failure
	}
	if failure := call.lease.VerifyCall(input); failure != nil {
		call.failure = fmt.Errorf("%w: %w", vm.ErrDRWAExecution, failure)
		return nil, call.failure
	}
	call.failure = err
	return output, err
}

// BindDRWANativeCall is reached only by the selected SC preparation path.
// The same physical VM's live private token may bind the computed call once.
func (s *systemVM) BindDRWANativeCall(handoff vm.DRWANativeCallHandoff, input *vmcommon.ContractCallInput) error {
	call, ok := handoff.(*drwaNativeCall)
	if !ok || call == nil {
		return vm.ErrDRWAExecution
	}
	if !call.mut.TryLock() {
		call.misused.Store(true)
		return vm.ErrDRWAExecution
	}
	defer call.mut.Unlock()
	if call.failure != nil {
		return call.failure
	}
	if s == nil || input == nil || call.vm != s || !call.active || call.used || !call.validated || call.prepared != nil || call.misused.Load() || check.IfNil(call.lease) {
		call.failure = vm.ErrDRWAExecution
		return call.failure
	}
	binder, ok := call.lease.(vm.DRWANativePreparedCallLease)
	if !ok {
		call.failure = vm.ErrDRWAExecution
		return call.failure
	}
	frozen := freezeDRWACall(input)
	if err := binder.BindCall(freezeDRWACall(frozen)); err != nil {
		call.failure = fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err)
		return call.failure
	}
	call.prepared = frozen
	return nil
}

// Snapshot every mutable field of the pinned vm-common input. This is only an
// in-memory copy, not a wire codec or authentication of caller-selected data.
func freezeDRWACall(input *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
	out := *input
	out.CallerAddr = bytes.Clone(input.CallerAddr)
	out.OriginalCallerAddr = bytes.Clone(input.OriginalCallerAddr)
	out.RelayerAddr = bytes.Clone(input.RelayerAddr)
	out.RecipientAddr = bytes.Clone(input.RecipientAddr)
	out.OriginalTxHash = bytes.Clone(input.OriginalTxHash)
	out.CurrentTxHash = bytes.Clone(input.CurrentTxHash)
	out.PrevTxHash = bytes.Clone(input.PrevTxHash)
	out.TxGuardian = bytes.Clone(input.TxGuardian)
	if input.CallValue != nil {
		out.CallValue = new(big.Int).Set(input.CallValue)
	}
	if input.Arguments != nil {
		out.Arguments = make([][]byte, len(input.Arguments))
		for i, arg := range input.Arguments {
			out.Arguments[i] = bytes.Clone(arg)
		}
	}
	if input.AsyncArguments != nil {
		a := *input.AsyncArguments
		a.CallID = bytes.Clone(a.CallID)
		a.CallerCallID = bytes.Clone(a.CallerCallID)
		a.CallbackAsyncInitiatorCallID = bytes.Clone(a.CallbackAsyncInitiatorCallID)
		out.AsyncArguments = &a
	}
	if input.ESDTTransfers != nil {
		out.ESDTTransfers = make([]*vmcommon.ESDTTransfer, len(input.ESDTTransfers))
		for i, transfer := range input.ESDTTransfers {
			if transfer == nil {
				continue
			}
			v := *transfer
			v.ESDTTokenName = bytes.Clone(transfer.ESDTTokenName)
			if transfer.ESDTValue != nil {
				v.ESDTValue = new(big.Int).Set(transfer.ESDTValue)
			}
			out.ESDTTransfers[i] = &v
		}
	}
	return &out
}

// runDRWARegistration is runSmartContractCall for the regulated registration:
// the same cache, address, gas and output handling, without the value prelude
// and through the contract's registration entry. A request the lease's node
// refuses is a user error of the call: the native fee and nonce rules apply
// and nothing else of the call remains.
func (s *systemVM) runDRWARegistration(input *vmcommon.ContractCallInput, lease vm.DRWARegistrationLease) (*vmcommon.VMOutput, error) {
	s.systemEI.CleanCache()
	s.systemEI.SetSCAddress(input.RecipientAddr)
	s.systemEI.SetGasProvided(input.GasProvided)

	contract, err := s.systemEI.GetContract(input.RecipientAddr)
	if err != nil {
		return nil, vm.ErrUnknownSystemSmartContract
	}
	entry, registers := contract.(vm.DRWARegistrationContract)
	if !registers {
		return nil, vm.ErrDRWAExecution
	}
	refused := func(message string) (*vmcommon.VMOutput, error) {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRefund: big.NewInt(0), ReturnMessage: message}, nil
	}
	request, err := lease.DRWARegistration(input)
	if err != nil || request == nil || check.IfNil(request.Owner) {
		return refused("DRWA registration refused")
	}
	returnCode := entry.ExecuteDRWARegistration(input, request)
	if returnCode != vmcommon.Ok {
		output, _ := refused(s.systemEI.GetReturnMessage())
		output.ReturnCode = returnCode
		return output, nil
	}
	// The owner's completed output, never a second one built here: a second
	// output would carry the creator's own results, which the owner withheld,
	// and would lack the registry delta and the carriers' gas.
	final, completes := request.Owner.(vm.DRWARegistrationOutput)
	if !completes {
		return nil, vm.ErrDRWAExecution
	}
	output := final.DRWARegistrationOutput()
	if output == nil || output.ReturnCode != vmcommon.Ok {
		return nil, vm.ErrDRWAExecution
	}
	return output, nil
}

// runDRWABootstrapIntent is runSmartContractCall for the bootstrap intent: the
// same cache, address, gas and output handling, with the lease's node as the
// executor instead of a contract function. The context's entry check has
// already refused attached value. A refused intent, and one whose retention
// costs more gas than the call has, is a user error of the call.
func (s *systemVM) runDRWABootstrapIntent(input *vmcommon.ContractCallInput, lease vm.DRWABootstrapIntentLease) (*vmcommon.VMOutput, error) {
	s.systemEI.CleanCache()
	s.systemEI.SetSCAddress(input.RecipientAddr)
	s.systemEI.SetGasProvided(input.GasProvided)
	refused := func(code vmcommon.ReturnCode, message string) (*vmcommon.VMOutput, error) {
		return &vmcommon.VMOutput{ReturnCode: code, GasRefund: big.NewInt(0), ReturnMessage: message}, nil
	}
	gas, err := lease.RetainDRWABootstrapIntent(input)
	if err != nil {
		return refused(vmcommon.UserError, "DRWA bootstrap intent refused")
	}
	if err = s.systemEI.UseGas(gas); err != nil {
		// The lease's operation ends without success and the retention rolls
		// back with it (the native source reverts a call that is not Ok).
		return refused(vmcommon.OutOfGas, err.Error())
	}
	output := s.systemEI.CreateVMOutput()
	output.ReturnCode = vmcommon.Ok
	return output, nil
}

// runDRWALeaseOperation is runSmartContractCall for a registered lease-bound
// operation: the same cache, address and gas handling, no value prelude and
// no contract; the lease's node runs the operation and gives its complete
// output. A refused operation is a user error of the call; an output that is
// not a success, or that leaves more gas than the call had, is an execution
// failure.
func (s *systemVM) runDRWALeaseOperation(input *vmcommon.ContractCallInput, lease vm.DRWALeaseOperationLease) (*vmcommon.VMOutput, error) {
	s.systemEI.CleanCache()
	s.systemEI.SetSCAddress(input.RecipientAddr)
	s.systemEI.SetGasProvided(input.GasProvided)
	output, err := lease.RunDRWALeaseOperation(input)
	if errors.Is(err, vm.ErrDRWAValidatorSetUnavailable) {
		return nil, fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err)
	}
	if errors.Is(err, vm.ErrDRWAExecution) {
		// A node-local failure is never a public refusal: it fails the block.
		// A genuine fault is latched (and stops the node at the next block
		// entry); pending native work of this node is retried, not latched.
		if latch, ok := s.systemEI.(interface{ RetainDRWAExecutionError(error) error }); ok {
			return nil, latch.RetainDRWAExecutionError(err)
		}
		return nil, err
	}
	if err != nil {
		// A content refusal of committed state is the public user error.
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRefund: big.NewInt(0), ReturnMessage: "DRWA operation refused"}, nil
	}
	if output == nil || output.ReturnCode != vmcommon.Ok || output.GasRemaining > input.GasProvided {
		return nil, vm.ErrDRWAExecution
	}
	return output, nil
}

// RecordDRWANativeAccounting retains the existing physical handoff's lifetime
// and sticky error semantics. It introduces no accepting native lease.
func (s *systemVM) RecordDRWANativeAccounting(handoff vm.DRWANativeCallHandoff, accounting vm.DRWANativeAccounting) error {
	call, ok := handoff.(*drwaNativeCall)
	if !ok || call == nil {
		return vm.ErrDRWAExecution
	}
	if !call.mut.TryLock() {
		call.misused.Store(true)
		return vm.ErrDRWAExecution
	}
	defer call.mut.Unlock()
	if s == nil || call.vm != s || !call.active || !call.validated || call.failure != nil || call.misused.Load() {
		return vm.ErrDRWAExecution
	}
	writer, ok := call.lease.(vm.DRWANativeAccountingLease)
	if !ok {
		return vm.ErrDRWAExecution
	}
	if err := writer.RecordDRWANativeAccounting(accounting); err != nil {
		call.failure = fmt.Errorf("%w: %w", vm.ErrDRWAExecution, err)
		return call.failure
	}
	return nil
}

func (s *systemVM) DRWANativeAccountingEnabled(handoff vm.DRWANativeCallHandoff) bool {
	call, ok := handoff.(*drwaNativeCall)
	if !ok || call == nil {
		return false
	}
	if !call.mut.TryLock() {
		call.misused.Store(true)
		return false
	}
	defer call.mut.Unlock()
	writer, supported := call.lease.(vm.DRWANativeAccountingLease)
	return s != nil && call.vm == s && call.active && call.validated && call.failure == nil &&
		!call.misused.Load() && supported && writer.DRWANativeAccountingEnabled()
}
