package drwa

import (
	"reflect"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// LeaseOperationCall is what a registered lease-bound operation receives: the
// call the lease verified against its original transaction, and the lease's
// own operation, evaluated header and store. The operation writes only
// through Operation, at Context's time, into Accounts.
type LeaseOperationCall struct {
	Input     *vmcommon.ContractCallInput
	Operation *rollbackOperation
	Context   *HeaderTimeContext
	Accounts  state.AccountsAdapter
	Boundary  *RollbackContainment
	Headers   HeaderTimeSource
	// candidate is the lease's own registration candidate; the ingress binds
	// a registered token's admission on its writer (AdmissionFor).
	candidate *registrationCandidate
}

// LeaseOperation runs one lease-bound operation of the ESDT system contract
// other than the two registration functions (SP2-38: activation, setup seal,
// open, …). It returns the call's complete output: return code Ok, the gas
// left of Input.GasProvided, and the results it produced. An error refuses
// the call; the native source then reverts what the operation wrote.
type LeaseOperation func(call LeaseOperationCall) (*vmcommon.VMOutput, error)

// leaseOperations is the set a classification owner gives every candidate.
type leaseOperations struct {
	run map[string]LeaseOperation
}

// SetLeaseOperation registers, once per function, a lease-bound operation of
// this metachain node. function must be one of vm's lease-bound functions and
// not a registration function (those have their own ingress). Until an
// operation is registered its function is refused before any lease, exactly
// as a registration is on a node without the ingress.
func (m *MetaClassification) SetLeaseOperation(function string, operation LeaseOperation) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	if operation == nil || !vm.IsDRWALeaseOperation(function) || function == vm.DRWARegistrationFunction ||
		function == vm.DRWABootstrapIntentFunction {
		return ErrInvalidRegistryRegistration
	}
	if m.operations == nil {
		m.operations = &leaseOperations{run: map[string]LeaseOperation{}}
		if m.current != nil {
			m.current.operations = m.operations
		}
	}
	if _, registered := m.operations.run[function]; registered {
		return ErrInvalidRegistryRegistration
	}
	m.operations.run[function] = operation
	return nil
}

// RunDRWALeaseOperation is vm.DRWALeaseOperationLease: the registered
// operation of the call this lease verified, run inside the lease's operation.
func (l *registrationNativeLease) RunDRWALeaseOperation(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	if l == nil {
		return nil, vm.ErrDRWAExecution
	}
	l.mut.Lock()
	defer l.mut.Unlock()
	var operation LeaseOperation
	err := l.check(func() error {
		if !l.verified || l.prepared == nil || !reflect.DeepEqual(l.prepared, input) || l.candidate.operations == nil {
			return vm.ErrDRWAExecution
		}
		operation = l.candidate.operations.run[input.Function]
		if operation == nil {
			return vm.ErrDRWAExecution
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The operation takes the lease's write itself, so it runs after the
	// lease's own check has released it, still under the lease's lock.
	return operation(LeaseOperationCall{Input: input, Operation: l.operation, Context: l.context,
		Accounts: l.candidate.writer.state.accounts, Boundary: l.candidate.writer.boundary, Headers: l.binding.headers,
		candidate: l.candidate})
}
