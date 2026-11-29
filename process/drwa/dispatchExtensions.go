package drwa

import (
	"strings"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// DriverOperation runs one driver operation of the ESDT system contract that
// is not one of the registration's own (SP2-38: the bootstrap state's
// replication and redrive, a phase's acknowledgement, …). It is called inside
// the native call in execution, on the metachain's store, with the gas units
// the call has left; it returns the carrier results it produced and the gas
// units left. An error refuses the call as a user error and the native
// processor reverts what the operation wrote.
type DriverOperation func(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error)

// CarrierOutcomeReader reads the native callback of one carrier function: the
// outcome of a leg a shard executed. It returns the gas units of the
// completion. An error leaves the callback to the contract's own answer.
type CarrierOutcomeReader func(input *vmcommon.ContractCallInput) (uint64, error)

// dispatchExtensions is the set a classification owner gives every candidate.
type dispatchExtensions struct {
	drivers  map[string]DriverOperation
	outcomes map[string]CarrierOutcomeReader
}

func (m *MetaClassification) extend() *dispatchExtensions {
	if m.extensions == nil {
		m.extensions = &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
		if m.current != nil {
			m.current.extensions = m.extensions
		}
	}
	return m.extensions
}

// SetDriverOperation registers, once per function, a driver operation of this
// metachain node beside the registration's own. function must carry the DRWA
// prefix and be neither a registration driver nor a lease-bound function.
// Until one is registered its function is answered by the contract as any
// unknown function.
func (m *MetaClassification) SetDriverOperation(function string, operation DriverOperation) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	if operation == nil || !strings.HasPrefix(function, "DRWA") || IsRegistrationDriver(function) || vm.IsDRWALeaseOperation(function) {
		return ErrInvalidRegistryRegistration
	}
	extensions := m.extend()
	if _, registered := extensions.drivers[function]; registered {
		return ErrInvalidRegistryRegistration
	}
	extensions.drivers[function] = operation
	return nil
}

// SetCarrierOutcome registers, once per carrier function, the reader of that
// function's callbacks on this metachain node. carrier must be one of the
// metachain's carrier function names other than the registry delta, whose
// acknowledgement the metachain half of the registration reads. A callback
// selects its reader by its second argument, the carrier function's name.
func (m *MetaClassification) SetCarrierOutcome(carrier string, outcome CarrierOutcomeReader) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	known := false
	for _, name := range MetachainCarrierFunctionNames() {
		known = known || name == carrier
	}
	if outcome == nil || !known || carrier == RegistryDeltaFunctionName {
		return ErrInvalidRegistryRegistration
	}
	extensions := m.extend()
	if _, registered := extensions.outcomes[carrier]; registered {
		return ErrInvalidRegistryRegistration
	}
	extensions.outcomes[carrier] = outcome
	return nil
}
