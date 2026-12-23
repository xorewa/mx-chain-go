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

// SelectedTransitionLookup is a read-only admission lookup for a global root
// driver. Its argument is the caller's transition ID, not a token identifier.
type SelectedTransitionLookup func(transition []byte) (bool, error)

// CarrierOutcomeReader reads the native callback of one carrier function: the
// outcome of a leg a shard executed. It returns the gas units of the
// completion. An error leaves the callback to the contract's own answer.
type CarrierOutcomeReader func(input *vmcommon.ContractCallInput) (uint64, error)

// dispatchExtensions is the set a classification owner gives every candidate.
type dispatchExtensions struct {
	drivers          map[string]DriverOperation
	selectedDrivers  map[string]SelectedTransitionLookup
	outcomes         map[string]CarrierOutcomeReader
	emergencyOutcome *EmergencyOutcome
}

func (m *MetaClassification) extend() *dispatchExtensions {
	if m.extensions == nil {
		m.extensions = &dispatchExtensions{drivers: map[string]DriverOperation{}, selectedDrivers: map[string]SelectedTransitionLookup{}, outcomes: map[string]CarrierOutcomeReader{}}
		if m.current != nil {
			m.current.extensions = m.extensions
		}
	}
	return m.extensions
}

// SetSelectedTransitionDriverOperation installs a global root driver and its
// selected-transition admission lookup atomically. A token-scoped driver uses
// SetDriverOperation and the ordinary token classifier instead.
func (m *MetaClassification) SetSelectedTransitionDriverOperation(function string, operation DriverOperation, selected SelectedTransitionLookup) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	switch function {
	case RootGasStartFunctionName, RootGasAdvanceFunctionName, RootGasRetryFunctionName, RootAckCreditFunctionName:
	default:
		return ErrInvalidRegistryRegistration
	}
	if !validDriverRegistration(function, operation) || selected == nil {
		return ErrInvalidRegistryRegistration
	}
	extensions := m.extend()
	if _, registered := extensions.drivers[function]; registered {
		return ErrInvalidRegistryRegistration
	}
	if extensions.selectedDrivers == nil {
		extensions.selectedDrivers = map[string]SelectedTransitionLookup{}
	}
	extensions.drivers[function] = operation
	extensions.selectedDrivers[function] = selected
	return nil
}

// SetDriverOperation registers, once per function, a driver operation of this
// metachain node beside the registration's own. function must carry the DRWA
// prefix and be neither a registration driver nor a lease-bound function.
// Until one is registered its function is answered by the contract as any
// unknown function.
func (m *MetaClassification) SetDriverOperation(function string, operation DriverOperation) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	if !validDriverRegistration(function, operation) {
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
	if !validCarrierRegistration(carrier, outcome) {
		return ErrInvalidRegistryRegistration
	}
	extensions := m.extend()
	if _, registered := extensions.outcomes[carrier]; registered {
		return ErrInvalidRegistryRegistration
	}
	extensions.outcomes[carrier] = outcome
	return nil
}

func validDriverRegistration(function string, operation DriverOperation) bool {
	return operation != nil && strings.HasPrefix(function, "DRWA") && !IsRegistrationDriver(function) && !vm.IsDRWALeaseOperation(function)
}

func validCarrierRegistration(carrier string, outcome CarrierOutcomeReader) bool {
	known := false
	for _, name := range MetachainCarrierFunctionNames() {
		known = known || name == carrier
	}
	return outcome != nil && known && carrier != RegistryDeltaFunctionName
}

// SetConditionalEmergencyCarrierOutcome is separate from the ordinary carrier registry.
// Only the factory's installed emergency source uses this conditional slot;
// SetCarrierOutcome keeps its original accepted names.
func (m *MetaClassification) SetConditionalEmergencyCarrierOutcome(outcome CarrierOutcomeReader) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	if outcome == nil {
		return ErrInvalidRegistryRegistration
	}
	extensions := m.extend()
	if _, registered := extensions.outcomes[EmergencyHeadCarrierFunction]; registered {
		return ErrInvalidRegistryRegistration
	}
	extensions.outcomes[EmergencyHeadCarrierFunction] = outcome
	return nil
}

func dispatchContains[T any](entries map[string]T, name string) bool {
	_, registered := entries[name]
	return registered
}

// SetPhaseDriverOperations installs the startup phase driver's complete dispatch
// set. Check every slot under the owner lock before publishing any of them.
func (m *MetaClassification) SetPhaseDriverOperations(drivers *PhaseDrivers, bootstrap, activation CarrierOutcomeReader) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	if drivers == nil || bootstrap == nil || activation == nil {
		return ErrInvalidRegistryRegistration
	}
	names := PhaseDriverFunctionNames()
	for _, name := range names {
		if name == PhaseAcknowledgeFunctionName && !drivers.AcknowledgesPhases() {
			continue
		}
		if !validDriverRegistration(name, drivers.Drive) || m.extensions != nil && dispatchContains(m.extensions.drivers, name) {
			return ErrInvalidRegistryRegistration
		}
	}
	outcomes := map[string]CarrierOutcomeReader{BootstrapStateFunctionName: bootstrap, ActivationStateFunctionName: activation}
	for name, outcome := range outcomes {
		if !validCarrierRegistration(name, outcome) || m.extensions != nil && dispatchContains(m.extensions.outcomes, name) {
			return ErrInvalidRegistryRegistration
		}
	}
	extensions := m.extend()
	for _, name := range names {
		if name == PhaseAcknowledgeFunctionName && !drivers.AcknowledgesPhases() {
			continue
		}
		extensions.drivers[name] = drivers.Drive
	}
	extensions.outcomes[BootstrapStateFunctionName] = bootstrap
	extensions.outcomes[ActivationStateFunctionName] = activation
	return nil
}
