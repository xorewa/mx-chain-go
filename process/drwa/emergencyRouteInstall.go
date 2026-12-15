package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SetEmergencyCarrierOutcome installs the proved outcome reader only after a
// selected emergency route has been constructed. The ordinary carrier-name
// catalogue and its default factory installation remain unchanged.
func (m *MetaClassification) SetEmergencyCarrierOutcome(outcome *EmergencyOutcome) error {
	if m == nil || outcome == nil || outcome.replication == nil || outcome.proof == nil ||
		len(m.stores) == 0 || m.stores[0] != outcome.replication.owner.args.Accounts {
		return ErrInvalidRegistryRegistration
	}
	m.mut.Lock()
	defer m.mut.Unlock()
	extensions := m.extend()
	if extensions.drivers[EmergencyStageFunctionName] == nil {
		return ErrInvalidRegistryRegistration
	}
	if _, registered := extensions.outcomes[emergencyHeadCarrierFunction]; registered {
		return ErrInvalidRegistryRegistration
	}
	extensions.outcomes[emergencyHeadCarrierFunction] = outcome.Outcome
	extensions.emergencyOutcome = outcome
	return nil
}

// InstallEmergencyCarrierName makes the selected source's native result
// routable as a cross-shard SCR. It is deliberately separate from the default
// catalogue: without an installed source, no emergency selector exists.
func InstallEmergencyCarrierName(builtIns vmcommon.BuiltInFunctionContainer, source *EmergencySourceIngress) error {
	if check.IfNil(builtIns) || source == nil || source.replication == nil {
		return ErrCarrierNotExecutableOnMetachain
	}
	if err := builtIns.Add(emergencyHeadCarrierFunction, &metachainCarrierName{}); err != nil {
		return err
	}
	return nil
}

// InstallEmergencySourceRoute is called during node construction, after the
// selected payer and price have made NewEmergencySourceIngress succeed. A
// failed registration aborts construction; it must never leave a runnable
// node with a driver whose emitted carrier name is unavailable.
func InstallEmergencySourceRoute(builtIns vmcommon.BuiltInFunctionContainer,
	classification *MetaClassification, source *EmergencySourceIngress) error {
	if classification == nil || source == nil || source.replication == nil || source.replication.owner == nil ||
		len(classification.stores) == 0 ||
		classification.stores[0] != source.replication.owner.args.Accounts {
		return ErrInvalidRegistryRegistration
	}
	if err := InstallEmergencyCarrierName(builtIns, source); err != nil {
		return err
	}
	if err := classification.SetDriverOperation(EmergencyStageFunctionName, source.Drive); err != nil {
		return err
	}
	source.replication.prepaidRequired = true
	return nil
}

// InstallEmergencyOutcomeRoute similarly requires the exact callback gate
// constructed with the selected proof source. The caller attaches that gate
// to the native SCR preprocessor before processing any selected callback.
func InstallEmergencyOutcomeRoute(classification *MetaClassification,
	outcome *EmergencyOutcome, ready *emergencyCallbackReadiness) error {
	if classification == nil || outcome == nil || ready == nil || ready.outcome != outcome {
		return ErrInvalidRegistryRegistration
	}
	return classification.SetEmergencyCarrierOutcome(outcome)
}

// InstallEmergencyDestination registers the exact selected shard owner and
// its proof gate. The caller also installs the returned readiness in the
// existing SCR preprocessor before processing any emergency carrier.
func InstallEmergencyDestination(builtIns vmcommon.BuiltInFunctionContainer,
	function *EmergencyHeadFunction, ready *emergencySCRReadiness) error {
	if check.IfNil(builtIns) || function == nil || ready == nil || ready.owner != function.owner {
		return ErrEmergencyHead
	}
	return builtIns.Add(emergencyHeadCarrierFunction, function)
}
