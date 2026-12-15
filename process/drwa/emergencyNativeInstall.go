package drwa

import (
	"bytes"
	"math"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// EmergencyRouteSelection is an explicitly installed native route input.
// There is no default payer, tariff, proof source or class. Synthetic values
// are localnet-only; production requires separately authenticated sources.
type EmergencyRouteSelection struct {
	Payer []byte
	Price CarrierPrice
	// Prices is the explicitly selected source for this class. The funding
	// owner delegates every other class to its native schedule. The selected
	// source must itself enforce the admitted case and schedule scope.
	Prices                                    CarrierPriceSource
	SourceWork, DestinationWork, CallbackWork EmergencyIngressWork
	// DestinationSCRMaxData limits the encoded SCR at the shard preprocessor;
	// DestinationWork.MaxInput limits decoded built-in arguments. Both are
	// selected separately because native async encoding expands the input.
	DestinationSCRMaxData int
	SourceProof           EmergencySourceProof
	ReplicaProof          EmergencyReplicaProof
}

// CloneEmergencyRouteSelection freezes the value-bearing part of an explicit
// selection at assembly. Proof owners remain the installed native providers.
func CloneEmergencyRouteSelection(selected *EmergencyRouteSelection) *EmergencyRouteSelection {
	if selected == nil {
		return nil
	}
	copy := *selected
	copy.Payer = bytes.Clone(selected.Payer)
	return &copy
}

// The largest selected destination input and final witness must fit the
// destination leg's prepaid partition, even if the fixture uses less.
func emergencyDestinationWorkFits(work EmergencyIngressWork, price CarrierPrice) bool {
	if work.Base == 0 || work.PerByte == 0 || work.MaxInput <= 0 || work.MaxEvidence <= 0 ||
		uint64(work.MaxInput) > math.MaxUint64-uint64(work.MaxEvidence) {
		return false
	}
	bytes := uint64(work.MaxInput) + uint64(work.MaxEvidence)
	return bytes <= (math.MaxUint64-work.Base)/work.PerByte &&
		work.Base+bytes*work.PerByte <= price.Destination
}

// InstallNativeEmergencyRoute uses the setup owner's already bound emergency
// history and funding owner. The constructors check its active price and the
// selected input/work bounds before either route is registered.
func (s *SetupOperations) InstallNativeEmergencyRoute(
	builtIns vmcommon.BuiltInFunctionContainer, classification *MetaClassification,
	selected *EmergencyRouteSelection,
) (*emergencyCallbackReadiness, error) {
	if s == nil || s.nativeEmergencyHistory == nil || selected == nil ||
		check.IfNil(selected.ReplicaProof) || check.IfNil(builtIns) || classification == nil {
		return nil, ErrEmergencyHead
	}
	source, err := NewEmergencySourceIngress(s.nativeEmergencyHistory, selected.Payer, selected.SourceWork)
	if err != nil {
		return nil, err
	}
	if source.price != selected.Price || !emergencyDestinationWorkFits(selected.DestinationWork, selected.Price) {
		return nil, ErrEmergencyHead
	}
	outcome, err := NewEmergencyOutcome(s.nativeEmergencyHistory, selected.ReplicaProof, selected.CallbackWork)
	if err != nil {
		return nil, err
	}
	ready, err := NewEmergencyCallbackReadiness(outcome, selected.CallbackWork.MaxInput)
	if err != nil {
		return nil, err
	}
	if err = InstallEmergencySourceRoute(builtIns, classification, source); err != nil {
		return nil, err
	}
	if err = InstallEmergencyOutcomeRoute(classification, outcome, ready); err != nil {
		return nil, err
	}
	return ready, nil
}

// InstallNativeEmergencyDestination uses only the shard's registered finality
// class. An absent class or proof source refuses the selected node assembly.
func (f *FinalityImport) InstallNativeEmergencyDestination(
	builtIns vmcommon.BuiltInFunctionContainer, selected *EmergencyRouteSelection,
) (*emergencySCRReadiness, error) {
	if f == nil || selected == nil || selected.DestinationSCRMaxData <= 0 ||
		check.IfNil(selected.SourceProof) || check.IfNil(builtIns) {
		return nil, ErrEmergencyHead
	}
	owner, ok := f.args.Classes[EmergencyHeadKeyPrefix].(*EmergencyHeadOwner)
	if !ok || owner == nil || owner.importer != f {
		return nil, ErrEmergencyHead
	}
	if !emergencyDestinationWorkFits(selected.DestinationWork, selected.Price) {
		return nil, ErrEmergencyHead
	}
	function, err := NewEmergencyHeadFunction(owner, selected.SourceProof, selected.DestinationWork)
	if err != nil {
		return nil, err
	}
	ready, err := NewEmergencySCRReadinessWithLimits(owner, selected.SourceProof,
		selected.DestinationSCRMaxData, selected.DestinationWork.MaxEvidence)
	if err != nil {
		return nil, err
	}
	if err = InstallEmergencyDestination(builtIns, function, ready); err != nil {
		return nil, err
	}
	return ready, nil
}
